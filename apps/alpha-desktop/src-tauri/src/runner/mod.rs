use std::collections::{HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::ApiError;

pub const RUNNER_BUFFER_CAP_BYTES: usize = 256 * 1024;
pub const RUNNER_DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const RUNNER_MAX_TIMEOUT_SECS: u64 = 300;

static NEXT_RUN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerPresetId {
    RustTest,
    RustRun,
    Node,
    Python,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerPresetDto {
    pub id: RunnerPresetId,
    pub label: String,
    pub program: String,
    pub requires_file: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerOutputEvent {
    pub run_id: String,
    pub stream: String,
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerExitEvent {
    pub run_id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerStartDto {
    pub run_id: String,
    pub preset_id: RunnerPresetId,
}

#[derive(Debug, Clone)]
pub struct BoundedOutputBuffer {
    cap: usize,
    bytes: VecDeque<u8>,
    truncated: bool,
}

impl BoundedOutputBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1024),
            bytes: VecDeque::new(),
            truncated: false,
        }
    }

    pub fn push_str(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if self.bytes.len() >= self.cap {
                let _ = self.bytes.pop_front();
                self.truncated = true;
            }
            self.bytes.push_back(b);
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_lossy_string(&self) -> String {
        let slice: Vec<u8> = self.bytes.iter().copied().collect();
        String::from_utf8_lossy(&slice).into_owned()
    }
}

pub fn list_presets() -> Vec<RunnerPresetDto> {
    vec![
        RunnerPresetDto {
            id: RunnerPresetId::RustTest,
            label: "Cargo Test".to_string(),
            program: "cargo".to_string(),
            requires_file: false,
            description: "Run `cargo test` in repository root".to_string(),
        },
        RunnerPresetDto {
            id: RunnerPresetId::RustRun,
            label: "Cargo Run".to_string(),
            program: "cargo".to_string(),
            requires_file: false,
            description: "Run `cargo run` in repository root".to_string(),
        },
        RunnerPresetDto {
            id: RunnerPresetId::Node,
            label: "Node.js File".to_string(),
            program: "node".to_string(),
            requires_file: true,
            description: "Execute active JS/MJS/TS-compatible script with `node`".to_string(),
        },
        RunnerPresetDto {
            id: RunnerPresetId::Python,
            label: "Python 3 File".to_string(),
            program: "python3".to_string(),
            requires_file: true,
            description: "Execute active `.py` file with `python3`".to_string(),
        },
    ]
}

/// Strips ANSI CSI/OSC escape sequences cleanly without leaving control characters.
pub fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
        } else if ch == '\r' || ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Validates and confines a relative file target inside `repo_root` without allowing traversal or symlink escape.
pub fn resolve_confined_target(repo_root: &Path, rel_path: &str) -> Result<PathBuf, ApiError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-RUN-002: target file is required for this preset",
        ));
    }
    let rel = Path::new(trimmed);
    if rel.is_absolute() {
        return Err(ApiError::from_msg(
            "ALPHA-E-RUN-003: absolute paths are forbidden outside workspace",
        ));
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.to_string_lossy() == ".alpha" {
                    return Err(ApiError::from_msg(
                        "ALPHA-E-RUN-003: cannot execute files inside .alpha",
                    ));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ApiError::from_msg(
                    "ALPHA-E-RUN-003: path traversal outside workspace is forbidden",
                ));
            }
        }
    }

    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        ApiError::from_msg(format!("ALPHA-E-RUN-003: workspace root unavailable: {e}"))
    })?;
    let candidate = repo_root.join(rel);
    let canon_target = std::fs::canonicalize(&candidate).map_err(|e| {
        ApiError::from_msg(format!(
            "ALPHA-E-RUN-003: target file cannot be resolved inside workspace: {e}"
        ))
    })?;
    if !canon_target.starts_with(&canon_root) || !canon_target.is_file() {
        return Err(ApiError::from_msg(
            "ALPHA-E-RUN-003: target escapes workspace boundary or is not a file",
        ));
    }
    Ok(canon_target)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
}

/// Builds strict argv-only execution parameters for an allowlisted preset (never invokes a shell).
pub fn resolve_preset_command(
    preset: RunnerPresetId,
    repo_root: &Path,
    rel_file: Option<&str>,
) -> Result<ResolvedCommand, ApiError> {
    let canon_root = std::fs::canonicalize(repo_root).map_err(|e| {
        ApiError::from_msg(format!("ALPHA-E-RUN-003: workspace root unavailable: {e}"))
    })?;
    match preset {
        RunnerPresetId::RustTest => Ok(ResolvedCommand {
            program: "cargo".to_string(),
            args: vec!["test".to_string()],
            cwd: canon_root,
        }),
        RunnerPresetId::RustRun => Ok(ResolvedCommand {
            program: "cargo".to_string(),
            args: vec!["run".to_string()],
            cwd: canon_root,
        }),
        RunnerPresetId::Node => {
            let target = resolve_confined_target(&canon_root, rel_file.unwrap_or_default())?;
            let rel = target.strip_prefix(&canon_root).unwrap_or(&target);
            Ok(ResolvedCommand {
                program: "node".to_string(),
                args: vec![rel.to_string_lossy().into_owned()],
                cwd: canon_root,
            })
        }
        RunnerPresetId::Python => {
            let target = resolve_confined_target(&canon_root, rel_file.unwrap_or_default())?;
            let rel = target.strip_prefix(&canon_root).unwrap_or(&target);
            Ok(ResolvedCommand {
                program: "python3".to_string(),
                args: vec![rel.to_string_lossy().into_owned()],
                cwd: canon_root,
            })
        }
    }
}

pub struct ActiveRunHandle {
    pub cancelled: Arc<AtomicBool>,
    pub pid: Option<u32>,
}

pub struct RunnerManager {
    runs: Mutex<HashMap<String, ActiveRunHandle>>,
}

impl Default for RunnerManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RunnerManager {
    pub fn new() -> Self {
        Self {
            runs: Mutex::new(HashMap::new()),
        }
    }

    pub fn next_run_id() -> String {
        let seq = NEXT_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("run-{seq}")
    }

    pub fn clamped_timeout(secs: Option<u64>) -> Duration {
        Duration::from_secs(
            secs.unwrap_or(RUNNER_DEFAULT_TIMEOUT_SECS)
                .clamp(1, RUNNER_MAX_TIMEOUT_SECS),
        )
    }

    pub fn register(&self, run_id: &str, handle: ActiveRunHandle) -> Result<(), ApiError> {
        let mut map = self
            .runs
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-RUN-001: runner state poisoned"))?;
        map.insert(run_id.to_string(), handle);
        Ok(())
    }

    pub fn cancel(&self, run_id: &str) -> Result<bool, ApiError> {
        let mut map = self
            .runs
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-RUN-001: runner state poisoned"))?;
        if let Some(h) = map.remove(run_id) {
            h.cancelled.store(true, Ordering::Release);
            if let Some(pid) = h.pid {
                kill_process_tree(pid);
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn cancel_all(&self) -> Result<(), ApiError> {
        let drained: Vec<ActiveRunHandle> = {
            let mut map = self
                .runs
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-RUN-001: runner state poisoned"))?;
            map.drain().map(|(_, h)| h).collect()
        };
        for h in drained {
            h.cancelled.store(true, Ordering::Release);
            if let Some(pid) = h.pid {
                kill_process_tree(pid);
            }
        }
        Ok(())
    }

    pub fn finish(&self, run_id: &str) {
        if let Ok(mut map) = self.runs.lock() {
            map.remove(run_id);
        }
    }
}

/// Terminates the process group (when isolated in its own pgid on Unix) or process tree cleanly.
pub fn kill_process_tree(pid: u32) {
    #[cfg(unix)]
    {
        // Send SIGKILL to negative PGID first (created via process_group(0)), then fallback to PID.
        let pgid_arg = format!("-{pid}");
        let _ = std::process::Command::new("kill")
            .arg("-KILL")
            .arg("--")
            .arg(&pgid_arg)
            .status();
        let _ = std::process::Command::new("kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .status();
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .arg("/PID")
            .arg(pid.to_string())
            .arg("/T")
            .arg("/F")
            .status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_removes_csi_and_osc_sequences() {
        let s = "\x1b[32mok\x1b[0m \x1b]0;title\x07line\n";
        assert_eq!(strip_ansi_escapes(s), "ok line\n");
    }

    #[test]
    fn ring_buffer_caps_at_limit() {
        let mut buf = BoundedOutputBuffer::new(1024);
        let chunk = "a".repeat(1500);
        buf.push_str(&chunk);
        assert!(buf.is_truncated());
        assert_eq!(buf.len(), 1024);
    }
}
