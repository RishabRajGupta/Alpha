use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::process::Command::new("kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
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

fn spawn_stream_reader<R, F>(
    run_id: String,
    stream_name: &'static str,
    mut reader: R,
    shared_buf: Arc<Mutex<BoundedOutputBuffer>>,
    on_output: Arc<F>,
) -> std::thread::JoinHandle<()>
where
    R: Read + Send + 'static,
    F: Fn(RunnerOutputEvent) + Send + Sync + 'static,
{
    std::thread::spawn(move || {
        let mut raw = [0u8; 4096];
        loop {
            match reader.read(&mut raw) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let lossy = String::from_utf8_lossy(&raw[..n]);
                    let clean = strip_ansi_escapes(&lossy);
                    if clean.is_empty() {
                        continue;
                    }
                    let truncated = if let Ok(mut guard) = shared_buf.lock() {
                        guard.push_str(&clean);
                        guard.is_truncated()
                    } else {
                        false
                    };
                    on_output(RunnerOutputEvent {
                        run_id: run_id.clone(),
                        stream: stream_name.to_string(),
                        text: clean,
                        truncated,
                    });
                }
            }
        }
    })
}

/// Spawns `resolved` with argv-only execution, isolated process group, timeout, cancellation,
/// ANSI stripping, and a 256 KiB bounded output ring buffer.
pub fn spawn_resolved_run<F, E>(
    mgr: &RunnerManager,
    run_id: String,
    resolved: ResolvedCommand,
    timeout: Duration,
    on_output: F,
    on_exit: E,
) -> Result<
    (
        u32,
        Arc<AtomicBool>,
        std::thread::JoinHandle<RunnerExitEvent>,
    ),
    ApiError,
>
where
    F: Fn(RunnerOutputEvent) + Send + Sync + 'static,
    E: Fn(RunnerExitEvent) + Send + Sync + 'static,
{
    let mut cmd = std::process::Command::new(&resolved.program);
    cmd.args(&resolved.args)
        .current_dir(&resolved.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::from_msg(format!(
                "ALPHA-E-RUN-004: toolchain `{}` was not found on PATH",
                resolved.program
            ))
        } else {
            ApiError::from_msg(format!(
                "ALPHA-E-RUN-004: failed to launch `{}`: {e}",
                resolved.program
            ))
        }
    })?;

    let pid = child.id();
    let cancelled = Arc::new(AtomicBool::new(false));
    mgr.register(
        &run_id,
        ActiveRunHandle {
            cancelled: Arc::clone(&cancelled),
            pid: Some(pid),
        },
    )?;

    let shared_buf = Arc::new(Mutex::new(BoundedOutputBuffer::new(
        RUNNER_BUFFER_CAP_BYTES,
    )));
    let out_cb = Arc::new(on_output);
    let stdout_handle = child.stdout.take().map(|out| {
        spawn_stream_reader(
            run_id.clone(),
            "stdout",
            out,
            Arc::clone(&shared_buf),
            Arc::clone(&out_cb),
        )
    });
    let stderr_handle = child.stderr.take().map(|err| {
        spawn_stream_reader(
            run_id.clone(),
            "stderr",
            err,
            Arc::clone(&shared_buf),
            Arc::clone(&out_cb),
        )
    });

    let cancel_bg = Arc::clone(&cancelled);
    let started = Instant::now();
    let join = std::thread::spawn(move || {
        let mut exit_code: Option<i32> = None;
        let mut timed_out = false;
        let status_label: String;

        loop {
            if cancel_bg.load(Ordering::Acquire) {
                kill_process_tree(pid);
                let _ = child.wait();
                status_label = "cancelled".to_string();
                break;
            }
            if started.elapsed() >= timeout {
                timed_out = true;
                cancel_bg.store(true, Ordering::Release);
                kill_process_tree(pid);
                let _ = child.wait();
                status_label = "timed_out".to_string();
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code();
                    status_label = if status.success() {
                        "completed".to_string()
                    } else {
                        "failed".to_string()
                    };
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => {
                    status_label = "failed".to_string();
                    break;
                }
            }
        }

        if let Some(h) = stdout_handle {
            let _ = h.join();
        }
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let truncated = shared_buf.lock().map(|g| g.is_truncated()).unwrap_or(false);
        let _ = timed_out;
        let ev = RunnerExitEvent {
            run_id,
            status: status_label,
            exit_code,
            elapsed_ms,
            truncated,
        };
        on_exit(ev.clone());
        ev
    });

    Ok((pid, cancelled, join))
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

    #[test]
    fn resolve_confined_target_rejects_traversal_absolute_alpha_and_symlinks() {
        let root = tempfile::tempdir().expect("root");
        let outside = tempfile::tempdir().expect("outside");
        std::fs::create_dir_all(root.path().join(".alpha")).expect("alpha");
        std::fs::write(root.path().join(".alpha/secret"), b"x").expect("secret");
        std::fs::write(root.path().join("app.js"), b"console.log(1)").expect("app");
        std::fs::write(outside.path().join("evil.js"), b"console.log(2)").expect("evil");

        assert!(resolve_confined_target(root.path(), "app.js").is_ok());
        assert_eq!(
            resolve_confined_target(root.path(), "")
                .expect_err("empty")
                .code,
            "ALPHA-E-RUN-002"
        );
        assert_eq!(
            resolve_confined_target(root.path(), "../evil.js")
                .expect_err("traversal")
                .code,
            "ALPHA-E-RUN-003"
        );
        assert_eq!(
            resolve_confined_target(root.path(), "/etc/passwd")
                .expect_err("abs")
                .code,
            "ALPHA-E-RUN-003"
        );
        assert_eq!(
            resolve_confined_target(root.path(), ".alpha/secret")
                .expect_err("alpha")
                .code,
            "ALPHA-E-RUN-003"
        );

        #[cfg(unix)]
        {
            let link = root.path().join("escape.js");
            std::os::unix::fs::symlink(outside.path().join("evil.js"), &link).expect("symlink");
            assert_eq!(
                resolve_confined_target(root.path(), "escape.js")
                    .expect_err("symlink")
                    .code,
                "ALPHA-E-RUN-003"
            );
        }
    }

    #[test]
    fn resolve_preset_command_uses_argv_without_shell() {
        let root = tempfile::tempdir().expect("root");
        std::fs::write(root.path().join("script.py"), b"print('hi')").expect("py");
        let cmd = resolve_preset_command(RunnerPresetId::Python, root.path(), Some("script.py"))
            .expect("resolve");
        assert_eq!(cmd.program, "python3");
        assert_eq!(cmd.args, vec!["script.py".to_string()]);

        let cargo_cmd =
            resolve_preset_command(RunnerPresetId::RustTest, root.path(), None).expect("cargo");
        assert_eq!(cargo_cmd.program, "cargo");
        assert_eq!(cargo_cmd.args, vec!["test".to_string()]);
    }

    #[test]
    fn execute_command_enforces_timeout_cancellation_and_output_cap() {
        let root = tempfile::tempdir().expect("root");
        let mgr = RunnerManager::new();

        // 1. Timeout enforcement
        let sleep_cmd = ResolvedCommand {
            program: "/bin/sleep".to_string(),
            args: vec!["5".to_string()],
            cwd: root.path().to_path_buf(),
        };
        let run_id = "test-timeout".to_string();
        let (_pid, _flag, join) = spawn_resolved_run(
            &mgr,
            run_id,
            sleep_cmd,
            Duration::from_millis(120),
            |_| {},
            |_| {},
        )
        .expect("spawn sleep");
        let ev = join.join().expect("join timeout");
        assert_eq!(ev.status, "timed_out");

        // 2. Explicit cancellation enforcement
        let sleep_cmd2 = ResolvedCommand {
            program: "/bin/sleep".to_string(),
            args: vec!["5".to_string()],
            cwd: root.path().to_path_buf(),
        };
        let cancel_id = "test-cancel".to_string();
        let (_pid2, _flag2, join2) = spawn_resolved_run(
            &mgr,
            cancel_id.clone(),
            sleep_cmd2,
            Duration::from_secs(10),
            |_| {},
            |_| {},
        )
        .expect("spawn cancel");
        assert!(mgr.cancel(&cancel_id).expect("cancel"));
        let ev2 = join2.join().expect("join cancel");
        assert_eq!(ev2.status, "cancelled");

        // 3. Bounded ring buffer cap
        let mut ring = BoundedOutputBuffer::new(RUNNER_BUFFER_CAP_BYTES);
        let big = "x".repeat(RUNNER_BUFFER_CAP_BYTES + 4096);
        ring.push_str(&big);
        assert!(ring.is_truncated());
        assert_eq!(ring.len(), RUNNER_BUFFER_CAP_BYTES);
    }
}
