use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use notify::{Event, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};

use crate::{ApiError, REPO_DIR_NAME};

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CustomAgentInput {
    pub id: String,
    pub name: String,
    pub command: String,
    pub args: Option<Vec<String>>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatusDto {
    pub id: String,
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub installed: bool,
    pub resolved_path: Option<String>,
    pub install_hint: String,
    pub builtin: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct RepoFsChangedEvent {
    ticks: u64,
}

fn is_valid_binary_name(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    !trimmed.is_empty()
        && !trimmed.contains('\0')
        && !trimmed
            .chars()
            .any(|c| c.is_whitespace() || ";|&$`><*?()[]{}".contains(c))
}

fn resolve_command_on_path(cmd: &str) -> Option<String> {
    if !is_valid_binary_name(cmd) {
        return None;
    }
    #[cfg(windows)]
    {
        let out = Command::new("where").arg(cmd).output().ok()?;
        if !out.status.success() {
            return None;
        }
        let first = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()?
            .trim()
            .to_string();
        if first.is_empty() { None } else { Some(first) }
    }
    #[cfg(not(windows))]
    {
        // Fast direct PATH + common Homebrew/user bin lookup first
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join(cmd);
                if candidate.is_file() {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
        let shell = std::env::var("SHELL").unwrap_or_else(|_| {
            if cfg!(target_os = "macos") {
                "/bin/zsh".to_string()
            } else {
                "/bin/sh".to_string()
            }
        });
        let out = Command::new(&shell)
            .arg("-l")
            .arg("-c")
            .arg("command -v \"$1\"")
            .arg("alpha-detect")
            .arg(cmd)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if resolved.is_empty() {
            None
        } else {
            Some(resolved)
        }
    }
}

pub fn detect_agents_list(custom: Vec<CustomAgentInput>) -> Vec<AgentStatusDto> {
    let mut out = Vec::new();
    let builtins = [
        (
            "claude",
            "Claude Code",
            "claude",
            "Install with: npm install -g @anthropic-ai/claude-code (or brew install --cask claude-code). Sign in by running `claude`.",
        ),
        (
            "agy",
            "Antigravity CLI",
            "agy",
            "Install the `agy` command-line tool from Antigravity settings, then sign in inside the CLI.",
        ),
    ];

    for (id, name, cmd, hint) in builtins {
        let resolved = resolve_command_on_path(cmd);
        out.push(AgentStatusDto {
            id: id.to_string(),
            name: name.to_string(),
            command: cmd.to_string(),
            args: Vec::new(),
            installed: resolved.is_some(),
            resolved_path: resolved,
            install_hint: hint.to_string(),
            builtin: true,
        });
    }

    for entry in custom {
        let cmd = entry.command.trim().to_string();
        if cmd.is_empty() {
            continue;
        }
        let resolved = resolve_command_on_path(&cmd);
        out.push(AgentStatusDto {
            id: entry.id,
            name: entry.name,
            command: cmd,
            args: entry.args.unwrap_or_default(),
            installed: resolved.is_some(),
            resolved_path: resolved,
            install_hint:
                "Ensure this binary is installed and executable on your login shell PATH."
                    .to_string(),
            builtin: false,
        });
    }

    out
}

pub fn should_ignore_watch_path(root: &Path, path: &Path) -> bool {
    let rel = path.strip_prefix(root).unwrap_or(path);
    for comp in rel.components() {
        let name = comp.as_os_str().to_string_lossy();
        if name == REPO_DIR_NAME
            || name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == "dist"
            || name == ".DS_Store"
            || name == "Icon\r"
        {
            return true;
        }
    }
    false
}

struct ActiveWatcher {
    _watcher: notify::RecommendedWatcher,
    stop: Arc<AtomicBool>,
    root: PathBuf,
}

pub struct RepoWatcherState {
    inner: Mutex<Option<ActiveWatcher>>,
}

impl Default for RepoWatcherState {
    fn default() -> Self {
        Self::new()
    }
}

impl RepoWatcherState {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(active) = guard.take()
        {
            active.stop.store(true, Ordering::Release);
        }
    }

    pub fn watch(&self, app: &AppHandle, repo_path: &Path) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        if let Some(ref current) = *guard
            && current.root == repo_path
        {
            return;
        }
        if let Some(prev) = guard.take() {
            prev.stop.store(true, Ordering::Release);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let dirty = Arc::new(AtomicBool::new(false));
        let root_for_cb = repo_path.to_path_buf();
        let dirty_cb = Arc::clone(&dirty);

        let Ok(mut watcher) = notify::recommended_watcher(move |res: notify::Result<Event>| {
            let Ok(ev) = res else { return };
            if ev
                .paths
                .iter()
                .any(|p| !should_ignore_watch_path(&root_for_cb, p))
            {
                dirty_cb.store(true, Ordering::Release);
            }
        }) else {
            return;
        };

        if watcher.watch(repo_path, RecursiveMode::Recursive).is_err() {
            return;
        }

        let stop_bg = Arc::clone(&stop);
        let dirty_bg = Arc::clone(&dirty);
        let app_bg = app.clone();
        std::thread::spawn(move || {
            let mut ticks: u64 = 0;
            let mut last_emit = Instant::now();
            while !stop_bg.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(250));
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                if dirty_bg.swap(false, Ordering::AcqRel)
                    && last_emit.elapsed() >= Duration::from_millis(250)
                {
                    ticks = ticks.wrapping_add(1);
                    last_emit = Instant::now();
                    let _ = app_bg.emit("alpha://repo-fs-changed", RepoFsChangedEvent { ticks });
                }
            }
        });

        *guard = Some(ActiveWatcher {
            _watcher: watcher,
            stop,
            root: repo_path.to_path_buf(),
        });
    }
}

#[tauri::command]
pub async fn agents_detect(
    custom_commands: Option<Vec<CustomAgentInput>>,
) -> Result<Vec<AgentStatusDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        detect_agents_list(custom_commands.unwrap_or_default())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_validation_rejects_shell_metacharacters() {
        assert!(is_valid_binary_name("claude"));
        assert!(is_valid_binary_name("agy"));
        assert!(is_valid_binary_name("/opt/homebrew/bin/claude"));
        assert!(!is_valid_binary_name("claude; rm -rf /"));
        assert!(!is_valid_binary_name("foo bar"));
        assert!(!is_valid_binary_name("$(whoami)"));
    }

    #[test]
    fn watch_filter_ignores_internal_and_finder_icon_files() {
        let root = Path::new("/tmp/repo");
        assert!(should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/.alpha/meta.db")
        ));
        assert!(should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/.git/index")
        ));
        assert!(should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/Icon\r")
        ));
        assert!(should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/.DS_Store")
        ));
        assert!(should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/target/debug/x")
        ));
        assert!(!should_ignore_watch_path(
            root,
            Path::new("/tmp/repo/src/lib.rs")
        ));
    }

    #[test]
    fn detect_agents_includes_builtins_with_hints() {
        let list = detect_agents_list(vec![]);
        assert!(
            list.iter()
                .any(|a| a.id == "claude" && a.builtin && !a.install_hint.is_empty())
        );
        assert!(
            list.iter()
                .any(|a| a.id == "agy" && a.builtin && !a.install_hint.is_empty())
        );
    }
}
