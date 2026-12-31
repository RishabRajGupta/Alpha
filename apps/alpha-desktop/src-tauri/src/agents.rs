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
        let mut extra_dirs: Vec<std::path::PathBuf> = vec![
            std::path::PathBuf::from("/opt/homebrew/bin"),
            std::path::PathBuf::from("/usr/local/bin"),
        ];
        if let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) {
            extra_dirs.push(home.join(".local/bin"));
            extra_dirs.push(home.join(".npm-global/bin"));
            extra_dirs.push(home.join(".cargo/bin"));
            extra_dirs.push(home.join(".volta/bin"));
        }
        for dir in extra_dirs {
            let candidate = dir.join(cmd);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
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

fn detect_agents_with_resolver<F>(
    custom: Vec<CustomAgentInput>,
    mut resolver: F,
) -> Vec<AgentStatusDto>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = Vec::new();
    let known_system_agents = [
        ("claude", "Claude Code", "claude"),
        ("agy", "Antigravity CLI", "agy"),
        ("codex", "Codex CLI", "codex"),
        ("gemini", "Gemini CLI", "gemini"),
        ("aider", "Aider", "aider"),
        ("goose", "Goose", "goose"),
        ("opencode", "OpenCode", "opencode"),
        ("cline", "Cline", "cline"),
        ("qwen", "Qwen Code", "qwen"),
        ("kiro-cli", "Kiro CLI", "kiro-cli"),
    ];

    for (id, name, cmd) in known_system_agents {
        if let Some(resolved) = resolver(cmd) {
            out.push(AgentStatusDto {
                id: id.to_string(),
                name: name.to_string(),
                command: cmd.to_string(),
                args: Vec::new(),
                installed: true,
                resolved_path: Some(resolved),
                install_hint: String::new(),
                builtin: false,
            });
        }
    }

    for entry in custom {
        let cmd = entry.command.trim().to_string();
        if cmd.is_empty() {
            continue;
        }
        let resolved = resolver(&cmd);
        let id = if entry.id.trim().is_empty() {
            format!("custom-{}", cmd)
        } else {
            entry.id
        };
        if out.iter().any(|existing| existing.id == id) {
            continue;
        }
        out.push(AgentStatusDto {
            id,
            name: if entry.name.trim().is_empty() {
                cmd.clone()
            } else {
                entry.name
            },
            installed: resolved.is_some(),
            resolved_path: resolved,
            install_hint:
                "Ensure this binary is installed and executable on your login shell PATH."
                    .to_string(),
            command: cmd,
            args: entry.args.unwrap_or_default(),
            builtin: false,
        });
    }

    out
}

pub fn detect_agents_list(custom: Vec<CustomAgentInput>) -> Vec<AgentStatusDto> {
    detect_agents_with_resolver(custom, resolve_command_on_path)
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
    fn detect_agents_excludes_uninstalled_presets() {
        let list = detect_agents_with_resolver(vec![], |_| None);
        assert!(list.is_empty(), "must not emit uninstalled preset entries");
    }

    #[test]
    fn detect_agents_returns_only_detected_system_agents_and_custom() {
        let list = detect_agents_with_resolver(
            vec![CustomAgentInput {
                id: "my-agent".into(),
                name: "My Custom".into(),
                command: "my-cli".into(),
                args: Some(vec!["--yolo".into()]),
            }],
            |cmd| match cmd {
                "claude" => Some("/opt/homebrew/bin/claude".into()),
                "codex" => Some("/usr/local/bin/codex".into()),
                "my-cli" => Some("/Users/dev/.local/bin/my-cli".into()),
                _ => None,
            },
        );
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|a| a.installed && !a.builtin));
        assert_eq!(list[0].id, "claude");
        assert_eq!(list[1].id, "codex");
        assert_eq!(list[2].id, "my-agent");
        assert_eq!(list[2].args, vec!["--yolo"]);
    }
}
