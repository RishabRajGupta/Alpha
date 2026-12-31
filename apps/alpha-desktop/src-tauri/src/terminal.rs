use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::{ApiError, SessionVault, require_session};

const MAX_UNACKED_BYTES: usize = 256 * 1024;
const BATCH_MAX_BYTES: usize = 32 * 1024;
const BATCH_WINDOW: Duration = Duration::from_millis(16);

static NEXT_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionInfo {
    pub id: String,
    pub title: String,
    pub running: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct TerminalOutputEvent {
    session_id: String,
    bytes: Vec<u8>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct TerminalExitEvent {
    session_id: String,
    exit_code: Option<u32>,
}

struct TerminalSession {
    id: String,
    title: String,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    closed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    unacked_bytes: Arc<AtomicUsize>,
}

pub struct TerminalManager {
    sessions: Mutex<HashMap<String, TerminalSession>>,
}

impl Default for TerminalManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn list_sessions(&self) -> Result<Vec<TerminalSessionInfo>, ApiError> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
        let mut out = Vec::with_capacity(map.len());
        for s in map.values() {
            let still_running = if s.exited.load(Ordering::Acquire) {
                false
            } else if let Ok(mut ch) = s.child.lock() {
                match ch.try_wait() {
                    Ok(Some(_)) => {
                        s.exited.store(true, Ordering::Release);
                        false
                    }
                    Ok(None) => true,
                    Err(_) => false,
                }
            } else {
                false
            };
            out.push(TerminalSessionInfo {
                id: s.id.clone(),
                title: s.title.clone(),
                running: still_running,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn ack(&self, session_id: &str, bytes: usize) -> Result<(), ApiError> {
        let map = self
            .sessions
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
        if let Some(s) = map.get(session_id) {
            let _ = s
                .unacked_bytes
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(bytes))
                });
        }
        Ok(())
    }

    pub fn write(&self, session_id: &str, data: &[u8]) -> Result<(), ApiError> {
        let writer = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
            let s = map.get(session_id).ok_or_else(|| {
                ApiError::from_msg("ALPHA-E-TERM-002: terminal session not found")
            })?;
            Arc::clone(&s.writer)
        };
        let mut w = writer
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-003: terminal writer poisoned"))?;
        w.write_all(data)
            .and_then(|_| w.flush())
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-004: write failed: {e}")))
    }

    pub fn resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), ApiError> {
        let cols = cols.clamp(2, 500);
        let rows = rows.clamp(2, 200);
        let master = {
            let map = self
                .sessions
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
            let s = map.get(session_id).ok_or_else(|| {
                ApiError::from_msg("ALPHA-E-TERM-002: terminal session not found")
            })?;
            Arc::clone(&s.master)
        };
        let m = master
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-003: terminal master poisoned"))?;
        m.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-005: resize failed: {e}")))
    }

    pub fn close(&self, session_id: &str) -> Result<(), ApiError> {
        let removed = {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
            map.remove(session_id)
        };
        if let Some(s) = removed {
            terminate_session(s);
        }
        Ok(())
    }

    pub fn close_all(&self) -> Result<(), ApiError> {
        let drained: Vec<TerminalSession> = {
            let mut map = self
                .sessions
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
            map.drain().map(|(_, s)| s).collect()
        };
        for s in drained {
            terminate_session(s);
        }
        Ok(())
    }
}

fn terminate_session(s: TerminalSession) {
    s.closed.store(true, Ordering::Release);
    if let Ok(mut ch) = s.child.lock() {
        let _ = ch.kill();
        let _ = ch.wait();
    }
    s.exited.store(true, Ordering::Release);
}

fn default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| {
            if cfg!(target_os = "macos") {
                "/bin/zsh".to_string()
            } else {
                "/bin/sh".to_string()
            }
        })
    }
}

fn build_shell_command(
    cwd: &Path,
    command: Option<&str>,
    args: Option<&[String]>,
) -> CommandBuilder {
    let shell = default_shell();
    let mut cmd = CommandBuilder::new(&shell);
    cmd.cwd(cwd);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");

    if let Some(program) = command.map(str::trim).filter(|s| !s.is_empty()) {
        #[cfg(windows)]
        {
            cmd.arg("/C");
            cmd.arg(program);
            if let Some(extra) = args {
                for a in extra {
                    cmd.arg(a);
                }
            }
        }
        #[cfg(not(windows))]
        {
            // Run via login shell `-l -c` using positional argv so paths/args are never shell-interpolated.
            cmd.arg("-l");
            cmd.arg("-c");
            cmd.arg("exec \"$@\"");
            cmd.arg("alpha-term");
            cmd.arg(program);
            if let Some(extra) = args {
                for a in extra {
                    cmd.arg(a);
                }
            }
        }
    } else {
        #[cfg(not(windows))]
        {
            cmd.arg("-l");
        }
    }
    cmd
}

struct SpawnOptions<'a> {
    repo_path: &'a Path,
    cols: u16,
    rows: u16,
    title: Option<&'a str>,
    command: Option<&'a str>,
    args: Option<&'a [String]>,
}

struct ReaderLoopCtx {
    session_id: String,
    closed: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    unacked_bytes: Arc<AtomicUsize>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
}

fn spawn_session_with_emitter<F, E>(
    mgr: &TerminalManager,
    opts: SpawnOptions<'_>,
    emit_output: F,
    emit_exit: E,
) -> Result<TerminalSessionInfo, ApiError>
where
    F: Fn(String, Vec<u8>) + Send + 'static,
    E: Fn(String, Option<u32>) + Send + 'static,
{
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: opts.rows.clamp(2, 200),
            cols: opts.cols.clamp(2, 500),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-006: failed to open PTY: {e}")))?;

    let cmd = build_shell_command(opts.repo_path, opts.command, opts.args);
    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-007: failed to spawn shell: {e}")))?;
    drop(pair.slave);

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-008: reader failed: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-008: writer failed: {e}")))?;

    let seq = NEXT_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let session_id = format!("term-{seq}");
    let shell_name = Path::new(&default_shell())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shell")
        .to_string();
    let display_title = opts
        .title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&shell_name)
        .to_string();

    let closed = Arc::new(AtomicBool::new(false));
    let exited = Arc::new(AtomicBool::new(false));
    let unacked_bytes = Arc::new(AtomicUsize::new(0));
    let child_arc = Arc::new(Mutex::new(child));

    {
        let mut map = mgr
            .sessions
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-TERM-001: terminal manager poisoned"))?;
        map.insert(
            session_id.clone(),
            TerminalSession {
                id: session_id.clone(),
                title: display_title.clone(),
                master: Arc::new(Mutex::new(pair.master)),
                writer: Arc::new(Mutex::new(writer)),
                child: Arc::clone(&child_arc),
                closed: Arc::clone(&closed),
                exited: Arc::clone(&exited),
                unacked_bytes: Arc::clone(&unacked_bytes),
            },
        );
    }

    let ctx = ReaderLoopCtx {
        session_id: session_id.clone(),
        closed,
        exited,
        unacked_bytes,
        child: child_arc,
    };

    std::thread::spawn(move || {
        read_loop_batched(ctx, reader, emit_output, emit_exit);
    });

    Ok(TerminalSessionInfo {
        id: session_id,
        title: display_title,
        running: true,
    })
}

fn read_loop_batched<R, F, E>(ctx: ReaderLoopCtx, mut reader: R, emit_output: F, emit_exit: E)
where
    R: Read,
    F: Fn(String, Vec<u8>),
    E: Fn(String, Option<u32>),
{
    let ReaderLoopCtx {
        session_id,
        closed,
        exited,
        unacked_bytes,
        child,
    } = ctx;
    let mut buf = [0u8; 16 * 1024];
    let mut pending: Vec<u8> = Vec::with_capacity(BATCH_MAX_BYTES);
    let mut last_flush = Instant::now();

    loop {
        if closed.load(Ordering::Acquire) {
            break;
        }
        // Apply backpressure when UI has >= 256 KiB unacknowledged output
        while unacked_bytes.load(Ordering::Acquire) >= MAX_UNACKED_BYTES {
            if closed.load(Ordering::Acquire) {
                break;
            }
            if !pending.is_empty() {
                let chunk = std::mem::take(&mut pending);
                unacked_bytes.fetch_add(chunk.len(), Ordering::AcqRel);
                emit_output(session_id.clone(), chunk);
                last_flush = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if closed.load(Ordering::Acquire) {
            break;
        }

        match reader.read(&mut buf) {
            Ok(0) => {
                if !pending.is_empty() {
                    let chunk = std::mem::take(&mut pending);
                    unacked_bytes.fetch_add(chunk.len(), Ordering::AcqRel);
                    emit_output(session_id.clone(), chunk);
                }
                break;
            }
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                if pending.len() >= BATCH_MAX_BYTES || last_flush.elapsed() >= BATCH_WINDOW {
                    let chunk = std::mem::take(&mut pending);
                    unacked_bytes.fetch_add(chunk.len(), Ordering::AcqRel);
                    emit_output(session_id.clone(), chunk);
                    last_flush = Instant::now();
                }
            }
            Err(_) => {
                if !pending.is_empty() {
                    let chunk = std::mem::take(&mut pending);
                    unacked_bytes.fetch_add(chunk.len(), Ordering::AcqRel);
                    emit_output(session_id.clone(), chunk);
                }
                break;
            }
        }
    }

    let exit_code = child
        .lock()
        .ok()
        .and_then(|mut ch| ch.try_wait().ok().flatten().map(|s| s.exit_code()));
    exited.store(true, Ordering::Release);
    if !closed.load(Ordering::Acquire) {
        emit_exit(session_id, exit_code);
    }
}

fn require_repo_path(app: &AppHandle) -> Result<PathBuf, ApiError> {
    let state = app.state::<Mutex<SessionVault>>();
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    Ok(require_session(&mut vault)?.repo_path.clone())
}

#[tauri::command]
pub async fn terminal_create(
    app: AppHandle,
    cols: u16,
    rows: u16,
    title: Option<String>,
    command: Option<String>,
    args: Option<Vec<String>>,
) -> Result<TerminalSessionInfo, ApiError> {
    let repo_path = require_repo_path(&app)?;
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mgr = app_clone.state::<TerminalManager>();
        let app_out = app_clone.clone();
        let app_exit = app_clone.clone();
        spawn_session_with_emitter(
            &mgr,
            SpawnOptions {
                repo_path: &repo_path,
                cols,
                rows,
                title: title.as_deref(),
                command: command.as_deref(),
                args: args.as_deref(),
            },
            move |session_id, bytes| {
                let _ = app_out.emit(
                    "alpha://terminal-output",
                    TerminalOutputEvent { session_id, bytes },
                );
            },
            move |session_id, exit_code| {
                let _ = app_exit.emit(
                    "alpha://terminal-exit",
                    TerminalExitEvent {
                        session_id,
                        exit_code,
                    },
                );
            },
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-009: {e}")))?
}

#[tauri::command]
pub async fn terminal_write(
    app: AppHandle,
    session_id: String,
    data: Vec<u8>,
) -> Result<(), ApiError> {
    let _ = require_repo_path(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mgr = app.state::<TerminalManager>();
        mgr.write(&session_id, &data)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-009: {e}")))?
}

#[tauri::command]
pub async fn terminal_resize(
    app: AppHandle,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), ApiError> {
    let _ = require_repo_path(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mgr = app.state::<TerminalManager>();
        mgr.resize(&session_id, cols, rows)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-009: {e}")))?
}

#[tauri::command]
pub async fn terminal_ack(
    app: AppHandle,
    session_id: String,
    bytes: usize,
) -> Result<(), ApiError> {
    let mgr = app.state::<TerminalManager>();
    mgr.ack(&session_id, bytes)
}

#[tauri::command]
pub async fn terminal_close(app: AppHandle, session_id: String) -> Result<(), ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mgr = app.state::<TerminalManager>();
        mgr.close(&session_id)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-009: {e}")))?
}

#[tauri::command]
pub async fn terminal_list_running(app: AppHandle) -> Result<Vec<TerminalSessionInfo>, ApiError> {
    let mgr = app.state::<TerminalManager>();
    mgr.list_sessions()
}

#[tauri::command]
pub async fn terminal_close_all(app: AppHandle) -> Result<(), ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let mgr = app.state::<TerminalManager>();
        mgr.close_all()
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-TERM-009: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_manager_ack_and_empty_list() {
        let mgr = TerminalManager::new();
        let list = mgr.list_sessions().expect("list");
        assert!(list.is_empty());
        assert!(mgr.ack("missing", 128).is_ok());
        assert!(mgr.write("missing", b"hi").is_err());
        assert!(mgr.close_all().is_ok());
    }

    #[test]
    fn shell_command_uses_login_shell_without_interpolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cmd = build_shell_command(
            dir.path(),
            Some("claude"),
            Some(&["--flag".to_string(), "file with spaces.rs".to_string()]),
        );
        let argv = cmd.get_argv();
        assert!(!argv.is_empty());
        #[cfg(not(windows))]
        {
            let joined: Vec<String> = argv
                .iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
            assert!(joined.contains(&"-l".to_string()));
            assert!(joined.contains(&"exec \"$@\"".to_string()));
            assert!(joined.contains(&"claude".to_string()));
            assert!(joined.contains(&"file with spaces.rs".to_string()));
        }
    }
}
