# ADR-0034: Alpha Desktop Revamp Architecture

- **Status:** Accepted
- **Date:** 2026-12-31
- **Scope:** `apps/alpha-desktop/` only (`crates/` unchanged)

## Context
The desktop frontend bundled all heavy modules (CodeMirror, PDF.js, Code Map, Settings) eagerly (~1.86 MB main chunk), called 27 synchronous `#[tauri::command]` functions on the UI thread, and updated React state on every keystroke and cursor movement. The revamp also adds an integrated terminal and external coding-agent launchers while preserving Alpha's privacy and zero-knowledge invariants.

## Decisions
1. **Main-thread responsiveness:** All disk, crypto, and network `#[tauri::command]` functions run `async` via `tauri::async_runtime::spawn_blocking`. Heavy views and viewers (`WorkspaceView`, `FileViewer`, `DependenciesView`, `SettingsPage`, `GovernanceAuditView`, `InboxGrantsView`, `ReplicasSyncView`, `ExtensionsView`, and the terminal pane) are lazy-loaded via `React.lazy`. Typing and cursor updates use refs and `EditorBufferManager` without triggering parent React tree re-renders per keystroke.
2. **Built-in terminal trust boundary:** Embedded PTY sessions (`portable-pty` + `xterm.js`) run the user's login shell in the active repository root. Only explicit user UI actions may spawn, resize, or write to a terminal; extensions have zero terminal access. Output streams are bounded/batched to prevent UI stalls. Locking the vault closes all active terminal sessions (confirming if child processes are running). Never log terminal bytes, filenames, or queries.
3. **Coding agent integration:** Launchers (`claude`, `agy`, and user-configured commands) open in a normal user terminal tab only after detecting binary availability on PATH and displaying first-run disclosure that the external agent can read/modify the repository and send code to its provider. Alpha never auto-installs CLIs and never stores provider API keys. External file edits are detected via filesystem watching and merged safely into Alpha's working tree without overwriting dirty editor buffers.
4. **PDF sharpness & vector annotations:** Canvas backing stores scale by `window.devicePixelRatio` while CSS dimensions stay at logical viewport points, rendering visible pages only with unrotated page-coordinate vector annotations (`pdfjs-dist`).
