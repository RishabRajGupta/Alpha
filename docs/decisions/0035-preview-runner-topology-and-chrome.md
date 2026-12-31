# ADR-0035: First-Party Live Preview, Sandboxed Code Runner, Backups Topology & Native Polish

- **Status:** Accepted
- **Date:** 2026-12-31
- **Scope:** `apps/alpha-desktop/` only (`crates/`, spec PDFs, and `TopBar.tsx` unchanged)

## Context
Alpha's desktop v1 Extension Manager (`ADR-0033`) deliberately restricts extensions to declarative themes, snippets, and keybindings with zero executable third-party JavaScript, Wasm, or child-process capabilities. Meanwhile, developers editing documentation, web assets, and local code inside Alpha benefit from an isolated HTML/Markdown/CSS preview, a constrained command runner, honest node-topology diagnostics for backups, and crisp native macOS pointer/keyboard ergonomics.

Putting these workflows into first-party Alpha desktop code keeps trust boundaries explicit, auditable, and strictly separated from untrusted extension manifests.

## Decisions

### 1. First-Party Sandboxed Live Preview (`LivePreviewPane.tsx`)
- Markdown (`.md`, `.mdx`), HTML (`.html`, `.htm`), and CSS (`.css`) files support a toggleable debounced (300 ms) split preview pane beside CodeMirror 6.
- Untrusted HTML and CSS render exclusively inside `<iframe sandbox="allow-scripts">` via `srcDoc`, omitting `allow-same-origin`, `allow-top-navigation`, `allow-popups`, and any Tauri IPC globals.
- The inner `srcDoc` embeds a restrictive `<meta http-equiv="Content-Security-Policy">` denying network access (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:;`) while keeping the outer Tauri window CSP in `tauri.conf.json` strictly `script-src 'self'`.
- FileViewer's earlier refusal of unsandboxed full-tab HTML (`FileViewer.tsx`) is superseded for HTML/CSS/Markdown by this isolated iframe boundary.

### 2. Constrained First-Party Code Runner (`src-tauri/src/runner/mod.rs`)
- Presets are a fixed compile-time allowlist (`rust-test` -> `cargo test`, `rust-run` -> `cargo run`, `node` -> `node <rel_file>`, `python` -> `python3 <rel_file>`). Arbitrary command strings and shell wrappers (`sh -c`, `cmd /C`) are rejected.
- Every `runner_*` Tauri command requires an unlocked vault (`require_session`).
- Target script paths and working directories are canonicalized and confined within the unlocked repository root; path traversal and escaping symlinks return structured `ALPHA-E-RUN-NNN` errors.
- Runs start only on explicit user action (button or `Mod+Shift+R`), enforce per-run timeouts, strip ANSI control sequences before emission, cap retained stdout/stderr in a 256 KiB ring buffer, terminate the full child process group/tree on `runner_cancel`, and clean up active runs on `repo_lock`.
- Logs, filenames, branch names, and stdout/stderr payloads are never written to application logs or telemetry.

### 3. Honest Backups Node Flow Matrix (`backup_topology_status` + `BackupFlowMatrix.tsx`)
- `backup_topology_status` reports only directly observable data: local `.alpha/` disk usage in bytes, verified snapshot/object/chunk counts, recorded replica targets/URLs, failure domains, and recorded verify/sync timestamps.
- Missing remote disk metrics or unverified/absent heartbeats are reported explicitly as `unknown` or `stale` and rendered as such rather than fabricated.
- Raw filenames, branch names, and key material are omitted from topology telemetry.

### 4. Native Feel & Window Chrome Polish
- Pointer press feedback uses immediate `:active` surface/transform compression and `user-select: none` on UI chrome/rails/headers without rubbery overshoots.
- Transitions target compositor properties (`transform`, `opacity`) rather than layout geometry (`width`, `height`, `margin`, `top`).
- Inactive window focus state applies subtle chrome dimming while keeping `:focus-visible` accessibility rings and `data-tauri-drag-region` clear of interactive buttons and inputs.
