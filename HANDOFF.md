# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):** 27 async Tauri commands (`spawn_blocking`), `React.lazy` chunks (main JS `1,861 kB -> 306 kB`), ref-buffered typing, ADR-0034.
- **Phase 2 (Design system):** Terminal tokens (`--term-*`), shared `Tabs`/`Menu`/`Modal`, `minWidth: 960`.
- **Phase 3 (Terminal):** `terminalMode` defaults to macOS/system default Terminal (`terminal_open_system` via `open -a Terminal`, zero shell interpolation), with built-in `portable-pty` + `xterm.js` fixed (`8ms` channel flush so interactive prompts never stall) + `System Terminal ↗` switcher.
- **Phase 4 (Agents):** `agents_detect` auto-scans PATH & user bin dirs (only detected CLIs + custom Settings commands, no uninstalled presets), slide-over `AgentsDrawer` (matching `History`, no z-index clipping) with **Agents** (launch + running sessions) and **Review** (VS Code–style `+`/`-` working diff hunks, `Open`, quick Commit) tabs, first-run disclosure, `notify` debounced FS watcher, and dirty-buffer guard.
- **Phase 5 (PDF):** Retina `devicePixelRatio` backing scale + CSS pixel dimensions, `TextLayer` selection, in-document Find (`⌘F`), visible pages only, vector annotations + undo/redo preserved.
- **Phase 6 (Features & Screens):** CodeMirror `contentAttributes` autocorrect/spellcheck off, continuous `⌘1..⌘6` shortcuts, repo project deletion & self-leave controls (`projects_remove`, `repo_leave_and_remove`), `LivePreviewPane` (`Mod+Shift+V`), confined `runner` + `OutputPanel` (`Mod+Shift+R`), Backups `BackupFlowMatrix` toggle (`backup_topology_status`), native chrome/press polish (`ADR-0035`), and full CI passing.

## Next
- Hand-verify live macOS WebView visuals (`960x640`, `1240x820`, full screen, light & dark), PTY shell output under heavy stream, and Finder gray α folder icon.

## Known Issues
- Live WebView frame timing and Retina canvas pixel sharpness not measured headlessly.
