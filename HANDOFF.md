# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):** 27 async Tauri commands via `spawn_blocking`, `React.lazy` chunks (main JS `1,861 kB -> 295 kB`), ref-buffered typing (`WorkspaceView.tsx`), ADR-0034.
- **Phase 2 (Design system):** Terminal theme tokens (`--term-*`), shared `Tabs`/`Menu`/`Modal`, `minWidth: 960`.
- **Phase 3 (Terminal):**
  - `src-tauri/src/terminal.rs`: `portable-pty` login shell in repo root, batched output (16ms/32KiB) with 256KiB unacked backpressure, vault-lock termination, 2 unit tests passing.
  - `TerminalPanel.tsx`: lazy-loaded `xterm.js` bottom panel (`Ctrl+\``), tabs, split pane, resize, search, copy/paste, `--term-*` theme sync, lock confirmation modal in `App.tsx`.

## Next
- **Phase 4:** Coding agent launchers (`claude`, `agy`, custom), first-run disclosure, fs watcher with dirty-buffer guard, agent diff view.
- **Phase 5:** PDF `devicePixelRatio` Retina sharpness, visible-page-only rendering, text selection, in-document find.
- **Phase 6:** Final pass & full `scripts/ci.sh desktop` verification across all screens.

## Known Issues
- Interactive PTY rendering in live WebView not tested headlessly.
