# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):** 27 async Tauri commands via `spawn_blocking`, `React.lazy` chunks (main JS `1,861 kB -> 306 kB`), ref-buffered typing, ADR-0034.
- **Phase 2 (Design system):** Terminal tokens (`--term-*`), shared `Tabs`/`Menu`/`Modal`, `minWidth: 960`.
- **Phase 3 (Terminal):** `portable-pty` login shell + `xterm.js` bottom panel (`Ctrl+\``), tabs, split, resize, search, copy/paste, backpressure, lock confirmation.
- **Phase 4 (Agents):**
  - `src-tauri/src/agents.rs`: `agents_detect` (`claude`, `agy`, custom Settings commands, install hints, never auto-installs or stores keys) + `notify` debounced FS watcher (`RepoWatcherState`), 3 unit tests passing.
  - `TopBar` Agents menu, Command Palette entries, first-run disclosure modal, dirty-buffer Compare/Keep/Reload guard on external edits, and Alpha VCS Working Diff modal.

## Next
- **Phase 5:** PDF `devicePixelRatio` Retina sharpness, visible-page-only rendering, text selection layer, in-document find (`pdfjs-dist`).
- **Phase 6:** Final polish audit & full `scripts/ci.sh desktop` verification across all screens.

## Known Issues
- Live WebView PTY/FSEvents interaction not tested headlessly.
