# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):** 27 async Tauri commands via `spawn_blocking`, `React.lazy` chunks (main JS `1,861 kB -> 306 kB`), ref-buffered typing, ADR-0034.
- **Phase 2 (Design system):** Terminal tokens (`--term-*`), shared `Tabs`/`Menu`/`Modal`, `minWidth: 960`.
- **Phase 3 (Terminal):** `portable-pty` login shell + `xterm.js` bottom panel (`Ctrl+\``), tabs, split, resize, search, copy/paste, backpressure, lock confirmation.
- **Phase 4 (Agents):** `agents_detect` (`claude`, `agy`, custom Settings commands), first-run disclosure, `notify` debounced FS watcher, dirty-buffer Compare/Keep/Reload guard, Alpha VCS Working Diff modal.
- **Phase 5 (PDF):** Retina `devicePixelRatio` backing scale + CSS pixel dimensions in `FileViewer.tsx`, `pdfjsLib.TextLayer` text selection, in-document Find (`⌘F`) with match highlighting and page navigation, visible-pages-only rendering, vector annotations + undo/redo preserved.

## Next
- **Phase 6:** Final polish check (number rail shortcuts spacing, autocorrect on CodeMirror/remaining inputs) and full `scripts/ci.sh desktop` verification.

## Known Issues
- Live WebView Retina canvas rendering not visually verified headlessly.
