# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):** 27 async Tauri commands via `spawn_blocking`, `React.lazy` chunks (main JS `1,861 kB -> 295 kB`), ref-buffered typing (`WorkspaceView.tsx`), ADR-0034.
- **Phase 2 (Design system, themes, layout, motion):**
  - Added `--term-*` theme tokens for dark/light/midnight in `src/styles/tokens.css`.
  - Added shared `Tabs`, `Menu`, `Modal` in `src/components/ui/` alongside `Button`, `Input`, `Switch`, `Panel`, `Toolbar`, `EmptyState`, `Tooltip`.
  - Set `minWidth: 960, minHeight: 640` in `tauri.conf.json`; 120–200ms transform/opacity transitions honoring `prefers-reduced-motion`.

## Next
- **Phase 3:** `xterm.js` + `portable-pty` bottom terminal panel (`Ctrl+\``), tabs, split, resize, search, copy/paste, batched output with backpressure, lock confirmation.
- **Phase 4:** Coding agent launchers (`claude`, `agy`, custom), first-run disclosure, fs watcher with dirty-buffer guard, agent diff view.
- **Phase 5:** PDF `devicePixelRatio` Retina sharpness, visible-page-only rendering, text selection, in-document find.
- **Phase 6:** Final pass & full `scripts/ci.sh desktop` verification across all screens.

## Known Issues
- Live WebView frame timing not measured headlessly.
