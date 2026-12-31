# Alpha Desktop Revamp Handoff

## Done
- **Phase 1 (Speed):**
  - Converted 27 synchronous `#[tauri::command]` handlers in `src-tauri/src/lib.rs` to `async fn` + `spawn_blocking`.
  - Split initial bundle via `React.lazy` in `App.tsx` and `WorkspaceView.tsx` (main JS chunk `1,861 kB -> 295 kB`).
  - Removed per-keystroke `setEditorText` and per-cursor `setCursorPos` React state updates in `WorkspaceView.tsx` (ref-buffered typing + direct cursor DOM update).
  - Added `docs/decisions/0034-desktop-revamp-architecture.md`.

## Next
- **Phase 2:** Design system / theme tokens / layout / motion polish audit (add terminal theme tokens, `Menu`/`Modal`/`Tabs` consolidation, verify 960x640..fullscreen resize & reduced motion).
- **Phase 3:** `xterm.js` + `portable-pty` bottom terminal panel (`Ctrl+\``), tabs, split, resize, search, copy/paste, batched output with backpressure, lock confirmation.
- **Phase 4:** Coding agent launchers (`claude`, `agy`, custom), first-run disclosure, fs watcher with dirty-buffer guard, agent diff view.
- **Phase 5:** PDF `devicePixelRatio` Retina sharpness, visible-page-only rendering, text selection, in-document find.
- **Phase 6:** Final pass & full `scripts/ci.sh desktop` check across all screens.

## Known Issues
- Interactive frame timing (typing/tab switch in live WebView) not measured headlessly; verified via bundle split sizes and React re-render elimination.
