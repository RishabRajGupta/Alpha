# Alpha Build Progress

See `docs/decisions/0032-phase-numbering-map.md` (`ADR-0032`) for the phase numbering map between `P0`–`P3` and Foundation `F1`–`F3`.

## Historical MVP Milestones (`P0`–`P3`)
- **`P0-1`..`P0-9` (`v0.1.0-phase0`):** **MET** — Workspace guardrails, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM (`cbindgen`), and Phase 0 canary.
- **`P1-1`..`P1-5` (`v0.2.0-phase1`):** **MET** — `alpha-vcs`, `alpha-refs`, `alpha-store`, `alpha-cli` (`alpha`), and Phase 1 `alpha-ffi`/`wasm32` + `proptest` + canary gate.
- **`P2-1`..`P2-5` (`v0.3.0-phase2`):** **MET** — `alpha-proto` (`/alpha/sync/1`), `alpha-mls` Delivery Service (`ADR-0021`), `alpha-node`, `alpha-authority`, `alpha-net`, Phase 2 CLI (`network`, `storage`, `push`, `pull`, `sync`), and `alpha-ffi` sync bindings.
- **`P3-1`..`P3-3` + `alpha-server` + `alpha-desktop`:** **MET (MVP)** — `alpha-collab` (`contribute`, `inbox`, `grant`), `alpha-gov` (`cr`, `audit`), `alpha-server` HTTP/2 relay, and `apps/alpha-desktop` (Tauri v2 + React).

## Foundation Completion — Honest Status (Met vs. Open)

### Phase F1 — Verification Foundation and Cleanup — MET
- **`F1-0` Characterization Tests:** **MET** — Golden CLI transcripts (`tests/golden/*.json`, `crates/alpha-cli/tests/golden.rs`) and desktop `*_inner` smoke tests (`f1_0_desktop_inner_smoke`).
- **`F1-1` Records & ADRs:** **MET** — `ADR-0029` (transport/relays), `ADR-0030` (SQLite `meta.db`), `ADR-0031` (pinned pre-release deps), `ADR-0032` (phase numbering map), honest `PROGRESS.md`, and `CLAUDE.md` ↔ `scripts/ci.sh` core-crate parity check.
- **`F1-2` Transport Hardening (`alpha-net`):** **MET** — `Transport` trait, removal of `n0`/default relay, ALPN `alpha/sync/1`, `NodeCert` handshake enforcement, `alpha network relay add|list|remove`.
- **`F1-3` Deterministic Simulator (`alpha-sim`):** **MET** — Virtual `Clock`/`Rng`, single-threaded event queue, network & disk fault injection, seed replay (`--seed <N>`).
- **`F1-4` Fuzzing (`fuzz/`):** **MET** — 11 fuzz targets for untrusted decoders + `scripts/check-fuzz-targets.sh` CI gate.
- **`F1-5` Chaos Scaffolding:** **MET** — 8 v1.1 §12.2 chaos scenario skeletons (`#[ignore]` until F3).
- **`F1-6` Panic/Unwrap Cleanup:** **MET** — Removed `expect`/`panic!` in `alpha-crypto/src/identity.rs` and `alpha-cli/src/main.rs` + `scripts/check-no-panics.sh` CI gate.
- **`F1-7` Dependency Governance:** **MET** — `deny.toml` pins + ADR links, duplicate-version/license/`cargo audit` + CycloneDX SBOM (`scripts/generate-sbom.sh`).
- **`F1-8` Benchmark Baseline:** **MET** — Criterion baselines in `docs/benchmarks/f1-baseline.md`.

### Phase F2 — Real Authority Cluster and SQLite Storage — MET
- **`F2-1` Authority Split (`alpha-authority`, `alpha-authority-node`):** **MET** — Pure deterministic `no_std`/`wasm32` state machine + `openraft`/SQLite WAL `AuthorityNode` with `NodeCert` handshake, membership lifecycle, solo standby takeover, and 3-node cluster tests.
- **`F2-2` Independent Signers:** **MET** — `AuthoritySigner` / `LocalAuthoritySigner` per-node signing and distinct-roster quorum enforcement.
- **`F2-3` Anti-Rollback & Cross-Check:** **MET** — `AntiRollbackState` + `cross_check_authority_heads` detecting rollback, withholding gaps, and head disagreements.
- **`F2-4` SQLite Migration (`meta.db`):** **MET** — `.alpha/meta.db` WAL (`ADR-0030`), `alpha repo upgrade`, `LocalRepo::counters()`, crash-injection & idempotency tests.
- **`F2-5` Authority Backup & Restore:** **MET** — Encrypted `ALPB1` Raft+certs backup, `alpha authority backup|verify|restore`, and fresh-cluster restore drill.
- **`F2-6` Cluster Under Simulator:** **MET** — Failover `<10s`, mid-proposal kill, partition/heal, and >5m clock-skew checks in `alpha-sim --seed <N>`.
- **`F2-7` Real-Process Test:** **MET** — 3 real `alpha-authorityd` OS processes on localhost with `SIGKILL` leader failover (`authority_processes.rs`).

### Phase F3 — Replication, Transfer Scheduler, Audits & Chaos Suite — MET
- **`F3-1` Sizing Function (`alpha-replication`):** **MET** — Pure `no_std`/`alloc` tiers, `R = clamp(max(R_tier, R_avail, R_load), R_min, R_max)`, diversity rule, 20% hysteresis, v1.1 §8.2 table tests, and proptests.
- **`F3-2` Placement, Repair, Drain & GC (`alpha-replication`):** **MET** — Rendezvous hashing, fewest-survivor repair queue, graceful node drain, and 30-day GC grace period + approval-gated forced purge.
- **`F3-3` Challenge Audits, Scrubbing & Quarantine (`alpha-replication`):** **MET** — `alpha/v1/audit-answer` BLAKE3-keyed challenges, per-node reliability scoring, quarantine, and `scrub_chunks`.
- **`F3-4` Transfer Scheduler (`alpha-scheduler`, `alpha-net`, `alpha-store`):** **MET** — EWMA peer scoring, work-stealing, hedged slow-tail requests without double-counting, lying-peer drop, and `meta.db` `transfer_journal` resume.
- **`F3-5` Durability Status Everywhere (`alpha-store`, `alpha-cli`, `alpha-desktop`):** **MET** — `Protected` / `Single copy` / `At risk, Under-Replicated` badges/banners and `Main` update refusal (`ALPHA-E-STORE-009`) when `Under-Replicated`.
- **`F3-6` Full Chaos Suite (`chaos_f1_5.rs`):** **MET** — All 8 v1.1 §12.2 chaos scenarios un-ignored and passing deterministically.
- **`F3-7` Benchmarks (`docs/benchmarks/f3-benchmarks.md`):** **MET** — Criterion benchmarks for 10 MB/100 MB/1 GB, R=3/5, and 5/25/100 peers compared vs `f1-baseline.md`.
- **`F3-8` Phase 2 Exit Scenario (`crates/alpha-cli/tests/phase2_exit.rs`):** **MET** — 5-node Team-tier network across 3 failure domains covering CLI push, drain, offline-origin clone, scrub/quarantine, and `Under-Replicated` refusal.

## Security Hardening & Stage 2 (`hardening` branch)
- **Phase 0 leftovers:** **MET** — Added `.github/workflows/ci.yml` `desktop` job (`scripts/ci.sh desktop`) and `refreshWorkingDiff()` on manual save in `WorkspaceView.tsx`.
- **Phase 1 #5 & #6:** **MET** — Hardened `TreeEntry::validate`, `safe_worktree_target` (symlinked parent escape + traversal + case-insensitive `.alpha` checks in `alpha-cli` & `alpha-desktop`), and `repo_read_file`/`repo_write_file`.
- **Task 1 (Phase 1 #3 & #4):** **MET** — Replaced unauthenticated epoch-0 join & `blake3("alpha-p2p-auth-key-v1")` with random, single-use, expiring, joiner-bound `alpha-invite-v1:` invites (atomic check-and-mark-used in `.alpha/invites.cbor`), mutual `NodeCert`/peer verification, AAD-bound `seal_epochs_for_invite`, deny-by-default `allowed_peers` & `trusted_authors`, role-based `PutChunk`/`ProposeRefUpdate` checks, hash-chained `PolicyManifest` anti-rollback, `LocalRepo::rotate_epoch` (removing hardcoded `epoch: 0`), and member removal gated on epoch rotation. *(Note: `alpha-mls` group integration into `p2p.rs` remains out of scope.)*
- **Task 2:** **MET** — Replaced `blake3("label::domain")` replica keys with random `OsRng` Ed25519 keys persisted in `.alpha/replica_keys.cbor`.
- **Task 3:** **MET** — Removed fake durability bumps on `storage_add`/`storage_verify`; simulated in-process replicas stay labeled `"Simulated · Unverified"` until verified remote `ReplicaReceipt`s exist.
- **Task 4:** **MET** — Migrated `identity.key` / `node_key.bin` into `KeychainIdentityStore` with automatic scrubbing of plaintext key files.
- **Task 5 & 6:** **MET** — Enforced strict Tauri CSP (`tauri.conf.json`), added confirmation + passphrase re-authentication before exporting identity keys, and replaced `cmd /C start` on Windows with `tauri_plugin_opener::open_path`.
- **Task 7:** **MET** — Split `apps/alpha-desktop/src-tauri/src/tests.rs` out of `lib.rs` and propagated `audit_chain` & policy write errors.
- **Task 8:** **MET** — Added `README.md` and updated `apps/alpha-desktop` metadata to `v1.0.0` (pending `LICENSE` and repo cleanup decisions).
- **Task 9:** **MET** — Audited `PutChunk` limits, `alpha-server`, `alpha-cli`, and `invites.cbor` into `docs/audit.md`.
- **Task 10:** **MET** — Fixed missing syntax colors with VS Code Dark+ `Prec.highest` highlighting, added C/C++, Go, Java, TOML, YAML, Shell, file tabs, status bar, word wrap, font size, folding, comment toggle, multi-cursor, go-to-line, find/replace, and race-safe per-path autosave.
- **Task 11:** **MET** — Added Full / Icons-Only / Hidden sidebar modes, drag-to-resize, `⌘B`, Command Palette entries, and `localStorage` persistence.

## Desktop Bug Fixes & Native Mac UI Redesign (`redesign` branch)
- **Stage 1 (Bugs 1–8):** **MET** —
  1. `durability_dto_for_session` / `ReplicasSyncView.tsx`: 0 configured servers reports `"Local Only · 0 servers"` instead of `"Protected"`.
  2. `compute_line_diff`: switched to `similar::TextDiff::from_lines` with `"Diff too large to show"` (>512 KB / >10,000 lines) and zero fake counts.
  3. `ExplorerView.tsx`, `WorkspaceView.tsx`, `DependenciesView.tsx`: preserved prior state on load errors, replaced `String(err)` with `normalizeError(err).message`, and added explicit loading/error + Retry states.
  4. `apps/alpha-desktop/src-tauri/src/lib.rs`: moved `repo_status`, `repo_verify`, `repo_log`, `repo_snapshot_inspect`, and `repo_working_diff` off `Mutex<SessionVault>` via `SessionReadContext` (`mutex_hold=58us`, down from `status=954ms` / `verify=2978ms`) with `alpha://sync-status` progress events.
  5. `LeftRail.tsx`: prevented text selection during sidebar drag (`e.preventDefault()` + `document.body.style.userSelect = "none"`).
  6. `tokens.css` / `WorkspaceView.tsx`: layered `.modal-backdrop` (`z-index: 220`) and `.commit-celebration-backdrop` (`z-index: 260`) cleanly above `.cm-panels` (`z-index: 8`).
  7. `extract_import_targets` & `DependenciesView.tsx`: parsed Rust `pub mod`, `pub(crate) mod`, `use crate::{...}`, `use super::`, `use self::`, and `use alpha_<crate>::...` imports, plus bounding-box collision filtering for non-overlapping zoom-aware labels.
  8. `crates/alpha-vcs/src/ignore.rs`: ignored `.DS_Store` at any depth by default.
- **Stage 2 (Design System):** **MET** — Added `docs/design.md` and updated `tokens.css` (SF Pro / SF Mono, 8px grid, squircle radii, WCAG AA dark surfaces, indigo accent, status-only green/amber/red, translucent material with solid fallback, responsive `.app-shell`).
- **Stage 3 (Screens):** **MET** — Native Mac drag-region `TopBar` with `verifying` progress, 5-tab `GovernanceAuditView` (`Members`, `Teams`, `Branch rules`, `Approvals`, `Activity`), step-by-step `ReplicasSyncView` & `InboxGrantsView` with `"Advanced"` disclosures, and dark-themed CodeMirror find/replace panels.
- **Stage 4 (Motion):** **MET** — Crisp `160ms–240ms` `transform` + `opacity` animations, non-blocking top-center unlock/commit feedback, and `@media (prefers-reduced-motion: reduce)`.

## Desktop Polish (`polish` branch)
- **Part 1 (Identity & Touch ID):** **MET** — Added `LocalRepo::rewrap_to_identity` & `KeychainIdentityStore::retire_identity` (`alpha-store`), `alpha-macos` (`LocalAuthentication` Touch ID/Mac password fallback, `NSWorkspace` Open With, `NSPasteboard` clipboard clear), `identity_replace` / `identity_retire` with per-repo verification and non-auto-delete, 30s reveal auto-hide + clipboard clear, and solid non-clipped `IdentityModal`.
- **Part 2 (Unified Code Workspace & Viewers):** **MET** — Merged `Files` + `Code` into one VS Code-like `WorkspaceView` (`⌘1`) with `Tree`/`Map` toggle, Quick Open (`⌘P`), Search across files (`repo_search_files`), context menu (new/rename/duplicate/copy/paste/move/Trash `⌘⌫`/Undo/Reveal), `Open With` Mac app list, executable/script launch warning, and `FileViewer` (`pdfjs-dist` PDF canvas, images, safe Markdown/JSON/CSV, audio/video, script-free HTML).
- **Part 3 (Commit Permissions):** **MET** — Enforced `PolicyManifest::can_push` in Rust `repo_snapshot` / `repo_snapshot_inner` / `sync_push_inner`, disabled Commit with explanation for read-only members while preserving local edits, and marked non-Owner commits as `Pending` in History.
- **Part 4 (Design & Responsive Layout):** **MET** — Improved dim text contrast, set `1024x640` minimum window size with auto-collapsing sidebar, moved Unlock/Commit feedback to top-right, and redesigned `Team` (`GovernanceAuditView`) with avatars, Invite/Team/Rule/CR sheets, and detail panels.
- **Part 5 (Settings `⌘,`):** **MET** — Added live `SettingsModal` (`General`, `Appearance`, `Editor`, `Files`, `Version Control`, `Security`, `Sync & Backups`, `Notifications`, `Shortcuts`, `Advanced` with sanitized diagnostics export and Reset All).

## Desktop Interface Refinement (`ui-refine` branch)
- **Part 1 (Visual Foundation):** **MET** — Switched `tokens.css` and `codeEditorTheme.ts` to VS Code Dark+ surfaces (`#181818` sidebar, `#1f1f1f` editor/canvas, `#252526` elevated, `#2a2d2e` hover, `#2d2d2d` input, `#cccccc` / `#9d9d9d` / `#858585` text), `-webkit-font-smoothing: auto`, `Menlo`/`SF Mono` 13–14px weight 400 line-height 1.5, and unified `32px` control heights.
- **Part 2 (Files, Tree, Icons & Editor Chrome):** **MET** — Added offline SVG `FileIcon.tsx` (custom icons instead of `material-icon-theme` due to offline sandbox), 24px tree rows with indent guides and neutral `#37373d` selection, Explorer toolbar + `…` menu + inline naming, non-overflowing `Files | Search | Changes | Trash` tabs, single `⌘P` Quick Open button, `.segmented` `Tree | Map`, flat editor tabs with `<FileIcon>`, breadcrumb bar, and `.agents/`-filtered recent file suggestions.
- **Part 3 (Team Page & Last-Owner Guard):** **MET** — Enforced last-`Owner` protection (`ALPHA-E-AUTH-004`) in Rust `policy_set_member_in_dir` / `policy_remove_member_in_dir` with unit test, and redesigned `GovernanceAuditView.tsx` as a single scrolling page with avatars, role/branch/team detail panel, side-by-side `Teams`/`Branch rules` and `Approvals`/`Activity`.
- **Part 4 (Identity, Sidebar Footer & TopBar):** **MET** — Centered `IdentityModal` Device ID and fixed import textarea padding, fixed `LeftRail.tsx` footer text wrapping/clipping, and gated `Add Replica` in `TopBar.tsx` to `Backups` when not healthy.
- **Part 5 (macOS `Esc` & `⌘W` Menu):** **MET** — Added custom macOS `tauri::menu::Menu` binding `CmdOrCtrl+W` to `"close-tab"` (`alpha://menu-action`) instead of closing the window, `CmdOrCtrl+,` to `"open-settings"`, and global capture-phase `Escape` handling in `App.tsx`.
- **Part 6–7 (Command Registry, Shortcut Editor & Palette):** **MET** — Added `commandRegistry.ts` (51 commands across 7 categories with `commandRegistry.test.mjs`), `ShortcutEditor.tsx` inside `SettingsModal` (conflict detection, macOS reserved-key blocking, Clear/Reset), compact 36px `CommandPalette` rows with category headings and arrow-key scrolling, and CodeMirror editor command wiring in `WorkspaceView.tsx`.

## Settings Page, Declutter & UI Fixes (`settings` branch)
- **Part 1 (Full-Page Settings):** **MET** — Replaced `SettingsModal.tsx` with full-page `SettingsPage.tsx` (category list, live search, per-section Reset, `⌘,` and sidebar gear, `Esc` back without exiting fullscreen), added `uiFontWeight`, `editorLineHeight`, `ignorePatterns`, `defaultApps`, `pauseOnMetered`, and `useSettings.test.mjs`.
- **Part 2 (Identity in Settings):** **MET** — Moved Identity management into `SettingsPage.tsx` (reachable from `UnlockScreen` before opening any repo), removed `IdentityModal.tsx`, added Owner-role warning on Replace Identity, and enforced `ALPHA-E-AUTH-005` in `identity_retire_inner` blocking retiring an identity that is still `Owner` in any indexed repo.
- **Part 3 (Declutter):** **MET** — Simplified `LeftRail.tsx` (repo name, Lock, branch, sections, single-line backup/uncommitted status preserving warnings like `Single copy`, Settings gear; moved Identity/hash/object counts/Audit to Settings), simplified `TopBar.tsx` (removed role badge and `Commands` button), and removed Device ID/recovery from `ReplicasSyncView.tsx`.
- **Part 4 (File Explorer Rebuild):** **MET** — Unified file/folder row in `WorkspaceView.tsx` (`.explorer-tree-row` left-aligned without `.compact-row`'s `space-between`, thin 1px indent guides, 6px inset rounded selection), reduced header to two rows (4 equal icon tabs + repo name with New File, New Folder, Refresh, Collapse All, `…` holding Tree/Map), removed filter box and `⌘P` button.
- **Part 5 (Rounded Corners):** **MET** — Standardized `--radius-sm` (6px), `--radius-md` (8px), `--radius-lg` (12px), `--radius-xl` (16px) in `tokens.css` with `@supports (corner-shape: squircle)`.
- **Part 6 (Commands):** **MET** — Renamed `"Push Encrypted DAG"` → `"Push Changes"`, added `⌥⌘P` / `⇧⌘U` / `⌘R` / `⇧⌘A` / `⌘I` shortcuts, kept single `"Toggle Sidebar"`, and added `"Open Settings: <section>"` commands.

## Declarative Extension Manager (v1)
- **Step 1 (ADR, Manifest & Archive Validation, Store, Tests):** **MET** — Added `ADR-0033`, `apps/alpha-desktop/src-tauri/src/extensions/{mod,manifest,archive,store}.rs` (`zip`, `semver`, `sha2`, `ureq`), JSONC + `.vsix` + native `alpha-extension.json` parsing, 25 MiB / 100 MiB / 5 MiB / 2,000-entry streaming limits, symlink/traversal/Windows-reserved/case-dup rejection, atomic `state.json`, `audit.jsonl`, 15m/max-3 single-use staging tokens, pinning, keybinding precedence, and unit tests.
- **Step 2 (Installed View, Theme/Snippet/Command/Keybinding Wiring, Vitest):** **MET** — Added `extensions/commands.rs` (14 Tauri commands gated on `require_session`), `InstalledView.tsx`, `ExtensionDetailDrawer.tsx`, `ExtensionsView.tsx`, `LeftRail` (`⌘7`), CodeMirror theme & `@codemirror/autocomplete` snippet wiring, and `vitest` + Testing Library tests (`extensions.test.tsx`).
- **Step 3 (GitHub Import):** **MET** — Added `extensions/fetch.rs` (HTTPS-only `ureq`, private/loopback IP & DNS refusal, redirect hop allowlist, 429/403 rate-limit reporting), `extensions/github.rs` (repo/release/tag/commit/branch URL parsing, commit SHA resolution, asset digest & `.sha256` verification), and `ImportFromGithubModal.tsx`.
- **Step 4 (Open VSX & Custom Catalog):** **MET** — Added `extensions/registry.rs` (`registry_search`, `registry_get`, `prepare_registry_extension`, `check_extension_updates`, `get_catalog_url`, `set_catalog_url`) with offline fixture tests, and `DiscoverView.tsx` (plain-text descriptions, unknown-until-inspected compatibility, Retry/empty/loading states).
- **Step 5 (CSP, CI & Docs):** **MET** — Added explicit `devCsp` alongside `csp` in `tauri.conf.json` (no registry/GitHub hosts in `connect-src`), wired `vitest run` into `npm test` (covered by `.github/workflows/ci.yml` `desktop` job / `scripts/ci.sh desktop`), and verified `scripts/ci.sh all`.

## Live Preview, Code Runner, Backups Topology & Native Polish (`ADR-0035`)
- **Step 1 (ADR-0035 & Skeletons):** **MET** — Documented first-party trust boundaries in `docs/decisions/0035-preview-runner-topology-and-chrome.md` (`ADR-0035`), added `src-tauri/src/runner/mod.rs` and `backup_topology_status` skeletons gated behind `require_session`, and added TS types/wrappers.
- **Step 2 (Sandboxed Live Preview):** **MET** — Added `LivePreviewPane.tsx` for `.md`/`.mdx`, `.html`/`.htm`, and `.css` (300ms debounce, manual Refresh, scroll preservation, explicit unsupported/empty states), strictly sandboxed inside `<iframe sandbox="allow-scripts">` with zero `allow-same-origin`, strict child meta CSP, `Mod+Shift+V` command, and `livePreview.test.tsx`.
- **Step 3 (Sandboxed Code Runner):** **MET** — Added allowlisted argv-only presets (`cargo test`, `cargo run`, `node`, `python3`) with workspace confinement, timeout, 256 KiB ANSI-stripped ring buffer, `runner_cancel` process-group/tree kill, `repo_lock` cleanup, collapsible `OutputPanel.tsx` (`Mod+Shift+R`), Rust tests (`runner::tests`, `tests.rs`), and `outputPanel.test.tsx`.
- **Step 4 (Backups Node Flow Matrix):** **MET** — Implemented `backup_topology_status` measuring local `.alpha/` bytes and snapshot/object/chunk counters while keeping missing/expired remote telemetry honestly labeled `unknown`/`stale`, added 3-column SVG + React `BackupFlowMatrix.tsx`, **List | Topology / Flow** toggle in `ReplicasSyncView.tsx`, Rust tests, and `backupFlowMatrix.test.tsx`.
- **Step 5 (Native Feel Polish, CSP & CI):** **MET** — Added immediate `:active` press physics, `user-select: none` on UI chrome, compositor-only window focus dimming (`html.window-inactive`), `no-drag` protection across drag regions, CodeMirror scrollbar/gutter integration, `:focus-visible`/disabled button tests (`chromePolish.test.tsx`), strict `script-src 'self'` CSP verified, and full `scripts/ci.sh all` run.
