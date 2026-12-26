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
