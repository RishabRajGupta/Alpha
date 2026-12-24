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

### Phase F3 — Chaos Execution, Security Audit Readiness & Release Gate
- **OPEN** — Un-ignore and pass all 8 chaos scenarios, external cryptographic audit readiness, `v1.0.0` release tag.
