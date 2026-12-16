# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS — COMPLETE (Awaiting Human Approval for Phase 2)
- `P1-1`: **DONE** — Core VCS Merkle-DAG engine (`crates/alpha-vcs`).
- `P1-2`: **DONE** — Encrypted ref & ref-log engine (`crates/alpha-refs`).
- `P1-3`: **DONE** — Local `.alpha/` crash-safe encrypted store & Argon2id keystore (`crates/alpha-store`).
- `P1-4`: **DONE** — `alpha` CLI (`crates/alpha-cli`).
- `P1-5`: **DONE** — Phase 1 `alpha-ffi` C ABI & `wasm32` repo bindings (`AlphaRepoHandle`/`WasmRepoId`, regenerated `include/alpha_ffi.h`), `proptest` suites, and end-to-end CLI/store/bundle/FFI log-scrub canary gate (`scripts/ci.sh all` + `verify-ci-guardrails.sh` green).

## Phase 2 — Networked Sync, Authority, Storage Nodes & MLS (Next — Blocked on Human Approval)
- `P2-1`: Wire protocol framing & canonical CBOR messages (`/alpha/sync/1` in `crates/alpha-proto`, `#![no_std]` + `alloc`, `wasm32` compatible).
- `P2-2`: Production `alpha-mls` Delivery Service & KeyPackage/Commit/Welcome/KeyLogEntry epoch rotation (`ADR-0014`, `ADR-0021`).
- `P2-3`: Storage node (`crates/alpha-node`), challenge-response audit (`alpha/v1/audit-answer`), and Replica Receipts (`ADR-0008`).
- `P2-4`: Authority group (`crates/alpha-authority`: Raft sequencing, `SequencedRefLogEntry`, CAS, `NodeCert`, `stale_epoch`).
- `P2-5`: Client libp2p sync (`crates/alpha-net`), `alpha network` / `storage` / `sync` / `push` / `pull`, `alpha-sim` chaos & Phase 2 CI exit gate.
