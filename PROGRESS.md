# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS — COMPLETE (`v0.2.0-phase1`)
- `P1-1`..`P1-5`: **DONE** — `alpha-vcs`, `alpha-refs`, `alpha-store`, `alpha-cli` (`alpha`), and Phase 1 `alpha-ffi` / `wasm32` bindings, `proptest`, and log-scrub canary gate.

## Phase 2 — Networked Sync, Authority, Storage Nodes & MLS (In Progress)
- `P2-1`: **DONE** — Wire protocol framing & canonical CBOR messages (`/alpha/sync/1` in `crates/alpha-proto`, `#![no_std]` + `alloc`, `wasm32` compatible; all 27 message types, 13 wire error codes, `4 MiB` / `1 MiB + 64` limits, `GetCommits.limit <= 64`).
- `P2-2`: **DONE** — Production `alpha-mls` Delivery Service (`MlsDeliveryService` CAS `StaleEpoch`, single-use `KeyPackage`s, `ADR-0021`), `MlsDevice` roster credential verification, 100-epoch catch-up, and `KeyLogEntry` backwards recovery (`ADR-0014`).

## Next (Blocked on Approval Before `P2-3`)
- `P2-3`: **PENDING** — Storage node (`crates/alpha-node`), challenge-response audit (`alpha/v1/audit-answer`), and Replica Receipts (`ADR-0008`).
- `P2-4`: **PENDING** — Authority group (`crates/alpha-authority`: Raft sequencing, `SequencedRefLogEntry`, CAS, `NodeCert`, `stale_epoch`).
- `P2-5`: **PENDING** — Client libp2p sync (`crates/alpha-net`), `alpha network` / `storage` / `sync` / `push` / `pull`, `alpha-sim` chaos & Phase 2 CI exit gate.
