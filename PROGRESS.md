# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS — COMPLETE (`v0.2.0-phase1`)
- `P1-1`..`P1-5`: **DONE** — `alpha-vcs`, `alpha-refs`, `alpha-store`, `alpha-cli` (`alpha`), and Phase 1 `alpha-ffi` / `wasm32` bindings, `proptest`, and log-scrub canary gate.

## Phase 2 — Networked Sync, Authority, Storage Nodes & MLS (In Progress)
- `P2-1`: **DONE** — Wire protocol framing & canonical CBOR messages (`/alpha/sync/1` in `crates/alpha-proto`, `#![no_std]` + `alloc`, `wasm32` compatible).
- `P2-2`: **DONE** — Production `alpha-mls` Delivery Service (`MlsDeliveryService` CAS `StaleEpoch`, single-use `KeyPackage`s, `ADR-0021`), `MlsDevice` roster verification, 100-epoch catch-up, and `KeyLogEntry` chain (`ADR-0014`).
- `P2-3`: **DONE** — Storage & relay node (`crates/alpha-node`: `/alpha/sync/1` handlers, `ALP1` blinded chunk storage, `alpha/v1/audit-answer`, `ReplicaReceipt` diversity per `ADR-0008`, `ADR-0004` durability, MLS/ref-log relay).
- `P2-4`: **DONE** — Authority group (`crates/alpha-authority`: `#![no_std]` + `alloc`, `wasm32` compatible; Raft `RaftLogPos` sequencing, `SequencedRefLogEntry` quorum signing, multi-ref CAS, `NodeCert` registry/revocation, soft-state chunk directory per `ADR-0005`, and `MlsDeliveryService` `StaleEpoch` enforcement per `ADR-0021`).

## Next (Blocked on Approval Before `P2-5`)
- `P2-5`: **PENDING** — Client sync (`crates/alpha-net`), `alpha network` / `storage` / `sync` / `push` / `pull` CLI commands, `alpha-ffi` / `wasm32` Phase 2 bindings, `alpha-sim` deterministic chaos tests, and Phase 2 CI exit gate.
