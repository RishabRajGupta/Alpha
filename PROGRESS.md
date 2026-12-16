# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS — COMPLETE (`v0.2.0-phase1`)
- `P1-1`..`P1-5`: **DONE** — `alpha-vcs`, `alpha-refs`, `alpha-store`, `alpha-cli` (`alpha`), and Phase 1 `alpha-ffi` / `wasm32` bindings, `proptest`, and log-scrub canary gate.

## Phase 2 — Networked Sync, Authority, Storage Nodes & MLS (In Progress)
- `P2-1`: **DONE** — Wire protocol framing & canonical CBOR messages (`/alpha/sync/1` in `crates/alpha-proto`, `#![no_std]` + `alloc`, `wasm32` compatible).
- `P2-2`: **DONE** — Production `alpha-mls` Delivery Service (`MlsDeliveryService` CAS `StaleEpoch`, single-use `KeyPackage`s, `ADR-0021`), `MlsDevice` roster verification, 100-epoch catch-up, and `KeyLogEntry` chain (`ADR-0014`).
- `P2-3`: **DONE** — Storage & relay node (`crates/alpha-node`: `/alpha/sync/1` handlers, `ALP1` blinded chunk storage, `alpha/v1/audit-answer` challenge-response, `ReplicaReceipt` diversity verification per `ADR-0008`, `ADR-0004` durability evaluation, MLS/ref-log relay, log-scrubbed error responses).

## Next (Blocked on Approval Before `P2-4`)
- `P2-4`: **PENDING** — Authority group (`crates/alpha-authority`: Raft sequencing, `SequencedRefLogEntry`, CAS, `NodeCert`, `stale_epoch`).
- `P2-5`: **PENDING** — Client libp2p sync (`crates/alpha-net`), `alpha network` / `storage` / `sync` / `push` / `pull`, `alpha-sim` chaos & Phase 2 CI exit gate.
