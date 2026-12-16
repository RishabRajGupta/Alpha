# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS (In Progress)
- `P1-1`: **DONE** — Core VCS Merkle-DAG engine (`crates/alpha-vcs`: `#![no_std]` + `alloc`, `ObjectStore`/`ChunkSource` traits, `.alphaignore`, diff, 3-way merge & `Conflict` objects, snapshot creation/checkout, DAG traversal, incremental `Manifest`, root pinning & GC sweep).
- `P1-2`: **DONE** — Encrypted ref & ref-log engine (`crates/alpha-refs`: `#![no_std]` + `alloc`, `RefStore`/`KeyStore` traits, random 128-bit `RefId` & `MetadataKey`-encrypted `RefMeta` per `ADR-0002`, `LocalEpoch` epoch-0 hierarchy per `ADR-0009`, `KeyLogEntry` chain per `ADR-0014`, `RefLogEntry` / `SequencedRefLogEntry` CAS state machine).
- `P1-3`: **DONE** — Local `.alpha/` crash-safe encrypted store & Argon2id keystore (`crates/alpha-store`: atomic temp+rename writes, `MetadataKey`-encrypted objects at rest, `ALP1` chunks, Argon2id `UnlockedKeyStore`, `.alphabundle` offline export/import, single-copy amber durability state per `ADR-0004`).

## Next (Blocked on Approval Before `P1-4`)
- `P1-4`: **PENDING** — `alpha` CLI (`crates/alpha-cli`: `init`, `status`, `diff`, `snapshot`/`commit`, `log`, `branch`, `checkout`, `merge`, `bundle`, `verify`; exit code 9 single-copy amber warning, exit code 6 `NotImplemented` for Phase 2+ commands).
- `P1-5`: **PENDING** — Phase 1 `alpha-ffi` / `wasm32` bindings, property/fuzz/canary tests, and Phase 1 CI exit gate.
