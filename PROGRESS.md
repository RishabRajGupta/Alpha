# Alpha Build Progress

## Phase 0 — COMPLETE (Awaiting Human Approval to Start Phase 1)
- `P0-1`..`P0-3`, `P0-7`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto primitives, OpenMLS `wasm32` spike (`ADR-0007`).
- `P0-4`: **DONE** — RFC 8949 §4.2.1 canonical CBOR codec (`crates/alpha-format`, `#![no_std]` + `alloc`, `proptest`).
- `P0-5`: **DONE** — 22 Format v1 schemas, `ObjectId`, `SignedObject`, `SequencedRefLogEntry`, golden vectors + Python cross-check.
- `P0-6`: **DONE** — FastCDC (`64 KiB` / `256 KiB` / `1 MiB`), buckets, `ALP1` keyed chunk seal/open (`ADR-0001`) in `crates/alpha-chunker`.
- `P0-8`: **DONE** — Unified C ABI & WASM boundary (`crates/alpha-ffi`: `cdylib`/`staticlib`/`rlib`, `cbindgen` header `include/alpha_ffi.h`, `[REDACTED]` opaque handles, static `ALPHA-E-*` error mapping, native ↔ `wasm32` parity).
- `P0-9`: **DONE** — End-to-end Phase 0 pipeline & log-scrub/untrusted-storage canary harness (`CanaryGuard` raw + hex leak detection across `alpha-mls` → `alpha-crypto` → `alpha-chunker` → `alpha-format` → `alpha-ffi`, `scripts/ci.sh` green).

## Phase 1 (Next — Blocked on Phase 0 Human Approval)
- `P1-1`: Core VCS object & tree engine (`crates/alpha-vcs`: `#![no_std]` + `alloc`, `ObjectStore`/`ChunkSource` traits, tree builder, `.alphaignore`, diff, 3-way merge & `Conflict` objects, snapshot creation/checkout).
- `P1-2`: Encrypted ref & ref-log engine (`crates/alpha-refs`: `#![no_std]` + `alloc`, `RefStore`/`KeyStore` traits, random 128-bit ref IDs & `MetadataKey`-encrypted `RefMeta` per `ADR-0002`, `LocalEpoch` epoch-0 key hierarchy per `ADR-0009`, signed `RefLogEntry` chain).
- `P1-3`: Local `.alpha/` storage & Argon2id keystore (`crates/alpha-store`: crash-safe local `ALP1` chunk/object/ref store, `KeyStore`, `.alphabundle` offline export/import, single-copy amber durability state per `ADR-0004`).
- `P1-4`: `alpha` CLI (`crates/alpha-cli`: `init`, `status`, `diff`, `snapshot`/`commit`, `log`, `branch`, `checkout`, `merge`, `bundle`, `verify`; exit code 9 single-copy warning, exit code 6 `NotImplemented` for Phase 2+ commands).
- `P1-5`: Phase 1 `alpha-ffi` / `wasm32` bindings, property/fuzz/canary tests, and Phase 1 CI exit gate.
