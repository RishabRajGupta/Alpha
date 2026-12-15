# Alpha Build Progress (Phase 0)
- `P0-1`..`P0-3`, `P0-7`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto primitives, MLS `wasm32` spike.
- `P0-4`: **DONE** — RFC 8949 §4.2.1 canonical CBOR codec (`crates/alpha-format`, `#![no_std]` + `alloc`, `proptest`).
- `P0-5`: **DONE** — 22 Format v1 schemas, `ObjectId`, `SignedObject`, `SequencedRefLogEntry`, golden vectors + Python cross-check.
- `P0-6`: **DONE** — FastCDC (`64 KiB` / `256 KiB` / `1 MiB`), buckets, `ALP1` keyed chunk seal/open (`ADR-0001`) in `crates/alpha-chunker`.

## Next
- `P0-8`: **PENDING** — Unified FFI & WASM boundary (`crates/alpha-ffi`: `cdylib`/`staticlib`/`rlib`, `cbindgen`, opaque handles, `ALPHA-E-*` codes).
- `P0-9`: **PENDING** — Log-scrub canary harness & Phase 0 full CI exit gate.
