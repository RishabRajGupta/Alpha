# `alpha-mls`

MLS (RFC 9420) group key agreement glue over `openmls` for Alpha.

## Purpose

Isolates OpenMLS and its provider glue from `alpha-crypto` (ADR-0007, v1.1 E7) while satisfying the core-crate rules:

- `#![no_std]` + `alloc` in crate source (no direct filesystem, thread, or wall-clock calls).
- `#![forbid(unsafe_code)]` enforced via workspace lints.
- Compiles and passes lifecycle tests on both native targets and `wasm32-unknown-unknown`.

## Invariants

1. **No custom group key agreement:** All MLS state transitions, tree math, HPKE operations, and epoch key derivations are performed exclusively by `openmls` (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).
2. **Domain separation:** Epoch secrets are exported with label `"alpha"` and context `project_id (16 bytes) || epoch (u64 big endian)` (32 bytes; `docs/protocols/format-v1.md` §4, ADR-0022).
3. **Zero secret leakage:** Error variants (`ALPHA-E-CRYPTO-*`) and debug/test assertions never format or log secret bytes, credentials, or plaintext.
4. **Epoch isolation:** Removed members cannot process subsequent commits or derive post-removal epoch exporter secrets.

## Current Phase Scope (Phase 0 — `P0-7`)

Exposes the `spike` module and native + `wasm32-unknown-unknown` integration tests proving group creation, member addition, member removal, and byte-identical epoch exporter secrets across members on both native and WebAssembly targets. Production `Clock` / `Rng` trait-injected wrappers land in Phase 2 (`P2-9`) alongside `alpha-crypto`.
