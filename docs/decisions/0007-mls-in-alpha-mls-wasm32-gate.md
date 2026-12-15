# ADR-0007: MLS in alpha-mls; wasm32 spike gate

- **Status:** Accepted (spike P0-7 passed; see Spike result)
- **Date:** 2026-12-15
- **Source:** v1.1 E7; v1.2 Part B §1; v1.2 §12

## Context

OpenMLS and ciborium need `alloc`, and OpenMLS has browser-randomness requirements, so a strict `no_std` rule is wrong. MLS must run in the browser (alpha-wasm) and on native.

## Decision

Core crates are `alloc`-only (no OS access in our own code) and must build for `wasm32-unknown-unknown`. MLS glue lives in `alpha-mls`, so `alpha-crypto` stays minimal. A blocking spike (P0-7) must prove that `openmls` creates a group, adds and removes a member and exports identical epoch secrets on native and wasm32 with the getrandom `js` feature. If the spike fails, stop and escalate to a human (v1.2 §12); never substitute custom group key agreement.

Pinned for the spike: `openmls = "=0.10.0-rc.3"` with `features = ["js"]` (`getrandom` `wasm_js` + `web-time`), paired with `openmls_rust_crypto = "=0.7.0-rc.3"`, `openmls_basic_credential = "=0.7.0-rc.3"`, and `openmls_traits = "=0.7.0-rc.3"`. (`openmls 0.9.2` was evaluated first and rejected because its older `curve25519-dalek 4.1.3`, `crypto-bigint 0.5.5`, and `libcrux-kem 0.0.9` dependencies trigger four RustSec advisories under `cargo deny check` and `cargo audit`: `RUSTSEC-2026-0387`, `RUSTSEC-2026-0620`, `RUSTSEC-2026-0330`, and `RUSTSEC-2026-0331`.) The `wasm32-unknown-unknown` target sets `--cfg getrandom_backend="wasm_js"` in `.cargo/config.toml`. Scoped `MPL-2.0` license exceptions in `deny.toml` cover only Cryspen's three `hpke-rs*` crates pulled by `openmls_rust_crypto`. Exporter label is `"alpha"` (ADR-0022).

## Consequences

OpenMLS itself uses `std`; the `alpha-mls` crate is `#![no_std]` + `alloc` in its own code and links `std` transitively, which is acceptable on `wasm32-unknown-unknown`. Production `Clock`/`Rng` injection into MLS is deferred to the `alpha-crypto` work (the provider currently draws from the OS CSPRNG / browser `crypto.getRandomValues`). The spike result is recorded in `docs/spikes/p0-7-mls-wasm32.md`.
