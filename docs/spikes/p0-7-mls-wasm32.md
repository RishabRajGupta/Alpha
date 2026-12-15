# Spike Report: `P0-7` — `alpha-mls` on `wasm32-unknown-unknown`

- **Date:** 2026-12-15
- **Outcome:** **PASS** (no escalation required under v1.2 Section 12)
- **Crate:** `crates/alpha-mls`
- **Related ADRs:** [ADR-0007](../decisions/0007-mls-in-alpha-mls-wasm32-gate.md), [ADR-0021](../decisions/0021-mls-delivery-service-authority-group.md), [ADR-0022](../decisions/0022-rename-to-alpha.md)

## Objective

Before building any other crate in Phase 0, prove that unmodified `openmls` compiles to `wasm32-unknown-unknown` with JS randomness enabled, creates an MLS group, adds members, removes a member, and exports identical 32-byte epoch secrets on both native and `wasm32-unknown-unknown`.

## Configuration

- **Ciphersuite:** `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (Format v1 `suite_id = 1`).
- **Exporter parameters:** label `"alpha"`, context `project_id (16 bytes) || epoch (u64 big endian)`, output length `32` bytes (`docs/protocols/format-v1.md` §4).
- **Crate versions:**
  - `openmls = "=0.10.0-rc.3"` (`default-features = false`, `features = ["js"]`)
  - `openmls_rust_crypto = "=0.7.0-rc.3"`
  - `openmls_basic_credential = "=0.7.0-rc.3"`
  - `openmls_traits = "=0.7.0-rc.3"`
- **WASM randomness:** `openmls/js` enables `getrandom/wasm_js` and `web-time`; `.cargo/config.toml` sets `rustflags = ["--cfg", 'getrandom_backend="wasm_js"']` and `runner = "wasm-bindgen-test-runner"` for `target.wasm32-unknown-unknown`.
- **Advisory hygiene:** `openmls 0.9.2` was tested first and upgraded to `=0.10.0-rc.3` because `0.9.2` pulls `crypto-bigint 0.5.5`, `curve25519-dalek 4.1.3`, and `libcrux-kem 0.0.9`, which fail `cargo deny check` and `cargo audit` with four RustSec advisories (`RUSTSEC-2026-0387`, `RUSTSEC-2026-0620`, `RUSTSEC-2026-0330`, `RUSTSEC-2026-0331`). With `=0.10.0-rc.3`, `cargo deny check` and `cargo audit` report zero vulnerabilities.

## Scenarios Verified (`crates/alpha-mls/tests/spike.rs`)

1. **Live lifecycle on native and `wasm32-unknown-unknown`** (`mls_group_lifecycle_native` / `mls_group_lifecycle_wasm32`):
   - Epoch 0: Alice creates the group and exports the 32-byte epoch-0 secret.
   - Epoch 1: Alice adds Bob (`Welcome`), merges pending commit; Alice and Bob export identical 32-byte epoch-1 secrets.
   - Epoch 2: Alice adds Carol (`Commit` + `Welcome`); Bob processes the `Commit`, Carol joins from `Welcome`; Alice, Bob, and Carol export identical 32-byte epoch-2 secrets.
   - Epoch 3: Alice removes Bob (`Commit`); Carol processes the removal `Commit`; Alice and Carol export identical 32-byte epoch-3 secrets, all 4 epoch secrets are pairwise distinct, and Bob is locked out from advancing to epoch 3.
2. **Cross-target native ↔ `wasm32-unknown-unknown` byte-exact exporter equality** (`mls_cross_target_exporter_equality_native` / `mls_cross_target_exporter_equality_wasm32`):
   - Replays a serialized MLS wire transcript (`Welcome` at epoch 1, `Add` commit at epoch 2, `Remove` commit at epoch 3) generated on native (`crates/alpha-mls/tests/fixtures/cross_target_mls.bin`) on both native and `wasm32-unknown-unknown` (executed via `wasm-bindgen-test-runner` under Node.js v20), proving byte-for-byte identical 32-byte exporter outputs across architectures.
