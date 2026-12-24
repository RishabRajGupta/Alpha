# ADR-0031: Pinning Pre-Release and Fresh-Major Dependencies

- **Status:** Accepted
- **Date:** 2026-12-24
- **Source:** Alpha Foundation Completion Specification (Phase F1-1, F1-7)

## Context

Alpha depends on `openmls = "0.10.0-rc.3"` (required for `wasm32` MLS support per `ADR-0007`) and other rapidly evolving crates (`iroh`, `getrandom 0.4`, etc.). Unpinned pre-release or fresh-major versions risk silent breaking changes or unreviewed supply-chain drift.

## Decision

1. Pin `openmls` to exact `"=0.10.0-rc.3"` (alongside matching `openmls_traits`, `openmls_rust_crypto` versions).
2. Document and enforce pre-release / fresh-major dependency policies in `deny.toml` with explicit ADR references, duplicate-version checks, license allowlists, `cargo audit`, and CycloneDX SBOM generation in CI.

## Consequences

- Deterministic builds across developer machines and CI runners.
- Any upgrade of `openmls` or other pinned pre-release dependencies requires an explicit ADR update and full `wasm32` + MLS test verification.
