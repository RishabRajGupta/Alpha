# Alpha Agent Instructions

Read all three specifications before writing code (they were written under the earlier name DevMesh; Alpha is the same product, see ADR-0022):
1. `docs/DevMesh Completion Addendum v1.2 (Part B) Gap Resolutions and Phases 4 to 7.pdf` and `docs/DevMesh Completion Addendum v1.2 (Part B - Sections 9 to 12).pdf` (highest precedence)
2. `docs/DevMesh Master Build Specification Completion Addendum v1.1.pdf`
3. `docs/DevMesh Master Build Specification.pdf` (v1.0)

Where they conflict, higher version wins. Everything not amended stands.

Naming (ADR-0022): product `Alpha`, workspace `alpha`, CLI binary `alpha` (was `dm`), crates `alpha-*`, repo dir `.alpha/`, `.alphaignore`, `.alphabundle`, domain strings `alpha/v1/...`, sync protocol `/alpha/sync/1`, chunk magic `ALP1`, header `X-ALPHA-Signature`, error codes `ALPHA-E-AREA-NNN`. Never introduce `dm`, `DMC1` or `devmesh` identifiers in code.

## Non-Negotiables
- **Privacy first:** Storage nodes never see plaintext, filenames, branch names,
  or keys. Never log secrets, filenames, branch names, commit messages, or content.
- **Independent VCS:** Never use, link, or shell out to `git` or `libgit2`.
- **Rust core:** Core crates (`alpha-crypto`, `alpha-format`, `alpha-chunker`,
  `alpha-vcs`, `alpha-refs`, `alpha-proto`, `alpha-mls`, `alpha-collab`,
  `alpha-gov`) are `alloc`-only,
  compile to `wasm32-unknown-unknown`, and take `Clock`, `Rng`, `ObjectStore`,
  `ChunkSource`, `KeyStore`, and `RefStore` as injected traits.
- **Crypto:** Approved primitives and crates only. No custom crypto. Enforce
  hygiene via `SecretKey`/`Plaintext<T>` wrapper types and `#[forbid(unsafe_code)]`
  outside `alpha-ffi`.
- **Strict phase order:** Build one phase at a time. Do not start Phase N+1 until
  all Phase N exit criteria pass in CI and a human approves. Unbuilt features return
  `NotImplemented` (exit code 6).
- **Test first:** Property tests, golden vectors (independently cross-checked in
  Python), fuzz targets, `alpha-sim` chaos tests, and log-scrub canary tests are
  mandatory.
- **Versioning & ADRs:** Version every format and protocol. ADR-0001 through
  ADR-0022 exist from Phase 0. For any remaining ambiguity, take the v1.0 Section 21
  default and write a new ADR in `docs/decisions/`. Stop and ask a human for any
  item in v1.2 Section 12.

## Required Commands
```
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --workspace
cargo deny check && cargo audit
cargo build --target wasm32-unknown-unknown -p alpha-crypto -p alpha-format -p alpha-chunker -p alpha-vcs -p alpha-refs -p alpha-proto -p alpha-mls -p alpha-collab -p alpha-gov
cargo test -p alpha-sim -- --seed <N>
```
(During Phase 0, only the crates created so far are built; remaining core crates are added strictly in task order per v1.0 Section 4.)

## Definition of Done
Code, tests (unit/property/fuzz/chaos), docs updated, ADR written if applicable,
zero warnings, log-scrub passes, phase exit criteria met.

## Human decisions (v1.2 Section 12) - stop and ask before crossing
- Outcome of the P0-7 MLS-on-WASM spike if it fails (none; escalate immediately) - Phase 0 exit
- Formal third-party cryptographic audit incl. KeyGrant and key-log (required) - any public release
- Open-source licence for core vs managed services (default Apache-2.0 core) - first public release
- Whether Trusted-Authority mode ships (default: Strict only) - Phase 4 start
- Approval of the Phase 4, 5, 6 and 7 specifications - start of each phase
- Managed hosting legal stance, AUP, abuse contact, transparency report - Phase 6 ship
- Pricing, metering quotas, free-tier limits - Phase 6 ship
