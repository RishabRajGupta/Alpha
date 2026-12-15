# ADR-0022: Rename DevMesh to Alpha

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** Project owner instruction, 2026-12-15

## Context

The specification documents (v1.0, v1.1, v1.2) use the name DevMesh, binary `dm` and `dm-*` crates. The product is named Alpha. Specifications are kept untouched as source documents.

## Decision

Rename consistently across the repository:

| Was | Now |
|---|---|
| Product / workspace | `Alpha` / root workspace `alpha` |
| CLI binary | `alpha` (was `dm`) |
| Crates | `alpha-crypto`, `alpha-format`, `alpha-chunker`, `alpha-vcs`, `alpha-refs`, `alpha-proto`, `alpha-mls`, `alpha-ffi`, `alpha-wasm`, `alpha-cli`, and later `alpha-net`, `alpha-store`, `alpha-replication`, `alpha-scheduler`, `alpha-authority`, `alpha-node`, `alpha-api`, `alpha-collab`, `alpha-worker`, `alpha-sim` |
| Repo dir / files | `.alpha/`, `.alphaignore`, `.alphabundle` |
| Signature / KDF / domain strings | `alpha/v1/...` (was `dm/v1/...`), e.g. `alpha/v1/sig/snapshot`, `alpha/v1/chunk-key`, `alpha/v1/keygrant` |
| MLS exporter label | `alpha` (was `devmesh`) |
| libp2p sync protocol | `/alpha/sync/1` (was `/devmesh/sync/1`) |
| Chunk magic bytes | `ALP1` (was `DMC1`) |
| HTTP headers | `X-ALPHA-Signature`, `X-ALPHA-Event-Id`, `X-ALPHA-Delivery-Id` (was `X-DM-*`) |
| Error codes | `ALPHA-E-AREA-NNN` (was `DM-E-AREA-NNN`) |
| FFI symbols | `alpha_ffi_version`, `alpha_free`, `alpha_chunk_verify`, ... (was `dm_*`); status type `AlphaStatus` |

Formats are unreleased, so this is a pre-release rename, not a format version bump. Precedence of the specs is unchanged: v1.2 > v1.1 > v1.0. `CLAUDE.md` is adapted from v1.2 §11 with Alpha naming. The source PDFs in `docs/` keep the DevMesh names and are not edited.

## Consequences

Every golden vector, HKDF info string and domain-separation string uses the Alpha spelling from the first vector onward. Any residual `dm`/`devmesh` identifier outside the original PDFs and this ADR is a bug.
