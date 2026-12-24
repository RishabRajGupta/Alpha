# ADR-0030: SQLite Metadata Store (`meta.db`) for Local Repository Indexing

- **Status:** Accepted
- **Date:** 2026-12-24
- **Source:** Alpha Foundation Completion Specification (Phase F1-1, F2)

## Context

`LocalRepo` currently scans and replays `.alpha/objects/`, `.alpha/chunks/`, `.alpha/refs/`, and `.alpha/reflog/` from flat files on every `status`, `log`, and `snapshot` invocation, which degrades on 10k+ file repositories and concurrent desktop/CLI access.

## Decision

Adopt SQLite (`meta.db` inside `.alpha/`) as the local metadata, ref-log index, and working-tree stat cache for `alpha-store` (Phase F2), while keeping content-addressed `.alpha/chunks/` and `.alpha/objects/` as the cryptographic source of truth.

## Consequences

- `status` and `log` scale sub-linearly on large repositories without altering wire formats (`ALP1`, `SignedObject`, canonical CBOR).
- `meta.db` is strictly local derived/indexed state and can be rebuilt or verified against signed objects and `ALP1` chunks.
