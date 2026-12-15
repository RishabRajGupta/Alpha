# ADR-0018: Erasure semantics

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §4.3

## Context

The ref-log, approvals and audit log hold only public keys, ranks and timestamps, but people may request erasure.

## Decision

History is pseudonymous. Display names, emails and avatars live in encrypted ProfileBlob chunks under the MetadataKey. `alpha identity erase` revokes the person's devices, removes them from the group and tombstones their ProfileBlob. Authored history is not rewritten, and the docs say so. Hard removal of specific content uses the forced-purge path (v1.0 §8.5), which destroys readability of what it covers and needs admin approval.

## Consequences

Honest documentation: erasure removes profile data and access, not signed history.
