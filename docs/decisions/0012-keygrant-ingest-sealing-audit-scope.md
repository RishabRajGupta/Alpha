# ADR-0012: KeyGrant and ingest-key sealing constructions (audit scope)

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 §10.3, §11.4; v1.2 §5

## Context

Sealing data to a Worker's or ingest agent's X25519 key is a composition of approved primitives, not a new primitive, but it is novel enough to need review.

## Decision

Seal = X25519 + HKDF-SHA256 + XChaCha20-Poly1305 with fixed HKDF info string `alpha/v1/keygrant`. It is used for KeyGrant (kind 22), GuestGrant sealed chunkrefs, Submission bundle keys and ingest events. No signature domain exists for KeyGrant in v1.2; it is a sealed object. The composition is in scope of the formal third-party cryptographic audit (v1.2 §12).

## Consequences

Must not be implemented before Phase 2 review; the audit is required before any public release.
