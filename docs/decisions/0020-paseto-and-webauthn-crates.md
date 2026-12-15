# ADR-0020: PASETO and WebAuthn crates

- **Status:** Proposed - crate choice needs human-approved ADR before use
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §5; v1.1 §9.3

## Context

Auth tokens (PASETO v4.public) and WebAuthn verification are crypto-adjacent and not in the approved primitive list.

## Decision

Candidates: a PASETO v4 implementation for tokens (alternative: a small signed token built only from the approved Ed25519 primitive) and a WebAuthn verification crate such as `webauthn-rs`. Neither may be added until a human approves the concrete crate and version here. Not needed before Phase 4.

## Consequences

Blocks Phase 4 `alpha-api` auth work until resolved.
