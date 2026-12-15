# ADR-0003: Ancestry attestation in Strict mode

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E3; v1.0 §7.4 step 5

## Context

In Strict mode snapshots are encrypted, so the authority cannot verify that a new ref value descends from the old value.

## Decision

The authority enforces signatures, approval thresholds and eligibility, compare-and-swap on the old value, policy version, sequence and durability. Ancestry is enforced by the author's signed `ancestry_attestation` (RefLogEntry key 100, domain `alpha/v1/sig/ancestry`) and verified for real by every client on fetch, using the decrypted snapshot DAG.

## Consequences

A false attestation is a signed, attributable offence recorded in the audit log. Clients, not the authority, are the ancestry verifiers.
