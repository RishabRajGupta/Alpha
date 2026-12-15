# ADR-0009: LocalEpoch before MLS, converted on network creation

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 §4.1

## Context

Phase 1 has no MLS yet, but keys must still follow the §2.4 derivation so nothing is re-encrypted later.

## Decision

A local-only repository gets a LocalEpoch (epoch 0): a random 32-byte exporter secret `ES` stored in the KeyStore and run through the same §2.4 derivation. When the repo joins a network (Phase 2), `alpha network create` starts a real MLS group at epoch 1 and the epoch-0 keys are placed in the key log.

## Consequences

No re-encryption on network creation; old history stays readable.
