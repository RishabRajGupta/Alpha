# ADR-0001: Deterministic chunk nonce for intra-epoch dedup

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E1; v1.0 §5.3, §5.5, §6.2

## Context

v1.0 derives a per-chunk content key from the plaintext hash but also mandates random nonces. Random nonces make identical plaintext produce different ciphertext and different chunk IDs, so deduplication silently never happens.

## Decision

Chunk nonces are synthetic: `nonce = BLAKE3_keyed(content_key, "alpha/v1/chunk-nonce")[0..24]`. The content key is itself a keyed hash of the plaintext, so a (key, nonce) pair is only ever used with one plaintext and nonce reuse cannot occur. This applies to chunks only; manifests, issues, comments and all other metadata ciphertext keep random 192-bit nonces under the MetadataKey. Cross-epoch dedup uses an encrypted local index `plaintext_hash -> ChunkRef` kept inside the MetadataKey domain.

## Consequences

Dedup is exact within one epoch. Chunk IDs differ across epochs by design (BlindIdKey rotates). The nonce derivation is covered by golden vectors and the Python cross-check.
