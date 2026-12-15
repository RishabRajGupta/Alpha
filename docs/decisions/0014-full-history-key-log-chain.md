# ADR-0014: Full history access via key-log chain

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §1.7

## Context

A member who joins later must read history created under earlier epochs, without re-encrypting data.

## Decision

KeyLogEntry (kind 14): `10 epoch`, `11 prev_keylog_id`, `12 wrapped_prev_keys` = AEAD under epoch N's MetadataKey with a random 192-bit nonce, containing MetadataKey, DedupSecret and BlindIdKey of epoch N-1 plus the id of KeyLogEntry N-1. Each entry is one padded chunk; the authority keeps only the plaintext pointer `keylog_head`. A member joining at epoch E walks the chain backwards. Default `history_access = full`; `from_join` is deferred because it would require a re-encryption job.

## Consequences

A tampered or reordered chain must be detected (test in v1.2 §1.10). Project deletion shreds key-log entries.
