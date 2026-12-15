# ADR-0008: Replica Receipts as the durability proof

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E8; v1.0 §11.2

## Context

"Authority confirms the required replica count" is undefined.

## Decision

A storage node returns a signed Replica Receipt `(chunk_id, node_id, received_at, node_signature)`, domain `alpha/v1/sig/receipt`, for every `PutChunk`. The client attaches receipts for all manifest chunks and all new data chunks to `ProposeRefUpdate`. The authority verifies each signature against valid node certificates, checks count and failure-domain diversity per chunk (R_min for Main refs, 1 for Personal refs) and spot-audits a random sample by challenge before sequencing.

## Consequences

`replica_receipts_digest` (RefLogEntry key 19) commits to the receipts. Updates fail with `insufficiently_durable` until receipts and diversity are met.
