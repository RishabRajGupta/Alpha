# ADR-0005: Chunk directory is soft state, not in Raft

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E5; v1.0 §8.3, §9

## Context

Replicating `chunk_id -> nodes` through the Raft log does not scale to millions of chunks and turns every announcement into a consensus write.

## Decision

Raft carries only: membership roster, node certificates and revocations, policy versions, ref-log sequencing, replication targets, and per-node holding digests (node ID, epoch, hash of the latest signed announcement). The full chunk directory is authority-local soft state rebuilt from signed announcements and audits, and is rebuildable from scratch.

## Consequences

Authority restarts must be able to rebuild the directory. Directory answers remain hints; clients verify every chunk they download.
