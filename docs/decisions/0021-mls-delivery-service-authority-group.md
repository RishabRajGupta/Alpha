# ADR-0021: MLS Delivery Service role of the authority group

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §1.1-1.3, §1.9

## Context

v1.0 uses MLS but never says who orders and distributes MLS messages.

## Decision

The authority group is the MLS Delivery Service: it stores and relays only opaque MLS messages (KeyPackages, Proposals, Commits, Welcomes, GroupInfo). In Strict mode the authority is never an MLS member and never holds content keys. One MLS group per project; Raft sequences epoch transitions with compare-and-swap on the source epoch (a loser gets `stale_epoch`, refetches, rebuilds and retries). Proposals are batched for at most 60 s; committers are chosen round-robin among online Security Officer and Main Lead devices, falling back to any Main Lead after 5 minutes; Solo/Team tiers let the proposer commit immediately. Wire messages 17-26 and error codes 11-13 are added to `/alpha/sync/1`.

## Consequences

Accepted Commits are retained forever (small ciphertext). MembershipEvent (kind 13) travels on the Governance ref class (4).
