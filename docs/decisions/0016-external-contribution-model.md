# ADR-0016: External contribution model

- **Status:** Accepted (built in Phase 4)
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §2

## Context

`security.third_party_contribution` exists in v1.0 but has no mechanism.

## Decision

`contribution.external = off | inbox | guest`, default off; enabling needs a Main Lead supermajority plus the time-lock; the Founder or a Security Officer can kill-switch it immediately. Objects: GuestGrant (kind 16) and Submission (kind 15). Guests fetch via an Edge-class Guest Gateway and never receive a NodeCert. A Maintainer accepts a Submission and re-signs it as sponsor on a Side ref `ext/<n>` with an `external_author` trailer; the sponsor cannot approve the resulting CR. Inbox cap 256 MiB, per-identity rate limits; code from external submissions runs only on trust level 0 workers.

## Consequences

Designed now so object kinds and domains are reserved in format v1.
