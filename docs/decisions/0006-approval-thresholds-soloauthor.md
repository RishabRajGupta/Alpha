# ADR-0006: Approval thresholds with SoloAuthor exemption and t_eff

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E6, §8.1; v1.0 §7.3

## Context

With 2 Main Leads the majority threshold is 2 but the author cannot approve, leaving 1 eligible approver; a solo founder cannot approve their own work.

## Decision

Effective threshold `t_eff = min(t(n), n - [author holds this rank])`. If the author is the only holder of a required rank, that stage is satisfied by the author's own approval flagged `SoloAuthor` (Approval key 100); verifiers reject the flag as soon as a second holder of that rank exists in the roster at the entry's timestamp. Stage 1 `k(n)`: 1 if n < 5 else ceil(n/2). Stage 2 `m(n)`: 1 if n = 1 else ceil((n+1)/2). Policy change `s(n) = ceil(2n/3)`. The table in v1.1 §8.1 is normative and table-tested.

## Consequences

The k(n) jump from 1 to 3 between n = 4 and n = 5 is deliberate; changing it needs an ADR and a policy version.
