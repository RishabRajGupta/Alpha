# ADR-0010: Approval binding: fast-forward or deterministic clean merge

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E11, §8.4; v1.0 §7.3, §7.4 step 4

## Context

v1.0 binds approvals both to the head snapshot ID and to the new snapshot ID. A merge commit has a new ID no approver ever saw, so both cannot hold.

## Decision

Approvals bind to the source-branch head (`head_snapshot_id`). A Main update is valid only as (1) fast-forward (`new == head_snapshot_id`) or (2) a deterministic merge: `new` has parents `[old_main_tip, head_snapshot_id]` and a tree equal to the output of the specified three-way merge engine with zero conflicts; verifiers recompute and reject any difference. Conflicts are never resolved at merge time: the author merges Main into the source branch, pushes (invalidating approvals) and the CR is re-approved.

## Consequences

Nobody can smuggle unreviewed content through a conflict resolution. The merge engine becomes part of the verification contract.
