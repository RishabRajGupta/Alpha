# ADR-0032: Phase Numbering Map (`P0`–`P3` vs Foundation `F1`–`F3`)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Source:** Alpha Foundation Completion Specification (Phase F1-1)

## Context

Initial implementation followed `P0`–`P3` (with `v0.1.0-phase0`, `v0.2.0-phase1`, `v0.3.0-phase2`, and Phase 3 + `alpha-desktop`/`alpha-server` additions), while the Alpha Foundation Completion Specification defines remediation and hardening phases `F1`–`F3` before Phases 4–7.

## Decision

Establish the canonical phase numbering map:
- `P0`–`P3`: Initial MVP & Desktop/Relay implementation (cryptography, format, chunking, local VCS, P2P/HTTP sync, collaboration, governance, desktop app).
- `F1`: Verification foundation and cleanup (characterization tests, ADRs, transport/NodeCert hardening, `alpha-sim`, fuzzing, chaos skeletons, panic/unwrap cleanup, dependency governance, Criterion baselines).
- `F2`: Storage (`meta.db`), performance, and correctness remediation.
- `F3`: Chaos execution, security audit readiness, and release gate before Phases 4–7.

## Consequences

- `PROGRESS.md` tracks both historical `P0`–`P3` milestones and honest met-vs-open status for `F1`–`F3`.
