# ADR-0013: License choice

- **Status:** Proposed - HUMAN DECISION PENDING
- **Date:** 2026-12-15
- **Source:** v1.1 §13, §14; v1.0 §21; v1.2 §12

## Context

The licence for core crates versus managed services is a human decision required before the first public release.

## Decision

Default only: Apache-2.0 for core crates (declared in `Cargo.toml` as `license = "Apache-2.0"`). The licence for managed services (AGPL-3.0 or source-available) is undecided. No public release may happen until a human approves this ADR.

## Consequences

Revisit before first public release. Status stays Proposed until the owner signs off.
