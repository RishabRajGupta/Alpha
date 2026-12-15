# ADR-0015: Compartments deferred to v2

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §3

## Context

Per-path or per-branch secrecy would need a second-level MLS group.

## Decision

The v1 confidentiality boundary is the project. Everyone who can read a project can read all of it. Compartments are deferred to v2. Guidance: put separately sensitive material in its own project inside the same Organization. Cross-project references use ProjectLink (kind 17), resolvable only by members of the target project.

## Consequences

Documentation must state the boundary plainly.
