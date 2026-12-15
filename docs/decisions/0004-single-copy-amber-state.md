# ADR-0004: Single-copy (amber) durability state for one-laptop projects

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 E4; v1.0 §1 principle 4, §8.4

## Context

Principle 4 says one laptop must be enough, but the Solo tier needs R_min = 2, so a fresh single-machine project would be permanently red.

## Decision

Add a Local-Only durability state. A project with fewer than R_min eligible durable nodes AND whose owner explicitly accepted single-copy risk at creation is shown amber, labelled `Single copy: no redundancy`, and never red. Red (Under-Replicated) is reserved for projects that previously met R_min or did not accept the risk. `alpha init` prints the warning and offers `alpha storage add` as the next step. CLI exit code 9 covers this warning state.

## Consequences

A solo developer can start with one machine without a permanent red status, while the risk stays visible and non-dismissible.
