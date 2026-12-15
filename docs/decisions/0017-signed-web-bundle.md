# ADR-0017: Signed web bundle

- **Status:** Accepted (built in Phase 4)
- **Date:** 2026-12-15
- **Source:** v1.2 Part B §4.1

## Context

A server that serves the web app can serve malicious JavaScript; SRI and CSP do not stop that.

## Decision

Verified delivery: a CBOR release manifest `{version, created, assets: [[path, blake3]]}` signed with the network release key (domains `alpha/v1/sig/release`, `alpha/v1/sig/web-manifest`); a dependency-free `loader.js` under 10 KB installs a service worker that verifies every asset and refuses mismatches. Invites carry `release_pubkey` and `web_bundle_root_hash`; a first visit without an invite is trust-on-first-use and the UI says so. Updates must be signed by the same key with a higher version; only patch versions may auto-apply, only if the user allows it. Optional Tauri desktop shell for high assurance.

## Consequences

Residual risks to document: first-visit trust, malicious browser extensions, XSS in dependencies.
