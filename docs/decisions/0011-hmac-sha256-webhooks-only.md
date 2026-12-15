# ADR-0011: HMAC-SHA256 for webhooks only

- **Status:** Accepted
- **Date:** 2026-12-15
- **Source:** v1.1 §9.7, §12.7

## Context

Webhook receivers expect an HMAC-SHA256 signature header for interoperability, and HMAC is not in the v1.0 primitive list.

## Decision

Add the `hmac` crate for webhook signatures only (`X-ALPHA-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t || "." || body)>`). It must not be used anywhere else; all other keyed hashing uses BLAKE3 keyed mode or HKDF.

## Consequences

One more crate in `cargo deny` scope. Receivers reject `t` outside a 5-minute window and de-duplicate on event ID.
