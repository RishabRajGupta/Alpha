# ADR-0029: Transport Abstraction and Zero-Default-Relay Policy

- **Status:** Accepted
- **Date:** 2026-12-24
- **Source:** Alpha Foundation Completion Specification (Phase F1-1, F1-2)

## Context

`alpha-net` embedded `iroh` with `relay_mode(RelayMode::Default)` and `address_lookup(PkarrPublisher::n0_dns() / DnsAddressLookup::n0_dns())`, which makes implicit outbound connections to third-party `number0` relays and public DNS discovery hosts. It also used an ad-hoc ALPN (`alpha/alp1/1`) and did not enforce a valid, unrevoked `NodeCert` handshake before accepting application frames.

## Decision

1. Introduce an explicit `Transport` trait in `alpha-net` backed by `iroh` (alongside `HttpSyncTransport` and local test transports).
2. Remove the `n0` / `RelayMode::Default` preset: use `RelayMode::Disabled` unless network-configured relay URLs are explicitly provided (`RelayMode::Custom`), and disable third-party public DNS/pkarr discovery by default.
3. Standardize the P2P QUIC ALPN to `b"alpha/sync/1"`.
4. Enforce a valid, unrevoked `NodeCert` mutual/peer handshake before any application sync frame is processed; drop unauthorized, expired, or revoked peers before reading/accepting the first application frame.
5. Expose `alpha network relay add|list|remove` in `alpha-cli` to manage explicit relay URLs per repository/network.

## Consequences

- Zero-knowledge P2P sync never phones home to `number0` infrastructure by default.
- Relay topology is explicit and auditable via `.alpha/` config and `alpha network relay list`.
- Tests verify no outbound connection targets `number0` hosts by default and invalid/revoked `NodeCert` peers are rejected before the first frame.
