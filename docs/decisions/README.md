# Architecture Decision Records

One file per decision, `NNNN-slug.md`, copied from `0000-template.md`. Phase 0 creates ADR-0001 to ADR-0022. ADR-0013 and ADR-0020 are intentionally **Proposed**: they need a human decision (v1.2 §12).

- [ADR-0001](0001-deterministic-chunk-nonce.md): Deterministic chunk nonce for intra-epoch dedup - *Accepted*
- [ADR-0002](0002-random-ref-ids.md): Random 128-bit ref IDs - *Accepted*
- [ADR-0003](0003-ancestry-attestation-strict-mode.md): Ancestry attestation in Strict mode - *Accepted*
- [ADR-0004](0004-single-copy-amber-state.md): Single-copy (amber) durability state for one-laptop projects - *Accepted*
- [ADR-0005](0005-chunk-directory-soft-state.md): Chunk directory is soft state, not in Raft - *Accepted*
- [ADR-0006](0006-approval-thresholds-soloauthor.md): Approval thresholds with SoloAuthor exemption and t_eff - *Accepted*
- [ADR-0007](0007-mls-in-alpha-mls-wasm32-gate.md): MLS in alpha-mls; wasm32 spike gate - *Accepted (spike P0-7 passed; see Spike result)*
- [ADR-0008](0008-replica-receipts-durability-proof.md): Replica Receipts as the durability proof - *Accepted*
- [ADR-0009](0009-local-epoch-before-mls.md): LocalEpoch before MLS, converted on network creation - *Accepted*
- [ADR-0010](0010-approval-binding-merge.md): Approval binding: fast-forward or deterministic clean merge - *Accepted*
- [ADR-0011](0011-hmac-sha256-webhooks-only.md): HMAC-SHA256 for webhooks only - *Accepted*
- [ADR-0012](0012-keygrant-ingest-sealing-audit-scope.md): KeyGrant and ingest-key sealing constructions (audit scope) - *Accepted*
- [ADR-0013](0013-license-choice.md): License choice - *Proposed - HUMAN DECISION PENDING*
- [ADR-0014](0014-full-history-key-log-chain.md): Full history access via key-log chain - *Accepted*
- [ADR-0015](0015-compartments-deferred-v2.md): Compartments deferred to v2 - *Accepted*
- [ADR-0016](0016-external-contribution-model.md): External contribution model - *Accepted (built in Phase 4)*
- [ADR-0017](0017-signed-web-bundle.md): Signed web bundle - *Accepted (built in Phase 4)*
- [ADR-0018](0018-erasure-semantics.md): Erasure semantics - *Accepted*
- [ADR-0019](0019-sso-and-scim-model.md): SSO and SCIM model - *Accepted (built in Phase 6)*
- [ADR-0020](0020-paseto-and-webauthn-crates.md): PASETO and WebAuthn crates - *Proposed - crate choice needs human-approved ADR before use*
- [ADR-0021](0021-mls-delivery-service-authority-group.md): MLS Delivery Service role of the authority group - *Accepted*
- [ADR-0022](0022-rename-to-alpha.md): Rename DevMesh to Alpha - *Accepted*
