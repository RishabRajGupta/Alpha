# Alpha Build Progress

## Phase 0 — COMPLETE (`v0.1.0-phase0`)
- `P0-1`..`P0-9`: **DONE** — Workspace/CI guardrails, secret hygiene, `SUITE_ID_V1` crypto, canonical CBOR, 22 Format v1 schemas & golden vectors, FastCDC + `ALP1`, OpenMLS `wasm32` spike (`ADR-0007`), `alpha-ffi` C ABI/WASM boundary (`cbindgen`), and end-to-end canary harness.

## Phase 1 — Local-Only Encrypted VCS — COMPLETE (`v0.2.0-phase1`)
- `P1-1`..`P1-5`: **DONE** — `alpha-vcs`, `alpha-refs`, `alpha-store`, `alpha-cli` (`alpha`), and Phase 1 `alpha-ffi` / `wasm32` bindings, `proptest`, and log-scrub canary gate.

## Phase 2 — Networked Sync, Authority, Storage Nodes & MLS — COMPLETE
- `P2-1`: **DONE** — Wire protocol framing & canonical CBOR messages (`/alpha/sync/1` in `crates/alpha-proto`, `#![no_std]` + `alloc`, `wasm32` compatible).
- `P2-2`: **DONE** — Production `alpha-mls` Delivery Service (`MlsDeliveryService` CAS `StaleEpoch`, single-use `KeyPackage`s, `ADR-0021`), `MlsDevice` roster verification, 100-epoch catch-up, and `KeyLogEntry` chain (`ADR-0014`).
- `P2-3`: **DONE** — Storage & relay node (`crates/alpha-node`: `/alpha/sync/1` handlers, `ALP1` blinded chunk storage, `alpha/v1/audit-answer`, `ReplicaReceipt` diversity per `ADR-0008`, `ADR-0004` durability, MLS/ref-log relay).
- `P2-4`: **DONE** — Authority group (`crates/alpha-authority`: `#![no_std]` + `alloc`, `wasm32` compatible; Raft `RaftLogPos` sequencing, `SequencedRefLogEntry` quorum signing, multi-ref CAS, `NodeCert` registry/revocation, soft-state chunk directory per `ADR-0005`, and `MlsDeliveryService` `StaleEpoch` enforcement per `ADR-0021`).
- `P2-5`: **DONE** — Sync engine & reconciler (`crates/alpha-net`), Phase 2 `alpha-cli` subcommands (`network`, `storage`, `push`, `pull`, `sync`, `cr`), `alpha-ffi` / `wasm32` Phase 2 bindings (`alpha_sync_session_*`, `WasmSyncSessionId`, `cbindgen` header), chaos/partition tests, and `CanaryGuard` log-scrub exit gate.

## Phase 3 — Collaboration, Governance & Release Hardening — COMPLETE (All Phases `P0`–`P3` 100% Complete)
- `P3-1`: **DONE** — Encrypted inbox (`alpha-collab`, X25519+HKDF+XChaCha20-Poly1305+Ed25519), `GuestGrant` expiry/download-quota enforcement, and `alpha contribute` / `alpha inbox` / `alpha grant` CLI commands (replacing remaining Phase 3 `NotImplemented` exit `6` stubs).
- `P3-2`: **DONE** — Policy enforcement (`alpha-gov`), multi-approver CR quorum, `CheckResult` / `DeploymentRecord` verification, tamper-evident hash-chained `AuditChain`, and `alpha cr approve/check/merge-check` + `alpha audit verify` CLI commands.
- `P3-3`: **DONE** — Phase 3 `alpha-ffi` C ABI (`alpha_inbox_*`, `alpha_grant_*`, `alpha_cr_evaluate_quorum`, `alpha_audit_verify`) and `wasm32` bindings (`wasm_inbox_*`, `wasm_grant_*`, `wasm_cr_*`, `wasm_audit_*`), regenerated `include/alpha_ffi.h`, full-stack Phase 0 → Phase 3 `CanaryGuard` log-scrub gate, and `scripts/ci.sh all` + `verify-ci-guardrails.sh` pass. Ready for `v1.0.0` release tagging.
