//! Exact ASCII domain-separation and KDF `info` strings (`docs/protocols/format-v1.md` §3.2, §4; `ADR-0022`).

// --- Ed25519 signature domain-separation strings ---

/// Snapshot signature (`Snapshot` kind 3, signed by author device key).
pub const SIG_SNAPSHOT: &str = "alpha/v1/sig/snapshot";
/// RefLogEntry author signature (`RefLogEntry` kind 5).
pub const SIG_REFLOG_AUTHOR: &str = "alpha/v1/sig/reflog-author";
/// Approval signature (`Approval` kind 6).
pub const SIG_APPROVAL: &str = "alpha/v1/sig/approval";
/// Policy signature (`Policy` kind 7).
pub const SIG_POLICY: &str = "alpha/v1/sig/policy";
/// NodeCert signature (`NodeCert` kind 8).
pub const SIG_NODECERT: &str = "alpha/v1/sig/nodecert";
/// Authority sequencing signature over a sequenced `RefLogEntry`.
pub const SIG_REFLOG_SEQ: &str = "alpha/v1/sig/reflog-seq";
/// Audit entry signature (`AuditEntry` kind 9).
pub const SIG_AUDIT: &str = "alpha/v1/sig/audit";
/// Storage-node Replica Receipt signature (`ADR-0008`).
pub const SIG_RECEIPT: &str = "alpha/v1/sig/receipt";
/// Author ancestry attestation in Strict mode (`ADR-0003`).
pub const SIG_ANCESTRY: &str = "alpha/v1/sig/ancestry";
/// Identity-to-device key certification.
pub const SIG_DEVICE_CERT: &str = "alpha/v1/sig/device-cert";
/// Governance membership event (`MembershipEvent` kind 13, `v1.2` §1.4).
pub const SIG_MEMBERSHIP: &str = "alpha/v1/sig/membership";
/// External contributor submission (`Submission` kind 15, `v1.2` §2.2).
pub const SIG_SUBMISSION: &str = "alpha/v1/sig/submission";
/// Guest read grant (`GuestGrant` kind 16, `v1.2` §2.2).
pub const SIG_GUEST_GRANT: &str = "alpha/v1/sig/guest-grant";
/// Cross-project reference (`ProjectLink` kind 17, `v1.2` §3).
pub const SIG_PROJECT_LINK: &str = "alpha/v1/sig/project-link";
/// Operator takedown tombstone notice (`TakedownNotice` kind 18, `v1.2` §4.2).
pub const SIG_TAKEDOWN: &str = "alpha/v1/sig/takedown";
/// CI / reporter check result (`CheckResult` kind 19, `v1.2` §3).
pub const SIG_CHECK_RESULT: &str = "alpha/v1/sig/check-result";
/// Signed deployment record (`DeploymentRecord` kind 20, `v1.2` §3).
pub const SIG_DEPLOYMENT: &str = "alpha/v1/sig/deployment";
/// Compute scheduler worker lease (`WorkerLease` kind 21, `v1.2` §3).
pub const SIG_WORKER_LEASE: &str = "alpha/v1/sig/worker-lease";
/// Signed binary release manifest (`v1.2` §3).
pub const SIG_RELEASE: &str = "alpha/v1/sig/release";
/// Signed web-bundle release manifest (`v1.2` §4.1, `ADR-0017`).
pub const SIG_WEB_MANIFEST: &str = "alpha/v1/sig/web-manifest";
/// Control-plane challenge authentication (`v1.1` §9.3).
pub const SIG_AUTH: &str = "alpha/v1/sig/auth";

// --- Key derivation & keyed-hash domain strings ---

/// HKDF info for `MetadataKey` (`docs/protocols/format-v1.md` §4).
pub const HKDF_METADATA_KEY: &str = "alpha/v1/metadata-key";
/// HKDF info for `DedupSecret` (`docs/protocols/format-v1.md` §4).
pub const HKDF_DEDUP_SECRET: &str = "alpha/v1/dedup-secret";
/// HKDF info for `BlindIdKey` (`docs/protocols/format-v1.md` §4).
pub const HKDF_BLIND_ID_KEY: &str = "alpha/v1/blind-id-key";
/// HKDF info for `KeyGrant` and ingest sealing (`ADR-0012`).
pub const HKDF_KEYGRANT: &str = "alpha/v1/keygrant";
/// HKDF info for encrypted CI build cache key (`v1.2` §7.3).
pub const HKDF_CACHE_KEY: &str = "alpha/v1/cache-key";

/// BLAKE3 keyed-hash prefix for per-chunk `ContentKey` (`docs/protocols/format-v1.md` §4).
pub const CHUNK_KEY: &str = "alpha/v1/chunk-key";
/// BLAKE3 keyed-hash input for deterministic 24-byte chunk nonce (`ADR-0001`).
pub const CHUNK_NONCE: &str = "alpha/v1/chunk-nonce";
/// BLAKE3 keyed-hash prefix for storage challenge-audit responses (`docs/protocols/format-v1.md` §7).
pub const AUDIT_ANSWER: &str = "alpha/v1/audit-answer";
