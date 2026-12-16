//! `alpha-gov`: Policy enforcement, multi-approver CR quorum, CI checks, and audit log (P3-2).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use alpha_crypto::{
    blake3_hash, domains, ed25519_public_key, ed25519_sign_domain, ed25519_verify_domain_strict,
    CryptoError, SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    encode_canonical, Approval, CborValue, CheckResult, CheckStatus, DeploymentRecord, FormatError,
    ObjectId, Rank, SignedObject,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovError {
    #[error("ALPHA-E-GOV-001: cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ALPHA-E-GOV-002: format error: {0}")]
    Format(#[from] FormatError),
    #[error("ALPHA-E-GOV-003: insufficient approvals ({got} < {required})")]
    InsufficientApprovals { got: usize, required: usize },
    #[error("ALPHA-E-GOV-004: duplicate approver identity")]
    DuplicateApprover,
    #[error("ALPHA-E-GOV-005: approver rank below policy minimum")]
    InsufficientRank,
    #[error("ALPHA-E-GOV-006: approval or check snapshot/cr mismatch")]
    TargetMismatch,
    #[error("ALPHA-E-GOV-007: required CI check missing: {0}")]
    RequiredCheckMissing(String),
    #[error("ALPHA-E-GOV-008: CI check failed or pending: {0}")]
    CheckNotPassed(String),
    #[error("ALPHA-E-GOV-009: untrusted reporter or deployer")]
    UntrustedSigner,
    #[error("ALPHA-E-GOV-010: audit log hash chain or signature verification failed")]
    AuditChainBroken,
    #[error("ALPHA-E-GOV-099: not implemented")]
    NotImplemented,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchPolicy {
    pub target_ref_id: [u8; 16],
    pub required_approvals: usize,
    pub min_rank: Rank,
    pub required_checks: Vec<String>,
    pub trusted_reporters: Vec<[u8; 32]>,
    pub trusted_deployers: Vec<[u8; 32]>,
}

/// Evaluates multi-approver quorum and required CI check attestations for a CR head snapshot.
pub fn evaluate_cr_quorum(
    policy: &BranchPolicy,
    cr_id: [u8; 16],
    head_snapshot_id: ObjectId,
    approvals: &[SignedObject<Approval>],
    checks: &[SignedObject<CheckResult>],
) -> Result<(), GovError> {
    let mut seen_approvers = BTreeSet::new();
    for app in approvals {
        app.verify()?;
        if app.body.cr_id != cr_id
            || app.body.head_snapshot_id != head_snapshot_id
            || app.body.target_ref_id != policy.target_ref_id
        {
            return Err(GovError::TargetMismatch);
        }
        if (app.body.rank as u8) < (policy.min_rank as u8) {
            return Err(GovError::InsufficientRank);
        }
        if !seen_approvers.insert(app.body.approver_identity) {
            return Err(GovError::DuplicateApprover);
        }
    }
    if seen_approvers.len() < policy.required_approvals {
        return Err(GovError::InsufficientApprovals {
            got: seen_approvers.len(),
            required: policy.required_approvals,
        });
    }

    let mut passed_checks = BTreeSet::new();
    for chk in checks {
        chk.verify()?;
        if chk.body.cr_id != cr_id || chk.body.head_snapshot_id != head_snapshot_id {
            return Err(GovError::TargetMismatch);
        }
        if !policy.trusted_reporters.is_empty()
            && !policy.trusted_reporters.contains(&chk.signer_public_key)
        {
            return Err(GovError::UntrustedSigner);
        }
        if chk.body.status != CheckStatus::Pass {
            return Err(GovError::CheckNotPassed(chk.body.check_name.clone()));
        }
        passed_checks.insert(chk.body.check_name.clone());
    }

    for req in &policy.required_checks {
        if !passed_checks.contains(req) {
            return Err(GovError::RequiredCheckMissing(req.clone()));
        }
    }

    Ok(())
}

/// Verifies a signed [`DeploymentRecord`] against `policy.trusted_deployers`.
pub fn verify_deployment_record(
    policy: &BranchPolicy,
    record: &SignedObject<DeploymentRecord>,
) -> Result<(), GovError> {
    record.verify()?;
    if !policy.trusted_deployers.is_empty()
        && !policy.trusted_deployers.contains(&record.signer_public_key)
    {
        return Err(GovError::UntrustedSigner);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub event_kind: String,
    pub actor_pk: [u8; 32],
    pub target_id: ObjectId,
    pub timestamp_ms: u64,
    pub signature: [u8; 64],
}

impl AuditRecord {
    fn canonical_body_bytes(&self) -> Result<Vec<u8>, GovError> {
        let val = CborValue::Map(alloc::vec![
            (CborValue::Unsigned(0), CborValue::Unsigned(self.seq)),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(self.prev_hash.to_vec()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Text(self.event_kind.clone()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.actor_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(self.target_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Unsigned(5),
                CborValue::Unsigned(self.timestamp_ms),
            ),
        ]);
        Ok(encode_canonical(&val)?)
    }

    /// Encodes the full signed [`AuditRecord`] to canonical CBOR bytes.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, GovError> {
        let val = CborValue::Map(alloc::vec![
            (CborValue::Unsigned(0), CborValue::Unsigned(self.seq)),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(self.prev_hash.to_vec()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Text(self.event_kind.clone()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.actor_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(self.target_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Unsigned(5),
                CborValue::Unsigned(self.timestamp_ms),
            ),
            (
                CborValue::Unsigned(6),
                CborValue::Bytes(self.signature.to_vec()),
            ),
        ]);
        Ok(encode_canonical(&val)?)
    }

    pub fn hash_link(&self) -> Result<[u8; 32], GovError> {
        Ok(blake3_hash(&self.canonical_body_bytes()?))
    }
}

/// Hash-chained, Ed25519-signed tamper-evident audit log (`P3-2`).
#[derive(Clone, Debug, Default)]
pub struct AuditChain {
    records: Vec<AuditRecord>,
}

impl AuditChain {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
        }
    }

    pub fn append(
        &mut self,
        actor_sk: &SecretKey,
        event_kind: &str,
        target_id: ObjectId,
        timestamp_ms: u64,
    ) -> Result<&AuditRecord, GovError> {
        let seq = u64::try_from(self.records.len() + 1).unwrap_or(u64::MAX);
        let prev_hash = match self.records.last() {
            Some(prev) => prev.hash_link()?,
            None => [0u8; 32],
        };
        let actor_pk = ed25519_public_key(actor_sk);
        let mut rec = AuditRecord {
            seq,
            prev_hash,
            event_kind: String::from(event_kind),
            actor_pk,
            target_id,
            timestamp_ms,
            signature: [0u8; 64],
        };
        let body = rec.canonical_body_bytes()?;
        rec.signature = ed25519_sign_domain(SUITE_ID_V1, domains::SIG_AUDIT, actor_sk, &body)?;
        self.records.push(rec);
        self.records.last().ok_or(GovError::AuditChainBroken)
    }

    pub fn verify_all(&self) -> Result<(), GovError> {
        let mut expected_prev = [0u8; 32];
        for (idx, rec) in self.records.iter().enumerate() {
            let expected_seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            if rec.seq != expected_seq || rec.prev_hash != expected_prev {
                return Err(GovError::AuditChainBroken);
            }
            let body = rec.canonical_body_bytes()?;
            ed25519_verify_domain_strict(
                SUITE_ID_V1,
                domains::SIG_AUDIT,
                &rec.actor_pk,
                &body,
                &rec.signature,
            )
            .map_err(|_| GovError::AuditChainBroken)?;
            expected_prev = blake3_hash(&body);
        }
        Ok(())
    }

    #[must_use]
    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn records_mut(&mut self) -> &mut [AuditRecord] {
        &mut self.records
    }
}
