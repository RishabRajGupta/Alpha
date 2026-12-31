//! `SignedObject` envelope (`{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`)
//! and `SequencedRefLogEntry` (`seq_sigs` + Raft position) (`docs/protocols/format-v1.md` §3, §6).

use alloc::{vec, vec::Vec};

use alpha_crypto::{
    domains, ed25519_public_key, ed25519_sign_domain, ed25519_verify_domain_strict, CryptoError,
    SecretKey, SuiteId,
};

use crate::{
    cbor::{decode_canonical, encode_canonical, CborValue, IntMap},
    error::FormatError,
    objects::{
        Approval, AuditEntry, CheckResult, DeploymentRecord, GuestGrant, MembershipEvent, NodeCert,
        ObjectId, ObjectSchema, Policy, ProjectLink, RefLogEntry, Snapshot, Submission,
        TakedownNotice, WorkerLease,
    },
};

/// Trait binding a signable Format v1 object type to its exact ASCII Ed25519 domain string.
pub trait SignableObject: ObjectSchema {
    /// Domain-separation string (`alpha/v1/sig/...`, `docs/protocols/format-v1.md` §3.2).
    const SIGNATURE_DOMAIN: &'static str;
}

macro_rules! impl_signable {
    ($ty:ty, $domain:expr) => {
        impl SignableObject for $ty {
            const SIGNATURE_DOMAIN: &'static str = $domain;
        }
    };
}

impl_signable!(Snapshot, domains::SIG_SNAPSHOT);
impl_signable!(RefLogEntry, domains::SIG_REFLOG_AUTHOR);
impl_signable!(Approval, domains::SIG_APPROVAL);
impl_signable!(Policy, domains::SIG_POLICY);
impl_signable!(NodeCert, domains::SIG_NODECERT);
impl_signable!(AuditEntry, domains::SIG_AUDIT);
impl_signable!(MembershipEvent, domains::SIG_MEMBERSHIP);
impl_signable!(Submission, domains::SIG_SUBMISSION);
impl_signable!(GuestGrant, domains::SIG_GUEST_GRANT);
impl_signable!(ProjectLink, domains::SIG_PROJECT_LINK);
impl_signable!(TakedownNotice, domains::SIG_TAKEDOWN);
impl_signable!(CheckResult, domains::SIG_CHECK_RESULT);
impl_signable!(DeploymentRecord, domains::SIG_DEPLOYMENT);
impl_signable!(WorkerLease, domains::SIG_WORKER_LEASE);

/// Untyped `SignedObject` envelope `{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`
/// used for opaque signed payloads such as `RefLogEntry.ancestry_attestation` (`alpha/v1/sig/ancestry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSignedObject {
    pub body: CborValue,
    pub suite_id: SuiteId,
    pub signer_public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl RawSignedObject {
    /// Signs an arbitrary canonical CBOR `body` under `domain`.
    pub fn sign_cbor(
        suite_id: SuiteId,
        domain: &str,
        secret: &SecretKey,
        body: CborValue,
    ) -> Result<Self, FormatError> {
        let canonical_body = encode_canonical(&body)?;
        // Normalize `body` through canonical decode so map keys inside `self.body` are canonical.
        let normalized_body = decode_canonical(&canonical_body)?;
        let signer_public_key = ed25519_public_key(secret);
        let signature = ed25519_sign_domain(suite_id, domain, secret, &canonical_body)?;
        Ok(Self {
            body: normalized_body,
            suite_id,
            signer_public_key,
            signature,
        })
    }

    /// Strictly verifies the signature against `domain`.
    pub fn verify_domain(&self, domain: &str) -> Result<(), FormatError> {
        let canonical_body = encode_canonical(&self.body)?;
        ed25519_verify_domain_strict(
            self.suite_id,
            domain,
            &self.signer_public_key,
            &canonical_body,
            &self.signature,
        )?;
        Ok(())
    }

    /// Computes `ObjectId = BLAKE3(canonical_cbor(body))` (signature excluded).
    pub fn object_id(&self) -> Result<ObjectId, FormatError> {
        let canonical_body = encode_canonical(&self.body)?;
        Ok(ObjectId::from_canonical_body_bytes(&canonical_body))
    }

    /// Converts to CBOR `{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Unsigned(0), self.body.clone()),
            (CborValue::Unsigned(1), CborValue::from(self.suite_id)),
            (
                CborValue::Unsigned(2),
                CborValue::Bytes(self.signer_public_key.to_vec()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.signature.to_vec()),
            ),
        ])
    }

    /// Parses from CBOR `{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`.
    pub fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let mut map = IntMap::from_cbor(value, &[0, 1, 2, 3])?;
        let body = map.req_value(0)?;
        let suite_id = map.req_u16(1)?;
        let signer_public_key = map.req_bytes_fixed::<32>(2)?;
        let signature = map.req_bytes_fixed::<64>(3)?;
        Ok(Self {
            body,
            suite_id,
            signer_public_key,
            signature,
        })
    }

    /// Encodes to canonical CBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.to_cbor())
    }

    /// Decodes from canonical CBOR bytes without verifying a specific domain.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::from_cbor(decode_canonical(bytes)?)
    }
}

/// Typed `SignedObject<T>` envelope `{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`
/// (`docs/protocols/format-v1.md` §3).
#[derive(Clone, Debug)]
pub struct SignedObject<T: SignableObject> {
    pub body: T,
    raw_body: CborValue,
    pub suite_id: SuiteId,
    pub signer_public_key: [u8; 32],
    pub signature: [u8; 64],
}

impl<T: SignableObject> PartialEq for SignedObject<T> {
    fn eq(&self, other: &Self) -> bool {
        self.body == other.body
            && self.suite_id == other.suite_id
            && self.signer_public_key == other.signer_public_key
            && self.signature == other.signature
    }
}

impl<T: SignableObject> Eq for SignedObject<T> {}

impl<T: SignableObject> SignedObject<T> {
    /// Signs `body` with `secret` using domain `T::SIGNATURE_DOMAIN` and `suite_id`.
    pub fn sign(suite_id: SuiteId, secret: &SecretKey, body: T) -> Result<Self, FormatError> {
        let raw_body = body.to_cbor_body()?;
        let canonical_body = encode_canonical(&raw_body)?;
        let signer_public_key = ed25519_public_key(secret);
        let signature =
            ed25519_sign_domain(suite_id, T::SIGNATURE_DOMAIN, secret, &canonical_body)?;
        Ok(Self {
            body,
            raw_body,
            suite_id,
            signer_public_key,
            signature,
        })
    }

    /// Borrows the preserved canonical CBOR body value (retaining any unknown `>= 100` fields).
    #[must_use]
    pub const fn raw_body(&self) -> &CborValue {
        &self.raw_body
    }

    /// Encodes the preserved body to canonical CBOR bytes.
    pub fn canonical_body_bytes(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.raw_body)
    }

    /// Strictly verifies the signature over `T::SIGNATURE_DOMAIN || 0x00 || suite_id_be || canonical_cbor(body)`.
    pub fn verify(&self) -> Result<(), FormatError> {
        let canonical_body = self.canonical_body_bytes()?;
        ed25519_verify_domain_strict(
            self.suite_id,
            T::SIGNATURE_DOMAIN,
            &self.signer_public_key,
            &canonical_body,
            &self.signature,
        )?;
        Ok(())
    }

    /// Computes `ObjectId = BLAKE3(canonical_cbor(body))` (signature is never part of `ObjectId`).
    pub fn object_id(&self) -> Result<ObjectId, FormatError> {
        let canonical_body = self.canonical_body_bytes()?;
        Ok(ObjectId::from_canonical_body_bytes(&canonical_body))
    }

    /// Converts to CBOR map `{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Unsigned(0), self.raw_body.clone()),
            (CborValue::Unsigned(1), CborValue::from(self.suite_id)),
            (
                CborValue::Unsigned(2),
                CborValue::Bytes(self.signer_public_key.to_vec()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.signature.to_vec()),
            ),
        ])
    }

    /// Parses without verifying signature (prefer [`Self::from_cbor_verified`]).
    pub fn from_cbor_unverified(value: CborValue) -> Result<Self, FormatError> {
        let raw = RawSignedObject::from_cbor(value)?;
        let body = T::from_cbor_body(raw.body.clone())?;
        Ok(Self {
            body,
            raw_body: raw.body,
            suite_id: raw.suite_id,
            signer_public_key: raw.signer_public_key,
            signature: raw.signature,
        })
    }

    /// Parses and strictly verifies under `T::SIGNATURE_DOMAIN`.
    pub fn from_cbor_verified(value: CborValue) -> Result<Self, FormatError> {
        let signed = Self::from_cbor_unverified(value)?;
        signed.verify()?;
        Ok(signed)
    }

    /// Encodes to canonical CBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.to_cbor())
    }

    /// Decodes canonical CBOR bytes and strictly verifies the signature and object kind.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::from_cbor_verified(decode_canonical(bytes)?)
    }
}

/// Authority sequencing signature `[node_id bstr32, signature bstr64]` over
/// `"alpha/v1/sig/reflog-seq" || 0x00 || suite_id || canonical(body) || author_signature`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqSig {
    pub node_id: [u8; 32],
    pub signature: [u8; 64],
}

impl SeqSig {
    fn to_cbor(self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.node_id.to_vec()),
            CborValue::Bytes(self.signature.to_vec()),
        ])
    }

    fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let items = value.into_array()?;
        if items.len() != 2 {
            return Err(FormatError::InvalidFieldValue);
        }
        Ok(Self {
            node_id: items[0].as_bytes_fixed::<32>()?,
            signature: items[1].as_bytes_fixed::<64>()?,
        })
    }
}

/// Raft log coordinates `[term u64, index u64]` stored in key `101` of the sequencing wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaftLogPos {
    pub term: u64,
    pub index: u64,
}

impl RaftLogPos {
    fn to_cbor(self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Unsigned(self.term),
            CborValue::Unsigned(self.index),
        ])
    }

    fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let items = value.into_array()?;
        if items.len() != 2 {
            return Err(FormatError::InvalidFieldValue);
        }
        Ok(Self {
            term: items[0].as_u64()?,
            index: items[1].as_u64()?,
        })
    }
}

/// Sequenced `RefLogEntry` carrying author `SignedObject<RefLogEntry>`, authority `seq_sigs`
/// (key `100`), and optional Raft term/index (key `101`) (`docs/protocols/format-v1.md` §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencedRefLogEntry {
    pub entry: SignedObject<RefLogEntry>,
    pub seq_sigs: Vec<SeqSig>,
    pub raft_pos: Option<RaftLogPos>,
}

impl SequencedRefLogEntry {
    /// Wraps an author-signed `RefLogEntry` prior to adding authority sequencing signatures.
    #[must_use]
    pub const fn new(entry: SignedObject<RefLogEntry>, raft_pos: Option<RaftLogPos>) -> Self {
        Self {
            entry,
            seq_sigs: Vec::new(),
            raft_pos,
        }
    }

    /// Returns the `policy_version` committed inside the signed `RefLogEntry`.
    #[must_use]
    pub const fn policy_version(&self) -> u64 {
        self.entry.body.policy_version
    }

    fn seq_payload(&self) -> Result<Vec<u8>, FormatError> {
        let canonical_body = self.entry.canonical_body_bytes()?;
        let mut payload = Vec::with_capacity(canonical_body.len().saturating_add(64));
        payload.extend_from_slice(&canonical_body);
        payload.extend_from_slice(&self.entry.signature);
        Ok(payload)
    }

    /// Appends an authority node's sequencing signature over
    /// `"alpha/v1/sig/reflog-seq" || 0x00 || suite_id || canonical(body) || author_signature`.
    pub fn add_authority_sig(&mut self, authority_secret: &SecretKey) -> Result<(), FormatError> {
        let payload = self.seq_payload()?;
        let node_id = ed25519_public_key(authority_secret);
        let signature = ed25519_sign_domain(
            self.entry.suite_id,
            domains::SIG_REFLOG_SEQ,
            authority_secret,
            &payload,
        )?;
        self.seq_sigs.push(SeqSig { node_id, signature });
        Ok(())
    }

    /// Verifies the author signature, nested approval/ancestry signatures, and all `seq_sigs`
    /// (requiring at least one authority sequencing signature).
    pub fn verify_all(&self) -> Result<(), FormatError> {
        self.entry.verify()?;
        for approval in &self.entry.body.approvals {
            approval.verify()?;
        }
        if let Some(ref att) = self.entry.body.ancestry_attestation {
            att.verify_domain(domains::SIG_ANCESTRY)?;
        }
        if self.seq_sigs.is_empty() {
            return Err(FormatError::Crypto(CryptoError::SignatureInvalid));
        }
        let payload = self.seq_payload()?;
        for seq_sig in &self.seq_sigs {
            ed25519_verify_domain_strict(
                self.entry.suite_id,
                domains::SIG_REFLOG_SEQ,
                &seq_sig.node_id,
                &payload,
                &seq_sig.signature,
            )?;
        }
        Ok(())
    }

    /// Computes `ObjectId = BLAKE3(canonical_cbor(body))` of the underlying `RefLogEntry`.
    pub fn object_id(&self) -> Result<ObjectId, FormatError> {
        self.entry.object_id()
    }

    /// Converts to CBOR `{0: body, 1: suite_id, 2: signer_pk, 3: author_sig, 100: seq_sigs, 101?: [term, index]}`.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        let mut entries = vec![
            (CborValue::Unsigned(0), self.entry.raw_body().clone()),
            (CborValue::Unsigned(1), CborValue::from(self.entry.suite_id)),
            (
                CborValue::Unsigned(2),
                CborValue::Bytes(self.entry.signer_public_key.to_vec()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.entry.signature.to_vec()),
            ),
            (
                CborValue::Unsigned(100),
                CborValue::Array(self.seq_sigs.iter().copied().map(SeqSig::to_cbor).collect()),
            ),
        ];
        if let Some(ref pos) = self.raft_pos {
            entries.push((CborValue::Unsigned(101), pos.to_cbor()));
        }
        CborValue::Map(entries)
    }

    /// Encodes to canonical CBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.to_cbor())
    }

    /// Decodes canonical CBOR bytes and verifies author, nested, and authority sequencing signatures.
    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = decode_canonical(bytes)?;
        let mut map = IntMap::from_cbor(value.clone(), &[0, 1, 2, 3, 100, 101])?;
        let raw_seq_sigs = map.req_array(100)?;
        let mut seq_sigs = Vec::with_capacity(raw_seq_sigs.len());
        for s in raw_seq_sigs {
            seq_sigs.push(SeqSig::from_cbor(s)?);
        }
        let raft_pos = match map.remove(101) {
            Some(v) => Some(RaftLogPos::from_cbor(v)?),
            None => None,
        };
        let entry = SignedObject::<RefLogEntry>::from_cbor_verified(value)?;
        let sequenced = Self {
            entry,
            seq_sigs,
            raft_pos,
        };
        sequenced.verify_all()?;
        Ok(sequenced)
    }
}

#[cfg(test)]
mod sequenced_policy_version_tests {
    use super::*;
    use crate::{ObjectId, RefClass, RefUpdate};
    use alpha_crypto::{ed25519_generate, Rng, SUITE_ID_V1};

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill(&mut self, dest: &mut [u8]) {
            for b in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 & 0xFF) as u8;
            }
        }
    }

    #[test]
    fn policy_version_is_signed_and_tamper_rejected() {
        let mut rng = TestRng(0x4242);
        let (author_sk, _) = ed25519_generate(&mut rng);
        let (owner_sk, _) = ed25519_generate(&mut rng);
        let entry = SignedObject::sign(
            SUITE_ID_V1,
            &author_sk,
            RefLogEntry {
                project_id: [1u8; 16],
                seq: 1,
                prev_hash: [0u8; 32],
                updates: vec![RefUpdate {
                    ref_id: [2u8; 16],
                    ref_class: RefClass::Main,
                    old_target: None,
                    new_target: Some(ObjectId([3u8; 32])),
                }],
                policy_version: 7,
                epoch: 0,
                approvals: vec![],
                timestamp: 1000,
                manifest_chunk_ids: vec![],
                manifest_ptr_ct: vec![],
                replica_receipts_digest: [0u8; 32],
                ancestry_attestation: None,
            },
        )
        .expect("sign entry");
        let mut seq = SequencedRefLogEntry::new(entry, None);
        seq.add_authority_sig(&owner_sk).expect("auth sig");
        let encoded = seq.encode().expect("encode");
        let decoded = SequencedRefLogEntry::decode_and_verify(&encoded).expect("decode");
        assert_eq!(decoded.policy_version(), 7);
    }
}
