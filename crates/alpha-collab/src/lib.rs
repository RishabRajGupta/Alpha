//! `alpha-collab`: Encrypted inbox, `GuestGrant` enforcement, and external contributions (P3-1).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use alpha_crypto::{
    aead_decrypt, aead_encrypt_slice, blake3_hash, domains, ed25519_public_key,
    ed25519_sign_domain, ed25519_verify_domain_strict, hkdf_sha256_32, random_nonce,
    x25519_diffie_hellman, x25519_generate, x25519_public_key, CryptoError, Plaintext, Rng,
    SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, GuestGrant, ObjectId, SignedObject,
};

const INBOX_KDF_INFO: &[u8] = b"alpha/v1/inbox-aead";

/// Errors returned by `alpha-collab` (`ALPHA-E-COLLAB-*`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CollabError {
    #[error("ALPHA-E-COLLAB-001: cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ALPHA-E-COLLAB-002: format error: {0}")]
    Format(#[from] FormatError),
    #[error("ALPHA-E-COLLAB-003: guest grant expired")]
    GrantExpired,
    #[error("ALPHA-E-COLLAB-004: guest grant download quota exceeded")]
    DownloadQuotaExceeded,
    #[error("ALPHA-E-COLLAB-005: guest grant recipient mismatch")]
    GrantRecipientMismatch,
    #[error("ALPHA-E-COLLAB-006: inbox message authentication or decryption failed")]
    InboxAuthFailed,
    #[error("ALPHA-E-COLLAB-099: not implemented")]
    NotImplemented,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionPayload {
    pub id: [u8; 16],
    pub target_branch: String,
    pub message: String,
    pub snapshot_id: ObjectId,
    pub bundle_bytes: Vec<u8>,
    pub timestamp_ms: u64,
}

impl ContributionPayload {
    fn to_cbor_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let val = CborValue::Map(alloc::vec![
            (CborValue::Unsigned(0), CborValue::Bytes(self.id.to_vec())),
            (
                CborValue::Unsigned(1),
                CborValue::Text(self.target_branch.clone()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Text(self.message.clone()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.snapshot_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(self.bundle_bytes.clone()),
            ),
            (
                CborValue::Unsigned(5),
                CborValue::Unsigned(self.timestamp_ms),
            ),
        ]);
        Ok(encode_canonical(&val)?)
    }

    fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, CollabError> {
        let val = decode_canonical(bytes)?;
        let CborValue::Map(m) = val else {
            return Err(CollabError::Format(FormatError::MalformedCbor));
        };
        let id = req_bytes_fixed::<16>(&m, 0)?;
        let target_branch = req_text(&m, 1)?;
        let message = req_text(&m, 2)?;
        let snap_bytes = req_bytes_fixed::<32>(&m, 3)?;
        let bundle_bytes = req_bytes(&m, 4)?;
        let timestamp_ms = req_u64(&m, 5)?;
        Ok(Self {
            id,
            target_branch,
            message,
            snapshot_id: ObjectId(snap_bytes),
            bundle_bytes,
            timestamp_ms,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedInboxMessage {
    pub sender_identity_pk: [u8; 32],
    pub recipient_agreement_pk: [u8; 32],
    pub ephemeral_agreement_pk: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedInboxMessage {
    pub sender_identity_pk: [u8; 32],
    pub payload: ContributionPayload,
}

impl EncryptedInboxMessage {
    fn aad_bytes(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(96);
        aad.extend_from_slice(&self.sender_identity_pk);
        aad.extend_from_slice(&self.recipient_agreement_pk);
        aad.extend_from_slice(&self.ephemeral_agreement_pk);
        aad
    }

    fn sig_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + 24 + self.ciphertext.len());
        out.extend_from_slice(&self.sender_identity_pk);
        out.extend_from_slice(&self.recipient_agreement_pk);
        out.extend_from_slice(&self.ephemeral_agreement_pk);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, CollabError> {
        let val = CborValue::Map(alloc::vec![
            (
                CborValue::Unsigned(0),
                CborValue::Bytes(self.sender_identity_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(self.recipient_agreement_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Bytes(self.ephemeral_agreement_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.nonce.to_vec())
            ),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(self.ciphertext.clone()),
            ),
            (
                CborValue::Unsigned(5),
                CborValue::Bytes(self.signature.to_vec()),
            ),
        ]);
        Ok(encode_canonical(&val)?)
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, CollabError> {
        let val = decode_canonical(bytes)?;
        let CborValue::Map(m) = val else {
            return Err(CollabError::Format(FormatError::MalformedCbor));
        };
        Ok(Self {
            sender_identity_pk: req_bytes_fixed::<32>(&m, 0)?,
            recipient_agreement_pk: req_bytes_fixed::<32>(&m, 1)?,
            ephemeral_agreement_pk: req_bytes_fixed::<32>(&m, 2)?,
            nonce: req_bytes_fixed::<24>(&m, 3)?,
            ciphertext: req_bytes(&m, 4)?,
            signature: req_bytes_fixed::<64>(&m, 5)?,
        })
    }
}

/// Seals and signs a [`ContributionPayload`] to `recipient_agreement_pk`.
pub fn seal_inbox_message<R: Rng>(
    rng: &mut R,
    sender_signing_sk: &SecretKey,
    recipient_agreement_pk: [u8; 32],
    payload: &ContributionPayload,
) -> Result<EncryptedInboxMessage, CollabError> {
    let sender_identity_pk = ed25519_public_key(sender_signing_sk);
    let (eph_sk, eph_pk) = x25519_generate(rng);
    let shared = x25519_diffie_hellman(SUITE_ID_V1, &eph_sk, &recipient_agreement_pk)?;
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(&eph_pk);
    salt.extend_from_slice(&recipient_agreement_pk);
    let aead_key = hkdf_sha256_32(shared.expose_secret(), &salt, INBOX_KDF_INFO)?;
    let nonce = random_nonce(rng);

    let mut msg = EncryptedInboxMessage {
        sender_identity_pk,
        recipient_agreement_pk,
        ephemeral_agreement_pk: eph_pk,
        nonce,
        ciphertext: Vec::new(),
        signature: [0u8; 64],
    };
    let pt_bytes = payload.to_cbor_bytes()?;
    let aad = msg.aad_bytes();
    msg.ciphertext = aead_encrypt_slice(
        SUITE_ID_V1,
        aead_key.expose_secret(),
        &nonce,
        &aad,
        &pt_bytes,
    )?;
    let sig_payload = msg.sig_payload();
    msg.signature = ed25519_sign_domain(
        SUITE_ID_V1,
        domains::SIG_SUBMISSION,
        sender_signing_sk,
        &sig_payload,
    )?;
    Ok(msg)
}

/// Verifies sender signature, checks recipient key, and decrypts an [`EncryptedInboxMessage`].
pub fn open_inbox_message(
    recipient_agreement_sk: &SecretKey,
    msg: &EncryptedInboxMessage,
) -> Result<DecryptedInboxMessage, CollabError> {
    let expected_pk = x25519_public_key(recipient_agreement_sk);
    if expected_pk != msg.recipient_agreement_pk {
        return Err(CollabError::InboxAuthFailed);
    }
    let sig_payload = msg.sig_payload();
    ed25519_verify_domain_strict(
        SUITE_ID_V1,
        domains::SIG_SUBMISSION,
        &msg.sender_identity_pk,
        &sig_payload,
        &msg.signature,
    )
    .map_err(|_| CollabError::InboxAuthFailed)?;

    let shared = x25519_diffie_hellman(
        SUITE_ID_V1,
        recipient_agreement_sk,
        &msg.ephemeral_agreement_pk,
    )?;
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(&msg.ephemeral_agreement_pk);
    salt.extend_from_slice(&msg.recipient_agreement_pk);
    let aead_key = hkdf_sha256_32(shared.expose_secret(), &salt, INBOX_KDF_INFO)?;
    let aad = msg.aad_bytes();
    let pt: Plaintext<Vec<u8>> = aead_decrypt(
        SUITE_ID_V1,
        aead_key.expose_secret(),
        &msg.nonce,
        &aad,
        &msg.ciphertext,
    )
    .map_err(|_| CollabError::InboxAuthFailed)?;
    let payload = ContributionPayload::from_cbor_bytes(pt.expose_plaintext())?;
    Ok(DecryptedInboxMessage {
        sender_identity_pk: msg.sender_identity_pk,
        payload,
    })
}

/// Signs a [`GuestGrant`] (`alpha/v1/sig/guest-grant`).
pub fn issue_guest_grant(
    author_signing_sk: &SecretKey,
    guest_identity: [u8; 32],
    snapshot_id: ObjectId,
    sealed_chunkrefs: Vec<u8>,
    expires_at: u64,
    max_downloads: u64,
) -> Result<SignedObject<GuestGrant>, CollabError> {
    let grant = GuestGrant {
        guest_identity,
        snapshot_id,
        sealed_chunkrefs,
        expires_at,
        max_downloads,
    };
    Ok(SignedObject::sign(SUITE_ID_V1, author_signing_sk, grant)?)
}

/// Stateful download-quota & expiry enforcer for [`SignedObject<GuestGrant>`].
#[derive(Default)]
pub struct GuestGrantTracker {
    downloads: BTreeMap<[u8; 32], u64>,
}

impl GuestGrantTracker {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            downloads: BTreeMap::new(),
        }
    }

    pub fn consume_download(
        &mut self,
        grant: &SignedObject<GuestGrant>,
        guest_pk: &[u8; 32],
        now_ms: u64,
    ) -> Result<u64, CollabError> {
        grant.verify()?;
        if &grant.body.guest_identity != guest_pk {
            return Err(CollabError::GrantRecipientMismatch);
        }
        if now_ms > grant.body.expires_at {
            return Err(CollabError::GrantExpired);
        }
        let grant_id = blake3_hash(&grant.signature);
        let count = self.downloads.entry(grant_id).or_insert(0);
        if *count >= grant.body.max_downloads {
            return Err(CollabError::DownloadQuotaExceeded);
        }
        *count += 1;
        Ok(*count)
    }
}

fn req_bytes(map: &[(CborValue, CborValue)], key: u64) -> Result<Vec<u8>, CollabError> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(ku), CborValue::Bytes(bs)) if *ku == key => Some(bs.clone()),
            _ => None,
        })
        .ok_or(CollabError::Format(FormatError::InvalidFieldValue))
}

fn req_bytes_fixed<const N: usize>(
    map: &[(CborValue, CborValue)],
    key: u64,
) -> Result<[u8; N], CollabError> {
    req_bytes(map, key)?
        .try_into()
        .map_err(|_| CollabError::Format(FormatError::InvalidFieldValue))
}

fn req_text(map: &[(CborValue, CborValue)], key: u64) -> Result<String, CollabError> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(ku), CborValue::Text(s)) if *ku == key => Some(s.clone()),
            _ => None,
        })
        .ok_or(CollabError::Format(FormatError::InvalidFieldValue))
}

fn req_u64(map: &[(CborValue, CborValue)], key: u64) -> Result<u64, CollabError> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(ku), CborValue::Unsigned(n)) if *ku == key => Some(*n),
            _ => None,
        })
        .ok_or(CollabError::Format(FormatError::InvalidFieldValue))
}
