//! `alpha-refs`: Encrypted ref & ref-log state machine (P1-2).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0002`, `ADR-0007`, `ADR-0009`, `ADR-0014`, `ADR-0022`):
//! - `#![no_std]` + `alloc` only; no OS filesystem, threads, clocks, or CSPRNGs.
//! - `#![forbid(unsafe_code)]`.
//! - Compiles cleanly to `wasm32-unknown-unknown`.
//! - Privacy: branch/ref names live only inside `MetadataKey`-encrypted `RefMeta` blobs and are
//!   redacted from `Debug` and excluded from all error messages.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use alpha_crypto::{
    aead_decrypt, aead_encrypt, blake3_hash, ct_eq_bytes, derive_epoch_keys, random_nonce,
    BlindIdKey, CryptoError, DedupSecret, EpochKeys, EpochSecret, IdentityKeys, MetadataKey,
    Plaintext, Rng, SUITE_ID_V1, XCHACHA_NONCE_LEN,
};
use alpha_format::{
    decode_canonical, encode_canonical, validate_nfc_name, CborValue, FormatError, IntMap,
    KeyLogEntry, ObjectId, RefClass, RefLogEntry, SequencedRefLogEntry, SignedObject,
    FORMAT_MAJOR_V1, FORMAT_MINOR_V1,
};
use zeroize::Zeroize;

/// Maximum permitted timestamp skew (`5 minutes` = `300,000 ms`, `format-v1.md` §8).
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

/// Random 128-bit reference identifier (`ADR-0002`).
pub type RefId = [u8; 16];

const AAD_REFMETA_PREFIX: &[u8] = b"alpha/v1/refmeta\0";
const AAD_KEYLOG_PREFIX: &[u8] = b"alpha/v1/keylog\0";

/// Errors returned by `alpha-refs` (`ALPHA-E-REFS-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RefsError {
    /// Requested reference ID or encrypted name was not found.
    #[error("ALPHA-E-REFS-001: reference not found")]
    RefNotFound,
    /// A reference with the same human-readable name or ID already exists.
    #[error("ALPHA-E-REFS-002: reference already exists")]
    RefAlreadyExists,
    /// Compare-and-swap check failed (`old_target` mismatch, duplicate update, or class mismatch).
    #[error("ALPHA-E-REFS-003: atomic ref compare-and-swap failed")]
    CasMismatch,
    /// `seq` did not advance strictly by `+1` (`anti-rollback`).
    #[error("ALPHA-E-REFS-004: non-monotonic or rolled-back ref-log sequence number")]
    InvalidSequence,
    /// `prev_hash` did not match `BLAKE3(previous_canonical_body)` (or `[0; 32]` at `seq == 1`).
    #[error("ALPHA-E-REFS-005: ref-log prev_hash chain mismatch")]
    PrevHashMismatch,
    /// `project_id` in `RefLogEntry` did not match the repository's `project_id`.
    #[error("ALPHA-E-REFS-006: ref-log project_id mismatch")]
    ProjectIdMismatch,
    /// Entry carried an epoch older than the project's active epoch (`stale_epoch`).
    #[error("ALPHA-E-REFS-007: stale epoch rejected")]
    StaleEpoch,
    /// Entry timestamp violated the 5-minute future / monotonic window (`format-v1.md` §8).
    #[error("ALPHA-E-REFS-008: ref-log timestamp exceeds 5-minute clock skew window")]
    TimestampSkew,
    /// Requested epoch secret or identity key is absent from [`KeyStore`].
    #[error("ALPHA-E-REFS-009: epoch {0} secret not found in keystore")]
    EpochNotFound(u64),
    /// Encrypted `RefMeta` or `KeyLogEntry` inner payload failed authentication or schema validation.
    #[error("ALPHA-E-REFS-010: malformed or unauthenticated RefMeta payload")]
    InvalidRefMeta,
    /// Human-readable ref name is empty, non-NFC, contains NUL/control characters, or invalid slashes.
    #[error("ALPHA-E-REFS-011: invalid reference name")]
    InvalidRefName,
    /// `SequencedRefLogEntry` lacked sufficient distinct signatures from trusted authority nodes.
    #[error("ALPHA-E-REFS-012: insufficient valid authority sequencing signatures")]
    InsufficientAuthorityQuorum,
    /// Underlying [`RefStore`] / [`KeyStore`] backend reported an error.
    #[error("ALPHA-E-REFS-013: underlying storage failure: {0}")]
    Storage(&'static str),
    /// Canonical CBOR or `SignedObject` verification failure.
    #[error("ALPHA-E-REFS-014: {0}")]
    Format(#[from] FormatError),
    /// Anti-rollback violation: authority member returned a lower sequence than previously observed (`F2-3`).
    #[error("ALPHA-E-REFS-016: authority rollback detected (observed lower sequence)")]
    RollbackDetected,
    /// Cross-check violation: an authority member is withholding entries / lagging behind peers (`F2-3`).
    #[error("ALPHA-E-REFS-017: authority member gap detected (lagging/withholding member)")]
    MemberGapDetected,
    /// Cross-check violation: authority members disagree on head for the same sequence (`F2-3`).
    #[error("ALPHA-E-REFS-018: authority members disagree on ref head")]
    AuthorityDisagreement,
    /// Cryptographic primitive or AEAD failure.
    #[error("ALPHA-E-REFS-015: {0}")]
    Crypto(#[from] CryptoError),
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-REFS-099: not implemented")]
    NotImplemented,
}

impl RefsError {
    /// Numeric `NNN` part of `ALPHA-E-REFS-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::RefNotFound => 1,
            Self::RefAlreadyExists => 2,
            Self::CasMismatch => 3,
            Self::InvalidSequence => 4,
            Self::PrevHashMismatch => 5,
            Self::ProjectIdMismatch => 6,
            Self::StaleEpoch => 7,
            Self::TimestampSkew => 8,
            Self::EpochNotFound(_) => 9,
            Self::InvalidRefMeta => 10,
            Self::InvalidRefName => 11,
            Self::InsufficientAuthorityQuorum => 12,
            Self::Storage(_) => 13,
            Self::Format(_) => 14,
            Self::Crypto(_) => 15,
            Self::RollbackDetected => 16,
            Self::MemberGapDetected => 17,
            Self::AuthorityDisagreement => 18,
            Self::NotImplemented => 99,
        }
    }
}

/// Injected key storage trait (`CLAUDE.md`, `ADR-0009`).
pub trait KeyStore {
    /// Stores the local principal/device [`IdentityKeys`].
    fn put_identity_keys(&mut self, keys: IdentityKeys) -> Result<(), RefsError>;
    /// Retrieves a duplicate of the stored [`IdentityKeys`].
    fn get_identity_keys(&self) -> Result<IdentityKeys, RefsError>;
    /// Stores an [`EpochSecret`] for `epoch`, updating `current_epoch` if `epoch` is newer.
    fn put_epoch_secret(&mut self, epoch: u64, secret: EpochSecret) -> Result<(), RefsError>;
    /// Retrieves a duplicate of the [`EpochSecret`] for `epoch`.
    fn get_epoch_secret(&self, epoch: u64) -> Result<EpochSecret, RefsError>;
    /// Returns the highest active epoch stored in this keystore.
    fn current_epoch(&self) -> Result<u64, RefsError>;
}

/// Injected reference metadata (ciphertext-only) and ref-log chain storage trait (`CLAUDE.md`, `ADR-0002`).
pub trait RefStore {
    /// Stores `MetadataKey`-encrypted `RefMeta` ciphertext under random 128-bit `ref_id`.
    fn put_ref_meta_ciphertext(
        &mut self,
        ref_id: RefId,
        ciphertext: &[u8],
    ) -> Result<(), RefsError>;
    /// Loads `MetadataKey`-encrypted `RefMeta` ciphertext for `ref_id`.
    fn get_ref_meta_ciphertext(&self, ref_id: &RefId) -> Result<Vec<u8>, RefsError>;
    /// Removes encrypted `RefMeta` for `ref_id`.
    fn delete_ref_meta_ciphertext(&mut self, ref_id: &RefId) -> Result<bool, RefsError>;
    /// Lists all stored 128-bit `RefId`s in deterministic order.
    fn list_ref_ids(&self) -> Result<Vec<RefId>, RefsError>;
    /// Appends canonical `SignedObject<RefLogEntry>` (or `SequencedRefLogEntry`) bytes at `seq`.
    fn append_reflog_bytes(&mut self, seq: u64, canonical_bytes: &[u8]) -> Result<(), RefsError>;
    /// Returns all appended ref-log entry byte blobs in `seq` order (`1..=N`).
    fn list_reflog_bytes(&self) -> Result<Vec<Vec<u8>>, RefsError>;
}

/// Pure `alloc` in-memory [`KeyStore`] (zeroizes all stored keys on drop).
#[derive(Default)]
pub struct InMemoryKeyStore {
    identity: Option<IdentityKeys>,
    epochs: BTreeMap<u64, EpochSecret>,
}

impl InMemoryKeyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for InMemoryKeyStore {
    fn put_identity_keys(&mut self, keys: IdentityKeys) -> Result<(), RefsError> {
        self.identity = Some(keys);
        Ok(())
    }

    fn get_identity_keys(&self) -> Result<IdentityKeys, RefsError> {
        self.identity
            .as_ref()
            .map(IdentityKeys::duplicate)
            .ok_or(RefsError::EpochNotFound(0))
    }

    fn put_epoch_secret(&mut self, epoch: u64, secret: EpochSecret) -> Result<(), RefsError> {
        self.epochs.insert(epoch, secret);
        Ok(())
    }

    fn get_epoch_secret(&self, epoch: u64) -> Result<EpochSecret, RefsError> {
        self.epochs
            .get(&epoch)
            .map(EpochSecret::duplicate)
            .ok_or(RefsError::EpochNotFound(epoch))
    }

    fn current_epoch(&self) -> Result<u64, RefsError> {
        self.epochs
            .keys()
            .next_back()
            .copied()
            .ok_or(RefsError::EpochNotFound(0))
    }
}

/// Pure `alloc` in-memory [`RefStore`].
#[derive(Default)]
pub struct InMemoryRefStore {
    meta: BTreeMap<RefId, Vec<u8>>,
    log: BTreeMap<u64, Vec<u8>>,
}

impl InMemoryRefStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl RefStore for InMemoryRefStore {
    fn put_ref_meta_ciphertext(
        &mut self,
        ref_id: RefId,
        ciphertext: &[u8],
    ) -> Result<(), RefsError> {
        self.meta.insert(ref_id, ciphertext.to_vec());
        Ok(())
    }

    fn get_ref_meta_ciphertext(&self, ref_id: &RefId) -> Result<Vec<u8>, RefsError> {
        self.meta.get(ref_id).cloned().ok_or(RefsError::RefNotFound)
    }

    fn delete_ref_meta_ciphertext(&mut self, ref_id: &RefId) -> Result<bool, RefsError> {
        Ok(self.meta.remove(ref_id).is_some())
    }

    fn list_ref_ids(&self) -> Result<Vec<RefId>, RefsError> {
        Ok(self.meta.keys().copied().collect())
    }

    fn append_reflog_bytes(&mut self, seq: u64, canonical_bytes: &[u8]) -> Result<(), RefsError> {
        let expected = (self.log.len() as u64) + 1;
        if seq != expected {
            return Err(RefsError::InvalidSequence);
        }
        self.log.insert(seq, canonical_bytes.to_vec());
        Ok(())
    }

    fn list_reflog_bytes(&self) -> Result<Vec<Vec<u8>>, RefsError> {
        Ok(self.log.values().cloned().collect())
    }
}

/// Decrypted reference metadata (`ADR-0002`). `Debug` redacts `name` to prevent log leaks.
#[derive(Clone, PartialEq, Eq)]
pub struct RefMeta {
    pub ref_id: RefId,
    pub name: String,
    pub ref_class: RefClass,
    pub created_at_ms: u64,
}

impl Drop for RefMeta {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

impl core::fmt::Debug for RefMeta {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RefMeta")
            .field("ref_id", &self.ref_id)
            .field("name", &"[REDACTED]")
            .field("ref_class", &self.ref_class)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Initializes a Phase 1 `LocalEpoch` (`epoch = 0`, `ADR-0009`) in `keystore` and derives [`EpochKeys`].
pub fn init_local_epoch<R: Rng, K: KeyStore>(
    rng: &mut R,
    keystore: &mut K,
    project_id: &[u8; 16],
) -> Result<EpochKeys, RefsError> {
    let es = EpochSecret::from_rng(rng);
    let keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
    keystore.put_epoch_secret(0, es)?;
    Ok(keys)
}

fn keylog_aad(new_epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_KEYLOG_PREFIX.len() + 8);
    aad.extend_from_slice(AAD_KEYLOG_PREFIX);
    aad.extend_from_slice(&new_epoch.to_be_bytes());
    aad
}

/// Seals epoch `N - 1`'s [`EpochKeys`] and `prev_keylog_id` under epoch `N`'s [`MetadataKey`] (`ADR-0014`).
pub fn seal_key_log_entry<R: Rng>(
    rng: &mut R,
    new_epoch: u64,
    prev_keylog_id: Option<ObjectId>,
    prev_keys: &EpochKeys,
    new_metadata_key: &MetadataKey,
) -> Result<KeyLogEntry, RefsError> {
    if new_epoch == 0 {
        return Err(RefsError::InvalidRefMeta);
    }
    let prev_id_cbor = match prev_keylog_id {
        Some(id) => CborValue::Bytes(id.as_bytes().to_vec()),
        None => CborValue::Null,
    };
    let mut meta_bytes = prev_keys.metadata_key.expose_secret().to_vec();
    let mut dedup_bytes = prev_keys.dedup_secret.expose_secret().to_vec();
    let mut blind_bytes = prev_keys.blind_id_key.expose_secret().to_vec();

    let cbor = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Bytes(meta_bytes.clone())),
        (
            CborValue::Unsigned(1),
            CborValue::Bytes(dedup_bytes.clone()),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Bytes(blind_bytes.clone()),
        ),
        (CborValue::Unsigned(3), prev_id_cbor),
    ]);
    meta_bytes.zeroize();
    dedup_bytes.zeroize();
    blind_bytes.zeroize();

    let encoded = encode_canonical(&cbor)?;
    let pt = Plaintext::new(encoded);
    let nonce = random_nonce(rng);
    let aad = keylog_aad(new_epoch);
    let ct = aead_encrypt(
        SUITE_ID_V1,
        new_metadata_key.expose_secret(),
        &nonce,
        &aad,
        &pt,
    )?;

    let mut wrapped = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ct);

    Ok(KeyLogEntry {
        epoch: new_epoch,
        prev_keylog_id,
        wrapped_prev_keys: wrapped,
    })
}

/// Unwraps a [`KeyLogEntry`] using epoch `entry.epoch`'s [`MetadataKey`] (`ADR-0014`).
pub fn open_key_log_entry(
    entry: &KeyLogEntry,
    current_metadata_key: &MetadataKey,
) -> Result<(Option<ObjectId>, EpochKeys), RefsError> {
    if entry.epoch == 0 || entry.wrapped_prev_keys.len() < XCHACHA_NONCE_LEN {
        return Err(RefsError::InvalidRefMeta);
    }
    let (nonce_slice, ct) = entry.wrapped_prev_keys.split_at(XCHACHA_NONCE_LEN);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);
    let aad = keylog_aad(entry.epoch);

    let pt = aead_decrypt(
        SUITE_ID_V1,
        current_metadata_key.expose_secret(),
        &nonce,
        &aad,
        ct,
    )?;
    let decoded = decode_canonical(pt.expose_plaintext())?;
    let mut map = IntMap::from_cbor(decoded, &[0, 1, 2, 3])?;

    let mut meta_raw = map.req_bytes_fixed::<32>(0)?;
    let mut dedup_raw = map.req_bytes_fixed::<32>(1)?;
    let mut blind_raw = map.req_bytes_fixed::<32>(2)?;
    let inner_prev = map.req_nullable_bytes_fixed::<32>(3)?.map(ObjectId::from);

    let metadata_key = MetadataKey::from_bytes(meta_raw);
    meta_raw.zeroize();
    let dedup_secret = DedupSecret::from_bytes(dedup_raw);
    dedup_raw.zeroize();
    let blind_id_key = BlindIdKey::from_bytes(blind_raw);
    blind_raw.zeroize();

    if inner_prev != entry.prev_keylog_id {
        return Err(RefsError::InvalidRefMeta);
    }

    Ok((
        inner_prev,
        EpochKeys {
            metadata_key,
            dedup_secret,
            blind_id_key,
        },
    ))
}

/// Generates a non-zero random 128-bit `RefId` (`ADR-0002`).
pub fn generate_ref_id<R: Rng>(rng: &mut R) -> RefId {
    let mut id = [0u8; 16];
    rng.fill(&mut id);
    if id == [0u8; 16] {
        id[0] = 1;
    }
    id
}

fn validate_ref_name(name: &str) -> Result<(), RefsError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(RefsError::InvalidRefName);
    }
    for seg in name.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(RefsError::InvalidRefName);
        }
        validate_nfc_name(seg).map_err(|_| RefsError::InvalidRefName)?;
    }
    Ok(())
}

fn refmeta_aad(project_id: &[u8; 16], ref_id: &RefId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_REFMETA_PREFIX.len() + 32);
    aad.extend_from_slice(AAD_REFMETA_PREFIX);
    aad.extend_from_slice(project_id);
    aad.extend_from_slice(ref_id);
    aad
}

/// Encrypts a [`RefMeta`] under `metadata_key` (`nonce_24 || XChaCha20-Poly1305`, `ADR-0002`).
pub fn seal_ref_meta<R: Rng>(
    rng: &mut R,
    metadata_key: &MetadataKey,
    project_id: &[u8; 16],
    meta: &RefMeta,
) -> Result<Vec<u8>, RefsError> {
    validate_ref_name(&meta.name)?;
    let cbor = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::from(FORMAT_MAJOR_V1)),
        (CborValue::Unsigned(1), CborValue::from(FORMAT_MINOR_V1)),
        (
            CborValue::Unsigned(10),
            CborValue::Bytes(meta.ref_id.to_vec()),
        ),
        (CborValue::Unsigned(11), CborValue::Text(meta.name.clone())),
        (
            CborValue::Unsigned(12),
            CborValue::from(meta.ref_class as u8),
        ),
        (CborValue::Unsigned(13), CborValue::from(meta.created_at_ms)),
    ]);
    let encoded = encode_canonical(&cbor)?;
    let pt = Plaintext::new(encoded);
    let nonce = random_nonce(rng);
    let aad = refmeta_aad(project_id, &meta.ref_id);
    let ct = aead_encrypt(SUITE_ID_V1, metadata_key.expose_secret(), &nonce, &aad, &pt)?;

    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts and authenticates a [`RefMeta`] blob under `metadata_key` (`ADR-0002`).
pub fn open_ref_meta(
    metadata_key: &MetadataKey,
    project_id: &[u8; 16],
    expected_ref_id: &RefId,
    ciphertext: &[u8],
) -> Result<RefMeta, RefsError> {
    if ciphertext.len() < XCHACHA_NONCE_LEN {
        return Err(RefsError::InvalidRefMeta);
    }
    let (nonce_slice, ct) = ciphertext.split_at(XCHACHA_NONCE_LEN);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);
    let aad = refmeta_aad(project_id, expected_ref_id);

    let pt = aead_decrypt(SUITE_ID_V1, metadata_key.expose_secret(), &nonce, &aad, ct)?;
    let decoded = decode_canonical(pt.expose_plaintext())?;
    let mut map = IntMap::from_cbor(decoded, &[0, 1, 10, 11, 12, 13])?;
    let major = map.req_u8(0)?;
    let _minor = map.req_u8(1)?;
    if major != FORMAT_MAJOR_V1 {
        return Err(RefsError::InvalidRefMeta);
    }
    let ref_id = map.req_bytes_fixed::<16>(10)?;
    if !ct_eq_bytes(&ref_id, expected_ref_id) {
        return Err(RefsError::InvalidRefMeta);
    }
    let name = map.req_text(11)?;
    validate_ref_name(&name)?;
    let ref_class = RefClass::from_u8(map.req_u8(12)?).map_err(|_| RefsError::InvalidRefMeta)?;
    let created_at_ms = map.req_u64(13)?;

    Ok(RefMeta {
        ref_id,
        name,
        ref_class,
        created_at_ms,
    })
}

/// Creates a new named reference with a random 128-bit `RefId` and stores its encrypted `RefMeta`.
pub fn create_named_ref<R: Rng, S: RefStore>(
    rng: &mut R,
    ref_store: &mut S,
    metadata_key: &MetadataKey,
    project_id: &[u8; 16],
    name: &str,
    ref_class: RefClass,
    created_at_ms: u64,
) -> Result<RefMeta, RefsError> {
    validate_ref_name(name)?;
    if resolve_ref_by_name(ref_store, metadata_key, project_id, name).is_ok() {
        return Err(RefsError::RefAlreadyExists);
    }
    let ref_id = generate_ref_id(rng);
    let meta = RefMeta {
        ref_id,
        name: String::from(name),
        ref_class,
        created_at_ms,
    };
    let ct = seal_ref_meta(rng, metadata_key, project_id, &meta)?;
    ref_store.put_ref_meta_ciphertext(ref_id, &ct)?;
    Ok(meta)
}

/// Renames an existing reference by updating ONLY its encrypted `RefMeta` (`ADR-0002`).
pub fn rename_named_ref<R: Rng, S: RefStore>(
    rng: &mut R,
    ref_store: &mut S,
    metadata_key: &MetadataKey,
    project_id: &[u8; 16],
    ref_id: &RefId,
    new_name: &str,
) -> Result<RefMeta, RefsError> {
    validate_ref_name(new_name)?;
    let existing_ct = ref_store.get_ref_meta_ciphertext(ref_id)?;
    let mut meta = open_ref_meta(metadata_key, project_id, ref_id, &existing_ct)?;
    if meta.name == new_name {
        return Ok(meta);
    }
    if resolve_ref_by_name(ref_store, metadata_key, project_id, new_name).is_ok() {
        return Err(RefsError::RefAlreadyExists);
    }
    meta.name.zeroize();
    meta.name = String::from(new_name);
    let new_ct = seal_ref_meta(rng, metadata_key, project_id, &meta)?;
    ref_store.put_ref_meta_ciphertext(*ref_id, &new_ct)?;
    Ok(meta)
}

/// Resolves a human-readable ref name by decrypting `RefMeta` entries in `ref_store`.
pub fn resolve_ref_by_name<S: RefStore>(
    ref_store: &S,
    metadata_key: &MetadataKey,
    project_id: &[u8; 16],
    name: &str,
) -> Result<RefMeta, RefsError> {
    validate_ref_name(name)?;
    for id in ref_store.list_ref_ids()? {
        let ct = ref_store.get_ref_meta_ciphertext(&id)?;
        let meta = open_ref_meta(metadata_key, project_id, &id, &ct)?;
        if meta.name == name {
            return Ok(meta);
        }
    }
    Err(RefsError::RefNotFound)
}

/// Deterministic project-wide `RefLogEntry` / `SequencedRefLogEntry` hash-chain and CAS state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefLogStateMachine {
    project_id: [u8; 16],
    last_seq: u64,
    last_body_hash: [u8; 32],
    last_timestamp_ms: Option<u64>,
    current_epoch: u64,
    heads: BTreeMap<RefId, (RefClass, ObjectId)>,
}

impl RefLogStateMachine {
    /// Initializes an empty ref-log state machine at `seq = 0`, `epoch = 0`.
    #[must_use]
    pub fn new(project_id: [u8; 16]) -> Self {
        Self {
            project_id,
            last_seq: 0,
            last_body_hash: [0u8; 32],
            last_timestamp_ms: None,
            current_epoch: 0,
            heads: BTreeMap::new(),
        }
    }

    /// Highest verified `seq` applied so far (anti-rollback memory).
    #[must_use]
    pub const fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// `BLAKE3(canonical_cbor(last_entry_body))`, or `[0u8; 32]` when `last_seq == 0`.
    #[must_use]
    pub const fn last_body_hash(&self) -> &[u8; 32] {
        &self.last_body_hash
    }

    /// Highest epoch observed across applied ref-log entries.
    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Current `(RefClass, head_snapshot_id)` for `ref_id`, if present.
    #[must_use]
    pub fn head(&self, ref_id: &RefId) -> Option<(RefClass, ObjectId)> {
        self.heads.get(ref_id).copied()
    }

    /// Borrows all active `(RefId -> (RefClass, ObjectId))` heads.
    #[must_use]
    pub const fn heads(&self) -> &BTreeMap<RefId, (RefClass, ObjectId)> {
        &self.heads
    }

    /// Validates and atomically applies an author-signed `SignedObject<RefLogEntry>` at `now_ms`.
    pub fn apply_signed_entry(
        &mut self,
        entry: &SignedObject<RefLogEntry>,
        now_ms: u64,
    ) -> Result<(), RefsError> {
        entry.verify()?;
        let canonical_body = entry.canonical_body_bytes()?;
        let body_hash = blake3_hash(&canonical_body);
        let body = &entry.body;

        if !ct_eq_bytes(&body.project_id, &self.project_id) {
            return Err(RefsError::ProjectIdMismatch);
        }
        let expected_seq = self
            .last_seq
            .checked_add(1)
            .ok_or(RefsError::InvalidSequence)?;
        if body.seq != expected_seq {
            return Err(RefsError::InvalidSequence);
        }
        if !ct_eq_bytes(&body.prev_hash, &self.last_body_hash) {
            return Err(RefsError::PrevHashMismatch);
        }
        if body.epoch < self.current_epoch {
            return Err(RefsError::StaleEpoch);
        }
        if body.timestamp > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(RefsError::TimestampSkew);
        }
        if let Some(prev_ts) = self.last_timestamp_ms {
            if body.timestamp.saturating_add(MAX_CLOCK_SKEW_MS) < prev_ts {
                return Err(RefsError::TimestampSkew);
            }
        }
        if body.updates.is_empty() {
            return Err(RefsError::CasMismatch);
        }

        // Pre-validate every compare-and-swap update before mutating state (all-or-nothing).
        let mut seen_refs = BTreeSet::new();
        for upd in &body.updates {
            if !seen_refs.insert(upd.ref_id) {
                return Err(RefsError::CasMismatch);
            }
            match self.heads.get(&upd.ref_id) {
                None => {
                    if upd.old_target.is_some() || upd.new_target.is_none() {
                        return Err(RefsError::CasMismatch);
                    }
                }
                Some((existing_class, existing_target)) => {
                    if *existing_class != upd.ref_class || upd.old_target != Some(*existing_target)
                    {
                        return Err(RefsError::CasMismatch);
                    }
                }
            }
        }

        // Commit atomic updates.
        for upd in &body.updates {
            match upd.new_target {
                Some(new_id) => {
                    self.heads.insert(upd.ref_id, (upd.ref_class, new_id));
                }
                None => {
                    self.heads.remove(&upd.ref_id);
                }
            }
        }
        self.last_seq = body.seq;
        self.last_body_hash = body_hash;
        self.last_timestamp_ms = Some(body.timestamp);
        self.current_epoch = body.epoch;
        Ok(())
    }

    /// Validates an authority-sequenced [`SequencedRefLogEntry`], requiring strict author & authority
    /// signatures and at least `min_quorum` distinct signers from `trusted_authority_nodes`.
    pub fn apply_sequenced_entry(
        &mut self,
        entry: &SequencedRefLogEntry,
        now_ms: u64,
        trusted_authority_nodes: &[[u8; 32]],
        min_quorum: usize,
    ) -> Result<(), RefsError> {
        entry.verify_all()?;
        let mut distinct_trusted: BTreeSet<[u8; 32]> = BTreeSet::new();
        for sig in &entry.seq_sigs {
            let is_trusted = trusted_authority_nodes
                .iter()
                .any(|trusted| ct_eq_bytes(trusted, &sig.node_id));
            if is_trusted {
                distinct_trusted.insert(sig.node_id);
            }
        }
        if distinct_trusted.len() < min_quorum {
            return Err(RefsError::InsufficientAuthorityQuorum);
        }
        self.apply_signed_entry(&entry.entry, now_ms)
    }

    /// Reconstructs and verifies the full local ref-log chain from `ref_store`.
    pub fn replay_signed_store<S: RefStore>(
        project_id: [u8; 16],
        ref_store: &S,
    ) -> Result<Self, RefsError> {
        let mut sm = Self::new(project_id);
        for raw in ref_store.list_reflog_bytes()? {
            let signed = SignedObject::<RefLogEntry>::decode_and_verify(&raw)?;
            // During replay from durable log, validate against each entry's own timestamp so
            // historical entries older than 5 minutes still enforce monotonic inter-entry skew.
            sm.apply_signed_entry(&signed, signed.body.timestamp)?;
        }
        Ok(sm)
    }
}

/// Client-side persistent anti-rollback state tracking highest sequence seen per project
/// and per authority member (`F2-3`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AntiRollbackState {
    pub highest_project_seq: BTreeMap<[u8; 16], u64>,
    pub highest_member_seq: BTreeMap<([u8; 16], [u8; 32]), u64>,
}

impl AntiRollbackState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observes a head response `(member_id, seq)` for `project_id`, rejecting rollbacks.
    pub fn observe_member_seq(
        &mut self,
        project_id: [u8; 16],
        member_id: [u8; 32],
        seq: u64,
    ) -> Result<(), RefsError> {
        if let Some(&prev_proj) = self.highest_project_seq.get(&project_id) {
            if seq < prev_proj {
                return Err(RefsError::RollbackDetected);
            }
        }
        if let Some(&prev_mem) = self.highest_member_seq.get(&(project_id, member_id)) {
            if seq < prev_mem {
                return Err(RefsError::RollbackDetected);
            }
        }
        let proj_entry = self.highest_project_seq.entry(project_id).or_insert(0);
        if seq > *proj_entry {
            *proj_entry = seq;
        }
        let mem_entry = self
            .highest_member_seq
            .entry((project_id, member_id))
            .or_insert(0);
        if seq > *mem_entry {
            *mem_entry = seq;
        }
        Ok(())
    }

    pub fn encode_canonical_bytes(&self) -> Result<Vec<u8>, RefsError> {
        let proj_arr: Vec<CborValue> = self
            .highest_project_seq
            .iter()
            .map(|(pid, seq)| {
                CborValue::Array(vec![
                    CborValue::Bytes(pid.to_vec()),
                    CborValue::Unsigned(*seq),
                ])
            })
            .collect();
        let mem_arr: Vec<CborValue> = self
            .highest_member_seq
            .iter()
            .map(|((pid, mid), seq)| {
                CborValue::Array(vec![
                    CborValue::Bytes(pid.to_vec()),
                    CborValue::Bytes(mid.to_vec()),
                    CborValue::Unsigned(*seq),
                ])
            })
            .collect();
        Ok(encode_canonical(&CborValue::Array(vec![
            CborValue::Unsigned(1),
            CborValue::Array(proj_arr),
            CborValue::Array(mem_arr),
        ]))?)
    }

    pub fn decode_canonical_bytes(bytes: &[u8]) -> Result<Self, RefsError> {
        let CborValue::Array(top) = decode_canonical(bytes)? else {
            return Err(RefsError::InvalidRefMeta);
        };
        let (
            Some(CborValue::Unsigned(1)),
            Some(CborValue::Array(proj_arr)),
            Some(CborValue::Array(mem_arr)),
        ) = (top.first(), top.get(1), top.get(2))
        else {
            return Err(RefsError::InvalidRefMeta);
        };
        let mut st = Self::new();
        for item in proj_arr {
            let CborValue::Array(pair) = item else {
                return Err(RefsError::InvalidRefMeta);
            };
            let (Some(CborValue::Bytes(pb)), Some(CborValue::Unsigned(seq))) =
                (pair.first(), pair.get(1))
            else {
                return Err(RefsError::InvalidRefMeta);
            };
            let pid: [u8; 16] = pb
                .as_slice()
                .try_into()
                .map_err(|_| RefsError::InvalidRefMeta)?;
            st.highest_project_seq.insert(pid, *seq);
        }
        for item in mem_arr {
            let CborValue::Array(triple) = item else {
                return Err(RefsError::InvalidRefMeta);
            };
            let (
                Some(CborValue::Bytes(pb)),
                Some(CborValue::Bytes(mb)),
                Some(CborValue::Unsigned(seq)),
            ) = (triple.first(), triple.get(1), triple.get(2))
            else {
                return Err(RefsError::InvalidRefMeta);
            };
            let pid: [u8; 16] = pb
                .as_slice()
                .try_into()
                .map_err(|_| RefsError::InvalidRefMeta)?;
            let mid: [u8; 32] = mb
                .as_slice()
                .try_into()
                .map_err(|_| RefsError::InvalidRefMeta)?;
            st.highest_member_seq.insert((pid, mid), *seq);
        }
        Ok(st)
    }
}

/// Cross-checks head responses `(member_id, seq, head_oid)` from at least 2 distinct authority members (`F2-3`).
/// Errors clearly on rollback, withholding/lagging member gaps, or head disagreements (never silently resolves).
pub fn cross_check_authority_heads(
    state: &mut AntiRollbackState,
    project_id: [u8; 16],
    responses: &[([u8; 32], u64, Option<ObjectId>)],
) -> Result<(u64, Option<ObjectId>), RefsError> {
    let mut distinct_members = BTreeSet::new();
    for (mid, _, _) in responses {
        distinct_members.insert(*mid);
    }
    if distinct_members.len() < 2 {
        return Err(RefsError::InsufficientAuthorityQuorum);
    }

    let mut max_seq = 0u64;
    let mut min_seq = u64::MAX;
    for &(mid, seq, _) in responses {
        if let Some(&prev_proj) = state.highest_project_seq.get(&project_id) {
            if seq < prev_proj {
                return Err(RefsError::RollbackDetected);
            }
        }
        if let Some(&prev_mem) = state.highest_member_seq.get(&(project_id, mid)) {
            if seq < prev_mem {
                return Err(RefsError::RollbackDetected);
            }
        }
        if seq > max_seq {
            max_seq = seq;
        }
        if seq < min_seq {
            min_seq = seq;
        }
    }

    if min_seq != max_seq {
        return Err(RefsError::MemberGapDetected);
    }

    let first_head = responses[0].2;
    for &(_, _, head) in &responses[1..] {
        if head != first_head {
            return Err(RefsError::AuthorityDisagreement);
        }
    }

    for &(mid, seq, _) in responses {
        state.observe_member_seq(project_id, mid, seq)?;
    }

    Ok((max_seq, first_head))
}
