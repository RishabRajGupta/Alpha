//! `alpha-store`: Local `.alpha/` crash-safe encrypted repository store, Argon2id `KeyStore`,
//! `.alphabundle` offline export/import, and single-copy amber durability (`ADR-0004`).
//!
//! Privacy & safety rules (`CLAUDE.md`, `ADR-0002`, `ADR-0004`, `ADR-0009`, `ADR-0022`):
//! - `#![forbid(unsafe_code)]`.
//! - Every secret key on disk lives inside `.alpha/keystore.bin` (Argon2id + XChaCha20-Poly1305).
//! - Every object in `.alpha/objects/` and `.alphabundle` is AEAD-encrypted under `MetadataKey`,
//!   every chunk in `.alpha/chunks/` is `ALP1`-sealed, and every ref name in `.alpha/refs/meta/`
//!   is `MetadataKey`-encrypted `RefMeta`. Zero filenames, branch names, commit messages, keys,
//!   or file plaintexts ever appear on disk in cleartext or in error messages.
#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
pub mod identity_store;
#[cfg(not(target_arch = "wasm32"))]
pub mod meta_db;
#[cfg(not(target_arch = "wasm32"))]
pub mod policy;
#[cfg(not(target_arch = "wasm32"))]
pub mod project_index;
#[cfg(not(target_arch = "wasm32"))]
pub use identity_store::{
    os_keychain_backend_label, IdentityRecord, KeychainIdentityStore, ENV_IDENTITY_PASSPHRASE,
    ENV_IDENTITY_SEED_HEX, KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE,
};
#[cfg(not(target_arch = "wasm32"))]
pub use meta_db::{upgrade_repo_to_meta_db, MetaDb, UpgradeReport};
#[cfg(not(target_arch = "wasm32"))]
pub use policy::{
    glob_match, load_or_init_policy, load_policy, policy_path, save_policy, BranchRule,
    MemberRecord, PolicyManifest, Role, TeamRecord, POLICY_FILE_NAME,
};
#[cfg(not(target_arch = "wasm32"))]
pub use project_index::{ProjectIndexEntry, ProjectIndexStore};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alpha_chunker::{parse_header, ChunkError};
use alpha_crypto::{
    aead_decrypt, aead_encrypt, argon2id_derive_key, blake3_keyed, ct_eq_bytes, derive_epoch_keys,
    ed25519_generate, hkdf_sha256_32, identity_from_seed, random_nonce, x25519_diffie_hellman,
    x25519_generate, Argon2idParams, CryptoError, EpochKeys, EpochSecret, IdentityKeys, Plaintext,
    Rng, SecretKey, SUITE_ID_V1, XCHACHA_NONCE_LEN,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, IntMap, ObjectId, FORMAT_MAJOR_V1,
    FORMAT_MINOR_V1,
};
use alpha_refs::{
    init_local_epoch, open_ref_meta, InMemoryRefStore, KeyStore, RefId, RefLogStateMachine,
    RefStore, RefsError,
};
use alpha_vcs::{
    collect_reachable_set, verify_content_address, ChunkSource, ObjectStore, VcsError,
};
use zeroize::Zeroize;

/// Repository metadata directory name (`ADR-0022`).
pub const REPO_DIR_NAME: &str = ".alpha";
/// `.alpha/format` version string (`format-v1.md` §8).
pub const REPO_FORMAT_V1: &str = "1.0";
/// Non-dismissible amber durability warning label (`ADR-0004`).
pub const SINGLE_COPY_AMBER_LABEL: &str = "Single copy: no redundancy";
/// CLI exit code corresponding to single-copy amber durability warning (`ADR-0004`).
pub const EXIT_CODE_SINGLE_COPY_AMBER: i32 = 9;

const KEYSTORE_MAGIC: &[u8; 4] = b"ALPK";
const KEYSTORE_VERSION: u8 = 1;
const KEYSTORE_VERSION_IDENTITY: u8 = 2;
pub const KEYSTORE_SALT_LEN: usize = 16;
const KEYSTORE_HEADER_LEN: usize = 4 + 1 + 12 + KEYSTORE_SALT_LEN + XCHACHA_NONCE_LEN;
const KEYSTORE_V2_HEADER_LEN: usize = 4 + 1 + 32 + 32 + XCHACHA_NONCE_LEN;
const KEYSTORE_ECIES_INFO: &[u8] = b"alpha/v1/keystore-ecies";

const BUNDLE_MAGIC: &[u8; 4] = b"ALPB";
const BUNDLE_VERSION: u8 = 1;
const BUNDLE_HEADER_LEN: usize = 4 + 1 + 16 + XCHACHA_NONCE_LEN;

const AAD_OBJECT_PREFIX: &[u8] = b"alpha/v1/store/object\0";

/// Persisted storage replica descriptor stored in `.alpha/replicas.cbor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedReplica {
    pub label: String,
    pub failure_domain: String,
    pub url: Option<String>,
}

/// Errors returned by `alpha-store` (`ALPHA-E-STORE-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Filesystem read/write/rename failure (never echoes paths or filenames).
    #[error("ALPHA-E-STORE-001: local repository filesystem I/O failed")]
    Io,
    /// Target directory does not contain `.alpha/format`.
    #[error("ALPHA-E-STORE-002: directory is not an initialized .alpha repository")]
    NotARepository,
    /// `.alpha/format` carried an unknown version string.
    #[error("ALPHA-E-STORE-003: unsupported .alpha/format version")]
    UnsupportedRepoFormat,
    /// `.alpha/` already exists when attempting `init` or `import_bundle_into`.
    #[error("ALPHA-E-STORE-004: .alpha repository already exists at target path")]
    RepoAlreadyExists,
    /// On-disk config, pin list, or encrypted object failed integrity/AEAD checks.
    #[error("ALPHA-E-STORE-005: corrupt or tampered repository store entry")]
    CorruptStoreEntry,
    /// Passphrase failed Argon2id + AEAD authentication on `.alpha/keystore.bin`.
    #[error("ALPHA-E-STORE-006: keystore passphrase authentication failed")]
    KeyStoreAuthFailed,
    /// `.alphabundle` failed magic, AEAD authentication, or graph/ref-log validation.
    #[error("ALPHA-E-STORE-007: invalid or unauthenticated .alphabundle archive")]
    InvalidBundle,
    /// Owner did not accept single-copy risk when `eligible_durable_replicas < r_min`.
    #[error("ALPHA-E-STORE-008: single-copy durability risk not accepted")]
    SingleCopyRiskNotAccepted,
    /// Core VCS graph error.
    #[error("ALPHA-E-STORE-009: {0}")]
    Vcs(#[from] VcsError),
    /// Ref / ref-log error.
    #[error("ALPHA-E-STORE-010: {0}")]
    Refs(#[from] RefsError),
    /// Canonical CBOR / schema error.
    #[error("ALPHA-E-STORE-011: {0}")]
    Format(#[from] FormatError),
    /// `ALP1` chunk framing error.
    #[error("ALPHA-E-STORE-012: {0}")]
    Chunk(#[from] ChunkError),
    /// Cryptographic primitive error.
    #[error("ALPHA-E-STORE-013: {0}")]
    Crypto(#[from] CryptoError),
    /// RBAC policy manifest error.
    #[error("ALPHA-E-STORE-014: {0}")]
    InvalidPolicy(String),
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-STORE-099: not implemented")]
    NotImplemented,
}

impl StoreError {
    /// Numeric `NNN` part of `ALPHA-E-STORE-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::Io => 1,
            Self::NotARepository => 2,
            Self::UnsupportedRepoFormat => 3,
            Self::RepoAlreadyExists => 4,
            Self::CorruptStoreEntry => 5,
            Self::KeyStoreAuthFailed => 6,
            Self::InvalidBundle => 7,
            Self::SingleCopyRiskNotAccepted => 8,
            Self::Vcs(_) => 9,
            Self::Refs(_) => 10,
            Self::Format(_) => 11,
            Self::Chunk(_) => 12,
            Self::Crypto(_) => 13,
            Self::InvalidPolicy(_) => 14,
            Self::NotImplemented => 99,
        }
    }
}

/// Repository durability classification (`ADR-0004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityState {
    /// `eligible_durable_replicas >= r_min` (green).
    Healthy,
    /// Below `r_min`, never previously met `r_min`, and owner explicitly accepted single-copy risk (amber, exit 9).
    SingleCopyAmber,
    /// Below `r_min` after previously meeting `r_min`, or risk was not accepted (red).
    UnderReplicatedRed,
}

impl DurabilityState {
    /// User-facing status label (`ADR-0004`).
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::SingleCopyAmber => SINGLE_COPY_AMBER_LABEL,
            Self::UnderReplicatedRed => "Under-Replicated",
        }
    }

    /// Concise F3-5 durability badge (`Protected`, `Single copy`, `At risk, Under-Replicated`).
    #[must_use]
    pub const fn f3_badge(&self) -> &'static str {
        match self {
            Self::Healthy => "Protected",
            Self::SingleCopyAmber => "Single copy",
            Self::UnderReplicatedRed => "At risk, Under-Replicated",
        }
    }

    /// CLI status exit code (`0` healthy, `9` single-copy amber warning per `ADR-0004`).
    #[must_use]
    pub const fn cli_exit_code(&self) -> i32 {
        match self {
            Self::Healthy => 0,
            Self::SingleCopyAmber => EXIT_CODE_SINGLE_COPY_AMBER,
            Self::UnderReplicatedRed => 1,
        }
    }
}

/// Persisted durability parameters for a project (`ADR-0004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurabilityStatus {
    pub r_min: u8,
    pub eligible_durable_replicas: u8,
    pub single_copy_risk_accepted: bool,
    pub previously_met_r_min: bool,
}

impl DurabilityStatus {
    /// Creates initial local-only (`1` replica) durability status.
    #[must_use]
    pub const fn new_local(r_min: u8, single_copy_risk_accepted: bool) -> Self {
        let met = 1 >= r_min;
        Self {
            r_min,
            eligible_durable_replicas: 1,
            single_copy_risk_accepted,
            previously_met_r_min: met,
        }
    }

    /// Evaluates current [`DurabilityState`] per `ADR-0004`.
    #[must_use]
    pub const fn state(&self) -> DurabilityState {
        if self.eligible_durable_replicas >= self.r_min {
            DurabilityState::Healthy
        } else if self.single_copy_risk_accepted && !self.previously_met_r_min {
            DurabilityState::SingleCopyAmber
        } else {
            DurabilityState::UnderReplicatedRed
        }
    }

    /// Updates `eligible_durable_replicas` and latches `previously_met_r_min` once `>= r_min`.
    pub fn set_eligible_replicas(&mut self, replicas: u8) {
        self.eligible_durable_replicas = replicas;
        if replicas >= self.r_min {
            self.previously_met_r_min = true;
        }
    }
}

/// Unlocked in-memory [`KeyStore`] backed on disk by Argon2id + XChaCha20-Poly1305.
#[derive(Default)]
pub struct UnlockedKeyStore {
    identity: Option<IdentityKeys>,
    epochs: BTreeMap<u64, EpochSecret>,
}

impl UnlockedKeyStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn duplicate(&self) -> Self {
        let identity = self.identity.as_ref().map(IdentityKeys::duplicate);
        let epochs = self
            .epochs
            .iter()
            .map(|(k, v)| (*k, v.duplicate()))
            .collect();
        Self { identity, epochs }
    }

    /// Seals identity and epoch secrets into an Argon2id + XChaCha20-Poly1305 binary envelope.
    pub fn seal_to_bytes<R: Rng>(
        &self,
        rng: &mut R,
        passphrase: &[u8],
        params: Argon2idParams,
    ) -> Result<Vec<u8>, StoreError> {
        let mut salt = [0u8; KEYSTORE_SALT_LEN];
        rng.fill(&mut salt);
        self.seal_to_bytes_with_salt(rng, passphrase, params, salt)
    }

    /// Seals identity and epoch secrets using an explicit KDF `salt`.
    pub fn seal_to_bytes_with_salt<R: Rng>(
        &self,
        rng: &mut R,
        passphrase: &[u8],
        params: Argon2idParams,
        salt: [u8; KEYSTORE_SALT_LEN],
    ) -> Result<Vec<u8>, StoreError> {
        let nonce = random_nonce(rng);

        let pw = Plaintext::new(passphrase.to_vec());
        let wrapping_key = argon2id_derive_key(SUITE_ID_V1, &pw, &salt, params)?;

        let mut epoch_items = Vec::with_capacity(self.epochs.len());
        for (ep, sec) in &self.epochs {
            let mut raw = sec.expose_secret().to_vec();
            epoch_items.push(CborValue::Array(vec![
                CborValue::from(*ep),
                CborValue::Bytes(raw.clone()),
            ]));
            raw.zeroize();
        }

        let map_entries = if let Some(ref id) = self.identity {
            let mut s_sk = id.signing_secret.expose_secret().to_vec();
            let mut a_sk = id.agreement_secret.expose_secret().to_vec();
            let entries = vec![
                (CborValue::Unsigned(0), CborValue::Bool(true)),
                (CborValue::Unsigned(1), CborValue::Bytes(s_sk.clone())),
                (
                    CborValue::Unsigned(2),
                    CborValue::Bytes(id.signing_public.to_vec()),
                ),
                (CborValue::Unsigned(3), CborValue::Bytes(a_sk.clone())),
                (
                    CborValue::Unsigned(4),
                    CborValue::Bytes(id.agreement_public.to_vec()),
                ),
                (CborValue::Unsigned(5), CborValue::Array(epoch_items)),
            ];
            s_sk.zeroize();
            a_sk.zeroize();
            entries
        } else {
            vec![
                (CborValue::Unsigned(0), CborValue::Bool(false)),
                (CborValue::Unsigned(5), CborValue::Array(epoch_items)),
            ]
        };

        let encoded = encode_canonical(&CborValue::Map(map_entries))?;
        let pt = Plaintext::new(encoded);

        let mut header = [0u8; KEYSTORE_HEADER_LEN];
        header[0..4].copy_from_slice(KEYSTORE_MAGIC);
        header[4] = KEYSTORE_VERSION;
        header[5..9].copy_from_slice(&params.m_cost_kib.to_be_bytes());
        header[9..13].copy_from_slice(&params.t_cost.to_be_bytes());
        header[13..17].copy_from_slice(&params.p_cost.to_be_bytes());
        header[17..33].copy_from_slice(&salt);
        header[33..KEYSTORE_HEADER_LEN].copy_from_slice(&nonce);

        let ct = aead_encrypt(
            SUITE_ID_V1,
            wrapping_key.expose_secret(),
            &nonce,
            &header,
            &pt,
        )?;
        let mut out = Vec::with_capacity(KEYSTORE_HEADER_LEN + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Seals only epoch 0 secret (without private identity keys) under `passphrase` for P2P join.
    pub fn seal_epoch0_for_join<R: Rng>(
        &self,
        rng: &mut R,
        passphrase: &[u8],
        params: Argon2idParams,
        salt: Option<[u8; KEYSTORE_SALT_LEN]>,
    ) -> Result<Vec<u8>, StoreError> {
        let epoch0 = self.get_epoch_secret(0)?;
        let mut tmp = Self::new();
        tmp.put_epoch_secret(0, epoch0)?;
        match salt {
            Some(s) => tmp.seal_to_bytes_with_salt(rng, passphrase, params, s),
            None => tmp.seal_to_bytes(rng, passphrase, params),
        }
    }

    /// Unlocks an Argon2id-sealed keystore envelope using `passphrase`.
    pub fn open_from_bytes(passphrase: &[u8], sealed: &[u8]) -> Result<Self, StoreError> {
        if sealed.len() < KEYSTORE_HEADER_LEN || &sealed[0..4] != KEYSTORE_MAGIC {
            return Err(StoreError::CorruptStoreEntry);
        }
        if sealed[4] != KEYSTORE_VERSION {
            return Err(StoreError::CorruptStoreEntry);
        }
        let m_cost_kib = u32::from_be_bytes([sealed[5], sealed[6], sealed[7], sealed[8]]);
        let t_cost = u32::from_be_bytes([sealed[9], sealed[10], sealed[11], sealed[12]]);
        let p_cost = u32::from_be_bytes([sealed[13], sealed[14], sealed[15], sealed[16]]);
        if m_cost_kib == 0
            || m_cost_kib > 262_144
            || t_cost == 0
            || t_cost > 16
            || p_cost == 0
            || p_cost > 8
        {
            return Err(StoreError::CorruptStoreEntry);
        }
        let salt = &sealed[17..33];
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(&sealed[33..KEYSTORE_HEADER_LEN]);

        let pw = Plaintext::new(passphrase.to_vec());
        let params = Argon2idParams {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        let wrapping_key = argon2id_derive_key(SUITE_ID_V1, &pw, salt, params)
            .map_err(|_| StoreError::CorruptStoreEntry)?;

        let pt = aead_decrypt(
            SUITE_ID_V1,
            wrapping_key.expose_secret(),
            &nonce,
            &sealed[..KEYSTORE_HEADER_LEN],
            &sealed[KEYSTORE_HEADER_LEN..],
        )
        .map_err(|_| StoreError::KeyStoreAuthFailed)?;

        let decoded =
            decode_canonical(pt.expose_plaintext()).map_err(|_| StoreError::CorruptStoreEntry)?;
        let mut map = IntMap::from_cbor(decoded, &[0, 1, 2, 3, 4, 5])
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let has_id = map
            .req_value(0)
            .and_then(|v| v.as_bool())
            .map_err(|_| StoreError::CorruptStoreEntry)?;

        let identity = if has_id {
            let mut s_raw = map
                .req_bytes_fixed::<32>(1)
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let signing_public = map
                .req_bytes_fixed::<32>(2)
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let mut a_raw = map
                .req_bytes_fixed::<32>(3)
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let agreement_public = map
                .req_bytes_fixed::<32>(4)
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let signing_secret = SecretKey::from_bytes(s_raw);
            s_raw.zeroize();
            let agreement_secret = SecretKey::from_bytes(a_raw);
            a_raw.zeroize();
            Some(IdentityKeys {
                signing_secret,
                signing_public,
                agreement_secret,
                agreement_public,
            })
        } else {
            None
        };

        let raw_epochs = map
            .req_array(5)
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let mut epochs = BTreeMap::new();
        for item in raw_epochs {
            let pair = item
                .into_array()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            if pair.len() != 2 {
                return Err(StoreError::CorruptStoreEntry);
            }
            let ep = pair[0]
                .as_u64()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let mut sec_raw = pair[1]
                .as_bytes_fixed::<32>()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let sec = EpochSecret::from_bytes(sec_raw);
            sec_raw.zeroize();
            epochs.insert(ep, sec);
        }

        Ok(Self { identity, epochs })
    }

    /// Returns `true` if `sealed` is an identity-wrapped (`ALPK` v2) keystore envelope.
    #[must_use]
    pub fn is_identity_wrapped(sealed: &[u8]) -> bool {
        sealed.len() >= KEYSTORE_V2_HEADER_LEN
            && &sealed[0..4] == KEYSTORE_MAGIC
            && sealed[4] == KEYSTORE_VERSION_IDENTITY
    }

    /// Seals identity and epoch secrets using X25519 ECIES to `recipient.agreement_public`
    /// (`ALPK` v2) so the repo can be unlocked via the OS keychain without a passphrase.
    pub fn seal_to_identity<R: Rng>(
        &self,
        rng: &mut R,
        recipient: &IdentityKeys,
    ) -> Result<Vec<u8>, StoreError> {
        self.seal_to_identity_with_aad(rng, recipient, &[])
    }

    /// Seals identity and epoch secrets using X25519 ECIES to `recipient.agreement_public`
    /// with additional authenticated data `aad_extra`.
    pub fn seal_to_identity_with_aad<R: Rng>(
        &self,
        rng: &mut R,
        recipient: &IdentityKeys,
        aad_extra: &[u8],
    ) -> Result<Vec<u8>, StoreError> {
        let mut epoch_items = Vec::with_capacity(self.epochs.len());
        for (ep, sec) in &self.epochs {
            let mut raw = sec.expose_secret().to_vec();
            epoch_items.push(CborValue::Array(vec![
                CborValue::from(*ep),
                CborValue::Bytes(raw.clone()),
            ]));
            raw.zeroize();
        }
        let map_entries = if let Some(ref id) = self.identity {
            let mut s_sk = id.signing_secret.expose_secret().to_vec();
            let mut a_sk = id.agreement_secret.expose_secret().to_vec();
            let entries = vec![
                (CborValue::Unsigned(0), CborValue::Bool(true)),
                (CborValue::Unsigned(1), CborValue::Bytes(s_sk.clone())),
                (
                    CborValue::Unsigned(2),
                    CborValue::Bytes(id.signing_public.to_vec()),
                ),
                (CborValue::Unsigned(3), CborValue::Bytes(a_sk.clone())),
                (
                    CborValue::Unsigned(4),
                    CborValue::Bytes(id.agreement_public.to_vec()),
                ),
                (CborValue::Unsigned(5), CborValue::Array(epoch_items)),
            ];
            s_sk.zeroize();
            a_sk.zeroize();
            entries
        } else {
            vec![
                (CborValue::Unsigned(0), CborValue::Bool(false)),
                (CborValue::Unsigned(5), CborValue::Array(epoch_items)),
            ]
        };
        let encoded = encode_canonical(&CborValue::Map(map_entries))?;
        let pt = Plaintext::new(encoded);

        let (eph_sk, eph_pk) = x25519_generate(rng);
        let shared = x25519_diffie_hellman(SUITE_ID_V1, &eph_sk, &recipient.agreement_public)?;
        let mut wrapping_key = hkdf_sha256_32(
            shared.expose_secret(),
            &recipient.signing_public,
            KEYSTORE_ECIES_INFO,
        )?;
        let nonce = random_nonce(rng);

        let mut header = [0u8; KEYSTORE_V2_HEADER_LEN];
        header[0..4].copy_from_slice(KEYSTORE_MAGIC);
        header[4] = KEYSTORE_VERSION_IDENTITY;
        header[5..37].copy_from_slice(&recipient.signing_public);
        header[37..69].copy_from_slice(&eph_pk);
        header[69..KEYSTORE_V2_HEADER_LEN].copy_from_slice(&nonce);

        let mut full_aad = Vec::with_capacity(KEYSTORE_V2_HEADER_LEN + aad_extra.len());
        full_aad.extend_from_slice(&header);
        full_aad.extend_from_slice(aad_extra);

        let ct = aead_encrypt(
            SUITE_ID_V1,
            wrapping_key.expose_secret(),
            &nonce,
            &full_aad,
            &pt,
        )?;
        wrapping_key.zeroize();

        let mut out = Vec::with_capacity(KEYSTORE_V2_HEADER_LEN + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Seals repository epoch secrets (without private identity keys) to a joiner's public keys
    /// using `seal_to_identity_with_aad` and binding context `aad`.
    pub fn seal_epochs_for_invite<R: Rng>(
        &self,
        rng: &mut R,
        recipient_signing_pk: &[u8; 32],
        recipient_agreement_pk: &[u8; 32],
        aad: &[u8],
        include_history: bool,
    ) -> Result<Vec<u8>, StoreError> {
        let current = self.current_epoch()?;
        let mut tmp = Self::new();
        if include_history {
            for (&ep, sec) in &self.epochs {
                tmp.put_epoch_secret(ep, sec.duplicate())?;
            }
        } else {
            let cur_sec = self.get_epoch_secret(current)?;
            tmp.put_epoch_secret(current, cur_sec)?;
        }
        let recipient_pub = IdentityKeys {
            signing_secret: SecretKey::from_bytes([0u8; 32]),
            signing_public: *recipient_signing_pk,
            agreement_secret: SecretKey::from_bytes([0u8; 32]),
            agreement_public: *recipient_agreement_pk,
        };
        tmp.seal_to_identity_with_aad(rng, &recipient_pub, aad)
    }

    /// Unlocks an identity-wrapped (`ALPK` v2) keystore envelope using `identity`.
    pub fn open_with_identity(identity: &IdentityKeys, sealed: &[u8]) -> Result<Self, StoreError> {
        Self::open_with_identity_with_aad(identity, sealed, &[])
    }

    /// Unwraps epoch secrets from an invite envelope bound to `aad`.
    pub fn open_epochs_from_invite(
        identity: &IdentityKeys,
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<BTreeMap<u64, EpochSecret>, StoreError> {
        let ks = Self::open_with_identity_with_aad(identity, sealed, aad)?;
        Ok(ks.epochs)
    }

    /// Unlocks an identity-wrapped (`ALPK` v2) keystore envelope using `identity` and `aad_extra`.
    pub fn open_with_identity_with_aad(
        identity: &IdentityKeys,
        sealed: &[u8],
        aad_extra: &[u8],
    ) -> Result<Self, StoreError> {
        if sealed.len() < KEYSTORE_V2_HEADER_LEN || &sealed[0..4] != KEYSTORE_MAGIC {
            return Err(StoreError::CorruptStoreEntry);
        }
        if sealed[4] != KEYSTORE_VERSION_IDENTITY {
            return Err(StoreError::CorruptStoreEntry);
        }
        if !ct_eq_bytes(&sealed[5..37], &identity.signing_public) {
            return Err(StoreError::KeyStoreAuthFailed);
        }
        let mut eph_pk = [0u8; 32];
        eph_pk.copy_from_slice(&sealed[37..69]);
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(&sealed[69..KEYSTORE_V2_HEADER_LEN]);

        let shared = x25519_diffie_hellman(SUITE_ID_V1, &identity.agreement_secret, &eph_pk)
            .map_err(|_| StoreError::KeyStoreAuthFailed)?;
        let mut wrapping_key = hkdf_sha256_32(
            shared.expose_secret(),
            &identity.signing_public,
            KEYSTORE_ECIES_INFO,
        )
        .map_err(|_| StoreError::KeyStoreAuthFailed)?;

        let mut full_aad = Vec::with_capacity(KEYSTORE_V2_HEADER_LEN + aad_extra.len());
        full_aad.extend_from_slice(&sealed[..KEYSTORE_V2_HEADER_LEN]);
        full_aad.extend_from_slice(aad_extra);

        let pt = aead_decrypt(
            SUITE_ID_V1,
            wrapping_key.expose_secret(),
            &nonce,
            &full_aad,
            &sealed[KEYSTORE_V2_HEADER_LEN..],
        )
        .map_err(|_| {
            wrapping_key.zeroize();
            StoreError::KeyStoreAuthFailed
        })?;
        wrapping_key.zeroize();

        let decoded =
            decode_canonical(pt.expose_plaintext()).map_err(|_| StoreError::CorruptStoreEntry)?;
        let mut map = IntMap::from_cbor(decoded, &[0, 1, 2, 3, 4, 5])
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let has_id = map
            .req_value(0)
            .and_then(|v| v.as_bool())
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let unlocked_identity = if has_id {
            let mut s_sk = map
                .req_value(1)
                .and_then(|v| v.as_bytes_fixed::<32>())
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let s_pk = map
                .req_value(2)
                .and_then(|v| v.as_bytes_fixed::<32>())
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let mut a_sk = map
                .req_value(3)
                .and_then(|v| v.as_bytes_fixed::<32>())
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let a_pk = map
                .req_value(4)
                .and_then(|v| v.as_bytes_fixed::<32>())
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let id = IdentityKeys {
                signing_secret: SecretKey::from_bytes(s_sk),
                signing_public: s_pk,
                agreement_secret: SecretKey::from_bytes(a_sk),
                agreement_public: a_pk,
            };
            s_sk.zeroize();
            a_sk.zeroize();
            Some(id)
        } else {
            None
        };
        let ep_val = map
            .req_value(5)
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let CborValue::Array(ep_arr) = ep_val else {
            return Err(StoreError::CorruptStoreEntry);
        };
        let mut epochs = BTreeMap::new();
        for item in ep_arr {
            let CborValue::Array(pair) = item else {
                return Err(StoreError::CorruptStoreEntry);
            };
            if pair.len() != 2 {
                return Err(StoreError::CorruptStoreEntry);
            }
            let ep = pair[0]
                .as_u64()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let mut sec_raw = pair[1]
                .as_bytes_fixed::<32>()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            let sec = EpochSecret::from_bytes(sec_raw);
            sec_raw.zeroize();
            epochs.insert(ep, sec);
        }
        Ok(Self {
            identity: unlocked_identity,
            epochs,
        })
    }
}

impl KeyStore for UnlockedKeyStore {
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

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0F)]));
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn atomic_write(
    alpha_dir: &Path,
    target: &Path,
    seq: &mut u64,
    data: &[u8],
) -> Result<(), StoreError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
    }
    let tmp_dir = alpha_dir.join(".tmp");
    fs::create_dir_all(&tmp_dir).map_err(|_| StoreError::Io)?;
    *seq = seq.wrapping_add(1);
    let tmp_path = tmp_dir.join(format!("stage-{}.tmp", *seq));

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|_| StoreError::Io)?;
    file.write_all(data).map_err(|_| StoreError::Io)?;
    file.sync_all().map_err(|_| StoreError::Io)?;
    drop(file);

    fs::rename(&tmp_path, target).map_err(|_| StoreError::Io)?;
    Ok(())
}

/// Crash-safe local `.alpha/` repository implementing [`ChunkSource`], [`ObjectStore`], and [`RefStore`].
pub struct LocalRepo {
    root: PathBuf,
    project_id: [u8; 16],
    durability: DurabilityStatus,
    keystore: UnlockedKeyStore,
    nonce_seed: SecretKey,
    write_seq: u64,
}

impl LocalRepo {
    /// Initializes a new `.alpha/` repository at `worktree_root` with `LocalEpoch` (`epoch = 0`).
    pub fn init<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        passphrase: &[u8],
        argon_params: Argon2idParams,
        r_min: u8,
        accept_single_copy_risk: bool,
    ) -> Result<Self, StoreError> {
        let mut project_id = [0u8; 16];
        rng.fill(&mut project_id);
        if project_id == [0u8; 16] {
            project_id[0] = 1;
        }
        Self::init_with_project_id(
            worktree_root,
            rng,
            passphrase,
            argon_params,
            r_min,
            accept_single_copy_risk,
            project_id,
        )
    }

    /// Initializes a new `.alpha/` repository with an explicit `project_id` (e.g., when joining a remote repo).
    pub fn init_with_project_id<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        passphrase: &[u8],
        argon_params: Argon2idParams,
        r_min: u8,
        accept_single_copy_risk: bool,
        project_id: [u8; 16],
    ) -> Result<Self, StoreError> {
        Self::init_with_project_id_and_epoch(
            worktree_root,
            rng,
            passphrase,
            argon_params,
            r_min,
            accept_single_copy_risk,
            project_id,
            None,
            None,
        )
    }

    /// Initializes a new `.alpha/` repository with explicit `project_id`, optional `epoch0` secret,
    /// and optional KDF `salt` (used when joining a remote peer repo with a shared passphrase).
    #[allow(clippy::too_many_arguments)]
    pub fn init_with_project_id_and_epoch<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        passphrase: &[u8],
        argon_params: Argon2idParams,
        r_min: u8,
        accept_single_copy_risk: bool,
        mut project_id: [u8; 16],
        epoch0_override: Option<alpha_crypto::EpochSecret>,
        salt_override: Option<[u8; KEYSTORE_SALT_LEN]>,
    ) -> Result<Self, StoreError> {
        let alpha_dir = worktree_root.join(REPO_DIR_NAME);
        if alpha_dir.exists() {
            return Err(StoreError::RepoAlreadyExists);
        }
        if r_min > 1 && !accept_single_copy_risk {
            return Err(StoreError::SingleCopyRiskNotAccepted);
        }
        if project_id == [0u8; 16] {
            project_id[0] = 1;
        }

        let mut keystore = UnlockedKeyStore::new();
        let (sign_sk, sign_pk) = ed25519_generate(rng);
        let (agree_sk, agree_pk) = x25519_generate(rng);
        keystore.put_identity_keys(IdentityKeys {
            signing_secret: sign_sk,
            signing_public: sign_pk,
            agreement_secret: agree_sk,
            agreement_public: agree_pk,
        })?;
        match epoch0_override {
            Some(es) => keystore.put_epoch_secret(0, es)?,
            None => {
                let _epoch0_keys = init_local_epoch(rng, &mut keystore, &project_id)?;
            }
        }

        let durability = DurabilityStatus::new_local(r_min, accept_single_copy_risk);
        let nonce_seed = SecretKey::from_rng(rng);

        for sub in ["chunks", "objects", "refs/meta", "refs/log"] {
            fs::create_dir_all(alpha_dir.join(sub)).map_err(|_| StoreError::Io)?;
        }

        let mut repo = Self {
            root: worktree_root.to_path_buf(),
            project_id,
            durability,
            keystore,
            nonce_seed,
            write_seq: 0,
        };
        let sealed_ks = match salt_override {
            Some(salt) => {
                repo.keystore
                    .seal_to_bytes_with_salt(rng, passphrase, argon_params, salt)?
            }
            None => repo.keystore.seal_to_bytes(rng, passphrase, argon_params)?,
        };
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("keystore.bin"),
            &mut repo.write_seq,
            &sealed_ks,
        )?;
        repo.persist_config()?;
        repo.persist_pins(&BTreeSet::new())?;
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("format"),
            &mut repo.write_seq,
            b"1.0\n",
        )?;
        let _ = fs::remove_dir_all(alpha_dir.join(".tmp"));
        Ok(repo)
    }

    /// Initializes a new `.alpha/` repository sealed to `recipient`'s X25519 identity (no passphrase).
    pub fn init_with_identity<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        recipient: &IdentityKeys,
        r_min: u8,
        accept_single_copy_risk: bool,
    ) -> Result<Self, StoreError> {
        let alpha_dir = worktree_root.join(REPO_DIR_NAME);
        if alpha_dir.exists() {
            return Err(StoreError::RepoAlreadyExists);
        }
        if r_min > 1 && !accept_single_copy_risk {
            return Err(StoreError::SingleCopyRiskNotAccepted);
        }
        let mut project_id = [0u8; 16];
        rng.fill(&mut project_id);
        if project_id == [0u8; 16] {
            project_id[0] = 1;
        }
        let mut keystore = UnlockedKeyStore::new();
        keystore.put_identity_keys(recipient.duplicate())?;
        let _epoch0_keys = init_local_epoch(rng, &mut keystore, &project_id)?;

        let durability = DurabilityStatus::new_local(r_min, accept_single_copy_risk);
        let nonce_seed = SecretKey::from_rng(rng);
        for sub in ["chunks", "objects", "refs/meta", "refs/log"] {
            fs::create_dir_all(alpha_dir.join(sub)).map_err(|_| StoreError::Io)?;
        }
        let mut repo = Self {
            root: worktree_root.to_path_buf(),
            project_id,
            durability,
            keystore,
            nonce_seed,
            write_seq: 0,
        };
        let sealed_ks = repo.keystore.seal_to_identity(rng, recipient)?;
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("keystore.bin"),
            &mut repo.write_seq,
            &sealed_ks,
        )?;
        repo.persist_config()?;
        repo.persist_pins(&BTreeSet::new())?;
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("format"),
            &mut repo.write_seq,
            b"1.0\n",
        )?;
        let _ = fs::remove_dir_all(alpha_dir.join(".tmp"));
        Ok(repo)
    }

    /// Returns `true` if `<worktree_root>/.alpha/keystore.bin` is identity-wrapped (`ALPK` v2).
    #[must_use]
    pub fn is_identity_wrapped(worktree_root: &Path) -> bool {
        let path = worktree_root.join(REPO_DIR_NAME).join("keystore.bin");
        fs::read(path)
            .map(|b| UnlockedKeyStore::is_identity_wrapped(&b))
            .unwrap_or(false)
    }

    /// Re-wraps this repository's `.alpha/keystore.bin` to `new_identity` atomically.
    pub fn rewrap_to_identity<R: Rng>(
        &mut self,
        rng: &mut R,
        new_identity: &IdentityKeys,
    ) -> Result<(), StoreError> {
        self.keystore.put_identity_keys(new_identity.duplicate())?;
        let sealed_ks = self.keystore.seal_to_identity(rng, new_identity)?;
        let alpha_dir = self.root.join(REPO_DIR_NAME);
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("keystore.bin"),
            &mut self.write_seq,
            &sealed_ks,
        )?;
        Ok(())
    }

    /// Opens an identity-wrapped `.alpha/` repository using `identity` (no passphrase).
    pub fn open_with_identity<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        identity: &IdentityKeys,
    ) -> Result<Self, StoreError> {
        let alpha_dir = worktree_root.join(REPO_DIR_NAME);
        let fmt_path = alpha_dir.join("format");
        if !fmt_path.exists() {
            return Err(StoreError::NotARepository);
        }
        let fmt_raw = fs::read_to_string(&fmt_path).map_err(|_| StoreError::Io)?;
        if fmt_raw.trim() != REPO_FORMAT_V1 {
            return Err(StoreError::UnsupportedRepoFormat);
        }
        let _ = fs::remove_dir_all(alpha_dir.join(".tmp"));
        let ks_bytes = fs::read(alpha_dir.join("keystore.bin")).map_err(|_| StoreError::Io)?;
        let keystore = UnlockedKeyStore::open_with_identity(identity, &ks_bytes)?;
        let cfg_bytes = fs::read(alpha_dir.join("config.cbor")).map_err(|_| StoreError::Io)?;
        let (project_id, durability) = Self::decode_config(&cfg_bytes)?;
        Ok(Self {
            root: worktree_root.to_path_buf(),
            project_id,
            durability,
            keystore,
            nonce_seed: SecretKey::from_rng(rng),
            write_seq: 0,
        })
    }

    /// Opens an identity-wrapped `.alpha/` repository using `KeychainIdentityStore` (no passphrase).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn open_with_keychain<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        store: &KeychainIdentityStore,
    ) -> Result<Self, StoreError> {
        let seed = store.load_seed()?.ok_or(StoreError::KeyStoreAuthFailed)?;
        let id = identity_from_seed(seed.expose_secret());
        Self::open_with_identity(worktree_root, rng, &id)
    }

    /// Opens an existing `.alpha/` repository, cleans crash residue in `.alpha/.tmp`, and unlocks its keystore.
    pub fn open<R: Rng>(
        worktree_root: &Path,
        rng: &mut R,
        passphrase: &[u8],
    ) -> Result<Self, StoreError> {
        let alpha_dir = worktree_root.join(REPO_DIR_NAME);
        let fmt_path = alpha_dir.join("format");
        if !fmt_path.exists() {
            return Err(StoreError::NotARepository);
        }
        let fmt_raw = fs::read_to_string(&fmt_path).map_err(|_| StoreError::Io)?;
        if fmt_raw.trim() != REPO_FORMAT_V1 {
            return Err(StoreError::UnsupportedRepoFormat);
        }

        // Purge any incomplete temp files left by an interrupted crash.
        let _ = fs::remove_dir_all(alpha_dir.join(".tmp"));

        let ks_bytes = fs::read(alpha_dir.join("keystore.bin")).map_err(|_| StoreError::Io)?;
        let keystore = UnlockedKeyStore::open_from_bytes(passphrase, &ks_bytes)?;

        let cfg_bytes = fs::read(alpha_dir.join("config.cbor")).map_err(|_| StoreError::Io)?;
        let (project_id, durability) = Self::decode_config(&cfg_bytes)?;

        Ok(Self {
            root: worktree_root.to_path_buf(),
            project_id,
            durability,
            keystore,
            nonce_seed: SecretKey::from_rng(rng),
            write_seq: 0,
        })
    }

    /// Path to `.alpha/`.
    #[must_use]
    pub fn alpha_dir(&self) -> PathBuf {
        self.root.join(REPO_DIR_NAME)
    }

    /// Reads the 16-byte `project_id` directly from `<alpha_dir>/config.cbor` without unlocking.
    pub fn read_project_id(alpha_dir: &Path) -> Result<[u8; 16], StoreError> {
        let cfg_bytes = fs::read(alpha_dir.join("config.cbor")).map_err(|_| StoreError::Io)?;
        let (project_id, _) = Self::decode_config(&cfg_bytes)?;
        Ok(project_id)
    }

    /// 16-byte project identifier.
    #[must_use]
    pub const fn project_id(&self) -> &[u8; 16] {
        &self.project_id
    }

    /// Current durability status (`ADR-0004`).
    #[must_use]
    pub const fn durability(&self) -> DurabilityStatus {
        self.durability
    }

    /// Updates `eligible_durable_replicas`, persists `config.cbor`, and returns the new [`DurabilityState`].
    pub fn update_eligible_replicas(
        &mut self,
        replicas: u8,
    ) -> Result<DurabilityState, StoreError> {
        self.durability.set_eligible_replicas(replicas);
        self.persist_config()?;
        Ok(self.durability.state())
    }

    /// Borrows the unlocked [`KeyStore`].
    #[must_use]
    pub const fn keystore(&self) -> &UnlockedKeyStore {
        &self.keystore
    }

    /// Returns `(object_count, chunk_count)` from `.alpha/meta.db` counters if upgraded,
    /// falling back to directory counts for legacy pre-F2-4 repositories (`ADR-0030`).
    #[must_use]
    pub fn counters(&self) -> (usize, usize) {
        let alpha_dir = self.alpha_dir();
        if let Ok(Some(db)) = MetaDb::open_if_exists(&alpha_dir) {
            if let Ok(counts) = db.counters() {
                return counts;
            }
        }
        let objects_dir = alpha_dir.join("objects");
        let chunks_dir = alpha_dir.join("chunks");
        let obj = fs::read_dir(&objects_dir).map(|d| d.count()).unwrap_or(0);
        let chk = fs::read_dir(&chunks_dir).map(|d| d.count()).unwrap_or(0);
        (obj, chk)
    }

    /// Returns the keystore's current active epoch number.
    pub fn current_epoch(&self) -> Result<u64, StoreError> {
        Ok(self.keystore.current_epoch()?)
    }

    /// Derives [`EpochKeys`] for `epoch`.
    pub fn epoch_keys(&self, epoch: u64) -> Result<EpochKeys, StoreError> {
        let es = self.keystore.get_epoch_secret(epoch)?;
        Ok(derive_epoch_keys(SUITE_ID_V1, &es, &self.project_id)?)
    }

    /// Derives [`EpochKeys`] for the keystore's current active epoch.
    pub fn active_epoch_keys(&self) -> Result<EpochKeys, StoreError> {
        let ep = self.keystore.current_epoch()?;
        self.epoch_keys(ep)
    }

    /// Rotates the repository's epoch secret to `current_epoch + 1` and re-seals `.alpha/keystore.bin`.
    pub fn rotate_epoch<R: Rng>(
        &mut self,
        rng: &mut R,
        identity_opt: Option<&IdentityKeys>,
        passphrase_opt: Option<(&[u8], Argon2idParams)>,
    ) -> Result<u64, StoreError> {
        let next_epoch = self.keystore.current_epoch()?.saturating_add(1);
        let mut raw = [0u8; 32];
        rng.fill(&mut raw);
        let sec = EpochSecret::from_bytes(raw);
        raw.zeroize();
        self.keystore.put_epoch_secret(next_epoch, sec)?;

        let sealed = if let Some(id) = identity_opt {
            self.keystore.seal_to_identity(rng, id)?
        } else if let Some((pw, params)) = passphrase_opt {
            if pw.is_empty() {
                return Err(StoreError::KeyStoreAuthFailed);
            }
            self.keystore.seal_to_bytes(rng, pw, params)?
        } else {
            return Err(StoreError::KeyStoreAuthFailed);
        };
        let ks_path = self.alpha_dir().join("keystore.bin");
        let alpha_dir = self.alpha_dir();
        atomic_write(&alpha_dir, &ks_path, &mut self.write_seq, &sealed)?;
        Ok(next_epoch)
    }

    fn persist_config(&mut self) -> Result<(), StoreError> {
        let cbor = CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::from(FORMAT_MAJOR_V1)),
            (CborValue::Unsigned(1), CborValue::from(FORMAT_MINOR_V1)),
            (
                CborValue::Unsigned(10),
                CborValue::Bytes(self.project_id.to_vec()),
            ),
            (
                CborValue::Unsigned(11),
                CborValue::from(self.durability.r_min),
            ),
            (
                CborValue::Unsigned(12),
                CborValue::from(self.durability.eligible_durable_replicas),
            ),
            (
                CborValue::Unsigned(13),
                CborValue::Bool(self.durability.single_copy_risk_accepted),
            ),
            (
                CborValue::Unsigned(14),
                CborValue::Bool(self.durability.previously_met_r_min),
            ),
        ]);
        let bytes = encode_canonical(&cbor)?;
        let alpha_dir = self.alpha_dir();
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("config.cbor"),
            &mut self.write_seq,
            &bytes,
        )
    }

    /// Persists configured storage replicas into `.alpha/replicas.cbor` atomically.
    pub fn persist_replicas(&mut self, replicas: &[PersistedReplica]) -> Result<(), StoreError> {
        let items = replicas
            .iter()
            .map(|r| {
                CborValue::Array(vec![
                    CborValue::Text(r.label.clone()),
                    CborValue::Text(r.failure_domain.clone()),
                    match &r.url {
                        Some(u) => CborValue::Text(u.clone()),
                        None => CborValue::Null,
                    },
                ])
            })
            .collect();
        let bytes = encode_canonical(&CborValue::Array(items))?;
        let alpha_dir = self.alpha_dir();
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("replicas.cbor"),
            &mut self.write_seq,
            &bytes,
        )
    }

    /// Loads persisted storage replicas from `.alpha/replicas.cbor` (empty if none saved yet).
    pub fn load_replicas(&self) -> Result<Vec<PersistedReplica>, StoreError> {
        let path = self.alpha_dir().join("replicas.cbor");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read(&path).map_err(|_| StoreError::Io)?;
        let CborValue::Array(items) =
            decode_canonical(&raw).map_err(|_| StoreError::CorruptStoreEntry)?
        else {
            return Err(StoreError::CorruptStoreEntry);
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let CborValue::Array(parts) = item else {
                return Err(StoreError::CorruptStoreEntry);
            };
            if parts.len() != 3 {
                return Err(StoreError::CorruptStoreEntry);
            }
            let CborValue::Text(label) = &parts[0] else {
                return Err(StoreError::CorruptStoreEntry);
            };
            let CborValue::Text(failure_domain) = &parts[1] else {
                return Err(StoreError::CorruptStoreEntry);
            };
            let url = match &parts[2] {
                CborValue::Text(u) => Some(u.clone()),
                CborValue::Null => None,
                _ => return Err(StoreError::CorruptStoreEntry),
            };
            out.push(PersistedReplica {
                label: label.clone(),
                failure_domain: failure_domain.clone(),
                url,
            });
        }
        Ok(out)
    }

    fn decode_config(bytes: &[u8]) -> Result<([u8; 16], DurabilityStatus), StoreError> {
        let val = decode_canonical(bytes).map_err(|_| StoreError::CorruptStoreEntry)?;
        let mut map = IntMap::from_cbor(val, &[0, 1, 10, 11, 12, 13, 14])
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        if map.req_u8(0).map_err(|_| StoreError::CorruptStoreEntry)? != FORMAT_MAJOR_V1 {
            return Err(StoreError::UnsupportedRepoFormat);
        }
        let _minor = map.req_u8(1).map_err(|_| StoreError::CorruptStoreEntry)?;
        let project_id = map
            .req_bytes_fixed::<16>(10)
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let r_min = map.req_u8(11).map_err(|_| StoreError::CorruptStoreEntry)?;
        let eligible_durable_replicas =
            map.req_u8(12).map_err(|_| StoreError::CorruptStoreEntry)?;
        let single_copy_risk_accepted = map
            .req_value(13)
            .and_then(|v| v.as_bool())
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let previously_met_r_min = map
            .req_value(14)
            .and_then(|v| v.as_bool())
            .map_err(|_| StoreError::CorruptStoreEntry)?;

        Ok((
            project_id,
            DurabilityStatus {
                r_min,
                eligible_durable_replicas,
                single_copy_risk_accepted,
                previously_met_r_min,
            },
        ))
    }

    fn load_pins_set(&self) -> Result<BTreeSet<ObjectId>, StoreError> {
        let pins_path = self.alpha_dir().join("pins.cbor");
        if !pins_path.exists() {
            return Ok(BTreeSet::new());
        }
        let raw = fs::read(&pins_path).map_err(|_| StoreError::Io)?;
        let val = decode_canonical(&raw).map_err(|_| StoreError::CorruptStoreEntry)?;
        let arr = val
            .into_array()
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let mut set = BTreeSet::new();
        for item in arr {
            let id = item
                .as_bytes_fixed::<32>()
                .map_err(|_| StoreError::CorruptStoreEntry)?;
            set.insert(ObjectId::from(id));
        }
        Ok(set)
    }

    fn persist_pins(&mut self, pins: &BTreeSet<ObjectId>) -> Result<(), StoreError> {
        let items: Vec<CborValue> = pins
            .iter()
            .map(|id| CborValue::Bytes(id.as_bytes().to_vec()))
            .collect();
        let bytes = encode_canonical(&CborValue::Array(items))?;
        let alpha_dir = self.alpha_dir();
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("pins.cbor"),
            &mut self.write_seq,
            &bytes,
        )
    }

    fn chunk_path(&self, chunk_id: &[u8; 32]) -> PathBuf {
        let hex = hex_encode(chunk_id);
        self.alpha_dir()
            .join("chunks")
            .join(&hex[0..2])
            .join(format!("{hex}.alp1"))
    }

    fn object_path(&self, id: &ObjectId) -> PathBuf {
        let hex = hex_encode(id.as_bytes());
        self.alpha_dir()
            .join("objects")
            .join(&hex[0..2])
            .join(format!("{hex}.enc"))
    }

    fn ref_meta_path(&self, ref_id: &RefId) -> PathBuf {
        let hex = hex_encode(ref_id);
        self.alpha_dir()
            .join("refs/meta")
            .join(format!("{hex}.enc"))
    }

    fn ref_log_path(&self, seq: u64) -> PathBuf {
        self.alpha_dir()
            .join("refs/log")
            .join(format!("{seq:016x}.cbor"))
    }

    fn object_aad(&self, id: &ObjectId) -> Vec<u8> {
        let mut aad = Vec::with_capacity(AAD_OBJECT_PREFIX.len() + 16 + 32);
        aad.extend_from_slice(AAD_OBJECT_PREFIX);
        aad.extend_from_slice(&self.project_id);
        aad.extend_from_slice(id.as_bytes());
        aad
    }

    fn next_object_nonce(&mut self, id: &ObjectId) -> [u8; XCHACHA_NONCE_LEN] {
        self.write_seq = self.write_seq.wrapping_add(1);
        let mut msg = [0u8; 40];
        msg[0..8].copy_from_slice(&self.write_seq.to_be_bytes());
        msg[8..40].copy_from_slice(id.as_bytes());
        let digest = blake3_keyed(self.nonce_seed.expose_secret(), &msg);
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(&digest[..XCHACHA_NONCE_LEN]);
        nonce
    }

    fn list_all_stored_ids<const N: usize>(
        base_dir: &Path,
        ext: &str,
    ) -> Result<Vec<([u8; N], PathBuf)>, StoreError> {
        let mut out = Vec::new();
        if !base_dir.exists() {
            return Ok(out);
        }
        for shard in fs::read_dir(base_dir).map_err(|_| StoreError::Io)? {
            let shard = shard.map_err(|_| StoreError::Io)?;
            let shard_path = shard.path();
            if !shard_path.is_dir() {
                continue;
            }
            for entry in fs::read_dir(&shard_path).map_err(|_| StoreError::Io)? {
                let entry = entry.map_err(|_| StoreError::Io)?;
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Some(hex_part) = file_name.strip_suffix(ext) else {
                    continue;
                };
                let id = hex_decode_fixed::<N>(hex_part).ok_or(StoreError::CorruptStoreEntry)?;
                out.push((id, path));
            }
        }
        out.sort_by_key(|a| a.0);
        Ok(out)
    }

    /// Sweeps all on-disk objects and chunks not reachable from `self.pinned_roots()`.
    pub fn sweep_unpinned(&mut self) -> Result<(usize, usize), StoreError> {
        let roots = self.pinned_roots()?;
        let reach = collect_reachable_set(self, &roots)?;

        let mut swept_objs = 0usize;
        for (raw_id, path) in
            Self::list_all_stored_ids::<32>(&self.alpha_dir().join("objects"), ".enc")?
        {
            let oid = ObjectId::from(raw_id);
            if !reach.objects.contains(&oid) {
                fs::remove_file(path).map_err(|_| StoreError::Io)?;
                swept_objs += 1;
            }
        }

        let mut swept_chunks = 0usize;
        for (cid, path) in
            Self::list_all_stored_ids::<32>(&self.alpha_dir().join("chunks"), ".alp1")?
        {
            if !reach.chunks.contains(&cid) {
                fs::remove_file(path).map_err(|_| StoreError::Io)?;
                swept_chunks += 1;
            }
        }

        Ok((swept_objs, swept_chunks))
    }

    /// Exports all stored `ALP1` chunks, decrypted-and-reverified objects, `RefMeta` ciphertexts,
    /// ref-log chain, and pins into a `MetadataKey`-encrypted `.alphabundle`.
    pub fn export_bundle<R: Rng>(&self, rng: &mut R) -> Result<Vec<u8>, StoreError> {
        let e0 = self.keystore.get_epoch_secret(0)?;
        let e0_keys = derive_epoch_keys(SUITE_ID_V1, &e0, &self.project_id)?;

        let mut chunk_entries = Vec::new();
        for (cid, _) in Self::list_all_stored_ids::<32>(&self.alpha_dir().join("chunks"), ".alp1")?
        {
            let stored = self.get_chunk(&cid)?;
            chunk_entries.push(CborValue::Array(vec![
                CborValue::Bytes(cid.to_vec()),
                CborValue::Bytes(stored),
            ]));
        }

        let mut object_entries = Vec::new();
        for (raw_id, _) in
            Self::list_all_stored_ids::<32>(&self.alpha_dir().join("objects"), ".enc")?
        {
            let oid = ObjectId::from(raw_id);
            let canonical_bytes = self.get_object_bytes(&oid)?;
            object_entries.push(CborValue::Array(vec![
                CborValue::Bytes(raw_id.to_vec()),
                CborValue::Bytes(canonical_bytes),
            ]));
        }

        let mut ref_meta_entries = Vec::new();
        for ref_id in self.list_ref_ids()? {
            let ct = self.get_ref_meta_ciphertext(&ref_id)?;
            ref_meta_entries.push(CborValue::Array(vec![
                CborValue::Bytes(ref_id.to_vec()),
                CborValue::Bytes(ct),
            ]));
        }

        let reflog_entries: Vec<CborValue> = self
            .list_reflog_bytes()?
            .into_iter()
            .map(CborValue::Bytes)
            .collect();

        let pin_entries: Vec<CborValue> = self
            .pinned_roots()?
            .into_iter()
            .map(|id| CborValue::Bytes(id.as_bytes().to_vec()))
            .collect();

        let payload_cbor = CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::from(FORMAT_MAJOR_V1)),
            (CborValue::Unsigned(1), CborValue::from(FORMAT_MINOR_V1)),
            (CborValue::Unsigned(10), CborValue::Array(chunk_entries)),
            (CborValue::Unsigned(11), CborValue::Array(object_entries)),
            (CborValue::Unsigned(12), CborValue::Array(ref_meta_entries)),
            (CborValue::Unsigned(13), CborValue::Array(reflog_entries)),
            (CborValue::Unsigned(14), CborValue::Array(pin_entries)),
        ]);
        let encoded = encode_canonical(&payload_cbor)?;
        let pt = Plaintext::new(encoded);

        let nonce = random_nonce(rng);
        let mut header = [0u8; BUNDLE_HEADER_LEN];
        header[0..4].copy_from_slice(BUNDLE_MAGIC);
        header[4] = BUNDLE_VERSION;
        header[5..21].copy_from_slice(&self.project_id);
        header[21..BUNDLE_HEADER_LEN].copy_from_slice(&nonce);

        let ct = aead_encrypt(
            SUITE_ID_V1,
            e0_keys.metadata_key.expose_secret(),
            &nonce,
            &header,
            &pt,
        )?;
        let mut bundle = Vec::with_capacity(BUNDLE_HEADER_LEN + ct.len());
        bundle.extend_from_slice(&header);
        bundle.extend_from_slice(&ct);
        let _ = fs::remove_dir_all(self.alpha_dir().join(".tmp"));
        Ok(bundle)
    }

    /// Verifies and imports an encrypted `.alphabundle` into a new `.alpha/` repository at `dest_worktree_root`.
    pub fn import_bundle_into<R: Rng>(
        dest_worktree_root: &Path,
        rng: &mut R,
        dest_passphrase: &[u8],
        argon_params: Argon2idParams,
        source_epoch0_secret: EpochSecret,
        source_identity: IdentityKeys,
        bundle_bytes: &[u8],
    ) -> Result<Self, StoreError> {
        let alpha_dir = dest_worktree_root.join(REPO_DIR_NAME);
        if alpha_dir.exists() {
            return Err(StoreError::RepoAlreadyExists);
        }
        if bundle_bytes.len() < BUNDLE_HEADER_LEN
            || &bundle_bytes[0..4] != BUNDLE_MAGIC
            || bundle_bytes[4] != BUNDLE_VERSION
        {
            return Err(StoreError::InvalidBundle);
        }

        let mut project_id = [0u8; 16];
        project_id.copy_from_slice(&bundle_bytes[5..21]);
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(&bundle_bytes[21..BUNDLE_HEADER_LEN]);

        let e0_keys = derive_epoch_keys(SUITE_ID_V1, &source_epoch0_secret, &project_id)
            .map_err(|_| StoreError::InvalidBundle)?;
        let pt = aead_decrypt(
            SUITE_ID_V1,
            e0_keys.metadata_key.expose_secret(),
            &nonce,
            &bundle_bytes[..BUNDLE_HEADER_LEN],
            &bundle_bytes[BUNDLE_HEADER_LEN..],
        )
        .map_err(|_| StoreError::InvalidBundle)?;

        let decoded =
            decode_canonical(pt.expose_plaintext()).map_err(|_| StoreError::InvalidBundle)?;
        let mut map = IntMap::from_cbor(decoded, &[0, 1, 10, 11, 12, 13, 14])
            .map_err(|_| StoreError::InvalidBundle)?;
        if map.req_u8(0).map_err(|_| StoreError::InvalidBundle)? != FORMAT_MAJOR_V1 {
            return Err(StoreError::InvalidBundle);
        }
        let _minor = map.req_u8(1).map_err(|_| StoreError::InvalidBundle)?;

        let mut chunks = Vec::new();
        for item in map.req_array(10).map_err(|_| StoreError::InvalidBundle)? {
            let pair = item.into_array().map_err(|_| StoreError::InvalidBundle)?;
            if pair.len() != 2 {
                return Err(StoreError::InvalidBundle);
            }
            let cid = pair[0]
                .as_bytes_fixed::<32>()
                .map_err(|_| StoreError::InvalidBundle)?;
            let stored = pair[1]
                .as_bytes()
                .map_err(|_| StoreError::InvalidBundle)?
                .to_vec();
            parse_header(&stored).map_err(|_| StoreError::InvalidBundle)?;
            chunks.push((cid, stored));
        }

        let mut objects = Vec::new();
        for item in map.req_array(11).map_err(|_| StoreError::InvalidBundle)? {
            let pair = item.into_array().map_err(|_| StoreError::InvalidBundle)?;
            if pair.len() != 2 {
                return Err(StoreError::InvalidBundle);
            }
            let oid = ObjectId::from(
                pair[0]
                    .as_bytes_fixed::<32>()
                    .map_err(|_| StoreError::InvalidBundle)?,
            );
            let body = pair[1]
                .as_bytes()
                .map_err(|_| StoreError::InvalidBundle)?
                .to_vec();
            verify_content_address(&oid, &body).map_err(|_| StoreError::InvalidBundle)?;
            objects.push((oid, body));
        }

        let mut temp_refs = InMemoryRefStore::new();
        let mut ref_metas = Vec::new();
        for item in map.req_array(12).map_err(|_| StoreError::InvalidBundle)? {
            let pair = item.into_array().map_err(|_| StoreError::InvalidBundle)?;
            if pair.len() != 2 {
                return Err(StoreError::InvalidBundle);
            }
            let rid = pair[0]
                .as_bytes_fixed::<16>()
                .map_err(|_| StoreError::InvalidBundle)?;
            let ct = pair[1]
                .as_bytes()
                .map_err(|_| StoreError::InvalidBundle)?
                .to_vec();
            let _ = open_ref_meta(&e0_keys.metadata_key, &project_id, &rid, &ct)
                .map_err(|_| StoreError::InvalidBundle)?;
            temp_refs
                .put_ref_meta_ciphertext(rid, &ct)
                .map_err(|_| StoreError::InvalidBundle)?;
            ref_metas.push((rid, ct));
        }

        let mut reflogs = Vec::new();
        for (idx, item) in map
            .req_array(13)
            .map_err(|_| StoreError::InvalidBundle)?
            .into_iter()
            .enumerate()
        {
            let raw = item.into_bytes().map_err(|_| StoreError::InvalidBundle)?;
            let seq = (idx as u64) + 1;
            temp_refs
                .append_reflog_bytes(seq, &raw)
                .map_err(|_| StoreError::InvalidBundle)?;
            reflogs.push((seq, raw));
        }
        let _verified_sm = RefLogStateMachine::replay_signed_store(project_id, &temp_refs)
            .map_err(|_| StoreError::InvalidBundle)?;

        let mut pins = Vec::new();
        for item in map.req_array(14).map_err(|_| StoreError::InvalidBundle)? {
            let oid = ObjectId::from(
                item.as_bytes_fixed::<32>()
                    .map_err(|_| StoreError::InvalidBundle)?,
            );
            pins.push(oid);
        }

        // Everything verified in-memory; commit to disk!
        let mut keystore = UnlockedKeyStore::new();
        keystore.put_identity_keys(source_identity)?;
        keystore.put_epoch_secret(0, source_epoch0_secret)?;

        for sub in ["chunks", "objects", "refs/meta", "refs/log"] {
            fs::create_dir_all(alpha_dir.join(sub)).map_err(|_| StoreError::Io)?;
        }

        let mut repo = Self {
            root: dest_worktree_root.to_path_buf(),
            project_id,
            durability: DurabilityStatus::new_local(2, true),
            keystore: keystore.duplicate(),
            nonce_seed: SecretKey::from_rng(rng),
            write_seq: 0,
        };
        let sealed_ks = repo
            .keystore
            .seal_to_bytes(rng, dest_passphrase, argon_params)?;
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("keystore.bin"),
            &mut repo.write_seq,
            &sealed_ks,
        )?;
        repo.persist_config()?;
        for (cid, stored) in chunks {
            repo.put_chunk(cid, &stored)?;
        }
        for (oid, body) in objects {
            repo.put_object_bytes(oid, &body)?;
        }
        for (rid, ct) in ref_metas {
            repo.put_ref_meta_ciphertext(rid, &ct)?;
        }
        for (seq, raw) in reflogs {
            repo.append_reflog_bytes(seq, &raw)?;
        }
        for pin in pins {
            repo.pin_root(pin)?;
        }
        atomic_write(
            &alpha_dir,
            &alpha_dir.join("format"),
            &mut repo.write_seq,
            b"1.0\n",
        )?;
        let _ = fs::remove_dir_all(alpha_dir.join(".tmp"));
        Ok(repo)
    }
}

impl ChunkSource for LocalRepo {
    fn put_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), VcsError> {
        let _ = parse_header(stored)?;
        let path = self.chunk_path(&chunk_id);
        if path.exists() {
            return Ok(());
        }
        let alpha_dir = self.alpha_dir();
        atomic_write(&alpha_dir, &path, &mut self.write_seq, stored)
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))?;
        if let Ok(Some(mut db)) = MetaDb::open_if_exists(&alpha_dir) {
            db.record_chunk(&chunk_id, stored.len())
                .map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))?;
        }
        Ok(())
    }

    fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, VcsError> {
        let path = self.chunk_path(chunk_id);
        if !path.exists() {
            return Err(VcsError::ChunkNotFound);
        }
        let stored = fs::read(&path).map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))?;
        let _ = parse_header(&stored)?;
        Ok(stored)
    }

    fn has_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, VcsError> {
        Ok(self.chunk_path(chunk_id).exists())
    }
}

impl ObjectStore for LocalRepo {
    fn put_object_bytes(&mut self, id: ObjectId, canonical_bytes: &[u8]) -> Result<(), VcsError> {
        verify_content_address(&id, canonical_bytes)?;
        let path = self.object_path(&id);
        if path.exists() {
            return Ok(());
        }
        let epoch_keys = self
            .active_epoch_keys()
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-006"))?;
        let nonce = self.next_object_nonce(&id);
        let aad = self.object_aad(&id);
        let pt = Plaintext::new(canonical_bytes.to_vec());
        let ct = aead_encrypt(
            SUITE_ID_V1,
            epoch_keys.metadata_key.expose_secret(),
            &nonce,
            &aad,
            &pt,
        )?;
        let mut on_disk = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
        on_disk.extend_from_slice(&nonce);
        on_disk.extend_from_slice(&ct);

        let alpha_dir = self.alpha_dir();
        atomic_write(&alpha_dir, &path, &mut self.write_seq, &on_disk)
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))
    }

    fn get_object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>, VcsError> {
        let path = self.object_path(id);
        if !path.exists() {
            return Err(VcsError::ObjectNotFound(*id));
        }
        let on_disk = fs::read(&path).map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))?;
        if on_disk.len() < XCHACHA_NONCE_LEN {
            return Err(VcsError::IntegrityMismatch);
        }
        let (nonce_slice, ct) = on_disk.split_at(XCHACHA_NONCE_LEN);
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        nonce.copy_from_slice(nonce_slice);
        let aad = self.object_aad(id);

        // Try active epoch down to epoch 0 so rotated epochs remain readable locally.
        for es in self.keystore.epochs.values().rev() {
            let keys = derive_epoch_keys(SUITE_ID_V1, es, &self.project_id)?;
            if let Ok(pt) = aead_decrypt(
                SUITE_ID_V1,
                keys.metadata_key.expose_secret(),
                &nonce,
                &aad,
                ct,
            ) {
                verify_content_address(id, pt.expose_plaintext())?;
                return Ok(pt.expose_plaintext().clone());
            }
        }
        Err(VcsError::IntegrityMismatch)
    }

    fn has_object(&self, id: &ObjectId) -> Result<bool, VcsError> {
        Ok(self.object_path(id).exists())
    }

    fn pin_root(&mut self, root_id: ObjectId) -> Result<(), VcsError> {
        if !self.has_object(&root_id)? {
            return Err(VcsError::ObjectNotFound(root_id));
        }
        let mut pins = self
            .load_pins_set()
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-005"))?;
        pins.insert(root_id);
        self.persist_pins(&pins)
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))
    }

    fn unpin_root(&mut self, root_id: &ObjectId) -> Result<bool, VcsError> {
        let mut pins = self
            .load_pins_set()
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-005"))?;
        let removed = pins.remove(root_id);
        if removed {
            self.persist_pins(&pins)
                .map_err(|_| VcsError::Storage("ALPHA-E-STORE-001"))?;
        }
        Ok(removed)
    }

    fn pinned_roots(&self) -> Result<Vec<ObjectId>, VcsError> {
        let pins = self
            .load_pins_set()
            .map_err(|_| VcsError::Storage("ALPHA-E-STORE-005"))?;
        Ok(pins.into_iter().collect())
    }
}

impl RefStore for LocalRepo {
    fn put_ref_meta_ciphertext(&mut self, ref_id: RefId, ct: &[u8]) -> Result<(), RefsError> {
        let path = self.ref_meta_path(&ref_id);
        let alpha_dir = self.alpha_dir();
        atomic_write(&alpha_dir, &path, &mut self.write_seq, ct)
            .map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))
    }

    fn get_ref_meta_ciphertext(&self, ref_id: &RefId) -> Result<Vec<u8>, RefsError> {
        let path = self.ref_meta_path(ref_id);
        if !path.exists() {
            return Err(RefsError::RefNotFound);
        }
        fs::read(&path).map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))
    }

    fn delete_ref_meta_ciphertext(&mut self, ref_id: &RefId) -> Result<bool, RefsError> {
        let path = self.ref_meta_path(ref_id);
        if !path.exists() {
            return Ok(false);
        }
        fs::remove_file(&path).map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))?;
        Ok(true)
    }

    fn list_ref_ids(&self) -> Result<Vec<RefId>, RefsError> {
        let dir = self.alpha_dir().join("refs/meta");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))? {
            let entry = entry.map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(hex_part) = name.strip_suffix(".enc") else {
                continue;
            };
            let id =
                hex_decode_fixed::<16>(hex_part).ok_or(RefsError::Storage("ALPHA-E-STORE-005"))?;
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(ids)
    }

    fn append_reflog_bytes(&mut self, seq: u64, bytes: &[u8]) -> Result<(), RefsError> {
        let existing = self.list_reflog_bytes()?;
        let expected = (existing.len() as u64) + 1;
        if seq != expected {
            return Err(RefsError::InvalidSequence);
        }
        let path = self.ref_log_path(seq);
        let alpha_dir = self.alpha_dir();
        atomic_write(&alpha_dir, &path, &mut self.write_seq, bytes)
            .map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))
    }

    fn list_reflog_bytes(&self) -> Result<Vec<Vec<u8>>, RefsError> {
        let dir = self.alpha_dir().join("refs/log");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut files = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))? {
            let entry = entry.map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(hex_seq) = name.strip_suffix(".cbor") else {
                continue;
            };
            let seq = u64::from_str_radix(hex_seq, 16)
                .map_err(|_| RefsError::Storage("ALPHA-E-STORE-005"))?;
            files.push((seq, path));
        }
        files.sort_by_key(|(s, _)| *s);
        let mut out = Vec::with_capacity(files.len());
        for (idx, (seq, path)) in files.into_iter().enumerate() {
            if seq != (idx as u64) + 1 {
                return Err(RefsError::InvalidSequence);
            }
            out.push(fs::read(&path).map_err(|_| RefsError::Storage("ALPHA-E-STORE-001"))?);
        }
        Ok(out)
    }
}
