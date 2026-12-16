//! Production MLS Delivery Service (`ADR-0021`), `MlsDevice` group lifecycle,
//! credential roster verification (`format-v1.md` §6.1), and `KeyLogEntry` chain (`ADR-0014`).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`):
//! - `#![no_std]` + `alloc` in our own code; `#![forbid(unsafe_code)]`.
//! - Compiles and passes tests on `wasm32-unknown-unknown`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use alpha_crypto::{derive_epoch_keys, CryptoError, EpochKeys, EpochSecret, Rng, SUITE_ID_V1};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, IntMap, Object, ObjectId,
    ObjectSchema,
};
use alpha_proto::{WireErrorCode, MAX_GET_COMMITS_LIMIT};
use alpha_refs::{open_key_log_entry, seal_key_log_entry, RefsError};
use alpha_vcs::{ObjectStore, VcsError};
use openmls::prelude::{
    tls_codec::Serialize, BasicCredential, Ciphersuite, CredentialType, CredentialWithKey,
    DeserializeBytes, KeyPackage, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use zeroize::Zeroize;

use crate::spike::EXPORTER_LABEL;

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Production MLS & Delivery Service errors (`ALPHA-E-CRYPTO-9NN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MlsError {
    #[error("ALPHA-E-CRYPTO-901: stale MLS epoch (expected {expected}, got {got})")]
    StaleEpoch { expected: u64, got: u64 },
    #[error("ALPHA-E-CRYPTO-902: MLS credential failed roster verification")]
    BadCredential,
    #[error("ALPHA-E-CRYPTO-903: no single-use KeyPackage available for target device")]
    NoKeyPackageAvailable,
    #[error("ALPHA-E-CRYPTO-904: device is not an active member of this MLS group")]
    NotGroupMember,
    #[error("ALPHA-E-CRYPTO-905: KeyLogEntry chain tampered or broken")]
    KeyLogBroken,
    #[error("ALPHA-E-CRYPTO-906: invalid GetCommits limit {0} (max 64)")]
    CommitLimitExceeded(u16),
    #[error("ALPHA-E-CRYPTO-907: OpenMLS operation failed: {0}")]
    OpenMls(String),
    #[error("ALPHA-E-CRYPTO-908: {0}")]
    Format(#[from] FormatError),
    #[error("ALPHA-E-CRYPTO-909: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ALPHA-E-CRYPTO-910: {0}")]
    Refs(#[from] RefsError),
    #[error("ALPHA-E-CRYPTO-911: {0}")]
    Vcs(#[from] VcsError),
    #[error("ALPHA-E-CRYPTO-999: not implemented")]
    NotImplemented,
}

impl MlsError {
    /// Numeric `NNN` part of `ALPHA-E-CRYPTO-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::StaleEpoch { .. } => 901,
            Self::BadCredential => 902,
            Self::NoKeyPackageAvailable => 903,
            Self::NotGroupMember => 904,
            Self::KeyLogBroken => 905,
            Self::CommitLimitExceeded(_) => 906,
            Self::OpenMls(_) => 907,
            Self::Format(_) => 908,
            Self::Crypto(_) => 909,
            Self::Refs(_) => 910,
            Self::Vcs(_) => 911,
            Self::NotImplemented => 999,
        }
    }
}

/// Authority Delivery Service response to `SubmitCommit` (`ADR-0021`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome {
    pub accepted: bool,
    pub new_epoch: u64,
    pub error_code: Option<WireErrorCode>,
}

#[derive(Default)]
struct ProjectDsState {
    current_epoch: u64,
    commits: Vec<Vec<u8>>,
    proposals: Vec<(u64, Vec<u8>)>,
    key_packages: BTreeMap<[u8; 32], VecDeque<Vec<u8>>>,
    welcomes: BTreeMap<[u8; 32], Vec<u8>>,
}

/// Authority-side MLS Delivery Service (`ADR-0021`): relays only opaque MLS ciphertext
/// (`KeyPackage`, `Proposal`, `Commit`, `Welcome`), sequences epochs via CAS, and never holds keys.
#[derive(Default)]
pub struct MlsDeliveryService {
    projects: BTreeMap<[u8; 16], ProjectDsState>,
}

impl MlsDeliveryService {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores single-use `KeyPackage`s published by `device_pubkey` for `project_id`.
    pub fn publish_key_packages(
        &mut self,
        project_id: [u8; 16],
        device_pubkey: [u8; 32],
        packages: Vec<Vec<u8>>,
    ) {
        let proj = self.projects.entry(project_id).or_default();
        let queue = proj.key_packages.entry(device_pubkey).or_default();
        queue.extend(packages);
    }

    /// Returns remaining single-use `KeyPackage` count for `device_pubkey` (refill threshold `< 10`).
    #[must_use]
    pub fn remaining_key_packages(&self, project_id: &[u8; 16], device_pubkey: &[u8; 32]) -> usize {
        self.projects
            .get(project_id)
            .and_then(|p| p.key_packages.get(device_pubkey))
            .map_or(0, VecDeque::len)
    }

    /// Pops and deletes one single-use `KeyPackage` for `target_device` (`format-v1.md` §6.1).
    pub fn take_key_package(
        &mut self,
        project_id: &[u8; 16],
        target_device: &[u8; 32],
    ) -> Result<Vec<u8>, MlsError> {
        self.projects
            .get_mut(project_id)
            .and_then(|p| p.key_packages.get_mut(target_device))
            .and_then(VecDeque::pop_front)
            .ok_or(MlsError::NoKeyPackageAvailable)
    }

    /// Buffers an opaque MLS Proposal for the project's active epoch (`ADR-0021`).
    pub fn submit_proposal(
        &mut self,
        project_id: [u8; 16],
        epoch: u64,
        proposal_bytes: Vec<u8>,
    ) -> Result<(), MlsError> {
        let proj = self.projects.entry(project_id).or_default();
        if epoch != proj.current_epoch {
            return Err(MlsError::StaleEpoch {
                expected: proj.current_epoch,
                got: epoch,
            });
        }
        proj.proposals.push((epoch, proposal_bytes));
        Ok(())
    }

    /// Atomically sequences a `Commit` using CAS on `source_epoch == current_epoch` (`ADR-0021`).
    pub fn submit_commit(
        &mut self,
        project_id: [u8; 16],
        source_epoch: u64,
        commit_bytes: Vec<u8>,
        welcomes: Vec<([u8; 32], Vec<u8>)>,
    ) -> CommitOutcome {
        let proj = self.projects.entry(project_id).or_default();
        if source_epoch != proj.current_epoch {
            return CommitOutcome {
                accepted: false,
                new_epoch: proj.current_epoch,
                error_code: Some(WireErrorCode::StaleEpoch),
            };
        }
        proj.current_epoch += 1;
        proj.commits.push(commit_bytes);
        proj.proposals.clear();
        for (dev_pk, welcome) in welcomes {
            proj.welcomes.insert(dev_pk, welcome);
        }
        CommitOutcome {
            accepted: true,
            new_epoch: proj.current_epoch,
            error_code: None,
        }
    }

    /// Returns up to `limit` (`<= 64`) accepted Commits starting at `since_epoch`.
    pub fn get_commits(
        &self,
        project_id: &[u8; 16],
        since_epoch: u64,
        limit: u16,
    ) -> Result<Vec<Vec<u8>>, MlsError> {
        if limit > MAX_GET_COMMITS_LIMIT {
            return Err(MlsError::CommitLimitExceeded(limit));
        }
        let Some(proj) = self.projects.get(project_id) else {
            return Ok(Vec::new());
        };
        let start = usize::try_from(since_epoch).unwrap_or(usize::MAX);
        if start >= proj.commits.len() {
            return Ok(Vec::new());
        }
        let end = start
            .saturating_add(usize::from(limit))
            .min(proj.commits.len());
        Ok(proj.commits[start..end].to_vec())
    }

    /// Takes and removes the pending `Welcome` for `target_device`.
    pub fn take_welcome(
        &mut self,
        project_id: &[u8; 16],
        target_device: &[u8; 32],
    ) -> Option<Vec<u8>> {
        self.projects
            .get_mut(project_id)
            .and_then(|p| p.welcomes.remove(target_device))
    }

    /// Current sequenced MLS epoch for `project_id`.
    #[must_use]
    pub fn current_epoch(&self, project_id: &[u8; 16]) -> u64 {
        self.projects.get(project_id).map_or(0, |p| p.current_epoch)
    }
}

/// Authorized project device roster: `device_pubkey -> (identity_pubkey, device_cert)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorizedRoster {
    pub devices: BTreeMap<[u8; 32], ([u8; 32], Vec<u8>)>,
}

/// Staged commit + optional welcome ready to submit to [`MlsDeliveryService`].
pub struct PendingCommit {
    pub commit_bytes: Vec<u8>,
    pub welcome_bytes: Option<Vec<u8>>,
}

fn encode_alpha_credential(
    identity_pubkey: &[u8; 32],
    device_pubkey: &[u8; 32],
    device_cert: &[u8],
) -> Result<Vec<u8>, MlsError> {
    let val = CborValue::Map(vec![
        (
            CborValue::Unsigned(0),
            CborValue::Bytes(identity_pubkey.to_vec()),
        ),
        (
            CborValue::Unsigned(1),
            CborValue::Bytes(device_pubkey.to_vec()),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Bytes(device_cert.to_vec()),
        ),
    ]);
    Ok(encode_canonical(&val)?)
}

fn verify_alpha_credential(raw: &[u8], roster: &AuthorizedRoster) -> Result<[u8; 32], MlsError> {
    let val = decode_canonical(raw).map_err(|_| MlsError::BadCredential)?;
    let mut map = IntMap::from_cbor(val, &[0, 1, 2]).map_err(|_| MlsError::BadCredential)?;
    let id_pk = map
        .req_bytes_fixed::<32>(0)
        .map_err(|_| MlsError::BadCredential)?;
    let dev_pk = map
        .req_bytes_fixed::<32>(1)
        .map_err(|_| MlsError::BadCredential)?;
    let cert = map.req_bytes(2).map_err(|_| MlsError::BadCredential)?;

    match roster.devices.get(&dev_pk) {
        Some((expected_id, expected_cert)) if *expected_id == id_pk && *expected_cert == cert => {
            Ok(dev_pk)
        }
        _ => Err(MlsError::BadCredential),
    }
}

fn verify_group_roster(group: &MlsGroup, roster: &AuthorizedRoster) -> Result<(), MlsError> {
    for member in group.members() {
        if member.credential.credential_type() != CredentialType::Basic {
            return Err(MlsError::BadCredential);
        }
        let basic =
            BasicCredential::try_from(member.credential).map_err(|_| MlsError::BadCredential)?;
        let _ = verify_alpha_credential(basic.identity(), roster)?;
    }
    Ok(())
}

fn mls_err<E: core::fmt::Display>(ctx: &str, res: Result<impl Sized, E>) -> Result<(), MlsError> {
    res.map(|_| ())
        .map_err(|e| MlsError::OpenMls(format!("{ctx}: {e}")))
}

fn mls_map<T, E: core::fmt::Display>(ctx: &str, res: Result<T, E>) -> Result<T, MlsError> {
    res.map_err(|e| MlsError::OpenMls(format!("{ctx}: {e}")))
}

/// Production MLS client device state wrapping OpenMLS (`CIPHERSUITE`, `"alpha"` exporter).
pub struct MlsDevice {
    device_pubkey: [u8; 32],
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cred: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl MlsDevice {
    /// Initializes a device with canonical CBOR `AlphaCredential` `{0: id_pk, 1: dev_pk, 2: cert}`.
    pub fn new(
        identity_pubkey: [u8; 32],
        device_pubkey: [u8; 32],
        device_cert: Vec<u8>,
    ) -> Result<Self, MlsError> {
        let provider = OpenMlsRustCrypto::default();
        let cred_bytes = encode_alpha_credential(&identity_pubkey, &device_pubkey, &device_cert)?;
        let credential = BasicCredential::new(cred_bytes);
        let signer = mls_map(
            "signature keypair",
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()),
        )?;
        mls_err("store signer", signer.store(provider.storage()))?;
        let cred = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            device_pubkey,
            provider,
            signer,
            cred,
            group: None,
        })
    }

    #[must_use]
    pub const fn device_pubkey(&self) -> [u8; 32] {
        self.device_pubkey
    }

    /// Generates `count` single-use serialized `KeyPackage`s for publishing to [`MlsDeliveryService`].
    pub fn generate_key_packages(&self, count: usize) -> Result<Vec<Vec<u8>>, MlsError> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let bundle = mls_map(
                "build key package",
                KeyPackage::builder().build(
                    CIPHERSUITE,
                    &self.provider,
                    &self.signer,
                    self.cred.clone(),
                ),
            )?;
            let msg: openmls::prelude::MlsMessageOut = bundle.key_package().clone().into();
            let bytes = mls_map("serialize key package", msg.tls_serialize_detached())?;
            out.push(bytes);
        }
        Ok(out)
    }

    /// Creates a new MLS group at epoch 0 for `project_id`.
    pub fn create_group(&mut self, _project_id: [u8; 16]) -> Result<(), MlsError> {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let group = mls_map(
            "create group",
            MlsGroup::new(&self.provider, &self.signer, &cfg, self.cred.clone()),
        )?;
        self.group = Some(group);
        Ok(())
    }

    /// Stages adding a member from serialized `KeyPackage` bytes (does NOT merge until DS accepts!).
    pub fn stage_add_member(&mut self, kp_bytes: &[u8]) -> Result<PendingCommit, MlsError> {
        let msg = mls_map(
            "deserialize key package",
            MlsMessageIn::tls_deserialize_exact_bytes(kp_bytes),
        )?;
        let MlsMessageBodyIn::KeyPackage(kp_in) = msg.extract() else {
            return Err(MlsError::BadCredential);
        };
        let kp = mls_map(
            "validate key package",
            kp_in.validate(
                self.provider.crypto(),
                openmls::prelude::ProtocolVersion::Mls10,
            ),
        )?;
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        let (commit, welcome, _info) = mls_map(
            "stage add",
            group.add_members(&self.provider, &self.signer, &[kp]),
        )?;
        let commit_bytes = mls_map("serialize commit", commit.tls_serialize_detached())?;
        let welcome_bytes = mls_map("serialize welcome", welcome.tls_serialize_detached())?;
        Ok(PendingCommit {
            commit_bytes,
            welcome_bytes: Some(welcome_bytes),
        })
    }

    /// Stages removing `target_device` from the group (does NOT merge until DS accepts!).
    pub fn stage_remove_device(
        &mut self,
        target_device: &[u8; 32],
    ) -> Result<PendingCommit, MlsError> {
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        let mut target_leaf = None;
        for member in group.members() {
            if member.credential.credential_type() == CredentialType::Basic {
                if let Ok(basic) = BasicCredential::try_from(member.credential) {
                    if let Ok(val) = decode_canonical(basic.identity()) {
                        if let Ok(mut map) = IntMap::from_cbor(val, &[0, 1, 2]) {
                            if let Ok(dev_pk) = map.req_bytes_fixed::<32>(1) {
                                if dev_pk == *target_device {
                                    target_leaf = Some(member.index);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        let leaf = target_leaf.ok_or(MlsError::NotGroupMember)?;
        let (commit, _welcome, _info) = mls_map(
            "stage remove",
            group.remove_members(&self.provider, &self.signer, &[leaf]),
        )?;
        let commit_bytes = mls_map("serialize remove commit", commit.tls_serialize_detached())?;
        Ok(PendingCommit {
            commit_bytes,
            welcome_bytes: None,
        })
    }

    /// Stages a self-update commit rotating epoch secrets (does NOT merge until DS accepts!).
    pub fn stage_self_update(&mut self) -> Result<PendingCommit, MlsError> {
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        let bundle = mls_map(
            "stage self update",
            group.self_update(&self.provider, &self.signer, Default::default()),
        )?;
        let commit_bytes = mls_map(
            "serialize self update",
            bundle.into_commit().tls_serialize_detached(),
        )?;
        Ok(PendingCommit {
            commit_bytes,
            welcome_bytes: None,
        })
    }

    /// Merges the staged pending commit after [`MlsDeliveryService::submit_commit`] accepts it.
    pub fn merge_pending_commit(&mut self) -> Result<(), MlsError> {
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        mls_err(
            "merge pending commit",
            group.merge_pending_commit(&self.provider),
        )
    }

    /// Discards the staged pending commit after a [`MlsError::StaleEpoch`] rejection.
    pub fn discard_pending_commit(&mut self) -> Result<(), MlsError> {
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        mls_err(
            "clear pending commit",
            group.clear_pending_commit(self.provider.storage()),
        )
    }

    /// Joins a group from a `Welcome` message after verifying every member credential against `roster`.
    pub fn join_from_welcome(
        &mut self,
        welcome_bytes: &[u8],
        roster: &AuthorizedRoster,
    ) -> Result<(), MlsError> {
        let msg = mls_map(
            "deserialize welcome",
            MlsMessageIn::tls_deserialize_exact_bytes(welcome_bytes),
        )?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else {
            return Err(MlsError::BadCredential);
        };
        let staged = mls_map(
            "stage welcome",
            StagedWelcome::new_from_welcome(
                &self.provider,
                &MlsGroupJoinConfig::default(),
                w,
                None,
            ),
        )?;
        let group = mls_map("join welcome", staged.into_group(&self.provider))?;
        verify_group_roster(&group, roster)?;
        self.group = Some(group);
        Ok(())
    }

    /// Processes and merges an accepted `Commit` from [`MlsDeliveryService`], verifying `roster`.
    pub fn apply_commit_bytes(
        &mut self,
        commit_bytes: &[u8],
        roster: &AuthorizedRoster,
    ) -> Result<(), MlsError> {
        let msg = mls_map(
            "deserialize commit",
            MlsMessageIn::tls_deserialize_exact_bytes(commit_bytes),
        )?;
        let protocol = mls_map("protocol message", msg.try_into_protocol_message())?;
        let group = self.group.as_mut().ok_or(MlsError::NotGroupMember)?;
        let processed = mls_map(
            "process commit",
            group.process_message(&self.provider, protocol),
        )?;
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Verify any newly added/updated leaf credentials before merging!
                for proposal in staged.queued_proposals() {
                    if let openmls::prelude::Proposal::Add(add_p) = proposal.proposal() {
                        let cred = add_p.key_package().leaf_node().credential();
                        if cred.credential_type() != CredentialType::Basic {
                            return Err(MlsError::BadCredential);
                        }
                        let basic = BasicCredential::try_from(cred.clone())
                            .map_err(|_| MlsError::BadCredential)?;
                        let _ = verify_alpha_credential(basic.identity(), roster)?;
                    }
                }
                mls_err(
                    "merge staged commit",
                    group.merge_staged_commit(&self.provider, *staged),
                )?;
                verify_group_roster(group, roster)?;
                Ok(())
            }
            _ => Err(MlsError::OpenMls(String::from("expected commit"))),
        }
    }

    /// Exports the 32-byte `EpochSecret` for the current epoch (`"alpha"`, `project_id || epoch_be`).
    pub fn export_epoch_secret(
        &self,
        project_id: &[u8; 16],
    ) -> Result<(u64, EpochSecret), MlsError> {
        let group = self.group.as_ref().ok_or(MlsError::NotGroupMember)?;
        if !group.is_active() {
            return Err(MlsError::NotGroupMember);
        }
        let epoch = group.epoch().as_u64();
        let mut ctx = Vec::with_capacity(24);
        ctx.extend_from_slice(project_id);
        ctx.extend_from_slice(&epoch.to_be_bytes());
        let raw = mls_map(
            "export secret",
            group.export_secret(self.provider.crypto(), EXPORTER_LABEL, &ctx, 32),
        )?;
        let slice = raw.as_slice();
        if slice.len() != 32 {
            return Err(MlsError::OpenMls(String::from("invalid export len")));
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(slice);
        let es = EpochSecret::from_bytes(buf);
        buf.zeroize();
        Ok((epoch, es))
    }

    /// Exports `EpochSecret` and derives `(MetadataKey, DedupSecret, BlindIdKey)` per `format-v1.md` §4.
    pub fn derive_epoch_keys(&self, project_id: &[u8; 16]) -> Result<(u64, EpochKeys), MlsError> {
        let (epoch, es) = self.export_epoch_secret(project_id)?;
        let keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
        Ok((epoch, keys))
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.group.as_ref().is_some_and(MlsGroup::is_active)
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group.as_ref().map_or(0, |g| g.epoch().as_u64())
    }
}

/// Seals and stores a `KeyLogEntry` (Kind 14) wrapping `prev_keys` under `new_keys.metadata_key` (`ADR-0014`).
pub fn append_key_log_entry<R: Rng, O: ObjectStore>(
    rng: &mut R,
    objects: &mut O,
    new_epoch: u64,
    prev_keylog_id: Option<ObjectId>,
    prev_keys: &EpochKeys,
    new_keys: &EpochKeys,
) -> Result<ObjectId, MlsError> {
    let entry = seal_key_log_entry(
        rng,
        new_epoch,
        prev_keylog_id,
        prev_keys,
        &new_keys.metadata_key,
    )?;
    let bytes = entry.encode_canonical_body()?;
    let id = ObjectId::from_canonical_body_bytes(&bytes);
    objects.put_object_bytes(id, &bytes)?;
    Ok(id)
}

/// Walks the `KeyLogEntry` chain backwards from `current_epoch` down to `target_epoch`,
/// rejecting any tampered, missing, or reordered chain entries (`ADR-0014`).
pub fn recover_epoch_keys_from_keylog<O: ObjectStore>(
    objects: &O,
    head_keylog_id: Option<ObjectId>,
    current_epoch: u64,
    current_keys: &EpochKeys,
    target_epoch: u64,
) -> Result<EpochKeys, MlsError> {
    if target_epoch > current_epoch {
        return Err(MlsError::KeyLogBroken);
    }
    let mut epoch_cursor = current_epoch;
    let mut keys_cursor = EpochKeys {
        metadata_key: current_keys.metadata_key.duplicate(),
        dedup_secret: current_keys.dedup_secret.duplicate(),
        blind_id_key: current_keys.blind_id_key.duplicate(),
    };
    let mut id_cursor = head_keylog_id;

    while epoch_cursor > target_epoch {
        let oid = id_cursor.ok_or(MlsError::KeyLogBroken)?;
        let bytes = objects
            .get_object_bytes(&oid)
            .map_err(|_| MlsError::KeyLogBroken)?;
        let entry =
            match Object::decode_canonical_body(&bytes).map_err(|_| MlsError::KeyLogBroken)? {
                Object::KeyLogEntry(e) => e,
                _ => return Err(MlsError::KeyLogBroken),
            };
        if entry.epoch != epoch_cursor {
            return Err(MlsError::KeyLogBroken);
        }
        let (prev_id, prev_keys) = open_key_log_entry(&entry, &keys_cursor.metadata_key)
            .map_err(|_| MlsError::KeyLogBroken)?;
        id_cursor = prev_id;
        keys_cursor = prev_keys;
        epoch_cursor -= 1;
    }

    Ok(keys_cursor)
}
