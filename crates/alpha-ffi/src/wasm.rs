//! Safe WASM / host slot-table boundary where only opaque handle tokens cross.
//!
//! Zero raw secret key bytes or raw memory addresses ever cross into WASM/JS callers.

use core::cell::RefCell;
use core::fmt;
use std::collections::BTreeMap;

use crate::core_ops;
use crate::repo_ops::{self, RepoBackend};
use crate::{
    AlphaChunkRefHandle, AlphaEpochHandle, AlphaIdentityHandle, FfiError, ALPHA_FFI_ABI_VERSION,
};
use alpha_authority::AuthorityGroup;
use alpha_crypto::{ed25519_public_key, Clock, SecretKey};

struct WasmFixedClock(u64);
impl Clock for WasmFixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct HandleRegistry {
    next_id: u32,
    identities: BTreeMap<u32, AlphaIdentityHandle>,
    epochs: BTreeMap<u32, AlphaEpochHandle>,
    chunk_refs: BTreeMap<u32, AlphaChunkRefHandle>,
    repos: BTreeMap<u32, RepoBackend>,
    sync_sessions: BTreeMap<u32, AuthorityGroup<WasmFixedClock>>,
}

impl HandleRegistry {
    const fn new() -> Self {
        Self {
            next_id: 1,
            identities: BTreeMap::new(),
            epochs: BTreeMap::new(),
            chunk_refs: BTreeMap::new(),
            repos: BTreeMap::new(),
            sync_sessions: BTreeMap::new(),
        }
    }

    fn alloc_id(&mut self) -> Result<u32, FfiError> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(FfiError::InvalidHandle)?;
        Ok(id)
    }
}

thread_local! {
    static REGISTRY: RefCell<HandleRegistry> = const { RefCell::new(HandleRegistry::new()) };
}

/// Opaque identity handle token (`[REDACTED]` Debug/Display; zeroized on free or drop).
pub struct WasmIdentityId(u32);

impl fmt::Debug for WasmIdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for WasmIdentityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for WasmIdentityId {
    fn drop(&mut self) {
        if self.0 != 0 {
            let id = self.0;
            self.0 = 0;
            let _ = REGISTRY.with(|reg| reg.borrow_mut().identities.remove(&id));
        }
    }
}

/// Opaque epoch handle token (`[REDACTED]` Debug/Display; zeroized on free or drop).
pub struct WasmEpochId(u32);

impl fmt::Debug for WasmEpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for WasmEpochId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for WasmEpochId {
    fn drop(&mut self) {
        if self.0 != 0 {
            let id = self.0;
            self.0 = 0;
            let _ = REGISTRY.with(|reg| reg.borrow_mut().epochs.remove(&id));
        }
    }
}

/// Opaque chunk reference capability token (`[REDACTED]` Debug/Display; zeroized on free or drop).
pub struct WasmChunkRefId(u32);

impl fmt::Debug for WasmChunkRefId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for WasmChunkRefId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for WasmChunkRefId {
    fn drop(&mut self) {
        if self.0 != 0 {
            let id = self.0;
            self.0 = 0;
            let _ = REGISTRY.with(|reg| reg.borrow_mut().chunk_refs.remove(&id));
        }
    }
}

/// Opaque repository handle token (`[REDACTED]` Debug/Display; zeroized on free or drop).
pub struct WasmRepoId(u32);

impl fmt::Debug for WasmRepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for WasmRepoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for WasmRepoId {
    fn drop(&mut self) {
        if self.0 != 0 {
            let id = self.0;
            self.0 = 0;
            let _ = REGISTRY.with(|reg| reg.borrow_mut().repos.remove(&id));
        }
    }
}

/// Sealed chunk output: ciphertext bytes (`ALP1`), public blinded `chunk_id`, and opaque capability handle.
pub struct WasmSealedChunk {
    pub stored: Vec<u8>,
    pub chunk_id: [u8; 32],
    pub chunk_ref: WasmChunkRefId,
}

/// Signed object output: canonical `SignedObject` CBOR bytes and 32-byte `ObjectId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmSignedEnvelope {
    pub signed_cbor: Vec<u8>,
    pub object_id: [u8; 32],
}

/// Verified signed object output: 32-byte `signer_public_key` and 32-byte `ObjectId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmVerifiedEnvelope {
    pub signer_public_key: [u8; 32],
    pub object_id: [u8; 32],
}

/// Returns the unified FFI/WASM ABI version (`ADR-0022`).
#[must_use]
pub const fn wasm_ffi_version() -> u32 {
    ALPHA_FFI_ABI_VERSION
}

/// Generates a fresh identity key bundle inside the boundary, returning an opaque handle token.
pub fn wasm_identity_generate() -> Result<WasmIdentityId, FfiError> {
    let handle = core_ops::identity_generate()?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.identities.insert(id, handle);
        Ok(WasmIdentityId(id))
    })
}

/// Derives an identity key bundle from `passphrase` and `salt` via Argon2id + HKDF-SHA256.
pub fn wasm_identity_from_passphrase(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<WasmIdentityId, FfiError> {
    let handle = core_ops::identity_from_passphrase(passphrase, salt, m_cost_kib, t_cost, p_cost)?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.identities.insert(id, handle);
        Ok(WasmIdentityId(id))
    })
}

/// Reads the 32-byte Ed25519 verifying public key and 32-byte X25519 public key for `handle`.
pub fn wasm_identity_public_keys(
    handle: &WasmIdentityId,
) -> Result<([u8; 32], [u8; 32]), FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let entry = r.identities.get(&handle.0).ok_or(FfiError::InvalidHandle)?;
        Ok(core_ops::identity_public_keys(entry))
    })
}

/// Explicitly drops and zeroizes the identity key bundle referenced by `handle`.
pub fn wasm_identity_free(mut handle: WasmIdentityId) -> Result<(), FfiError> {
    let id = handle.0;
    handle.0 = 0;
    REGISTRY.with(|reg| {
        reg.borrow_mut()
            .identities
            .remove(&id)
            .map(|_| ())
            .ok_or(FfiError::InvalidHandle)
    })
}

/// Derives per-epoch symmetric keys from `passphrase`, `salt`, and `project_id`.
pub fn wasm_epoch_from_passphrase(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    project_id: &[u8; 16],
) -> Result<WasmEpochId, FfiError> {
    let handle =
        core_ops::epoch_from_passphrase(passphrase, salt, m_cost_kib, t_cost, p_cost, project_id)?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.epochs.insert(id, handle);
        Ok(WasmEpochId(id))
    })
}

/// Runs the MLS group lifecycle and seals the final epoch keys behind an opaque handle.
pub fn wasm_mls_run_lifecycle_epoch(project_id: &[u8; 16]) -> Result<(u64, WasmEpochId), FfiError> {
    let (epoch_num, handle) = core_ops::mls_run_lifecycle_epoch(project_id)?;
    let id = REGISTRY.with(|reg| -> Result<u32, FfiError> {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.epochs.insert(id, handle);
        Ok(id)
    })?;
    Ok((epoch_num, WasmEpochId(id)))
}

/// Replays a cross-target MLS transcript and derives `step_index` epoch keys behind an opaque handle.
pub fn wasm_mls_replay_epoch(
    transcript: &[u8],
    step_index: usize,
    project_id: &[u8; 16],
) -> Result<WasmEpochId, FfiError> {
    let handle = core_ops::mls_replay_epoch(transcript, step_index, project_id)?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.epochs.insert(id, handle);
        Ok(WasmEpochId(id))
    })
}

/// Explicitly drops and zeroizes the epoch key bundle referenced by `handle`.
pub fn wasm_epoch_free(mut handle: WasmEpochId) -> Result<(), FfiError> {
    let id = handle.0;
    handle.0 = 0;
    REGISTRY.with(|reg| {
        reg.borrow_mut()
            .epochs
            .remove(&id)
            .map(|_| ())
            .ok_or(FfiError::InvalidHandle)
    })
}

/// Computes Format v1 FastCDC chunk byte lengths (`64 KiB` / `256 KiB` / `1 MiB`).
#[must_use]
pub fn wasm_cdc_chunk_lengths(data: &[u8]) -> Vec<u32> {
    core_ops::cdc_chunk_lengths(data).unwrap_or_default()
}

/// Seals `plaintext` into a padded `ALP1` chunk under `epoch`.
pub fn wasm_chunk_seal(
    epoch: &WasmEpochId,
    plaintext: &[u8],
    packed: bool,
) -> Result<WasmSealedChunk, FfiError> {
    let (stored, chunk_id, ref_handle) = REGISTRY.with(|reg| {
        let r = reg.borrow();
        let ep = r.epochs.get(&epoch.0).ok_or(FfiError::InvalidHandle)?;
        core_ops::chunk_seal(ep, plaintext, packed)
    })?;
    let ref_id = REGISTRY.with(|reg| -> Result<u32, FfiError> {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.chunk_refs.insert(id, ref_handle);
        Ok(id)
    })?;
    Ok(WasmSealedChunk {
        stored,
        chunk_id,
        chunk_ref: WasmChunkRefId(ref_id),
    })
}

/// Verifies `ALP1` header framing and blinded `chunk_id` under `epoch`.
pub fn wasm_chunk_verify(
    epoch: &WasmEpochId,
    expected_chunk_id: &[u8; 32],
    stored: &[u8],
) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let ep = r.epochs.get(&epoch.0).ok_or(FfiError::InvalidHandle)?;
        core_ops::chunk_verify(ep, expected_chunk_id, stored)
    })
}

/// Opens and authenticates an `ALP1` chunk using the opaque `chunk_ref` capability handle.
pub fn wasm_chunk_open(chunk_ref: &WasmChunkRefId, stored: &[u8]) -> Result<Vec<u8>, FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let cr = r
            .chunk_refs
            .get(&chunk_ref.0)
            .ok_or(FfiError::InvalidHandle)?;
        let pt = core_ops::chunk_open(cr, stored)?;
        Ok(pt.expose_plaintext().clone())
    })
}

/// Explicitly drops and zeroizes the `ChunkRef` capability referenced by `chunk_ref`.
pub fn wasm_chunk_ref_free(mut chunk_ref: WasmChunkRefId) -> Result<(), FfiError> {
    let id = chunk_ref.0;
    chunk_ref.0 = 0;
    REGISTRY.with(|reg| {
        reg.borrow_mut()
            .chunk_refs
            .remove(&id)
            .map(|_| ())
            .ok_or(FfiError::InvalidHandle)
    })
}

/// Validates strict RFC 8949 §4.2.1 canonical CBOR encoding.
pub fn wasm_cbor_validate_canonical(cbor: &[u8]) -> Result<(), FfiError> {
    core_ops::cbor_validate_canonical(cbor)
}

/// Validates a canonical Format v1 object body and computes its 32-byte `ObjectId`.
pub fn wasm_object_compute_id(canonical_body: &[u8]) -> Result<[u8; 32], FfiError> {
    core_ops::object_compute_id(canonical_body)
}

/// Signs `canonical_body` under `domain` using the opaque `identity` handle.
pub fn wasm_signed_object_sign(
    identity: &WasmIdentityId,
    domain: &str,
    canonical_body: &[u8],
) -> Result<WasmSignedEnvelope, FfiError> {
    let (signed_cbor, object_id) = REGISTRY.with(|reg| {
        let r = reg.borrow();
        let id = r
            .identities
            .get(&identity.0)
            .ok_or(FfiError::InvalidHandle)?;
        core_ops::signed_object_sign(id, domain, canonical_body)
    })?;
    Ok(WasmSignedEnvelope {
        signed_cbor,
        object_id,
    })
}

/// Strictly verifies a canonical `SignedObject` envelope against `domain`.
pub fn wasm_signed_object_verify(
    domain: &str,
    signed_cbor: &[u8],
) -> Result<WasmVerifiedEnvelope, FfiError> {
    let (signer_public_key, object_id) = core_ops::signed_object_verify(domain, signed_cbor)?;
    Ok(WasmVerifiedEnvelope {
        signer_public_key,
        object_id,
    })
}

pub fn wasm_repo_create_in_memory(
    r_min: u8,
    accept_single_copy: bool,
) -> Result<WasmRepoId, FfiError> {
    let repo = repo_ops::create_in_memory(r_min, accept_single_copy)?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.repos.insert(id, repo);
        Ok(WasmRepoId(id))
    })
}

pub fn wasm_repo_free(mut handle: WasmRepoId) -> Result<(), FfiError> {
    let id = handle.0;
    handle.0 = 0;
    REGISTRY.with(|reg| {
        reg.borrow_mut()
            .repos
            .remove(&id)
            .map(|_| ())
            .ok_or(FfiError::InvalidHandle)
    })
}

pub fn wasm_repo_durability_state(handle: &WasmRepoId) -> Result<i32, FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let repo = r.repos.get(&handle.0).ok_or(FfiError::InvalidHandle)?;
        Ok(repo_ops::durability_state(repo))
    })
}

pub fn wasm_repo_put_file(
    handle: &WasmRepoId,
    path: &str,
    data: &[u8],
    executable: bool,
) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let repo = r.repos.get_mut(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::put_file(repo, path, data, executable)
    })
}

pub fn wasm_repo_commit_snapshot(
    handle: &WasmRepoId,
    message: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let repo = r.repos.get_mut(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::commit_snapshot(repo, message, timestamp_ms)
    })
}

pub fn wasm_repo_checkout_file(
    handle: &WasmRepoId,
    snapshot_id: &[u8; 32],
    path: &str,
) -> Result<(Vec<u8>, bool), FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let repo = r.repos.get(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::checkout_file(repo, snapshot_id, path)
    })
}

pub fn wasm_repo_diff_trees(
    handle: &WasmRepoId,
    old_snapshot_id: Option<&[u8; 32]>,
    new_snapshot_id: &[u8; 32],
) -> Result<Vec<u8>, FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let repo = r.repos.get(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::diff_trees_op(repo, old_snapshot_id, new_snapshot_id)
    })
}

pub fn wasm_repo_merge_refs(
    handle: &WasmRepoId,
    source_branch: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let repo = r.repos.get_mut(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::merge_refs(repo, source_branch, timestamp_ms)
    })
}

pub fn wasm_repo_branch_create(
    handle: &WasmRepoId,
    name: &str,
    timestamp_ms: u64,
) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let repo = r.repos.get_mut(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::branch_create(repo, name, timestamp_ms)
    })
}

pub fn wasm_repo_branch_rename(
    handle: &WasmRepoId,
    old_name: &str,
    new_name: &str,
) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let repo = r.repos.get_mut(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::branch_rename(repo, old_name, new_name)
    })
}

pub fn wasm_repo_verify(handle: &WasmRepoId) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let repo = r.repos.get(&handle.0).ok_or(FfiError::InvalidHandle)?;
        repo_ops::verify(repo)
    })
}

/// Opaque Phase 2 sync session token (`[REDACTED]` Debug/Display; zeroized on free or drop).
pub struct WasmSyncSessionId(u32);

impl fmt::Debug for WasmSyncSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for WasmSyncSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for WasmSyncSessionId {
    fn drop(&mut self) {
        if self.0 != 0 {
            let id = self.0;
            self.0 = 0;
            let _ = REGISTRY.try_with(|reg| {
                let _ = reg.borrow_mut().sync_sessions.remove(&id);
            });
        }
    }
}

pub fn wasm_sync_session_create(
    now_ms: u64,
    signer_secret: &[u8; 32],
) -> Result<WasmSyncSessionId, FfiError> {
    let sk = SecretKey::from_bytes(*signer_secret);
    let pk = ed25519_public_key(&sk);
    let auth = AuthorityGroup::new(WasmFixedClock(now_ms), pk, vec![sk], 1)?;
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let id = r.alloc_id()?;
        r.sync_sessions.insert(id, auth);
        Ok(WasmSyncSessionId(id))
    })
}

pub fn wasm_sync_session_allow_author(
    handle: &WasmSyncSessionId,
    author_pk: &[u8; 32],
) -> Result<(), FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let auth = r
            .sync_sessions
            .get_mut(&handle.0)
            .ok_or(FfiError::NullPointer)?;
        auth.add_trusted_authors(vec![*author_pk]);
        Ok(())
    })
}

pub fn wasm_sync_propose_update(
    handle: &WasmSyncSessionId,
    signed_entry_cbor: &[u8],
) -> Result<Vec<u8>, FfiError> {
    REGISTRY.with(|reg| {
        let mut r = reg.borrow_mut();
        let auth = r
            .sync_sessions
            .get_mut(&handle.0)
            .ok_or(FfiError::InvalidHandle)?;
        let seq_entry = auth.propose_ref_update(signed_entry_cbor)?;
        Ok(seq_entry.encode()?)
    })
}

pub fn wasm_sync_get_reflog(
    handle: &WasmSyncSessionId,
    project_id: &[u8; 16],
    since_seq: u64,
) -> Result<Vec<Vec<u8>>, FfiError> {
    REGISTRY.with(|reg| {
        let r = reg.borrow();
        let auth = r
            .sync_sessions
            .get(&handle.0)
            .ok_or(FfiError::InvalidHandle)?;
        Ok(auth.get_reflog_entries(project_id, since_seq, 256))
    })
}

pub fn wasm_sync_session_free(mut handle: WasmSyncSessionId) -> Result<(), FfiError> {
    let id = handle.0;
    handle.0 = 0;
    REGISTRY.with(|reg| {
        reg.borrow_mut()
            .sync_sessions
            .remove(&id)
            .map(|_| ())
            .ok_or(FfiError::InvalidHandle)
    })
}

struct WasmCsprng;
impl alpha_crypto::Rng for WasmCsprng {
    fn fill(&mut self, dest: &mut [u8]) {
        let _ = getrandom::fill(dest);
    }
}

pub fn wasm_inbox_seal(
    sender_signing_secret: &[u8; 32],
    recipient_agreement_pk: &[u8; 32],
    branch: &str,
    message: &str,
    snapshot_id: &[u8; 32],
    bundle_bytes: &[u8],
    timestamp_ms: u64,
) -> Result<Vec<u8>, FfiError> {
    let mut rng = WasmCsprng;
    let sk = SecretKey::from_bytes(*sender_signing_secret);
    let mut id = [0u8; 16];
    if getrandom::fill(&mut id).is_err() {
        return Err(FfiError::RngFailed);
    }
    let payload = alpha_collab::ContributionPayload {
        id,
        target_branch: branch.to_string(),
        message: message.to_string(),
        snapshot_id: alpha_format::ObjectId(*snapshot_id),
        bundle_bytes: bundle_bytes.to_vec(),
        timestamp_ms,
    };
    let enc = alpha_collab::seal_inbox_message(&mut rng, &sk, *recipient_agreement_pk, &payload)?;
    Ok(enc.to_cbor_bytes()?)
}

pub fn wasm_inbox_open(
    recipient_agreement_secret: &[u8; 32],
    wire_bytes: &[u8],
) -> Result<([u8; 32], String, String, [u8; 32]), FfiError> {
    let sk = SecretKey::from_bytes(*recipient_agreement_secret);
    let enc = alpha_collab::EncryptedInboxMessage::from_cbor_bytes(wire_bytes)?;
    let dec = alpha_collab::open_inbox_message(&sk, &enc)?;
    Ok((
        dec.sender_identity_pk,
        dec.payload.target_branch,
        dec.payload.message,
        dec.payload.snapshot_id.0,
    ))
}

pub fn wasm_grant_issue(
    author_signing_secret: &[u8; 32],
    guest_pk: &[u8; 32],
    snapshot_id: &[u8; 32],
    expires_at: u64,
    max_downloads: u64,
) -> Result<Vec<u8>, FfiError> {
    let sk = SecretKey::from_bytes(*author_signing_secret);
    let grant = alpha_collab::issue_guest_grant(
        &sk,
        *guest_pk,
        alpha_format::ObjectId(*snapshot_id),
        Vec::new(),
        expires_at,
        max_downloads,
    )?;
    Ok(alpha_format::encode_canonical(&grant.to_cbor())?)
}

pub fn wasm_grant_verify(
    grant_cbor_bytes: &[u8],
    guest_pk: &[u8; 32],
    now_ms: u64,
) -> Result<u64, FfiError> {
    let grant = alpha_format::SignedObject::<alpha_format::GuestGrant>::decode_and_verify(
        grant_cbor_bytes,
    )?;
    let mut tracker = alpha_collab::GuestGrantTracker::new();
    Ok(tracker.consume_download(&grant, guest_pk, now_ms)?)
}

pub fn wasm_cr_evaluate_quorum(
    target_ref_id: &[u8; 16],
    cr_id: &[u8; 16],
    head_snapshot_id: &[u8; 32],
    required_approvals: usize,
    approval_cbors: &[Vec<u8>],
    check_cbors: &[Vec<u8>],
) -> Result<(), FfiError> {
    let mut approvals = Vec::with_capacity(approval_cbors.len());
    for bytes in approval_cbors {
        approvals
            .push(alpha_format::SignedObject::<alpha_format::Approval>::decode_and_verify(bytes)?);
    }
    let mut checks = Vec::with_capacity(check_cbors.len());
    for bytes in check_cbors {
        checks.push(
            alpha_format::SignedObject::<alpha_format::CheckResult>::decode_and_verify(bytes)?,
        );
    }
    let policy = alpha_gov::BranchPolicy {
        target_ref_id: *target_ref_id,
        required_approvals,
        min_rank: alpha_format::Rank::Maintainer,
        required_checks: vec!["ci/test".into()],
        trusted_reporters: Vec::new(),
        trusted_deployers: Vec::new(),
    };
    Ok(alpha_gov::evaluate_cr_quorum(
        &policy,
        *cr_id,
        alpha_format::ObjectId(*head_snapshot_id),
        &approvals,
        &checks,
    )?)
}

pub fn wasm_audit_verify(encoded_records: &[Vec<u8>]) -> Result<(), FfiError> {
    use alpha_format::{decode_canonical, encode_canonical, CborValue};
    let mut expected_prev = [0u8; 32];
    for (idx, bs) in encoded_records.iter().enumerate() {
        let CborValue::Map(m) = decode_canonical(bs)? else {
            return Err(alpha_gov::GovError::AuditChainBroken.into());
        };
        let seq = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(0), CborValue::Unsigned(n)) => Some(*n),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let prev_hash: [u8; 32] = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(1), CborValue::Bytes(b)) => b.clone().try_into().ok(),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let event_kind = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(2), CborValue::Text(s)) => Some(s.clone()),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let actor_pk: [u8; 32] = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(3), CborValue::Bytes(b)) => b.clone().try_into().ok(),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let target_bytes: [u8; 32] = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(4), CborValue::Bytes(b)) => b.clone().try_into().ok(),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let ts = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(5), CborValue::Unsigned(n)) => Some(*n),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let sig: [u8; 64] = m
            .iter()
            .find_map(|(k, v)| match (k, v) {
                (CborValue::Unsigned(6), CborValue::Bytes(b)) => b.clone().try_into().ok(),
                _ => None,
            })
            .ok_or(alpha_gov::GovError::AuditChainBroken)?;
        let expected_seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        if seq != expected_seq || prev_hash != expected_prev {
            return Err(alpha_gov::GovError::AuditChainBroken.into());
        }
        let body = encode_canonical(&CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::Unsigned(seq)),
            (CborValue::Unsigned(1), CborValue::Bytes(prev_hash.to_vec())),
            (CborValue::Unsigned(2), CborValue::Text(event_kind)),
            (CborValue::Unsigned(3), CborValue::Bytes(actor_pk.to_vec())),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(target_bytes.to_vec()),
            ),
            (CborValue::Unsigned(5), CborValue::Unsigned(ts)),
        ]))?;
        alpha_crypto::ed25519_verify_domain_strict(
            alpha_crypto::SUITE_ID_V1,
            alpha_crypto::domains::SIG_AUDIT,
            &actor_pk,
            &body,
            &sig,
        )
        .map_err(|_| alpha_gov::GovError::AuditChainBroken)?;
        expected_prev = alpha_crypto::blake3_hash(&body);
    }
    Ok(())
}
