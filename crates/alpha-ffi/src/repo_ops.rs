//! Safe Phase 1 repository operations shared by C ABI (`AlphaRepoHandle`) and WASM (`WasmRepoId`).
//!
//! Enforced `unsafe_code = "deny"` at crate root: zero `unsafe` blocks exist here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use alpha_crypto::{
    blake3_hash, derive_epoch_keys, ed25519_generate, x25519_generate, Clock, EpochSecret,
    IdentityKeys, Rng, SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    NodeCert, Object, ObjectId, PrincipalKeys, RefClass, RefLogEntry, RefUpdate, SignedObject,
};
use alpha_refs::{
    create_named_ref, init_local_epoch, open_ref_meta, rename_named_ref, resolve_ref_by_name,
    InMemoryKeyStore, InMemoryRefStore, KeyStore, RefId, RefLogStateMachine, RefStore, RefsError,
};
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, collect_reachable_set, create_snapshot,
    diff_trees, load_verified_snapshot, merge_trees_three_way, read_blob,
    traverse_snapshot_ancestors, AlphaIgnore, CheckedOutEntry, ChunkSource, DiffOp,
    InMemoryVcsStore, ObjectStore, VcsError, WorkspaceEntry,
};

#[cfg(not(target_arch = "wasm32"))]
use alpha_authority::AuthorityGroup;
#[cfg(not(target_arch = "wasm32"))]
use alpha_crypto::Argon2idParams;
#[cfg(not(target_arch = "wasm32"))]
use alpha_net::{pull_from_network, push_snapshot_to_network, InProcessSyncTransport};
#[cfg(not(target_arch = "wasm32"))]
use alpha_node::{InMemoryNodeStorage, StorageNode, NODE_CLASS_STORAGE};
#[cfg(not(target_arch = "wasm32"))]
use alpha_store::{DurabilityStatus, LocalRepo};

use crate::FfiError;

struct GetRandomRng;

impl Rng for GetRandomRng {
    fn fill(&mut self, dest: &mut [u8]) {
        // Fallback deterministic counter only if platform CSPRNG fails; callers should never rely on it,
        // and explicit constructors check `getrandom::fill` directly.
        if getrandom::fill(dest).is_err() {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
        }
    }
}

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

pub(crate) struct InMemoryRepoState {
    project_id: [u8; 16],
    durability_exit_code: i32,
    keystore: InMemoryKeyStore,
    refs: InMemoryRefStore,
    vcs: InMemoryVcsStore,
    head_ref_id: RefId,
    staged: BTreeMap<String, WorkspaceEntry>,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct LocalRepoState {
    repo: LocalRepo,
    head_ref_id: RefId,
    staged: BTreeMap<String, WorkspaceEntry>,
}

pub(crate) enum RepoBackend {
    Memory(InMemoryRepoState),
    #[cfg(not(target_arch = "wasm32"))]
    Local(LocalRepoState),
}

struct MemoryBundle<'a> {
    vcs: &'a mut InMemoryVcsStore,
    refs: &'a mut InMemoryRefStore,
}

impl ChunkSource for MemoryBundle<'_> {
    fn put_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), VcsError> {
        self.vcs.put_chunk(chunk_id, stored)
    }
    fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, VcsError> {
        self.vcs.get_chunk(chunk_id)
    }
    fn has_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, VcsError> {
        self.vcs.has_chunk(chunk_id)
    }
}

impl ObjectStore for MemoryBundle<'_> {
    fn put_object_bytes(&mut self, id: ObjectId, canonical_bytes: &[u8]) -> Result<(), VcsError> {
        self.vcs.put_object_bytes(id, canonical_bytes)
    }
    fn get_object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>, VcsError> {
        self.vcs.get_object_bytes(id)
    }
    fn has_object(&self, id: &ObjectId) -> Result<bool, VcsError> {
        self.vcs.has_object(id)
    }
    fn pin_root(&mut self, root_id: ObjectId) -> Result<(), VcsError> {
        self.vcs.pin_root(root_id)
    }
    fn unpin_root(&mut self, root_id: &ObjectId) -> Result<bool, VcsError> {
        self.vcs.unpin_root(root_id)
    }
    fn pinned_roots(&self) -> Result<Vec<ObjectId>, VcsError> {
        self.vcs.pinned_roots()
    }
}

impl RefStore for MemoryBundle<'_> {
    fn put_ref_meta_ciphertext(&mut self, ref_id: RefId, ct: &[u8]) -> Result<(), RefsError> {
        self.refs.put_ref_meta_ciphertext(ref_id, ct)
    }
    fn get_ref_meta_ciphertext(&self, ref_id: &RefId) -> Result<Vec<u8>, RefsError> {
        self.refs.get_ref_meta_ciphertext(ref_id)
    }
    fn delete_ref_meta_ciphertext(&mut self, ref_id: &RefId) -> Result<bool, RefsError> {
        self.refs.delete_ref_meta_ciphertext(ref_id)
    }
    fn list_ref_ids(&self) -> Result<Vec<RefId>, RefsError> {
        self.refs.list_ref_ids()
    }
    fn append_reflog_bytes(&mut self, seq: u64, bytes: &[u8]) -> Result<(), RefsError> {
        self.refs.append_reflog_bytes(seq, bytes)
    }
    fn list_reflog_bytes(&self) -> Result<Vec<Vec<u8>>, RefsError> {
        self.refs.list_reflog_bytes()
    }
}

pub(crate) fn create_in_memory(
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoBackend, FfiError> {
    let mut project_id = [0u8; 16];
    if getrandom::fill(&mut project_id).is_err() {
        return Err(FfiError::RngFailed);
    }
    if project_id == [0u8; 16] {
        project_id[0] = 1;
    }

    let durability_exit_code = if 1 >= r_min {
        0
    } else if accept_single_copy {
        9
    } else {
        return Err(FfiError::InvalidArgument);
    };

    let mut rng = GetRandomRng;
    let mut keystore = InMemoryKeyStore::new();
    let (sign_sk, sign_pk) = ed25519_generate(&mut rng);
    let (agree_sk, agree_pk) = x25519_generate(&mut rng);
    keystore.put_identity_keys(IdentityKeys {
        signing_secret: sign_sk,
        signing_public: sign_pk,
        agreement_secret: agree_sk,
        agreement_public: agree_pk,
    })?;
    let epoch_keys = init_local_epoch(&mut rng, &mut keystore, &project_id)?;

    let mut refs = InMemoryRefStore::new();
    let main_meta = create_named_ref(
        &mut rng,
        &mut refs,
        &epoch_keys.metadata_key,
        &project_id,
        "main",
        RefClass::Main,
        0,
    )?;

    Ok(RepoBackend::Memory(InMemoryRepoState {
        project_id,
        durability_exit_code,
        keystore,
        refs,
        vcs: InMemoryVcsStore::new(),
        head_ref_id: main_meta.ref_id,
        staged: BTreeMap::new(),
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn init_local(
    path: &str,
    passphrase: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoBackend, FfiError> {
    let mut rng = GetRandomRng;
    let params = Argon2idParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let mut repo = LocalRepo::init(
        std::path::Path::new(path),
        &mut rng,
        passphrase,
        params,
        r_min,
        accept_single_copy,
    )?;
    let epoch_keys = repo.active_epoch_keys()?;
    let pid = *repo.project_id();
    let main_meta = create_named_ref(
        &mut rng,
        &mut repo,
        &epoch_keys.metadata_key,
        &pid,
        "main",
        RefClass::Main,
        0,
    )?;
    let _ = DurabilityStatus::new_local(r_min, accept_single_copy);
    Ok(RepoBackend::Local(LocalRepoState {
        repo,
        head_ref_id: main_meta.ref_id,
        staged: BTreeMap::new(),
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn open_local(path: &str, passphrase: &[u8]) -> Result<RepoBackend, FfiError> {
    let mut rng = GetRandomRng;
    let repo = LocalRepo::open(std::path::Path::new(path), &mut rng, passphrase)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let main_id = resolve_ref_by_name(&repo, &epoch_keys.metadata_key, repo.project_id(), "main")
        .map(|m| m.ref_id)
        .or_else(|_| {
            repo.list_ref_ids()?
                .into_iter()
                .next()
                .ok_or(RefsError::RefNotFound)
        })?;
    Ok(RepoBackend::Local(LocalRepoState {
        repo,
        head_ref_id: main_id,
        staged: BTreeMap::new(),
    }))
}

pub(crate) fn durability_state(backend: &RepoBackend) -> i32 {
    match backend {
        RepoBackend::Memory(m) => m.durability_exit_code,
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => l.repo.durability().state().cli_exit_code(),
    }
}

pub(crate) fn put_file(
    backend: &mut RepoBackend,
    path: &str,
    data: &[u8],
    executable: bool,
) -> Result<(), FfiError> {
    let entry = WorkspaceEntry::File {
        data: data.to_vec(),
        executable,
        media_hint: None,
    };
    match backend {
        RepoBackend::Memory(m) => {
            m.staged.insert(String::from(path), entry);
        }
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => {
            l.staged.insert(String::from(path), entry);
        }
    }
    Ok(())
}

fn commit_snapshot_generic<S: ChunkSource + ObjectStore + RefStore, K: KeyStore>(
    store: &mut S,
    keystore: &K,
    project_id: &[u8; 16],
    head_ref_id: RefId,
    staged: &BTreeMap<String, WorkspaceEntry>,
    message: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    let ep = keystore.current_epoch()?;
    let es = keystore.get_epoch_secret(ep)?;
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
    let id_keys = keystore.get_identity_keys()?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };

    let mut sm = RefLogStateMachine::replay_signed_store(*project_id, store)?;
    let meta_ct = store.get_ref_meta_ciphertext(&head_ref_id)?;
    let meta = open_ref_meta(&epoch_keys.metadata_key, project_id, &head_ref_id, &meta_ct)?;
    let parent = sm.head(&head_ref_id).map(|(_, oid)| oid);
    let parents = parent.into_iter().collect();

    let tree_id = build_tree_from_workspace(store, &epoch_keys, &AlphaIgnore::default(), staged)?;
    let clock = FixedClock(timestamp_ms);
    let (snap_id, _) = create_snapshot(
        store,
        &clock,
        &id_keys.signing_secret,
        principal,
        principal,
        tree_id,
        parents,
        String::from(message),
        None,
    )?;

    let entry = RefLogEntry {
        project_id: *project_id,
        seq: sm.last_seq() + 1,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id: head_ref_id,
            ref_class: meta.ref_class,
            old_target: parent,
            new_target: Some(snap_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: timestamp_ms,
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch: ep,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)?;
    sm.apply_signed_entry(&signed, timestamp_ms)?;
    store.append_reflog_bytes(signed.body.seq, &signed.encode()?)?;
    store.pin_root(snap_id)?;

    Ok(*snap_id.as_bytes())
}

pub(crate) fn commit_snapshot(
    backend: &mut RepoBackend,
    message: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    match backend {
        RepoBackend::Memory(m) => {
            let mut bundle = MemoryBundle {
                vcs: &mut m.vcs,
                refs: &mut m.refs,
            };
            commit_snapshot_generic(
                &mut bundle,
                &m.keystore,
                &m.project_id,
                m.head_ref_id,
                &m.staged,
                message,
                timestamp_ms,
            )
        }
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => {
            let pid = *l.repo.project_id();
            let ep = l.repo.keystore().current_epoch()?;
            let ks = l.repo.keystore().get_epoch_secret(ep)?;
            let id = l.repo.keystore().get_identity_keys()?;
            let mut mem_ks = InMemoryKeyStore::new();
            mem_ks.put_epoch_secret(ep, ks)?;
            mem_ks.put_identity_keys(id)?;
            commit_snapshot_generic(
                &mut l.repo,
                &mem_ks,
                &pid,
                l.head_ref_id,
                &l.staged,
                message,
                timestamp_ms,
            )
        }
    }
}

fn checkout_file_generic<S: ChunkSource + ObjectStore>(
    store: &S,
    snapshot_id: &[u8; 32],
    path: &str,
) -> Result<(Vec<u8>, bool), FfiError> {
    let oid = ObjectId::from(*snapshot_id);
    let checked = checkout_snapshot(store, &oid)?;
    match checked.get(path) {
        Some(CheckedOutEntry::File { data, executable }) => {
            Ok((data.expose_plaintext().clone(), *executable))
        }
        Some(CheckedOutEntry::Symlink { .. }) => Err(VcsError::UnexpectedObjectKind.into()),
        None => Err(VcsError::InvalidPath.into()),
    }
}

pub(crate) fn checkout_file(
    backend: &RepoBackend,
    snapshot_id: &[u8; 32],
    path: &str,
) -> Result<(Vec<u8>, bool), FfiError> {
    match backend {
        RepoBackend::Memory(m) => checkout_file_generic(&m.vcs, snapshot_id, path),
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => checkout_file_generic(&l.repo, snapshot_id, path),
    }
}

fn diff_trees_generic<O: ObjectStore>(
    store: &O,
    old_snap: Option<&[u8; 32]>,
    new_snap: &[u8; 32],
) -> Result<Vec<u8>, FfiError> {
    let old_tree = match old_snap {
        Some(raw) => Some(
            load_verified_snapshot(store, &ObjectId::from(*raw))?
                .body
                .tree_id,
        ),
        None => None,
    };
    let new_tree = load_verified_snapshot(store, &ObjectId::from(*new_snap))?
        .body
        .tree_id;
    let diffs = diff_trees(store, old_tree.as_ref(), &new_tree)?;
    let mut out = String::new();
    for d in diffs {
        let tag = match d.op {
            DiffOp::Added(_) => 'A',
            DiffOp::Modified { .. } => 'M',
            DiffOp::Removed(_) => 'D',
        };
        let _ = writeln!(out, "{tag} {}", d.path);
    }
    Ok(out.into_bytes())
}

pub(crate) fn diff_trees_op(
    backend: &RepoBackend,
    old_snap: Option<&[u8; 32]>,
    new_snap: &[u8; 32],
) -> Result<Vec<u8>, FfiError> {
    match backend {
        RepoBackend::Memory(m) => diff_trees_generic(&m.vcs, old_snap, new_snap),
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => diff_trees_generic(&l.repo, old_snap, new_snap),
    }
}

fn branch_create_generic<S: RefStore, K: KeyStore>(
    store: &mut S,
    keystore: &K,
    project_id: &[u8; 16],
    head_ref_id: RefId,
    name: &str,
    timestamp_ms: u64,
) -> Result<(), FfiError> {
    let ep = keystore.current_epoch()?;
    let es = keystore.get_epoch_secret(ep)?;
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
    let id_keys = keystore.get_identity_keys()?;
    let mut rng = GetRandomRng;
    let mut sm = RefLogStateMachine::replay_signed_store(*project_id, store)?;
    let meta = create_named_ref(
        &mut rng,
        store,
        &epoch_keys.metadata_key,
        project_id,
        name,
        RefClass::Side,
        timestamp_ms,
    )?;
    if let Some((_, snap_id)) = sm.head(&head_ref_id) {
        let entry = RefLogEntry {
            project_id: *project_id,
            seq: sm.last_seq() + 1,
            prev_hash: *sm.last_body_hash(),
            updates: vec![RefUpdate {
                ref_id: meta.ref_id,
                ref_class: RefClass::Side,
                old_target: None,
                new_target: Some(snap_id),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: timestamp_ms,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: ep,
            ancestry_attestation: None,
        };
        let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)?;
        sm.apply_signed_entry(&signed, timestamp_ms)?;
        store.append_reflog_bytes(signed.body.seq, &signed.encode()?)?;
    }
    Ok(())
}

pub(crate) fn branch_create(
    backend: &mut RepoBackend,
    name: &str,
    timestamp_ms: u64,
) -> Result<(), FfiError> {
    match backend {
        RepoBackend::Memory(m) => branch_create_generic(
            &mut m.refs,
            &m.keystore,
            &m.project_id,
            m.head_ref_id,
            name,
            timestamp_ms,
        ),
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => {
            let pid = *l.repo.project_id();
            let ks = l
                .repo
                .keystore()
                .get_epoch_secret(l.repo.keystore().current_epoch()?)?;
            let id = l.repo.keystore().get_identity_keys()?;
            let mut mem_ks = InMemoryKeyStore::new();
            mem_ks.put_epoch_secret(0, ks)?;
            mem_ks.put_identity_keys(id)?;
            branch_create_generic(
                &mut l.repo,
                &mem_ks,
                &pid,
                l.head_ref_id,
                name,
                timestamp_ms,
            )
        }
    }
}

fn branch_rename_generic<S: RefStore, K: KeyStore>(
    store: &mut S,
    keystore: &K,
    project_id: &[u8; 16],
    old_name: &str,
    new_name: &str,
) -> Result<(), FfiError> {
    let ep = keystore.current_epoch()?;
    let es = keystore.get_epoch_secret(ep)?;
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
    let meta = resolve_ref_by_name(store, &epoch_keys.metadata_key, project_id, old_name)?;
    let mut rng = GetRandomRng;
    let _ = rename_named_ref(
        &mut rng,
        store,
        &epoch_keys.metadata_key,
        project_id,
        &meta.ref_id,
        new_name,
    )?;
    Ok(())
}

pub(crate) fn branch_rename(
    backend: &mut RepoBackend,
    old_name: &str,
    new_name: &str,
) -> Result<(), FfiError> {
    match backend {
        RepoBackend::Memory(m) => {
            branch_rename_generic(&mut m.refs, &m.keystore, &m.project_id, old_name, new_name)
        }
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => {
            let pid = *l.repo.project_id();
            let ks = l
                .repo
                .keystore()
                .get_epoch_secret(l.repo.keystore().current_epoch()?)?;
            let mut mem_ks = InMemoryKeyStore::new();
            mem_ks.put_epoch_secret(0, ks)?;
            branch_rename_generic(&mut l.repo, &mem_ks, &pid, old_name, new_name)
        }
    }
}

fn merge_refs_generic<S: ChunkSource + ObjectStore + RefStore, K: KeyStore>(
    store: &mut S,
    keystore: &K,
    project_id: &[u8; 16],
    head_ref_id: RefId,
    source_branch: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    let ep = keystore.current_epoch()?;
    let es = keystore.get_epoch_secret(ep)?;
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, project_id)?;
    let id_keys = keystore.get_identity_keys()?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };

    let mut sm = RefLogStateMachine::replay_signed_store(*project_id, store)?;
    let ours_meta = open_ref_meta(
        &epoch_keys.metadata_key,
        project_id,
        &head_ref_id,
        &store.get_ref_meta_ciphertext(&head_ref_id)?,
    )?;
    let ours_snap_id = sm
        .head(&head_ref_id)
        .map(|(_, oid)| oid)
        .ok_or(VcsError::UnexpectedObjectKind)?;
    let theirs_meta =
        resolve_ref_by_name(store, &epoch_keys.metadata_key, project_id, source_branch)?;
    let theirs_snap_id = sm
        .head(&theirs_meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or(VcsError::UnexpectedObjectKind)?;

    let ours_anc: BTreeSet<ObjectId> = traverse_snapshot_ancestors(store, &ours_snap_id)?
        .into_iter()
        .collect();
    let base_snap_id = traverse_snapshot_ancestors(store, &theirs_snap_id)?
        .into_iter()
        .find(|id| ours_anc.contains(id));

    let base_tree = match base_snap_id {
        Some(bid) => Some(load_verified_snapshot(store, &bid)?.body.tree_id),
        None => None,
    };
    let ours_tree = load_verified_snapshot(store, &ours_snap_id)?.body.tree_id;
    let theirs_tree = load_verified_snapshot(store, &theirs_snap_id)?.body.tree_id;

    let outcome = merge_trees_three_way(store, base_tree.as_ref(), &ours_tree, &theirs_tree)?;
    if !outcome.is_clean() {
        return Err(VcsError::UnresolvedConflict.into());
    }

    let clock = FixedClock(timestamp_ms);
    let (merge_snap_id, _) = create_snapshot(
        store,
        &clock,
        &id_keys.signing_secret,
        principal,
        principal,
        outcome.tree_id,
        vec![ours_snap_id, theirs_snap_id],
        format!("Merge {source_branch}"),
        None,
    )?;

    let entry = RefLogEntry {
        project_id: *project_id,
        seq: sm.last_seq() + 1,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id: head_ref_id,
            ref_class: ours_meta.ref_class,
            old_target: Some(ours_snap_id),
            new_target: Some(merge_snap_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: timestamp_ms,
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch: ep,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)?;
    sm.apply_signed_entry(&signed, timestamp_ms)?;
    store.append_reflog_bytes(signed.body.seq, &signed.encode()?)?;
    store.pin_root(merge_snap_id)?;

    Ok(*merge_snap_id.as_bytes())
}

pub(crate) fn merge_refs(
    backend: &mut RepoBackend,
    source_branch: &str,
    timestamp_ms: u64,
) -> Result<[u8; 32], FfiError> {
    match backend {
        RepoBackend::Memory(m) => {
            let mut bundle = MemoryBundle {
                vcs: &mut m.vcs,
                refs: &mut m.refs,
            };
            merge_refs_generic(
                &mut bundle,
                &m.keystore,
                &m.project_id,
                m.head_ref_id,
                source_branch,
                timestamp_ms,
            )
        }
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => {
            let pid = *l.repo.project_id();
            let ks = l
                .repo
                .keystore()
                .get_epoch_secret(l.repo.keystore().current_epoch()?)?;
            let id = l.repo.keystore().get_identity_keys()?;
            let mut mem_ks = InMemoryKeyStore::new();
            mem_ks.put_epoch_secret(0, ks)?;
            mem_ks.put_identity_keys(id)?;
            merge_refs_generic(
                &mut l.repo,
                &mem_ks,
                &pid,
                l.head_ref_id,
                source_branch,
                timestamp_ms,
            )
        }
    }
}

fn verify_generic<S: ChunkSource + ObjectStore + RefStore>(
    store: &S,
    project_id: &[u8; 16],
) -> Result<(), FfiError> {
    let _sm = RefLogStateMachine::replay_signed_store(*project_id, store)?;
    let roots = store.pinned_roots()?;
    let reach = collect_reachable_set(store, &roots)?;
    for oid in &reach.objects {
        let bytes = store.get_object_bytes(oid)?;
        if let Ok(Object::Blob(_)) = Object::decode_canonical_body(&bytes) {
            let _ = read_blob(store, oid)?;
        }
    }
    Ok(())
}

pub(crate) fn verify(backend: &RepoBackend) -> Result<(), FfiError> {
    match backend {
        RepoBackend::Memory(m) => {
            let _sm = RefLogStateMachine::replay_signed_store(m.project_id, &m.refs)?;
            let roots = m.vcs.pinned_roots()?;
            let reach = collect_reachable_set(&m.vcs, &roots)?;
            for oid in &reach.objects {
                let bytes = m.vcs.get_object_bytes(oid)?;
                if let Ok(Object::Blob(_)) = Object::decode_canonical_body(&bytes) {
                    let _ = read_blob(&m.vcs, oid)?;
                }
            }
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        RepoBackend::Local(l) => verify_generic(&l.repo, l.repo.project_id()),
    }
}

pub(crate) fn create_in_memory_with_keys(
    project_id: [u8; 16],
    epoch_secret_bytes: [u8; 32],
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoBackend, FfiError> {
    let durability_exit_code = if 1 >= r_min {
        0
    } else if accept_single_copy {
        9
    } else {
        return Err(FfiError::InvalidArgument);
    };

    let mut rng = GetRandomRng;
    let mut keystore = InMemoryKeyStore::new();
    let (sign_sk, sign_pk) = ed25519_generate(&mut rng);
    let (agree_sk, agree_pk) = x25519_generate(&mut rng);
    keystore.put_identity_keys(IdentityKeys {
        signing_secret: sign_sk,
        signing_public: sign_pk,
        agreement_secret: agree_sk,
        agreement_public: agree_pk,
    })?;
    let es = EpochSecret::from_bytes(epoch_secret_bytes);
    keystore.put_epoch_secret(0, es.duplicate())?;
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, &project_id)?;

    let mut refs = InMemoryRefStore::new();
    let main_meta = create_named_ref(
        &mut rng,
        &mut refs,
        &epoch_keys.metadata_key,
        &project_id,
        "main",
        RefClass::Main,
        0,
    )?;

    Ok(RepoBackend::Memory(InMemoryRepoState {
        project_id,
        durability_exit_code,
        keystore,
        refs,
        vcs: InMemoryVcsStore::new(),
        head_ref_id: main_meta.ref_id,
        staged: BTreeMap::new(),
    }))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct SyncSessionState {
    authority: AuthorityGroup<FixedClock>,
    root_sk: SecretKey,
    root_pk: [u8; 32],
    auth_pk: [u8; 32],
    nodes: BTreeMap<[u8; 32], StorageNode<InMemoryNodeStorage, FixedClock>>,
    certs: BTreeMap<[u8; 32], SignedObject<NodeCert>>,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sync_session_create(now_ms: u64) -> Result<SyncSessionState, FfiError> {
    let mut rng = GetRandomRng;
    let (root_sk, root_pk) = ed25519_generate(&mut rng);
    let (auth_sk, auth_pk) = ed25519_generate(&mut rng);
    let authority = AuthorityGroup::new(FixedClock(now_ms), root_pk, vec![auth_sk], 1)?;
    Ok(SyncSessionState {
        authority,
        root_sk,
        root_pk,
        auth_pk,
        nodes: BTreeMap::new(),
        certs: BTreeMap::new(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sync_session_register_storage_node(
    session: &mut SyncSessionState,
    failure_domain: &str,
) -> Result<[u8; 32], FfiError> {
    let mut rng = GetRandomRng;
    let (n_sk, n_pk) = ed25519_generate(&mut rng);
    let op_id = blake3_hash(failure_domain.as_bytes());
    let now_ms = 1_766_000_000_000u64;
    let cert = SignedObject::sign(
        SUITE_ID_V1,
        &session.root_sk,
        NodeCert {
            node_id: n_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: op_id,
            failure_domain: failure_domain.to_string(),
            not_before: now_ms.saturating_sub(600_000),
            not_after: now_ms.saturating_add(86_400_000),
            capabilities: vec!["storage".into()],
            network_id: [0xA1u8; 16],
        },
    )?;
    session.authority.register_node_cert(cert.clone())?;
    let node = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), n_sk);
    session.nodes.insert(n_pk, node);
    session.certs.insert(n_pk, cert);
    Ok(n_pk)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sync_session_push_repo(
    session: &mut SyncSessionState,
    repo: &mut RepoBackend,
    branch_name: &str,
    now_ms: u64,
) -> Result<(u64, u8), FfiError> {
    let mut rng = GetRandomRng;
    match repo {
        RepoBackend::Memory(mem) => {
            let es = mem.keystore.get_epoch_secret(0)?;
            let ek = derive_epoch_keys(SUITE_ID_V1, &es, &mem.project_id)?;
            let id_keys = mem.keystore.get_identity_keys()?;
            let bundle = MemoryBundle {
                refs: &mut mem.refs,
                vcs: &mut mem.vcs,
            };
            let meta =
                resolve_ref_by_name(&bundle, &ek.metadata_key, &mem.project_id, branch_name)?;
            let sm = RefLogStateMachine::replay_signed_store(mem.project_id, &bundle)?;
            let snap_id = sm
                .head(&meta.ref_id)
                .map(|(_, oid)| oid)
                .ok_or(FfiError::InvalidArgument)?;

            let mut remote_sm = RefLogStateMachine::new(mem.project_id);
            let existing = session
                .authority
                .get_reflog_entries(&mem.project_id, 0, usize::MAX);
            for eb in &existing {
                let se = alpha_format::SequencedRefLogEntry::decode_and_verify(eb)?;
                remote_sm.apply_signed_entry(&se.entry, now_ms)?;
            }
            let remote_head = remote_sm.head(&meta.ref_id).map(|(_, oid)| oid);
            session
                .authority
                .add_trusted_authors(vec![id_keys.signing_public]);

            let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
                session.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
            let mut transport = InProcessSyncTransport {
                authority: &mut session.authority,
                storage_nodes: nodes_map,
                drop_storage: false,
            };
            let auth_pks = [session.auth_pk];
            let report = push_snapshot_to_network(
                &mut transport,
                &bundle,
                &mut rng,
                &id_keys.signing_secret,
                &ek,
                mem.project_id,
                meta.ref_id,
                meta.ref_class,
                remote_head,
                snap_id,
                &mut remote_sm,
                0,
                now_ms,
                2,
                true,
                &session.certs,
                &session.root_pk,
                &auth_pks,
                1,
            )?;
            let code = report.durability.state().cli_exit_code();
            mem.durability_exit_code = code;
            let code_u8 = u8::try_from(code).unwrap_or(1);
            Ok((report.seq, code_u8))
        }
        RepoBackend::Local(local) => {
            let ek = local.repo.active_epoch_keys()?;
            let id_keys = local.repo.keystore().get_identity_keys()?;
            let project_id = *local.repo.project_id();
            let meta =
                resolve_ref_by_name(&local.repo, &ek.metadata_key, &project_id, branch_name)?;
            let sm = RefLogStateMachine::replay_signed_store(project_id, &local.repo)?;
            let snap_id = sm
                .head(&meta.ref_id)
                .map(|(_, oid)| oid)
                .ok_or(FfiError::InvalidArgument)?;
            let mut remote_sm = RefLogStateMachine::new(project_id);
            for eb in session
                .authority
                .get_reflog_entries(&project_id, 0, usize::MAX)
            {
                let se = alpha_format::SequencedRefLogEntry::decode_and_verify(&eb)?;
                remote_sm.apply_signed_entry(&se.entry, now_ms)?;
            }
            let remote_head = remote_sm.head(&meta.ref_id).map(|(_, oid)| oid);
            let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
                session.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
            let mut transport = InProcessSyncTransport {
                authority: &mut session.authority,
                storage_nodes: nodes_map,
                drop_storage: false,
            };
            let auth_pks = [session.auth_pk];
            let report = push_snapshot_to_network(
                &mut transport,
                &local.repo,
                &mut rng,
                &id_keys.signing_secret,
                &ek,
                project_id,
                meta.ref_id,
                meta.ref_class,
                remote_head,
                snap_id,
                &mut remote_sm,
                0,
                now_ms,
                local.repo.durability().r_min,
                local.repo.durability().single_copy_risk_accepted,
                &session.certs,
                &session.root_pk,
                &auth_pks,
                1,
            )?;
            let replicas = report.durability.eligible_durable_replicas;
            let state = local.repo.update_eligible_replicas(replicas)?;
            let code_u8 = u8::try_from(state.cli_exit_code()).unwrap_or(1);
            Ok((report.seq, code_u8))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sync_session_pull_repo(
    session: &mut SyncSessionState,
    repo: &mut RepoBackend,
    now_ms: u64,
) -> Result<usize, FfiError> {
    match repo {
        RepoBackend::Memory(mem) => {
            let es = mem.keystore.get_epoch_secret(0)?;
            let ek = derive_epoch_keys(SUITE_ID_V1, &es, &mem.project_id)?;
            let mut bundle = MemoryBundle {
                refs: &mut mem.refs,
                vcs: &mut mem.vcs,
            };
            let mut sm = RefLogStateMachine::new(mem.project_id);
            let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
                session.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
            let mut transport = InProcessSyncTransport {
                authority: &mut session.authority,
                storage_nodes: nodes_map,
                drop_storage: false,
            };
            let auth_pks = [session.auth_pk];
            let report = pull_from_network(
                &mut transport,
                &mut bundle,
                &ek,
                mem.project_id,
                &mut sm,
                &auth_pks,
                1,
                now_ms,
            )?;
            Ok(report.applied_entries)
        }
        RepoBackend::Local(local) => {
            let ek = local.repo.active_epoch_keys()?;
            let project_id = *local.repo.project_id();
            let mut sm = RefLogStateMachine::replay_signed_store(project_id, &local.repo)?;
            let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
                session.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
            let mut transport = InProcessSyncTransport {
                authority: &mut session.authority,
                storage_nodes: nodes_map,
                drop_storage: false,
            };
            let auth_pks = [session.auth_pk];
            let report = pull_from_network(
                &mut transport,
                &mut local.repo,
                &ek,
                project_id,
                &mut sm,
                &auth_pks,
                1,
                now_ms,
            )?;
            Ok(report.applied_entries)
        }
    }
}
