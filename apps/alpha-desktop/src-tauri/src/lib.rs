#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_authority::AuthorityGroup;
use alpha_collab::{
    issue_guest_grant, open_inbox_message, seal_inbox_message, ContributionPayload,
    EncryptedInboxMessage, GuestGrantTracker,
};
use alpha_crypto::{
    blake3_hash, ed25519_generate, ed25519_public_key, Argon2idParams, Clock, EpochSecret, Rng,
    SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    encode_canonical, Approval, CheckResult, CheckStatus, GuestGrant, NodeCert, ObjectId,
    PrincipalKeys, Rank, RefClass, RefLogEntry, RefUpdate, SignedObject,
};
use alpha_gov::{evaluate_cr_quorum, AuditChain, BranchPolicy};
use alpha_net::p2p::{
    decode_peer_target, encode_node_id, prepare_snapshot_manifest, sanitize_replica_input,
    AlphaP2pNode,
};
use alpha_net::{
    http_fetch_health, http_fetch_share, http_register_share, parse_remote_health,
    pull_from_network, push_snapshot_to_network, reconcile_heads, HttpSyncTransport,
    InProcessSyncTransport, ReconcileOutcome,
};
use alpha_node::{InMemoryNodeStorage, StorageNode, NODE_CLASS_STORAGE};
use alpha_refs::{
    create_named_ref, open_ref_meta, resolve_ref_by_name, seal_ref_meta, KeyStore, RefId,
    RefLogStateMachine, RefMeta, RefStore,
};
use alpha_store::{
    DurabilityState, LocalRepo, UnlockedKeyStore, KEYSTORE_SALT_LEN, REPO_DIR_NAME,
};
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, create_snapshot, load_verified_snapshot,
    merge_trees_three_way, traverse_snapshot_ancestors, AlphaIgnore, CheckedOutEntry, ObjectStore,
    WorkspaceEntry,
};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    fn from_msg(msg: impl Into<String>) -> Self {
        let s = msg.into();
        if let Some(idx) = s.find("ALPHA-E-") {
            let rest = &s[idx..];
            let code_end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .unwrap_or(rest.len());
            let code = rest[..code_end].to_string();
            return Self { code, message: s };
        }
        Self {
            code: "ALPHA-E-DESKTOP-001".to_string(),
            message: s,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DurabilityDto {
    pub state: String,
    pub exit_code: i32,
    pub r_min: u8,
    pub eligible_replicas: u8,
    pub single_copy_risk_accepted: bool,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileChangeDto {
    pub path: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoStatusDto {
    pub unlocked: bool,
    pub repo_path: String,
    pub repo_name: String,
    pub project_id_hex: String,
    pub active_branch: String,
    pub head_hash: Option<String>,
    pub head_short: String,
    pub durability: DurabilityDto,
    pub changes: Vec<FileChangeDto>,
    pub object_count: usize,
    pub chunk_count: usize,
    pub last_verified_ok: Option<bool>,
    pub last_verified_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDto {
    pub id: String,
    pub short_id: String,
    pub message: String,
    pub timestamp_ms: u64,
    pub parents: Vec<String>,
    pub author_short: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchDto {
    pub name: String,
    pub ref_id_hex: String,
    pub head_short: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyReportDto {
    pub ok: bool,
    pub snapshots_verified: usize,
    pub reflog_entries: usize,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityStatusDto {
    pub has_identity: bool,
    pub node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityCreatedDto {
    pub node_id: String,
    pub recovery_key_hex: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct P2pTicketDto {
    pub node_id: String,
    pub ticket: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageNodeDto {
    pub node_id: String,
    pub node_id_short: String,
    pub failure_domain: String,
    pub status: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResultDto {
    pub action: String,
    pub seq: u64,
    pub applied_entries: usize,
    pub uploaded_chunks: usize,
    pub durability: DurabilityDto,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptedInboxDto {
    pub sender_pubkey_hex: String,
    pub target_branch: String,
    pub message: String,
    pub snapshot_id_hex: String,
    pub payload_size: usize,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantDto {
    pub id: String,
    pub guest_pubkey_hex: String,
    pub expires_at: u64,
    pub max_downloads: u64,
    pub remaining_downloads: u64,
    pub grant_cbor_hex: String,
    pub share_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantVerifyDto {
    pub valid: bool,
    pub remaining_downloads: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrDto {
    pub id: String,
    pub title: String,
    pub branch: String,
    pub approvals_count: usize,
    pub required_approvals: usize,
    pub checks_passed: usize,
    pub ready_to_merge: bool,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrMergeCheckDto {
    pub cr_id: String,
    pub ready: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecordDto {
    pub seq: u64,
    pub event_kind: String,
    pub actor_short: String,
    pub target_short: String,
    pub prev_hash_short: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReportDto {
    pub verified: bool,
    pub record_count: usize,
    pub records: Vec<AuditRecordDto>,
}

struct OsClock;
impl Clock for OsClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(1_766_000_000_000)
    }
}

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct OsRng;
impl Rng for OsRng {
    fn fill(&mut self, dest: &mut [u8]) {
        if getrandom::fill(dest).is_err() {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(29).wrapping_add(13);
            }
        }
    }
}

#[derive(Clone)]
struct StorageNodeEntry {
    label: String,
    failure_domain: String,
    secret: [u8; 32],
    node_pk: [u8; 32],
    url: Option<String>,
}

#[derive(Clone)]
struct CrEntry {
    id: String,
    title: String,
    branch: String,
    timestamp_ms: u64,
}

struct InMemoryCluster {
    authority: AuthorityGroup<FixedClock>,
    root_pk: [u8; 32],
    auth_pk: [u8; 32],
    nodes: BTreeMap<[u8; 32], StorageNode<InMemoryNodeStorage, FixedClock>>,
    certs: BTreeMap<[u8; 32], SignedObject<NodeCert>>,
}

struct UnlockedSession {
    repo_path: PathBuf,
    passphrase: Zeroizing<Vec<u8>>,
    repo: LocalRepo,
    last_verified_ok: Option<bool>,
    last_verified_ms: Option<u64>,
    storage_entries: Vec<StorageNodeEntry>,
    cluster: Option<InMemoryCluster>,
    grants: Vec<GrantDto>,
    grant_tracker: GuestGrantTracker,
    crs: Vec<CrEntry>,
    approvals: Vec<SignedObject<Approval>>,
    checks: Vec<SignedObject<CheckResult>>,
    audit_chain: AuditChain,
    p2p_node: Option<AlphaP2pNode>,
}

#[derive(Default)]
pub struct SessionVault {
    session: Option<UnlockedSession>,
    argon_params: Option<Argon2idParams>,
    identity_dir_override: Option<PathBuf>,
}

impl SessionVault {
    pub fn lock(&mut self) {
        if let Some(mut s) = self.session.take() {
            s.passphrase.clear();
            if let Some(node) = s.p2p_node.take() {
                node.shutdown();
            }
        }
    }
}

fn global_alpha_dir(vault: &SessionVault) -> PathBuf {
    if let Some(ref custom) = vault.identity_dir_override {
        return custom.clone();
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(REPO_DIR_NAME)
}

fn read_global_identity_key(vault: &SessionVault, repo_path: Option<&Path>) -> Option<[u8; 32]> {
    let dir = global_alpha_dir(vault);
    let primary = dir.join("identity.key");
    if let Ok(bytes) = fs::read(&primary) {
        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
            return Some(arr);
        }
    }
    // Seamless migration fallback from ~/.alpha/node_key.bin or <repo>/.alpha/node_key.bin
    let legacy_global = dir.join("node_key.bin");
    if let Ok(bytes) = fs::read(&legacy_global) {
        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
            let _ = save_global_identity_key(&dir, &arr);
            return Some(arr);
        }
    }
    if let Some(rp) = repo_path {
        let legacy_repo = rp.join(REPO_DIR_NAME).join("node_key.bin");
        if let Ok(bytes) = fs::read(&legacy_repo) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                let _ = save_global_identity_key(&dir, &arr);
                return Some(arr);
            }
        }
    }
    None
}

fn save_global_identity_key(alpha_dir: &Path, sk: &[u8; 32]) -> Result<(), ApiError> {
    fs::create_dir_all(alpha_dir)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let path = alpha_dir.join("identity.key");
    fs::write(&path, sk)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn start_p2p_if_identity(vault: &SessionVault, repo_path: &Path) -> Option<AlphaP2pNode> {
    let sk = read_global_identity_key(vault, Some(repo_path))?;
    AlphaP2pNode::start_blocking(Some(sk), Some(repo_path.to_path_buf())).ok()
}

pub fn get_identity_status_inner(vault: &SessionVault) -> Result<IdentityStatusDto, ApiError> {
    let repo_path = vault.session.as_ref().map(|s| s.repo_path.as_path());
    match read_global_identity_key(vault, repo_path) {
        Some(sk_bytes) => {
            let sk = SecretKey::from_bytes(sk_bytes);
            let pk = ed25519_public_key(&sk);
            Ok(IdentityStatusDto {
                has_identity: true,
                node_id: Some(encode_node_id(&pk)),
            })
        }
        None => Ok(IdentityStatusDto {
            has_identity: false,
            node_id: None,
        }),
    }
}

pub fn create_or_import_identity_inner(
    vault: &mut SessionVault,
    optional_key_hex: Option<&str>,
) -> Result<IdentityCreatedDto, ApiError> {
    let sk_bytes = match optional_key_hex.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(hex) => hex_decode_32(hex)?,
        None => {
            let mut b = [0u8; 32];
            OsRng.fill(&mut b);
            b
        }
    };
    let dir = global_alpha_dir(vault);
    save_global_identity_key(&dir, &sk_bytes)?;
    let sk = SecretKey::from_bytes(sk_bytes);
    let pk = ed25519_public_key(&sk);
    if let Some(ref mut s) = vault.session {
        if s.p2p_node.is_none() {
            s.p2p_node = AlphaP2pNode::start_blocking(Some(sk_bytes), Some(s.repo_path.clone())).ok();
        }
    }
    Ok(IdentityCreatedDto {
        node_id: encode_node_id(&pk),
        recovery_key_hex: hex_encode(&sk_bytes),
    })
}

pub fn export_identity_key_inner(vault: &SessionVault) -> Result<String, ApiError> {
    let repo_path = vault.session.as_ref().map(|s| s.repo_path.as_path());
    let sk = read_global_identity_key(vault, repo_path).ok_or_else(|| {
        ApiError::from_msg("ALPHA-E-NET-004: no P2P identity found; create or import one first")
    })?;
    Ok(hex_encode(&sk))
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, ApiError> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err(ApiError::from_msg("ALPHA-E-FORMAT-001: odd-length hex string"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for i in (0..trimmed.len()).step_by(2) {
        let byte = u8::from_str_radix(&trimmed[i..i + 2], 16)
            .map_err(|_| ApiError::from_msg("ALPHA-E-FORMAT-001: invalid hex character"))?;
        out.push(byte);
    }
    Ok(out)
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], ApiError> {
    hex_decode(s)?
        .try_into()
        .map_err(|_| ApiError::from_msg("ALPHA-E-FORMAT-001: expected 32-byte hex key"))
}

fn durability_dto(repo: &LocalRepo) -> DurabilityDto {
    let has_snapshots = fs::read_dir(repo.alpha_dir().join("objects"))
        .map(|mut d| d.next().is_some())
        .unwrap_or(false);
    let d = repo.durability();
    if !has_snapshots {
        return DurabilityDto {
            state: "SingleCopyAmber".to_string(),
            exit_code: 9,
            r_min: d.r_min,
            eligible_replicas: 0,
            single_copy_risk_accepted: d.single_copy_risk_accepted,
            label: "Pending · No Snapshots".to_string(),
        };
    }
    let state = d.state();
    let state_str = match state {
        DurabilityState::Healthy => "Healthy",
        DurabilityState::SingleCopyAmber => "SingleCopyAmber",
        _ => "AtRisk",
    };
    let label = match state {
        DurabilityState::Healthy => {
            format!("Replicated · {}/{} Domains", d.eligible_durable_replicas, d.r_min)
        }
        DurabilityState::SingleCopyAmber => "Single Copy · Risk Accepted".to_string(),
        _ => {
            format!("At Risk · {}/{} Replicas", d.eligible_durable_replicas, d.r_min)
        }
    };
    DurabilityDto {
        state: state_str.to_string(),
        exit_code: state.cli_exit_code(),
        r_min: d.r_min,
        eligible_replicas: d.eligible_durable_replicas,
        single_copy_risk_accepted: d.single_copy_risk_accepted,
        label,
    }
}

enum HeadTarget {
    Ref(RefId),
    Detached(ObjectId),
}

fn read_head(repo: &LocalRepo) -> Result<HeadTarget, ApiError> {
    let p = repo.alpha_dir().join("HEAD");
    if !p.exists() {
        return Err(ApiError::from_msg("ALPHA-E-STORE-005: missing HEAD file"));
    }
    let raw = fs::read_to_string(&p)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("ref:") {
        let bytes: [u8; 16] = hex_decode(hex)?
            .try_into()
            .map_err(|_| ApiError::from_msg("ALPHA-E-STORE-005: invalid HEAD ref id"))?;
        Ok(HeadTarget::Ref(bytes))
    } else {
        let bytes = hex_decode_32(trimmed)?;
        Ok(HeadTarget::Detached(ObjectId(bytes)))
    }
}

fn write_head_ref(repo: &LocalRepo, ref_id: &RefId) -> Result<(), ApiError> {
    fs::write(repo.alpha_dir().join("HEAD"), format!("ref:{}\n", hex_encode(ref_id)))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))
}

fn scan_worktree(root: &Path) -> Result<BTreeMap<String, WorkspaceEntry>, ApiError> {
    let ignore_path = root.join(".alphaignore");
    let ignore = if ignore_path.exists() {
        let content = fs::read_to_string(&ignore_path).unwrap_or_default();
        AlphaIgnore::parse(&content)
    } else {
        AlphaIgnore::default()
    };
    let mut out = BTreeMap::new();
    scan_dir_rec(root, root, &ignore, &mut out)?;
    Ok(out)
}

fn scan_dir_rec(
    root: &Path,
    dir: &Path,
    ignore: &AlphaIgnore,
    out: &mut BTreeMap<String, WorkspaceEntry>,
) -> Result<(), ApiError> {
    let entries =
        fs::read_dir(dir).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == REPO_DIR_NAME {
            continue;
        }
        let full = entry.path();
        let rel = full
            .strip_prefix(root)
            .map_err(|_| ApiError::from_msg("ALPHA-E-STORE-001: strip_prefix failed"))?
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&full)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        if ignore.is_ignored(&rel, meta.is_dir()) {
            continue;
        }
        if meta.is_dir() {
            scan_dir_rec(root, &full, ignore, out)?;
        } else if meta.is_file() {
            let data = fs::read(&full)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
            out.insert(
                rel,
                WorkspaceEntry::File {
                    data,
                    executable: false,
                    media_hint: None,
                },
            );
        }
    }
    Ok(())
}

fn materialize_snapshot(
    repo: &LocalRepo,
    root: &Path,
    prev_snap: Option<ObjectId>,
    next_snap: ObjectId,
) -> Result<(), ApiError> {
    let next_entries = checkout_snapshot(repo, &next_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(prev) = prev_snap {
        let prev_entries = checkout_snapshot(repo, &prev)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        for old_path in prev_entries.keys() {
            if !next_entries.contains_key(old_path) {
                let target = root.join(old_path);
                if target.exists() {
                    let _ = fs::remove_file(&target);
                    let mut dir = target.parent();
                    while let Some(d) = dir {
                        if d == root || d.file_name().is_some_and(|n| n == REPO_DIR_NAME) {
                            break;
                        }
                        if fs::remove_dir(d).is_err() {
                            break;
                        }
                        dir = d.parent();
                    }
                }
            }
        }
    }
    for (rel, entry) in next_entries {
        let target = root.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        }
        if let CheckedOutEntry::File { data, .. } = entry {
            fs::write(&target, data.expose_plaintext())
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        }
    }
    Ok(())
}

fn build_status_dto(s: &UnlockedSession) -> Result<RepoStatusDto, ApiError> {
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let (active_branch, head_oid) = match read_head(&s.repo) {
        Ok(HeadTarget::Ref(ref_id)) => {
            let ct = s
                .repo
                .get_ref_meta_ciphertext(&ref_id)
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
            let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &ref_id, &ct)
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
            (meta.name.clone(), sm.head(&ref_id).map(|(_, oid)| oid))
        }
        Ok(HeadTarget::Detached(oid)) => ("detached".to_string(), Some(oid)),
        Err(_) => {
            if let Some((&ref_id, &(_, oid))) = sm.heads().iter().next() {
                let name = s
                    .repo
                    .get_ref_meta_ciphertext(&ref_id)
                    .ok()
                    .and_then(|ct| open_ref_meta(&ek.metadata_key, s.repo.project_id(), &ref_id, &ct).ok())
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| "main".to_string());
                (name, Some(oid))
            } else {
                ("main".to_string(), None)
            }
        }
    };

    // Compute workspace changes against head tree
    let ws = scan_worktree(&s.repo_path)?;
    let changes = compute_workspace_changes(&s.repo, head_oid, &ws)?;

    let repo_name = s
        .repo_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alpha-repo".to_string());
    let head_hash = head_oid.map(|o| hex_encode(o.as_bytes()));
    let head_short = head_hash
        .as_ref()
        .map(|h| h[..12].to_string())
        .unwrap_or_else(|| "unborn".to_string());

    let objects_dir = s.repo.alpha_dir().join("objects");
    let chunks_dir = s.repo.alpha_dir().join("chunks");
    let object_count = fs::read_dir(&objects_dir).map(|d| d.count()).unwrap_or(0);
    let chunk_count = fs::read_dir(&chunks_dir).map(|d| d.count()).unwrap_or(0);

    Ok(RepoStatusDto {
        unlocked: true,
        repo_path: s.repo_path.to_string_lossy().into_owned(),
        repo_name,
        project_id_hex: hex_encode(s.repo.project_id()),
        active_branch,
        head_hash,
        head_short,
        durability: durability_dto(&s.repo),
        changes,
        object_count,
        chunk_count,
        last_verified_ok: s.last_verified_ok,
        last_verified_ms: s.last_verified_ms,
    })
}

fn compute_workspace_changes(
    repo: &LocalRepo,
    head_oid: Option<ObjectId>,
    ws: &BTreeMap<String, WorkspaceEntry>,
) -> Result<Vec<FileChangeDto>, ApiError> {
    let mut changes = Vec::new();
    match head_oid {
        None => {
            for path in ws.keys() {
                changes.push(FileChangeDto {
                    path: path.clone(),
                    status: "A".to_string(),
                });
            }
        }
        Some(oid) => {
            let committed =
                checkout_snapshot(repo, &oid).map_err(|e| ApiError::from_msg(e.to_string()))?;
            for (path, entry) in ws {
                match committed.get(path) {
                    None => changes.push(FileChangeDto {
                        path: path.clone(),
                        status: "A".to_string(),
                    }),
                    Some(CheckedOutEntry::File { data, .. }) => {
                        if let WorkspaceEntry::File { data: cur, .. } = entry {
                            if cur != data.expose_plaintext() {
                                changes.push(FileChangeDto {
                                    path: path.clone(),
                                    status: "M".to_string(),
                                });
                            }
                        }
                    }
                    Some(CheckedOutEntry::Symlink { .. }) => {}
                }
            }
            for path in committed.keys() {
                if !ws.contains_key(path) {
                    changes.push(FileChangeDto {
                        path: path.clone(),
                        status: "D".to_string(),
                    });
                }
            }
        }
    }
    Ok(changes)
}

fn ensure_cluster(s: &mut UnlockedSession, now_ms: u64) -> Result<(), ApiError> {
    if s.cluster.is_some() {
        return Ok(());
    }
    let mut rng = OsRng;
    let (root_sk, root_pk) = ed25519_generate(&mut rng);
    let (auth_sk, auth_pk) = ed25519_generate(&mut rng);
    let mut authority = AuthorityGroup::new(FixedClock(now_ms), root_pk, vec![auth_sk], 1)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut nodes = BTreeMap::new();
    let mut certs = BTreeMap::new();
    for entry in &s.storage_entries {
        let sk = SecretKey::from_bytes(entry.secret);
        let cert = SignedObject::sign(
            SUITE_ID_V1,
            &root_sk,
            NodeCert {
                node_id: entry.node_pk,
                class_bits: NODE_CLASS_STORAGE,
                operator_identity: blake3_hash(entry.failure_domain.as_bytes()),
                failure_domain: entry.failure_domain.clone(),
                not_before: now_ms.saturating_sub(600_000),
                not_after: now_ms.saturating_add(86_400_000),
                capabilities: vec!["storage".into()],
                network_id: *s.repo.project_id(),
            },
        )
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
        authority
            .register_node_cert(cert.clone())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let node = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), sk);
        nodes.insert(entry.node_pk, node);
        certs.insert(entry.node_pk, cert);
    }
    s.cluster = Some(InMemoryCluster {
        authority,
        root_pk,
        auth_pk,
        nodes,
        certs,
    });
    Ok(())
}

pub fn repo_init_inner(
    vault: &mut SessionVault,
    path: &str,
    passphrase: &str,
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoStatusDto, ApiError> {
    repo_init_with_project_id_inner(vault, path, passphrase, r_min, accept_single_copy, None)
}

fn seed_p2p_node(
    node: &AlphaP2pNode,
    repo: &LocalRepo,
    passphrase: &[u8],
    params: Argon2idParams,
) {
    let _ = node.seed_from_repo(repo);
    let salt_opt = fs::read(repo.alpha_dir().join("keystore.bin"))
        .ok()
        .and_then(|bytes| {
            if bytes.len() >= 17 + KEYSTORE_SALT_LEN {
                let mut salt = [0u8; KEYSTORE_SALT_LEN];
                salt.copy_from_slice(&bytes[17..17 + KEYSTORE_SALT_LEN]);
                Some(salt)
            } else {
                None
            }
        });
    if let Ok(env) = repo
        .keystore()
        .seal_epoch0_for_join(&mut OsRng, passphrase, params, salt_opt)
    {
        node.set_join_epoch0_envelope(env);
    }
}

pub fn repo_init_with_project_id_inner(
    vault: &mut SessionVault,
    path: &str,
    passphrase: &str,
    r_min: u8,
    accept_single_copy: bool,
    explicit_project_id: Option<[u8; 16]>,
) -> Result<RepoStatusDto, ApiError> {
    repo_init_with_project_id_and_epoch_inner(
        vault,
        path,
        passphrase,
        r_min,
        accept_single_copy,
        explicit_project_id,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn repo_init_with_project_id_and_epoch_inner(
    vault: &mut SessionVault,
    path: &str,
    passphrase: &str,
    r_min: u8,
    accept_single_copy: bool,
    explicit_project_id: Option<[u8; 16]>,
    epoch0_override: Option<EpochSecret>,
    salt_override: Option<[u8; KEYSTORE_SALT_LEN]>,
) -> Result<RepoStatusDto, ApiError> {
    let root = PathBuf::from(path);
    if !root.exists() {
        fs::create_dir_all(&root)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    }
    let params = vault.argon_params.unwrap_or_default();
    let mut rng = OsRng;
    let pw = Zeroizing::new(passphrase.as_bytes().to_vec());
    let mut repo = match explicit_project_id {
        Some(pid) => LocalRepo::init_with_project_id_and_epoch(
            &root,
            &mut rng,
            &pw,
            params,
            r_min,
            accept_single_copy,
            pid,
            epoch0_override,
            salt_override,
        ),
        None => LocalRepo::init(&root, &mut rng, &pw, params, r_min, accept_single_copy),
    }
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let ek = repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let project_id = *repo.project_id();
    let main_meta = create_named_ref(
        &mut rng,
        &mut repo,
        &ek.metadata_key,
        &project_id,
        "main",
        RefClass::Main,
        0,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    write_head_ref(&repo, &main_meta.ref_id)?;

    let p2p_node = start_p2p_if_identity(vault, &root);
    if let Some(ref node) = p2p_node {
        seed_p2p_node(node, &repo, &pw, params);
    }
    let session = UnlockedSession {
        repo_path: root,
        passphrase: pw,
        repo,
        last_verified_ok: None,
        last_verified_ms: None,
        storage_entries: Vec::new(),
        cluster: None,
        grants: Vec::new(),
        grant_tracker: GuestGrantTracker::new(),
        crs: Vec::new(),
        approvals: Vec::new(),
        checks: Vec::new(),
        audit_chain: AuditChain::new(),
        p2p_node,
    };
    let dto = build_status_dto(&session)?;
    vault.session = Some(session);
    Ok(dto)
}

pub fn repo_unlock_inner(
    vault: &mut SessionVault,
    path: &str,
    passphrase: &str,
) -> Result<RepoStatusDto, ApiError> {
    let root = PathBuf::from(path);
    let mut rng = OsRng;
    let pw = Zeroizing::new(passphrase.as_bytes().to_vec());
    let repo = LocalRepo::open(&root, &mut rng, &pw)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let p2p_node = start_p2p_if_identity(vault, &root);
    if let Some(ref node) = p2p_node {
        let params = vault.argon_params.unwrap_or_default();
        seed_p2p_node(node, &repo, &pw, params);
    }
    let session = UnlockedSession {
        repo_path: root,
        passphrase: pw,
        repo,
        last_verified_ok: None,
        last_verified_ms: None,
        storage_entries: Vec::new(),
        cluster: None,
        grants: Vec::new(),
        grant_tracker: GuestGrantTracker::new(),
        crs: Vec::new(),
        approvals: Vec::new(),
        checks: Vec::new(),
        audit_chain: AuditChain::new(),
        p2p_node,
    };
    let dto = build_status_dto(&session)?;
    vault.session = Some(session);
    Ok(dto)
}

fn require_session(vault: &mut SessionVault) -> Result<&mut UnlockedSession, ApiError> {
    vault
        .session
        .as_mut()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-STORE-006: vault is locked"))
}

fn current_head_oid(repo: &LocalRepo) -> Option<ObjectId> {
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo).ok()?;
    match read_head(repo).ok()? {
        HeadTarget::Ref(id) => sm.head(&id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => Some(oid),
    }
}

fn absorb_pending_incoming(s: &mut UnlockedSession) -> Result<usize, ApiError> {
    let has_pending = s.p2p_node.as_ref().is_some_and(|n| n.has_pending_incoming());
    if !has_pending {
        return Ok(0);
    }
    let prev_head = current_head_oid(&s.repo);
    let applied = if let Some(ref node) = s.p2p_node {
        node.absorb_authority_into_repo(&mut s.repo)
            .map_err(|e| ApiError::from_msg(e.to_string()))?
    } else {
        0
    };
    if applied > 0 {
        materialize_head_after_pull(&mut s.repo, &s.repo_path, prev_head)?;
    }
    Ok(applied)
}

pub fn repo_status_inner(vault: &mut SessionVault) -> Result<RepoStatusDto, ApiError> {
    let s = require_session(vault)?;
    absorb_pending_incoming(s)?;
    build_status_dto(s)
}

pub fn repo_snapshot_inner(
    vault: &mut SessionVault,
    message: &str,
) -> Result<SnapshotDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };
    let head = read_head(&s.repo)?;
    let branch_ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg("ALPHA-E-REFS-003: detached HEAD cannot snapshot"));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let parent_opt = sm.head(&branch_ref_id).map(|(_, oid)| oid);
    let parents = parent_opt.into_iter().collect::<Vec<_>>();
    let ws = scan_worktree(&s.repo_path)?;
    let tree_id = build_tree_from_workspace(&mut s.repo, &ek, &AlphaIgnore::default(), &ws)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let (snap_id, _) = create_snapshot(
        &mut s.repo,
        &FixedClock(now_ms),
        &id_keys.signing_secret,
        principal,
        principal,
        tree_id,
        parents.clone(),
        message.to_string(),
        None,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let (manifest_chunk_ids, manifest_ptr_ct) = prepare_snapshot_manifest(&mut s.repo, &ek, snap_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let next_seq = sm.last_seq() + 1;
    let entry = RefLogEntry {
        project_id: *s.repo.project_id(),
        seq: next_seq,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id: branch_ref_id,
            ref_class: meta.ref_class,
            old_target: parent_opt,
            new_target: Some(snap_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: now_ms,
        manifest_chunk_ids,
        manifest_ptr_ct,
        replica_receipts_digest: [0u8; 32],
        epoch: 0,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .append_reflog_bytes(next_seq, &raw)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .pin_root(snap_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(ref node) = s.p2p_node {
        let _ = node.seed_from_repo(&s.repo);
    }

    let _ = s
        .audit_chain
        .append(&id_keys.signing_secret, "snapshot.commit", snap_id, now_ms);

    let full_id = hex_encode(snap_id.as_bytes());
    Ok(SnapshotDto {
        short_id: full_id[..12].to_string(),
        id: full_id,
        message: message.to_string(),
        timestamp_ms: now_ms,
        parents: parents
            .iter()
            .map(|p| hex_encode(p.as_bytes())[..12].to_string())
            .collect(),
        author_short: hex_encode(&id_keys.signing_public)[..12].to_string(),
    })
}

pub fn repo_log_inner(vault: &mut SessionVault, limit: usize) -> Result<Vec<SnapshotDto>, ApiError> {
    let s = require_session(vault)?;
    absorb_pending_incoming(s)?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let head = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => sm.head(&id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => Some(oid),
    };
    let Some(head_oid) = head else {
        return Ok(Vec::new());
    };
    let ids = traverse_snapshot_ancestors(&s.repo, &head_oid)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut out = Vec::new();
    for oid in ids.into_iter().take(limit.max(1)) {
        let snap = load_verified_snapshot(&s.repo, &oid)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let full = hex_encode(oid.as_bytes());
        out.push(SnapshotDto {
            short_id: full[..12].to_string(),
            id: full,
            message: snap.body.message,
            timestamp_ms: snap.body.timestamp,
            parents: snap
                .body
                .parents
                .iter()
                .map(|p| hex_encode(p.as_bytes())[..12].to_string())
                .collect(),
            author_short: hex_encode(&snap.body.author.identity_pubkey)[..12].to_string(),
        });
    }
    Ok(out)
}

pub fn repo_verify_inner(vault: &mut SessionVault) -> Result<VerifyReportDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut visited = BTreeSet::new();
    for (_, oid) in sm.heads().values() {
        for anc in traverse_snapshot_ancestors(&s.repo, oid)
            .map_err(|e| ApiError::from_msg(e.to_string()))?
        {
            if visited.insert(anc) {
                let _ = load_verified_snapshot(&s.repo, &anc)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let _ = checkout_snapshot(&s.repo, &anc)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
            }
        }
    }
    let reflog_entries = s
        .repo
        .list_reflog_bytes()
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .len();
    s.last_verified_ok = Some(true);
    s.last_verified_ms = Some(now_ms);
    Ok(VerifyReportDto {
        ok: true,
        snapshots_verified: visited.len(),
        reflog_entries,
        timestamp_ms: now_ms,
    })
}

pub fn repo_branch_list_inner(vault: &mut SessionVault) -> Result<Vec<BranchDto>, ApiError> {
    let s = require_session(vault)?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let active_ref = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => Some(id),
        HeadTarget::Detached(_) => None,
    };
    let ids = s
        .repo
        .list_ref_ids()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let ct = s
            .repo
            .get_ref_meta_ciphertext(&id)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &id, &ct)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        out.push(BranchDto {
            name: meta.name.clone(),
            ref_id_hex: hex_encode(&id),
            head_short: sm
                .head(&id)
                .map(|(_, oid)| hex_encode(oid.as_bytes())[..12].to_string()),
            active: Some(id) == active_ref,
        });
    }
    Ok(out)
}

pub fn repo_branch_create_inner(
    vault: &mut SessionVault,
    name: &str,
) -> Result<BranchDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let cur_head = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => sm.head(&id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => Some(oid),
    };
    let mut rng = OsRng;
    let project_id = *s.repo.project_id();
    let meta = create_named_ref(
        &mut rng,
        &mut s.repo,
        &ek.metadata_key,
        &project_id,
        name,
        RefClass::Side,
        now_ms,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let next_seq = sm.last_seq() + 1;
    let entry = RefLogEntry {
        project_id: *s.repo.project_id(),
        seq: next_seq,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id: meta.ref_id,
            ref_class: meta.ref_class,
            old_target: None,
            new_target: cur_head,
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: now_ms,
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch: 0,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .append_reflog_bytes(next_seq, &raw)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(ref node) = s.p2p_node {
        let _ = node.seed_from_repo(&s.repo);
    }

    Ok(BranchDto {
        name: meta.name.clone(),
        ref_id_hex: hex_encode(&meta.ref_id),
        head_short: cur_head.map(|o| hex_encode(o.as_bytes())[..12].to_string()),
        active: false,
    })
}

pub fn repo_checkout_inner(
    vault: &mut SessionVault,
    target: &str,
) -> Result<RepoStatusDto, ApiError> {
    let s = require_session(vault)?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let cur_head = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => sm.head(&id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => Some(oid),
    };
    let meta = resolve_ref_by_name(&s.repo, &ek.metadata_key, s.repo.project_id(), target)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    write_head_ref(&s.repo, &meta.ref_id)?;
    if let Some(next_oid) = sm.head(&meta.ref_id).map(|(_, oid)| oid) {
        if Some(next_oid) != cur_head {
            materialize_snapshot(&s.repo, &s.repo_path, cur_head, next_oid)?;
        }
    }
    build_status_dto(s)
}

pub fn repo_merge_inner(
    vault: &mut SessionVault,
    source_branch: &str,
) -> Result<RepoStatusDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };
    let mut sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let ours_ref = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg("ALPHA-E-REFS-003: cannot merge onto detached HEAD"));
        }
    };
    let ours_ct = s
        .repo
        .get_ref_meta_ciphertext(&ours_ref)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let ours_meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &ours_ref, &ours_ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let ours_snap = sm
        .head(&ours_ref)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: current branch has no snapshots"))?;
    let theirs_meta =
        resolve_ref_by_name(&s.repo, &ek.metadata_key, s.repo.project_id(), source_branch)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let theirs_snap = sm
        .head(&theirs_meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: source branch has no snapshots"))?;

    let ours_anc: BTreeSet<ObjectId> = traverse_snapshot_ancestors(&s.repo, &ours_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .into_iter()
        .collect();
    let base_snap = traverse_snapshot_ancestors(&s.repo, &theirs_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .into_iter()
        .find(|id| ours_anc.contains(id));
    let base_tree = match base_snap {
        Some(bid) => Some(
            load_verified_snapshot(&s.repo, &bid)
                .map_err(|e| ApiError::from_msg(e.to_string()))?
                .body
                .tree_id,
        ),
        None => None,
    };
    let ours_tree = load_verified_snapshot(&s.repo, &ours_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .body
        .tree_id;
    let theirs_tree = load_verified_snapshot(&s.repo, &theirs_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .body
        .tree_id;
    let outcome = merge_trees_three_way(&mut s.repo, base_tree.as_ref(), &ours_tree, &theirs_tree)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if !outcome.is_clean() {
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-REPO-007: merge failed with {} conflict(s)",
            outcome.conflict_ids.len()
        )));
    }
    let (merge_snap, _) = create_snapshot(
        &mut s.repo,
        &FixedClock(now_ms),
        &id_keys.signing_secret,
        principal,
        principal,
        outcome.tree_id,
        vec![ours_snap, theirs_snap],
        format!("Merge {source_branch}"),
        None,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let (manifest_chunk_ids, manifest_ptr_ct) =
        prepare_snapshot_manifest(&mut s.repo, &ek, merge_snap)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let next_seq = sm.last_seq() + 1;
    let entry = RefLogEntry {
        project_id: *s.repo.project_id(),
        seq: next_seq,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id: ours_ref,
            ref_class: ours_meta.ref_class,
            old_target: Some(ours_snap),
            new_target: Some(merge_snap),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: now_ms,
        manifest_chunk_ids,
        manifest_ptr_ct,
        replica_receipts_digest: [0u8; 32],
        epoch: 0,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .append_reflog_bytes(next_seq, &raw)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .pin_root(merge_snap)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(ref node) = s.p2p_node {
        let _ = node.seed_from_repo(&s.repo);
    }
    materialize_snapshot(&s.repo, &s.repo_path, Some(ours_snap), merge_snap)?;
    build_status_dto(s)
}

pub fn storage_list_inner(vault: &mut SessionVault) -> Result<Vec<StorageNodeDto>, ApiError> {
    let s = require_session(vault)?;
    Ok(s.storage_entries
        .iter()
        .map(|n| {
            let full = hex_encode(&n.node_pk);
            StorageNodeDto {
                node_id: full[..16].to_string(),
                node_id_short: n.label.clone(),
                failure_domain: n.failure_domain.clone(),
                status: if n.url.is_some() { "Remote".to_string() } else { "Online".to_string() },
                url: n.url.clone(),
            }
        })
        .collect())
}

pub fn storage_add_inner(
    vault: &mut SessionVault,
    node_id: &str,
    failure_domain: &str,
    url: Option<&str>,
) -> Result<DurabilityDto, ApiError> {
    let clean_url = match url.map(|u| u.trim()).filter(|u| !u.is_empty()) {
        Some(u) => Some(sanitize_replica_input(u).map_err(|e| ApiError::from_msg(e.to_string()))?),
        None => None,
    };
    let mut peer_pk: Option<[u8; 32]> = None;
    if let Some(ref u) = clean_url {
        if u.starts_with("alpha-id:") || u.starts_with("alpha-iroh-v1:") {
            let own_sk = read_global_identity_key(vault, None).ok_or_else(|| {
                ApiError::from_msg(
                    "ALPHA-E-NET-004: P2P identity required — create or import an identity first",
                )
            })?;
            let own_pk = ed25519_public_key(&SecretKey::from_bytes(own_sk));
            let decoded = decode_peer_target(u).map_err(|e| ApiError::from_msg(e.to_string()))?;
            if decoded.node_id == own_pk {
                return Err(ApiError::from_msg(
                    "ALPHA-E-NET-003: cannot add your own node identity as a storage replica",
                ));
            }
            peer_pk = Some(decoded.node_id);
        }
    }
    let trimmed_id = node_id.trim();
    let trimmed_domain = failure_domain.trim();
    if trimmed_id.is_empty() || trimmed_domain.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-002: node_id and failure_domain must be non-empty",
        ));
    }
    let s = require_session(vault)?;
    if let (Some(pk), Some(node)) = (peer_pk, s.p2p_node.as_ref()) {
        if node.node_id() == pk {
            return Err(ApiError::from_msg(
                "ALPHA-E-NET-003: cannot add your own node identity as a storage replica",
            ));
        }
    }
    let secret = blake3_hash(format!("{trimmed_id}::{trimmed_domain}").as_bytes());
    let sk = SecretKey::from_bytes(secret);
    let node_pk = ed25519_public_key(&sk);
    let is_duplicate = s.storage_entries.iter().any(|n| {
        n.label.eq_ignore_ascii_case(trimmed_id)
            || n.node_pk == node_pk
            || (clean_url.is_some() && n.url == clean_url)
            || peer_pk.is_some_and(|pk| {
                n.url
                    .as_deref()
                    .and_then(|u| decode_peer_target(u).ok())
                    .is_some_and(|d| d.node_id == pk)
            })
    });
    if is_duplicate {
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-NET-003: duplicate storage replica '{trimmed_id}'"
        )));
    }
    s.storage_entries.push(StorageNodeEntry {
        label: trimmed_id.to_string(),
        failure_domain: trimmed_domain.to_string(),
        secret,
        node_pk,
        url: clean_url,
    });
    s.cluster = None;
    let domains: BTreeSet<&str> = s
        .storage_entries
        .iter()
        .map(|n| n.failure_domain.as_str())
        .collect();
    let replicas = u8::try_from(domains.len()).unwrap_or(u8::MAX);
    s.repo
        .update_eligible_replicas(replicas)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(durability_dto(&s.repo))
}

pub fn storage_verify_inner(vault: &mut SessionVault) -> Result<DurabilityDto, ApiError> {
    let s = require_session(vault)?;
    let domains: BTreeSet<&str> = s
        .storage_entries
        .iter()
        .map(|n| n.failure_domain.as_str())
        .collect();
    let replicas = u8::try_from(domains.len()).unwrap_or(u8::MAX);
    s.repo
        .update_eligible_replicas(replicas)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(durability_dto(&s.repo))
}

pub fn sync_push_inner(vault: &mut SessionVault) -> Result<SyncResultDto, ApiError> {
    let s = require_session(vault)?;
    if s.storage_entries.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-008: add at least one storage replica before pushing",
        ));
    }
    let now_ms = OsClock.now_ms();
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let branch_ref_id = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg("ALPHA-E-REFS-003: cannot push detached HEAD"));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let local_sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = local_sm
        .head(&branch_ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: branch has no snapshots to push"))?;
    let remote_urls: Vec<String> = s
        .storage_entries
        .iter()
        .filter_map(|n| n.url.clone())
        .collect();
    if let Some(ticket) = remote_urls
        .iter()
        .find(|u| u.starts_with("alpha-iroh-v1:") || u.starts_with("alpha-id:"))
        .cloned()
    {
        let node = s
            .p2p_node
            .as_ref()
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
        let report = node
            .push_repo_to_ticket(&s.repo, &ticket, branch_ref_id, meta.ref_class, snap_id)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let dur = durability_dto(&s.repo);
        let up_to_date = report.uploaded_chunks == 0 && report.receipts_verified == 0;
        return Ok(SyncResultDto {
            action: "push".to_string(),
            seq: report.seq,
            applied_entries: if up_to_date { 0 } else { 1 },
            uploaded_chunks: report.uploaded_chunks,
            durability: dur,
            summary: if up_to_date {
                format!("Already up to date (seq={}, P2P iroh)", report.seq)
            } else {
                format!("Pushed seq={} ({} chunks, P2P iroh)", report.seq, report.uploaded_chunks)
            },
        });
    }
    let http_urls: Vec<String> = remote_urls
        .into_iter()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .collect();
    if !http_urls.is_empty() {
        let mut storage_urls = BTreeMap::new();
        let mut certs = BTreeMap::new();
        let mut primary_auth_pk: Option<[u8; 32]> = None;
        for u in http_urls {
            let h = http_fetch_health(&u).map_err(|e| ApiError::from_msg(e.to_string()))?;
            let (nid, apk, cert) =
                parse_remote_health(&h).map_err(|e| ApiError::from_msg(e.to_string()))?;
            if primary_auth_pk.is_none() {
                primary_auth_pk = Some(apk);
            }
            storage_urls.insert(nid, u);
            certs.insert(nid, cert);
        }
        let auth_pk = primary_auth_pk
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: no remote authority"))?;
        let auth_url = storage_urls
            .values()
            .next()
            .cloned()
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: no remote URL"))?;
        let mut transport = HttpSyncTransport::new(auth_url, storage_urls);
        let project_id = *s.repo.project_id();
        let r_min = s.repo.durability().r_min;
        let accept_single = s.repo.durability().single_copy_risk_accepted;
        let mut remote_sm = RefLogStateMachine::new(project_id);
        let mut rng = OsRng;
        let report = push_snapshot_to_network(
            &mut transport,
            &s.repo,
            &mut rng,
            &id_keys.signing_secret,
            &ek,
            project_id,
            branch_ref_id,
            meta.ref_class,
            None,
            snap_id,
            &mut remote_sm,
            0,
            now_ms,
            r_min,
            accept_single,
            &certs,
            &auth_pk,
            &[auth_pk],
            1,
        )
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
        s.repo
            .update_eligible_replicas(report.durability.eligible_durable_replicas)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let dur = durability_dto(&s.repo);
        return Ok(SyncResultDto {
            action: "push".to_string(),
            seq: report.seq,
            applied_entries: 1,
            uploaded_chunks: report.uploaded_chunks,
            durability: dur,
            summary: format!("Pushed seq={} ({} chunks, remote HTTP)", report.seq, report.uploaded_chunks),
        });
    }

    ensure_cluster(s, now_ms)?;

    let project_id = *s.repo.project_id();
    let r_min = s.repo.durability().r_min;
    let accept_single_copy = s.repo.durability().single_copy_risk_accepted;
    let cluster = s
        .cluster
        .as_mut()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: cluster unavailable"))?;
    let mut remote_sm = RefLogStateMachine::new(project_id);
    for eb in cluster
        .authority
        .get_reflog_entries(&project_id, 0, usize::MAX)
    {
        let se = alpha_format::SequencedRefLogEntry::decode_and_verify(&eb)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        remote_sm
            .apply_signed_entry(&se.entry, now_ms)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
    }
    let remote_head = remote_sm.head(&branch_ref_id).map(|(_, oid)| oid);
    let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
        cluster.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
    let mut transport = InProcessSyncTransport {
        authority: &mut cluster.authority,
        storage_nodes: nodes_map,
        drop_storage: false,
    };
    let auth_pks = [cluster.auth_pk];
    let mut rng = OsRng;
    let report = push_snapshot_to_network(
        &mut transport,
        &s.repo,
        &mut rng,
        &id_keys.signing_secret,
        &ek,
        project_id,
        branch_ref_id,
        meta.ref_class,
        remote_head,
        snap_id,
        &mut remote_sm,
        0,
        now_ms,
        r_min,
        accept_single_copy,
        &cluster.certs,
        &cluster.root_pk,
        &auth_pks,
        1,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let replicas = report.durability.eligible_durable_replicas;
    s.repo
        .update_eligible_replicas(replicas)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let dur = durability_dto(&s.repo);
    Ok(SyncResultDto {
        action: "push".to_string(),
        seq: report.seq,
        applied_entries: 1,
        uploaded_chunks: report.uploaded_chunks,
        durability: dur,
        summary: format!("Pushed seq={} ({} chunks)", report.seq, report.uploaded_chunks),
    })
}

pub fn sync_pull_inner(vault: &mut SessionVault) -> Result<SyncResultDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let project_id = *s.repo.project_id();
    let mut sm = RefLogStateMachine::replay_signed_store(project_id, &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let remote_urls: Vec<String> = s
        .storage_entries
        .iter()
        .filter_map(|n| n.url.clone())
        .collect();
    if let Some(ticket) = remote_urls
        .iter()
        .find(|u| u.starts_with("alpha-iroh-v1:") || u.starts_with("alpha-id:"))
        .cloned()
    {
        let absorbed = absorb_pending_incoming(s)?;
        let prev_head = current_head_oid(&s.repo);
        let node = s
            .p2p_node
            .as_ref()
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
        let report = node
            .pull_repo_from_ticket(&mut s.repo, &ticket)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let total_applied = absorbed + report.applied_entries;
        if total_applied == 0 && sm.last_seq() == 0 {
            return Err(ApiError::from_msg(
                "ALPHA-E-NET-006: no matching snapshots found on peer (empty or repo ID mismatch)",
            ));
        }
        materialize_head_after_pull(&mut s.repo, &s.repo_path, prev_head)?;
        let dur = durability_dto(&s.repo);
        return Ok(SyncResultDto {
            action: "pull".to_string(),
            seq: report.last_seq,
            applied_entries: total_applied,
            uploaded_chunks: 0,
            durability: dur,
            summary: format!("Pulled {} entries (P2P iroh, seq={})", total_applied, report.last_seq),
        });
    }
    let http_urls: Vec<String> = remote_urls
        .into_iter()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .collect();
    if !http_urls.is_empty() {
        let mut storage_urls = BTreeMap::new();
        let mut primary_auth_pk: Option<[u8; 32]> = None;
        for u in http_urls {
            let h = http_fetch_health(&u).map_err(|e| ApiError::from_msg(e.to_string()))?;
            let (nid, apk, _) =
                parse_remote_health(&h).map_err(|e| ApiError::from_msg(e.to_string()))?;
            if primary_auth_pk.is_none() {
                primary_auth_pk = Some(apk);
            }
            storage_urls.insert(nid, u);
        }
        let auth_pk = primary_auth_pk
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: no remote authority"))?;
        let auth_url = storage_urls
            .values()
            .next()
            .cloned()
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: no remote URL"))?;
        let mut transport = HttpSyncTransport::new(auth_url, storage_urls);
        let report = pull_from_network(
            &mut transport,
            &mut s.repo,
            &ek,
            project_id,
            &mut sm,
            &[auth_pk],
            1,
            now_ms,
        )
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let dur = durability_dto(&s.repo);
        return Ok(SyncResultDto {
            action: "pull".to_string(),
            seq: report.last_seq,
            applied_entries: report.applied_entries,
            uploaded_chunks: 0,
            durability: dur,
            summary: format!("Pulled {} entries (remote HTTP, seq={})", report.applied_entries, report.last_seq),
        });
    }

    ensure_cluster(s, now_ms)?;
    let cluster = s
        .cluster
        .as_mut()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: cluster unavailable"))?;
    let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<InMemoryNodeStorage, FixedClock>> =
        cluster.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
    let mut transport = InProcessSyncTransport {
        authority: &mut cluster.authority,
        storage_nodes: nodes_map,
        drop_storage: false,
    };
    let auth_pks = [cluster.auth_pk];
    let report = pull_from_network(
        &mut transport,
        &mut s.repo,
        &ek,
        project_id,
        &mut sm,
        &auth_pks,
        1,
        now_ms,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let dur = durability_dto(&s.repo);
    Ok(SyncResultDto {
        action: "pull".to_string(),
        seq: report.last_seq,
        applied_entries: report.applied_entries,
        uploaded_chunks: 0,
        durability: dur,
        summary: format!("Pulled {} entries (seq={})", report.applied_entries, report.last_seq),
    })
}

pub fn sync_reconcile_inner(vault: &mut SessionVault) -> Result<SyncResultDto, ApiError> {
    let s = require_session(vault)?;
    let branch_ref = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg("ALPHA-E-REFS-003: cannot reconcile detached HEAD"));
        }
    };
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let local_snap = sm.head(&branch_ref).map(|(_, oid)| oid);
    if let Some(ls) = local_snap {
        let outcome = reconcile_heads(&mut s.repo, ls, ls)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let desc = match outcome {
            ReconcileOutcome::UpToDate => "Up to date",
            ReconcileOutcome::FastForward(_) => "Fast-forwarded",
            ReconcileOutcome::Merged(_) => "Merged",
        };
        return Ok(SyncResultDto {
            action: "reconcile".to_string(),
            seq: sm.last_seq(),
            applied_entries: 0,
            uploaded_chunks: 0,
            durability: durability_dto(&s.repo),
            summary: format!("Reconcile: {desc}"),
        });
    }
    Ok(SyncResultDto {
        action: "reconcile".to_string(),
        seq: 0,
        applied_entries: 0,
        uploaded_chunks: 0,
        durability: durability_dto(&s.repo),
        summary: "No snapshots to reconcile yet".to_string(),
    })
}

pub fn inbox_pubkey_inner(vault: &mut SessionVault) -> Result<String, ApiError> {
    let s = require_session(vault)?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(hex_encode(&id_keys.agreement_public))
}

pub fn inbox_seal_inner(
    vault: &mut SessionVault,
    recipient_pubkey_hex: &str,
    branch: &str,
    message: &str,
    payload_text: &str,
) -> Result<String, ApiError> {
    let s = require_session(vault)?;
    let recip_pk = hex_decode_32(recipient_pubkey_hex)?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = sm
        .heads()
        .values()
        .next()
        .map(|(_, oid)| *oid)
        .unwrap_or_else(|| ObjectId::from_canonical_body_bytes(b"contrib"));
    let mut rng = OsRng;
    let mut id = [0u8; 16];
    rng.fill(&mut id);
    let now_ms = OsClock.now_ms();
    let payload = ContributionPayload {
        id,
        target_branch: branch.to_string(),
        message: message.to_string(),
        snapshot_id: snap_id,
        bundle_bytes: payload_text.as_bytes().to_vec(),
        timestamp_ms: now_ms,
    };
    let enc = seal_inbox_message(&mut rng, &id_keys.signing_secret, recip_pk, &payload)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let wire = enc
        .to_cbor_bytes()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(hex_encode(&wire))
}

pub fn inbox_open_inner(
    vault: &mut SessionVault,
    sealed_cbor_hex: &str,
) -> Result<DecryptedInboxDto, ApiError> {
    let s = require_session(vault)?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let wire = hex_decode(sealed_cbor_hex)?;
    let enc = EncryptedInboxMessage::from_cbor_bytes(&wire)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let dec = open_inbox_message(&id_keys.agreement_secret, &enc)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(DecryptedInboxDto {
        sender_pubkey_hex: hex_encode(&dec.sender_identity_pk),
        target_branch: dec.payload.target_branch,
        message: dec.payload.message,
        snapshot_id_hex: hex_encode(dec.payload.snapshot_id.as_bytes()),
        payload_size: dec.payload.bundle_bytes.len(),
        timestamp_ms: dec.payload.timestamp_ms,
    })
}

pub fn grant_issue_inner(
    vault: &mut SessionVault,
    subject: &str,
    ttl_secs: u64,
    max_downloads: u64,
    relay_url: Option<&str>,
) -> Result<GrantDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let guest_pk = if subject.trim().len() == 64 {
        hex_decode_32(subject)?
    } else {
        blake3_hash(subject.as_bytes())
    };
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = sm
        .heads()
        .values()
        .next()
        .map(|(_, oid)| *oid)
        .unwrap_or_else(|| ObjectId::from_canonical_body_bytes(b"grant"));
    let expires_at = now_ms.saturating_add(ttl_secs.saturating_mul(1000));
    let grant = issue_guest_grant(
        &id_keys.signing_secret,
        guest_pk,
        snap_id,
        Vec::new(),
        expires_at,
        max_downloads,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let bytes = encode_canonical(&grant.to_cbor())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let effective_relay = relay_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| s.storage_entries.iter().find_map(|n| n.url.clone()));
    let share_url = if let Some(ref base) = effective_relay {
        let payload = format!("alpha-snapshot:{}", hex_encode(snap_id.as_bytes()));
        Some(
            http_register_share(base, &bytes, payload.as_bytes())
                .map_err(|e| ApiError::from_msg(e.to_string()))?,
        )
    } else {
        None
    };
    let dto = GrantDto {
        id: format!("grant-{}", s.grants.len() + 1),
        guest_pubkey_hex: hex_encode(&guest_pk),
        expires_at,
        max_downloads,
        remaining_downloads: max_downloads,
        grant_cbor_hex: hex_encode(&bytes),
        share_url,
    };
    s.grants.push(dto.clone());
    Ok(dto)
}

pub fn grant_fetch_url_inner(share_url: &str) -> Result<String, ApiError> {
    let data = http_fetch_share(share_url.trim()).map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

pub fn grant_verify_inner(
    vault: &mut SessionVault,
    grant_cbor_hex: &str,
    guest_pubkey_hex: &str,
) -> Result<GrantVerifyDto, ApiError> {
    let s = require_session(vault)?;
    let bytes = hex_decode(grant_cbor_hex)?;
    let guest_pk = hex_decode_32(guest_pubkey_hex)?;
    let grant = SignedObject::<GuestGrant>::decode_and_verify(&bytes)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let used = s
        .grant_tracker
        .consume_download(&grant, &guest_pk, OsClock.now_ms())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let remaining = grant.body.max_downloads.saturating_sub(used);
    if let Some(g) = s
        .grants
        .iter_mut()
        .find(|g| g.grant_cbor_hex == grant_cbor_hex)
    {
        g.remaining_downloads = remaining;
    }
    Ok(GrantVerifyDto {
        valid: true,
        remaining_downloads: remaining,
        expires_at: grant.body.expires_at,
    })
}

fn cr_to_dto(s: &UnlockedSession, cr: &CrEntry) -> CrDto {
    let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
        .try_into()
        .unwrap_or([0u8; 16]);
    let approvals_count = s
        .approvals
        .iter()
        .filter(|a| a.body.cr_id == cr_id_bytes)
        .map(|a| a.body.approver_identity)
        .collect::<BTreeSet<_>>()
        .len();
    let checks_passed = s
        .checks
        .iter()
        .filter(|c| c.body.cr_id == cr_id_bytes && c.body.status == CheckStatus::Pass)
        .count();
    CrDto {
        id: cr.id.clone(),
        title: cr.title.clone(),
        branch: cr.branch.clone(),
        approvals_count,
        required_approvals: 1,
        checks_passed,
        ready_to_merge: approvals_count >= 1,
        timestamp_ms: cr.timestamp_ms,
    }
}

pub fn cr_list_inner(vault: &mut SessionVault) -> Result<Vec<CrDto>, ApiError> {
    let s = require_session(vault)?;
    Ok(s.crs.iter().map(|c| cr_to_dto(s, c)).collect())
}

pub fn cr_create_inner(
    vault: &mut SessionVault,
    title: &str,
    branch: &str,
) -> Result<CrDto, ApiError> {
    let s = require_session(vault)?;
    if title.trim().is_empty() {
        return Err(ApiError::from_msg("ALPHA-E-GOV-002: CR title cannot be empty"));
    }
    let cr = CrEntry {
        id: format!("cr-{}", s.crs.len() + 1),
        title: title.trim().to_string(),
        branch: branch.trim().to_string(),
        timestamp_ms: OsClock.now_ms(),
    };
    s.crs.push(cr.clone());
    Ok(cr_to_dto(s, &cr))
}

pub fn cr_approve_inner(
    vault: &mut SessionVault,
    cr_id: &str,
    stage: u8,
) -> Result<CrDto, ApiError> {
    let s = require_session(vault)?;
    let now_ms = OsClock.now_ms();
    let cr = s
        .crs
        .iter()
        .find(|c| c.id == cr_id)
        .cloned()
        .ok_or_else(|| ApiError::from_msg(format!("ALPHA-E-GOV-006: unknown CR `{cr_id}`")))?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = resolve_ref_by_name(&s.repo, &ek.metadata_key, s.repo.project_id(), &cr.branch)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = sm
        .head(&meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: branch has no snapshots"))?;
    let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
        .try_into()
        .unwrap_or([0u8; 16]);
    let app = SignedObject::sign(
        SUITE_ID_V1,
        &id_keys.signing_secret,
        Approval {
            approver_identity: id_keys.signing_public,
            rank: Rank::Maintainer,
            stage,
            head_snapshot_id: snap_id,
            target_ref_id: meta.ref_id,
            cr_id: cr_id_bytes,
            timestamp: now_ms,
            solo_author: None,
        },
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.approvals.push(app);
    let _ = s
        .audit_chain
        .append(&id_keys.signing_secret, "cr.approved", snap_id, now_ms);
    Ok(cr_to_dto(s, &cr))
}

pub fn cr_merge_check_inner(
    vault: &mut SessionVault,
    cr_id: &str,
) -> Result<CrMergeCheckDto, ApiError> {
    let s = require_session(vault)?;
    let cr = s
        .crs
        .iter()
        .find(|c| c.id == cr_id)
        .cloned()
        .ok_or_else(|| ApiError::from_msg(format!("ALPHA-E-GOV-006: unknown CR `{cr_id}`")))?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = resolve_ref_by_name(&s.repo, &ek.metadata_key, s.repo.project_id(), &cr.branch)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = sm
        .head(&meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: branch has no snapshots"))?;
    let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
        .try_into()
        .unwrap_or([0u8; 16]);
    let policy = BranchPolicy {
        target_ref_id: meta.ref_id,
        required_approvals: 1,
        min_rank: Rank::Maintainer,
        required_checks: Vec::new(),
        trusted_reporters: Vec::new(),
        trusted_deployers: Vec::new(),
    };
    evaluate_cr_quorum(&policy, cr_id_bytes, snap_id, &s.approvals, &s.checks)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(CrMergeCheckDto {
        cr_id: cr.id,
        ready: true,
        reason: "Quorum satisfied (1/1 Maintainer approvals)".to_string(),
    })
}

pub fn audit_verify_inner(vault: &mut SessionVault) -> Result<AuditReportDto, ApiError> {
    let s = require_session(vault)?;
    s.audit_chain
        .verify_all()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let records = s
        .audit_chain
        .records()
        .iter()
        .map(|r| AuditRecordDto {
            seq: r.seq,
            event_kind: r.event_kind.clone(),
            actor_short: hex_encode(&r.actor_pk)[..12].to_string(),
            target_short: hex_encode(r.target_id.as_bytes())[..12].to_string(),
            prev_hash_short: hex_encode(&r.prev_hash)[..12].to_string(),
            timestamp_ms: r.timestamp_ms,
        })
        .collect::<Vec<_>>();
    Ok(AuditReportDto {
        verified: true,
        record_count: records.len(),
        records,
    })
}

#[tauri::command]
fn repo_init(
    state: tauri::State<'_, Mutex<SessionVault>>,
    path: String,
    passphrase: String,
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_init_inner(&mut vault, &path, &passphrase, r_min, accept_single_copy)
}

#[tauri::command]
fn repo_unlock(
    state: tauri::State<'_, Mutex<SessionVault>>,
    path: String,
    passphrase: String,
) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_unlock_inner(&mut vault, &path, &passphrase)
}

#[tauri::command]
fn repo_lock(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<(), ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    vault.lock();
    Ok(())
}

#[tauri::command]
fn repo_status(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_status_inner(&mut vault)
}

#[tauri::command]
fn repo_snapshot(
    state: tauri::State<'_, Mutex<SessionVault>>,
    message: String,
) -> Result<SnapshotDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_snapshot_inner(&mut vault, &message)
}

#[tauri::command]
fn repo_log(
    state: tauri::State<'_, Mutex<SessionVault>>,
    limit: usize,
) -> Result<Vec<SnapshotDto>, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_log_inner(&mut vault, limit)
}

#[tauri::command]
fn repo_verify(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<VerifyReportDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_verify_inner(&mut vault)
}

#[tauri::command]
fn repo_branch_list(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<Vec<BranchDto>, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_branch_list_inner(&mut vault)
}

#[tauri::command]
fn repo_branch_create(
    state: tauri::State<'_, Mutex<SessionVault>>,
    name: String,
) -> Result<BranchDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_branch_create_inner(&mut vault, &name)
}

#[tauri::command]
fn repo_checkout(
    state: tauri::State<'_, Mutex<SessionVault>>,
    target: String,
) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_checkout_inner(&mut vault, &target)
}

#[tauri::command]
fn repo_merge(
    state: tauri::State<'_, Mutex<SessionVault>>,
    source_branch: String,
) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    repo_merge_inner(&mut vault, &source_branch)
}

#[tauri::command]
fn storage_list(
    state: tauri::State<'_, Mutex<SessionVault>>,
) -> Result<Vec<StorageNodeDto>, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    storage_list_inner(&mut vault)
}

#[tauri::command]
fn storage_add(
    state: tauri::State<'_, Mutex<SessionVault>>,
    node_id: String,
    failure_domain: String,
    url: Option<String>,
) -> Result<DurabilityDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    storage_add_inner(&mut vault, &node_id, &failure_domain, url.as_deref())
}

#[tauri::command]
fn storage_verify(
    state: tauri::State<'_, Mutex<SessionVault>>,
) -> Result<DurabilityDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    storage_verify_inner(&mut vault)
}

#[tauri::command]
fn sync_push(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<SyncResultDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    sync_push_inner(&mut vault)
}

#[tauri::command]
fn sync_pull(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<SyncResultDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    sync_pull_inner(&mut vault)
}

#[tauri::command]
fn sync_reconcile(
    state: tauri::State<'_, Mutex<SessionVault>>,
) -> Result<SyncResultDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    sync_reconcile_inner(&mut vault)
}

#[tauri::command]
fn inbox_pubkey(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<String, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    inbox_pubkey_inner(&mut vault)
}

#[tauri::command]
fn inbox_seal(
    state: tauri::State<'_, Mutex<SessionVault>>,
    recipient_pubkey_hex: String,
    branch: String,
    message: String,
    payload: String,
) -> Result<String, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    inbox_seal_inner(&mut vault, &recipient_pubkey_hex, &branch, &message, &payload)
}

#[tauri::command]
fn inbox_open(
    state: tauri::State<'_, Mutex<SessionVault>>,
    sealed_cbor_hex: String,
) -> Result<DecryptedInboxDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    inbox_open_inner(&mut vault, &sealed_cbor_hex)
}

#[tauri::command]
fn grant_issue(
    state: tauri::State<'_, Mutex<SessionVault>>,
    subject: String,
    ttl_secs: u64,
    max_downloads: u64,
    relay_url: Option<String>,
) -> Result<GrantDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    grant_issue_inner(&mut vault, &subject, ttl_secs, max_downloads, relay_url.as_deref())
}

#[tauri::command]
fn grant_fetch_url(share_url: String) -> Result<String, ApiError> {
    grant_fetch_url_inner(&share_url)
}

#[tauri::command]
fn grant_verify(
    state: tauri::State<'_, Mutex<SessionVault>>,
    grant_cbor_hex: String,
    guest_pubkey_hex: String,
) -> Result<GrantVerifyDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    grant_verify_inner(&mut vault, &grant_cbor_hex, &guest_pubkey_hex)
}

#[tauri::command]
fn cr_list(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<Vec<CrDto>, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    cr_list_inner(&mut vault)
}

#[tauri::command]
fn cr_create(
    state: tauri::State<'_, Mutex<SessionVault>>,
    title: String,
    branch: String,
) -> Result<CrDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    cr_create_inner(&mut vault, &title, &branch)
}

#[tauri::command]
fn cr_approve(
    state: tauri::State<'_, Mutex<SessionVault>>,
    cr_id: String,
    stage: u8,
) -> Result<CrDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    cr_approve_inner(&mut vault, &cr_id, stage)
}

#[tauri::command]
fn cr_merge_check(
    state: tauri::State<'_, Mutex<SessionVault>>,
    cr_id: String,
) -> Result<CrMergeCheckDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    cr_merge_check_inner(&mut vault, &cr_id)
}

#[tauri::command]
fn audit_verify(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<AuditReportDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    audit_verify_inner(&mut vault)
}

pub fn get_p2p_ticket_inner(vault: &mut SessionVault) -> Result<P2pTicketDto, ApiError> {
    let params = vault.argon_params.unwrap_or_default();
    let s = require_session(vault)?;
    let node = s
        .p2p_node
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
    seed_p2p_node(node, &s.repo, &s.passphrase, params);
    let ticket = node.ticket().map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(P2pTicketDto {
        node_id: node.alpha_id(),
        ticket,
    })
}

pub fn push_to_p2p_peer_inner(
    vault: &mut SessionVault,
    ticket: &str,
) -> Result<SyncResultDto, ApiError> {
    let clean_ticket = sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let s = require_session(vault)?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let branch_ref_id = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg("ALPHA-E-REFS-003: cannot push detached HEAD"));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let snap_id = sm
        .head(&branch_ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-REPO-001: branch has no snapshots to push"))?;
    let node = s
        .p2p_node
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
    let report = node
        .push_repo_to_ticket(&s.repo, &clean_ticket, branch_ref_id, meta.ref_class, snap_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let up_to_date = report.uploaded_chunks == 0 && report.receipts_verified == 0;
    Ok(SyncResultDto {
        action: "push".to_string(),
        seq: report.seq,
        applied_entries: if up_to_date { 0 } else { 1 },
        uploaded_chunks: report.uploaded_chunks,
        durability: durability_dto(&s.repo),
        summary: if up_to_date {
            format!("Already up to date (seq={}, P2P iroh)", report.seq)
        } else {
            format!("Pushed seq={} ({} chunks, P2P iroh)", report.seq, report.uploaded_chunks)
        },
    })
}

pub fn pull_from_p2p_peer_inner(
    vault: &mut SessionVault,
    ticket: &str,
) -> Result<SyncResultDto, ApiError> {
    let clean_ticket = sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let s = require_session(vault)?;
    let absorbed = absorb_pending_incoming(s)?;
    let prev_head = current_head_oid(&s.repo);
    let before_sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let node = s
        .p2p_node
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
    let report = node
        .pull_repo_from_ticket(&mut s.repo, &clean_ticket)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let total_applied = absorbed + report.applied_entries;
    if total_applied == 0 && before_sm.last_seq() == 0 {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-006: no matching snapshots found on peer (empty or repo ID mismatch)",
        ));
    }
    materialize_head_after_pull(&mut s.repo, &s.repo_path, prev_head)?;
    Ok(SyncResultDto {
        action: "pull".to_string(),
        seq: report.last_seq,
        applied_entries: total_applied,
        uploaded_chunks: 0,
        durability: durability_dto(&s.repo),
        summary: format!("Pulled {} entries (P2P iroh, seq={})", total_applied, report.last_seq),
    })
}

fn materialize_head_after_pull(
    repo: &mut LocalRepo,
    repo_path: &Path,
    prev_head: Option<ObjectId>,
) -> Result<(), ApiError> {
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let latest_pulled = sm
        .heads()
        .iter()
        .max_by_key(|(_, (seq, _))| *seq)
        .map(|(&rid, &(seq, oid))| (rid, seq, oid));
    let target_oid = match read_head(repo) {
        Ok(HeadTarget::Ref(id)) => match sm.head(&id) {
            Some((cur_seq, oid)) => {
                if let Some((latest_rid, latest_seq, latest_oid)) = latest_pulled {
                    if latest_rid != id && latest_seq > cur_seq {
                        adopt_pulled_ref(repo, latest_rid, latest_oid)?
                    } else {
                        Some(oid)
                    }
                } else {
                    Some(oid)
                }
            }
            None => adopt_pulled_head(repo, &sm)?,
        },
        Ok(HeadTarget::Detached(oid)) => Some(oid),
        Err(_) => adopt_pulled_head(repo, &sm)?,
    };
    if let Some(oid) = target_oid {
        let prev = prev_head
            .filter(|p| *p != oid)
            .or_else(|| {
                load_verified_snapshot(repo, &oid)
                    .ok()
                    .and_then(|s| s.body.parents.first().copied())
            });
        materialize_snapshot(repo, repo_path, prev, oid)?;
    }
    Ok(())
}

fn adopt_pulled_head(repo: &mut LocalRepo, sm: &RefLogStateMachine) -> Result<Option<ObjectId>, ApiError> {
    if let Some((&ref_id, &(_, oid))) = sm.heads().iter().max_by_key(|(_, (seq, _))| *seq) {
        adopt_pulled_ref(repo, ref_id, oid)
    } else {
        Ok(None)
    }
}

fn adopt_pulled_ref(
    repo: &mut LocalRepo,
    ref_id: RefId,
    oid: ObjectId,
) -> Result<Option<ObjectId>, ApiError> {
    if repo.get_ref_meta_ciphertext(&ref_id).is_err() {
        let ek = repo
            .active_epoch_keys()
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let meta = RefMeta {
            ref_id,
            name: "main".to_string(),
            ref_class: RefClass::Main,
            created_at_ms: OsClock.now_ms(),
        };
        let ct = seal_ref_meta(&mut OsRng, &ek.metadata_key, repo.project_id(), &meta)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        repo.put_ref_meta_ciphertext(ref_id, &ct)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
    }
    write_head_ref(repo, &ref_id)?;
    Ok(Some(oid))
}

pub fn join_repo_by_ticket_inner(
    vault: &mut SessionVault,
    ticket: &str,
    target_dir: &str,
    passphrase: &str,
) -> Result<RepoStatusDto, ApiError> {
    let own_sk = read_global_identity_key(vault, None).ok_or_else(|| {
        ApiError::from_msg(
            "ALPHA-E-NET-004: P2P identity required — create or import an identity first",
        )
    })?;
    let own_pk = ed25519_public_key(&SecretKey::from_bytes(own_sk));
    let clean_ticket = sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let decoded = decode_peer_target(&clean_ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    if decoded.node_id == own_pk {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-003: cannot join your own node identity",
        ));
    }

    let target = PathBuf::from(target_dir.trim());
    let newly_initialized = !target.join(REPO_DIR_NAME).exists();
    if newly_initialized {
        let probe = AlphaP2pNode::start_blocking(Some(own_sk), None)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let join_info = probe.query_peer_join_info(&clean_ticket);
        probe.shutdown();
        let (remote_pid, sealed_epoch0) = join_info.map_err(|e| ApiError::from_msg(e.to_string()))?;
        let (epoch0_override, salt_override) = match sealed_epoch0 {
            Some(bytes) => {
                let salt_opt = if bytes.len() >= 17 + KEYSTORE_SALT_LEN {
                    let mut salt = [0u8; KEYSTORE_SALT_LEN];
                    salt.copy_from_slice(&bytes[17..17 + KEYSTORE_SALT_LEN]);
                    Some(salt)
                } else {
                    None
                };
                let ks = UnlockedKeyStore::open_from_bytes(passphrase.as_bytes(), &bytes)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let epoch0 = ks
                    .get_epoch_secret(0)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                (Some(epoch0), salt_opt)
            }
            None => (None, None),
        };
        let _ = repo_init_with_project_id_and_epoch_inner(
            vault,
            target_dir.trim(),
            passphrase,
            1,
            true,
            Some(remote_pid),
            epoch0_override,
            salt_override,
        )?;
    } else {
        let _ = repo_unlock_inner(vault, target_dir.trim(), passphrase)?;
    }

    if let Err(err) = storage_add_inner(vault, "p2p-host", "p2p-peer", Some(&clean_ticket)) {
        if newly_initialized {
            vault.lock();
            let _ = fs::remove_dir_all(target.join(REPO_DIR_NAME));
        }
        return Err(err);
    }
    if let Err(err) = pull_from_p2p_peer_inner(vault, &clean_ticket) {
        if newly_initialized {
            vault.lock();
            let _ = fs::remove_dir_all(target.join(REPO_DIR_NAME));
        }
        return Err(err);
    }
    repo_status_inner(vault)
}

#[tauri::command]
fn get_identity_status(
    state: tauri::State<'_, Mutex<SessionVault>>,
) -> Result<IdentityStatusDto, ApiError> {
    let vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    get_identity_status_inner(&vault)
}

#[tauri::command]
fn create_or_import_identity(
    state: tauri::State<'_, Mutex<SessionVault>>,
    optional_key_hex: Option<String>,
) -> Result<IdentityCreatedDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    create_or_import_identity_inner(&mut vault, optional_key_hex.as_deref())
}

#[tauri::command]
fn export_identity_key(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<String, ApiError> {
    let vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    export_identity_key_inner(&vault)
}

#[tauri::command]
fn get_p2p_ticket(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<P2pTicketDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    get_p2p_ticket_inner(&mut vault)
}

#[tauri::command]
fn join_repo_by_ticket(
    state: tauri::State<'_, Mutex<SessionVault>>,
    ticket: String,
    target_dir: String,
    passphrase: String,
) -> Result<RepoStatusDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    join_repo_by_ticket_inner(&mut vault, &ticket, &target_dir, &passphrase)
}

#[tauri::command]
fn push_to_p2p_peer(
    state: tauri::State<'_, Mutex<SessionVault>>,
    ticket: String,
) -> Result<SyncResultDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    push_to_p2p_peer_inner(&mut vault, &ticket)
}

#[tauri::command]
fn pull_from_p2p_peer(
    state: tauri::State<'_, Mutex<SessionVault>>,
    ticket: String,
) -> Result<SyncResultDto, ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    pull_from_p2p_peer_inner(&mut vault, &ticket)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(Mutex::new(SessionVault::default()))
        .invoke_handler(tauri::generate_handler![
            repo_init,
            repo_unlock,
            repo_lock,
            repo_status,
            repo_snapshot,
            repo_log,
            repo_verify,
            repo_branch_list,
            repo_branch_create,
            repo_checkout,
            repo_merge,
            storage_list,
            storage_add,
            storage_verify,
            sync_push,
            sync_pull,
            sync_reconcile,
            inbox_pubkey,
            inbox_seal,
            inbox_open,
            grant_issue,
            grant_verify,
            grant_fetch_url,
            cr_list,
            cr_create,
            cr_approve,
            cr_merge_check,
            audit_verify,
            get_identity_status,
            create_or_import_identity,
            export_identity_key,
            get_p2p_ticket,
            join_repo_by_ticket,
            push_to_p2p_peer,
            pull_from_p2p_peer,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Alpha desktop application");
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn desktop_vault_vcs_sync_collab_and_gov_end_to_end() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_dir = tempfile::tempdir().expect("id_dir");
        let path_str = dir.path().to_string_lossy().to_string();
        let mut vault = SessionVault {
            session: None,
            argon_params: Some(Argon2idParams {
                m_cost_kib: 4096,
                t_cost: 1,
                p_cost: 1,
            }),
            identity_dir_override: Some(id_dir.path().to_path_buf()),
        };

        // 1. Init repo with single-copy risk accepted -> Amber exit code 9
        let status = repo_init_inner(&mut vault, &path_str, "desktop-pw-1", 2, true).expect("init");
        assert_eq!(status.durability.exit_code, 9);
        assert_eq!(status.active_branch, "main");

        // 2. Write file, see 'A' in status, commit snapshot, verify
        fs::write(dir.path().join("README.md"), b"# Alpha Desktop\n").expect("write");
        let st2 = repo_status_inner(&mut vault).expect("status");
        assert_eq!(st2.changes.len(), 1);
        assert_eq!(st2.changes[0].status, "A");

        let snap = repo_snapshot_inner(&mut vault, "first desktop snapshot").expect("snap");
        assert_eq!(snap.message, "first desktop snapshot");
        let log = repo_log_inner(&mut vault, 10).expect("log");
        assert_eq!(log.len(), 1);
        let vr = repo_verify_inner(&mut vault).expect("verify");
        assert!(vr.ok);

        // 3. Branch create + checkout
        let br = repo_branch_create_inner(&mut vault, "feat/ui").expect("branch");
        assert_eq!(br.name, "feat/ui");
        let st_br = repo_checkout_inner(&mut vault, "feat/ui").expect("checkout");
        assert_eq!(st_br.active_branch, "feat/ui");
        let _ = repo_checkout_inner(&mut vault, "main").expect("back to main");

        // 4. Add 2 storage replicas in distinct failure domains -> Amber (9) promotes to Healthy (0)
        let d1 = storage_add_inner(&mut vault, "node-east", "us-east-1", None).expect("add1");
        assert_eq!(d1.exit_code, 9);
        let d2 = storage_add_inner(&mut vault, "node-west", "eu-west-1", None).expect("add2");
        assert_eq!(d2.exit_code, 0);
        let push = sync_push_inner(&mut vault).expect("push");
        assert_eq!(push.seq, 1);
        assert_eq!(push.durability.exit_code, 0);
        let pull = sync_pull_inner(&mut vault).expect("pull");
        assert_eq!(pull.action, "pull");

        // 5. Encrypted Inbox & Guest Grants
        let pk = inbox_pubkey_inner(&mut vault).expect("pk");
        let sealed = inbox_seal_inner(&mut vault, &pk, "main", "hello ui", "patch body")
            .expect("seal");
        let opened = inbox_open_inner(&mut vault, &sealed).expect("open");
        assert_eq!(opened.message, "hello ui");

        let grant = grant_issue_inner(&mut vault, &pk, 3600, 2, None).expect("grant");
        let gv = grant_verify_inner(&mut vault, &grant.grant_cbor_hex, &pk).expect("verify grant");
        assert!(gv.valid);
        assert_eq!(gv.remaining_downloads, 1);

        // 6. Change Requests & Audit Chain
        let cr = cr_create_inner(&mut vault, "Ship Desktop", "main").expect("cr");
        assert!(cr_merge_check_inner(&mut vault, &cr.id).is_err());
        let approved = cr_approve_inner(&mut vault, &cr.id, 1).expect("approve");
        assert!(approved.ready_to_merge);
        let mc = cr_merge_check_inner(&mut vault, &cr.id).expect("merge check");
        assert!(mc.ready);
        let audit = audit_verify_inner(&mut vault).expect("audit");
        assert!(audit.verified);
        assert!(audit.record_count >= 2);

        // 7. Global P2P Identity, Ticket, Sanitization & Lock/Unlock
        assert!(!get_identity_status_inner(&vault).expect("id status").has_identity);
        let created = create_or_import_identity_inner(&mut vault, None).expect("create id");
        assert!(created.node_id.starts_with("alpha-id:"));
        assert_eq!(
            export_identity_key_inner(&vault).expect("export"),
            created.recovery_key_hex
        );
        let p2p = get_p2p_ticket_inner(&mut vault).expect("p2p ticket");
        assert!(p2p.node_id.starts_with("alpha-id:"));
        assert!(p2p.ticket.starts_with("alpha-iroh-v1:"));
        assert!(storage_add_inner(&mut vault, "bad", "dom", Some("bad](http://evil")).is_err());

        vault.lock();
        assert!(repo_status_inner(&mut vault).is_err());
        let unlocked = repo_unlock_inner(&mut vault, &path_str, "desktop-pw-1").expect("unlock");
        assert_eq!(unlocked.active_branch, "main");
    }

    #[test]
    fn unborn_repo_durability_is_pending_amber() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_dir = tempfile::tempdir().expect("id_dir");
        let mut vault = SessionVault {
            session: None,
            argon_params: Some(Argon2idParams {
                m_cost_kib: 4096,
                t_cost: 1,
                p_cost: 1,
            }),
            identity_dir_override: Some(id_dir.path().to_path_buf()),
        };
        let st = repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true)
            .expect("init");
        assert_eq!(st.head_short, "unborn");
        assert_eq!(st.durability.state, "SingleCopyAmber");
        assert_eq!(st.durability.label, "Pending · No Snapshots");
    }

    #[test]
    fn storage_add_rejects_self_and_duplicates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id_dir = tempfile::tempdir().expect("id_dir");
        let mut vault = SessionVault {
            session: None,
            argon_params: Some(Argon2idParams {
                m_cost_kib: 4096,
                t_cost: 1,
                p_cost: 1,
            }),
            identity_dir_override: Some(id_dir.path().to_path_buf()),
        };
        let created = create_or_import_identity_inner(&mut vault, None).expect("create id");
        let _ = repo_init_inner(&mut vault, &dir.path().to_string_lossy(), "pw", 1, true)
            .expect("init");

        // Adding self node ID must fail
        let self_err = storage_add_inner(&mut vault, "self", "local", Some(&created.node_id))
            .expect_err("self replica must be rejected");
        assert!(self_err.message.contains("own node identity"));

        // Adding a replica then duplicating by label or URL must fail
        let _ = storage_add_inner(
            &mut vault,
            "node-eu-1",
            "eu-west-1",
            Some("https://relay.example.com"),
        )
        .expect("first add");
        let dup_label = storage_add_inner(
            &mut vault,
            "node-eu-1",
            "us-east-1",
            Some("https://relay2.example.com"),
        )
        .expect_err("duplicate label must be rejected");
        assert!(dup_label.message.contains("duplicate storage replica"));
        let dup_url = storage_add_inner(
            &mut vault,
            "node-eu-2",
            "eu-west-2",
            Some("https://relay.example.com"),
        )
        .expect_err("duplicate url must be rejected");
        assert!(dup_url.message.contains("duplicate storage replica"));
    }

    #[test]
    fn join_fails_loudly_on_unreachable_peer() {
        let dead_dir = tempfile::tempdir().expect("dead");
        let dead_node =
            AlphaP2pNode::start_blocking(Some([0x55u8; 32]), Some(dead_dir.path().to_path_buf()))
                .expect("dead node");
        let dead_ticket = dead_node.ticket().expect("ticket");
        dead_node.shutdown();

        let target_dir = tempfile::tempdir().expect("target");
        let id_dir = tempfile::tempdir().expect("id_dir");
        let mut vault = SessionVault {
            session: None,
            argon_params: Some(Argon2idParams {
                m_cost_kib: 4096,
                t_cost: 1,
                p_cost: 1,
            }),
            identity_dir_override: Some(id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut vault, None).expect("create id");

        let err = join_repo_by_ticket_inner(
            &mut vault,
            &dead_ticket,
            &target_dir.path().to_string_lossy(),
            "pw",
        )
        .expect_err("unreachable peer must fail loudly");
        assert!(!err.message.is_empty());
        assert!(vault.session.is_none(), "must not unlock blank repo on failure");
        assert!(!target_dir.path().join(REPO_DIR_NAME).exists());
    }

    #[test]
    fn join_adopts_remote_project_id_and_materializes_files() {
        let argon = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let alice_dir = tempfile::tempdir().expect("alice");
        let alice_id_dir = tempfile::tempdir().expect("alice_id");
        let mut alice_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
        let alice_st = repo_init_inner(
            &mut alice_vault,
            &alice_dir.path().to_string_lossy(),
            "pw",
            1,
            true,
        )
        .expect("alice init");
        fs::write(alice_dir.path().join("hello.txt"), b"hello peer b\n").expect("write");
        let _snap = repo_snapshot_inner(&mut alice_vault, "initial").expect("snap");
        let alice_ticket = get_p2p_ticket_inner(&mut alice_vault)
            .expect("ticket")
            .ticket;

        // Also verify query_peer_project_id returns Alice's exact project_id
        let bob_id_dir = tempfile::tempdir().expect("bob_id");
        let mut bob_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
        };
        let bob_id = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");
        let bob_sk = hex_decode_32(&bob_id.recovery_key_hex).expect("bob sk");
        let probe = AlphaP2pNode::start_blocking(Some(bob_sk), None).expect("probe");
        let queried_pid = probe.query_peer_project_id(&alice_ticket).expect("query pid");
        probe.shutdown();
        assert_eq!(hex_encode(&queried_pid), alice_st.project_id_hex);

        // Push Alice's snapshot to a shared peer host, then have Bob join and materialize
        let host_dir = tempfile::tempdir().expect("host");
        let host_node =
            AlphaP2pNode::start_blocking(Some([0x66u8; 32]), Some(host_dir.path().to_path_buf()))
                .expect("host");
        let host_ticket = host_node.ticket().expect("host ticket");
        {
            let s = alice_vault.session.as_ref().expect("alice session");
            let sm =
                RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo).expect("sm");
            let head = match read_head(&s.repo).expect("head") {
                HeadTarget::Ref(id) => (id, sm.head(&id).expect("oid").1),
                _ => panic!("expected ref"),
            };
            let rt_node = s.p2p_node.as_ref().expect("alice node");
            let _ = rt_node
                .push_repo_to_ticket(&s.repo, &host_ticket, head.0, RefClass::Main, head.1)
                .expect("push to host");
        }

        // Seed Bob's folder via bundle (for shared epoch key) and join via host_ticket
        let bob_dir = tempfile::tempdir().expect("bob");
        {
            let s = alice_vault.session.as_mut().expect("alice session");
            let mut rng = OsRng;
            let bundle = s.repo.export_bundle(&mut rng).expect("bundle");
            let e0 = s.repo.keystore().get_epoch_secret(0).expect("e0");
            let id_keys = s.repo.keystore().get_identity_keys().expect("id");
            let _ = LocalRepo::import_bundle_into(
                bob_dir.path(),
                &mut rng,
                b"pw",
                argon,
                e0,
                id_keys,
                &bundle,
            )
            .expect("import");
        }
        let bob_st = join_repo_by_ticket_inner(
            &mut bob_vault,
            &host_ticket,
            &bob_dir.path().to_string_lossy(),
            "pw",
        )
        .expect("bob join");
        assert_eq!(bob_st.project_id_hex, alice_st.project_id_hex);
        assert_eq!(
            fs::read(bob_dir.path().join("hello.txt")).expect("materialized file"),
            b"hello peer b\n"
        );
        host_node.shutdown();
    }

    #[test]
    fn local_only_commit_serves_directly_to_peer_on_join() {
        let argon = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let alice_dir = tempfile::tempdir().expect("alice");
        let alice_id_dir = tempfile::tempdir().expect("alice_id");
        let mut alice_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
        let alice_st = repo_init_inner(
            &mut alice_vault,
            &alice_dir.path().to_string_lossy(),
            "pw",
            1,
            true,
        )
        .expect("alice init");

        // Commit locally with ZERO external storage replicas and NO prior push
        fs::write(alice_dir.path().join("direct.txt"), b"direct p2p commit\n").expect("write");
        let _snap = repo_snapshot_inner(&mut alice_vault, "local only").expect("snap");
        let alice_ticket = get_p2p_ticket_inner(&mut alice_vault)
            .expect("ticket")
            .ticket;

        let bob_dir = tempfile::tempdir().expect("bob");
        let bob_id_dir = tempfile::tempdir().expect("bob_id");
        let mut bob_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");

        // Wrong passphrase must fail loudly without creating .alpha/
        let bad_join = join_repo_by_ticket_inner(
            &mut bob_vault,
            &alice_ticket,
            &bob_dir.path().to_string_lossy(),
            "wrong-pw",
        );
        assert!(bad_join.is_err());
        assert!(!bob_dir.path().join(REPO_DIR_NAME).exists());

        // Matching passphrase joins empty folder, derives same EpochKeys, and materializes file
        let bob_st = join_repo_by_ticket_inner(
            &mut bob_vault,
            &alice_ticket,
            &bob_dir.path().to_string_lossy(),
            "pw",
        )
        .expect("bob join directly from alice local-only commit");
        assert_eq!(bob_st.project_id_hex, alice_st.project_id_hex);
        assert_eq!(
            fs::read(bob_dir.path().join("direct.txt")).expect("materialized file"),
            b"direct p2p commit\n"
        );

        // Verify KDF salt persisted in bob's keystore.bin matches alice's keystore.bin
        let ks_a = fs::read(alice_dir.path().join(REPO_DIR_NAME).join("keystore.bin")).expect("ks_a");
        let ks_b = fs::read(bob_dir.path().join(REPO_DIR_NAME).join("keystore.bin")).expect("ks_b");
        assert_eq!(&ks_a[17..17 + KEYSTORE_SALT_LEN], &ks_b[17..17 + KEYSTORE_SALT_LEN]);

        // Verify future unlocks of bob_dir with the same passphrase work
        bob_vault.lock();
        let reopened = repo_unlock_inner(&mut bob_vault, &bob_dir.path().to_string_lossy(), "pw")
            .expect("reopen bob");
        assert_eq!(reopened.project_id_hex, alice_st.project_id_hex);
    }

    #[test]
    fn bidirectional_p2p_sync_a_to_b_to_a() {
        let argon = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let alice_dir = tempfile::tempdir().expect("alice");
        let alice_id_dir = tempfile::tempdir().expect("alice_id");
        let mut alice_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(alice_id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut alice_vault, None).expect("alice id");
        let _ = repo_init_inner(
            &mut alice_vault,
            &alice_dir.path().to_string_lossy(),
            "pw",
            1,
            true,
        )
        .expect("alice init");

        // 1. Peer A commits hello.txt
        fs::write(alice_dir.path().join("hello.txt"), b"from A\n").expect("write1");
        let _ = repo_snapshot_inner(&mut alice_vault, "commit 1").expect("snap1");
        let alice_ticket = get_p2p_ticket_inner(&mut alice_vault)
            .expect("alice ticket")
            .ticket;

        // 2. Peer B joins & materializes hello.txt
        let bob_dir = tempfile::tempdir().expect("bob");
        let bob_id_dir = tempfile::tempdir().expect("bob_id");
        let mut bob_vault = SessionVault {
            session: None,
            argon_params: Some(argon),
            identity_dir_override: Some(bob_id_dir.path().to_path_buf()),
        };
        let _ = create_or_import_identity_inner(&mut bob_vault, None).expect("bob id");
        let _ = join_repo_by_ticket_inner(
            &mut bob_vault,
            &alice_ticket,
            &bob_dir.path().to_string_lossy(),
            "pw",
        )
        .expect("bob join");
        assert_eq!(
            fs::read(bob_dir.path().join("hello.txt")).expect("bob hello"),
            b"from A\n"
        );

        // 3. Clicking Push twice on Peer B with no new commit is idempotent (seq stays 1)
        let push_noop = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob noop push");
        assert_eq!(push_noop.seq, 1);
        assert_eq!(push_noop.applied_entries, 0);
        assert_eq!(push_noop.uploaded_chunks, 0);

        // 4. Peer B commits reply.txt & pushes to Peer A (seq=2), then pushes again (stays seq=2)
        fs::write(bob_dir.path().join("reply.txt"), b"from B\n").expect("write2");
        let _ = repo_snapshot_inner(&mut bob_vault, "commit 2").expect("snap2");
        let push_res = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob push");
        assert_eq!(push_res.seq, 2);
        let push_res2 = push_to_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob push 2");
        assert_eq!(push_res2.seq, 2);
        assert_eq!(push_res2.applied_entries, 0);
        let bob_status = repo_status_inner(&mut bob_vault).expect("bob status");
        let bob_ticket = get_p2p_ticket_inner(&mut bob_vault)
            .expect("bob ticket")
            .ticket;

        // 5. Peer A pulls from Peer B (absorbs seq=2, no ALPHA-E-REFS-005), matches Bob's head, & materializes reply.txt
        let pull_res = pull_from_p2p_peer_inner(&mut alice_vault, &bob_ticket).expect("alice pull");
        assert_eq!(pull_res.applied_entries, 1);
        assert_eq!(pull_res.seq, 2);
        let alice_status = repo_status_inner(&mut alice_vault).expect("alice status");
        assert_eq!(alice_status.head_hash, bob_status.head_hash);
        assert_eq!(
            fs::read(alice_dir.path().join("reply.txt")).expect("alice reply"),
            b"from B\n"
        );

        // 6. Peer B pulls back from Peer A with no ALPHA-E-REFS-005 and matching head/seq
        let bob_pull = pull_from_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob pull");
        assert_eq!(bob_pull.applied_entries, 0);
        assert_eq!(bob_pull.seq, 2);
        let bob_status_after = repo_status_inner(&mut bob_vault).expect("bob status after");
        assert_eq!(bob_status_after.head_hash, alice_status.head_hash);

        // 7. Peer A edits hello.txt, adds docs/notes.md, deletes reply.txt, commits & pushes -> Peer B pulls & deletes reply.txt
        fs::write(alice_dir.path().join("hello.txt"), b"updated from A\n").expect("update hello");
        fs::create_dir_all(alice_dir.path().join("docs")).expect("mkdir docs");
        fs::write(alice_dir.path().join("docs/notes.md"), b"# Notes\n").expect("write notes");
        fs::remove_file(alice_dir.path().join("reply.txt")).expect("delete reply");
        let _ = repo_snapshot_inner(&mut alice_vault, "edit + subfolder + delete").expect("snap3");
        let alice_push = push_to_p2p_peer_inner(&mut alice_vault, &bob_ticket).expect("alice push");
        assert_eq!(alice_push.seq, 3);

        let bob_pull2 = pull_from_p2p_peer_inner(&mut bob_vault, &alice_ticket).expect("bob pull 2");
        assert_eq!(bob_pull2.seq, 3);
        assert_eq!(
            fs::read(bob_dir.path().join("hello.txt")).expect("bob updated hello"),
            b"updated from A\n"
        );
        assert_eq!(
            fs::read(bob_dir.path().join("docs/notes.md")).expect("bob notes"),
            b"# Notes\n"
        );
        assert!(
            !bob_dir.path().join("reply.txt").exists(),
            "stale deleted file reply.txt must be removed on pull"
        );
    }
}
