#![forbid(unsafe_code)]

pub mod agents;
pub mod extensions;
pub mod runner;
pub mod terminal;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_authority::AuthorityGroup;
use alpha_collab::{
    ContributionPayload, EncryptedInboxMessage, GuestGrantTracker, issue_guest_grant,
    open_inbox_message, seal_inbox_message,
};
use alpha_crypto::{
    Argon2idParams, Clock, EpochSecret, Rng, SUITE_ID_V1, SecretKey, blake3_hash, ed25519_generate,
    ed25519_public_key, format_node_id, identity_from_seed, identity_seed_from_mnemonic,
    identity_to_mnemonic,
};
use alpha_format::{
    Approval, CheckResult, CheckStatus, GuestGrant, NodeCert, ObjectId, PrincipalKeys, Rank,
    RefClass, RefLogEntry, RefUpdate, SignedObject, encode_canonical,
};
use alpha_gov::{AuditChain, BranchPolicy, evaluate_cr_quorum};
use alpha_net::p2p::{
    AlphaP2pNode, AutoPullOutcome, decode_peer_target, encode_node_id, prepare_snapshot_manifest,
    sanitize_replica_input, sync_auto_pull,
};
use alpha_net::{
    HttpSyncTransport, InProcessSyncTransport, ReconcileOutcome, http_fetch_health,
    http_fetch_share, http_register_share, parse_remote_health, pull_from_network,
    push_snapshot_to_network, reconcile_heads,
};
use alpha_node::{InMemoryNodeStorage, NODE_CLASS_STORAGE, StorageNode};
use alpha_refs::{
    KeyStore, RefId, RefLogStateMachine, RefMeta, RefStore, create_named_ref, open_ref_meta,
    resolve_ref_by_name, seal_ref_meta,
};
use alpha_store::{
    DurabilityState, KEYSTORE_SALT_LEN, KeychainIdentityStore, LocalRepo, PersistedReplica,
    ProjectIndexEntry, ProjectIndexStore, REPO_DIR_NAME,
};
use alpha_vcs::{
    AlphaIgnore, CheckedOutEntry, ObjectStore, WorkspaceEntry, build_tree_from_workspace,
    checkout_snapshot, create_snapshot, load_verified_snapshot, merge_trees_three_way,
    traverse_snapshot_ancestors,
};
use serde::Serialize;
use tauri::{Emitter, Manager};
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
    pub my_role: String,
    pub can_commit_active_branch: bool,
    pub commit_block_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberDto {
    pub node_id: String,
    pub display_name: String,
    pub role: String,
    pub teams: Vec<String>,
    pub branch_scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamDto {
    pub name: String,
    pub lead_node_id: String,
    pub member_node_ids: Vec<String>,
    pub allowed_branch_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchRuleDto {
    pub pattern: String,
    pub required_role_to_push: String,
    pub min_approvals: u32,
    pub required_approver_roles: Vec<String>,
    pub allowed_teams: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDto {
    pub version: u64,
    pub my_node_id: String,
    pub my_role: String,
    pub members: Vec<MemberDto>,
    pub teams: Vec<TeamDto>,
    pub branch_rules: Vec<BranchRuleDto>,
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
    pub pending: bool,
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

struct SessionReadContext {
    repo_path: PathBuf,
    passphrase: Zeroizing<Vec<u8>>,
    identity_seed: Option<[u8; 32]>,
    storage_entries: Vec<StorageNodeEntry>,
    last_verified_ok: Option<bool>,
    last_verified_ms: Option<u64>,
}

fn extract_session_read_context(vault: &SessionVault) -> Result<SessionReadContext, ApiError> {
    let s = vault
        .session
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-AUTH-001: vault is locked"))?;
    let identity_seed = if LocalRepo::is_identity_wrapped(&s.repo_path) {
        read_global_identity_key(vault, Some(&s.repo_path))
    } else {
        None
    };
    Ok(SessionReadContext {
        repo_path: s.repo_path.clone(),
        passphrase: s.passphrase.clone(),
        identity_seed,
        storage_entries: s.storage_entries.clone(),
        last_verified_ok: s.last_verified_ok,
        last_verified_ms: s.last_verified_ms,
    })
}

fn open_repo_for_read_context(ctx: &SessionReadContext) -> Result<LocalRepo, ApiError> {
    let mut rng = OsRng;
    if LocalRepo::is_identity_wrapped(&ctx.repo_path) {
        let seed = ctx.identity_seed.ok_or_else(|| {
            ApiError::from_msg("ALPHA-E-AUTH-001: device identity unavailable for unlock")
        })?;
        let id = alpha_crypto::identity_from_seed(&seed);
        LocalRepo::open_with_identity(&ctx.repo_path, &mut rng, &id)
            .map_err(|e| ApiError::from_msg(e.to_string()))
    } else {
        LocalRepo::open(&ctx.repo_path, &mut rng, &ctx.passphrase)
            .map_err(|e| ApiError::from_msg(e.to_string()))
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

fn identity_store_for_vault(vault: &SessionVault) -> KeychainIdentityStore {
    match vault.identity_dir_override {
        Some(ref dir) => KeychainIdentityStore::with_fallback_dir(dir.clone()),
        None => KeychainIdentityStore::default_store(),
    }
}

fn scrub_legacy_key_file(path: &Path) {
    if path.exists() {
        let _ = fs::write(path, [0u8; 32]);
        let _ = fs::remove_file(path);
    }
}

fn read_global_identity_key(vault: &SessionVault, repo_path: Option<&Path>) -> Option<[u8; 32]> {
    let store = identity_store_for_vault(vault);
    let dir = global_alpha_dir(vault);
    if let Ok(Some(sk)) = store.load_seed() {
        scrub_legacy_key_file(&dir.join("identity.key"));
        return Some(*sk.expose_secret());
    }
    for legacy_path in [
        Some(dir.join("identity.key")),
        Some(dir.join("node_key.bin")),
        repo_path.map(|rp| rp.join(REPO_DIR_NAME).join("node_key.bin")),
    ]
    .into_iter()
    .flatten()
    {
        if let Ok(bytes) = fs::read(&legacy_path)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
            && save_global_identity_key(vault, &arr).is_ok()
            && store.load_seed().ok().flatten().is_some()
        {
            scrub_legacy_key_file(&legacy_path);
            return Some(arr);
        }
    }
    None
}

fn save_global_identity_key(vault: &SessionVault, sk: &[u8; 32]) -> Result<(), ApiError> {
    let store = identity_store_for_vault(vault);
    store
        .save_seed(sk)
        .map_err(|e| ApiError::from_msg(e.to_string()))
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
    save_global_identity_key(vault, &sk_bytes)?;
    let sk = SecretKey::from_bytes(sk_bytes);
    let pk = ed25519_public_key(&sk);
    if let Some(ref mut s) = vault.session
        && s.p2p_node.is_none()
    {
        s.p2p_node = AlphaP2pNode::start_blocking(Some(sk_bytes), Some(s.repo_path.clone())).ok();
    }
    Ok(IdentityCreatedDto {
        node_id: encode_node_id(&pk),
        recovery_key_hex: hex_encode(&sk_bytes),
    })
}

pub fn export_identity_key_inner(vault: &SessionVault) -> Result<String, ApiError> {
    export_identity_key_with_reauth_inner(vault, true, None)
}

pub fn export_identity_key_with_reauth_inner(
    vault: &SessionVault,
    confirm: bool,
    reauth_passphrase: Option<&str>,
) -> Result<String, ApiError> {
    if !confirm {
        return Err(ApiError::from_msg(
            "ALPHA-E-CRYPTO-004: explicit confirmation required to export identity key",
        ));
    }
    if let Some(ref s) = vault.session
        && !s.passphrase.is_empty()
    {
        let provided = reauth_passphrase.unwrap_or("").as_bytes();
        if !alpha_crypto::ct_eq_bytes(provided, &s.passphrase) {
            return Err(ApiError::from_msg(
                "ALPHA-E-CRYPTO-004: re-authentication passphrase required to export identity key",
            ));
        }
    }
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
    if !trimmed.len().is_multiple_of(2) {
        return Err(ApiError::from_msg(
            "ALPHA-E-FORMAT-001: odd-length hex string",
        ));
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
    durability_dto_with_entries(repo, &[])
}

fn durability_dto_for_session(s: &UnlockedSession) -> DurabilityDto {
    durability_dto_with_entries(&s.repo, &s.storage_entries)
}

fn durability_dto_with_entries(repo: &LocalRepo, entries: &[StorageNodeEntry]) -> DurabilityDto {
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
    let has_real_remote = entries.iter().any(|n| n.url.is_some());
    if entries.is_empty() {
        return DurabilityDto {
            state: "SingleCopyAmber".to_string(),
            exit_code: 9,
            r_min: d.r_min,
            eligible_replicas: 0,
            single_copy_risk_accepted: d.single_copy_risk_accepted,
            label: "Local Only · 0 servers".to_string(),
        };
    }
    if !has_real_remote {
        return DurabilityDto {
            state: "SingleCopyAmber".to_string(),
            exit_code: 9,
            r_min: d.r_min,
            eligible_replicas: 0,
            single_copy_risk_accepted: d.single_copy_risk_accepted,
            label: "Simulated · Unverified".to_string(),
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
            format!(
                "Replicated · {}/{} Domains",
                d.eligible_durable_replicas, d.r_min
            )
        }
        DurabilityState::SingleCopyAmber => "Single Copy · Risk Accepted".to_string(),
        _ => {
            format!(
                "At Risk · {}/{} Replicas",
                d.eligible_durable_replicas, d.r_min
            )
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
    fs::write(
        repo.alpha_dir().join("HEAD"),
        format!("ref:{}\n", hex_encode(ref_id)),
    )
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))
}

const FINDER_ICON_FILE: &str = "Icon\r";
const FOLDER_ICON_MARKER: &str = "folder_icon_applied";
const ALPHA_FOLDER_ICNS: &[u8] = include_bytes!("../icons/alpha-folder.icns");

fn is_always_ignored_name(name: &str) -> bool {
    name == REPO_DIR_NAME || name == ".DS_Store" || name == FINDER_ICON_FILE || name == ".git"
}

fn desktop_prefs_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(REPO_DIR_NAME).join("desktop_prefs.json"))
}

pub fn load_folder_icon_enabled() -> bool {
    let Some(path) = desktop_prefs_path() else {
        return true;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return true;
    };
    val.get("folderIconEnabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

fn save_folder_icon_enabled(enabled: bool) {
    let Some(path) = desktop_prefs_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut obj = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| {
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&raw).ok()
        })
        .unwrap_or_default();
    obj.insert(
        "folderIconEnabled".to_string(),
        serde_json::Value::Bool(enabled),
    );
    if let Ok(bytes) = serde_json::to_vec_pretty(&obj) {
        let _ = fs::write(path, bytes);
    }
}

pub fn ensure_git_exclude_icon(repo_path: &Path) {
    let git_dir = repo_path.join(".git");
    if !git_dir.is_dir() {
        return;
    }
    let info_dir = git_dir.join("info");
    if fs::create_dir_all(&info_dir).is_err() {
        return;
    }
    let exclude_path = info_dir.join("exclude");
    let existing = fs::read_to_string(&exclude_path).unwrap_or_default();
    if existing
        .lines()
        .any(|line| line.trim_end_matches('\r') == "Icon")
    {
        return;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str("Icon\r\n");
    let _ = fs::write(exclude_path, updated);
}

fn cached_folder_icns_path() -> Result<PathBuf, String> {
    let icns_path = std::env::temp_dir().join("alpha-repo-folder.icns");
    let needs_write = match fs::metadata(&icns_path) {
        Ok(m) => m.len() != ALPHA_FOLDER_ICNS.len() as u64,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&icns_path, ALPHA_FOLDER_ICNS).map_err(|e| e.to_string())?;
    }
    Ok(icns_path)
}

pub fn apply_repo_folder_icon_if_eligible(repo_path: &Path) {
    if !cfg!(target_os = "macos") || !load_folder_icon_enabled() {
        return;
    }
    let alpha_dir = repo_path.join(REPO_DIR_NAME);
    if !alpha_dir.is_dir() {
        return;
    }
    ensure_git_exclude_icon(repo_path);
    let marker = alpha_dir.join(FOLDER_ICON_MARKER);
    if !marker.exists() && alpha_macos::has_custom_folder_icon(repo_path) {
        // Respect user-set custom icon or folder symbol.
        return;
    }
    let Ok(icns_path) = cached_folder_icns_path() else {
        return;
    };
    if alpha_macos::set_folder_icon(repo_path, &icns_path).is_ok() {
        let _ = fs::write(marker, b"1");
    }
}

pub fn remove_repo_folder_icon_if_owned(repo_path: &Path) {
    if !cfg!(target_os = "macos") {
        return;
    }
    let marker = repo_path.join(REPO_DIR_NAME).join(FOLDER_ICON_MARKER);
    if !marker.exists() {
        return;
    }
    let _ = alpha_macos::clear_folder_icon(repo_path);
    let _ = fs::remove_file(marker);
}

fn schedule_folder_icon_on_main_thread(app: &tauri::AppHandle, repo_path: PathBuf) {
    if !cfg!(target_os = "macos") || !load_folder_icon_enabled() {
        return;
    }
    let _ = app.run_on_main_thread(move || {
        apply_repo_folder_icon_if_eligible(&repo_path);
    });
}

#[tauri::command]
async fn repo_set_folder_icon_enabled(
    app: tauri::AppHandle,
    enabled: bool,
    recent_paths: Option<Vec<String>>,
) -> Result<(), ApiError> {
    save_folder_icon_enabled(enabled);
    let mut targets: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(vault) = app.state::<Mutex<SessionVault>>().lock()
        && let Some(sess) = &vault.session
    {
        targets.insert(sess.repo_path.clone());
    }
    for p in recent_paths.unwrap_or_default() {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            targets.insert(PathBuf::from(trimmed));
        }
    }
    let _ = app.run_on_main_thread(move || {
        for target in targets {
            if !target.is_dir() {
                continue;
            }
            if enabled {
                apply_repo_folder_icon_if_eligible(&target);
            } else {
                remove_repo_folder_icon_if_owned(&target);
            }
        }
    });
    Ok(())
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
        if is_always_ignored_name(&name) {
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

fn safe_worktree_target(root: &Path, rel_path: &str) -> Result<PathBuf, ApiError> {
    let rel = validate_safe_rel_path(rel_path)?;
    let canon_root = fs::canonicalize(root)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: invalid path component",
            ));
        };
        cur.push(part);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(ApiError::from_msg(
                    "ALPHA-E-STORE-001: symlinked path component blocked",
                ));
            }
            let canon_cur = fs::canonicalize(&cur)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
            if !canon_cur.starts_with(&canon_root) {
                return Err(ApiError::from_msg(
                    "ALPHA-E-STORE-001: path escapes repository root",
                ));
            }
        }
    }
    Ok(canon_root.join(rel))
}

fn materialize_snapshot(
    repo: &LocalRepo,
    root: &Path,
    prev_snap: Option<ObjectId>,
    next_snap: ObjectId,
) -> Result<(), ApiError> {
    if prev_snap == Some(next_snap) {
        return Ok(());
    }
    let next_entries =
        checkout_snapshot(repo, &next_snap).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let prev_entries = match prev_snap {
        Some(prev) => {
            checkout_snapshot(repo, &prev).map_err(|e| ApiError::from_msg(e.to_string()))?
        }
        None => BTreeMap::new(),
    };
    let canon_root = fs::canonicalize(root)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;

    for old_path in prev_entries.keys() {
        if !next_entries.contains_key(old_path) {
            let target = safe_worktree_target(&canon_root, old_path)?;
            if target.exists() {
                let _ = fs::remove_file(&target);
                let mut dir = target.parent();
                while let Some(d) = dir {
                    if d == canon_root || d.file_name().is_some_and(|n| n == REPO_DIR_NAME) {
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

    for (rel, entry) in next_entries {
        if let CheckedOutEntry::File { data, .. } = entry {
            let next_bytes = data.expose_plaintext();
            let target = safe_worktree_target(&canon_root, &rel)?;
            let unchanged = target.exists()
                && matches!(
                    prev_entries.get(&rel),
                    Some(CheckedOutEntry::File { data: prev_data, .. }) if prev_data.expose_plaintext() == next_bytes
                );
            if unchanged {
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
            }
            fs::write(&target, next_bytes)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        }
    }
    Ok(())
}

fn build_status_dto(s: &UnlockedSession) -> Result<RepoStatusDto, ApiError> {
    build_status_dto_from_parts(
        &s.repo,
        &s.repo_path,
        &s.storage_entries,
        s.last_verified_ok,
        s.last_verified_ms,
    )
}

fn build_status_dto_from_parts(
    repo: &LocalRepo,
    repo_path: &Path,
    storage_entries: &[StorageNodeEntry],
    last_verified_ok: Option<bool>,
    last_verified_ms: Option<u64>,
) -> Result<RepoStatusDto, ApiError> {
    let ek = repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let (active_branch, head_oid) = match read_head(repo) {
        Ok(HeadTarget::Ref(ref_id)) => {
            let ct = repo
                .get_ref_meta_ciphertext(&ref_id)
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
            let meta = open_ref_meta(&ek.metadata_key, repo.project_id(), &ref_id, &ct)
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
            (meta.name.clone(), sm.head(&ref_id).map(|(_, oid)| oid))
        }
        Ok(HeadTarget::Detached(oid)) => ("detached".to_string(), Some(oid)),
        Err(_) => {
            if let Some((&ref_id, &(_, oid))) = sm.heads().iter().next() {
                let name = repo
                    .get_ref_meta_ciphertext(&ref_id)
                    .ok()
                    .and_then(|ct| {
                        open_ref_meta(&ek.metadata_key, repo.project_id(), &ref_id, &ct).ok()
                    })
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| "main".to_string());
                (name, Some(oid))
            } else {
                ("main".to_string(), None)
            }
        }
    };

    // Compute workspace changes against head tree
    let ws = scan_worktree(repo_path)?;
    let changes = compute_workspace_changes(repo, head_oid, &ws)?;

    let repo_name = repo_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alpha-repo".to_string());
    let head_hash = head_oid.map(|o| hex_encode(o.as_bytes()));
    let head_short = head_hash
        .as_ref()
        .map(|h| h[..12].to_string())
        .unwrap_or_else(|| "unborn".to_string());

    let (object_count, chunk_count) = repo.counters();
    let (my_role, can_commit_active_branch, commit_block_reason) = repo
        .keystore()
        .get_identity_keys()
        .ok()
        .and_then(|id| {
            let nid = hex_encode(&id.signing_public);
            alpha_store::load_or_init_policy(
                &repo.alpha_dir(),
                &nid,
                &id.signing_secret,
                unix_now_ms(),
            )
            .ok()
            .map(|p| {
                let role = p
                    .role_of(&nid)
                    .map(|r| r.as_str().to_string())
                    .unwrap_or_else(|| "Reader".to_string());
                let allowed = p.can_push(&nid, &active_branch);
                let reason = if allowed {
                    None
                } else {
                    Some(format!(
                        "Your role ({role}) cannot commit to branch '{active_branch}'. You can still edit and save files locally; sync will not overwrite your uncommitted edits."
                    ))
                };
                (role, allowed, reason)
            })
        })
        .unwrap_or_else(|| ("Owner".to_string(), true, None));

    Ok(RepoStatusDto {
        unlocked: true,
        repo_path: repo_path.to_string_lossy().into_owned(),
        repo_name,
        project_id_hex: hex_encode(repo.project_id()),
        active_branch,
        head_hash,
        head_short,
        durability: durability_dto_with_entries(repo, storage_entries),
        changes,
        object_count,
        chunk_count,
        last_verified_ok,
        last_verified_ms,
        my_role,
        can_commit_active_branch,
        commit_block_reason,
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
                        if let WorkspaceEntry::File { data: cur, .. } = entry
                            && cur != data.expose_plaintext()
                        {
                            changes.push(FileChangeDto {
                                path: path.clone(),
                                status: "M".to_string(),
                            });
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
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    authority.set_trusted_authors(vec![id_keys.signing_public]);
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
    _passphrase: &[u8],
    _params: Argon2idParams,
) {
    let _ = node.seed_from_repo(repo);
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
        None if passphrase.is_empty() => {
            if let Some(sk_bytes) = read_global_identity_key(vault, None) {
                let recipient = alpha_crypto::identity_from_seed(&sk_bytes);
                LocalRepo::init_with_identity(
                    &root,
                    &mut rng,
                    &recipient,
                    r_min,
                    accept_single_copy,
                )
            } else {
                LocalRepo::init(&root, &mut rng, &pw, params, r_min, accept_single_copy)
            }
        }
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
    register_project_in_index(
        vault,
        &repo,
        &root,
        if explicit_project_id.is_some() {
            "peer"
        } else {
            "owner"
        },
    );
    let storage_entries = load_persisted_storage_entries(&repo);
    let session = UnlockedSession {
        repo_path: root,
        passphrase: pw,
        repo,
        last_verified_ok: None,
        last_verified_ms: None,
        storage_entries,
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
    let repo = if LocalRepo::is_identity_wrapped(&root) {
        let sk_bytes = read_global_identity_key(vault, Some(&root)).ok_or_else(|| {
            ApiError::from_msg("ALPHA-E-STORE-006: persistent identity required to unlock")
        })?;
        let id = alpha_crypto::identity_from_seed(&sk_bytes);
        LocalRepo::open_with_identity(&root, &mut rng, &id)
    } else {
        LocalRepo::open(&root, &mut rng, &pw)
    }
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let p2p_node = start_p2p_if_identity(vault, &root);
    if let Some(ref node) = p2p_node {
        let params = vault.argon_params.unwrap_or_default();
        seed_p2p_node(node, &repo, &pw, params);
    }
    register_project_in_index(vault, &repo, &root, "owner");
    let storage_entries = load_persisted_storage_entries(&repo);
    let session = UnlockedSession {
        repo_path: root,
        passphrase: pw,
        repo,
        last_verified_ok: None,
        last_verified_ms: None,
        storage_entries,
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

fn replica_keys_path(alpha_dir: &Path) -> PathBuf {
    alpha_dir.join("replica_keys.cbor")
}

fn load_replica_key_map(alpha_dir: &Path) -> BTreeMap<String, [u8; 32]> {
    let Ok(bytes) = fs::read(replica_keys_path(alpha_dir)) else {
        return BTreeMap::new();
    };
    let Ok(alpha_format::CborValue::Map(entries)) = alpha_format::decode_canonical(&bytes) else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        if let (alpha_format::CborValue::Text(label), alpha_format::CborValue::Bytes(sec)) = (k, v)
            && let Ok(arr) = <[u8; 32]>::try_from(sec)
        {
            map.insert(label, arr);
        }
    }
    map
}

fn save_replica_key_map(
    alpha_dir: &Path,
    map: &BTreeMap<String, [u8; 32]>,
) -> Result<(), ApiError> {
    let entries = map
        .iter()
        .map(|(k, v)| {
            (
                alpha_format::CborValue::Text(k.clone()),
                alpha_format::CborValue::Bytes(v.to_vec()),
            )
        })
        .collect();
    let bytes = encode_canonical(&alpha_format::CborValue::Map(entries))
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let target = replica_keys_path(alpha_dir);
    let tmp = alpha_dir.join("replica_keys.cbor.tmp");
    fs::write(&tmp, bytes).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    fs::rename(&tmp, &target).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    Ok(())
}

fn load_persisted_storage_entries(repo: &LocalRepo) -> Vec<StorageNodeEntry> {
    let alpha_dir = repo.alpha_dir();
    let mut key_map = load_replica_key_map(&alpha_dir);
    let mut dirty = false;
    let out = repo
        .load_replicas()
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let secret = *key_map.entry(r.label.clone()).or_insert_with(|| {
                dirty = true;
                let mut s = [0u8; 32];
                OsRng.fill(&mut s);
                s
            });
            let sk = SecretKey::from_bytes(secret);
            let node_pk = ed25519_public_key(&sk);
            StorageNodeEntry {
                label: r.label,
                failure_domain: r.failure_domain,
                secret,
                node_pk,
                url: r.url,
            }
        })
        .collect();
    if dirty {
        let _ = save_replica_key_map(&alpha_dir, &key_map);
    }
    out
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
    let has_pending = s
        .p2p_node
        .as_ref()
        .is_some_and(|n| n.has_pending_incoming());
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
            return Err(ApiError::from_msg(
                "ALPHA-E-REFS-003: detached HEAD cannot snapshot",
            ));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let nid = hex_encode(&id_keys.signing_public);
    let policy = alpha_store::load_or_init_policy(
        &s.repo.alpha_dir(),
        &nid,
        &id_keys.signing_secret,
        now_ms,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if !policy.can_push(&nid, &meta.name) {
        let role = policy
            .role_of(&nid)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|| "Reader".to_string());
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-AUTH-003: permission denied — role '{role}' cannot commit to branch '{}'",
            meta.name
        )));
    }
    let is_owner = policy.role_of(&nid) == Some(alpha_store::Role::Owner);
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

    let (manifest_chunk_ids, manifest_ptr_ct) =
        prepare_snapshot_manifest(&mut s.repo, &ek, snap_id)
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
        epoch: s.repo.current_epoch().unwrap_or(0),
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor()).map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .append_reflog_bytes(next_seq, &raw)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    s.repo
        .pin_root(snap_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(ref node) = s.p2p_node {
        let _ = node.seed_from_repo(&s.repo);
    }

    s.audit_chain
        .append(&id_keys.signing_secret, "snapshot.commit", snap_id, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;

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
        pending: !is_owner,
    })
}

pub fn repo_log_inner(
    vault: &mut SessionVault,
    limit: usize,
) -> Result<Vec<SnapshotDto>, ApiError> {
    let s = require_session(vault)?;
    absorb_pending_incoming(s)?;
    repo_log_from_repo(&s.repo, limit)
}

fn repo_log_from_repo(repo: &LocalRepo, limit: usize) -> Result<Vec<SnapshotDto>, ApiError> {
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let head = match read_head(repo)? {
        HeadTarget::Ref(id) => sm.head(&id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => Some(oid),
    };
    let Some(head_oid) = head else {
        return Ok(Vec::new());
    };
    let policy = repo.keystore().get_identity_keys().ok().and_then(|id| {
        let nid = hex_encode(&id.signing_public);
        alpha_store::load_or_init_policy(&repo.alpha_dir(), &nid, &id.signing_secret, unix_now_ms())
            .ok()
    });
    let ids = traverse_snapshot_ancestors(repo, &head_oid)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut out = Vec::new();
    for oid in ids.into_iter().take(limit.max(1)) {
        let snap =
            load_verified_snapshot(repo, &oid).map_err(|e| ApiError::from_msg(e.to_string()))?;
        let full = hex_encode(oid.as_bytes());
        let author_nid = hex_encode(&snap.body.author.identity_pubkey);
        let pending = policy
            .as_ref()
            .is_some_and(|p| p.role_of(&author_nid) != Some(alpha_store::Role::Owner));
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
            author_short: author_nid[..12].to_string(),
            pending,
        });
    }
    Ok(out)
}

fn repo_verify_from_repo<F>(
    repo: &LocalRepo,
    mut on_progress: F,
) -> Result<VerifyReportDto, ApiError>
where
    F: FnMut(u8),
{
    let now_ms = OsClock.now_ms();
    on_progress(10);
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut to_verify = BTreeSet::new();
    for (_, oid) in sm.heads().values() {
        for anc in
            traverse_snapshot_ancestors(repo, oid).map_err(|e| ApiError::from_msg(e.to_string()))?
        {
            to_verify.insert(anc);
        }
    }
    let total = to_verify.len().max(1);
    let mut verified_count = 0usize;
    for anc in &to_verify {
        let _ = load_verified_snapshot(repo, anc).map_err(|e| ApiError::from_msg(e.to_string()))?;
        let _ = checkout_snapshot(repo, anc).map_err(|e| ApiError::from_msg(e.to_string()))?;
        verified_count += 1;
        let pct = 15 + ((verified_count * 80) / total) as u8;
        on_progress(pct.min(95));
    }
    let reflog_entries = repo
        .list_reflog_bytes()
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .len();
    on_progress(100);
    Ok(VerifyReportDto {
        ok: true,
        snapshots_verified: verified_count,
        reflog_entries,
        timestamp_ms: now_ms,
    })
}

pub fn repo_verify_inner(vault: &mut SessionVault) -> Result<VerifyReportDto, ApiError> {
    let s = require_session(vault)?;
    let report = repo_verify_from_repo(&s.repo, |_| {})?;
    s.last_verified_ok = Some(true);
    s.last_verified_ms = Some(report.timestamp_ms);
    Ok(report)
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
        epoch: s.repo.current_epoch().unwrap_or(0),
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor()).map_err(|e| ApiError::from_msg(e.to_string()))?;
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
    if let Some(next_oid) = sm.head(&meta.ref_id).map(|(_, oid)| oid)
        && Some(next_oid) != cur_head
    {
        materialize_snapshot(&s.repo, &s.repo_path, cur_head, next_oid)?;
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
            return Err(ApiError::from_msg(
                "ALPHA-E-REFS-003: cannot merge onto detached HEAD",
            ));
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
    let theirs_meta = resolve_ref_by_name(
        &s.repo,
        &ek.metadata_key,
        s.repo.project_id(),
        source_branch,
    )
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
        epoch: s.repo.current_epoch().unwrap_or(0),
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    sm.apply_signed_entry(&signed, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let raw = encode_canonical(&signed.to_cbor()).map_err(|e| ApiError::from_msg(e.to_string()))?;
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
                status: if n.url.is_some() {
                    "Remote".to_string()
                } else {
                    "Online".to_string()
                },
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
    if let Some(ref u) = clean_url
        && (u.starts_with("alpha-id:") || u.starts_with("alpha-iroh-v1:"))
    {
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
    let trimmed_id = node_id.trim();
    let trimmed_domain = failure_domain.trim();
    if trimmed_id.is_empty() || trimmed_domain.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-002: node_id and failure_domain must be non-empty",
        ));
    }
    let s = require_session(vault)?;
    if let (Some(pk), Some(node)) = (peer_pk, s.p2p_node.as_ref())
        && node.node_id() == pk
    {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-003: cannot add your own node identity as a storage replica",
        ));
    }
    let mut secret = [0u8; 32];
    OsRng.fill(&mut secret);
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
    let alpha_dir = s.repo.alpha_dir();
    let mut key_map = load_replica_key_map(&alpha_dir);
    key_map.insert(trimmed_id.to_string(), secret);
    save_replica_key_map(&alpha_dir, &key_map)?;
    s.storage_entries.push(StorageNodeEntry {
        label: trimmed_id.to_string(),
        failure_domain: trimmed_domain.to_string(),
        secret,
        node_pk,
        url: clean_url,
    });
    s.cluster = None;
    let persisted: Vec<PersistedReplica> = s
        .storage_entries
        .iter()
        .map(|n| PersistedReplica {
            label: n.label.clone(),
            failure_domain: n.failure_domain.clone(),
            url: n.url.clone(),
        })
        .collect();
    s.repo
        .persist_replicas(&persisted)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut dto = durability_dto(&s.repo);
    if !s.storage_entries.is_empty() && s.storage_entries.iter().all(|n| n.url.is_none()) {
        dto.label = "Simulated · Unverified".to_string();
    }
    Ok(dto)
}

pub fn storage_verify_inner(vault: &mut SessionVault) -> Result<DurabilityDto, ApiError> {
    let s = require_session(vault)?;
    let persisted: Vec<PersistedReplica> = s
        .storage_entries
        .iter()
        .map(|n| PersistedReplica {
            label: n.label.clone(),
            failure_domain: n.failure_domain.clone(),
            url: n.url.clone(),
        })
        .collect();
    s.repo
        .persist_replicas(&persisted)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut dto = durability_dto(&s.repo);
    if !s.storage_entries.is_empty() && s.storage_entries.iter().all(|n| n.url.is_none()) {
        dto.label = "Simulated · Unverified".to_string();
        s.last_verified_ok = Some(false);
        s.last_verified_ms = Some(unix_now_ms());
    } else if !s.storage_entries.is_empty() {
        s.last_verified_ok = Some(dto.eligible_replicas > 0);
        s.last_verified_ms = Some(unix_now_ms());
    }
    Ok(dto)
}

pub fn sync_push_inner(vault: &mut SessionVault) -> Result<SyncResultDto, ApiError> {
    let s = require_session(vault)?;
    if s.storage_entries.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-008: add at least one storage replica before pushing",
        ));
    }
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let branch_ref_id = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg(
                "ALPHA-E-REFS-003: cannot push detached HEAD",
            ));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let now_ms = OsClock.now_ms();
    let nid = hex_encode(&id_keys.signing_public);
    let policy = alpha_store::load_or_init_policy(
        &s.repo.alpha_dir(),
        &nid,
        &id_keys.signing_secret,
        now_ms,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if !policy.can_push(&nid, &meta.name) {
        let role = policy
            .role_of(&nid)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|| "Reader".to_string());
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-AUTH-003: permission denied — role '{role}' cannot push to branch '{}'",
            meta.name
        )));
    }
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
        if !up_to_date {
            let _ = node.notify_peer_ref_updated(&ticket, *s.repo.project_id());
        }
        return Ok(SyncResultDto {
            action: "push".to_string(),
            seq: report.seq,
            applied_entries: if up_to_date { 0 } else { 1 },
            uploaded_chunks: report.uploaded_chunks,
            durability: dur,
            summary: if up_to_date {
                format!("Already up to date (seq={}, P2P iroh)", report.seq)
            } else {
                format!(
                    "Pushed seq={} ({} chunks, P2P iroh)",
                    report.seq, report.uploaded_chunks
                )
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
            summary: format!(
                "Pushed seq={} ({} chunks, remote HTTP)",
                report.seq, report.uploaded_chunks
            ),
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
        summary: format!(
            "Pushed seq={} ({} chunks)",
            report.seq, report.uploaded_chunks
        ),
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
            summary: format!(
                "Pulled {} entries (P2P iroh, seq={})",
                total_applied, report.last_seq
            ),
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
            summary: format!(
                "Pulled {} entries (remote HTTP, seq={})",
                report.applied_entries, report.last_seq
            ),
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
        summary: format!(
            "Pulled {} entries (seq={})",
            report.applied_entries, report.last_seq
        ),
    })
}

pub fn sync_reconcile_inner(vault: &mut SessionVault) -> Result<SyncResultDto, ApiError> {
    let s = require_session(vault)?;
    let branch_ref = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg(
                "ALPHA-E-REFS-003: cannot reconcile detached HEAD",
            ));
        }
    };
    let sm = RefLogStateMachine::replay_signed_store(*s.repo.project_id(), &s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let local_snap = sm.head(&branch_ref).map(|(_, oid)| oid);
    if let Some(ls) = local_snap {
        let outcome =
            reconcile_heads(&mut s.repo, ls, ls).map_err(|e| ApiError::from_msg(e.to_string()))?;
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
            durability: durability_dto_for_session(s),
            summary: format!("Reconcile: {desc}"),
        });
    }
    Ok(SyncResultDto {
        action: "reconcile".to_string(),
        seq: 0,
        applied_entries: 0,
        uploaded_chunks: 0,
        durability: durability_dto_for_session(s),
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
    let bytes =
        encode_canonical(&grant.to_cbor()).map_err(|e| ApiError::from_msg(e.to_string()))?;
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
        return Err(ApiError::from_msg(
            "ALPHA-E-GOV-002: CR title cannot be empty",
        ));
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
    s.audit_chain
        .append(&id_keys.signing_secret, "cr.approved", snap_id, now_ms)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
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
    let mut required_approvals = 1u32;
    let mut min_rank = Rank::Maintainer;
    if let Ok(Some(pm)) = alpha_store::load_policy(&s.repo.alpha_dir()) {
        for rule in &pm.branch_rules {
            if alpha_store::glob_match(&rule.pattern, &cr.branch) {
                required_approvals = required_approvals.max(rule.min_approvals);
                if rule
                    .required_approver_roles
                    .contains(&alpha_store::Role::Owner)
                    && !rule
                        .required_approver_roles
                        .contains(&alpha_store::Role::Lead)
                {
                    min_rank = Rank::Founder;
                }
            }
        }
    }
    let policy = BranchPolicy {
        target_ref_id: meta.ref_id,
        required_approvals: required_approvals as usize,
        min_rank,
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
async fn repo_init(
    app: tauri::AppHandle,
    path: String,
    passphrase: String,
    r_min: u8,
    accept_single_copy: bool,
) -> Result<RepoStatusDto, ApiError> {
    let app_for_icon = app.clone();
    let dto = tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_init_inner(&mut vault, &path, &passphrase, r_min, accept_single_copy)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))??;
    schedule_folder_icon_on_main_thread(&app_for_icon, PathBuf::from(&dto.repo_path));
    app_for_icon
        .state::<agents::RepoWatcherState>()
        .watch(&app_for_icon, Path::new(&dto.repo_path));
    Ok(dto)
}

pub fn repo_unlock_with_auth<F>(
    vault: &mut SessionVault,
    path: &str,
    passphrase: &str,
    require_device_auth: bool,
    auth_fn: F,
) -> Result<RepoStatusDto, ApiError>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    if require_device_auth {
        auth_fn("Unlock Alpha encrypted repository")
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-AUTH-002: {e}")))?;
    }
    repo_unlock_inner(vault, path, passphrase)
}

#[tauri::command]
async fn repo_unlock(
    app: tauri::AppHandle,
    path: String,
    passphrase: String,
    use_touch_id: Option<bool>,
) -> Result<RepoStatusDto, ApiError> {
    let app_bg = app.clone();
    let trimmed_path = path.trim().to_string();
    let req_touch_id = use_touch_id.unwrap_or(true);
    let dto = tauri::async_runtime::spawn_blocking(move || {
        let needs_touch_id = req_touch_id
            && LocalRepo::is_identity_wrapped(&PathBuf::from(&trimmed_path))
            && alpha_macos::auth_status().device_auth_available;
        if needs_touch_id {
            alpha_macos::authenticate_user("Unlock Alpha encrypted repository")
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-AUTH-002: {e}")))?;
        }
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_unlock_inner(&mut vault, &path, &passphrase)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))??;
    schedule_folder_icon_on_main_thread(&app_bg, PathBuf::from(&dto.repo_path));
    app_bg
        .state::<agents::RepoWatcherState>()
        .watch(&app_bg, Path::new(&dto.repo_path));

    tauri::async_runtime::spawn_blocking(move || {
        let has_replicas = {
            let st = app_bg.state::<Mutex<SessionVault>>();
            let Ok(vault) = st.lock() else { return };
            vault
                .session
                .as_ref()
                .is_some_and(|s| s.storage_entries.iter().any(|n| n.url.is_some()))
        };
        if !has_replicas {
            let _ = app_bg.emit(
                "alpha://sync-status",
                SyncStatusEvent {
                    state: "synced".to_string(),
                    phase: "synced".to_string(),
                    progress_pct: 100,
                    last_synced_at: Some(unix_now_ms()),
                    behind_count: 0,
                    updated: false,
                    error: None,
                },
            );
            return;
        }
        let _ = app_bg.emit(
            "alpha://sync-status",
            SyncStatusEvent {
                state: "pulling".to_string(),
                phase: "pulling".to_string(),
                progress_pct: 20,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: None,
            },
        );
        let ev = run_auto_pull_lock_free(&app_bg);
        if ev.state == "update_available" {
            let _ = app_bg.emit("alpha://update-available", ev.clone());
        }
        let _ = app_bg.emit("alpha://sync-status", ev);
    });
    Ok(dto)
}

#[tauri::command]
fn repo_lock(
    app: tauri::AppHandle,
    state: tauri::State<'_, Mutex<SessionVault>>,
) -> Result<(), ApiError> {
    let mgr = app.state::<terminal::TerminalManager>();
    let _ = mgr.close_all();
    let _ = app.state::<runner::RunnerManager>().cancel_all();
    app.state::<agents::RepoWatcherState>().stop();
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    vault.lock();
    Ok(())
}

#[tauri::command]
async fn repo_status(app: tauri::AppHandle) -> Result<RepoStatusDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = {
            let state = app.state::<Mutex<SessionVault>>();
            let mut vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            let s = require_session(&mut vault)?;
            if s.p2p_node
                .as_ref()
                .is_some_and(|n| n.has_pending_incoming())
            {
                absorb_pending_incoming(s)?;
            }
            extract_session_read_context(&vault)?
        };
        let repo = open_repo_for_read_context(&ctx)?;
        build_status_dto_from_parts(
            &repo,
            &ctx.repo_path,
            &ctx.storage_entries,
            ctx.last_verified_ok,
            ctx.last_verified_ms,
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_snapshot(app: tauri::AppHandle, message: String) -> Result<SnapshotDto, ApiError> {
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let emit_commit_progress = |state_str: &str, pct: u8| {
            let _ = app_for_task.emit(
                "alpha://sync-status",
                SyncStatusEvent {
                    state: state_str.to_string(),
                    phase: state_str.to_string(),
                    progress_pct: pct,
                    last_synced_at: if state_str == "synced" {
                        Some(OsClock.now_ms())
                    } else {
                        None
                    },
                    behind_count: 0,
                    updated: false,
                    error: None,
                },
            );
        };

        emit_commit_progress("committing", 15);
        // 1. Brief lock: clone only the lightweight path/passphrase/identity metadata needed to open a worker handle.
        let (repo_path, passphrase, identity_seed_opt) = {
            let state = app_for_task.state::<Mutex<SessionVault>>();
            let mut vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            let (repo_path, passphrase) = {
                let s = require_session(&mut vault)?;
                (s.repo_path.clone(), s.passphrase.clone())
            };
            let seed_opt = if LocalRepo::is_identity_wrapped(&repo_path) {
                read_global_identity_key(&vault, Some(&repo_path))
            } else {
                None
            };
            (repo_path, passphrase, seed_opt)
        };

        // 2. Lock-free heavy I/O, chunking, AEAD encryption, and DAG sealing.
        let res =
            (|| -> Result<(SnapshotDto, ObjectId, alpha_crypto::IdentityKeys, u64), ApiError> {
                let mut rng = OsRng;
                let mut repo = if let Some(sk_bytes) = identity_seed_opt {
                    let id = alpha_crypto::identity_from_seed(&sk_bytes);
                    LocalRepo::open_with_identity(&repo_path, &mut rng, &id)
                } else {
                    LocalRepo::open(&repo_path, &mut rng, &passphrase)
                }
                .map_err(|e| ApiError::from_msg(e.to_string()))?;

                let now_ms = OsClock.now_ms();
                let ek = repo
                    .active_epoch_keys()
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let id_keys = repo
                    .keystore()
                    .get_identity_keys()
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let principal = PrincipalKeys {
                    identity_pubkey: id_keys.signing_public,
                    device_pubkey: id_keys.agreement_public,
                };
                let head = read_head(&repo)?;
                let branch_ref_id = match head {
                    HeadTarget::Ref(id) => id,
                    HeadTarget::Detached(_) => {
                        return Err(ApiError::from_msg(
                            "ALPHA-E-REFS-003: detached HEAD cannot snapshot",
                        ));
                    }
                };
                let ct = repo
                    .get_ref_meta_ciphertext(&branch_ref_id)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let meta = open_ref_meta(&ek.metadata_key, repo.project_id(), &branch_ref_id, &ct)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let nid = hex_encode(&id_keys.signing_public);
                let policy = alpha_store::load_or_init_policy(
                    &repo.alpha_dir(),
                    &nid,
                    &id_keys.signing_secret,
                    now_ms,
                )
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
                if !policy.can_push(&nid, &meta.name) {
                    let role = policy
                        .role_of(&nid)
                        .map(|r| r.as_str().to_string())
                        .unwrap_or_else(|| "Reader".to_string());
                    return Err(ApiError::from_msg(format!(
                        "ALPHA-E-AUTH-003: permission denied — role '{role}' cannot commit to branch '{}'",
                        meta.name
                    )));
                }
                let is_owner = policy.role_of(&nid) == Some(alpha_store::Role::Owner);
                let mut sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let parent_opt = sm.head(&branch_ref_id).map(|(_, oid)| oid);
                let parents = parent_opt.into_iter().collect::<Vec<_>>();
                let ws = scan_worktree(&repo_path)?;
                emit_commit_progress("committing", 45);
                let tree_id =
                    build_tree_from_workspace(&mut repo, &ek, &AlphaIgnore::default(), &ws)
                        .map_err(|e| ApiError::from_msg(e.to_string()))?;
                emit_commit_progress("committing", 75);
                let (snap_id, _) = create_snapshot(
                    &mut repo,
                    &FixedClock(now_ms),
                    &id_keys.signing_secret,
                    principal,
                    principal,
                    tree_id,
                    parents.clone(),
                    message.clone(),
                    None,
                )
                .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let (manifest_chunk_ids, manifest_ptr_ct) =
                    prepare_snapshot_manifest(&mut repo, &ek, snap_id)
                        .map_err(|e| ApiError::from_msg(e.to_string()))?;

                let next_seq = sm.last_seq() + 1;
                let entry = RefLogEntry {
                    project_id: *repo.project_id(),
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
                    epoch: repo.current_epoch().unwrap_or(0),
                    ancestry_attestation: None,
                };
                let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                sm.apply_signed_entry(&signed, now_ms)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                let raw = encode_canonical(&signed.to_cbor())
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                repo.append_reflog_bytes(next_seq, &raw)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                repo.pin_root(snap_id)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
                emit_commit_progress("committing", 95);

                let full_id = hex_encode(snap_id.as_bytes());
                let dto = SnapshotDto {
                    short_id: full_id[..12].to_string(),
                    id: full_id,
                    message,
                    timestamp_ms: now_ms,
                    parents: parents
                        .iter()
                        .map(|p| hex_encode(p.as_bytes())[..12].to_string())
                        .collect(),
                    author_short: hex_encode(&id_keys.signing_public)[..12].to_string(),
                    pending: !is_owner,
                };
                Ok((dto, snap_id, id_keys, now_ms))
            })();

        let (dto, snap_id, id_keys, now_ms) = match res {
            Ok(v) => v,
            Err(e) => {
                emit_commit_progress("synced", 100);
                return Err(e);
            }
        };

        // 3. Brief re-lock: sync P2P seed & audit chain.
        {
            let state = app_for_task.state::<Mutex<SessionVault>>();
            if let Ok(mut vault) = state.lock()
                && let Some(ref mut s) = vault.session
            {
                if let Some(ref node) = s.p2p_node {
                    let _ = node.seed_from_repo(&s.repo);
                }
                s.audit_chain
                    .append(&id_keys.signing_secret, "snapshot.commit", snap_id, now_ms)
                    .map_err(|e| ApiError::from_msg(e.to_string()))?;
            }
        }

        emit_commit_progress("synced", 100);
        Ok(dto)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_log(app: tauri::AppHandle, limit: usize) -> Result<Vec<SnapshotDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = {
            let state = app.state::<Mutex<SessionVault>>();
            let vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            extract_session_read_context(&vault)?
        };
        let repo = open_repo_for_read_context(&ctx)?;
        repo_log_from_repo(&repo, limit)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_verify(app: tauri::AppHandle) -> Result<VerifyReportDto, ApiError> {
    let app_for_task = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = {
            let state = app_for_task.state::<Mutex<SessionVault>>();
            let vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            extract_session_read_context(&vault)?
        };
        let repo = open_repo_for_read_context(&ctx)?;
        let report = repo_verify_from_repo(&repo, |pct| {
            let (st, ph) = if pct >= 100 {
                ("synced", "synced")
            } else {
                ("verifying", "verifying")
            };
            let _ = app_for_task.emit(
                "alpha://sync-status",
                SyncStatusEvent {
                    state: st.to_string(),
                    phase: ph.to_string(),
                    progress_pct: pct,
                    last_synced_at: if pct >= 100 {
                        Some(unix_now_ms())
                    } else {
                        None
                    },
                    behind_count: 0,
                    updated: false,
                    error: None,
                },
            );
        })?;
        if let Ok(mut vault) = app_for_task.state::<Mutex<SessionVault>>().lock()
            && let Some(ref mut s) = vault.session
            && s.repo_path == ctx.repo_path
        {
            s.last_verified_ok = Some(true);
            s.last_verified_ms = Some(report.timestamp_ms);
        }
        Ok(report)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_branch_list(app: tauri::AppHandle) -> Result<Vec<BranchDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_branch_list_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_branch_create(app: tauri::AppHandle, name: String) -> Result<BranchDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_branch_create_inner(&mut vault, &name)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_checkout(app: tauri::AppHandle, target: String) -> Result<RepoStatusDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_checkout_inner(&mut vault, &target)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_merge(
    app: tauri::AppHandle,
    source_branch: String,
) -> Result<RepoStatusDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_merge_inner(&mut vault, &source_branch)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupTopologyNodeDto {
    pub node_id: String,
    pub label: String,
    pub role_group: String,
    pub failure_domain: String,
    pub health: String,
    pub heartbeat_state: String,
    pub last_seen_ms: Option<u64>,
    pub used_bytes: Option<u64>,
    pub capacity_bytes: Option<u64>,
    pub coverage_pct: Option<u8>,
    pub pinned: bool,
    pub has_url: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupTopologyDto {
    pub generated_ms: u64,
    pub durability: DurabilityDto,
    pub local_vault_bytes: u64,
    pub snapshot_count: usize,
    pub object_count: usize,
    pub chunk_count: usize,
    pub nodes: Vec<BackupTopologyNodeDto>,
}

const STALE_HEARTBEAT_WINDOW_MS: u64 = 5 * 60 * 1000;

fn measure_alpha_dir_bytes(alpha_dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![alpha_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub fn backup_topology_status_inner(
    vault: &mut SessionVault,
    now_ms: u64,
) -> Result<BackupTopologyDto, ApiError> {
    let s = require_session(vault)?;
    let durability = durability_dto(&s.repo);
    let alpha_dir = s.repo.alpha_dir();
    let local_vault_bytes = measure_alpha_dir_bytes(&alpha_dir);
    let (object_count, chunk_count) = s.repo.counters();
    let snapshot_count = repo_log_from_repo(&s.repo, 500)
        .map(|v| v.len())
        .unwrap_or(0);

    let local_id = s
        .repo
        .keystore()
        .get_identity_keys()
        .ok()
        .map(|id| hex_encode(&id.signing_public)[..16].to_string())
        .unwrap_or_else(|| "local-vault".to_string());

    let local_role = s
        .repo
        .keystore()
        .get_identity_keys()
        .ok()
        .and_then(|id| {
            let nid = hex_encode(&id.signing_public);
            alpha_store::load_or_init_policy(&alpha_dir, &nid, &id.signing_secret, now_ms).ok()
        })
        .and_then(|pm| {
            s.repo
                .keystore()
                .get_identity_keys()
                .ok()
                .and_then(|id| pm.role_of(&hex_encode(&id.signing_public)))
        });

    let mut nodes = Vec::with_capacity(1 + s.storage_entries.len());
    nodes.push(BackupTopologyNodeDto {
        node_id: local_id,
        label: "This Device".to_string(),
        role_group: if local_role == Some(alpha_store::Role::Owner) {
            "authority".to_string()
        } else {
            "replication".to_string()
        },
        failure_domain: "local".to_string(),
        health: if durability.state == "AtRisk" {
            "degraded".to_string()
        } else {
            "healthy".to_string()
        },
        heartbeat_state: "live".to_string(),
        last_seen_ms: Some(now_ms),
        used_bytes: Some(local_vault_bytes),
        capacity_bytes: None,
        coverage_pct: Some(100),
        pinned: true,
        has_url: s.p2p_node.is_some(),
    });

    for entry in &s.storage_entries {
        let full = hex_encode(&entry.node_pk);
        let short_id = full.get(..16).unwrap_or(&full).to_string();
        let has_url = entry.url.is_some();

        let (health, heartbeat_state, last_seen_ms) = if !has_url {
            ("unknown".to_string(), "unknown".to_string(), None)
        } else if let Some(verified_ms) = s.last_verified_ms {
            if now_ms.saturating_sub(verified_ms) > STALE_HEARTBEAT_WINDOW_MS {
                ("stale".to_string(), "stale".to_string(), Some(verified_ms))
            } else if s.last_verified_ok == Some(true) {
                ("healthy".to_string(), "live".to_string(), Some(verified_ms))
            } else {
                (
                    "degraded".to_string(),
                    "stale".to_string(),
                    Some(verified_ms),
                )
            }
        } else {
            ("unknown".to_string(), "unknown".to_string(), None)
        };

        nodes.push(BackupTopologyNodeDto {
            node_id: short_id,
            label: entry.label.clone(),
            role_group: if health == "degraded" {
                "degraded".to_string()
            } else if health == "unknown" || health == "stale" {
                "unknown".to_string()
            } else {
                "storage".to_string()
            },
            failure_domain: entry.failure_domain.clone(),
            health,
            heartbeat_state,
            last_seen_ms,
            used_bytes: None,
            capacity_bytes: None,
            coverage_pct: None,
            pinned: false,
            has_url,
        });
    }

    Ok(BackupTopologyDto {
        generated_ms: now_ms,
        durability,
        local_vault_bytes,
        snapshot_count,
        object_count,
        chunk_count,
        nodes,
    })
}

#[tauri::command]
async fn backup_topology_status(app: tauri::AppHandle) -> Result<BackupTopologyDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        backup_topology_status_inner(&mut vault, unix_now_ms())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

pub fn runner_list_presets_inner(
    vault: &mut SessionVault,
) -> Result<Vec<runner::RunnerPresetDto>, ApiError> {
    let _ = require_session(vault)?;
    Ok(runner::list_presets())
}

pub fn runner_prepare_start_inner(
    vault: &mut SessionVault,
    preset_id: runner::RunnerPresetId,
    rel_file: Option<&str>,
) -> Result<runner::ResolvedCommand, ApiError> {
    let repo_path = require_session(vault)?.repo_path.clone();
    runner::resolve_preset_command(preset_id, &repo_path, rel_file)
}

#[tauri::command]
async fn runner_list_presets(
    app: tauri::AppHandle,
) -> Result<Vec<runner::RunnerPresetDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        runner_list_presets_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn runner_start(
    app: tauri::AppHandle,
    preset_id: runner::RunnerPresetId,
    rel_file: Option<String>,
    timeout_secs: Option<u64>,
) -> Result<runner::RunnerStartDto, ApiError> {
    let app_bg = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let resolved = {
            let state = app_bg.state::<Mutex<SessionVault>>();
            let mut vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            runner_prepare_start_inner(&mut vault, preset_id, rel_file.as_deref())?
        };
        let run_id = runner::RunnerManager::next_run_id();
        let timeout = runner::RunnerManager::clamped_timeout(timeout_secs);
        let mgr = app_bg.state::<runner::RunnerManager>();
        let app_out = app_bg.clone();
        let app_exit = app_bg.clone();
        let run_id_ret = run_id.clone();
        let (_pid, _flag, _join) = runner::spawn_resolved_run(
            &mgr,
            run_id,
            resolved,
            timeout,
            move |ev| {
                let _ = app_out.emit("alpha://runner-output", ev);
            },
            move |ev| {
                app_exit.state::<runner::RunnerManager>().finish(&ev.run_id);
                let _ = app_exit.emit("alpha://runner-exit", ev);
            },
        )?;
        Ok(runner::RunnerStartDto {
            run_id: run_id_ret,
            preset_id,
        })
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn runner_cancel(app: tauri::AppHandle, run_id: String) -> Result<bool, ApiError> {
    let state = app.state::<Mutex<SessionVault>>();
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    let _ = require_session(&mut vault)?;
    app.state::<runner::RunnerManager>().cancel(&run_id)
}

#[tauri::command]
async fn storage_list(app: tauri::AppHandle) -> Result<Vec<StorageNodeDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        storage_list_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn storage_add(
    app: tauri::AppHandle,
    node_id: String,
    failure_domain: String,
    url: Option<String>,
) -> Result<DurabilityDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        storage_add_inner(&mut vault, &node_id, &failure_domain, url.as_deref())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn storage_verify(app: tauri::AppHandle) -> Result<DurabilityDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        storage_verify_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn sync_push(app: tauri::AppHandle) -> Result<SyncResultDto, ApiError> {
    let _ = app.emit(
        "alpha://sync-status",
        SyncStatusEvent {
            state: "pushing".to_string(),
            phase: "pushing".to_string(),
            progress_pct: 35,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        },
    );

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        let r = sync_push_inner(&mut vault);
        let ev = match &r {
            Ok(_) => SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(OsClock.now_ms()),
                behind_count: 0,
                updated: false,
                error: None,
            },
            Err(e) => SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: Some(e.message.clone()),
            },
        };
        let _ = app.emit("alpha://sync-status", ev);
        r
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn sync_pull(app: tauri::AppHandle) -> Result<SyncResultDto, ApiError> {
    let _ = app.emit(
        "alpha://sync-status",
        SyncStatusEvent {
            state: "pulling".to_string(),
            phase: "pulling".to_string(),
            progress_pct: 40,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        },
    );

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        let r = sync_pull_inner(&mut vault);
        let ev = match &r {
            Ok(ok) => SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(OsClock.now_ms()),
                behind_count: 0,
                updated: ok.applied_entries > 0,
                error: None,
            },
            Err(e) => SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: Some(e.message.clone()),
            },
        };
        let _ = app.emit("alpha://sync-status", ev);
        r
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn sync_reconcile(app: tauri::AppHandle) -> Result<SyncResultDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        sync_reconcile_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn inbox_pubkey(app: tauri::AppHandle) -> Result<String, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        inbox_pubkey_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn inbox_seal(
    app: tauri::AppHandle,
    recipient_pubkey_hex: String,
    branch: String,
    message: String,
    payload: String,
) -> Result<String, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        inbox_seal_inner(
            &mut vault,
            &recipient_pubkey_hex,
            &branch,
            &message,
            &payload,
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn inbox_open(
    app: tauri::AppHandle,
    sealed_cbor_hex: String,
) -> Result<DecryptedInboxDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        inbox_open_inner(&mut vault, &sealed_cbor_hex)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn grant_issue(
    app: tauri::AppHandle,
    subject: String,
    ttl_secs: u64,
    max_downloads: u64,
    relay_url: Option<String>,
) -> Result<GrantDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        grant_issue_inner(
            &mut vault,
            &subject,
            ttl_secs,
            max_downloads,
            relay_url.as_deref(),
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn grant_fetch_url(share_url: String) -> Result<String, ApiError> {
    tauri::async_runtime::spawn_blocking(move || grant_fetch_url_inner(&share_url))
        .await
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn grant_verify(
    app: tauri::AppHandle,
    grant_cbor_hex: String,
    guest_pubkey_hex: String,
) -> Result<GrantVerifyDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        grant_verify_inner(&mut vault, &grant_cbor_hex, &guest_pubkey_hex)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn cr_list(app: tauri::AppHandle) -> Result<Vec<CrDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        cr_list_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn cr_create(
    app: tauri::AppHandle,
    title: String,
    branch: String,
) -> Result<CrDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        cr_create_inner(&mut vault, &title, &branch)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn cr_approve(app: tauri::AppHandle, cr_id: String, stage: u8) -> Result<CrDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        cr_approve_inner(&mut vault, &cr_id, stage)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn cr_merge_check(app: tauri::AppHandle, cr_id: String) -> Result<CrMergeCheckDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        cr_merge_check_inner(&mut vault, &cr_id)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn audit_verify(app: tauri::AppHandle) -> Result<AuditReportDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        audit_verify_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

pub fn get_p2p_ticket_inner(vault: &mut SessionVault) -> Result<P2pTicketDto, ApiError> {
    let params = vault.argon_params.unwrap_or_default();
    let s = require_session(vault)?;
    let node = s
        .p2p_node
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
    seed_p2p_node(node, &s.repo, &s.passphrase, params);
    let ticket = node
        .ticket()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(P2pTicketDto {
        node_id: node.alpha_id(),
        ticket,
    })
}

pub fn push_to_p2p_peer_inner(
    vault: &mut SessionVault,
    ticket: &str,
) -> Result<SyncResultDto, ApiError> {
    let clean_ticket =
        sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let s = require_session(vault)?;
    let ek = s
        .repo
        .active_epoch_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let branch_ref_id = match read_head(&s.repo)? {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(ApiError::from_msg(
                "ALPHA-E-REFS-003: cannot push detached HEAD",
            ));
        }
    };
    let ct = s
        .repo
        .get_ref_meta_ciphertext(&branch_ref_id)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let meta = open_ref_meta(&ek.metadata_key, s.repo.project_id(), &branch_ref_id, &ct)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let id_keys = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let now_ms = OsClock.now_ms();
    let nid = hex_encode(&id_keys.signing_public);
    let policy = alpha_store::load_or_init_policy(
        &s.repo.alpha_dir(),
        &nid,
        &id_keys.signing_secret,
        now_ms,
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if !policy.can_push(&nid, &meta.name) {
        let role = policy
            .role_of(&nid)
            .map(|r| r.as_str().to_string())
            .unwrap_or_else(|| "Reader".to_string());
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-AUTH-003: permission denied — role '{role}' cannot push to branch '{}'",
            meta.name
        )));
    }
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
        .push_repo_to_ticket(
            &s.repo,
            &clean_ticket,
            branch_ref_id,
            meta.ref_class,
            snap_id,
        )
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let up_to_date = report.uploaded_chunks == 0 && report.receipts_verified == 0;
    if !up_to_date {
        let _ = node.notify_peer_ref_updated(&clean_ticket, *s.repo.project_id());
    }
    Ok(SyncResultDto {
        action: "push".to_string(),
        seq: report.seq,
        applied_entries: if up_to_date { 0 } else { 1 },
        uploaded_chunks: report.uploaded_chunks,
        durability: durability_dto_for_session(s),
        summary: if up_to_date {
            format!("Already up to date (seq={}, P2P iroh)", report.seq)
        } else {
            format!(
                "Pushed seq={} ({} chunks, P2P iroh)",
                report.seq, report.uploaded_chunks
            )
        },
    })
}

pub fn pull_from_p2p_peer_inner(
    vault: &mut SessionVault,
    ticket: &str,
) -> Result<SyncResultDto, ApiError> {
    let clean_ticket =
        sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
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
        durability: durability_dto_for_session(s),
        summary: format!(
            "Pulled {} entries (P2P iroh, seq={})",
            total_applied, report.last_seq
        ),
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
        let prev = prev_head.filter(|p| *p != oid).or_else(|| {
            load_verified_snapshot(repo, &oid)
                .ok()
                .and_then(|s| s.body.parents.first().copied())
        });
        materialize_snapshot(repo, repo_path, prev, oid)?;
    }
    Ok(())
}

fn adopt_pulled_head(
    repo: &mut LocalRepo,
    sm: &RefLogStateMachine,
) -> Result<Option<ObjectId>, ApiError> {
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

pub fn p2p_create_invite_inner(
    vault: &mut SessionVault,
    bound_joiner_node_id: &str,
    role: &str,
    include_history: bool,
    ttl_secs: u64,
) -> Result<String, ApiError> {
    let clean_hex = bound_joiner_node_id
        .trim()
        .strip_prefix("alpha-id:")
        .unwrap_or(bound_joiner_node_id.trim());
    let joiner_bytes: [u8; 32] = hex_decode_32(clean_hex).map_err(|_| {
        ApiError::from_msg("ALPHA-E-NET-004: invalid joiner alpha-id (expected 64 hex chars)")
    })?;
    let parsed_role = match role.trim().to_ascii_lowercase().as_str() {
        "reader" => alpha_store::Role::Reader,
        "writer" => alpha_store::Role::Writer,
        "lead" => alpha_store::Role::Lead,
        "owner" => alpha_store::Role::Owner,
        _ => {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-013: role must be reader, writer, lead, or owner",
            ));
        }
    };
    let s = require_session(vault)?;
    let pid = *s.repo.project_id();
    let node = s
        .p2p_node
        .as_ref()
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-001: embedded P2P node not active"))?;
    node.seed_from_repo(&s.repo)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    node.create_invite(
        pid,
        joiner_bytes,
        parsed_role,
        include_history,
        ttl_secs.saturating_mul(1000),
    )
    .map_err(|e| ApiError::from_msg(e.to_string()))
}

pub fn repo_rotate_epoch_inner(vault: &mut SessionVault) -> Result<u64, ApiError> {
    let params = vault.argon_params.unwrap_or_default();
    let id_opt =
        read_global_identity_key(vault, None).map(|seed| alpha_crypto::identity_from_seed(&seed));
    let s = require_session(vault)?;
    let new_ep = s
        .repo
        .rotate_epoch(
            &mut OsRng,
            id_opt.as_ref(),
            if s.passphrase.is_empty() {
                None
            } else {
                Some((s.passphrase.as_slice(), params))
            },
        )
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(ref node) = s.p2p_node {
        let _ = node.seed_from_repo(&s.repo);
    }
    Ok(new_ep)
}

#[tauri::command]
async fn p2p_create_invite(
    app: tauri::AppHandle,
    bound_joiner_node_id: String,
    role: String,
    include_history: bool,
    ttl_secs: u64,
) -> Result<String, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        p2p_create_invite_inner(
            &mut vault,
            &bound_joiner_node_id,
            &role,
            include_history,
            ttl_secs,
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_rotate_epoch(app: tauri::AppHandle) -> Result<u64, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_rotate_epoch_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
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
    let joiner_id = alpha_crypto::identity_from_seed(&own_sk);
    let clean_ticket =
        sanitize_replica_input(ticket).map_err(|e| ApiError::from_msg(e.to_string()))?;
    if !clean_ticket.starts_with("alpha-invite-v1:") {
        return Err(ApiError::from_msg(
            "ALPHA-E-NET-102: joining requires a one-time alpha-invite-v1: token from the repo owner",
        ));
    }

    let target = PathBuf::from(target_dir.trim());
    let newly_initialized = !target.join(REPO_DIR_NAME).exists();
    let inviter_target = if newly_initialized {
        let probe = AlphaP2pNode::start_blocking(Some(own_sk), None)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let redeemed_res = probe.redeem_invite(&clean_ticket, &joiner_id);
        probe.shutdown();
        let redeemed = redeemed_res.map_err(|e| ApiError::from_msg(e.to_string()))?;
        let epoch_zero_or_first = redeemed
            .epochs
            .iter()
            .next()
            .map(|(_, s)| s.duplicate())
            .ok_or_else(|| ApiError::from_msg("ALPHA-E-NET-102: invite contained no epoch key"))?;
        let _ = repo_init_with_project_id_and_epoch_inner(
            vault,
            target_dir.trim(),
            passphrase,
            1,
            true,
            Some(redeemed.project_id),
            Some(epoch_zero_or_first),
            None,
        )?;
        if let Some(ref pol) = redeemed.policy {
            if let Ok(pb) = pol.to_cbor_bytes() {
                fs::write(
                    target
                        .join(REPO_DIR_NAME)
                        .join(alpha_store::policy::POLICY_FILE_NAME),
                    pb,
                )
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
            }
            if let Some(ref s) = vault.session
                && let Some(ref node) = s.p2p_node
            {
                node.set_policy(pol.clone());
            }
        }
        if let Some(ref s) = vault.session
            && let Some(ref node) = s.p2p_node
        {
            node.allow_peer(redeemed.inviter_node_id);
        }
        redeemed.inviter_ticket
    } else {
        let _ = repo_unlock_inner(vault, target_dir.trim(), passphrase)?;
        let inv = alpha_net::p2p::decode_invite_v1(&clean_ticket)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let inviter_hex: String = inv
            .inviter_node_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("alpha-id:{inviter_hex}")
    };

    if let Err(err) = storage_add_inner(vault, "p2p-host", "p2p-peer", Some(&inviter_target)) {
        if newly_initialized {
            vault.lock();
            let _ = fs::remove_dir_all(target.join(REPO_DIR_NAME));
        }
        return Err(err);
    }
    if let Err(err) = pull_from_p2p_peer_inner(vault, &inviter_target) {
        if newly_initialized {
            vault.lock();
            let _ = fs::remove_dir_all(target.join(REPO_DIR_NAME));
        }
        return Err(err);
    }
    repo_status_inner(vault)
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncStatusEvent {
    pub state: String,
    pub phase: String,
    pub progress_pct: u8,
    pub last_synced_at: Option<u64>,
    pub behind_count: usize,
    pub updated: bool,
    pub error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDiffFileDto {
    pub path: String,
    pub status: String,
    pub old_size: u64,
    pub new_size: u64,
    pub diff_preview: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotInspectDto {
    pub oid: String,
    pub short_id: String,
    pub parent_oid: Option<String>,
    pub author_node_id: String,
    pub message: String,
    pub timestamp_ms: u64,
    pub branch: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub changed_files: Vec<SnapshotDiffFileDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileTreeNodeDto {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub kind: String,
    pub children: Vec<FileTreeNodeDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenFileResultDto {
    pub opened: bool,
    pub fallback: Option<String>,
    pub message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityShowDto {
    pub node_id: Option<String>,
    pub exists: bool,
    pub label: Option<String>,
    pub backend: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRecordDto {
    pub id: String,
    pub label: String,
    pub node_id: String,
    pub backend: String,
    pub created_at: u64,
    pub active: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityListDto {
    pub active_id: Option<String>,
    pub identities: Vec<IdentityRecordDto>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityInitDto {
    pub node_id: String,
    pub mnemonic: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityExportDto {
    pub mnemonic: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectIndexDto {
    pub project_id_hex: String,
    pub name: String,
    pub local_path: String,
    pub role: String,
    pub peer_node_ids: Vec<String>,
    pub branches: Vec<String>,
    pub updated_at: u64,
}

#[tauri::command]
async fn get_identity_status(app: tauri::AppHandle) -> Result<IdentityStatusDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        get_identity_status_inner(&vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn create_or_import_identity(
    app: tauri::AppHandle,
    optional_key_hex: Option<String>,
) -> Result<IdentityCreatedDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        create_or_import_identity_inner(&mut vault, optional_key_hex.as_deref())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn export_identity_key(
    app: tauri::AppHandle,
    confirm: Option<bool>,
    reauth_passphrase: Option<String>,
) -> Result<String, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        export_identity_key_with_reauth_inner(
            &vault,
            confirm.unwrap_or(false),
            reauth_passphrase.as_deref(),
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn get_p2p_ticket(app: tauri::AppHandle) -> Result<P2pTicketDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        get_p2p_ticket_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn join_repo_by_ticket(
    app: tauri::AppHandle,
    ticket: String,
    target_dir: String,
    passphrase: String,
) -> Result<RepoStatusDto, ApiError> {
    let app_for_icon = app.clone();
    let dto = tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        join_repo_by_ticket_inner(&mut vault, &ticket, &target_dir, &passphrase)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))??;
    schedule_folder_icon_on_main_thread(&app_for_icon, PathBuf::from(&dto.repo_path));
    app_for_icon
        .state::<agents::RepoWatcherState>()
        .watch(&app_for_icon, Path::new(&dto.repo_path));
    Ok(dto)
}

#[tauri::command]
async fn push_to_p2p_peer(
    app: tauri::AppHandle,
    ticket: String,
) -> Result<SyncResultDto, ApiError> {
    let _ = app.emit(
        "alpha://sync-status",
        SyncStatusEvent {
            state: "pushing".to_string(),
            phase: "pushing".to_string(),
            progress_pct: 40,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        },
    );

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        let r = push_to_p2p_peer_inner(&mut vault, &ticket);
        let ev = match &r {
            Ok(_) => SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(OsClock.now_ms()),
                behind_count: 0,
                updated: false,
                error: None,
            },
            Err(e) => SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: Some(e.message.clone()),
            },
        };
        let _ = app.emit("alpha://sync-status", ev);
        r
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn pull_from_p2p_peer(
    app: tauri::AppHandle,
    ticket: String,
) -> Result<SyncResultDto, ApiError> {
    let _ = app.emit(
        "alpha://sync-status",
        SyncStatusEvent {
            state: "pulling".to_string(),
            phase: "pulling".to_string(),
            progress_pct: 40,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        },
    );

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        let r = pull_from_p2p_peer_inner(&mut vault, &ticket);
        let ev = match &r {
            Ok(ok) => SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(OsClock.now_ms()),
                behind_count: 0,
                updated: ok.applied_entries > 0,
                error: None,
            },
            Err(e) => SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: Some(e.message.clone()),
            },
        };
        let _ = app.emit("alpha://sync-status", ev);
        r
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

fn vault_keychain_store(vault: &SessionVault) -> KeychainIdentityStore {
    match vault.identity_dir_override {
        Some(ref dir) => KeychainIdentityStore::with_fallback_dir(dir.clone()),
        None => KeychainIdentityStore::default_store(),
    }
}

fn vault_project_index_store(vault: &SessionVault) -> ProjectIndexStore {
    match vault.identity_dir_override {
        Some(ref dir) => ProjectIndexStore::with_path(dir.join("project_index.cbor")),
        None => ProjectIndexStore::default_store(),
    }
}

fn register_project_in_index(vault: &SessionVault, repo: &LocalRepo, root: &Path, role: &str) {
    let seed_opt = vault_keychain_store(vault)
        .load_seed()
        .ok()
        .flatten()
        .or_else(|| read_global_identity_key(vault, Some(root)).map(SecretKey::from_bytes));
    let Some(seed) = seed_opt else {
        return;
    };
    let id = identity_from_seed(seed.expose_secret());
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "alpha-repo".to_string());
    let mut branches = Vec::new();
    if let Ok(ek) = repo.active_epoch_keys()
        && let Ok(ids) = repo.list_ref_ids()
    {
        for rid in ids {
            if let Ok(ct) = repo.get_ref_meta_ciphertext(&rid)
                && let Ok(meta) = open_ref_meta(&ek.metadata_key, repo.project_id(), &rid, &ct)
            {
                branches.push(meta.name.clone());
            }
        }
    }
    if branches.is_empty() {
        branches.push("main".to_string());
    }
    let peer_node_ids: Vec<[u8; 32]> = repo
        .load_replicas()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r.url)
        .filter_map(|u| decode_peer_target(&u).ok().map(|d| d.node_id))
        .collect();
    let entry = ProjectIndexEntry {
        project_id: *repo.project_id(),
        name,
        local_path: root.to_string_lossy().into_owned(),
        role: role.to_string(),
        peer_node_ids,
        branches,
        updated_at: OsClock.now_ms(),
        signer_node_id: [0u8; 32],
        signature: [0u8; 64],
    };
    let _ = vault_project_index_store(vault).upsert_signed(&id, entry);
}

pub fn identity_show_inner(vault: &SessionVault) -> Result<IdentityShowDto, ApiError> {
    let store = vault_keychain_store(vault);
    if let Ok(Some(seed)) = store.load_seed() {
        let id = identity_from_seed(seed.expose_secret());
        return Ok(IdentityShowDto {
            node_id: Some(format_node_id(&id.signing_public)),
            exists: true,
            label: store
                .active_record()
                .ok()
                .flatten()
                .as_ref()
                .map(|r| r.label.clone()),
            backend: store.active_record().ok().flatten().map(|r| r.backend),
        });
    }
    if let Some(sk) = read_global_identity_key(vault, None) {
        let id = identity_from_seed(&sk);
        return Ok(IdentityShowDto {
            node_id: Some(format_node_id(&id.signing_public)),
            exists: true,
            label: Some("default".to_string()),
            backend: Some("Encrypted File".to_string()),
        });
    }
    Ok(IdentityShowDto {
        node_id: None,
        exists: false,
        label: None,
        backend: None,
    })
}

pub fn identity_list_inner(vault: &SessionVault) -> Result<IdentityListDto, ApiError> {
    let store = vault_keychain_store(vault);
    let (active_id, records) = store
        .list_identities()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let identities = records
        .into_iter()
        .map(|r| {
            let active = Some(r.id.as_str()) == active_id.as_deref();
            IdentityRecordDto {
                id: r.id,
                label: r.label,
                node_id: r.node_id,
                backend: r.backend,
                created_at: r.created_at,
                active,
            }
        })
        .collect();
    Ok(IdentityListDto {
        active_id,
        identities,
    })
}

pub fn identity_switch_inner(
    vault: &SessionVault,
    target: &str,
) -> Result<IdentityShowDto, ApiError> {
    let rec = vault_keychain_store(vault)
        .switch_identity(target)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(IdentityShowDto {
        node_id: Some(rec.node_id),
        exists: true,
        label: Some(rec.label),
        backend: Some(rec.backend),
    })
}

pub fn identity_init_inner(vault: &SessionVault) -> Result<IdentityInitDto, ApiError> {
    identity_init_labeled_inner(vault, None)
}

pub fn identity_init_labeled_inner(
    vault: &SessionVault,
    label: Option<&str>,
) -> Result<IdentityInitDto, ApiError> {
    let store = vault_keychain_store(vault);
    let lbl = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let (_rec, keys, mnemonic) = store
        .create_identity_with_label(&mut OsRng, lbl, OsClock.now_ms(), None)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(IdentityInitDto {
        node_id: format_node_id(&keys.signing_public),
        mnemonic,
    })
}

pub fn identity_export_inner(
    vault: &SessionVault,
    confirm: bool,
) -> Result<IdentityExportDto, ApiError> {
    identity_export_format_inner(vault, confirm, "mnemonic")
}

pub fn identity_export_format_inner(
    vault: &SessionVault,
    confirm: bool,
    format: &str,
) -> Result<IdentityExportDto, ApiError> {
    if !confirm {
        return Err(ApiError::from_msg(
            "ALPHA-E-CRYPTO-002: explicit confirmation required to reveal recovery phrase",
        ));
    }
    let seed = vault_keychain_store(vault)
        .load_seed()
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .or_else(|| read_global_identity_key(vault, None).map(SecretKey::from_bytes))
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-CRYPTO-002: no identity found"))?;
    let val = if format.eq_ignore_ascii_case("hex") {
        hex_encode(seed.expose_secret())
    } else {
        identity_to_mnemonic(seed.expose_secret()).map_err(|e| ApiError::from_msg(e.to_string()))?
    };
    Ok(IdentityExportDto { mnemonic: val })
}

pub fn identity_import_inner(
    vault: &SessionVault,
    mnemonic: &str,
) -> Result<IdentityShowDto, ApiError> {
    identity_import_labeled_inner(vault, mnemonic, None)
}

pub fn identity_import_labeled_inner(
    vault: &SessionVault,
    input: &str,
    label: Option<&str>,
) -> Result<IdentityShowDto, ApiError> {
    let trimmed = input.trim();
    let seed = if trimmed.len() == 64 && !trimmed.contains(' ') {
        let bytes = hex_decode_32(trimmed)?;
        SecretKey::from_bytes(bytes)
    } else {
        identity_seed_from_mnemonic(trimmed).map_err(|e| ApiError::from_msg(e.to_string()))?
    };
    let lbl = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported");
    let (rec, keys) = vault_keychain_store(vault)
        .import_identity_with_label(seed.expose_secret(), lbl, OsClock.now_ms(), None)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(IdentityShowDto {
        node_id: Some(format_node_id(&keys.signing_public)),
        exists: true,
        label: Some(rec.label),
        backend: Some(rec.backend),
    })
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IdentityReplaceRepoStatusDto {
    pub path: String,
    pub name: String,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IdentityReplaceReportDto {
    pub old_id: String,
    pub old_node_id: String,
    pub new_id: String,
    pub new_node_id: String,
    pub new_mnemonic: String,
    pub repos: Vec<IdentityReplaceRepoStatusDto>,
    pub can_retire_old: bool,
    pub warning: String,
}

pub fn identity_replace_inner(
    vault: &mut SessionVault,
    label: Option<&str>,
    extra_paths: &[String],
) -> Result<IdentityReplaceReportDto, ApiError> {
    let store = vault_keychain_store(vault);
    let (active_opt, list) = store
        .list_identities()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let old_seed = store
        .load_seed()
        .map_err(|e| ApiError::from_msg(e.to_string()))?
        .ok_or_else(|| ApiError::from_msg("ALPHA-E-CRYPTO-002: no active identity to replace"))?;
    let old_keys = identity_from_seed(old_seed.expose_secret());
    let old_node_id = format_node_id(&old_keys.signing_public);
    let old_id = active_opt
        .or_else(|| list.first().map(|r| r.id.clone()))
        .unwrap_or_else(|| hex_encode(&old_keys.signing_public[..8]));

    let lbl = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("replacement");
    let (new_rec, new_keys, new_mnemonic) = store
        .create_identity_with_label(&mut OsRng, lbl, OsClock.now_ms(), None)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let mut candidate_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for raw in extra_paths {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            candidate_paths.insert(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(projects) = projects_list_inner(vault) {
        for proj in projects {
            let p = PathBuf::from(&proj.local_path);
            if p.exists() {
                candidate_paths.insert(fs::canonicalize(&p).unwrap_or(p));
            }
        }
    }
    if let Some(ref sess) = vault.session {
        candidate_paths
            .insert(fs::canonicalize(&sess.repo_path).unwrap_or_else(|_| sess.repo_path.clone()));
    }

    let mut repo_statuses = Vec::new();
    let mut any_failed = false;
    for path in candidate_paths {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string_lossy().into_owned());
        let path_str = path.to_string_lossy().into_owned();
        if !path.join(REPO_DIR_NAME).join("format").exists() {
            continue;
        }
        if !LocalRepo::is_identity_wrapped(&path) {
            repo_statuses.push(IdentityReplaceRepoStatusDto {
                path: path_str,
                name,
                status: "passphrase_wrapped_skipped".to_string(),
                error: None,
            });
            continue;
        }
        let outcome =
            LocalRepo::open_with_identity(&path, &mut OsRng, &old_keys).and_then(|mut repo| {
                repo.rewrap_to_identity(&mut OsRng, &new_keys)?;
                let _verified = LocalRepo::open_with_identity(&path, &mut OsRng, &new_keys)?;
                Ok(())
            });
        match outcome {
            Ok(()) => {
                if let Some(ref mut sess) = vault.session {
                    let sess_canon = fs::canonicalize(&sess.repo_path)
                        .unwrap_or_else(|_| sess.repo_path.clone());
                    if sess_canon == path
                        && let Ok(reopened) =
                            LocalRepo::open_with_identity(&path, &mut OsRng, &new_keys)
                    {
                        sess.repo = reopened;
                    }
                }
                repo_statuses.push(IdentityReplaceRepoStatusDto {
                    path: path_str,
                    name,
                    status: "rewrapped_and_verified".to_string(),
                    error: None,
                });
            }
            Err(e) => {
                any_failed = true;
                repo_statuses.push(IdentityReplaceRepoStatusDto {
                    path: path_str,
                    name,
                    status: "failed".to_string(),
                    error: Some(e.to_string()),
                });
            }
        }
    }

    Ok(IdentityReplaceReportDto {
        old_id: old_id.clone(),
        old_node_id,
        new_id: new_rec.id.clone(),
        new_node_id: new_rec.node_id,
        new_mnemonic,
        repos: repo_statuses,
        can_retire_old: !any_failed && old_id != new_rec.id,
        warning: "Replacing your identity re-wraps local repository keys to the new key and verifies each opens. Note: Replacing your identity does NOT yet transfer the Owner role in repository policies — promote your new Device ID to Owner in Team settings before retiring this identity. It also cannot revoke access to snapshots or keys already decrypted or copied by peers or backup servers before replacement, and collaborators must update their allowlists to your new Device ID.".to_string(),
    })
}

pub fn identity_retire_inner(vault: &SessionVault, id: &str) -> Result<bool, ApiError> {
    let store = vault_keychain_store(vault);
    let (_, list) = store
        .list_identities()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    if let Some(target) = list.iter().find(|r| r.id == id) {
        let mut alpha_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        if let Some(sess) = &vault.session {
            alpha_dirs.insert(sess.repo.alpha_dir());
        }
        if let Ok(entries) = vault_project_index_store(vault).load_verified(None) {
            for entry in entries {
                alpha_dirs.insert(PathBuf::from(&entry.local_path).join(".alpha"));
            }
        }
        let target_hex = target
            .node_id
            .strip_prefix("alpha-id:")
            .unwrap_or(&target.node_id);
        for alpha_dir in alpha_dirs {
            if let Ok(Some(pm)) = alpha_store::load_policy(&alpha_dir) {
                let is_owner = pm.members.iter().any(|m| {
                    let member_hex = m.node_id.strip_prefix("alpha-id:").unwrap_or(&m.node_id);
                    m.role == alpha_store::Role::Owner
                        && member_hex.eq_ignore_ascii_case(target_hex)
                });
                if is_owner {
                    return Err(ApiError::from_msg(
                        "ALPHA-E-AUTH-005: cannot retire an identity that is still an Owner of a repository — promote another Owner first",
                    ));
                }
            }
        }
    }
    store
        .retire_identity(id)
        .map_err(|e| ApiError::from_msg(e.to_string()))
}

pub fn projects_list_inner(vault: &SessionVault) -> Result<Vec<ProjectIndexDto>, ApiError> {
    let expected_node = vault_keychain_store(vault)
        .load_seed()
        .ok()
        .flatten()
        .map(|s| identity_from_seed(s.expose_secret()).signing_public);
    let entries = vault_project_index_store(vault)
        .load_verified(expected_node.as_ref())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(entries
        .into_iter()
        .map(|e| ProjectIndexDto {
            project_id_hex: hex_encode(&e.project_id),
            name: e.name,
            local_path: e.local_path,
            role: e.role,
            peer_node_ids: e.peer_node_ids.iter().map(format_node_id).collect(),
            branches: e.branches,
            updated_at: e.updated_at,
        })
        .collect())
}

#[tauri::command]
async fn identity_show(app: tauri::AppHandle) -> Result<IdentityShowDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_show_inner(&vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_init(app: tauri::AppHandle) -> Result<IdentityInitDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_init_inner(&vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_export(
    app: tauri::AppHandle,
    confirm: bool,
    use_touch_id: Option<bool>,
) -> Result<IdentityExportDto, ApiError> {
    if !confirm {
        return Err(ApiError::from_msg(
            "ALPHA-E-CRYPTO-002: explicit confirmation required to reveal recovery phrase",
        ));
    }
    let needs_touch_id =
        use_touch_id.unwrap_or(true) && alpha_macos::auth_status().device_auth_available;
    tauri::async_runtime::spawn_blocking(move || {
        if needs_touch_id {
            alpha_macos::authenticate_user("Reveal Alpha recovery phrase")
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-AUTH-002: {e}")))?;
        }
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_export_inner(&vault, confirm)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_import(
    app: tauri::AppHandle,
    mnemonic: String,
) -> Result<IdentityShowDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_import_inner(&vault, &mnemonic)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RepoRemoveReportDto {
    pub removed_from_index: bool,
    pub removed_from_policy: bool,
    pub vault_deleted: bool,
    pub note: Option<String>,
}

fn remove_alpha_vault_dir(repo_path: &Path) -> Result<bool, ApiError> {
    let alpha_dir = repo_path.join(REPO_DIR_NAME);
    let meta = match std::fs::symlink_metadata(&alpha_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(ApiError::from_msg(format!(
                "ALPHA-E-FS-005: cannot inspect vault directory: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ApiError::from_msg(
            "ALPHA-E-FS-005: refusing to delete symlinked or non-directory .alpha path",
        ));
    }
    std::fs::remove_dir_all(&alpha_dir).map_err(|e| {
        ApiError::from_msg(format!(
            "ALPHA-E-FS-005: failed to delete .alpha vault data: {e}"
        ))
    })?;
    Ok(true)
}

fn resolve_project_path_for_target(store: &ProjectIndexStore, target: &str) -> Option<PathBuf> {
    let q = target.trim();
    if q.is_empty() {
        return None;
    }
    if let Ok(entries) = store.load_raw() {
        for e in entries {
            let pid_hex = hex_encode(&e.project_id);
            if pid_hex.starts_with(q)
                || e.name.eq_ignore_ascii_case(q)
                || Path::new(&e.local_path) == Path::new(q)
            {
                return Some(PathBuf::from(e.local_path));
            }
        }
    }
    let candidate = PathBuf::from(q);
    if candidate.is_dir() {
        Some(candidate)
    } else {
        None
    }
}

pub fn projects_remove_inner(
    vault: &mut SessionVault,
    target: &str,
    delete_vault: bool,
) -> Result<RepoRemoveReportDto, ApiError> {
    let store = vault_project_index_store(vault);
    let resolved_path = resolve_project_path_for_target(&store, target);
    let removed_from_index = store
        .remove(target)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;

    let mut vault_deleted = false;
    if delete_vault && let Some(ref repo_path) = resolved_path {
        if let Some(ref s) = vault.session
            && s.repo_path == *repo_path
        {
            vault.lock();
        }
        vault_deleted = remove_alpha_vault_dir(repo_path)?;
    }

    Ok(RepoRemoveReportDto {
        removed_from_index,
        removed_from_policy: false,
        vault_deleted,
        note: None,
    })
}

#[tauri::command]
async fn projects_list(app: tauri::AppHandle) -> Result<Vec<ProjectIndexDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        projects_list_inner(&vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn projects_remove(
    app: tauri::AppHandle,
    target: String,
    delete_vault: Option<bool>,
) -> Result<RepoRemoveReportDto, ApiError> {
    let del = delete_vault.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let should_stop = {
            let vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            let store = vault_project_index_store(&vault);
            let target_path = resolve_project_path_for_target(&store, &target);
            del && vault
                .session
                .as_ref()
                .is_some_and(|s| target_path.as_ref().is_some_and(|p| *p == s.repo_path))
        };
        if should_stop {
            let mgr = app.state::<terminal::TerminalManager>();
            let _ = mgr.close_all();
            app.state::<agents::RepoWatcherState>().stop();
        }
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        projects_remove_inner(&mut vault, &target, del)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
fn repo_is_identity_wrapped(path: String) -> bool {
    LocalRepo::is_identity_wrapped(&PathBuf::from(path.trim()))
}

#[tauri::command]
async fn identity_list(app: tauri::AppHandle) -> Result<IdentityListDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_list_inner(&vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_switch(
    app: tauri::AppHandle,
    target: String,
) -> Result<IdentityShowDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_switch_inner(&vault, &target)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_init_labeled(
    app: tauri::AppHandle,
    label: Option<String>,
) -> Result<IdentityInitDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_init_labeled_inner(&vault, label.as_deref())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_export_format(
    app: tauri::AppHandle,
    confirm: bool,
    format: String,
    use_touch_id: Option<bool>,
) -> Result<IdentityExportDto, ApiError> {
    if !confirm {
        return Err(ApiError::from_msg(
            "ALPHA-E-CRYPTO-002: explicit confirmation required to reveal recovery phrase",
        ));
    }
    let needs_touch_id =
        use_touch_id.unwrap_or(true) && alpha_macos::auth_status().device_auth_available;
    tauri::async_runtime::spawn_blocking(move || {
        if needs_touch_id {
            alpha_macos::authenticate_user("Reveal Alpha recovery phrase")
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-AUTH-002: {e}")))?;
        }
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_export_format_inner(&vault, confirm, &format)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_replace(
    app: tauri::AppHandle,
    label: Option<String>,
    extra_paths: Option<Vec<String>>,
) -> Result<IdentityReplaceReportDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_replace_inner(
            &mut vault,
            label.as_deref(),
            &extra_paths.unwrap_or_default(),
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_retire(app: tauri::AppHandle, id: String) -> Result<bool, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_retire_inner(&vault, &id)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
fn mac_auth_status() -> alpha_macos::MacAuthStatus {
    alpha_macos::auth_status()
}

#[tauri::command]
async fn mac_authenticate(reason: String) -> Result<(), ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        alpha_macos::authenticate_user(&reason)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-AUTH-002: {e}")))
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
fn clipboard_clear_if_matches(expected: String) -> bool {
    alpha_macos::clear_clipboard_if_matches(&expected)
}

pub fn run_auto_pull_cycle(vault: &mut SessionVault) -> SyncStatusEvent {
    let now = OsClock.now_ms();
    let Some(s) = vault.session.as_mut() else {
        return SyncStatusEvent {
            state: "offline".to_string(),
            phase: "offline".to_string(),
            progress_pct: 0,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        };
    };
    let Some(ref node) = s.p2p_node else {
        return SyncStatusEvent {
            state: "offline".to_string(),
            phase: "offline".to_string(),
            progress_pct: 0,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: None,
        };
    };
    let replicas: Vec<String> = s
        .storage_entries
        .iter()
        .filter_map(|n| n.url.clone())
        .collect();
    if replicas.is_empty() && !node.has_pending_incoming() {
        return SyncStatusEvent {
            state: "synced".to_string(),
            phase: "synced".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count: 0,
            updated: false,
            error: None,
        };
    }
    let prev_head = current_head_oid(&s.repo);
    let is_dirty = scan_worktree(&s.repo_path)
        .and_then(|ws| compute_workspace_changes(&s.repo, prev_head, &ws))
        .map(|c| !c.is_empty())
        .unwrap_or(false);
    let repo_path = s.repo_path.clone();
    match sync_auto_pull(
        node,
        &mut s.repo,
        &replicas,
        prev_head,
        is_dirty,
        |repo, prev, next| {
            let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)
                .map_err(|_| alpha_net::NetError::TransportFailed)?;
            if let Some((&rid, _)) = sm.heads().iter().max_by_key(|(_, (seq, _))| *seq) {
                let _ = adopt_pulled_ref(repo, rid, next);
            }
            materialize_snapshot(repo, &repo_path, prev, next)
                .map_err(|_| alpha_net::NetError::TransportFailed)?;
            Ok(())
        },
    ) {
        Ok(AutoPullOutcome::UpToDate { .. }) => SyncStatusEvent {
            state: "synced".to_string(),
            phase: "synced".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count: 0,
            updated: false,
            error: None,
        },
        Ok(AutoPullOutcome::WorkingTreeUpdated { .. }) => SyncStatusEvent {
            state: "synced".to_string(),
            phase: "synced".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count: 0,
            updated: true,
            error: None,
        },
        Ok(AutoPullOutcome::UpdateAvailable { behind_count, .. }) => SyncStatusEvent {
            state: "update_available".to_string(),
            phase: "update_available".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count,
            updated: false,
            error: None,
        },
        Err(e) => SyncStatusEvent {
            state: "offline".to_string(),
            phase: "offline".to_string(),
            progress_pct: 0,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: Some(e.to_string()),
        },
    }
}

pub fn repo_apply_remote_update_inner(vault: &mut SessionVault) -> Result<RepoStatusDto, ApiError> {
    let s = require_session(vault)?;
    let prev_head = current_head_oid(&s.repo);
    materialize_head_after_pull(&mut s.repo, &s.repo_path, prev_head)?;
    build_status_dto(s)
}

#[tauri::command]
async fn repo_apply_remote_update(app: tauri::AppHandle) -> Result<RepoStatusDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_apply_remote_update_inner(&mut vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

fn build_diff_preview(old_data: &[u8], new_data: &[u8]) -> Option<String> {
    if old_data.len() > 16 * 1024 || new_data.len() > 16 * 1024 {
        return None;
    }
    let old_str = std::str::from_utf8(old_data).ok()?;
    let new_str = std::str::from_utf8(new_data).ok()?;
    let mut lines = Vec::new();
    for line in old_str.lines().take(50) {
        if !new_str.lines().any(|n| n == line) {
            lines.push(format!("- {line}"));
        }
    }
    for line in new_str.lines().take(50) {
        if !old_str.lines().any(|o| o == line) {
            lines.push(format!("+ {line}"));
        }
    }
    if lines.is_empty() {
        Some(new_str.lines().take(20).collect::<Vec<_>>().join("\n"))
    } else {
        Some(lines.into_iter().take(120).collect::<Vec<_>>().join("\n"))
    }
}

pub fn repo_snapshot_inspect_inner(
    vault: &mut SessionVault,
    oid_hex: &str,
) -> Result<SnapshotInspectDto, ApiError> {
    let s = require_session(vault)?;
    repo_snapshot_inspect_from_repo(
        &s.repo,
        &s.repo_path,
        &s.storage_entries,
        s.last_verified_ok,
        s.last_verified_ms,
        oid_hex,
    )
}

fn repo_snapshot_inspect_from_repo(
    repo: &LocalRepo,
    repo_path: &Path,
    storage_entries: &[StorageNodeEntry],
    last_verified_ok: Option<bool>,
    last_verified_ms: Option<u64>,
    oid_hex: &str,
) -> Result<SnapshotInspectDto, ApiError> {
    let raw = hex_decode_32(oid_hex.trim())?;
    let oid = ObjectId::from(raw);
    let snap = load_verified_snapshot(repo, &oid).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let next_entries =
        checkout_snapshot(repo, &oid).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let parent_oid = snap.body.parents.first().copied();
    let prev_entries = match parent_oid {
        Some(pid) => {
            checkout_snapshot(repo, &pid).map_err(|e| ApiError::from_msg(e.to_string()))?
        }
        None => BTreeMap::new(),
    };

    let file_count = next_entries.len();
    let mut total_bytes = 0u64;
    let mut changed_files = Vec::new();

    for (path, next_entry) in &next_entries {
        let new_bytes = match next_entry {
            CheckedOutEntry::File { data, .. } => data.expose_plaintext(),
            CheckedOutEntry::Symlink { target } => target.as_bytes(),
        };
        let new_size = u64::try_from(new_bytes.len()).unwrap_or(u64::MAX);
        total_bytes = total_bytes.saturating_add(new_size);
        match prev_entries.get(path) {
            None => {
                changed_files.push(SnapshotDiffFileDto {
                    path: path.clone(),
                    status: "added".to_string(),
                    old_size: 0,
                    new_size,
                    diff_preview: build_diff_preview(&[], new_bytes),
                });
            }
            Some(prev_entry) => {
                let old_bytes = match prev_entry {
                    CheckedOutEntry::File { data, .. } => data.expose_plaintext(),
                    CheckedOutEntry::Symlink { target } => target.as_bytes(),
                };
                if old_bytes != new_bytes {
                    let old_size = u64::try_from(old_bytes.len()).unwrap_or(u64::MAX);
                    changed_files.push(SnapshotDiffFileDto {
                        path: path.clone(),
                        status: "modified".to_string(),
                        old_size,
                        new_size,
                        diff_preview: build_diff_preview(old_bytes, new_bytes),
                    });
                }
            }
        }
    }
    for (path, prev_entry) in &prev_entries {
        if !next_entries.contains_key(path) {
            let old_bytes = match prev_entry {
                CheckedOutEntry::File { data, .. } => data.expose_plaintext(),
                CheckedOutEntry::Symlink { target } => target.as_bytes(),
            };
            let old_size = u64::try_from(old_bytes.len()).unwrap_or(u64::MAX);
            changed_files.push(SnapshotDiffFileDto {
                path: path.clone(),
                status: "deleted".to_string(),
                old_size,
                new_size: 0,
                diff_preview: build_diff_preview(old_bytes, &[]),
            });
        }
    }

    let branch = build_status_dto_from_parts(
        repo,
        repo_path,
        storage_entries,
        last_verified_ok,
        last_verified_ms,
    )
    .map(|st| st.active_branch)
    .unwrap_or_else(|_| "main".to_string());
    let full_oid = hex_encode(oid.as_bytes());
    Ok(SnapshotInspectDto {
        short_id: full_oid[..12].to_string(),
        oid: full_oid,
        parent_oid: parent_oid.map(|p| hex_encode(p.as_bytes())),
        author_node_id: format_node_id(&snap.body.author.identity_pubkey),
        message: snap.body.message.clone(),
        timestamp_ms: snap.body.timestamp,
        branch,
        file_count,
        total_bytes,
        changed_files,
    })
}

fn classify_file_kind(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" => "image",
        "pdf" | "doc" | "docx" | "md" | "txt" | "rtf" => "doc",
        "rs" | "ts" | "tsx" | "js" | "jsx" | "py" | "go" | "c" | "cpp" | "h" | "json" | "toml"
        | "yaml" | "yml" | "css" | "html" | "sh" => "code",
        _ => "bin",
    }
}

fn collect_tree_dir(root: &Path, dir: &Path) -> Result<Vec<FileTreeNodeDto>, ApiError> {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if is_always_ignored_name(&name)
            || name == "node_modules"
            || name == "target"
            || name == ".git"
            || name == "dist"
        {
            continue;
        }
        let path = ent.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            let children = collect_tree_dir(root, &path)?;
            dirs.push(FileTreeNodeDto {
                name,
                path: rel,
                is_dir: true,
                size: 0,
                kind: "dir".to_string(),
                children,
            });
        } else {
            let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
            let kind = classify_file_kind(&name).to_string();
            files.push(FileTreeNodeDto {
                name,
                path: rel,
                is_dir: false,
                size,
                kind,
                children: Vec::new(),
            });
        }
    }
    dirs.sort_by_key(|a| a.name.to_lowercase());
    files.sort_by_key(|a| a.name.to_lowercase());
    dirs.extend(files);
    Ok(dirs)
}

pub fn repo_list_tree_inner(vault: &mut SessionVault) -> Result<Vec<FileTreeNodeDto>, ApiError> {
    let s = require_session(vault)?;
    collect_tree_dir(&s.repo_path, &s.repo_path)
}

pub fn repo_open_file_inner(
    vault: &mut SessionVault,
    rel_path: &str,
) -> Result<OpenFileResultDto, ApiError> {
    let s = require_session(vault)?;
    let root = fs::canonicalize(&s.repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let target = fs::canonicalize(root.join(rel_path.trim()))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if !target.starts_with(&root) {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: path escapes repository root",
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let ok = std::process::Command::new("open")
            .arg(&target)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        if ok {
            return Ok(OpenFileResultDto {
                opened: true,
                fallback: None,
                message: format!("Opened {}", rel_path),
            });
        }
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(&target)
            .status();
        Ok(OpenFileResultDto {
            opened: false,
            fallback: Some("choose_app".to_string()),
            message: "No default app — revealed in Finder".to_string(),
        })
    }
    #[cfg(target_os = "windows")]
    {
        let ok = tauri_plugin_opener::open_path(&target, None::<&str>).is_ok();
        return Ok(OpenFileResultDto {
            opened: ok,
            fallback: if ok {
                None
            } else {
                Some("choose_app".to_string())
            },
            message: if ok {
                format!("Opened {}", rel_path)
            } else {
                "No default application associated".to_string()
            },
        });
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let ok = std::process::Command::new("xdg-open")
            .arg(&target)
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        Ok(OpenFileResultDto {
            opened: ok,
            fallback: if ok {
                None
            } else {
                Some("choose_app".to_string())
            },
            message: if ok {
                format!("Opened {}", rel_path)
            } else {
                "No default application associated".to_string()
            },
        })
    }
}

#[tauri::command]
async fn repo_snapshot_inspect(
    app: tauri::AppHandle,
    oid: String,
) -> Result<SnapshotInspectDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = {
            let state = app.state::<Mutex<SessionVault>>();
            let vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            extract_session_read_context(&vault)?
        };
        let repo = open_repo_for_read_context(&ctx)?;
        repo_snapshot_inspect_from_repo(
            &repo,
            &ctx.repo_path,
            &ctx.storage_entries,
            ctx.last_verified_ok,
            ctx.last_verified_ms,
            &oid,
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_list_tree(app: tauri::AppHandle) -> Result<Vec<FileTreeNodeDto>, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let repo_path = {
            let state = app.state::<Mutex<SessionVault>>();
            let mut vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            require_session(&mut vault)?.repo_path.clone()
        };
        collect_tree_dir(&repo_path, &repo_path)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepNodeDto {
    pub id: String,
    pub name: String,
    pub group: String,
    pub imports_count: usize,
    pub dependents_count: usize,
    pub blast_radius: Vec<String>,
    pub in_cycle: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DepEdgeDto {
    pub from: String,
    pub to: String,
    pub circular: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyGraphDto {
    pub nodes: Vec<DepNodeDto>,
    pub edges: Vec<DepEdgeDto>,
    pub cycle_count: usize,
}

pub fn repo_reveal_file_inner(
    vault: &mut SessionVault,
    rel_path: &str,
) -> Result<OpenFileResultDto, ApiError> {
    let s = require_session(vault)?;
    let root = fs::canonicalize(&s.repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let target = fs::canonicalize(root.join(rel_path.trim()))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if !target.starts_with(&root) {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: path escapes repository root",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .arg("-R")
            .arg(&target)
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", target.display()))
            .status();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(parent) = target.parent() {
            let _ = std::process::Command::new("xdg-open").arg(parent).status();
        }
    }
    Ok(OpenFileResultDto {
        opened: true,
        fallback: None,
        message: format!("Revealed {rel_path}"),
    })
}

fn collect_source_files(root: &Path, dir: &Path, include_dot_folders: bool, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if is_always_ignored_name(&name)
            || name == "node_modules"
            || name == "target"
            || name == ".git"
            || name == "dist"
        {
            continue;
        }
        let path = ent.path();
        if path.is_dir() {
            if !include_dot_folders && name.starts_with('.') {
                continue;
            }
            collect_source_files(root, &path, include_dot_folders, out);
        } else {
            let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "rs" | "ts"
                    | "tsx"
                    | "js"
                    | "jsx"
                    | "py"
                    | "go"
                    | "c"
                    | "h"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "hpp"
                    | "hxx"
            ) && let Ok(rel) = path.strip_prefix(root)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn strip_rust_vis(line: &str) -> &str {
    let t = line.trim_start();
    if let Some(rest) = t.strip_prefix("pub") {
        let rest = rest.trim_start();
        if rest.starts_with('(')
            && let Some(end) = rest.find(')')
        {
            return rest[end + 1..].trim_start();
        }
        if t.starts_with("pub ") || t.starts_with("pub\t") {
            return rest;
        }
    }
    t
}

fn push_rust_use_targets(path_expr: &str, raw_refs: &mut Vec<String>) {
    let expr = path_expr.trim().trim_end_matches(';').trim();
    if expr.is_empty() {
        return;
    }
    // Expand simple `prefix::{a, b::c}`
    if let Some((prefix, inner)) = expr.split_once("::{")
        && let Some(items) = inner.strip_suffix('}')
    {
        for item in items.split(',') {
            let item = item.trim();
            if item.is_empty() || item == "self" {
                push_rust_use_targets(prefix, raw_refs);
            } else {
                push_rust_use_targets(&format!("{prefix}::{item}"), raw_refs);
            }
        }
        return;
    }
    let clean = expr.split(" as ").next().unwrap_or(expr).trim();
    if let Some(rest) = clean.strip_prefix("crate::") {
        let seg = rest.split("::").next().unwrap_or("").trim();
        if !seg.is_empty() && seg != "*" {
            raw_refs.push(format!("crate/{seg}"));
        }
    } else if let Some(rest) = clean.strip_prefix("self::") {
        let seg = rest.split("::").next().unwrap_or("").trim();
        if !seg.is_empty() && seg != "*" {
            raw_refs.push(format!("./{seg}"));
        }
    } else if let Some(rest) = clean.strip_prefix("super::") {
        let seg = rest.split("::").next().unwrap_or("").trim();
        if !seg.is_empty() && seg != "*" {
            raw_refs.push(format!("../{seg}"));
        }
    } else if clean.starts_with("alpha_") {
        let mut parts = clean.split("::");
        if let Some(crate_ident) = parts.next() {
            let crate_dir = crate_ident.replace('_', "-");
            raw_refs.push(format!("crates/{crate_dir}/src/lib"));
            if let Some(sub) = parts.next()
                && !sub.is_empty()
                && sub != "*"
                && !sub.starts_with('{')
            {
                raw_refs.push(format!("crates/{crate_dir}/src/{sub}"));
            }
        }
    }
}

fn extract_import_targets(rel: &str, content: &str, all_files: &BTreeSet<String>) -> Vec<String> {
    let mut targets = Vec::new();
    let dir_prefix = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let crate_src_root = rel
        .find("/src/")
        .map(|idx| format!("{}/src", &rel[..idx]))
        .or_else(|| rel.starts_with("src/").then(|| "src".to_string()));
    let mut raw_refs: Vec<String> = Vec::new();
    let mut pending_rust_use: Option<String> = None;

    for line in content.lines() {
        let t = line.trim();
        if let Some(mut buf) = pending_rust_use.take() {
            buf.push(' ');
            buf.push_str(t);
            if buf.contains(';') {
                if let Some(rest) = buf.strip_prefix("use ") {
                    push_rust_use_targets(rest, &mut raw_refs);
                }
            } else {
                pending_rust_use = Some(buf);
            }
            continue;
        }
        // JS/TS: import ... from '...' or require('...')
        for quote in ['\'', '"'] {
            if let Some(idx) = t.find("from ") {
                let rest = &t[idx + 5..].trim_start();
                if let Some(after) = rest.strip_prefix(quote)
                    && let Some(end) = after.find(quote)
                {
                    raw_refs.push(after[..end].to_string());
                }
            }
            if let Some(idx) = t.find("require(") {
                let rest = &t[idx + 8..].trim_start();
                if let Some(after) = rest.strip_prefix(quote)
                    && let Some(end) = after.find(quote)
                {
                    raw_refs.push(after[..end].to_string());
                }
            }
        }
        // Rust: [pub] mod foo; or [pub] use ...; (single or multi-line)
        let rust_t = strip_rust_vis(t);
        if let Some(rest) = rust_t.strip_prefix("mod ")
            && let Some(name) = rest.strip_suffix(';')
        {
            let m = name.trim();
            if !m.is_empty() && !m.contains(' ') {
                raw_refs.push(format!("./{m}"));
            }
        }
        if let Some(rest) = rust_t.strip_prefix("use ") {
            if rust_t.contains(';') {
                push_rust_use_targets(rest, &mut raw_refs);
            } else {
                pending_rust_use = Some(rust_t.to_string());
            }
        }
        // Python: from foo import ... or import foo
        if t.starts_with("from ") && t.contains(" import ") {
            let mod_part = t[5..]
                .split(" import ")
                .next()
                .unwrap_or("")
                .trim()
                .trim_start_matches('.');
            if !mod_part.is_empty() {
                raw_refs.push(mod_part.replace('.', "/"));
            }
        }
        // C/C++: #include "local/path.h" or #include <header.hpp>
        if let Some(rest) = t.strip_prefix("#include") {
            let inc = rest.trim();
            if let Some(inner) = inc.strip_prefix('"').and_then(|s| s.split('"').next()) {
                if !inner.is_empty() {
                    raw_refs.push(inner.replace('\\', "/"));
                }
            } else if let Some(inner) = inc.strip_prefix('<').and_then(|s| s.split('>').next())
                && !inner.is_empty()
            {
                raw_refs.push(inner.replace('\\', "/"));
            }
        }
    }

    for r in raw_refs {
        let mut norms = Vec::new();
        if r.starts_with("./") || r.starts_with("../") {
            let mut parts: Vec<&str> = if dir_prefix.is_empty() {
                Vec::new()
            } else {
                dir_prefix.split('/').collect()
            };
            for seg in r.split('/') {
                match seg {
                    "." | "" => {}
                    ".." => {
                        parts.pop();
                    }
                    s => parts.push(s),
                }
            }
            norms.push(parts.join("/"));
        } else if let Some(clean) = r.strip_prefix("crate/") {
            if let Some(ref root) = crate_src_root {
                norms.push(format!("{root}/{clean}"));
            }
            if !dir_prefix.is_empty() {
                norms.push(format!("{dir_prefix}/{clean}"));
            }
            norms.push(clean.to_string());
            norms.push(format!("src/{clean}"));
        } else {
            let clean = r.as_str();
            if !dir_prefix.is_empty() {
                norms.push(format!("{dir_prefix}/{clean}"));
            }
            norms.push(clean.to_string());
            norms.push(format!("include/{clean}"));
            norms.push(format!("src/{clean}"));
        }
        let mut matched = false;
        for norm in norms {
            let candidates = [
                norm.clone(),
                format!("{norm}.ts"),
                format!("{norm}.tsx"),
                format!("{norm}.js"),
                format!("{norm}.jsx"),
                format!("{norm}.rs"),
                format!("{norm}/mod.rs"),
                format!("{norm}.py"),
                format!("{norm}.go"),
                format!("{norm}.h"),
                format!("{norm}.hpp"),
                format!("{norm}.hxx"),
                format!("{norm}.c"),
                format!("{norm}.cpp"),
                format!("{norm}.cc"),
                format!("{norm}.cxx"),
                format!("{norm}/index.ts"),
                format!("{norm}/index.tsx"),
                format!("src/{norm}.rs"),
                format!("src/{norm}.ts"),
                format!("src/{norm}.tsx"),
            ];
            for cand in candidates {
                if cand != rel && all_files.contains(&cand) {
                    if !targets.contains(&cand) {
                        targets.push(cand);
                    }
                    matched = true;
                    break;
                }
            }
            if matched {
                break;
            }
        }
    }
    targets
}

pub fn repo_dependency_graph_from_path(repo_path: &Path) -> Result<DependencyGraphDto, ApiError> {
    repo_dependency_graph_from_path_opts(repo_path, false)
}

pub fn repo_dependency_graph_from_path_opts(
    repo_path: &Path,
    include_dot_folders: bool,
) -> Result<DependencyGraphDto, ApiError> {
    let mut files = Vec::new();
    collect_source_files(repo_path, repo_path, include_dot_folders, &mut files);
    files.sort();
    files.truncate(300);

    let file_set: BTreeSet<String> = files.iter().cloned().collect();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rev: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in &files {
        adj.insert(f.clone(), Vec::new());
        rev.insert(f.clone(), Vec::new());
    }

    for f in &files {
        if let Ok(content) = fs::read_to_string(repo_path.join(f)) {
            let imps = extract_import_targets(f, &content, &file_set);
            for target in &imps {
                rev.entry(target.clone()).or_default().push(f.clone());
            }
            adj.insert(f.clone(), imps);
        }
    }

    // Detect edges participating in any cycle via reachability check (to -> from)
    let mut cycle_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cycle_nodes: BTreeSet<String> = BTreeSet::new();
    for (u, neighbors) in &adj {
        for v in neighbors {
            let mut visited = BTreeSet::new();
            let mut stack = vec![v.clone()];
            let mut reaches_u = false;
            while let Some(cur) = stack.pop() {
                if &cur == u {
                    reaches_u = true;
                    break;
                }
                if visited.insert(cur.clone())
                    && let Some(nexts) = adj.get(&cur)
                {
                    for n in nexts {
                        stack.push(n.clone());
                    }
                }
            }
            if reaches_u {
                cycle_edges.insert((u.clone(), v.clone()));
                cycle_nodes.insert(u.clone());
                cycle_nodes.insert(v.clone());
            }
        }
    }

    let mut edges = Vec::new();
    for (u, neighbors) in &adj {
        for v in neighbors {
            edges.push(DepEdgeDto {
                from: u.clone(),
                to: v.clone(),
                circular: cycle_edges.contains(&(u.clone(), v.clone())),
            });
        }
    }

    let mut nodes = Vec::with_capacity(files.len());
    for f in &files {
        let mut blast = BTreeSet::new();
        let mut queue = std::collections::VecDeque::new();
        if let Some(direct) = rev.get(f) {
            for d in direct {
                if blast.insert(d.clone()) {
                    queue.push_back(d.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = rev.get(&cur) {
                for p in parents {
                    if blast.insert(p.clone()) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        let name = f.rsplit('/').next().unwrap_or(f).to_string();
        let group = f.split('/').next().unwrap_or("root").to_string();
        let imports_count = adj.get(f).map(|v| v.len()).unwrap_or(0);
        let blast_vec: Vec<String> = blast.into_iter().collect();
        nodes.push(DepNodeDto {
            id: f.clone(),
            name,
            group,
            imports_count,
            dependents_count: blast_vec.len(),
            blast_radius: blast_vec,
            in_cycle: cycle_nodes.contains(f),
        });
    }

    Ok(DependencyGraphDto {
        nodes,
        edges,
        cycle_count: cycle_edges.len(),
    })
}

#[tauri::command]
async fn repo_reveal_file(
    app: tauri::AppHandle,
    rel_path: String,
) -> Result<OpenFileResultDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_reveal_file_inner(&mut vault, &rel_path)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

pub fn repo_dependency_graph_inner(
    vault: &mut SessionVault,
) -> Result<DependencyGraphDto, ApiError> {
    let repo_path = require_session(vault)?.repo_path.clone();
    repo_dependency_graph_from_path(&repo_path)
}

#[tauri::command]
async fn repo_dependency_graph(
    app: tauri::AppHandle,
    include_dot_folders: Option<bool>,
) -> Result<DependencyGraphDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let repo_path = {
            let state = app.state::<Mutex<SessionVault>>();
            let mut vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            require_session(&mut vault)?.repo_path.clone()
        };
        repo_dependency_graph_from_path_opts(&repo_path, include_dot_folders.unwrap_or(false))
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffLineDto {
    pub kind: String,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkingDiffFileDto {
    pub path: String,
    pub status: String,
    pub additions: usize,
    pub deletions: usize,
    pub lines: Vec<DiffLineDto>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkingDiffDto {
    pub total_additions: usize,
    pub total_deletions: usize,
    pub files: Vec<WorkingDiffFileDto>,
}

fn compute_line_diff(old_bytes: &[u8], new_bytes: &[u8]) -> (usize, usize, Vec<DiffLineDto>) {
    let old_text = match std::str::from_utf8(old_bytes) {
        Ok(s) => s,
        Err(_) => {
            return (
                0,
                0,
                vec![DiffLineDto {
                    kind: "skip".to_string(),
                    old_line: None,
                    new_line: None,
                    text: "Binary file changed".to_string(),
                }],
            );
        }
    };
    let new_text = match std::str::from_utf8(new_bytes) {
        Ok(s) => s,
        Err(_) => {
            return (
                0,
                0,
                vec![DiffLineDto {
                    kind: "skip".to_string(),
                    old_line: None,
                    new_line: None,
                    text: "Binary file changed".to_string(),
                }],
            );
        }
    };

    if old_bytes.len() > 512 * 1024 || new_bytes.len() > 512 * 1024 {
        return (
            0,
            0,
            vec![DiffLineDto {
                kind: "skip".to_string(),
                old_line: None,
                new_line: None,
                text: "Diff too large to show".to_string(),
            }],
        );
    }

    let old_count = old_text.lines().count();
    let new_count = new_text.lines().count();
    if old_count > 10_000 || new_count > 10_000 {
        return (
            0,
            0,
            vec![DiffLineDto {
                kind: "skip".to_string(),
                old_line: None,
                new_line: None,
                text: "Diff too large to show".to_string(),
            }],
        );
    }

    #[derive(Clone)]
    struct RawOp {
        kind: &'static str,
        old_line: Option<usize>,
        new_line: Option<usize>,
        text: String,
    }
    let diff = similar::TextDiff::from_lines(old_text, new_text);
    let mut ops = Vec::new();
    let mut additions = 0usize;
    let mut deletions = 0usize;
    for change in diff.iter_all_changes() {
        let line = change.value().trim_end_matches(['\r', '\n']).to_string();
        match change.tag() {
            similar::ChangeTag::Equal => ops.push(RawOp {
                kind: "ctx",
                old_line: change.old_index().map(|i| i + 1),
                new_line: change.new_index().map(|i| i + 1),
                text: line,
            }),
            similar::ChangeTag::Delete => {
                deletions += 1;
                ops.push(RawOp {
                    kind: "del",
                    old_line: change.old_index().map(|i| i + 1),
                    new_line: None,
                    text: line,
                });
            }
            similar::ChangeTag::Insert => {
                additions += 1;
                ops.push(RawOp {
                    kind: "add",
                    old_line: None,
                    new_line: change.new_index().map(|i| i + 1),
                    text: line,
                });
            }
        }
    }

    // Keep 3 lines of context around every change, collapsing long unchanged runs.
    let mut keep = vec![false; ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        if op.kind != "ctx" {
            let start = idx.saturating_sub(3);
            let end = (idx + 4).min(ops.len());
            for k in &mut keep[start..end] {
                *k = true;
            }
        }
    }

    let mut out = Vec::new();
    let mut skipped = 0usize;
    for (idx, op) in ops.into_iter().enumerate() {
        if keep[idx] {
            if skipped > 0 {
                out.push(DiffLineDto {
                    kind: "skip".to_string(),
                    old_line: None,
                    new_line: None,
                    text: format!("+{skipped} unchanged lines"),
                });
                skipped = 0;
            }
            out.push(DiffLineDto {
                kind: op.kind.to_string(),
                old_line: op.old_line,
                new_line: op.new_line,
                text: op.text,
            });
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        out.push(DiffLineDto {
            kind: "skip".to_string(),
            old_line: None,
            new_line: None,
            text: format!("+{skipped} unchanged lines"),
        });
    }
    (additions, deletions, out)
}

#[tauri::command]
async fn repo_working_diff(app: tauri::AppHandle) -> Result<WorkingDiffDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = {
            let state = app.state::<Mutex<SessionVault>>();
            let vault = state
                .lock()
                .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
            extract_session_read_context(&vault)?
        };
        let repo = open_repo_for_read_context(&ctx)?;
        let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let head_oid = match read_head(&repo) {
            Ok(HeadTarget::Ref(ref_id)) => sm.head(&ref_id).map(|(_, oid)| oid),
            Ok(HeadTarget::Detached(oid)) => Some(oid),
            Err(_) => sm.heads().values().next().map(|(_, oid)| *oid),
        };
        let committed = match head_oid {
            Some(oid) => {
                checkout_snapshot(&repo, &oid).map_err(|e| ApiError::from_msg(e.to_string()))?
            }
            None => BTreeMap::new(),
        };
        let ws = scan_worktree(&ctx.repo_path)?;

        let mut total_additions = 0usize;
        let mut total_deletions = 0usize;
        let mut files = Vec::new();

        for (path, entry) in &ws {
            let new_bytes: &[u8] = match entry {
                WorkspaceEntry::File { data, .. } => data.as_slice(),
                WorkspaceEntry::Symlink { target } => target.as_bytes(),
            };
            match committed.get(path) {
                None => {
                    let (adds, dels, lines) = compute_line_diff(&[], new_bytes);
                    total_additions += adds;
                    total_deletions += dels;
                    files.push(WorkingDiffFileDto {
                        path: path.clone(),
                        status: "added".to_string(),
                        additions: adds,
                        deletions: dels,
                        lines,
                    });
                }
                Some(prev) => {
                    let old_bytes: &[u8] = match prev {
                        CheckedOutEntry::File { data, .. } => data.expose_plaintext(),
                        CheckedOutEntry::Symlink { target } => target.as_bytes(),
                    };
                    if old_bytes != new_bytes {
                        let (adds, dels, lines) = compute_line_diff(old_bytes, new_bytes);
                        total_additions += adds;
                        total_deletions += dels;
                        files.push(WorkingDiffFileDto {
                            path: path.clone(),
                            status: "modified".to_string(),
                            additions: adds,
                            deletions: dels,
                            lines,
                        });
                    }
                }
            }
        }
        for (path, prev) in &committed {
            if !ws.contains_key(path) {
                let old_bytes: &[u8] = match prev {
                    CheckedOutEntry::File { data, .. } => data.expose_plaintext(),
                    CheckedOutEntry::Symlink { target } => target.as_bytes(),
                };
                let (adds, dels, lines) = compute_line_diff(old_bytes, &[]);
                total_additions += adds;
                total_deletions += dels;
                files.push(WorkingDiffFileDto {
                    path: path.clone(),
                    status: "deleted".to_string(),
                    additions: adds,
                    deletions: dels,
                    lines,
                });
            }
        }

        Ok(WorkingDiffDto {
            total_additions,
            total_deletions,
            files,
        })
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_open_file(
    app: tauri::AppHandle,
    rel_path: String,
) -> Result<OpenFileResultDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_open_file_inner(&mut vault, &rel_path)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

fn validate_safe_rel_path(rel_path: &str) -> Result<PathBuf, ApiError> {
    let clean = rel_path.trim();
    if clean.is_empty() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: path cannot be empty",
        ));
    }
    if clean.contains('\\') || clean.starts_with('/') {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: invalid path separator or absolute path",
        ));
    }
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: drive-prefixed paths are not allowed",
        ));
    }
    let rel = Path::new(clean);
    if rel.is_absolute() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: absolute paths are not allowed",
        ));
    }
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s == "." || s == ".." || s.eq_ignore_ascii_case(REPO_DIR_NAME) {
                    return Err(ApiError::from_msg(
                        "ALPHA-E-STORE-001: cannot access .alpha or traversal path",
                    ));
                }
            }
            _ => {
                return Err(ApiError::from_msg(
                    "ALPHA-E-STORE-001: invalid path component",
                ));
            }
        }
    }
    Ok(rel.to_path_buf())
}

fn resolve_existing_safe_path(repo_path: &Path, rel_path: &str) -> Result<PathBuf, ApiError> {
    let rel = validate_safe_rel_path(rel_path)?;
    let root = fs::canonicalize(repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let target = fs::canonicalize(root.join(&rel))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let suffix = target
        .strip_prefix(&root)
        .map_err(|_| ApiError::from_msg("ALPHA-E-STORE-001: path escapes repository root"))?;
    for comp in suffix.components() {
        if let std::path::Component::Normal(part) = comp
            && part.to_string_lossy().eq_ignore_ascii_case(REPO_DIR_NAME)
        {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: cannot read/write inside .alpha",
            ));
        }
    }
    Ok(target)
}

#[tauri::command]
async fn repo_create_file(
    app: tauri::AppHandle,
    rel_path: String,
    is_dir: bool,
) -> Result<(), ApiError> {
    let rel = validate_safe_rel_path(&rel_path)?;
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let root = fs::canonicalize(&repo_path)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        let target = root.join(&rel);
        if target.exists() {
            return Err(ApiError::from_msg("ALPHA-E-STORE-001: path already exists"));
        }
        if is_dir {
            fs::create_dir_all(&target)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
                let canon_parent = fs::canonicalize(parent)
                    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
                if !canon_parent.starts_with(&root) {
                    return Err(ApiError::from_msg(
                        "ALPHA-E-STORE-001: path escapes repository root",
                    ));
                }
            }
            fs::write(&target, b"")
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[derive(Serialize, serde::Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TrashItemDto {
    pub id: String,
    pub original_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub deleted_at_ms: u64,
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::metadata(path) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

fn trash_dir_for_root(root: &Path) -> PathBuf {
    root.join(REPO_DIR_NAME).join("trash")
}

fn validate_trash_id(trash_id: &str) -> Result<&str, ApiError> {
    let trimmed = trash_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(ApiError::from_msg("ALPHA-E-STORE-001: invalid trash id"));
    }
    Ok(trimmed)
}

pub fn repo_delete_file_in_root(
    repo_path: &Path,
    rel_path: &str,
) -> Result<TrashItemDto, ApiError> {
    let rel = validate_safe_rel_path(rel_path)?;
    let root = fs::canonicalize(repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let target = fs::canonicalize(root.join(&rel))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if !target.starts_with(&root) || target == root {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: path escapes repository root",
        ));
    }
    let is_dir = target.is_dir();
    let size_bytes = dir_size_bytes(&target);
    let now_ms = unix_now_ms();
    let trash_dir = trash_dir_for_root(&root);
    fs::create_dir_all(&trash_dir)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;

    let mut seq = 0u32;
    let id = loop {
        let candidate = format!("{now_ms}-{seq}");
        if !trash_dir.join(format!("{candidate}.meta.json")).exists() {
            break candidate;
        }
        seq = seq.saturating_add(1);
    };

    let normalized_rel = rel.to_string_lossy().replace('\\', "/");
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| normalized_rel.clone());
    let dto = TrashItemDto {
        id: id.clone(),
        original_path: normalized_rel,
        name,
        is_dir,
        size_bytes,
        deleted_at_ms: now_ms,
    };

    let payload_path = trash_dir.join(format!("{id}.payload"));
    fs::rename(&target, &payload_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;

    let meta_bytes = serde_json::to_vec_pretty(&dto)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-FORMAT-001: {e}")))?;
    if let Err(e) = fs::write(trash_dir.join(format!("{id}.meta.json")), meta_bytes) {
        let _ = fs::rename(&payload_path, &target);
        return Err(ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")));
    }
    Ok(dto)
}

pub fn repo_trash_list_in_root(repo_path: &Path) -> Result<Vec<TrashItemDto>, ApiError> {
    let trash_dir = trash_dir_for_root(repo_path);
    if !trash_dir.exists() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let rd = fs::read_dir(&trash_dir)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".meta.json"))
            && let Ok(bytes) = fs::read(&p)
            && let Ok(dto) = serde_json::from_slice::<TrashItemDto>(&bytes)
            && trash_dir.join(format!("{}.payload", dto.id)).exists()
        {
            items.push(dto);
        }
    }
    items.sort_by(|a, b| {
        b.deleted_at_ms
            .cmp(&a.deleted_at_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(items)
}

pub fn repo_trash_restore_in_root(repo_path: &Path, trash_id: &str) -> Result<String, ApiError> {
    let id = validate_trash_id(trash_id)?;
    let root = fs::canonicalize(repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let trash_dir = trash_dir_for_root(&root);
    let meta_path = trash_dir.join(format!("{id}.meta.json"));
    let payload_path = trash_dir.join(format!("{id}.payload"));
    if !meta_path.exists() || !payload_path.exists() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: recycle bin item not found",
        ));
    }
    let meta_bytes =
        fs::read(&meta_path).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let dto: TrashItemDto = serde_json::from_slice(&meta_bytes)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-FORMAT-001: {e}")))?;
    let rel = validate_safe_rel_path(&dto.original_path)?;
    let dest = root.join(&rel);
    if dest.exists() {
        return Err(ApiError::from_msg(format!(
            "ALPHA-E-STORE-001: cannot restore — '{}' already exists",
            dto.original_path
        )));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    }
    fs::rename(&payload_path, &dest)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let _ = fs::remove_file(&meta_path);
    Ok(dto.original_path)
}

pub fn repo_trash_purge_in_root(
    repo_path: &Path,
    trash_id: Option<&str>,
) -> Result<usize, ApiError> {
    let trash_dir = trash_dir_for_root(repo_path);
    if !trash_dir.exists() {
        return Ok(0);
    }
    match trash_id {
        Some(raw_id) => {
            let id = validate_trash_id(raw_id)?;
            let meta_path = trash_dir.join(format!("{id}.meta.json"));
            let payload_path = trash_dir.join(format!("{id}.payload"));
            let mut removed = 0usize;
            if payload_path.exists() {
                if payload_path.is_dir() {
                    fs::remove_dir_all(&payload_path)
                        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
                } else {
                    fs::remove_file(&payload_path)
                        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
                }
                removed = 1;
            }
            if meta_path.exists() {
                let _ = fs::remove_file(&meta_path);
                removed = 1;
            }
            Ok(removed)
        }
        None => {
            let items = repo_trash_list_in_root(repo_path)?;
            let count = items.len();
            for item in items {
                let _ = repo_trash_purge_in_root(repo_path, Some(&item.id))?;
            }
            Ok(count)
        }
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SearchMatchDto {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub match_len: usize,
    pub preview: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FuzzyFileMatchDto {
    pub path: String,
    pub score: u32,
    pub indices: Vec<u32>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BinaryFileDto {
    pub path: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub bytes: Vec<u8>,
    pub is_executable_or_script: bool,
}

fn is_executable_or_script_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        ext.as_str(),
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "command"
            | "app"
            | "exe"
            | "bat"
            | "cmd"
            | "ps1"
            | "py"
            | "rb"
            | "pl"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "mts"
            | "pkg"
            | "dmg"
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path)
            && !meta.is_dir()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return true;
        }
    }
    false
}

fn mime_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/bmp",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "aac" => "audio/aac",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "md" | "mdx" => "text/markdown",
        "json" => "application/json",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        _ => "application/octet-stream",
    }
}

pub fn repo_rename_path_in_root(
    repo_path: &Path,
    old_rel: &str,
    new_rel: &str,
) -> Result<(), ApiError> {
    let old_p = validate_safe_rel_path(old_rel)?;
    let new_p = validate_safe_rel_path(new_rel)?;
    let root = fs::canonicalize(repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let src = fs::canonicalize(root.join(&old_p))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if !src.starts_with(&root) || src == root {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: source escapes repository root",
        ));
    }
    let dest = root.join(&new_p);
    if dest.exists() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: destination already exists",
        ));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        if !canon_parent.starts_with(&root) {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: destination escapes repository root",
            ));
        }
    }
    fs::rename(&src, &dest).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), ApiError> {
    fs::create_dir_all(dst).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    for entry in fs::read_dir(src)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?
        .flatten()
    {
        let p = entry.path();
        if entry.file_name().to_string_lossy() == REPO_DIR_NAME {
            continue;
        }
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else {
            fs::copy(&p, &target)
                .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        }
    }
    Ok(())
}

pub fn repo_copy_path_in_root(
    repo_path: &Path,
    src_rel: &str,
    dest_rel: &str,
) -> Result<(), ApiError> {
    let src_p = validate_safe_rel_path(src_rel)?;
    let dest_p = validate_safe_rel_path(dest_rel)?;
    let root = fs::canonicalize(repo_path)
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    let src = fs::canonicalize(root.join(&src_p))
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if !src.starts_with(&root) || src == root {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: source escapes repository root",
        ));
    }
    let dest = root.join(&dest_p);
    if dest.exists() {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: destination already exists",
        ));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        if !canon_parent.starts_with(&root) {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: destination escapes repository root",
            ));
        }
    }
    if src.is_dir() {
        copy_dir_recursive(&src, &dest)
    } else {
        fs::copy(&src, &dest)
            .map(|_| ())
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))
    }
}

static SEARCH_GENERATION: AtomicU64 = AtomicU64::new(0);

fn escape_literal_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub fn repo_search_files_in_root(
    repo_path: &Path,
    query: &str,
    case_sensitive: bool,
) -> Result<Vec<SearchMatchDto>, ApiError> {
    repo_search_files_in_root_with_gen(repo_path, query, case_sensitive, None)
}

fn repo_search_files_in_root_with_gen(
    repo_path: &Path,
    query: &str,
    case_sensitive: bool,
    expected_gen: Option<u64>,
) -> Result<Vec<SearchMatchDto>, ApiError> {
    let mut q = query.trim();
    if let Some(stripped) = q.strip_prefix('%') {
        q = stripped.trim();
    }
    if q.is_empty() {
        return Ok(Vec::new());
    }
    let pattern = escape_literal_regex(q);
    let matcher = grep_regex::RegexMatcherBuilder::new()
        .case_insensitive(!case_sensitive)
        .build(&pattern)
        .map_err(|e| {
            ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: invalid search pattern: {e}"))
        })?;

    let matches: Mutex<Vec<SearchMatchDto>> = Mutex::new(Vec::new());
    let repo_root = repo_path.to_path_buf();

    let mut walker = ignore::WalkBuilder::new(repo_path);
    walker
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .add_custom_ignore_filename(".alphaignore")
        .max_filesize(Some(1024 * 1024))
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !is_always_ignored_name(&name)
                && name != ".git"
                && name != "target"
                && name != "node_modules"
        });

    walker.build_parallel().run(|| {
        let matcher = matcher.clone();
        let matches = &matches;
        let repo_root = &repo_root;
        let mut searcher = grep_searcher::SearcherBuilder::new()
            .binary_detection(grep_searcher::BinaryDetection::quit(b'\x00'))
            .line_number(true)
            .build();

        Box::new(move |result| {
            if let Some(gen_id) = expected_gen
                && SEARCH_GENERATION.load(Ordering::Relaxed) != gen_id
            {
                return ignore::WalkState::Quit;
            }
            if let Ok(guard) = matches.lock()
                && guard.len() >= 100
            {
                return ignore::WalkState::Quit;
            }
            let Ok(entry) = result else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                return ignore::WalkState::Continue;
            }
            let p = entry.path();
            let rel = p
                .strip_prefix(repo_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| entry.file_name().to_string_lossy().into_owned());

            let mut file_hits: Vec<SearchMatchDto> = Vec::new();
            let _ = searcher.search_path(
                &matcher,
                p,
                grep_searcher::sinks::UTF8(|line_num, line_str| {
                    if file_hits.len() >= 25 {
                        return Ok(false);
                    }
                    let trimmed_line = line_str.trim_end_matches(['\r', '\n']);
                    let (col, mlen) = if case_sensitive {
                        trimmed_line
                            .find(q)
                            .map(|c| (c + 1, q.len()))
                            .unwrap_or((1, q.len()))
                    } else {
                        trimmed_line
                            .to_lowercase()
                            .find(&q.to_lowercase())
                            .map(|c| (c + 1, q.len()))
                            .unwrap_or((1, q.len()))
                    };
                    let preview = if trimmed_line.len() > 160 {
                        let mut end = 160;
                        while end > 0 && !trimmed_line.is_char_boundary(end) {
                            end -= 1;
                        }
                        format!("{}…", &trimmed_line[..end])
                    } else {
                        trimmed_line.to_string()
                    };
                    file_hits.push(SearchMatchDto {
                        path: rel.clone(),
                        line: line_num as usize,
                        column: col,
                        match_len: mlen,
                        preview,
                    });
                    Ok(true)
                }),
            );

            if !file_hits.is_empty()
                && let Ok(mut guard) = matches.lock()
            {
                let remaining = 100usize.saturating_sub(guard.len());
                guard.extend(file_hits.into_iter().take(remaining));
                if guard.len() >= 100 {
                    return ignore::WalkState::Quit;
                }
            }
            ignore::WalkState::Continue
        })
    });

    let mut out = matches.into_inner().unwrap_or_default();
    out.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));
    Ok(out)
}

pub fn repo_fuzzy_files_in_root(
    repo_path: &Path,
    query: &str,
    expected_gen: Option<u64>,
) -> Result<Vec<FuzzyFileMatchDto>, ApiError> {
    let q = query.trim();
    let collected: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let repo_root = repo_path.to_path_buf();

    let mut walker = ignore::WalkBuilder::new(repo_path);
    walker
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .add_custom_ignore_filename(".alphaignore")
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !is_always_ignored_name(&name)
                && name != ".git"
                && name != "target"
                && name != "node_modules"
        });

    walker.build_parallel().run(|| {
        let collected = &collected;
        let repo_root = &repo_root;
        Box::new(move |result| {
            if let Some(gen_id) = expected_gen
                && SEARCH_GENERATION.load(Ordering::Relaxed) != gen_id
            {
                return ignore::WalkState::Quit;
            }
            let Ok(entry) = result else {
                return ignore::WalkState::Continue;
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                return ignore::WalkState::Continue;
            }
            let rel = entry
                .path()
                .strip_prefix(repo_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| entry.file_name().to_string_lossy().into_owned());
            if let Ok(mut guard) = collected.lock() {
                if guard.len() >= 10_000 {
                    return ignore::WalkState::Quit;
                }
                guard.push(rel);
            }
            ignore::WalkState::Continue
        })
    });

    if let Some(gen_id) = expected_gen
        && SEARCH_GENERATION.load(Ordering::Relaxed) != gen_id
    {
        return Ok(Vec::new());
    }

    let paths = collected.into_inner().unwrap_or_default();
    if q.is_empty() {
        let mut sorted = paths;
        sorted.sort();
        return Ok(sorted
            .into_iter()
            .take(50)
            .map(|path| FuzzyFileMatchDto {
                path,
                score: 0,
                indices: Vec::new(),
            })
            .collect());
    }

    let mut matcher = nucleo_matcher::Matcher::new(nucleo_matcher::Config::DEFAULT.match_paths());
    let pattern = nucleo_matcher::pattern::Pattern::parse(
        q,
        nucleo_matcher::pattern::CaseMatching::Smart,
        nucleo_matcher::pattern::Normalization::Smart,
    );
    let mut buf = Vec::new();
    let mut scored: Vec<FuzzyFileMatchDto> = Vec::new();
    for path in paths {
        let mut indices = Vec::new();
        let hay = nucleo_matcher::Utf32Str::new(&path, &mut buf);
        if let Some(score) = pattern.indices(hay, &mut matcher, &mut indices) {
            scored.push(FuzzyFileMatchDto {
                path,
                score,
                indices,
            });
        }
    }
    scored.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
    scored.truncate(50);
    Ok(scored)
}

#[tauri::command]
async fn repo_rename_path(
    app: tauri::AppHandle,
    old_rel: String,
    new_rel: String,
) -> Result<(), ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_rename_path_in_root(&repo_path, &old_rel, &new_rel)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_copy_path(
    app: tauri::AppHandle,
    src_rel: String,
    dest_rel: String,
) -> Result<(), ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_copy_path_in_root(&repo_path, &src_rel, &dest_rel)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_search_files(
    app: tauri::AppHandle,
    query: String,
    case_sensitive: Option<bool>,
    request_id: Option<u64>,
) -> Result<Vec<SearchMatchDto>, ApiError> {
    if let Some(id) = request_id {
        SEARCH_GENERATION.store(id, Ordering::Relaxed);
    }
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_search_files_in_root_with_gen(
            &repo_path,
            &query,
            case_sensitive.unwrap_or(false),
            request_id,
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_fuzzy_files(
    app: tauri::AppHandle,
    query: String,
    request_id: Option<u64>,
) -> Result<Vec<FuzzyFileMatchDto>, ApiError> {
    if let Some(id) = request_id {
        SEARCH_GENERATION.store(id, Ordering::Relaxed);
    }
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_fuzzy_files_in_root(&repo_path, &query, request_id)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_read_file_bytes(
    app: tauri::AppHandle,
    rel_path: String,
) -> Result<BinaryFileDto, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let target = resolve_existing_safe_path(&repo_path, &rel_path)?;
        let meta = fs::metadata(&target)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        if meta.len() > 32 * 1024 * 1024 {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: file exceeds 32 MB viewer limit",
            ));
        }
        let bytes =
            fs::read(&target).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
        Ok(BinaryFileDto {
            path: rel_path,
            mime_type: mime_type_for_path(&target).to_string(),
            size_bytes: meta.len(),
            bytes,
            is_executable_or_script: is_executable_or_script_path(&target),
        })
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_list_apps_for_file(
    app: tauri::AppHandle,
    rel_path: String,
) -> Result<Vec<alpha_macos::MacAppInfo>, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let target = resolve_existing_safe_path(&repo_path, &rel_path)?;
        Ok(alpha_macos::list_apps_for_file(&target))
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_open_with_app(
    app: tauri::AppHandle,
    rel_path: String,
    app_bundle_path: String,
) -> Result<(), ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let target = resolve_existing_safe_path(&repo_path, &rel_path)?;
        let app_path = PathBuf::from(&app_bundle_path);
        if !app_path.exists() {
            return Err(ApiError::from_msg(
                "ALPHA-E-STORE-001: application not found",
            ));
        }
        alpha_macos::open_file_with_app(&target, &app_path)
            .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-001: {e}")))
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_delete_file(
    app: tauri::AppHandle,
    rel_path: String,
) -> Result<TrashItemDto, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || repo_delete_file_in_root(&repo_path, &rel_path))
        .await
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_trash_list(app: tauri::AppHandle) -> Result<Vec<TrashItemDto>, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || repo_trash_list_in_root(&repo_path))
        .await
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_trash_restore(app: tauri::AppHandle, trash_id: String) -> Result<String, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || repo_trash_restore_in_root(&repo_path, &trash_id))
        .await
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_trash_purge(
    app: tauri::AppHandle,
    trash_id: Option<String>,
) -> Result<usize, ApiError> {
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_trash_purge_in_root(&repo_path, trash_id.as_deref())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

fn repo_read_file_in_root(repo_path: &Path, rel_path: &str) -> Result<String, ApiError> {
    let target = resolve_existing_safe_path(repo_path, rel_path)?;
    let meta =
        fs::metadata(&target).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    if meta.len() > 512 * 1024 {
        return Err(ApiError::from_msg(
            "ALPHA-E-STORE-001: file exceeds 512 KB inline editor limit",
        ));
    }
    let bytes =
        fs::read(&target).map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))?;
    String::from_utf8(bytes)
        .map_err(|_| ApiError::from_msg("ALPHA-E-STORE-001: binary file cannot be edited inline"))
}

fn repo_write_file_in_root(
    repo_path: &Path,
    rel_path: &str,
    content: &str,
) -> Result<(), ApiError> {
    let target = resolve_existing_safe_path(repo_path, rel_path)?;
    fs::write(&target, content.as_bytes())
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-STORE-001: {e}")))
}

#[tauri::command]
async fn repo_read_file(app: tauri::AppHandle, rel_path: String) -> Result<String, ApiError> {
    let _ = validate_safe_rel_path(&rel_path)?;
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || repo_read_file_in_root(&repo_path, &rel_path))
        .await
        .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn repo_write_file(
    app: tauri::AppHandle,
    rel_path: String,
    content: String,
) -> Result<(), ApiError> {
    let _ = validate_safe_rel_path(&rel_path)?;
    let repo_path = {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        require_session(&mut vault)?.repo_path.clone()
    };
    tauri::async_runtime::spawn_blocking(move || {
        repo_write_file_in_root(&repo_path, &rel_path, &content)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn identity_import_labeled(
    app: tauri::AppHandle,
    input: String,
    label: Option<String>,
) -> Result<IdentityShowDto, ApiError> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<Mutex<SessionVault>>();
        let vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        identity_import_labeled_inner(&vault, &input, label.as_deref())
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

fn policy_to_dto(pm: &alpha_store::PolicyManifest, my_node_id: &str) -> PolicyDto {
    let my_role = pm
        .role_of(my_node_id)
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| "Reader".to_string());
    PolicyDto {
        version: pm.version,
        my_node_id: my_node_id.to_string(),
        my_role,
        members: pm
            .members
            .iter()
            .map(|m| MemberDto {
                node_id: m.node_id.clone(),
                display_name: m.display_name.clone(),
                role: m.role.as_str().to_string(),
                teams: m.teams.clone(),
                branch_scopes: m.branch_scopes.clone(),
            })
            .collect(),
        teams: pm
            .teams
            .iter()
            .map(|t| TeamDto {
                name: t.name.clone(),
                lead_node_id: t.lead_node_id.clone(),
                member_node_ids: t.member_node_ids.clone(),
                allowed_branch_patterns: t.allowed_branch_patterns.clone(),
            })
            .collect(),
        branch_rules: pm
            .branch_rules
            .iter()
            .map(|r| BranchRuleDto {
                pattern: r.pattern.clone(),
                required_role_to_push: r.required_role_to_push.as_str().to_string(),
                min_approvals: r.min_approvals,
                required_approver_roles: r
                    .required_approver_roles
                    .iter()
                    .map(|role| role.as_str().to_string())
                    .collect(),
                allowed_teams: r.allowed_teams.clone(),
            })
            .collect(),
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn extract_policy_ctx(
    state: &tauri::State<'_, Mutex<SessionVault>>,
) -> Result<(PathBuf, String, SecretKey), ApiError> {
    let mut vault = state
        .lock()
        .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
    let s = require_session(&mut vault)?;
    let alpha_dir = s.repo.alpha_dir();
    let id = s
        .repo
        .keystore()
        .get_identity_keys()
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let nid = hex_encode(&id.signing_public);
    let sk = SecretKey::from_bytes(*id.signing_secret.expose_secret());
    Ok((alpha_dir, nid, sk))
}

#[tauri::command]
async fn policy_get(state: tauri::State<'_, Mutex<SessionVault>>) -> Result<PolicyDto, ApiError> {
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let pm = alpha_store::load_or_init_policy(&alpha_dir, &nid, &sk, unix_now_ms())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        Ok(policy_to_dto(&pm, &nid))
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

pub struct PolicyMemberInput<'a> {
    pub node_id: &'a str,
    pub display_name: &'a str,
    pub role: &'a str,
    pub teams: Vec<String>,
    pub branch_scopes: Vec<String>,
}

pub fn policy_set_member_in_dir(
    alpha_dir: &Path,
    actor_nid: &str,
    sk: &SecretKey,
    input: PolicyMemberInput<'_>,
) -> Result<PolicyDto, ApiError> {
    let parsed_role =
        alpha_store::Role::parse(input.role).map_err(|e| ApiError::from_msg(e.to_string()))?;
    let mut pm = alpha_store::load_or_init_policy(alpha_dir, actor_nid, sk, unix_now_ms())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let clean_id = input.node_id.trim().to_string();
    let owner_count = pm
        .members
        .iter()
        .filter(|m| m.role == alpha_store::Role::Owner)
        .count();
    if let Some(existing) = pm.members.iter_mut().find(|m| m.node_id == clean_id) {
        if existing.role == alpha_store::Role::Owner
            && parsed_role != alpha_store::Role::Owner
            && owner_count <= 1
        {
            return Err(ApiError::from_msg(
                "ALPHA-E-AUTH-004: cannot change the last Owner's role — promote another Owner first",
            ));
        }
        existing.role = parsed_role;
        if !input.display_name.trim().is_empty() {
            existing.display_name = input.display_name.trim().to_string();
        }
        existing.teams = input.teams;
        existing.branch_scopes = input.branch_scopes;
    } else {
        pm.members.push(alpha_store::MemberRecord {
            node_id: clean_id.clone(),
            display_name: if input.display_name.trim().is_empty() {
                clean_id.chars().take(12).collect()
            } else {
                input.display_name.trim().to_string()
            },
            role: parsed_role,
            teams: input.teams,
            branch_scopes: input.branch_scopes,
            added_by: actor_nid.to_string(),
            added_at_ms: unix_now_ms(),
        });
    }
    pm.version += 1;
    alpha_store::save_policy(alpha_dir, &mut pm, actor_nid, sk)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(policy_to_dto(&pm, actor_nid))
}

pub fn policy_remove_member_in_dir(
    alpha_dir: &Path,
    actor_nid: &str,
    sk: &SecretKey,
    node_id: &str,
) -> Result<PolicyDto, ApiError> {
    let mut pm = alpha_store::load_or_init_policy(alpha_dir, actor_nid, sk, unix_now_ms())
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    let clean_id = node_id.trim();
    let owner_count = pm
        .members
        .iter()
        .filter(|m| m.role == alpha_store::Role::Owner)
        .count();
    if pm
        .members
        .iter()
        .any(|m| m.node_id == clean_id && m.role == alpha_store::Role::Owner)
        && owner_count <= 1
    {
        return Err(ApiError::from_msg(
            "ALPHA-E-AUTH-004: cannot remove the last Owner — add another Owner first",
        ));
    }
    pm.members.retain(|m| m.node_id != clean_id);
    pm.version += 1;
    alpha_store::save_policy(alpha_dir, &mut pm, actor_nid, sk)
        .map_err(|e| ApiError::from_msg(e.to_string()))?;
    Ok(policy_to_dto(&pm, actor_nid))
}

#[tauri::command]
async fn policy_add_member(
    state: tauri::State<'_, Mutex<SessionVault>>,
    node_id: String,
    display_name: String,
    role: String,
    teams: Vec<String>,
    branch_scopes: Vec<String>,
) -> Result<PolicyDto, ApiError> {
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        policy_set_member_in_dir(
            &alpha_dir,
            &nid,
            &sk,
            PolicyMemberInput {
                node_id: &node_id,
                display_name: &display_name,
                role: &role,
                teams,
                branch_scopes,
            },
        )
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

#[tauri::command]
async fn policy_remove_member(
    state: tauri::State<'_, Mutex<SessionVault>>,
    node_id: String,
) -> Result<PolicyDto, ApiError> {
    // Check last-owner invariant before rotating epoch key.
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    {
        let pm = alpha_store::load_or_init_policy(&alpha_dir, &nid, &sk, unix_now_ms())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let clean_id = node_id.trim();
        let owner_count = pm
            .members
            .iter()
            .filter(|m| m.role == alpha_store::Role::Owner)
            .count();
        if pm
            .members
            .iter()
            .any(|m| m.node_id == clean_id && m.role == alpha_store::Role::Owner)
            && owner_count <= 1
        {
            return Err(ApiError::from_msg(
                "ALPHA-E-AUTH-004: cannot remove the last Owner — add another Owner first",
            ));
        }
    }
    // Rotate epoch key first; block member removal if rotation fails.
    let (alpha_dir, nid, sk) = {
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        let _ = repo_rotate_epoch_inner(&mut vault)?;
        if let Some(ref s) = vault.session
            && let Some(ref node) = s.p2p_node
        {
            let clean = node_id.strip_prefix("alpha-id:").unwrap_or(&node_id);
            if let Ok(pk) = hex_decode_32(clean) {
                node.disallow_peer(pk);
            }
        }
        drop(vault);
        extract_policy_ctx(&state)?
    };
    tauri::async_runtime::spawn_blocking(move || {
        policy_remove_member_in_dir(&alpha_dir, &nid, &sk, &node_id)
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

pub fn repo_leave_and_remove_inner(
    vault: &mut SessionVault,
    remove_from_project: bool,
    delete_vault: bool,
) -> Result<RepoRemoveReportDto, ApiError> {
    let (repo_path, alpha_dir) = {
        let s = require_session(vault)?;
        if let Some(ref node) = s.p2p_node {
            let (nid, _) = s
                .repo
                .keystore()
                .get_identity_keys()
                .map(|id| (hex_encode(&id.signing_public), ()))
                .unwrap_or_default();
            if let Ok(pk) = hex_decode_32(&nid) {
                node.disallow_peer(pk);
            }
        }
        (s.repo_path.clone(), s.repo.alpha_dir())
    };

    // As an independent node, detach locally without requiring approval from any other peer:
    // disconnect P2P/watchers, clear replica sync links, lock vault, remove from local projects,
    // and optionally remove `.alpha` vault data while preserving working tree files.
    let repo_path_str = repo_path.to_string_lossy().to_string();
    vault.lock();

    if !delete_vault {
        let _ = fs::remove_file(replica_keys_path(&alpha_dir));
        let _ = fs::remove_file(alpha_dir.join("replicas.cbor"));
    }

    let removed_from_index = if remove_from_project {
        vault_project_index_store(vault)
            .remove(&repo_path_str)
            .map_err(|e| ApiError::from_msg(e.to_string()))?
    } else {
        false
    };

    let vault_deleted = if delete_vault {
        remove_alpha_vault_dir(&repo_path)?
    } else {
        false
    };

    let note = if vault_deleted {
        Some(
            "Node disconnected, local .alpha vault deleted, and project removed (working files kept)."
                .to_string(),
        )
    } else {
        Some("Your node has independently left and stopped syncing this repository.".to_string())
    };

    Ok(RepoRemoveReportDto {
        removed_from_index,
        removed_from_policy: false,
        vault_deleted,
        note,
    })
}

#[tauri::command]
async fn repo_leave_and_remove(
    app: tauri::AppHandle,
    state: tauri::State<'_, Mutex<SessionVault>>,
    remove_from_project: bool,
    delete_vault: bool,
) -> Result<RepoRemoveReportDto, ApiError> {
    let mgr = app.state::<terminal::TerminalManager>();
    let _ = mgr.close_all();
    let _ = app.state::<runner::RunnerManager>().cancel_all();
    app.state::<agents::RepoWatcherState>().stop();
    let app_clone = app.clone();
    let _ = &state;
    tauri::async_runtime::spawn_blocking(move || {
        let vault_state = app_clone.state::<Mutex<SessionVault>>();
        let mut vault = vault_state
            .lock()
            .map_err(|_| ApiError::from_msg("ALPHA-E-DESKTOP-002: vault mutex poisoned"))?;
        repo_leave_and_remove_inner(&mut vault, remove_from_project, delete_vault)
    })
    .await
    .map_err(|e| ApiError::from_msg(format!("ALPHA-E-DESKTOP-002: {e}")))?
}

#[tauri::command]
async fn policy_create_team(
    state: tauri::State<'_, Mutex<SessionVault>>,
    name: String,
    lead_node_id: String,
    allowed_branch_patterns: Vec<String>,
) -> Result<PolicyDto, ApiError> {
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut pm = alpha_store::load_or_init_policy(&alpha_dir, &nid, &sk, unix_now_ms())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let clean_name = name.trim().to_string();
        if pm.teams.iter().any(|t| t.name == clean_name) {
            return Err(ApiError::from_msg(format!(
                "ALPHA-E-STORE-014: team `{clean_name}` already exists"
            )));
        }
        pm.teams.push(alpha_store::TeamRecord {
            name: clean_name,
            lead_node_id: lead_node_id.clone(),
            member_node_ids: vec![lead_node_id],
            allowed_branch_patterns,
        });
        pm.version += 1;
        alpha_store::save_policy(&alpha_dir, &mut pm, &nid, &sk)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        Ok(policy_to_dto(&pm, &nid))
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

#[tauri::command]
async fn policy_add_team_member(
    state: tauri::State<'_, Mutex<SessionVault>>,
    team_name: String,
    node_id: String,
) -> Result<PolicyDto, ApiError> {
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut pm = alpha_store::load_or_init_policy(&alpha_dir, &nid, &sk, unix_now_ms())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let team = pm
            .teams
            .iter_mut()
            .find(|t| t.name == team_name)
            .ok_or_else(|| {
                ApiError::from_msg(format!("ALPHA-E-STORE-014: team not found: {team_name}"))
            })?;
        if !team.member_node_ids.iter().any(|id| id == &node_id) {
            team.member_node_ids.push(node_id.clone());
        }
        if let Some(m) = pm.members.iter_mut().find(|m| m.node_id == node_id)
            && !m.teams.iter().any(|t| t == &team_name)
        {
            m.teams.push(team_name);
        }
        pm.version += 1;
        alpha_store::save_policy(&alpha_dir, &mut pm, &nid, &sk)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        Ok(policy_to_dto(&pm, &nid))
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

#[tauri::command]
async fn policy_protect_branch(
    state: tauri::State<'_, Mutex<SessionVault>>,
    pattern: String,
    required_role_to_push: String,
    min_approvals: u32,
    allowed_teams: Vec<String>,
) -> Result<PolicyDto, ApiError> {
    let (alpha_dir, nid, sk) = extract_policy_ctx(&state)?;
    tauri::async_runtime::spawn_blocking(move || {
        let role = alpha_store::Role::parse(&required_role_to_push)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let mut pm = alpha_store::load_or_init_policy(&alpha_dir, &nid, &sk, unix_now_ms())
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        let rule = alpha_store::BranchRule {
            pattern: pattern.trim().to_string(),
            required_role_to_push: role,
            min_approvals,
            required_approver_roles: vec![role, alpha_store::Role::Owner],
            allowed_teams,
        };
        if let Some(existing) = pm
            .branch_rules
            .iter_mut()
            .find(|r| r.pattern == rule.pattern)
        {
            *existing = rule;
        } else {
            pm.branch_rules.push(rule);
        }
        pm.version += 1;
        alpha_store::save_policy(&alpha_dir, &mut pm, &nid, &sk)
            .map_err(|e| ApiError::from_msg(e.to_string()))?;
        Ok(policy_to_dto(&pm, &nid))
    })
    .await
    .map_err(|e| ApiError::from_msg(e.to_string()))?
}

fn run_auto_pull_lock_free(app: &tauri::AppHandle) -> SyncStatusEvent {
    let now = unix_now_ms();
    let (repo_path, pw, replicas, node, prev_head, identity_seed) = {
        let state = app.state::<Mutex<SessionVault>>();
        let Ok(mut vault) = state.try_lock() else {
            return SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(now),
                behind_count: 0,
                updated: false,
                error: None,
            };
        };
        let Some(ref mut s) = vault.session else {
            return SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: None,
            };
        };
        let replicas: Vec<String> = s
            .storage_entries
            .iter()
            .filter_map(|n| n.url.clone())
            .collect();
        let has_pending = s
            .p2p_node
            .as_ref()
            .is_some_and(|n| n.has_pending_incoming());
        if replicas.is_empty() && !has_pending {
            return SyncStatusEvent {
                state: "synced".to_string(),
                phase: "synced".to_string(),
                progress_pct: 100,
                last_synced_at: Some(now),
                behind_count: 0,
                updated: false,
                error: None,
            };
        }
        let Some(node) = s.p2p_node.take() else {
            return SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: None,
            };
        };
        let repo_path = s.repo_path.clone();
        let pw = s.passphrase.clone();
        let prev_head = current_head_oid(&s.repo);
        drop(vault);
        let id_seed = {
            let Ok(v2) = state.lock() else {
                return SyncStatusEvent {
                    state: "offline".to_string(),
                    phase: "offline".to_string(),
                    progress_pct: 0,
                    last_synced_at: None,
                    behind_count: 0,
                    updated: false,
                    error: None,
                };
            };
            read_global_identity_key(&v2, Some(&repo_path))
        };
        (repo_path, pw, replicas, node, prev_head, id_seed)
    };

    let mut rng = OsRng;
    let opened = if LocalRepo::is_identity_wrapped(&repo_path) {
        match identity_seed {
            Some(seed) => {
                let id = alpha_crypto::identity_from_seed(&seed);
                LocalRepo::open_with_identity(&repo_path, &mut rng, &id)
            }
            None => {
                return SyncStatusEvent {
                    state: "offline".to_string(),
                    phase: "offline".to_string(),
                    progress_pct: 0,
                    last_synced_at: None,
                    behind_count: 0,
                    updated: false,
                    error: None,
                };
            }
        }
    } else {
        LocalRepo::open(&repo_path, &mut rng, &pw)
    };
    let mut repo = match opened {
        Ok(r) => r,
        Err(e) => {
            let state = app.state::<Mutex<SessionVault>>();
            if let Ok(mut vault) = state.lock()
                && let Some(ref mut s) = vault.session
            {
                s.p2p_node = Some(node);
            }
            return SyncStatusEvent {
                state: "offline".to_string(),
                phase: "offline".to_string(),
                progress_pct: 0,
                last_synced_at: None,
                behind_count: 0,
                updated: false,
                error: Some(e.to_string()),
            };
        }
    };

    let is_dirty = scan_worktree(&repo_path)
        .and_then(|ws| compute_workspace_changes(&repo, prev_head, &ws))
        .map(|c| !c.is_empty())
        .unwrap_or(false);

    let outcome = sync_auto_pull(
        &node,
        &mut repo,
        &replicas,
        prev_head,
        is_dirty,
        |r, prev, next| {
            let sm = RefLogStateMachine::replay_signed_store(*r.project_id(), r)
                .map_err(|_| alpha_net::NetError::TransportFailed)?;
            if let Some((&rid, _)) = sm.heads().iter().max_by_key(|(_, (seq, _))| *seq) {
                let _ = adopt_pulled_ref(r, rid, next);
            }
            materialize_snapshot(r, &repo_path, prev, next)
                .map_err(|_| alpha_net::NetError::TransportFailed)?;
            Ok(())
        },
    );

    let state = app.state::<Mutex<SessionVault>>();
    if let Ok(mut vault) = state.lock()
        && let Some(ref mut s) = vault.session
    {
        s.p2p_node = Some(node);
        if matches!(outcome, Ok(AutoPullOutcome::WorkingTreeUpdated { .. })) {
            s.repo = repo;
        }
    }

    match outcome {
        Ok(AutoPullOutcome::UpToDate { .. }) => SyncStatusEvent {
            state: "synced".to_string(),
            phase: "synced".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count: 0,
            updated: false,
            error: None,
        },
        Ok(AutoPullOutcome::WorkingTreeUpdated { .. }) => SyncStatusEvent {
            state: "synced".to_string(),
            phase: "synced".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count: 0,
            updated: true,
            error: None,
        },
        Ok(AutoPullOutcome::UpdateAvailable { behind_count, .. }) => SyncStatusEvent {
            state: "update_available".to_string(),
            phase: "update_available".to_string(),
            progress_pct: 100,
            last_synced_at: Some(now),
            behind_count,
            updated: false,
            error: None,
        },
        Err(e) => SyncStatusEvent {
            state: "offline".to_string(),
            phase: "offline".to_string(),
            progress_pct: 0,
            last_synced_at: None,
            behind_count: 0,
            updated: false,
            error: Some(e.to_string()),
        },
    }
}

static SYNC_IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(Mutex::new(SessionVault::default()))
        .manage(terminal::TerminalManager::new())
        .manage(runner::RunnerManager::new())
        .manage(agents::RepoWatcherState::new())
        .setup(|app| {
            #[cfg(target_os = "macos")]
            {
                use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
                let app_menu = Submenu::with_items(
                    app,
                    "Alpha",
                    true,
                    &[
                        &PredefinedMenuItem::about(app, Some("About Alpha"), None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &MenuItem::with_id(
                            app,
                            "open-settings",
                            "Settings…",
                            true,
                            Some("CmdOrCtrl+,"),
                        )?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::hide(app, None)?,
                        &PredefinedMenuItem::hide_others(app, None)?,
                        &PredefinedMenuItem::show_all(app, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::quit(app, Some("Quit Alpha"))?,
                    ],
                )?;
                let file_menu = Submenu::with_items(
                    app,
                    "File",
                    true,
                    &[&MenuItem::with_id(
                        app,
                        "close-tab",
                        "Close Tab",
                        true,
                        Some("CmdOrCtrl+W"),
                    )?],
                )?;
                let edit_menu = Submenu::with_items(
                    app,
                    "Edit",
                    true,
                    &[
                        &PredefinedMenuItem::undo(app, None)?,
                        &PredefinedMenuItem::redo(app, None)?,
                        &PredefinedMenuItem::separator(app)?,
                        &PredefinedMenuItem::cut(app, None)?,
                        &PredefinedMenuItem::copy(app, None)?,
                        &PredefinedMenuItem::paste(app, None)?,
                        &PredefinedMenuItem::select_all(app, None)?,
                    ],
                )?;
                let window_menu = Submenu::with_items(
                    app,
                    "Window",
                    true,
                    &[
                        &PredefinedMenuItem::minimize(app, None)?,
                        &PredefinedMenuItem::fullscreen(app, None)?,
                    ],
                )?;
                let menu =
                    Menu::with_items(app, &[&app_menu, &file_menu, &edit_menu, &window_menu])?;
                app.set_menu(menu)?;
                app.on_menu_event(|app_handle, event| {
                    let id = event.id().as_ref();
                    if id == "close-tab" || id == "open-settings" {
                        let _ = app_handle.emit("alpha://menu-action", id);
                    }
                });
            }
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut tick = 0u32;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    tick = tick.wrapping_add(1);
                    if SYNC_IN_FLIGHT.load(std::sync::atomic::Ordering::Acquire) {
                        continue;
                    }
                    let state = handle.state::<Mutex<SessionVault>>();
                    let should_run = {
                        let Ok(vault) = state.try_lock() else {
                            continue;
                        };
                        let Some(ref s) = vault.session else { continue };
                        let pending = s
                            .p2p_node
                            .as_ref()
                            .is_some_and(|n| n.has_pending_incoming());
                        pending || tick.is_multiple_of(15)
                    };
                    if !should_run {
                        continue;
                    }
                    if SYNC_IN_FLIGHT
                        .compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Relaxed,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    let _ = handle.emit(
                        "alpha://sync-status",
                        SyncStatusEvent {
                            state: "pulling".to_string(),
                            phase: "pulling".to_string(),
                            progress_pct: 30,
                            last_synced_at: None,
                            behind_count: 0,
                            updated: false,
                            error: None,
                        },
                    );
                    let ev = Some(run_auto_pull_lock_free(&handle));
                    SYNC_IN_FLIGHT.store(false, std::sync::atomic::Ordering::Release);
                    if let Some(ev) = ev {
                        if ev.state == "update_available" {
                            let _ = handle.emit("alpha://update-available", ev.clone());
                        }
                        let _ = handle.emit("alpha://sync-status", ev);
                    }
                }
            });
            Ok(())
        })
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
            identity_show,
            identity_init,
            identity_export,
            identity_import,
            projects_list,
            projects_remove,
            repo_leave_and_remove,
            repo_is_identity_wrapped,
            identity_list,
            identity_switch,
            identity_init_labeled,
            identity_export_format,
            identity_import_labeled,
            identity_replace,
            identity_retire,
            mac_auth_status,
            mac_authenticate,
            clipboard_clear_if_matches,
            repo_apply_remote_update,
            repo_snapshot_inspect,
            repo_list_tree,
            repo_open_file,
            repo_create_file,
            repo_delete_file,
            repo_rename_path,
            repo_copy_path,
            repo_search_files,
            repo_fuzzy_files,
            repo_read_file_bytes,
            repo_list_apps_for_file,
            repo_open_with_app,
            repo_trash_list,
            repo_trash_restore,
            repo_trash_purge,
            repo_read_file,
            repo_write_file,
            repo_working_diff,
            repo_reveal_file,
            repo_dependency_graph,
            repo_set_folder_icon_enabled,
            policy_get,
            policy_add_member,
            policy_remove_member,
            policy_create_team,
            policy_add_team_member,
            policy_protect_branch,
            p2p_create_invite,
            repo_rotate_epoch,
            extensions::commands::registry_search,
            extensions::commands::registry_get,
            extensions::commands::prepare_registry_extension,
            extensions::commands::import_github_extension,
            extensions::commands::confirm_extension_install,
            extensions::commands::cancel_extension_install,
            extensions::commands::list_installed_extensions,
            extensions::commands::set_extension_enabled,
            extensions::commands::set_extension_pinned,
            extensions::commands::uninstall_extension,
            extensions::commands::check_extension_updates,
            extensions::commands::get_active_contributions,
            extensions::commands::get_catalog_url,
            extensions::commands::set_catalog_url,
            terminal::terminal_create,
            terminal::terminal_write,
            terminal::terminal_resize,
            terminal::terminal_ack,
            terminal::terminal_close,
            terminal::terminal_list_running,
            terminal::terminal_close_all,
            terminal::terminal_open_system,
            runner_list_presets,
            runner_start,
            runner_cancel,
            backup_topology_status,
            agents::agents_detect,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Alpha desktop application");
}

#[cfg(test)]
mod tests;
