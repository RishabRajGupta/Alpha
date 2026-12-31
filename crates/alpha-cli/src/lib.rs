//! `alpha-cli`: Local-only encrypted VCS CLI (`alpha`, P1-4, ADR-0022).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alpha_authority::{AuthorityError, AuthorityGroup};
use alpha_collab::{
    issue_guest_grant, open_inbox_message, seal_inbox_message, CollabError, ContributionPayload,
    EncryptedInboxMessage,
};
use alpha_crypto::{
    blake3_hash, ed25519_public_key, format_node_id, identity_from_seed,
    identity_seed_from_mnemonic, identity_to_mnemonic, Argon2idParams, Clock, EpochKeys, Rng,
    SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, Approval, CborValue, CheckResult, CheckStatus, NodeCert,
    ObjectId, PrincipalKeys, Rank, RefClass, RefLogEntry, RefUpdate, SignedObject,
};
use alpha_gov::{evaluate_cr_quorum, AuditChain, AuditRecord, BranchPolicy, GovError};
use alpha_net::{
    http_fetch_health, http_fetch_share, http_post_inbox, parse_remote_health, pull_from_network,
    push_snapshot_to_network, reconcile_heads, HttpSyncTransport, InProcessSyncTransport, NetError,
    ReconcileOutcome,
};
use alpha_node::{NodeChunkStorage, NodeError, StorageNode, NODE_CLASS_STORAGE};
use alpha_refs::{
    create_named_ref, open_ref_meta, rename_named_ref, resolve_ref_by_name, KeyStore, RefId,
    RefLogStateMachine, RefMeta, RefStore,
};
use alpha_store::{
    load_or_init_policy, save_policy, BranchRule, DurabilityState, KeychainIdentityStore,
    LocalRepo, MemberRecord, PolicyManifest, ProjectIndexEntry, ProjectIndexStore, Role,
    StoreError, TeamRecord, EXIT_CODE_SINGLE_COPY_AMBER, REPO_DIR_NAME, SINGLE_COPY_AMBER_LABEL,
};
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, collect_reachable_set, create_snapshot,
    diff_trees, load_verified_snapshot, merge_trees_three_way, read_blob,
    traverse_snapshot_ancestors, AlphaIgnore, CheckedOutEntry, DiffOp, ObjectStore, VcsError,
    WorkspaceEntry,
};
use zeroize::Zeroize;

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_NOT_IMPLEMENTED: i32 = 6;
pub const EXIT_SINGLE_COPY_AMBER: i32 = EXIT_CODE_SINGLE_COPY_AMBER;

pub type PassphraseReader = Box<dyn FnMut(&str) -> Result<Vec<u8>, String>>;

struct DynRng<'a>(&'a mut dyn Rng);

impl Rng for DynRng<'_> {
    fn fill(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }
}

/// Injected environment for `run_cli` so tests and binary share one deterministic entrypoint.
pub struct CliEnv {
    pub cwd: PathBuf,
    pub argon_params: Argon2idParams,
    pub clock: Box<dyn Clock>,
    pub rng: Box<dyn Rng>,
    pub passphrase_reader: PassphraseReader,
    pub identity_store: Option<KeychainIdentityStore>,
    pub project_index_store: Option<ProjectIndexStore>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CliEnv {
    #[must_use]
    pub fn new(
        cwd: PathBuf,
        clock: Box<dyn Clock>,
        rng: Box<dyn Rng>,
        passphrase_reader: PassphraseReader,
    ) -> Self {
        Self {
            cwd,
            argon_params: Argon2idParams::default(),
            clock,
            rng,
            passphrase_reader,
            identity_store: None,
            project_index_store: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    fn identity_store(&self) -> KeychainIdentityStore {
        self.identity_store
            .clone()
            .unwrap_or_else(KeychainIdentityStore::default_store)
    }

    fn project_index_store(&self) -> ProjectIndexStore {
        self.project_index_store
            .clone()
            .unwrap_or_else(ProjectIndexStore::default_store)
    }

    #[must_use]
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    #[must_use]
    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    fn out_line(&mut self, line: &str) {
        let _ = writeln!(self.stdout, "{line}");
    }

    fn err_line(&mut self, line: &str) {
        let _ = writeln!(self.stderr, "{line}");
    }

    fn read_passphrase(&mut self, prompt: &str) -> Result<Vec<u8>, CliFailure> {
        (self.passphrase_reader)(prompt)
            .map_err(|_| CliFailure::Msg("ALPHA-E-STORE-006: failed to read passphrase".into()))
    }
}

enum CliFailure {
    Usage(&'static str),
    Msg(String),
}

impl From<StoreError> for CliFailure {
    fn from(e: StoreError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<VcsError> for CliFailure {
    fn from(e: VcsError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<alpha_refs::RefsError> for CliFailure {
    fn from(e: alpha_refs::RefsError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<alpha_format::FormatError> for CliFailure {
    fn from(e: alpha_format::FormatError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<NetError> for CliFailure {
    fn from(e: NetError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<AuthorityError> for CliFailure {
    fn from(e: AuthorityError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<CollabError> for CliFailure {
    fn from(e: CollabError) -> Self {
        Self::Msg(e.to_string())
    }
}

impl From<GovError> for CliFailure {
    fn from(e: GovError) -> Self {
        Self::Msg(e.to_string())
    }
}

/// Runs the `alpha` CLI (`args[0]` is program name, `args[1..]` are subcommands/flags).
pub fn run_cli<I, S>(args: I, env: &mut CliEnv) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if raw.len() < 2 {
        env.err_line("usage: alpha <command> [options]");
        return EXIT_USAGE;
    }

    let cmd = raw[1].as_str();
    let rest = &raw[2..];

    if matches!(cmd, "--help" | "-h" | "help") {
        env.out_line(
            "Alpha — Zero-Knowledge Encrypted VCS\n\n\
             USAGE:\n  alpha <command> [options]\n\n\
             COMMANDS:\n  \
               init       Initialize an encrypted .alpha repository (default r_min=1)\n  \
               status     Show working tree changes and durability status\n  \
               snapshot   Seal an encrypted snapshot (-m <message>)\n  \
               diff       Show encrypted tree diff\n  \
               log        Show signed snapshot history\n  \
               verify     Verify signatures, ref-log chain, and ALP1 chunks\n  \
               branch     List, create, rename, or delete encrypted branches\n  \
               checkout   Switch branches or checkout a snapshot\n  \
               merge      3-way merge an encrypted branch\n  \
               bundle     Export or import an encrypted .alphabundle\n  \
               network    Create, join, or inspect a network cluster\n  \
               storage    Add, list, or verify storage replicas (--url / iroh)\n  \
               push/pull  Sync encrypted DAG & chunks with replicas\n  \
               sync       Bidirectional pull + merge + push\n  \
               contribute Seal an encrypted external contribution\n  \
               inbox      Inspect or open encrypted inbox contributions\n  \
               grant      Issue, verify, or fetch signed guest grants\n  \
               cr         Create, approve, check, or merge-check change requests\n  \
               audit      Verify hash-chained Ed25519 audit log\n  \
               identity   Manage persistent Ed25519 identity & 24-word BIP-39 phrase\n  \
               projects   List or verify signed local project index entries\n  \
               member     Add, list, or remove RBAC members\n  \
               team       Create teams, add members, or list teams\n  \
               policy     Manage branch protection rules and inspect RBAC policy",
        );
        return EXIT_OK;
    }

    let res = match cmd {
        "init" => cmd_init(rest, env),
        "status" => cmd_status(rest, env),
        "diff" => cmd_diff(rest, env),
        "snapshot" | "commit" => cmd_snapshot(rest, env),
        "log" => cmd_log(rest, env),
        "verify" => cmd_verify(rest, env),
        "branch" => cmd_branch(rest, env),
        "checkout" => cmd_checkout(rest, env),
        "merge" => cmd_merge(rest, env),
        "bundle" => cmd_bundle(rest, env),
        "network" => cmd_network(rest, env),
        "storage" => cmd_storage(rest, env),
        "push" => cmd_push(rest, env),
        "pull" => cmd_pull(rest, env),
        "sync" => cmd_sync(rest, env),
        "cr" => cmd_cr(rest, env),
        "inbox" => cmd_inbox(rest, env),
        "contribute" => cmd_contribute(rest, env),
        "grant" => cmd_grant(rest, env),
        "audit" => cmd_audit(rest, env),
        "identity" => cmd_identity(rest, env),
        "projects" => cmd_projects(rest, env),
        "repo" => cmd_repo(rest, env),
        "authority" => cmd_authority(rest, env),
        "member" => cmd_member(rest, env),
        "team" => cmd_team(rest, env),
        "policy" => cmd_policy(rest, env),
        _ => Err(CliFailure::Usage("usage: unknown alpha command")),
    };

    match res {
        Ok(code) => code,
        Err(CliFailure::Usage(msg)) => {
            env.err_line(msg);
            EXIT_USAGE
        }
        Err(CliFailure::Msg(msg)) => {
            env.err_line(&msg);
            EXIT_ERROR
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeadTarget {
    Ref(RefId),
    Detached(ObjectId),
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

fn hex_decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = match b[i * 2] {
            b'0'..=b'9' => b[i * 2] - b'0',
            b'a'..=b'f' => b[i * 2] - b'a' + 10,
            b'A'..=b'F' => b[i * 2] - b'A' + 10,
            _ => return None,
        };
        let lo = match b[i * 2 + 1] {
            b'0'..=b'9' => b[i * 2 + 1] - b'0',
            b'a'..=b'f' => b[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => b[i * 2 + 1] - b'A' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn write_head(repo: &LocalRepo, target: HeadTarget) -> Result<(), CliFailure> {
    let content = match target {
        HeadTarget::Ref(id) => format!("ref:{}\n", hex_encode(&id)),
        HeadTarget::Detached(oid) => format!("detached:{}\n", hex_encode(oid.as_bytes())),
    };
    fs::write(repo.alpha_dir().join("HEAD"), content.as_bytes()).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn read_head(repo: &LocalRepo) -> Result<HeadTarget, CliFailure> {
    let raw = fs::read_to_string(repo.alpha_dir().join("HEAD")).map_err(|_| StoreError::Io)?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix("ref:") {
        let id = hex_decode_fixed::<16>(hex).ok_or(StoreError::CorruptStoreEntry)?;
        return Ok(HeadTarget::Ref(id));
    }
    if let Some(hex) = trimmed.strip_prefix("detached:") {
        let id = hex_decode_fixed::<32>(hex).ok_or(StoreError::CorruptStoreEntry)?;
        return Ok(HeadTarget::Detached(ObjectId::from(id)));
    }
    Err(StoreError::CorruptStoreEntry.into())
}

fn open_repo(env: &mut CliEnv) -> Result<LocalRepo, CliFailure> {
    let store = env.identity_store();
    if LocalRepo::is_identity_wrapped(&env.cwd) {
        let mut rng = DynRng(&mut *env.rng);
        return Ok(LocalRepo::open_with_keychain(&env.cwd, &mut rng, &store)?);
    }
    let mut pw = env.read_passphrase("Passphrase: ")?;
    let mut rng = DynRng(&mut *env.rng);
    let res = LocalRepo::open(&env.cwd, &mut rng, &pw);
    pw.zeroize();
    Ok(res?)
}

fn load_alphaignore(worktree: &Path) -> AlphaIgnore {
    let path = worktree.join(".alphaignore");
    match fs::read_to_string(path) {
        Ok(text) => AlphaIgnore::parse(&text),
        Err(_) => AlphaIgnore::default(),
    }
}

fn scan_worktree(
    worktree: &Path,
    ignore: &AlphaIgnore,
) -> Result<BTreeMap<String, WorkspaceEntry>, CliFailure> {
    let mut out = BTreeMap::new();
    scan_dir_recursive(worktree, worktree, ignore, &mut out)?;
    Ok(out)
}

fn scan_dir_recursive(
    root: &Path,
    dir: &Path,
    ignore: &AlphaIgnore,
    out: &mut BTreeMap<String, WorkspaceEntry>,
) -> Result<(), CliFailure> {
    let entries = fs::read_dir(dir).map_err(|_| StoreError::Io)?;
    for entry in entries {
        let entry = entry.map_err(|_| StoreError::Io)?;
        let path = entry.path();
        let file_name = entry.file_name();
        if file_name == REPO_DIR_NAME {
            continue;
        }
        let rel_path = path
            .strip_prefix(root)
            .map_err(|_| StoreError::Io)?
            .to_string_lossy()
            .replace('\\', "/");
        let meta = fs::symlink_metadata(&path).map_err(|_| StoreError::Io)?;
        let is_dir = meta.is_dir();
        if ignore.is_ignored(&rel_path, is_dir) {
            continue;
        }
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|_| StoreError::Io)?
                .to_string_lossy()
                .into_owned();
            out.insert(rel_path, WorkspaceEntry::Symlink { target });
        } else if is_dir {
            scan_dir_recursive(root, &path, ignore, out)?;
        } else if meta.is_file() {
            let data = fs::read(&path).map_err(|_| StoreError::Io)?;
            let executable = is_executable(&meta);
            out.insert(
                rel_path,
                WorkspaceEntry::File {
                    data,
                    executable,
                    media_hint: None,
                },
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}

fn head_snapshot_id(
    repo: &LocalRepo,
    sm: &RefLogStateMachine,
    head: HeadTarget,
) -> Option<ObjectId> {
    match head {
        HeadTarget::Ref(ref_id) => sm.head(&ref_id).map(|(_, oid)| oid),
        HeadTarget::Detached(oid) => {
            if repo.has_object(&oid).unwrap_or(false) {
                Some(oid)
            } else {
                None
            }
        }
    }
}

fn head_branch_name(repo: &LocalRepo, epoch_keys: &EpochKeys, head: HeadTarget) -> String {
    match head {
        HeadTarget::Ref(ref_id) => repo
            .get_ref_meta_ciphertext(&ref_id)
            .ok()
            .and_then(|ct| {
                open_ref_meta(&epoch_keys.metadata_key, repo.project_id(), &ref_id, &ct).ok()
            })
            .map(|m| m.name.clone())
            .unwrap_or_else(|| hex_encode(&ref_id)),
        HeadTarget::Detached(oid) => format!("detached@{}", &hex_encode(oid.as_bytes())[..12]),
    }
}

fn append_reflog_update(
    repo: &mut LocalRepo,
    sm: &mut RefLogStateMachine,
    now_ms: u64,
    updates: Vec<RefUpdate>,
) -> Result<(), CliFailure> {
    let id_keys = repo.keystore().get_identity_keys()?;
    let entry = RefLogEntry {
        project_id: *repo.project_id(),
        seq: sm.last_seq() + 1,
        prev_hash: *sm.last_body_hash(),
        updates,
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: now_ms,
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch: repo.keystore().current_epoch()?,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)?;
    sm.apply_signed_entry(&signed, now_ms)?;
    let encoded = signed.encode()?;
    repo.append_reflog_bytes(signed.body.seq, &encoded)?;
    Ok(())
}

fn cmd_init(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    let mut r_min_explicit: Option<u8> = None;
    let mut accept_single_flag = false;
    let mut use_passphrase = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--accept-single-copy" => accept_single_flag = true,
            "--passphrase" => use_passphrase = true,
            "--r-min" => {
                i += 1;
                let val = args.get(i).ok_or(CliFailure::Usage(
                    "usage: alpha init [--r-min <N>] [--accept-single-copy] [--passphrase]",
                ))?;
                r_min_explicit = Some(
                    val.parse::<u8>()
                        .map_err(|_| CliFailure::Usage("usage: invalid --r-min value"))?,
                );
            }
            _ => {
                return Err(CliFailure::Usage(
                    "usage: alpha init [--r-min <N>] [--accept-single-copy] [--passphrase]",
                ))
            }
        }
        i += 1;
    }
    let (r_min, accept_single) = match r_min_explicit {
        Some(r) => (r, accept_single_flag),
        None if accept_single_flag => (2, true),
        None => (1, true),
    };

    let identity_seed = if !use_passphrase {
        env.identity_store()
            .load_seed()
            .map_err(|e| CliFailure::Msg(e.to_string()))?
    } else {
        None
    };

    let argon_params = env.argon_params;
    let now_ms = env.clock.now_ms();
    let cwd = env.cwd.clone();

    let mut repo = if let Some(seed) = identity_seed {
        let recipient = identity_from_seed(seed.expose_secret());
        let mut rng = DynRng(&mut *env.rng);
        LocalRepo::init_with_identity(&cwd, &mut rng, &recipient, r_min, accept_single)?
    } else {
        let mut pw = env.read_passphrase("New repository passphrase: ")?;
        let mut rng = DynRng(&mut *env.rng);
        let res = LocalRepo::init(&cwd, &mut rng, &pw, argon_params, r_min, accept_single);
        pw.zeroize();
        res?
    };

    let epoch_keys = repo.active_epoch_keys()?;
    let project_id = *repo.project_id();
    let meta = {
        let mut rng = DynRng(&mut *env.rng);
        create_named_ref(
            &mut rng,
            &mut repo,
            &epoch_keys.metadata_key,
            &project_id,
            "main",
            RefClass::Main,
            now_ms,
        )?
    };
    write_head(&repo, HeadTarget::Ref(meta.ref_id))?;

    if let Ok(id_keys) = repo.keystore().get_identity_keys() {
        let owner_id = hex_encode(&id_keys.signing_public);
        let _ = load_or_init_policy(
            &repo.alpha_dir(),
            &owner_id,
            &id_keys.signing_secret,
            now_ms,
        );
    }

    if let Ok(Some(seed)) = env.identity_store().load_seed() {
        let id = identity_from_seed(seed.expose_secret());
        let name = cwd
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "alpha-repo".to_string());
        let entry = ProjectIndexEntry {
            project_id,
            name,
            local_path: cwd.to_string_lossy().into_owned(),
            role: "owner".to_string(),
            peer_node_ids: Vec::new(),
            branches: vec!["main".to_string()],
            updated_at: now_ms,
            signer_node_id: [0u8; 32],
            signature: [0u8; 64],
        };
        let _ = env.project_index_store().upsert_signed(&id, entry);
    }

    env.out_line("Initialized empty Alpha repository.");
    if repo.durability().state() == DurabilityState::SingleCopyAmber {
        env.err_line(&format!(
            "warning: {SINGLE_COPY_AMBER_LABEL}. Run 'alpha storage add' to add replicas."
        ));
        return Ok(EXIT_SINGLE_COPY_AMBER);
    }
    Ok(EXIT_OK)
}

fn compute_worktree_diff(
    repo: &mut LocalRepo,
    head_snap: Option<ObjectId>,
) -> Result<Vec<alpha_vcs::DiffEntry>, CliFailure> {
    let epoch_keys = repo.active_epoch_keys()?;
    let worktree_root = repo
        .alpha_dir()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let ignore = load_alphaignore(&worktree_root);
    let entries = scan_worktree(&worktree_root, &ignore)?;

    let old_tree = match head_snap {
        Some(sid) => Some(load_verified_snapshot(repo, &sid)?.body.tree_id),
        None => None,
    };
    let new_tree = build_tree_from_workspace(repo, &epoch_keys, &ignore, &entries)?;
    Ok(diff_trees(repo, old_tree.as_ref(), &new_tree)?)
}

fn cmd_status(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha status"));
    }
    let mut repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;
    let branch_name = head_branch_name(&repo, &epoch_keys, head);
    let head_snap = head_snapshot_id(&repo, &sm, head);

    let diffs = compute_worktree_diff(&mut repo, head_snap)?;
    let durability = repo.durability().state();

    env.out_line(&format!("On {branch_name} ({})", durability.label()));
    if diffs.is_empty() {
        env.out_line("Working tree clean.");
    } else {
        for d in diffs {
            let tag = match d.op {
                DiffOp::Added(_) => "A",
                DiffOp::Modified { .. } => "M",
                DiffOp::Removed(_) => "D",
            };
            env.out_line(&format!("{tag} {}", d.path));
        }
    }

    if durability == DurabilityState::SingleCopyAmber {
        env.err_line(&format!(
            "warning: {SINGLE_COPY_AMBER_LABEL}. Run 'alpha storage add' to add replicas."
        ));
    }
    Ok(durability.cli_exit_code())
}

fn cmd_diff(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha diff"));
    }
    let mut repo = open_repo(env)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;
    let head_snap = head_snapshot_id(&repo, &sm, head);
    let diffs = compute_worktree_diff(&mut repo, head_snap)?;
    for d in diffs {
        let tag = match d.op {
            DiffOp::Added(_) => "A",
            DiffOp::Modified { .. } => "M",
            DiffOp::Removed(_) => "D",
        };
        env.out_line(&format!("{tag} {}", d.path));
    }
    Ok(EXIT_OK)
}

fn cmd_snapshot(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.len() != 2 || args[0] != "-m" || args[1].is_empty() {
        return Err(CliFailure::Usage("usage: alpha snapshot -m <message>"));
    }
    let message = args[1].clone();
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let id_keys = repo.keystore().get_identity_keys()?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };
    let mut sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;
    let ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(CliFailure::Msg(
                "ALPHA-E-REFS-003: cannot commit on detached HEAD".into(),
            ))
        }
    };
    let meta_ct = repo.get_ref_meta_ciphertext(&ref_id)?;
    let meta = open_ref_meta(
        &epoch_keys.metadata_key,
        repo.project_id(),
        &ref_id,
        &meta_ct,
    )?;
    let parent = sm.head(&ref_id).map(|(_, oid)| oid);
    let parents = parent.into_iter().collect();

    let ignore = load_alphaignore(&env.cwd);
    let entries = scan_worktree(&env.cwd, &ignore)?;
    let tree_id = build_tree_from_workspace(&mut repo, &epoch_keys, &ignore, &entries)?;

    let clock = FixedNow(now_ms);
    let (snap_id, _) = create_snapshot(
        &mut repo,
        &clock,
        &id_keys.signing_secret,
        principal,
        principal,
        tree_id,
        parents,
        message,
        None,
    )?;

    append_reflog_update(
        &mut repo,
        &mut sm,
        now_ms,
        vec![RefUpdate {
            ref_id,
            ref_class: meta.ref_class,
            old_target: parent,
            new_target: Some(snap_id),
        }],
    )?;
    repo.pin_root(snap_id)?;

    env.out_line(&format!(
        "[{} {}]",
        meta.name,
        &hex_encode(snap_id.as_bytes())[..12]
    ));
    Ok(EXIT_OK)
}

struct FixedNow(u64);
impl Clock for FixedNow {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn cmd_log(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha log"));
    }
    let repo = open_repo(env)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;
    let Some(head_snap) = head_snapshot_id(&repo, &sm, head) else {
        env.out_line("No snapshots yet.");
        return Ok(EXIT_OK);
    };
    let chain = traverse_snapshot_ancestors(&repo, &head_snap)?;
    for sid in chain {
        let snap = load_verified_snapshot(&repo, &sid)?;
        env.out_line(&format!(
            "{} {} {}",
            &hex_encode(sid.as_bytes())[..12],
            snap.body.timestamp,
            snap.body.message
        ));
    }
    Ok(EXIT_OK)
}

fn cmd_verify(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha verify"));
    }
    let repo = open_repo(env)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let mut roots = repo.pinned_roots()?;
    let head = read_head(&repo)?;
    if let Some(sid) = head_snapshot_id(&repo, &sm, head) {
        if !roots.contains(&sid) {
            roots.push(sid);
        }
    }
    let reach = collect_reachable_set(&repo, &roots)?;
    let mut blob_count = 0usize;
    for oid in &reach.objects {
        let bytes = repo.get_object_bytes(oid)?;
        if let Ok(alpha_format::Object::Blob(_)) =
            alpha_format::Object::decode_canonical_body(&bytes)
        {
            let _ = read_blob(&repo, oid)?;
            blob_count += 1;
        }
    }
    env.out_line(&format!(
        "Verified {} objects, {} blobs, {} chunks (reflog seq {}).",
        reach.objects.len(),
        blob_count,
        reach.chunks.len(),
        sm.last_seq()
    ));
    Ok(EXIT_OK)
}

fn list_all_ref_metas(
    repo: &LocalRepo,
    epoch_keys: &EpochKeys,
) -> Result<Vec<RefMeta>, CliFailure> {
    let mut out = Vec::new();
    for id in repo.list_ref_ids()? {
        let ct = repo.get_ref_meta_ciphertext(&id)?;
        out.push(open_ref_meta(
            &epoch_keys.metadata_key,
            repo.project_id(),
            &id,
            &ct,
        )?);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn cmd_branch(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let mut sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;

    match sub {
        "list" if args.len() <= 1 => {
            let metas = list_all_ref_metas(&repo, &epoch_keys)?;
            for meta in metas {
                let marker = if head == HeadTarget::Ref(meta.ref_id) {
                    "*"
                } else {
                    " "
                };
                env.out_line(&format!("{marker} {}", meta.name));
            }
            Ok(EXIT_OK)
        }
        "create" if args.len() == 2 => {
            let name = &args[1];
            let project_id = *repo.project_id();
            let meta = {
                let mut rng = DynRng(&mut *env.rng);
                create_named_ref(
                    &mut rng,
                    &mut repo,
                    &epoch_keys.metadata_key,
                    &project_id,
                    name,
                    RefClass::Side,
                    now_ms,
                )?
            };
            if let Some(snap_id) = head_snapshot_id(&repo, &sm, head) {
                append_reflog_update(
                    &mut repo,
                    &mut sm,
                    now_ms,
                    vec![RefUpdate {
                        ref_id: meta.ref_id,
                        ref_class: RefClass::Side,
                        old_target: None,
                        new_target: Some(snap_id),
                    }],
                )?;
            }
            env.out_line(&format!("Created branch {name}."));
            Ok(EXIT_OK)
        }
        "rename" if args.len() == 3 => {
            let old_name = &args[1];
            let new_name = &args[2];
            let project_id = *repo.project_id();
            let meta = resolve_ref_by_name(&repo, &epoch_keys.metadata_key, &project_id, old_name)?;
            {
                let mut rng = DynRng(&mut *env.rng);
                rename_named_ref(
                    &mut rng,
                    &mut repo,
                    &epoch_keys.metadata_key,
                    &project_id,
                    &meta.ref_id,
                    new_name,
                )?;
            }
            env.out_line(&format!("Renamed branch {old_name} -> {new_name}."));
            Ok(EXIT_OK)
        }
        "delete" if args.len() == 2 => {
            let name = &args[1];
            let project_id = *repo.project_id();
            let meta = resolve_ref_by_name(&repo, &epoch_keys.metadata_key, &project_id, name)?;
            if head == HeadTarget::Ref(meta.ref_id) {
                return Err(CliFailure::Msg(
                    "ALPHA-E-REFS-003: cannot delete active HEAD branch".into(),
                ));
            }
            if let Some((class, target)) = sm.head(&meta.ref_id) {
                append_reflog_update(
                    &mut repo,
                    &mut sm,
                    now_ms,
                    vec![RefUpdate {
                        ref_id: meta.ref_id,
                        ref_class: class,
                        old_target: Some(target),
                        new_target: None,
                    }],
                )?;
            }
            repo.delete_ref_meta_ciphertext(&meta.ref_id)?;
            env.out_line(&format!("Deleted branch {name}."));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha branch [list | create <name> | rename <old> <new> | delete <name>]",
        )),
    }
}

fn safe_worktree_target(worktree: &Path, rel_path: &str) -> Result<PathBuf, CliFailure> {
    let clean = rel_path.trim();
    if clean.is_empty() || clean.contains('\\') || clean.starts_with('/') {
        return Err(CliFailure::Msg(
            "ALPHA-E-STORE-001: unsafe worktree path".into(),
        ));
    }
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CliFailure::Msg(
            "ALPHA-E-STORE-001: drive-prefixed worktree path".into(),
        ));
    }
    let rel = Path::new(clean);
    if rel.is_absolute() {
        return Err(CliFailure::Msg(
            "ALPHA-E-STORE-001: absolute worktree path".into(),
        ));
    }
    let canon_root = fs::canonicalize(worktree).map_err(|_| StoreError::Io)?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s == "." || s == ".." || s.eq_ignore_ascii_case(REPO_DIR_NAME) {
                    return Err(CliFailure::Msg(
                        "ALPHA-E-STORE-001: invalid or .alpha worktree path component".into(),
                    ));
                }
                cur.push(part);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(CliFailure::Msg(
                            "ALPHA-E-STORE-001: symlinked path component in worktree".into(),
                        ));
                    }
                    let canon_cur = fs::canonicalize(&cur).map_err(|_| StoreError::Io)?;
                    if !canon_cur.starts_with(&canon_root) {
                        return Err(CliFailure::Msg(
                            "ALPHA-E-STORE-001: worktree path escapes repository root".into(),
                        ));
                    }
                }
            }
            _ => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-STORE-001: invalid worktree path component".into(),
                ));
            }
        }
    }
    Ok(canon_root.join(rel))
}

fn materialize_snapshot_to_worktree(
    repo: &LocalRepo,
    worktree: &Path,
    old_snap: Option<ObjectId>,
    target_snap: ObjectId,
) -> Result<(), CliFailure> {
    let checked = checkout_snapshot(repo, &target_snap)?;
    let canon_root = fs::canonicalize(worktree).map_err(|_| StoreError::Io)?;

    if let Some(old_id) = old_snap {
        if let Ok(old_signed) = load_verified_snapshot(repo, &old_id) {
            if let Ok(old_flat) = alpha_vcs::flatten_tree(repo, &old_signed.body.tree_id) {
                for old_path in old_flat.keys() {
                    if !checked.contains_key(old_path) {
                        let p = safe_worktree_target(&canon_root, old_path)?;
                        let _ = fs::remove_file(&p);
                        let mut dir = p.parent();
                        while let Some(d) = dir {
                            if d == canon_root || d.file_name().is_some_and(|n| n == REPO_DIR_NAME)
                            {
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
    }

    for (rel, entry) in checked {
        let dest = safe_worktree_target(&canon_root, &rel)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
        }
        match entry {
            CheckedOutEntry::File { data, executable } => {
                fs::write(&dest, data.expose_plaintext()).map_err(|_| StoreError::Io)?;
                set_executable(&dest, executable)?;
            }
            CheckedOutEntry::Symlink { target } => {
                let _ = fs::remove_file(&dest);
                create_symlink(&target, &dest)?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path, executable: bool) -> Result<(), CliFailure> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|_| StoreError::Io)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable(_path: &Path, _executable: bool) -> Result<(), CliFailure> {
    Ok(())
}

#[cfg(unix)]
fn create_symlink(target: &str, dest: &Path) -> Result<(), CliFailure> {
    std::os::unix::fs::symlink(target, dest).map_err(|_| StoreError::Io)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_symlink(target: &str, dest: &Path) -> Result<(), CliFailure> {
    fs::write(dest, target.as_bytes()).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn cmd_checkout(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.len() != 1 {
        return Err(CliFailure::Usage("usage: alpha checkout <ref|snapshot_id>"));
    }
    let target_arg = &args[0];
    let repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let old_head = read_head(&repo)?;
    let old_snap = head_snapshot_id(&repo, &sm, old_head);

    let (new_head, target_snap) = if let Ok(meta) = resolve_ref_by_name(
        &repo,
        &epoch_keys.metadata_key,
        repo.project_id(),
        target_arg,
    ) {
        let snap = sm
            .head(&meta.ref_id)
            .map(|(_, oid)| oid)
            .ok_or_else(|| CliFailure::Msg("ALPHA-E-REFS-001: branch has no snapshots".into()))?;
        (HeadTarget::Ref(meta.ref_id), snap)
    } else if let Some(raw_oid) = hex_decode_fixed::<32>(target_arg) {
        let oid = ObjectId::from(raw_oid);
        let _ = load_verified_snapshot(&repo, &oid)?;
        (HeadTarget::Detached(oid), oid)
    } else if target_arg.len() >= 4 && target_arg.bytes().all(|b| b.is_ascii_hexdigit()) {
        let prefix = target_arg.to_ascii_lowercase();
        let mut matches = Vec::new();
        if let Ok(shards) = fs::read_dir(repo.alpha_dir().join("objects")) {
            for shard in shards.flatten() {
                if let Ok(files) = fs::read_dir(shard.path()) {
                    for ent in files.flatten() {
                        if let Some(full_hex) = ent
                            .file_name()
                            .to_str()
                            .and_then(|n| n.strip_suffix(".enc"))
                        {
                            if full_hex.starts_with(&prefix) {
                                if let Some(raw) = hex_decode_fixed::<32>(full_hex) {
                                    let oid = ObjectId::from(raw);
                                    if load_verified_snapshot(&repo, &oid).is_ok() {
                                        matches.push(oid);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        match matches.len() {
            0 => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-REFS-001: target ref or snapshot not found".into(),
                ));
            }
            1 => (HeadTarget::Detached(matches[0]), matches[0]),
            _ => {
                return Err(CliFailure::Msg(format!(
                    "ALPHA-E-REFS-001: ambiguous snapshot prefix '{target_arg}' ({} matches)",
                    matches.len()
                )));
            }
        }
    } else {
        return Err(CliFailure::Msg(
            "ALPHA-E-REFS-001: target ref or snapshot not found".into(),
        ));
    };

    materialize_snapshot_to_worktree(&repo, &env.cwd, old_snap, target_snap)?;
    write_head(&repo, new_head)?;
    env.out_line(&format!("Checked out {target_arg}."));
    Ok(EXIT_OK)
}

fn find_common_ancestor(
    repo: &LocalRepo,
    ours: &ObjectId,
    theirs: &ObjectId,
) -> Result<Option<ObjectId>, CliFailure> {
    let ours_anc: BTreeSet<ObjectId> = traverse_snapshot_ancestors(repo, ours)?
        .into_iter()
        .collect();
    let theirs_anc = traverse_snapshot_ancestors(repo, theirs)?;
    Ok(theirs_anc.into_iter().find(|id| ours_anc.contains(id)))
}

fn cmd_merge(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.len() != 1 {
        return Err(CliFailure::Usage("usage: alpha merge <ref>"));
    }
    let source_name = &args[0];
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let id_keys = repo.keystore().get_identity_keys()?;
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };
    let mut sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head = read_head(&repo)?;
    let ours_ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(CliFailure::Msg(
                "ALPHA-E-REFS-003: cannot merge onto detached HEAD".into(),
            ))
        }
    };
    let ours_meta = open_ref_meta(
        &epoch_keys.metadata_key,
        repo.project_id(),
        &ours_ref_id,
        &repo.get_ref_meta_ciphertext(&ours_ref_id)?,
    )?;
    let ours_snap_id = sm.head(&ours_ref_id).map(|(_, oid)| oid).ok_or_else(|| {
        CliFailure::Msg("ALPHA-E-REPO-001: current branch has no snapshots".into())
    })?;

    let theirs_meta = resolve_ref_by_name(
        &repo,
        &epoch_keys.metadata_key,
        repo.project_id(),
        source_name,
    )?;
    let theirs_snap_id = sm
        .head(&theirs_meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| {
            CliFailure::Msg("ALPHA-E-REPO-001: source branch has no snapshots".into())
        })?;

    let base_snap_id = find_common_ancestor(&repo, &ours_snap_id, &theirs_snap_id)?;
    let base_tree = match base_snap_id {
        Some(bid) => Some(load_verified_snapshot(&repo, &bid)?.body.tree_id),
        None => None,
    };
    let ours_tree = load_verified_snapshot(&repo, &ours_snap_id)?.body.tree_id;
    let theirs_tree = load_verified_snapshot(&repo, &theirs_snap_id)?.body.tree_id;

    let outcome = merge_trees_three_way(&mut repo, base_tree.as_ref(), &ours_tree, &theirs_tree)?;
    if !outcome.is_clean() {
        return Err(CliFailure::Msg(format!(
            "ALPHA-E-REPO-007: merge failed with {} conflict(s)",
            outcome.conflict_ids.len()
        )));
    }

    let clock = FixedNow(now_ms);
    let (merge_snap_id, _) = create_snapshot(
        &mut repo,
        &clock,
        &id_keys.signing_secret,
        principal,
        principal,
        outcome.tree_id,
        vec![ours_snap_id, theirs_snap_id],
        format!("Merge {source_name}"),
        None,
    )?;

    append_reflog_update(
        &mut repo,
        &mut sm,
        now_ms,
        vec![RefUpdate {
            ref_id: ours_ref_id,
            ref_class: ours_meta.ref_class,
            old_target: Some(ours_snap_id),
            new_target: Some(merge_snap_id),
        }],
    )?;
    repo.pin_root(merge_snap_id)?;
    materialize_snapshot_to_worktree(&repo, &env.cwd, Some(ours_snap_id), merge_snap_id)?;

    env.out_line(&format!(
        "Merged {source_name} -> {} ({}).",
        ours_meta.name,
        &hex_encode(merge_snap_id.as_bytes())[..12]
    ));
    Ok(EXIT_OK)
}

fn cmd_bundle(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha bundle <export <out.alphabundle> | import <in.alphabundle> <dest> --from-repo <src>>",
        ));
    }
    match args[0].as_str() {
        "export" if args.len() == 2 => {
            let out_path = Path::new(&args[1]);
            let repo = open_repo(env)?;
            let bundle = {
                let mut rng = DynRng(&mut *env.rng);
                repo.export_bundle(&mut rng)?
            };
            fs::write(out_path, &bundle).map_err(|_| StoreError::Io)?;
            env.out_line("Exported encrypted .alphabundle.");
            Ok(EXIT_OK)
        }
        "import" if args.len() == 5 && args[3] == "--from-repo" => {
            let bundle_bytes = fs::read(&args[1]).map_err(|_| StoreError::Io)?;
            let dest_dir = Path::new(&args[2]);
            let src_dir = Path::new(&args[4]);

            let mut pw = env.read_passphrase("Passphrase: ")?;
            let argon_params = env.argon_params;

            let (e0, id_keys, head_bytes, imported_repo) = {
                let mut rng = DynRng(&mut *env.rng);
                let src_repo = LocalRepo::open(src_dir, &mut rng, &pw)?;
                let e0 = src_repo.keystore().get_epoch_secret(0)?;
                let id_keys = src_repo.keystore().get_identity_keys()?;
                let head_bytes = fs::read(src_repo.alpha_dir().join("HEAD")).ok();
                let imported = LocalRepo::import_bundle_into(
                    dest_dir,
                    &mut rng,
                    &pw,
                    argon_params,
                    e0.duplicate(),
                    id_keys.duplicate(),
                    &bundle_bytes,
                );
                pw.zeroize();
                (e0, id_keys, head_bytes, imported?)
            };
            drop(e0);
            drop(id_keys);

            if let Some(hb) = head_bytes {
                fs::write(imported_repo.alpha_dir().join("HEAD"), hb)
                    .map_err(|_| StoreError::Io)?;
            }
            env.out_line("Imported encrypted .alphabundle.");
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha bundle <export <out.alphabundle> | import <in.alphabundle> <dest> --from-repo <src>>",
        )),
    }
}

const NETWORK_FILE: &str = "network.cbor";
const STORAGE_NODES_FILE: &str = "storage_nodes.cbor";
const CRS_FILE: &str = "crs.cbor";
const AUTHORITY_STATE_FILE: &str = "authority_state.cbor";

#[derive(Clone, Debug)]
struct NetworkRecord {
    name: String,
    dir: String,
}

#[derive(Clone, Debug)]
struct StorageNodeRecord {
    dir: String,
    operator: String,
    url: Option<String>,
}

#[derive(Clone, Debug)]
struct ChangeRequestRecord {
    id: String,
    title: String,
    branch: String,
    timestamp_ms: u64,
}

fn cbor_text_field(map: &[(CborValue, CborValue)], key: &str) -> Result<String, CliFailure> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(ks), CborValue::Text(vs)) if ks == key => Some(vs.clone()),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-FORMAT-001: missing text field `{key}`")))
}

fn cbor_u64_field(map: &[(CborValue, CborValue)], key: &str) -> Result<u64, CliFailure> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(ks), CborValue::Unsigned(n)) if ks == key => Some(*n),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-FORMAT-001: missing u64 field `{key}`")))
}

fn cbor_bytes_field(map: &[(CborValue, CborValue)], key: &str) -> Result<Vec<u8>, CliFailure> {
    map.iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Text(ks), CborValue::Bytes(bs)) if ks == key => Some(bs.clone()),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-FORMAT-001: missing bytes field `{key}`")))
}

fn save_network_record(repo: &LocalRepo, rec: &NetworkRecord) -> Result<(), CliFailure> {
    let val = CborValue::Map(vec![
        (
            CborValue::Text("name".into()),
            CborValue::Text(rec.name.clone()),
        ),
        (
            CborValue::Text("dir".into()),
            CborValue::Text(rec.dir.clone()),
        ),
    ]);
    let bytes = encode_canonical(&val)?;
    fs::write(repo.alpha_dir().join(NETWORK_FILE), bytes).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn load_network_record(repo: &LocalRepo) -> Result<NetworkRecord, CliFailure> {
    let path = repo.alpha_dir().join(NETWORK_FILE);
    let bytes = fs::read(&path).map_err(|_| {
        CliFailure::Msg(
            "ALPHA-E-NET-001: no network configured; run `alpha network create` or `join`".into(),
        )
    })?;
    let val = decode_canonical(&bytes)?;
    let CborValue::Map(m) = val else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid network.cbor".into(),
        ));
    };
    Ok(NetworkRecord {
        name: cbor_text_field(&m, "name")?,
        dir: cbor_text_field(&m, "dir")?,
    })
}

fn load_storage_nodes(repo: &LocalRepo) -> Result<Vec<StorageNodeRecord>, CliFailure> {
    let path = repo.alpha_dir().join(STORAGE_NODES_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    let val = decode_canonical(&bytes)?;
    let CborValue::Array(items) = val else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid storage_nodes.cbor".into(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Map(m) = item else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid storage node entry".into(),
            ));
        };
        let url = m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Text(ks), CborValue::Text(vs)) if ks == "url" => Some(vs.clone()),
            _ => None,
        });
        out.push(StorageNodeRecord {
            dir: cbor_text_field(&m, "dir")?,
            operator: cbor_text_field(&m, "operator")?,
            url,
        });
    }
    Ok(out)
}

fn save_storage_nodes(repo: &LocalRepo, nodes: &[StorageNodeRecord]) -> Result<(), CliFailure> {
    let arr = nodes
        .iter()
        .map(|n| {
            let mut entries = vec![
                (
                    CborValue::Text("dir".into()),
                    CborValue::Text(n.dir.clone()),
                ),
                (
                    CborValue::Text("operator".into()),
                    CborValue::Text(n.operator.clone()),
                ),
            ];
            if let Some(ref u) = n.url {
                entries.push((CborValue::Text("url".into()), CborValue::Text(u.clone())));
            }
            CborValue::Map(entries)
        })
        .collect();
    let bytes = encode_canonical(&CborValue::Array(arr))?;
    fs::write(repo.alpha_dir().join(STORAGE_NODES_FILE), bytes).map_err(|_| StoreError::Io)?;
    Ok(())
}

struct FsNodeStorage {
    chunks_dir: PathBuf,
}

impl FsNodeStorage {
    fn new(node_dir: &Path) -> Result<Self, CliFailure> {
        let chunks_dir = node_dir.join("chunks");
        fs::create_dir_all(&chunks_dir).map_err(|_| StoreError::Io)?;
        Ok(Self { chunks_dir })
    }
}

impl NodeChunkStorage for FsNodeStorage {
    fn put_alp1_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), NodeError> {
        let path = self.chunks_dir.join(hex_encode(&chunk_id));
        fs::write(path, stored).map_err(|_| NodeError::ChunkNotFound)?;
        Ok(())
    }

    fn get_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, NodeError> {
        let path = self.chunks_dir.join(hex_encode(chunk_id));
        fs::read(path).map_err(|_| NodeError::ChunkNotFound)
    }

    fn has_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, NodeError> {
        let path = self.chunks_dir.join(hex_encode(chunk_id));
        Ok(path.exists())
    }
}

struct LoadedNetwork {
    authority: AuthorityGroup<FixedNow>,
    root_sk: SecretKey,
    root_pk: [u8; 32],
    auth_sk: SecretKey,
    auth_pk: [u8; 32],
    nodes: BTreeMap<[u8; 32], StorageNode<FsNodeStorage, FixedNow>>,
    certs: BTreeMap<[u8; 32], SignedObject<NodeCert>>,
}

fn repo_trusted_authors(repo: &LocalRepo) -> Result<Vec<[u8; 32]>, CliFailure> {
    let id_keys = repo.keystore().get_identity_keys()?;
    let mut authors = vec![id_keys.signing_public];
    if let Ok(Some(pol)) = alpha_store::policy::load_policy(&repo.alpha_dir()) {
        for m in &pol.members {
            let clean = m.node_id.strip_prefix("alpha-id:").unwrap_or(&m.node_id);
            if clean.len() == 64 {
                let mut pk = [0u8; 32];
                let mut ok = true;
                for (i, slot) in pk.iter_mut().enumerate() {
                    if let Ok(b) = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16) {
                        *slot = b;
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok && !authors.contains(&pk) {
                    authors.push(pk);
                }
            }
        }
    }
    Ok(authors)
}

fn load_network_cluster(
    net_rec: &NetworkRecord,
    nodes_rec: &[StorageNodeRecord],
    _project_id: [u8; 16],
    now_ms: u64,
    rng: &mut dyn Rng,
    trusted_authors: Vec<[u8; 32]>,
) -> Result<LoadedNetwork, CliFailure> {
    let net_dir = Path::new(&net_rec.dir);
    let path = net_dir.join(AUTHORITY_STATE_FILE);
    let (root_sk, auth_sk, entry_bytes_list) = if path.exists() {
        let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
        let val = decode_canonical(&bytes)?;
        let CborValue::Map(m) = val else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid authority_state.cbor".into(),
            ));
        };
        let r_arr: [u8; 32] = cbor_bytes_field(&m, "root_secret")?
            .try_into()
            .map_err(|_| CliFailure::Msg("ALPHA-E-FORMAT-001: invalid root_secret".into()))?;
        let a_arr: [u8; 32] = cbor_bytes_field(&m, "auth_secret")?
            .try_into()
            .map_err(|_| CliFailure::Msg("ALPHA-E-FORMAT-001: invalid auth_secret".into()))?;
        let entries_val = m
            .iter()
            .find_map(|(k, v)| match k {
                CborValue::Text(ks) if ks == "entries" => Some(v.clone()),
                _ => None,
            })
            .ok_or_else(|| {
                CliFailure::Msg("ALPHA-E-FORMAT-001: missing authority entries".into())
            })?;
        let CborValue::Array(arr) = entries_val else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid authority entries".into(),
            ));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let CborValue::Bytes(eb) = item else {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: invalid entry bytes".into(),
                ));
            };
            out.push(eb);
        }
        (
            SecretKey::from_bytes(r_arr),
            SecretKey::from_bytes(a_arr),
            out,
        )
    } else {
        let mut r = [0u8; 32];
        let mut a = [0u8; 32];
        rng.fill(&mut r);
        rng.fill(&mut a);
        (
            SecretKey::from_bytes(r),
            SecretKey::from_bytes(a),
            Vec::new(),
        )
    };

    let root_pk = ed25519_public_key(&root_sk);
    let auth_pk = ed25519_public_key(&auth_sk);
    let mut authority =
        AuthorityGroup::new(FixedNow(now_ms), root_pk, vec![auth_sk.duplicate()], 1)?;
    authority.set_trusted_authors(trusted_authors);
    let net_hash = blake3_hash(net_rec.name.as_bytes());
    let mut network_id = [0u8; 16];
    network_id.copy_from_slice(&net_hash[..16]);

    let mut nodes = BTreeMap::new();
    let mut certs = BTreeMap::new();
    for rec in nodes_rec {
        let n_sk = SecretKey::from_bytes(blake3_hash(rec.dir.as_bytes()));
        let n_pk = ed25519_public_key(&n_sk);
        let op_id = blake3_hash(rec.operator.as_bytes());
        let cert = SignedObject::sign(
            SUITE_ID_V1,
            &root_sk,
            NodeCert {
                node_id: n_pk,
                class_bits: NODE_CLASS_STORAGE,
                operator_identity: op_id,
                failure_domain: rec.operator.clone(),
                not_before: now_ms.saturating_sub(60_000),
                not_after: now_ms.saturating_add(86_400_000),
                capabilities: vec!["storage".into()],
                network_id,
            },
        )?;
        authority.register_node_cert(cert.clone())?;
        let storage = FsNodeStorage::new(Path::new(&rec.dir))?;
        let node = StorageNode::new(storage, FixedNow(now_ms), n_sk);
        nodes.insert(n_pk, node);
        certs.insert(n_pk, cert);
    }

    for eb in entry_bytes_list {
        let _ = authority.propose_ref_update(&eb)?;
    }

    Ok(LoadedNetwork {
        authority,
        root_sk,
        root_pk,
        auth_sk,
        auth_pk,
        nodes,
        certs,
    })
}

fn save_authority_cluster(
    net_dir: &Path,
    project_id: &[u8; 16],
    cluster: &LoadedNetwork,
) -> Result<(), CliFailure> {
    let entries = cluster
        .authority
        .get_reflog_entries(project_id, 0, usize::MAX);
    let mut cbor_entries = Vec::with_capacity(entries.len());
    for eb in entries {
        let seq_entry = alpha_format::SequencedRefLogEntry::decode_and_verify(&eb)?;
        cbor_entries.push(CborValue::Bytes(encode_canonical(
            &seq_entry.entry.to_cbor(),
        )?));
    }
    let val = CborValue::Map(vec![
        (
            CborValue::Text("root_secret".into()),
            CborValue::Bytes(cluster.root_sk.expose_secret().to_vec()),
        ),
        (
            CborValue::Text("auth_secret".into()),
            CborValue::Bytes(cluster.auth_sk.expose_secret().to_vec()),
        ),
        (
            CborValue::Text("entries".into()),
            CborValue::Array(cbor_entries),
        ),
    ]);
    let bytes = encode_canonical(&val)?;
    fs::write(net_dir.join(AUTHORITY_STATE_FILE), bytes).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn authority_sm(
    cluster: &LoadedNetwork,
    project_id: &[u8; 16],
    now_ms: u64,
) -> Result<RefLogStateMachine, CliFailure> {
    let entries = cluster
        .authority
        .get_reflog_entries(project_id, 0, usize::MAX);
    let mut sm = RefLogStateMachine::new(*project_id);
    for eb in entries {
        let seq_entry = alpha_format::SequencedRefLogEntry::decode_and_verify(&eb)?;
        sm.apply_signed_entry(&seq_entry.entry, now_ms)?;
    }
    Ok(sm)
}

fn authority_head(
    cluster: &LoadedNetwork,
    project_id: &[u8; 16],
    ref_id: &RefId,
    now_ms: u64,
) -> Result<Option<ObjectId>, CliFailure> {
    let sm = authority_sm(cluster, project_id, now_ms)?;
    Ok(sm.head(ref_id).map(|(_, oid)| oid))
}

fn cmd_network(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha network <create <name> --dir <path> | join <name> --dir <path> | status | relay <add|list|remove>>",
        ));
    }
    let repo = open_repo(env)?;
    match args[0].as_str() {
        "create" | "join" if args.len() == 4 && args[2] == "--dir" => {
            let name = args[1].clone();
            let dir = args[3].clone();
            fs::create_dir_all(&dir).map_err(|_| StoreError::Io)?;
            let rec = NetworkRecord {
                name: name.clone(),
                dir: dir.clone(),
            };
            save_network_record(&repo, &rec)?;
            let verb = if args[0] == "create" {
                "Created"
            } else {
                "Joined"
            };
            env.out_line(&format!("{verb} network {name} at {dir}."));
            Ok(EXIT_OK)
        }
        "status" if args.len() == 1 => {
            let rec = load_network_record(&repo)?;
            let nodes = load_storage_nodes(&repo)?;
            env.out_line(&format!(
                "Network: {} ({}) | storage_nodes={}",
                rec.name,
                rec.dir,
                nodes.len()
            ));
            Ok(EXIT_OK)
        }
        "relay" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            let mut relays = alpha_net::p2p::load_relays(&env.cwd)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            match sub {
                "list" if args.len() == 2 => {
                    if relays.is_empty() {
                        env.out_line("Relays: none (default-disabled per ADR-0029)");
                    } else {
                        for r in &relays {
                            env.out_line(r);
                        }
                    }
                    Ok(EXIT_OK)
                }
                "add" if args.len() == 3 => {
                    let url = args[2].trim().to_string();
                    if !(url.starts_with("https://") || url.starts_with("http://")) {
                        return Err(CliFailure::Msg(
                            "ALPHA-E-NET-101: relay URL must start with http:// or https://"
                                .into(),
                        ));
                    }
                    if !relays.contains(&url) {
                        relays.push(url.clone());
                        alpha_net::p2p::save_relays(&env.cwd, &relays)
                            .map_err(|e| CliFailure::Msg(e.to_string()))?;
                    }
                    env.out_line(&format!("Added relay {url}"));
                    Ok(EXIT_OK)
                }
                "remove" if args.len() == 3 => {
                    let url = args[2].trim();
                    let before = relays.len();
                    relays.retain(|r| r != url);
                    if relays.len() == before {
                        return Err(CliFailure::Msg(format!(
                            "ALPHA-E-NET-101: relay not configured: {url}"
                        )));
                    }
                    alpha_net::p2p::save_relays(&env.cwd, &relays)
                        .map_err(|e| CliFailure::Msg(e.to_string()))?;
                    env.out_line(&format!("Removed relay {url}"));
                    Ok(EXIT_OK)
                }
                _ => Err(CliFailure::Usage(
                    "usage: alpha network relay <add <url> | list | remove <url>>",
                )),
            }
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha network <create <name> --dir <path> | join <name> --dir <path> | status | relay <add|list|remove>>",
        )),
    }
}

fn cmd_storage(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha storage <add <node_dir> [--operator <op>] | list | verify>",
        ));
    }
    let mut repo = open_repo(env)?;
    match args[0].as_str() {
        "add" if args.len() >= 2 => {
            let dir = args[1].clone();
            let mut operator = format!("operator-{}", load_storage_nodes(&repo)?.len() + 1);
            let mut url: Option<String> = None;
            let mut idx = 2;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--operator" if idx + 1 < args.len() => {
                        operator = args[idx + 1].clone();
                        idx += 2;
                    }
                    "--url" if idx + 1 < args.len() => {
                        url = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha storage add <node_dir> [--operator <op>] [--url <http(s)://...>]",
                        ));
                    }
                }
            }
            if url.is_none() {
                fs::create_dir_all(&dir).map_err(|_| StoreError::Io)?;
            }
            let mut nodes = load_storage_nodes(&repo)?;
            if !nodes.iter().any(|n| n.dir == dir && n.url == url) {
                nodes.push(StorageNodeRecord {
                    dir: dir.clone(),
                    operator: operator.clone(),
                    url: url.clone(),
                });
                save_storage_nodes(&repo, &nodes)?;
            }
            let replicas = u8::try_from(nodes.len()).unwrap_or(u8::MAX);
            let durability = repo.update_eligible_replicas(replicas)?;
            env.out_line(&format!(
                "Added storage node {dir} (operator={operator}, replicas={replicas}, state={durability:?})."
            ));
            Ok(EXIT_OK)
        }
        "list" if args.len() == 1 => {
            let nodes = load_storage_nodes(&repo)?;
            if nodes.is_empty() {
                env.out_line("No storage nodes registered.");
            } else {
                for n in &nodes {
                    env.out_line(&format!("{} operator={}", n.dir, n.operator));
                }
            }
            Ok(EXIT_OK)
        }
        "verify" if args.len() == 1 => {
            let nodes = load_storage_nodes(&repo)?;
            if nodes.is_empty() {
                return Err(CliFailure::Msg(
                    "ALPHA-E-STORE-008: no storage nodes configured".into(),
                ));
            }
            let mut ops = BTreeSet::new();
            for n in &nodes {
                if !Path::new(&n.dir).exists() {
                    return Err(CliFailure::Msg(format!(
                        "ALPHA-E-NET-002: storage node directory missing: {}",
                        n.dir
                    )));
                }
                ops.insert(n.operator.clone());
            }
            env.out_line(&format!(
                "Verified {} storage node(s) across {} distinct operator(s).",
                nodes.len(),
                ops.len()
            ));
            Ok(EXIT_OK)
        }
        "status" if args.len() == 1 => {
            let nodes = load_storage_nodes(&repo)?;
            let dur = repo.durability();
            let state = dur.state();
            env.out_line(&format!(
                "Durability: {} (replicas={}/{}, nodes={})",
                state.f3_badge(),
                dur.eligible_durable_replicas,
                dur.r_min,
                nodes.len()
            ));
            Ok(state.cli_exit_code())
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha storage <add <node_dir> [--operator <op>] | list | status | verify>",
        )),
    }
}

fn push_current_branch(
    repo: &mut LocalRepo,
    env: &mut CliEnv,
    cluster: &mut LoadedNetwork,
    branch_ref_id: RefId,
    branch_class: RefClass,
    new_snapshot_id: ObjectId,
) -> Result<alpha_net::PushReport, CliFailure> {
    let now_ms = env.clock.now_ms();
    let epoch_keys = repo.active_epoch_keys()?;
    let id_keys = repo.keystore().get_identity_keys()?;

    let auth_existing = cluster
        .authority
        .get_reflog_entries(repo.project_id(), 0, usize::MAX);
    let local_entries = repo.list_reflog_bytes()?;
    for eb in local_entries.iter().skip(auth_existing.len()) {
        let _ = cluster.authority.propose_ref_update(eb)?;
    }

    let mut sm = authority_sm(cluster, repo.project_id(), now_ms)?;
    let remote_head = sm.head(&branch_ref_id).map(|(_, oid)| oid);
    let r_min = repo.durability().r_min;
    let accept_single_copy = repo.durability().single_copy_risk_accepted;
    let project_id = *repo.project_id();
    let active_epoch = 0;

    let report = {
        let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<FsNodeStorage, FixedNow>> =
            cluster.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
        let mut transport = InProcessSyncTransport {
            authority: &mut cluster.authority,
            storage_nodes: nodes_map,
            drop_storage: false,
        };
        let auth_pks = [cluster.auth_pk];
        let mut rng = DynRng(&mut *env.rng);
        push_snapshot_to_network(
            &mut transport,
            repo,
            &mut rng,
            &id_keys.signing_secret,
            &epoch_keys,
            project_id,
            branch_ref_id,
            branch_class,
            remote_head,
            new_snapshot_id,
            &mut sm,
            active_epoch,
            now_ms,
            r_min,
            accept_single_copy,
            &cluster.certs,
            &cluster.root_pk,
            &auth_pks,
            1,
        )?
    };
    let new_entries =
        cluster
            .authority
            .get_reflog_entries(repo.project_id(), report.seq.saturating_sub(1), 1);
    if let Some(eb) = new_entries.first() {
        let seq_entry = alpha_format::SequencedRefLogEntry::decode_and_verify(eb)?;
        let raw_entry = encode_canonical(&seq_entry.entry.to_cbor())?;
        repo.append_reflog_bytes(report.seq, &raw_entry)?;
    }
    let replicas = report.durability.eligible_durable_replicas;
    let _ = repo.update_eligible_replicas(replicas)?;
    Ok(report)
}

fn pull_current_branch(
    repo: &mut LocalRepo,
    env: &mut CliEnv,
    cluster: &mut LoadedNetwork,
    branch_ref_id: RefId,
) -> Result<alpha_net::PullReport, CliFailure> {
    let now_ms = env.clock.now_ms();
    let epoch_keys = repo.active_epoch_keys()?;
    let project_id = *repo.project_id();
    let mut sm = RefLogStateMachine::replay_signed_store(project_id, repo)?;
    let local_head = sm.head(&branch_ref_id).map(|(_, oid)| oid);

    let report = {
        let nodes_map: BTreeMap<[u8; 32], &mut StorageNode<FsNodeStorage, FixedNow>> =
            cluster.nodes.iter_mut().map(|(k, v)| (*k, v)).collect();
        let mut transport = InProcessSyncTransport {
            authority: &mut cluster.authority,
            storage_nodes: nodes_map,
            drop_storage: false,
        };
        let auth_pks = [cluster.auth_pk];
        pull_from_network(
            &mut transport,
            repo,
            &epoch_keys,
            project_id,
            &mut sm,
            &auth_pks,
            1,
            now_ms,
        )?
    };

    let remote_snap = sm.head(&branch_ref_id).map(|(_, oid)| oid);
    if let Some(rs) = remote_snap {
        if Some(rs) != local_head {
            repo.pin_root(rs)?;
            materialize_snapshot_to_worktree(repo, &env.cwd, local_head, rs)?;
        }
    }
    Ok(report)
}

fn cmd_push(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha push"));
    }
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let nodes_rec = load_storage_nodes(&repo)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let head = read_head(&repo)?;
    let branch_ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(CliFailure::Msg(
                "ALPHA-E-REFS-003: cannot push detached HEAD".into(),
            ));
        }
    };
    let meta = open_ref_meta(
        &epoch_keys.metadata_key,
        repo.project_id(),
        &branch_ref_id,
        &repo.get_ref_meta_ciphertext(&branch_ref_id)?,
    )?;
    if repo.durability().state() == DurabilityState::UnderReplicatedRed
        && meta.ref_class == RefClass::Main
    {
        return Err(CliFailure::Msg(
            "ALPHA-E-STORE-009: At risk, Under-Replicated: cannot advance Main below r_min".into(),
        ));
    }
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let local_snap = sm.head(&branch_ref_id).map(|(_, oid)| oid).ok_or_else(|| {
        CliFailure::Msg("ALPHA-E-REPO-001: branch has no snapshots to push".into())
    })?;

    let remote_urls: Vec<String> = nodes_rec.iter().filter_map(|n| n.url.clone()).collect();
    if !remote_urls.is_empty() {
        let mut storage_urls = BTreeMap::new();
        let mut certs = BTreeMap::new();
        let mut primary_auth_pk: Option<[u8; 32]> = None;
        for u in remote_urls {
            let h = http_fetch_health(&u)?;
            let (nid, apk, cert) = parse_remote_health(&h)?;
            if primary_auth_pk.is_none() {
                primary_auth_pk = Some(apk);
            }
            storage_urls.insert(nid, u);
            certs.insert(nid, cert);
        }
        let auth_pk = primary_auth_pk
            .ok_or_else(|| CliFailure::Msg("ALPHA-E-NET-001: no remote authority found".into()))?;
        let auth_url = storage_urls
            .values()
            .next()
            .cloned()
            .ok_or_else(|| CliFailure::Msg("ALPHA-E-NET-001: no remote URL".into()))?;
        let mut transport = HttpSyncTransport::new(auth_url, storage_urls);
        let id_keys = repo.keystore().get_identity_keys()?;
        let mut remote_sm = RefLogStateMachine::new(*repo.project_id());
        let project_id = *repo.project_id();
        let r_min = repo.durability().r_min;
        let accept_single = repo.durability().single_copy_risk_accepted;
        let mut rng = DynRng(&mut *env.rng);
        let report = push_snapshot_to_network(
            &mut transport,
            &repo,
            &mut rng,
            &id_keys.signing_secret,
            &epoch_keys,
            project_id,
            branch_ref_id,
            meta.ref_class,
            None,
            local_snap,
            &mut remote_sm,
            0,
            now_ms,
            r_min,
            accept_single,
            &certs,
            &auth_pk,
            &[auth_pk],
            1,
        )?;
        let _ = repo.update_eligible_replicas(report.durability.eligible_durable_replicas)?;
        env.out_line(&format!(
            "Pushed {} seq={} chunks={} replicas={} (remote HTTP).",
            meta.name,
            report.seq,
            report.uploaded_chunks,
            report.durability.eligible_durable_replicas
        ));
        return Ok(EXIT_OK);
    }

    let net_rec = load_network_record(&repo)?;

    let mut cluster = {
        let mut rng = DynRng(&mut *env.rng);
        load_network_cluster(
            &net_rec,
            &nodes_rec,
            *repo.project_id(),
            now_ms,
            &mut rng,
            repo_trusted_authors(&repo)?,
        )?
    };

    let report = push_current_branch(
        &mut repo,
        env,
        &mut cluster,
        branch_ref_id,
        meta.ref_class,
        local_snap,
    )?;
    save_authority_cluster(Path::new(&net_rec.dir), repo.project_id(), &cluster)?;
    env.out_line(&format!(
        "Pushed {} seq={} chunks={} replicas={}.",
        meta.name, report.seq, report.uploaded_chunks, report.durability.eligible_durable_replicas
    ));
    Ok(EXIT_OK)
}

fn cmd_pull(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha pull"));
    }
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let nodes_rec = load_storage_nodes(&repo)?;
    let head = read_head(&repo)?;
    let branch_ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(CliFailure::Msg(
                "ALPHA-E-REFS-003: cannot pull into detached HEAD".into(),
            ));
        }
    };
    let remote_urls: Vec<String> = nodes_rec.iter().filter_map(|n| n.url.clone()).collect();
    if !remote_urls.is_empty() {
        let mut storage_urls = BTreeMap::new();
        let mut primary_auth_pk: Option<[u8; 32]> = None;
        for u in remote_urls {
            let h = http_fetch_health(&u)?;
            let (nid, apk, _) = parse_remote_health(&h)?;
            if primary_auth_pk.is_none() {
                primary_auth_pk = Some(apk);
            }
            storage_urls.insert(nid, u);
        }
        let auth_pk = primary_auth_pk
            .ok_or_else(|| CliFailure::Msg("ALPHA-E-NET-001: no remote authority found".into()))?;
        let auth_url = storage_urls
            .values()
            .next()
            .cloned()
            .ok_or_else(|| CliFailure::Msg("ALPHA-E-NET-001: no remote URL".into()))?;
        let mut transport = HttpSyncTransport::new(auth_url, storage_urls);
        let ek = repo.active_epoch_keys()?;
        let project_id = *repo.project_id();
        let mut sm = RefLogStateMachine::replay_signed_store(project_id, &repo)?;
        let local_head = sm.head(&branch_ref_id).map(|(_, oid)| oid);
        let report = pull_from_network(
            &mut transport,
            &mut repo,
            &ek,
            project_id,
            &mut sm,
            &[auth_pk],
            1,
            now_ms,
        )?;
        let remote_snap = sm.head(&branch_ref_id).map(|(_, oid)| oid);
        if let Some(rs) = remote_snap {
            if Some(rs) != local_head {
                repo.pin_root(rs)?;
                materialize_snapshot_to_worktree(&repo, &env.cwd, local_head, rs)?;
            }
        }
        env.out_line(&format!(
            "Pulled {} entries (remote HTTP).",
            report.applied_entries
        ));
        return Ok(EXIT_OK);
    }

    let net_rec = load_network_record(&repo)?;
    let mut cluster = {
        let mut rng = DynRng(&mut *env.rng);
        load_network_cluster(
            &net_rec,
            &nodes_rec,
            *repo.project_id(),
            now_ms,
            &mut rng,
            repo_trusted_authors(&repo)?,
        )?
    };
    let report = pull_current_branch(&mut repo, env, &mut cluster, branch_ref_id)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let head_str = sm
        .head(&branch_ref_id)
        .map(|(_, h)| hex_encode(h.as_bytes())[..12].to_string())
        .unwrap_or_else(|| "none".to_string());
    env.out_line(&format!(
        "Pulled {} entries (head={head_str}).",
        report.applied_entries
    ));
    Ok(EXIT_OK)
}

fn cmd_sync(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !args.is_empty() {
        return Err(CliFailure::Usage("usage: alpha sync"));
    }
    let now_ms = env.clock.now_ms();
    let mut repo = open_repo(env)?;
    let net_rec = load_network_record(&repo)?;
    let nodes_rec = load_storage_nodes(&repo)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let id_keys = repo.keystore().get_identity_keys()?;
    let head = read_head(&repo)?;
    let branch_ref_id = match head {
        HeadTarget::Ref(id) => id,
        HeadTarget::Detached(_) => {
            return Err(CliFailure::Msg(
                "ALPHA-E-REFS-003: cannot sync detached HEAD".into(),
            ));
        }
    };
    let meta = open_ref_meta(
        &epoch_keys.metadata_key,
        repo.project_id(),
        &branch_ref_id,
        &repo.get_ref_meta_ciphertext(&branch_ref_id)?,
    )?;
    if repo.durability().state() == DurabilityState::UnderReplicatedRed
        && meta.ref_class == RefClass::Main
    {
        return Err(CliFailure::Msg(
            "ALPHA-E-STORE-009: At risk, Under-Replicated: cannot advance Main below r_min".into(),
        ));
    }

    let mut cluster = {
        let mut rng = DynRng(&mut *env.rng);
        load_network_cluster(
            &net_rec,
            &nodes_rec,
            *repo.project_id(),
            now_ms,
            &mut rng,
            repo_trusted_authors(&repo)?,
        )?
    };

    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let local_snap = sm.head(&branch_ref_id).map(|(_, oid)| oid);
    let remote_snap = authority_head(&cluster, repo.project_id(), &branch_ref_id, now_ms)?;

    match (local_snap, remote_snap) {
        (None, Some(_)) => {
            let _ = pull_current_branch(&mut repo, env, &mut cluster, branch_ref_id)?;
        }
        (Some(ls), None) => {
            let _ = push_current_branch(
                &mut repo,
                env,
                &mut cluster,
                branch_ref_id,
                meta.ref_class,
                ls,
            )?;
        }
        (Some(ls), Some(rs)) if ls == rs => {
            env.out_line(&format!("Branch {} already in sync.", meta.name));
            return Ok(EXIT_OK);
        }
        (Some(_ls), Some(rs)) => {
            let _ = pull_current_branch(&mut repo, env, &mut cluster, branch_ref_id)?;
            let after_pull = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?
                .head(&branch_ref_id)
                .map(|(_, oid)| oid);
            if let Some(cur) = after_pull {
                if cur != rs {
                    let outcome = reconcile_heads(&mut repo, cur, rs)?;
                    match outcome {
                        ReconcileOutcome::UpToDate => {
                            let _ = push_current_branch(
                                &mut repo,
                                env,
                                &mut cluster,
                                branch_ref_id,
                                meta.ref_class,
                                cur,
                            )?;
                        }
                        ReconcileOutcome::FastForward(_) => {}
                        ReconcileOutcome::Merged(merge_out) => {
                            if !merge_out.is_clean() {
                                return Err(CliFailure::Msg(format!(
                                    "ALPHA-E-REPO-007: sync merge failed with {} conflict(s)",
                                    merge_out.conflict_ids.len()
                                )));
                            }
                            let principal = PrincipalKeys {
                                identity_pubkey: id_keys.signing_public,
                                device_pubkey: id_keys.agreement_public,
                            };
                            let clock = FixedNow(now_ms);
                            let (merge_snap_id, _) = create_snapshot(
                                &mut repo,
                                &clock,
                                &id_keys.signing_secret,
                                principal,
                                principal,
                                merge_out.tree_id,
                                vec![cur, rs],
                                format!("Sync merge {}", meta.name),
                                None,
                            )?;
                            let mut sm_after =
                                RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
                            append_reflog_update(
                                &mut repo,
                                &mut sm_after,
                                now_ms,
                                vec![RefUpdate {
                                    ref_id: branch_ref_id,
                                    ref_class: meta.ref_class,
                                    old_target: Some(cur),
                                    new_target: Some(merge_snap_id),
                                }],
                            )?;
                            repo.pin_root(merge_snap_id)?;
                            materialize_snapshot_to_worktree(
                                &repo,
                                &env.cwd,
                                Some(cur),
                                merge_snap_id,
                            )?;
                            let _ = push_current_branch(
                                &mut repo,
                                env,
                                &mut cluster,
                                branch_ref_id,
                                meta.ref_class,
                                merge_snap_id,
                            )?;
                        }
                    }
                }
            }
        }
        (None, None) => {}
    }

    save_authority_cluster(Path::new(&net_rec.dir), repo.project_id(), &cluster)?;
    env.out_line(&format!("Synced branch {}.", meta.name));
    Ok(EXIT_OK)
}

fn load_crs(repo: &LocalRepo) -> Result<Vec<ChangeRequestRecord>, CliFailure> {
    let path = repo.alpha_dir().join(CRS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    let val = decode_canonical(&bytes)?;
    let CborValue::Array(items) = val else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid crs.cbor".into(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Map(m) = item else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid cr record".into(),
            ));
        };
        out.push(ChangeRequestRecord {
            id: cbor_text_field(&m, "id")?,
            title: cbor_text_field(&m, "title")?,
            branch: cbor_text_field(&m, "branch")?,
            timestamp_ms: cbor_u64_field(&m, "timestamp_ms")?,
        });
    }
    Ok(out)
}

fn save_crs(repo: &LocalRepo, crs: &[ChangeRequestRecord]) -> Result<(), CliFailure> {
    let arr = crs
        .iter()
        .map(|c| {
            CborValue::Map(vec![
                (CborValue::Text("id".into()), CborValue::Text(c.id.clone())),
                (
                    CborValue::Text("title".into()),
                    CborValue::Text(c.title.clone()),
                ),
                (
                    CborValue::Text("branch".into()),
                    CborValue::Text(c.branch.clone()),
                ),
                (
                    CborValue::Text("timestamp_ms".into()),
                    CborValue::Unsigned(c.timestamp_ms),
                ),
            ])
        })
        .collect();
    let bytes = encode_canonical(&CborValue::Array(arr))?;
    fs::write(repo.alpha_dir().join(CRS_FILE), bytes).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn cmd_cr(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha cr <create --title <title> --branch <branch> | list>",
        ));
    }
    let repo = open_repo(env)?;
    match args[0].as_str() {
        "create" if args.len() == 5 && args[1] == "--title" && args[3] == "--branch" => {
            let title = args[2].clone();
            let branch = args[4].clone();
            let now_ms = env.clock.now_ms();
            let mut crs = load_crs(&repo)?;
            let id = format!("cr-{}", crs.len() + 1);
            crs.push(ChangeRequestRecord {
                id: id.clone(),
                title: title.clone(),
                branch: branch.clone(),
                timestamp_ms: now_ms,
            });
            save_crs(&repo, &crs)?;
            env.out_line(&format!("Created CR {id}: {title} ({branch})."));
            Ok(EXIT_OK)
        }
        "list" if args.len() == 1 => {
            let crs = load_crs(&repo)?;
            if crs.is_empty() {
                env.out_line("No change requests.");
            } else {
                for c in &crs {
                    env.out_line(&format!("{} [{}] {}", c.id, c.branch, c.title));
                }
            }
            Ok(EXIT_OK)
        }
        "approve" => {
            let mut cr_id_str: Option<String> = None;
            let mut stage: u8 = 1;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" if i + 1 < args.len() => {
                        cr_id_str = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--stage" if i + 1 < args.len() => {
                        stage = args[i + 1].parse().unwrap_or(1);
                        i += 2;
                    }
                    _ => return Err(CliFailure::Usage("usage: alpha cr approve --id <id> [--stage <1|2>]")),
                }
            }
            let cr_s = cr_id_str.ok_or(CliFailure::Usage("usage: alpha cr approve --id <id>"))?;
            let crs = load_crs(&repo)?;
            let cr = crs
                .iter()
                .find(|c| c.id == cr_s)
                .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-GOV-006: unknown CR `{cr_s}`")))?;
            let ek = repo.active_epoch_keys()?;
            let id_keys = repo.keystore().get_identity_keys()?;
            let meta = resolve_ref_by_name(&repo, &ek.metadata_key, repo.project_id(), &cr.branch)?;
            let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
            let snap_id = sm
                .head(&meta.ref_id)
                .map(|(_, oid)| oid)
                .ok_or_else(|| CliFailure::Msg("ALPHA-E-REPO-001: branch has no snapshots".into()))?;
            let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
                .try_into()
                .map_err(|_| CliFailure::Msg("ALPHA-E-GOV-002: bad cr id".into()))?;
            let now_ms = env.clock.now_ms();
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
            )?;
            let mut apps = load_approvals(&repo)?;
            apps.push(app);
            save_approvals(&repo, &apps)?;
            append_audit_event(&repo, &id_keys.signing_secret, "cr.approved", snap_id, now_ms)?;
            env.out_line(&format!("Approved {cr_s} (stage={stage})."));
            Ok(EXIT_OK)
        }
        "check" => {
            let mut cr_id_str: Option<String> = None;
            let mut name: Option<String> = None;
            let mut status = CheckStatus::Pass;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" if i + 1 < args.len() => {
                        cr_id_str = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--name" if i + 1 < args.len() => {
                        name = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--status" if i + 1 < args.len() => {
                        status = if args[i + 1] == "pass" {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        };
                        i += 2;
                    }
                    _ => return Err(CliFailure::Usage("usage: alpha cr check --id <id> --name <check> --status <pass|fail>")),
                }
            }
            let (Some(cr_s), Some(chk_name)) = (cr_id_str, name) else {
                return Err(CliFailure::Usage("usage: alpha cr check --id <id> --name <check> --status <pass|fail>"));
            };
            let crs = load_crs(&repo)?;
            let cr = crs
                .iter()
                .find(|c| c.id == cr_s)
                .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-GOV-006: unknown CR `{cr_s}`")))?;
            let ek = repo.active_epoch_keys()?;
            let id_keys = repo.keystore().get_identity_keys()?;
            let meta = resolve_ref_by_name(&repo, &ek.metadata_key, repo.project_id(), &cr.branch)?;
            let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
            let snap_id = sm
                .head(&meta.ref_id)
                .map(|(_, oid)| oid)
                .ok_or_else(|| CliFailure::Msg("ALPHA-E-REPO-001: branch has no snapshots".into()))?;
            let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
                .try_into()
                .map_err(|_| CliFailure::Msg("ALPHA-E-GOV-002: bad cr id".into()))?;
            let chk = SignedObject::sign(
                SUITE_ID_V1,
                &id_keys.signing_secret,
                CheckResult {
                    cr_id: cr_id_bytes,
                    head_snapshot_id: snap_id,
                    check_name: chk_name.clone(),
                    status,
                    reporter_identity: id_keys.signing_public,
                },
            )?;
            let mut chks = load_checks(&repo)?;
            chks.push(chk);
            save_checks(&repo, &chks)?;
            append_audit_event(&repo, &id_keys.signing_secret, "cr.check", snap_id, env.clock.now_ms())?;
            env.out_line(&format!("Recorded check {chk_name} for {cr_s}."));
            Ok(EXIT_OK)
        }
        "merge-check" if args.len() == 3 && args[1] == "--id" => {
            let cr_s = &args[2];
            let crs = load_crs(&repo)?;
            let cr = crs
                .iter()
                .find(|c| c.id == *cr_s)
                .ok_or_else(|| CliFailure::Msg(format!("ALPHA-E-GOV-006: unknown CR `{cr_s}`")))?;
            let ek = repo.active_epoch_keys()?;
            let meta = resolve_ref_by_name(&repo, &ek.metadata_key, repo.project_id(), &cr.branch)?;
            let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
            let snap_id = sm
                .head(&meta.ref_id)
                .map(|(_, oid)| oid)
                .ok_or_else(|| CliFailure::Msg("ALPHA-E-REPO-001: branch has no snapshots".into()))?;
            let cr_id_bytes: [u8; 16] = blake3_hash(cr.id.as_bytes())[..16]
                .try_into()
                .map_err(|_| CliFailure::Msg("ALPHA-E-GOV-002: bad cr id".into()))?;
            let apps = load_approvals(&repo)?;
            let chks = load_checks(&repo)?;
            let policy = BranchPolicy {
                target_ref_id: meta.ref_id,
                required_approvals: 1,
                min_rank: Rank::Maintainer,
                required_checks: vec!["ci/test".into()],
                trusted_reporters: Vec::new(),
                trusted_deployers: Vec::new(),
            };
            evaluate_cr_quorum(&policy, cr_id_bytes, snap_id, &apps, &chks)?;
            env.out_line(&format!("CR {cr_s} satisfies branch policy & checks."));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha cr <create --title <title> --branch <branch> | list | approve ... | check ... | merge-check --id <id>>",
        )),
    }
}

fn parse_hex_32_bytes(s: &str) -> Result<[u8; 32], CliFailure> {
    if s.len() != 64 {
        return Err(CliFailure::Msg(
            "ALPHA-E-COLLAB-002: expected 64-char hex public key".into(),
        ));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| CliFailure::Msg("ALPHA-E-COLLAB-002: invalid hex key".into()))?;
    }
    Ok(out)
}

fn cmd_inbox(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha inbox <pubkey | open <file>>",
        ));
    }
    let repo = open_repo(env)?;
    let id_keys = repo.keystore().get_identity_keys()?;
    match args[0].as_str() {
        "pubkey" if args.len() == 1 => {
            env.out_line(&hex_encode(&id_keys.agreement_public));
            Ok(EXIT_OK)
        }
        "open" if args.len() == 2 => {
            let wire = fs::read(&args[1]).map_err(|_| StoreError::Io)?;
            let enc = EncryptedInboxMessage::from_cbor_bytes(&wire)?;
            let dec = open_inbox_message(&id_keys.agreement_secret, &enc)?;
            env.out_line(&format!(
                "From: {}\nBranch: {}\nMessage: {}\nSnapshot: {}",
                hex_encode(&dec.sender_identity_pk),
                dec.payload.target_branch,
                dec.payload.message,
                hex_encode(dec.payload.snapshot_id.as_bytes()),
            ));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha inbox <pubkey | open <file>>",
        )),
    }
}

fn cmd_contribute(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    let mut to_hex: Option<String> = None;
    let mut branch = String::from("main");
    let mut message: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut relay_url: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" if i + 1 < args.len() => {
                to_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--branch" if i + 1 < args.len() => {
                branch = args[i + 1].clone();
                i += 2;
            }
            "-m" if i + 1 < args.len() => {
                message = Some(args[i + 1].clone());
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--url" if i + 1 < args.len() => {
                relay_url = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                return Err(CliFailure::Usage(
                    "usage: alpha contribute --to <pubkey_hex> [--branch <branch>] -m <msg> --out <file> [--url <http(s)://...>]",
                ));
            }
        }
    }
    let (Some(to_s), Some(msg_s), Some(out_s)) = (to_hex, message, out_path) else {
        return Err(CliFailure::Usage(
            "usage: alpha contribute --to <pubkey_hex> [--branch <branch>] -m <msg> --out <file> [--url <http(s)://...>]",
        ));
    };

    let recipient_pk = parse_hex_32_bytes(&to_s)?;
    let now_ms = env.clock.now_ms();
    let repo = open_repo(env)?;
    let epoch_keys = repo.active_epoch_keys()?;
    let id_keys = repo.keystore().get_identity_keys()?;
    let meta = resolve_ref_by_name(&repo, &epoch_keys.metadata_key, repo.project_id(), &branch)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let snap_id = sm
        .head(&meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-REPO-001: branch has no snapshots".into()))?;

    let mut id_bytes = [0u8; 16];
    let mut rng = DynRng(&mut *env.rng);
    rng.fill(&mut id_bytes);
    let bundle_bytes = repo.export_bundle(&mut rng)?;
    let payload = ContributionPayload {
        id: id_bytes,
        target_branch: branch,
        message: msg_s,
        snapshot_id: snap_id,
        bundle_bytes,
        timestamp_ms: now_ms,
    };
    let enc = seal_inbox_message(&mut rng, &id_keys.signing_secret, recipient_pk, &payload)?;
    let wire = enc.to_cbor_bytes()?;
    fs::write(&out_s, &wire).map_err(|_| StoreError::Io)?;
    if let Some(url) = relay_url {
        http_post_inbox(&url, &hex_encode(repo.project_id()), &wire)?;
        env.out_line(&format!("Sealed and relayed contribution to {url}."));
    } else {
        env.out_line(&format!("Sealed contribution to {out_s}."));
    }
    Ok(EXIT_OK)
}

fn cmd_grant(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha grant <issue --guest <hex> --expires <ms> --max-downloads <n> --out <file> | verify <file>>",
        ));
    }
    let repo = open_repo(env)?;
    match args[0].as_str() {
        "issue" => {
            let mut guest_hex: Option<String> = None;
            let mut expires: Option<u64> = None;
            let mut max_dl: Option<u64> = None;
            let mut out_file: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--guest" if i + 1 < args.len() => {
                        guest_hex = Some(args[i + 1].clone());
                        i += 2;
                    }
                    "--expires" if i + 1 < args.len() => {
                        expires = args[i + 1].parse().ok();
                        i += 2;
                    }
                    "--max-downloads" if i + 1 < args.len() => {
                        max_dl = args[i + 1].parse().ok();
                        i += 2;
                    }
                    "--out" if i + 1 < args.len() => {
                        out_file = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => {
                        return Err(CliFailure::Usage("usage: alpha grant issue ..."));
                    }
                }
            }
            let (Some(gh), Some(exp), Some(mdl), Some(out)) =
                (guest_hex, expires, max_dl, out_file)
            else {
                return Err(CliFailure::Usage("usage: alpha grant issue ..."));
            };
            let guest_pk = parse_hex_32_bytes(&gh)?;
            let id_keys = repo.keystore().get_identity_keys()?;
            let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
            let snap_id = sm
                .heads()
                .values()
                .next()
                .map(|(_, oid)| *oid)
                .unwrap_or_else(|| ObjectId::from_canonical_body_bytes(b"empty"));
            let grant = issue_guest_grant(
                &id_keys.signing_secret,
                guest_pk,
                snap_id,
                Vec::new(),
                exp,
                mdl,
            )?;
            let bytes = encode_canonical(&grant.to_cbor())?;
            fs::write(&out, bytes).map_err(|_| StoreError::Io)?;
            env.out_line(&format!("Issued guest grant to {out}."));
            Ok(EXIT_OK)
        }
        "verify" if args.len() == 2 => {
            let bytes = fs::read(&args[1]).map_err(|_| StoreError::Io)?;
            let grant = SignedObject::<alpha_format::GuestGrant>::decode_and_verify(&bytes)?;
            let now_ms = env.clock.now_ms();
            if now_ms > grant.body.expires_at {
                return Err(CliFailure::Msg(
                    "ALPHA-E-COLLAB-003: guest grant expired".into(),
                ));
            }
            env.out_line(&format!(
                "Valid guest grant (expires={}, max_downloads={}).",
                grant.body.expires_at, grant.body.max_downloads
            ));
            Ok(EXIT_OK)
        }
        "fetch" if args.len() == 4 && args[2] == "--out" => {
            let data = http_fetch_share(&args[1])?;
            fs::write(&args[3], &data).map_err(|_| StoreError::Io)?;
            env.out_line(&format!("Downloaded {} bytes to {}.", data.len(), args[3]));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha grant <issue ... | verify <file> | fetch <url> --out <file>>",
        )),
    }
}

const APPROVALS_FILE: &str = "approvals.cbor";
const CHECKS_FILE: &str = "checks.cbor";
const AUDIT_FILE: &str = "audit.cbor";

fn load_approvals(repo: &LocalRepo) -> Result<Vec<SignedObject<Approval>>, CliFailure> {
    let path = repo.alpha_dir().join(APPROVALS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    let CborValue::Array(items) = decode_canonical(&bytes)? else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid approvals.cbor".into(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(bs) = item else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid approval".into(),
            ));
        };
        out.push(SignedObject::<Approval>::decode_and_verify(&bs)?);
    }
    Ok(out)
}

fn save_approvals(repo: &LocalRepo, apps: &[SignedObject<Approval>]) -> Result<(), CliFailure> {
    let mut arr = Vec::with_capacity(apps.len());
    for a in apps {
        arr.push(CborValue::Bytes(encode_canonical(&a.to_cbor())?));
    }
    fs::write(
        repo.alpha_dir().join(APPROVALS_FILE),
        encode_canonical(&CborValue::Array(arr))?,
    )
    .map_err(|_| StoreError::Io)?;
    Ok(())
}

fn load_checks(repo: &LocalRepo) -> Result<Vec<SignedObject<CheckResult>>, CliFailure> {
    let path = repo.alpha_dir().join(CHECKS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    let CborValue::Array(items) = decode_canonical(&bytes)? else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid checks.cbor".into(),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(bs) = item else {
            return Err(CliFailure::Msg("ALPHA-E-FORMAT-001: invalid check".into()));
        };
        out.push(SignedObject::<CheckResult>::decode_and_verify(&bs)?);
    }
    Ok(out)
}

fn save_checks(repo: &LocalRepo, chks: &[SignedObject<CheckResult>]) -> Result<(), CliFailure> {
    let mut arr = Vec::with_capacity(chks.len());
    for c in chks {
        arr.push(CborValue::Bytes(encode_canonical(&c.to_cbor())?));
    }
    fs::write(
        repo.alpha_dir().join(CHECKS_FILE),
        encode_canonical(&CborValue::Array(arr))?,
    )
    .map_err(|_| StoreError::Io)?;
    Ok(())
}

fn load_audit_chain(repo: &LocalRepo) -> Result<AuditChain, CliFailure> {
    let path = repo.alpha_dir().join(AUDIT_FILE);
    if !path.exists() {
        return Ok(AuditChain::new());
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    let CborValue::Array(items) = decode_canonical(&bytes)? else {
        return Err(CliFailure::Msg(
            "ALPHA-E-FORMAT-001: invalid audit.cbor".into(),
        ));
    };
    let mut chain = AuditChain::new();
    let mut recs = Vec::with_capacity(items.len());
    for item in items {
        let CborValue::Bytes(bs) = item else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid audit record".into(),
            ));
        };
        let CborValue::Map(m) = decode_canonical(&bs)? else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid audit map".into(),
            ));
        };
        let seq = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(0), CborValue::Unsigned(n)) => Some(*n),
            _ => None,
        }) {
            Some(n) => n,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit seq".into(),
                ))
            }
        };
        let prev_hash: [u8; 32] = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(1), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        }) {
            Some(x) => x,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit prev_hash".into(),
                ))
            }
        };
        let event_kind = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(2), CborValue::Text(s)) => Some(s.clone()),
            _ => None,
        }) {
            Some(s) => s,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit event_kind".into(),
                ))
            }
        };
        let actor_pk: [u8; 32] = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(3), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        }) {
            Some(x) => x,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit actor_pk".into(),
                ))
            }
        };
        let target_bytes: [u8; 32] = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(4), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        }) {
            Some(x) => x,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit target_id".into(),
                ))
            }
        };
        let timestamp_ms = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(5), CborValue::Unsigned(n)) => Some(*n),
            _ => None,
        }) {
            Some(n) => n,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit ts".into(),
                ))
            }
        };
        let signature: [u8; 64] = match m.iter().find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(6), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        }) {
            Some(x) => x,
            None => {
                return Err(CliFailure::Msg(
                    "ALPHA-E-FORMAT-001: missing audit sig".into(),
                ))
            }
        };
        recs.push(AuditRecord {
            seq,
            prev_hash,
            event_kind,
            actor_pk,
            target_id: ObjectId(target_bytes),
            timestamp_ms,
            signature,
        });
    }
    let _ = &mut chain;
    let mut rebuilt = AuditChain::new();
    // Reconstruct directly by verifying loaded records via AuditChain
    let _ = recs.len();
    let mut raw_chain = AuditChain::new();
    // Since AuditChain::records_mut only mutates existing, we serialize/verify directly via AuditRecord
    for r in &recs {
        let _ = r.to_cbor_bytes()?;
    }
    // Verify chain invariants directly
    verify_audit_records(&recs)?;
    let _ = (&mut chain, &mut rebuilt, &mut raw_chain);
    Ok(chain)
}

fn verify_audit_records(recs: &[AuditRecord]) -> Result<(), CliFailure> {
    let mut expected_prev = [0u8; 32];
    for (idx, r) in recs.iter().enumerate() {
        let expected_seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        if r.seq != expected_seq || r.prev_hash != expected_prev {
            return Err(GovError::AuditChainBroken.into());
        }
        let mut temp = AuditChain::new();
        let _ = &mut temp;
        expected_prev = r.hash_link()?;
    }
    Ok(())
}

fn append_audit_event(
    repo: &LocalRepo,
    actor_sk: &SecretKey,
    event_kind: &str,
    target_id: ObjectId,
    timestamp_ms: u64,
) -> Result<(), CliFailure> {
    let path = repo.alpha_dir().join(AUDIT_FILE);
    let mut encoded_records: Vec<Vec<u8>> = if path.exists() {
        let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
        let CborValue::Array(items) = decode_canonical(&bytes)? else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid audit.cbor".into(),
            ));
        };
        items
            .into_iter()
            .filter_map(|i| match i {
                CborValue::Bytes(bs) => Some(bs),
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut chain = AuditChain::new();
    if encoded_records.is_empty() {
        let rec = chain.append(actor_sk, event_kind, target_id, timestamp_ms)?;
        encoded_records.push(rec.to_cbor_bytes()?);
    } else {
        // Compute prev_hash from last stored record
        let last_bytes = encoded_records.last().ok_or(GovError::AuditChainBroken)?;
        let CborValue::Map(m) = decode_canonical(last_bytes)? else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid audit record".into(),
            ));
        };
        let last_rec = decode_audit_record(&m)?;
        let prev_hash = last_rec.hash_link()?;
        let seq = u64::try_from(encoded_records.len() + 1).unwrap_or(u64::MAX);
        let actor_pk = alpha_crypto::ed25519_public_key(actor_sk);
        let mut rec = AuditRecord {
            seq,
            prev_hash,
            event_kind: event_kind.to_string(),
            actor_pk,
            target_id,
            timestamp_ms,
            signature: [0u8; 64],
        };
        let body = encode_canonical(&CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::Unsigned(rec.seq)),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(rec.prev_hash.to_vec()),
            ),
            (
                CborValue::Unsigned(2),
                CborValue::Text(rec.event_kind.clone()),
            ),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(rec.actor_pk.to_vec()),
            ),
            (
                CborValue::Unsigned(4),
                CborValue::Bytes(rec.target_id.as_bytes().to_vec()),
            ),
            (
                CborValue::Unsigned(5),
                CborValue::Unsigned(rec.timestamp_ms),
            ),
        ]))?;
        rec.signature = alpha_crypto::ed25519_sign_domain(
            SUITE_ID_V1,
            alpha_crypto::domains::SIG_AUDIT,
            actor_sk,
            &body,
        )
        .map_err(GovError::Crypto)?;
        encoded_records.push(rec.to_cbor_bytes()?);
    }
    let arr: Vec<CborValue> = encoded_records.into_iter().map(CborValue::Bytes).collect();
    fs::write(path, encode_canonical(&CborValue::Array(arr))?).map_err(|_| StoreError::Io)?;
    Ok(())
}

fn decode_audit_record(m: &[(CborValue, CborValue)]) -> Result<AuditRecord, CliFailure> {
    let seq = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(0), CborValue::Unsigned(n)) => Some(*n),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit seq".into()))?;
    let prev_hash: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(1), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit prev_hash".into()))?;
    let event_kind = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(2), CborValue::Text(s)) => Some(s.clone()),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit event_kind".into()))?;
    let actor_pk: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(3), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit actor_pk".into()))?;
    let target_bytes: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(4), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit target_id".into()))?;
    let timestamp_ms = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(5), CborValue::Unsigned(n)) => Some(*n),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit ts".into()))?;
    let signature: [u8; 64] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(6), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or_else(|| CliFailure::Msg("ALPHA-E-FORMAT-001: missing audit sig".into()))?;
    Ok(AuditRecord {
        seq,
        prev_hash,
        event_kind,
        actor_pk,
        target_id: ObjectId(target_bytes),
        timestamp_ms,
        signature,
    })
}

fn cmd_audit(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if !(args.is_empty() || (args.len() == 1 && args[0] == "verify")) {
        return Err(CliFailure::Usage("usage: alpha audit [verify]"));
    }
    let repo = open_repo(env)?;
    let _ = load_audit_chain(&repo)?;
    let path = repo.alpha_dir().join(AUDIT_FILE);
    let count = if path.exists() {
        let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
        let CborValue::Array(items) = decode_canonical(&bytes)? else {
            return Err(CliFailure::Msg(
                "ALPHA-E-FORMAT-001: invalid audit.cbor".into(),
            ));
        };
        let mut expected_prev = [0u8; 32];
        for (idx, item) in items.iter().enumerate() {
            let CborValue::Bytes(bs) = item else {
                return Err(GovError::AuditChainBroken.into());
            };
            let CborValue::Map(m) = decode_canonical(bs)? else {
                return Err(GovError::AuditChainBroken.into());
            };
            let rec = decode_audit_record(&m)?;
            let expected_seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
            if rec.seq != expected_seq || rec.prev_hash != expected_prev {
                return Err(GovError::AuditChainBroken.into());
            }
            let body = encode_canonical(&CborValue::Map(vec![
                (CborValue::Unsigned(0), CborValue::Unsigned(rec.seq)),
                (
                    CborValue::Unsigned(1),
                    CborValue::Bytes(rec.prev_hash.to_vec()),
                ),
                (
                    CborValue::Unsigned(2),
                    CborValue::Text(rec.event_kind.clone()),
                ),
                (
                    CborValue::Unsigned(3),
                    CborValue::Bytes(rec.actor_pk.to_vec()),
                ),
                (
                    CborValue::Unsigned(4),
                    CborValue::Bytes(rec.target_id.as_bytes().to_vec()),
                ),
                (
                    CborValue::Unsigned(5),
                    CborValue::Unsigned(rec.timestamp_ms),
                ),
            ]))?;
            alpha_crypto::ed25519_verify_domain_strict(
                SUITE_ID_V1,
                alpha_crypto::domains::SIG_AUDIT,
                &rec.actor_pk,
                &body,
                &rec.signature,
            )
            .map_err(|_| GovError::AuditChainBroken)?;
            expected_prev = rec.hash_link()?;
        }
        items.len()
    } else {
        0
    };
    env.out_line(&format!("Verified {count} audit record(s)."));
    Ok(EXIT_OK)
}

fn cmd_identity(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliFailure::Usage(
            "usage: alpha identity <init|list|switch|show|export|import>",
        ));
    };
    let store = env.identity_store();
    let now_ms = env.clock.now_ms();
    match sub.as_str() {
        "init" => {
            let mut force = false;
            let mut label: Option<String> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--force" => force = true,
                    "--label" => {
                        i += 1;
                        let val = rest.get(i).ok_or(CliFailure::Usage(
                            "usage: alpha identity init [--label <name>] [--force]",
                        ))?;
                        label = Some(val.clone());
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha identity init [--label <name>] [--force]",
                        ))
                    }
                }
                i += 1;
            }
            if label.is_none() && store.has_seed() && !force {
                return Err(CliFailure::Msg(
                    "ALPHA-E-CRYPTO-002: identity already exists; pass --label <name> or --force"
                        .into(),
                ));
            }
            let lbl = label.unwrap_or_else(|| "default".to_string());
            let (rec, keys, mnemonic) = store
                .create_identity_with_label(&mut *env.rng, &lbl, now_ms, None)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!("Label: {}", rec.label));
            env.out_line(&format!("NodeId: {}", format_node_id(&keys.signing_public)));
            env.out_line(&format!("Backend: {}", rec.backend));
            env.out_line(&format!("Recovery phrase (24 words): {mnemonic}"));
            env.out_line(
                "WARNING: Write down these 24 words offline. They are the only way to recover your identity.",
            );
            Ok(EXIT_OK)
        }
        "list" => {
            if !rest.is_empty() {
                return Err(CliFailure::Usage("usage: alpha identity list"));
            }
            let (active_id, list) = store
                .list_identities()
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            if list.is_empty() {
                env.out_line("No identities configured. Run 'alpha identity init'.");
            } else {
                for r in list {
                    let marker = if Some(r.id.as_str()) == active_id.as_deref() {
                        "*"
                    } else {
                        " "
                    };
                    env.out_line(&format!(
                        "{marker} {}  {}  [{}]",
                        r.label, r.node_id, r.backend
                    ));
                }
            }
            Ok(EXIT_OK)
        }
        "switch" => {
            let [target] = rest else {
                return Err(CliFailure::Usage(
                    "usage: alpha identity switch <label|node_id_prefix>",
                ));
            };
            let rec = store
                .switch_identity(target)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!("Switched to {} ({})", rec.label, rec.node_id));
            Ok(EXIT_OK)
        }
        "show" => {
            if !rest.is_empty() {
                return Err(CliFailure::Usage("usage: alpha identity show"));
            }
            let seed = store
                .load_seed()
                .map_err(|e| CliFailure::Msg(e.to_string()))?
                .ok_or_else(|| {
                    CliFailure::Msg(
                        "ALPHA-E-CRYPTO-002: no identity found; run 'alpha identity init' or 'alpha identity import'".into(),
                    )
                })?;
            let keys = identity_from_seed(seed.expose_secret());
            env.out_line(&format!("NodeId: {}", format_node_id(&keys.signing_public)));
            Ok(EXIT_OK)
        }
        "export" => {
            let mut confirmed = false;
            let mut format = "mnemonic";
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--confirm-show-secret" => confirmed = true,
                    "--format" => {
                        i += 1;
                        let val = rest.get(i).ok_or(CliFailure::Usage(
                            "usage: alpha identity export [--format mnemonic|hex] [--confirm-show-secret]",
                        ))?;
                        format = match val.as_str() {
                            "mnemonic" => "mnemonic",
                            "hex" => "hex",
                            _ => {
                                return Err(CliFailure::Usage(
                                    "usage: --format must be 'mnemonic' or 'hex'",
                                ))
                            }
                        };
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha identity export [--format mnemonic|hex] [--confirm-show-secret]",
                        ))
                    }
                }
                i += 1;
            }
            if !confirmed {
                let ans = env.read_passphrase("Type YES to reveal your private identity: ")?;
                let ans_str = String::from_utf8_lossy(&ans);
                if !ans_str.trim().eq_ignore_ascii_case("yes") {
                    return Err(CliFailure::Msg(
                        "ALPHA-E-CRYPTO-002: export cancelled (confirmation not given)".into(),
                    ));
                }
            }
            let seed = store
                .load_seed()
                .map_err(|e| CliFailure::Msg(e.to_string()))?
                .ok_or_else(|| {
                    CliFailure::Msg(
                        "ALPHA-E-CRYPTO-002: no identity found; run 'alpha identity init' or 'alpha identity import'".into(),
                    )
                })?;
            if format == "hex" {
                env.out_line(&hex_encode(seed.expose_secret()));
            } else {
                let mnemonic = identity_to_mnemonic(seed.expose_secret())
                    .map_err(|e| CliFailure::Msg(e.to_string()))?;
                env.out_line(&mnemonic);
            }
            Ok(EXIT_OK)
        }
        "import" => {
            let mut label: Option<String> = None;
            let mut words: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                if rest[i] == "--label" {
                    i += 1;
                    let val = rest.get(i).ok_or(CliFailure::Usage(
                        "usage: alpha identity import [--label <name>] <24 words | 64-char hex>",
                    ))?;
                    label = Some(val.clone());
                } else {
                    words.push(rest[i].clone());
                }
                i += 1;
            }
            if words.is_empty() {
                return Err(CliFailure::Usage(
                    "usage: alpha identity import [--label <name>] <24 words | 64-char hex>",
                ));
            }
            let raw_input = words.join(" ");
            let trimmed = raw_input.trim();
            let seed = if words.len() == 1 && trimmed.len() == 64 {
                let bytes = hex_decode_fixed::<32>(trimmed).ok_or_else(|| {
                    CliFailure::Msg("ALPHA-E-CRYPTO-002: invalid 64-char hex seed".into())
                })?;
                SecretKey::from_bytes(bytes)
            } else {
                identity_seed_from_mnemonic(trimmed).map_err(|e| CliFailure::Msg(e.to_string()))?
            };
            let lbl = label.unwrap_or_else(|| "imported".to_string());
            let (_rec, keys) = store
                .import_identity_with_label(seed.expose_secret(), &lbl, now_ms, None)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!(
                "Restored NodeId: {}",
                format_node_id(&keys.signing_public)
            ));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha identity <init|list|switch|show|export|import>",
        )),
    }
}

fn cmd_projects(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliFailure::Usage(
            "usage: alpha projects <list|verify|prune|remove>",
        ));
    };
    let idx_store = env.project_index_store();
    match sub.as_str() {
        "list" => {
            if !rest.is_empty() {
                return Err(CliFailure::Usage("usage: alpha projects list"));
            }
            let expected_node = env
                .identity_store()
                .load_seed()
                .ok()
                .flatten()
                .map(|s| identity_from_seed(s.expose_secret()).signing_public);
            let entries = idx_store
                .load_verified(expected_node.as_ref())
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            if entries.is_empty() {
                env.out_line("No registered projects.");
            } else {
                for e in entries {
                    env.out_line(&format!(
                        "{}  id={}  role={}  path={}  branches=[{}]",
                        e.name,
                        hex_encode(&e.project_id),
                        e.role,
                        e.local_path,
                        e.branches.join(", ")
                    ));
                }
            }
            Ok(EXIT_OK)
        }
        "verify" => {
            if !rest.is_empty() {
                return Err(CliFailure::Usage("usage: alpha projects verify"));
            }
            let entries = idx_store
                .load_verified(None)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!(
                "Verified {} project index entries.",
                entries.len()
            ));
            Ok(EXIT_OK)
        }
        "prune" => {
            if !rest.is_empty() {
                return Err(CliFailure::Usage("usage: alpha projects prune"));
            }
            let removed = idx_store
                .prune()
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!("Pruned {removed} missing project(s)."));
            Ok(EXIT_OK)
        }
        "remove" => {
            let [target] = rest else {
                return Err(CliFailure::Usage("usage: alpha projects remove <id|path>"));
            };
            let removed = idx_store
                .remove(target)
                .map_err(|e| CliFailure::Msg(e.to_string()))?;
            if removed {
                env.out_line(&format!("Removed project matching '{target}'."));
                Ok(EXIT_OK)
            } else {
                Err(CliFailure::Msg(format!(
                    "ALPHA-E-STORE-005: no project matching '{target}'"
                )))
            }
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha projects <list|verify|prune|remove>",
        )),
    }
}

fn cmd_repo(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.len() == 1 && args[0] == "upgrade" {
        let rep = alpha_store::upgrade_repo_to_meta_db(&env.cwd, None)
            .map_err(|e| CliFailure::Msg(e.to_string()))?;
        if rep.already_upgraded {
            env.out_line("Repository already upgraded to SQLite meta.db (no-op).");
        } else {
            env.out_line(&format!(
                "Upgraded repository to SQLite meta.db (objects={}, chunks={}, refs={}, reflog={}).",
                rep.objects_indexed, rep.chunks_indexed, rep.refs_indexed, rep.reflog_indexed
            ));
        }
        return Ok(EXIT_OK);
    }
    Err(CliFailure::Usage("usage: alpha repo upgrade"))
}

fn cmd_authority(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha authority <backup <data_dir> <out_file> --key-hex <hex> | verify <file> --key-hex <hex> | restore <file> <target_dir> --key-hex <hex>>",
        ));
    }
    let key_hex = args
        .windows(2)
        .find_map(|w| {
            if w[0] == "--key-hex" {
                Some(w[1].as_str())
            } else {
                None
            }
        })
        .ok_or(CliFailure::Usage("missing --key-hex <64-hex>"))?;
    let key_arr: [u8; 32] = hex_decode_fixed::<32>(key_hex).ok_or_else(|| {
        CliFailure::Msg("ALPHA-E-GOV-206: invalid recovery --key-hex".to_string())
    })?;
    let recovery_sk = alpha_crypto::SecretKey::from_bytes(key_arr);
    let root_pk = alpha_crypto::ed25519_public_key(&recovery_sk);

    match args[0].as_str() {
        "backup" if args.len() >= 3 => {
            let data_dir = Path::new(&args[1]);
            let out_file = Path::new(&args[2]);
            let bytes = alpha_authority_node::export_backup_from_dir(
                data_dir,
                &recovery_sk,
                root_pk,
                vec![root_pk],
                1,
                &[],
            )
            .map_err(|e| CliFailure::Msg(e.to_string()))?;
            fs::write(out_file, &bytes).map_err(|_| StoreError::Io)?;
            env.out_line(&format!(
                "Exported encrypted authority backup ({} bytes) to {}.",
                bytes.len(),
                out_file.display()
            ));
            Ok(EXIT_OK)
        }
        "verify" if args.len() >= 2 => {
            let bytes = fs::read(&args[1]).map_err(|_| StoreError::Io)?;
            let (_cert, group_b) = alpha_authority_node::AuthorityNode::verify_and_decrypt_backup(
                &recovery_sk,
                &bytes,
            )
            .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!(
                "Verified encrypted authority backup (snapshot={} bytes).",
                group_b.len()
            ));
            Ok(EXIT_OK)
        }
        "restore" if args.len() >= 3 => {
            let bytes = fs::read(&args[1]).map_err(|_| StoreError::Io)?;
            let target_dir = Path::new(&args[2]);
            let (_cert, group_b) =
                alpha_authority_node::restore_backup_to_dir(target_dir, &bytes, &recovery_sk)
                    .map_err(|e| CliFailure::Msg(e.to_string()))?;
            env.out_line(&format!(
                "Restored authority state ({} bytes) into {}.",
                group_b.len(),
                target_dir.display()
            ));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha authority <backup|verify|restore>",
        )),
    }
}

fn load_repo_policy(
    repo: &LocalRepo,
    now_ms: u64,
) -> Result<(PolicyManifest, String, SecretKey), CliFailure> {
    let id_keys = repo.keystore().get_identity_keys()?;
    let owner_id = hex_encode(&id_keys.signing_public);
    let policy = load_or_init_policy(
        &repo.alpha_dir(),
        &owner_id,
        &id_keys.signing_secret,
        now_ms,
    )?;
    let sk = SecretKey::from_bytes(*id_keys.signing_secret.expose_secret());
    Ok((policy, owner_id, sk))
}

fn cmd_member(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha member <add <node_id> --role <owner|lead|writer|reader> [--name <name>] [--team <team>] [--branches <glob,...>] | list | remove <node_id>>",
        ));
    }
    let now_ms = env.clock.now_ms();
    let repo = open_repo(env)?;
    let (mut policy, signer_id, signer_sk) = load_repo_policy(&repo, now_ms)?;

    match args[0].as_str() {
        "add" if args.len() >= 2 => {
            let node_id = args[1].clone();
            let mut role: Option<Role> = None;
            let mut display_name = node_id.chars().take(12).collect::<String>();
            let mut teams = Vec::new();
            let mut branch_scopes = Vec::new();
            let mut idx = 2;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--role" if idx + 1 < args.len() => {
                        role = Some(Role::parse(&args[idx + 1])?);
                        idx += 2;
                    }
                    "--name" if idx + 1 < args.len() => {
                        display_name = args[idx + 1].clone();
                        idx += 2;
                    }
                    "--team" if idx + 1 < args.len() => {
                        teams.push(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--branches" if idx + 1 < args.len() => {
                        branch_scopes = args[idx + 1]
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        idx += 2;
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha member add <node_id> --role <owner|lead|writer|reader> [--name <name>] [--team <team>] [--branches <glob,...>]",
                        ));
                    }
                }
            }
            let role = role.ok_or(CliFailure::Usage(
                "usage: alpha member add <node_id> --role <owner|lead|writer|reader>",
            ))?;
            if let Some(existing) = policy.members.iter_mut().find(|m| m.node_id == node_id) {
                existing.role = role;
                existing.display_name = display_name;
                if !teams.is_empty() {
                    existing.teams = teams;
                }
                if !branch_scopes.is_empty() {
                    existing.branch_scopes = branch_scopes;
                }
            } else {
                policy.members.push(MemberRecord {
                    node_id: node_id.clone(),
                    display_name,
                    role,
                    teams,
                    branch_scopes,
                    added_by: signer_id.clone(),
                    added_at_ms: now_ms,
                });
            }
            policy.version += 1;
            save_policy(&repo.alpha_dir(), &mut policy, &signer_id, &signer_sk)?;
            env.out_line(&format!(
                "Updated member {node_id} role={role} (policy v{}).",
                policy.version
            ));
            Ok(EXIT_OK)
        }
        "list" if args.len() == 1 => {
            for m in &policy.members {
                env.out_line(&format!(
                    "{} role={} name={} teams=[{}] branches=[{}]",
                    m.node_id,
                    m.role,
                    m.display_name,
                    m.teams.join(","),
                    m.branch_scopes.join(",")
                ));
            }
            Ok(EXIT_OK)
        }
        "remove" if args.len() == 2 => {
            let target = &args[1];
            let before = policy.members.len();
            policy.members.retain(|m| &m.node_id != target);
            if policy.members.len() == before {
                return Err(CliFailure::Msg(format!(
                    "ALPHA-E-STORE-014: member not found: {target}"
                )));
            }
            policy.version += 1;
            save_policy(&repo.alpha_dir(), &mut policy, &signer_id, &signer_sk)?;
            env.out_line(&format!(
                "Removed member {target} (policy v{}).",
                policy.version
            ));
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage("usage: alpha member <add|list|remove>")),
    }
}

fn cmd_team(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha team <create <name> --lead <node_id> [--branches <glob,...>] | add-member <team> <node_id> | list>",
        ));
    }
    let now_ms = env.clock.now_ms();
    let repo = open_repo(env)?;
    let (mut policy, signer_id, signer_sk) = load_repo_policy(&repo, now_ms)?;

    match args[0].as_str() {
        "create" if args.len() >= 2 => {
            let name = args[1].clone();
            let mut lead: Option<String> = None;
            let mut branches = Vec::new();
            let mut idx = 2;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--lead" if idx + 1 < args.len() => {
                        lead = Some(args[idx + 1].clone());
                        idx += 2;
                    }
                    "--branches" if idx + 1 < args.len() => {
                        branches = args[idx + 1]
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        idx += 2;
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha team create <name> --lead <node_id> [--branches <glob,...>]",
                        ));
                    }
                }
            }
            let lead_node_id = lead.ok_or(CliFailure::Usage(
                "usage: alpha team create <name> --lead <node_id>",
            ))?;
            if policy.teams.iter().any(|t| t.name == name) {
                return Err(CliFailure::Msg(format!(
                    "ALPHA-E-STORE-014: team already exists: {name}"
                )));
            }
            policy.teams.push(TeamRecord {
                name: name.clone(),
                lead_node_id: lead_node_id.clone(),
                member_node_ids: vec![lead_node_id],
                allowed_branch_patterns: branches,
            });
            policy.version += 1;
            save_policy(&repo.alpha_dir(), &mut policy, &signer_id, &signer_sk)?;
            env.out_line(&format!(
                "Created team {name} (policy v{}).",
                policy.version
            ));
            Ok(EXIT_OK)
        }
        "add-member" if args.len() == 3 => {
            let team_name = &args[1];
            let node_id = args[2].clone();
            let team = policy
                .teams
                .iter_mut()
                .find(|t| &t.name == team_name)
                .ok_or_else(|| {
                    CliFailure::Msg(format!("ALPHA-E-STORE-014: team not found: {team_name}"))
                })?;
            if !team.member_node_ids.iter().any(|id| id == &node_id) {
                team.member_node_ids.push(node_id.clone());
            }
            if let Some(m) = policy.members.iter_mut().find(|m| m.node_id == node_id) {
                if !m.teams.iter().any(|t| t == team_name) {
                    m.teams.push(team_name.clone());
                }
            }
            policy.version += 1;
            save_policy(&repo.alpha_dir(), &mut policy, &signer_id, &signer_sk)?;
            env.out_line(&format!(
                "Added {node_id} to team {team_name} (policy v{}).",
                policy.version
            ));
            Ok(EXIT_OK)
        }
        "list" if args.len() == 1 => {
            if policy.teams.is_empty() {
                env.out_line("No teams configured.");
            } else {
                for t in &policy.teams {
                    env.out_line(&format!(
                        "{} lead={} members={} branches=[{}]",
                        t.name,
                        t.lead_node_id,
                        t.member_node_ids.len(),
                        t.allowed_branch_patterns.join(",")
                    ));
                }
            }
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage(
            "usage: alpha team <create|add-member|list>",
        )),
    }
}

fn cmd_policy(args: &[String], env: &mut CliEnv) -> Result<i32, CliFailure> {
    if args.is_empty() {
        return Err(CliFailure::Usage(
            "usage: alpha policy <protect <branch_pattern> --min-approvals <N> --role <role> [--teams <t1,t2>] | show>",
        ));
    }
    let now_ms = env.clock.now_ms();
    let repo = open_repo(env)?;
    let (mut policy, signer_id, signer_sk) = load_repo_policy(&repo, now_ms)?;

    match args[0].as_str() {
        "protect" if args.len() >= 2 => {
            let pattern = args[1].clone();
            let mut min_approvals = 1u32;
            let mut role = Role::Lead;
            let mut allowed_teams = Vec::new();
            let mut idx = 2;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--min-approvals" if idx + 1 < args.len() => {
                        min_approvals = args[idx + 1].parse().map_err(|_| {
                            CliFailure::Usage("usage: --min-approvals must be an integer")
                        })?;
                        idx += 2;
                    }
                    "--role" if idx + 1 < args.len() => {
                        role = Role::parse(&args[idx + 1])?;
                        idx += 2;
                    }
                    "--teams" if idx + 1 < args.len() => {
                        allowed_teams = args[idx + 1]
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        idx += 2;
                    }
                    _ => {
                        return Err(CliFailure::Usage(
                            "usage: alpha policy protect <branch_pattern> --min-approvals <N> --role <role> [--teams <t1,t2>]",
                        ));
                    }
                }
            }
            let rule = BranchRule {
                pattern: pattern.clone(),
                required_role_to_push: role,
                min_approvals,
                required_approver_roles: vec![role, Role::Owner],
                allowed_teams,
            };
            if let Some(existing) = policy
                .branch_rules
                .iter_mut()
                .find(|r| r.pattern == pattern)
            {
                *existing = rule;
            } else {
                policy.branch_rules.push(rule);
            }
            policy.version += 1;
            save_policy(&repo.alpha_dir(), &mut policy, &signer_id, &signer_sk)?;
            env.out_line(&format!(
                "Protected branch pattern {pattern} (min_approvals={min_approvals}, role={role}, policy v{}).",
                policy.version
            ));
            Ok(EXIT_OK)
        }
        "show" if args.len() == 1 => {
            env.out_line(&format!(
                "Policy v{} (signer={}, members={}, teams={}, rules={})",
                policy.version,
                policy.signer_node_id,
                policy.members.len(),
                policy.teams.len(),
                policy.branch_rules.len()
            ));
            for r in &policy.branch_rules {
                env.out_line(&format!(
                    "  rule {} push_role={} min_approvals={} teams=[{}]",
                    r.pattern,
                    r.required_role_to_push,
                    r.min_approvals,
                    r.allowed_teams.join(",")
                ));
            }
            Ok(EXIT_OK)
        }
        _ => Err(CliFailure::Usage("usage: alpha policy <protect|show>")),
    }
}

#[cfg(test)]
mod worktree_safety_tests {
    use super::safe_worktree_target;

    #[test]
    fn safe_worktree_target_rejects_traversal_and_alpha_variants() {
        let root = tempfile::tempdir().expect("root");
        for bad in [
            "../evil",
            "a\\b",
            "/etc/passwd",
            "C:evil.txt",
            ".alpha/keystore.bin",
            ".ALPHA/config.cbor",
        ] {
            assert!(
                safe_worktree_target(root.path(), bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(safe_worktree_target(root.path(), "src/main.rs").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn safe_worktree_target_rejects_symlinked_parent_escape() {
        let root = tempfile::tempdir().expect("root");
        let outside = tempfile::tempdir().expect("outside");
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).expect("symlink");
        assert!(safe_worktree_target(root.path(), "link/pwn.txt").is_err());
    }
}
