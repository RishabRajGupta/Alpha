//! `alpha-cli`: Local-only encrypted VCS CLI (`alpha`, P1-4, ADR-0022).
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alpha_crypto::{Argon2idParams, Clock, EpochKeys, Rng, SUITE_ID_V1};
use alpha_format::{ObjectId, PrincipalKeys, RefClass, RefLogEntry, RefUpdate, SignedObject};
use alpha_refs::{
    create_named_ref, open_ref_meta, rename_named_ref, resolve_ref_by_name, KeyStore, RefId,
    RefLogStateMachine, RefMeta, RefStore,
};
use alpha_store::{
    DurabilityState, LocalRepo, StoreError, EXIT_CODE_SINGLE_COPY_AMBER, REPO_DIR_NAME,
    SINGLE_COPY_AMBER_LABEL,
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
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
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

    if matches!(
        cmd,
        "network" | "storage" | "sync" | "push" | "pull" | "cr" | "inbox" | "contribute"
    ) {
        env.err_line("NotImplemented: command belongs to Phase 2+ (exit code 6)");
        return EXIT_NOT_IMPLEMENTED;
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
    let mut r_min: u8 = 2;
    let mut accept_single = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--accept-single-copy" => accept_single = true,
            "--r-min" => {
                i += 1;
                let val = args.get(i).ok_or(CliFailure::Usage(
                    "usage: alpha init [--r-min <N>] [--accept-single-copy]",
                ))?;
                r_min = val
                    .parse::<u8>()
                    .map_err(|_| CliFailure::Usage("usage: invalid --r-min value"))?;
            }
            _ => {
                return Err(CliFailure::Usage(
                    "usage: alpha init [--r-min <N>] [--accept-single-copy]",
                ))
            }
        }
        i += 1;
    }

    let mut pw = env.read_passphrase("New repository passphrase: ")?;
    let argon_params = env.argon_params;
    let now_ms = env.clock.now_ms();
    let cwd = env.cwd.clone();

    let mut repo = {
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

fn materialize_snapshot_to_worktree(
    repo: &LocalRepo,
    worktree: &Path,
    old_snap: Option<ObjectId>,
    target_snap: ObjectId,
) -> Result<(), CliFailure> {
    let checked = checkout_snapshot(repo, &target_snap)?;

    if let Some(old_id) = old_snap {
        if let Ok(old_signed) = load_verified_snapshot(repo, &old_id) {
            if let Ok(old_flat) = alpha_vcs::flatten_tree(repo, &old_signed.body.tree_id) {
                for old_path in old_flat.keys() {
                    if !checked.contains_key(old_path) {
                        let p = worktree.join(old_path);
                        let _ = fs::remove_file(p);
                    }
                }
            }
        }
    }

    for (rel, entry) in checked {
        let dest = worktree.join(&rel);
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
