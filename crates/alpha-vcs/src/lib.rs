//! `alpha-vcs`: Core Merkle-DAG VCS engine (P1-1).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`, `ADR-0022`):
//! - `#![no_std]` + `alloc` only; no OS filesystem, threads, clocks, or CSPRNGs.
//! - `#![forbid(unsafe_code)]`.
//! - Compiles cleanly to `wasm32-unknown-unknown`.
//! - Privacy: error messages never include filenames, paths, commit messages, or plaintext.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod ignore;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use alpha_chunker::{open_chunk, parse_header, seal_chunk, ChunkError, FastCdc};
use alpha_crypto::{Clock, CryptoError, EpochKeys, Plaintext, SecretKey, SUITE_ID_V1};
use alpha_format::{
    validate_nfc_name, Blob, Conflict, ConflictType, FormatError, Manifest, Object, ObjectId,
    ObjectSchema, PrincipalKeys, RawSignedObject, SignedObject, Snapshot, Symlink, Tree, TreeEntry,
    TreeEntryKind, MAX_SYMLINK_TARGET_LEN,
};

pub use ignore::AlphaIgnore;

/// Errors returned by `alpha-vcs` (`ALPHA-E-REPO-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VcsError {
    /// Referenced content-addressed object does not exist in [`ObjectStore`].
    #[error("ALPHA-E-REPO-001: object not found")]
    ObjectNotFound(ObjectId),
    /// Referenced `ALP1` chunk does not exist in [`ChunkSource`].
    #[error("ALPHA-E-REPO-002: chunk not found")]
    ChunkNotFound,
    /// Repository relative path is empty, non-NFC, malformed, or collides with a directory/file.
    #[error("ALPHA-E-REPO-003: invalid repository relative path")]
    InvalidPath,
    /// Symlink target is absolute, exceeds limits, or escapes the repository root.
    #[error("ALPHA-E-REPO-004: symlink target escapes repository root or violates constraints")]
    SymlinkEscape,
    /// Stored object kind did not match the expected schema kind.
    #[error("ALPHA-E-REPO-005: unexpected object kind")]
    UnexpectedObjectKind,
    /// Stored canonical bytes did not hash to `ObjectId` or failed strict signature check.
    #[error("ALPHA-E-REPO-006: content address or signature verification failed")]
    IntegrityMismatch,
    /// Checkout or operation encountered an unresolved `Conflict` tree entry.
    #[error("ALPHA-E-REPO-007: tree contains unresolved merge conflict")]
    UnresolvedConflict,
    /// Injected storage backend reported an error (`ALPHA-E-STORE-*` static code).
    #[error("ALPHA-E-REPO-008: underlying storage failure: {0}")]
    Storage(&'static str),
    /// Canonical CBOR or Format v1 schema error.
    #[error("ALPHA-E-REPO-009: {0}")]
    Format(#[from] FormatError),
    /// FastCDC / `ALP1` chunking error.
    #[error("ALPHA-E-REPO-010: {0}")]
    Chunk(#[from] ChunkError),
    /// Cryptographic primitive error.
    #[error("ALPHA-E-REPO-011: {0}")]
    Crypto(#[from] CryptoError),
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-REPO-099: not implemented")]
    NotImplemented,
}

impl VcsError {
    /// Numeric `NNN` part of `ALPHA-E-REPO-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::ObjectNotFound(_) => 1,
            Self::ChunkNotFound => 2,
            Self::InvalidPath => 3,
            Self::SymlinkEscape => 4,
            Self::UnexpectedObjectKind => 5,
            Self::IntegrityMismatch => 6,
            Self::UnresolvedConflict => 7,
            Self::Storage(_) => 8,
            Self::Format(_) => 9,
            Self::Chunk(_) => 10,
            Self::Crypto(_) => 11,
            Self::NotImplemented => 99,
        }
    }
}

/// Injected encrypted `ALP1` chunk storage trait (`CLAUDE.md`).
pub trait ChunkSource {
    /// Stores an `ALP1` chunk under its 32-byte blinded `chunk_id`.
    fn put_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), VcsError>;
    /// Retrieves an `ALP1` chunk by its 32-byte blinded `chunk_id`.
    fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, VcsError>;
    /// Checks whether `chunk_id` is present.
    fn has_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, VcsError>;
}

/// Injected content-addressed object and GC root-pinning trait (`CLAUDE.md`).
pub trait ObjectStore {
    /// Stores canonical CBOR object (or `SignedObject`) bytes verified against `id`.
    fn put_object_bytes(&mut self, id: ObjectId, canonical_bytes: &[u8]) -> Result<(), VcsError>;
    /// Loads canonical CBOR object (or `SignedObject`) bytes verified against `id`.
    fn get_object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>, VcsError>;
    /// Checks whether `id` is present.
    fn has_object(&self, id: &ObjectId) -> Result<bool, VcsError>;
    /// Pins a root `Snapshot` `ObjectId` so GC/sweeps preserve its reachable DAG.
    fn pin_root(&mut self, root_id: ObjectId) -> Result<(), VcsError>;
    /// Removes a root pin; returns `true` if `root_id` was previously pinned.
    fn unpin_root(&mut self, root_id: &ObjectId) -> Result<bool, VcsError>;
    /// Lists all currently pinned root `ObjectId`s in deterministic order.
    fn pinned_roots(&self) -> Result<Vec<ObjectId>, VcsError>;
}

/// Verifies that `canonical_bytes` is canonical CBOR whose unsigned body or `RawSignedObject`
/// body hashes to `expected_id`.
pub fn verify_content_address(
    expected_id: &ObjectId,
    canonical_bytes: &[u8],
) -> Result<(), VcsError> {
    if ObjectId::from_canonical_body_bytes(canonical_bytes) == *expected_id {
        let _ = alpha_format::decode_canonical(canonical_bytes)?;
        return Ok(());
    }
    if let Ok(raw_signed) = RawSignedObject::decode(canonical_bytes) {
        if let Ok(actual_id) = raw_signed.object_id() {
            if actual_id == *expected_id {
                return Ok(());
            }
        }
    }
    Err(VcsError::IntegrityMismatch)
}

/// Pure `alloc` in-memory [`ObjectStore`] + [`ChunkSource`] with mark-and-sweep GC over pinned roots.
#[derive(Default)]
pub struct InMemoryVcsStore {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    objects: BTreeMap<ObjectId, Vec<u8>>,
    pins: BTreeSet<ObjectId>,
}

impl InMemoryVcsStore {
    /// Creates an empty in-memory VCS store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sweeps all objects and chunks not reachable from `self.pinned_roots()`.
    /// Returns `(swept_objects, swept_chunks)`.
    pub fn sweep_unpinned(&mut self) -> Result<(usize, usize), VcsError> {
        let roots: Vec<ObjectId> = self.pins.iter().copied().collect();
        let reachable = collect_reachable_set(self, &roots)?;

        let before_objs = self.objects.len();
        self.objects.retain(|id, _| reachable.objects.contains(id));
        let swept_objs = before_objs - self.objects.len();

        let before_chunks = self.chunks.len();
        self.chunks.retain(|cid, _| reachable.chunks.contains(cid));
        let swept_chunks = before_chunks - self.chunks.len();

        Ok((swept_objs, swept_chunks))
    }
}

impl ChunkSource for InMemoryVcsStore {
    fn put_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), VcsError> {
        let _ = parse_header(stored)?;
        self.chunks.insert(chunk_id, stored.to_vec());
        Ok(())
    }

    fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, VcsError> {
        self.chunks
            .get(chunk_id)
            .cloned()
            .ok_or(VcsError::ChunkNotFound)
    }

    fn has_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, VcsError> {
        Ok(self.chunks.contains_key(chunk_id))
    }
}

impl ObjectStore for InMemoryVcsStore {
    fn put_object_bytes(&mut self, id: ObjectId, canonical_bytes: &[u8]) -> Result<(), VcsError> {
        verify_content_address(&id, canonical_bytes)?;
        self.objects.insert(id, canonical_bytes.to_vec());
        Ok(())
    }

    fn get_object_bytes(&self, id: &ObjectId) -> Result<Vec<u8>, VcsError> {
        let bytes = self
            .objects
            .get(id)
            .cloned()
            .ok_or(VcsError::ObjectNotFound(*id))?;
        verify_content_address(id, &bytes)?;
        Ok(bytes)
    }

    fn has_object(&self, id: &ObjectId) -> Result<bool, VcsError> {
        Ok(self.objects.contains_key(id))
    }

    fn pin_root(&mut self, root_id: ObjectId) -> Result<(), VcsError> {
        if !self.has_object(&root_id)? {
            return Err(VcsError::ObjectNotFound(root_id));
        }
        self.pins.insert(root_id);
        Ok(())
    }

    fn unpin_root(&mut self, root_id: &ObjectId) -> Result<bool, VcsError> {
        Ok(self.pins.remove(root_id))
    }

    fn pinned_roots(&self) -> Result<Vec<ObjectId>, VcsError> {
        Ok(self.pins.iter().copied().collect())
    }
}

/// Input entry when building a repository tree from in-memory or workspace state.
#[derive(Clone)]
pub enum WorkspaceEntry {
    /// Regular or executable file.
    File {
        data: Vec<u8>,
        executable: bool,
        media_hint: Option<String>,
    },
    /// Symbolic link (validated to stay inside repository root).
    Symlink { target: String },
}

/// Flattened leaf entry inside a Merkle [`Tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlatEntry {
    pub kind: TreeEntryKind,
    pub mode: u16,
    pub object_id: ObjectId,
}

/// Tree diff operation for a single path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffOp {
    Added(FlatEntry),
    Removed(FlatEntry),
    Modified { old: FlatEntry, new: FlatEntry },
}

/// Single path entry in a sorted tree diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub op: DiffOp,
}

/// Result of a deterministic 3-way Merkle tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    /// Resulting merged root `Tree` `ObjectId` (contains `TreeEntryKind::Conflict` entries if conflicted).
    pub tree_id: ObjectId,
    /// Stored `Conflict` (Kind 10) `ObjectId`s created during merge; empty iff clean.
    pub conflict_ids: Vec<ObjectId>,
}

impl MergeOutcome {
    /// Returns `true` when the merge resolved cleanly with zero conflicts.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.conflict_ids.is_empty()
    }
}

/// Materialized entry produced by [`checkout_snapshot`].
pub enum CheckedOutEntry {
    File {
        data: Plaintext<Vec<u8>>,
        executable: bool,
    },
    Symlink {
        target: String,
    },
}

/// Transitive closure of reachable `ObjectId`s and `ALP1` blinded `chunk_id`s from root snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReachableSet {
    pub objects: BTreeSet<ObjectId>,
    pub chunks: BTreeSet<[u8; 32]>,
}

fn validate_rel_path(path: &str) -> Result<Vec<&str>, VcsError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.as_bytes().contains(&0)
    {
        return Err(VcsError::InvalidPath);
    }
    let mut segs = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".alpha" {
            return Err(VcsError::InvalidPath);
        }
        validate_nfc_name(seg)?;
        segs.push(seg);
    }
    Ok(segs)
}

fn validate_symlink_within_repo(link_path: &str, target: &str) -> Result<(), VcsError> {
    let link_segs = validate_rel_path(link_path)?;
    if target.is_empty()
        || target.len() > MAX_SYMLINK_TARGET_LEN
        || target.starts_with('/')
        || target.contains('\\')
        || target.as_bytes().contains(&0)
    {
        return Err(VcsError::SymlinkEscape);
    }
    validate_nfc_name(target).map_err(|_| VcsError::SymlinkEscape)?;

    // Parent directory depth relative to repo root (`link_segs.len() - 1`).
    let mut depth = link_segs.len().saturating_sub(1);
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err(VcsError::SymlinkEscape);
                }
                depth -= 1;
            }
            ".alpha" => return Err(VcsError::SymlinkEscape),
            other => {
                validate_nfc_name(other).map_err(|_| VcsError::SymlinkEscape)?;
                depth += 1;
            }
        }
    }
    Ok(())
}

fn put_unsigned<O: ObjectStore, T: ObjectSchema>(
    objects: &mut O,
    obj: &T,
) -> Result<ObjectId, VcsError> {
    let bytes = obj.encode_canonical_body()?;
    let id = ObjectId::from_canonical_body_bytes(&bytes);
    objects.put_object_bytes(id, &bytes)?;
    Ok(id)
}

/// Chunks `plaintext` with FastCDC, seals each chunk into `ALP1`, stores chunks and the `Blob` object.
pub fn write_blob<S: ChunkSource + ObjectStore>(
    store: &mut S,
    epoch_keys: &EpochKeys,
    plaintext: &[u8],
    media_hint: Option<String>,
) -> Result<ObjectId, VcsError> {
    let ranges = FastCdc::new().chunk_ranges(plaintext);
    let mut chunk_refs = Vec::with_capacity(ranges.len());
    for range in ranges {
        let slice = &plaintext[range];
        let sealed = seal_chunk(
            &epoch_keys.dedup_secret,
            &epoch_keys.blind_id_key,
            slice,
            false,
        )?;
        store.put_chunk(sealed.chunk_ref.chunk_id, &sealed.stored)?;
        chunk_refs.push(sealed.chunk_ref);
    }
    let total_size = u64::try_from(plaintext.len()).map_err(|_| VcsError::InvalidPath)?;
    let blob = Blob {
        chunk_refs,
        total_size,
        media_hint,
    };
    put_unsigned(store, &blob)
}

/// Loads and verifies a `Blob` and decrypts/reassembles all referenced `ALP1` chunks into [`Plaintext`].
pub fn read_blob<S: ChunkSource + ObjectStore>(
    store: &S,
    blob_id: &ObjectId,
) -> Result<Plaintext<Vec<u8>>, VcsError> {
    let bytes = store.get_object_bytes(blob_id)?;
    let blob = match Object::decode_canonical_body(&bytes)? {
        Object::Blob(b) => b,
        _ => return Err(VcsError::UnexpectedObjectKind),
    };
    let expected_len = usize::try_from(blob.total_size).map_err(|_| VcsError::IntegrityMismatch)?;
    let mut out = Vec::with_capacity(expected_len);
    for cr in &blob.chunk_refs {
        let stored = store.get_chunk(&cr.chunk_id)?;
        let pt = open_chunk(cr, &stored)?;
        out.extend_from_slice(pt.expose_plaintext());
    }
    if out.len() != expected_len {
        return Err(VcsError::IntegrityMismatch);
    }
    Ok(Plaintext::new(out))
}

/// Validates that `target` stays within the repository root from `link_path` and stores a `Symlink` object.
pub fn write_symlink<O: ObjectStore>(
    objects: &mut O,
    link_path: &str,
    target: &str,
) -> Result<ObjectId, VcsError> {
    validate_symlink_within_repo(link_path, target)?;
    let symlink = Symlink {
        target: String::from(target),
    };
    put_unsigned(objects, &symlink)
}

enum DirNode {
    Leaf(FlatEntry),
    Dir(BTreeMap<String, DirNode>),
}

fn insert_dir_node(
    root: &mut BTreeMap<String, DirNode>,
    segs: &[&str],
    leaf: FlatEntry,
) -> Result<(), VcsError> {
    if segs.is_empty() {
        return Err(VcsError::InvalidPath);
    }
    if segs.len() == 1 {
        let name = String::from(segs[0]);
        if root.contains_key(&name) {
            return Err(VcsError::InvalidPath);
        }
        root.insert(name, DirNode::Leaf(leaf));
        return Ok(());
    }
    let dir_name = String::from(segs[0]);
    let entry = root
        .entry(dir_name)
        .or_insert_with(|| DirNode::Dir(BTreeMap::new()));
    match entry {
        DirNode::Dir(children) => insert_dir_node(children, &segs[1..], leaf),
        DirNode::Leaf(_) => Err(VcsError::InvalidPath),
    }
}

fn store_dir_tree<O: ObjectStore>(
    objects: &mut O,
    nodes: &BTreeMap<String, DirNode>,
) -> Result<ObjectId, VcsError> {
    let mut entries = Vec::with_capacity(nodes.len());
    for (name, node) in nodes {
        match node {
            DirNode::Leaf(flat) => entries.push(TreeEntry {
                name: name.clone(),
                mode: flat.mode,
                entry_kind: flat.kind,
                object_id: flat.object_id,
            }),
            DirNode::Dir(children) => {
                let child_tree_id = store_dir_tree(objects, children)?;
                entries.push(TreeEntry {
                    name: name.clone(),
                    mode: 0,
                    entry_kind: TreeEntryKind::Tree,
                    object_id: child_tree_id,
                });
            }
        }
    }
    // `BTreeMap<String, _>` iterates in UTF-8 byte order (`Ord` on `String` == `[u8]` byte order).
    let tree = Tree { entries };
    put_unsigned(objects, &tree)
}

fn build_tree_from_flat<O: ObjectStore>(
    objects: &mut O,
    flat: &BTreeMap<String, FlatEntry>,
) -> Result<ObjectId, VcsError> {
    let mut root = BTreeMap::new();
    for (path, entry) in flat {
        let segs = validate_rel_path(path)?;
        insert_dir_node(&mut root, &segs, *entry)?;
    }
    store_dir_tree(objects, &root)
}

/// Filters `entries` through `ignore`, seals blobs/symlinks, and builds nested Format v1 `Tree` objects.
pub fn build_tree_from_workspace<S: ChunkSource + ObjectStore>(
    store: &mut S,
    epoch_keys: &EpochKeys,
    ignore: &AlphaIgnore,
    entries: &BTreeMap<String, WorkspaceEntry>,
) -> Result<ObjectId, VcsError> {
    let mut flat = BTreeMap::new();
    for (path, entry) in entries {
        if ignore.is_ignored(path, false) {
            continue;
        }
        let _ = validate_rel_path(path)?;
        let flat_entry = match entry {
            WorkspaceEntry::File {
                data,
                executable,
                media_hint,
            } => {
                let oid = write_blob(store, epoch_keys, data, media_hint.clone())?;
                FlatEntry {
                    kind: TreeEntryKind::Blob,
                    mode: u16::from(*executable),
                    object_id: oid,
                }
            }
            WorkspaceEntry::Symlink { target } => {
                let oid = write_symlink(store, path, target)?;
                FlatEntry {
                    kind: TreeEntryKind::Symlink,
                    mode: 0,
                    object_id: oid,
                }
            }
        };
        flat.insert(path.clone(), flat_entry);
    }
    build_tree_from_flat(store, &flat)
}

fn flatten_tree_inner<O: ObjectStore>(
    objects: &O,
    tree_id: &ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, FlatEntry>,
) -> Result<(), VcsError> {
    let bytes = objects.get_object_bytes(tree_id)?;
    let tree = match Object::decode_canonical_body(&bytes)? {
        Object::Tree(t) => t,
        _ => return Err(VcsError::UnexpectedObjectKind),
    };
    for entry in tree.entries {
        let full_path = if prefix.is_empty() {
            entry.name
        } else {
            let mut p = String::with_capacity(prefix.len() + 1 + entry.name.len());
            p.push_str(prefix);
            p.push('/');
            p.push_str(&entry.name);
            p
        };
        match entry.entry_kind {
            TreeEntryKind::Tree => {
                flatten_tree_inner(objects, &entry.object_id, &full_path, out)?;
            }
            TreeEntryKind::Blob | TreeEntryKind::Symlink | TreeEntryKind::Conflict => {
                out.insert(
                    full_path,
                    FlatEntry {
                        kind: entry.entry_kind,
                        mode: entry.mode,
                        object_id: entry.object_id,
                    },
                );
            }
        }
    }
    Ok(())
}

/// Flattens a hierarchical `Tree` into sorted repo-relative path -> [`FlatEntry`].
pub fn flatten_tree<O: ObjectStore>(
    objects: &O,
    tree_id: &ObjectId,
) -> Result<BTreeMap<String, FlatEntry>, VcsError> {
    let mut out = BTreeMap::new();
    flatten_tree_inner(objects, tree_id, "", &mut out)?;
    Ok(out)
}

/// Computes deterministic sorted changes from `old_tree` (or empty root) to `new_tree`.
pub fn diff_trees<O: ObjectStore>(
    objects: &O,
    old_tree: Option<&ObjectId>,
    new_tree: &ObjectId,
) -> Result<Vec<DiffEntry>, VcsError> {
    let old_map = match old_tree {
        Some(id) => flatten_tree(objects, id)?,
        None => BTreeMap::new(),
    };
    let new_map = flatten_tree(objects, new_tree)?;

    let mut all_paths: BTreeSet<&String> = old_map.keys().collect();
    all_paths.extend(new_map.keys());

    let mut changes = Vec::new();
    for path in all_paths {
        match (old_map.get(path), new_map.get(path)) {
            (None, Some(n)) => changes.push(DiffEntry {
                path: path.clone(),
                op: DiffOp::Added(*n),
            }),
            (Some(o), None) => changes.push(DiffEntry {
                path: path.clone(),
                op: DiffOp::Removed(*o),
            }),
            (Some(o), Some(n)) if o != n => changes.push(DiffEntry {
                path: path.clone(),
                op: DiffOp::Modified { old: *o, new: *n },
            }),
            _ => {}
        }
    }
    Ok(changes)
}

/// Deterministic 3-way Merkle tree merge producing Format v1 `Conflict` objects on conflicting paths.
pub fn merge_trees_three_way<O: ObjectStore>(
    objects: &mut O,
    base_tree: Option<&ObjectId>,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
) -> Result<MergeOutcome, VcsError> {
    if ours_tree == theirs_tree {
        return Ok(MergeOutcome {
            tree_id: *ours_tree,
            conflict_ids: Vec::new(),
        });
    }

    let base_map = match base_tree {
        Some(id) => flatten_tree(objects, id)?,
        None => BTreeMap::new(),
    };
    let ours_map = flatten_tree(objects, ours_tree)?;
    let theirs_map = flatten_tree(objects, theirs_tree)?;

    let mut all_paths: BTreeSet<String> = base_map.keys().cloned().collect();
    all_paths.extend(ours_map.keys().cloned());
    all_paths.extend(theirs_map.keys().cloned());

    let mut merged = BTreeMap::new();
    let mut conflict_ids = Vec::new();

    for path in all_paths {
        let b = base_map.get(&path).copied();
        let o = ours_map.get(&path).copied();
        let t = theirs_map.get(&path).copied();

        match (b, o, t) {
            // Identical on both sides (including both deleted).
            (_, Some(oe), Some(te)) if oe == te => {
                merged.insert(path, oe);
            }
            (_, None, None) => {}
            // Unchanged on ours -> take theirs (modification or deletion).
            (Some(be), Some(oe), Some(te)) if be == oe => {
                merged.insert(path, te);
            }
            (Some(be), Some(oe), None) if be == oe => {}
            // Unchanged on theirs -> take ours (modification or deletion).
            (Some(be), Some(oe), Some(te)) if be == te => {
                merged.insert(path, oe);
            }
            (Some(be), None, Some(te)) if be == te => {}
            // Added only on one side.
            (None, Some(oe), None) => {
                merged.insert(path, oe);
            }
            (None, None, Some(te)) => {
                merged.insert(path, te);
            }
            // Add/Add conflict (base absent, ours != theirs).
            (None, Some(oe), Some(te)) => {
                let conflict = Conflict {
                    base: None,
                    ours: oe.object_id,
                    theirs: te.object_id,
                    path_hint: path.clone(),
                    conflict_type: ConflictType::AddAdd,
                };
                let cid = put_unsigned(objects, &conflict)?;
                conflict_ids.push(cid);
                merged.insert(
                    path,
                    FlatEntry {
                        kind: TreeEntryKind::Conflict,
                        mode: 0,
                        object_id: cid,
                    },
                );
            }
            // Content conflict (base present, both modified differently).
            (Some(be), Some(oe), Some(te)) => {
                let conflict = Conflict {
                    base: Some(be.object_id),
                    ours: oe.object_id,
                    theirs: te.object_id,
                    path_hint: path.clone(),
                    conflict_type: ConflictType::Content,
                };
                let cid = put_unsigned(objects, &conflict)?;
                conflict_ids.push(cid);
                merged.insert(
                    path,
                    FlatEntry {
                        kind: TreeEntryKind::Conflict,
                        mode: 0,
                        object_id: cid,
                    },
                );
            }
            // Modify/Delete conflict (ours modified, theirs deleted).
            (Some(be), Some(oe), None) => {
                let conflict = Conflict {
                    base: Some(be.object_id),
                    ours: oe.object_id,
                    theirs: be.object_id,
                    path_hint: path.clone(),
                    conflict_type: ConflictType::ModifyDelete,
                };
                let cid = put_unsigned(objects, &conflict)?;
                conflict_ids.push(cid);
                merged.insert(
                    path,
                    FlatEntry {
                        kind: TreeEntryKind::Conflict,
                        mode: 0,
                        object_id: cid,
                    },
                );
            }
            // Modify/Delete conflict (ours deleted, theirs modified).
            (Some(be), None, Some(te)) => {
                let conflict = Conflict {
                    base: Some(be.object_id),
                    ours: be.object_id,
                    theirs: te.object_id,
                    path_hint: path.clone(),
                    conflict_type: ConflictType::ModifyDelete,
                };
                let cid = put_unsigned(objects, &conflict)?;
                conflict_ids.push(cid);
                merged.insert(
                    path,
                    FlatEntry {
                        kind: TreeEntryKind::Conflict,
                        mode: 0,
                        object_id: cid,
                    },
                );
            }
        }
    }

    let tree_id = build_tree_from_flat(objects, &merged)?;
    Ok(MergeOutcome {
        tree_id,
        conflict_ids,
    })
}

/// Signs and stores a Format v1 `SignedObject<Snapshot>` under `alpha/v1/sig/snapshot`.
#[allow(clippy::too_many_arguments)]
pub fn create_snapshot<O: ObjectStore, C: Clock>(
    objects: &mut O,
    clock: &C,
    device_signing_secret: &SecretKey,
    author: PrincipalKeys,
    committer: PrincipalKeys,
    tree_id: ObjectId,
    parents: Vec<ObjectId>,
    message: String,
    cr_id: Option<[u8; 16]>,
) -> Result<(ObjectId, SignedObject<Snapshot>), VcsError> {
    if !objects.has_object(&tree_id)? {
        return Err(VcsError::ObjectNotFound(tree_id));
    }
    for parent in &parents {
        if !objects.has_object(parent)? {
            return Err(VcsError::ObjectNotFound(*parent));
        }
    }
    let snapshot = Snapshot {
        tree_id,
        parents,
        author,
        committer,
        timestamp: clock.now_ms(),
        message,
        cr_id,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, device_signing_secret, snapshot)?;
    let snap_id = signed.object_id()?;
    let encoded = signed.encode()?;
    objects.put_object_bytes(snap_id, &encoded)?;
    Ok((snap_id, signed))
}

/// Loads and strictly verifies a `SignedObject<Snapshot>` from `objects`.
pub fn load_verified_snapshot<O: ObjectStore>(
    objects: &O,
    snapshot_id: &ObjectId,
) -> Result<SignedObject<Snapshot>, VcsError> {
    let bytes = objects.get_object_bytes(snapshot_id)?;
    let signed = SignedObject::<Snapshot>::decode_and_verify(&bytes)?;
    if signed.object_id()? != *snapshot_id {
        return Err(VcsError::IntegrityMismatch);
    }
    Ok(signed)
}

/// Verifies `snapshot_id` and materializes every file (`Plaintext`) and validated symlink.
/// Rejects snapshots containing unresolved `Conflict` entries (`VcsError::UnresolvedConflict`).
pub fn checkout_snapshot<S: ChunkSource + ObjectStore>(
    store: &S,
    snapshot_id: &ObjectId,
) -> Result<BTreeMap<String, CheckedOutEntry>, VcsError> {
    let signed = load_verified_snapshot(store, snapshot_id)?;
    let flat = flatten_tree(store, &signed.body.tree_id)?;

    let mut out = BTreeMap::new();
    for (path, entry) in flat {
        match entry.kind {
            TreeEntryKind::Conflict => return Err(VcsError::UnresolvedConflict),
            TreeEntryKind::Tree => return Err(VcsError::UnexpectedObjectKind),
            TreeEntryKind::Blob => {
                let data = read_blob(store, &entry.object_id)?;
                out.insert(
                    path,
                    CheckedOutEntry::File {
                        data,
                        executable: entry.mode == 1,
                    },
                );
            }
            TreeEntryKind::Symlink => {
                let bytes = store.get_object_bytes(&entry.object_id)?;
                let sym = match Object::decode_canonical_body(&bytes)? {
                    Object::Symlink(s) => s,
                    _ => return Err(VcsError::UnexpectedObjectKind),
                };
                validate_symlink_within_repo(&path, &sym.target)?;
                out.insert(path, CheckedOutEntry::Symlink { target: sym.target });
            }
        }
    }
    Ok(out)
}

/// Walks the `Snapshot` parent DAG in breadth-first order starting from `head_snapshot_id`,
/// deduplicating diamond merges and strictly verifying every snapshot signature.
pub fn traverse_snapshot_ancestors<O: ObjectStore>(
    objects: &O,
    head_snapshot_id: &ObjectId,
) -> Result<Vec<ObjectId>, VcsError> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(*head_snapshot_id);

    while let Some(curr) = queue.pop_front() {
        if !visited.insert(curr) {
            continue;
        }
        let signed = load_verified_snapshot(objects, &curr)?;
        order.push(curr);
        for parent in signed.body.parents {
            if !visited.contains(&parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(order)
}

fn collect_tree_objects<O: ObjectStore>(
    objects: &O,
    tree_id: ObjectId,
    reach: &mut ReachableSet,
) -> Result<(), VcsError> {
    if !reach.objects.insert(tree_id) {
        return Ok(());
    }
    let bytes = objects.get_object_bytes(&tree_id)?;
    let tree = match Object::decode_canonical_body(&bytes)? {
        Object::Tree(t) => t,
        _ => return Err(VcsError::UnexpectedObjectKind),
    };
    for entry in tree.entries {
        match entry.entry_kind {
            TreeEntryKind::Tree => collect_tree_objects(objects, entry.object_id, reach)?,
            TreeEntryKind::Blob => {
                if reach.objects.insert(entry.object_id) {
                    let b_bytes = objects.get_object_bytes(&entry.object_id)?;
                    let blob = match Object::decode_canonical_body(&b_bytes)? {
                        Object::Blob(b) => b,
                        _ => return Err(VcsError::UnexpectedObjectKind),
                    };
                    for cr in &blob.chunk_refs {
                        reach.chunks.insert(cr.chunk_id);
                    }
                }
            }
            TreeEntryKind::Symlink => {
                if reach.objects.insert(entry.object_id) {
                    let s_bytes = objects.get_object_bytes(&entry.object_id)?;
                    if !matches!(Object::decode_canonical_body(&s_bytes)?, Object::Symlink(_)) {
                        return Err(VcsError::UnexpectedObjectKind);
                    }
                }
            }
            TreeEntryKind::Conflict => {
                if reach.objects.insert(entry.object_id) {
                    let c_bytes = objects.get_object_bytes(&entry.object_id)?;
                    let conflict = match Object::decode_canonical_body(&c_bytes)? {
                        Object::Conflict(c) => c,
                        _ => return Err(VcsError::UnexpectedObjectKind),
                    };
                    for side_id in [conflict.ours, conflict.theirs]
                        .into_iter()
                        .chain(conflict.base)
                    {
                        collect_any_leaf(objects, side_id, reach)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_any_leaf<O: ObjectStore>(
    objects: &O,
    id: ObjectId,
    reach: &mut ReachableSet,
) -> Result<(), VcsError> {
    if reach.objects.contains(&id) {
        return Ok(());
    }
    let bytes = objects.get_object_bytes(&id)?;
    match Object::decode_canonical_body(&bytes)? {
        Object::Tree(_) => collect_tree_objects(objects, id, reach)?,
        Object::Blob(blob) => {
            reach.objects.insert(id);
            for cr in &blob.chunk_refs {
                reach.chunks.insert(cr.chunk_id);
            }
        }
        Object::Symlink(_) => {
            reach.objects.insert(id);
        }
        _ => return Err(VcsError::UnexpectedObjectKind),
    }
    Ok(())
}

/// Computes the transitive closure of all reachable `ObjectId`s and `ALP1` `chunk_id`s
/// starting from `root_snapshots` (including all ancestor snapshots, trees, blobs, symlinks, conflicts).
pub fn collect_reachable_set<O: ObjectStore>(
    objects: &O,
    root_snapshots: &[ObjectId],
) -> Result<ReachableSet, VcsError> {
    let mut reach = ReachableSet::default();
    let mut queue: VecDeque<ObjectId> = root_snapshots.iter().copied().collect();

    while let Some(snap_id) = queue.pop_front() {
        if !reach.objects.insert(snap_id) {
            continue;
        }
        let signed = load_verified_snapshot(objects, &snap_id)?;
        collect_tree_objects(objects, signed.body.tree_id, &mut reach)?;
        for parent in signed.body.parents {
            if !reach.objects.contains(&parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(reach)
}

/// Builds and stores a Format v1 incremental `Manifest` (Kind 4) containing only objects and
/// `chunk_id`s reachable from `snapshot_id` that are absent from `known_objects` / `known_chunks`.
pub fn build_manifest<O: ObjectStore>(
    objects: &mut O,
    snapshot_id: ObjectId,
    parent_manifest_id: Option<ObjectId>,
    known_objects: &BTreeSet<ObjectId>,
    known_chunks: &BTreeSet<[u8; 32]>,
) -> Result<(ObjectId, Manifest), VcsError> {
    let reach = collect_reachable_set(objects, &[snapshot_id])?;
    let mut delta_objects = BTreeMap::new();
    for oid in &reach.objects {
        if !known_objects.contains(oid) {
            let bytes = objects.get_object_bytes(oid)?;
            delta_objects.insert(*oid, bytes);
        }
    }
    let chunk_ids: Vec<[u8; 32]> = reach
        .chunks
        .into_iter()
        .filter(|cid| !known_chunks.contains(cid))
        .collect();

    let manifest = Manifest {
        snapshot_id,
        parent_manifest_id,
        objects: delta_objects,
        chunk_ids,
    };
    let manifest_id = put_unsigned(objects, &manifest)?;
    Ok((manifest_id, manifest))
}
