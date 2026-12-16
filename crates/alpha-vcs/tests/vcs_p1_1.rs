//! P1-1 integration tests: `alpha-vcs` Merkle-DAG engine, `.alphaignore`, diff,
//! 3-way merge (`Conflict` objects), snapshot creation/checkout, traversal,
//! `Manifest` delta generation, and root pinning / GC sweep.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use alpha_crypto::{derive_epoch_keys, ed25519_generate, Clock, EpochSecret, Rng, SUITE_ID_V1};
use alpha_format::{ConflictType, Object, PrincipalKeys, TreeEntryKind};
use alpha_vcs::{
    build_manifest, build_tree_from_workspace, checkout_snapshot, collect_reachable_set,
    create_snapshot, diff_trees, flatten_tree, merge_trees_three_way, read_blob,
    traverse_snapshot_ancestors, write_blob, write_symlink, AlphaIgnore, CheckedOutEntry, DiffOp,
    InMemoryVcsStore, ObjectStore, VcsError, WorkspaceEntry,
};

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct XorRng(u64);
impl Rng for XorRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 & 0xFF) as u8;
        }
    }
}

fn check_alphaignore_rules() {
    let rules = r#"
        # Ignore build output and temp files
        target/
        *.log
        !important.log
        /root_only.txt
        docs/**/*.draft.md
    "#;
    let ig = AlphaIgnore::parse(rules);

    // `.alpha` is unconditionally ignored even without a rule.
    assert!(ig.is_ignored(".alpha", true));
    assert!(ig.is_ignored(".alpha/keystore.bin", false));

    // Directory rule `target/`
    assert!(ig.is_ignored("target", true));
    assert!(ig.is_ignored("target/debug/app", false));
    assert!(ig.is_ignored("crates/foo/target/out", false));

    // Wildcard + negation
    assert!(ig.is_ignored("debug.log", false));
    assert!(ig.is_ignored("nested/trace.log", false));
    assert!(!ig.is_ignored("important.log", false));
    assert!(!ig.is_ignored("nested/important.log", false));

    // Rooted `/root_only.txt`
    assert!(ig.is_ignored("root_only.txt", false));
    assert!(!ig.is_ignored("sub/root_only.txt", false));

    // `**` glob
    assert!(ig.is_ignored("docs/a/b/spec.draft.md", false));
    assert!(ig.is_ignored("docs/spec.draft.md", false));
    assert!(!ig.is_ignored("docs/spec.md", false));
}

fn check_blobs_symlinks_and_error_hygiene() {
    let mut rng = XorRng(0x1234_5678_9ABC_DEF0);
    let es = EpochSecret::from_rng(&mut rng);
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, &[0x11; 16]).expect("epoch keys");
    let mut store = InMemoryVcsStore::new();

    // Empty blob (0 bytes) and multi-chunk blob (1.1 MiB > MAX_CHUNK_SIZE).
    let empty_id = write_blob(&mut store, &epoch_keys, b"", None).expect("empty blob");
    assert_eq!(
        read_blob(&store, &empty_id)
            .expect("read empty")
            .expose_plaintext(),
        b""
    );

    let mut large = vec![0u8; 1100 * 1024];
    rng.fill(&mut large);
    let large_id = write_blob(
        &mut store,
        &epoch_keys,
        &large,
        Some("application/octet-stream".into()),
    )
    .expect("large blob");
    assert_eq!(
        read_blob(&store, &large_id)
            .expect("read large")
            .expose_plaintext(),
        &large
    );

    // Content-addressing integrity check: tampering stored canonical bytes must fail!
    let mut bad_bytes = store.get_object_bytes(&empty_id).expect("get bytes");
    let last = bad_bytes.len() - 1;
    bad_bytes[last] ^= 0x01;
    assert_eq!(
        store.put_object_bytes(empty_id, &bad_bytes),
        Err(VcsError::IntegrityMismatch)
    );

    // Symlinks: valid relative inside repo passes; absolute or escaping `..` fails.
    let sym_ok = write_symlink(&mut store, "crates/app/link.rs", "../core/lib.rs")
        .expect("intra-repo symlink");
    assert!(store.has_object(&sym_ok).expect("has symlink"));

    assert_eq!(
        write_symlink(&mut store, "crates/app/bad", "/etc/passwd"),
        Err(VcsError::SymlinkEscape)
    );
    assert_eq!(
        write_symlink(&mut store, "crates/app/bad", "../../../outside"),
        Err(VcsError::SymlinkEscape)
    );

    // Error code prefix & privacy check: no filenames in Display.
    let err = write_symlink(&mut store, "secret_dir/secret_name.rs", "../../escape")
        .expect_err("must reject escape");
    let msg = err.to_string();
    assert!(msg.starts_with(&format!("ALPHA-E-REPO-{:03}", err.code())));
    assert!(!msg.contains("secret_name"));
}

fn check_trees_diff_three_way_merge_and_checkout() {
    let mut rng = XorRng(0xCAFE_BABE_2026_0001);
    let es = EpochSecret::from_rng(&mut rng);
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, &[0x22; 16]).expect("epoch keys");
    let (sign_sk, sign_pk) = ed25519_generate(&mut rng);
    let (_dev_sk, dev_pk) = ed25519_generate(&mut rng);
    let principal = PrincipalKeys {
        identity_pubkey: sign_pk,
        device_pubkey: dev_pk,
    };
    let clock = FixedClock(1_765_900_000_000);
    let ignore = AlphaIgnore::parse("*.tmp\nbuild/\n");
    let mut store = InMemoryVcsStore::new();

    // Base workspace
    let mut base_ws = BTreeMap::new();
    base_ws.insert(
        "README.md".into(),
        WorkspaceEntry::File {
            data: b"Alpha v1\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    base_ws.insert(
        "src/lib.rs".into(),
        WorkspaceEntry::File {
            data: b"pub fn v() -> u32 { 1 }\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    base_ws.insert(
        "scripts/run.sh".into(),
        WorkspaceEntry::File {
            data: b"#!/bin/sh\necho ok\n".to_vec(),
            executable: true,
            media_hint: None,
        },
    );
    base_ws.insert(
        "scratch.tmp".into(),
        WorkspaceEntry::File {
            data: b"ignored".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let base_tree =
        build_tree_from_workspace(&mut store, &epoch_keys, &ignore, &base_ws).expect("base tree");
    let flat_base = flatten_tree(&store, &base_tree).expect("flatten base");
    assert_eq!(flat_base.len(), 3);
    assert!(!flat_base.contains_key("scratch.tmp"));
    assert_eq!(flat_base["scripts/run.sh"].mode, 1);

    // Ours modifies `README.md` and adds `src/ours.rs` + `docs/link`
    let mut ours_ws = base_ws.clone();
    ours_ws.insert(
        "README.md".into(),
        WorkspaceEntry::File {
            data: b"Alpha v1 (ours)\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    ours_ws.insert(
        "src/ours.rs".into(),
        WorkspaceEntry::File {
            data: b"pub const OURS: bool = true;\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    ours_ws.insert(
        "docs/readme_link".into(),
        WorkspaceEntry::Symlink {
            target: "../README.md".into(),
        },
    );
    let ours_tree =
        build_tree_from_workspace(&mut store, &epoch_keys, &ignore, &ours_ws).expect("ours tree");

    // Diff base -> ours
    let diff = diff_trees(&store, Some(&base_tree), &ours_tree).expect("diff");
    assert_eq!(diff.len(), 3);
    assert!(matches!(diff[0].op, DiffOp::Modified { .. }) && diff[0].path == "README.md");
    assert!(matches!(diff[1].op, DiffOp::Added(_)) && diff[1].path == "docs/readme_link");
    assert!(matches!(diff[2].op, DiffOp::Added(_)) && diff[2].path == "src/ours.rs");

    // Theirs modifies `src/lib.rs` (disjoint from ours!) -> CLEAN 3-way merge!
    let mut theirs_clean_ws = base_ws.clone();
    theirs_clean_ws.insert(
        "src/lib.rs".into(),
        WorkspaceEntry::File {
            data: b"pub fn v() -> u32 { 2 }\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let theirs_clean_tree =
        build_tree_from_workspace(&mut store, &epoch_keys, &ignore, &theirs_clean_ws)
            .expect("theirs clean tree");

    let clean_merge =
        merge_trees_three_way(&mut store, Some(&base_tree), &ours_tree, &theirs_clean_tree)
            .expect("clean 3-way merge");
    assert!(clean_merge.is_clean());

    let (base_snap_id, _) = create_snapshot(
        &mut store,
        &clock,
        &sign_sk,
        principal,
        principal,
        base_tree,
        vec![],
        "base".into(),
        None,
    )
    .expect("base snap");
    let (ours_snap_id, _) = create_snapshot(
        &mut store,
        &clock,
        &sign_sk,
        principal,
        principal,
        ours_tree,
        vec![base_snap_id],
        "ours".into(),
        None,
    )
    .expect("ours snap");
    let (theirs_snap_id, _) = create_snapshot(
        &mut store,
        &clock,
        &sign_sk,
        principal,
        principal,
        theirs_clean_tree,
        vec![base_snap_id],
        "theirs".into(),
        None,
    )
    .expect("theirs snap");
    let (merge_snap_id, _) = create_snapshot(
        &mut store,
        &clock,
        &sign_sk,
        principal,
        principal,
        clean_merge.tree_id,
        vec![ours_snap_id, theirs_snap_id],
        "merge".into(),
        None,
    )
    .expect("merge snap");

    // Checkout merged snapshot verifies signature and reconstructs exact files & symlinks.
    let checked_out = checkout_snapshot(&store, &merge_snap_id).expect("checkout clean merge");
    assert_eq!(checked_out.len(), 5);
    match &checked_out["README.md"] {
        CheckedOutEntry::File { data, executable } => {
            assert!(!executable);
            assert_eq!(data.expose_plaintext(), b"Alpha v1 (ours)\n");
        }
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }
    match &checked_out["src/lib.rs"] {
        CheckedOutEntry::File { data, .. } => {
            assert_eq!(data.expose_plaintext(), b"pub fn v() -> u32 { 2 }\n");
        }
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }
    match &checked_out["docs/readme_link"] {
        CheckedOutEntry::Symlink { target } => assert_eq!(target, "../README.md"),
        CheckedOutEntry::File { .. } => panic!("expected symlink"),
    }

    // Conflicting 3-way merge: Content conflict on `README.md`, AddAdd on `src/ours.rs`,
    // ModifyDelete on `scripts/run.sh` (ours modified, theirs deleted).
    let mut ours_conflict_ws = ours_ws;
    ours_conflict_ws.insert(
        "scripts/run.sh".into(),
        WorkspaceEntry::File {
            data: b"#!/bin/sh\necho ours\n".to_vec(),
            executable: true,
            media_hint: None,
        },
    );
    let ours_conflict_tree =
        build_tree_from_workspace(&mut store, &epoch_keys, &ignore, &ours_conflict_ws)
            .expect("ours conflict tree");

    let mut theirs_conflict_ws = base_ws;
    theirs_conflict_ws.remove("scripts/run.sh");
    theirs_conflict_ws.insert(
        "README.md".into(),
        WorkspaceEntry::File {
            data: b"Alpha v1 (theirs)\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    theirs_conflict_ws.insert(
        "src/ours.rs".into(),
        WorkspaceEntry::File {
            data: b"pub const OURS: bool = false;\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let theirs_conflict_tree =
        build_tree_from_workspace(&mut store, &epoch_keys, &ignore, &theirs_conflict_ws)
            .expect("theirs conflict tree");

    let conflict_merge = merge_trees_three_way(
        &mut store,
        Some(&base_tree),
        &ours_conflict_tree,
        &theirs_conflict_tree,
    )
    .expect("conflicting 3-way merge");
    assert!(!conflict_merge.is_clean());
    assert_eq!(conflict_merge.conflict_ids.len(), 3);

    let flat_conflicted = flatten_tree(&store, &conflict_merge.tree_id).expect("flatten conflict");
    assert_eq!(flat_conflicted["README.md"].kind, TreeEntryKind::Conflict);
    assert_eq!(flat_conflicted["src/ours.rs"].kind, TreeEntryKind::Conflict);
    assert_eq!(
        flat_conflicted["scripts/run.sh"].kind,
        TreeEntryKind::Conflict
    );

    // Verify stored Format v1 `Conflict` objects carry exact `ConflictType` discriminants.
    let mut seen_types = BTreeSet::new();
    for cid in &conflict_merge.conflict_ids {
        let obj = Object::decode_canonical_body(&store.get_object_bytes(cid).expect("conflict"))
            .expect("decode conflict");
        match obj {
            Object::Conflict(c) => {
                seen_types.insert(c.conflict_type);
            }
            other => panic!("expected Conflict object, got {:?}", other.kind()),
        }
    }
    assert!(seen_types.contains(&ConflictType::Content));
    assert!(seen_types.contains(&ConflictType::AddAdd));
    assert!(seen_types.contains(&ConflictType::ModifyDelete));

    // Checkout of a snapshot pointing at a tree with unresolved conflicts must fail!
    let (conflicted_snap_id, _) = create_snapshot(
        &mut store,
        &clock,
        &sign_sk,
        principal,
        principal,
        conflict_merge.tree_id,
        vec![ours_snap_id],
        "wip-conflict".into(),
        None,
    )
    .expect("conflicted snap");
    assert!(matches!(
        checkout_snapshot(&store, &conflicted_snap_id),
        Err(VcsError::UnresolvedConflict)
    ));

    // Merkle-DAG diamond ancestor traversal, incremental Manifest, and root pinning + GC sweep!
    let ancestors = traverse_snapshot_ancestors(&store, &merge_snap_id).expect("traverse dag");
    assert_eq!(ancestors.len(), 4);
    assert_eq!(ancestors[0], merge_snap_id);
    assert!(ancestors.contains(&ours_snap_id));
    assert!(ancestors.contains(&theirs_snap_id));
    assert_eq!(ancestors[3], base_snap_id);

    let base_reach = collect_reachable_set(&store, &[base_snap_id]).expect("base reach");
    let (m0_id, m0) = build_manifest(
        &mut store,
        base_snap_id,
        None,
        &BTreeSet::new(),
        &BTreeSet::new(),
    )
    .expect("manifest 0");
    assert_eq!(m0.objects.len(), base_reach.objects.len());
    assert_eq!(m0.chunk_ids.len(), base_reach.chunks.len());

    let (_m1_id, m1) = build_manifest(
        &mut store,
        ours_snap_id,
        Some(m0_id),
        &base_reach.objects,
        &base_reach.chunks,
    )
    .expect("incremental manifest 1");
    // Incremental manifest excludes objects/chunks already present in `base_reach`!
    for oid in m1.objects.keys() {
        assert!(!base_reach.objects.contains(oid));
    }

    // Pin ONLY `merge_snap_id` (leaving `conflicted_snap_id` and manifests unpinned), then sweep!
    store.pin_root(merge_snap_id).expect("pin merge snap");
    assert_eq!(store.pinned_roots().expect("pins"), vec![merge_snap_id]);
    let (swept_objs, _swept_chunks) = store.sweep_unpinned().expect("sweep unpinned");
    assert!(
        swept_objs > 0,
        "unpinned conflicted snapshot/conflicts must be swept"
    );
    assert!(!store.has_object(&conflicted_snap_id).expect("has"));
    assert!(store.has_object(&merge_snap_id).expect("has pinned"));
    assert!(store.has_object(&base_snap_id).expect("has ancestor"));

    // Pinned snapshot still checks out byte-for-byte after GC sweep!
    let after_gc = checkout_snapshot(&store, &merge_snap_id).expect("checkout after gc");
    assert_eq!(after_gc.len(), 5);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn alphaignore_rules_native() {
        check_alphaignore_rules();
    }

    #[test]
    fn blobs_symlinks_and_error_hygiene_native() {
        check_blobs_symlinks_and_error_hygiene();
    }

    #[test]
    fn trees_diff_three_way_merge_and_checkout_native() {
        check_trees_diff_three_way_merge_and_checkout();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn alphaignore_rules_wasm32() {
        check_alphaignore_rules();
    }

    #[wasm_bindgen_test]
    fn blobs_symlinks_and_error_hygiene_wasm32() {
        check_blobs_symlinks_and_error_hygiene();
    }

    #[wasm_bindgen_test]
    fn trees_diff_three_way_merge_and_checkout_wasm32() {
        check_trees_diff_three_way_merge_and_checkout();
    }
}
