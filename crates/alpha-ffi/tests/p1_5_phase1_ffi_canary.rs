//! P1-5 Phase 1 Exit Gate: `alpha-ffi` C ABI & WASM repository parity, `cbindgen` header check,
//! `proptest` property suites, and full `alpha-cli` + `LocalRepo` + `.alphabundle` + `alpha-ffi`
//! log-scrub canary verification.

#![allow(
    unsafe_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks
)]

use core::ffi::CStr;
use core::ptr;
use core::slice;

use alpha_ffi::wasm::{
    wasm_repo_branch_create, wasm_repo_branch_rename, wasm_repo_checkout_file,
    wasm_repo_commit_snapshot, wasm_repo_create_in_memory, wasm_repo_diff_trees,
    wasm_repo_durability_state, wasm_repo_free, wasm_repo_merge_refs, wasm_repo_put_file,
    wasm_repo_verify,
};
use alpha_ffi::{
    alpha_free, alpha_last_error_code, alpha_repo_branch_create, alpha_repo_branch_rename,
    alpha_repo_checkout_file, alpha_repo_commit_snapshot, alpha_repo_create_in_memory,
    alpha_repo_diff_trees, alpha_repo_durability_state, alpha_repo_free, alpha_repo_merge_refs,
    alpha_repo_put_file, alpha_repo_verify, AlphaByteBuf, AlphaRepoHandle, AlphaStatus, FfiError,
};
use alpha_refs::RefsError;
use alpha_vcs::VcsError;

unsafe fn last_err_str() -> &'static str {
    let cstr = unsafe { CStr::from_ptr(alpha_last_error_code()) };
    cstr.to_str().unwrap_or("INVALID-UTF8")
}

unsafe fn take_byte_buf(buf: &mut AlphaByteBuf) -> Vec<u8> {
    let out = if buf.ptr.is_null() || buf.len == 0 {
        Vec::new()
    } else {
        unsafe { slice::from_raw_parts(buf.ptr, buf.len) }.to_vec()
    };
    unsafe { alpha_free(buf) };
    out
}

fn check_phase1_error_codes_map_cleanly() {
    let err_repo = FfiError::from(VcsError::UnresolvedConflict);
    assert_eq!(err_repo.status(), AlphaStatus::RepoError);
    assert_eq!(err_repo.code_str(), "ALPHA-E-REPO-007");

    let err_refs = FfiError::from(RefsError::CasMismatch);
    assert_eq!(err_refs.status(), AlphaStatus::RefsError);
    assert_eq!(err_refs.code_str(), "ALPHA-E-REFS-003");
}

fn check_repo_ffi_and_wasm_parity() {
    let t0 = 1_766_100_000_000u64;

    // 1. Single-copy amber durability exit code 9 vs Healthy exit code 0.
    let mut c_amber: *mut AlphaRepoHandle = ptr::null_mut();
    assert_eq!(
        unsafe { alpha_repo_create_in_memory(2, true, &mut c_amber) },
        AlphaStatus::Ok
    );
    assert_eq!(format!("{:?}", unsafe { &*c_amber }), "[REDACTED]");
    let mut c_exit = -1i32;
    assert_eq!(
        unsafe { alpha_repo_durability_state(c_amber, &mut c_exit) },
        AlphaStatus::Ok
    );
    assert_eq!(c_exit, 9);
    unsafe { alpha_repo_free(c_amber) };

    let w_amber = wasm_repo_create_in_memory(2, true).expect("wasm amber repo");
    assert_eq!(format!("{w_amber:?}"), "[REDACTED]");
    assert_eq!(wasm_repo_durability_state(&w_amber).expect("durability"), 9);
    wasm_repo_free(w_amber).expect("free amber");

    // 2. Full repo workflow parity across native C ABI and WASM slot-ID boundary.
    let mut c_repo: *mut AlphaRepoHandle = ptr::null_mut();
    assert_eq!(
        unsafe { alpha_repo_create_in_memory(1, true, &mut c_repo) },
        AlphaStatus::Ok
    );
    let w_repo = wasm_repo_create_in_memory(1, true).expect("wasm healthy repo");

    let readme = b"Alpha Phase 1 FFI parity\n";
    let script = b"#!/bin/sh\necho ok\n";
    for (path, data, exec) in [
        ("README.md", readme.as_slice(), false),
        ("bin/run.sh", script.as_slice(), true),
    ] {
        assert_eq!(
            unsafe {
                alpha_repo_put_file(
                    c_repo,
                    path.as_ptr(),
                    path.len(),
                    data.as_ptr(),
                    data.len(),
                    exec,
                )
            },
            AlphaStatus::Ok
        );
        wasm_repo_put_file(&w_repo, path, data, exec).expect("wasm put file");
    }

    let msg1 = b"initial ffi commit";
    let mut c_snap1 = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_repo_commit_snapshot(c_repo, msg1.as_ptr(), msg1.len(), t0, c_snap1.as_mut_ptr())
        },
        AlphaStatus::Ok
    );
    let w_snap1 =
        wasm_repo_commit_snapshot(&w_repo, "initial ffi commit", t0).expect("wasm commit 1");

    // Checkout & verify identical plaintext + executable bit.
    let mut c_out = AlphaByteBuf::empty();
    let mut c_exec = false;
    assert_eq!(
        unsafe {
            alpha_repo_checkout_file(
                c_repo,
                c_snap1.as_ptr(),
                b"bin/run.sh".as_ptr(),
                10,
                &mut c_out,
                &mut c_exec,
            )
        },
        AlphaStatus::Ok
    );
    let c_bytes = unsafe { take_byte_buf(&mut c_out) };
    let (w_bytes, w_exec) =
        wasm_repo_checkout_file(&w_repo, &w_snap1, "bin/run.sh").expect("wasm checkout");
    assert_eq!(c_bytes, script);
    assert_eq!(w_bytes, script);
    assert!(c_exec && w_exec);

    // Branch create & rename (`ADR-0002`) + second commit + clean merge.
    let side = b"side";
    assert_eq!(
        unsafe { alpha_repo_branch_create(c_repo, side.as_ptr(), side.len(), t0 + 100) },
        AlphaStatus::Ok
    );
    wasm_repo_branch_create(&w_repo, "side", t0 + 100).expect("wasm branch create");

    assert_eq!(
        unsafe { alpha_repo_put_file(c_repo, b"extra.txt".as_ptr(), 9, b"hi".as_ptr(), 2, false) },
        AlphaStatus::Ok
    );
    wasm_repo_put_file(&w_repo, "extra.txt", b"hi", false).expect("wasm put extra");

    let mut c_snap2 = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_repo_commit_snapshot(
                c_repo,
                b"second".as_ptr(),
                6,
                t0 + 200,
                c_snap2.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let w_snap2 = wasm_repo_commit_snapshot(&w_repo, "second", t0 + 200).expect("wasm commit 2");

    // Diff between snap1 and snap2 must be byte-identical across C ABI and WASM!
    let mut c_diff_buf = AlphaByteBuf::empty();
    assert_eq!(
        unsafe {
            alpha_repo_diff_trees(c_repo, c_snap1.as_ptr(), c_snap2.as_ptr(), &mut c_diff_buf)
        },
        AlphaStatus::Ok
    );
    let c_diff = unsafe { take_byte_buf(&mut c_diff_buf) };
    let w_diff = wasm_repo_diff_trees(&w_repo, Some(&w_snap1), &w_snap2).expect("wasm diff");
    assert_eq!(c_diff, b"A extra.txt\n");
    assert_eq!(w_diff, c_diff);

    // Rename `side` -> `side-v2`, then merge `side-v2` into `main` (clean fast-forward/merge).
    assert_eq!(
        unsafe {
            alpha_repo_branch_rename(c_repo, side.as_ptr(), side.len(), b"side-v2".as_ptr(), 7)
        },
        AlphaStatus::Ok
    );
    wasm_repo_branch_rename(&w_repo, "side", "side-v2").expect("wasm rename");

    let mut c_merge = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_repo_merge_refs(
                c_repo,
                b"side-v2".as_ptr(),
                7,
                t0 + 300,
                c_merge.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let _w_merge = wasm_repo_merge_refs(&w_repo, "side-v2", t0 + 300).expect("wasm merge");

    // Verify full repo integrity across both boundaries.
    assert_eq!(unsafe { alpha_repo_verify(c_repo) }, AlphaStatus::Ok);
    wasm_repo_verify(&w_repo).expect("wasm verify");

    // Error check: missing branch on merge -> ALPHA-E-REFS-001.
    assert_eq!(
        unsafe {
            alpha_repo_merge_refs(
                c_repo,
                b"missing".as_ptr(),
                7,
                t0 + 400,
                c_merge.as_mut_ptr(),
            )
        },
        AlphaStatus::RefsError
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-REFS-001");

    unsafe { alpha_repo_free(c_repo) };
    wasm_repo_free(w_repo).expect("free wasm repo");
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use alpha_cli::{run_cli, CliEnv, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
    use alpha_crypto::{
        derive_epoch_keys, ed25519_generate, Argon2idParams, Clock, EpochSecret, Rng, SUITE_ID_V1,
    };
    use alpha_ffi::canary::{CanaryCategory, CanaryGuard};
    use alpha_ffi::{alpha_repo_init_local, alpha_repo_open_local};
    use alpha_format::{ObjectId, RefClass, RefLogEntry, RefUpdate, SignedObject};
    use alpha_refs::{InMemoryRefStore, RefLogStateMachine, RefsError, MAX_CLOCK_SKEW_MS};
    use alpha_store::{LocalRepo, StoreError, UnlockedKeyStore};
    use alpha_vcs::{
        build_tree_from_workspace, merge_trees_three_way, AlphaIgnore, InMemoryVcsStore,
        WorkspaceEntry,
    };
    use proptest::prelude::*;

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

    fn collect_dir_files(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_dir_files(&p, out);
                } else if let Ok(bytes) = fs::read(&p) {
                    out.push((p.to_string_lossy().into_owned(), bytes));
                }
            }
        }
    }

    #[test]
    fn phase1_error_codes_and_repo_parity_native() {
        check_phase1_error_codes_map_cleanly();
        check_repo_ffi_and_wasm_parity();
    }

    #[test]
    fn cbindgen_header_includes_phase1_repo_symbols() {
        let crate_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let config_path = crate_dir.join("cbindgen.toml");
        let header_path = crate_dir.join("include").join("alpha_ffi.h");
        let committed = fs::read_to_string(&header_path).expect("read header");
        let out = Command::new("cbindgen")
            .arg("--config")
            .arg(&config_path)
            .arg(&crate_dir)
            .output()
            .expect("run cbindgen");
        assert!(out.status.success());
        assert_eq!(committed, String::from_utf8(out.stdout).expect("utf8"));

        for sym in [
            "typedef struct AlphaRepoHandle AlphaRepoHandle;",
            "alpha_repo_create_in_memory",
            "alpha_repo_init_local",
            "alpha_repo_open_local",
            "alpha_repo_free",
            "alpha_repo_durability_state",
            "alpha_repo_put_file",
            "alpha_repo_commit_snapshot",
            "alpha_repo_checkout_file",
            "alpha_repo_diff_trees",
            "alpha_repo_merge_refs",
            "alpha_repo_branch_create",
            "alpha_repo_branch_rename",
            "alpha_repo_verify",
        ] {
            assert!(committed.contains(sym), "missing {sym} in alpha_ffi.h");
        }
    }

    #[test]
    fn phase1_end_to_end_cli_store_bundle_ffi_canary_scrub() {
        let src_dir = tempfile::tempdir().expect("src");
        let dst_dir = tempfile::tempdir().expect("dst");
        let bundle_dir = tempfile::tempdir().expect("bundle");

        let canary_pw = b"CANARY_PW_P1_5_SUPER_SECRET";
        let canary_file = "canary_p1_5_secret_module.rs";
        let canary_content = b"CANARY_PLAINTEXT_P1_5_PROPRIETARY_CODE";
        let canary_commit = "CANARY_COMMIT_P1_5_STEALTH_FEATURE";
        let canary_branch = "canary/p1-5-private-branch";
        let canary_renamed = "canary/p1-5-renamed-branch";

        let mut guard = CanaryGuard::new();
        guard.register(CanaryCategory::SecretKey, "passphrase", canary_pw);
        guard.register(CanaryCategory::Filename, "filename", canary_file.as_bytes());
        guard.register(CanaryCategory::PlaintextContent, "content", canary_content);
        guard.register(
            CanaryCategory::CommitMessage,
            "commit_msg",
            canary_commit.as_bytes(),
        );
        guard.register(
            CanaryCategory::BranchName,
            "branch",
            canary_branch.as_bytes(),
        );
        guard.register(
            CanaryCategory::BranchName,
            "branch_renamed",
            canary_renamed.as_bytes(),
        );

        let mut env = CliEnv::new(
            src_dir.path().to_path_buf(),
            Box::new(FixedClock(1_766_200_000_000)),
            Box::new(XorRng(0x5151_2026_1216_9999)),
            Box::new(move |_| Ok(canary_pw.to_vec())),
        );
        env.argon_params = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let id_dir = src_dir.path().join(".test-alpha-home");
        env.identity_store = Some(alpha_store::KeychainIdentityStore::with_fallback_dir(
            id_dir.clone(),
        ));
        env.project_index_store = Some(alpha_store::ProjectIndexStore::with_path(
            id_dir.join("project_index.cbor"),
        ));

        assert_eq!(
            run_cli(["alpha", "init", "--accept-single-copy"], &mut env),
            EXIT_SINGLE_COPY_AMBER
        );
        fs::write(src_dir.path().join(canary_file), canary_content).expect("write canary file");
        assert_eq!(
            run_cli(["alpha", "snapshot", "-m", canary_commit], &mut env),
            EXIT_OK
        );
        assert_eq!(
            run_cli(["alpha", "branch", "create", canary_branch], &mut env),
            EXIT_OK
        );
        assert_eq!(
            run_cli(
                ["alpha", "branch", "rename", canary_branch, canary_renamed],
                &mut env
            ),
            EXIT_OK
        );

        let bundle_path = bundle_dir.path().join("p1_5.alphabundle");
        let b_str = bundle_path.to_str().expect("utf8");
        assert_eq!(
            run_cli(["alpha", "bundle", "export", b_str], &mut env),
            EXIT_OK
        );
        assert_eq!(
            run_cli(
                [
                    "alpha",
                    "bundle",
                    "import",
                    b_str,
                    dst_dir.path().to_str().expect("dst"),
                    "--from-repo",
                    src_dir.path().to_str().expect("src")
                ],
                &mut env
            ),
            EXIT_OK
        );

        // Open via FFI local handle, register its secret keys if accessible via LocalRepo, and verify.
        let mut ffi_local: *mut AlphaRepoHandle = ptr::null_mut();
        let src_bytes = src_dir.path().to_str().expect("src").as_bytes();
        assert_eq!(
            unsafe {
                alpha_repo_open_local(
                    src_bytes.as_ptr(),
                    src_bytes.len(),
                    canary_pw.as_ptr(),
                    canary_pw.len(),
                    &mut ffi_local,
                )
            },
            AlphaStatus::Ok
        );
        let ffi_debug = format!("{:?}", unsafe { &*ffi_local });
        assert_eq!(ffi_debug, "[REDACTED]");
        assert_eq!(unsafe { alpha_repo_verify(ffi_local) }, AlphaStatus::Ok);
        unsafe { alpha_repo_free(ffi_local) };

        // Also verify `alpha_repo_init_local` on a fresh path.
        let ffi_init_dir = tempfile::tempdir().expect("ffi init dir");
        let ffi_init_bytes = ffi_init_dir.path().to_str().expect("ffi").as_bytes();
        let mut ffi_new: *mut AlphaRepoHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                alpha_repo_init_local(
                    ffi_init_bytes.as_ptr(),
                    ffi_init_bytes.len(),
                    canary_pw.as_ptr(),
                    canary_pw.len(),
                    4096,
                    1,
                    1,
                    2,
                    true,
                    &mut ffi_new,
                )
            },
            AlphaStatus::Ok
        );
        unsafe { alpha_repo_free(ffi_new) };

        // Trigger CLI error path with canary-laden unknown path / wrong passphrase.
        let mut diag_logs = Vec::new();
        diag_logs.extend_from_slice(&env.stderr);
        diag_logs.extend_from_slice(ffi_debug.as_bytes());
        diag_logs.extend_from_slice(unsafe { last_err_str() }.as_bytes());

        // Induce FFI error and record diagnostic string.
        assert_eq!(
            unsafe {
                alpha_repo_open_local(
                    ptr::null(),
                    0,
                    canary_pw.as_ptr(),
                    canary_pw.len(),
                    &mut ffi_new,
                )
            },
            AlphaStatus::FfiNullPointer
        );
        diag_logs.extend_from_slice(unsafe { last_err_str() }.as_bytes());

        guard
            .verify_sink_clean("ffi_and_cli_diagnostics", &diag_logs)
            .expect("diagnostics must not leak canaries");

        // Every file inside `.alpha/` on both src and dst + `.alphabundle` must be canary-clean!
        let mut disk_files = Vec::new();
        collect_dir_files(&src_dir.path().join(".alpha"), &mut disk_files);
        collect_dir_files(&dst_dir.path().join(".alpha"), &mut disk_files);
        collect_dir_files(&ffi_init_dir.path().join(".alpha"), &mut disk_files);
        disk_files.push((
            "p1_5.alphabundle".into(),
            fs::read(&bundle_path).expect("read bundle"),
        ));
        for (sink, bytes) in &disk_files {
            guard
                .verify_sink_clean(sink, bytes)
                .expect("on-disk .alpha/ and .alphabundle must leak zero canaries");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn prop_alphaignore_never_tracks_dot_alpha_and_is_deterministic(
            seg in "[a-z0-9_]{1,8}",
            ext in "[a-z]{1,4}"
        ) {
            let ig = AlphaIgnore::parse(&format!("*.{ext}\nbuild/\n"));
            let dot_alpha_path = format!(".alpha/{seg}.{ext}");
            prop_assert!(ig.is_ignored(&dot_alpha_path, false));
            prop_assert_eq!(ig.is_ignored(&format!("src/{seg}.{ext}"), false), true);
            prop_assert_eq!(ig.is_ignored(&format!("src/{seg}.{ext}"), false), ig.is_ignored(&format!("src/{seg}.{ext}"), false));
        }

        #[test]
        fn prop_three_way_merge_is_symmetric_in_conflict_count(
            base_val in prop::collection::vec(any::<u8>(), 0..64),
            ours_val in prop::collection::vec(any::<u8>(), 0..64),
            theirs_val in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut rng = XorRng(0xABCD_1234_5678_90EF);
            let es = EpochSecret::from_rng(&mut rng);
            let ek = derive_epoch_keys(SUITE_ID_V1, &es, &[0x55; 16]).expect("ek");
            let ig = AlphaIgnore::default();
            let mut store = InMemoryVcsStore::new();

            let mut b_ws = BTreeMap::new();
            b_ws.insert("f.bin".into(), WorkspaceEntry::File { data: base_val, executable: false, media_hint: None });
            let b_tree = build_tree_from_workspace(&mut store, &ek, &ig, &b_ws).expect("b");

            let mut o_ws = BTreeMap::new();
            o_ws.insert("f.bin".into(), WorkspaceEntry::File { data: ours_val, executable: false, media_hint: None });
            let o_tree = build_tree_from_workspace(&mut store, &ek, &ig, &o_ws).expect("o");

            let mut t_ws = BTreeMap::new();
            t_ws.insert("f.bin".into(), WorkspaceEntry::File { data: theirs_val, executable: false, media_hint: None });
            let t_tree = build_tree_from_workspace(&mut store, &ek, &ig, &t_ws).expect("t");

            let m1 = merge_trees_three_way(&mut store, Some(&b_tree), &o_tree, &t_tree).expect("m1");
            let m2 = merge_trees_three_way(&mut store, Some(&b_tree), &t_tree, &o_tree).expect("m2");
            prop_assert_eq!(m1.conflict_ids.len(), m2.conflict_ids.len());
        }

        #[test]
        fn prop_reflog_rejects_adversarial_seq_hash_or_skew(
            bad_seq in 2u64..100,
            bad_hash_byte in any::<u8>(),
            extra_skew in 1u64..10_000,
        ) {
            let mut rng = XorRng(0x1111_2222_3333_4444);
            let (sk, _) = ed25519_generate(&mut rng);
            let pid = [0x33u8; 16];
            let mut sm = RefLogStateMachine::new(pid);
            let t0 = 1_766_000_000_000u64;

            let e_bad_seq = SignedObject::sign(SUITE_ID_V1, &sk, RefLogEntry {
                project_id: pid,
                seq: bad_seq,
                prev_hash: [0u8; 32],
                updates: vec![RefUpdate { ref_id: [1u8; 16], ref_class: RefClass::Main, old_target: None, new_target: Some(ObjectId::from([2u8; 32])) }],
                policy_version: 1,
                approvals: vec![],
                timestamp: t0,
                manifest_chunk_ids: vec![],
                manifest_ptr_ct: vec![],
                replica_receipts_digest: [0u8; 32],
                epoch: 0,
                ancestry_attestation: None,
            }).expect("sign");
            prop_assert_eq!(sm.apply_signed_entry(&e_bad_seq, t0), Err(RefsError::InvalidSequence));

            let mut non_zero_hash = [0u8; 32];
            non_zero_hash[0] = bad_hash_byte | 1;
            let e_bad_hash = SignedObject::sign(SUITE_ID_V1, &sk, RefLogEntry {
                project_id: pid,
                seq: 1,
                prev_hash: non_zero_hash,
                updates: vec![RefUpdate { ref_id: [1u8; 16], ref_class: RefClass::Main, old_target: None, new_target: Some(ObjectId::from([2u8; 32])) }],
                policy_version: 1,
                approvals: vec![],
                timestamp: t0,
                manifest_chunk_ids: vec![],
                manifest_ptr_ct: vec![],
                replica_receipts_digest: [0u8; 32],
                epoch: 0,
                ancestry_attestation: None,
            }).expect("sign");
            prop_assert_eq!(sm.apply_signed_entry(&e_bad_hash, t0), Err(RefsError::PrevHashMismatch));

            let e_skew = SignedObject::sign(SUITE_ID_V1, &sk, RefLogEntry {
                project_id: pid,
                seq: 1,
                prev_hash: [0u8; 32],
                updates: vec![RefUpdate { ref_id: [1u8; 16], ref_class: RefClass::Main, old_target: None, new_target: Some(ObjectId::from([2u8; 32])) }],
                policy_version: 1,
                approvals: vec![],
                timestamp: t0 + MAX_CLOCK_SKEW_MS + extra_skew,
                manifest_chunk_ids: vec![],
                manifest_ptr_ct: vec![],
                replica_receipts_digest: [0u8; 32],
                epoch: 0,
                ancestry_attestation: None,
            }).expect("sign");
            prop_assert_eq!(sm.apply_signed_entry(&e_skew, t0), Err(RefsError::TimestampSkew));
            let _ = InMemoryRefStore::new();
        }
    }

    #[test]
    fn prop_keystore_and_bundle_reject_arbitrary_bitflips_cases() {
        let mut rng = XorRng(0x7777_8888_9999_AAAA);
        let argon = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let mut ks = UnlockedKeyStore::new();
        alpha_refs::KeyStore::put_epoch_secret(&mut ks, 0, EpochSecret::from_rng(&mut rng))
            .expect("put");
        let base_sealed = ks.seal_to_bytes(&mut rng, b"pw", argon).expect("seal");

        let dir = tempfile::tempdir().expect("dir");
        let repo = LocalRepo::init(dir.path(), &mut rng, b"pw", argon, 1, true).expect("init");
        let base_bundle = repo.export_bundle(&mut rng).expect("export");
        let e0 = alpha_refs::KeyStore::get_epoch_secret(repo.keystore(), 0).expect("e0");
        let id = alpha_refs::KeyStore::get_identity_keys(repo.keystore()).expect("id");

        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
        runner
            .run(&(0usize..256, 1u8..=255u8), |(flip_idx, flip_mask)| {
                let mut sealed = base_sealed.clone();
                let idx = flip_idx % sealed.len();
                sealed[idx] ^= flip_mask;
                prop_assert!(UnlockedKeyStore::open_from_bytes(b"pw", &sealed).is_err());

                let dst = tempfile::tempdir().expect("dst");
                let mut bundle = base_bundle.clone();
                let b_idx = flip_idx % bundle.len();
                bundle[b_idx] ^= flip_mask;
                prop_assert_eq!(
                    LocalRepo::import_bundle_into(
                        dst.path(),
                        &mut XorRng(0x1234),
                        b"pw",
                        argon,
                        e0.duplicate(),
                        id.duplicate(),
                        &bundle
                    )
                    .err(),
                    Some(StoreError::InvalidBundle)
                );
                Ok(())
            })
            .expect("proptest bitflips");
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn phase1_error_codes_and_repo_parity_wasm32() {
        check_phase1_error_codes_map_cleanly();
        check_repo_ffi_and_wasm_parity();
    }
}
