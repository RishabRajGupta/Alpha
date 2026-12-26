//! P2-5 Phase 2 Exit Gate: `alpha-ffi` C ABI (`alpha_sync_*`), `wasm32` parity (`WasmSyncSessionId`),
//! `cbindgen` header verification, and full Phase 2 `CanaryGuard` log-scrub suite.

#![allow(
    unsafe_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks
)]

#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use alpha_crypto::{derive_epoch_keys, ed25519_generate, EpochSecret, Rng, SUITE_ID_V1};
use alpha_ffi::wasm::{
    wasm_sync_get_reflog, wasm_sync_propose_update, wasm_sync_session_create,
    wasm_sync_session_free,
};
#[cfg(not(target_arch = "wasm32"))]
use alpha_ffi::{
    alpha_free, alpha_last_error_code, alpha_repo_checkout_file, alpha_repo_commit_snapshot,
    alpha_repo_create_in_memory_with_keys, alpha_repo_free, alpha_repo_put_file,
    alpha_sync_session_create, alpha_sync_session_free, alpha_sync_session_pull_repo,
    alpha_sync_session_push_repo, alpha_sync_session_register_storage_node, AlphaByteBuf,
    AlphaRepoHandle, AlphaStatus, AlphaSyncSessionHandle,
};
use alpha_format::{RefClass, RefLogEntry, RefUpdate, SignedObject};

#[cfg(not(target_arch = "wasm32"))]
struct CanaryGuard {
    needles: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl CanaryGuard {
    fn new() -> Self {
        Self {
            needles: Vec::new(),
        }
    }

    fn add_text(&mut self, s: &str) {
        if s.len() >= 6 {
            self.needles.push(s.to_string());
        }
    }

    fn add_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() >= 8 {
            if let Ok(s) = core::str::from_utf8(bytes) {
                self.needles.push(s.to_string());
            }
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            self.needles.push(hex);
        }
    }

    fn assert_clean(&self, context: &str, hay: &str) {
        for n in &self.needles {
            assert!(
                !hay.contains(n.as_str()),
                "CANARY LEAK in {context}: found forbidden needle `{n}`"
            );
        }
    }

    fn assert_clean_bytes(&self, context: &str, bytes: &[u8]) {
        let lossy = String::from_utf8_lossy(bytes);
        self.assert_clean(context, &lossy);
    }
}

#[test]
fn wasm_sync_session_and_reflog_roundtrip() {
    let mut rng_state = 0xA1FA_2026_1216_5555u64;
    let mut fill = |buf: &mut [u8]| {
        for b in buf {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            *b = (rng_state & 0xFF) as u8;
        }
    };
    struct R(u64);
    impl alpha_crypto::Rng for R {
        fn fill(&mut self, dest: &mut [u8]) {
            for b in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 & 0xFF) as u8;
            }
        }
    }
    let mut r = R(0xA1FA_2026_1216_5555);
    let _ = &mut fill;
    let project_id = [0x42u8; 16];
    let now_ms = 1_766_000_000_000u64;
    let (author_sk, author_pk) = ed25519_generate(&mut r);
    let mut root_bytes = [0u8; 32];
    r.fill(&mut root_bytes);

    let session = wasm_sync_session_create(now_ms, &root_bytes).expect("wasm sync session");
    assert_eq!(format!("{session:?}"), "[REDACTED]");
    alpha_ffi::wasm::wasm_sync_session_allow_author(&session, &author_pk).expect("allow author");

    let entry = RefLogEntry {
        project_id,
        seq: 1,
        prev_hash: [0u8; 32],
        updates: vec![RefUpdate {
            ref_id: [0x01u8; 16],
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(alpha_format::ObjectId::from_canonical_body_bytes(b"snap1")),
        }],
        policy_version: 1,
        approvals: vec![],
        timestamp: now_ms,
        manifest_chunk_ids: vec![],
        manifest_ptr_ct: vec![],
        replica_receipts_digest: [0u8; 32],
        epoch: 0,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, &author_sk, entry).expect("sign");
    let raw = signed.to_cbor();
    let raw_bytes = alpha_format::encode_canonical(&raw).expect("encode");

    let seq_bytes = wasm_sync_propose_update(&session, &raw_bytes).expect("propose");
    let fetched = wasm_sync_get_reflog(&session, &project_id, 0).expect("get_reflog");
    assert_eq!(fetched.len(), 1);
    assert_eq!(fetched[0], seq_bytes);

    wasm_sync_session_free(session).expect("free");
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn c_abi_sync_session_push_pull_and_header_parity() {
    unsafe {
        let now_ms = 1_766_000_000_000u64;
        let mut sync_handle: *mut AlphaSyncSessionHandle = core::ptr::null_mut();
        assert_eq!(
            alpha_sync_session_create(now_ms, &mut sync_handle),
            AlphaStatus::Ok
        );
        assert!(!sync_handle.is_null());

        // Register 2 storage nodes in distinct failure domains
        for domain in ["us-east-1", "eu-west-1"] {
            let mut nid = [0u8; 32];
            assert_eq!(
                alpha_sync_session_register_storage_node(
                    sync_handle,
                    domain.as_ptr(),
                    domain.len(),
                    nid.as_mut_ptr(),
                ),
                AlphaStatus::Ok
            );
        }

        // Create Alice & Bob in-memory repos with shared project_id + epoch key
        let mut alice: *mut AlphaRepoHandle = core::ptr::null_mut();
        let mut bob: *mut AlphaRepoHandle = core::ptr::null_mut();
        let project_id = [0x77u8; 16];
        let epoch_secret = [0x99u8; 32];
        assert_eq!(
            alpha_repo_create_in_memory_with_keys(
                project_id.as_ptr(),
                epoch_secret.as_ptr(),
                2,
                true,
                &mut alice,
            ),
            AlphaStatus::Ok
        );
        assert_eq!(
            alpha_repo_create_in_memory_with_keys(
                project_id.as_ptr(),
                epoch_secret.as_ptr(),
                2,
                true,
                &mut bob,
            ),
            AlphaStatus::Ok
        );

        let path = b"src/ffi_sync.rs";
        let payload = b"pub fn synced_over_ffi() -> bool { true }\n";
        assert_eq!(
            alpha_repo_put_file(
                alice,
                path.as_ptr(),
                path.len(),
                payload.as_ptr(),
                payload.len(),
                false,
            ),
            AlphaStatus::Ok
        );
        let mut snap_id = [0u8; 32];
        let msg = b"ffi sync commit";
        assert_eq!(
            alpha_repo_commit_snapshot(
                alice,
                msg.as_ptr(),
                msg.len(),
                now_ms,
                snap_id.as_mut_ptr(),
            ),
            AlphaStatus::Ok
        );

        // Push Alice's snapshot via C ABI -> durability state = 0 (Healthy)
        let branch = b"main";
        let mut seq = 0u64;
        let mut durability_code = 255u8;
        assert_eq!(
            alpha_sync_session_push_repo(
                sync_handle,
                alice,
                branch.as_ptr(),
                branch.len(),
                now_ms,
                &mut seq,
                &mut durability_code,
            ),
            AlphaStatus::Ok
        );
        assert_eq!(seq, 1);
        assert_eq!(durability_code, 0);

        // Pull into Bob via C ABI and verify file bytes
        let mut applied = 0usize;
        assert_eq!(
            alpha_sync_session_pull_repo(sync_handle, bob, now_ms, &mut applied),
            AlphaStatus::Ok
        );
        assert_eq!(applied, 1);

        let mut out = AlphaByteBuf::empty();
        let mut exec_out = false;
        assert_eq!(
            alpha_repo_checkout_file(
                bob,
                snap_id.as_ptr(),
                path.as_ptr(),
                path.len(),
                &mut out,
                &mut exec_out,
            ),
            AlphaStatus::Ok
        );
        let got = core::slice::from_raw_parts(out.ptr, out.len);
        assert_eq!(got, payload);
        alpha_free(&mut out);

        alpha_repo_free(alice);
        alpha_repo_free(bob);
        alpha_sync_session_free(sync_handle);
    }

    // Verify generated C header contains Phase 2 symbols
    let header =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("include/alpha_ffi.h"))
            .expect("read alpha_ffi.h");
    for sym in [
        "AlphaSyncSessionHandle",
        "alpha_sync_session_create",
        "alpha_sync_session_register_storage_node",
        "alpha_sync_session_push_repo",
        "alpha_sync_session_pull_repo",
        "alpha_sync_session_free",
    ] {
        assert!(
            header.contains(sym),
            "missing symbol `{sym}` in alpha_ffi.h"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn phase2_end_to_end_canary_log_scrub_gate() {
    use alpha_cli::{run_cli, CliEnv, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
    use alpha_crypto::{Argon2idParams, Clock, Rng};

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

    let canary_pw = b"CANARY-PASSPHRASE-998877";
    let canary_file = "canary_secret_file.txt";
    let canary_branch = "canary-secret-branch";
    let canary_msg = "canary secret commit message 4455";
    let canary_payload = b"CANARY_PLAINTEXT_PAYLOAD_99112233";

    let mut guard = CanaryGuard::new();
    guard.add_bytes(canary_pw);
    guard.add_text(canary_file);
    guard.add_text(canary_branch);
    guard.add_text(canary_msg);
    guard.add_bytes(canary_payload);

    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");
    let net_dir = tempfile::tempdir().expect("net");
    let node1 = net_dir.path().join("n1");
    let node2 = net_dir.path().join("n2");
    fs::create_dir_all(&node1).expect("n1");
    fs::create_dir_all(&node2).expect("n2");

    let mk = |cwd: &Path, seed: u64| {
        let mut e = CliEnv::new(
            cwd.to_path_buf(),
            Box::new(FixedClock(1_766_000_000_000)),
            Box::new(XorRng(seed)),
            Box::new(move |_| Ok(canary_pw.to_vec())),
        );
        e.argon_params = Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        };
        let id_dir = cwd.join(".test-alpha-home");
        e.identity_store = Some(alpha_store::KeychainIdentityStore::with_fallback_dir(
            id_dir.clone(),
        ));
        e.project_index_store = Some(alpha_store::ProjectIndexStore::with_path(
            id_dir.join("project_index.cbor"),
        ));
        e
    };

    let mut alice = mk(alice_dir.path(), 0x1111_2222_3333_4444);
    let mut bob = mk(bob_dir.path(), 0x5555_6666_7777_8888);

    let net_str = net_dir.path().to_string_lossy().to_string();
    let n1_str = node1.to_string_lossy().to_string();
    let n2_str = node2.to_string_lossy().to_string();
    let bundle_path = net_dir.path().join("canary.alphabundle");
    let bundle_str = bundle_path.to_string_lossy().to_string();

    assert_eq!(
        run_cli(["alpha", "init", "--accept-single-copy"], &mut alice),
        EXIT_SINGLE_COPY_AMBER
    );
    assert_eq!(
        run_cli(
            ["alpha", "network", "create", "canarynet", "--dir", &net_str],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n1_str, "--operator", "op1"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n2_str, "--operator", "op2"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "bundle", "export", &bundle_str], &mut alice),
        EXIT_OK
    );

    fs::write(alice_dir.path().join(canary_file), canary_payload).expect("write canary");
    assert_eq!(
        run_cli(["alpha", "branch", "create", canary_branch], &mut alice),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "snapshot", "-m", canary_msg], &mut alice),
        EXIT_OK
    );
    assert_eq!(run_cli(["alpha", "push"], &mut alice), EXIT_OK);

    let bob_str = bob_dir.path().to_string_lossy().to_string();
    let alice_str = alice_dir.path().to_string_lossy().to_string();
    assert_eq!(
        run_cli(
            [
                "alpha",
                "bundle",
                "import",
                &bundle_str,
                &bob_str,
                "--from-repo",
                &alice_str
            ],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "network", "join", "canarynet", "--dir", &net_str],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n1_str, "--operator", "op1"],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n2_str, "--operator", "op2"],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(run_cli(["alpha", "pull"], &mut bob), EXIT_OK);
    assert_eq!(
        fs::read(bob_dir.path().join(canary_file)).expect("bob canary"),
        canary_payload
    );

    // Scrub-check all storage node chunks & authority state on disk
    for dir in [&node1.join("chunks"), &node2.join("chunks")] {
        for entry in fs::read_dir(dir).expect("read chunks") {
            let bytes = fs::read(entry.expect("e").path()).expect("read chunk");
            guard.assert_clean_bytes("storage_node_chunk", &bytes);
        }
    }
    let auth_bytes = fs::read(net_dir.path().join("authority_state.cbor")).expect("auth");
    guard.assert_clean_bytes("authority_state.cbor", &auth_bytes);

    // Induced FFI error scrub check
    let bad_handle: *mut AlphaSyncSessionHandle = core::ptr::null_mut();
    assert_ne!(
        unsafe {
            alpha_sync_session_push_repo(
                bad_handle,
                core::ptr::null_mut(),
                canary_branch.as_ptr(),
                canary_branch.len(),
                1,
                &mut 0,
                &mut 0,
            )
        },
        AlphaStatus::Ok
    );
    let err_code = alpha_last_error_code();
    // SAFETY: static/thread-local CStr pointer from `alpha_last_error_code`.
    let code_s = unsafe { core::ffi::CStr::from_ptr(err_code) }.to_string_lossy();
    assert!(code_s.starts_with("ALPHA-E-"));
    guard.assert_clean("ffi_error_code", &code_s);
    let _ = (
        BTreeSet::<u8>::new(),
        derive_epoch_keys,
        EpochSecret::from_bytes,
    );
}
