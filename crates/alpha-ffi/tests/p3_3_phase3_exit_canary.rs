//! P3-3 Final Project Exit Gate: `alpha-ffi` C ABI & `wasm32` Phase 3 bindings
//! (`alpha_inbox_*`, `alpha_grant_*`, `alpha_cr_*`, `alpha_audit_*`), `cbindgen` header check,
//! and full Phase 0 -> Phase 3 `CanaryGuard` end-to-end log-scrub suite.

#![allow(
    unsafe_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks
)]

#[cfg(not(target_arch = "wasm32"))]
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use alpha_crypto::{ed25519_generate, x25519_generate, Rng, SUITE_ID_V1};
use alpha_ffi::wasm::{
    wasm_audit_verify, wasm_cr_evaluate_quorum, wasm_grant_issue, wasm_grant_verify,
    wasm_inbox_open, wasm_inbox_seal,
};
#[cfg(not(target_arch = "wasm32"))]
use alpha_ffi::{
    alpha_audit_verify, alpha_cr_evaluate_quorum, alpha_free, alpha_grant_issue,
    alpha_grant_verify, alpha_inbox_open, alpha_inbox_seal, alpha_last_error_code, AlphaByteBuf,
    AlphaStatus,
};
use alpha_format::{Approval, CheckResult, CheckStatus, ObjectId, Rank, SignedObject};
use alpha_gov::AuditChain;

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

fn run_wasm_and_core_p3_parity() {
    let mut rng = XorRng(0xA1FA_3300_0001);
    let (sender_sk, sender_pk) = ed25519_generate(&mut rng);
    let (recip_sk, recip_pk) = x25519_generate(&mut rng);
    let (_guest_sk, guest_pk) = ed25519_generate(&mut rng);
    let snap = ObjectId::from_canonical_body_bytes(b"p3-3-snap");
    let now_ms = 1_766_000_000_000u64;

    // 1. Inbox seal & open
    let wire = wasm_inbox_seal(
        sender_sk.expose_secret(),
        &recip_pk,
        "secret-branch",
        "secret-inbox-msg",
        snap.as_bytes(),
        b"SECRET_BUNDLE_PAYLOAD",
        now_ms,
    )
    .expect("wasm seal");
    let (got_sender, got_branch, got_msg, got_snap) =
        wasm_inbox_open(recip_sk.expose_secret(), &wire).expect("wasm open");
    assert_eq!(got_sender, sender_pk);
    assert_eq!(got_branch, "secret-branch");
    assert_eq!(got_msg, "secret-inbox-msg");
    assert_eq!(&got_snap, snap.as_bytes());

    // 2. Guest grant issue & verify
    let grant_bytes = wasm_grant_issue(
        sender_sk.expose_secret(),
        &guest_pk,
        snap.as_bytes(),
        now_ms + 10_000,
        2,
    )
    .expect("wasm grant issue");
    assert!(wasm_grant_verify(&grant_bytes, &guest_pk, now_ms).is_ok());

    // 3. CR quorum evaluation
    let ref_id = [0x01u8; 16];
    let cr_id = [0x22u8; 16];
    let app = SignedObject::sign(
        SUITE_ID_V1,
        &sender_sk,
        Approval {
            approver_identity: sender_pk,
            rank: Rank::Maintainer,
            stage: 1,
            head_snapshot_id: snap,
            target_ref_id: ref_id,
            cr_id,
            timestamp: now_ms,
            solo_author: None,
        },
    )
    .expect("app");
    let chk = SignedObject::sign(
        SUITE_ID_V1,
        &sender_sk,
        CheckResult {
            cr_id,
            head_snapshot_id: snap,
            check_name: "ci/test".into(),
            status: CheckStatus::Pass,
            reporter_identity: sender_pk,
        },
    )
    .expect("chk");
    let app_cbor = alpha_format::encode_canonical(&app.to_cbor()).expect("cbor");
    let chk_cbor = alpha_format::encode_canonical(&chk.to_cbor()).expect("cbor");
    assert!(wasm_cr_evaluate_quorum(
        &ref_id,
        &cr_id,
        snap.as_bytes(),
        1,
        &[app_cbor],
        &[chk_cbor]
    )
    .is_ok());

    // 4. Hash-chained AuditChain verify
    let mut chain = AuditChain::new();
    chain
        .append(&sender_sk, "cr.approved", snap, now_ms)
        .expect("append");
    let mut encoded = Vec::new();
    for r in chain.records() {
        encoded.push(r.to_cbor_bytes().expect("cbor"));
    }
    assert!(wasm_audit_verify(&encoded).is_ok());
}

#[test]
fn wasm_phase3_collab_and_gov_parity() {
    run_wasm_and_core_p3_parity();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn c_abi_phase3_bindings_and_header_check() {
    unsafe {
        let mut rng = XorRng(0xA1FA_3300_0002);
        let (sender_sk, _sender_pk) = ed25519_generate(&mut rng);
        let (recip_sk, recip_pk) = x25519_generate(&mut rng);
        let (_guest_sk, guest_pk) = ed25519_generate(&mut rng);
        let snap = [0x55u8; 32];
        let now_ms = 1_766_000_000_000u64;

        let branch = b"feat/c-abi";
        let msg = b"c abi contribution";
        let bundle = b"C_ABI_BUNDLE";
        let mut wire_buf = AlphaByteBuf::empty();
        assert_eq!(
            alpha_inbox_seal(
                sender_sk.expose_secret().as_ptr(),
                recip_pk.as_ptr(),
                branch.as_ptr(),
                branch.len(),
                msg.as_ptr(),
                msg.len(),
                snap.as_ptr(),
                bundle.as_ptr(),
                bundle.len(),
                now_ms,
                &mut wire_buf,
            ),
            AlphaStatus::Ok
        );
        let mut open_msg_buf = AlphaByteBuf::empty();
        assert_eq!(
            alpha_inbox_open(
                recip_sk.expose_secret().as_ptr(),
                wire_buf.ptr,
                wire_buf.len,
                &mut open_msg_buf,
            ),
            AlphaStatus::Ok
        );
        let opened = core::slice::from_raw_parts(open_msg_buf.ptr, open_msg_buf.len);
        assert_eq!(opened, msg);
        alpha_free(&mut wire_buf);
        alpha_free(&mut open_msg_buf);

        let mut grant_buf = AlphaByteBuf::empty();
        assert_eq!(
            alpha_grant_issue(
                sender_sk.expose_secret().as_ptr(),
                guest_pk.as_ptr(),
                snap.as_ptr(),
                now_ms + 5000,
                3,
                &mut grant_buf,
            ),
            AlphaStatus::Ok
        );
        assert_eq!(
            alpha_grant_verify(grant_buf.ptr, grant_buf.len, guest_pk.as_ptr(), now_ms),
            AlphaStatus::Ok
        );
        // Expired -> CollabError
        assert_eq!(
            alpha_grant_verify(
                grant_buf.ptr,
                grant_buf.len,
                guest_pk.as_ptr(),
                now_ms + 10_000
            ),
            AlphaStatus::CollabError
        );
        let code = core::ffi::CStr::from_ptr(alpha_last_error_code()).to_string_lossy();
        assert!(code.starts_with("ALPHA-E-COLLAB-"));
        alpha_free(&mut grant_buf);

        // Null pointer on alpha_cr_evaluate_quorum / alpha_audit_verify -> FfiNullPointer
        assert_eq!(
            alpha_cr_evaluate_quorum(
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                1,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
            ),
            AlphaStatus::FfiNullPointer
        );
        assert_eq!(
            alpha_audit_verify(core::ptr::null(), 0),
            AlphaStatus::FfiNullPointer
        );
    }

    let header =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("include/alpha_ffi.h"))
            .expect("read alpha_ffi.h");
    for sym in [
        "alpha_inbox_seal",
        "alpha_inbox_open",
        "alpha_grant_issue",
        "alpha_grant_verify",
        "alpha_cr_evaluate_quorum",
        "alpha_audit_verify",
    ] {
        assert!(
            header.contains(sym),
            "missing symbol `{sym}` in alpha_ffi.h"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn full_stack_phase0_to_phase3_canary_log_scrub_gate() {
    use alpha_cli::{run_cli, CliEnv, EXIT_ERROR, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
    use alpha_crypto::{Argon2idParams, Clock};

    struct FixedClock(u64);
    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    let pw = b"FULLSTACK-CANARY-PW-7788";
    let secret_file = "fullstack_secret_source.rs";
    let secret_branch = "fullstack-secret-branch";
    let secret_commit = "fullstack secret commit 9900";
    let secret_inbox_msg = "fullstack secret inbox note 1122";
    let secret_payload = b"FULLSTACK_SECRET_PAYLOAD_AABBCCDD";

    let mut guard = CanaryGuard::new();
    guard.add_bytes(pw);
    guard.add_text(secret_file);
    guard.add_text(secret_branch);
    guard.add_text(secret_commit);
    guard.add_text(secret_inbox_msg);
    guard.add_bytes(secret_payload);

    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");
    let net_dir = tempfile::tempdir().expect("net");
    let n1 = net_dir.path().join("n1");
    let n2 = net_dir.path().join("n2");
    fs::create_dir_all(&n1).expect("n1");
    fs::create_dir_all(&n2).expect("n2");

    let mk = |cwd: &Path, seed: u64| {
        let mut e = CliEnv::new(
            cwd.to_path_buf(),
            Box::new(FixedClock(1_766_000_000_000)),
            Box::new(XorRng(seed)),
            Box::new(move |_| Ok(pw.to_vec())),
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
    let mut alice = mk(alice_dir.path(), 0x1111_0001);
    let mut bob = mk(bob_dir.path(), 0x2222_0002);

    let net_s = net_dir.path().to_string_lossy().to_string();
    let n1_s = n1.to_string_lossy().to_string();
    let n2_s = n2.to_string_lossy().to_string();
    let bundle_s = net_dir
        .path()
        .join("proj.alphabundle")
        .to_string_lossy()
        .to_string();

    assert_eq!(
        run_cli(["alpha", "init", "--accept-single-copy"], &mut alice),
        EXIT_SINGLE_COPY_AMBER
    );
    assert_eq!(
        run_cli(
            ["alpha", "network", "create", "p3net", "--dir", &net_s],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n1_s, "--operator", "op1"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n2_s, "--operator", "op2"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "bundle", "export", &bundle_s], &mut alice),
        EXIT_OK
    );

    fs::write(alice_dir.path().join(secret_file), secret_payload).expect("write");
    assert_eq!(
        run_cli(["alpha", "branch", "create", secret_branch], &mut alice),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "snapshot", "-m", secret_commit], &mut alice),
        EXIT_OK
    );
    assert_eq!(run_cli(["alpha", "push"], &mut alice), EXIT_OK);

    let bob_s = bob_dir.path().to_string_lossy().to_string();
    let alice_s = alice_dir.path().to_string_lossy().to_string();
    assert_eq!(
        run_cli(
            [
                "alpha",
                "bundle",
                "import",
                &bundle_s,
                &bob_s,
                "--from-repo",
                &alice_s
            ],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "network", "join", "p3net", "--dir", &net_s],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n1_s, "--operator", "op1"],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "storage", "add", &n2_s, "--operator", "op2"],
            &mut bob
        ),
        EXIT_OK
    );
    assert_eq!(run_cli(["alpha", "pull"], &mut bob), EXIT_OK);

    // Phase 3 contribute + inbox + grant + cr approve/check/merge-check + audit verify
    assert_eq!(run_cli(["alpha", "inbox", "pubkey"], &mut alice), EXIT_OK);
    let alice_pk = alice
        .stdout_str()
        .lines()
        .last()
        .unwrap()
        .trim()
        .to_string();
    let inbox_s = net_dir
        .path()
        .join("p3.inbox")
        .to_string_lossy()
        .to_string();
    assert_eq!(
        run_cli(
            [
                "alpha",
                "contribute",
                "--to",
                &alice_pk,
                "--branch",
                "main",
                "-m",
                secret_inbox_msg,
                "--out",
                &inbox_s
            ],
            &mut bob
        ),
        EXIT_OK
    );
    guard.assert_clean_bytes("inbox_wire_file", &fs::read(&inbox_s).expect("read inbox"));

    assert_eq!(
        run_cli(["alpha", "inbox", "open", &inbox_s], &mut alice),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "cr", "create", "--title", "P3 CR", "--branch", "main"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "cr", "merge-check", "--id", "cr-1"], &mut alice),
        EXIT_ERROR
    );
    guard.assert_clean("cli_error_stderr", &alice.stderr_str());

    assert_eq!(
        run_cli(
            ["alpha", "cr", "approve", "--id", "cr-1", "--stage", "1"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(
            ["alpha", "cr", "check", "--id", "cr-1", "--name", "ci/test", "--status", "pass"],
            &mut alice
        ),
        EXIT_OK
    );
    assert_eq!(
        run_cli(["alpha", "cr", "merge-check", "--id", "cr-1"], &mut alice),
        EXIT_OK
    );
    assert_eq!(run_cli(["alpha", "audit", "verify"], &mut alice), EXIT_OK);

    // Scrub-check all chunk files & authority state
    for dir in [&n1.join("chunks"), &n2.join("chunks")] {
        for entry in fs::read_dir(dir).expect("chunks") {
            let bytes = fs::read(entry.expect("e").path()).expect("read");
            guard.assert_clean_bytes("storage_chunk", &bytes);
        }
    }
    guard.assert_clean_bytes(
        "authority_state.cbor",
        &fs::read(net_dir.path().join("authority_state.cbor")).expect("auth"),
    );
}
