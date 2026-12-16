//! P0-9 Phase 0 Exit Gate: End-to-End Pipeline & Log-Scrub Canary Harness.
//!
//! Exercises the complete Phase 0 vertical slice on both native and `wasm32-unknown-unknown`:
//! `alpha-mls` group epoch -> `alpha-crypto` key derivation & signing ->
//! `alpha-chunker` FastCDC + `ALP1` seal/open -> `alpha-format` canonical CBOR & `SignedObject` ->
//! `alpha-ffi` C ABI & WASM opaque-handle boundary, while proving zero canary bytes
//! (keys, filenames, branch names, commit messages, or plaintext content) ever appear
//! in logs, Debug/Display strings, FFI error codes, or untrusted storage artifacts.

#![allow(
    unsafe_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks
)]

use core::ffi::CStr;
use core::ptr;
use core::slice;

use alpha_chunker::{open_chunk, seal_chunk, verify_chunk_id, FastCdc};
use alpha_crypto::{
    aead_decrypt, aead_encrypt, argon2id_derive_key, derive_epoch_keys, domains, ed25519_generate,
    ed25519_sign_domain, ed25519_verify_domain_strict, emit_log, emit_telemetry, random_nonce,
    write_untrusted_storage, Argon2idParams, CiphertextBytes, EpochSecret, IdentityKeys, Plaintext,
    PublicId, Rng, SUITE_ID_V1,
};
use alpha_ffi::canary::{CanaryCategory, CanaryGuard};
use alpha_ffi::wasm::{
    wasm_cbor_validate_canonical, wasm_cdc_chunk_lengths, wasm_chunk_open, wasm_chunk_ref_free,
    wasm_chunk_seal, wasm_chunk_verify, wasm_epoch_free, wasm_identity_free,
    wasm_identity_from_passphrase, wasm_identity_public_keys, wasm_mls_replay_epoch,
    wasm_signed_object_sign, wasm_signed_object_verify,
};
use alpha_ffi::{
    alpha_cbor_validate_canonical, alpha_cdc_chunk_lengths, alpha_chunk_open, alpha_chunk_ref_free,
    alpha_chunk_seal, alpha_chunk_verify, alpha_epoch_free, alpha_free, alpha_identity_free,
    alpha_identity_from_passphrase, alpha_last_error_code, alpha_mls_replay_epoch,
    alpha_signed_object_sign, alpha_signed_object_verify, AlphaByteBuf, AlphaChunkRefHandle,
    AlphaEpochHandle, AlphaIdentityHandle, AlphaStatus,
};
use alpha_format::{
    Blob, Object, ObjectSchema, PrincipalKeys, RaftLogPos, RefClass, RefLogEntry, RefUpdate,
    SequencedRefLogEntry, SignedObject, Snapshot, Tree, TreeEntry, TreeEntryKind,
};
use alpha_mls::spike::{encode_transcript, produce_transcript, run_spike};

struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl Rng for DeterministicRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *b = (self.state & 0xFF) as u8;
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(out, "{b:02X}");
    }
    out
}

unsafe fn take_buf(buf: &mut AlphaByteBuf) -> Vec<u8> {
    let v = if buf.ptr.is_null() || buf.len == 0 {
        Vec::new()
    } else {
        // SAFETY: `buf.ptr` points to `buf.len` initialized bytes from `alpha-ffi`.
        unsafe { slice::from_raw_parts(buf.ptr, buf.len) }.to_vec()
    };
    // SAFETY: `buf` is freed once here.
    unsafe { alpha_free(buf) };
    v
}

unsafe fn ffi_last_err() -> String {
    // SAFETY: `alpha_last_error_code` always returns a valid static CStr pointer.
    unsafe { CStr::from_ptr(alpha_last_error_code()) }
        .to_string_lossy()
        .into_owned()
}

fn check_canary_detector_catches_raw_and_hex_leaks() {
    let secret = [
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44,
    ];
    let filename = b"canary_secret_path_p0_9.rs";
    let branch = b"canary-private-branch-p0-9";
    let commit_msg = b"CANARY_COMMIT_MESSAGE_P0_9_DO_NOT_LOG";
    let content = b"CANARY_PLAINTEXT_SOURCE_LINE_P0_9_SECRET";

    let mut guard = CanaryGuard::new();
    guard.register(CanaryCategory::SecretKey, "test_secret", &secret);
    guard.register(CanaryCategory::Filename, "test_file", filename);
    guard.register(CanaryCategory::BranchName, "test_branch", branch);
    guard.register(CanaryCategory::CommitMessage, "test_commit", commit_msg);
    guard.register(CanaryCategory::PlaintextContent, "test_content", content);

    // Clean buffer passes.
    guard
        .verify_sink_clean("clean_log", b"ALPHA-E-FORMAT-001: malformed CBOR")
        .expect("clean buffer must pass");

    // Raw binary leak is caught and does NOT echo the secret in its Display string.
    let mut raw_leak_buf = b"prefix ".to_vec();
    raw_leak_buf.extend_from_slice(&secret);
    let leak = guard
        .verify_sink_clean("raw_log", &raw_leak_buf)
        .expect_err("raw secret leak must fail");
    assert_eq!(leak.category, CanaryCategory::SecretKey);
    let leak_msg = leak.to_string();
    assert!(!leak_msg.contains(&hex_lower(&secret)));
    assert!(!leak_msg.contains(&hex_upper(&secret)));

    // Lowercase and uppercase hex leaks are caught.
    let lower_buf = format!("key_dump={} done", hex_lower(&secret));
    let leak_lo = guard
        .verify_sink_clean("hex_lo_log", lower_buf.as_bytes())
        .expect_err("lowercase hex leak must fail");
    assert_eq!(leak_lo.category, CanaryCategory::SecretKey);

    let upper_buf = format!("key_dump={} done", hex_upper(&secret));
    let leak_hi = guard
        .verify_sink_clean("hex_hi_log", upper_buf.as_bytes())
        .expect_err("uppercase hex leak must fail");
    assert_eq!(leak_hi.category, CanaryCategory::SecretKey);

    // UTF-8 filename, branch name, commit message, and plaintext leaks are caught.
    for (cat, sample) in [
        (CanaryCategory::Filename, filename.as_slice()),
        (CanaryCategory::BranchName, branch.as_slice()),
        (CanaryCategory::CommitMessage, commit_msg.as_slice()),
        (CanaryCategory::PlaintextContent, content.as_slice()),
    ] {
        let mut buf = b"trace: ".to_vec();
        buf.extend_from_slice(sample);
        let det = guard
            .verify_sink_clean("text_sink", &buf)
            .expect_err("planted canary must fail");
        assert_eq!(det.category, cat);
    }
}

fn check_end_to_end_phase0_pipeline_and_log_scrub() {
    let mut guard = CanaryGuard::new();
    let mut captured_logs: Vec<u8> = Vec::new();
    let mut untrusted_storage: Vec<(String, Vec<u8>)> = Vec::new();

    // Distinct high-signal canaries covering every privacy-protected category in CLAUDE.md.
    let canary_passphrase = b"CANARY_PASSPHRASE_P0_9_MASTER_CREDENTIAL";
    let canary_filename = "canary_proprietary_kernel_p0_9.rs";
    let canary_branch = "canary/stealth-roadmap-p0-9";
    let canary_commit_msg = "CANARY_COMMIT_P0_9_ACQUISITION_LAUNCH";
    let canary_content_marker = b"CANARY_CONTENT_BLOCK_P0_9_CONFIDENTIAL_ALGORITHM";

    guard.register(CanaryCategory::SecretKey, "passphrase", canary_passphrase);
    guard.register(
        CanaryCategory::Filename,
        "tree_entry_name",
        canary_filename.as_bytes(),
    );
    guard.register(
        CanaryCategory::BranchName,
        "ref_branch_name",
        canary_branch.as_bytes(),
    );
    guard.register(
        CanaryCategory::CommitMessage,
        "snapshot_message",
        canary_commit_msg.as_bytes(),
    );
    guard.register(
        CanaryCategory::PlaintextContent,
        "file_content_marker",
        canary_content_marker,
    );

    let project_id = [0xA1u8; 16];
    let salt = [0x6Bu8; 16];
    let mut rng = DeterministicRng::new(0xC0FF_EE00_2026_1216);

    // -------------------------------------------------------------------------
    // Stage 1: `alpha-mls` live group epoch lifecycle & transcript production
    // -------------------------------------------------------------------------
    let spike = run_spike().expect("MLS live group lifecycle");
    assert_eq!(spike.epochs.len(), 4);
    assert!(spike.removed_member_locked_out);
    for rec in &spike.epochs {
        for (_, exported) in &rec.exports {
            guard.register(CanaryCategory::SecretKey, "mls_exporter_secret", exported);
        }
    }

    let transcript = produce_transcript().expect("produce MLS transcript");
    for exp in &transcript.expected_exports {
        guard.register(CanaryCategory::SecretKey, "mls_transcript_export", exp);
    }
    let transcript_bytes = encode_transcript(&transcript);
    let active_epoch_num = 3u64;
    let epoch_secret = EpochSecret::from_bytes(transcript.expected_exports[2]);
    captured_logs.extend_from_slice(format!("epoch_secret={epoch_secret:?}\n").as_bytes());

    // -------------------------------------------------------------------------
    // Stage 2: `alpha-crypto` key derivation, Debug redaction & domain signing
    // -------------------------------------------------------------------------
    let epoch_keys =
        derive_epoch_keys(SUITE_ID_V1, &epoch_secret, &project_id).expect("derive epoch keys");
    guard.register(
        CanaryCategory::SecretKey,
        "metadata_key",
        epoch_keys.metadata_key.expose_secret(),
    );
    guard.register(
        CanaryCategory::SecretKey,
        "dedup_secret",
        epoch_keys.dedup_secret.expose_secret(),
    );
    guard.register(
        CanaryCategory::SecretKey,
        "blind_id_key",
        epoch_keys.blind_id_key.expose_secret(),
    );
    captured_logs.extend_from_slice(format!("epoch_keys={epoch_keys:?}\n").as_bytes());

    let pw_wrapped = Plaintext::new(canary_passphrase.to_vec());
    captured_logs.extend_from_slice(format!("pw={pw_wrapped:?}\n").as_bytes());
    let derived_sk = argon2id_derive_key(
        SUITE_ID_V1,
        &pw_wrapped,
        &salt,
        Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        },
    )
    .expect("argon2id");
    guard.register(
        CanaryCategory::SecretKey,
        "argon2_derived_sk",
        derived_sk.expose_secret(),
    );

    let (author_sign_sk, author_sign_pk) = ed25519_generate(&mut rng);
    let (author_dev_sk, author_dev_pk) = ed25519_generate(&mut rng);
    let (authority_sk, _authority_pk) = ed25519_generate(&mut rng);
    guard.register(
        CanaryCategory::SecretKey,
        "author_sign_sk",
        author_sign_sk.expose_secret(),
    );
    guard.register(
        CanaryCategory::SecretKey,
        "author_dev_sk",
        author_dev_sk.expose_secret(),
    );
    guard.register(
        CanaryCategory::SecretKey,
        "authority_sk",
        authority_sk.expose_secret(),
    );

    let id_bundle = IdentityKeys {
        signing_secret: author_sign_sk.duplicate(),
        signing_public: author_sign_pk,
        agreement_secret: author_dev_sk.duplicate(),
        agreement_public: author_dev_pk,
    };
    captured_logs.extend_from_slice(format!("identity_bundle={id_bundle:?}\n").as_bytes());

    let sig = ed25519_sign_domain(
        SUITE_ID_V1,
        domains::SIG_AUTH,
        &author_sign_sk,
        b"challenge",
    )
    .expect("domain sign");
    ed25519_verify_domain_strict(
        SUITE_ID_V1,
        domains::SIG_AUTH,
        &author_sign_pk,
        b"challenge",
        &sig,
    )
    .expect("domain verify");

    // -------------------------------------------------------------------------
    // Stage 3: `alpha-chunker` FastCDC multi-chunk split + `ALP1` seal/open
    // -------------------------------------------------------------------------
    let mut source_file = vec![0u8; 1088 * 1024];
    rng.fill(&mut source_file);
    // Stamp canary content markers throughout the stream so every FastCDC chunk contains it.
    for offset in (0..source_file.len() - canary_content_marker.len()).step_by(16 * 1024) {
        source_file[offset..offset + canary_content_marker.len()]
            .copy_from_slice(canary_content_marker);
    }

    let cdc = FastCdc::new();
    let ranges = cdc.chunk_ranges(&source_file);
    assert!(ranges.len() >= 2, "expected multiple FastCDC chunks");

    let mut chunk_refs = Vec::with_capacity(ranges.len());
    let mut stored_chunks = Vec::with_capacity(ranges.len());
    for (idx, range) in ranges.iter().enumerate() {
        let slice = &source_file[range.clone()];
        let sealed = seal_chunk(
            &epoch_keys.dedup_secret,
            &epoch_keys.blind_id_key,
            slice,
            false,
        )
        .expect("seal chunk");

        guard.register(
            CanaryCategory::SecretKey,
            "chunk_content_key",
            &sealed.chunk_ref.content_key,
        );
        captured_logs
            .extend_from_slice(format!("chunk_ref[{idx}]={:?}\n", sealed.chunk_ref).as_bytes());

        verify_chunk_id(&epoch_keys.blind_id_key, &sealed.chunk_ref, &sealed.stored)
            .expect("verify chunk id");

        // Route public IDs and ALP1 ciphertext through the typed redacted sinks.
        let pub_id = PublicId::from(sealed.chunk_ref.chunk_id);
        let ct_bytes = CiphertextBytes::new(sealed.stored.clone());
        let logged_id_len = emit_log(&pub_id);
        let logged_ct_len = emit_log(&ct_bytes);
        let metric_val = emit_telemetry(&(sealed.stored.len() as u64));
        assert_eq!(logged_id_len, 32);
        assert_eq!(logged_ct_len, sealed.stored.len());
        assert_eq!(metric_val, sealed.stored.len() as u64);

        assert_eq!(write_untrusted_storage(&pub_id), 32);
        assert_eq!(write_untrusted_storage(&ct_bytes), sealed.stored.len());
        untrusted_storage.push((format!("chunk_id_{idx}"), pub_id.as_ref().to_vec()));
        untrusted_storage.push((format!("alp1_chunk_{idx}"), ct_bytes.into_vec()));

        chunk_refs.push(sealed.chunk_ref);
        stored_chunks.push(sealed.stored);
    }

    let mut reassembled = Vec::with_capacity(source_file.len());
    for (cr, st) in chunk_refs.iter().zip(stored_chunks.iter()) {
        let pt = open_chunk(cr, st).expect("open chunk");
        captured_logs.extend_from_slice(format!("opened_pt={pt:?}\n").as_bytes());
        reassembled.extend_from_slice(pt.expose_plaintext());
    }
    assert_eq!(reassembled, source_file);

    // -------------------------------------------------------------------------
    // Stage 4: `alpha-format` canonical CBOR, `SignedObject` & encrypted storage
    // -------------------------------------------------------------------------
    let blob = Blob {
        chunk_refs,
        total_size: source_file.len() as u64,
        media_hint: Some("text/x-rust".into()),
    };
    let blob_cbor = blob.encode_canonical_body().expect("encode blob");
    let blob_id = blob.object_id().expect("blob id");

    let tree = Tree {
        entries: vec![TreeEntry {
            name: canary_filename.into(),
            mode: 0,
            entry_kind: TreeEntryKind::Blob,
            object_id: blob_id,
        }],
    };
    let tree_cbor = tree.encode_canonical_body().expect("encode tree");
    assert_eq!(
        Object::decode_canonical_body(&tree_cbor).expect("decode tree"),
        Object::Tree(tree.clone())
    );
    let tree_id = tree.object_id().expect("tree id");

    let author_principal = PrincipalKeys {
        identity_pubkey: author_sign_pk,
        device_pubkey: author_dev_pk,
    };
    let snapshot = Snapshot {
        tree_id,
        parents: Vec::new(),
        author: author_principal,
        committer: author_principal,
        timestamp: 1_765_880_100_000,
        message: canary_commit_msg.into(),
        cr_id: None,
    };
    let signed_snapshot =
        SignedObject::sign(SUITE_ID_V1, &author_sign_sk, snapshot).expect("sign snapshot");
    let signed_snapshot_cbor = signed_snapshot.encode().expect("encode signed snapshot");
    let verified_snapshot =
        SignedObject::<Snapshot>::decode_and_verify(&signed_snapshot_cbor).expect("verify snap");
    let snapshot_id = verified_snapshot.object_id().expect("snapshot id");

    // Seal metadata (Blob, Tree w/ canary filename, SignedObject<Snapshot> w/ canary commit,
    // and branch RefMeta w/ canary branch name) under `EpochKeys.metadata_key` for storage nodes.
    for (label, aad, pt_bytes) in [
        (
            "encrypted_blob_obj",
            b"alpha/v1/meta/blob".as_slice(),
            blob_cbor.as_slice(),
        ),
        (
            "encrypted_tree_obj",
            b"alpha/v1/meta/tree".as_slice(),
            tree_cbor.as_slice(),
        ),
        (
            "encrypted_snapshot_obj",
            b"alpha/v1/meta/snapshot".as_slice(),
            signed_snapshot_cbor.as_slice(),
        ),
        (
            "encrypted_ref_meta",
            b"alpha/v1/meta/ref".as_slice(),
            canary_branch.as_bytes(),
        ),
    ] {
        let nonce = random_nonce(&mut rng);
        let wrapped_pt = Plaintext::new(pt_bytes.to_vec());
        let ct = aead_encrypt(
            SUITE_ID_V1,
            epoch_keys.metadata_key.expose_secret(),
            &nonce,
            aad,
            &wrapped_pt,
        )
        .expect("encrypt metadata");
        let decrypted = aead_decrypt(
            SUITE_ID_V1,
            epoch_keys.metadata_key.expose_secret(),
            &nonce,
            aad,
            &ct,
        )
        .expect("decrypt metadata");
        assert_eq!(decrypted.expose_plaintext().as_slice(), pt_bytes);

        let storage_ct = CiphertextBytes::new(ct);
        assert_eq!(
            write_untrusted_storage(&storage_ct),
            storage_ct.as_slice().len()
        );
        untrusted_storage.push((label.into(), storage_ct.into_vec()));
    }

    // Sequenced RefLogEntry (`RefUpdate` carries random 16-byte `ref_id`, never branch name!).
    let reflog = RefLogEntry {
        project_id,
        seq: 1,
        prev_hash: [0u8; 32],
        updates: vec![RefUpdate {
            ref_id: [0x99u8; 16],
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(snapshot_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: 1_765_880_100_500,
        manifest_chunk_ids: vec![[0x44u8; 32]],
        manifest_ptr_ct: untrusted_storage.last().expect("ct").1.clone(),
        replica_receipts_digest: [0x55u8; 32],
        epoch: active_epoch_num,
        ancestry_attestation: None,
    };
    let author_signed_reflog =
        SignedObject::sign(SUITE_ID_V1, &author_sign_sk, reflog).expect("sign reflog");
    let mut sequenced =
        SequencedRefLogEntry::new(author_signed_reflog, Some(RaftLogPos { term: 1, index: 1 }));
    sequenced
        .add_authority_sig(&authority_sk)
        .expect("authority countersign");
    let sequenced_cbor = sequenced.encode().expect("encode sequenced reflog");
    let decoded_seq =
        SequencedRefLogEntry::decode_and_verify(&sequenced_cbor).expect("verify sequenced");
    assert_eq!(
        decoded_seq.object_id().expect("seq id"),
        sequenced.object_id().expect("id")
    );
    // SequencedRefLogEntry carries only random ref_id + ciphertext pointers, safe for untrusted storage.
    untrusted_storage.push(("sequenced_reflog".into(), sequenced_cbor));

    // -------------------------------------------------------------------------
    // Stage 5: `alpha-ffi` C ABI & WASM boundary round-trip + error scrubbing
    // -------------------------------------------------------------------------
    let mut ffi_id: *mut AlphaIdentityHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_identity_from_passphrase(
                canary_passphrase.as_ptr(),
                canary_passphrase.len(),
                salt.as_ptr(),
                salt.len(),
                4096,
                1,
                1,
                &mut ffi_id,
            )
        },
        AlphaStatus::Ok
    );
    // SAFETY: `ffi_id` is live.
    captured_logs.extend_from_slice(format!("ffi_id={:?}\n", unsafe { &*ffi_id }).as_bytes());

    let mut ffi_epoch: *mut AlphaEpochHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_mls_replay_epoch(
                transcript_bytes.as_ptr(),
                transcript_bytes.len(),
                2,
                project_id.as_ptr(),
                &mut ffi_epoch,
            )
        },
        AlphaStatus::Ok
    );
    // SAFETY: `ffi_epoch` is live.
    captured_logs.extend_from_slice(format!("ffi_epoch={:?}\n", unsafe { &*ffi_epoch }).as_bytes());

    let w_id =
        wasm_identity_from_passphrase(canary_passphrase, &salt, 4096, 1, 1).expect("wasm identity");
    let w_epoch =
        wasm_mls_replay_epoch(&transcript_bytes, 2, &project_id).expect("wasm mls replay");
    captured_logs.extend_from_slice(format!("w_id={w_id:?} w_epoch={w_epoch:?}\n").as_bytes());

    let mut c_len_buf = AlphaByteBuf::empty();
    assert_eq!(
        unsafe { alpha_cdc_chunk_lengths(source_file.as_ptr(), source_file.len(), &mut c_len_buf) },
        AlphaStatus::Ok
    );
    let c_len_raw = unsafe { take_buf(&mut c_len_buf) };
    let w_lengths = wasm_cdc_chunk_lengths(&source_file);
    assert_eq!(c_len_raw.len(), w_lengths.len() * 4);

    // Seal, verify, and open the first FastCDC chunk across both C ABI and WASM.
    let first_chunk = &source_file[ranges[0].clone()];
    let mut ffi_stored_buf = AlphaByteBuf::empty();
    let mut ffi_chunk_id = [0u8; 32];
    let mut ffi_ref: *mut AlphaChunkRefHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_chunk_seal(
                ffi_epoch,
                first_chunk.as_ptr(),
                first_chunk.len(),
                false,
                &mut ffi_stored_buf,
                ffi_chunk_id.as_mut_ptr(),
                &mut ffi_ref,
            )
        },
        AlphaStatus::Ok
    );
    // SAFETY: `ffi_ref` is live.
    captured_logs.extend_from_slice(format!("ffi_ref={:?}\n", unsafe { &*ffi_ref }).as_bytes());
    let ffi_stored = unsafe { take_buf(&mut ffi_stored_buf) };
    untrusted_storage.push(("ffi_alp1_chunk_0".into(), ffi_stored.clone()));

    let w_sealed = wasm_chunk_seal(&w_epoch, first_chunk, false).expect("wasm seal");
    captured_logs.extend_from_slice(format!("w_ref={:?}\n", w_sealed.chunk_ref).as_bytes());
    assert_eq!(ffi_stored, w_sealed.stored);
    assert_eq!(ffi_chunk_id, w_sealed.chunk_id);
    assert_eq!(ffi_stored, stored_chunks[0]);

    assert_eq!(
        unsafe {
            alpha_chunk_verify(
                ffi_epoch,
                ffi_chunk_id.as_ptr(),
                ffi_stored.as_ptr(),
                ffi_stored.len(),
            )
        },
        AlphaStatus::Ok
    );
    wasm_chunk_verify(&w_epoch, &w_sealed.chunk_id, &w_sealed.stored).expect("wasm verify chunk");

    let mut ffi_pt_buf = AlphaByteBuf::empty();
    assert_eq!(
        unsafe {
            alpha_chunk_open(
                ffi_ref,
                ffi_stored.as_ptr(),
                ffi_stored.len(),
                &mut ffi_pt_buf,
            )
        },
        AlphaStatus::Ok
    );
    let ffi_opened = unsafe { take_buf(&mut ffi_pt_buf) };
    let w_opened = wasm_chunk_open(&w_sealed.chunk_ref, &w_sealed.stored).expect("wasm open");
    assert_eq!(ffi_opened, first_chunk);
    assert_eq!(w_opened, first_chunk);

    // Sign and verify Snapshot across C ABI and WASM using opaque identity handles.
    let (w_sign_pk, w_agree_pk) = wasm_identity_public_keys(&w_id).expect("wasm pks");
    let ffi_principal = PrincipalKeys {
        identity_pubkey: w_sign_pk,
        device_pubkey: w_agree_pk,
    };
    let ffi_snap = Snapshot {
        tree_id,
        parents: vec![snapshot_id],
        author: ffi_principal,
        committer: ffi_principal,
        timestamp: 1_765_880_200_000,
        message: canary_commit_msg.into(),
        cr_id: None,
    };
    let ffi_snap_body = ffi_snap.encode_canonical_body().expect("encode ffi snap");

    let mut ffi_signed_buf = AlphaByteBuf::empty();
    let mut ffi_snap_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_signed_object_sign(
                ffi_id,
                domains::SIG_SNAPSHOT.as_ptr(),
                domains::SIG_SNAPSHOT.len(),
                ffi_snap_body.as_ptr(),
                ffi_snap_body.len(),
                &mut ffi_signed_buf,
                ffi_snap_id.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let ffi_signed_cbor = unsafe { take_buf(&mut ffi_signed_buf) };
    let w_signed = wasm_signed_object_sign(&w_id, domains::SIG_SNAPSHOT, &ffi_snap_body)
        .expect("wasm sign snap");
    assert_eq!(ffi_signed_cbor, w_signed.signed_cbor);
    assert_eq!(ffi_snap_id, w_signed.object_id);

    let mut ver_pk = [0u8; 32];
    let mut ver_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_signed_object_verify(
                domains::SIG_SNAPSHOT.as_ptr(),
                domains::SIG_SNAPSHOT.len(),
                ffi_signed_cbor.as_ptr(),
                ffi_signed_cbor.len(),
                ver_pk.as_mut_ptr(),
                ver_id.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let w_ver = wasm_signed_object_verify(domains::SIG_SNAPSHOT, &w_signed.signed_cbor)
        .expect("wasm verify snap");
    assert_eq!(ver_pk, w_sign_pk);
    assert_eq!(ver_id, ffi_snap_id);
    assert_eq!(w_ver.signer_public_key, w_sign_pk);

    // Deliberately trigger error paths with canary-laden inputs and log every error message!
    let mut malformed_canary_cbor = vec![0xffu8];
    malformed_canary_cbor.extend_from_slice(canary_content_marker);
    malformed_canary_cbor.extend_from_slice(canary_filename.as_bytes());
    malformed_canary_cbor.extend_from_slice(canary_branch.as_bytes());
    malformed_canary_cbor.extend_from_slice(canary_commit_msg.as_bytes());
    assert_eq!(
        unsafe {
            alpha_cbor_validate_canonical(
                malformed_canary_cbor.as_ptr(),
                malformed_canary_cbor.len(),
            )
        },
        AlphaStatus::FormatError
    );
    captured_logs.extend_from_slice(unsafe { ffi_last_err() }.as_bytes());
    captured_logs.push(b'\n');
    let w_cbor_err = wasm_cbor_validate_canonical(&malformed_canary_cbor)
        .expect_err("malformed canary cbor must fail");
    captured_logs.extend_from_slice(format!("{w_cbor_err}\n{w_cbor_err:?}\n").as_bytes());

    let mut tampered_signed = ffi_signed_cbor;
    let last = tampered_signed.len() - 1;
    tampered_signed[last] ^= 0x01;
    let w_sig_err = wasm_signed_object_verify(domains::SIG_SNAPSHOT, &tampered_signed)
        .expect_err("tampered signed snapshot must fail");
    captured_logs.extend_from_slice(format!("{w_sig_err}\n{w_sig_err:?}\n").as_bytes());

    unsafe {
        alpha_chunk_ref_free(ffi_ref);
        alpha_epoch_free(ffi_epoch);
        alpha_identity_free(ffi_id);
    }
    wasm_chunk_ref_free(w_sealed.chunk_ref).expect("free wasm ref");
    wasm_epoch_free(w_epoch).expect("free wasm epoch");
    wasm_identity_free(w_id).expect("free wasm identity");

    // -------------------------------------------------------------------------
    // Stage 6: Canary Scrub Verification across all logs and untrusted storage
    // -------------------------------------------------------------------------
    guard
        .verify_sink_clean("captured_logs_and_errors", &captured_logs)
        .expect("logs/errors/debug outputs must contain zero canary bytes");

    for (object_label, bytes) in &untrusted_storage {
        guard
            .verify_sink_clean(object_label, bytes)
            .expect("untrusted storage artifact must contain zero canary bytes");
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn canary_detector_catches_raw_and_hex_leaks_native() {
        check_canary_detector_catches_raw_and_hex_leaks();
    }

    #[test]
    fn end_to_end_phase0_pipeline_and_log_scrub_native() {
        check_end_to_end_phase0_pipeline_and_log_scrub();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn canary_detector_catches_raw_and_hex_leaks_wasm32() {
        check_canary_detector_catches_raw_and_hex_leaks();
    }

    #[wasm_bindgen_test]
    fn end_to_end_phase0_pipeline_and_log_scrub_wasm32() {
        check_end_to_end_phase0_pipeline_and_log_scrub();
    }
}
