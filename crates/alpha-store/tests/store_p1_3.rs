//! P1-3 integration tests: `alpha-store` `.alpha/` crash-safe encrypted store,
//! Argon2id `KeyStore`, `.alphabundle` offline export/import, and `ADR-0004`
//! single-copy amber durability state.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use alpha_crypto::{
    ed25519_generate, x25519_generate, Argon2idParams, Clock, EpochSecret, IdentityKeys, Rng,
    SUITE_ID_V1,
};
use alpha_format::{PrincipalKeys, RefClass, RefLogEntry, RefUpdate, SignedObject};
use alpha_refs::{create_named_ref, resolve_ref_by_name, KeyStore, RefLogStateMachine, RefStore};
use alpha_store::{
    DurabilityState, DurabilityStatus, LocalRepo, StoreError, UnlockedKeyStore,
    EXIT_CODE_SINGLE_COPY_AMBER, REPO_FORMAT_V1, SINGLE_COPY_AMBER_LABEL,
};
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, create_snapshot, write_blob, AlphaIgnore,
    CheckedOutEntry, ObjectStore, WorkspaceEntry,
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

fn fast_argon() -> Argon2idParams {
    Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn collect_all_files(dir: &Path, out: &mut Vec<Vec<u8>>) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_all_files(&path, out);
        } else {
            out.push(fs::read(&path).expect("read file"));
        }
    }
}

#[test]
fn durability_state_transitions_adr_0004() {
    // 1. Fresh solo laptop where owner accepted single-copy risk -> Amber (exit 9), never Red.
    let mut status = DurabilityStatus::new_local(2, true);
    assert_eq!(status.state(), DurabilityState::SingleCopyAmber);
    assert_eq!(status.state().label(), SINGLE_COPY_AMBER_LABEL);
    assert_eq!(status.state().cli_exit_code(), EXIT_CODE_SINGLE_COPY_AMBER);

    // 2. Owner did NOT accept single-copy risk -> Red.
    let unaccepted = DurabilityStatus::new_local(2, false);
    assert_eq!(unaccepted.state(), DurabilityState::UnderReplicatedRed);

    // 3. Once project reaches `R_min = 2` -> Healthy; subsequent drop below `R_min` -> Red!
    status.set_eligible_replicas(2);
    assert_eq!(status.state(), DurabilityState::Healthy);
    assert_eq!(status.state().cli_exit_code(), 0);

    status.set_eligible_replicas(1);
    assert_eq!(status.state(), DurabilityState::UnderReplicatedRed);
}

#[test]
fn argon2id_sealed_keystore_roundtrip_and_wrong_passphrase_rejection() {
    let mut rng = XorRng(0x9988_7766_5544_3322);
    let (sign_sk, sign_pk) = ed25519_generate(&mut rng);
    let (agree_sk, agree_pk) = x25519_generate(&mut rng);
    let e0 = EpochSecret::from_rng(&mut rng);
    let e1 = EpochSecret::from_rng(&mut rng);

    let mut ks = UnlockedKeyStore::new();
    ks.put_identity_keys(IdentityKeys {
        signing_secret: sign_sk.duplicate(),
        signing_public: sign_pk,
        agreement_secret: agree_sk.duplicate(),
        agreement_public: agree_pk,
    })
    .expect("put id");
    ks.put_epoch_secret(0, e0.duplicate()).expect("put e0");
    ks.put_epoch_secret(1, e1.duplicate()).expect("put e1");

    let passphrase = b"keystore-secret-passphrase-p1-3";
    let sealed = ks
        .seal_to_bytes(&mut rng, passphrase, fast_argon())
        .expect("seal keystore");

    assert!(!contains_subslice(&sealed, passphrase));
    assert!(!contains_subslice(&sealed, sign_sk.expose_secret()));
    assert!(!contains_subslice(&sealed, e0.expose_secret()));
    assert!(!contains_subslice(&sealed, e1.expose_secret()));

    let bad = UnlockedKeyStore::open_from_bytes(b"wrong-passphrase", &sealed);
    assert!(matches!(bad, Err(StoreError::KeyStoreAuthFailed)));
    let err = bad.err().expect("err");
    assert!(err
        .to_string()
        .starts_with(&format!("ALPHA-E-STORE-{:03}", err.code())));

    let reopened = UnlockedKeyStore::open_from_bytes(passphrase, &sealed).expect("reopen keystore");
    assert_eq!(reopened.current_epoch().expect("epoch"), 1);
    assert_eq!(reopened.get_epoch_secret(0).expect("e0"), e0);
    assert_eq!(reopened.get_epoch_secret(1).expect("e1"), e1);
    let id = reopened.get_identity_keys().expect("id");
    assert_eq!(id.signing_secret, sign_sk);
    assert_eq!(id.agreement_secret, agree_sk);
}

#[test]
fn local_repo_encryption_at_rest_crash_residue_gc_and_alphabundle_roundtrip() {
    let mut rng = XorRng(0xF00D_CAFE_1234_5678);
    let src_dir = tempfile::tempdir().expect("src tempdir");
    let dst_dir = tempfile::tempdir().expect("dst tempdir");
    let passphrase = b"local-repo-passphrase-p1-3";
    let clock = FixedClock(1_765_950_000_000);

    // 1. Require explicit single-copy risk acceptance when `r_min > 1`.
    assert_eq!(
        LocalRepo::init(src_dir.path(), &mut rng, passphrase, fast_argon(), 2, false).err(),
        Some(StoreError::SingleCopyRiskNotAccepted)
    );

    let mut repo = LocalRepo::init(src_dir.path(), &mut rng, passphrase, fast_argon(), 2, true)
        .expect("init repo");
    assert_eq!(repo.durability().state(), DurabilityState::SingleCopyAmber);

    // `.alpha/format` contains `1.0`.
    let fmt_file = fs::read_to_string(repo.alpha_dir().join("format")).expect("read format");
    assert_eq!(fmt_file.trim(), REPO_FORMAT_V1);

    // Double init rejected.
    assert_eq!(
        LocalRepo::init(src_dir.path(), &mut rng, passphrase, fast_argon(), 2, true).err(),
        Some(StoreError::RepoAlreadyExists)
    );

    // Write canary-laden commit + branch + orphan blob into `.alpha/`.
    let secret_filename = "proprietary_core_p1_3.rs";
    let secret_content = b"SECRET_SOURCE_CONTENT_P1_3_NEVER_ON_DISK_IN_CLEARTEXT";
    let secret_commit = "SECRET_COMMIT_MESSAGE_P1_3";
    let secret_branch = "feature/secret-branch-p1-3";

    let epoch_keys = repo.active_epoch_keys().expect("active epoch keys");
    let id_keys = repo.keystore().get_identity_keys().expect("identity keys");
    let principal = PrincipalKeys {
        identity_pubkey: id_keys.signing_public,
        device_pubkey: id_keys.agreement_public,
    };

    let mut ws = BTreeMap::new();
    ws.insert(
        secret_filename.into(),
        WorkspaceEntry::File {
            data: secret_content.to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let tree_id = build_tree_from_workspace(&mut repo, &epoch_keys, &AlphaIgnore::default(), &ws)
        .expect("build tree");
    let (snap_id, _) = create_snapshot(
        &mut repo,
        &clock,
        &id_keys.signing_secret,
        principal,
        principal,
        tree_id,
        vec![],
        secret_commit.into(),
        None,
    )
    .expect("create snapshot");
    repo.pin_root(snap_id).expect("pin snap");

    // Unpinned orphan blob to verify on-disk `sweep_unpinned`.
    let orphan_id =
        write_blob(&mut repo, &epoch_keys, b"orphan-unpinned-payload", None).expect("orphan");
    assert!(repo.has_object(&orphan_id).expect("has orphan"));

    let project_id = *repo.project_id();
    let ref_meta = create_named_ref(
        &mut rng,
        &mut repo,
        &epoch_keys.metadata_key,
        &project_id,
        secret_branch,
        RefClass::Main,
        clock.now_ms(),
    )
    .expect("create branch");

    let reflog_entry = RefLogEntry {
        project_id,
        seq: 1,
        prev_hash: [0u8; 32],
        updates: vec![RefUpdate {
            ref_id: ref_meta.ref_id,
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(snap_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: clock.now_ms(),
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch: 0,
        ancestry_attestation: None,
    };
    let signed_reflog =
        SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, reflog_entry).expect("sign log");
    repo.append_reflog_bytes(1, &signed_reflog.encode().expect("enc log"))
        .expect("append reflog");

    // Simulate interrupted crash temp file inside `.alpha/.tmp/`.
    let tmp_dir = repo.alpha_dir().join(".tmp");
    fs::create_dir_all(&tmp_dir).expect("mkdir .tmp");
    fs::write(tmp_dir.join("crashed_partial.tmp"), b"half-written-bytes").expect("write crash tmp");

    //Sweep unpinned orphan before inspecting disk & exporting bundle.
    let (swept_objs, _swept_chunks) = repo.sweep_unpinned().expect("sweep unpinned");
    assert_eq!(swept_objs, 1);
    assert!(!repo.has_object(&orphan_id).expect("orphan removed"));

    // Export `.alphabundle` and drop `repo` to verify cold reopen from disk.
    let bundle = repo.export_bundle(&mut rng).expect("export bundle");
    let exported_e0 = repo.keystore().get_epoch_secret(0).expect("e0");
    drop(repo);

    // Remove simulated crash file before disk scan, or verify reopen cleans `.tmp`!
    assert_eq!(
        LocalRepo::open(src_dir.path(), &mut rng, b"wrong-pass").err(),
        Some(StoreError::KeyStoreAuthFailed)
    );
    let reopened =
        LocalRepo::open(src_dir.path(), &mut rng, passphrase).expect("reopen local repo");

    // Scan EVERY file under `.alpha/` AND the `.alphabundle`: zero cleartext secrets/names/content!
    let mut disk_blobs = Vec::new();
    collect_all_files(&reopened.alpha_dir(), &mut disk_blobs);
    disk_blobs.push(bundle.clone());
    for raw in &disk_blobs {
        assert!(!contains_subslice(raw, passphrase));
        assert!(!contains_subslice(raw, secret_filename.as_bytes()));
        assert!(!contains_subslice(raw, secret_content));
        assert!(!contains_subslice(raw, secret_commit.as_bytes()));
        assert!(!contains_subslice(raw, secret_branch.as_bytes()));
        assert!(!contains_subslice(
            raw,
            id_keys.signing_secret.expose_secret()
        ));
    }

    // Reopened repo verifies ref-log chain, branch name, and checked-out plaintext!
    let sm = RefLogStateMachine::replay_signed_store(project_id, &reopened).expect("replay log");
    let resolved = resolve_ref_by_name(
        &reopened,
        &epoch_keys.metadata_key,
        &project_id,
        secret_branch,
    )
    .expect("resolve branch");
    assert_eq!(sm.head(&resolved.ref_id), Some((RefClass::Main, snap_id)));
    let checked = checkout_snapshot(&reopened, &snap_id).expect("checkout reopened");
    match &checked[secret_filename] {
        CheckedOutEntry::File { data, .. } => assert_eq!(data.expose_plaintext(), secret_content),
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }

    // Tampered `.alphabundle` must be rejected with `InvalidBundle`.
    let mut tampered_bundle = bundle.clone();
    let tail = tampered_bundle.len() - 1;
    tampered_bundle[tail] ^= 0x01;
    assert_eq!(
        LocalRepo::import_bundle_into(
            dst_dir.path(),
            &mut rng,
            b"dest-passphrase",
            fast_argon(),
            exported_e0.duplicate(),
            id_keys.duplicate(),
            &tampered_bundle,
        )
        .err(),
        Some(StoreError::InvalidBundle)
    );

    // Valid `.alphabundle` imports into a fresh directory and checks out identically!
    let imported = LocalRepo::import_bundle_into(
        dst_dir.path(),
        &mut rng,
        b"dest-passphrase",
        fast_argon(),
        exported_e0,
        id_keys,
        &bundle,
    )
    .expect("import bundle");
    assert_eq!(imported.project_id(), &project_id);
    let imported_sm =
        RefLogStateMachine::replay_signed_store(project_id, &imported).expect("replay imported");
    assert_eq!(
        imported_sm.head(&resolved.ref_id),
        Some((RefClass::Main, snap_id))
    );
    let imported_checkout = checkout_snapshot(&imported, &snap_id).expect("checkout imported");
    match &imported_checkout[secret_filename] {
        CheckedOutEntry::File { data, .. } => assert_eq!(data.expose_plaintext(), secret_content),
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }
}

#[test]
fn epoch_rotation_invite_wrapping_and_legacy_policy_compat() {
    use alpha_crypto::{ed25519_sign_domain, SUITE_ID_V1};
    use alpha_format::{encode_canonical, CborValue};
    use alpha_store::policy::PolicyManifest;
    use alpha_store::UnlockedKeyStore;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut rng = XorRng(0xCAFE_BABE);
    let (owner_id, _) = alpha_crypto::generate_identity(&mut rng).expect("owner id");
    let (joiner_id, _) = alpha_crypto::generate_identity(&mut rng).expect("joiner id");

    let mut repo = LocalRepo::init_with_identity(dir.path(), &mut rng, &owner_id, 1, true)
        .expect("init with identity");
    assert_eq!(repo.current_epoch().expect("epoch"), 0);
    let ek0 = repo.epoch_keys(0).expect("ek0");

    // Rotate epoch 0 -> 1
    let new_ep = repo
        .rotate_epoch(&mut rng, Some(&owner_id), None)
        .expect("rotate");
    assert_eq!(new_ep, 1);
    drop(repo);

    // Reopen and verify both epoch 0 and epoch 1 exist
    let reopened = LocalRepo::open_with_identity(dir.path(), &mut rng, &owner_id).expect("reopen");
    assert_eq!(reopened.current_epoch().expect("epoch"), 1);
    let ek0_again = reopened.epoch_keys(0).expect("ek0 again");
    let ek1 = reopened.epoch_keys(1).expect("ek1");
    assert_eq!(
        ek0.dedup_secret.expose_secret(),
        ek0_again.dedup_secret.expose_secret()
    );
    assert_ne!(
        ek0.dedup_secret.expose_secret(),
        ek1.dedup_secret.expose_secret()
    );

    // Invite wrapping with include_history = false vs true, and AAD binding
    let aad = b"alpha-invite-aad-v1";
    let sealed_cur_only = reopened
        .keystore()
        .seal_epochs_for_invite(
            &mut rng,
            &joiner_id.signing_public,
            &joiner_id.agreement_public,
            aad,
            false,
        )
        .expect("seal cur only");
    assert!(
        UnlockedKeyStore::open_epochs_from_invite(&joiner_id, &sealed_cur_only, b"wrong-aad")
            .is_err()
    );
    assert!(UnlockedKeyStore::open_epochs_from_invite(&owner_id, &sealed_cur_only, aad).is_err());
    let cur_map = UnlockedKeyStore::open_epochs_from_invite(&joiner_id, &sealed_cur_only, aad)
        .expect("open cur");
    assert_eq!(cur_map.len(), 1);
    assert!(cur_map.contains_key(&1));

    let sealed_all = reopened
        .keystore()
        .seal_epochs_for_invite(
            &mut rng,
            &joiner_id.signing_public,
            &joiner_id.agreement_public,
            aad,
            true,
        )
        .expect("seal all");
    let all_map =
        UnlockedKeyStore::open_epochs_from_invite(&joiner_id, &sealed_all, aad).expect("open all");
    assert_eq!(all_map.len(), 2);
    assert!(all_map.contains_key(&0));
    assert!(all_map.contains_key(&1));

    // Legacy PolicyManifest CBOR (no key 5 prev_hash) must still decode and verify
    let owner_hex: String = owner_id
        .signing_public
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let legacy_body = encode_canonical(&CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Unsigned(1)),
        (
            CborValue::Unsigned(1),
            CborValue::Array(vec![CborValue::Map(vec![
                (CborValue::Unsigned(0), CborValue::Text(owner_hex.clone())),
                (CborValue::Unsigned(1), CborValue::Text("Owner".into())),
                (CborValue::Unsigned(2), CborValue::Unsigned(4)),
                (CborValue::Unsigned(3), CborValue::Array(vec![])),
                (
                    CborValue::Unsigned(4),
                    CborValue::Array(vec![CborValue::Text("*".into())]),
                ),
                (CborValue::Unsigned(5), CborValue::Text(owner_hex.clone())),
                (CborValue::Unsigned(6), CborValue::Unsigned(1000)),
            ])]),
        ),
        (CborValue::Unsigned(2), CborValue::Array(vec![])),
        (CborValue::Unsigned(3), CborValue::Array(vec![])),
        (CborValue::Unsigned(4), CborValue::Text(owner_hex)),
    ]))
    .expect("legacy body");
    let sig = ed25519_sign_domain(
        SUITE_ID_V1,
        "alpha/v1/policy-manifest",
        &owner_id.signing_secret,
        &legacy_body,
    )
    .expect("sign");
    let legacy_cbor = encode_canonical(&CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Bytes(legacy_body)),
        (CborValue::Unsigned(1), CborValue::Bytes(sig.to_vec())),
    ]))
    .expect("legacy cbor");
    let decoded_legacy =
        PolicyManifest::from_cbor_bytes(&legacy_cbor).expect("decode legacy policy");
    assert_eq!(decoded_legacy.version, 1);
    assert_eq!(decoded_legacy.prev_hash, [0u8; 32]);
}
