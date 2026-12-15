//! P0-5 Object Types, IDs, `SignedObject` & Schema Invariant tests
//! (`docs/protocols/format-v1.md` §3, §6).

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;

use alpha_crypto::{
    blake3_hash, domains, ed25519_public_key, ed25519_sign_domain, ed25519_verify_domain_strict,
    SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, Approval, AuditEntry, Blob, CborValue, ChangeRequest,
    CheckResult, CheckStatus, ChunkRef, Conflict, ConflictType, DeploymentRecord, FormatError,
    GuestGrant, KeyGrant, KeyLogEntry, Manifest, MembershipAction, MembershipEvent, NodeCert,
    Object, ObjectId, ObjectKind, ObjectSchema, Policy, PrincipalKeys, ProjectLink, RaftLogPos,
    Rank, RawSignedObject, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignedObject,
    Snapshot, Submission, Symlink, TakedownNotice, Tree, TreeEntry, TreeEntryKind, WorkerLease,
    MAX_SYMLINK_TARGET_LEN,
};

const ALL_21_SIG_DOMAINS: [&str; 21] = [
    domains::SIG_SNAPSHOT,
    domains::SIG_REFLOG_AUTHOR,
    domains::SIG_APPROVAL,
    domains::SIG_POLICY,
    domains::SIG_NODECERT,
    domains::SIG_REFLOG_SEQ,
    domains::SIG_AUDIT,
    domains::SIG_RECEIPT,
    domains::SIG_ANCESTRY,
    domains::SIG_DEVICE_CERT,
    domains::SIG_MEMBERSHIP,
    domains::SIG_SUBMISSION,
    domains::SIG_GUEST_GRANT,
    domains::SIG_PROJECT_LINK,
    domains::SIG_TAKEDOWN,
    domains::SIG_CHECK_RESULT,
    domains::SIG_DEPLOYMENT,
    domains::SIG_WORKER_LEASE,
    domains::SIG_RELEASE,
    domains::SIG_WEB_MANIFEST,
    domains::SIG_AUTH,
];

/// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn add_ed25519_l_to_s(sig: &[u8; 64]) -> [u8; 64] {
    let mut out = *sig;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
        out[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    out
}

fn secret_from_tag(tag: u8) -> SecretKey {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = tag.wrapping_mul(37).wrapping_add(i as u8);
    }
    SecretKey::from_bytes(seed)
}

fn sample_snapshot() -> Snapshot {
    let id_sk = secret_from_tag(1);
    let dev_sk = secret_from_tag(2);
    let principal = PrincipalKeys {
        identity_pubkey: ed25519_public_key(&id_sk),
        device_pubkey: ed25519_public_key(&dev_sk),
    };
    Snapshot {
        tree_id: ObjectId([0x11; 32]),
        parents: vec![ObjectId([0x22; 32]), ObjectId([0x33; 32])],
        author: principal,
        committer: principal,
        timestamp: 1_765_000_000_000,
        message: "initial snapshot \u{00e9}".to_owned(),
        cr_id: Some([0x44; 16]),
    }
}

fn sample_approval(approver_tag: u8, stage: u8) -> Result<SignedObject<Approval>, FormatError> {
    let sk = secret_from_tag(approver_tag);
    let pk = ed25519_public_key(&sk);
    let approval = Approval {
        approver_identity: pk,
        rank: Rank::MainLead,
        stage,
        head_snapshot_id: ObjectId([0x55; 32]),
        target_ref_id: [0x66; 16],
        cr_id: [0x44; 16],
        timestamp: 1_765_000_001_000 + u64::from(stage),
        solo_author: Some(false),
    };
    SignedObject::sign(SUITE_ID_V1, &sk, approval)
}

fn build_all_22_objects() -> Result<Vec<Object>, FormatError> {
    let chunk_ref = ChunkRef {
        chunk_id: [0xa1; 32],
        content_key: [0xb2; 32],
        offset: 0,
        length: 4096,
    };
    let blob = Blob {
        chunk_refs: vec![chunk_ref],
        total_size: 4096,
        media_hint: Some("text/plain".to_owned()),
    };
    let tree = Tree {
        entries: vec![
            TreeEntry {
                name: "README.md".to_owned(),
                mode: 0,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([0x01; 32]),
            },
            TreeEntry {
                name: "run.sh".to_owned(),
                mode: 1,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([0x02; 32]),
            },
        ],
    };
    let snapshot = sample_snapshot();
    let mut manifest_objs = BTreeMap::new();
    manifest_objs.insert(
        ObjectId([0x01; 32]),
        vec![0xa3, 0x00, 0x01, 0x01, 0x00, 0x02, 0x01],
    );
    let manifest = Manifest {
        snapshot_id: ObjectId([0x55; 32]),
        parent_manifest_id: None,
        objects: manifest_objs,
        chunk_ids: vec![[0xa1; 32]],
    };

    let author_sk = secret_from_tag(10);
    let ancestry = RawSignedObject::sign_cbor(
        SUITE_ID_V1,
        domains::SIG_ANCESTRY,
        &author_sk,
        CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::Bytes(vec![0x55; 32])),
            (CborValue::Unsigned(1), CborValue::Unsigned(1)),
        ]),
    )?;

    let app1 = sample_approval(11, 1)?;
    let app2 = sample_approval(12, 2)?;

    let reflog = RefLogEntry {
        project_id: [0x10; 16],
        seq: 1,
        prev_hash: [0x00; 32],
        updates: vec![RefUpdate {
            ref_id: [0x66; 16],
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(ObjectId([0x55; 32])),
        }],
        policy_version: 1,
        approvals: vec![app1.clone(), app2],
        timestamp: 1_765_000_005_000,
        manifest_chunk_ids: vec![[0xc1; 32]],
        manifest_ptr_ct: vec![0xde, 0xad, 0xbe, 0xef],
        replica_receipts_digest: [0xd2; 32],
        epoch: 3,
        ancestry_attestation: Some(ancestry),
    };

    let approval = app1.body;
    let policy = Policy {};
    let node_cert = NodeCert {
        node_id: [0x71; 32],
        class_bits: 1 | 2,
        operator_identity: [0x72; 32],
        failure_domain: "ap-south-1".to_owned(),
        not_before: 1_765_000_000_000,
        not_after: 1_796_000_000_000,
        capabilities: vec!["sync/1".to_owned(), "mls-ds/1".to_owned()],
        network_id: [0x73; 16],
    };
    let audit = AuditEntry {};
    let conflict = Conflict {
        base: Some(ObjectId([0x80; 32])),
        ours: ObjectId([0x81; 32]),
        theirs: ObjectId([0x82; 32]),
        path_hint: "src/lib.rs".to_owned(),
        conflict_type: ConflictType::Content,
    };
    let symlink = Symlink {
        target: "../shared/config.toml".to_owned(),
    };
    let cr = ChangeRequest {};
    let membership = MembershipEvent {
        action: MembershipAction::Add,
        subject_identity: [0x91; 32],
        rank: Rank::Maintainer,
        scope: Some(vec![0x92; 16]),
        mls_commit_hash: Some([0x93; 32]),
        approvals: vec![sample_approval(13, 1)?],
        timestamp: 1_765_000_010_000,
    };
    let keylog = KeyLogEntry {
        epoch: 3,
        prev_keylog_id: Some(ObjectId([0x94; 32])),
        wrapped_prev_keys: vec![0xaa; 112],
    };
    let submission = Submission {
        contributor_identity: [0x95; 32],
        base_snapshot_id: ObjectId([0x55; 32]),
        bundle_ct: vec![0xbb; 64],
        sealed_bundle_key: vec![0xcc; 72],
        size: 64,
        timestamp: 1_765_000_020_000,
    };
    let guest_grant = GuestGrant {
        guest_identity: [0x96; 32],
        snapshot_id: ObjectId([0x55; 32]),
        sealed_chunkrefs: vec![0xdd; 80],
        expires_at: 1_765_086_400_000,
        max_downloads: 5,
    };
    let project_link = ProjectLink {
        from_project: [0x10; 16],
        to_project: [0x20; 16],
        to_snapshot_id: ObjectId([0x55; 32]),
        purpose: "crypto-primitives".to_owned(),
        created_by: [0x97; 32],
    };
    let takedown = TakedownNotice {
        network_id: [0x73; 16],
        chunk_ids: vec![[0xa1; 32], [0xa2; 32]],
        reason_code: 1,
        timestamp: 1_765_000_030_000,
    };
    let check_result = CheckResult {
        cr_id: [0x44; 16],
        head_snapshot_id: ObjectId([0x55; 32]),
        check_name: "ci/wasm32".to_owned(),
        status: CheckStatus::Pass,
        reporter_identity: [0x98; 32],
    };
    let deployment = DeploymentRecord {
        environment: "production".to_owned(),
        version: "1.0.0".to_owned(),
        snapshot_id: ObjectId([0x55; 32]),
        artifact_hashes: vec![[0xe1; 32]],
        deployer: [0x99; 32],
    };
    let worker_lease = WorkerLease {
        job_id: [0xf1; 16],
        worker_id: [0xf2; 32],
        trust_level: 2,
        expires_at: 1_765_003_600_000,
    };
    let key_grant = KeyGrant {
        ephemeral_pubkey: [0xf3; 32],
        nonce: [0xf4; 24],
        ciphertext: vec![0xf5; 96],
    };

    Ok(vec![
        Object::Blob(blob),
        Object::Tree(tree),
        Object::Snapshot(snapshot),
        Object::Manifest(manifest),
        Object::RefLogEntry(reflog),
        Object::Approval(approval),
        Object::Policy(policy),
        Object::NodeCert(node_cert),
        Object::AuditEntry(audit),
        Object::Conflict(conflict),
        Object::Symlink(symlink),
        Object::ChangeRequest(cr),
        Object::MembershipEvent(membership),
        Object::KeyLogEntry(keylog),
        Object::Submission(submission),
        Object::GuestGrant(guest_grant),
        Object::ProjectLink(project_link),
        Object::TakedownNotice(takedown),
        Object::CheckResult(check_result),
        Object::DeploymentRecord(deployment),
        Object::WorkerLease(worker_lease),
        Object::KeyGrant(key_grant),
    ])
}

#[test]
fn object_id_stability_excludes_signatures_and_sequencing() {
    let snap = sample_snapshot();
    let canonical_body = snap.encode_canonical_body().expect("encode snapshot body");
    let expected_id = ObjectId(blake3_hash(&canonical_body));
    assert_eq!(snap.object_id().unwrap(), expected_id);

    // Sign exact same body with two completely different keys -> different signatures, IDENTICAL ObjectId.
    let sk_a = secret_from_tag(21);
    let sk_b = secret_from_tag(22);
    let signed_a = SignedObject::sign(SUITE_ID_V1, &sk_a, snap.clone()).expect("sign A");
    let signed_b = SignedObject::sign(SUITE_ID_V1, &sk_b, snap).expect("sign B");

    assert_ne!(signed_a.signature, signed_b.signature);
    assert_ne!(signed_a.encode().unwrap(), signed_b.encode().unwrap());
    assert_eq!(signed_a.object_id().unwrap(), expected_id);
    assert_eq!(signed_b.object_id().unwrap(), expected_id);

    // SequencedRefLogEntry ObjectId also excludes author signature, seq_sigs, and Raft pos.
    let objects = build_all_22_objects().unwrap();
    let reflog = match &objects[4] {
        Object::RefLogEntry(r) => r.clone(),
        _ => panic!("expected RefLogEntry at index 4"),
    };
    let reflog_id = reflog.object_id().unwrap();
    let signed_reflog = SignedObject::sign(SUITE_ID_V1, &sk_a, reflog).unwrap();
    assert_eq!(signed_reflog.object_id().unwrap(), reflog_id);

    let mut sequenced =
        SequencedRefLogEntry::new(signed_reflog, Some(RaftLogPos { term: 4, index: 99 }));
    sequenced.add_authority_sig(&secret_from_tag(31)).unwrap();
    sequenced.add_authority_sig(&secret_from_tag(32)).unwrap();
    assert_eq!(sequenced.object_id().unwrap(), reflog_id);
}

#[test]
fn all_22_object_schemas_roundtrip_and_match_kind_order() {
    let all = build_all_22_objects().unwrap();
    assert_eq!(all.len(), 22);

    for (idx, obj) in all.iter().enumerate() {
        let expected_kind = ObjectKind::from_u8((idx + 1) as u8).unwrap();
        assert_eq!(obj.kind(), expected_kind);

        let bytes = obj.encode_canonical_body().expect("encode object");
        let decoded = Object::decode_canonical_body(&bytes).expect("decode object");
        assert_eq!(&decoded, obj);
        assert_eq!(decoded.encode_canonical_body().unwrap(), bytes);
        assert_eq!(
            decoded.object_id().unwrap(),
            ObjectId(blake3_hash(&bytes)),
            "ObjectId mismatch for {:?}",
            expected_kind
        );
    }

    // ChunkRef Debug redacts content_key
    let cr = ChunkRef {
        chunk_id: [0x11; 32],
        content_key: [0xfe; 32],
        offset: 0,
        length: 128,
    };
    let dbg = format!("{cr:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("254"));
}

#[test]
fn domain_separation_across_all_21_sig_domains_and_signed_object_types() {
    let sk = secret_from_tag(40);
    let pk = ed25519_public_key(&sk);
    let sample_body = sample_snapshot().encode_canonical_body().unwrap();

    // 21 x 21 exhaustive pairwise domain check across every alpha/v1/sig/... constant.
    for (i, &sign_domain) in ALL_21_SIG_DOMAINS.iter().enumerate() {
        let sig =
            ed25519_sign_domain(SUITE_ID_V1, sign_domain, &sk, &sample_body).expect("sign domain");
        for (j, &verify_domain) in ALL_21_SIG_DOMAINS.iter().enumerate() {
            let res =
                ed25519_verify_domain_strict(SUITE_ID_V1, verify_domain, &pk, &sample_body, &sig);
            if i == j {
                assert!(
                    res.is_ok(),
                    "domain {sign_domain} must verify against itself"
                );
            } else {
                assert!(
                    res.is_err(),
                    "signature for {sign_domain} MUST NEVER verify under {verify_domain}"
                );
            }
        }
    }

    // Typed SignedObject cross-type rejection: Snapshot signature never verifies as Approval,
    // RefLogEntry, MembershipEvent, Policy, NodeCert, AuditEntry, Submission, GuestGrant,
    // ProjectLink, TakedownNotice, CheckResult, DeploymentRecord, or WorkerLease.
    let signed_snap = SignedObject::sign(SUITE_ID_V1, &sk, sample_snapshot()).unwrap();
    let snap_bytes = signed_snap.encode().unwrap();
    assert_eq!(
        SignedObject::<Snapshot>::decode_and_verify(&snap_bytes).unwrap(),
        signed_snap
    );

    assert!(SignedObject::<Approval>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<RefLogEntry>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<MembershipEvent>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<Policy>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<NodeCert>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<AuditEntry>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<Submission>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<GuestGrant>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<ProjectLink>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<TakedownNotice>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<CheckResult>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<DeploymentRecord>::decode_and_verify(&snap_bytes).is_err());
    assert!(SignedObject::<WorkerLease>::decode_and_verify(&snap_bytes).is_err());

    // Even if an attacker crafts a valid Policy signature and transplants it onto a Policy-shaped
    // AuditEntry body (or reuses a Policy signature on AuditEntry), domain separation rejects it!
    let signed_policy = SignedObject::sign(SUITE_ID_V1, &sk, Policy {}).unwrap();
    let policy_bytes = signed_policy.encode().unwrap();
    assert!(SignedObject::<Policy>::decode_and_verify(&policy_bytes).is_ok());
    assert!(SignedObject::<AuditEntry>::decode_and_verify(&policy_bytes).is_err());

    let tampered_audit = RawSignedObject {
        body: AuditEntry {}.to_cbor_body().unwrap(),
        suite_id: SUITE_ID_V1,
        signer_public_key: signed_policy.signer_public_key,
        signature: signed_policy.signature,
    };
    assert!(
        SignedObject::<AuditEntry>::decode_and_verify(&tampered_audit.encode().unwrap()).is_err()
    );

    // Strict Ed25519 malleability rejection: S' = S + L must fail verification.
    let mut malleated = RawSignedObject::decode(&snap_bytes).unwrap();
    malleated.signature = add_ed25519_l_to_s(&malleated.signature);
    let malleated_bytes = malleated.encode().unwrap();
    assert!(SignedObject::<Snapshot>::decode_and_verify(&malleated_bytes).is_err());
}

#[test]
fn rejects_unknown_major_version_and_handles_unknown_fields_by_key_range() {
    // Unknown major versions 0, 2, 99 must be rejected with UnsupportedMajorVersion.
    for bad_major in [0u8, 2, 99] {
        let bad_body = CborValue::Map(vec![
            (
                CborValue::Unsigned(0),
                CborValue::Unsigned(u64::from(bad_major)),
            ),
            (CborValue::Unsigned(1), CborValue::Unsigned(0)),
            (CborValue::Unsigned(2), CborValue::Unsigned(7)), // Policy kind
        ]);
        let bytes = encode_canonical(&bad_body).unwrap();
        assert_eq!(
            Policy::decode_canonical_body(&bytes),
            Err(FormatError::UnsupportedMajorVersion(bad_major))
        );
        assert_eq!(
            Object::decode_canonical_body(&bytes),
            Err(FormatError::UnsupportedMajorVersion(bad_major))
        );
    }

    // Unknown required key < 100 (e.g. key 99) in an object body must be rejected.
    let mut snap_cbor = sample_snapshot().to_cbor_body().unwrap();
    if let CborValue::Map(ref mut entries) = snap_cbor {
        entries.push((CborValue::Unsigned(99), CborValue::Unsigned(1)));
    }
    let bad_req_bytes = encode_canonical(&snap_cbor).unwrap();
    assert_eq!(
        Snapshot::decode_canonical_body(&bad_req_bytes),
        Err(FormatError::UnknownRequiredKey(99))
    );

    // Unknown optional fields >= 100 (e.g. 105, 1000) MUST be ignored on decode, AND
    // preserved in SignedObject verification & ObjectId computation!
    let mut future_snap_cbor = sample_snapshot().to_cbor_body().unwrap();
    if let CborValue::Map(ref mut entries) = future_snap_cbor {
        entries.push((
            CborValue::Unsigned(105),
            CborValue::Text("v1.1-extra".to_owned()),
        ));
        entries.push((CborValue::Unsigned(1000), CborValue::Unsigned(777)));
    }
    let future_body_bytes = encode_canonical(&future_snap_cbor).unwrap();
    let decoded_snap =
        Snapshot::decode_canonical_body(&future_body_bytes).expect("ignore keys >= 100");
    assert_eq!(decoded_snap, sample_snapshot());

    // Simulate a future v1.1 peer signing `future_snap_cbor` (which includes keys 105 and 1000):
    let sk = secret_from_tag(55);
    let raw_signed = RawSignedObject::sign_cbor(
        SUITE_ID_V1,
        domains::SIG_SNAPSHOT,
        &sk,
        decode_canonical(&future_body_bytes).unwrap(),
    )
    .unwrap();
    let wire_signed = raw_signed.encode().unwrap();
    let verified_snap = SignedObject::<Snapshot>::decode_and_verify(&wire_signed)
        .expect("SignedObject must verify when body carries unknown optional keys >= 100");
    assert_eq!(verified_snap.body, sample_snapshot());
    assert_eq!(
        verified_snap.object_id().unwrap(),
        ObjectId(blake3_hash(&future_body_bytes))
    );
}

#[test]
fn sequenced_reflog_entry_and_schema_invariants_enforced() {
    // Full sequenced RefLogEntry with 2 approvals, epoch (key 20), ancestry_attestation (key 100),
    // 2 authority seq_sigs (key 100 on wrapper), and Raft [term, index] (key 101 on wrapper).
    let all = build_all_22_objects().unwrap();
    let reflog = match &all[4] {
        Object::RefLogEntry(r) => r.clone(),
        _ => unreachable!(),
    };

    let author_sk = secret_from_tag(10);
    let signed_entry = SignedObject::sign(SUITE_ID_V1, &author_sk, reflog).unwrap();
    let mut seq_entry =
        SequencedRefLogEntry::new(signed_entry, Some(RaftLogPos { term: 7, index: 42 }));

    // Empty seq_sigs must fail verify_all
    assert!(seq_entry.verify_all().is_err());

    seq_entry.add_authority_sig(&secret_from_tag(61)).unwrap();
    seq_entry.add_authority_sig(&secret_from_tag(62)).unwrap();
    seq_entry.verify_all().expect("valid sequenced entry");

    let wire = seq_entry.encode().unwrap();
    let roundtripped =
        SequencedRefLogEntry::decode_and_verify(&wire).expect("decode_and_verify sequenced");
    assert_eq!(roundtripped, seq_entry);

    // Tampering with one authority seq_sig byte must fail verification
    let mut bad_seq = roundtripped.clone();
    bad_seq.seq_sigs[1].signature[0] ^= 0x01;
    assert!(bad_seq.verify_all().is_err());

    // Omitting required key 20 (epoch) from RefLogEntry must fail with MissingField(20)
    let mut reflog_cbor = roundtripped.entry.body.to_cbor_body().unwrap();
    if let CborValue::Map(ref mut entries) = reflog_cbor {
        entries.retain(|(k, _)| k != &CborValue::Unsigned(20));
    }
    let no_epoch_bytes = encode_canonical(&reflog_cbor).unwrap();
    assert_eq!(
        RefLogEntry::decode_canonical_body(&no_epoch_bytes),
        Err(FormatError::MissingField(20))
    );

    // Tree rejects unsorted names, duplicate names, and reserved mode bits
    let unsorted_tree = Tree {
        entries: vec![
            TreeEntry {
                name: "b".to_owned(),
                mode: 0,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([1; 32]),
            },
            TreeEntry {
                name: "a".to_owned(),
                mode: 0,
                entry_kind: TreeEntryKind::Blob,
                object_id: ObjectId([2; 32]),
            },
        ],
    };
    assert_eq!(
        unsorted_tree.encode_canonical_body(),
        Err(FormatError::SchemaInvariantViolation)
    );

    let bad_mode_tree = Tree {
        entries: vec![TreeEntry {
            name: "a".to_owned(),
            mode: 0o755, // non-zero bits above bit0 are forbidden in Format v1
            entry_kind: TreeEntryKind::Blob,
            object_id: ObjectId([1; 32]),
        }],
    };
    assert_eq!(
        bad_mode_tree.encode_canonical_body(),
        Err(FormatError::SchemaInvariantViolation)
    );

    // Symlink rejects interior NUL and > 4096-byte target
    assert_eq!(
        (Symlink {
            target: "bad\0path".to_owned()
        })
        .encode_canonical_body(),
        Err(FormatError::SchemaInvariantViolation)
    );
    assert_eq!(
        (Symlink {
            target: "a".repeat(MAX_SYMLINK_TARGET_LEN + 1)
        })
        .encode_canonical_body(),
        Err(FormatError::SchemaInvariantViolation)
    );
}
