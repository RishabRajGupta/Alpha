//! P2-3 integration tests: `alpha-node` `/alpha/sync/1` handshake, `ALP1` chunk storage,
//! challenge-response audit (`alpha/v1/audit-answer`), `ReplicaReceipt` diversity (`ADR-0008`),
//! durability transitions (`ADR-0004`), MLS/ref-log relay, adversarial rejections, and log scrub.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use alpha_chunker::seal_chunk;
use alpha_crypto::{
    compute_audit_answer, derive_epoch_keys, ed25519_generate, Clock, EpochSecret, Rng, SUITE_ID_V1,
};
use alpha_format::{NodeCert, RefClass, RefLogEntry, RefUpdate, SignedObject};
use alpha_mls::group::{AuthorizedRoster, MlsDevice};
use alpha_node::{
    evaluate_chunk_durability, verify_receipts_and_diversity, InMemoryNodeStorage,
    NodeChunkStorage, NodeError, ReplicaReceipt, StorageNode, NODE_CLASS_STORAGE,
};
use alpha_proto::{SyncEnvelope, SyncMessage, WireErrorCode, MAX_CHUNK_FRAME_LEN};
use alpha_store::DurabilityState;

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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn node_handshake_chunk_put_audit_receipts_and_durability_adr_0008_0004() {
    let mut rng = XorRng(0xA1FA_2026_0008_0004);
    let now_ms = 1_766_300_000_000u64;
    let project_id = [0x11u8; 16];
    let network_id = [0x22u8; 16];
    let (auth_root_sk, auth_root_pk) = ed25519_generate(&mut rng);

    // Two storage nodes in distinct failure domains (`us-east-1`, `eu-west-1`).
    let (n1_sk, n1_pk) = ed25519_generate(&mut rng);
    let (n2_sk, n2_pk) = ed25519_generate(&mut rng);
    let mut node1 = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), n1_sk);
    let mut node2 = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), n2_sk);

    let cert1 = SignedObject::sign(
        SUITE_ID_V1,
        &auth_root_sk,
        NodeCert {
            node_id: n1_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: n1_pk,
            failure_domain: "us-east-1".into(),
            not_before: now_ms - 10_000,
            not_after: now_ms + 1_000_000,
            capabilities: vec!["storage".into()],
            network_id,
        },
    )
    .expect("sign cert1");
    let cert2 = SignedObject::sign(
        SUITE_ID_V1,
        &auth_root_sk,
        NodeCert {
            node_id: n2_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: n2_pk,
            failure_domain: "eu-west-1".into(),
            not_before: now_ms - 10_000,
            not_after: now_ms + 1_000_000,
            capabilities: vec!["storage".into()],
            network_id,
        },
    )
    .expect("sign cert2");

    let mut certs = BTreeMap::new();
    certs.insert(n1_pk, cert1);
    certs.insert(n2_pk, cert2);

    // 1. Handshake over `/alpha/sync/1`
    let hello_frame = SyncEnvelope::new(
        1,
        SyncMessage::Hello {
            protocol_major: 1,
            protocol_minor: 0,
            node_id: [0x99; 32],
        },
    )
    .encode_frame()
    .expect("encode hello");
    let resp_frame = node1.handle_frame(&hello_frame);
    let resp = SyncEnvelope::decode_frame(&resp_frame).expect("decode hello resp");
    assert_eq!(
        resp.message,
        SyncMessage::Hello {
            protocol_major: 1,
            protocol_minor: 0,
            node_id: n1_pk,
        }
    );

    // Unsupported major version -> WireErrorCode::UnsupportedVersion
    let bad_hello = SyncEnvelope::new(
        2,
        SyncMessage::Hello {
            protocol_major: 9,
            protocol_minor: 0,
            node_id: [0x99; 32],
        },
    );
    let bad_resp = node1.handle_envelope(bad_hello);
    assert!(matches!(
        bad_resp.message,
        SyncMessage::Error {
            code: WireErrorCode::UnsupportedVersion,
            ..
        }
    ));

    // 2. Client seals an `ALP1` chunk locally and uploads to node1 & node2.
    let es = EpochSecret::from_rng(&mut rng);
    let ek = derive_epoch_keys(SUITE_ID_V1, &es, &project_id).expect("ek");
    let secret_plaintext = b"CONFIDENTIAL_P2_3_SOURCE_PAYLOAD_NEVER_ON_NODE";
    let sealed = seal_chunk(&ek.dedup_secret, &ek.blind_id_key, secret_plaintext, false)
        .expect("seal chunk");
    let cid = sealed.chunk_ref.chunk_id;

    let put_frame = SyncEnvelope::new(
        3,
        SyncMessage::PutChunk {
            chunk_id: cid,
            stored: sealed.stored.clone(),
        },
    )
    .encode_frame()
    .expect("encode put");

    let ack1 = SyncEnvelope::decode_frame(&node1.handle_frame(&put_frame)).expect("ack1");
    let r1 = match ack1.message {
        SyncMessage::PutAck {
            chunk_id,
            receipt_bytes: Some(rb),
        } => {
            assert_eq!(chunk_id, cid);
            ReplicaReceipt::decode(&rb).expect("decode r1")
        }
        other => panic!("expected PutAck, got {other:?}"),
    };

    // With 1 replica and r_min=2 (accepted single copy): Amber!
    let amber = evaluate_chunk_durability(2, true, 1);
    assert_eq!(amber.state(), DurabilityState::SingleCopyAmber);
    assert_eq!(
        verify_receipts_and_diversity(
            std::slice::from_ref(&r1),
            &cid,
            2,
            &certs,
            &auth_root_pk,
            now_ms
        ),
        Err(NodeError::InsufficientlyDurable(1, 2))
    );

    // Upload to node2 in distinct failure domain -> Healthy (2 >= 2)!
    let ack2 = SyncEnvelope::decode_frame(&node2.handle_frame(&put_frame)).expect("ack2");
    let r2 = match ack2.message {
        SyncMessage::PutAck {
            receipt_bytes: Some(rb),
            ..
        } => ReplicaReceipt::decode(&rb).expect("decode r2"),
        other => panic!("expected PutAck, got {other:?}"),
    };
    let digest = verify_receipts_and_diversity(&[r1, r2], &cid, 2, &certs, &auth_root_pk, now_ms)
        .expect("2 distinct failure domains satisfy R_min=2");
    assert_ne!(digest, [0u8; 32]);
    let healthy = evaluate_chunk_durability(2, true, 2);
    assert_eq!(healthy.state(), DurabilityState::Healthy);
    assert_eq!(healthy.state().cli_exit_code(), 0);

    // 3. HaveChunks, GetChunks, and Challenge-Response audit (`alpha/v1/audit-answer`).
    let missing_id = [0xEEu8; 32];
    let have_resp = node1.handle_envelope(SyncEnvelope::new(
        4,
        SyncMessage::HaveChunks {
            chunk_ids: vec![cid, missing_id],
        },
    ));
    assert_eq!(
        have_resp.message,
        SyncMessage::HaveChunks {
            chunk_ids: vec![cid],
        }
    );

    let get_resp = node1.handle_envelope(SyncEnvelope::new(
        5,
        SyncMessage::GetChunks {
            chunk_ids: vec![cid],
        },
    ));
    assert_eq!(
        get_resp.message,
        SyncMessage::Chunk {
            chunk_id: cid,
            stored: sealed.stored.clone(),
        }
    );

    let challenge_nonce = [0x77u8; 32];
    let ch_resp = node1.handle_envelope(SyncEnvelope::new(
        6,
        SyncMessage::Challenge {
            chunk_id: cid,
            nonce: challenge_nonce,
        },
    ));
    assert_eq!(
        ch_resp.message,
        SyncMessage::ChallengeResponse {
            chunk_id: cid,
            answer: compute_audit_answer(&challenge_nonce, &sealed.stored),
        }
    );

    // Missing chunk -> WireErrorCode::NotFound
    let miss_resp = node1.handle_envelope(SyncEnvelope::new(
        7,
        SyncMessage::Challenge {
            chunk_id: missing_id,
            nonce: challenge_nonce,
        },
    ));
    assert!(matches!(
        miss_resp.message,
        SyncMessage::Error {
            code: WireErrorCode::NotFound,
            ..
        }
    ));

    // Node storage contains ZERO plaintext or secret key bytes!
    assert!(!contains_subslice(
        &node1.storage().get_alp1_chunk(&cid).expect("stored"),
        secret_plaintext
    ));
    assert!(!contains_subslice(
        &node1.storage().get_alp1_chunk(&cid).expect("stored"),
        ek.dedup_secret.expose_secret()
    ));
}

#[test]
fn node_mls_ds_and_reflog_relay_and_adversarial_rejections() {
    let mut rng = XorRng(0xCAFE_2026_1216_0003);
    let now_ms = 1_766_300_000_000u64;
    let project_id = [0x55u8; 16];
    let (node_sk, _) = ed25519_generate(&mut rng);
    let (author_sk, author_pk) = ed25519_generate(&mut rng);
    let (rogue_sk, _) = ed25519_generate(&mut rng);

    let mut node = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), node_sk);
    node.set_trusted_authors(vec![author_pk]);

    // 1. MLS Delivery Service relay over `/alpha/sync/1`
    let alice_dev = [0xA2u8; 32];
    let bob_dev = [0xB2u8; 32];
    let mut roster = AuthorizedRoster::default();
    roster.devices.insert(alice_dev, ([0xA1; 32], vec![1]));
    roster.devices.insert(bob_dev, ([0xB1; 32], vec![2]));

    let mut alice = MlsDevice::new([0xA1; 32], alice_dev, vec![1]).expect("alice");
    let bob = MlsDevice::new([0xB1; 32], bob_dev, vec![2]).expect("bob");
    let bob_kps = bob.generate_key_packages(1).expect("bob kps");

    let pub_resp = node.handle_envelope(SyncEnvelope::new(
        1,
        SyncMessage::PublishKeyPackages {
            project_id,
            device_pubkey: bob_dev,
            packages: bob_kps,
        },
    ));
    assert!(matches!(
        pub_resp.message,
        SyncMessage::KeyPackageAnswer { key_package: None }
    ));

    let kp_ans = node.handle_envelope(SyncEnvelope::new(
        2,
        SyncMessage::GetKeyPackage {
            project_id,
            target_device: bob_dev,
        },
    ));
    let bob_kp = match kp_ans.message {
        SyncMessage::KeyPackageAnswer {
            key_package: Some(kp),
        } => kp,
        other => panic!("expected KeyPackage, got {other:?}"),
    };

    alice.create_group(project_id).expect("create");
    let add_bob = alice.stage_add_member(&bob_kp).expect("stage add");
    let commit_res = node.handle_envelope(SyncEnvelope::new(
        3,
        SyncMessage::SubmitCommit {
            project_id,
            source_epoch: 0,
            commit_bytes: add_bob.commit_bytes.clone(),
            welcome_bytes: add_bob.welcome_bytes.clone(),
        },
    ));
    assert_eq!(
        commit_res.message,
        SyncMessage::CommitResult {
            accepted: true,
            new_epoch: 1,
            error_code: None,
        }
    );

    // Stale-epoch Commit rejected with WireErrorCode::StaleEpoch!
    let stale_res = node.handle_envelope(SyncEnvelope::new(
        4,
        SyncMessage::SubmitCommit {
            project_id,
            source_epoch: 0,
            commit_bytes: add_bob.commit_bytes,
            welcome_bytes: None,
        },
    ));
    assert_eq!(
        stale_res.message,
        SyncMessage::CommitResult {
            accepted: false,
            new_epoch: 1,
            error_code: Some(WireErrorCode::StaleEpoch),
        }
    );

    // 2. Blinded RefId log relay + unauthorized author rejection
    let valid_entry = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        RefLogEntry {
            project_id,
            seq: 1,
            prev_hash: [0u8; 32],
            updates: vec![RefUpdate {
                ref_id: [0x99u8; 16],
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(alpha_format::ObjectId::from([0x11u8; 32])),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: now_ms,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: 0,
            ancestry_attestation: None,
        },
    )
    .expect("sign reflog");
    let ref_res = node.handle_envelope(SyncEnvelope::new(
        5,
        SyncMessage::ProposeRefUpdate {
            entry_bytes: valid_entry.encode().expect("enc"),
        },
    ));
    assert!(matches!(
        ref_res.message,
        SyncMessage::RefUpdateResult {
            accepted: true,
            seq: 1,
            ..
        }
    ));

    // Rogue author rejected with WireErrorCode::NotAuthorized
    let rogue_entry = SignedObject::sign(
        SUITE_ID_V1,
        &rogue_sk,
        RefLogEntry {
            project_id,
            seq: 2,
            prev_hash: [0u8; 32],
            updates: vec![RefUpdate {
                ref_id: [0x99u8; 16],
                ref_class: RefClass::Main,
                old_target: Some(alpha_format::ObjectId::from([0x11u8; 32])),
                new_target: Some(alpha_format::ObjectId::from([0x22u8; 32])),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: now_ms,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: 0,
            ancestry_attestation: None,
        },
    )
    .expect("sign rogue");
    let rogue_res = node.handle_envelope(SyncEnvelope::new(
        6,
        SyncMessage::ProposeRefUpdate {
            entry_bytes: rogue_entry.encode().expect("enc"),
        },
    ));
    assert!(matches!(
        rogue_res.message,
        SyncMessage::RefUpdateResult {
            accepted: false,
            error_code: Some(WireErrorCode::NotAuthorized),
            ..
        }
    ));

    // 3. Adversarial malformed frame, bad ALP1 chunk, and oversized chunk -> BadRequest + zero secret leak
    let secret_canary = b"CANARY_SECRET_IN_BAD_FRAME_P2_3";
    let mut bad_frame = vec![0, 0, 0, 40];
    bad_frame.extend_from_slice(secret_canary);
    let err_frame = node.handle_frame(&bad_frame);
    assert!(!contains_subslice(&err_frame, secret_canary));
    let decoded_err = SyncEnvelope::decode_frame(&err_frame).expect("decode error frame");
    assert!(matches!(
        decoded_err.message,
        SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            ..
        }
    ));

    let bad_chunk = node.handle_envelope(SyncEnvelope::new(
        7,
        SyncMessage::PutChunk {
            chunk_id: [0x01; 32],
            stored: b"NOT_ALP1_CANARY_DATA".to_vec(),
        },
    ));
    assert!(matches!(
        bad_chunk.message,
        SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            ..
        }
    ));

    let huge_chunk = node.handle_envelope(SyncEnvelope::new(
        8,
        SyncMessage::PutChunk {
            chunk_id: [0x02; 32],
            stored: vec![0u8; MAX_CHUNK_FRAME_LEN + 1],
        },
    ));
    assert!(matches!(
        huge_chunk.message,
        SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            ..
        }
    ));
}
