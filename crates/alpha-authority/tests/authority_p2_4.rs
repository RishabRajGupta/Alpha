//! P2-4 integration tests: `alpha-authority` Raft ref-log sequencing,
//! 2-of-3 `SequencedRefLogEntry` quorum, multi-ref CAS, `NodeCert` validation/revocation,
//! `MlsDeliveryService` epoch synchronization (`ADR-0021`), adversarial rejections, and `wasm32`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_authority::{AuthorityError, AuthorityGroup, NODE_CLASS_AUTHORITY, NODE_CLASS_STORAGE};
use alpha_crypto::{blake3_hash, ed25519_generate, Clock, Rng, SUITE_ID_V1};
use alpha_format::{
    NodeCert, ObjectId, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignedObject,
};
use alpha_mls::group::{AuthorizedRoster, MlsDevice};
use alpha_proto::{SyncEnvelope, SyncMessage, WireErrorCode};
use alpha_refs::{RefLogStateMachine, MAX_CLOCK_SKEW_MS};

struct MutableClock(u64);
impl Clock for MutableClock {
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

fn make_reflog(
    project_id: [u8; 16],
    seq: u64,
    prev_hash: [u8; 32],
    updates: Vec<RefUpdate>,
    timestamp: u64,
    epoch: u64,
) -> RefLogEntry {
    RefLogEntry {
        project_id,
        seq,
        prev_hash,
        updates,
        policy_version: 1,
        approvals: Vec::new(),
        timestamp,
        manifest_chunk_ids: Vec::new(),
        manifest_ptr_ct: Vec::new(),
        replica_receipts_digest: [0u8; 32],
        epoch,
        ancestry_attestation: None,
    }
}

fn check_authority_quorum_sequencing_cas_mls_and_adversarial() {
    let mut rng = XorRng(0x2026_1216_A074_0004);
    let now_ms = 1_766_400_000_000u64;
    let project_id = [0x33u8; 16];
    let network_id = [0x44u8; 16];

    let (root_sk, root_pk) = ed25519_generate(&mut rng);
    let (auth1_sk, auth1_pk) = ed25519_generate(&mut rng);
    let (auth2_sk, auth2_pk) = ed25519_generate(&mut rng);
    let (auth3_sk, auth3_pk) = ed25519_generate(&mut rng);
    let (author_sk, author_pk) = ed25519_generate(&mut rng);
    let (rogue_sk, _) = ed25519_generate(&mut rng);

    let mut auth = AuthorityGroup::new(
        MutableClock(now_ms),
        root_pk,
        vec![auth1_sk, auth2_sk, auth3_sk],
        2,
    )
    .expect("create authority group");
    auth.set_trusted_authors(vec![author_pk]);
    assert_eq!(auth.authority_pubkeys(), &[auth1_pk, auth2_pk, auth3_pk]);

    // Register storage NodeCert and authority NodeCert; reject expired & revoked certs!
    let (_s1_sk, s1_pk) = ed25519_generate(&mut rng);
    let s1_cert = SignedObject::sign(
        SUITE_ID_V1,
        &root_sk,
        NodeCert {
            node_id: s1_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: s1_pk,
            failure_domain: "us-east-1".into(),
            not_before: now_ms - 10_000,
            not_after: now_ms + 1_000_000,
            capabilities: vec!["storage".into()],
            network_id,
        },
    )
    .expect("s1 cert");
    auth.register_node_cert(s1_cert).expect("register s1");

    let (_exp_sk, exp_pk) = ed25519_generate(&mut rng);
    let expired_cert = SignedObject::sign(
        SUITE_ID_V1,
        &root_sk,
        NodeCert {
            node_id: exp_pk,
            class_bits: NODE_CLASS_AUTHORITY,
            operator_identity: exp_pk,
            failure_domain: "eu-west-1".into(),
            not_before: now_ms - 20_000,
            not_after: now_ms - 1,
            capabilities: vec!["authority".into()],
            network_id,
        },
    )
    .expect("expired cert");
    assert_eq!(
        auth.register_node_cert(expired_cert),
        Err(AuthorityError::RevokedCert)
    );

    // Soft-state chunk directory tracks holdings for active nodes and drops revoked nodes.
    let chunk1 = [0xC1u8; 32];
    auth.record_chunk_holding(project_id, &s1_pk, chunk1)
        .expect("record holding");
    let dir_ans = auth.handle_envelope(SyncEnvelope::new(
        1,
        SyncMessage::DirectoryQuery {
            project_id,
            chunk_ids: vec![chunk1],
        },
    ));
    assert_eq!(
        dir_ans.message,
        SyncMessage::DirectoryAnswer {
            holdings: vec![(chunk1, vec![s1_pk])],
        }
    );

    auth.revoke_node(&s1_pk);
    assert_eq!(
        auth.record_chunk_holding(project_id, &s1_pk, chunk1),
        Err(AuthorityError::RevokedCert)
    );

    // 1. Sequence entry 1 (seq=1, prev_hash=0, epoch=0) -> 2-of-3 quorum SequencedRefLogEntry!
    let main_ref = [0x01u8; 16];
    let side_ref = [0x02u8; 16];
    let snap1 = ObjectId::from([0x11u8; 32]);
    let snap2 = ObjectId::from([0x22u8; 32]);

    let s1 = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            1,
            [0u8; 32],
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(snap1),
            }],
            now_ms,
            0,
        ),
    )
    .expect("sign 1");
    let seq1 = auth
        .propose_ref_update(&s1.encode().expect("enc 1"))
        .expect("sequence 1");
    assert_eq!(seq1.seq_sigs.len(), 3);
    assert!(seq1.raft_pos.is_some());

    // Client-side state machine verifies 2-of-3 quorum!
    let mut client_sm = RefLogStateMachine::new(project_id);
    client_sm
        .apply_sequenced_entry(&seq1, now_ms, &[auth1_pk, auth2_pk, auth3_pk], 2)
        .expect("client apply seq1");
    assert_eq!(client_sm.head(&main_ref), Some((RefClass::Main, snap1)));

    let h1 = blake3_hash(&s1.canonical_body_bytes().expect("body 1"));

    // 2. Adversarial rejections:
    // (a) Replay previously sequenced entry 1 -> InvalidSequence
    assert_eq!(
        auth.propose_ref_update(&s1.encode().expect("enc 1")),
        Err(AuthorityError::InvalidSequence)
    );

    // (b) Forked prev_hash -> PrevHashMismatch
    let forked = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            2,
            [0xFF; 32],
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            now_ms,
            0,
        ),
    )
    .expect("fork");
    assert_eq!(
        auth.propose_ref_update(&forked.encode().expect("enc fork")),
        Err(AuthorityError::PrevHashMismatch)
    );

    // (c) Untrusted signer -> NotAuthorized
    let rogue = SignedObject::sign(
        SUITE_ID_V1,
        &rogue_sk,
        make_reflog(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            now_ms,
            0,
        ),
    )
    .expect("rogue");
    assert_eq!(
        auth.propose_ref_update(&rogue.encode().expect("enc rogue")),
        Err(AuthorityError::NotAuthorized)
    );

    // (d) Clock skew (> 5 min) -> TimestampSkew
    let skewed = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            now_ms + MAX_CLOCK_SKEW_MS + 1,
            0,
        ),
    )
    .expect("skewed");
    assert_eq!(
        auth.propose_ref_update(&skewed.encode().expect("enc skew")),
        Err(AuthorityError::TimestampSkew)
    );

    // (e) All-or-nothing multi-ref CAS conflict -> CasFailed
    let cas_fail = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            2,
            h1,
            vec![
                RefUpdate {
                    ref_id: main_ref,
                    ref_class: RefClass::Main,
                    old_target: Some(snap1),
                    new_target: Some(snap2),
                },
                RefUpdate {
                    ref_id: side_ref,
                    ref_class: RefClass::Side,
                    old_target: Some(snap1), // invalid: side_ref doesn't exist yet
                    new_target: Some(snap2),
                },
            ],
            now_ms,
            0,
        ),
    )
    .expect("cas fail");
    assert_eq!(
        auth.propose_ref_update(&cas_fail.encode().expect("enc cas")),
        Err(AuthorityError::CasFailed)
    );

    // 3. MLS Delivery Service epoch advancement (`0 -> 1`) + `StaleEpoch` enforcement on RefLog!
    let alice_dev = [0xA2u8; 32];
    let bob_dev = [0xB2u8; 32];
    let mut roster = AuthorizedRoster::default();
    roster.devices.insert(alice_dev, ([0xA1; 32], vec![1]));
    roster.devices.insert(bob_dev, ([0xB1; 32], vec![2]));
    let mut alice = MlsDevice::new([0xA1; 32], alice_dev, vec![1]).expect("alice");
    let bob = MlsDevice::new([0xB1; 32], bob_dev, vec![2]).expect("bob");
    let bob_kps = bob.generate_key_packages(1).expect("bob kps");

    let _ = auth.handle_envelope(SyncEnvelope::new(
        2,
        SyncMessage::PublishKeyPackages {
            project_id,
            device_pubkey: bob_dev,
            packages: bob_kps,
        },
    ));
    let kp_resp = auth.handle_envelope(SyncEnvelope::new(
        3,
        SyncMessage::GetKeyPackage {
            project_id,
            target_device: bob_dev,
        },
    ));
    let bob_kp = match kp_resp.message {
        SyncMessage::KeyPackageAnswer {
            key_package: Some(kp),
        } => kp,
        other => panic!("expected kp, got {other:?}"),
    };
    alice.create_group(project_id).expect("create");
    let add_bob = alice.stage_add_member(&bob_kp).expect("stage add");
    let c_res = auth.handle_envelope(SyncEnvelope::new(
        4,
        SyncMessage::SubmitCommit {
            project_id,
            source_epoch: 0,
            commit_bytes: add_bob.commit_bytes,
            welcome_bytes: add_bob.welcome_bytes,
        },
    ));
    assert_eq!(
        c_res.message,
        SyncMessage::CommitResult {
            accepted: true,
            new_epoch: 1,
            error_code: None,
        }
    );
    assert_eq!(auth.current_mls_epoch(&project_id), 1);

    // RefLogEntry carrying stale `epoch = 0` after MLS epoch 1 is rejected with StaleEpoch!
    let stale_ref = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            now_ms,
            0,
        ),
    )
    .expect("stale ref");
    assert_eq!(
        auth.propose_ref_update(&stale_ref.encode().expect("enc stale")),
        Err(AuthorityError::StaleEpoch)
    );

    // RefLogEntry with `epoch = 1` succeeds over `/alpha/sync/1` frame!
    let valid_ref2 = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_reflog(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            now_ms,
            1,
        ),
    )
    .expect("valid ref2");
    let prop_frame = SyncEnvelope::new(
        5,
        SyncMessage::ProposeRefUpdate {
            entry_bytes: valid_ref2.encode().expect("enc 2"),
        },
    )
    .encode_frame()
    .expect("frame");
    let prop_resp = SyncEnvelope::decode_frame(&auth.handle_frame(&prop_frame)).expect("resp");
    match prop_resp.message {
        SyncMessage::RefUpdateResult {
            accepted: true,
            seq: 2,
            sequenced_bytes: Some(sb),
            error_code: None,
        } => {
            let decoded_seq2 = SequencedRefLogEntry::decode_and_verify(&sb).expect("decode seq2");
            client_sm
                .apply_sequenced_entry(&decoded_seq2, now_ms, &[auth1_pk, auth2_pk, auth3_pk], 2)
                .expect("apply seq2");
            assert_eq!(client_sm.head(&main_ref), Some((RefClass::Main, snap2)));
        }
        other => panic!("expected accepted RefUpdateResult, got {other:?}"),
    }

    // 4. Paginated GetRefLog catch-up
    let catchup = auth.handle_envelope(SyncEnvelope::new(
        6,
        SyncMessage::GetRefLog {
            project_id,
            since_seq: 1,
        },
    ));
    match catchup.message {
        SyncMessage::RefLogEntries { entries } => {
            assert_eq!(entries.len(), 1);
            let e = SequencedRefLogEntry::decode_and_verify(&entries[0]).expect("decode catchup");
            assert_eq!(e.entry.body.seq, 2);
        }
        other => panic!("expected RefLogEntries, got {other:?}"),
    }

    // Canary check: bad frame error never leaks payload bytes.
    let secret = b"CANARY_AUTHORITY_SECRET_P2_4";
    let mut bad_frame = vec![0, 0, 0, 32];
    bad_frame.extend_from_slice(secret);
    let err_out = auth.handle_frame(&bad_frame);
    assert!(!err_out.windows(secret.len()).any(|w| w == secret));
    let decoded_err = SyncEnvelope::decode_frame(&err_out).expect("err frame");
    assert!(matches!(
        decoded_err.message,
        SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            ..
        }
    ));
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn authority_quorum_sequencing_cas_mls_and_adversarial_native() {
        check_authority_quorum_sequencing_cas_mls_and_adversarial();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn authority_quorum_sequencing_cas_mls_and_adversarial_wasm32() {
        check_authority_quorum_sequencing_cas_mls_and_adversarial();
    }
}
