//! F3-6 Full Chaos Suite (v1.1 §12.2): all 8 deterministic chaos scenarios un-ignored and active.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use alpha_authority::{
    AuthorityCommand, AuthorityError, AuthorityGroup, AuthoritySigner, LocalAuthoritySigner,
};
use alpha_chunker::{open_chunk, parse_header, seal_chunk};
use alpha_crypto::{ed25519_public_key, BlindIdKey, Clock, DedupSecret, SecretKey, SUITE_ID_V1};
use alpha_format::{
    ObjectId, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignedObject,
};
use alpha_net::scheduled_transfer::execute_scheduled_transfer;
use alpha_node::{InMemoryNodeStorage, NodeChunkStorage};
use alpha_proto::{SyncEnvelope, SyncMessage};
use alpha_replication::{scrub_chunks, AuditChallenge, AuditTracker};
use alpha_scheduler::SchedulerConfig;
use alpha_sim::{SimClock, SimHarness};

const BASE_TIME_MS: u64 = 1_766_000_000_000;

fn make_signed_reflog(
    author_sk: &SecretKey,
    pid: [u8; 16],
    seq: u64,
    prev_hash: [u8; 32],
    target: [u8; 32],
    ts: u64,
    epoch: u64,
) -> SignedObject<RefLogEntry> {
    SignedObject::sign(
        SUITE_ID_V1,
        author_sk,
        RefLogEntry {
            project_id: pid,
            seq,
            prev_hash,
            updates: vec![RefUpdate {
                ref_id: [0x01u8; 16],
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(ObjectId(target)),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: ts,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch,
            ancestry_attestation: None,
        },
    )
    .expect("sign reflog")
}

#[test]
fn chaos_01_network_partition_split_brain() {
    let seed = 101u64;
    let mut sim = SimHarness::new(seed, BASE_TIME_MS);
    sim.add_node(1, 0);
    sim.add_node(2, 0);
    sim.add_node(3, 0);

    sim.net.partition(1, 3);
    sim.send_message(1, 3, b"split-frame".to_vec());
    sim.send_message(1, 2, b"reachable-frame".to_vec());
    sim.run(100);

    let delivered_3: Vec<_> = sim
        .trace
        .iter()
        .filter(|e| matches!(e, alpha_sim::TraceEvent::Delivered { to: 3, .. }))
        .collect();
    let delivered_2: Vec<_> = sim
        .trace
        .iter()
        .filter(|e| matches!(e, alpha_sim::TraceEvent::Delivered { to: 2, .. }))
        .collect();
    assert!(
        delivered_3.is_empty(),
        "seed={seed}: partitioned node 3 must not receive split-frame"
    );
    assert_eq!(delivered_2.len(), 1);

    sim.net.heal(1, 3);
    sim.send_message(1, 3, b"healed-frame".to_vec());
    sim.run(100);
    let delivered_3_after: Vec<_> = sim
        .trace
        .iter()
        .filter(|e| matches!(e, alpha_sim::TraceEvent::Delivered { to: 3, .. }))
        .collect();
    assert_eq!(delivered_3_after.len(), 1);
}

#[test]
fn chaos_02_storage_node_crash_mid_upload() {
    let seed = 202u64;
    let mut sim = SimHarness::new(seed, BASE_TIME_MS);
    sim.add_node(1, 0);
    sim.add_node(2, 0);

    let dedup = DedupSecret::from_bytes([0x11u8; 32]);
    let blind = BlindIdKey::from_bytes([0x22u8; 32]);
    let c1 = seal_chunk(&dedup, &blind, b"chunk-before-crash", false).unwrap();
    let c2 = seal_chunk(&dedup, &blind, b"chunk-after-restart", false).unwrap();

    let mut store = InMemoryNodeStorage::new();
    store
        .put_alp1_chunk(c1.chunk_ref.chunk_id, &c1.stored)
        .unwrap();

    sim.schedule_crash(sim.now_ms + 10, 2);
    sim.schedule_restart(sim.now_ms + 50, 2);
    sim.run(100);

    store
        .put_alp1_chunk(c2.chunk_ref.chunk_id, &c2.stored)
        .unwrap();
    assert!(store.get_alp1_chunk(&c1.chunk_ref.chunk_id).is_ok());
    assert!(store.get_alp1_chunk(&c2.chunk_ref.chunk_id).is_ok());
}

#[test]
fn chaos_03_authority_leader_failover() {
    let seed = 303u64;
    let root_sk = SecretKey::from_bytes([0x01u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x11u8; 32]);
    let sk2 = SecretKey::from_bytes([0x12u8; 32]);
    let sk3 = SecretKey::from_bytes([0x13u8; 32]);
    let pks = vec![
        ed25519_public_key(&sk1),
        ed25519_public_key(&sk2),
        ed25519_public_key(&sk3),
    ];
    let s1 = LocalAuthoritySigner::new(sk1);
    let s2 = LocalAuthoritySigner::new(sk2);
    let s3 = LocalAuthoritySigner::new(sk3);

    let pid = [0xAAu8; 16];
    let mut group =
        AuthorityGroup::new_signer_less(SimClock::new(BASE_TIME_MS), root_pk, pks, 2).unwrap();
    let _ = s1;

    let author_sk = SecretKey::from_bytes([0x21u8; 32]);
    group.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e1 = make_signed_reflog(&author_sk, pid, 1, [0u8; 32], [10u8; 32], BASE_TIME_MS, 0);
    let mut seq1 = SequencedRefLogEntry::new(e1.clone(), None);
    // Node 1 killed; remaining 2-of-3 quorum {s2, s3} still sequences!
    seq1.seq_sigs.push(s2.sign_reflog_seq(&e1, None).unwrap());
    seq1.seq_sigs.push(s3.sign_reflog_seq(&e1, None).unwrap());
    group
        .apply_quorum_sequenced_entry(seq1)
        .unwrap_or_else(|e| panic!("seed={seed}: failover quorum failed: {e}"));
    assert_eq!(group.get_reflog_entries(&pid, 0, 10).len(), 1);
}

#[test]
fn chaos_04_byzantine_corrupt_chunk_rejection() {
    let seed = 404u64;
    let dedup = DedupSecret::from_bytes([0x33u8; 32]);
    let blind = BlindIdKey::from_bytes([0x44u8; 32]);
    let c1 = seal_chunk(&dedup, &blind, b"honest payload", false).unwrap();
    let mut flipped = c1.stored.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xFF;

    assert!(
        open_chunk(&c1.chunk_ref, &flipped).is_err(),
        "seed={seed}: bit-flipped chunk must fail AEAD open"
    );

    let mut store = BTreeMap::new();
    store.insert(c1.chunk_ref.chunk_id, flipped.clone());
    let scrub = scrub_chunks(&mut store, |_cid, bytes| {
        open_chunk(&c1.chunk_ref, bytes).is_ok()
    });
    assert_eq!(scrub.corrupted_chunks, vec![c1.chunk_ref.chunk_id]);

    let challenge = AuditChallenge {
        chunk_id: c1.chunk_ref.chunk_id,
        nonce: [0x55u8; 16],
    };
    let mut tracker = AuditTracker::new(1);
    let ok = tracker.verify_response([2u8; 32], &challenge, &c1.stored, &[0xFFu8; 32]);
    assert!(!ok);
    assert!(tracker.is_quarantined(&[2u8; 32]));
}

#[test]
fn chaos_05_clock_skew_beyond_tolerance() {
    let seed = 505u64;
    let root_sk = SecretKey::from_bytes([0x01u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x11u8; 32]);
    let pk1 = ed25519_public_key(&sk1);
    let s1 = LocalAuthoritySigner::new(sk1);
    let pid = [0xAAu8; 16];
    let mut group =
        AuthorityGroup::new_signer_less(SimClock::new(BASE_TIME_MS), root_pk, vec![pk1], 1)
            .unwrap();

    let skewed_clock = SimClock::new(BASE_TIME_MS + 600_000);
    let author_sk = SecretKey::from_bytes([0x22u8; 32]);
    group.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e = make_signed_reflog(
        &author_sk,
        pid,
        1,
        [0u8; 32],
        [20u8; 32],
        skewed_clock.now_ms(),
        0,
    );
    let mut seq = SequencedRefLogEntry::new(e.clone(), None);
    seq.seq_sigs.push(s1.sign_reflog_seq(&e, None).unwrap());
    let err = group.apply_quorum_sequenced_entry(seq).unwrap_err();
    assert_eq!(
        err,
        AuthorityError::TimestampSkew,
        "seed={seed}: >5m skew must be rejected"
    );
}

#[test]
fn chaos_06_concurrent_multi_device_mls_epoch_race() {
    let seed = 606u64;
    let root_sk = SecretKey::from_bytes([0x01u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x11u8; 32]);
    let pk1 = ed25519_public_key(&sk1);
    let s1 = LocalAuthoritySigner::new(sk1);
    let pid = [0xAAu8; 16];
    let mut group =
        AuthorityGroup::new_signer_less(SimClock::new(BASE_TIME_MS), root_pk, vec![pk1], 1)
            .unwrap();
    group
        .apply_command(AuthorityCommand::MlsSubmitCommit {
            project_id: pid,
            source_epoch: 0,
            commit_bytes: b"epoch-1-commit".to_vec(),
            welcomes: vec![],
        })
        .unwrap();

    let author_sk = SecretKey::from_bytes([0x31u8; 32]);
    group.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e_stale = make_signed_reflog(&author_sk, pid, 1, [0u8; 32], [30u8; 32], BASE_TIME_MS, 0);
    let mut seq_stale = SequencedRefLogEntry::new(e_stale.clone(), None);
    seq_stale
        .seq_sigs
        .push(s1.sign_reflog_seq(&e_stale, None).unwrap());
    let err = group.apply_quorum_sequenced_entry(seq_stale).unwrap_err();
    assert_eq!(
        err,
        AuthorityError::StaleEpoch,
        "seed={seed}: stale epoch commit must fail"
    );

    let e_ok = make_signed_reflog(&author_sk, pid, 1, [0u8; 32], [31u8; 32], BASE_TIME_MS, 1);
    let mut seq_ok = SequencedRefLogEntry::new(e_ok.clone(), None);
    seq_ok
        .seq_sigs
        .push(s1.sign_reflog_seq(&e_ok, None).unwrap());
    group.apply_quorum_sequenced_entry(seq_ok).unwrap();
    assert_eq!(group.get_reflog_entries(&pid, 0, 10).len(), 1);
}

#[test]
fn chaos_07_disk_write_drop_and_bitflip_recovery() {
    let seed = 707u64;
    let mut sim = SimHarness::new(seed, BASE_TIME_MS);
    sim.add_node(1, 0);
    let mut rng = sim.rng.clone();
    let disk = sim.node_disks.get_mut(&1).unwrap();
    disk.drop_write_prob_bps = 10_000;
    assert!(
        disk.write("chunk.alp1", b"data", &mut rng).is_err(),
        "seed={seed}: FaultyDisk must drop write"
    );

    disk.drop_write_prob_bps = 0;
    disk.flip_byte_prob_bps = 0;
    let dedup = DedupSecret::from_bytes([0x66u8; 32]);
    let blind = BlindIdKey::from_bytes([0x77u8; 32]);
    let c1 = seal_chunk(&dedup, &blind, b"durable payload", false).unwrap();
    disk.write("chunk.alp1", &c1.stored, &mut rng).unwrap();
    disk.flip_byte_at("chunk.alp1", c1.stored.len() - 1, 0xFF)
        .unwrap();
    let corrupted = disk.read("chunk.alp1").unwrap();
    assert!(
        open_chunk(&c1.chunk_ref, corrupted).is_err() || parse_header(corrupted).is_err(),
        "seed={seed}: bit-flipped read must be detected"
    );
}

#[test]
fn chaos_08_packet_loss_and_reorder_storm() {
    let seed = 808u64;
    let mut sim = SimHarness::new(seed, BASE_TIME_MS);
    sim.add_node(1, 0);
    sim.add_node(2, 0);
    sim.net.min_latency_ms = 5;
    sim.net.max_latency_ms = 90;
    sim.net.reorder_window_ms = 60;
    sim.net.drop_prob_bps = 3_000;

    let env = SyncEnvelope::new(
        1,
        SyncMessage::GetRefLog {
            project_id: [0xAAu8; 16],
            since_seq: 0,
        },
    );
    let raw = env.encode_frame().unwrap();
    for _ in 0..10 {
        sim.send_message(1, 2, raw.clone());
    }
    sim.run(200);

    let dedup = DedupSecret::from_bytes([0x88u8; 32]);
    let blind = BlindIdKey::from_bytes([0x99u8; 32]);
    let c1 = seal_chunk(&dedup, &blind, b"storm recovery payload", false).unwrap();
    let cid1 = c1.chunk_ref.chunk_id;

    let mut attempt = 0u32;
    let (downloaded, _) = execute_scheduled_transfer(
        "storm-job",
        &[("peer-lossy", true), ("peer-steady", false)],
        &[(cid1, vec!["peer-lossy".into(), "peer-steady".into()])],
        SchedulerConfig::default(),
        None,
        |peer, _cid, _hedged| {
            if peer == "peer-lossy" {
                attempt += 1;
                if attempt <= 3 {
                    return Err(false);
                }
            }
            Ok((c1.stored.clone(), 12))
        },
    )
    .unwrap_or_else(|e| panic!("seed={seed}: storm transfer failed: {e}"));
    assert_eq!(downloaded.get(&cid1).unwrap(), &c1.stored);
}
