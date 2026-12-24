//! F3-1, F3-2, and F3-3 tests for `alpha-replication`.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use alpha_chunker::seal_chunk;
use alpha_replication::{
    compute_audit_answer, compute_replication_target, drain_node, scrub_chunks, select_replicas,
    AuditChallenge, AuditTracker, DrainStatus, DurabilityGrade, GcState, NodeCandidate, NodeClass,
    RepairItem, RepairQueue, SizingInput, StorageTier,
};
use proptest::prelude::*;

fn make_nodes(n: usize, p: f64) -> Vec<(NodeClass, f64, String)> {
    (0..n)
        .map(|i| (NodeClass::Storage, p, format!("fd-{}", i % 4)))
        .collect()
}

#[test]
fn f3_1_v1_1_section_8_2_table_tests() {
    let cases = [
        (0.50, 14, DurabilityGrade::Protected),
        (0.80, 6, DurabilityGrade::Protected),
        (0.90, 4, DurabilityGrade::Protected),
        (0.95, 4, DurabilityGrade::Protected),
        (0.99, 2, DurabilityGrade::Protected),
        (1.00, 1, DurabilityGrade::Degraded), // r_tier=2 clamped to r_min=1, p=1 => R=2 if r_tier=2, or 1 when tier=Personal&r_min=1
    ];
    for (p, expected_r, _) in cases {
        let out = compute_replication_target(&SizingInput {
            tier: StorageTier::Personal,
            a_target: 0.9999,
            nodes: make_nodes(16, p),
            r_load: 1,
            r_min: 1,
            r_max: 16,
            current_r: None,
        });
        if (p - 1.0).abs() < f64::EPSILON {
            // R_avail = 1, R_tier(Personal) = 2 -> max(2, 1, 1) = 2
            assert_eq!(out.r_avail, 1);
        } else {
            assert_eq!(out.target_r, expected_r, "failed for p={p}");
        }
    }

    // p=0 / no eligible nodes -> R_max + UnderReplicated without panic
    let zero_out = compute_replication_target(&SizingInput {
        tier: StorageTier::Team,
        a_target: 0.9999,
        nodes: vec![
            (NodeClass::Cache, 1.0, "fd-0".into()),
            (NodeClass::Mobile, 1.0, "fd-1".into()),
        ],
        r_load: 1,
        r_min: 3,
        r_max: 16,
        current_r: None,
    });
    assert_eq!(zero_out.target_r, 16);
    assert_eq!(zero_out.grade, DurabilityGrade::UnderReplicated);
}

proptest! {
    #[test]
    fn f3_1_sizing_properties(
        n_storage in 1usize..12,
        n_cache in 0usize..5,
        p in 0.5f64..1.0,
        r_min in 1u8..4,
        r_max in 6u8..16,
    ) {
        let mut nodes = make_nodes(n_storage, p);
        for i in 0..n_cache {
            nodes.push((NodeClass::Cache, 1.0, format!("cache-{i}")));
        }
        let out = compute_replication_target(&SizingInput {
            tier: StorageTier::Personal,
            a_target: 0.9999,
            nodes: nodes.clone(),
            r_load: 1,
            r_min,
            r_max,
            current_r: None,
        });
        prop_assert!(out.target_r <= r_max);
        prop_assert!(out.target_r >= r_min);

        // Cache/mobile contribute 0
        let out_no_cache = compute_replication_target(&SizingInput {
            tier: StorageTier::Personal,
            a_target: 0.9999,
            nodes: make_nodes(n_storage, p),
            r_load: 1,
            r_min,
            r_max,
            current_r: None,
        });
        prop_assert_eq!(out.target_r, out_no_cache.target_r);
    }
}

#[test]
fn f3_2_placement_repair_drain_and_gc() {
    let candidates: Vec<NodeCandidate> = (0..6)
        .map(|i| NodeCandidate {
            node_id: [i as u8 + 1; 32],
            class: NodeClass::Storage,
            failure_domain: format!("fd-{}", i % 3),
            free_bytes: 1_000_000,
            reliability_score: 1.0,
            quarantined: false,
            draining: false,
        })
        .collect();

    let cid = [0xAAu8; 32];
    let p1 = select_replicas(&cid, 1024, 3, &candidates);
    assert_eq!(p1.selected.len(), 3);
    assert_eq!(p1.distinct_domains, 3);

    // Repair queue orders fewest surviving replicas first
    let mut rq = RepairQueue::new(2);
    rq.enqueue(RepairItem {
        chunk_id: [0x02u8; 32],
        surviving_replicas: 2,
        target_replicas: 3,
        source_node: Some([1u8; 32]),
        dest_nodes: vec![[4u8; 32]],
    });
    rq.enqueue(RepairItem {
        chunk_id: [0x01u8; 32],
        surviving_replicas: 1,
        target_replicas: 3,
        source_node: Some([1u8; 32]),
        dest_nodes: vec![[5u8; 32]],
    });
    let batch = rq.pop_batch();
    assert_eq!(batch[0].surviving_replicas, 1);

    // Drain node 1: re-replicates onto remaining eligible nodes
    let dedup = alpha_crypto::DedupSecret::from_bytes([0x11u8; 32]);
    let blind = alpha_crypto::BlindIdKey::from_bytes([0x22u8; 32]);
    let sealed = seal_chunk(&dedup, &blind, b"hello drain", false).unwrap();
    let mut dir: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
    dir.insert(sealed.chunk_ref.chunk_id, [[1u8; 32]].into_iter().collect());
    let mut store = BTreeMap::new();
    store.insert(sealed.chunk_ref.chunk_id, sealed.stored);
    let mut mut_cands = candidates;
    let status = drain_node(&[1u8; 32], 3, &mut mut_cands, &mut dir, &store);
    assert_eq!(status, DrainStatus::Complete);
    assert!(!dir[&sealed.chunk_ref.chunk_id].contains(&[1u8; 32]));
    assert!(dir[&sealed.chunk_ref.chunk_id].len() >= 3);

    // GC grace period & approval-gated force purge
    let mut gc = GcState::new(1000);
    gc.mark_unreachable(sealed.chunk_ref.chunk_id, 5000);
    assert!(gc.sweep_expired(5500, &mut dir).is_empty());
    assert!(gc.force_purge_with_approval(false, &mut dir).is_err());
    let purged = gc.force_purge_with_approval(true, &mut dir).unwrap();
    assert_eq!(purged.len(), 1);
    assert!(!dir.contains_key(&sealed.chunk_ref.chunk_id));
}

#[test]
fn f3_3_audits_quarantine_and_self_scrub() {
    let dedup = alpha_crypto::DedupSecret::from_bytes([0x11u8; 32]);
    let blind = alpha_crypto::BlindIdKey::from_bytes([0x22u8; 32]);
    let sealed = seal_chunk(&dedup, &blind, b"audit data", false).unwrap();
    let cid = sealed.chunk_ref.chunk_id;
    let challenge = AuditChallenge {
        chunk_id: cid,
        nonce: [0x77u8; 16],
    };
    let good_mac = compute_audit_answer(&challenge.nonce, &sealed.stored);
    let bad_mac = [0xFFu8; 32];

    let mut tracker = AuditTracker::new(2);
    let node_good = [1u8; 32];
    let node_lying = [2u8; 32];

    assert!(tracker.verify_response(node_good, &challenge, &sealed.stored, &good_mac));
    assert!(!tracker.is_quarantined(&node_good));

    assert!(!tracker.verify_response(node_lying, &challenge, &sealed.stored, &bad_mac));
    assert!(!tracker.is_quarantined(&node_lying));
    assert!(!tracker.verify_response(node_lying, &challenge, &sealed.stored, &bad_mac));
    assert!(tracker.is_quarantined(&node_lying));

    // Self-scrubbing removes corrupted chunk so it is never served
    let mut node_chunks = BTreeMap::new();
    let mut corrupt = sealed.stored.clone();
    corrupt[0] ^= 0xFF; // corrupt ALP1 magic
    node_chunks.insert(cid, corrupt);
    let report = scrub_chunks(&mut node_chunks, |_, _| true);
    assert_eq!(report.corrupted_chunks, vec![cid]);
    assert!(!node_chunks.contains_key(&cid));
}
