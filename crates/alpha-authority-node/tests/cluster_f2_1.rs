//! F2-1 & F2-2 integration tests for `alpha-authority-node`:
//! - 3-node Raft cluster election, replication, SQLite snapshots, and restart from disk
//! - Membership lifecycle: learner -> promote -> transfer leadership -> remove
//! - Solo mode + offline-signed StandbyTakeoverCert
//! - Independent `AuthoritySigner` quorum (2-of-3, below-quorum fails, duplicate counts once)

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use alpha_authority::{AuthorityCommand, LocalAuthoritySigner, NODE_CLASS_AUTHORITY};
use alpha_authority_node::{AuthorityNode, StandbyTakeoverCert, WallClock};
use alpha_crypto::{ed25519_public_key, Clock, SecretKey, SUITE_ID_V1};
use alpha_format::{
    NodeCert, ObjectId, RaftLogPos, RefClass, RefLogEntry, RefUpdate, SignedObject,
};
use openraft::BasicNode;

fn make_cert(root_sk: &SecretKey, node_sk: &SecretKey) -> SignedObject<NodeCert> {
    let now = WallClock.now_ms();
    let node_pk = ed25519_public_key(node_sk);
    SignedObject::sign(
        SUITE_ID_V1,
        root_sk,
        NodeCert {
            node_id: node_pk,
            class_bits: NODE_CLASS_AUTHORITY,
            operator_identity: node_pk,
            failure_domain: "fd-1".into(),
            not_before: now.saturating_sub(60_000),
            not_after: now.saturating_add(3_600_000),
            capabilities: vec!["authority".into()],
            network_id: [0xA2u8; 16],
        },
    )
    .expect("sign cert")
}

async fn wait_for_leader(nodes: &[&AuthorityNode]) -> u64 {
    for _ in 0..80 {
        for n in nodes {
            if let Some(lid) = n.raft.current_leader().await {
                return lid;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("leader was not elected in time");
}

#[tokio::test]
async fn f2_1_three_node_cluster_elects_replicates_snapshots_and_restarts() {
    let root_sk = SecretKey::from_bytes([0x10u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x11u8; 32]);
    let sk2 = SecretKey::from_bytes([0x12u8; 32]);
    let sk3 = SecretKey::from_bytes([0x13u8; 32]);
    let pks = vec![
        ed25519_public_key(&sk1),
        ed25519_public_key(&sk2),
        ed25519_public_key(&sk3),
    ];

    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();

    let n1 = AuthorityNode::start(
        1,
        "127.0.0.1:0",
        d1.path(),
        root_pk,
        pks.clone(),
        2,
        make_cert(&root_sk, &sk1),
    )
    .await
    .unwrap();
    let n2 = AuthorityNode::start(
        2,
        "127.0.0.1:0",
        d2.path(),
        root_pk,
        pks.clone(),
        2,
        make_cert(&root_sk, &sk2),
    )
    .await
    .unwrap();
    let n3 = AuthorityNode::start(
        3,
        "127.0.0.1:0",
        d3.path(),
        root_pk,
        pks.clone(),
        2,
        make_cert(&root_sk, &sk3),
    )
    .await
    .unwrap();

    let mut members = BTreeMap::new();
    members.insert(
        1,
        BasicNode {
            addr: n1.addr.clone(),
        },
    );
    members.insert(
        2,
        BasicNode {
            addr: n2.addr.clone(),
        },
    );
    members.insert(
        3,
        BasicNode {
            addr: n3.addr.clone(),
        },
    );
    n1.initialize_cluster(members).await.unwrap();

    let leader_id = wait_for_leader(&[&n1, &n2, &n3]).await;
    let leader = [&n1, &n2, &n3]
        .into_iter()
        .find(|n| n.id == leader_id)
        .unwrap();

    let pid = [0xAAu8; 16];
    let resp = leader
        .propose_command(AuthorityCommand::SetPolicyVersion {
            project_id: pid,
            policy_version: 7,
        })
        .await
        .unwrap();
    assert!(resp.accepted);

    // F2-2: Propose ref update with 2-of-3 independent AuthoritySigners (node 3 offline/not signing).
    let author_sk = SecretKey::from_bytes([0x55u8; 32]);
    leader
        .propose_command(AuthorityCommand::SetTrustedAuthors {
            authors: vec![ed25519_public_key(&author_sk)],
        })
        .await
        .unwrap();
    let entry = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        RefLogEntry {
            project_id: pid,
            seq: 1,
            prev_hash: [0u8; 32],
            updates: vec![RefUpdate {
                ref_id: [0x01u8; 16],
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(ObjectId([0x22u8; 32])),
            }],
            policy_version: 7,
            approvals: Vec::new(),
            timestamp: WallClock.now_ms(),
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: 0,
            ancestry_attestation: None,
        },
    )
    .unwrap();

    let s1 = LocalAuthoritySigner::new(sk1.duplicate());
    let s2 = LocalAuthoritySigner::new(sk2.duplicate());

    // Below quorum (1 of 2 required) -> fails
    let err_below = leader
        .propose_quorum_ref_update(
            entry.clone(),
            Some(RaftLogPos { term: 1, index: 2 }),
            &[&s1],
        )
        .await
        .expect_err("below quorum must fail");
    assert!(
        err_below.to_string().contains("InsufficientQuorum")
            || err_below.to_string().contains("quorum")
    );

    // Duplicate signer (s1 twice) counts once -> fails
    let err_dup = leader
        .propose_quorum_ref_update(
            entry.clone(),
            Some(RaftLogPos { term: 1, index: 2 }),
            &[&s1, &s1],
        )
        .await
        .expect_err("duplicate signer must count once");
    assert!(
        err_dup.to_string().contains("InsufficientQuorum")
            || err_dup.to_string().contains("quorum")
    );

    // 2 distinct signers (s1 + s2; s3 killed/absent) -> succeeds!
    let seq_entry = leader
        .propose_quorum_ref_update(entry, Some(RaftLogPos { term: 1, index: 2 }), &[&s1, &s2])
        .await
        .unwrap();
    assert_eq!(seq_entry.seq_sigs.len(), 2);

    leader.trigger_snapshot().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Verify all 3 nodes replicated the reflog entry, then shut down and restart node 1 from disk.
    assert_eq!(n2.storage.get_reflog_entries(&pid, 0, 10).len(), 1);
    assert_eq!(n3.storage.get_reflog_entries(&pid, 0, 10).len(), 1);

    let addr1 = n1.addr.clone();
    n1.shutdown().await;
    n2.shutdown().await;
    n3.shutdown().await;

    let n1_restarted = AuthorityNode::start(
        1,
        &addr1,
        d1.path(),
        root_pk,
        pks,
        2,
        make_cert(&root_sk, &sk1),
    )
    .await
    .unwrap();
    assert_eq!(
        n1_restarted.storage.get_reflog_entries(&pid, 0, 10).len(),
        1
    );
    n1_restarted.shutdown().await;
}

#[tokio::test]
async fn f2_1_membership_lifecycle_and_solo_standby_takeover() {
    let root_sk = SecretKey::from_bytes([0x20u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x21u8; 32]);
    let sk2 = SecretKey::from_bytes([0x22u8; 32]);
    let pks = vec![ed25519_public_key(&sk1), ed25519_public_key(&sk2)];

    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();

    let n1 = AuthorityNode::start(
        1,
        "127.0.0.1:0",
        d1.path(),
        root_pk,
        pks.clone(),
        1,
        make_cert(&root_sk, &sk1),
    )
    .await
    .unwrap();
    let standby_cert = StandbyTakeoverCert::sign(
        &root_sk,
        ed25519_public_key(&sk2),
        WallClock.now_ms().saturating_sub(10_000),
        WallClock.now_ms().saturating_add(3_600_000),
    )
    .unwrap();
    n1.initialize_solo_with_standby(&standby_cert)
        .await
        .unwrap();
    let _ = wait_for_leader(&[&n1]).await;

    // Start node 2 and run spec order: learner -> promote -> transfer leadership -> remove node 1
    let n2 = AuthorityNode::start(
        2,
        "127.0.0.1:0",
        d2.path(),
        root_pk,
        pks,
        1,
        make_cert(&root_sk, &sk2),
    )
    .await
    .unwrap();
    n1.add_learner_node(2, n2.addr.clone()).await.unwrap();
    let both: BTreeSet<u64> = [1, 2].into_iter().collect();
    n1.change_voters(both, false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Step 3 & 4: transfer leadership to node 2 and remove node 1
    let only_two: BTreeSet<u64> = [2].into_iter().collect();
    n1.change_voters(only_two, false).await.unwrap();
    let mut new_leader = 0;
    for _ in 0..80 {
        let _ = n2.trigger_elect().await;
        if n2.raft.current_leader().await == Some(2) {
            new_leader = 2;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(new_leader, 2);

    n1.shutdown().await;
    n2.shutdown().await;
}
