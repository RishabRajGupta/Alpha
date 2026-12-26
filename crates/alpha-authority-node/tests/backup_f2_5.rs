//! F2-5 Authority encrypted backup, verify, and restore drill into a fresh cluster.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use alpha_authority::{LocalAuthoritySigner, NODE_CLASS_AUTHORITY};
use alpha_authority_node::{restore_backup_to_dir, AuthorityNode, WallClock};
use alpha_crypto::{ed25519_public_key, Clock, SecretKey, SUITE_ID_V1};
use alpha_format::{NodeCert, ObjectId, RefClass, RefLogEntry, RefUpdate, SignedObject};
use openraft::BasicNode;

#[tokio::test]
async fn f2_5_backup_verify_and_restore_drill_reproduces_identical_reflog_head() {
    let root_sk = SecretKey::from_bytes([0x60u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x61u8; 32]);
    let pk1 = ed25519_public_key(&sk1);
    let recovery_sk = SecretKey::from_bytes([0x77u8; 32]);
    let now = WallClock.now_ms();
    let cert = SignedObject::sign(
        SUITE_ID_V1,
        &root_sk,
        NodeCert {
            node_id: pk1,
            class_bits: NODE_CLASS_AUTHORITY,
            operator_identity: pk1,
            failure_domain: "fd-1".into(),
            not_before: now.saturating_sub(60_000),
            not_after: now.saturating_add(3_600_000),
            capabilities: vec!["authority".into()],
            network_id: [0xB1u8; 16],
        },
    )
    .unwrap();

    let d_src = tempfile::tempdir().unwrap();
    let n1 = AuthorityNode::start(
        1,
        "127.0.0.1:0",
        d_src.path(),
        root_pk,
        vec![pk1],
        1,
        cert.clone(),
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
    n1.initialize_cluster(members).await.unwrap();
    for _ in 0..40 {
        if n1.raft.current_leader().await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let pid = [0xCCu8; 16];
    let author_sk = SecretKey::from_bytes([0x88u8; 32]);
    n1.propose_command(alpha_authority::AuthorityCommand::SetTrustedAuthors {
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
                ref_id: [0x09u8; 16],
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(ObjectId([0xABu8; 32])),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: now,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: 0,
            ancestry_attestation: None,
        },
    )
    .unwrap();
    let signer = LocalAuthoritySigner::new(sk1);
    let _ = n1
        .propose_quorum_ref_update(entry, None, &[&signer])
        .await
        .unwrap();
    let orig_entries = n1.storage.get_reflog_entries(&pid, 0, 10);
    assert_eq!(orig_entries.len(), 1);

    let backup = n1.export_encrypted_backup(&recovery_sk).unwrap();
    // Wrong key rejected
    let wrong_sk = SecretKey::from_bytes([0x99u8; 32]);
    assert!(AuthorityNode::verify_and_decrypt_backup(&wrong_sk, &backup).is_err());

    n1.shutdown().await;

    // Restore into a completely fresh cluster directory
    let d_fresh = tempfile::tempdir().unwrap();
    restore_backup_to_dir(d_fresh.path(), &backup, &recovery_sk).unwrap();
    let n_fresh = AuthorityNode::start(
        1,
        "127.0.0.1:0",
        d_fresh.path(),
        root_pk,
        vec![pk1],
        1,
        cert,
    )
    .await
    .unwrap();
    let restored_entries = n_fresh.storage.get_reflog_entries(&pid, 0, 10);
    assert_eq!(restored_entries, orig_entries);
    n_fresh.shutdown().await;
}
