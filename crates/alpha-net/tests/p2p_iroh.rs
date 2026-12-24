//! P2P `iroh` integration test: two `AlphaP2pNode`s exchange E2EE snapshots over QUIC `b"alpha/alp1/1"`.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_crypto::{Argon2idParams, Clock, Rng};
use alpha_format::{PrincipalKeys, RefClass};
use alpha_net::p2p::{decode_peer_target, decode_ticket, sanitize_replica_input, AlphaP2pNode};
use alpha_refs::{create_named_ref, KeyStore};
use alpha_store::LocalRepo;
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, create_snapshot, AlphaIgnore, CheckedOutEntry,
    WorkspaceEntry,
};

struct WallClock;
impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(1_766_000_000_000)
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

#[test]
fn iroh_p2p_push_pull_and_ticket_sanitization() {
    assert_eq!(
        sanitize_replica_input("  [link](https://relay.example.com)  ").unwrap(),
        "https://relay.example.com"
    );
    assert!(sanitize_replica_input("bad](http://evil").is_err());

    let peer_dir = tempfile::tempdir().expect("peer");
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");

    let peer_node =
        AlphaP2pNode::start_blocking(Some([0x11u8; 32]), Some(peer_dir.path().to_path_buf()))
            .expect("peer node");
    let ticket = peer_node.ticket().expect("ticket");
    assert!(decode_ticket(&ticket).is_ok());
    assert!(decode_peer_target(&peer_node.alpha_id()).is_ok());

    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let pw = b"p2p-secret";
    let mut rng_a = XorRng(0xA1FA_5001);
    let mut rng_b = XorRng(0xB0B0_5002);

    let mut alice =
        LocalRepo::init(alice_dir.path(), &mut rng_a, pw, argon, 1, true).expect("alice init");
    let ek = alice.active_epoch_keys().expect("ek");
    let alice_id = alice.keystore().get_identity_keys().expect("id");
    let pid = *alice.project_id();
    let main_ref = create_named_ref(
        &mut rng_a,
        &mut alice,
        &ek.metadata_key,
        &pid,
        "main",
        RefClass::Main,
        0,
    )
    .expect("ref");
    let bundle = alice.export_bundle(&mut rng_a).expect("bundle");
    let e0 = alice.keystore().get_epoch_secret(0).expect("e0");
    let mut bob = LocalRepo::import_bundle_into(
        bob_dir.path(),
        &mut rng_b,
        pw,
        argon,
        e0,
        alice_id.duplicate(),
        &bundle,
    )
    .expect("bob import");

    let mut ws = BTreeMap::new();
    ws.insert(
        "p2p.txt".to_string(),
        WorkspaceEntry::File {
            data: b"serverless iroh QUIC E2EE!\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let tree =
        build_tree_from_workspace(&mut alice, &ek, &AlphaIgnore::default(), &ws).expect("tree");
    let p = PrincipalKeys {
        identity_pubkey: alice_id.signing_public,
        device_pubkey: alice_id.agreement_public,
    };
    let (snap, _) = create_snapshot(
        &mut alice,
        &WallClock,
        &alice_id.signing_secret,
        p,
        p,
        tree,
        vec![],
        "p2p commit".to_string(),
        None,
    )
    .expect("snap");

    let alice_node =
        AlphaP2pNode::start_blocking(Some([0x22u8; 32]), Some(alice_dir.path().to_path_buf()))
            .expect("alice node");
    let push_rep = alice_node
        .push_repo_to_ticket(&alice, &ticket, main_ref.ref_id, RefClass::Main, snap)
        .expect("p2p push");
    assert_eq!(push_rep.seq, 1);

    let bob_node =
        AlphaP2pNode::start_blocking(Some([0x33u8; 32]), Some(bob_dir.path().to_path_buf()))
            .expect("bob node");
    let pull_rep = bob_node
        .pull_repo_from_ticket(&mut bob, &ticket)
        .expect("p2p pull");
    assert_eq!(pull_rep.applied_entries, 1);

    let files = checkout_snapshot(&bob, &snap).expect("checkout");
    match &files["p2p.txt"] {
        CheckedOutEntry::File { data, .. } => {
            assert_eq!(data.expose_plaintext(), b"serverless iroh QUIC E2EE!\n");
        }
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }

    bob_node.shutdown();
    alice_node.shutdown();
    peer_node.shutdown();
}

#[test]
fn iroh_p2p_large_multi_mb_100_plus_chunks_regression() {
    let peer_dir = tempfile::tempdir().expect("peer");
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");

    let peer_node =
        AlphaP2pNode::start_blocking(Some([0x44u8; 32]), Some(peer_dir.path().to_path_buf()))
            .expect("peer node");
    let ticket = peer_node.ticket().expect("ticket");

    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let pw = b"p2p-large-secret";
    let mut rng_a = XorRng(0xA1FA_7001);
    let mut rng_b = XorRng(0xB0B0_7002);

    let mut alice =
        LocalRepo::init(alice_dir.path(), &mut rng_a, pw, argon, 1, true).expect("alice init");
    let ek = alice.active_epoch_keys().expect("ek");
    let alice_id = alice.keystore().get_identity_keys().expect("id");
    let pid = *alice.project_id();
    let main_ref = create_named_ref(
        &mut rng_a,
        &mut alice,
        &ek.metadata_key,
        &pid,
        "main",
        RefClass::Main,
        0,
    )
    .expect("ref");
    let bundle = alice.export_bundle(&mut rng_a).expect("bundle");
    let e0 = alice.keystore().get_epoch_secret(0).expect("e0");
    let mut bob = LocalRepo::import_bundle_into(
        bob_dir.path(),
        &mut rng_b,
        pw,
        argon,
        e0,
        alice_id.duplicate(),
        &bundle,
    )
    .expect("bob import");

    // 110 distinct pseudo-random files (~120+ chunks) totaling ~4.5 MiB
    let mut ws = BTreeMap::new();
    let mut expected_hashes = BTreeMap::new();
    let mut data_rng = XorRng(0xDEADBEEF_12345678);
    for i in 0..110usize {
        let mut buf = vec![0u8; 40 * 1024];
        data_rng.fill(&mut buf);
        expected_hashes.insert(
            format!("bulk/file_{i:03}.bin"),
            alpha_crypto::blake3_hash(&buf),
        );
        ws.insert(
            format!("bulk/file_{i:03}.bin"),
            WorkspaceEntry::File {
                data: buf,
                executable: false,
                media_hint: None,
            },
        );
    }
    let tree =
        build_tree_from_workspace(&mut alice, &ek, &AlphaIgnore::default(), &ws).expect("tree");
    let p = PrincipalKeys {
        identity_pubkey: alice_id.signing_public,
        device_pubkey: alice_id.agreement_public,
    };
    let (snap, _) = create_snapshot(
        &mut alice,
        &WallClock,
        &alice_id.signing_secret,
        p,
        p,
        tree,
        vec![],
        "110-file multi-MB commit".to_string(),
        None,
    )
    .expect("snap");

    let alice_node =
        AlphaP2pNode::start_blocking(Some([0x55u8; 32]), Some(alice_dir.path().to_path_buf()))
            .expect("alice node");
    let push_rep = alice_node
        .push_repo_to_ticket(&alice, &ticket, main_ref.ref_id, RefClass::Main, snap)
        .expect("large p2p push must not fail with ALPHA-E-NET-105");
    assert!(push_rep.uploaded_chunks >= 100);

    let bob_node =
        AlphaP2pNode::start_blocking(Some([0x66u8; 32]), Some(bob_dir.path().to_path_buf()))
            .expect("bob node");
    let pull_rep = bob_node
        .pull_repo_from_ticket(&mut bob, &ticket)
        .expect("large p2p pull must succeed");
    assert_eq!(pull_rep.applied_entries, 1);

    let files = checkout_snapshot(&bob, &snap).expect("checkout");
    for (path, exp_hash) in &expected_hashes {
        match &files[path] {
            CheckedOutEntry::File { data, .. } => {
                assert_eq!(
                    &alpha_crypto::blake3_hash(data.expose_plaintext()),
                    exp_hash
                );
            }
            CheckedOutEntry::Symlink { .. } => panic!("expected file"),
        }
    }

    bob_node.shutdown();
    alice_node.shutdown();
    peer_node.shutdown();
}

#[test]
fn auto_pull_clean_fast_forwards_and_dirty_returns_update_available() {
    use alpha_net::p2p::{sync_auto_pull, AutoPullOutcome};

    let peer_dir = tempfile::tempdir().expect("peer");
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");

    let peer_node =
        AlphaP2pNode::start_blocking(Some([0x71u8; 32]), Some(peer_dir.path().to_path_buf()))
            .expect("peer node");
    let ticket = peer_node.ticket().expect("ticket");

    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let pw = b"auto-pull-pw";
    let mut rng_a = XorRng(0xA1FA_7001);
    let mut rng_b = XorRng(0xB0B0_7002);

    let mut alice =
        LocalRepo::init(alice_dir.path(), &mut rng_a, pw, argon, 1, true).expect("alice init");
    let ek = alice.active_epoch_keys().expect("ek");
    let alice_id = alice.keystore().get_identity_keys().expect("id");
    let pid = *alice.project_id();
    let main_ref = create_named_ref(
        &mut rng_a,
        &mut alice,
        &ek.metadata_key,
        &pid,
        "main",
        RefClass::Main,
        0,
    )
    .expect("ref");
    let bundle = alice.export_bundle(&mut rng_a).expect("bundle");
    let e0 = alice.keystore().get_epoch_secret(0).expect("e0");
    let mut bob = LocalRepo::import_bundle_into(
        bob_dir.path(),
        &mut rng_b,
        pw,
        argon,
        e0,
        alice_id.duplicate(),
        &bundle,
    )
    .expect("bob import");

    let p = PrincipalKeys {
        identity_pubkey: alice_id.signing_public,
        device_pubkey: alice_id.agreement_public,
    };

    // v1 commit & push
    let mut ws1 = BTreeMap::new();
    ws1.insert(
        "doc.txt".to_string(),
        WorkspaceEntry::File {
            data: b"v1\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let t1 = build_tree_from_workspace(&mut alice, &ek, &AlphaIgnore::default(), &ws1).expect("t1");
    let (snap1, _) = create_snapshot(
        &mut alice,
        &WallClock,
        &alice_id.signing_secret,
        p,
        p,
        t1,
        vec![],
        "v1".to_string(),
        None,
    )
    .expect("snap1");

    let alice_node =
        AlphaP2pNode::start_blocking(Some([0x72u8; 32]), Some(alice_dir.path().to_path_buf()))
            .expect("alice node");
    alice_node
        .push_repo_to_ticket(&alice, &ticket, main_ref.ref_id, RefClass::Main, snap1)
        .expect("push v1");

    let bob_node =
        AlphaP2pNode::start_blocking(Some([0x73u8; 32]), Some(bob_dir.path().to_path_buf()))
            .expect("bob node");

    // Clean working tree -> WorkingTreeUpdated & materializes v1
    let res1 = sync_auto_pull(
        &bob_node,
        &mut bob,
        std::slice::from_ref(&ticket),
        None,
        false,
        |repo, _prev, next| {
            let files = checkout_snapshot(repo, &next).expect("checkout v1");
            if let CheckedOutEntry::File { data, .. } = &files["doc.txt"] {
                std::fs::write(bob_dir.path().join("doc.txt"), data.expose_plaintext()).unwrap();
            }
            Ok(())
        },
    )
    .expect("auto pull v1");
    assert_eq!(
        res1,
        AutoPullOutcome::WorkingTreeUpdated {
            new_head: snap1,
            snapshots_applied: 1,
        }
    );
    assert_eq!(
        std::fs::read(bob_dir.path().join("doc.txt")).unwrap(),
        b"v1\n"
    );

    // v2 commit & push from Alice
    let mut ws2 = BTreeMap::new();
    ws2.insert(
        "doc.txt".to_string(),
        WorkspaceEntry::File {
            data: b"v2\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let t2 = build_tree_from_workspace(&mut alice, &ek, &AlphaIgnore::default(), &ws2).expect("t2");
    let (snap2, _) = create_snapshot(
        &mut alice,
        &WallClock,
        &alice_id.signing_secret,
        p,
        p,
        t2,
        vec![snap1],
        "v2".to_string(),
        None,
    )
    .expect("snap2");
    alice_node
        .push_repo_to_ticket(&alice, &ticket, main_ref.ref_id, RefClass::Main, snap2)
        .expect("push v2");

    // Dirty working tree on Bob -> UpdateAvailable without clobbering local edit!
    std::fs::write(bob_dir.path().join("doc.txt"), b"local uncommitted edit\n").unwrap();
    let res2 = sync_auto_pull(
        &bob_node,
        &mut bob,
        std::slice::from_ref(&ticket),
        Some(snap1),
        true,
        |_repo, _prev, _next| panic!("must not overwrite dirty working tree"),
    )
    .expect("auto pull v2 dirty");
    assert_eq!(
        res2,
        AutoPullOutcome::UpdateAvailable {
            behind_count: 1,
            remote_head: snap2,
        }
    );
    assert_eq!(
        std::fs::read(bob_dir.path().join("doc.txt")).unwrap(),
        b"local uncommitted edit\n"
    );

    bob_node.shutdown();
    alice_node.shutdown();
    peer_node.shutdown();
}

#[test]
fn f1_2_no_number0_relay_by_default_and_alpn_alpha_sync_1() {
    assert_eq!(alpha_net::p2p::ALPHA_SYNC_ALPN, b"alpha/sync/1");
    let dir = tempfile::tempdir().unwrap();
    let node = AlphaP2pNode::start_blocking(Some([0x11u8; 32]), Some(dir.path().to_path_buf()))
        .expect("start node");
    assert!(
        node.relay_urls().is_empty(),
        "default P2P node must have zero relay URLs (ADR-0029)"
    );
    let ticket = node.ticket().expect("ticket");
    assert!(!ticket.contains("number0"));
    assert!(!ticket.contains("iroh.network"));
    let decoded = alpha_net::p2p::decode_ticket(&ticket).expect("decode");
    let has_relay_addr = decoded
        .endpoint_addr
        .addrs
        .iter()
        .any(|a| matches!(a, iroh::TransportAddr::Relay(_)));
    assert!(!has_relay_addr, "default ticket must contain no relay addr");
    node.shutdown();
}

#[test]
fn f1_2_unauthorized_expired_and_revoked_peers_dropped_before_first_frame() {
    use alpha_crypto::{ed25519_public_key, SecretKey, SUITE_ID_V1};
    use alpha_format::{NodeCert, SignedObject};
    use alpha_net::p2p::validate_node_cert;
    use alpha_node::NODE_CLASS_STORAGE;
    use std::collections::BTreeSet;

    let sk = SecretKey::from_bytes([0x22u8; 32]);
    let pk = ed25519_public_key(&sk);
    let now = 1_766_000_000_000u64;

    // Expired cert
    let expired = SignedObject::sign(
        SUITE_ID_V1,
        &sk,
        NodeCert {
            node_id: pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: pk,
            failure_domain: "fd".into(),
            not_before: now - 10_000,
            not_after: now - 1,
            capabilities: vec!["p2p".into()],
            network_id: [1u8; 16],
        },
    )
    .unwrap();
    assert!(validate_node_cert(&expired, Some(&pk), now, &BTreeSet::new()).is_err());

    // Wrong node_id binding
    let valid = SignedObject::sign(
        SUITE_ID_V1,
        &sk,
        NodeCert {
            node_id: pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: pk,
            failure_domain: "fd".into(),
            not_before: now - 10_000,
            not_after: now + 10_000,
            capabilities: vec!["p2p".into()],
            network_id: [1u8; 16],
        },
    )
    .unwrap();
    assert!(validate_node_cert(&valid, Some(&[0x99u8; 32]), now, &BTreeSet::new()).is_err());

    // Revoked peer dropped over live QUIC before any application frame
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let node_a = AlphaP2pNode::start_blocking(Some([0x33u8; 32]), Some(dir_a.path().to_path_buf()))
        .expect("node_a");
    let node_b = AlphaP2pNode::start_blocking(Some([0x44u8; 32]), Some(dir_b.path().to_path_buf()))
        .expect("node_b");
    node_a.revoke_peer(node_b.node_id());
    let ticket_a = node_a.ticket().expect("ticket_a");
    let err = node_b
        .query_peer_project_id(&ticket_a)
        .expect_err("revoked peer must be dropped before first frame");
    assert_eq!(err.code(), 101);
    node_b.shutdown();
    node_a.shutdown();
}
