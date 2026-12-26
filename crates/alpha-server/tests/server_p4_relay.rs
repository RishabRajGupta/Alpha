//! P4 integration test: live TCP `alpha-server` relay + `HttpSyncTransport` multi-repo
//! push/pull, zero-knowledge `/v1/inbox` delivery, and `/v1/share` `GuestGrant` download enforcement.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_collab::{
    issue_guest_grant, open_inbox_message, seal_inbox_message, ContributionPayload,
    EncryptedInboxMessage,
};
use alpha_crypto::{Argon2idParams, Clock, Rng};
use alpha_format::{encode_canonical, ObjectId, PrincipalKeys, RefClass};
use alpha_net::{
    http_fetch_health, http_fetch_share, http_get_inbox, http_post_inbox, http_register_share,
    parse_remote_health, pull_from_network, push_snapshot_to_network, HttpSyncTransport,
};
use alpha_refs::{create_named_ref, KeyStore, RefLogStateMachine};
use alpha_server::{spawn_server, ServerConfig};
use alpha_store::{DurabilityState, LocalRepo};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_tcp_multi_repo_sync_inbox_and_guest_share() {
    let srv1_dir = tempfile::tempdir().expect("srv1");
    let srv2_dir = tempfile::tempdir().expect("srv2");
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");

    let argon = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let mut rng_a = XorRng(0xA1FA_4001);
    let mut rng_b = XorRng(0xB0B0_4002);
    let pw = b"remote-relay-pw";

    // Alice initializes LocalRepo and exports bundle for Bob
    let mut alice =
        LocalRepo::init(alice_dir.path(), &mut rng_a, pw, argon, 2, true).expect("alice init");
    let ek = alice.active_epoch_keys().expect("ek");
    let alice_id = alice.keystore().get_identity_keys().expect("alice id");

    let loop_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut cfg1 = ServerConfig::from_data_dir(
        loop_addr,
        srv1_dir.path().to_path_buf(),
        "us-east-1".to_string(),
    );
    cfg1.trusted_authors = vec![alice_id.signing_public];
    let mut cfg2 = ServerConfig::from_data_dir(
        loop_addr,
        srv2_dir.path().to_path_buf(),
        "eu-west-1".to_string(),
    );
    cfg2.auth_secret = cfg1.auth_secret.duplicate();
    cfg2.trusted_authors = vec![alice_id.signing_public];
    let (addr1, _h1) = spawn_server(cfg1).await.expect("spawn srv1");
    let (addr2, _h2) = spawn_server(cfg2).await.expect("spawn srv2");

    let url1 = format!("http://{addr1}");
    let url2 = format!("http://{addr2}");

    // Run blocking ureq / LocalRepo sync in spawn_blocking so tokio runtime keeps serving!
    let result = tokio::task::spawn_blocking(move || {
        let h1 = http_fetch_health(&url1).expect("health1");
        let h2 = http_fetch_health(&url2).expect("health2");
        let (nid1, auth_pk1, cert1) = parse_remote_health(&h1).expect("parse1");
        let (nid2, _auth_pk2, cert2) = parse_remote_health(&h2).expect("parse2");

        let mut certs = BTreeMap::new();
        certs.insert(nid1, cert1);
        certs.insert(nid2, cert2);

        let mut storage_urls = BTreeMap::new();
        storage_urls.insert(nid1, url1.clone());
        storage_urls.insert(nid2, url2.clone());

        let project_id = *alice.project_id();
        let main_meta = create_named_ref(
            &mut rng_a,
            &mut alice,
            &ek.metadata_key,
            &project_id,
            "main",
            RefClass::Main,
            0,
        )
        .expect("main ref");
        let bundle_bytes = alice.export_bundle(&mut rng_a).expect("bundle");

        // Bob imports bundle into a completely separate LocalRepo directory
        let e0 = alice.keystore().get_epoch_secret(0).expect("e0");
        let mut bob = LocalRepo::import_bundle_into(
            bob_dir.path(),
            &mut rng_b,
            pw,
            argon,
            e0,
            alice_id.duplicate(),
            &bundle_bytes,
        )
        .expect("bob import");

        // Alice commits a file and pushes over real HTTP to both alpha-server nodes
        let mut ws = BTreeMap::new();
        ws.insert(
            "remote.txt".to_string(),
            WorkspaceEntry::File {
                data: b"hello over real TCP HTTP relay!\n".to_vec(),
                executable: false,
                media_hint: None,
            },
        );
        let tree_id =
            build_tree_from_workspace(&mut alice, &ek, &AlphaIgnore::default(), &ws).expect("tree");
        let principal = PrincipalKeys {
            identity_pubkey: alice_id.signing_public,
            device_pubkey: alice_id.agreement_public,
        };
        let now_ms = WallClock.now_ms();
        let (snap_id, _) = create_snapshot(
            &mut alice,
            &WallClock,
            &alice_id.signing_secret,
            principal,
            principal,
            tree_id,
            vec![],
            "remote push commit".to_string(),
            None,
        )
        .expect("snap");

        let mut alice_sm = RefLogStateMachine::new(project_id);
        let mut transport_a = HttpSyncTransport::new(url1.clone(), storage_urls.clone());
        let push_rep = push_snapshot_to_network(
            &mut transport_a,
            &alice,
            &mut rng_a,
            &alice_id.signing_secret,
            &ek,
            project_id,
            main_meta.ref_id,
            RefClass::Main,
            None,
            snap_id,
            &mut alice_sm,
            0,
            now_ms,
            2,
            true,
            &certs,
            &auth_pk1,
            &[auth_pk1],
            1,
        )
        .expect("http push");
        assert_eq!(push_rep.durability.state(), DurabilityState::Healthy);

        // Bob pulls over HTTP from the relay & storage nodes and checks out remote.txt
        let mut bob_sm = RefLogStateMachine::new(project_id);
        let mut transport_b = HttpSyncTransport::new(url1.clone(), storage_urls);
        let pull_rep = pull_from_network(
            &mut transport_b,
            &mut bob,
            &ek,
            project_id,
            &mut bob_sm,
            &[auth_pk1],
            1,
            now_ms,
        )
        .expect("http pull");
        assert_eq!(pull_rep.applied_entries, 1);

        let files = checkout_snapshot(&bob, &snap_id).expect("bob checkout");
        match &files["remote.txt"] {
            CheckedOutEntry::File { data, .. } => {
                assert_eq!(
                    data.expose_plaintext(),
                    b"hello over real TCP HTTP relay!\n"
                );
            }
            CheckedOutEntry::Symlink { .. } => panic!("expected file"),
        }

        // Bob posts an encrypted inbox message to `/v1/inbox/{repo_id}` and Alice opens it
        let contrib = ContributionPayload {
            id: [0x33u8; 16],
            target_branch: "main".to_string(),
            message: "remote HTTP contribution".to_string(),
            snapshot_id: snap_id,
            bundle_bytes: b"PATCH_BYTES".to_vec(),
            timestamp_ms: now_ms,
        };
        let sealed = seal_inbox_message(
            &mut rng_b,
            &alice_id.signing_secret,
            alice_id.agreement_public,
            &contrib,
        )
        .expect("seal");
        let wire = sealed.to_cbor_bytes().expect("wire");
        http_post_inbox(&url1, "repo-alpha", &wire).expect("post inbox");
        let fetched_inbox = http_get_inbox(&url1, "repo-alpha").expect("get inbox");
        assert_eq!(fetched_inbox.len(), 1);
        let dec = open_inbox_message(
            &alice_id.agreement_secret,
            &EncryptedInboxMessage::from_cbor_bytes(&fetched_inbox[0]).expect("dec"),
        )
        .expect("open");
        assert_eq!(dec.payload.message, "remote HTTP contribution");

        // GuestGrant share link: 1 download succeeds, 2nd fails with quota exceeded
        let grant = issue_guest_grant(
            &alice_id.signing_secret,
            alice_id.signing_public,
            snap_id,
            Vec::new(),
            now_ms + 60_000,
            1,
        )
        .expect("grant");
        let grant_bytes = encode_canonical(&grant.to_cbor()).expect("cbor");
        let share_url =
            http_register_share(&url1, &grant_bytes, b"ENCRYPTED_SHARED_ARCHIVE").expect("share");
        let downloaded = http_fetch_share(&share_url).expect("first download");
        assert_eq!(downloaded, b"ENCRYPTED_SHARED_ARCHIVE");
        assert!(http_fetch_share(&share_url).is_err());

        let _ = fs::metadata(alice_dir.path());
        let _ = ObjectId::from_canonical_body_bytes(b"done");
    })
    .await;

    result.expect("blocking task");
}
