//! P2-5 integration tests: `alpha-net` Alice <-> Bob sync over `/alpha/sync/1`,
//! `ReplicaReceipt` diversity (`ADR-0008`), `ADR-0004` Amber -> Healthy promotion,
//! concurrent branch merge reconciliation, and chaos partition recovery.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;

use alpha_authority::AuthorityGroup;
use alpha_crypto::{derive_epoch_keys, ed25519_generate, Clock, EpochSecret, Rng, SUITE_ID_V1};
use alpha_format::{NodeCert, PrincipalKeys, RefClass, SignedObject};
use alpha_net::{
    pull_from_network, push_snapshot_to_network, reconcile_heads, InProcessSyncTransport, NetError,
    ReconcileOutcome,
};
use alpha_node::{InMemoryNodeStorage, StorageNode, NODE_CLASS_STORAGE};
use alpha_refs::{InMemoryRefStore, RefLogStateMachine};
use alpha_store::DurabilityState;
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, create_snapshot, AlphaIgnore, CheckedOutEntry,
    ChunkSource, InMemoryVcsStore, ObjectStore, VcsError, WorkspaceEntry,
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

struct LocalClientStore {
    vcs: InMemoryVcsStore,
    refs: InMemoryRefStore,
}

impl LocalClientStore {
    fn new() -> Self {
        Self {
            vcs: InMemoryVcsStore::new(),
            refs: InMemoryRefStore::new(),
        }
    }
}

impl ChunkSource for LocalClientStore {
    fn put_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), VcsError> {
        self.vcs.put_chunk(chunk_id, stored)
    }
    fn get_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, VcsError> {
        self.vcs.get_chunk(chunk_id)
    }
    fn has_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, VcsError> {
        self.vcs.has_chunk(chunk_id)
    }
}

impl ObjectStore for LocalClientStore {
    fn put_object_bytes(
        &mut self,
        id: alpha_format::ObjectId,
        bytes: &[u8],
    ) -> Result<(), VcsError> {
        self.vcs.put_object_bytes(id, bytes)
    }
    fn get_object_bytes(&self, id: &alpha_format::ObjectId) -> Result<Vec<u8>, VcsError> {
        self.vcs.get_object_bytes(id)
    }
    fn has_object(&self, id: &alpha_format::ObjectId) -> Result<bool, VcsError> {
        self.vcs.has_object(id)
    }
    fn pin_root(&mut self, root_id: alpha_format::ObjectId) -> Result<(), VcsError> {
        self.vcs.pin_root(root_id)
    }
    fn unpin_root(&mut self, root_id: &alpha_format::ObjectId) -> Result<bool, VcsError> {
        self.vcs.unpin_root(root_id)
    }
    fn pinned_roots(&self) -> Result<Vec<alpha_format::ObjectId>, VcsError> {
        self.vcs.pinned_roots()
    }
}

impl alpha_refs::RefStore for LocalClientStore {
    fn put_ref_meta_ciphertext(
        &mut self,
        ref_id: alpha_refs::RefId,
        ct: &[u8],
    ) -> Result<(), alpha_refs::RefsError> {
        self.refs.put_ref_meta_ciphertext(ref_id, ct)
    }
    fn get_ref_meta_ciphertext(
        &self,
        ref_id: &alpha_refs::RefId,
    ) -> Result<Vec<u8>, alpha_refs::RefsError> {
        self.refs.get_ref_meta_ciphertext(ref_id)
    }
    fn delete_ref_meta_ciphertext(
        &mut self,
        ref_id: &alpha_refs::RefId,
    ) -> Result<bool, alpha_refs::RefsError> {
        self.refs.delete_ref_meta_ciphertext(ref_id)
    }
    fn list_ref_ids(&self) -> Result<Vec<alpha_refs::RefId>, alpha_refs::RefsError> {
        self.refs.list_ref_ids()
    }
    fn append_reflog_bytes(&mut self, seq: u64, bytes: &[u8]) -> Result<(), alpha_refs::RefsError> {
        self.refs.append_reflog_bytes(seq, bytes)
    }
    fn list_reflog_bytes(&self) -> Result<Vec<Vec<u8>>, alpha_refs::RefsError> {
        self.refs.list_reflog_bytes()
    }
}

#[test]
fn alice_push_bob_pull_durability_promotion_and_reconcile() {
    let mut rng = XorRng(0x2026_1216_AE70_0005);
    let now_ms = 1_766_500_000_000u64;
    let project_id = [0x66u8; 16];
    let network_id = [0x77u8; 16];

    let (root_sk, root_pk) = ed25519_generate(&mut rng);
    let (auth1_sk, auth1_pk) = ed25519_generate(&mut rng);
    let (auth2_sk, auth2_pk) = ed25519_generate(&mut rng);
    let auth_pks = [auth1_pk, auth2_pk];
    let mut authority =
        AuthorityGroup::new(FixedClock(now_ms), root_pk, vec![auth1_sk, auth2_sk], 2)
            .expect("authority");

    let (n1_sk, n1_pk) = ed25519_generate(&mut rng);
    let (n2_sk, n2_pk) = ed25519_generate(&mut rng);
    let mut node1 = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), n1_sk);
    let mut node2 = StorageNode::new(InMemoryNodeStorage::new(), FixedClock(now_ms), n2_sk);

    let mut certs = BTreeMap::new();
    for (nid, domain) in [(n1_pk, "us-east-1"), (n2_pk, "eu-west-1")] {
        let cert = SignedObject::sign(
            SUITE_ID_V1,
            &root_sk,
            NodeCert {
                node_id: nid,
                class_bits: NODE_CLASS_STORAGE,
                operator_identity: nid,
                failure_domain: domain.into(),
                not_before: now_ms - 10_000,
                not_after: now_ms + 1_000_000,
                capabilities: vec!["storage".into()],
                network_id,
            },
        )
        .expect("cert");
        authority.register_node_cert(cert.clone()).expect("reg");
        certs.insert(nid, cert);
    }

    let (alice_sk, alice_pk) = ed25519_generate(&mut rng);
    let (_bob_sk, bob_pk) = ed25519_generate(&mut rng);
    authority.set_trusted_authors(vec![alice_pk, bob_pk]);

    let es = EpochSecret::from_rng(&mut rng);
    let ek = derive_epoch_keys(SUITE_ID_V1, &es, &project_id).expect("ek");

    let mut alice_store = LocalClientStore::new();
    let mut alice_sm = RefLogStateMachine::new(project_id);
    let main_ref = [0x01u8; 16];

    let mut ws1 = BTreeMap::new();
    ws1.insert(
        "src/main.rs".into(),
        WorkspaceEntry::File {
            data: b"fn main() { println!(\"hello alpha\"); }\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let t1 = build_tree_from_workspace(&mut alice_store, &ek, &AlphaIgnore::default(), &ws1)
        .expect("t1");
    let principal = PrincipalKeys {
        identity_pubkey: alice_pk,
        device_pubkey: alice_pk,
    };
    let (s1, _) = create_snapshot(
        &mut alice_store,
        &FixedClock(now_ms),
        &alice_sk,
        principal,
        principal,
        t1,
        vec![],
        "first networked snapshot".into(),
        None,
    )
    .expect("s1");

    // Chaos partition test: when storage nodes are unreachable (`drop_storage = true`), push fails cleanly!
    {
        let mut nodes_map = BTreeMap::new();
        nodes_map.insert(n1_pk, &mut node1);
        let mut partitioned = InProcessSyncTransport {
            authority: &mut authority,
            storage_nodes: nodes_map,
            drop_storage: true,
        };
        assert_eq!(
            push_snapshot_to_network(
                &mut partitioned,
                &alice_store,
                &mut rng,
                &alice_sk,
                &ek,
                project_id,
                main_ref,
                RefClass::Main,
                None,
                s1,
                &mut alice_sm,
                0,
                now_ms,
                2,
                true,
                &certs,
                &root_pk,
                &auth_pks,
                2,
            )
            .err(),
            Some(NetError::TransportFailed)
        );
    }

    // Push with 2 storage nodes in distinct failure domains -> Healthy (`ADR-0004` & `ADR-0008`)!
    let push_report = {
        let mut nodes_map = BTreeMap::new();
        nodes_map.insert(n1_pk, &mut node1);
        nodes_map.insert(n2_pk, &mut node2);
        let mut transport = InProcessSyncTransport {
            authority: &mut authority,
            storage_nodes: nodes_map,
            drop_storage: false,
        };
        push_snapshot_to_network(
            &mut transport,
            &alice_store,
            &mut rng,
            &alice_sk,
            &ek,
            project_id,
            main_ref,
            RefClass::Main,
            None,
            s1,
            &mut alice_sm,
            0,
            now_ms,
            2,
            true,
            &certs,
            &root_pk,
            &auth_pks,
            2,
        )
        .expect("push s1")
    };
    assert_eq!(push_report.seq, 1);
    assert_eq!(push_report.durability.state(), DurabilityState::Healthy);
    assert_eq!(push_report.durability.state().cli_exit_code(), 0);

    // Bob pulls from the network into an empty store and checks out `src/main.rs`!
    let mut bob_store = LocalClientStore::new();
    let mut bob_sm = RefLogStateMachine::new(project_id);
    let pull_report = {
        let mut nodes_map = BTreeMap::new();
        nodes_map.insert(n1_pk, &mut node1);
        nodes_map.insert(n2_pk, &mut node2);
        let mut transport = InProcessSyncTransport {
            authority: &mut authority,
            storage_nodes: nodes_map,
            drop_storage: false,
        };
        pull_from_network(
            &mut transport,
            &mut bob_store,
            &ek,
            project_id,
            &mut bob_sm,
            &auth_pks,
            2,
            now_ms,
        )
        .expect("bob pull")
    };
    assert_eq!(pull_report.applied_entries, 1);
    assert_eq!(bob_sm.head(&main_ref), Some((RefClass::Main, s1)));
    let bob_files = checkout_snapshot(&bob_store, &s1).expect("bob checkout");
    match &bob_files["src/main.rs"] {
        CheckedOutEntry::File { data, .. } => {
            assert_eq!(
                data.expose_plaintext(),
                b"fn main() { println!(\"hello alpha\"); }\n"
            );
        }
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }

    // Reconcile concurrent branches: Alice edits `a.txt`, Bob edits `b.txt` -> clean 3-way merge!
    let mut ws_a = ws1.clone();
    ws_a.insert(
        "a.txt".into(),
        WorkspaceEntry::File {
            data: b"alice".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let t_a =
        build_tree_from_workspace(&mut bob_store, &ek, &AlphaIgnore::default(), &ws_a).expect("ta");
    let (s_a, _) = create_snapshot(
        &mut bob_store,
        &FixedClock(now_ms),
        &alice_sk,
        principal,
        principal,
        t_a,
        vec![s1],
        "alice branch".into(),
        None,
    )
    .expect("sa");

    let mut ws_b = ws1;
    ws_b.insert(
        "b.txt".into(),
        WorkspaceEntry::File {
            data: b"bob".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let t_b =
        build_tree_from_workspace(&mut bob_store, &ek, &AlphaIgnore::default(), &ws_b).expect("tb");
    let (s_b, _) = create_snapshot(
        &mut bob_store,
        &FixedClock(now_ms),
        &alice_sk,
        principal,
        principal,
        t_b,
        vec![s1],
        "bob branch".into(),
        None,
    )
    .expect("sb");

    match reconcile_heads(&mut bob_store, s_a, s_b).expect("reconcile") {
        ReconcileOutcome::Merged(m) => assert!(m.is_clean()),
        other => panic!("expected clean merge, got {other:?}"),
    }
}
