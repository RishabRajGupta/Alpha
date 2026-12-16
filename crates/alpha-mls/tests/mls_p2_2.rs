//! P2-2 integration tests: Production `alpha-mls` Delivery Service (`ADR-0021`),
//! `StaleEpoch` CAS race + retry, 100-epoch catch-up, `KeyLogEntry` backwards recovery
//! (`ADR-0014`), `Remove` lockout, and `BadCredential` rejection on native and `wasm32`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_crypto::Rng;
use alpha_format::ObjectId;
use alpha_mls::group::{
    append_key_log_entry, recover_epoch_keys_from_keylog, AuthorizedRoster, MlsDeliveryService,
    MlsDevice, MlsError,
};
use alpha_proto::WireErrorCode;
use alpha_vcs::InMemoryVcsStore;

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

fn check_ds_keypackages_concurrent_stale_epoch_and_remove() {
    let pid = [0x44u8; 16];
    let mut ds = MlsDeliveryService::new();

    let alice_id = [0xA1u8; 32];
    let alice_dev = [0xA2u8; 32];
    let bob_id = [0xB1u8; 32];
    let bob_dev = [0xB2u8; 32];
    let carol_id = [0xC1u8; 32];
    let carol_dev = [0xC2u8; 32];

    let mut roster = AuthorizedRoster::default();
    roster.devices.insert(alice_dev, (alice_id, vec![1]));
    roster.devices.insert(bob_dev, (bob_id, vec![2]));
    roster.devices.insert(carol_dev, (carol_id, vec![3]));

    let mut alice = MlsDevice::new(alice_id, alice_dev, vec![1]).expect("alice");
    let mut bob = MlsDevice::new(bob_id, bob_dev, vec![2]).expect("bob");
    let mut carol = MlsDevice::new(carol_id, carol_dev, vec![3]).expect("carol");

    // Publish single-use KeyPackages; DS deletes each package when handed out.
    let bob_kps = bob.generate_key_packages(2).expect("bob kps");
    let carol_kps = carol.generate_key_packages(1).expect("carol kps");
    ds.publish_key_packages(pid, bob_dev, bob_kps);
    ds.publish_key_packages(pid, carol_dev, carol_kps);
    assert_eq!(ds.remaining_key_packages(&pid, &bob_dev), 2);

    // Epoch 0: Alice creates group.
    alice.create_group(pid).expect("create group");
    assert_eq!(alice.epoch(), 0);

    // Epoch 1: Alice adds Bob via DS.
    let bob_kp = ds.take_key_package(&pid, &bob_dev).expect("take bob kp");
    assert_eq!(ds.remaining_key_packages(&pid, &bob_dev), 1);
    let add_bob = alice.stage_add_member(&bob_kp).expect("stage add bob");
    let res1 = ds.submit_commit(
        pid,
        0,
        add_bob.commit_bytes,
        vec![(bob_dev, add_bob.welcome_bytes.expect("welcome"))],
    );
    assert!(res1.accepted);
    assert_eq!(res1.new_epoch, 1);
    alice.merge_pending_commit().expect("alice merge 1");

    let bob_welcome = ds.take_welcome(&pid, &bob_dev).expect("bob welcome");
    bob.join_from_welcome(&bob_welcome, &roster)
        .expect("bob join");
    assert!(ds.take_welcome(&pid, &bob_dev).is_none());

    let (_, ak1) = alice.derive_epoch_keys(&pid).expect("ak1");
    let (_, bk1) = bob.derive_epoch_keys(&pid).expect("bk1");
    assert_eq!(ak1.metadata_key, bk1.metadata_key);

    // Concurrent Commit race (v1.2 §1.10): Alice stages Add(Carol) AND Bob stages self-update at epoch 1!
    let carol_kp = ds.take_key_package(&pid, &carol_dev).expect("carol kp");
    let alice_race = alice.stage_add_member(&carol_kp).expect("alice race");
    let bob_race = bob.stage_self_update().expect("bob race");

    // Alice submits first -> wins epoch 2!
    let win = ds.submit_commit(
        pid,
        1,
        alice_race.commit_bytes,
        vec![(carol_dev, alice_race.welcome_bytes.expect("carol welcome"))],
    );
    assert!(win.accepted);
    assert_eq!(win.new_epoch, 2);
    alice.merge_pending_commit().expect("alice merge 2");

    // Bob submits second at stale source_epoch=1 -> DS rejects with StaleEpoch!
    let lose = ds.submit_commit(pid, 1, bob_race.commit_bytes, vec![]);
    assert!(!lose.accepted);
    assert_eq!(lose.error_code, Some(WireErrorCode::StaleEpoch));

    // Bob discards pending commit, fetches winning commit from DS, catches up to epoch 2, and retries!
    bob.discard_pending_commit().expect("discard");
    let missed = ds.get_commits(&pid, 1, 64).expect("get commits");
    assert_eq!(missed.len(), 1);
    bob.apply_commit_bytes(&missed[0], &roster)
        .expect("bob catch up");
    assert_eq!(bob.epoch(), 2);

    let bob_retry = bob.stage_self_update().expect("bob retry");
    let retry_res = ds.submit_commit(pid, 2, bob_retry.commit_bytes, vec![]);
    assert!(retry_res.accepted);
    assert_eq!(retry_res.new_epoch, 3);
    bob.merge_pending_commit().expect("bob merge 3");

    let carol_welcome = ds.take_welcome(&pid, &carol_dev).expect("carol welcome");
    carol
        .join_from_welcome(&carol_welcome, &roster)
        .expect("carol join");
    let commits_for_carol = ds.get_commits(&pid, 2, 64).expect("commits for carol");
    carol
        .apply_commit_bytes(&commits_for_carol[0], &roster)
        .expect("carol apply 3");
    alice
        .apply_commit_bytes(&commits_for_carol[0], &roster)
        .expect("alice apply 3");

    // Epoch 4: Alice removes Bob; Bob cannot follow epoch 4!
    let rm_bob = alice.stage_remove_device(&bob_dev).expect("remove bob");
    let rm_res = ds.submit_commit(pid, 3, rm_bob.commit_bytes.clone(), vec![]);
    assert!(rm_res.accepted);
    assert_eq!(rm_res.new_epoch, 4);
    alice.merge_pending_commit().expect("alice merge 4");
    carol
        .apply_commit_bytes(&rm_bob.commit_bytes, &roster)
        .expect("carol apply 4");

    assert!(
        bob.apply_commit_bytes(&rm_bob.commit_bytes, &roster)
            .is_err()
            || !bob.is_active()
    );

    // BadCredential check: an unauthorized device not in `roster` is rejected!
    let rogue_dev = [0xEEu8; 32];
    let rogue = MlsDevice::new([0xEF; 32], rogue_dev, vec![99]).expect("rogue");
    let rogue_kp = rogue.generate_key_packages(1).expect("rogue kp");
    let add_rogue = alice.stage_add_member(&rogue_kp[0]).expect("stage rogue");
    alice.discard_pending_commit().expect("discard rogue");
    assert_eq!(
        carol.apply_commit_bytes(&add_rogue.commit_bytes, &roster),
        Err(MlsError::BadCredential)
    );
}

fn check_100_epoch_catchup_and_keylog_history() {
    let pid = [0x88u8; 16];
    let mut rng = XorRng(0x2026_1216_5555_1111);
    let mut ds = MlsDeliveryService::new();
    let mut objects = InMemoryVcsStore::new();

    let alice_id = [0x11u8; 32];
    let alice_dev = [0x12u8; 32];
    let bob_id = [0x21u8; 32];
    let bob_dev = [0x22u8; 32];

    let mut roster = AuthorizedRoster::default();
    roster.devices.insert(alice_dev, (alice_id, vec![1]));
    roster.devices.insert(bob_dev, (bob_id, vec![2]));

    let mut alice = MlsDevice::new(alice_id, alice_dev, vec![1]).expect("alice");
    let mut bob = MlsDevice::new(bob_id, bob_dev, vec![2]).expect("bob");
    alice.create_group(pid).expect("create");

    let (_, mut prev_keys) = alice.derive_epoch_keys(&pid).expect("e0 keys");
    let e0_keys = prev_keys.clone_for_test_or_keep();
    let _ = e0_keys;
    let mut keylog_head: Option<ObjectId> = None;
    let mut expected_e0_meta = prev_keys.metadata_key.expose_secret().to_owned();
    let mut expected_e0_dedup = prev_keys.dedup_secret.expose_secret().to_owned();

    // Advance 30 epochs (and verify pagination <= 64 + backwards keylog chain);
    // test 100 epochs on native and 20 on wasm32 or 100 on both?
    // 100 OpenMLS self-updates on 1-member group is super fast (<100ms)!
    let total_epochs = 100u64;
    for ep in 1..=total_epochs {
        let upd = alice.stage_self_update().expect("self update");
        let res = ds.submit_commit(pid, ep - 1, upd.commit_bytes, vec![]);
        assert!(res.accepted);
        alice.merge_pending_commit().expect("merge");

        let (_, new_keys) = alice.derive_epoch_keys(&pid).expect("new keys");
        let kl_id = append_key_log_entry(
            &mut rng,
            &mut objects,
            ep,
            keylog_head,
            &prev_keys,
            &new_keys,
        )
        .expect("append keylog");
        keylog_head = Some(kl_id);
        prev_keys = new_keys;
    }
    assert_eq!(alice.epoch(), total_epochs);

    // Add Bob at epoch 101 -> Bob joins at 101 and recovers epoch 0 keys via KeyLogEntry chain!
    let bob_kps = bob.generate_key_packages(1).expect("bob kp");
    let add_bob = alice.stage_add_member(&bob_kps[0]).expect("add bob");
    let res = ds.submit_commit(
        pid,
        total_epochs,
        add_bob.commit_bytes,
        vec![(bob_dev, add_bob.welcome_bytes.expect("welcome"))],
    );
    assert!(res.accepted);
    alice.merge_pending_commit().expect("merge 101");
    let (_, e101_keys) = alice.derive_epoch_keys(&pid).expect("e101 keys");
    let kl_101 = append_key_log_entry(
        &mut rng,
        &mut objects,
        total_epochs + 1,
        keylog_head,
        &prev_keys,
        &e101_keys,
    )
    .expect("append 101");

    let welcome = ds.take_welcome(&pid, &bob_dev).expect("welcome");
    bob.join_from_welcome(&welcome, &roster).expect("bob join");
    let (_, bob_e101_keys) = bob.derive_epoch_keys(&pid).expect("bob e101");
    assert_eq!(bob_e101_keys.metadata_key, e101_keys.metadata_key);

    // Bob walks KeyLogEntry chain 101 -> 0!
    let recovered_e0 =
        recover_epoch_keys_from_keylog(&objects, Some(kl_101), total_epochs + 1, &bob_e101_keys, 0)
            .expect("recover e0");
    assert_eq!(recovered_e0.metadata_key.expose_secret(), &expected_e0_meta);
    assert_eq!(
        recovered_e0.dedup_secret.expose_secret(),
        &expected_e0_dedup
    );
    expected_e0_meta.fill(0);
    expected_e0_dedup.fill(0);

    // Tampered / reordered KeyLogEntry chain is rejected!
    assert_eq!(
        recover_epoch_keys_from_keylog(
            &objects,
            keylog_head, // wrong head for epoch 101!
            total_epochs + 1,
            &bob_e101_keys,
            0,
        )
        .err(),
        Some(MlsError::KeyLogBroken)
    );

    // Paginated `GetCommits` (limit <= 64) catches up across 100+ commits!
    let page1 = ds.get_commits(&pid, 0, 64).expect("page 1");
    let page2 = ds.get_commits(&pid, 64, 64).expect("page 2");
    assert_eq!(page1.len(), 64);
    assert_eq!(page2.len(), 37);
    assert_eq!(
        ds.get_commits(&pid, 0, 65).err(),
        Some(MlsError::CommitLimitExceeded(65))
    );
}

trait EpochKeysExt {
    fn clone_for_test_or_keep(&self) -> Self;
}
impl EpochKeysExt for alpha_crypto::EpochKeys {
    fn clone_for_test_or_keep(&self) -> Self {
        Self {
            metadata_key: self.metadata_key.duplicate(),
            dedup_secret: self.dedup_secret.duplicate(),
            blind_id_key: self.blind_id_key.duplicate(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn ds_keypackages_concurrent_stale_epoch_and_remove_native() {
        check_ds_keypackages_concurrent_stale_epoch_and_remove();
    }

    #[test]
    fn catchup_100_epochs_and_keylog_history_native() {
        check_100_epoch_catchup_and_keylog_history();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn ds_keypackages_concurrent_stale_epoch_and_remove_wasm32() {
        check_ds_keypackages_concurrent_stale_epoch_and_remove();
    }

    #[wasm_bindgen_test]
    fn catchup_100_epochs_and_keylog_history_wasm32() {
        check_100_epoch_catchup_and_keylog_history();
    }
}
