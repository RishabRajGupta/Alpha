//! P1-2 integration tests: `alpha-refs` LocalEpoch (`ADR-0009`), KeyLogEntry chain (`ADR-0014`),
//! random 128-bit `RefId` & encrypted `RefMeta` (`ADR-0002`), and `RefLogEntry` /
//! `SequencedRefLogEntry` CAS state-machine validation.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_crypto::{derive_epoch_keys, ed25519_generate, EpochSecret, Rng, SUITE_ID_V1};
use alpha_format::{
    ObjectId, ObjectSchema, RaftLogPos, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry,
    SignedObject,
};
use alpha_refs::{
    create_named_ref, init_local_epoch, open_key_log_entry, rename_named_ref, resolve_ref_by_name,
    seal_key_log_entry, InMemoryKeyStore, InMemoryRefStore, KeyStore, RefLogStateMachine, RefStore,
    RefsError, MAX_CLOCK_SKEW_MS,
};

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

fn check_local_epoch_and_keylog_chain() {
    let mut rng = XorRng(0xA1B2_C3D4_E5F6_0718);
    let project_id = [0x31u8; 16];
    let mut ks = InMemoryKeyStore::new();

    // ADR-0009: epoch 0 LocalEpoch uses exact Format v1 §4 derivation.
    let e0_keys = init_local_epoch(&mut rng, &mut ks, &project_id).expect("init local epoch");
    assert_eq!(ks.current_epoch().expect("curr epoch"), 0);
    let stored_e0 = ks.get_epoch_secret(0).expect("get e0");
    let rederived_e0 = derive_epoch_keys(SUITE_ID_V1, &stored_e0, &project_id).expect("rederive");
    assert_eq!(e0_keys.metadata_key, rederived_e0.metadata_key);
    assert_eq!(e0_keys.dedup_secret, rederived_e0.dedup_secret);
    assert_eq!(e0_keys.blind_id_key, rederived_e0.blind_id_key);

    // ADR-0014: epoch 0 -> 1 -> 2 KeyLogEntry backwards chain.
    let es1 = EpochSecret::from_rng(&mut rng);
    let e1_keys = derive_epoch_keys(SUITE_ID_V1, &es1, &project_id).expect("e1 keys");
    let kl1 = seal_key_log_entry(&mut rng, 1, None, &e0_keys, &e1_keys.metadata_key)
        .expect("seal keylog 1");
    let kl1_id = kl1.object_id().expect("kl1 id");

    let es2 = EpochSecret::from_rng(&mut rng);
    let e2_keys = derive_epoch_keys(SUITE_ID_V1, &es2, &project_id).expect("e2 keys");
    let kl2 = seal_key_log_entry(&mut rng, 2, Some(kl1_id), &e1_keys, &e2_keys.metadata_key)
        .expect("seal keylog 2");

    // Member at epoch 2 walks backwards 2 -> 1 -> 0.
    let (prev_id_from_2, recovered_e1) =
        open_key_log_entry(&kl2, &e2_keys.metadata_key).expect("open kl2");
    assert_eq!(prev_id_from_2, Some(kl1_id));
    assert_eq!(recovered_e1.metadata_key, e1_keys.metadata_key);
    assert_eq!(recovered_e1.dedup_secret, e1_keys.dedup_secret);
    assert_eq!(recovered_e1.blind_id_key, e1_keys.blind_id_key);

    let (prev_id_from_1, recovered_e0) =
        open_key_log_entry(&kl1, &recovered_e1.metadata_key).expect("open kl1");
    assert_eq!(prev_id_from_1, None);
    assert_eq!(recovered_e0.metadata_key, e0_keys.metadata_key);
    assert_eq!(recovered_e0.dedup_secret, e0_keys.dedup_secret);
    assert_eq!(recovered_e0.blind_id_key, e0_keys.blind_id_key);

    // Wrong metadata key cannot unwrap KeyLogEntry.
    assert!(open_key_log_entry(&kl2, &e0_keys.metadata_key).is_err());
}

fn check_encrypted_refmeta_and_random_ref_ids() {
    let mut rng = XorRng(0x55AA_55AA_1234_9876);
    let project_id = [0x42u8; 16];
    let mut ks = InMemoryKeyStore::new();
    let epoch_keys = init_local_epoch(&mut rng, &mut ks, &project_id).expect("epoch 0");
    let mut refs = InMemoryRefStore::new();

    let secret_branch = "feature/confidential-quantum-roadmap";
    let meta = create_named_ref(
        &mut rng,
        &mut refs,
        &epoch_keys.metadata_key,
        &project_id,
        secret_branch,
        RefClass::Side,
        1_765_900_000_000,
    )
    .expect("create named ref");
    assert_ne!(meta.ref_id, [0u8; 16]);

    // Ciphertext in RefStore leaks zero bytes of the human-readable branch name!
    let raw_ct = refs
        .get_ref_meta_ciphertext(&meta.ref_id)
        .expect("raw refmeta ct");
    assert!(!contains_subslice(&raw_ct, secret_branch.as_bytes()));

    // Duplicate ref name rejected without leaking the branch name in the error string.
    let dup_err = create_named_ref(
        &mut rng,
        &mut refs,
        &epoch_keys.metadata_key,
        &project_id,
        secret_branch,
        RefClass::Side,
        1_765_900_001_000,
    )
    .expect_err("duplicate name");
    assert_eq!(dup_err, RefsError::RefAlreadyExists);
    let err_str = dup_err.to_string();
    assert!(err_str.starts_with(&format!("ALPHA-E-REFS-{:03}", dup_err.code())));
    assert!(!err_str.contains("confidential"));

    // ADR-0002: Renaming updates ONLY RefMeta; 128-bit `ref_id` is preserved!
    let renamed_branch = "feature/launched-v1";
    let renamed = rename_named_ref(
        &mut rng,
        &mut refs,
        &epoch_keys.metadata_key,
        &project_id,
        &meta.ref_id,
        renamed_branch,
    )
    .expect("rename ref");
    assert_eq!(renamed.ref_id, meta.ref_id);
    assert_eq!(renamed.name, renamed_branch);
    assert_eq!(
        resolve_ref_by_name(&refs, &epoch_keys.metadata_key, &project_id, secret_branch),
        Err(RefsError::RefNotFound)
    );
    let resolved =
        resolve_ref_by_name(&refs, &epoch_keys.metadata_key, &project_id, renamed_branch)
            .expect("resolve renamed");
    assert_eq!(resolved.ref_id, meta.ref_id);
}

fn make_entry(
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
        manifest_chunk_ids: vec![[0xAA; 32]],
        manifest_ptr_ct: vec![0xBB; 40],
        replica_receipts_digest: [0xCC; 32],
        epoch,
        ancestry_attestation: None,
    }
}

fn check_reflog_and_sequenced_state_machine() {
    let mut rng = XorRng(0xDEAD_C0DE_2026_1216);
    let project_id = [0x77u8; 16];
    let (author_sk, _author_pk) = ed25519_generate(&mut rng);
    let (auth1_sk, auth1_pk) = ed25519_generate(&mut rng);
    let (auth2_sk, auth2_pk) = ed25519_generate(&mut rng);
    let (_auth3_sk, auth3_pk) = ed25519_generate(&mut rng);
    let (rogue_sk, _rogue_pk) = ed25519_generate(&mut rng);
    let authority_roster = [auth1_pk, auth2_pk, auth3_pk];

    let main_ref = [0x01u8; 16];
    let side_ref = [0x02u8; 16];
    let snap1 = ObjectId::from([0x11u8; 32]);
    let snap2 = ObjectId::from([0x22u8; 32]);
    let snap3 = ObjectId::from([0x33u8; 32]);
    let t0 = 1_765_900_000_000u64;

    let mut sm = RefLogStateMachine::new(project_id);
    let mut ref_store = InMemoryRefStore::new();

    // Entry 1 (seq=1, prev_hash=0, epoch=0): create `main_ref` -> snap1.
    let e1 = make_entry(
        project_id,
        1,
        [0u8; 32],
        vec![RefUpdate {
            ref_id: main_ref,
            ref_class: RefClass::Main,
            old_target: None,
            new_target: Some(snap1),
        }],
        t0,
        0,
    );
    let s1 = SignedObject::sign(SUITE_ID_V1, &author_sk, e1).expect("sign e1");
    sm.apply_signed_entry(&s1, t0).expect("apply e1");
    ref_store
        .append_reflog_bytes(1, &s1.encode().expect("enc e1"))
        .expect("store e1");
    assert_eq!(sm.last_seq(), 1);
    assert_eq!(sm.head(&main_ref), Some((RefClass::Main, snap1)));

    let h1 = *sm.last_body_hash();

    // Reject wrong project_id
    let bad_proj = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            [0x99; 16],
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            t0 + 1000,
            0,
        ),
    )
    .expect("sign bad proj");
    assert_eq!(
        sm.apply_signed_entry(&bad_proj, t0 + 1000),
        Err(RefsError::ProjectIdMismatch)
    );

    // Reject rollback / skipped seq (`seq = 1` or `seq = 3` when expecting `2`)
    let bad_seq = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            project_id,
            3,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            t0 + 1000,
            0,
        ),
    )
    .expect("sign bad seq");
    assert_eq!(
        sm.apply_signed_entry(&bad_seq, t0 + 1000),
        Err(RefsError::InvalidSequence)
    );

    // Reject broken hash chain (`prev_hash` != h1)
    let bad_prev = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            project_id,
            2,
            [0xFF; 32],
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            t0 + 1000,
            0,
        ),
    )
    .expect("sign bad prev");
    assert_eq!(
        sm.apply_signed_entry(&bad_prev, t0 + 1000),
        Err(RefsError::PrevHashMismatch)
    );

    // Reject clock skew (> 5 min in future, or > 5 min earlier than previous entry)
    let future_entry = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            t0 + MAX_CLOCK_SKEW_MS + 1,
            0,
        ),
    )
    .expect("sign future");
    assert_eq!(
        sm.apply_signed_entry(&future_entry, t0),
        Err(RefsError::TimestampSkew)
    );

    let past_entry = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            project_id,
            2,
            h1,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap1),
                new_target: Some(snap2),
            }],
            t0 - MAX_CLOCK_SKEW_MS - 1,
            0,
        ),
    )
    .expect("sign too old");
    assert_eq!(
        sm.apply_signed_entry(&past_entry, t0),
        Err(RefsError::TimestampSkew)
    );

    // Reject atomic multi-ref CAS failure without partially mutating `main_ref`!
    let atomic_fail = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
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
                    old_target: Some(snap1), // wrong: side_ref does not exist yet!
                    new_target: Some(snap2),
                },
            ],
            t0 + 1000,
            0,
        ),
    )
    .expect("sign atomic fail");
    assert_eq!(
        sm.apply_signed_entry(&atomic_fail, t0 + 1000),
        Err(RefsError::CasMismatch)
    );
    // `main_ref` MUST still point to `snap1` and `last_seq` MUST still be 1!
    assert_eq!(sm.last_seq(), 1);
    assert_eq!(sm.head(&main_ref), Some((RefClass::Main, snap1)));
    assert_eq!(sm.head(&side_ref), None);

    // Entry 2 (seq=2, epoch=2): valid atomic update of `main_ref` + creation of `side_ref`!
    let e2 = make_entry(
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
                old_target: None,
                new_target: Some(snap2),
            },
        ],
        t0 + 2000,
        2,
    );
    let s2 = SignedObject::sign(SUITE_ID_V1, &author_sk, e2).expect("sign e2");
    sm.apply_signed_entry(&s2, t0 + 2000).expect("apply e2");
    ref_store
        .append_reflog_bytes(2, &s2.encode().expect("enc e2"))
        .expect("store e2");
    assert_eq!(sm.current_epoch(), 2);
    assert_eq!(sm.head(&main_ref), Some((RefClass::Main, snap2)));
    assert_eq!(sm.head(&side_ref), Some((RefClass::Side, snap2)));

    // Replay from store reconstructs identical state machine!
    let replayed =
        RefLogStateMachine::replay_signed_store(project_id, &ref_store).expect("replay store");
    assert_eq!(replayed, sm);

    let h2 = *sm.last_body_hash();

    // Reject stale epoch (`epoch = 1 < current_epoch = 2` -> `StaleEpoch`)!
    let stale_ep = SignedObject::sign(
        SUITE_ID_V1,
        &author_sk,
        make_entry(
            project_id,
            3,
            h2,
            vec![RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap2),
                new_target: Some(snap3),
            }],
            t0 + 3000,
            1,
        ),
    )
    .expect("sign stale epoch");
    assert_eq!(
        sm.apply_signed_entry(&stale_ep, t0 + 3000),
        Err(RefsError::StaleEpoch)
    );

    // Entry 3 via `SequencedRefLogEntry` (2-of-3 authority quorum): delete `side_ref` & advance `main_ref`!
    let e3 = make_entry(
        project_id,
        3,
        h2,
        vec![
            RefUpdate {
                ref_id: main_ref,
                ref_class: RefClass::Main,
                old_target: Some(snap2),
                new_target: Some(snap3),
            },
            RefUpdate {
                ref_id: side_ref,
                ref_class: RefClass::Side,
                old_target: Some(snap2),
                new_target: None,
            },
        ],
        t0 + 4000,
        2,
    );
    let s3 = SignedObject::sign(SUITE_ID_V1, &author_sk, e3).expect("sign e3");

    // 1 trusted + 1 untrusted rogue signature fails 2-of-3 quorum!
    let mut insufficient_seq =
        SequencedRefLogEntry::new(s3.clone(), Some(RaftLogPos { term: 1, index: 3 }));
    insufficient_seq
        .add_authority_sig(&auth1_sk)
        .expect("auth1 sig");
    insufficient_seq
        .add_authority_sig(&rogue_sk)
        .expect("rogue sig");
    assert_eq!(
        sm.apply_sequenced_entry(&insufficient_seq, t0 + 4000, &authority_roster, 2),
        Err(RefsError::InsufficientAuthorityQuorum)
    );
    assert_eq!(sm.last_seq(), 2);

    // 2 distinct trusted authority signatures pass 2-of-3 quorum!
    let mut valid_seq = SequencedRefLogEntry::new(s3, Some(RaftLogPos { term: 1, index: 3 }));
    valid_seq.add_authority_sig(&auth1_sk).expect("auth1 sig");
    valid_seq.add_authority_sig(&auth2_sk).expect("auth2 sig");
    sm.apply_sequenced_entry(&valid_seq, t0 + 4000, &authority_roster, 2)
        .expect("apply sequenced e3");
    assert_eq!(sm.last_seq(), 3);
    assert_eq!(sm.head(&main_ref), Some((RefClass::Main, snap3)));
    assert_eq!(sm.head(&side_ref), None);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn local_epoch_and_keylog_chain_native() {
        check_local_epoch_and_keylog_chain();
    }

    #[test]
    fn encrypted_refmeta_and_random_ref_ids_native() {
        check_encrypted_refmeta_and_random_ref_ids();
    }

    #[test]
    fn reflog_and_sequenced_state_machine_native() {
        check_reflog_and_sequenced_state_machine();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn local_epoch_and_keylog_chain_wasm32() {
        check_local_epoch_and_keylog_chain();
    }

    #[wasm_bindgen_test]
    fn encrypted_refmeta_and_random_ref_ids_wasm32() {
        check_encrypted_refmeta_and_random_ref_ids();
    }

    #[wasm_bindgen_test]
    fn reflog_and_sequenced_state_machine_wasm32() {
        check_reflog_and_sequenced_state_machine();
    }
}
