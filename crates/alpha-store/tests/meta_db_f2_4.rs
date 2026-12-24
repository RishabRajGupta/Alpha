//! F2-4 SQLite `meta.db` & `alpha repo upgrade` tests (`ADR-0030`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;

use alpha_crypto::{generate_identity, Clock, Rng};

struct TestClock(u64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
use alpha_store::{upgrade_repo_to_meta_db, LocalRepo, MetaDb};
use alpha_vcs::{
    build_tree_from_workspace, checkout_snapshot, create_snapshot, AlphaIgnore, CheckedOutEntry,
    WorkspaceEntry,
};

struct TestRng(u64);
impl Rng for TestRng {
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
fn f2_4_crash_injection_resumable_idempotent_and_reads_identically() {
    let dir = tempfile::tempdir().unwrap();
    let mut rng = TestRng(0xF240_0001);
    let (id, _) = generate_identity(&mut rng).unwrap();
    let mut repo = LocalRepo::init_with_identity(dir.path(), &mut rng, &id, 1, true).unwrap();
    let ek = repo.active_epoch_keys().unwrap();

    let mut ws = BTreeMap::new();
    ws.insert(
        "hello.txt".to_string(),
        WorkspaceEntry::File {
            data: b"sqlite meta.db test\n".to_vec(),
            executable: false,
            media_hint: None,
        },
    );
    let tree = build_tree_from_workspace(&mut repo, &ek, &AlphaIgnore::default(), &ws).unwrap();
    let p = alpha_format::PrincipalKeys {
        identity_pubkey: id.signing_public,
        device_pubkey: id.agreement_public,
    };
    let (snap, _) = create_snapshot(
        &mut repo,
        &TestClock(1_766_000_000_000),
        &id.signing_secret,
        p,
        p,
        tree,
        vec![],
        "v1".into(),
        None,
    )
    .unwrap();

    // Legacy counters before upgrade
    let (legacy_obj, legacy_chk) = repo.counters();
    assert!(legacy_obj >= 2);
    assert!(legacy_chk >= 1);
    let ks_before = fs::read(dir.path().join(".alpha/keystore.bin")).unwrap();

    // Crash injection at every step (1..=4)
    for step in 1..=4 {
        let _ = upgrade_repo_to_meta_db(dir.path(), Some(step)).expect_err("injected crash");
    }

    // Resume and complete cleanly
    let rep = upgrade_repo_to_meta_db(dir.path(), None).expect("resume upgrade");
    assert!(!rep.already_upgraded);
    assert!(rep.backup_path.as_ref().unwrap().exists());

    // Keystore untouched
    let ks_after = fs::read(dir.path().join(".alpha/keystore.bin")).unwrap();
    assert_eq!(ks_before, ks_after);

    // Second run is an idempotent no-op
    let rep2 = upgrade_repo_to_meta_db(dir.path(), None).expect("second upgrade");
    assert!(rep2.already_upgraded);

    // SQLite counters match legacy counters
    let db = MetaDb::open(&dir.path().join(".alpha")).unwrap();
    assert_eq!(db.schema_version().unwrap(), 2);
    let (sql_obj, sql_chk) = repo.counters();
    assert_eq!(sql_obj, legacy_obj);
    assert_eq!(sql_chk, legacy_chk);

    // Old and new layouts read identically
    let files = checkout_snapshot(&repo, &snap).unwrap();
    match &files["hello.txt"] {
        CheckedOutEntry::File { data, .. } => {
            assert_eq!(data.expose_plaintext(), b"sqlite meta.db test\n");
        }
        CheckedOutEntry::Symlink { .. } => panic!("expected file"),
    }
}
