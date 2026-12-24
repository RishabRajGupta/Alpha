use alpha_cli::{run_cli, CliEnv};
use alpha_crypto::{Clock, Rng};
use alpha_store::{KeychainIdentityStore, ProjectIndexStore};

struct FixedClock;
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

struct TestRng(u64);
impl Rng for TestRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
    }
}

fn make_env(cwd: std::path::PathBuf, id_dir: std::path::PathBuf, seed: u64) -> CliEnv {
    let mut env = CliEnv::new(
        cwd,
        Box::new(FixedClock),
        Box::new(TestRng(seed)),
        Box::new(|_| Ok(b"YES".to_vec())),
    );
    env.identity_store = Some(KeychainIdentityStore::with_fallback_dir(id_dir));
    env
}

#[test]
fn cli_identity_init_show_export_and_import_roundtrip() {
    let dir = tempfile::tempdir().expect("dir");
    let id_dir1 = dir.path().join("id1");
    let id_dir2 = dir.path().join("id2");

    // 1. init
    let mut env1 = make_env(
        dir.path().to_path_buf(),
        id_dir1.clone(),
        0x1122_3344_5566_7788,
    );
    assert_eq!(run_cli(["alpha", "identity", "init"], &mut env1), 0);
    let out1 = env1.stdout_str();
    let node_id_line = out1
        .lines()
        .find(|l| l.starts_with("NodeId: "))
        .expect("NodeId line");
    let node_id = node_id_line
        .trim_start_matches("NodeId: ")
        .trim()
        .to_string();
    assert!(node_id.starts_with("alpha-id:"));
    let phrase = out1
        .lines()
        .find(|l| l.starts_with("Recovery phrase (24 words): "))
        .expect("phrase line")
        .trim_start_matches("Recovery phrase (24 words): ")
        .trim()
        .to_string();
    assert_eq!(phrase.split_whitespace().count(), 24);

    // 2. init again without --force fails
    let mut env1_dup = make_env(dir.path().to_path_buf(), id_dir1.clone(), 0x9999);
    assert_eq!(run_cli(["alpha", "identity", "init"], &mut env1_dup), 1);

    // 3. show prints only public NodeId
    let mut env_show = make_env(dir.path().to_path_buf(), id_dir1.clone(), 1);
    assert_eq!(run_cli(["alpha", "identity", "show"], &mut env_show), 0);
    assert_eq!(env_show.stdout_str().trim(), format!("NodeId: {node_id}"));
    assert!(!env_show.stdout_str().contains(&phrase));

    // 4. export --confirm-show-secret prints 24 words
    let mut env_exp = make_env(dir.path().to_path_buf(), id_dir1, 1);
    assert_eq!(
        run_cli(
            ["alpha", "identity", "export", "--confirm-show-secret"],
            &mut env_exp
        ),
        0
    );
    assert_eq!(env_exp.stdout_str().trim(), phrase);

    // 5. import into fresh store recovers exact same NodeId
    let mut env2 = make_env(dir.path().to_path_buf(), id_dir2.clone(), 2);
    let mut import_args = vec!["alpha", "identity", "import"];
    let words: Vec<&str> = phrase.split_whitespace().collect();
    import_args.extend(words.iter().copied());
    assert_eq!(run_cli(import_args, &mut env2), 0);
    assert_eq!(
        env2.stdout_str().trim(),
        format!("Restored NodeId: {node_id}")
    );

    // 6. import rejects typoed word
    let mut bad_words = words;
    bad_words[23] = if bad_words[23] == "abandon" {
        "ability"
    } else {
        "abandon"
    };
    let mut env_bad = make_env(dir.path().to_path_buf(), dir.path().join("id3"), 3);
    let mut bad_args = vec!["alpha", "identity", "import"];
    bad_args.extend(bad_words);
    assert_eq!(run_cli(bad_args, &mut env_bad), 1);
    assert!(env_bad.stderr_str().contains("ALPHA-E-CRYPTO-010"));
}

#[test]
fn cli_identity_wrapped_repo_zero_passphrase_workflow_and_wrong_identity_rejected() {
    let dir = tempfile::tempdir().expect("dir");
    let repo_dir = dir.path().join("repo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir");
    let id_dir = dir.path().join("id");
    let wrong_id_dir = dir.path().join("wrong_id");

    // Create identity
    let mut env_id = make_env(repo_dir.clone(), id_dir.clone(), 0xAA01);
    assert_eq!(run_cli(["alpha", "identity", "init"], &mut env_id), 0);

    // Helper that panics if passphrase prompt is ever called
    let idx_path = dir.path().join("project_index.cbor");
    let make_no_prompt_env = |id_store_dir: std::path::PathBuf, seed: u64| {
        let mut e = CliEnv::new(
            repo_dir.clone(),
            Box::new(FixedClock),
            Box::new(TestRng(seed)),
            Box::new(|_| Err("passphrase prompt must not be called".into())),
        );
        e.identity_store = Some(KeychainIdentityStore::with_fallback_dir(id_store_dir));
        e.project_index_store = Some(ProjectIndexStore::with_path(idx_path.clone()));
        e
    };

    // 1. init with zero passphrase prompts (also auto-registers in project_index)
    let mut e_init = make_no_prompt_env(id_dir.clone(), 0xBB02);
    assert_eq!(run_cli(["alpha", "init"], &mut e_init), 0);

    let mut e_plist = make_no_prompt_env(id_dir.clone(), 0xBB03);
    assert_eq!(run_cli(["alpha", "projects", "list"], &mut e_plist), 0);
    assert!(e_plist.stdout_str().contains("repo"));

    let mut e_pverify = make_no_prompt_env(id_dir.clone(), 0xBB04);
    assert_eq!(run_cli(["alpha", "projects", "verify"], &mut e_pverify), 0);
    assert!(e_pverify
        .stdout_str()
        .contains("Verified 1 project index entries."));

    // 2. snapshot with zero passphrase prompts
    std::fs::write(repo_dir.join("note.txt"), b"zero passphrase\n").expect("write");
    let mut e_snap = make_no_prompt_env(id_dir.clone(), 0xCC03);
    assert_eq!(
        run_cli(["alpha", "snapshot", "-m", "first"], &mut e_snap),
        0
    );

    // 3. log & checkout with zero passphrase prompts
    let mut e_log = make_no_prompt_env(id_dir.clone(), 0xDD04);
    assert_eq!(run_cli(["alpha", "log"], &mut e_log), 0);
    assert!(e_log.stdout_str().contains("first"));

    std::fs::write(repo_dir.join("note.txt"), b"dirty\n").expect("dirty");
    let mut e_co = make_no_prompt_env(id_dir.clone(), 0xEE05);
    assert_eq!(run_cli(["alpha", "checkout", "main"], &mut e_co), 0);
    assert_eq!(
        std::fs::read(repo_dir.join("note.txt")).expect("restored"),
        b"zero passphrase\n"
    );

    // 4. Different identity is rejected when opening
    let mut e_wrong_init = make_env(repo_dir.clone(), wrong_id_dir.clone(), 0xFF06);
    assert_eq!(run_cli(["alpha", "identity", "init"], &mut e_wrong_init), 0);
    let mut e_wrong_open = make_no_prompt_env(wrong_id_dir, 0xFF07);
    assert_eq!(run_cli(["alpha", "log"], &mut e_wrong_open), 1);
}

#[test]
fn cli_multi_identity_list_switch_export_hex_and_import_hex() {
    let dir = tempfile::tempdir().expect("dir");
    let id_dir = dir.path().join("multi");

    let mut e1 = make_env(dir.path().to_path_buf(), id_dir.clone(), 0x1111);
    assert_eq!(
        run_cli(["alpha", "identity", "init", "--label", "work"], &mut e1),
        0
    );
    let work_node = e1
        .stdout_str()
        .lines()
        .find(|l| l.starts_with("NodeId: "))
        .unwrap()
        .trim_start_matches("NodeId: ")
        .to_string();

    let mut e2 = make_env(dir.path().to_path_buf(), id_dir.clone(), 0x2222);
    assert_eq!(
        run_cli(
            ["alpha", "identity", "init", "--label", "personal"],
            &mut e2
        ),
        0
    );

    let mut e_list = make_env(dir.path().to_path_buf(), id_dir.clone(), 1);
    assert_eq!(run_cli(["alpha", "identity", "list"], &mut e_list), 0);
    let list_out = e_list.stdout_str();
    assert!(list_out.contains("work"));
    assert!(list_out.contains("* personal"));

    let mut e_sw = make_env(dir.path().to_path_buf(), id_dir.clone(), 1);
    assert_eq!(
        run_cli(["alpha", "identity", "switch", "work"], &mut e_sw),
        0
    );
    assert!(e_sw.stdout_str().contains(&work_node));

    let mut e_hex = make_env(dir.path().to_path_buf(), id_dir.clone(), 1);
    assert_eq!(
        run_cli(
            [
                "alpha",
                "identity",
                "export",
                "--format",
                "hex",
                "--confirm-show-secret",
            ],
            &mut e_hex,
        ),
        0
    );
    let hex_seed = e_hex.stdout_str().trim().to_string();
    assert_eq!(hex_seed.len(), 64);

    let id_dir2 = dir.path().join("multi2");
    let mut e_imp = make_env(dir.path().to_path_buf(), id_dir2, 1);
    assert_eq!(
        run_cli(
            [
                "alpha",
                "identity",
                "import",
                "--label",
                "work-copy",
                &hex_seed
            ],
            &mut e_imp,
        ),
        0
    );
    assert_eq!(
        e_imp.stdout_str().trim(),
        format!("Restored NodeId: {work_node}")
    );
}

#[test]
fn cli_short_hash_checkout_empty_dir_cleanup_and_project_index_prune_remove() {
    let dir = tempfile::tempdir().expect("dir");
    let repo_dir = dir.path().join("myrepo");
    std::fs::create_dir_all(&repo_dir).expect("mkdir");
    let id_dir = dir.path().join("id");
    let idx_path = dir.path().join("project_index.cbor");

    let mut env_id = make_env(repo_dir.clone(), id_dir.clone(), 0x5501);
    assert_eq!(run_cli(["alpha", "identity", "init"], &mut env_id), 0);

    let make_e = |cwd: std::path::PathBuf, seed: u64| {
        let mut e = make_env(cwd, id_dir.clone(), seed);
        e.project_index_store = Some(ProjectIndexStore::with_path(idx_path.clone()));
        e
    };

    // 1. init & snapshot v1 (no nested dir)
    let mut e1 = make_e(repo_dir.clone(), 0x5502);
    assert_eq!(run_cli(["alpha", "init"], &mut e1), 0);
    std::fs::write(repo_dir.join("base.txt"), b"v1\n").unwrap();
    let mut e2 = make_e(repo_dir.clone(), 0x5503);
    assert_eq!(run_cli(["alpha", "snapshot", "-m", "v1"], &mut e2), 0);

    let mut e_log = make_e(repo_dir.clone(), 0x5504);
    assert_eq!(run_cli(["alpha", "log"], &mut e_log), 0);
    let log_out = e_log.stdout_str();
    let v1_short = log_out
        .lines()
        .find(|l| l.contains("v1"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    // 2. snapshot v2 with nested dir sub/deep/file.txt
    std::fs::create_dir_all(repo_dir.join("sub/deep")).unwrap();
    std::fs::write(repo_dir.join("sub/deep/file.txt"), b"v2\n").unwrap();
    let mut e3 = make_e(repo_dir.clone(), 0x5505);
    assert_eq!(run_cli(["alpha", "snapshot", "-m", "v2"], &mut e3), 0);

    // 3. Checkout v1 by short prefix -> removes sub/deep/file.txt AND empty dirs sub/deep, sub
    let mut e_co = make_e(repo_dir.clone(), 0x5506);
    assert_eq!(run_cli(["alpha", "checkout", &v1_short], &mut e_co), 0);
    assert!(!repo_dir.join("sub/deep/file.txt").exists());
    assert!(!repo_dir.join("sub").exists());

    // 4. Deduplicate project_index by local_path when recreating repo at same path
    std::fs::remove_dir_all(repo_dir.join(".alpha")).unwrap();
    let mut e_reinit = make_e(repo_dir.clone(), 0x5507);
    assert_eq!(run_cli(["alpha", "init"], &mut e_reinit), 0);
    let idx_store = ProjectIndexStore::with_path(idx_path.clone());
    assert_eq!(idx_store.load_verified(None).unwrap().len(), 1);

    // 5. Register a second missing path, then prune & remove
    let ghost_dir = dir.path().join("ghost");
    std::fs::create_dir_all(&ghost_dir).unwrap();
    let mut e_ghost = make_e(ghost_dir.clone(), 0x5508);
    assert_eq!(run_cli(["alpha", "init"], &mut e_ghost), 0);
    assert_eq!(idx_store.load_verified(None).unwrap().len(), 2);
    std::fs::remove_dir_all(&ghost_dir).unwrap();

    let mut e_prune = make_e(repo_dir.clone(), 0x5509);
    assert_eq!(run_cli(["alpha", "projects", "prune"], &mut e_prune), 0);
    assert!(e_prune.stdout_str().contains("Pruned 1"));
    assert_eq!(idx_store.load_verified(None).unwrap().len(), 1);

    let mut e_rem = make_e(repo_dir.clone(), 0x550A);
    assert_eq!(
        run_cli(["alpha", "projects", "remove", "myrepo"], &mut e_rem),
        0
    );
    assert_eq!(idx_store.load_verified(None).unwrap().len(), 0);
}
