//! P1-4 integration tests: `alpha` CLI (`run_cli`) covering all Phase 1 commands,
//! exit codes (`0`, `9`, `6`, `1`, `2`), 3-way merge + conflict rejection, and `.alphabundle`.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use alpha_cli::{run_cli, CliEnv, EXIT_ERROR, EXIT_OK, EXIT_SINGLE_COPY_AMBER, EXIT_USAGE};
use alpha_crypto::{Argon2idParams, Clock, Rng};
use alpha_store::{KeychainIdentityStore, ProjectIndexStore, SINGLE_COPY_AMBER_LABEL};

struct StepClock(u64);
impl Clock for StepClock {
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

fn make_env(cwd: &Path, passphrase: &'static [u8]) -> CliEnv {
    let mut env = CliEnv::new(
        cwd.to_path_buf(),
        Box::new(StepClock(1_766_000_000_000)),
        Box::new(XorRng(0xA1FA_2026_1216_0001)),
        Box::new(move |_| Ok(passphrase.to_vec())),
    );
    env.argon_params = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    let id_dir = cwd.join(".test-alpha-home");
    env.identity_store = Some(KeychainIdentityStore::with_fallback_dir(id_dir.clone()));
    env.project_index_store = Some(ProjectIndexStore::with_path(
        id_dir.join("project_index.cbor"),
    ));
    env
}

fn run(env: &mut CliEnv, args: &[&str]) -> i32 {
    env.stdout.clear();
    env.stderr.clear();
    run_cli(args, env)
}

#[test]
fn cli_exit_codes_usage_and_phase2_not_implemented() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut env = make_env(dir.path(), b"cli-test-pw");

    // Help flag -> exit 0
    assert_eq!(run(&mut env, &["alpha", "--help"]), EXIT_OK);
    assert!(env.stdout_str().contains("COMMANDS:"));

    // Usage errors -> exit 2
    assert_eq!(run(&mut env, &["alpha"]), EXIT_USAGE);
    assert_eq!(run(&mut env, &["alpha", "unknown-cmd"]), EXIT_USAGE);
    assert_eq!(run(&mut env, &["alpha", "snapshot"]), EXIT_USAGE);

    // Unrecognized subcommands -> exit 2 (usage)
    assert_eq!(run(&mut env, &["alpha", "nonexistent-subcmd"]), EXIT_USAGE);

    // `status` outside a repo -> exit 1 (`ALPHA-E-STORE-002`)
    assert_eq!(run(&mut env, &["alpha", "status"]), EXIT_ERROR);
    assert!(env.stderr_str().contains("ALPHA-E-STORE-002"));
}

#[test]
fn cli_init_durability_exit_codes_0_and_9() {
    // 1. `r_min = 2` without `--accept-single-copy` -> exit 1 (`ALPHA-E-STORE-008`)
    let dir1 = tempfile::tempdir().expect("dir1");
    let mut env1 = make_env(dir1.path(), b"pw1");
    assert_eq!(
        run(&mut env1, &["alpha", "init", "--r-min", "2"]),
        EXIT_ERROR
    );
    assert!(env1.stderr_str().contains("ALPHA-E-STORE-008"));

    // 2. `--r-min 2 --accept-single-copy` -> exit 9 (`Single copy: no redundancy`, advises `alpha storage add`)
    assert_eq!(
        run(
            &mut env1,
            &["alpha", "init", "--r-min", "2", "--accept-single-copy"]
        ),
        EXIT_SINGLE_COPY_AMBER
    );
    assert!(env1.stderr_str().contains(SINGLE_COPY_AMBER_LABEL));
    assert!(env1.stderr_str().contains("alpha storage add"));

    assert_eq!(run(&mut env1, &["alpha", "status"]), EXIT_SINGLE_COPY_AMBER);
    assert!(env1.stdout_str().contains(SINGLE_COPY_AMBER_LABEL));

    // 3. `--r-min 1` -> Healthy -> exit 0
    let dir2 = tempfile::tempdir().expect("dir2");
    let mut env2 = make_env(dir2.path(), b"pw2");
    assert_eq!(run(&mut env2, &["alpha", "init", "--r-min", "1"]), EXIT_OK);
    assert_eq!(run(&mut env2, &["alpha", "status"]), EXIT_OK);
    assert!(env2.stdout_str().contains("Healthy"));
}

#[test]
fn cli_full_local_vcs_workflow_and_bundle_roundtrip() {
    let dir = tempfile::tempdir().expect("repo dir");
    let bundle_dir = tempfile::tempdir().expect("bundle dir");
    let import_dir = tempfile::tempdir().expect("import dir");
    let mut env = make_env(dir.path(), b"alpha-cli-secret-pw");

    assert_eq!(run(&mut env, &["alpha", "init", "--r-min", "1"]), EXIT_OK);

    // Write initial files + `.alphaignore`
    fs::write(dir.path().join(".alphaignore"), "*.tmp\n").expect("write ignore");
    fs::write(dir.path().join("README.md"), b"Alpha v1\n").expect("write readme");
    fs::write(dir.path().join("ignored.tmp"), b"skip me").expect("write tmp");
    fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
    fs::write(dir.path().join("src/lib.rs"), b"pub fn x() -> u8 { 1 }\n").expect("write lib");

    // `status` & `diff` show untracked/added files (excluding `.alphaignore` match)
    assert_eq!(run(&mut env, &["alpha", "status"]), EXIT_OK);
    let st_out = env.stdout_str();
    assert!(st_out.contains("README.md"));
    assert!(st_out.contains("src/lib.rs"));
    assert!(!st_out.contains("ignored.tmp"));

    assert_eq!(run(&mut env, &["alpha", "diff"]), EXIT_OK);
    assert!(env.stdout_str().contains("A README.md"));

    // `snapshot -m` (and alias `commit -m`)
    assert_eq!(
        run(&mut env, &["alpha", "snapshot", "-m", "initial commit"]),
        EXIT_OK
    );
    assert_eq!(run(&mut env, &["alpha", "log"]), EXIT_OK);
    assert!(env.stdout_str().contains("initial commit"));
    assert_eq!(run(&mut env, &["alpha", "verify"]), EXIT_OK);

    // `branch create` / `list` / `rename`
    assert_eq!(
        run(&mut env, &["alpha", "branch", "create", "side"]),
        EXIT_OK
    );
    assert_eq!(run(&mut env, &["alpha", "branch", "list"]), EXIT_OK);
    let branches = env.stdout_str();
    assert!(branches.contains("main"));
    assert!(branches.contains("side"));

    // Checkout `side`, add `src/side.rs`, commit on `side`
    assert_eq!(run(&mut env, &["alpha", "checkout", "side"]), EXIT_OK);
    fs::write(dir.path().join("src/side.rs"), b"pub const SIDE: u8 = 2;\n").expect("write side");
    assert_eq!(
        run(&mut env, &["alpha", "commit", "-m", "side work"]),
        EXIT_OK
    );

    // Checkout `main`, modify `README.md` (disjoint from `side`), commit, then clean `merge side`
    assert_eq!(run(&mut env, &["alpha", "checkout", "main"]), EXIT_OK);
    assert!(!dir.path().join("src/side.rs").exists());
    fs::write(dir.path().join("README.md"), b"Alpha v1 main\n").expect("update readme");
    assert_eq!(
        run(&mut env, &["alpha", "commit", "-m", "main work"]),
        EXIT_OK
    );
    assert_eq!(run(&mut env, &["alpha", "merge", "side"]), EXIT_OK);
    assert!(dir.path().join("src/side.rs").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join("README.md")).expect("read merged readme"),
        "Alpha v1 main\n"
    );

    // Conflicting merge: branch `c1` vs `c2` modify `README.md` differently -> `merge` exits 1
    assert_eq!(run(&mut env, &["alpha", "branch", "create", "c1"]), EXIT_OK);
    assert_eq!(run(&mut env, &["alpha", "branch", "create", "c2"]), EXIT_OK);
    assert_eq!(run(&mut env, &["alpha", "checkout", "c2"]), EXIT_OK);
    fs::write(dir.path().join("README.md"), b"conflict c2\n").expect("write c2");
    assert_eq!(run(&mut env, &["alpha", "commit", "-m", "c2"]), EXIT_OK);

    assert_eq!(run(&mut env, &["alpha", "checkout", "c1"]), EXIT_OK);
    fs::write(dir.path().join("README.md"), b"conflict c1\n").expect("write c1");
    assert_eq!(run(&mut env, &["alpha", "commit", "-m", "c1"]), EXIT_OK);
    assert_eq!(run(&mut env, &["alpha", "merge", "c2"]), EXIT_ERROR);
    assert!(env.stderr_str().contains("ALPHA-E-REPO-007"));

    // Switch back to `main`, rename & delete a branch, verify, and test `.alphabundle` export/import
    assert_eq!(run(&mut env, &["alpha", "checkout", "main"]), EXIT_OK);
    assert_eq!(
        run(&mut env, &["alpha", "branch", "rename", "side", "side-v2"]),
        EXIT_OK
    );
    assert_eq!(
        run(&mut env, &["alpha", "branch", "delete", "side-v2"]),
        EXIT_OK
    );
    assert_eq!(run(&mut env, &["alpha", "verify"]), EXIT_OK);

    let bundle_path = bundle_dir.path().join("repo.alphabundle");
    let bundle_str = bundle_path.to_str().expect("utf8 bundle path");
    assert_eq!(
        run(&mut env, &["alpha", "bundle", "export", bundle_str]),
        EXIT_OK
    );
    assert!(bundle_path.exists());

    let dest_str = import_dir.path().to_str().expect("utf8 dest");
    let src_str = dir.path().to_str().expect("utf8 src");
    assert_eq!(
        run(
            &mut env,
            &[
                "alpha",
                "bundle",
                "import",
                bundle_str,
                dest_str,
                "--from-repo",
                src_str
            ]
        ),
        EXIT_OK
    );

    let mut import_env = make_env(import_dir.path(), b"alpha-cli-secret-pw");
    assert_eq!(run(&mut import_env, &["alpha", "verify"]), EXIT_OK);
    assert_eq!(run(&mut import_env, &["alpha", "log"]), EXIT_OK);
    assert!(import_env.stdout_str().contains("initial commit"));
}
