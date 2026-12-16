//! P2-5 integration tests: Phase 2 `alpha` CLI subcommands
//! (`network`, `storage`, `push`, `pull`, `sync`, `cr`) and ADR-0004 exit 9 -> 0 promotion.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use alpha_cli::{run_cli, CliEnv, EXIT_NOT_IMPLEMENTED, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
use alpha_crypto::{Argon2idParams, Clock, Rng};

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

fn make_env(cwd: &Path, passphrase: &'static [u8], seed: u64) -> CliEnv {
    let mut env = CliEnv::new(
        cwd.to_path_buf(),
        Box::new(StepClock(1_766_000_000_000)),
        Box::new(XorRng(seed)),
        Box::new(move |_| Ok(passphrase.to_vec())),
    );
    env.argon_params = Argon2idParams {
        m_cost_kib: 4096,
        t_cost: 1,
        p_cost: 1,
    };
    env
}

fn run(env: &mut CliEnv, args: &[&str]) -> i32 {
    env.stdout.clear();
    env.stderr.clear();
    run_cli(args, env)
}

#[test]
fn cli_phase3_commands_still_return_not_implemented() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut env = make_env(dir.path(), b"p2-5-pw", 0xA1FA_0001);
    for cmd in ["inbox", "contribute"] {
        let code = run(&mut env, &["alpha", cmd]);
        assert_eq!(code, EXIT_NOT_IMPLEMENTED, "cmd `{cmd}` must exit 6");
        assert!(env.stderr_str().contains("NotImplemented"));
    }
}

#[test]
fn cli_network_storage_push_pull_sync_and_cr_workflow() {
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");
    let shared_net_dir = tempfile::tempdir().expect("shared_net");
    let node1_dir = shared_net_dir.path().join("node1");
    let node2_dir = shared_net_dir.path().join("node2");
    fs::create_dir_all(&node1_dir).expect("node1");
    fs::create_dir_all(&node2_dir).expect("node2");

    let mut alice = make_env(alice_dir.path(), b"shared-repo-pw", 0xA1FA_1111);

    // 1. Init with --accept-single-copy -> exit 9 (Amber)
    assert_eq!(
        run(&mut alice, &["alpha", "init", "--accept-single-copy"]),
        EXIT_SINGLE_COPY_AMBER
    );
    assert_eq!(
        run(&mut alice, &["alpha", "status"]),
        EXIT_SINGLE_COPY_AMBER
    );

    // 2. Network create & status
    let net_path = shared_net_dir.path().to_string_lossy().to_string();
    assert_eq!(
        run(
            &mut alice,
            &["alpha", "network", "create", "labnet", "--dir", &net_path]
        ),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    assert!(alice.stdout_str().contains("labnet"));
    assert_eq!(run(&mut alice, &["alpha", "network", "status"]), EXIT_OK);

    // 3. Storage add (2 nodes -> promotes Amber exit 9 to Healthy exit 0)
    let n1_str = node1_dir.to_string_lossy().to_string();
    let n2_str = node2_dir.to_string_lossy().to_string();
    assert_eq!(
        run(
            &mut alice,
            &["alpha", "storage", "add", &n1_str, "--operator", "op-alpha"]
        ),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    // Still 1 replica < r_min (2) -> Amber
    assert_eq!(
        run(&mut alice, &["alpha", "status"]),
        EXIT_SINGLE_COPY_AMBER
    );

    assert_eq!(
        run(
            &mut alice,
            &["alpha", "storage", "add", &n2_str, "--operator", "op-beta"]
        ),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    assert_eq!(run(&mut alice, &["alpha", "storage", "list"]), EXIT_OK);
    assert!(alice.stdout_str().contains("op-alpha"));
    assert!(alice.stdout_str().contains("op-beta"));
    assert_eq!(run(&mut alice, &["alpha", "storage", "verify"]), EXIT_OK);

    // Durability promoted to Healthy (exit 0)!
    assert_eq!(run(&mut alice, &["alpha", "status"]), EXIT_OK);

    // 4. Export initial bundle for Bob before Alice's first networked snapshot
    let bundle_path = shared_net_dir.path().join("project.alphabundle");
    let bundle_str = bundle_path.to_string_lossy().to_string();
    assert_eq!(
        run(&mut alice, &["alpha", "bundle", "export", &bundle_str]),
        EXIT_OK
    );

    // 5. Snapshot + Push
    fs::write(alice_dir.path().join("README.md"), b"# Alpha Phase 2\n").expect("write");
    assert_eq!(
        run(
            &mut alice,
            &["alpha", "snapshot", "-m", "alice phase2 commit"]
        ),
        EXIT_OK
    );
    assert_eq!(
        run(&mut alice, &["alpha", "push"]),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    assert!(alice.stdout_str().contains("seq="));

    // 6. CR create & list
    assert_eq!(
        run(
            &mut alice,
            &[
                "alpha",
                "cr",
                "create",
                "--title",
                "Add sync engine",
                "--branch",
                "main"
            ]
        ),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    assert_eq!(run(&mut alice, &["alpha", "cr", "list"]), EXIT_OK);
    assert!(alice.stdout_str().contains("Add sync engine"));

    // 7. Bob imports bundle, attaches network/storage, and pulls Alice's snapshot from StorageNodes

    let mut bob = make_env(bob_dir.path(), b"shared-repo-pw", 0xB0B0_2222);
    let bob_dir_str = bob_dir.path().to_string_lossy().to_string();
    let alice_dir_str = alice_dir.path().to_string_lossy().to_string();
    assert_eq!(
        run(
            &mut bob,
            &[
                "alpha",
                "bundle",
                "import",
                &bundle_str,
                &bob_dir_str,
                "--from-repo",
                &alice_dir_str
            ]
        ),
        EXIT_OK
    );
    assert_eq!(
        run(
            &mut bob,
            &["alpha", "network", "join", "labnet", "--dir", &net_path]
        ),
        EXIT_OK,
        "stderr: {}",
        bob.stderr_str()
    );
    assert_eq!(
        run(
            &mut bob,
            &["alpha", "storage", "add", &n1_str, "--operator", "op-alpha"]
        ),
        EXIT_OK
    );
    assert_eq!(
        run(
            &mut bob,
            &["alpha", "storage", "add", &n2_str, "--operator", "op-beta"]
        ),
        EXIT_OK
    );
    assert_eq!(
        run(&mut bob, &["alpha", "pull"]),
        EXIT_OK,
        "stderr: {}",
        bob.stderr_str()
    );
    let bob_readme = fs::read(bob_dir.path().join("README.md")).expect("bob readme");
    assert_eq!(bob_readme, b"# Alpha Phase 2\n");

    // 7. Sync command works as pull+push reconciliation
    fs::write(bob_dir.path().join("SYNCED.txt"), b"from bob\n").expect("write");
    assert_eq!(
        run(&mut bob, &["alpha", "snapshot", "-m", "bob sync commit"]),
        EXIT_OK
    );
    assert_eq!(
        run(&mut bob, &["alpha", "sync"]),
        EXIT_OK,
        "stderr: {}",
        bob.stderr_str()
    );
    assert_eq!(
        run(&mut alice, &["alpha", "sync"]),
        EXIT_OK,
        "stderr: {}",
        alice.stderr_str()
    );
    assert_eq!(
        fs::read(alice_dir.path().join("SYNCED.txt")).expect("alice synced"),
        b"from bob\n"
    );
}
