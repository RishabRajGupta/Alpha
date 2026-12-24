//! P3-1 integration tests: `alpha contribute`, `alpha inbox`, and `alpha grant`.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use alpha_cli::{run_cli, CliEnv, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
use alpha_crypto::{Argon2idParams, Clock, Rng};
use alpha_store::{KeychainIdentityStore, ProjectIndexStore};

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
fn cli_contribute_inbox_and_grant_workflow() {
    let maintainer_dir = tempfile::tempdir().expect("maintainer");
    let contrib_dir = tempfile::tempdir().expect("contrib");
    let shared_dir = tempfile::tempdir().expect("shared");

    let mut maintainer = make_env(maintainer_dir.path(), b"maint-pw", 0xA1FA_3101);
    let mut contrib = make_env(contrib_dir.path(), b"contrib-pw", 0xC001_3102);

    assert_eq!(
        run(&mut maintainer, &["alpha", "init", "--accept-single-copy"]),
        EXIT_SINGLE_COPY_AMBER
    );
    assert_eq!(
        run(&mut contrib, &["alpha", "init", "--accept-single-copy"]),
        EXIT_SINGLE_COPY_AMBER
    );

    // Maintainer prints agreement pubkey via `alpha inbox pubkey`
    assert_eq!(run(&mut maintainer, &["alpha", "inbox", "pubkey"]), EXIT_OK);
    let maint_agree_hex = maintainer
        .stdout_str()
        .lines()
        .last()
        .expect("pubkey")
        .trim()
        .to_string();
    assert_eq!(maint_agree_hex.len(), 64);

    // Contributor creates a snapshot and sends an encrypted contribution to maintainer
    fs::write(contrib_dir.path().join("PATCH.txt"), b"external fix\n").expect("write");
    assert_eq!(
        run(&mut contrib, &["alpha", "snapshot", "-m", "contrib fix"]),
        EXIT_OK
    );

    let msg_file = shared_dir.path().join("contrib.inbox");
    let msg_str = msg_file.to_string_lossy().to_string();
    assert_eq!(
        run(
            &mut contrib,
            &[
                "alpha",
                "contribute",
                "--to",
                &maint_agree_hex,
                "--branch",
                "main",
                "-m",
                "please review",
                "--out",
                &msg_str
            ]
        ),
        EXIT_OK,
        "stderr: {}",
        contrib.stderr_str()
    );

    // Wire file must not leak plaintext message or branch
    let wire_bytes = fs::read(&msg_file).expect("read inbox file");
    let wire_lossy = String::from_utf8_lossy(&wire_bytes);
    assert!(!wire_lossy.contains("please review"));

    // Maintainer inspects & opens encrypted contribution via `alpha inbox open <file>`
    assert_eq!(
        run(&mut maintainer, &["alpha", "inbox", "open", &msg_str]),
        EXIT_OK,
        "stderr: {}",
        maintainer.stderr_str()
    );
    assert!(maintainer.stdout_str().contains("please review"));
    assert!(maintainer.stdout_str().contains("main"));

    // Guest grant issue & verify
    let grant_file = shared_dir.path().join("guest.grant");
    let grant_str = grant_file.to_string_lossy().to_string();
    assert_eq!(
        run(
            &mut maintainer,
            &[
                "alpha",
                "grant",
                "issue",
                "--guest",
                &maint_agree_hex,
                "--expires",
                "1767000000000",
                "--max-downloads",
                "3",
                "--out",
                &grant_str
            ]
        ),
        EXIT_OK,
        "stderr: {}",
        maintainer.stderr_str()
    );
    assert_eq!(
        run(&mut maintainer, &["alpha", "grant", "verify", &grant_str]),
        EXIT_OK,
        "stderr: {}",
        maintainer.stderr_str()
    );
}
