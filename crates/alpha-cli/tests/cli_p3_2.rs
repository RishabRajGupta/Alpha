//! P3-2 integration tests: `alpha cr approve/check/merge-check` and `alpha audit verify`.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use alpha_cli::{run_cli, CliEnv, EXIT_ERROR, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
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
fn cli_cr_approve_check_merge_check_and_audit_verify() {
    let dir = tempfile::tempdir().expect("repo");
    let mut env = make_env(dir.path(), b"gov-pw", 0xA1FA_3201);

    assert_eq!(
        run(&mut env, &["alpha", "init", "--accept-single-copy"]),
        EXIT_SINGLE_COPY_AMBER
    );
    fs::write(dir.path().join("lib.rs"), b"pub fn ok() {}\n").expect("write");
    assert_eq!(
        run(&mut env, &["alpha", "snapshot", "-m", "gov snap"]),
        EXIT_OK
    );
    assert_eq!(
        run(
            &mut env,
            &["alpha", "cr", "create", "--title", "Gov CR", "--branch", "main"]
        ),
        EXIT_OK
    );

    // Before approval/checks -> `cr merge-check` fails with ALPHA-E-GOV-*
    assert_eq!(
        run(&mut env, &["alpha", "cr", "merge-check", "--id", "cr-1"]),
        EXIT_ERROR
    );
    assert!(env.stderr_str().contains("ALPHA-E-GOV-"));

    // Record approval & passing CI check
    assert_eq!(
        run(
            &mut env,
            &["alpha", "cr", "approve", "--id", "cr-1", "--stage", "1"]
        ),
        EXIT_OK,
        "stderr: {}",
        env.stderr_str()
    );
    assert_eq!(
        run(
            &mut env,
            &["alpha", "cr", "check", "--id", "cr-1", "--name", "ci/test", "--status", "pass"]
        ),
        EXIT_OK,
        "stderr: {}",
        env.stderr_str()
    );

    // Now `cr merge-check` passes!
    assert_eq!(
        run(&mut env, &["alpha", "cr", "merge-check", "--id", "cr-1"]),
        EXIT_OK,
        "stderr: {}",
        env.stderr_str()
    );

    // Audit chain verifies cleanly!
    assert_eq!(
        run(&mut env, &["alpha", "audit", "verify"]),
        EXIT_OK,
        "stderr: {}",
        env.stderr_str()
    );
    assert!(env.stdout_str().contains("Verified"));
}
