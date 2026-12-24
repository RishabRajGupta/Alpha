//! F1-0 Characterization Tests: Golden CLI transcripts (`tests/golden/`)
//! freezing current behavior for `init`, `snapshot`, `branch`, `merge`, `revert`,
//! `push`, `pull`, `sync`, `cr`, `inbox`, `grant`, and `audit`.
//!
//! Run `UPDATE_GOLDEN=1 cargo test -p alpha-cli --test golden` to regenerate.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use alpha_cli::{run_cli, CliEnv};
use alpha_crypto::{Argon2idParams, Clock, Rng};
use alpha_store::{KeychainIdentityStore, ProjectIndexStore};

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

fn make_env(cwd: &Path, passphrase: &'static [u8], seed: u64) -> CliEnv {
    let mut env = CliEnv::new(
        cwd.to_path_buf(),
        Box::new(FixedClock(1_766_000_000_000)),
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

fn run_cmd(env: &mut CliEnv, args: &[&str]) -> (i32, String, String) {
    env.stdout.clear();
    env.stderr.clear();
    let code = run_cli(args, env);
    (code, env.stdout_str(), env.stderr_str())
}

fn mask_volatile(input: &str, temp_paths: &[&Path]) -> String {
    let mut s = input.to_string();
    for (idx, p) in temp_paths.iter().enumerate() {
        let raw = p.to_string_lossy();
        s = s.replace(raw.as_ref(), &format!("<TMP_{idx}>"));
    }
    // Mask long hex strings (64, 32, 16, 12 chars) and timestamps deterministically.
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                i += 1;
            }
            let len = i - start;
            if len >= 64 {
                out.push_str("<HEX64>");
            } else if len >= 32 {
                out.push_str("<HEX32>");
            } else if len == 12 && bytes[start..i].iter().any(|b| b.is_ascii_alphabetic()) {
                out.push_str("<HEX12>");
            } else {
                out.push_str(&s[start..i]);
            }
        } else if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let tok = &s[start..i];
            if tok.len() >= 10 && tok.starts_with("1766") {
                out.push_str("<TS>");
            } else {
                out.push_str(tok);
            }
        } else {
            let ch = s[i..].chars().next().expect("char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct StepTranscript {
    args: Vec<String>,
    exit_code: i32,
    stdout: String,
    stderr: String,
}

fn to_golden_json(name: &str, steps: &[StepTranscript]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"command\": {},\n", json_escape(name)));
    out.push_str("  \"steps\": [\n");
    for (idx, st) in steps.iter().enumerate() {
        out.push_str("    {\n");
        let args_json: Vec<String> = st.args.iter().map(|a| json_escape(a)).collect();
        out.push_str(&format!("      \"args\": [{}],\n", args_json.join(", ")));
        out.push_str(&format!("      \"exit_code\": {},\n", st.exit_code));
        out.push_str(&format!("      \"stdout\": {},\n", json_escape(&st.stdout)));
        out.push_str(&format!("      \"stderr\": {}\n", json_escape(&st.stderr)));
        out.push_str(if idx + 1 < steps.len() {
            "    },\n"
        } else {
            "    }\n"
        });
    }
    out.push_str("  ]\n}\n");
    out
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("root")
        .join("tests")
        .join("golden")
}

fn assert_golden(name: &str, json: &str) {
    let dir = golden_dir();
    fs::create_dir_all(&dir).expect("golden dir");
    let path = dir.join(format!("{name}.json"));
    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        fs::write(&path, json).expect("write golden");
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden file {}: {e} (run with UPDATE_GOLDEN=1)",
            path.display()
        )
    });
    assert_eq!(json, expected, "golden mismatch for {name}");
}

fn rec(args: &[&str], res: (i32, String, String), temps: &[&Path]) -> StepTranscript {
    StepTranscript {
        args: args.iter().map(|a| mask_volatile(a, temps)).collect(),
        exit_code: res.0,
        stdout: mask_volatile(&res.1, temps),
        stderr: mask_volatile(&res.2, temps),
    }
}

fn scenario_local_vcs() -> Vec<(&'static str, Vec<StepTranscript>)> {
    let dir = tempfile::tempdir().expect("repo");
    let temps = [dir.path()];
    let mut env = make_env(dir.path(), b"golden-pw", 0xA1FA_0001);

    let init_res = run_cmd(
        &mut env,
        &["alpha", "init", "--r-min", "2", "--accept-single-copy"],
    );
    fs::write(dir.path().join("README.md"), b"hello alpha\n").expect("write");
    let snap1 = run_cmd(&mut env, &["alpha", "snapshot", "-m", "initial"]);

    let b_create = run_cmd(&mut env, &["alpha", "branch", "create", "feat"]);
    let b_list = run_cmd(&mut env, &["alpha", "branch", "list"]);
    let b_co = run_cmd(&mut env, &["alpha", "checkout", "feat"]);
    fs::write(dir.path().join("feat.txt"), b"feature work\n").expect("write");
    let _snap_feat = run_cmd(&mut env, &["alpha", "snapshot", "-m", "feat commit"]);
    let _co_main = run_cmd(&mut env, &["alpha", "checkout", "main"]);
    let merge_res = run_cmd(&mut env, &["alpha", "merge", "feat"]);

    let revert_res = run_cmd(&mut env, &["alpha", "revert"]);

    vec![
        (
            "init",
            vec![rec(
                &["alpha", "init", "--r-min", "2", "--accept-single-copy"],
                init_res,
                &temps,
            )],
        ),
        (
            "snapshot",
            vec![rec(&["alpha", "snapshot", "-m", "initial"], snap1, &temps)],
        ),
        (
            "branch",
            vec![
                rec(&["alpha", "branch", "create", "feat"], b_create, &temps),
                rec(&["alpha", "branch", "list"], b_list, &temps),
                rec(&["alpha", "checkout", "feat"], b_co, &temps),
            ],
        ),
        (
            "merge",
            vec![rec(&["alpha", "merge", "feat"], merge_res, &temps)],
        ),
        (
            "revert",
            vec![rec(&["alpha", "revert"], revert_res, &temps)],
        ),
    ]
}

fn scenario_sync_push_pull() -> Vec<(&'static str, Vec<StepTranscript>)> {
    let alice_dir = tempfile::tempdir().expect("alice");
    let bob_dir = tempfile::tempdir().expect("bob");
    let net_dir = tempfile::tempdir().expect("net");
    let n1 = net_dir.path().join("n1");
    let n2 = net_dir.path().join("n2");
    fs::create_dir_all(&n1).expect("n1");
    fs::create_dir_all(&n2).expect("n2");
    let temps = [alice_dir.path(), bob_dir.path(), net_dir.path()];

    let mut alice = make_env(alice_dir.path(), b"sync-pw", 0xA1FA_0002);
    let _ = run_cmd(
        &mut alice,
        &["alpha", "init", "--r-min", "2", "--accept-single-copy"],
    );
    let net_s = net_dir.path().to_string_lossy().to_string();
    let n1_s = n1.to_string_lossy().to_string();
    let n2_s = n2.to_string_lossy().to_string();
    let _ = run_cmd(
        &mut alice,
        &["alpha", "network", "create", "g1", "--dir", &net_s],
    );
    let _ = run_cmd(
        &mut alice,
        &["alpha", "storage", "add", &n1_s, "--operator", "op1"],
    );
    let _ = run_cmd(
        &mut alice,
        &["alpha", "storage", "add", &n2_s, "--operator", "op2"],
    );
    fs::write(alice_dir.path().join("a.txt"), b"v1\n").expect("write");
    let _ = run_cmd(&mut alice, &["alpha", "snapshot", "-m", "v1"]);
    let push_res = run_cmd(&mut alice, &["alpha", "push"]);

    let bundle = net_dir.path().join("seed.alphabundle");
    let bundle_s = bundle.to_string_lossy().to_string();
    let _ = run_cmd(&mut alice, &["alpha", "bundle", "export", &bundle_s]);
    let mut bob = make_env(bob_dir.path(), b"sync-pw", 0xB0B_0003);
    let _ = run_cmd(&mut bob, &["alpha", "bundle", "import", &bundle_s]);
    let _ = run_cmd(&mut bob, &["alpha", "network", "join", "--dir", &net_s]);
    let _ = run_cmd(
        &mut bob,
        &["alpha", "storage", "add", &n1_s, "--operator", "op1"],
    );
    let _ = run_cmd(
        &mut bob,
        &["alpha", "storage", "add", &n2_s, "--operator", "op2"],
    );

    fs::write(alice_dir.path().join("a.txt"), b"v2\n").expect("write");
    let _ = run_cmd(&mut alice, &["alpha", "snapshot", "-m", "v2"]);
    let _ = run_cmd(&mut alice, &["alpha", "push"]);

    let pull_res = run_cmd(&mut bob, &["alpha", "pull"]);
    let sync_res = run_cmd(&mut bob, &["alpha", "sync"]);

    vec![
        ("push", vec![rec(&["alpha", "push"], push_res, &temps)]),
        ("pull", vec![rec(&["alpha", "pull"], pull_res, &temps)]),
        ("sync", vec![rec(&["alpha", "sync"], sync_res, &temps)]),
    ]
}

fn scenario_collab_gov() -> Vec<(&'static str, Vec<StepTranscript>)> {
    let maint_dir = tempfile::tempdir().expect("maint");
    let contrib_dir = tempfile::tempdir().expect("contrib");
    let shared = tempfile::tempdir().expect("shared");
    let temps = [maint_dir.path(), contrib_dir.path(), shared.path()];

    let mut maint = make_env(maint_dir.path(), b"gov-pw", 0xA1FA_0004);
    let mut contrib = make_env(contrib_dir.path(), b"contrib-pw", 0xC001_0005);

    let _ = run_cmd(&mut maint, &["alpha", "init", "--accept-single-copy"]);
    fs::write(maint_dir.path().join("lib.rs"), b"pub fn ok() {}\n").expect("write");
    let _ = run_cmd(&mut maint, &["alpha", "snapshot", "-m", "init"]);

    let pubkey_res = run_cmd(&mut maint, &["alpha", "inbox", "pubkey"]);
    let agree_hex = pubkey_res.1.lines().last().unwrap_or("").trim().to_string();

    let _ = run_cmd(&mut contrib, &["alpha", "init", "--accept-single-copy"]);
    fs::write(contrib_dir.path().join("patch.txt"), b"fix\n").expect("write");
    let _ = run_cmd(&mut contrib, &["alpha", "snapshot", "-m", "fix"]);
    let msg_path = shared.path().join("msg.inbox");
    let msg_s = msg_path.to_string_lossy().to_string();
    let _ = run_cmd(
        &mut contrib,
        &[
            "alpha",
            "contribute",
            "--to",
            &agree_hex,
            "--branch",
            "main",
            "-m",
            "ext fix",
            "--out",
            &msg_s,
        ],
    );
    let inbox_open = run_cmd(&mut maint, &["alpha", "inbox", "open", &msg_s]);

    let grant_file = shared.path().join("guest.grant");
    let grant_s = grant_file.to_string_lossy().to_string();
    let grant_issue = run_cmd(
        &mut maint,
        &[
            "alpha",
            "grant",
            "issue",
            "--subject",
            "guest-1",
            "--ttl-secs",
            "3600",
            "--max-downloads",
            "2",
            "--out",
            &grant_s,
        ],
    );
    let grant_verify = run_cmd(&mut maint, &["alpha", "grant", "verify", &grant_s]);

    let cr_create = run_cmd(
        &mut maint,
        &[
            "alpha",
            "cr",
            "create",
            "--title",
            "Golden CR",
            "--branch",
            "main",
        ],
    );
    let cr_approve = run_cmd(
        &mut maint,
        &["alpha", "cr", "approve", "--id", "cr-1", "--stage", "1"],
    );
    let _ = run_cmd(
        &mut maint,
        &[
            "alpha", "cr", "check", "--id", "cr-1", "--name", "ci/test", "--status", "pass",
        ],
    );
    let cr_merge = run_cmd(&mut maint, &["alpha", "cr", "merge-check", "--id", "cr-1"]);

    let audit_verify = run_cmd(&mut maint, &["alpha", "audit", "verify"]);

    vec![
        (
            "inbox",
            vec![
                rec(&["alpha", "inbox", "pubkey"], pubkey_res, &temps),
                rec(&["alpha", "inbox", "open", &msg_s], inbox_open, &temps),
            ],
        ),
        (
            "grant",
            vec![
                rec(
                    &[
                        "alpha",
                        "grant",
                        "issue",
                        "--subject",
                        "guest-1",
                        "--ttl-secs",
                        "3600",
                        "--max-downloads",
                        "2",
                        "--out",
                        &grant_s,
                    ],
                    grant_issue,
                    &temps,
                ),
                rec(
                    &["alpha", "grant", "verify", &grant_s],
                    grant_verify,
                    &temps,
                ),
            ],
        ),
        (
            "cr",
            vec![
                rec(
                    &[
                        "alpha",
                        "cr",
                        "create",
                        "--title",
                        "Golden CR",
                        "--branch",
                        "main",
                    ],
                    cr_create,
                    &temps,
                ),
                rec(
                    &["alpha", "cr", "approve", "--id", "cr-1", "--stage", "1"],
                    cr_approve,
                    &temps,
                ),
                rec(
                    &["alpha", "cr", "merge-check", "--id", "cr-1"],
                    cr_merge,
                    &temps,
                ),
            ],
        ),
        (
            "audit",
            vec![rec(&["alpha", "audit", "verify"], audit_verify, &temps)],
        ),
    ]
}

#[test]
fn golden_cli_transcripts_and_deterministic_repeat() {
    let run_once = || {
        let mut all = Vec::new();
        all.extend(scenario_local_vcs());
        all.extend(scenario_sync_push_pull());
        all.extend(scenario_collab_gov());
        all
    };

    let first = run_once();
    let second = run_once();
    assert_eq!(first.len(), 12);
    assert_eq!(first.len(), second.len());

    for ((name1, steps1), (name2, steps2)) in first.iter().zip(second.iter()) {
        assert_eq!(name1, name2);
        let json1 = to_golden_json(name1, steps1);
        let json2 = to_golden_json(name2, steps2);
        assert_eq!(
            json1, json2,
            "non-deterministic repeat run for golden transcript {name1}"
        );
        assert_golden(name1, &json1);
    }
}
