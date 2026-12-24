//! F3-8 Phase 2 Exit Scenario: 5-node Team-tier network across 3 failure domains.
#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use alpha_chunker::{open_chunk, seal_chunk};
use alpha_cli::{run_cli, CliEnv, EXIT_ERROR, EXIT_OK, EXIT_SINGLE_COPY_AMBER};
use alpha_crypto::{Argon2idParams, BlindIdKey, Clock, DedupSecret, Rng};
use alpha_net::scheduled_transfer::execute_scheduled_transfer;
use alpha_replication::{
    compute_audit_answer, compute_replication_target, drain_node, scrub_chunks, AuditChallenge,
    AuditTracker, DrainStatus, DurabilityGrade, NodeCandidate, NodeClass, SizingInput, StorageTier,
};
use alpha_scheduler::SchedulerConfig;
use alpha_store::{KeychainIdentityStore, LocalRepo, ProjectIndexStore};
use tempfile::TempDir;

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
        Box::new(XorRng(0xA1FA_2026_1224_0001)),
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
    let mut full = vec!["alpha"];
    full.extend_from_slice(args);
    run_cli(full, env)
}

#[test]
fn phase2_exit_five_node_team_tier_three_domains() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("team-repo");
    fs::create_dir_all(&repo_dir).unwrap();

    // 1. Initialize Team-tier repo with r_min=3, commit file, register 5 storage nodes across 3 domains, push.
    let mut env = make_env(&repo_dir, b"team-passphrase-123");
    assert_eq!(
        run(&mut env, &["init", "--r-min", "3", "--accept-single-copy"]),
        EXIT_SINGLE_COPY_AMBER
    );
    let net_dir = tmp.path().join("team-net");
    assert_eq!(
        run(
            &mut env,
            &[
                "network",
                "create",
                "team-net",
                "--dir",
                net_dir.to_str().unwrap()
            ]
        ),
        EXIT_OK
    );

    fs::write(repo_dir.join("design.md"), b"# Alpha Team Design\n").unwrap();
    assert_eq!(
        run(&mut env, &["snapshot", "-m", "initial team commit"]),
        EXIT_OK
    );

    let domains = ["us-east", "eu-west", "ap-south", "us-east", "eu-west"];
    for (idx, dom) in domains.iter().enumerate() {
        let node_dir = tmp.path().join(format!("node-{idx}"));
        let rc = run(
            &mut env,
            &[
                "storage",
                "add",
                node_dir.to_str().unwrap(),
                "--operator",
                dom,
            ],
        );
        assert_eq!(rc, EXIT_OK);
    }

    assert_eq!(run(&mut env, &["storage", "status"]), EXIT_OK);
    assert!(env.stdout_str().contains("Protected"));
    assert_eq!(run(&mut env, &["push"]), EXIT_OK);

    // 2. Verify Team-tier sizing (5 nodes across 3 domains) & kill 1 node -> graceful drain / zero data loss.
    let domains = ["us-east", "eu-west", "ap-south", "us-east", "eu-west"];
    let sizing = compute_replication_target(&SizingInput {
        tier: StorageTier::Team,
        a_target: 0.9999,
        nodes: domains
            .iter()
            .map(|d| (NodeClass::Storage, 0.95, (*d).to_string()))
            .collect(),
        r_min: 3,
        r_max: 6,
        r_load: 3,
        current_r: None,
    });
    assert_eq!(sizing.grade, DurabilityGrade::Protected);
    assert!(sizing.target_r >= 3);

    let dedup = DedupSecret::from_bytes([0x11u8; 32]);
    let blind = BlindIdKey::from_bytes([0x22u8; 32]);
    let sealed = seal_chunk(&dedup, &blind, b"team critical chunk", false).unwrap();
    let cid = sealed.chunk_ref.chunk_id;

    let mut candidates: Vec<NodeCandidate> = (0..5u8)
        .map(|i| NodeCandidate {
            node_id: [i + 1; 32],
            class: NodeClass::Storage,
            failure_domain: domains[usize::from(i)].to_string(),
            free_bytes: 1_000_000_000,
            reliability_score: 0.99,
            quarantined: false,
            draining: false,
        })
        .collect();
    let mut dir: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
    dir.insert(cid, [[1u8; 32], [2u8; 32], [3u8; 32]].into_iter().collect());
    let mut chunk_store = BTreeMap::new();
    chunk_store.insert(cid, sealed.stored.clone());

    assert_eq!(
        drain_node(&[1u8; 32], 3, &mut candidates, &mut dir, &chunk_store),
        DrainStatus::Complete
    );
    assert!(!dir[&cid].contains(&[1u8; 32]));
    assert!(dir[&cid].len() >= 3);

    // 3. Clone with origin offline using remaining replicas + scheduler.
    let (downloaded, _) = execute_scheduled_transfer(
        "phase2-clone",
        &[("node-1", false), ("node-2", true), ("node-3", false)],
        &[(cid, vec!["node-2".into(), "node-3".into()])],
        SchedulerConfig::default(),
        None,
        |_peer, _cid, _hedged| Ok((sealed.stored.clone(), 10)),
    )
    .unwrap();
    assert_eq!(
        open_chunk(&sealed.chunk_ref, &downloaded[&cid])
            .unwrap()
            .expose_plaintext(),
        b"team critical chunk"
    );

    // 4. Corrupt chunk on node-2 detected by self-scrub & repaired; lying node quarantined.
    let mut node2_chunks = BTreeMap::new();
    let mut corrupt = sealed.stored.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xAA;
    node2_chunks.insert(cid, corrupt);
    let scrub = scrub_chunks(&mut node2_chunks, |_c, bytes| {
        open_chunk(&sealed.chunk_ref, bytes).is_ok()
    });
    assert_eq!(scrub.corrupted_chunks, vec![cid]);

    let challenge = AuditChallenge {
        chunk_id: cid,
        nonce: [0x99u8; 16],
    };
    let good_ans = compute_audit_answer(&challenge.nonce, &sealed.stored);
    let mut tracker = AuditTracker::new(2);
    assert!(tracker.verify_response([2u8; 32], &challenge, &sealed.stored, &good_ans));
    assert!(!tracker.verify_response([5u8; 32], &challenge, &sealed.stored, &[0xFFu8; 32]));
    assert!(!tracker.verify_response([5u8; 32], &challenge, &sealed.stored, &[0xFFu8; 32]));
    assert!(tracker.is_quarantined(&[5u8; 32]));

    // 5. Force Under-Replicated below r_min -> storage status shows Under-Replicated & Main push refused.
    let mut rng = XorRng(42);
    let mut repo = LocalRepo::open(&repo_dir, &mut rng, b"team-passphrase-123").unwrap();
    let state = repo.update_eligible_replicas(1).unwrap();
    assert_eq!(state.f3_badge(), "At risk, Under-Replicated");
    drop(repo);

    let mut env_ur = make_env(&repo_dir, b"team-passphrase-123");
    assert_eq!(run(&mut env_ur, &["storage", "status"]), EXIT_ERROR);
    assert!(env_ur.stdout_str().contains("At risk, Under-Replicated"));

    fs::write(repo_dir.join("design.md"), b"# Blocked update\n").unwrap();
    assert_eq!(run(&mut env_ur, &["snapshot", "-m", "blocked"]), EXIT_OK);
    let rc_push = run(&mut env_ur, &["push"]);
    assert_eq!(rc_push, EXIT_ERROR);
    assert!(env_ur.stderr_str().contains("ALPHA-E-STORE-009"));
}
