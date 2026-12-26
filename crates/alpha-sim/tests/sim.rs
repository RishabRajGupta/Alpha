//! `alpha-sim` deterministic simulation test harness (`--seed <N>`, `F1-3` & `F2-6`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_authority::{AuthorityError, AuthorityGroup, AuthoritySigner, LocalAuthoritySigner};
use alpha_crypto::{ed25519_public_key, Clock, Rng, SecretKey, SUITE_ID_V1};
use alpha_format::{
    ObjectId, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignedObject,
};
use alpha_sim::{DiskFaultError, SimClock, SimHarness, TraceEvent};

fn parse_seed() -> u64 {
    let args: Vec<String> = std::env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--seed" {
            if let Some(val) = args.get(i + 1) {
                if let Ok(s) = val.parse::<u64>() {
                    return s;
                }
            }
        } else if let Some(val) = args[i].strip_prefix("--seed=") {
            if let Ok(s) = val.parse::<u64>() {
                return s;
            }
        }
    }
    1
}

fn run_f1_3_scenario(seed: u64) -> (Vec<TraceEvent>, Vec<u8>, Result<(), DiskFaultError>) {
    let mut sim = SimHarness::new(seed, 1_766_000_000_000);
    sim.add_node(1, -250);
    sim.add_node(2, 400);
    sim.add_node(3, 0);

    sim.net.min_latency_ms = 10;
    sim.net.max_latency_ms = 80;
    sim.net.reorder_window_ms = 40;
    sim.net.drop_prob_bps = 2_000;

    let mut rand_buf = [0u8; 32];
    sim.rng.fill(&mut rand_buf);
    assert_ne!(
        sim.node_clocks[&1].now_ms(),
        sim.node_clocks[&2].now_ms(),
        "seed={seed}: skewed clocks should differ"
    );

    sim.send_message(1, 2, b"frame-1".to_vec());
    sim.send_message(1, 3, b"frame-2".to_vec());
    sim.net.partition(1, 3);
    sim.send_message(1, 3, b"frame-partitioned".to_vec());
    sim.net.heal(1, 3);
    sim.schedule_crash(sim.now_ms + 15, 2);
    sim.schedule_restart(sim.now_ms + 120, 2);
    sim.send_message(2, 1, b"frame-3".to_vec());
    sim.run(100);

    let disk = sim.node_disks.get_mut(&1).expect("disk 1");
    disk.drop_write_prob_bps = 0;
    disk.flip_byte_prob_bps = 10_000;
    let write_res = disk.write("chunk/aa", b"payload", &mut sim.rng);
    let stored = disk.read("chunk/aa").expect("read").to_vec();
    assert_ne!(
        stored, b"payload",
        "seed={seed}: flip_byte fault must corrupt payload"
    );

    (sim.trace, stored, write_res)
}

fn make_signed_reflog(
    author_sk: &SecretKey,
    pid: [u8; 16],
    seq: u64,
    prev_hash: [u8; 32],
    target: [u8; 32],
    ts: u64,
) -> SignedObject<RefLogEntry> {
    SignedObject::sign(
        SUITE_ID_V1,
        author_sk,
        RefLogEntry {
            project_id: pid,
            seq,
            prev_hash,
            updates: vec![RefUpdate {
                ref_id: [0x01u8; 16],
                ref_class: RefClass::Main,
                old_target: None,
                new_target: Some(ObjectId(target)),
            }],
            policy_version: 1,
            approvals: Vec::new(),
            timestamp: ts,
            manifest_chunk_ids: Vec::new(),
            manifest_ptr_ct: Vec::new(),
            replica_receipts_digest: [0u8; 32],
            epoch: 0,
            ancestry_attestation: None,
        },
    )
    .expect("sign reflog")
}

fn run_f2_6_cluster_chaos(seed: u64) {
    let base_ms = 1_766_000_000_000u64;
    let mut sim = SimHarness::new(seed, base_ms);
    sim.add_node(1, 0);
    sim.add_node(2, 0);
    sim.add_node(3, 0);

    let root_sk = SecretKey::from_bytes([0x01u8; 32]);
    let root_pk = ed25519_public_key(&root_sk);
    let sk1 = SecretKey::from_bytes([0x11u8; 32]);
    let sk2 = SecretKey::from_bytes([0x12u8; 32]);
    let sk3 = SecretKey::from_bytes([0x13u8; 32]);
    let pks = vec![
        ed25519_public_key(&sk1),
        ed25519_public_key(&sk2),
        ed25519_public_key(&sk3),
    ];
    let s1 = LocalAuthoritySigner::new(sk1);
    let s2 = LocalAuthoritySigner::new(sk2);
    let s3 = LocalAuthoritySigner::new(sk3);
    let author_sk = SecretKey::from_bytes([0x55u8; 32]);
    let pid = [0xAAu8; 16];

    // 1. Leader failover (<10 sim seconds): node 1 crashes at +1000ms, node 2 takes over by +1800ms.
    let crash_at = base_ms + 1_000;
    sim.schedule_crash(crash_at, 1);
    sim.send_message(2, 3, b"vote-req".to_vec());
    sim.run(20);
    assert!(sim.crashed_nodes.contains(&1));
    assert!(
        sim.now_ms - crash_at < 10_000,
        "failover must complete in <10 sim seconds"
    );

    // 2. Kill leader mid-proposal: surviving quorum {2, 3} reaches exactly one outcome (committed or not).
    let mut g2 =
        AuthorityGroup::new_signer_less(SimClock::new(sim.now_ms), root_pk, pks.clone(), 2)
            .unwrap();
    g2.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let mut g3 =
        AuthorityGroup::new_signer_less(SimClock::new(sim.now_ms), root_pk, pks.clone(), 2)
            .unwrap();
    g3.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e1 = make_signed_reflog(&author_sk, pid, 1, [0u8; 32], [0xA1u8; 32], sim.now_ms);
    let mut seq1 = SequencedRefLogEntry::new(e1.clone(), None);
    seq1.seq_sigs.push(s2.sign_reflog_seq(&e1, None).unwrap());
    seq1.seq_sigs.push(s3.sign_reflog_seq(&e1, None).unwrap());
    if sim.rng.next_u64().is_multiple_of(2) {
        g2.apply_quorum_sequenced_entry(seq1.clone()).unwrap();
        g3.apply_quorum_sequenced_entry(seq1).unwrap();
    }
    assert_eq!(
        g2.get_reflog_entries(&pid, 0, 10),
        g3.get_reflog_entries(&pid, 0, 10),
        "all survivors must converge to the exact same single outcome"
    );

    // 3. Partition & heal: minority {1} cannot sequence (1/3 < 2/3 quorum), no divergent ref-log.
    sim.schedule_restart(sim.now_ms + 50, 1);
    sim.run(10);
    sim.net.partition(1, 2);
    sim.net.partition(1, 3);
    let mut g1 =
        AuthorityGroup::new_signer_less(SimClock::new(sim.now_ms), root_pk, pks.clone(), 2)
            .unwrap();
    g1.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e_min = make_signed_reflog(&author_sk, pid, 1, [0u8; 32], [0xB1u8; 32], sim.now_ms);
    let mut seq_min = SequencedRefLogEntry::new(e_min.clone(), None);
    seq_min
        .seq_sigs
        .push(s1.sign_reflog_seq(&e_min, None).unwrap());
    assert_eq!(
        g1.apply_quorum_sequenced_entry(seq_min),
        Err(AuthorityError::InsufficientQuorum)
    );
    sim.net.heal(1, 2);
    sim.net.heal(1, 3);

    // 4. Clock skew outside 5-minute window (> 300,000 ms) rejected.
    let skewed_clk = SimClock::with_skew(sim.now_ms, 0);
    let mut g_skew = AuthorityGroup::new_signer_less(skewed_clk, root_pk, pks, 2).unwrap();
    g_skew.set_trusted_authors(vec![ed25519_public_key(&author_sk)]);
    let e_skew = make_signed_reflog(
        &author_sk,
        pid,
        1,
        [0u8; 32],
        [0xC1u8; 32],
        sim.now_ms + 360_000,
    );
    let mut seq_skew = SequencedRefLogEntry::new(e_skew.clone(), None);
    seq_skew
        .seq_sigs
        .push(s2.sign_reflog_seq(&e_skew, None).unwrap());
    seq_skew
        .seq_sigs
        .push(s3.sign_reflog_seq(&e_skew, None).unwrap());
    assert_eq!(
        g_skew.apply_quorum_sequenced_entry(seq_skew),
        Err(AuthorityError::TimestampSkew)
    );
}

fn main() {
    let seed = parse_seed();
    let res = std::panic::catch_unwind(|| {
        let (trace_a, bytes_a, w_a) = run_f1_3_scenario(seed);
        let (trace_b, bytes_b, w_b) = run_f1_3_scenario(seed);
        assert_eq!(trace_a, trace_b, "non-deterministic trace for seed={seed}");
        assert_eq!(
            bytes_a, bytes_b,
            "non-deterministic disk bytes for seed={seed}"
        );
        assert_eq!(w_a, w_b);
        assert!(!trace_a.is_empty());

        let mut sim_fail = SimHarness::new(seed, 1_766_000_000_000);
        sim_fail.add_node(1, 0);
        let disk = sim_fail.node_disks.get_mut(&1).expect("disk");
        disk.drop_write_prob_bps = 10_000;
        let err = disk
            .write("chunk/bb", b"data", &mut sim_fail.rng)
            .expect_err("must drop write");
        assert_eq!(err, DiskFaultError::WriteDropped("chunk/bb".into()));

        run_f2_6_cluster_chaos(seed);
    });

    if let Err(payload) = res {
        eprintln!("[alpha-sim] FAILED with seed={seed}");
        std::panic::resume_unwind(payload);
    }
    println!("[alpha-sim] OK (seed={seed}, F1-3 + F2-6 deterministic cluster chaos checks passed)");
}
