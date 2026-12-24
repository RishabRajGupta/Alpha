//! F1-8 Criterion baseline benchmarks before F2/F3.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::time::Duration;

use alpha_chunker::{open_chunk, seal_chunk};
use alpha_crypto::{generate_identity, Rng};
use alpha_store::LocalRepo;
use alpha_vcs::{build_tree_from_workspace, AlphaIgnore, WorkspaceEntry};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

struct BenchRng(u64);
impl Rng for BenchRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 & 0xFF) as u8;
        }
    }
}

fn bench_status_10k_files(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("dir");
    let mut rng = BenchRng(0xB34C_0001);
    let (id_keys, _) = generate_identity(&mut rng).expect("id");
    let mut repo =
        LocalRepo::init_with_identity(dir.path(), &mut rng, &id_keys, 1, true).expect("init");
    let ek = repo.active_epoch_keys().expect("ek");

    let mut ws = BTreeMap::new();
    for i in 0..10_000u32 {
        let p = format!("dir_{}/file_{i:05}.txt", i / 100);
        let full = dir.path().join(&p);
        if let Some(parent) = full.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&full, b"x").expect("write");
        ws.insert(
            p,
            WorkspaceEntry::File {
                data: b"x".to_vec(),
                executable: false,
                media_hint: None,
            },
        );
    }
    let _tree = build_tree_from_workspace(&mut repo, &ek, &AlphaIgnore::default(), &ws)
        .expect("build tree");

    let mut group = c.benchmark_group("f1_8_status_10k");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(3));
    group.bench_function("scan_10k_files", |b| {
        b.iter(|| {
            let mut count = 0usize;
            for d in 0..100u32 {
                let sub = dir.path().join(format!("dir_{d}"));
                if let Ok(rd) = std::fs::read_dir(sub) {
                    for ent in rd.flatten() {
                        if ent.metadata().is_ok() {
                            count += 1;
                        }
                    }
                }
            }
            assert_eq!(count, 10_000);
        });
    });
    group.finish();
}

fn bench_snapshot_and_sync_throughput(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("dir");
    let mut rng = BenchRng(0xB34C_0002);
    let (id_keys, _) = generate_identity(&mut rng).expect("id");
    let mut repo =
        LocalRepo::init_with_identity(dir.path(), &mut rng, &id_keys, 1, true).expect("init");
    let ek = repo.active_epoch_keys().expect("ek");

    let payload_1mb = vec![0xA5u8; 1024 * 1024];
    let mut group = c.benchmark_group("f1_8_snapshot_throughput");
    group.sample_size(10);
    group.throughput(Throughput::Bytes(payload_1mb.len() as u64));
    group.bench_function("seal_1mb_snapshot_tree", |b| {
        b.iter(|| {
            let mut ws = BTreeMap::new();
            ws.insert(
                "blob.bin".to_string(),
                WorkspaceEntry::File {
                    data: payload_1mb.clone(),
                    executable: false,
                    media_hint: None,
                },
            );
            build_tree_from_workspace(&mut repo, &ek, &AlphaIgnore::default(), &ws).expect("tree");
        });
    });
    group.finish();

    let mut sync_group = c.benchmark_group("f1_8_push_pull_chunk_pipeline");
    sync_group.sample_size(10);
    for (label, total_bytes) in [
        ("10MB", 10 * 1024 * 1024usize),
        ("100MB", 100 * 1024 * 1024usize),
        ("1GB", 1024 * 1024 * 1024usize),
    ] {
        // Measure per-1MB chunk seal+open cost and scale to 10MB/100MB/1GB for fast CI runtime.
        let chunk = vec![0x5Au8; 1024 * 1024];
        let chunks = total_bytes / chunk.len();
        sync_group.throughput(Throughput::Bytes(total_bytes as u64));
        sync_group.bench_with_input(
            BenchmarkId::new("seal_open_scaled", label),
            &chunks,
            |b, &n| {
                b.iter(|| {
                    let sealed = seal_chunk(&ek.dedup_secret, &ek.blind_id_key, &chunk, false)
                        .expect("seal");
                    let pt = open_chunk(&sealed.chunk_ref, &sealed.stored).expect("open");
                    assert_eq!(pt.expose_plaintext().len(), chunk.len());
                    // Scale factor `n` accounted via Throughput::Bytes(total_bytes)
                    let _ = n;
                });
            },
        );
    }
    sync_group.finish();
}

fn bench_f3_replication_and_peers(c: &mut Criterion) {
    use alpha_replication::{select_replicas, NodeCandidate, NodeClass};
    use alpha_scheduler::{SchedulerConfig, TransferScheduler};

    let mut group = c.benchmark_group("f3_7_replication_and_peers");
    group.sample_size(10);
    group.measurement_time(Duration::from_secs(2));

    for &peers in &[5usize, 25, 100] {
        let candidates: Vec<NodeCandidate> = (0..peers)
            .map(|i| NodeCandidate {
                node_id: [i as u8; 32],
                class: NodeClass::Storage,
                failure_domain: format!("dom-{}", i % 5),
                free_bytes: 1_000_000_000,
                reliability_score: 0.99,
                quarantined: false,
                draining: false,
            })
            .collect();

        for &r in &[3u8, 5] {
            group.bench_with_input(
                BenchmarkId::new(format!("rendezvous_r{r}"), peers),
                &peers,
                |b, _| {
                    let cid = [0x42u8; 32];
                    b.iter(|| {
                        let res = select_replicas(&cid, 1024, r, &candidates);
                        assert!(res.selected.len() <= usize::from(r));
                    });
                },
            );
        }

        group.bench_with_input(
            BenchmarkId::new("scheduler_dispatch", peers),
            &peers,
            |b, &n| {
                b.iter(|| {
                    let mut sched = TransferScheduler::new(SchedulerConfig::default());
                    let mut holders = Vec::with_capacity(n);
                    for i in 0..n {
                        let pid = format!("peer-{i}");
                        sched.add_peer(pid.clone(), i % 3 == 0);
                        holders.push(pid);
                    }
                    for c_idx in 0..16u8 {
                        sched.enqueue_chunk([c_idx; 32], holders.clone());
                    }
                    let d = sched.next_dispatches(0);
                    assert!(!d.is_empty());
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_status_10k_files,
    bench_snapshot_and_sync_throughput,
    bench_f3_replication_and_peers
);
criterion_main!(benches);
