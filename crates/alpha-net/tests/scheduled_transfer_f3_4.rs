#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::atomic::{AtomicUsize, Ordering};

use alpha_chunker::seal_chunk;
use alpha_crypto::{BlindIdKey, DedupSecret};
use alpha_net::scheduled_transfer::execute_scheduled_transfer;
use alpha_scheduler::SchedulerConfig;
use alpha_store::MetaDb;
use tempfile::TempDir;

#[test]
fn f3_4_resumes_mid_clone_without_redownload_and_drops_lying_peer() {
    let dir = TempDir::new().unwrap();
    let alpha_dir = dir.path().join(".alpha");
    std::fs::create_dir_all(&alpha_dir).unwrap();
    let mut db = MetaDb::open(&alpha_dir).unwrap();

    let dedup = DedupSecret::from_bytes([0x11u8; 32]);
    let blind = BlindIdKey::from_bytes([0x22u8; 32]);
    let c1 = seal_chunk(&dedup, &blind, b"chunk one payload", false).unwrap();
    let c2 = seal_chunk(&dedup, &blind, b"chunk two payload", false).unwrap();

    let cid1 = c1.chunk_ref.chunk_id;
    let cid2 = c2.chunk_ref.chunk_id;

    // Phase 1: simulate first chunk downloaded and journaled before kill.
    db.record_transfer_chunk("clone-job-1", &cid1, c1.stored.len())
        .unwrap();

    // Phase 2: resume transfer with lying-peer (sends corrupt bytes) and honest-peer.
    let fetch_calls_c1 = AtomicUsize::new(0);
    let (downloaded, report) = execute_scheduled_transfer(
        "clone-job-1",
        &[("lying-peer", true), ("honest-peer", false)],
        &[
            (cid1, vec!["lying-peer".into(), "honest-peer".into()]),
            (cid2, vec!["lying-peer".into(), "honest-peer".into()]),
        ],
        SchedulerConfig::default(),
        Some(&mut db),
        |peer, cid, _hedged| {
            if *cid == cid1 {
                fetch_calls_c1.fetch_add(1, Ordering::SeqCst);
            }
            if peer == "lying-peer" {
                // Corrupt bytes -> verify_chunk_id fails -> peer dropped immediately!
                return Ok((vec![0xFFu8; 64], 5));
            }
            if *cid == cid2 {
                return Ok((c2.stored.clone(), 15));
            }
            Err(false)
        },
    )
    .unwrap();

    assert_eq!(
        fetch_calls_c1.load(Ordering::SeqCst),
        0,
        "c1 must NOT be re-downloaded"
    );
    assert_eq!(report.chunks_resumed, 1);
    assert_eq!(report.chunks_downloaded, 1);
    assert_eq!(report.dropped_peers, vec!["lying-peer".to_string()]);
    assert_eq!(downloaded.get(&cid2).unwrap(), &c2.stored);
    // Journal cleared on completion
    assert!(db
        .verified_transfer_chunks("clone-job-1")
        .unwrap()
        .is_empty());
}
