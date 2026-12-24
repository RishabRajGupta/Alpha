use alpha_scheduler::{ChunkId, SchedulerConfig, SchedulerError, TransferScheduler};

fn cid(byte: u8) -> ChunkId {
    [byte; 32]
}

#[test]
fn scheduler_prefers_same_site_and_higher_throughput_peer() {
    let mut sched = TransferScheduler::new(SchedulerConfig::default());
    sched.add_peer("remote-a".into(), false);
    sched.add_peer("local-b".into(), true);

    sched.enqueue_chunk(cid(1), vec!["remote-a".into(), "local-b".into()]);
    let dispatches = sched.next_dispatches(0);
    assert_eq!(dispatches.len(), 1);
    assert_eq!(dispatches[0].peer_id, "local-b");
    assert!(!dispatches[0].hedged);
}

#[test]
fn scheduler_hedges_slow_tail_and_never_double_counts_bytes() {
    let cfg = SchedulerConfig {
        hedge_after_ms: 100,
        ..SchedulerConfig::default()
    };
    let mut sched = TransferScheduler::new(cfg);
    sched.add_peer("slow-peer".into(), true);
    sched.add_peer("fast-peer".into(), false);

    let c1 = cid(10);
    sched.enqueue_chunk(c1, vec!["slow-peer".into(), "fast-peer".into()]);

    // Initial dispatch goes to slow-peer (same-site).
    let d1 = sched.next_dispatches(0);
    assert_eq!(d1.len(), 1);
    assert_eq!(d1[0].peer_id, "slow-peer");

    // At t=150ms (>100ms), hedged request goes to fast-peer.
    let d2 = sched.next_dispatches(150);
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].peer_id, "fast-peer");
    assert!(d2[0].hedged);

    // fast-peer finishes first (4096 bytes).
    let counted1 = sched.record_success(&c1, "fast-peer", 4096, 20).unwrap();
    assert!(counted1);

    // slow-peer finishes late — must NOT double count.
    let counted2 = sched.record_success(&c1, "slow-peer", 4096, 200).unwrap();
    assert!(!counted2);

    assert_eq!(sched.verified_chunks(), 1);
    assert_eq!(sched.verified_bytes(), 4096);
    assert!(sched.is_complete());
}

#[test]
fn scheduler_drops_lying_peer_and_reassigns_to_healthy_peer() {
    let mut sched = TransferScheduler::new(SchedulerConfig::default());
    sched.add_peer("lying-peer".into(), true);
    sched.add_peer("honest-peer".into(), false);

    let c1 = cid(42);
    sched.enqueue_chunk(c1, vec!["lying-peer".into(), "honest-peer".into()]);
    let d1 = sched.next_dispatches(0);
    assert_eq!(d1[0].peer_id, "lying-peer");

    // Lying peer returned corrupted data -> immediately dropped, chunk reassigned.
    sched.record_failure(&c1, "lying-peer", true).unwrap();
    assert!(sched.peer_stats("lying-peer").unwrap().dropped);

    let d2 = sched.next_dispatches(50);
    assert_eq!(d2.len(), 1);
    assert_eq!(d2[0].peer_id, "honest-peer");

    assert!(sched.record_success(&c1, "honest-peer", 1024, 10).unwrap());
    assert!(sched.is_complete());
}

#[test]
fn scheduler_returns_error_when_all_peers_dropped() {
    let mut sched = TransferScheduler::new(SchedulerConfig::default());
    sched.add_peer("bad-only".into(), false);
    let c1 = cid(99);
    sched.enqueue_chunk(c1, vec!["bad-only".into()]);
    let _ = sched.next_dispatches(0);
    let err = sched.record_failure(&c1, "bad-only", true).unwrap_err();
    assert_eq!(err, SchedulerError::NoEligiblePeers);
}

#[test]
fn scheduler_resumes_skipping_already_verified_chunks() {
    let mut sched = TransferScheduler::new(SchedulerConfig::default());
    sched.add_peer("peer-1".into(), true);
    let c1 = cid(1);
    let c2 = cid(2);
    sched.enqueue_chunk(c1, vec!["peer-1".into()]);
    sched.enqueue_chunk(c2, vec!["peer-1".into()]);

    sched.mark_already_verified(c1, 2048);
    let d = sched.next_dispatches(0);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].chunk_id, c2);
}
