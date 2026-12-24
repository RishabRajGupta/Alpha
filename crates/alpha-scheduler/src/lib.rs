#![no_std]
#![forbid(unsafe_code)]

//! Pure `alloc`-only transfer scheduler for Alpha (F3-4).
//!
//! Features:
//! - Per-peer EWMA throughput, latency, and failure-rate metrics.
//! - v1.0 §8.7 composite peer scoring with same-site preference.
//! - Work-stealing chunk queue with per-peer in-flight caps.
//! - Hedged slow-tail requests without double-counting completed bytes.
//! - Automatic drop/quarantine of lying/corrupting peers and resumable state.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
/// 32-byte content-addressed chunk identifier.
pub type ChunkId = [u8; 32];

/// Errors returned by the transfer scheduler.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchedulerError {
    #[error("ALPHA-E-SCHED-001: chunk not tracked in transfer job")]
    UnknownChunk,
    #[error("ALPHA-E-SCHED-002: no eligible healthy peers remain for chunk")]
    NoEligiblePeers,
}

/// Configuration for the transfer scheduler.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SchedulerConfig {
    /// EWMA smoothing factor alpha in `(0.0, 1.0]`.
    pub ewma_alpha: f64,
    /// Maximum concurrent in-flight chunks per peer.
    pub max_inflight_per_peer: usize,
    /// Elapsed milliseconds before a slow in-flight chunk is hedged to a second peer.
    pub hedge_after_ms: u64,
    /// Score multiplier for peers in the same site / failure domain.
    pub same_site_bonus: f64,
    /// Maximum allowed failures before a peer is dropped from the job.
    pub max_peer_failures: u32,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            ewma_alpha: 0.3,
            max_inflight_per_peer: 4,
            hedge_after_ms: 400,
            same_site_bonus: 1.5,
            max_peer_failures: 3,
        }
    }
}

/// Per-peer EWMA performance and reliability telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerStats {
    pub peer_id: String,
    pub same_site: bool,
    /// EWMA throughput in bytes per second.
    pub ewma_throughput_bps: f64,
    /// EWMA latency in milliseconds.
    pub ewma_latency_ms: f64,
    /// EWMA failure rate in `[0.0, 1.0]`.
    pub ewma_failure_rate: f64,
    pub consecutive_failures: u32,
    pub dropped: bool,
    pub inflight: usize,
}

impl PeerStats {
    /// Create initial peer stats with optimistic baseline estimates.
    #[must_use]
    pub fn new(peer_id: String, same_site: bool) -> Self {
        Self {
            peer_id,
            same_site,
            ewma_throughput_bps: 1_000_000.0,
            ewma_latency_ms: 25.0,
            ewma_failure_rate: 0.0,
            consecutive_failures: 0,
            dropped: false,
            inflight: 0,
        }
    }

    /// Compute the v1.0 §8.7 composite peer score (higher is better).
    #[must_use]
    pub fn score(&self, same_site_bonus: f64) -> f64 {
        if self.dropped {
            return 0.0;
        }
        let reliability = (1.0 - self.ewma_failure_rate).clamp(0.01, 1.0);
        let throughput_mbps = (self.ewma_throughput_bps / 1_000_000.0).max(0.05);
        let latency_factor = 100.0 / self.ewma_latency_ms.max(1.0);
        let site_mult = if self.same_site { same_site_bonus } else { 1.0 };
        throughput_mbps * latency_factor * reliability * site_mult
    }
}

/// An active dispatch assignment for a chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchAssignment {
    pub chunk_id: ChunkId,
    pub peer_id: String,
    pub hedged: bool,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone)]
struct ChunkTask {
    holders: Vec<String>,
    inflight_peers: Vec<(String, u64)>,
    completed: bool,
    bytes: usize,
}

/// Pure transfer scheduler managing chunk dispatch, hedging, and peer scoring.
#[derive(Debug, Clone)]
pub struct TransferScheduler {
    config: SchedulerConfig,
    peers: BTreeMap<String, PeerStats>,
    tasks: BTreeMap<ChunkId, ChunkTask>,
    order: Vec<ChunkId>,
    verified_bytes: u64,
    verified_chunks: usize,
}

impl TransferScheduler {
    /// Create a new transfer scheduler.
    #[must_use]
    pub fn new(config: SchedulerConfig) -> Self {
        Self {
            config,
            peers: BTreeMap::new(),
            tasks: BTreeMap::new(),
            order: Vec::new(),
            verified_bytes: 0,
            verified_chunks: 0,
        }
    }

    /// Register or update a peer's site locality.
    pub fn add_peer(&mut self, peer_id: String, same_site: bool) {
        self.peers
            .entry(peer_id.clone())
            .or_insert_with(|| PeerStats::new(peer_id, same_site));
    }

    /// Enqueue a chunk with the list of peer IDs that advertise it.
    pub fn enqueue_chunk(&mut self, chunk_id: ChunkId, holders: Vec<String>) {
        if self.tasks.contains_key(&chunk_id) {
            return;
        }
        self.order.push(chunk_id);
        self.tasks.insert(
            chunk_id,
            ChunkTask {
                holders,
                inflight_peers: Vec::new(),
                completed: false,
                bytes: 0,
            },
        );
    }

    /// Mark a chunk as already verified (e.g., resumed from `meta.db` transfer journal).
    pub fn mark_already_verified(&mut self, chunk_id: ChunkId, bytes: usize) {
        if let Some(task) = self.tasks.get_mut(&chunk_id) {
            if !task.completed {
                task.completed = true;
                task.bytes = bytes;
                task.inflight_peers.clear();
                self.verified_chunks += 1;
                self.verified_bytes += bytes as u64;
            }
        }
    }

    /// Poll the next batch of chunk dispatches (including hedged tail requests) at `now_ms`.
    pub fn next_dispatches(&mut self, now_ms: u64) -> Vec<DispatchAssignment> {
        let mut dispatches = Vec::new();

        // First pass: dispatch unstarted pending chunks to highest-scoring available peer.
        for chunk_id in &self.order {
            let Some(task) = self.tasks.get(chunk_id) else {
                continue;
            };
            if task.completed || !task.inflight_peers.is_empty() {
                continue;
            }
            if let Some(peer_id) = self.pick_best_peer(&task.holders, &[]) {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.inflight += 1;
                }
                if let Some(task_mut) = self.tasks.get_mut(chunk_id) {
                    task_mut.inflight_peers.push((peer_id.clone(), now_ms));
                }
                dispatches.push(DispatchAssignment {
                    chunk_id: *chunk_id,
                    peer_id,
                    hedged: false,
                    started_at_ms: now_ms,
                });
            }
        }

        // Second pass: hedge slow-tail chunks that have been in-flight longer than `hedge_after_ms`.
        for chunk_id in &self.order {
            let Some(task) = self.tasks.get(chunk_id) else {
                continue;
            };
            if task.completed || task.inflight_peers.len() != 1 {
                continue;
            }
            let (ref first_peer, started_at) = task.inflight_peers[0];
            if now_ms.saturating_sub(started_at) < self.config.hedge_after_ms {
                continue;
            }
            let exclude = [first_peer.clone()];
            if let Some(hedge_peer) = self.pick_best_peer(&task.holders, &exclude) {
                if let Some(peer) = self.peers.get_mut(&hedge_peer) {
                    peer.inflight += 1;
                }
                if let Some(task_mut) = self.tasks.get_mut(chunk_id) {
                    task_mut.inflight_peers.push((hedge_peer.clone(), now_ms));
                }
                dispatches.push(DispatchAssignment {
                    chunk_id: *chunk_id,
                    peer_id: hedge_peer,
                    hedged: true,
                    started_at_ms: now_ms,
                });
            }
        }

        dispatches
    }

    /// Record successful verified completion of `chunk_id` from `peer_id`.
    /// Returns `true` if this completion counted (first verified arrival), `false` if duplicate from a hedged sibling.
    pub fn record_success(
        &mut self,
        chunk_id: &ChunkId,
        peer_id: &str,
        bytes: usize,
        elapsed_ms: u64,
    ) -> Result<bool, SchedulerError> {
        let task = self
            .tasks
            .get_mut(chunk_id)
            .ok_or(SchedulerError::UnknownChunk)?;

        // Decrement inflight for all peers that were working on this chunk.
        for (p, _) in task.inflight_peers.drain(..) {
            if let Some(stats) = self.peers.get_mut(&p) {
                stats.inflight = stats.inflight.saturating_sub(1);
            }
        }

        // Update EWMA for the winning peer.
        if let Some(stats) = self.peers.get_mut(peer_id) {
            let alpha = self.config.ewma_alpha;
            let lat = elapsed_ms.max(1) as f64;
            let bps = (bytes as f64) * 1000.0 / lat;
            stats.ewma_latency_ms = alpha * lat + (1.0 - alpha) * stats.ewma_latency_ms;
            stats.ewma_throughput_bps = alpha * bps + (1.0 - alpha) * stats.ewma_throughput_bps;
            stats.ewma_failure_rate *= 1.0 - alpha;
            stats.consecutive_failures = 0;
        }

        if task.completed {
            // Hedged duplicate arrived late — do not double-count!
            return Ok(false);
        }

        task.completed = true;
        task.bytes = bytes;
        self.verified_chunks += 1;
        self.verified_bytes += bytes as u64;
        Ok(true)
    }

    /// Record a transport failure or hash-verification failure (lying peer).
    /// Drops the peer if `corruption` is true or consecutive failures reach `max_peer_failures`.
    pub fn record_failure(
        &mut self,
        chunk_id: &ChunkId,
        peer_id: &str,
        corruption: bool,
    ) -> Result<(), SchedulerError> {
        let task = self
            .tasks
            .get_mut(chunk_id)
            .ok_or(SchedulerError::UnknownChunk)?;
        task.inflight_peers.retain(|(p, _)| p != peer_id);

        if let Some(stats) = self.peers.get_mut(peer_id) {
            stats.inflight = stats.inflight.saturating_sub(1);
            let alpha = self.config.ewma_alpha;
            stats.ewma_failure_rate = alpha * 1.0 + (1.0 - alpha) * stats.ewma_failure_rate;
            stats.consecutive_failures += 1;
            if corruption || stats.consecutive_failures >= self.config.max_peer_failures {
                stats.dropped = true;
            }
        }

        // Check if any non-dropped holder remains for an incomplete chunk.
        if !task.completed {
            let has_healthy = task
                .holders
                .iter()
                .any(|h| self.peers.get(h).is_some_and(|s| !s.dropped));
            if !has_healthy {
                return Err(SchedulerError::NoEligiblePeers);
            }
        }
        Ok(())
    }

    /// Return `true` when all enqueued chunks are verified complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.tasks.values().all(|t| t.completed)
    }

    /// Total unique verified bytes transferred (never double-counts hedged completions).
    #[must_use]
    pub fn verified_bytes(&self) -> u64 {
        self.verified_bytes
    }

    /// Total unique verified chunks completed.
    #[must_use]
    pub fn verified_chunks(&self) -> usize {
        self.verified_chunks
    }

    /// Inspect peer telemetry.
    #[must_use]
    pub fn peer_stats(&self, peer_id: &str) -> Option<&PeerStats> {
        self.peers.get(peer_id)
    }

    /// List all completed chunk IDs.
    #[must_use]
    pub fn completed_chunks(&self) -> BTreeSet<ChunkId> {
        self.tasks
            .iter()
            .filter(|(_, t)| t.completed)
            .map(|(id, _)| *id)
            .collect()
    }

    fn pick_best_peer(&self, holders: &[String], exclude: &[String]) -> Option<String> {
        let mut best: Option<(&str, f64)> = None;
        for h in holders {
            if exclude.iter().any(|e| e == h) {
                continue;
            }
            let Some(stats) = self.peers.get(h) else {
                continue;
            };
            if stats.dropped || stats.inflight >= self.config.max_inflight_per_peer {
                continue;
            }
            let score = stats.score(self.config.same_site_bonus);
            match best {
                None => best = Some((h.as_str(), score)),
                Some((_, best_score)) if score > best_score => best = Some((h.as_str(), score)),
                _ => {}
            }
        }
        best.map(|(id, _)| String::from(id))
    }
}
