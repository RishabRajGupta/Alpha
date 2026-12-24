//! Rendezvous placement, rate-limited repair queue, graceful drain, and GC (`F3-2`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use alpha_chunker::parse_header;
use alpha_crypto::blake3_hash;

use crate::sizing::NodeClass;

/// Default GC grace period: 30 days in milliseconds.
pub const DEFAULT_GC_GRACE_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq)]
pub struct NodeCandidate {
    pub node_id: [u8; 32],
    pub class: NodeClass,
    pub failure_domain: String,
    pub free_bytes: u64,
    pub reliability_score: f64,
    pub quarantined: bool,
    pub draining: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementResult {
    pub selected: Vec<[u8; 32]>,
    pub distinct_domains: usize,
}

fn rendezvous_score(chunk_id: &[u8; 32], node_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(chunk_id);
    buf[32..].copy_from_slice(node_id);
    blake3_hash(&buf)
}

/// Rendezvous hashing over eligible `Storage` nodes filtered by class, quota,
/// reliability (`!quarantined && !draining`), and diversity rule (no domain above `ceil(R / 3)`).
#[must_use]
pub fn select_replicas(
    chunk_id: &[u8; 32],
    chunk_size: u64,
    target_r: u8,
    candidates: &[NodeCandidate],
) -> PlacementResult {
    let r = usize::from(target_r.max(1));
    let mut scored: Vec<([u8; 32], &NodeCandidate)> = candidates
        .iter()
        .filter(|n| {
            n.class.contributes_durability()
                && !n.quarantined
                && !n.draining
                && n.free_bytes >= chunk_size
                && n.reliability_score > 0.0
        })
        .map(|n| (rendezvous_score(chunk_id, &n.node_id), n))
        .collect();

    // Sort descending by rendezvous hash score (tie-break by node_id).
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.node_id.cmp(&b.1.node_id)));

    let max_per_domain = if r >= 3 { r.div_ceil(3) } else { r };
    let mut domain_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut selected = Vec::with_capacity(r);
    let mut domains = BTreeSet::new();

    for (_, node) in &scored {
        if selected.len() >= r {
            break;
        }
        let cnt = domain_counts
            .get(node.failure_domain.as_str())
            .copied()
            .unwrap_or(0);
        if cnt < max_per_domain {
            selected.push(node.node_id);
            domain_counts.insert(node.failure_domain.as_str(), cnt + 1);
            domains.insert(node.failure_domain.as_str());
        }
    }

    PlacementResult {
        selected,
        distinct_domains: domains.len(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairItem {
    pub chunk_id: [u8; 32],
    pub surviving_replicas: usize,
    pub target_replicas: usize,
    pub source_node: Option<[u8; 32]>,
    pub dest_nodes: Vec<[u8; 32]>,
}

/// Rate-limited repair queue ordered by fewest surviving replicas first (`F3-2`).
#[derive(Debug, Clone)]
pub struct RepairQueue {
    pub max_per_tick: usize,
    pending: Vec<RepairItem>,
}

impl RepairQueue {
    #[must_use]
    pub const fn new(max_per_tick: usize) -> Self {
        Self {
            max_per_tick: if max_per_tick == 0 { 1 } else { max_per_tick },
            pending: Vec::new(),
        }
    }

    pub fn enqueue(&mut self, item: RepairItem) {
        if let Some(existing) = self
            .pending
            .iter_mut()
            .find(|x| x.chunk_id == item.chunk_id)
        {
            *existing = item;
        } else {
            self.pending.push(item);
        }
        self.pending
            .sort_by_key(|x| (x.surviving_replicas, x.chunk_id));
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn pop_batch(&mut self) -> Vec<RepairItem> {
        let take = self.max_per_tick.min(self.pending.len());
        self.pending.drain(..take).collect()
    }
}

/// Verifies a chunk fetched from a surviving replica before placing it into `directory`.
pub fn verify_and_record_repair(
    chunk_id: &[u8; 32],
    stored_bytes: &[u8],
    dest_node: [u8; 32],
    directory: &mut BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
) -> Result<(), &'static str> {
    parse_header(stored_bytes).map_err(|_| "ALPHA-E-NODE-003: corrupt repair chunk")?;
    directory.entry(*chunk_id).or_default().insert(dest_node);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrainStatus {
    InProgress { remaining_chunks: usize },
    Complete,
}

/// Graceful drain (`F3-2`): marks `node_id` draining and re-replicates all its chunks onto
/// remaining eligible nodes before releasing `node_id`.
pub fn drain_node(
    node_id: &[u8; 32],
    r_min: u8,
    candidates: &mut [NodeCandidate],
    directory: &mut BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    chunk_store: &BTreeMap<[u8; 32], Vec<u8>>,
) -> DrainStatus {
    for c in candidates.iter_mut() {
        if &c.node_id == node_id {
            c.draining = true;
        }
    }

    let mut remaining = 0usize;
    let chunk_ids: Vec<[u8; 32]> = directory
        .iter()
        .filter_map(|(cid, holders)| holders.contains(node_id).then_some(*cid))
        .collect();

    for cid in chunk_ids {
        let Some(bytes) = chunk_store.get(&cid) else {
            remaining += 1;
            continue;
        };
        let placement = select_replicas(&cid, bytes.len() as u64, r_min, candidates);
        for dest in placement.selected {
            let _ = verify_and_record_repair(&cid, bytes, dest, directory);
        }
        let non_draining_count = directory
            .get(&cid)
            .map(|h| h.iter().filter(|id| *id != node_id).count())
            .unwrap_or(0);
        if non_draining_count >= usize::from(r_min) {
            if let Some(holders) = directory.get_mut(&cid) {
                holders.remove(node_id);
            }
        } else {
            remaining += 1;
        }
    }

    if remaining == 0 {
        DrainStatus::Complete
    } else {
        DrainStatus::InProgress {
            remaining_chunks: remaining,
        }
    }
}

/// Garbage collection state with grace-period hold and approval-gated forced purge (`F3-2`).
#[derive(Debug, Clone)]
pub struct GcState {
    pub grace_period_ms: u64,
    pub marked_at_ms: BTreeMap<[u8; 32], u64>,
}

impl Default for GcState {
    fn default() -> Self {
        Self {
            grace_period_ms: DEFAULT_GC_GRACE_MS,
            marked_at_ms: BTreeMap::new(),
        }
    }
}

impl GcState {
    #[must_use]
    pub const fn new(grace_period_ms: u64) -> Self {
        Self {
            grace_period_ms,
            marked_at_ms: BTreeMap::new(),
        }
    }

    pub fn mark_unreachable(&mut self, chunk_id: [u8; 32], now_ms: u64) {
        self.marked_at_ms.entry(chunk_id).or_insert(now_ms);
    }

    pub fn unmark_reachable(&mut self, chunk_id: &[u8; 32]) {
        self.marked_at_ms.remove(chunk_id);
    }

    /// Returns chunks whose grace period has elapsed and removes them from `directory`.
    pub fn sweep_expired(
        &mut self,
        now_ms: u64,
        directory: &mut BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    ) -> Vec<[u8; 32]> {
        let mut expired = Vec::new();
        for (&cid, &marked) in &self.marked_at_ms {
            if now_ms.saturating_sub(marked) >= self.grace_period_ms {
                expired.push(cid);
            }
        }
        for cid in &expired {
            self.marked_at_ms.remove(cid);
            directory.remove(cid);
        }
        expired
    }

    /// Approval-gated immediate purge of all marked unreachable chunks.
    pub fn force_purge_with_approval(
        &mut self,
        approved: bool,
        directory: &mut BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
    ) -> Result<Vec<[u8; 32]>, &'static str> {
        if !approved {
            return Err("ALPHA-E-GOV-003: forced GC purge requires explicit approval");
        }
        let purged: Vec<[u8; 32]> = self.marked_at_ms.keys().copied().collect();
        self.marked_at_ms.clear();
        for cid in &purged {
            directory.remove(cid);
        }
        Ok(purged)
    }
}
