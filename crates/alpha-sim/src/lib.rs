//! Deterministic single-threaded simulator (`F1-3`) for Alpha.
//!
//! Provides:
//! - [`SimClock`] implementing [`alpha_crypto::Clock`] with per-node clock skew
//! - [`SimRng`] implementing [`alpha_crypto::Rng`] (SplitMix64)
//! - Single-threaded [`SimEventQueue`] ordered by `(at_ms, seq)`
//! - [`NetworkFaultModel`] (latency, loss, reorder, partition, clock skew)
//! - Node crash/restart lifecycle
//! - [`FaultyDisk`] wrapper (flip bytes, drop writes)
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use alpha_crypto::{Clock, Rng};

/// Seeded deterministic PRNG (SplitMix64) implementing [`alpha_crypto::Rng`].
#[derive(Clone, Debug)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[must_use]
    pub fn gen_range_u64(&mut self, min_inclusive: u64, max_inclusive: u64) -> u64 {
        if max_inclusive <= min_inclusive {
            return min_inclusive;
        }
        let span = max_inclusive - min_inclusive + 1;
        min_inclusive + (self.next_u64() % span)
    }

    #[must_use]
    pub fn chance_bps(&mut self, bps: u16) -> bool {
        if bps == 0 {
            return false;
        }
        if bps >= 10_000 {
            return true;
        }
        (self.next_u64() % 10_000) < u64::from(bps)
    }
}

impl Rng for SimRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }
}

/// Virtual clock implementing [`alpha_crypto::Clock`], with optional per-node skew.
#[derive(Clone, Debug)]
pub struct SimClock {
    now_ms: u64,
    skew_ms: i64,
}

impl SimClock {
    #[must_use]
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: initial_ms,
            skew_ms: 0,
        }
    }

    #[must_use]
    pub const fn with_skew(initial_ms: u64, skew_ms: i64) -> Self {
        Self {
            now_ms: initial_ms,
            skew_ms,
        }
    }

    pub fn set_now_ms(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
    }

    pub fn set_skew_ms(&mut self, skew_ms: i64) {
        self.skew_ms = skew_ms;
    }
}

impl Clock for SimClock {
    fn now_ms(&self) -> u64 {
        if self.skew_ms >= 0 {
            self.now_ms.saturating_add(self.skew_ms as u64)
        } else {
            self.now_ms.saturating_sub(self.skew_ms.unsigned_abs())
        }
    }
}

/// Network fault configuration for [`SimHarness`].
#[derive(Clone, Debug)]
pub struct NetworkFaultModel {
    pub min_latency_ms: u64,
    pub max_latency_ms: u64,
    pub drop_prob_bps: u16,
    pub reorder_window_ms: u64,
    pub partitions: BTreeSet<(u64, u64)>,
}

impl Default for NetworkFaultModel {
    fn default() -> Self {
        Self {
            min_latency_ms: 5,
            max_latency_ms: 25,
            drop_prob_bps: 0,
            reorder_window_ms: 0,
            partitions: BTreeSet::new(),
        }
    }
}

impl NetworkFaultModel {
    pub fn partition(&mut self, a: u64, b: u64) {
        let pair = if a <= b { (a, b) } else { (b, a) };
        self.partitions.insert(pair);
    }

    pub fn heal(&mut self, a: u64, b: u64) {
        let pair = if a <= b { (a, b) } else { (b, a) };
        self.partitions.remove(&pair);
    }

    #[must_use]
    pub fn is_partitioned(&self, a: u64, b: u64) -> bool {
        let pair = if a <= b { (a, b) } else { (b, a) };
        self.partitions.contains(&pair)
    }
}

/// Disk fault errors produced by [`FaultyDisk`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiskFaultError {
    #[error("ALPHA-E-SIM-001: simulated write dropped for {0}")]
    WriteDropped(String),
    #[error("ALPHA-E-SIM-002: file not found: {0}")]
    NotFound(String),
}

/// Deterministic in-memory disk wrapper with write-drop and byte-flip fault injection.
#[derive(Clone, Debug, Default)]
pub struct FaultyDisk {
    files: BTreeMap<String, Vec<u8>>,
    pub drop_write_prob_bps: u16,
    pub flip_byte_prob_bps: u16,
}

impl FaultyDisk {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn write(
        &mut self,
        path: &str,
        data: &[u8],
        rng: &mut SimRng,
    ) -> Result<(), DiskFaultError> {
        if rng.chance_bps(self.drop_write_prob_bps) {
            return Err(DiskFaultError::WriteDropped(path.to_string()));
        }
        let mut buf = data.to_vec();
        if !buf.is_empty() && rng.chance_bps(self.flip_byte_prob_bps) {
            let idx = (rng.next_u64() as usize) % buf.len();
            let bit = 1u8 << ((rng.next_u64() % 8) as u8);
            buf[idx] ^= bit;
        }
        self.files.insert(path.to_string(), buf);
        Ok(())
    }

    pub fn read(&self, path: &str) -> Result<&[u8], DiskFaultError> {
        self.files
            .get(path)
            .map(Vec::as_slice)
            .ok_or_else(|| DiskFaultError::NotFound(path.to_string()))
    }

    pub fn flip_byte_at(
        &mut self,
        path: &str,
        offset: usize,
        mask: u8,
    ) -> Result<(), DiskFaultError> {
        let buf = self
            .files
            .get_mut(path)
            .ok_or_else(|| DiskFaultError::NotFound(path.to_string()))?;
        if offset < buf.len() {
            buf[offset] ^= mask;
        }
        Ok(())
    }
}

/// Events scheduled on [`SimEventQueue`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimEventKind {
    DeliverMessage {
        from: u64,
        to: u64,
        payload: Vec<u8>,
    },
    NodeCrash {
        node_id: u64,
    },
    NodeRestart {
        node_id: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduledEvent {
    pub at_ms: u64,
    pub seq: u64,
    pub kind: SimEventKind,
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by (at_ms, seq)
        other
            .at_ms
            .cmp(&self.at_ms)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Single-threaded deterministic event queue.
#[derive(Default, Debug)]
pub struct SimEventQueue {
    heap: BinaryHeap<ScheduledEvent>,
    next_seq: u64,
}

impl SimEventQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, at_ms: u64, kind: SimEventKind) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.heap.push(ScheduledEvent { at_ms, seq, kind });
    }

    pub fn pop(&mut self) -> Option<ScheduledEvent> {
        self.heap.pop()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}

/// Deterministic trace record emitted by [`SimHarness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceEvent {
    Sent {
        at_ms: u64,
        from: u64,
        to: u64,
        deliver_at_ms: u64,
    },
    DroppedNetwork {
        at_ms: u64,
        from: u64,
        to: u64,
        reason: &'static str,
    },
    Delivered {
        at_ms: u64,
        from: u64,
        to: u64,
        len: usize,
    },
    Crashed {
        at_ms: u64,
        node_id: u64,
    },
    Restarted {
        at_ms: u64,
        node_id: u64,
    },
}

/// Deterministic multi-node simulator harness (`F1-3`).
pub struct SimHarness {
    pub seed: u64,
    pub rng: SimRng,
    pub now_ms: u64,
    pub queue: SimEventQueue,
    pub net: NetworkFaultModel,
    pub crashed_nodes: BTreeSet<u64>,
    pub node_clocks: BTreeMap<u64, SimClock>,
    pub node_disks: BTreeMap<u64, FaultyDisk>,
    pub trace: Vec<TraceEvent>,
}

impl SimHarness {
    #[must_use]
    pub fn new(seed: u64, initial_ms: u64) -> Self {
        Self {
            seed,
            rng: SimRng::new(seed),
            now_ms: initial_ms,
            queue: SimEventQueue::new(),
            net: NetworkFaultModel::default(),
            crashed_nodes: BTreeSet::new(),
            node_clocks: BTreeMap::new(),
            node_disks: BTreeMap::new(),
            trace: Vec::new(),
        }
    }

    pub fn add_node(&mut self, node_id: u64, skew_ms: i64) {
        self.node_clocks
            .insert(node_id, SimClock::with_skew(self.now_ms, skew_ms));
        self.node_disks.insert(node_id, FaultyDisk::new());
    }

    pub fn send_message(&mut self, from: u64, to: u64, payload: Vec<u8>) {
        if self.crashed_nodes.contains(&from) {
            self.trace.push(TraceEvent::DroppedNetwork {
                at_ms: self.now_ms,
                from,
                to,
                reason: "sender_crashed",
            });
            return;
        }
        if self.net.is_partitioned(from, to) {
            self.trace.push(TraceEvent::DroppedNetwork {
                at_ms: self.now_ms,
                from,
                to,
                reason: "partition",
            });
            return;
        }
        if self.rng.chance_bps(self.net.drop_prob_bps) {
            self.trace.push(TraceEvent::DroppedNetwork {
                at_ms: self.now_ms,
                from,
                to,
                reason: "packet_loss",
            });
            return;
        }
        let base_lat = self
            .rng
            .gen_range_u64(self.net.min_latency_ms, self.net.max_latency_ms);
        let jitter = self.rng.gen_range_u64(0, self.net.reorder_window_ms);
        let deliver_at = self.now_ms.saturating_add(base_lat).saturating_add(jitter);
        self.trace.push(TraceEvent::Sent {
            at_ms: self.now_ms,
            from,
            to,
            deliver_at_ms: deliver_at,
        });
        self.queue.push(
            deliver_at,
            SimEventKind::DeliverMessage { from, to, payload },
        );
    }

    pub fn schedule_crash(&mut self, at_ms: u64, node_id: u64) {
        self.queue.push(at_ms, SimEventKind::NodeCrash { node_id });
    }

    pub fn schedule_restart(&mut self, at_ms: u64, node_id: u64) {
        self.queue
            .push(at_ms, SimEventKind::NodeRestart { node_id });
    }

    /// Runs all queued events up to `max_steps`, advancing virtual clocks deterministically.
    pub fn run(&mut self, max_steps: usize) -> usize {
        let mut steps = 0;
        while steps < max_steps {
            let Some(ev) = self.queue.pop() else {
                break;
            };
            self.now_ms = ev.at_ms;
            for clk in self.node_clocks.values_mut() {
                clk.set_now_ms(self.now_ms);
            }
            match ev.kind {
                SimEventKind::DeliverMessage { from, to, payload } => {
                    if self.crashed_nodes.contains(&to) {
                        self.trace.push(TraceEvent::DroppedNetwork {
                            at_ms: self.now_ms,
                            from,
                            to,
                            reason: "receiver_crashed",
                        });
                    } else if self.net.is_partitioned(from, to) {
                        self.trace.push(TraceEvent::DroppedNetwork {
                            at_ms: self.now_ms,
                            from,
                            to,
                            reason: "partition_in_flight",
                        });
                    } else {
                        self.trace.push(TraceEvent::Delivered {
                            at_ms: self.now_ms,
                            from,
                            to,
                            len: payload.len(),
                        });
                    }
                }
                SimEventKind::NodeCrash { node_id } => {
                    self.crashed_nodes.insert(node_id);
                    self.trace.push(TraceEvent::Crashed {
                        at_ms: self.now_ms,
                        node_id,
                    });
                }
                SimEventKind::NodeRestart { node_id } => {
                    self.crashed_nodes.remove(&node_id);
                    self.trace.push(TraceEvent::Restarted {
                        at_ms: self.now_ms,
                        node_id,
                    });
                }
            }
            steps += 1;
        }
        steps
    }
}
