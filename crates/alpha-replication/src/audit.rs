//! Challenge audits (`alpha/v1/audit-answer`), self-scrubbing, and quarantine (`F3-3`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use alpha_chunker::parse_header;
use alpha_crypto::blake3_keyed;

const DOMAIN_AUDIT_ANSWER: &[u8] = b"alpha/v1/audit-answer";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChallenge {
    pub chunk_id: [u8; 32],
    pub nonce: [u8; 16],
}

/// Computes `BLAKE3_keyed(nonce_padded, "alpha/v1/audit-answer" || chunk_bytes)`.
#[must_use]
pub fn compute_audit_answer(nonce: &[u8; 16], stored_chunk: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(nonce);
    let mut msg = Vec::with_capacity(DOMAIN_AUDIT_ANSWER.len() + stored_chunk.len());
    msg.extend_from_slice(DOMAIN_AUDIT_ANSWER);
    msg.extend_from_slice(stored_chunk);
    blake3_keyed(&key, &msg)
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditRecord {
    pub reliability_score: f64,
    pub consecutive_failures: u32,
    pub quarantined: bool,
}

impl Default for AuditRecord {
    fn default() -> Self {
        Self {
            reliability_score: 1.0,
            consecutive_failures: 0,
            quarantined: false,
        }
    }
}

/// Tracks per-node audit reliability and quarantines lying/failing nodes (`F3-3`).
#[derive(Debug, Clone)]
pub struct AuditTracker {
    pub quarantine_threshold: u32,
    pub nodes: BTreeMap<[u8; 32], AuditRecord>,
}

impl AuditTracker {
    #[must_use]
    pub const fn new(quarantine_threshold: u32) -> Self {
        Self {
            quarantine_threshold: if quarantine_threshold == 0 {
                1
            } else {
                quarantine_threshold
            },
            nodes: BTreeMap::new(),
        }
    }

    pub fn verify_response(
        &mut self,
        node_id: [u8; 32],
        challenge: &AuditChallenge,
        stored_chunk: &[u8],
        answered_mac: &[u8; 32],
    ) -> bool {
        let expected = compute_audit_answer(&challenge.nonce, stored_chunk);
        let ok = &expected == answered_mac;
        let rec = self.nodes.entry(node_id).or_default();
        if ok {
            rec.consecutive_failures = 0;
            rec.reliability_score = (rec.reliability_score * 0.8 + 0.2).min(1.0);
        } else {
            rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
            rec.reliability_score *= 0.5;
            if rec.consecutive_failures >= self.quarantine_threshold {
                rec.quarantined = true;
            }
        }
        ok
    }

    #[must_use]
    pub fn is_quarantined(&self, node_id: &[u8; 32]) -> bool {
        self.nodes.get(node_id).is_some_and(|r| r.quarantined)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubReport {
    pub verified_chunks: usize,
    pub corrupted_chunks: Vec<[u8; 32]>,
}

/// Self-scrubs a node's stored chunks: any chunk with corrupt header or tampered bytes
/// is removed from the node's served set and returned for repair from another replica.
pub fn scrub_chunks<F>(
    node_chunks: &mut BTreeMap<[u8; 32], Vec<u8>>,
    verify_extra: F,
) -> ScrubReport
where
    F: Fn(&[u8; 32], &[u8]) -> bool,
{
    let mut verified_chunks = 0usize;
    let mut corrupted_chunks = Vec::new();
    let ids: Vec<[u8; 32]> = node_chunks.keys().copied().collect();
    for cid in ids {
        let valid = match node_chunks.get(&cid) {
            Some(bytes) => parse_header(bytes).is_ok() && verify_extra(&cid, bytes),
            None => false,
        };
        if valid {
            verified_chunks += 1;
        } else {
            node_chunks.remove(&cid);
            corrupted_chunks.push(cid);
        }
    }
    ScrubReport {
        verified_chunks,
        corrupted_chunks,
    }
}
