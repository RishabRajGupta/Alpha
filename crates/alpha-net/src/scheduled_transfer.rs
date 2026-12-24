//! Resumable scheduled chunk transfer integrating `alpha-scheduler` + `MetaDb` (`F3-4`).

use std::collections::BTreeMap;

use alpha_chunker::parse_header;
use alpha_scheduler::{SchedulerConfig, TransferScheduler};
use alpha_store::MetaDb;

use crate::NetError;

/// Map of verified chunk IDs to stored `ALP1` chunk bytes.
pub type ChunkBytesMap = BTreeMap<[u8; 32], Vec<u8>>;

/// Outcome of a scheduled chunk transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledTransferReport {
    pub chunks_resumed: usize,
    pub chunks_downloaded: usize,
    pub total_verified_bytes: u64,
    pub dropped_peers: Vec<String>,
}

/// Runs a resumable, verified chunk download across multiple peers using `TransferScheduler`.
///
/// - `job_id`: stable identifier in `meta.db`'s `transfer_journal` for resume-without-redownload.
/// - `peers`: `(peer_id, same_site)` pairs.
/// - `chunk_holders`: `(chunk_id, holders)` to fetch.
/// - `meta_db`: optional `MetaDb` to persist verified progress after every chunk.
/// - `fetcher`: callback `(peer_id, chunk_id, is_hedged) -> Result<(chunk_bytes, elapsed_ms), is_corruption>`.
pub fn execute_scheduled_transfer<F>(
    job_id: &str,
    peers: &[(&str, bool)],
    chunk_holders: &[([u8; 32], Vec<String>)],
    config: SchedulerConfig,
    mut meta_db: Option<&mut MetaDb>,
    mut fetcher: F,
) -> Result<(ChunkBytesMap, ScheduledTransferReport), NetError>
where
    F: FnMut(&str, &[u8; 32], bool) -> Result<(Vec<u8>, u64), bool>,
{
    let mut sched = TransferScheduler::new(config);
    for (peer_id, same_site) in peers {
        sched.add_peer((*peer_id).to_string(), *same_site);
    }
    for (cid, holders) in chunk_holders {
        sched.enqueue_chunk(*cid, holders.clone());
    }

    let mut chunks_resumed = 0usize;
    if let Some(ref db) = meta_db {
        if let Ok(done) = db.verified_transfer_chunks(job_id) {
            for (cid, sz) in done {
                sched.mark_already_verified(cid, sz);
                chunks_resumed += 1;
            }
        }
    }

    let mut downloaded = BTreeMap::new();
    let mut chunks_downloaded = 0usize;
    let mut now_ms = 0u64;
    let mut dropped_peers = Vec::new();

    while !sched.is_complete() {
        let dispatches = sched.next_dispatches(now_ms);
        if dispatches.is_empty() {
            // Advance virtual time to trigger hedging if in-flight tasks exist.
            now_ms = now_ms.saturating_add(config.hedge_after_ms.max(1));
            let hedged = sched.next_dispatches(now_ms);
            if hedged.is_empty() {
                return Err(NetError::TransportFailed);
            }
            for d in hedged {
                handle_dispatch(
                    job_id,
                    &mut sched,
                    &mut meta_db,
                    &mut downloaded,
                    &mut chunks_downloaded,
                    &mut dropped_peers,
                    &mut fetcher,
                    &d.peer_id,
                    &d.chunk_id,
                    d.hedged,
                )?;
            }
            continue;
        }

        for d in dispatches {
            handle_dispatch(
                job_id,
                &mut sched,
                &mut meta_db,
                &mut downloaded,
                &mut chunks_downloaded,
                &mut dropped_peers,
                &mut fetcher,
                &d.peer_id,
                &d.chunk_id,
                d.hedged,
            )?;
        }
    }

    if let Some(ref mut db) = meta_db {
        let _ = db.clear_transfer_job(job_id);
    }

    Ok((
        downloaded,
        ScheduledTransferReport {
            chunks_resumed,
            chunks_downloaded,
            total_verified_bytes: sched.verified_bytes(),
            dropped_peers,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn handle_dispatch<F>(
    job_id: &str,
    sched: &mut TransferScheduler,
    meta_db: &mut Option<&mut MetaDb>,
    downloaded: &mut BTreeMap<[u8; 32], Vec<u8>>,
    chunks_downloaded: &mut usize,
    dropped_peers: &mut Vec<String>,
    fetcher: &mut F,
    peer_id: &str,
    chunk_id: &[u8; 32],
    hedged: bool,
) -> Result<(), NetError>
where
    F: FnMut(&str, &[u8; 32], bool) -> Result<(Vec<u8>, u64), bool>,
{
    match fetcher(peer_id, chunk_id, hedged) {
        Ok((bytes, elapsed_ms)) => {
            if parse_header(&bytes).is_err() {
                if sched.record_failure(chunk_id, peer_id, true).is_err() {
                    return Err(NetError::TransportFailed);
                }
                if !dropped_peers.iter().any(|p| p == peer_id) {
                    dropped_peers.push(peer_id.to_string());
                }
                return Ok(());
            }
            let sz = bytes.len();
            let counted = sched
                .record_success(chunk_id, peer_id, sz, elapsed_ms)
                .map_err(|_| NetError::TransportFailed)?;
            if counted {
                *chunks_downloaded += 1;
                downloaded.insert(*chunk_id, bytes);
                if let Some(db) = meta_db.as_deref_mut() {
                    let _ = db.record_transfer_chunk(job_id, chunk_id, sz);
                }
            }
            Ok(())
        }
        Err(is_corruption) => {
            let res = sched.record_failure(chunk_id, peer_id, is_corruption);
            if sched.peer_stats(peer_id).is_some_and(|s| s.dropped)
                && !dropped_peers.iter().any(|p| p == peer_id)
            {
                dropped_peers.push(peer_id.to_string());
            }
            res.map_err(|_| NetError::TransportFailed)
        }
    }
}
