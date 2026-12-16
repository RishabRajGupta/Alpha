//! `alpha-net`: Sync client, `ReplicaReceipt` diversity verifier, and branch reconciler (`P2-5`).
//!
//! Privacy & safety invariants (`CLAUDE.md`, `ADR-0004`, `ADR-0008`, `ADR-0021`):
//! - `#![forbid(unsafe_code)]`.
//! - Clients upload only `ALP1` chunks and `MetadataKey`-encrypted `Manifest` pointers;
//!   storage nodes and authority never observe plaintext, filenames, branch names, or keys.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use alpha_authority::{AuthorityError, AuthorityGroup};
use alpha_chunker::{open_chunk, seal_chunk, ChunkError};
use alpha_crypto::{
    aead_decrypt, aead_encrypt, blake3_hash, random_nonce, Clock, CryptoError, EpochKeys,
    Plaintext, Rng, SecretKey, SUITE_ID_V1, XCHACHA_NONCE_LEN,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, ChunkRef, FormatError, NodeCert, Object,
    ObjectId, ObjectSchema, RefClass, RefLogEntry, RefUpdate, SequencedRefLogEntry, SignedObject,
};
use alpha_node::{
    evaluate_chunk_durability, verify_receipts_and_diversity, NodeChunkStorage, NodeError,
    ReplicaReceipt, StorageNode,
};
use alpha_proto::{ProtoError, SyncEnvelope, SyncMessage, WireErrorCode};
use alpha_refs::{RefId, RefLogStateMachine, RefStore, RefsError};
use alpha_store::DurabilityStatus;
use alpha_vcs::{
    build_manifest, load_verified_snapshot, merge_trees_three_way, traverse_snapshot_ancestors,
    ChunkSource, MergeOutcome, ObjectStore, VcsError,
};

const AAD_MANIFEST_PTR: &[u8] = b"alpha/v1/manifest-ptr";

/// Errors returned by `alpha-net` (`ALPHA-E-NET-1NN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    #[error("ALPHA-E-NET-101: transport failed or peer unreachable")]
    TransportFailed,
    #[error("ALPHA-E-NET-102: remote rejected request: {0:?}")]
    RemoteRejected(WireErrorCode),
    #[error("ALPHA-E-NET-103: {0}")]
    Authority(#[from] AuthorityError),
    #[error("ALPHA-E-NET-104: {0}")]
    Node(#[from] NodeError),
    #[error("ALPHA-E-NET-105: {0}")]
    Proto(#[from] ProtoError),
    #[error("ALPHA-E-NET-106: {0}")]
    Vcs(#[from] VcsError),
    #[error("ALPHA-E-NET-107: {0}")]
    Refs(#[from] RefsError),
    #[error("ALPHA-E-NET-108: {0}")]
    Format(#[from] FormatError),
    #[error("ALPHA-E-NET-109: {0}")]
    Chunk(#[from] ChunkError),
    #[error("ALPHA-E-NET-110: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ALPHA-E-NET-199: not implemented")]
    NotImplemented,
}

impl NetError {
    /// Numeric `NNN` part of `ALPHA-E-NET-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::TransportFailed => 101,
            Self::RemoteRejected(_) => 102,
            Self::Authority(_) => 103,
            Self::Node(_) => 104,
            Self::Proto(_) => 105,
            Self::Vcs(_) => 106,
            Self::Refs(_) => 107,
            Self::Format(_) => 108,
            Self::Chunk(_) => 109,
            Self::Crypto(_) => 110,
            Self::NotImplemented => 199,
        }
    }
}

/// Abstract `/alpha/sync/1` transport to authority and storage nodes.
pub trait SyncTransport {
    fn send_to_authority(&mut self, frame: &[u8]) -> Result<Vec<u8>, NetError>;
    fn send_to_storage(&mut self, node_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError>;
    fn storage_node_ids(&self) -> Vec<[u8; 32]>;
}

/// Deterministic in-process [`SyncTransport`] over [`AuthorityGroup`] and [`StorageNode`]s,
/// with optional fault injection (`drop_storage`) for chaos testing.
pub struct InProcessSyncTransport<'a, C: Clock, S: NodeChunkStorage> {
    pub authority: &'a mut AuthorityGroup<C>,
    pub storage_nodes: BTreeMap<[u8; 32], &'a mut StorageNode<S, C>>,
    pub drop_storage: bool,
}

impl<C: Clock, S: NodeChunkStorage> SyncTransport for InProcessSyncTransport<'_, C, S> {
    fn send_to_authority(&mut self, frame: &[u8]) -> Result<Vec<u8>, NetError> {
        Ok(self.authority.handle_frame(frame))
    }

    fn send_to_storage(&mut self, node_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError> {
        if self.drop_storage {
            return Err(NetError::TransportFailed);
        }
        let node = self
            .storage_nodes
            .get_mut(node_id)
            .ok_or(NetError::TransportFailed)?;
        Ok(node.handle_frame(frame))
    }

    fn storage_node_ids(&self) -> Vec<[u8; 32]> {
        self.storage_nodes.keys().copied().collect()
    }
}

/// Result of a networked `push_snapshot_to_network` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReport {
    pub seq: u64,
    pub uploaded_chunks: usize,
    pub receipts_verified: usize,
    pub durability: DurabilityStatus,
}

/// Result of a networked `pull_from_network` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullReport {
    pub applied_entries: usize,
    pub fetched_chunks: usize,
    pub last_seq: u64,
}

/// Result of reconciling local and remote snapshot heads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileOutcome {
    UpToDate,
    FastForward(ObjectId),
    Merged(MergeOutcome),
}

fn seal_manifest_ptr<R: Rng>(
    rng: &mut R,
    epoch_keys: &EpochKeys,
    chunk_refs: &[ChunkRef],
) -> Result<Vec<u8>, NetError> {
    let arr = CborValue::Array(chunk_refs.iter().map(ChunkRef::to_cbor).collect());
    let encoded = encode_canonical(&arr)?;
    let pt = Plaintext::new(encoded);
    let nonce = random_nonce(rng);
    let ct = aead_encrypt(
        SUITE_ID_V1,
        epoch_keys.metadata_key.expose_secret(),
        &nonce,
        AAD_MANIFEST_PTR,
        &pt,
    )?;
    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_manifest_ptr(epoch_keys: &EpochKeys, bytes: &[u8]) -> Result<Vec<ChunkRef>, NetError> {
    if bytes.len() < XCHACHA_NONCE_LEN {
        return Err(NetError::Format(FormatError::InvalidFieldValue));
    }
    let (nonce_slice, ct) = bytes.split_at(XCHACHA_NONCE_LEN);
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(nonce_slice);
    let pt = aead_decrypt(
        SUITE_ID_V1,
        epoch_keys.metadata_key.expose_secret(),
        &nonce,
        AAD_MANIFEST_PTR,
        ct,
    )?;
    let decoded = decode_canonical(pt.expose_plaintext())?;
    let arr = decoded.into_array()?;
    let mut refs = Vec::with_capacity(arr.len());
    for item in arr {
        refs.push(ChunkRef::from_cbor(item)?);
    }
    Ok(refs)
}

/// Verifies `receipts` against `certs` + `authority_root_pk` (`ADR-0008`).
pub fn verify_receipt_set(
    receipts: &[ReplicaReceipt],
    chunk_id: &[u8; 32],
    r_min: usize,
    certs: &BTreeMap<[u8; 32], SignedObject<NodeCert>>,
    root_pk: &[u8; 32],
    now_ms: u64,
) -> Result<[u8; 32], NetError> {
    Ok(verify_receipts_and_diversity(
        receipts, chunk_id, r_min, certs, root_pk, now_ms,
    )?)
}

#[allow(clippy::too_many_arguments)]
fn upload_chunk_to_nodes<T: SyncTransport>(
    transport: &mut T,
    req_id: &mut u64,
    chunk_id: [u8; 32],
    stored: &[u8],
    certs: &BTreeMap<[u8; 32], SignedObject<NodeCert>>,
    authority_root_pk: &[u8; 32],
    r_min: usize,
    now_ms: u64,
) -> Result<([u8; 32], usize), NetError> {
    let nodes = transport.storage_node_ids();
    if nodes.is_empty() {
        return Err(NetError::TransportFailed);
    }
    let mut receipts = Vec::with_capacity(nodes.len());
    for nid in nodes {
        *req_id += 1;
        let frame = SyncEnvelope::new(
            *req_id,
            SyncMessage::PutChunk {
                chunk_id,
                stored: stored.to_vec(),
            },
        )
        .encode_frame()?;
        let resp_bytes = transport.send_to_storage(&nid, &frame)?;
        let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
        match resp.message {
            SyncMessage::PutAck {
                chunk_id: ack_cid,
                receipt_bytes: Some(rb),
            } if ack_cid == chunk_id => {
                receipts.push(ReplicaReceipt::decode(&rb)?);
            }
            SyncMessage::Error { code, .. } => return Err(NetError::RemoteRejected(code)),
            _ => return Err(NetError::TransportFailed),
        }
    }
    let digest = verify_receipts_and_diversity(
        &receipts,
        &chunk_id,
        r_min,
        certs,
        authority_root_pk,
        now_ms,
    )?;
    Ok((digest, receipts.len()))
}

/// Pushes `new_snapshot_id` (`Manifest` + `ALP1` chunks) to storage nodes, verifies `ReplicaReceipt`
/// diversity (`ADR-0008`), sequences `RefLogEntry` on `AuthorityGroup`, and evaluates `ADR-0004` durability.
#[allow(clippy::too_many_arguments)]
pub fn push_snapshot_to_network<T: SyncTransport, S: ChunkSource + ObjectStore, R: Rng>(
    transport: &mut T,
    local: &S,
    rng: &mut R,
    author_signing_secret: &SecretKey,
    epoch_keys: &EpochKeys,
    project_id: [u8; 16],
    ref_id: RefId,
    ref_class: RefClass,
    old_target: Option<ObjectId>,
    new_snapshot_id: ObjectId,
    sm: &mut RefLogStateMachine,
    epoch: u64,
    timestamp_ms: u64,
    r_min: u8,
    accept_single_copy: bool,
    certs: &BTreeMap<[u8; 32], SignedObject<NodeCert>>,
    authority_root_pk: &[u8; 32],
    authority_pks: &[[u8; 32]],
    authority_quorum: usize,
) -> Result<PushReport, NetError> {
    let mut mem_objects = alpha_vcs::InMemoryVcsStore::new();
    let reach = alpha_vcs::collect_reachable_set(local, &[new_snapshot_id])?;
    for oid in &reach.objects {
        mem_objects.put_object_bytes(*oid, &local.get_object_bytes(oid)?)?;
    }
    let (_manifest_id, manifest) = build_manifest(
        &mut mem_objects,
        new_snapshot_id,
        None,
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;
    let manifest_bytes = manifest.encode_canonical_body()?;
    let sealed_manifest = seal_chunk(
        &epoch_keys.dedup_secret,
        &epoch_keys.blind_id_key,
        &manifest_bytes,
        false,
    )?;

    let mut req_id = 1u64;
    let mut all_digests = Vec::new();
    let mut uploaded = 0usize;
    let mut total_receipts = 0usize;

    // Upload data chunks + manifest chunk.
    for cid in &manifest.chunk_ids {
        let stored = local.get_chunk(cid)?;
        let (digest, rcount) = upload_chunk_to_nodes(
            transport,
            &mut req_id,
            *cid,
            &stored,
            certs,
            authority_root_pk,
            usize::from(r_min),
            timestamp_ms,
        )?;
        all_digests.push(digest);
        uploaded += 1;
        total_receipts = rcount;
    }
    let (m_digest, m_rcount) = upload_chunk_to_nodes(
        transport,
        &mut req_id,
        sealed_manifest.chunk_ref.chunk_id,
        &sealed_manifest.stored,
        certs,
        authority_root_pk,
        usize::from(r_min),
        timestamp_ms,
    )?;
    all_digests.push(m_digest);
    uploaded += 1;
    if total_receipts == 0 {
        total_receipts = m_rcount;
    }

    let manifest_chunk_id = sealed_manifest.chunk_ref.chunk_id;
    let manifest_ptr_ct = seal_manifest_ptr(rng, epoch_keys, &[sealed_manifest.chunk_ref])?;
    let combined_digest_cbor = encode_canonical(&CborValue::Array(
        all_digests
            .iter()
            .map(|d| CborValue::Bytes(d.to_vec()))
            .collect(),
    ))?;
    let replica_receipts_digest = blake3_hash(&combined_digest_cbor);

    let entry = RefLogEntry {
        project_id,
        seq: sm.last_seq() + 1,
        prev_hash: *sm.last_body_hash(),
        updates: vec![RefUpdate {
            ref_id,
            ref_class,
            old_target,
            new_target: Some(new_snapshot_id),
        }],
        policy_version: 1,
        approvals: Vec::new(),
        timestamp: timestamp_ms,
        manifest_chunk_ids: vec![manifest_chunk_id],
        manifest_ptr_ct,
        replica_receipts_digest,
        epoch,
        ancestry_attestation: None,
    };
    let signed = SignedObject::sign(SUITE_ID_V1, author_signing_secret, entry)?;
    req_id += 1;
    let prop_frame = SyncEnvelope::new(
        req_id,
        SyncMessage::ProposeRefUpdate {
            entry_bytes: signed.encode()?,
        },
    )
    .encode_frame()?;
    let auth_resp_bytes = transport.send_to_authority(&prop_frame)?;
    let auth_resp = SyncEnvelope::decode_frame(&auth_resp_bytes)?;
    match auth_resp.message {
        SyncMessage::RefUpdateResult {
            accepted: true,
            seq,
            sequenced_bytes: Some(sb),
            error_code: None,
        } => {
            let sequenced = SequencedRefLogEntry::decode_and_verify(&sb)?;
            sm.apply_sequenced_entry(&sequenced, timestamp_ms, authority_pks, authority_quorum)?;
            let replicas_u8 = u8::try_from(total_receipts).unwrap_or(u8::MAX);
            let durability = evaluate_chunk_durability(r_min, accept_single_copy, replicas_u8);
            Ok(PushReport {
                seq,
                uploaded_chunks: uploaded,
                receipts_verified: total_receipts,
                durability,
            })
        }
        SyncMessage::RefUpdateResult {
            accepted: false,
            error_code: Some(code),
            ..
        }
        | SyncMessage::Error { code, .. } => Err(NetError::RemoteRejected(code)),
        _ => Err(NetError::TransportFailed),
    }
}

fn fetch_chunk_from_any_node<T: SyncTransport>(
    transport: &mut T,
    req_id: &mut u64,
    chunk_id: [u8; 32],
) -> Result<Vec<u8>, NetError> {
    for nid in transport.storage_node_ids() {
        *req_id += 1;
        let frame = SyncEnvelope::new(
            *req_id,
            SyncMessage::GetChunks {
                chunk_ids: vec![chunk_id],
            },
        )
        .encode_frame()?;
        if let Ok(resp_bytes) = transport.send_to_storage(&nid, &frame) {
            if let Ok(resp) = SyncEnvelope::decode_frame(&resp_bytes) {
                if let SyncMessage::Chunk {
                    chunk_id: got_cid,
                    stored,
                } = resp.message
                {
                    if got_cid == chunk_id {
                        return Ok(stored);
                    }
                }
            }
        }
    }
    Err(NetError::TransportFailed)
}

/// Pulls new `SequencedRefLogEntry` records from `AuthorityGroup`, verifies quorum signatures,
/// fetches `Manifest` + `ALP1` data chunks from storage nodes, and stores them locally.
#[allow(clippy::too_many_arguments)]
pub fn pull_from_network<T: SyncTransport, S: ChunkSource + ObjectStore + RefStore>(
    transport: &mut T,
    local: &mut S,
    epoch_keys: &EpochKeys,
    project_id: [u8; 16],
    sm: &mut RefLogStateMachine,
    authority_pks: &[[u8; 32]],
    authority_quorum: usize,
    now_ms: u64,
) -> Result<PullReport, NetError> {
    let mut req_id = 1u64;
    let get_frame = SyncEnvelope::new(
        req_id,
        SyncMessage::GetRefLog {
            project_id,
            since_seq: sm.last_seq(),
        },
    )
    .encode_frame()?;
    let resp_bytes = transport.send_to_authority(&get_frame)?;
    let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
    let entries = match resp.message {
        SyncMessage::RefLogEntries { entries } => entries,
        SyncMessage::Error { code, .. } => return Err(NetError::RemoteRejected(code)),
        _ => return Err(NetError::TransportFailed),
    };

    let mut applied = 0usize;
    let mut fetched_chunks = 0usize;

    for raw_seq in entries {
        let sequenced = SequencedRefLogEntry::decode_and_verify(&raw_seq)?;
        sm.apply_sequenced_entry(&sequenced, now_ms, authority_pks, authority_quorum)?;

        if !sequenced.entry.body.manifest_ptr_ct.is_empty() {
            let manifest_refs =
                open_manifest_ptr(epoch_keys, &sequenced.entry.body.manifest_ptr_ct)?;
            let mut manifest_bytes = Vec::new();
            for cr in &manifest_refs {
                let stored = fetch_chunk_from_any_node(transport, &mut req_id, cr.chunk_id)?;
                let pt = open_chunk(cr, &stored)?;
                manifest_bytes.extend_from_slice(pt.expose_plaintext());
            }
            let manifest = match Object::decode_canonical_body(&manifest_bytes)? {
                Object::Manifest(m) => m,
                _ => return Err(NetError::Format(FormatError::InvalidObjectKind(0))),
            };
            for (oid, obj_bytes) in manifest.objects {
                local.put_object_bytes(oid, &obj_bytes)?;
            }
            for cid in manifest.chunk_ids {
                if !local.has_chunk(&cid)? {
                    let stored = fetch_chunk_from_any_node(transport, &mut req_id, cid)?;
                    local.put_chunk(cid, &stored)?;
                    fetched_chunks += 1;
                }
            }
            local.pin_root(manifest.snapshot_id)?;
        }

        local.append_reflog_bytes(sequenced.entry.body.seq, &raw_seq)?;
        applied += 1;
    }

    Ok(PullReport {
        applied_entries: applied,
        fetched_chunks,
        last_seq: sm.last_seq(),
    })
}

/// Reconciles local `ours` and remote `theirs` snapshot heads (up-to-date, fast-forward, or 3-way merge).
pub fn reconcile_heads<O: ObjectStore>(
    objects: &mut O,
    ours: ObjectId,
    theirs: ObjectId,
) -> Result<ReconcileOutcome, NetError> {
    if ours == theirs {
        return Ok(ReconcileOutcome::UpToDate);
    }
    let theirs_anc = traverse_snapshot_ancestors(objects, &theirs)?;
    if theirs_anc.contains(&ours) {
        return Ok(ReconcileOutcome::FastForward(theirs));
    }
    let ours_anc: BTreeSet<ObjectId> = traverse_snapshot_ancestors(objects, &ours)?
        .into_iter()
        .collect();
    if ours_anc.contains(&theirs) {
        return Ok(ReconcileOutcome::UpToDate);
    }
    let base_snap = theirs_anc.into_iter().find(|id| ours_anc.contains(id));
    let base_tree = match base_snap {
        Some(bid) => Some(load_verified_snapshot(objects, &bid)?.body.tree_id),
        None => None,
    };
    let ours_tree = load_verified_snapshot(objects, &ours)?.body.tree_id;
    let theirs_tree = load_verified_snapshot(objects, &theirs)?.body.tree_id;
    let outcome = merge_trees_three_way(objects, base_tree.as_ref(), &ours_tree, &theirs_tree)?;
    Ok(ReconcileOutcome::Merged(outcome))
}
