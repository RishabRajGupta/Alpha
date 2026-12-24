//! `alpha-net`: Sync client, `ReplicaReceipt` diversity verifier, and branch reconciler (`P2-5`).
//!
//! Privacy & safety invariants (`CLAUDE.md`, `ADR-0004`, `ADR-0008`, `ADR-0021`):
//! - `#![forbid(unsafe_code)]`.
//! - Clients upload only `ALP1` chunks and `MetadataKey`-encrypted `Manifest` pointers;
//!   storage nodes and authority never observe plaintext, filenames, branch names, or keys.
#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
pub mod p2p;
pub mod scheduled_transfer;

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
pub use alpha_refs::{
    cross_check_authority_heads, AntiRollbackState, RefId, RefLogStateMachine, RefStore, RefsError,
};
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

/// Low-level peer-to-peer transport abstraction (`ADR-0029`).
pub trait Transport {
    fn alpn(&self) -> &[u8];
    fn local_node_id(&self) -> [u8; 32];
    fn relay_urls(&self) -> Vec<String>;
    fn send_frame(&mut self, peer_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError>;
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

pub(crate) fn seal_manifest_ptr<R: Rng>(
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

pub(crate) fn open_manifest_ptr(
    epoch_keys: &EpochKeys,
    bytes: &[u8],
) -> Result<Vec<ChunkRef>, NetError> {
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
    const MAX_MANIFEST_PART_LEN: usize = 512 * 1024;
    let mut sealed_manifests = Vec::new();
    for part in manifest_bytes.chunks(MAX_MANIFEST_PART_LEN.max(1)) {
        sealed_manifests.push(seal_chunk(
            &epoch_keys.dedup_secret,
            &epoch_keys.blind_id_key,
            part,
            false,
        )?);
    }

    let mut req_id = 1u64;
    let mut all_digests = Vec::new();
    let mut uploaded = 0usize;
    let mut total_receipts = 0usize;

    // Upload data chunks + chunked manifest parts (1 chunk per bounded PutChunk frame).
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
    let mut manifest_refs = Vec::with_capacity(sealed_manifests.len());
    let mut manifest_chunk_ids = Vec::with_capacity(sealed_manifests.len());
    for sm_part in sealed_manifests {
        let cid = sm_part.chunk_ref.chunk_id;
        let (m_digest, m_rcount) = upload_chunk_to_nodes(
            transport,
            &mut req_id,
            cid,
            &sm_part.stored,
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
        manifest_chunk_ids.push(cid);
        manifest_refs.push(sm_part.chunk_ref);
    }

    let manifest_ptr_ct = seal_manifest_ptr(rng, epoch_keys, &manifest_refs)?;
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
        manifest_chunk_ids,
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

/// Remote relay `/health` metadata returned by `alpha-server`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct RemoteNodeHealth {
    pub node_id: String,
    pub auth_pk: String,
    pub failure_domain: String,
    pub protocol: String,
    pub version: u8,
    pub node_cert_hex: String,
}

#[cfg(not(target_arch = "wasm32"))]
fn net_hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(not(target_arch = "wasm32"))]
fn net_hex_decode(s: &str) -> Result<Vec<u8>, NetError> {
    let t = s.trim();
    if !t.len().is_multiple_of(2) {
        return Err(NetError::TransportFailed);
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    for i in (0..t.len()).step_by(2) {
        let b = u8::from_str_radix(&t[i..i + 2], 16).map_err(|_| NetError::TransportFailed)?;
        out.push(b);
    }
    Ok(out)
}

/// Fetches `/health` from a remote `alpha-server` (`http://` or `https://`).
#[cfg(not(target_arch = "wasm32"))]
pub fn http_fetch_health(base_url: &str) -> Result<RemoteNodeHealth, NetError> {
    let url = format!("{}/health", base_url.trim_end_matches('/'));
    let mut resp = ureq::get(&url)
        .call()
        .map_err(|_| NetError::TransportFailed)?;
    resp.body_mut()
        .read_json::<RemoteNodeHealth>()
        .map_err(|_| NetError::TransportFailed)
}

/// Decodes `node_id`, `auth_pk`, and `SignedObject<NodeCert>` from `/health`.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::type_complexity)]
pub fn parse_remote_health(
    h: &RemoteNodeHealth,
) -> Result<([u8; 32], [u8; 32], SignedObject<NodeCert>), NetError> {
    let nid: [u8; 32] = net_hex_decode(&h.node_id)?
        .try_into()
        .map_err(|_| NetError::TransportFailed)?;
    let apk: [u8; 32] = net_hex_decode(&h.auth_pk)?
        .try_into()
        .map_err(|_| NetError::TransportFailed)?;
    let cert_bytes = net_hex_decode(&h.node_cert_hex)?;
    let cert = SignedObject::<NodeCert>::decode_and_verify(&cert_bytes)?;
    Ok((nid, apk, cert))
}

/// Posts a sealed X25519 `EncryptedInboxMessage` to `{base_url}/v1/inbox/{repo_id_hex}`.
#[cfg(not(target_arch = "wasm32"))]
pub fn http_post_inbox(
    base_url: &str,
    repo_id_hex: &str,
    wire_bytes: &[u8],
) -> Result<(), NetError> {
    let url = format!("{}/v1/inbox/{repo_id_hex}", base_url.trim_end_matches('/'));
    ureq::post(&url)
        .header("content-type", "application/octet-stream")
        .send(wire_bytes)
        .map_err(|_| NetError::TransportFailed)?;
    Ok(())
}

/// Fetches sealed `EncryptedInboxMessage` blobs from `{base_url}/v1/inbox/{repo_id_hex}`.
#[cfg(not(target_arch = "wasm32"))]
pub fn http_get_inbox(base_url: &str, repo_id_hex: &str) -> Result<Vec<Vec<u8>>, NetError> {
    let url = format!("{}/v1/inbox/{repo_id_hex}", base_url.trim_end_matches('/'));
    let mut resp = ureq::get(&url)
        .call()
        .map_err(|_| NetError::TransportFailed)?;
    let hex_items = resp
        .body_mut()
        .read_json::<Vec<String>>()
        .map_err(|_| NetError::TransportFailed)?;
    let mut out = Vec::with_capacity(hex_items.len());
    for h in hex_items {
        out.push(net_hex_decode(&h)?);
    }
    Ok(out)
}

/// Registers a signed `GuestGrant` + encrypted payload on `{base_url}/v1/share`, returning the full share URL.
#[cfg(not(target_arch = "wasm32"))]
pub fn http_register_share(
    base_url: &str,
    grant_cbor_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<String, NetError> {
    #[derive(serde::Deserialize)]
    struct Resp {
        share_path: String,
    }
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/v1/share");
    let body = serde_json::json!({
        "grant_hex": net_hex_encode(grant_cbor_bytes),
        "payload_hex": net_hex_encode(payload_bytes),
    });
    let mut resp = ureq::post(&url)
        .send_json(&body)
        .map_err(|_| NetError::TransportFailed)?;
    let parsed = resp
        .body_mut()
        .read_json::<Resp>()
        .map_err(|_| NetError::TransportFailed)?;
    Ok(format!("{base}{}", parsed.share_path))
}

/// Fetches a shared payload from a full `{base_url}/v1/share/{token}` URL.
#[cfg(not(target_arch = "wasm32"))]
pub fn http_fetch_share(share_url: &str) -> Result<Vec<u8>, NetError> {
    let mut resp = ureq::get(share_url)
        .call()
        .map_err(|_| NetError::TransportFailed)?;
    resp.body_mut()
        .read_to_vec()
        .map_err(|_| NetError::TransportFailed)
}

/// Native-only HTTP/HTTPS [`SyncTransport`] talking to remote `alpha-server` instances over `/v1/sync`.
#[cfg(not(target_arch = "wasm32"))]
pub struct HttpSyncTransport {
    pub authority_url: String,
    pub storage_urls: BTreeMap<[u8; 32], String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl HttpSyncTransport {
    #[must_use]
    pub fn new(authority_url: String, storage_urls: BTreeMap<[u8; 32], String>) -> Self {
        Self {
            authority_url,
            storage_urls,
        }
    }

    fn post_sync_frame(base_url: &str, frame: &[u8]) -> Result<Vec<u8>, NetError> {
        let url = format!("{}/v1/sync", base_url.trim_end_matches('/'));
        let mut resp = ureq::post(&url)
            .header("content-type", "application/octet-stream")
            .send(frame)
            .map_err(|_| NetError::TransportFailed)?;
        resp.body_mut()
            .read_to_vec()
            .map_err(|_| NetError::TransportFailed)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SyncTransport for HttpSyncTransport {
    fn send_to_authority(&mut self, frame: &[u8]) -> Result<Vec<u8>, NetError> {
        Self::post_sync_frame(&self.authority_url, frame)
    }

    fn send_to_storage(&mut self, node_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError> {
        let base = self
            .storage_urls
            .get(node_id)
            .ok_or(NetError::TransportFailed)?;
        Self::post_sync_frame(base, frame)
    }

    fn storage_node_ids(&self) -> Vec<[u8; 32]> {
        self.storage_urls.keys().copied().collect()
    }
}
