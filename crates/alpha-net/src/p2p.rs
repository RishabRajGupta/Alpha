//! Embedded `iroh` P2P QUIC transport (`IrohSyncTransport`, `AlphaP2pNode`) over `b"alpha/sync/1"` (`ADR-0029`).
//!
//! Native-only (`#![cfg(not(target_arch = "wasm32"))]`), `#![forbid(unsafe_code)]`, zero plaintext
//! leaves `.alpha/`, and all payloads are E2EE (`QUIC TLS 1.3` + Alpha `ALP1` AEAD).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_authority::AuthorityGroup;
use alpha_chunker::{open_chunk, seal_chunk};
use alpha_crypto::{
    blake3_hash, ed25519_public_key, ed25519_sign_domain, ed25519_verify_domain_strict, Clock,
    EpochSecret, IdentityKeys, Rng, SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, NodeCert, Object, ObjectSchema,
    PrincipalKeys, RefClass, RefLogEntry, SequencedRefLogEntry, SignedObject,
};
use alpha_node::{
    evaluate_chunk_durability, NodeChunkStorage, NodeError, StorageNode, NODE_CLASS_STORAGE,
};
use alpha_proto::{SyncEnvelope, SyncMessage, WireErrorCode};
use alpha_refs::{open_ref_meta, KeyStore, RefId, RefLogStateMachine, RefStore};
use alpha_store::policy::{load_policy, verify_policy_chain, PolicyManifest, Role};
use alpha_store::{LocalRepo, UnlockedKeyStore};
use alpha_vcs::{
    build_manifest, collect_reachable_set, ChunkSource, InMemoryVcsStore, ObjectStore,
};
use iroh::endpoint::Connection;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey as IrohSecretKey,
    TransportAddr,
};
use tokio::runtime::Runtime;

use crate::{
    open_manifest_ptr, pull_from_network, push_snapshot_to_network, seal_manifest_ptr, NetError,
    PullReport, PushReport, SyncTransport, Transport,
};

pub const ALPHA_SYNC_ALPN: &[u8] = b"alpha/sync/1";
const RELAYS_FILE_NAME: &str = "relays.cbor";
const INVITES_FILE_NAME: &str = "invites.cbor";
const ALLOWLIST_FILE_NAME: &str = "allowlist.cbor";
const TICKET_PREFIX: &str = "alpha-iroh-v1:";
const ALPHA_ID_PREFIX: &str = "alpha-id:";
const INVITE_PREFIX: &str = "alpha-invite-v1:";
const DOMAIN_JOIN_BIND: &str = "alpha/v1/join-bind";
const MAX_QUIC_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Builds and seals `Manifest` chunks for `snap_id`, stores them in `repo`, and returns
/// `(manifest_chunk_ids, manifest_ptr_ct)` so local `RefLogEntry` hashes match P2P authority entries.
pub fn prepare_snapshot_manifest(
    repo: &mut LocalRepo,
    ek: &alpha_crypto::EpochKeys,
    snap_id: alpha_format::ObjectId,
) -> Result<(Vec<[u8; 32]>, Vec<u8>), NetError> {
    let mut mem_objects = InMemoryVcsStore::new();
    let reach = collect_reachable_set(repo, &[snap_id])?;
    for oid in &reach.objects {
        mem_objects.put_object_bytes(*oid, &repo.get_object_bytes(oid)?)?;
    }
    let (_manifest_id, manifest) = build_manifest(
        &mut mem_objects,
        snap_id,
        None,
        &BTreeSet::new(),
        &BTreeSet::new(),
    )?;
    let manifest_bytes = manifest.encode_canonical_body()?;
    const MAX_MANIFEST_PART_LEN: usize = 512 * 1024;
    let mut manifest_refs = Vec::new();
    let mut manifest_chunk_ids = Vec::new();
    for part in manifest_bytes.chunks(MAX_MANIFEST_PART_LEN) {
        let sealed = seal_chunk(&ek.dedup_secret, &ek.blind_id_key, part, false)?;
        let cid = sealed.chunk_ref.chunk_id;
        repo.put_chunk(cid, &sealed.stored)?;
        manifest_chunk_ids.push(cid);
        manifest_refs.push(sealed.chunk_ref);
    }
    let manifest_ptr_ct = seal_manifest_ptr(&mut OsRng, ek, &manifest_refs)?;
    Ok((manifest_chunk_ids, manifest_ptr_ct))
}

#[must_use]
pub fn encode_node_id(node_id: &[u8; 32]) -> String {
    format!("{ALPHA_ID_PREFIX}{}", hex_encode(node_id))
}

#[derive(Clone, Copy)]
struct WallClock;
impl Clock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(1_766_000_000_000)
    }
}

struct OsRng;
impl Rng for OsRng {
    fn fill(&mut self, dest: &mut [u8]) {
        if getrandom::fill(dest).is_err() {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, NetError> {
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

/// Sanitizes user-pasted replica URLs or invite tickets, rejecting accidental Markdown link syntax.
pub fn sanitize_replica_input(raw: &str) -> Result<String, NetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NetError::TransportFailed);
    }
    // Strip accidental Markdown `[label](url)` if pasted cleanly, otherwise reject malformed `](http...`
    if trimmed.starts_with('[') && trimmed.ends_with(')') {
        if let Some(open_paren) = trimmed.find("](") {
            let inner = trimmed[open_paren + 2..trimmed.len() - 1].trim();
            if !inner.is_empty() && !inner.contains("](") {
                return Ok(inner.to_string());
            }
        }
    }
    if trimmed.contains("](") || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(NetError::TransportFailed);
    }
    Ok(trimmed.to_string())
}

#[derive(Clone, Debug)]
pub struct DecodedTicket {
    pub endpoint_addr: EndpointAddr,
    pub node_id: [u8; 32],
    pub auth_pk: [u8; 32],
    pub node_cert: Option<SignedObject<NodeCert>>,
}

/// Decoded one-time expiring invite (`alpha-invite-v1:<hex>`).
#[derive(Clone, Debug)]
pub struct AlphaInviteV1 {
    pub project_id: [u8; 16],
    pub inviter_node_id: [u8; 32],
    pub inviter_addr: EndpointAddr,
    pub invite_secret: [u8; 32],
    pub bound_joiner_node_id: [u8; 32],
    pub role: Role,
    pub include_history: bool,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug)]
struct StoredInviteRecord {
    invite_hash: [u8; 32],
    bound_joiner_node_id: [u8; 32],
    role: Role,
    include_history: bool,
    expires_at_ms: u64,
    used: bool,
    used_by: Option<[u8; 32]>,
}

/// Result returned to the joiner after mutual authentication & invite redemption.
pub struct RedeemedInvite {
    pub project_id: [u8; 16],
    pub inviter_node_id: [u8; 32],
    pub inviter_ticket: String,
    pub authority_pk: [u8; 32],
    pub epochs: BTreeMap<u64, EpochSecret>,
    pub policy: Option<PolicyManifest>,
}

fn encode_ticket(
    addr: &EndpointAddr,
    auth_pk: &[u8; 32],
    cert: &SignedObject<NodeCert>,
) -> Result<String, NetError> {
    let mut relays = Vec::new();
    let mut ip_addrs = Vec::new();
    for ta in &addr.addrs {
        match ta {
            TransportAddr::Relay(url) => relays.push(CborValue::Text(url.to_string())),
            TransportAddr::Ip(sa) => ip_addrs.push(CborValue::Text(sa.to_string())),
            _ => {}
        }
    }
    let cert_bytes = encode_canonical(&cert.to_cbor())?;
    let val = CborValue::Map(vec![
        (
            CborValue::Unsigned(0),
            CborValue::Bytes(addr.id.as_bytes().to_vec()),
        ),
        (CborValue::Unsigned(1), CborValue::Array(relays)),
        (CborValue::Unsigned(2), CborValue::Array(ip_addrs)),
        (CborValue::Unsigned(3), CborValue::Bytes(auth_pk.to_vec())),
        (CborValue::Unsigned(4), CborValue::Bytes(cert_bytes)),
    ]);
    let cbor = encode_canonical(&val)?;
    Ok(format!("{TICKET_PREFIX}{}", hex_encode(&cbor)))
}

pub fn decode_ticket(raw: &str) -> Result<DecodedTicket, NetError> {
    let clean = sanitize_replica_input(raw)?;
    let hex_part = clean
        .strip_prefix(TICKET_PREFIX)
        .ok_or(NetError::TransportFailed)?;
    let cbor = hex_decode(hex_part)?;
    let CborValue::Map(m) = decode_canonical(&cbor)? else {
        return Err(NetError::TransportFailed);
    };
    let id_bytes: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(0), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or(NetError::TransportFailed)?;
    let eid = EndpointId::from_bytes(&id_bytes).map_err(|_| NetError::TransportFailed)?;
    let mut addrs = Vec::new();
    if let Some(CborValue::Array(relays)) = m.iter().find_map(|(k, v)| match k {
        CborValue::Unsigned(1) => Some(v),
        _ => None,
    }) {
        for r in relays {
            if let CborValue::Text(s) = r {
                if let Ok(url) = s.parse::<RelayUrl>() {
                    addrs.push(TransportAddr::Relay(url));
                }
            }
        }
    }
    if let Some(CborValue::Array(ips)) = m.iter().find_map(|(k, v)| match k {
        CborValue::Unsigned(2) => Some(v),
        _ => None,
    }) {
        for ip in ips {
            if let CborValue::Text(s) = ip {
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    addrs.push(TransportAddr::Ip(sa));
                }
            }
        }
    }
    let auth_pk: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(3), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or(NetError::TransportFailed)?;
    let cert_bytes = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(4), CborValue::Bytes(b)) => Some(b.clone()),
            _ => None,
        })
        .ok_or(NetError::TransportFailed)?;
    let node_cert = SignedObject::<NodeCert>::decode_and_verify(&cert_bytes)?;
    Ok(DecodedTicket {
        endpoint_addr: EndpointAddr::from_parts(eid, addrs),
        node_id: id_bytes,
        auth_pk,
        node_cert: Some(node_cert),
    })
}

/// Decodes either a short `alpha-id:<hex>` or a full `alpha-iroh-v1:<hex>` ticket.
/// Note: `alpha-id:` does not synthesize a fake `NodeCert`; the peer's live `NodeCert`
/// is verified during `connect_and_handshake`.
pub fn decode_peer_target(raw: &str) -> Result<DecodedTicket, NetError> {
    let clean = sanitize_replica_input(raw)?;
    if clean.starts_with(TICKET_PREFIX) {
        return decode_ticket(&clean);
    }
    let hex_part = clean
        .strip_prefix(ALPHA_ID_PREFIX)
        .ok_or(NetError::TransportFailed)?;
    let id_bytes: [u8; 32] = hex_decode(hex_part)?
        .try_into()
        .map_err(|_| NetError::TransportFailed)?;
    let eid = EndpointId::from_bytes(&id_bytes).map_err(|_| NetError::TransportFailed)?;
    Ok(DecodedTicket {
        endpoint_addr: EndpointAddr::new(eid),
        node_id: id_bytes,
        auth_pk: id_bytes,
        node_cert: None,
    })
}

fn encode_endpoint_addr_cbor(addr: &EndpointAddr) -> CborValue {
    let mut relays = Vec::new();
    let mut ip_addrs = Vec::new();
    for ta in &addr.addrs {
        match ta {
            TransportAddr::Relay(url) => relays.push(CborValue::Text(url.to_string())),
            TransportAddr::Ip(sa) => ip_addrs.push(CborValue::Text(sa.to_string())),
            _ => {}
        }
    }
    CborValue::Map(vec![
        (
            CborValue::Unsigned(0),
            CborValue::Bytes(addr.id.as_bytes().to_vec()),
        ),
        (CborValue::Unsigned(1), CborValue::Array(relays)),
        (CborValue::Unsigned(2), CborValue::Array(ip_addrs)),
    ])
}

fn decode_endpoint_addr_cbor(val: &CborValue) -> Result<EndpointAddr, NetError> {
    let CborValue::Map(m) = val else {
        return Err(NetError::TransportFailed);
    };
    let id_bytes: [u8; 32] = m
        .iter()
        .find_map(|(k, v)| match (k, v) {
            (CborValue::Unsigned(0), CborValue::Bytes(b)) => b.clone().try_into().ok(),
            _ => None,
        })
        .ok_or(NetError::TransportFailed)?;
    let eid = EndpointId::from_bytes(&id_bytes).map_err(|_| NetError::TransportFailed)?;
    let mut addrs = Vec::new();
    if let Some(CborValue::Array(relays)) = m.iter().find_map(|(k, v)| match k {
        CborValue::Unsigned(1) => Some(v),
        _ => None,
    }) {
        for r in relays {
            if let CborValue::Text(s) = r {
                if let Ok(url) = s.parse::<RelayUrl>() {
                    addrs.push(TransportAddr::Relay(url));
                }
            }
        }
    }
    if let Some(CborValue::Array(ips)) = m.iter().find_map(|(k, v)| match k {
        CborValue::Unsigned(2) => Some(v),
        _ => None,
    }) {
        for ip in ips {
            if let CborValue::Text(s) = ip {
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    addrs.push(TransportAddr::Ip(sa));
                }
            }
        }
    }
    Ok(EndpointAddr::from_parts(eid, addrs))
}

/// Encodes an [`AlphaInviteV1`] into `alpha-invite-v1:<hex>`.
pub fn encode_invite_v1(inv: &AlphaInviteV1) -> Result<String, NetError> {
    let val = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Unsigned(1)),
        (
            CborValue::Unsigned(1),
            CborValue::Bytes(inv.project_id.to_vec()),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Bytes(inv.inviter_node_id.to_vec()),
        ),
        (
            CborValue::Unsigned(3),
            encode_endpoint_addr_cbor(&inv.inviter_addr),
        ),
        (
            CborValue::Unsigned(4),
            CborValue::Bytes(inv.invite_secret.to_vec()),
        ),
        (
            CborValue::Unsigned(5),
            CborValue::Bytes(inv.bound_joiner_node_id.to_vec()),
        ),
        (
            CborValue::Unsigned(6),
            CborValue::Unsigned(u64::from(inv.role.rank())),
        ),
        (CborValue::Unsigned(7), CborValue::Bool(inv.include_history)),
        (
            CborValue::Unsigned(8),
            CborValue::Unsigned(inv.expires_at_ms),
        ),
    ]);
    let cbor = encode_canonical(&val)?;
    Ok(format!("{INVITE_PREFIX}{}", hex_encode(&cbor)))
}

/// Decodes an `alpha-invite-v1:<hex>` token.
pub fn decode_invite_v1(raw: &str) -> Result<AlphaInviteV1, NetError> {
    let clean = sanitize_replica_input(raw)?;
    let hex_part = clean
        .strip_prefix(INVITE_PREFIX)
        .ok_or(NetError::TransportFailed)?;
    let cbor = hex_decode(hex_part)?;
    let CborValue::Map(m) = decode_canonical(&cbor)? else {
        return Err(NetError::TransportFailed);
    };
    let find = |key: u64| {
        m.iter()
            .find(|(k, _)| *k == CborValue::Unsigned(key))
            .map(|(_, v)| v)
    };
    let version = find(0)
        .and_then(|v| v.as_u64().ok())
        .ok_or(NetError::TransportFailed)?;
    if version != 1 {
        return Err(NetError::TransportFailed);
    }
    let project_id: [u8; 16] = match find(1) {
        Some(CborValue::Bytes(b)) => b
            .clone()
            .try_into()
            .map_err(|_| NetError::TransportFailed)?,
        _ => return Err(NetError::TransportFailed),
    };
    let inviter_node_id: [u8; 32] = match find(2) {
        Some(CborValue::Bytes(b)) => b
            .clone()
            .try_into()
            .map_err(|_| NetError::TransportFailed)?,
        _ => return Err(NetError::TransportFailed),
    };
    let inviter_addr = decode_endpoint_addr_cbor(find(3).ok_or(NetError::TransportFailed)?)?;
    let invite_secret: [u8; 32] = match find(4) {
        Some(CborValue::Bytes(b)) => b
            .clone()
            .try_into()
            .map_err(|_| NetError::TransportFailed)?,
        _ => return Err(NetError::TransportFailed),
    };
    let bound_joiner_node_id: [u8; 32] = match find(5) {
        Some(CborValue::Bytes(b)) => b
            .clone()
            .try_into()
            .map_err(|_| NetError::TransportFailed)?,
        _ => return Err(NetError::TransportFailed),
    };
    let role_rank = find(6)
        .and_then(|v| v.as_u64().ok())
        .ok_or(NetError::TransportFailed)?;
    let role = match role_rank {
        1 => Role::Reader,
        2 => Role::Writer,
        3 => Role::Lead,
        4 => Role::Owner,
        _ => return Err(NetError::TransportFailed),
    };
    let include_history = match find(7) {
        Some(CborValue::Bool(b)) => *b,
        _ => return Err(NetError::TransportFailed),
    };
    let expires_at_ms = find(8)
        .and_then(|v| v.as_u64().ok())
        .ok_or(NetError::TransportFailed)?;
    Ok(AlphaInviteV1 {
        project_id,
        inviter_node_id,
        inviter_addr,
        invite_secret,
        bound_joiner_node_id,
        role,
        include_history,
        expires_at_ms,
    })
}

fn invite_aad(
    project_id: &[u8; 16],
    invite_hash: &[u8; 32],
    joiner_ed25519_pk: &[u8; 32],
    joiner_x25519_pk: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + 32 + 32);
    out.extend_from_slice(project_id);
    out.extend_from_slice(invite_hash);
    out.extend_from_slice(joiner_ed25519_pk);
    out.extend_from_slice(joiner_x25519_pk);
    out
}

struct DiskChunkStore {
    chunks_dir: PathBuf,
}

impl DiskChunkStore {
    fn new(alpha_dir: &Path) -> Result<Self, NetError> {
        let chunks_dir = alpha_dir.join("p2p_chunks");
        fs::create_dir_all(&chunks_dir).map_err(|_| NetError::TransportFailed)?;
        Ok(Self { chunks_dir })
    }
}

impl NodeChunkStorage for DiskChunkStore {
    fn put_alp1_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), NodeError> {
        let path = self.chunks_dir.join(hex_encode(&chunk_id));
        fs::write(path, stored).map_err(|_| NodeError::ChunkNotFound)?;
        Ok(())
    }

    fn get_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, NodeError> {
        let path = self.chunks_dir.join(hex_encode(chunk_id));
        fs::read(path).map_err(|_| NodeError::ChunkNotFound)
    }

    fn has_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, NodeError> {
        Ok(self.chunks_dir.join(hex_encode(chunk_id)).exists())
    }
}

struct PeerServerState {
    alpha_dir: Option<PathBuf>,
    storage_node: StorageNode<DiskChunkStore, WallClock>,
    authority: AuthorityGroup<WallClock>,
    local_cert: SignedObject<NodeCert>,
    revoked_nodes: BTreeSet<[u8; 32]>,
    allowed_peers: BTreeSet<[u8; 32]>,
    invites: Vec<StoredInviteRecord>,
    invite_epochs: BTreeMap<u64, EpochSecret>,
    policy: Option<PolicyManifest>,
    pending_incoming: AtomicBool,
}

/// Validates a peer's [`SignedObject<NodeCert>`] signature, identity binding, validity window, node-id binding, and revocation status.
pub fn validate_node_cert(
    cert: &SignedObject<NodeCert>,
    expected_node_id: Option<&[u8; 32]>,
    now_ms: u64,
    revoked: &BTreeSet<[u8; 32]>,
) -> Result<(), NetError> {
    let raw = encode_canonical(&cert.to_cbor())?;
    if SignedObject::<NodeCert>::decode_and_verify(&raw).is_err() {
        return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
    }
    if cert.signer_public_key != cert.body.node_id {
        return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
    }
    if now_ms < cert.body.not_before || now_ms > cert.body.not_after {
        return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
    }
    if revoked.contains(&cert.body.node_id) {
        return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
    }
    if let Some(expected) = expected_node_id {
        if &cert.body.node_id != expected {
            return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
        }
    }
    Ok(())
}

fn load_allowlist(alpha_dir: &Path) -> BTreeSet<[u8; 32]> {
    let path = alpha_dir.join(ALLOWLIST_FILE_NAME);
    let Ok(bytes) = fs::read(path) else {
        return BTreeSet::new();
    };
    let Ok(CborValue::Array(items)) = decode_canonical(&bytes) else {
        return BTreeSet::new();
    };
    let mut set = BTreeSet::new();
    for item in items {
        if let CborValue::Bytes(b) = item {
            if let Ok(arr) = <[u8; 32]>::try_from(b) {
                set.insert(arr);
            }
        }
    }
    set
}

fn save_allowlist(alpha_dir: &Path, peers: &BTreeSet<[u8; 32]>) -> Result<(), NetError> {
    let arr = peers.iter().map(|p| CborValue::Bytes(p.to_vec())).collect();
    let bytes = encode_canonical(&CborValue::Array(arr))?;
    let target = alpha_dir.join(ALLOWLIST_FILE_NAME);
    let tmp = alpha_dir.join(format!("{ALLOWLIST_FILE_NAME}.tmp"));
    fs::write(&tmp, bytes).map_err(|_| NetError::TransportFailed)?;
    fs::rename(&tmp, &target).map_err(|_| NetError::TransportFailed)?;
    Ok(())
}

fn load_invites(alpha_dir: &Path) -> Vec<StoredInviteRecord> {
    let path = alpha_dir.join(INVITES_FILE_NAME);
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let Ok(CborValue::Array(items)) = decode_canonical(&bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let CborValue::Map(m) = item else { continue };
        let find = |k: u64| {
            m.iter()
                .find(|(kk, _)| *kk == CborValue::Unsigned(k))
                .map(|(_, v)| v)
        };
        let Some(CborValue::Bytes(ih)) = find(0) else {
            continue;
        };
        let Ok(invite_hash) = <[u8; 32]>::try_from(ih.clone()) else {
            continue;
        };
        let Some(CborValue::Bytes(bj)) = find(1) else {
            continue;
        };
        let Ok(bound_joiner_node_id) = <[u8; 32]>::try_from(bj.clone()) else {
            continue;
        };
        let Some(role_u64) = find(2).and_then(|v| v.as_u64().ok()) else {
            continue;
        };
        let role = match role_u64 {
            1 => Role::Reader,
            2 => Role::Writer,
            3 => Role::Lead,
            4 => Role::Owner,
            _ => continue,
        };
        let Some(CborValue::Bool(include_history)) = find(3) else {
            continue;
        };
        let Some(expires_at_ms) = find(4).and_then(|v| v.as_u64().ok()) else {
            continue;
        };
        let Some(CborValue::Bool(used)) = find(5) else {
            continue;
        };
        let used_by = match find(6) {
            Some(CborValue::Bytes(b)) => <[u8; 32]>::try_from(b.clone()).ok(),
            _ => None,
        };
        out.push(StoredInviteRecord {
            invite_hash,
            bound_joiner_node_id,
            role,
            include_history: *include_history,
            expires_at_ms,
            used: *used,
            used_by,
        });
    }
    out
}

fn save_invites(alpha_dir: &Path, invites: &[StoredInviteRecord]) -> Result<(), NetError> {
    let arr = invites
        .iter()
        .map(|rec| {
            let ub = match rec.used_by {
                Some(b) => CborValue::Bytes(b.to_vec()),
                None => CborValue::Null,
            };
            CborValue::Map(vec![
                (
                    CborValue::Unsigned(0),
                    CborValue::Bytes(rec.invite_hash.to_vec()),
                ),
                (
                    CborValue::Unsigned(1),
                    CborValue::Bytes(rec.bound_joiner_node_id.to_vec()),
                ),
                (
                    CborValue::Unsigned(2),
                    CborValue::Unsigned(u64::from(rec.role.rank())),
                ),
                (CborValue::Unsigned(3), CborValue::Bool(rec.include_history)),
                (
                    CborValue::Unsigned(4),
                    CborValue::Unsigned(rec.expires_at_ms),
                ),
                (CborValue::Unsigned(5), CborValue::Bool(rec.used)),
                (CborValue::Unsigned(6), ub),
            ])
        })
        .collect();
    let bytes = encode_canonical(&CborValue::Array(arr))?;
    let target = alpha_dir.join(INVITES_FILE_NAME);
    let tmp = alpha_dir.join(format!("{INVITES_FILE_NAME}.tmp"));
    fs::write(&tmp, bytes).map_err(|_| NetError::TransportFailed)?;
    fs::rename(&tmp, &target).map_err(|_| NetError::TransportFailed)?;
    Ok(())
}

fn sync_policy_allowlists(
    policy: Option<&PolicyManifest>,
    allowed_peers: &mut BTreeSet<[u8; 32]>,
    authority: &mut AuthorityGroup<WallClock>,
) {
    if let Some(pol) = policy {
        let mut authors = Vec::new();
        for m in &pol.members {
            let clean = m.node_id.strip_prefix("alpha-id:").unwrap_or(&m.node_id);
            if let Ok(raw) = hex_decode(clean) {
                if let Ok(pk) = <[u8; 32]>::try_from(raw) {
                    allowed_peers.insert(pk);
                    authors.push(pk);
                }
            }
        }
        authority.set_trusted_authors(authors);
    }
}

/// Loads explicitly configured relay URLs from `.alpha/relays.cbor` (empty by default per `ADR-0029`).
pub fn load_relays(repo_path: &Path) -> Result<Vec<String>, NetError> {
    let path = repo_path.join(".alpha").join(RELAYS_FILE_NAME);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read(&path).map_err(|_| NetError::TransportFailed)?;
    let CborValue::Array(items) = decode_canonical(&raw)? else {
        return Err(NetError::TransportFailed);
    };
    let mut out = Vec::new();
    for item in items {
        if let CborValue::Text(s) = item {
            out.push(s);
        }
    }
    Ok(out)
}

/// Persists explicitly configured relay URLs to `.alpha/relays.cbor` (`ADR-0029`).
pub fn save_relays(repo_path: &Path, relays: &[String]) -> Result<(), NetError> {
    let alpha_dir = repo_path.join(".alpha");
    fs::create_dir_all(&alpha_dir).map_err(|_| NetError::TransportFailed)?;
    let arr = CborValue::Array(relays.iter().cloned().map(CborValue::Text).collect());
    let encoded = encode_canonical(&arr)?;
    fs::write(alpha_dir.join(RELAYS_FILE_NAME), encoded).map_err(|_| NetError::TransportFailed)
}

type PeerStateInit = (
    Arc<Mutex<PeerServerState>>,
    [u8; 32],
    SignedObject<NodeCert>,
);

fn build_peer_state(
    node_secret: &SecretKey,
    repo_path: Option<&Path>,
) -> Result<PeerStateInit, NetError> {
    let alpha_dir = match repo_path {
        Some(p) => p.join(".alpha"),
        None => std::env::temp_dir().join("alpha-p2p-ephemeral"),
    };
    fs::create_dir_all(&alpha_dir).map_err(|_| NetError::TransportFailed)?;
    let storage = DiskChunkStore::new(&alpha_dir)?;

    let node_pk = ed25519_public_key(node_secret);
    let now_ms = WallClock.now_ms();
    let mut authority = AuthorityGroup::new(WallClock, node_pk, vec![node_secret.duplicate()], 1)
        .map_err(|_| NetError::TransportFailed)?;
    let cert = SignedObject::sign(
        SUITE_ID_V1,
        node_secret,
        NodeCert {
            node_id: node_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: node_pk,
            failure_domain: "p2p-peer".to_string(),
            not_before: now_ms.saturating_sub(600_000),
            not_after: now_ms.saturating_add(31_536_000_000),
            capabilities: vec!["storage".into(), "p2p".into()],
            network_id: [0xA1u8; 16],
        },
    )?;
    authority
        .register_node_cert(cert.clone())
        .map_err(|_| NetError::TransportFailed)?;

    let mut allowed_peers = load_allowlist(&alpha_dir);
    let invites = load_invites(&alpha_dir);
    let policy = load_policy(&alpha_dir).ok().flatten();
    sync_policy_allowlists(policy.as_ref(), &mut allowed_peers, &mut authority);

    let reflog_path = alpha_dir.join("p2p_authority.cbor");
    if reflog_path.exists() {
        if let Ok(bytes) = fs::read(&reflog_path) {
            if let Ok(CborValue::Array(items)) = decode_canonical(&bytes) {
                for item in items {
                    if let CborValue::Bytes(eb) = item {
                        let _ = authority.propose_ref_update(&eb);
                    }
                }
            }
        }
    }

    let storage_node = StorageNode::new(storage, WallClock, node_secret.duplicate());
    Ok((
        Arc::new(Mutex::new(PeerServerState {
            alpha_dir: Some(alpha_dir),
            storage_node,
            authority,
            local_cert: cert.clone(),
            revoked_nodes: BTreeSet::new(),
            allowed_peers,
            invites,
            invite_epochs: BTreeMap::new(),
            policy,
            pending_incoming: AtomicBool::new(false),
        })),
        node_pk,
        cert,
    ))
}

fn persist_p2p_entry(alpha_dir: &Path, entry_bytes: &[u8]) {
    let path = alpha_dir.join("p2p_authority.cbor");
    let mut items = if path.exists() {
        fs::read(&path)
            .ok()
            .and_then(|b| decode_canonical(&b).ok())
            .and_then(|v| match v {
                CborValue::Array(arr) => Some(arr),
                _ => None,
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    items.push(CborValue::Bytes(entry_bytes.to_vec()));
    if let Ok(encoded) = encode_canonical(&CborValue::Array(items)) {
        let _ = fs::write(path, encoded);
    }
}

async fn write_framed_stream(
    send: &mut iroh::endpoint::SendStream,
    frame: &[u8],
) -> Result<(), NetError> {
    let len_u32 = u32::try_from(frame.len()).map_err(|_| NetError::TransportFailed)?;
    send.write_all(&len_u32.to_be_bytes())
        .await
        .map_err(|_| NetError::TransportFailed)?;
    send.write_all(frame)
        .await
        .map_err(|_| NetError::TransportFailed)?;
    send.finish().map_err(|_| NetError::TransportFailed)?;
    Ok(())
}

async fn read_framed_stream(recv: &mut iroh::endpoint::RecvStream) -> Result<Vec<u8>, NetError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|_| NetError::TransportFailed)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_QUIC_FRAME_BYTES {
        return Err(NetError::TransportFailed);
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|_| NetError::TransportFailed)?;
    Ok(buf)
}

async fn handle_incoming_sync(endpoint: Endpoint, state: Arc<Mutex<PeerServerState>>) {
    while let Some(incoming) = endpoint.accept().await {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            // ADR-0029: Enforce valid, unrevoked NodeCert handshake before any application frame.
            let remote_id = *conn.remote_id().as_bytes();
            let Ok((mut hs_send, mut hs_recv)) = conn.accept_bi().await else {
                conn.close(1u32.into(), b"ALPHA-E-NET-102: missing handshake");
                return;
            };
            let Ok(peer_cert_bytes) = read_framed_stream(&mut hs_recv).await else {
                conn.close(1u32.into(), b"ALPHA-E-NET-102: invalid handshake");
                return;
            };
            let local_cert_bytes = {
                let Ok(guard) = st.lock() else {
                    conn.close(1u32.into(), b"ALPHA-E-NET-102: state lock");
                    return;
                };
                let Ok(peer_cert) = SignedObject::<NodeCert>::decode_and_verify(&peer_cert_bytes)
                else {
                    conn.close(1u32.into(), b"ALPHA-E-NET-102: bad NodeCert signature");
                    return;
                };
                if validate_node_cert(
                    &peer_cert,
                    Some(&remote_id),
                    WallClock.now_ms(),
                    &guard.revoked_nodes,
                )
                .is_err()
                {
                    conn.close(1u32.into(), b"ALPHA-E-NET-102: unauthorized NodeCert");
                    return;
                }
                match encode_canonical(&guard.local_cert.to_cbor()) {
                    Ok(b) => b,
                    Err(_) => return,
                }
            };
            if write_framed_stream(&mut hs_send, &local_cert_bytes)
                .await
                .is_err()
            {
                return;
            }

            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(frame) = read_framed_stream(&mut recv).await else {
                    break;
                };
                let resp = match SyncEnvelope::decode_frame(&frame) {
                    Ok(env) => {
                        let Ok(mut guard) = st.lock() else {
                            break;
                        };
                        match &env.message {
                            SyncMessage::RedeemInvite {
                                project_id,
                                payload,
                            } => {
                                let reply = handle_redeem_invite(
                                    &mut guard,
                                    &remote_id,
                                    project_id,
                                    payload,
                                    WallClock.now_ms(),
                                );
                                SyncEnvelope::new(env.request_id, reply)
                                    .encode_frame()
                                    .unwrap_or_default()
                            }
                            _ if !guard.allowed_peers.contains(&remote_id) => SyncEnvelope::new(
                                env.request_id,
                                SyncMessage::Error {
                                    code: WireErrorCode::NotAuthorized,
                                    detail: "peer not in allowlist".to_string(),
                                },
                            )
                            .encode_frame()
                            .unwrap_or_default(),
                            SyncMessage::PolicyUpdate {
                                project_id,
                                chain_bytes,
                            } => {
                                let local_pid = guard
                                    .alpha_dir
                                    .as_deref()
                                    .and_then(|ad| LocalRepo::read_project_id(ad).ok());
                                let reply = if local_pid != Some(*project_id) {
                                    SyncMessage::Error {
                                        code: WireErrorCode::NotAuthorized,
                                        detail: "project_id mismatch".to_string(),
                                    }
                                } else {
                                    let mut chain = Vec::with_capacity(chain_bytes.len());
                                    let mut decode_ok = true;
                                    for cb in chain_bytes {
                                        match PolicyManifest::from_cbor_bytes(cb) {
                                            Ok(pm) => chain.push(pm),
                                            Err(_) => {
                                                decode_ok = false;
                                                break;
                                            }
                                        }
                                    }
                                    if !decode_ok {
                                        SyncMessage::Error {
                                            code: WireErrorCode::BadRequest,
                                            detail: "invalid policy manifest in chain".to_string(),
                                        }
                                    } else {
                                        match verify_policy_chain(guard.policy.as_ref(), &chain) {
                                            Ok(latest) => {
                                                if let Some(ref ad) = guard.alpha_dir {
                                                    if let Ok(bytes) = latest.to_cbor_bytes() {
                                                        let _ = fs::write(
                                                            ad.join(alpha_store::policy::POLICY_FILE_NAME),
                                                            bytes,
                                                        );
                                                    }
                                                }
                                                let mut next_allowed = BTreeSet::new();
                                                let mut next_authors = Vec::new();
                                                for m in &latest.members {
                                                    let clean = m
                                                        .node_id
                                                        .strip_prefix("alpha-id:")
                                                        .unwrap_or(&m.node_id);
                                                    if let Ok(raw) = hex_decode(clean) {
                                                        if let Ok(pk) = <[u8; 32]>::try_from(raw) {
                                                            next_allowed.insert(pk);
                                                            next_authors.push(pk);
                                                        }
                                                    }
                                                }
                                                guard.allowed_peers = next_allowed;
                                                guard.authority.set_trusted_authors(next_authors);
                                                if let Some(ref ad) = guard.alpha_dir {
                                                    let _ =
                                                        save_allowlist(ad, &guard.allowed_peers);
                                                }
                                                guard.policy = Some(latest);
                                                SyncMessage::RefUpdateResult {
                                                    accepted: true,
                                                    seq: 0,
                                                    sequenced_bytes: None,
                                                    error_code: None,
                                                }
                                            }
                                            Err(e) => SyncMessage::Error {
                                                code: WireErrorCode::NotAuthorized,
                                                detail: format!("policy chain rejected: {e}"),
                                            },
                                        }
                                    }
                                };
                                SyncEnvelope::new(env.request_id, reply)
                                    .encode_frame()
                                    .unwrap_or_default()
                            }
                            SyncMessage::ProposeRefUpdate { entry_bytes, .. } => {
                                let peer_hex = hex_encode(&remote_id);
                                let is_reader =
                                    guard.policy.as_ref().and_then(|p| p.role_of(&peer_hex))
                                        == Some(Role::Reader);
                                let local_hex = hex_encode(guard.storage_node.node_id());
                                let local_is_owner = guard
                                    .policy
                                    .as_ref()
                                    .is_none_or(|p| p.role_of(&local_hex) == Some(Role::Owner));
                                if is_reader || !local_is_owner {
                                    SyncEnvelope::new(
                                        env.request_id,
                                        SyncMessage::Error {
                                            code: WireErrorCode::NotAuthorized,
                                            detail: if is_reader {
                                                "reader cannot propose ref updates".to_string()
                                            } else {
                                                "only Owner may sequence ref updates".to_string()
                                            },
                                        },
                                    )
                                    .encode_frame()
                                    .unwrap_or_default()
                                } else {
                                    let reply = guard.authority.handle_frame(&frame);
                                    if let Ok(decoded) = SyncEnvelope::decode_frame(&reply) {
                                        if matches!(
                                            decoded.message,
                                            SyncMessage::RefUpdateResult { accepted: true, .. }
                                        ) {
                                            if let Some(ref ad) = guard.alpha_dir {
                                                persist_p2p_entry(ad, entry_bytes);
                                            }
                                            guard.pending_incoming.store(true, Ordering::Release);
                                        }
                                    }
                                    reply
                                }
                            }
                            SyncMessage::DirectoryQuery {
                                project_id,
                                chunk_ids,
                            } if *project_id == [0u8; 16] && chunk_ids.is_empty() => {
                                let msg = match guard
                                    .alpha_dir
                                    .as_deref()
                                    .and_then(|ad| LocalRepo::read_project_id(ad).ok())
                                {
                                    Some(pid) => {
                                        let mut padded = [0u8; 32];
                                        padded[..16].copy_from_slice(&pid);
                                        SyncMessage::DirectoryAnswer {
                                            holdings: vec![([0u8; 32], vec![padded])],
                                        }
                                    }
                                    None => SyncMessage::Error {
                                        code: WireErrorCode::NotFound,
                                        detail: "no repository configured on peer".to_string(),
                                    },
                                };
                                SyncEnvelope::new(env.request_id, msg)
                                    .encode_frame()
                                    .unwrap_or_default()
                            }
                            SyncMessage::DirectoryQuery {
                                project_id: _,
                                chunk_ids,
                            } if chunk_ids == &[[0xFEu8; 32]] => {
                                guard.pending_incoming.store(true, Ordering::Release);
                                SyncEnvelope::new(
                                    env.request_id,
                                    SyncMessage::Hello {
                                        protocol_major: 1,
                                        protocol_minor: 0,
                                        node_id: *guard.storage_node.node_id(),
                                    },
                                )
                                .encode_frame()
                                .unwrap_or_default()
                            }
                            SyncMessage::PutChunk { .. } => {
                                let peer_hex = hex_encode(&remote_id);
                                if guard.policy.as_ref().and_then(|p| p.role_of(&peer_hex))
                                    == Some(Role::Reader)
                                {
                                    SyncEnvelope::new(
                                        env.request_id,
                                        SyncMessage::Error {
                                            code: WireErrorCode::NotAuthorized,
                                            detail: "reader cannot upload chunks".to_string(),
                                        },
                                    )
                                    .encode_frame()
                                    .unwrap_or_default()
                                } else {
                                    guard.storage_node.handle_frame(&frame)
                                }
                            }
                            SyncMessage::Hello { .. }
                            | SyncMessage::GetChunks { .. }
                            | SyncMessage::HaveChunks { .. }
                            | SyncMessage::Challenge { .. } => {
                                guard.storage_node.handle_frame(&frame)
                            }
                            _ => guard.authority.handle_frame(&frame),
                        }
                    }
                    Err(_) => SyncEnvelope::new(
                        0,
                        SyncMessage::Error {
                            code: WireErrorCode::BadRequest,
                            detail: "invalid ALP1 frame".to_string(),
                        },
                    )
                    .encode_frame()
                    .unwrap_or_default(),
                };
                let _ = write_framed_stream(&mut send, &resp).await;
            }
        });
    }
}

/// Embedded serverless `iroh` P2P node servicing incoming & outgoing `b"alpha/sync/1"` sync (`ADR-0029`).
pub struct AlphaP2pNode {
    runtime: Arc<Runtime>,
    endpoint: Endpoint,
    node_id: [u8; 32],
    auth_pk: [u8; 32],
    node_cert: SignedObject<NodeCert>,
    relay_urls: Vec<String>,
    state: Arc<Mutex<PeerServerState>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl AlphaP2pNode {
    /// Starts an embedded `iroh::Endpoint` with no default relays/discovery (`ADR-0029`),
    /// loading any network-configured relays from `repo_path/.alpha/relays.cbor`.
    pub fn start_blocking(
        secret_key_bytes: Option<[u8; 32]>,
        repo_path: Option<PathBuf>,
    ) -> Result<Self, NetError> {
        let relays = repo_path
            .as_deref()
            .and_then(|p| load_relays(p).ok())
            .unwrap_or_default();
        Self::start_with_relays(secret_key_bytes, repo_path, &relays)
    }

    /// Starts an embedded `iroh::Endpoint` with explicit `relay_urls` (`RelayMode::Disabled` when empty).
    pub fn start_with_relays(
        secret_key_bytes: Option<[u8; 32]>,
        repo_path: Option<PathBuf>,
        relay_urls: &[String],
    ) -> Result<Self, NetError> {
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| NetError::TransportFailed)?,
        );
        let sk_bytes = secret_key_bytes
            .or_else(|| {
                alpha_store::KeychainIdentityStore::default_store()
                    .load_seed()
                    .ok()
                    .flatten()
                    .map(|sk| *sk.expose_secret())
            })
            .unwrap_or_else(|| {
                let mut b = [0u8; 32];
                OsRng.fill(&mut b);
                b
            });
        let iroh_sk = IrohSecretKey::from_bytes(&sk_bytes);
        let alpha_sk = SecretKey::from_bytes(sk_bytes);
        let (state, auth_pk, node_cert) = build_peer_state(&alpha_sk, repo_path.as_deref())?;

        let relay_mode = if relay_urls.is_empty() {
            RelayMode::Disabled
        } else {
            let mut parsed = Vec::with_capacity(relay_urls.len());
            for u in relay_urls {
                let url = u
                    .parse::<RelayUrl>()
                    .map_err(|_| NetError::TransportFailed)?;
                parsed.push(url);
            }
            RelayMode::Custom(RelayMap::from_iter(parsed))
        };

        let endpoint = runtime.block_on(async {
            Endpoint::builder(iroh::endpoint::presets::Minimal)
                .secret_key(iroh_sk)
                .relay_mode(relay_mode)
                .alpns(vec![ALPHA_SYNC_ALPN.to_vec()])
                .bind()
                .await
                .map_err(|_| NetError::TransportFailed)
        })?;
        let node_id = *endpoint.id().as_bytes();
        let ep_clone = endpoint.clone();
        let state_clone = Arc::clone(&state);
        let accept_task = runtime.spawn(async move {
            handle_incoming_sync(ep_clone, state_clone).await;
        });

        Ok(Self {
            runtime,
            endpoint,
            node_id,
            auth_pk,
            node_cert,
            relay_urls: relay_urls.to_vec(),
            state,
            accept_task,
        })
    }

    #[must_use]
    pub fn relay_urls(&self) -> &[String] {
        &self.relay_urls
    }

    /// Marks `node_id` as revoked so any existing or future handshake from it is rejected.
    pub fn revoke_peer(&self, node_id: [u8; 32]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.revoked_nodes.insert(node_id);
            guard.allowed_peers.remove(&node_id);
            if let Some(ref ad) = guard.alpha_dir {
                let _ = save_allowlist(ad, &guard.allowed_peers);
            }
        }
    }

    /// Adds `node_id` to the peer allowlist and persists `.alpha/allowlist.cbor`.
    pub fn allow_peer(&self, node_id: [u8; 32]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.allowed_peers.insert(node_id);
            if let Some(ref ad) = guard.alpha_dir {
                let _ = save_allowlist(ad, &guard.allowed_peers);
            }
        }
    }

    /// Removes `node_id` from the peer allowlist and persists `.alpha/allowlist.cbor`.
    pub fn disallow_peer(&self, node_id: [u8; 32]) {
        if let Ok(mut guard) = self.state.lock() {
            guard.allowed_peers.remove(&node_id);
            if let Some(ref ad) = guard.alpha_dir {
                let _ = save_allowlist(ad, &guard.allowed_peers);
            }
        }
    }

    /// Sets the deny-by-default `trusted_authors` list on the node's authority.
    pub fn set_trusted_authors(&self, authors: Vec<[u8; 32]>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.authority.set_trusted_authors(authors);
        }
    }

    /// Updates the node's pinned [`PolicyManifest`] and derives `allowed_peers` + `trusted_authors`.
    pub fn set_policy(&self, policy: PolicyManifest) {
        if let Ok(mut guard) = self.state.lock() {
            let mut next_allowed = BTreeSet::new();
            let mut next_authors = Vec::new();
            for m in &policy.members {
                let clean = m.node_id.strip_prefix("alpha-id:").unwrap_or(&m.node_id);
                if let Ok(raw) = hex_decode(clean) {
                    if let Ok(pk) = <[u8; 32]>::try_from(raw) {
                        next_allowed.insert(pk);
                        next_authors.push(pk);
                    }
                }
            }
            guard.allowed_peers = next_allowed;
            guard.authority.set_trusted_authors(next_authors);
            if let Some(ref ad) = guard.alpha_dir {
                let _ = save_allowlist(ad, &guard.allowed_peers);
            }
            guard.policy = Some(policy);
        }
    }

    /// Caches repository epoch secrets in memory for sealing one-time invites.
    pub fn set_invite_epochs(&self, epochs: BTreeMap<u64, EpochSecret>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.invite_epochs = epochs;
        }
    }

    fn connect_and_handshake(
        &self,
        decoded: &DecodedTicket,
    ) -> Result<(Connection, SignedObject<NodeCert>), NetError> {
        let now_ms = WallClock.now_ms();
        let revoked = self
            .state
            .lock()
            .map(|g| g.revoked_nodes.clone())
            .unwrap_or_default();
        if let Some(ref cert) = decoded.node_cert {
            validate_node_cert(cert, Some(&decoded.node_id), now_ms, &revoked)?;
        }
        let local_cert_bytes = encode_canonical(&self.node_cert.to_cbor())?;
        let peer_id = decoded.node_id;
        let (conn, peer_cert) = self.runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(8), async {
                let conn = self
                    .endpoint
                    .connect(decoded.endpoint_addr.clone(), ALPHA_SYNC_ALPN)
                    .await
                    .map_err(|_| NetError::TransportFailed)?;
                let (mut hs_send, mut hs_recv) = conn
                    .open_bi()
                    .await
                    .map_err(|_| NetError::TransportFailed)?;
                write_framed_stream(&mut hs_send, &local_cert_bytes).await?;
                let peer_cert_bytes = read_framed_stream(&mut hs_recv).await?;
                let peer_cert = SignedObject::<NodeCert>::decode_and_verify(&peer_cert_bytes)?;
                if validate_node_cert(&peer_cert, Some(&peer_id), WallClock.now_ms(), &revoked)
                    .is_err()
                {
                    conn.close(1u32.into(), b"ALPHA-E-NET-102: unauthorized NodeCert");
                    return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
                }
                Ok((conn, peer_cert))
            })
            .await
            .map_err(|_| NetError::TransportFailed)?
        })?;
        Ok((conn, peer_cert))
    }

    #[must_use]
    pub const fn node_id(&self) -> [u8; 32] {
        self.node_id
    }

    #[must_use]
    pub fn node_id_hex(&self) -> String {
        hex_encode(&self.node_id)
    }

    #[must_use]
    pub fn alpha_id(&self) -> String {
        encode_node_id(&self.node_id)
    }

    pub fn ticket(&self) -> Result<String, NetError> {
        let addr = self.endpoint.addr();
        encode_ticket(&addr, &self.auth_pk, &self.node_cert)
    }

    /// Seeds this node's P2P authority and chunk store from existing local commits in `repo`
    /// so peers can pull local-only commits without requiring a prior remote push.
    pub fn seed_from_repo(&self, repo: &LocalRepo) -> Result<(), NetError> {
        let project_id = *repo.project_id();
        let ek = repo
            .active_epoch_keys()
            .map_err(|_| NetError::TransportFailed)?;
        let id_keys = repo
            .keystore()
            .get_identity_keys()
            .map_err(|_| NetError::TransportFailed)?;

        let mut guard = self.state.lock().map_err(|_| NetError::TransportFailed)?;
        // Cache repo epoch secrets in memory for sealing one-time invites.
        if let Ok(cur_ep) = repo.current_epoch() {
            for ep in 0..=cur_ep {
                if let Ok(sec) = repo.keystore().get_epoch_secret(ep) {
                    guard.invite_epochs.insert(ep, sec);
                }
            }
        }
        // Ensure local repo owner is a trusted author on its own authority.
        let mut authors: Vec<[u8; 32]> = vec![id_keys.signing_public, self.node_id];
        if let Some(ref pol) = guard.policy {
            for m in &pol.members {
                let clean = m.node_id.strip_prefix("alpha-id:").unwrap_or(&m.node_id);
                if let Ok(raw) = hex_decode(clean) {
                    if let Ok(pk) = <[u8; 32]>::try_from(raw) {
                        authors.push(pk);
                    }
                }
            }
        }
        guard.authority.add_trusted_authors(authors);

        let local_entries = repo.list_reflog_bytes()?;
        if local_entries.is_empty() {
            return Ok(());
        }
        let existing = guard
            .authority
            .get_reflog_entries(&project_id, 0, usize::MAX);
        let existing_count = existing.len();
        if existing_count >= local_entries.len() {
            return Ok(());
        }
        let mut prev_hash = if let Some(last) = existing.last() {
            let seq_entry = SequencedRefLogEntry::decode_and_verify(last)?;
            let canonical_body = encode_canonical(&seq_entry.entry.body.to_cbor_body()?)?;
            blake3_hash(&canonical_body)
        } else {
            [0u8; 32]
        };

        let mut req_id = 1u64;
        for (idx, raw) in local_entries.iter().skip(existing_count).enumerate() {
            let original_signed =
                if let Ok(seq_entry) = SequencedRefLogEntry::decode_and_verify(raw) {
                    seq_entry.entry
                } else {
                    SignedObject::<RefLogEntry>::decode_and_verify(raw)?
                };
            let expected_seq = (existing_count + idx + 1) as u64;
            let mut entry = original_signed.body.clone();
            let already_manifested = !entry.manifest_ptr_ct.is_empty();

            if already_manifested {
                if let Some(snap_id) = entry.updates.iter().find_map(|u| u.new_target) {
                    let mut mem_objects = InMemoryVcsStore::new();
                    let reach = collect_reachable_set(repo, &[snap_id])?;
                    for oid in &reach.objects {
                        mem_objects.put_object_bytes(*oid, &repo.get_object_bytes(oid)?)?;
                    }
                    let (_manifest_id, manifest) = build_manifest(
                        &mut mem_objects,
                        snap_id,
                        None,
                        &BTreeSet::new(),
                        &BTreeSet::new(),
                    )?;
                    for cid in &manifest.chunk_ids {
                        let stored = repo.get_chunk(cid)?;
                        req_id += 1;
                        let put = SyncEnvelope::new(
                            req_id,
                            SyncMessage::PutChunk {
                                chunk_id: *cid,
                                stored,
                            },
                        )
                        .encode_frame()?;
                        let _ = guard.storage_node.handle_frame(&put);
                    }
                }
                for cid in &entry.manifest_chunk_ids {
                    if let Ok(stored) = repo.get_chunk(cid) {
                        req_id += 1;
                        let put = SyncEnvelope::new(
                            req_id,
                            SyncMessage::PutChunk {
                                chunk_id: *cid,
                                stored,
                            },
                        )
                        .encode_frame()?;
                        let _ = guard.storage_node.handle_frame(&put);
                    }
                }
            } else if let Some(snap_id) = entry.updates.iter().find_map(|u| u.new_target) {
                let mut mem_objects = InMemoryVcsStore::new();
                let reach = collect_reachable_set(repo, &[snap_id])?;
                for oid in &reach.objects {
                    mem_objects.put_object_bytes(*oid, &repo.get_object_bytes(oid)?)?;
                }
                let (_manifest_id, manifest) = build_manifest(
                    &mut mem_objects,
                    snap_id,
                    None,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                )?;
                for cid in &manifest.chunk_ids {
                    let stored = repo.get_chunk(cid)?;
                    req_id += 1;
                    let put = SyncEnvelope::new(
                        req_id,
                        SyncMessage::PutChunk {
                            chunk_id: *cid,
                            stored,
                        },
                    )
                    .encode_frame()?;
                    let _ = guard.storage_node.handle_frame(&put);
                }
                let manifest_bytes = manifest.encode_canonical_body()?;
                const MAX_MANIFEST_PART_LEN: usize = 512 * 1024;
                let mut manifest_refs = Vec::new();
                let mut manifest_chunk_ids = Vec::new();
                for part in manifest_bytes.chunks(MAX_MANIFEST_PART_LEN) {
                    let sealed = seal_chunk(&ek.dedup_secret, &ek.blind_id_key, part, false)?;
                    let cid = sealed.chunk_ref.chunk_id;
                    req_id += 1;
                    let put = SyncEnvelope::new(
                        req_id,
                        SyncMessage::PutChunk {
                            chunk_id: cid,
                            stored: sealed.stored,
                        },
                    )
                    .encode_frame()?;
                    let _ = guard.storage_node.handle_frame(&put);
                    manifest_chunk_ids.push(cid);
                    manifest_refs.push(sealed.chunk_ref);
                }
                entry.manifest_chunk_ids = manifest_chunk_ids;
                entry.manifest_ptr_ct = seal_manifest_ptr(&mut OsRng, &ek, &manifest_refs)?;
            }

            let signed = if already_manifested
                && entry.seq == expected_seq
                && entry.prev_hash == prev_hash
            {
                original_signed
            } else {
                entry.seq = expected_seq;
                entry.prev_hash = prev_hash;
                entry.timestamp = WallClock.now_ms();
                SignedObject::sign(SUITE_ID_V1, &id_keys.signing_secret, entry)?
            };
            let entry_bytes = signed.encode()?;
            if guard.authority.propose_ref_update(&entry_bytes).is_ok() {
                if let Some(ref ad) = guard.alpha_dir {
                    persist_p2p_entry(ad, &entry_bytes);
                }
                let canonical_body = encode_canonical(&signed.body.to_cbor_body()?)?;
                prev_hash = blake3_hash(&canonical_body);
            }
        }
        Ok(())
    }

    pub fn push_repo_to_ticket(
        &self,
        repo: &LocalRepo,
        ticket: &str,
        branch_ref_id: RefId,
        branch_class: RefClass,
        new_snapshot_id: alpha_format::ObjectId,
    ) -> Result<PushReport, NetError> {
        let decoded = decode_peer_target(ticket)?;
        let (conn, peer_cert) = self.connect_and_handshake(&decoded)?;
        let mut transport = IrohSyncTransport::new(
            self.runtime.clone(),
            conn,
            self.node_id,
            decoded.node_id,
            self.relay_urls.clone(),
        );
        let ek = repo
            .active_epoch_keys()
            .map_err(|_| NetError::TransportFailed)?;
        let id_keys = repo
            .keystore()
            .get_identity_keys()
            .map_err(|_| NetError::TransportFailed)?;
        let now_ms = WallClock.now_ms();
        let project_id = *repo.project_id();
        let mut remote_sm = RefLogStateMachine::new(project_id);
        let get_req = SyncEnvelope::new(
            1,
            SyncMessage::GetRefLog {
                project_id,
                since_seq: 0,
            },
        )
        .encode_frame()?;
        let get_resp_bytes = transport.send_to_authority(&get_req)?;
        let get_resp = SyncEnvelope::decode_frame(&get_resp_bytes)?;
        if let SyncMessage::RefLogEntries { entries } = get_resp.message {
            for raw_seq in entries {
                let sequenced = SequencedRefLogEntry::decode_and_verify(&raw_seq)?;
                remote_sm.apply_sequenced_entry(&sequenced, now_ms, &[decoded.auth_pk], 1)?;
            }
        }
        let old_target = remote_sm.head(&branch_ref_id).map(|(_, oid)| oid);
        if old_target == Some(new_snapshot_id) {
            return Ok(PushReport {
                seq: remote_sm.last_seq(),
                uploaded_chunks: 0,
                receipts_verified: 0,
                durability: evaluate_chunk_durability(1, true, 1),
            });
        }

        // Fast-path: if local repo already has chained, manifested RefLogEntries after
        // `remote_sm.last_seq()`, push those exact SignedObject<RefLogEntry> bytes so both
        // peers keep identical `body_hash` chains with zero divergence.
        let local_entries = repo.list_reflog_bytes()?;
        let start_idx = remote_sm.last_seq() as usize;
        if local_entries.len() > start_idx {
            let mut expected_prev = *remote_sm.last_body_hash();
            let mut chain_ok = true;
            let mut to_push: Vec<SignedObject<RefLogEntry>> = Vec::new();
            for (expected_seq, raw) in
                (remote_sm.last_seq() + 1..).zip(local_entries[start_idx..].iter())
            {
                let signed = if let Ok(seq_e) = SequencedRefLogEntry::decode_and_verify(raw) {
                    seq_e.entry
                } else {
                    SignedObject::<RefLogEntry>::decode_and_verify(raw)?
                };
                if signed.body.seq != expected_seq
                    || signed.body.prev_hash != expected_prev
                    || signed.body.manifest_ptr_ct.is_empty()
                {
                    chain_ok = false;
                    break;
                }
                let canonical_body = encode_canonical(&signed.body.to_cbor_body()?)?;
                expected_prev = blake3_hash(&canonical_body);
                to_push.push(signed);
            }
            if chain_ok && !to_push.is_empty() {
                let mut req_id = 1u64;
                let mut uploaded = 0usize;
                let mut last_seq = remote_sm.last_seq();
                for signed in to_push {
                    if let Some(snap_id) = signed.body.updates.iter().find_map(|u| u.new_target) {
                        let mut mem_objects = InMemoryVcsStore::new();
                        let reach = collect_reachable_set(repo, &[snap_id])?;
                        for oid in &reach.objects {
                            mem_objects.put_object_bytes(*oid, &repo.get_object_bytes(oid)?)?;
                        }
                        let (_mid, manifest) = build_manifest(
                            &mut mem_objects,
                            snap_id,
                            None,
                            &BTreeSet::new(),
                            &BTreeSet::new(),
                        )?;
                        for cid in manifest.chunk_ids {
                            let stored = repo.get_chunk(&cid)?;
                            req_id += 1;
                            let put = SyncEnvelope::new(
                                req_id,
                                SyncMessage::PutChunk {
                                    chunk_id: cid,
                                    stored,
                                },
                            )
                            .encode_frame()?;
                            let _ = transport.send_to_storage(&decoded.node_id, &put)?;
                            uploaded += 1;
                        }
                    }
                    for cid in &signed.body.manifest_chunk_ids {
                        let stored = repo.get_chunk(cid)?;
                        req_id += 1;
                        let put = SyncEnvelope::new(
                            req_id,
                            SyncMessage::PutChunk {
                                chunk_id: *cid,
                                stored,
                            },
                        )
                        .encode_frame()?;
                        let _ = transport.send_to_storage(&decoded.node_id, &put)?;
                        uploaded += 1;
                    }
                    req_id += 1;
                    let prop = SyncEnvelope::new(
                        req_id,
                        SyncMessage::ProposeRefUpdate {
                            entry_bytes: signed.encode()?,
                        },
                    )
                    .encode_frame()?;
                    let resp_bytes = transport.send_to_authority(&prop)?;
                    let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
                    match resp.message {
                        SyncMessage::RefUpdateResult {
                            accepted: true,
                            seq,
                            ..
                        } => {
                            last_seq = seq;
                        }
                        SyncMessage::RefUpdateResult {
                            accepted: false,
                            error_code: Some(code),
                            ..
                        }
                        | SyncMessage::Error { code, .. } => {
                            return Err(NetError::RemoteRejected(code));
                        }
                        _ => return Err(NetError::TransportFailed),
                    }
                }
                return Ok(PushReport {
                    seq: last_seq,
                    uploaded_chunks: uploaded,
                    receipts_verified: 1,
                    durability: evaluate_chunk_durability(1, true, 1),
                });
            }
        }

        let mut certs = BTreeMap::new();
        certs.insert(decoded.node_id, peer_cert);
        let mut rng = OsRng;
        push_snapshot_to_network(
            &mut transport,
            repo,
            &mut rng,
            &id_keys.signing_secret,
            &ek,
            project_id,
            branch_ref_id,
            branch_class,
            old_target,
            new_snapshot_id,
            &mut remote_sm,
            0,
            now_ms,
            1,
            true,
            &certs,
            &decoded.auth_pk,
            &[decoded.auth_pk],
            1,
        )
    }

    /// Returns true if an incoming peer push updated this node's authority since the last absorb.
    #[must_use]
    pub fn has_pending_incoming(&self) -> bool {
        self.state
            .lock()
            .map(|g| g.pending_incoming.load(Ordering::Acquire))
            .unwrap_or(false)
    }

    /// Absorbs any accepted incoming `ProposeRefUpdate` entries from this node's local
    /// `p2p_authority` & `p2p_chunks` into `repo` (so Peer A's local `RefLog` reflects Peer B's push).
    pub fn absorb_authority_into_repo(&self, repo: &mut LocalRepo) -> Result<usize, NetError> {
        let project_id = *repo.project_id();
        let ek = repo
            .active_epoch_keys()
            .map_err(|_| NetError::TransportFailed)?;
        let mut local_sm = RefLogStateMachine::replay_signed_store(project_id, repo)?;
        let mut guard = self.state.lock().map_err(|_| NetError::TransportFailed)?;
        guard.pending_incoming.store(false, Ordering::Release);
        let entries =
            guard
                .authority
                .get_reflog_entries(&project_id, local_sm.last_seq(), usize::MAX);
        let mut applied = 0usize;
        let mut req_id = 1u64;
        for raw_seq in entries {
            let sequenced = SequencedRefLogEntry::decode_and_verify(&raw_seq)?;
            if sequenced.entry.body.seq <= local_sm.last_seq() {
                continue;
            }
            local_sm.apply_sequenced_entry(&sequenced, WallClock.now_ms(), &[self.auth_pk], 1)?;
            if !sequenced.entry.body.manifest_ptr_ct.is_empty() {
                let manifest_refs = open_manifest_ptr(&ek, &sequenced.entry.body.manifest_ptr_ct)?;
                let mut manifest_bytes = Vec::new();
                for cr in &manifest_refs {
                    req_id += 1;
                    let get = SyncEnvelope::new(
                        req_id,
                        SyncMessage::GetChunks {
                            chunk_ids: vec![cr.chunk_id],
                        },
                    )
                    .encode_frame()?;
                    let resp_bytes = guard.storage_node.handle_frame(&get);
                    let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
                    let stored = match resp.message {
                        SyncMessage::Chunk { stored, .. } => stored,
                        _ => return Err(NetError::TransportFailed),
                    };
                    let pt = open_chunk(cr, &stored)?;
                    manifest_bytes.extend_from_slice(pt.expose_plaintext());
                }
                let manifest = match Object::decode_canonical_body(&manifest_bytes)? {
                    Object::Manifest(m) => m,
                    _ => return Err(NetError::Format(FormatError::InvalidObjectKind(0))),
                };
                for (oid, obj_bytes) in manifest.objects {
                    repo.put_object_bytes(oid, &obj_bytes)?;
                }
                for cid in manifest.chunk_ids {
                    if !repo.has_chunk(&cid)? {
                        req_id += 1;
                        let get = SyncEnvelope::new(
                            req_id,
                            SyncMessage::GetChunks {
                                chunk_ids: vec![cid],
                            },
                        )
                        .encode_frame()?;
                        let resp_bytes = guard.storage_node.handle_frame(&get);
                        let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
                        if let SyncMessage::Chunk { stored, .. } = resp.message {
                            repo.put_chunk(cid, &stored)?;
                        }
                    }
                }
                repo.pin_root(manifest.snapshot_id)?;
            }
            repo.append_reflog_bytes(sequenced.entry.body.seq, &raw_seq)?;
            applied += 1;
        }
        Ok(applied)
    }

    /// Sends a lightweight `RefUpdated` notification to a peer so online collaborators pull immediately.
    pub fn notify_peer_ref_updated(
        &self,
        ticket: &str,
        project_id: [u8; 16],
    ) -> Result<(), NetError> {
        let decoded = decode_peer_target(ticket)?;
        let (conn, _) = self.connect_and_handshake(&decoded)?;
        let mut transport = IrohSyncTransport::new(
            self.runtime.clone(),
            conn,
            self.node_id,
            decoded.node_id,
            self.relay_urls.clone(),
        );
        let req = SyncEnvelope::new(
            1,
            SyncMessage::DirectoryQuery {
                project_id,
                chunk_ids: vec![[0xFEu8; 32]],
            },
        )
        .encode_frame()?;
        let _ = transport.send_to_authority(&req)?;
        Ok(())
    }

    pub fn pull_repo_from_ticket(
        &self,
        repo: &mut LocalRepo,
        ticket: &str,
    ) -> Result<PullReport, NetError> {
        let decoded = decode_peer_target(ticket)?;
        let (conn, _) = self.connect_and_handshake(&decoded)?;
        let mut transport = IrohSyncTransport::new(
            self.runtime.clone(),
            conn,
            self.node_id,
            decoded.node_id,
            self.relay_urls.clone(),
        );
        let ek = repo
            .active_epoch_keys()
            .map_err(|_| NetError::TransportFailed)?;
        let project_id = *repo.project_id();
        let mut sm = RefLogStateMachine::replay_signed_store(project_id, repo)?;
        pull_from_network(
            &mut transport,
            repo,
            &ek,
            project_id,
            &mut sm,
            &[decoded.auth_pk],
            1,
            WallClock.now_ms(),
        )
    }

    /// Creates a random, single-use, expiring invite bound to `bound_joiner_node_id`,
    /// persisting only its BLAKE3 hash (`invite_hash`) to `.alpha/invites.cbor`.
    pub fn create_invite(
        &self,
        project_id: [u8; 16],
        bound_joiner_node_id: [u8; 32],
        role: Role,
        include_history: bool,
        ttl_ms: u64,
    ) -> Result<String, NetError> {
        let mut invite_secret = [0u8; 32];
        OsRng.fill(&mut invite_secret);
        let invite_hash = blake3_hash(&invite_secret);
        let now_ms = WallClock.now_ms();
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        let rec = StoredInviteRecord {
            invite_hash,
            bound_joiner_node_id,
            role,
            include_history,
            expires_at_ms,
            used: false,
            used_by: None,
        };
        {
            let mut guard = self.state.lock().map_err(|_| NetError::TransportFailed)?;
            guard.invites.push(rec);
            if let Some(ref ad) = guard.alpha_dir {
                save_invites(ad, &guard.invites)?;
            }
        }
        let inv = AlphaInviteV1 {
            project_id,
            inviter_node_id: self.node_id,
            inviter_addr: self.endpoint.addr(),
            invite_secret,
            bound_joiner_node_id,
            role,
            include_history,
            expires_at_ms,
        };
        encode_invite_v1(&inv)
    }

    /// Redeems a one-time expiring `alpha-invite-v1:` token with mutual authentication.
    /// Joiner verifies the connected peer is `invite.inviter_node_id` before sending `invite_secret`.
    pub fn redeem_invite(
        &self,
        invite_str: &str,
        joiner_identity: &IdentityKeys,
    ) -> Result<RedeemedInvite, NetError> {
        let inv = decode_invite_v1(invite_str)?;
        if WallClock.now_ms() > inv.expires_at_ms {
            return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
        }
        if inv.bound_joiner_node_id != joiner_identity.signing_public {
            return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
        }
        let decoded = DecodedTicket {
            endpoint_addr: inv.inviter_addr.clone(),
            node_id: inv.inviter_node_id,
            auth_pk: inv.inviter_node_id,
            node_cert: None,
        };
        // Mutual auth step 1: verify connected peer is inviter_node_id with valid NodeCert.
        let (conn, peer_cert) = self.connect_and_handshake(&decoded)?;
        if *conn.remote_id().as_bytes() != inv.inviter_node_id
            || peer_cert.body.node_id != inv.inviter_node_id
        {
            return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
        }

        let invite_hash = blake3_hash(&inv.invite_secret);
        let aad = invite_aad(
            &inv.project_id,
            &invite_hash,
            &joiner_identity.signing_public,
            &joiner_identity.agreement_public,
        );
        let bind_sig = ed25519_sign_domain(
            SUITE_ID_V1,
            DOMAIN_JOIN_BIND,
            &joiner_identity.signing_secret,
            &aad,
        )
        .map_err(|_| NetError::TransportFailed)?;

        let payload = encode_canonical(&CborValue::Array(vec![
            CborValue::Bytes(inv.invite_secret.to_vec()),
            CborValue::Bytes(joiner_identity.signing_public.to_vec()),
            CborValue::Bytes(joiner_identity.agreement_public.to_vec()),
            CborValue::Bytes(bind_sig.to_vec()),
        ]))?;

        let mut transport = IrohSyncTransport::new(
            self.runtime.clone(),
            conn,
            self.node_id,
            inv.inviter_node_id,
            self.relay_urls.clone(),
        );
        let req = SyncEnvelope::new(
            1,
            SyncMessage::RedeemInvite {
                project_id: inv.project_id,
                payload,
            },
        )
        .encode_frame()?;
        let resp_bytes = transport.send_to_authority(&req)?;
        let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
        match resp.message {
            SyncMessage::InviteAccepted {
                project_id,
                payload,
            } => {
                if project_id != inv.project_id {
                    return Err(NetError::RemoteRejected(WireErrorCode::NotAuthorized));
                }
                let CborValue::Array(items) = decode_canonical(&payload)? else {
                    return Err(NetError::TransportFailed);
                };
                let Some(CborValue::Bytes(sealed_epochs)) = items.first() else {
                    return Err(NetError::TransportFailed);
                };
                let Some(CborValue::Bytes(auth_pk_bytes)) = items.get(1) else {
                    return Err(NetError::TransportFailed);
                };
                let authority_pk: [u8; 32] = auth_pk_bytes
                    .clone()
                    .try_into()
                    .map_err(|_| NetError::TransportFailed)?;
                let policy = match items.get(2) {
                    Some(CborValue::Bytes(pb)) => Some(
                        PolicyManifest::from_cbor_bytes(pb)
                            .map_err(|_| NetError::RemoteRejected(WireErrorCode::NotAuthorized))?,
                    ),
                    _ => None,
                };
                let epochs =
                    UnlockedKeyStore::open_epochs_from_invite(joiner_identity, sealed_epochs, &aad)
                        .map_err(|_| NetError::RemoteRejected(WireErrorCode::NotAuthorized))?;
                let inviter_ticket = encode_ticket(&inv.inviter_addr, &authority_pk, &peer_cert)?;
                Ok(RedeemedInvite {
                    project_id,
                    inviter_node_id: inv.inviter_node_id,
                    inviter_ticket,
                    authority_pk,
                    epochs,
                    policy,
                })
            }
            SyncMessage::Error { code, .. } => Err(NetError::RemoteRejected(code)),
            _ => Err(NetError::TransportFailed),
        }
    }

    /// Queries a remote peer's `project_id` over `iroh` (requires peer to be in `allowed_peers`).
    pub fn query_peer_project_id(&self, ticket: &str) -> Result<[u8; 16], NetError> {
        let decoded = decode_peer_target(ticket)?;
        let (conn, _) = self.connect_and_handshake(&decoded)?;
        let mut transport = IrohSyncTransport::new(
            self.runtime.clone(),
            conn,
            self.node_id,
            decoded.node_id,
            self.relay_urls.clone(),
        );
        let req = SyncEnvelope::new(
            1,
            SyncMessage::DirectoryQuery {
                project_id: [0u8; 16],
                chunk_ids: Vec::new(),
            },
        )
        .encode_frame()?;
        let resp_bytes = transport.send_to_authority(&req)?;
        let resp = SyncEnvelope::decode_frame(&resp_bytes)?;
        match resp.message {
            SyncMessage::DirectoryAnswer { holdings } => {
                let padded = holdings
                    .first()
                    .and_then(|(_, ids)| ids.first())
                    .ok_or(NetError::TransportFailed)?;
                let mut pid = [0u8; 16];
                pid.copy_from_slice(&padded[..16]);
                Ok(pid)
            }
            SyncMessage::Error { code, .. } => Err(NetError::RemoteRejected(code)),
            _ => Err(NetError::TransportFailed),
        }
    }

    pub fn shutdown(self) {
        self.accept_task.abort();
        let ep = self.endpoint;
        self.runtime.block_on(async move {
            ep.close().await;
        });
    }
}

/// Result of a non-destructive [`sync_auto_pull`] cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoPullOutcome {
    UpToDate {
        head: Option<alpha_format::ObjectId>,
    },
    WorkingTreeUpdated {
        new_head: alpha_format::ObjectId,
        snapshots_applied: usize,
    },
    UpdateAvailable {
        behind_count: usize,
        remote_head: alpha_format::ObjectId,
    },
}

/// Pulls new encrypted ref-log entries, DAG objects, and `.alp1` chunks from all configured
/// P2P replicas into `repo`.
///
/// - If the working tree is clean (`!is_dirty`), invokes `materialize` to fast-forward files on disk.
/// - If the working tree is dirty (`is_dirty`), preserves uncommitted local edits and returns
///   [`AutoPullOutcome::UpdateAvailable`].
pub fn sync_auto_pull<F>(
    node: &AlphaP2pNode,
    repo: &mut LocalRepo,
    replicas: &[String],
    current_head: Option<alpha_format::ObjectId>,
    is_dirty: bool,
    mut materialize: F,
) -> Result<AutoPullOutcome, NetError>
where
    F: FnMut(
        &mut LocalRepo,
        Option<alpha_format::ObjectId>,
        alpha_format::ObjectId,
    ) -> Result<(), NetError>,
{
    let mut total_applied = node.absorb_authority_into_repo(repo)?;
    let p2p_targets: Vec<&String> = replicas
        .iter()
        .filter(|u| u.starts_with("alpha-id:") || u.starts_with("alpha-iroh-v1:"))
        .collect();
    let mut any_reachable = p2p_targets.is_empty();
    let mut last_err: Option<NetError> = None;

    for target in p2p_targets {
        match node.pull_repo_from_ticket(repo, target) {
            Ok(rep) => {
                any_reachable = true;
                total_applied += rep.applied_entries;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    if !any_reachable {
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), repo)?;
    let latest_head = sm
        .heads()
        .iter()
        .max_by_key(|(_, (seq, _))| *seq)
        .map(|(_, (_, oid))| *oid);

    if total_applied == 0 && latest_head == current_head {
        return Ok(AutoPullOutcome::UpToDate { head: current_head });
    }
    if let Some(new_head) = latest_head {
        if is_dirty {
            return Ok(AutoPullOutcome::UpdateAvailable {
                behind_count: total_applied.max(1),
                remote_head: new_head,
            });
        }
        materialize(repo, current_head, new_head)?;
        return Ok(AutoPullOutcome::WorkingTreeUpdated {
            new_head,
            snapshots_applied: total_applied.max(1),
        });
    }
    Ok(AutoPullOutcome::UpToDate { head: current_head })
}

/// Native-only `iroh` QUIC [`SyncTransport`] over `b"alpha/alp1/1"` bi-directional streams.
pub struct IrohSyncTransport {
    runtime: Arc<Runtime>,
    conn: Connection,
    local_id: [u8; 32],
    peer_id: [u8; 32],
    relay_urls: Vec<String>,
}

impl IrohSyncTransport {
    #[must_use]
    pub fn new(
        runtime: Arc<Runtime>,
        conn: Connection,
        local_id: [u8; 32],
        peer_id: [u8; 32],
        relay_urls: Vec<String>,
    ) -> Self {
        Self {
            runtime,
            conn,
            local_id,
            peer_id,
            relay_urls,
        }
    }

    fn exchange_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, NetError> {
        self.runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(8), async {
                let (mut send, mut recv) = self
                    .conn
                    .open_bi()
                    .await
                    .map_err(|_| NetError::TransportFailed)?;
                write_framed_stream(&mut send, frame).await?;
                read_framed_stream(&mut recv).await
            })
            .await
            .map_err(|_| NetError::TransportFailed)?
        })
    }
}

impl SyncTransport for IrohSyncTransport {
    fn send_to_authority(&mut self, frame: &[u8]) -> Result<Vec<u8>, NetError> {
        self.exchange_frame(frame)
    }

    fn send_to_storage(&mut self, node_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError> {
        if node_id != &self.peer_id {
            return Err(NetError::TransportFailed);
        }
        self.exchange_frame(frame)
    }

    fn storage_node_ids(&self) -> Vec<[u8; 32]> {
        vec![self.peer_id]
    }
}

impl Transport for IrohSyncTransport {
    fn alpn(&self) -> &[u8] {
        ALPHA_SYNC_ALPN
    }

    fn local_node_id(&self) -> [u8; 32] {
        self.local_id
    }

    fn relay_urls(&self) -> Vec<String> {
        self.relay_urls.clone()
    }

    fn send_frame(&mut self, peer_id: &[u8; 32], frame: &[u8]) -> Result<Vec<u8>, NetError> {
        if peer_id != &self.peer_id {
            return Err(NetError::TransportFailed);
        }
        self.exchange_frame(frame)
    }
}

/// Connects to `ticket` using an ephemeral `AlphaP2pNode` and pushes `branch_name` head.
pub fn sync_push_to_ticket(
    repo_path: &Path,
    passphrase: &[u8],
    branch_name: &str,
    ticket: &str,
) -> Result<PushReport, NetError> {
    let mut rng = OsRng;
    let repo =
        LocalRepo::open(repo_path, &mut rng, passphrase).map_err(|_| NetError::TransportFailed)?;
    let ek = repo
        .active_epoch_keys()
        .map_err(|_| NetError::TransportFailed)?;
    let meta =
        alpha_refs::resolve_ref_by_name(&repo, &ek.metadata_key, repo.project_id(), branch_name)?;
    let sm = RefLogStateMachine::replay_signed_store(*repo.project_id(), &repo)?;
    let snap_id = sm
        .head(&meta.ref_id)
        .map(|(_, oid)| oid)
        .ok_or(NetError::TransportFailed)?;
    let node = AlphaP2pNode::start_blocking(None, Some(repo_path.to_path_buf()))?;
    let res = node.push_repo_to_ticket(&repo, ticket, meta.ref_id, meta.ref_class, snap_id);
    node.shutdown();
    res
}

/// Connects to `ticket` using an ephemeral `AlphaP2pNode` and pulls encrypted DAG/refs into `repo_path`.
pub fn sync_pull_from_ticket(
    repo_path: &Path,
    passphrase: &[u8],
    ticket: &str,
) -> Result<PullReport, NetError> {
    let mut rng = OsRng;
    let mut repo =
        LocalRepo::open(repo_path, &mut rng, passphrase).map_err(|_| NetError::TransportFailed)?;
    let node = AlphaP2pNode::start_blocking(None, Some(repo_path.to_path_buf()))?;
    let res = node.pull_repo_from_ticket(&mut repo, ticket);
    node.shutdown();
    res
}

fn handle_redeem_invite(
    guard: &mut PeerServerState,
    remote_id: &[u8; 32],
    project_id: &[u8; 16],
    payload: &[u8],
    now_ms: u64,
) -> SyncMessage {
    let local_pid = guard
        .alpha_dir
        .as_deref()
        .and_then(|ad| LocalRepo::read_project_id(ad).ok());
    if local_pid != Some(*project_id) {
        return SyncMessage::Error {
            code: WireErrorCode::NotAuthorized,
            detail: "project_id mismatch".to_string(),
        };
    }
    let Ok(CborValue::Array(items)) = decode_canonical(payload) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "invalid invite payload".to_string(),
        };
    };
    let (
        Some(CborValue::Bytes(sec_b)),
        Some(CborValue::Bytes(ed_b)),
        Some(CborValue::Bytes(x_b)),
        Some(CborValue::Bytes(sig_b)),
    ) = (items.first(), items.get(1), items.get(2), items.get(3))
    else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "malformed invite fields".to_string(),
        };
    };
    let Ok(invite_secret) = <[u8; 32]>::try_from(sec_b.clone()) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "bad invite_secret".to_string(),
        };
    };
    let Ok(joiner_ed_pk) = <[u8; 32]>::try_from(ed_b.clone()) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "bad joiner ed25519 key".to_string(),
        };
    };
    let Ok(joiner_x_pk) = <[u8; 32]>::try_from(x_b.clone()) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "bad joiner x25519 key".to_string(),
        };
    };
    let Ok(bind_sig) = <[u8; 64]>::try_from(sig_b.clone()) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "bad bind signature".to_string(),
        };
    };

    if remote_id != &joiner_ed_pk {
        return SyncMessage::Error {
            code: WireErrorCode::NotAuthorized,
            detail: "connection node_id does not match joiner signing key".to_string(),
        };
    }

    let invite_hash = blake3_hash(&invite_secret);
    let aad = invite_aad(project_id, &invite_hash, &joiner_ed_pk, &joiner_x_pk);
    if ed25519_verify_domain_strict(
        SUITE_ID_V1,
        DOMAIN_JOIN_BIND,
        &joiner_ed_pk,
        &aad,
        &bind_sig,
    )
    .is_err()
    {
        return SyncMessage::Error {
            code: WireErrorCode::NotAuthorized,
            detail: "invalid joiner key-binding signature".to_string(),
        };
    }

    let Some(idx) = guard
        .invites
        .iter()
        .position(|r| r.invite_hash == invite_hash)
    else {
        return SyncMessage::Error {
            code: WireErrorCode::NotAuthorized,
            detail: "unknown invite".to_string(),
        };
    };
    let (include_history, expired, used, bound_ok) = {
        let rec = &guard.invites[idx];
        (
            rec.include_history,
            now_ms > rec.expires_at_ms,
            rec.used,
            rec.bound_joiner_node_id == joiner_ed_pk,
        )
    };
    if used || expired || !bound_ok {
        return SyncMessage::Error {
            code: WireErrorCode::NotAuthorized,
            detail: if used {
                "invite already used".to_string()
            } else if expired {
                "invite expired".to_string()
            } else {
                "invite bound to a different node_id".to_string()
            },
        };
    }

    if guard.invite_epochs.is_empty() {
        return SyncMessage::Error {
            code: WireErrorCode::NotFound,
            detail: "inviter has no unlocked epochs to share".to_string(),
        };
    }
    let mut ks = UnlockedKeyStore::new();
    for (&ep, sec) in &guard.invite_epochs {
        if ks.put_epoch_secret(ep, sec.duplicate()).is_err() {
            return SyncMessage::Error {
                code: WireErrorCode::BadRequest,
                detail: "failed to prepare epoch bundle".to_string(),
            };
        }
    }
    let Ok(sealed_epochs) = ks.seal_epochs_for_invite(
        &mut OsRng,
        &joiner_ed_pk,
        &joiner_x_pk,
        &aad,
        include_history,
    ) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "failed to seal epoch bundle".to_string(),
        };
    };

    // Atomically mark used and flush to disk BEFORE returning InviteAccepted.
    guard.invites[idx].used = true;
    guard.invites[idx].used_by = Some(joiner_ed_pk);
    if let Some(ref ad) = guard.alpha_dir {
        if save_invites(ad, &guard.invites).is_err() {
            guard.invites[idx].used = false;
            guard.invites[idx].used_by = None;
            return SyncMessage::Error {
                code: WireErrorCode::BadRequest,
                detail: "failed to persist invite state".to_string(),
            };
        }
    }
    guard.allowed_peers.insert(joiner_ed_pk);
    if let Some(ref ad) = guard.alpha_dir {
        let _ = save_allowlist(ad, &guard.allowed_peers);
    }

    let mut items = vec![
        CborValue::Bytes(sealed_epochs),
        CborValue::Bytes(guard.storage_node.node_id().to_vec()),
    ];
    if let Some(ref pol) = guard.policy {
        if let Ok(pb) = pol.to_cbor_bytes() {
            items.push(CborValue::Bytes(pb));
        }
    }
    let Ok(resp_payload) = encode_canonical(&CborValue::Array(items)) else {
        return SyncMessage::Error {
            code: WireErrorCode::BadRequest,
            detail: "failed to encode invite acceptance".to_string(),
        };
    };
    SyncMessage::InviteAccepted {
        project_id: *project_id,
        payload: resp_payload,
    }
}

#[allow(dead_code)]
fn _unused_ref_helpers(_r: PrincipalKeys, _ct: &[u8], _k: &[u8; 32], _p: &[u8; 16], _id: &RefId) {
    let _ = open_ref_meta;
}
