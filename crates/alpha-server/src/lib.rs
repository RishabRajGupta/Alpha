#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_authority::AuthorityGroup;
use alpha_collab::{CollabError, EncryptedInboxMessage, GuestGrantTracker};
use alpha_crypto::{blake3_hash, ed25519_public_key, Clock, SecretKey, SUITE_ID_V1};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, GuestGrant, NodeCert, SignedObject,
};
use alpha_node::{NodeChunkStorage, NodeError, StorageNode, NODE_CLASS_STORAGE};
use alpha_proto::{SyncEnvelope, SyncMessage, WireErrorCode};
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

#[derive(Debug)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub failure_domain: String,
    pub node_secret: SecretKey,
    pub auth_secret: SecretKey,
    pub trusted_authors: Vec<[u8; 32]>,
}

impl ServerConfig {
    #[must_use]
    pub fn from_data_dir(bind_addr: SocketAddr, data_dir: PathBuf, failure_domain: String) -> Self {
        let node_seed =
            blake3_hash(format!("alpha-server-node::{}", data_dir.display()).as_bytes());
        let auth_seed =
            blake3_hash(format!("alpha-server-auth::{}", data_dir.display()).as_bytes());
        Self {
            bind_addr,
            data_dir,
            failure_domain,
            node_secret: SecretKey::from_bytes(node_seed),
            auth_secret: SecretKey::from_bytes(auth_seed),
            trusted_authors: Vec::new(),
        }
    }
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

struct DiskChunkStorage {
    chunks_dir: PathBuf,
}

impl DiskChunkStorage {
    fn new(data_dir: &Path) -> Result<Self, String> {
        let chunks_dir = data_dir.join("chunks");
        fs::create_dir_all(&chunks_dir).map_err(|e| e.to_string())?;
        Ok(Self { chunks_dir })
    }
}

impl NodeChunkStorage for DiskChunkStorage {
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

struct ShareRecord {
    grant: SignedObject<GuestGrant>,
    payload: Vec<u8>,
}

struct RelayState {
    data_dir: PathBuf,
    failure_domain: String,
    node_id: [u8; 32],
    auth_pk: [u8; 32],
    node_cert_cbor: Vec<u8>,
    storage_node: StorageNode<DiskChunkStorage, WallClock>,
    authority: AuthorityGroup<WallClock>,
    inboxes: BTreeMap<String, Vec<String>>,
    shares: BTreeMap<String, ShareRecord>,
    grant_tracker: GuestGrantTracker,
}

#[derive(Serialize, Deserialize)]
pub struct HealthResponse {
    pub node_id: String,
    pub auth_pk: String,
    pub failure_domain: String,
    pub protocol: String,
    pub version: u8,
    pub node_cert_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct RegisterShareRequest {
    pub grant_hex: String,
    pub payload_hex: String,
}

#[derive(Serialize, Deserialize)]
pub struct RegisterShareResponse {
    pub token: String,
    pub share_path: String,
}

#[derive(Serialize, Deserialize)]
pub struct InboxPostResponse {
    pub stored: bool,
    pub count: usize,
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

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err("odd-length hex string".to_string());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for i in (0..trimmed.len()).step_by(2) {
        let byte =
            u8::from_str_radix(&trimmed[i..i + 2], 16).map_err(|_| "invalid hex".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn build_state(cfg: &ServerConfig) -> Result<Arc<Mutex<RelayState>>, String> {
    fs::create_dir_all(&cfg.data_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(cfg.data_dir.join("inbox")).map_err(|e| e.to_string())?;
    fs::create_dir_all(cfg.data_dir.join("shares")).map_err(|e| e.to_string())?;

    let node_pk = ed25519_public_key(&cfg.node_secret);
    let auth_pk = ed25519_public_key(&cfg.auth_secret);
    let now_ms = WallClock.now_ms();
    let mut authority =
        AuthorityGroup::new(WallClock, auth_pk, vec![cfg.auth_secret.duplicate()], 1)
            .map_err(|e| e.to_string())?;
    authority.set_trusted_authors(cfg.trusted_authors.clone());

    let cert = SignedObject::sign(
        SUITE_ID_V1,
        &cfg.auth_secret,
        NodeCert {
            node_id: node_pk,
            class_bits: NODE_CLASS_STORAGE,
            operator_identity: blake3_hash(cfg.failure_domain.as_bytes()),
            failure_domain: cfg.failure_domain.clone(),
            not_before: now_ms.saturating_sub(600_000),
            not_after: now_ms.saturating_add(31_536_000_000),
            capabilities: vec!["storage".into(), "relay".into()],
            network_id: [0xA1u8; 16],
        },
    )
    .map_err(|e| e.to_string())?;
    authority
        .register_node_cert(cert.clone())
        .map_err(|e| e.to_string())?;
    let node_cert_cbor = encode_canonical(&cert.to_cbor()).map_err(|e| e.to_string())?;

    // Replay persisted reflog entries if present
    let reflog_path = cfg.data_dir.join("authority_entries.cbor");
    if reflog_path.exists() {
        let bytes = fs::read(&reflog_path).map_err(|e| e.to_string())?;
        if let Ok(CborValue::Array(items)) = decode_canonical(&bytes) {
            for item in items {
                if let CborValue::Bytes(eb) = item {
                    let _ = authority.propose_ref_update(&eb);
                }
            }
        }
    }

    let storage = DiskChunkStorage::new(&cfg.data_dir)?;
    let storage_node = StorageNode::new(storage, WallClock, cfg.node_secret.duplicate());

    Ok(Arc::new(Mutex::new(RelayState {
        data_dir: cfg.data_dir.clone(),
        failure_domain: cfg.failure_domain.clone(),
        node_id: node_pk,
        auth_pk,
        node_cert_cbor,
        storage_node,
        authority,
        inboxes: BTreeMap::new(),
        shares: BTreeMap::new(),
        grant_tracker: GuestGrantTracker::new(),
    })))
}

fn persist_authority_entry(data_dir: &Path, entry_bytes: &[u8]) {
    let path = data_dir.join("authority_entries.cbor");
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

async fn health_handler(State(state): State<Arc<Mutex<RelayState>>>) -> impl IntoResponse {
    let Ok(s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "mutex poisoned").into_response();
    };
    Json(HealthResponse {
        node_id: hex_encode(&s.node_id),
        auth_pk: hex_encode(&s.auth_pk),
        failure_domain: s.failure_domain.clone(),
        protocol: "ALP1".to_string(),
        version: 1,
        node_cert_hex: hex_encode(&s.node_cert_cbor),
    })
    .into_response()
}

async fn sync_handler(
    State(state): State<Arc<Mutex<RelayState>>>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(env) = SyncEnvelope::decode_frame(&body) else {
        let err = SyncEnvelope::new(
            0,
            SyncMessage::Error {
                code: WireErrorCode::BadRequest,
                detail: "invalid sync frame".to_string(),
            },
        );
        return (
            StatusCode::BAD_REQUEST,
            err.encode_frame().unwrap_or_default(),
        )
            .into_response();
    };

    let Ok(mut s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response();
    };

    let resp_bytes = match &env.message {
        SyncMessage::ProposeRefUpdate { entry_bytes, .. } => {
            let reply = s.authority.handle_frame(&body);
            if let Ok(decoded) = SyncEnvelope::decode_frame(&reply) {
                if matches!(
                    decoded.message,
                    SyncMessage::RefUpdateResult { accepted: true, .. }
                ) {
                    persist_authority_entry(&s.data_dir, entry_bytes);
                }
            }
            reply
        }
        SyncMessage::Hello { .. }
        | SyncMessage::PutChunk { .. }
        | SyncMessage::GetChunks { .. }
        | SyncMessage::HaveChunks { .. }
        | SyncMessage::Challenge { .. } => s.storage_node.handle_frame(&body),
        _ => s.authority.handle_frame(&body),
    };

    (StatusCode::OK, resp_bytes).into_response()
}

async fn post_inbox_handler(
    State(state): State<Arc<Mutex<RelayState>>>,
    AxumPath(repo_id): AxumPath<String>,
    body: Bytes,
) -> impl IntoResponse {
    if EncryptedInboxMessage::from_cbor_bytes(&body).is_err() {
        return (StatusCode::BAD_REQUEST, "invalid encrypted inbox CBOR").into_response();
    }
    let Ok(mut s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "mutex poisoned").into_response();
    };
    let hex_blob = hex_encode(&body);
    let list = s.inboxes.entry(repo_id.clone()).or_default();
    list.push(hex_blob);
    let count = list.len();
    let inbox_dir = s.data_dir.join("inbox").join(&repo_id);
    let _ = fs::create_dir_all(&inbox_dir);
    let _ = fs::write(inbox_dir.join(format!("msg-{count}.cbor")), &body);
    (
        StatusCode::CREATED,
        Json(InboxPostResponse {
            stored: true,
            count,
        }),
    )
        .into_response()
}

async fn get_inbox_handler(
    State(state): State<Arc<Mutex<RelayState>>>,
    AxumPath(repo_id): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "mutex poisoned").into_response();
    };
    let items = s.inboxes.get(&repo_id).cloned().unwrap_or_default();
    (StatusCode::OK, Json(items)).into_response()
}

async fn register_share_handler(
    State(state): State<Arc<Mutex<RelayState>>>,
    Json(req): Json<RegisterShareRequest>,
) -> impl IntoResponse {
    let Ok(grant_bytes) = hex_decode(&req.grant_hex) else {
        return (StatusCode::BAD_REQUEST, "invalid grant hex").into_response();
    };
    let Ok(payload) = hex_decode(&req.payload_hex) else {
        return (StatusCode::BAD_REQUEST, "invalid payload hex").into_response();
    };
    let Ok(grant) = SignedObject::<GuestGrant>::decode_and_verify(&grant_bytes) else {
        return (StatusCode::BAD_REQUEST, "invalid guest grant signature").into_response();
    };
    let token = hex_encode(&blake3_hash(&grant.signature));
    let Ok(mut s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "mutex poisoned").into_response();
    };
    s.shares
        .insert(token.clone(), ShareRecord { grant, payload });
    (
        StatusCode::CREATED,
        Json(RegisterShareResponse {
            share_path: format!("/v1/share/{token}"),
            token,
        }),
    )
        .into_response()
}

async fn get_share_handler(
    State(state): State<Arc<Mutex<RelayState>>>,
    AxumPath(token): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(mut s) = state.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new()).into_response();
    };
    let Some(rec) = s.shares.get(&token) else {
        return (StatusCode::NOT_FOUND, b"share not found".to_vec()).into_response();
    };
    let grant = rec.grant.clone();
    let payload = rec.payload.clone();
    let guest_pk = grant.body.guest_identity;
    let now_ms = WallClock.now_ms();
    match s.grant_tracker.consume_download(&grant, &guest_pk, now_ms) {
        Ok(_) => (StatusCode::OK, payload).into_response(),
        Err(CollabError::GrantExpired) => (
            StatusCode::GONE,
            b"ALPHA-E-COLLAB-003: guest grant expired".to_vec(),
        )
            .into_response(),
        Err(CollabError::DownloadQuotaExceeded) => (
            StatusCode::TOO_MANY_REQUESTS,
            b"ALPHA-E-COLLAB-004: download quota exceeded".to_vec(),
        )
            .into_response(),
        Err(_) => (
            StatusCode::FORBIDDEN,
            b"ALPHA-E-COLLAB-005: forbidden".to_vec(),
        )
            .into_response(),
    }
}

fn build_router(state: Arc<Mutex<RelayState>>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/v1/sync", post(sync_handler))
        .route(
            "/v1/inbox/{repo_id}",
            post(post_inbox_handler).get(get_inbox_handler),
        )
        .route("/v1/share", post(register_share_handler))
        .route("/v1/share/{token}", get(get_share_handler))
        .with_state(state)
}

pub async fn spawn_server(
    cfg: ServerConfig,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let state = build_state(&cfg)?;
    let router = build_router(state);
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|e| e.to_string())?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((local_addr, handle))
}
