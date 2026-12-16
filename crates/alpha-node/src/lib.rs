//! `alpha-node`: Storage & relay node engine (`P2-3`, `ADR-0008`, `ADR-0004`).
//!
//! Privacy & safety invariants (`CLAUDE.md`, `ADR-0008`, `ADR-0021`, `ADR-0022`):
//! - `#![forbid(unsafe_code)]`.
//! - Storage nodes store only `ALP1` encrypted chunks keyed by blinded `chunk_id` and
//!   opaque MLS / signed ref-log ciphertexts; they never see plaintext, filenames, branch names,
//!   commit messages, or symmetric keys.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use alpha_chunker::{parse_header, ChunkError};
use alpha_crypto::{
    blake3_hash, compute_audit_answer, domains, ed25519_public_key, ed25519_sign_domain,
    ed25519_verify_domain_strict, Clock, CryptoError, SecretKey, SUITE_ID_V1,
};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, IntMap, NodeCert, RefLogEntry,
    SignedObject,
};
use alpha_mls::group::MlsDeliveryService;
use alpha_proto::{ProtoError, SyncEnvelope, SyncMessage, WireErrorCode, MAX_CHUNK_FRAME_LEN};
use alpha_refs::{InMemoryRefStore, RefLogStateMachine, RefStore, RefsError};
use alpha_store::DurabilityStatus;

/// `NodeCert.class_bits` bit for authority nodes (`format-v1.md` §6).
pub const NODE_CLASS_AUTHORITY: u8 = 1;
/// `NodeCert.class_bits` bit for storage nodes (`format-v1.md` §6).
pub const NODE_CLASS_STORAGE: u8 = 2;

/// Errors returned by `alpha-node` (`ALPHA-E-NODE-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    /// Requested `ALP1` chunk does not exist on this storage node.
    #[error("ALPHA-E-NODE-001: chunk not found on storage node")]
    ChunkNotFound,
    /// Node certificate is missing, expired, wrong class, or failed root verification.
    #[error("ALPHA-E-NODE-002: invalid or expired NodeCert")]
    InvalidNodeCert,
    /// Replica receipt failed strict Ed25519 verification or chunk ID binding.
    #[error("ALPHA-E-NODE-003: replica receipt signature or diversity verification failed")]
    InvalidReceipt,
    /// Verified distinct failure domains fell below `required_r_min` (`ADR-0008`).
    #[error(
        "ALPHA-E-NODE-004: insufficiently durable: {0} distinct failure domains < required {1}"
    )]
    InsufficientlyDurable(usize, usize),
    /// Local node storage I/O failure.
    #[error("ALPHA-E-NODE-005: storage I/O failure")]
    Io,
    /// `/alpha/sync/1` wire protocol framing error.
    #[error("ALPHA-E-NODE-006: {0}")]
    Proto(#[from] ProtoError),
    /// `ALP1` chunk header validation error.
    #[error("ALPHA-E-NODE-007: {0}")]
    Chunk(#[from] ChunkError),
    /// Canonical CBOR or object schema error.
    #[error("ALPHA-E-NODE-008: {0}")]
    Format(#[from] FormatError),
    /// Cryptographic primitive or signature error.
    #[error("ALPHA-E-NODE-009: {0}")]
    Crypto(#[from] CryptoError),
    /// Ref-log validation error.
    #[error("ALPHA-E-NODE-010: {0}")]
    Refs(#[from] RefsError),
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-NODE-099: not implemented")]
    NotImplemented,
}

impl NodeError {
    /// Numeric `NNN` part of `ALPHA-E-NODE-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::ChunkNotFound => 1,
            Self::InvalidNodeCert => 2,
            Self::InvalidReceipt => 3,
            Self::InsufficientlyDurable(_, _) => 4,
            Self::Io => 5,
            Self::Proto(_) => 6,
            Self::Chunk(_) => 7,
            Self::Format(_) => 8,
            Self::Crypto(_) => 9,
            Self::Refs(_) => 10,
            Self::NotImplemented => 99,
        }
    }

    /// Maps a [`NodeError`] cleanly to a `/alpha/sync/1` [`WireErrorCode`].
    #[must_use]
    pub const fn to_wire_error(&self) -> WireErrorCode {
        match self {
            Self::ChunkNotFound => WireErrorCode::NotFound,
            Self::InvalidNodeCert => WireErrorCode::RevokedCert,
            Self::InvalidReceipt | Self::Chunk(_) | Self::Format(_) | Self::Proto(_) => {
                WireErrorCode::BadRequest
            }
            Self::InsufficientlyDurable(_, _) => WireErrorCode::InsufficientlyDurable,
            Self::Refs(RefsError::StaleEpoch) => WireErrorCode::StaleEpoch,
            Self::Refs(RefsError::CasMismatch) => WireErrorCode::CasFailed,
            Self::Refs(_) => WireErrorCode::PolicyRejected,
            Self::Crypto(_) | Self::Io | Self::NotImplemented => WireErrorCode::Internal,
        }
    }
}

/// Signed durability proof returned by a storage node for `PutChunk` (`ADR-0008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaReceipt {
    pub chunk_id: [u8; 32],
    pub node_id: [u8; 32],
    pub received_at_ms: u64,
    pub signature: [u8; 64],
}

impl ReplicaReceipt {
    fn canonical_body_cbor(
        chunk_id: &[u8; 32],
        node_id: &[u8; 32],
        received_at_ms: u64,
    ) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::Bytes(chunk_id.to_vec())),
            (CborValue::Unsigned(1), CborValue::Bytes(node_id.to_vec())),
            (CborValue::Unsigned(2), CborValue::from(received_at_ms)),
        ])
    }

    /// Signs a [`ReplicaReceipt`] under `alpha/v1/sig/receipt` (`ADR-0008`).
    pub fn sign(
        node_signing_secret: &SecretKey,
        chunk_id: [u8; 32],
        received_at_ms: u64,
    ) -> Result<Self, NodeError> {
        let node_id = ed25519_public_key(node_signing_secret);
        let body = encode_canonical(&Self::canonical_body_cbor(
            &chunk_id,
            &node_id,
            received_at_ms,
        ))?;
        let signature = ed25519_sign_domain(
            SUITE_ID_V1,
            domains::SIG_RECEIPT,
            node_signing_secret,
            &body,
        )?;
        Ok(Self {
            chunk_id,
            node_id,
            received_at_ms,
            signature,
        })
    }

    /// Strictly verifies the Ed25519 signature under `alpha/v1/sig/receipt`.
    pub fn verify(&self) -> Result<(), NodeError> {
        let body = encode_canonical(&Self::canonical_body_cbor(
            &self.chunk_id,
            &self.node_id,
            self.received_at_ms,
        ))?;
        ed25519_verify_domain_strict(
            SUITE_ID_V1,
            domains::SIG_RECEIPT,
            &self.node_id,
            &body,
            &self.signature,
        )?;
        Ok(())
    }

    /// Encodes to canonical CBOR `{0: chunk_id, 1: node_id, 2: received_at_ms, 3: signature}`.
    pub fn encode(&self) -> Result<Vec<u8>, NodeError> {
        let cbor = CborValue::Map(vec![
            (
                CborValue::Unsigned(0),
                CborValue::Bytes(self.chunk_id.to_vec()),
            ),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(self.node_id.to_vec()),
            ),
            (CborValue::Unsigned(2), CborValue::from(self.received_at_ms)),
            (
                CborValue::Unsigned(3),
                CborValue::Bytes(self.signature.to_vec()),
            ),
        ]);
        Ok(encode_canonical(&cbor)?)
    }

    /// Decodes from canonical CBOR and verifies signature.
    pub fn decode(bytes: &[u8]) -> Result<Self, NodeError> {
        let val = decode_canonical(bytes)?;
        let mut map = IntMap::from_cbor(val, &[0, 1, 2, 3])?;
        let receipt = Self {
            chunk_id: map.req_bytes_fixed::<32>(0)?,
            node_id: map.req_bytes_fixed::<32>(1)?,
            received_at_ms: map.req_u64(2)?,
            signature: map.req_bytes_fixed::<64>(3)?,
        };
        receipt.verify()?;
        Ok(receipt)
    }
}

/// Verifies `receipts` against valid `NodeCert`s signed by `authority_root_pk`, enforces
/// distinct nodes & `required_r_min` failure-domain diversity, and returns `replica_receipts_digest`.
pub fn verify_receipts_and_diversity(
    receipts: &[ReplicaReceipt],
    expected_chunk_id: &[u8; 32],
    required_r_min: usize,
    certs: &BTreeMap<[u8; 32], SignedObject<NodeCert>>,
    authority_root_pk: &[u8; 32],
    now_ms: u64,
) -> Result<[u8; 32], NodeError> {
    let mut seen_nodes = BTreeSet::new();
    let mut failure_domains = BTreeSet::new();
    let mut encoded_receipts: Vec<Vec<u8>> = Vec::with_capacity(receipts.len());

    for receipt in receipts {
        if receipt.chunk_id != *expected_chunk_id {
            return Err(NodeError::InvalidReceipt);
        }
        receipt.verify()?;

        let cert = certs
            .get(&receipt.node_id)
            .ok_or(NodeError::InvalidNodeCert)?;
        cert.verify()?;
        if cert.signer_public_key != *authority_root_pk {
            return Err(NodeError::InvalidNodeCert);
        }
        if cert.body.node_id != receipt.node_id
            || (cert.body.class_bits & NODE_CLASS_STORAGE) == 0
            || now_ms < cert.body.not_before
            || now_ms > cert.body.not_after
        {
            return Err(NodeError::InvalidNodeCert);
        }
        if seen_nodes.insert(receipt.node_id) {
            failure_domains.insert(cert.body.failure_domain.clone());
            encoded_receipts.push(receipt.encode()?);
        }
    }

    if failure_domains.len() < required_r_min {
        return Err(NodeError::InsufficientlyDurable(
            failure_domains.len(),
            required_r_min,
        ));
    }

    encoded_receipts.sort();
    let digest_cbor = encode_canonical(&CborValue::Array(
        encoded_receipts.into_iter().map(CborValue::Bytes).collect(),
    ))?;
    Ok(blake3_hash(&digest_cbor))
}

/// Evaluates [`DurabilityStatus`] for a chunk given `verified_replicas` (`ADR-0004`).
#[must_use]
pub const fn evaluate_chunk_durability(
    r_min: u8,
    accept_single_copy: bool,
    verified_replicas: u8,
) -> DurabilityStatus {
    DurabilityStatus {
        r_min,
        eligible_durable_replicas: verified_replicas,
        single_copy_risk_accepted: accept_single_copy,
        previously_met_r_min: verified_replicas >= r_min,
    }
}

/// Abstract storage backend for `ALP1` blinded chunks on a storage node.
pub trait NodeChunkStorage {
    /// Validates and persists an `ALP1` chunk under its 32-byte blinded `chunk_id`.
    fn put_alp1_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), NodeError>;
    /// Retrieves an `ALP1` chunk by `chunk_id`.
    fn get_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, NodeError>;
    /// Checks presence of `chunk_id`.
    fn has_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, NodeError>;
}

/// Pure in-memory [`NodeChunkStorage`] backend.
#[derive(Default)]
pub struct InMemoryNodeStorage {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
}

impl InMemoryNodeStorage {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl NodeChunkStorage for InMemoryNodeStorage {
    fn put_alp1_chunk(&mut self, chunk_id: [u8; 32], stored: &[u8]) -> Result<(), NodeError> {
        if stored.len() > MAX_CHUNK_FRAME_LEN {
            return Err(NodeError::Proto(ProtoError::FrameTooLarge));
        }
        let _ = parse_header(stored)?;
        self.chunks.insert(chunk_id, stored.to_vec());
        Ok(())
    }

    fn get_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<Vec<u8>, NodeError> {
        self.chunks
            .get(chunk_id)
            .cloned()
            .ok_or(NodeError::ChunkNotFound)
    }

    fn has_alp1_chunk(&self, chunk_id: &[u8; 32]) -> Result<bool, NodeError> {
        Ok(self.chunks.contains_key(chunk_id))
    }
}

/// Storage & relay node servicing `/alpha/sync/1` frames (`P2-3`).
pub struct StorageNode<S: NodeChunkStorage, C: Clock> {
    storage: S,
    clock: C,
    secret: SecretKey,
    node_id: [u8; 32],
    mls_ds: MlsDeliveryService,
    trusted_authors: BTreeSet<[u8; 32]>,
    reflogs: BTreeMap<[u8; 16], (RefLogStateMachine, InMemoryRefStore)>,
}

impl<S: NodeChunkStorage, C: Clock> StorageNode<S, C> {
    /// Creates a new [`StorageNode`] from its chunk backend, clock, and Ed25519 node secret.
    #[must_use]
    pub fn new(storage: S, clock: C, node_signing_secret: SecretKey) -> Self {
        let node_id = ed25519_public_key(&node_signing_secret);
        Self {
            storage,
            clock,
            secret: node_signing_secret,
            node_id,
            mls_ds: MlsDeliveryService::new(),
            trusted_authors: BTreeSet::new(),
            reflogs: BTreeMap::new(),
        }
    }

    /// 32-byte Ed25519 `node_id`.
    #[must_use]
    pub const fn node_id(&self) -> &[u8; 32] {
        &self.node_id
    }

    /// Configures authorized author public keys for `ProposeRefUpdate` relay validation.
    pub fn set_trusted_authors(&mut self, authors: Vec<[u8; 32]>) {
        self.trusted_authors = authors.into_iter().collect();
    }

    /// Borrows the underlying chunk storage backend.
    #[must_use]
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Decodes a raw `/alpha/sync/1` length-prefixed frame, dispatches it, and returns an encoded response frame.
    /// Malformed or oversized frames return a scrubbed `WireErrorCode::BadRequest` frame.
    pub fn handle_frame(&mut self, frame: &[u8]) -> Vec<u8> {
        let resp = match SyncEnvelope::decode_frame(frame) {
            Ok(env) => self.handle_envelope(env),
            Err(err) => SyncEnvelope::new(
                0,
                SyncMessage::Error {
                    code: match err {
                        ProtoError::FrameTooLarge
                        | ProtoError::TruncatedFrame
                        | ProtoError::Format(_)
                        | ProtoError::InvalidPayload
                        | ProtoError::ReservedFlagsSet(_)
                        | ProtoError::UnknownMessageType(_)
                        | ProtoError::UnknownWireErrorCode(_)
                        | ProtoError::CommitLimitExceeded(_) => WireErrorCode::BadRequest,
                        ProtoError::Crypto(_) | ProtoError::NotImplemented => {
                            WireErrorCode::Internal
                        }
                    },
                    detail: String::from("invalid sync frame"),
                },
            ),
        };
        resp.encode_frame().unwrap_or_else(|_| {
            SyncEnvelope::new(
                0,
                SyncMessage::Error {
                    code: WireErrorCode::Internal,
                    detail: String::from("encode error"),
                },
            )
            .encode_frame()
            .unwrap_or_default()
        })
    }

    /// Processes a decoded [`SyncEnvelope`] and returns the response [`SyncEnvelope`].
    pub fn handle_envelope(&mut self, env: SyncEnvelope) -> SyncEnvelope {
        let req_id = env.request_id;
        let reply = match env.message {
            SyncMessage::Hello {
                protocol_major,
                protocol_minor: _,
                node_id: _,
            } => {
                if protocol_major != 1 {
                    SyncMessage::Error {
                        code: WireErrorCode::UnsupportedVersion,
                        detail: String::from("unsupported protocol major version"),
                    }
                } else {
                    SyncMessage::Hello {
                        protocol_major: 1,
                        protocol_minor: 0,
                        node_id: self.node_id,
                    }
                }
            }
            SyncMessage::PutChunk { chunk_id, stored } => {
                match self.storage.put_alp1_chunk(chunk_id, &stored) {
                    Ok(()) => {
                        match ReplicaReceipt::sign(&self.secret, chunk_id, self.clock.now_ms())
                            .and_then(|r| r.encode())
                        {
                            Ok(receipt_bytes) => SyncMessage::PutAck {
                                chunk_id,
                                receipt_bytes: Some(receipt_bytes),
                            },
                            Err(e) => SyncMessage::Error {
                                code: e.to_wire_error(),
                                detail: String::from("receipt signing failed"),
                            },
                        }
                    }
                    Err(e) => SyncMessage::Error {
                        code: e.to_wire_error(),
                        detail: String::from("invalid chunk"),
                    },
                }
            }
            SyncMessage::HaveChunks { chunk_ids } => {
                let mut present = Vec::new();
                for cid in chunk_ids {
                    if self.storage.has_alp1_chunk(&cid).unwrap_or(false) {
                        present.push(cid);
                    }
                }
                SyncMessage::HaveChunks { chunk_ids: present }
            }
            SyncMessage::GetChunks { chunk_ids } => {
                if chunk_ids.len() != 1 {
                    SyncMessage::Error {
                        code: WireErrorCode::BadRequest,
                        detail: String::from("GetChunks expects 1 chunk_id per Chunk frame"),
                    }
                } else {
                    let cid = chunk_ids[0];
                    match self.storage.get_alp1_chunk(&cid) {
                        Ok(stored) => SyncMessage::Chunk {
                            chunk_id: cid,
                            stored,
                        },
                        Err(e) => SyncMessage::Error {
                            code: e.to_wire_error(),
                            detail: String::from("chunk not found"),
                        },
                    }
                }
            }
            SyncMessage::Challenge { chunk_id, nonce } => {
                match self.storage.get_alp1_chunk(&chunk_id) {
                    Ok(stored) => SyncMessage::ChallengeResponse {
                        chunk_id,
                        answer: compute_audit_answer(&nonce, &stored),
                    },
                    Err(e) => SyncMessage::Error {
                        code: e.to_wire_error(),
                        detail: String::from("chunk not found"),
                    },
                }
            }
            SyncMessage::PublishKeyPackages {
                project_id,
                device_pubkey,
                packages,
            } => {
                self.mls_ds
                    .publish_key_packages(project_id, device_pubkey, packages);
                SyncMessage::KeyPackageAnswer { key_package: None }
            }
            SyncMessage::GetKeyPackage {
                project_id,
                target_device,
            } => match self.mls_ds.take_key_package(&project_id, &target_device) {
                Ok(kp) => SyncMessage::KeyPackageAnswer {
                    key_package: Some(kp),
                },
                Err(_) => SyncMessage::KeyPackageAnswer { key_package: None },
            },
            SyncMessage::SubmitProposal {
                project_id,
                epoch,
                proposal_bytes,
            } => match self
                .mls_ds
                .submit_proposal(project_id, epoch, proposal_bytes)
            {
                Ok(()) => SyncMessage::CommitResult {
                    accepted: true,
                    new_epoch: self.mls_ds.current_epoch(&project_id),
                    error_code: None,
                },
                Err(_) => SyncMessage::CommitResult {
                    accepted: false,
                    new_epoch: self.mls_ds.current_epoch(&project_id),
                    error_code: Some(WireErrorCode::StaleEpoch),
                },
            },
            SyncMessage::SubmitCommit {
                project_id,
                source_epoch,
                commit_bytes,
                welcome_bytes,
            } => {
                let welcomes = welcome_bytes
                    .map(|w| vec![(self.node_id, w)])
                    .unwrap_or_default();
                let outcome =
                    self.mls_ds
                        .submit_commit(project_id, source_epoch, commit_bytes, welcomes);
                SyncMessage::CommitResult {
                    accepted: outcome.accepted,
                    new_epoch: outcome.new_epoch,
                    error_code: outcome.error_code,
                }
            }
            SyncMessage::GetCommits {
                project_id,
                since_epoch,
                limit,
            } => match self.mls_ds.get_commits(&project_id, since_epoch, limit) {
                Ok(commits) => SyncMessage::Commits { commits },
                Err(_) => SyncMessage::Error {
                    code: WireErrorCode::BadRequest,
                    detail: String::from("invalid GetCommits"),
                },
            },
            SyncMessage::GetWelcome {
                project_id,
                target_device,
            } => SyncMessage::Welcome {
                welcome_bytes: self.mls_ds.take_welcome(&project_id, &target_device),
            },
            SyncMessage::ProposeRefUpdate { entry_bytes } => self.handle_propose_ref(&entry_bytes),
            SyncMessage::GetRefLog {
                project_id,
                since_seq,
            } => {
                let entries = self
                    .reflogs
                    .get(&project_id)
                    .and_then(|(_, store)| store.list_reflog_bytes().ok())
                    .map(|all| {
                        all.into_iter()
                            .skip(usize::try_from(since_seq).unwrap_or(0))
                            .collect()
                    })
                    .unwrap_or_default();
                SyncMessage::RefLogEntries { entries }
            }
            _ => SyncMessage::Error {
                code: WireErrorCode::BadRequest,
                detail: String::from("unsupported message for storage node"),
            },
        };
        SyncEnvelope::new(req_id, reply)
    }

    fn handle_propose_ref(&mut self, entry_bytes: &[u8]) -> SyncMessage {
        let Ok(signed) = SignedObject::<RefLogEntry>::decode_and_verify(entry_bytes) else {
            return SyncMessage::RefUpdateResult {
                accepted: false,
                seq: 0,
                sequenced_bytes: None,
                error_code: Some(WireErrorCode::BadRequest),
            };
        };
        if !self.trusted_authors.is_empty()
            && !self.trusted_authors.contains(&signed.signer_public_key)
        {
            return SyncMessage::RefUpdateResult {
                accepted: false,
                seq: 0,
                sequenced_bytes: None,
                error_code: Some(WireErrorCode::NotAuthorized),
            };
        }
        let pid = signed.body.project_id;
        let (sm, store) = self
            .reflogs
            .entry(pid)
            .or_insert_with(|| (RefLogStateMachine::new(pid), InMemoryRefStore::new()));
        let now_ms = self.clock.now_ms();
        match sm.apply_signed_entry(&signed, now_ms) {
            Ok(()) => {
                let _ = store.append_reflog_bytes(signed.body.seq, entry_bytes);
                SyncMessage::RefUpdateResult {
                    accepted: true,
                    seq: signed.body.seq,
                    sequenced_bytes: Some(entry_bytes.to_vec()),
                    error_code: None,
                }
            }
            Err(err) => SyncMessage::RefUpdateResult {
                accepted: false,
                seq: sm.last_seq(),
                sequenced_bytes: None,
                error_code: Some(NodeError::Refs(err).to_wire_error()),
            },
        }
    }
}
