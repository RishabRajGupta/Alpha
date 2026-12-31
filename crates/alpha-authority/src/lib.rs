//! `alpha-authority`: Authority group Raft sequencing, `SequencedRefLogEntry` quorum,
//! `NodeCert` registry/revocation, soft-state chunk directory, and MLS Delivery Service
//! (`P2-4`, `ADR-0005`, `ADR-0021`).
//!
//! Core-compatible: `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use alpha_crypto::{ed25519_public_key, Clock, CryptoError, SecretKey};
use alpha_format::{
    decode_canonical, encode_canonical, CborValue, FormatError, NodeCert, RaftLogPos, RefLogEntry,
    SeqSig, SequencedRefLogEntry, SignedObject,
};
use alpha_mls::group::{MlsDeliveryService, MlsError};
use alpha_proto::{ProtoError, SyncEnvelope, SyncMessage, WireErrorCode};
use alpha_refs::{InMemoryRefStore, RefLogStateMachine, RefStore, RefsError};

/// `NodeCert.class_bits` bit for authority nodes (`format-v1.md` §6).
pub const NODE_CLASS_AUTHORITY: u8 = 1;
/// `NodeCert.class_bits` bit for storage nodes (`format-v1.md` §6).
pub const NODE_CLASS_STORAGE: u8 = 2;

/// Errors returned by `alpha-authority` (`ALPHA-E-GOV-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    #[error("ALPHA-E-GOV-001: unauthorized author or node")]
    NotAuthorized,
    #[error("ALPHA-E-GOV-002: NodeCert expired, invalid, or revoked")]
    RevokedCert,
    #[error("ALPHA-E-GOV-003: insufficient authority quorum")]
    InsufficientQuorum,
    #[error("ALPHA-E-GOV-004: stale MLS epoch")]
    StaleEpoch,
    #[error("ALPHA-E-GOV-005: atomic ref compare-and-swap failed")]
    CasFailed,
    #[error("ALPHA-E-GOV-006: non-monotonic or replayed ref-log sequence")]
    InvalidSequence,
    #[error("ALPHA-E-GOV-007: prev_hash chain fork detected")]
    PrevHashMismatch,
    #[error("ALPHA-E-GOV-008: entry timestamp exceeds 5-minute clock skew window")]
    TimestampSkew,
    #[error("ALPHA-E-GOV-009: malformed authority request")]
    BadRequest,
    #[error("ALPHA-E-GOV-010: {0}")]
    Refs(#[from] RefsError),
    #[error("ALPHA-E-GOV-011: {0}")]
    Format(#[from] FormatError),
    #[error("ALPHA-E-GOV-012: {0}")]
    Crypto(#[from] CryptoError),
    #[error("ALPHA-E-GOV-013: {0}")]
    Proto(#[from] ProtoError),
    #[error("ALPHA-E-GOV-014: {0}")]
    Mls(#[from] MlsError),
    #[error("ALPHA-E-GOV-099: not implemented")]
    NotImplemented,
}

impl AuthorityError {
    /// Numeric `NNN` part of `ALPHA-E-GOV-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::NotAuthorized => 1,
            Self::RevokedCert => 2,
            Self::InsufficientQuorum => 3,
            Self::StaleEpoch => 4,
            Self::CasFailed => 5,
            Self::InvalidSequence => 6,
            Self::PrevHashMismatch => 7,
            Self::TimestampSkew => 8,
            Self::BadRequest => 9,
            Self::Refs(_) => 10,
            Self::Format(_) => 11,
            Self::Crypto(_) => 12,
            Self::Proto(_) => 13,
            Self::Mls(_) => 14,
            Self::NotImplemented => 99,
        }
    }

    /// Maps an [`AuthorityError`] cleanly to a `/alpha/sync/1` [`WireErrorCode`].
    #[must_use]
    pub const fn to_wire_error(&self) -> WireErrorCode {
        match self {
            Self::NotAuthorized => WireErrorCode::NotAuthorized,
            Self::RevokedCert => WireErrorCode::RevokedCert,
            Self::InsufficientQuorum => WireErrorCode::PolicyRejected,
            Self::StaleEpoch => WireErrorCode::StaleEpoch,
            Self::CasFailed | Self::InvalidSequence => WireErrorCode::CasFailed,
            Self::PrevHashMismatch | Self::TimestampSkew | Self::BadRequest => {
                WireErrorCode::BadRequest
            }
            Self::Refs(RefsError::StaleEpoch) => WireErrorCode::StaleEpoch,
            Self::Refs(RefsError::CasMismatch | RefsError::InvalidSequence) => {
                WireErrorCode::CasFailed
            }
            Self::Refs(_) => WireErrorCode::BadRequest,
            Self::Format(_) | Self::Proto(_) => WireErrorCode::BadRequest,
            Self::Mls(MlsError::StaleEpoch { .. }) => WireErrorCode::StaleEpoch,
            Self::Mls(MlsError::BadCredential) => WireErrorCode::BadCredential,
            Self::Mls(_) | Self::Crypto(_) | Self::NotImplemented => WireErrorCode::Internal,
        }
    }
}

struct ProjectAuthorityState {
    sm: RefLogStateMachine,
    store: InMemoryRefStore,
    policy_version: u32,
    r_min: u8,
    holding_digests: BTreeMap<[u8; 32], [u8; 32]>,
    // Soft-state chunk directory (ADR-0005); never persisted in Raft snapshots.
    directory: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
}

impl ProjectAuthorityState {
    fn new(project_id: [u8; 16]) -> Self {
        Self {
            sm: RefLogStateMachine::new(project_id),
            store: InMemoryRefStore::new(),
            policy_version: 1,
            r_min: 1,
            holding_digests: BTreeMap::new(),
            directory: BTreeMap::new(),
        }
    }
}

/// Independent per-node authority signer (`F2-2`): each node holds ONLY its own signing key.
pub trait AuthoritySigner {
    fn node_id(&self) -> [u8; 32];
    fn sign_reflog_seq(
        &self,
        entry: &SignedObject<RefLogEntry>,
        raft_pos: Option<RaftLogPos>,
    ) -> Result<SeqSig, AuthorityError>;
}

/// Local [`AuthoritySigner`] holding a single node's Ed25519 [`SecretKey`].
pub struct LocalAuthoritySigner {
    secret: SecretKey,
    public: [u8; 32],
}

impl LocalAuthoritySigner {
    #[must_use]
    pub fn new(secret: SecretKey) -> Self {
        let public = ed25519_public_key(&secret);
        Self { secret, public }
    }
}

impl AuthoritySigner for LocalAuthoritySigner {
    fn node_id(&self) -> [u8; 32] {
        self.public
    }

    fn sign_reflog_seq(
        &self,
        entry: &SignedObject<RefLogEntry>,
        raft_pos: Option<RaftLogPos>,
    ) -> Result<SeqSig, AuthorityError> {
        let mut tmp = SequencedRefLogEntry::new(entry.clone(), raft_pos);
        tmp.add_authority_sig(&self.secret)?;
        tmp.seq_sigs
            .into_iter()
            .next()
            .ok_or(AuthorityError::BadRequest)
    }
}

/// Deterministic Raft-replicated authority commands (`F2-1`, v1.1 E5).
/// Chunk directory remains soft state outside Raft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityCommand {
    UpdateRoster {
        signer_pks: Vec<[u8; 32]>,
        quorum_threshold: usize,
    },
    RegisterNodeCert {
        cert_bytes: Vec<u8>,
    },
    RevokeNode {
        node_id: [u8; 32],
    },
    SetPolicyVersion {
        project_id: [u8; 16],
        policy_version: u32,
    },
    ApplySequencedRefLog {
        sequenced_bytes: Vec<u8>,
    },
    SetReplicationTarget {
        project_id: [u8; 16],
        r_min: u8,
    },
    RecordHoldingDigest {
        project_id: [u8; 16],
        node_id: [u8; 32],
        digest: [u8; 32],
    },
    SetTrustedAuthors {
        authors: Vec<[u8; 32]>,
    },
    MlsSubmitCommit {
        project_id: [u8; 16],
        source_epoch: u64,
        commit_bytes: Vec<u8>,
        welcomes: Vec<([u8; 32], Vec<u8>)>,
    },
}

impl AuthorityCommand {
    pub fn encode_canonical_bytes(&self) -> Result<Vec<u8>, AuthorityError> {
        let val = match self {
            Self::UpdateRoster {
                signer_pks,
                quorum_threshold,
            } => CborValue::Array(vec![
                CborValue::Unsigned(0),
                CborValue::Array(
                    signer_pks
                        .iter()
                        .map(|pk| CborValue::Bytes(pk.to_vec()))
                        .collect(),
                ),
                CborValue::Unsigned(*quorum_threshold as u64),
            ]),
            Self::RegisterNodeCert { cert_bytes } => CborValue::Array(vec![
                CborValue::Unsigned(1),
                CborValue::Bytes(cert_bytes.clone()),
            ]),
            Self::RevokeNode { node_id } => CborValue::Array(vec![
                CborValue::Unsigned(2),
                CborValue::Bytes(node_id.to_vec()),
            ]),
            Self::SetPolicyVersion {
                project_id,
                policy_version,
            } => CborValue::Array(vec![
                CborValue::Unsigned(3),
                CborValue::Bytes(project_id.to_vec()),
                CborValue::Unsigned(u64::from(*policy_version)),
            ]),
            Self::ApplySequencedRefLog { sequenced_bytes } => CborValue::Array(vec![
                CborValue::Unsigned(4),
                CborValue::Bytes(sequenced_bytes.clone()),
            ]),
            Self::SetReplicationTarget { project_id, r_min } => CborValue::Array(vec![
                CborValue::Unsigned(5),
                CborValue::Bytes(project_id.to_vec()),
                CborValue::Unsigned(u64::from(*r_min)),
            ]),
            Self::RecordHoldingDigest {
                project_id,
                node_id,
                digest,
            } => CborValue::Array(vec![
                CborValue::Unsigned(6),
                CborValue::Bytes(project_id.to_vec()),
                CborValue::Bytes(node_id.to_vec()),
                CborValue::Bytes(digest.to_vec()),
            ]),
            Self::MlsSubmitCommit {
                project_id,
                source_epoch,
                commit_bytes,
                welcomes,
            } => CborValue::Array(vec![
                CborValue::Unsigned(7),
                CborValue::Bytes(project_id.to_vec()),
                CborValue::Unsigned(*source_epoch),
                CborValue::Bytes(commit_bytes.clone()),
                CborValue::Array(
                    welcomes
                        .iter()
                        .map(|(pk, wb)| {
                            CborValue::Array(vec![
                                CborValue::Bytes(pk.to_vec()),
                                CborValue::Bytes(wb.clone()),
                            ])
                        })
                        .collect(),
                ),
            ]),
            Self::SetTrustedAuthors { authors } => CborValue::Array(vec![
                CborValue::Unsigned(9),
                CborValue::Array(
                    authors
                        .iter()
                        .map(|pk| CborValue::Bytes(pk.to_vec()))
                        .collect(),
                ),
            ]),
        };
        Ok(encode_canonical(&val)?)
    }

    pub fn decode_canonical_bytes(bytes: &[u8]) -> Result<Self, AuthorityError> {
        let CborValue::Array(arr) = decode_canonical(bytes)? else {
            return Err(AuthorityError::BadRequest);
        };
        let Some(CborValue::Unsigned(tag)) = arr.first() else {
            return Err(AuthorityError::BadRequest);
        };
        match tag {
            0 => {
                let Some(CborValue::Array(pks)) = arr.get(1) else {
                    return Err(AuthorityError::BadRequest);
                };
                let Some(CborValue::Unsigned(q)) = arr.get(2) else {
                    return Err(AuthorityError::BadRequest);
                };
                let mut signer_pks = Vec::with_capacity(pks.len());
                for item in pks {
                    let CborValue::Bytes(b) = item else {
                        return Err(AuthorityError::BadRequest);
                    };
                    let pk: [u8; 32] = b
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?;
                    signer_pks.push(pk);
                }
                Ok(Self::UpdateRoster {
                    signer_pks,
                    quorum_threshold: *q as usize,
                })
            }
            1 => {
                let Some(CborValue::Bytes(b)) = arr.get(1) else {
                    return Err(AuthorityError::BadRequest);
                };
                Ok(Self::RegisterNodeCert {
                    cert_bytes: b.clone(),
                })
            }
            2 => {
                let Some(CborValue::Bytes(b)) = arr.get(1) else {
                    return Err(AuthorityError::BadRequest);
                };
                let node_id: [u8; 32] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| AuthorityError::BadRequest)?;
                Ok(Self::RevokeNode { node_id })
            }
            3 => {
                let (Some(CborValue::Bytes(p)), Some(CborValue::Unsigned(pv))) =
                    (arr.get(1), arr.get(2))
                else {
                    return Err(AuthorityError::BadRequest);
                };
                let project_id: [u8; 16] = p
                    .as_slice()
                    .try_into()
                    .map_err(|_| AuthorityError::BadRequest)?;
                Ok(Self::SetPolicyVersion {
                    project_id,
                    policy_version: *pv as u32,
                })
            }
            4 => {
                let Some(CborValue::Bytes(b)) = arr.get(1) else {
                    return Err(AuthorityError::BadRequest);
                };
                Ok(Self::ApplySequencedRefLog {
                    sequenced_bytes: b.clone(),
                })
            }
            5 => {
                let (Some(CborValue::Bytes(p)), Some(CborValue::Unsigned(r))) =
                    (arr.get(1), arr.get(2))
                else {
                    return Err(AuthorityError::BadRequest);
                };
                let project_id: [u8; 16] = p
                    .as_slice()
                    .try_into()
                    .map_err(|_| AuthorityError::BadRequest)?;
                Ok(Self::SetReplicationTarget {
                    project_id,
                    r_min: *r as u8,
                })
            }
            6 => {
                let (
                    Some(CborValue::Bytes(p)),
                    Some(CborValue::Bytes(n)),
                    Some(CborValue::Bytes(d)),
                ) = (arr.get(1), arr.get(2), arr.get(3))
                else {
                    return Err(AuthorityError::BadRequest);
                };
                Ok(Self::RecordHoldingDigest {
                    project_id: p
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                    node_id: n
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                    digest: d
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                })
            }
            7 => {
                let (
                    Some(CborValue::Bytes(p)),
                    Some(CborValue::Unsigned(ep)),
                    Some(CborValue::Bytes(cb)),
                    Some(CborValue::Array(ws)),
                ) = (arr.get(1), arr.get(2), arr.get(3), arr.get(4))
                else {
                    return Err(AuthorityError::BadRequest);
                };
                let mut welcomes = Vec::with_capacity(ws.len());
                for w in ws {
                    let CborValue::Array(pair) = w else {
                        return Err(AuthorityError::BadRequest);
                    };
                    let (Some(CborValue::Bytes(pk)), Some(CborValue::Bytes(wb))) =
                        (pair.first(), pair.get(1))
                    else {
                        return Err(AuthorityError::BadRequest);
                    };
                    welcomes.push((
                        pk.as_slice()
                            .try_into()
                            .map_err(|_| AuthorityError::BadRequest)?,
                        wb.clone(),
                    ));
                }
                Ok(Self::MlsSubmitCommit {
                    project_id: p
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                    source_epoch: *ep,
                    commit_bytes: cb.clone(),
                    welcomes,
                })
            }
            9 => {
                let Some(CborValue::Array(pks)) = arr.get(1) else {
                    return Err(AuthorityError::BadRequest);
                };
                let mut authors = Vec::with_capacity(pks.len());
                for item in pks {
                    let CborValue::Bytes(b) = item else {
                        return Err(AuthorityError::BadRequest);
                    };
                    let pk: [u8; 32] = b
                        .as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?;
                    authors.push(pk);
                }
                Ok(Self::SetTrustedAuthors { authors })
            }
            _ => Err(AuthorityError::BadRequest),
        }
    }
}

/// Result of applying a replicated [`AuthorityCommand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityResponse {
    Ok,
    Sequenced(Vec<u8>),
    MlsEpoch(u64),
}

/// Authority group coordinator: Raft sequencing, `SequencedRefLogEntry` quorum signing,
/// `NodeCert` registry/revocation, soft-state chunk directory (`ADR-0005`), and MLS DS (`ADR-0021`).
pub struct AuthorityGroup<C: Clock> {
    clock: C,
    authority_root_pk: [u8; 32],
    signers: Vec<SecretKey>,
    signer_pks: Vec<[u8; 32]>,
    quorum_threshold: usize,
    raft_term: u64,
    raft_index: u64,
    trusted_authors: BTreeSet<[u8; 32]>,
    node_certs: BTreeMap<[u8; 32], SignedObject<NodeCert>>,
    revoked_nodes: BTreeSet<[u8; 32]>,
    projects: BTreeMap<[u8; 16], ProjectAuthorityState>,
    mls_ds: MlsDeliveryService,
}

impl<C: Clock> AuthorityGroup<C> {
    /// Initializes an [`AuthorityGroup`] requiring `quorum_threshold >= 1` distinct authority signers.
    pub fn new(
        clock: C,
        authority_root_pk: [u8; 32],
        authority_signers: Vec<SecretKey>,
        quorum_threshold: usize,
    ) -> Result<Self, AuthorityError> {
        if quorum_threshold == 0 || authority_signers.len() < quorum_threshold {
            return Err(AuthorityError::InsufficientQuorum);
        }
        let signer_pks: Vec<[u8; 32]> = authority_signers.iter().map(ed25519_public_key).collect();
        Ok(Self {
            clock,
            authority_root_pk,
            signers: authority_signers,
            signer_pks,
            quorum_threshold,
            raft_term: 1,
            raft_index: 0,
            trusted_authors: BTreeSet::new(),
            node_certs: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            projects: BTreeMap::new(),
            mls_ds: MlsDeliveryService::new(),
        })
    }

    /// Initializes an [`AuthorityGroup`] with explicit roster public keys and NO foreign secret keys (`F2-1`/`F2-2`).
    pub fn new_signer_less(
        clock: C,
        authority_root_pk: [u8; 32],
        signer_pks: Vec<[u8; 32]>,
        quorum_threshold: usize,
    ) -> Result<Self, AuthorityError> {
        if quorum_threshold == 0 || signer_pks.len() < quorum_threshold {
            return Err(AuthorityError::InsufficientQuorum);
        }
        Ok(Self {
            clock,
            authority_root_pk,
            signers: Vec::new(),
            signer_pks,
            quorum_threshold,
            raft_term: 1,
            raft_index: 0,
            trusted_authors: BTreeSet::new(),
            node_certs: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            projects: BTreeMap::new(),
            mls_ds: MlsDeliveryService::new(),
        })
    }

    /// Validates a pre-signed [`SequencedRefLogEntry`] against distinct roster `signer_pks`
    /// (duplicate signers count once; unknown signers are rejected) and applies it (`F2-2`).
    pub fn apply_quorum_sequenced_entry(
        &mut self,
        candidate: SequencedRefLogEntry,
    ) -> Result<SequencedRefLogEntry, AuthorityError> {
        if !self
            .trusted_authors
            .contains(&candidate.entry.signer_public_key)
        {
            return Err(AuthorityError::NotAuthorized);
        }
        let pid = candidate.entry.body.project_id;
        let active_mls_epoch = self.mls_ds.current_epoch(&pid);
        if candidate.entry.body.epoch < active_mls_epoch {
            return Err(AuthorityError::StaleEpoch);
        }
        candidate
            .verify_all()
            .map_err(|_| AuthorityError::NotAuthorized)?;
        let mut distinct_valid = BTreeSet::new();
        for sig in &candidate.seq_sigs {
            if !self.signer_pks.contains(&sig.node_id) {
                return Err(AuthorityError::NotAuthorized);
            }
            distinct_valid.insert(sig.node_id);
        }
        if distinct_valid.len() < self.quorum_threshold {
            return Err(AuthorityError::InsufficientQuorum);
        }

        let now_ms = self.clock.now_ms();
        let proj = self
            .projects
            .entry(pid)
            .or_insert_with(|| ProjectAuthorityState::new(pid));
        let apply_res = proj.sm.apply_sequenced_entry(
            &candidate,
            now_ms,
            &self.signer_pks,
            self.quorum_threshold,
        );
        if let Err(err) = apply_res {
            return Err(match err {
                RefsError::InvalidSequence => AuthorityError::InvalidSequence,
                RefsError::PrevHashMismatch => AuthorityError::PrevHashMismatch,
                RefsError::TimestampSkew => AuthorityError::TimestampSkew,
                RefsError::StaleEpoch => AuthorityError::StaleEpoch,
                RefsError::CasMismatch => AuthorityError::CasFailed,
                RefsError::InsufficientAuthorityQuorum => AuthorityError::InsufficientQuorum,
                other => AuthorityError::Refs(other),
            });
        }
        let encoded = candidate.encode()?;
        proj.store
            .append_reflog_bytes(candidate.entry.body.seq, &encoded)?;
        self.raft_index = self.raft_index.saturating_add(1);
        Ok(candidate)
    }

    /// Applies a deterministic replicated [`AuthorityCommand`] (`F2-1`, v1.1 E5).
    pub fn apply_command(
        &mut self,
        cmd: AuthorityCommand,
    ) -> Result<AuthorityResponse, AuthorityError> {
        match cmd {
            AuthorityCommand::UpdateRoster {
                signer_pks,
                quorum_threshold,
            } => {
                if quorum_threshold == 0 || signer_pks.len() < quorum_threshold {
                    return Err(AuthorityError::InsufficientQuorum);
                }
                self.signer_pks = signer_pks;
                self.quorum_threshold = quorum_threshold;
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::RegisterNodeCert { cert_bytes } => {
                let cert = SignedObject::<NodeCert>::decode_and_verify(&cert_bytes)
                    .map_err(|_| AuthorityError::RevokedCert)?;
                self.register_node_cert(cert)?;
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::RevokeNode { node_id } => {
                self.revoke_node(&node_id);
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::SetTrustedAuthors { authors } => {
                self.set_trusted_authors(authors);
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::SetPolicyVersion {
                project_id,
                policy_version,
            } => {
                let proj = self
                    .projects
                    .entry(project_id)
                    .or_insert_with(|| ProjectAuthorityState::new(project_id));
                proj.policy_version = policy_version;
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::ApplySequencedRefLog { sequenced_bytes } => {
                let candidate = SequencedRefLogEntry::decode_and_verify(&sequenced_bytes)
                    .map_err(|_| AuthorityError::BadRequest)?;
                let applied = self.apply_quorum_sequenced_entry(candidate)?;
                Ok(AuthorityResponse::Sequenced(applied.encode()?))
            }
            AuthorityCommand::SetReplicationTarget { project_id, r_min } => {
                let proj = self
                    .projects
                    .entry(project_id)
                    .or_insert_with(|| ProjectAuthorityState::new(project_id));
                proj.r_min = r_min;
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::RecordHoldingDigest {
                project_id,
                node_id,
                digest,
            } => {
                let proj = self
                    .projects
                    .entry(project_id)
                    .or_insert_with(|| ProjectAuthorityState::new(project_id));
                proj.holding_digests.insert(node_id, digest);
                Ok(AuthorityResponse::Ok)
            }
            AuthorityCommand::MlsSubmitCommit {
                project_id,
                source_epoch,
                commit_bytes,
                welcomes,
            } => {
                let out =
                    self.mls_ds
                        .submit_commit(project_id, source_epoch, commit_bytes, welcomes);
                if !out.accepted {
                    return Err(AuthorityError::StaleEpoch);
                }
                Ok(AuthorityResponse::MlsEpoch(out.new_epoch))
            }
        }
    }

    /// Exports deterministic Raft snapshot bytes (excluding soft-state chunk directory).
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, AuthorityError> {
        let mut certs = Vec::with_capacity(self.node_certs.len());
        for cert in self.node_certs.values() {
            certs.push(CborValue::Bytes(cert.encode()?));
        }
        let mut projs = Vec::with_capacity(self.projects.len());
        for (pid, p) in &self.projects {
            let entries = p.store.list_reflog_bytes()?;
            let cbor_entries: Vec<CborValue> = entries.into_iter().map(CborValue::Bytes).collect();
            let digests: Vec<CborValue> = p
                .holding_digests
                .iter()
                .map(|(nid, d)| {
                    CborValue::Array(vec![
                        CborValue::Bytes(nid.to_vec()),
                        CborValue::Bytes(d.to_vec()),
                    ])
                })
                .collect();
            projs.push(CborValue::Array(vec![
                CborValue::Bytes(pid.to_vec()),
                CborValue::Unsigned(u64::from(p.policy_version)),
                CborValue::Unsigned(u64::from(p.r_min)),
                CborValue::Array(cbor_entries),
                CborValue::Array(digests),
            ]));
        }
        let val = CborValue::Array(vec![
            CborValue::Unsigned(1),
            CborValue::Bytes(self.authority_root_pk.to_vec()),
            CborValue::Array(
                self.signer_pks
                    .iter()
                    .map(|pk| CborValue::Bytes(pk.to_vec()))
                    .collect(),
            ),
            CborValue::Unsigned(self.quorum_threshold as u64),
            CborValue::Unsigned(self.raft_term),
            CborValue::Unsigned(self.raft_index),
            CborValue::Array(certs),
            CborValue::Array(
                self.revoked_nodes
                    .iter()
                    .map(|id| CborValue::Bytes(id.to_vec()))
                    .collect(),
            ),
            CborValue::Array(projs),
        ]);
        Ok(encode_canonical(&val)?)
    }

    /// Restores an [`AuthorityGroup`] from deterministic Raft snapshot bytes.
    pub fn import_snapshot_bytes(
        clock: C,
        bytes: &[u8],
        signers: Vec<SecretKey>,
    ) -> Result<Self, AuthorityError> {
        let CborValue::Array(arr) = decode_canonical(bytes)? else {
            return Err(AuthorityError::BadRequest);
        };
        let (
            Some(CborValue::Unsigned(1)),
            Some(CborValue::Bytes(root_pk_b)),
            Some(CborValue::Array(pks_arr)),
            Some(CborValue::Unsigned(q)),
            Some(CborValue::Unsigned(term)),
            Some(CborValue::Unsigned(idx)),
            Some(CborValue::Array(certs_arr)),
            Some(CborValue::Array(rev_arr)),
            Some(CborValue::Array(projs_arr)),
        ) = (
            arr.first(),
            arr.get(1),
            arr.get(2),
            arr.get(3),
            arr.get(4),
            arr.get(5),
            arr.get(6),
            arr.get(7),
            arr.get(8),
        )
        else {
            return Err(AuthorityError::BadRequest);
        };
        let root_pk: [u8; 32] = root_pk_b
            .as_slice()
            .try_into()
            .map_err(|_| AuthorityError::BadRequest)?;
        let mut signer_pks = Vec::with_capacity(pks_arr.len());
        for item in pks_arr {
            let CborValue::Bytes(b) = item else {
                return Err(AuthorityError::BadRequest);
            };
            signer_pks.push(
                b.as_slice()
                    .try_into()
                    .map_err(|_| AuthorityError::BadRequest)?,
            );
        }
        let mut group = if signers.is_empty() {
            Self::new_signer_less(clock, root_pk, signer_pks, *q as usize)?
        } else {
            let mut g = Self::new(clock, root_pk, signers, *q as usize)?;
            g.signer_pks = signer_pks;
            g
        };
        group.raft_term = *term;
        group.raft_index = *idx;
        for c in certs_arr {
            let CborValue::Bytes(cb) = c else {
                return Err(AuthorityError::BadRequest);
            };
            let cert = SignedObject::<NodeCert>::decode_and_verify(cb)
                .map_err(|_| AuthorityError::BadRequest)?;
            group.node_certs.insert(cert.body.node_id, cert);
        }
        for r in rev_arr {
            let CborValue::Bytes(rb) = r else {
                return Err(AuthorityError::BadRequest);
            };
            group.revoked_nodes.insert(
                rb.as_slice()
                    .try_into()
                    .map_err(|_| AuthorityError::BadRequest)?,
            );
        }
        for p in projs_arr {
            let CborValue::Array(pa) = p else {
                return Err(AuthorityError::BadRequest);
            };
            let (
                Some(CborValue::Bytes(pid_b)),
                Some(CborValue::Unsigned(pv)),
                Some(CborValue::Unsigned(r_min)),
                Some(CborValue::Array(entries)),
                Some(CborValue::Array(digests)),
            ) = (pa.first(), pa.get(1), pa.get(2), pa.get(3), pa.get(4))
            else {
                return Err(AuthorityError::BadRequest);
            };
            let pid: [u8; 16] = pid_b
                .as_slice()
                .try_into()
                .map_err(|_| AuthorityError::BadRequest)?;
            let mut st = ProjectAuthorityState::new(pid);
            st.policy_version = *pv as u32;
            st.r_min = *r_min as u8;
            for e in entries {
                let CborValue::Bytes(eb) = e else {
                    return Err(AuthorityError::BadRequest);
                };
                let seq_e = SequencedRefLogEntry::decode_and_verify(eb)
                    .map_err(|_| AuthorityError::BadRequest)?;
                st.sm.apply_sequenced_entry(
                    &seq_e,
                    seq_e.entry.body.timestamp,
                    &group.signer_pks,
                    group.quorum_threshold,
                )?;
                st.store.append_reflog_bytes(seq_e.entry.body.seq, eb)?;
            }
            for d in digests {
                let CborValue::Array(da) = d else {
                    return Err(AuthorityError::BadRequest);
                };
                let (Some(CborValue::Bytes(nb)), Some(CborValue::Bytes(db))) =
                    (da.first(), da.get(1))
                else {
                    return Err(AuthorityError::BadRequest);
                };
                st.holding_digests.insert(
                    nb.as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                    db.as_slice()
                        .try_into()
                        .map_err(|_| AuthorityError::BadRequest)?,
                );
            }
            group.projects.insert(pid, st);
        }
        Ok(group)
    }

    #[must_use]
    pub const fn quorum_threshold(&self) -> usize {
        self.quorum_threshold
    }

    #[must_use]
    pub fn revoked_nodes(&self) -> &BTreeSet<[u8; 32]> {
        &self.revoked_nodes
    }

    #[must_use]
    pub const fn raft_index(&self) -> u64 {
        self.raft_index
    }

    /// Configures authorized author public keys (empty rejects all authors; deny-by-default).
    pub fn set_trusted_authors(&mut self, authors: Vec<[u8; 32]>) {
        self.trusted_authors = authors.into_iter().collect();
    }

    /// Appends authorized author public keys without removing existing trusted authors.
    pub fn add_trusted_authors(&mut self, authors: Vec<[u8; 32]>) {
        self.trusted_authors.extend(authors);
    }

    /// Verifies and registers a `NodeCert` signed by `authority_root_pk`.
    pub fn register_node_cert(
        &mut self,
        cert: SignedObject<NodeCert>,
    ) -> Result<(), AuthorityError> {
        cert.verify()?;
        if cert.signer_public_key != self.authority_root_pk {
            return Err(AuthorityError::NotAuthorized);
        }
        let now_ms = self.clock.now_ms();
        if now_ms < cert.body.not_before
            || now_ms > cert.body.not_after
            || self.revoked_nodes.contains(&cert.body.node_id)
        {
            return Err(AuthorityError::RevokedCert);
        }
        self.node_certs.insert(cert.body.node_id, cert);
        Ok(())
    }

    /// Revokes `node_id`, rejecting future directory updates and excluding it from queries.
    pub fn revoke_node(&mut self, node_id: &[u8; 32]) {
        self.revoked_nodes.insert(*node_id);
        self.node_certs.remove(node_id);
        for proj in self.projects.values_mut() {
            for holders in proj.directory.values_mut() {
                holders.remove(node_id);
            }
        }
    }

    /// Records a soft-state chunk holding (`ADR-0005`) for a registered, non-revoked storage node.
    pub fn record_chunk_holding(
        &mut self,
        project_id: [u8; 16],
        node_id: &[u8; 32],
        chunk_id: [u8; 32],
    ) -> Result<(), AuthorityError> {
        if self.revoked_nodes.contains(node_id) {
            return Err(AuthorityError::RevokedCert);
        }
        let cert = self
            .node_certs
            .get(node_id)
            .ok_or(AuthorityError::RevokedCert)?;
        let now_ms = self.clock.now_ms();
        if now_ms < cert.body.not_before || now_ms > cert.body.not_after {
            return Err(AuthorityError::RevokedCert);
        }
        let proj = self
            .projects
            .entry(project_id)
            .or_insert_with(|| ProjectAuthorityState::new(project_id));
        proj.directory.entry(chunk_id).or_default().insert(*node_id);
        Ok(())
    }

    /// Validates, sequences, and quorum-signs an author-signed `RefLogEntry` (`ADR-0021`).
    pub fn propose_ref_update(
        &mut self,
        entry_bytes: &[u8],
    ) -> Result<SequencedRefLogEntry, AuthorityError> {
        let signed = SignedObject::<RefLogEntry>::decode_and_verify(entry_bytes)
            .map_err(|_| AuthorityError::BadRequest)?;

        if !self.trusted_authors.contains(&signed.signer_public_key) {
            return Err(AuthorityError::NotAuthorized);
        }

        let pid = signed.body.project_id;
        let active_mls_epoch = self.mls_ds.current_epoch(&pid);
        if signed.body.epoch < active_mls_epoch {
            return Err(AuthorityError::StaleEpoch);
        }

        let now_ms = self.clock.now_ms();
        let next_raft_index = self.raft_index.saturating_add(1);
        let raft_pos = RaftLogPos {
            term: self.raft_term,
            index: next_raft_index,
        };

        let mut candidate = SequencedRefLogEntry::new(signed, Some(raft_pos));
        for signer in &self.signers {
            candidate.add_authority_sig(signer)?;
        }

        let proj = self
            .projects
            .entry(pid)
            .or_insert_with(|| ProjectAuthorityState::new(pid));

        let apply_res = proj.sm.apply_sequenced_entry(
            &candidate,
            now_ms,
            &self.signer_pks,
            self.quorum_threshold,
        );
        if let Err(err) = apply_res {
            return Err(match err {
                RefsError::InvalidSequence => AuthorityError::InvalidSequence,
                RefsError::PrevHashMismatch => AuthorityError::PrevHashMismatch,
                RefsError::TimestampSkew => AuthorityError::TimestampSkew,
                RefsError::StaleEpoch => AuthorityError::StaleEpoch,
                RefsError::CasMismatch => AuthorityError::CasFailed,
                RefsError::InsufficientAuthorityQuorum => AuthorityError::InsufficientQuorum,
                other => AuthorityError::Refs(other),
            });
        }

        let encoded = candidate.encode()?;
        proj.store
            .append_reflog_bytes(candidate.entry.body.seq, &encoded)?;
        self.raft_index = next_raft_index;
        Ok(candidate)
    }

    /// Returns paginated canonical `SequencedRefLogEntry` bytes for `seq > since_seq`.
    #[must_use]
    pub fn get_reflog_entries(
        &self,
        project_id: &[u8; 16],
        since_seq: u64,
        limit: usize,
    ) -> Vec<Vec<u8>> {
        let Some(proj) = self.projects.get(project_id) else {
            return Vec::new();
        };
        let Ok(all) = proj.store.list_reflog_bytes() else {
            return Vec::new();
        };
        let skip = usize::try_from(since_seq).unwrap_or(usize::MAX);
        all.into_iter().skip(skip).take(limit).collect()
    }

    /// Current MLS epoch for `project_id` on the authority's [`MlsDeliveryService`].
    #[must_use]
    pub fn current_mls_epoch(&self, project_id: &[u8; 16]) -> u64 {
        self.mls_ds.current_epoch(project_id)
    }

    /// Active authority signer public keys.
    #[must_use]
    pub fn authority_pubkeys(&self) -> &[[u8; 32]] {
        &self.signer_pks
    }

    /// Processes a raw `/alpha/sync/1` frame and returns a scrubbed canonical CBOR response frame.
    pub fn handle_frame(&mut self, frame: &[u8]) -> Vec<u8> {
        let resp = match SyncEnvelope::decode_frame(frame) {
            Ok(env) => self.handle_envelope(env),
            Err(_) => SyncEnvelope::new(
                0,
                SyncMessage::Error {
                    code: WireErrorCode::BadRequest,
                    detail: String::from("invalid sync frame"),
                },
            ),
        };
        resp.encode_frame().unwrap_or_default()
    }

    /// Processes a decoded `/alpha/sync/1` [`SyncEnvelope`] (`ProposeRefUpdate`, `GetRefLog`,
    /// `DirectoryQuery`, and `ADR-0021` MLS Delivery Service messages).
    pub fn handle_envelope(&mut self, env: SyncEnvelope) -> SyncEnvelope {
        let req_id = env.request_id;
        let reply = match env.message {
            SyncMessage::Hello { protocol_major, .. } => {
                if protocol_major != 1 {
                    SyncMessage::Error {
                        code: WireErrorCode::UnsupportedVersion,
                        detail: String::from("unsupported protocol major version"),
                    }
                } else {
                    let nid = self.signer_pks.first().copied().unwrap_or([0u8; 32]);
                    SyncMessage::Hello {
                        protocol_major: 1,
                        protocol_minor: 0,
                        node_id: nid,
                    }
                }
            }
            SyncMessage::ProposeRefUpdate { entry_bytes } => {
                match self.propose_ref_update(&entry_bytes) {
                    Ok(seq_entry) => match seq_entry.encode() {
                        Ok(bytes) => SyncMessage::RefUpdateResult {
                            accepted: true,
                            seq: seq_entry.entry.body.seq,
                            sequenced_bytes: Some(bytes),
                            error_code: None,
                        },
                        Err(e) => SyncMessage::RefUpdateResult {
                            accepted: false,
                            seq: 0,
                            sequenced_bytes: None,
                            error_code: Some(AuthorityError::Format(e).to_wire_error()),
                        },
                    },
                    Err(e) => SyncMessage::RefUpdateResult {
                        accepted: false,
                        seq: 0,
                        sequenced_bytes: None,
                        error_code: Some(e.to_wire_error()),
                    },
                }
            }
            SyncMessage::GetRefLog {
                project_id,
                since_seq,
            } => SyncMessage::RefLogEntries {
                entries: self.get_reflog_entries(&project_id, since_seq, 256),
            },
            SyncMessage::DirectoryQuery {
                project_id,
                chunk_ids,
            } => {
                let mut holdings = Vec::with_capacity(chunk_ids.len());
                let proj = self.projects.get(&project_id);
                for cid in chunk_ids {
                    let nodes: Vec<[u8; 32]> = proj
                        .and_then(|p| p.directory.get(&cid))
                        .map(|set| {
                            set.iter()
                                .filter(|nid| !self.revoked_nodes.contains(*nid))
                                .copied()
                                .collect()
                        })
                        .unwrap_or_default();
                    holdings.push((cid, nodes));
                }
                SyncMessage::DirectoryAnswer { holdings }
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
                    .map(|w| {
                        let target = self.signer_pks.first().copied().unwrap_or([0u8; 32]);
                        vec![(target, w)]
                    })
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
            _ => SyncMessage::Error {
                code: WireErrorCode::BadRequest,
                detail: String::from("unsupported authority request"),
            },
        };
        SyncEnvelope::new(req_id, reply)
    }
}
