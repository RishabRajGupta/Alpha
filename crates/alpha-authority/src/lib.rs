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
    FormatError, NodeCert, RaftLogPos, RefLogEntry, SequencedRefLogEntry, SignedObject,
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
    directory: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>>,
}

impl ProjectAuthorityState {
    fn new(project_id: [u8; 16]) -> Self {
        Self {
            sm: RefLogStateMachine::new(project_id),
            store: InMemoryRefStore::new(),
            directory: BTreeMap::new(),
        }
    }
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

    /// Configures authorized author public keys (`empty` allows any valid Ed25519 author signature).
    pub fn set_trusted_authors(&mut self, authors: Vec<[u8; 32]>) {
        self.trusted_authors = authors.into_iter().collect();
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

        if !self.trusted_authors.is_empty()
            && !self.trusted_authors.contains(&signed.signer_public_key)
        {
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
