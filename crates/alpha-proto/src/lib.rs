//! `alpha-proto`: `/alpha/sync/1` wire protocol framing & canonical CBOR messages (P2-1, ADR-0021, ADR-0022).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`, `ADR-0022`):
//! - `#![no_std]` + `alloc` only; no OS filesystem, threads, clocks, or CSPRNGs.
//! - `#![forbid(unsafe_code)]`.
//! - Compiles cleanly to `wasm32-unknown-unknown`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use alpha_crypto::CryptoError;
use alpha_format::{decode_canonical, encode_canonical, CborValue, FormatError, IntMap, ObjectId};

/// libp2p sync protocol identifier (`ADR-0022`, `format-v1.md` §7).
pub const SYNC_PROTOCOL_ID: &str = "/alpha/sync/1";
/// Maximum total canonical CBOR frame size (`4 MiB`).
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
/// Maximum `Chunk` / `PutChunk` frame size (`1 MiB + 64 bytes`).
pub const MAX_CHUNK_FRAME_LEN: usize = 1024 * 1024 + 64;
/// Maximum `GetCommits` page size (`64`, `format-v1.md` §7).
pub const MAX_GET_COMMITS_LIMIT: u16 = 64;
/// Envelope flag bit 0: optional / advisory message.
pub const FLAG_OPTIONAL: u8 = 0x01;

/// Errors returned by `alpha-proto` (`ALPHA-E-NET-NNN`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// Frame or chunk payload exceeds protocol size limits (`4 MiB`, or `1 MiB + 64` for Chunk).
    #[error("ALPHA-E-NET-001: frame exceeds maximum allowed length")]
    FrameTooLarge,
    /// Wire frame is shorter than its 4-byte length header or declared length.
    #[error("ALPHA-E-NET-002: truncated or empty wire frame")]
    TruncatedFrame,
    /// Unknown `/alpha/sync/1` message type discriminant.
    #[error("ALPHA-E-NET-003: unknown sync message type {0}")]
    UnknownMessageType(u8),
    /// Unknown wire error code discriminant.
    #[error("ALPHA-E-NET-004: unknown wire error code {0}")]
    UnknownWireErrorCode(u16),
    /// Reserved envelope flag bits (`1..7`) are non-zero.
    #[error("ALPHA-E-NET-005: reserved envelope flags set ({0:#04x})")]
    ReservedFlagsSet(u8),
    /// Payload CBOR structure or field constraints do not match `msg_type`.
    #[error("ALPHA-E-NET-006: invalid sync message payload")]
    InvalidPayload,
    /// `GetCommits.limit` exceeded `64` (`format-v1.md` §7).
    #[error("ALPHA-E-NET-007: GetCommits limit {0} exceeds maximum of 64")]
    CommitLimitExceeded(u16),
    /// Canonical CBOR decoding or encoding error.
    #[error("ALPHA-E-NET-008: {0}")]
    Format(#[from] FormatError),
    /// Underlying cryptographic error.
    #[error("ALPHA-E-NET-009: {0}")]
    Crypto(#[from] CryptoError),
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-NET-099: not implemented")]
    NotImplemented,
}

impl ProtoError {
    /// Numeric `NNN` part of `ALPHA-E-NET-NNN`.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::FrameTooLarge => 1,
            Self::TruncatedFrame => 2,
            Self::UnknownMessageType(_) => 3,
            Self::UnknownWireErrorCode(_) => 4,
            Self::ReservedFlagsSet(_) => 5,
            Self::InvalidPayload => 6,
            Self::CommitLimitExceeded(_) => 7,
            Self::Format(_) => 8,
            Self::Crypto(_) => 9,
            Self::NotImplemented => 99,
        }
    }
}

/// `/alpha/sync/1` wire message types (`1..=26`, `255`; `format-v1.md` §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
    Hello = 1,
    GetRefLog = 2,
    RefLogEntries = 3,
    GetManifest = 4,
    Manifest = 5,
    HaveChunks = 6,
    GetChunks = 7,
    Chunk = 8,
    PutChunk = 9,
    PutAck = 10,
    ProposeRefUpdate = 11,
    RefUpdateResult = 12,
    Challenge = 13,
    ChallengeResponse = 14,
    DirectoryQuery = 15,
    DirectoryAnswer = 16,
    PublishKeyPackages = 17,
    GetKeyPackage = 18,
    KeyPackageAnswer = 19,
    SubmitCommit = 20,
    CommitResult = 21,
    GetCommits = 22,
    Commits = 23,
    GetWelcome = 24,
    Welcome = 25,
    SubmitProposal = 26,
    RedeemInvite = 27,
    InviteAccepted = 28,
    PolicyUpdate = 29,
    Error = 255,
}

impl MessageType {
    /// Parses a wire `msg_type` discriminant.
    pub const fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::Hello),
            2 => Ok(Self::GetRefLog),
            3 => Ok(Self::RefLogEntries),
            4 => Ok(Self::GetManifest),
            5 => Ok(Self::Manifest),
            6 => Ok(Self::HaveChunks),
            7 => Ok(Self::GetChunks),
            8 => Ok(Self::Chunk),
            9 => Ok(Self::PutChunk),
            10 => Ok(Self::PutAck),
            11 => Ok(Self::ProposeRefUpdate),
            12 => Ok(Self::RefUpdateResult),
            13 => Ok(Self::Challenge),
            14 => Ok(Self::ChallengeResponse),
            15 => Ok(Self::DirectoryQuery),
            16 => Ok(Self::DirectoryAnswer),
            17 => Ok(Self::PublishKeyPackages),
            18 => Ok(Self::GetKeyPackage),
            19 => Ok(Self::KeyPackageAnswer),
            20 => Ok(Self::SubmitCommit),
            21 => Ok(Self::CommitResult),
            22 => Ok(Self::GetCommits),
            23 => Ok(Self::Commits),
            24 => Ok(Self::GetWelcome),
            25 => Ok(Self::Welcome),
            26 => Ok(Self::SubmitProposal),
            27 => Ok(Self::RedeemInvite),
            28 => Ok(Self::InviteAccepted),
            29 => Ok(Self::PolicyUpdate),
            255 => Ok(Self::Error),
            other => Err(ProtoError::UnknownMessageType(other)),
        }
    }
}

/// `/alpha/sync/1` wire error codes (`1..=13`, `format-v1.md` §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum WireErrorCode {
    UnsupportedVersion = 1,
    NotAuthorized = 2,
    RateLimited = 3,
    NotFound = 4,
    BadRequest = 5,
    CasFailed = 6,
    PolicyRejected = 7,
    InsufficientlyDurable = 8,
    Internal = 9,
    RevokedCert = 10,
    StaleEpoch = 11,
    BadCredential = 12,
    InboxClosed = 13,
}

impl WireErrorCode {
    /// Parses a wire error code discriminant.
    pub const fn from_u16(v: u16) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::UnsupportedVersion),
            2 => Ok(Self::NotAuthorized),
            3 => Ok(Self::RateLimited),
            4 => Ok(Self::NotFound),
            5 => Ok(Self::BadRequest),
            6 => Ok(Self::CasFailed),
            7 => Ok(Self::PolicyRejected),
            8 => Ok(Self::InsufficientlyDurable),
            9 => Ok(Self::Internal),
            10 => Ok(Self::RevokedCert),
            11 => Ok(Self::StaleEpoch),
            12 => Ok(Self::BadCredential),
            13 => Ok(Self::InboxClosed),
            other => Err(ProtoError::UnknownWireErrorCode(other)),
        }
    }
}

/// Typed `/alpha/sync/1` message payloads (`format-v1.md` §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMessage {
    Hello {
        protocol_major: u8,
        protocol_minor: u8,
        node_id: [u8; 32],
    },
    GetRefLog {
        project_id: [u8; 16],
        since_seq: u64,
    },
    RefLogEntries {
        entries: Vec<Vec<u8>>,
    },
    GetManifest {
        manifest_id: ObjectId,
    },
    Manifest {
        manifest_bytes: Vec<u8>,
    },
    HaveChunks {
        chunk_ids: Vec<[u8; 32]>,
    },
    GetChunks {
        chunk_ids: Vec<[u8; 32]>,
    },
    Chunk {
        chunk_id: [u8; 32],
        stored: Vec<u8>,
    },
    PutChunk {
        chunk_id: [u8; 32],
        stored: Vec<u8>,
    },
    PutAck {
        chunk_id: [u8; 32],
        receipt_bytes: Option<Vec<u8>>,
    },
    ProposeRefUpdate {
        entry_bytes: Vec<u8>,
    },
    RefUpdateResult {
        accepted: bool,
        seq: u64,
        sequenced_bytes: Option<Vec<u8>>,
        error_code: Option<WireErrorCode>,
    },
    Challenge {
        chunk_id: [u8; 32],
        nonce: [u8; 32],
    },
    ChallengeResponse {
        chunk_id: [u8; 32],
        answer: [u8; 32],
    },
    DirectoryQuery {
        project_id: [u8; 16],
        chunk_ids: Vec<[u8; 32]>,
    },
    DirectoryAnswer {
        holdings: Vec<([u8; 32], Vec<[u8; 32]>)>,
    },
    PublishKeyPackages {
        project_id: [u8; 16],
        device_pubkey: [u8; 32],
        packages: Vec<Vec<u8>>,
    },
    GetKeyPackage {
        project_id: [u8; 16],
        target_device: [u8; 32],
    },
    KeyPackageAnswer {
        key_package: Option<Vec<u8>>,
    },
    SubmitCommit {
        project_id: [u8; 16],
        source_epoch: u64,
        commit_bytes: Vec<u8>,
        welcome_bytes: Option<Vec<u8>>,
    },
    CommitResult {
        accepted: bool,
        new_epoch: u64,
        error_code: Option<WireErrorCode>,
    },
    GetCommits {
        project_id: [u8; 16],
        since_epoch: u64,
        limit: u16,
    },
    Commits {
        commits: Vec<Vec<u8>>,
    },
    GetWelcome {
        project_id: [u8; 16],
        target_device: [u8; 32],
    },
    Welcome {
        welcome_bytes: Option<Vec<u8>>,
    },
    SubmitProposal {
        project_id: [u8; 16],
        epoch: u64,
        proposal_bytes: Vec<u8>,
    },
    RedeemInvite {
        project_id: [u8; 16],
        payload: Vec<u8>,
    },
    InviteAccepted {
        project_id: [u8; 16],
        payload: Vec<u8>,
    },
    PolicyUpdate {
        project_id: [u8; 16],
        chain_bytes: Vec<Vec<u8>>,
    },
    Error {
        code: WireErrorCode,
        detail: String,
    },
}

fn cbor_bytes_list(items: &[Vec<u8>]) -> CborValue {
    CborValue::Array(items.iter().map(|b| CborValue::Bytes(b.clone())).collect())
}

fn parse_bytes_list(val: CborValue) -> Result<Vec<Vec<u8>>, ProtoError> {
    let arr = val.into_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.into_bytes()?);
    }
    Ok(out)
}

fn cbor_id32_list(items: &[[u8; 32]]) -> CborValue {
    CborValue::Array(items.iter().map(|b| CborValue::Bytes(b.to_vec())).collect())
}

fn parse_id32_list(val: CborValue) -> Result<Vec<[u8; 32]>, ProtoError> {
    let arr = val.into_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_bytes_fixed::<32>()?);
    }
    Ok(out)
}

fn cbor_opt_bytes(opt: &Option<Vec<u8>>) -> CborValue {
    match opt {
        Some(b) => CborValue::Bytes(b.clone()),
        None => CborValue::Null,
    }
}

fn cbor_opt_err(opt: Option<WireErrorCode>) -> CborValue {
    match opt {
        Some(c) => CborValue::from(c as u16),
        None => CborValue::Null,
    }
}

fn parse_opt_err(val: CborValue) -> Result<Option<WireErrorCode>, ProtoError> {
    match val {
        CborValue::Null => Ok(None),
        other => Ok(Some(WireErrorCode::from_u16(other.as_u16()?)?)),
    }
}

impl SyncMessage {
    /// Returns the wire [`MessageType`] discriminant for this payload.
    #[must_use]
    pub const fn msg_type(&self) -> MessageType {
        match self {
            Self::Hello { .. } => MessageType::Hello,
            Self::GetRefLog { .. } => MessageType::GetRefLog,
            Self::RefLogEntries { .. } => MessageType::RefLogEntries,
            Self::GetManifest { .. } => MessageType::GetManifest,
            Self::Manifest { .. } => MessageType::Manifest,
            Self::HaveChunks { .. } => MessageType::HaveChunks,
            Self::GetChunks { .. } => MessageType::GetChunks,
            Self::Chunk { .. } => MessageType::Chunk,
            Self::PutChunk { .. } => MessageType::PutChunk,
            Self::PutAck { .. } => MessageType::PutAck,
            Self::ProposeRefUpdate { .. } => MessageType::ProposeRefUpdate,
            Self::RefUpdateResult { .. } => MessageType::RefUpdateResult,
            Self::Challenge { .. } => MessageType::Challenge,
            Self::ChallengeResponse { .. } => MessageType::ChallengeResponse,
            Self::DirectoryQuery { .. } => MessageType::DirectoryQuery,
            Self::DirectoryAnswer { .. } => MessageType::DirectoryAnswer,
            Self::PublishKeyPackages { .. } => MessageType::PublishKeyPackages,
            Self::GetKeyPackage { .. } => MessageType::GetKeyPackage,
            Self::KeyPackageAnswer { .. } => MessageType::KeyPackageAnswer,
            Self::SubmitCommit { .. } => MessageType::SubmitCommit,
            Self::CommitResult { .. } => MessageType::CommitResult,
            Self::GetCommits { .. } => MessageType::GetCommits,
            Self::Commits { .. } => MessageType::Commits,
            Self::GetWelcome { .. } => MessageType::GetWelcome,
            Self::Welcome { .. } => MessageType::Welcome,
            Self::SubmitProposal { .. } => MessageType::SubmitProposal,
            Self::RedeemInvite { .. } => MessageType::RedeemInvite,
            Self::InviteAccepted { .. } => MessageType::InviteAccepted,
            Self::PolicyUpdate { .. } => MessageType::PolicyUpdate,
            Self::Error { .. } => MessageType::Error,
        }
    }

    /// Validates payload invariants and converts to canonical CBOR.
    pub fn to_cbor(&self) -> Result<CborValue, ProtoError> {
        let val = match self {
            Self::Hello {
                protocol_major,
                protocol_minor,
                node_id,
            } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::from(*protocol_major)),
                (CborValue::Unsigned(11), CborValue::from(*protocol_minor)),
                (CborValue::Unsigned(12), CborValue::Bytes(node_id.to_vec())),
            ]),
            Self::GetRefLog {
                project_id,
                since_seq,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), CborValue::from(*since_seq)),
            ]),
            Self::RefLogEntries { entries } => {
                CborValue::Map(vec![(CborValue::Unsigned(10), cbor_bytes_list(entries))])
            }
            Self::GetManifest { manifest_id } => CborValue::Map(vec![(
                CborValue::Unsigned(10),
                CborValue::Bytes(manifest_id.as_bytes().to_vec()),
            )]),
            Self::Manifest { manifest_bytes } => CborValue::Map(vec![(
                CborValue::Unsigned(10),
                CborValue::Bytes(manifest_bytes.clone()),
            )]),
            Self::HaveChunks { chunk_ids } | Self::GetChunks { chunk_ids } => {
                CborValue::Map(vec![(CborValue::Unsigned(10), cbor_id32_list(chunk_ids))])
            }
            Self::Chunk { chunk_id, stored } | Self::PutChunk { chunk_id, stored } => {
                if stored.len() > MAX_CHUNK_FRAME_LEN {
                    return Err(ProtoError::FrameTooLarge);
                }
                CborValue::Map(vec![
                    (CborValue::Unsigned(10), CborValue::Bytes(chunk_id.to_vec())),
                    (CborValue::Unsigned(11), CborValue::Bytes(stored.clone())),
                ])
            }
            Self::PutAck {
                chunk_id,
                receipt_bytes,
            } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::Bytes(chunk_id.to_vec())),
                (CborValue::Unsigned(11), cbor_opt_bytes(receipt_bytes)),
            ]),
            Self::ProposeRefUpdate { entry_bytes } => CborValue::Map(vec![(
                CborValue::Unsigned(10),
                CborValue::Bytes(entry_bytes.clone()),
            )]),
            Self::RefUpdateResult {
                accepted,
                seq,
                sequenced_bytes,
                error_code,
            } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::Bool(*accepted)),
                (CborValue::Unsigned(11), CborValue::from(*seq)),
                (CborValue::Unsigned(12), cbor_opt_bytes(sequenced_bytes)),
                (CborValue::Unsigned(13), cbor_opt_err(*error_code)),
            ]),
            Self::Challenge { chunk_id, nonce } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::Bytes(chunk_id.to_vec())),
                (CborValue::Unsigned(11), CborValue::Bytes(nonce.to_vec())),
            ]),
            Self::ChallengeResponse { chunk_id, answer } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::Bytes(chunk_id.to_vec())),
                (CborValue::Unsigned(11), CborValue::Bytes(answer.to_vec())),
            ]),
            Self::DirectoryQuery {
                project_id,
                chunk_ids,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), cbor_id32_list(chunk_ids)),
            ]),
            Self::DirectoryAnswer { holdings } => {
                let items = holdings
                    .iter()
                    .map(|(nid, cids)| {
                        CborValue::Array(vec![CborValue::Bytes(nid.to_vec()), cbor_id32_list(cids)])
                    })
                    .collect();
                CborValue::Map(vec![(CborValue::Unsigned(10), CborValue::Array(items))])
            }
            Self::PublishKeyPackages {
                project_id,
                device_pubkey,
                packages,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (
                    CborValue::Unsigned(11),
                    CborValue::Bytes(device_pubkey.to_vec()),
                ),
                (CborValue::Unsigned(12), cbor_bytes_list(packages)),
            ]),
            Self::GetKeyPackage {
                project_id,
                target_device,
            }
            | Self::GetWelcome {
                project_id,
                target_device,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (
                    CborValue::Unsigned(11),
                    CborValue::Bytes(target_device.to_vec()),
                ),
            ]),
            Self::KeyPackageAnswer { key_package } => {
                CborValue::Map(vec![(CborValue::Unsigned(10), cbor_opt_bytes(key_package))])
            }
            Self::SubmitCommit {
                project_id,
                source_epoch,
                commit_bytes,
                welcome_bytes,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), CborValue::from(*source_epoch)),
                (
                    CborValue::Unsigned(12),
                    CborValue::Bytes(commit_bytes.clone()),
                ),
                (CborValue::Unsigned(13), cbor_opt_bytes(welcome_bytes)),
            ]),
            Self::CommitResult {
                accepted,
                new_epoch,
                error_code,
            } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::Bool(*accepted)),
                (CborValue::Unsigned(11), CborValue::from(*new_epoch)),
                (CborValue::Unsigned(12), cbor_opt_err(*error_code)),
            ]),
            Self::GetCommits {
                project_id,
                since_epoch,
                limit,
            } => {
                if *limit > MAX_GET_COMMITS_LIMIT {
                    return Err(ProtoError::CommitLimitExceeded(*limit));
                }
                CborValue::Map(vec![
                    (
                        CborValue::Unsigned(10),
                        CborValue::Bytes(project_id.to_vec()),
                    ),
                    (CborValue::Unsigned(11), CborValue::from(*since_epoch)),
                    (CborValue::Unsigned(12), CborValue::from(*limit)),
                ])
            }
            Self::Commits { commits } => {
                CborValue::Map(vec![(CborValue::Unsigned(10), cbor_bytes_list(commits))])
            }
            Self::Welcome { welcome_bytes } => CborValue::Map(vec![(
                CborValue::Unsigned(10),
                cbor_opt_bytes(welcome_bytes),
            )]),
            Self::SubmitProposal {
                project_id,
                epoch,
                proposal_bytes,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), CborValue::from(*epoch)),
                (
                    CborValue::Unsigned(12),
                    CborValue::Bytes(proposal_bytes.clone()),
                ),
            ]),
            Self::RedeemInvite {
                project_id,
                payload,
            }
            | Self::InviteAccepted {
                project_id,
                payload,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), CborValue::Bytes(payload.clone())),
            ]),
            Self::PolicyUpdate {
                project_id,
                chain_bytes,
            } => CborValue::Map(vec![
                (
                    CborValue::Unsigned(10),
                    CborValue::Bytes(project_id.to_vec()),
                ),
                (CborValue::Unsigned(11), cbor_bytes_list(chain_bytes)),
            ]),
            Self::Error { code, detail } => CborValue::Map(vec![
                (CborValue::Unsigned(10), CborValue::from(*code as u16)),
                (CborValue::Unsigned(11), CborValue::Text(detail.clone())),
            ]),
        };
        Ok(val)
    }

    /// Parses and validates a [`SyncMessage`] from canonical CBOR under `msg_type`.
    pub fn from_cbor(msg_type: MessageType, value: CborValue) -> Result<Self, ProtoError> {
        match msg_type {
            MessageType::Hello => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12])?;
                Ok(Self::Hello {
                    protocol_major: m.req_u8(10)?,
                    protocol_minor: m.req_u8(11)?,
                    node_id: m.req_bytes_fixed::<32>(12)?,
                })
            }
            MessageType::GetRefLog => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::GetRefLog {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    since_seq: m.req_u64(11)?,
                })
            }
            MessageType::RefLogEntries => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::RefLogEntries {
                    entries: parse_bytes_list(m.req_value(10)?)?,
                })
            }
            MessageType::GetManifest => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::GetManifest {
                    manifest_id: ObjectId::from(m.req_bytes_fixed::<32>(10)?),
                })
            }
            MessageType::Manifest => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::Manifest {
                    manifest_bytes: m.req_bytes(10)?,
                })
            }
            MessageType::HaveChunks => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::HaveChunks {
                    chunk_ids: parse_id32_list(m.req_value(10)?)?,
                })
            }
            MessageType::GetChunks => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::GetChunks {
                    chunk_ids: parse_id32_list(m.req_value(10)?)?,
                })
            }
            MessageType::Chunk => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                let chunk_id = m.req_bytes_fixed::<32>(10)?;
                let stored = m.req_bytes(11)?;
                if stored.len() > MAX_CHUNK_FRAME_LEN {
                    return Err(ProtoError::FrameTooLarge);
                }
                Ok(Self::Chunk { chunk_id, stored })
            }
            MessageType::PutChunk => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                let chunk_id = m.req_bytes_fixed::<32>(10)?;
                let stored = m.req_bytes(11)?;
                if stored.len() > MAX_CHUNK_FRAME_LEN {
                    return Err(ProtoError::FrameTooLarge);
                }
                Ok(Self::PutChunk { chunk_id, stored })
            }
            MessageType::PutAck => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::PutAck {
                    chunk_id: m.req_bytes_fixed::<32>(10)?,
                    receipt_bytes: m.req_nullable_bytes(11)?,
                })
            }
            MessageType::ProposeRefUpdate => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::ProposeRefUpdate {
                    entry_bytes: m.req_bytes(10)?,
                })
            }
            MessageType::RefUpdateResult => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12, 13])?;
                Ok(Self::RefUpdateResult {
                    accepted: m.req_value(10)?.as_bool()?,
                    seq: m.req_u64(11)?,
                    sequenced_bytes: m.req_nullable_bytes(12)?,
                    error_code: parse_opt_err(m.req_value(13)?)?,
                })
            }
            MessageType::Challenge => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::Challenge {
                    chunk_id: m.req_bytes_fixed::<32>(10)?,
                    nonce: m.req_bytes_fixed::<32>(11)?,
                })
            }
            MessageType::ChallengeResponse => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::ChallengeResponse {
                    chunk_id: m.req_bytes_fixed::<32>(10)?,
                    answer: m.req_bytes_fixed::<32>(11)?,
                })
            }
            MessageType::DirectoryQuery => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::DirectoryQuery {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    chunk_ids: parse_id32_list(m.req_value(11)?)?,
                })
            }
            MessageType::DirectoryAnswer => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                let arr = m.req_array(10)?;
                let mut holdings = Vec::with_capacity(arr.len());
                for item in arr {
                    let mut pair = item.into_array()?;
                    if pair.len() != 2 {
                        return Err(ProtoError::InvalidPayload);
                    }
                    let cids = parse_id32_list(pair.pop().ok_or(ProtoError::InvalidPayload)?)?;
                    let nid = pair
                        .pop()
                        .ok_or(ProtoError::InvalidPayload)?
                        .as_bytes_fixed::<32>()?;
                    holdings.push((nid, cids));
                }
                Ok(Self::DirectoryAnswer { holdings })
            }
            MessageType::PublishKeyPackages => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12])?;
                Ok(Self::PublishKeyPackages {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    device_pubkey: m.req_bytes_fixed::<32>(11)?,
                    packages: parse_bytes_list(m.req_value(12)?)?,
                })
            }
            MessageType::GetKeyPackage => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::GetKeyPackage {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    target_device: m.req_bytes_fixed::<32>(11)?,
                })
            }
            MessageType::KeyPackageAnswer => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::KeyPackageAnswer {
                    key_package: m.req_nullable_bytes(10)?,
                })
            }
            MessageType::SubmitCommit => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12, 13])?;
                Ok(Self::SubmitCommit {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    source_epoch: m.req_u64(11)?,
                    commit_bytes: m.req_bytes(12)?,
                    welcome_bytes: m.req_nullable_bytes(13)?,
                })
            }
            MessageType::CommitResult => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12])?;
                Ok(Self::CommitResult {
                    accepted: m.req_value(10)?.as_bool()?,
                    new_epoch: m.req_u64(11)?,
                    error_code: parse_opt_err(m.req_value(12)?)?,
                })
            }
            MessageType::GetCommits => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12])?;
                let project_id = m.req_bytes_fixed::<16>(10)?;
                let since_epoch = m.req_u64(11)?;
                let limit = m.req_u16(12)?;
                if limit > MAX_GET_COMMITS_LIMIT {
                    return Err(ProtoError::CommitLimitExceeded(limit));
                }
                Ok(Self::GetCommits {
                    project_id,
                    since_epoch,
                    limit,
                })
            }
            MessageType::Commits => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::Commits {
                    commits: parse_bytes_list(m.req_value(10)?)?,
                })
            }
            MessageType::GetWelcome => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::GetWelcome {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    target_device: m.req_bytes_fixed::<32>(11)?,
                })
            }
            MessageType::Welcome => {
                let mut m = IntMap::from_cbor(value, &[10])?;
                Ok(Self::Welcome {
                    welcome_bytes: m.req_nullable_bytes(10)?,
                })
            }
            MessageType::SubmitProposal => {
                let mut m = IntMap::from_cbor(value, &[10, 11, 12])?;
                Ok(Self::SubmitProposal {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    epoch: m.req_u64(11)?,
                    proposal_bytes: m.req_bytes(12)?,
                })
            }
            MessageType::RedeemInvite => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::RedeemInvite {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    payload: m.req_bytes(11)?,
                })
            }
            MessageType::InviteAccepted => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::InviteAccepted {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    payload: m.req_bytes(11)?,
                })
            }
            MessageType::PolicyUpdate => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::PolicyUpdate {
                    project_id: m.req_bytes_fixed::<16>(10)?,
                    chain_bytes: parse_bytes_list(m.req_value(11)?)?,
                })
            }
            MessageType::Error => {
                let mut m = IntMap::from_cbor(value, &[10, 11])?;
                Ok(Self::Error {
                    code: WireErrorCode::from_u16(m.req_u16(10)?)?,
                    detail: m.req_text(11)?,
                })
            }
        }
    }
}

/// `/alpha/sync/1` canonical CBOR envelope `{0: msg_type, 1: request_id, 2: flags, 3: payload}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncEnvelope {
    pub request_id: u64,
    pub flags: u8,
    pub message: SyncMessage,
}

impl SyncEnvelope {
    /// Creates an envelope with `flags = 0`.
    #[must_use]
    pub const fn new(request_id: u64, message: SyncMessage) -> Self {
        Self {
            request_id,
            flags: 0,
            message,
        }
    }

    /// Encodes as `u32_be(len) || canonical_cbor(envelope)`, enforcing frame size and flag rules.
    pub fn encode_frame(&self) -> Result<Vec<u8>, ProtoError> {
        if (self.flags & !FLAG_OPTIONAL) != 0 {
            return Err(ProtoError::ReservedFlagsSet(self.flags));
        }
        let msg_type = self.message.msg_type();
        let payload_cbor = self.message.to_cbor()?;
        let env_cbor = CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::from(msg_type as u8)),
            (CborValue::Unsigned(1), CborValue::from(self.request_id)),
            (CborValue::Unsigned(2), CborValue::from(self.flags)),
            (CborValue::Unsigned(3), payload_cbor),
        ]);
        let body = encode_canonical(&env_cbor)?;
        let limit = match msg_type {
            MessageType::Chunk | MessageType::PutChunk => MAX_CHUNK_FRAME_LEN + 256,
            _ => MAX_FRAME_LEN,
        };
        if body.len() > limit {
            return Err(ProtoError::FrameTooLarge);
        }
        let len_u32 = u32::try_from(body.len()).map_err(|_| ProtoError::FrameTooLarge)?;
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&len_u32.to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Decodes a single complete length-prefixed frame (`u32_be(len) || canonical_cbor`).
    pub fn decode_frame(frame: &[u8]) -> Result<Self, ProtoError> {
        let (env, rest) = Self::read_next_frame(frame)?;
        if !rest.is_empty() {
            return Err(ProtoError::InvalidPayload);
        }
        Ok(env)
    }

    /// Reads the next length-prefixed frame from `buf`, returning `(envelope, remaining_slice)`.
    pub fn read_next_frame(buf: &[u8]) -> Result<(Self, &[u8]), ProtoError> {
        if buf.len() < 4 {
            return Err(ProtoError::TruncatedFrame);
        }
        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if len > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge);
        }
        let rest = &buf[4..];
        if rest.len() < len {
            return Err(ProtoError::TruncatedFrame);
        }
        let (body, tail) = rest.split_at(len);
        let decoded = decode_canonical(body)?;
        let mut map = IntMap::from_cbor(decoded, &[0, 1, 2, 3])?;
        let msg_type = MessageType::from_u8(map.req_u8(0)?)?;
        let limit = match msg_type {
            MessageType::Chunk | MessageType::PutChunk => MAX_CHUNK_FRAME_LEN + 256,
            _ => MAX_FRAME_LEN,
        };
        if len > limit {
            return Err(ProtoError::FrameTooLarge);
        }
        let request_id = map.req_u64(1)?;
        let flags = map.req_u8(2)?;
        if (flags & !FLAG_OPTIONAL) != 0 {
            return Err(ProtoError::ReservedFlagsSet(flags));
        }
        let payload = map.req_value(3)?;
        let message = SyncMessage::from_cbor(msg_type, payload)?;
        Ok((
            Self {
                request_id,
                flags,
                message,
            },
            tail,
        ))
    }
}
