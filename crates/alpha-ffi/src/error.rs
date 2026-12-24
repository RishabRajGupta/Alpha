//! Error and status code mapping (`ALPHA-E-*`) across C ABI and WASM boundaries.

use core::ffi::CStr;

use alpha_authority::AuthorityError;
use alpha_chunker::ChunkError;
use alpha_collab::CollabError;
use alpha_crypto::CryptoError;
use alpha_format::FormatError;
use alpha_gov::GovError;
use alpha_mls::spike::SpikeError;
#[cfg(not(target_arch = "wasm32"))]
use alpha_net::NetError;
#[cfg(not(target_arch = "wasm32"))]
use alpha_node::NodeError;
use alpha_refs::RefsError;
#[cfg(not(target_arch = "wasm32"))]
use alpha_store::StoreError;
use alpha_vcs::VcsError;

use crate::AlphaStatus;

/// Unified boundary error mapping every failure cleanly to a static `ALPHA-E-*` code.
#[derive(Debug, thiserror::Error)]
pub enum FfiError {
    /// Null pointer passed across C ABI boundary.
    #[error("ALPHA-E-FFI-001: null pointer passed across FFI boundary")]
    NullPointer,
    /// Invalid, unknown, or already-freed opaque handle.
    #[error("ALPHA-E-FFI-002: invalid or freed opaque handle")]
    InvalidHandle,
    /// Invalid UTF-8 string across FFI boundary.
    #[error("ALPHA-E-FFI-003: invalid UTF-8 string across FFI boundary")]
    InvalidUtf8,
    /// Invalid FFI argument, index, or slice length.
    #[error("ALPHA-E-FFI-004: invalid FFI argument or buffer length")]
    InvalidArgument,
    /// Platform CSPRNG failure.
    #[error("ALPHA-E-FFI-005: platform CSPRNG failure")]
    RngFailed,
    /// Panic intercepted before crossing `extern "C"` boundary.
    #[error("ALPHA-E-FFI-098: panic caught at FFI boundary")]
    InternalPanic,
    /// Unbuilt feature stub (`CLAUDE.md` exit code 6).
    #[error("ALPHA-E-FFI-099: not implemented")]
    NotImplemented,
    /// Underlying `alpha-crypto` failure (`ALPHA-E-CRYPTO-NNN`).
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    /// Underlying `alpha-format` failure (`ALPHA-E-FORMAT-NNN`).
    #[error("{0}")]
    Format(#[from] FormatError),
    /// Underlying `alpha-chunker` failure (`ALPHA-E-FORMAT-1NN` or `ALPHA-E-CRYPTO-NNN`).
    #[error("{0}")]
    Chunk(#[from] ChunkError),
    /// Underlying `alpha-mls` failure (`ALPHA-E-CRYPTO-900`).
    #[error("{0}")]
    Mls(#[from] SpikeError),
    /// Underlying `alpha-vcs` failure (`ALPHA-E-REPO-NNN`).
    #[error("{0}")]
    Vcs(#[from] VcsError),
    /// Underlying `alpha-refs` failure (`ALPHA-E-REFS-NNN`).
    #[error("{0}")]
    Refs(#[from] RefsError),
    /// Underlying `alpha-store` failure (`ALPHA-E-STORE-NNN`).
    #[cfg(not(target_arch = "wasm32"))]
    #[error("{0}")]
    Store(#[from] StoreError),
    /// Underlying `alpha-authority` failure (`ALPHA-E-GOV-NNN`).
    #[error("{0}")]
    Authority(#[from] AuthorityError),
    /// Underlying `alpha-node` failure (`ALPHA-E-NODE-NNN`).
    #[cfg(not(target_arch = "wasm32"))]
    #[error("{0}")]
    Node(#[from] NodeError),
    /// Underlying `alpha-net` failure (`ALPHA-E-NET-NNN`).
    #[cfg(not(target_arch = "wasm32"))]
    #[error("{0}")]
    Net(#[from] NetError),
    /// Underlying `alpha-collab` failure (`ALPHA-E-COLLAB-NNN`).
    #[error("{0}")]
    Collab(#[from] CollabError),
    /// Underlying `alpha-gov` failure (`ALPHA-E-GOV-NNN`).
    #[error("{0}")]
    Gov(#[from] GovError),
}

const fn crypto_code_cstr(err: &CryptoError) -> &'static CStr {
    match err {
        CryptoError::UnsupportedSuite(_) => c"ALPHA-E-CRYPTO-001",
        CryptoError::InvalidEncoding => c"ALPHA-E-CRYPTO-002",
        CryptoError::AeadEncryptFailed => c"ALPHA-E-CRYPTO-003",
        CryptoError::AeadAuthFailed => c"ALPHA-E-CRYPTO-004",
        CryptoError::SignatureInvalid => c"ALPHA-E-CRYPTO-005",
        CryptoError::InvalidDomain => c"ALPHA-E-CRYPTO-006",
        CryptoError::InvalidHkdfLength => c"ALPHA-E-CRYPTO-007",
        CryptoError::Argon2Failed => c"ALPHA-E-CRYPTO-008",
        CryptoError::NonContributoryKeyAgreement => c"ALPHA-E-CRYPTO-009",
        CryptoError::InvalidMnemonic => c"ALPHA-E-CRYPTO-010",
    }
}

const fn crypto_code_str(err: &CryptoError) -> &'static str {
    match err {
        CryptoError::UnsupportedSuite(_) => "ALPHA-E-CRYPTO-001",
        CryptoError::InvalidEncoding => "ALPHA-E-CRYPTO-002",
        CryptoError::AeadEncryptFailed => "ALPHA-E-CRYPTO-003",
        CryptoError::AeadAuthFailed => "ALPHA-E-CRYPTO-004",
        CryptoError::SignatureInvalid => "ALPHA-E-CRYPTO-005",
        CryptoError::InvalidDomain => "ALPHA-E-CRYPTO-006",
        CryptoError::InvalidHkdfLength => "ALPHA-E-CRYPTO-007",
        CryptoError::Argon2Failed => "ALPHA-E-CRYPTO-008",
        CryptoError::NonContributoryKeyAgreement => "ALPHA-E-CRYPTO-009",
        CryptoError::InvalidMnemonic => "ALPHA-E-CRYPTO-010",
    }
}

const fn format_code_cstr(err: &FormatError) -> &'static CStr {
    match err {
        FormatError::MalformedCbor => c"ALPHA-E-FORMAT-001",
        FormatError::NonShortestInteger => c"ALPHA-E-FORMAT-002",
        FormatError::UnsortedMapKeys => c"ALPHA-E-FORMAT-003",
        FormatError::DuplicateMapKey => c"ALPHA-E-FORMAT-004",
        FormatError::FloatForbidden => c"ALPHA-E-FORMAT-005",
        FormatError::TagForbidden => c"ALPHA-E-FORMAT-006",
        FormatError::IndefiniteLength => c"ALPHA-E-FORMAT-007",
        FormatError::UnsupportedSimpleValue => c"ALPHA-E-FORMAT-008",
        FormatError::TrailingBytes => c"ALPHA-E-FORMAT-009",
        FormatError::InvalidUtf8 => c"ALPHA-E-FORMAT-010",
        FormatError::NonNfcText => c"ALPHA-E-FORMAT-011",
        FormatError::DepthLimitExceeded => c"ALPHA-E-FORMAT-012",
        FormatError::ArrayTooLarge(_) => c"ALPHA-E-FORMAT-013",
        FormatError::ByteStringTooLarge(_) => c"ALPHA-E-FORMAT-014",
        FormatError::UnknownRequiredKey(_) => c"ALPHA-E-FORMAT-015",
        FormatError::MissingField(_) => c"ALPHA-E-FORMAT-016",
        FormatError::InvalidFieldValue => c"ALPHA-E-FORMAT-017",
        FormatError::UnsupportedMajorVersion(_) => c"ALPHA-E-FORMAT-018",
        FormatError::InvalidObjectKind(_) => c"ALPHA-E-FORMAT-019",
        FormatError::SchemaInvariantViolation => c"ALPHA-E-FORMAT-020",
        FormatError::Crypto(_) => c"ALPHA-E-FORMAT-021",
        FormatError::NotImplemented => c"ALPHA-E-FORMAT-099",
    }
}

const fn format_code_str(err: &FormatError) -> &'static str {
    match err {
        FormatError::MalformedCbor => "ALPHA-E-FORMAT-001",
        FormatError::NonShortestInteger => "ALPHA-E-FORMAT-002",
        FormatError::UnsortedMapKeys => "ALPHA-E-FORMAT-003",
        FormatError::DuplicateMapKey => "ALPHA-E-FORMAT-004",
        FormatError::FloatForbidden => "ALPHA-E-FORMAT-005",
        FormatError::TagForbidden => "ALPHA-E-FORMAT-006",
        FormatError::IndefiniteLength => "ALPHA-E-FORMAT-007",
        FormatError::UnsupportedSimpleValue => "ALPHA-E-FORMAT-008",
        FormatError::TrailingBytes => "ALPHA-E-FORMAT-009",
        FormatError::InvalidUtf8 => "ALPHA-E-FORMAT-010",
        FormatError::NonNfcText => "ALPHA-E-FORMAT-011",
        FormatError::DepthLimitExceeded => "ALPHA-E-FORMAT-012",
        FormatError::ArrayTooLarge(_) => "ALPHA-E-FORMAT-013",
        FormatError::ByteStringTooLarge(_) => "ALPHA-E-FORMAT-014",
        FormatError::UnknownRequiredKey(_) => "ALPHA-E-FORMAT-015",
        FormatError::MissingField(_) => "ALPHA-E-FORMAT-016",
        FormatError::InvalidFieldValue => "ALPHA-E-FORMAT-017",
        FormatError::UnsupportedMajorVersion(_) => "ALPHA-E-FORMAT-018",
        FormatError::InvalidObjectKind(_) => "ALPHA-E-FORMAT-019",
        FormatError::SchemaInvariantViolation => "ALPHA-E-FORMAT-020",
        FormatError::Crypto(_) => "ALPHA-E-FORMAT-021",
        FormatError::NotImplemented => "ALPHA-E-FORMAT-099",
    }
}

const fn chunk_code_cstr(err: &ChunkError) -> &'static CStr {
    match err {
        ChunkError::BadMagic => c"ALPHA-E-FORMAT-101",
        ChunkError::UnsupportedMajorVersion(_) => c"ALPHA-E-FORMAT-102",
        ChunkError::UnsupportedSuite(_) => c"ALPHA-E-FORMAT-103",
        ChunkError::ReservedFlagsSet(_) => c"ALPHA-E-FORMAT-104",
        ChunkError::InvalidBucket(_) => c"ALPHA-E-FORMAT-105",
        ChunkError::InvalidStoredLength => c"ALPHA-E-FORMAT-106",
        ChunkError::PlaintextTooLarge(_) => c"ALPHA-E-FORMAT-107",
        ChunkError::NonZeroPadding => c"ALPHA-E-FORMAT-108",
        ChunkError::NonceMismatch => c"ALPHA-E-FORMAT-109",
        ChunkError::ChunkIdMismatch => c"ALPHA-E-FORMAT-110",
        ChunkError::ChunkRefOutOfBounds => c"ALPHA-E-FORMAT-111",
        ChunkError::Crypto(e) => crypto_code_cstr(e),
    }
}

const fn chunk_code_str(err: &ChunkError) -> &'static str {
    match err {
        ChunkError::BadMagic => "ALPHA-E-FORMAT-101",
        ChunkError::UnsupportedMajorVersion(_) => "ALPHA-E-FORMAT-102",
        ChunkError::UnsupportedSuite(_) => "ALPHA-E-FORMAT-103",
        ChunkError::ReservedFlagsSet(_) => "ALPHA-E-FORMAT-104",
        ChunkError::InvalidBucket(_) => "ALPHA-E-FORMAT-105",
        ChunkError::InvalidStoredLength => "ALPHA-E-FORMAT-106",
        ChunkError::PlaintextTooLarge(_) => "ALPHA-E-FORMAT-107",
        ChunkError::NonZeroPadding => "ALPHA-E-FORMAT-108",
        ChunkError::NonceMismatch => "ALPHA-E-FORMAT-109",
        ChunkError::ChunkIdMismatch => "ALPHA-E-FORMAT-110",
        ChunkError::ChunkRefOutOfBounds => "ALPHA-E-FORMAT-111",
        ChunkError::Crypto(e) => crypto_code_str(e),
    }
}

impl FfiError {
    /// Coarse C ABI status code corresponding to this error.
    #[must_use]
    pub const fn status(&self) -> AlphaStatus {
        match self {
            Self::NullPointer => AlphaStatus::FfiNullPointer,
            Self::InvalidHandle => AlphaStatus::FfiInvalidHandle,
            Self::InvalidUtf8 => AlphaStatus::FfiInvalidUtf8,
            Self::InvalidArgument => AlphaStatus::FfiInvalidArgument,
            Self::RngFailed => AlphaStatus::FfiRngFailed,
            Self::InternalPanic => AlphaStatus::InternalPanic,
            Self::NotImplemented | Self::Format(FormatError::NotImplemented) => {
                AlphaStatus::NotImplemented
            }
            Self::Crypto(_) | Self::Chunk(ChunkError::Crypto(_)) => AlphaStatus::CryptoError,
            Self::Format(_) => AlphaStatus::FormatError,
            Self::Chunk(_) => AlphaStatus::ChunkError,
            Self::Mls(_) => AlphaStatus::MlsError,
            Self::Vcs(_) => AlphaStatus::RepoError,
            Self::Refs(_) => AlphaStatus::RefsError,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Store(_) => AlphaStatus::StoreError,
            Self::Authority(_) => AlphaStatus::AuthorityError,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Node(_) => AlphaStatus::NodeError,
            #[cfg(not(target_arch = "wasm32"))]
            Self::Net(_) => AlphaStatus::NetError,
            Self::Collab(_) => AlphaStatus::CollabError,
            Self::Gov(_) => AlphaStatus::GovError,
        }
    }

    /// Exact static `ALPHA-E-<AREA>-<NNN>` error code string.
    #[must_use]
    pub const fn code_str(&self) -> &'static str {
        match self {
            Self::NullPointer => "ALPHA-E-FFI-001",
            Self::InvalidHandle => "ALPHA-E-FFI-002",
            Self::InvalidUtf8 => "ALPHA-E-FFI-003",
            Self::InvalidArgument => "ALPHA-E-FFI-004",
            Self::RngFailed => "ALPHA-E-FFI-005",
            Self::InternalPanic => "ALPHA-E-FFI-098",
            Self::NotImplemented => "ALPHA-E-FFI-099",
            Self::Crypto(e) => crypto_code_str(e),
            Self::Format(e) => format_code_str(e),
            Self::Chunk(e) => chunk_code_str(e),
            Self::Mls(SpikeError::Step(_)) => "ALPHA-E-CRYPTO-900",
            Self::Vcs(e) => vcs_code_str(e),
            Self::Refs(e) => refs_code_str(e),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Store(e) => store_code_str(e),
            Self::Authority(_) => "ALPHA-E-GOV-001",
            #[cfg(not(target_arch = "wasm32"))]
            Self::Node(_) => "ALPHA-E-NODE-001",
            #[cfg(not(target_arch = "wasm32"))]
            Self::Net(_) => "ALPHA-E-NET-001",
            Self::Collab(e) => collab_code_str(e),
            Self::Gov(e) => gov_code_str(e),
        }
    }

    /// Exact static NUL-terminated `ALPHA-E-<AREA>-<NNN>` C string.
    #[must_use]
    pub const fn code_cstr(&self) -> &'static CStr {
        match self {
            Self::NullPointer => c"ALPHA-E-FFI-001",
            Self::InvalidHandle => c"ALPHA-E-FFI-002",
            Self::InvalidUtf8 => c"ALPHA-E-FFI-003",
            Self::InvalidArgument => c"ALPHA-E-FFI-004",
            Self::RngFailed => c"ALPHA-E-FFI-005",
            Self::InternalPanic => c"ALPHA-E-FFI-098",
            Self::NotImplemented => c"ALPHA-E-FFI-099",
            Self::Crypto(e) => crypto_code_cstr(e),
            Self::Format(e) => format_code_cstr(e),
            Self::Chunk(e) => chunk_code_cstr(e),
            Self::Mls(SpikeError::Step(_)) => c"ALPHA-E-CRYPTO-900",
            Self::Vcs(e) => vcs_code_cstr(e),
            Self::Refs(e) => refs_code_cstr(e),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Store(e) => store_code_cstr(e),
            Self::Authority(_) => c"ALPHA-E-GOV-001",
            #[cfg(not(target_arch = "wasm32"))]
            Self::Node(_) => c"ALPHA-E-NODE-001",
            #[cfg(not(target_arch = "wasm32"))]
            Self::Net(_) => c"ALPHA-E-NET-001",
            Self::Collab(e) => collab_code_cstr(e),
            Self::Gov(e) => gov_code_cstr(e),
        }
    }
}

const fn vcs_code_str(err: &VcsError) -> &'static str {
    match err {
        VcsError::ObjectNotFound(_) => "ALPHA-E-REPO-001",
        VcsError::ChunkNotFound => "ALPHA-E-REPO-002",
        VcsError::InvalidPath => "ALPHA-E-REPO-003",
        VcsError::SymlinkEscape => "ALPHA-E-REPO-004",
        VcsError::UnexpectedObjectKind => "ALPHA-E-REPO-005",
        VcsError::IntegrityMismatch => "ALPHA-E-REPO-006",
        VcsError::UnresolvedConflict => "ALPHA-E-REPO-007",
        VcsError::Storage(_) => "ALPHA-E-REPO-008",
        VcsError::Format(_) => "ALPHA-E-REPO-009",
        VcsError::Chunk(_) => "ALPHA-E-REPO-010",
        VcsError::Crypto(_) => "ALPHA-E-REPO-011",
        VcsError::NotImplemented => "ALPHA-E-REPO-099",
    }
}

const fn vcs_code_cstr(err: &VcsError) -> &'static CStr {
    match err {
        VcsError::ObjectNotFound(_) => c"ALPHA-E-REPO-001",
        VcsError::ChunkNotFound => c"ALPHA-E-REPO-002",
        VcsError::InvalidPath => c"ALPHA-E-REPO-003",
        VcsError::SymlinkEscape => c"ALPHA-E-REPO-004",
        VcsError::UnexpectedObjectKind => c"ALPHA-E-REPO-005",
        VcsError::IntegrityMismatch => c"ALPHA-E-REPO-006",
        VcsError::UnresolvedConflict => c"ALPHA-E-REPO-007",
        VcsError::Storage(_) => c"ALPHA-E-REPO-008",
        VcsError::Format(_) => c"ALPHA-E-REPO-009",
        VcsError::Chunk(_) => c"ALPHA-E-REPO-010",
        VcsError::Crypto(_) => c"ALPHA-E-REPO-011",
        VcsError::NotImplemented => c"ALPHA-E-REPO-099",
    }
}

const fn refs_code_str(err: &RefsError) -> &'static str {
    match err {
        RefsError::RefNotFound => "ALPHA-E-REFS-001",
        RefsError::RefAlreadyExists => "ALPHA-E-REFS-002",
        RefsError::CasMismatch => "ALPHA-E-REFS-003",
        RefsError::InvalidSequence => "ALPHA-E-REFS-004",
        RefsError::PrevHashMismatch => "ALPHA-E-REFS-005",
        RefsError::ProjectIdMismatch => "ALPHA-E-REFS-006",
        RefsError::StaleEpoch => "ALPHA-E-REFS-007",
        RefsError::TimestampSkew => "ALPHA-E-REFS-008",
        RefsError::EpochNotFound(_) => "ALPHA-E-REFS-009",
        RefsError::InvalidRefMeta => "ALPHA-E-REFS-010",
        RefsError::InvalidRefName => "ALPHA-E-REFS-011",
        RefsError::InsufficientAuthorityQuorum => "ALPHA-E-REFS-012",
        RefsError::Storage(_) => "ALPHA-E-REFS-013",
        RefsError::Format(_) => "ALPHA-E-REFS-014",
        RefsError::Crypto(_) => "ALPHA-E-REFS-015",
        RefsError::RollbackDetected => "ALPHA-E-REFS-016",
        RefsError::MemberGapDetected => "ALPHA-E-REFS-017",
        RefsError::AuthorityDisagreement => "ALPHA-E-REFS-018",
        RefsError::NotImplemented => "ALPHA-E-REFS-099",
    }
}

const fn refs_code_cstr(err: &RefsError) -> &'static CStr {
    match err {
        RefsError::RefNotFound => c"ALPHA-E-REFS-001",
        RefsError::RefAlreadyExists => c"ALPHA-E-REFS-002",
        RefsError::CasMismatch => c"ALPHA-E-REFS-003",
        RefsError::InvalidSequence => c"ALPHA-E-REFS-004",
        RefsError::PrevHashMismatch => c"ALPHA-E-REFS-005",
        RefsError::ProjectIdMismatch => c"ALPHA-E-REFS-006",
        RefsError::StaleEpoch => c"ALPHA-E-REFS-007",
        RefsError::TimestampSkew => c"ALPHA-E-REFS-008",
        RefsError::EpochNotFound(_) => c"ALPHA-E-REFS-009",
        RefsError::InvalidRefMeta => c"ALPHA-E-REFS-010",
        RefsError::InvalidRefName => c"ALPHA-E-REFS-011",
        RefsError::InsufficientAuthorityQuorum => c"ALPHA-E-REFS-012",
        RefsError::Storage(_) => c"ALPHA-E-REFS-013",
        RefsError::Format(_) => c"ALPHA-E-REFS-014",
        RefsError::Crypto(_) => c"ALPHA-E-REFS-015",
        RefsError::RollbackDetected => c"ALPHA-E-REFS-016",
        RefsError::MemberGapDetected => c"ALPHA-E-REFS-017",
        RefsError::AuthorityDisagreement => c"ALPHA-E-REFS-018",
        RefsError::NotImplemented => c"ALPHA-E-REFS-099",
    }
}

#[cfg(not(target_arch = "wasm32"))]
const fn store_code_str(err: &StoreError) -> &'static str {
    match err {
        StoreError::Io => "ALPHA-E-STORE-001",
        StoreError::NotARepository => "ALPHA-E-STORE-002",
        StoreError::UnsupportedRepoFormat => "ALPHA-E-STORE-003",
        StoreError::RepoAlreadyExists => "ALPHA-E-STORE-004",
        StoreError::CorruptStoreEntry => "ALPHA-E-STORE-005",
        StoreError::KeyStoreAuthFailed => "ALPHA-E-STORE-006",
        StoreError::InvalidBundle => "ALPHA-E-STORE-007",
        StoreError::SingleCopyRiskNotAccepted => "ALPHA-E-STORE-008",
        StoreError::Vcs(_) => "ALPHA-E-STORE-009",
        StoreError::Refs(_) => "ALPHA-E-STORE-010",
        StoreError::Format(_) => "ALPHA-E-STORE-011",
        StoreError::Chunk(_) => "ALPHA-E-STORE-012",
        StoreError::Crypto(_) => "ALPHA-E-STORE-013",
        StoreError::InvalidPolicy(_) => "ALPHA-E-STORE-014",
        StoreError::NotImplemented => "ALPHA-E-STORE-099",
    }
}

#[cfg(not(target_arch = "wasm32"))]
const fn store_code_cstr(err: &StoreError) -> &'static CStr {
    match err {
        StoreError::Io => c"ALPHA-E-STORE-001",
        StoreError::NotARepository => c"ALPHA-E-STORE-002",
        StoreError::UnsupportedRepoFormat => c"ALPHA-E-STORE-003",
        StoreError::RepoAlreadyExists => c"ALPHA-E-STORE-004",
        StoreError::CorruptStoreEntry => c"ALPHA-E-STORE-005",
        StoreError::KeyStoreAuthFailed => c"ALPHA-E-STORE-006",
        StoreError::InvalidBundle => c"ALPHA-E-STORE-007",
        StoreError::SingleCopyRiskNotAccepted => c"ALPHA-E-STORE-008",
        StoreError::Vcs(_) => c"ALPHA-E-STORE-009",
        StoreError::Refs(_) => c"ALPHA-E-STORE-010",
        StoreError::Format(_) => c"ALPHA-E-STORE-011",
        StoreError::Chunk(_) => c"ALPHA-E-STORE-012",
        StoreError::Crypto(_) => c"ALPHA-E-STORE-013",
        StoreError::InvalidPolicy(_) => c"ALPHA-E-STORE-014",
        StoreError::NotImplemented => c"ALPHA-E-STORE-099",
    }
}

const fn collab_code_str(err: &CollabError) -> &'static str {
    match err {
        CollabError::Crypto(_) => "ALPHA-E-COLLAB-001",
        CollabError::Format(_) => "ALPHA-E-COLLAB-002",
        CollabError::GrantExpired => "ALPHA-E-COLLAB-003",
        CollabError::DownloadQuotaExceeded => "ALPHA-E-COLLAB-004",
        CollabError::GrantRecipientMismatch => "ALPHA-E-COLLAB-005",
        CollabError::InboxAuthFailed => "ALPHA-E-COLLAB-006",
        CollabError::NotImplemented => "ALPHA-E-COLLAB-099",
    }
}

const fn collab_code_cstr(err: &CollabError) -> &'static CStr {
    match err {
        CollabError::Crypto(_) => c"ALPHA-E-COLLAB-001",
        CollabError::Format(_) => c"ALPHA-E-COLLAB-002",
        CollabError::GrantExpired => c"ALPHA-E-COLLAB-003",
        CollabError::DownloadQuotaExceeded => c"ALPHA-E-COLLAB-004",
        CollabError::GrantRecipientMismatch => c"ALPHA-E-COLLAB-005",
        CollabError::InboxAuthFailed => c"ALPHA-E-COLLAB-006",
        CollabError::NotImplemented => c"ALPHA-E-COLLAB-099",
    }
}

const fn gov_code_str(err: &GovError) -> &'static str {
    match err {
        GovError::Crypto(_) => "ALPHA-E-GOV-001",
        GovError::Format(_) => "ALPHA-E-GOV-002",
        GovError::InsufficientApprovals { .. } => "ALPHA-E-GOV-003",
        GovError::DuplicateApprover => "ALPHA-E-GOV-004",
        GovError::InsufficientRank => "ALPHA-E-GOV-005",
        GovError::TargetMismatch => "ALPHA-E-GOV-006",
        GovError::RequiredCheckMissing(_) => "ALPHA-E-GOV-007",
        GovError::CheckNotPassed(_) => "ALPHA-E-GOV-008",
        GovError::UntrustedSigner => "ALPHA-E-GOV-009",
        GovError::AuditChainBroken => "ALPHA-E-GOV-010",
        GovError::NotImplemented => "ALPHA-E-GOV-099",
    }
}

const fn gov_code_cstr(err: &GovError) -> &'static CStr {
    match err {
        GovError::Crypto(_) => c"ALPHA-E-GOV-001",
        GovError::Format(_) => c"ALPHA-E-GOV-002",
        GovError::InsufficientApprovals { .. } => c"ALPHA-E-GOV-003",
        GovError::DuplicateApprover => c"ALPHA-E-GOV-004",
        GovError::InsufficientRank => c"ALPHA-E-GOV-005",
        GovError::TargetMismatch => c"ALPHA-E-GOV-006",
        GovError::RequiredCheckMissing(_) => c"ALPHA-E-GOV-007",
        GovError::CheckNotPassed(_) => c"ALPHA-E-GOV-008",
        GovError::UntrustedSigner => c"ALPHA-E-GOV-009",
        GovError::AuditChainBroken => c"ALPHA-E-GOV-010",
        GovError::NotImplemented => c"ALPHA-E-GOV-099",
    }
}
