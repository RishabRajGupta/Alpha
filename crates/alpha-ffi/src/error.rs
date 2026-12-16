//! Error and status code mapping (`ALPHA-E-*`) across C ABI and WASM boundaries.

use core::ffi::CStr;

use alpha_chunker::ChunkError;
use alpha_crypto::CryptoError;
use alpha_format::FormatError;
use alpha_mls::spike::SpikeError;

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
        }
    }
}
