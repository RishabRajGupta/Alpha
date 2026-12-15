//! Chunk errors. Codes live in the `FORMAT` area, range `1NN` (stored chunk form,
//! `docs/protocols/format-v1.md` §5). Codes are never reused or renumbered.

use alpha_crypto::CryptoError;

/// Errors returned by `alpha-chunker`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// Stored chunk does not start with magic `ALP1`.
    #[error("ALPHA-E-FORMAT-101: bad chunk magic")]
    BadMagic,
    /// Stored chunk carries an unsupported format major version.
    #[error("ALPHA-E-FORMAT-102: unsupported chunk format major version {0}")]
    UnsupportedMajorVersion(u8),
    /// Stored chunk carries an unsupported cryptographic suite id.
    #[error("ALPHA-E-FORMAT-103: unsupported chunk suite id {0}")]
    UnsupportedSuite(u16),
    /// Reserved flag bits (1..7) are non-zero.
    #[error("ALPHA-E-FORMAT-104: reserved chunk flag bits set ({0:#04x})")]
    ReservedFlagsSet(u8),
    /// Bucket code is not in `0..=4`.
    #[error("ALPHA-E-FORMAT-105: invalid chunk bucket code {0}")]
    InvalidBucket(u8),
    /// Stored chunk length does not equal `34 + bucket + 16`.
    #[error("ALPHA-E-FORMAT-106: invalid stored chunk length")]
    InvalidStoredLength,
    /// Chunk plaintext exceeds the largest bucket (1 MiB).
    #[error("ALPHA-E-FORMAT-107: chunk plaintext of {0} bytes exceeds 1 MiB")]
    PlaintextTooLarge(usize),
    /// A padding byte after the true chunk length is non-zero.
    #[error("ALPHA-E-FORMAT-108: non-zero chunk padding")]
    NonZeroPadding,
    /// Header nonce does not equal the synthetic nonce derived from the content key (ADR-0001).
    #[error("ALPHA-E-FORMAT-109: chunk nonce does not match content key")]
    NonceMismatch,
    /// Blinded chunk id does not match the stored bytes.
    #[error("ALPHA-E-FORMAT-110: chunk id mismatch")]
    ChunkIdMismatch,
    /// `ChunkRef` offset/length exceed the decrypted bucket.
    #[error("ALPHA-E-FORMAT-111: chunk reference out of bounds")]
    ChunkRefOutOfBounds,
    /// Underlying cryptographic failure.
    #[error("{0}")]
    Crypto(#[from] CryptoError),
}

impl ChunkError {
    /// Numeric `NNN` part of the `ALPHA-E-FORMAT-NNN` code (crypto errors return the
    /// `ALPHA-E-CRYPTO-NNN` number; see [`ChunkError::area`]).
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::BadMagic => 101,
            Self::UnsupportedMajorVersion(_) => 102,
            Self::UnsupportedSuite(_) => 103,
            Self::ReservedFlagsSet(_) => 104,
            Self::InvalidBucket(_) => 105,
            Self::InvalidStoredLength => 106,
            Self::PlaintextTooLarge(_) => 107,
            Self::NonZeroPadding => 108,
            Self::NonceMismatch => 109,
            Self::ChunkIdMismatch => 110,
            Self::ChunkRefOutOfBounds => 111,
            Self::Crypto(e) => e.code(),
        }
    }

    /// Error area: `"CRYPTO"` for wrapped crypto errors, otherwise `"FORMAT"`.
    #[must_use]
    pub const fn area(&self) -> &'static str {
        match self {
            Self::Crypto(_) => "CRYPTO",
            _ => "FORMAT",
        }
    }
}
