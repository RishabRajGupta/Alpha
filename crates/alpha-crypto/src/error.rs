//! Stable `ALPHA-E-CRYPTO-NNN` error definitions (`docs/protocols/format-v1.md` §8).
//!
//! Error strings and variants never carry secret bytes, filenames, branch names,
//! or plaintext content.

/// Cryptographic suite identifier (`docs/protocols/format-v1.md` §3).
pub type SuiteId = u16;

/// Suite 1: BLAKE3, Ed25519 (strict), X25519, XChaCha20-Poly1305, HKDF-SHA256,
/// Argon2id, MLS `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
pub const SUITE_ID_V1: SuiteId = 1;

/// Errors returned by `alpha-crypto`. Codes follow `ALPHA-E-CRYPTO-NNN` and are
/// never reused or renumbered once released.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Unknown or unsupported cryptographic suite ID.
    #[error("ALPHA-E-CRYPTO-001: unsupported cryptographic suite id {0}")]
    UnsupportedSuite(SuiteId),

    /// Malformed public key, signature encoding, or invalid parameter length.
    #[error("ALPHA-E-CRYPTO-002: malformed cryptographic key or parameter encoding")]
    InvalidEncoding,

    /// AEAD encryption failure.
    #[error("ALPHA-E-CRYPTO-003: authenticated encryption failed")]
    AeadEncryptFailed,

    /// AEAD authentication tag or AAD verification failed on decrypt.
    #[error("ALPHA-E-CRYPTO-004: ciphertext authentication failed")]
    AeadAuthFailed,

    /// Strict Ed25519 signature verification failed.
    #[error("ALPHA-E-CRYPTO-005: signature verification failed")]
    SignatureInvalid,

    /// Domain-separation string is empty or contains an interior NUL byte.
    #[error("ALPHA-E-CRYPTO-006: invalid domain-separation string")]
    InvalidDomain,

    /// Requested HKDF output length exceeds RFC 5869 maximum (`255 * 32`).
    #[error("ALPHA-E-CRYPTO-007: invalid HKDF output length")]
    InvalidHkdfLength,

    /// Argon2id parameter validation or derivation error.
    #[error("ALPHA-E-CRYPTO-008: Argon2id key derivation failed")]
    Argon2Failed,

    /// X25519 key agreement produced a non-contributory (low-order / all-zero) shared secret.
    #[error("ALPHA-E-CRYPTO-009: non-contributory key agreement rejected")]
    NonContributoryKeyAgreement,

    /// Invalid BIP-39 recovery mnemonic or checksum mismatch.
    #[error("ALPHA-E-CRYPTO-010: invalid BIP-39 recovery mnemonic or checksum")]
    InvalidMnemonic,
}

impl CryptoError {
    /// Numeric `NNN` part of the `ALPHA-E-CRYPTO-NNN` code.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::UnsupportedSuite(_) => 1,
            Self::InvalidEncoding => 2,
            Self::AeadEncryptFailed => 3,
            Self::AeadAuthFailed => 4,
            Self::SignatureInvalid => 5,
            Self::InvalidDomain => 6,
            Self::InvalidHkdfLength => 7,
            Self::Argon2Failed => 8,
            Self::NonContributoryKeyAgreement => 9,
            Self::InvalidMnemonic => 10,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn code_matches_display_prefix() {
        let all = [
            CryptoError::UnsupportedSuite(7),
            CryptoError::InvalidEncoding,
            CryptoError::AeadEncryptFailed,
            CryptoError::AeadAuthFailed,
            CryptoError::SignatureInvalid,
            CryptoError::InvalidDomain,
            CryptoError::InvalidHkdfLength,
            CryptoError::Argon2Failed,
            CryptoError::NonContributoryKeyAgreement,
            CryptoError::InvalidMnemonic,
        ];
        for e in all {
            let prefix = format!("ALPHA-E-CRYPTO-{:03}:", e.code());
            assert!(format!("{e}").starts_with(&prefix), "{e}");
        }
    }
}
