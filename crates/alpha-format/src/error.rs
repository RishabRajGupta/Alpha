//! Format v1 error codes (`ALPHA-E-FORMAT-NNN`, `docs/protocols/format-v1.md` §2, §3, §6, §8).
//!
//! Error codes are never reused or renumbered once released.

use alpha_crypto::CryptoError;

/// Errors returned by `alpha-format`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// Unexpected end of input or malformed CBOR wire framing.
    #[error("ALPHA-E-FORMAT-001: malformed CBOR encoding or unexpected EOF")]
    MalformedCbor,

    /// Integer or length argument was not encoded in RFC 8949 §4.2.1 shortest form.
    #[error("ALPHA-E-FORMAT-002: non-shortest CBOR integer or length encoding")]
    NonShortestInteger,

    /// Map keys are not strictly sorted in bytewise lexicographic order of canonical CBOR bytes.
    #[error("ALPHA-E-FORMAT-003: unsorted CBOR map keys")]
    UnsortedMapKeys,

    /// Map contains duplicate keys.
    #[error("ALPHA-E-FORMAT-004: duplicate CBOR map key")]
    DuplicateMapKey,

    /// Floating-point values are forbidden anywhere in Alpha Format v1.
    #[error("ALPHA-E-FORMAT-005: floating-point values are forbidden")]
    FloatForbidden,

    /// CBOR semantic tags (major type 6) are forbidden in Alpha Format v1.
    #[error("ALPHA-E-FORMAT-006: CBOR tags are forbidden")]
    TagForbidden,

    /// Indefinite-length CBOR items and break codes are forbidden.
    #[error("ALPHA-E-FORMAT-007: indefinite-length CBOR items are forbidden")]
    IndefiniteLength,

    /// Unsupported CBOR simple value (only `false`, `true`, and `null` are allowed).
    #[error("ALPHA-E-FORMAT-008: unsupported CBOR simple value")]
    UnsupportedSimpleValue,

    /// Trailing bytes remained after decoding the root CBOR item.
    #[error("ALPHA-E-FORMAT-009: trailing bytes after root CBOR value")]
    TrailingBytes,

    /// Text string is not valid UTF-8.
    #[error("ALPHA-E-FORMAT-010: invalid UTF-8 in CBOR text string")]
    InvalidUtf8,

    /// Text string is not normalized to Unicode NFC.
    #[error("ALPHA-E-FORMAT-011: text is not Unicode NFC normalized")]
    NonNfcText,

    /// Container nesting depth exceeded `MAX_NESTING_DEPTH` (32).
    #[error("ALPHA-E-FORMAT-012: CBOR nesting depth exceeds limit of 32")]
    DepthLimitExceeded,

    /// Array or map item count exceeded `MAX_ARRAY_LEN` (1,000,000).
    #[error("ALPHA-E-FORMAT-013: CBOR collection length {0} exceeds limit of 1000000")]
    ArrayTooLarge(u64),

    /// Byte string length exceeded `MAX_BYTE_STRING_LEN` (8 MiB).
    #[error("ALPHA-E-FORMAT-014: CBOR byte string length {0} exceeds limit of 8388608")]
    ByteStringTooLarge(u64),

    /// Map contained an unknown required/envelope key `< 100`.
    #[error("ALPHA-E-FORMAT-015: unknown required CBOR map key {0} (< 100)")]
    UnknownRequiredKey(u64),

    /// Required field key was missing from an integer-keyed map.
    #[error("ALPHA-E-FORMAT-016: missing required field key {0}")]
    MissingField(u64),

    /// Field or root value had an unexpected CBOR type, integer range, or fixed byte length.
    #[error("ALPHA-E-FORMAT-017: invalid field type or value constraint")]
    InvalidFieldValue,

    /// Object envelope carried an unsupported major format version (`!= 1`).
    #[error("ALPHA-E-FORMAT-018: unsupported format major version {0}")]
    UnsupportedMajorVersion(u8),

    /// Unknown or mismatched object `kind` discriminant.
    #[error("ALPHA-E-FORMAT-019: invalid or mismatched object kind {0}")]
    InvalidObjectKind(u8),

    /// Schema-specific invariant violation (unsorted/duplicate tree entries, reserved bits, symlink NUL/length).
    #[error("ALPHA-E-FORMAT-020: object schema invariant violated")]
    SchemaInvariantViolation,

    /// Underlying cryptographic error during signing or strict verification.
    #[error("ALPHA-E-FORMAT-021: cryptographic verification failed: {0}")]
    Crypto(#[from] CryptoError),

    /// Unbuilt feature stub (`CLAUDE.md`).
    #[error("ALPHA-E-FORMAT-099: not implemented")]
    NotImplemented,
}
