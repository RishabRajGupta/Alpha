//! `ALP1` stored chunk form and keyed sealing (`docs/protocols/format-v1.md` §4, §5; `ADR-0001`).
//!
//! Stored wire layout:
//! - `0..4`: magic `ALP1`
//! - `4`: format major (`1`)
//! - `5`: format minor (`0`)
//! - `6..8`: `suite_id` big-endian (`1`)
//! - `8`: flags (`bit0`: packed small files; bits `1..7` reserved zero)
//! - `9`: bucket code (`0 = 64 KiB`, `1 = 128 KiB`, `2 = 256 KiB`, `3 = 512 KiB`, `4 = 1 MiB`)
//! - `10..34`: 24-byte synthetic nonce `BLAKE3_keyed(content_key, "alpha/v1/chunk-nonce")[0..24]`
//! - `34..34 + bucket + 16`: XChaCha20-Poly1305 ciphertext + tag with AAD = bytes `0..34`

use alloc::vec::Vec;

use alpha_crypto::{
    aead_decrypt, aead_encrypt, blake3_hash, ct_eq_bytes, derive_chunk_content_key,
    derive_chunk_id, derive_chunk_nonce, BlindIdKey, ContentKey, DedupSecret, Plaintext,
    POLY1305_TAG_LEN, SUITE_ID_V1, XCHACHA_NONCE_LEN,
};
use alpha_format::{ChunkRef, FORMAT_MAJOR_V1, FORMAT_MINOR_V1};

use crate::error::ChunkError;

/// Chunk magic (`ALP1`, `ADR-0022`).
pub const CHUNK_MAGIC: [u8; 4] = *b"ALP1";
/// Header length in bytes (`0..34`, also bound as the AEAD AAD).
pub const HEADER_LEN: usize = 34;
/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = POLY1305_TAG_LEN;
/// Flag bit 0: packed small files.
pub const FLAG_PACKED: u8 = 0x01;

/// Padding bucket (`docs/protocols/format-v1.md` §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Bucket {
    /// 64 KiB.
    K64 = 0,
    /// 128 KiB.
    K128 = 1,
    /// 256 KiB.
    K256 = 2,
    /// 512 KiB.
    K512 = 3,
    /// 1 MiB.
    M1 = 4,
}

impl Bucket {
    /// Parses a 1-byte wire bucket code (`0..=4`).
    pub fn from_code(code: u8) -> Result<Self, ChunkError> {
        match code {
            0 => Ok(Self::K64),
            1 => Ok(Self::K128),
            2 => Ok(Self::K256),
            3 => Ok(Self::K512),
            4 => Ok(Self::M1),
            other => Err(ChunkError::InvalidBucket(other)),
        }
    }

    /// Selects the smallest padding bucket capable of holding `len` plaintext bytes.
    pub fn for_len(len: usize) -> Result<Self, ChunkError> {
        if len <= 64 * 1024 {
            Ok(Self::K64)
        } else if len <= 128 * 1024 {
            Ok(Self::K128)
        } else if len <= 256 * 1024 {
            Ok(Self::K256)
        } else if len <= 512 * 1024 {
            Ok(Self::K512)
        } else if len <= 1024 * 1024 {
            Ok(Self::M1)
        } else {
            Err(ChunkError::PlaintextTooLarge(len))
        }
    }

    /// Padded plaintext capacity of this bucket in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::K64 => 64 * 1024,
            Self::K128 => 128 * 1024,
            Self::K256 => 256 * 1024,
            Self::K512 => 512 * 1024,
            Self::M1 => 1024 * 1024,
        }
    }

    /// Wire bucket code (`0..=4`).
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Parsed 34-byte `ALP1` stored-chunk header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkHeader {
    /// Flags byte (`bit0` = packed small files).
    pub flags: u8,
    /// Padding bucket.
    pub bucket: Bucket,
    /// 24-byte synthetic chunk nonce.
    pub nonce: [u8; XCHACHA_NONCE_LEN],
}

/// Parses and validates the 34-byte `ALP1` header and total stored chunk byte length.
pub fn parse_header(stored: &[u8]) -> Result<ChunkHeader, ChunkError> {
    if stored.len() < HEADER_LEN {
        return Err(ChunkError::InvalidStoredLength);
    }
    if stored[0..4] != CHUNK_MAGIC {
        return Err(ChunkError::BadMagic);
    }

    let major = stored[4];
    if major != FORMAT_MAJOR_V1 {
        return Err(ChunkError::UnsupportedMajorVersion(major));
    }
    let _minor = stored[5];

    let suite_id = u16::from_be_bytes([stored[6], stored[7]]);
    if suite_id != SUITE_ID_V1 {
        return Err(ChunkError::UnsupportedSuite(suite_id));
    }

    let flags = stored[8];
    if (flags & !FLAG_PACKED) != 0 {
        return Err(ChunkError::ReservedFlagsSet(flags));
    }

    let bucket = Bucket::from_code(stored[9])?;
    let expected_len = HEADER_LEN + bucket.size() + TAG_LEN;
    if stored.len() != expected_len {
        return Err(ChunkError::InvalidStoredLength);
    }

    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(&stored[10..HEADER_LEN]);

    Ok(ChunkHeader {
        flags,
        bucket,
        nonce,
    })
}

/// Result of sealing one chunk.
#[derive(Debug)]
pub struct SealedChunk {
    /// Full stored chunk bytes (`header || ciphertext || tag`).
    pub stored: Vec<u8>,
    /// Manifest reference (`chunk_id`, `content_key`, `offset = 0`, `length`).
    pub chunk_ref: ChunkRef,
}

/// Seals `plaintext` into a padded `ALP1` stored chunk using convergent epoch keys
/// (`docs/protocols/format-v1.md` §4, §5; `ADR-0001`).
pub fn seal_chunk(
    dedup: &DedupSecret,
    blind: &BlindIdKey,
    plaintext: &[u8],
    packed: bool,
) -> Result<SealedChunk, ChunkError> {
    let bucket = Bucket::for_len(plaintext.len())?;
    let length = u32::try_from(plaintext.len())
        .map_err(|_| ChunkError::PlaintextTooLarge(plaintext.len()))?;

    let plaintext_hash = blake3_hash(plaintext);
    let content_key = derive_chunk_content_key(dedup, &plaintext_hash);
    let nonce = derive_chunk_nonce(&content_key);
    let flags = if packed { FLAG_PACKED } else { 0 };

    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&CHUNK_MAGIC);
    header[4] = FORMAT_MAJOR_V1;
    header[5] = FORMAT_MINOR_V1;
    header[6..8].copy_from_slice(&SUITE_ID_V1.to_be_bytes());
    header[8] = flags;
    header[9] = bucket.code();
    header[10..HEADER_LEN].copy_from_slice(&nonce);

    let mut padded_buf = Vec::with_capacity(bucket.size());
    padded_buf.extend_from_slice(plaintext);
    padded_buf.resize(bucket.size(), 0u8);
    let padded = Plaintext::new(padded_buf);

    let ct_and_tag = aead_encrypt(
        SUITE_ID_V1,
        content_key.expose_secret(),
        &nonce,
        &header,
        &padded,
    )?;

    let mut stored = Vec::with_capacity(HEADER_LEN + ct_and_tag.len());
    stored.extend_from_slice(&header);
    stored.extend_from_slice(&ct_and_tag);

    let chunk_id = derive_chunk_id(blind, &stored);
    let chunk_ref = ChunkRef {
        chunk_id,
        content_key: *content_key.expose_secret(),
        offset: 0,
        length,
    };

    Ok(SealedChunk { stored, chunk_ref })
}

/// Opens and authenticates an `ALP1` stored chunk, verifies its synthetic nonce and zero padding,
/// and returns the slice addressed by `chunk_ref` wrapped in [`Plaintext`].
pub fn open_chunk(chunk_ref: &ChunkRef, stored: &[u8]) -> Result<Plaintext<Vec<u8>>, ChunkError> {
    let header = parse_header(stored)?;

    let start = usize::try_from(chunk_ref.offset).map_err(|_| ChunkError::ChunkRefOutOfBounds)?;
    let len = usize::try_from(chunk_ref.length).map_err(|_| ChunkError::ChunkRefOutOfBounds)?;
    let end = start
        .checked_add(len)
        .ok_or(ChunkError::ChunkRefOutOfBounds)?;
    if end > header.bucket.size() {
        return Err(ChunkError::ChunkRefOutOfBounds);
    }
    if (header.flags & FLAG_PACKED) == 0 && start != 0 {
        return Err(ChunkError::ChunkRefOutOfBounds);
    }

    let ck = ContentKey::from_bytes(chunk_ref.content_key);
    let expected_nonce = derive_chunk_nonce(&ck);
    if !ct_eq_bytes(&header.nonce, &expected_nonce) {
        return Err(ChunkError::NonceMismatch);
    }

    let decrypted = aead_decrypt(
        SUITE_ID_V1,
        ck.expose_secret(),
        &header.nonce,
        &stored[..HEADER_LEN],
        &stored[HEADER_LEN..],
    )?;

    let raw_pt = decrypted.expose_plaintext();
    if (header.flags & FLAG_PACKED) == 0 && raw_pt[end..].iter().any(|&b| b != 0) {
        return Err(ChunkError::NonZeroPadding);
    }

    Ok(Plaintext::new(raw_pt[start..end].to_vec()))
}

/// Verifies in constant time that `chunk_ref.chunk_id == BLAKE3_keyed(BlindIdKey, stored)`.
pub fn verify_chunk_id(
    blind: &BlindIdKey,
    chunk_ref: &ChunkRef,
    stored: &[u8],
) -> Result<(), ChunkError> {
    let expected = derive_chunk_id(blind, stored);
    if ct_eq_bytes(&chunk_ref.chunk_id, &expected) {
        Ok(())
    } else {
        Err(ChunkError::ChunkIdMismatch)
    }
}
