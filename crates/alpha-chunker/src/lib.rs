//! `alpha-chunker`: FastCDC content-defined chunking, padding buckets, and `ALP1`
//! keyed chunk sealing (`docs/protocols/format-v1.md` §4, §5; ADR-0001, ADR-0023).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`): `#![no_std]` + `alloc`,
//! `#![forbid(unsafe_code)]`, builds for `wasm32-unknown-unknown`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cdc;
pub mod error;
pub mod stored;

pub use cdc::{FastCdc, AVG_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
pub use error::ChunkError;
pub use stored::{
    open_chunk, parse_header, seal_chunk, verify_chunk_id, Bucket, ChunkHeader, SealedChunk,
    CHUNK_MAGIC, FLAG_PACKED, HEADER_LEN, TAG_LEN,
};
