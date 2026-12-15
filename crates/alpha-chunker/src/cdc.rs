//! FastCDC content-defined chunking (`docs/protocols/format-v1.md` §5).
//!
//! Fixed Format v1 parameters:
//! - `MIN_CHUNK_SIZE = 64 KiB`
//! - `AVG_CHUNK_SIZE = 256 KiB`
//! - `MAX_CHUNK_SIZE = 1 MiB`

use alloc::vec::Vec;
use core::ops::Range;

use alpha_crypto::blake3_hash;

/// Minimum chunk size (64 KiB, fixed in format v1).
pub const MIN_CHUNK_SIZE: usize = 64 * 1024;
/// Target average chunk size (256 KiB, fixed in format v1).
pub const AVG_CHUNK_SIZE: usize = 256 * 1024;
/// Maximum chunk size (1 MiB, fixed in format v1).
pub const MAX_CHUNK_SIZE: usize = 1024 * 1024;

/// Rolling-hash window size in bytes (`u64` left-shifts 1 bit per byte).
const GEAR_WINDOW: usize = 64;

/// Normalized FastCDC masks centered on `AVG_CHUNK_SIZE = 2^18` (NC-1):
/// - `MASK_S` (19 upper bits) applies before `AVG_CHUNK_SIZE`.
/// - `MASK_L` (17 upper bits, strict subset of `MASK_S`) applies from `AVG_CHUNK_SIZE` to `MAX_CHUNK_SIZE`.
const MASK_S: u64 = 0xffff_e000_0000_0000;
const MASK_L: u64 = 0xffff_8000_0000_0000;

/// Domain seed used to derive the deterministic Format v1 256-entry 64-bit gear table.
const GEAR_SEED_PREFIX: &[u8] = b"alpha/v1/fastcdc-gear";

fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut block_input = [0u8; 22];
    block_input[..21].copy_from_slice(GEAR_SEED_PREFIX);

    let mut idx = 0usize;
    let mut block = 0u8;
    while idx < 256 {
        block_input[21] = block;
        let digest = blake3_hash(&block_input);
        let mut lane = 0usize;
        while lane < 4 {
            let off = lane * 8;
            table[idx + lane] = u64::from_le_bytes([
                digest[off],
                digest[off + 1],
                digest[off + 2],
                digest[off + 3],
                digest[off + 4],
                digest[off + 5],
                digest[off + 6],
                digest[off + 7],
            ]);
            lane += 1;
        }
        idx += 4;
        block = block.wrapping_add(1);
    }
    table
}

/// FastCDC chunker with the deterministic Format v1 gear table.
#[derive(Clone, Debug)]
pub struct FastCdc {
    gear: [u64; 256],
}

impl Default for FastCdc {
    fn default() -> Self {
        Self::new()
    }
}

impl FastCdc {
    /// Builds the Format v1 FastCDC chunker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            gear: build_gear_table(),
        }
    }

    /// Returns the 256-entry 64-bit gear table.
    #[must_use]
    pub const fn gear_table(&self) -> &[u64; 256] {
        &self.gear
    }

    /// Returns the byte length of the next chunk starting at `&data[0..]`.
    #[must_use]
    pub fn cut_point(&self, data: &[u8]) -> usize {
        let len = data.len();
        if len <= MIN_CHUNK_SIZE {
            return len;
        }

        let end = len.min(MAX_CHUNK_SIZE);
        let center = AVG_CHUNK_SIZE.min(end);

        // Warm the 64-byte rolling gear state immediately before `MIN_CHUNK_SIZE`
        // so fingerprints at `>= MIN_CHUNK_SIZE` depend purely on local content.
        let mut fp = 0u64;
        let warm_start = MIN_CHUNK_SIZE - GEAR_WINDOW;
        for &b in &data[warm_start..MIN_CHUNK_SIZE] {
            fp = (fp << 1).wrapping_add(self.gear[usize::from(b)]);
        }

        for (offset, &b) in data[MIN_CHUNK_SIZE..center].iter().enumerate() {
            fp = (fp << 1).wrapping_add(self.gear[usize::from(b)]);
            if (fp & MASK_S) == 0 {
                return MIN_CHUNK_SIZE + offset + 1;
            }
        }

        for (offset, &b) in data[center..end].iter().enumerate() {
            fp = (fp << 1).wrapping_add(self.gear[usize::from(b)]);
            if (fp & MASK_L) == 0 {
                return center + offset + 1;
            }
        }

        end
    }

    /// Splits `data` into contiguous, non-empty chunk byte ranges covering `0..data.len()`.
    #[must_use]
    pub fn chunk_ranges(&self, data: &[u8]) -> Vec<Range<usize>> {
        let mut ranges = Vec::new();
        let mut offset = 0usize;
        while offset < data.len() {
            let cut = self.cut_point(&data[offset..]);
            let next = offset + cut;
            ranges.push(offset..next);
            offset = next;
        }
        ranges
    }
}
