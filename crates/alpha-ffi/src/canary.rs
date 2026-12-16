//! Log-scrub and untrusted-storage canary harness (P0-9, `CLAUDE.md`).
//!
//! Enforces Alpha's non-negotiable privacy invariant across tests and diagnostics:
//! secrets, filenames, branch names, commit messages, and plaintext content must
//! never appear (raw or hex-encoded) in logs, errors, telemetry, or untrusted storage.

use core::fmt;
use zeroize::Zeroize;

/// Privacy category protected by Alpha's non-negotiable log/storage rules (`CLAUDE.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryCategory {
    /// Secret keys, passphrases, MLS exporter secrets, or per-chunk content keys.
    SecretKey,
    /// Repository file or directory names (`TreeEntry.name`, symlink targets).
    Filename,
    /// Human-readable branch or tag names (must remain sealed inside `RefMeta`).
    BranchName,
    /// Snapshot commit messages or CR descriptions.
    CommitMessage,
    /// File plaintext content.
    PlaintextContent,
}

/// Redacted report when a registered canary token is detected in an observable sink.
/// Never echoes the leaked bytes themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryLeak {
    pub category: CanaryCategory,
    pub label: String,
    pub sink: String,
    pub encoding: &'static str,
}

impl fmt::Display for CanaryLeak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ALPHA-CANARY-LEAK: {:?} ({}) found in sink `{}` via {}",
            self.category, self.label, self.sink, self.encoding
        )
    }
}

impl std::error::Error for CanaryLeak {}

struct CanaryEntry {
    category: CanaryCategory,
    label: String,
    raw: Vec<u8>,
    hex_lower: Vec<u8>,
    hex_upper: Vec<u8>,
}

impl Drop for CanaryEntry {
    fn drop(&mut self) {
        self.raw.zeroize();
        self.hex_lower.zeroize();
        self.hex_upper.zeroize();
    }
}

const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER_LUT: &[u8; 16] = b"0123456789ABCDEF";

fn encode_hex(bytes: &[u8], lut: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(lut[usize::from(b >> 4)]);
        out.push(lut[usize::from(b & 0x0F)]);
    }
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Canary registry and multi-encoding sink scanner (raw bytes, lowercase hex, uppercase hex).
/// Zeroizes all registered canary buffers on drop.
#[derive(Default)]
pub struct CanaryGuard {
    entries: Vec<CanaryEntry>,
}

impl fmt::Debug for CanaryGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CanaryGuard([REDACTED])")
    }
}

impl CanaryGuard {
    /// Creates an empty [`CanaryGuard`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers a sensitive token (`needle`) under `category` and `label`.
    /// Empty slices are ignored.
    pub fn register(&mut self, category: CanaryCategory, label: &str, needle: &[u8]) {
        if needle.is_empty() {
            return;
        }
        self.entries.push(CanaryEntry {
            category,
            label: String::from(label),
            raw: needle.to_vec(),
            hex_lower: encode_hex(needle, HEX_LOWER_LUT),
            hex_upper: encode_hex(needle, HEX_UPPER_LUT),
        });
    }

    /// Scans `haystack` for every registered canary in raw binary, lowercase hex, and uppercase hex.
    pub fn verify_sink_clean(&self, sink_name: &str, haystack: &[u8]) -> Result<(), CanaryLeak> {
        for entry in &self.entries {
            if contains_subslice(haystack, &entry.raw) {
                return Err(CanaryLeak {
                    category: entry.category,
                    label: entry.label.clone(),
                    sink: String::from(sink_name),
                    encoding: "raw-bytes",
                });
            }
            if contains_subslice(haystack, &entry.hex_lower) {
                return Err(CanaryLeak {
                    category: entry.category,
                    label: entry.label.clone(),
                    sink: String::from(sink_name),
                    encoding: "hex-lowercase",
                });
            }
            if contains_subslice(haystack, &entry.hex_upper) {
                return Err(CanaryLeak {
                    category: entry.category,
                    label: entry.label.clone(),
                    sink: String::from(sink_name),
                    encoding: "hex-uppercase",
                });
            }
        }
        Ok(())
    }
}
