//! Compiler-enforced secret wrappers and `Plaintext<T>` (`v1.0` §5.6, `v1.1` P0-2).
//!
//! Invariants:
//! - Every secret wrapper stores bytes on the heap via [`secrecy::SecretBox`],
//!   implements [`Zeroize`] + [`ZeroizeOnDrop`], prints `[REDACTED]` in [`Debug`],
//!   uses [`subtle::ConstantTimeEq`] for equality, and intentionally omits
//!   `Display`, `Serialize`, `Clone`, `Copy`, `Deref`, and `AsRef`.
//! - Explicit duplication requires `.duplicate()`.
//! - [`Plaintext<T>`] wraps decrypted data, zeroizes `T` on drop, prints
//!   `[REDACTED]` in [`Debug`], and cannot satisfy [`RedactedSinkSafe`] (blocking
//!   accidental logging, telemetry emission, or untrusted storage writes at compile time).

use alloc::{boxed::Box, vec, vec::Vec};
use core::fmt;
#[cfg(test)]
use core::sync::atomic::{AtomicUsize, Ordering};

use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::traits::Rng;

#[cfg(test)]
static VERIFIED_ZERO_DROPS: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
fn record_zeroized_drop(bytes: &[u8]) {
    if bytes.iter().all(|&b| b == 0) {
        VERIFIED_ZERO_DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

/// Constant-time byte-slice comparison backed by [`subtle::ConstantTimeEq`].
#[must_use]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

macro_rules! define_secret_32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        pub struct $name {
            inner: SecretBox<[u8; 32]>,
        }

        impl $name {
            /// Wraps a 32-byte secret, moving it into a heap [`SecretBox`] and
            /// zeroizing the caller's stack copy before returning.
            #[must_use]
            pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
                let inner = SecretBox::init_with_mut(|slot: &mut [u8; 32]| {
                    slot.copy_from_slice(&bytes);
                });
                bytes.zeroize();
                Self { inner }
            }

            /// Generates a fresh 32-byte secret in-place from an injected [`Rng`].
            #[must_use]
            pub fn from_rng(rng: &mut impl Rng) -> Self {
                let inner = SecretBox::init_with_mut(|slot: &mut [u8; 32]| {
                    rng.fill(slot);
                });
                Self { inner }
            }

            /// Explicitly exposes the underlying 32 secret bytes for primitive calls.
            #[must_use]
            pub fn expose_secret(&self) -> &[u8; 32] {
                self.inner.expose_secret()
            }

            /// Explicit copy when key duplication is intentional (`Clone` is forbidden).
            #[must_use]
            pub fn duplicate(&self) -> Self {
                let inner = SecretBox::init_with_mut(|slot: &mut [u8; 32]| {
                    slot.copy_from_slice(self.inner.expose_secret());
                });
                Self { inner }
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[REDACTED]")
            }
        }

        impl Zeroize for $name {
            fn zeroize(&mut self) {
                self.inner.expose_secret_mut().zeroize();
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.zeroize();
                #[cfg(test)]
                record_zeroized_drop(self.inner.expose_secret());
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.expose_secret().as_slice().ct_eq(other.expose_secret().as_slice())
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                bool::from(self.ct_eq(other))
            }
        }

        impl Eq for $name {}
    };
}

define_secret_32!(
    /// 32-byte asymmetric secret key seed/scalar (Ed25519 or X25519) or derived KDF key.
    SecretKey
);

define_secret_32!(
    /// 32-byte per-chunk XChaCha20-Poly1305 content encryption key (`docs/protocols/format-v1.md` §4).
    ContentKey
);

define_secret_32!(
    /// 32-byte MLS epoch exporter secret `ES` (`docs/protocols/format-v1.md` §4).
    EpochSecret
);

define_secret_32!(
    /// 32-byte epoch metadata encryption key (`HKDF-SHA256(ES, project_id, "alpha/v1/metadata-key")`).
    MetadataKey
);

define_secret_32!(
    /// 32-byte intra-epoch deduplication secret (`HKDF-SHA256(ES, project_id, "alpha/v1/dedup-secret")`).
    DedupSecret
);

define_secret_32!(
    /// 32-byte blinded chunk-ID key (`HKDF-SHA256(ES, project_id, "alpha/v1/blind-id-key")`).
    BlindIdKey
);

/// Variable-length heap-allocated secret byte buffer (e.g. passphrases or variable KDF outputs).
pub struct SecretBytes {
    inner: SecretBox<[u8]>,
}

impl SecretBytes {
    /// Copies `slice` into a heap [`SecretBox`].
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        let mut buf = vec![0u8; slice.len()];
        buf.copy_from_slice(slice);
        let boxed: Box<[u8]> = buf.into_boxed_slice();
        Self {
            inner: SecretBox::from(boxed),
        }
    }

    /// Takes ownership of `vec`, moving its allocation into a [`SecretBox`].
    #[must_use]
    pub fn from_vec(vec: Vec<u8>) -> Self {
        let boxed: Box<[u8]> = vec.into_boxed_slice();
        Self {
            inner: SecretBox::from(boxed),
        }
    }

    /// Explicitly exposes the underlying secret byte slice.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.inner.expose_secret()
    }

    /// Returns the byte length of the secret buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.expose_secret().len()
    }

    /// Returns `true` if the secret buffer has zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.expose_secret().is_empty()
    }

    /// Explicit copy when duplication is intentional (`Clone` is forbidden).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::from_slice(self.inner.expose_secret())
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.inner.expose_secret_mut().zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.zeroize();
        #[cfg(test)]
        record_zeroized_drop(self.inner.expose_secret());
    }
}

impl ZeroizeOnDrop for SecretBytes {}

impl ConstantTimeEq for SecretBytes {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.expose_secret().ct_eq(other.expose_secret())
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SecretBytes {}

/// Derived per-epoch symmetric key triple (`docs/protocols/format-v1.md` §4, `v1.1` §3).
pub struct EpochKeys {
    /// Encrypts manifests, RefMeta, issues, CR payloads, and wrapped key-log entries.
    pub metadata_key: MetadataKey,
    /// Derives deterministic per-chunk content keys within an epoch.
    pub dedup_secret: DedupSecret,
    /// Derives blinded chunk IDs visible to storage nodes.
    pub blind_id_key: BlindIdKey,
}

impl EpochKeys {
    /// Explicit copy when key-set duplication is required.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            metadata_key: self.metadata_key.duplicate(),
            dedup_secret: self.dedup_secret.duplicate(),
            blind_id_key: self.blind_id_key.duplicate(),
        }
    }
}

impl fmt::Debug for EpochKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for EpochKeys {
    fn zeroize(&mut self) {
        self.metadata_key.zeroize();
        self.dedup_secret.zeroize();
        self.blind_id_key.zeroize();
    }
}

impl Drop for EpochKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EpochKeys {}

/// Identity or device asymmetric key bundle (`v1.0` §5.2, `v1.1` §3).
pub struct IdentityKeys {
    /// Ed25519 signing secret seed.
    pub signing_secret: SecretKey,
    /// Ed25519 verifying public key bytes.
    pub signing_public: [u8; 32],
    /// X25519 agreement secret scalar bytes.
    pub agreement_secret: SecretKey,
    /// X25519 public key bytes.
    pub agreement_public: [u8; 32],
}

impl IdentityKeys {
    /// Explicit copy when bundle duplication is required.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            signing_secret: self.signing_secret.duplicate(),
            signing_public: self.signing_public,
            agreement_secret: self.agreement_secret.duplicate(),
            agreement_public: self.agreement_public,
        }
    }
}

impl fmt::Debug for IdentityKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Zeroize for IdentityKeys {
    fn zeroize(&mut self) {
        self.signing_secret.zeroize();
        self.agreement_secret.zeroize();
    }
}

impl Drop for IdentityKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IdentityKeys {}

/// Marker wrapper for decrypted plaintext values (`v1.0` §5.6, `v1.1` P0-2).
///
/// Zeroizes its inner value on drop, formats as `[REDACTED]` in [`Debug`], and
/// intentionally omits `Display`, `Serialize`, `Clone`, and [`RedactedSinkSafe`],
/// preventing accidental leakage into logs, telemetry, or untrusted storage nodes.
pub struct Plaintext<T: Zeroize> {
    inner: T,
}

impl<T: Zeroize> Plaintext<T> {
    /// Wraps decrypted plaintext `inner` in a zeroize-on-drop guard.
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Explicitly borrows the decrypted value inside a client-only boundary.
    #[must_use]
    pub fn expose_plaintext(&self) -> &T {
        &self.inner
    }

    /// Explicitly mutably borrows the decrypted value inside a client-only boundary.
    #[must_use]
    pub fn expose_plaintext_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: Zeroize> fmt::Debug for Plaintext<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize> Zeroize for Plaintext<T> {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl<T: Zeroize> Drop for Plaintext<T> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<T: Zeroize> ZeroizeOnDrop for Plaintext<T> {}

/// Marker trait implemented **only** for public / encrypted types safe to cross
/// into logging, telemetry, or untrusted storage-node boundaries.
///
/// Intentionally unimplemented for [`Plaintext<T>`] and all secret key types.
pub trait RedactedSinkSafe {}

/// Value permitted in structured log fields without leaking plaintext or secrets.
pub trait LoggableValue: RedactedSinkSafe {
    /// Returns the non-sensitive byte count recorded by the sink witness.
    fn redacted_byte_len(&self) -> usize;
}

/// Numeric or counted metric permitted in telemetry exporters.
pub trait TelemetryMetric: RedactedSinkSafe {
    /// Returns the scalar telemetry value.
    fn as_metric_u64(&self) -> u64;
}

/// Encrypted or blinded payload permitted to be stored on untrusted storage nodes.
pub trait UntrustedStorageBytes: RedactedSinkSafe {
    /// Returns the ciphertext / blinded byte slice.
    fn as_ciphertext_slice(&self) -> &[u8];
}

/// Non-sensitive 32-byte public identifier (e.g. blinded `ChunkId` or `ObjectId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicId(pub [u8; 32]);

impl From<[u8; 32]> for PublicId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for PublicId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl RedactedSinkSafe for PublicId {}
impl LoggableValue for PublicId {
    fn redacted_byte_len(&self) -> usize {
        self.0.len()
    }
}
impl UntrustedStorageBytes for PublicId {
    fn as_ciphertext_slice(&self) -> &[u8] {
        &self.0
    }
}

/// AEAD ciphertext buffer safe to pass across untrusted storage and network sinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiphertextBytes(Vec<u8>);

impl CiphertextBytes {
    /// Wraps already-encrypted ciphertext bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the ciphertext slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the inner ciphertext vector.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for CiphertextBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl RedactedSinkSafe for CiphertextBytes {}
impl LoggableValue for CiphertextBytes {
    fn redacted_byte_len(&self) -> usize {
        self.0.len()
    }
}
impl UntrustedStorageBytes for CiphertextBytes {
    fn as_ciphertext_slice(&self) -> &[u8] {
        &self.0
    }
}

macro_rules! impl_scalar_sink_safe {
    ($($ty:ty),* $(,)?) => {
        $(
            impl RedactedSinkSafe for $ty {}
            impl LoggableValue for $ty {
                fn redacted_byte_len(&self) -> usize {
                    core::mem::size_of::<$ty>()
                }
            }
            impl TelemetryMetric for $ty {
                #[allow(clippy::cast_lossless)]
                fn as_metric_u64(&self) -> u64 {
                    *self as u64
                }
            }
        )*
    };
}

impl_scalar_sink_safe!(u8, u16, u32, u64, usize);

impl RedactedSinkSafe for bool {}
impl LoggableValue for bool {
    fn redacted_byte_len(&self) -> usize {
        1
    }
}

/// Typed log sink boundary: rejects [`Plaintext<T>`] and secret wrappers at compile time.
#[must_use]
pub fn emit_log<T: RedactedSinkSafe + LoggableValue>(value: &T) -> usize {
    value.redacted_byte_len()
}

/// Typed telemetry boundary: rejects [`Plaintext<T>`] and secret wrappers at compile time.
#[must_use]
pub fn emit_telemetry<T: RedactedSinkSafe + TelemetryMetric>(metric: &T) -> u64 {
    metric.as_metric_u64()
}

/// Typed untrusted-storage boundary: rejects [`Plaintext<T>`] and secret wrappers at compile time.
#[must_use]
pub fn write_untrusted_storage<T: RedactedSinkSafe + UntrustedStorageBytes>(payload: &T) -> usize {
    payload.as_ciphertext_slice().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_verifies_zeroed_bytes_for_every_secret_wrapper() {
        let before = VERIFIED_ZERO_DROPS.load(Ordering::SeqCst);
        {
            let _sk = SecretKey::from_bytes([0x11u8; 32]);
            let _ck = ContentKey::from_bytes([0x22u8; 32]);
            let _es = EpochSecret::from_bytes([0x33u8; 32]);
            let _mk = MetadataKey::from_bytes([0x44u8; 32]);
            let _ds = DedupSecret::from_bytes([0x55u8; 32]);
            let _bk = BlindIdKey::from_bytes([0x66u8; 32]);
            let _sb = SecretBytes::from_slice(&[0x77u8; 24]);
        }
        let after = VERIFIED_ZERO_DROPS.load(Ordering::SeqCst);
        assert!(
            after.saturating_sub(before) >= 7,
            "all 7 secret wrappers must zeroize their heap buffer during Drop"
        );
    }
}
