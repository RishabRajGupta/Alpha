//! `alpha-crypto`: Compiler-enforced secret hygiene, core traits, and approved
//! cryptographic primitive wrappers for Alpha.
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`, `ADR-0022`):
//! - `#![no_std]` + `alloc` only; no OS filesystem, threads, clocks, or CSPRNGs.
//! - `#![forbid(unsafe_code)]`.
//! - Compiles cleanly to `wasm32-unknown-unknown`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod domains;
pub mod error;
pub mod identity;
pub mod primitives;
pub mod secret;
pub mod traits;

pub use error::{CryptoError, SuiteId, SUITE_ID_V1};
pub use identity::{
    format_node_id, generate_identity, identity_from_mnemonic, identity_from_seed,
    identity_seed_from_mnemonic, identity_to_mnemonic,
};
pub use primitives::{
    aead_decrypt, aead_encrypt, aead_encrypt_slice, argon2id_derive_key, blake3_derive_key,
    blake3_hash, blake3_keyed, build_signing_input, compute_audit_answer, derive_chunk_content_key,
    derive_chunk_id, derive_chunk_nonce, derive_epoch_keys, ed25519_generate, ed25519_public_key,
    ed25519_sign_domain, ed25519_sign_raw, ed25519_verify_domain_strict, ed25519_verify_raw_strict,
    hkdf_sha256, hkdf_sha256_32, random_nonce, x25519_diffie_hellman, x25519_generate,
    x25519_public_key, Argon2idParams, POLY1305_TAG_LEN, XCHACHA_NONCE_LEN,
};
pub use secret::{
    ct_eq_bytes, emit_log, emit_telemetry, write_untrusted_storage, BlindIdKey, CiphertextBytes,
    ContentKey, DedupSecret, EpochKeys, EpochSecret, IdentityKeys, LoggableValue, MetadataKey,
    Plaintext, PublicId, RedactedSinkSafe, SecretBytes, SecretKey, TelemetryMetric,
    UntrustedStorageBytes,
};
pub use traits::{Clock, Rng};
