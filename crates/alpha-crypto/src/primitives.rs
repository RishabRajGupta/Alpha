//! Approved primitive wrappers (`v1.0` §5.1, `v1.1` §2.2–§2.4, `P0-3`).
//!
//! No custom cryptography: thin, hygienic wrappers around `blake3`, `hkdf` + `sha2`,
//! `chacha20poly1305` (`XChaCha20Poly1305`), `ed25519-dalek` (`verify_strict`),
//! `x25519-dalek`, and `argon2` (`Argon2id` v1.3), parameterized by [`SuiteId`].

use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{array::Array, Aead, KeyInit, Payload},
    XChaCha20Poly1305,
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

use crate::{
    domains,
    error::{CryptoError, SuiteId, SUITE_ID_V1},
    secret::{
        BlindIdKey, ContentKey, DedupSecret, EpochKeys, EpochSecret, MetadataKey, Plaintext,
        SecretKey,
    },
    traits::Rng,
};

/// Byte length of an XChaCha20-Poly1305 nonce (192 bits).
pub const XCHACHA_NONCE_LEN: usize = 24;

/// Byte length of a Poly1305 authentication tag (128 bits).
pub const POLY1305_TAG_LEN: usize = 16;

#[inline]
fn check_suite(suite_id: SuiteId) -> Result<(), CryptoError> {
    if suite_id == SUITE_ID_V1 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedSuite(suite_id))
    }
}

// ============================================================================
// 1. BLAKE3 (unkeyed hash, keyed MAC/PRF, key derivation, and Format v1 helpers)
// ============================================================================

/// Computes the 32-byte unkeyed BLAKE3 digest of `data`.
#[must_use]
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Computes the 32-byte keyed BLAKE3 output under `key` over `data`.
#[must_use]
pub fn blake3_keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Computes the 32-byte BLAKE3 context-bound derived key.
#[must_use]
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Derives a chunk's [`ContentKey`] (`BLAKE3_keyed(DedupSecret, "alpha/v1/chunk-key" || plaintext_hash)`).
#[must_use]
pub fn derive_chunk_content_key(
    dedup_secret: &DedupSecret,
    plaintext_hash: &[u8; 32],
) -> ContentKey {
    let mut hasher = blake3::Hasher::new_keyed(dedup_secret.expose_secret());
    hasher.update(domains::CHUNK_KEY.as_bytes());
    hasher.update(plaintext_hash);
    let mut out = *hasher.finalize().as_bytes();
    let key = ContentKey::from_bytes(out);
    out.zeroize();
    key
}

/// Derives a chunk's synthetic 24-byte nonce (`BLAKE3_keyed(content_key, "alpha/v1/chunk-nonce")[0..24]`, `ADR-0001`).
#[must_use]
pub fn derive_chunk_nonce(content_key: &ContentKey) -> [u8; XCHACHA_NONCE_LEN] {
    let mut full = blake3_keyed(content_key.expose_secret(), domains::CHUNK_NONCE.as_bytes());
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(&full[..XCHACHA_NONCE_LEN]);
    full.zeroize();
    nonce
}

/// Derives the blinded 32-byte `ChunkId` (`BLAKE3_keyed(BlindIdKey, stored_chunk_bytes)`).
#[must_use]
pub fn derive_chunk_id(blind_id_key: &BlindIdKey, stored_chunk_bytes: &[u8]) -> [u8; 32] {
    blake3_keyed(blind_id_key.expose_secret(), stored_chunk_bytes)
}

/// Computes a storage node's challenge-audit answer (`BLAKE3_keyed(nonce, "alpha/v1/audit-answer" || stored_chunk_bytes)`).
#[must_use]
pub fn compute_audit_answer(nonce: &[u8; 32], stored_chunk_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(nonce);
    hasher.update(domains::AUDIT_ANSWER.as_bytes());
    hasher.update(stored_chunk_bytes);
    *hasher.finalize().as_bytes()
}

// ============================================================================
// 2. HKDF-SHA256 & Format v1 §4 Epoch Key Hierarchy
// ============================================================================

/// Expands `ikm` with `salt` and `info` using HKDF-SHA256 into `out`.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let hk_salt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha256>::new(hk_salt, ikm);
    hk.expand(info, out)
        .map_err(|_| CryptoError::InvalidHkdfLength)
}

/// Derives a 32-byte [`SecretKey`] via HKDF-SHA256, wiping temporary stack bytes.
pub fn hkdf_sha256_32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey, CryptoError> {
    let mut buf = [0u8; 32];
    let res = hkdf_sha256(ikm, salt, info, &mut buf);
    if let Err(e) = res {
        buf.zeroize();
        return Err(e);
    }
    let key = SecretKey::from_bytes(buf);
    buf.zeroize();
    Ok(key)
}

/// Derives `MetadataKey`, `DedupSecret`, and `BlindIdKey` from an [`EpochSecret`]
/// and 16-byte `project_id` (`docs/protocols/format-v1.md` §4).
pub fn derive_epoch_keys(
    suite_id: SuiteId,
    epoch_secret: &EpochSecret,
    project_id: &[u8; 16],
) -> Result<EpochKeys, CryptoError> {
    check_suite(suite_id)?;
    let es = epoch_secret.expose_secret();

    let mut meta_buf = [0u8; 32];
    hkdf_sha256(
        es,
        project_id,
        domains::HKDF_METADATA_KEY.as_bytes(),
        &mut meta_buf,
    )?;
    let metadata_key = MetadataKey::from_bytes(meta_buf);
    meta_buf.zeroize();

    let mut dedup_buf = [0u8; 32];
    hkdf_sha256(
        es,
        project_id,
        domains::HKDF_DEDUP_SECRET.as_bytes(),
        &mut dedup_buf,
    )?;
    let dedup_secret = DedupSecret::from_bytes(dedup_buf);
    dedup_buf.zeroize();

    let mut blind_buf = [0u8; 32];
    hkdf_sha256(
        es,
        project_id,
        domains::HKDF_BLIND_ID_KEY.as_bytes(),
        &mut blind_buf,
    )?;
    let blind_id_key = BlindIdKey::from_bytes(blind_buf);
    blind_buf.zeroize();

    Ok(EpochKeys {
        metadata_key,
        dedup_secret,
        blind_id_key,
    })
}

// ============================================================================
// 3. XChaCha20-Poly1305 AEAD
// ============================================================================

/// Generates a fresh 192-bit random nonce from the injected [`Rng`].
#[must_use]
pub fn random_nonce(rng: &mut impl Rng) -> [u8; XCHACHA_NONCE_LEN] {
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    rng.fill(&mut nonce);
    nonce
}

/// Encrypts `plaintext` with XChaCha20-Poly1305 under `key`, `nonce`, and `aad`.
pub fn aead_encrypt(
    suite_id: SuiteId,
    key: &[u8; 32],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    plaintext: &Plaintext<Vec<u8>>,
) -> Result<Vec<u8>, CryptoError> {
    aead_encrypt_slice(suite_id, key, nonce, aad, plaintext.expose_plaintext())
}

/// Encrypts a plaintext byte slice with XChaCha20-Poly1305 under `key`, `nonce`, and `aad`.
pub fn aead_encrypt_slice(
    suite_id: SuiteId,
    key: &[u8; 32],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    check_suite(suite_id)?;
    let key_arr = Array(*key);
    let nonce_arr = Array(*nonce);
    let cipher = XChaCha20Poly1305::new(&key_arr);
    cipher
        .encrypt(
            &nonce_arr,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadEncryptFailed)
}

/// Decrypts and authenticates `ciphertext_and_tag` with XChaCha20-Poly1305,
/// returning a [`Plaintext<Vec<u8>>`] guard. Fails closed on wrong key, wrong
/// nonce, wrong AAD, or any modified ciphertext/tag bit.
pub fn aead_decrypt(
    suite_id: SuiteId,
    key: &[u8; 32],
    nonce: &[u8; XCHACHA_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Plaintext<Vec<u8>>, CryptoError> {
    check_suite(suite_id)?;
    let key_arr = Array(*key);
    let nonce_arr = Array(*nonce);
    let cipher = XChaCha20Poly1305::new(&key_arr);
    let pt = cipher
        .decrypt(
            &nonce_arr,
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadAuthFailed)?;
    Ok(Plaintext::new(pt))
}

// ============================================================================
// 4. Ed25519 Signing & Strict Verification (`verify_strict`)
// ============================================================================

/// Generates an Ed25519 `(SecretKey, public_key_bytes)` pair using `rng`.
#[must_use]
pub fn ed25519_generate(rng: &mut impl Rng) -> (SecretKey, [u8; 32]) {
    let sk = SecretKey::from_rng(rng);
    let pk = ed25519_public_key(&sk);
    (sk, pk)
}

/// Derives the 32-byte Ed25519 verifying public key from a 32-byte [`SecretKey`] seed.
#[must_use]
pub fn ed25519_public_key(secret: &SecretKey) -> [u8; 32] {
    let signing = SigningKey::from_bytes(secret.expose_secret());
    signing.verifying_key().to_bytes()
}

/// Signs raw message bytes with Ed25519 (prefer [`ed25519_sign_domain`] for all protocol objects).
#[must_use]
pub fn ed25519_sign_raw(secret: &SecretKey, message: &[u8]) -> [u8; 64] {
    let signing = SigningKey::from_bytes(secret.expose_secret());
    signing.sign(message).to_bytes()
}

/// Verifies an Ed25519 signature over raw bytes using **`verify_strict`**
/// (rejecting non-canonical `S >= L` malleable signatures and small-order keys/points).
pub fn ed25519_verify_raw_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::SignatureInvalid)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::SignatureInvalid)
}

/// Builds the exact Format v1 §3 signing input:
/// `domain_string_utf8 || 0x00 || suite_id_u16_big_endian || canonical_body`.
///
/// Rejects empty domain strings or domain strings containing interior NUL bytes.
pub fn build_signing_input(
    domain: &str,
    suite_id: SuiteId,
    canonical_body: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if domain.is_empty() || domain.as_bytes().contains(&0x00) {
        return Err(CryptoError::InvalidDomain);
    }
    let total_len = domain
        .len()
        .saturating_add(1)
        .saturating_add(2)
        .saturating_add(canonical_body.len());
    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&suite_id.to_be_bytes());
    buf.extend_from_slice(canonical_body);
    Ok(buf)
}

/// Signs `canonical_body` with domain separation (`docs/protocols/format-v1.md` §3).
pub fn ed25519_sign_domain(
    suite_id: SuiteId,
    domain: &str,
    secret: &SecretKey,
    canonical_body: &[u8],
) -> Result<[u8; 64], CryptoError> {
    check_suite(suite_id)?;
    let input = build_signing_input(domain, suite_id, canonical_body)?;
    Ok(ed25519_sign_raw(secret, &input))
}

/// Strictly verifies a domain-separated Ed25519 signature (`docs/protocols/format-v1.md` §3).
pub fn ed25519_verify_domain_strict(
    suite_id: SuiteId,
    domain: &str,
    public_key: &[u8; 32],
    canonical_body: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    check_suite(suite_id)?;
    let input = build_signing_input(domain, suite_id, canonical_body)?;
    ed25519_verify_raw_strict(public_key, &input, signature)
}

// ============================================================================
// 5. X25519 Diffie-Hellman Key Agreement
// ============================================================================

/// Generates an X25519 `(SecretKey, public_key_bytes)` pair using `rng`.
#[must_use]
pub fn x25519_generate(rng: &mut impl Rng) -> (SecretKey, [u8; 32]) {
    let sk = SecretKey::from_rng(rng);
    let pk = x25519_public_key(&sk);
    (sk, pk)
}

/// Derives the 32-byte X25519 public key from a 32-byte [`SecretKey`].
#[must_use]
pub fn x25519_public_key(secret: &SecretKey) -> [u8; 32] {
    let static_sk = X25519StaticSecret::from(*secret.expose_secret());
    X25519PublicKey::from(&static_sk).to_bytes()
}

/// Performs X25519 Diffie-Hellman key agreement, rejecting non-contributory
/// (low-order / all-zero) shared outputs.
pub fn x25519_diffie_hellman(
    suite_id: SuiteId,
    our_secret: &SecretKey,
    their_public: &[u8; 32],
) -> Result<SecretKey, CryptoError> {
    check_suite(suite_id)?;
    let static_sk = X25519StaticSecret::from(*our_secret.expose_secret());
    let peer_pk = X25519PublicKey::from(*their_public);
    let shared = static_sk.diffie_hellman(&peer_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryKeyAgreement);
    }
    let mut raw = shared.to_bytes();
    let out = SecretKey::from_bytes(raw);
    raw.zeroize();
    Ok(out)
}

// ============================================================================
// 6. Argon2id (v1.3) Passphrase Key Derivation
// ============================================================================

/// Argon2id cost parameters (`m` KiB memory, `t` passes, `p` lanes; Format v1 §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory size in KiB.
    pub m_cost_kib: u32,
    /// Number of iterations / passes.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl Default for Argon2idParams {
    /// Conservative interactive default (64 MiB, 3 passes, 1 lane; OWASP / RFC 9106 profile).
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Derives a 32-byte [`SecretKey`] from `passphrase` and `salt` using Argon2id v1.3 (`0x13`).
///
/// Requires `salt.len() >= 8` (`argon2::MIN_SALT_LEN`) and valid cost parameters.
pub fn argon2id_derive_key(
    suite_id: SuiteId,
    passphrase: &Plaintext<Vec<u8>>,
    salt: &[u8],
    params: Argon2idParams,
) -> Result<SecretKey, CryptoError> {
    check_suite(suite_id)?;
    if salt.len() < argon2::MIN_SALT_LEN {
        return Err(CryptoError::Argon2Failed);
    }
    let built_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::Argon2Failed)?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, built_params);

    let mut out = [0u8; 32];
    let res = ctx.hash_password_into(passphrase.expose_plaintext(), salt, &mut out);
    if res.is_err() {
        out.zeroize();
        return Err(CryptoError::Argon2Failed);
    }
    let key = SecretKey::from_bytes(out);
    out.zeroize();
    Ok(key)
}
