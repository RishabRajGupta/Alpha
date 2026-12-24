//! Persistent device/user identity and BIP-39 24-word recovery phrase helpers.
//!
//! `#![no_std]` + `alloc` compatible; secret seeds and mnemonics are zeroized on drop.

use alloc::string::{String, ToString};
use bip39::{Language, Mnemonic};
use zeroize::Zeroize;

use crate::error::CryptoError;
use crate::primitives::{blake3_derive_key, ed25519_public_key, x25519_public_key};
use crate::secret::{IdentityKeys, SecretKey};
use crate::traits::Rng;

const IDENTITY_X25519_CTX: &str = "alpha-identity-x25519-v1";

/// Derives an [`IdentityKeys`] bundle deterministically from a 32-byte Ed25519 seed.
#[must_use]
pub fn identity_from_seed(seed: &[u8; 32]) -> IdentityKeys {
    let signing_secret = SecretKey::from_bytes(*seed);
    let signing_public = ed25519_public_key(&signing_secret);
    let agree_bytes = blake3_derive_key(IDENTITY_X25519_CTX, seed);
    let agreement_secret = SecretKey::from_bytes(agree_bytes);
    let agreement_public = x25519_public_key(&agreement_secret);
    IdentityKeys {
        signing_secret,
        signing_public,
        agreement_secret,
        agreement_public,
    }
}

/// Generates a fresh 32-byte Ed25519 identity seed, its [`IdentityKeys`], and a 24-word
/// English BIP-39 recovery phrase.
pub fn generate_identity<R: Rng + ?Sized>(
    rng: &mut R,
) -> Result<(IdentityKeys, String), CryptoError> {
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    let mnemonic = identity_to_mnemonic(&seed)?;
    let keys = identity_from_seed(&seed);
    seed.zeroize();
    Ok((keys, mnemonic))
}

/// Encodes a 32-byte identity seed as a checksummed 24-word English BIP-39 mnemonic.
pub fn identity_to_mnemonic(seed: &[u8; 32]) -> Result<String, CryptoError> {
    let m = Mnemonic::from_entropy_in(Language::English, seed)
        .map_err(|_| CryptoError::InvalidMnemonic)?;
    Ok(m.to_string())
}

/// Verifies a 24-word English BIP-39 recovery phrase and returns the 32-byte seed.
pub fn identity_seed_from_mnemonic(phrase: &str) -> Result<SecretKey, CryptoError> {
    let m = Mnemonic::parse_in(Language::English, phrase.trim())
        .map_err(|_| CryptoError::InvalidMnemonic)?;
    let mut entropy = m.to_entropy();
    if entropy.len() != 32 {
        entropy.zeroize();
        return Err(CryptoError::InvalidMnemonic);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&entropy);
    entropy.zeroize();
    let sk = SecretKey::from_bytes(seed);
    seed.zeroize();
    Ok(sk)
}

/// Verifies a 24-word English BIP-39 recovery phrase and derives the matching [`IdentityKeys`].
pub fn identity_from_mnemonic(phrase: &str) -> Result<IdentityKeys, CryptoError> {
    let seed = identity_seed_from_mnemonic(phrase)?;
    Ok(identity_from_seed(seed.expose_secret()))
}

/// Formats a 32-byte Ed25519 public `NodeId` as `alpha-id:<64-hex>`.
#[must_use]
pub fn format_node_id(public_key: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::from("alpha-id:");
    out.reserve(64);
    for &b in public_key {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0F)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill(&mut self, dest: &mut [u8]) {
            for b in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 56) as u8;
            }
        }
    }

    #[test]
    fn identity_bip39_roundtrip_yields_same_node_id() {
        let mut rng = TestRng(0xCAFE_BABE_1234_5678);
        let (keys, mnemonic) = generate_identity(&mut rng).expect("generate");
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 24);

        let exported = identity_to_mnemonic(keys.signing_secret.expose_secret()).expect("export");
        assert_eq!(exported, mnemonic);

        let restored = identity_from_mnemonic(&mnemonic).expect("valid 24-word mnemonic");
        assert_eq!(restored.signing_public, keys.signing_public);
        assert_eq!(restored.agreement_public, keys.agreement_public);
        assert_eq!(
            format_node_id(&restored.signing_public),
            format_node_id(&keys.signing_public)
        );
    }

    #[test]
    fn identity_bip39_rejects_swapped_or_typoed_word() {
        let mut rng = TestRng(0xDEAD_BEEF_9988_7766);
        let (_keys, mnemonic) = generate_identity(&mut rng).expect("generate");
        let mut words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 24);

        // Replace last word (checksum word) with a different valid BIP-39 word.
        words[23] = if words[23] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        let bad = words.join(" ");
        let err = identity_from_mnemonic(&bad).expect_err("checksum mismatch must fail");
        assert_eq!(err, CryptoError::InvalidMnemonic);
    }
}
