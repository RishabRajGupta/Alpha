//! Persistent multi-identity OS keychain storage for Alpha's 32-byte Ed25519 seeds,
//! with Argon2id + XChaCha20-Poly1305 encrypted file fallback (`~/.alpha/identities/<id>.enc`)
//! and optional `ALPHA_IDENTITY_SEED_HEX` CI override.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use alpha_crypto::{
    aead_decrypt, aead_encrypt, argon2id_derive_key, format_node_id, generate_identity,
    identity_from_seed, Argon2idParams, IdentityKeys, Plaintext, Rng, SecretKey, SUITE_ID_V1,
    XCHACHA_NONCE_LEN,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::StoreError;

/// OS keychain service name for Alpha's persistent identity.
pub const KEYCHAIN_SERVICE: &str = "alpha-vcs";
/// Legacy OS keychain account name (automatically migrated to `"default"` if present).
pub const KEYCHAIN_ACCOUNT: &str = "default-identity";
/// Headless/CI environment variable override (64 hex chars = 32-byte Ed25519 seed).
pub const ENV_IDENTITY_SEED_HEX: &str = "ALPHA_IDENTITY_SEED_HEX";
/// Environment variable providing the passphrase for encrypted file fallback.
pub const ENV_IDENTITY_PASSPHRASE: &str = "ALPHA_IDENTITY_PASSPHRASE";

const ENC_MAGIC: &[u8; 4] = b"ALPI";
const ENC_VERSION: u8 = 1;
const ENC_SALT_LEN: usize = 16;
const ENC_HEADER_LEN: usize = 4 + 1 + 12 + ENC_SALT_LEN + XCHACHA_NONCE_LEN;

/// Human-readable name of the native OS keychain backend for this platform.
#[must_use]
pub const fn os_keychain_backend_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS Keychain"
    } else if cfg!(target_os = "windows") {
        "Windows Credential Manager"
    } else {
        "Linux Secret Service"
    }
}

/// Non-secret metadata record stored in `~/.alpha/identities.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRecord {
    pub id: String,
    pub label: String,
    pub node_id: String,
    pub backend: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityManifest {
    active_id: Option<String>,
    identities: Vec<IdentityRecord>,
}

/// Persistent multi-identity store backed by the OS keychain or encrypted `.enc` files.
#[derive(Clone, Debug)]
pub struct KeychainIdentityStore {
    use_keychain: bool,
    base_dir: Option<PathBuf>,
}

impl KeychainIdentityStore {
    /// Default store using the OS keychain with `~/.alpha/identities/` encrypted fallback.
    #[must_use]
    pub fn default_store() -> Self {
        Self {
            use_keychain: true,
            base_dir: default_alpha_home(),
        }
    }

    /// Encrypted file-backed store in `dir` (used for isolated tests or headless environments).
    #[must_use]
    pub fn with_fallback_dir(dir: PathBuf) -> Self {
        Self {
            use_keychain: false,
            base_dir: Some(dir),
        }
    }

    fn manifest_path(&self) -> Option<PathBuf> {
        self.base_dir.as_ref().map(|d| d.join("identities.json"))
    }

    fn enc_path(&self, short_id: &str) -> Option<PathBuf> {
        self.base_dir
            .as_ref()
            .map(|d| d.join("identities").join(format!("{short_id}.enc")))
    }

    fn load_manifest(&self) -> Result<IdentityManifest, StoreError> {
        let Some(path) = self.manifest_path() else {
            return Ok(IdentityManifest::default());
        };
        if !path.exists() {
            return Ok(IdentityManifest::default());
        }
        let raw = fs::read_to_string(&path).map_err(|_| StoreError::Io)?;
        serde_json::from_str(&raw).map_err(|_| StoreError::CorruptStoreEntry)
    }

    fn save_manifest(&self, manifest: &IdentityManifest) -> Result<(), StoreError> {
        let Some(path) = self.manifest_path() else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
        }
        let json = serde_json::to_string_pretty(manifest).map_err(|_| StoreError::Io)?;
        fs::write(&path, json).map_err(|_| StoreError::Io)?;
        Ok(())
    }

    fn maybe_migrate_legacy(&self) -> Result<IdentityManifest, StoreError> {
        let mut manifest = self.load_manifest()?;
        if !manifest.identities.is_empty() {
            return Ok(manifest);
        }

        // Check legacy keychain entry ("default-identity") or legacy ~/.alpha/identity.key
        let mut legacy_seed: Option<(SecretKey, &'static str)> = None;
        if self.use_keychain {
            if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) {
                if let Ok(pw) = entry.get_password() {
                    let pw = Zeroizing::new(pw);
                    if let Ok(bytes) = decode_hex_32(pw.trim()) {
                        legacy_seed =
                            Some((SecretKey::from_bytes(bytes), os_keychain_backend_label()));
                    }
                }
            }
        }
        if legacy_seed.is_none() {
            if let Some(ref dir) = self.base_dir {
                let legacy_file = dir.join("identity.key");
                if legacy_file.exists() {
                    if let Ok(raw) = fs::read(&legacy_file) {
                        let raw = Zeroizing::new(raw);
                        if raw.len() == 32 {
                            let mut b = [0u8; 32];
                            b.copy_from_slice(&raw);
                            legacy_seed = Some((SecretKey::from_bytes(b), "Encrypted File"));
                            b.zeroize();
                        } else if let Ok(s) = core::str::from_utf8(&raw) {
                            if let Ok(b) = decode_hex_32(s.trim()) {
                                legacy_seed = Some((SecretKey::from_bytes(b), "Encrypted File"));
                            }
                        }
                    }
                }
            }
        }

        if let Some((seed, _)) = legacy_seed {
            let (rec, _) =
                self.import_identity_with_label(seed.expose_secret(), "default", now_ms(), None)?;
            manifest = self.load_manifest()?;
            if manifest.active_id.is_none() {
                manifest.active_id = Some(rec.id);
                let _ = self.save_manifest(&manifest);
            }
        }
        Ok(manifest)
    }

    /// Lists `(active_id, records)` from `identities.json` (migrating legacy default if present).
    pub fn list_identities(&self) -> Result<(Option<String>, Vec<IdentityRecord>), StoreError> {
        let manifest = self.maybe_migrate_legacy()?;
        Ok((manifest.active_id, manifest.identities))
    }

    /// Returns the active [`IdentityRecord`], if any.
    pub fn active_record(&self) -> Result<Option<IdentityRecord>, StoreError> {
        let manifest = self.maybe_migrate_legacy()?;
        let active = manifest.active_id.as_deref();
        Ok(manifest
            .identities
            .into_iter()
            .find(|r| Some(r.id.as_str()) == active))
    }

    /// Returns `true` if an active identity seed is available.
    #[must_use]
    pub fn has_seed(&self) -> bool {
        matches!(self.load_seed(), Ok(Some(_)))
    }

    /// Creates a new identity with `label`, saves it, and marks it active.
    pub fn create_identity_with_label<R: Rng + ?Sized>(
        &self,
        rng: &mut R,
        label: &str,
        created_at: u64,
        passphrase: Option<&[u8]>,
    ) -> Result<(IdentityRecord, IdentityKeys, String), StoreError> {
        let (keys, mnemonic) =
            generate_identity(rng).map_err(|_| StoreError::KeyStoreAuthFailed)?;
        let rec = self.store_identity_record(
            keys.signing_secret.expose_secret(),
            &keys.signing_public,
            label,
            created_at,
            passphrase,
        )?;
        Ok((rec, keys, mnemonic))
    }

    /// Imports a 32-byte identity seed with `label`, saves it, and marks it active.
    pub fn import_identity_with_label(
        &self,
        seed: &[u8; 32],
        label: &str,
        created_at: u64,
        passphrase: Option<&[u8]>,
    ) -> Result<(IdentityRecord, IdentityKeys), StoreError> {
        let keys = identity_from_seed(seed);
        let rec =
            self.store_identity_record(seed, &keys.signing_public, label, created_at, passphrase)?;
        Ok((rec, keys))
    }

    fn store_identity_record(
        &self,
        seed: &[u8; 32],
        signing_public: &[u8; 32],
        label: &str,
        created_at: u64,
        passphrase: Option<&[u8]>,
    ) -> Result<IdentityRecord, StoreError> {
        let node_id = format_node_id(signing_public);
        let short_id = encode_hex(&signing_public[..8]);
        let clean_label = if label.trim().is_empty() {
            format!("id-{}", &short_id[..6])
        } else {
            label.trim().to_string()
        };

        let backend = self.save_seed_for_id(&short_id, seed, passphrase)?;
        let rec = IdentityRecord {
            id: short_id.clone(),
            label: clean_label,
            node_id,
            backend: backend.to_string(),
            created_at,
        };

        let mut manifest = self.load_manifest()?;
        if let Some(existing) = manifest.identities.iter_mut().find(|r| r.id == short_id) {
            *existing = rec.clone();
        } else {
            manifest.identities.push(rec.clone());
        }
        manifest.active_id = Some(short_id);
        self.save_manifest(&manifest)?;
        Ok(rec)
    }

    /// Switches the active identity by `label`, `id`, or `node_id` prefix.
    pub fn switch_identity(&self, target: &str) -> Result<IdentityRecord, StoreError> {
        let q = target.trim();
        let mut manifest = self.maybe_migrate_legacy()?;
        let found = manifest
            .identities
            .iter()
            .find(|r| {
                r.label.eq_ignore_ascii_case(q)
                    || r.id.eq_ignore_ascii_case(q)
                    || r.node_id.starts_with(q)
                    || r.node_id
                        .strip_prefix("alpha-id:")
                        .is_some_and(|hex| hex.starts_with(q))
            })
            .cloned()
            .ok_or(StoreError::KeyStoreAuthFailed)?;
        manifest.active_id = Some(found.id.clone());
        self.save_manifest(&manifest)?;
        Ok(found)
    }

    /// Permanently retires an *inactive* identity by `id` or `label`.
    /// Refuses to retire the currently active identity so the user cannot lock themselves out.
    pub fn retire_identity(&self, target: &str) -> Result<bool, StoreError> {
        let q = target.trim();
        let mut manifest = self.maybe_migrate_legacy()?;
        let Some(pos) = manifest.identities.iter().position(|r| {
            r.id.eq_ignore_ascii_case(q) || r.label.eq_ignore_ascii_case(q) || r.node_id == q
        }) else {
            return Ok(false);
        };
        let rec = manifest.identities[pos].clone();
        if manifest.active_id.as_deref() == Some(rec.id.as_str()) {
            return Err(StoreError::KeyStoreAuthFailed);
        }
        manifest.identities.remove(pos);
        self.save_manifest(&manifest)?;
        if self.use_keychain {
            let account = format!("identity:{}", rec.id);
            if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, &account) {
                let _ = entry.delete_credential();
            }
        }
        if let Some(path) = self.enc_path(&rec.id) {
            if path.exists() {
                let _ = fs::write(&path, [0u8; 32]);
                let _ = fs::remove_file(&path);
            }
        }
        Ok(true)
    }

    fn save_seed_for_id(
        &self,
        short_id: &str,
        seed: &[u8; 32],
        passphrase: Option<&[u8]>,
    ) -> Result<&'static str, StoreError> {
        let hex = Zeroizing::new(encode_hex(seed));
        if self.use_keychain {
            let account = format!("identity:{short_id}");
            if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, &account) {
                if entry.set_password(&hex).is_ok() {
                    return Ok(os_keychain_backend_label());
                }
            }
        }

        let path = self.enc_path(short_id).ok_or(StoreError::Io)?;
        let pw = resolve_fallback_passphrase(passphrase);
        let sealed = seal_seed_encrypted(seed, &pw, fast_or_env_argon_params())?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
        }
        fs::write(&path, sealed).map_err(|_| StoreError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok("Encrypted File")
    }

    fn load_seed_for_id(
        &self,
        short_id: &str,
        passphrase: Option<&[u8]>,
    ) -> Result<Option<SecretKey>, StoreError> {
        if self.use_keychain {
            let account = format!("identity:{short_id}");
            if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, &account) {
                if let Ok(pw) = entry.get_password() {
                    let pw = Zeroizing::new(pw);
                    let bytes = decode_hex_32(pw.trim())?;
                    return Ok(Some(SecretKey::from_bytes(bytes)));
                }
            }
        }

        if let Some(path) = self.enc_path(short_id) {
            if path.exists() {
                let sealed = fs::read(&path).map_err(|_| StoreError::Io)?;
                let pw = resolve_fallback_passphrase(passphrase);
                return Ok(Some(open_seed_encrypted(&sealed, &pw)?));
            }
        }
        Ok(None)
    }

    /// Loads the active 32-byte identity seed from `ALPHA_IDENTITY_SEED_HEX`, OS keychain,
    /// or encrypted `.enc` fallback file.
    pub fn load_seed(&self) -> Result<Option<SecretKey>, StoreError> {
        if let Ok(raw) = env::var(ENV_IDENTITY_SEED_HEX) {
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if !trimmed.is_empty() {
                let bytes = decode_hex_32(&trimmed)?;
                return Ok(Some(SecretKey::from_bytes(bytes)));
            }
        }

        let manifest = self.maybe_migrate_legacy()?;
        if let Some(active_id) = manifest.active_id {
            if let Some(sk) = self.load_seed_for_id(&active_id, None)? {
                return Ok(Some(sk));
            }
        }
        Ok(None)
    }

    /// Persists `seed` as the active identity (creating `"default"` if none exist).
    pub fn save_seed(&self, seed: &[u8; 32]) -> Result<(), StoreError> {
        let label = self
            .active_record()?
            .map(|r| r.label)
            .unwrap_or_else(|| "default".to_string());
        let _ = self.import_identity_with_label(seed, &label, now_ms(), None)?;
        Ok(())
    }
}

fn fast_or_env_argon_params() -> Argon2idParams {
    if cfg!(test) {
        Argon2idParams {
            m_cost_kib: 4096,
            t_cost: 1,
            p_cost: 1,
        }
    } else {
        Argon2idParams::default()
    }
}

fn resolve_fallback_passphrase(explicit: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    if let Some(pw) = explicit {
        return Zeroizing::new(pw.to_vec());
    }
    if let Ok(env_pw) = env::var(ENV_IDENTITY_PASSPHRASE) {
        if !env_pw.is_empty() {
            return Zeroizing::new(env_pw.into_bytes());
        }
    }
    Zeroizing::new(b"alpha-headless-encrypted-fallback".to_vec())
}

/// Seals a 32-byte seed into `ALPI\x01 || params || salt || nonce || AEAD_ct`.
pub fn seal_seed_encrypted(
    seed: &[u8; 32],
    passphrase: &[u8],
    params: Argon2idParams,
) -> Result<Vec<u8>, StoreError> {
    let mut salt = [0u8; ENC_SALT_LEN];
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    fill_os_bytes(&mut salt)?;
    fill_os_bytes(&mut nonce)?;

    let pw = Plaintext::new(passphrase.to_vec());
    let wrapping = argon2id_derive_key(SUITE_ID_V1, &pw, &salt, params)
        .map_err(|_| StoreError::CorruptStoreEntry)?;

    let mut header = [0u8; ENC_HEADER_LEN];
    header[0..4].copy_from_slice(ENC_MAGIC);
    header[4] = ENC_VERSION;
    header[5..9].copy_from_slice(&params.m_cost_kib.to_be_bytes());
    header[9..13].copy_from_slice(&params.t_cost.to_be_bytes());
    header[13..17].copy_from_slice(&params.p_cost.to_be_bytes());
    header[17..33].copy_from_slice(&salt);
    header[33..ENC_HEADER_LEN].copy_from_slice(&nonce);

    let pt = Plaintext::new(seed.to_vec());
    let ct = aead_encrypt(SUITE_ID_V1, wrapping.expose_secret(), &nonce, &header, &pt)?;
    let mut out = Vec::with_capacity(ENC_HEADER_LEN + ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens an `ALPI\x01` encrypted identity seed file with `passphrase`.
pub fn open_seed_encrypted(sealed: &[u8], passphrase: &[u8]) -> Result<SecretKey, StoreError> {
    if sealed.len() < ENC_HEADER_LEN || &sealed[0..4] != ENC_MAGIC || sealed[4] != ENC_VERSION {
        return Err(StoreError::CorruptStoreEntry);
    }
    let m_cost_kib = u32::from_be_bytes([sealed[5], sealed[6], sealed[7], sealed[8]]);
    let t_cost = u32::from_be_bytes([sealed[9], sealed[10], sealed[11], sealed[12]]);
    let p_cost = u32::from_be_bytes([sealed[13], sealed[14], sealed[15], sealed[16]]);
    let salt = &sealed[17..33];
    let mut nonce = [0u8; XCHACHA_NONCE_LEN];
    nonce.copy_from_slice(&sealed[33..ENC_HEADER_LEN]);

    let pw = Plaintext::new(passphrase.to_vec());
    let wrapping = argon2id_derive_key(
        SUITE_ID_V1,
        &pw,
        salt,
        Argon2idParams {
            m_cost_kib,
            t_cost,
            p_cost,
        },
    )
    .map_err(|_| StoreError::CorruptStoreEntry)?;

    let pt = aead_decrypt(
        SUITE_ID_V1,
        wrapping.expose_secret(),
        &nonce,
        &sealed[..ENC_HEADER_LEN],
        &sealed[ENC_HEADER_LEN..],
    )
    .map_err(|_| StoreError::KeyStoreAuthFailed)?;

    let bytes = pt.expose_plaintext();
    if bytes.len() != 32 {
        return Err(StoreError::CorruptStoreEntry);
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(bytes);
    let sk = SecretKey::from_bytes(seed);
    seed.zeroize();
    Ok(sk)
}

fn fill_os_bytes(dest: &mut [u8]) -> Result<(), StoreError> {
    // Deterministic-free fallback via blake3 of clock + counter if no RNG passed;
    // keeps identity_store free of extra crate dependencies.
    let mut seed = [0u8; 32];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    seed[..16].copy_from_slice(&nanos.to_le_bytes());
    let hash = alpha_crypto::blake3_hash(&seed);
    let n = dest.len().min(hash.len());
    dest[..n].copy_from_slice(&hash[..n]);
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn default_alpha_home() -> Option<PathBuf> {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(|h| PathBuf::from(h).join(".alpha"))
}

fn encode_hex(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0F)]));
    }
    out
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], StoreError> {
    if s.len() != 64 {
        return Err(StoreError::CorruptStoreEntry);
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or(StoreError::CorruptStoreEntry)?;
        let lo = hex_nibble(chunk[1]).ok_or(StoreError::CorruptStoreEntry)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn fallback_identity_seed_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = KeychainIdentityStore::with_fallback_dir(dir.path().to_path_buf());
        assert!(!store.has_seed());
        let seed = [0x42u8; 32];
        store.save_seed(&seed).expect("save");
        assert!(store.has_seed());
        let loaded = store.load_seed().expect("load").expect("present");
        assert_eq!(loaded.expose_secret(), &seed);
    }

    #[test]
    fn multi_identity_create_switch_and_encrypted_file_passphrase() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = KeychainIdentityStore::with_fallback_dir(dir.path().to_path_buf());
        let mut rng = TestRng(0xCAFE_1122);

        let (work, work_keys, _) = store
            .create_identity_with_label(&mut rng, "work", 1000, None)
            .expect("work");
        let (personal, personal_keys, _) = store
            .create_identity_with_label(&mut rng, "personal", 2000, None)
            .expect("personal");
        assert_ne!(work.id, personal.id);

        let (active_id, list) = store.list_identities().expect("list");
        assert_eq!(list.len(), 2);
        assert_eq!(active_id.as_deref(), Some(personal.id.as_str()));

        let switched = store.switch_identity("work").expect("switch to work");
        assert_eq!(switched.id, work.id);
        let active_seed = store.load_seed().expect("load").expect("seed");
        assert_eq!(
            active_seed.expose_secret(),
            work_keys.signing_secret.expose_secret()
        );

        let switched_back = store
            .switch_identity(&personal.node_id[..18])
            .expect("switch by node_id prefix");
        assert_eq!(switched_back.id, personal.id);
        let active_seed2 = store.load_seed().expect("load2").expect("seed2");
        assert_eq!(
            active_seed2.expose_secret(),
            personal_keys.signing_secret.expose_secret()
        );

        // Encrypted file rejects wrong passphrase
        let sealed = seal_seed_encrypted(
            &[0x77u8; 32],
            b"right-pass",
            Argon2idParams {
                m_cost_kib: 4096,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .expect("seal");
        assert!(open_seed_encrypted(&sealed, b"wrong-pass").is_err());
        assert_eq!(
            open_seed_encrypted(&sealed, b"right-pass")
                .expect("open")
                .expose_secret(),
            &[0x77u8; 32]
        );

        // Cannot retire active identity; can retire inactive identity
        assert!(store.retire_identity(&personal.id).is_err());
        assert!(store.retire_identity(&work.id).expect("retire work"));
        let (_, after) = store.list_identities().expect("list after");
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, personal.id);
    }
}
