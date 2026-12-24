//! Signed local-first `project_index` mapping `node_id ↔ project_id` (`~/.alpha/project_index.cbor`).
//!
//! Every entry is canonically CBOR-encoded and signed with `ed25519_sign_domain` by the active
//! persistent Ed25519 identity (`KeychainIdentityStore`). Tampered or forged entries are rejected
//! on load.

use std::env;
use std::fs;
use std::path::PathBuf;

use alpha_crypto::{ed25519_sign_domain, ed25519_verify_domain_strict, IdentityKeys, SUITE_ID_V1};
use alpha_format::{decode_canonical, encode_canonical, CborValue};

use crate::StoreError;

const AAD_PROJECT_INDEX: &str = "alpha/v1/project-index";

/// Signed local-first project index record tying a repository to a persistent `NodeId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectIndexEntry {
    pub project_id: [u8; 16],
    pub name: String,
    pub local_path: String,
    pub role: String,
    pub peer_node_ids: Vec<[u8; 32]>,
    pub branches: Vec<String>,
    pub updated_at: u64,
    pub signer_node_id: [u8; 32],
    pub signature: [u8; 64],
}

impl ProjectIndexEntry {
    fn canonical_body(&self) -> Result<Vec<u8>, StoreError> {
        let peers = CborValue::Array(
            self.peer_node_ids
                .iter()
                .map(|p| CborValue::Bytes(p.to_vec()))
                .collect(),
        );
        let branches = CborValue::Array(
            self.branches
                .iter()
                .map(|b| CborValue::Text(b.clone()))
                .collect(),
        );
        let arr = CborValue::Array(vec![
            CborValue::Bytes(self.project_id.to_vec()),
            CborValue::Text(self.name.clone()),
            CborValue::Text(self.local_path.clone()),
            CborValue::Text(self.role.clone()),
            peers,
            branches,
            CborValue::from(self.updated_at),
            CborValue::Bytes(self.signer_node_id.to_vec()),
        ]);
        Ok(encode_canonical(&arr)?)
    }

    /// Signs this entry with `identity.signing_secret`, setting `signer_node_id` and `signature`.
    pub fn sign(&mut self, identity: &IdentityKeys) -> Result<(), StoreError> {
        self.signer_node_id = identity.signing_public;
        let body = self.canonical_body()?;
        self.signature = ed25519_sign_domain(
            SUITE_ID_V1,
            AAD_PROJECT_INDEX,
            &identity.signing_secret,
            &body,
        )?;
        Ok(())
    }

    /// Verifies the Ed25519 domain-separated signature against `signer_node_id`.
    pub fn verify(&self) -> Result<(), StoreError> {
        let body = self.canonical_body()?;
        ed25519_verify_domain_strict(
            SUITE_ID_V1,
            AAD_PROJECT_INDEX,
            &self.signer_node_id,
            &body,
            &self.signature,
        )
        .map_err(|_| StoreError::KeyStoreAuthFailed)
    }

    fn to_cbor(&self) -> CborValue {
        let peers = CborValue::Array(
            self.peer_node_ids
                .iter()
                .map(|p| CborValue::Bytes(p.to_vec()))
                .collect(),
        );
        let branches = CborValue::Array(
            self.branches
                .iter()
                .map(|b| CborValue::Text(b.clone()))
                .collect(),
        );
        CborValue::Array(vec![
            CborValue::Bytes(self.project_id.to_vec()),
            CborValue::Text(self.name.clone()),
            CborValue::Text(self.local_path.clone()),
            CborValue::Text(self.role.clone()),
            peers,
            branches,
            CborValue::from(self.updated_at),
            CborValue::Bytes(self.signer_node_id.to_vec()),
            CborValue::Bytes(self.signature.to_vec()),
        ])
    }

    fn from_cbor(val: CborValue) -> Result<Self, StoreError> {
        let CborValue::Array(items) = val else {
            return Err(StoreError::CorruptStoreEntry);
        };
        if items.len() != 9 {
            return Err(StoreError::CorruptStoreEntry);
        }
        let project_id = items[0]
            .as_bytes_fixed::<16>()
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let name = match &items[1] {
            CborValue::Text(s) => s.clone(),
            _ => return Err(StoreError::CorruptStoreEntry),
        };
        let local_path = match &items[2] {
            CborValue::Text(s) => s.clone(),
            _ => return Err(StoreError::CorruptStoreEntry),
        };
        let role = match &items[3] {
            CborValue::Text(s) => s.clone(),
            _ => return Err(StoreError::CorruptStoreEntry),
        };
        let CborValue::Array(peer_arr) = &items[4] else {
            return Err(StoreError::CorruptStoreEntry);
        };
        let mut peer_node_ids = Vec::with_capacity(peer_arr.len());
        for p in peer_arr {
            peer_node_ids.push(
                p.as_bytes_fixed::<32>()
                    .map_err(|_| StoreError::CorruptStoreEntry)?,
            );
        }
        let CborValue::Array(br_arr) = &items[5] else {
            return Err(StoreError::CorruptStoreEntry);
        };
        let mut branches = Vec::with_capacity(br_arr.len());
        for b in br_arr {
            let CborValue::Text(s) = b else {
                return Err(StoreError::CorruptStoreEntry);
            };
            branches.push(s.clone());
        }
        let updated_at = items[6]
            .as_u64()
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let signer_node_id = items[7]
            .as_bytes_fixed::<32>()
            .map_err(|_| StoreError::CorruptStoreEntry)?;
        let signature = items[8]
            .as_bytes_fixed::<64>()
            .map_err(|_| StoreError::CorruptStoreEntry)?;

        Ok(Self {
            project_id,
            name,
            local_path,
            role,
            peer_node_ids,
            branches,
            updated_at,
            signer_node_id,
            signature,
        })
    }
}

/// Persistent store for `~/.alpha/project_index.cbor`.
#[derive(Clone, Debug)]
pub struct ProjectIndexStore {
    path: PathBuf,
}

impl ProjectIndexStore {
    /// Default store at `~/.alpha/project_index.cbor`.
    #[must_use]
    pub fn default_store() -> Self {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir);
        Self {
            path: home.join(".alpha").join("project_index.cbor"),
        }
    }

    /// Explicit path store (for isolated tests).
    #[must_use]
    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    /// Loads and verifies all entries; rejects any entry with an invalid signature.
    pub fn load_verified(
        &self,
        expected_node_id: Option<&[u8; 32]>,
    ) -> Result<Vec<ProjectIndexEntry>, StoreError> {
        let entries = self.load_raw()?;
        let mut out = Vec::new();
        for e in entries {
            e.verify()?;
            if let Some(expected) = expected_node_id {
                if &e.signer_node_id != expected {
                    continue;
                }
            }
            out.push(e);
        }
        Ok(out)
    }

    /// Loads entries without verifying signatures (for tests/inspection).
    pub fn load_raw(&self) -> Result<Vec<ProjectIndexEntry>, StoreError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let bytes = fs::read(&self.path).map_err(|_| StoreError::Io)?;
        let CborValue::Array(items) = decode_canonical(&bytes)? else {
            return Err(StoreError::CorruptStoreEntry);
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(ProjectIndexEntry::from_cbor(item)?);
        }
        Ok(out)
    }

    /// Signs `entry` with `identity`, upserts by `project_id` or canonical `local_path`,
    /// and writes `project_index.cbor`.
    pub fn upsert_signed(
        &self,
        identity: &IdentityKeys,
        mut entry: ProjectIndexEntry,
    ) -> Result<ProjectIndexEntry, StoreError> {
        entry.sign(identity)?;
        let mut all = self.load_raw().unwrap_or_default();
        all.retain(|e| {
            e.project_id != entry.project_id && !paths_equal(&e.local_path, &entry.local_path)
        });
        all.push(entry.clone());
        self.save_raw(&all)?;
        Ok(entry)
    }

    /// Removes entries whose `local_path` no longer exists on disk, returning the count removed.
    pub fn prune(&self) -> Result<usize, StoreError> {
        let mut all = self.load_raw()?;
        let before = all.len();
        all.retain(|e| PathBuf::from(&e.local_path).exists());
        let removed = before - all.len();
        if removed > 0 {
            self.save_raw(&all)?;
        }
        Ok(removed)
    }

    /// Removes an entry matching `target` (project ID hex prefix, name, or `local_path`).
    pub fn remove(&self, target: &str) -> Result<bool, StoreError> {
        let q = target.trim();
        let mut all = self.load_raw()?;
        let before = all.len();
        all.retain(|e| {
            let pid_hex = encode_hex_16(&e.project_id);
            !pid_hex.starts_with(q)
                && !e.name.eq_ignore_ascii_case(q)
                && !paths_equal(&e.local_path, q)
        });
        let removed = all.len() < before;
        if removed {
            self.save_raw(&all)?;
        }
        Ok(removed)
    }

    /// Writes raw entries (used internally and by tamper tests).
    pub fn save_raw(&self, entries: &[ProjectIndexEntry]) -> Result<(), StoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|_| StoreError::Io)?;
        }
        let encoded = encode_canonical(&CborValue::Array(
            entries.iter().map(ProjectIndexEntry::to_cbor).collect(),
        ))?;
        fs::write(&self.path, encoded).map_err(|_| StoreError::Io)?;
        Ok(())
    }
}

fn paths_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn encode_hex_16(bytes: &[u8; 16]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(char::from(LUT[usize::from(b >> 4)]));
        out.push(char::from(LUT[usize::from(b & 0x0F)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alpha_crypto::{generate_identity, Rng};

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
    fn project_index_sign_verify_and_reject_tamper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProjectIndexStore::with_path(dir.path().join("project_index.cbor"));
        let mut rng = TestRng(0x1234_5678_9ABC_DEF0);
        let (id, _) = generate_identity(&mut rng).expect("generate");

        let entry = ProjectIndexEntry {
            project_id: [0xA1u8; 16],
            name: "alpha-core".to_string(),
            local_path: "/tmp/alpha-core".to_string(),
            role: "owner".to_string(),
            peer_node_ids: vec![[0x22u8; 32]],
            branches: vec!["main".to_string(), "feat/ui".to_string()],
            updated_at: 1_700_000_000_000,
            signer_node_id: [0u8; 32],
            signature: [0u8; 64],
        };
        store.upsert_signed(&id, entry).expect("upsert");

        let verified = store
            .load_verified(Some(&id.signing_public))
            .expect("verify ok");
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].name, "alpha-core");

        // Mutate a field on disk without re-signing -> signature verification must fail
        let mut raw = store.load_raw().expect("raw");
        raw[0].name = "tampered-name".to_string();
        store.save_raw(&raw).expect("save tampered");
        let err = store
            .load_verified(Some(&id.signing_public))
            .expect_err("tampered entry must fail verification");
        assert_eq!(err, StoreError::KeyStoreAuthFailed);
    }
}
