use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::ExtError;
use super::archive::{ExtractedExtension, normalize_archive_rel_path};
use super::manifest::{
    CommandContrib, KeybindingContrib, NormalizedManifest, ParsedSnippet, ParsedTheme,
    parse_snippets_jsonc, parse_theme_jsonc, validate_extension_id, validate_semver,
};

pub const MAX_PENDING_STAGING: usize = 3;
pub const STAGING_TTL_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledExtensionRecord {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub license: String,
    pub enabled: bool,
    pub pinned: bool,
    pub source: String,
    pub commit_sha: Option<String>,
    pub sha256_hex: String,
    pub checksum_verified: bool,
    pub installed_at_ms: u64,
    pub install_order: u64,
    pub manifest: NormalizedManifest,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionsStateFile {
    pub schema_version: u32,
    pub next_order: u64,
    pub catalog_url: Option<String>,
    pub installed: Vec<InstalledExtensionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionPreview {
    pub token: String,
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub license: String,
    pub source: String,
    pub commit_sha: Option<String>,
    pub sha256_hex: String,
    pub checksum_status: String,
    pub permissions: Vec<String>,
    pub themes_count: usize,
    pub snippets_count: usize,
    pub commands_count: usize,
    pub keybindings_count: usize,
    pub warnings: Vec<String>,
    pub skipped_contributions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeybindingConflictDto {
    pub key: String,
    pub winner_extension_id: String,
    pub winner_command: String,
    pub loser_extension_id: String,
    pub loser_command: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveExtensionThemeDto {
    pub extension_id: String,
    pub theme: ParsedTheme,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveExtensionCommandDto {
    pub extension_id: String,
    pub command: CommandContrib,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveExtensionKeybindingDto {
    pub extension_id: String,
    pub binding: KeybindingContrib,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveContributionsDto {
    pub themes: Vec<ActiveExtensionThemeDto>,
    pub snippets: BTreeMap<String, Vec<ParsedSnippet>>,
    pub commands: Vec<ActiveExtensionCommandDto>,
    pub keybindings: Vec<ActiveExtensionKeybindingDto>,
    pub conflicts: Vec<KeybindingConflictDto>,
}

#[derive(Debug)]
struct StagedEntry {
    created_at_ms: u64,
    staging_dir: PathBuf,
    source: String,
    commit_sha: Option<String>,
    checksum_verified: bool,
    extracted: ExtractedExtension,
}

pub struct ExtensionStore {
    root_dir: PathBuf,
    op_lock: Mutex<()>,
    pending: Mutex<BTreeMap<String, StagedEntry>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ExtensionStore {
    pub fn new(root_dir: PathBuf) -> Result<Self, ExtError> {
        fs::create_dir_all(&root_dir)
            .map_err(|e| ExtError::storage(format!("failed creating extensions dir: {e}")))?;
        let staging_root = root_dir.join(".staging");
        if staging_root.exists() {
            let _ = fs::remove_dir_all(&staging_root);
        }
        fs::create_dir_all(&staging_root)
            .map_err(|e| ExtError::storage(format!("failed creating staging dir: {e}")))?;
        Ok(Self {
            root_dir,
            op_lock: Mutex::new(()),
            pending: Mutex::new(BTreeMap::new()),
        })
    }

    fn state_path(&self) -> PathBuf {
        self.root_dir.join("state.json")
    }

    fn audit_path(&self) -> PathBuf {
        self.root_dir.join("audit.jsonl")
    }

    fn install_dir(&self, id: &str, version: &str) -> Result<PathBuf, ExtError> {
        validate_extension_id(id)?;
        validate_semver(version)?;
        Ok(self.root_dir.join(format!("{id}@{version}")))
    }

    fn load_state_unlocked(&self) -> Result<ExtensionsStateFile, ExtError> {
        let p = self.state_path();
        if !p.exists() {
            return Ok(ExtensionsStateFile {
                schema_version: 1,
                next_order: 1,
                catalog_url: None,
                installed: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&p)
            .map_err(|e| ExtError::storage(format!("failed reading state.json: {e}")))?;
        serde_json::from_str(&raw)
            .map_err(|e| ExtError::storage(format!("corrupt extensions state.json: {e}")))
    }

    fn save_state_atomic_unlocked(&self, state: &ExtensionsStateFile) -> Result<(), ExtError> {
        let tmp = self.root_dir.join("state.json.tmp");
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| ExtError::storage(format!("failed serializing state.json: {e}")))?;
        fs::write(&tmp, bytes)
            .map_err(|e| ExtError::storage(format!("failed writing state.json.tmp: {e}")))?;
        fs::rename(&tmp, self.state_path())
            .map_err(|e| ExtError::storage(format!("failed committing state.json: {e}")))?;
        Ok(())
    }

    fn append_audit_unlocked(
        &self,
        id: &str,
        version: &str,
        action: &str,
        sha256_hex: &str,
    ) -> Result<(), ExtError> {
        let line = serde_json::json!({
            "tsMs": now_ms(),
            "id": id,
            "version": version,
            "action": action,
            "sha256": sha256_hex,
        });
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.audit_path())
            .map_err(|e| ExtError::storage(format!("failed opening audit.jsonl: {e}")))?;
        writeln!(f, "{line}")
            .map_err(|e| ExtError::storage(format!("failed writing audit.jsonl: {e}")))?;
        Ok(())
    }

    pub fn stage_extracted(
        &self,
        source: &str,
        commit_sha: Option<String>,
        checksum_verified: bool,
        extracted: ExtractedExtension,
    ) -> Result<ExtensionPreview, ExtError> {
        let now = now_ms();
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| ExtError::storage("staging mutex poisoned"))?;

        // Prune expired tokens
        let expired: Vec<String> = pending
            .iter()
            .filter(|(_, e)| now.saturating_sub(e.created_at_ms) > STAGING_TTL_MS)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(old) = pending.remove(&k) {
                let _ = fs::remove_dir_all(old.staging_dir);
            }
        }

        if pending.len() >= MAX_PENDING_STAGING {
            return Err(ExtError::token_invalid(
                "too many pending extension installs (max 3); confirm or cancel one first",
            ));
        }

        let token = format!("stg-{now}-{}", pending.len() + 1);
        let staging_dir = self.root_dir.join(".staging").join(&token);
        fs::create_dir_all(&staging_dir)
            .map_err(|e| ExtError::storage(format!("failed creating staging subdir: {e}")))?;
        for (rel, bytes) in &extracted.raw_files {
            let safe = normalize_archive_rel_path(rel)?;
            let dest = staging_dir.join(safe);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| ExtError::storage(format!("staging mkdir failed: {e}")))?;
            }
            fs::write(&dest, bytes)
                .map_err(|e| ExtError::storage(format!("staging write failed: {e}")))?;
        }

        let m = &extracted.manifest;
        let preview = ExtensionPreview {
            token: token.clone(),
            id: m.id.clone(),
            version: m.version.clone(),
            display_name: m.display_name.clone(),
            description: m.description.clone(),
            license: m.license.clone(),
            source: source.to_string(),
            commit_sha: commit_sha.clone(),
            sha256_hex: extracted.sha256_hex.clone(),
            checksum_status: if checksum_verified {
                "verified (integrity only; author identity not verified)".to_string()
            } else {
                "unverified (no published checksum)".to_string()
            },
            permissions: m.permissions.clone(),
            themes_count: extracted.themes.len(),
            snippets_count: extracted.snippets_by_lang.values().map(Vec::len).sum(),
            commands_count: m.commands.len(),
            keybindings_count: m.keybindings.len(),
            warnings: m.warnings.clone(),
            skipped_contributions: m.skipped_contributions.clone(),
        };

        pending.insert(
            token,
            StagedEntry {
                created_at_ms: now,
                staging_dir,
                source: source.to_string(),
                commit_sha,
                checksum_verified,
                extracted,
            },
        );

        Ok(preview)
    }

    pub fn cancel_staged(&self, token: &str) -> Result<(), ExtError> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| ExtError::storage("staging mutex poisoned"))?;
        if let Some(entry) = pending.remove(token) {
            let _ = fs::remove_dir_all(entry.staging_dir);
        }
        Ok(())
    }

    pub fn confirm_install(&self, token: &str) -> Result<InstalledExtensionRecord, ExtError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ExtError::storage("extension op mutex poisoned"))?;

        let staged = {
            let mut pending = self
                .pending
                .lock()
                .map_err(|_| ExtError::storage("staging mutex poisoned"))?;
            pending.remove(token).ok_or_else(|| {
                ExtError::token_invalid("staging token not found or already used; preview again")
            })?
        };

        if now_ms().saturating_sub(staged.created_at_ms) > STAGING_TTL_MS {
            let _ = fs::remove_dir_all(&staged.staging_dir);
            return Err(ExtError::token_invalid(
                "staging token expired (15m limit); preview again",
            ));
        }

        let mut state = self.load_state_unlocked()?;
        let m = &staged.extracted.manifest;

        let existing_idx = state.installed.iter().position(|r| r.id == m.id);
        if let Some(idx) = existing_idx
            && state.installed[idx].pinned
        {
            let _ = fs::remove_dir_all(&staged.staging_dir);
            return Err(ExtError::pinned_conflict(format!(
                "extension '{}' is pinned at version {}; unpin before updating",
                m.id, state.installed[idx].version
            )));
        }

        let target_dir = self.install_dir(&m.id, &m.version)?;
        let temp_target = self.root_dir.join(format!(".tmp-{}@{}", m.id, m.version));
        if temp_target.exists() {
            let _ = fs::remove_dir_all(&temp_target);
        }
        fs::rename(&staged.staging_dir, &temp_target)
            .map_err(|e| ExtError::storage(format!("failed moving staged files: {e}")))?;

        let prev_dir = existing_idx
            .map(|idx| self.install_dir(&state.installed[idx].id, &state.installed[idx].version))
            .transpose()?;

        if target_dir.exists() {
            let _ = fs::remove_dir_all(&target_dir);
        }
        if let Err(e) = fs::rename(&temp_target, &target_dir) {
            let _ = fs::remove_dir_all(&temp_target);
            return Err(ExtError::storage(format!(
                "failed activating extension directory (previous version kept): {e}"
            )));
        }

        let install_order = if let Some(idx) = existing_idx {
            state.installed[idx].install_order
        } else {
            let o = state.next_order;
            state.next_order += 1;
            o
        };

        let record = InstalledExtensionRecord {
            id: m.id.clone(),
            version: m.version.clone(),
            display_name: m.display_name.clone(),
            description: m.description.clone(),
            license: m.license.clone(),
            enabled: existing_idx
                .map(|i| state.installed[i].enabled)
                .unwrap_or(true),
            pinned: false,
            source: staged.source,
            commit_sha: staged.commit_sha,
            sha256_hex: staged.extracted.sha256_hex.clone(),
            checksum_verified: staged.checksum_verified,
            installed_at_ms: now_ms(),
            install_order,
            manifest: m.clone(),
        };

        if let Some(idx) = existing_idx {
            state.installed[idx] = record.clone();
        } else {
            state.installed.push(record.clone());
        }

        self.save_state_atomic_unlocked(&state)?;
        if let Some(old_dir) = prev_dir
            && old_dir != target_dir
            && old_dir.exists()
        {
            let _ = fs::remove_dir_all(old_dir);
        }
        self.append_audit_unlocked(
            &record.id,
            &record.version,
            if existing_idx.is_some() {
                "update"
            } else {
                "install"
            },
            &record.sha256_hex,
        )?;
        Ok(record)
    }

    pub fn list_installed(&self) -> Result<Vec<InstalledExtensionRecord>, ExtError> {
        let mut list = self.load_state_unlocked()?.installed;
        list.sort_by_key(|r| r.install_order);
        Ok(list)
    }

    pub fn get_catalog_url(&self) -> Result<Option<String>, ExtError> {
        Ok(self.load_state_unlocked()?.catalog_url)
    }

    pub fn set_catalog_url(&self, url: Option<&str>) -> Result<(), ExtError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ExtError::storage("extension op mutex poisoned"))?;
        let cleaned = match url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => {
                super::fetch::validate_https_url(u, &[])?;
                Some(u.to_string())
            }
            None => None,
        };
        let mut state = self.load_state_unlocked()?;
        state.catalog_url = cleaned;
        self.save_state_atomic_unlocked(&state)
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), ExtError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ExtError::storage("extension op mutex poisoned"))?;
        let mut state = self.load_state_unlocked()?;
        let rec = state
            .installed
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| ExtError::invalid_manifest(format!("extension '{id}' not installed")))?;
        rec.enabled = enabled;
        let version = rec.version.clone();
        let sha = rec.sha256_hex.clone();
        self.save_state_atomic_unlocked(&state)?;
        self.append_audit_unlocked(
            id,
            &version,
            if enabled { "enable" } else { "disable" },
            &sha,
        )?;
        Ok(())
    }

    pub fn set_pinned(&self, id: &str, pinned: bool) -> Result<(), ExtError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ExtError::storage("extension op mutex poisoned"))?;
        let mut state = self.load_state_unlocked()?;
        let rec = state
            .installed
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or_else(|| ExtError::invalid_manifest(format!("extension '{id}' not installed")))?;
        rec.pinned = pinned;
        let version = rec.version.clone();
        let sha = rec.sha256_hex.clone();
        self.save_state_atomic_unlocked(&state)?;
        self.append_audit_unlocked(id, &version, if pinned { "pin" } else { "unpin" }, &sha)?;
        Ok(())
    }

    pub fn uninstall(&self, id: &str) -> Result<(), ExtError> {
        let _op = self
            .op_lock
            .lock()
            .map_err(|_| ExtError::storage("extension op mutex poisoned"))?;
        let mut state = self.load_state_unlocked()?;
        let idx = state
            .installed
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| ExtError::invalid_manifest(format!("extension '{id}' not installed")))?;
        let removed = state.installed.remove(idx);
        let dir = self.install_dir(&removed.id, &removed.version)?;
        self.save_state_atomic_unlocked(&state)?;
        if dir.exists() {
            let _ = fs::remove_dir_all(dir);
        }
        self.append_audit_unlocked(
            &removed.id,
            &removed.version,
            "uninstall",
            &removed.sha256_hex,
        )?;
        Ok(())
    }

    pub fn get_active_contributions(
        &self,
        builtin_keys: &BTreeSet<String>,
    ) -> Result<ActiveContributionsDto, ExtError> {
        let mut state = self.load_state_unlocked()?;
        state.installed.sort_by_key(|r| r.install_order);

        let mut out = ActiveContributionsDto::default();
        let mut claimed_keys: BTreeMap<String, (String, String)> = BTreeMap::new();

        for rec in state.installed.iter().filter(|r| r.enabled) {
            let dir = self.install_dir(&rec.id, &rec.version)?;
            for t in &rec.manifest.themes {
                let Ok(rel) = normalize_archive_rel_path(t.path.trim().trim_start_matches("./"))
                else {
                    continue;
                };
                if let Ok(raw) = fs::read_to_string(dir.join(rel))
                    && let Ok(parsed) =
                        parse_theme_jsonc(&t.id, &t.label, t.ui_theme.as_deref(), &raw)
                {
                    out.themes.push(ActiveExtensionThemeDto {
                        extension_id: rec.id.clone(),
                        theme: parsed,
                    });
                }
            }
            for s in &rec.manifest.snippets {
                let Ok(rel) = normalize_archive_rel_path(s.path.trim().trim_start_matches("./"))
                else {
                    continue;
                };
                if let Ok(raw) = fs::read_to_string(dir.join(rel))
                    && let Ok((parsed, _)) = parse_snippets_jsonc(&raw)
                {
                    out.snippets
                        .entry(s.language.clone())
                        .or_default()
                        .extend(parsed);
                }
            }
            for c in &rec.manifest.commands {
                out.commands.push(ActiveExtensionCommandDto {
                    extension_id: rec.id.clone(),
                    command: c.clone(),
                });
            }
            for kb in &rec.manifest.keybindings {
                let norm = kb.key.trim().to_ascii_lowercase();
                if builtin_keys.contains(&norm) {
                    out.conflicts.push(KeybindingConflictDto {
                        key: kb.key.clone(),
                        winner_extension_id: "alpha.builtin".to_string(),
                        winner_command: "built-in".to_string(),
                        loser_extension_id: rec.id.clone(),
                        loser_command: kb.command.clone(),
                        reason: "extension keybindings never override built-in shortcuts"
                            .to_string(),
                    });
                    continue;
                }
                if let Some((win_ext, win_cmd)) = claimed_keys.get(&norm) {
                    out.conflicts.push(KeybindingConflictDto {
                        key: kb.key.clone(),
                        winner_extension_id: win_ext.clone(),
                        winner_command: win_cmd.clone(),
                        loser_extension_id: rec.id.clone(),
                        loser_command: kb.command.clone(),
                        reason: "earliest installed enabled extension wins".to_string(),
                    });
                    continue;
                }
                claimed_keys.insert(norm, (rec.id.clone(), kb.command.clone()));
                out.keybindings.push(ActiveExtensionKeybindingDto {
                    extension_id: rec.id.clone(),
                    binding: kb.clone(),
                });
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::extensions::archive::inspect_and_extract_archive;

    fn make_pkg(id: &str, version: &str, key: Option<&str>) -> Vec<u8> {
        let kb = key
            .map(|k| {
                format!(
                    r#","commands":[{{"id":"{id}.open","title":"Open","action":"view.explorer"}}],"keybindings":[{{"command":"{id}.open","key":"{k}"}}]"#
                )
            })
            .unwrap_or_default();
        let manifest = format!(
            r#"{{"schemaVersion":1,"id":"{id}","version":"{version}","displayName":"{id}","engines":{{"alpha":"^1.0.0"}},"runtime":"declarative","permissions":[],"contributes":{{"themes":[{{"id":"t","label":"T","path":"themes/t.json"}}]{kb}}}}}"#
        );
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            w.start_file("alpha-extension.json", opts).expect("start");
            w.write_all(manifest.as_bytes()).expect("write m");
            w.start_file("themes/t.json", opts).expect("start t");
            w.write_all(br##"{"type":"dark","colors":{"editor.background":"#101010"}}"##)
                .expect("write t");
            w.finish().expect("finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn staging_pinning_update_order_and_keybinding_precedence() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = ExtensionStore::new(tmp.path().to_path_buf()).expect("store");

        let pkg1 =
            inspect_and_extract_archive(&make_pkg("pub.one", "1.0.0", Some("Mod-Alt-e")), None)
                .expect("ext1");
        let prev1 = store
            .stage_extracted("github", None, true, pkg1)
            .expect("stage1");
        let rec1 = store.confirm_install(&prev1.token).expect("confirm1");
        assert_eq!(rec1.install_order, 1);

        // Single-use token rejected on second use
        assert_eq!(
            store.confirm_install(&prev1.token).expect_err("reuse").code,
            "ALPHA-E-EXT-009"
        );

        // Pin pub.one and verify update is blocked
        store.set_pinned("pub.one", true).expect("pin");
        let pkg1_v2 =
            inspect_and_extract_archive(&make_pkg("pub.one", "1.1.0", Some("Mod-Alt-e")), None)
                .expect("ext1 v2");
        let prev1_v2 = store
            .stage_extracted("github", None, true, pkg1_v2)
            .expect("stage1 v2");
        assert_eq!(
            store
                .confirm_install(&prev1_v2.token)
                .expect_err("pinned")
                .code,
            "ALPHA-E-EXT-008"
        );

        // Install second extension with same keybinding and built-in conflict
        let pkg2 =
            inspect_and_extract_archive(&make_pkg("pub.two", "1.0.0", Some("Mod-Alt-e")), None)
                .expect("ext2");
        let prev2 = store
            .stage_extracted("github", None, true, pkg2)
            .expect("stage2");
        store.confirm_install(&prev2.token).expect("confirm2");

        let builtins: BTreeSet<String> = ["mod-k".to_string()].into_iter().collect();
        let active = store
            .get_active_contributions(&builtins)
            .expect("contributions");
        assert_eq!(active.keybindings.len(), 1);
        assert_eq!(active.keybindings[0].extension_id, "pub.one");
        assert_eq!(active.conflicts.len(), 1);
        assert_eq!(active.conflicts[0].loser_extension_id, "pub.two");

        // Audit log exists and has no paths or tokens
        let audit = fs::read_to_string(tmp.path().join("audit.jsonl")).expect("audit");
        assert!(audit.contains("pub.one"));
        assert!(!audit.contains("stg-"));
    }
}
