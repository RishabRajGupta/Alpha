use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;

use tauri::Manager;

use crate::{ApiError, SessionVault, require_session};

use super::ExtError;
use super::github::prepare_github_import;
use super::manifest::validate_semver;
use super::registry::{
    ExtensionUpdateCheckDto, RegistryDetailDto, RegistrySearchResultDto,
    prepare_registry_install_live, registry_get_live, registry_search_live,
};
use super::store::{
    ActiveContributionsDto, ExtensionPreview, ExtensionStore, InstalledExtensionRecord,
};

fn require_vault_and_store(app: &tauri::AppHandle) -> Result<ExtensionStore, ApiError> {
    {
        let state = app.state::<Mutex<SessionVault>>();
        let mut vault = state
            .lock()
            .map_err(|_| ApiError::from(ExtError::storage("vault mutex poisoned")))?;
        if require_session(&mut vault).is_err() {
            return Err(ExtError::vault_locked().into());
        }
    }
    let ext_dir: PathBuf = app
        .path()
        .app_data_dir()
        .map_err(|e| ApiError::from(ExtError::storage(format!("app_data_dir unavailable: {e}"))))?
        .join("extensions");
    ExtensionStore::new(ext_dir).map_err(Into::into)
}

pub fn get_store_for_tests(
    vault: &mut SessionVault,
    ext_dir: PathBuf,
) -> Result<ExtensionStore, ApiError> {
    if require_session(vault).is_err() {
        return Err(ExtError::vault_locked().into());
    }
    ExtensionStore::new(ext_dir).map_err(Into::into)
}

#[tauri::command]
pub async fn registry_search(
    app: tauri::AppHandle,
    source: String,
    query: String,
    offset: usize,
    size: usize,
) -> Result<RegistrySearchResultDto, ApiError> {
    let store = require_vault_and_store(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        registry_search_live(&store, &source, &query, offset, size).map_err(Into::into)
    })
    .await
    .map_err(|e| ApiError::from(ExtError::network(e.to_string())))?
}

#[tauri::command]
pub async fn registry_get(
    app: tauri::AppHandle,
    source: String,
    id: String,
    version: Option<String>,
) -> Result<RegistryDetailDto, ApiError> {
    let store = require_vault_and_store(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        registry_get_live(&store, &source, &id, version.as_deref()).map_err(Into::into)
    })
    .await
    .map_err(|e| ApiError::from(ExtError::network(e.to_string())))?
}

#[tauri::command]
pub async fn prepare_registry_extension(
    app: tauri::AppHandle,
    source: String,
    id: String,
    version: String,
) -> Result<ExtensionPreview, ApiError> {
    let store = require_vault_and_store(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        prepare_registry_install_live(&store, &source, &id, &version).map_err(Into::into)
    })
    .await
    .map_err(|e| ApiError::from(ExtError::network(e.to_string())))?
}

#[tauri::command]
pub async fn import_github_extension(
    app: tauri::AppHandle,
    url: String,
    git_ref: Option<String>,
    asset: Option<String>,
) -> Result<ExtensionPreview, ApiError> {
    let store = require_vault_and_store(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        prepare_github_import(&store, &url, git_ref.as_deref(), asset.as_deref())
            .map_err(Into::into)
    })
    .await
    .map_err(|e| ApiError::from(ExtError::network(e.to_string())))?
}

#[tauri::command]
pub fn confirm_extension_install(
    app: tauri::AppHandle,
    token: String,
) -> Result<InstalledExtensionRecord, ApiError> {
    let store = require_vault_and_store(&app)?;
    store.confirm_install(&token).map_err(Into::into)
}

#[tauri::command]
pub fn cancel_extension_install(app: tauri::AppHandle, token: String) -> Result<(), ApiError> {
    let store = require_vault_and_store(&app)?;
    store.cancel_staged(&token).map_err(Into::into)
}

#[tauri::command]
pub fn list_installed_extensions(
    app: tauri::AppHandle,
) -> Result<Vec<InstalledExtensionRecord>, ApiError> {
    let store = require_vault_and_store(&app)?;
    store.list_installed().map_err(Into::into)
}

#[tauri::command]
pub fn set_extension_enabled(
    app: tauri::AppHandle,
    id: String,
    enabled: bool,
) -> Result<(), ApiError> {
    let store = require_vault_and_store(&app)?;
    store.set_enabled(&id, enabled).map_err(Into::into)
}

#[tauri::command]
pub fn set_extension_pinned(
    app: tauri::AppHandle,
    id: String,
    pinned: bool,
) -> Result<(), ApiError> {
    let store = require_vault_and_store(&app)?;
    store.set_pinned(&id, pinned).map_err(Into::into)
}

#[tauri::command]
pub fn uninstall_extension(app: tauri::AppHandle, id: String) -> Result<(), ApiError> {
    let store = require_vault_and_store(&app)?;
    store.uninstall(&id).map_err(Into::into)
}

#[tauri::command]
pub async fn check_extension_updates(
    app: tauri::AppHandle,
    id: String,
) -> Result<ExtensionUpdateCheckDto, ApiError> {
    let store = require_vault_and_store(&app)?;
    tauri::async_runtime::spawn_blocking(move || {
        let installed = store.list_installed().map_err(ApiError::from)?;
        let rec = installed
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| ApiError::from(ExtError::invalid_manifest("extension not installed")))?;
        if rec.source != "openvsx" && rec.source != "catalog" {
            return Err(ExtError::incompatible(
                "update checks are only supported for registry installs",
            )
            .into());
        }
        let detail =
            registry_get_live(&store, &rec.source, &rec.id, None).map_err(ApiError::from)?;
        let cur = validate_semver(&rec.version).map_err(ApiError::from)?;
        let latest = validate_semver(&detail.version).map_err(ApiError::from)?;
        Ok(ExtensionUpdateCheckDto {
            id: rec.id,
            current_version: rec.version,
            latest_version: detail.version,
            update_available: latest > cur,
            source: rec.source,
        })
    })
    .await
    .map_err(|e| ApiError::from(ExtError::network(e.to_string())))?
}

#[tauri::command]
pub fn get_active_contributions(
    app: tauri::AppHandle,
    builtin_keys: Option<Vec<String>>,
) -> Result<ActiveContributionsDto, ApiError> {
    let store = require_vault_and_store(&app)?;
    let set: BTreeSet<String> = builtin_keys
        .unwrap_or_default()
        .into_iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    store.get_active_contributions(&set).map_err(Into::into)
}

#[tauri::command]
pub fn get_catalog_url(app: tauri::AppHandle) -> Result<Option<String>, ApiError> {
    let store = require_vault_and_store(&app)?;
    store.get_catalog_url().map_err(Into::into)
}

#[tauri::command]
pub fn set_catalog_url(app: tauri::AppHandle, url: Option<String>) -> Result<(), ApiError> {
    let store = require_vault_and_store(&app)?;
    store.set_catalog_url(url.as_deref()).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_vault_refuses_extension_store_access() {
        let tmp = tempfile::tempdir().expect("tmp");
        let mut vault = SessionVault {
            session: None,
            argon_params: None,
            identity_dir_override: None,
        };
        let err = get_store_for_tests(&mut vault, tmp.path().to_path_buf())
            .err()
            .expect("locked vault must fail");
        assert_eq!(err.code, "ALPHA-E-EXT-001");
    }
}
