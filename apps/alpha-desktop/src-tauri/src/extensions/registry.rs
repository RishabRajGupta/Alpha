use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ExtError;
use super::archive::{MAX_ARCHIVE_BYTES, inspect_and_extract_archive};
use super::fetch::{MAX_API_JSON_BYTES, fetch_bytes_capped, validate_https_url};
use super::github::extract_sha256_from_sidecar;
use super::manifest::{validate_extension_id, validate_semver};
use super::store::{ExtensionPreview, ExtensionStore};

const OPENVSX_ALLOWED_HOSTS: &[&str] = &["open-vsx.org"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchItemDto {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub publisher: String,
    pub description: String,
    pub source: String,
    pub compatibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrySearchResultDto {
    pub total_size: usize,
    pub offset: usize,
    pub items: Vec<RegistrySearchItemDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryDetailDto {
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub publisher: String,
    pub description: String,
    pub license: String,
    pub source: String,
    pub download_url: String,
    pub sha256: Option<String>,
    pub sha256_url: Option<String>,
    pub compatibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionUpdateCheckDto {
    pub id: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub source: String,
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn parse_openvsx_search(
    val: &Value,
    offset: usize,
) -> Result<RegistrySearchResultDto, ExtError> {
    let total_size = val.get("totalSize").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let arr = val
        .get("extensions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ExtError::network("Open VSX search response missing extensions array"))?;

    let mut items = Vec::new();
    for item in arr {
        let ns = item
            .get("namespace")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ns.is_empty() || name.is_empty() {
            continue;
        }
        let id = format!("{ns}.{name}");
        let version = item
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("0.0.0")
            .to_string();
        let display_name = item
            .get("displayName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&name)
            .to_string();
        let description = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        items.push(RegistrySearchItemDto {
            id,
            version,
            display_name,
            publisher: ns,
            description,
            source: "openvsx".to_string(),
            compatibility: "unknown (inspect package to verify)".to_string(),
        });
    }

    Ok(RegistrySearchResultDto {
        total_size,
        offset,
        items,
    })
}

pub fn parse_openvsx_detail(val: &Value) -> Result<RegistryDetailDto, ExtError> {
    let ns = val
        .get("namespace")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::network("Open VSX detail missing namespace"))?
        .to_ascii_lowercase();
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::network("Open VSX detail missing name"))?
        .to_ascii_lowercase();
    let id = format!("{ns}.{name}");
    validate_extension_id(&id)?;

    let version = val
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::network("Open VSX detail missing version"))?
        .to_string();
    validate_semver(&version)?;

    let display_name = val
        .get("displayName")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&name)
        .to_string();
    let description = val
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let license = val
        .get("license")
        .and_then(|v| v.as_str())
        .unwrap_or("UNSPECIFIED")
        .to_string();

    let download_url = val
        .get("files")
        .and_then(|f| f.get("download"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::network("Open VSX detail missing files.download"))?
        .to_string();
    let sha256_url = val
        .get("files")
        .and_then(|f| f.get("sha256"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let sha256 = val
        .get("sha256")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    Ok(RegistryDetailDto {
        id,
        version,
        display_name,
        publisher: ns,
        description,
        license,
        source: "openvsx".to_string(),
        download_url,
        sha256,
        sha256_url,
        compatibility: "unknown (inspect package to verify)".to_string(),
    })
}

pub fn parse_custom_catalog(val: &Value) -> Result<Vec<RegistryDetailDto>, ExtError> {
    let schema = val
        .get("schemaVersion")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| ExtError::invalid_manifest("catalog missing schemaVersion"))?;
    if schema != 1 {
        return Err(ExtError::incompatible(format!(
            "unsupported catalog schemaVersion {schema}"
        )));
    }
    let arr = val
        .get("extensions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ExtError::invalid_manifest("catalog missing extensions array"))?;

    let mut out = Vec::new();
    for item in arr {
        let id = item
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExtError::invalid_manifest("catalog entry missing id"))?
            .to_ascii_lowercase();
        validate_extension_id(&id)?;
        let version = item
            .get("version")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExtError::invalid_manifest("catalog entry missing version"))?
            .to_string();
        validate_semver(&version)?;
        let display_name = item
            .get("displayName")
            .and_then(|v| v.as_str())
            .unwrap_or(&id)
            .to_string();
        let publisher = item
            .get("publisher")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| id.split('.').next().unwrap_or("unknown"))
            .to_string();
        let description = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let download_url = item
            .get("downloadUrl")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ExtError::invalid_manifest("catalog entry missing downloadUrl"))?
            .to_string();
        let sha256 = item
            .get("sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| {
                ExtError::invalid_manifest(format!(
                    "catalog entry '{id}' missing valid 64-char sha256"
                ))
            })?;

        out.push(RegistryDetailDto {
            id,
            version,
            display_name,
            publisher,
            description,
            license: "SEE PACKAGE".to_string(),
            source: "catalog".to_string(),
            download_url,
            sha256: Some(sha256),
            sha256_url: None,
            compatibility: "unknown (inspect package to verify)".to_string(),
        });
    }
    Ok(out)
}

fn catalog_host(catalog_url: &str) -> Result<String, ExtError> {
    let uri = validate_https_url(catalog_url, &[])?;
    let host = uri
        .host()
        .ok_or_else(|| ExtError::blocked_url("catalog URL missing host"))?
        .to_ascii_lowercase();
    Ok(host)
}

pub fn registry_search_live(
    store: &ExtensionStore,
    source: &str,
    query: &str,
    offset: usize,
    size: usize,
) -> Result<RegistrySearchResultDto, ExtError> {
    let capped_size = size.clamp(1, 50);
    match source {
        "openvsx" => {
            let url = format!(
                "https://open-vsx.org/api/-/search?query={}&offset={}&size={}",
                url_encode_component(query.trim()),
                offset,
                capped_size
            );
            let bytes = fetch_bytes_capped(
                &url,
                OPENVSX_ALLOWED_HOSTS,
                MAX_API_JSON_BYTES,
                Some("application/json"),
            )?;
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| ExtError::network(format!("invalid Open VSX JSON: {e}")))?;
            parse_openvsx_search(&val, offset)
        }
        "catalog" => {
            let cat_url = store
                .get_catalog_url()?
                .ok_or_else(|| ExtError::invalid_manifest("no custom catalog URL configured"))?;
            let host = catalog_host(&cat_url)?;
            let bytes = fetch_bytes_capped(
                &cat_url,
                &[host.as_str()],
                MAX_API_JSON_BYTES,
                Some("application/json"),
            )?;
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| ExtError::network(format!("invalid catalog JSON: {e}")))?;
            let all = parse_custom_catalog(&val)?;
            let q = query.trim().to_ascii_lowercase();
            let filtered: Vec<RegistrySearchItemDto> = all
                .into_iter()
                .filter(|d| {
                    q.is_empty()
                        || d.id.to_ascii_lowercase().contains(&q)
                        || d.display_name.to_ascii_lowercase().contains(&q)
                        || d.description.to_ascii_lowercase().contains(&q)
                })
                .map(|d| RegistrySearchItemDto {
                    id: d.id,
                    version: d.version,
                    display_name: d.display_name,
                    publisher: d.publisher,
                    description: d.description,
                    source: "catalog".to_string(),
                    compatibility: d.compatibility,
                })
                .collect();
            let total_size = filtered.len();
            let items = filtered
                .into_iter()
                .skip(offset)
                .take(capped_size)
                .collect();
            Ok(RegistrySearchResultDto {
                total_size,
                offset,
                items,
            })
        }
        other => Err(ExtError::invalid_manifest(format!(
            "unknown registry source '{other}'"
        ))),
    }
}

pub fn registry_get_live(
    store: &ExtensionStore,
    source: &str,
    id: &str,
    version: Option<&str>,
) -> Result<RegistryDetailDto, ExtError> {
    validate_extension_id(id)?;
    if let Some(v) = version {
        validate_semver(v)?;
    }

    match source {
        "openvsx" => {
            let (ns, name) = id
                .split_once('.')
                .ok_or_else(|| ExtError::invalid_manifest("invalid id"))?;
            let url = if let Some(v) = version {
                format!("https://open-vsx.org/api/{ns}/{name}/{v}")
            } else {
                format!("https://open-vsx.org/api/{ns}/{name}")
            };
            let bytes = fetch_bytes_capped(
                &url,
                OPENVSX_ALLOWED_HOSTS,
                MAX_API_JSON_BYTES,
                Some("application/json"),
            )?;
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| ExtError::network(format!("invalid Open VSX detail JSON: {e}")))?;
            parse_openvsx_detail(&val)
        }
        "catalog" => {
            let cat_url = store
                .get_catalog_url()?
                .ok_or_else(|| ExtError::invalid_manifest("no custom catalog URL configured"))?;
            let host = catalog_host(&cat_url)?;
            let bytes = fetch_bytes_capped(
                &cat_url,
                &[host.as_str()],
                MAX_API_JSON_BYTES,
                Some("application/json"),
            )?;
            let val: Value = serde_json::from_slice(&bytes)
                .map_err(|e| ExtError::network(format!("invalid catalog JSON: {e}")))?;
            let all = parse_custom_catalog(&val)?;
            all.into_iter()
                .find(|d| d.id == id && version.is_none_or(|v| d.version == v))
                .ok_or_else(|| ExtError::network(format!("extension '{id}' not found in catalog")))
        }
        other => Err(ExtError::invalid_manifest(format!(
            "unknown registry source '{other}'"
        ))),
    }
}

pub fn prepare_registry_install_live(
    store: &ExtensionStore,
    source: &str,
    id: &str,
    version: &str,
) -> Result<ExtensionPreview, ExtError> {
    let detail = registry_get_live(store, source, id, Some(version))?;

    let allowed_hosts: Vec<String> = match source {
        "openvsx" => OPENVSX_ALLOWED_HOSTS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        "catalog" => {
            let cat_url = store
                .get_catalog_url()?
                .ok_or_else(|| ExtError::invalid_manifest("no custom catalog URL configured"))?;
            vec![catalog_host(&cat_url)?]
        }
        _ => return Err(ExtError::invalid_manifest("unknown registry source")),
    };
    let host_refs: Vec<&str> = allowed_hosts.iter().map(String::as_str).collect();

    let mut expected_sha = detail.sha256.clone();
    if expected_sha.is_none()
        && let Some(sc_url) = detail.sha256_url.as_deref()
        && let Ok(sc_bytes) = fetch_bytes_capped(sc_url, &host_refs, 64 * 1024, None)
        && let Ok(sc_txt) = String::from_utf8(sc_bytes)
    {
        expected_sha = extract_sha256_from_sidecar(&sc_txt, None);
    }

    let archive_bytes = fetch_bytes_capped(
        &detail.download_url,
        &host_refs,
        MAX_ARCHIVE_BYTES,
        Some("application/octet-stream"),
    )?;
    let extracted = inspect_and_extract_archive(&archive_bytes, expected_sha.as_deref())?;
    store.stage_extracted(source, None, expected_sha.is_some(), extracted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openvsx_search_and_detail_fixtures() {
        let search_json = serde_json::json!({
            "totalSize": 1,
            "extensions": [
                {
                    "namespace": "Dracula",
                    "name": "Theme-Dracula",
                    "version": "2.24.0",
                    "displayName": "Dracula Official",
                    "description": "Dark theme"
                }
            ]
        });
        let s = parse_openvsx_search(&search_json, 0).expect("search");
        assert_eq!(s.items[0].id, "dracula.theme-dracula");
        assert!(s.items[0].compatibility.contains("unknown"));

        let detail_json = serde_json::json!({
            "namespace": "Dracula",
            "name": "Theme-Dracula",
            "version": "2.24.0",
            "displayName": "Dracula Official",
            "description": "Dark theme",
            "license": "MIT",
            "files": {
                "download": "https://open-vsx.org/api/Dracula/Theme-Dracula/2.24.0/file/dracula.vsix",
                "sha256": "https://open-vsx.org/api/Dracula/Theme-Dracula/2.24.0/file/dracula.sha256"
            }
        });
        let d = parse_openvsx_detail(&detail_json).expect("detail");
        assert_eq!(d.id, "dracula.theme-dracula");
        assert!(d.sha256_url.is_some());
    }

    #[test]
    fn custom_catalog_requires_valid_sha256() {
        let valid = serde_json::json!({
            "schemaVersion": 1,
            "extensions": [{
                "id": "alpha-dev.nord",
                "version": "1.0.0",
                "displayName": "Nord",
                "publisher": "alpha-dev",
                "description": "Nord",
                "downloadUrl": "https://catalog.example.com/nord.zip",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }]
        });
        assert_eq!(parse_custom_catalog(&valid).expect("valid").len(), 1);

        let missing_sha = serde_json::json!({
            "schemaVersion": 1,
            "extensions": [{
                "id": "alpha-dev.nord",
                "version": "1.0.0",
                "displayName": "Nord",
                "publisher": "alpha-dev",
                "description": "Nord",
                "downloadUrl": "https://catalog.example.com/nord.zip"
            }]
        });
        assert_eq!(
            parse_custom_catalog(&missing_sha)
                .expect_err("missing sha")
                .code,
            "ALPHA-E-EXT-002"
        );
    }
}
