use serde_json::Value;
use ureq::http::Uri;

use super::ExtError;
use super::archive::{MAX_ARCHIVE_BYTES, inspect_and_extract_archive};
use super::fetch::{MAX_API_JSON_BYTES, fetch_bytes_capped};
use super::store::{ExtensionPreview, ExtensionStore};

const GITHUB_ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubRefKind {
    DefaultBranch,
    BranchOrTag(String),
    ReleaseTag(String),
    LatestRelease,
    Commit(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubTarget {
    pub owner: String,
    pub repo: String,
    pub kind: GitHubRefKind,
}

fn is_valid_github_seg(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

pub fn parse_github_url(raw: &str, ref_override: Option<&str>) -> Result<GitHubTarget, ExtError> {
    let uri: Uri = raw
        .trim()
        .parse()
        .map_err(|e| ExtError::blocked_url(format!("invalid GitHub URL: {e}")))?;
    if uri.scheme_str() != Some("https") {
        return Err(ExtError::blocked_url("GitHub URL must use HTTPS"));
    }
    let host = uri
        .host()
        .ok_or_else(|| ExtError::blocked_url("GitHub URL missing host"))?
        .to_ascii_lowercase();
    if host != "github.com" {
        return Err(ExtError::blocked_url(
            "only public https://github.com URLs are supported",
        ));
    }

    let segs: Vec<&str> = uri
        .path()
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() < 2 {
        return Err(ExtError::blocked_url(
            "GitHub URL must include <owner>/<repo>",
        ));
    }
    let owner = segs[0].to_string();
    let repo = segs[1].strip_suffix(".git").unwrap_or(segs[1]).to_string();
    if !is_valid_github_seg(&owner) || !is_valid_github_seg(&repo) {
        return Err(ExtError::blocked_url("invalid GitHub owner or repo name"));
    }

    if let Some(r) = ref_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(GitHubTarget {
            owner,
            repo,
            kind: GitHubRefKind::BranchOrTag(r.to_string()),
        });
    }

    let kind = match segs.get(2).copied() {
        None => GitHubRefKind::DefaultBranch,
        Some("releases") => match (segs.get(3).copied(), segs.get(4).copied()) {
            (Some("tag"), Some(tag)) => GitHubRefKind::ReleaseTag(tag.to_string()),
            (Some("latest"), _) | (None, _) => GitHubRefKind::LatestRelease,
            _ => {
                return Err(ExtError::blocked_url("unsupported GitHub release URL path"));
            }
        },
        Some("tree") => {
            let r = segs[3..].join("/");
            if r.is_empty() {
                GitHubRefKind::DefaultBranch
            } else {
                GitHubRefKind::BranchOrTag(r)
            }
        }
        Some("commit") => {
            let sha = segs
                .get(3)
                .copied()
                .ok_or_else(|| ExtError::blocked_url("missing commit SHA in URL"))?;
            GitHubRefKind::Commit(sha.to_string())
        }
        _ => {
            return Err(ExtError::blocked_url(
                "unsupported GitHub URL (expected repo, release, tag, tree, or commit URL)",
            ));
        }
    };

    Ok(GitHubTarget { owner, repo, kind })
}

pub fn extract_sha256_from_sidecar(text: &str, filename: Option<&str>) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            if let Some(target_name) = filename
                && let Some(file_col) = parts.next()
            {
                let clean_col = file_col.trim_start_matches('*');
                if !clean_col.ends_with(target_name) {
                    continue;
                }
            }
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn select_release_asset_and_checksum(
    release_json: &Value,
    requested_asset: Option<&str>,
) -> Option<(String, String, Option<String>, Option<String>)> {
    let assets = release_json.get("assets")?.as_array()?;
    let mut chosen: Option<&Value> = None;

    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(req) = requested_asset {
            if name == req {
                chosen = Some(a);
                break;
            }
        } else if name.ends_with(".vsix") || name.ends_with(".zip") {
            chosen = Some(a);
            break;
        }
    }

    let asset = chosen?;
    let name = asset.get("name")?.as_str()?.to_string();
    let url = asset.get("browser_download_url")?.as_str()?.to_string();
    let digest = asset
        .get("digest")
        .and_then(|v| v.as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .map(|h| h.to_ascii_lowercase());

    let sidecar_url = assets.iter().find_map(|a| {
        let aname = a.get("name").and_then(|v| v.as_str())?;
        if aname == format!("{name}.sha256") || aname == "SHA256SUMS" {
            a.get("browser_download_url")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        } else {
            None
        }
    });

    Some((name, url, digest, sidecar_url))
}

fn fetch_json(url: &str) -> Result<Value, ExtError> {
    let bytes = fetch_bytes_capped(
        url,
        GITHUB_ALLOWED_HOSTS,
        MAX_API_JSON_BYTES,
        Some("application/vnd.github+json"),
    )?;
    serde_json::from_slice(&bytes)
        .map_err(|e| ExtError::network(format!("invalid JSON from GitHub API: {e}")))
}

fn resolve_ref_sha(owner: &str, repo: &str, r: &str) -> Result<String, ExtError> {
    let url = format!("https://api.github.com/repos/{owner}/{repo}/commits/{r}");
    let val = fetch_json(&url)?;
    let sha = val
        .get("sha")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::network("GitHub commit response missing sha"))?;
    Ok(sha.to_string())
}

pub fn prepare_github_import(
    store: &ExtensionStore,
    raw_url: &str,
    ref_override: Option<&str>,
    requested_asset: Option<&str>,
) -> Result<ExtensionPreview, ExtError> {
    let target = parse_github_url(raw_url, ref_override)?;
    let owner = &target.owner;
    let repo = &target.repo;

    let (commit_sha, archive_url, expected_sha) = match &target.kind {
        GitHubRefKind::DefaultBranch => {
            let repo_meta = fetch_json(&format!("https://api.github.com/repos/{owner}/{repo}"))?;
            let def_branch = repo_meta
                .get("default_branch")
                .and_then(|v| v.as_str())
                .unwrap_or("main");
            let sha = resolve_ref_sha(owner, repo, def_branch)?;
            let zip_url = format!("https://api.github.com/repos/{owner}/{repo}/zipball/{sha}");
            (sha, zip_url, None)
        }
        GitHubRefKind::BranchOrTag(r) | GitHubRefKind::Commit(r) => {
            let sha = resolve_ref_sha(owner, repo, r)?;
            let zip_url = format!("https://api.github.com/repos/{owner}/{repo}/zipball/{sha}");
            (sha, zip_url, None)
        }
        GitHubRefKind::LatestRelease | GitHubRefKind::ReleaseTag(_) => {
            let rel_url = if let GitHubRefKind::ReleaseTag(tag) = &target.kind {
                format!("https://api.github.com/repos/{owner}/{repo}/releases/tags/{tag}")
            } else {
                format!("https://api.github.com/repos/{owner}/{repo}/releases/latest")
            };
            let rel_json = fetch_json(&rel_url)?;
            let tag_name = rel_json
                .get("tag_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ExtError::network("GitHub release missing tag_name"))?;
            let sha = resolve_ref_sha(owner, repo, tag_name)?;

            if let Some((asset_name, asset_url, digest, sidecar_url)) =
                select_release_asset_and_checksum(&rel_json, requested_asset)
            {
                let mut checksum = digest;
                if checksum.is_none()
                    && let Some(sc_url) = sidecar_url
                    && let Ok(sc_bytes) =
                        fetch_bytes_capped(&sc_url, GITHUB_ALLOWED_HOSTS, 64 * 1024, None)
                    && let Ok(sc_txt) = String::from_utf8(sc_bytes)
                {
                    checksum = extract_sha256_from_sidecar(&sc_txt, Some(&asset_name));
                }
                (sha, asset_url, checksum)
            } else {
                let zip_url = format!("https://api.github.com/repos/{owner}/{repo}/zipball/{sha}");
                (sha, zip_url, None)
            }
        }
    };

    let archive_bytes = fetch_bytes_capped(
        &archive_url,
        GITHUB_ALLOWED_HOSTS,
        MAX_ARCHIVE_BYTES,
        Some("application/octet-stream"),
    )?;
    let extracted = inspect_and_extract_archive(&archive_bytes, expected_sha.as_deref())?;
    store.stage_extracted(
        "github",
        Some(commit_sha),
        expected_sha.is_some(),
        extracted,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_urls_and_rejects_invalid_hosts() {
        assert_eq!(
            parse_github_url("https://github.com/alpha-vcs/nord-theme", None).expect("repo"),
            GitHubTarget {
                owner: "alpha-vcs".into(),
                repo: "nord-theme".into(),
                kind: GitHubRefKind::DefaultBranch
            }
        );
        assert_eq!(
            parse_github_url(
                "https://github.com/alpha-vcs/nord/releases/tag/v1.0.0",
                None
            )
            .expect("rel"),
            GitHubTarget {
                owner: "alpha-vcs".into(),
                repo: "nord".into(),
                kind: GitHubRefKind::ReleaseTag("v1.0.0".into())
            }
        );
        assert_eq!(
            parse_github_url("https://gitlab.com/a/b", None)
                .expect_err("non-github")
                .code,
            "ALPHA-E-EXT-005"
        );
    }

    #[test]
    fn selects_release_asset_and_parses_sha256_sidecar() {
        let rel = serde_json::json!({
            "tag_name": "v1.0.0",
            "assets": [
                {
                    "name": "nord-1.0.0.vsix",
                    "browser_download_url": "https://github.com/a/b/releases/download/v1.0.0/nord-1.0.0.vsix",
                    "digest": "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
                {
                    "name": "nord-1.0.0.vsix.sha256",
                    "browser_download_url": "https://github.com/a/b/releases/download/v1.0.0/nord-1.0.0.vsix.sha256"
                }
            ]
        });
        let (name, _url, digest, sidecar) =
            select_release_asset_and_checksum(&rel, None).expect("asset");
        assert_eq!(name, "nord-1.0.0.vsix");
        assert_eq!(
            digest.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert!(sidecar.is_some());

        let sidecar_txt =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  nord-1.0.0.vsix\n";
        assert_eq!(
            extract_sha256_from_sidecar(sidecar_txt, Some("nord-1.0.0.vsix")).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }
}
