use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

use sha2::{Digest, Sha256};

use super::ExtError;
use super::manifest::{
    NormalizedManifest, PackageFormat, ParsedSnippet, ParsedTheme, parse_native_manifest,
    parse_snippets_jsonc, parse_theme_jsonc, parse_vsix_manifest,
};

pub const MAX_ARCHIVE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_UNCOMPRESSED_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 2_000;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone)]
pub struct ExtractedExtension {
    pub sha256_hex: String,
    pub manifest: NormalizedManifest,
    pub themes: Vec<ParsedTheme>,
    pub snippets_by_lang: BTreeMap<String, Vec<ParsedSnippet>>,
    pub license_text: Option<String>,
    pub raw_files: BTreeMap<String, Vec<u8>>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn normalize_archive_rel_path(raw: &str) -> Result<String, ExtError> {
    if raw.contains('\\') {
        return Err(ExtError::archive_unsafe(format!(
            "unsafe backslash in archive path '{raw}'"
        )));
    }
    if raw.starts_with('/') {
        return Err(ExtError::archive_unsafe(format!(
            "absolute archive path '{raw}' is not allowed"
        )));
    }
    // Reject Windows drive prefix like C:foo
    if raw.len() >= 2 && raw.as_bytes()[1] == b':' && raw.as_bytes()[0].is_ascii_alphabetic() {
        return Err(ExtError::archive_unsafe(format!(
            "drive-prefixed path '{raw}' is not allowed"
        )));
    }

    let mut clean_parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ExtError::archive_unsafe(format!(
                "path traversal '..' in archive path '{raw}'"
            )));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(ExtError::archive_unsafe(format!(
                "Windows reserved filename in archive path '{raw}'"
            )));
        }
        clean_parts.push(seg);
    }
    if clean_parts.is_empty() {
        return Err(ExtError::archive_unsafe("empty archive path"));
    }
    Ok(clean_parts.join("/"))
}

fn resolve_manifest_ref(base_prefix: &str, rel_ref: &str) -> Result<String, ExtError> {
    let trimmed = rel_ref.trim().trim_start_matches("./");
    let joined = if base_prefix.is_empty() {
        trimmed.to_string()
    } else {
        format!("{base_prefix}/{trimmed}")
    };
    normalize_archive_rel_path(&joined)
}

fn read_entry_capped<R: Read>(
    reader: &mut R,
    remaining_total: &mut u64,
    entry_name: &str,
) -> Result<Vec<u8>, ExtError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut file_total: u64 = 0;

    loop {
        let n = reader.read(&mut chunk).map_err(|e| {
            ExtError::archive_unsafe(format!("failed reading archive entry '{entry_name}': {e}"))
        })?;
        if n == 0 {
            break;
        }
        file_total = file_total.saturating_add(n as u64);
        if file_total > MAX_FILE_BYTES {
            return Err(ExtError::archive_unsafe(format!(
                "archive entry '{entry_name}' exceeds 5 MiB per-file limit"
            )));
        }
        if *remaining_total < n as u64 {
            return Err(ExtError::archive_unsafe(
                "archive exceeds 100 MiB uncompressed total limit",
            ));
        }
        *remaining_total -= n as u64;
        buf.extend_from_slice(&chunk[..n]);
    }

    Ok(buf)
}

pub fn inspect_and_extract_archive(
    archive_bytes: &[u8],
    expected_sha256: Option<&str>,
) -> Result<ExtractedExtension, ExtError> {
    if archive_bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(ExtError::archive_unsafe(
            "archive exceeds 25 MiB download limit",
        ));
    }

    let actual_sha = sha256_hex(archive_bytes);
    if let Some(expected) = expected_sha256 {
        let clean_exp = expected.trim().to_ascii_lowercase();
        if clean_exp != actual_sha {
            return Err(ExtError::checksum_mismatch(format!(
                "checksum mismatch: expected {clean_exp}, got {actual_sha}"
            )));
        }
    }

    let cursor = Cursor::new(archive_bytes);
    let mut zip = zip::ZipArchive::new(cursor)
        .map_err(|e| ExtError::archive_unsafe(format!("invalid zip/vsix archive: {e}")))?;

    if zip.len() > MAX_ENTRIES {
        return Err(ExtError::archive_unsafe(format!(
            "archive has {} entries, exceeding 2,000 entry limit",
            zip.len()
        )));
    }

    let mut seen_lower = BTreeSet::new();
    let mut index_by_path: BTreeMap<String, usize> = BTreeMap::new();

    for i in 0..zip.len() {
        let entry = zip
            .by_index_raw(i)
            .map_err(|e| ExtError::archive_unsafe(format!("corrupt zip entry: {e}")))?;
        let entry_name = entry
            .name()
            .map_err(|e| ExtError::archive_unsafe(format!("invalid zip entry name: {e}")))?
            .into_owned();
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            return Err(ExtError::archive_unsafe(format!(
                "symlinks are not allowed in extension archives ('{entry_name}')"
            )));
        }
        if entry.is_dir() {
            continue;
        }
        let norm = normalize_archive_rel_path(&entry_name)?;
        let lower = norm.to_ascii_lowercase();
        if !seen_lower.insert(lower) {
            return Err(ExtError::archive_unsafe(format!(
                "case-insensitive duplicate path '{norm}' in archive"
            )));
        }
        index_by_path.insert(norm, i);
    }

    let mut remaining_total = MAX_UNCOMPRESSED_BYTES;

    // Package precedence: native `alpha-extension.json` at root or `extension/` takes precedence
    // over `extension/package.json`; GitHub source zipballs strip one top-level folder first.
    let (format, base_prefix, manifest_path) = if index_by_path.contains_key("alpha-extension.json")
    {
        (
            PackageFormat::NativeAlpha,
            String::new(),
            "alpha-extension.json".to_string(),
        )
    } else if index_by_path.contains_key("extension/alpha-extension.json") {
        (
            PackageFormat::NativeAlpha,
            "extension".to_string(),
            "extension/alpha-extension.json".to_string(),
        )
    } else if index_by_path.contains_key("extension/package.json") {
        (
            PackageFormat::Vsix,
            "extension".to_string(),
            "extension/package.json".to_string(),
        )
    } else {
        let top_dirs: BTreeSet<String> = index_by_path
            .keys()
            .filter_map(|k| k.split('/').next().map(str::to_string))
            .collect();
        if top_dirs.len() == 1 {
            let prefix = top_dirs.into_iter().next().unwrap_or_default();
            let candidate = format!("{prefix}/alpha-extension.json");
            if index_by_path.contains_key(&candidate) {
                (PackageFormat::NativeAlpha, prefix, candidate)
            } else {
                return Err(ExtError::invalid_manifest(
                    "missing alpha-extension.json at stripped GitHub archive root",
                ));
            }
        } else {
            return Err(ExtError::invalid_manifest(
                "missing alpha-extension.json or extension/package.json in archive",
            ));
        }
    };

    let manifest_idx = index_by_path
        .get(&manifest_path)
        .copied()
        .ok_or_else(|| ExtError::invalid_manifest("manifest entry missing"))?;
    let manifest_bytes = {
        let mut entry = zip
            .by_index(manifest_idx)
            .map_err(|e| ExtError::archive_unsafe(format!("failed opening manifest: {e}")))?;
        read_entry_capped(&mut entry, &mut remaining_total, &manifest_path)?
    };
    let manifest_str = String::from_utf8(manifest_bytes)
        .map_err(|e| ExtError::invalid_manifest(format!("manifest is not UTF-8: {e}")))?;

    let mut manifest = match format {
        PackageFormat::NativeAlpha => parse_native_manifest(&manifest_str)?,
        PackageFormat::Vsix => parse_vsix_manifest(&manifest_str)?,
    };

    let mut raw_files = BTreeMap::new();
    let canonical_manifest_name = match format {
        PackageFormat::NativeAlpha => "alpha-extension.json".to_string(),
        PackageFormat::Vsix => "package.json".to_string(),
    };
    raw_files.insert(canonical_manifest_name, manifest_str.into_bytes());

    // Optional license file
    let mut license_text = None;
    for candidate in ["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"] {
        let full = if base_prefix.is_empty() {
            candidate.to_string()
        } else {
            format!("{base_prefix}/{candidate}")
        };
        if let Some(&idx) = index_by_path.get(&full) {
            let mut entry = zip
                .by_index(idx)
                .map_err(|e| ExtError::archive_unsafe(format!("failed reading license: {e}")))?;
            let bytes = read_entry_capped(&mut entry, &mut remaining_total, &full)?;
            if let Ok(txt) = String::from_utf8(bytes.clone()) {
                license_text = Some(txt);
            }
            raw_files.insert(candidate.to_string(), bytes);
            break;
        }
    }

    // Extract referenced themes
    let mut parsed_themes = Vec::new();
    for t in &manifest.themes {
        let archive_path = resolve_manifest_ref(&base_prefix, &t.path)?;
        let &idx = index_by_path.get(&archive_path).ok_or_else(|| {
            ExtError::invalid_manifest(format!(
                "referenced theme '{}' not found in archive",
                t.path
            ))
        })?;
        let mut entry = zip
            .by_index(idx)
            .map_err(|e| ExtError::archive_unsafe(format!("failed reading theme: {e}")))?;
        let bytes = read_entry_capped(&mut entry, &mut remaining_total, &archive_path)?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| {
            ExtError::invalid_manifest(format!("theme '{}' not UTF-8: {e}", t.path))
        })?;
        let parsed = parse_theme_jsonc(&t.id, &t.label, t.ui_theme.as_deref(), &text)?;
        if !parsed.unmapped_scopes.is_empty() {
            manifest.warnings.push(format!(
                "theme '{}' has {} unmapped TextMate scopes (partial support)",
                t.label,
                parsed.unmapped_scopes.len()
            ));
        }
        parsed_themes.push(parsed);
        let store_rel = normalize_archive_rel_path(t.path.trim().trim_start_matches("./"))?;
        raw_files.insert(store_rel, bytes);
    }

    // Extract referenced snippets
    let mut snippets_by_lang: BTreeMap<String, Vec<ParsedSnippet>> = BTreeMap::new();
    for s in &manifest.snippets {
        let archive_path = resolve_manifest_ref(&base_prefix, &s.path)?;
        let &idx = index_by_path.get(&archive_path).ok_or_else(|| {
            ExtError::invalid_manifest(format!(
                "referenced snippet '{}' not found in archive",
                s.path
            ))
        })?;
        let mut entry = zip
            .by_index(idx)
            .map_err(|e| ExtError::archive_unsafe(format!("failed reading snippet: {e}")))?;
        let bytes = read_entry_capped(&mut entry, &mut remaining_total, &archive_path)?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| {
            ExtError::invalid_manifest(format!("snippet '{}' not UTF-8: {e}", s.path))
        })?;
        let (parsed, skipped) = parse_snippets_jsonc(&text)?;
        for sk in skipped {
            manifest
                .warnings
                .push(format!("skipped snippet in '{}': {sk}", s.path));
        }
        snippets_by_lang
            .entry(s.language.clone())
            .or_default()
            .extend(parsed);
        let store_rel = normalize_archive_rel_path(s.path.trim().trim_start_matches("./"))?;
        raw_files.insert(store_rel, bytes);
    }

    Ok(ExtractedExtension {
        sha256_hex: actual_sha,
        manifest,
        themes: parsed_themes,
        snippets_by_lang,
        license_text,
        raw_files,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn build_zip(entries: Vec<(&str, &[u8], Option<u32>)>) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut cursor);
            for (name, data, mode) in entries {
                let mut opts = SimpleFileOptions::default();
                if let Some(m) = mode {
                    opts = opts.unix_permissions(m);
                }
                w.start_file(name, opts).expect("start file");
                w.write_all(data).expect("write");
            }
            w.finish().expect("finish");
        }
        cursor.into_inner()
    }

    #[test]
    fn rejects_traversal_symlink_windows_reserved_and_case_duplicates() {
        let manifest = br#"{"schemaVersion":1,"id":"a.b","version":"1.0.0","displayName":"T","engines":{"alpha":"^1.0.0"},"runtime":"declarative","permissions":[]}"#;

        let traversal = build_zip(vec![
            ("alpha-extension.json", manifest, None),
            ("../evil.txt", b"x", None),
        ]);
        assert_eq!(
            inspect_and_extract_archive(&traversal, None)
                .expect_err("traversal")
                .code,
            "ALPHA-E-EXT-007"
        );

        let mut symlink_cursor = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut symlink_cursor);
            w.start_file("alpha-extension.json", SimpleFileOptions::default())
                .expect("start");
            w.write_all(manifest).expect("write");
            w.add_symlink(
                "themes/link.json",
                "/etc/passwd",
                SimpleFileOptions::default(),
            )
            .expect("symlink");
            w.finish().expect("finish");
        }
        let symlink = symlink_cursor.into_inner();
        assert_eq!(
            inspect_and_extract_archive(&symlink, None)
                .expect_err("symlink")
                .code,
            "ALPHA-E-EXT-007"
        );

        let win_res = build_zip(vec![
            ("alpha-extension.json", manifest, None),
            ("themes/CON.json", b"{}", None),
        ]);
        assert_eq!(
            inspect_and_extract_archive(&win_res, None)
                .expect_err("win reserved")
                .code,
            "ALPHA-E-EXT-007"
        );

        let dup = build_zip(vec![
            ("alpha-extension.json", manifest, None),
            ("themes/Dark.json", b"{}", None),
            ("themes/dark.json", b"{}", None),
        ]);
        assert_eq!(
            inspect_and_extract_archive(&dup, None)
                .expect_err("case dup")
                .code,
            "ALPHA-E-EXT-007"
        );
    }

    #[test]
    fn enforces_checksum_and_per_file_size_limit_and_selective_extraction() {
        let manifest = br#"{
            "schemaVersion": 1,
            "id": "alpha-dev.clean",
            "version": "1.0.0",
            "displayName": "Clean",
            "engines": { "alpha": "^1.0.0" },
            "runtime": "declarative",
            "permissions": [],
            "contributes": {
                "themes": [{ "id": "c", "label": "C", "path": "themes/c.json" }]
            }
        }"#;
        let theme = br##"{"type":"dark","colors":{"editor.background":"#112233"}}"##;
        let archive = build_zip(vec![
            ("alpha-extension.json", manifest, None),
            ("themes/c.json", theme, None),
            ("unreferenced.js", b"alert(1)", None),
        ]);

        assert_eq!(
            inspect_and_extract_archive(&archive, Some("0000"))
                .expect_err("bad sha")
                .code,
            "ALPHA-E-EXT-004"
        );

        let sha = sha256_hex(&archive);
        let extracted = inspect_and_extract_archive(&archive, Some(&sha)).expect("ok");
        assert!(extracted.raw_files.contains_key("themes/c.json"));
        assert!(!extracted.raw_files.contains_key("unreferenced.js"));

        // > 5 MiB referenced file
        let big = vec![b' '; 5 * 1024 * 1024 + 10];
        let big_archive = build_zip(vec![
            ("alpha-extension.json", manifest, None),
            ("themes/c.json", &big, None),
        ]);
        assert_eq!(
            inspect_and_extract_archive(&big_archive, None)
                .expect_err("5 MiB")
                .code,
            "ALPHA-E-EXT-007"
        );
    }
}
