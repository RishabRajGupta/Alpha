use std::collections::{BTreeMap, BTreeSet};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ExtError;

pub const ALPHA_ENGINE_VERSION: &str = "1.0.0";

const ALLOWED_COMMAND_ACTIONS: &[&str] = &[
    "view.code",
    "view.explorer",
    "view.changes",
    "view.backups",
    "view.share",
    "view.team",
    "view.codemap",
    "view.extensions",
    "palette.open",
    "palette.commands",
    "quickOpen.open",
];

const RESERVED_RUNTIMES: &[&str] = &["wasm", "worker-js"];
const RESERVED_PERMISSIONS: &[&str] = &["fs.read", "vcs.read", "lsp", "terminal"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageFormat {
    NativeAlpha,
    Vsix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeContribRef {
    pub id: String,
    pub label: String,
    pub path: String,
    pub ui_theme: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnippetContribRef {
    pub language: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandContrib {
    pub id: String,
    pub title: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeybindingContrib {
    pub command: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedManifest {
    pub format: PackageFormat,
    pub id: String,
    pub version: String,
    pub display_name: String,
    pub description: String,
    pub license: String,
    pub runtime: String,
    pub permissions: Vec<String>,
    pub themes: Vec<ThemeContribRef>,
    pub snippets: Vec<SnippetContribRef>,
    pub commands: Vec<CommandContrib>,
    pub keybindings: Vec<KeybindingContrib>,
    pub warnings: Vec<String>,
    pub skipped_contributions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTokenRule {
    pub tags: Vec<String>,
    pub color: Option<String>,
    pub font_style: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTheme {
    pub id: String,
    pub label: String,
    pub appearance: String,
    pub colors: BTreeMap<String, String>,
    pub token_rules: Vec<ParsedTokenRule>,
    pub unmapped_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedSnippet {
    pub name: String,
    pub prefix: String,
    pub template: String,
    pub description: String,
}

pub fn validate_extension_id(id: &str) -> Result<(), ExtError> {
    let Some((pub_part, name_part)) = id.split_once('.') else {
        return Err(ExtError::invalid_manifest(format!(
            "invalid extension id '{id}': expected <publisher>.<name>"
        )));
    };
    if name_part.contains('.') || !is_valid_id_segment(pub_part) || !is_valid_id_segment(name_part)
    {
        return Err(ExtError::invalid_manifest(format!(
            "invalid extension id '{id}': segments must match ^[a-z0-9][a-z0-9_-]*$"
        )));
    }
    Ok(())
}

fn is_valid_id_segment(seg: &str) -> bool {
    let mut chars = seg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn validate_semver(version: &str) -> Result<Version, ExtError> {
    Version::parse(version)
        .map_err(|e| ExtError::invalid_manifest(format!("invalid semver '{version}': {e}")))
}

pub fn validate_hex_color(raw: &str) -> Result<String, ExtError> {
    let s = raw.trim();
    let Some(hex) = s.strip_prefix('#') else {
        return Err(ExtError::invalid_manifest(format!(
            "invalid color '{raw}': expected #RGB, #RGBA, #RRGGBB, or #RRGGBBAA"
        )));
    };
    if !matches!(hex.len(), 3 | 4 | 6 | 8) || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ExtError::invalid_manifest(format!(
            "invalid hex color '{raw}'"
        )));
    }
    Ok(s.to_ascii_lowercase())
}

/// Strip JSONC comments (`//`, `/* ... */`) and trailing commas while preserving strings.
pub fn strip_jsonc(input: &str) -> Result<String, ExtError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'\\' {
                if i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
                    i += 2;
                    continue;
                }
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push(b);
            i += 1;
            continue;
        }

        // Line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
            if !closed {
                return Err(ExtError::invalid_manifest(
                    "unterminated block comment in JSONC",
                ));
            }
            continue;
        }

        out.push(b);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let mut no_trailing = Vec::with_capacity(out.len());
    let mut j = 0;
    in_string = false;
    while j < out.len() {
        let b = out[j];
        if in_string {
            no_trailing.push(b);
            if b == b'\\' && j + 1 < out.len() {
                no_trailing.push(out[j + 1]);
                j += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            j += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            no_trailing.push(b);
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < out.len() && out[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < out.len() && (out[k] == b'}' || out[k] == b']') {
                j += 1;
                continue;
            }
        }
        no_trailing.push(b);
        j += 1;
    }

    String::from_utf8(no_trailing)
        .map_err(|e| ExtError::invalid_manifest(format!("invalid UTF-8 in manifest: {e}")))
}

pub fn parse_jsonc_value(input: &str) -> Result<Value, ExtError> {
    let clean = strip_jsonc(input)?;
    serde_json::from_str(&clean)
        .map_err(|e| ExtError::invalid_manifest(format!("invalid JSON/JSONC: {e}")))
}

pub fn parse_native_manifest(raw_json: &str) -> Result<NormalizedManifest, ExtError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| ExtError::invalid_manifest(format!("invalid alpha-extension.json: {e}")))?;
    let obj = val
        .as_object()
        .ok_or_else(|| ExtError::invalid_manifest("manifest root must be a JSON object"))?;

    let schema_version = obj
        .get("schemaVersion")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| ExtError::invalid_manifest("missing or invalid schemaVersion"))?;
    if schema_version != 1 {
        return Err(ExtError::incompatible(format!(
            "unsupported schemaVersion {schema_version}; expected 1"
        )));
    }

    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::invalid_manifest("missing id"))?
        .to_string();
    validate_extension_id(&id)?;

    let version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::invalid_manifest("missing version"))?
        .to_string();
    validate_semver(&version)?;

    let display_name = obj
        .get("displayName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ExtError::invalid_manifest("missing displayName"))?
        .to_string();

    let description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let license = obj
        .get("license")
        .and_then(|v| v.as_str())
        .unwrap_or("UNLICENSED")
        .to_string();

    // Check engines.alpha
    let alpha_req_str = obj
        .get("engines")
        .and_then(|e| e.get("alpha"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::invalid_manifest("missing engines.alpha requirement"))?;
    let alpha_req = VersionReq::parse(alpha_req_str).map_err(|e| {
        ExtError::invalid_manifest(format!("invalid engines.alpha '{alpha_req_str}': {e}"))
    })?;
    let alpha_ver = Version::parse(ALPHA_ENGINE_VERSION)
        .map_err(|e| ExtError::invalid_manifest(format!("internal engine error: {e}")))?;
    if !alpha_req.matches(&alpha_ver) {
        return Err(ExtError::incompatible(format!(
            "extension requires Alpha {alpha_req_str}, current is {ALPHA_ENGINE_VERSION}"
        )));
    }

    // Check runtime
    let runtime = obj
        .get("runtime")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::invalid_manifest("missing runtime"))?;
    if RESERVED_RUNTIMES.contains(&runtime) || runtime != "declarative" {
        return Err(ExtError::incompatible(format!(
            "unsupported runtime '{runtime}': only 'declarative' is supported in v1"
        )));
    }

    // Check permissions (must be empty in v1)
    let perms_val = obj
        .get("permissions")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ExtError::invalid_manifest("permissions must be an array"))?;
    if !perms_val.is_empty() {
        let names: Vec<String> = perms_val
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        let has_reserved = names
            .iter()
            .any(|p| RESERVED_PERMISSIONS.contains(&p.as_str()));
        return Err(ExtError::incompatible(format!(
            "permissions are not supported in v1 (requested: {}; reserved: {})",
            names.join(", "),
            if has_reserved { "yes" } else { "no" }
        )));
    }

    let mut warnings = Vec::new();
    let mut themes = Vec::new();
    let mut snippets = Vec::new();
    let mut commands = Vec::new();
    let mut keybindings = Vec::new();

    if let Some(contribs) = obj.get("contributes").and_then(|v| v.as_object()) {
        for (key, val) in contribs {
            match key.as_str() {
                "grammars" | "languagePacks" => {
                    return Err(ExtError::incompatible(format!(
                        "contributes.{key} is not supported in v1"
                    )));
                }
                "themes" => {
                    let arr = val.as_array().ok_or_else(|| {
                        ExtError::invalid_manifest("contributes.themes must be an array")
                    })?;
                    for item in arr {
                        let tid = item
                            .get("id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("theme missing id"))?
                            .to_string();
                        let label = item
                            .get("label")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&tid)
                            .to_string();
                        let path = item
                            .get("path")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("theme missing path"))?
                            .to_string();
                        let ui_theme = item
                            .get("uiTheme")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        themes.push(ThemeContribRef {
                            id: tid,
                            label,
                            path,
                            ui_theme,
                        });
                    }
                }
                "snippets" => {
                    let arr = val.as_array().ok_or_else(|| {
                        ExtError::invalid_manifest("contributes.snippets must be an array")
                    })?;
                    for item in arr {
                        let language = item
                            .get("language")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("snippet missing language"))?
                            .to_ascii_lowercase();
                        let path = item
                            .get("path")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("snippet missing path"))?
                            .to_string();
                        snippets.push(SnippetContribRef { language, path });
                    }
                }
                "commands" => {
                    let arr = val.as_array().ok_or_else(|| {
                        ExtError::invalid_manifest("contributes.commands must be an array")
                    })?;
                    for item in arr {
                        let cid = item
                            .get("id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("command missing id"))?
                            .to_string();
                        let title = item
                            .get("title")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("command missing title"))?
                            .to_string();
                        let action = item
                            .get("action")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("command missing action"))?
                            .to_string();
                        if !ALLOWED_COMMAND_ACTIONS.contains(&action.as_str()) {
                            return Err(ExtError::incompatible(format!(
                                "command action '{action}' is not in the harmless allowlist"
                            )));
                        }
                        commands.push(CommandContrib {
                            id: cid,
                            title,
                            action,
                        });
                    }
                }
                "keybindings" => {
                    let arr = val.as_array().ok_or_else(|| {
                        ExtError::invalid_manifest("contributes.keybindings must be an array")
                    })?;
                    for item in arr {
                        let command = item
                            .get("command")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                ExtError::invalid_manifest("keybinding missing command")
                            })?
                            .to_string();
                        let key_str = item
                            .get("key")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| ExtError::invalid_manifest("keybinding missing key"))?
                            .to_string();
                        keybindings.push(KeybindingContrib {
                            command,
                            key: key_str,
                        });
                    }
                }
                other => {
                    warnings.push(format!("ignored unknown contribution key '{other}'"));
                }
            }
        }
    }

    Ok(NormalizedManifest {
        format: PackageFormat::NativeAlpha,
        id,
        version,
        display_name,
        description,
        license,
        runtime: "declarative".to_string(),
        permissions: Vec::new(),
        themes,
        snippets,
        commands,
        keybindings,
        warnings,
        skipped_contributions: Vec::new(),
    })
}

pub fn parse_vsix_manifest(raw_jsonc: &str) -> Result<NormalizedManifest, ExtError> {
    let val = parse_jsonc_value(raw_jsonc)?;
    let obj = val
        .as_object()
        .ok_or_else(|| ExtError::invalid_manifest("package.json root must be an object"))?;

    let publisher = obj
        .get("publisher")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ExtError::invalid_manifest("package.json missing publisher"))?
        .to_ascii_lowercase();
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ExtError::invalid_manifest("package.json missing name"))?
        .to_ascii_lowercase();
    let id = format!("{publisher}.{name}");
    validate_extension_id(&id)?;

    let version = obj
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ExtError::invalid_manifest("package.json missing version"))?
        .to_string();
    validate_semver(&version)?;

    let display_name = obj
        .get("displayName")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&name)
        .to_string();
    let description = obj
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let license = obj
        .get("license")
        .and_then(|v| v.as_str())
        .unwrap_or("SEE LICENSE IN PACKAGE")
        .to_string();

    let mut warnings = Vec::new();
    let mut skipped_contributions = Vec::new();
    if obj.contains_key("main") || obj.contains_key("browser") {
        warnings.push(
            "This package declares a JS entrypoint (main/browser); executable code is ignored and the extension may not work as described."
                .to_string(),
        );
    }

    let mut themes = Vec::new();
    let mut snippets = Vec::new();

    if let Some(contribs) = obj.get("contributes").and_then(|v| v.as_object()) {
        for (key, val) in contribs {
            match key.as_str() {
                "themes" => {
                    if let Some(arr) = val.as_array() {
                        for (idx, item) in arr.iter().enumerate() {
                            if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                                let label = item
                                    .get("label")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Theme")
                                    .to_string();
                                let tid = item
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string)
                                    .unwrap_or_else(|| format!("{id}.theme-{idx}"));
                                let ui_theme = item
                                    .get("uiTheme")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                                themes.push(ThemeContribRef {
                                    id: tid,
                                    label,
                                    path: path.to_string(),
                                    ui_theme,
                                });
                            }
                        }
                    }
                }
                "snippets" => {
                    if let Some(arr) = val.as_array() {
                        for item in arr {
                            if let (Some(lang), Some(path)) = (
                                item.get("language").and_then(|v| v.as_str()),
                                item.get("path").and_then(|v| v.as_str()),
                            ) {
                                snippets.push(SnippetContribRef {
                                    language: lang.to_ascii_lowercase(),
                                    path: path.to_string(),
                                });
                            }
                        }
                    }
                }
                other => {
                    skipped_contributions.push(other.to_string());
                }
            }
        }
    }

    if themes.is_empty() && snippets.is_empty() {
        return Err(ExtError::incompatible(
            "incompatible runtime: no declarative themes or snippets remain after filtering",
        ));
    }

    Ok(NormalizedManifest {
        format: PackageFormat::Vsix,
        id,
        version,
        display_name,
        description,
        license,
        runtime: "declarative".to_string(),
        permissions: Vec::new(),
        themes,
        snippets,
        commands: Vec::new(),
        keybindings: Vec::new(),
        warnings,
        skipped_contributions,
    })
}

pub fn parse_theme_jsonc(
    id: &str,
    label: &str,
    ui_theme: Option<&str>,
    raw_jsonc: &str,
) -> Result<ParsedTheme, ExtError> {
    let val = parse_jsonc_value(raw_jsonc)?;
    let obj = val
        .as_object()
        .ok_or_else(|| ExtError::invalid_manifest("theme file must be a JSON object"))?;

    let appearance = match obj.get("type").and_then(|v| v.as_str()).or(ui_theme) {
        Some("vs") | Some("light") => "light".to_string(),
        _ => "dark".to_string(),
    };

    let mut colors = BTreeMap::new();
    if let Some(col_obj) = obj.get("colors").and_then(|v| v.as_object()) {
        for (k, v) in col_obj {
            if let Some(raw_hex) = v.as_str() {
                let hex = validate_hex_color(raw_hex)?;
                colors.insert(k.clone(), hex);
            }
        }
    }

    let mut token_rules = Vec::new();
    let mut unmapped_scopes = BTreeSet::new();
    if let Some(arr) = obj.get("tokenColors").and_then(|v| v.as_array()) {
        for rule in arr {
            let mut scopes: Vec<String> = Vec::new();
            match rule.get("scope") {
                Some(Value::String(s)) => {
                    for part in s.split(',') {
                        let t = part.trim();
                        if !t.is_empty() {
                            scopes.push(t.to_string());
                        }
                    }
                }
                Some(Value::Array(a)) => {
                    for s in a {
                        if let Some(st) = s.as_str() {
                            let t = st.trim();
                            if !t.is_empty() {
                                scopes.push(t.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }

            let settings = rule.get("settings").and_then(|v| v.as_object());
            let color = match settings
                .and_then(|s| s.get("foreground"))
                .and_then(|v| v.as_str())
            {
                Some(c) => Some(validate_hex_color(c)?),
                None => None,
            };
            let font_style = settings
                .and_then(|s| s.get("fontStyle"))
                .and_then(|v| v.as_str())
                .map(str::to_string);

            let mut tags = BTreeSet::new();
            for sc in &scopes {
                if let Some(tag) = map_textmate_scope_to_lezer(sc) {
                    tags.insert(tag.to_string());
                } else {
                    unmapped_scopes.insert(sc.clone());
                }
            }
            if !tags.is_empty() && (color.is_some() || font_style.is_some()) {
                token_rules.push(ParsedTokenRule {
                    tags: tags.into_iter().collect(),
                    color,
                    font_style,
                });
            }
        }
    }

    Ok(ParsedTheme {
        id: id.to_string(),
        label: label.to_string(),
        appearance,
        colors,
        token_rules,
        unmapped_scopes: unmapped_scopes.into_iter().collect(),
    })
}

fn map_textmate_scope_to_lezer(scope: &str) -> Option<&'static str> {
    let s = scope.to_ascii_lowercase();
    if s.starts_with("comment") {
        Some("comment")
    } else if s.starts_with("string") {
        Some("string")
    } else if s.starts_with("constant.numeric") {
        Some("number")
    } else if s.starts_with("constant.language") {
        Some("bool")
    } else if s.starts_with("keyword.operator") {
        Some("operatorKeyword")
    } else if s.starts_with("keyword.control") {
        Some("controlKeyword")
    } else if s.starts_with("keyword")
        || s.starts_with("storage.type")
        || s.starts_with("storage.modifier")
    {
        Some("keyword")
    } else if s.starts_with("entity.name.function") || s.starts_with("support.function") {
        Some("function")
    } else if s.starts_with("entity.name.type")
        || s.starts_with("entity.name.class")
        || s.starts_with("support.type")
        || s.starts_with("support.class")
    {
        Some("typeName")
    } else if s.starts_with("entity.name.tag") {
        Some("tagName")
    } else if s.starts_with("entity.other.attribute-name") {
        Some("attributeName")
    } else if s.starts_with("variable.parameter") || s.starts_with("variable") {
        Some("variableName")
    } else if s.starts_with("markup.heading") {
        Some("heading")
    } else if s.starts_with("invalid") {
        Some("invalid")
    } else {
        None
    }
}

pub fn parse_snippets_jsonc(
    raw_jsonc: &str,
) -> Result<(Vec<ParsedSnippet>, Vec<String>), ExtError> {
    let val = parse_jsonc_value(raw_jsonc)?;
    let obj = val
        .as_object()
        .ok_or_else(|| ExtError::invalid_manifest("snippets file must be a JSON object"))?;

    let mut out = Vec::new();
    let mut skipped = Vec::new();

    for (name, entry) in obj {
        let Some(prefix) = entry.get("prefix").and_then(|v| v.as_str()) else {
            skipped.push(format!("{name}: missing prefix"));
            continue;
        };
        let body = match entry.get("body") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            _ => {
                skipped.push(format!("{name}: missing body"));
                continue;
            }
        };

        // Reject unsupported TextMate regex transforms or choice placeholders
        if body.contains("${") && (body.contains('/') || body.contains('|')) {
            skipped.push(format!(
                "{name}: unsupported snippet transform/choice syntax"
            ));
            continue;
        }
        // Convert simple `$1` / `${1:default}` / `$0` to CodeMirror `${1}` / `${1:default}` / `${}`
        let template = convert_snippet_body(&body);
        let description = entry
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        out.push(ParsedSnippet {
            name: name.clone(),
            prefix: prefix.to_string(),
            template,
            description,
        });
    }

    Ok((out, skipped))
}

fn convert_snippet_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 8);
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            if chars[i + 1] == '0' {
                out.push_str("${}");
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && chars[end].is_ascii_digit() {
                end += 1;
            }
            let num: String = chars[start..end].iter().collect();
            out.push_str("${");
            out.push_str(&num);
            out.push('}');
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_manifest_validates_id_runtime_permissions_and_actions() {
        let valid = r#"{
            "schemaVersion": 1,
            "id": "alpha-dev.nord-theme",
            "version": "1.2.0",
            "displayName": "Nord Theme",
            "license": "MIT",
            "engines": { "alpha": "^1.0.0" },
            "runtime": "declarative",
            "permissions": [],
            "contributes": {
                "themes": [{ "id": "nord", "label": "Nord", "path": "themes/nord.json" }],
                "commands": [{ "id": "alpha-dev.nord-theme.open", "title": "Open", "action": "view.explorer" }],
                "keybindings": [{ "command": "alpha-dev.nord-theme.open", "key": "Mod-Alt-e" }],
                "futureKey": 123
            }
        }"#;
        let m = parse_native_manifest(valid).expect("valid manifest");
        assert_eq!(m.id, "alpha-dev.nord-theme");
        assert_eq!(m.warnings.len(), 1);

        let bad_runtime = valid.replace("\"declarative\"", "\"wasm\"");
        assert_eq!(
            parse_native_manifest(&bad_runtime).expect_err("wasm").code,
            "ALPHA-E-EXT-003"
        );

        let bad_perm = valid.replace("\"permissions\": []", "\"permissions\": [\"fs.read\"]");
        assert_eq!(
            parse_native_manifest(&bad_perm).expect_err("perm").code,
            "ALPHA-E-EXT-003"
        );

        let bad_action = valid.replace("\"view.explorer\"", "\"vault.lock\"");
        assert_eq!(
            parse_native_manifest(&bad_action).expect_err("action").code,
            "ALPHA-E-EXT-003"
        );
    }

    #[test]
    fn jsonc_strips_comments_and_trailing_commas_while_preserving_urls_in_strings() {
        let raw = r#"{
            // line comment
            "publisher": "dracula",
            "name": "theme-dracula", /* block comment */
            "version": "2.0.0",
            "homepage": "https://draculatheme.com//docs",
            "main": "./out/extension.js",
            "contributes": {
                "themes": [
                    { "label": "Dracula", "uiTheme": "vs-dark", "path": "./themes/dracula.json", },
                ],
                "grammars": [{}],
            },
        }"#;
        let m = parse_vsix_manifest(raw).expect("vsix");
        assert_eq!(m.id, "dracula.theme-dracula");
        assert!(
            m.warnings
                .iter()
                .any(|w| w.contains("executable code is ignored"))
        );
        assert_eq!(m.skipped_contributions, vec!["grammars".to_string()]);
    }

    #[test]
    fn vsix_with_no_themes_or_snippets_is_rejected_as_incompatible() {
        let raw = r#"{
            "publisher": "ms-python",
            "name": "python",
            "version": "1.0.0",
            "main": "./extension.js",
            "contributes": { "languages": [] }
        }"#;
        let err = parse_vsix_manifest(raw).expect_err("incompatible");
        assert_eq!(err.code, "ALPHA-E-EXT-003");
    }

    #[test]
    fn theme_and_snippets_validate_colors_and_skip_unsupported_syntax() {
        let theme_jsonc = r##"{
            // comment
            "type": "dark",
            "colors": { "editor.background": "#282A36", },
            "tokenColors": [
                { "scope": ["comment", "custom.unknown.scope"], "settings": { "foreground": "#6272a4" } }
            ]
        }"##;
        let theme = parse_theme_jsonc("dracula", "Dracula", None, theme_jsonc).expect("theme");
        assert_eq!(
            theme.colors.get("editor.background").map(String::as_str),
            Some("#282a36")
        );
        assert_eq!(
            theme.unmapped_scopes,
            vec!["custom.unknown.scope".to_string()]
        );

        let bad_theme = r##"{ "colors": { "editor.background": "red" } }"##;
        assert_eq!(
            parse_theme_jsonc("bad", "Bad", None, bad_theme)
                .expect_err("bad color")
                .code,
            "ALPHA-E-EXT-002"
        );

        let snips = r#"{
            "Log": { "prefix": "clog", "body": ["console.log($1);$0"], "description": "log" },
            "Regex": { "prefix": "reg", "body": "${1/foo/bar/g}" }
        }"#;
        let (parsed, skipped) = parse_snippets_jsonc(snips).expect("snippets");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].template, "console.log(${1});${}");
        assert_eq!(skipped.len(), 1);
    }
}
