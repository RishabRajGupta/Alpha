//! Signed RBAC `PolicyManifest`, Teams, and Branch-Scoped Permissions (`alpha-store`).
//!
//! Stored atomically in `.alpha/policy.cbor` with canonical CBOR encoding,
//! strictly monotonic `version: u64`, and Ed25519 signature by an `Owner`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use alpha_crypto::{
    blake3_hash, ed25519_sign_domain, ed25519_verify_domain_strict, SecretKey, SUITE_ID_V1,
};
use alpha_format::{decode_canonical, encode_canonical, CborValue};
use serde::{Deserialize, Serialize};

use crate::StoreError;

pub const POLICY_FILE_NAME: &str = "policy.cbor";
const DOMAIN_POLICY_MANIFEST: &str = "alpha/v1/policy-manifest";

/// Project-scoped RBAC role hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Role {
    Reader = 1,
    Writer = 2,
    Lead = 3,
    Owner = 4,
}

impl Role {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Reader => 1,
            Self::Writer => 2,
            Self::Lead => 3,
            Self::Owner => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "Owner",
            Self::Lead => "Lead",
            Self::Writer => "Writer",
            Self::Reader => "Reader",
        }
    }

    pub fn parse(s: &str) -> Result<Self, StoreError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "owner" => Ok(Self::Owner),
            "lead" | "manager" => Ok(Self::Lead),
            "writer" | "contributor" => Ok(Self::Writer),
            "reader" | "viewer" => Ok(Self::Reader),
            _ => Err(StoreError::InvalidPolicy(format!("unknown role: {s}"))),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A member entry inside `PolicyManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub node_id: String,
    pub display_name: String,
    pub role: Role,
    pub teams: Vec<String>,
    pub branch_scopes: Vec<String>,
    pub added_by: String,
    pub added_at_ms: u64,
}

/// A team entry inside `PolicyManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamRecord {
    pub name: String,
    pub lead_node_id: String,
    pub member_node_ids: Vec<String>,
    pub allowed_branch_patterns: Vec<String>,
}

/// A branch protection & CR quorum rule inside `PolicyManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRule {
    pub pattern: String,
    pub required_role_to_push: Role,
    pub min_approvals: u32,
    pub required_approver_roles: Vec<Role>,
    pub allowed_teams: Vec<String>,
}

/// Signed canonical RBAC policy manifest for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyManifest {
    pub version: u64,
    pub prev_hash: [u8; 32],
    pub members: Vec<MemberRecord>,
    pub teams: Vec<TeamRecord>,
    pub branch_rules: Vec<BranchRule>,
    pub signer_node_id: String,
    pub signature: Vec<u8>,
}

impl PolicyManifest {
    /// Creates an initial `version = 1` policy with `owner_node_id` as `Role::Owner`.
    #[must_use]
    pub fn new_with_owner(owner_node_id: String, display_name: String, now_ms: u64) -> Self {
        Self {
            version: 1,
            prev_hash: [0u8; 32],
            members: vec![MemberRecord {
                node_id: owner_node_id.clone(),
                display_name,
                role: Role::Owner,
                teams: Vec::new(),
                branch_scopes: vec!["*".to_string()],
                added_by: owner_node_id.clone(),
                added_at_ms: now_ms,
            }],
            teams: Vec::new(),
            branch_rules: Vec::new(),
            signer_node_id: owner_node_id,
            signature: Vec::new(),
        }
    }

    /// Returns the role of `node_id` if present in `members`.
    #[must_use]
    pub fn role_of(&self, node_id: &str) -> Option<Role> {
        self.members
            .iter()
            .find(|m| m.node_id == node_id)
            .map(|m| m.role)
    }

    /// Returns `true` if `node_id` is allowed to push to `branch`.
    #[must_use]
    pub fn can_push(&self, node_id: &str, branch: &str) -> bool {
        let Some(member) = self.members.iter().find(|m| m.node_id == node_id) else {
            return false;
        };
        if member.role == Role::Reader {
            return false;
        }
        if member.role == Role::Owner {
            return true;
        }

        // Check branch-specific protection rules (most specific / matching rules).
        for rule in &self.branch_rules {
            if glob_match(&rule.pattern, branch) {
                if member.role.rank() < rule.required_role_to_push.rank() {
                    return false;
                }
                if !rule.allowed_teams.is_empty()
                    && !self.member_in_any_team(node_id, &rule.allowed_teams)
                {
                    return false;
                }
            }
        }

        // If member has explicit branch scopes or belongs to teams with branch patterns, verify match.
        let has_member_scope = !member.branch_scopes.is_empty()
            && member
                .branch_scopes
                .iter()
                .any(|pat| glob_match(pat, branch));

        let member_teams: Vec<&TeamRecord> = self
            .teams
            .iter()
            .filter(|t| {
                t.lead_node_id == node_id
                    || t.member_node_ids.iter().any(|id| id == node_id)
                    || member.teams.iter().any(|tn| tn == &t.name)
            })
            .collect();

        let has_team_scope = member_teams.iter().any(|t| {
            t.allowed_branch_patterns.is_empty()
                || t.allowed_branch_patterns
                    .iter()
                    .any(|pat| glob_match(pat, branch))
        });

        if member.branch_scopes.is_empty() && member_teams.is_empty() {
            return true;
        }
        has_member_scope || has_team_scope
    }

    /// Returns `true` if `node_id` can approve a Change Request targeting `target_branch`.
    #[must_use]
    pub fn can_approve_cr(&self, node_id: &str, target_branch: &str) -> bool {
        let Some(role) = self.role_of(node_id) else {
            return false;
        };
        if role == Role::Reader {
            return false;
        }
        let matching: Vec<&BranchRule> = self
            .branch_rules
            .iter()
            .filter(|r| glob_match(&r.pattern, target_branch))
            .collect();

        if matching.is_empty() {
            return role.rank() >= Role::Writer.rank();
        }
        matching.iter().all(|rule| {
            let role_ok = if rule.required_approver_roles.is_empty() {
                role.rank() >= Role::Lead.rank()
            } else {
                rule.required_approver_roles.contains(&role) || role == Role::Owner
            };
            let team_ok = rule.allowed_teams.is_empty()
                || role == Role::Owner
                || self.member_in_any_team(node_id, &rule.allowed_teams);
            role_ok && team_ok
        })
    }

    /// Returns `true` if `node_id` can manage `team_name` (`Owner` or that team's `Lead`).
    #[must_use]
    pub fn can_manage_team(&self, node_id: &str, team_name: &str) -> bool {
        let Some(role) = self.role_of(node_id) else {
            return false;
        };
        if role == Role::Owner {
            return true;
        }
        if role == Role::Lead {
            return self
                .teams
                .iter()
                .any(|t| t.name == team_name && t.lead_node_id == node_id);
        }
        false
    }

    /// Evaluates whether `approver_node_ids` satisfies all matching `BranchRule` quorums for `target_branch`.
    #[must_use]
    pub fn evaluate_cr_quorum(&self, target_branch: &str, approver_node_ids: &[&str]) -> bool {
        let unique: BTreeSet<&str> = approver_node_ids.iter().copied().collect();
        let valid_count = unique
            .iter()
            .filter(|nid| self.can_approve_cr(nid, target_branch))
            .count();

        let required = self
            .branch_rules
            .iter()
            .filter(|r| glob_match(&r.pattern, target_branch))
            .map(|r| r.min_approvals as usize)
            .max()
            .unwrap_or(1);

        valid_count >= required
    }

    fn member_in_any_team(&self, node_id: &str, allowed_teams: &[String]) -> bool {
        let member_teams = self
            .members
            .iter()
            .find(|m| m.node_id == node_id)
            .map(|m| &m.teams);
        allowed_teams.iter().any(|team_name| {
            member_teams.is_some_and(|ts| ts.iter().any(|t| t == team_name))
                || self.teams.iter().any(|t| {
                    &t.name == team_name
                        && (t.lead_node_id == node_id
                            || t.member_node_ids.iter().any(|id| id == node_id))
                })
        })
    }

    /// Encodes the unsigned canonical CBOR body for Ed25519 signing/verification.
    pub fn canonical_body(&self) -> Result<Vec<u8>, StoreError> {
        let members_cbor: Vec<CborValue> = self
            .members
            .iter()
            .map(|m| {
                CborValue::Map(vec![
                    (CborValue::Unsigned(0), CborValue::Text(m.node_id.clone())),
                    (
                        CborValue::Unsigned(1),
                        CborValue::Text(m.display_name.clone()),
                    ),
                    (
                        CborValue::Unsigned(2),
                        CborValue::Unsigned(u64::from(m.role.rank())),
                    ),
                    (
                        CborValue::Unsigned(3),
                        CborValue::Array(m.teams.iter().cloned().map(CborValue::Text).collect()),
                    ),
                    (
                        CborValue::Unsigned(4),
                        CborValue::Array(
                            m.branch_scopes
                                .iter()
                                .cloned()
                                .map(CborValue::Text)
                                .collect(),
                        ),
                    ),
                    (CborValue::Unsigned(5), CborValue::Text(m.added_by.clone())),
                    (CborValue::Unsigned(6), CborValue::Unsigned(m.added_at_ms)),
                ])
            })
            .collect();

        let teams_cbor: Vec<CborValue> = self
            .teams
            .iter()
            .map(|t| {
                CborValue::Map(vec![
                    (CborValue::Unsigned(0), CborValue::Text(t.name.clone())),
                    (
                        CborValue::Unsigned(1),
                        CborValue::Text(t.lead_node_id.clone()),
                    ),
                    (
                        CborValue::Unsigned(2),
                        CborValue::Array(
                            t.member_node_ids
                                .iter()
                                .cloned()
                                .map(CborValue::Text)
                                .collect(),
                        ),
                    ),
                    (
                        CborValue::Unsigned(3),
                        CborValue::Array(
                            t.allowed_branch_patterns
                                .iter()
                                .cloned()
                                .map(CborValue::Text)
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();

        let rules_cbor: Vec<CborValue> = self
            .branch_rules
            .iter()
            .map(|r| {
                CborValue::Map(vec![
                    (CborValue::Unsigned(0), CborValue::Text(r.pattern.clone())),
                    (
                        CborValue::Unsigned(1),
                        CborValue::Unsigned(u64::from(r.required_role_to_push.rank())),
                    ),
                    (
                        CborValue::Unsigned(2),
                        CborValue::Unsigned(u64::from(r.min_approvals)),
                    ),
                    (
                        CborValue::Unsigned(3),
                        CborValue::Array(
                            r.required_approver_roles
                                .iter()
                                .map(|role| CborValue::Unsigned(u64::from(role.rank())))
                                .collect(),
                        ),
                    ),
                    (
                        CborValue::Unsigned(4),
                        CborValue::Array(
                            r.allowed_teams
                                .iter()
                                .cloned()
                                .map(CborValue::Text)
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();

        let mut entries = vec![
            (CborValue::Unsigned(0), CborValue::Unsigned(self.version)),
            (CborValue::Unsigned(1), CborValue::Array(members_cbor)),
            (CborValue::Unsigned(2), CborValue::Array(teams_cbor)),
            (CborValue::Unsigned(3), CborValue::Array(rules_cbor)),
            (
                CborValue::Unsigned(4),
                CborValue::Text(self.signer_node_id.clone()),
            ),
        ];
        if self.version > 1 || self.prev_hash != [0u8; 32] {
            entries.push((
                CborValue::Unsigned(5),
                CborValue::Bytes(self.prev_hash.to_vec()),
            ));
        }
        encode_canonical(&CborValue::Map(entries)).map_err(StoreError::Format)
    }

    /// Returns the BLAKE3 hash of this manifest's canonical signed bytes.
    pub fn policy_hash(&self) -> Result<[u8; 32], StoreError> {
        Ok(blake3_hash(&self.to_cbor_bytes()?))
    }

    /// Signs the manifest with `sk` and sets `signer_node_id` and `signature`.
    pub fn sign(&mut self, signer_node_id: String, sk: &SecretKey) -> Result<(), StoreError> {
        if self.role_of(&signer_node_id) != Some(Role::Owner) {
            return Err(StoreError::InvalidPolicy(
                "only an Owner may sign PolicyManifest".into(),
            ));
        }
        self.signer_node_id = signer_node_id;
        let body = self.canonical_body()?;
        let sig = ed25519_sign_domain(SUITE_ID_V1, DOMAIN_POLICY_MANIFEST, sk, &body)
            .map_err(StoreError::Crypto)?;
        self.signature = sig.to_vec();
        Ok(())
    }

    /// Verifies that `signer_node_id` is an `Owner` and `signature` is a valid Ed25519 signature.
    pub fn verify(&self) -> Result<(), StoreError> {
        if self.version == 0 {
            return Err(StoreError::InvalidPolicy(
                "policy version must be >= 1".into(),
            ));
        }
        if self.role_of(&self.signer_node_id) != Some(Role::Owner) {
            return Err(StoreError::InvalidPolicy(
                "policy signer is not an Owner".into(),
            ));
        }
        let pk = decode_node_id_pk(&self.signer_node_id)?;
        if self.signature.len() != 64 {
            return Err(StoreError::InvalidPolicy(
                "invalid policy signature length".into(),
            ));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&self.signature);
        let body = self.canonical_body()?;
        ed25519_verify_domain_strict(SUITE_ID_V1, DOMAIN_POLICY_MANIFEST, &pk, &body, &sig)
            .map_err(|_| StoreError::InvalidPolicy("policy signature verification failed".into()))
    }

    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, StoreError> {
        let body = self.canonical_body()?;
        encode_canonical(&CborValue::Map(vec![
            (CborValue::Unsigned(0), CborValue::Bytes(body)),
            (
                CborValue::Unsigned(1),
                CborValue::Bytes(self.signature.clone()),
            ),
        ]))
        .map_err(StoreError::Format)
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let CborValue::Map(top) = decode_canonical(bytes).map_err(StoreError::Format)? else {
            return Err(StoreError::InvalidPolicy("invalid policy cbor".into()));
        };
        let mut body_bytes: Option<Vec<u8>> = None;
        let mut sig_bytes: Option<Vec<u8>> = None;
        for (k, v) in top {
            match (k, v) {
                (CborValue::Unsigned(0), CborValue::Bytes(b)) => body_bytes = Some(b),
                (CborValue::Unsigned(1), CborValue::Bytes(b)) => sig_bytes = Some(b),
                _ => {}
            }
        }
        let body = body_bytes.ok_or_else(|| StoreError::InvalidPolicy("missing body".into()))?;
        let signature =
            sig_bytes.ok_or_else(|| StoreError::InvalidPolicy("missing signature".into()))?;
        let CborValue::Map(m) = decode_canonical(&body).map_err(StoreError::Format)? else {
            return Err(StoreError::InvalidPolicy("invalid policy body".into()));
        };

        let mut version = 0u64;
        let mut prev_hash = [0u8; 32];
        let mut members = Vec::new();
        let mut teams = Vec::new();
        let mut branch_rules = Vec::new();
        let mut signer_node_id = String::new();

        for (k, v) in m {
            match (k, v) {
                (CborValue::Unsigned(0), CborValue::Unsigned(ver)) => version = ver,
                (CborValue::Unsigned(1), CborValue::Array(arr)) => {
                    for item in arr {
                        members.push(decode_member(item)?);
                    }
                }
                (CborValue::Unsigned(2), CborValue::Array(arr)) => {
                    for item in arr {
                        teams.push(decode_team(item)?);
                    }
                }
                (CborValue::Unsigned(3), CborValue::Array(arr)) => {
                    for item in arr {
                        branch_rules.push(decode_rule(item)?);
                    }
                }
                (CborValue::Unsigned(4), CborValue::Text(s)) => signer_node_id = s,
                (CborValue::Unsigned(5), CborValue::Bytes(b)) => {
                    if b.len() != 32 {
                        return Err(StoreError::InvalidPolicy(
                            "invalid policy prev_hash length".into(),
                        ));
                    }
                    prev_hash.copy_from_slice(&b);
                }
                _ => {}
            }
        }

        let manifest = Self {
            version,
            prev_hash,
            members,
            teams,
            branch_rules,
            signer_node_id,
            signature,
        };
        manifest.verify()?;
        Ok(manifest)
    }
}

fn rank_to_role(rank: u64) -> Result<Role, StoreError> {
    match rank {
        1 => Ok(Role::Reader),
        2 => Ok(Role::Writer),
        3 => Ok(Role::Lead),
        4 => Ok(Role::Owner),
        _ => Err(StoreError::InvalidPolicy("invalid role rank".into())),
    }
}

fn decode_text_array(val: CborValue) -> Result<Vec<String>, StoreError> {
    let CborValue::Array(arr) = val else {
        return Err(StoreError::InvalidPolicy("expected text array".into()));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let CborValue::Text(s) = item else {
            return Err(StoreError::InvalidPolicy("expected text element".into()));
        };
        out.push(s);
    }
    Ok(out)
}

fn decode_member(val: CborValue) -> Result<MemberRecord, StoreError> {
    let CborValue::Map(m) = val else {
        return Err(StoreError::InvalidPolicy("expected policy map".into()));
    };
    let mut node_id = String::new();
    let mut display_name = String::new();
    let mut role = Role::Reader;
    let mut teams = Vec::new();
    let mut branch_scopes = Vec::new();
    let mut added_by = String::new();
    let mut added_at_ms = 0u64;
    for (k, v) in m {
        match (k, v) {
            (CborValue::Unsigned(0), CborValue::Text(s)) => node_id = s,
            (CborValue::Unsigned(1), CborValue::Text(s)) => display_name = s,
            (CborValue::Unsigned(2), CborValue::Unsigned(r)) => role = rank_to_role(r)?,
            (CborValue::Unsigned(3), v) => teams = decode_text_array(v)?,
            (CborValue::Unsigned(4), v) => branch_scopes = decode_text_array(v)?,
            (CborValue::Unsigned(5), CborValue::Text(s)) => added_by = s,
            (CborValue::Unsigned(6), CborValue::Unsigned(ts)) => added_at_ms = ts,
            _ => {}
        }
    }
    Ok(MemberRecord {
        node_id,
        display_name,
        role,
        teams,
        branch_scopes,
        added_by,
        added_at_ms,
    })
}

fn decode_team(val: CborValue) -> Result<TeamRecord, StoreError> {
    let CborValue::Map(m) = val else {
        return Err(StoreError::InvalidPolicy("expected policy map".into()));
    };
    let mut name = String::new();
    let mut lead_node_id = String::new();
    let mut member_node_ids = Vec::new();
    let mut allowed_branch_patterns = Vec::new();
    for (k, v) in m {
        match (k, v) {
            (CborValue::Unsigned(0), CborValue::Text(s)) => name = s,
            (CborValue::Unsigned(1), CborValue::Text(s)) => lead_node_id = s,
            (CborValue::Unsigned(2), v) => member_node_ids = decode_text_array(v)?,
            (CborValue::Unsigned(3), v) => allowed_branch_patterns = decode_text_array(v)?,
            _ => {}
        }
    }
    Ok(TeamRecord {
        name,
        lead_node_id,
        member_node_ids,
        allowed_branch_patterns,
    })
}

fn decode_rule(val: CborValue) -> Result<BranchRule, StoreError> {
    let CborValue::Map(m) = val else {
        return Err(StoreError::InvalidPolicy("expected policy map".into()));
    };
    let mut pattern = String::new();
    let mut required_role_to_push = Role::Writer;
    let mut min_approvals = 1u32;
    let mut required_approver_roles = Vec::new();
    let mut allowed_teams = Vec::new();
    for (k, v) in m {
        match (k, v) {
            (CborValue::Unsigned(0), CborValue::Text(s)) => pattern = s,
            (CborValue::Unsigned(1), CborValue::Unsigned(r)) => {
                required_role_to_push = rank_to_role(r)?
            }
            (CborValue::Unsigned(2), CborValue::Unsigned(n)) => {
                min_approvals = u32::try_from(n).unwrap_or(u32::MAX)
            }
            (CborValue::Unsigned(3), CborValue::Array(arr)) => {
                for item in arr {
                    let CborValue::Unsigned(r) = item else {
                        return Err(StoreError::InvalidPolicy("expected role rank".into()));
                    };
                    required_approver_roles.push(rank_to_role(r)?);
                }
            }
            (CborValue::Unsigned(4), v) => allowed_teams = decode_text_array(v)?,
            _ => {}
        }
    }
    Ok(BranchRule {
        pattern,
        required_role_to_push,
        min_approvals,
        required_approver_roles,
        allowed_teams,
    })
}

fn decode_node_id_pk(node_id: &str) -> Result<[u8; 32], StoreError> {
    let hex_str = node_id.strip_prefix("alpha-id:").unwrap_or(node_id).trim();
    if hex_str.len() != 64 {
        return Err(StoreError::InvalidPolicy(
            "signer_node_id must be 64 hex chars".into(),
        ));
    }
    let bytes = hex_str.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, StoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(StoreError::InvalidPolicy("invalid hex in node_id".into())),
    }
}

/// Simple glob matching supporting `*` wildcards (e.g. `main`, `release/*`, `team/backend/*`).
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Path to `.alpha/policy.cbor`.
#[must_use]
pub fn policy_path(alpha_dir: &Path) -> PathBuf {
    alpha_dir.join(POLICY_FILE_NAME)
}

/// Loads and verifies `.alpha/policy.cbor` if it exists.
pub fn load_policy(alpha_dir: &Path) -> Result<Option<PolicyManifest>, StoreError> {
    let path = policy_path(alpha_dir);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(&path).map_err(|_| StoreError::Io)?;
    PolicyManifest::from_cbor_bytes(&bytes).map(Some)
}

/// Loads `.alpha/policy.cbor`, or initializes a signed `version = 1` Owner policy if absent.
pub fn load_or_init_policy(
    alpha_dir: &Path,
    owner_node_id: &str,
    owner_sk: &SecretKey,
    now_ms: u64,
) -> Result<PolicyManifest, StoreError> {
    if let Some(existing) = load_policy(alpha_dir)? {
        return Ok(existing);
    }
    let mut manifest =
        PolicyManifest::new_with_owner(owner_node_id.to_string(), "Owner".to_string(), now_ms);
    save_policy(alpha_dir, &mut manifest, owner_node_id, owner_sk)?;
    Ok(manifest)
}

/// Signs and atomically persists `PolicyManifest` to `.alpha/policy.cbor`, enforcing monotonic `version` and `prev_hash`.
pub fn save_policy(
    alpha_dir: &Path,
    manifest: &mut PolicyManifest,
    signer_node_id: &str,
    signer_sk: &SecretKey,
) -> Result<(), StoreError> {
    if let Some(existing) = load_policy(alpha_dir)? {
        if manifest.version <= existing.version {
            return Err(StoreError::InvalidPolicy(format!(
                "policy version {} must be strictly greater than {}",
                manifest.version, existing.version
            )));
        }
        if existing.role_of(signer_node_id) != Some(Role::Owner) {
            return Err(StoreError::InvalidPolicy(
                "signer is not an Owner in the current pinned policy".into(),
            ));
        }
        manifest.prev_hash = existing.policy_hash()?;
    } else {
        manifest.prev_hash = [0u8; 32];
    }
    manifest.sign(signer_node_id.to_string(), signer_sk)?;
    let bytes = manifest.to_cbor_bytes()?;
    let target = policy_path(alpha_dir);
    let tmp = alpha_dir.join(format!("{POLICY_FILE_NAME}.tmp"));
    {
        let mut f = fs::File::create(&tmp).map_err(|_| StoreError::Io)?;
        f.write_all(&bytes).map_err(|_| StoreError::Io)?;
        f.sync_all().map_err(|_| StoreError::Io)?;
    }
    fs::rename(&tmp, &target).map_err(|_| StoreError::Io)?;
    Ok(())
}

/// Verifies a chain of `PolicyManifest` updates one step at a time from `pinned_current`
/// (or from `version == 1` if `pinned_current` is `None`).
pub fn verify_policy_chain(
    pinned_current: Option<&PolicyManifest>,
    chain: &[PolicyManifest],
) -> Result<PolicyManifest, StoreError> {
    if chain.is_empty() {
        return Err(StoreError::InvalidPolicy("empty policy chain".into()));
    }
    let mut prev_opt = pinned_current.cloned();
    if let Some(ref p) = prev_opt {
        p.verify()?;
    }
    for next in chain {
        next.verify()?;
        if let Some(ref prev) = prev_opt {
            if next.version != prev.version + 1 {
                return Err(StoreError::InvalidPolicy(format!(
                    "policy version jump or rollback: expected {}, got {}",
                    prev.version + 1,
                    next.version
                )));
            }
            if prev.role_of(&next.signer_node_id) != Some(Role::Owner) {
                return Err(StoreError::InvalidPolicy(
                    "next policy signer was not an Owner in previous policy".into(),
                ));
            }
            let expected_prev = prev.policy_hash()?;
            if next.prev_hash != expected_prev {
                return Err(StoreError::InvalidPolicy(
                    "policy prev_hash chain mismatch".into(),
                ));
            }
        } else if next.version != 1 || next.prev_hash != [0u8; 32] {
            return Err(StoreError::InvalidPolicy(
                "initial policy must be version 1 with zero prev_hash".into(),
            ));
        }
        prev_opt = Some(next.clone());
    }
    prev_opt.ok_or_else(|| StoreError::InvalidPolicy("empty policy chain".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alpha_crypto::{ed25519_generate, Rng};

    struct TestRng(u64);
    impl Rng for TestRng {
        fn fill(&mut self, dest: &mut [u8]) {
            for b in dest {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 & 0xFF) as u8;
            }
        }
    }

    fn hex32(b: &[u8; 32]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &x in b {
            s.push(char::from(LUT[usize::from(x >> 4)]));
            s.push(char::from(LUT[usize::from(x & 0x0F)]));
        }
        s
    }

    #[test]
    fn glob_matching_supports_exact_and_wildcards() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main-dev"));
        assert!(glob_match("release/*", "release/v1.0"));
        assert!(!glob_match("release/*", "feature/x"));
        assert!(glob_match("team/backend/*", "team/backend/api"));
        assert!(glob_match("*", "anything/at/all"));
    }

    #[test]
    fn role_hierarchy_teams_branch_protection_and_quorum() {
        let mut rng = TestRng(0x5150);
        let (owner_sk, owner_pk) = ed25519_generate(&mut rng);
        let owner_id = hex32(&owner_pk);
        let lead_id = hex32(&[0x22u8; 32]);
        let writer_id = hex32(&[0x33u8; 32]);
        let reader_id = hex32(&[0x44u8; 32]);

        let mut policy = PolicyManifest::new_with_owner(owner_id.clone(), "Alice".into(), 1000);
        policy.members.push(MemberRecord {
            node_id: lead_id.clone(),
            display_name: "Bob".into(),
            role: Role::Lead,
            teams: vec!["backend".into()],
            branch_scopes: vec!["main".into(), "team/backend/*".into()],
            added_by: owner_id.clone(),
            added_at_ms: 1001,
        });
        policy.members.push(MemberRecord {
            node_id: writer_id.clone(),
            display_name: "Carol".into(),
            role: Role::Writer,
            teams: vec!["backend".into()],
            branch_scopes: vec!["team/backend/*".into()],
            added_by: owner_id.clone(),
            added_at_ms: 1002,
        });
        policy.members.push(MemberRecord {
            node_id: reader_id.clone(),
            display_name: "Dave".into(),
            role: Role::Reader,
            teams: vec![],
            branch_scopes: vec![],
            added_by: owner_id.clone(),
            added_at_ms: 1003,
        });
        policy.teams.push(TeamRecord {
            name: "backend".into(),
            lead_node_id: lead_id.clone(),
            member_node_ids: vec![lead_id.clone(), writer_id.clone()],
            allowed_branch_patterns: vec!["team/backend/*".into()],
        });
        policy.branch_rules.push(BranchRule {
            pattern: "main".into(),
            required_role_to_push: Role::Lead,
            min_approvals: 2,
            required_approver_roles: vec![Role::Lead, Role::Owner],
            allowed_teams: vec![],
        });
        policy.branch_rules.push(BranchRule {
            pattern: "release/*".into(),
            required_role_to_push: Role::Owner,
            min_approvals: 1,
            required_approver_roles: vec![Role::Owner],
            allowed_teams: vec![],
        });

        assert_eq!(policy.role_of(&owner_id), Some(Role::Owner));
        assert_eq!(policy.role_of(&reader_id), Some(Role::Reader));

        // Push permissions
        assert!(policy.can_push(&owner_id, "main"));
        assert!(policy.can_push(&owner_id, "release/1.0"));
        assert!(policy.can_push(&lead_id, "main"));
        assert!(!policy.can_push(&lead_id, "release/1.0"));
        assert!(!policy.can_push(&writer_id, "main"));
        assert!(policy.can_push(&writer_id, "team/backend/feat"));
        assert!(!policy.can_push(&reader_id, "team/backend/feat"));

        // Team management
        assert!(policy.can_manage_team(&owner_id, "backend"));
        assert!(policy.can_manage_team(&lead_id, "backend"));
        assert!(!policy.can_manage_team(&writer_id, "backend"));

        // CR approvals & quorum
        assert!(!policy.can_approve_cr(&writer_id, "main"));
        assert!(policy.can_approve_cr(&lead_id, "main"));
        assert!(!policy.evaluate_cr_quorum("main", &[&lead_id]));
        assert!(policy.evaluate_cr_quorum("main", &[&lead_id, &owner_id]));

        // Sign, serialize, verify, and detect tamper
        policy.sign(owner_id.clone(), &owner_sk).unwrap();
        let encoded = policy.to_cbor_bytes().unwrap();
        let decoded = PolicyManifest::from_cbor_bytes(&encoded).unwrap();
        assert_eq!(decoded.version, 1);

        let mut tampered = decoded.clone();
        tampered.members[3].role = Role::Owner;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn save_policy_enforces_monotonic_version() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = TestRng(0x9999);
        let (owner_sk, owner_pk) = ed25519_generate(&mut rng);
        let owner_id = hex32(&owner_pk);

        let mut p1 = load_or_init_policy(dir.path(), &owner_id, &owner_sk, 1000).unwrap();
        assert_eq!(p1.version, 1);

        // Re-saving version 1 must fail
        assert!(save_policy(dir.path(), &mut p1, &owner_id, &owner_sk).is_err());

        // Bumping to version 2 succeeds
        p1.version = 2;
        save_policy(dir.path(), &mut p1, &owner_id, &owner_sk).unwrap();
        let loaded = load_policy(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.version, 2);
    }

    #[test]
    fn verify_policy_chain_rejects_rollback_forged_signer_and_broken_prev_hash() {
        let dir = tempfile::tempdir().unwrap();
        let mut rng = TestRng(0xABCD);
        let (owner_sk, owner_pk) = ed25519_generate(&mut rng);
        let (writer_sk, writer_pk) = ed25519_generate(&mut rng);
        let (rogue_sk, rogue_pk) = ed25519_generate(&mut rng);
        let owner_id = hex32(&owner_pk);
        let writer_id = hex32(&writer_pk);
        let rogue_id = hex32(&rogue_pk);

        let p1 = load_or_init_policy(dir.path(), &owner_id, &owner_sk, 1000).unwrap();

        let mut p2 = p1.clone();
        p2.version = 2;
        p2.members.push(MemberRecord {
            node_id: writer_id.clone(),
            display_name: "Writer".into(),
            role: Role::Writer,
            teams: vec![],
            branch_scopes: vec!["*".into()],
            added_by: owner_id.clone(),
            added_at_ms: 2000,
        });
        save_policy(dir.path(), &mut p2, &owner_id, &owner_sk).unwrap();

        // v3 removes writer
        let mut p3 = p2.clone();
        p3.version = 3;
        p3.members.retain(|m| m.node_id != writer_id);
        save_policy(dir.path(), &mut p3, &owner_id, &owner_sk).unwrap();

        // Peer at v1 verifies [p2, p3] step-by-step
        let verified = verify_policy_chain(Some(&p1), &[p2.clone(), p3.clone()]).unwrap();
        assert_eq!(verified.version, 3);
        assert_eq!(verified.role_of(&writer_id), None);

        // Replaying old policy p2 over p3 must fail
        assert!(verify_policy_chain(Some(&p3), &[p2.clone()]).is_err());

        // Forged p4 signed by a newly added self-owner (not an Owner in p3) must fail
        let mut forged = p3.clone();
        forged.version = 4;
        forged.prev_hash = p3.policy_hash().unwrap();
        forged.members.push(MemberRecord {
            node_id: rogue_id.clone(),
            display_name: "Rogue".into(),
            role: Role::Owner,
            teams: vec![],
            branch_scopes: vec!["*".into()],
            added_by: rogue_id.clone(),
            added_at_ms: 4000,
        });
        forged.sign(rogue_id, &rogue_sk).unwrap();
        assert!(verify_policy_chain(Some(&p3), &[forged]).is_err());

        // Forged p4 signed by writer (not an Owner) must fail
        let mut writer_forged = p3.clone();
        writer_forged.version = 4;
        writer_forged.prev_hash = p3.policy_hash().unwrap();
        assert!(writer_forged.sign(writer_id, &writer_sk).is_err());

        // Broken prev_hash must fail
        let mut bad_hash = p3.clone();
        bad_hash.version = 4;
        bad_hash.prev_hash = [0x55u8; 32];
        bad_hash.sign(owner_id, &owner_sk).unwrap();
        assert!(verify_policy_chain(Some(&p3), &[bad_hash]).is_err());
    }
}
