pub mod archive;
pub mod commands;
pub mod fetch;
pub mod github;
pub mod manifest;
pub mod registry;
pub mod store;

use crate::ApiError;

#[derive(Debug, Clone)]
pub struct ExtError {
    pub code: &'static str,
    pub message: String,
}

impl ExtError {
    pub fn new(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            code,
            message: msg.into(),
        }
    }

    pub fn vault_locked() -> Self {
        Self::new(
            "ALPHA-E-EXT-001",
            "vault is locked; unlock a repository first",
        )
    }

    pub fn invalid_manifest(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-002", msg)
    }

    pub fn incompatible(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-003", msg)
    }

    pub fn checksum_mismatch(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-004", msg)
    }

    pub fn blocked_url(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-005", msg)
    }

    pub fn private_address(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-006", msg)
    }

    pub fn archive_unsafe(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-007", msg)
    }

    pub fn pinned_conflict(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-008", msg)
    }

    pub fn token_invalid(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-009", msg)
    }

    pub fn rate_limited(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-010", msg)
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-011", msg)
    }

    pub fn storage(msg: impl Into<String>) -> Self {
        Self::new("ALPHA-E-EXT-012", msg)
    }
}

impl From<ExtError> for ApiError {
    fn from(err: ExtError) -> Self {
        ApiError {
            code: err.code.to_string(),
            message: format!("{}: {}", err.code, err.message),
        }
    }
}
