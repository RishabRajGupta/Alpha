//! `alpha-format`: Format v1 canonical CBOR codec, 22 object schemas, `ObjectId`,
//! and `SignedObject` envelope (`docs/protocols/format-v1.md`).
//!
//! Core crate rules (`CLAUDE.md`, `ADR-0007`, `ADR-0022`):
//! - `#![no_std]` + `alloc` only.
//! - `#![forbid(unsafe_code)]`.
//! - Compiles cleanly to `wasm32-unknown-unknown`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cbor;
pub mod error;
pub mod objects;
pub mod signed;

pub use cbor::{
    decode_canonical, encode_canonical, is_nfc_str, validate_nfc_name, CborValue, IntMap,
    MAX_ARRAY_LEN, MAX_BYTE_STRING_LEN, MAX_NESTING_DEPTH, OPTIONAL_KEY_MIN,
};
pub use error::FormatError;
pub use objects::{
    Approval, AuditEntry, Blob, ChangeRequest, CheckResult, CheckStatus, ChunkRef, Conflict,
    ConflictType, DeploymentRecord, GuestGrant, KeyGrant, KeyLogEntry, Manifest, MembershipAction,
    MembershipEvent, NodeCert, Object, ObjectId, ObjectKind, ObjectSchema, Policy, PrincipalKeys,
    ProjectLink, Rank, RefClass, RefLogEntry, RefUpdate, Snapshot, Submission, Symlink,
    TakedownNotice, Tree, TreeEntry, TreeEntryKind, WorkerLease, FORMAT_MAJOR_V1, FORMAT_MINOR_V1,
    MAX_SYMLINK_TARGET_LEN, VALID_NODE_CLASS_BITS_MASK,
};
pub use signed::{
    RaftLogPos, RawSignedObject, SeqSig, SequencedRefLogEntry, SignableObject, SignedObject,
};
