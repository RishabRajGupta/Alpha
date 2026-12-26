//! Format v1 object envelope, `ObjectId`, `ChunkRef`, and all 22 object schemas
//! (`docs/protocols/format-v1.md` §3, §6).

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use core::fmt;

use alpha_crypto::{blake3_hash, domains};
use zeroize::Zeroize;

use crate::{
    cbor::{decode_canonical, encode_canonical, validate_nfc_name, CborValue, IntMap},
    error::FormatError,
    signed::{RawSignedObject, SignedObject},
};

/// Format v1 major version (`docs/protocols/format-v1.md` §3).
pub const FORMAT_MAJOR_V1: u8 = 1;

/// Format v1 minor version (`docs/protocols/format-v1.md` §3).
pub const FORMAT_MINOR_V1: u8 = 0;

/// Maximum symlink target length in bytes (`docs/protocols/format-v1.md` §6).
pub const MAX_SYMLINK_TARGET_LEN: usize = 4096;

/// Valid `NodeCert.class_bits` bitmask (`1 | 2 | 4 | 8 | 16 = 0x1f`, `docs/protocols/format-v1.md` §6).
pub const VALID_NODE_CLASS_BITS_MASK: u8 = 0b0001_1111;

/// Content-addressed 32-byte object identifier: `BLAKE3(canonical_cbor(body))`.
///
/// Signatures are never included in [`ObjectId`] (`docs/protocols/format-v1.md` §3).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub [u8; 32]);

impl ObjectId {
    /// Computes `BLAKE3(canonical_body)` from canonical CBOR body bytes.
    #[must_use]
    pub fn from_canonical_body_bytes(canonical_body: &[u8]) -> Self {
        Self(blake3_hash(canonical_body))
    }

    /// Borrows the underlying 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ObjectId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for ObjectId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObjectId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Discriminant for all 22 Format v1 object kinds (`docs/protocols/format-v1.md` §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ObjectKind {
    Blob = 1,
    Tree = 2,
    Snapshot = 3,
    Manifest = 4,
    RefLogEntry = 5,
    Approval = 6,
    Policy = 7,
    NodeCert = 8,
    AuditEntry = 9,
    Conflict = 10,
    Symlink = 11,
    ChangeRequest = 12,
    MembershipEvent = 13,
    KeyLogEntry = 14,
    Submission = 15,
    GuestGrant = 16,
    ProjectLink = 17,
    TakedownNotice = 18,
    CheckResult = 19,
    DeploymentRecord = 20,
    WorkerLease = 21,
    KeyGrant = 22,
}

impl ObjectKind {
    /// All 22 object kinds in numeric order (`1..=22`).
    pub const ALL: [Self; 22] = [
        Self::Blob,
        Self::Tree,
        Self::Snapshot,
        Self::Manifest,
        Self::RefLogEntry,
        Self::Approval,
        Self::Policy,
        Self::NodeCert,
        Self::AuditEntry,
        Self::Conflict,
        Self::Symlink,
        Self::ChangeRequest,
        Self::MembershipEvent,
        Self::KeyLogEntry,
        Self::Submission,
        Self::GuestGrant,
        Self::ProjectLink,
        Self::TakedownNotice,
        Self::CheckResult,
        Self::DeploymentRecord,
        Self::WorkerLease,
        Self::KeyGrant,
    ];

    /// Converts a `u8` discriminant into an [`ObjectKind`].
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Blob),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Snapshot),
            4 => Ok(Self::Manifest),
            5 => Ok(Self::RefLogEntry),
            6 => Ok(Self::Approval),
            7 => Ok(Self::Policy),
            8 => Ok(Self::NodeCert),
            9 => Ok(Self::AuditEntry),
            10 => Ok(Self::Conflict),
            11 => Ok(Self::Symlink),
            12 => Ok(Self::ChangeRequest),
            13 => Ok(Self::MembershipEvent),
            14 => Ok(Self::KeyLogEntry),
            15 => Ok(Self::Submission),
            16 => Ok(Self::GuestGrant),
            17 => Ok(Self::ProjectLink),
            18 => Ok(Self::TakedownNotice),
            19 => Ok(Self::CheckResult),
            20 => Ok(Self::DeploymentRecord),
            21 => Ok(Self::WorkerLease),
            22 => Ok(Self::KeyGrant),
            other => Err(FormatError::InvalidObjectKind(other)),
        }
    }

    /// Returns the Ed25519 signature domain-separation string for signed object kinds,
    /// or `None` for unsigned / AEAD-sealed object kinds (`docs/protocols/format-v1.md` §3.2).
    #[must_use]
    pub const fn signature_domain(self) -> Option<&'static str> {
        match self {
            Self::Snapshot => Some(domains::SIG_SNAPSHOT),
            Self::RefLogEntry => Some(domains::SIG_REFLOG_AUTHOR),
            Self::Approval => Some(domains::SIG_APPROVAL),
            Self::Policy => Some(domains::SIG_POLICY),
            Self::NodeCert => Some(domains::SIG_NODECERT),
            Self::AuditEntry => Some(domains::SIG_AUDIT),
            Self::MembershipEvent => Some(domains::SIG_MEMBERSHIP),
            Self::Submission => Some(domains::SIG_SUBMISSION),
            Self::GuestGrant => Some(domains::SIG_GUEST_GRANT),
            Self::ProjectLink => Some(domains::SIG_PROJECT_LINK),
            Self::TakedownNotice => Some(domains::SIG_TAKEDOWN),
            Self::CheckResult => Some(domains::SIG_CHECK_RESULT),
            Self::DeploymentRecord => Some(domains::SIG_DEPLOYMENT),
            Self::WorkerLease => Some(domains::SIG_WORKER_LEASE),
            Self::Blob
            | Self::Tree
            | Self::Manifest
            | Self::Conflict
            | Self::Symlink
            | Self::ChangeRequest
            | Self::KeyLogEntry
            | Self::KeyGrant => None,
        }
    }
}

/// Common encoding, decoding, and `ObjectId` interface for every Format v1 object body.
pub trait ObjectSchema: Sized + Clone + PartialEq + Eq {
    /// Static Format v1 object kind discriminant.
    const KIND: ObjectKind;

    /// Converts this object body (including `{0: major, 1: minor, 2: kind}`) into a [`CborValue`].
    fn to_cbor_body(&self) -> Result<CborValue, FormatError>;

    /// Parses and validates this object body from a decoded [`CborValue`].
    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError>;

    /// Encodes this object body to canonical RFC 8949 §4.2.1 CBOR bytes.
    fn encode_canonical_body(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.to_cbor_body()?)
    }

    /// Decodes and validates this object body from canonical CBOR bytes.
    fn decode_canonical_body(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::from_cbor_body(decode_canonical(bytes)?)
    }

    /// Computes `ObjectId = BLAKE3(canonical_cbor(body))`.
    fn object_id(&self) -> Result<ObjectId, FormatError> {
        let bytes = self.encode_canonical_body()?;
        Ok(ObjectId::from_canonical_body_bytes(&bytes))
    }
}

fn envelope_header(kind: ObjectKind) -> Vec<(CborValue, CborValue)> {
    vec![
        (
            CborValue::Unsigned(0),
            CborValue::Unsigned(u64::from(FORMAT_MAJOR_V1)),
        ),
        (
            CborValue::Unsigned(1),
            CborValue::Unsigned(u64::from(FORMAT_MINOR_V1)),
        ),
        (
            CborValue::Unsigned(2),
            CborValue::Unsigned(u64::from(kind as u8)),
        ),
    ]
}

fn inspect_envelope_kind(value: &CborValue) -> Result<ObjectKind, FormatError> {
    let pairs = match value {
        CborValue::Map(pairs) => pairs,
        _ => return Err(FormatError::InvalidFieldValue),
    };

    let mut major_opt = None;
    let mut minor_opt = None;
    let mut kind_opt = None;

    for (k, v) in pairs {
        let key_id = match k {
            CborValue::Unsigned(id) => *id,
            _ => return Err(FormatError::InvalidFieldValue),
        };
        match key_id {
            0 => major_opt = Some(v.as_u8()?),
            1 => minor_opt = Some(v.as_u8()?),
            2 => kind_opt = Some(v.as_u8()?),
            _ => {}
        }
    }

    let major = major_opt.ok_or(FormatError::MissingField(0))?;
    if major != FORMAT_MAJOR_V1 {
        return Err(FormatError::UnsupportedMajorVersion(major));
    }
    let _minor = minor_opt.ok_or(FormatError::MissingField(1))?;
    let kind_raw = kind_opt.ok_or(FormatError::MissingField(2))?;
    ObjectKind::from_u8(kind_raw)
}

fn open_typed_body(
    value: CborValue,
    expected_kind: ObjectKind,
    known_keys: &[u64],
) -> Result<IntMap, FormatError> {
    let kind = inspect_envelope_kind(&value)?;
    if kind != expected_kind {
        return Err(FormatError::InvalidObjectKind(kind as u8));
    }
    let mut map = IntMap::from_cbor(value, known_keys)?;
    let _ = map.req_u8(0)?;
    let _ = map.req_u8(1)?;
    let _ = map.req_u8(2)?;
    Ok(map)
}

fn cbor_bytes_32(bytes: &[u8; 32]) -> CborValue {
    CborValue::Bytes(bytes.to_vec())
}

fn cbor_bytes_16(bytes: &[u8; 16]) -> CborValue {
    CborValue::Bytes(bytes.to_vec())
}

fn cbor_nullable_id(id: Option<ObjectId>) -> CborValue {
    match id {
        Some(oid) => cbor_bytes_32(&oid.0),
        None => CborValue::Null,
    }
}

/// Reference to a slice within an encrypted content chunk (`docs/protocols/format-v1.md` §6):
/// `[chunk_id bstr32, content_key bstr32, offset u32, length u32]`.
#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct ChunkRef {
    pub chunk_id: [u8; 32],
    pub content_key: [u8; 32],
    pub offset: u32,
    pub length: u32,
}

impl Drop for ChunkRef {
    fn drop(&mut self) {
        self.content_key.zeroize();
    }
}

impl fmt::Debug for ChunkRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkRef")
            .field("chunk_id", &self.chunk_id)
            .field("content_key", &"[REDACTED]")
            .field("offset", &self.offset)
            .field("length", &self.length)
            .finish()
    }
}

impl ChunkRef {
    /// Converts to CBOR `[chunk_id, content_key, offset, length]`.
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            cbor_bytes_32(&self.chunk_id),
            cbor_bytes_32(&self.content_key),
            CborValue::from(self.offset),
            CborValue::from(self.length),
        ])
    }

    /// Parses from CBOR `[chunk_id, content_key, offset, length]`.
    pub fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let items = value.into_array()?;
        if items.len() != 4 {
            return Err(FormatError::InvalidFieldValue);
        }
        Ok(Self {
            chunk_id: items[0].as_bytes_fixed::<32>()?,
            content_key: items[1].as_bytes_fixed::<32>()?,
            offset: items[2].as_u32()?,
            length: items[3].as_u32()?,
        })
    }
}

/// Kind 1: `Blob` (`10 chunk_refs`, `11 total_size`, `100 media_hint?`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub chunk_refs: Vec<ChunkRef>,
    pub total_size: u64,
    pub media_hint: Option<String>,
}

impl ObjectSchema for Blob {
    const KIND: ObjectKind = ObjectKind::Blob;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut entries = envelope_header(Self::KIND);
        let refs = self.chunk_refs.iter().map(ChunkRef::to_cbor).collect();
        entries.push((CborValue::Unsigned(10), CborValue::Array(refs)));
        entries.push((
            CborValue::Unsigned(11),
            CborValue::Unsigned(self.total_size),
        ));
        if let Some(ref hint) = self.media_hint {
            validate_nfc_name(hint)?;
            entries.push((CborValue::Unsigned(100), CborValue::Text(hint.clone())));
        }
        Ok(CborValue::Map(entries))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 100])?;
        let raw_refs = map.req_array(10)?;
        let mut chunk_refs = Vec::with_capacity(raw_refs.len());
        for item in raw_refs {
            chunk_refs.push(ChunkRef::from_cbor(item)?);
        }
        let total_size = map.req_u64(11)?;
        let media_hint = map.opt_text(100)?;
        Ok(Self {
            chunk_refs,
            total_size,
            media_hint,
        })
    }
}

/// Entry kind within a [`Tree`] (`1 blob, 2 tree, 3 symlink, 4 conflict`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TreeEntryKind {
    Blob = 1,
    Tree = 2,
    Symlink = 3,
    Conflict = 4,
}

impl TreeEntryKind {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Blob),
            2 => Ok(Self::Tree),
            3 => Ok(Self::Symlink),
            4 => Ok(Self::Conflict),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Directory entry `[name text, mode u16, entry_kind u8, object_id bstr32]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub name: String,
    pub mode: u16,
    pub entry_kind: TreeEntryKind,
    pub object_id: ObjectId,
}

impl TreeEntry {
    fn validate(&self) -> Result<(), FormatError> {
        validate_nfc_name(&self.name)?;
        let bytes = self.name.as_bytes();
        if self.name.is_empty()
            || bytes.contains(&0)
            || self.name == "."
            || self.name == ".."
            || self.name.contains('/')
            || self.name.contains('\\')
            || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
            || self.name.eq_ignore_ascii_case(".alpha")
        {
            return Err(FormatError::SchemaInvariantViolation);
        }
        if (self.mode & !0x0001) != 0 {
            return Err(FormatError::SchemaInvariantViolation);
        }
        Ok(())
    }

    fn to_cbor(&self) -> Result<CborValue, FormatError> {
        self.validate()?;
        Ok(CborValue::Array(vec![
            CborValue::Text(self.name.clone()),
            CborValue::from(self.mode),
            CborValue::from(self.entry_kind as u8),
            cbor_bytes_32(&self.object_id.0),
        ]))
    }

    fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let mut items = value.into_array()?;
        if items.len() != 4 {
            return Err(FormatError::InvalidFieldValue);
        }
        let object_id = ObjectId(items[3].as_bytes_fixed::<32>()?);
        let entry_kind = TreeEntryKind::from_u8(items[2].as_u8()?)?;
        let mode = items[1].as_u16()?;
        let name = items.swap_remove(0).into_text()?;
        let entry = Self {
            name,
            mode,
            entry_kind,
            object_id,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// Kind 2: `Tree` (`10 entries`, sorted by UTF-8 bytes of `name`, no duplicates).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    pub entries: Vec<TreeEntry>,
}

impl Tree {
    fn validate_entries(entries: &[TreeEntry]) -> Result<(), FormatError> {
        for entry in entries {
            entry.validate()?;
        }
        for pair in entries.windows(2) {
            if pair[0].name.as_bytes() >= pair[1].name.as_bytes() {
                return Err(FormatError::SchemaInvariantViolation);
            }
        }
        Ok(())
    }
}

impl ObjectSchema for Tree {
    const KIND: ObjectKind = ObjectKind::Tree;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        Self::validate_entries(&self.entries)?;
        let mut map = envelope_header(Self::KIND);
        let mut arr = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            arr.push(entry.to_cbor()?);
        }
        map.push((CborValue::Unsigned(10), CborValue::Array(arr)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10])?;
        let raw_entries = map.req_array(10)?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            entries.push(TreeEntry::from_cbor(item)?);
        }
        Self::validate_entries(&entries)?;
        Ok(Self { entries })
    }
}

/// Author/committer key tuple `{0: identity_pubkey, 1: device_pubkey}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalKeys {
    pub identity_pubkey: [u8; 32],
    pub device_pubkey: [u8; 32],
}

impl PrincipalKeys {
    fn to_cbor(self) -> CborValue {
        CborValue::Map(vec![
            (CborValue::Unsigned(0), cbor_bytes_32(&self.identity_pubkey)),
            (CborValue::Unsigned(1), cbor_bytes_32(&self.device_pubkey)),
        ])
    }

    fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let mut map = IntMap::from_cbor(value, &[0, 1])?;
        Ok(Self {
            identity_pubkey: map.req_bytes_fixed::<32>(0)?,
            device_pubkey: map.req_bytes_fixed::<32>(1)?,
        })
    }
}

/// Kind 3: `Snapshot` (`alpha/v1/sig/snapshot`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub tree_id: ObjectId,
    pub parents: Vec<ObjectId>,
    pub author: PrincipalKeys,
    pub committer: PrincipalKeys,
    pub timestamp: u64,
    pub message: String,
    pub cr_id: Option<[u8; 16]>,
}

impl ObjectSchema for Snapshot {
    const KIND: ObjectKind = ObjectKind::Snapshot;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        validate_nfc_name(&self.message)?;
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_32(&self.tree_id.0)));
        let parents = self.parents.iter().map(|p| cbor_bytes_32(&p.0)).collect();
        map.push((CborValue::Unsigned(11), CborValue::Array(parents)));
        map.push((CborValue::Unsigned(12), self.author.to_cbor()));
        map.push((CborValue::Unsigned(13), self.committer.to_cbor()));
        map.push((CborValue::Unsigned(14), CborValue::Unsigned(self.timestamp)));
        map.push((
            CborValue::Unsigned(15),
            CborValue::Text(self.message.clone()),
        ));
        if let Some(ref cr) = self.cr_id {
            map.push((CborValue::Unsigned(100), cbor_bytes_16(cr)));
        }
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14, 15, 100])?;
        let tree_id = ObjectId(map.req_bytes_fixed::<32>(10)?);
        let raw_parents = map.req_array(11)?;
        let mut parents = Vec::with_capacity(raw_parents.len());
        for p in raw_parents {
            parents.push(ObjectId(p.as_bytes_fixed::<32>()?));
        }
        let author = PrincipalKeys::from_cbor(map.req_value(12)?)?;
        let committer = PrincipalKeys::from_cbor(map.req_value(13)?)?;
        let timestamp = map.req_u64(14)?;
        let message = map.req_text(15)?;
        let cr_id = map.opt_bytes_fixed::<16>(100)?;
        Ok(Self {
            tree_id,
            parents,
            author,
            committer,
            timestamp,
            message,
            cr_id,
        })
    }
}

/// Kind 4: `Manifest` (`10 snapshot_id`, `11 parent_manifest_id`, `12 objects`, `13 chunk_ids`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub snapshot_id: ObjectId,
    pub parent_manifest_id: Option<ObjectId>,
    pub objects: BTreeMap<ObjectId, Vec<u8>>,
    pub chunk_ids: Vec<[u8; 32]>,
}

impl ObjectSchema for Manifest {
    const KIND: ObjectKind = ObjectKind::Manifest;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_32(&self.snapshot_id.0)));
        map.push((
            CborValue::Unsigned(11),
            cbor_nullable_id(self.parent_manifest_id),
        ));
        let obj_pairs = self
            .objects
            .iter()
            .map(|(oid, bytes)| (cbor_bytes_32(&oid.0), CborValue::Bytes(bytes.clone())))
            .collect();
        map.push((CborValue::Unsigned(12), CborValue::Map(obj_pairs)));
        let chunks = self.chunk_ids.iter().map(cbor_bytes_32).collect();
        map.push((CborValue::Unsigned(13), CborValue::Array(chunks)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13])?;
        let snapshot_id = ObjectId(map.req_bytes_fixed::<32>(10)?);
        let parent_manifest_id = map.req_nullable_bytes_fixed::<32>(11)?.map(ObjectId);
        let raw_objs = match map.req_value(12)? {
            CborValue::Map(pairs) => pairs,
            _ => return Err(FormatError::InvalidFieldValue),
        };
        let mut objects = BTreeMap::new();
        for (k, v) in raw_objs {
            let oid = ObjectId(k.as_bytes_fixed::<32>()?);
            let bytes = v.into_bytes()?;
            if objects.insert(oid, bytes).is_some() {
                return Err(FormatError::DuplicateMapKey);
            }
        }
        let raw_chunks = map.req_array(13)?;
        let mut chunk_ids = Vec::with_capacity(raw_chunks.len());
        for c in raw_chunks {
            chunk_ids.push(c.as_bytes_fixed::<32>()?);
        }
        Ok(Self {
            snapshot_id,
            parent_manifest_id,
            objects,
            chunk_ids,
        })
    }
}

/// Ref class (`1 Main, 2 Side, 3 Personal, 4 Governance`, `docs/protocols/format-v1.md` §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RefClass {
    Main = 1,
    Side = 2,
    Personal = 3,
    Governance = 4,
}

impl RefClass {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Main),
            2 => Ok(Self::Side),
            3 => Ok(Self::Personal),
            4 => Ok(Self::Governance),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Single atomic compare-and-swap ref update `[ref_id bstr16, ref_class u8, old, new]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    pub ref_id: [u8; 16],
    pub ref_class: RefClass,
    pub old_target: Option<ObjectId>,
    pub new_target: Option<ObjectId>,
}

impl RefUpdate {
    fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            cbor_bytes_16(&self.ref_id),
            CborValue::from(self.ref_class as u8),
            cbor_nullable_id(self.old_target),
            cbor_nullable_id(self.new_target),
        ])
    }

    fn from_cbor(value: CborValue) -> Result<Self, FormatError> {
        let items = value.into_array()?;
        if items.len() != 4 {
            return Err(FormatError::InvalidFieldValue);
        }
        let ref_id = items[0].as_bytes_fixed::<16>()?;
        let ref_class = RefClass::from_u8(items[1].as_u8()?)?;
        let old_target = match &items[2] {
            CborValue::Null => None,
            other => Some(ObjectId(other.as_bytes_fixed::<32>()?)),
        };
        let new_target = match &items[3] {
            CborValue::Null => None,
            other => Some(ObjectId(other.as_bytes_fixed::<32>()?)),
        };
        Ok(Self {
            ref_id,
            ref_class,
            old_target,
            new_target,
        })
    }
}

/// Kind 5: `RefLogEntry` (`alpha/v1/sig/reflog-author`, including required `20: epoch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefLogEntry {
    pub project_id: [u8; 16],
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub updates: Vec<RefUpdate>,
    pub policy_version: u64,
    pub approvals: Vec<SignedObject<Approval>>,
    pub timestamp: u64,
    pub manifest_chunk_ids: Vec<[u8; 32]>,
    pub manifest_ptr_ct: Vec<u8>,
    pub replica_receipts_digest: [u8; 32],
    pub epoch: u64,
    pub ancestry_attestation: Option<RawSignedObject>,
}

impl ObjectSchema for RefLogEntry {
    const KIND: ObjectKind = ObjectKind::RefLogEntry;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_16(&self.project_id)));
        map.push((CborValue::Unsigned(11), CborValue::Unsigned(self.seq)));
        map.push((CborValue::Unsigned(12), cbor_bytes_32(&self.prev_hash)));
        let updates = self.updates.iter().map(RefUpdate::to_cbor).collect();
        map.push((CborValue::Unsigned(13), CborValue::Array(updates)));
        map.push((
            CborValue::Unsigned(14),
            CborValue::Unsigned(self.policy_version),
        ));
        let approvals = self.approvals.iter().map(SignedObject::to_cbor).collect();
        map.push((CborValue::Unsigned(15), CborValue::Array(approvals)));
        map.push((CborValue::Unsigned(16), CborValue::Unsigned(self.timestamp)));
        let m_chunks = self.manifest_chunk_ids.iter().map(cbor_bytes_32).collect();
        map.push((CborValue::Unsigned(17), CborValue::Array(m_chunks)));
        map.push((
            CborValue::Unsigned(18),
            CborValue::Bytes(self.manifest_ptr_ct.clone()),
        ));
        map.push((
            CborValue::Unsigned(19),
            cbor_bytes_32(&self.replica_receipts_digest),
        ));
        map.push((CborValue::Unsigned(20), CborValue::Unsigned(self.epoch)));
        if let Some(ref att) = self.ancestry_attestation {
            map.push((CborValue::Unsigned(100), att.to_cbor()));
        }
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(
            value,
            Self::KIND,
            &[0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 100],
        )?;
        let project_id = map.req_bytes_fixed::<16>(10)?;
        let seq = map.req_u64(11)?;
        let prev_hash = map.req_bytes_fixed::<32>(12)?;
        let raw_updates = map.req_array(13)?;
        let mut updates = Vec::with_capacity(raw_updates.len());
        for u in raw_updates {
            updates.push(RefUpdate::from_cbor(u)?);
        }
        let policy_version = map.req_u64(14)?;
        let raw_approvals = map.req_array(15)?;
        let mut approvals = Vec::with_capacity(raw_approvals.len());
        for a in raw_approvals {
            approvals.push(SignedObject::<Approval>::from_cbor_verified(a)?);
        }
        let timestamp = map.req_u64(16)?;
        let raw_m_chunks = map.req_array(17)?;
        let mut manifest_chunk_ids = Vec::with_capacity(raw_m_chunks.len());
        for c in raw_m_chunks {
            manifest_chunk_ids.push(c.as_bytes_fixed::<32>()?);
        }
        let manifest_ptr_ct = map.req_bytes(18)?;
        let replica_receipts_digest = map.req_bytes_fixed::<32>(19)?;
        let epoch = map.req_u64(20)?;
        let ancestry_attestation = match map.remove(100) {
            Some(v) => {
                let att = RawSignedObject::from_cbor(v)?;
                att.verify_domain(domains::SIG_ANCESTRY)?;
                Some(att)
            }
            None => None,
        };
        Ok(Self {
            project_id,
            seq,
            prev_hash,
            updates,
            policy_version,
            approvals,
            timestamp,
            manifest_chunk_ids,
            manifest_ptr_ct,
            replica_receipts_digest,
            epoch,
            ancestry_attestation,
        })
    }
}

/// Governance rank (`1 Observer .. 6 Founder`, `docs/protocols/format-v1.md` §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Rank {
    Observer = 1,
    Contributor = 2,
    Maintainer = 3,
    BranchLead = 4,
    MainLead = 5,
    Founder = 6,
}

impl Rank {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Observer),
            2 => Ok(Self::Contributor),
            3 => Ok(Self::Maintainer),
            4 => Ok(Self::BranchLead),
            5 => Ok(Self::MainLead),
            6 => Ok(Self::Founder),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Kind 6: `Approval` (`alpha/v1/sig/approval`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub approver_identity: [u8; 32],
    pub rank: Rank,
    pub stage: u8,
    pub head_snapshot_id: ObjectId,
    pub target_ref_id: [u8; 16],
    pub cr_id: [u8; 16],
    pub timestamp: u64,
    pub solo_author: Option<bool>,
}

impl ObjectSchema for Approval {
    const KIND: ObjectKind = ObjectKind::Approval;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        if self.stage != 1 && self.stage != 2 {
            return Err(FormatError::SchemaInvariantViolation);
        }
        let mut map = envelope_header(Self::KIND);
        map.push((
            CborValue::Unsigned(10),
            cbor_bytes_32(&self.approver_identity),
        ));
        map.push((CborValue::Unsigned(11), CborValue::from(self.rank as u8)));
        map.push((CborValue::Unsigned(12), CborValue::from(self.stage)));
        map.push((
            CborValue::Unsigned(13),
            cbor_bytes_32(&self.head_snapshot_id.0),
        ));
        map.push((CborValue::Unsigned(14), cbor_bytes_16(&self.target_ref_id)));
        map.push((CborValue::Unsigned(15), cbor_bytes_16(&self.cr_id)));
        map.push((CborValue::Unsigned(16), CborValue::Unsigned(self.timestamp)));
        if let Some(solo) = self.solo_author {
            map.push((CborValue::Unsigned(100), CborValue::Bool(solo)));
        }
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(
            value,
            Self::KIND,
            &[0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 100],
        )?;
        let approver_identity = map.req_bytes_fixed::<32>(10)?;
        let rank = Rank::from_u8(map.req_u8(11)?)?;
        let stage = map.req_u8(12)?;
        if stage != 1 && stage != 2 {
            return Err(FormatError::SchemaInvariantViolation);
        }
        let head_snapshot_id = ObjectId(map.req_bytes_fixed::<32>(13)?);
        let target_ref_id = map.req_bytes_fixed::<16>(14)?;
        let cr_id = map.req_bytes_fixed::<16>(15)?;
        let timestamp = map.req_u64(16)?;
        let solo_author = map.opt_bool(100)?;
        Ok(Self {
            approver_identity,
            rank,
            stage,
            head_snapshot_id,
            target_ref_id,
            cr_id,
            timestamp,
            solo_author,
        })
    }
}

/// Kind 7: `Policy` (`alpha/v1/sig/policy`).
///
/// Body keys `< 100` are specified only by kind number in Format v1.0 (`format-v1.md` §3.2:
/// "no value invented; completed in the phase that builds them").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {}

impl ObjectSchema for Policy {
    const KIND: ObjectKind = ObjectKind::Policy;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        Ok(CborValue::Map(envelope_header(Self::KIND)))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let _ = open_typed_body(value, Self::KIND, &[0, 1, 2])?;
        Ok(Self {})
    }
}

/// Kind 8: `NodeCert` (`alpha/v1/sig/nodecert`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeCert {
    pub node_id: [u8; 32],
    pub class_bits: u8,
    pub operator_identity: [u8; 32],
    pub failure_domain: String,
    pub not_before: u64,
    pub not_after: u64,
    pub capabilities: Vec<String>,
    pub network_id: [u8; 16],
}

impl NodeCert {
    fn validate(&self) -> Result<(), FormatError> {
        if self.class_bits == 0 || (self.class_bits & !VALID_NODE_CLASS_BITS_MASK) != 0 {
            return Err(FormatError::SchemaInvariantViolation);
        }
        if self.not_before > self.not_after {
            return Err(FormatError::SchemaInvariantViolation);
        }
        validate_nfc_name(&self.failure_domain)?;
        for cap in &self.capabilities {
            validate_nfc_name(cap)?;
        }
        Ok(())
    }
}

impl ObjectSchema for NodeCert {
    const KIND: ObjectKind = ObjectKind::NodeCert;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        self.validate()?;
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_32(&self.node_id)));
        map.push((CborValue::Unsigned(11), CborValue::from(self.class_bits)));
        map.push((
            CborValue::Unsigned(12),
            cbor_bytes_32(&self.operator_identity),
        ));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Text(self.failure_domain.clone()),
        ));
        map.push((
            CborValue::Unsigned(14),
            CborValue::Unsigned(self.not_before),
        ));
        map.push((CborValue::Unsigned(15), CborValue::Unsigned(self.not_after)));
        let caps = self
            .capabilities
            .iter()
            .map(|c| CborValue::Text(c.clone()))
            .collect();
        map.push((CborValue::Unsigned(16), CborValue::Array(caps)));
        map.push((CborValue::Unsigned(17), cbor_bytes_16(&self.network_id)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(
            value,
            Self::KIND,
            &[0, 1, 2, 10, 11, 12, 13, 14, 15, 16, 17],
        )?;
        let node_id = map.req_bytes_fixed::<32>(10)?;
        let class_bits = map.req_u8(11)?;
        let operator_identity = map.req_bytes_fixed::<32>(12)?;
        let failure_domain = map.req_text(13)?;
        let not_before = map.req_u64(14)?;
        let not_after = map.req_u64(15)?;
        let raw_caps = map.req_array(16)?;
        let mut capabilities = Vec::with_capacity(raw_caps.len());
        for c in raw_caps {
            capabilities.push(c.into_text()?);
        }
        let network_id = map.req_bytes_fixed::<16>(17)?;
        let cert = Self {
            node_id,
            class_bits,
            operator_identity,
            failure_domain,
            not_before,
            not_after,
            capabilities,
            network_id,
        };
        cert.validate()?;
        Ok(cert)
    }
}

/// Kind 9: `AuditEntry` (`alpha/v1/sig/audit`).
///
/// Body keys `< 100` are deferred to the owning phase (`format-v1.md` §3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditEntry {}

impl ObjectSchema for AuditEntry {
    const KIND: ObjectKind = ObjectKind::AuditEntry;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        Ok(CborValue::Map(envelope_header(Self::KIND)))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let _ = open_typed_body(value, Self::KIND, &[0, 1, 2])?;
        Ok(Self {})
    }
}

/// Conflict classification (`1 content, 2 add/add, 3 modify/delete, 4 rename`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ConflictType {
    Content = 1,
    AddAdd = 2,
    ModifyDelete = 3,
    Rename = 4,
}

impl ConflictType {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Content),
            2 => Ok(Self::AddAdd),
            3 => Ok(Self::ModifyDelete),
            4 => Ok(Self::Rename),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Kind 10: `Conflict`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub base: Option<ObjectId>,
    pub ours: ObjectId,
    pub theirs: ObjectId,
    pub path_hint: String,
    pub conflict_type: ConflictType,
}

impl ObjectSchema for Conflict {
    const KIND: ObjectKind = ObjectKind::Conflict;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        validate_nfc_name(&self.path_hint)?;
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_nullable_id(self.base)));
        map.push((CborValue::Unsigned(11), cbor_bytes_32(&self.ours.0)));
        map.push((CborValue::Unsigned(12), cbor_bytes_32(&self.theirs.0)));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Text(self.path_hint.clone()),
        ));
        map.push((
            CborValue::Unsigned(14),
            CborValue::from(self.conflict_type as u8),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14])?;
        let base = map.req_nullable_bytes_fixed::<32>(10)?.map(ObjectId);
        let ours = ObjectId(map.req_bytes_fixed::<32>(11)?);
        let theirs = ObjectId(map.req_bytes_fixed::<32>(12)?);
        let path_hint = map.req_text(13)?;
        let conflict_type = ConflictType::from_u8(map.req_u8(14)?)?;
        Ok(Self {
            base,
            ours,
            theirs,
            path_hint,
            conflict_type,
        })
    }
}

/// Kind 11: `Symlink` (`10 target`, no NUL, max 4096 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symlink {
    pub target: String,
}

impl Symlink {
    fn validate(&self) -> Result<(), FormatError> {
        validate_nfc_name(&self.target)?;
        if self.target.is_empty()
            || self.target.len() > MAX_SYMLINK_TARGET_LEN
            || self.target.as_bytes().contains(&0)
        {
            return Err(FormatError::SchemaInvariantViolation);
        }
        Ok(())
    }
}

impl ObjectSchema for Symlink {
    const KIND: ObjectKind = ObjectKind::Symlink;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        self.validate()?;
        let mut map = envelope_header(Self::KIND);
        map.push((
            CborValue::Unsigned(10),
            CborValue::Text(self.target.clone()),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10])?;
        let sym = Self {
            target: map.req_text(10)?,
        };
        sym.validate()?;
        Ok(sym)
    }
}

/// Kind 12: `ChangeRequest` (`CR`, body keys `< 100` deferred to owning phase per `format-v1.md` §3.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeRequest {}

impl ObjectSchema for ChangeRequest {
    const KIND: ObjectKind = ObjectKind::ChangeRequest;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        Ok(CborValue::Map(envelope_header(Self::KIND)))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let _ = open_typed_body(value, Self::KIND, &[0, 1, 2])?;
        Ok(Self {})
    }
}

/// Membership action (`1 add, 2 remove, 3 rank change, 4 device add, 5 device revoke`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MembershipAction {
    Add = 1,
    Remove = 2,
    RankChange = 3,
    DeviceAdd = 4,
    DeviceRevoke = 5,
}

impl MembershipAction {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Add),
            2 => Ok(Self::Remove),
            3 => Ok(Self::RankChange),
            4 => Ok(Self::DeviceAdd),
            5 => Ok(Self::DeviceRevoke),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Kind 13: `MembershipEvent` (`alpha/v1/sig/membership`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipEvent {
    pub action: MembershipAction,
    pub subject_identity: [u8; 32],
    pub rank: Rank,
    pub scope: Option<Vec<u8>>,
    pub mls_commit_hash: Option<[u8; 32]>,
    pub approvals: Vec<SignedObject<Approval>>,
    pub timestamp: u64,
}

impl ObjectSchema for MembershipEvent {
    const KIND: ObjectKind = ObjectKind::MembershipEvent;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), CborValue::from(self.action as u8)));
        map.push((
            CborValue::Unsigned(11),
            cbor_bytes_32(&self.subject_identity),
        ));
        map.push((CborValue::Unsigned(12), CborValue::from(self.rank as u8)));
        let scope_val = match self.scope {
            Some(ref s) => CborValue::Bytes(s.clone()),
            None => CborValue::Null,
        };
        map.push((CborValue::Unsigned(13), scope_val));
        let commit_val = match self.mls_commit_hash {
            Some(ref h) => cbor_bytes_32(h),
            None => CborValue::Null,
        };
        map.push((CborValue::Unsigned(14), commit_val));
        let approvals = self.approvals.iter().map(SignedObject::to_cbor).collect();
        map.push((CborValue::Unsigned(15), CborValue::Array(approvals)));
        map.push((CborValue::Unsigned(16), CborValue::Unsigned(self.timestamp)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14, 15, 16])?;
        let action = MembershipAction::from_u8(map.req_u8(10)?)?;
        let subject_identity = map.req_bytes_fixed::<32>(11)?;
        let rank = Rank::from_u8(map.req_u8(12)?)?;
        let scope = map.req_nullable_bytes(13)?;
        let mls_commit_hash = map.req_nullable_bytes_fixed::<32>(14)?;
        let raw_approvals = map.req_array(15)?;
        let mut approvals = Vec::with_capacity(raw_approvals.len());
        for a in raw_approvals {
            approvals.push(SignedObject::<Approval>::from_cbor_verified(a)?);
        }
        let timestamp = map.req_u64(16)?;
        Ok(Self {
            action,
            subject_identity,
            rank,
            scope,
            mls_commit_hash,
            approvals,
            timestamp,
        })
    }
}

/// Kind 14: `KeyLogEntry` (AEAD-wrapped epoch key history chain, `format-v1.md` §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLogEntry {
    pub epoch: u64,
    pub prev_keylog_id: Option<ObjectId>,
    pub wrapped_prev_keys: Vec<u8>,
}

impl ObjectSchema for KeyLogEntry {
    const KIND: ObjectKind = ObjectKind::KeyLogEntry;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), CborValue::Unsigned(self.epoch)));
        map.push((
            CborValue::Unsigned(11),
            cbor_nullable_id(self.prev_keylog_id),
        ));
        map.push((
            CborValue::Unsigned(12),
            CborValue::Bytes(self.wrapped_prev_keys.clone()),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12])?;
        Ok(Self {
            epoch: map.req_u64(10)?,
            prev_keylog_id: map.req_nullable_bytes_fixed::<32>(11)?.map(ObjectId),
            wrapped_prev_keys: map.req_bytes(12)?,
        })
    }
}

/// Kind 15: `Submission` (`alpha/v1/sig/submission`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub contributor_identity: [u8; 32],
    pub base_snapshot_id: ObjectId,
    pub bundle_ct: Vec<u8>,
    pub sealed_bundle_key: Vec<u8>,
    pub size: u64,
    pub timestamp: u64,
}

impl ObjectSchema for Submission {
    const KIND: ObjectKind = ObjectKind::Submission;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((
            CborValue::Unsigned(10),
            cbor_bytes_32(&self.contributor_identity),
        ));
        map.push((
            CborValue::Unsigned(11),
            cbor_bytes_32(&self.base_snapshot_id.0),
        ));
        map.push((
            CborValue::Unsigned(12),
            CborValue::Bytes(self.bundle_ct.clone()),
        ));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Bytes(self.sealed_bundle_key.clone()),
        ));
        map.push((CborValue::Unsigned(14), CborValue::Unsigned(self.size)));
        map.push((CborValue::Unsigned(15), CborValue::Unsigned(self.timestamp)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14, 15])?;
        Ok(Self {
            contributor_identity: map.req_bytes_fixed::<32>(10)?,
            base_snapshot_id: ObjectId(map.req_bytes_fixed::<32>(11)?),
            bundle_ct: map.req_bytes(12)?,
            sealed_bundle_key: map.req_bytes(13)?,
            size: map.req_u64(14)?,
            timestamp: map.req_u64(15)?,
        })
    }
}

/// Kind 16: `GuestGrant` (`alpha/v1/sig/guest-grant`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestGrant {
    pub guest_identity: [u8; 32],
    pub snapshot_id: ObjectId,
    pub sealed_chunkrefs: Vec<u8>,
    pub expires_at: u64,
    pub max_downloads: u64,
}

impl ObjectSchema for GuestGrant {
    const KIND: ObjectKind = ObjectKind::GuestGrant;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_32(&self.guest_identity)));
        map.push((CborValue::Unsigned(11), cbor_bytes_32(&self.snapshot_id.0)));
        map.push((
            CborValue::Unsigned(12),
            CborValue::Bytes(self.sealed_chunkrefs.clone()),
        ));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Unsigned(self.expires_at),
        ));
        map.push((
            CborValue::Unsigned(14),
            CborValue::Unsigned(self.max_downloads),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14])?;
        Ok(Self {
            guest_identity: map.req_bytes_fixed::<32>(10)?,
            snapshot_id: ObjectId(map.req_bytes_fixed::<32>(11)?),
            sealed_chunkrefs: map.req_bytes(12)?,
            expires_at: map.req_u64(13)?,
            max_downloads: map.req_u64(14)?,
        })
    }
}

/// Kind 17: `ProjectLink` (`alpha/v1/sig/project-link`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectLink {
    pub from_project: [u8; 16],
    pub to_project: [u8; 16],
    pub to_snapshot_id: ObjectId,
    pub purpose: String,
    pub created_by: [u8; 32],
}

impl ObjectSchema for ProjectLink {
    const KIND: ObjectKind = ObjectKind::ProjectLink;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        validate_nfc_name(&self.purpose)?;
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_16(&self.from_project)));
        map.push((CborValue::Unsigned(11), cbor_bytes_16(&self.to_project)));
        map.push((
            CborValue::Unsigned(12),
            cbor_bytes_32(&self.to_snapshot_id.0),
        ));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Text(self.purpose.clone()),
        ));
        map.push((CborValue::Unsigned(14), cbor_bytes_32(&self.created_by)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14])?;
        Ok(Self {
            from_project: map.req_bytes_fixed::<16>(10)?,
            to_project: map.req_bytes_fixed::<16>(11)?,
            to_snapshot_id: ObjectId(map.req_bytes_fixed::<32>(12)?),
            purpose: map.req_text(13)?,
            created_by: map.req_bytes_fixed::<32>(14)?,
        })
    }
}

/// Kind 18: `TakedownNotice` (`alpha/v1/sig/takedown`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakedownNotice {
    pub network_id: [u8; 16],
    pub chunk_ids: Vec<[u8; 32]>,
    pub reason_code: u8,
    pub timestamp: u64,
}

impl ObjectSchema for TakedownNotice {
    const KIND: ObjectKind = ObjectKind::TakedownNotice;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_16(&self.network_id)));
        let chunks = self.chunk_ids.iter().map(cbor_bytes_32).collect();
        map.push((CborValue::Unsigned(11), CborValue::Array(chunks)));
        map.push((CborValue::Unsigned(12), CborValue::from(self.reason_code)));
        map.push((CborValue::Unsigned(13), CborValue::Unsigned(self.timestamp)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13])?;
        let network_id = map.req_bytes_fixed::<16>(10)?;
        let raw_chunks = map.req_array(11)?;
        let mut chunk_ids = Vec::with_capacity(raw_chunks.len());
        for c in raw_chunks {
            chunk_ids.push(c.as_bytes_fixed::<32>()?);
        }
        let reason_code = map.req_u8(12)?;
        let timestamp = map.req_u64(13)?;
        Ok(Self {
            network_id,
            chunk_ids,
            reason_code,
            timestamp,
        })
    }
}

/// Check status (`1 pass, 2 fail, 3 pending`, `format-v1.md` §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CheckStatus {
    Pass = 1,
    Fail = 2,
    Pending = 3,
}

impl CheckStatus {
    pub fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Pass),
            2 => Ok(Self::Fail),
            3 => Ok(Self::Pending),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

/// Kind 19: `CheckResult` (`alpha/v1/sig/check-result`, `format-v1.md` §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub cr_id: [u8; 16],
    pub head_snapshot_id: ObjectId,
    pub check_name: String,
    pub status: CheckStatus,
    pub reporter_identity: [u8; 32],
}

impl ObjectSchema for CheckResult {
    const KIND: ObjectKind = ObjectKind::CheckResult;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        validate_nfc_name(&self.check_name)?;
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_16(&self.cr_id)));
        map.push((
            CborValue::Unsigned(11),
            cbor_bytes_32(&self.head_snapshot_id.0),
        ));
        map.push((
            CborValue::Unsigned(12),
            CborValue::Text(self.check_name.clone()),
        ));
        map.push((CborValue::Unsigned(13), CborValue::from(self.status as u8)));
        map.push((
            CborValue::Unsigned(14),
            cbor_bytes_32(&self.reporter_identity),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14])?;
        Ok(Self {
            cr_id: map.req_bytes_fixed::<16>(10)?,
            head_snapshot_id: ObjectId(map.req_bytes_fixed::<32>(11)?),
            check_name: map.req_text(12)?,
            status: CheckStatus::from_u8(map.req_u8(13)?)?,
            reporter_identity: map.req_bytes_fixed::<32>(14)?,
        })
    }
}

/// Kind 20: `DeploymentRecord` (`alpha/v1/sig/deployment`, `format-v1.md` §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentRecord {
    pub environment: String,
    pub version: String,
    pub snapshot_id: ObjectId,
    pub artifact_hashes: Vec<[u8; 32]>,
    pub deployer: [u8; 32],
}

impl ObjectSchema for DeploymentRecord {
    const KIND: ObjectKind = ObjectKind::DeploymentRecord;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        validate_nfc_name(&self.environment)?;
        validate_nfc_name(&self.version)?;
        let mut map = envelope_header(Self::KIND);
        map.push((
            CborValue::Unsigned(10),
            CborValue::Text(self.environment.clone()),
        ));
        map.push((
            CborValue::Unsigned(11),
            CborValue::Text(self.version.clone()),
        ));
        map.push((CborValue::Unsigned(12), cbor_bytes_32(&self.snapshot_id.0)));
        let artifacts = self.artifact_hashes.iter().map(cbor_bytes_32).collect();
        map.push((CborValue::Unsigned(13), CborValue::Array(artifacts)));
        map.push((CborValue::Unsigned(14), cbor_bytes_32(&self.deployer)));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13, 14])?;
        let environment = map.req_text(10)?;
        let version = map.req_text(11)?;
        let snapshot_id = ObjectId(map.req_bytes_fixed::<32>(12)?);
        let raw_artifacts = map.req_array(13)?;
        let mut artifact_hashes = Vec::with_capacity(raw_artifacts.len());
        for a in raw_artifacts {
            artifact_hashes.push(a.as_bytes_fixed::<32>()?);
        }
        let deployer = map.req_bytes_fixed::<32>(14)?;
        Ok(Self {
            environment,
            version,
            snapshot_id,
            artifact_hashes,
            deployer,
        })
    }
}

/// Kind 21: `WorkerLease` (`alpha/v1/sig/worker-lease`, `format-v1.md` §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerLease {
    pub job_id: [u8; 16],
    pub worker_id: [u8; 32],
    pub trust_level: u8,
    pub expires_at: u64,
}

impl ObjectSchema for WorkerLease {
    const KIND: ObjectKind = ObjectKind::WorkerLease;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((CborValue::Unsigned(10), cbor_bytes_16(&self.job_id)));
        map.push((CborValue::Unsigned(11), cbor_bytes_32(&self.worker_id)));
        map.push((CborValue::Unsigned(12), CborValue::from(self.trust_level)));
        map.push((
            CborValue::Unsigned(13),
            CborValue::Unsigned(self.expires_at),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12, 13])?;
        Ok(Self {
            job_id: map.req_bytes_fixed::<16>(10)?,
            worker_id: map.req_bytes_fixed::<32>(11)?,
            trust_level: map.req_u8(12)?,
            expires_at: map.req_u64(13)?,
        })
    }
}

/// Kind 22: `KeyGrant` (X25519 + HKDF `alpha/v1/keygrant` + XChaCha20-Poly1305 sealed grant,
/// `format-v1.md` §3.2, `ADR-0012`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyGrant {
    pub ephemeral_pubkey: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl ObjectSchema for KeyGrant {
    const KIND: ObjectKind = ObjectKind::KeyGrant;

    fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        let mut map = envelope_header(Self::KIND);
        map.push((
            CborValue::Unsigned(10),
            cbor_bytes_32(&self.ephemeral_pubkey),
        ));
        map.push((
            CborValue::Unsigned(11),
            CborValue::Bytes(self.nonce.to_vec()),
        ));
        map.push((
            CborValue::Unsigned(12),
            CborValue::Bytes(self.ciphertext.clone()),
        ));
        Ok(CborValue::Map(map))
    }

    fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        let mut map = open_typed_body(value, Self::KIND, &[0, 1, 2, 10, 11, 12])?;
        Ok(Self {
            ephemeral_pubkey: map.req_bytes_fixed::<32>(10)?,
            nonce: map.req_bytes_fixed::<24>(11)?,
            ciphertext: map.req_bytes(12)?,
        })
    }
}

/// Sum type over all 22 Format v1 object bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Blob(Blob),
    Tree(Tree),
    Snapshot(Snapshot),
    Manifest(Manifest),
    RefLogEntry(RefLogEntry),
    Approval(Approval),
    Policy(Policy),
    NodeCert(NodeCert),
    AuditEntry(AuditEntry),
    Conflict(Conflict),
    Symlink(Symlink),
    ChangeRequest(ChangeRequest),
    MembershipEvent(MembershipEvent),
    KeyLogEntry(KeyLogEntry),
    Submission(Submission),
    GuestGrant(GuestGrant),
    ProjectLink(ProjectLink),
    TakedownNotice(TakedownNotice),
    CheckResult(CheckResult),
    DeploymentRecord(DeploymentRecord),
    WorkerLease(WorkerLease),
    KeyGrant(KeyGrant),
}

impl Object {
    /// Returns the [`ObjectKind`] discriminant of this object.
    #[must_use]
    pub const fn kind(&self) -> ObjectKind {
        match self {
            Self::Blob(_) => ObjectKind::Blob,
            Self::Tree(_) => ObjectKind::Tree,
            Self::Snapshot(_) => ObjectKind::Snapshot,
            Self::Manifest(_) => ObjectKind::Manifest,
            Self::RefLogEntry(_) => ObjectKind::RefLogEntry,
            Self::Approval(_) => ObjectKind::Approval,
            Self::Policy(_) => ObjectKind::Policy,
            Self::NodeCert(_) => ObjectKind::NodeCert,
            Self::AuditEntry(_) => ObjectKind::AuditEntry,
            Self::Conflict(_) => ObjectKind::Conflict,
            Self::Symlink(_) => ObjectKind::Symlink,
            Self::ChangeRequest(_) => ObjectKind::ChangeRequest,
            Self::MembershipEvent(_) => ObjectKind::MembershipEvent,
            Self::KeyLogEntry(_) => ObjectKind::KeyLogEntry,
            Self::Submission(_) => ObjectKind::Submission,
            Self::GuestGrant(_) => ObjectKind::GuestGrant,
            Self::ProjectLink(_) => ObjectKind::ProjectLink,
            Self::TakedownNotice(_) => ObjectKind::TakedownNotice,
            Self::CheckResult(_) => ObjectKind::CheckResult,
            Self::DeploymentRecord(_) => ObjectKind::DeploymentRecord,
            Self::WorkerLease(_) => ObjectKind::WorkerLease,
            Self::KeyGrant(_) => ObjectKind::KeyGrant,
        }
    }

    /// Converts this object body into a [`CborValue`].
    pub fn to_cbor_body(&self) -> Result<CborValue, FormatError> {
        match self {
            Self::Blob(o) => o.to_cbor_body(),
            Self::Tree(o) => o.to_cbor_body(),
            Self::Snapshot(o) => o.to_cbor_body(),
            Self::Manifest(o) => o.to_cbor_body(),
            Self::RefLogEntry(o) => o.to_cbor_body(),
            Self::Approval(o) => o.to_cbor_body(),
            Self::Policy(o) => o.to_cbor_body(),
            Self::NodeCert(o) => o.to_cbor_body(),
            Self::AuditEntry(o) => o.to_cbor_body(),
            Self::Conflict(o) => o.to_cbor_body(),
            Self::Symlink(o) => o.to_cbor_body(),
            Self::ChangeRequest(o) => o.to_cbor_body(),
            Self::MembershipEvent(o) => o.to_cbor_body(),
            Self::KeyLogEntry(o) => o.to_cbor_body(),
            Self::Submission(o) => o.to_cbor_body(),
            Self::GuestGrant(o) => o.to_cbor_body(),
            Self::ProjectLink(o) => o.to_cbor_body(),
            Self::TakedownNotice(o) => o.to_cbor_body(),
            Self::CheckResult(o) => o.to_cbor_body(),
            Self::DeploymentRecord(o) => o.to_cbor_body(),
            Self::WorkerLease(o) => o.to_cbor_body(),
            Self::KeyGrant(o) => o.to_cbor_body(),
        }
    }

    /// Parses any of the 22 Format v1 object bodies by envelope `{0: major, 1: minor, 2: kind}`.
    pub fn from_cbor_body(value: CborValue) -> Result<Self, FormatError> {
        match inspect_envelope_kind(&value)? {
            ObjectKind::Blob => Blob::from_cbor_body(value).map(Self::Blob),
            ObjectKind::Tree => Tree::from_cbor_body(value).map(Self::Tree),
            ObjectKind::Snapshot => Snapshot::from_cbor_body(value).map(Self::Snapshot),
            ObjectKind::Manifest => Manifest::from_cbor_body(value).map(Self::Manifest),
            ObjectKind::RefLogEntry => RefLogEntry::from_cbor_body(value).map(Self::RefLogEntry),
            ObjectKind::Approval => Approval::from_cbor_body(value).map(Self::Approval),
            ObjectKind::Policy => Policy::from_cbor_body(value).map(Self::Policy),
            ObjectKind::NodeCert => NodeCert::from_cbor_body(value).map(Self::NodeCert),
            ObjectKind::AuditEntry => AuditEntry::from_cbor_body(value).map(Self::AuditEntry),
            ObjectKind::Conflict => Conflict::from_cbor_body(value).map(Self::Conflict),
            ObjectKind::Symlink => Symlink::from_cbor_body(value).map(Self::Symlink),
            ObjectKind::ChangeRequest => {
                ChangeRequest::from_cbor_body(value).map(Self::ChangeRequest)
            }
            ObjectKind::MembershipEvent => {
                MembershipEvent::from_cbor_body(value).map(Self::MembershipEvent)
            }
            ObjectKind::KeyLogEntry => KeyLogEntry::from_cbor_body(value).map(Self::KeyLogEntry),
            ObjectKind::Submission => Submission::from_cbor_body(value).map(Self::Submission),
            ObjectKind::GuestGrant => GuestGrant::from_cbor_body(value).map(Self::GuestGrant),
            ObjectKind::ProjectLink => ProjectLink::from_cbor_body(value).map(Self::ProjectLink),
            ObjectKind::TakedownNotice => {
                TakedownNotice::from_cbor_body(value).map(Self::TakedownNotice)
            }
            ObjectKind::CheckResult => CheckResult::from_cbor_body(value).map(Self::CheckResult),
            ObjectKind::DeploymentRecord => {
                DeploymentRecord::from_cbor_body(value).map(Self::DeploymentRecord)
            }
            ObjectKind::WorkerLease => WorkerLease::from_cbor_body(value).map(Self::WorkerLease),
            ObjectKind::KeyGrant => KeyGrant::from_cbor_body(value).map(Self::KeyGrant),
        }
    }

    /// Encodes this object body to canonical CBOR bytes.
    pub fn encode_canonical_body(&self) -> Result<Vec<u8>, FormatError> {
        encode_canonical(&self.to_cbor_body()?)
    }

    /// Decodes any of the 22 Format v1 object bodies from canonical CBOR bytes.
    pub fn decode_canonical_body(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::from_cbor_body(decode_canonical(bytes)?)
    }

    /// Computes `ObjectId = BLAKE3(canonical_cbor(body))`.
    pub fn object_id(&self) -> Result<ObjectId, FormatError> {
        let bytes = self.encode_canonical_body()?;
        Ok(ObjectId::from_canonical_body_bytes(&bytes))
    }
}

#[cfg(test)]
mod tree_traversal_tests {
    use super::*;

    #[test]
    fn tree_entry_rejects_traversal_separators_drives_and_alpha_dir() {
        let hostile_names = [
            ".",
            "..",
            "a/b",
            "a\\b",
            "/",
            "\\",
            "C:secret",
            "d:foo",
            "C:\\Windows\\System32",
            ".alpha",
            ".ALPHA",
            ".AlPhA",
        ];
        for name in hostile_names {
            let cbor = CborValue::Array(vec![
                CborValue::Text(name.into()),
                CborValue::Unsigned(0),
                CborValue::Unsigned(TreeEntryKind::Blob as u8 as u64),
                cbor_bytes_32(&[0x11u8; 32]),
            ]);
            assert!(
                TreeEntry::from_cbor(cbor).is_err(),
                "TreeEntry::from_cbor must reject hostile name: {name:?}"
            );
        }
    }
}
