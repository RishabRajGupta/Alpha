//! RFC 8949 §4.2.1 core deterministic CBOR codec (`docs/protocols/format-v1.md` §2).
//!
//! Enforces:
//! - Definite lengths only; no indefinite-length items or break codes.
//! - Shortest-form integer and length encodings.
//! - Map keys strictly sorted in bytewise lexicographic order of canonical CBOR bytes; no duplicates.
//! - No floating-point values (`f16`, `f32`, `f64`) and no unassigned simple values.
//! - No CBOR tags (major type 6).
//! - Valid UTF-8 normalized to Unicode NFC for text strings and names.
//! - Decoder limits: nesting depth `<= 32`, collection length `<= 1,000,000`, byte string `<= 8 MiB`.
//! - Integer-keyed map rules: unknown keys `< 100` rejected, unknown keys `>= 100` ignored.

use alloc::{string::String, vec::Vec};
use core::cmp::Ordering;

use unicode_normalization::is_nfc;

use crate::error::FormatError;

/// Maximum container nesting depth (`docs/protocols/format-v1.md` §2).
pub const MAX_NESTING_DEPTH: usize = 32;

/// Maximum items in any CBOR array (`docs/protocols/format-v1.md` §2).
pub const MAX_ARRAY_LEN: usize = 1_000_000;

/// Maximum length in bytes of any CBOR byte string (8 MiB, `docs/protocols/format-v1.md` §2).
pub const MAX_BYTE_STRING_LEN: usize = 8 * 1024 * 1024;

/// Threshold separating required/envelope keys (`0..100`) from optional/extension keys (`>= 100`).
pub const OPTIONAL_KEY_MIN: u64 = 100;

/// Float-free, tag-free deterministic CBOR value AST for Alpha Format v1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CborValue {
    /// Major type 0: unsigned integer `0..=u64::MAX`.
    Unsigned(u64),
    /// Major type 1: negative integer `-1 - n` for `n in 0..=u64::MAX` (`-2^64..=-1`).
    Negative(u64),
    /// Major type 2: definite-length byte string (`<= 8 MiB`).
    Bytes(Vec<u8>),
    /// Major type 3: definite-length UTF-8 text normalized to Unicode NFC.
    Text(String),
    /// Major type 7 simple 20 / 21: boolean.
    Bool(bool),
    /// Major type 7 simple 22: null.
    Null,
    /// Major type 4: definite-length array (`<= 1,000,000` items).
    Array(Vec<CborValue>),
    /// Major type 5: definite-length map (sorted by canonical encoded key bytes, no duplicates).
    Map(Vec<(CborValue, CborValue)>),
}

impl CborValue {
    /// Constructs a CBOR integer from an `i64`.
    #[must_use]
    pub fn from_i64(v: i64) -> Self {
        if v >= 0 {
            Self::Unsigned(v as u64)
        } else {
            Self::Negative((-1 - i128::from(v)) as u64)
        }
    }

    /// Returns the exact mathematical value if this item is an integer (`Unsigned` or `Negative`).
    #[must_use]
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Unsigned(n) => Some(i128::from(*n)),
            Self::Negative(n) => Some(-1 - i128::from(*n)),
            _ => None,
        }
    }

    /// Extracts an unsigned `u64` if this value is `CborValue::Unsigned`.
    pub fn as_u64(&self) -> Result<u64, FormatError> {
        match self {
            Self::Unsigned(n) => Ok(*n),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Extracts a `u32` if this value is `CborValue::Unsigned` within `u32` range.
    pub fn as_u32(&self) -> Result<u32, FormatError> {
        u32::try_from(self.as_u64()?).map_err(|_| FormatError::InvalidFieldValue)
    }

    /// Extracts a `u16` if this value is `CborValue::Unsigned` within `u16` range.
    pub fn as_u16(&self) -> Result<u16, FormatError> {
        u16::try_from(self.as_u64()?).map_err(|_| FormatError::InvalidFieldValue)
    }

    /// Extracts a `u8` if this value is `CborValue::Unsigned` within `u8` range.
    pub fn as_u8(&self) -> Result<u8, FormatError> {
        u8::try_from(self.as_u64()?).map_err(|_| FormatError::InvalidFieldValue)
    }

    /// Extracts a boolean if this value is `CborValue::Bool`.
    pub fn as_bool(&self) -> Result<bool, FormatError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Extracts a byte slice if this value is `CborValue::Bytes`.
    pub fn as_bytes(&self) -> Result<&[u8], FormatError> {
        match self {
            Self::Bytes(b) => Ok(b.as_slice()),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Extracts a fixed-size byte array `[u8; N]` if this value is `CborValue::Bytes` of length `N`.
    pub fn as_bytes_fixed<const N: usize>(&self) -> Result<[u8; N], FormatError> {
        let slice = self.as_bytes()?;
        <[u8; N]>::try_from(slice).map_err(|_| FormatError::InvalidFieldValue)
    }

    /// Extracts an NFC text slice if this value is `CborValue::Text`.
    pub fn as_text(&self) -> Result<&str, FormatError> {
        match self {
            Self::Text(s) => {
                validate_nfc_name(s)?;
                Ok(s.as_str())
            }
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Consumes and extracts an owned NFC `String` if this value is `CborValue::Text`.
    pub fn into_text(self) -> Result<String, FormatError> {
        match self {
            Self::Text(s) => {
                validate_nfc_name(&s)?;
                Ok(s)
            }
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Consumes and extracts an owned `Vec<u8>` if this value is `CborValue::Bytes`.
    pub fn into_bytes(self) -> Result<Vec<u8>, FormatError> {
        match self {
            Self::Bytes(b) => Ok(b),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }

    /// Consumes and extracts an owned `Vec<CborValue>` if this value is `CborValue::Array`.
    pub fn into_array(self) -> Result<Vec<CborValue>, FormatError> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(FormatError::InvalidFieldValue),
        }
    }
}

impl From<u64> for CborValue {
    fn from(v: u64) -> Self {
        Self::Unsigned(v)
    }
}

impl From<u32> for CborValue {
    fn from(v: u32) -> Self {
        Self::Unsigned(u64::from(v))
    }
}

impl From<u16> for CborValue {
    fn from(v: u16) -> Self {
        Self::Unsigned(u64::from(v))
    }
}

impl From<u8> for CborValue {
    fn from(v: u8) -> Self {
        Self::Unsigned(u64::from(v))
    }
}

impl From<bool> for CborValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

/// Checks whether `s` is in Unicode Normalization Form C (NFC).
#[must_use]
pub fn is_nfc_str(s: &str) -> bool {
    is_nfc(s)
}

/// Validates a Format v1 name or text string (must be Unicode NFC).
pub fn validate_nfc_name(name: &str) -> Result<(), FormatError> {
    if is_nfc_str(name) {
        Ok(())
    } else {
        Err(FormatError::NonNfcText)
    }
}

fn to_canonical_ciborium(value: &CborValue, depth: usize) -> Result<ciborium::Value, FormatError> {
    match value {
        CborValue::Unsigned(n) => {
            let int = ciborium::value::Integer::try_from(i128::from(*n))
                .map_err(|_| FormatError::MalformedCbor)?;
            Ok(ciborium::Value::Integer(int))
        }
        CborValue::Negative(n) => {
            let val = -1 - i128::from(*n);
            let int =
                ciborium::value::Integer::try_from(val).map_err(|_| FormatError::MalformedCbor)?;
            Ok(ciborium::Value::Integer(int))
        }
        CborValue::Bytes(b) => {
            if b.len() > MAX_BYTE_STRING_LEN {
                return Err(FormatError::ByteStringTooLarge(b.len() as u64));
            }
            Ok(ciborium::Value::Bytes(b.clone()))
        }
        CborValue::Text(s) => {
            validate_nfc_name(s)?;
            Ok(ciborium::Value::Text(s.clone()))
        }
        CborValue::Bool(b) => Ok(ciborium::Value::Bool(*b)),
        CborValue::Null => Ok(ciborium::Value::Null),
        CborValue::Array(items) => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_NESTING_DEPTH {
                return Err(FormatError::DepthLimitExceeded);
            }
            if items.len() > MAX_ARRAY_LEN {
                return Err(FormatError::ArrayTooLarge(items.len() as u64));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(to_canonical_ciborium(item, next_depth)?);
            }
            Ok(ciborium::Value::Array(out))
        }
        CborValue::Map(entries) => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_NESTING_DEPTH {
                return Err(FormatError::DepthLimitExceeded);
            }
            if entries.len() > MAX_ARRAY_LEN {
                return Err(FormatError::ArrayTooLarge(entries.len() as u64));
            }
            let mut keyed: Vec<(Vec<u8>, ciborium::Value, ciborium::Value)> =
                Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = to_canonical_ciborium(k, next_depth)?;
                let cv = to_canonical_ciborium(v, next_depth)?;
                let mut key_bytes = Vec::new();
                ciborium::ser::into_writer(&ck, &mut key_bytes)
                    .map_err(|_| FormatError::MalformedCbor)?;
                keyed.push((key_bytes, ck, cv));
            }
            // RFC 8949 §4.2.1: sort strictly by bytewise lexicographic order of encoded key bytes.
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in keyed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(FormatError::DuplicateMapKey);
                }
            }
            let sorted = keyed.into_iter().map(|(_, ck, cv)| (ck, cv)).collect();
            Ok(ciborium::Value::Map(sorted))
        }
    }
}

/// Encodes a [`CborValue`] into RFC 8949 §4.2.1 canonical CBOR bytes.
pub fn encode_canonical(value: &CborValue) -> Result<Vec<u8>, FormatError> {
    let cib = to_canonical_ciborium(value, 0)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&cib, &mut out).map_err(|_| FormatError::MalformedCbor)?;
    Ok(out)
}

fn read_canonical_arg(bytes: &[u8], pos: &mut usize, ai: u8) -> Result<u64, FormatError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let b = *bytes.get(*pos).ok_or(FormatError::MalformedCbor)?;
            *pos += 1;
            if b < 24 {
                return Err(FormatError::NonShortestInteger);
            }
            Ok(u64::from(b))
        }
        25 => {
            let slice = bytes
                .get(*pos..*pos + 2)
                .ok_or(FormatError::MalformedCbor)?;
            *pos += 2;
            let v = u16::from_be_bytes([slice[0], slice[1]]);
            if v <= u16::from(u8::MAX) {
                return Err(FormatError::NonShortestInteger);
            }
            Ok(u64::from(v))
        }
        26 => {
            let slice = bytes
                .get(*pos..*pos + 4)
                .ok_or(FormatError::MalformedCbor)?;
            *pos += 4;
            let v = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if v <= u32::from(u16::MAX) {
                return Err(FormatError::NonShortestInteger);
            }
            Ok(u64::from(v))
        }
        27 => {
            let slice = bytes
                .get(*pos..*pos + 8)
                .ok_or(FormatError::MalformedCbor)?;
            *pos += 8;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err(FormatError::NonShortestInteger);
            }
            Ok(v)
        }
        28..=30 => Err(FormatError::MalformedCbor),
        31 => Err(FormatError::IndefiniteLength),
        _ => Err(FormatError::MalformedCbor),
    }
}

fn validate_wire_item(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<(), FormatError> {
    let ib = *bytes.get(*pos).ok_or(FormatError::MalformedCbor)?;
    *pos += 1;

    let major = ib >> 5;
    let ai = ib & 0x1f;

    if ai == 31 {
        return Err(FormatError::IndefiniteLength);
    }

    match major {
        0 | 1 => {
            let _ = read_canonical_arg(bytes, pos, ai)?;
            Ok(())
        }
        2 => {
            let len = read_canonical_arg(bytes, pos, ai)?;
            if len > MAX_BYTE_STRING_LEN as u64 {
                return Err(FormatError::ByteStringTooLarge(len));
            }
            let len_usize =
                usize::try_from(len).map_err(|_| FormatError::ByteStringTooLarge(len))?;
            if bytes.len().saturating_sub(*pos) < len_usize {
                return Err(FormatError::MalformedCbor);
            }
            *pos += len_usize;
            Ok(())
        }
        3 => {
            let len = read_canonical_arg(bytes, pos, ai)?;
            let len_usize = usize::try_from(len).map_err(|_| FormatError::MalformedCbor)?;
            let slice = bytes
                .get(*pos..*pos + len_usize)
                .ok_or(FormatError::MalformedCbor)?;
            *pos += len_usize;
            let s = core::str::from_utf8(slice).map_err(|_| FormatError::InvalidUtf8)?;
            validate_nfc_name(s)
        }
        4 => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_NESTING_DEPTH {
                return Err(FormatError::DepthLimitExceeded);
            }
            let len = read_canonical_arg(bytes, pos, ai)?;
            if len > MAX_ARRAY_LEN as u64 {
                return Err(FormatError::ArrayTooLarge(len));
            }
            let len_usize = usize::try_from(len).map_err(|_| FormatError::ArrayTooLarge(len))?;
            if bytes.len().saturating_sub(*pos) < len_usize {
                return Err(FormatError::MalformedCbor);
            }
            for _ in 0..len_usize {
                validate_wire_item(bytes, pos, next_depth)?;
            }
            Ok(())
        }
        5 => {
            let next_depth = depth.saturating_add(1);
            if next_depth > MAX_NESTING_DEPTH {
                return Err(FormatError::DepthLimitExceeded);
            }
            let len = read_canonical_arg(bytes, pos, ai)?;
            if len > MAX_ARRAY_LEN as u64 {
                return Err(FormatError::ArrayTooLarge(len));
            }
            let len_usize = usize::try_from(len).map_err(|_| FormatError::ArrayTooLarge(len))?;
            if bytes.len().saturating_sub(*pos) < len_usize.saturating_mul(2) {
                return Err(FormatError::MalformedCbor);
            }
            let mut prev_key: Option<&[u8]> = None;
            for _ in 0..len_usize {
                let key_start = *pos;
                validate_wire_item(bytes, pos, next_depth)?;
                let key_bytes = &bytes[key_start..*pos];
                if let Some(prev) = prev_key {
                    match prev.cmp(key_bytes) {
                        Ordering::Less => {}
                        Ordering::Equal => return Err(FormatError::DuplicateMapKey),
                        Ordering::Greater => return Err(FormatError::UnsortedMapKeys),
                    }
                }
                prev_key = Some(key_bytes);
                validate_wire_item(bytes, pos, next_depth)?;
            }
            Ok(())
        }
        6 => Err(FormatError::TagForbidden),
        7 => match ai {
            20..=22 => Ok(()),
            25..=27 => Err(FormatError::FloatForbidden),
            28..=30 => Err(FormatError::MalformedCbor),
            _ => Err(FormatError::UnsupportedSimpleValue),
        },
        _ => Err(FormatError::MalformedCbor),
    }
}

fn from_ciborium_value(val: ciborium::Value) -> Result<CborValue, FormatError> {
    match val {
        ciborium::Value::Integer(int) => {
            let n = i128::from(int);
            if n >= 0 {
                let u = u64::try_from(n).map_err(|_| FormatError::MalformedCbor)?;
                Ok(CborValue::Unsigned(u))
            } else {
                let u = u64::try_from(-1 - n).map_err(|_| FormatError::MalformedCbor)?;
                Ok(CborValue::Negative(u))
            }
        }
        ciborium::Value::Bytes(b) => Ok(CborValue::Bytes(b)),
        ciborium::Value::Text(s) => Ok(CborValue::Text(s)),
        ciborium::Value::Bool(b) => Ok(CborValue::Bool(b)),
        ciborium::Value::Null => Ok(CborValue::Null),
        ciborium::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(from_ciborium_value(item)?);
            }
            Ok(CborValue::Array(out))
        }
        ciborium::Value::Map(entries) => {
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push((from_ciborium_value(k)?, from_ciborium_value(v)?));
            }
            Ok(CborValue::Map(out))
        }
        ciborium::Value::Float(_) => Err(FormatError::FloatForbidden),
        ciborium::Value::Tag(_, _) => Err(FormatError::TagForbidden),
        _ => Err(FormatError::MalformedCbor),
    }
}

/// Decodes RFC 8949 §4.2.1 canonical CBOR bytes into a [`CborValue`], rejecting any
/// non-canonical or out-of-bounds encoding.
pub fn decode_canonical(bytes: &[u8]) -> Result<CborValue, FormatError> {
    let mut pos = 0usize;
    validate_wire_item(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(FormatError::TrailingBytes);
    }
    let cib: ciborium::Value =
        ciborium::de::from_reader(bytes).map_err(|_| FormatError::MalformedCbor)?;
    from_ciborium_value(cib)
}

/// Verified integer-keyed CBOR map enforcing Format v1 §2 unknown-key rules:
/// unknown keys `< 100` are rejected; unknown keys `>= 100` are ignored.
#[derive(Clone, Debug, Default)]
pub struct IntMap {
    entries: Vec<(u64, CborValue)>,
}

impl IntMap {
    /// Extracts known unsigned integer keys from a [`CborValue::Map`], rejecting
    /// non-unsigned keys or unknown keys `< 100`, and ignoring unknown keys `>= 100`.
    pub fn from_cbor(value: CborValue, known_keys: &[u64]) -> Result<Self, FormatError> {
        let pairs = match value {
            CborValue::Map(pairs) => pairs,
            _ => return Err(FormatError::InvalidFieldValue),
        };

        let mut entries = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            let key_id = match k {
                CborValue::Unsigned(id) => id,
                _ => return Err(FormatError::InvalidFieldValue),
            };
            if known_keys.contains(&key_id) {
                entries.push((key_id, v));
            } else if key_id < OPTIONAL_KEY_MIN {
                return Err(FormatError::UnknownRequiredKey(key_id));
            }
            // Unknown keys >= 100 are ignored per Format v1 §2.
        }

        Ok(Self { entries })
    }

    /// Borrows the value for `key` if present.
    #[must_use]
    pub fn get(&self, key: u64) -> Option<&CborValue> {
        self.entries
            .iter()
            .find_map(|(k, v)| (*k == key).then_some(v))
    }

    /// Removes and returns the value for `key` if present.
    pub fn remove(&mut self, key: u64) -> Option<CborValue> {
        let idx = self.entries.iter().position(|(k, _)| *k == key)?;
        Some(self.entries.swap_remove(idx).1)
    }

    /// Removes a required field or returns [`FormatError::MissingField`].
    pub fn req_value(&mut self, key: u64) -> Result<CborValue, FormatError> {
        self.remove(key).ok_or(FormatError::MissingField(key))
    }

    /// Removes a required `u8` field.
    pub fn req_u8(&mut self, key: u64) -> Result<u8, FormatError> {
        self.req_value(key)?.as_u8()
    }

    /// Removes a required `u16` field.
    pub fn req_u16(&mut self, key: u64) -> Result<u16, FormatError> {
        self.req_value(key)?.as_u16()
    }

    /// Removes a required `u64` field.
    pub fn req_u64(&mut self, key: u64) -> Result<u64, FormatError> {
        self.req_value(key)?.as_u64()
    }

    /// Removes an optional `bool` field (returns `None` if absent).
    pub fn opt_bool(&mut self, key: u64) -> Result<Option<bool>, FormatError> {
        match self.remove(key) {
            Some(v) => v.as_bool().map(Some),
            None => Ok(None),
        }
    }

    /// Removes a required NFC text field.
    pub fn req_text(&mut self, key: u64) -> Result<String, FormatError> {
        self.req_value(key)?.into_text()
    }

    /// Removes an optional NFC text field (returns `None` if absent).
    pub fn opt_text(&mut self, key: u64) -> Result<Option<String>, FormatError> {
        match self.remove(key) {
            Some(v) => v.into_text().map(Some),
            None => Ok(None),
        }
    }

    /// Removes a required `Vec<u8>` byte string field.
    pub fn req_bytes(&mut self, key: u64) -> Result<Vec<u8>, FormatError> {
        self.req_value(key)?.into_bytes()
    }

    /// Removes a required fixed-length `[u8; N]` byte string field.
    pub fn req_bytes_fixed<const N: usize>(&mut self, key: u64) -> Result<[u8; N], FormatError> {
        self.req_value(key)?.as_bytes_fixed::<N>()
    }

    /// Removes an optional fixed-length `[u8; N]` byte string field (returns `None` if absent).
    pub fn opt_bytes_fixed<const N: usize>(
        &mut self,
        key: u64,
    ) -> Result<Option<[u8; N]>, FormatError> {
        match self.remove(key) {
            Some(v) => v.as_bytes_fixed::<N>().map(Some),
            None => Ok(None),
        }
    }

    /// Removes a required field whose value is either `bstrN` (`Some([u8; N])`) or `null` (`None`).
    pub fn req_nullable_bytes_fixed<const N: usize>(
        &mut self,
        key: u64,
    ) -> Result<Option<[u8; N]>, FormatError> {
        match self.req_value(key)? {
            CborValue::Null => Ok(None),
            other => other.as_bytes_fixed::<N>().map(Some),
        }
    }

    /// Removes a required field whose value is either `bstr` (`Some(Vec<u8>)`) or `null` (`None`).
    pub fn req_nullable_bytes(&mut self, key: u64) -> Result<Option<Vec<u8>>, FormatError> {
        match self.req_value(key)? {
            CborValue::Null => Ok(None),
            other => other.into_bytes().map(Some),
        }
    }

    /// Removes a required array field.
    pub fn req_array(&mut self, key: u64) -> Result<Vec<CborValue>, FormatError> {
        self.req_value(key)?.into_array()
    }
}
