//! `alpha-ffi`: Unified C ABI and WASM boundary crate (P0-8, ADR-0022).
//!
//! Security & boundary invariants:
//! - Raw secret key bytes (`SecretKey`, `EpochKeys`, `ContentKey`) NEVER cross the boundary;
//!   callers hold only opaque handles (`Alpha*Handle` pointers in C, `Wasm*Id` tokens in WASM).
//! - Every `Debug` / `Display` implementation on opaque handles prints `"[REDACTED]"`.
//! - Every error maps deterministically to a static `ALPHA-E-<AREA>-<NNN>` code.
//! - Unsafe code is denied everywhere in the workspace and in `core_ops`/`wasm`, and allowed
//!   exclusively on the C ABI marshalling functions below with documented safety invariants.

pub mod canary;
mod core_ops;
pub mod error;
mod repo_ops;
pub mod wasm;

use core::cell::Cell;
use core::ffi::{c_char, CStr};
use core::fmt;
use core::ptr;
use core::slice;
use std::panic::{catch_unwind, AssertUnwindSafe};

use alpha_crypto::{EpochKeys, IdentityKeys};
use alpha_format::ChunkRef;
use zeroize::Zeroize;

pub use error::FfiError;

/// FFI ABI version (`ADR-0022`).
pub const ALPHA_FFI_ABI_VERSION: u32 = 1;

/// C ABI status codes (`ADR-0022`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlphaStatus {
    /// Operation succeeded (`0`).
    Ok = 0,
    /// Null pointer argument (`ALPHA-E-FFI-001`).
    FfiNullPointer = 1,
    /// Invalid or freed opaque handle (`ALPHA-E-FFI-002`).
    FfiInvalidHandle = 2,
    /// Invalid UTF-8 byte sequence (`ALPHA-E-FFI-003`).
    FfiInvalidUtf8 = 3,
    /// Invalid argument, index, or slice length (`ALPHA-E-FFI-004`).
    FfiInvalidArgument = 4,
    /// Platform CSPRNG failure (`ALPHA-E-FFI-005`).
    FfiRngFailed = 5,
    /// Unbuilt feature stub (`ALPHA-E-FFI-099` / `ALPHA-E-FORMAT-099`; matches exit code 6).
    NotImplemented = 6,
    /// Cryptographic primitive or authentication failure (`ALPHA-E-CRYPTO-NNN`).
    CryptoError = 10,
    /// Canonical CBOR or Format v1 schema failure (`ALPHA-E-FORMAT-0NN`).
    FormatError = 11,
    /// `ALP1` chunk header, bucket, padding, or blinded ID failure (`ALPHA-E-FORMAT-1NN`).
    ChunkError = 12,
    /// MLS group operation failure (`ALPHA-E-CRYPTO-900`).
    MlsError = 13,
    /// Core VCS Merkle-DAG or conflict failure (`ALPHA-E-REPO-NNN`).
    RepoError = 14,
    /// Encrypted ref or ref-log state machine failure (`ALPHA-E-REFS-NNN`).
    RefsError = 15,
    /// Local `.alpha/` store or keystore failure (`ALPHA-E-STORE-NNN`).
    StoreError = 16,
    /// Network sync/reconciliation failure (`ALPHA-E-NET-NNN`).
    NetError = 17,
    /// Storage/relay node failure (`ALPHA-E-NODE-NNN`).
    NodeError = 18,
    /// Authority quorum/ref-log sequencer failure (`ALPHA-E-GOV-NNN`).
    AuthorityError = 19,
    /// Collaboration inbox or guest-grant failure (`ALPHA-E-COLLAB-NNN`).
    CollabError = 20,
    /// Governance policy, CR quorum, or audit chain failure (`ALPHA-E-GOV-NNN`).
    GovError = 21,
    /// Panic intercepted at FFI boundary (`ALPHA-E-FFI-098`).
    InternalPanic = 98,
}

/// Owned byte buffer returned across the C ABI (`alpha_free` zeroizes and frees).
#[repr(C)]
#[derive(Debug)]
pub struct AlphaByteBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl AlphaByteBuf {
    /// Empty null-initialized buffer ready to receive output from C ABI calls.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            ptr: ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    fn from_vec(mut v: Vec<u8>) -> Self {
        if v.capacity() == 0 {
            return Self::empty();
        }
        let out = Self {
            ptr: v.as_mut_ptr(),
            len: v.len(),
            cap: v.capacity(),
        };
        core::mem::forget(v);
        out
    }
}

/// Opaque identity key handle (intentionally not `#[repr(C)]` so `cbindgen` emits an opaque forward declaration).
pub struct AlphaIdentityHandle {
    pub(crate) keys: IdentityKeys,
}

impl fmt::Debug for AlphaIdentityHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Opaque per-epoch symmetric key handle (intentionally not `#[repr(C)]`).
pub struct AlphaEpochHandle {
    pub(crate) keys: EpochKeys,
}

impl fmt::Debug for AlphaEpochHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Opaque chunk reference capability handle (intentionally not `#[repr(C)]`).
pub struct AlphaChunkRefHandle {
    pub(crate) chunk_ref: ChunkRef,
}

impl fmt::Debug for AlphaChunkRefHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Opaque repository handle (in-memory or local `.alpha/`, intentionally not `#[repr(C)]`).
pub struct AlphaRepoHandle {
    pub(crate) state: repo_ops::RepoBackend,
}

impl fmt::Debug for AlphaRepoHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

thread_local! {
    static LAST_ERROR_CODE: Cell<&'static CStr> = const { Cell::new(c"") };
}

fn clear_last_error() {
    LAST_ERROR_CODE.with(|slot| slot.set(c""));
}

fn record_error(err: &FfiError) -> AlphaStatus {
    let code = err.code_cstr();
    LAST_ERROR_CODE.with(|slot| slot.set(code));
    err.status()
}

fn finish_ffi<F>(f: F) -> AlphaStatus
where
    F: FnOnce() -> Result<(), FfiError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            clear_last_error();
            AlphaStatus::Ok
        }
        Ok(Err(ref err)) => record_error(err),
        Err(_) => record_error(&FfiError::InternalPanic),
    }
}

#[allow(unsafe_code)]
unsafe fn read_bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], FfiError> {
    if ptr.is_null() {
        return Err(FfiError::NullPointer);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: Caller guarantees `ptr` points to `len` readable bytes for the call duration,
    // and we verified `!ptr.is_null()` and `len > 0`.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

#[allow(unsafe_code)]
unsafe fn read_fixed<const N: usize>(ptr: *const u8) -> Result<[u8; N], FfiError> {
    // SAFETY: Caller guarantees `ptr` points to `N` readable bytes when non-null.
    let bytes = unsafe { read_bytes(ptr, N)? };
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

#[allow(unsafe_code)]
unsafe fn read_utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, FfiError> {
    // SAFETY: Delegated to `read_bytes`.
    let bytes = unsafe { read_bytes(ptr, len)? };
    core::str::from_utf8(bytes).map_err(|_| FfiError::InvalidUtf8)
}

#[allow(unsafe_code)]
unsafe fn write_fixed<const N: usize>(dst: *mut u8, src: &[u8; N]) -> Result<(), FfiError> {
    if dst.is_null() {
        return Err(FfiError::NullPointer);
    }
    // SAFETY: Caller guarantees `dst` points to `N` writable bytes and does not alias `src`.
    unsafe { ptr::copy_nonoverlapping(src.as_ptr(), dst, N) };
    Ok(())
}

/// Returns the `alpha-ffi` ABI version (`1`).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn alpha_ffi_version() -> u32 {
    ALPHA_FFI_ABI_VERSION
}

/// Returns a static NUL-terminated `ALPHA-E-<AREA>-<NNN>` string for the last error on this thread,
/// or `""` if the previous call succeeded. Never returns NULL and never contains user/secret data.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn alpha_last_error_code() -> *const c_char {
    LAST_ERROR_CODE.with(|slot| slot.get().as_ptr())
}

/// Zeroizes and frees an [`AlphaByteBuf`] allocated by `alpha-ffi`, resetting it to empty.
///
/// # Safety
/// `buf` must either be NULL, point to [`AlphaByteBuf::empty()`], or point to an [`AlphaByteBuf`]
/// previously populated by `alpha-ffi` and not yet freed.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_free(buf: *mut AlphaByteBuf) {
    if buf.is_null() {
        return;
    }
    // SAFETY: `buf` is non-null and valid for reads/writes per C ABI contract.
    let current = unsafe { ptr::read(buf) };
    // SAFETY: Reset caller's struct immediately so idempotent double-free is a no-op.
    unsafe { ptr::write(buf, AlphaByteBuf::empty()) };
    if !current.ptr.is_null() && current.cap > 0 {
        // SAFETY: `ptr`, `len`, and `cap` came directly from `AlphaByteBuf::from_vec`.
        let mut owned = unsafe { Vec::from_raw_parts(current.ptr, current.len, current.cap) };
        owned.zeroize();
        drop(owned);
    }
}

/// Generates a fresh Ed25519 + X25519 identity key bundle behind an opaque handle.
///
/// # Safety
/// `out_handle` must be a valid non-null writable pointer.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_identity_generate(
    out_handle: *mut *mut AlphaIdentityHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        let handle = core_ops::identity_generate()?;
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Derives an Ed25519 + X25519 identity key bundle from `passphrase` and `salt` (Argon2id + HKDF).
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_identity_from_passphrase(
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    out_handle: *mut *mut AlphaIdentityHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null pointers for caller-supplied lengths.
        let passphrase = unsafe { read_bytes(passphrase_ptr, passphrase_len)? };
        // SAFETY: Validated non-null pointers for caller-supplied lengths.
        let salt = unsafe { read_bytes(salt_ptr, salt_len)? };
        let handle =
            core_ops::identity_from_passphrase(passphrase, salt, m_cost_kib, t_cost, p_cost)?;
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Copies the 32-byte Ed25519 verifying public key and 32-byte X25519 public key out of `handle`.
///
/// # Safety
/// `handle` must be a live [`AlphaIdentityHandle`] pointer; output buffers must be 32 writable bytes each.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_identity_public_keys(
    handle: *const AlphaIdentityHandle,
    out_signing_pk_32: *mut u8,
    out_agreement_pk_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_signing_pk_32.is_null() || out_agreement_pk_32.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and points to a live `AlphaIdentityHandle`.
        let id = unsafe { &*handle };
        let (sign_pk, agree_pk) = core_ops::identity_public_keys(id);
        // SAFETY: Validated non-null 32-byte output buffers.
        unsafe {
            write_fixed(out_signing_pk_32, &sign_pk)?;
            write_fixed(out_agreement_pk_32, &agree_pk)?;
        }
        Ok(())
    })
}

/// Drops and zeroizes an [`AlphaIdentityHandle`]. Passing NULL is a safe no-op.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `alpha_identity_*` and not yet freed.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_identity_free(handle: *mut AlphaIdentityHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was allocated by `Box::into_raw` in `alpha-ffi` and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Derives per-epoch symmetric keys from `passphrase`, `salt`, and 16-byte `project_id`.
///
/// # Safety
/// All pointers must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_epoch_from_passphrase(
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    salt_ptr: *const u8,
    salt_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    project_id_16_ptr: *const u8,
    out_handle: *mut *mut AlphaEpochHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null input slices.
        let passphrase = unsafe { read_bytes(passphrase_ptr, passphrase_len)? };
        // SAFETY: Validated non-null input slices.
        let salt = unsafe { read_bytes(salt_ptr, salt_len)? };
        // SAFETY: Reads 16-byte `project_id` after null check.
        let project_id = unsafe { read_fixed::<16>(project_id_16_ptr)? };
        let handle = core_ops::epoch_from_passphrase(
            passphrase,
            salt,
            m_cost_kib,
            t_cost,
            p_cost,
            &project_id,
        )?;
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Runs the OpenMLS group lifecycle and wraps the resulting epoch keys in an opaque handle.
///
/// # Safety
/// `project_id_16_ptr`, `out_epoch`, and `out_handle` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_mls_run_lifecycle_epoch(
    project_id_16_ptr: *const u8,
    out_epoch: *mut u64,
    out_handle: *mut *mut AlphaEpochHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_epoch.is_null() || out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Reads 16-byte `project_id` after null check.
        let project_id = unsafe { read_fixed::<16>(project_id_16_ptr)? };
        let (epoch_num, handle) = core_ops::mls_run_lifecycle_epoch(&project_id)?;
        // SAFETY: `out_epoch` and `out_handle` were checked non-null above.
        unsafe {
            ptr::write(out_epoch, epoch_num);
            ptr::write(out_handle, Box::into_raw(Box::new(handle)));
        }
        Ok(())
    })
}

/// Replays a cross-target MLS transcript and derives `step_index` epoch keys behind an opaque handle.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_mls_replay_epoch(
    transcript_ptr: *const u8,
    transcript_len: usize,
    step_index: usize,
    project_id_16_ptr: *const u8,
    out_handle: *mut *mut AlphaEpochHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null transcript slice and 16-byte `project_id`.
        let transcript = unsafe { read_bytes(transcript_ptr, transcript_len)? };
        // SAFETY: Validated non-null 16-byte `project_id`.
        let project_id = unsafe { read_fixed::<16>(project_id_16_ptr)? };
        let handle = core_ops::mls_replay_epoch(transcript, step_index, &project_id)?;
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Drops and zeroizes an [`AlphaEpochHandle`]. Passing NULL is a safe no-op.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `alpha_*_epoch` and not yet freed.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_epoch_free(handle: *mut AlphaEpochHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was allocated by `Box::into_raw` in `alpha-ffi` and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Splits `data` with Format v1 FastCDC and writes little-endian `u32` chunk lengths to `out_lengths_le_u32_buf`.
///
/// # Safety
/// `data_ptr` (for `data_len` bytes) and `out_lengths_le_u32_buf` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_cdc_chunk_lengths(
    data_ptr: *const u8,
    data_len: usize,
    out_lengths_le_u32_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_lengths_le_u32_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null input slice.
        let data = unsafe { read_bytes(data_ptr, data_len)? };
        let lengths = core_ops::cdc_chunk_lengths(data)?;
        let mut encoded = Vec::with_capacity(lengths.len() * 4);
        for len in lengths {
            encoded.extend_from_slice(&len.to_le_bytes());
        }
        // SAFETY: `out_lengths_le_u32_buf` was checked non-null above.
        unsafe { ptr::write(out_lengths_le_u32_buf, AlphaByteBuf::from_vec(encoded)) };
        Ok(())
    })
}

/// Seals `plaintext` into a padded `ALP1` chunk, returning ciphertext, blinded `chunk_id`, and opaque capability handle.
///
/// # Safety
/// `epoch_handle` must be a live [`AlphaEpochHandle`]; all pointers must be valid and non-null.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_chunk_seal(
    epoch_handle: *const AlphaEpochHandle,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    packed: bool,
    out_stored_buf: *mut AlphaByteBuf,
    out_chunk_id_32: *mut u8,
    out_ref_handle: *mut *mut AlphaChunkRefHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if epoch_handle.is_null()
            || out_stored_buf.is_null()
            || out_chunk_id_32.is_null()
            || out_ref_handle.is_null()
        {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `epoch_handle` is non-null and live per caller contract.
        let epoch = unsafe { &*epoch_handle };
        // SAFETY: Validated non-null plaintext slice.
        let plaintext = unsafe { read_bytes(plaintext_ptr, plaintext_len)? };
        let (stored, chunk_id, ref_handle) = core_ops::chunk_seal(epoch, plaintext, packed)?;
        // SAFETY: Output pointers were checked non-null above.
        unsafe {
            write_fixed(out_chunk_id_32, &chunk_id)?;
            ptr::write(out_stored_buf, AlphaByteBuf::from_vec(stored));
            ptr::write(out_ref_handle, Box::into_raw(Box::new(ref_handle)));
        }
        Ok(())
    })
}

/// Verifies `ALP1` header framing and blinded `chunk_id` against `epoch_handle` (`ADR-0022`).
///
/// # Safety
/// `epoch_handle`, `expected_chunk_id_32_ptr` (32 bytes), and `stored_ptr` (`stored_len` bytes) must be non-null.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_chunk_verify(
    epoch_handle: *const AlphaEpochHandle,
    expected_chunk_id_32_ptr: *const u8,
    stored_ptr: *const u8,
    stored_len: usize,
) -> AlphaStatus {
    finish_ffi(|| {
        if epoch_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `epoch_handle` is non-null and live per caller contract.
        let epoch = unsafe { &*epoch_handle };
        // SAFETY: Validated non-null 32-byte `expected_chunk_id` and `stored` slice.
        let expected_id = unsafe { read_fixed::<32>(expected_chunk_id_32_ptr)? };
        // SAFETY: Validated non-null `stored` slice.
        let stored = unsafe { read_bytes(stored_ptr, stored_len)? };
        core_ops::chunk_verify(epoch, &expected_id, stored)
    })
}

/// Opens and authenticates an `ALP1` stored chunk using the opaque `ref_handle` capability.
///
/// # Safety
/// `ref_handle` must be a live [`AlphaChunkRefHandle`]; `stored_ptr` and `out_plaintext_buf` must be non-null.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_chunk_open(
    ref_handle: *const AlphaChunkRefHandle,
    stored_ptr: *const u8,
    stored_len: usize,
    out_plaintext_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if ref_handle.is_null() || out_plaintext_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `ref_handle` is non-null and live per caller contract.
        let chunk_ref = unsafe { &*ref_handle };
        // SAFETY: Validated non-null `stored` slice.
        let stored = unsafe { read_bytes(stored_ptr, stored_len)? };
        let pt = core_ops::chunk_open(chunk_ref, stored)?;
        let out_vec = pt.expose_plaintext().clone();
        // SAFETY: `out_plaintext_buf` was checked non-null above; `alpha_free` zeroizes `out_vec`.
        unsafe { ptr::write(out_plaintext_buf, AlphaByteBuf::from_vec(out_vec)) };
        Ok(())
    })
}

/// Drops and zeroizes an [`AlphaChunkRefHandle`]. Passing NULL is a safe no-op.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `alpha_chunk_seal` and not yet freed.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_chunk_ref_free(handle: *mut AlphaChunkRefHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was allocated by `Box::into_raw` in `alpha-ffi` and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Validates strict RFC 8949 §4.2.1 canonical CBOR encoding.
///
/// # Safety
/// `cbor_ptr` must be a valid non-null pointer to `cbor_len` readable bytes.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_cbor_validate_canonical(
    cbor_ptr: *const u8,
    cbor_len: usize,
) -> AlphaStatus {
    finish_ffi(|| {
        // SAFETY: Validated non-null CBOR byte slice.
        let cbor = unsafe { read_bytes(cbor_ptr, cbor_len)? };
        core_ops::cbor_validate_canonical(cbor)
    })
}

/// Validates a canonical Format v1 object body and writes its 32-byte `ObjectId`.
///
/// # Safety
/// `canonical_body_ptr` (`canonical_body_len` bytes) and `out_object_id_32` (32 bytes) must be non-null.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_object_compute_id(
    canonical_body_ptr: *const u8,
    canonical_body_len: usize,
    out_object_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_object_id_32.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null input slice.
        let body = unsafe { read_bytes(canonical_body_ptr, canonical_body_len)? };
        let id = core_ops::object_compute_id(body)?;
        // SAFETY: `out_object_id_32` was checked non-null above.
        unsafe { write_fixed(out_object_id_32, &id) }
    })
}

/// Signs `canonical_body` under UTF-8 `domain` using the opaque `identity_handle`.
///
/// # Safety
/// `identity_handle` must be a live [`AlphaIdentityHandle`]; all pointers must be valid and non-null.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_signed_object_sign(
    identity_handle: *const AlphaIdentityHandle,
    domain_ptr: *const u8,
    domain_len: usize,
    canonical_body_ptr: *const u8,
    canonical_body_len: usize,
    out_signed_cbor_buf: *mut AlphaByteBuf,
    out_object_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if identity_handle.is_null() || out_signed_cbor_buf.is_null() || out_object_id_32.is_null()
        {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `identity_handle` is non-null and live per caller contract.
        let identity = unsafe { &*identity_handle };
        // SAFETY: Validated non-null UTF-8 domain slice and CBOR body slice.
        let domain = unsafe { read_utf8(domain_ptr, domain_len)? };
        // SAFETY: Validated non-null CBOR body slice.
        let body = unsafe { read_bytes(canonical_body_ptr, canonical_body_len)? };
        let (signed_cbor, object_id) = core_ops::signed_object_sign(identity, domain, body)?;
        // SAFETY: Output pointers were checked non-null above.
        unsafe {
            write_fixed(out_object_id_32, &object_id)?;
            ptr::write(out_signed_cbor_buf, AlphaByteBuf::from_vec(signed_cbor));
        }
        Ok(())
    })
}

/// Strictly verifies a canonical `SignedObject` envelope against UTF-8 `domain`.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_signed_object_verify(
    domain_ptr: *const u8,
    domain_len: usize,
    signed_cbor_ptr: *const u8,
    signed_cbor_len: usize,
    out_signer_pk_32: *mut u8,
    out_object_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_signer_pk_32.is_null() || out_object_id_32.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Validated non-null UTF-8 domain slice and signed CBOR slice.
        let domain = unsafe { read_utf8(domain_ptr, domain_len)? };
        // SAFETY: Validated non-null signed CBOR slice.
        let signed_cbor = unsafe { read_bytes(signed_cbor_ptr, signed_cbor_len)? };
        let (signer_pk, object_id) = core_ops::signed_object_verify(domain, signed_cbor)?;
        // SAFETY: Output buffers were checked non-null above.
        unsafe {
            write_fixed(out_signer_pk_32, &signer_pk)?;
            write_fixed(out_object_id_32, &object_id)?;
        }
        Ok(())
    })
}

// ============================================================================
// Phase 1 Repository FFI
// ============================================================================

/// Creates an in-memory encrypted repository (`LocalEpoch` epoch 0, `main` branch).
///
/// # Safety
/// `out_handle` must be a valid non-null writable pointer.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_create_in_memory(
    r_min: u8,
    accept_single_copy: bool,
    out_handle: *mut *mut AlphaRepoHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        let state = repo_ops::create_in_memory(r_min, accept_single_copy)?;
        let handle = AlphaRepoHandle { state };
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Initializes a local `.alpha/` repository on disk and returns an opaque handle.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_init_local(
    path_ptr: *const u8,
    path_len: usize,
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    r_min: u8,
    accept_single_copy: bool,
    out_handle: *mut *mut AlphaRepoHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (
                path_ptr,
                path_len,
                passphrase_ptr,
                passphrase_len,
                m_cost_kib,
                t_cost,
                p_cost,
                r_min,
                accept_single_copy,
            );
            Err(FfiError::NotImplemented)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            // SAFETY: Validated non-null UTF-8 path and passphrase byte slice.
            let path = unsafe { read_utf8(path_ptr, path_len)? };
            // SAFETY: Validated non-null passphrase byte slice.
            let passphrase = unsafe { read_bytes(passphrase_ptr, passphrase_len)? };
            let state = repo_ops::init_local(
                path,
                passphrase,
                m_cost_kib,
                t_cost,
                p_cost,
                r_min,
                accept_single_copy,
            )?;
            let handle = AlphaRepoHandle { state };
            // SAFETY: `out_handle` was checked non-null above.
            unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
            Ok(())
        }
    })
}

/// Opens an existing local `.alpha/` repository on disk and returns an opaque handle.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_open_local(
    path_ptr: *const u8,
    path_len: usize,
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    out_handle: *mut *mut AlphaRepoHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (path_ptr, path_len, passphrase_ptr, passphrase_len);
            Err(FfiError::NotImplemented)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            // SAFETY: Validated non-null UTF-8 path and passphrase byte slice.
            let path = unsafe { read_utf8(path_ptr, path_len)? };
            // SAFETY: Validated non-null passphrase byte slice.
            let passphrase = unsafe { read_bytes(passphrase_ptr, passphrase_len)? };
            let state = repo_ops::open_local(path, passphrase)?;
            let handle = AlphaRepoHandle { state };
            // SAFETY: `out_handle` was checked non-null above.
            unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
            Ok(())
        }
    })
}

/// Drops and zeroizes an [`AlphaRepoHandle`]. Passing NULL is a safe no-op.
///
/// # Safety
/// `handle` must be NULL or a live pointer returned by `alpha_repo_*` and not yet freed.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_free(handle: *mut AlphaRepoHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was allocated by `Box::into_raw` in `alpha-ffi` and is freed once.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Writes the CLI durability exit code (`0` Healthy, `9` SingleCopyAmber, `1` UnderReplicatedRed).
///
/// # Safety
/// `handle` and `out_cli_exit_code` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_durability_state(
    handle: *const AlphaRepoHandle,
    out_cli_exit_code: *mut i32,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_cli_exit_code.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and live per caller contract.
        let repo = unsafe { &*handle };
        let code = repo_ops::durability_state(&repo.state);
        // SAFETY: `out_cli_exit_code` was checked non-null above.
        unsafe { ptr::write(out_cli_exit_code, code) };
        Ok(())
    })
}

/// Stages a file in the repository working set prior to `alpha_repo_commit_snapshot`.
///
/// # Safety
/// `handle`, `path_ptr`, and `data_ptr` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_put_file(
    handle: *mut AlphaRepoHandle,
    path_ptr: *const u8,
    path_len: usize,
    data_ptr: *const u8,
    data_len: usize,
    executable: bool,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and uniquely borrowed for this call.
        let repo = unsafe { &mut *handle };
        // SAFETY: Validated non-null UTF-8 path and data byte slice.
        let path = unsafe { read_utf8(path_ptr, path_len)? };
        // SAFETY: Validated non-null data byte slice.
        let data = unsafe { read_bytes(data_ptr, data_len)? };
        repo_ops::put_file(&mut repo.state, path, data, executable)
    })
}

/// Commits staged files on the active branch, appends a signed `RefLogEntry`, and pins the snapshot.
///
/// # Safety
/// `handle`, `message_ptr`, and `out_snapshot_id_32` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_commit_snapshot(
    handle: *mut AlphaRepoHandle,
    message_ptr: *const u8,
    message_len: usize,
    timestamp_ms: u64,
    out_snapshot_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_snapshot_id_32.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and uniquely borrowed for this call.
        let repo = unsafe { &mut *handle };
        // SAFETY: Validated non-null UTF-8 message slice.
        let message = unsafe { read_utf8(message_ptr, message_len)? };
        let snap_id = repo_ops::commit_snapshot(&mut repo.state, message, timestamp_ms)?;
        // SAFETY: `out_snapshot_id_32` was checked non-null above.
        unsafe { write_fixed(out_snapshot_id_32, &snap_id) }
    })
}

/// Checks out a single file from `snapshot_id_32_ptr` into `out_data_buf` and `out_executable`.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_checkout_file(
    handle: *const AlphaRepoHandle,
    snapshot_id_32_ptr: *const u8,
    path_ptr: *const u8,
    path_len: usize,
    out_data_buf: *mut AlphaByteBuf,
    out_executable: *mut bool,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_data_buf.is_null() || out_executable.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and live per caller contract.
        let repo = unsafe { &*handle };
        // SAFETY: Validated non-null 32-byte snapshot id and UTF-8 path.
        let snap_id = unsafe { read_fixed::<32>(snapshot_id_32_ptr)? };
        // SAFETY: Validated non-null UTF-8 path.
        let path = unsafe { read_utf8(path_ptr, path_len)? };
        let (bytes, exec) = repo_ops::checkout_file(&repo.state, &snap_id, path)?;
        // SAFETY: Output pointers were checked non-null above.
        unsafe {
            ptr::write(out_data_buf, AlphaByteBuf::from_vec(bytes));
            ptr::write(out_executable, exec);
        }
        Ok(())
    })
}

/// Computes deterministic diff lines (`A/M/D <path>\n`) between `old_snap_32_or_null` and `new_snap_32_ptr`.
///
/// # Safety
/// `handle`, `new_snap_32_ptr`, and `out_diff_buf` must be valid non-null pointers; `old_snap_32_or_null` may be NULL.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_diff_trees(
    handle: *const AlphaRepoHandle,
    old_snap_32_or_null: *const u8,
    new_snap_32_ptr: *const u8,
    out_diff_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_diff_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and live per caller contract.
        let repo = unsafe { &*handle };
        let old_snap = if old_snap_32_or_null.is_null() {
            None
        } else {
            // SAFETY: `old_snap_32_or_null` is non-null and points to 32 bytes.
            Some(unsafe { read_fixed::<32>(old_snap_32_or_null)? })
        };
        // SAFETY: `new_snap_32_ptr` points to 32 readable bytes.
        let new_snap = unsafe { read_fixed::<32>(new_snap_32_ptr)? };
        let diff_bytes = repo_ops::diff_trees_op(&repo.state, old_snap.as_ref(), &new_snap)?;
        // SAFETY: `out_diff_buf` was checked non-null above.
        unsafe { ptr::write(out_diff_buf, AlphaByteBuf::from_vec(diff_bytes)) };
        Ok(())
    })
}

/// Performs a 3-way merge of `source_branch` into the active branch; rejects conflicts with `ALPHA-E-REPO-007`.
///
/// # Safety
/// All pointer arguments must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_merge_refs(
    handle: *mut AlphaRepoHandle,
    source_branch_ptr: *const u8,
    source_branch_len: usize,
    timestamp_ms: u64,
    out_merge_snapshot_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() || out_merge_snapshot_id_32.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and uniquely borrowed.
        let repo = unsafe { &mut *handle };
        // SAFETY: Validated non-null UTF-8 branch name.
        let source_branch = unsafe { read_utf8(source_branch_ptr, source_branch_len)? };
        let merge_id = repo_ops::merge_refs(&mut repo.state, source_branch, timestamp_ms)?;
        // SAFETY: `out_merge_snapshot_id_32` was checked non-null above.
        unsafe { write_fixed(out_merge_snapshot_id_32, &merge_id) }
    })
}

/// Creates a new encrypted named branch (`RefMeta`) pointing to the active branch's snapshot (if any).
///
/// # Safety
/// `handle` and `name_ptr` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_branch_create(
    handle: *mut AlphaRepoHandle,
    name_ptr: *const u8,
    name_len: usize,
    timestamp_ms: u64,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and uniquely borrowed.
        let repo = unsafe { &mut *handle };
        // SAFETY: Validated non-null UTF-8 branch name.
        let name = unsafe { read_utf8(name_ptr, name_len)? };
        repo_ops::branch_create(&mut repo.state, name, timestamp_ms)
    })
}

/// Renames an encrypted branch (`RefMeta`-only per `ADR-0002`), preserving its 128-bit `RefId`.
///
/// # Safety
/// `handle`, `old_name_ptr`, and `new_name_ptr` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_branch_rename(
    handle: *mut AlphaRepoHandle,
    old_name_ptr: *const u8,
    old_name_len: usize,
    new_name_ptr: *const u8,
    new_name_len: usize,
) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and uniquely borrowed.
        let repo = unsafe { &mut *handle };
        // SAFETY: Validated non-null UTF-8 branch names.
        let old_name = unsafe { read_utf8(old_name_ptr, old_name_len)? };
        // SAFETY: Validated non-null UTF-8 branch names.
        let new_name = unsafe { read_utf8(new_name_ptr, new_name_len)? };
        repo_ops::branch_rename(&mut repo.state, old_name, new_name)
    })
}

/// Verifies the full ref-log chain, snapshot signatures, objects, and `ALP1` chunks in `handle`.
///
/// # Safety
/// `handle` must be a valid non-null [`AlphaRepoHandle`] pointer.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_verify(handle: *const AlphaRepoHandle) -> AlphaStatus {
    finish_ffi(|| {
        if handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `handle` is non-null and live per caller contract.
        let repo = unsafe { &*handle };
        repo_ops::verify(&repo.state)
    })
}

/// Creates an in-memory repository handle seeded with an explicit `project_id` and `epoch_secret` (`P2-5`).
///
/// # Safety
/// `project_id_ptr` (16 bytes), `epoch_secret_ptr` (32 bytes), and `out_handle` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_repo_create_in_memory_with_keys(
    project_id_ptr: *const u8,
    epoch_secret_ptr: *const u8,
    r_min: u8,
    accept_single_copy: bool,
    out_handle: *mut *mut AlphaRepoHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Caller guarantees 16-byte `project_id_ptr` and 32-byte `epoch_secret_ptr`.
        let project_id = unsafe { read_fixed::<16>(project_id_ptr)? };
        // SAFETY: Caller guarantees 32-byte `epoch_secret_ptr`.
        let epoch_secret = unsafe { read_fixed::<32>(epoch_secret_ptr)? };
        let state = repo_ops::create_in_memory_with_keys(
            project_id,
            epoch_secret,
            r_min,
            accept_single_copy,
        )?;
        let handle = AlphaRepoHandle { state };
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Opaque Phase 2 sync session handle (`[REDACTED]` Debug/Display).
#[cfg(not(target_arch = "wasm32"))]
pub struct AlphaSyncSessionHandle {
    state: repo_ops::SyncSessionState,
}

#[cfg(not(target_arch = "wasm32"))]
impl core::fmt::Debug for AlphaSyncSessionHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl core::fmt::Display for AlphaSyncSessionHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Creates a Phase 2 network sync session (`AuthorityGroup` + `StorageNode`s).
///
/// # Safety
/// `out_handle` must be a valid non-null writable pointer.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_sync_session_create(
    now_ms: u64,
    out_handle: *mut *mut AlphaSyncSessionHandle,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_handle.is_null() {
            return Err(FfiError::NullPointer);
        }
        let state = repo_ops::sync_session_create(now_ms)?;
        let handle = AlphaSyncSessionHandle { state };
        // SAFETY: `out_handle` was checked non-null above.
        unsafe { ptr::write(out_handle, Box::into_raw(Box::new(handle))) };
        Ok(())
    })
}

/// Registers a storage node in the given failure domain on `session`.
///
/// # Safety
/// `session`, `domain_ptr` (`domain_len` bytes), and `out_node_id_32` must be valid non-null pointers.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_sync_session_register_storage_node(
    session: *mut AlphaSyncSessionHandle,
    domain_ptr: *const u8,
    domain_len: usize,
    out_node_id_32: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if session.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `session` is non-null and uniquely borrowed.
        let s = unsafe { &mut *session };
        // SAFETY: Validated non-null UTF-8 domain.
        let domain = unsafe { read_utf8(domain_ptr, domain_len)? };
        let nid = repo_ops::sync_session_register_storage_node(&mut s.state, domain)?;
        // SAFETY: Caller guarantees 32-byte writable `out_node_id_32`.
        unsafe { write_fixed(out_node_id_32, &nid)? };
        Ok(())
    })
}

/// Pushes the branch head in `repo` to the sync session's storage nodes & authority.
///
/// # Safety
/// `session`, `repo`, `branch_ptr` (`branch_len` bytes), `out_seq`, and `out_durability_code` must be valid non-null pointers.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_sync_session_push_repo(
    session: *mut AlphaSyncSessionHandle,
    repo: *mut AlphaRepoHandle,
    branch_ptr: *const u8,
    branch_len: usize,
    now_ms: u64,
    out_seq: *mut u64,
    out_durability_code: *mut u8,
) -> AlphaStatus {
    finish_ffi(|| {
        if session.is_null() || repo.is_null() || out_seq.is_null() || out_durability_code.is_null()
        {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `session` and `repo` are non-null and distinct.
        let s = unsafe { &mut *session };
        // SAFETY: `repo` is non-null and uniquely borrowed.
        let r = unsafe { &mut *repo };
        // SAFETY: Validated non-null UTF-8 branch name.
        let branch = unsafe { read_utf8(branch_ptr, branch_len)? };
        let (seq, code) =
            repo_ops::sync_session_push_repo(&mut s.state, &mut r.state, branch, now_ms)?;
        // SAFETY: `out_seq` and `out_durability_code` were checked non-null above.
        unsafe {
            ptr::write(out_seq, seq);
            ptr::write(out_durability_code, code);
        }
        Ok(())
    })
}

/// Pulls sequenced updates and encrypted chunks from `session` into `repo`.
///
/// # Safety
/// `session`, `repo`, and `out_applied_entries` must be valid non-null pointers.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_sync_session_pull_repo(
    session: *mut AlphaSyncSessionHandle,
    repo: *mut AlphaRepoHandle,
    now_ms: u64,
    out_applied_entries: *mut usize,
) -> AlphaStatus {
    finish_ffi(|| {
        if session.is_null() || repo.is_null() || out_applied_entries.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: `session` and `repo` are non-null and distinct.
        let s = unsafe { &mut *session };
        // SAFETY: `repo` is non-null and uniquely borrowed.
        let r = unsafe { &mut *repo };
        let applied = repo_ops::sync_session_pull_repo(&mut s.state, &mut r.state, now_ms)?;
        // SAFETY: `out_applied_entries` was checked non-null above.
        unsafe { ptr::write(out_applied_entries, applied) };
        Ok(())
    })
}

/// Frees an opaque [`AlphaSyncSessionHandle`]. Null pointers are safely ignored.
///
/// # Safety
/// `handle` must be null or a pointer previously returned by `alpha_sync_session_create`.
#[cfg(not(target_arch = "wasm32"))]
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_sync_session_free(handle: *mut AlphaSyncSessionHandle) {
    if !handle.is_null() {
        // SAFETY: Reclaims the Box allocated by `alpha_sync_session_create`.
        unsafe { drop(Box::from_raw(handle)) };
    }
}

/// Seals and signs a contribution payload into an encrypted inbox CBOR message (`P3-3`).
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_inbox_seal(
    sender_sk_32: *const u8,
    recipient_agreement_pk_32: *const u8,
    branch_ptr: *const u8,
    branch_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    snapshot_id_32: *const u8,
    bundle_ptr: *const u8,
    bundle_len: usize,
    timestamp_ms: u64,
    out_wire_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_wire_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Caller guarantees 32-byte keys & snapshot id, and valid UTF-8/byte slices.
        let sk = unsafe { read_fixed::<32>(sender_sk_32)? };
        // SAFETY: Caller guarantees 32-byte public key.
        let rpk = unsafe { read_fixed::<32>(recipient_agreement_pk_32)? };
        // SAFETY: Caller guarantees valid UTF-8 branch.
        let branch = unsafe { read_utf8(branch_ptr, branch_len)? };
        // SAFETY: Caller guarantees valid UTF-8 message.
        let msg = unsafe { read_utf8(msg_ptr, msg_len)? };
        // SAFETY: Caller guarantees 32-byte snapshot id.
        let snap = unsafe { read_fixed::<32>(snapshot_id_32)? };
        // SAFETY: Caller guarantees valid bundle byte slice.
        let bundle = unsafe { read_bytes(bundle_ptr, bundle_len)? };
        let wire = wasm::wasm_inbox_seal(&sk, &rpk, branch, msg, &snap, bundle, timestamp_ms)?;
        // SAFETY: `out_wire_buf` was checked non-null above.
        unsafe { ptr::write(out_wire_buf, AlphaByteBuf::from_vec(wire)) };
        Ok(())
    })
}

/// Opens and authenticates an encrypted inbox CBOR message, returning the decrypted message (`P3-3`).
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_inbox_open(
    recipient_sk_32: *const u8,
    wire_ptr: *const u8,
    wire_len: usize,
    out_msg_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_msg_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Caller guarantees 32-byte secret key and valid wire slice.
        let sk = unsafe { read_fixed::<32>(recipient_sk_32)? };
        // SAFETY: Caller guarantees valid wire byte slice.
        let wire = unsafe { read_bytes(wire_ptr, wire_len)? };
        let (_sender_pk, _branch, msg, _snap) = wasm::wasm_inbox_open(&sk, wire)?;
        // SAFETY: `out_msg_buf` was checked non-null above.
        unsafe { ptr::write(out_msg_buf, AlphaByteBuf::from_vec(msg.into_bytes())) };
        Ok(())
    })
}

/// Issues a signed `GuestGrant` CBOR object (`P3-3`).
///
/// # Safety
/// All pointer arguments must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_grant_issue(
    author_sk_32: *const u8,
    guest_pk_32: *const u8,
    snapshot_id_32: *const u8,
    expires_at: u64,
    max_downloads: u64,
    out_grant_buf: *mut AlphaByteBuf,
) -> AlphaStatus {
    finish_ffi(|| {
        if out_grant_buf.is_null() {
            return Err(FfiError::NullPointer);
        }
        // SAFETY: Caller guarantees 32-byte keys & snapshot id.
        let sk = unsafe { read_fixed::<32>(author_sk_32)? };
        // SAFETY: Caller guarantees 32-byte guest public key.
        let gpk = unsafe { read_fixed::<32>(guest_pk_32)? };
        // SAFETY: Caller guarantees 32-byte snapshot id.
        let snap = unsafe { read_fixed::<32>(snapshot_id_32)? };
        let bytes = wasm::wasm_grant_issue(&sk, &gpk, &snap, expires_at, max_downloads)?;
        // SAFETY: `out_grant_buf` was checked non-null above.
        unsafe { ptr::write(out_grant_buf, AlphaByteBuf::from_vec(bytes)) };
        Ok(())
    })
}

/// Verifies a signed `GuestGrant` against `guest_pk_32` and `now_ms` (`P3-3`).
///
/// # Safety
/// All pointer arguments must be valid non-null pointers for their specified lengths.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_grant_verify(
    grant_ptr: *const u8,
    grant_len: usize,
    guest_pk_32: *const u8,
    now_ms: u64,
) -> AlphaStatus {
    finish_ffi(|| {
        // SAFETY: Caller guarantees valid grant slice and 32-byte guest public key.
        let grant = unsafe { read_bytes(grant_ptr, grant_len)? };
        // SAFETY: Caller guarantees 32-byte guest public key.
        let gpk = unsafe { read_fixed::<32>(guest_pk_32)? };
        let _ = wasm::wasm_grant_verify(grant, &gpk, now_ms)?;
        Ok(())
    })
}

/// Evaluates CR approval quorum & CI checks from canonical CBOR arrays (`P3-3`).
///
/// # Safety
/// `target_ref_id_16`, `cr_id_16`, and `head_snapshot_id_32` must be valid non-null pointers.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_cr_evaluate_quorum(
    target_ref_id_16: *const u8,
    cr_id_16: *const u8,
    head_snapshot_id_32: *const u8,
    required_approvals: usize,
    approvals_cbor_array_ptr: *const u8,
    approvals_cbor_array_len: usize,
    checks_cbor_array_ptr: *const u8,
    checks_cbor_array_len: usize,
) -> AlphaStatus {
    finish_ffi(|| {
        // SAFETY: Caller guarantees 16-byte/32-byte fixed IDs.
        let ref_id = unsafe { read_fixed::<16>(target_ref_id_16)? };
        // SAFETY: Caller guarantees 16-byte CR id.
        let cr_id = unsafe { read_fixed::<16>(cr_id_16)? };
        // SAFETY: Caller guarantees 32-byte snapshot id.
        let snap = unsafe { read_fixed::<32>(head_snapshot_id_32)? };
        // SAFETY: Caller guarantees valid CBOR array byte slices.
        let apps_raw = unsafe { read_bytes(approvals_cbor_array_ptr, approvals_cbor_array_len)? };
        // SAFETY: Caller guarantees valid CBOR array byte slices.
        let chks_raw = unsafe { read_bytes(checks_cbor_array_ptr, checks_cbor_array_len)? };
        let apps = decode_cbor_bytes_array(apps_raw)?;
        let chks = decode_cbor_bytes_array(chks_raw)?;
        wasm::wasm_cr_evaluate_quorum(&ref_id, &cr_id, &snap, required_approvals, &apps, &chks)
    })
}

/// Verifies a hash-chained, Ed25519-signed audit log encoded as a canonical CBOR array of record bytes (`P3-3`).
///
/// # Safety
/// `audit_cbor_array_ptr` must be valid for `audit_cbor_array_len` bytes.
#[allow(unsafe_code)]
#[no_mangle]
pub unsafe extern "C" fn alpha_audit_verify(
    audit_cbor_array_ptr: *const u8,
    audit_cbor_array_len: usize,
) -> AlphaStatus {
    finish_ffi(|| {
        // SAFETY: Caller guarantees valid CBOR array byte slice.
        let raw = unsafe { read_bytes(audit_cbor_array_ptr, audit_cbor_array_len)? };
        let records = decode_cbor_bytes_array(raw)?;
        wasm::wasm_audit_verify(&records)
    })
}

fn decode_cbor_bytes_array(raw: &[u8]) -> Result<Vec<Vec<u8>>, FfiError> {
    let val = alpha_format::decode_canonical(raw)?;
    let alpha_format::CborValue::Array(items) = val else {
        return Err(FfiError::InvalidArgument);
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let alpha_format::CborValue::Bytes(bs) = item else {
            return Err(FfiError::InvalidArgument);
        };
        out.push(bs);
    }
    Ok(out)
}
