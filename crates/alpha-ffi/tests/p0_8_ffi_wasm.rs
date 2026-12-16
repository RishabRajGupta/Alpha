//! P0-8 integration tests: Unified C ABI (`cbindgen`) & `wasm32-unknown-unknown` boundary.
//!
//! Verifies:
//! 1. Generated C header (`include/alpha_ffi.h`) matches `cbindgen`, compiles as strict C11,
//!    and exposes only opaque handle forward declarations (`Alpha*Handle`) with zero secret fields.
//! 2. No raw secret key material crosses C ABI or WASM boundaries (`[REDACTED]` Debug, opaque handles).
//! 3. All error families (`CryptoError`, `FormatError`, `ChunkError`, `SpikeError`, `FfiError`)
//!    map cleanly to `ALPHA-E-*` codes across C ABI and WASM.
//! 4. Canonical CBOR, FastCDC + `ALP1` chunking/verification, MLS epoch replay, and `SignedObject`
//!    signing/verification behave identically across native C ABI and `wasm32-unknown-unknown`.

#![allow(
    unsafe_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::undocumented_unsafe_blocks
)]

use core::ffi::CStr;
use core::ptr;
use core::slice;

use alpha_crypto::{domains, CryptoError};
use alpha_ffi::wasm::{
    wasm_cbor_validate_canonical, wasm_cdc_chunk_lengths, wasm_chunk_open, wasm_chunk_ref_free,
    wasm_chunk_seal, wasm_chunk_verify, wasm_epoch_from_passphrase, wasm_ffi_version,
    wasm_identity_free, wasm_identity_from_passphrase, wasm_identity_generate,
    wasm_identity_public_keys, wasm_mls_replay_epoch, wasm_mls_run_lifecycle_epoch,
    wasm_object_compute_id, wasm_signed_object_sign, wasm_signed_object_verify,
};
use alpha_ffi::{
    alpha_cbor_validate_canonical, alpha_cdc_chunk_lengths, alpha_chunk_open, alpha_chunk_ref_free,
    alpha_chunk_seal, alpha_chunk_verify, alpha_epoch_free, alpha_epoch_from_passphrase,
    alpha_ffi_version, alpha_free, alpha_identity_free, alpha_identity_from_passphrase,
    alpha_identity_generate, alpha_identity_public_keys, alpha_last_error_code,
    alpha_mls_replay_epoch, alpha_mls_run_lifecycle_epoch, alpha_object_compute_id,
    alpha_signed_object_sign, alpha_signed_object_verify, AlphaByteBuf, AlphaChunkRefHandle,
    AlphaEpochHandle, AlphaIdentityHandle, AlphaStatus, FfiError, ALPHA_FFI_ABI_VERSION,
};
use alpha_format::{FormatError, ObjectId, ObjectSchema, PrincipalKeys, Snapshot};
use alpha_mls::spike::SpikeError;

const MLS_FIXTURE: &[u8] = include_bytes!("../../alpha-mls/tests/fixtures/cross_target_mls.bin");

unsafe fn last_err_str() -> &'static str {
    // SAFETY: `alpha_last_error_code` always returns a valid static NUL-terminated string.
    let cstr = unsafe { CStr::from_ptr(alpha_last_error_code()) };
    cstr.to_str().unwrap_or("INVALID-UTF8")
}

unsafe fn take_byte_buf(buf: &mut AlphaByteBuf) -> Vec<u8> {
    let out = if buf.ptr.is_null() || buf.len == 0 {
        Vec::new()
    } else {
        // SAFETY: `buf.ptr` points to `buf.len` initialized bytes owned by `AlphaByteBuf`.
        unsafe { slice::from_raw_parts(buf.ptr, buf.len) }.to_vec()
    };
    // SAFETY: `buf` was returned by `alpha-ffi` and is freed exactly once here.
    unsafe { alpha_free(buf) };
    assert!(buf.ptr.is_null() && buf.len == 0 && buf.cap == 0);
    out
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn check_opaque_handles_and_no_secret_leakage() {
    assert_eq!(alpha_ffi_version(), ALPHA_FFI_ABI_VERSION);
    assert_eq!(wasm_ffi_version(), ALPHA_FFI_ABI_VERSION);

    let passphrase = b"alpha-p0-8-top-secret-passphrase-never-cross";
    let salt = [0x5Au8; 16];
    let project_id = [0xA5u8; 16];
    let chunk_plaintext = b"alpha-p0-8-confidential-source-code-payload";

    // 1. C ABI opaque handles.
    let mut c_id: *mut AlphaIdentityHandle = ptr::null_mut();
    let st = unsafe {
        alpha_identity_from_passphrase(
            passphrase.as_ptr(),
            passphrase.len(),
            salt.as_ptr(),
            salt.len(),
            4096,
            1,
            1,
            &mut c_id,
        )
    };
    assert_eq!(st, AlphaStatus::Ok);
    assert!(!c_id.is_null());
    // SAFETY: `c_id` is a live handle allocated by `alpha_identity_from_passphrase`.
    assert_eq!(format!("{:?}", unsafe { &*c_id }), "[REDACTED]");

    let mut gen_id: *mut AlphaIdentityHandle = ptr::null_mut();
    assert_eq!(
        unsafe { alpha_identity_generate(&mut gen_id) },
        AlphaStatus::Ok
    );
    assert!(!gen_id.is_null());
    unsafe { alpha_identity_free(gen_id) };

    let mut signing_pk = [0u8; 32];
    let mut agreement_pk = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_identity_public_keys(c_id, signing_pk.as_mut_ptr(), agreement_pk.as_mut_ptr())
        },
        AlphaStatus::Ok
    );
    assert_ne!(signing_pk, [0u8; 32]);
    assert_ne!(agreement_pk, [0u8; 32]);
    assert_ne!(signing_pk, agreement_pk);
    assert!(!contains_subslice(&signing_pk, &salt));
    assert!(!contains_subslice(&agreement_pk, &salt));

    let mut c_epoch: *mut AlphaEpochHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_epoch_from_passphrase(
                passphrase.as_ptr(),
                passphrase.len(),
                salt.as_ptr(),
                salt.len(),
                4096,
                1,
                1,
                project_id.as_ptr(),
                &mut c_epoch,
            )
        },
        AlphaStatus::Ok
    );
    assert!(!c_epoch.is_null());
    // SAFETY: `c_epoch` is a live handle allocated by `alpha_epoch_from_passphrase`.
    assert_eq!(format!("{:?}", unsafe { &*c_epoch }), "[REDACTED]");

    let mut mls_epoch_num = 0u64;
    let mut c_mls_epoch: *mut AlphaEpochHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_mls_run_lifecycle_epoch(project_id.as_ptr(), &mut mls_epoch_num, &mut c_mls_epoch)
        },
        AlphaStatus::Ok
    );
    assert_eq!(mls_epoch_num, 3);
    assert!(!c_mls_epoch.is_null());
    unsafe { alpha_epoch_free(c_mls_epoch) };

    let mut stored_buf = AlphaByteBuf::empty();
    let mut chunk_id = [0u8; 32];
    let mut c_ref: *mut AlphaChunkRefHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_chunk_seal(
                c_epoch,
                chunk_plaintext.as_ptr(),
                chunk_plaintext.len(),
                false,
                &mut stored_buf,
                chunk_id.as_mut_ptr(),
                &mut c_ref,
            )
        },
        AlphaStatus::Ok
    );
    assert!(!c_ref.is_null());
    // SAFETY: `c_ref` is a live handle allocated by `alpha_chunk_seal`.
    assert_eq!(format!("{:?}", unsafe { &*c_ref }), "[REDACTED]");

    let stored = unsafe { take_byte_buf(&mut stored_buf) };
    assert!(!contains_subslice(&stored, passphrase));
    assert!(!contains_subslice(&stored, chunk_plaintext));
    assert!(!contains_subslice(&chunk_id, chunk_plaintext));

    // Idempotent double-free on `AlphaByteBuf` and null-safe handle frees.
    unsafe {
        alpha_free(&mut stored_buf);
        alpha_free(ptr::null_mut());
        alpha_chunk_ref_free(c_ref);
        alpha_chunk_ref_free(ptr::null_mut());
        alpha_epoch_free(c_epoch);
        alpha_epoch_free(ptr::null_mut());
        alpha_identity_free(c_id);
        alpha_identity_free(ptr::null_mut());
    }

    // 2. WASM opaque slot-ID handles (`[REDACTED]` Debug, zeroized & invalidated on free).
    let w_gen = wasm_identity_generate().expect("wasm identity generate");
    assert_eq!(format!("{w_gen:?}"), "[REDACTED]");
    wasm_identity_free(w_gen).expect("free generated wasm identity");

    let w_id = wasm_identity_from_passphrase(passphrase, &salt, 4096, 1, 1)
        .expect("wasm identity from passphrase");
    assert_eq!(format!("{w_id:?}"), "[REDACTED]");
    let (w_sign_pk, w_agree_pk) = wasm_identity_public_keys(&w_id).expect("wasm public keys");
    assert_eq!(w_sign_pk, signing_pk);
    assert_eq!(w_agree_pk, agreement_pk);

    let (w_mls_epoch_num, w_mls_epoch) =
        wasm_mls_run_lifecycle_epoch(&project_id).expect("wasm mls lifecycle");
    assert_eq!(w_mls_epoch_num, 3);
    assert_eq!(format!("{w_mls_epoch:?}"), "[REDACTED]");

    let sealed = wasm_chunk_seal(&w_mls_epoch, chunk_plaintext, false).expect("wasm chunk seal");
    assert_eq!(format!("{:?}", sealed.chunk_ref), "[REDACTED]");
    assert!(!contains_subslice(&sealed.stored, chunk_plaintext));

    let opened = wasm_chunk_open(&sealed.chunk_ref, &sealed.stored).expect("wasm chunk open");
    assert_eq!(opened, chunk_plaintext);

    wasm_chunk_ref_free(sealed.chunk_ref).expect("free chunk ref");
    alpha_ffi::wasm::wasm_epoch_free(w_mls_epoch).expect("free epoch");
    wasm_identity_free(w_id).expect("free identity");
}

fn check_all_errors_map_to_alpha_e_codes() {
    // 1. Exhaustive unit check across representative variants of every error enum.
    let samples: Vec<FfiError> = vec![
        FfiError::NullPointer,
        FfiError::InvalidHandle,
        FfiError::InvalidUtf8,
        FfiError::InvalidArgument,
        FfiError::RngFailed,
        FfiError::InternalPanic,
        FfiError::NotImplemented,
        FfiError::from(CryptoError::UnsupportedSuite(99)),
        FfiError::from(CryptoError::InvalidEncoding),
        FfiError::from(CryptoError::AeadEncryptFailed),
        FfiError::from(CryptoError::AeadAuthFailed),
        FfiError::from(CryptoError::SignatureInvalid),
        FfiError::from(CryptoError::InvalidDomain),
        FfiError::from(CryptoError::InvalidHkdfLength),
        FfiError::from(CryptoError::Argon2Failed),
        FfiError::from(CryptoError::NonContributoryKeyAgreement),
        FfiError::from(FormatError::MalformedCbor),
        FfiError::from(FormatError::NonShortestInteger),
        FfiError::from(FormatError::UnsortedMapKeys),
        FfiError::from(FormatError::DuplicateMapKey),
        FfiError::from(FormatError::FloatForbidden),
        FfiError::from(FormatError::TagForbidden),
        FfiError::from(FormatError::IndefiniteLength),
        FfiError::from(FormatError::UnsupportedSimpleValue),
        FfiError::from(FormatError::TrailingBytes),
        FfiError::from(FormatError::InvalidUtf8),
        FfiError::from(FormatError::NonNfcText),
        FfiError::from(FormatError::DepthLimitExceeded),
        FfiError::from(FormatError::ArrayTooLarge(2_000_000)),
        FfiError::from(FormatError::ByteStringTooLarge(9_000_000)),
        FfiError::from(FormatError::UnknownRequiredKey(99)),
        FfiError::from(FormatError::MissingField(0)),
        FfiError::from(FormatError::InvalidFieldValue),
        FfiError::from(FormatError::UnsupportedMajorVersion(2)),
        FfiError::from(FormatError::InvalidObjectKind(250)),
        FfiError::from(FormatError::SchemaInvariantViolation),
        FfiError::from(FormatError::Crypto(CryptoError::SignatureInvalid)),
        FfiError::from(FormatError::NotImplemented),
        FfiError::from(alpha_chunker::ChunkError::BadMagic),
        FfiError::from(alpha_chunker::ChunkError::UnsupportedMajorVersion(9)),
        FfiError::from(alpha_chunker::ChunkError::UnsupportedSuite(9)),
        FfiError::from(alpha_chunker::ChunkError::ReservedFlagsSet(0x80)),
        FfiError::from(alpha_chunker::ChunkError::InvalidBucket(9)),
        FfiError::from(alpha_chunker::ChunkError::InvalidStoredLength),
        FfiError::from(alpha_chunker::ChunkError::PlaintextTooLarge(2_000_000)),
        FfiError::from(alpha_chunker::ChunkError::NonZeroPadding),
        FfiError::from(alpha_chunker::ChunkError::NonceMismatch),
        FfiError::from(alpha_chunker::ChunkError::ChunkIdMismatch),
        FfiError::from(alpha_chunker::ChunkError::ChunkRefOutOfBounds),
        FfiError::from(alpha_chunker::ChunkError::Crypto(
            CryptoError::AeadAuthFailed,
        )),
        FfiError::from(SpikeError::Step("test".into())),
    ];

    for err in &samples {
        let code = err.code_str();
        assert!(
            code.starts_with("ALPHA-E-"),
            "code {code} must start with ALPHA-E-"
        );
        assert_eq!(err.code_cstr().to_str().ok(), Some(code));
        let rendered = err.to_string();
        assert!(
            rendered.starts_with(code),
            "display `{rendered}` must start with `{code}`"
        );
        assert_ne!(err.status(), AlphaStatus::Ok);
    }
    assert_eq!(
        FfiError::from(FormatError::NotImplemented).status(),
        AlphaStatus::NotImplemented
    );
    assert_eq!(
        FfiError::from(FormatError::NotImplemented).code_str(),
        "ALPHA-E-FORMAT-099"
    );

    // 2. Live C ABI + WASM boundary error checks.
    // Null pointer -> ALPHA-E-FFI-001.
    assert_eq!(
        unsafe { alpha_identity_generate(ptr::null_mut()) },
        AlphaStatus::FfiNullPointer
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-FFI-001");

    // Short Argon2id salt (< 8 bytes) -> ALPHA-E-CRYPTO-008 across both C ABI and WASM.
    let mut bad_id: *mut AlphaIdentityHandle = ptr::null_mut();
    let short_salt = [1u8; 4];
    assert_eq!(
        unsafe {
            alpha_identity_from_passphrase(
                b"pw".as_ptr(),
                2,
                short_salt.as_ptr(),
                short_salt.len(),
                4096,
                1,
                1,
                &mut bad_id,
            )
        },
        AlphaStatus::CryptoError
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-CRYPTO-008");
    let wasm_short_err = wasm_identity_from_passphrase(b"pw", &short_salt, 4096, 1, 1)
        .expect_err("short salt must fail on wasm");
    assert_eq!(wasm_short_err.code_str(), "ALPHA-E-CRYPTO-008");

    // Non-canonical CBOR rejections -> exact ALPHA-E-FORMAT-NNN across C ABI and WASM.
    let cbor_cases: &[(&[u8], &str)] = &[
        (&[0x18, 0x01], "ALPHA-E-FORMAT-002"),
        (&[0xa2, 0x02, 0x01, 0x01, 0x01], "ALPHA-E-FORMAT-003"),
        (&[0xf9, 0x00, 0x00], "ALPHA-E-FORMAT-005"),
        (&[0xc0, 0x00], "ALPHA-E-FORMAT-006"),
        (&[0x5f, 0xff], "ALPHA-E-FORMAT-007"),
        (&[0x00, 0x00], "ALPHA-E-FORMAT-009"),
    ];
    for (bad_cbor, expected_code) in cbor_cases {
        assert_eq!(
            unsafe { alpha_cbor_validate_canonical(bad_cbor.as_ptr(), bad_cbor.len()) },
            AlphaStatus::FormatError
        );
        assert_eq!(unsafe { last_err_str() }, *expected_code);
        let w_err = wasm_cbor_validate_canonical(bad_cbor).expect_err("bad cbor must fail on wasm");
        assert_eq!(w_err.code_str(), *expected_code);
    }

    // Invalid UTF-8 domain in C ABI -> ALPHA-E-FFI-003.
    let bad_utf8 = [0xffu8, 0xfe];
    let mut signer_pk = [0u8; 32];
    let mut obj_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_signed_object_verify(
                bad_utf8.as_ptr(),
                bad_utf8.len(),
                [0xa0u8].as_ptr(),
                1,
                signer_pk.as_mut_ptr(),
                obj_id.as_mut_ptr(),
            )
        },
        AlphaStatus::FfiInvalidUtf8
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-FFI-003");

    // Out-of-range MLS step -> ALPHA-E-FFI-004; corrupt MLS transcript -> ALPHA-E-CRYPTO-900.
    let project_id = [0x11u8; 16];
    let mut bad_epoch: *mut AlphaEpochHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_mls_replay_epoch(
                MLS_FIXTURE.as_ptr(),
                MLS_FIXTURE.len(),
                99,
                project_id.as_ptr(),
                &mut bad_epoch,
            )
        },
        AlphaStatus::FfiInvalidArgument
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-FFI-004");
    assert_eq!(
        wasm_mls_replay_epoch(MLS_FIXTURE, 99, &project_id)
            .expect_err("out of range step")
            .code_str(),
        "ALPHA-E-FFI-004"
    );

    let corrupt_mls = b"corrupt-mls-transcript";
    assert_eq!(
        unsafe {
            alpha_mls_replay_epoch(
                corrupt_mls.as_ptr(),
                corrupt_mls.len(),
                0,
                project_id.as_ptr(),
                &mut bad_epoch,
            )
        },
        AlphaStatus::MlsError
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-CRYPTO-900");
    assert_eq!(
        wasm_mls_replay_epoch(corrupt_mls, 0, &project_id)
            .expect_err("corrupt mls")
            .code_str(),
        "ALPHA-E-CRYPTO-900"
    );

    // Chunk verification & AEAD tamper errors -> ALPHA-E-FORMAT-101, ALPHA-E-FORMAT-110, ALPHA-E-CRYPTO-004.
    let w_epoch = wasm_epoch_from_passphrase(b"passphrase", &[7u8; 16], 4096, 1, 1, &project_id)
        .expect("epoch");
    let mut sealed = wasm_chunk_seal(&w_epoch, b"hello-alpha", false).expect("seal");

    assert_eq!(
        wasm_chunk_verify(&w_epoch, &sealed.chunk_id, b"BAD!short")
            .expect_err("short stored chunk")
            .code_str(),
        "ALPHA-E-FORMAT-106"
    );
    let mut bad_magic = sealed.stored.clone();
    bad_magic[0..4].copy_from_slice(b"BAD!");
    assert_eq!(
        wasm_chunk_verify(&w_epoch, &sealed.chunk_id, &bad_magic)
            .expect_err("bad magic")
            .code_str(),
        "ALPHA-E-FORMAT-101"
    );
    let wrong_id = [0xFFu8; 32];
    assert_eq!(
        wasm_chunk_verify(&w_epoch, &wrong_id, &sealed.stored)
            .expect_err("wrong chunk id")
            .code_str(),
        "ALPHA-E-FORMAT-110"
    );
    let last_idx = sealed.stored.len() - 1;
    sealed.stored[last_idx] ^= 0x01;
    assert_eq!(
        wasm_chunk_open(&sealed.chunk_ref, &sealed.stored)
            .expect_err("aead tag tamper")
            .code_str(),
        "ALPHA-E-CRYPTO-004"
    );

    wasm_chunk_ref_free(sealed.chunk_ref).expect("free ref");
    alpha_ffi::wasm::wasm_epoch_free(w_epoch).expect("free epoch");
}

fn check_cbor_fastcdc_alp1_and_signatures_parity() {
    let passphrase = b"alpha-cross-target-parity-passphrase";
    let salt = [0x33u8; 16];
    let project_id = [0x77u8; 16];

    // Derive matching identity and MLS-replayed epoch across C ABI and WASM boundary.
    let mut c_id: *mut AlphaIdentityHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_identity_from_passphrase(
                passphrase.as_ptr(),
                passphrase.len(),
                salt.as_ptr(),
                salt.len(),
                4096,
                1,
                1,
                &mut c_id,
            )
        },
        AlphaStatus::Ok
    );
    let w_id = wasm_identity_from_passphrase(passphrase, &salt, 4096, 1, 1).expect("wasm identity");

    let mut c_epoch: *mut AlphaEpochHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            alpha_mls_replay_epoch(
                MLS_FIXTURE.as_ptr(),
                MLS_FIXTURE.len(),
                2,
                project_id.as_ptr(),
                &mut c_epoch,
            )
        },
        AlphaStatus::Ok
    );
    let w_epoch = wasm_mls_replay_epoch(MLS_FIXTURE, 2, &project_id).expect("wasm mls replay");

    // 1. Deterministic 320 KiB stream -> FastCDC multi-chunk cut points + ALP1 seal/verify/open.
    let mut payload = vec![0u8; 320 * 1024];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for byte in &mut payload {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state & 0xFF) as u8;
    }

    let mut c_lengths_buf = AlphaByteBuf::empty();
    assert_eq!(
        unsafe { alpha_cdc_chunk_lengths(payload.as_ptr(), payload.len(), &mut c_lengths_buf) },
        AlphaStatus::Ok
    );
    let c_lengths_bytes = unsafe { take_byte_buf(&mut c_lengths_buf) };
    assert_eq!(c_lengths_bytes.len() % 4, 0);
    let (length_chunks, rem) = c_lengths_bytes.as_chunks::<4>();
    assert!(rem.is_empty());
    let c_lengths: Vec<u32> = length_chunks
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    let w_lengths = wasm_cdc_chunk_lengths(&payload);
    assert_eq!(c_lengths, w_lengths);
    assert!(
        c_lengths.len() >= 2,
        "320 KiB pseudo-random payload must split into >= 2 FastCDC chunks"
    );
    let total_len: usize = c_lengths.iter().map(|&n| n as usize).sum();
    assert_eq!(total_len, payload.len());

    let mut reconstructed_c = Vec::with_capacity(payload.len());
    let mut reconstructed_w = Vec::with_capacity(payload.len());
    let mut cursor = 0usize;
    for &chunk_len in &c_lengths {
        let slice = &payload[cursor..cursor + chunk_len as usize];
        cursor += chunk_len as usize;

        let mut c_stored_buf = AlphaByteBuf::empty();
        let mut c_chunk_id = [0u8; 32];
        let mut c_ref: *mut AlphaChunkRefHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                alpha_chunk_seal(
                    c_epoch,
                    slice.as_ptr(),
                    slice.len(),
                    false,
                    &mut c_stored_buf,
                    c_chunk_id.as_mut_ptr(),
                    &mut c_ref,
                )
            },
            AlphaStatus::Ok
        );
        let c_stored = unsafe { take_byte_buf(&mut c_stored_buf) };
        assert_eq!(&c_stored[0..4], b"ALP1");

        let w_sealed = wasm_chunk_seal(&w_epoch, slice, false).expect("wasm chunk seal");
        assert_eq!(c_stored, w_sealed.stored);
        assert_eq!(c_chunk_id, w_sealed.chunk_id);

        assert_eq!(
            unsafe {
                alpha_chunk_verify(
                    c_epoch,
                    c_chunk_id.as_ptr(),
                    c_stored.as_ptr(),
                    c_stored.len(),
                )
            },
            AlphaStatus::Ok
        );
        wasm_chunk_verify(&w_epoch, &w_sealed.chunk_id, &w_sealed.stored)
            .expect("wasm chunk verify");

        let mut c_pt_buf = AlphaByteBuf::empty();
        assert_eq!(
            unsafe { alpha_chunk_open(c_ref, c_stored.as_ptr(), c_stored.len(), &mut c_pt_buf) },
            AlphaStatus::Ok
        );
        let c_pt = unsafe { take_byte_buf(&mut c_pt_buf) };
        let w_pt = wasm_chunk_open(&w_sealed.chunk_ref, &w_sealed.stored).expect("wasm open");
        assert_eq!(c_pt, slice);
        assert_eq!(w_pt, slice);

        reconstructed_c.extend_from_slice(&c_pt);
        reconstructed_w.extend_from_slice(&w_pt);

        unsafe { alpha_chunk_ref_free(c_ref) };
        wasm_chunk_ref_free(w_sealed.chunk_ref).expect("free wasm chunk ref");
    }
    assert_eq!(reconstructed_c, payload);
    assert_eq!(reconstructed_w, payload);

    // 2. Canonical CBOR + ObjectId + SignedObject<Snapshot> parity across C ABI and WASM.
    let (sign_pk, agree_pk) = wasm_identity_public_keys(&w_id).expect("wasm pks");
    let principal = PrincipalKeys {
        identity_pubkey: sign_pk,
        device_pubkey: agree_pk,
    };
    let snapshot = Snapshot {
        tree_id: ObjectId::from([0x22u8; 32]),
        parents: vec![ObjectId::from([0x11u8; 32])],
        author: principal,
        committer: principal,
        timestamp: 1_765_880_000_000,
        message: "Initial Alpha snapshot".into(),
        cr_id: None,
    };
    let canonical_body = snapshot
        .encode_canonical_body()
        .expect("canonical snapshot");
    let expected_obj_id = *snapshot.object_id().expect("snapshot id").as_bytes();

    assert_eq!(
        unsafe { alpha_cbor_validate_canonical(canonical_body.as_ptr(), canonical_body.len()) },
        AlphaStatus::Ok
    );
    wasm_cbor_validate_canonical(&canonical_body).expect("wasm cbor validate");

    let mut c_computed_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_object_compute_id(
                canonical_body.as_ptr(),
                canonical_body.len(),
                c_computed_id.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let w_computed_id = wasm_object_compute_id(&canonical_body).expect("wasm compute id");
    assert_eq!(c_computed_id, expected_obj_id);
    assert_eq!(w_computed_id, expected_obj_id);

    let domain = domains::SIG_SNAPSHOT;
    let mut c_signed_buf = AlphaByteBuf::empty();
    let mut c_signed_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_signed_object_sign(
                c_id,
                domain.as_ptr(),
                domain.len(),
                canonical_body.as_ptr(),
                canonical_body.len(),
                &mut c_signed_buf,
                c_signed_id.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let c_signed_bytes = unsafe { take_byte_buf(&mut c_signed_buf) };
    let w_signed = wasm_signed_object_sign(&w_id, domain, &canonical_body).expect("wasm sign");

    assert_eq!(c_signed_id, expected_obj_id);
    assert_eq!(w_signed.object_id, expected_obj_id);
    assert_eq!(c_signed_bytes, w_signed.signed_cbor);

    let mut c_ver_pk = [0u8; 32];
    let mut c_ver_id = [0u8; 32];
    assert_eq!(
        unsafe {
            alpha_signed_object_verify(
                domain.as_ptr(),
                domain.len(),
                c_signed_bytes.as_ptr(),
                c_signed_bytes.len(),
                c_ver_pk.as_mut_ptr(),
                c_ver_id.as_mut_ptr(),
            )
        },
        AlphaStatus::Ok
    );
    let w_ver = wasm_signed_object_verify(domain, &w_signed.signed_cbor).expect("wasm verify");
    assert_eq!(c_ver_pk, sign_pk);
    assert_eq!(c_ver_id, expected_obj_id);
    assert_eq!(w_ver.signer_public_key, sign_pk);
    assert_eq!(w_ver.object_id, expected_obj_id);

    // Tampered signature must fail with ALPHA-E-FORMAT-021 on both C ABI and WASM.
    let mut tampered = c_signed_bytes.clone();
    let sig_tail = tampered.len() - 1;
    tampered[sig_tail] ^= 0x80;
    assert_eq!(
        unsafe {
            alpha_signed_object_verify(
                domain.as_ptr(),
                domain.len(),
                tampered.as_ptr(),
                tampered.len(),
                c_ver_pk.as_mut_ptr(),
                c_ver_id.as_mut_ptr(),
            )
        },
        AlphaStatus::FormatError
    );
    assert_eq!(unsafe { last_err_str() }, "ALPHA-E-FORMAT-021");
    assert_eq!(
        wasm_signed_object_verify(domain, &tampered)
            .expect_err("tampered sig")
            .code_str(),
        "ALPHA-E-FORMAT-021"
    );

    unsafe {
        alpha_epoch_free(c_epoch);
        alpha_identity_free(c_id);
    }
    alpha_ffi::wasm::wasm_epoch_free(w_epoch).expect("free wasm epoch");
    wasm_identity_free(w_id).expect("free wasm id");
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    #[test]
    fn cbindgen_header_exposes_opaque_handles_and_alpha_symbols_only() {
        let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let config_path = crate_dir.join("cbindgen.toml");
        let header_path = crate_dir.join("include").join("alpha_ffi.h");

        assert!(config_path.exists(), "cbindgen.toml must exist");
        assert!(header_path.exists(), "include/alpha_ffi.h must exist");

        let committed = std::fs::read_to_string(&header_path).expect("read alpha_ffi.h");

        // Re-run cbindgen to prove the committed header is fresh and reproducible.
        let output = Command::new("cbindgen")
            .arg("--config")
            .arg(&config_path)
            .arg(&crate_dir)
            .output()
            .expect("invoke cbindgen");
        assert!(
            output.status.success(),
            "cbindgen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let generated = String::from_utf8(output.stdout).expect("utf8 header");
        assert_eq!(
            committed, generated,
            "committed include/alpha_ffi.h is out of sync with cbindgen"
        );

        // Opaque forward declarations MUST exist, and struct bodies MUST NOT exist.
        for opaque in [
            "typedef struct AlphaIdentityHandle AlphaIdentityHandle;",
            "typedef struct AlphaEpochHandle AlphaEpochHandle;",
            "typedef struct AlphaChunkRefHandle AlphaChunkRefHandle;",
        ] {
            assert!(
                committed.contains(opaque),
                "missing opaque forward declaration: {opaque}"
            );
        }
        for forbidden in [
            "struct AlphaIdentityHandle {",
            "struct AlphaEpochHandle {",
            "struct AlphaChunkRefHandle {",
            "signing_secret",
            "agreement_secret",
            "dedup_secret",
            "blind_id_key",
            "metadata_key",
            "content_key",
            "SecretKey",
            "dm_",
            "DMC1",
            "devmesh",
        ] {
            assert!(
                !committed.contains(forbidden),
                "forbidden identifier `{forbidden}` leaked into C header"
            );
        }

        // Required ADR-0022 symbols and C types must be exported.
        for required in [
            "ALPHA_FFI_H",
            "AlphaStatus",
            "AlphaByteBuf",
            "alpha_ffi_version",
            "alpha_last_error_code",
            "alpha_free",
            "alpha_identity_generate",
            "alpha_identity_from_passphrase",
            "alpha_identity_public_keys",
            "alpha_identity_free",
            "alpha_epoch_from_passphrase",
            "alpha_mls_run_lifecycle_epoch",
            "alpha_mls_replay_epoch",
            "alpha_epoch_free",
            "alpha_cdc_chunk_lengths",
            "alpha_chunk_seal",
            "alpha_chunk_verify",
            "alpha_chunk_open",
            "alpha_chunk_ref_free",
            "alpha_cbor_validate_canonical",
            "alpha_object_compute_id",
            "alpha_signed_object_sign",
            "alpha_signed_object_verify",
        ] {
            assert!(
                committed.contains(required),
                "missing required C ABI symbol `{required}` in alpha_ffi.h"
            );
        }

        // Compile a strict C11 translation unit against `include/alpha_ffi.h`.
        let c_probe = r#"
            #include "alpha_ffi.h"
            #include <stddef.h>

            void alpha_c_abi_typecheck(void) {
                uint32_t v = alpha_ffi_version();
                (void)v;
                const char *err = alpha_last_error_code();
                (void)err;
                AlphaByteBuf buf = { NULL, 0, 0 };
                alpha_free(&buf);
                AlphaIdentityHandle *id = NULL;
                AlphaEpochHandle *ep = NULL;
                AlphaChunkRefHandle *cr = NULL;
                AlphaStatus st = alpha_chunk_verify(ep, NULL, NULL, 0);
                (void)st;
                alpha_chunk_ref_free(cr);
                alpha_epoch_free(ep);
                alpha_identity_free(id);
            }
        "#;
        let mut cc = Command::new("cc")
            .args([
                "-fsyntax-only",
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
            ])
            .arg(crate_dir.join("include"))
            .args(["-x", "c", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn C11 compiler");
        cc.stdin
            .as_mut()
            .expect("stdin")
            .write_all(c_probe.as_bytes())
            .expect("write c probe");
        let cc_out = cc.wait_with_output().expect("wait cc");
        assert!(
            cc_out.status.success(),
            "C11 syntax check failed: {}",
            String::from_utf8_lossy(&cc_out.stderr)
        );
    }

    #[test]
    fn opaque_handles_and_no_secret_leakage_native() {
        check_opaque_handles_and_no_secret_leakage();
    }

    #[test]
    fn all_errors_map_to_alpha_e_codes_native() {
        check_all_errors_map_to_alpha_e_codes();
    }

    #[test]
    fn cbor_fastcdc_alp1_and_signatures_parity_native() {
        check_cbor_fastcdc_alp1_and_signatures_parity();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn opaque_handles_and_no_secret_leakage_wasm32() {
        check_opaque_handles_and_no_secret_leakage();
    }

    #[wasm_bindgen_test]
    fn all_errors_map_to_alpha_e_codes_wasm32() {
        check_all_errors_map_to_alpha_e_codes();
    }

    #[wasm_bindgen_test]
    fn cbor_fastcdc_alp1_and_signatures_parity_wasm32() {
        check_cbor_fastcdc_alp1_and_signatures_parity();
    }
}
