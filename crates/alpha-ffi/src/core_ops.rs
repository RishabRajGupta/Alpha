//! Safe core operations shared identically by the C ABI and WASM boundaries.
//!
//! Enforced `unsafe_code = "deny"` at crate root: zero `unsafe` blocks exist here.

use alpha_chunker::{open_chunk, parse_header, seal_chunk, ChunkError, FastCdc};
use alpha_crypto::{
    argon2id_derive_key, ct_eq_bytes, derive_chunk_id, derive_epoch_keys, ed25519_public_key,
    hkdf_sha256, x25519_public_key, Argon2idParams, EpochKeys, EpochSecret, IdentityKeys,
    Plaintext, SecretKey, SUITE_ID_V1,
};
use alpha_format::{decode_canonical, Object, ObjectId, RawSignedObject};
use alpha_mls::spike::{decode_transcript, replay_transcript, run_spike};
use zeroize::Zeroize;

use crate::{AlphaChunkRefHandle, AlphaEpochHandle, AlphaIdentityHandle, FfiError};

const HKDF_FFI_IDENTITY_SIGNING: &[u8] = b"alpha/v1/ffi/identity-signing";
const HKDF_FFI_IDENTITY_AGREEMENT: &[u8] = b"alpha/v1/ffi/identity-agreement";
const HKDF_FFI_EPOCH_SECRET: &[u8] = b"alpha/v1/ffi/epoch-secret";

pub(crate) fn identity_generate() -> Result<AlphaIdentityHandle, FfiError> {
    let mut sign_seed = [0u8; 32];
    let mut agree_seed = [0u8; 32];
    if getrandom::fill(&mut sign_seed).is_err() {
        sign_seed.zeroize();
        return Err(FfiError::RngFailed);
    }
    if getrandom::fill(&mut agree_seed).is_err() {
        sign_seed.zeroize();
        agree_seed.zeroize();
        return Err(FfiError::RngFailed);
    }
    let signing_secret = SecretKey::from_bytes(sign_seed);
    sign_seed.zeroize();
    let agreement_secret = SecretKey::from_bytes(agree_seed);
    agree_seed.zeroize();

    let signing_public = ed25519_public_key(&signing_secret);
    let agreement_public = x25519_public_key(&agreement_secret);

    Ok(AlphaIdentityHandle {
        keys: IdentityKeys {
            signing_secret,
            signing_public,
            agreement_secret,
            agreement_public,
        },
    })
}

pub(crate) fn identity_from_passphrase(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<AlphaIdentityHandle, FfiError> {
    let pw = Plaintext::new(passphrase.to_vec());
    let params = Argon2idParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let master = argon2id_derive_key(SUITE_ID_V1, &pw, salt, params)?;

    let mut sign_buf = [0u8; 32];
    hkdf_sha256(
        master.expose_secret(),
        salt,
        HKDF_FFI_IDENTITY_SIGNING,
        &mut sign_buf,
    )?;
    let signing_secret = SecretKey::from_bytes(sign_buf);
    sign_buf.zeroize();

    let mut agree_buf = [0u8; 32];
    hkdf_sha256(
        master.expose_secret(),
        salt,
        HKDF_FFI_IDENTITY_AGREEMENT,
        &mut agree_buf,
    )?;
    let agreement_secret = SecretKey::from_bytes(agree_buf);
    agree_buf.zeroize();

    let signing_public = ed25519_public_key(&signing_secret);
    let agreement_public = x25519_public_key(&agreement_secret);

    Ok(AlphaIdentityHandle {
        keys: IdentityKeys {
            signing_secret,
            signing_public,
            agreement_secret,
            agreement_public,
        },
    })
}

pub(crate) const fn identity_public_keys(handle: &AlphaIdentityHandle) -> ([u8; 32], [u8; 32]) {
    (handle.keys.signing_public, handle.keys.agreement_public)
}

pub(crate) fn epoch_from_passphrase(
    passphrase: &[u8],
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    project_id: &[u8; 16],
) -> Result<AlphaEpochHandle, FfiError> {
    let pw = Plaintext::new(passphrase.to_vec());
    let params = Argon2idParams {
        m_cost_kib,
        t_cost,
        p_cost,
    };
    let master = argon2id_derive_key(SUITE_ID_V1, &pw, salt, params)?;

    let mut es_buf = [0u8; 32];
    hkdf_sha256(
        master.expose_secret(),
        salt,
        HKDF_FFI_EPOCH_SECRET,
        &mut es_buf,
    )?;
    let epoch_secret = EpochSecret::from_bytes(es_buf);
    es_buf.zeroize();

    let keys: EpochKeys = derive_epoch_keys(SUITE_ID_V1, &epoch_secret, project_id)?;
    Ok(AlphaEpochHandle { keys })
}

pub(crate) fn mls_run_lifecycle_epoch(
    project_id: &[u8; 16],
) -> Result<(u64, AlphaEpochHandle), FfiError> {
    let mut outcome = run_spike()?;
    let (epoch_num, raw_export) = match outcome
        .epochs
        .last()
        .and_then(|rec| rec.exports.first().map(|(_, s)| (rec.epoch, *s)))
    {
        Some(pair) => pair,
        None => {
            scrub_spike_epochs(&mut outcome.epochs);
            return Err(FfiError::InvalidArgument);
        }
    };
    let epoch_secret = EpochSecret::from_bytes(raw_export);
    scrub_spike_epochs(&mut outcome.epochs);

    let keys = derive_epoch_keys(SUITE_ID_V1, &epoch_secret, project_id)?;
    Ok((epoch_num, AlphaEpochHandle { keys }))
}

fn scrub_spike_epochs(epochs: &mut [alpha_mls::spike::EpochRecord]) {
    for rec in epochs {
        for (_, secret) in &mut rec.exports {
            secret.zeroize();
        }
    }
}

pub(crate) fn mls_replay_epoch(
    transcript_bytes: &[u8],
    step_index: usize,
    project_id: &[u8; 16],
) -> Result<AlphaEpochHandle, FfiError> {
    let decoded = decode_transcript(transcript_bytes)?;
    let mut exports = replay_transcript(&decoded)?;
    let raw = match exports.get(step_index).copied() {
        Some(secret) => secret,
        None => {
            for s in &mut exports {
                s.zeroize();
            }
            return Err(FfiError::InvalidArgument);
        }
    };
    let epoch_secret = EpochSecret::from_bytes(raw);
    for s in &mut exports {
        s.zeroize();
    }

    let keys = derive_epoch_keys(SUITE_ID_V1, &epoch_secret, project_id)?;
    Ok(AlphaEpochHandle { keys })
}

pub(crate) fn cdc_chunk_lengths(data: &[u8]) -> Result<Vec<u32>, FfiError> {
    let ranges = FastCdc::new().chunk_ranges(data);
    let mut out = Vec::with_capacity(ranges.len());
    for range in ranges {
        let len = u32::try_from(range.len()).map_err(|_| FfiError::InvalidArgument)?;
        out.push(len);
    }
    Ok(out)
}

pub(crate) fn chunk_seal(
    epoch: &AlphaEpochHandle,
    plaintext: &[u8],
    packed: bool,
) -> Result<(Vec<u8>, [u8; 32], AlphaChunkRefHandle), FfiError> {
    let sealed = seal_chunk(
        &epoch.keys.dedup_secret,
        &epoch.keys.blind_id_key,
        plaintext,
        packed,
    )?;
    let chunk_id = sealed.chunk_ref.chunk_id;
    let handle = AlphaChunkRefHandle {
        chunk_ref: sealed.chunk_ref,
    };
    Ok((sealed.stored, chunk_id, handle))
}

pub(crate) fn chunk_verify(
    epoch: &AlphaEpochHandle,
    expected_chunk_id: &[u8; 32],
    stored: &[u8],
) -> Result<(), FfiError> {
    let _header = parse_header(stored)?;
    let derived_id = derive_chunk_id(&epoch.keys.blind_id_key, stored);
    if ct_eq_bytes(&derived_id, expected_chunk_id) {
        Ok(())
    } else {
        Err(ChunkError::ChunkIdMismatch.into())
    }
}

pub(crate) fn chunk_open(
    chunk_ref_handle: &AlphaChunkRefHandle,
    stored: &[u8],
) -> Result<Plaintext<Vec<u8>>, FfiError> {
    let pt = open_chunk(&chunk_ref_handle.chunk_ref, stored)?;
    Ok(pt)
}

pub(crate) fn cbor_validate_canonical(cbor: &[u8]) -> Result<(), FfiError> {
    let _value = decode_canonical(cbor)?;
    Ok(())
}

pub(crate) fn object_compute_id(canonical_body: &[u8]) -> Result<[u8; 32], FfiError> {
    let _validated = Object::decode_canonical_body(canonical_body)?;
    Ok(*ObjectId::from_canonical_body_bytes(canonical_body).as_bytes())
}

pub(crate) fn signed_object_sign(
    identity: &AlphaIdentityHandle,
    domain: &str,
    canonical_body: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), FfiError> {
    let body = decode_canonical(canonical_body)?;
    let signed =
        RawSignedObject::sign_cbor(SUITE_ID_V1, domain, &identity.keys.signing_secret, body)?;
    let object_id = *signed.object_id()?.as_bytes();
    let encoded = signed.encode()?;
    Ok((encoded, object_id))
}

pub(crate) fn signed_object_verify(
    domain: &str,
    signed_cbor: &[u8],
) -> Result<([u8; 32], [u8; 32]), FfiError> {
    let signed = RawSignedObject::decode(signed_cbor)?;
    signed.verify_domain(domain)?;
    let object_id = *signed.object_id()?.as_bytes();
    Ok((signed.signer_public_key, object_id))
}
