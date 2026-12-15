//! P0-6 tests: FastCDC cut points, insertion resilience, keyed chunk ids, and
//! `ALP1` seal/open round trips (format-v1 §4-§5, ADR-0001, ADR-0023).

#![cfg(not(target_arch = "wasm32"))]
// Test helpers outside `#[test]` fns panic on setup failure by design.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_chunker::{
    open_chunk, parse_header, seal_chunk, verify_chunk_id, Bucket, ChunkError, FastCdc,
    FLAG_PACKED, HEADER_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, TAG_LEN,
};
use alpha_crypto::{
    aead_encrypt_slice, derive_chunk_id, derive_chunk_nonce, derive_epoch_keys, ContentKey,
    CryptoError, EpochKeys, EpochSecret, SUITE_ID_V1,
};
use alpha_format::ChunkRef;
use proptest::prelude::*;

fn xof(seed: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new()
        .update(seed.as_bytes())
        .finalize_xof()
        .fill(&mut out);
    out
}

fn keys(tag: u8) -> EpochKeys {
    derive_epoch_keys(
        SUITE_ID_V1,
        &EpochSecret::from_bytes([tag; 32]),
        &[0x50; 16],
    )
    .expect("derive epoch keys")
}

fn chunk_ids(cdc: &FastCdc, k: &EpochKeys, data: &[u8]) -> Vec<[u8; 32]> {
    cdc.chunk_ranges(data)
        .into_iter()
        .map(|r| {
            seal_chunk(&k.dedup_secret, &k.blind_id_key, &data[r], false)
                .expect("seal")
                .chunk_ref
                .chunk_id
        })
        .collect()
}

#[test]
fn cut_points_respect_bounds_and_are_deterministic() {
    let cdc = FastCdc::new();
    let data = xof("alpha/test/cdc-bounds", 8 * 1024 * 1024);
    let ranges = cdc.chunk_ranges(&data);
    assert!(ranges.len() > 4, "8 MiB must split into several chunks");
    let mut pos = 0;
    for (i, r) in ranges.iter().enumerate() {
        assert_eq!(r.start, pos, "ranges must be contiguous");
        let len = r.end - r.start;
        assert!(len <= MAX_CHUNK_SIZE);
        if i + 1 < ranges.len() {
            assert!(len >= MIN_CHUNK_SIZE, "non-final chunk below min");
        }
        pos = r.end;
    }
    assert_eq!(pos, data.len());
    assert_eq!(cdc.chunk_ranges(&data), ranges, "must be deterministic");
    assert_eq!(FastCdc::new().gear_table(), cdc.gear_table());

    // Small input: one chunk. Empty input: no chunks.
    assert_eq!(cdc.chunk_ranges(&data[..1000]), vec![0..1000]);
    assert!(cdc.chunk_ranges(&[]).is_empty());
    // Long run of zeros never exceeds max.
    let zeros = vec![0u8; 3 * MAX_CHUNK_SIZE + 5];
    for r in cdc.chunk_ranges(&zeros) {
        assert!(r.end - r.start <= MAX_CHUNK_SIZE);
    }
}

#[test]
fn insertion_shifts_cut_points_only_locally() {
    let cdc = FastCdc::new();
    let k = keys(1);
    let orig = xof("alpha/test/cdc-insert", 8 * 1024 * 1024);
    let at = 3_000_001;
    let insert = xof("alpha/test/cdc-insert-bytes", 777);
    let mut edited = orig[..at].to_vec();
    edited.extend_from_slice(&insert);
    edited.extend_from_slice(&orig[at..]);

    let a = chunk_ids(&cdc, &k, &orig);
    let b = chunk_ids(&cdc, &k, &edited);
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    assert!(
        prefix >= 1 && suffix >= 1,
        "prefix {prefix} suffix {suffix}"
    );
    assert!(
        a.len() - prefix - suffix <= 2 && b.len() - prefix - suffix <= 2,
        "edit must touch at most 2 chunks (a={}, b={}, prefix={prefix}, suffix={suffix})",
        a.len(),
        b.len()
    );

    // Downstream boundaries shift by exactly the inserted length.
    let ra = cdc.chunk_ranges(&orig);
    let rb = cdc.chunk_ranges(&edited);
    for (x, y) in ra.iter().rev().zip(rb.iter().rev()).take(suffix) {
        assert_eq!(x.start + insert.len(), y.start);
    }
}

#[test]
fn chunk_ids_are_keyed_and_unlinkable_across_epoch_keys() {
    let pt = xof("alpha/test/same-plaintext", 100_000);
    let (k1, k2) = (keys(1), keys(2));
    let s1 = seal_chunk(&k1.dedup_secret, &k1.blind_id_key, &pt, false).unwrap();
    let s1b = seal_chunk(&k1.dedup_secret, &k1.blind_id_key, &pt, false).unwrap();
    let s2 = seal_chunk(&k2.dedup_secret, &k2.blind_id_key, &pt, false).unwrap();

    // Same epoch keys: deterministic (dedup works).
    assert_eq!(s1.stored, s1b.stored);
    assert_eq!(s1.chunk_ref, s1b.chunk_ref);
    // Different epoch keys: unlinkable id, key, and ciphertext.
    assert_ne!(s1.chunk_ref.chunk_id, s2.chunk_ref.chunk_id);
    assert_ne!(s1.chunk_ref.content_key, s2.chunk_ref.content_key);
    assert_ne!(s1.stored[HEADER_LEN..], s2.stored[HEADER_LEN..]);
    // Raw unkeyed hash of plaintext never appears as the id.
    assert_ne!(s1.chunk_ref.chunk_id, blake3::hash(&pt).as_bytes()[..]);

    assert_eq!(
        s1.chunk_ref.chunk_id,
        derive_chunk_id(&k1.blind_id_key, &s1.stored)
    );
    verify_chunk_id(&k1.blind_id_key, &s1.chunk_ref, &s1.stored).unwrap();
    assert_eq!(
        verify_chunk_id(&k2.blind_id_key, &s1.chunk_ref, &s1.stored),
        Err(ChunkError::ChunkIdMismatch)
    );
}

#[test]
fn seal_open_roundtrip_and_bucket_selection() {
    let k = keys(3);
    let cases = [
        (0usize, Bucket::K64),
        (1, Bucket::K64),
        (64 * 1024, Bucket::K64),
        (64 * 1024 + 1, Bucket::K128),
        (256 * 1024, Bucket::K256),
        (256 * 1024 + 1, Bucket::K512),
        (MAX_CHUNK_SIZE, Bucket::M1),
    ];
    for (len, bucket) in cases {
        let pt = xof("alpha/test/roundtrip", len);
        let sealed = seal_chunk(&k.dedup_secret, &k.blind_id_key, &pt, false).unwrap();
        assert_eq!(Bucket::for_len(len).unwrap(), bucket);
        assert_eq!(sealed.stored.len(), HEADER_LEN + bucket.size() + TAG_LEN);
        let h = parse_header(&sealed.stored).unwrap();
        assert_eq!(h.bucket, bucket);
        assert_eq!(h.flags, 0);
        assert_eq!(&sealed.stored[..4], b"ALP1");
        assert_eq!(sealed.stored[4..9], [1, 0, 0, 1, 0]);
        // ADR-0001 synthetic nonce.
        let ck = ContentKey::from_bytes(sealed.chunk_ref.content_key);
        assert_eq!(h.nonce, derive_chunk_nonce(&ck));
        assert_eq!(sealed.chunk_ref.offset, 0);
        assert_eq!(sealed.chunk_ref.length as usize, len);

        let opened = open_chunk(&sealed.chunk_ref, &sealed.stored).unwrap();
        assert_eq!(opened.expose_plaintext().as_slice(), pt.as_slice());
    }
    assert_eq!(
        Bucket::for_len(MAX_CHUNK_SIZE + 1),
        Err(ChunkError::PlaintextTooLarge(MAX_CHUNK_SIZE + 1))
    );
    assert!(seal_chunk(
        &k.dedup_secret,
        &k.blind_id_key,
        &vec![0; MAX_CHUNK_SIZE + 1],
        false
    )
    .is_err());
}

#[test]
fn open_rejects_tampering_and_malformed_headers() {
    let k = keys(4);
    let pt = xof("alpha/test/tamper", 5000);
    let s = seal_chunk(&k.dedup_secret, &k.blind_id_key, &pt, false).unwrap();
    let r = &s.chunk_ref;

    let mutate = |idx: usize, val: u8| {
        let mut b = s.stored.clone();
        b[idx] = val;
        b
    };
    assert_eq!(
        open_chunk(r, &mutate(0, b'X')).unwrap_err(),
        ChunkError::BadMagic
    );
    assert_eq!(
        open_chunk(r, &mutate(4, 2)).unwrap_err(),
        ChunkError::UnsupportedMajorVersion(2)
    );
    assert_eq!(
        open_chunk(r, &mutate(7, 2)).unwrap_err(),
        ChunkError::UnsupportedSuite(2)
    );
    assert_eq!(
        open_chunk(r, &mutate(8, 0x02)).unwrap_err(),
        ChunkError::ReservedFlagsSet(0x02)
    );
    assert_eq!(
        open_chunk(r, &mutate(9, 5)).unwrap_err(),
        ChunkError::InvalidBucket(5)
    );
    assert_eq!(
        open_chunk(r, &mutate(9, 1)).unwrap_err(),
        ChunkError::InvalidStoredLength
    );
    assert_eq!(
        open_chunk(r, &mutate(10, s.stored[10] ^ 1)).unwrap_err(),
        ChunkError::NonceMismatch
    );
    // Flipping packed flag breaks AAD binding.
    assert_eq!(
        open_chunk(r, &mutate(8, FLAG_PACKED)).unwrap_err(),
        ChunkError::Crypto(CryptoError::AeadAuthFailed)
    );
    let last = s.stored.len() - 1;
    assert_eq!(
        open_chunk(r, &mutate(last, s.stored[last] ^ 1)).unwrap_err(),
        ChunkError::Crypto(CryptoError::AeadAuthFailed)
    );
    assert_eq!(
        open_chunk(r, &s.stored[..s.stored.len() - 1]).unwrap_err(),
        ChunkError::InvalidStoredLength
    );
    assert_eq!(
        open_chunk(r, &s.stored[..10]).unwrap_err(),
        ChunkError::InvalidStoredLength
    );

    // Wrong content key.
    let mut wrong = r.clone();
    wrong.content_key[0] ^= 1;
    assert_eq!(
        open_chunk(&wrong, &s.stored).unwrap_err(),
        ChunkError::NonceMismatch
    );

    // Out-of-bounds reference.
    let mut oob = r.clone();
    oob.length = 64 * 1024 + 1;
    assert_eq!(
        open_chunk(&oob, &s.stored).unwrap_err(),
        ChunkError::ChunkRefOutOfBounds
    );

    // Valid AEAD but non-zero padding is rejected.
    let mut header = s.stored[..HEADER_LEN].to_vec();
    header[8] = 0;
    let mut padded = pt.clone();
    padded.resize(64 * 1024, 0);
    padded[6000] = 1;
    let ct = aead_encrypt_slice(
        SUITE_ID_V1,
        &r.content_key,
        &header[10..34].try_into().unwrap(),
        &header,
        &padded,
    )
    .unwrap();
    let mut bad = header.clone();
    bad.extend_from_slice(&ct);
    assert_eq!(open_chunk(r, &bad).unwrap_err(), ChunkError::NonZeroPadding);
}

#[test]
fn packed_chunk_serves_per_file_refs() {
    let k = keys(5);
    let a = b"first small file".to_vec();
    let b = b"second small file, a bit longer".to_vec();
    let mut packed = a.clone();
    packed.extend_from_slice(&b);
    let s = seal_chunk(&k.dedup_secret, &k.blind_id_key, &packed, true).unwrap();
    assert_eq!(parse_header(&s.stored).unwrap().flags, FLAG_PACKED);

    let ref_b = ChunkRef {
        chunk_id: s.chunk_ref.chunk_id,
        content_key: s.chunk_ref.content_key,
        offset: a.len() as u32,
        length: b.len() as u32,
    };
    let ref_a = ChunkRef {
        length: a.len() as u32,
        ..s.chunk_ref.clone()
    };
    assert_eq!(
        open_chunk(&ref_a, &s.stored).unwrap().expose_plaintext(),
        &a
    );
    assert_eq!(
        open_chunk(&ref_b, &s.stored).unwrap().expose_plaintext(),
        &b
    );
}

#[test]
fn error_codes_match_display() {
    let all = [
        ChunkError::BadMagic,
        ChunkError::UnsupportedMajorVersion(2),
        ChunkError::UnsupportedSuite(2),
        ChunkError::ReservedFlagsSet(2),
        ChunkError::InvalidBucket(9),
        ChunkError::InvalidStoredLength,
        ChunkError::PlaintextTooLarge(1),
        ChunkError::NonZeroPadding,
        ChunkError::NonceMismatch,
        ChunkError::ChunkIdMismatch,
        ChunkError::ChunkRefOutOfBounds,
        ChunkError::Crypto(CryptoError::AeadAuthFailed),
    ];
    for e in all {
        let prefix = format!("ALPHA-E-{}-{:03}:", e.area(), e.code());
        assert!(e.to_string().starts_with(&prefix), "{e}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn prop_ranges_cover_input(len in 0usize..(3 * 1024 * 1024), seed in any::<u32>()) {
        let data = xof(&format!("alpha/test/prop-{seed}"), len);
        let ranges = FastCdc::new().chunk_ranges(&data);
        let mut pos = 0;
        for (i, r) in ranges.iter().enumerate() {
            prop_assert_eq!(r.start, pos);
            prop_assert!(r.end - r.start <= MAX_CHUNK_SIZE);
            if i + 1 < ranges.len() { prop_assert!(r.end - r.start >= MIN_CHUNK_SIZE); }
            pos = r.end;
        }
        prop_assert_eq!(pos, len);
    }

    #[test]
    fn prop_seal_open_roundtrip(len in 0usize..200_000, seed in any::<u32>()) {
        let k = keys(6);
        let pt = xof(&format!("alpha/test/prop-seal-{seed}"), len);
        let s = seal_chunk(&k.dedup_secret, &k.blind_id_key, &pt, false).unwrap();
        let opened = open_chunk(&s.chunk_ref, &s.stored).unwrap();
        prop_assert_eq!(opened.expose_plaintext(), &pt);
    }
}
