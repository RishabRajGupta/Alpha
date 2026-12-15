//! P0-4 Canonical CBOR Codec tests (RFC 8949 §4.2.1, `docs/protocols/format-v1.md` §2).

#![cfg(not(target_arch = "wasm32"))]

use alpha_format::{
    decode_canonical, encode_canonical, is_nfc_str, validate_nfc_name, CborValue, FormatError,
    IntMap, MAX_ARRAY_LEN, MAX_BYTE_STRING_LEN, MAX_NESTING_DEPTH,
};
use proptest::prelude::*;
use unicode_normalization::UnicodeNormalization;

fn arb_nfc_string() -> impl Strategy<Value = String> {
    any::<String>().prop_map(|s| s.nfc().collect::<String>())
}

fn arb_cbor_value() -> impl Strategy<Value = CborValue> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(CborValue::Unsigned),
        any::<u64>().prop_map(CborValue::Negative),
        prop::collection::vec(any::<u8>(), 0..64).prop_map(CborValue::Bytes),
        arb_nfc_string().prop_map(CborValue::Text),
        any::<bool>().prop_map(CborValue::Bool),
        Just(CborValue::Null),
    ];

    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..8).prop_map(CborValue::Array),
            prop::collection::vec((inner.clone(), inner), 0..8).prop_map(|pairs| {
                // Deduplicate keys by canonical encoding so generated values are valid maps.
                let mut unique: Vec<(Vec<u8>, CborValue, CborValue)> = Vec::new();
                for (k, v) in pairs {
                    if let Ok(enc_k) = encode_canonical(&k) {
                        if !unique.iter().any(|(ek, _, _)| ek == &enc_k) {
                            unique.push((enc_k, k, v));
                        }
                    } else {
                        // Before encode_canonical is implemented, preserve distinct items by Eq.
                        if !unique.iter().any(|(_, uk, _)| uk == &k) {
                            unique.push((Vec::new(), k, v));
                        }
                    }
                }
                CborValue::Map(unique.into_iter().map(|(_, k, v)| (k, v)).collect())
            }),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_canonical_cbor_roundtrip_and_idempotent(val in arb_cbor_value()) {
        let bytes1 = encode_canonical(&val).expect("canonical encode must succeed");
        let decoded = decode_canonical(&bytes1).expect("canonical decode must succeed");
        let bytes2 = encode_canonical(&decoded).expect("second encode must succeed");
        prop_assert_eq!(&bytes1, &bytes2, "canonical CBOR encoding must be byte-idempotent");
        let decoded2 = decode_canonical(&bytes2).expect("second decode must succeed");
        prop_assert_eq!(decoded, decoded2);
    }

    #[test]
    fn prop_unsigned_shortest_integer_roundtrip(n in any::<u64>()) {
        let v = CborValue::Unsigned(n);
        let enc = encode_canonical(&v).unwrap();
        let expected_len = match n {
            0..=23 => 1,
            24..=0xff => 2,
            0x100..=0xffff => 3,
            0x1_0000..=0xffff_ffff => 5,
            _ => 9,
        };
        prop_assert_eq!(enc.len(), expected_len);
        prop_assert_eq!(decode_canonical(&enc).unwrap(), v);
    }
}

#[test]
fn rejects_non_shortest_integers_and_lengths() {
    let cases: &[(&[u8], &str)] = &[
        (&[0x18, 0x00], "u8 encoding of 0"),
        (&[0x18, 0x17], "u8 encoding of 23"),
        (&[0x19, 0x00, 0x18], "u16 encoding of 24"),
        (&[0x19, 0x00, 0xff], "u16 encoding of 255"),
        (&[0x1a, 0x00, 0x00, 0x01, 0x00], "u32 encoding of 256"),
        (&[0x1a, 0x00, 0x00, 0xff, 0xff], "u32 encoding of 65535"),
        (
            &[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
            "u64 encoding of u32::MAX",
        ),
        (&[0x38, 0x00], "non-shortest negative -1"),
        (&[0x39, 0x00, 0x20], "non-shortest negative -33"),
        (&[0x58, 0x01, 0xaa], "non-shortest 1-byte bstr length"),
        (&[0x78, 0x01, b'a'], "non-shortest 1-byte tstr length"),
        (&[0x98, 0x01, 0x00], "non-shortest 1-item array length"),
        (&[0xb8, 0x01, 0x00, 0x01], "non-shortest 1-entry map length"),
    ];

    for (bytes, label) in cases {
        assert_eq!(
            decode_canonical(bytes),
            Err(FormatError::NonShortestInteger),
            "must reject {label}"
        );
    }
}

#[test]
fn rejects_unsorted_map_keys_and_enforces_rfc8949_4_2_1_bytewise_order() {
    // {1: 0, 0: 0} -> unsorted unsigned keys
    assert_eq!(
        decode_canonical(&[0xa2, 0x01, 0x00, 0x00, 0x00]),
        Err(FormatError::UnsortedMapKeys)
    );

    // RFC 8949 §4.2.1 bytewise lexicographic vs §4.2.3 length-first:
    // 100 encodes as [0x18, 0x64] (2 bytes); -1 encodes as [0x20] (1 byte).
    // Bytewise lexicographic: [0x18, 0x64] < [0x20] because 0x18 < 0x20!
    // Therefore {100: true, -1: true} is canonical, while {-1: true, 100: true} is unsorted!
    let canonical_421 = [0xa2, 0x18, 0x64, 0xf5, 0x20, 0xf5];
    let decoded = decode_canonical(&canonical_421).expect("RFC 8949 §4.2.1 order must be accepted");
    assert_eq!(encode_canonical(&decoded).unwrap(), canonical_421);

    let non_canonical_423 = [0xa2, 0x20, 0xf5, 0x18, 0x64, 0xf5];
    assert_eq!(
        decode_canonical(&non_canonical_423),
        Err(FormatError::UnsortedMapKeys)
    );

    // Encoder sorts unsorted input maps into canonical §4.2.1 order automatically.
    let unsorted_ast = CborValue::Map(vec![
        (CborValue::from_i64(-1), CborValue::Bool(true)),
        (CborValue::Unsigned(100), CborValue::Bool(true)),
    ]);
    assert_eq!(encode_canonical(&unsorted_ast).unwrap(), canonical_421);
}

#[test]
fn rejects_duplicate_map_keys_on_decode_and_encode() {
    // {0: 1, 0: 2}
    assert_eq!(
        decode_canonical(&[0xa2, 0x00, 0x01, 0x00, 0x02]),
        Err(FormatError::DuplicateMapKey)
    );

    // {"k": 1, "k": 2}
    assert_eq!(
        decode_canonical(&[0xa2, 0x61, b'k', 0x01, 0x61, b'k', 0x02]),
        Err(FormatError::DuplicateMapKey)
    );

    let dup_ast = CborValue::Map(vec![
        (CborValue::Unsigned(10), CborValue::Unsigned(1)),
        (CborValue::Unsigned(10), CborValue::Unsigned(2)),
    ]);
    assert_eq!(
        encode_canonical(&dup_ast),
        Err(FormatError::DuplicateMapKey)
    );
}

#[test]
fn rejects_floats_and_unsupported_simple_values() {
    let float_cases: &[&[u8]] = &[
        &[0xf9, 0x00, 0x00],                                     // f16 0.0
        &[0xf9, 0x3c, 0x00],                                     // f16 1.0
        &[0xfa, 0x3f, 0x80, 0x00, 0x00],                         // f32 1.0
        &[0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // f64 1.0
        &[0x81, 0xf9, 0x7e, 0x00],                               // nested f16 NaN
    ];
    for bytes in float_cases {
        assert_eq!(decode_canonical(bytes), Err(FormatError::FloatForbidden));
    }

    // Simple values other than false (0xf4), true (0xf5), null (0xf6) are forbidden.
    assert_eq!(
        decode_canonical(&[0xf7]), // undefined
        Err(FormatError::UnsupportedSimpleValue)
    );
    assert_eq!(
        decode_canonical(&[0xe0]), // simple(0)
        Err(FormatError::UnsupportedSimpleValue)
    );
    assert_eq!(
        decode_canonical(&[0xf8, 0x20]), // simple(32)
        Err(FormatError::UnsupportedSimpleValue)
    );
}

#[test]
fn rejects_cbor_tags() {
    let tag_cases: &[&[u8]] = &[
        &[0xc0, 0x60],             // tag 0 (date string)
        &[0xc1, 0x00],             // tag 1 (epoch timestamp)
        &[0xc2, 0x41, 0x01],       // tag 2 (positive bignum)
        &[0xd9, 0xd9, 0xf7, 0x00], // tag 55799 (self-described CBOR)
        &[0x81, 0xc1, 0x18, 0x2a], // tag nested in array
    ];
    for bytes in tag_cases {
        assert_eq!(decode_canonical(bytes), Err(FormatError::TagForbidden));
    }
}

#[test]
fn rejects_indefinite_length_items_and_trailing_bytes() {
    let indef_cases: &[&[u8]] = &[
        &[0x5f, 0x41, 0x00, 0xff], // indefinite bstr
        &[0x7f, 0x61, b'a', 0xff], // indefinite tstr
        &[0x9f, 0x01, 0x02, 0xff], // indefinite array
        &[0xbf, 0x00, 0x01, 0xff], // indefinite map
        &[0xff],                   // bare break
    ];
    for bytes in indef_cases {
        assert_eq!(decode_canonical(bytes), Err(FormatError::IndefiniteLength));
    }

    // Trailing bytes after valid root item
    assert_eq!(
        decode_canonical(&[0x01, 0x00]),
        Err(FormatError::TrailingBytes)
    );
}

#[test]
fn rejects_non_nfc_utf8_text_in_names_and_cbor_strings() {
    // Decomposed "e\u{0301}" (NFD: 'e' + COMBINING ACUTE ACCENT, UTF-8: 65 cc 81)
    let nfd = "e\u{0301}";
    // Precomposed "\u{00e9}" (NFC: 'é', UTF-8: c3 a9)
    let nfc = "\u{00e9}";

    assert!(!is_nfc_str(nfd));
    assert!(is_nfc_str(nfc));
    assert_eq!(validate_nfc_name(nfd), Err(FormatError::NonNfcText));
    assert_eq!(validate_nfc_name(nfc), Ok(()));

    // Wire CBOR text string of length 3 containing NFD "e\u{0301}"
    let wire_nfd = [0x63, 0x65, 0xcc, 0x81];
    assert_eq!(decode_canonical(&wire_nfd), Err(FormatError::NonNfcText));

    // Encoding non-NFC CborValue::Text is also rejected
    assert_eq!(
        encode_canonical(&CborValue::Text(nfd.to_owned())),
        Err(FormatError::NonNfcText)
    );

    // Wire CBOR text string containing NFC "\u{00e9}" succeeds
    let wire_nfc = [0x62, 0xc3, 0xa9];
    assert_eq!(
        decode_canonical(&wire_nfc),
        Ok(CborValue::Text(nfc.to_owned()))
    );

    // Invalid UTF-8 in CBOR text string is rejected
    assert_eq!(
        decode_canonical(&[0x62, 0xc3, 0x28]),
        Err(FormatError::InvalidUtf8)
    );
}

#[test]
fn rejects_unknown_required_keys_below_100_and_ignores_unknown_optional_keys_from_100() {
    // Known keys: 0, 1, 2, 10, 100. Unknown key 99 (< 100) MUST be rejected.
    let with_unknown_required = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Unsigned(1)),
        (CborValue::Unsigned(1), CborValue::Unsigned(0)),
        (CborValue::Unsigned(2), CborValue::Unsigned(1)),
        (CborValue::Unsigned(10), CborValue::Unsigned(42)),
        (CborValue::Unsigned(99), CborValue::Bool(true)),
    ]);
    let err = IntMap::from_cbor(with_unknown_required, &[0, 1, 2, 10, 100]).unwrap_err();
    assert_eq!(err, FormatError::UnknownRequiredKey(99));

    // Unknown envelope key 9 (< 100) MUST also be rejected.
    let with_unknown_envelope = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Unsigned(1)),
        (CborValue::Unsigned(9), CborValue::Null),
    ]);
    assert_eq!(
        IntMap::from_cbor(with_unknown_envelope, &[0]).unwrap_err(),
        FormatError::UnknownRequiredKey(9)
    );

    // Unknown optional/extension keys >= 100 (101, 999, 1000) MUST be silently ignored.
    let with_unknown_optional = CborValue::Map(vec![
        (CborValue::Unsigned(0), CborValue::Unsigned(1)),
        (CborValue::Unsigned(10), CborValue::Unsigned(42)),
        (
            CborValue::Unsigned(101),
            CborValue::Text("future-opt".to_owned()),
        ),
        (
            CborValue::Unsigned(999),
            CborValue::Array(vec![CborValue::Null]),
        ),
        (CborValue::Unsigned(1000), CborValue::Bytes(vec![1, 2, 3])),
    ]);
    let parsed = IntMap::from_cbor(with_unknown_optional, &[0, 10]).expect("keys >= 100 ignored");
    assert_eq!(parsed.get(0), Some(&CborValue::Unsigned(1)));
    assert_eq!(parsed.get(10), Some(&CborValue::Unsigned(42)));
    assert_eq!(parsed.get(101), None);
    assert_eq!(parsed.get(1000), None);
}

#[test]
fn enforces_nesting_depth_limit_32() {
    assert_eq!(MAX_NESTING_DEPTH, 32);

    // Depth 32 nested 1-element arrays: 32 x 0x81 followed by scalar 0x00 -> accepted
    let mut ok_bytes = vec![0x81; MAX_NESTING_DEPTH];
    ok_bytes.push(0x00);
    let val32 = decode_canonical(&ok_bytes).expect("depth 32 must be accepted");
    assert_eq!(encode_canonical(&val32).unwrap(), ok_bytes);

    // Depth 33 nested 1-element arrays -> rejected
    let mut too_deep = vec![0x81; MAX_NESTING_DEPTH + 1];
    too_deep.push(0x00);
    assert_eq!(
        decode_canonical(&too_deep),
        Err(FormatError::DepthLimitExceeded)
    );
    assert_eq!(
        encode_canonical(&CborValue::Array(vec![val32])),
        Err(FormatError::DepthLimitExceeded)
    );

    // Adversarial 5,000-deep nesting must fail cleanly without stack overflow
    let mut adversarial = vec![0x81; 5_000];
    adversarial.push(0x00);
    assert_eq!(
        decode_canonical(&adversarial),
        Err(FormatError::DepthLimitExceeded)
    );
}

#[test]
fn enforces_array_length_limit_1_000_000() {
    assert_eq!(MAX_ARRAY_LEN, 1_000_000);

    // Malicious 5-byte CBOR header claiming array length 1,000,001 (0x000f4241)
    let over_limit_header = [0x9a, 0x00, 0x0f, 0x42, 0x41];
    assert_eq!(
        decode_canonical(&over_limit_header),
        Err(FormatError::ArrayTooLarge(1_000_001))
    );

    // Malicious 9-byte CBOR header claiming array length u64::MAX must not OOM
    let huge_header = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        decode_canonical(&huge_header),
        Err(FormatError::ArrayTooLarge(u64::MAX))
    );

    // Encoder also rejects arrays > 1,000,000
    let too_many = CborValue::Array(vec![CborValue::Null; MAX_ARRAY_LEN + 1]);
    assert_eq!(
        encode_canonical(&too_many),
        Err(FormatError::ArrayTooLarge((MAX_ARRAY_LEN + 1) as u64))
    );
}

#[test]
fn enforces_byte_string_limit_8_mib() {
    assert_eq!(MAX_BYTE_STRING_LEN, 8 * 1024 * 1024);

    // Exact 8 MiB byte string succeeds
    let exact_max = CborValue::Bytes(vec![0x5a; MAX_BYTE_STRING_LEN]);
    let encoded = encode_canonical(&exact_max).expect("exact 8 MiB bstr must encode");
    let decoded = decode_canonical(&encoded).expect("exact 8 MiB bstr must decode");
    assert_eq!(decoded, exact_max);

    // 8 MiB + 1 byte rejected on encode
    let over_max = CborValue::Bytes(vec![0x5a; MAX_BYTE_STRING_LEN + 1]);
    assert_eq!(
        encode_canonical(&over_max),
        Err(FormatError::ByteStringTooLarge(
            (MAX_BYTE_STRING_LEN + 1) as u64
        ))
    );

    // Malicious 5-byte CBOR header claiming 8 MiB + 1 (0x00800001) rejected without OOM
    let over_max_header = [0x5a, 0x00, 0x80, 0x00, 0x01];
    assert_eq!(
        decode_canonical(&over_max_header),
        Err(FormatError::ByteStringTooLarge(8_388_609))
    );
}
