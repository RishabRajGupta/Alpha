//! P0-3 tests: Known-Answer Tests (KATs) for BLAKE3, HKDF-SHA256,
//! XChaCha20-Poly1305, Ed25519 (strict), X25519, and Argon2id; negative tests for
//! malleated Ed25519 signatures, small-order keys, wrong AAD, non-contributory DH,
//! domain-separation collisions, and unsupported suite IDs; trait injection tests
//! for `Clock` and `Rng`.

use alpha_crypto::{
    aead_decrypt, aead_encrypt, aead_encrypt_slice, argon2id_derive_key, blake3_derive_key,
    blake3_hash, blake3_keyed, build_signing_input, compute_audit_answer, derive_chunk_content_key,
    derive_chunk_id, derive_chunk_nonce, derive_epoch_keys, domains, ed25519_generate,
    ed25519_public_key, ed25519_sign_domain, ed25519_sign_raw, ed25519_verify_domain_strict,
    ed25519_verify_raw_strict, hkdf_sha256, hkdf_sha256_32, random_nonce, x25519_diffie_hellman,
    x25519_generate, x25519_public_key, Argon2idParams, Clock, CryptoError, EpochSecret, Plaintext,
    Rng, SecretKey, SUITE_ID_V1,
};

fn decode_hex(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, rem) = clean.as_chunks::<2>();
    assert!(rem.is_empty(), "hex length must be even");
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_ch, lo_ch] in pairs {
        let hi = hex_nibble(hi_ch);
        let lo = hex_nibble(lo_ch);
        out.push((hi << 4) | lo);
    }
    out
}

fn decode_hex_arr<const N: usize>(hex: &str) -> [u8; N] {
    let v = decode_hex(hex);
    assert_eq!(v.len(), N);
    let mut arr = [0u8; N];
    arr.copy_from_slice(&v);
    arr
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte"),
    }
}

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

struct SeededTestRng(u64);
impl Rng for SeededTestRng {
    fn fill(&mut self, buf: &mut [u8]) {
        for slot in buf.iter_mut() {
            // SplitMix64 stream for deterministic test-only byte filling.
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            *slot = (z & 0xff) as u8;
        }
    }
}

fn check_blake3_kats_and_chunk_derivations() -> Result<(), CryptoError> {
    // Official BLAKE3 spec vectors (independently verified against pure-Python spec).
    assert_eq!(
        blake3_hash(b""),
        decode_hex_arr::<32>("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    );
    assert_eq!(
        blake3_hash(b"abc"),
        decode_hex_arr::<32>("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
    );

    let key = b"whats the Elvish word for friend";
    assert_eq!(
        blake3_keyed(key, b"abc"),
        decode_hex_arr::<32>("157f8b4b104070014ab0b3b7aff364f794e010e92b1c976318e892f380b53406")
    );

    let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    assert_eq!(
        blake3_derive_key(ctx, b"abc"),
        decode_hex_arr::<32>("221c3923b5f3358d596e6cbad6c20c2c63df740e7dc46a8f9ebab07d460ba827")
    );

    // Format v1 §4 chunk content key, synthetic nonce (ADR-0001), blinded chunk ID, and audit answer.
    let es = EpochSecret::from_bytes([0x42u8; 32]);
    let project_id = [0x11u8; 16];
    let epoch_keys = derive_epoch_keys(SUITE_ID_V1, &es, &project_id)?;

    let pt_hash = blake3_hash(b"alpha chunk payload");
    let ck1 = derive_chunk_content_key(&epoch_keys.dedup_secret, &pt_hash);
    let ck2 = derive_chunk_content_key(&epoch_keys.dedup_secret, &pt_hash);
    assert_eq!(ck1, ck2);

    let mut expected_ck_input = Vec::from(domains::CHUNK_KEY.as_bytes());
    expected_ck_input.extend_from_slice(&pt_hash);
    assert_eq!(
        *ck1.expose_secret(),
        blake3_keyed(epoch_keys.dedup_secret.expose_secret(), &expected_ck_input)
    );

    let nonce = derive_chunk_nonce(&ck1);
    let full_nonce_hash = blake3_keyed(ck1.expose_secret(), domains::CHUNK_NONCE.as_bytes());
    assert_eq!(nonce, full_nonce_hash[..24]);

    let fake_stored_chunk = b"ALP1\x01\x00\x00\x01\x00\x00stored-bytes";
    let chunk_id = derive_chunk_id(&epoch_keys.blind_id_key, fake_stored_chunk);
    assert_eq!(
        chunk_id,
        blake3_keyed(epoch_keys.blind_id_key.expose_secret(), fake_stored_chunk)
    );

    let challenge_nonce = [0x7au8; 32];
    let answer = compute_audit_answer(&challenge_nonce, fake_stored_chunk);
    let mut expected_audit_input = Vec::from(domains::AUDIT_ANSWER.as_bytes());
    expected_audit_input.extend_from_slice(fake_stored_chunk);
    assert_eq!(
        answer,
        blake3_keyed(&challenge_nonce, &expected_audit_input)
    );
    Ok(())
}

fn check_hkdf_sha256_kats_and_epoch_hierarchy() -> Result<(), CryptoError> {
    // RFC 5869 Appendix A.1 (Test Case 1).
    let ikm = [0x0bu8; 22];
    let salt = decode_hex("000102030405060708090a0b0c");
    let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
    let expected_42 = decode_hex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );

    let mut out = [0u8; 42];
    hkdf_sha256(&ikm, &salt, &info, &mut out)?;
    assert_eq!(&out[..], expected_42.as_slice());

    let key32 = hkdf_sha256_32(&ikm, &salt, &info)?;
    assert_eq!(key32.expose_secret().as_slice(), &expected_42[..32]);

    // RFC 5869 Appendix A.3 (Test Case 3: zero-length salt and info).
    let expected_tc3 = decode_hex(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
    let mut out_tc3 = [0u8; 42];
    hkdf_sha256(&ikm, &[], &[], &mut out_tc3)?;
    assert_eq!(&out_tc3[..], expected_tc3.as_slice());

    // Oversized HKDF output (> 255 * 32 = 8160) must return InvalidHkdfLength.
    let mut too_big = vec![0u8; 8161];
    assert_eq!(
        hkdf_sha256(&ikm, &salt, &info, &mut too_big),
        Err(CryptoError::InvalidHkdfLength)
    );

    // Format v1 §4 epoch key derivation & suite agility.
    let es = EpochSecret::from_bytes([0x99u8; 32]);
    let project_id = [0x24u8; 16];
    let ek = derive_epoch_keys(SUITE_ID_V1, &es, &project_id)?;

    assert_ne!(
        ek.metadata_key.expose_secret(),
        ek.dedup_secret.expose_secret()
    );
    assert_ne!(
        ek.metadata_key.expose_secret(),
        ek.blind_id_key.expose_secret()
    );
    assert_ne!(
        ek.dedup_secret.expose_secret(),
        ek.blind_id_key.expose_secret()
    );

    let expected_meta = hkdf_sha256_32(es.expose_secret(), &project_id, b"alpha/v1/metadata-key")?;
    let expected_dedup = hkdf_sha256_32(es.expose_secret(), &project_id, b"alpha/v1/dedup-secret")?;
    let expected_blind = hkdf_sha256_32(es.expose_secret(), &project_id, b"alpha/v1/blind-id-key")?;
    assert_eq!(
        ek.metadata_key.expose_secret(),
        expected_meta.expose_secret()
    );
    assert_eq!(
        ek.dedup_secret.expose_secret(),
        expected_dedup.expose_secret()
    );
    assert_eq!(
        ek.blind_id_key.expose_secret(),
        expected_blind.expose_secret()
    );

    assert!(matches!(
        derive_epoch_keys(2, &es, &project_id),
        Err(CryptoError::UnsupportedSuite(2))
    ));
    Ok(())
}

fn check_xchacha20poly1305_kat_and_wrong_aad_rejected() -> Result<(), CryptoError> {
    // draft-irtf-cfrg-xchacha Appendix A.1 test vector.
    let key =
        decode_hex_arr::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = decode_hex_arr::<24>("404142434445464748494a4b4c4d4e4f5051525354555657");
    let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
    let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct_and_tag = decode_hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
         21f9664c97637da9768812f615c68b13b52e\
         c0875924c1c7987947deafd8780acf49",
    );

    let pt = Plaintext::new(msg.to_vec());
    let ct = aead_encrypt(SUITE_ID_V1, &key, &nonce, &aad, &pt)?;
    assert_eq!(ct, expected_ct_and_tag);

    let ct_slice = aead_encrypt_slice(SUITE_ID_V1, &key, &nonce, &aad, msg)?;
    assert_eq!(ct_slice, expected_ct_and_tag);

    let decrypted = aead_decrypt(SUITE_ID_V1, &key, &nonce, &aad, &ct)?;
    assert_eq!(decrypted.expose_plaintext().as_slice(), &msg[..]);

    // Wrong AAD must be rejected (bit flip, empty, extension).
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &nonce, &bad_aad, &ct),
        Err(CryptoError::AeadAuthFailed)
    ));
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &nonce, &[], &ct),
        Err(CryptoError::AeadAuthFailed)
    ));
    let mut extended_aad = aad.clone();
    extended_aad.push(0x00);
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &nonce, &extended_aad, &ct),
        Err(CryptoError::AeadAuthFailed)
    ));

    // Tampered ciphertext byte and tampered Poly1305 tag byte must be rejected.
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 0x80;
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &nonce, &aad, &bad_ct),
        Err(CryptoError::AeadAuthFailed)
    ));
    let mut bad_tag = ct.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &nonce, &aad, &bad_tag),
        Err(CryptoError::AeadAuthFailed)
    ));

    // Wrong key, wrong nonce, and unsupported suite ID must fail closed.
    let mut bad_key = key;
    bad_key[31] ^= 0x01;
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &bad_key, &nonce, &aad, &ct),
        Err(CryptoError::AeadAuthFailed)
    ));
    let mut bad_nonce = nonce;
    bad_nonce[23] ^= 0x01;
    assert!(matches!(
        aead_decrypt(SUITE_ID_V1, &key, &bad_nonce, &aad, &ct),
        Err(CryptoError::AeadAuthFailed)
    ));
    assert_eq!(
        aead_encrypt(99, &key, &nonce, &aad, &pt),
        Err(CryptoError::UnsupportedSuite(99))
    );
    assert!(matches!(
        aead_decrypt(99, &key, &nonce, &aad, &ct),
        Err(CryptoError::UnsupportedSuite(99))
    ));
    Ok(())
}

fn check_ed25519_strict_kats_malleability_and_domain_separation() -> Result<(), CryptoError> {
    // RFC 8032 §7.1 Test 1 (empty message).
    let sk1 = SecretKey::from_bytes(decode_hex_arr::<32>(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let expected_pk1 =
        decode_hex_arr::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let expected_sig1 = decode_hex_arr::<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    assert_eq!(ed25519_public_key(&sk1), expected_pk1);
    let sig1 = ed25519_sign_raw(&sk1, b"");
    assert_eq!(sig1, expected_sig1);
    ed25519_verify_raw_strict(&expected_pk1, b"", &sig1)?;

    // RFC 8032 §7.1 Test 2 (1-byte message 0x72).
    let sk2 = SecretKey::from_bytes(decode_hex_arr::<32>(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ));
    let expected_pk2 =
        decode_hex_arr::<32>("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
    let expected_sig2 = decode_hex_arr::<64>(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    assert_eq!(ed25519_public_key(&sk2), expected_pk2);
    assert_eq!(ed25519_sign_raw(&sk2, &[0x72]), expected_sig2);
    ed25519_verify_raw_strict(&expected_pk2, &[0x72], &expected_sig2)?;

    // Malleated signature: S' = S + L (< 2^256) for RFC 8032 Test 1 MUST be rejected!
    let malleated_sig1 = decode_hex_arr::<64>(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         4c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b",
    );
    assert_eq!(
        ed25519_verify_raw_strict(&expected_pk1, b"", &malleated_sig1),
        Err(CryptoError::SignatureInvalid)
    );

    // Small-order identity public key [1, 0, ..., 0] + trivial (R = identity, S = 0)
    // forgery MUST be rejected by strict verification.
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;
    let mut trivial_forgery = [0u8; 64];
    trivial_forgery[0] = 1;
    assert_eq!(
        ed25519_verify_raw_strict(&identity_point, b"any body", &trivial_forgery),
        Err(CryptoError::SignatureInvalid)
    );

    // Format v1 §3 domain-separated signing:
    // input = domain_string_utf8 || 0x00 || suite_id_u16_big_endian || canonical_cbor(body)
    let body = b"\xa3\x00\x01\x01\x00\x02\x03";
    let built = build_signing_input(domains::SIG_SNAPSHOT, SUITE_ID_V1, body)?;
    let mut expected_input = Vec::from(b"alpha/v1/sig/snapshot".as_slice());
    expected_input.push(0x00);
    expected_input.extend_from_slice(&1u16.to_be_bytes());
    expected_input.extend_from_slice(body);
    assert_eq!(built, expected_input);

    let dom_sig = ed25519_sign_domain(SUITE_ID_V1, domains::SIG_SNAPSHOT, &sk1, body)?;
    ed25519_verify_domain_strict(
        SUITE_ID_V1,
        domains::SIG_SNAPSHOT,
        &expected_pk1,
        body,
        &dom_sig,
    )?;

    // Cross-domain replay (Snapshot signature verified as Approval / RefLog / Membership) MUST fail!
    for wrong_domain in [
        domains::SIG_APPROVAL,
        domains::SIG_REFLOG_AUTHOR,
        domains::SIG_MEMBERSHIP,
        domains::SIG_POLICY,
        domains::SIG_NODECERT,
    ] {
        assert_eq!(
            ed25519_verify_domain_strict(SUITE_ID_V1, wrong_domain, &expected_pk1, body, &dom_sig),
            Err(CryptoError::SignatureInvalid),
            "signature from snapshot domain must never verify under {wrong_domain}"
        );
    }

    // Malleating a domain-separated signature (adding group order L to S) MUST also fail!
    let malleated_dom_sig = add_ed25519_group_order_l(&dom_sig);
    assert_eq!(
        ed25519_verify_domain_strict(
            SUITE_ID_V1,
            domains::SIG_SNAPSHOT,
            &expected_pk1,
            body,
            &malleated_dom_sig
        ),
        Err(CryptoError::SignatureInvalid)
    );

    // Invalid domains (empty or containing interior NUL) and unsupported suites fail closed.
    assert_eq!(
        ed25519_sign_domain(SUITE_ID_V1, "", &sk1, body),
        Err(CryptoError::InvalidDomain)
    );
    assert_eq!(
        ed25519_sign_domain(SUITE_ID_V1, "alpha/v1/sig/bad\0domain", &sk1, body),
        Err(CryptoError::InvalidDomain)
    );
    assert_eq!(
        ed25519_sign_domain(7, domains::SIG_SNAPSHOT, &sk1, body),
        Err(CryptoError::UnsupportedSuite(7))
    );
    Ok(())
}

/// Adds the Ed25519 prime-order subgroup order `L` to the little-endian `S` half
/// of a canonical 64-byte signature to produce a non-canonical `S + L` malleation.
fn add_ed25519_group_order_l(sig: &[u8; 64]) -> [u8; 64] {
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut out = *sig;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(L_LE[i]) + carry;
        out[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "canonical S + L always fits in 256 bits");
    out
}

fn check_x25519_kats_and_low_order_rejection() -> Result<(), CryptoError> {
    // RFC 7748 §6.1 Test Vector 1.
    let scalar1 = SecretKey::from_bytes(decode_hex_arr::<32>(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
    ));
    let u_coord1 =
        decode_hex_arr::<32>("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    let expected_shared1 =
        decode_hex_arr::<32>("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    let shared1 = x25519_diffie_hellman(SUITE_ID_V1, &scalar1, &u_coord1)?;
    assert_eq!(shared1.expose_secret(), &expected_shared1);

    // RFC 7748 §6.2 Alice-Bob Diffie-Hellman key exchange.
    let alice_sk = SecretKey::from_bytes(decode_hex_arr::<32>(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let expected_alice_pk =
        decode_hex_arr::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_sk = SecretKey::from_bytes(decode_hex_arr::<32>(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let expected_bob_pk =
        decode_hex_arr::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let expected_ab_shared =
        decode_hex_arr::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let alice_pk = x25519_public_key(&alice_sk);
    let bob_pk = x25519_public_key(&bob_sk);
    assert_eq!(alice_pk, expected_alice_pk);
    assert_eq!(bob_pk, expected_bob_pk);

    let ab = x25519_diffie_hellman(SUITE_ID_V1, &alice_sk, &bob_pk)?;
    let ba = x25519_diffie_hellman(SUITE_ID_V1, &bob_sk, &alice_pk)?;
    assert_eq!(ab.expose_secret(), &expected_ab_shared);
    assert_eq!(ab, ba);

    // All-zero low-order public key MUST be rejected as non-contributory.
    let zero_pk = [0u8; 32];
    assert_eq!(
        x25519_diffie_hellman(SUITE_ID_V1, &alice_sk, &zero_pk),
        Err(CryptoError::NonContributoryKeyAgreement)
    );
    assert_eq!(
        x25519_diffie_hellman(3, &alice_sk, &bob_pk),
        Err(CryptoError::UnsupportedSuite(3))
    );
    Ok(())
}

fn check_argon2id_kat_and_validation() -> Result<(), CryptoError> {
    // Official PHC Argon2id v19 (0x13) reference vector:
    // $argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc
    let passphrase = Plaintext::new(b"password".to_vec());
    let salt = b"somesalt";
    let params = Argon2idParams {
        m_cost_kib: 65_536,
        t_cost: 2,
        p_cost: 1,
    };
    let derived = argon2id_derive_key(SUITE_ID_V1, &passphrase, salt, params)?;
    let expected =
        decode_hex_arr::<32>("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
    assert_eq!(derived.expose_secret(), &expected);

    // Invalid parameters (t_cost = 0, short salt < 8 bytes, bad suite) fail closed.
    let bad_params = Argon2idParams {
        m_cost_kib: 64,
        t_cost: 0,
        p_cost: 1,
    };
    assert_eq!(
        argon2id_derive_key(SUITE_ID_V1, &passphrase, salt, bad_params),
        Err(CryptoError::Argon2Failed)
    );
    assert_eq!(
        argon2id_derive_key(SUITE_ID_V1, &passphrase, b"short", params),
        Err(CryptoError::Argon2Failed)
    );
    assert_eq!(
        argon2id_derive_key(5, &passphrase, salt, params),
        Err(CryptoError::UnsupportedSuite(5))
    );
    Ok(())
}

fn check_injected_clock_and_rng_determinism() {
    let clock = FixedClock(1_765_823_000_000);
    assert_eq!(clock.now_ms(), 1_765_823_000_000);

    let mut rng_a = SeededTestRng(0xCAFE_BABE_1234_5678);
    let mut rng_b = SeededTestRng(0xCAFE_BABE_1234_5678);

    let (ed_sk_a, ed_pk_a) = ed25519_generate(&mut rng_a);
    let (ed_sk_b, ed_pk_b) = ed25519_generate(&mut rng_b);
    assert_eq!(ed_sk_a, ed_sk_b);
    assert_eq!(ed_pk_a, ed_pk_b);

    let (x_sk_a, x_pk_a) = x25519_generate(&mut rng_a);
    let (x_sk_b, x_pk_b) = x25519_generate(&mut rng_b);
    assert_eq!(x_sk_a, x_sk_b);
    assert_eq!(x_pk_a, x_pk_b);

    let nonce_a = random_nonce(&mut rng_a);
    let nonce_b = random_nonce(&mut rng_b);
    assert_eq!(nonce_a, nonce_b);
    assert_ne!(nonce_a, [0u8; 24]);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn blake3_kats_and_chunk_derivations() -> Result<(), CryptoError> {
        check_blake3_kats_and_chunk_derivations()
    }

    #[test]
    fn hkdf_sha256_kats_and_epoch_hierarchy() -> Result<(), CryptoError> {
        check_hkdf_sha256_kats_and_epoch_hierarchy()
    }

    #[test]
    fn xchacha20poly1305_kat_and_wrong_aad_rejected() -> Result<(), CryptoError> {
        check_xchacha20poly1305_kat_and_wrong_aad_rejected()
    }

    #[test]
    fn ed25519_strict_kats_malleability_and_domain_separation() -> Result<(), CryptoError> {
        check_ed25519_strict_kats_malleability_and_domain_separation()
    }

    #[test]
    fn x25519_kats_and_low_order_rejection() -> Result<(), CryptoError> {
        check_x25519_kats_and_low_order_rejection()
    }

    #[test]
    fn argon2id_kat_and_validation() -> Result<(), CryptoError> {
        check_argon2id_kat_and_validation()
    }

    #[test]
    fn injected_clock_and_rng_determinism() {
        check_injected_clock_and_rng_determinism();
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn blake3_kats_and_chunk_derivations_wasm() {
        assert!(check_blake3_kats_and_chunk_derivations().is_ok());
    }

    #[wasm_bindgen_test]
    fn hkdf_sha256_kats_and_epoch_hierarchy_wasm() {
        assert!(check_hkdf_sha256_kats_and_epoch_hierarchy().is_ok());
    }

    #[wasm_bindgen_test]
    fn xchacha20poly1305_kat_and_wrong_aad_rejected_wasm() {
        assert!(check_xchacha20poly1305_kat_and_wrong_aad_rejected().is_ok());
    }

    #[wasm_bindgen_test]
    fn ed25519_strict_kats_malleability_and_domain_separation_wasm() {
        assert!(check_ed25519_strict_kats_malleability_and_domain_separation().is_ok());
    }

    #[wasm_bindgen_test]
    fn x25519_kats_and_low_order_rejection_wasm() {
        assert!(check_x25519_kats_and_low_order_rejection().is_ok());
    }

    #[wasm_bindgen_test]
    fn argon2id_kat_and_validation_wasm() {
        assert!(check_argon2id_kat_and_validation().is_ok());
    }

    #[wasm_bindgen_test]
    fn injected_clock_and_rng_determinism_wasm() {
        check_injected_clock_and_rng_determinism();
    }
}
