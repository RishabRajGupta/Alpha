//! P0-2 tests: compiler-enforced secret hygiene, `[REDACTED]` Debug output,
//! constant-time comparison, `duplicate()`, zeroize-on-drop, and `trybuild`
//! compile-fail enforcement.

use std::cell::Cell;
use std::rc::Rc;

use alpha_crypto::{
    ct_eq_bytes, emit_log, emit_telemetry, write_untrusted_storage, BlindIdKey, CiphertextBytes,
    ContentKey, DedupSecret, EpochKeys, EpochSecret, IdentityKeys, MetadataKey, Plaintext,
    PublicId, SecretBytes, SecretKey,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

struct DropZeroizeProbe {
    buf: [u8; 32],
    wiped_before_dealloc: Rc<Cell<bool>>,
}

impl Zeroize for DropZeroizeProbe {
    fn zeroize(&mut self) {
        self.buf.zeroize();
        self.wiped_before_dealloc.set(self.buf == [0u8; 32]);
    }
}

fn check_debug_is_redacted() {
    let canary = *b"CANARY_SECRET_BYTES_DO_NOT_LEAK!";
    let sk = SecretKey::from_bytes(canary);
    let ck = ContentKey::from_bytes(canary);
    let es = EpochSecret::from_bytes(canary);
    let mk = MetadataKey::from_bytes(canary);
    let ds = DedupSecret::from_bytes(canary);
    let bk = BlindIdKey::from_bytes(canary);
    let sb = SecretBytes::from_slice(&canary);
    let pt = Plaintext::new(canary.to_vec());

    assert_eq!(format!("{sk:?}"), "[REDACTED]");
    assert_eq!(format!("{ck:?}"), "[REDACTED]");
    assert_eq!(format!("{es:?}"), "[REDACTED]");
    assert_eq!(format!("{mk:?}"), "[REDACTED]");
    assert_eq!(format!("{ds:?}"), "[REDACTED]");
    assert_eq!(format!("{bk:?}"), "[REDACTED]");
    assert_eq!(format!("{sb:?}"), "[REDACTED]");
    assert_eq!(format!("{pt:?}"), "[REDACTED]");

    let epoch_keys = EpochKeys {
        metadata_key: MetadataKey::from_bytes(canary),
        dedup_secret: DedupSecret::from_bytes(canary),
        blind_id_key: BlindIdKey::from_bytes(canary),
    };
    let epoch_dbg = format!("{epoch_keys:?}");
    assert_eq!(epoch_dbg, "[REDACTED]");
    assert!(!epoch_dbg.contains("CANARY"));

    let id_keys = IdentityKeys {
        signing_secret: SecretKey::from_bytes(canary),
        signing_public: [0x11u8; 32],
        agreement_secret: SecretKey::from_bytes(canary),
        agreement_public: [0x22u8; 32],
    };
    let id_dbg = format!("{id_keys:?}");
    assert_eq!(id_dbg, "[REDACTED]");
    assert!(!id_dbg.contains("CANARY"));
}

fn check_duplicate_and_constant_time_eq() {
    let a = SecretKey::from_bytes([0x5au8; 32]);
    let b = a.duplicate();
    let c = SecretKey::from_bytes([0x5bu8; 32]);

    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));
    assert_eq!(a, b);
    assert_ne!(a, c);

    let mut wiped = a.duplicate();
    wiped.zeroize();
    // Original `b` is unaffected by zeroizing `wiped`.
    assert_eq!(b.expose_secret(), &[0x5au8; 32]);
    assert_eq!(wiped.expose_secret(), &[0u8; 32]);

    let s1 = SecretBytes::from_slice(b"alpha-secret-material");
    let s2 = s1.duplicate();
    let s3 = SecretBytes::from_slice(b"alpha-secret-materiaX");
    let s4 = SecretBytes::from_slice(b"short");
    assert!(bool::from(s1.ct_eq(&s2)));
    assert!(!bool::from(s1.ct_eq(&s3)));
    assert!(!bool::from(s1.ct_eq(&s4)));
    assert_eq!(s1, s2);
    assert_ne!(s1, s3);

    assert!(ct_eq_bytes(&[1, 2, 3, 4], &[1, 2, 3, 4]));
    assert!(!ct_eq_bytes(&[1, 2, 3, 4], &[1, 2, 3, 5]));
    assert!(!ct_eq_bytes(&[1, 2, 3, 4], &[1, 2, 3]));
}

fn check_zeroize_and_drop() {
    assert_zeroize_on_drop::<SecretKey>();
    assert_zeroize_on_drop::<ContentKey>();
    assert_zeroize_on_drop::<EpochSecret>();
    assert_zeroize_on_drop::<MetadataKey>();
    assert_zeroize_on_drop::<DedupSecret>();
    assert_zeroize_on_drop::<BlindIdKey>();
    assert_zeroize_on_drop::<SecretBytes>();
    assert_zeroize_on_drop::<Plaintext<Vec<u8>>>();
    assert_zeroize_on_drop::<EpochKeys>();
    assert_zeroize_on_drop::<IdentityKeys>();

    let mut sk = SecretKey::from_bytes([0xaau8; 32]);
    let mut ck = ContentKey::from_bytes([0xbbu8; 32]);
    let mut es = EpochSecret::from_bytes([0xccu8; 32]);
    let mut mk = MetadataKey::from_bytes([0xddu8; 32]);
    let mut ds = DedupSecret::from_bytes([0xeeu8; 32]);
    let mut bk = BlindIdKey::from_bytes([0xffu8; 32]);
    let mut sb = SecretBytes::from_slice(&[0x77u8; 48]);

    sk.zeroize();
    ck.zeroize();
    es.zeroize();
    mk.zeroize();
    ds.zeroize();
    bk.zeroize();
    sb.zeroize();

    assert_eq!(sk.expose_secret(), &[0u8; 32]);
    assert_eq!(ck.expose_secret(), &[0u8; 32]);
    assert_eq!(es.expose_secret(), &[0u8; 32]);
    assert_eq!(mk.expose_secret(), &[0u8; 32]);
    assert_eq!(ds.expose_secret(), &[0u8; 32]);
    assert_eq!(bk.expose_secret(), &[0u8; 32]);
    assert_eq!(sb.expose_secret(), &[0u8; 48]);

    // Runtime proof that `Drop` triggers `Zeroize::zeroize` before deallocation.
    let flag = Rc::new(Cell::new(false));
    {
        let pt = Plaintext::new(DropZeroizeProbe {
            buf: [0x99u8; 32],
            wiped_before_dealloc: Rc::clone(&flag),
        });
        assert_eq!(pt.expose_plaintext().buf, [0x99u8; 32]);
        assert!(!flag.get());
    }
    assert!(
        flag.get(),
        "Plaintext::drop must zeroize inner memory before deallocation"
    );
}

fn check_redacted_sinks_allow_safe_values() {
    let pub_id = PublicId::from([0x33u8; 32]);
    let ct = CiphertextBytes::new(vec![0xfe, 0xed, 0xfa, 0xce]);

    assert_eq!(emit_log(&pub_id), 32);
    assert_eq!(emit_telemetry(&42u64), 42);
    assert_eq!(write_untrusted_storage(&ct), 4);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        check_debug_is_redacted();
    }

    #[test]
    fn duplicate_and_constant_time_eq() {
        check_duplicate_and_constant_time_eq();
    }

    #[test]
    fn zeroize_and_drop() {
        check_zeroize_and_drop();
    }

    #[test]
    fn redacted_sinks_allow_safe_values() {
        check_redacted_sinks_allow_safe_values();
    }

    #[test]
    fn compile_fail_secret_and_plaintext_hygiene() {
        let t = trybuild::TestCases::new();
        t.compile_fail("tests/ui/*.rs");
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn debug_is_redacted_wasm() {
        check_debug_is_redacted();
    }

    #[wasm_bindgen_test]
    fn duplicate_and_constant_time_eq_wasm() {
        check_duplicate_and_constant_time_eq();
    }

    #[wasm_bindgen_test]
    fn zeroize_and_drop_wasm() {
        check_zeroize_and_drop();
    }

    #[wasm_bindgen_test]
    fn redacted_sinks_allow_safe_values_wasm() {
        check_redacted_sinks_allow_safe_values();
    }
}
