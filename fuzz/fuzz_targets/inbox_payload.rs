#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sk = alpha_crypto::SecretKey::from_bytes([0x11u8; 32]);
    let _ = alpha_collab::open_inbox_message(&sk, data);
});
