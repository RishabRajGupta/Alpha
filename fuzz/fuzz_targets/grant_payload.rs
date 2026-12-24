#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = alpha_format::SignedObject::<alpha_format::GuestGrant>::decode_and_verify(data);
});
