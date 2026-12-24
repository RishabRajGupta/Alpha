#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = alpha_format::SignedObject::<alpha_format::Snapshot>::decode_and_verify(data);
    let _ = alpha_format::SignedObject::<alpha_format::NodeCert>::decode_and_verify(data);
});
