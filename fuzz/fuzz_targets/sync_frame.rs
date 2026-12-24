#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = alpha_proto::SyncEnvelope::decode_frame(data);
});
