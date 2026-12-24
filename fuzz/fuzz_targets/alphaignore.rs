#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let ignore = alpha_vcs::AlphaIgnore::parse(text);
        let _ = ignore.is_ignored("src/main.rs", false);
        let _ = ignore.is_ignored(".alpha/config.cbor", false);
    }
});
