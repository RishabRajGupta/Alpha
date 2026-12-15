use alpha_crypto::{
    emit_log, emit_telemetry, write_untrusted_storage, Plaintext, SecretKey,
};

fn main() {
    let pt = Plaintext::new(vec![0xde, 0xad, 0xbe, 0xef]);
    let sk = SecretKey::from_bytes([9u8; 32]);

    emit_log(&pt);
    emit_telemetry(&pt);
    write_untrusted_storage(&pt);

    emit_log(&sk);
    emit_telemetry(&sk);
    write_untrusted_storage(&sk);
}
