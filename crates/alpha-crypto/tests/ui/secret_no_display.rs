use alpha_crypto::{
    BlindIdKey, ContentKey, DedupSecret, EpochSecret, MetadataKey, Plaintext, SecretBytes,
    SecretKey,
};

fn main() {
    let sk = SecretKey::from_bytes([1u8; 32]);
    let ck = ContentKey::from_bytes([2u8; 32]);
    let es = EpochSecret::from_bytes([3u8; 32]);
    let mk = MetadataKey::from_bytes([4u8; 32]);
    let ds = DedupSecret::from_bytes([5u8; 32]);
    let bk = BlindIdKey::from_bytes([6u8; 32]);
    let sb = SecretBytes::from_slice(b"passphrase");
    let pt = Plaintext::new(vec![0x41u8; 8]);

    let _ = format!("{sk}");
    let _ = format!("{ck}");
    let _ = format!("{es}");
    let _ = format!("{mk}");
    let _ = format!("{ds}");
    let _ = format!("{bk}");
    let _ = format!("{sb}");
    let _ = format!("{pt}");
}
