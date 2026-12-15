use alpha_crypto::{
    BlindIdKey, ContentKey, DedupSecret, EpochSecret, MetadataKey, Plaintext, SecretBytes,
    SecretKey,
};

fn require_serialize<T: serde::Serialize>(_: &T) {}

fn main() {
    let sk = SecretKey::from_bytes([1u8; 32]);
    let ck = ContentKey::from_bytes([2u8; 32]);
    let es = EpochSecret::from_bytes([3u8; 32]);
    let mk = MetadataKey::from_bytes([4u8; 32]);
    let ds = DedupSecret::from_bytes([5u8; 32]);
    let bk = BlindIdKey::from_bytes([6u8; 32]);
    let sb = SecretBytes::from_slice(b"passphrase");
    let pt = Plaintext::new(vec![0x41u8; 8]);

    require_serialize(&sk);
    require_serialize(&ck);
    require_serialize(&es);
    require_serialize(&mk);
    require_serialize(&ds);
    require_serialize(&bk);
    require_serialize(&sb);
    require_serialize(&pt);
}
