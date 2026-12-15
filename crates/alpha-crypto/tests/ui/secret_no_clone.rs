use alpha_crypto::{
    BlindIdKey, ContentKey, DedupSecret, EpochSecret, MetadataKey, Plaintext, SecretBytes,
    SecretKey,
};

fn require_clone<T: Clone>(_: &T) {}

fn main() {
    let sk = SecretKey::from_bytes([1u8; 32]);
    let ck = ContentKey::from_bytes([2u8; 32]);
    let es = EpochSecret::from_bytes([3u8; 32]);
    let mk = MetadataKey::from_bytes([4u8; 32]);
    let ds = DedupSecret::from_bytes([5u8; 32]);
    let bk = BlindIdKey::from_bytes([6u8; 32]);
    let sb = SecretBytes::from_slice(b"passphrase");
    let pt = Plaintext::new(vec![0x41u8; 8]);

    require_clone(&sk);
    require_clone(&ck);
    require_clone(&es);
    require_clone(&mk);
    require_clone(&ds);
    require_clone(&bk);
    require_clone(&sb);
    require_clone(&pt);
}
