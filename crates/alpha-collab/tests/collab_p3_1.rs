//! P3-1 integration tests: encrypted inbox, guest grants, and zero-leakage guarantees.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_collab::{
    issue_guest_grant, open_inbox_message, seal_inbox_message, CollabError, ContributionPayload,
    EncryptedInboxMessage, GuestGrantTracker,
};
use alpha_crypto::{ed25519_generate, x25519_generate, Rng};
use alpha_format::ObjectId;

struct XorRng(u64);
impl Rng for XorRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 & 0xFF) as u8;
        }
    }
}

fn run_collab_suite() {
    let mut rng = XorRng(0xA1FA_3001_0001);
    let (alice_sign_sk, alice_sign_pk) = ed25519_generate(&mut rng);
    let (bob_agree_sk, bob_agree_pk) = x25519_generate(&mut rng);
    let (eve_agree_sk, _eve_agree_pk) = x25519_generate(&mut rng);

    let secret_branch = "secret-collab-feature";
    let secret_msg = "confidential external patch 7744";
    let secret_bundle = b"CONFIDENTIAL_CONTRIBUTION_BYTES_9900";
    let payload = ContributionPayload {
        id: [0x11u8; 16],
        target_branch: secret_branch.into(),
        message: secret_msg.into(),
        snapshot_id: ObjectId::from_canonical_body_bytes(b"contrib-snap"),
        bundle_bytes: secret_bundle.to_vec(),
        timestamp_ms: 1_766_000_000_000,
    };

    let sealed =
        seal_inbox_message(&mut rng, &alice_sign_sk, bob_agree_pk, &payload).expect("seal inbox");
    let wire = sealed.to_cbor_bytes().expect("cbor");

    // Wire bytes must never leak plaintext branch, message, or payload
    let wire_str = String::from_utf8_lossy(&wire);
    assert!(!wire_str.contains(secret_branch));
    assert!(!wire_str.contains(secret_msg));
    assert!(!wire_str.contains("CONFIDENTIAL_CONTRIBUTION_BYTES_9900"));

    // Eve cannot decrypt
    let decoded = EncryptedInboxMessage::from_cbor_bytes(&wire).expect("decode");
    assert!(matches!(
        open_inbox_message(&eve_agree_sk, &decoded),
        Err(CollabError::InboxAuthFailed | CollabError::Crypto(_))
    ));

    // Bob decrypts and verifies Alice's sender identity
    let opened = open_inbox_message(&bob_agree_sk, &decoded).expect("bob open");
    assert_eq!(opened.sender_identity_pk, alice_sign_pk);
    assert_eq!(opened.payload, payload);

    // Guest grant issuance + expiry + quota enforcement
    let (_guest_sk, guest_pk) = ed25519_generate(&mut rng);
    let (_other_sk, other_pk) = ed25519_generate(&mut rng);
    let grant = issue_guest_grant(
        &alice_sign_sk,
        guest_pk,
        payload.snapshot_id,
        b"sealed-refs".to_vec(),
        2_000_000,
        2,
    )
    .expect("grant");

    let mut tracker = GuestGrantTracker::new();
    assert_eq!(
        tracker.consume_download(&grant, &other_pk, 1_500_000),
        Err(CollabError::GrantRecipientMismatch)
    );
    assert_eq!(
        tracker.consume_download(&grant, &guest_pk, 2_000_001),
        Err(CollabError::GrantExpired)
    );
    assert_eq!(
        tracker.consume_download(&grant, &guest_pk, 1_500_000),
        Ok(1)
    );
    assert_eq!(
        tracker.consume_download(&grant, &guest_pk, 1_600_000),
        Ok(2)
    );
    assert_eq!(
        tracker.consume_download(&grant, &guest_pk, 1_700_000),
        Err(CollabError::DownloadQuotaExceeded)
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn collab_inbox_and_guest_grants_native() {
    run_collab_suite();
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[wasm_bindgen_test::wasm_bindgen_test]
fn collab_inbox_and_guest_grants_wasm32() {
    run_collab_suite();
}
