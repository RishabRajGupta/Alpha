//! P0-7 blocking spike tests: OpenMLS group create / add / remove / exporter-secret
//! equality on native and `wasm32-unknown-unknown`.
//!
//! Secrets are never printed: assertions compare without formatting secret bytes.

use alpha_mls::spike::{
    decode_transcript, encode_transcript, produce_transcript, replay_transcript, run_spike,
    SpikeError,
};

const NATIVE_FIXTURE: &[u8] = include_bytes!("fixtures/cross_target_mls.bin");

fn check_live_lifecycle() -> Result<(), SpikeError> {
    let outcome = run_spike()?;

    // Epochs: 0 create, 1 add Bob, 2 add Carol, 3 remove Bob.
    assert!(outcome.epochs.len() == 4, "expected 4 recorded epochs");

    for (i, rec) in outcome.epochs.iter().enumerate() {
        assert!(rec.epoch == i as u64, "epoch counter must advance by one");
        let first = &rec.exports[0].1;
        for (who, secret) in &rec.exports {
            assert!(
                secret == first,
                "exporter secret mismatch at epoch {} for {}",
                rec.epoch,
                who
            );
        }
    }

    // Membership per epoch: [Alice], [Alice, Bob], [Alice, Bob, Carol], [Alice, Carol].
    let members: Vec<usize> = outcome.epochs.iter().map(|e| e.exports.len()).collect();
    assert!(members == vec![1, 2, 3, 2], "unexpected roster sizes");

    // Every epoch secret is distinct (forward progress of the MLS key schedule).
    for a in 0..outcome.epochs.len() {
        for b in (a + 1)..outcome.epochs.len() {
            assert!(
                outcome.epochs[a].exports[0].1 != outcome.epochs[b].exports[0].1,
                "epoch secrets must differ between epochs"
            );
        }
    }

    // The removed member cannot process the removal commit or stay active.
    assert!(
        outcome.removed_member_locked_out,
        "removed member must not be able to follow the new epoch"
    );
    Ok(())
}

fn check_cross_target_exporter_equality() -> Result<(), SpikeError> {
    // 1. Fresh transcript round-trip on the current target.
    let fresh = produce_transcript()?;
    let encoded = encode_transcript(&fresh);
    let decoded = decode_transcript(&encoded)?;
    let replayed_fresh = replay_transcript(&decoded)?;
    assert!(
        replayed_fresh == fresh.expected_exports,
        "fresh transcript replay produced different epoch secrets"
    );

    // 2. Replay the native-generated fixture and verify byte-identical 32-byte
    //    exporter secrets across epochs 1 (add/join), 2 (add), and 3 (remove).
    let fixture = decode_transcript(NATIVE_FIXTURE)?;
    let replayed_fixture = replay_transcript(&fixture)?;
    assert!(
        replayed_fixture == fixture.expected_exports,
        "cross-target fixture replay produced different epoch secrets"
    );
    assert!(
        replayed_fixture[0] != replayed_fixture[1]
            && replayed_fixture[1] != replayed_fixture[2]
            && replayed_fixture[0] != replayed_fixture[2],
        "cross-target epoch secrets must rotate on every add/remove"
    );
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn mls_group_lifecycle_native() -> Result<(), SpikeError> {
    check_live_lifecycle()
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn mls_cross_target_exporter_equality_native() -> Result<(), SpikeError> {
    check_cross_target_exporter_equality()
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn mls_group_lifecycle_wasm32() {
        assert!(
            check_live_lifecycle().is_ok(),
            "live MLS lifecycle failed on wasm32"
        );
    }

    #[wasm_bindgen_test]
    fn mls_cross_target_exporter_equality_wasm32() {
        assert!(
            check_cross_target_exporter_equality().is_ok(),
            "cross-target exporter secret equality failed on wasm32"
        );
    }
}
