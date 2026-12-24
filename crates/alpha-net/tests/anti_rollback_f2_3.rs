//! F2-3 Anti-rollback and cross-check tests (`alpha-refs`, `alpha-net`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_format::ObjectId;
use alpha_net::{cross_check_authority_heads, AntiRollbackState};
use alpha_refs::RefsError;

#[test]
fn f2_3_rollback_detected_and_persisted_state_roundtrips() {
    let pid = [0x11u8; 16];
    let m1 = [0x01u8; 32];
    let m2 = [0x02u8; 32];
    let h5 = Some(ObjectId([0x55u8; 32]));
    let h4 = Some(ObjectId([0x44u8; 32]));

    let mut st = AntiRollbackState::new();
    let res = cross_check_authority_heads(&mut st, pid, &[(m1, 5, h5), (m2, 5, h5)]).unwrap();
    assert_eq!(res, (5, h5));

    // Persist and reload anti-rollback state
    let raw = st.encode_canonical_bytes().unwrap();
    let mut reloaded = AntiRollbackState::decode_canonical_bytes(&raw).unwrap();
    assert_eq!(st, reloaded);

    // Authority member returning seq 4 (< 5) triggers RollbackDetected!
    let err = cross_check_authority_heads(&mut reloaded, pid, &[(m1, 4, h4), (m2, 5, h5)])
        .expect_err("rollback must be detected");
    assert_eq!(err, RefsError::RollbackDetected);
}

#[test]
fn f2_3_withholding_member_gap_detected() {
    let pid = [0x22u8; 16];
    let m1 = [0x01u8; 32];
    let m2 = [0x02u8; 32];
    let h5 = Some(ObjectId([0x55u8; 32]));
    let h6 = Some(ObjectId([0x66u8; 32]));

    let mut st = AntiRollbackState::new();
    // m1 is at seq 6, m2 withholds seq 6 and reports seq 5 -> MemberGapDetected!
    let err = cross_check_authority_heads(&mut st, pid, &[(m1, 6, h6), (m2, 5, h5)])
        .expect_err("withholding member gap must be detected");
    assert_eq!(err, RefsError::MemberGapDetected);
}

#[test]
fn f2_3_member_disagreement_reported_never_silently_resolved() {
    let pid = [0x33u8; 16];
    let m1 = [0x01u8; 32];
    let m2 = [0x02u8; 32];
    let ha = Some(ObjectId([0xAAu8; 32]));
    let hb = Some(ObjectId([0xBBu8; 32]));

    let mut st = AntiRollbackState::new();
    let err = cross_check_authority_heads(&mut st, pid, &[(m1, 3, ha), (m2, 3, hb)])
        .expect_err("disagreement must be reported explicitly");
    assert_eq!(err, RefsError::AuthorityDisagreement);
}
