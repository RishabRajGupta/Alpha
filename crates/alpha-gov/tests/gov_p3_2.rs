//! P3-2 integration tests: policy quorum, CI check attestations, deployment verification, and audit log.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use alpha_crypto::{ed25519_generate, Rng, SUITE_ID_V1};
use alpha_format::{
    Approval, CheckResult, CheckStatus, DeploymentRecord, ObjectId, Rank, SignedObject,
};
use alpha_gov::{evaluate_cr_quorum, verify_deployment_record, AuditChain, BranchPolicy, GovError};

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

fn run_gov_suite() {
    let mut rng = XorRng(0xA1FA_3201_0002);
    let (rev1_sk, rev1_pk) = ed25519_generate(&mut rng);
    let (rev2_sk, rev2_pk) = ed25519_generate(&mut rng);
    let (low_sk, low_pk) = ed25519_generate(&mut rng);
    let (ci_sk, ci_pk) = ed25519_generate(&mut rng);
    let (rogue_ci_sk, rogue_ci_pk) = ed25519_generate(&mut rng);
    let (deployer_sk, deployer_pk) = ed25519_generate(&mut rng);

    let ref_id = [0x01u8; 16];
    let cr_id = [0x22u8; 16];
    let snap = ObjectId::from_canonical_body_bytes(b"cr-head-snap");

    let policy = BranchPolicy {
        target_ref_id: ref_id,
        required_approvals: 2,
        min_rank: Rank::Maintainer,
        required_checks: vec!["ci/test".into(), "ci/clippy".into()],
        trusted_reporters: vec![ci_pk],
        trusted_deployers: vec![deployer_pk],
    };

    let app1 = SignedObject::sign(
        SUITE_ID_V1,
        &rev1_sk,
        Approval {
            approver_identity: rev1_pk,
            rank: Rank::Maintainer,
            stage: 1,
            head_snapshot_id: snap,
            target_ref_id: ref_id,
            cr_id,
            timestamp: 1000,
            solo_author: None,
        },
    )
    .expect("app1");
    let app2 = SignedObject::sign(
        SUITE_ID_V1,
        &rev2_sk,
        Approval {
            approver_identity: rev2_pk,
            rank: Rank::Maintainer,
            stage: 2,
            head_snapshot_id: snap,
            target_ref_id: ref_id,
            cr_id,
            timestamp: 1001,
            solo_author: None,
        },
    )
    .expect("app2");
    let low_app = SignedObject::sign(
        SUITE_ID_V1,
        &low_sk,
        Approval {
            approver_identity: low_pk,
            rank: Rank::Contributor,
            stage: 1,
            head_snapshot_id: snap,
            target_ref_id: ref_id,
            cr_id,
            timestamp: 1002,
            solo_author: None,
        },
    )
    .expect("low");

    let chk_test = SignedObject::sign(
        SUITE_ID_V1,
        &ci_sk,
        CheckResult {
            cr_id,
            head_snapshot_id: snap,
            check_name: "ci/test".into(),
            status: CheckStatus::Pass,
            reporter_identity: ci_pk,
        },
    )
    .expect("chk_test");
    let chk_clippy = SignedObject::sign(
        SUITE_ID_V1,
        &ci_sk,
        CheckResult {
            cr_id,
            head_snapshot_id: snap,
            check_name: "ci/clippy".into(),
            status: CheckStatus::Pass,
            reporter_identity: ci_pk,
        },
    )
    .expect("chk_clippy");

    // 1. Quorum < 2 fails
    assert_eq!(
        evaluate_cr_quorum(
            &policy,
            cr_id,
            snap,
            core::slice::from_ref(&app1),
            &[chk_test.clone(), chk_clippy.clone()]
        ),
        Err(GovError::InsufficientApprovals {
            got: 1,
            required: 2
        })
    );
    // 2. Duplicate approver fails
    assert_eq!(
        evaluate_cr_quorum(
            &policy,
            cr_id,
            snap,
            &[app1.clone(), app1.clone()],
            &[chk_test.clone(), chk_clippy.clone()]
        ),
        Err(GovError::DuplicateApprover)
    );
    // 3. Low rank fails
    assert_eq!(
        evaluate_cr_quorum(
            &policy,
            cr_id,
            snap,
            &[app1.clone(), low_app],
            &[chk_test.clone(), chk_clippy.clone()]
        ),
        Err(GovError::InsufficientRank)
    );
    // 4. Missing required check fails
    assert_eq!(
        evaluate_cr_quorum(
            &policy,
            cr_id,
            snap,
            &[app1.clone(), app2.clone()],
            core::slice::from_ref(&chk_test)
        ),
        Err(GovError::RequiredCheckMissing("ci/clippy".into()))
    );
    // 5. Untrusted CI reporter fails
    let rogue_chk = SignedObject::sign(
        SUITE_ID_V1,
        &rogue_ci_sk,
        CheckResult {
            cr_id,
            head_snapshot_id: snap,
            check_name: "ci/clippy".into(),
            status: CheckStatus::Pass,
            reporter_identity: rogue_ci_pk,
        },
    )
    .expect("rogue");
    assert_eq!(
        evaluate_cr_quorum(
            &policy,
            cr_id,
            snap,
            &[app1.clone(), app2.clone()],
            &[chk_test.clone(), rogue_chk]
        ),
        Err(GovError::UntrustedSigner)
    );
    // 6. Full valid quorum + checks passes
    assert_eq!(
        evaluate_cr_quorum(&policy, cr_id, snap, &[app1, app2], &[chk_test, chk_clippy]),
        Ok(())
    );

    // 7. Deployment verification
    let dep = SignedObject::sign(
        SUITE_ID_V1,
        &deployer_sk,
        DeploymentRecord {
            environment: "production".into(),
            version: "v0.3.0".into(),
            snapshot_id: snap,
            artifact_hashes: vec![[0xAAu8; 32]],
            deployer: deployer_pk,
        },
    )
    .expect("dep");
    assert_eq!(verify_deployment_record(&policy, &dep), Ok(()));

    // 8. Tamper-evident AuditChain
    let mut chain = AuditChain::new();
    chain
        .append(&rev1_sk, "cr.approved", snap, 1000)
        .expect("a1");
    chain
        .append(&deployer_sk, "deploy.prod", snap, 2000)
        .expect("a2");
    assert_eq!(chain.verify_all(), Ok(()));

    chain.records_mut()[0].event_kind = "cr.tampered".into();
    assert_eq!(chain.verify_all(), Err(GovError::AuditChainBroken));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn gov_policy_quorum_checks_and_audit_native() {
    run_gov_suite();
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[wasm_bindgen_test::wasm_bindgen_test]
fn gov_policy_quorum_checks_and_audit_wasm32() {
    run_gov_suite();
}
