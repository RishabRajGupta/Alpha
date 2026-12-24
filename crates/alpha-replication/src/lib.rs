//! `alpha-replication`: Pure `#![no_std]` + `alloc` replication sizing, placement,
//! repair, graceful drain, garbage collection, and challenge audits (`F3-1`..`F3-3`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod audit;
pub mod placement;
pub mod sizing;

pub use audit::{
    compute_audit_answer, scrub_chunks, AuditChallenge, AuditRecord, AuditTracker, ScrubReport,
};
pub use placement::{
    drain_node, select_replicas, DrainStatus, GcState, NodeCandidate, PlacementResult, RepairItem,
    RepairQueue,
};
pub use sizing::{
    compute_replication_target, DurabilityGrade, NodeClass, SizingInput, SizingOutput, StorageTier,
};
