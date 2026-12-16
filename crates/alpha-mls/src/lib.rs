//! `alpha-mls`: MLS (RFC 9420) glue over OpenMLS.
//!
//! Core crate rules: no filesystem, threads or wall-clock access in our own
//! code (`#![no_std]` + `alloc`), `#![forbid(unsafe_code)]`, and the crate must
//! build for `wasm32-unknown-unknown`. Group key agreement is delegated to
//! OpenMLS in full; Alpha never implements its own (ADR-0007).
//!
//! Phase 0 contains only the P0-7 spike (`spike` module). The production
//! `Clock`/`Rng` trait injection lands with `alpha-crypto`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod group;
pub mod spike;
