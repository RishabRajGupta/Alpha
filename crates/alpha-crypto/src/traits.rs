//! Core traits injected into `alpha-crypto` and higher core crates (v1.1 §3).
//!
//! Core crates never touch OS clocks, randomness, or filesystems directly.

/// Monotonic / wall-clock source in UTC milliseconds since the Unix epoch.
pub trait Clock {
    /// Returns current UTC timestamp in milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64;
}

/// Cryptographically secure byte generator (OS CSPRNG in production; seeded
/// deterministic generator in `alpha-sim` and tests).
pub trait Rng {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]);
}
