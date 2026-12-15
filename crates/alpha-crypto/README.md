# `alpha-crypto`

Compiler-enforced secret hygiene, core injected traits (`Clock`, `Rng`), and approved cryptographic primitive wrappers for Alpha (`P0-2`, `P0-3`).

## Purpose

Provides the sole cryptographic foundation below `alpha-format`, `alpha-chunker`, `alpha-vcs`, `alpha-refs`, `alpha-proto`, `alpha-ffi`, `alpha-wasm`, and `alpha-cli`, without pulling in OS dependencies or MLS (`alpha-mls` stays separate per [ADR-0007](../../docs/decisions/0007-mls-in-alpha-mls-wasm32-gate.md)).

## Invariants

1. **`#![no_std]` + `alloc` only:** Never touches OS clocks, `getrandom`, threads, or filesystems. Time and randomness enter exclusively through the [`Clock`] and [`Rng`] traits (`v1.1` §3).
2. **`#![forbid(unsafe_code)]`:** Enforced at crate and workspace level.
3. **Secret hygiene (`P0-2`):**
   - `SecretKey`, `ContentKey`, `EpochSecret`, `MetadataKey`, `DedupSecret`, `BlindIdKey`, and `SecretBytes` store secret bytes inside [`secrecy::SecretBox`], zeroize memory on drop ([`zeroize::ZeroizeOnDrop`]), print `[REDACTED]` in `Debug`, compare in constant time via [`subtle::ConstantTimeEq`], and omit `Display`, `Serialize`, and `Clone` (requiring explicit `.duplicate()`).
   - `Plaintext<T>` wraps decrypted data, zeroizes `T` on drop, prints `[REDACTED]` in `Debug`, and is rejected at compile time by [`RedactedSinkSafe`] logging, telemetry, and untrusted-storage sinks (enforced by `trybuild` compile-fail tests).
4. **Approved primitives only (`P0-3`):**
   - `suite_id = 1` (`SUITE_ID_V1`): BLAKE3 (`blake3`), HKDF-SHA256 (`hkdf` + `sha2`), XChaCha20-Poly1305 (`chacha20poly1305`), strict Ed25519 (`ed25519-dalek` `verify_strict`), contributory X25519 (`x25519-dalek`), and Argon2id v1.3 (`argon2`).
   - All domain-separation strings follow `alpha/v1/...` ([format-v1.md](../../docs/protocols/format-v1.md), [ADR-0022](../../docs/decisions/0022-rename-to-alpha.md)) with signing input `domain_utf8 || 0x00 || suite_id_u16_be || canonical_cbor(body)`.
