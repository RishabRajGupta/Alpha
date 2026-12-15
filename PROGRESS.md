# Alpha Build Progress

## Phase 0 Status

- `P0-1` **DONE** — Workspace, lints (`unsafe_code = forbid`, `unwrap_used`/`expect_used = deny`), `deny.toml` (no `git`/`libgit2`/`openssl`), `scripts/ci.sh`, `scripts/verify-ci-guardrails.sh`.
- `P0-7` **DONE** — MLS-on-WASM spike gate in `crates/alpha-mls` (`#![no_std]` + `alloc`, passes `wasm32-unknown-unknown` build + tests).
- `P0-2` **DONE** — Secret hygiene in `crates/alpha-crypto` (`SecretKey`, `ContentKey`, `EpochSecret`, `MetadataKey`, `DedupSecret`, `BlindIdKey`, `SecretBytes`, `Plaintext<T>`, sink-safety `trybuild` compile-fail suite).
- `P0-3` **DONE** — Approved crypto primitives in `crates/alpha-crypto` (`SUITE_ID_V1 = 1`: BLAKE3, HKDF-SHA256, XChaCha20-Poly1305, strict Ed25519 domain sign/verify, X25519, Argon2id, injected `Clock`/`Rng`).
- `P0-4` **DONE** — Canonical CBOR codec in `crates/alpha-format/src/cbor.rs` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `ciborium` + `unicode-normalization`). Enforces RFC 8949 §4.2.1: definite lengths, shortest-form ints/lengths, bytewise lexicographic map keys, no duplicate keys, no floats, no CBOR tags, Unicode NFC text/names, `< 100` unknown key reject, `>= 100` unknown key ignore, limits (depth `<= 32`, array `<= 1,000,000`, `bstr <= 8 MiB`). Verified via `proptest` + negative wire suite (`crates/alpha-format/tests/cbor_p0_4.rs`).
- `P0-5` **DONE** — Format v1 objects & signatures in `crates/alpha-format/src/{objects,signed}.rs`:
  - All 22 object schemas (`Blob` kind 1 .. `KeyGrant` kind 22) + `ChunkRef` (redacted `Debug`, zeroize-on-drop `content_key`).
  - `ObjectId = BLAKE3(canonical_cbor(body))` (signatures & sequencing excluded).
  - `SignedObject<T>` (`{0: body, 1: suite_id, 2: signer_public_key, 3: signature}`), `RefLogEntry` (`20: epoch`, `100: ancestry_attestation`), `SequencedRefLogEntry` (`100: seq_sigs` over `alpha/v1/sig/reflog-seq`, `101: [term, index]`).
  - Exhaustive 21x21 `alpha/v1/sig/...` domain separation + strict Ed25519 malleability rejection (`S >= L`), unknown major version rejection, forward-compatible `>= 100` field preservation (`crates/alpha-format/tests/objects_p0_5.rs`).
  - Golden vectors in `tests/vectors/{cbor_canonical,objects_v1,signed_objects_v1}.json` (`crates/alpha-format/tests/golden_vectors.rs`) independently re-derived by `tests/vectors/crosscheck/verify_vectors.py` (`blake3`, `cbor2`, `cryptography`).

## Next Phase 0 Specs (`P0-6`, `P0-8`, `P0-9`)

### `P0-6` — `crates/alpha-chunker` (FastCDC, Padding Buckets, `ALP1` Stored Chunk & Vectors)
- Core crate rules: `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, builds on `wasm32-unknown-unknown`.
- FastCDC (`docs/protocols/format-v1.md` §5): fixed v1 cut parameters min `64 KiB`, target `256 KiB`, max `1 MiB`; optional packed small-file mode (`flags` bit0) emitting per-file `ChunkRef` `[chunk_id, content_key, offset, length]`.
- Buckets & padding: codes `0 = 64 KiB`, `1 = 128 KiB`, `2 = 256 KiB`, `3 = 512 KiB`, `4 = 1 MiB`. Zero-pad plaintext to bucket size before encrypt; on decrypt verify every padding byte `== 0` beyond `ChunkRef.length` (hard error otherwise).
- Stored chunk wire layout (`format-v1.md` §5):
  - Header `0..34` (exact AEAD AAD): `0..4` magic `ALP1`, `4` major `1`, `5` minor `0`, `6..8` `suite_id` BE (`1`), `8` `flags` (`bit0` packed, bits `1..7` must be `0`), `9` `bucket` (`0..=4`), `10..34` deterministic 24-byte `nonce`.
  - Body `34..34+bucket+16`: XChaCha20-Poly1305 ciphertext + tag.
  - Reject unknown major version, unknown suite, invalid bucket code, truncated/oversized payload, or non-zero reserved flags.
- Key derivation (`format-v1.md` §4):
  - `plaintext_hash = BLAKE3(chunk_plaintext_before_padding)`
  - `content_key = BLAKE3_keyed(DedupSecret, "alpha/v1/chunk-key" || plaintext_hash)`
  - `nonce = BLAKE3_keyed(content_key, "alpha/v1/chunk-nonce")[0..24]`
  - `chunk_id = BLAKE3_keyed(BlindIdKey, stored_chunk_bytes)`
- Tests first + vectors (`format-v1.md` §9): `proptest` split/pack/seal/open round-trips; bucket boundary tests (`0`, `1`, `64 KiB`, `64 KiB + 1`, `1 MiB`); non-zero padding & header tamper rejection; golden vectors for HKDF epoch keys + `1 B`, `64 KiB`, `1 MiB` plaintexts + full `ALP1` stored chunks verified by `tests/vectors/crosscheck/`.

### `P0-8` — Fuzz Targets (`fuzz/`)
- Add `cargo-fuzz` workspace in `fuzz/Cargo.toml` (enables `.github/workflows/ci.yml` `fuzz` job: 60s per target).
- Targets:
  1. `fuzz_cbor_canonical`: arbitrary `&[u8]` into `alpha_format::decode_canonical`; if `Ok(v)`, assert `encode_canonical(&v) == Ok(input)` (canonical bijection, no panic/OOM).
  2. `fuzz_format_objects`: arbitrary `&[u8]` into `Object::decode_canonical_body`, `RawSignedObject::decode`, `SequencedRefLogEntry::decode_and_verify`.
  3. `fuzz_chunk_stored`: arbitrary `&[u8]` into `alpha-chunker` `ALP1` header parser + open/decrypt path.

### `P0-9` — Log-Scrub Canary Harness & Phase 0 Exit Gate
- Reusable canary harness verifying non-negotiable privacy rule (`CLAUDE.md`): plant canary bytes/strings in all secret wrappers (`SecretKey`, `ContentKey`, `EpochSecret`, `MetadataKey`, `DedupSecret`, `BlindIdKey`), `Plaintext<T>`, filenames (`TreeEntry.name`), ref names, commit messages (`Snapshot.message`), and chunk payloads; scan formatted `Debug`/error/log/telemetry/untrusted-storage outputs and assert zero canary leaks.
- Phase 0 exit verification: green `scripts/ci.sh all`, `scripts/verify-ci-guardrails.sh`, Python vector cross-check, and fuzz smoke runs; stop for human approval before Phase 1.
