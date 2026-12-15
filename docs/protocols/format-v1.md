# Alpha Format v1 (byte-exact specification)

Status: **Normative.** Format major 1, minor 0 (unreleased; the objects and messages added by v1.2 Part B are part of v1.0, not a version bump).

Sources, in precedence order: Completion Addendum v1.2 (Part B) §1-§3, Completion Addendum v1.1 §1-§2, Master Build Specification v1.0. Where documents conflict the higher version wins. All identifiers use the **Alpha** names fixed by [ADR-0022](../decisions/0022-rename-to-alpha.md): domain strings `alpha/v1/...`, chunk magic `ALP1`, exporter label `alpha`, sync protocol `/alpha/sync/1`.

Golden vectors live in `tests/vectors/*.json` and are independently re-derived by `tests/vectors/crosscheck/` (Python). A change to canonical encoding must fail a vector test; vectors are edited only together with a format version bump. (Vectors are produced in task P0-4/P0-5; none exist yet.)

## 1. Errata that shape the format

| ID | Resolution | ADR |
|---|---|---|
| E1 | Chunk nonce is synthetic: `BLAKE3_keyed(content_key, "alpha/v1/chunk-nonce")[0..24]`. All other ciphertext uses random 192-bit nonces. | 0001 |
| E2 | Ref IDs are random 128-bit values; the name lives in an encrypted `RefMeta` blob. | 0002 |
| E3 | Ancestry is attested by the author (`ancestry_attestation`) and verified by clients on fetch. | 0003 |
| E4 | Local-Only durability state: a project below `R_min` whose owner accepted single-copy risk at creation is shown amber (`Single copy: no redundancy`), never red (`Under-Replicated`). `alpha init` prints the warning and offers `alpha storage add`. | 0004 |
| E5 | Raft carries membership, certs/CRL, policy versions, ref-log sequencing, replication targets, and per-node holding digests; the full chunk directory is rebuildable authority-local soft state. | 0005 |
| E6 | `SoloAuthor` approval flag (Approval key 100). | 0006 |
| E7 | Core crates are `alloc`-only and build for `wasm32-unknown-unknown`; MLS lives in `alpha-mls`. | 0007 |
| E8 | Replica Receipts (`alpha/v1/sig/receipt`) are the durability proof. | 0008 |
| E9 | One hash chain per project; `seq` is project-wide and strictly monotonic; one entry carries an `updates` array (atomic multi-ref update, each with its own compare-and-swap). Anti-rollback memory is the highest `seq` seen per project per authority member. | 0003 |
| E10 | Wasm build command is `cargo build --target wasm32-unknown-unknown -p alpha-crypto -p alpha-format -p alpha-chunker -p alpha-vcs -p alpha-refs -p alpha-proto -p alpha-mls`. | - |
| E11 | Approvals bind to the source-branch head; Main updates are fast-forward or deterministic clean merge. | 0010 |

## 2. Canonical CBOR

- Encoding: RFC 8949 §4.2.1 core deterministic encoding. Definite lengths only, shortest-form integers, map keys sorted by the bytewise lexicographic order of their encoded form.
- **No floating point anywhere.** Timestamps are `u64` milliseconds since the Unix epoch (UTC). Fractions are integers with a stated scale.
- No CBOR tags. No indefinite-length items. No duplicate map keys (the decoder rejects them).
- Text is UTF-8, Unicode NFC. The decoder rejects non-NFC text in names.
- Maps use small integer keys. Ranges: `0-9` envelope (required), `10-99` required body fields, `100-999` optional known fields, `1000+` extension fields. Decoders **ignore** unknown keys `>= 100` and **reject** unknown keys `< 100`.
- Decoder limits (reject beyond): nesting depth 32, any array 1,000,000 items, any byte string 8 MiB, total message size per the sync protocol framing limits.

## 3. Envelope and signed objects

Every object body map starts with: key `0` format major (u8, currently 1), key `1` format minor (u8, currently 0), key `2` kind (u8).

A **SignedObject** is the map `{0: body, 1: suite_id (u16), 2: signer_public_key (bstr32), 3: signature (bstr64)}`.

- **Object ID** = `BLAKE3(canonical_cbor(body))`, 32 bytes. The signature is never part of the ID.
- **Signature input** = `domain_string_utf8 || 0x00 || suite_id_u16_big_endian || canonical_cbor(body)`.
- Verification uses strict Ed25519 (`verify_strict`). Any failure is a hard error.
- `suite_id` 1 = BLAKE3, Ed25519, X25519, XChaCha20-Poly1305, HKDF-SHA256, Argon2id, MLS `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`. A post-quantum suite is a new suite id, not a rewrite.

### 3.1 Object kinds

| Kind | Value | Origin |
|---|---|---|
| Blob | 1 | v1.1 |
| Tree | 2 | v1.1 |
| Snapshot | 3 | v1.1 |
| Manifest | 4 | v1.1 |
| RefLogEntry | 5 | v1.1 |
| Approval | 6 | v1.1 |
| Policy | 7 | v1.1 |
| NodeCert | 8 | v1.1 |
| AuditEntry | 9 | v1.1 |
| Conflict | 10 | v1.1 |
| Symlink | 11 | v1.1 |
| CR (change request) | 12 | v1.1 |
| MembershipEvent | 13 | v1.2 §1.4 |
| KeyLogEntry | 14 | v1.2 §1.7 |
| Submission | 15 | v1.2 §2.2 |
| GuestGrant | 16 | v1.2 §2.2 |
| ProjectLink | 17 | v1.2 §3 |
| TakedownNotice | 18 | v1.2 §3 |
| CheckResult | 19 | v1.2 §3 |
| DeploymentRecord | 20 | v1.2 §3 |
| WorkerLease | 21 | v1.2 §3 |
| KeyGrant | 22 | v1.2 §3 |

### 3.2 Domain-separation strings (exact, ASCII)

| Use | String |
|---|---|
| Snapshot signature | `alpha/v1/sig/snapshot` |
| RefLogEntry author signature | `alpha/v1/sig/reflog-author` |
| Approval signature | `alpha/v1/sig/approval` |
| Policy signature | `alpha/v1/sig/policy` |
| NodeCert signature | `alpha/v1/sig/nodecert` |
| Authority sequencing signature | `alpha/v1/sig/reflog-seq` |
| Audit entry signature | `alpha/v1/sig/audit` |
| Replica Receipt signature | `alpha/v1/sig/receipt` |
| Ancestry attestation | `alpha/v1/sig/ancestry` |
| Device certification | `alpha/v1/sig/device-cert` |
| MembershipEvent | `alpha/v1/sig/membership` |
| Submission | `alpha/v1/sig/submission` |
| GuestGrant | `alpha/v1/sig/guest-grant` |
| ProjectLink | `alpha/v1/sig/project-link` |
| TakedownNotice | `alpha/v1/sig/takedown` |
| CheckResult | `alpha/v1/sig/check-result` |
| DeploymentRecord | `alpha/v1/sig/deployment` |
| WorkerLease | `alpha/v1/sig/worker-lease` |
| Release manifest | `alpha/v1/sig/release` |
| Web manifest | `alpha/v1/sig/web-manifest` |
| Chunk content key | `alpha/v1/chunk-key` |
| Chunk nonce | `alpha/v1/chunk-nonce` |
| Challenge audit answer | `alpha/v1/audit-answer` |
| KeyGrant / ingest sealing (HKDF info) | `alpha/v1/keygrant` |
| Build cache key (HKDF info) | `alpha/v1/cache-key` |
| Auth challenge (v1.1 §9.3, Phase 4) | `alpha/v1/sig/auth` |

Open points (no value invented; resolved when the owning phase starts): KeyGrant (kind 22) and KeyLogEntry (kind 14) have no signature domain in v1.2 - they are sealed/AEAD objects (ADR-0012, ADR-0014). Policy, AuditEntry and CR bodies are specified only by key number in v1.1; their field lists are completed in the phase that builds them.

## 4. Key derivation (exact)

Input: the MLS exporter secret for the current epoch, requested with label `alpha`, context `project_id (16 bytes) || epoch (u64 big endian)`, length 32. Call it `ES`.

```
MetadataKey = HKDF-SHA256(ikm=ES, salt=project_id, info="alpha/v1/metadata-key", len=32)
DedupSecret = HKDF-SHA256(ikm=ES, salt=project_id, info="alpha/v1/dedup-secret", len=32)
BlindIdKey  = HKDF-SHA256(ikm=ES, salt=project_id, info="alpha/v1/blind-id-key", len=32)
plaintext_hash = BLAKE3(chunk_plaintext_before_padding)
content_key    = BLAKE3_keyed(key=DedupSecret, input="alpha/v1/chunk-key" || plaintext_hash)   (32 bytes)
nonce          = BLAKE3_keyed(key=content_key, input="alpha/v1/chunk-nonce")[0..24]
chunk_id       = BLAKE3_keyed(key=BlindIdKey,  input=stored_chunk_bytes)
```

`stored_chunk_bytes` is the full stored form in §5.

**Epoch history / key log (v1.2 §1.7, ADR-0014).** Each `KeyLogEntry` (kind 14: `10 epoch`, `11 prev_keylog_id` bstr32 or null, `12 wrapped_prev_keys`) holds epoch N-1's `MetadataKey`, `DedupSecret`, `BlindIdKey` and the id of `KeyLogEntry` N-1, as XChaCha20-Poly1305 under **epoch N's MetadataKey** with a random 192-bit nonce. Each entry is stored as one padded chunk (§5). The authority keeps only the plaintext pointer `keylog_head`. A member joining at epoch E walks the chain backwards from E. Default `history_access = full`. (This supersedes v1.1 §2.4's "wrapped under the current MetadataKey" wording: the chain is per-epoch, not all keys re-wrapped on every epoch.)

## 5. Chunk stored form

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `ALP1` |
| 4 | 1 | format major (1) |
| 5 | 1 | format minor (0) |
| 6 | 2 | suite_id, big endian (1) |
| 8 | 1 | flags (bit0: packed small files, others reserved zero) |
| 9 | 1 | bucket code: 0=64 KiB, 1=128 KiB, 2=256 KiB, 3=512 KiB, 4=1 MiB |
| 10 | 24 | nonce |
| 34 | bucket+16 | XChaCha20-Poly1305 ciphertext and tag |

- **AAD** = bytes `0..34` (the whole header including the nonce).
- **Plaintext** = chunk data followed by zero bytes up to the bucket size. The true length lives only in the manifest `ChunkRef`. After decrypt the client verifies every padding byte is zero and rejects otherwise.
- A packed chunk (flag bit0) holds several small files back to back; each file's `ChunkRef` carries its own offset and length.
- Readers reject unknown major versions and non-zero reserved flags.
- FastCDC parameters: min 64 KiB, target 256 KiB, max 1 MiB (fixed in format v1).

## 6. Object schemas

**ChunkRef** = array `[chunk_id bstr32, content_key bstr32, offset u32, length u32]`.

**Blob (1):** `10 chunk_refs` (array of ChunkRef), `11 total_size` (u64), `100 media_hint` (text, optional).

**Tree (2):** `10 entries`, array of `[name text, mode u16, entry_kind u8, object_id bstr32]`, sorted by the UTF-8 bytes of `name`, no duplicates. `entry_kind`: 1 blob, 2 tree, 3 symlink, 4 conflict. `mode` bit0 = executable; all other bits must be zero in v1.

**Symlink (11):** `10 target` (text; no NUL; max 4096 bytes; never followed outside the repo root).

**Snapshot (3), signed (domain `alpha/v1/sig/snapshot`, signer = author device key):** `10 tree_id`, `11 parents` (array of ids, order preserved, first is primary), `12 author {0: identity_pubkey, 1: device_pubkey}`, `13 committer` (same shape), `14 timestamp` (u64 ms), `15 message` (text), `100 cr_id` (bstr16, optional).

**Conflict (10):** `10 base` (id or null), `11 ours` (id), `12 theirs` (id), `13 path hint` (text), `14 conflict_type` (u8: 1 content, 2 add/add, 3 modify/delete, 4 rename).

**Manifest (4):** `10 snapshot_id`, `11 parent_manifest_id` (or null), `12 objects` (map object_id -> canonical object bytes for every object added relative to the parent manifest), `13 chunk_ids` (every chunk id newly referenced). A manifest is serialized, then stored as chunks (§5) under keys derived as in §4.

**Approval (6), signed (domain `alpha/v1/sig/approval`):** `10 approver_identity` (bstr32), `11 rank` (u8), `12 stage` (u8: 1 or 2), `13 head_snapshot_id`, `14 target_ref_id` (bstr16), `15 cr_id` (bstr16), `16 timestamp` (u64 ms), `100 solo_author` (bool, optional).

Rank codes: 1 Observer, 2 Contributor, 3 Maintainer, 4 BranchLead, 5 MainLead, 6 Founder.

**RefLogEntry (5), signed by the author (`alpha/v1/sig/reflog-author`), then sequenced:**

| Key | Field |
|---|---|
| 10 | project_id (bstr16) |
| 11 | seq (u64), project-wide |
| 12 | prev_hash (bstr32; 32 zero bytes for the first entry) |
| 13 | updates: array of `[ref_id bstr16, ref_class u8, old bstr32 or null, new bstr32 or null]` (new null = delete) |
| 14 | policy_version (u64) |
| 15 | approvals (array of SignedObject Approvals) |
| 16 | timestamp (u64 ms) |
| 17 | manifest_chunk_ids (array) |
| 18 | manifest_ptr_ct (bstr: AEAD of the canonical ChunkRef list for the manifest under the MetadataKey) |
| 19 | replica_receipts_digest (bstr32) |
| **20** | **epoch (u64), required (v1.2 §1.6)** |
| 100 | ancestry_attestation (SignedObject, optional) |

Ref classes: **1 Main, 2 Side, 3 Personal, 4 Governance** (v1.2 §3). `prev_hash = BLAKE3(previous entry's canonical body bytes)`. After sequencing, the stored entry gains `seq_sigs`: array of `[node_id bstr32, signature bstr64]`, each over `"alpha/v1/sig/reflog-seq" || 0x00 || suite_id || canonical(body) || author_signature`. Raft term and index are in key `101` of the sequencing wrapper.

Epoch rule (v1.2 §1.6): an entry sequenced after a Commit must carry `epoch >=` that Commit's epoch; a client on a stale epoch must catch up before pushing; the authority rejects with `stale_epoch`.

**NodeCert (8), signed by the authority group root key (`alpha/v1/sig/nodecert`):** `10 node_id` (bstr32), `11 class_bits` (u8: 1 authority, 2 storage, 4 cache, 8 relay, 16 worker), `12 operator_identity` (bstr32), `13 failure_domain` (text; carries a region, v1.2 §8.3), `14 not_before` (u64 ms), `15 not_after` (u64 ms), `16 capabilities` (array of text), `17 network_id` (bstr16).

### 6.1 Added by v1.2 Part B (MLS Delivery Service, External Contributors, Confidentiality Boundary)

#### MLS Delivery Service, Ordering & Removal (v1.2 §1)

- **Delivery Service (§1.1, ADR-0021):** The authority group is the MLS Delivery Service (DS), storing and relaying only opaque MLS messages (`KeyPackages`, `Proposals`, `Commits`, `Welcomes`, `GroupInfo`). In Strict mode the authority is never an MLS member and never holds content keys.
- **Ordering (§1.2):** One MLS group per project. Raft sequences epoch transitions using compare-and-swap on the Commit's source epoch against the project's current epoch. A losing committer receives `stale_epoch`, fetches the winning Commit, rebuilds its proposals, and retries. Accepted Commits are retained forever.
- **Who creates Commits (§1.3):** Proposals (`Add`, `Remove`, `Update`) are batched by the DS for at most 60 seconds. Committer selection is round-robin among online Security Officer and Main Lead devices; if no Commit appears within 5 minutes, any Main Lead device may commit. At Solo and Team tiers, the proposer may commit immediately.
- **Removal (§1.8):** After a `Remove` Commit, subsequent entries carry the new epoch and new chunks use new keys. An optional client-side hard-revoke job (v1.0 §5.3) re-encrypts selected history, uploads new chunks, and lets garbage collection retire old chunks after the grace period. Docs and UI never claim already-downloaded data can be recalled.
- **Required tests (§1.10, extending `P2-9`):** Two concurrent Commits (one wins, one gets `stale_epoch` and succeeds on retry); offline member catch-up across 100 epochs; member added at epoch `E` decrypts epoch-0 data via the key-log chain; removed member cannot decrypt post-removal data; tampered/reordered key-log chain detected; authority data directory passes log-scrub with zero key material.

#### External Contributors (v1.2 §2, ADR-0016 — built in Phase 4)

- **Modes (§2.1):** `contribution.external = off | inbox | guest` (default `off`). Enabling requires a Main Lead supermajority plus time-lock; Founder or Security Officer has an immediate audit-logged kill switch (`inbox_closed`).
- **Inbox key (§2.2):** `inbox_pubkey` is an X25519 public key published in Policy; its private key lives in the key log and is available to Maintainers and above.
- **Flow (§2.3):** (1) Branch Lead+ issues a `GuestGrant` (unless project is public); (2) guest fetches granted chunks only through an Edge-class **Guest Gateway** (never receives a `NodeCert`); (3) guest runs `alpha contribute <project-link>` to upload a `Submission` to the authority inbox; (4) Maintainer+ runs `alpha inbox list | show | accept <id> | reject <id>` — accepting decrypts, re-signs snapshots as sponsor on Side ref `ext/<n>` with an `external_author` trailer; (5) normal CR follows (sponsor counts as author and cannot approve).
- **Limits & safety (§2.4–2.5):** 256 MiB per submission cap, per-identity rate limits, per-project queue cap; external submission code runs only on trust level 0 workers (no secrets, no deployment); gateway traffic carries no plaintext metadata beyond sizes and timestamps.

#### Confidentiality Boundary (v1.2 §3, ADR-0015)

The v1 confidentiality boundary is the **project**: every member who can read a project can read all of it. Per-path or per-branch Compartments (a second-level MLS group) are deferred to v2. Separately sensitive material belongs in its own project within the Organization, linked via `ProjectLink` (kind 17).

#### Object Definitions Added in v1.2 Part B

**MembershipEvent (13)**, signed by the actor, domain `alpha/v1/sig/membership`: `10 action` (1 add, 2 remove, 3 rank change, 4 device add, 5 device revoke), `11 subject_identity` (bstr32), `12 rank` (u8), `13 scope` (team/division id or null), `14 mls_commit_hash` (bstr32 or null), `15 approvals` (array of SignedObject Approvals, where policy requires them), `16 timestamp` (u64 ms). It travels in the project hash chain with ref class 4 (Governance); the update is `[16 zero bytes, 4, old_event_id or null, new_event_id]`. The roster at any sequence number is the fold of all MembershipEvents up to it. Verifier rules:

- Add: Main Lead for any scope; Branch Lead only inside their own scope.
- Remove: Main Lead, or a Branch Lead for Contributors and Observers inside their scope.
- Device revoke: the device owner or a Security Officer.
- Rank change: per the v1.1 §8 approval tables.
- Commit link: `mls_commit_hash` equals the hash of a Commit accepted at that sequence.

**MLS BasicCredential (v1.2 §1.5)** is canonical CBOR `{0: identity_pubkey, 1: device_pubkey, 2: device_cert}`; clients reject any leaf whose credential does not verify against the roster. Each device uploads 50 single-use KeyPackages plus one last-resort package, refills when fewer than 10 remain, KeyPackage lifetime 30 days; the DS deletes a package when it hands it out.

**KeyLogEntry (14)**: see §4.

**Submission (15)**, signed by the contributor, domain `alpha/v1/sig/submission`: `10 contributor_identity`, `11 base_snapshot_id`, `12 bundle_ct` (AEAD under a random bundle key), `13 sealed_bundle_key` (sealed to the project `inbox_pubkey`, X25519), `14 size`, `15 timestamp`.

**GuestGrant (16)**, signed by a Branch Lead or higher, domain `alpha/v1/sig/guest-grant`: `10 guest_identity`, `11 snapshot_id`, `12 sealed_chunkrefs` (KeyGrant construction sealed to the guest device key), `13 expires_at`, `14 max_downloads`.

**ProjectLink (17)**, domain `alpha/v1/sig/project-link`: `10 from_project`, `11 to_project`, `12 to_snapshot_id`, `13 purpose` (text), `14 created_by`. Resolving requires membership in the target project.

**TakedownNotice (18)**, domain `alpha/v1/sig/takedown`: `10 network_id`, `11 chunk_ids[]`, `12 reason_code` (u8), `13 timestamp`. Signed by a Security Officer plus one Main Lead, or by the Founder alone while the sunset size has not been reached.

**CheckResult (19)** (v1.1 §9.6): `{cr_id, head_snapshot_id, check_name, status (pass|fail|pending), reporter_identity}`. **DeploymentRecord (20)** (v1.1 §10.6): `{environment, version, snapshot_id, artifact_hashes, deployer}`. **WorkerLease (21)** (v1.1 §10.2): `{job_id, worker_id, trust_level, expires_at}`, signed by the scheduler. Their numeric key assignments (10+) are fixed when Phase 4/5 builds them, in this order of listing.

## 7. Wire protocol identifiers

Libp2p protocol id `/alpha/sync/1`. Framing: `u32` big-endian length, then canonical CBOR; max frame 4 MiB, a Chunk frame at most 1 MiB + 64 bytes. Envelope `{0: msg_type (u8), 1: request_id (u64), 2: flags (u8, bit0 = optional), 3: payload}`.

Message types: 1 Hello, 2 GetRefLog, 3 RefLogEntries, 4 GetManifest, 5 Manifest, 6 HaveChunks, 7 GetChunks, 8 Chunk, 9 PutChunk, 10 PutAck, 11 ProposeRefUpdate, 12 RefUpdateResult, 13 Challenge, 14 ChallengeResponse, 15 DirectoryQuery, 16 DirectoryAnswer, **17 PublishKeyPackages, 18 GetKeyPackage, 19 KeyPackageAnswer, 20 SubmitCommit, 21 CommitResult, 22 GetCommits (limit <= 64), 23 Commits, 24 GetWelcome, 25 Welcome, 26 SubmitProposal**, 255 Error.

Error codes: 1 unsupported_version, 2 not_authorized, 3 rate_limited, 4 not_found, 5 bad_request, 6 cas_failed, 7 policy_rejected, 8 insufficiently_durable, 9 internal, 10 revoked_cert, **11 stale_epoch, 12 bad_credential, 13 inbox_closed**.

`ChallengeResponse.answer = BLAKE3_keyed(key=nonce, input="alpha/v1/audit-answer" || stored_chunk_bytes)`.

## 8. Other file and name conventions

- Local repository directory `.alpha/` (`format` file contains `1.0`), ignore file `.alphaignore`, encrypted bundle extension `.alphabundle`.
- Error codes `ALPHA-E-AREA-NNN`; areas `CRYPTO`, `FORMAT`, `STORE`, `REPO`, `REFS`, `NET`, `GOV`, `API`, `WORK`. A code is never reused or renumbered once released.
- Webhook headers `X-ALPHA-Event-Id`, `X-ALPHA-Delivery-Id`, `X-ALPHA-Signature`.
- Time rules: the authority sets the entry timestamp at sequencing; clients reject entries more than 5 minutes in the future of their clock or more than 5 minutes earlier than the previous entry.

## 9. Golden vectors required (P0-4, P0-5, P0-6)

Canonical CBOR of one of each object kind; every HKDF output; content key, nonce and chunk ID for three plaintexts (1 byte, 64 KiB, 1 MiB); full stored chunk bytes; one valid and one malleated Ed25519 signature; one full signed RefLogEntry with two approvals; padding bucket selection edge cases. Anti-self-confirmation: generated once by the Rust reference code, then re-derived by a throwaway Python script (`blake3`, `cbor2`, `cryptography`) in `tests/vectors/crosscheck/`; CI runs both.
