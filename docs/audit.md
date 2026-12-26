# Alpha Security & Resource Limits Audit (`docs/audit.md`)

> Recorded during Phase 1/2 hardening without modifying the audited code paths below.

## 1. `PutChunk` & Storage Quota / Frame Limits
1. **Unchecked `DiskChunkStore` & `DiskChunkStorage` chunk sizes and total disk quota**
   - `crates/alpha-net/src/p2p.rs:524` (`DiskChunkStore::put_alp1_chunk`) and `crates/alpha-server/src/lib.rs:77` (`DiskChunkStorage::put_alp1_chunk`) write `stored` directly to disk without enforcing `MAX_CHUNK_FRAME_LEN` (`1 MiB + 64 bytes`), per-repo quota, or total node disk limits. Only `InMemoryNodeStorage` (`crates/alpha-node/src/lib.rs:302`) checks `stored.len() > MAX_CHUNK_FRAME_LEN`.
   - **Impact:** Any authorized `Writer` (or unauthenticated client on `alpha-server` HTTP) can exhaust disk space via repeated `PutChunk` frames.
2. **QUIC vs. `alpha-proto` frame cap mismatch**
   - `crates/alpha-net/src/p2p.rs:54` sets `MAX_QUIC_FRAME_BYTES = 8 * 1024 * 1024` (8 MiB), while `crates/alpha-proto/src/lib.rs:22-24` caps `MAX_FRAME_LEN` at `4 MiB` and `MAX_CHUNK_FRAME_LEN` at `1 MiB + 64 bytes`.
   - **Impact:** A peer can force an 8 MiB allocation in `read_framed_stream` before `SyncEnvelope::decode_frame` rejects it.
3. **No rate-limiting or per-peer byte budget on `PutChunk` / `GetChunks`**
   - Neither `StorageNode::handle_frame` (`crates/alpha-node/src/lib.rs:426`) nor `handle_incoming_sync` (`crates/alpha-net/src/p2p.rs`) rate-limits `PutChunk` or `GetChunks` requests per peer or per connection.

## 2. `alpha-server` HTTP Relay (`crates/alpha-server/src/lib.rs`)
1. **Unauthenticated `/v1/sync` and `/v1/inbox/{repo_id}` endpoints**
   - `crates/alpha-server/src/lib.rs:260-325`: `POST /v1/sync` forwards frames directly to `s.storage_node.handle_frame(&body)` / `s.authority.handle_frame(&body)` with no bearer token, mTLS, or `NodeCert` authentication, and `AuthorityGroup` on `alpha-server` does not enforce a per-repo peer allowlist.
2. **Path-traversal / unbounded inbox growth in `post_inbox_handler`**
   - `crates/alpha-server/src/lib.rs:316-320`: `repo_id` from `AxumPath` is joined directly into `s.data_dir.join("inbox").join(&repo_id)` without hex/length validation, and `s.inboxes` / `msg-{count}.cbor` grows unboundedly in memory and on disk.

## 3. `alpha-cli` Legacy Key & Sync Paths (`crates/alpha-cli/src/lib.rs`)
1. **Deterministic node keys in `load_net_and_nodes`**
   - `crates/alpha-cli/src/lib.rs:1573-1575`: derives storage node signing keys from `blake3_hash(rec.dir.as_bytes())` and operator identity from `blake3_hash(rec.operator.as_bytes())` rather than random persisted keys.
2. **Legacy `alpha-iroh-v1:` / `alpha-id:` CLI sync**
   - CLI `alpha network` / `alpha push` / `alpha pull` still use the older `alpha-cli` sync paths rather than the desktop `alpha-invite-v1:` invite workflow.

## 4. `alpha-net` P2P & `invites.cbor` Growth (`crates/alpha-net/src/p2p.rs`)
1. **Unbounded `invites.cbor` retention**
   - `StoredInviteRecord` entries remain in `.alpha/invites.cbor` indefinitely after expiration/redemption; expired entries should eventually be pruned (while retaining used/active hashes or rotating `invite_epoch` / pruning expired unused records after `now_ms > expires_at_ms`).
2. **MLS (`alpha-mls`) not wired into P2P sync**
   - `alpha-mls` (`MlsGroup`) is implemented and tested in `crates/alpha-mls` and `crates/alpha-ffi`, but `crates/alpha-net/src/p2p.rs` uses `UnlockedKeyStore` `EpochSecret`s directly rather than MLS group commits/welcomes.

## 5. Desktop (`apps/alpha-desktop/src-tauri/src/lib.rs`)
1. **Remaining benign/non-critical `let _ =` calls**
   - UI event emissions (`app.emit("alpha://sync-status", ...)`), best-effort empty directory pruning (`fs::remove_dir(d)`), and background `node.seed_from_repo` refreshes still use `let _ =`.
2. **Background filesystem scans**
   - `repo_list_tree` and `repo_dependency_graph` recursively walk the worktree (skipping `.alpha`, `.git`, `node_modules`, `target`); very large monorepos could still hit high I/O if depth/file-count caps aren't configurable.
