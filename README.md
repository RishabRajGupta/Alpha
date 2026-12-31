# Alpha

End-to-end encrypted, peer-to-peer version control system (`alpha` CLI + `Alpha Desktop` Tauri v2 app).

## Architecture
- **Core Cryptography & Format (`#![no_std]` + `alloc`, `wasm32`-compatible):**
  - `alpha-crypto`: XChaCha20-Poly1305 AEAD, BLAKE3, Argon2id, Ed25519/X25519, BIP-39 identity keys.
  - `alpha-format`: Canonical CBOR objects, `SignedObject`, `SequencedRefLogEntry`, `NodeCert`.
  - `alpha-chunker`: FastCDC content-defined chunking and `ALP1` authenticated encryption.
  - `alpha-vcs`: Content-addressed blobs, Merkle trees, snapshots, 3-way merge, `.alphaignore`.
  - `alpha-refs`: Encrypted ref metadata, `RefLogStateMachine`, `KeyLog` epoch chain.
  - `alpha-proto`: Framed wire protocol (`alpha/sync/1`) for chunk, ref-log, and invite exchange.
  - `alpha-mls`, `alpha-collab`, `alpha-gov`: MLS group state, sealed external inbox/grants, change requests & hash-chained audit logs.
- **Storage, Networking & Nodes:**
  - `alpha-store`: `.alpha/` atomic store, SQLite `meta.db`, `KeychainIdentityStore`, signed `PolicyManifest` & `project_index`.
  - `alpha-authority` / `alpha-authority-node`: Pure authority state machine + OpenRaft/SQLite node.
  - `alpha-node`, `alpha-replication`, `alpha-scheduler`, `alpha-net`, `alpha-server`: Storage node, rendezvous placement, embedded `iroh` P2P transport, and optional HTTP relay.
- **Applications & FFI:**
  - `alpha-cli`: `alpha` command-line tool.
  - `alpha-ffi`: C ABI (`cbindgen`) and `wasm32-unknown-unknown` bindings.
  - `apps/alpha-desktop`: Tauri v2 + React + TypeScript + CodeMirror 6 desktop application.

## Build & Test
```bash
# Full workspace + wasm32 + desktop CI gate
scripts/ci.sh all

# Desktop-only build, clippy, fmt, and unit tests
scripts/ci.sh desktop

# Run the desktop app in dev mode
cd apps/alpha-desktop && npm install && npm run tauri dev
```

## License
Pending maintainer selection (see project owner).
