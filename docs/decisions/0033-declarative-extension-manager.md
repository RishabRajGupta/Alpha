# ADR-0033: Declarative Extension Manager (Desktop v1)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Scope:** Separately approved desktop work (`apps/alpha-desktop` only; `crates/` untouched)

## Context

Alpha is an independent desktop code editor and encrypted P2P VCS built with Tauri v2, Rust, React 19, TypeScript, and CodeMirror 6. It is not a Code-OSS fork and has no `vscode.*` API or Node extension host. Users want themes, snippets, and safe navigation commands from native Alpha packages, GitHub repositories, Open VSX, and custom catalogs without introducing third-party code execution or compromising Alpha's security and privacy guarantees.

## Decision

Implement a **declarative-only** Extension Manager (`v1`) inside `apps/alpha-desktop`:

1. **Zero Third-Party Code Execution:**
   - Only `runtime: "declarative"` is accepted; `wasm` and `worker-js` are reserved and rejected.
   - `permissions` must be empty in `v1`; `fs.read`, `vcs.read`, `lsp`, `terminal` are reserved and rejected.
   - No JavaScript, WebAssembly, native binaries, install scripts, `eval`, `Function`, dynamic `import()`, or injected HTML/CSS from extension content.
   - `.vsix` / Open VSX packages are inspected as JSONC + assets only: `main`/`browser` entrypoints and non-declarative contributions (`grammars`, `languages`, etc.) are ignored/reported, and packages with no remaining theme or snippet are blocked as incompatible.

2. **Trust & Integrity Model:**
   - **Vault Gate & Global Scope:** Every extension command requires an unlocked vault (`require_session`). Installs are stored globally in `app_data_dir/extensions/<id>@<version>/`, never inside repository `.alpha/` directories.
   - **Preview & Single-Use Staging:** Preparing an install validates the manifest and archive in `.staging/` and returns a preview with a single-use token (15-minute TTL, max 3 pending, cleared on restart). Cancel discards staging.
   - **SHA-256 Integrity:** Archive SHA-256 is always computed and recorded. A mismatch against a published checksum (asset digest, `.sha256`, or catalog field) is a hard block; a missing checksum requires explicit user acceptance. A matching checksum verifies archive integrity only and is never presented as proof of the author's identity (no signature verification in `v1`).
   - **Network & Privacy:** HTTPS-only `ureq` with size-capped streaming (25 MiB download, 100 MiB uncompressed, 5 MiB per file, 2,000 entries), redirect hop host allowlist checks, private/loopback IP refusal, and zero telemetry. Network requests occur only on explicit user action. Extension audit entries (`extensions/audit.jsonl`) record only timestamp, id, version, action, and archive hash—never URLs, tokens, file paths, or repo metadata.

## Consequences

- `crates/` core VCS, crypto, and sync crates remain completely isolated and unchanged.
- Extension keybindings never override built-in Alpha shortcuts; between extensions, the earliest installed enabled extension wins and updates preserve install order.
- Future runtime capabilities (`wasm`, permissions) require a separate ADR and sandboxing design.
