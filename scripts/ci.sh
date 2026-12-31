#!/usr/bin/env bash
# Single source of truth for the Alpha CI gates. The GitHub workflow calls this
# script, and so do the guardrail self-tests, so what CI runs is what we test.
#
# Usage: scripts/ci.sh <fmt|clippy|test|deny|audit|wasm|wasm-test|desktop|all>
set -euo pipefail
cd "$(dirname "$0")/.."

# Core crates (v1.1 E7, ADR-0007). Must stay alloc-only and build for wasm32.
CORE_CRATES=(alpha-crypto alpha-format alpha-chunker alpha-vcs alpha-refs alpha-proto alpha-mls alpha-collab alpha-gov)
WASM_TARGET=wasm32-unknown-unknown

wasm_build() {
  local args=() skipped=()
  for c in "${CORE_CRATES[@]}"; do
    if [ -d "crates/$c" ]; then args+=(-p "$c"); else skipped+=("$c"); fi
  done
  if [ "${#args[@]}" -eq 0 ]; then echo "no core crates present" >&2; exit 1; fi
  if [ "${#skipped[@]}" -gt 0 ]; then
    echo "note: core crates not yet created (phase order): ${skipped[*]}"
    if [ "${ALPHA_REQUIRE_ALL_CORE:-0}" = "1" ]; then
      echo "error: ALPHA_REQUIRE_ALL_CORE=1 but crates are missing" >&2
      exit 1
    fi
  fi
  if [ -d "crates/alpha-ffi" ]; then
    args+=(-p "alpha-ffi")
  fi
  if [ -d "crates/alpha-authority" ]; then
    args+=(-p "alpha-authority")
  fi
  cargo build --target "$WASM_TARGET" "${args[@]}"
}

case "${1:-all}" in
  fmt)       cargo fmt --check ;;
  clippy)    cargo clippy --all-targets -- -D warnings ;;
  test)      cargo test --workspace ;;
  deny)      cargo deny check ;;
  audit)     cargo audit ;;
  sbom)      bash scripts/generate-sbom.sh ;;
  wasm)      wasm_build ;;
  wasm-test) cargo test --target "$WASM_TARGET" -p alpha-crypto -p alpha-vcs -p alpha-refs -p alpha-proto -p alpha-mls -p alpha-authority -p alpha-collab -p alpha-gov -p alpha-ffi ;;
  desktop)
    npm --prefix apps/alpha-desktop run build
    npm --prefix apps/alpha-desktop test
    cargo fmt --manifest-path apps/alpha-desktop/src-tauri/Cargo.toml --check
    cargo check --manifest-path apps/alpha-desktop/src-tauri/Cargo.toml
    cargo clippy --manifest-path apps/alpha-desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path apps/alpha-desktop/src-tauri/Cargo.toml
    ;;
  parity)    bash scripts/check-core-parity.sh ;;
  fuzz)      bash scripts/check-fuzz-targets.sh ;;
  no-panics) bash scripts/check-no-panics.sh ;;
  all)
    "$0" parity
    "$0" fuzz
    "$0" no-panics
    "$0" fmt
    "$0" clippy
    "$0" test
    "$0" deny
    "$0" audit
    "$0" sbom
    "$0" wasm
    "$0" wasm-test
    "$0" desktop
    ;;
  *) echo "unknown gate: $1" >&2; exit 2 ;;
esac
