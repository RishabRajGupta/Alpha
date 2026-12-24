#!/usr/bin/env bash
# F1-4: Verify all required fuzz targets exist in fuzz/Cargo.toml and fuzz/fuzz_targets/
# (fails if any target is deleted). When cargo-fuzz is installed and ALPHA_RUN_FUZZ=1,
# runs each target for 60s.
set -euo pipefail
cd "$(dirname "$0")/.."

REQUIRED_TARGETS=(
  canonical_cbor
  chunk_header
  object_kind
  signed_object
  sync_frame
  tree_entry
  bundle_import
  alphaignore
  invite_ticket
  inbox_payload
  grant_payload
)

for t in "${REQUIRED_TARGETS[@]}"; do
  if [ ! -f "fuzz/fuzz_targets/${t}.rs" ]; then
    echo "ERROR: required fuzz target missing: fuzz/fuzz_targets/${t}.rs" >&2
    exit 1
  fi
  if ! grep -q "name = \"${t}\"" fuzz/Cargo.toml; then
    echo "ERROR: required fuzz target missing from fuzz/Cargo.toml: ${t}" >&2
    exit 1
  fi
done

echo "ok: all ${#REQUIRED_TARGETS[@]} required fuzz targets present"

if [ "${ALPHA_RUN_FUZZ:-0}" = "1" ]; then
  cd fuzz
  for t in "${REQUIRED_TARGETS[@]}"; do
    cargo +nightly fuzz run "$t" -- -max_total_time=60
  done
fi
