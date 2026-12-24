#!/usr/bin/env bash
# Verify CORE_CRATES in scripts/ci.sh matches the core-crate list in CLAUDE.md.
set -euo pipefail
cd "$(dirname "$0")/.."

CI_LINE=$(grep '^CORE_CRATES=' scripts/ci.sh | sed -E 's/CORE_CRATES=\((.*)\)/\1/')
CLAUDE_LINE=$(grep 'cargo build --target wasm32-unknown-unknown' CLAUDE.md | tr ' ' '\n' | grep '^alpha-' | tr '\n' ' ' | sed 's/ *$//')

if [ "$CI_LINE" != "$CLAUDE_LINE" ]; then
  echo "ERROR: Core crate list mismatch between scripts/ci.sh and CLAUDE.md" >&2
  echo "  scripts/ci.sh: $CI_LINE" >&2
  echo "  CLAUDE.md:     $CLAUDE_LINE" >&2
  exit 1
fi
echo "ok: core-crate parity verified ($CI_LINE)"
