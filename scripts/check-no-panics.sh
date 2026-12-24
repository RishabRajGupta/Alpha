#!/usr/bin/env bash
# F1-6: Reject unwrap(), expect(), and panic!() in production library/binary code under crates/*/src/.
# Note: Workspace clippy already denies unwrap_used and expect_used; this script additionally
# checks for panic!( outside #[cfg(test)] blocks and test files.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
for f in crates/*/src/*.rs crates/*/src/**/*.rs; do
  [ -f "$f" ] || continue
  # Strip #[cfg(test)] mod tests { ... } from the tail of the file before checking.
  non_test=$(awk '/#\[cfg\(test\)\]/{exit} {print}' "$f")
  if echo "$non_test" | grep -nE '\.(unwrap|expect)\(|panic!\(' >/dev/null 2>&1; then
    echo "ERROR: panic/unwrap/expect found in production code of $f:" >&2
    echo "$non_test" | grep -nE '\.(unwrap|expect)\(|panic!\(' >&2
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "ok: zero unwrap/expect/panic in production crates/*/src/"
