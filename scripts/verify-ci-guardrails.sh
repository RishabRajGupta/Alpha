#!/usr/bin/env bash
# P0-1 guardrail self-test: the CI gates must FAIL on
#   (1) a seeded clippy warning, and
#   (2) a seeded wasm32-incompatible dependency in a core crate.
# Each defect is seeded on its own, the matching gate must exit non-zero, and
# the tree is then restored byte-for-byte. A final clean run proves restoration.
set -uo pipefail
cd "$(dirname "$0")/.."

CRATE=crates/alpha-mls
LIB=$CRATE/src/lib.rs
MANIFEST=$CRATE/Cargo.toml
LOCK=Cargo.lock
BACKUP=$(mktemp -d)

cp "$LIB" "$BACKUP/lib.rs"
cp "$MANIFEST" "$BACKUP/Cargo.toml"
cp "$LOCK" "$BACKUP/Cargo.lock"

restore() {
  cp "$BACKUP/lib.rs" "$LIB"
  cp "$BACKUP/Cargo.toml" "$MANIFEST"
  cp "$BACKUP/Cargo.lock" "$LOCK"
  rm -rf "$BACKUP"
}
trap restore EXIT

fail=0

echo "== baseline: gates are green before seeding =="
scripts/ci.sh clippy >/dev/null 2>&1 || { echo "FAIL: baseline clippy is not clean"; exit 1; }
scripts/ci.sh wasm   >/dev/null 2>&1 || { echo "FAIL: baseline wasm32 build is not clean"; exit 1; }
echo "ok"

echo "== seed 1: clippy warning (needless_return) =="
cat >> "$LIB" <<'EOF'

#[doc(hidden)]
pub fn seeded_clippy_defect() -> u8 {
    return 1;
}
EOF
CLIPPY_OUT="$BACKUP/clippy.out"
if scripts/ci.sh clippy >"$CLIPPY_OUT" 2>&1; then
  echo "FAIL: clippy gate did NOT catch the seeded warning"; fail=1
elif ! grep -q "needless_return" "$CLIPPY_OUT"; then
  echo "FAIL: clippy gate failed for an unexpected reason:"; cat "$CLIPPY_OUT"; fail=1
else
  grep -E "^error" "$CLIPPY_OUT" | head -n 3
  echo "ok: clippy gate rejected seeded needless_return warning"
fi
cp "$BACKUP/lib.rs" "$LIB"

echo "== seed 2: wasm32-incompatible dependency (tokio full) =="
cat >> "$MANIFEST" <<'EOF'

[target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies.tokio]
version = "1"
features = ["full"]
EOF
WASM_OUT="$BACKUP/wasm.out"
if scripts/ci.sh wasm >"$WASM_OUT" 2>&1; then
  echo "FAIL: wasm32 gate did NOT catch the seeded dependency"; fail=1
elif ! grep -Eqi "wasm|unsupported|mio" "$WASM_OUT"; then
  echo "FAIL: wasm32 gate failed for an unexpected reason:"; cat "$WASM_OUT"; fail=1
else
  grep -E "^error" "$WASM_OUT" | head -n 3
  echo "ok: wasm32 gate rejected seeded wasm32-incompatible dependency"
fi
cp "$BACKUP/lib.rs" "$LIB"
cp "$BACKUP/Cargo.toml" "$MANIFEST"
cp "$BACKUP/Cargo.lock" "$LOCK"

echo "== restored: gates are green again =="
scripts/ci.sh clippy >/dev/null 2>&1 || { echo "FAIL: clippy dirty after restore"; fail=1; }
scripts/ci.sh wasm   >/dev/null 2>&1 || { echo "FAIL: wasm32 dirty after restore"; fail=1; }
echo "ok"

if [ "$fail" -eq 0 ]; then echo "GUARDRAILS OK"; else echo "GUARDRAILS BROKEN"; fi
exit "$fail"
