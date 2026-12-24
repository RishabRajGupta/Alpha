#!/usr/bin/env bash
# F1-7: Generate CycloneDX 1.5 JSON SBOM for the Alpha workspace.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="target/alpha.cdx.json"
mkdir -p target

if cargo cyclonedx --version >/dev/null 2>&1; then
  cargo cyclonedx --format json --output-file "$OUT"
else
  cargo metadata --format-version 1 --locked --offline | python3 -c '
import json, sys, uuid, datetime
meta = json.load(sys.stdin)
components = []
for pkg in meta.get("packages", []):
    name = pkg["name"]
    ver = pkg["version"]
    components.append({
        "type": "library",
        "name": name,
        "version": ver,
        "licenses": [{"license": {"id": pkg["license"]}}] if pkg.get("license") else [],
        "purl": f"pkg:cargo/{name}@{ver}",
    })
bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "component": {"type": "application", "name": "alpha", "version": "0.0.0"}
    },
    "components": components,
}
with open("'"$OUT"'", "w") as f:
    json.dump(bom, f, indent=2)
print(f"ok: wrote {len(components)} components to '"$OUT"'")
'
fi
