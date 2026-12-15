#!/usr/bin/env bash
# Catalog the normal dependency graph of the release library on the build host.
set -euo pipefail
cd "$(dirname "$0")/.."

version=1.57.2
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) platform=darwin_arm64; sha=38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224 ;;
  Darwin-x86_64) platform=darwin_amd64; sha=73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908 ;;
  Linux-aarch64) platform=linux_arm64; sha=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;;
  Linux-x86_64) platform=linux_amd64; sha=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
  *) echo "Unsupported Syft platform: $(uname -sm)" >&2; exit 1 ;;
esac

mkdir -p target
tmp=$(mktemp -d target/sbom.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
asset="syft_${version}_${platform}.tar.gz"
curl -q -fsSL --proto '=https' --retry 3 \
  "https://github.com/anchore/syft/releases/download/v$version/$asset" -o "$tmp/$asset"
printf '%s  %s\n' "$sha" "$tmp/$asset" | shasum -a 256 -c -
tar -xzf "$tmp/$asset" -C "$tmp" syft
# Cargo selects features, target conditions and dependency kinds for this package.
# Preserve the selected edges and registry checksums in a Syft-readable input.
cargo tree --locked -p gotthard-core -e normal --prefix depth --format '|{p}' > "$tmp/tree"
python3 -I - "$tmp/tree" "$tmp/Cargo.lock" <<'GEN'
import json
import sys
import tomllib
from pathlib import Path

with open("Cargo.lock", "rb") as file:
    records = {(p["name"], p["version"]): p for p in tomllib.load(file)["package"]}
edges = {}
parents = []
for line in Path(sys.argv[1]).read_text().splitlines():
    depth, package = line.split("|", 1)
    name, version, *_ = package.split()
    key = (name, version.removeprefix("v"))
    parents = parents[:int(depth)]
    if len(parents) != int(depth):
        sys.exit("Invalid cargo tree depth")
    edges.setdefault(key, set())
    if parents:
        edges[parents[-1]].add(key)
    parents.append(key)

if not edges or next(iter(edges))[0] != "gotthard-core" or any(n == "gotthard-testkit" for n, _ in edges):
    sys.exit("Expected the gotthard-core release graph")

with open(sys.argv[2], "w") as out:
    print("version = 4", file=out)
    for key, deps in sorted(edges.items()):
        print("\n[[package]]", file=out)
        for field in ("name", "version", "source", "checksum"):
            if field in records[key]:
                print(f"{field} = {json.dumps(records[key][field])}", file=out)
        print("dependencies =", json.dumps([" ".join(d) for d in sorted(deps)]), file=out)
GEN
SYFT_CHECK_FOR_APP_UPDATE=false "$tmp/syft" scan "file:$tmp/Cargo.lock" \
  -o "cyclonedx-json=$tmp/sbom.cdx.json"

python3 -I - "$tmp/Cargo.lock" "$tmp/sbom.cdx.json" <<'CHECK'
import json
import sys
import tomllib

with open(sys.argv[1], "rb") as file:
    expected = {(p["name"], p["version"]) for p in tomllib.load(file)["package"]}
with open(sys.argv[2]) as file:
    bom = json.load(file)
if bom["bomFormat"] != "CycloneDX" or not bom["specVersion"]:
    sys.exit("Expected a CycloneDX SBOM")
actual = {(c["name"], c.get("version")) for c in bom["components"] if c["type"] != "file"}
if actual != expected:
    sys.exit(f"SBOM differs from release graph: missing={expected-actual}, extra={actual-expected}")
CHECK
mv "$tmp/sbom.cdx.json" target/sbom.cdx.json
echo "Wrote target/sbom.cdx.json"
