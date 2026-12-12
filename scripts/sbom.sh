#!/usr/bin/env bash
# Scan the complete workspace lockfile, including dev and target-specific crates.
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
SYFT_CHECK_FOR_APP_UPDATE=false "$tmp/syft" scan file:Cargo.lock \
  -o "cyclonedx-json=$tmp/sbom.cdx.json"

# Fail closed if the cataloger misses a workspace member or dependency.
python3 -I - "$tmp/sbom.cdx.json" <<'PY'
import json
import sys
import tomllib

with open("Cargo.lock", "rb") as lock:
    packages = tomllib.load(lock)["package"]
with open(sys.argv[1]) as stream:
    bom = json.load(stream)
if bom["bomFormat"] != "CycloneDX" or not bom["specVersion"]:
    sys.exit("Expected a CycloneDX SBOM")
missing = {(p["name"], p["version"]) for p in packages} - {
    (c["name"], c.get("version")) for c in bom["components"]
}
if missing:
    sys.exit(f"Missing Cargo.lock packages in SBOM: {sorted(missing)}")
PY
mv "$tmp/sbom.cdx.json" target/sbom.cdx.json
echo "Wrote target/sbom.cdx.json"
