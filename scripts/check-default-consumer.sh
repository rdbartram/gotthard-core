#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# The isolated workspace needs its own root package entry and dependency subset.
# Resolve metadata offline, then verify every registry input before compiling.
target_dir="${CARGO_TARGET_DIR:-target}"
mkdir -p "$target_dir"
tmp=$(mktemp -d "$target_dir/default-consumer.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
cp Cargo.lock "$tmp/Cargo.lock"
export CARGO_RESOLVER_LOCKFILE_PATH="$tmp/Cargo.lock"
manifest=scripts/default-consumer/Cargo.toml
cargo tree --offline --manifest-path "$manifest" --depth 0 >/dev/null
python3 -I - "$tmp/Cargo.lock" <<'PY'
import sys
import tomllib

def registry_inputs(path):
    with open(path, "rb") as lock:
        return {(p["name"], p["version"], p["source"], p.get("checksum"))
                for p in tomllib.load(lock)["package"] if "source" in p}

extra = registry_inputs(sys.argv[1]) - registry_inputs("Cargo.lock")
if extra:
    sys.exit(f"Consumer dependencies missing from workspace Cargo.lock: {sorted(extra)}")
PY
cargo check --locked --offline --manifest-path "$manifest" --target-dir "$target_dir"
