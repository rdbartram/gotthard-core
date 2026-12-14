#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export RUSTUP_TOOLCHAIN="${FUZZ_NIGHTLY:-nightly-2026-12-12}"
# cargo-fuzz 0.13.2 runs Cargo internally and has no --locked flag of its own.
export PATH="$PWD/scripts/locked-cargo:$PATH"
test "$(cargo-fuzz fuzz --version)" = "cargo-fuzz 0.13.2"
echo "Build fuzz targets (${RUSTUP_TOOLCHAIN})"
cargo-fuzz fuzz build
echo "Fuzz smoke (${CI_FUZZ_SECS:-60}s per target, ${RUSTUP_TOOLCHAIN})"
targets="$(cargo-fuzz fuzz list)"
if [ -z "$targets" ]; then
  echo "FAIL: no fuzz targets found" >&2
  exit 1
fi
while IFS= read -r target; do
  [ -z "$target" ] && continue
  echo "== fuzz-smoke: $target (${CI_FUZZ_SECS:-60}s)"
  if [ -d "fuzz/seeds/$target" ]; then
    mkdir -p "fuzz/corpus/$target"
    cargo-fuzz fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- -max_total_time="${CI_FUZZ_SECS:-60}"
  else
    cargo-fuzz fuzz run "$target" -- -max_total_time="${CI_FUZZ_SECS:-60}"
  fi
done <<< "$targets"
echo "Fuzz lockfile drift check"
git diff --exit-code fuzz/Cargo.lock
