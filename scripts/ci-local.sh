#!/usr/bin/env bash
# Local CI: mirrors the jobs in .github/workflows/ci.yml on the developer's machine.
# Hosted CI is manual-only during bulk development (Ryan, 2026-12-12) to save runner minutes.
# Run before every merge: bash scripts/ci-local.sh
# Opt-in fuzz smoke (60 s per target): CI_FUZZ=1 bash scripts/ci-local.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

step() { printf '\n== %s\n' "$1"; }

step "Cooldown tests"; bash scripts/test-cooldown.sh
step "Dependency cooldown"; bash scripts/check-cooldown.sh

step "Format";        cargo fmt --check
step "Format (fuzz)"; cargo fmt --check --manifest-path fuzz/Cargo.toml
step "Clippy";        cargo clippy --all-targets -- -D warnings

step "Default-feature consumer compile check"
# Seed the isolated consumer from the same dependency versions checked above.
consumer_build_dir="${CARGO_TARGET_DIR:-target}/default-consumer"
mkdir -p "$consumer_build_dir"
cp Cargo.lock "$consumer_build_dir/Cargo.lock"
CARGO_RESOLVER_LOCKFILE_PATH="$consumer_build_dir/Cargo.lock" \
  cargo check --offline --manifest-path scripts/default-consumer/Cargo.toml --target-dir "${CARGO_TARGET_DIR:-target}"

step "KAT generator compile check"
cargo check -p gotthard-core --features kat-gen --tests

step "Fuzzing cfg check"
RUSTFLAGS="--cfg fuzzing" cargo check --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-cfg" -p gotthard-core --all-targets
RUSTFLAGS="--cfg fuzzing" cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-cfg-bins" --bins

step "Test (PROPTEST_CASES=${PROPTEST_CASES:-1024})"
PROPTEST_CASES="${PROPTEST_CASES:-1024}" cargo test --workspace

step "Release history tests"
if [ -f crates/core/tests/history.rs ]; then
  PROPTEST_CASES="${PROPTEST_CASES:-1024}" cargo test --release -p gotthard-core --test history
else
  echo "crates/core/tests/history.rs not present yet (added in Task 10); skipping --release history check"
fi

step "cargo deny"; cargo deny check

step "Spec checks";     bash scripts/check-spec.sh
step "ProVerif models"; bash scripts/check-proverif.sh

if [ "${CI_FUZZ:-0}" = "1" ]; then
  FUZZ_NIGHTLY="${FUZZ_NIGHTLY:-nightly-2026-12-12}"
  step "Build fuzz targets (${FUZZ_NIGHTLY})"
  cargo +"$FUZZ_NIGHTLY" fuzz build
  step "Fuzz smoke (${CI_FUZZ_SECS:-60}s per target, ${FUZZ_NIGHTLY})"
  targets="$(cargo +"$FUZZ_NIGHTLY" fuzz list)"
  if [ -z "$targets" ]; then
    echo "FAIL: no fuzz targets found" >&2
    exit 1
  fi
  while IFS= read -r target; do
    [ -z "$target" ] && continue
    echo "== fuzz-smoke: $target (${CI_FUZZ_SECS:-60}s)"
    if [ -d "fuzz/seeds/$target" ]; then
      mkdir -p "fuzz/corpus/$target"
      cargo +"$FUZZ_NIGHTLY" fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- -max_total_time="${CI_FUZZ_SECS:-60}"
    else
      cargo +"$FUZZ_NIGHTLY" fuzz run "$target" -- -max_total_time="${CI_FUZZ_SECS:-60}"
    fi
  done <<< "$targets"
  step "Fuzz lockfile drift check"
  git diff --exit-code fuzz/Cargo.lock
else
  step "Fuzz smoke (skipped)"
  echo "Set CI_FUZZ=1 to run 60 s per fuzz target locally."
fi

printf '\nci-local: all checks passed\n'
