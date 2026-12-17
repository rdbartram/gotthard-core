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
step "Clippy";        cargo clippy --locked --all-targets -- -D warnings

step "Default-feature consumer compile check"
bash scripts/check-default-consumer.sh

step "Browser target refused without a random source"
bash scripts/check-wasm-no-random-source.sh

step "KAT generator compile check"
cargo check --locked -p gotthard-core --features kat-gen --tests

step "Fuzzing cfg check"
RUSTFLAGS="--cfg fuzzing" cargo check --locked --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-cfg" -p gotthard-core --all-targets
RUSTFLAGS="--cfg fuzzing" cargo check --manifest-path fuzz/Cargo.toml --locked --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-cfg-bins" --bins

step "Test (PROPTEST_CASES=${PROPTEST_CASES:-1024})"
PROPTEST_CASES="${PROPTEST_CASES:-1024}" cargo test --locked --workspace

step "Release history and escrow tests"
if [ -f crates/core/tests/history.rs ]; then
  PROPTEST_CASES="${PROPTEST_CASES:-1024}" cargo test --locked --release -p gotthard-core --test history --test tenant_escrow
else
  echo "crates/core/tests/history.rs not present yet (added in Task 10); skipping --release history check"
fi

step "Release invitation tests (full)"
cargo test --locked --release -p gotthard-core --test invitations --test invite_honest -- --ignored
cargo test --locked --release -p gotthard-core --test company_copy -- --ignored every_order

step "cargo deny"; cargo deny --locked check
step "cargo deny (fuzz)"; cargo deny --locked --manifest-path fuzz/Cargo.toml --config deny.toml check advisories bans sources

step "Spec checks";     bash scripts/check-spec.sh
step "ProVerif models"; bash scripts/check-proverif.sh

if [ "${CI_FUZZ:-0}" = "1" ]; then
  bash scripts/fuzz-smoke.sh
else
  step "Fuzz smoke (skipped)"
  echo "Set CI_FUZZ=1 to run 60 s per fuzz target locally."
fi

printf '\nci-local: all checks passed\n'
