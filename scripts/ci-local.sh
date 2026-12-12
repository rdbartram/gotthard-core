#!/usr/bin/env bash
# Local CI: the same checks as .github/workflows/ci.yml, run on the developer's machine.
# Hosted CI is manual-only during bulk development (Ryan, 2026-12-12) to save runner minutes.
# Run before every merge: bash scripts/ci-local.sh
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

step() { printf '\n== %s\n' "$1"; }

step "Cooldown tests"; bash scripts/test-cooldown.sh
step "Dependency cooldown"; bash scripts/check-cooldown.sh

step "Format";    cargo fmt --check
step "Clippy";    cargo clippy --all-targets -- -D warnings
step "Test";      cargo test --workspace
step "cargo deny"; cargo deny check

# Later tasks append their checks here (spec headings, ProVerif models, fuzz smoke).
for extra in scripts/check-spec.sh scripts/check-proverif.sh; do
  if [ -f "$extra" ]; then step "$extra"; bash "$extra"; fi
done

printf '\nci-local: all checks passed\n'
