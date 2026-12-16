#!/usr/bin/env bash
# Pass only if cargo check fails for the browser target and its output includes
# getrandom's missing-source message. Cargo can stop at getrandom before it
# checks the core, so this check can miss other browser build errors.
# See README.md, "Building for the browser".
set -euo pipefail
cd "$(dirname "$0")/.."

# RUSTFLAGS could select another getrandom backend, so ignore the caller's.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
if output=$(cargo check --locked -p gotthard-core --target wasm32-unknown-unknown 2>&1); then
  echo "wasm: the core built without a random source chosen by the application" >&2
  exit 1
fi
if ! grep -q 'you may need to enable the "wasm_js" crate feature' <<<"$output"; then
  printf '%s\n' "$output" >&2
  echo "wasm: the build failed for another reason than the missing random source" >&2
  exit 1
fi
echo "wasm: refused without a random source, as intended"
