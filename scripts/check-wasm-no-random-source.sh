#!/usr/bin/env bash
# The core must not build for the browser target unless the application chose a random source.
# See README.md, "Building for the browser". This does not show that a browser build works.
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
