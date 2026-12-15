#!/usr/bin/env bash
# Checks the structure of the specification in spec/.
#
# Fails if:
#   - any of the six construction stubs spec/01-*.md .. spec/06-*.md is
#     missing, or lacks one of the required headings (exact whole line);
#   - spec/00-overview.md is missing, or does not list every label of the
#     label registry.
set -euo pipefail

cd "$(dirname "$0")/.."

headings=(
  "## Purpose"
  "## Components used"
  "## Construction"
  "## Security goals (malicious server)"
  "## Non-goals"
  "## Open questions"
  "## Model"
)

labels=(
  "gotthard/v1/state"
  "gotthard/v1/history"
  "gotthard/v1/history-wrap"
  "gotthard/v1/item"
  "gotthard/v1/item-chunk"
  "gotthard/v1/item-chunk-key"
  "gotthard/v1/account-archive"
  "gotthard/v1/roster"
  "gotthard/v1/pending-veto"
  "gotthard/v1/pairing-code"
  "gotthard/v1/recovery-code"
  "gotthard/v1/recovery-bind"
  "gotthard/v1/index-segment"
  "gotthard/v1/share-link"
  "gotthard/v1/index-manifest"
  "gotthard/v1/item-sig"
  "gotthard/v1/admin-approval"
)

fail=0

for n in 01 02 03 04 05 06; do
  shopt -s nullglob
  files=(spec/"$n"-*.md)
  shopt -u nullglob
  if [ "${#files[@]}" -ne 1 ]; then
    echo "FAIL: expected exactly one spec/$n-*.md, found ${#files[@]}"
    fail=1
    continue
  fi
  f="${files[0]}"
  for h in "${headings[@]}"; do
    if ! grep -Fxq -- "$h" "$f"; then
      echo "FAIL: $f lacks heading '$h'"
      fail=1
    fi
  done
done

overview=spec/00-overview.md
if [ ! -f "$overview" ]; then
  echo "FAIL: $overview is missing"
  fail=1
else
  for l in "${labels[@]}"; do
    if ! grep -Fq -- "| \`$l\` |" "$overview"; then
      echo "FAIL: $overview does not list label '$l'"
      fail=1
    fi
  done
fi

if [ "$fail" -ne 0 ]; then
  echo "check-spec: FAIL"
  exit 1
fi
echo "check-spec: PASS"
