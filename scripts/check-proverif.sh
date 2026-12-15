#!/usr/bin/env bash
# Runs ProVerif on the construction models in models/proverif/.
#
# Conventions in the models:
#   - every query is its own `query ... .` statement, and the statement starts
#     at the beginning of a line with the word `query`;
#   - a sanity (reachability) query carries the tag `(* sanity *)` on that
#     same first line;
#   - a query the spec states but that is false under the stated model (a spec
#     defect for G0) carries `(* expect-false: G0-<n> *)` on that first line.
#     It must report `is false`, like a sanity query, but is labelled
#     KNOWN-FALSE so it is never mistaken for a passing check.
#   - a negative control (the goal query with one check removed by a scenario
#     flag) carries `(* control: <id> *)` on that first line. It must report
#     `is false`: the mutation must produce a counterexample.
#
# ProVerif prints one main `RESULT ... is true|false.` line per query, in
# source order. The i-th RESULT line is paired with the i-th query statement.
#
# Fails if:
#   - any of the models is missing, or a model has no sanity query;
#   - a model uses `axiom` or `restriction` (assumptions, not proofs), weakens
#     the attacker with `set attacker`, adds `not` (secrecy assumptions), or
#     declares a private free channel;
#   - proverif exits non-zero, or prints no RESULT lines, or the number of
#     RESULT lines differs from the number of query statements;
#   - any output line contains `cannot be proved`;
#   - a query not tagged sanity does not report `is true`;
#   - a sanity or expect-false query does not report `is false` (for sanity:
#     its event is unreachable,
#     so the model would pass vacuously).
#
# ProVerif binary: $PROVERIF if set, else `proverif` on PATH, else the
# local opam switch `gotthard`.
set -euo pipefail

cd "$(dirname "$0")/.."

models=(history_keys device_group admin_recovery recovery_escrow index_segment share_link chunked_sealing item_authorship)

if [ -n "${PROVERIF:-}" ]; then
  pv() { $PROVERIF "$@"; }
elif command -v proverif >/dev/null 2>&1; then
  pv() { proverif "$@"; }
elif command -v opam >/dev/null 2>&1 && opam switch list -s 2>/dev/null | grep -qx gotthard; then
  pv() { opam exec --switch=gotthard -- proverif "$@"; }
else
  echo "FAIL: proverif not found (set PROVERIF, put proverif on PATH, or create opam switch gotthard)" >&2
  exit 1
fi

echo "$(pv --help 2>&1 | head -1)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fail=0
bad() { echo "FAIL: $*"; fail=1; }

# Run the identical security query under each tagged mutation. Keep the
# production model runnable directly in ProVerif. Only the mode and the set
# of queries change. Mutated queries must have a reconstructed counterexample.
authorship_control() {
  local control=$1
  awk -v control="$control" '
    /^query[[:space:]]/ {
      in_query = 1
      keep = 0
      if (index($0, "(* fails: ")) {
        tags = $0
        sub(/^.*\(\* fails: /, "", tags)
        sub(/ \*\).*$/, "", tags)
        if (tags !~ /^A[1-8]( A[1-8])*$/) {
          print "invalid authorship control list: " tags > "/dev/stderr"
          exit 1
        }
        keep = index(" " tags " ", " " control " ") != 0
      } else if (!index($0, "(* sanity *)")) {
        print "untagged authorship security query: " $0 > "/dev/stderr"
        exit 1
      }
      if (keep) selected++
    }
    in_query {
      if (keep) print
      if (/\.[[:space:]]*(\(\*.*\*\)[[:space:]]*)?$/) in_query = 0
      next
    }
    /^  let mode = baseline in$/ { sub(/baseline/, control); switches++ }
    { print }
    END { if (switches != 1 || !selected || in_query) exit 1 }
  ' models/proverif/item_authorship.pv
}

for run in "${models[@]}" item_authorship:A{1..8}; do
  m=${run%%:*}
  f="models/proverif/$m.pv"
  if [ ! -f "$f" ]; then bad "$f is missing"; continue; fi

  if grep -Eq '^[[:space:]]*(axiom|restriction)\b' "$f"; then
    bad "$f uses axiom or restriction"
  fi
  if grep -Eq '^[[:space:]]*set[[:space:]]+attacker' "$f"; then
    bad "$f sets the attacker mode"
  fi
  if grep -Eq '^[[:space:]]*not[[:space:]]' "$f"; then
    bad "$f uses a not declaration"
  fi
  if grep -Eq 'channel[^.]*\[private\]' "$f"; then
    bad "$f declares a private free channel"
  fi

  control=""
  if [[ "$run" == *:* ]]; then
    control=${run#*:}
    f="$tmp/$control.pv"
    authorship_control "$control" > "$f" || { bad "invalid $control mutation"; continue; }
  fi

  # Query statements in source order: S = sanity, K = known false (spec
  # defect for G0), Q = must be true.
  { grep -E '^query\b' "$f" || true; } | while IFS= read -r line; do
    case "$line" in
      *'(* sanity *)'*) echo S ;;
      *'(* expect-false: G0-'*) echo K ;;
      *'(* control: '*) echo C ;;
      *) echo Q ;;
    esac
  done > "$tmp/kinds"
  nq=$(wc -l < "$tmp/kinds" | tr -d ' ')
  if [ -z "$control" ] && ! grep -qx S "$tmp/kinds"; then bad "$f has no sanity query"; fi

  set +e
  pv "$f" > "$tmp/out" 2>&1
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    bad "$f: proverif exited $rc"; tail -20 "$tmp/out"; continue
  fi
  if grep -q 'cannot be proved' "$tmp/out"; then
    bad "$f: a query cannot be proved"
  fi

  grep -E '^RESULT ' "$tmp/out" | grep -v '^RESULT (' > "$tmp/results" || true
  nr=$(wc -l < "$tmp/results" | tr -d ' ')
  if [ "$nr" -eq 0 ]; then bad "$f: no RESULT lines"; continue; fi
  if [ "$nr" -ne "$nq" ]; then
    bad "$f: $nq query statements but $nr RESULT lines"; continue
  fi

  echo "== models/proverif/$m.pv${control:+ ($control negative control)}"
  i=0
  while IFS= read -r res; do
    i=$((i + 1))
    kind=$(sed -n "${i}p" "$tmp/kinds")
    if [ -n "$control" ]; then
      case "$res" in
        *' is false.') echo "  ok ($control counterexample)  $res" ;;
        *) bad "$control: expected a counterexample: $res" ;;
      esac
    elif [ "$kind" = C ]; then
      case "$res" in
        *' is false.') echo "  ok (control, is false)  $res" ;;
        *) bad "$f: negative control found no counterexample: $res" ;;
      esac
    elif [ "$kind" = S ]; then
      case "$res" in
        *' is false.') echo "  ok (sanity, is false)   $res" ;;
        *) bad "$f: sanity query is not false (unreachable?): $res" ;;
      esac
    elif [ "$kind" = K ]; then
      case "$res" in
        *' is false.') echo "  KNOWN-FALSE (spec defect, G0)  $res" ;;
        *) bad "$f: expect-false query is not false: $res" ;;
      esac
    else
      case "$res" in
        *' is true.') echo "  ok                      $res" ;;
        *) bad "$f: query is not true: $res" ;;
      esac
    fi
  done < "$tmp/results"
done

if [ "$fail" -ne 0 ]; then
  echo "check-proverif: FAILED"
  exit 1
fi
echo "check-proverif: all models passed"
