#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/scripts" "$tmp/target/cooldown/fake"
cp scripts/check-cooldown.sh "$tmp/scripts/"
cd "$tmp"
unset CARGO_TARGET_DIR
export COOLDOWN_DAYS=7
touch cooldown-allow.toml
for version in 1.0.0 1.0.1; do
  cat >> Cargo.lock <<TOML
[[package]]
name = "fake"
version = "$version"
source = "registry+https://github.com/rust-lang/crates.io-index"
TOML
  date -u +%FT%TZ > "target/cooldown/fake/$version"
done

expect_rejection() {
  if bash scripts/check-cooldown.sh >log 2>&1; then
    echo "expected cooldown rejection" >&2
    exit 1
  fi
  grep -Fq "too young: fake $1" log || { cat log >&2; exit 1; }
}

expect_rejection 1.0.0
grep -Fq 'too young: fake 1.0.1' log
cat > cooldown-allow.toml <<'TOML'
[[allow]]
crate = "fake"
version = "1.0.0"
reason = "test fixture"
approver = "Ryan 2000-01-01"
expires = 2000-01-02
TOML
# Only the expired version is young, so it must cause the nonzero exit.
mv target/cooldown/fake/1.0.1 recent
echo '2000-01-01T00:00:00Z' > target/cooldown/fake/1.0.1
expect_rejection 1.0.0
mv recent target/cooldown/fake/1.0.1

# An approval remains effective through its UTC expiry date.
sed '/^expires =/d' cooldown-allow.toml > active
date -u '+expires = %Y-%m-%d' >> active
mv active cooldown-allow.toml
expect_rejection 1.0.1
if grep -Fq 'too young: fake 1.0.0' log; then exit 1; fi
echo '2000-01-01T00:00:00Z' > target/cooldown/fake/1.0.1
bash scripts/check-cooldown.sh

# Force a cache miss with an offline curl stub.
mv target/cooldown/fake/1.0.1 old
printf '%s\n' '#!/bin/sh' 'exit 6' > curl
chmod +x curl
if PATH="$tmp:$PATH" bash scripts/check-cooldown.sh >log 2>&1; then
  echo "expected network failure" >&2
  exit 1
fi
grep -Fq 'cannot verify fake 1.0.1 via crates.io' log || { cat log >&2; exit 1; }
mv old target/cooldown/fake/1.0.1

# Secondary lockfiles (such as fuzz/Cargo.lock) must also be checked.
mkdir -p fuzz target/cooldown/fake-fuzz
cat > fuzz/Cargo.lock <<'TOML'
[[package]]
name = "fake-fuzz"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
TOML
date -u +%FT%TZ > target/cooldown/fake-fuzz/0.1.0
if bash scripts/check-cooldown.sh >log 2>&1; then
  echo "expected fuzz/Cargo.lock cooldown rejection" >&2
  exit 1
fi
grep -Fq 'too young: fake-fuzz 0.1.0' log || { cat log >&2; exit 1; }
echo '2000-01-01T00:00:00Z' > target/cooldown/fake-fuzz/0.1.0
bash scripts/check-cooldown.sh

# CARGO_TARGET_DIR redirects the cooldown cache out of the tree.
rm -rf target
mkdir -p alt-target/cooldown/fake alt-target/cooldown/fake-fuzz
echo '2000-01-01T00:00:00Z' > alt-target/cooldown/fake/1.0.0
echo '2000-01-01T00:00:00Z' > alt-target/cooldown/fake/1.0.1
echo '2000-01-01T00:00:00Z' > alt-target/cooldown/fake-fuzz/0.1.0
CARGO_TARGET_DIR="$tmp/alt-target" bash scripts/check-cooldown.sh
if [ -e target ]; then
  echo "expected no in-tree target/ when CARGO_TARGET_DIR is set" >&2
  exit 1
fi
