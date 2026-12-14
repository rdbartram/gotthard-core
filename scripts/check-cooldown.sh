#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 -I - <<'PY'
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from datetime import date, datetime, timedelta, timezone

try:
    import tomllib
except ImportError:
    sys.exit("cooldown: Python 3.11 or later required")

AGENT = "gotthard-core-cooldown (github.com/rdbartram/gotthard-core)"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CACHE = Path(os.getenv("CARGO_TARGET_DIR") or "target") / "cooldown"


def approvals(today):
    data = tomllib.loads(Path("cooldown-allow.toml").read_text())
    allowed = set()
    for entry in data.get("allow", []):
        for field in ("crate", "version", "reason", "approver"):
            if not isinstance(entry[field], str) or not entry[field].strip():
                raise ValueError(f"invalid {field} in cooldown-allow.toml")
        if not re.fullmatch(r"Ryan [0-9]{4}-[0-9]{2}-[0-9]{2}", entry["approver"]):
            raise ValueError("cooldown exceptions require Ryan's approval")
        approved = date.fromisoformat(entry["approver"][5:])
        if type(entry["expires"]) is not date:
            raise ValueError("expires must be a TOML date (YYYY-MM-DD)")
        if approved <= today <= entry["expires"]:
            allowed.add((entry["crate"], entry["version"]))
    return allowed


def timestamp(value):
    published = datetime.fromisoformat(value.strip())
    if published.tzinfo is None:
        raise ValueError("missing time zone")
    return published


def published_at(name, version):
    # Separate directories avoid collisions between names and prerelease versions.
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", name) or not re.fullmatch(r"[0-9][a-zA-Z0-9.+-]*", version):
        raise ValueError("invalid crate name or version")
    path = CACHE / name / version
    if path.exists():
        return timestamp(path.read_text())

    url = f"https://crates.io/api/v1/crates/{name}/{version}"
    time.sleep(1)
    try:
        result = subprocess.run(
            ["curl", "-q", "-fsS", "--max-time", "30", "-A", AGENT, url],
            check=True, stdout=subprocess.PIPE,
        )
        record = json.loads(result.stdout)["version"]
        if record["crate"] != name or record["num"] != version:
            raise ValueError("unexpected crate or version")
        published = timestamp(record["created_at"])
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        sys.exit(f"cooldown: cannot verify {name} {version} via crates.io: {exc}")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(published.isoformat())
    return published


def lockfiles():
    found = sorted(
        p
        for p in Path(".").rglob("Cargo.lock")
        if "target" not in p.parts and ".git" not in p.parts
    )
    if not found:
        raise ValueError("no Cargo.lock files found")
    return found


def check():
    days = int(os.getenv("COOLDOWN_DAYS", "7"))
    if days < 0:
        raise ValueError("COOLDOWN_DAYS must be nonnegative")
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    allowed = approvals(now.date())
    seen = set()
    failed = False
    for lockfile in lockfiles():
        packages = tomllib.loads(lockfile.read_text()).get("package", [])
        for package in packages:
            if "source" not in package:
                continue  # Workspace and path dependencies have no publication date.
            name, version = package["name"], package["version"]
            if package["source"] != REGISTRY:
                sys.exit(f"cooldown: unsupported source for {name} {version} in {lockfile}")
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            published = published_at(name, version)
            if published > cutoff:
                exempt = key in allowed
                status = "approved exception" if exempt else "too young"
                print(f"{status}: {name} {version} published {published} ({days}-day cooldown)", file=sys.stderr)
                failed |= not exempt
    return int(failed)


try:
    sys.exit(check())
except (OSError, ValueError, OverflowError, KeyError, TypeError) as exc:
    sys.exit(f"cooldown: invalid input or cache: {exc}")
PY
