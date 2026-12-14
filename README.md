# gotthard-core

The open-source crypto core of Gotthard, built on [OpenMLS](https://github.com/openmls/openmls).
Licensed under Apache-2.0.

## Scope

This repository contains:

- the key model,
- the MLS glue,
- the recovery code,
- the test harness.

The Gotthard server and the apps are not in this repository.

## Status

Early work in progress. Maintenance model: **single operator, reviewed by Ryan plus AI**.

## Workspace

- `crates/core`: `gotthard-core`, the library.
- `crates/testkit`: `gotthard-testkit`, test harness (not published).
- `fuzz`: `gotthard-fuzz`, libFuzzer targets (unpublished, outside the workspace; see [fuzz/README.md](fuzz/README.md)).

The unstable `gotthard-core/testkit` feature exposes `open_item` for tests and fuzzing.
It skips revision and format checks. Never enable this feature in production, including
through a dependency such as `gotthard-testkit`. Cargo combines features across dependencies.

## CI and branch protection

During bulk development, hosted CI (`.github/workflows/ci.yml`) is manual-only (`workflow_dispatch`). Run `bash scripts/ci-local.sh` before every merge (set `CI_FUZZ=1` to include the 60 s per-target fuzz smoke pass).

When hosted CI is switched back on (re-enabling the commented-out `push`, `pull_request`, and daily `schedule` triggers in `.github/workflows/ci.yml`), mark these seven jobs as required status checks on `main`:

- `Format and clippy` (`fmt-clippy`)
- `Test` (`test`)
- `Cargo deny` (`deny`)
- `Dependency cooldown` (`cooldown`)
- `Spec checks` (`spec`)
- `ProVerif models` (`proverif`)
- `Fuzz smoke` (`fuzz-smoke`)

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
