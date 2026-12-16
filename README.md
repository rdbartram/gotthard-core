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

## Building for the browser

The core does not choose a random source for `wasm32-unknown-unknown`. The application does, by turning on the `js` feature of OpenMLS in its own `Cargo.toml`, with the same version the core pins:

```toml
gotthard-core = { path = "..." }
openmls = { version = "=0.10.0-rc.2", features = ["js"] }
```

Random numbers then come from the browser's `crypto.getRandomValues`, and the current time from the browser's clock. The feature adds one package that this repository's `Cargo.lock` does not have: `web-time`.

Without the feature the build must fail, so a forgotten setting can't turn into a weak random source. `scripts/check-wasm-no-random-source.sh` checks that. Never set `--cfg getrandom_backend=...` for a browser build: it replaces the browser's source even when the feature is on. With `custom`, a faulty random source can produce predictable keys without reporting an error.

Only compiling has been tested. Nothing has been run in a browser yet.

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
