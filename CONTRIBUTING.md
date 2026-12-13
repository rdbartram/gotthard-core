# Contributing

Thanks for your interest in gotthard-core.

## Rules

- **DCO sign-off is required.** Sign every commit with `git commit -s`
  (adds a `Signed-off-by:` trailer). Commits to protected branches must also
  be cryptographically signed.
- **Review of sensitive paths.** Any AI-authored change to `spec/`, `models/`
  or `crates/core/` needs Ryan's review before merge (see `CODEOWNERS`).
- **No secrets or tenant data.** Never commit keys, tokens, credentials,
  customer or tenant identifiers, or personal data, including in tests and
  fixtures.

## Before opening a pull request

Install Python 3 and make `python3` available on PATH. The Rust vector tests use its standard JSON library.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Dependencies must be licensed under the allow list in `deny.toml`.
Security issues: see `SECURITY.md`, do not file public issues.
