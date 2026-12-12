# gotthard-core fuzz targets

This crate lives in `fuzz/`, outside the main Cargo workspace, with `publish = false`.

## Licence note

`libfuzzer-sys` is licensed under `(MIT OR Apache-2.0) AND NCSA`. Because this crate is unpublished and excluded from the workspace, the NCSA licence is permitted here without relaxing the workspace licence policy in `deny.toml`.

## Current targets (Task 14, part A)

- `signed_roster`: feeds arbitrary bytes to `decode_exact::<SignedRoster>`, checks canonical re-encoding equality, exercises `SignedRoster::hash`, and verifies that `RosterView::genesis` returns `Err` unless the Ed25519 signature verifies.
- `recovery_code_parse`: feeds lossy UTF-8 to `RecoveryCode::parse` (never panics; any valid parse must also round-trip through `to_printable` and `parse`).
- `ids`: feeds arbitrary bytes to `decode_exact` for `ItemId`, `DeviceId`, `SpaceId`, and `AccountId`, checking exact length acceptance and canonical re-encoding.

## Running

Requires a Rust nightly toolchain and `cargo-fuzz`:

```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo +nightly fuzz run signed_roster -- -max_total_time=120
cargo +nightly fuzz run recovery_code_parse -- -max_total_time=120
cargo +nightly fuzz run ids -- -max_total_time=120
```

## TODO (Task 14, part B — after Tasks 10–11)

Add the remaining decoder fuzz targets once their wire types land:

- [ ] `sealed_item` (`decode_exact::<SealedItem>`, canonical re-encoding, no panics)
- [ ] `wrapped_history_key` (`decode_exact::<WrappedHistoryKey>`, canonical re-encoding, no panics)
- [ ] `archive_entry` (`decode_exact::<ArchiveEntry>`, canonical re-encoding, no panics)
