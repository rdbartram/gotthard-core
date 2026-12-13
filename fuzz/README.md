# gotthard-core fuzz targets

This crate lives in `fuzz/`, outside the main Cargo workspace, with `publish = false`.

## Licence note

`libfuzzer-sys` is licensed under `(MIT OR Apache-2.0) AND NCSA`. Because this crate is unpublished and excluded from the workspace, the NCSA licence is permitted here without relaxing the workspace licence policy in `deny.toml`.

## Current targets (Task 14, part A)

- `signed_roster`: feeds arbitrary bytes to `decode_exact::<SignedRoster>`, checks canonical re-encoding equality, exercises `SignedRoster::hash`, and verifies that `RosterView::genesis` returns `Err` unless the signer is an authorised device key and the Ed25519 signature verifies.
- `recovery_code_parse`: feeds lossy UTF-8 to `RecoveryCode::parse` (never panics; any valid parse must also round-trip to a fixed point through `to_printable` and `parse`).
- `pairing_offer_parse` checks that accepted GP1 text survives canonical formatting and reparsing with identical offer bytes.
- `ids`: feeds arbitrary bytes to `decode_exact` for `ItemId`, `DeviceId`, `SpaceId`, and `AccountId`, checking exact length acceptance and canonical re-encoding.

## Seed corpus

Committed seed inputs live in `fuzz/seeds/` (throwaway test keys with no secret value):

- `fuzz/seeds/signed_roster/valid_genesis.bin`: a valid signed genesis `SignedRoster` so libFuzzer exercises and mutates past the `RosterView::genesis` → `verify_signature` path.
- `fuzz/seeds/recovery_code_parse/valid_code.txt`: a valid `GR1-` printed recovery code so libFuzzer exercises and mutates past the 16-bit checksum gate.
- `fuzz/seeds/pairing_offer_parse/valid_offer.txt` contains the GP1 known-answer vector for synthetic offer bytes `00` through `5f`.

## Running

Requires a Rust nightly toolchain and `cargo-fuzz`:

```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
mkdir -p fuzz/corpus/pairing_offer_parse fuzz/corpus/signed_roster fuzz/corpus/recovery_code_parse
cargo +nightly fuzz run signed_roster fuzz/corpus/signed_roster fuzz/seeds/signed_roster -- -max_total_time=120
cargo +nightly fuzz run recovery_code_parse fuzz/corpus/recovery_code_parse fuzz/seeds/recovery_code_parse -- -max_total_time=120
cargo +nightly fuzz run pairing_offer_parse fuzz/corpus/pairing_offer_parse fuzz/seeds/pairing_offer_parse -- -max_total_time=60
cargo +nightly fuzz run ids -- -max_total_time=120
```

Passing `fuzz/corpus/<target>` first ensures libFuzzer writes newly discovered inputs into the gitignored corpus directory while reading `fuzz/seeds/<target>` read-only.

## TODO (Task 14, part B — after Tasks 10–11)

Add the remaining decoder fuzz targets once their wire types land:

- [ ] `sealed_item` (`decode_exact::<SealedItem>`, canonical re-encoding, no panics)
- [ ] `wrapped_history_key` (`decode_exact::<WrappedHistoryKey>`, canonical re-encoding, no panics)
- [ ] `archive_entry` (`decode_exact::<ArchiveEntry>`, canonical re-encoding, no panics)
