# gotthard-core fuzz targets

This crate lives in `fuzz/`, outside the main Cargo workspace, with `publish = false`.

## Licence note

`libfuzzer-sys` is licensed under `(MIT OR Apache-2.0) AND NCSA`. Because this crate is unpublished and excluded from the workspace, the NCSA licence is permitted here without relaxing the workspace licence policy in `deny.toml`.

## Targets

Every harness checks three properties under `-rss_limit_mb=2048 -malloc_limit_mb=256`:
1. no panic on untrusted input;
2. any successful decode re-encodes canonically (exact byte-for-byte equality for binary wire formats; canonical fixed point for printable text formats);
3. bounded memory allocation.

- `signed_roster`: `decode_exact::<SignedRoster>`, canonical re-encoding, `SignedRoster::hash`, and `RosterView::genesis` returning `Err` unless an authorised device key's Ed25519 signature verifies.
- `recovery_code_parse`: lossy UTF-8 to `RecoveryCode::parse`; canonical `to_printable` / `parse` fixed point.
- `pairing_offer_parse`: `PairingOffer::from_bytes` canonical re-encoding and lossy UTF-8 to `PairingOffer::from_printable` canonical fixed point.
- `ids`: `decode_exact` and canonical re-encoding for `ItemId`, `DeviceId`, `SpaceId`, and `AccountId`.
- `sealed_item`: `decode_exact::<SealedItem>`, canonical re-encoding, and `open_item` returning `Err` for arbitrary bytes under a fixed test `HistoryChain`.
- `wrapped_history_key`: `decode_exact::<WrappedHistoryKey>`, canonical re-encoding, and `unwrap_chain` returning `Err` for arbitrary bytes under a fixed newest `HistoryKey`.
- `archive_entry`: `decode_exact::<ArchiveEntry>` and canonical re-encoding.
- `welcome`: `Space::join` (exercising `wire::stage_welcome` framing, recipient-count bounds, and MLS Welcome decoding) returning `Err` with an empty `RosterDirectory`. The provider has no matching recipient key package. Post-decryption tree-size, leaf-count and membership-budget checks are outside this target’s coverage.
- `sealed_state`: `SealedState::from_bytes` canonical re-encoding (via `#[cfg(fuzzing)]` `SealedState::to_bytes`) and `StateStore::open` over `InMemoryKeyStore` returning `Err` without advancing the counter.
- `snapshot_sections`: `store::fuzz_snapshot_sections_roundtrip` (`#[cfg(fuzzing)]`), exercising `store::restore`, `RosterView::decode_state`, and the freshness and expiry decoders for canonical round-trip equality across all sections.
- `removal_manifest`: `decode_exact` and canonical re-encoding for `RemovalManifestPage` and `AccumulatorProof`, then `verify_pages` and `verify` on the decoded values.
- `lineage`: `Lineage::decode_exact` and canonical re-encoding.
- `space_policy`: `decode_exact::<SpacePolicy>` and `SpacePolicy::decode`, canonical re-encoding, and `SpacePolicy::hash`.
- `tenant_directory`: `decode_exact` and canonical re-encoding for `SignedTenantPolicy` and `SignedTenantAdminSet`, their hashes, and `verify` returning `Err` under a key that signed neither.
- `kt_entry`: `KtEntry::decode` and canonical re-encoding for account, tenant and retired entries. An account history without its lists, and a tenant entry as its own successor, are always refused.

## Deferred targets

- Space rule decoding (`SpaceRule::read`).
- Welcome processing with a matching recipient key package to exercise decrypted tree and membership limits.
- Recovery and archive opening.
- MLS message ingress through `Space::process` and `Account::process`, including commits, proposals and application messages carrying heartbeats.
- Pairing approval input and `Account::join`.

## Seed corpus

Small committed seed inputs live in `fuzz/seeds/<target>/` (throwaway test keys with no secret value) and are validated by `crates/core/tests/fuzz_seeds.rs`.

## Running

Requires a Rust nightly toolchain and `cargo-fuzz`:

```bash
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
for target in $(cargo +nightly fuzz list); do
  mkdir -p "fuzz/corpus/$target"
  cargo +nightly fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
    -max_total_time=120 -rss_limit_mb=2048 -malloc_limit_mb=256
done
```

Passing `fuzz/corpus/<target>` first ensures libFuzzer writes newly discovered inputs into the gitignored corpus directory while reading `fuzz/seeds/<target>` read-only.
