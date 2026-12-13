# Gotthard v1 known-answer vectors

**All keys, recovery codes and plaintexts here are public test data. Anyone can decrypt these records and sign as the fixture devices. Never use this material in a real account or key store.**

Start with the named positive case for a construction. Decode its hex fields to bytes, open the TLS record and compare the cleartext or signed roster. Then run the error cases. Deterministic cases reproduce the serialized bytes in `wire` or, for large items, the recorded ciphertext length and digest.

| File | Positive answers | Negative answers |
|---|---|---|
| `item_seal.json` | AES-128-GCM items at 0, 255, 256, 1,024, 4,096, 16,384, 65,536 and 983,039 plaintext bytes. The last is the maximum single item. | Changed item version, flipped authentication tag bit and wrong expected space. |
| `chunked_item.json` | A complete one-chunk object, its final nonce, AAD and both HKDF stages. The fixed key-separation case also gives the single-shot item key for the same revision. | Flipped final tag bit. |
| `heartbeat.json` | The 20-byte GHB1 frame extracted from an authenticated MLS message. | A fresh timestamp in a frame with the wrong inner epoch leaves the freshness timer unchanged. |
| `history_wrap.json` | Two HKDF-SHA256 / AES-128-GCM edges. Starting at epoch 9 recovers the keys for epochs 8 and 7. | One changed ciphertext bit in the older edge. |
| `archive_entry.json` | An account history key seals a space history key and opaque GroupInfo bytes using HKDF-SHA256 / AES-128-GCM. | One changed ciphertext bit. |
| `recovery_code.json` | Canonical printed code, account-bound recipient key, and an HPKE recovery seal. | Bad printed checksum, one changed bit in ciphertext or encapsulation, and seals made with the wrong info, label or AAD. |
| `roster_sign.json` | An Ed25519-signed genesis with its roster hash, and an expiry proposal with the signed reason byte and parent roster. | One changed signature bit. |
| `state_store.json` | First save of a live account with one pending pairing request and all five sections, including account freshness and expiry state. | Flipped ciphertext bit, wrong expected device and authenticated out-of-order sections. |
| `labels.json` | Label bytes, TLS-encoded HKDF info and 16-byte HKDF results for every label in the core registry. | An item sealed with the history-wrap label. |

## JSON and wire conventions

Each object has a Boolean `deterministic` and a `cases` object keyed by case name. The optional `inputs` entry supplies fields shared by that file. An `expect` value of `ok` indicates successful verification. The heartbeat case uses `ignored` when an authenticated frame leaves the freshness timer unchanged. An error case names the required Rust `CoreError` variant in `error`. Binary fields are complete, lowercase hex strings, two characters per octet. The printed recovery code in `text`, case names and error names are literal text. JSON field order carries no meaning.

- `wire` contains the serialized construction, including headers, lengths, nonce or encapsulation and authentication tag or signature. An error case carries the actual input to the decoder. Use the positive case’s keys and caller context unless the error case supplies an override.
- Integers in wire fields use big-endian TLS encoding. Variable-length byte vectors use the MLS variable-length prefix. `info`, `signed_input` and `aad` contain the exact bytes passed to the corresponding operations. For items, the header in `aad` carries the epoch, item version and content type. Plaintext byte at offset `i` is `i mod 256` before padding. [Shared encoding](../spec/00-overview.md)
- Item plaintexts through 4,096 bytes carry full `plaintext` and `wire` hex. Larger cases use a generator, for example `"plaintext_gen": {"pattern":"counter_u8","len":16384}`. Generate exactly `len` bytes with byte `i` equal to `i mod 256`, starting at zero. Pad and seal with the recorded header and nonce. `ciphertext_len` counts the AES-GCM ciphertext **including its tag**, and `ciphertext_sha256` hashes those same bytes. The header, nonce and TLS length prefix are outside that digest. Decrypt the regenerated item and compare every unpadded byte to the generated plaintext.
- History edges give both the wrapping input key (`newer_key`) and the expected unwrapped key (`plaintext`). The archive gives the account and space keys plus the GroupInfo octets. The recovery seal additionally gives the full encoded payload, `enc` (KEM output), ciphertext, and recipient public key. GroupInfo and MLS storage are opaque application bytes in these fixtures.
- The state fixture's platform wrapping format is a 12-byte nonce followed by AES-128-GCM encryption of the 16-byte DEK under `wrapping_key` with `wrap_aad`. The outer encryption uses that DEK, the separate `nonce` and the exact 28 bytes in `header` and `aad`. `plaintext` is the complete five-section snapshot in canonical order. Section 1 contains opaque sample platform bytes. The capture test keeps the matching MLS group in provider storage, opens the sealed bytes, restores the account and checks that capturing again reproduces every section. [State format](../spec/07-state-store.md)
- The chunked object's `wire` concatenates the descriptor and TLS-encoded record. Both HKDF stages use SHA-256. `root_info` binds the item header to the history key and produces the 32-byte `chunk_root`. `key_info` binds the object ID to that root and produces the 16-byte `chunk_key`. The `key_separation` case uses the fixed inputs from the core key-separation test. [Chunked sealing](../spec/06-chunked-sealing.md)
- A heartbeat `wire` is the inner application frame. Read the four ASCII tag bytes followed by the epoch and wall-clock seconds as unsigned 64-bit big-endian values. Authenticate the enclosing MLS message before processing the frame. [Device group and expiry](../spec/02-device-group.md)
- Each registry sample in `labels.json` actually expands the same public PRK with `opaque<V> label || uint16 version || context[16]`. This isolates the label prefix and version encoding, including for reserved labels. Construction-specific fields and uses, such as roster signatures, recovery checksums and MLS export, follow the construction specifications. [Label registry](../spec/00-overview.md#6-label-registry)

## Randomness and HPKE coverage

The fixture provider implements `OpenMlsRand` and delegates cryptography and storage to the pinned libcrux provider. Its root seed is the concatenation of the 32-byte Ed25519 private seeds from RFC 8032 tests 1 and 2. Each named stream concatenates 32-byte HKDF-SHA256 expansions with that seed as PRK and `ASCII(stream name) || uint64(block)` as info, starting at block zero. The identity stream first returns the two published seeds so their published public keys can verify signatures. Other streams start with block zero. Draws consume consecutive bytes across block boundaries. The state envelope uses the `state_store` stream. Its account setup uses `state_account`, the public device identity and a fixed MLS leaf lifetime so the epoch authenticator is reproducible. The chunked object uses the public history key and header from the core key-separation test and draws its object ID and nonce prefix from `chunked_item`. The heartbeat test creates a fresh MLS session each time and freezes the inner frame. The expiry proposal includes the public key from RFC 8032 test 3 for the removed device. [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1)

**Recovery sealing is the only HPKE encapsulation in this set.** Its JSON carries `"deterministic": false`. The printed code, formatting and recipient public key still have exact answers. Verification opens the frozen seal, checks all five HPKE tamper cases, and seals and opens a fresh record. For the three context errors the test also opens the frozen bytes under the stated altered sender context. History-wrap edges and archive entries use provider HKDF and AES-GCM with a nonce from `OpenMlsRand`, so both require exact re-encryption.

The HPKE sender uses an **OS-seeded CSPRNG**. Libcrux's `OpenMlsCrypto::hpke_seal` creates a new hpke-rs sender through its private `hpke_config`. That sender obtains randomness internally, outside the caller's `OpenMlsRand` interface. In the pinned backend, `HpkeLibcrux::prng` seeds `ChaCha20Rng` from `SysRng`. Its `kem_encaps` passes this RNG to the hybrid KEM's `encapsulate`. The core calls the OpenMLS provider throughout. [openmls_libcrux_crypto 0.4.0, src/crypto.rs](https://docs.rs/crate/openmls_libcrux_crypto/0.4.0/source/src/crypto.rs) · [hpke-rs 0.7.0, src/lib.rs](https://docs.rs/crate/hpke-rs/0.7.0/source/src/lib.rs) · [hpke-rs-libcrux 0.7.0, src/lib.rs](https://docs.rs/crate/hpke-rs-libcrux/0.7.0/source/src/lib.rs) · [libcrux-kem 0.0.9, src/kem.rs](https://docs.rs/crate/libcrux-kem/0.0.9/source/src/kem.rs)

## Verification and regeneration

Run normal verification with `cargo test -p gotthard-core`. The `kat` integration target verifies every file. The `state_store_capture` library test also reproduces the snapshot from a live account. The local CI script and the hosted workflow's test job both run this target through `cargo test --workspace`. The tests use Python 3's standard JSON reader and writer. All crypto checks run in Rust. The provider checks also reproduce the PRK and OKM from RFC 5869 Appendix A.1 and the AES-128-GCM tag from NIST Example 1. [RFC 5869 A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1) · [NIST GCM-AES128 Example 1, pp. 1–2](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf)

To regenerate the deterministic answers, run both ignored generators from the repository root.

```sh
cargo test -p gotthard-core --features kat-gen --lib --test kat generate_ -- --ignored
```

To deliberately sample new HPKE recovery seals, run `cargo test -p gotthard-core --features kat-gen --test kat resample_recovery_code -- --ignored --exact`. Review changes to frozen answers before committing them.

The registry also covers `index-segment`, `index-manifest`, `share-link`, `item-sig` and `pairing-code`. Their construction-specific vectors are pending.

TODO: `pending_veto.json` after GOT-40.
