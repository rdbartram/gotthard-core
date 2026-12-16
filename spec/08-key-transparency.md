# 08 Key transparency

Status: **draft for Ryan** (S0b T6a: `§Checkpoints`, `0x04` Ed25519 cosignatures only; `0x06` ML-DSA awaits O2 dependency approval; later S0b tasks add directory values, `KtState`/freshness, lookup/audit, recovery anchors, and attested time).

This file specifies Gotthard's key-transparency (KT) verification rules in `gotthard-core`. All verification runs inside the core, never in the app or services.

## Checkpoints

Gotthard anchors every key-directory (`akd`) epoch root in a dedicated **directory transparency log** (separate origin and signing key from the web-bundle log). Each leaf of the directory log is one `EpochRoot`, so the last leaf at index `size - 1` is always the latest directory root.

### Directory-log leaf format (`EpochRoot`)

Shared byte-for-byte with the Go Tessera log personality (T12b). Exactly **73 bytes**, big-endian, with no length prefixes:

```text
offset  0  25 bytes  ASCII "gotthard/v1/kt-epoch-root"
offset 25   8 bytes  uint64 akd_epoch
offset 33  32 bytes  akd root hash
offset 65   8 bytes  uint64 logged_at      /* Unix seconds claimed by the log operator */
```

- Any other length or any other 25-byte prefix returns `CoreError::Codec`.
- The 25-byte ASCII prefix is registered as `labels::KT_EPOCH_ROOT` (`gotthard/v1/kt-epoch-root`).
- The RFC 6962 Merkle leaf hash is `SHA-256(0x00 || leaf)`.
- **Worked example:** `akd_epoch = 7`, `root = 32 × 0x11`, `logged_at = 1765843200` (`0x6940a100`):
  - `leaf`: `676f7474686172642f76312f6b742d65706f63682d726f6f7400000000000000071111111111111111111111111111111111111111111111111111111111111111000000006940a100`
  - `leaf_hash`: `ddb9f98b9505db22c84bdf4209fbf2754f4fe5858501b52d20617a4bf2725f8b`

### C2SP signed note and strict checkpoint format

Checkpoints are carried as C2SP signed notes (`tlog-checkpoint` + `tlog-cosignature`), with strict canonical decoding:

- **Pre-decode bounds:** reject any note larger than `KT_MAX_NOTE_BYTES` (131,072 bytes) or with more than `KT_MAX_NOTE_SIGNATURES` (32) signature lines with `CoreError::Codec` before decoding or allocating.
- **Line endings:** LF (`\n`) only; CR (`\r`) is rejected with `CoreError::Codec`.
- **Three-line checkpoint body:** `origin`, decimal `size` (no leading zeros except `"0"` itself), and base64-encoded 32-byte Merkle `root`. Extension lines are rejected with `CoreError::Codec`.
- **Signed text (`text`):** `text` includes the newline (`\n`) after the third line, and does **not** include the empty line that separates the body from the signature block.
- **Signature lines:** after the empty line, one or more lines of the form `— <name> <base64(key_id[4] || signature)>`, where `—` is U+2014 (EM DASH) followed by a single space.
  - `key_id = SHA-256(name || 0x0A || key_type || public_key)[..4]`.
  - Valid key names are non-empty, at most `KT_MAX_KEY_NAME_BYTES` (255) UTF-8 bytes (matching C2SP's one-byte name length limit), and contain no whitespace, control characters, or `+`.
  - Two signature lines with the same `(name, key_id)` are rejected with `CoreError::Codec`.
  - Every signature payload after the 4-byte `key_id` must be non-empty.
- **Strict Base64:** standard alphabet with padding (RFC 4648 §4). Whitespace, URL-safe alphabet, missing or extra padding, invalid lengths, and non-zero trailing unused bits are rejected with `CoreError::Codec`, so every byte string has a single canonical encoding.

### Log signature and witness cosignatures (`0x04` Ed25519)

- **Log signature (`0x01`):** the log's key name is the expected `origin`, with key type `0x01` (Ed25519). The 64-byte signature covers `text` verbatim. A checkpoint with a different origin, or a missing or invalid log signature, returns `CoreError::KtQuorum`.
- **Ed25519 cosignature (`0x04`):** payload is `uint64_be time || signature[64]` (72 bytes). The Ed25519 signature covers `"cosignature/v1\ntime <decimal-time>\n" || text`.
  - A cosignature with `time == 0` never counts toward quorum or timestamps, whatever its key type.
  - Signature lines for unknown `(name, key_id)` pairs are ignored.
  - A signature line matching a configured key (log, own witness, or any configured external witness) whose signature is malformed or fails verification refuses the entire note with `CoreError::KtQuorum`.
- **Post-quantum cosignatures (`0x06` ML-DSA-44, pending O2):** not implemented in T6a. Once Ryan approves the ML-DSA verification crate and version under O2, a witness with an ML-DSA-44 key will count only via its `0x06` line over C2SP `CosignedSubtree`.
- **Crypto provider:** Ed25519 verification and SHA-256 hashing for `0x01`/`0x04` checkpoints and RFC 6962 proofs go exclusively through `OpenMlsCrypto`; public keys are checked for canonical length and non-weak Ed25519 points (`check_ed25519_key`).

### Quorum policy (`QuorumPolicy`)

`QuorumPolicy::new(own, external, external_needed, time_externals_needed)` validates all fields up front (fields are private) and returns `CoreError::KtPolicyInvalid` if:

- `external.len() > KT_MAX_EXTERNALS` (7);
- `external_needed == 0` or `external_needed > external.len()`;
- `time_externals_needed == 0` or `time_externals_needed > external_needed` (ensuring any note meeting quorum has at least `time_externals_needed` verified external timestamps);
- any witness name (own or external) is invalid or duplicated;
- any Ed25519 key (own or external) is malformed, weak, or duplicated across own and external entries.

`verify_checkpoint` requires the expected `origin`, a valid `0x01` log signature, a valid non-zero cosignature from `own`, and valid non-zero cosignatures from at least `external_needed` distinct external witnesses. It refuses with `CoreError::KtPolicyInvalid` if `log_key` matches `policy.own` or any configured external witness key (C2SP forbids reusing one key across signature types). On success it returns `VerifiedCheckpoint` (private fields), exposing:

- `cosig_time(witness) -> Option<u64>`: the verified non-zero timestamp for `own` or any external witness that cosigned the note;
- `external_time() -> u64`: the `time_externals_needed`-th latest external witness timestamp (used for `logged_at` checks and downstream freshness).

### Latest directory root (`verify_latest_root`)

`verify_latest_root(checkpoint, leaf, inclusion, crypto) -> Result<VerifiedEpochRoot, CoreError>`:

1. If `checkpoint.size == 0`, return `CoreError::KtInclusion` (checked before subtracting `1`).
2. Verify an RFC 6962 inclusion proof for `leaf.leaf_hash()` at index **`size - 1`** under `checkpoint.root`. A valid inclusion proof for any earlier leaf (`index < size - 1`) is rejected with `CoreError::KtInclusion`.
3. Require `leaf.logged_at <= checkpoint.external_time().saturating_add(KT_MAX_FUTURE_SECS)` (300 s); otherwise return `CoreError::KtLoggedAtInvalid`.
4. Return `VerifiedEpochRoot` (private fields, carrying its `VerifiedCheckpoint`, `EpochRoot`, and `origin()` accessor). Directory callers (T7) must check that `VerifiedEpochRoot::origin()` matches the expected directory-log origin rather than another log (such as the web-bundle log).

**What `logged_at` proves (stated limit):** `logged_at` is only what the log operator claimed when logging the epoch. An operator writing a false future `logged_at` can pass a lagged device's local check, but the false timestamp remains permanently in the public log where external auditors can detect it.

### Consistency proofs (`verify_consistency`)

`verify_consistency(old, new, proof, crypto) -> Result<(), CoreError>` verifies an RFC 6962 (RFC 9162 §2.1.4.2) consistency proof from `old` to `new`. Callers **must** pass only checkpoints already verified by `verify_checkpoint` (or restored from a sealed local snapshot of a prior `VerifiedCheckpoint`); `verify_consistency` checks Merkle tree consistency only and does not re-verify checkpoint signatures:

- Mismatched `origin`, `new.size < old.size`, or proof length exceeding 64 hashes returns `CoreError::KtInclusion`.
- `old.size == 0` requires `old.root == SHA-256("")`, an empty proof, and (when `new.size == 0`) `new.root == SHA-256("")`.
- `old.size == new.size` requires `old.root == new.root` and an empty proof.
- For `0 < old.size < new.size`, verifies the exact RFC 6962 consistency proof linking `old.root` and `new.root`.

### Stated residuals (O11)

Launch configuration uses `own` AND `1 of ≥3` externals (`external_needed = 1`, `time_externals_needed = 1`). Under `1 of ≥3`, a malicious operator acting alone (with honest externals) can still present a forked log cosigned by a different external, or keep one honest external days behind and serve a device only through it; one colluding external can also shorten client-side attested waits or sign old sizes with a believable timestamp. Closing the single-operator fork and lag attacks requires a strict majority of configured externals (`external_needed > external.len() / 2`, O11) and external auditing before GA.
