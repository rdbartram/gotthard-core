# 08 Key transparency

Status: **draft for Ryan** (S0b T6a: `§Checkpoints`, `0x04` Ed25519 cosignatures only; `0x06` ML-DSA awaits O2 dependency approval. S0b T6b: `§Freshness`; snapshot section 10 persistence waits for permissions T3b in a separate PR. Later S0b tasks add directory values, lookup/audit, recovery anchors, and attested time).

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

## Freshness

**Draft for Ryan (S0b T6b).** Freshness is the client's job. A malicious server can withhold checkpoints, replay old roots, or feed backlogged checkpoints; the device tracks its own KT state on local clocks and warns the person directly in the device's own UI (never routed through the operator's alert service).

### Local KT state (`KtState`)

`KtState` (private fields) holds:

- the configured `expected_origin` directory-log name (validated at construction; `KT_DIRECTORY_ORIGIN = "gotthard.ch/kt-dir/v1"` by default on `Account`);
- whether the state came from a restored account without saved snapshot section 10 (`unchecked_after_restore`);
- the local two-clock tracker (`ElapsedClock`) and initial observation `first_seen`;
- the trusted directory-log `Checkpoint` and `highest: EpochRoot`;
- `last_audit_ok: Option<AuditMark>` recording `{ akd_epoch, evidence_time, observed, at }` of the most recent completed own-entry audit (`at` is the raw local time sample);
- `pending_anchors`: map from `(pending_roster_hash, set_seq)` to `{ first_seen, witness_times: BTreeMap<witness_name, earliest_time> }` (for T9 attested time), bounded by `MAX_KT_PENDING = 8` entries and `KT_MAX_EXTERNALS = 7` witnesses per entry. Existing entries are never evicted (a 9th distinct entry fails with `CoreError::LimitExceeded`, delaying rather than shortening any wait). Entries are dropped when an audit or lookup at the latest root no longer shows that pending entry, or after `KT_PENDING_EXPIRY_SECS` (30 days) on both clocks.

### Advancing trusted state (`advance`)

Every lookup and audit goes through `KtState::advance(new, consistency, crypto, sink)` first (there is no event-dropping variant without `sink`):

1. **Origin check (including first observation):** if `new.origin != expected_origin`, return `CoreError::KtInclusion` without pinning or mutating state (so a caller passing a bundle-log checkpoint first cannot lock out the directory log).
2. **First observation:** requires an empty consistency proof (`Err(KtInclusion)` otherwise), then pins `trusted` and `highest`.
3. **Split-view detection (priority over rollback):** if `new.size == trusted.size && new.root != trusted.root` OR `new.akd_epoch == highest.akd_epoch && new.root != highest.root`, emit `SecurityEvent::KtSplitView { size, akd_epoch }` and return `CoreError::KtSplitView`.
   - **Fork at a different (larger) size (stated limit):** a checkpoint from a forked branch at a different tree size fails `verify_consistency` with `CoreError::KtInclusion` and emits no `KtSplitView` event, because the device cannot distinguish a fork at a different size from a broken consistency proof. If no consistent checkpoint arrives, the normal `KtStaleWarning` still fires by `KT_WARN_SECS`; T7 should retry and report repeated consistency failures to the user.
   - **Open for Ryan (decision 2):** whether detecting a split view should immediately block `ApproveDevice` and `WidenRoster` (rather than waiting for the 48 h staleness bound) is open for Ryan's decision.
4. **Rollback refusal:** if `new.size < trusted.size` OR `new.akd_epoch < highest.akd_epoch`, return `CoreError::KtRollback`.
5. **Consistency:** verify `verify_consistency(trusted, new, consistency, crypto)`.
6. **Same size with matching root:** accepted idempotently without refreshing `highest` or resetting any audit timer. An honest external re-signing the same size with a fresh timestamp never counts as fresh.

### Recording own-entry audits (`record_audit`)

`record_audit(&mut self, root: &VerifiedEpochRoot, now: TimeSample, sink: &mut dyn SecurityEventSink) -> Result<AuditOutcome, CoreError>` is crate-internal (`pub(crate)`; called by T7's `audit_own_history` only after all history proofs and local comparisons succeed):

1. Refuses any `root` whose origin differs from `expected_origin` or that does not match the current `highest` and `trusted` checkpoint (`KtRollback`, `KtSplitView` — emitting `SecurityEvent::KtSplitView` — or `KtInclusion`).
2. Refuses any leaf whose `logged_at > now.wall_secs + KT_MAX_FUTURE_SECS` (300 s) with `CoreError::KtLoggedAtInvalid` (**Draft for Ryan (S0b T6b)**).
3. If `root.akd_epoch <= last_audit_ok.akd_epoch`, leaves `last_audit_ok` unchanged and returns `Ok(AuditOutcome::AlreadyCounted)`. The directory logs an empty heartbeat epoch at least every 6 hours so honest idle accounts advance `akd_epoch` and refresh cleanly.
4. **Future-dated cosignatures:** any external cosignature with `time > now.wall_secs + KT_MAX_FUTURE_SECS` is **ignored for freshness** (it still counts for quorum). If fewer than `time_externals_needed` non-future externals remain, `last_audit_ok` and any post-restore unchecked flag are left unchanged and `Ok(AuditOutcome::WitnessTimeAhead)` is returned so the caller knows why the timer did not refresh.
5. **`evidence_time`:** `min(leaf.logged_at, time_externals_needed-th latest non-future external cosignature time)`. Records `last_audit_ok`, clears any post-restore unchecked flag, and returns `Ok(AuditOutcome::Refreshed)`.
6. **Slow device clock (note for T17):** if the device's wall clock is more than 5 minutes behind real time, honest audits fail with `CoreError::KtLoggedAtInvalid` or return `AuditOutcome::WitnessTimeAhead`, which can eventually block `ApproveDevice` / `WidenRoster` after 48 h. T17 should prompt "Check this device's date and time" on those outcomes; correcting the clock clears the failure on the next audit.

### Staleness warning and action gates (O12, O13)

Draft constants for Ryan:

- `KT_WARN_SECS = 86_400` (24 h, O12);
- `KT_BLOCK_SECS = 172_800` (48 h, O12);
- `KT_MAX_STALENESS_SECS = 86_400` (24 h, O13).

`Account::check_kt_freshness(&mut self, now, sink)` (delegating to `KtState::check_freshness`) is polled on the device's local clocks even when the server sends nothing. Effective age is `max(wall_age, elapsed_age)`:

- on a **restored account with no saved snapshot section 10** (until its first successful audit): treated as **not checked** (`KtStaleWarning { since: 0 }` on every poll);
- when `last_audit_ok` is present: `wall_age = now.wall_secs.saturating_sub(evidence_time)`, `elapsed_age = observed.elapsed_since(last_audit_ok.observed)`, `since = evidence_time`;
- on a device that was created, joined or just recovered with no audit yet: both clocks run from `first_seen`, `since = first_seen.wall`. *(Open for Ryan, decision 1: whether a device that is created, joined or just recovered should also block `ApproveDevice` / `WidenRoster` until its first successful audit.)*

Whenever unchecked after restore or `age >= KT_WARN_SECS`, `SecurityEvent::KtStaleWarning { since }` is emitted on **every** poll until an audit at the latest root succeeds. Setting the wall clock back does not delay the warning because `elapsed_age` advances via monotonic/reboot credits.

`KtState::check_admission_freshness(&self, now)` (O13) requires an audited view with `age < KT_MAX_STALENESS_SECS`, otherwise returning `CoreError::KtStale`.

`Account::kt_gate(&self, action, now)` / `KtState::gate(&self, action: KtAction, now: TimeSample) -> Result<KtGate, CoreError>` (O12):

| Action | Restored (before 1st audit, **Draft for Ryan**) | Fresh (`< 24 h`) | Warning (`24 h..48 h`) | Past block bound (`>= 48 h`) |
|---|---|---|---|---|
| `ApproveDevice`, `WidenRoster` | `Err(KtStale)` | `Allow` | `Allow` | `Err(KtStale)` |
| `BulkExport` | `StepUp` | `Allow` | `StepUp` | `StepUp` |
| `RemoveDevice`, `Veto`, `Cancel`, `DenyTenantHistory` | `Allow` | `Allow` | `Allow` | `Allow` |

**Draft for Ryan:** `Account::accept_denied_change` ([spec/02, Late changes](02-device-group.md#late-changes)) asks for `WidenRoster` before it installs a stopped change to the person's own account, unless the change only removes devices. For this one call, the last audit with the outcome `Refreshed` must also be newer than the Stop:

- An audit from before the Stop isn't enough, and neither is a new device that never audited, although `WidenRoster` allows both for 48 hours.
- The device compares its own uptime at both moments, so a changed wall clock doesn't matter. The same second doesn't count.
- `AlreadyCounted` doesn't count. If the log has no new entry since the last audit, the person waits for the next one, at most about 6 hours with an honest directory.
- The moment of the Stop isn't saved. After a restart every audit is forgotten too, so the next one is newer. Section 10 will save the audit, so it must then save the moment of the Stop as well, or ask for a new audit after each restart.
- **An audit proves only a recent view of the log.** It doesn't show that the log holds the stopped change. The log entry itself can also be older than the Stop. This holds until T7 compares the roster version in the log.

**Draft for Ryan. A list without its account.** `RosterView::accept_denied_change` can't ask the key log and doesn't know whose list it has. It takes only a change that just removes devices, for every list. Any other gives `AcceptThroughAccount` and changes nothing, also after a fresh check. This holds wherever the list comes from: a saved state, signed versions or a recovery. So during a recovery the person can't accept a stopped change before the account exists again.

The key log doesn't cover a contact's change yet, so the app must ask the contact another way and then call `Account::accept_denied_contact_change`. That call gives `AcceptThroughAccount` for the person's own list and for any list that is connected to an account. **Limit:** if a device has two accounts, each one's list counts as a contact's for the other, so the app must accept changes to its own lists through the account they belong to.

### What a restart means before snapshot section 10 lands (**Draft for Ryan**)

Snapshot section 10 (`KT_STATE`) waits for permissions T3b (section 9) and lands in a separate PR. Until section 10 is enabled, `Account::from_restored` has no saved KT state:

- **Fail-closed staleness and action gating:** a restored account starts as **not checked** (`KtState::restored_unchecked`), never as a brand-new device. Until its first successful audit, `check_kt_freshness` emits `KtStaleWarning { since: 0 }` on every poll, `kt_gate` refuses `ApproveDevice` and `WidenRoster` (`Err(KtStale)`) and requires `StepUp` for `BulkExport`, while `RemoveDevice`, `Veto`, `Cancel`, and `DenyTenantHistory` always stay `Allow`. Apps should run an own-entry audit before polling after startup so an honest online device clears this immediately; without network access to the key log, a user cannot approve a new device right after a restart.
- **What is still lost across restarts until section 10:** pinned rollback and split-view memory (`trusted` checkpoint and `highest` `EpochRoot`) and `pending_anchors` are lost on restart. Until section 10 lands, a server that withheld or forked the log could present an older or conflicting root as the first checkpoint after a restart (an audit at an old root still shows its old `evidence_time` age). T7, T17, and T19 rely on section 10 to preserve rollback and split-view memory across restarts.

### Freshness residuals (O11)

Neither single-operator forks nor lagged externals are closed by `1 of ≥3` externals:

1. **Fork:** with `1 of ≥3`, the operator alone can serve a device a consistent branch cosigned by a different honest external.
2. **Lag:** the operator can keep one honest external days behind and serve a device only through it. True `logged_at` values trigger `KtStaleWarning`; falsified future `logged_at` values hide the lag from the lagged device under `1 of ≥3` while leaving the false timestamp permanently in the public log for external auditors. A strict majority of configured externals (`external_needed > external.len() / 2`) closes both.
