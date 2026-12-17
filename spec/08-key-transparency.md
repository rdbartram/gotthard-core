# 08 Key transparency

Status: **draft for Ryan** (S0b T6a: `§Checkpoints`, `0x04` Ed25519 cosignatures only; `0x06` ML-DSA awaits O2 dependency approval. S0b T6b: `§Freshness`; snapshot section 10 persistence waits for permissions T3b in a separate PR. S0b T5: `§Entries`. Later S0b tasks add lookup and audit proofs, the use of seal anchors in recovery, and attested time).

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

## Entries

**Draft for Ryan (S0b T5).** This section says what the directory holds for an account or a tenant, and which entry may follow which. The rules here read signed data only. They need no clock and no network.

### Format

Every entry is `version: uint16 || type: uint8 || body`, TLS-encoded, with `version = KT_ENTRY_VERSION = 1`. The version is also part of every signature in an entry. For an anchor, that is the version of the entry its `kt_seq` names, also when a later entry repeats it. For a retired label, it is the version of the type 3 entry. Another version gives `UnsupportedVersion`, so the app can say "update the app". Within version 1, an unknown type, trailing bytes or a wrong length gives `Codec`.

| Type | Body |
|---|---|
| 1 Account | `kt_seq`, `roster_version`, `roster_hash`, `installed`, `pending`, `anchors`, `transition` |
| 2 Tenant | `tenant`, `version`, `recovery_key`, `seal_key` (1,216 bytes), `policy_hash`, `admin_set_version`, `admin_set_hash`, `signature` |
| 3 Retired label | `successor_label_epoch`, `kt_seq`, `signer`, `signature` |

**Privacy.** An entry holds hashes, IDs and public keys, never a name. An account entry doesn't name its tenant. The list hash already covers the tenant's policy and admin set.

### The name of the log

A seal anchor, a tenant entry and a retired label are signed over the name of their log as well, right after the entry version and length-prefixed (`opaque log<V>`). A signature made for one log therefore doesn't verify in another. The name isn't in the entry, so entries don't get longer.

- **The name is the `origin` line of the log's checkpoints, byte for byte.** Witness names and key names are something else.
- **The name is a parameter of every check.** It is the name of the log that the device has fixed. It never comes from an entry or from the server's answer. An invalid name gives `KtPolicyInvalid`.
- **A name belongs to one log for ever.** An app that knows a log's name refuses the same name with another key. The check for this comes with the list of logs, a later S0b task.
- **This doesn't stop anyone from copying a history.** The other entries aren't signed, so a server can leave out the signed ones, number the rest anew and show the result as its own log.

**An account entry proves something only in the log that the reader has fixed for this account. A copy in another log proves nothing.**

### Labels

A directory label is `kind: uint8 || id: 32 bytes || label_epoch: uint32`, big-endian, with `kind` 1 for an account and 2 for a tenant. `label_epoch` starts at 0.

**Draft for Ryan.** `kind` 3 belongs to the directory itself, with 32 zero bytes as `id` and `label_epoch` 0. The server changes its value for a heartbeat epoch, because the directory makes no epoch without a change. The value is the number of that epoch as uint64. It isn't an entry: no device asks for it, and nothing follows from it.

To retire a label, its owner leaves a type 3 entry there and continues under `label_epoch + 1`. The entry names the number of the last entry before it and is signed under `gotthard/v1/kt-retire` over the version, the log's name, the old label and its own fields. Who signs:

- an account: one device in the current list. `signer` names it;
- a tenant: its current recovery key. `signer` is empty.

The server can't retire a label by itself. The next account entry carries the same tombstone and continues the count.

**A label can be renewed 16 times** (`MAX_KT_LABEL_EPOCH`). One more gives `KtRollback`, so the server never stores it. A reader has to follow every renewal, so without a limit one stolen device could make an account unreadable within seconds.

**What can a person do when the 16 are used up? Nothing.** The account works on and stays readable under its last label, but that label can't be renewed. A company is in the same position. Only a later entry version could allow more.

### Account entry

- `kt_seq` is 1 for the first entry and rises by exactly 1.
- `roster_version` and `roster_hash` name the list in effect. The list itself contains the hash of the one before it.
- `installed` is `{ kt_seq, from_set_seq }`: the entry that put this list into effect, and the `set_seq` of the waiting change it came from. It stays the same until the next list takes effect, whatever is logged in between.
- `pending` is the waiting change, if any: its hash, its kind (1 the person's recovery code, 2 the tenant's recovery, 3 a change by a device, 4 expiry) and `set_seq`, the entry in which the wait began.
- `anchors` holds at most one seal anchor per device, ascending by device, and at most `MAX_KT_ANCHORS` (64).
- `transition` says why the entry exists, with the evidence. So the server can't hide the evidence from a reader who sees the entry.

**`from_set_seq` empty means "the log shows no wait". It doesn't mean that none was needed.** See [what the log can't judge](#what-the-log-cant-judge).

**An entry holds no time.** Whoever writes it could invent one. The time comes from the checkpoints that contain the entry, which witnesses signed.

### Allowed steps

`KtHistory` takes the log's name, the account and the signed lists, and then one entry after another. `check_kt_history` does this for all entries at once. The check always starts at the first entry. Two neighbours alone can't show that a change was stopped earlier. A step that isn't allowed gives `KtRollback`. A field that the step doesn't mention must stay the same.

**The number of entries and lists has no limit.** With one, a stolen device could fill the log with anchors until its own removal no longer fits. Nor could the limit be raised later, because older apps would keep refusing. The check keeps only the last entry, the lists and group, epoch and `kt_seq` of each device's last anchor in memory. A list over a size limit is ignored, like one that isn't there.

**A device still has a limit.** Its snapshot refuses more than 4,096 lists ([07](07-state-store.md)). A stolen device that is still listed can use that up with empty changes. The log doesn't solve this.

**The server limits what it stores** (its own task, not checked by the core):

- **Draft for Ryan:** the limit counts anchors, not entries, and each device has its own. While a change waits, every listed device has one place, so at most 32 per wait. Outside a wait it is 8 per device and day. Otherwise a stolen phone could use up everybody's places;
- no anchor whose `after_epoch` and `after_root` don't name a page that it has published;
- **never** a list change, a wait, a Stop or a matured change. They are stored even if the day's anchors are used up.

The first entry has `kt_seq = 1`, the account's version 0 list, no waiting change and no anchors. After that:

| Step | Allowed if | Effect |
|---|---|---|
| 2 `RosterInstalled` | The list follows the current one and doesn't always have to wait. It may be the last of [several in a row](#several-lists-in-one-entry). If a change is waiting, this one may overtake it, as in [02](02-device-group.md) | New list, `from_set_seq` empty, nothing waiting |
| 3 `PendingSet` | Nothing is waiting, the change may wait, and no earlier Stop forbids it | `pending`, with `set_seq` = this entry |
| 4 `PendingVetoed` | The veto verifies and names the waiting change, or it stops all recoveries and a recovery is waiting | Nothing waiting |
| 5 `PendingMatured` | A change is waiting | That list, with `from_set_seq` = its `set_seq` |
| 6 `AnchorPublished` | One or more devices of the current list, so at most 32, each replace their own anchor | Those anchors |
| 7 `Relabelled` | The tombstone verifies against the entry before | Counts on under the new label |

**Draft for Ryan: the order in which the server enters what waits** (a server rule, not checked by the core):

1. An accepted removal and a recovery go first. The server leaves out every change and its Stop that aren't in the log yet and don't concern a recovery. It never enters such a stopped change later under the same list. Otherwise a stolen phone could push both back with one pair after another.
2. Lists and anchors take turns, because they never share an entry. Otherwise constant empty changes would keep every anchor out.
3. All anchors that are ready go into one entry.

#### Several lists in one entry

**Draft for Ryan.** The directory takes one entry per account and epoch. Example: a stolen phone sends 100 empty changes, and Anna's removal has to build on the last of them. With one list per entry, the removal would get into the log 100 epochs later. So the server enters the last list of the row, and the check goes through them all:

- The entry names only the last list. Each list holds the hash of the one before, so the check finds the others itself. If one is missing, it gives `RosterChainMissing`.
- Every list is checked as if it had its own entry. If a change is waiting, the first list must be allowed to overtake it. A list that always waits can't be in a row. The server enters the lists before it, and the wait in the next epoch. The same goes for a removal that has to wait because of the 24 hours.
- A recovery gets its own entry, also an immediate one. Otherwise nobody would see in the log that the recovery was stopped under the list before it, and the anchors that it needs would be gone.
- The server puts only lists into a row that the devices accept too. It leaves out every wait and Stop that isn't in the log yet and that a later list has ended, also if that is the only list. Nothing follows from them any more. Otherwise a stolen phone could hold up its own removal by starting and stopping one waiting change after another.
- There is no limit per entry. A limit would only bring the delay back, and the check needs the same time for one entry with 100 lists as for 100 entries.
- An app that shows people the changes to their own account shows every list in the row, not just the difference between the first and the last. Otherwise a device that was added and removed within one row would go unnoticed.

**Always waits:** expiry; a recovery, unless the tenant's policy is `immediate`; changed recovery signers or seal keys; late removal data; a removal that keeps no device except the signer's own.

**May wait but doesn't have to:** every other removal. It waits only if the signer or the only device it keeps is younger than 24 hours. Such a removal may be logged with `PendingSet` or with `RosterInstalled`. The log can't be corrected, so the devices and the log must not part here:

- The server logs such a removal as waiting only if, by the log's own dates, its signer or every other device it keeps was listed less than 24 hours ago. Otherwise it logs it as installed.
- If a device still waits for a change that the log shows as installed, it follows the log, after asking the person if it holds a Stop.
- **Draft for Ryan. If the log shows a removal as waiting, every device waits too**, even if its own clock would let it apply at once. So once devices read the log, a device installs a removal at once only after the log shows it as installed. Otherwise one device installs the removal while the log and the others still wait. If another change then overtakes it, that device refuses everything after it with `RosterFork`, for good.
  - **The price:** a removal takes effect only when the device can see it in the log. If Anna removes her stolen phone while the log can't be reached, her devices keep trusting the phone until they reach the log again. A dishonest server can cause this on purpose, but it can also withhold the removal itself. Signing and sending a removal is never blocked.
- **Draft for Ryan.** A change whose Stop is in the log is accepted later only if the log shows it as installed **after** that Stop. This can happen only with a removal that no longer has to wait, also one that adds a device. For every other change the log refuses it, so the person signs a new one ([02](02-device-group.md)).
- **Draft for Ryan.** If the server holds a Stop of a recovery that the log doesn't show, it enters that recovery as waiting and then its Stop, before it enters any other recovery under the same list. This can happen if another change was waiting when the recovery was stopped. Otherwise the log would accept a later recovery that the devices refuse.

No device reads the log yet. Until then each device follows its own clock, and these rules bind only the server.

**After a Stop:** the stopped change can't begin to wait again under the same list. A Stop of a recovery ends all recoveries under that list, also the tenant's immediate one. A Stop of a tenant's *immediate* recovery is only a refusal of an old message and stops no other. The next list starts afresh. This is the rule of [02](02-device-group.md), not the first S0b plan, which let a stopped recovery start again.

### Seal anchors

With an anchor, a device says: "I sealed the GroupInfo with this hash, for this group at this epoch, and the person's history seal has this hash." It is signed under `gotthard/v1/seal-anchor` over the entry version, the log's name, the account and all its fields except `kt_seq`. Another signature gives `KtAnchorInvalid`.

**Draft for Ryan.** Five fields tie an anchor to its place:

| Field | Meaning | Signed |
|---|---|---|
| `predecessor` | Old group and epoch, if the group changed | Yes |
| `replaces` | `kt_seq` of this device's own last anchor, 0 for its first. It goes on counting after a key change and after that anchor has left the entry | Yes |
| `after_epoch` | Number of the newest directory epoch that the device had checked when it signed | Yes |
| `after_root` | The directory's root in that epoch | Yes |
| `kt_seq` | The entry that introduced the anchor. The log sets it, and the check compares it with the entry | No |

- **An anchor can wait.** It stays valid when other entries go first, and the device can send the same bytes again after a crash. Once any newer anchor of the device is in the log, it never counts again.
- **Several anchors may share an entry,** at most one per device, ascending by device. Each is judged by the entry before. One that isn't allowed makes the whole entry invalid.
- In the same group, its epoch must rise. In another group it must name the group and epoch of the anchor it replaces (`predecessor`). A first anchor has none, with one exception.
- **Draft for Ryan.** A device that a recovery brought in may name in its first anchor the old group that its new one continues. Group and epoch must be those of some device's last anchor. The device may have been removed since, because a thief can remove the others before the recovery. The old group must be another one than the anchor's own.
- The epoch can still go back: from group 1 to group 2 and back to group 1. Only `kt_seq` says which anchor is newer.
- Each device replaces only its own. A huge epoch from a stolen device therefore doesn't lock the others out.
- When a new list takes effect, the anchors of its devices and of the devices in the replaced list stay. The others go. So a recovery doesn't erase the anchors that it needs.

**One anchor at a time (Draft for Ryan).** A device saves a new anchor before it sends it. Until the log shows that anchor, the device signs no other one and only sends the same bytes again. It may replace the waiting anchor only if the log that it has checked shows one of these:

- **Its own key has changed.** The list in effect names the device with another key than the one that signed the anchor.
- **The old group has moved on.** The anchor is the device's first after a recovery, and the group and epoch in its `predecessor` are no longer the last anchor of any device.

The new anchor has the same `replaces`, so at most one of the two can ever count, even if the old one becomes valid again. A later epoch, a new group or a server that doesn't answer is no reason. The device keeps both until the log shows one of them.

If the log shows an anchor with the device's own signature that it didn't save, the device reports it: somebody else has its key, or it was restored from an old copy.

**The date of an entry says nothing about the age of a seal (Draft for Ryan).** The server can hold an anchor back and enter it weeks later. Example: Anna's laptop seals on 3 May, and on 10 May she removes her stolen phone. If the server enters the anchor only on 20 May, the copy must not look like one from after the removal. So whoever reads an anchor for a recovery takes its age from `after_epoch` and shows "sealed on 3 May or later" (`SealAnchor::sealed`). The reader needs the page of that epoch from the log that it follows.

**An anchor can't be dated ahead.** Somebody who uses Anna's laptop for five minutes doesn't know the root of a later epoch yet. If `after_root` doesn't fit the page, or `after_epoch` isn't below the epoch of the entry, `sealed` gives `KtAnchorInvalid`. Then only this anchor proves nothing. The history stays valid, so a stolen phone can't block a recovery this way.

**What a dishonest server can still do:**

- hold an anchor back for as long as it likes. The device sees that it is missing, and can't sign a newer one until it is in the log;
- enter it late. The copy then looks as old as it is, or older;
- choose between two anchors with the same `replaces`, if a device signed two. An honest device does that only for one of the two reasons above, or if it lost its saved state. Then it finds an anchor in the log that it doesn't know, and reports it;
- plan a quiet directory ahead. If nobody changes anything, it can work out the roots of the next heartbeat epochs and tell them to somebody who has a device's key. Every real change in between would have to be held back.

Somebody who has a device's key can sign anchors for that device. They can't sign for another device.

**A row of lists can drop an anchor at once.** If a list in the row removes a device and another one follows, the device's anchor is no longer in the new entry. It is still in the older ones, and a recovery has to look there.

The core doesn't use anchors yet. A later S0b task decides how recovery compares them.

### Tenant entry

Signed under `gotthard/v1/kt-tenant-publish` over the entry version, the log's name and all fields, by the recovery key **in the entry before**. Only the first one is signed by its own key. `check_kt_tenant_successor` requires:

- the same tenant, and a `version` that is 1 for the first entry and rises by exactly 1, else `KtRollback`;
- an admin set that isn't older, and the same hash for the same version, else `KtRollback`;
- the signature, else `TenantSignatureInvalid`.

**The first entry proves only that its signer had the key it names.** The tenant's admins must compare it with what they published. `policy_hash` closes the gap in [03](03-admin-assisted-recovery.md#delivering-the-policy-and-the-admin-set-draft-for-ryan) once devices look the entry up, which is a later S0b task. Until then nothing changes there.

### What a proof of "this list counts since X" needs

It needs the newest entry, the entry named by `installed.kt_seq`, and, if `from_set_seq` isn't empty, **every entry from that one to the installing one**, each with its checkpoint. With only the first and last of them, a Stop in between or a skipped number wouldn't be visible. The reader takes both dates from the checkpoints, so all readers get the same ones. Which witnesses count is a setting of the space, not of the entry. No such proof is built yet.

### What the log can't judge

- **The 72 hours.** The steps don't show how much time passed. That needs the dates of the checkpoints.
- **The 24-hour cool-off.** An entry alone doesn't show the age of the signing device. A reader who has the dates can work out a limit for it: from the entry that first listed the signer to the one with the removal. No such check is built. Until then, treat `RosterInstalled` of a removal as "no wait shown".
- **A Stop that the server leaves out.** The device that stopped the change must look for its own Stop in the log. That is a later S0b task.
- **The first entry of a person (Draft for Ryan).** It can be false as long as an account ID is random, because nothing ties the ID to the first list. Whoever publishes first can enter an invented list under Bob's ID, and Bob can't correct it. The way out is to derive the account ID from the first device list. **To be decided before the first real entry.**
- **The first entry of a company (Draft for Ryan).** Its ID is random too. Should a company's ID come from its first key? The format of the entry would stay the same. **To be decided before the first real entry.**
- **An account that had no log until now.** It can be entered if all its lists are still there: one after the other, from version 0 on. The dates are then those of the day it was entered. An account with missing lists can't be entered.
- **A stolen company key (Draft for Ryan).** Whoever has it can name another key in the next entry. The company then can't publish again, and nothing in version 1 gives the log back to it. The company has to start anew with a new ID. A second key that is kept offline could close this gap in a later entry version.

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
3. If `root.akd_epoch <= last_audit_ok.akd_epoch`, leaves `last_audit_ok` unchanged and returns `Ok(AuditOutcome::AlreadyCounted)`. The directory logs a heartbeat epoch at least every 6 hours, changing only its own entry ([Labels](#labels)), so honest idle accounts advance `akd_epoch` and refresh cleanly.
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
- `AlreadyCounted` doesn't count. If the log has no new entry since the last audit, the person waits for the next one, at most about 6 hours with an honest directory. A restart ends this wait early: the device has then forgotten its last audit, so a new audit of the same entry counts, if the entry is still fresh enough.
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
