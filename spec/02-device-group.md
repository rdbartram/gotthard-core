# 02 Per-person device group and recovery code

Status: **draft v0.1, G0 approved 2026-12-12.** Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0). Shared rules are in [00-overview.md](00-overview.md).

## Purpose

A person is a set of devices. This construction defines:

- the **account group**: an MLS group whose members are one person's devices;
- the **signed device roster**: the authoritative, versioned list of which devices (and which recovery signers) belong to the account;
- the **recovery code**: a printed, offline recovery key that can sign a new roster when devices are lost, under a delay;
- **account archive entries**: how a person's devices keep every space's history keys and GroupInfo, so that a new device can reach them;
- how a new device rejoins the person's spaces.

The roster is what the next S0 plan publishes to key transparency (akd). Admin-assisted recovery ([03](03-admin-assisted-recovery.md)) adds a second recovery signer to the same roster format.

## Components used

- MLS (OpenMLS): the account group, external commits, Add proposals in spaces.
- MLS exporter, through [01](01-history-keys.md): the account group's own history keys `H_acct(e)`.
- Provider HKDF-Expand: pairing keys, recovery key derivation, archive keys.
- Provider AEAD: pairing messages and archive entries.
- Signatures (Ed25519, through `Signer` and `OpenMlsCrypto::verify_signature`): roster signatures.
- Provider hash (SHA-256): the roster hash chain, Welcome binding and recovery-code checksum.
- Provider RNG: pairing offers, recovery-code entropy, nonces.

## Construction

### Account group

- The account group is an MLS group in the suite of the overview. Its group ID is 32 random bytes independent of `account_id` (D-021).
- Admit the commit sender, each Add and each Update against the locally effective roster, matching account ID, device ID and signature key. Retained leaves must also match, except that a leaf whose exact identity and key were removed by a locally matured delayed change may remain until the MLS Remove lands. This exception gives the leaf no authority to send, update or rejoin. **Draft for Ryan.** Opening saved state after a restart is wider: it also accepts a leaf whose exact identity and key any version in the saved, authenticated chain has listed, because a removal that took effect at once may still wait for its MLS Remove. The restart gives that leaf no authority either: its messages don't count, as before the restart. Commits follow the rule for a change from before a removal (next point). A leaf that the chain has never listed is refused. A roster addition need not already be present in the MLS tree. Keep the group size bound and reject duplicate device IDs.
- **Draft for Ryan. A change from before a removal.** Example: the phone or the tablet renews its keys, and right afterwards the laptop removes the phone. The server has already taken the renewal. If the laptop refused it, the laptop could never follow the account group again, and its Remove could never count. So a device also admits a commit that fits an **earlier** list in its own authenticated chain:
  - **One list for all of it.** The sender, every Add and every Update fit the same list. So does every leaf that stays. Only a commit that adds nobody may also keep a leaf that was removed before that list and still waits for its own Remove. With an Add, this holds only for a removal that had waited out its delay, as above. Nobody can remove a device that is on that list or on the current one.
  - **Only for commits from others.** A device's own commits still have to fit its current list.
  - **Other messages are skipped, not refused.** The phone may have sent a sign of life or a proposal just before its removal. An error would keep the laptop from every later commit. So the laptop doesn't count such a message, tells the app (`IgnoredUnlisted`) and goes on. This needs a sender whose device ID and key were on an earlier list in the device's own chain.
  - **An Update proposal is kept, but not used.** Another device's commit may include it, and can't be applied without it. That commit must fit one list, with the proposal, as above. A device leaves the proposal out of its own commits. MLS can then include none of the waiting proposals, so a listed device whose proposal was left out makes a new one. If the removed device already has a proposal waiting, or the new one isn't a valid Update, it is dropped.
  - **No sign of life.** A commit from a removed device doesn't reset the freshness timer and opposes no pending change.
  - **No split.** A commit that fits a list in one chain also fits it in every longer one. A device that doesn't have that list yet refuses the commit and waits for the list. Nobody skips a commit, so two devices with different lists never follow different ones.
  - **Price.** With a dishonest server, a removed device's commits are followed for as long as it is in the group. It can renew its keys. It can also add another removed device again, if both were on the same earlier list and no newer device is in the group. A device that is still listed can do this too, even with an honest server. The app sees the added device. Such a commit can keep pushing back the Remove, which the server could also do by withholding it. Nobody gets in who couldn't get the group's messages from that member anyway, and the next Remove takes all of them out.
- An explicit MLS Remove requires the target leaf's device ID and signature key to be absent as a pair from the locally effective signed roster. If the target is still effective, return `RemoveTargetStillEffective`. A pending signed removal changes the effective roster only after both local clocks reach maturity. The receiver can then retry the same MLS ciphertext.
- **Draft for Ryan: taking a removed device out.** Once a removal is in effect, any listed device takes the removed device out of the account group (`stage_device_removals`). One commit removes every leaf whose device ID and key aren't on the list in effect, and makes new group and history keys. Until then the removed device can still read new messages in this group.
  - **Prepare first, then take over.** Several devices often start at the same moment, and the server accepts one commit per epoch. So a device saves its prepared commit and the bytes together before it sends them, and takes it over (`merge_device_removals`) only when the server has accepted it. If the server accepted another device's commit, the device processes that one and its own lapses. After a restart it sends the same bytes again. If the answer was lost and the server delivers the commit to the device itself, `process` gives `OwnCommit` and merges nothing. The device compares the bytes: if they are exactly the saved ones, the server has accepted its commit, and the device takes it over. If not, somebody else in the group has put this device's name on a message, and the device skips it. If the bytes are lost, only another device's commit frees it.
  - **Waiting proposals stay out of this commit.** One may come from a device that others have already removed, and they would refuse the whole commit.
  - **If the server doesn't answer,** nothing changes, and the device can send nothing else in the account group. The groups with other people carry on.
  - **The server refuses every message to this group from a device that isn't on the list in effect,** not only commits. Otherwise a removed phone could post a key renewal just before it is taken out, and the phone could push back its removal again and again. A device skips an application message that it refuses for this reason, keeps an Update proposal without using it, and never skips a commit (see "A change from before a removal"). A dishonest server can hold the removal up like this or in any other way, and the devices then see that the phone is still in the group.
  - **Who uploads.** The device whose commit was accepted uploads first the history wrap, then its own list of messages, then the recovery copies. If the wrap is missing, any device that holds both keys uploads it (Q1.2). If the copies are still missing after one hour on both of its clocks, another device makes a commit of its own and uploads copies for that epoch. It never uploads copies for the same epoch: the server keeps the first device's escrow share, and other copies don't fit it.
  - **A commit from another device may still keep removed leaves.** Example: the laptop takes out the phone while the tablet has just removed the old watch. The rule for a change from before a removal (above) decides whether it is followed. **Draft for Ryan.** A device's own removal commit (`stage_device_removals`) takes out every removed leaf and fits its current list. A renewal of its own key (`self_update`) may keep a removed leaf that still waits for its Remove, as above.
- Rejecting an account message preserves its receive ratchet, pending proposals, epoch, roster, history and activity state. Publish events and state changes only on admission. An authentic ciphertext can be retried after the signed roster authorizes it.
- The account group runs construction 01 with rule `Allow`, so a new device of the person walks the account group's history chain back to the account's first epoch. (This is a consequence of archive entries being sealed under `H_acct`; see Q2.8.)

### Roster format

```
enum { user_recovery(1), tenant_recovery(2), (255) } RecoverySignerKind;

struct {
    opaque device[16];           /* DeviceId in the MLS BasicCredential */
    opaque signature_key<V>;      /* Ed25519 public key */
    uint64 added_at;              /* claimed addition time in seconds */
} RosterEntry;

struct {
    RecoverySignerKind kind;
    opaque signature_key<V>;      /* Ed25519 public key */
    uint8 threshold;              /* exactly 1 at v1, Q2.9 */
} RecoverySigner;

struct {
    uint16 version = PROTOCOL_VERSION;
    opaque account_id[32];
    uint64 roster_version;        /* n */
    opaque prev_hash[32];         /* RosterHash(n-1); all zero for n = 0 */
    RosterEntry devices<V>;
    RecoverySigner recovery_signers<V>;
    opaque recovery_seal_key<V>;  /* recovery HPKE public key, Q2.1(A) */
    optional<opaque<V>> tenant_seal_key; /* present iff tenant recovery is enabled */
    uint8 recovery_mode;          /* GOT-42 O2, version 2 only: escrowed(1) is the only valid value (R1); others give Codec */
    RemovalSeal removals<V>;      /* GOT-42 G5, version 2 only: one per device dropped from version n-1 */
} RosterTBS;

enum { device(1), recovery(2), (255) } SignerKind;

struct {
    RosterTBS tbs;
    /* ChangeReason: Revoke uses zero bytes; Expiry uses uint8 3. */
    SignerKind signer_kind;
    opaque signer_key<V>;         /* must be listed in version n-1 */
    opaque signature<V>;
} SignedRoster;
```

- `signature = Sign(signer, "gotthard/v1/roster" ‖ tbs ‖ reason ‖ signer_kind ‖ signer_key)`, using the overview's encoding of `‖`.
- `RosterHash(n) = Hash("gotthard/v1/roster" ‖ SignedRoster(n))`, over the whole signed roster. Both the signature input and the chain hash use the length-prefixed roster label and protocol version from overview §5.
- `recovery_signers` holds exactly one `user_recovery` signer (the printed recovery code). It may also hold one `tenant_recovery` signer ([03](03-admin-assisted-recovery.md)). The format is the same in both stubs; each threshold is 1 (Q2.9). The optional tenant key uses a one-byte presence flag (0 absent, 1 present) and is for business tenants only.
- Device keys are the devices' MLS signature keys, so the roster and the MLS credentials name the same keys.

#### Removal seals (GOT-42, G5)

A roster version that drops devices commits to everything they wrote.

```
struct {
    opaque device[16];
    opaque signature_key<V>;
    optional<opaque authored_root[32]>;  /* absent only in recovery- or tenant-signed versions, Q2.16 */
    uint64 authored_count;
} RemovalSeal;
```

- **Accumulator encoding.** This is fixed here; the KAT only confirms it. The same construction serves the chunk commitment ([06](06-chunked-sealing.md#authorship-commitment-got-42)). Values `x_0 … x_{n−1}` are 32-byte hashes, in **append order**.
  - `leaf(x) = Hash(0x00 ‖ x)` and `node(l, r) = Hash(0x01 ‖ l ‖ r)`, where `Hash` is the provider's SHA-256.
  - **Peaks.** Write `n` in binary. Each 1-bit, from the highest, is one perfect binary subtree over the next `2^k` values, in order. Its peak is that subtree's root, built from `leaf` and `node`. A tree of one value is `leaf(x)`.
  - **Root.** Bag the peaks from the right: `acc = rightmost peak`, then `acc = node(peak, acc)` for each peak further left. An empty accumulator has the root `Hash(0x02)`.
  - **Proof.** `struct { uint64 index; uint64 count; opaque path<V>; opaque peaks<V>; } AccumulatorProof;`
    - `path` holds the sibling hashes inside the value's own peak, bottom-up: exactly `k` of them, at most 63.
    - `peaks` holds every other peak, left to right: at most 63.
    - The verifier rebuilds the value's peak, inserts it at its position among `peaks`, and bags.
    - Reject if `index ≥ count`, if `count` differs from the committed count, or if either list has the wrong length.
  - Appending needs only the current peaks: at most 64 hashes. A device therefore keeps a constant-size commitment however many values exist.
- **Manifest pages.** `struct { opaque account[32]; opaque device[16]; uint64 first_index; opaque hashes<V>; } RemovalManifestPage;`
  - Each page holds consecutive values in append order, 32 bytes each, with no duplicates.
  - Each page encodes to at most `MAX_WIRE_MESSAGE_BYTES`.
  - A reader rebuilds the root from all pages, or checks a single value with an `AccumulatorProof`.
- **Coverage of the root.** `authored_root` is the accumulator root over the `ObjectHash` values ([01](01-history-keys.md#authorship-signatures-q17-resolved)) of every object signed by that device that the signing device had accepted, across the account group and all spaces, in acceptance order. Each value appears once. `authored_count` is the number of values. **There is no cap** (GOT-42 O3, decided). No entry is ever dropped.
- **The list itself** is a `RemovalManifest` side object, paged at `MAX_WIRE_MESSAGE_BYTES` and stored by the server. The signed root authenticates it.
- **Acceptance.**
  - `removals` must name every device of `n` missing from `n+1`, with its retiring key. Additional entries are permitted only for a rotation or a post-release seal as specified below. Entries are in ascending device order. Otherwise reject with `Codec`.
  - A same-ID signing-key rotation retires the old (device ID, signature key) pair. The rotating device signs the successor roster with its old key and includes a removal seal for its old-key authored index. **Draft for Ryan:** reject with `DeviceIdReused` any roster that changes the key of a device ID listed in `n` and is signed by any key other than that device's old one, or that gives a device ID a key it had on an earlier list. This includes recovery- and tenant-signed rosters: they list a new device under a new ID. Readers consume that seal exactly as for an ordinary removal. If a rotation has no seal, readers hold old-key objects under O1. A seal for a retained ID is valid only on the rotation edge, for the retiring key, with that key as roster signer.
  - **Draft for Ryan: a removed device ID never returns.** Reject with `DeviceIdReused` any roster `n+1` that lists a device ID which `n` doesn't list but an earlier version did, whoever signs and whatever the key. A removed device comes back only as a new device with a new ID. Otherwise a hostile device could list a lost one again and so keep back the list of its genuine objects (Q2.16). A verified chain starts at version 0 and has no gaps, so an earlier use can't be hidden. The check applies wherever a chain is verified, including restore, and there is no migration: a chain that already reuses an ID is refused. An ID that only appeared in a pending version that was stopped was never listed, so it can still be used. An app must skip a list or a veto message refused with `DeviceIdReused` like any other invalid one, and carry on. Otherwise a listed or removed device could stop sync or a recovery by posting one.
  - Adding a root in a later version for a device dropped without one (Q2.16) is a sensitive change.
- **Readers.** An object by a removed device is accepted only with a membership proof against its root. Objects the sealing device never saw, such as ones withheld by the server, are lost. That is attributable and is an availability limit, not a forgery.
  - **Draft for Ryan: fetching the proof.** A reader that holds no proof and fetches the removed device's manifest pages from the server, such as a device that is pairing, checks them only against the seal in the list it has verified itself (for a pairing device, the chain from the verified join). Pages that are missing, name another account, device or index, are empty, or do not rebuild to `authored_root` and `authored_count` are no evidence: fail closed with `RemovalManifestUnavailable` and retry later, never treat the edge as a gap. A manifest that matches the seal and leaves the object out gives `AuthorNotCovered`. The server can hide a manifest, which stops the read or the pairing, but cannot make a forged or other seal's manifest count. Reading archive entries still gives `AuthorNotCovered` for a missing manifest.
- **One building block for both uses.** The Merkle manifest and proof are independent of the roster, so the space-permissions frontier (P5) uses the same building block.

### Accepting roster version n+1

Each device maintains an **append-only effective chain** starting at an authenticated version 0 (zero previous hash, self-signed by a listed device). It holds at most one pending successor. A pending signer or a competing branch never supplies authority for the next update.

Record the first local observation of each valid proposal. Neither server timestamps nor repeated delivery can advance or reset its timer. Before processing an update, promote a pending version only when both clocks below have advanced by `RECOVERY_DELAY_SECS` (259 200 seconds). A cancellation may arrive until then, even after the displayed wall deadline. This 72-hour delay protects roster membership, admission, and keys for epochs after recovery. Under [R1](#r1-immediate-and-history-tiers-got-42-g2g3) it also covers archived history for the recovery code: the printed code alone opens only the GroupInfo, never `H_acct` or the archived space history keys. Those also need the escrow share, which an honest server releases only after the delay. A business tenant policy can release history earlier with two admins ([03](03-admin-assisted-recovery.md)). A code holder who colludes with the operator can still read archived history at once. Author signatures stop code holders from forging records at archived epochs ([01](01-history-keys.md#authorship-signatures-q17-resolved)).

Check against the resulting effective version `n` in this order.

1. Decode each input exactly with `decode_exact`. Reject trailing bytes and malformed encodings with `Codec`.
2. An older version or exact replay of the effective tip gives `RosterRollback`. Any different proposal at version `n` gives `RosterFork`. A skip beyond `n+1` gives `RosterChainMissing`, even if the hash also differs.
3. For `n+1`, a different account or a previous hash other than `RosterHash(n)` gives `RosterFork`. Reject unsupported protocol versions with `UnsupportedVersion` and invalid roster shapes with `Codec`.
4. A device signature requires a device key from version `n`. A recovery signature requires either listed recovery key from version `n`. A key outside its claimed role gives `RosterUnauthorisedSigner`. A failed signature check gives `RosterBadSignature`.

A device update is **sensitive** if it changes recovery signers, changes either seal key, or removes a peer and leaves no established peer. Compare recovery signers as a set of (role, signature key, threshold, tenant policy) entries, so a change to `tenant_policy` alone is sensitive. Reordering that set alone leaves the sensitivity classification unchanged. A peer is a device of `n` other than the signer. Count a retained peer only if the same device ID and signature key remain and its local 86 400 second cool-off has ended by `now` under [Two clocks](#two-clocks). Adding a fresh key and immediately removing the last established peer therefore incurs the delay. Adding a device without removing a peer does not by itself incur a delay. **Draft for Ryan:** an update that removes a peer is also sensitive if the signing key's own local cool-off has not ended by `now`, whichever established peers remain. A device removing only itself removes no peer. A key rotation starts a new cool-off for the new key.

**Draft for Ryan. What the signer's cool-off costs.** The core can't tell a person's new laptop from a device that a thief added, so both wait:

- **On the day a device is replaced or rotates its key,** it can't remove another device at once. Suppose the phone is stolen that day and at most one other honest device is established. Then no honest device can remove the phone at once for 24 hours: the new laptop is too young to sign, and it doesn't count as an established device that stays. The phone can still remove the new laptop at once if another established device stays.
- **A device that was offline** sees a recently added signer as new and puts its removal on hold, although the other devices have already applied it. Until the 72 hours are over it refuses later rosters with `RosterChainMissing`. In that time it can also accept a rival version signed by the removed device, and then refuses the true one with `RosterFork` (Q2.5a).
- **Advice to clients:** let the device that has been listed longest sign a removal, if another established device stays. Then the removal doesn't wait on a device that was offline either, as long as it knows both.
- **A device added inside a sensitive change** (for example together with a new recovery seal key) counts as established as soon as that change takes effect after 72 hours. The warning for the pending change must say that a device is being added.

| Pending before delivery | Valid signer and proposal for n+1 | Result |
|---|---|---|
| None | Current device, ordinary update | Append immediately and return `Applied`. |
| None or any | Tenant-signed `n+1` under an effective parent whose `tenant_recovery` policy is `immediate`, keeping `recovery_signers` (with the policy) and both seal keys | Subject to the recovery veto rule below, discard any pending proposal (reported as cancelled), install at once with a fresh cool-off for its devices, emit `TenantRecoveryApplied` and return `Applied` ([Tenant-signed rosters](#tenant-signed-rosters-got-42-g4)). |
| None | Listed recovery signer or current device making a sensitive change | Subject to the recovery veto rule below, record the proposal and its local deadline, notify the user and return `PendingRecovery`. Reject deadline overflow with `Mls` and leave state unchanged. |
| Either kind | Byte-identical replay of the pending signed proposal | Return `PendingRecovery` with the original `effective_at`. Leave `first_seen` unchanged. |
| Either kind | A different recovery-signed proposal or sensitive device change | Return `RosterFork`. Keep the first proposal and its original deadline. |
| Expiry | Ordinary update (with changed roster content) by any current device | Discard the pending expiry and append the signed update. The signed successor supersedes the proposal. Use a `PendingVeto` to deny just the expiry without advancing the tip. |
| Other sensitive device change | Ordinary update by the same device | Return `RosterFork`. Keep the first proposal cancellable. |
| Recovery | Ordinary update (with changed roster content) by any current device | Discard the pending proposal, append the signed update immediately and return `RecoveryCancelled`. Use a `PendingVeto` to deny without advancing the tip. |
| Sensitive device change | Ordinary update (with changed roster content) by a different current device | Discard the pending proposal, append the signed update immediately and return `RecoveryCancelled`. Use a `PendingVeto` to deny without advancing the tip. |
| Any pending proposal | Semantic no-op successor (same set of `(device, signature_key)` pairs, recovery signers, and seal keys as parent, ignoring entry order and `added_at` metadata) by any current device | Return `PendingVetoRequired` (checked before the same-signer fork rule, so an unchanged roster never raises `ForkDetected`). Keep the pending proposal intact; denials must use `PendingVeto`. |
| Any delayed change (Expiry, Recovery, or sensitive) | Valid `PendingVeto` by any current device (on the veto channel) | Retain the veto under the effective parent. Drop the matching pending proposal. A recovery veto also drops a different pending recovery under that parent. Emit the cancellation event once when a pending proposal is dropped. |

On `RosterFork`, alert the user. Never store the competing proposal, demote the tip, or accept a successor through a rejected branch. To deny a pending delayed change without advancing the tip (and without risking a concurrent-Deny fork when multiple surviving devices deny at once), broadcast a signed `PendingVeto` as specified below. To make a sensitive change while another proposal is pending, first deny or supersede the pending proposal, then sign a new successor.

`from_chain` replays only consecutive effective versions starting at genesis. Missing genesis gives `RosterChainMissing`. A signed history cannot establish elapsed local time. A step requiring a fresh delay gives `RecoveryNotYetEffective` instead of accepting a pending entry or a successor through it. The persistence task must save and restore the authenticated effective tip, pending proposal and local first-seen times for proposals and device memberships. Cold replay treats every device as newly observed at `now`. No peer has completed cool-off, so a history containing a peer removal fails safe with `RecoveryNotYetEffective`. To restore a real account, use persisted local `first_seen` state instead of `from_chain`.

#### Tenant-signed rosters (GOT-42, G4)

Version 2 only ([version 2](00-overview.md#version-2)). The `tenant_recovery` signer entry carries the tenant's policy ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)):

```
enum { immediate(1), delayed(2), (255) } TenantAccountAccess;
enum { after_delay(1), two_admins_immediate(2), (255) } TenantHistoryRelease;
struct {
    TenantAccountAccess account_access;
    TenantHistoryRelease history;
    uint64 admin_set_version;    /* the tenant admin set these devices accept (T11b r1) */
    opaque admin_set_hash[32];   /* SHA-256(tls(TenantAdminSetTBS)) of that set; zero: none */
} TenantRecoveryPolicy;
/* RecoverySigner gains: optional<TenantRecoveryPolicy> tenant_policy; present iff kind = tenant_recovery */
```

The admin set is named here, in the device-signed roster, so a holder of the tenant key alone cannot add an admin: moving `admin_set_version` or `admin_set_hash` is a change to the tenant signer entry, which is sensitive (72 h, vetoable). A tenant-signed roster that changes it is never installed at once (S1).


A tenant-signed roster with `account_access = immediate` **is a recovery under its effective parent** for every F2 rule above:

| State under the effective parent | Tenant-signed `n+1`, `immediate` | Result |
|---|---|---|
| No recovery pending, no recovery veto | Valid | Install at once, emit `TenantRecoveryApplied` and notify the user. It counts as the parent's one recovery: any later different recovery under this parent gives `RecoveryRateLimited`. |
| A user recovery pending | Valid | It supersedes the pending recovery, which is discarded and reported as cancelled. Install it at once. |
| Any other proposal pending (a device-signed change that leaves the tenant, switches the policy to `delayed`, or anything else, including an expiry) | Valid | **Not installed at once** (S2, Ryan 2026-12-15). It takes the delayed recovery path, which a pending proposal refuses (`RosterFork`), so the person's own proposal stands. The tenant can sign a new roster under whatever parent results. |
| A verified device veto of any recovery under this parent | Valid | **Blocked:** `RecoveryRateLimited`, as for any other recovery. This is the protection against a rogue admin, and a device must advance the parent first. **Draft for Ryan:** a veto that names a tenant-signed roster which the policy applies at once doesn't block ([an early "no"](#an-early-no-to-old-messages)). |
| Any | `account_access = delayed` | As a recovery signer today: `PendingRecovery`. |

- The policy is read from the effective parent's `tenant_recovery` entry, never from the proposal. A tenant-signed roster that changes `recovery_signers`, the policy or either seal key is a delayed recovery whatever the policy, so the immediate path cannot also carry a sensitive change. This check compares `recovery_signers` as an **ordered** list, unlike the set comparison of the sensitivity rule: a tenant-signed roster that only reorders them also falls back to the delayed path.
- It supersedes only a pending **user** recovery (signed by the parent's `user_recovery` key), reported as cancelled. It never wipes a pending device-signed proposal: with one pending it is refused as above (S2).
- After installation, a device-signed ordinary update can still replace it. A device-signed sibling `n+1` is a fork and cannot undo it.
- Retained MLS leaves of the devices it removed are tolerated as after a matured recovery.
- The R1 client gate refuses a tenant-installed roster as evidence for the user history share: it was not delayed on this device. Its history release is the tenant rule ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)).
- History release still needs two admins or 72 h ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)).
- **F1 applies unchanged.** The recovery-rejoin v−1 signer allowance and the GroupInfo `(group_id, epoch)` binding apply to tenant-installed rosters exactly as they do to recovery-installed ones. Residual: one admin together with a stolen v−1 device can steer the recovered device into a group that device built, until GOT-50 (KT anchor) lands. This is the same residual as a code holder with a stolen v−1 device, now reachable without the 72-hour wait.

A device update that changes `tenant_policy` is **sensitive** (Q2.4), so a stolen device cannot quietly switch a delayed tenant to immediate.

#### Two clocks

The platform supplies a local `TimeSample` with Unix seconds (`wall_secs`), monotonic seconds since boot (`mono_secs`) and a 16-byte boot session identifier (`boot_id`). The core reads no clocks. The first sample sets the baseline with zero elapsed seconds. For each subsequent sample, add the following credit to `elapsed_secs` with saturating arithmetic.

- Current boot — credit `mono_secs.saturating_sub(last_mono)`. Keep the highest monotonic value seen in this boot as `last_mono`, so a dip and return cannot earn time twice.
- New boot — credit `min(wall_secs.saturating_sub(max_wall), REBOOT_CREDIT_CAP_SECS)`, capped at 21 600 seconds (6 hours). Switch `last_boot` and reset `last_mono` to the new boot's reading. Remember the most recent `MAX_SEEN_BOOTS` (64) accepted boot IDs, including the current one, evicting the oldest first.
- Previously seen boot other than the current one — credit zero. Leave the boot list, current boot and both high-water marks unchanged. An ID outside the retained window counts as new.

Initialise `max_wall` with the first wall reading and raise it only when a current or new boot reports a higher reading. Keep the raw `last_wall` for every observation, including a backward step, so the wall condition can still delay maturity. Persist this `ElapsedClock` and both coordinates of every timer start together with the roster view (A6). They are local state and never part of the signed roster.

A timer of duration `D` matures only when **both** `wall_secs.saturating_sub(first_seen_wall) >= D` and `elapsed_secs.saturating_sub(first_seen_elapsed) >= D`. This applies to recovery and Q2.4 changes (72 hours) and to device cool-off (24 hours), including peer eligibility. Recovered devices start their full cool-off at the sample that activates recovery. The wall times `effective_at` and `until` are earliest possible deadlines. Callers must consult the roster view for actual maturity.

A forward wall jump alone cannot shorten a delay. An attacker controlling wall time and forcing reboots can gain at most six hours per observed reboot. Honest gaps longer than the cap can extend a delay. The A7 event sink reports `RecoveryPending` immediately on accepting a new pending recovery so the owner can act during the delay.

### Reading a published log

**Draft for Ryan.** A server, or a device that was removed, can put anything into the published log of device lists. Recovery reads that log without any earlier state, so it must not stop at junk, and it must not hide what matters. The core does this for every app (`RosterView::settled_chain` at the start, `complete_recovery` for what arrives during the 72 hours).

**Skip, and carry on:**

- an entry that doesn't decode, or belongs to another account;
- an entry whose parent is known and that is invalid under it, for example a bad signature, a key its parent doesn't list, or `DeviceIdReused`;
- an entry whose parent is unknown and that isn't signed by a key on the current list. Nobody can check it, and it proves nothing;
- **only in a recovery with the code:** every recovery attempt with the code under list `n`, if a device on list `n` validly vetoed one of them and a device then signed another version `n+1`. The code must also fit the resulting chain and prove that no such attempt took effect (see "A stopped attempt"), otherwise this is a `RosterFork` (`RosterView::settled_chain_for_code`).

**Stop, and report:**

| Found | Error |
|---|---|
| At the start: two valid lists under one parent | `RosterFork` |
| During the wait: any valid list that competes with the recovery, wherever it stands in the log | `RecoveryCancelled`, or `RosterFork` if the recovery takes effect in the same call |
| A list with an unknown parent, signed by a key on the current list. That device saw a list that is missing here | `RosterFork` up to the next version, `RosterChainMissing` beyond it |
| A list in a newer format, signed by a key on the current list, or on the list a recovery just replaced | `UnsupportedVersion` |

If the recovery takes effect in the same call, the middle two rows give `RosterFork`, or `RosterChainMissing` for a version further ahead.

Nobody can check a list in a newer format. Under any other signer it is therefore skipped, even if an older list names that signer. Otherwise a removed device could block every recovery with one such list.

- Sort out invalid entries **before** applying anything. Even a refused entry moves the clock. The recovery then takes effect, and a genuine cancellation behind the junk would look too late.
- **Admin recovery** follows the same rules, also when it applies at once. If the log holds a valid rival under the same parent before the new device has finished, it stops with `RosterFork`, because the new device can't tell which list came first. **Draft for Ryan.** Three rules of the server keep an earlier change by a device, or the person's own code recovery, from blocking an immediate recovery this way: it refuses rivals that come too late, it delivers no rival that the recovery overtook, and it refuses the recovery while a device's change that nobody stopped is still there (all under "Late changes" below). A dishonest server can ignore them and block the recovery, but it can't make another list count.
- **The number of entries has no limit.** Anyone who can post, or a stolen device that is still listed, could use it up and block recovery for good. An entry that a limit leaves out could also be the one that matters. Only the valid chain has a limit, `MAX_HISTORY_WALK` versions after the first. Beyond the log itself, the core's memory grows only with that chain.
- The time grows at most with the number of entries times the length of the chain, whatever order the server chooses. So the server limits who can post and how much it stores, but it must never drop a valid list to do so.
- An app reads the log in parts, and drops an entry that is far too large before decoding it. It must not stop after some number of entries and treat the rest as missing.
- **A stopped attempt.** Example: a thief tries Anna's printed code, her laptop stops it with a veto, and Anna then changes her list. Both lists stay in the log and look like a conflict. Decided by Ryan on 2026-12-16: a later recovery relies on the person's **latest** code, the one from the last change that took effect. **Draft for Ryan (the wording from here on).**
  - **Why the code decides.** A veto alone doesn't settle it, because a device that a recovery replaced can still sign a late one. But a recovery gives the person a new code. If the code still fits list `n`, under which the attempt was made, no recovery by the person took effect there. If the person replaced the code after the veto, it must fit neither an attempt nor any list built on one. In both cases it must also fit the resulting chain. That alone isn't enough, because a stolen device can copy the new code's public key into a rival list.
  - **The attempt stays stopped.** The new recovery starts after the person's change and waits the full 72 hours.
  - **The server refuses another recovery under that list** ("recovery stopped"). Devices refuse it anyway. Example: Anna replaces the code right after the veto, and that change waits 72 hours. Without this rule, the thief could use the outdated code during those hours for a second attempt under the stopped list, copy the new code's public key into it, and so block the new code for good.
  - **Junk vetoes.** Anyone can post a veto, and there is no limit on their number. So a device checks the veto's signature by a listed device first, and the proposal only after that, each distinct one once. A junk veto then costs one signature check. Checking that signature on the server before storing is a later change.
  - **An outdated code** usually stops with `RosterFork` or `RecoveryKeyMismatch`. The log can't tell it from a hidden recovery, so the app then asks whether this is the latest code. With an outdated code, a late veto and a rival list, the log can also hide a recovery that took effect. An honest server refuses both as late, and it has only the recovery seal for the latest code. A dishonest one could hide the recovery anyway, by cutting the log short.
  - **A new code that still waits.** The log doesn't show whether a change has taken effect. During the 72 hours of a code replacement, the chain therefore already ends with the new code. A recovery needs that one, and the code still in effect gives `RecoveryKeyMismatch`. The app tells the person to keep both until the change has taken effect.
  - **Admin recovery** keeps the code, so it proves nothing. It gets no such exception, neither as the stopped attempt, nor as the change that follows it, nor as the new recovery.
- **Still blocked.**
  - No change followed the veto. No recovery under that list may take effect (see the veto rules below), so the app should have the person replace the code right after a veto, while a device is left.
  - The person answered the attempt only with a change, without a veto. The log then holds no proof, and recovery stops with `RosterFork`.
  - The change that lost its place came from a device and not from the code. Recovery stops with `RosterFork`.
  - A thief copied the key of the replaced code into a list built on the stopped attempt, or into a second attempt under the stopped list. Nobody can tell which came first. An honest server refuses both ("built on a lost change", "recovery stopped"). With a dishonest server this blocks the new code.
- A failed download or a storage error is not an invalid entry. The app must report it and try again, never treat it as an empty or shorter log.
- **Limits.** A removed device can still sign a valid second list under an old version that listed it. That is a real conflict, so recovery stops. The protection is the server's late-veto rule, which refuses a list for a version that already took effect. That rule can't read a list in a newer format, so such a list must not count here. During the wait, a conflict under such an old version isn't looked at, because the new device already holds a chain. If the app loses that state and starts again, the same list does stop it. A device that the last recovery replaced can still stop the next one with a list in a newer format, until another change follows that recovery: the log doesn't show whether the recovery already took effect. A device that is still listed can also stop a recovery with a list whose parent it invented, or by signing more valid versions than `MAX_HISTORY_WALK`. The server must prevent both (see "Lists that don't verify" and the limit under "What the server may refuse"). A dishonest server can ignore the late-veto rule or refuse to serve the log, and so block a recovery. A flood of junk only makes it slower. It can't make a wrong list count. A log that is merely cut short looks valid here; the account group and the recovery seals show it later.

### Key refresh and expiry

Each device schedules a self-update in each account group and space after `SELF_UPDATE_SECS` (604 800 seconds, seven days). Start at local creation or Welcome acceptance. Use the two-clock rule above. Reset the timer on a successful merge that refreshes this device's MLS leaf. This includes its own Commit with an UpdatePath and a peer Commit covering its authenticated Update. A peer refreshing only its own leaf leaves the timer running. Sending a proposal, clearing a staged commit and processing an application message do not refresh the leaf. Leaf Updates must preserve the roster identity and signing key. The usual membership, history-wrap and space policy checks apply. For ordered delivery supply the local merge time to `merge_pending_commit_at`. Legacy operations without a time argument use the most recent local observation, which can schedule the next refresh early.

Record local receipt of an admitted member Commit or application message against its sender in that group. Start a new leaf's baseline when it first becomes a local member. Discard it on removal, including when the same index is reused. After `DEVICE_EXPIRY_SECS` (7 776 000 seconds, 90 days) on both clocks, the device may list the peer as stale. Exclude self and bound the list by `MAX_GROUP_LEAVES`. An established device of the target's account may propose expiry. Its own roster cool-off must have ended. Use the same authoritative local roster view for authenticated activity across groups and for pending changes.

**Pre-G0 v1 wire change.** `ChangeReason` has two values. For `Revoke`, encode the empty byte string before `signer_kind`. For `Expiry`, encode the TLS uint8 value 3 there. To decode, a first byte of 1 or 2 is the legacy signer kind and implies `Revoke`. A first byte of 3 requires a following valid signer kind. Reject all other tags, truncation and trailing data. Include these exact bytes in both the signature input and the signed roster hash. Legacy signatures, chain links and ordinary revocation semantics are preserved.

An expiry must be device-signed and remove exactly one other device. All retained entries, their order, recovery signers and seal keys stay identical. Reject attempts to expire the last device, the author, or a recovery signer. Creating a proposal leaves MLS membership and the effective roster intact. A receiver stages a new expiry as a sensitive change, including when another established peer remains. The target immediately signs and broadcasts its veto on receipt and keeps its effective membership. Show the warning while it is pending. Its 72 hours start at first local receipt and require both clocks. Ordinary `Revoke` still follows Q2.4. The remaining devices propagate an MLS Remove only after the roster becomes effective, as described below.

Any current device of this account can veto any pending delayed proposal (Expiry, Recovery-signed change, or sensitive device change) without advancing the roster tip. An owner Deny action on a pending recovery, sensitive change or expiry, receipt of an expiry naming the local device, or authenticated traffic from an expiry target during the window all use the same signing path. For the activity trigger, the observing account device signs, including when it saw the traffic in a shared space. A member of another account has no signing authority here.

```text
PendingVeto = proposal_hash[32] || signer_device[16] || sig[64]
proposal_hash = RosterHash(signed delayed proposal)
sig = Sign(device_key, "gotthard/v1/pending-veto" ‖ proposal_hash ‖ signer_device)
PendingVetoMessage = SignedRoster || PendingVeto
```

The signature input uses the overview's length-prefixed label and uint16 protocol version. `proposal_hash` binds the proposal's reason, signer kind, and full signed content, so no separate kind field is needed. Broadcast the message immediately on the account's veto channel, including when user notifications are disabled. The transport carries the signed proposal alongside the 112-byte veto so recipients can verify either delivery order. Decode exactly, using the existing roster and wire bounds. Verify the proposal's signature, shape, parent link, and structural veto eligibility using only signed data and the parent roster (Expiry, Recovery-signed, recovery/seal change, or any peer removal; reject pure additions and no-op updates with `PendingVetoInvalid`), independent of the receiver's local cool-off clock. Match its full signed hash and verify the veto using the signer's device key from that parent. Check signatures on duplicates too.

Before maturity, retain one verified `PendingVetoMessage` per proposal hash under its effective parent. Drop the matching pending proposal. For a veto of a recovery, also drop any pending recovery under the same parent. Emit the corresponding cancellation event (`ExpiryCancelled`, `RecoveryCancelled`, or `DeviceChangeCancelled`) only when that active pending proposal is actually dropped. On delivery of the proposal named in the veto, apply the receiver’s local delay classification:
- When a proposal arrives and this receiver classifies it as delayed, return `PendingVetoed` without advancing the tip.
- When a proposal arrives and this receiver classifies it as ordinary (for example, a peer removal after a retained peer's cool-off has ended), install the ordinary update so an ordinary revocation is never blocked, return `AppliedDespiteVeto` on every public apply path (and emit `ForkDetected` when an event sink is active). Surface the apply result immediately, including when it supersedes an earlier pending proposal. While this version remains current, the first MLS account-group commit merged by `Account::process` also returns `AccountEvent::AppliedDespiteVeto(version)`, even with notifications disabled. This in-memory notification identifies the roster version, can accompany an unrelated commit, and is lost across seal and restore.
- **Draft for Ryan.** An admin recovery that the policy applies at once is neither of the two. A "no" to it drops no pending proposal and doesn't stop it. Its install returns `Applied` and raises no `ForkDetected` ([an early "no" to old messages](#an-early-no-to-old-messages)).

Simultaneous vetoes from multiple surviving devices form an idempotent set keyed by `proposal_hash` and leave the roster tip and future chain links identical, avoiding concurrent-Deny forks. Retain the message for retransmission across restart. Bound the set to the fail-closed resource bound `MAX_PENDING_VETOES` = 1,032 entries (not a protocol maximum), reserve a slot for any active pending proposal and reject excess entries with `LimitExceeded` without evicting a guard. When saturated, new delayed proposals fail closed with `LimitExceeded` until any current device installs an ordinary successor (or a pending proposal matures), installing version `n+1` and clearing the previous parent's set. A later proposal with identical signed bytes under that parent remains vetoed while delayed on this receiver.

A malicious server can make a device appear stale by withholding traffic. It can also delay a veto until another device has installed the proposal at version `n+1`. Any authenticated veto valid against parent `n` that matches an already-installed version `n+1` (whether installed immediately as an ordinary update or promoted after a delay) is a detected conflict: keep the effective chain without rolling back or blocking, emit `ForkDetected` when an event sink is active, and return `RosterFork`. Wrong-account or wrong-parent vetoes fail with `PendingVetoInvalid` before returning `RosterFork`, so unauthenticated or cross-account blobs never trigger a fork alert. **Draft for Ryan. Exception:** a "no" to an admin recovery that applied at once is no conflict. It raises no `ForkDetected` and returns no `RosterFork` ([an early "no" to old messages](#an-early-no-to-old-messages)). Two costs follow from this rule: (1) after an ordinary revocation, the revoked device can still raise a `ForkDetected` alert — a power it already had by signing a competing successor at the same version (`authenticated_conflict`) — so integrators must present `ForkDetected` as "investigate", not "compromised"; and (2) denying a peer removal that is delayed only by new-device cool-off blocks that removal only while it remains delayed on the receiver, because once cool-off ends on a retained peer a replay installs with `AppliedDespiteVeto` (`ForkDetected`) — to make the denial stick, the user must also revoke the signing device. **Draft for Ryan:** the same holds for a removal that is delayed only by the **signer's** cool-off, once that has ended. This delivery race remains possible even when all devices sign correctly.

Allow one pending authenticated recovery proposal per effective roster parent, across both recovery signer roles. Replaying that pending proposal preserves its original timer. Once the receiver verifies a device veto of a recovery under its effective parent, no recovery under that parent may become effective. Cancel any recovery already pending, even if the veto names a different proposal. Reject each different authenticated recovery proposal under that parent with `RecoveryRateLimited` and emit the corresponding event with the account ID and parent version. An exact replay of the vetoed proposal keeps the existing `PendingVetoed` result. The authenticated veto survives restore. On restoring an older snapshot that also contains a different pending recovery under that parent, discard the pending recovery before evaluating its timer. A device must advance the effective parent to permit a fresh recovery attempt. Elapsed time cannot reset this limit. **Draft for Ryan:** a veto that names a tenant-signed roster which the policy applies at once is not a veto of a recovery in this paragraph ([an early "no"](#an-early-no-to-old-messages)).

Persist the successor versions promoted by the local delay timer with the authenticated roster view. Section 2 may end after its existing fork-hash list (no recorded promotions), or append a nonzero uint16 count followed by that many strictly increasing uint16 successor versions in the saved chain. Older snapshots with no such evidence cannot grant a retained-leaf exception for commits.

#### Late changes

**Draft for Ryan (this whole section).** A removed device can sign a veto or a rival version after its removal took effect. Devices that are online refuse it. A device or contact that was offline can't tell that it is late, and would hold back the true change. So the server filters late objects.

**What the server does.** Once a version is in effect by the server's clock, after its wait or at once, the server refuses every other change under the old version and every veto of it with **"already took effect"**, and never delivers one. One exception: a person's "no" to the release of old messages after an immediate admin recovery is still accepted.

- **The server's clock.** A wait starts when the server stores the change, or when the version below it takes effect, whichever is later. It ends exactly `RECOVERY_DELAY_SECS` after that. A veto stored one second before that is in time.
- **Recoveries.** If the version in effect is a recovery, a veto of any other recovery under the same old version is late too, because one such veto stops them all.
- **Old messages.** The server releases nothing for a recovery when another version under the same parent hash is in effect. It answers `cancelled`, or `vetoed` if it holds a valid Stop of that recovery that came in time. Otherwise a late Stop that the server refuses would no longer keep the old messages from a thief who has the printed recovery code.
  - **Draft for Ryan. What the recovery builds on.** The server also releases nothing for a recovery if any version that it builds on has lost, and answers `cancelled`. This restricts only an answer that would otherwise be `release` or `not yet`. A valid Stop of the recovery itself still gives `vetoed`, and a recovery whose parent the server doesn't hold is still `unverified`. A version has lost when another version took its place, including a first version that isn't the account's own, or when a valid veto stopped it. Otherwise a thief who has the printed code could build a second recovery on top of a stopped one, and no device would show it.
  - **Draft for Ryan. When the 72 hours start.** A device can show a recovery only once the version that it builds on is in effect there. So the server counts its 72 hours from when it stored the recovery or from when that version took effect by the server's clock, whichever is later. The moment when a particular device first shows it can differ. Until that version is in effect, the server answers `not yet`, even with two admin approvals, because the version can still be stopped. This also delays an honest person who loses a new device while its own first change still waits: each waiting version below adds up to 72 hours, one after another, so 72 hours is not an upper limit. Only one change waits at a time, but the number queued behind it has no limit of its own. A stolen phone that is still listed can make this queue longer on purpose. Such a phone can already cancel recoveries, so it gains no new power. Once the recovery is signed, its place is fixed, and nobody can push it back further. The time in `not yet` means "not before". It can be too early, because with a waiting version below, the server first names the end of that wait and then 72 hours more. No app may show it as a promise. A stopped change that takes effect later (see "Vetoed changes") counts from that moment, and the answer is then no longer `cancelled`.
  - **Draft for Ryan. When the server stays behind for good.** A server that is behind the devices normally catches up. In two rare cases it doesn't, and the person's next recovery stays `cancelled`: it holds a real Stop of a code recovery beside the admin recovery, or the removed phone's Stop of its own removal. Devices that saw the Stop first refuse the change too. So the devices disagree, and the server follows one side. Nothing is released wrongly.
  - **Draft for Ryan. Lists that don't verify.** They don't count when old messages are released (see "Junk never blocks a release" under [R1](#r1-immediate-and-history-tiers-got-42-g2g3)). The server must still refuse every list that doesn't verify under a version it holds, with **"doesn't verify"**. This includes a second first list for the account. It refuses a list whose parent it doesn't hold with **"parent missing"**, stores nothing, and accepts the same bytes once it holds the parent. The sender then sends the missing list first. It has it, because a device holds every version that it builds on. Otherwise one list with an invented parent, signed by a stolen phone that is still listed, could stop a recovery, and a flood of junk could make every recovery and release too slow. This doesn't stop a listed phone from sending many **valid** lists. That needs the limit that comes with a later change. The server must never drop a valid object to save work (next point).
  - **Draft for Ryan. Junk never takes the room of a valid object.** This covers device lists, Stops and admin approvals. The server limits how much it stores, but a plain count isn't enough, because junk could fill it first. So the server checks the signature before it stores an object, and only valid ones count towards a limit. It never drops or replaces a valid object, see "What the server may refuse" below. A list that arrives before the version it builds on can't be checked yet, so it is refused and takes no room. It stores each object under the hash of its bytes, so a forged one can never overwrite the real one or hide it.
  - **Draft for Ryan. What the server saves.** It needs all of this after a restart, because the signed versions alone don't show which of two rivals took effect first:
    - which versions are in effect, when each took effect, and which admin recoveries applied at once;
    - since when the waiting version has waited, and the latest clock time seen;
    - when it first stored each recovery;
    - all stored versions, and every veto that came in time.
- **Retries.** The same signed roster again, or the same veto again if it was stored in time, is accepted and stored once.
- **Vetoed changes.** A waiting change that was vetoed in time doesn't take effect by the server's clock later, even when it would no longer have to wait. Only publishing the same signed bytes again can put it into effect. A veto doesn't stop a change that needs no wait at the moment it is published, for the first time or again, as on a device. A thief can use this too and publish their own vetoed change again, so the person should remove the thief's device soon after a Stop. An honest app never publishes its own stopped change again by itself, only after the person's yes ([first stored, then installed](#first-stored-then-installed)).
- **Invalid objects** never count as late and never move the server's view. Devices refuse them as before.
- **Lists built on a lost change.** Example: a thief with the printed recovery code tries a recovery, the laptop stops it, and the person replaces the code. During the 72 hours of that replacement, the thief publishes a list built on the stopped attempt that already names the new code's public key. The person's next recovery would see a conflict and stop. So the server refuses such a list with **"built on a lost change"**, however many lists lie between. A change has lost when:
  - another version under the same parent hash is in effect, or
  - a veto stops it and another change under that parent is waiting.

  A list that arrived before the veto or the other change is stored, but the server doesn't deliver it while its base has lost. If the other change is stopped too, or the vetoed change takes effect after all, the server accepts and delivers the list again.
- **Draft for Ryan. What an immediate admin recovery overtook.** Once such a recovery is in effect by the server's clock, a rival under the same parent that was stored earlier was never in effect by the server's clock: it was the person's own code recovery, a change that a device had stopped, or a change that reached the server after the recovery while both waited for the version they build on. The server keeps it but no longer delivers it with the device lists. Otherwise the new device couldn't tell which list came first and would stop for good, and so would every later recovery. A device change among them that a device had stopped in time is also no "no" to the old messages. Any other still is. The server records which ones were stopped **at the moment the recovery takes effect**, and keeps that record over a restart. A Stop of an overtaken change that comes later is refused as late. Otherwise a removed phone could open the old messages afterwards. Someone who checks the key log still needs these lists, so the server **must** be able to give out a single list under its hash before the key log goes live. The test server doesn't do this yet. This holds only for an immediate admin recovery. Beside a code recovery, a rival can be the owner's answer to a thief who has the printed code, so the server keeps delivering it.
- **Draft for Ryan. A device's change still waits.** Then an immediate admin recovery can't take effect on a device that holds this change. This covers every valid device change that the server holds under the same parent and that no device has stopped, also one behind a waiting code recovery: the device that made it may not know of the recovery. The server refuses the admin recovery with **"a change is waiting"** and stores nothing, so it doesn't block the next recovery either. The admin's app shows this, and the new device starts nothing before the server has accepted the recovery. If a listed device stops every such change, the server accepts the same signed bytes, unless another change has taken effect or a recovery under the same parent was stopped in the meantime. If nobody does, the change or the code recovery takes effect after its wait, and the admin signs a new recovery on top of it. **This has no upper limit.** If a stolen phone is the person's last listed device, nobody can stop its changes. It can queue change behind change, each with its own 72 hours, and hold up the company's recovery for as long as it likes. Whether the company should win here is an open decision. This rule stands alone: without it, the rule above stays as it is.
- **Draft for Ryan. A recovery was stopped.** Devices then refuse every recovery under the same parent, also an immediate admin recovery (`RecoveryRateLimited`). The server refuses the admin recovery with **"a recovery was stopped"** and stores nothing. These bytes never work. **Open, needed before companies use this:** a recovery on the next version doesn't help yet. The server takes it, but a new phone still finds the stopped code recovery as a rival and stops with `RosterFork`, for every later recovery too.
- **What isn't refused.** A veto alone isn't enough, because the person may have accepted the change on their device (`accept_denied_change`), and the server never hears about that. For old messages, a veto alone is enough: once released, they can't be taken back, while a refused list only has to be sent again. Nothing stops an immediate admin recovery, so a "no" to the old messages doesn't count here.
- **Unknown formats.** The server refuses a list whose `version_tag` it doesn't know, or which it can't decode, with **"unknown format"**. It checks this first and stores nothing. Otherwise a stolen device could post a list with an invented format number, and the server could neither judge it nor keep it from blocking an admin recovery. This rule covers device lists only, not vetoes.
- **Draft for Ryan. What the server may refuse.** The server may refuse a valid device change only for a reason named here: it is late, it is built on a lost change or on one that the server doesn't hold, its format is unknown, it is an immediate admin recovery while a device's change waits or after a recovery was stopped, a removal with the code is waiting, or the limit is used up. It always tells the sender the reason. It refuses a valid veto only if it is late, never because of a limit. It never drops what it has stored. It delivers everything, except a list whose base has lost, for as long as that is so, and a list that an immediate admin recovery overtook. The removal with the code and the limit come with later changes.
- **Storage.** The server saves a list and its record of what is in effect in one step. After a restart it answers as before.

**Updates.** Update the server before the apps. An updated server keeps accepting every older format that is still in use. Otherwise a person whose laptop isn't updated yet couldn't remove a stolen phone. If an updated laptop meets an older server, it asks for the format before it prepares the change. The person gets `UnsupportedVersion` with the laptop's own format number, and neither side keeps a part of the change. The app then shows one of two texts. If the server knows only older formats: "Your server must be updated first. Nothing was changed. Try again after the update." If the server no longer accepts this older format: "Please update this app first. Nothing was changed." The server's answer isn't authenticated, so the app never offers to use an older format.

**What the device does.** The server and each device start the 72 hours at different moments: the server when it stored the change or when the version below took effect, whichever is later, and a device when it could first show the change. A laptop that comes online after 80 hours can therefore show "72 hours left" although its Stop is refused. The app must then show "already took effect", once for each change. The device keeps its veto and keeps refusing the change. It must not drop the veto or install the change because the server says so: a dishonest server could otherwise cancel a Stop.

**What the person does.** `accept_denied_change` installs a change that the device refuses because of a veto. The app calls it only after the person has said that the change is right, and for a contact only after the person has asked them another way. Nothing calls it automatically.

Before that, the app says "the server reports that this already took effect", never that it did. It shows which devices the change adds and which it removes, and then asks whether that is right. The device can't check the server's report, and a dishonest server could use it to talk the person out of a Stop.

- **Draft for Ryan (S0b T5).** A change whose Stop is in the key log is accepted later only if the log shows it as installed **after** that Stop. This can happen only with a removal that no longer has to wait, also one that adds a device. For every other change the log refuses it, so the person signs a new one ([08](08-key-transparency.md#allowed-steps)). Once devices read the log, it also decides whether a removal still has to wait, not the device's own clock. Until then the core can't check this: the device's own clock decides, and a removal needs no key log.
- It takes only a change whose veto the device holds under its current version. Anything else gives `NoPendingProposal` and changes nothing.
- It verifies the change again and installs it like one whose wait has ended. The MLS Remove may arrive later, and newly listed devices start their 24-hour cool-off at that moment. Another waiting change is dropped and reported as cancelled. Vetoes of the old version are cleared, and the same veto again gives `RosterFork` and changes nothing.
- It is local. Nothing is signed or sent.
- **The key log comes first (own account).** A change that lists a new device or key, or changes the recovery signers, the tenant policy or a seal key, needs a key log check that is fresh enough for `WidenRoster` and newer than the Stop ([spec/08](08-key-transparency.md)). A new device that never checked the log can't accept such a change either. Otherwise the call gives `KtStale` and changes nothing. The app says that it must check the key log first, and the person can accept again after that. A change that only removes devices never needs the key log.
- **The change stays stopped only while it would have to wait on this device.** If it arrives again and no longer has to wait here, it is installed with `AppliedDespiteVeto`, without a key log check, also when it adds a device. That is the older rule for every stopped change ([Key refresh and expiry](#key-refresh-and-expiry)). For example, the phone removes the tablet and adds a new device, the laptop stops it, and the phone's own 24-hour cool-off ends.
- **The price.** A device that can't reach the key log can't accept a change that replaces a stolen device with a new one, and keeps trusting the stolen one until then. So the app should first help the person to reach the key log. Removing the stolen device with a separate change is safe only if the stopped change hasn't taken effect anywhere, and this device can't know that. If it has taken effect on the other devices, they refuse the separate removal with `RosterFork`. This device can then no longer accept the stopped change, and the person must pair it again as a new one. If the person chooses the separate removal anyway, for example because the key log stays out of reach, the app must say this first.
- **A contact's change.** The key log doesn't cover it yet, so asking the contact another way is the only check. The app accepts it with `accept_denied_contact_change` on its account ([spec/08](08-key-transparency.md)).

**Afterwards, the device can still stop a rival (`deny_rival`).** Example: the laptop removes the stolen phone, the phone sends a Stop, and the person accepts the removal on the laptop. The phone then sends another change that waits. From then on, the server refuses and hides every list that the laptop builds on the removal. So the app compares each delivered list with the installed one of the same version. If they differ, it shows the phone's change and offers "Stop". The error alone isn't enough: it's `RosterFork` only for the newest version, and `RosterRollback` for older ones. After that Stop, the server accepts and delivers the laptop's lists again.

- It takes only a validly signed rival of a version that the device has installed. Anything else gives `NoPendingProposal`. A rival that never has to wait gives `PendingVetoInvalid`.
- The veto is signed under the old version, so the device must have been listed there. The device saves nothing. If the message got lost, the app offers the Stop again at the next sync, and the same bytes are sent.
- If the installed version and the rival are both recoveries, it gives `NoPendingProposal`, because a veto of one recovery would stop the installed one too.
- The stolen phone can use this call against the person's change too. That's no new power, because any device listed in the old version could always sign such a veto. So the app shows the resulting `ForkDetected` as "investigate", not as "compromised".

**Limits.**

- **This does nothing against a server that helps the thief.** Such a server can still store and deliver late objects, and it can claim "already took effect" when that isn't true.
- **The same holds for lists built on a lost change, for unknown formats and for lists that don't verify.** A dishonest server can deliver all of them. A device still accepts no list that isn't signed under its current version, and none in an unknown format. The thief gets no access this way, but such a server can keep blocking a recovery.
- **If nobody stops the rival within 72 hours, the server's view wins.** It then refuses the person's later lists for good. If the phone's change doesn't have to wait, for example because it only adds a device, this happens at once, and no Stop helps. Contacts that received the phone's Stop don't follow the laptop in this case either. The person then has to build on the server's version, with one of these:
  - A recovery with the code. It waits 72 hours and works only if the phone stays quiet (next point). It must also remove every device that the phone added.
  - A change that doesn't have to wait. This is either an immediate admin recovery, if no Stop of a waiting recovery is kept under this version (next point), or a removal by another device that follows the server's list, has been listed for 24 hours and keeps at least one more such device. It must remove the phone and every device that the phone added. A removal that has to wait doesn't help, because the phone can stop it.
- **Open: a thief with a listed device can block a recovery for good.** This also happens with an honest server. If a person's only device is stolen unlocked, the code alone doesn't bring a personal account back. The phone has three ways:
  - **One Stop is enough.** After it, no recovery with the code counts under this version any more (`RecoveryRateLimited`), however long the person waits. **This also blocks an immediate admin recovery:** while such a Stop is kept, a device refuses every recovery under this version. Only a new version lifts this, and neither the code nor the admin can create one. The open proposal #45 would let an admin and the code together through, despite the Stop. It isn't merged.
  - **One added device** takes effect at once and drops a waiting recovery (`RecoveryCancelled`). No Stop helps against it, and the phone can repeat it.
  - **A new code.** The phone can replace the printed code by itself after 72 hours. The old code is then worthless (`RosterUnauthorisedSigner`).

  The only way out is then a new account. This was already so before the rules in this section. **It must be closed before launch.** The open proposal #45 adds a removal with a listed device and the code. It helps only a person who still has the code and a device on the server's list. This includes the laptop in the example above, as long as the phone hasn't removed it there: with the code and the person's confirmation, the laptop changes over to the server's list and removes the phone. #45 isn't merged, so today the laptop can't do this.
- **A recovery must not build on a stopped attempt.** The server still delivers a stopped attempt, because it can't know whether the person accepted it. An app that starts a recovery from the newest list it gets would build on the thief's attempt and fail. It must ignore stopped attempts when it picks the version to build on. The test client doesn't do this yet. It needs its own change.
- **An installed version is never replaced.** If a device already installed a late rival, the call doesn't help. The person pairs their own device again as a new one.

#### First stored, then installed

**Draft for Ryan (this whole section).** A device installs its own change to the device list only after the server has stored it. Otherwise it can believe something that nobody else knows. Example: the laptop removes a stolen phone, the connection drops, and the laptop thinks that the phone is gone while every other device still trusts it.

1. **Sign.** The functions that sign a change to the own list change nothing on the device. This holds for a removal, a new key, an expiry, joining or updating a tenant, publishing missing removal seals, and adding a device.
2. **Save.** The app saves the signed bytes before it sends them. If it signed again after a crash, the new bytes could differ, and the server would refuse them because of the device's own first change.
3. **Send, then fetch the Stops.** An answer counts as stored, and so does the own change in the server's list. But the app **always** fetches the Stops before it goes on to step 4, also after an answer and also when it finds its change in the list. A stopped change stays in that list, so finding it there doesn't show that nobody stopped it. If it was stopped (`was_stopped`), the app drops it. If it is neither stopped nor stored, the app sends the same bytes again. The server stores them once. If it answers "parent missing", the app first sends the missing list, which the device holds, and then the same bytes again.
4. **Install.** `install_stored` installs the change. Calling it again with the same change is harmless, until the app uses a new own key. A change that has to wait starts its 72 hours on this device now. To add a device, `approve_device` installs the list together with the MLS Add, and only for the device that the offer admits.

**One own change at a time.** The app signs the next change only after the last one is installed or dropped. Otherwise the server can store two rival changes from the same laptop, and the devices report a conflict although nobody attacked. The core can't check this, because it doesn't save what it signed.

**A Stop always wins over sending again.** Example: Anna's laptop is new and removes the phone, so the removal has to wait. The server stores it, but the answer is lost. The tablet stops the removal. A day later it would no longer have to wait, and sending it again would put it into effect at the server ("Vetoed changes" under [late changes](#late-changes)). So the app drops a stopped change and doesn't send it again by itself. While the device holds the Stop, `install_stored` and signing the same change again give `PendingVetoed`. If the person says that the change is right after all, the app sends the stopped change again and calls `accept_denied_change`.

**When to drop the saved bytes.** Only when the app sees another version in effect in the server's list, or a Stop of its change. For a pairing, this includes the offer and the key package. "Refused" alone isn't enough, because a server can store the change and still say "refused". After dropping, the device still has its old list and can follow the version in effect. The person decides whether to sign again.

**A lost pairing.** If the list is stored and the app has lost the offer, the list names a device that isn't in the group, and the server refuses every other change under the old version. The way out:

1. `roster().apply` installs the stored list without the group.
2. `propose_revoke` removes the new device again. The app publishes that and calls `install_stored`. If the laptop is the only device, this waits 72 hours.
3. The other devices apply both lists in the same order, also without a message in the group.

**What the app shows.** Until the change is stored, the app doesn't say "removed". It says: "Not removed yet. Your stolen phone still has access. We'll keep trying." If a Stop or another version came first, it says so and asks whether to try again.

**Restart.** Between storing and installing, the device still shows its old list. The app continues with step 3 and the saved bytes. They belong to the app and aren't part of the state snapshot. For a new device the app also keeps the offer, which is secret, and the sealed key package.

**Not affected.** A veto works at once on the device that signs it, because a silent server could otherwise switch off a Stop. `accept_denied_change` is a local decision and also works at once.

**Price.** If the server never answers, the laptop keeps a stolen phone on its own list too. Contacts and other devices wouldn't learn of the removal in that case either.

#### An early "no" to old messages

**Draft for Ryan (this whole section).** An immediate admin recovery never waits, so nobody can stop it with a veto. A veto that names it can only be a person's "no" to the release of old messages. Any device of the old version can send one, also a phone that the recovery removes. A device that was offline may receive this "no" before the recovery. It must not refuse the recovery for that, or it would keep trusting the removed devices.

- **Which vetoes.** This covers a veto whose proposal the policy in the effective parent applies at once: signed by the tenant, `account_access = immediate`, with recovery signers, policy and seal keys unchanged.
- **Before the recovery arrives.** The device keeps the "no" under its effective parent, also across a restart. It stops no recovery and cancels no pending one, whichever arrives first. Account ReInit stays refused while the "no" is held.
- **When the recovery arrives.** It installs at once, and the device records the "no" for it. The old messages stay closed with `PendingVetoed`, as if the "no" had arrived afterwards. On the device, a "no" that names a different roster has no effect on this one. The server's release rule ([R1](#r1-immediate-and-history-tiers-got-42-g2g3)) is unchanged: there, a veto of any recovery under the same parent stops the release.
- **After the recovery.** A "no" that arrives later is recorded in the same way and raises no alarm. A device that rebuilt its view from the roster list has no record of the install, so it records nothing, and its old messages stay closed anyway. A late Stop of a recovery that had to wait still raises `ForkDetected`.
- **If the recovery never arrives.** A device that holds the "no" but never gets the admin recovery keeps trusting the devices of the old version. A waiting recovery with the printed code takes effect there after 72 hours. An honest server delivers both. While the server holds the "no" and the admin recovery isn't in effect, it also refuses the old messages to a code recovery under the same parent, although devices accept that recovery.
- **Every other Stop works as before.** A veto of a recovery that has to wait still stops every recovery under the same parent, including an immediate one.

The wire format and the saved state don't change.

### Ordinary device addition (Q2.12)

The approving device transfers an offer in person and keeps its own copy. The QR or long-code channel must protect the offer from the server. Both devices use the same high-entropy pairing mechanism as [03](03-admin-assisted-recovery.md) Q3.1, with a direction byte for the two messages. A short comparison code cannot authenticate this exchange.

1. **Offer.** The approving device independently draws a 32-byte request ID and a 32-byte secret from the provider RNG. The fixed TLS encoding is `opaque account_id[32]`, `opaque request_id[32]`, `opaque secret[32]`, in that order. Never upload or log these offer bytes. Use a fresh offer for each pairing.
2. **Shared key.** Both devices compute `K_pair = HKDF-Expand(secret, info, Nk)` through the suite provider. The label is `gotthard/v1/pairing-code`. The TLS encodings are

   ```
   info = struct {
       opaque label<V>;
       uint16 version = PROTOCOL_VERSION;
       opaque account_id[32];
       opaque request_id[32];
   };
   aad = struct {
       uint16 version = PROTOCOL_VERSION;
       opaque account_id[32];
       opaque request_id[32];
       uint8 direction;
   };
   ```

   For each seal, draw a fresh `Nn`-byte nonce from the provider RNG. Send the raw nonce followed by the suite AEAD ciphertext and tag, using `K_pair` and the direction-specific `aad`.
3. **New device to approver (direction 1).** The new device seals its TLS-encoded MLS KeyPackage and publishes the sealed bytes through the server. The approver opens them with its local offer, decodes exactly one package, validates it and checks the account identity. A failed open returns `PairingCodeMismatch` without changing the roster or MLS group.
4. **Approver to new device (direction 2).** The approver signs the next roster adding the package's device ID and signature key with the current addition time. **Draft for Ryan:** once the server has stored that roster ([first stored, then installed](#first-stored-then-installed)), it stages the corresponding MLS Add. It seals this TLS confirmation

   ```
   struct {
       opaque roster_tip_hash[32];
       opaque group_id[32];
       opaque welcome_hash[32];
   } PairingConfirmation;
   ```

   The tip hash covers the complete signed successor. The group ID is the independent random MLS group ID. The Welcome hash is SHA-256 over the TLS encoding of `opaque label<V>` (the same pairing label), `uint16 version` and `opaque welcome<V>` (the exact serialized MLS Welcome message). Finish sealing before merging. The server delivers the Welcome, sealed confirmation and signed roster chain, and relays the private commit to existing members.
5. **Verified join.** The new device opens the confirmation using its scanned offer. It verifies the Welcome hash, the account and the full chain with `from_history`, and requires the resulting tip hash to equal the confirmed tip. It checks the staged Welcome's group ID against the confirmed group ID and checks exact membership by account, device ID and signature key before entering the group. A failed confirmation or binding mismatch gives `AdmissionDenied(PairingConfirmation)`.

The confirmation authenticates the approving device's choice of history and Welcome to the holder of the in-person offer. A server cannot substitute its own self-signed genesis and matching group. The approver remains responsible for observing settlement delays. `from_history` verifies genesis, ordering, account, links, roles, membership and signatures, then starts a fresh local cool-off for all current devices. Only use this settled-history path with a confirmed tip. Account restoration requires persisted local state. Key transparency in the next plan adds an independent check.

#### Printable and QR offer (GP1)

The text and QR payload are identical. Treat both as bearer secrets. Transfer them in person and never log them or send them to the server. A successful approval consumes the request. A failed pairing-code check permits a retry with the same offer.

```
body = 0x01 ‖ account_id[32] ‖ request_id[32] ‖ secret[32]
raw  = body ‖ SHA-256(body)[0..2]
```

The first byte is the GP1 format version. The checksum is the first two digest bytes in order, computed through the provider over the 97-byte body. It detects typing errors and does not authenticate the sender.

Encode the 99 bytes most-significant bit first in uppercase Crockford base32 without `=` padding. The last symbol has three zero low bits. Prefix the result with `GP1-` and separate groups with hyphens. The 159 symbols form 39 groups of four and a final group of three. The app can encode the resulting 202 characters directly in QR alphanumeric mode.

Ignore case, whitespace and hyphens on input. Read `I` and `L` as `1` and `O` as `0`. Reject any other prefix, invalid symbol, incorrect symbol count or nonzero padding bits with `Codec`. Verify the checksum (`PairingCodeMismatch` on failure), then reject any format version other than 1 with `UnsupportedVersion`. The decoded offer bytes are the same 96 bytes used in step 1.

### Recovery code

The printed recovery code is the offline recovery key. It never stays on a device after setup.

This construction is provider-only (Q2.3).

1. **Generate.** At setup, the first device calls the provider's `signature_key_gen(ED25519)`, which returns `(sk, pk)` with a 32-byte secret key `sk`.
2. **Format and checksum.** The raw payload is 35 bytes: format version `0x01` (1 byte), the 32-byte key `sk`, and a 2-byte typing-error checksum `c = SHA-256("gotthard/v1/recovery-code" ‖ version ‖ sk)[0..2]`, computed through `OpenMlsCrypto::hash`. The 35 bytes (280 bits) are encoded as 56 Crockford base32 characters (`0-9A-HJKMNP-TV-Z`, no padding) and printed as `GR1-` followed by 14 groups of 4 separated by `-`. Parsing ignores case, ASCII whitespace and hyphens, maps `O` to `0` and `I`/`L` to `1`, verifies `c` first (rejecting typing errors as a checksum error before any use), and then requires version `0x01`.
3. **Binding and Q2.1(A) seal keypair.** `pk` is listed as the `user_recovery` signer in roster version 0. Per G0 decision 1 (Q2.1(A)), the recovery code also derives an HPKE seal keypair bound to `account_id`:
   - `info = TLS(label "gotthard/v1/recovery-bind" as opaque<V>, uint16 version = PROTOCOL_VERSION, account_id)` (encoding per [00-overview.md](00-overview.md) §5);
   - `okm = HKDF-Expand(sk, info, 32)` via `OpenMlsCrypto::hkdf_expand`;
   - `(seal_sk, seal_pk) = derive_hpke_keypair(suite HPKE config, okm)` via `OpenMlsCrypto::derive_hpke_keypair`.
   `seal_pk` is listed in the roster so devices can seal the account group's latest GroupInfo and `H_acct` to it, in the two R1 tiers below. The common structures are:

   ```
   enum { immediate(1), history(2), (255) } SealKind;   /* uint8; any other value gives Codec */

   struct {
       opaque label<V> = "gotthard/v1/recovery-bind";
       uint16 version = PROTOCOL_VERSION;
       SealKind kind;
       opaque account_id[32];
       opaque account_group[32];
       uint64 account_epoch;
   } RecoverySealInfo;

   struct {
       uint16 version = PROTOCOL_VERSION;
       SealKind kind;
       opaque account_id[32];
       opaque account_group[32];
       uint64 account_epoch;
   } RecoverySealAad;

   struct {
       uint16 version_tag;
       SealKind kind;
       opaque account[32];
       opaque account_group[32];
       uint64 account_epoch;
       opaque kem_output<V>;     /* immediate: HPKE encapsulation; history: empty */
       opaque ciphertext<V>;     /* immediate: HPKE ciphertext; history: see R1 */
   } RecoverySeal;
   ```

   Every open first checks `version_tag` (`UnsupportedVersion` on mismatch), then `kind`, `account`, and for the history tier the binding to the opened immediate tier (R1), rejecting any mismatch with `RecoveryKeyMismatch` before any decryption. There is no single seal that carries both the GroupInfo and `H_acct`: the code alone never yields a history key.
4. The first device lists `pk` (and `seal_pk`) in roster version 0, shows the `GR1-` code once (to print or store in a password manager), and deletes `sk`.
5. **Using it.** On a new device the user enters the code. The device:
   1. parses the `GR1-` string, checks `c`, and requires version `0x01`;
   2. fetches the account's latest effective roster (via akd from the next plan);
   3. binds the code by signing `"gotthard/v1/recovery-bind"` with the provider's `sign(ED25519, data, sk)` and verifying the signature with `verify_signature(ED25519, ...)` against the roster's `user_recovery` public key; only after verification succeeds does it construct the `SignatureKeyPair`;
   4. signs roster `n+1`, which lists the new device and typically drops the lost ones, and derives `(seal_sk, seal_pk)` via `seal_keypair` to open the account archive.

#### R1: immediate and history tiers (GOT-42, G2/G3)

Version 2 only ([version 2](00-overview.md#version-2)). Devices write two seals per account epoch, and add `uint8 kind` (`immediate(1)`, `history(2)`) to `RecoverySeal`, `RecoverySealInfo` and `RecoverySealAad`.

- **Immediate tier.** `kind = immediate`. Devices `hpke_seal` `tls(RecoveryImmediatePayload)` to `recovery_seal_key` with `info = tls(RecoverySealInfo)` and `aad = tls(RecoverySealAad)`, both with `kind = immediate`:
  ```
  struct {
      opaque account_group[32];
      uint64 account_epoch;
      opaque group_info<V>;                /* the account group's GroupInfo */
      opaque space_group_infos<V><V>;      /* optional single-person-space GroupInfos, at most 64 */
  } RecoveryImmediatePayload;
  ```
  It carries **no history key**. Opening decodes exactly and requires the payload's `(account_group, account_epoch)` to equal the outer seal's and the GroupInfo's `group_id` and epoch to match them (F1). More than 64 `space_group_infos`, or any entry over the wire limit, gives `Codec` when sealing and `RecoveryKeyMismatch` when opening. The opener does not binding-check `space_group_infos`: a caller checks each entry against the space id and epoch it expects before using it.
- **History tier:**
  ```
  inner = hpke_seal(recovery_seal_key, info(kind = history), aad, tls(RecoveryHistoryPayload))

  struct { opaque device[16]; opaque root[32]; uint64 count; } IndexCommitment;
  struct {
      opaque history_key[32];              /* H_acct */
      uint64 account_epoch;
      IndexCommitment index_roots<V>;      /* Q2.16 ruling, round 2: one per device in the roster at account_epoch */
  } RecoveryHistoryPayload;
  struct { opaque kem_output<V>; opaque ciphertext<V>; } SealedInner;   /* inner, TLS-encoded */

  K_esc = HKDF-Expand(escrow_share,
                      tls(opaque label<V> = "gotthard/v1/recovery-bind", uint16 version,
                          opaque account_id[32], opaque account_group[32], uint64 account_epoch,
                          opaque purpose<V> = "escrow"),
                      Nk)
  nonce = 12 fresh bytes from the provider RNG
  RecoverySeal.kem_output = empty
  RecoverySeal.ciphertext = nonce ‖ AEAD-Seal(K_esc, nonce, aad = tls(RecoverySealAad(kind = history)), tls(SealedInner))
  ```
  `escrow_share` is 32 fresh bytes from the provider RNG for each seal, so `K_esc` is used once and a random nonce is safe. The sealing device uploads the share to the server, bound to `(account_id, account_epoch)`. `info` and `aad` of the inner HPKE seal are `tls(RecoverySealInfo)` and `tls(RecoverySealAad)` with `kind = history`.
- **`index_roots` rules.** At most `MAX_DEVICES_PER_ACCOUNT` (32) entries, strictly ascending by `device` (so unique). A violation gives `Codec`, both when sealing and after opening.
- **Opening the history tier.** The device passes the immediate tier it actually opened for this recovery. The history seal's `(account_group, account_epoch)` must equal that immediate tier's, else `RecoveryKeyMismatch` before any decryption, so a server cannot roll recovery back to an older history seal and its share (F1, Q2.16). Then: a non-empty outer `kem_output` or a `ciphertext` shorter than nonce plus tag gives `RecoveryKeyMismatch`; the AEAD is opened under `K_esc` before HPKE; an AEAD, `SealedInner` or HPKE failure gives `RecoveryKeyMismatch`; a payload that does not decode exactly gives `Codec`; a payload `account_epoch` different from the seal's gives `RecoveryKeyMismatch`; then the `index_roots` rules apply.
- **Release request.** The recovering device asks for the share as `(account_id, account_epoch, roster_hash)`. `account_epoch` is that of the immediate tier it opened, so it asks for exactly the share the I1 binding above will accept. `roster_hash` names its recovery-signed roster. It keeps the request in snapshot section 7 ([07](07-state-store.md#escrow-got-42)).
- **Release (service policy).** The server releases a share only when a recovery-signed `n+1` for the account has been pending for at least `RECOVERY_DELAY_SECS` by the server's clock, with no device-signed cancel and no verified device veto of **any** recovery under that parent, including a sibling proposal, exactly the F2 client rule. It checks every signature against the public roster chain. Business tenants have an extra path ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)).
  - The core gives this as a pure function, `escrow_release_allowed(account, chain, vetoes, roster_hash, pending_since, now)`, for the server to use. A roster of another account is `unverified`. `chain` is every roster the server holds for the account, forks and siblings included. `pending_since` is the server's first observation of `roster_hash`.
  - **Draft for Ryan. This function is not enough on its own.** It doesn't know which version is in effect. Before releasing the user's or the tenant's share, the server must check itself that no version below the recovery has lost, that the version it builds on is in effect, and that no rival took the recovery's place. It must pass the later start of the 72 hours as `pending_since`. See "Old messages" in [Late changes](#late-changes), also for what the server has to save. A server that only calls this function can give a thief with the printed code the old messages. Which objects it must keep and which it must refuse is under "Lists that don't verify" and "Junk never takes the room of a valid object" there.
  - **Junk never blocks a release (Draft for Ryan).** The server hands over every roster, veto and admin approval it holds and selects nothing. The core looks only at the recovery's path to genesis and at objects directly under its parent. Of those, only valid ones count, in any order. Invalid ones and copies change nothing. There is no limit on their number, because anyone who can post could fill it and block every recovery. The path itself keeps its limit of `MAX_HISTORY_WALK` edges. The work grows with the number of objects, so the server limits who can post and how much it stores. It must never drop a valid device change or veto to do so.
  - **The server never replaces a veto (Draft for Ryan).** A forged veto can name the same proposal and device as the real one. The server keeps both, or checks the signature before it stores one.
  - It returns `release`, `not_yet(release_at)`, `vetoed`, `cancelled` or `unverified`.
  - It is `unverified` when the named roster is missing, is not recovery-signed, or does not chain through verified links to a valid genesis.
  - A cancel is a device-signed roster at the same version under the same parent that verifies against the parent. A veto counts only if it verifies against the parent. Unverifiable cancels and vetoes are ignored, not treated as blocking. **Draft for Ryan. One exception:** a device change is no cancel if a device stopped it in time and an immediate admin recovery then took effect ([late changes](#late-changes)). The server can't know whether the person accepted the stopped change on their own device afterwards. The server leaves these out when it asks the core about the company's share, and nothing else. A real "no" to the old messages is a veto of the recovery, and still blocks.
  - Time arithmetic is checked, and `now < pending_since + RECOVERY_DELAY_SECS` is `not_yet`.
  - The server releases only the share for the `account_epoch` the request names, and binds each recovery roster to the first epoch it releases for it. A request under the same roster for any other epoch is refused.
  - The server stores a share for `(account_id, account_epoch)` once and refuses to overwrite it, so a stolen device cannot replace the share and block a later recovery.
  - A released share cannot be recalled. A veto or cancel that arrives after release has no effect at the server; only the client gate below still applies.
- **Client gate.** A device uses a released share only once its own view shows the recovery roster as effective, on both clocks. An early release by a server therefore helps only a thief colluding with that server. In order:
  - a request whose `account_epoch` differs from the opened immediate tier gives `RecoveryKeyMismatch`;
  - while the named roster is still pending in the device's view: `RecoveryNotYetEffective`;
  - if the view never held it as a recovery-signed roster of this account: `RecoveryKeyMismatch`;
  - then the history tier is opened as above. `EscrowReleased` is emitted only after it opens.
  - A restored device runs the gate again before using a stored share.
- **Tenant seal.** The same two tiers apply under `tenant_seal_key`.

#### Limits of the recovery delay and code rotation

- **What the 72-hour delay covers under R1.** The code alone opens the immediate tier: the GroupInfo, which gives forward epochs once the roster is effective. Archived history needs the escrow share. A thief who is not the operator waits 72 hours, announced and vetoable. **A thief colluding with the operator reads at once.** With no device left to veto, the thief reads everything after 72 hours. Forgery at archived epochs is closed by author signatures ([01](01-history-keys.md#authorship-signatures-q17-resolved)). Treat the printed code as sensitive as a master password.
- **Rotating the code revokes older seals only with an honest server.** Rotation replaces the `user_recovery` signing key and `recovery_seal_key` for future seals, and asks the server to delete escrow shares of older history tiers. An honest server makes old seals useless; a server or attacker that kept the shares, plus the old code, still opens history covered by them. The client must say so when the user rotates because of exposure.

### Account-group migration

At both proposal and receipt, check the device’s own authenticated account view. Refuse account ReInit during a pending user or tenant recovery, while a recovery veto is retained under the effective parent, or during post-recovery cool-off. Check before merging the commit. Apply the native staged ReInit and epoch-1 resumption rules in [01](01-history-keys.md#agreed-migration). An authenticated effective account device commits the migration. Its account-group bridge carries the old account history key under the successor's epoch-1 history key using the same signed edge and key commitment.

As part of processing the successor Welcome, before other work, issue fresh immediate and history seals, including configured tenant seals, for the same successor account group and epoch. Upload the corresponding fresh escrow shares. **Draft for Ryan:** only the device that created the successor group uploads them, because the server keeps the first share of each epoch. If they stay missing, another device makes new ones as in [03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4) ("Missing copies"). Publish a complete, consistently bound generation before requesting retirement of the old shares. An interrupted operation resumes for the same transition without mixing generations. A pre-migration immediate seal still targets the suspended predecessor. On a device already holding that suspended predecessor group, external join fails with `ExternalJoinNotAllowed`. **Residual:** a fresh replacement device holding only the old seal and its GroupInfo cannot tell that a migration occurred and may external-join the dead, suspended predecessor; honest peers will never process that commit, so this affects recovery availability only (not confidentiality) and is closed by the post-migration re-seal plus authenticated freshness in S0b/GOT-50. Its old history tier can still reveal old archive material to someone who already has the code and a released share. If all devices are lost between ReInit and the first complete re-seal, the old seals cannot recover the account into its successor.

The immediate tier alone cannot open the account-group bridge. After a recovery, gate bridge publication, opening and access to the requisite historical keys as history wraps under Q2.14. Require the user's bound history release through R1, including local maturity, or the separately authorized tenant history release. Joining the current MLS epoch or obtaining a space archive entry cannot bypass those gates. After release, walk backward from the successor account history to the old account archive.

### Account archive entries

Each device of the person seals, into the account group's storage:

- for each space the person is in: the space's latest `H(e)` and the space's GroupInfo with its ratchet tree (needed for an external commit, and never stored in plaintext, D-021);
- for each `Deny` break ([01](01-history-keys.md)): the space's `H(e)` from just before the break;
- after a ReInit ([01](01-history-keys.md) Q1.6): the old group's last content-bearing `H_old(e_r)`. The archive entry format stays the same. A key obtained from an archive still requires [retired-space coverage](01-history-keys.md#coverage-after-retirement) for each old-space object opened with it. Apply Q2.16 to a retired held object using the fixed held root and the author account’s post-release seal.

```
K_arch = HKDF-Expand(H_acct(a), "gotthard/v1/account-archive" ‖ account_id ‖ a ‖ space_id ‖ space_epoch, Nk)
entry  = AEAD(K_arch, ArchivePayload)
```

where `a` is the account group's current epoch (`account_epoch`), the associated data is `struct { uint16 version; opaque account_id[32]; uint64 account_epoch; opaque space_id[32]; uint64 space_epoch; }`, the stored object is `struct { uint16 version_tag; opaque space[32]; uint64 space_epoch; uint64 account_epoch; opaque nonce[12]; opaque ct<V>; }`, and `ArchivePayload` is `struct { opaque space_id[32]; uint64 epoch; opaque history_key[32]; opaque group_info<V>; }`. Callers pass the expected `(account_id, account_epoch, space_id, space_epoch)` when opening an entry and reject any mismatch. How often entries are written is Q2.6.

Archive entries carry an `AuthorSig` (`kind = archive_entry`) by a device of the **same** account. A reader rejects entries that are not signed, or that are signed by another account. This closes forgery by `H_acct` holders: a code holder or a removed own device.

**Draft for Ryan (archive order).** Whoever is in the account group can open every entry saved under its current key. A removed device must therefore leave the account group before anything new is archived. Example: Anna's phone is stolen. Her laptop removes it from her device list and from a group with Bob. If the laptop saves that group's new key while the phone is still in the account group, the phone reads Bob's next messages.

- **Rule.** A device seals no space entry while the account group still contains another device that may no longer read. Two kinds of device count:
  - Its device ID and signing key are not on the effective list. This covers a removal, an expiry once its delay has ended, a recovery, a removal by the company and a replaced signing key. While a pending change can still be vetoed, the device may read.
  - This device saw another own device take it out of a space, and it isn't back in that space. The removal from a space can arrive before the new list, or the server can hold the list back. The app passes these devices to `hold_archive_for`. A new device that was never in the space doesn't count, because it needs the archive to get in.
- **What happens instead.** `seal_archive` returns `ArchiveOnHold`. The app keeps the history key and the GroupInfo of that epoch in its own protected storage, together with the devices taken out of spaces. It saves this before it goes on. None of it is part of the state snapshot, so after a restore `seal_archive` returns `ArchiveHoldNotSet` until the app has called `hold_archive_for` once, also with an empty set. The core can't tell whether that set is complete: an app that passes an empty set although it knew of a device opens the gap again.
- **Saving later.** On every sync, ask `archive_waits_for`. Once it is empty, seal everything that was kept under the new account key, oldest first, and delete each kept entry only after the server has stored it. Every device of the person does this for itself, so one remaining device is enough.
- **If the device never leaves.** `archive_waits_for` names the device. The app shows it and says that new keys are not being saved for a recovery. Two can cause this, but neither can make a device save the key too early:
  - A server that withholds the Remove. Sync goes on without an error.
  - The removed device itself. Before its removal takes effect on the server, or with a dishonest server, it posts a change of its own in the account group, such as a key renewal, before the Remove arrives. The other devices follow it, because it fits the list from before the removal (see [A change from before a removal](#account-group)), and the device is still in the group. They then take it out with a new commit, and only after that is the kept key saved. **Draft for Ryan.** With a dishonest server, the device can do this again before each attempt, and so push back its removal. With an honest server it can post only while it is still on the list in effect by the server's clock.
- **Price.** If the person loses every device during this time, the recovery is missing the keys from it. A space that only this person was in and that was made during this time is lost completely: nobody else has its key. In a space with others, a member can let the new device in again, but messages from the waiting time can stay closed.
- **Limits.** The authored-index entries go on. They contain object hashes, no keys. A thief whose device is still listed can take another own device out of a space and so stop the saving until that is put right. Everything else that an app seals for the person's own devices, such as drafts or settings, is readable for the removed device until it has left the account group. Ask `archive_waits_for` before sealing anything there that this device must not see.

In a live account group, an entry from a removed signing key needs proof of its exact object hash in that key’s removal seal. An entry the removing device never saw is absent from the list and is lost to readers.

**Draft for Ryan (GOT-41 C3 T7b).** After a recovery drop, readers of items and archive entries use the escrow-backed seal in the first later device-signed version that adds the missing root for that device ID and signing key (Q2.16). A seal for a replacement key never covers the earlier key. After history release, publish on the current verified tip if it descends from the recovery version. Omit each dropped device ID that has received a seal in the meantime; a dropped ID can't return. Publish the remaining lists together. If every dropped device is omitted, return `BackfillAllOmitted { omitted }` without signing an empty update. Both this error and a successful proposal report every omitted device ID with the reason (already sealed). The app must show each omitted device and its reason. If the recovery dropped no devices, return `RemovalSealNotEscrowed` without signing. During publication, `RecoveryNotYetEffective` can mean another roster change is pending. Retry after it settles. Use only the released pre-loss index for the roots. The 72-hour delay and veto still apply.

**Draft for Ryan (GOT-42).** Keep the released index until the proposal is effective. Save the lists before publishing. A veto or a competing change can require a retry on a new tip. Once the backfill is effective, or after `BackfillAllOmitted`, publish nothing more for this release. Show any omission reasons. If one device's index is missing, seal the others and omit that device as not yet available. This is not final: keep the release, show on every sync that the proof is missing, and publish that device's list in a later change once its index is complete. That second change has its own delay. If no device with a pre-loss index is complete, publish nothing. The search described below starts after the first publication, even while an index is missing.

**Draft for Ryan (devices removed by an earlier recovery).** The same publication also covers a device that an earlier recovery removed, if the opened copy commits to at least one object of it and no list for it has been published since. Example: the company recovers Anna's account, and her printed code then opens a copy from before that. The copy vouches for her lost phone, although the company's recovery removed it. The first list for a device is final. So sign no list, not even an empty one, for a device that the opened copy doesn't name or names with `count = 0`. That also holds for a device that this recovery itself removed: 0 can mean that the device which made the copy hadn't seen this device's list yet. Omit it with the reason "not in this copy" (`NotInCopy`). Another copy can still cover it.
- **Several old copies.** Use the newest old copy that opens. An older one may list fewer messages, and because the first list is final, the later messages would stay closed for good.
- **What this doesn't do yet.** It helps only if the old copy and its share still exist. No rule makes the server keep them.
- **What authenticates an old copy.** The device enters the account with the newest copy. Nothing checks who signed an older one. A thief who holds the removed phone and works with the server could make a copy that passes off new messages from that phone as old ones. The 72-hour wait and the veto are the only protection, and the veto hardly helps, because nothing looks wrong to the person. Checking the signature alone doesn't close this: the phone was listed at that time and can sign a copy that looks old. It takes something recorded before the phone was removed, such as the copy's hash in a log that the server can't rewrite. **This must be decided before old copies are kept or offered to companies.** Until then, don't promise companies that old messages are genuine after such a recovery.

**Draft for Ryan (archive retry).** A device cannot prove that it has received every archive entry. The server can hide entries, and the authored index commits to object hashes without their kind. Never tell the person that the old history is complete. Say that nothing more has been delivered.

- **Search.** Look again on every sync until the person ends the search, with a fixed limit on entries and account epochs per sync. Set aside an entry that does not decode or open, or whose account wrap or proof is missing. Restore the rest and try that entry again later. It must not fail the recovery or the sync. Closed entries take turns, so they cannot block others. An entry the removing device never saw stays closed even with an honest server.
- **What to keep until publication has finished.** Opening the history tier clears the request and share from the device snapshot, and the snapshot never holds the opened index or the released key. The app therefore keeps, in protected storage, the request, the share, both encrypted tiers it opened, any omission reasons and the search record below. It saves all of this before it publishes the lists. After a restart it reopens the tiers through the local release gate and continues the publication. This needs the code used for this recovery. The newly issued code cannot open these tiers. Keep the old code apart from the saved share and tiers. If the app does not store it, ask the person for it. While a device's index is missing, publication has not finished. Show this as a notice, not as a failed sync: everything else works. The person can give up on that device's history. That ends the publication too. Offering this is the app's task.
- **What to keep after that.** First make sure that the search record is saved. Only then delete the request, the share, both tiers and any stored copy of the old code. A crash in between then costs nothing. The search record is all that stays for the search:
  - the fact that a search is running
  - the released account epoch number
  - a copy of the first wrap, the one this device published from the released epoch to the next

  None of these is secret. After a restart the search walks from the account's own keys back to the released one. With the copy, the server cannot withhold the step into the old history. It can still withhold wraps between later epochs, unless the app has saved the [known keys](01-history-keys.md#disagreeing-wraps).
- **Keys that have opened.** The keys and membership evidence from opened entries are not in the snapshot either. Keep them as well, also after the search has ended. Save each key with the signer of its entry, so that a later entry or a walk can still contradict it, see [local storage](01-history-keys.md).
- **Contradictory entries.** An entry proves who signed it, not that its key is true. A thief with a stolen device can sign a second entry with a false key and choose its storage name, so neither name nor arrival order may decide. If two entries of the account give different keys for the same space and epoch, treat both keys as [unconfirmed](01-history-keys.md#disagreeing-wraps) and let the content decide. Report `HistoryKeyConflict` once, separately from entries that have not opened. No honest device causes this, so tell the person that a device may be stolen. Keep at most `MAX_WRAP_CANDIDATES_PER_EDGE` keys per epoch. **Draft for Ryan (archive dispute):** The archive keys of each device form a group, and so do all keys from the walk. A group gives up keys only while it has more than the new key's group. A walk shares the places in the same way.
- **Draft for Ryan (archive dispute). A single false entry.** Example: a thief has Anna's phone. A shared space moves to a new epoch, and the phone signs only a false entry for it. Anna recovers, and Bob lets her back in. Bob's wraps contain the true key. An archive key therefore doesn't end a walk that disagrees with it ([01](01-history-keys.md#disagreeing-wraps)). Keep both keys and let the message decide. Once it opens under the key from the walk, report `ArchiveKeyDisputed`. It means that the two keys contradict each other, not which one is false. Anna's phone may be stolen, Bob could have made both the wrap and the message, or the server has split the group and both keys are real. Tell the person all three.
- **Draft for Ryan (archive dispute). What this costs.** A dishonest member can sign a false wrap and so put a true archive key in doubt. The person's messages still open. But the device then no longer wraps or archives that key again. Messages that open under no key cost one longer walk for the whole space, not one for each message or epoch. It reads each wrap of the space once. It is repeated only when there is something new, and at most once per sync. A dishonest server or member can provide something new each time.
- **What remains.** The search can still miss the true key in these cases:
  - The stolen device itself signed the true key. Then 16 false entries that are read first push it out. **Draft for Ryan (archive dispute):** If false wraps compete for the places as well, 8 such entries are enough. More stolen devices with false entries of their own lower this further. Dishonest members alone can't push out an archive key.
- **Draft for Ryan (archive dispute). What stays closed.** In these five cases a message stays closed or a false key goes unnoticed, and no event names a cause:
  1. **The only entry for an epoch is false, and no other member's wraps can correct it.** Either the person was alone in the space, or the device isn't in it any more and has no key of its own to walk from.
  2. **The server withholds the wraps that lead to the true key.**
  3. **The true key was pushed out,** as described above.
  4. **Nobody has read a message yet.** The walk sees that the keys contradict each other, but there is no event until a message opens.
  5. **The false key was saved without its signer.** The message opens, but there is no signer to name.

  In cases 1 to 3, report `MessageStaysClosed` once per space and sync when the last attempt has failed. It names nobody, because a dishonest author can cause it too, with a message under a key that nobody has. If no key at all is held for the epoch, the reader gets an error instead.
- **What it costs.** Until publication has finished, anyone who gets the saved share and tiers together with the old code can open the released history key and every old entry it leads to. The server cannot undo this by deleting its own share. Deleting them after publication ends this risk. The search itself costs one listing and the fixed limit of work per sync.
- **Server rule.** Accept uploads under an account's archive entries and account wraps only from that account's devices. Otherwise anyone could fill these places and slow the search down. Limiting their number is also the server's job. It must refuse new uploads then, not drop stored ones.
- **Ending the search.** The person can end it at any time, and it has no other end. Tell them first that entries still missing then stay closed until a new search. Delete the record and drop the old account keys that were reached. This does not remove this device's access to them, because its own wraps still lead back. History that has already opened stays readable.

**Draft for Ryan (GOT-41 C3 T7b).** After migration, entries in the retired group stay closed unless a recovery releases them. Ordinary opening through the retired account returns `AuthorNotCovered` even if the signer is still listed. Ordinary opening of that old entry through the successor returns `AuthorSignatureInvalid` before key lookup. Require proof of the exact object hash in the signing device’s `IndexCommitment` from the released history tier and, if the key was removed, in its removal seal. Migration therefore re-archives every live entry in the successor before requesting retirement of the old shares (T9b).

A live account group is a successor exactly when its authenticated GroupContext carries `gotthard_lineage` (`0xf0a3`). For a retired group, check for `prev_lineage` in its authenticated retirement record. For every successor entry, including authored-index entries, append the signing group’s 32 raw MLS group ID bytes to the associated data for both the signature and AEAD. Genesis has no suffix. Verify only that transcript before epoch-key lookup, HKDF or AEAD. The stored layout and HKDF info are unchanged.

**Escrowed authored index (draft for Ryan, GOT-42, Q2.16 ruling 2026-12-15).**
- **What is archived.** With every archive write (Q2.6), and at least once per account epoch in which it authored anything, each device also archives its authored-object index ([07](07-state-store.md) section 6 side store).
  - Format:
    ```
    struct { uint64 count; opaque peaks<V>; } IndexState;          /* peaks as in the accumulator encoding above; root = bag(peaks) */
    struct { opaque device[16]; IndexState before; RemovalManifestPage pages<V>; IndexState after; } AuthoredIndexArchive;
    ```
    It is an `ArchivePayload` variant.
    - `pages` carries the hashes appended since the device's previous index entry. They are non-empty, `first_index` runs consecutively from `before.count`, and the total equals `after.count − before.count`.
    - `before` and `after` are the device's accumulator states over **all** hashes it has authored, in append order.
  - **Validity.** An entry is *valid* when appending its hashes to `before.peaks` gives exactly `after.peaks`, and its `peaks` lengths equal the number of 1-bits in `count`, at most 64. A malformed entry gives `Codec`. A well-formed entry that does not append correctly is ignored.
  - The reserved all-zero `space_id` selects the index payload. Set `space_epoch = after.count` in the signed archive AAD and require equality on opening. Seal under `K_arch` and sign with **that** device's key (`AuthorSig`, `kind = archive_entry`). Ordinary space archives use a nonzero space ID.
- **Pre-loss cut-off: a commitment, not an epoch label (Q2.16 ruling, round 2, 2026-12-15).** An epoch label does not work. A stolen device keeps `K_arch` and its signing key for every epoch up to the loss, so it could upload entries after the recovery and label them with old epochs.
  - **What each seal commits to.** Every history-tier seal commits, in `RecoveryHistoryPayload.index_roots`, to one `IndexCommitment` per device in the roster at that `account_epoch`:
    - for the sealing device itself, its own current root and count;
    - for every other device, the `after` value from that device's latest valid `AuthoredIndexArchive` entry that the sealer had accepted when it wrote the seal, or `count = 0` if there is none.
  - **What the recovered device does.** It uses the commitments in the history-tier seal **actually opened** for the recovery. F1 binds that seal to `(account_group, a_loss)`.
  - **Rebuilding `D`'s pre-loss index (deterministic).** For a dropped device `D` with commitment `(root, count)`, the recovered device collects `D`'s self-signed, valid `AuthoredIndexArchive` entries, ignoring epoch labels. It then walks the cumulative chain **backwards** from the committed state:
    1. Set `state = (count, root)`.
    2. While `state.count > 0`, select the valid entries whose `after` has `after.count = state.count` and `bag(after.peaks) = state.root`.
    3. Consider matching terminal entries in ascending `ObjectHash` order. Choose the first whose `before` has a complete verified chain to the canonical empty state. Two valid entries can share an endpoint and have different batch boundaries.
    4. Memoize the result for each (count, root). Counts strictly decrease along a backward path. A reader can equivalently compute reachable states once in ascending count order. Retain the lowest-hash eligible entry per reachable endpoint.
    5. Reassemble in append order and verify the complete sequence against the commitment in the opened history tier. If any prefix is missing, try the next candidate. If no complete chain exists, that device's index is missing. A partial chain grants no coverage.
    - **Draft for Ryan. A piece that runs past the commitment.** If no chain ends exactly at the commitment, take a valid entry of `D` with `before.count < count < after.count` whose `before` has a complete chain. Append its hashes to `before` only up to `count`. If the root then equals the committed `root`, these hashes complete the list, and everything after them is dropped. So the commitment itself proves every hash that counts. Example: the phone's copy names 3 entries of the laptop. The laptop wrote a fourth before it saw the phone's commit and then sealed all 4 in one piece. The dropped entry stays closed, and the app gets the usual error for it, unless the opened copy is one that names it.
    - **Cost.** For each dropped device, admit at most its committed `count + MAX_HISTORY_WALK` candidate entries per rebuild attempt. Before signature verification or decryption, discard entries for another account, space or device, and entries whose signed count label is zero. **Draft for Ryan:** set aside entries whose count label exceeds the device's commitment, if their `account_epoch` is that of the opened copy, and discard the others. Keep at most the `MAX_HISTORY_WALK` ones with the lowest labels per device, and open them only if no chain ends at the commitment. Charge every other remaining entry, including duplicates and invalid signatures. The first excess candidate makes that device's index missing for this attempt. Never publish a partial manifest. **Draft for Ryan:** a missing index holds back only its own device. Omit it, publish the complete lists and retry later. If no complete list has entries, fail with `RemovalSealNotEscrowed` and publish no roster. Enforce the 32-device commitment bound and per-page wire limits. Memoize reachable states and use only the selected complete chain.
    - **Draft for Ryan:** a device that is absent from `index_roots`, or has `count = 0`, isn't covered by this copy, so it gets no list (`NotInCopy`).
    - **Draft for Ryan. Compare the copy with the device list.** Each copy names every device of the list it was made from, even one with `count = 0`. So it can show that the server hides a newer list. Compare its devices with the newest list before this recovery:
      - **The same devices:** no alarm.
      - **The copy names a device that the newest list lacks, and its devices are exactly those of an earlier list:** the copy is older, because a device ID never returns. Report `OlderCopyUsed` and go on looking for a newer copy. A dishonest server can cause this at any time by delivering an old copy.
      - **Anything else:** report `DeviceListMismatch`. A device that only the newest list names is omitted with `ListMismatch`, and so is one that only the copy and an earlier list name, unless the copy proves its list. A device that no shown list names is omitted with `NotInList`. The app then asks the person before it publishes anything.
      - Matching an earlier list alone proves nothing. Example: Anna adds a phone and removes it again. Her devices are then the same as before, and the server could hide the removal.
      - The alarm never holds back the lists that the copy does prove. One honest case also raises it: Anna adds a tablet and loses everything before the new copy is stored.
      - An opener of the company's copy hears the same, and still gets the key.
    - **Draft for Ryan. Before publishing a recovery**, check the account group in the opened copy. If it has a device that no shown list names, stop. The server is not showing every list, and the copy would be refused after the wait. This early check compares only device IDs. A device with a changed key is caught by the full check after the wait.
    - **Draft for Ryan.** Publication is finished only when every dropped device has a list. `NotInCopy`, `ListMismatch`, `NotInList` and `IndexMissing` are not final, because another copy or index can still arrive. Check the required objects first, even if every device is omitted.
  - **Decoding `index_roots`.**
    - At most `MAX_DEVICES_PER_ACCOUNT` (32) entries.
    - Strictly ascending by `device`, so unique.
    - Otherwise the payload fails to decode with `Codec`, and the seal is not used.
  - **Residual:** two cases remain.
    - A history-tier seal written by the thief's own device (the F1/GOT-50 residual, closed by the S0b key-transparency anchor).
    - Index entries the thief uploaded after the theft but before an honest device wrote the seal that was used (the theft window).
### Rejoining spaces with a new device

- **Single-person spaces:** the new device opens the archive entry, takes the GroupInfo and joins by **external commit** (the only public handshake message allowed, D-021).
- **External-commit GroupInfo checks:** before executing an external commit, refuse if the GroupInfo's `GroupId` already exists in local provider storage (`ExternalJoinNotAllowed`), reject missing or short hybrid keys and small-order Ed25519 keys (`Codec`), and authenticate every leaf in the ratchet tree against the trusted roster: on the normal external-join path (`Space::rejoin_external`), the GroupInfo signer leaf MUST be in the current effective roster while other leaves may match the trusted roster history; on the dedicated recovery-rejoin paths (`complete_recovery` and `Space::rejoin_external_for_recovery`), bind the GroupInfo's `(group_id, epoch)` to the expected `(group_id, epoch)` from the opened `RecoverySeal` or `ArchiveEntry` (checked on open in `open_recovery_seal` / `open_archive_with_key` and again on rejoin, returning `RecoveryKeyMismatch`, `HistoryWrapInvalid`, or `ExternalJoinNotAllowed` on mismatch), and accept a GroupInfo signer leaf from the recovering account's immediate predecessor roster (`version - 1`) ONLY when its current effective roster was installed by `SignerKind::Recovery` (for any device removed earlier, or after any subsequent roster update, the current-effective-roster rule applies). **Residual limit:** in total-loss recovery, a stolen device from the immediately previous roster version can point recovery at a group it built; closing this needs a pre-loss GroupInfo commitment in a trusted anchor, tracked for S0b key transparency.
- **Shared spaces:** the new device can't let itself in ([01](01-history-keys.md), draft for Ryan). Another member's device adds it by commit, after checking that the device is in the person's **effective** roster (from that member's own view, delay included). That member is the committer, so it uploads the history wrap ([01](01-history-keys.md)).

### Removing dropped devices from every space

When a roster version that drops a device becomes effective, that device must leave every group it is in, or it keeps reading every space. This is the main reason to run a recovery.

- The person's own remaining (or recovered) devices commit a **Remove** for the dropped device's leaf in the account group and in every space where the person is a member. They do this first. **Draft for Ryan (archive order):** start with the account group, then the spaces. Until the device has left the account group, [nothing new is archived](#account-archive-entries).
- In a shared space, **any** member device that learns of the effective roster (from its own view, delay included) may commit the Remove, if the person's devices have not already done so. That covers spaces where the person has no device left (Q2.13).
- A member device refuses to process commits and application messages from a leaf whose device is not in the owner's effective roster. The account group has its own rule for [what a device sent before its removal](#account-group).
- **Draft for Ryan. The server takes no group messages from a removed device.** A device that isn't on its account's list in effect, by the server's clock, may not post to any group. The server answers **"not on the list"** and stores nothing. Otherwise a removed phone could always be first with a change that the others refuse, and the Remove would never count.
  - **This rests on the login.** Group messages are encrypted, so the server doesn't see who signed one. It only knows which device is logged in: account, device ID and signing key. It must check that key at login. Whoever can use another device's login gets around the rule.
  - **In every group.** The server can't tell which group belongs to a person's own devices, because group IDs are random (D-021). So it needs no list of groups, and the rule also covers the group with Bob.
  - **Not yet for uploads.** This covers messages to a group, not stored objects. A removed device can still replace the recovery copy on the server, which makes the printed code useless. Uploads need the same rule.
  - **A removal that waits 72 hours** counts from the second in which it takes effect by the server's clock. Until then the phone may post.
  - **A server that is a little behind** can refuse a new or recovered device for a moment. The device keeps the bytes and sends the same ones again. If the server stays behind for good (see [Late changes](#late-changes)), that device can't post at all.
- **Draft for Ryan. One group that can't be read doesn't stop the others.** The app follows every other group as usual and gets an error that names the one group. It shows this to the person.
- **Draft for Ryan. Three limits.**
  - **A listed phone can stop a group for good.** Before its removal takes effect, it can post a commit that no device follows, such as junk or the removal of a device that is still listed. The server can't see that. Devices don't skip it, because a device that skips it and one that doesn't could end up in different groups. Then the group stands still, and the phone stays in it. The person needs a new group. How that works for the account group is open.
  - **A move to a new group** (ReInit) has no exception either. If the phone posts one right before its removal, devices with the new list refuse it, and the group stands still.
  - **Shared groups have no exception for a change from before a removal.** If the phone posts a change in the group with Bob right before its removal takes effect, devices that already have the new list refuse it and can't follow that group any more. The exception of the account group doesn't simply carry over: in a shared group, a removed phone with a dishonest server could then bring in other people.

### New-device cool-off

For `NEW_DEVICE_COOL_OFF_SECS` (24 h) after a device is added to the roster, the person's other devices are notified, and bulk export *from* the new device needs a passkey step-up (design §5.3). This is a client and service limit, not a cryptographic property of this construction. Cap the signed `added_at` at local first observation before taking the later of those two times. This starts the clock at local first observation even for backdated or far-future claims. Keep that start across updates retaining the same device ID and key. For a recovered device, enforce a full cool-off from activation before other devices release history wraps or archive seals (G0 Q2.14).

## Security goals (malicious server)

1. **Only signed devices join.** A device accepts a device into an account's roster (and so into the account group and the person's spaces) only if the roster version was signed by a device of the previous version, or by a recovery signer of the previous version **and** `RECOVERY_DELAY_SECS` have passed since this device first saw it without a device-signed cancel. The server cannot add devices.
2. **No rollback or skipped versions.** Versions extend a hash chain; the server cannot make a device accept an older roster or a version that skips one.
3. **Recovery is cancellable from any remaining device** that sees the pending update in time.
4. **The recovery code works only for its own account.** A code acts only for an account whose signed roster lists its public key, and the roster signature covers `account_id`.
5. **Archive confidentiality.** The server learns no archived `H(e)` or GroupInfo. Devices removed from the account learn no archive entry sealed after their removal (by [01](01-history-keys.md) goal 2 applied to the account group). Under R1, the recovery-code holder alone learns no archived `H(e)` until a recovery roster has been pending for `RECOVERY_DELAY_SECS` with no veto and the server releases the escrow share. Together with the server, it learns them at once.
6. **Dropped devices learn nothing new.** A device dropped from the roster learns nothing written in the account group or in any space after the commit that removes it there ([01](01-history-keys.md) goal 2). The window between the roster becoming effective and the Remove commit is a stated limit, and it is as short as the first member device online can make it.

## Non-goals

- **Notification against a withholding server.** The server can hide a pending recovery from the person's devices, so nothing cancels it (Q2.2). This stub relies on key transparency (akd, next S0 plan) for the person's devices to see every roster version.
- **A stolen, unlocked device.** It is a device of the current roster and can sign updates that take effect at once, including cancelling recoveries (Q2.4).
- **An attacker who waits out cool-off.** A stolen device can add an attacker-controlled device, wait until its 24-hour cool-off ends and then remove the last legitimate device immediately. The new-device notification gives the user those 24 hours to spot the addition and act. **Draft for Ryan:** before that, a removal signed by the added device waits and can be vetoed. The veto holds only until the added device's 24 hours are over; then the same signed removal applies at once. The user must therefore also **remove the added device** within those 24 hours. Denying the removal isn't enough.
- **A stolen device among three or more (Draft for Ryan).** An established device can remove another device at once while a third established device remains. Only the last established peer is protected by the delay.
- **A stolen recovery code with no device left to cancel.** After the delay, the thief controls the account.
- **Time.** The platform must supply a trustworthy monotonic clock and boot ID. Forced reboots combined with a manipulated wall clock can accumulate the bounded credit described in [Two clocks](#two-clocks).
- **Key transparency itself** (the next S0 plan) and the akd encoding of the roster.

## Open questions

- **Q2.1 Recovering data with the code alone (the largest gap).** The recovery key only **signs**. After recovery with no old device online, the new device can sign roster `n+1` and join the account group by external commit, but an external committer obtains only the *new* epoch's secrets: it cannot produce or open `W(e→e+1)` into the account group's earlier epochs, so it cannot open any archive entry. Nothing in the sources gives it a path. Also, the account group's own GroupInfo would have to be available to a device holding only the code. As written, **the code alone restores the account but not the data**, which contradicts the stated limit "losing every device *plus* the recovery key loses the data" (implying the code alone suffices). Options:
  - (A) Also derive an HPKE key pair from the code: `derive_hpke_keypair(HKDF-Expand(sk, "gotthard/v1/recovery-bind" ‖ account_id, 32))`. List its public key in the roster, and have devices `hpke_seal` the account group's latest `H_acct` (and its GroupInfo) to it. Devices then hold only a public key, and removed devices learn nothing.
    - **It is buildable in-provider:** `derive_hpke_keypair` and `hpke_seal` are `OpenMlsCrypto` methods (openmls_traits 0.6.0, `crypto.rs`). It reuses the existing `recovery-bind` label, so the label table is unchanged.
    - It does add HPKE to the four listed components.
  - (B) Devices keep a symmetric key derived from `sk` and seal the latest `H_acct` under it. Only listed components plus one label, but every device holds a long-term secret: a removed device could open later seals until the code is reprinted.
  - (C) Accept that the code restores the account only, and change the product statement.

  Under (A) or (B), anyone with the code reads the data at once; the 72 h delay then protects only roster acceptance (other members, shared spaces), not the person's own archive. **Recommendation:** (A), with that trade-off stated plainly. G0 decides, because it adds a component (HPKE, through the provider).
- **Q2.2 Withholding.** The 72 h delay protects only if the person's devices see the pending roster. **Recommendation:** treat it as unguaranteed until akd; then devices check their own akd entry regularly, and a roster version they have not seen is an alert.
- **Q2.3 Code to key.** The proposal above prints the provider-generated Ed25519 secret key itself. Checked in the pinned sources:
  - `signature_key_gen` returns `(sk, pk)` with a 32-byte `sk` (openmls_libcrux_crypto 0.5.0-rc.2, `crypto.rs`);
  - `sign(alg, data, key)` takes that raw 32-byte `sk`;
  - `verify_signature` checks a signature against the roster's `pk`.

  So recovery needs no primitive outside the provider and no exception to the provider rule. Deriving the key from a separate `r` would need a seeded Ed25519 key generation, which the provider does not offer. The binding to `account_id` comes from the signed roster. **Recommendation:** adopt the proposal.
- **Q2.4 Sensitive device changes.** The acceptance rules above delay recovery changes and protect the last established peer. Any current device can deny a pending recovery or sensitive change with a signed `PendingVeto` without advancing the tip, so concurrent Denies converge instead of forking the roster; a genuine ordinary update by a different current device (or any current device for recovery or expiry) still supersedes the pending proposal.
- **Q2.5 Forks.** The first effective tip stands. Report the conflict and reject the competing tip. There is no branch selection by a later successor.
- **Q2.5a Split views from per-device delays.** The delay is counted per device, so the server can time deliveries: device X sees the recovery-signed `n+1` early and accepts it after 72 h, while device Y receives the device-signed cancel first and accepts that instead. Devices (and other members) then disagree on the effective roster. **Recommendation:** treat any two different effective versions `n+1` seen by the person's devices as a fork (Q2.5); with akd, a single published version decides, and until then the split is a stated limit. **Draft for Ryan:** the signer's cool-off adds one more case. A device that was offline delays a removal that the others applied at once, and can follow a rival version signed by the removed device. Local clocks can't rule this out, because this device can't tell the case from a device that a thief just added, and the removed device must be able to object. One published order (key transparency) can.
- **Q2.6 Archive frequency and freshness.** Sealing every space epoch is heavy; sealing too rarely leaves GroupInfo stale for external commits. The server can also serve old archive entries. **Recommendation:** seal on every commit to a single-person space and on every `Deny` break; for shared spaces only the break keys (members re-add). Freshness relies on the account group's own history and on akd.
- **Q2.7 Code encoding.** The 35-byte payload contains format version `0x01`, the 32-byte Ed25519 secret key and a 2-byte checksum. It encodes to 56 Crockford base32 characters, printed after `GR1-` in 14 groups of four. The 32-byte key also meets RFC 5869's expectation of a PRK of at least the hash length.
- **Q2.8 The account group must be `Allow`.** Inferred, not stated in the sources. **Recommendation:** fix it as a rule of construction 2.
- **Q2.9 Threshold field.** D-011 allows rules that need several approvers. Adding a field later is a new protocol version. **Recommendation:** add `uint8 threshold` (1 today) per signer kind now, see [03](03-admin-assisted-recovery.md) Q3.3.
- **Q2.10 Genesis.** Roster version 0 is signed by the first device itself; nothing authenticates it before akd. **Recommendation:** trust version 0 through the in-person enrolment invite (§16) and, from the next plan, akd.
- **Q2.11 External commits before the delay.** A recovered device could make its external commit before its roster is effective anywhere. **Recommendation:** honest devices refuse to merge a commit whose committer is not in an effective roster, treat it as an alert, and the recovered device waits for its own delay before joining.
- **Q2.13 Who removes a dropped device when the person has no device in a space.** In a shared space where the person's only device was the dropped one, someone else must commit the Remove, and the server can delay telling them. **Recommendation:** any member device that sees the effective roster removes the leaf at once (as above), and each device checks its spaces' leaves against the owners' rosters on every roster change it sees. If the person's only device in a space was dropped, a recovered device rejoins later as in "Rejoining spaces" above. With akd, roster changes reach every member reliably; until then, this is a limit against a withholding server.
- **Q2.14 Limiting key release to a new device.** Design §5.3 limits bulk *export from* a new device. The detection research (preventive limits) also proposes no bulk key *release to* a new device for 24 h unless an existing device approves it. That condition always holds for ordinary additions, since an existing device approves every further device, so it would only bite for recovered devices. **Recommendation:** for recovered devices (recovery-signed rosters), no history wraps or archive seals are released to the device by other devices until `NEW_DEVICE_COOL_OFF_SECS` after the roster becomes effective. G0 decides; it is not part of the construction.
- **Q2.12 Ordinary device addition.** The two-direction construction above uses the in-person secret from [03](03-admin-assisted-recovery.md) Q3.1. Direction 1 authenticates the KeyPackage. Direction 2 authenticates the signed roster tip, MLS group ID and Welcome hash.

- **Q2.15 `recovery_mode` (GOT-42 O2). Decided 2026-12-14:** reserved now in `RosterTBS` as `uint8`. `escrowed(1)` (R1) is the only valid value, and any other value gives `Codec`. Offering R0 or R2 later needs no new protocol version, only a rule change. Changing the field is a sensitive change (Q2.4).
- **Q2.16 Removal seals after total-loss recovery (GOT-42 O1). Decided 2026-12-14: hold, do not reject.** A recovered device or a tenant admin has not seen what the old devices wrote. A recovery- or tenant-signed version therefore drops those devices with `authored_root` absent.
  - Until a later device-signed version adds their roots, readers **hold** objects from those devices and emit `RemovalSealMissing`. They neither accept nor reject them.
  - That later version is published after the recovered device's history release (R1 or the tenant path) and is a sensitive change.
  - Held objects are then accepted if covered and rejected if not.
  - The first device-signed version after the history release adds the roots, as a sensitive change.
  - Until then, readers hold, not accept, those devices' objects and emit `RemovalSealMissing`.
  - The alternative is to reject them outright, which loses honest pre-loss content.
  - **Ruling 2026-12-15 (history-bridge review; draft for Ryan): only escrowed items can be covered.**
    - A post-release removal seal for a device dropped by recovery or a tenant may cover **only** the `ObjectHash`es in that device's escrowed pre-loss authored index (see [Escrowed authored index](#account-archive-entries)). Never anything the server or any other source presents.
    - The sealing device builds `authored_root` from those hashes alone, in the order they were archived.
    - A request to cover any other hash fails closed with `RemovalSealNotEscrowed`. That is an error, not an event, because it comes from unauthenticated input.
    - Readers then reject the uncovered objects (`AuthorNotCovered`, [01](01-history-keys.md) step 5).
    - **What this stops:** a stolen device, dropped later by recovery, backdating items after the loss. That includes items in index entries uploaded after the recovery and labelled with an old epoch. Such items lie outside the `(root, count)` committed in the opened history-tier seal, so they can never be covered.
    - **Residual:** see [pre-loss cut-off](#account-archive-entries): a seal written by the thief, or entries uploaded during the theft window. The F1/GOT-50 residual closes with the S0b key-transparency anchor.
    - **Availability cost:** honest items authored after the device's last index archive are lost to readers. Q2.6's cadence bounds how many.

## Model

ProVerif model: `models/proverif/device_group.pv` (Task 3).

Abstraction: signatures are ideal; time is abstracted to an event `DelayElapsed(a,d)` that the accepting device emits only after its own wait. The attacker owns the network and the server.

Queries it must prove:

- G0 non-injective correspondence: `event(DeviceAccepted(a,d)) ==> event(SignedByDevice(a,d)) || (event(SignedByRecovery(a,d)) && event(DelayElapsed(a,d)))`.
- Sanity (must report `is false`): recovery is reachable, meaning `DeviceAccepted` occurs through the recovery path.

Not modelled in S0: real time and clock attacks, cancellation races (a Tamarin model of recovery and revocation is the research recommendation), withholding (Q2.2), and data recovery (Q2.1).
