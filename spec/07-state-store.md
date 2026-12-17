# 07 Sealed device state

## Purpose

A backup restore, a sync tool or malware with disk access can replace a device's state. An older but genuine snapshot could restore a removed member, forget a veto or reuse an approval. The local store protects one coherent snapshot of the MLS storage, roster, outstanding pairing requests and each group’s freshness and expiry maintenance state. It uses the existing suite and platform key store. No state-store messages travel between peers.

## Platform boundary

Provision a separate `KeyStore` namespace per device. Keep a wrapping key dedicated to `gotthard/v1/state`, using a non-exportable platform secret. Both wrapping and unwrapping must require that secret. Public-key-only wrapping, including ECIES to an enclave public key, is unacceptable. Anyone with that public key could wrap a chosen DEK and forge a snapshot at the current counter. The platform must authenticate wrapped keys, protect access to wrap and unwrap operations and keep the trusted counter outside the replaceable snapshot. The wrapping key never enters the core. Only the per-save data encryption key (DEK) crosses this boundary.

Start the counter at zero. Reads must be trustworthy and advances durable, atomic and monotonic. Refuse backwards movement and fail closed on platform errors. Serialize all opens and saves for this namespace, including across processes. A new installation must not silently recreate a missing key or reset a lost counter for existing state.

## TLS encoding

Use the [spec/00](00-overview.md) encoding. Integers are unsigned and big-endian. `<V>` denotes a TLS variable-length byte vector. The entire sealed record, including header, wrapped key, framing, nonce and authentication tag, is at most `MAX_SNAPSHOT_BYTES` (67,108,864 bytes or 64 MiB). The 1 MiB network limit applies to wire input. Each local section remains subject to its own count limits. Reject excess sizes, malformed lengths, unknown fields or sections, duplicate sections, non-canonical ordering and trailing bytes.

```text
Header = uint16 version_tag || uint16 suite || DeviceId[16] || uint64 counter
SealedState = Header || wrapped_dek<V> || nonce[12] || ct<V>
DeviceSnapshot = Section<V>
Section = uint16 section_id || body<V>
```

Encode `PROTOCOL_VERSION` (2) and `GOTTHARD_SUITE` (0x0010) as big-endian uint16 values. The first four header bytes are `00 02 00 10`. Generate a fresh 16-byte DEK and a fresh 12-byte nonce for every seal using the provider RNG. Wrap the DEK through the platform. Encrypt the TLS snapshot with the provider's AES-128-GCM. The AAD is exactly the 28 encoded header bytes. The ciphertext includes the authentication tag. The state label scopes the wrapping operation. It adds no bytes to the AAD.

A C3 version-2 snapshot has mandatory sections 1 through 8, in ascending order, including empty sections in their canonical encoding. Reject a missing, duplicate, unknown or out-of-order section. Version 1 remains unsupported. The registry below also reserves the next ID.

| ID | Contents |
|---|---|
| 1 | Opaque MLS storage bytes supplied by the platform. |
| 2 | The authenticated roster view described below. |
| 3 | TLS vector of distinct 32-byte outstanding request IDs in strictly ascending lexicographic order, at most `MAX_DEVICES_PER_ACCOUNT` (32). |
| 4 | Freshness for the account group and every space in the MLS export, as specified below. |
| 5 | Pending vetoes and local observations for the current parent, followed by group maintenance timers (`PENDING_VETO_STATE`). |
| 6 | Authored-object index (`AUTHORED_INDEX`), below. |
| 7 | Escrow state (`ESCROW`), below. |
| 8 | C3 lineage table. A zero-length entries vector is mandatory when there are no migration bindings. |
| 9 | Space permissions state (`SPACE_PERMISSIONS_STATE`, **draft for Ryan**), below. Omit until the permissions format is enabled. |

OpenMLS 0.10.0-rc.2 with the libcrux provider uses `openmls_memory_storage` 0.7.0-rc.2. Its binary serialize and deserialize helpers require the test-utils feature. Its optional persistence module uses a separate file representation. Neither supplies a stable production snapshot contract for this build. The caller owns the versioning, consistent export and import of section 1. The core returns the bytes only on successful open.

### Restoring the account

Section 3 holds exactly the approving device's `pending_requests` set. Approval and cancellation remove the ID. Only outstanding offers can be retried after restore, and the original locally retained offer secret is still required. Enforce the 32-ID limit before building the set and reject duplicates or non-ascending IDs. After committing a successor snapshot, restoring the older set fails the counter check. Never import a pre-merge draft that encoded consumed IDs in this slot.

Import the authenticated section 1 into the provider first. For an account-only export, call `Account::from_restored` with the corresponding account group ID and device. For an export with spaces, call `Account::from_restored_with_spaces` with the complete space ID list from the imported storage. It checks the device binding, suite, local leaf and effective roster membership before installing the pending set. This reloads the current account epoch history key. The snapshot omits account and space `HistoryChain` caches, keys previously recovered across a Deny break, and the security event cursor. Re-derive current keys from the restored MLS groups and recover earlier keys through authenticated wraps or the account archive. A Deny break requires the archive path. The caller must reconstruct its event cursor separately when replaying events.

### Roster view

Encode these fields in sequence. A presence byte is zero or one. Each observation is two uint64 values, raw wall seconds followed by accumulated elapsed seconds.

1. A uint16 edge count (at most 4,096), then the signed genesis and that many effective successors in [spec/02](02-device-group.md) format. Bound each roster to 32 devices and eight recovery signers before decoding its vectors. Check the signatures, ordering, signer roles and links. The snapshot authenticates the local anchor.
2. A clock presence byte, then the clock if present. Store uint64 elapsed seconds, uint64 monotonic high-water mark, current boot ID (16 bytes), uint64 raw last wall reading, uint64 wall high-water mark, uint8 boot count and the distinct boot IDs in FIFO order. The last of the 1–64 IDs must be the current boot.
3. A uint8 start count and up to 32 pairs of DeviceId and observation in strictly ascending DeviceId order. Require one per effective device when a clock exists and reject duplicate or out-of-order entries. Recover each signature key from its matching signed entry. An unobserved genesis has no clock or starts.
4. A pending presence byte, then the pending signed successor and its original first-seen observation if present. Recompute the earliest wall deadline with checked addition. Verify the pending signature and link. Preserve its delay and veto eligibility.
5. A uint8 count and up to 64 distinct 32-byte fork or cancellation hashes.

Restore consumes no new time sample. Both high-water marks, raw readings, seen boots and timer starts survive unchanged. Only later local observations advance [the two clocks](02-device-group.md#two-clocks). Never use a cold history replay as a substitute for restoring the local state.

### Freshness

Section 4 starts with a uint32 group count including the account. The first record is the account group. One record follows for each space in the export in strictly ascending group ID order. Each record encodes these fields in order.

1. The 32-byte MLS group ID, the 16-byte membership number and uint64 epoch. **Draft for Ryan:** the number is random. The device draws a new one each time it creates or joins a space, because an invitation can reuse a space ID for another group. It is local, it is never sent, and it proves nothing about an earlier membership. It is zero for the account and nonzero for a space.
2. The group’s elapsed clock in the section 2 clock format, starting at elapsed seconds. The clock is mandatory.
3. The last qualifying inbound progress observation, or the initial observation at creation or join. Encode uint64 wall seconds, uint64 accumulated elapsed credit, uint64 raw monotonic seconds and the 16-byte boot ID for that sample. The raw monotonic reading and boot ID in this progress observation are reserved for a future clock-rollback check.
4. A uint8 warning latch for that observation. Zero means the warning has yet to fire. One means it already fired during this silence period. Qualifying inbound progress replaces the observation and clears the latch.
5. A uint16 sender count, then pairs of uint32 MLS leaf index and uint64 last accepted heartbeat `sent_at`, in strictly ascending leaf-index order. Allow at most 32 senders for the account and 4,096 for a space.

Check the section size against the snapshot byte limit. Each group record is at least 164 bytes and each sender pair is 12 bytes. Check declared counts against both the applicable limit and the remaining bytes before growing collections. Reject missing, extra, duplicate or out-of-order records, duplicate or out-of-order sender indices, invalid latches, and progress beyond the saved clock. A set latch also requires at least seven days of elapsed credit since that observation.

Capture all groups together with `Account::snapshot_with_spaces`. The platform supplies the complete space inventory because section 1 is opaque to the core. Omitting a space from both capture and reconstruction leaves it unavailable after restore. **Draft for Ryan:** this also works for a space with an accepted upgrade whose Welcome is still missing. The save succeeds, but the Welcome can finish the upgrade only while the old group is still in the MLS storage. If the app has deleted that group, the invitation is lost and somebody has to invite the device again. On reconstruction, require an exact match between the imported group IDs and the section 4 records. Check the epoch and sender membership against each loaded MLS group. Missing freshness for any group is a decode error. There is no legacy default. Restore uses the saved clock, observation, latch and sender map without taking a new time sample. The next poll applies the [ordinary freshness rule](01-history-keys.md#freshness), including any warning already due.

### Pending vetoes and group maintenance

Section 5 (`PENDING_VETO_STATE`) starts with a uint16 veto count and that many complete `PendingVetoMessage` records. Require strictly increasing proposal hashes and verify each message against the effective parent. Any active pending delayed proposal reserves a slot in the fail-closed `MAX_PENDING_VETOES` (1,032) bound and must have no matching veto. A pending expiry naming the snapshot device is invalid. Next, a uint8 count precedes the observed devices (at most 32). Each entry holds the current device ID, group ID and observation. Require strictly increasing device IDs. Reject unknown devices and observations ahead of the roster clock.

A uint16 group count follows. Each record holds the group ID, uint64 epoch, 32-byte MLS epoch authenticator and clock presence byte. When a clock is present, encode the roster clock format and the last local leaf update observation. Finally encode a uint16 peer count (at most 4,096), then a uint32 leaf index per peer and its observation when a clock is present. For a group snapshot, require the same group IDs in the same order as section 4. Require strictly increasing peer indices. On account or space restore, verify local membership, epoch, authenticator and exact peer index set against imported MLS storage. A group with no clock starts all observations at the first local sample.

Use `Account::snapshot_with_spaces` and `from_restored_with_spaces` for a device with active spaces. Capture the complete active inventory alongside its MLS export. A roster-only snapshot (`DeviceSnapshot::new`) has a zero group count and is rejected by `Account::from_restored` and `Account::from_restored_with_spaces`. A restored view can authenticate incoming vetoes directly. Binding the restored account device enables signing new vetoes.

### Authored-object index (GOT-42)

For each device of each member account, the `ObjectHash`es of objects this device has accepted, so that it can build a removal seal ([02](02-device-group.md#removal-seals-got-42-g5)).

- **Encoding in section 6.** A uint32 count of authors. For each author, in ascending order: `(account[32], device[16])`, the `IndexState` with its `uint64 count` and TLS `opaque peaks<V>` (exactly one 32-byte peak per set bit of the count, at most 64 × 32 bytes; [02](02-device-group.md#removal-seals-got-42-g5)). When a peer commitment has been accepted, append a uint8 peer count (at most 32), then for each peer in ascending device ID order its 32-byte signing key, its uint64 lifetime (zero for the first key), and its `IndexCommitment` (device, root, count). **Draft for Ryan:** a removed device ID never returns ([02](02-device-group.md)), so a new lifetime starts only when a local account device ID changes its signing key. Then keep the original index and store a separate index for the new lifetime. After the peer records encode a nonzero uint32 count of additional lifetimes, each `(account, device, first roster version: uint64, IndexState)` sorted by that triple. An object is indexed in the lifetime of its signing roster version, including a late read. Omit the lifetime table when empty. A zero peer count is valid only when followed by this table. Omit the entire suffix when both tables are empty. Restore these authenticated observations with the index and use them only for the matching roster device and key. The section stays small however many objects exist.
- **The values themselves** are kept in an append-only sealed **side store** that the platform supplies, in acceptance order and deduplicated. It is sealed like the snapshot, but stored outside it and so not subject to `MAX_SNAPSHOT_BYTES`.
  - On open, the core recomputes each author's peaks from the side store and requires them to equal section 6. A mismatch is treated as rollback, like `StateRollbackRefused`.
  - Building a removal seal reads the side store and checks it against the peaks.
  - **Q2.16 ruling 2026-12-15.** The side store is also escrowed incrementally into the account archive (`AuthoredIndexArchive`, [02](02-device-group.md#account-archive-entries)). Every history-tier recovery seal commits to each device's index root and count (`RecoveryHistoryPayload.index_roots`). After a recovery, a removal seal for a dropped device is built only from escrowed entries that reproduce the root committed in the seal that was opened. Otherwise the build fails with `RemovalSealNotEscrowed`.
- **No cap** (GOT-42 O3, decided 2026-12-14). Entries are never dropped or truncated, so a removal seal always covers every object this device accepted from that author.
- The roster view (section 2) also carries each `RemovalSeal` and the tenant `TenantRecoveryPolicy`.

An empty section 6 encodes as the four-byte author count `00 00 00 00`. Before releasing a nonempty restored index or advancing a pending snapshot counter, validate its side-store values against every recorded frontier.

### Escrow (GOT-42)

Section 7 holds `uint8 present`. If present:
- the pending release request `(account_epoch, roster_hash)`;
- the released 32-byte escrow share. It is zeroized on drop and never logged.

```
EscrowSection =
    uint8 present                    /* 0 or 1; any other value gives Codec */
    if present == 1:
        uint64 account_epoch         /* the opened immediate tier's epoch */
        opaque roster_hash[32]       /* the recovery-signed roster waited on */
        uint8 share_present          /* 0 or 1 */
        if share_present == 1:
            opaque share[32]
```

The account of the request is the restored roster's account. A body of any other length gives `Codec`. A share is stored only for the request's `account_epoch`; another epoch gives `RecoveryKeyMismatch`. The section is cleared (`present = 0`) once the history tier has been opened and the keys installed. A restored device re-checks local effectiveness before it uses a stored share ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3)).

The client stores no `AdminApproval`s and no tenant admin set; the tenant gate checks the ones supplied at open time ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)).

Section 2 ends with two optional trailing fields, in order: the uint16-counted matured versions, then the tenant install (GOT-42 T11b): `uint64 version`, the local observation (`uint64 wall`, `uint64 elapsed`) and `uint8 denied` (0 or 1). With a tenant install and no matured versions the count is 0; a zero count with nothing after it is invalid. The version must name a roster the view installed as tenant-immediate, and the observation must not be ahead of the roster clock.

### Lineage

```
struct {
    opaque space[32];
    uint16 suite;
    uint16 protocol_version;
    optional<struct { opaque successor[32]; opaque replaced[16]; }>;
    optional<Lineage> lineage;
} LineageEntry;
struct { LineageEntry entries<V>; } LineageSection;
```

Use the [Lineage codec](01-history-keys.md#encoding-and-opening). A present successor is a fixed 32-byte group ID. **Draft for Ryan:** the 16-byte number of the membership that the upgrade replaced follows it. A frozen record of another membership with the same space ID has nothing to do with that upgrade. It cannot conflict with it or supply its checkpoint. A present Lineage is the group's own extension body in place. The vector length counts encoded bytes. The empty section body is one zero byte. Order entries by strictly ascending space ID. A forward pointer marks a retired group. For every edge the successor's Lineage describes that predecessor, names its exact suite and protocol version and embeds the predecessor group’s exact extension body, if present. **Draft for Ryan (GOT-41 C3):** require a reciprocal link for each local transition. An embedded ancestor without a local transition is a claim by its own group. Reject missing local links, self-links, conflicting successors, cycles, inconsistent nested bytes and unknown suite/version pairs. Count edges against the authenticated live (non-retired) group inventory times `MAX_BRIDGE_DEPTH` with checked arithmetic (retired groups do not add to the multiplier, since each live group has at most `MAX_BRIDGE_DEPTH` retired ancestors on its linear chain), and bound each path independently. An unmigrated live group needs no edge.

Restore the entire table against the authenticated MLS inventory, including successor extensions and the live suite/version floors, before installing or returning state. Commit adoption, bindings and retirement with the same rollback-protected snapshot generation as the MLS state. Persist the table even when empty. Recovery from an interrupted save preserves either the old complete generation or the new complete generation under the save/open rules below. Replaying a transition cannot overwrite a conflicting binding.

For the local pre-acceptance exception, freeze the accepting device's authenticated index checkpoint at retirement with that transition. Use its sealed side store and the pre-retirement checkpoint to verify acceptance of the exact (space, ObjectHash) by this device. Pin the checkpoint and the distinction between accepted and still held to the device's rollback-protected generation. Retain that provenance across restart. If the checkpoint is missing, cannot be verified, or came from another device, require ordinary retired-read evidence. A later receipt cannot establish earlier acceptance. Do not infer acceptance from cached plaintext, possession of an old key or an imported archive.

**Local transition evidence (C3 T6).** Append six TLS byte-length vectors to the section 8 entries vector whenever any of them contains a record: live evidence, frozen transitions, accepted Welcomes, suspensions, opened bridges and ended memberships. Omit all six when all are empty. **Draft for Ryan:** frozen transitions, suspensions and ended memberships are keyed by the space ID followed by the 16-byte membership number, so that one space ID can have several. The other vectors are keyed by space ID. Each vector orders records by strictly increasing key. Integers and IDs use the encodings above.

| Vector | Record fields in wire order |
|---|---|
| Live evidence | Space ID, uint64 reachability floor, 32-byte current epoch authenticator, then a vector of (32-byte ObjectHash, uint64 first epoch, uint64 last epoch, uint8 disposition). Order observations by unique ObjectHash and require first epoch ≤ last epoch ≤ the inventory group epoch. Disposition 0 means accepted, 1 means held. |
| Frozen transitions | Predecessor ID, 16-byte membership number, uint64 cutoff epoch, 32-byte predecessor epoch authenticator, a byte vector containing the exact MLS ReInit proposal, then (uint64 count, 32-byte root) for each of the ordinary and held local partitions in that order. |
| Accepted Welcomes | Predecessor ID followed by the 32-byte suite hash of the exact accepted Welcome. |
| Ended memberships | Space ID, 16-byte membership number, uint64 last epoch held, uint8 reason. Reason 0 means removed. Reason 1 is reserved for "left by the person" and is refused for now, as is any other value. |

**Which membership an entry belongs to (draft for Ryan).** An object names only a space ID and an epoch. Record it in the live evidence of a membership only if its last epoch is not above that membership's current epoch. Ignore it otherwise, without an error, so that nobody else's object can make a save fail.

**Several memberships with one space ID (draft for Ryan).** A removal ends exactly the membership it was processed in, and a frozen transition that was only prepared in that membership ends with it. A new number never proves that an earlier membership ended. Keep an open transition of an earlier membership, without effect on the current one.

**Account first (draft for Ryan).** A space needs the live account of its device. Creating, joining or rejoining one without it returns `AccountRequired` and stores nothing. Otherwise the space would work until its first upgrade and fail there. A device has exactly one live account. Restoring the state a second time with the same `Device` takes the first account's place:
- If the second account is dropped, the next join returns `AccountRequired`, although the first one is still alive.
- If it is kept, joining and saving with the first account seem to work, but after a restart that space can't be upgraded (`AuthoredIndexMismatch`).

So a trial restore needs its own `Device`.

**Compare before storing (draft for Ryan).** A false group must never stop this device from saving, or take the place of a space it knows.
- Before creating, joining or rejoining a space stores anything, compare the group's suite, version and Lineage with what the device already knows about this ID. If they differ, or if the space was replaced, refuse with `SuccessorForkDetected`.
- Refuse an upgrade to the ID of any space the device knows: one it holds, one it was removed from, or one in the table. Check this when the upgrade is prepared or received, and again when its invitation is accepted. The same accepted upgrade may be repeated, for example after a lost save.
- Keep the frozen transition that an ordinary commit has beaten until a new attempt has replaced it. A refused attempt changes nothing.

**Remaining limits (draft for Ryan).**
- Whoever invites a device can give another group the ID of a real space. If the device finishes an upgrade inside that false group, the space ID is closed on this device for good. An invitation to the real space is then refused with `SuccessorForkDetected`. Saving still works. The way out is a space with a new ID. Opening the ID again would weaken the protection of old content in spaces that were really replaced.
- The same happens if any group is upgraded to the ID of a real space that the device doesn't know yet. For example, Anna hasn't joined the space S. Bob invites her to a group X and upgrades X to the ID of S. Anna accepts, and her device later refuses the honest invitation to S. It also happens if the device dropped S without ever processing a removal from it and then restarted. The cure is an ID that nobody can choose: the ID of an upgraded space is a hash over its exact Lineage. That comes as its own change, and it must be in before space upgrades are switched on. Today the migration module is private, so nobody can reach this case yet.
- An invitation can't be checked while the device still holds a group with that ID. If the app deletes a space to make room and the invitation is then refused, the space is gone. If the device had reached that space through an upgrade that it finished itself, every save fails too, because such a space must not be missing from a save. This concerns only these upgraded spaces. Any other space can be left out. The way out is to restart from the last save, which still holds the space. So the app must save before it deletes a group for an invitation, and restart from that save after a refusal. The fix comes as its own change, and it must be in before space upgrades are switched on: joining replaces the old group itself inside the storage transaction and brings it back if it refuses.
- If a device missed an upgrade and joins the new space by invitation, the old space stays behind, readable but without a link to the new one.
- In a false group, its maker can show this device objects under the real space ID, for any epoch the false group reaches. These can be new objects that the maker signed, or old ones that other people really signed in the real space, if the maker had their key and lists them as members. The maker can choose which old ones to show. Signatures still hold, so the maker cannot alter an object or sign one for somebody else. This lasts after the device was removed from the false group: objects up to its last epoch there still pass the membership check, also from epochs of the real space that the device was never in. The keys and signatures are still needed.
- The app must show who invited the device and treat every join as a new membership, even if it knows the space ID. It must not merge the posts with those of an earlier membership or present them as complete. It should mark posts from before the join as supplied by the inviter's group.
- Ended memberships (57 bytes each) and frozen transitions are never removed, and count towards `MAX_SNAPSHOT_BYTES`.

The suspensions vector has a row for each frozen record that has merged its ReInit. Each row is the key of that frozen record, the authenticated committer's uint32 MLS leaf index and the 32-byte suspended epoch authenticator. Require a corresponding frozen record. While awaiting the Welcome, the imported predecessor must be inactive at exactly cutoff + 1 with that authenticator, its retained local identity, the recorded committer present and no successor edge. Use the committer's authenticated credential and signature key to verify the Welcome on resume. A staged record alone cannot establish suspension.

**Draft for Ryan (GOT-41 C3).** The opened bridges vector holds pairs (32-byte inventory group ID, uint8 verified depth), in strictly ascending ID order. Depth is 1 through `MAX_BRIDGE_DEPTH` and cannot exceed the authenticated extension chain. Rebuild the path from that group’s GroupContext. Omit a path when its group leaves the inventory. These paths confer no local retirement or cross-group authority. Only locally accepted ReInit transitions enter the final edge table.

A nonempty section 8 requires an isolated platform import of section 1. Verify the complete inventory, live epoch authenticators and successor extensions before committing the counter. The ordinary open accepts the canonical empty section. For a valid nonempty section it returns `StateInventoryRequired` before advancing the counter.

A late joiner may persist its authenticated live successor while waiting for a bridge. The successor extension alone grants no historical lookup. **Draft for Ryan (GOT-41 C3):** after the signed bridge opens and its old-key commitment verifies, record an opened path for that successor, not a predecessor edge. An embedded earlier extension can terminate the known path until its own bridge verifies. Later saves must preserve each local transition and its exact extension bytes. An opened path leaves the snapshot with its group.

Write the freeze marker, both partition commitments and the MLS export in one generation. Protect the ordered hashes in immutable side-store pages of up to 64 hashes keyed by device, space, cutoff, partition, count, root and first index. Verify counts, order, disjointness and roots before releasing a generation or advancing its counter. The aggregate frozen hash payload reconstructed on open is bounded by the snapshot byte limit. Reopening a staged parent permits confirmation of the exact proposal. Clearing MLS pending state alone preserves the freeze. An authenticated commit winning the same parent supersedes the abandoned transition. An ordinary winner clears the freeze on capture or subsequent migration admission. Its in-memory witness expires on restart, so clearing MLS pending state alone cannot establish abandonment. A competing ReInit winner retains both frozen local partitions and binds them to its authenticated proposal. While the successor Welcome is outstanding, retain the suspended predecessor and its freeze across saves. Other spaces and the account can advance normally. A suspended predecessor cannot resume ordinary traffic. A receiver that reopens before processing the ReInit uses its saved floor and scoped observations. After adoption, an exact Welcome replay is idempotent and a different Welcome for the same binding is a fork.

**Pre-C3 version-2 snapshots.** Restore always requires all eight mandatory sections (1–8); seven-section v2 snapshots have no upgrade path and are refused, requiring a fresh authenticated bootstrap.

### Space permissions state (draft for Ryan)

> **Draft for Ryan (space permissions, T3b/T5, I3, m6).** Snapshot section `9` (`SPACE_PERMISSIONS_STATE`) follows section 8 (`LINEAGE_TABLE`). **Enablement signal (m6):** section 9 is tied to the protocol-v2 space-permissions activation (once T3b ships, all v2 snapshots carry all nine mandatory sections 1–9, and an eight-section snapshot is refused with `Codec`, requiring a fresh bootstrap—matching the section 8 rule above; no silent omission). When empty, section 9 encodes `SpacePermissionsSection { entries: [] }` (one zero byte `0x00`).

```text
struct {
    uint64 wall_secs;
    uint64 elapsed_secs;
} TwoClockObservation;

struct {
    opaque pending_hash[32];             /* SHA-256(tls(PendingTakeover)) */
    TwoClockObservation first_seen;
} PendingTakeoverObservation;

struct {
    opaque account[32];
    uint64 cutoff_epoch;                 /* latest demotion/removal cutoff for account */
    opaque frontier_root[32];
    uint64 count;
} DemotionFrontierRecord;

struct {
    opaque account[32];
    uint64 count;
    opaque peaks<V>;                     /* count.count_ones() * 32 bytes (<= 64 * 32 = 2,048 bytes) */
} PrivilegedIndexPeaks;

struct {
    opaque space[32];
    optional<PendingTakeoverObservation> pending_observation;
    opaque policy_history_root[32];      /* O3 accumulator root over verified (epoch, policy_hash) side-store records */
    uint64 policy_history_count;
    DemotionFrontierRecord frontiers<V>; /* strictly ascending account; at most MAX_DEMOTION_FRONTIERS (4,096) */
    PrivilegedIndexPeaks priv_peaks<V>;  /* strictly ascending account; at most MAX_SPACE_ACCOUNTS (1,024) */
} SpacePermissionsEntry;

struct {
    SpacePermissionsEntry entries<V>;    /* strictly ascending space; 1:1 with authenticated live space inventory */
} SpacePermissionsSection;
```

- **Concrete bounds and side-store split (I3):**
  1. **Pending-takeover two-clock observations (P3/P4):** `pending_observation` is `Some` iff the space's live `SpacePolicy.pending` is `Some` and `pending_hash == SHA-256(tls(pending))`, preserving the 72-hour notice timer across restarts without resetting or skipping. (Because ReInit is refused while `pending` is set, `space` is always the live space ID.)
  2. **Verified epoch-policy history (content-layer & `Allow` history walking):** the unbounded `(epoch → policy_hash)` mappings and deduplicated `(policy_hash → SpacePolicy)` blobs live in the append-only sealed **side store** (outside `MAX_SNAPSHOT_BYTES`, identical to [section 6](#authored-object-index-got-42)), pinned by `(policy_history_root, policy_history_count)` in section 9. On open, recompute the accumulator root from the side store (validating every `SpacePolicy` against [01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan) bounds and `SHA-256(tls(policy)) == policy_hash`) and treat any mismatch as rollback (`StateRollbackRefused`).
  3. **P5 demotion frontiers (one latest record per account, bounded for removed accounts, I3, draft for Ryan):** `frontiers` retains **at most one `DemotionFrontierRecord` per account** (the latest demotion/removal `cutoff_epoch` for that account), in strictly ascending `account` order, capped at `MAX_DEMOTION_FRONTIERS` (`4,096`, covering both currently demoted members and removed accounts). If distinct accounts ever demoted or removed in one space exceed `MAX_DEMOTION_FRONTIERS`, all current-member frontiers are retained and the oldest removed-account frontier (lowest `cutoff_epoch`, tie-broken by lowest `account`) is pruned from section 9 (any pruned removed account's pre-cutoff privileged ops fail closed on reads unless backed by a sealed side-store record, keeping section 9 strictly bounded). Soundness of keeping only the latest frontier per account: while an account is re-promoted and holds privileged capability, backdating into its earlier privileged epochs is already within its granted powers, so its latest frontier at re-demotion `e2 > e1` bounds every accepted privileged op through `e2` (T5 property-tests this invariant).
  4. **Privileged-op accumulator peaks (Q-P4):** `priv_peaks` stores per-account O3 accumulator peaks (strictly ascending `account`, at most `MAX_SPACE_ACCOUNTS = 1,024`, `peaks.len() == count.count_ones() * 32 <= 2,048` bytes), backed by the same append-only sealed side store and no-cap rule as [section 6](#authored-object-index-got-42). On open, recompute each account's peaks from the side store and treat any mismatch as rollback (`StateRollbackRefused`).
- Check all declared byte lengths and element counts against their bounds and remaining bytes before allocation. Reject duplicate, out-of-order, or extra entries, invalid `peaks` lengths, mismatched live space inventories, and any trailing bytes with `Codec`. Restore consumes no new time sample and pins section 9 to the same monotonic platform counter generation as sections 1–8.

## Save and open

Construct one `StateStore::new(&mut keystore, device)` per device namespace. Use `seal_with_inventory` and `open_with_inventory` for migration evidence. Their platform loader imports the supplied section 1 bytes into isolated storage. Saving an empty lineage section also supports `seal(prev, snapshot, provider)`. Each requires mutable access to the store. The constructor borrows the platform handle exclusively for the store's lifetime.

1. Acquire a per-device seal lock before reading the persisted record. Hold it through snapshot capture, sealing, durable replacement and counter commit. Opens can also advance the counter and must take the same lock. Share this lock across processes and across any distinct platform handles for the same namespace. In a process sharing one store, hold exclusive access for the whole sequence.
2. Quiesce writes and capture the MLS bytes, corresponding roster, outstanding IDs, pending vetoes and observations, and freshness and maintenance timers for all groups together. Pass the currently persisted bytes as `Some(prev)` to `seal`. Pass `None` only on first creation, when the record is absent and the trusted counter is zero. Surface storage read errors. The platform is responsible for distinguishing an absent record from an unreadable one.
3. For a supplied record, the core checks the version, suite and expected device, unwraps the key, authenticates the header and ciphertext, and validates the snapshot sections. If the authenticated counter equals trusted counter `s`, seal for `s + 1`. Refuse overflow. A record at `s + 1` returns `StatePendingCommit` without advancing. Call `open` on those persisted bytes to complete the advance before sealing again. Other counter mismatches return `StateRollback`, as does an absent record when `s` is nonzero.
4. Atomically replace the saved bytes and make them durable, including the directory update where applicable. Keep the previous durable state until replacement succeeds. Call `commit` with the successor counter only after persistence. After an uncertain replacement or failed advance, read and open the durable record under the lock before another save.

On open, check the version, suite and expected device before unwrapping. Authenticate the header and ciphertext before using the counter for a decision or event. Let `s` be the trusted platform value.

| Authenticated counter | Action |
|---|---|
| `s` | Validate the sections and return the restored state. |
| `s + 1` | The save may have reached disk just before a crash. Validate the sections, durably advance once and only then release state. A failed advance releases nothing. A later open sees equality. |
| Less than `s` or more than one ahead | Refuse with `StateRollback` and emit `StateRollbackRefused` through the event sink. Leave the counter unchanged. |

Supply a `SecurityEventSink` to `open` to receive authenticated rollback alerts. An unauthenticated edit cannot generate a rollback alert.

## Honest limits

A platform without a trusted monotonic counter gets tamper detection only. A counter restored with the disk cannot detect a replay. Two seals from the same predecessor yield interchangeable valid snapshots at the same counter. The core cannot verify which bytes are on disk. Reusing a cached predecessor or passing `None` a second time while the counter is still zero can therefore create two valid successors, even sequentially. Until the advance commits, the previous snapshot remains acceptable. Deletion, denial of service, compromised running code and misuse of platform privileges remain outside this protection.

The authenticated lifetime roster history is append-only and uncapped. The current snapshot encoder must include the entire chain and fails closed above `MAX_HISTORY_WALK` (4,096 edges after genesis). Once this limit is exceeded the device cannot save again with this format. Checkpointing is planned.

Bounds apply to one snapshot. If it cannot fit, fail without truncating history or dropping pending IDs. Retain the last durable snapshot and surface the failure. The in-memory test key store uses a public fixture key and a volatile counter and must never protect real state.
