# 01 History keys for new members

Status: **draft v0.1, awaiting G0 review.** Shared rules (threat model, suite, encoding, labels, the meaning of `‖`) are in [00-overview.md](00-overview.md).

## Purpose

A space is an MLS group, and each epoch's exporter gives a fresh secret. Members still need to read items written in earlier epochs: devices that join later, and existing members after a commit. This construction gives each epoch a **history key** `H(e)` and chains the epochs together, so that a member holding `H(e+1)` can recover `H(e)`. A per-space rule decides whether people who join later receive the chain.

`H(e)` is also the root of the keys derived per epoch: item keys (this stub), index segment keys ([04](04-index-segment.md)) and the account archive ([02](02-device-group.md)).

## Components used

- MLS exporter (`MLS-Exporter`, RFC 9420 §8.5), with the space's group as the source.
- Provider HKDF-Expand (HMAC-SHA-256).
- Provider AEAD (AES-128-GCM).
- Provider RNG for AEAD nonces (overview O1, O3).

A device signs each wrap. The signature authenticates its author, and the AEAD binds the wrapped key to the space and epoch edge.

## Construction

Notation: `space_id` is the space's 32-byte MLS group ID. `e` is an epoch (`uint64`). `Nh = 32`, `Nk = 16`.

### Space admission

A space uses a fresh 32-byte MLS group ID from the provider RNG. Its GroupContext carries private-use extension `0xF0A1` in the required capabilities. Its payload is one byte, `0x01` for `Allow` (family default) or `0x00` for `Deny`. Reject a missing or malformed rule. Change the rule only by an authenticated MLS commit.

Check admission against the receiver's authenticated [roster views](02-device-group.md#accepting-roster-version-n1) at local time. Match the credential's account and device ID and the leaf signature key together. A device in cool-off is effective. A key found only in the pending successor gives `PendingDevice`. An unlisted key gives `KeyNotInRoster` and a missing account gives `UnknownAccount`.

- Adding a person requires one KeyPackage per effective device. When syncing an existing person, retain matching leaves, add new devices and remove dropped leaves in the same commit. For accounts receiving Adds, the resulting leaves must cover the effective roster exactly once or admission fails with `IncompleteDeviceSet`.
- A Welcome recipient checks its own identity and requires the leaves of each represented account to match its effective roster exactly once per device. A member receiving a private commit or application message checks the sender against the effective roster. A member update path must preserve the sender's identity and signature key.
- Only an external commit can use a public handshake. The account must already have a leaf in the pre-commit group and the joining device must be effective, otherwise return `ExternalJoinNotAllowed`. Count the joining leaf and retained leaves together. They must cover that account’s effective roster exactly once per device, as for Adds.
- Check the staged commit before merging. Rejection preserves the epoch, membership, pending commit and receive ratchet. Removing a person removes all their leaves.

#### Membership and rule authority

Any current member may add a person, remove a whole person or change the history rule. A rule change must preserve the exact extension set created for the space, including the required capabilities. Only the rule byte may change.

A member may remove a subset of their own account’s leaves. To remove only some of another account’s leaves, each removed device ID and signature key pair must already be absent from that account’s locally effective roster. A pending revocation grants no authority. After an authenticated removal commit passes admission and merges, report one `DevicesRemoved` event per affected account with the space ID, account ID, removed device IDs and committing device ID.

### Freshness

A delivery server can withhold a removal or recovery announcement while serving other traffic. Each device tracks silence separately for each space and its account group. At creation or join, initialise `last_progress` to the local [two-clock observation](02-device-group.md#two-clocks). Only two kinds of inbound progress replace it with the local observation at receipt and re-arm the warning.

- An authenticated commit that passes admission and merges successfully.
- An authenticated MLS application message from an admitted member carrying a heartbeat. Both the MLS epoch and the embedded epoch must equal the receiver’s current epoch, and the sender time must pass both checks below.

The reserved heartbeat frame is exactly 20 bytes of MLS application plaintext. Encode `GHB1 ‖ uint64 epoch ‖ uint64 sent_at` with the four-byte ASCII tag and both integers in network byte order. The sender sets `sent_at` to its wall clock in Unix seconds. Consume the authenticated frame internally, including when it fails a freshness check.

1. Accept the first timestamp for a sender leaf, then require `sent_at` to strictly exceed the last accepted timestamp for that leaf.
2. Require `|local_wall − sent_at| ≤ FRESHNESS_WARN_SECS / 2` (3.5 days) at receipt.

Only a heartbeat that passes all checks updates the leaf’s timestamp and resets the warning timer. Keep one timestamp per admitted sender leaf across epochs and discard it when that leaf is removed. The map is bounded by `MAX_GROUP_LEAVES` per space and `MAX_DEVICES_PER_ACCOUNT` per account group. Clients persist the map, elapsed clock, `last_progress` and warning latch together in [snapshot section 4](07-state-store.md#freshness) so silence continues across restarts.

The caller schedules at most one heartbeat per device per group every `FRESHNESS_WARN_SECS / 4` (42 hours). Use normal MLS application encryption. There is no shared control-message padding helper. The cleartext MLS content type lets the server distinguish commits from application messages even with padding.

Local merges and sends give no evidence of delivery. Ordinary application traffic, server metadata, rejected commits and unauthenticated frames also leave the timer running.

Poll `check_freshness` periodically even when offline. At the first check with elapsed credit since `last_progress` **at least** `FRESHNESS_WARN_SECS` (seven days), emit `FreshnessWarning` once for that silence period. Report `last_progress.wall` as `last_commit_at`, including when a heartbeat set it. Within a boot a wall jump adds no credit and rollback cannot suppress the warning. Across boots the A2 credit cap of six hours applies. Privilege changes use `matured()` and require both wall and elapsed time. The warning threshold uses elapsed credit alone. Trusting local wall time to accept or ignore a heartbeat can suppress or allow an advisory warning. It never grants privileges.

The warning measures silence in the member’s local epoch. Consider a member who misses a commit and whose only remaining source of progress is heartbeats sent before that commit. With aligned wall clocks, the last of those heartbeats can count at most 3.5 days after the commit. The warning is due seven days of elapsed credit after its receipt. With continuous elapsed credit, that gives a bound of about 10.5 days from the commit to the warning becoming due. The next poll emits it.

If two or more members miss the same commit, fresh heartbeats from one another can reset each other’s timers indefinitely. From inside that partition, those members have no evidence of the newer epoch. The committer and any other member who received the commit warn at their first poll after seven days of elapsed credit without qualifying inbound progress in their own epoch. If peers at the newer epoch also keep one another fresh, their timers can remain quiet too.

Detecting the split from inside a partition requires independent evidence of the newer epoch, such as out-of-band gossip of epoch authenticators or a transparency log. Both are future work outside S0.

### History key

```
H(e) = MLS-Exporter("gotthard/v1/history", space_id, Nh)
```

evaluated in epoch `e` of the space's group. Every member device of epoch `e` computes the same value. The server never can, because it is not a member.

### Wrap of one epoch's history key under the next

```
K_wrap(e→e+1) = HKDF-Expand(H(e+1), "gotthard/v1/history-wrap" ‖ space_id ‖ e ‖ e+1, Nk)
W(e→e+1)      = AEAD(K_wrap(e→e+1), H(e))
```

with associated data

```
struct {
    uint16 version = PROTOCOL_VERSION;
    opaque space_id[32];
    uint64 from_epoch;   /* e   */
    uint64 to_epoch;     /* e+1 */
} HistoryWrapAAD;
```

The stored object is `struct { HistoryWrapAAD aad; opaque nonce[12]; opaque ciphertext<V>; AuthorSig author; }`.

- **Who uploads.** The committer of the commit that creates epoch `e+1` computes `W(e→e+1)` right after merging its own commit, when it holds both `H(e)` and `H(e+1)`, and uploads it. (See Q1.2 for a missing or bad wrap.)
- **How it is read.** A device that holds `H(j)` fetches `W(j-1→j)`, checks that the stored `aad` matches the expected `space_id`, `j-1`, `j` and version, verifies the device signature over this AAD and `Hash(nonce ‖ ciphertext)` using membership at epoch `j`, then opens it and obtains `H(j-1)`. It repeats backward. A wrap that fails to open is rejected; it never yields a key.
- **Local storage.** Devices keep the history keys they hold in their own encrypted state, not on the server.

### The history rule: `Allow` or `Deny`

Each space has a rule (where it lives is Q1.3):

- **`Allow`:** the committer uploads `W(e→e+1)` for every commit, including commits that add people. People who join at epoch `j` receive `H(j)` from the exporter and walk the chain back to the first epoch, or to the last break.
- **`Deny`:** for a commit that adds a person (or a new device of a person who was not a member before), the committer does **not** upload `W(e→e+1)`. The chain breaks at the join epoch `j = e+1`. The joiner gets `H(j)` and later keys only.
  - Existing members keep the pre-break keys they already hold.
  - For their future devices, existing members keep the pre-break keys through **archive entries in their own account group** ([02](02-device-group.md)): each member's device seals `H(e)` for the last epoch before the break into its account archive.

Adding a further device of a person who is already a member is not a "join" for this rule. The new device receives that space's earlier keys through its own account archive, never through a chain the other members can see.

### Item keys

Single-shot items are sealed with an item key derived from the space's epoch history key `H(e)`:

```
enum {
    mail(1),
    file(2),
    doc_update(3),
    chat(4),
    calendar(5),
    contact(6),
} ContentType;

struct {
    uint16 version_tag = PROTOCOL_VERSION;
    uint16 suite = GOTTHARD_SUITE;
    opaque space[32];
    uint64 epoch;
    opaque item[16];
    uint32 item_version;
    ContentType content_type;
} ItemHeader;

struct {
    opaque label<V> = "gotthard/v1/item";
    ItemHeader header;
} ItemKeyInfo;

struct {
    ItemHeader header;
    opaque nonce[12];
    opaque ct<V>;
} SealedItem;
```

- **Key derivation:** `K_item = HKDF-Expand(H(epoch), tls(ItemKeyInfo), Nk)` (`Nk = 16`). `ItemKeyInfo` puts the length-prefixed label before `ItemHeader` (which begins with `uint16 version_tag = PROTOCOL_VERSION`, matching overview §5). `K_item` is used exclusively as a single-shot AEAD key and is never reused as an HKDF PRK for chunked sealing ([06](06-chunked-sealing.md)).
- **Single-shot vs chunked exclusivity:** a given item revision `(space, epoch, item, item_version, content_type)` is sealed either as a single-shot item (this section) or as a chunked object ([06](06-chunked-sealing.md)), never both. The sealing primitives alone cannot prevent a publisher from sealing the same revision twice (just as they cannot prevent two single-shot seals of the same revision); the publication layer (the S1 item store) owns the "one object per revision" invariant. The trusted item reference (the publisher-signed item metadata) carries `format ∈ {single_shot, chunked}` and, for `chunked`, the `object_id`, so one reference names exactly one object per revision. The primitives guarantee cryptographic domain separation (`gotthard/v1/item` vs `gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`), and given a trusted item reference, single-shot and chunked readers refuse any object whose format or `object_id` differs.
- **AEAD:** `ct = AEAD(K_item, nonce, padded_plaintext, tls(ItemHeader))`, where `nonce` is 12 random bytes from the provider RNG and the associated data is `tls(ItemHeader)`.
- **Version and suite checks:** all single-shot openers check `header.version_tag` (`UnsupportedVersion`) and `header.suite` (`UnsupportedSuite`) before looking up the history key. Both `open_item_with_ref` and `open_item_version` require the caller's authenticated format to be `ItemFormat::SingleShot` and the revision to match. The full-reference opener also checks epoch and content type. A reference mismatch returns `ItemOpenFailed`.
- **Single-shot size cap:** single-shot `seal_item` accepts plaintext of at most `983_039` bytes. This leaves one delimiter byte in the 960 KiB bucket and room for the header, nonce, length and tag under the 1 MiB wire limit. Larger inputs return `LimitExceeded { what: "item" }` and require chunked sealing (A10).
- **Authenticated padding (A4):** before encryption, pad the plaintext with ISO/IEC 7816-4 padding: append `0x80` followed by `0x00` bytes up to the smallest bucket that fits `plaintext.len() + 1`. The buckets are **256 B, 1 KiB, 4 KiB, 16 KiB, 64 KiB**, and above 64 KiB the **next multiple of 64 KiB**. Padding sits inside the AEAD ciphertext (so it is authenticated and `ItemHeader` carries no length). `open_item` checks that the decrypted buffer has a valid bucket length, strips trailing `0x00` bytes and the mandatory `0x80` delimiter, verifies the stripped length maps canonically to that bucket (and fits the single-shot cap), and rejects any bad padding with `ItemOpenFailed` without revealing whether key lookup, AEAD verification, or padding failed. (Index segments in [04](04-index-segment.md) are specified separately; item padding lives here.)

### Authorship signatures (Q1.7 resolved)

**Draft for Ryan (GOT-42).** Every authored object carries a signature by its author device's roster and MLS signature key (Ed25519) under `gotthard/v1/item-sig` (G0 decision 4, GOT-42 G1).

```
enum { item(1), chunked_object(2), history_wrap(3), archive_entry(4), (255) } SignedKind;

struct {
    opaque label<V> = "gotthard/v1/item-sig";
    uint16 version = PROTOCOL_VERSION;
    SignedKind kind;
    opaque account[32];
    opaque device[16];
    uint64 roster_version;   /* a roster version of `account` that lists the key */
    opaque object_aad<V>;    /* the object's exact AAD (item header, ChunkObjectCommitment, wrap AAD, archive AAD) */
    opaque ct_hash[32];      /* Hash(nonce ‖ ciphertext); for chunked objects the Merkle root, see 06 */
} AuthorSigInput;

struct { opaque account[32]; opaque device[16]; uint64 roster_version; opaque sig<V>; } AuthorSig;
```

- `sig = Sign(device_sk, AuthorSigInput)`. The object hash `ObjectHash = Hash(AuthorSigInput)` names the object in removal seals ([02](02-device-group.md#removal-seals-got-42-g5)).
- **Verify before decrypt, in this order.** This is the core's job, on every opener (`open_item*`, chunked open, `unwrap_chain`, archive open), never the app's.
  1. Parse the object and its `AuthorSig` exactly (`Codec`).
  2. Look up `(account, device, signature key)` in the author account's authenticated roster chain at `roster_version`. A version must not be ahead of the reader's effective tip, and at most `MAX_HISTORY_WALK` (4,096) versions back. An unknown account, device or version gives `AuthorUnknown`.
  3. Check that `account` is a member of the space. "Member" means the account had a leaf in the space at the object's epoch: from the reader's own epoch record, or, for epochs reached only through history, from the space's authenticated membership record that readers keep for each account (`first_epoch`, `last_epoch` from Add and Remove commits). Otherwise `AuthorUnknown`.
  4. Verify the signature (`AuthorSignatureInvalid`).
  5. If the device is no longer in the account's effective roster, check coverage by its removal seal (`AuthorNotCovered`, or hold the object, 02 Q2.16).
  6. Only then run the AEAD.
- **Never authors:** recovery signers and tenant signers.
- Wraps carry an `AuthorSig` (`kind = history_wrap`) by the committer, or by the repairing member (Q1.2). Under Q1.2, a wrap with an invalid signature counts as one that does not open. Two validly signed wraps for the same edge that yield different values are a fork.
- Failures are errors (`AuthorSignatureInvalid`, `AuthorUnknown`, `AuthorNotCovered`; when building a seal, `RemovalSealNotEscrowed`, 02 Q2.16), not events, because they come from unauthenticated input (overview §8).

## Security goals (malicious server)

Against a server that drops, replays, reorders, forges and substitutes everything it stores:

1. **No history key for the server.** The server learns no `H(e)`, `K_wrap` or `K_item`.
2. **Removed members learn nothing new.** A person removed in the commit that creates epoch `r` learns no `H(e)` for any `e ≥ r`. The wraps `W(e→e+1)` for `e+1 ≥ r` are sealed under keys the removed person cannot derive.
3. **`Deny` keeps history from joiners.** A person who joins at epoch `j` in a `Deny` space learns no `H(e)` for any `e < j`, from honest members' wraps or from the server.
4. **No substituted history keys or forged objects.** **Draft for Ryan (GOT-42).** A device accepts `H(e)` from a wrap, an item, a chunked object or an archive entry only if it carries a valid author signature ([Authorship signatures](#authorship-signatures-q17-resolved)) and opens with the expected associated data. This holds against any party without the author's device key, including the server, a recovery-code holder and a share-link holder. A genuine device of a member account can still sign backdated objects into epochs whose keys it holds, until its removal seal covers it; after removal, only objects in its seal are accepted.
5. **No cross-use.** History keys, wrap keys and item keys of different spaces, epochs or purposes are separated by `space_id`, the epochs and distinct labels.

## Non-goals

- **Forward secrecy for history.** This is deliberate: a device that holds a current `H(e)` can open every earlier epoch back to the last break. A compromised member device therefore exposes the whole readable history of its spaces. MLS still gives post-compromise security for later epochs.
- **A malicious member under `Deny`.** A member can always upload a wrap across a break, or simply forward content. `Deny` is enforced by honest members' clients, not against them.
- **Availability.** The server can withhold or delete wraps. That shows as missing history, never as wrong history.
- **Hiding metadata.** The server sees how many epochs a space has, when wraps are uploaded, and their sizes.
- **Fine-grained access to history** (per item or per date). The rule is per space.
- **Backdating by a genuine device before its removal.** **Draft for Ryan (GOT-42).** A device of a member account that holds `H(e)` can sign new objects claiming epoch `e`. These are attributable to that device. Once the device is removed, objects not covered by its removal seal are rejected ([02](02-device-group.md#removal-seals-got-42-g5)). Objects it signed and that a sealing device had accepted stay valid.

## Open questions

- **Q1.1 Nonces.** `K_wrap(e→e+1)` is meant for one plaintext, but more than one member may upload a wrap for the same pair (Q1.2). **Recommendation:** a fresh random 12-byte nonce for every wrap and every item encryption (overview O3).
- **Q1.2 Missing or bad wraps.** The committer may go offline before uploading, and the server may store garbage. **Recommendation:** any member device that holds both `H(e)` and `H(e+1)` and finds `W(e→e+1)` missing or failing uploads a fresh one. A wrap that fails to open on a visited edge (for example from a losing concurrent commit branch) is skipped when another candidate on that edge opens cleanly, and may be reported in the security overview. Readers still check every candidate on the edge rather than stopping at the first that opens: two wraps for the same `(e, e+1)` that both open but yield different values are a fork, and the reader raises an alarm and uses neither. Only a past member of `e+1` can produce such a pair (goal 4). The authorship check also applies when only one candidate is available (Q1.7). Under `Deny`, no device ever uploads a wrap across a join epoch: a wrap-repair step must refuse `Deny` break edges, and receivers must compute and retain break epochs before any repair path is enabled.
- **Q1.3 Where the rule lives.** The rule must be agreed by all members and changed only through the group. **Recommendation:** a GroupContext extension of the space group, so that every change is a commit that all members see and the server cannot alter. Its encoding joins the overview at G0.
- **Q1.4 Changing the rule.** If a space switches from `Deny` to `Allow`, may members upload wraps across past breaks, giving earlier joiners history from before their join? **Recommendation:** no. A switch applies from the next epoch only; past breaks stay broken.
- **Q1.5 Item key info.** Decision for review. Use the 16-byte random `ItemId` and a separate `uint32 item_version`. The writer assigns a fresh version for each revision of an item. The entire header enters both the HKDF info and the AEAD associated data, so a key shared for one version cannot decrypt another version in the same epoch. Detecting rollback to an older authentic revision requires a trusted version reference—supplied from an authenticated source such as the [04](04-index-segment.md) manifest or an MLS announcement, never from an untrusted server listing—checked for exact equality via `open_item_with_ref` (preferred, binding the full `TrustedItemRef` including epoch and content type) or `open_item_version` with the authenticated format and revision.
- **Q1.6 Suite migration (MLS ReInit).** ReInit creates a new group with a new `space_id` and epoch 0, so the chain stops. **Recommendation:** no cross-group wrap (that would be a new construction). Members carry the old group's last `H(e)` into their account archives ([02](02-device-group.md)) and reach old content through it.
- **Q1.7 Authorship of wraps and items. Resolved (GOT-42):** see [Authorship signatures](#authorship-signatures-q17-resolved). It replaces the membership-digest chain with seal-at-removal (GOT-42 G5).

## Model

ProVerif model: `models/proverif/history_keys.pv` (Task 3).

Abstraction: MLS is an oracle that gives the epoch exporter only to that epoch's members. HKDF and AEAD are ideal functions. The attacker owns the network and the server, and can be a removed member.

Queries it must prove:

- `query attacker(H_removed_after)` is false: a removed member never learns a history key of an epoch after their removal.
- Under `Deny`, `query attacker(H_before_join)` is false toward the joiner: a person who joins under `Deny` never learns a history key from before their join.
- Sanity (must report `is false` for `not event(...)`, so the model is not vacuous): `event(MemberReadsFirstEpoch)` is reachable, meaning a member who joined later under `Allow` reads the first epoch.

Not modelled in S0: goal 4 as a separate correspondence (it follows from the ideal AEAD), and the rule's storage (Q1.3).
