# 01 History keys for new members

Status: **draft v0.1, G0 approved 2026-12-12.** Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0). Shared rules (threat model, suite, encoding, labels, the meaning of `‖`) are in [00-overview.md](00-overview.md).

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

A space uses a fresh 32-byte MLS group ID from the provider RNG. Its GroupContext carries private-use extensions `0xF0A1` (`SpaceRule`) and, under the space-permissions draft below (**draft for Ryan**), `0xF0A2` (`SpacePolicy`) in `RequiredCapabilities` (exact set `[0xF0A1, 0xF0A2]`, plus `0xF0A3` on migrated groups). The `0xF0A1` payload is one byte, `0x01` for `Allow` (family default) or `0x00` for `Deny`. Reject a missing or malformed rule or policy. Change either extension only by an authenticated MLS commit.

Check admission against the receiver's authenticated [roster views](02-device-group.md#accepting-roster-version-n1) at local time. Match the credential's account and device ID and the leaf signature key together. A device in cool-off is effective. A key found only in the pending successor gives `PendingDevice`. An unlisted key gives `KeyNotInRoster` and a missing account gives `UnknownAccount`.

- Adding a person requires one KeyPackage per effective device. When syncing an existing person, retain matching leaves, add new devices and remove dropped leaves in the same commit. For accounts receiving Adds, the resulting leaves must cover the effective roster exactly once or admission fails with `IncompleteDeviceSet`.
- A Welcome recipient checks its own identity and requires the leaves of each represented account to match its effective roster exactly once per device. A member receiving a private commit or application message checks the sender against the effective roster. A member update path must preserve the sender's identity and signature key.
- **Draft for Ryan. Expired key packages.** A device never adds an expired key package, and it does not enter a group through an invitation to its own expired one. It does not check the lifetimes of other leaves when it joins, joins again or recovers. A member that never came online keeps its expired package in the tree, and that must not keep others out. RFC 9420 (section 7.3) requires the check only from the sender and recommends it to the receiver. The roster decides whose keys are valid. An invitation to a group that still contains a device removed from its owner's roster is refused. Joining again from outside is not: it also accepts devices from earlier rosters, because the group may still contain them until a member removes them. The lifetime was no protection against this. Such a device can read new messages until then, whether or not somebody joins again. These checks still apply: the device that joins again must be in the current roster, and so must the signer of the GroupInfo (after a recovery, the roster just before it also counts for a signer of the same account). Members that know the current roster refuse every message and commit from the removed device. Account recovery accepts such devices in the account group in the same way and removes them in a second commit right after joining. What is lost: the new device no longer notices that a dishonest inviter added a package that had already expired.
- **Draft for Ryan. Commits that arrive late.** A member does not check the lifetimes of key packages that a received commit adds. Only the member that makes the commit checks them. A device that was offline may process the commit after the package expired, and it must reach the same result as the devices that were online. A local clock cannot tell when the commit was made, so no receiver uses one for this check. **Remaining harm:** a dishonest member can add a device that is on the current roster with an expired package, and all members accept it. That device refuses the invitation, so a silent leaf stays until a member removes it or the device joins again from outside. If somebody has stolen the private keys of that old package, they can read the group through this leaf until it is removed or renewed, even after the dishonest member has left. They cannot send without the device's signature key. The same is possible with a stolen package that has not expired. In spaces that share history, they can also open older content that this history reaches. An honest member with a wrong clock can cause the same, and the members get no notice. **The invited device** does not enter through this invitation. In a space it can join again from outside, or a member removes it and invites it again. In the account group it must be removed and paired again. The same applies to a package that is not valid yet, until it becomes valid.
- **Draft for Ryan. Deleting expired key packages.** To limit the window in which a stolen device state or future snapshot still holds private keys for expired, unused key packages, a device deletes each unused `KeyPackageBundle` (init private key and leaf encryption private key) from MLS storage once **the device's own local wall clock** reaches `not_after + KEY_PACKAGE_DELETE_GRACE_SECS` (24 hours). Unlike two-clock waits, this check uses the device's own wall clock alone — never the server's clock. Do not call it concurrently while an invitation (`Space::join` or `Account::join`) is in progress, because welcome staging removes the package and restores it on refusal. The app passes the `KeyPackageRef` list of packages it published (no snapshot format change), following four list rules: (1) save each reference to the app's list and then the device state, both before publishing the package; (2) after each call, save a new device snapshot, then withdraw the packages in `deleted` and in `absent` from the delivery server, and only then drop them from the list; after a crash or while offline, keep the references and repeat the call; (3) any package missing from the list keeps its private keys indefinitely with no warning from the core; (4) because OpenMLS's storage interface cannot list packages, a lost list is rebuilt by the platform enumerating its own storage backend (references from the server are also safe to pass because only this device's own expired packages are deleted, though the server can omit entries). Joining a group already moves the leaf key into per-group MLS state and deletes the bundle, and the device signature key lives outside MLS storage, so pruning never touches active memberships or the signature key. Older snapshots saved before deletion still contain the bundle until overwritten or discarded. Without the withdrawal, honest members keep claiming deleted packages (which remain valid to other members for up to 84 days and would leave unreachable silent leaves). The app withdraws by reference, because the package itself is gone after the deletion; the server can compute the reference. When a device gets a new identity, the app itself deletes the old identity's key packages from storage (the signature key in the stored package shows whose it is), because the function skips them without reporting them. If the device clock jumps ahead and prunes all unused packages, existing groups keep working; once the clock is corrected, the device withdraws or replaces the deleted packages on the server and publishes fresh ones with no roster change or re-pairing (any silent leaf already added under a deleted package is recovered via external rejoin or remove-and-reinvite).
- **Draft for Ryan. Damaged invitations.** **Rule:** before a new device stores anything or uses up its key package, it must hold the private key of its leaf and of every node above it that has a key, except the nodes that list the leaf as unmerged (RFC 9420, sections 4.2 and 12.4.3.1). The others encrypt to exactly these keys. The device therefore checks one thing: its leaf in the tree is exactly the leaf of the key package that opened the Welcome, and every other such node is at or above the lowest common ancestor with the signer of the GroupInfo, where the path secret starts. Otherwise it refuses with `WelcomeDamaged`, stores nothing and keeps its key package, so the original Welcome still works. This matters because every member knows the joiner secret of a commit and can sign a GroupInfo. Together with the server a member can leave out the path secret, give only the one for a higher node, or seal the secrets to another key package of the same device. MLS alone accepts all three. The device cannot tell who changed the Welcome. **Limit:** the server can keep withholding the original. Then only an invitation over another server or a new one helps.
- Only an external commit can use a public handshake. The joining device must be effective, otherwise return `ExternalJoinNotAllowed`. **Draft for Ryan:** it must also replace its own leaf, or every leaf in the pre-commit group must belong to its account. Otherwise return `ExternalJoinNotAllowed` too, and a member has to add it. Example: Anna's laptop takes her stolen phone out of a space with Bob. Bob doesn't have her new device list yet, so for him the phone still counts. Without this rule it could let itself back in. The check needs only the group, so all members get the same result. It doesn't stop Bob from adding the phone himself while he doesn't know about its removal. Count the joining leaf and retained leaves together. They must cover that account’s effective roster exactly once per device, as for Adds.
- Check the staged commit before merging. Rejection preserves the epoch, membership, pending commit and receive ratchet. Removing a person removes all their leaves.

#### Space permissions, roles and group-change authority (`0xF0A2`, draft for Ryan)

> **Draft for Ryan (space permissions, P1–P7, D5).** This section replaces the pre-permissions "any current member may add, remove or change the history rule" rule with capability-based roles stored in GroupContext extension `0xF0A2`. Read access stays all-or-nothing per MLS group; finer read boundaries use a sub-space.

##### `0xF0A2 SpacePolicy` wire format and defaults

```text
opaque Hash32[32];

struct {
    opaque kind<V>;              /* empty = "*"; 1-byte ContentType (1..=6) for built-in kinds; <= MAX_CONTENT_KIND_BYTES (64) */
    uint8 ops;                   /* bitmask of ContentOps */
} ContentRule;

struct {
    uint16 role_id;              /* 1=owner, 2=admin, 3=member, 4=guest, >=5 custom */
    opaque name<V>;              /* UTF-8; at most MAX_ROLE_NAME_BYTES (64) */
    uint64 group_caps;           /* bitmask of GroupCaps */
    ContentRule content<V>;      /* at most MAX_CONTENT_RULES_PER_ROLE (32), unique kind per role */
} RoleDef;

struct {
    uint8 subject_kind;          /* account(1): 32-byte AccountId; agent_device(2): 16-byte DeviceId */
    opaque subject<V>;
    uint16 role_id;
    optional<uint64> expires_at;       /* mandatory when subject_kind == agent_device(2) */
    optional<uint64> since_policy_seq; /* policy_seq at join (survives ReInit, I4); required for member accounts when auto_promote == 1 */
} Assignment;

struct {
    opaque tenant_id[32];
    opaque signature_key<V>;     /* Ed25519 public key (32 bytes, validated) */
} TenantAnchor;

enum { tenant_appointment(1), auto_promote(2), (255) } TakeoverKind;

struct {
    TakeoverKind kind;
    opaque target[32];           /* AccountId */
    uint16 role_id;              /* admin(2) for P3; owner(1) for P4 */
    uint64 policy_seq;           /* policy_seq at proposal */
    optional<Hash32> log_hash;   /* tenant Change log entry hash for P3; None for P4 */
} PendingTakeover;

struct {
    uint16 policy_version;       /* 1 for this draft */
    uint64 policy_seq;           /* 0 at creation; +1 strictly on every 0xF0A2 change; preserved across ReInit */
    RoleDef roles<V>;            /* 1..=MAX_ROLES (32), unique role_id */
    uint16 default_role;         /* must name a role in roles (default: member(3)) */
    Assignment assignments<V>;   /* at most MAX_GROUP_LEAVES (4,096), unique subject */
    uint8 members_manage;        /* 0 or 1 (P1); owner-only via role.define */
    uint8 auto_promote;          /* 0 or 1 (P4); default 0; owner-only via role.define */
    optional<TenantAnchor> tenant;    /* Some = business space; None = family space (I3) */
    optional<PendingTakeover> pending;/* active 72 h P3/P4 notice */
} SpacePolicy;
```

- **Group-change capability bits (`GroupCaps: uint64`):**
  - bit 0 (`1 << 0`): `member.add` — add a person or agent device; ceiling: assigned role's capabilities MUST be a subset (`<=`) of the actor's.
  - bit 1 (`1 << 1`): `member.remove` — remove another person or agent device; ceiling: target's capabilities MUST be a subset (`<=`) of the actor's.
  - bit 2 (`1 << 2`): `role.assign` — change a member's role assignment, subject to both ceilings (both old and new role capabilities `<=` actor's).
  - bit 3 (`1 << 3`): `role.define` — create or edit custom roles (and non-`owner` defaults) within the actor's own capability set, and toggle `members_manage` (P1) or `auto_promote` (P4). `owner` (`role_id = 1`) is immutable.
  - bit 4 (`1 << 4`): `rule.history` — change `0xF0A1` (`Allow`/`Deny`), effective from the next epoch only (Q1.4).
  - bit 5 (`1 << 5`): `space.settings` — space name, label floor, default guest expiry.
  - bit 6 (`1 << 6`): `space.migrate` — MLS ReInit suite migration and C3 `HistoryBridge` creation/repair (D5).
  - bit 7 (`1 << 7`): `space.close` — archive or delete the space.
  - bit 8 (`1 << 8`): `share.outside` — create share links or external item grants ([05](05-share-links.md)), subject to label checks.
- **Content operation bits (`ContentOps: uint8`):**
  - bit 0 (`1 << 0`): `create`; bit 1 (`1 << 1`): `update.own`; bit 2 (`1 << 2`): `update.any`; bit 3 (`1 << 3`): `delete.own`; bit 4 (`1 << 4`): `delete.any`; bit 5 (`1 << 5`): `annotate`.
- **Content kind selector encoding (I5, draft for Ryan):**
  - Empty `kind` (`len == 0`) means `"*"` (wildcard matching all recognised content types).
  - Each built-in `ContentType` (`mail(1)` through `contact(6)`) is encoded as the exact 1-byte selector `[uint8(ContentType)]` (`[0x01]`..`[0x06]`).
  - Any other non-empty byte sequence (up to `MAX_CONTENT_KIND_BYTES = 64`) is an unrecognised future selector: preserved byte-for-byte on re-encode, included in ceiling checks, and treated as **not granted** (fail closed) on older clients. Duplicate `kind` selectors within a single `RoleDef` are rejected (`Codec`).
- **Default roles:**
  - `owner(1)`: all `GroupCaps` (`0..=8`), `*`: all `ContentOps` (`0..=5`). Immutable.
  - `admin(2)`: `member.add`, `member.remove`, `role.assign`, `rule.history`, `space.settings`, `space.migrate`, `share.outside` (no `role.define`, no `space.close`); `*`: all `ContentOps` (`0..=5`).
  - `member(3)`: wire-encoded `group_caps` holds **`share.outside` (`1 << 8`) only** (m1). When `members_manage == 1` (P1; defaults to `1` in family spaces and `0` in business spaces), `effective_caps` dynamically adds `member.add` and `member.remove` to `member(3)` without rewriting its wire `group_caps`; ceilings still restrict members to managing members and guests only. Content: `*`: `create`, `update.own`, `delete.own`, `annotate`.
  - `guest(4)`: no `GroupCaps`; no `ContentOps` (`ops = 0`, P6: guests cannot `annotate` by default; owners with `role.define` may grant `annotate` on `guest` or a custom role).
- **Subset ceiling definition (m2, draft for Ryan):** a role `sub` is within an actor's ceiling `sup` (`sub <= sup`) iff **both** hold:
  1. `sub.effective_group_caps` is a bitwise subset of `sup.effective_group_caps` across the **full raw `uint64`** (`(sub & sup) == sub`, including unknown bits); and
  2. for every `ContentRule(k, sub_ops)` in `sub.content`, `sub_ops` is a bitwise subset across the **full raw `uint8`** (including unknown bits) of `sup`'s effective ops for selector `k`, where `sup`'s effective ops for `k == ""` (`"*"`) is `sup`'s wildcard rule ops only, and for non-empty `k` is `sup`'s wildcard ops OR `sup`'s exact rule ops for `k`.
  Violation fails with `PermissionDenied(CeilingExceeded)`.
- **Unknown bits and kinds:** unrecognized `GroupCaps` bits, `ContentOps` bits, and `ContentRule.kind` selectors are treated as **not granted** on older clients, compared across the full raw `uint64`/`uint8` bitmask for subset ceilings above so unknown capabilities cannot be silently escalated, and preserved byte-for-byte when re-encoding `SpacePolicy`.
- **Business vs. family encoding (I3, draft for Ryan):** a space is a business space iff `SpacePolicy.tenant` is `Some(TenantAnchor)` and a family space iff `tenant` is `None`. Ordinary policy diffs MUST reject adding a `TenantAnchor` to a family space or modifying/removing an existing `TenantAnchor` directly (`PermissionDenied(InvalidPolicyDiff)`); rotating an existing `Some(TenantAnchor)` uses the chained `TenantAnchorRotation` flow in [03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan). (Family spaces never convert to business spaces via a policy diff.)
- **Only non-default assignments are listed**, except when `auto_promote == 1`, where **every** current account with an MLS leaf in the space (including owners, admins, members, and guests) MUST be listed with its `since_policy_seq` (I4: `policy_seq` at join, which survives ReInit monotonically unlike epoch) so "longest-standing" is agreed and well-defined across all non-owner accounts. **Join-counter rule (I4, draft for Ryan):**
  - When `auto_promote` is switched from `0` to `1`, every existing live account's `since_policy_seq` MUST equal that commit's new `policy_seq` (ties broken by lowest `account_id`).
  - For any account newly added while `auto_promote == 1`, its `since_policy_seq` MUST equal the admitting commit's new `policy_seq`. Receivers verify this deterministically and reject backdated or mismatched values with `PermissionDenied(InvalidPolicyDiff)`.
  - Once set, an account's `since_policy_seq` is immutable while `auto_promote == 1` (`PermissionDenied(InvalidPolicyDiff)`).

##### Group-change admission, hygiene, invariants, P2, P4, P7 and cool-off

- **Pre-commit capability check and post-commit invariants:** every proposal in a commit (inline or by reference) is checked against the committer's effective capabilities in the **pre-commit** `SpacePolicy`. A GroupContextExtensions proposal MUST keep the exact extension type set and `RequiredCapabilities` created for the space; changing `0xF0A1` requires `rule.history`; changing `0xF0A2` is checked as a diff with `new.policy_seq == old.policy_seq + 1`. Invariants are checked on the **post-commit** state; rejection preserves the epoch.
- **Last-owner invariant and dormant assignments:** reject any commit whose post-commit `SpacePolicy` has zero `owner` assignments (covering removal, demotion and self-leave unless the same commit names another owner). When hygiene removes all leaves of an account (device loss or recovery in progress), its assignment remains **dormant** in `SpacePolicy` and is automatically restored when a recovered device rejoins via device sync; only `member.remove` or self-leave clears an assignment.
- **Combined commit `authenticated_data` (`SpaceCommitAad`, I2, draft for Ryan):** MLS provides one opaque `authenticated_data` field per commit, while removing an owner triggers both P2 (`OwnerRemovalRecord` commitment) and P5 (`DemotionFrontier`). A space commit that removes an owner or removes/demotes any account MUST encode `authenticated_data` as one exact-consumption TLS struct (and commits with neither leave `authenticated_data` empty):
  ```text
  struct {
      opaque removed_owner[32];    /* AccountId */
      opaque record_hash[32];      /* ObjectHash = Hash(AuthorSigInput) of OwnerRemovalRecord */
  } OwnerRemovalCommitment;

  struct {
      OwnerRemovalCommitment owner_removals<V>; /* strictly ascending removed_owner; <= MAX_SPACE_ACCOUNTS */
      DemotionFrontiers frontiers;              /* strictly ascending account; <= MAX_SPACE_ACCOUNTS */
  } SpaceCommitAad;
  ```
- **Equal owners and P2 durable owner-removal record (I2, draft for Ryan):** owners are equal (`member.remove` ceiling is `<=`), so any owner may remove another owner while at least one owner remains. Every commit that removes an `owner` MUST:
  1. construct a signed `OwnerRemovalRecord` before staging the commit (independent of the new epoch's history key `H(epoch)`):
     ```text
     struct {
         uint16 version_tag = PROTOCOL_VERSION;
         opaque space[32];
         uint64 epoch;             /* the removal commit's new epoch */
         opaque removed_owner[32]; /* AccountId */
         opaque removed_by[32];    /* AccountId */
     } OwnerRemovalTBS;

     struct {
         OwnerRemovalTBS tbs;
         AuthorSig author;         /* SignedKind = owner_removal(6) under gotthard/v1/item-sig (Q-P2) */
     } OwnerRemovalRecord;
     ```
     with `AuthorSigInput` fields `kind = owner_removal(6)`, `object_aad = tls(OwnerRemovalTBS)`, and `ct_hash = Hash(tls(OwnerRemovalTBS))`. Its commitment hash is `record_hash = ObjectHash = Hash(AuthorSigInput)`;
  2. carry `(removed_owner, record_hash)` inside `SpaceCommitAad.owner_removals` in the removal commit's MLS `authenticated_data`; and
  3. after merging the commit and deriving `H(epoch)`, seal `tls(OwnerRemovalRecord)` as an encrypted space-history item in `epoch` so metadata stays hidden from the server (D-021).
  - **Pre-merge verification (deterministic):** every receiver (including the removed owner) decodes `SpaceCommitAad` exactly before merging and verifies that `owner_removals` is strictly ordered by `removed_owner` and matches the exact set of `owner` accounts removed by the commit (rejecting missing, extra, out-of-order, or malformed entries with `PermissionDenied(OwnerRemovalRecordInvalid)`), then merges and emits `OwnerRemoved { space, account, by }`.
  - **Post-merge verification (remaining members and late joiners):** remaining members (and late joiners walking `Allow` history) fetch and decrypt the sealed `OwnerRemovalRecord` from epoch `epoch`, verify its `AuthorSig` (`kind = owner_removal(6)`), check `Hash(AuthorSigInput) == record_hash` from the commit's `SpaceCommitAad`, and verify `(space, epoch, removed_owner, removed_by)` match the commit. Because an MLS merge cannot be rolled back, a withheld or invalid record discovered post-merge raises a client audit warning and leaves the record unverified until a valid record matching `record_hash` is fetched.
  - **Removed owner:** the removed owner cannot derive `H(epoch)` for the removal epoch; for the removed owner, the authenticated MLS removal commit together with `SpaceCommitAad.owner_removals` is the sole authenticated evidence triggering `OwnerRemoved`.
- **Hygiene rights (any member, always — no capability required):**
  1. **Self-leave:** removing all leaves of one's own account (unless that would violate the last-owner invariant).
  2. **Device sync for an existing member:** adding devices in that account's effective roster, rejoining after recovery, and external rejoin of one's own account ([02](02-device-group.md)).
  3. **Dropped-device removal (Q2.13):** removing a subset of another account's leaves when each removed `(device_id, signature_key)` pair is already absent from that account's locally effective roster (a pending revocation grants no authority).
  4. **Expired-assignee removal:** removing an assignee whose `expires_at` has passed.
  After an authenticated removal commit passes admission and merges, report one `DevicesRemoved` event per affected account with the space ID, account ID, sorted removed device IDs and committing device ID.
- **Agent devices:** an agent device may hold its own `Assignment` (`subject_kind = agent_device(2)`, 16-byte `DeviceId`, mandatory `expires_at`). An agent device never inherits its person's account role.
- **Definition of "live" owner or admin (proposer-side check, m2/n3/I1, draft for Ryan):** an `owner` or `admin` account is **live** iff it has at least one non-removed device leaf in the space that has committed or sent an authenticated MLS message (a commit or an application message decrypted and verified by the proposing client, including a freshness heartbeat tracked by `GroupActivity`) within `RECOVERY_DELAY_SECS` (72 h).
  - Only an authenticated MLS message from that device counts as activity; server-relayed presence or "last seen" signals NEVER count (n3).
  - The 72 h window is measured with the same local two-clock rule as `PendingTakeover` (local elapsed credit plus local wall time from local first observation, ignoring server timestamps) (n3).
  - An account whose leaves were all removed (dormant assignment) or silent beyond 72 h is not live while keeping its dormant assignment.
  - **Proposer-only liveness (I1, draft for Ryan):** because liveness depends on local message receipt and local clocks, **only the proposing client** checks liveness before staging a P3 or P4 proposal. Receivers NEVER reject a P3/P4 proposal commit on receiver-local liveness (which would fork the MLS group); instead, receivers admit on deterministic agreed group state only, enforce their own `matured()` at activation, and rely on any returning manager's deterministic cancel commit as the safety valve.
- **Optional auto-promotion (P4, Q-P1, I1, I4, draft for Ryan):** when `SpacePolicy.auto_promote == 1` and the proposing client observes no **live** `owner`, any member may propose `PendingTakeover { kind = auto_promote(2), role_id = owner(1), ... }` for the longest-standing member account with at least one current MLS leaf (excluding existing `owner(1)` accounts), ordered deterministically by `min(since_policy_seq, account_id)` (I4: `since_policy_seq` survives ReInit monotonically). Receivers verify deterministically that `auto_promote == 1`, no `pending` is active, `role_id == owner(1)`, no one is removed or demoted, and `target` equals `min(since_policy_seq, account_id)` among non-owner accounts currently holding MLS leaves. Auto-promotion reuses the exact same 72 h two-clock `PendingTakeover` notice, cancel (by any `owner`), and activation flow as P3 ([03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan)), emitting `TakeoverPending`, `TakeoverCancelled`, and `TakeoverActivated`, and preserves dormant owner assignments.
- **Sub-space one-time copy (P7, draft for Ryan):** a sub-space is its own MLS group. At creation it clones the parent's `SpacePolicy` once with `policy_seq = 0`, `pending = None`, and fresh `since_policy_seq = Some(0)` entries (if `auto_promote == 1`; ties among initial sub-space members therefore break purely by lowest `account_id`). Subsequent parent edits do not propagate.
- **Cool-off interaction (draft for Ryan):** during `NEW_DEVICE_COOL_OFF_SECS`, the **sending** client blocks privileged space commits from a newly added device. Receivers do NOT enforce cool-off on incoming commits so all members agree on admission.

##### Content-layer capability enforcement (I5, draft for Ryan)

```text
enum { create(1), update(2), delete(3), annotate(4), (255) } ContentOp;
```

- **Carriage of `ContentOp` (I5, T4 wire decision, draft for Ryan):** in version 2, `ContentOp` is carried as an explicit `uint8 content_op` field in `ItemHeader` (single-shot items below) and `ChunkObjectCommitment` ([06](06-chunked-sealing.md)), so it is authenticated by both AEAD AAD and `AuthorSigInput.object_aad` without multiplying `SignedKind` values. (Alternative for Ryan's T4 review: split `SignedKind` per operation.)
- Every reader checks content capabilities **after** `AuthorSig` verification and **before** AEAD decryption, against the `SpacePolicy` of the epoch the item was **sealed in**:
  1. Resolve the acting subject as `Subject::AgentDevice(author.device)` if present in `SpacePolicy.assignments`, otherwise `Subject::Account(author.account)`.
  2. Encode the item's `ContentType` as its 1-byte selector `[uint8(ContentType)]` (I5), match it against `ContentRule.kind` (exact 1-byte match or empty `"*"` wildcard), and check the required `ContentOps` bit (`create`, `update.own`/`update.any`, `delete.own`/`delete.any`, or `annotate`; P6: guest `annotate` is off by default and owner-grantable).
  3. For `update.own` and `delete.own`, "own" means the `AccountId` that signed revision 1 of the item, so any device of that account keeps ownership.
  4. Unknown operations, unknown kinds, or missing capabilities fail closed (`PermissionDenied(MissingCapability)`). A later demotion does not invalidate an item sealed in an earlier epoch while the author held the capability (subject to the P5 frontier below).

##### P5 privileged-operation frontier and retired-lineage / held-op rules (draft for Ryan)

To bound backdating of privileged content operations (such as `update.any` or `delete.any`) by a removed or demoted member holding past `H(e)`:

```text
struct {
    opaque account[32];
    uint64 cutoff_epoch;       /* pre-commit epoch of the removal/demotion */
    opaque frontier_root[32];  /* spec/02 O3 accumulator root over privileged ObjectHashes */
    uint64 count;              /* exact entry count in the accumulator */
} DemotionFrontier;

struct {
    DemotionFrontier entries<V>; /* strictly ascending account; at most MAX_SPACE_ACCOUNTS (1,024) */
} DemotionFrontiers;
```

- **Reusing the O3 unbounded accumulator (Q-P4, draft for Ryan):** `DemotionFrontier` reuses the [spec/02 O3 accumulator and paged `RemovalManifest`](02-device-group.md#removal-seals-got-42-g5) verbatim, with **no entry cap** and **no recent-epoch window**.
- **Committer and receiver admission:** every commit that removes or demotes one or more accounts (losing any privileged content op, or losing `create`/`annotate` on removal) MUST carry `DemotionFrontiers` inside `SpaceCommitAad` in the commit's MLS `authenticated_data` with one entry per affected account in strictly ascending `account` order (no missing or spurious entries) and `cutoff_epoch == pre_commit_epoch`, and upload the corresponding paged manifest(s). Receivers verify `SpaceCommitAad` before merging and persist the latest frontier per account in [snapshot section 9](07-state-store.md#space-permissions-state-draft-for-ryan).
- **Live-group reader verification:** when verifying a privileged content operation sealed by `account` in epoch `e <= frontier.cutoff_epoch` in a non-retired group, readers require a valid accumulator inclusion proof against `(frontier.frontier_root, frontier.count)` and fail closed with `AuthorNotCovered` on a missing or invalid proof.
- **Retired-lineage rule (m3, n2, draft for Ryan):** once a space migrates and the old group is recorded as retired in [snapshot section 8](07-state-store.md#lineage), `lineage_root` coverage replaces P5 demotion frontiers for that retired group. Mirroring [Coverage after retirement](#coverage-after-retirement), a privileged operation of a retired group is accepted only when it is either:
  - covered by `lineage_root`; or
  - covered by `held_root` **and** by the author account's post-release, device-signed removal seal (built solely from the escrowed pre-loss index, [02](02-device-group.md#removal-seals-got-42-g5)).
- **Held privileged operations at release (n2, m3, decided):** an operation held under Q2.16 is re-checked **at release** against its author's capabilities **at that time**. If the author was demoted or removed since, the operation is rejected fail-closed (`PermissionDenied(MissingCapability)`), in both live and retired groups. Failing closed ensures a release can never revive revoked powers; losing genuine held ops of authors demoted before release is an accepted availability loss.

##### Epoch policy binding for history walkers (Q-P3)

Because GOT-42 G5 replaced `MembershipDigest`, joiners walking `Allow` history need an authenticated binding from each historical epoch `e` to that epoch's `SpacePolicy` in order to evaluate content-layer capabilities. **Decided (Q-P3):** extend v2 `HistoryWrapAAD` / `WrappedHistoryKey` with `opaque from_policy_hash[32]` (`SHA-256(tls(SpacePolicy))` at `from_epoch`), authenticated by both wrap AAD and `AuthorSig`, and cache verified `(epoch -> policy_hash, SpacePolicy)` entries in [snapshot section 9](07-state-store.md#space-permissions-state-draft-for-ryan). Readers reject any historical `SpacePolicy` blob whose digest does not match `from_policy_hash`.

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
- **Local storage.** Devices keep the history keys they hold in their own encrypted state, not on the server. **Draft for Ryan (GOT-41 history walk):** the device snapshot ([07](07-state-store.md)) holds no history keys, so the platform saves the device's own keys and the keys from the account archive itself and restores them before the next walk. **Draft for Ryan (archive dispute):** Save each key with its origin: the device's own, or the signer of its archive entry. The device's own are the keys from its MLS state, from a verified group bridge and the one that the recovery code opens. Otherwise a false archive key would come back as the device's own, and nothing could correct it. A key saved without its origin counts as "signer unknown", never as the device's own, and can be put in doubt like an archive key. Doubt itself isn't saved: the next walk or entry that gives another key raises it again. Without them, the device's own earlier epochs come back only as unconfirmed keys, which it cannot use to repair a wrap.

### Disagreeing wraps

**Draft for Ryan (GOT-41 history walk).** A wrap proves who signed it, not that its key is true. Any member of `e+1`, including a person who joined at `e+1`, can sign a wrap for a false `H(e)`. One false wrap must not close the history for later joiners.

- **Draft for Ryan. Signatures first.** Check the signature and the author of every distinct wrap before it counts towards a limit. This costs one signature check for each distinct wrap supplied. Each verified wrap is opened under every branch at `e+1`, at most 16 times.
- **Draft for Ryan. Accounts with one key.** An account whose wraps for one edge all yield the same key contributes that key, whatever the number of its devices.
- **Draft for Ryan. Accounts with several keys.** Report an account whose wraps for one edge yield different keys as `HistoryKeyConflict`, at most once per account and edge in one walk. Keep its keys, because one stolen device is enough to cause this, but rank them last. Accounts that disagree with each other raise no event.
- **Draft for Ryan. Branches.** Follow each distinct key as its own branch, at most `MAX_WRAP_CANDIDATES_PER_EDGE` per epoch. If there are more, keep them in this order:
  1. keys of accounts with one key, first those of accounts in the group now, then the others, each in ascending account ID order;
  2. keys still held from an earlier walk, in their earlier order, but only the first key of each device. A different key that the device signed for group 1 now counts as its first;
  3. all further held keys, and the new keys of accounts with several keys: one key from each device before a second key from any. For each device, held keys count before new ones.

  So a key from group 3 never takes the place of one from group 1 or 2. A branch with no further wrap ends without stopping the others.
- **Draft for Ryan. The device's own keys win.** A key from the device's own MLS state ends every branch that disagrees with it. No other key replaces it.
- **Draft for Ryan. Archive keys can be wrong.** A key from the account archive counts as known until another entry or the walk gives a different key for its epoch. Then all of them are unconfirmed for good, and the content decides ([02](02-device-group.md#account-archive-entries)). The archive keys of each device form a group, and so do all keys from wraps. On each edge, each group gets one branch in turn until all are in use, so a group never loses a branch to one that already has more. This is the same rule as for [archive entries](02-device-group.md#account-archive-entries).
- **Draft for Ryan. Where a walk begins.** Begin at the nearest known or archive key, also a disputed one, and follow every key held for that epoch. If the epoch still has no key, or the message doesn't open, walk once more from a key of the device's own MLS state above all archive keys, down to the oldest archive key of the space. If wraps are missing or bad on the way, go on from the next older epoch that has keys. This one walk covers every archive key of the space. Do it at most once per space and sync, and again only if there is something new: another wrap, archive key or membership proof, or a wrap that the server listed but didn't hand over. After a restart, do it once more.
- **Draft for Ryan. Unconfirmed keys.** A key from the walk stays marked as unconfirmed, also after an object has opened with it, because the signer of a false wrap can seal objects under the false key. Do not wrap it, archive it or save it. The core releases no bytes of such a key for saving. After a restart, walk again from the saved keys.
- **Draft for Ryan. Opening content.** After the author check, try every key held for the object's epoch. Refuse an object that opens under more than one, since AES-GCM does not commit to its key. Opening an object on one branch does not discard another.
- **Draft for Ryan. Signers.** Each unconfirmed key names the signer of the wrap that contained it and the signer of the first wrap after the last known key. A key held from an earlier walk keeps the names it had then while it stays in group 1 or 2, so nobody can take it over by signing it too. This states who provided the key, not who wrote or checked the content.
- **Draft for Ryan. Paging.** A page visits at most `MAX_HISTORY_WALK` edges and checks at most `MAX_WRAP_SLICE_PER_CALL` signatures, and may end inside an edge. Delivery order and page size do not change the result. The caller limits the total by how much it fetches. It must not cut an edge short, because the true wrap could be among those left out.

**Draft for Ryan. What remains.** In the cases below the reader can still lose the true key on an edge. It then cannot read that epoch or any older one on that path, until a later walk keeps the true key, if necessary in a new chain:

- **The true key was signed by an account with one key.** 16 accounts that rank ahead of it, each with a different single key, push it out. If the signer is in the group now, only other accounts in the group now with lower IDs can do this. If not, any account in the group now can, and so can any other account with a lower ID whose wraps the reader accepts.
- **The true key was signed only by accounts with several keys,** for example because a device of the only honest signer was stolen. It then ranks last. 16 other keys push it out, from accounts with one key or from other devices. Each device has only one key that can rank ahead, so this takes 16 devices or accounts. One stolen device is not enough, even if the server delivers its false keys first and the true wrap in a later walk.
- **The true key is only held from an earlier walk and the server now withholds its wrap.** If it is held under the name of an honest device, it keeps that device's first place, and 16 other devices are needed to drop it. They can all belong to one dishonest member, who then needs about 16 walks. After a restart nothing is held, so the key is missing as long as the server withholds the wrap.
- **The attack that needs the fewest devices: the reader got the true key from a dishonest signer.** A stolen device or a dishonest member signs the true key too, and the server delivers that wrap alone, or it ranks ahead of the honest one. The key is then held under that signer's name and counts as one of its keys. While the server withholds the honest wrap, each new false key of that signer pushes it back by one place. One device needs about 16 walks for this, two about 8, and 16 devices of one member only 2. Once the honest wrap is served again, the key is ranked like any other.
- **The server withholds the true wrap.**

In these cases the person gets no conflict warning if no account shows two keys in one walk. Old content simply does not open.

**Draft for Ryan. In the account group every device wraps again.** After processing a commit of another of the person's devices, a device wraps the previous epoch's key once more under its own signature, and uploads that before its own list of messages and any recovery copy. Without this, a copy made before the committer's list arrived doesn't cover the committer's wrap. After the loss of every device, everything older would stay closed for good. It costs one wrap and one list entry per device and commit. A device doesn't do this while the device list in effect comes from a recovery, so that no recovered device gets older keys early ([Q2.14](02-device-group.md#open-questions)).

**Draft for Ryan.** A current member who holds both known keys can upload a fresh wrap. If its account signed no other key for the edge, the true key moves into the first group, which repairs the second case unless 16 accounts still rank ahead of that member.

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

Every authored object carries a signature by its author device's roster and MLS signature key (Ed25519) under `gotthard/v1/item-sig` (G0 decision 4, GOT-42 G1).

```
enum { item(1), chunked_object(2), history_wrap(3), archive_entry(4), history_bridge(5), owner_removal(6), (255) } SignedKind; /* owner_removal(6): Q-P2 */

struct {
    opaque label<V> = "gotthard/v1/item-sig";
    uint16 version = PROTOCOL_VERSION;
    SignedKind kind;
    opaque account[32];
    opaque device[16];
    uint64 roster_version;   /* a roster version of `account` that lists the key */
    opaque object_aad<V>;    /* the object's exact AAD (item header, ChunkObjectCommitment, wrap AAD, archive AAD or BridgeAAD) */
    opaque ct_hash[32];      /* Hash(nonce ‖ ciphertext); for chunked objects the Merkle root, see 06 */
} AuthorSigInput;

struct { opaque account[32]; opaque device[16]; uint64 roster_version; opaque sig<V>; } AuthorSig;
```

- `sig = Sign(device_sk, AuthorSigInput)`. The object hash `ObjectHash = Hash(AuthorSigInput)` names the object in removal seals ([02](02-device-group.md#removal-seals-got-42-g5)).
- **Verify before decrypt, in this order.** This is the core's job, on every opener (`open_item*`, chunked open, `unwrap_chain`, archive open), never the app's.
  1. Parse the object and its `AuthorSig` exactly (`Codec`).
  2. Look up `(account, device, signature key)` in the author account's authenticated roster chain at `roster_version`. A version must not be ahead of the reader's effective tip, and at most `MAX_HISTORY_WALK` (4,096) versions back for a live group. For a retired group use the verified historical roster chain described under Q1.6. An unknown account, device or version gives `AuthorUnknown`.
  3. Check that `account` is a member of the space. "Member" means the account had a leaf in the space at the object's epoch: from the reader's own epoch record, or, for epochs reached only through history, from the space's authenticated membership record that readers keep for each account (`first_epoch`, `last_epoch` from Add and Remove commits). For a retired group a reader may use the authenticated author table below. Otherwise `AuthorUnknown`.
  4. Verify the signature (`AuthorSignatureInvalid`).
  5. For a retired group apply Q1.6 coverage to every object. For a live group, if the device is no longer in the account's effective roster, check coverage by its removal seal (`AuthorNotCovered`, or hold the object, 02 Q2.16). **Draft for Ryan:** a reader without a proof that fetches the removed device's manifest pages from the server, such as a device that is pairing, checks them against the seal ([02](02-device-group.md#removal-seals-got-42-g5), "Readers"). If the server serves no page set that rebuilds to the seal's root and count, fail with `RemovalManifestUnavailable`. Keep `AuthorNotCovered` for a manifest that matches the seal and leaves the object out.
  6. Only then run the AEAD.
- **Never authors:** recovery signers and tenant signers.
- Wraps carry an `AuthorSig` (`kind = history_wrap`) by the committer, or by the repairing member (Q1.2). Under Q1.2, a wrap with an invalid signature counts as one that does not open. Validly signed wraps for the same edge that yield different values are followed as [branches](#disagreeing-wraps) (Draft for Ryan).
- Failures are errors (`AuthorSignatureInvalid`, `AuthorUnknown`, `AuthorNotCovered`, `RemovalManifestUnavailable`; when building a seal, `RemovalSealNotEscrowed`, 02 Q2.16), not events, because they come from unauthenticated input (overview §8).

### ReInit and cross-group history (Q1.6)

Let `e_r` be the last content-bearing epoch of the predecessor. Once a ReInit proposal is pending, senders stop sealing old-group content. The ReInit commit suspends the predecessor at `e_r + 1`. A late arrival outside the sealed set can be unavailable to future joiners. Each migrated group, including a `Deny` space, carries a mandatory, immutable GroupContext extension `0xF0A3` (Lineage).

#### Agreed migration

1. Only the ReInit committer proposes the successor. For a space, check its `space.migrate` capability under the predecessor policy at `e_r` and **refuse ReInit while `SpacePolicy.pending` is `Some(...)`** (`PermissionDenied(InvalidPolicyDiff)`, m5 — an active 72 h takeover notice must be cancelled or activated before migrating so its local `first_seen` observation keyed by `space_id` is never lost across ReInit). Authenticate the intended membership under the migration admission rules. For an account group also apply the local recovery guards in [02](02-device-group.md#account-group-migration). Use a fresh 32-byte group ID and an explicitly supported migration pair that meets the local suite and version floors.
2. Commit a single by-value native MLS ReInit proposal in a private commit. Preserve the old extensions, including byte-identical SpacePolicy where present, with one new Lineage (replace an existing Lineage and nest its exact bytes). Every C3 device advertises `0xF0A3` in its leaf capabilities. Include it in the successor's required capabilities, and enforce the extension whitelist on creation, join, external rejoin and staged commits. Preserve the other required capabilities. Later commits must retain the exact Lineage bytes.
3. Before merging, each member takes the proposal from **its own staged commit** (the committer uses its pending commit). Compare the first six Lineage fields below with local predecessor state, including the MLS epoch authenticator at `e_r` and the commitment computed from its own history key. Compare the presence and exact bytes of `prev_lineage` with the old extension. Reject an authenticated parameter mismatch with `SuccessorForkDetected` before suspension. The two roots, ordinary count and author-table digest are the migrator's accountable claims. Differences from a member's accepted history can produce an advisory `LineageMismatch` and do not veto migration.
4. After admission, suspend the predecessor and obtain resumption information using that same proposal. Only the authenticated committer builds the successor, alone at epoch 0. Members resume using the ReInit resumption PSK from the suspended epoch and the **epoch-1 Welcome**. Before adoption verify MLS version, group ID, suite, exact negotiated GroupContext extensions (including **5th check (draft for Ryan, m5):** byte-identical `0xF0A2 SpacePolicy` preserving `policy_seq` so subsequent diffs continue at `policy_seq + 1` with `pending == None`, and **6th check:** deterministic `0xF0A3 Lineage` fields including `old_key_commitment`, rejecting mismatches with `SuccessorForkDetected`), epoch, membership (D4 stragglers keep dormant `SpacePolicy` assignments), and continuity of the committer's credential and signing key under the approved migration pair. Reject an external join into the suspended group. An unrelated Welcome or PSK cannot establish succession.
5. Atomically record one authenticated successor per predecessor with the MLS state ([07](07-state-store.md#lineage)). Replaying the same transition is idempotent. Refuse a conflicting authenticated binding with `SuccessorForkDetected` and retain the first binding. Rejection does not install any new state or reactivate a suspended group. Isolated members may only discover a fork when they later exchange authenticated evidence.

**Draft for Ryan (GOT-41, claims about the account group).** An account group is never upgraded into a space. Refuse an ordinary join or external rejoin whose Lineage names, at any depth, an account group held on this device. The error is `SuccessorForkDetected`, and the invitation is not worth a retry. Store no group and keep the KeyPackage usable. A space that was joined earlier may still carry such a claim. It never blocks this device from reading its own account history or opening its account archive entries. Only an upgrade of the account group itself can retire it.

Only an upgrade this device accepted through ReInit can retire a space it holds. Another group’s claim cannot retire it, even if the predecessor epoch, authenticator and key commitment match. This holds after a restart and in either order of joining the groups.

**Draft for Ryan (GOT-41 C3).** A verified bridge gives access to history only through its own group. It never retires a space. A device that opened history through a bridge while its own predecessor is suspended keeps that predecessor closed and in the saved inventory. After removal from a space, another group’s claim cannot block reads of the epochs the device held there. Refuse a new group that reuses the ID of a space this device has retired.

**Draft for Ryan (GOT-41, reserved upgrade target).** These rules cover space upgrades, not account-group upgrades.

- **Reservation.** When a device accepts a ReInit and suspends the predecessor, it reserves the successor's group ID for that upgrade. Proposing a ReInit reserves nothing. While the reservation stands, refuse an ordinary join or an external rejoin under that ID, and refuse any other ReInit that names it. The error is `SuccessorForkDetected`, and the invitation is not worth a retry. Only the migration path in step 4 can store that group. This also refuses a later invitation to the real successor.
- **End of the reservation.** It ends when the successor is installed, or when an ordinary commit by this device wins at the same predecessor epoch. Once the predecessor is suspended, a commit received from another member cannot end it. It is not saved. Rebuild it on restore from each accepted transition that has no recorded successor ([07](07-state-store.md#lineage)).
- **Active predecessor first.** Refuse an otherwise admissible ordinary join or external rejoin whose Lineage names, as its direct predecessor, a space that is still active on this device. The error is `PredecessorUpgradePending`. Retry after this device has processed the upgrade of that space, or is no longer a member of it. A deeper ancestor does not count. A space the device has left does not count.
- **Check before storing.** Check the ID at the start and again directly before the group is stored, and refuse if a group with that ID is already stored. An upgrade may have taken the ID in between. A client makes one such call at a time for each device.
- **Refusal.** Both refusals store no group and remove nothing. The KeyPackage stays usable. A client must continue with its other messages after either one, limit how many invitations it keeps for a retry, both in total and for each named space, and publish a new KeyPackage.
- **The real Welcome.** An ordinary join cannot open the epoch-1 Welcome, because it needs the resumption secret, and returns a general MLS error. Nothing is lost, and the Welcome stays usable. A client must offer a Welcome to a waiting upgrade before it tries an ordinary join, and must keep one that arrives before the ReInit.
- **Not covered.** If the committing device is lost after its ReInit is accepted and before the epoch-1 Welcome is delivered, the other members still wait. The same holds for one member whose original Welcome is lost: adding that device to the successor again does not help. The committer must be able to send the original Welcome again. A safe way back for a waiting device must exist before space upgrades are switched on.
- **Still open: an invitation that arrives first.** The reservation starts only when the device accepts the ReInit. A hostile group joined earlier under the same ID, without naming a predecessor, still blocks the upgrade on that device: the ReInit is refused, and the device stays behind in the old space. No data is lost. This rule does not close that attack.

#### Encoding and opening

```
struct {
    opaque old_space[32];
    uint64 old_last_epoch;
    uint16 old_suite;
    uint16 old_protocol_version;
    opaque old_epoch_authenticator[32];
    opaque old_key_commitment[32];
    opaque lineage_root[32];
    uint64 lineage_count;
    opaque held_root[32];
    opaque author_table_hash[32];
    optional<opaque prev_lineage<V>>;
} Lineage;
struct { opaque new_space[32]; Lineage lineage; } BridgeAAD;
struct { BridgeAAD aad; opaque nonce[12]; opaque ct<V>; AuthorSig author; } HistoryBridge;
```

Use overview §5 TLS encoding. An optional starts with uint8 0 (absent) or 1 (present, immediately followed by the value). A vector length is its byte length in minimal MLS variable-length encoding. Decode the previous extension body exactly, without an extension header. Reject trailing bytes, repeated group IDs, more than eight Lineage records on one path (counting the outer record plus nested `prev_lineage` records, so depth 8 is the maximum and a ninth hop is rejected) or more than 4,096 encoded bytes in the outer Lineage including all nested bytes. Check bounds before allocation or descent (`Codec`).

In these formulas `D(ctx)` denotes, in order, TLS `opaque<V>` ASCII label `gotthard/v1/history-bridge`, the successor's uint16 Gotthard protocol version (2 for this contract), and the ASCII context as `opaque<V>`. Concatenate the remaining TLS fields in the order shown. The predecessor suite's provider performs the commitment HKDF. The successor suite's provider performs the wrap HKDF, AEAD, bridge author signature and author-table digest. Verify old objects using their authenticated predecessor pair and original signed bytes. A supported migration pair must supply the specified field widths. Unknown suites, versions or algorithms fail closed.

```
old_key_commitment = HKDF-Expand(H_old(e_r), D("commit") || old_space || uint64(e_r), 32)
K_bridge = HKDF-Expand(H_new(1), D("wrap") || new_space || old_space || uint64(e_r), Nk)
ct = AEAD.Seal(K_bridge, nonce, H_old(e_r), TLS(BridgeAAD))
```

Sample a fresh 12-byte provider nonce. With the registered suite, the 32-byte history key and 16-byte tag yield exactly 48 ciphertext bytes. Sign the existing `AuthorSigInput` with `kind = history_bridge(5)`, successor version, the exact encoded BridgeAAD as `object_aad`, and `Hash(nonce || ct)`. Store the signed object under the successor ID. A space publishes and opens bridges only under `Allow`. After epoch 1 the committer publishes it. A repair signer needs the predecessor's `space.migrate` authority and membership at both predecessor `e_r` and successor epoch 1.

A late joiner obtains the immutable Lineage from the independently authenticated successor GroupContext. It walks the successor's ordinary wraps to `H_new(1)`. Check the history-access gate, expected successor ID, epoch-1 key context and byte equality of the bridge Lineage with the authenticated extension. Resolve the device key from the authenticated roster, establish the signer's authority and membership for this edge, and verify the kind-5 author signature before decrypting. Open the AEAD, recompute the predecessor commitment from the candidate key, and compare it in constant time with `old_key_commitment`. Only on success may the reader retain the key, record the authenticated historical context in section 8, or use the predecessor's ordinary wraps. A valid signature on a substitute key still fails. A missing or invalid bridge may be repaired. Preserve each old chain's join and `Deny` breaks, bound the walk to eight migrations, and never derive a successor key from predecessor material.

#### Coverage after retirement

Freeze one view at `e_r`. Collect the verified ObjectHash of every accepted item, complete chunked object and ordinary history wrap in the old space across reachable epochs back to the migrator's join or the most recent Deny break. Put objects still held under Q2.16 in a separate set of verified, held hashes from that same space and cutoff. Within each set deduplicate and sort the 32-byte hashes in ascending byte order. Append them in that order to the existing [spec/02 accumulator](02-device-group.md#removal-seals-got-42-g5), including its empty root. Commit the ordinary root and count, and the held root. The two sets are disjoint. A missing entry can deny availability to a late joiner.

For every fresh retired-space read, authenticate the original author, signature and epoch membership before opening content. Check inclusion of that exact ObjectHash against the authenticated ordinary root and count, even if the device is still current or was removed later. This replaces the live group's removal-seal check and applies equally through a bridge, account archive or cached key. For a held hash, require inclusion against the fixed held root **and** the author account's post-release, device-signed removal seal for that device, built solely from the pre-loss index escrowed at `a_loss`. Until release, hold the object without plaintext. Check release-time permission for privileged operations. Migrated members continue to resolve previously held objects under Q2.16 locally. On non-retired groups the existing removal rules apply.

The compact spec/02 inclusion verifier takes a trusted count. For the held set, stream the complete paged manifest of unique hashes in strictly ascending order, checking contiguous indices, page bounds and checked uint64 counts. Rebuild the accumulator, including the empty case. Only when its root equals `held_root` may the reader use the observed count with compact proofs. Cache it only against that authenticated Lineage and root. An unavailable manifest leaves the held read unresolved. A count supplied with an untrusted proof cannot establish its own proof shape.

A member may reopen a hash it already accepted locally before retirement using its own authenticated pre-retirement acceptance evidence ([07](07-state-store.md#lineage)). A cached ciphertext, old key, copied receipt or server timestamp grants no exception. A held receipt cannot become an accepted receipt on restart. Merkle coverage alone cannot supply a missing author signature on a legacy format.

#### Historical author evidence

```
struct { opaque account[32]; uint64 first_epoch; uint64 last_epoch; } AuthorTableEntry;
struct { uint64 first_index; AuthorTableEntry entries<V>; } AuthorTablePage;
author_table_hash = Hash(D("authors") || TLS(entries_all<V>))
```

Each entry is 48 bytes. Use inclusive epoch intervals through `e_r`, ordered by (account bytes, first_epoch), with no duplicates, inverted intervals or overlaps for the same account. Pages start at index zero and continue consecutively, each bounded by `MAX_WIRE_MESSAGE_BYTES`. Hash the complete sequence as one TLS vector with one minimal prefix for its checked total byte length (zero for an empty table), excluding page indices and page boundaries. Reject empty intermediate pages, gaps, truncation, reordering, invalid lengths and digest mismatch before relying on any interval.

The table can establish only historical account membership at the object's epoch. Resolve the device key and signature scheme against the account's authenticated historical roster chain at the signed roster version. Verify the full chain from a trusted anchor using paged key-transparency evidence, without a total `MAX_HISTORY_WALK` lookback cap for retired groups. If retention does not reach the required version, refuse the read. A table row cannot vouch for a device key. A recovery or tenant key cannot sign authored objects.

## Security goals (malicious server)

Against a server that drops, replays, reorders, forges and substitutes everything it stores:

1. **No history key for the server.** The server learns no `H(e)`, `K_wrap` or `K_item`.
2. **Removed members learn nothing new.** A person removed in the commit that creates epoch `r` learns no `H(e)` for any `e ≥ r`. The wraps `W(e→e+1)` for `e+1 ≥ r` are sealed under keys the removed person cannot derive.
3. **`Deny` keeps history from joiners.** A person who joins at epoch `j` in a `Deny` space learns no `H(e)` for any `e < j`, from honest members' wraps or from the server.
4. **No substituted history keys or forged objects.** A device accepts `H(e)` from a wrap, an item, a chunked object or an archive entry only if it carries a valid author signature ([Authorship signatures](#authorship-signatures-q17-resolved)) and opens with the expected associated data. This holds against any party without the author's device key, including the server, a recovery-code holder and a share-link holder. A genuine device of a member account can still sign backdated objects into epochs whose keys it holds, until its removal seal covers it; after removal, only objects in its seal are accepted.
5. **No cross-use.** History keys, wrap keys and item keys of different spaces, epochs or purposes are separated by `space_id`, the epochs and distinct labels.

## Non-goals

Under `Allow`, a successor history key that reaches epoch 1 also reaches the bridged predecessor history. Migration cannot protect those old plaintexts from compromise of that successor key.

- **Forward secrecy for history.** This is deliberate: a device that holds a current `H(e)` can open every earlier epoch back to the last break. A compromised member device therefore exposes the whole readable history of its spaces. MLS still gives post-compromise security for later epochs.
- **A malicious member under `Deny`.** A member can always upload a wrap across a break, or simply forward content. `Deny` is enforced by honest members' clients, not against them.
- **Availability.** The server can withhold or delete wraps. That shows as missing history, never as wrong history.
- **Hiding metadata.** The server sees how many epochs a space has, when wraps are uploaded, and their sizes.
- **Fine-grained access to history** (per item or per date). The rule is per space.
- **Backdating by a genuine device before its removal.** A device of a member account that holds `H(e)` can sign new objects claiming epoch `e`. These are attributable to that device. Once the device is removed, objects not covered by its removal seal are rejected ([02](02-device-group.md#removal-seals-got-42-g5)). Objects it signed and that a sealing device had accepted stay valid.
- **Forged guest writes consume server storage (draft for Ryan, space permissions).** Because `SpacePolicy` is encrypted inside the MLS GroupContext (D-021), the server cannot reject unauthorized content writes by a guest; honest readers reject them before AEAD decryption, so the residual is storage abuse only.
- **Per-device 72-hour notice split for P3/P4 takeovers (draft for Ryan, space permissions).** Each receiver measures the 72 h `PendingTakeover` delay from its own local first observation, so a server that times deliveries can split members' views (as in [02](02-device-group.md) Q2.5a) until S0b key transparency closes the split.
- **Fabricated `from_policy_hash` by a malicious wrap author (space permissions, m7).** Under Q-P3, `from_policy_hash` is attested by the wrap author's `AuthorSig`. A malicious member authoring (or repairing) a history wrap can bind a fabricated historical `SpacePolicy` that a late joiner cannot independently cross-check against pre-join MLS GroupContexts; the claim is signed and attributable to that author device, not prevented.

## Open questions

- **Q1.1 Nonces.** `K_wrap(e→e+1)` is meant for one plaintext, but more than one member may upload a wrap for the same pair (Q1.2). **Recommendation:** a fresh random 12-byte nonce for every wrap and every item encryption (overview O3).
- **Q1.2 Missing or bad wraps.** The committer may go offline before uploading, and the server may store garbage. **Recommendation:** any member device that holds both `H(e)` and `H(e+1)` and finds `W(e→e+1)` missing or failing uploads a fresh one. A wrap that fails to open on a visited edge (for example from a losing concurrent commit branch) is skipped when another candidate on that edge opens cleanly, and may be reported in the security overview. Readers still check every candidate on the edge rather than stopping at the first that opens. If wraps for the same `(e, e+1)` open to different values, readers follow them as [branches](#disagreeing-wraps) (Draft for Ryan, replaces "raises an alarm and uses neither"; only one account with two keys raises an event). Only a member of `e+1`, including one who joined at `e+1`, can produce such a pair (goal 4). The authorship check also applies when only one candidate is available (Q1.7). Under `Deny`, no device ever uploads a wrap across a join epoch: a wrap-repair step must refuse `Deny` break edges, and receivers must compute and retain break epochs before any repair path is enabled.
- **Q1.3 Where the rule lives.** The rule must be agreed by all members and changed only through the group. **Recommendation:** a GroupContext extension of the space group, so that every change is a commit that all members see and the server cannot alter. Its encoding joins the overview at G0.
- **Q1.4 Changing the rule.** If a space switches from `Deny` to `Allow`, may members upload wraps across past breaks, giving earlier joiners history from before their join? **Recommendation:** no. A switch applies from the next epoch only; past breaks stay broken.
- **Q1.5 Item key info.** Decision for review. Use the 16-byte random `ItemId` and a separate `uint32 item_version`. The writer assigns a fresh version for each revision of an item. The entire header enters both the HKDF info and the AEAD associated data, so a key shared for one version cannot decrypt another version in the same epoch. Detecting rollback to an older authentic revision requires a trusted version reference—supplied from an authenticated source such as the [04](04-index-segment.md) manifest or an MLS announcement, never from an untrusted server listing—checked for exact equality via `open_item_with_ref` (preferred, binding the full `TrustedItemRef` including epoch and content type) or `open_item_version` with the authenticated format and revision.
- **Q1.6 Suite migration.** Resolved by the ReInit and history bridge contract above. Under `Allow`, compromise of a reachable successor history key also exposes covered pre-migration history.
- **Q1.7 Authorship of wraps and items. Resolved (GOT-42):** see [Authorship signatures](#authorship-signatures-q17-resolved). It replaces the membership-digest chain with seal-at-removal (GOT-42 G5).
- **Q1.8 (Q-P2, draft for Ryan — blocks T3a, T7) Signing domains for `OwnerRemovalRecord`, `Appointment`, and `TenantAnchorRotation`.** Draft splits them: `OwnerRemovalRecord` is device-signed and reuses `gotthard/v1/item-sig` with `SignedKind::OwnerRemoval = 6` (`owner_removal(6)`); `Appointment` (`tag = 1`) and `TenantAnchorRotation` (`tag = 2`) are signed by `TenantAnchor.signature_key` and use the new draft label `gotthard/v1/space-authority` ([00](00-overview.md#6-label-registry), [03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan)). Needs Ryan's sign-off because the label registry was frozen at G0.
- **Q1.9 (Q-P3) Epoch policy hash carrier for history walkers.** **Decided (Ryan, 2026-12-15):** carry `from_policy_hash[32]` (`SHA-256(tls(SpacePolicy))` at `from_epoch`) inside v2 `HistoryWrapAAD` / `WrappedHistoryKey` (authenticated by wrap AAD and `AuthorSig`) so joiners walking `Allow` history verify each historical epoch's `SpacePolicy` without reviving `MembershipDigest` (with the m7 malicious-wrap-author insider residual documented in Non-goals above).

## Model

ProVerif model: `models/proverif/history_keys.pv` (Task 3).

Abstraction: MLS is an oracle that gives the epoch exporter only to that epoch's members. HKDF and AEAD are ideal functions. The attacker owns the network and the server, and can be a removed member.

Queries it must prove:

- `query attacker(H_removed_after)` is false: a removed member never learns a history key of an epoch after their removal.
- Under `Deny`, `query attacker(H_before_join)` is false toward the joiner: a person who joins under `Deny` never learns a history key from before their join.
- Sanity (must report `is false` for `not event(...)`, so the model is not vacuous): `event(MemberReadsFirstEpoch)` is reachable, meaning a member who joined later under `Allow` reads the first epoch.

Not modelled in S0: goal 4 as a separate correspondence (it follows from the ideal AEAD), and the rule's storage (Q1.3).
