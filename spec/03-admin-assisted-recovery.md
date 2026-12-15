# 03 Admin-assisted recovery

Status: **draft v0.1, awaiting G0 review.** Shared rules are in [00-overview.md](00-overview.md). This construction reuses the roster of [02](02-device-group.md).

## Purpose

A person who has lost their devices and their recovery code can still get back into their account with help from their tenant's admin, similar to 1Password's admin-assisted recovery. The admin starts recovery; the person finishes it on a new device. Every recovery is signed, delayed, announced to the person's devices and written to the tenant change log. The operator (the hosting provider) never holds a key or share that can do this.

## Components used

- The roster and acceptance rules of [02](02-device-group.md).
- Signatures (Ed25519): the tenant recovery key signs a roster version.
- Provider HKDF-Expand and AEAD: the pairing between the admin's device and the new device.
- Provider hash: the tenant change-log reference (Q3.4).
- Provider RNG: the pairing secret, request identifiers, nonces.

## Construction

### The tenant recovery key

- The **tenant recovery key** is an Ed25519 key pair. Its public key is a second recovery signer, `RecoverySigner { kind = tenant_recovery }`, in each roster of the tenant's people ([02](02-device-group.md) roster format).
- It enters a person's roster only through a **device-signed** roster update, so the person's own device consents; the server cannot add it.
- It is held on the tenant admins' devices (how it reaches several admins is Q3.5). Later it can be held on a customer HSM or security key (D-022 item 8), which must support Ed25519.
- It is an admin-held key, never a service secret: the operator never holds it or any share of it, and no server or machine secret can sign with it. The immediate path therefore always needs a tenant admin's device.

### Flow

1. **The admin starts.** On an admin device, the admin starts recovery for account `account_id`. The admin device draws a `request_id` (32 random bytes) and a **pairing secret** `p` (Q3.1), and writes a "recovery started" entry to the tenant change log.
2. **The person sets up a new device** `D'`, which generates its own MLS signature key `pk_D'`.
3. **Pairing, in person (proposal, see Q3.1).** The brief says the pairing code is "compared in person"; this draft instead transfers a high-entropy secret in person, because a short compared code alone can be ground offline by the server. The admin's device shows `p` to the person, in person (as a QR code or a code to type). `D'` sends its key to the admin's device through the server, sealed:
   ```
   K_pair = HKDF-Expand(p, "gotthard/v1/pairing-code" ‖ account_id ‖ request_id, Nk)
   msg    = AEAD(K_pair, pk_D')
   ```
   The associated data follows [02](02-device-group.md#ordinary-device-addition-q212).

   ```
   struct {
       uint16 version = PROTOCOL_VERSION;
       opaque account_id[32];
       opaque request_id[32];
       uint8 direction;
   } PairingAAD;
   ```

   Use direction `1` from the new device to the approver (the admin here) and `2` from the approver to the new device. The receiver supplies the expected direction when opening the message. The admin accepts `pk_D'` only if `msg` opens with direction `1`. The server, which never sees `p`, cannot substitute its own key.
4. **The admin signs.** The admin device builds roster `n+1` from the person's latest effective roster: it adds `pk_D'`, removes the lost devices, keeps `recovery_signers`, signs it with the tenant recovery key (`signer_kind = recovery`), and writes the signed roster (or its hash) to the tenant change log.
5. **Immediate or pending for 72 h.** Under `account_access = immediate` (see [Business recovery policy](#business-recovery-policy-got-42-g4)), each of the person's devices installs the roster at once, unless one of them already vetoed a recovery under this parent or a device-signed proposal of theirs is pending (for example leaving the tenant or switching to `delayed`; only a pending user recovery is superseded, [02](02-device-group.md#tenant-signed-rosters-got-42-g4)), notifies the person and reports `TenantRecoveryApplied`. `D'` then continues with step 6 at once. Under `delayed`: every device of the person, and every other member deciding whether to add `D'` to a shared space, applies [02](02-device-group.md)'s rules: the update is pending until `RECOVERY_DELAY_SECS` after that device first saw it, the person's devices notify the person at once, and any current device can deny it with a signed `PendingVeto` (leaving the tip unchanged) or supersede it with an ordinary device-signed `n+1`.
6. **Finish.** Once the roster is effective, `D'` rejoins spaces as in [02](02-device-group.md). The person then prints a new recovery code (a device-signed roster update replacing the `user_recovery` signer).

### Business recovery policy (GOT-42, G4)

The tenant sets a `TenantRecoveryPolicy` ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)), which each person's devices copy into the `tenant_recovery` signer entry at enrolment. Changing it is a sensitive change.

- **Account access.** With `immediate`, the tenant-signed roster `n+1` applies at once, with notice to the person's devices and a Change log entry (step 1). With `delayed`, it waits 72 h as before.
- **History.** The tenant seal has the R1 tiers ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3)). The server releases the tenant history share:
  - immediately, if the policy is `two_admins_immediate` and it holds two `AdminApproval`s from **distinct admin accounts** in the tenant's current admin set;
  - otherwise after `RECOVERY_DELAY_SECS` with no device-signed cancel and no veto.
- **Release rule** (GOT-42 T11):
  - The user seal and the tenant seal each have their own escrow share. A roster signed by the parent's `user_recovery` signer can release only the user share; a roster signed by its `tenant_recovery` signer only the tenant share. Any other pairing is refused.
  - The policy and the tenant key are read from the **parent** roster, never from the proposal.
  - A verified device-signed cancel, or a verified veto of any recovery-signed proposal under the parent, blocks both paths. It is checked before any approval is counted.
  - Approvals count only under `two_admins_immediate`. Under `after_delay` they are ignored.
  - The admin set must verify under the parent's `tenant_recovery` key, and its version and `SHA-256(tls(TenantAdminSetTBS))` must equal the `admin_set_version` and `admin_set_hash` in the parent's `TenantRecoveryPolicy`, before any approval is checked against it. Otherwise no approval counts and only the 72-hour rule applies. A set the tenant key signs alone, such as one listing a sock-puppet second admin, therefore counts nothing until the person's devices name it in a device-signed (sensitive, 72 h, vetoable) roster change (T11b r1, I1).
  - Count distinct admin **accounts**, not devices or approvals. An approval by a device whose key is the tenant recovery key never counts. A set that is empty, has more than 64 entries, lists a device twice, or lists one signature key twice (under one account or two) counts nothing.
  - The tenant release request names no epoch. The server releases its latest tenant share, so a first asker cannot bind the release to a wrong epoch.
  - **History veto after an immediate install.** Under `account_access = immediate` the person's previous devices leave the roster at once, but each can still sign a `PendingVeto` for the installed tenant roster under the parent's key list. The veto does not undo account access. The server then refuses the tenant history share on both paths.
- **Client gate for the tenant history tier** (GOT-42 T11b). The tenant seal opener (an admin device holding the tenant seal key) opens the history tier with a released tenant share only once its own roster view allows it, so an early or wrong release by the server alone does not open it. In order:
  - a request whose `account_epoch` differs from the opened tenant immediate tier gives `RecoveryKeyMismatch`;
  - while the named roster is still pending in the view: `RecoveryNotYetEffective`;
  - the view must hold it as a recovery roster of this account signed by the **parent's** `tenant_recovery` signer, else `RecoveryKeyMismatch`;
  - "This view" is the opener's own view of the person's account, on the admin device; its 72 hours run from when **that** view installed the roster, not from the person's devices. Where the opener's view comes from and how it persists is S0b.
  - installed after the 72-hour delay (`account_access = delayed`): only if this view's own timer promoted it; approvals never shorten it;
  - installed at once (`immediate`): a recorded history deny from a parent device gives `PendingVetoed`, before any approval counts. Otherwise it opens 72 h after this view's install on **both** clocks ([02](02-device-group.md#two-clocks)), or earlier under the parent's `two_admins_immediate` with approvals from two distinct admin accounts that verify against the admin set the parent's policy names. A view without its install observation (rebuilt from the chain) refuses;
  - then the history tier is opened; `EscrowReleased` is emitted only after it opens.
  - The view records the latest tenant-immediate install (version, local observation, deny flag) and keeps it across install and restore ([07](07-state-store.md)). A history deny is accepted only if it names that roster and verifies against its parent.
  - There is no signed server time in S0. The server applies its own clock in the release rule above before it releases any share; the client checks both of its own device clocks. A malicious server that releases early is therefore stopped by the client's two clocks alone. A signed server-time attestation would be new wire format (S0b) and adds little against a malicious server.
  - Availability residual (S0b): a stolen parent device can upload a tenant share at a far-future epoch; the server serves it as the latest and the honest opener's epoch check refuses it. S0b bounds accepted epochs to the published roster and MLS epoch, or names the epoch in the tenant request.
- **Tenant seal upload.** When the roster has `tenant_seal_key`, each sealing device also seals both R1 tiers to it, with a fresh escrow share uploaded to the tenant share slot for `(account_id, account_epoch)`.
- **Approval format** (version 2 only, [version 2](00-overview.md#version-2)):
  ```
  struct {
      opaque label<V> = "gotthard/v1/admin-approval";
      uint16 version = PROTOCOL_VERSION;
      opaque account_id[32];     /* the account being recovered */
      opaque roster_hash[32];    /* RosterHash of the tenant-signed n+1 */
      uint64 admin_set_version;  /* the tenant-signed admin set it is checked against */
      opaque admin_account[32];
      opaque admin_device[16];
  } AdminApprovalTBS;
  struct { AdminApprovalTBS tbs; opaque signature<V>; } AdminApproval;
  ```
  - `signature = Sign(admin_device_sk, tls(AdminApprovalTBS))`.
  - The key must be the device signature key listed for `admin_account` in the tenant-signed admin set at `admin_set_version`. That set must be the current one, or the release is refused.
  - The tenant recovery key is never an approver.
  - An approval is not a roster signature under any label, and no roster `SignerKind` value is added. An `AdminApproval` can therefore never verify as a roster.
- **The admin set.** A list of admin accounts and device keys, signed by the tenant recovery key and held in the tenant admins' MLS group (Q3.5). The server keeps the signed set and cannot add an admin to it:
  ```
  struct {
      opaque account_id[32];
      opaque device_id[16];
      opaque signature_key<V>;
  } TenantAdmin;
  struct {
      opaque label<V> = "gotthard/v1/admin-approval";
      uint8 tag = 1;               /* admin set; an AdminApprovalTBS starts with uint16 version, first byte 0 */
      uint16 version = PROTOCOL_VERSION;
      uint64 admin_set_version;
      TenantAdmin admins<V>;       /* 1 to 64 entries */
  } TenantAdminSetTBS;
  ```
  - `signature = Sign(tenant_recovery_sk, tls(TenantAdminSetTBS))`.
  - The tag keeps the set and approval signatures apart under the one new label.
  - Its transport, rotation and key-transparency entry belong to S0b. The set that counts is the one the effective device-signed roster names by version and hash ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)), so neither the server nor a holder of the tenant key alone can present another, older or newer. Removing an admin therefore also takes a device-signed roster change. The client checks approvals against it at the tenant gate below, and stores none ([07](07-state-store.md)).

### Leaving a tenant (draft for Ryan)

**Draft for Ryan. What leaving is.** Leaving is a roster change that removes the `tenant_recovery` signer and `tenant_seal_key`. After it, the company can no longer recover the person's account. It says nothing about the company's data: retention and litigation hold concern data in the company's spaces and need a separate design.

**Draft for Ryan. Where each part comes from.** *Decided* is Ryan's decision of 2026-12-15. *Controller proposal* is the controller's, not yet decided. *Added here* is this draft's own proposal.

**Draft for Ryan. Decided.** Leaving is configurable, with two values:

- *person decides* (`person_decides`): the person may leave after 72 hours, as today;
- *company approves* (`company_approves`): leaving also needs an admin's approval.

**Draft for Ryan (decided by him).** The company may choose the value at onboarding. The core doesn't require an app to show it or to offer a choice. An app may offer one.

**Draft for Ryan. Controller proposal: where the value lives.** `TenantRecoveryPolicy` gains a field `leave` ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)). The person's device copies it into the roster at enrolment, from the policy the tenant signed, and signs that roster. The server can't change it, and the core lets the app read it.

**Draft for Ryan. Controller proposal: changing the value later.** Tightening needs the person's own device, loosening only the tenant. The errors and the use of today's delayed path are added here.

| Change | Needs | Otherwise |
|---|---|---|
| To `company_approves` | A signature by one of the person's devices. Sensitive: 72 h, any device can veto. | A recovery- or tenant-signed roster that makes this change gives `LeavePolicyChangeRefused`. |
| To `person_decides` | Only the tenant: a tenant-signed roster. It takes the delayed path that exists today: 72 h, any device can veto. | A device-signed or code-signed roster that makes this change gives `LeavePolicyChangeRefused`. |

**Draft for Ryan. Added here: how approval works.** Ryan decided that an approval is needed. Its format, that it comes before the request, and that replacing the keys counts as leaving are this draft's proposals. Under `company_approves`, a successor signed by a device or by the recovery code that removes **or replaces** the tenant signer key or the tenant seal key must carry an approval. Replacing counts, because swapping in another key would also end the company's right to recover. Such a roster uses `ChangeReason::TenantExit` (TLS uint8 value 5 before `signer_kind`), and the approval follows the roster signature:

```
struct {
    opaque label<V> = "gotthard/v1/leave-approval";
    uint16 version = PROTOCOL_VERSION;
    opaque account_id[32];
    opaque parent_hash[32];               /* RosterHash(n) */
    optional<opaque<V>> new_tenant_key;   /* both absent: leave; both present: key rotation */
    optional<opaque<V>> new_tenant_seal_key;
} LeaveApprovalTBS;                       /* Draft for Ryan */
struct {
    optional<opaque<V>> new_tenant_key;
    optional<opaque<V>> new_tenant_seal_key;
    opaque signature<V>;                  /* by the tenant recovery key of version n */
} LeaveApproval;                          /* Draft for Ryan */
```

**Draft for Ryan. Added here: approval rules.**

- The approval comes **before** the request. Without a valid one the roster gives `LeaveApprovalRequired`, and nothing becomes pending.
- It travels inside the signed roster, so everyone who later checks the chain can verify it. `RosterHash` covers it.
- It is bound to one account and one parent version, so it can't be kept and reused after the roster has changed.
- With it, the change waits 72 hours and any device can veto, as under `person_decides`.
- An approval on any other roster, or under `person_decides`, gives `Codec`.
- Any holder of the tenant recovery key can approve. The signature doesn't show which admin it was; the tenant's Change log records that.

**Draft for Ryan. Controller proposal: cancelling a pending leave.** The person's own device can cancel with a `PendingVeto`, as today. If no honest device is left, an admin **together with** the person's recovery code can cancel. An admin alone can't under `person_decides`. *Added here:* under `company_approves` the tenant signature alone cancels a leave, because the company could have refused it in the first place. The format below is also added here.

```
struct {
    opaque label<V> = "gotthard/v1/joint-cancel";
    uint16 version = PROTOCOL_VERSION;
    opaque account_id[32];
    opaque parent_hash[32];      /* RosterHash(n) */
    opaque proposal_hash[32];    /* RosterHash of the pending roster n+1 */
} JointCancelTBS;                /* Draft for Ryan */
struct {
    opaque parent_hash[32];
    opaque proposal_hash[32];
    opaque tenant_signature<V>;              /* tenant recovery key of version n */
    optional<opaque<V>> recovery_signature;  /* user recovery key of version n */
} JointCancel;                               /* Draft for Ryan */
```

**Draft for Ryan. Added here: cancel rules.**

- It travels with the proposal it names (`JointCancelMessage = SignedRoster ‖ JointCancel`, as for `PendingVetoMessage`), so either order of delivery works. It drops that proposal and leaves the roster tip unchanged.
- It also blocks **every** delayed device-signed change under the same parent (`DelayedChangeBlocked`). An ordinary device change that advances the roster lifts the block. **The block alone therefore doesn't hold a thief back:** the stolen device can add a device, which advances the roster at once, and then start again.
- What ends the attack is the admin's recovery, applied together with the cancel. Under `account_access = immediate`, a client sends the cancel and the tenant-signed roster in one message, and receivers apply both in one step. The thief's device is then out. If an ordinary change from the thief reaches the server first, both must be signed again for the new parent.
- Under `account_access = delayed` there is no such step. The thief's device can cancel every recovery, as it can today. A joint cancel stops one attempt to leave, and the thief can start another. The company keeps its right to recover only as long as someone cancels each attempt within 72 hours.
- **Wider than the controller's proposal, for Ryan to confirm (added here):** the cancel covers any pending sensitive device change, not only leaving. The same attack works with a different change. A thief who proposes switching `account_access` to `delayed`, or a new recovery code, blocks the admin for 72 hours in the same way. Outside a `company_approves` leave, both signatures are always needed.

**Draft for Ryan. Cases.**

| Case | Result |
|---|---|
| A thief holds the only device, `person_decides`, recovery `immediate` | They can start leaving. The admin and the person's recovery code together cancel it, and the admin recovers the account in the same step. **Without the code nobody can stop it**, and after 72 hours the company can't recover the account. |
| The same, recovery `delayed` | The admin and the code can cancel each attempt to leave, but can't get the thief's device out. This is today's limit of `delayed`. |
| A thief holds the only device, `company_approves` | They can't start leaving without an approval. Admins must check with the person, not only with the device. The thief can still block an immediate recovery for 72 hours with another sensitive change; a joint cancel sent with the recovery stops that too. |
| An admin never answers | The person stays enrolled. Silence is never approval, and the core has no deadline. The person can still start a new account, which the company has no part in. |
| No admin is left (nobody holds the tenant recovery key) | `person_decides`: leaving works as normal, but nobody can make a joint cancel. `company_approves`: leaving is **no longer possible** for this account. The core can't tell a lost key from an admin who doesn't answer, so it offers no way around it. |
| A leave is pending and the person starts recovery with the code | Refused with `RosterFork`, as today, until the leave is cancelled or takes effect. After it takes effect the code still works. |
| A leave is pending and the admin starts recovery | Not installed at once (S2), as today. Sent together with a joint cancel, it is. |
| A recovery is pending and a device asks to leave | Refused with `RosterFork`. The device first denies the recovery. |
| A recovery took effect after an approval was given | The approval names the old parent and is worthless. |
| The remaining device removes a stolen one with two factors while a leave is pending | The leave is discarded, whoever started it ([02](02-device-group.md#removing-a-stolen-device-with-two-factors-draft-for-ryan)). The person asks again if they want to leave. |
| A thief holds a device **and** the recovery code | They can remove the honest device at once, and under `person_decides` then start leaving. The person's own copy of the code and an admin can still cancel that. |
| Existing enrolments (added here) | There is no default in the core. A policy without the field gives `Codec`, so a missing value is never guessed. Accounts enrolled before this change are enrolled again, with the value from the policy the company signs then. Only test accounts should exist at that point; if that is wrong, this needs a migration. A company that wants today's behaviour signs `person_decides`. |

**Draft for Ryan. Limits.** An admin who takes an account over through immediate recovery controls a device in it, so they can also sign "to `company_approves`" as the person's device. That is the malicious-admin limit below, not a new one. Rotating the tenant key under `company_approves` needs one approval per account.

### Tenant history after account ReInit

Refresh the tenant seals and shares at the successor epoch together with the account's other recovery tiers. Immediate account access does not authorize a history bridge. Require the tenant history grant bound to the successor account group, epoch and effective recovery roster, and apply the Q2.14 history gate. A tenant-installed roster cannot authorize the user's R1 share. On a device holding the suspended account group, pre-migration immediate seals fail to rejoin with `ExternalJoinNotAllowed`; see [02](02-device-group.md#account-group-migration) for the fresh-device availability residual.

Under delayed release the tenant waits 72 hours without a veto. Early release under `two_admins_immediate` requires two distinct current admin accounts under the policy above. A server check against a tenant-signed admin list without client-verified freshness supplies only server-policy enforcement. A client lacking authenticated tenant history authorization must keep the bridge closed. Two approvals checked only by the service cannot establish client-side authorization against a malicious service.

### Space admin appointment (P3, draft for Ryan)

> **Draft for Ryan (space permissions, P3, I1, I3, m4, Q-P2).** Business spaces may allow a tenant admin to appoint one space `admin` when no live manager remains, with a cancellable 72-hour two-clock notice. Family spaces (`SpacePolicy.tenant == None`) have no `TenantAnchor` and MUST reject tenant appointments and anchor rotations.

1. **Signing domain (`gotthard/v1/space-authority`, draft for Ryan, Q-P2, m4).** Both `Appointment` (`tag = 1`) and `TenantAnchorRotation` (`tag = 2`) are signed by `TenantAnchor.signature_key` (never a device key) under the version-2 draft label `gotthard/v1/space-authority` ([00](00-overview.md#6-label-registry)), mirroring `gotthard/v1/admin-approval` above so distinct tag bytes separate the two statement types.
2. **Anchor pinning and rotation (Q3.6, m4).** At creation, a business space pins `TenantAnchor { tenant_id[32], signature_key<V> }` (the tenant signing key from above) in `0xF0A2 SpacePolicy` ([01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan)). Rotating the anchor uses a chained statement bound to the current `SpacePolicy.policy_seq` (preventing A→B→A replay):
   ```text
   struct {
       opaque label<V> = "gotthard/v1/space-authority";
       uint8 tag = 2;              /* anchor rotation */
       uint16 version = PROTOCOL_VERSION;
       opaque space[32];
       uint64 policy_seq;          /* must equal current SpacePolicy.policy_seq */
       opaque prev_key<V>;         /* must equal current TenantAnchor.signature_key */
       opaque new_key<V>;          /* validated 32-byte Ed25519 public key */
       opaque change_log_hash[32]; /* hash of tenant Change log entry (Q3.4) */
   } TenantAnchorRotationTBS;

   struct {
       TenantAnchorRotationTBS tbs;
       opaque signature<V>;        /* Sign(prev_key_sk, tls(TenantAnchorRotationTBS)) */
   } TenantAnchorRotation;
   ```
   Any member may commit a valid `TenantAnchorRotation` when `SpacePolicy.tenant.is_some()` (incrementing `policy_seq` by `+1`); a family space (`tenant == None`) rejects it.
3. **Appointment statement (m4).** To appoint one `admin`, a tenant admin device logs the action to the tenant Change log and signs:
   ```text
   struct {
       opaque label<V> = "gotthard/v1/space-authority";
       uint8 tag = 1;              /* space admin appointment */
       uint16 version = PROTOCOL_VERSION;
       opaque space[32];
       uint64 policy_seq;          /* must equal current SpacePolicy.policy_seq */
       opaque appointee[32];       /* AccountId of the single appointee */
       opaque change_log_hash[32]; /* hash of tenant Change log entry (Q3.4) */
   } AppointmentTBS;

   struct {
       AppointmentTBS tbs;
       opaque signature<V>;        /* Sign(anchor_sk, tls(AppointmentTBS)) */
   } Appointment;
   ```
4. **Proposer liveness check and deterministic receiver checks (I1, draft for Ryan).** Before proposing an `Appointment`, the **proposing** member's client checks locally that no account holding `owner` or `admin` is **live** (per the [spec/01 authenticated-MLS two-clock activity definition](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan)). Any member's device may commit the `Appointment`; authority comes from `TenantAnchor.signature_key`, never from the committer. To prevent MLS group forks from receiver-local clock or delivery differences, **receivers check deterministic agreed conditions only** against the pre-commit `SpacePolicy`:
   - `SpacePolicy.tenant` is `Some(anchor)` and `Appointment.signature` verifies over `tls(AppointmentTBS)` under `anchor.signature_key`;
   - `AppointmentTBS.version == PROTOCOL_VERSION`, `AppointmentTBS.tag == 1`, `AppointmentTBS.space` matches the group ID, and `AppointmentTBS.policy_seq == SpacePolicy.policy_seq` (preventing replay);
   - no other `PendingTakeover` is already active;
   - the appointment targets `role_id = admin(2)` only (NEVER `owner(1)`), adds at most one admin, and removes or demotes nobody.
   Any violation fails with `PermissionDenied(TakeoverNotEligible)`.
5. **72-hour two-clock notice and cancel flow.** The first commit does not grant the role; it records `PendingTakeover { kind = tenant_appointment(1), target = appointee, role_id = admin(2), policy_seq, log_hash = Some(change_log_hash) }` in `SpacePolicy`. Each receiver records its local two-clock `first_seen` observation in [snapshot section 9](07-state-store.md#space-permissions-state-draft-for-ryan) and emits `TakeoverPending { space, kind, target, effective_at }`.
   - **Cancel (safety valve, I1):** during the 72-hour window, any returning `owner` or `admin` may commit clearing `pending`, emitting `TakeoverCancelled { space }`. Receivers admit cancellation deterministically whenever the committer's account holds `owner(1)` or `admin(2)` in the pre-commit `SpacePolicy` (or `owner(1)` for P4 `auto_promote`).
   - **Activation:** once local two-clock `matured(first_seen, RECOVERY_DELAY_SECS)` holds on a receiver, any member may commit activation, which installs `role_id = admin(2)` for `appointee`, clears `pending`, removes or demotes nobody, and emits `TakeoverActivated { space, kind, target }`. Premature activation fails with `PermissionDenied(TakeoverNotMatured)`.
6. **Honest limit.** Because an appointed `admin` can add their own devices/account to the space, P3 amounts to **visible, logged tenant read access** (as in D-011's owner of last resort). A returning dormant `owner` still outranks the appointed `admin` under the capability ceiling, and any live manager who sees the notice can cancel during the 72-hour window. **Late/offline activation split (I1, draft for Ryan):** because each receiver starts its 72-hour timer at local first observation, not only a server timing deliveries, **an honest device that was offline when the notice arrived** will also reject a timely activation with `TakeoverNotMatured` and drop out of the MLS group until S0b key transparency. Recommended client behaviour when this happens: warn the user clearly that a takeover activated while the device was offline, and let the device rejoin the space through ordinary device sync / external rejoin once the user confirms (alternative open for Ryan: accept activation and only warn the user if the local 72-hour window has not elapsed). The operator is never a tenant admin and holds no anchor key. Spaces with zero remaining members use the recovery share rather than P3.

## Security goals (malicious server)

1. **Only the tenant key or a device starts this.** A device accepts a tenant-signed roster only if the tenant recovery key is a recovery signer of the previous version. Only two kinds of update can put it there: a device-signed update, or a recovery-signed update after the full delay without a cancel ([02](02-device-group.md) acceptance rules). Whether recovery-signed updates may change `recovery_signers` at all is [02](02-device-group.md) Q2.4.
2. **Delay and cancel.** The same correspondence as [02](02-device-group.md), with the tenant recovery signer: a device accepts `D'` only if a device signed for it, or the tenant key signed it and the delay passed on that device without a cancel.
3. **Logged and notified, in the weak form of Q3.4.** If a device accepts a tenant-signed roster, then:
   - the honest admin device that signed it wrote the entry to the tenant change log before it signed;
   - the accepting device notified its own user when it first saw the update.

   The accepting device cannot read the tenant log, and the server can drop log entries. So "the log still holds the entry" and "every device of the person was notified" are **not** goals until akd (Q3.4).
4. **No key substitution during pairing.** The server cannot make the admin's device sign a key that `D'` did not send.
5. **No operator power.** The operator holds no key or share that can sign a roster.

## Non-goals

- **A malicious admin.** Under `account_access = immediate`, one admin takes over an account **at once**. The controls are the notice, the Change log, and the history wait: one admin gets history only after 72 h, and the person's remaining devices can veto. Two colluding admins under `two_admins_immediate` get history at once. One admin who holds the whole tenant key cannot stand in for the second: a new admin set it signs counts only once the person's devices name it in a device-signed roster (T11b r1, I1). Under `delayed`, the 72-hour cancel applies as before. If the person has no device left, nobody cancels.
- **Verifying the tenant's signature on the policy at enrolment.** Devices copy the `TenantRecoveryPolicy` into the roster through a device-signed update, which is sensitive. Delivering the tenant-signed policy and checking its signature belongs to S0b, with the admin set.
- **Notice against a withholding server.** As in [02](02-device-group.md) Q2.2, notice to every device needs key transparency (next S0 plan).
- **Restoring data without the escrow release.** The tenant seal (G0 decision 2) restores data only through the R1 history tier, so a server that refuses release denies it. This is an availability limit.
- **The implementation.** S0 specifies and models it; building it is out of scope for S0.

## Open questions

- **Q3.1 The pairing code.** A short code compared or typed by people (6–8 digits) is not enough on its own: the server sees `msg` and can guess a short `p` offline, then forge. Options: (A) a high-entropy `p` (32 bytes, shown as a QR code or a long code), as above; (B) a short code compared on both screens, with a commit-before-reveal exchange, which is a protocol we would design. **Recommendation:** (A), which uses only listed components and is the same "bearer secret" pattern as share links ([05](05-share-links.md)).
- **Q3.2 Data with admin recovery.** See [02](02-device-group.md) Q2.1. **Recommendation:** if G0 picks option (A) there, also allow a `tenant_recovery` HPKE key to receive the seal, and say plainly that the admin can then read the person's data after recovery.
- **Q3.2a Tenant access to content: a design gap, not a separate rule.** The sources expect the tenant to reach content:
  - the design's §16.1 makes the admin, holding a recovery share, the "owner of last resort" for spaces nobody else is in, and the party that runs offboarding;
  - D-011 gives the tenant keys or recovery shares for organisation access;
  - D-020 describes admin recovery as "like 1Password's", which restores the user's data.

  With a tenant key that only signs, none of this is possible, and no sixth construction may hold such a share (D-014). G0 must choose one of two paths:
  - (A) construction 3 carries a **tenant data seal**: a tenant HPKE key that receives the same seal as [02](02-device-group.md) Q2.1(A) (Q3.2), and stated plainly to users;
  - (B) §16.1, D-011 and D-020 change, so that the tenant can restore accounts but not content.

  **Recommendation:** (A). It is the only option that keeps §16.1 and D-020 as written, and it reuses Q2.1(A)'s mechanism instead of adding a construction.
- **Q3.3 Threshold (D-011).** D-011 allows rules approved by several people. **Recommendation:** one tenant signer on day one (a single admin, labelled "single operator"); add a `threshold` field to the roster now ([02](02-device-group.md) Q2.9) so k-of-n tenant signers later need no version change.
- **Q3.4 What "logged" means to the accepting device.** The tenant change log is encrypted to admins (D-021), so the person's devices cannot read it, and the server can drop log entries. **Recommendation:** (a) the tenant-signed `RosterTBS` carries the hash of the admin-signed change-log entry, so the log entry and the roster update cannot be separated later; (b) once akd exists, accepting devices require the roster version to be in akd, which is the publicly witnessed log. Until then, `LoggedToTenant` holds only as "the honest admin device logged before it signed", and `NotifiedUser` as "the accepting device notified its own user"; this is what Task 3 can prove.
- **Q3.5 Several admins.** Copying one private key to several admin devices weakens it. **Recommendation:** keep it as a sealed item in an MLS group of the tenant's admin devices on day one; move to the customer HSM when available.
- **Q3.6 Tenant key rotation.** When an admin leaves, every person's roster lists the old tenant key. **Recommendation:** each person's devices replace it by a device-signed update when the tenant announces a new key; a recovery signed by a retired tenant key is rejected.

## Model

ProVerif model: `models/proverif/admin_recovery.pv` (Task 3).

Abstraction: as in `device_group.pv`, with a tenant recovery signer whose key lives only on the admin's device. The attacker owns the network and the server.

Queries it must prove:

- The G0 non-injective correspondence from `device_group.pv`, with the tenant recovery signer: `event(DeviceAccepted(a,d)) ==> event(SignedByDevice(a,d)) || (event(SignedByRecovery(a,d)) && event(DelayElapsed(a,d)))`.
- `event(DeviceAcceptedViaTenant(a,d)) ==> event(LoggedToTenant(a,d)) && event(NotifiedUser(a,d))`, with the meanings given in Q3.4.
- Sanity (must report `is false`): admin-assisted recovery is reachable.

Not modelled in S0: a malicious admin (out of scope by design), real time, and the pairing step as a separate secrecy query (it follows from the ideal AEAD and a high-entropy `p`).
