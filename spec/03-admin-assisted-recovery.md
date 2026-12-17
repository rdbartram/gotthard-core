# 03 Admin-assisted recovery

Status: **draft v0.1, G0 approved 2026-12-12.** Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0). Shared rules are in [00-overview.md](00-overview.md). This construction reuses the roster of [02](02-device-group.md).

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
5. **Immediate or pending for 72 h.** Under `account_access = immediate` (see [Business recovery policy](#business-recovery-policy-got-42-g4)), each of the person's devices installs the roster at once, unless one of them already vetoed a recovery under this parent (**draft for Ryan:** a "no" to a recovery that applies at once doesn't count, [02](02-device-group.md#an-early-no-to-old-messages)) or a device-signed proposal of theirs is pending (for example leaving the tenant or switching to `delayed`; only a pending user recovery is superseded, [02](02-device-group.md#tenant-signed-rosters-got-42-g4)), notifies the person and reports `TenantRecoveryApplied`. `D'` then continues with step 6 at once. Under `delayed`: every device of the person, and every other member deciding whether to add `D'` to a shared space, applies [02](02-device-group.md)'s rules: the update is pending until `RECOVERY_DELAY_SECS` after that device first saw it, the person's devices notify the person at once, and any current device can deny it with a signed `PendingVeto` (leaving the tip unchanged) or supersede it with an ordinary device-signed `n+1`.
6. **Finish.** Once the roster is effective, `D'` rejoins spaces as in [02](02-device-group.md). A new recovery code (a device-signed roster update replacing the `user_recovery` signer) comes only after the old messages, as the next point says.
   - **Draft for Ryan. The old code stays important, with or without a company copy.** It can be the only thing that brings the old messages back: today they don't come back from the company copy alone. A new code ends that after 72 hours. So after a company recovery the app doesn't offer a new code until the old messages are back, or the person confirms that they give them up. If somebody else may have the old code, the app offers a new one at once and says what will be lost. Still open is how long the old code stays valid.

### Replacing the printed code

**Draft for Ryan.** Anna can print a new recovery code at any time from a listed device. The app calls `propose_new_recovery_code`, which signs a device list with the new code's two public keys. This is a sensitive change: each device waits 72 hours from when it first saw it, and every device can stop it.

- **The new code counts for sure only when a new copy is stored.** The stored copy was sealed to the old code. So the first device that is online after the 72 hours makes an account commit at once and uploads a copy for the new code. If that fails, it tries again on every sync. No copy for the new code is uploaded during the 72 hours.
- **Until then, keep at least one device.** The app must say so. If Anna loses every device in between, the old code can no longer start a recovery, and the new code doesn't open the copy.
- **Keep the old sheet too.** The app says: "Keep the old sheet until the app tells you that the new one is ready." If the new code alone can't open the copy during a recovery, the app offers "enter both codes". The new code then signs the recovery, and the old one only opens the copy. The 72 hours and the Stop apply as always. If the old sheet is gone, this doesn't help, and only the advice to keep a device protects her.
- **When the old sheet may go.** Only when no change is pending, a copy for the new code is stored, and every listed device has signed a history wrap under a list that names the new code. A device signs one for each account commit, its own or another device's. Example: the laptop has changed over, but the phone saw the change a day later. If the phone makes a commit in between, its copy is for the old code again and replaces the laptop's. So a device that is never online keeps the old sheet necessary until Anna removes it.
- **If somebody else has the old code.** It can't start or finish a recovery any more, and can't shorten the 72 hours. Copies for the new code don't open with it. But a dishonest server that kept an old copy and its share can open that copy with the old code for good. That was possible from the day the copy was uploaded, and a new code can't take it back ([02](02-device-group.md#limits-of-the-recovery-delay-and-code-rotation)). "Enter both codes" gives the finder nothing on top, because it needs the new code as well.
- **If a thief has a listed phone.** The call signs only what that phone could already sign before. Every other device sees the change and can stop it for 72 hours. If Anna has no other device, nobody stops it.
- **After a company recovery** the app holds the new code back, as step 6 says. The core doesn't refuse the call: it doesn't know whether the old messages are back, and it must still allow the call if somebody else has the old code. The app therefore asks before it calls.

### Business recovery policy (GOT-42, G4)

The tenant sets a `TenantRecoveryPolicy` ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)), which each person's devices copy into the `tenant_recovery` signer entry at enrolment. Changing it is a sensitive change.

- **Account access.** With `immediate`, the tenant-signed roster `n+1` applies at once, with notice to the person's devices and a Change log entry (step 1). With `delayed`, it waits 72 h as before.
- **History.** The tenant seal has the R1 tiers ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3)). The server releases the tenant history share:
  - immediately, if the policy is `two_admins_immediate` and it holds two `AdminApproval`s from **distinct admin accounts** in the tenant's current admin set;
  - otherwise after `RECOVERY_DELAY_SECS` with no device-signed cancel and no veto.
  - **Draft for Ryan.** Both need the version that the recovery builds on to be in effect by the server's clock, also with two admins. The 72 hours start when the server stored the recovery or when that version took effect, whichever is later ([02](02-device-group.md#late-changes)).
- **Release rule** (GOT-42 T11):
  - The user seal and the tenant seal each have their own escrow share. A roster signed by the parent's `user_recovery` signer can release only the user share; a roster signed by its `tenant_recovery` signer only the tenant share. Any other pairing is refused.
  - The policy and the tenant key are read from the **parent** roster, never from the proposal.
  - A verified device-signed cancel, or a verified veto of any recovery-signed proposal under the parent, blocks both paths. It is checked before any approval is counted.
  - Approvals count only under `two_admins_immediate`. Under `after_delay` they are ignored.
  - The admin set must verify under the parent's `tenant_recovery` key, and its version and `SHA-256(tls(TenantAdminSetTBS))` must equal the `admin_set_version` and `admin_set_hash` in the parent's `TenantRecoveryPolicy`, before any approval is checked against it. Otherwise no approval counts and only the 72-hour rule applies. A set the tenant key signs alone, such as one listing a sock-puppet second admin, therefore counts nothing until the person's devices name it in a device-signed (sensitive, 72 h, vetoable) roster change (T11b r1, I1).
  - Count distinct admin **accounts**, not devices or approvals. An approval by a device whose key is the tenant recovery key never counts. A set that is empty, has more than 64 entries, lists a device twice, or lists one signature key twice (under one account or two) counts nothing.
  - The tenant release request names no epoch. The server releases its latest tenant share, so a first asker cannot bind the release to a wrong epoch.
  - **History veto after an immediate install.** Under `account_access = immediate` the person's previous devices leave the roster at once, but each can still sign a `PendingVeto` for the installed tenant roster under the parent's key list. The veto does not undo account access. **Draft for Ryan:** it raises no `ForkDetected` either ([02](02-device-group.md#an-early-no-to-old-messages)). The server then refuses the tenant history share on both paths.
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
  - **Draft for Ryan. Make the first company copy at once.** Joining takes effect after 72 hours without an account commit, so nothing would be sealed to the company until the next commit, up to seven days later. If the person loses every device in between, the company can't bring the old messages back. So the first device that sees that joining has taken effect makes an account commit and uploads both tiers and the share for the new epoch. It tries again on every sync until this has worked. The new epoch is needed because the server keeps the first share of each epoch.
  - **Draft for Ryan. Whoever commits makes the copies.** Only the device that made an account commit uploads copies for its epoch, for the user and for the company. It does so only after the server has accepted the commit as the one for that epoch. Two reasons:
    - The server keeps the first share of each epoch. If a laptop that is catching up uploads copies for commits of the phone, the phone's share no longer fits, and the old messages don't open.
    - Phone and laptop can commit at the same moment. Only one commit wins. A copy from the other leads into a group that nobody else is in.

    A device that processes another device's commit uploads only its own list of messages again ([02](02-device-group.md#account-archive-entries)). The label on a stored copy is unsigned, so it never decides whether a device uploads the copies for its own commit. Each device makes a company copy of its own once, because it can't see which company a stored copy is for. If the person leaves the company, the device forgets this.
  - **Draft for Ryan. Missing copies.** The committing device can be lost after the server accepted its commit and before its copies arrived.
    - **What is valid then?** The copies of the epoch before, with their share, as long as none of the lost device's uploads for the new epoch arrived. What the lost device wrote since then is not in them. **Draft for Ryan.** Once its new history tier or share has arrived, the old copy no longer opens: the new tier overwrote the old one.
    - **The label goes last.** For each copy the device uploads the history tier and the key share first, and the part with the label last. In an app, the label waits until the server has confirmed the share. A label for the current epoch then means that all of it is stored. If the device is lost in the middle, the printed code can fail with `RecoveryKeyMismatch` until another device steps in, because the new history tier may not fit the old part with the label. **Draft for Ryan.** The company's copy fails the same way, and worse: the release gives the latest tenant share, which no longer fits the old label. **Draft for Ryan.** If the lost device was Anna's only one, nobody steps in, and the gap is permanent for that copy. **Draft for Ryan.** A share stored ahead for a later epoch breaks the rule that a current label means all of it is stored. Nothing yet says who may write copies or shares. The single request in the next point closes this gap.
    - **Who makes the next ones?** If a device sees on a sync that the stored copy is older than the account epoch, it waits one hour on both of its clocks. If the copy is still missing then, it makes a commit of its own and uploads copies for that. The hour counts from the first sync that saw a copy missing, and a new epoch doesn't start it again. Otherwise a listed stolen phone that commits every 50 minutes would put it off for good. It ends only when copies for the current epoch are stored. **Draft for Ryan.** The app saves the start of the hour, or an app that restarts more often than once an hour never steps in. The monotonic clock can't be compared across a reboot, so after a reboot the saved start counts on the wall clock only, and the monotonic hour starts again from the first sync after the reboot.
    - **No loop.** A device that has uploaded copies for the current epoch doesn't look at the label. So somebody who keeps storing junk with an old label causes at most one commit an hour in the account. Junk with the current label hides a missing copy until the next ordinary commit, at most seven days later. **Draft for Ryan.** Junk with a label doesn't only hide a missing copy: it overwrites the stored one, so the last good copy is gone. The same holds for a share stored ahead. Nothing yet says who may write copies or shares.
    - **Open for the server.** If commit, copies and shares travel in one request, and the server stores all or nothing, this gap disappears. Until then the server must also let a recovery join at the epoch of the last copy, although a later commit exists.
  - **Remaining gap.** Between the moment joining takes effect and the next time a device is online, there is no company copy.
  - **Draft for Ryan. Sometimes a second wait of 72 hours.** If a device was not online again after the commit of which the copy was made, its old messages come back 72 hours later than the others, because its list is sealed under an older key that opens only once the list of the committing device has taken effect. Example: the phone commits while the laptop is off, and then both are lost. The app keeps the released copy and tries again on each sync. Until the second wait is over, it says that older messages are still on their way and must not say that they are lost.
  - **Draft for Ryan. Limit: a device whose list never reached the committing device.** A newly paired phone can make its commit and copy before any list of the laptop has reached it. The copy then names the laptop with a count of 0, and the laptop's old messages stay closed for good, even if the laptop comes back online. Only a later copy that names the laptop's list helps, for example after the laptop's own next commit.
  - **Wrapping again.** A device wraps the previous key again after processing another device's commit, and once more before it seals copies, in case the first wrap was lost in a restart. That costs at most one more wrap per copy.
  - **Draft for Ryan. Limit: a removal can be hidden for a while.** If the device that commits a removal is lost before it uploads new copies, the server can hide that removal without an alarm until another device makes new copies. The newest copy still fits the list from before the removal. Anna's new device list names only her new device all the same, and the removed device gets no proof for its messages.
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
  - Its transport is described [below](#delivering-the-policy-and-the-admin-set-draft-for-ryan). Its key-transparency entry belongs to a later S0b task. The set that counts is the one the effective device-signed roster names by version and hash ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)), so the server cannot present another, older or newer. A holder of the tenant key alone can change it only with a tenant-signed roster, which is a delayed recovery: 72 hours, and any device can veto it ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)). Removing an admin therefore also takes a roster change, signed by a device or by the tenant. The client checks approvals against it at the tenant gate below, and stores none ([07](07-state-store.md)).

### Delivering the policy and the admin set (draft for Ryan)

> **Draft for Ryan (S0b T3).** The server only carries these objects. It cannot change them, and a device copies them into its roster only through a device-signed change. The tenant itself can also change the policy, the set and its keys in a roster it signs, as a delayed recovery ([02](02-device-group.md#tenant-signed-rosters-got-42-g4)). The checks in this section do not run on that path.

**The signed policy.** The tenant recovery key signs the `TenantRecoveryPolicy` under its own label:

```
struct {
    opaque label<V> = "gotthard/v1/tenant-policy";
    uint16 version = PROTOCOL_VERSION;
    opaque tenant_id[32];
    uint64 policy_version;             /* starts at 1; 0 is refused */
    TenantRecoveryPolicy policy;       /* encoded as in the roster */
} TenantPolicyTBS;
```

On the wire: the fields from `tenant_id` on, then `opaque signature<V>` of exactly 64 bytes. Decoding is exact. The policy hash is the SHA-256 of `TenantPolicyTBS`.

**The signed admin set.** On the wire: `admin_set_version` and `admins<V>` as in `TenantAdminSetTBS`, then `opaque signature<V>` of exactly 64 bytes. Decoding is exact. It refuses an empty set, more than 64 entries, a key that is not 32 bytes, and a device or key listed twice.

**The enrolment anchor.** The Setup code delivers `TenantEnrolmentAnchor { tenant, recovery_key, seal_key }`. `recovery_key` is the tenant signing key from above, and the same key that business spaces pin in their `TenantAnchor`. `seal_key` is a separate HPKE key. Every use of the signing key has its own label or tag, so a signature for one purpose never verifies for another.

**Enrolment.** This is the only way into a tenant. A new account never belongs to one: a business account is created like any other and then enrolled. The price is that the company cannot recover a new account until the enrolment takes effect, 72 hours later. In this order:

1. The account has no `tenant_recovery` signer yet, else `TenantAlreadyEnrolled`.
2. The policy names the anchor's tenant, and the policy and the admin set verify under the anchor's `recovery_key`, else `TenantSignatureInvalid`.
3. The set's version and hash are the ones the policy names, else `AdminSetMismatch`. Without a set, the policy must name version 0 and a zero hash. A real set never has version 0.
4. The device signs a roster that adds the `tenant_recovery` signer with this policy, and the `tenant_seal_key`. That change is sensitive: 72 hours, and any device can veto it.

**Updates.** A new policy or a new admin set always comes as a newly signed policy. The anchor's `recovery_key` and `seal_key` must be the enrolled ones, else `TenantSignatureInvalid`; an update never changes a key. Steps 2 and 3 then apply. An older admin set, or another one with the same version, gives `AdminSetRollback`. An update that changes nothing gives `Codec`. The result is a sensitive device-signed change like enrolment. Until it takes effect, only the old admin set counts.

**One change at a time.** While another change is pending, enrolment and updates fail with `RecoveryNotYetEffective` and the time to try again. Nothing is signed and no fork is reported. Repeating the same call returns the same signed roster.

**Highest version.** A set with the highest possible `admin_set_version` blocks every later set on that account, because no set can be newer. An admin who holds the tenant key could sign one before leaving. No update repairs this. The tenant has to sign a roster that names a lower version, as a delayed recovery, and that roster should also replace the tenant key, because the departed admin may still hold it.

**Known gap.** The roster does not store `policy_version`, so a device cannot yet refuse an older policy. A server can replay one that the tenant really signed: at enrolment, or in an update if it names the same admin set. The tenant's key-transparency entry ([08](08-key-transparency.md#tenant-entry)) names the current policy. Devices don't look it up yet; that closes the gap in a later S0b task. Two effects matter:

- It can lower the protection, for example from `delayed` back to `immediate`.
- At enrolment, an old policy together with its old admin set makes a **removed admin** count again.

Until then the 72-hour wait and the veto are the only protection, and people can only veto what they recognise. `DeviceChangePending` does not say that a company is involved. So before the wait ends, the app must read the pending roster and show the company, and the old and the new policy.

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
6. **Honest limit.** Because an appointed `admin` can add their own devices/account to the space, P3 amounts to **visible, logged tenant read access** (as in D-011's owner of last resort). A returning dormant `owner` still outranks the appointed `admin` under the capability ceiling, and any live manager who sees the notice can cancel during the 72-hour window. **Late/offline activation split (I1):** because each receiver starts its 72-hour timer at local first observation, not only a server timing deliveries, **an honest device that was offline when the notice arrived** will also reject a timely activation with `TakeoverNotMatured` and drop out of the MLS group until S0b key transparency. Recommended client behaviour when this happens: warn the user clearly that a takeover activated while the device was offline, and let the device rejoin the space through ordinary device sync / external rejoin once the user confirms. The operator is never a tenant admin and holds no anchor key. Spaces with zero remaining members use the recovery share rather than P3.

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
- **Refusing an older policy that the tenant really signed (draft for Ryan, S0b T3).** Devices check the tenant's signature at enrolment and on every update, but not yet whether the policy is the latest one. See the known gap [above](#delivering-the-policy-and-the-admin-set-draft-for-ryan).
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
