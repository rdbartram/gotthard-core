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
- The operator never holds it or any share of it.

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
5. **Pending for 72 h.** Every device of the person, and every other member deciding whether to add `D'` to a shared space, applies [02](02-device-group.md)'s rules: the update is pending until `RECOVERY_DELAY_SECS` after that device first saw it, the person's devices notify the person at once, and any current device can deny it with a signed `PendingVeto` (leaving the tip unchanged) or supersede it with an ordinary device-signed `n+1`.
6. **Finish.** Once the roster is effective, `D'` rejoins spaces as in [02](02-device-group.md). The person then prints a new recovery code (a device-signed roster update replacing the `user_recovery` signer).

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

- **A malicious admin.** The admin can take over any account whose roster lists the tenant key. The controls are the delay, the notice to the person's devices, the cancel and the log, not prevention. If the person has no device left, nobody cancels.
- **Notice against a withholding server.** As in [02](02-device-group.md) Q2.2, notice to every device needs key transparency (next S0 plan).
- **Restoring data, as written.** The tenant key only signs, so admin-assisted recovery inherits [02](02-device-group.md) Q2.1: it restores the account and shared spaces (other members re-add `D'`) but not single-person spaces or the archive, unless G0 adds a seal (Q3.2).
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
