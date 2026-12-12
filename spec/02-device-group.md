# 02 Per-person device group and recovery code

Status: **draft v0.1, awaiting G0 review.** Shared rules are in [00-overview.md](00-overview.md).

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
- Provider HKDF-Expand: recovery-code checksum, recovery key derivation, archive keys.
- Provider AEAD: archive entries.
- Signatures (Ed25519, through `Signer` and `OpenMlsCrypto::verify_signature`): roster signatures.
- Provider hash (SHA-256): the roster hash chain (overview O1).
- Provider RNG: recovery-code entropy, archive entry IDs, nonces.

## Construction

### Account group

- The account group is an MLS group in the suite of the overview. Its group ID `account_id` is 32 random bytes (D-021).
- Its members are exactly the devices of the accepted roster. A device accepts an MLS commit to the account group only if the resulting member set matches the roster it holds as effective.
- The account group runs construction 01 with rule `Allow`, so a new device of the person walks the account group's history chain back to the account's first epoch. (This is a consequence of archive entries being sealed under `H_acct`; see Q2.8.)

### Roster format

```
enum { user_recovery(1), tenant_recovery(2), (255) } RecoverySignerKind;

struct {
    RecoverySignerKind kind;
    opaque signature_key<V>;      /* Ed25519 public key */
} RecoverySigner;

struct {
    uint16 version = PROTOCOL_VERSION;
    opaque account_id[32];
    uint64 roster_version;        /* n */
    opaque prev_hash[32];         /* RosterHash(n-1); all zero for n = 0 */
    opaque device_keys<V><V>;     /* Ed25519 public keys of the devices */
    RecoverySigner recovery_signers<V>;
} RosterTBS;

enum { device(1), recovery(2), (255) } SignerKind;

struct {
    RosterTBS tbs;
    SignerKind signer_kind;
    opaque signer_key<V>;         /* must be listed in version n-1 */
    opaque signature<V>;
} SignedRoster;
```

- `signature = Sign(signer, "gotthard/v1/roster" ‖ tbs ‖ signer_kind ‖ signer_key)`, using the overview's encoding of `‖`.
- `RosterHash(n) = Hash("gotthard/v1/roster" ‖ SignedRoster(n))`, over the whole signed roster.
- `recovery_signers` holds exactly one `user_recovery` signer (the printed recovery code). It may also hold one `tenant_recovery` signer ([03](03-admin-assisted-recovery.md)). The format is the same in both stubs; see Q2.9 for a threshold field.
- Device keys are the devices' MLS signature keys, so the roster and the MLS credentials name the same keys.

### Accepting roster version n+1

A device holds one **effective** roster version `n`. It considers a `SignedRoster` claiming version `n+1` only if `version`, `account_id`, `roster_version = n+1` and `prev_hash = RosterHash(n)` all match, the encoding has no trailing bytes, and the signature verifies under `signer_key`. Then:

1. **Signed by a device** whose key is in `device_keys` of version `n`: **effective at once.**
2. **Signed by a recovery signer** listed in `recovery_signers` of version `n`: **pending.**
   - The device records `first_seen`, the moment *this device* first saw this exact roster, in its own persistent state. The server cannot set or shorten it.
   - The device notifies its user at once ("Recovery started for your account; it completes in 72 h unless you cancel").
   - It becomes effective when `now − first_seen ≥ RECOVERY_DELAY_SECS` (259 200 s, 72 h), provided no device-signed `n+1` has been seen.
3. **Cancel.** A device-signed version `n+1` seen before the pending one became effective **cancels** it. The device-signed version becomes effective; the pending one is discarded. Cancelling is how a user who still has a device stops a recovery they did not start.

Each device keeps the chain of effective versions it has accepted; a version that does not extend it is rejected. Two different device-signed versions `n+1` are a fork (Q2.5).

### Recovery code

The printed recovery code is the offline recovery key. It never stays on a device after setup.

1. At setup, the first device draws `r`, the code's secret, from the RNG (length: Q2.7).
2. **Checksum** for typing errors: `c = HKDF-Expand(r, "gotthard/v1/recovery-code", 4)` (proposal: the briefs fix the label, not the derivation). The printed code is `encode(r ‖ c)`; the encoding (for example Crockford base32 in groups) is Q2.7. A code whose checksum does not match is rejected before any use.
3. **Binding the code to its public key:** `seed = HKDF-Expand(r, "gotthard/v1/recovery-bind" ‖ account_id, 32)`. The Ed25519 key pair is generated from `seed`, and its public key is the `user_recovery` signer in the roster. The binding to `account_id` means the same code cannot act as the key of another account. This derivation is a recommendation (Q2.3).
4. The first device lists the recovery public key in roster version 0, shows the code once (to print or store in a password manager), and deletes `r` and `seed`.
5. **Using it.** On a new device the user enters the code. The device gets `account_id` from the server (a wrong one only yields a key that does not match the roster), derives the key pair, checks that its public key is the `user_recovery` signer of the latest effective roster, and signs roster `n+1` that lists the new device (and typically drops the lost ones).

### Account archive entries

Each device of the person seals, into the account group's storage:

- for each space the person is in: the space's latest `H(e)` and the space's GroupInfo with its ratchet tree (needed for an external commit, and never stored in plaintext, D-021);
- for each `Deny` break ([01](01-history-keys.md)): the space's `H(e)` from just before the break;
- after a ReInit ([01](01-history-keys.md) Q1.6): the old group's last `H(e)`.

```
K_arch = HKDF-Expand(H_acct(a), "gotthard/v1/account-archive" ‖ account_id ‖ a ‖ entry_id, Nk)
entry  = AEAD(K_arch, ArchivePayload)
```

where `a` is the account group's current epoch, `entry_id` is 32 random bytes, the associated data is `struct { uint16 version; opaque account_id[32]; uint64 a; opaque entry_id[32]; }`, and `ArchivePayload` is `struct { opaque space_id[32]; uint64 epoch; opaque history_key[32]; opaque group_info<V>; }`. How often entries are written is Q2.6.

### Rejoining spaces with a new device

- **Single-person spaces:** the new device opens the archive entry, takes the GroupInfo and joins by **external commit** (the only public handshake message allowed, D-021).
- **Shared spaces:** another member's device adds the new device by commit, after checking that the device is in the person's **effective** roster (from that member's own view, delay included). That member is the committer, so it uploads the history wrap ([01](01-history-keys.md)).

### New-device cool-off

A device added by a device-signed roster gets no bulk key release for `NEW_DEVICE_COOL_OFF_SECS` (24 h) unless an existing device approves it, and the other devices are notified. This is a client and key-service limit, not a cryptographic property of this construction.

## Security goals (malicious server)

1. **Only signed devices join.** A device accepts a device into an account's roster (and so into the account group and the person's spaces) only if the roster version was signed by a device of the previous version, or by a recovery signer of the previous version **and** `RECOVERY_DELAY_SECS` have passed since this device first saw it without a device-signed cancel. The server cannot add devices.
2. **No rollback or skipped versions.** Versions extend a hash chain; the server cannot make a device accept an older roster or a version that skips one.
3. **Recovery is cancellable from any remaining device** that sees the pending update in time.
4. **The recovery code works only for its own account.** A code yields only the key bound to its `account_id`.
5. **Archive confidentiality.** The server learns no archived `H(e)` or GroupInfo. Devices removed from the account learn no archive entry sealed after their removal (by [01](01-history-keys.md) goal 2 applied to the account group).

## Non-goals

- **Notification against a withholding server.** The server can hide a pending recovery from the person's devices, so nothing cancels it (Q2.2). This stub relies on key transparency (akd, next S0 plan) for the person's devices to see every roster version.
- **A stolen, unlocked device.** It is a device of the current roster and can sign updates that take effect at once, including cancelling recoveries (Q2.4).
- **A stolen recovery code with no device left to cancel.** After the delay, the thief controls the account.
- **Time.** The delay uses the device's clock; a device whose clock is moved forward shortens its own delay.
- **Key transparency itself** (the next S0 plan) and the akd encoding of the roster.

## Open questions

- **Q2.1 Recovering data with the code alone (the largest gap).** The recovery key only **signs**. After recovery with no old device online, the new device can sign roster `n+1` and join the account group by external commit, but an external committer obtains only the *new* epoch's secrets: it cannot produce or open `W(e→e+1)` into the account group's earlier epochs, so it cannot open any archive entry. Nothing in the sources gives it a path. Also, the account group's own GroupInfo would have to be available to a device holding only the code. As written, **the code alone restores the account but not the data**, which contradicts the stated limit "losing every device *plus* the recovery key loses the data" (implying the code alone suffices). Options:
  - (A) Also derive an HPKE key pair from `r`, list its public key in the roster, and have devices HPKE-seal the account group's latest `H_acct` (and its GroupInfo) to it. Devices then hold only a public key, and removed devices learn nothing. This uses provider HPKE (not in the four listed components) and needs a derivation label.
  - (B) Devices keep a symmetric key derived from `r` and seal the latest `H_acct` under it. Only listed components plus one label, but every device holds a long-term secret: a removed device could open later seals until the code is reprinted.
  - (C) Accept that the code restores the account only, and change the product statement.

  Under (A) or (B), anyone with the code reads the data at once; the 72 h delay then protects only roster acceptance (other members, shared spaces), not the person's own archive. **Recommendation:** (A), with that trade-off stated plainly. G0 decides, because it adds a component and a label.
- **Q2.2 Withholding.** The 72 h delay protects only if the person's devices see the pending roster. **Recommendation:** treat it as unguaranteed until akd; then devices check their own akd entry regularly, and a roster version they have not seen is an alert.
- **Q2.3 Code to key.** The proposal above derives the Ed25519 seed with HKDF-Expand under `recovery-bind`, bound to `account_id`. **It cannot be built under the provider-only rule as pinned:** `OpenMlsCrypto::signature_key_gen` takes no seed, and `SignatureKeyPair::from_raw` (openmls_basic_credential 0.6.0) needs the public key already computed, which needs an Ed25519 primitive outside the provider. Options: (A) allow one named exception (an Ed25519 seed-to-public-key function, for example from the provider's own dependency tree) for this purpose only; (B) make the code encode the raw key pair rather than derive it, losing the `account_id` binding; (C) the code encodes a random `r` and the device stores nothing derivable, so the public key in the roster is checked by signing with a key generated from `r` through a seeded generator, which also does not exist. **Recommendation:** (A), decided at G0 as an exception to the provider rule.
- **Q2.4 Device-signed updates take effect at once.** A stolen, unlocked device can remove the other devices and the recovery signer at once, leaving no way back. **Recommendation:** updates that change `recovery_signers`, or remove every other device, are also pending for `RECOVERY_DELAY_SECS` and can be cancelled by any other device. G0 decides; it trades stolen-device takeover against slower legitimate rotation.
- **Q2.5 Forks.** Two valid device-signed versions `n+1` can arise from two devices racing, or from a stolen device. **Recommendation:** accept neither, alert the user, and require a device-signed `n+2` that names the chosen branch's hash.
- **Q2.5a Split views from per-device delays.** The delay is counted per device, so the server can time deliveries: device X sees the recovery-signed `n+1` early and accepts it after 72 h, while device Y receives the device-signed cancel first and accepts that instead. Devices (and other members) then disagree on the effective roster. **Recommendation:** treat any two different effective versions `n+1` seen by the person's devices as a fork (Q2.5); with akd, a single published version decides, and until then the split is a stated limit.
- **Q2.6 Archive frequency and freshness.** Sealing every space epoch is heavy; sealing too rarely leaves GroupInfo stale for external commits. The server can also serve old archive entries. **Recommendation:** seal on every commit to a single-person space and on every `Deny` break; for shared spaces only the break keys (members re-add). Freshness relies on the account group's own history and on akd.
- **Q2.7 Code length and encoding.** RFC 5869 expects a PRK of at least the hash length, which suggests 32-byte `r` (about 52 base32 characters). 16 bytes (128 bits) gives a shorter print but departs from that. **Recommendation:** 32 bytes, Crockford base32 in groups of four, with the 4-byte checksum.
- **Q2.8 The account group must be `Allow`.** Inferred, not stated in the sources. **Recommendation:** fix it as a rule of construction 2.
- **Q2.9 Threshold field.** D-011 allows rules that need several approvers. Adding a field later is a new protocol version. **Recommendation:** add `uint8 threshold` (1 today) per signer kind now, see [03](03-admin-assisted-recovery.md) Q3.3.
- **Q2.10 Genesis.** Roster version 0 is signed by the first device itself; nothing authenticates it before akd. **Recommendation:** trust version 0 through the in-person enrolment invite (§16) and, from the next plan, akd.
- **Q2.11 External commits before the delay.** A recovered device could make its external commit before its roster is effective anywhere. **Recommendation:** honest devices refuse to merge a commit whose committer is not in an effective roster, treat it as an alert, and the recovered device waits for its own delay before joining.
- **Q2.12 Ordinary device addition** (an existing device approves a new one with a code). **Recommendation:** reuse the pairing mechanism of [03](03-admin-assisted-recovery.md) under the same `pairing-code` label.

## Model

ProVerif model: `models/proverif/device_group.pv` (Task 3).

Abstraction: signatures are ideal; time is abstracted to an event `DelayElapsed(a,d)` that the accepting device emits only after its own wait. The attacker owns the network and the server.

Queries it must prove:

- Injective correspondence: `event(DeviceAccepted(a,d)) ==> event(SignedByDevice(a,d')) || (event(SignedByRecovery(a,d)) && event(DelayElapsed(a,d)))`.
- Sanity (must report `is false`): recovery is reachable, meaning `DeviceAccepted` occurs through the recovery path.

Not modelled in S0: real time and clock attacks, cancellation races (a Tamarin model of recovery and revocation is the research recommendation), withholding (Q2.2), and data recovery (Q2.1).
