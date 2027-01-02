# 00 Overview: threat model, suite, encoding and labels

Status: **protocol v3, Draft for Ryan** (D-025, 2027-01-02; supersedes v2). G0 approved the v1 baseline on 2026-12-12.

This file fixes the rules that every construction in `spec/01`-`06` shares.

> **Any change to this file is a new protocol version.** That covers the threat model, the suite, the version rules, the wire encoding, the constants and the label table. A change bumps `PROTOCOL_VERSION`. Protocol v2 and (**Draft for Ryan**) protocol v3 retain the registered `gotthard/v1/` label bytes and change the encoded version in versioned transcripts. There is no in-place edit after G0. Before G0, edits are drafts and go through the review log in [README.md](README.md).

## 1. Scope: six constructions

gotthard-core designs no protocols. It wires audited components together. D-024 adds chunked item sealing to the five G0 constructions.

| # | Construction | Stub |
|---|---|---|
| 1 | History keys for new members | [01-history-keys.md](01-history-keys.md) |
| 2 | The per-person device group, including the recovery code | [02-device-group.md](02-device-group.md) |
| 3 | Admin-assisted recovery | [03-admin-assisted-recovery.md](03-admin-assisted-recovery.md) |
| 4 | The search index segment format | [04-index-segment.md](04-index-segment.md) |
| 5 | Share links | [05-share-links.md](05-share-links.md) |
| 6 | Chunked item sealing (D-024) | [06-chunked-sealing.md](06-chunked-sealing.md) |

Anything beyond these is cut. The recovery code remains part of construction 2. Each construction gets a spec stub and a ProVerif model (`models/proverif/`) before any glue code.

## 2. Threat model: a fully malicious server

The server is **fully malicious** (research class I). Every construction claims its security goals in this model, feature by feature.

The server, and anyone who compromises or compels its operator, controls:

- every server, the database, the object store, the edge and DNS;
- the web server that serves the client code (see the honest limits below).

Toward the clients it can:

- drop, delay, replay, reorder, forge and substitute any message or object it stores or relays;
- serve old state (rollback) and different state to different clients (fork);
- add devices or members in its own records;
- withhold messages from some devices and not others.

It cannot:

- read a key generated on a device, unless the device gives it out;
- forge a signature or an AEAD ciphertext without the key.

Other actors that the stubs consider:

- **external attackers** with network position or stolen credentials;
- **removed members** who try to keep access;
- **compromised devices**, which see what their user sees. Detection can only limit and alert.

### Honest limits that apply to every construction

- **Metadata is visible.** The server sees sizes, timings, counts, opaque identifiers and who fetches what.
- **Plain browsers.** In the web client's reduced-verification mode, the server can serve modified client code that reads everything the user sees, including a URL fragment. The constructions protect native clients, and the web client once its code can be verified. The models assume honest client code.
- **Availability is not protected.** The server can always refuse service or delete ciphertext.
- **The recovery code reads history after 72 hours, or at once with the operator.** Under R1 (GOT-42 G2/G3) the recovery code alone opens only the account's GroupInfo at once. Archived history needs a per-seal escrow share that the server releases only after a recovery-signed roster has been pending for `RECOVERY_DELAY_SECS` with no cancel and no veto ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3)). A code thief who is not the operator therefore waits 72 hours, announced and vetoable. **A code thief colluding with the operator reads history at once.** With no device left to veto, the thief gets everything after 72 hours. Business admin recovery has its own release rule ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)).
- **Post-quantum scope limits (Draft for Ryan, v3, D-025).** Protocol v3 provides post-quantum confidentiality and authentication for MLS groups and Gotthard core objects, using pure lattice primitives (`ML-KEM-1024` and `ML-DSA-87`) with **no classical hybrid fallback** (if ML-KEM or ML-DSA is broken, there is no classical backstop; a non-lattice control-plane hedge such as SLH-DSA stays deferred under D-025 item 7). Outside `gotthard-core`'s MLS and core objects: **passkey login stays classical** (separate from the E2EE key hierarchy); **key-transparency (`akd`/VRF and C2SP) limits stay as they are** (`akd` VRF label privacy remains classical `ECVRF-EDWARDS25519-SHA512-TAI`, RFC 6962 Merkle hashing remains SHA-256, and C2SP directory-log `0x01` / witness `0x04` signatures remain Ed25519 until a separate KT transition is approved in [08](08-key-transparency.md)); and inbound-mail OpenPGP key upgrades (RFC 9980) are tracked separately (D-025 item 7).

Under `Allow`, compromise of a successor history key that reaches epoch 1 also exposes reachable pre-migration history. Predecessor keys do not yield successor keys. A migrator can omit old objects, and a server can withhold bridges, author evidence or proofs. Members in separate partitions can discover conflicting successors only after receiving authenticated evidence. See [01](01-history-keys.md#reinit-and-cross-group-history-q16).

## 3. Components

Only these are used, all through OpenMLS and its crypto provider:

| Component | Interface | Used for |
|---|---|---|
| MLS RFC 9420 | `openmls` | Groups: spaces, account groups |
| MLS exporter | `MlsGroup::export_secret` (RFC 9420 §8.5, `MLS-Exporter`) | History keys `H(e)` |
| HKDF-Extract | `OpenMlsCrypto::hkdf_extract` | **Draft for Ryan (v3):** normalising secrets shorter than SHA-384's 48-byte PRK minimum before `HKDF-Expand` |
| HKDF-Expand | `OpenMlsCrypto::hkdf_expand` | Every derived key |
| AEAD | `OpenMlsCrypto::aead_encrypt` / `aead_decrypt` | Every wrap and seal |
| Signatures | `Signer`, `OpenMlsCrypto::verify_signature` | Rosters, manifests |
| Hash | `OpenMlsCrypto::hash` | Hash chains (rosters, manifests) |
| Randomness | `OpenMlsRand` | Secrets, identifiers, nonces |

No primitive crate is a direct dependency (no ed25519-dalek, hpke-rs, aes-gcm, sha2 or hkdf).

The construction briefs list four components: the exporter, HKDF-Expand, AEAD and signatures. The hash and the RNG above are the suite's own, reached through the same provider; constructions 2 and 4 need a hash for their chains, and every construction needs randomness. See open question O1.

## 4. Suite and version rules

- **One suite (Draft for Ryan, v3, D-025 item 1):** `MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87`, `draft-ietf-mls-pq-ciphersuites-09` code point `0x0022`, served by the OpenMLS **libcrux provider** (`openmls 0.10.0`, `openmls_libcrux_crypto 0.5.0`, `openmls_traits 0.7.0`, `openmls_memory_storage 0.7.0`; D-025 item 1, reopening D-023). Note that `openmls_traits` 0.7.0 names code point `0x0022` `Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` in Rust, whereas `draft-ietf-mls-pq-ciphersuites-09` spells the suite `MLS_192_…` for SHA-384's 192-bit collision strength; the wire code point is `0x0022` in both. This replaces v2's `0x0010` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`) and v1's former draft `0x004F`. It uses pure `ML-KEM-1024` for confidentiality and `ML-DSA-87` for authentication, with **no classical hybrid fallback**. The honest claim is **post-quantum confidentiality and authentication for MLS groups and Gotthard core objects** (history keys/wraps/bridges, single-shot and chunked items, search index segments/manifests, share-link wraps, device rosters, removal seals, pending vetoes, recovery seals/approvals, and local sealed snapshots); **passkey login stays classical** and **the `akd`/VRF and C2SP key-transparency limits stay as they are** (§2, [08](08-key-transparency.md)).
- **Suite parameters used in the stubs (Draft for Ryan, v3):**
  - `Nh = 48` (SHA-384 output, MLS exporter length for v3 history keys, and minimum `HKDF-Expand` PRK length);
  - `Nk = 32`, `Nn = 12`, authentication tag = `16` (AES-256-GCM key, nonce and tag);
  - KEM: `ML-KEM-1024` (FIPS 203, HPKE KEM `0x0042`), public key `1,568` B, encapsulation `1,568` B, `DeriveKeyPair` IKM `(d, z)` seed `64` B;
  - signatures: `ML-DSA-87` (FIPS 204, `SignatureScheme::MLDSA87 = 0x0906`), public key `2,592` B, signature `4,627` B, provider private seed `32` B (expanded per sign call with fresh signing randomness).
- **No negotiation, no fallback.** Any other suite is rejected for live traffic (`UnsupportedSuite`). Agility comes only from a new protocol version plus a migration (MLS ReInit), never from runtime negotiation.
- **`PROTOCOL_VERSION: u16 = 3` (Draft for Ryan, v3).** It is bound into every signature, every AEAD associated data and every wrap. Any other value is rejected for live traffic (`UnsupportedVersion`). A client never lowers its active version floor; the server cannot lower it.

#### Version 3 (Draft for Ryan)

**Draft for Ryan (GOT-59, D-025, 2027-01-02).** Protocol v3 is the next live baseline, combining the post-quantum suite upgrade (GOT-59) with the single-client-model changes approved for specification in D-025 item 6 (GOT-58, drafted in `spec/01`–`08`). Relative to v2, `spec/00` changes:

1. `PROTOCOL_VERSION = 3` and single live suite `0x0022` (`MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87`) on stable `openmls 0.10.0` / `openmls_libcrux_crypto 0.5.0`;
2. SHA-384 key derivation (`Nh = 48` PRK minimum, `hkdf_extract` for inputs `< 48` B, `Nk = 32` AES-256-GCM keys, 48-byte MLS `epoch_authenticator()`) with KT RFC 6962 hashing pinned to SHA-256;
3. L1 encoded-byte limits (`MAX_GROUP_LEAVES = 64`, `MAX_SPACE_ACCOUNTS = 64`, `MAX_COMMIT_ADD_BYTES = 786,432`, `MAX_RECOVERY_PAYLOAD_BYTES = 1,044,480`) and historical roster-chain side-store persistence;
4. v3 key/signature validation (`1,568`-byte `ML-KEM-1024` and `2,592`-byte `ML-DSA-87` checks on live paths) and `GR2-` printed recovery codes (specified in `spec/02`).

**Clean developer reset of v2 (Draft for Ryan, D-025 item 2).** There are no real users before gate G1, so v2 takes a clean developer reset: **there is no live v2 → v3 migration**, no dual-version reader, and the historical lineage registry adds no v2 (`(2, 0x0010)`) predecessor entry. All development and test groups, rosters, snapshots, sealed side stores, pairing offers, recovery codes and local KT state are created afresh at version 3. A v3 client refuses v2 inputs with exact errors:

| v2 input | Exact error | Notes |
|---|---|---|
| Version-bearing Gotthard objects with `version = 2` (local `SealedState` snapshots, single-shot items, chunked descriptors, history wraps, archive entries, history bridges, `SignedRoster`, `PendingVeto`, `AdminApproval`, `TenantPolicy`, `TenantAdminSet`, `RecoverySeal`, `Lineage`, etc.) | `CoreError::UnsupportedVersion(2)` | `check_version` runs before suite, key, or signature decoding. A v3-tagged header naming suite `0x0010` returns `CoreError::UnsupportedSuite`. |
| Raw MLS frames carrying suite `0x0010` (`KeyPackage`, `Welcome`, `GroupInfo`, `PublicMessage`, `PrivateMessage`, `ReInitProposal`) | `CoreError::UnsupportedSuite` | MLS `ProtocolVersion` stays `Mls10`; the MLS ciphersuite field (`0x0010`) fails `check_suite`. |
| v2 printed recovery codes (`GR1-`) | `CoreError::RecoveryCodeFormat` | Rejected on prefix mismatch by the v3 `GR2-` parser (format-byte mismatch after checksum also returns `RecoveryCodeFormat`; mistyped `GR2-` codes return `CoreError::RecoveryCodeChecksum`). |
| v2 printable pairing offers (`GP1-`, format version 1) and v2 sealed pairing payloads | `CoreError::UnsupportedVersion(1)` (or `CoreError::Codec` if prefix changes in `spec/02`); `CoreError::PairingCodeMismatch` on AEAD open | `PairingInfo` and `PairingAad` bind `PROTOCOL_VERSION = 3` and the v3 KDF/AEAD. |
| v2 KT entries (`KT_ENTRY_VERSION = 1` once v3 bumps `KT_ENTRY_VERSION` for ML-DSA-87 / ML-KEM-1024 entries in [08](08-key-transparency.md)) | `CoreError::UnsupportedVersion(1)` | C2SP `0x01`/`0x04` checkpoints and RFC 6962 proofs remain on their own version-independent Ed25519/SHA-256 profile. |

**Mandatory pre-G1 cross-scheme ReInit rehearsal (Draft for Ryan, D-025 items 2 & 4).** Skipping a live v2 → v3 migration does **not** waive cryptographic-agility verification. A **real cross-scheme ReInit rehearsal** — exercising roster-authorised successor signing keys, account and space ReInit, history bridge creation/verification, and retired-context historical reads across differing signature and KEM schemes (using an isolated test-only suite that is never admitted for live traffic) — **is required before gate G1**. Per D-025 item 4, the eight cross-scheme continuity trust questions (`docs/research/pq-suite-upgrade.md` §5.3) must be drafted as "Draft for Ryan" spec text and approved by Ryan before any cross-scheme ReInit code is written.

#### SHA-384 key derivation and hash scope (Draft for Ryan)

**Draft for Ryan (v3, D-025 item 5).** Under suite `0x0022`, `HashType::Sha2_384` has `Nh = 48` bytes. RFC 5869 §2.3 and `openmls_libcrux_crypto` (`libcrux-hkdf`) require every `OpenMlsCrypto::hkdf_expand` PRK to be **at least `Nh = 48` bytes** (shorter inputs fail with `InvalidLength` / `PrkTooShort`). Protocol v3 applies two uniform rules:

1. **Exporter outputs and internal HKDF roots widen to `Nh = 48` bytes** (`H(e)`, `H_acct(a)`, `chunk_root`) and pass directly as PRKs to `OpenMlsCrypto::hkdf_expand`.
2. **Inputs shorter than 48 bytes** (32-byte signing seeds, pairing secrets, escrow shares, and share-link secrets) MUST first be normalised with `prk = OpenMlsCrypto::hkdf_extract(Sha2_384, &[], ikm)` (RFC 5869 §2.2 empty salt, equivalent to 48 zero bytes, yielding a 48-byte PRK), followed by `OpenMlsCrypto::hkdf_expand(Sha2_384, prk, info, out_len)` where `info` carries §5 domain separation and `PROTOCOL_VERSION = 3`.

Every affected key derivation across `spec/01`–`07` is listed below (all AEAD outputs also widen from `Nk = 16` to `Nk = 32` for AES-256-GCM):

| Spec section | Derivation | v2 input → output | v3 (`0x0022`) rule |
|---|---|---|---|
| [01 History key](01-history-keys.md#history-key) | `H(e) = MLS-Exporter(...)` | `32 B` (`Nh = 32`) | Export **`48 B`** (`Nh = 48`). Feeds direct `hkdf_expand` with no extra extract. |
| [01 Wrap of one epoch's history key](01-history-keys.md#wrap-of-one-epochs-history-key-under-the-next) | `K_wrap(e→e+1)` | `32 B` `H(e+1)` → `16 B` | Direct `hkdf_expand` from `48 B` `H(e+1)` → **`32 B`** `K_wrap`; wraps `48 B` `H(e)` (`64 B` ciphertext w/ tag). |
| [01 Item keys](01-history-keys.md#item-keys) | `K_item` | `32 B` `H(epoch)` → `16 B` | Direct `hkdf_expand` from `48 B` `H(epoch)` → **`32 B`** `K_item`. |
| [01 History bridge](01-history-keys.md#encoding-and-opening) | `old_key_commitment`, `K_bridge` | `32 B` → `32 B` / `16 B` | Direct `hkdf_expand` from `H_old(e_r)` (`Nh_old = 48 B` for v3) → **`Nh_old`** commitment; direct `hkdf_expand` from `48 B` `H_new(1)` → **`32 B`** `K_bridge` wrapping `H_old(e_r)`. |
| [02 Ordinary device addition](02-device-group.md#ordinary-device-addition-q212) | `K_pair` | `32 B` `secret` → `16 B` | **`hkdf_extract(Sha2_384, &[], secret)`** → `48 B` PRK → `hkdf_expand` → **`32 B`** `K_pair` (keeps 32-byte secret / compact QR). |
| [02 Recovery code](02-device-group.md#recovery-code) | `GR2-` HPKE seal keypair IKM | `32 B` `sk` → `32 B` OKM | **`hkdf_extract(Sha2_384, &[], sk)`** → `48 B` PRK → `hkdf_expand` → **`64 B`** OKM (`ML-KEM-1024` `DeriveKeyPair` `(d, z)` seed length, widened from `32 B`). |
| [02 R1 history tier](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3) | `K_esc` (escrow share) | `32 B` `escrow_share` → `16 B` | **`hkdf_extract(Sha2_384, &[], escrow_share)`** → `48 B` PRK → `hkdf_expand` → **`32 B`** `K_esc` (keeps 32-byte share). |
| [02 Account archive entries](02-device-group.md#account-archive-entries) | `K_arch` | `32 B` `H_acct(a)` → `16 B` | Direct `hkdf_expand` from `48 B` `H_acct(a)` → **`32 B`** `K_arch`; archived `H(e)` widens to `48 B`. |
| [03 Admin-assisted recovery](03-admin-assisted-recovery.md#construction) | `K_pair` | `32 B` `p` → `16 B` | **`hkdf_extract(Sha2_384, &[], p)`** → `48 B` PRK → `hkdf_expand` → **`32 B`** `K_pair`. |
| [04 Segment encryption](04-index-segment.md#segment-encryption) | `K_seg` | `32 B` `H(e)` → `16 B` | Direct `hkdf_expand` from `48 B` `H(e)` → **`32 B`** `K_seg`. |
| [05 Share links](05-share-links.md#construction) (and Q5.1) | `K_link` | `≥ 16 B` (rec. `32 B`) `link_secret` → `16 B` | **`hkdf_extract(Sha2_384, &[], link_secret)`** → `48 B` PRK → `hkdf_expand` → **`32 B`** `K_link`; `ShareRecord.item_key` widens from `[16]` to **`[32]`**. |
| [06 Chunked sealing](06-chunked-sealing.md#seal-an-immutable-object) | `chunk_root`, `chunk_key` | `32 B` `H(e)` → `32 B` root → `16 B` key | Direct `hkdf_expand` from `48 B` `H(epoch)` → **`48 B`** `chunk_root` (`Nh = 48`), then direct `hkdf_expand` from `48 B` `chunk_root` → **`32 B`** `chunk_key`. |

- **Local snapshot DEK ([07](07-state-store.md)):** Generated directly from `OpenMlsRand` (no HKDF); widens from `16 B` to **`32 B`** (`Nk = 32`) for AES-256-GCM.
- **MLS epoch authenticators:** Under SHA-384, `MlsGroup::epoch_authenticator()` widens from `32 B` to **`48 B`**, which affects `Lineage` and snapshot section 8 evidence (detailed in `spec/01` and `spec/07` in T2b).
- **Key transparency RFC 6962 hashing stays on SHA-256 (Draft for Ryan, v3):** In [08 Checkpoints](08-key-transparency.md#checkpoints), the directory-log `EpochRoot` leaf hash (`SHA-256(0x00 || leaf)`), RFC 6962 internal Merkle nodes (`SHA-256(0x01 || left || right)`), empty-tree root (`SHA-256("")`), inclusion and consistency proofs, and C2SP 4-byte `key_id` (`SHA-256(name || 0x0A || key_type || public_key)[..4]`) are fixed by RFC 6962 / C2SP and **MUST remain explicitly pinned to `HashType::Sha2_256`** through `OpenMlsCrypto::hash(HashType::Sha2_256, ...)`. Implementations MUST NOT inherit `GOTTHARD_SUITE`'s SHA-384 hash for KT log or C2SP computations.

#### Version 2 (Draft for Ryan: superseded by Version 3)

Every GOT-42 wire and snapshot change was introduced at `PROTOCOL_VERSION = 2` (suite `0x0010`, `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, `Nh = 32`, `Nk = 16`, Ed25519 signatures; **Draft for Ryan:** superseded by Version 3 above). Version 2 came with the openmls 0.10 switch (GOT-41 D1 and GOT-49) as one bump, adding:

1. `AuthorSig` on items, chunked objects, history wraps and archive entries ([01](01-history-keys.md#authorship-signatures-q17-resolved), [06](06-chunked-sealing.md#authorship-commitment-got-42));
2. `RosterTBS.removals`, `RosterTBS.recovery_mode` (only `escrowed(1)` is valid) and the `RemovalManifest` ([02](02-device-group.md#removal-seals-got-42-g5));
3. `RecoverySigner.tenant_policy` ([02](02-device-group.md#tenant-signed-rosters-got-42-g4));
4. `kind` in `RecoverySeal`, `RecoverySealInfo` and `RecoverySealAad`, and the escrowed history tier ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3));
5. `AdminApproval` under `gotthard/v1/admin-approval` ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4));
6. mandatory snapshot sections 6 and 7 ([07](07-state-store.md#authored-object-index-got-42));
7. the openmls 0.10 switch, suite code point `0x0010` (§4) and signing through the provider signer;
8. the C3 ReInit Lineage extension, history bridge, kind 5, bridge label and mandatory snapshot section 8 ([01](01-history-keys.md#reinit-and-cross-group-history-q16), [07](07-state-store.md#lineage));
9. **draft for Ryan (space permissions):** capability-based `0xF0A2 SpacePolicy`, durable P2 `OwnerRemovalRecord`, P3 tenant appointment and P4 auto-promotion (`PendingTakeover`), P5 `DemotionFrontier`, epoch policy binding (Q-P3) and snapshot section 9 ([01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan), [03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan), [05](05-share-links.md), [07](07-state-store.md#space-permissions-state-draft-for-ryan)).

**Migration.** Version-1 encodings, signatures and KATs stay frozen, and a version-2 client rejects them (`UnsupportedVersion`); there is no dual-version reader. No persistent version-1 data exists, because the openmls 0.10 code-point change already forces a flag day (design-got41 C1). Groups, rosters and snapshots are therefore created afresh at version 2, and a version-1 snapshot is refused rather than upgraded.

Historical dispatch requires an explicitly supported predecessor (space ID, suite, protocol version) in authenticated Lineage. Only retired objects for that exact context use their historical algorithms and headers. Object or server input cannot select an algorithm, enable a legacy reader, or change live admission, session or snapshot floors. The present registry adds no older suite.

- **Opaque identifiers (D-021).** Group IDs, and so `space_id`, are 32 random bytes. Handshake messages go out as `PrivateMessage`; only external commits are public. Space ratchet trees and space GroupInfo never reach the server in plaintext.

### Constants

| Constant | Value | Meaning |
|---|---|---|
| `PROTOCOL_VERSION` | `3` (`u16`) | **Draft for Ryan (v3):** bound into every signature, AAD and wrap (supersedes v2 = `2`) |
| `RECOVERY_DELAY_SECS` | `259_200` (72 h) | A recovery-signed roster update becomes effective this long after **this device first saw** it (constructions 2 and 3) |
| `FRESHNESS_WARN_SECS` | `604_800` (7 days) | Elapsed credit without authenticated inbound progress before a [freshness warning](01-history-keys.md#freshness) |
| `NEW_DEVICE_COOL_OFF_SECS` | `86_400` (24 h) | For this long after a device is added, the person's other devices are notified and bulk export *from* the new device needs a passkey step-up (design §5.3; a client and service limit, not a cryptographic guarantee) |
| `SELF_UPDATE_SECS` | `604_800` (7 days) | Schedule a fresh MLS leaf in each account group and space using both local clocks. |
| `DEVICE_EXPIRY_SECS` | `7_776_000` (90 days) | Local silence threshold for proposing device expiry. The 72-hour delay starts when each recipient sees the signed proposal. |
| `KEY_PACKAGE_DELETE_GRACE_SECS` | `86_400` (24 h) | **Draft for Ryan:** grace period on the device's own local wall clock after an unused MLS key package's `not_after` before deleting its private init and leaf encryption keys ([01](01-history-keys.md#space-admission)). |

The pre-G0 v1 roster change reason is authenticated. Legacy revocations retain their encoding. An expiry inserts TLS byte `0x03` immediately before the signer kind in both the signed input and wire message. Other leading tags outside the two legacy signer kinds are rejected. A server can create apparent silence by withholding traffic. Binding the reason gives each recipient a deny window before removal. See [Key refresh and expiry](02-device-group.md#key-refresh-and-expiry).

### Limits

Limits are inclusive. Reject excess input with `LimitExceeded` before allocating from a declared length or growing a collection. Check the outer wire size before decoding. For encrypted MLS fields, check the decrypted counts as soon as OpenMLS exposes them, before accepting the group or merging a commit.

| Constant | Value | Scope |
|---|---:|---|
| `MAX_DEVICES_PER_ACCOUNT` | 32 | Devices per roster or account, and outstanding approvals on an approving account. Approval or cancellation releases a slot. |
| `MAX_PENDING_VETOES` | 1,032 | Fail-closed resource bound on distinct vetoed proposal hashes retained per effective roster parent (not a protocol maximum; one signer may author multiple distinct proposals). Reserve one slot for an active pending proposal and never evict a guard. When saturated, new delayed proposals fail closed with `LimitExceeded` until an ordinary successor signed by any current device (or a promoted pending proposal) installs version `n+1` and clears the set. |
| `MAX_RECOVERY_SIGNERS` | 8 | Encoded signer entries. The stricter signer roles and thresholds in spec/02 still apply. |
| `MAX_SPACE_ACCOUNTS` | 64 | **Draft for Ryan (v3, L1):** distinct accounts in a space roster or rule set (lowered from 1,024 to match `MAX_GROUP_LEAVES`; every active account occupies at least one MLS leaf). |
| `MAX_GROUP_LEAVES` | 64 | **Draft for Ryan (v3, L1):** MLS leaves in a Welcome, commit or external join, including the joining leaf (lowered from 4,096; bounds ratchet-tree slots to `2 × 64 − 1 = 127` and caps `SpacePolicy.assignments.len()`). |
| `MAX_COMMIT_ADD_BYTES` | 786,432 | **Draft for Ryan (v3, L1):** 768 KiB. Maximum combined TLS-encoded bytes of inline `Add` proposals in one ordinary MLS Commit, reserving `262,144` B (256 KiB) of `MAX_WIRE_MESSAGE_BYTES` for worst-case sparse UpdatePath, extensions, signature and framing (see L1 arithmetic below). |
| `MAX_RECOVERY_PAYLOAD_BYTES` | 1,044,480 | **Draft for Ryan (v3, L1):** 1,020 KiB. Maximum TLS-encoded bytes of `RecoveryImmediatePayload` (account `GroupInfo` plus up to `MAX_RECOVERY_SPACE_GROUP_INFOS = 64` single-person-space `GroupInfo`s), leaving `4,096` B inside `MAX_WIRE_MESSAGE_BYTES` for `RecoverySeal`'s `1,665` B outer framing, `ML-KEM-1024` encapsulation and AEAD tag (see L1 arithmetic below). |
| `MAX_ROLES` | 32 | Space permissions: maximum `RoleDef` entries in one `SpacePolicy` (`0xF0A2`). |
| `MAX_CONTENT_RULES_PER_ROLE` | 32 | Space permissions: maximum `ContentRule` entries in one `RoleDef`. |
| `MAX_ROLE_NAME_BYTES` | 64 | Space permissions: maximum UTF-8 bytes in `RoleDef.name`. |
| `MAX_CONTENT_KIND_BYTES` | 64 | Space permissions: maximum bytes in a `ContentRule.kind` selector (`0` bytes = `"*"`, `1` byte = built-in `ContentType`, other non-empty bytes up to 64 = future/unrecognised selector). |
| `MAX_DEMOTION_FRONTIERS` | 4,096 | Space permissions (I3): maximum `DemotionFrontierRecord` entries retained per space in snapshot section 9 (covering current demoted members and removed accounts). |
| `MAX_BRIDGE_DEPTH` | 8 | Maximum migrations on a history path and Lineage records on one path (counting the outer record plus nested `prev_lineage` records; a ninth hop is rejected). Excess Lineage gives `Codec`. |
| `MAX_LINEAGE_BYTES` | 4,096 | Complete encoded Lineage including nested values. Excess gives `Codec`. |
| `MAX_HISTORY_WALK` | 4,096 | Edges per history open or roster replay or verification call. A genesis plus 4,096 successors fits one batch. Each roster message is bounded separately. An authenticated snapshot can persist at most 4,096 roster successors after genesis. |
| `MAX_WRAP_CANDIDATES_PER_EDGE` | 16 | Distinct keys followed for one epoch (**Draft for Ryan**, [01](01-history-keys.md#disagreeing-wraps)), and bridge candidates read for one migration. Wraps with an invalid signature or author do not count. |
| `MAX_WRAP_SLICE_PER_CALL` | 65,536 | Wraps passed to one `unwrap_chain` call (`MAX_HISTORY_WALK × MAX_WRAP_CANDIDATES_PER_EDGE`). Larger wrap sets page via `HistoryWalker`, which checks at most this many signatures per page (**Draft for Ryan**). **Draft for Ryan:** the walker does not limit the total. The caller decides how much to fetch, and the total work is linear in it: one signature check per distinct wrap. A fixed limit would make the caller drop wraps, and the true one could be among them. |
| `CHUNK_BYTES` | 65,536 | Fixed chunk size (D-024, A10). |
| `MAX_SINGLE_ITEM_BYTES` | 983,039 | Plaintext bytes in one single-shot sealed item (960 KiB − 1 B, spec/01). Larger payloads use chunked sealing (A10). |
| `MAX_ITEM_BYTES` | 4,294,967,296 | 4 GiB, or 65,536 chunks (Task 11 and A10). |
| `MAX_WIRE_MESSAGE_BYTES` | 1,048,576 | Bytes in one network message, transferred blob or printable input, including separators. |
| `MAX_SNAPSHOT_BYTES` | 67,108,864 | Bytes in one complete [local sealed snapshot](07-state-store.md), including framing, wrapped key, nonce and tag. Section count limits still apply. **Draft for Ryan (v3):** 4,097 saved `ML-DSA-87` rosters exceed 64 MiB (`67.86 MB` conditional lower bound even at 2 devices/roster), so v3 moves historical roster chains to the authenticated sealed side store in [07](07-state-store.md) rather than raising this cap. |
| `MAX_FORK_EVENTS_RETAINED` | 64 | Distinct conflicting or cancelled hashes retained per roster view. Evict the oldest first. |
| `MAX_SEEN_BOOTS` | 64 | Recent boot IDs including the current boot (spec/02). Evict the oldest first. |
| `KT_MAX_NOTE_BYTES` | 131,072 | **Draft for Ryan (S0b T6a):** maximum bytes in one C2SP signed checkpoint note, checked before decoding ([08](08-key-transparency.md#checkpoints)). Excess gives `Codec`. |
| `KT_MAX_NOTE_SIGNATURES` | 32 | **Draft for Ryan (S0b T6a):** maximum signature lines in one C2SP signed checkpoint note, checked before decoding ([08](08-key-transparency.md#checkpoints)). Excess gives `Codec`. |
| `KT_MAX_KEY_NAME_BYTES` | 255 | **Draft for Ryan (S0b T6a):** maximum UTF-8 byte length of a C2SP log origin or witness key name (matches C2SP's 1-byte name length limit; [08](08-key-transparency.md#checkpoints)). Excess gives `Codec` on wire notes or `KtPolicyInvalid` in `QuorumPolicy`. |
| `KT_MAX_EXTERNALS` | 7 | **Draft for Ryan (S0b T6a):** maximum configured external witnesses in one `QuorumPolicy` ([08](08-key-transparency.md#checkpoints)). Excess gives `KtPolicyInvalid`. |
| `KT_MAX_FUTURE_SECS` | 300 | **Draft for Ryan (S0b T6a):** maximum seconds a directory-log `EpochRoot.logged_at` may lie ahead of `VerifiedCheckpoint::external_time()` (and, in T6b, ahead of the device wall clock) ([08](08-key-transparency.md#checkpoints)). Excess gives `KtLoggedAtInvalid`. Also the threshold past which a cosignature is ignored for freshness. |
| `KT_WARN_SECS` | 86,400 | **Draft for Ryan (S0b T6b, O12):** 24 h. Age on either wall clock (since `evidence_time`) or elapsed credit before `SecurityEvent::KtStaleWarning` repeats on every poll and `BulkExport` requires `StepUp` ([08](08-key-transparency.md#freshness)). |
| `KT_BLOCK_SECS` | 172,800 | **Draft for Ryan (S0b T6b, O12):** 48 h. Age after which `KtState::gate` refuses `ApproveDevice` and `WidenRoster` with `KtStale` ([08](08-key-transparency.md#freshness)). Protective actions (`RemoveDevice`, `Veto`, `Cancel`, `DenyTenantHistory`) are never blocked. |
| `KT_MAX_STALENESS_SECS` | 86,400 | **Draft for Ryan (S0b T6b, O13):** 24 h. Oldest audited KT view accepted when admitting a new device or counting an admin set ([08](08-key-transparency.md#freshness)). Excess gives `KtStale`. |
| `MAX_KT_PENDING` | 8 | **Draft for Ryan (S0b T6b):** maximum retained `(pending_roster_hash, set_seq)` attested-time start entries in `KtState` ([08](08-key-transparency.md#freshness)). Never evicts; excess gives `LimitExceeded`. |
| `MAX_KT_ANCHORS` | 64 | **Draft for Ryan (S0b T5):** seal anchors in one account entry, twice `MAX_DEVICES_PER_ACCOUNT` ([08](08-key-transparency.md#account-entry)). Excess gives `LimitExceeded`. |
| `MAX_KT_LABEL_EPOCH` | 16 | **Draft for Ryan (S0b T5):** how often a key log label can be renewed ([08](08-key-transparency.md#labels)). One more gives `KtRollback`. |
| `KT_PENDING_EXPIRY_SECS` | 2,592,000 | **Draft for Ryan (S0b T6b):** 30 days. Two-clock maturity after which an unreferenced pending anchor entry is pruned ([08](08-key-transparency.md#freshness)). |

#### L1 limits and encoded-byte arithmetic (Draft for Ryan)

**Draft for Ryan (v3, D-025 item 3).** Option L1 keeps `MAX_WIRE_MESSAGE_BYTES = 1,048,576` (1 MiB) and inline `RatchetTree` delivery with zero new `D-014` transport construction by lowering the group, Commit Add and recovery budgets so every supported wire message fits inside 1 MiB with a verified safety margin. All four limits stay reversible: they can be raised later by adopting Option L2 (encrypted external `RatchetTree` and multi-recipient Welcome transport) under its own `D-014` approval.

**Baseline measurements (GOT-59 T1, `openmls 0.10.0` + `openmls_libcrux_crypto 0.5.0`, suite `0x0022`):**

- T1 measured `0x0022` encodings with a synthetic 24-byte `BasicCredential`, 16-byte `GroupId`, empty extensions and an inline `RatchetTree`:
  - `KeyPackage` = `15,053 B`; `LeafNode` = `8,849 B`; marginal inline `Add` proposal = `15,056 B` (`Commit(69) − Commit(68) = 1,063,508 − 1,048,452`); marginal Welcome recipient (`LeafNode` + `EncryptedGroupSecrets`) = `10,589 B` (`Welcome(69) − Welcome(68) = 755,678 − 745,089`), giving `1,740 B` per recipient `EncryptedGroupSecrets` (`1,568 B` `ML-KEM-1024` encapsulation + `172 B` reference hash, encrypted secrets and framing).
  - First 1 MiB failure in T1: `Add Commit` at **69 synthetic additions** (`1,063,508 B`; 68 left only `124 B` at `1,048,452 B`). Welcome crossed between **96** (`1,041,581 B`) and **97** (`1,052,170 B`) additions. At **100 leaves** (99 additions), Commit (`1,515,188 B`), Welcome (`1,073,348 B`), Successor Commit (`1,495,386 B`) and Successor Welcome (`1,064,788 B`) all exceeded 1 MiB.
- Adjusting to real Gotthard credentials (`AccountId(32) || DeviceId(16)` = **48 bytes**, `+24 B` per leaf vs. T1's 24-byte fixture):
  - Real `KeyPackage` = `15,053 + 24 =` **`15,077 B`**; real inline `Add` proposal = **`15,080 B`**; real `LeafNode` = `8,849 + 24 =` **`8,873 B`**.
  - At 68 real additions, the `+1,632 B` credential delta alone (`68 × 24`) pushes the Commit to **`~1,050,084 B > 1,048,576 B`** even before `SpaceId(32)` and GroupContext extensions — making **67 additions** the unpopulated-tree upper bound, and **68–69 additions** the real/synthetic failure cliff.
  - Each populated `RatchetTree` parent node adds **`~1,623 B`** (`1,568 B` `ML-KEM-1024` key + `2 B` prefix + `48 B` SHA-384 `parent_hash` + `1 B` prefix + `~4 B` framing).
  - `GroupInfo` non-tree overhead (signature `4,627 B` + `ExternalPub` `1,568 B` + max `Lineage` `4,096 B` + generous `SpacePolicy` `~16,384 B` + framing `~1,500 B`) ≈ **`~28,175 B`**.

**1. `MAX_GROUP_LEAVES = 64` and `MAX_SPACE_ACCOUNTS = 64`:**

- `64` is a full power-of-two binary tree (`depth = 6`, `127` total tree slots) below the 68-addition cliff, and matches `MAX_SPACE_ACCOUNTS = 64` (every active space account occupies at least one leaf; multi-device accounts draw multiple leaves from the same 64-leaf ceiling).
- **Full-successor ReInit Welcome** (64 leaves, 63 recipients, blank parents, inline tree):
  `64 × 8,873 + 63 × 1,740 + ~28,175 = 567,872 + 109,620 + 28,175 ≈` **`705,667 B`** (`689.1 KiB`; **`~343 KB` margin** below 1 MiB).
- **Mature dense single-join Welcome** (64 leaves, 63 populated parents, 1 recipient):
  `64 × 8,873 + 63 × 1,623 + 1,740 + ~28,175 = 567,872 + 102,249 + 1,740 + 28,175 ≈` **`700,036 B`** (`683.6 KiB`; **`~348 KB` margin**).
- **Mature dense Welcome + 32-device bulk add** (64 leaves, `≤ 63` populated parents, 32 recipients):
  `64 × 8,873 + 63 × 1,623 + 32 × 1,740 + ~28,175 ≈` **`753,976 B`** (`736.3 KiB`; **`~295 KB` margin**).
- **Single-space `ArchiveEntry`** (64-leaf space `GroupInfo` `~698 KB` + `48 B` `H(e)` + `4,685 B` `AuthorSig` + AEAD framing) ≈ **`~703 KB`** (`~345 KB` margin).
- By contrast, 80 leaves in a mature multi-recipient Welcome already reach `80 × 8,873 + 79 × 1,623 + 79 × 1,740 = 975,517 B` before `GroupInfo`, `SpacePolicy`, `Lineage` or framing.

**2. `MAX_COMMIT_ADD_BYTES = 786,432` (768 KiB) for ordinary Commits:**

- In a maximally sparse 64-leaf tree (blanked parents where copath resolutions span all `L − 1 = 63` other leaves), the worst-case `UpdatePath` is:
  `1 × 8,873` (`LeafNode`) `+ 6 × 1,570` (6 direct-path parent `ML-KEM-1024` keys) `+ 63 × 1,640` (63 `HpkeCiphertext` path secrets: `1,568 B` encap + `48 B` secret + `16 B` tag + `8 B` framing) = **`121,613 B`** (`118.8 KiB`).
- Adding `PrivateMessage` framing & `ML-DSA-87` signature (`~6,000 B`) plus an optional `GroupContextExtensions` proposal (`SpaceRule` + `SpacePolicy` + `Lineage` + `SpaceCommitAad`, `≤ ~20,000 B`) yields **`~147,613 B`** worst-case non-Add Commit overhead.
- Reserving **`262,144 B` (256 KiB)** of `MAX_WIRE_MESSAGE_BYTES` for non-Add Commit payload (leaving `> 114 KB` spare above worst-case sparse overhead) yields **`MAX_COMMIT_ADD_BYTES = 1,048,576 − 262,144 = 786,432 B` (768 KiB)**.
- At `15,080 B` per real `0x0022` inline `Add` proposal, `786,432 B` admits up to **`⌊786,432 / 15,080⌋ = 52` inline Adds per ordinary Commit** (`52 × 15,080 = 784,160 B`), which comfortably adds an entire maximum-size account (`MAX_DEVICES_PER_ACCOUNT = 32` devices = `482,560 B` / `471.25 KiB`) in one Commit. Adding 53–63 leaves to an ordinary space splits cleanly across two Commits.
- ReInit successor creation (`build_reinit`) transmits only the `Welcome` on the wire (`~706 KB ≤ 1 MiB`), not the initial epoch-0→1 Commit; even if serialised locally, a 63-Add ReInit Successor Commit is `1,028,650 − 5 × 15,056 + 63 × 24 ≈ 954,882 B < 1 MiB` (`~93.7 KB` margin).

**3. `MAX_RECOVERY_PAYLOAD_BYTES = 1,044,480` (1,020 KiB) for immediate-tier recovery seals:**

- `RecoverySeal` (Immediate tier) adds exact outer overhead around `tls(RecoveryImmediatePayload)`:
  `2 B` (`version_tag`) `+ 1 B` (`kind`) `+ 32 B` (`account`) `+ 32 B` (`account_group`) `+ 8 B` (`account_epoch`) `+ (2 + 1,568) B` (`ML-KEM-1024` `kem_output`) `+ 4 B` (`ciphertext` length prefix) `+ 16 B` (AES-256-GCM tag) = **`1,665 B`**.
- Bounding `tls(RecoveryImmediatePayload)` at **`MAX_RECOVERY_PAYLOAD_BYTES = 1,044,480 B`** (reserving `4,096 B` inside `MAX_WIRE_MESSAGE_BYTES`) guarantees that the complete encoded `RecoverySeal` is at most `1,044,480 + 1,665 =` **`1,046,145 B ≤ 1,048,576 B`** (`2,431 B` spare), closing v2's gap where a near-1 MiB plaintext payload could exceed 1 MiB after adding `kem_output` and seal framing.
- `MAX_RECOVERY_SPACE_GROUP_INFOS = 64` remains as the secondary count cap. Because `space_group_infos` carries only single-person spaces (at most `D ≤ MAX_DEVICES_PER_ACCOUNT = 32` leaves each), a dense `D`-device `GroupInfo` costs `D × 8,873 + (D − 1) × 1,623 + ~6,900` (`~11,000` with `Lineage`):
  - `D = 1` device (`~15.8 KB`/group): account + all **64** single-person spaces fit (`~1,027 KB ≤ 1,044,480 B`);
  - `D = 4` devices (`~47.3 KB`/group): account + **21** single-person spaces fit (`~1,040 KB`);
  - `D = 32` devices (`~345.2 KB`/group, maximum account): account + **2** single-person spaces fit (`~1,036 KB`).
- Excess single-person spaces beyond `MAX_RECOVERY_PAYLOAD_BYTES` fail closed with `LimitExceeded` when sealing; callers prioritize critical single-person spaces in the immediate tier and recover any remainder through the account archive (history tier). The history-tier `RecoverySeal` carries only `H_acct(48 B)`, `epoch`, and `≤ 32` index commitments (`~4 KiB` total) and is well under the cap.

### Compensating control for RUSTSEC-2026-0331

`libcrux-kem` 0.0.9 panicked when it decoded a short hybrid public key (D-023 review log). Key packages and leaf nodes come from other members through the server, so a malicious server could crash clients with them. `Cargo.lock` now has 0.0.12, which checks the length and returns `InvalidPublicKey`. Our own check stays as the first defence:

- before any key package or leaf node reaches OpenMLS, gotthard-core checks the HPKE init and encryption key lengths against the suite and **rejects** short keys; **Draft for Ryan (v3):** under suite `0x0022`, this pre-use length guard checks exact `1,568`-byte `ML-KEM-1024` public keys (replacing v2's `1,216`-byte hybrid keys) across KeyPackages, LeafNodes, GroupInfo `ExternalPub`, ratchet-tree parent nodes, UpdatePaths, and roster/tenant seal keys, while live signature-key validation checks exact `2,592`-byte `ML-DSA-87` verification keys (`check_ed25519_key` remains only for C2SP `0x01`/`0x04` key-transparency checkpoints);
- the library's own check is the second defence;
- there is no panic boundary around OpenMLS, so any other panic in OpenMLS or libcrux would still crash the client.

A short hybrid key must be rejected, never crash the client. The `agy01_*` tests in `crates/core/tests/input_hardening.rs` cover short keys in a GroupInfo, in ratchet-tree parent nodes and in commit update paths.

## 5. Wire encoding

- Every structure is encoded in the **TLS presentation language** (RFC 8446 §3), with the variable-length vector encoding of RFC 9420 §2.1.2, as OpenMLS does through `tls_codec`.
- **Trailing bytes are rejected.** A decoder must consume its input exactly; anything left over is an error, never ignored.
- Non-minimal length encodings are rejected (RFC 9420 §2.1.2).
- Unknown versions, unknown suites and unknown enum values are rejected.
- Integers are big-endian. Epochs are `uint64`; sequence numbers are `uint64`.

### What `‖` means in the stubs

The stubs write HKDF inputs as `label ‖ a ‖ b ‖ ...`. Read this as the TLS encoding of a struct whose fields are, in order, the label as `opaque<V>` (length-prefixed), `uint16 version` and then the listed fields, each in its TLS type, with variable-length fields length-prefixed. For example, `"gotthard/v1/history-wrap" ‖ space_id ‖ e ‖ e+1` is:

```
struct {
    opaque label<V> = "gotthard/v1/history-wrap";
    uint16 version = PROTOCOL_VERSION;
    opaque space_id[32];
    uint64 from_epoch;   /* e   */
    uint64 to_epoch;     /* e+1 */
} HistoryWrapInfo;
```

Length-prefixing matters because `gotthard/v1/history` is a prefix of `gotthard/v1/history-wrap`. This reading is a recommendation for G0 (open question O2).

## 6. Label registry

Every implemented label is a constant in `crates/core/src/labels.rs`. This registry also records labels reserved by a spec before implementation.

| Label | Use |
|---|---|
| `gotthard/v1/state` | Platform key-wrapping context for [sealed device state](07-state-store.md) |
| `gotthard/v1/history` | MLS exporter label for history keys |
| `gotthard/v1/history-bridge` | Version 2 migration commitment, wrap derivation and author-table digest with separate TLS contexts ([01](01-history-keys.md#encoding-and-opening)); version 2 only. Ryan approved this addition to the registry frozen at G0 on 2026-12-15. |
| `gotthard/v1/history-wrap` | Wrapping a history key under the next epoch's |
| `gotthard/v1/item` | Single-shot item keys |
| `gotthard/v1/item-chunk` | Chunked item root key (D-024) |
| `gotthard/v1/item-chunk-key` | Per-object chunk key (D-024) |
| `gotthard/v1/account-archive` | Archive entries in the account group |
| `gotthard/v1/roster` | Roster signatures |
| `gotthard/v1/pending-veto` | Device signature over a delayed proposal hash and the vetoing device ID (GOT-40) |
| `gotthard/v1/pairing-code` | Device pairing codes |
| `gotthard/v1/recovery-code` | Recovery-code checksum |
| `gotthard/v1/recovery-bind` | Binding a recovery code to its public key |
| `gotthard/v1/index-segment` | Index segment keys |
| `gotthard/v1/share-link` | Share-link wrap keys |
| `gotthard/v1/index-manifest` | Manifest signatures (search index) |
| `gotthard/v1/item-sig` | Author signatures on items |
| `gotthard/v1/admin-approval` | Business admin approvals of a tenant recovery ([03](03-admin-assisted-recovery.md#business-recovery-policy-got-42-g4)); version 2 only. Ryan approved this addition to the registry frozen at G0 on 2026-12-15. |
| `gotthard/v1/tenant-policy` | **Draft for Ryan (S0b T3):** tenant-signed recovery policy ([03](03-admin-assisted-recovery.md#delivering-the-policy-and-the-admin-set-draft-for-ryan)); version 2 only. The registry was frozen at G0, so the label needs his approval. |
| `gotthard/v1/space-authority` | **Draft for Ryan (space permissions, Q-P2):** tenant-anchor-signed `Appointment` (`tag = 1`) and `TenantAnchorRotation` (`tag = 2`) ([03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan)); version 2 only. It needs Ryan's approval, because the registry was frozen at G0. |
| `gotthard/v1/kt-epoch-root` | **Draft for Ryan (S0b T6a):** fixed 25-byte ASCII prefix of the 73-byte directory-log `EpochRoot` leaf ([08](08-key-transparency.md#checkpoints)); version 2 only. It needs Ryan's approval, because the registry was frozen at G0. |
| `gotthard/v1/seal-anchor` | **Draft for Ryan (S0b T5):** a device's note in the key log of what it sealed ([08](08-key-transparency.md#seal-anchors)); version 2 only. It needs Ryan's approval, because the registry was frozen at G0. |
| `gotthard/v1/kt-tenant-publish` | **Draft for Ryan (S0b T5):** a tenant's key log entry ([08](08-key-transparency.md#tenant-entry)); version 2 only. It needs Ryan's approval, because the registry was frozen at G0. |
| `gotthard/v1/kt-retire` | **Draft for Ryan (S0b T5):** retires a key log label and names the next one ([08](08-key-transparency.md#labels)); version 2 only. It needs Ryan's approval, because the registry was frozen at G0. |

G0 (2026-12-12, see spec/README.md, G0 decisions 4) adopted two labels, `gotthard/v1/index-manifest` (manifest signatures, 04 Q4.2) and `gotthard/v1/item-sig` (author signatures on items, 01 Q1.7), bringing the G0 registry to 12 labels. The local state store adds `gotthard/v1/state`. D-024 adds the two chunked-sealing labels (`gotthard/v1/item-chunk` for the chunk root and `gotthard/v1/item-chunk-key` for the per-object chunk key). They were added while `PROTOCOL_VERSION` was 1 ([06](06-chunked-sealing.md) Q6.3). **Draft for Ryan (v3):** like every label in the registry, they are used with `PROTOCOL_VERSION = 3` in v3 (except `gotthard/v1/kt-epoch-root`, which is a fixed version-independent 25-byte ASCII prefix shared with the Go Tessera log in [08](08-key-transparency.md#checkpoints)).

**Label prefix choice for v3 — retain `gotthard/v1/` (Draft for Ryan, D-025 item 5).** Protocol v3 keeps the registered `gotthard/v1/` label strings rather than renaming them to `gotthard/v3/`. Every §5 HKDF info struct, signature transcript and AEAD associated data already binds `uint16 version = PROTOCOL_VERSION` (`3`), `MLS-Exporter` mixes the MLS `GroupContext` (including ciphersuite `0x0022`), `GR2-` binds format byte `0x02`, and v3 runs on distinct SHA-384 / AES-256-GCM / ML-KEM-1024 / ML-DSA-87 primitives, so changing the ASCII label prefix adds no cryptographic domain separation. Retaining `gotthard/v1/` follows the v2 precedent (§0), avoids a mixed-prefix split with the Go Tessera directory log's fixed 25-byte `gotthard/v1/kt-epoch-root` leaf prefix, and keeps one stable label registry across future cross-scheme ReInit upgrades (`v3 → v4 → …`) instead of multiplying parallel label tables in historical readers; the trade-off is that `/v1/` acts permanently as a namespace identifier rather than a wire version indicator, so verifiers must always enforce the encoded `PROTOCOL_VERSION` field.

The recovery seal of 02 Q2.1(A) reuses `recovery-bind`.

`gotthard/v1/item-sig` signs every authored object: items, chunked-object commitments, history wraps, account archive entries and history bridges. The kind is a `SignedKind` field inside the signed bytes ([01](01-history-keys.md#authorship-signatures-q17-resolved)), so the registry stays at the G0 set (GOT-42 G1). The R1 escrow key uses `gotthard/v1/recovery-bind` with an `"escrow"` context ([02](02-device-group.md#r1-immediate-and-history-tiers-got-42-g2g3)). Business admin approvals have their own label, `gotthard/v1/admin-approval` (version 2), so they never share the roster signing domain.

**Draft for Ryan (space permissions, Q-P2):** `OwnerRemovalRecord` is device-signed and reuses `gotthard/v1/item-sig` with `SignedKind::OwnerRemoval = 6` (`owner_removal(6)`). `Appointment` and `TenantAnchorRotation` are signed by `TenantAnchor.signature_key` (never a device key) and therefore use the dedicated draft label `gotthard/v1/space-authority` above with distinct tag bytes (`1` = appointment, `2` = anchor rotation), parallel to `gotthard/v1/admin-approval`. Both choices need Ryan's approval ([01](01-history-keys.md#open-questions) Q1.8 / Q-P2).

## 7. Common rules for every construction

- **All metadata authenticated (class B).** Anything a client acts on (identifiers, epochs, versions, order, sizes inside the format) is either inside the AEAD associated data or covered by a signature over a hash-chained structure.
- **All public keys authenticated (class A).** A key is used only after it is checked against an MLS credential, a signed roster or key transparency. A key is never trusted because the server returned it. (Key transparency through akd is the next S0 plan.)
- **No homemade fixes (class G).** If a construction breaks, it is replaced and re-modelled, not patched with an extra check.

## 8. Security events

The core reports security-relevant outcomes as typed `SecurityEvent` values through a `SecurityEventSink` that the app supplies. The apps show them to the user, and X10 can monitor them.

| Event | Emitted when |
|---|---|
| `SuccessorForkDetected` | **Draft for Ryan (GOT-41):** An authenticated ReInit or successor conflicts with the predecessor binding or verified migration parameters. Refuse adoption. Unauthenticated blobs do not raise a fork event. |
| `LineageMismatch` | **Draft for Ryan (GOT-41):** Advisory. The member’s verified local history differs from the migrator’s authenticated claim. |
| `HistoryKeyConflict { space, from_epoch, account }` | **Draft for Ryan (GOT-41 history walk):** One account signed two different keys for `from_epoch`, in history wraps for the edge `from_epoch → from_epoch+1` ([01](01-history-keys.md#disagreeing-wraps)) or in account archive entries ([02](02-device-group.md#account-archive-entries)). No honest device does this, so one of the account's devices is faulty or not under its owner's control. Readers follow its keys last, while branches are free. Reported at most once per account and edge in one walk, and once per space and epoch in one search of the archive. Different accounts that disagree raise no event, because the reader cannot tell which of them is wrong. |
| `ArchiveKeyDisputed { space, epoch, entry, wrap }` | **Draft for Ryan (archive dispute):** A message opened under a key from the history walk, but an account archive entry names a different key for the same epoch ([02](02-device-group.md#account-archive-entries)). `entry` signed the archive entry, `wrap` the history wrap. The two keys contradict each other, and this doesn't show which one is false. Three causes are possible: the person's device is stolen, the person behind `wrap` signed a false wrap and made the message, or the server has split the group. In the last case both keys are real and nobody signed anything false. The app names these causes and accuses nobody. Reported each time such a message opens. The app shows it once per epoch. |
| `MessageStaysClosed { space, epoch }` | **Draft for Ryan (archive dispute):** A message by a verified author opens under none of the keys held for its epoch, and none of them comes from the device's own MLS state ([02](02-device-group.md#account-archive-entries)). The true key may be missing, or the author used a key that nobody has. Names nobody. Reported once per space and sync. |
| `StateRollbackRefused { device, found, expected }` | An authenticated local snapshot has a counter below the trusted value or more than one ahead. No snapshot is released. |
| `RecoveryPending { account, effective_at, signer_kind }` | A recovery-signed roster is accepted as pending (spec/02). |
| `DeviceChangePending { account, effective_at }` | A sensitive device-signed change is pending (Q2.4). |
| `DeviceExpiryProposed { group, device, last_seen }` | An expiry enters pending state in a locally known group. The last observation or initial membership baseline is local wall time. |
| `ExpiryCancelled { account, device }` | A device-signed `PendingVeto` or ordinary update drops the active pending expiry under this parent. |
| `RecoveryCancelled { account }` | A device-signed `PendingVeto` or ordinary update drops the active pending recovery proposal. |
| `DeviceChangeCancelled { account }` | A device-signed `PendingVeto` or ordinary update drops the active pending sensitive device change (Q2.4). |
| `EscrowReleased { account, account_epoch }` | **Draft for Ryan (GOT-42):** The device opened an R1 history tier with a released escrow share, after its own view showed the recovery roster as effective (spec/02). |
| `TenantRecoveryApplied { account, admin_approvals }` | **Draft for Ryan (GOT-42):** A tenant-signed roster was applied at once under a `TenantRecoveryPolicy` with immediate account access (spec/03). |
| `RemovalSealMissing { account, device }` | **Draft for Ryan (GOT-42):** Local and advisory: objects from a removed device are held until its removal seal is published after the history release (spec/02 Q2.16, decided). |
| `OlderCopyUsed { account }` | **Draft for Ryan:** After a recovery, the opened copy is certainly older than the newest device list, because it names a device that was removed since. The app says so and goes on looking for a newer copy (spec/02). |
| `DeviceListMismatch { account }` | **Draft for Ryan:** After a recovery, the opened copy and the newest device list name different devices, and nothing proves that the copy is older (spec/02). The app must not claim an attack: an honest person sees this too, after losing every device right after adding one. |
| `ForkDetected { account, version }` | An **authenticated** conflicting roster is rejected as a fork: a competing version `n` signed by a signer that version `n-1` authorises, or a version `n+1` signed by a signer that version `n` authorises but that does not chain to it. A verified veto matching an already-installed successor also reports a fork and preserves the installed chain. **Draft for Ryan. Exception:** a "no" to an admin recovery that applied at once reports none ([an early "no" to old messages](02-device-group.md#an-early-no-to-old-messages)). |
| `AccountEvent::AppliedDespiteVeto(version)` | The first merged account commit while the version remains current reports that this receiver installed a vetoed proposal classified locally as ordinary. |
| `DeviceAdded { account, device }` | A device enters the effective roster, including when a pending roster matures. |
| `DeviceKeyChanged { account, device }` | A known device ID enters the effective roster with a different signature key. It is treated as a new device, with a fresh cool-off. |
| `RecoveryCompleted { account }` | A pending recovery-signed roster becomes effective. |
| `DeviceInCoolOff { account, device, until }` | A newly added device is in its `NEW_DEVICE_COOL_OFF_SECS` cool-off. |
| `DevicesRemoved { space, account, devices, by }` | A space commit removes devices. Report one event per affected account after merge, with sorted device IDs and the committing device ID. |
| `FreshnessWarning { group, last_commit_at }` | A space or account group reaches `FRESHNESS_WARN_SECS` without authenticated inbound progress. Report the local wall time of the last progress or initial observation once per silence period. |
| `PairingFailed { account }` | A pairing attempt fails (not yet emitted). |
| `OwnerRemoved { space, account, by }` | **Draft for Ryan (space permissions, P2):** an authenticated space commit removed an account holding `owner` and verified its `OwnerRemovalRecord` commitment ([01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan)). Emitted to current members and to the removed owner when processing the removal commit. |
| `TakeoverPending { space, kind, target, effective_at }` | **Draft for Ryan (space permissions, P3/P4):** a `PendingTakeover` (`tenant_appointment` or `auto_promote`) entered `SpacePolicy` ([01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan), [03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan)). `effective_at` is the earliest local wall time. |
| `TakeoverCancelled { space }` | **Draft for Ryan (space permissions, P3/P4):** an active `PendingTakeover` was cancelled by a returning manager or because its trigger ceased to hold. |
| `TakeoverActivated { space, kind, target }` | **Draft for Ryan (space permissions, P3/P4):** a matured `PendingTakeover` activated and installed `target`'s role in `SpacePolicy`. |
| `RoleChanged { space, subject, role_id, by }` | **Draft for Ryan (space permissions):** an authenticated space commit changed a subject's role assignment (`AccountId` or agent `DeviceId`) in `SpacePolicy`. |
| `KtSplitView { size, akd_epoch }` | **Draft for Ryan (S0b T6b):** `KtState::advance` (or `record_audit`) detected two quorum-verified checkpoints at the same tree size with different roots, or two leaves at the same `akd_epoch` with different directory roots ([08](08-key-transparency.md#freshness)). |
| `KtStaleWarning { since }` | **Draft for Ryan (S0b T6b):** `Account::check_kt_freshness` / `KtState::check_freshness` found the local KT view unchecked after a restart (`since = 0`) or older than `KT_WARN_SECS` on either wall age (since `evidence_time`) or elapsed credit ([08](08-key-transparency.md#freshness)). Repeats on every poll until an audit at the latest root succeeds; shown in the device's own UI. |

The wall times `effective_at` and `until` are earliest bounds. Consult the local roster view for actual maturity under [Two clocks](02-device-group.md#two-clocks).

Rules:

- **No event carries key material, signatures or message content.** Events hold identifiers, roles, protocol versions, counters and trusted local timestamps only, so they may be logged.
- **Input-driven events require authenticated input.** The freshness warning is triggered locally by silence. An unsigned or unauthorised roster is rejected silently, so a server cannot raise alerts at will.
- A pending event fires when the pending proposal changes in that call (compared by hash), so an exact replay does not repeat it, and a new proposal staged right after an earlier one matures is still reported.
- A pending version that matures is reported by whichever call notices it: `apply_with_events` or `effective_with_events`. Apps that only poll must call `effective_with_events`.
- `from_chain_with_events` and `from_history_with_events` report events only if the whole chain is accepted. `from_history_with_events` reports every device of the joined chain as added and in cool-off from the join.
- A view suppresses repeat fork alerts and replays of cancelled proposals while their hashes remain in the FIFO window. Replays do not refresh a slot. Eviction can cause another alert, without changing fork rejection.
- Events are informational. Every decision stays in the verifying code; an app that drops events loses alerts, not security checks.

### Space-permissions errors (draft for Ryan)

> **Draft for Ryan (space permissions, m3).** All space-permission refusals map to a single typed error `PermissionDenied(PermissionReason)` so callers never branch on ambiguous codec errors or split error names (`CapabilityDenied` is removed in favour of `PermissionDenied(MissingCapability)`).

| Error (`PermissionDenied(...)`) | Returned when |
|---|---|
| `MissingCapability` | Actor lacks the required `GroupCaps` or `ContentOps` bit (including content-layer checks and held-op release re-checks under n2). |
| `CeilingExceeded` | Target or edited role's `(group_caps, content)` is not a subset of the actor's pre-commit capabilities (full raw bitmasks, including unknown bits). |
| `LastOwnerProtected` | Post-commit `SpacePolicy` would have zero account assignments holding `owner(1)`. |
| `ImmutableOwnerRole` | A policy diff attempts to modify or delete built-in `owner(1)`, or `owner(1)` is missing/corrupted. |
| `InvalidPolicyDiff` | `policy_seq != old.policy_seq + 1`, no-op diff, ordinary diff modifying `tenant` or `pending`, `since_policy_seq` tampering/omission under `auto_promote`, or ReInit while `pending` is set. |
| `TakeoverNotEligible` | P3/P4 proposal violates deterministic admission rules (e.g., P3 in family space, P3 targeting non-`admin`, P4 with `auto_promote == 0`, active `pending` already present, or wrong P4 candidate). |
| `TakeoverNotMatured` | Local two-clock `matured(first_seen, RECOVERY_DELAY_SECS)` has not elapsed on this receiver at activation. |
| `AgentExpiryRequired` | An `agent_device(2)` assignment omits `expires_at`. |
| `OwnerRemovalRecordInvalid` | Removal commit's `SpaceCommitAad.owner_removals` is missing, spurious, out-of-order, or malformed pre-merge. A missing or invalid sealed record discovered post-merge is surfaced as a client warning (the MLS merge cannot be rolled back). |

### Tenant enrolment errors (draft for Ryan)

**Draft for Ryan (S0b T3).** A tenant is identified by `TenantId`, 32 random bytes. These errors come from the two calls in [03](03-admin-assisted-recovery.md#delivering-the-policy-and-the-admin-set-draft-for-ryan).

| Error | Returned when |
|---|---|
| `TenantSignatureInvalid` | The policy is for another tenant, the policy or the admin set does not verify under the anchor's key, or the anchor's keys are not the enrolled ones. |
| `AdminSetMismatch` | The admin set is not the one the policy names, or it is missing. |
| `AdminSetRollback` | An update names an older admin set, or another set with the same version. |
| `TenantAlreadyEnrolled` | The account already has a `tenant_recovery` signer. |

### Key-transparency errors (draft for Ryan)

> **Draft for Ryan (S0b T6a).** Typed `CoreError` variants for key-transparency checkpoint, quorum, latest-root, and consistency verification ([08](08-key-transparency.md#checkpoints)).

| Error (`CoreError::...`) | Returned when |
|---|---|
| `KtQuorum` | Checkpoint note has a different origin, a missing or invalid log (`0x01`) signature, a malformed or invalid signature from a configured witness key, or fewer verified non-zero cosignatures than required (`own` AND `external_needed` distinct externals). |
| `KtInclusion` | Directory-log size is `0`, latest-root inclusion proof at index `size - 1` fails, or an RFC 6962 consistency proof fails (including shrinking log `new.size < old.size`, mismatched origin, non-empty proof for equal sizes, or invalid empty-tree root). |
| `KtPolicyInvalid` | `QuorumPolicy::new` receives duplicate witness names or keys (including `own` repeated as external), a malformed or weak Ed25519 key, invalid witness name, more than `KT_MAX_EXTERNALS` externals, `external_needed == 0` or `> external.len()`, or `time_externals_needed == 0` or `> external_needed`. **Draft for Ryan (S0b T5):** also a log name that no log can have, in any check or signature of a key log entry ([08](08-key-transparency.md#the-name-of-the-log)). |
| `KtLoggedAtInvalid` | `EpochRoot.logged_at` exceeds `VerifiedCheckpoint::external_time() + KT_MAX_FUTURE_SECS` (300 s), or (**Draft for Ryan (S0b T6b):**) exceeds the device's local wall clock by more than `KT_MAX_FUTURE_SECS`. |
| `KtSplitView` | **Draft for Ryan (S0b T6b):** two quorum-verified checkpoints have the same tree size and different roots, or two directory-log leaves have the same `akd_epoch` and different directory roots. |
| `KtRollback` | **Draft for Ryan (S0b T6b):** a checkpoint has a smaller tree size than `KtState`'s trusted checkpoint, or a lower `akd_epoch` than `KtState`'s highest observed epoch. **Draft for Ryan (S0b T5):** or an account or tenant entry may not follow the one before it ([08](08-key-transparency.md#allowed-steps)). |
| `KtAnchorInvalid` | **Draft for Ryan (S0b T5):** a seal anchor isn't signed by the device it names, or that device isn't in the current list ([08](08-key-transparency.md#seal-anchors)). |
| `KtStale` | **Draft for Ryan (S0b T6b):** local KT view is unchecked after a restart (until first successful audit), exceeds `KT_MAX_STALENESS_SECS` (24 h, O13) for device admission / admin counting, or exceeds `KT_BLOCK_SECS` (48 h, O12) for `ApproveDevice` or `WidenRoster`. |
| `AcceptThroughAccount` | **Draft for Ryan:** a stopped change that does more than remove devices was accepted on a bare device list, or the person's own list was passed to the call for contacts. Use `Account::accept_denied_change` for the own account and `Account::accept_denied_contact_change` for a contact ([08](08-key-transparency.md)). |

## Open questions

- **O1. Hash and RNG as components.** The briefs name four components; hash chains and secrets also need the provider's hash and RNG. **Recommendation:** allow `OpenMlsCrypto::hash` and `OpenMlsRand` explicitly. Both are the suite's own, through the same provider, and neither adds a primitive crate.
- **O2. Encoding of `‖`.** Raw concatenation is ambiguous when a label is a prefix of another. **Recommendation:** the TLS-struct reading in §5, with a length-prefixed label and `PROTOCOL_VERSION` in every info string.
- **O3. AEAD nonces.** The stubs need one nonce rule. **Recommendation:** a fresh 12-byte nonce from `OpenMlsRand` for every encryption, stored next to the ciphertext and covered by nothing else (AES-GCM's random-nonce bound is far above our per-key message counts). Where a key is provably single-use, a fixed nonce would also be safe, but one rule is easier to review. D-024 specifies the per-object prefix and indexed nonce for construction 6.
- **O4. Version floor storage.** "A client never accepts a lower version" needs the highest seen version stored per device. **Recommendation:** store it with the device state; a fresh device learns it from its account group.
