# gotthard-core specification

The public specification of gotthard-core's custom constructions. gotthard-core designs no protocols; it wires MLS (OpenMLS) and its crypto provider together. D-024 adds chunked item sealing to the five G0 constructions. Each has a spec here and a ProVerif model in `models/proverif/`.

Changes to `spec/` need the maintainer's review (`CODEOWNERS`). After G0, any change to [00-overview.md](00-overview.md) is a new protocol version.

## Status

| Document | Construction | Model | Status |
|---|---|---|---|
| [00-overview.md](00-overview.md) | Threat model, suite, encoding, label registry | n/a | Protocol v3 Draft for Ryan (D-025) |
| [01-history-keys.md](01-history-keys.md) | 1. History keys for new members | `history_keys.pv` (Task 3), `item_authorship.pv` (GOT-42) | Draft v0.1, G0 approved 2026-12-12 |
| [02-device-group.md](02-device-group.md) | 2. Per-person device group and recovery code | `device_group.pv` (Task 3), `item_authorship.pv` and `recovery_escrow.pv` (GOT-42) | Draft v0.1, G0 approved 2026-12-12 |
| [03-admin-assisted-recovery.md](03-admin-assisted-recovery.md) | 3. Admin-assisted recovery | `admin_recovery.pv` (Task 3), `recovery_escrow.pv` (GOT-42) | Draft v0.1, G0 approved 2026-12-12 |
| [04-index-segment.md](04-index-segment.md) | 4. Search index segment format | `index_segment.pv` (Task 3) | Draft v0.1, G0 approved 2026-12-12 |
| [05-share-links.md](05-share-links.md) | 5. Share links | `share_link.pv` (Task 3) | Draft v0.1, G0 approved 2026-12-12 |
| [06-chunked-sealing.md](06-chunked-sealing.md) | 6. Chunked item sealing | `chunked_sealing.pv` | Phase 2 draft (D-024), approved 2026-12-14 |
| [07-state-store.md](07-state-store.md) | Local device persistence | n/a | Draft for maintainer review |

Every stub has the same sections: Purpose, Components used, Construction, Security goals (malicious server), Non-goals, Open questions, Model. `scripts/check-spec.sh` checks them and the label registry.

## Review log

| Date | Documents | Change | Review |
|---|---|---|---|
| 2026-12-12 | all | Draft v0.1 stubs and label registry written (AI-drafted) | Pending G0 |
| 2026-12-12 | all | **G0 review.** Reviewer: maintainer (Ryan). Outcome: approved with the decisions below. Spec text is brought in line with them in the tasks that implement each construction. | G0 recorded |
| 2027-01-02 | [00-overview.md](00-overview.md) | **Protocol v3 Draft for Ryan (GOT-59 T2a, D-025).** `PROTOCOL_VERSION = 3` and single suite `0x0022` (`MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87`) with honest PQ claim limits; clean developer reset of v2 with exact refusal errors and mandatory pre-G1 cross-scheme ReInit rehearsal; SHA-384 48-byte PRK minimum and `hkdf_extract` across `spec/01`–`06` (KT RFC 6962 pinned to SHA-256); L1 encoded-byte limits (`MAX_GROUP_LEAVES = 64`, `MAX_SPACE_ACCOUNTS = 64`, `MAX_COMMIT_ADD_BYTES = 786,432`, `MAX_RECOVERY_PAYLOAD_BYTES = 1,044,480`) from T1 arithmetic; recommendation to retain `gotthard/v1/` label strings. | Pending G0-v3 (Ryan) |

### G0 decisions (2026-12-12)

1. **Q2.1 → (A).** The recovery code also derives an HPKE key pair (`gotthard/v1/recovery-bind`). Its public key is listed in the roster, and devices `hpke_seal` the account group's latest `H_acct` and GroupInfo to it, so data survives the loss of every device. The printed code is therefore as sensitive as a master password, and the UI says so.
2. **Q3.2 / Q3.2a → (A), business tenants only.** A tenant HPKE key receives the same seal, so the tenant admin can recover a person's data. It is on for business tenants and stated plainly to their users. It is off for family and personal accounts, where no admin can read anyone's data.
3. **Q2.4 → yes.** Device-signed updates that change `recovery_signers`, or remove every other device, are pending for `RECOVERY_DELAY_SECS` and any other device can cancel them.
4. **Q1.7 / Q4.2 / Q5.2 → yes.** Every wrap and item carries an author signature by the author's device key; `gotthard/v1/index-manifest` is added to the label registry.
5. **Model findings → all accepted.**
   - G0-1: the injective form is dropped and the same-`d` non-injective form is adopted. No-replay becomes per-device uniqueness across versions in a follow-up model.
   - 03: the query is scoped to the tenant path.
   - 04: Q4.7's `sae=cur` is noted as not load-bearing; the `ct_hash`-binding query is adopted; goal 1 names the withheld-commit limit.
   - 01: goal 4 is stated against the server alone.
6. **Everything else → the written recommendations.** This covers:
   - Q4.9 and Q2.14;
   - the D-023 suite with its five advisory exceptions;
   - share links: 256-bit fragment secret, one version per link, no password at G0, with optional link passwords decided in the S2 sharing epic;
   - Q1.4, Q3.3 and Q3.5;
   - nonces, encodings and label names;
   - wasm `getrandom` `js`, the NOTICE holder "Ryan Bartram", and `publish = false`.

### Approvals after G0

Ryan's approvals of rules that were marked as drafts. This table lists only rules whose marker has been removed. A paragraph keeps its "Draft for Ryan" marker while it also contains something he hasn't approved, or while an open change touches it.

| Date | Approved | Where |
|---|---|---|
| 2026-12-14 | The 18 spec and wire changes made since G0. They include the `Expiry` reason byte, the `pending-veto` label, chunked sealing and the security events that existed on that date. Events added later keep their marker. | [00](00-overview.md), [02](02-device-group.md), [06](06-chunked-sealing.md) |
| 2026-12-15 | The labels `admin-approval` and `history-bridge`, added to the registry frozen at G0 | [00](00-overview.md#6-label-registry) |
| 2026-12-15 | Local transition evidence in snapshot section 8 (seven items, PR #36) | [07](07-state-store.md#lineage) |
| 2026-12-15 | Space permissions (PR #35): size limits; `SignedKind` 6 for owner removal; the policy hash in history wraps and its stated limit; no change from family to business space; held privileged operations fail if the author lost the right; no migration while a takeover is pending | [00](00-overview.md), [01](01-history-keys.md) |
| 2026-12-15 | A device that saw a takeover notice late refuses the activation until its own 72 hours have passed. **Rejected:** accepting it with only a warning, because a dishonest proposer could then skip the wait. | [03](03-admin-assisted-recovery.md#space-admin-appointment-p3-draft-for-ryan) |
