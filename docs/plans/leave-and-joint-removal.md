# Plan: leaving a tenant, and removing a stolen device with two factors

**Draft for Ryan.** Nothing here is built. The spec text is in [spec/03, Leaving a tenant](../../spec/03-admin-assisted-recovery.md#leaving-a-tenant-draft-for-ryan) and [spec/02, Removing a stolen device](../../spec/02-device-group.md#removing-a-stolen-device-with-two-factors-draft-for-ryan). This page has the decisions, every format change, and the models and tests that must come with the code.

## For Ryan to decide

### A. Leaving a company

**Draft for Ryan.**

1. You decided the two values. The controller proposes that a request to leave can be cancelled by the person's own device, or by an admin together with the person's recovery code, but not by an admin alone when the person decides.
2. That gets a thief out only if the company's recovery is set to *immediate*; with *delayed*, the admin must cancel every new attempt, because the thief's device can stop each recovery.
3. If a thief has the only device and the person has also lost the code, nobody can stop the leaving, and after 72 hours the company can no longer recover that account; only *company approves* prevents this.
4. With *company approves*, an admin who never answers, or a company that has lost its recovery key, means the person can't leave with that account and would have to start a new one.
5. I suggest that admin plus code can cancel **any** sensitive change a thief has started, not only leaving, because other changes block the admin in the same way: is that all right?

### B. Two devices, one stolen

**Draft for Ryan.**

1. The remaining device plus the recovery code, or plus an admin, removes the stolen device at once, and nobody can veto it.
2. The price is that a thief with one device **and** the code can throw the honest person out at once, where today neither side can win.
3. In a company with immediate recovery an admin can undo that; in a personal account it is final.
4. Devices that the stolen device added must be removed too, unless the person says they added them themselves.
5. An admin who also holds one of the person's devices can do the same, even if the company's recovery normally waits 72 hours.

## Format and label changes

**Draft for Ryan.** The policy byte and the section 5 byte change version-2 bytes that are already on main. Ryan decides whether they still belong to version 2.

| Change | Where | Effect on existing bytes |
|---|---|---|
| `TenantLeave leave`, one byte in `TenantRecoveryPolicy` after `history` | 02, 03 | Every roster with a tenant signer, and its vectors. Also `TenantPolicyTBS` from S0b T3. |
| `ChangeReason::JointRemoval = 4`, with `JointCoSignature` after the roster signature | 02 | None for other rosters |
| `ChangeReason::TenantExit = 5`, with `LeaveApproval` after the roster signature | 02, 03 | None for other rosters |
| `JointCancel`, sent with the proposal it names | 03 | New message |
| `optional<JointCancelMessage>` in snapshot section 5 | 07 | One more byte in every section 5 |
| Labels `gotthard/v1/joint-removal`, `gotthard/v1/leave-approval`, `gotthard/v1/joint-cancel` | 00 | None |
| Six errors and two events | 00 | None |

## Rejected

**Draft for Ryan.**

- *Approval after the request.* The approval would have to be stored next to the chain, and a thief could keep a request pending and block the admin with it.
- *A deadline after which silence counts as approval.* A server that withholds the request could then approve it.
- *Letting the removed device veto a joint removal.* That is today's standoff.
- *Making receivers enforce that added devices are removed too.* They can't know which devices the person added.
- *Putting the co-signature in an optional field of every roster.* It changes all roster bytes, and a server could strip it.

## Models

**Draft for Ryan.** Each control must be false.

| File | Property | Controls |
|---|---|---|
| `device_group.pv` | A joint removal is accepted only with a signature by a device of the parent **and** by a recovery signer of the parent. The attacker holds one device key. | Co-signature not checked; co-signature not bound to the roster; reason not signed (stripping) |
| `device_group.pv` | An attacker with one device key, who can add devices, can't remove the honest device without a delay. | Joint removal accepted with two device signatures |
| `admin_recovery.pv` | Under `company_approves`, a roster without the tenant signer is accepted only if the tenant key approved it for that account and parent. | Approval not checked; approval not bound to the parent; a replaced key not treated as leaving |
| `admin_recovery.pv` | Under `person_decides`, a pending change is cancelled only by a device of the parent, or by tenant **and** recovery key. | Tenant signature alone is enough |
| `admin_recovery.pv` | `leave` becomes `company_approves` only with a device signature. | Tenant-signed tightening accepted |

**Draft for Ryan.** Not modelled, as in the files today: real time, delivery races, and which device the person says is theirs.

## Tests

**Draft for Ryan. Leaving (A).**

- `person_decides_leave_is_pending_72h_and_vetoable`
- `company_approves_leave_without_approval_refused`: nothing becomes pending, and an immediate recovery still works afterwards
- `company_approves_leave_with_approval_is_pending_72h`
- `approval_for_other_account_or_parent_refused`
- `replacing_tenant_key_needs_approval`, `replacing_tenant_seal_key_needs_approval`, also when signed with the recovery code
- `approval_under_person_decides_refused`
- `tightening_needs_device_signature`, `loosening_needs_tenant_signature`
- `thief_with_only_device_leave_cancelled_by_admin_and_code`, with the admin's immediate recovery applied in the same step
- `thief_restarts_leave_under_delayed_recovery_is_a_stated_residual`
- `admin_alone_cannot_cancel_under_person_decides`, `code_alone_cannot_cancel`, `admin_alone_cancels_company_approves_leave`
- `joint_cancel_blocks_next_delayed_change_until_roster_advances`
- `joint_cancel_covers_policy_switch_and_new_code`
- `joint_cancel_before_proposal_works`, `joint_cancel_survives_restore`
- `code_recovery_refused_while_leave_pending_then_works`
- `thief_without_code_holder_is_a_stated_residual`: the leave takes effect after 72 hours
- `chain_with_leave_verifies_from_history`; `policy_without_leave_byte_refused`

**Draft for Ryan. Joint removal (B).**

- `remaining_device_with_code_removes_stolen_device_at_once`, and the same with the tenant key under `immediate` and `delayed`
- `stolen_device_cannot_veto_joint_removal`, `earlier_veto_does_not_block_joint_removal`
- `joint_removal_discards_pending_proposal`, including a leave
- `joint_removal_cannot_add_devices_or_change_signers`: every other field changed in turn
- `stripped_co_signature_is_codec_error`
- `co_signature_for_other_roster_or_account_refused`; `two_device_signatures_are_not_enough`
- `devices_added_by_stolen_device_must_be_covered`, directly and through another device; `kept_device_stays`
- `thief_with_device_and_code_removes_honest_device_is_a_stated_residual`
- `joint_removal_releases_no_history_and_uses_no_recovery`
- `receivers_with_different_clocks_agree`
- `joint_removal_after_competing_update_needs_new_signatures`

**Draft for Ryan. Shared.** Vectors for the three signed objects and the changed policy, written only by the generators; a fuzz seed for each new change reason and for section 5; label count plus three; each signature refused under every other label.

## Order and other plans

**Draft for Ryan.**

1. Ryan decides A and B. They can be approved separately; only `AddedDevicesNotCovered` and the joint cancel's "any sensitive change" touch both.
2. Policy byte and `TenantExit` (A), then `JointCancel` (A), then joint removal (B). Models come with each step.
3. The S0b plan needs three small changes afterwards: its key-transparency rules must accept a joint removal as installed at once although no peer is left; they must accept a joint cancel as evidence that a pending entry was cleared; and its tenant key rotation needs one approval per account under `company_approves`.
