# Plan: removing a stolen device, undoing that, and leaving a company

**Draft for Ryan.** Nothing here is built. The spec text is in [spec/02](../../spec/02-device-group.md#rosters-with-a-second-signature-draft-for-ryan) and [spec/03](../../spec/03-admin-assisted-recovery.md#leaving-a-tenant-draft-for-ryan). It assumes that PR #47 is merged.

## For Ryan, in ten sentences

1. If your phone is stolen, your laptop and your recovery code together remove it after 24 hours, and once the request is in, the phone alone can't stop it.
2. During those 24 hours the thief can still read and write as you on that phone, but can't change your devices or your code.
3. With an admin's help the phone is out at once, or after 24 hours if the company chose *delayed* recovery (our suggestion, not yet approved by you), but a thief can ask an admin too and have your laptop removed, so the admin must check with you another way first.
4. Example: Anna asks on Monday at noon, the phone is out on Tuesday at noon, and until Thursday at noon her laptop offers "Undo" in case she finds it, which brings the phone back as a new device with the messages others sent meanwhile.
5. The removed phone can't undo it itself, not even with the code, because a thief with both would get back in that way.
6. If a thief has your phone and your code, they can ask again and again to remove your laptop, and you must stop each request within 24 hours with your laptop and your own copy of the code; miss one, and a personal account is lost.
7. **To decide:** should one device alone always need 72 hours to remove another, with any device able to stop it, because today a thief with your phone can throw out your laptop at once if you also have a tablet?
8. The price is that without the code or an admin you can't get a stolen phone out, because it can stop you every time, and that replacing an old laptop takes three days, or one day with the code, during which you shouldn't write on it any more because that would be lost.
9. **To decide:** if the company must approve leaving, should every change to the company's entry need its signature, because a thief could otherwise make the company's recovery useless without leaving?
10. **To decide:** should a thief's veto of a recovery with your code no longer block the admin's recovery, and should an admin with your code be able to stop a thief's change only by recovering the account, not with a separate cancel that a bad admin could misuse?

## Status of each point

| Point | Status |
|---|---|
| Device and code: wait 24 to 48 hours | Decided 2026-12-16. 24 hours is drafted. |
| A removal can be undone for about 72 hours | Wish of 2026-12-16. The draft does it only for someone still in the account or an admin. |
| Device and admin: at once | Approved earlier |
| Device and admin under `delayed`: 24 hours | **Our proposal, not approved** |
| Device alone: always 72 hours | Open (sentences 7 and 8) |
| Two values for leaving | Decided 2026-12-15 |
| Every change to the tenant entry needs the tenant's signature under `company_approves` | Open (sentence 9) |
| A veto of a user recovery doesn't block the tenant recovery | Open (sentence 10) |
| No separate cancel with admin and code | Open (sentence 10) |
| An immediate tenant recovery replaces a waiting removal that the code co-signed | **Open**, not in the ten sentences. It widens what Ryan allowed on 2026-12-15 (S2). |
| Under `company_approves` and `immediate`, a tenant recovery replaces a pending device change without the code | **Open**, not in the ten sentences. It narrows the protection he decided on 2026-12-15 (S2). |

## Format changes

**Draft for Ryan.** The policy byte changes version-2 bytes that are already on main. Ryan decides whether it still belongs to version 2.

| Change | Where | Effect on existing bytes |
|---|---|---|
| `TenantLeave leave`, one byte in `TenantRecoveryPolicy` after `history` | 02, 03 | Every roster with a tenant signer, and `TenantPolicyTBS` from S0b T3, with their vectors |
| `ChangeReason::CoSigned = 4`, with one `CoSignature` after the roster signature | 02 | None for other rosters |
| `optional<CoSignature>` in `PendingVetoMessage` for a co-signed removal | 02, 07 | None for other vetoes |
| Label `gotthard/v1/co-signature` | 00 | None |
| Errors `CoSignatureInvalid` and `AddedDevicesNotCovered`; one optional field in existing events | 00 | None |

The rule that a device alone always waits changes no format, only when a removal applies.

## Rejected

**Draft for Ryan.**

- *Device and code at once.* A thief with both would win at once.
- *Any device can veto a co-signed removal alone.* The stolen phone would veto every time.
- *The removed device can undo with the code.* See [spec/02](../../spec/02-device-group.md#undoing-a-removal-draft-for-ryan): it lets the thief back in.
- *Restoring the old device ID and key.* The removal seal has retired them.
- *Two of the person's devices together as the two factors.* A thief who adds a device and waits out its cool-off has two devices.
- *A deadline after which silence counts as approval to leave.* A server that withholds the request could then approve it.
- *Making receivers enforce that added devices are removed too.* They can't know which devices the person added.
- *Different rules for personal and company accounts.* The second signer's role already decides.

## Models

**Draft for Ryan.** Each control must be false.

| File | Property | Controls |
|---|---|---|
| `device_group.pv` | A co-signed removal is accepted only with a signature by a device of the parent **and** by a recovery signer of the parent. The attacker holds one device key. | Second signature not checked; not bound to the roster; reason not signed (stripping) |
| `device_group.pv` | A waiting co-signed removal is stopped only by the asking device, by a device with a second signature, by a conflicting co-signed removal, or by a tenant recovery. | A veto by one device alone is enough |
| `device_group.pv` | An attacker with one device key, who can add devices, never removes an honest device without a delay. | The rule on main: an established third device is enough |
| `device_group.pv` | A removed device is listed again only if a device of the then-current roster or a recovery signer signed it. | Undo by the removed device with the code |
| `admin_recovery.pv` | Under `company_approves`, the tenant entry changes only with the tenant's signature for that account, parent and change. | Not checked; not bound to the parent; policy changes exempt |
| `admin_recovery.pv` | A rescue needs the tenant **and** the code. | Tenant signature alone is enough |
| `admin_recovery.pv` | `leave` becomes `company_approves` only with a device signature. | Tenant-signed tightening accepted |

Not modelled, as in the files today: real time, delivery races, and which device the person says is theirs.

## Tests

**Draft for Ryan. Removal.**

- `device_and_code_removal_waits_24h_on_both_clocks`
- `device_and_admin_removal_applies_at_once_under_immediate`, `device_and_admin_removal_waits_under_delayed`
- `stolen_device_alone_cannot_veto`, `stolen_device_cannot_change_the_roster_while_removal_waits`
- `code_alone_cannot_replace_waiting_removal`, `asking_device_withdraws_alone`
- `device_and_code_veto_stops_removal`, `co_signed_veto_survives_restore`, `late_co_signed_veto_reports_fork`
- `two_co_signed_removals_stop_each_other_in_either_order`, `veto_stops_one_request_only`, `repeated_requests_need_repeated_vetoes_is_a_stated_residual`
- `removal_replaces_pending_change_and_ignores_earlier_veto`
- `immediate_tenant_recovery_replaces_waiting_code_removal`
- `co_signed_removal_cannot_change_anything_else`: every other field changed in turn
- `stripped_second_signature_is_codec_error`, `second_signature_for_other_roster_or_account_refused`, `two_device_signatures_are_not_enough`
- `devices_added_by_stolen_device_must_be_covered`, `asking_device_added_by_stolen_one_is_kept`
- `objects_written_after_the_request_are_refused_after_removal`
- `removal_releases_no_history_and_uses_no_recovery`
- `thief_with_device_and_only_code_wins_after_24h_is_a_stated_residual`

**Draft for Ryan. Device alone.**

- `one_of_three_devices_cannot_remove_another_at_once`, `added_device_past_cool_off_cannot_remove_at_once`
- `any_device_vetoes_a_single_device_removal`, `removing_only_itself_is_immediate`
- `receivers_with_different_clocks_agree_that_a_removal_waits`
- `add_new_device_first_then_remove_old_one`: the new device is in at once, the old one is out after 72 hours

**Draft for Ryan. Undo.**

- `kept_device_adds_removed_device_back_with_new_id_and_key`, `restored_device_reads_messages_sent_meanwhile`, `restored_device_starts_cool_off`
- `removed_device_with_code_cannot_undo`: its roster is refused, and a code recovery still waits 72 hours and can be vetoed

**Draft for Ryan. Leaving and rescue.**

- `person_decides_leave_waits_72h_and_any_device_can_veto`
- `company_approves_refuses_any_tenant_entry_change_without_tenant_signature`: key, seal key, each policy field and the admin set, signed by a device and by the code
- `company_approves_change_with_tenant_signature_waits_72h`
- `tightening_needs_device_signature`, `enrolment_returns_leave_value`, `policy_without_leave_byte_refused`
- `rescue_applies_despite_pending_change_and_earlier_veto`, `rescue_refused_under_delayed`, `rescue_releases_no_history_early`
- `thief_vetoes_refused_tenant_recovery_then_rescue_works`
- `self_vetoed_code_recovery_does_not_block_tenant`
- `admin_and_code_have_no_separate_cancel`

**Draft for Ryan. Shared.** Vectors for the second signature and the changed policy, written only by the generators; a fuzz seed for the new change reason and for section 5; label count plus one; each signature refused under every other label.

## Order and other plans

**Draft for Ryan.**

1. #47 first. Then Ryan's answers, and another review: nobody has modelled or attacked this redraft yet.
2. Build the rule for a device alone first, because it needs no new format. Then the second signature with the removal, then the rescue, then `leave`. Models come with each step.
3. S0b changes afterwards:
   - **T3:** the policy gains `leave`, and `propose_tenant_policy_update` takes an optional second signature.
   - **T5:** every removal by a device alone goes from `PendingSet` to `PendingMatured`, not only that of the last device. A co-signed removal does so after 24 hours. One co-signed by the tenant under `immediate` may appear as installed at once.
   - **T8:** share the "added by" function. `removals()` shows who co-signed. Its text must say that an admin who was deceived can leave the person with no safe copy at once, and that a thief with the phone and the code can do so after 24 hours.
   - **T12a:** limit roster changes per device.
   - **T17:** the wait, "Undo", adding a new device before removing the old one, and the warning to keep a second copy of the code.
