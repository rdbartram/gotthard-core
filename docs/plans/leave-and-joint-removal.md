# Plan: removing a stolen device, and leaving a company

**Draft for Ryan.** Nothing here is built. The spec text is in [spec/02](../../spec/02-device-group.md#rosters-with-a-second-signature-draft-for-ryan) and [spec/03](../../spec/03-admin-assisted-recovery.md#leaving-a-tenant-draft-for-ryan). It assumes that PR #47 is merged.

## Four decisions for Ryan

Already settled: with the code a removal waits 24 to 48 hours, you can undo it until 72 hours after the request, and an admin can help at once. None of the four decisions below is approved yet.

**1. Should one device alone always need three days to remove another?**
- **Recommended: yes**, and any of your devices can stop it.
- *Example:* a thief has your unlocked phone, and you have a laptop and a tablet. Today the thief can throw out the laptop in seconds. With this rule you press "Stop".
- *Price:* the thief can press "Stop" too. Then you need your recovery code or an admin. A new laptop costs nothing: you sign out on the old one.
- This starts only when the key log is ready. Until then today's rule stays.

**2. With your recovery code, should it take one day or two?**
- **Recommended: two.**
- *Example:* a thief finds your code on your phone and asks to remove your laptop. With two days you can still notice and stop it, even if our server hides the request at first.
- *Price:* a stolen phone can read and write as you for one more day. And you need your own copy of the code to stop such a thief; today the laptop alone is enough. If you miss it, a personal account is lost.

**3. In a company that allows immediate recovery, should an admin together with you always get through?**
- **Recommended: yes**, whatever a thief has started or stopped. And nothing done with your code may block the admin. In a company that chose delayed recovery, the admin gives no shortcut.
- *Example:* Anna's phone is stolen. She and her admin confirm, and the phone is out now.
- *Price:* a thief can call the admin too, so the admin must check with you another way. In a "delayed" company only the code helps.

**4. If a company must approve leaving, should that cover every change to its entry?**
- **Recommended: yes**, and a change it hasn't approved doesn't hold up its recovery.
- *Example:* otherwise a thief doesn't leave, but just switches the company to "delayed" and then blocks every recovery.
- *Price:* you can't loosen anything without the company. If it loses its key, you can never leave with this account.

**Decisions 3 and 4 change your S2 ruling of 2026-12-15**, that a change you have started blocks an immediate admin recovery.

**Good to know about undo:** it works from a device that is still in your account, or through an admin who can recover at once. The removed phone can't do it, not even with the code, because a thief could do the same. It comes back as a new device. What it wrote after the request stays lost.

## Status of each point

| Point | Status |
|---|---|
| Device and code: wait 24 to 48 hours | Decided 2026-12-16. Which of the two is decision 2; 48 is drafted. |
| A removal can be undone for about 72 hours | Wish of 2026-12-16. Only someone still in the account, or an admin, can do it. |
| Device and admin: at once | Approved earlier. Under `delayed` we propose no shortcut (decision 3). |
| Device alone: always 72 hours | Open (decision 1). Starts only when the key log is ready. |
| An immediate tenant recovery replaces a waiting removal signed with the code; a veto of a code recovery doesn't block it; the rescue | Open (decision 3). **Changes S2.** |
| No separate cancel for an admin with the code | Follows from decision 3 |
| Two values for leaving | Decided 2026-12-15 |
| Every change to the tenant entry needs the tenant's signature under `company_approves` | Open (decision 4) |
| Under `company_approves` and `immediate`, a tenant recovery replaces a pending change the company didn't sign | Open (decision 4). **Changes S2.** |

## Late veto under today's rule: a separate ticket

This exists under #47's rule and needs its own ticket, whatever Ryan decides here. It was run on `RosterView` by the reviewer, not end to end.

- **What happens:** you recover with the code because your phone is stolen, or you remove it with your only other device. After 72 hours the phone is out. Only then it signs a veto, or a change of its own. A contact or device that was offline receives everything at once, and then refuses the true change for good. For it the thief's phone stays valid.
- **Smallest fix: the [server rule](../../spec/02-device-group.md#nothing-late-the-server-rule-draft-for-ryan).** Once a waiting change is in effect by the server's clock, the server refuses anything that comes late with "already took effect". It needs the test server and the sync API (S0b T13).
- **What it doesn't cover:** a server that helps the thief, and a veto just before the end, when some devices have already installed the change.
- **Ask the person.** No device can decide this by itself, because the signature carries no trusted time. But the person knows the answer:
  - *Your own device* shows both versions: "Your laptop removed your phone on 3 December. The phone objects. Which is right?" It keeps refusing until you answer. Without any new code, you can also pair that device again as a new one.
  - *A contact* only warns, and may accept only after asking you another way, in person or by phone. A simple "Accept" button would help a thief who has the code.
  - This needs one small core call, "the person chose this version", in the same ticket. It also helps against a dishonest server.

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
- *The removed device can undo with the code.* A thief with both would get back in.
- *The removed device deletes its data.* A thief with the phone and the code, or a deceived admin, could destroy the honest laptop's data.
- *24 hours with the code.* The warning about a stale view (O12) would come just as the laptop goes out.
- *Device and tenant under `delayed` after 24 hours.* It weakens `delayed`.
- *The tenant as second signer of a veto.* Under `immediate` an admin already ends the request by recovering.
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
| `device_group.pv` | A waiting co-signed removal is stopped only by the asking device, by a device with the code, by a conflict between two co-signed removals, or by a tenant recovery. | A veto by one device alone is enough |
| `device_group.pv` | An attacker with one device key, who can add devices, never removes an honest device without a delay. | The rule on main: an established third device is enough |
| `device_group.pv` | A receiver with proof from the log that the change took effect installs it despite a late veto. Without the proof the late veto wins: this must be reachable. | Proof not bound to the change; **an installed change is replaced**; **a veto that the device signed itself is overridden** |
| `device_group.pv` | A removed device is listed again only if a device of the then-current roster or a recovery signer signed it. | Undo by the removed device with the code |
| `admin_recovery.pv` | Under `company_approves`, the tenant entry changes only with the tenant's signature for that account, parent and change. | Not checked; not bound to the parent; policy changes exempt |
| `admin_recovery.pv` | A rescue needs the tenant **and** the code. | Tenant signature alone is enough |
| `admin_recovery.pv` | `leave` becomes `company_approves` only with a device signature. | Tenant-signed tightening accepted |

Not modelled, as in the files today: real time, delivery races, and which device the person says is theirs.

## Tests

**Draft for Ryan. Removal.**

- `device_and_code_removal_waits_48h_on_both_clocks`
- `device_and_admin_removal_applies_at_once_under_immediate`, `tenant_co_signed_removal_refused_under_delayed`
- `stolen_device_alone_cannot_veto`, `stolen_device_cannot_change_the_roster_while_removal_waits`
- `code_alone_cannot_replace_waiting_removal`, `asking_device_withdraws_alone`
- `tenant_co_signed_veto_refused`
- `device_and_code_veto_stops_removal`, `co_signed_veto_survives_restore`, `late_co_signed_veto_reports_fork`
- `any_conflict_voids_all_code_removals_in_every_order` (two to four requests), `conflict_with_a_refused_request_counts`, `conflict_survives_restore`, `repeated_requests_do_not_grow_the_store`, `two_requests_for_the_same_device_keep_the_first`
- `server_stores_no_other_change_while_removal_waits`
- `veto_stops_one_request_only`, `repeated_requests_need_repeated_vetoes_is_a_stated_residual`
- `removal_replaces_pending_change_and_ignores_earlier_veto`
- `immediate_tenant_recovery_replaces_waiting_code_removal`
- `co_signed_removal_cannot_change_anything_else`: every other field changed in turn
- `stripped_second_signature_is_codec_error`, `second_signature_for_other_roster_or_account_refused`, `two_device_signatures_are_not_enough`
- `devices_added_by_stolen_device_must_be_covered`, `asking_device_added_by_stolen_one_is_kept`
- `objects_written_after_the_request_are_refused_after_removal`
- `removal_releases_no_history_and_uses_no_recovery`
- `thief_with_device_and_only_code_wins_after_48h_is_a_stated_residual`

**Draft for Ryan. Device alone.**

- `one_of_three_devices_cannot_remove_another_at_once`, `added_device_past_cool_off_cannot_remove_at_once`
- `any_device_vetoes_a_single_device_removal`, `removing_only_itself_is_immediate`
- `receivers_with_different_clocks_agree_that_a_removal_waits`
- `old_device_signs_itself_out_at_once_and_loses_nothing`
- `added_stranger_can_veto_its_removal_is_a_stated_cost`
- the tests for the log are in S0b T5, T7 and T9

**Draft for Ryan. Nothing late.**

- `late_veto_refused_as_already_took_effect`, `late_rival_refused_as_already_took_effect`, `veto_in_time_still_works`, each for 72 and 48 hours
- `device_with_time_left_learns_that_the_change_took_effect`
- `person_chooses_a_version_after_a_late_veto`, `nothing_is_chosen_without_the_person`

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

1. #47, then the ticket for the late veto with its server rule.
2. Ryan's four decisions. Then the models for the second signature and the late veto, with their controls, **before anything is built**. The server rule, "the log first, nothing is undone", asking the person and the conflict rule are neither modelled nor attacked. Only the conflict rule was checked, by a small script that tries every order.
3. The second signature with the removal, then the rescue, then `leave`.
4. The 72-hour rule for a device alone comes **last**: after S0b T5 (the entry and its proof), T7 (its verification) and T9 (the elapsed wait). Until then #47's rule stays.
5. S0b changes:
   - **T2 and T13:** the server's rules: nothing late (with the answer "already took effect"), and no other change while a removal with the code waits.
   - **T3:** the policy gains `leave`, and `propose_tenant_policy_update` takes an optional second signature.
   - **T5, T7, T9:** the proof that a change took effect, also for a device that was offline, and the removal with the code as its own kind of entry. With step 4, every removal by a device alone goes from `PendingSet` to `PendingMatured`. A removal with the code does so after 48 hours. One co-signed by the tenant may appear as installed at once.
   - **T8:** share the "added by" function. `removals()` shows who co-signed. Its text must say that a deceived admin can leave the person with no safe copy at once, and that a thief with the phone and the code can do so after 48 hours.
   - **T12a:** limit roster changes per device.
   - **T17:** offer "Sign out on the old device" first; sync before a removal; the wait; "Undo" until hour 72; the warning to keep a second copy of the code; and "without the code or an admin, the only way out is a new account". Locking a removed device is at most an app choice; nothing is deleted.
