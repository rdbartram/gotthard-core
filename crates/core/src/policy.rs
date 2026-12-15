//! Admission against the receiver's authenticated, locally timed roster views and
//! agreed pre-commit `0xF0A2 SpacePolicy` (spec/01, T2a).
use crate::limits;
use crate::{
    account::{check_ed25519_key, check_leaf, check_package, HYBRID_LEN},
    decode_exact,
    device::identity_of,
    permissions::{
        check_policy_diff_with_hygiene, GroupCaps, OwnerRemovalCause, SpaceCommitAad, SpacePolicy,
        Subject, ROLE_OWNER,
    },
    roster::{DeviceRoster, RosterView},
    space::{read_space_extensions, read_space_extensions_ordinary},
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied, PermissionDenied},
    DeviceId, PermissionReason, TimeSample,
};
use openmls::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

/// Supply locally timed views rooted in account-authenticated genesis data
/// (for example, a confirmed pairing or previously authenticated persisted
/// state). Cold `from_chain` over server data alone cannot establish trust.
/// The testkit's honest directory is for fixtures only.
pub trait RosterDirectory {
    fn view(&mut self, account: &AccountId) -> Option<&mut RosterView>;
}

impl RosterDirectory for BTreeMap<AccountId, RosterView> {
    fn view(&mut self, account: &AccountId) -> Option<&mut RosterView> {
        self.get_mut(account)
    }
}

/// Authenticated permission-relevant effects extracted by [`admit_with_context`] so
/// `Space::process_with_events` can emit `OwnerRemoved`, `OwnerDemoted`,
/// `OwnerRemovalCommitted`, and `RoleChanged` after merge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AdmitOutcome {
    /// `(account, cause, is_demotion, record_hash)` in ascending `AccountId` order.
    pub(crate) owner_removals: Vec<(AccountId, OwnerRemovalCause, bool, [u8; 32])>,
    pub(crate) role_changes: Vec<(Subject, u16)>,
    pub(crate) committer: Option<(AccountId, DeviceId)>,
    pub(crate) committer_subject: Option<Subject>,
}

pub(crate) fn listed(roster: &DeviceRoster, device: DeviceId, key: &[u8]) -> bool {
    roster
        .devices
        .iter()
        .any(|d| d.device == device && d.signature_key == key)
}

fn check(
    view: &mut RosterView,
    account: AccountId,
    id: DeviceId,
    key: &[u8],
    now: TimeSample,
) -> Result<(), CoreError> {
    let roster = view.effective(now);
    if roster.account != account {
        return Err(AdmissionDenied(UnknownAccount));
    }
    if listed(roster, id, key) {
        return Ok(());
    }
    if view
        .pending()
        .is_some_and(|(s, _)| listed(&s.roster, id, key))
    {
        return Err(AdmissionDenied(PendingDevice));
    }
    Err(AdmissionDenied(KeyNotInRoster))
}

pub(crate) fn check_member(
    m: &Member,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(AccountId, DeviceId), CoreError> {
    if m.encryption_key.len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    check_ed25519_key(&m.signature_key)?;
    let (account, id) = identity_of(&m.credential)?;
    let view = dir.view(&account).ok_or(AdmissionDenied(UnknownAccount))?;
    check(view, account, id, &m.signature_key, now)?;
    Ok((account, id))
}

/// Authenticate the `GroupInfo` signer leaf against `view`.
///
/// - Normal path (`allow_recovery_predecessor == false`): the signer MUST be in
///   the current effective roster.
/// - Recovery path (`allow_recovery_predecessor == true`): the signer MUST be in
///   the current effective roster, OR — ONLY when the current effective roster
///   was installed by [`crate::roster::SignerKind::Recovery`] — in the immediate
///   predecessor roster (`version - 1`).
pub(crate) fn check_group_info_signer(
    view: &mut RosterView,
    account: AccountId,
    id: DeviceId,
    key: &[u8],
    now: TimeSample,
    allow_recovery_predecessor: bool,
) -> Result<(), CoreError> {
    check_ed25519_key(key)?;
    let _ = view.effective(now);
    let tip = view.tip();
    if tip.roster.account != account {
        return Err(AdmissionDenied(UnknownAccount));
    }
    if listed(&tip.roster, id, key) {
        return Ok(());
    }
    if allow_recovery_predecessor
        && tip.signer_kind == crate::roster::SignerKind::Recovery
        && view.previous().is_some_and(|prev| {
            prev.roster.version.checked_add(1) == Some(tip.roster.version)
                && listed(&prev.roster, id, key)
        })
    {
        return Ok(());
    }
    if view
        .pending()
        .is_some_and(|(s, _)| listed(&s.roster, id, key))
    {
        return Err(AdmissionDenied(PendingDevice));
    }
    Err(AdmissionDenied(KeyNotInRoster))
}

/// Authenticate a non-signer leaf from an archived `GroupInfo` against `view`'s
/// effective roster chain (accepting both currently effective devices and devices
/// from an earlier effective epoch prior to recovery, while rejecting unmatured
/// pending devices and unauthenticated keys).
pub(crate) fn check_archived_leaf(
    view: &mut RosterView,
    account: AccountId,
    id: DeviceId,
    key: &[u8],
    now: TimeSample,
) -> Result<(), CoreError> {
    check_ed25519_key(key)?;
    let current = view.effective(now);
    if current.account != account {
        return Err(AdmissionDenied(UnknownAccount));
    }
    if view.history().any(|signed| listed(&signed.roster, id, key)) {
        return Ok(());
    }
    if view
        .pending()
        .is_some_and(|(s, _)| listed(&s.roster, id, key))
    {
        return Err(AdmissionDenied(PendingDevice));
    }
    Err(AdmissionDenied(KeyNotInRoster))
}

pub(crate) fn check_add(
    kp: &KeyPackage,
    view: &mut RosterView,
    now: TimeSample,
) -> Result<DeviceId, CoreError> {
    check_package(kp)?;
    let leaf = kp.leaf_node();
    let (account, id) = identity_of(leaf.credential())?;
    check(view, account, id, leaf.signature_key().as_slice(), now)?;
    Ok(id)
}

/// Each ID must already have been matched to its effective signature key.
/// Uniqueness plus equal cardinality then proves exact coverage.
pub(crate) fn check_cover(
    account: AccountId,
    devices: &BTreeSet<DeviceId>,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(), CoreError> {
    let roster = dir
        .view(&account)
        .ok_or(AdmissionDenied(UnknownAccount))?
        .effective(now);
    if roster.account != account || devices.len() != roster.devices.len() {
        return Err(AdmissionDenied(IncompleteDeviceSet));
    }
    Ok(())
}

fn resolve_subject(policy: &SpacePolicy, account: AccountId, device: DeviceId) -> Subject {
    let agent = Subject::AgentDevice(device);
    if policy.assignment(&agent).is_some() {
        agent
    } else {
        Subject::Account(account)
    }
}

fn check_removals(
    group: &MlsGroup,
    removed: &BTreeSet<LeafNodeIndex>,
    staged: &StagedCommit,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(), CoreError> {
    if removed.is_empty() {
        return Ok(());
    }
    // A Remove requires a path. Space::process checks this leaf against
    // the authenticated committer, independent of who proposed the Remove.
    let path = staged.update_path_leaf_node().ok_or(CoreError::Codec)?;
    let (by, _) = identity_of(path.credential())?;
    let mut retained = BTreeSet::new();
    for member in group.members().filter(|m| !removed.contains(&m.index)) {
        retained.insert(identity_of(&member.credential)?.0);
    }
    for &index in removed {
        let m = group.member_at(index).ok_or(CoreError::NotInRoster)?;
        let (account, device) = identity_of(&m.credential)?;
        if account == by || !retained.contains(&account) {
            continue;
        }
        let roster = dir
            .view(&account)
            .ok_or(AdmissionDenied(UnknownAccount))?
            .effective(now);
        if roster.account != account {
            return Err(AdmissionDenied(UnknownAccount));
        }
        if listed(roster, device, &m.signature_key) {
            return Err(AdmissionDenied(IncompleteDeviceSet));
        }
    }
    Ok(())
}

/// Validate the projected membership and `0xF0A2 SpacePolicy` transition before merging.
/// The authenticated sender must already be admitted by `Space::process` for member commits.
pub fn admit(
    staged: &StagedCommit,
    group: &MlsGroup,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(), CoreError> {
    let _ = admit_with_context(staged, group, None, &[], dir, now)?;
    Ok(())
}

/// Full admission check against roster views, pre-commit `0xF0A2 SpacePolicy`, and P2
/// commit `authenticated_data` (`SpaceCommitAad`).
pub(crate) fn admit_with_context(
    staged: &StagedCommit,
    group: &MlsGroup,
    sender: Option<(AccountId, DeviceId)>,
    commit_aad: &[u8],
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<AdmitOutcome, CoreError> {
    let cap = crate::MAX_GROUP_LEAVES;
    limits::group_leaves(group.members().take(cap + 1).count())?;
    limits::group_leaves(staged.remove_proposals().take(cap + 1).count())?;
    limits::group_leaves(staged.add_proposals().take(cap + 1).count())?;

    let space_id = crate::SpaceId::from_group_id(group.group_id())?;
    let (old_rule, old_policy) = read_space_extensions(group.extensions(), space_id)?;
    let (new_rule, new_policy) = read_space_extensions_ordinary(
        group.extensions(),
        staged.group_context().extensions(),
        space_id,
    )?;

    let removed: BTreeSet<LeafNodeIndex> = staged
        .remove_proposals()
        .map(|r| r.remove_proposal().removed())
        .collect();
    let mut budget = MembershipBudget::retained(group, &removed)?;
    let mut added: BTreeMap<AccountId, BTreeSet<DeviceId>> = BTreeMap::new();
    let mut external = false;
    let mut pre_accounts = BTreeSet::new();
    for m in group.members() {
        pre_accounts.insert(identity_of(&m.credential)?.0);
    }

    for q in staged.queued_proposals() {
        match q.proposal() {
            Proposal::Add(add) => {
                let kp = add.key_package();
                budget.include(kp.leaf_node().credential())?;
                let (account, _) = identity_of(kp.leaf_node().credential())?;
                let view = dir.view(&account).ok_or(AdmissionDenied(UnknownAccount))?;
                if !added
                    .entry(account)
                    .or_default()
                    .insert(check_add(kp, view, now)?)
                {
                    return Err(AdmissionDenied(IncompleteDeviceSet));
                }
            }
            Proposal::Update(_) => {
                let member = crate::maintenance::check_update(group, q)?;
                check_member(&member, dir, now)?;
            }
            Proposal::Remove(_) => {}
            Proposal::ExternalInit(_) => external = true,
            Proposal::GroupContextExtensions(proposal) => {
                read_space_extensions_ordinary(
                    group.extensions(),
                    proposal.extensions(),
                    space_id,
                )?;
            }
            // Device identity changes require an explicit remove and add.
            _ => return Err(AdmissionDenied(KeyNotInRoster)),
        }
    }

    let mut external_committer = None;
    if let Some(path) = staged.update_path_leaf_node() {
        check_leaf(path)?;
        if external {
            let denied = AdmissionDenied(ExternalJoinNotAllowed);
            let (account, id) = identity_of(path.credential()).map_err(|_| denied.clone())?;
            let key = path.signature_key().as_slice();
            // C1 / spec/01 line 32: external join requires an existing leaf in the pre-commit group.
            let mut present = false;
            for m in group.members() {
                let (owner, device) = identity_of(&m.credential)?;
                present |= owner == account;
                if removed.contains(&m.index) && (owner, device) != (account, id) {
                    return Err(denied);
                }
            }
            if !present || !added.is_empty() {
                return Err(denied);
            }
            // External rejoin is a hygiene right: it cannot alter 0xF0A1, 0xF0A2, or commit AAD.
            if new_rule != old_rule || new_policy != old_policy || !commit_aad.is_empty() {
                return Err(denied);
            }
            let view = dir.view(&account).ok_or_else(|| denied.clone())?;
            check(view, account, id, key, now).map_err(|_| denied)?;
            // The external path contributes the new leaf in place of an Add.
            budget.include(path.credential())?;
            added.entry(account).or_default().insert(id);
            external_committer = Some((account, id));
        }
    } else if external {
        return Err(AdmissionDenied(ExternalJoinNotAllowed));
    }

    check_removals(group, &removed, staged, dir, now)?;

    // Verify exact device coverage for every account receiving Adds (including external join).
    let mut post_live_accounts: BTreeSet<AccountId> = BTreeSet::new();
    for m in group.members().filter(|m| !removed.contains(&m.index)) {
        post_live_accounts.insert(identity_of(&m.credential)?.0);
    }
    for (account, mut devices) in added.clone() {
        post_live_accounts.insert(account);
        let view = dir.view(&account).ok_or(AdmissionDenied(UnknownAccount))?;
        for m in group.members().filter(|m| !removed.contains(&m.index)) {
            let (owner, id) = identity_of(&m.credential)?;
            if owner == account {
                check(view, account, id, &m.signature_key, now)?;
                if !devices.insert(id) {
                    return Err(AdmissionDenied(IncompleteDeviceSet));
                }
            }
        }
        check_cover(account, &devices, dir, now)?;
    }

    // External commits have completed all hygiene and membership checks above.
    if external {
        // R1: while auto_promote == true, a returning dormant account outside pre_accounts
        // cannot gain its first leaf without a 0xF0A2 diff stamping since_policy_seq.
        if old_policy.auto_promote
            && post_live_accounts
                .iter()
                .any(|acct| !pre_accounts.contains(acct))
        {
            return Err(PermissionDenied(PermissionReason::InvalidPolicyDiff));
        }
        let committer_subject =
            external_committer.map(|(acct, dev)| resolve_subject(&old_policy, acct, dev));
        return Ok(AdmitOutcome {
            owner_removals: Vec::new(),
            role_changes: Vec::new(),
            committer: external_committer,
            committer_subject,
        });
    }

    // Determine authenticated committer identity and pre-commit subject.
    let committer = match sender {
        Some(id) => id,
        None => {
            if let Some(path) = staged.update_path_leaf_node() {
                identity_of(path.credential())?
            } else if let Some(own) = group.own_leaf() {
                identity_of(own.credential())?
            } else {
                return Err(CoreError::NotInRoster);
            }
        }
    };
    let committer_subject = resolve_subject(&old_policy, committer.0, committer.1);
    let actor_caps = old_policy.effective_caps(&committer_subject);

    // 1. 0xF0A1 SpaceRule change requires rule.history.
    if new_rule != old_rule && !actor_caps.has(GroupCaps::RULE_HISTORY) {
        return Err(PermissionDenied(PermissionReason::MissingCapability));
    }

    // 2. Check Add proposals: device sync / dormant-assignment rejoin is hygiene;
    //    adding a brand-new person requires member.add + target role ceiling.
    for &account in added.keys() {
        let is_existing_or_dormant = pre_accounts.contains(&account)
            || old_policy.assignment(&Subject::Account(account)).is_some();
        if !is_existing_or_dormant {
            if !actor_caps.has(GroupCaps::MEMBER_ADD) {
                return Err(PermissionDenied(PermissionReason::MissingCapability));
            }
            let assigned_role_id = new_policy
                .assignment(&Subject::Account(account))
                .map(|a| a.role_id)
                .unwrap_or(new_policy.default_role);
            let target_role = new_policy.role(assigned_role_id).ok_or(CoreError::Codec)?;
            old_policy.check_ceiling_for_role(
                &committer_subject,
                target_role,
                new_policy.members_manage,
            )?;
        }
    }

    // 3. Check Remove proposals: classify each removed leaf into Q2.13 dropped-device
    //    hygiene, self-leave hygiene, or privileged member.remove + ceiling.
    let mut self_left_accounts: BTreeSet<AccountId> = BTreeSet::new();
    let mut privileged_removed_accounts: BTreeSet<AccountId> = BTreeSet::new();
    let mut removed_by_account: BTreeMap<AccountId, Vec<(bool, bool)>> = BTreeMap::new();

    for q in staged.remove_proposals() {
        let idx = q.remove_proposal().removed();
        let member = group.member_at(idx).ok_or(CoreError::NotInRoster)?;
        let (target_acct, target_dev) = identity_of(&member.credential)?;

        // Q2.13 dropped-device hygiene: leaf is absent from target's locally effective roster.
        let view = dir
            .view(&target_acct)
            .ok_or(AdmissionDenied(UnknownAccount))?;
        let effective = view.effective(now);
        let is_dropped_hygiene = effective.account == target_acct
            && !listed(effective, target_dev, &member.signature_key);

        // Self-leave hygiene: proposal sender belongs to target_acct.
        let proposer_acct = match q.sender() {
            Sender::Member(prop_idx) => group
                .member_at(*prop_idx)
                .and_then(|m| identity_of(&m.credential).ok())
                .map(|(acct, _)| acct),
            _ => None,
        };
        let is_self_proposal = proposer_acct == Some(target_acct);

        if !is_dropped_hygiene && !is_self_proposal {
            if !actor_caps.has(GroupCaps::MEMBER_REMOVE) {
                return Err(PermissionDenied(PermissionReason::MissingCapability));
            }
            let target_subject = resolve_subject(&old_policy, target_acct, target_dev);
            let target_role_id = old_policy
                .role_for(&target_subject)
                .map(|r| r.role_id)
                .ok_or(CoreError::Codec)?;
            old_policy.check_ceiling(&committer_subject, target_role_id)?;
        }
        removed_by_account
            .entry(target_acct)
            .or_default()
            .push((is_dropped_hygiene, is_self_proposal));
    }

    for (target_acct, leaf_flags) in removed_by_account {
        if post_live_accounts.contains(&target_acct) {
            // Partial device removal (device sync or Q2.13 drop); account remains in space.
            continue;
        }
        let all_dropped_hygiene = leaf_flags.iter().all(|&(dropped, _)| dropped);
        let all_self_leave = leaf_flags
            .iter()
            .all(|&(dropped, is_self)| dropped || is_self)
            && leaf_flags.iter().any(|&(_, is_self)| is_self);
        if all_self_leave {
            self_left_accounts.insert(target_acct);
        } else if !all_dropped_hygiene {
            privileged_removed_accounts.insert(target_acct);
        }
        // If all_dropped_hygiene (Q2.13 dropped every leaf of target_acct), target_acct's
        // assignment remains dormant in SpacePolicy and is NOT cleared here.
    }

    // 4. Verify 0xF0A2 SpacePolicy diff (or mandatory cleanup on privileged/self-leave removal).
    let mut removed_owners_set: BTreeSet<AccountId> = BTreeSet::new();
    let mut demoted_owners_set: BTreeSet<AccountId> = BTreeSet::new();
    let mut role_changes = Vec::new();

    if new_policy != old_policy {
        let diff = check_policy_diff_with_hygiene(
            &old_policy,
            &new_policy,
            &committer_subject,
            &pre_accounts,
            &post_live_accounts,
            &self_left_accounts,
        )?;
        removed_owners_set.extend(diff.removed_owners);
        demoted_owners_set.extend(diff.demoted_owners);
        role_changes = diff.role_changes;
    } else if new_policy.auto_promote
        && post_live_accounts
            .iter()
            .any(|acct| !pre_accounts.contains(acct))
    {
        // R1: while auto_promote == true, any commit giving an account outside pre_accounts
        // its first MLS leaf must carry a 0xF0A2 diff stamping since_policy_seq.
        return Err(PermissionDenied(PermissionReason::InvalidPolicyDiff));
    }

    // Ensure every privileged removal or self-leave of an account with an explicit
    // assignment actually cleared that assignment from new_policy (so a raw MLS Remove
    // cannot leave a stale owner/admin assignment or dodge LastOwnerProtected / P2 record).
    for acct in privileged_removed_accounts
        .iter()
        .chain(self_left_accounts.iter())
    {
        if let Some(old_a) = old_policy.assignment(&Subject::Account(*acct)) {
            if new_policy.assignment(&Subject::Account(*acct)).is_some() {
                if old_policy.is_sole_owner(*acct) {
                    return Err(PermissionDenied(PermissionReason::LastOwnerProtected));
                }
                return Err(PermissionDenied(PermissionReason::InvalidPolicyDiff));
            }
            if old_a.role_id == ROLE_OWNER {
                removed_owners_set.insert(*acct);
            }
        }
    }

    // 5. P2 durable owner-removal/demotion record pre-merge commitment check
    //    (`SpaceCommitAad`, spec/01 I2, T2a r1 privacy + M1).
    let owner_removals = if removed_owners_set.is_empty() {
        // M1: commits without owner removals/demotions (or T5 frontiers) MUST carry empty AD.
        if !commit_aad.is_empty() {
            return Err(PermissionDenied(
                PermissionReason::OwnerRemovalRecordInvalid,
            ));
        }
        Vec::new()
    } else {
        if commit_aad.is_empty() {
            return Err(PermissionDenied(
                PermissionReason::OwnerRemovalRecordInvalid,
            ));
        }
        let aad: SpaceCommitAad = decode_exact(commit_aad)
            .map_err(|_| PermissionDenied(PermissionReason::OwnerRemovalRecordInvalid))?;
        aad.validate()?;
        // M1: frontiers are populated in T5; reject unverified frontiers in T2a.
        if !aad.frontiers.is_empty() {
            return Err(PermissionDenied(
                PermissionReason::OwnerRemovalRecordInvalid,
            ));
        }
        if aad.owner_removal_hashes.len() != removed_owners_set.len() {
            return Err(PermissionDenied(
                PermissionReason::OwnerRemovalRecordInvalid,
            ));
        }
        removed_owners_set
            .into_iter()
            .zip(aad.owner_removal_hashes)
            .map(|(account, hash)| {
                let is_demotion = demoted_owners_set.contains(&account);
                let cause = if !is_demotion && self_left_accounts.contains(&account) {
                    OwnerRemovalCause::VoluntaryLeave
                } else {
                    OwnerRemovalCause::RemovedByOwner
                };
                (account, cause, is_demotion, hash)
            })
            .collect()
    };

    Ok(AdmitOutcome {
        owner_removals,
        role_changes,
        committer: Some(committer),
        committer_subject: Some(committer_subject),
    })
}

/// Count retained members and new leaves before building the device sets.
/// A remove/add replacement pays for only the resulting leaf.
#[derive(Default)]
pub(crate) struct MembershipBudget {
    leaves: usize,
    accounts: BTreeMap<AccountId, usize>,
}

impl MembershipBudget {
    pub(crate) fn include(&mut self, credential: &Credential) -> Result<(), CoreError> {
        limits::group_leaves(self.leaves + 1)?;
        let (owner, _) = identity_of(credential)?;
        if !self.accounts.contains_key(&owner) {
            limits::space_accounts(self.accounts.len() + 1)?;
        }
        let count = self.accounts.entry(owner).or_default();
        limits::devices(*count + 1)?;
        *count += 1;
        self.leaves += 1;
        Ok(())
    }

    pub(crate) fn retained(
        group: &MlsGroup,
        removed: &BTreeSet<LeafNodeIndex>,
    ) -> Result<Self, CoreError> {
        let mut budget = Self::default();
        for member in group.members().filter(|m| !removed.contains(&m.index)) {
            budget.include(&member.credential)?;
        }
        Ok(budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_counts_include_retained_accounts_and_devices() {
        let mut budget = MembershipBudget::default();
        let credential = |account: u32, device: u8| {
            let mut identity = account.to_be_bytes().to_vec();
            identity.resize(32, 0);
            identity.resize(48, device);
            Credential::from(BasicCredential::new(identity))
        };
        let mut single = MembershipBudget::default();
        for device in 0..32 {
            single.include(&credential(0, device)).unwrap();
        }
        assert!(matches!(
            single.include(&credential(0, 32)),
            Err(CoreError::LimitExceeded {
                what: "account devices"
            })
        ));
        for account in 0..1024 {
            budget.include(&credential(account, 0)).unwrap();
        }
        assert!(matches!(
            budget.include(&credential(1024, 0)),
            Err(CoreError::LimitExceeded {
                what: "space accounts"
            })
        ));
        for account in 0..1024 {
            for device in 1..4 {
                budget.include(&credential(account, device)).unwrap();
            }
        }
        assert!(matches!(
            budget.include(&credential(0, 4)),
            Err(CoreError::LimitExceeded {
                what: "group leaves"
            })
        ));
    }
}
