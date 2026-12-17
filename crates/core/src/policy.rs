//! Admission against the receiver's authenticated, locally timed roster views.
use crate::limits;
use crate::{
    account::{check_ed25519_key, check_leaf, check_package, HYBRID_LEN},
    device::identity_of,
    roster::{DeviceRoster, RosterView},
    space::SpaceRule,
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied},
    DeviceId, TimeSample,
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

/// Validate the projected membership before merging. The authenticated sender
/// must already be admitted by Space::process for member commits. Supply
/// resolved, authenticated roster views and an MLS-authenticated commit.
/// External path membership is checked here.
pub fn admit(
    staged: &StagedCommit,
    group: &MlsGroup,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(), CoreError> {
    let cap = crate::MAX_GROUP_LEAVES;
    limits::group_leaves(group.members().take(cap + 1).count())?;
    limits::group_leaves(staged.remove_proposals().take(cap + 1).count())?;
    limits::group_leaves(staged.add_proposals().take(cap + 1).count())?;
    let removed = staged
        .remove_proposals()
        .map(|r| r.remove_proposal().removed())
        .collect();
    let mut budget = MembershipBudget::retained(group, &removed)?;
    let mut added: BTreeMap<AccountId, BTreeSet<DeviceId>> = BTreeMap::new();
    let mut external = false;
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
                SpaceRule::ordinary(
                    group.extensions(),
                    proposal.extensions(),
                    crate::SpaceId::from_group_id(group.group_id())?,
                )?;
            }
            // Device identity changes require an explicit remove and add.
            _ => return Err(AdmissionDenied(KeyNotInRoster)),
        }
    }
    if let Some(path) = staged.update_path_leaf_node() {
        check_leaf(path)?;
        if external {
            let denied = AdmissionDenied(ExternalJoinNotAllowed);
            let (account, id) = identity_of(path.credential()).map_err(|_| denied.clone())?;
            let key = path.signature_key().as_slice();
            // Replacing its own place, or nobody else's space. Otherwise a member has to
            // add the device: some may not know yet that it was dropped. This asks only the
            // group, no list and no clock, so every member decides alike.
            let (mut replaces, mut alone) = (false, true);
            for m in group.members() {
                let (owner, device) = identity_of(&m.credential)?;
                alone &= owner == account;
                if removed.contains(&m.index) {
                    if (owner, device) != (account, id) {
                        return Err(denied);
                    }
                    replaces = true;
                }
            }
            if !(replaces || alone) || !added.is_empty() {
                return Err(denied);
            }
            let view = dir.view(&account).ok_or_else(|| denied.clone())?;
            check(view, account, id, key, now).map_err(|_| denied)?;
            // The external path contributes the new leaf in place of an Add.
            budget.include(path.credential())?;
            added.entry(account).or_default().insert(id);
        }
    } else if external {
        return Err(AdmissionDenied(ExternalJoinNotAllowed));
    }
    check_removals(group, &removed, staged, dir, now)?;
    for (account, mut devices) in added {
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
    Ok(())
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
