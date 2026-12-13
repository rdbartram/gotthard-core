//! Admission against the receiver's authenticated, locally timed roster views.
use crate::{
    account::{check_leaf, check_package, HYBRID_LEN},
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
    let (account, id) = identity_of(&m.credential)?;
    let view = dir.view(&account).ok_or(AdmissionDenied(UnknownAccount))?;
    check(view, account, id, &m.signature_key, now)?;
    Ok((account, id))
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
/// is checked separately in Space::process (StagedCommit has no sender).
pub fn admit(
    staged: &StagedCommit,
    group: &MlsGroup,
    dir: &mut dyn RosterDirectory,
    now: TimeSample,
) -> Result<(), CoreError> {
    let mut added: BTreeMap<AccountId, BTreeSet<DeviceId>> = BTreeMap::new();
    let mut removed = BTreeSet::new();
    let mut external = false;
    for q in staged.queued_proposals() {
        match q.proposal() {
            Proposal::Add(add) => {
                let kp = add.key_package();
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
            Proposal::Remove(r) => {
                removed.insert(r.removed());
            }
            Proposal::ExternalInit(_) => external = true,
            Proposal::GroupContextExtensions(proposal) => {
                SpaceRule::read(proposal.extensions())?;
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
            let view = dir.view(&account).ok_or_else(|| denied.clone())?;
            check(view, account, id, key, now).map_err(|_| denied)?;
            // The external path contributes the new leaf in place of an Add.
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
