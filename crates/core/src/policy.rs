//! Admission against the receiver's authenticated, locally timed roster views.
use crate::{
    account::{check_leaf, check_package, HYBRID_LEN},
    device::identity_of,
    roster::{DeviceRoster, RosterView},
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied},
    DeviceId,
};
use openmls::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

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
    now: u64,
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
    now: u64,
) -> Result<(), CoreError> {
    if m.encryption_key.len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    let (account, id) = identity_of(&m.credential)?;
    let view = dir.view(&account).ok_or(AdmissionDenied(UnknownAccount))?;
    check(view, account, id, &m.signature_key, now)
}

pub(crate) fn check_add(
    kp: &KeyPackage,
    view: &mut RosterView,
    now: u64,
) -> Result<DeviceId, CoreError> {
    check_package(kp)?;
    let leaf = kp.leaf_node();
    let (account, id) = identity_of(leaf.credential())?;
    check(view, account, id, leaf.signature_key().as_slice(), now)?;
    Ok(id)
}

/// Validate the projected membership before merging. The authenticated sender
/// is checked separately in Space::process (StagedCommit has no sender).
pub fn admit(
    staged: &StagedCommit,
    group: &MlsGroup,
    dir: &mut dyn RosterDirectory,
    now: u64,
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
            Proposal::GroupContextExtensions(_) => {}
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
        }
    } else if external {
        return Err(AdmissionDenied(ExternalJoinNotAllowed));
    }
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
        if view.effective(now).devices.len() != devices.len() {
            return Err(AdmissionDenied(IncompleteDeviceSet));
        }
    }
    Ok(())
}
