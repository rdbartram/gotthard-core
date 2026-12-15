//! Admission for native ReInit of the account group (spec/02, Account-group migration).
//! Successor adoption and the fresh recovery seals are a separate step.
use super::*;
use crate::migration::{self, MigrateAuthority, MigrationHistory, Pending};

/// Only a device in the local effective roster may commit the migration.
struct EffectiveDevices(DeviceRoster);

impl MigrateAuthority for EffectiveDevices {
    fn may_migrate(&self, _: SpaceId, actor: &Member, _: u64) -> Result<(), CoreError> {
        entry_for(&actor.credential, &actor.signature_key, &self.0).map(|_| ())
    }
}

/// A leaf of the suspended group whose device and key the effective roster no longer
/// lists. The key is part of the identity: a rotation keeps the device ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RevokedLeaf {
    pub(crate) device: DeviceId,
    pub(crate) signature_key: Vec<u8>,
}

/// A suspended account group. The variants make the caller handle revoked leaves.
#[must_use]
#[cfg_attr(not(test), allow(dead_code, reason = "account successor adoption"))]
pub(crate) enum AccountReinit {
    /// Every leaf is in the effective roster of this device's view.
    Settled(Pending),
    /// The old group is suspended with these leaves still in it. Native ReInit copies
    /// them, so the successor must remove them before it carries anything else.
    RemoveFirst {
        pending: Pending,
        revoked: Vec<RevokedLeaf>,
    },
}

impl AccountReinit {
    fn new(pending: Pending, revoked: Vec<RevokedLeaf>) -> Self {
        if revoked.is_empty() {
            Self::Settled(pending)
        } else {
            Self::RemoveFirst { pending, revoked }
        }
    }
}

/// Before staging, every leaf must be in the effective roster. Unlike an ordinary
/// commit, a ReInit fixes the member set, so a device removed after a delay is not
/// tolerated: its Remove has to come first.
fn check_members_effective(group: &MlsGroup, view: &RosterView) -> Result<(), CoreError> {
    let mut ids = BTreeSet::new();
    for member in group.members() {
        let id = entry_for(
            &member.credential,
            &member.signature_key,
            &view.tip().roster,
        )?;
        if !ids.insert(id) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    Ok(())
}

/// Leaves other than the committer's that the roster has dropped. Refusing the commit
/// for them would strand this device, because the ReInit has already won the epoch.
/// `EffectiveDevices` alone decides about the committer. A leaf that this device's
/// authenticated chain never listed is still refused.
fn revoked_leaves(
    group: &MlsGroup,
    view: &RosterView,
    committer: &Member,
) -> Result<Vec<RevokedLeaf>, CoreError> {
    let mut ids = BTreeSet::new();
    let mut revoked = Vec::new();
    for member in group.members() {
        let (_, device) = identity_of(&member.credential)?;
        if !ids.insert(device) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
        if member.index == committer.index {
            continue;
        }
        match entry_for(
            &member.credential,
            &member.signature_key,
            &view.tip().roster,
        ) {
            Ok(_) => {}
            Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
                if view.was_listed(device, &member.signature_key) =>
            {
                revoked.push(RevokedLeaf {
                    device,
                    signature_key: member.signature_key,
                });
            }
            Err(error) => return Err(error),
        }
    }
    Ok(revoked)
}

/// Checks on an accepted ReInit before it is merged.
fn admit_winner(
    group: &MlsGroup,
    view: &RosterView,
    committer: &Member,
) -> Result<Vec<RevokedLeaf>, CoreError> {
    let (_, device) = identity_of(&committer.credential)?;
    // Retryable: only the local clock has to advance.
    if view.in_post_recovery_cool_off(device, &committer.signature_key) {
        return Err(CoreError::MigrationRejected);
    }
    revoked_leaves(group, view, committer)
}

#[cfg_attr(not(test), allow(dead_code, reason = "account successor adoption"))]
impl Account {
    /// Run `change` against one resolved local view. A refusal leaves the live view,
    /// its timers and the event sink untouched, like [`Account::process_with_events`].
    fn with_reinit_view<T>(
        &mut self,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
        change: impl FnOnce(&mut MlsGroup, &RosterView, &EffectiveDevices) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut buffered = crate::VecSink::default();
        let events: &mut dyn SecurityEventSink = if sink.wants_events() {
            &mut buffered
        } else {
            &mut NoopSink
        };
        let mut view = self.roster.clone();
        let devices = EffectiveDevices(view.effective_with_events(now, crypto, events).clone());
        view.check_account_reinit(self.own_device, now)?;
        let result = change(&mut self.group, &view, &devices)?;
        self.roster = view;
        for event in buffered.0 {
            sink.emit(event);
        }
        Ok(result)
    }

    pub(crate) fn stage_reinit<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        device: &Device,
        target: SpaceId,
        suite: Ciphersuite,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<u8>, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.with_reinit_view(now, p.crypto(), sink, |group, view, devices| {
            let extensions = group.extensions().clone();
            migration::stage(
                p,
                devices,
                MigrationHistory::account(),
                group,
                device,
                GroupId::from_slice(&target.0),
                suite,
                extensions,
                |old, _, _| check_members_effective(old, view),
            )
        })
    }

    /// Check again before merging: a recovery or a revocation may have arrived since
    /// staging.
    pub(crate) fn confirm_reinit<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<AccountReinit, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.with_reinit_view(now, p.crypto(), sink, |group, view, devices| {
            let mut revoked = Vec::new();
            let pending = migration::confirm(
                p,
                devices,
                MigrationHistory::account(),
                group,
                |old, committer, _| {
                    revoked = admit_winner(old, view, committer)?;
                    Ok(())
                },
            )?;
            Ok(AccountReinit::new(pending, revoked))
        })
    }

    pub(crate) fn receive_reinit<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<AccountReinit, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.with_reinit_view(now, p.crypto(), sink, |group, view, devices| {
            let mut revoked = Vec::new();
            let pending = migration::receive(
                p,
                devices,
                MigrationHistory::account(),
                group,
                bytes,
                |old, committer, _, _| {
                    revoked = admit_winner(old, view, committer)?;
                    Ok(())
                },
            )?;
            Ok(AccountReinit::new(pending, revoked))
        })
    }
}
