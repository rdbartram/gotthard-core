//! Admission for native ReInit of the account group (spec/02, Account-group migration).
//! Successor adoption and the fresh recovery seals are a separate step.
use super::*;
use crate::migration::{self, check_unreserved, MigrateAuthority, MigrationHistory, Pending};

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

/// An authenticated ReInit commit for the current epoch that was refused solely because of
/// post-recovery cool-off (including a view rebuilt from settled history). While it waits,
/// ordinary commits at this epoch are refused so the device cannot advance and strand itself.
pub(super) struct WaitingReinit {
    pub(super) epoch: u64,
    pub(super) authenticator: Vec<u8>,
    pub(super) committer_device: DeviceId,
    pub(super) committer_key: Vec<u8>,
}

/// Checks on an accepted ReInit before it is merged. Both the local device and the
/// committer are checked only for post-recovery cool-off; ordinary new-device cool-off is
/// enforced at staging.
fn admit_winner(
    group: &MlsGroup,
    view: &RosterView,
    own_device: DeviceId,
    own_key: &[u8],
    committer: &Member,
    waiting: Option<&mut Option<WaitingReinit>>,
) -> Result<Vec<RevokedLeaf>, CoreError> {
    let (_, committer_device) = identity_of(&committer.credential)?;
    let revoked = revoked_leaves(group, view, committer)?;
    // Retryable: only the local clock has to advance.
    if view.in_post_recovery_cool_off(own_device, own_key)
        || view.in_post_recovery_cool_off(committer_device, &committer.signature_key)
    {
        if let Some(slot) = waiting {
            *slot = Some(WaitingReinit {
                epoch: group.epoch().as_u64(),
                authenticator: group.epoch_authenticator().as_slice().to_vec(),
                committer_device,
                committer_key: committer.signature_key.clone(),
            });
        }
        return Err(CoreError::MigrationRejected);
    }
    Ok(revoked)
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
        precheck: impl FnOnce(&mut RosterView) -> Result<(), CoreError>,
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
        precheck(&mut view)?;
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
        let own_device = self.own_device;
        let table = self.lineage.clone();
        self.with_reinit_view(
            now,
            p.crypto(),
            sink,
            |view| view.check_account_reinit(own_device, now),
            |group, view, devices| {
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
                    |old, _, proposal| {
                        check_unreserved(&table, proposal)?;
                        check_members_effective(old, view)
                    },
                )
            },
        )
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
        let own_device = self.own_device;
        let own_key = self.signer.to_public_vec();
        let table = self.lineage.clone();
        let result = self.with_reinit_view(
            now,
            p.crypto(),
            sink,
            |view| view.check_account_reinit_unsettled(),
            |group, view, devices| {
                let mut revoked = Vec::new();
                let pending = migration::confirm(
                    p,
                    devices,
                    MigrationHistory::account(),
                    group,
                    |old, committer, proposal| {
                        check_unreserved(&table, proposal)?;
                        revoked = admit_winner(old, view, own_device, &own_key, committer, None)?;
                        Ok(())
                    },
                )?;
                Ok(AccountReinit::new(pending, revoked))
            },
        )?;
        self.waiting_reinit = None;
        Ok(result)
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
        let own_device = self.own_device;
        let own_key = self.signer.to_public_vec();
        let table = self.lineage.clone();
        let mut deferred = None;
        let result = self.with_reinit_view(
            now,
            p.crypto(),
            sink,
            |view| view.check_account_reinit_unsettled(),
            |group, view, devices| {
                let mut revoked = Vec::new();
                let pending = migration::receive(
                    p,
                    devices,
                    MigrationHistory::account(),
                    group,
                    bytes,
                    |old, committer, proposal, _| {
                        check_unreserved(&table, proposal)?;
                        revoked = admit_winner(
                            old,
                            view,
                            own_device,
                            &own_key,
                            committer,
                            Some(&mut deferred),
                        )?;
                        Ok(())
                    },
                )?;
                Ok(AccountReinit::new(pending, revoked))
            },
        );
        match result {
            Ok(reinit) => {
                self.waiting_reinit = None;
                Ok(reinit)
            }
            Err(err) => {
                if let Some(waiting) = deferred {
                    self.waiting_reinit = Some(waiting);
                }
                Err(err)
            }
        }
    }
}
