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

// The same retained-leaf rule as any other account commit: a revoked device must
// not be carried into the successor.
fn check_retained(group: &MlsGroup, view: &RosterView) -> Result<(), CoreError> {
    let mut ids = BTreeSet::new();
    for member in group.members() {
        if !ids.insert(retained_id(&member, view)?) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    Ok(())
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
                |old, _, _| check_retained(old, view),
            )
        })
    }

    /// Check again before merging: a recovery may have arrived since staging.
    pub(crate) fn confirm_reinit<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Pending, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.with_reinit_view(now, p.crypto(), sink, |group, view, devices| {
            migration::confirm(
                p,
                devices,
                MigrationHistory::account(),
                group,
                |old, _, _| check_retained(old, view),
            )
        })
    }

    pub(crate) fn receive_reinit<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Pending, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.with_reinit_view(now, p.crypto(), sink, |group, view, devices| {
            migration::receive(
                p,
                devices,
                MigrationHistory::account(),
                group,
                bytes,
                |old, _, _, _| check_retained(old, view),
            )
        })
    }
}
