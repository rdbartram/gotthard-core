//! Sign a change to the own device list and install it straight away, as if the server had
//! already stored it. For tests that aren't about publishing. A real app publishes in between
//! (spec/02, "First stored, then installed").
use gotthard_core::{
    account::{Account, DeviceApproval, PairingOffer, RecoveryManifests, ReleasedIndex},
    frontier::RemovalManifest,
    history::ArchiveEntry,
    roster::{SignedRoster, SignedTenantAdminSet, SignedTenantPolicy, TenantEnrolmentAnchor},
    CoreError, DeviceId, SecurityEventSink, TimeSample, VecSink,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};

type Sink<'a> = &'a mut dyn SecurityEventSink;

#[allow(clippy::too_many_arguments)]
pub trait AtOnce {
    fn approve_at_once(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        now: TimeSample,
    ) -> Result<DeviceApproval, CoreError>;
    fn revoke_at_once(
        &mut self,
        target: DeviceId,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<(SignedRoster, RemovalManifest), CoreError>;
    fn rotate_key_at_once(
        &mut self,
        replacement_key: &[u8],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<(SignedRoster, RemovalManifest), CoreError>;
    fn expire_at_once(
        &mut self,
        p: &impl OpenMlsProvider,
        device: DeviceId,
        now: TimeSample,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError>;
    fn enrol_at_once(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError>;
    fn update_tenant_policy_at_once(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError>;
    fn release_removals_at_once<E: std::borrow::Borrow<ArchiveEntry>>(
        &mut self,
        released: &ReleasedIndex,
        entries: impl IntoIterator<Item = E>,
        required: &[(DeviceId, [u8; 32])],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<RecoveryManifests, CoreError>;
}

impl AtOnce for Account {
    fn approve_at_once(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        now: TimeSample,
    ) -> Result<DeviceApproval, CoreError> {
        let signed =
            self.sign_device_addition(p, offer, sealed_kp, now, &mut VecSink::default())?;
        self.approve_device(p, offer, sealed_kp, &signed, now)
    }

    fn revoke_at_once(
        &mut self,
        target: DeviceId,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<(SignedRoster, RemovalManifest), CoreError> {
        let signed = self.propose_revoke(target, now, crypto, sink)?;
        self.install_stored(&signed.0, now, crypto, sink)?;
        Ok(signed)
    }

    fn rotate_key_at_once(
        &mut self,
        replacement_key: &[u8],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<(SignedRoster, RemovalManifest), CoreError> {
        let signed = self.propose_key_rotation(replacement_key, now, crypto, sink)?;
        self.install_stored(&signed.0, now, crypto, sink)?;
        Ok(signed)
    }

    fn expire_at_once(
        &mut self,
        p: &impl OpenMlsProvider,
        device: DeviceId,
        now: TimeSample,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError> {
        let signed = self.propose_expiry(p, device, now, sink)?;
        self.install_stored(&signed, now, p.crypto(), sink)?;
        Ok(signed)
    }

    fn enrol_at_once(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError> {
        let signed = self.enrol_tenant(anchor, policy, set, now, crypto, sink)?;
        self.install_stored(&signed, now, crypto, sink)?;
        Ok(signed)
    }

    fn update_tenant_policy_at_once(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<SignedRoster, CoreError> {
        let signed = self.propose_tenant_policy_update(anchor, policy, set, now, crypto, sink)?;
        self.install_stored(&signed, now, crypto, sink)?;
        Ok(signed)
    }

    fn release_removals_at_once<E: std::borrow::Borrow<ArchiveEntry>>(
        &mut self,
        released: &ReleasedIndex,
        entries: impl IntoIterator<Item = E>,
        required: &[(DeviceId, [u8; 32])],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: Sink,
    ) -> Result<RecoveryManifests, CoreError> {
        let update =
            self.propose_released_removals(released, entries, required, now, crypto, sink)?;
        self.install_stored(&update.roster, now, crypto, sink)?;
        Ok(update)
    }
}
