//! First stored, then installed (spec/02). The functions that sign a change to the person's own
//! device list change nothing on this device. The app saves the signed bytes, sends them, and
//! installs them here once the server has stored them.
use super::*;

impl Account {
    /// Whether this device holds a Stop of exactly this change. The app fetches the Stops and
    /// asks this before it sends a saved change again. A stopped change isn't sent again by
    /// itself: the server and other devices can install it once it no longer has to wait.
    pub fn was_stopped(&self, signed: &SignedRoster) -> bool {
        self.roster.pending_vetoes().any(|v| v.proposal == *signed)
    }

    /// Check a change as its installation would, without changing anything.
    pub(super) fn check_own_change(
        &self,
        signed: &SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if self.was_stopped(signed) {
            return Err(CoreError::PendingVetoed);
        }
        self.roster
            .clone()
            .apply(signed.clone(), now, crypto)
            .map(drop)
    }

    /// Install a change that this device signed, after the server has stored it. Both an answer
    /// and the change itself in the server's list count as stored. A change that has to wait
    /// starts its 72 hours on this device now.
    ///
    /// If this device holds a Stop of this change, it gives `PendingVetoed`, also when the change
    /// would no longer have to wait. Only [`Self::accept_denied_change`] installs it then.
    ///
    /// Calling it again with the same change is harmless, until the app uses a new own key. A new
    /// device is not installed here: that gives `PendingDevice`, and [`Self::approve_device`]
    /// installs it with its MLS Add. A refusal by the server alone proves nothing: keep the saved
    /// bytes until another version is in effect in the server's list, or a Stop arrives.
    pub fn install_stored(
        &mut self,
        signed: &SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RosterChange, CoreError> {
        if signed.signer_kind != SignerKind::Device || signed.signer_key != self.signer.public() {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        self.roster.effective_with_events(now, crypto, sink);
        if self.roster.history().any(|row| row == signed) {
            return Ok(RosterChange::Applied);
        }
        if self.was_stopped(signed) {
            return Err(CoreError::PendingVetoed);
        }
        let listed = &self.roster.tip().roster.devices;
        let adds = |new: &RosterEntry| listed.iter().all(|old| old.device != new.device);
        if signed.roster.devices.iter().any(adds) {
            return Err(deny(AdmissionReason::PendingDevice));
        }
        self.roster
            .apply_with_events(signed.clone(), now, crypto, sink)
    }

    /// First step of adding a device: sign the list that names it. Save the result with the
    /// offer and the sealed key package, publish it, and call [`Self::approve_device`] once the
    /// server has stored it. The new device isn't listed here yet, and the request stays
    /// available. Like every call that signs a change, it takes over a change that has finished
    /// waiting, but not if the pairing is refused.
    ///
    /// Only the locally generated offer may be used here. Never accept an offer supplied by the
    /// delivery server.
    pub fn sign_device_addition(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        let (_, next) = self.device_addition(p, offer, sealed_kp, now, now.wall_secs)?;
        let signed = next.sign(self.signer.as_ref(), SignerKind::Device)?;
        if self.roster.clone().apply(signed.clone(), now, p.crypto())? != RosterChange::Applied {
            return Err(deny(AdmissionReason::PendingDevice));
        }
        // Only now: a refused pairing changes nothing.
        self.roster.effective_with_events(now, p.crypto(), sink);
        Ok(signed)
    }

    /// Check a pairing response and build the list that adds its device.
    pub(super) fn device_addition(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        now: TimeSample,
        added_at: u64,
    ) -> Result<(KeyPackage, DeviceRoster), CoreError> {
        limits::wire(sealed_kp.len())?;
        // A commit staged earlier, such as a ReInit awaiting confirmation, is not ours to
        // replace or clear.
        if self.group.pending_commit().is_some() {
            return Err(mls(()));
        }
        if self.has_waiting_reinit(now) {
            return Err(CoreError::MigrationRejected);
        }
        let requests = self.pending_requests.get_mut().map_err(mls)?;
        if offer.account != self.roster.tip().roster.account
            || !requests.contains(&offer.request_id)
        {
            return Err(CoreError::PairingCodeMismatch);
        }
        let new_kp = offer.open_package(p, sealed_kp).map_err(|e| match e {
            CoreError::LimitExceeded { .. } => e,
            _ => CoreError::PairingCodeMismatch,
        })?;
        let mut view = self.roster.clone();
        let mut next = view.effective(now).clone();
        next.removals.clear();
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if own.signature_key().as_slice() != self.signer.public()
            || identity_of(own.credential())? != (next.account, self.own_device)
        {
            return Err(CoreError::NotInRoster);
        }
        check_members(self.group.members(), &next)?;
        let leaf = new_kp.leaf_node();
        let (account, id) = identity_of(leaf.credential())?;
        if account != next.account {
            return Err(deny(AdmissionReason::UnknownAccount));
        }
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        next.prev = view.tip().hash(p.crypto())?;
        limits::devices(next.devices.len() + 1)?;
        next.devices.push(RosterEntry {
            device: id,
            signature_key: leaf.signature_key().as_slice().to_vec(),
            added_at,
        });
        Ok((new_kp, next))
    }
}

/// Install at once, for unit tests that aren't about publishing.
#[cfg(test)]
impl Account {
    pub(crate) fn approve_at_once(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        now: TimeSample,
    ) -> Result<DeviceApproval, CoreError> {
        let signed = self.sign_device_addition(p, offer, sealed_kp, now, &mut NoopSink)?;
        self.approve_device(p, offer, sealed_kp, &signed, now)
    }

    pub(crate) fn install_at_once(
        &mut self,
        signed: SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> SignedRoster {
        self.install_stored(&signed, now, crypto, &mut NoopSink)
            .unwrap();
        signed
    }
}
