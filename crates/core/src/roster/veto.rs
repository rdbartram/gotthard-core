//! Delayed-change cancellation is separate from the signed roster chain (spec/02).
use super::*;
use crate::device::Device;

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct PendingVeto {
    pub proposal_hash: [u8; 32],
    pub signer_device: DeviceId,
    pub sig: [u8; 64],
}

/// Broadcast both authenticated objects so a veto can arrive before the proposal
/// and a late veto can be checked against the exact historical parent.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct PendingVetoMessage {
    pub proposal: SignedRoster,
    pub veto: PendingVeto,
}

impl PendingVeto {
    fn input(hash: &[u8; 32], device: DeviceId) -> Result<Vec<u8>, CoreError> {
        let mut bytes = domain(labels::PENDING_VETO)?;
        append(&mut bytes, hash)?;
        append(&mut bytes, &device)?;
        Ok(bytes)
    }

    /// The signature fits `key`. It says nothing about the proposal yet.
    pub(super) fn signed_by(
        &self,
        key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        let input = Self::input(&self.proposal_hash, self.signer_device)?;
        let sig = crypto.verify_signature(SignatureScheme::ED25519, &input, key, &self.sig);
        Ok(sig.is_ok())
    }

    pub fn sign(proposal_hash: [u8; 32], device: &Device) -> Result<Self, CoreError> {
        Self::with_key(proposal_hash, device.id, device.signer())
    }

    pub(super) fn with_key(
        proposal_hash: [u8; 32],
        signer_device: DeviceId,
        key: &SignatureKeyPair,
    ) -> Result<Self, CoreError> {
        if key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        let sig = key
            .sign(&Self::input(&proposal_hash, signer_device)?)
            .map_err(|_| CoreError::RosterBadSignature)?
            .try_into()
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(Self {
            proposal_hash,
            signer_device,
            sig,
        })
    }
}

impl PendingVetoMessage {
    /// Verify the proposal against `parent`, confirm it is a delayed proposal kind,
    /// and verify the veto signature against the signer's key in `parent`.
    /// Returns `Some(target)` when `proposal` is an expiry, or `None` for recovery
    /// and sensitive device-change proposals.
    pub(crate) fn verify<'a>(
        &self,
        parent: &'a SignedRoster,
        ancestors: impl DoubleEndedIterator<Item = &'a SignedRoster> + Clone,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<DeviceId>, CoreError> {
        if parent.roster.version.checked_add(1) != Some(self.proposal.roster.version) {
            return Err(CoreError::RosterChainMissing);
        }
        if self.proposal.roster.account != parent.roster.account
            || self.proposal.roster.prev != parent.hash(crypto)?
        {
            return Err(CoreError::PendingVetoInvalid);
        }
        self.proposal.verify_child(parent, ancestors, crypto)?;
        if !self.proposal.is_potentially_delayed(&parent.roster) {
            return Err(CoreError::PendingVetoInvalid);
        }
        let expiry_target = (self.proposal.reason == ChangeReason::Expiry)
            .then(|| self.proposal.expiry_target(&parent.roster))
            .transpose()?;
        let veto = &self.veto;
        if self.proposal.hash(crypto)? != veto.proposal_hash {
            return Err(CoreError::RosterBadSignature);
        }
        let signer = parent
            .roster
            .devices
            .iter()
            .find(|d| d.device == veto.signer_device)
            .ok_or(CoreError::RosterUnauthorisedSigner)?;
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                &PendingVeto::input(&veto.proposal_hash, veto.signer_device)?,
                &signer.signature_key,
                &veto.sig,
            )
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(expiry_target)
    }
}

fn emit_cancellation(
    account: AccountId,
    proposal: &SignedRoster,
    expiry_target: Option<DeviceId>,
    sink: &mut dyn SecurityEventSink,
) {
    if let Some(device) = expiry_target {
        sink.emit(SecurityEvent::ExpiryCancelled { account, device });
    } else if proposal.signer_kind == SignerKind::Recovery {
        sink.emit(SecurityEvent::RecoveryCancelled { account });
    } else {
        sink.emit(SecurityEvent::DeviceChangeCancelled { account });
    }
}

impl RosterView {
    /// The caller MUST publish each returned broadcast veto immediately and
    /// retry it from this set until delivered. A peer that misses the veto can
    /// install the delayed proposal and fork the roster.
    pub fn pending_vetoes(&self) -> impl Iterator<Item = &PendingVetoMessage> {
        self.vetoes.denied.values()
    }

    pub(super) fn check_veto_capacity(&self, reserve_pending: bool) -> Result<(), CoreError> {
        limits::check(
            self.vetoes.denied.len() + 1 + usize::from(reserve_pending),
            limits::MAX_PENDING_VETOES,
            "pending vetoes",
        )
    }

    pub(super) fn has_recovery_veto(&self) -> bool {
        self.vetoes
            .denied
            .values()
            .any(|v| v.proposal.signer_kind == SignerKind::Recovery)
    }

    /// True if a Stop of `proposal` stops every recovery under its parent. A tenant roster that
    /// the parent's policy applies at once never waits, so a veto that names it can only be the
    /// "no" to the release of old messages: it stops no recovery, in either order.
    fn stops_recoveries(&self, proposal: &SignedRoster) -> bool {
        proposal.signer_kind == SignerKind::Recovery
            && !proposal.is_tenant_immediate(&self.current.roster)
    }

    pub(super) fn recovery_stopped(&self) -> bool {
        self.vetoes
            .denied
            .values()
            .any(|v| self.stops_recoveries(&v.proposal))
    }

    /// Check whether this device may stage an account-group ReInit (spec/02).
    /// A pending user or tenant recovery, a recovery veto retained under the effective
    /// parent, or the local device's new-device cool-off blocks staging.
    ///
    /// Confirmation and receipt still check for pending recoveries and vetoes, but
    /// only post-recovery cool-off applies. An ordinarily paired device can accept
    /// another device's winning ReInit during its first 24 hours.
    /// A refusal is retryable. Only the local clock advances here.
    pub fn check_account_reinit(
        &mut self,
        local_device: DeviceId,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        // Advance first: a proposal that has matured is the effective parent, not pending.
        let cooling = self.in_cool_off(local_device, now);
        if cooling {
            return Err(CoreError::MigrationRejected);
        }
        self.check_account_reinit_unsettled()
    }

    /// Refuses a pending user or tenant recovery or a retained recovery veto on a view
    /// already advanced to the current time. Shared by staging, confirmation and receipt.
    pub(crate) fn check_account_reinit_unsettled(&self) -> Result<(), CoreError> {
        let recovering = self
            .pending
            .as_ref()
            .is_some_and(|p| p.signed.signer_kind == SignerKind::Recovery);
        if recovering || self.has_recovery_veto() {
            return Err(CoreError::MigrationRejected);
        }
        Ok(())
    }

    /// True while a device that became effective through a recovery, user or tenant, is
    /// still in its cool-off in this view (spec/02, Account-group migration). An ordinarily
    /// paired device gives false: only its own client enforces that cool-off, because
    /// receivers' clocks differ. Call on a view already advanced to the current time.
    ///
    /// A view rebuilt from a settled chain restarts every cool-off, so it can answer true
    /// for an old recovery for up to 24 hours.
    pub(crate) fn in_post_recovery_cool_off(&self, device: DeviceId, key: &[u8]) -> bool {
        // The roster that introduced the device's current, uninterrupted listing.
        let mut introduced_by = None;
        let mut listed = false;
        for signed in self.history() {
            let now_listed = crate::policy::listed(&signed.roster, device, key);
            if now_listed && !listed {
                introduced_by = Some(signed.signer_kind);
            }
            listed = now_listed;
        }
        let cooling = || {
            let start = self.starts.get(&device).filter(|(k, _)| k == key);
            match (&self.clock, start) {
                (Some(clock), Some((_, start))) => {
                    !clock.current().matured(*start, NEW_DEVICE_COOL_OFF_SECS)
                }
                // Never observed: no time has provably passed.
                _ => true,
            }
        };
        listed && introduced_by == Some(SignerKind::Recovery) && cooling()
    }

    /// True iff any roster in the authenticated chain, past or current, lists this pair.
    pub(crate) fn was_listed(&self, device: DeviceId, key: &[u8]) -> bool {
        self.history()
            .any(|signed| crate::policy::listed(&signed.roster, device, key))
    }

    fn record_veto(&mut self, message: &PendingVetoMessage) -> Result<bool, CoreError> {
        let cancels_pending = self.pending.as_ref().is_some_and(|p| {
            p.signed == message.proposal
                || (p.signed.signer_kind == SignerKind::Recovery
                    && self.stops_recoveries(&message.proposal))
        });
        self.check_veto_capacity(!cancels_pending && self.pending.is_some())?;
        self.vetoes
            .denied
            .insert(message.veto.proposal_hash, message.clone());
        let uptime = self.clock.as_ref().map(ElapsedClock::uptime);
        self.vetoes
            .stopped_at
            .insert(message.veto.proposal_hash, uptime);
        if cancels_pending {
            self.pending = None;
        }
        Ok(cancels_pending)
    }

    /// True if a key log check at `check` is newer than the Stop of `proposal_hash`. The same
    /// second doesn't count, because the order isn't known.
    pub(crate) fn checked_after_stop(&self, proposal_hash: &[u8; 32], check: TimeSample) -> bool {
        self.vetoes.stopped_at.get(proposal_hash).is_none_or(|at| {
            at.is_some_and(|(boot, uptime)| check.boot_id == boot && check.mono_secs > uptime)
        })
    }

    pub(super) fn sign_veto(
        &mut self,
        proposal: SignedRoster,
        signer: &SignatureKeyPair,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<PendingVetoMessage, CoreError> {
        let device = self
            .current
            .roster
            .devices
            .iter()
            .find(|d| d.signature_key == signer.public())
            .ok_or(CoreError::RosterUnauthorisedSigner)?
            .device;
        let veto = PendingVeto::with_key(proposal.hash(crypto)?, device, signer)?;
        let message = PendingVetoMessage { proposal, veto };
        // Apply the same authorization and signature checks before any local cancellation.
        message.verify(&self.current, self.history.iter(), crypto)?;
        self.record_veto(&message)?;
        Ok(message)
    }

    /// Sign a veto for the pending delayed proposal matching `proposal_hash`, retain it
    /// for replay protection without advancing the roster tip, and return the message for
    /// immediate broadcast to the account's devices.
    pub fn deny_pending(
        &mut self,
        proposal_hash: [u8; 32],
        signer: &SignatureKeyPair,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<PendingVetoMessage, CoreError> {
        self.advance_with_events(now, crypto, sink);
        let proposal = self
            .pending
            .as_ref()
            .ok_or(CoreError::NoPendingProposal)?
            .signed
            .clone();
        if proposal.hash(crypto)? != proposal_hash {
            return Err(CoreError::NoPendingProposal);
        }
        let expiry_target = (proposal.reason == ChangeReason::Expiry)
            .then(|| proposal.expiry_target(&self.current.roster))
            .transpose()?;
        let message = self.sign_veto(proposal, signer, crypto)?;
        emit_cancellation(
            self.current.roster.account,
            &message.proposal,
            expiry_target,
            sink,
        );
        Ok(message)
    }

    /// Sign a veto for `rival`, a validly signed change under the same parent as a version that
    /// this view has installed. Call it only after the person has said that the rival is wrong.
    ///
    /// After [`Self::accept_denied_change`], the server still counts the accepted change as
    /// stopped, so another change that waits would win there. The signer must have been listed
    /// in the parent. A rival that never waits gives [`CoreError::PendingVetoInvalid`].
    ///
    /// Anything that is no rival gives [`CoreError::NoPendingProposal`]. So does a recovery if
    /// the installed version is one too, because a veto of one recovery stops them all. This
    /// changes nothing in the view, and signing again gives the same message.
    ///
    /// A stolen device can use this against the person's change too. That is no new power: any
    /// device listed in the parent could always sign such a veto. So show the resulting
    /// [`SecurityEvent::ForkDetected`] as "investigate", not as "compromised".
    pub fn deny_rival(
        &self,
        rival: &SignedRoster,
        signer: &SignatureKeyPair,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<PendingVetoMessage, CoreError> {
        rival.check_sizes()?;
        let version = rival.roster.version;
        let parent_version = version.checked_sub(1).ok_or(CoreError::NoPendingProposal)?;
        let both_recoveries = |installed: &SignedRoster| {
            installed.signer_kind == SignerKind::Recovery
                && rival.signer_kind == SignerKind::Recovery
        };
        let parent = self
            .effective_version(version)
            .filter(|installed| *installed != rival && !both_recoveries(installed))
            .and_then(|_| self.effective_version(parent_version))
            .ok_or(CoreError::NoPendingProposal)?;
        let device = parent
            .roster
            .devices
            .iter()
            .find(|d| d.signature_key == signer.public())
            .ok_or(CoreError::RosterUnauthorisedSigner)?
            .device;
        let message = PendingVetoMessage {
            veto: PendingVeto::with_key(rival.hash(crypto)?, device, signer)?,
            proposal: rival.clone(),
        };
        let ancestors = usize::try_from(parent_version).map_err(|_| CoreError::Codec)?;
        message.verify(parent, self.history.iter().take(ancestors), crypto)?;
        Ok(message)
    }

    /// Authenticate even duplicates. A veto from a device removed by a matured
    /// proposal is still verifiable under the parent that authorized that proposal.
    pub fn apply_pending_veto(
        &mut self,
        message: &PendingVetoMessage,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(), CoreError> {
        message.proposal.check_sizes()?;
        self.advance_with_events(now, crypto, sink);
        let version = message.proposal.roster.version;
        let parent_version = version
            .checked_sub(1)
            .ok_or(CoreError::RosterChainMissing)?;
        let parent = self
            .effective_version(parent_version)
            .ok_or(CoreError::RosterChainMissing)?;
        let expiry_target = message.verify(
            parent,
            self.history
                .iter()
                .take(usize::try_from(parent_version).map_err(|_| CoreError::Codec)?),
            crypto,
        )?;
        let account = parent.roster.account;
        if let Some(installed) = self.effective_version(version) {
            if installed == &message.proposal {
                if installed.is_tenant_immediate(&parent.roster) {
                    // It never waited, so this is not a Stop that came too late, but the "no"
                    // to the release of old messages.
                    if let Some(install) = &mut self.tenant_install {
                        install.denied |= install.version == version;
                    }
                    return Ok(());
                }
                if sink.wants_events() && self.remember_fork(message.veto.proposal_hash) {
                    sink.emit(SecurityEvent::ForkDetected { account, version });
                }
                return Err(CoreError::RosterFork);
            }
            // A different signed successor superseded this proposal.
            return Ok(());
        }
        if !self.vetoes.denied.contains_key(&message.veto.proposal_hash) {
            let dropped_pending = self.record_veto(message)?;
            if dropped_pending {
                emit_cancellation(account, &message.proposal, expiry_target, sink);
            }
        }
        Ok(())
    }

    /// Install a change that this device refuses because of a veto, if it only removes devices.
    /// Call it only after the person has said that the change is right.
    ///
    /// A bare list can't ask the key log and doesn't know whose it is. Any other change gives
    /// [`CoreError::AcceptThroughAccount`] and changes nothing: call
    /// [`crate::account::Account::accept_denied_change`] for the person's own account, or
    /// [`crate::account::Account::accept_denied_contact_change`] for a contact.
    ///
    /// The server's "already took effect" is never enough, because a dishonest server could
    /// otherwise cancel a Stop. This is local: nothing is signed or sent.
    ///
    /// It takes only a proposal whose veto this view holds under its current version. Anything
    /// else gives [`CoreError::NoPendingProposal`] and changes nothing, so it never replaces an
    /// installed version. The change counts as one whose wait has ended: the MLS Remove may
    /// arrive later, and new devices start their cool-off now. Another waiting proposal is
    /// dropped and reported as cancelled.
    pub fn accept_denied_change(
        &mut self,
        proposal_hash: [u8; 32],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RosterChange, CoreError> {
        let widening = Err(CoreError::AcceptThroughAccount);
        self.accept_denied(proposal_hash, now, widening, crypto, sink)
    }

    /// Whether this list belongs to an [`crate::account::Account`].
    pub(crate) fn has_group(&self) -> bool {
        self.vetoes.group.is_some()
    }

    /// `widening` is the answer for a change that does more than remove devices.
    pub(crate) fn accept_denied(
        &mut self,
        proposal_hash: [u8; 32],
        now: TimeSample,
        widening: Result<(), CoreError>,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RosterChange, CoreError> {
        // A wait that has ended comes first, so the person can't undo what it installed.
        let observed = self.advance_with_events(now, crypto, sink);
        let message = self
            .vetoes
            .denied
            .get(&proposal_hash)
            .ok_or(CoreError::NoPendingProposal)?;
        message.verify(&self.current, self.history.iter(), crypto)?;
        if message.proposal.roster.widens(&self.current.roster) {
            widening?;
        }
        let proposal = message.proposal.clone();

        let account = self.current.roster.account;
        let before = self.snapshot(crypto);
        let expiry_target = self.pending_expiry();
        if let Some(dropped) = self.pending.take() {
            if let Some((hash, ..)) = before.pending {
                self.remember_fork(hash);
            }
            emit_cancellation(account, &dropped.signed, expiry_target, sink);
        }
        if proposal.signer_kind == SignerKind::Recovery {
            sink.emit(SecurityEvent::RecoveryCompleted { account });
        }
        // The person has settled this conflict, so the same veto again raises no new alarm.
        self.remember_fork(proposal_hash);
        self.matured_versions.insert(proposal.roster.version);
        self.install(proposal, observed, false);
        self.emit_transitions(&before, crypto, sink);
        Ok(RosterChange::Applied)
    }

    pub(super) fn effective_version(&self, version: u64) -> Option<&SignedRoster> {
        if version == self.current.roster.version {
            Some(&self.current)
        } else {
            self.history.get(usize::try_from(version).ok()?)
        }
    }
}
