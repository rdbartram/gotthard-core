//! Expiry cancellation is separate from the signed roster chain (spec/02).
use super::*;
use crate::device::Device;

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ExpiryVeto {
    pub proposal_hash: [u8; 32],
    pub signer_device: DeviceId,
    pub sig: [u8; 64],
}

/// Broadcast both authenticated objects so a veto can arrive before the proposal
/// and a late veto can be checked against the exact historical parent.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ExpiryVetoMessage {
    pub proposal: SignedRoster,
    pub veto: ExpiryVeto,
}

impl ExpiryVeto {
    fn input(hash: &[u8; 32], device: DeviceId) -> Result<Vec<u8>, CoreError> {
        let mut bytes = domain(labels::EXPIRY_VETO)?;
        append(&mut bytes, hash)?;
        append(&mut bytes, &device)?;
        Ok(bytes)
    }

    pub fn sign(proposal_hash: [u8; 32], device: &Device) -> Result<Self, CoreError> {
        Self::with_key(proposal_hash, device.id, device.signer())
    }

    fn with_key(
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

impl ExpiryVetoMessage {
    pub(super) fn verify(
        &self,
        parent: &SignedRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<DeviceId, CoreError> {
        if self.proposal.reason != ChangeReason::Expiry {
            return Err(CoreError::ExpiryVetoInvalid);
        }
        self.proposal.verify_child(parent, crypto)?;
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
                &ExpiryVeto::input(&veto.proposal_hash, veto.signer_device)?,
                &signer.signature_key,
                &veto.sig,
            )
            .map_err(|_| CoreError::RosterBadSignature)?;
        self.proposal.expiry_target(&parent.roster)
    }
}

impl RosterView {
    /// The caller MUST publish each returned broadcast veto immediately and
    /// retry it from this set until delivered. A peer that misses the veto can
    /// install the expiry and fork the roster.
    pub fn expiry_vetoes(&self) -> impl Iterator<Item = &ExpiryVetoMessage> {
        self.expiry.denied.values()
    }

    pub(super) fn check_veto_capacity(&self, reserve_pending: bool) -> Result<(), CoreError> {
        limits::check(
            self.expiry.denied.len() + 1 + usize::from(reserve_pending),
            limits::MAX_EXPIRY_VETOES,
            "expiry vetoes",
        )
    }

    fn record_veto(&mut self, message: &ExpiryVetoMessage) -> Result<(), CoreError> {
        let matches = self
            .pending
            .as_ref()
            .is_some_and(|p| p.signed == message.proposal);
        self.check_veto_capacity(!matches && self.pending_expiry().is_some())?;
        self.expiry
            .denied
            .insert(message.veto.proposal_hash, message.clone());
        if matches {
            self.pending = None;
        }
        Ok(())
    }

    pub(super) fn sign_veto(
        &mut self,
        proposal: SignedRoster,
        signer: &SignatureKeyPair,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<ExpiryVetoMessage, CoreError> {
        let device = self
            .current
            .roster
            .devices
            .iter()
            .find(|d| d.signature_key == signer.public())
            .ok_or(CoreError::RosterUnauthorisedSigner)?
            .device;
        let veto = ExpiryVeto::with_key(proposal.hash(crypto)?, device, signer)?;
        let message = ExpiryVetoMessage { proposal, veto };
        // Apply the same authorization and signature checks before any local cancellation.
        message.verify(&self.current, crypto)?;
        self.record_veto(&message)?;
        Ok(message)
    }

    /// Sign the pending expiry's veto, retain it for replay protection, and
    /// return the message for immediate broadcast to the account's devices.
    pub fn deny_expiry(
        &mut self,
        signer: &SignatureKeyPair,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<ExpiryVetoMessage, CoreError> {
        self.advance(now);
        let device = self.pending_expiry().ok_or(CoreError::NoPendingExpiry)?;
        let proposal = self
            .pending
            .as_ref()
            .ok_or(CoreError::NoPendingExpiry)?
            .signed
            .clone();
        let message = self.sign_veto(proposal, signer, crypto)?;
        sink.emit(SecurityEvent::ExpiryCancelled {
            account: self.current.roster.account,
            device,
        });
        Ok(message)
    }

    /// Authenticate even duplicates. A veto from a device removed by the matured
    /// expiry is still verifiable under the parent that authorized that expiry.
    pub fn apply_expiry_veto(
        &mut self,
        message: &ExpiryVetoMessage,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(), CoreError> {
        if message.proposal.reason != ChangeReason::Expiry {
            return Err(CoreError::ExpiryVetoInvalid);
        }
        message.proposal.check_sizes()?;
        self.advance(now);
        let version = message.proposal.roster.version;
        let parent_version = version
            .checked_sub(1)
            .ok_or(CoreError::RosterChainMissing)?;
        let parent = self
            .effective_version(parent_version)
            .ok_or(CoreError::RosterChainMissing)?;
        let device = message.verify(parent, crypto)?;
        let account = parent.roster.account;
        if let Some(installed) = self.effective_version(version) {
            if installed == &message.proposal {
                if sink.wants_events() && self.remember_fork(message.veto.proposal_hash) {
                    sink.emit(SecurityEvent::ForkDetected { account, version });
                }
                return Err(CoreError::RosterFork);
            }
            // A different signed successor superseded this proposal.
            return Ok(());
        }
        if !self.expiry.denied.contains_key(&message.veto.proposal_hash) {
            self.record_veto(message)?;
            sink.emit(SecurityEvent::ExpiryCancelled { account, device });
        }
        Ok(())
    }

    fn effective_version(&self, version: u64) -> Option<&SignedRoster> {
        if version == self.current.roster.version {
            Some(&self.current)
        } else {
            self.history.get(usize::try_from(version).ok()?)
        }
    }
}
