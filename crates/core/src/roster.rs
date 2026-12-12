//! Signed roster chain and device-local delay state (spec 02).
use crate::{check_version, labels, AccountId, CoreError, DeviceId, PROTOCOL_VERSION};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    signatures::Signer,
    types::{HashType, SignatureScheme},
};
use std::collections::{BTreeMap, BTreeSet};
use tls_codec::{Serialize, TlsDeserialize, TlsSerialize, TlsSize};

pub const RECOVERY_DELAY_SECS: u64 = 259_200;
pub const NEW_DEVICE_COOL_OFF_SECS: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum RecoverySignerKind {
    UserRecovery = 1,
    TenantRecovery = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum SignerKind {
    Device = 1,
    Recovery = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct RecoverySigner {
    pub kind: RecoverySignerKind,
    pub signature_key: Vec<u8>,
    pub threshold: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct RosterEntry {
    pub device: DeviceId,
    pub signature_key: Vec<u8>,
    pub added_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct DeviceRoster {
    pub version_tag: u16,
    pub account: AccountId,
    pub version: u64,
    pub prev: [u8; 32],
    pub devices: Vec<RosterEntry>,
    pub recovery_signers: Vec<RecoverySigner>,
    pub recovery_seal_key: Vec<u8>,
    pub tenant_seal_key: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct SignedRoster {
    pub roster: DeviceRoster,
    pub signer_kind: SignerKind,
    pub signer_key: Vec<u8>,
    pub signature: Vec<u8>,
}

fn append(out: &mut Vec<u8>, field: &impl Serialize) -> Result<(), CoreError> {
    field.tls_serialize(out).map_err(|_| CoreError::Codec)?;
    Ok(())
}

fn domain() -> Result<Vec<u8>, CoreError> {
    let mut bytes = Vec::new();
    append(&mut bytes, &labels::ROSTER.as_bytes().to_vec())?;
    append(&mut bytes, &PROTOCOL_VERSION)?;
    Ok(bytes)
}

impl DeviceRoster {
    /// Sign the TBS and the claimed role and public key. Membership is
    /// checked against the previous version by the receiving view.
    pub fn sign(
        self,
        signer: &SignatureKeyPair,
        signer_kind: SignerKind,
    ) -> Result<SignedRoster, CoreError> {
        if signer.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        let mut signed = SignedRoster {
            roster: self,
            signer_kind,
            signer_key: signer.to_public_vec(),
            signature: Vec::new(),
        };
        signed.signature = signer
            .sign(&signed.input()?)
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(signed)
    }

    fn validate(&self) -> Result<(), CoreError> {
        check_version(self.version_tag)?;
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        if self.devices.is_empty() {
            return Err(CoreError::Codec);
        }
        for d in &self.devices {
            if d.signature_key.len() != 32
                || !ids.insert(d.device)
                || !keys.insert(&d.signature_key)
            {
                return Err(CoreError::Codec);
            }
        }
        let (mut users, mut tenants) = (0usize, 0usize);
        for r in &self.recovery_signers {
            if r.threshold != 1 || r.signature_key.len() != 32 || !keys.insert(&r.signature_key) {
                return Err(CoreError::Codec);
            }
            match r.kind {
                RecoverySignerKind::UserRecovery => users += 1,
                RecoverySignerKind::TenantRecovery => tenants += 1,
            }
        }
        // ML-KEM-768 public key plus X25519 in the pinned hybrid suite.
        const SEAL_LEN: usize = 1184 + 32;
        if users != 1
            || tenants > 1
            || self.recovery_seal_key.len() != SEAL_LEN
            || self.tenant_seal_key.as_ref().map(Vec::len) != (tenants == 1).then_some(SEAL_LEN)
        {
            return Err(CoreError::Codec);
        }
        Ok(())
    }

    fn has_key(&self, key: &[u8]) -> bool {
        self.devices.iter().any(|d| d.signature_key == key)
    }
}

impl SignedRoster {
    fn input(&self) -> Result<Vec<u8>, CoreError> {
        let mut bytes = domain()?;
        append(&mut bytes, &self.roster)?;
        append(&mut bytes, &self.signer_kind)?;
        append(&mut bytes, &self.signer_key)?;
        Ok(bytes)
    }
    /// Domain-separated hash of the entire signed encoding, including the signature.
    pub fn hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        let mut bytes = domain()?;
        append(&mut bytes, self)?;
        crypto
            .hash(HashType::Sha2_256, &bytes)
            .map_err(|_| CoreError::Mls("roster hash failed".into()))?
            .try_into()
            .map_err(|_| CoreError::Codec)
    }

    fn verify(
        &self,
        authority: &DeviceRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        self.roster.validate()?;
        let permitted = match self.signer_kind {
            SignerKind::Device => authority.has_key(&self.signer_key),
            SignerKind::Recovery => authority
                .recovery_signers
                .iter()
                .any(|r| r.signature_key == self.signer_key),
        };
        if !permitted {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        if self.signature.len() != 64 {
            return Err(CoreError::RosterBadSignature);
        }
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                &self.input()?,
                &self.signer_key,
                &self.signature,
            )
            .map_err(|_| CoreError::RosterBadSignature)
    }

    fn verify_child(&self, parent: &Self, crypto: &impl OpenMlsCrypto) -> Result<(), CoreError> {
        if self.roster.account != parent.roster.account
            || self.roster.prev != parent.hash(crypto)?
        {
            return Err(CoreError::RosterFork);
        }
        if parent.roster.version.checked_add(1) != Some(self.roster.version) {
            return Err(CoreError::RosterChainMissing);
        }
        self.verify(&parent.roster, crypto)
    }

    fn delayed(&self, old: &DeviceRoster) -> bool {
        let n = &self.roster;
        self.signer_kind == SignerKind::Recovery
            || n.recovery_signers != old.recovery_signers
            || n.recovery_seal_key != old.recovery_seal_key
            || n.tenant_seal_key != old.tenant_seal_key
            || (old.devices.len() > 1
                && !old
                    .devices
                    .iter()
                    .any(|d| d.signature_key != self.signer_key && n.has_key(&d.signature_key)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterChange {
    Applied,
    PendingRecovery { effective_at: u64 },
    RecoveryCancelled,
}

struct Accepted {
    candidate: Candidate,
    // Keyed by both identifiers so a replacement key gets a fresh cool-off.
    starts: BTreeMap<(DeviceId, Vec<u8>), u64>,
}

#[derive(Clone)]
struct Candidate {
    signed: SignedRoster,
    effective_at: u64,
    first_seen: u64,
}

impl Candidate {
    fn new(signed: SignedRoster, parent: &DeviceRoster, now: u64) -> Result<Self, CoreError> {
        let effective_at = if signed.delayed(parent) {
            now.checked_add(RECOVERY_DELAY_SECS)
                .ok_or(CoreError::Codec)?
        } else {
            now
        };
        Ok(Self {
            signed,
            effective_at,
            first_seen: now,
        })
    }
}

/// Local verification state. Times are trusted local seconds, never server timestamps.
pub struct RosterView {
    current: Accepted,
    history: Vec<Accepted>,
    pending: Option<Candidate>,
    cancelled: BTreeSet<[u8; 32]>,
    fork: Option<[Candidate; 2]>,
}

impl RosterView {
    /// The caller authenticates the genesis anchor out of band (Q2.10).
    /// With no clock argument, first observation is the first timed operation.
    pub fn genesis(first: SignedRoster, crypto: &impl OpenMlsCrypto) -> Result<Self, CoreError> {
        if first.roster.version != 0 {
            return Err(CoreError::RosterChainMissing);
        }
        if first.roster.prev != [0; 32] {
            return Err(CoreError::RosterFork);
        }
        if first.signer_kind != SignerKind::Device {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        first.verify(&first.roster, crypto)?;
        Ok(Self {
            current: Accepted {
                // Genesis receives its local timestamps on first timed use.
                candidate: Candidate {
                    signed: first,
                    first_seen: 0,
                    effective_at: 0,
                },
                starts: BTreeMap::new(),
            },
            history: Vec::new(),
            pending: None,
            cancelled: BTreeSet::new(),
            fork: None,
        })
    }
    /// Treat each supplied version as first seen locally at `now`.
    /// A server-provided chain cannot prove that a delay has already elapsed.
    pub fn from_chain(
        chain: &[SignedRoster],
        now: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let (first, rest) = chain.split_first().ok_or(CoreError::RosterChainMissing)?;
        let mut view = Self::genesis(first.clone(), crypto)?;
        view.effective(now);
        for item in rest {
            view.apply(item.clone(), now, crypto)?;
        }
        Ok(view)
    }

    fn install(&mut self, c: Candidate) {
        // Q2.14 gives recovered devices a full day after activation.
        let start_at = if c.signed.signer_kind == SignerKind::Recovery {
            c.effective_at
        } else {
            c.first_seen
        };
        let mut starts = BTreeMap::new();
        for d in &c.signed.roster.devices {
            let key = (d.device, d.signature_key.clone());
            let start = self
                .current
                .starts
                .get(&key)
                .copied()
                .unwrap_or_else(|| start_at.max(d.added_at));
            starts.insert(key, start);
        }
        let next = Accepted {
            candidate: c,
            starts,
        };
        self.history
            .push(std::mem::replace(&mut self.current, next));
    }

    pub fn effective(&mut self, now: u64) -> &DeviceRoster {
        if self.current.starts.is_empty() {
            self.current.candidate.first_seen = now;
            self.current.candidate.effective_at = now;
            for d in &self.current.candidate.signed.roster.devices {
                self.current
                    .starts
                    .insert((d.device, d.signature_key.clone()), now.max(d.added_at));
            }
        }
        if let Some(c) = self.pending.take_if(|c| now >= c.effective_at) {
            self.install(c)
        }
        &self.current.candidate.signed.roster
    }

    pub fn contains_key(&mut self, key: &[u8], now: u64) -> bool {
        self.effective(now).has_key(key)
    }

    pub fn pending(&self) -> Option<(&SignedRoster, u64)> {
        self.pending.as_ref().map(|c| (&c.signed, c.effective_at))
    }

    pub fn in_cool_off(&mut self, device: DeviceId, now: u64) -> bool {
        self.effective(now);
        self.current.starts.iter().any(|((id, _), start)| {
            *id == device && now.saturating_sub(*start) < NEW_DEVICE_COOL_OFF_SECS
        })
    }

    /// A valid competing tip freezes both branches at their common parent.
    /// On RecoveryCancelled, inspect pending() for a sensitive replacement.
    pub fn apply(
        &mut self,
        next: SignedRoster,
        now: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RosterChange, CoreError> {
        self.effective(now);
        if self.fork.is_some() {
            return self.resolve(next, now, crypto);
        }
        let tip = &self.current.candidate.signed;
        let have = tip.roster.version;
        let got = next.roster.version;
        if got < have
            || next == *tip
            || (!self.cancelled.is_empty() && self.cancelled.contains(&next.hash(crypto)?))
        {
            return Err(CoreError::RosterRollback { have, got });
        }
        if got == have {
            // Authenticate a competing tip against the common parent before freezing.
            let parent = self.history.last().ok_or(CoreError::RosterFork)?;
            next.verify_child(&parent.candidate.signed, crypto)?;
            let other = Candidate::new(next, &parent.candidate.signed.roster, now)?;
            let previous = self.history.pop().ok_or(CoreError::RosterFork)?;
            let disputed = std::mem::replace(&mut self.current, previous);
            self.pending = None;
            self.fork = Some([disputed.candidate, other]);
            return Err(CoreError::RosterFork);
        }
        next.verify_child(tip, crypto)?;
        let c = Candidate::new(next, &tip.roster, now)?;
        let veto = self.pending.is_some();
        if let Some(pending) = &self.pending {
            if pending.signed == c.signed {
                return Err(CoreError::RosterRollback { have: got, got });
            }
            if c.signed.signer_kind != SignerKind::Device
                || c.signed.signer_key == pending.signed.signer_key
            {
                let disputed = self.pending.take().ok_or(CoreError::RosterFork)?;
                self.fork = Some([disputed, c]);
                return Err(CoreError::RosterFork);
            }
            // Remember the exact cancelled signature across subsequent vetoes.
            self.cancelled.insert(pending.signed.hash(crypto)?);
            self.pending = None;
        }
        let change = self.stage(c, now);
        Ok(if veto {
            RosterChange::RecoveryCancelled
        } else {
            change
        })
    }

    // A veto can itself be sensitive. It has its own first-seen time.
    fn stage(&mut self, c: Candidate, now: u64) -> RosterChange {
        let effective_at = c.effective_at;
        if effective_at > now {
            self.pending = Some(c);
            RosterChange::PendingRecovery { effective_at }
        } else {
            self.install(c);
            RosterChange::Applied
        }
    }

    // Q2.5: keep neither branch effective until a signed successor names one.
    fn resolve(
        &mut self,
        next: SignedRoster,
        now: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RosterChange, CoreError> {
        let branches = self.fork.as_ref().ok_or(CoreError::RosterFork)?;
        if next.signer_kind != SignerKind::Device {
            return Err(CoreError::RosterFork);
        }
        for branch in branches {
            if branch.signed.hash(crypto)? != next.roster.prev {
                continue;
            }
            next.verify_child(&branch.signed, crypto)?;
            if branch.effective_at > now {
                return Err(CoreError::RecoveryNotYetEffective {
                    at: branch.effective_at,
                });
            }
            let child = Candidate::new(next, &branch.signed.roster, now)?;
            let chosen = branch.clone();
            self.fork = None;
            self.install(chosen);
            return Ok(self.stage(child, now));
        }
        Err(CoreError::RosterFork)
    }
}
