//! Signed roster chain and device-local delay state (spec 02).
mod admin;
mod decode;
mod escrow;
mod logged;
mod state;
mod tenant_directory;
pub use state::HistoricalAuthorKey;
mod veto;
use crate::clock::{ElapsedClock, Observation};
pub use crate::clock::{TimeSample, REBOOT_CREDIT_CAP_SECS};
use crate::device::SignatureKeyPair;
use crate::events::{NoopSink, SecurityEvent, SecurityEventSink, VecSink};
use crate::limits;
use crate::{check_version, labels, AccountId, CoreError, DeviceId, PROTOCOL_VERSION};
pub use admin::{
    AdminApproval, AdminApprovalTbs, EscrowApprovals, SignedTenantAdminSet, TenantAdmin,
    TenantAdminSet, ADMIN_SET_TAG, MAX_TENANT_ADMINS,
};
pub use escrow::{
    escrow_release_allowed, tenant_escrow_release_allowed, ReleaseDecision, ServerTime,
};
use openmls_traits::{
    crypto::OpenMlsCrypto,
    signatures::Signer,
    types::{HashType, SignatureScheme},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub use tenant_directory::{SignedTenantPolicy, TenantEnrolmentAnchor};
use tls_codec::{Serialize, TlsDeserialize, TlsSerialize, TlsSize};
pub use veto::{PendingVeto, PendingVetoMessage};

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

/// Whether a tenant-signed roster applies at once (GOT-42 G4, spec/02 "Tenant-signed rosters").
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum TenantAccountAccess {
    Immediate = 1,
    Delayed = 2,
}

/// How the server releases the tenant history share (GOT-42 G4; the release rule is T11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum TenantHistoryRelease {
    AfterDelay = 1,
    TwoAdminsImmediate = 2,
}

/// The tenant's recovery policy, copied into the `tenant_recovery` signer entry at enrolment.
/// Changing it is a sensitive device change (Q2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct TenantRecoveryPolicy {
    pub account_access: TenantAccountAccess,
    pub history: TenantHistoryRelease,
    /// The tenant admin set this person's devices accept (T11b r1, I1): its version and the
    /// SHA-256 of its signed input. Only a device-signed (sensitive) roster change moves it, so
    /// a holder of the tenant key alone cannot add an admin. Version 0 with a zero hash: none.
    pub admin_set_version: u64,
    pub admin_set_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct RecoverySigner {
    pub kind: RecoverySignerKind,
    pub signature_key: Vec<u8>,
    pub threshold: u8,
    /// Present iff `kind` is `TenantRecovery` (version 2 only).
    pub tenant_policy: Option<TenantRecoveryPolicy>,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct RosterEntry {
    pub device: DeviceId,
    pub signature_key: Vec<u8>,
    pub added_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct RemovalSeal {
    pub device: DeviceId,
    pub signature_key: Vec<u8>,
    pub authored_root: Option<[u8; 32]>,
    pub authored_count: u64,
}

impl RemovalSeal {
    /// Recovery and tenant signers leave the removed device's objects on hold.
    pub fn unsealed(entry: &RosterEntry) -> Self {
        Self {
            device: entry.device,
            signature_key: entry.signature_key.clone(),
            authored_root: None,
            authored_count: 0,
        }
    }

    /// Bind a device-signed removal to the locally accepted index for this device.
    pub fn from_index(
        entry: &RosterEntry,
        index: &crate::frontier::FrontierAccumulator,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            authored_root: Some(index.root(crypto)?),
            authored_count: index.count(),
            ..Self::unsealed(entry)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct DeviceRoster {
    pub version_tag: u16,
    pub account: AccountId,
    pub version: u64,
    pub prev: [u8; 32],
    pub devices: Vec<RosterEntry>,
    pub recovery_signers: Vec<RecoverySigner>,
    pub recovery_seal_key: Vec<u8>,
    pub tenant_seal_key: Option<Vec<u8>>,
    /// GOT-42 O2 (spec/02 Q2.15): reserved recovery mode; only `Escrowed` (R1) is valid.
    pub recovery_mode: RecoveryMode,
    pub removals: Vec<RemovalSeal>,
}

/// Recovery mode reserved in `RosterTBS` (spec/02 Q2.15). Only `escrowed(1)` is valid;
/// any other byte fails to decode (`Codec`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecoveryMode {
    /// R1: history released through the escrow share (GOT-42 G2/G3).
    #[default]
    Escrowed,
}

impl tls_codec::Size for RecoveryMode {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}
impl Serialize for RecoveryMode {
    fn tls_serialize<W: std::io::Write>(&self, out: &mut W) -> Result<usize, tls_codec::Error> {
        match self {
            Self::Escrowed => 1u8.tls_serialize(out),
        }
    }
}

/// Legacy changes omit a reason byte. Expiry inserts tag 3 before the
/// signer kind (the only legacy tags in this position are 1 and 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeReason {
    Revoke,
    Expiry,
}

impl tls_codec::Size for ChangeReason {
    fn tls_serialized_len(&self) -> usize {
        usize::from(*self == Self::Expiry)
    }
}
impl Serialize for ChangeReason {
    fn tls_serialize<W: std::io::Write>(&self, out: &mut W) -> Result<usize, tls_codec::Error> {
        match self {
            Self::Revoke => Ok(0),
            Self::Expiry => 3u8.tls_serialize(out),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct SignedRoster {
    pub roster: DeviceRoster,
    pub reason: ChangeReason,
    pub signer_kind: SignerKind,
    pub signer_key: Vec<u8>,
    pub signature: Vec<u8>,
}

pub(crate) fn append(out: &mut Vec<u8>, field: &impl Serialize) -> Result<(), CoreError> {
    field.tls_serialize(out).map_err(|_| CoreError::Codec)?;
    Ok(())
}

pub(crate) fn domain(label: &str) -> Result<Vec<u8>, CoreError> {
    let mut bytes = Vec::new();
    append(&mut bytes, &tls_codec::VLByteSlice(label.as_bytes()))?;
    append(&mut bytes, &PROTOCOL_VERSION)?;
    Ok(bytes)
}

pub(crate) const SEAL_LEN: usize = crate::account::HYBRID_LEN;

impl DeviceRoster {
    fn check_sizes(&self) -> Result<(), CoreError> {
        limits::devices(self.devices.len())?;
        limits::devices(self.removals.len())?;
        for seal in &self.removals {
            limits::check(seal.signature_key.len(), 32, "removed device key")?;
        }
        limits::check(
            self.recovery_signers.len(),
            crate::MAX_RECOVERY_SIGNERS,
            "recovery signers",
        )?;
        for d in &self.devices {
            limits::check(d.signature_key.len(), 32, "device key")?;
        }
        for r in &self.recovery_signers {
            limits::check(r.signature_key.len(), 32, "recovery key")?;
        }
        limits::check(self.recovery_seal_key.len(), SEAL_LEN, "recovery seal key")?;
        if let Some(key) = &self.tenant_seal_key {
            limits::check(key.len(), SEAL_LEN, "tenant seal key")?;
        }
        Ok(())
    }

    /// Sign the TBS and the claimed role and public key. Membership is
    /// checked against the previous version by the receiving view.
    pub fn sign(
        self,
        signer: &SignatureKeyPair,
        signer_kind: SignerKind,
    ) -> Result<SignedRoster, CoreError> {
        self.sign_with_reason(signer, signer_kind, ChangeReason::Revoke)
    }

    pub fn sign_with_reason(
        self,
        signer: &SignatureKeyPair,
        signer_kind: SignerKind,
        reason: ChangeReason,
    ) -> Result<SignedRoster, CoreError> {
        self.check_sizes()?;
        if signer.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        let mut signed = SignedRoster {
            roster: self,
            reason,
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
        if self.version == 0 && !self.removals.is_empty() {
            return Err(CoreError::Codec);
        }
        if self
            .removals
            .windows(2)
            .any(|pair| pair[0].device >= pair[1].device)
        {
            return Err(CoreError::Codec);
        }
        for seal in &self.removals {
            crate::account::check_ed25519_key(&seal.signature_key)?;
            if self
                .devices
                .iter()
                .any(|d| d.device == seal.device && d.signature_key == seal.signature_key)
            {
                return Err(CoreError::Codec);
            }
        }
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        if self.devices.is_empty() {
            return Err(CoreError::Codec);
        }
        for d in &self.devices {
            crate::account::check_ed25519_key(&d.signature_key)?;
            if !ids.insert(d.device) || !keys.insert(&d.signature_key) {
                return Err(CoreError::Codec);
            }
        }
        let (mut users, mut tenants) = (0usize, 0usize);
        for r in &self.recovery_signers {
            crate::account::check_ed25519_key(&r.signature_key)?;
            if r.threshold != 1
                || !keys.insert(&r.signature_key)
                || r.tenant_policy.is_some() != (r.kind == RecoverySignerKind::TenantRecovery)
            {
                return Err(CoreError::Codec);
            }
            match r.kind {
                RecoverySignerKind::UserRecovery => users += 1,
                RecoverySignerKind::TenantRecovery => tenants += 1,
            }
        }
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

    /// The tenant policy of the `tenant_recovery` signer whose key is `key`, if any.
    fn tenant_policy_for(&self, key: &[u8]) -> Option<TenantRecoveryPolicy> {
        self.recovery_signers
            .iter()
            .find(|r| r.kind == RecoverySignerKind::TenantRecovery && r.signature_key == key)
            .and_then(|r| r.tenant_policy)
    }

    fn fits_code(&self, code: &crate::RecoveryCode, crypto: &impl OpenMlsCrypto) -> bool {
        self.recovery_signers.iter().any(|r| {
            r.kind == RecoverySignerKind::UserRecovery
                && code.bind(&r.signature_key, crypto).is_ok()
        })
    }

    // Shape validation permits one signer per role and rejects duplicate keys.
    fn same_recovery_signers(&self, other: &Self) -> bool {
        self.recovery_signers.len() == other.recovery_signers.len()
            && self
                .recovery_signers
                .iter()
                .all(|signer| other.recovery_signers.contains(signer))
    }

    /// Whether this successor does more than remove devices: it lists a new device or key, or
    /// changes the recovery signers (the tenant policy is part of them), a seal key or the
    /// recovery mode.
    fn widens(&self, parent: &Self) -> bool {
        self.recovery_signers != parent.recovery_signers
            || self.recovery_seal_key != parent.recovery_seal_key
            || self.tenant_seal_key != parent.tenant_seal_key
            || self.recovery_mode != parent.recovery_mode
            || self.devices.iter().any(|new| {
                !parent
                    .devices
                    .iter()
                    .any(|old| old.device == new.device && old.signature_key == new.signature_key)
            })
    }

    fn same_content(&self, other: &Self) -> bool {
        if self.devices.len() != other.devices.len()
            || !self.same_recovery_signers(other)
            || self.recovery_seal_key != other.recovery_seal_key
            || self.tenant_seal_key != other.tenant_seal_key
        {
            return false;
        }
        let lhs_devices: BTreeSet<(DeviceId, &[u8])> = self
            .devices
            .iter()
            .map(|d| (d.device, d.signature_key.as_slice()))
            .collect();
        let rhs_devices: BTreeSet<(DeviceId, &[u8])> = other
            .devices
            .iter()
            .map(|d| (d.device, d.signature_key.as_slice()))
            .collect();
        lhs_devices == rhs_devices
    }
}

/// Errors that mean a list itself is bad. Anything else, such as a failing crypto provider, is a
/// local problem and must reach the caller.
fn is_invalid(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Codec
            | CoreError::DeviceIdReused
            | CoreError::LimitExceeded { .. }
            | CoreError::UnsupportedVersion(_)
            | CoreError::UnsupportedSuite
            | CoreError::RosterChainMissing
            | CoreError::RosterFork
            | CoreError::RosterUnauthorisedSigner
            | CoreError::RosterBadSignature
    )
}

impl SignedRoster {
    pub(crate) fn check_sizes(&self) -> Result<(), CoreError> {
        self.roster.check_sizes()?;
        limits::check(self.signer_key.len(), 32, "signer key")?;
        limits::check(self.signature.len(), 64, "signature")
    }

    fn input(&self) -> Result<Vec<u8>, CoreError> {
        let mut bytes = domain(labels::ROSTER)?;
        append(&mut bytes, &self.roster)?;
        append(&mut bytes, &self.reason)?;
        append(&mut bytes, &self.signer_kind)?;
        append(&mut bytes, &self.signer_key)?;
        Ok(bytes)
    }
    /// Domain-separated hash of the entire signed encoding, including the signature.
    pub fn hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        self.check_sizes()?;
        let mut bytes = domain(labels::ROSTER)?;
        append(&mut bytes, self)?;
        crypto
            .hash(HashType::Sha2_256, &bytes)
            .map_err(|_| CoreError::Mls("roster hash failed"))?
            .try_into()
            .map_err(|_| CoreError::Codec)
    }

    fn verify(
        &self,
        authority: &DeviceRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        self.check_sizes()?;
        self.roster.validate()?;
        self.verify_signer(authority, crypto)
    }

    /// Signed by a key that `authority` lists, whatever the content.
    fn signed_under(&self, authority: &DeviceRoster, crypto: &impl OpenMlsCrypto) -> bool {
        self.verify_signer(authority, crypto).is_ok()
    }

    /// `recovery` names this list's recovery code as its signer, not the tenant's key or a
    /// device. This checks no signature.
    fn code_signed(&self, recovery: &Self) -> bool {
        recovery.signer_kind == SignerKind::Recovery
            && self.roster.recovery_signers.iter().any(|r| {
                r.kind == RecoverySignerKind::UserRecovery && r.signature_key == recovery.signer_key
            })
    }

    /// The signer key is one that `authority` lists. This checks no signature.
    fn signer_listed(&self, authority: &DeviceRoster) -> bool {
        match self.signer_kind {
            SignerKind::Device => authority.has_key(&self.signer_key),
            SignerKind::Recovery => authority
                .recovery_signers
                .iter()
                .any(|r| r.signature_key == self.signer_key),
        }
    }

    fn verify_signer(
        &self,
        authority: &DeviceRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if !self.signer_listed(authority) {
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

    pub(crate) fn verify_child<'a>(
        &self,
        parent: &'a Self,
        ancestors: impl DoubleEndedIterator<Item = &'a Self> + Clone,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if parent.roster.version.checked_add(1) != Some(self.roster.version) {
            return Err(CoreError::RosterChainMissing);
        }
        if self.roster.account != parent.roster.account
            || self.roster.prev != parent.hash(crypto)?
        {
            return Err(CoreError::RosterFork);
        }
        self.verify(&parent.roster, crypto)?;
        self.check_removals(parent, ancestors, crypto)?;
        if self.reason == ChangeReason::Expiry {
            self.expiry_target(&parent.roster)?;
        }
        Ok(())
    }

    fn check_removals<'a>(
        &self,
        parent: &'a Self,
        ancestors: impl DoubleEndedIterator<Item = &'a Self> + Clone,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let next = &self.roster;
        // A removed device returns only under a new ID, whoever signs (spec/02). The chain
        // always starts at genesis, so no earlier use can be hidden.
        let listed = |r: &DeviceRoster, id| r.devices.iter().any(|d| d.device == id);
        let added: BTreeSet<_> = next
            .devices
            .iter()
            .map(|d| d.device)
            .filter(|id| !listed(&parent.roster, *id))
            .collect();
        if !added.is_empty()
            && ancestors
                .clone()
                .any(|r| r.roster.devices.iter().any(|d| added.contains(&d.device)))
        {
            return Err(CoreError::DeviceIdReused);
        }
        for old in &parent.roster.devices {
            if let Some(kept) = next.devices.iter().find(|d| d.device == old.device) {
                // Only the retiring key may name its successor under the same device ID
                // (spec/02, removal seals). Otherwise a stolen device, a recovery code or the
                // tenant could take over a listed device without removing it.
                if kept.signature_key != old.signature_key {
                    // A pair of ID and key that was retired stays retired. Otherwise two devices
                    // could disagree on whether the old place in the group may be taken out.
                    let retired = ancestors.clone().any(|r| {
                        let mut devices = r.roster.devices.iter();
                        devices.any(|d| {
                            d.device == kept.device && d.signature_key == kept.signature_key
                        })
                    });
                    if retired || self.signer_key != old.signature_key {
                        return Err(CoreError::DeviceIdReused);
                    }
                }
                continue;
            }
            if !next
                .removals
                .iter()
                .any(|s| s.device == old.device && s.signature_key == old.signature_key)
            {
                return Err(CoreError::Codec);
            }
        }
        for seal in &next.removals {
            if next
                .devices
                .iter()
                .any(|member| member.device == seal.device)
                && (self.signer_kind != SignerKind::Device
                    || self.signer_key != seal.signature_key
                    || !parent.roster.devices.iter().any(|member| {
                        member.device == seal.device && member.signature_key == seal.signature_key
                    }))
            {
                return Err(CoreError::Codec);
            }
            if self.signer_kind == SignerKind::Recovery {
                if seal.authored_root.is_some() || seal.authored_count != 0 {
                    return Err(CoreError::Codec);
                }
            } else {
                let root = seal.authored_root.ok_or(CoreError::Codec)?;
                if (seal.authored_count == 0)
                    != (root == crate::frontier::FrontierAccumulator::default().root(crypto)?)
                {
                    return Err(CoreError::Codec);
                }
            }
            if parent
                .roster
                .devices
                .iter()
                .any(|d| d.device == seal.device && d.signature_key == seal.signature_key)
            {
                continue;
            }
            // Only a device may complete a previously unsealed removal. The
            // latest matching transition is authoritative for this identity/key.
            let prior = std::iter::once(parent)
                .chain(ancestors.clone().rev())
                .find_map(|r| {
                    r.roster
                        .removals
                        .iter()
                        .find(|s| s.device == seal.device && s.signature_key == seal.signature_key)
                });
            if self.signer_kind != SignerKind::Device
                || self.reason != ChangeReason::Revoke
                || !prior.is_some_and(|s| s.authored_root.is_none())
            {
                return Err(CoreError::Codec);
            }
        }
        Ok(())
    }

    fn backfills_removal(&self, parent: &DeviceRoster) -> bool {
        self.roster.removals.iter().any(|s| {
            !parent
                .devices
                .iter()
                .any(|d| d.device == s.device && d.signature_key == s.signature_key)
        })
    }

    // Expiry authorizes exactly one removed device. No replacement, recovery
    // key rotation, reordering, or changes to retained membership metadata.
    fn expiry_target(&self, old: &DeviceRoster) -> Result<DeviceId, CoreError> {
        let new = &self.roster;
        if self.signer_kind != SignerKind::Device
            || new.devices.len() + 1 != old.devices.len()
            || new.recovery_signers != old.recovery_signers
            || new.recovery_seal_key != old.recovery_seal_key
            || new.tenant_seal_key != old.tenant_seal_key
        {
            return Err(CoreError::Codec);
        }
        let removed = old
            .devices
            .iter()
            .find(|d| !new.devices.contains(d))
            .ok_or(CoreError::Codec)?;
        if removed.signature_key == self.signer_key
            || new.devices.is_empty()
            || !old
                .devices
                .iter()
                .filter(|d| *d != removed)
                .eq(new.devices.iter())
        {
            return Err(CoreError::Codec);
        }
        Ok(removed.device)
    }

    /// GOT-42 G4: true iff `self` is signed by the parent's `tenant_recovery` key, the parent's
    /// policy (never the proposal's) grants `immediate` account access, and the proposal keeps
    /// every recovery signer, the tenant policy and both seal keys unchanged. Anything else
    /// signed by the tenant key stays a delayed recovery (fail closed).
    pub(crate) fn is_tenant_immediate(&self, parent: &DeviceRoster) -> bool {
        self.signer_kind == SignerKind::Recovery
            && self.reason == ChangeReason::Revoke
            && parent
                .tenant_policy_for(&self.signer_key)
                .is_some_and(|p| p.account_access == TenantAccountAccess::Immediate)
            && self.roster.recovery_signers == parent.recovery_signers
            && self.roster.recovery_seal_key == parent.recovery_seal_key
            && self.roster.tenant_seal_key == parent.tenant_seal_key
    }

    /// Structural check (independent of local cool-off clocks): true iff `self`
    /// is an expiry, a recovery-signed change, or a device change that modifies
    /// recovery keys/seals or removes a peer from `parent`.
    fn is_potentially_delayed(&self, parent: &DeviceRoster) -> bool {
        if self.reason == ChangeReason::Expiry || self.signer_kind == SignerKind::Recovery {
            return true;
        }
        let new = &self.roster;
        if self.backfills_removal(parent)
            || !new.same_recovery_signers(parent)
            || new.recovery_seal_key != parent.recovery_seal_key
            || new.tenant_seal_key != parent.tenant_seal_key
        {
            return true;
        }
        parent.devices.iter().any(|d| {
            d.signature_key != self.signer_key
                && !new
                    .devices
                    .iter()
                    .any(|n| n.device == d.device && n.signature_key == d.signature_key)
        })
    }
}

/// `code` fits a recovery attempt with the code under `parent`, or a list built on one. Only lists
/// signed by a key on the list before them count, so others can't cause this.
fn code_reused(
    parent: &SignedRoster,
    children: &BTreeMap<[u8; 32], Vec<&SignedRoster>>,
    code: &crate::RecoveryCode,
    crypto: &impl OpenMlsCrypto,
) -> Result<bool, CoreError> {
    let under = |hash| children.get(&hash).into_iter().flatten().copied();
    let mut todo: Vec<_> = under(parent.hash(crypto)?)
        .filter(|list| parent.code_signed(list) && list.signed_under(&parent.roster, crypto))
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(list) = todo.pop() {
        let hash = list.hash(crypto)?;
        if !seen.insert(hash) {
            continue;
        }
        if list.roster.fits_code(code, crypto) {
            return Ok(true);
        }
        todo.extend(under(hash).filter(|next| next.signed_under(&list.roster, crypto)));
    }
    Ok(false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RosterChange {
    /// The caller MUST publish this veto immediately and retry it from
    /// [`crate::roster::RosterView::pending_vetoes`] until delivered, even with security events
    /// disabled. A peer that misses it can install the delayed proposal and fork the roster.
    BroadcastPendingVeto(Box<PendingVetoMessage>),
    Applied,
    /// An ordinary (non-delayed) successor was installed despite an authenticated
    /// veto already retained for it. Ordinary revocations are never blocked, but the
    /// caller MUST surface the conflict to the user to investigate (and
    /// [`RosterView::apply_with_events`] emits [`SecurityEvent::ForkDetected`], while
    /// [`crate::account::Account::process`] surfaces [`crate::account::AccountEvent::AppliedDespiteVeto`]
    /// on the next commit merged while this version remains current).
    ///
    /// Note: if a delayed proposal was pending before this call, installing this ordinary
    /// successor also superseded that pending proposal (without returning
    /// [`Self::RecoveryCancelled`]). Callers that need to know whether a pending proposal
    /// was cancelled can compare [`RosterView::pending`] before and after or observe the
    /// cancellation event via [`RosterView::apply_with_events`].
    AppliedDespiteVeto,
    /// Earliest wall time only. Call `effective` to check both clocks.
    PendingRecovery {
        effective_at: u64,
    },
    RecoveryCancelled,
}

/// Device (ID, key) pairs and the pending proposal before an operation.
struct Snapshot {
    pairs: BTreeSet<(DeviceId, Vec<u8>)>,
    pending: Option<([u8; 32], SignerKind, Option<DeviceId>)>,
    history_len: usize,
}

#[derive(Clone)]
struct Pending {
    signed: SignedRoster,
    first_seen: Observation,
    effective_at: u64,
}

/// Bounded by the current parent and its effective membership.
#[derive(Clone, Default)]
struct PendingVetoState {
    denied: BTreeMap<[u8; 32], PendingVetoMessage>,
    /// Boot and uptime of each Stop recorded since this view was created or restored. Not saved:
    /// a restart also forgets every key log check, so a later check is newer than a restored Stop.
    stopped_at: BTreeMap<[u8; 32], Option<([u8; 16], u64)>>,
    /// In-memory latch recording a current effective version installed via `AppliedDespiteVeto`
    /// so `Account::process` surfaces `AccountEvent::AppliedDespiteVeto(version)` when merging
    /// the next MLS commit while that version is current. Never persisted in section 5.
    applied_despite_veto_version: Option<u64>,
    local: Option<(DeviceId, std::sync::Weak<SignatureKeyPair>)>,
    seen: BTreeMap<DeviceId, (crate::SpaceId, Observation)>,
    group: Option<crate::SpaceId>,
}

/// Local verification state. Times are trusted local seconds, never server timestamps.
#[derive(Clone)]
pub struct RosterView {
    vetoes: PendingVetoState,
    current: SignedRoster,
    // Successor versions actually promoted by this view's local delay timer.
    matured_versions: BTreeSet<u64>,
    history: Vec<SignedRoster>,
    // Track the original observation for each uninterrupted device/key pair.
    starts: BTreeMap<DeviceId, (Vec<u8>, Observation)>,
    // Genesis has no timestamp until the first local observation.
    clock: Option<ElapsedClock>,
    pending: Option<Pending>,
    // Conflicting roster hashes already reported or just cancelled (S0a A7).
    quiet_forks: VecDeque<[u8; 32]>,
    // The latest tenant roster this view installed at once (GOT-42 G4), for the tenant
    // history gate (T11b).
    tenant_install: Option<TenantInstall>,
}

/// A tenant-immediate install: its version, the local observation at install, and whether a
/// parent device has denied its history release.
#[derive(Clone, Copy)]
pub(crate) struct TenantInstall {
    pub(crate) version: u64,
    pub(crate) installed: Observation,
    pub(crate) denied: bool,
}

impl RosterView {
    pub(crate) fn bind_group(&mut self, group: crate::SpaceId, device: &crate::device::Device) {
        self.vetoes.group = Some(group);
        self.vetoes.local = Some((
            device.id,
            std::sync::Arc::downgrade(&device.shared_signer()),
        ));
    }

    pub(crate) fn received(
        &mut self,
        group: crate::SpaceId,
        member: (DeviceId, &[u8]),
        signer: Option<&SignatureKeyPair>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Option<Box<PendingVetoMessage>>, CoreError> {
        let (device, key) = member;
        let observed = self.advance_with_events(now, crypto, sink);
        if self
            .current
            .roster
            .devices
            .iter()
            .any(|d| d.device == device && d.signature_key == key)
        {
            self.vetoes.seen.insert(device, (group, observed));
            if let Some(signer) = signer.filter(|s| {
                self.pending_expiry() == Some(device) && self.current.roster.has_key(s.public())
            }) {
                let hash = self
                    .pending
                    .as_ref()
                    .ok_or(CoreError::NoPendingProposal)?
                    .signed
                    .hash(crypto)?;
                return Ok(Some(Box::new(
                    self.deny_pending(hash, signer, now, crypto, sink)?,
                )));
            }
        }
        Ok(None)
    }

    fn pending_expiry(&self) -> Option<DeviceId> {
        let signed = &self.pending.as_ref()?.signed;
        (signed.reason == ChangeReason::Expiry)
            .then(|| signed.expiry_target(&self.current.roster).ok())
            .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn propose_expiry(
        &mut self,
        device: DeviceId,
        signer: &SignatureKeyPair,
        context: (crate::SpaceId, u64),
        index: &crate::frontier::FrontierAccumulator,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        let mut next = self.effective(now).clone();
        let author = next
            .devices
            .iter()
            .find(|d| d.signature_key == signer.public())
            .ok_or(CoreError::NotInRoster)?;
        if self.pending.is_some() || self.in_cool_off(author.device, now) || next.devices.len() <= 1
        {
            return Err(CoreError::NotInRoster);
        }
        let observed = self.advance(now);
        if self
            .vetoes
            .seen
            .get(&device)
            .is_some_and(|(_, seen)| !observed.matured(*seen, crate::DEVICE_EXPIRY_SECS))
        {
            return Err(CoreError::NotInRoster);
        }
        let target = next
            .devices
            .iter()
            .find(|d| d.device == device)
            .ok_or(CoreError::NotInRoster)?;
        next.removals = vec![RemovalSeal::from_index(target, index, crypto)?];
        next.devices.retain(|d| d.device != device);
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        next.prev = self.current.hash(crypto)?;
        let signed = next.sign_with_reason(signer, SignerKind::Device, ChangeReason::Expiry)?;
        signed.expiry_target(&self.current.roster)?;
        self.apply_reporting(signed.clone(), now, crypto, sink, Some(context))?;
        Ok(signed)
    }

    fn remember_fork(&mut self, hash: [u8; 32]) -> bool {
        if self.quiet_forks.contains(&hash) {
            return false;
        }
        if self.quiet_forks.len() == crate::MAX_FORK_EVENTS_RETAINED {
            self.quiet_forks.pop_front();
        }
        self.quiet_forks.push_back(hash);
        true
    }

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
        if first.reason != ChangeReason::Revoke {
            return Err(CoreError::Codec);
        }
        Ok(Self {
            current: first,
            vetoes: PendingVetoState::default(),
            history: Vec::new(),
            matured_versions: BTreeSet::new(),
            starts: BTreeMap::new(),
            clock: None,
            pending: None,
            quiet_forks: VecDeque::new(),
            tenant_install: None,
        })
    }

    /// Replay consecutive effective versions from an authenticated genesis.
    /// Decode each untrusted input with [`crate::decode_exact`] before calling.
    /// Cold replay treats every device as newly observed at `now`. A peer
    /// removal therefore fails safe with [`CoreError::RecoveryNotYetEffective`].
    /// Restore real accounts from persisted local `first_seen` state instead.
    pub fn from_chain(
        chain: &[SignedRoster],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        Self::from_chain_with_events(chain, now, crypto, &mut NoopSink)
    }

    /// [`Self::from_chain`], reporting each step to `sink` (S0a A7).
    pub fn from_chain_with_events(
        chain: &[SignedRoster],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Self, CoreError> {
        let (first, rest) = chain.split_first().ok_or(CoreError::RosterChainMissing)?;
        limits::history_walk(rest.len())?;
        first.check_sizes()?;
        let mut view = Self::genesis(first.clone(), crypto)?;
        view.effective(now);
        // Buffer so a chain that fails later reports nothing.
        let mut buffered = VecSink::default();
        let step: &mut dyn SecurityEventSink = if sink.wants_events() {
            &mut buffered
        } else {
            &mut NoopSink
        };
        for item in rest {
            item.check_sizes()?;
            if let RosterChange::PendingRecovery { effective_at } =
                view.apply_with_events(item.clone(), now, crypto, step)?
            {
                return Err(CoreError::RecoveryNotYetEffective { at: effective_at });
            }
        }
        for e in buffered.0 {
            sink.emit(e);
        }
        Ok(view)
    }

    /// Verify the settled chain and bind its tip to the pairing confirmation in Account::join.
    /// Never use this for untrusted server replay or account restoration. The
    /// signatures prove authority and continuity, not that local delays elapsed.
    /// Decode wire inputs with [`crate::decode_exact`] before calling.
    pub fn from_history(
        chain: &[SignedRoster],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let (first, rest) = chain.split_first().ok_or(CoreError::RosterChainMissing)?;
        limits::history_walk(rest.len())?;
        first.check_sizes()?;
        let mut view = Self::genesis(first.clone(), crypto)?;
        for next in rest {
            next.verify_child(&view.current, view.history.iter(), crypto)?;
            view.history
                .push(std::mem::replace(&mut view.current, next.clone()));
        }
        view.effective(now);
        Ok(view)
    }

    /// **Draft for Ryan.** Pick the settled chain of `account` out of a published log that anyone
    /// may have written to (spec/02, "Reading a published log"). Invalid entries are skipped.
    ///
    /// Never skipped: two valid lists under one parent, and a list that a currently listed key
    /// signed under a parent missing here or in a newer format. Those return an error, because
    /// the log is forked or incomplete. A log that is merely cut short can't be noticed here.
    ///
    /// The chain can end with a change that still waits, such as an earlier recovery attempt: the
    /// log holds no times. It starts at the first valid first version in the log, which the
    /// caller must authenticate. With a false one, recovery fails later.
    ///
    /// The log has no size limit: junk could use it up, and an entry left out could be the one
    /// that matters. Beyond `published`, memory grows only with the valid chain. The time grows
    /// with the number of entries times the length of the chain, in any order. The caller limits
    /// how much it fetches.
    pub fn settled_chain(
        published: &[SignedRoster],
        account: AccountId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Vec<SignedRoster>, CoreError> {
        Self::settle(published, None, account, crypto)
    }

    /// [`Self::settled_chain`] for a recovery with the printed `code` (spec/02, "A stopped
    /// attempt"). It also skips an earlier attempt with the code that a device stopped, if a device
    /// then changed the list instead. `vetoes` are the messages from the account's veto channel.
    /// Hand over all of them: invalid ones are skipped, and there is no limit.
    ///
    /// The veto alone doesn't prove that the attempt was stopped in time: a device that a recovery
    /// replaced can still sign one later, next to a rival list. So `code` must also show that it
    /// isn't the result of such a recovery. Either it still fits the list that the attempt was
    /// made under, or it fits neither the attempt nor any list built on it. Otherwise this gives
    /// [`CoreError::RosterFork`].
    ///
    /// **Ask the person for the latest code.** An outdated one can hide a recovery that took
    /// effect. An admin recovery keeps the code, so it has no such proof and must use
    /// [`Self::settled_chain`].
    pub fn settled_chain_for_code(
        published: &[SignedRoster],
        vetoes: &[PendingVetoMessage],
        code: &crate::RecoveryCode,
        account: AccountId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Vec<SignedRoster>, CoreError> {
        Self::settle(published, Some((vetoes, code)), account, crypto)
    }

    fn settle(
        published: &[SignedRoster],
        with_code: Option<(&[PendingVetoMessage], &crate::RecoveryCode)>,
        account: AccountId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Vec<SignedRoster>, CoreError> {
        // The vetoes by the list they are made under. Each is looked at only under that list.
        let mut vetoes = BTreeMap::<_, Vec<_>>::new();
        for message in with_code.map_or(&[][..], |(vetoes, _)| vetoes) {
            let under = vetoes.entry(message.proposal.roster.prev).or_default();
            under.push(message);
        }
        let under = |tip| vetoes.get(&tip).map_or(&[][..], Vec::as_slice);
        let own = || published.iter().filter(|r| r.roster.account == account);
        let mut failed = CoreError::RosterChainMissing;
        let mut start = None;
        let mut total = 0usize;
        for (at, entry) in own().enumerate() {
            total = at + 1;
            if start.is_none() {
                match Self::genesis(entry.clone(), crypto) {
                    Ok(view) => start = Some((at, view)),
                    Err(err) if is_invalid(&err) => failed = err,
                    Err(err) => return Err(err),
                }
            }
        }
        let (at, mut view) = start.ok_or(failed)?;
        let mut tip = view.current.hash(crypto)?;
        let mut index = BTreeMap::from([(tip, 0)]);
        // Parents under which a device stopped a recovery with the code and changed the list.
        let mut stopped = BTreeSet::new();
        let mut vetoed = view.code_recovery_vetoed(under(tip), crypto)?;
        // Go round the log until one whole round brings no next version. A log in order takes
        // two rounds. Under a stopped recovery, the first round looks only for a device's
        // change. Each entry names one parent, so its signature is checked here at most twice.
        let mut unseen = total;
        for entry in own().cycle().skip(at + 1) {
            if unseen == 0 {
                if !vetoed {
                    break;
                }
                vetoed = false;
                unseen = total;
            }
            unseen -= 1;
            if entry.roster.prev != tip
                || (vetoed && entry.signer_kind != SignerKind::Device)
                || !entry.signed_under(&view.current.roster, crypto)
            {
                continue;
            }
            match entry.verify_child(&view.current, view.history.iter(), crypto) {
                Ok(()) => {}
                Err(err) if is_invalid(&err) => continue,
                Err(err) => return Err(err),
            }
            limits::history_walk(index.len())?;
            if vetoed {
                stopped.insert(tip);
            }
            tip = entry.hash(crypto)?;
            index.insert(tip, index.len());
            view.history
                .push(std::mem::replace(&mut view.current, entry.clone()));
            vetoed = view.code_recovery_vetoed(under(tip), crypto)?;
            unseen = total;
        }
        let mut skipped = BTreeSet::new();
        for entry in own() {
            let prev = entry.roster.prev;
            let parent = index.get(&prev).and_then(|i| view.history.get(*i));
            if stopped.contains(&prev) && parent.is_some_and(|p| p.code_signed(entry)) {
                skipped.insert(prev);
                continue;
            }
            if let Some(err) = view.off_chain(entry, &index, crypto)? {
                return Err(err);
            }
        }
        if let Some((_, code)) = with_code.filter(|_| !skipped.is_empty()) {
            let mut proven = view.current.roster.fits_code(code, crypto);
            let mut children = None;
            for parent in skipped
                .iter()
                .filter_map(|tip| view.history.get(*index.get(tip)?))
                .filter(|parent| !parent.roster.fits_code(code, crypto))
            {
                // Only needed if the person replaced the code after the veto.
                let children = children.get_or_insert_with(|| {
                    let mut map = BTreeMap::<_, Vec<_>>::new();
                    for entry in own().filter(|entry| entry.check_sizes().is_ok()) {
                        map.entry(entry.roster.prev).or_default().push(entry);
                    }
                    map
                });
                proven &= !code_reused(parent, children, code, crypto)?;
            }
            if !proven {
                return Err(CoreError::RosterFork);
            }
        }
        view.history.push(view.current);
        Ok(view.history)
    }

    /// A device on the current list vetoed a recovery with the code under it. After that, no
    /// recovery under this list may take effect (spec/02), so one veto covers every attempt.
    fn code_recovery_vetoed(
        &self,
        vetoes: &[&PendingVetoMessage],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        // Anyone can post a veto. So first the cheap checks and the veto's own signature, which
        // only a listed device can make. Then each list at most once.
        let mut checked = BTreeSet::new();
        for message in vetoes {
            let (list, veto) = (&message.proposal, &message.veto);
            let devices = &self.current.roster.devices;
            let Some(signer) = devices.iter().find(|d| d.device == veto.signer_device) else {
                continue;
            };
            if !self.current.code_signed(list)
                || list.check_sizes().is_err()
                || !veto.signed_by(&signer.signature_key, crypto)?
            {
                continue;
            }
            // A copy with another list under the same signed hash marks nothing as checked.
            let hash = list.hash(crypto)?;
            if hash != veto.proposal_hash || !checked.insert(hash) {
                continue;
            }
            match message.verify(&self.current, self.history.iter(), crypto) {
                Ok(_) => return Ok(true),
                Err(CoreError::PendingVetoInvalid) => {}
                Err(err) if is_invalid(&err) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(false)
    }

    /// What an entry that this view did not take says about the log. `None`: it is invalid, or
    /// already in the chain, and says nothing. `index` maps the hash of each version to it.
    fn off_chain(
        &self,
        entry: &SignedRoster,
        index: &BTreeMap<[u8; 32], usize>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<CoreError>, CoreError> {
        if entry.check_sizes().is_err() || entry.roster.account != self.current.roster.account {
            return Ok(None);
        }
        let parent = index.get(&entry.roster.prev).copied();
        let authority = parent
            .and_then(|i| self.history.get(i))
            .unwrap_or(&self.current);
        // Cheapest first: junk from a key without any say ends here, after a byte comparison.
        if !entry.signed_under(&authority.roster, crypto)
            || index.contains_key(&entry.hash(crypto)?)
        {
            return Ok(None);
        }
        if let Err(newer_format) = check_version(entry.roster.version_tag) {
            // Nobody can check the list itself, so it counts only if its signer still has a say:
            // on the current list, or on the one that a recovery just replaced. A device removed
            // earlier could otherwise block every recovery.
            let replaced = self
                .history
                .last()
                .filter(|_| self.current.signer_kind == SignerKind::Recovery);
            let matters = std::iter::once(&self.current)
                .chain(replaced)
                .any(|list| entry.signer_listed(&list.roster));
            return Ok(matters.then_some(newer_format));
        }
        let Some(parent) = parent else {
            // A listed key must have seen that parent, so something is missing here.
            let next = self.current.roster.version.saturating_add(1);
            return Ok(Some(if entry.roster.version > next {
                CoreError::RosterChainMissing
            } else {
                CoreError::RosterFork
            }));
        };
        match entry.verify_child(authority, self.history.iter().take(parent), crypto) {
            Ok(()) => Ok(Some(CoreError::RosterFork)),
            Err(err) if is_invalid(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Whether `entry` from a published log is invalid and says nothing about the log (spec/02,
    /// "Reading a published log"). Ask before [`Self::apply`], which moves the clock even when it
    /// refuses. `index` is a cache for repeated calls.
    pub(crate) fn may_skip(
        &self,
        entry: &SignedRoster,
        index: &mut BTreeMap<[u8; 32], usize>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        // The chain only grows, so its length shows whether the cache is current.
        if index.len() != self.history.len() + 1 {
            index.clear();
            for (i, list) in self.history().enumerate() {
                index.insert(list.hash(crypto)?, i);
            }
        }
        // A successor of the waiting version can be checked fully only once that one took effect.
        if let Some(pending) = &self.pending {
            if entry.roster.prev == pending.signed.hash(crypto)? {
                return Ok(entry.check_sizes().is_err()
                    || !entry.signed_under(&pending.signed.roster, crypto));
            }
        }
        if self.off_chain(entry, index, crypto)?.is_some() {
            return Ok(false);
        }
        // A recovery that just took effect lists only the new device. The devices it replaced
        // could still know a list that is missing here.
        let replaced = self.history.last().filter(|_| {
            self.current.signer_kind == SignerKind::Recovery
                && entry.check_sizes().is_ok()
                && entry.roster.account == self.current.roster.account
                && !index.contains_key(&entry.roster.prev)
        });
        Ok(!replaced.is_some_and(|list| entry.signed_under(&list.roster, crypto)))
    }

    /// [`Self::from_history`], reporting every device of the accepted chain as
    /// added and in cool-off from `now` (S0a A7). Nothing is reported on error.
    pub fn from_history_with_events(
        chain: &[SignedRoster],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Self, CoreError> {
        let view = Self::from_history(chain, now, crypto)?;
        if sink.wants_events() {
            let before = Snapshot {
                pairs: BTreeSet::new(),
                pending: None,
                history_len: view.history.len(),
            };
            view.emit_transitions(&before, crypto, sink);
        }
        Ok(view)
    }

    /// Effective chain for transfer to a device approved through pairing.
    pub fn history(&self) -> impl Iterator<Item = &SignedRoster> {
        self.history.iter().chain(std::iter::once(&self.current))
    }

    pub(crate) fn tip(&self) -> &SignedRoster {
        &self.current
    }

    pub(crate) fn previous(&self) -> Option<&SignedRoster> {
        self.history.last()
    }

    /// Called only for a retained MLS leaf that is absent from the effective roster.
    /// Its most recent removal must have gone through this view's delay timer.
    pub(crate) fn removed_after_delay(&self, id: DeviceId, key: &[u8]) -> bool {
        self.history
            .iter()
            .rev()
            .find(|parent| {
                parent
                    .roster
                    .devices
                    .iter()
                    .any(|d| d.device == id && d.signature_key == key)
            })
            .is_some_and(|parent| {
                let version = parent.roster.version + 1;
                self.matured_versions.contains(&version)
                    || self
                        .history()
                        .find(|r| r.roster.version == version)
                        .is_some_and(|r| r.is_tenant_immediate(&parent.roster))
            })
    }

    /// True iff the effective chain holds `roster` and it was installed at once as a
    /// tenant-immediate recovery (GOT-42 G4), so no delay elapsed for it on this device.
    pub(crate) fn installed_immediately(&self, roster: &SignedRoster) -> bool {
        let mut previous: Option<&SignedRoster> = None;
        for r in self.history() {
            if r == roster {
                return previous.is_some_and(|p| r.is_tenant_immediate(&p.roster));
            }
            previous = Some(r);
        }
        false
    }

    fn observe_devices(&mut self, start: Observation) {
        let mut previous = std::mem::take(&mut self.starts);
        for d in &self.current.roster.devices {
            // Signed added_at is capped at first observation. Neither backdating
            // nor a far-future claim can change this local lower bound.
            let observed = previous
                .remove(&d.device)
                .filter(|(key, _)| key == &d.signature_key)
                .unwrap_or_else(|| (d.signature_key.clone(), start));
            self.starts.insert(d.device, observed);
        }
    }

    pub(crate) fn take_applied_despite_veto(&mut self) -> Option<u64> {
        let current = self.current.roster.version;
        self.vetoes
            .applied_despite_veto_version
            .take()
            .filter(|&version| version == current)
    }

    fn install(&mut self, next: SignedRoster, start: Observation, despite_veto: bool) {
        let version = next.roster.version;
        self.history
            .push(std::mem::replace(&mut self.current, next));
        self.vetoes.applied_despite_veto_version = despite_veto.then_some(version);
        self.vetoes.denied.clear();
        self.vetoes.stopped_at.clear();
        self.vetoes.seen.retain(|id, _| {
            self.current.roster.devices.iter().any(|d| {
                d.device == *id
                    && self
                        .starts
                        .get(id)
                        .is_some_and(|(key, _)| *key == d.signature_key)
            })
        });
        self.observe_devices(start);
    }

    fn advance(&mut self, sample: TimeSample) -> Observation {
        let now = self
            .clock
            .get_or_insert_with(|| ElapsedClock::new(sample))
            .advance(sample);
        if self.starts.is_empty() {
            self.observe_devices(now);
        }
        if let Some(p) = self
            .pending
            .take_if(|p| now.matured(p.first_seen, RECOVERY_DELAY_SECS))
        {
            // Q2.14 gives recovered devices a full cool-off from observed
            // activation, even if the wall deadline passed much earlier.
            let start = if p.signed.signer_kind == SignerKind::Recovery {
                now
            } else {
                p.first_seen
            };
            self.matured_versions.insert(p.signed.roster.version);
            self.install(p.signed, start, false);
        }
        now
    }

    fn advance_with_events(
        &mut self,
        sample: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Observation {
        if !sink.wants_events() {
            return self.advance(sample);
        }
        let before = self.snapshot(crypto);
        let observed = self.advance(sample);
        self.emit_transitions(&before, crypto, sink);
        observed
    }

    pub fn effective(&mut self, now: TimeSample) -> &DeviceRoster {
        self.advance(now);
        &self.current.roster
    }

    pub fn contains_key(&mut self, key: &[u8], now: TimeSample) -> bool {
        self.effective(now).has_key(key)
    }

    /// The returned wall-clock bound alone never authorizes promotion.
    pub fn pending(&self) -> Option<(&SignedRoster, u64)> {
        self.pending.as_ref().map(|p| (&p.signed, p.effective_at))
    }

    pub fn in_cool_off(&mut self, device: DeviceId, now: TimeSample) -> bool {
        let now = self.advance(now);
        self.starts
            .get(&device)
            .is_some_and(|(_, start)| !now.matured(*start, NEW_DEVICE_COOL_OFF_SECS))
    }

    /// S2 (Ryan, 2026-12-15): a tenant-immediate roster applies at once only with nothing
    /// pending or a pending **user** recovery, which it supersedes. With any other proposal
    /// pending (leaving the tenant, switching to `delayed`, or anything else) it takes the
    /// delayed path, so it cannot wipe a change the person's devices proposed.
    fn applies_at_once(&self, next: &SignedRoster) -> bool {
        next.is_tenant_immediate(&self.current.roster)
            && self.pending.as_ref().is_none_or(|p| {
                p.signed.signer_kind == SignerKind::Recovery
                    && self.current.roster.recovery_signers.iter().any(|r| {
                        r.kind == RecoverySignerKind::UserRecovery
                            && r.signature_key == p.signed.signer_key
                    })
            })
    }

    fn is_delayed(&self, next: &SignedRoster, now: Observation) -> bool {
        if self.applies_at_once(next) {
            return false;
        }
        next.reason == ChangeReason::Expiry
            || next.signer_kind == SignerKind::Recovery
            || self.sensitive(next, now)
    }

    fn sensitive(&self, next: &SignedRoster, now: Observation) -> bool {
        let old = &self.current.roster;
        let new = &next.roster;
        if next.backfills_removal(old)
            || !new.same_recovery_signers(old)
            || new.recovery_seal_key != old.recovery_seal_key
            || new.tenant_seal_key != old.tenant_seal_key
        {
            return true;
        }
        // A just-added key cannot stand in for an established peer, and it cannot
        // remove one at once either. A pure addition without removing a peer is
        // not sensitive.
        let mut removed = false;
        let mut established_peer = false;
        let mut established_signer = false;
        for (id, (key, start)) in &self.starts {
            if key == &next.signer_key {
                established_signer = now.matured(*start, NEW_DEVICE_COOL_OFF_SECS);
                continue;
            }
            let retained = new
                .devices
                .iter()
                .any(|d| d.device == *id && d.signature_key == *key);
            established_peer |= retained && now.matured(*start, NEW_DEVICE_COOL_OFF_SECS);
            removed |= !retained;
        }
        removed && !(established_peer && established_signer)
    }

    /// Decode network inputs with [`crate::decode_exact`] first. A RosterFork
    /// signals the caller to alert the user. Never switch branches on conflict.
    /// Emits no events; see [`Self::apply_with_events`].
    pub fn apply(
        &mut self,
        next: SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RosterChange, CoreError> {
        self.apply_with_events(next, now, crypto, &mut NoopSink)
    }

    /// [`Self::apply`], reporting the outcome to `sink` (S0a A7).
    ///
    /// Events are emitted only for authenticated input: an unsigned or
    /// unauthorised roster is rejected exactly as by [`Self::apply`], silently.
    pub fn apply_with_events(
        &mut self,
        next: SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RosterChange, CoreError> {
        self.apply_reporting(next, now, crypto, sink, None)
    }

    fn apply_reporting(
        &mut self,
        next: SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
        source: Option<(crate::SpaceId, u64)>,
    ) -> Result<RosterChange, CoreError> {
        next.check_sizes()?;
        if !sink.wants_events() {
            return self.apply_inner(next, now, crypto);
        }
        let before = self.snapshot(crypto);
        let candidate = next.clone();
        let result = self.apply_inner(next, now, crypto);
        let account = self.current.roster.account;
        // A matured pending version is reported before what this call staged.
        self.emit_transitions(&before, crypto, sink);
        match &result {
            Ok(RosterChange::PendingRecovery { effective_at }) => {
                // Newly staged means the pending proposal changed in this call; an
                // exact replay leaves its hash unchanged.
                let staged = self.pending_hash(crypto);
                if staged.is_some() && staged != before.pending.map(|(h, _, _)| h) {
                    if candidate.reason == ChangeReason::Expiry {
                        let id = candidate.expiry_target(&self.current.roster)?;
                        let context = source
                            .or_else(|| {
                                self.vetoes
                                    .seen
                                    .get(&id)
                                    .map(|(group, seen)| (*group, seen.wall))
                            })
                            .or_else(|| Some((self.vetoes.group?, self.starts.get(&id)?.1.wall)));
                        if let Some((group, last_seen)) = context {
                            sink.emit(SecurityEvent::DeviceExpiryProposed {
                                group,
                                device: id,
                                last_seen,
                            });
                        }
                    }
                    sink.emit(match candidate.signer_kind {
                        SignerKind::Recovery => SecurityEvent::RecoveryPending {
                            account,
                            effective_at: *effective_at,
                            signer_kind: candidate.signer_kind,
                        },
                        SignerKind::Device => SecurityEvent::DeviceChangePending {
                            account,
                            effective_at: *effective_at,
                        },
                    });
                }
            }
            Ok(RosterChange::BroadcastPendingVeto(message)) => {
                if message.proposal.reason == ChangeReason::Expiry {
                    let device = message.proposal.expiry_target(&self.current.roster)?;
                    sink.emit(SecurityEvent::ExpiryCancelled { account, device });
                } else if message.proposal.signer_kind == SignerKind::Recovery {
                    sink.emit(SecurityEvent::RecoveryCancelled { account });
                } else {
                    sink.emit(SecurityEvent::DeviceChangeCancelled { account });
                }
            }
            Ok(RosterChange::RecoveryCancelled) => {
                // A replay of the proposal just cancelled is expected, not a fork.
                if let Some((hash, kind, expiry_target)) = before.pending {
                    self.remember_fork(hash);
                    if let Some(device) = expiry_target {
                        sink.emit(SecurityEvent::ExpiryCancelled { account, device });
                    } else if kind == SignerKind::Recovery {
                        sink.emit(SecurityEvent::RecoveryCancelled { account });
                    } else {
                        sink.emit(SecurityEvent::DeviceChangeCancelled { account });
                    }
                } else {
                    sink.emit(SecurityEvent::RecoveryCancelled { account });
                }
            }
            Ok(RosterChange::AppliedDespiteVeto) => {
                if self.history.len() == before.history_len + 1 {
                    if let Some((hash, kind, expiry_target)) = before.pending {
                        self.remember_fork(hash);
                        if let Some(device) = expiry_target {
                            sink.emit(SecurityEvent::ExpiryCancelled { account, device });
                        } else if kind == SignerKind::Recovery {
                            sink.emit(SecurityEvent::RecoveryCancelled { account });
                        } else {
                            sink.emit(SecurityEvent::DeviceChangeCancelled { account });
                        }
                    }
                }
                if let Ok(hash) = candidate.hash(crypto) {
                    if self.remember_fork(hash) {
                        sink.emit(SecurityEvent::ForkDetected {
                            account,
                            version: candidate.roster.version,
                        });
                    }
                }
            }
            Ok(RosterChange::Applied) => {
                let installed = self.history.len() == before.history_len + 1
                    && candidate.signer_kind == SignerKind::Recovery
                    && self.current == candidate;
                if installed {
                    // Only a tenant-immediate recovery installs a recovery-signed roster at once.
                    if let Some((hash, kind, expiry_target)) = before.pending {
                        self.remember_fork(hash);
                        if let Some(device) = expiry_target {
                            sink.emit(SecurityEvent::ExpiryCancelled { account, device });
                        } else if kind == SignerKind::Recovery {
                            sink.emit(SecurityEvent::RecoveryCancelled { account });
                        } else {
                            sink.emit(SecurityEvent::DeviceChangeCancelled { account });
                        }
                    }
                    sink.emit(SecurityEvent::TenantRecoveryApplied {
                        account,
                        admin_approvals: 0,
                    });
                }
            }
            Err(CoreError::RecoveryRateLimited) => {
                sink.emit(SecurityEvent::RecoveryRateLimited {
                    account,
                    parent: self.current.roster.version,
                });
            }
            Err(CoreError::RosterFork) if self.authenticated_conflict(&candidate, crypto) => {
                // Report each distinct conflicting roster once per retention window.
                let fresh = candidate
                    .hash(crypto)
                    .is_ok_and(|hash| self.remember_fork(hash));
                if fresh {
                    sink.emit(SecurityEvent::ForkDetected {
                        account,
                        version: candidate.roster.version,
                    });
                }
            }
            _ => {}
        }
        result
    }

    /// [`Self::effective`], reporting a pending version that matures (S0a A7).
    pub fn effective_with_events(
        &mut self,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> &DeviceRoster {
        if !sink.wants_events() {
            return self.effective(now);
        }
        let before = self.snapshot(crypto);
        self.effective(now);
        self.emit_transitions(&before, crypto, sink);
        &self.current.roster
    }

    /// A conflict is reported only if the conflicting roster is signed by a
    /// signer its parent authorises: version n against version n-1, version
    /// n+1 against version n. Anything else is unauthenticated input.
    fn authenticated_conflict(&self, next: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        let have = self.current.roster.version;
        if next.roster.version == have {
            self.history.last().is_some_and(|parent| {
                next.verify_child(
                    parent,
                    self.history.iter().take(self.history.len() - 1),
                    crypto,
                )
                .is_ok()
            })
        } else if have.checked_add(1) == Some(next.roster.version) {
            next.verify(&self.current.roster, crypto).is_ok()
        } else {
            false
        }
    }

    fn pending_hash(&self, crypto: &impl OpenMlsCrypto) -> Option<[u8; 32]> {
        self.pending
            .as_ref()
            .and_then(|p| p.signed.hash(crypto).ok())
    }

    fn snapshot(&self, crypto: &impl OpenMlsCrypto) -> Snapshot {
        // Before the first timed operation `starts` is empty; the current roster is the baseline.
        let pairs = if self.starts.is_empty() {
            self.current
                .roster
                .devices
                .iter()
                .map(|d| (d.device, d.signature_key.clone()))
                .collect()
        } else {
            self.starts
                .iter()
                .map(|(id, (key, _))| (*id, key.clone()))
                .collect()
        };
        let pending = self.pending_hash(crypto).and_then(|hash| {
            let p = self.pending.as_ref()?;
            Some((hash, p.signed.signer_kind, self.pending_expiry()))
        });
        Snapshot {
            pairs,
            pending,
            history_len: self.history.len(),
        }
    }

    fn emit_transitions(
        &self,
        before: &Snapshot,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) {
        let account = self.current.roster.account;
        if let Some((hash, SignerKind::Recovery, _)) = before.pending {
            // The proposal was installed in this call if it is now current, or if a
            // child applied in the same call already pushed it into history.
            let installed = self
                .history
                .get(before.history_len..)
                .unwrap_or_default()
                .iter()
                .chain(std::iter::once(&self.current))
                .any(|r| r.hash(crypto).ok() == Some(hash));
            if installed {
                sink.emit(SecurityEvent::RecoveryCompleted { account });
            }
        }
        for (device, (key, start)) in &self.starts {
            if before.pairs.contains(&(*device, key.clone())) {
                continue;
            }
            // A new key under a known device ID is a key change and gets a fresh cool-off.
            sink.emit(if before.pairs.iter().any(|(id, _)| id == device) {
                SecurityEvent::DeviceKeyChanged {
                    account,
                    device: *device,
                }
            } else {
                SecurityEvent::DeviceAdded {
                    account,
                    device: *device,
                }
            });
            let until = start.wall.saturating_add(NEW_DEVICE_COOL_OFF_SECS);
            if self
                .clock
                .as_ref()
                .is_some_and(|clock| !clock.current().matured(*start, NEW_DEVICE_COOL_OFF_SECS))
            {
                sink.emit(SecurityEvent::DeviceInCoolOff {
                    account,
                    device: *device,
                    until,
                });
            }
        }
    }

    fn apply_inner(
        &mut self,
        next: SignedRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RosterChange, CoreError> {
        let now = self.advance(now);
        let have = self.current.roster.version;
        let got = next.roster.version;
        if got < have || next == self.current {
            return Err(CoreError::RosterRollback { have, got });
        }
        if got == have {
            return Err(CoreError::RosterFork);
        }
        next.verify_child(&self.current, self.history.iter(), crypto)?;
        let hash = next.hash(crypto)?;
        let delayed = self.is_delayed(&next, now);
        let vetoed = self.vetoes.denied.contains_key(&hash);
        if vetoed && delayed {
            return Err(CoreError::PendingVetoed);
        }
        if next.signer_kind == SignerKind::Recovery && self.recovery_stopped() {
            return Err(CoreError::RecoveryRateLimited);
        }
        if self.applies_at_once(&next) {
            // GOT-42 G4: a recovery under this parent that applies at once. It supersedes only a
            // pending user recovery (S2; reported as cancelled by the event path) and, like a
            // matured recovery, gives the new devices a full cool-off from now.
            self.pending = None;
            self.install(next, now, false);
            self.tenant_install = Some(TenantInstall {
                version: self.current.roster.version,
                installed: now,
                // A held veto of this roster is the "no" to the old messages, and came first.
                denied: vetoed,
            });
            return Ok(RosterChange::Applied);
        }
        if delayed && next.reason == ChangeReason::Expiry {
            let target = next.expiry_target(&self.current.roster)?;
            if let Some((_, key)) = self.vetoes.local.as_ref().filter(|(id, _)| *id == target) {
                let signer = key.upgrade().ok_or(CoreError::NotInRoster)?;
                let message = self.sign_veto(next, &signer, crypto)?;
                return Ok(RosterChange::BroadcastPendingVeto(Box::new(message)));
            }
        }
        if let Some(p) = &self.pending {
            // Equality includes the entire signed proposal, including the signature.
            if p.signed == next {
                return Ok(RosterChange::PendingRecovery {
                    effective_at: p.effective_at,
                });
            }
            if next.roster.removals.is_empty() && next.roster.same_content(&self.current.roster) {
                return Err(CoreError::PendingVetoRequired);
            }
            if delayed
                || (p.signed.signer_key == next.signer_key
                    && p.signed.reason != ChangeReason::Expiry)
            {
                return Err(CoreError::RosterFork);
            }
            self.pending = None;
            self.install(next, now, vetoed);
            return Ok(if vetoed {
                RosterChange::AppliedDespiteVeto
            } else {
                RosterChange::RecoveryCancelled
            });
        }
        if delayed {
            self.check_veto_capacity(false)?;
            let effective_at = now
                .wall
                .checked_add(RECOVERY_DELAY_SECS)
                .ok_or(CoreError::Mls("roster delay timestamp overflow"))?;
            self.pending = Some(Pending {
                signed: next,
                first_seen: now,
                effective_at,
            });
            return Ok(RosterChange::PendingRecovery { effective_at });
        }
        self.install(next, now, vetoed);
        Ok(if vetoed {
            RosterChange::AppliedDespiteVeto
        } else {
            RosterChange::Applied
        })
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn local_errors_are_not_taken_for_an_invalid_list() {
        assert!(is_invalid(&CoreError::RosterBadSignature));
        for local in [
            CoreError::Mls("roster hash failed"),
            CoreError::PendingVetoed,
            CoreError::RecoveryRateLimited,
            CoreError::RecoveryNotYetEffective { at: 1 },
        ] {
            assert!(!is_invalid(&local), "{local:?}");
        }
    }
}

#[cfg(test)]
mod tenant_tests {
    use super::*;
    use crate::device::Device;
    use openmls_libcrux_crypto::Provider;
    use openmls_traits::OpenMlsProvider;

    fn sample(n: u64) -> TimeSample {
        TimeSample {
            wall_secs: n,
            mono_secs: n,
            boot_id: [7; 16],
        }
    }

    fn entry(d: &Device) -> RosterEntry {
        RosterEntry {
            device: d.id,
            signature_key: d.public_key().to_vec(),
            added_at: 1,
        }
    }

    /// The removed devices' retained MLS leaves are tolerated after a tenant-immediate
    /// install exactly as after a matured recovery, and only then.
    #[test]
    fn removed_after_tenant_immediate_install_is_tolerated() {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = || Device::generate(&p, account).unwrap();
        let (a, fresh, user, tenant) = (make(), make(), make(), make());
        let roster = |access| DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: vec![entry(&a)],
            recovery_signers: vec![
                RecoverySigner {
                    kind: RecoverySignerKind::UserRecovery,
                    signature_key: user.public_key().to_vec(),
                    threshold: 1,
                    tenant_policy: None,
                },
                RecoverySigner {
                    kind: RecoverySignerKind::TenantRecovery,
                    signature_key: tenant.public_key().to_vec(),
                    threshold: 1,
                    tenant_policy: Some(TenantRecoveryPolicy {
                        admin_set_version: 0,
                        admin_set_hash: [0; 32],
                        account_access: access,
                        history: TenantHistoryRelease::AfterDelay,
                    }),
                },
            ],
            recovery_seal_key: vec![1; SEAL_LEN],
            tenant_seal_key: Some(vec![2; SEAL_LEN]),
            recovery_mode: RecoveryMode::Escrowed,
            removals: Vec::new(),
        };
        for (access, tolerated) in [
            (TenantAccountAccess::Immediate, true),
            (TenantAccountAccess::Delayed, false),
        ] {
            let g = roster(access).sign(a.signer(), SignerKind::Device).unwrap();
            let mut next = g.roster.clone();
            next.version = 1;
            next.prev = g.hash(p.crypto()).unwrap();
            next.devices = vec![entry(&fresh)];
            next.removals = vec![RemovalSeal::unsealed(&entry(&a))];
            let next = next.sign(tenant.signer(), SignerKind::Recovery).unwrap();
            let mut view = RosterView::genesis(g, p.crypto()).unwrap();
            view.effective(sample(10));
            view.apply(next.clone(), sample(11), p.crypto()).unwrap();
            assert_eq!(view.removed_after_delay(a.id, a.public_key()), tolerated);
            assert_eq!(view.installed_immediately(&next), tolerated);
        }
    }
}
