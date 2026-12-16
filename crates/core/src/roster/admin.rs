//! Business admin approvals of a tenant recovery (spec/03 "Business recovery policy",
//! GOT-42 G4, T11).
//!
//! An `AdminApproval` is signed by an admin **device** key under its own label,
//! `gotthard/v1/admin-approval`, so it never shares the roster signing domain and can never
//! verify as a roster. It is checked against a `SignedTenantAdminSet`: the admin list signed by
//! the tenant recovery key under the same label with a distinct struct tag, so the server cannot
//! add an admin. Its transport, rotation and key-transparency entry belong to S0b.
use super::*;
use crate::wire::bounded_length;
use std::io::Read;
use tls_codec::{Deserialize, Error};

/// Upper bound on entries in a tenant admin set.
pub const MAX_TENANT_ADMINS: usize = 64;

const KEY_LEN: usize = 32;
const SIG_LEN: usize = 64;
/// One encoded `TenantAdmin`: account, device, and the key with its one-byte length.
const ADMIN_LEN: usize = 32 + 16 + 1 + KEY_LEN;

/// Struct tag of a signed admin set, right after the label. An `AdminApprovalTBS` starts with
/// its `uint16 version`, whose first byte is 0, so the two signed inputs never coincide.
pub const ADMIN_SET_TAG: u8 = 1;

/// One admin device: the admin's account, the device and its signature key.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct TenantAdmin {
    pub account: AccountId,
    pub device: DeviceId,
    pub signature_key: Vec<u8>,
}

/// The tenant's admin accounts and their device keys at one version.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct TenantAdminSet {
    pub version: u64,
    pub admins: Vec<TenantAdmin>,
}

impl TenantAdminSet {
    /// Reject a set that could let one key or device count for two admin accounts.
    ///
    /// Fails with `Codec` if it is empty or too large, a key is not 32 bytes, a device is
    /// listed twice, or a signature key is listed twice (under one account or two).
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.admins.is_empty() || self.admins.len() > MAX_TENANT_ADMINS {
            return Err(CoreError::Codec);
        }
        let mut devices = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for a in &self.admins {
            if a.signature_key.len() != KEY_LEN
                || !devices.insert(a.device)
                || !keys.insert(a.signature_key.as_slice())
            {
                return Err(CoreError::Codec);
            }
        }
        Ok(())
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut bytes = Vec::new();
        append(
            &mut bytes,
            &tls_codec::VLByteSlice(labels::ADMIN_APPROVAL.as_bytes()),
        )?;
        append(&mut bytes, &ADMIN_SET_TAG)?;
        append(&mut bytes, &PROTOCOL_VERSION)?;
        append(&mut bytes, self)?;
        Ok(bytes)
    }

    /// SHA-256 of the set's signed input (`TenantAdminSetTBS`): the value a device-signed
    /// roster's tenant policy names in `admin_set_hash`.
    pub fn hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        // SHA-256 is the suite hash of the only suite (T11b n1 ruling); a second suite must
        // revisit this binding.
        debug_assert_eq!(crate::GOTTHARD_SUITE.hash_algorithm(), HashType::Sha2_256);
        crypto
            .hash(HashType::Sha2_256, &self.signed_bytes()?)
            .map_err(|_| CoreError::Codec)?
            .try_into()
            .map_err(|_| CoreError::Codec)
    }

    fn key_of(&self, account: AccountId, device: DeviceId) -> Option<&[u8]> {
        self.admins
            .iter()
            .find(|a| a.account == account && a.device == device)
            .map(|a| a.signature_key.as_slice())
    }
}

/// An admin set signed by the tenant recovery key (spec/03 "The admin set").
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct SignedTenantAdminSet {
    pub set: TenantAdminSet,
    pub signature: Vec<u8>,
}

/// Bounded, and refuses a set that [`TenantAdminSet::validate`] refuses.
impl Deserialize for SignedTenantAdminSet {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        let version = u64::tls_deserialize(r)?;
        let length =
            bounded_length(r, MAX_TENANT_ADMINS * ADMIN_LEN).map_err(|_| Error::InvalidInput)?;
        if length % ADMIN_LEN != 0 {
            return Err(Error::InvalidInput);
        }
        let mut admins = Vec::with_capacity(length / ADMIN_LEN);
        for _ in 0..length / ADMIN_LEN {
            admins.push(TenantAdmin {
                account: AccountId::tls_deserialize(r)?,
                device: DeviceId::tls_deserialize(r)?,
                signature_key: read_exactly::<KEY_LEN>(r)?,
            });
        }
        let set = TenantAdminSet { version, admins };
        set.validate().map_err(|_| Error::InvalidInput)?;
        let signature = read_exactly::<SIG_LEN>(r)?;
        Ok(Self { set, signature })
    }
}

/// A vector of exactly `N` bytes.
fn read_exactly<const N: usize>(r: &mut impl Read) -> Result<Vec<u8>, Error> {
    if bounded_length(r, N).map_err(|_| Error::InvalidInput)? != N {
        return Err(Error::InvalidInput);
    }
    let mut bytes = [0; N];
    r.read_exact(&mut bytes)?;
    Ok(bytes.to_vec())
}

impl SignedTenantAdminSet {
    /// Sign `set` with the tenant recovery key. The set must be valid.
    pub fn sign(set: TenantAdminSet, tenant_key: &SignatureKeyPair) -> Result<Self, CoreError> {
        if tenant_key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        set.validate()?;
        let signature = tenant_key
            .sign(&set.signed_bytes()?)
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(Self { set, signature })
    }

    /// Verify the set's shape and its signature under `tenant_key`, the parent roster's
    /// `tenant_recovery` signer key, and return the set.
    pub fn verify(
        &self,
        tenant_key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<&TenantAdminSet, CoreError> {
        self.set.validate()?;
        if self.signature.len() != SIG_LEN {
            return Err(CoreError::RosterBadSignature);
        }
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                &self.set.signed_bytes()?,
                tenant_key,
                &self.signature,
            )
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(&self.set)
    }
}

/// The signed fields of an approval. The label is not carried on the wire; it prefixes the
/// signed bytes.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct AdminApprovalTbs {
    pub version: u16,
    /// The account being recovered.
    pub account_id: AccountId,
    /// `RosterHash` of the tenant-signed roster `n + 1`.
    pub roster_hash: [u8; 32],
    /// The admin set version the approval is checked against.
    pub admin_set_version: u64,
    pub admin_account: AccountId,
    pub admin_device: DeviceId,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct AdminApproval {
    pub tbs: AdminApprovalTbs,
    pub signature: Vec<u8>,
}

impl Deserialize for AdminApproval {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        let tbs = AdminApprovalTbs::tls_deserialize(r)?;
        if bounded_length(r, SIG_LEN)? != SIG_LEN {
            return Err(Error::InvalidInput);
        }
        let mut signature = [0; SIG_LEN];
        r.read_exact(&mut signature)?;
        Ok(Self {
            tbs,
            signature: signature.to_vec(),
        })
    }
}

impl AdminApprovalTbs {
    fn signed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut bytes = Vec::new();
        append(
            &mut bytes,
            &tls_codec::VLByteSlice(labels::ADMIN_APPROVAL.as_bytes()),
        )?;
        append(&mut bytes, self)?;
        Ok(bytes)
    }
}

impl AdminApproval {
    /// Sign an approval of the tenant-signed roster `roster_hash` for `account`.
    pub fn sign(
        account: AccountId,
        roster_hash: [u8; 32],
        admin_set_version: u64,
        admin_account: AccountId,
        admin_device: DeviceId,
        key: &SignatureKeyPair,
    ) -> Result<Self, CoreError> {
        if key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        let tbs = AdminApprovalTbs {
            version: PROTOCOL_VERSION,
            account_id: account,
            roster_hash,
            admin_set_version,
            admin_account,
            admin_device,
        };
        let signature = key
            .sign(&tbs.signed_bytes()?)
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(Self { tbs, signature })
    }

    /// Verify the approval for `account` and `roster_hash` against `set`, and return the
    /// approving admin account.
    ///
    /// Fails if the version, account, roster hash or set version differ, if the set does not
    /// list `(admin_account, admin_device)` (`RosterUnauthorisedSigner`), or if the signature
    /// does not verify under that listed key (`RosterBadSignature`).
    pub fn verify(
        &self,
        account: AccountId,
        roster_hash: [u8; 32],
        set: &TenantAdminSet,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<AccountId, CoreError> {
        let tbs = &self.tbs;
        check_version(tbs.version)?;
        if tbs.account_id != account || tbs.roster_hash != roster_hash {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        if tbs.admin_set_version != set.version {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        let key = set
            .key_of(tbs.admin_account, tbs.admin_device)
            .ok_or(CoreError::RosterUnauthorisedSigner)?;
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                &tbs.signed_bytes()?,
                key,
                &self.signature,
            )
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(tbs.admin_account)
    }
}

/// The approvals a release may use: the tenant-signed admin set and the approvals the server
/// holds.
#[derive(Clone, Copy, Debug)]
pub struct EscrowApprovals<'a> {
    pub admin_set: &'a SignedTenantAdminSet,
    pub approvals: &'a [AdminApproval],
}

/// Count the distinct admin **accounts** with a valid approval of `roster_hash`.
///
/// The set must verify under `tenant_key` (the parent's tenant recovery key) first; a set that
/// does not, or is malformed, counts nothing. An approval by a device whose key is `tenant_key`
/// never counts. Invalid approvals are skipped, not treated as blocking.
pub(crate) fn distinct_admin_approvals(
    account: AccountId,
    roster_hash: [u8; 32],
    signer: &RecoverySigner,
    given: EscrowApprovals<'_>,
    crypto: &impl OpenMlsCrypto,
) -> Result<usize, CoreError> {
    limits::history_walk(given.approvals.len())?;
    let tenant_key = signer.signature_key.as_slice();
    let Ok(set) = given.admin_set.verify(tenant_key, crypto) else {
        return Ok(0);
    };
    // I1 (T11b r1): only the set the device-signed parent names counts, so the tenant key
    // alone cannot add an admin.
    let Some(policy) = signer.tenant_policy else {
        return Ok(0);
    };
    if policy.admin_set_version != set.version || policy.admin_set_hash != set.hash(crypto)? {
        return Ok(0);
    }
    let mut approvers = BTreeSet::new();
    for approval in given.approvals {
        let tbs = &approval.tbs;
        if set.key_of(tbs.admin_account, tbs.admin_device) == Some(tenant_key) {
            continue;
        }
        if let Ok(admin) = approval.verify(account, roster_hash, set, crypto) {
            approvers.insert(admin);
        }
    }
    Ok(approvers.len())
}

impl RosterView {
    /// Veto the history release of a tenant-signed roster that this device's view installed
    /// at once (spec/03: the person's remaining devices can veto the 72-hour history wait).
    ///
    /// Account access stays with `D'`; the returned message only makes the server refuse the
    /// tenant escrow share. `signer_device` must be a device of the roster's parent.
    pub fn deny_tenant_history(
        &self,
        roster_hash: [u8; 32],
        signer_device: DeviceId,
        signer: &SignatureKeyPair,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<PendingVetoMessage, CoreError> {
        let installed = self
            .history()
            .find(|r| r.hash(crypto).ok() == Some(roster_hash))
            .ok_or(CoreError::NoPendingProposal)?;
        if !self.installed_immediately(installed) {
            return Err(CoreError::NoPendingProposal);
        }
        let parent_version = installed
            .roster
            .version
            .checked_sub(1)
            .ok_or(CoreError::RosterChainMissing)?;
        let parent = self
            .effective_version(parent_version)
            .ok_or(CoreError::RosterChainMissing)?;
        let listed = parent
            .roster
            .devices
            .iter()
            .any(|d| d.device == signer_device && d.signature_key == signer.public());
        if !listed {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        let message = PendingVetoMessage {
            proposal: installed.clone(),
            veto: PendingVeto::with_key(roster_hash, signer_device, signer)?,
        };
        // T6: removal seals are checked against the parent's own ancestors.
        let ancestors = self
            .history
            .iter()
            .filter(|r| r.roster.version < parent_version);
        message.verify(parent, ancestors, crypto)?;
        Ok(message)
    }
}

impl RosterView {
    /// Record a parent device's [`RosterView::deny_tenant_history`] for the tenant roster this
    /// view installed at once. The message must name that roster and verify against its
    /// parent. It does not undo account access; it blocks the tenant history gate.
    pub fn receive_tenant_history_deny(
        &mut self,
        message: &PendingVetoMessage,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let install = self.tenant_install.ok_or(CoreError::NoPendingProposal)?;
        let installed = self
            .effective_version(install.version)
            .ok_or(CoreError::NoPendingProposal)?;
        if installed != &message.proposal || installed.hash(crypto)? != message.veto.proposal_hash {
            return Err(CoreError::NoPendingProposal);
        }
        let parent_version = install
            .version
            .checked_sub(1)
            .ok_or(CoreError::RosterChainMissing)?;
        let parent = self
            .effective_version(parent_version)
            .ok_or(CoreError::RosterChainMissing)?;
        let ancestors = self
            .history
            .iter()
            .filter(|r| r.roster.version < parent_version);
        message.verify(parent, ancestors, crypto)?;
        if let Some(t) = self.tenant_install.as_mut() {
            t.denied = true;
        }
        Ok(())
    }

    /// The client gate for the tenant history tier (GOT-42 T11b, spec/03).
    ///
    /// In order:
    /// - the roster named by `roster_hash` still pending here: `RecoveryNotYetEffective`;
    /// - not held by this view as an account `account` roster signed by its parent's
    ///   `tenant_recovery` signer: `RecoveryKeyMismatch`;
    /// - installed after the 72-hour delay: only if this view's own timer promoted it;
    /// - installed at once: a recorded history deny gives `PendingVetoed`; otherwise it opens
    ///   72 h after this view's install on both clocks, or earlier under the parent's
    ///   `two_admins_immediate` with two distinct admin accounts approving against the
    ///   tenant-signed admin set. A view without its install observation refuses.
    pub fn check_tenant_history(
        &mut self,
        account: AccountId,
        roster_hash: [u8; 32],
        now: TimeSample,
        approvals: Option<EscrowApprovals<'_>>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let obs = self.advance(now);
        if let Some((pending, at)) = self.pending() {
            if pending.hash(crypto)? == roster_hash {
                return Err(CoreError::RecoveryNotYetEffective { at });
            }
        }
        let mut found = None;
        let mut previous: Option<&SignedRoster> = None;
        for r in self.history() {
            if r.hash(crypto)? == roster_hash {
                found = previous.map(|p| (p, r));
                break;
            }
            previous = Some(r);
        }
        let (parent, roster) = found.ok_or(CoreError::RecoveryKeyMismatch)?;
        if roster.roster.account != account || roster.signer_kind != SignerKind::Recovery {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        let signer = parent
            .roster
            .recovery_signers
            .iter()
            .find(|s| s.signature_key == roster.signer_key)
            .ok_or(CoreError::RecoveryKeyMismatch)?;
        if signer.kind != RecoverySignerKind::TenantRecovery {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        let version = roster.roster.version;
        if !self.installed_immediately(roster) {
            // A delayed tenant recovery: effective here only after this view's own 72 h.
            return if self.matured_versions.contains(&version) {
                Ok(())
            } else {
                Err(CoreError::RecoveryKeyMismatch)
            };
        }
        let install = self
            .tenant_install
            .filter(|t| t.version == version)
            .ok_or(CoreError::RecoveryKeyMismatch)?;
        if install.denied {
            return Err(CoreError::PendingVetoed);
        }
        if obs.matured(install.installed, RECOVERY_DELAY_SECS) {
            return Ok(());
        }
        let two_admins = signer.tenant_policy.map(|p| p.history)
            == Some(TenantHistoryRelease::TwoAdminsImmediate);
        if let (true, Some(given)) = (two_admins, approvals) {
            if distinct_admin_approvals(account, roster_hash, signer, given, crypto)? >= 2 {
                return Ok(());
            }
        }
        Err(CoreError::RecoveryNotYetEffective {
            at: install.installed.wall.saturating_add(RECOVERY_DELAY_SECS),
        })
    }
}
