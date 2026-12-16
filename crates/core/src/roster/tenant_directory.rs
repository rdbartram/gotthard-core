//! Tenant policy and admin set as delivered at enrolment (spec/03 "Delivering the policy and
//! the admin set", S0b T3).
//!
//! The server only carries these objects. The tenant key in the [`TenantEnrolmentAnchor`], which
//! comes with the Setup code, signs the policy, and the policy names the admin set by version
//! and hash. A device copies them into the roster only through a device-signed, delayed change.
use super::*;
use crate::wire::bounded_length;
use crate::{permissions, TenantId};
use std::io::Read;
use tls_codec::{Deserialize, Error};

const SIG_LEN: usize = 64;

/// A tenant's recovery policy signed by its recovery key under `gotthard/v1/tenant-policy`.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct SignedTenantPolicy {
    pub tenant: TenantId,
    /// Starts at 1; 0 is refused.
    pub policy_version: u64,
    pub policy: TenantRecoveryPolicy,
    pub signature: Vec<u8>,
}

impl Deserialize for SignedTenantPolicy {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        let tenant = TenantId::tls_deserialize(r)?;
        let policy_version = u64::tls_deserialize(r)?;
        let policy = TenantRecoveryPolicy::tls_deserialize(r)?;
        let length = bounded_length(r, SIG_LEN).map_err(|_| Error::InvalidInput)?;
        if policy_version == 0 || length != SIG_LEN {
            return Err(Error::InvalidInput);
        }
        let mut signature = [0; SIG_LEN];
        r.read_exact(&mut signature)?;
        Ok(Self {
            tenant,
            policy_version,
            policy,
            signature: signature.to_vec(),
        })
    }
}

impl SignedTenantPolicy {
    /// Sign `policy` with the tenant recovery key. `policy_version` must not be 0.
    pub fn sign(
        tenant: TenantId,
        policy_version: u64,
        policy: TenantRecoveryPolicy,
        tenant_key: &SignatureKeyPair,
    ) -> Result<Self, CoreError> {
        if tenant_key.signature_scheme() != SignatureScheme::ED25519 {
            return Err(CoreError::UnsupportedSuite);
        }
        let mut signed = Self {
            tenant,
            policy_version,
            policy,
            signature: Vec::new(),
        };
        signed.signature = tenant_key
            .sign(&signed.signed_bytes()?)
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(signed)
    }

    /// Verify the signature under `tenant_key` and return the policy.
    pub fn verify(
        &self,
        tenant_key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<&TenantRecoveryPolicy, CoreError> {
        let signed = self.signed_bytes()?;
        if self.signature.len() != SIG_LEN {
            return Err(CoreError::RosterBadSignature);
        }
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                &signed,
                tenant_key,
                &self.signature,
            )
            .map_err(|_| CoreError::RosterBadSignature)?;
        Ok(&self.policy)
    }

    /// SHA-256 of the signed input (`TenantPolicyTBS`).
    pub fn hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        // SHA-256 is the suite hash of the only suite, as for `TenantAdminSet::hash`.
        debug_assert_eq!(crate::GOTTHARD_SUITE.hash_algorithm(), HashType::Sha2_256);
        crypto
            .hash(HashType::Sha2_256, &self.signed_bytes()?)
            .map_err(|_| CoreError::Codec)?
            .try_into()
            .map_err(|_| CoreError::Codec)
    }

    fn signed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.policy_version == 0 {
            return Err(CoreError::Codec);
        }
        let mut bytes = Vec::new();
        append(
            &mut bytes,
            &tls_codec::VLByteSlice(labels::TENANT_POLICY.as_bytes()),
        )?;
        append(&mut bytes, &PROTOCOL_VERSION)?;
        append(&mut bytes, &self.tenant)?;
        append(&mut bytes, &self.policy_version)?;
        append(&mut bytes, &self.policy)?;
        Ok(bytes)
    }
}

/// The tenant's keys as delivered with the Setup code. A different type from
/// [`permissions::TenantAnchor`], which each business space pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantEnrolmentAnchor {
    tenant: TenantId,
    recovery_key: Vec<u8>,
    seal_key: Vec<u8>,
}

impl TenantEnrolmentAnchor {
    /// Applies the roster's own checks for a recovery signer key and a tenant seal key. A bad
    /// key gives `Codec`.
    pub fn new(
        tenant: TenantId,
        recovery_key: Vec<u8>,
        seal_key: Vec<u8>,
    ) -> Result<Self, CoreError> {
        crate::account::check_ed25519_key(&recovery_key)?;
        if seal_key.len() != SEAL_LEN {
            return Err(CoreError::Codec);
        }
        Ok(Self {
            tenant,
            recovery_key,
            seal_key,
        })
    }

    /// The anchor to pin in a new business space: the same tenant and the same signing key.
    pub fn space_anchor(&self) -> permissions::TenantAnchor {
        permissions::TenantAnchor {
            tenant_id: self.tenant.0,
            signature_key: self.recovery_key.clone(),
        }
    }

    /// Tenant, recovery key and seal key, for the tenant's key log entry.
    pub(crate) fn parts(&self) -> (TenantId, &[u8], &[u8]) {
        (self.tenant, &self.recovery_key, &self.seal_key)
    }

    /// Check the policy and the admin set it names against this anchor.
    ///
    /// Any failed check of a signed object gives `TenantSignatureInvalid`. A set other than the
    /// one the policy names, or a missing one, gives `AdminSetMismatch`.
    fn check(
        &self,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<TenantRecoveryPolicy, CoreError> {
        if policy.tenant != self.tenant {
            return Err(CoreError::TenantSignatureInvalid);
        }
        let checked = *policy
            .verify(&self.recovery_key, crypto)
            .map_err(|_| CoreError::TenantSignatureInvalid)?;
        let named = (checked.admin_set_version, checked.admin_set_hash);
        let matches = match set {
            Some(set) => {
                let set = set
                    .verify(&self.recovery_key, crypto)
                    .map_err(|_| CoreError::TenantSignatureInvalid)?;
                // Version 0 means "no admin set", so no real set can use it.
                set.version != 0 && named == (set.version, set.hash(crypto)?)
            }
            None => named == (0, [0; 32]),
        };
        if !matches {
            return Err(CoreError::AdminSetMismatch);
        }
        Ok(checked)
    }

    /// The content of the roster that enrols the account. The caller sets version and parent.
    pub(crate) fn enrol(
        &self,
        current: &DeviceRoster,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<DeviceRoster, CoreError> {
        if tenant_signer(current).is_some() {
            return Err(CoreError::TenantAlreadyEnrolled);
        }
        let policy = self.check(policy, set, crypto)?;
        let mut next = current.clone();
        next.recovery_signers.push(RecoverySigner {
            kind: RecoverySignerKind::TenantRecovery,
            signature_key: self.recovery_key.clone(),
            threshold: 1,
            tenant_policy: Some(policy),
        });
        next.tenant_seal_key = Some(self.seal_key.clone());
        Ok(next)
    }

    /// The content of the roster that changes the policy or the admin set. Never changes a key.
    pub(crate) fn update(
        &self,
        current: &DeviceRoster,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<DeviceRoster, CoreError> {
        let old = tenant_signer(current)
            .filter(|s| s.signature_key == self.recovery_key)
            .and_then(|s| s.tenant_policy)
            .filter(|_| current.tenant_seal_key.as_ref() == Some(&self.seal_key))
            .ok_or(CoreError::TenantSignatureInvalid)?;
        let new = self.check(policy, set, crypto)?;
        if new.admin_set_version < old.admin_set_version
            || (new.admin_set_version == old.admin_set_version
                && new.admin_set_hash != old.admin_set_hash)
        {
            return Err(CoreError::AdminSetRollback);
        }
        if new == old {
            // Nothing to change; a roster with the same content would apply at once.
            return Err(CoreError::Codec);
        }
        let mut next = current.clone();
        for signer in &mut next.recovery_signers {
            if signer.kind == RecoverySignerKind::TenantRecovery {
                signer.tenant_policy = Some(new);
            }
        }
        Ok(next)
    }
}

fn tenant_signer(roster: &DeviceRoster) -> Option<&RecoverySigner> {
    roster
        .recovery_signers
        .iter()
        .find(|s| s.kind == RecoverySignerKind::TenantRecovery)
}
