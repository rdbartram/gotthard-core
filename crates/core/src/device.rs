//! Provider-generated Ed25519 device identity and MLS credentials.
use crate::{AccountId, CoreError, DeviceId, TimeSample, GOTTHARD_SUITE};
use openmls::prelude::{
    BasicCredential, Credential, CredentialType, CredentialWithKey, KeyPackage, KeyPackageBundle,
    KeyPackageRef,
};
use openmls::treesync::LeafNodeSource;
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::storage::StorageProvider;
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme, OpenMlsProvider};
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use zeroize::Zeroizing;

/// Ed25519 identity used by both MLS and Gotthard roster signatures.
pub struct SignatureKeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    crypto: &'static CryptoProvider,
}

impl SignatureKeyPair {
    pub(crate) fn from_raw(
        seed: &[u8],
        public: &[u8],
        verifier: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| CoreError::SigningKeyMismatch)?;
        crate::account::check_ed25519_key(public).map_err(|_| CoreError::SigningKeyMismatch)?;
        let public: [u8; 32] = public
            .try_into()
            .map_err(|_| CoreError::SigningKeyMismatch)?;
        let crypto = signing_provider()?;
        let message = crate::labels::RECOVERY_BIND.as_bytes();
        let proof = crypto
            .sign(SignatureScheme::ED25519, message, seed)
            .map_err(|_| CoreError::Mls("signer binding failed"))?;
        verifier
            .verify_signature(SignatureScheme::ED25519, message, &public, &proof)
            .map_err(|_| CoreError::SigningKeyMismatch)?;
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(seed);
        Ok(Self {
            secret,
            public,
            crypto,
        })
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn to_public_vec(&self) -> Vec<u8> {
        self.public.to_vec()
    }
}

// MLS passes no provider to Signer::sign. All identities use the same libcrux
// signing provider, including for the proof checked at import.
fn signing_provider() -> Result<&'static CryptoProvider, CoreError> {
    static PROVIDER: OnceLock<CryptoProvider> = OnceLock::new();
    if let Some(provider) = PROVIDER.get() {
        return Ok(provider);
    }
    // A failed entropy read leaves the cell available for a later retry.
    let provider = CryptoProvider::new()
        .map_err(|_| CoreError::Mls("signing provider initialization failed"))?;
    Ok(PROVIDER.get_or_init(|| provider))
}

impl Signer for SignatureKeyPair {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.crypto
            .sign(self.signature_scheme(), payload, self.secret.as_slice())
            .map_err(|_| SignerError::SigningError)
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// Lock order: MLS storage first, then this table. Never read or write MLS
/// storage, or start a transaction on it, while holding the table. The account's
/// authored index may be held across a merge: that takes `&mut Account`, and only
/// `&Account` ever takes the index after the table.
pub(crate) type LocalTable = std::sync::Weak<std::sync::Mutex<crate::store::lineage::LineageTable>>;

/// This device's identity and signing key.
///
/// Create or restore the [`Account`](crate::account::Account) before creating or
/// joining spaces with the same `Device`, and keep it alive. Without it an admission
/// is refused. Admissions register with the account bound last.
/// Keep one live `Account` per `Device`: a second one takes over registration.
/// If the second one is dropped, the next admission is refused although the first is alive.
/// If it stays, spaces joined since then can't be upgraded after a restart. So a trial
/// restore needs its own `Device`.
pub struct Device {
    // Admissions through this device register with its current account. A
    // restored account replaces this link without retaining the previous one.
    lineage: std::sync::Mutex<LocalTable>,
    pub id: DeviceId,
    pub account: AccountId,
    signer: Arc<SignatureKeyPair>,
}

impl Device {
    pub(crate) fn bind_lineage(
        &self,
        table: crate::store::lineage::LineageTable,
    ) -> Arc<std::sync::Mutex<crate::store::lineage::LineageTable>> {
        let shared = Arc::new(std::sync::Mutex::new(table));
        *self.lineage.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&shared);
        shared
    }
    pub(crate) fn local_table(&self) -> LocalTable {
        self.lineage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn generate(p: &impl OpenMlsProvider, account: AccountId) -> Result<Self, CoreError> {
        let id = DeviceId::random(p.rand())?;
        let (secret, public) = p
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|_| CoreError::Mls("device key generation failed"))?;
        let secret = Zeroizing::new(secret);
        let signer = SignatureKeyPair::from_raw(&secret, &public, p.crypto())?;
        Ok(Self {
            id,
            account,
            lineage: Default::default(),
            signer: Arc::new(signer),
        })
    }

    /// The same device for a second, trial restore that must not take over registration.
    #[cfg(test)]
    pub(crate) fn twin(&self) -> Self {
        Self {
            id: self.id,
            account: self.account,
            lineage: Default::default(),
            signer: self.signer.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture_device(
        account: AccountId,
        id: DeviceId,
        signer: SignatureKeyPair,
    ) -> Self {
        Self {
            account,
            id,
            lineage: Default::default(),
            signer: Arc::new(signer),
        }
    }

    pub fn public_key(&self) -> &[u8] {
        self.signer.public()
    }

    pub fn signer(&self) -> &SignatureKeyPair {
        &self.signer
    }

    pub(crate) fn shared_signer(&self) -> Arc<SignatureKeyPair> {
        Arc::clone(&self.signer)
    }

    pub fn credential_with_key(&self) -> CredentialWithKey {
        // Both identifiers have fixed widths in TLS.
        let identity = [self.account.0.as_slice(), self.id.0.as_slice()].concat();
        CredentialWithKey {
            credential: BasicCredential::new(identity).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    pub fn key_package(&self, p: &impl OpenMlsProvider) -> Result<KeyPackage, CoreError> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(crate::space::capabilities())
            .build(GOTTHARD_SUITE, p, self.signer(), self.credential_with_key())
            .map_err(|_| CoreError::Mls("key package creation failed"))?;
        Ok(bundle.key_package().clone())
    }

    /// Delete unused key-package bundles belonging to this device whose lifetime ended at least
    /// `KEY_PACKAGE_DELETE_GRACE_SECS` before `now.wall_secs`.
    ///
    /// Pass **this device's own local wall clock** in `now` (never the server's clock); unlike
    /// two-clock waits, this check uses `now.wall_secs` alone. Do not call this concurrently while
    /// an invitation (`Space::join` or `Account::join`) is in progress, because welcome staging
    /// removes the package and restores it on refusal.
    ///
    /// Consumed packages (already used to join a group) are no longer in key-package storage and
    /// are returned in `absent`; joined group keys and this device's signature key are never
    /// touched.
    ///
    /// Rules for the app's `candidates` list and server sync:
    /// 1. Save each `KeyPackageRef` to the app's list and then the device state, both **before**
    ///    publishing the package.
    /// 2. After each call: save a new device snapshot, then withdraw the packages in `deleted`
    ///    **and** `absent` from the delivery server, and only then drop them from the list. After a
    ///    crash or while offline, keep the names and repeat the call.
    /// 3. Any package missing from `candidates` keeps its private keys indefinitely, with no
    ///    warning from the core.
    /// 4. Because OpenMLS's `StorageProvider` cannot list packages, a lost list must be rebuilt by
    ///    the platform enumerating its own storage backend (refs fetched from the server are also
    ///    safe to pass because only this device's own expired packages are deleted, though the
    ///    server may omit entries).
    /// 5. Without the withdrawal, honest members keep claiming deleted packages that are still
    ///    valid for them.
    pub fn prune_expired_key_packages(
        &self,
        p: &impl OpenMlsProvider,
        candidates: &[KeyPackageRef],
        now: TimeSample,
    ) -> Result<PrunedKeyPackages, CoreError> {
        let mut out = PrunedKeyPackages::default();
        let mut seen = BTreeSet::new();
        for hash_ref in candidates {
            if !seen.insert(hash_ref.as_slice()) {
                continue;
            }
            let Some(bundle) = p
                .storage()
                .key_package::<KeyPackageRef, KeyPackageBundle>(hash_ref)
                .map_err(|_| CoreError::Mls("key package lookup failed"))?
            else {
                out.absent.push(hash_ref.clone());
                continue;
            };
            let leaf = bundle.key_package().leaf_node();
            if leaf.signature_key().as_slice() != self.public_key() {
                continue;
            }
            let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source() else {
                continue;
            };
            if now.wall_secs
                >= lifetime
                    .not_after()
                    .saturating_add(crate::KEY_PACKAGE_DELETE_GRACE_SECS)
            {
                p.storage()
                    .delete_key_package(hash_ref)
                    .map_err(|_| CoreError::Mls("key package deletion failed"))?;
                out.deleted.push(hash_ref.clone());
            }
        }
        Ok(out)
    }
}

/// Outcome of [`Device::prune_expired_key_packages`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PrunedKeyPackages {
    /// Unused expired packages deleted from MLS key-package storage in this call.
    pub deleted: Vec<KeyPackageRef>,
    /// Candidate references no longer in MLS key-package storage (already joined or pruned).
    pub absent: Vec<KeyPackageRef>,
}

pub fn identity_of(c: &Credential) -> Result<(AccountId, DeviceId), CoreError> {
    crate::limits::wire(c.serialized_content().len())?;
    if c.credential_type() != CredentialType::Basic {
        return Err(CoreError::Codec);
    }
    let (account, device) = c
        .serialized_content()
        .split_at_checked(32)
        .ok_or(CoreError::Codec)?;
    Ok((
        AccountId(account.try_into().map_err(|_| CoreError::Codec)?),
        DeviceId(device.try_into().map_err(|_| CoreError::Codec)?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::Provider;

    #[test]
    fn signer_import_rejects_an_unrelated_public_key() {
        let p = Provider::new().unwrap();
        let (seed, public) = p
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .unwrap();
        let seed = Zeroizing::new(seed);
        let (other_seed, other_public) = p
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .unwrap();
        let other_seed = Zeroizing::new(other_seed);
        assert!(matches!(
            SignatureKeyPair::from_raw(&seed, &other_public, p.crypto()),
            Err(CoreError::SigningKeyMismatch)
        ));
        let first = SignatureKeyPair::from_raw(&seed, &public, p.crypto()).unwrap();
        let other = SignatureKeyPair::from_raw(&other_seed, &other_public, p.crypto()).unwrap();
        assert!(std::ptr::eq(first.crypto, other.crypto));
    }

    #[test]
    fn owner_veto_must_verify_before_it_cancels_locally() {
        use crate::kat_support::{identity::Identity, unhex, Vectors};
        use crate::roster::{RosterView, SignedRoster};
        use crate::{decode_exact, TimeSample, VecSink};

        let p = Provider::new().unwrap();
        let fields = Vectors::read("roster_sign", true);
        let roster = |field: &str| -> SignedRoster {
            decode_exact(&unhex(&fields[&("expiry_proposal".into(), field.into())])).unwrap()
        };
        let mut view = RosterView::genesis(roster("parent"), p.crypto()).unwrap();
        let proposal = roster("wire");
        let now = TimeSample {
            wall_secs: 1_700_000_000,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        view.apply(proposal.clone(), now, p.crypto()).unwrap();

        // Simulate a corrupted owner signer only inside this unit test.
        let mut signer = Identity::new().signer;
        signer.secret[0] ^= 1;
        assert_eq!(
            view.deny_pending(
                proposal.hash(p.crypto()).unwrap(),
                &signer,
                now,
                p.crypto(),
                &mut VecSink::default()
            ),
            Err(CoreError::RosterBadSignature)
        );
        assert_eq!(view.pending().unwrap().0, &proposal);
        assert_eq!(view.pending_vetoes().count(), 0);
    }
}
