//! Provider-generated Ed25519 device identity and MLS credentials.
use crate::{AccountId, CoreError, DeviceId, GOTTHARD_SUITE};
use openmls::prelude::{
    BasicCredential, Credential, CredentialType, CredentialWithKey, KeyPackage,
};
use openmls_libcrux_crypto::CryptoProvider;
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme, OpenMlsProvider};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Ed25519 identity used by both MLS and Gotthard roster signatures.
pub struct SignatureKeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
    crypto: CryptoProvider,
}

impl SignatureKeyPair {
    /// Import the existing 32-byte Ed25519 seed and public key encodings.
    pub fn from_raw(seed: &[u8], public: &[u8]) -> Result<Self, CoreError> {
        if seed.len() != 32 {
            return Err(CoreError::Codec);
        }
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(seed);
        Ok(Self {
            secret,
            public: public.try_into().map_err(|_| CoreError::Codec)?,
            crypto: CryptoProvider::new()
                .map_err(|_| CoreError::Mls("signing provider initialization failed"))?,
        })
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn to_public_vec(&self) -> Vec<u8> {
        self.public.to_vec()
    }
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

pub struct Device {
    pub id: DeviceId,
    pub account: AccountId,
    signer: Arc<SignatureKeyPair>,
}

impl Device {
    pub fn generate(p: &impl OpenMlsProvider, account: AccountId) -> Result<Self, CoreError> {
        let id = DeviceId::random(p.rand())?;
        let (secret, public) = p
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|_| CoreError::Mls("device key generation failed"))?;
        let secret = Zeroizing::new(secret);
        let signer = SignatureKeyPair::from_raw(&secret, &public)?;
        Ok(Self {
            id,
            account,
            signer: Arc::new(signer),
        })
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
