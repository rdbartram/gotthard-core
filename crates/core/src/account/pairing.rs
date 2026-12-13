//! Spec 02 Q2.12. Only the offer crosses the in-person channel.
use super::{check_package, encode, mls};
use crate::{decode_exact, labels, AccountId, CoreError, GOTTHARD_SUITE, PROTOCOL_VERSION};
use openmls::prelude::*;
use tls_codec::Serialize as _;
use zeroize::Zeroizing;

mod printable;

pub struct PairingOffer {
    pub account: AccountId,
    pub request_id: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Direction {
    Package = 1,
    Confirmation = 2,
}

#[derive(TlsSerialize, TlsSize)]
struct PairingInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account: AccountId,
    request_id: [u8; 32],
}

#[derive(TlsSerialize, TlsSize)]
struct PairingAad {
    version: u16,
    account: AccountId,
    request_id: [u8; 32],
    direction: u8,
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
pub(super) struct Confirmation {
    pub tip: [u8; 32],
    pub group_id: [u8; 32],
    pub welcome_hash: [u8; 32],
}

pub(super) fn welcome_hash(
    crypto: &impl OpenMlsCrypto,
    welcome: &[u8],
) -> Result<[u8; 32], CoreError> {
    crate::limits::wire(welcome.len())?;
    let mut input = encode(&VLByteSlice(labels::PAIRING_CODE.as_bytes()))?;
    input.extend(PROTOCOL_VERSION.to_be_bytes());
    VLByteSlice(welcome)
        .tls_serialize(&mut input)
        .map_err(|_| CoreError::Codec)?;
    crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
        .map_err(mls)?
        .try_into()
        .map_err(|_| CoreError::Codec)
}

impl PairingOffer {
    pub(super) fn new(p: &impl OpenMlsProvider, account: AccountId) -> Result<Self, CoreError> {
        Ok(Self {
            account,
            request_id: p.rand().random_array().map_err(mls)?,
            secret: Zeroizing::new(p.rand().random_array().map_err(mls)?),
        })
    }

    /// Fixed-width TLS fields. Treat the returned bytes as a secret.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(96));
        out.extend_from_slice(&self.account.0);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(self.secret.as_slice());
        out
    }

    /// Only accept bytes received directly from the approving device.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        crate::limits::wire(bytes.len())?;
        let (account, rest) = bytes.split_at_checked(32).ok_or(CoreError::Codec)?;
        let (request, secret) = rest.split_at_checked(32).ok_or(CoreError::Codec)?;
        Ok(Self {
            account: decode_exact(account)?,
            request_id: decode_exact(request)?,
            secret: Zeroizing::new(decode_exact(secret)?),
        })
    }

    fn key(&self, p: &impl OpenMlsProvider) -> Result<SecretVLBytes, CoreError> {
        let info = PairingInfo {
            label: VLByteSlice(labels::PAIRING_CODE.as_bytes()),
            version: PROTOCOL_VERSION,
            account: self.account,
            request_id: self.request_id,
        };
        p.crypto()
            .hkdf_expand(
                GOTTHARD_SUITE.hash_algorithm(),
                self.secret.as_slice(),
                &encode(&info)?,
                GOTTHARD_SUITE.aead_key_length(),
            )
            .map_err(mls)
    }

    fn aad(&self, direction: Direction) -> Result<Vec<u8>, CoreError> {
        encode(&PairingAad {
            version: PROTOCOL_VERSION,
            account: self.account,
            request_id: self.request_id,
            direction: direction as u8,
        })
    }

    fn seal(
        &self,
        p: &impl OpenMlsProvider,
        direction: Direction,
        data: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        crate::limits::wire(data.len().saturating_add(
            GOTTHARD_SUITE.aead_nonce_length() + GOTTHARD_SUITE.aead_algorithm().tag_size(),
        ))?;
        let mut nonce = p
            .rand()
            .random_vec(GOTTHARD_SUITE.aead_nonce_length())
            .map_err(mls)?;
        let ciphertext = p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                self.key(p)?.as_slice(),
                data,
                &nonce,
                &self.aad(direction)?,
            )
            .map_err(mls)?;
        nonce.extend(ciphertext);
        Ok(nonce)
    }

    fn open(
        &self,
        p: &impl OpenMlsProvider,
        direction: Direction,
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        crate::limits::wire(data.len())?;
        let (nonce, ciphertext) = data
            .split_at_checked(GOTTHARD_SUITE.aead_nonce_length())
            .ok_or(CoreError::PairingCodeMismatch)?;
        if ciphertext.len() < GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(CoreError::PairingCodeMismatch);
        }
        p.crypto()
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                self.key(p)?.as_slice(),
                ciphertext,
                nonce,
                &self.aad(direction)?,
            )
            .map(Zeroizing::new)
            .map_err(|_| CoreError::PairingCodeMismatch)
    }

    pub(super) fn open_package(
        &self,
        p: &impl OpenMlsProvider,
        sealed: &[u8],
    ) -> Result<KeyPackage, CoreError> {
        let bytes = self.open(p, Direction::Package, sealed)?;
        let kp = decode_exact::<KeyPackageIn>(&bytes)?
            .validate(p.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| CoreError::PairingCodeMismatch)?;
        check_package(&kp)?;
        Ok(kp)
    }

    pub(super) fn confirm(
        &self,
        p: &impl OpenMlsProvider,
        confirmation: &Confirmation,
    ) -> Result<Vec<u8>, CoreError> {
        self.seal(p, Direction::Confirmation, &encode(confirmation)?)
    }

    pub(super) fn open_confirmation(
        &self,
        p: &impl OpenMlsProvider,
        sealed: &[u8],
    ) -> Result<Confirmation, CoreError> {
        decode_exact(&self.open(p, Direction::Confirmation, sealed)?)
    }
}

pub fn seal_key_package(
    p: &impl OpenMlsProvider,
    offer: &PairingOffer,
    kp: &KeyPackage,
) -> Result<Vec<u8>, CoreError> {
    check_package(kp)?;
    offer.seal(p, Direction::Package, &encode(kp)?)
}
