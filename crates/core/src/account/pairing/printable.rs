//! GP1 is a bearer secret. Never log the printed text or the QR payload.
use super::PairingOffer;
use crate::{crockford, CoreError};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, types::HashType, OpenMlsProvider};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const BODY_LEN: usize = 1 + 96;
const RAW_LEN: usize = BODY_LEN + 2;

fn checksum(body: &[u8]) -> Result<[u8; 2], CoreError> {
    let p = Provider::new().map_err(|_| CoreError::Mls("pairing provider unavailable".into()))?;
    let digest = Zeroizing::new(
        p.crypto()
            .hash(HashType::Sha2_256, body)
            .map_err(|_| CoreError::Mls("pairing checksum failed".into()))?,
    );
    let [a, b, ..] = digest.as_slice() else {
        return Err(CoreError::Codec);
    };
    Ok([*a, *b])
}

impl PairingOffer {
    /// Uppercase GP1 text, also the exact QR alphanumeric payload.
    pub fn to_printable(&self) -> Result<Zeroizing<String>, CoreError> {
        let mut raw = Zeroizing::new(Vec::with_capacity(RAW_LEN));
        raw.push(VERSION);
        raw.extend_from_slice(&self.to_bytes());
        let check = checksum(&raw)?;
        raw.extend_from_slice(&check);
        crockford::encode("GP1", &raw)
    }

    /// Decode an offer received in person. The checksum detects transcription
    /// errors and provides no authentication of the offer's source.
    pub fn from_printable(input: &str) -> Result<Self, CoreError> {
        crate::limits::wire(input.len())?;
        let bytes = input.split_whitespace().flat_map(str::bytes);
        let raw = crockford::decode::<RAW_LEN>(b"GP1", bytes).ok_or(CoreError::Codec)?;
        let (body, given) = raw.split_at_checked(BODY_LEN).ok_or(CoreError::Codec)?;
        if checksum(body)? != given {
            return Err(CoreError::PairingCodeMismatch);
        }
        let (&version, offer) = body.split_first().ok_or(CoreError::Codec)?;
        if version != VERSION {
            return Err(CoreError::UnsupportedVersion(version.into()));
        }
        Self::from_bytes(offer)
    }
}
