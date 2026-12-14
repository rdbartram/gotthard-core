//! Printed offline recovery code for the per-person device group (spec/02-device-group.md).

use crate::error::CoreError;
use crate::ids::AccountId;
use crate::labels;
use crate::suite::GOTTHARD_SUITE;
use crate::PROTOCOL_VERSION;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeKeyPair, SignatureScheme};
use openmls_traits::OpenMlsProvider;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize, VLByteSlice};
use zeroize::Zeroizing;

const FORMAT_VERSION: u8 = 0x01;
const KEY_LEN: usize = 32;
const CHECKSUM_LEN: usize = 2;
const RAW_LEN: usize = 1 + KEY_LEN + CHECKSUM_LEN; // 35 bytes = 280 bits

/// Printed offline recovery key (32-byte Ed25519 secret key).
///
/// Intentionally does not implement `Debug`.
pub struct RecoveryCode(Zeroizing<[u8; KEY_LEN]>);

/// TLS-encoded HKDF info for Q2.1(A) recovery seal keypair derivation (spec/00-overview.md §5).
#[derive(TlsSerialize, TlsSize)]
struct RecoverySealInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account_id: AccountId,
}

/// Generate a fresh recovery keypair using Ed25519 via the provider.
///
/// Returns `(code, public_key)`.
pub fn generate_recovery_key(
    p: &impl OpenMlsProvider,
) -> Result<(RecoveryCode, Vec<u8>), CoreError> {
    p.crypto()
        .supports(GOTTHARD_SUITE)
        .map_err(|_| CoreError::UnsupportedSuite)?;
    let (sk, pk) = p
        .crypto()
        .signature_key_gen(SignatureScheme::ED25519)
        .map_err(|_| CoreError::Mls("ed25519 key generation failed"))?;
    let sk = Zeroizing::new(sk);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if sk.len() != KEY_LEN {
        return Err(CoreError::Mls("unexpected ed25519 private key length"));
    }
    key.copy_from_slice(&sk);
    Ok((RecoveryCode(key), pk))
}

impl RecoveryCode {
    /// Format the recovery code as `GR1-` followed by 14 groups of 4 Crockford base32 characters.
    pub fn to_printable(
        &self,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Zeroizing<String>, CoreError> {
        let checksum = compute_checksum(FORMAT_VERSION, &self.0, crypto)?;

        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        raw[0] = FORMAT_VERSION;
        raw[1..1 + KEY_LEN].copy_from_slice(self.0.as_slice());
        raw[1 + KEY_LEN..RAW_LEN].copy_from_slice(&checksum);

        crate::crockford::encode("GR1", raw.as_slice())
    }

    /// Parse a printable recovery code, verifying format and checksum.
    ///
    /// Ignores case, spaces, and hyphens, and maps `O` to `0` and `I`/`L` to `1`.
    pub fn parse(s: &str, crypto: &impl OpenMlsCrypto) -> Result<RecoveryCode, CoreError> {
        crate::limits::wire(s.len())?;
        let raw = crate::crockford::decode::<RAW_LEN>(b"GR1", s.bytes())
            .ok_or(CoreError::RecoveryCodeFormat)?;
        let version = raw[0];

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&raw[1..1 + KEY_LEN]);
        let given_checksum = [raw[1 + KEY_LEN], raw[1 + KEY_LEN + 1]];

        // Verify checksum before version so a typo in the first characters reports
        // RecoveryCodeChecksum rather than RecoveryCodeFormat.
        let expected_checksum = compute_checksum(version, &key, crypto)?;
        if ((given_checksum[0] ^ expected_checksum[0]) | (given_checksum[1] ^ expected_checksum[1]))
            != 0
        {
            return Err(CoreError::RecoveryCodeChecksum);
        }

        if version != FORMAT_VERSION {
            return Err(CoreError::RecoveryCodeFormat);
        }

        Ok(RecoveryCode(key))
    }

    /// Bind the recovery code to `expected_public` by signing `gotthard/v1/recovery-bind`
    /// through the provider and verifying the signature against `expected_public`.
    ///
    /// Constructs and returns the [`SignatureKeyPair`] only after verification succeeds.
    pub fn bind(
        &self,
        expected_public: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<SignatureKeyPair, CoreError> {
        crate::limits::wire(expected_public.len())?;
        crate::account::check_ed25519_key(expected_public)
            .map_err(|_| CoreError::RecoveryKeyMismatch)?;
        let sig = crypto
            .sign(
                SignatureScheme::ED25519,
                labels::RECOVERY_BIND.as_bytes(),
                self.0.as_slice(),
            )
            .map_err(|_| CoreError::RecoveryKeyMismatch)?;
        crypto
            .verify_signature(
                SignatureScheme::ED25519,
                labels::RECOVERY_BIND.as_bytes(),
                expected_public,
                &sig,
            )
            .map_err(|_| CoreError::RecoveryKeyMismatch)?;
        Ok(SignatureKeyPair::from_raw(
            SignatureScheme::ED25519,
            self.0.to_vec(),
            expected_public.to_vec(),
        ))
    }

    /// Derive the Q2.1(A) HPKE seal keypair for `account` from the recovery code.
    pub fn seal_keypair(
        &self,
        account: AccountId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<HpkeKeyPair, CoreError> {
        let info = RecoverySealInfo {
            label: VLByteSlice(labels::RECOVERY_BIND.as_bytes()),
            version: PROTOCOL_VERSION,
            account_id: account,
        }
        .tls_serialize_detached()
        .map_err(|_| CoreError::Codec)?;

        let okm = crypto
            .hkdf_expand(
                GOTTHARD_SUITE.hash_algorithm(),
                self.0.as_slice(),
                &info,
                32,
            )
            .map_err(|_| CoreError::Mls("hkdf_expand failed"))?;

        crypto
            .derive_hpke_keypair(GOTTHARD_SUITE.hpke_config(), okm.as_slice())
            .map_err(|_| CoreError::Mls("derive_hpke_keypair failed"))
    }
}

fn compute_checksum(
    version: u8,
    key: &[u8; KEY_LEN],
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; CHECKSUM_LEN], CoreError> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        labels::RECOVERY_CODE.len() + 1 + KEY_LEN,
    ));
    input.extend_from_slice(labels::RECOVERY_CODE.as_bytes());
    input.push(version);
    input.extend_from_slice(key);

    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
        .map_err(|_| CoreError::Mls("hash failed"))?;
    let [c0, c1, ..] = digest.as_slice() else {
        return Err(CoreError::Mls("unexpected hash length"));
    };
    Ok([*c0, *c1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::Provider;

    #[test]
    fn seal_info_kat_is_exact_60_bytes() {
        let info = RecoverySealInfo {
            label: VLByteSlice(labels::RECOVERY_BIND.as_bytes()),
            version: PROTOCOL_VERSION,
            account_id: AccountId([0u8; 32]),
        }
        .tls_serialize_detached()
        .unwrap();

        let mut expected = Vec::with_capacity(60);
        expected.push(0x19); // 25-byte VLByteSlice length prefix
        expected.extend_from_slice(b"gotthard/v1/recovery-bind");
        expected.extend_from_slice(&[0x00, 0x01]); // uint16 PROTOCOL_VERSION = 1
        expected.extend_from_slice(&[0x00; 32]); // opaque account_id[32]

        assert_eq!(info.len(), 60);
        assert_eq!(info, expected);
    }

    #[test]
    fn unknown_version_byte_with_valid_checksum_is_format_error() {
        let p = Provider::default();
        let crypto = p.crypto();
        let key = [0x42u8; KEY_LEN];
        let unknown_version = 0x02u8;
        let checksum = compute_checksum(unknown_version, &key, crypto).unwrap();

        let mut raw = [0u8; RAW_LEN];
        raw[0] = unknown_version;
        raw[1..1 + KEY_LEN].copy_from_slice(&key);
        raw[1 + KEY_LEN..RAW_LEN].copy_from_slice(&checksum);

        let formatted = crate::crockford::encode("GR1", &raw).unwrap();
        assert!(matches!(
            RecoveryCode::parse(&formatted, crypto),
            Err(CoreError::RecoveryCodeFormat)
        ));
    }
}
