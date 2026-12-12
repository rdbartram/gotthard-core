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
const BASE32_LEN: usize = 56; // 280 bits / 5 bits per char
const PREFIX_LEN: usize = 3; // "GR1"
const NORM_LEN: usize = PREFIX_LEN + BASE32_LEN; // 59 normalized chars
const GROUP_SIZE: usize = 4; // 14 groups of 4
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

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
        .map_err(|_| CoreError::Mls("ed25519 key generation failed".into()))?;
    let sk = Zeroizing::new(sk);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if sk.len() != KEY_LEN {
        return Err(CoreError::Mls(
            "unexpected ed25519 private key length".into(),
        ));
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

        let encoded = encode_crockford_35(&raw);

        // "GR1" + 14 * ("-" + 4 chars) = 3 + 70 = 73 bytes.
        let mut out = Zeroizing::new(String::with_capacity(
            PREFIX_LEN + (BASE32_LEN / GROUP_SIZE) * (GROUP_SIZE + 1),
        ));
        out.push_str("GR1");
        for chunk in encoded.as_chunks::<GROUP_SIZE>().0 {
            out.push('-');
            for &b in chunk {
                out.push(b as char);
            }
        }
        Ok(out)
    }

    /// Parse a printable recovery code, verifying format and checksum.
    ///
    /// Ignores case, spaces, and hyphens, and maps `O` to `0` and `I`/`L` to `1`.
    pub fn parse(s: &str, crypto: &impl OpenMlsCrypto) -> Result<RecoveryCode, CoreError> {
        let mut norm = Zeroizing::new([0u8; NORM_LEN]);
        let mut count = 0usize;

        for b in s.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if !b.is_ascii() {
                return Err(CoreError::RecoveryCodeFormat);
            }
            let slot = norm.get_mut(count).ok_or(CoreError::RecoveryCodeFormat)?;
            *slot = b.to_ascii_uppercase();
            count += 1;
        }

        if count != NORM_LEN {
            return Err(CoreError::RecoveryCodeFormat);
        }

        // Prefix must be "GR1" (allowing confusables I/L for '1').
        let prefix = norm
            .get(..PREFIX_LEN)
            .ok_or(CoreError::RecoveryCodeFormat)?;
        match prefix {
            [b'G', b'R', b'1' | b'I' | b'L'] => {}
            _ => return Err(CoreError::RecoveryCodeFormat),
        }

        let mut symbols = Zeroizing::new([0u8; BASE32_LEN]);
        let body = norm
            .get(PREFIX_LEN..NORM_LEN)
            .ok_or(CoreError::RecoveryCodeFormat)?;
        for (dst, &src) in symbols.iter_mut().zip(body.iter()) {
            *dst = decode_crockford_char(src).ok_or(CoreError::RecoveryCodeFormat)?;
        }

        let raw = decode_crockford_56(&symbols);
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
            .map_err(|_| CoreError::Mls("hkdf_expand failed".into()))?;

        crypto
            .derive_hpke_keypair(GOTTHARD_SUITE.hpke_config(), okm.as_slice())
            .map_err(|_| CoreError::Mls("derive_hpke_keypair failed".into()))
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
        .map_err(|_| CoreError::Mls("hash failed".into()))?;
    let [c0, c1, ..] = digest.as_slice() else {
        return Err(CoreError::Mls("unexpected hash length".into()));
    };
    Ok([*c0, *c1])
}

fn encode_crockford_35(raw: &[u8; RAW_LEN]) -> Zeroizing<[u8; BASE32_LEN]> {
    let mut out = Zeroizing::new([0u8; BASE32_LEN]);
    let (in_chunks, _) = raw.as_chunks::<5>();
    let (out_chunks, _) = out.as_chunks_mut::<8>();
    for (&[b0, b1, b2, b3, b4], out_chunk) in in_chunks.iter().zip(out_chunks.iter_mut()) {
        *out_chunk = [
            CROCKFORD[usize::from((b0 >> 3) & 0x1F)],
            CROCKFORD[usize::from(((b0 << 2) | (b1 >> 6)) & 0x1F)],
            CROCKFORD[usize::from((b1 >> 1) & 0x1F)],
            CROCKFORD[usize::from(((b1 << 4) | (b2 >> 4)) & 0x1F)],
            CROCKFORD[usize::from(((b2 << 1) | (b3 >> 7)) & 0x1F)],
            CROCKFORD[usize::from((b3 >> 2) & 0x1F)],
            CROCKFORD[usize::from(((b3 << 3) | (b4 >> 5)) & 0x1F)],
            CROCKFORD[usize::from(b4 & 0x1F)],
        ];
    }
    out
}

fn decode_crockford_56(symbols: &[u8; BASE32_LEN]) -> Zeroizing<[u8; RAW_LEN]> {
    let mut out = Zeroizing::new([0u8; RAW_LEN]);
    let (in_chunks, _) = symbols.as_chunks::<8>();
    let (out_chunks, _) = out.as_chunks_mut::<5>();
    for (&[v0, v1, v2, v3, v4, v5, v6, v7], out_chunk) in
        in_chunks.iter().zip(out_chunks.iter_mut())
    {
        *out_chunk = [
            (v0 << 3) | (v1 >> 2),
            (v1 << 6) | (v2 << 1) | (v3 >> 4),
            (v3 << 4) | (v4 >> 1),
            (v4 << 7) | (v5 << 2) | (v6 >> 3),
            (v6 << 5) | v7,
        ];
    }
    out
}

fn decode_crockford_char(b: u8) -> Option<u8> {
    match b {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'J'..=b'K' => Some(b - b'J' + 18),
        b'M'..=b'N' => Some(b - b'M' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        _ => None,
    }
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

        let encoded = encode_crockford_35(&raw);
        let mut formatted = String::from("GR1");
        for chunk in encoded.as_chunks::<GROUP_SIZE>().0 {
            formatted.push('-');
            for &b in chunk {
                formatted.push(b as char);
            }
        }

        assert!(matches!(
            RecoveryCode::parse(&formatted, crypto),
            Err(CoreError::RecoveryCodeFormat)
        ));
    }
}
