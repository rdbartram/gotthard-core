//! Single-shot item sealing with exporter-derived history keys and A4 padding (spec 01).
//!
//! Use [`seal_item`] to seal single-shot items and [`open_item_with_ref`] to open them against
//! an authenticated [`TrustedItemRef`].

use crate::{
    check_suite, check_version,
    history::{HistoryChain, HistoryKey, HISTORY_KEY_LEN},
    labels, CoreError, ItemId, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls::prelude::Ciphersuite;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use tls_codec::{Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice};
use zeroize::{Zeroize, Zeroizing};

/// Maximum plaintext length for single-shot [`seal_item`] (960 KiB − 1 B, `spec/00` §4).
/// Larger payloads use chunked sealing (A10).
pub use crate::MAX_SINGLE_ITEM_BYTES;

pub use crate::chunked::{ItemFormat, TrustedItemRef};

const FIXED_BUCKETS: [usize; 5] = [256, 1_024, 4_096, 16_384, 65_536];
const STEP_BUCKET: usize = 65_536;
const ITEM_KEY_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// Application content kind bound into the item header and AAD.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub enum ContentType {
    Mail = 1,
    File = 2,
    DocUpdate = 3,
    Chat = 4,
    Calendar = 5,
    Contact = 6,
}

/// Authenticated metadata header for a sealed item (spec 01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ItemHeader {
    pub version_tag: u16,
    pub suite: u16,
    pub space: SpaceId,
    pub epoch: u64,
    pub item: ItemId,
    pub item_version: u32,
    pub content_type: ContentType,
}

/// Sealed single-shot item: authenticated header, random 12-byte nonce, and AEAD ciphertext
/// over ISO/IEC 7816-4 bucket-padded plaintext.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct SealedItem {
    pub header: ItemHeader,
    pub nonce: [u8; NONCE_LEN],
    pub ct: Vec<u8>,
}

impl SealedItem {
    /// Construct a single-shot [`TrustedItemRef`] from this sealed item's header.
    pub fn trusted_ref(&self) -> TrustedItemRef {
        TrustedItemRef {
            space: self.header.space,
            epoch: self.header.epoch,
            item: self.header.item,
            item_version: self.header.item_version,
            content_type: self.header.content_type,
            format: ItemFormat::SingleShot,
        }
    }
}

#[derive(TlsSerialize, TlsSize)]
struct ItemKeyInfo<'a> {
    label: VLByteSlice<'a>,
    header: ItemHeader,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn bucket_len(plaintext_len: usize) -> Option<usize> {
    let min_len = plaintext_len.checked_add(1)?;
    for &bucket in &FIXED_BUCKETS {
        if min_len <= bucket {
            return Some(bucket);
        }
    }
    min_len.div_ceil(STEP_BUCKET).checked_mul(STEP_BUCKET)
}

fn is_valid_bucket(len: usize) -> bool {
    FIXED_BUCKETS.contains(&len) || (len >= STEP_BUCKET && len.is_multiple_of(STEP_BUCKET))
}

fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    crate::limits::single_item(plaintext.len())?;
    let target = bucket_len(plaintext.len()).ok_or(CoreError::Codec)?;
    let mut padded = Zeroizing::new(vec![0u8; target]);
    padded
        .get_mut(..plaintext.len())
        .ok_or(CoreError::Codec)?
        .copy_from_slice(plaintext);
    if let Some(marker) = padded.get_mut(plaintext.len()) {
        *marker = 0x80;
    } else {
        return Err(CoreError::Codec);
    }
    Ok(padded)
}

fn unpad(mut padded: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !is_valid_bucket(padded.len()) {
        return Err(CoreError::ItemOpenFailed);
    }
    let Some(sep_idx) = padded.iter().rposition(|&b| b != 0x00) else {
        return Err(CoreError::ItemOpenFailed);
    };
    if padded.get(sep_idx).copied() != Some(0x80) {
        return Err(CoreError::ItemOpenFailed);
    }
    if sep_idx > MAX_SINGLE_ITEM_BYTES || bucket_len(sep_idx) != Some(padded.len()) {
        return Err(CoreError::ItemOpenFailed);
    }
    if let Some(tail) = padded.get_mut(sep_idx..) {
        tail.zeroize();
    }
    padded.truncate(sep_idx);
    Ok(padded)
}

pub(crate) fn derive_item_key(
    key: &HistoryKey,
    header: &ItemHeader,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<[u8; ITEM_KEY_LEN]>, CoreError> {
    let info = encode(&ItemKeyInfo {
        label: VLByteSlice(labels::ITEM.as_bytes()),
        header: *header,
    })?;
    let secret = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            key.as_bytes(),
            &info,
            ITEM_KEY_LEN,
        )
        .map_err(|_| CoreError::Mls("item hkdf_expand failed".into()))?;
    let mut raw = [0u8; ITEM_KEY_LEN];
    let slice = secret.as_slice();
    if slice.len() != ITEM_KEY_LEN {
        return Err(CoreError::Mls("item key length mismatch".into()));
    }
    raw.copy_from_slice(slice);
    let out = Zeroizing::new(raw);
    raw.zeroize();
    Ok(out)
}

/// Seal a single-shot item under `key` (`H(epoch)`) with authenticated A4 bucket padding.
///
/// Key derivation (`gotthard/v1/item`) is cryptographically separated from chunked sealing
/// (`gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`). Callers must use a new item
/// version for each revision; the publication layer (S1 item store) owns ensuring at most
/// one format and object is published per revision and binding [`ItemFormat::SingleShot`]
/// in the publisher-signed [`TrustedItemRef`].
pub fn seal_item(
    key: &HistoryKey,
    item: ItemId,
    item_version: u32,
    ct: ContentType,
    plaintext: &[u8],
    p: &impl OpenMlsProvider,
) -> Result<SealedItem, CoreError> {
    if key.as_bytes().len() != HISTORY_KEY_LEN {
        return Err(CoreError::Mls("invalid history key length".into()));
    }
    let padded = pad(plaintext)?;
    let header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space: key.space,
        epoch: key.epoch,
        item,
        item_version,
        content_type: ct,
    };
    let aad = encode(&header)?;
    let k_item = derive_item_key(key, &header, p.crypto())?;
    let nonce: [u8; NONCE_LEN] = p
        .rand()
        .random_array()
        .map_err(|_| CoreError::Mls("item nonce generation failed".into()))?;
    let ciphertext = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_item.as_slice(),
            padded.as_slice(),
            &nonce,
            &aad,
        )
        .map_err(|_| CoreError::Mls("item encryption failed".into()))?;

    Ok(SealedItem {
        header,
        nonce,
        ct: ciphertext,
    })
}

/// Low-level single-shot item opener without a [`TrustedItemRef`].
///
/// Prefer [`open_item_with_ref`] as the single-shot entry point: this helper does not check
/// [`ItemFormat::SingleShot`] or an expected `item_version`, and is kept hidden for low-level
/// unit tests and fuzz harnesses.
///
/// Supply the requested space and item independently of the server response.
/// Checks the protocol version, suite and requested IDs before key lookup.
/// Any ID mismatch, key lookup,
/// AEAD authentication, or padding failure returns [`CoreError::ItemOpenFailed`] without
/// revealing which check failed.
#[doc(hidden)]
pub fn open_item(
    s: &SealedItem,
    expected_space: SpaceId,
    expected_item: ItemId,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    check_version(s.header.version_tag)?;
    let suite = Ciphersuite::try_from(s.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if s.header.space != expected_space || s.header.item != expected_item {
        return Err(CoreError::ItemOpenFailed);
    }

    let key = chain
        .get(s.header.space, s.header.epoch)
        .ok_or(CoreError::ItemOpenFailed)?;
    if key.as_bytes().len() != HISTORY_KEY_LEN
        || s.ct.len() < GOTTHARD_SUITE.aead_algorithm().tag_size()
    {
        return Err(CoreError::ItemOpenFailed);
    }

    let aad = encode(&s.header).map_err(|_| CoreError::ItemOpenFailed)?;
    let k_item = derive_item_key(key, &s.header, crypto).map_err(|_| CoreError::ItemOpenFailed)?;
    let padded = Zeroizing::new(
        crypto
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                k_item.as_slice(),
                &s.ct,
                &s.nonce,
                &aad,
            )
            .map_err(|_| CoreError::ItemOpenFailed)?,
    );

    unpad(padded)
}

/// Open a sealed item expecting a specific authenticated `item_version`.
///
/// `expected_item_version` must come from an authenticated reference—such as the `spec/04`
/// manifest or an MLS announcement—never from an untrusted server listing. This function checks
/// exact equality against `expected_item_version` only; it does not track "no lower than last
/// seen" state across reads.
///
/// Callers that have a publisher-signed [`TrustedItemRef`] should prefer [`open_item_with_ref`],
/// which also enforces [`ItemFormat::SingleShot`] exclusivity against chunked objects.
///
/// Checks the protocol version, suite, requested IDs and `item_version` before key lookup.
/// Any ID, revision, key lookup, AEAD authentication, or padding failure returns
/// [`CoreError::ItemOpenFailed`] without revealing which check failed.
pub fn open_item_version(
    s: &SealedItem,
    expected_space: SpaceId,
    expected_item: ItemId,
    expected_item_version: u32,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    check_version(s.header.version_tag)?;
    let suite = Ciphersuite::try_from(s.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if s.header.item_version != expected_item_version {
        return Err(CoreError::ItemOpenFailed);
    }
    open_item(s, expected_space, expected_item, chain, crypto)
}

/// Primary entry point to open a single-shot sealed item against an authenticated
/// [`TrustedItemRef`].
///
/// `expected` (including `expected.item_version` and `expected.format`) must come from an
/// authenticated, publisher-signed reference—such as the `spec/04` manifest or an MLS
/// announcement—never from an untrusted server listing. This function checks exact equality
/// against `expected`; it does not track "no lower than last seen" state across reads.
///
/// Refuses the item before key lookup if `expected.format` is not [`ItemFormat::SingleShot`],
/// or if protocol version, suite, space, epoch, item ID, revision, or content type disagrees
/// with `expected`.
///
/// The sealing primitives provide cryptographic domain separation (`gotthard/v1/item` vs
/// `gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`); the publication layer (S1 item
/// store) owns the "one object per revision" invariant.
pub fn open_item_with_ref(
    s: &SealedItem,
    expected: &TrustedItemRef,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if expected.format != ItemFormat::SingleShot {
        return Err(CoreError::ItemOpenFailed);
    }
    check_version(s.header.version_tag)?;
    let suite = Ciphersuite::try_from(s.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if s.header.space != expected.space
        || s.header.epoch != expected.epoch
        || s.header.item != expected.item
        || s.header.item_version != expected.item_version
        || s.header.content_type != expected.content_type
    {
        return Err(CoreError::ItemOpenFailed);
    }
    open_item(s, expected.space, expected.item, chain, crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::Provider;

    #[test]
    fn item_key_info_layout_and_domain_separation() {
        let p = Provider::new().unwrap();
        let space_a = SpaceId([0x10; 32]);
        let space_b = SpaceId([0x20; 32]);
        let item_a = ItemId([0xAA; 16]);
        let item_b = ItemId([0xBB; 16]);

        let header = ItemHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space: space_a,
            epoch: 7,
            item: item_a,
            item_version: 1,
            content_type: ContentType::Mail,
        };
        let info = encode(&ItemKeyInfo {
            label: VLByteSlice(labels::ITEM.as_bytes()),
            header,
        })
        .unwrap();
        // 1-byte varint + 16-byte label + 2 version + 2 suite + 32 space + 8 epoch + 16 item + 4 item version + 1 ct = 82.
        assert_eq!(info.len(), 82);
        assert_eq!(&info[77..81], &header.item_version.to_be_bytes());
        assert_eq!(info[0], 16);
        assert_eq!(&info[1..17], labels::ITEM.as_bytes());
        assert_eq!(&info[17..19], &PROTOCOL_VERSION.to_be_bytes());
        assert_eq!(&info[19..21], &u16::from(GOTTHARD_SUITE).to_be_bytes());

        let h_base = HistoryKey::from_bytes(space_a, 7, [0x42; 32]);
        let k_base = derive_item_key(&h_base, &header, p.crypto()).unwrap();

        let mut h_item = header;
        h_item.item = item_b;
        let k_item = derive_item_key(&h_base, &h_item, p.crypto()).unwrap();
        assert_ne!(k_base.as_slice(), k_item.as_slice());

        let mut revision = header;
        revision.item_version += 1;
        let revised = derive_item_key(&h_base, &revision, p.crypto()).unwrap();
        assert_ne!(k_base.as_slice(), revised.as_slice());

        let mut h_epoch = header;
        h_epoch.epoch = 8;
        let k_epoch = derive_item_key(&h_base, &h_epoch, p.crypto()).unwrap();
        assert_ne!(k_base.as_slice(), k_epoch.as_slice());

        let mut h_space = header;
        h_space.space = space_b;
        let k_space = derive_item_key(&h_base, &h_space, p.crypto()).unwrap();
        assert_ne!(k_base.as_slice(), k_space.as_slice());

        let mut h_ct = header;
        h_ct.content_type = ContentType::File;
        let k_ct = derive_item_key(&h_base, &h_ct, p.crypto()).unwrap();
        assert_ne!(k_base.as_slice(), k_ct.as_slice());
    }
}
