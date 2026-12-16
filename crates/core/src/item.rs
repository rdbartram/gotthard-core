//! Single-shot item sealing with exporter-derived history keys, A4 padding, and
//! detached authorship signatures (spec 01, GOT-42 T2).
//!
//! Use [`seal_item`] (or [`seal_item_with_hash`]) to seal single-shot items and
//! [`open_item_with_ref`] to verify authorship and open them against an authenticated
//! [`TrustedItemRef`].

use crate::{
    authorship::{
        ciphertext_hash, sign_object, AuthorDirectory, AuthorRef, AuthorSig,
        ContentAuthorDirectory, SignedKind,
    },
    check_suite, check_version,
    history::{HistoryChain, HistoryKey, HISTORY_KEY_LEN},
    labels,
    wire::bounded_length,
    CoreError, ItemId, SecurityEventSink, SpaceId, TimeSample, GOTTHARD_SUITE,
    MAX_WIRE_MESSAGE_BYTES, PROTOCOL_VERSION,
};
use openmls::prelude::Ciphersuite;
use openmls_traits::{
    crypto::OpenMlsCrypto, random::OpenMlsRand, signatures::Signer, OpenMlsProvider,
};
use std::io::Read;
use tls_codec::{
    Deserialize, Error as TlsError, Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice,
};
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

/// Sealed single-shot item: authenticated header, random 12-byte nonce, AEAD ciphertext
/// over ISO/IEC 7816-4 bucket-padded plaintext, and detached [`AuthorSig`].
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct SealedItem {
    pub header: ItemHeader,
    pub nonce: [u8; NONCE_LEN],
    pub ct: Vec<u8>,
    pub author: AuthorSig,
}

impl Deserialize for SealedItem {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, TlsError> {
        let header = ItemHeader::tls_deserialize(r)?;
        let mut nonce = [0u8; NONCE_LEN];
        r.read_exact(&mut nonce)?;
        let ct_len = bounded_length(r, MAX_WIRE_MESSAGE_BYTES)?;
        let mut ct = vec![0u8; ct_len];
        r.read_exact(&mut ct)?;
        let author = AuthorSig::tls_deserialize(r)?;
        Ok(Self {
            header,
            nonce,
            ct,
            author,
        })
    }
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
        .map_err(|_| CoreError::Mls("item hkdf_expand failed"))?;
    let mut raw = [0u8; ITEM_KEY_LEN];
    let slice = secret.as_slice();
    if slice.len() != ITEM_KEY_LEN {
        return Err(CoreError::Mls("item key length mismatch"));
    }
    raw.copy_from_slice(slice);
    let out = Zeroizing::new(raw);
    raw.zeroize();
    Ok(out)
}

/// Seal a single-shot item under `key` (`H(epoch)`) with authenticated A4 bucket padding
/// and sign it under [`crate::labels::ITEM_SIG`] with [`SignedKind::Item`], returning both
/// the [`SealedItem`] and its `ObjectHash = Hash(AuthorSigInput)` for authored-index recording.
///
/// Key derivation (`gotthard/v1/item`) is cryptographically separated from chunked sealing
/// (`gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`). Callers must use a new item
/// version for each revision; the publication layer (S1 item store) owns ensuring at most
/// one format and object is published per revision and binding [`ItemFormat::SingleShot`]
/// in the publisher-signed [`TrustedItemRef`].
#[allow(clippy::too_many_arguments)]
pub fn seal_item_with_hash(
    key: &HistoryKey,
    item: ItemId,
    item_version: u32,
    ct: ContentType,
    plaintext: &[u8],
    signer: &impl Signer,
    author: AuthorRef,
    p: &impl OpenMlsProvider,
) -> Result<(SealedItem, [u8; 32]), CoreError> {
    if key.as_bytes().len() != HISTORY_KEY_LEN {
        return Err(CoreError::Mls("invalid history key length"));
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
        .map_err(|_| CoreError::Mls("item nonce generation failed"))?;
    let ciphertext = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_item.as_slice(),
            padded.as_slice(),
            &nonce,
            &aad,
        )
        .map_err(|_| CoreError::Mls("item encryption failed"))?;
    let ct_hash = ciphertext_hash(&nonce, &ciphertext, p.crypto())?;
    let (author_sig, obj_hash) =
        sign_object(SignedKind::Item, &aad, ct_hash, signer, author, p.crypto())?;

    Ok((
        SealedItem {
            header,
            nonce,
            ct: ciphertext,
            author: author_sig,
        },
        obj_hash,
    ))
}

/// Seal a single-shot item under `key` (`H(epoch)`) with authenticated A4 bucket padding
/// and a detached [`AuthorSig`] (`SignedKind::Item`).
///
/// See [`seal_item_with_hash`] if the caller also needs the `ObjectHash` for authored-index
/// recording.
#[allow(clippy::too_many_arguments)]
pub fn seal_item(
    key: &HistoryKey,
    item: ItemId,
    item_version: u32,
    ct: ContentType,
    plaintext: &[u8],
    signer: &impl Signer,
    author: AuthorRef,
    p: &impl OpenMlsProvider,
) -> Result<SealedItem, CoreError> {
    Ok(seal_item_with_hash(key, item, item_version, ct, plaintext, signer, author, p)?.0)
}

/// Testkit-only opener that skips the authenticated revision and format checks.
///
/// Check order:
/// 1. Protocol version, suite, and `(expected_space, expected_item)` checks (returning
///    [`CoreError::UnsupportedVersion`], [`CoreError::UnsupportedSuite`], or
///    [`CoreError::ItemOpenFailed`]) run before authorship verification.
/// 2. Authenticate the author, roster version and epoch membership. Check the
///    applicable live removal seal or retired-object coverage before key lookup.
/// 3. History key lookup, HKDF, AEAD decryption, and A4 unpadding.
///
/// Use [`open_item_with_ref`] to open a published item.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[cfg(feature = "testkit")]
#[allow(clippy::too_many_arguments)]
pub fn open_item(
    s: &SealedItem,
    expected_space: SpaceId,
    expected_item: ItemId,
    chain: &HistoryChain,
    dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    open_single_shot(
        s,
        expected_space,
        expected_item,
        chain,
        dir,
        now,
        crypto,
        sink,
    )
    .map(|(plaintext, _)| plaintext)
}

#[allow(clippy::too_many_arguments)]
fn open_single_shot(
    s: &SealedItem,
    expected_space: SpaceId,
    expected_item: ItemId,
    chain: &HistoryChain,
    dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<(Zeroizing<Vec<u8>>, crate::authorship::AcceptedObject), CoreError> {
    check_version(s.header.version_tag)?;
    let suite = Ciphersuite::try_from(s.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if s.header.space != expected_space || s.header.item != expected_item {
        return Err(CoreError::ItemOpenFailed);
    }

    // Verify space membership at `(header.space, header.epoch)` and author signature
    // BEFORE history key lookup, HKDF, or AEAD (spec/01).
    let (aad, verified) = s.verify_author_and_hash(dir, now, crypto, sink)?;
    if s.ct.len() < GOTTHARD_SUITE.aead_algorithm().tag_size() {
        return Err(CoreError::ItemOpenFailed);
    }
    let (plaintext, opened_under) = chain
        .open_with(s.header.space, s.header.epoch, |key| {
            if key.as_bytes().len() != HISTORY_KEY_LEN {
                return Err(CoreError::ItemOpenFailed);
            }
            let k_item = derive_item_key(key, &s.header, crypto)?;
            let padded = crypto
                .aead_decrypt(
                    GOTTHARD_SUITE.aead_algorithm(),
                    k_item.as_slice(),
                    &s.ct,
                    &s.nonce,
                    &aad,
                )
                .map_err(|_| CoreError::ItemOpenFailed)?;
            Ok((unpad(Zeroizing::new(padded))?, key))
        })
        .map_err(|_| CoreError::ItemOpenFailed)?;
    chain.report_disputed(opened_under, sink);
    crate::history::lineage_index::observe(
        sink,
        s.header.space,
        s.header.epoch..=s.header.epoch,
        verified.object_hash,
        crate::history::lineage_index::Observation::Accepted,
    )?;
    Ok((plaintext, crate::authorship::AcceptedObject(verified)))
}

impl SealedItem {
    /// Authenticate the signed header and ciphertext before requesting historical keys.
    /// Returns the authenticated TLS header used as AEAD associated data.
    /// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
    /// A plain event sink leaves the device’s lineage index untouched.
    pub fn verify_author(
        &self,
        dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<u8>, CoreError> {
        self.verify_author_and_hash(dir, now, crypto, sink)
            .map(|(aad, _)| aad)
    }

    fn verify_author_and_hash(
        &self,
        dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(Vec<u8>, crate::authorship::VerifiedAuthor), CoreError> {
        check_version(self.header.version_tag)?;
        let suite =
            Ciphersuite::try_from(self.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
        check_suite(suite)?;
        let aad = encode(&self.header).map_err(|_| CoreError::ItemOpenFailed)?;
        let ct_hash = ciphertext_hash(&self.nonce, &self.ct, crypto)?;
        let status = dir.classify(
            SignedKind::Item,
            &aad,
            ct_hash,
            &self.author,
            self.header.space,
            self.header.epoch,
            self.header.version_tag,
            self.header.suite,
            now,
            crypto,
            sink,
        )?;
        if let crate::authorship::AuthorVerification::Held(author) = &status {
            crate::history::lineage_index::observe(
                sink,
                self.header.space,
                self.header.epoch..=self.header.epoch,
                author.object_hash,
                crate::history::lineage_index::Observation::Held,
            )?;
        }
        let verified = status.accepted_content()?;
        Ok((aad, verified))
    }
}

/// Open a single-shot item with an authenticated revision and publication format.
///
/// Supply the expected IDs, revision and format independently of the served object, for
/// example from a signed manifest or MLS announcement.
///
/// Check order:
/// 1. Protocol version, suite, format, revision, and `(expected_space, expected_item)` checks
///    run before authorship verification, so a wrong format, revision, or target ID returns
///    [`CoreError::ItemOpenFailed`] rather than an authorship error.
/// 2. Authenticate the author, roster version and epoch membership. Check the
///    applicable live removal seal or retired-object coverage before key lookup.
/// 3. History key lookup, HKDF, AEAD decryption, and A4 unpadding.
///
/// Use [`open_item_with_ref`] when the caller also has an authenticated epoch and content type.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_item_version(
    s: &SealedItem,
    expected_space: SpaceId,
    expected_item: ItemId,
    expected_item_version: u32,
    expected_format: ItemFormat,
    chain: &HistoryChain,
    dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    check_version(s.header.version_tag)?;
    let suite = Ciphersuite::try_from(s.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if expected_format != ItemFormat::SingleShot || s.header.item_version != expected_item_version {
        return Err(CoreError::ItemOpenFailed);
    }
    open_single_shot(
        s,
        expected_space,
        expected_item,
        chain,
        dir,
        now,
        crypto,
        sink,
    )
    .map(|(plaintext, _)| plaintext)
}

/// Primary entry point to open a single-shot sealed item against an authenticated
/// [`TrustedItemRef`].
///
/// `expected` (including `expected.item_version` and `expected.format`) must come from an
/// authenticated, publisher-signed reference—such as the `spec/04` manifest or an MLS
/// announcement—never from an untrusted server listing. This function checks exact equality
/// against `expected`; it does not track "no lower than last seen" state across reads.
///
/// Check order:
/// 1. Reference and header checks run before authorship verification and key lookup: a
///    non-[`ItemFormat::SingleShot`] reference returns [`CoreError::ItemOpenFailed`], followed
///    by protocol version (`UnsupportedVersion`), suite (`UnsupportedSuite`), and exact
///    `(space, epoch, item, item_version, content_type)` equality (`ItemOpenFailed`).
/// 2. Authenticate the author, roster version and epoch membership. Check the
///    applicable live removal seal or retired-object coverage before key lookup.
/// 3. History key lookup, HKDF (`K_item`), AEAD decryption, and A4 unpadding.
///
/// The sealing primitives provide cryptographic domain separation (`gotthard/v1/item` vs
/// `gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`); the publication layer (S1 item
/// store) owns the "one object per revision" invariant.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_item_with_ref(
    s: &SealedItem,
    expected: &TrustedItemRef,
    chain: &HistoryChain,
    dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    open_item_with_receipt(s, expected, chain, dir, now, crypto, sink)
        .map(|(plaintext, _)| plaintext)
}

/// Verify the expected reference and decrypt before issuing a removal-index receipt.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_item_with_receipt(
    s: &SealedItem,
    expected: &TrustedItemRef,
    chain: &HistoryChain,
    dir: &mut ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<(Zeroizing<Vec<u8>>, crate::authorship::AcceptedObject), CoreError> {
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
    open_single_shot(
        s,
        expected.space,
        expected.item,
        chain,
        dir,
        now,
        crypto,
        sink,
    )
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
