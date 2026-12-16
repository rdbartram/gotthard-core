//! Chunked item sealing with STREAM nonces and A4 final-chunk padding (D-024, spec/06).

mod commitment;
use crate::authorship::{
    ciphertext_hash, sign_object, AuthorDirectory, AuthorRef, AuthorSig, SignedKind,
};
use crate::{SecurityEventSink, TimeSample};
pub use commitment::{ChunkLeaves, ChunkObjectCommitment, MerklePath, SealedChunks};
use openmls_traits::signatures::Signer;

use crate::{
    check_suite, check_version, decode_exact,
    history::{HistoryChain, HistoryKey, HISTORY_KEY_LEN},
    item::{ContentType, ItemHeader},
    labels, limits, wire, CoreError, ItemId, SpaceId, CHUNK_BYTES, GOTTHARD_SUITE, MAX_ITEM_BYTES,
    MAX_WIRE_MESSAGE_BYTES, PROTOCOL_VERSION,
};
use openmls::prelude::Ciphersuite;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use tls_codec::{
    Deserialize, Error as TlsError, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize,
    VLByteSlice,
};
use zeroize::{Zeroize, Zeroizing};

/// Random per-object nonce prefix length (7 bytes; spec/06).
pub const PREFIX_LEN: usize = 7;

/// Maximum number of chunks in one chunked object (4 GiB / 64 KiB = 65,536).
pub const MAX_CHUNKS: u32 = (MAX_ITEM_BYTES / CHUNK_BYTES as u64) as u32;

/// Fixed TLS wire size of a [`ChunkDescriptor`] in bytes.
pub const DESCRIPTOR_WIRE_LEN: u64 = 107;

/// Fixed TLS wire size of a non-final [`ChunkRecord`] (4-byte MLS varint + 65,536 B + 16 B tag).
pub const NON_FINAL_RECORD_WIRE_LEN: u64 = 65_556;

const CHUNK_ROOT_LEN: usize = HISTORY_KEY_LEN; // Nh = 32 (RFC 5869 requires PRK >= HashLen)
const KEY_LEN: usize = 16; // Nk = 16 (AES-128-GCM key length)
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const FINAL_BUCKETS: [usize; 6] = [256, 1_024, 4_096, 16_384, 65_536, 131_072];
const NON_FINAL_CT_LEN: usize = CHUNK_BYTES + TAG_LEN;
const MAX_FINAL_CT_LEN: usize = 131_072 + TAG_LEN;

/// Identifies one immutable chunked encryption (32 random bytes, spec/06).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct ObjectId(pub [u8; 32]);

impl ObjectId {
    /// Fresh random object identifier from the provider's randomness.
    pub fn random(rand: &impl OpenMlsRand) -> Result<Self, CoreError> {
        rand.random_array::<32>()
            .map(Self)
            .map_err(|_| CoreError::Mls("randomness unavailable"))
    }
}

/// Authenticated metadata header and AEAD AAD for a chunked object (spec/06).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ChunkHeader {
    pub version_tag: u16,
    pub suite: u16,
    pub space: SpaceId,
    pub epoch: u64,
    pub item: ItemId,
    pub item_version: u32,
    pub object_id: ObjectId,
    pub total_chunks: u32,
}

/// Public object descriptor stored before chunk records (spec/06).
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ChunkDescriptor {
    pub header: ChunkHeader,
    pub prefix: [u8; PREFIX_LEN],
}

impl ChunkDescriptor {
    /// Construct a chunked [`TrustedItemRef`] from this descriptor and an application content type.
    pub fn trusted_ref(&self, content_type: ContentType) -> TrustedItemRef {
        TrustedItemRef {
            space: self.header.space,
            epoch: self.header.epoch,
            item: self.header.item,
            item_version: self.header.item_version,
            content_type,
            format: ItemFormat::Chunked {
                object_id: self.header.object_id,
            },
        }
    }
}

/// Single chunk ciphertext record (`opaque ct<V>`, spec/06).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkRecord {
    pub ct: Vec<u8>,
}

impl Size for ChunkRecord {
    fn tls_serialized_len(&self) -> usize {
        VLByteSlice(&self.ct).tls_serialized_len()
    }
}

impl Serialize for ChunkRecord {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let len_bytes = tls_codec::vlen::write_length(writer, self.ct.len())?;
        writer
            .write_all(&self.ct)
            .map_err(|e| TlsError::EncodingError(e.to_string()))?;
        Ok(len_bytes + self.ct.len())
    }
}

impl Deserialize for ChunkRecord {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let len = wire::bounded_length(bytes, MAX_FINAL_CT_LEN)?;
        if !is_valid_record_ct_len(len) {
            return Err(TlsError::InvalidInput);
        }
        let mut ct = vec![0u8; len];
        bytes.read_exact(&mut ct)?;
        Ok(Self { ct })
    }
}

/// Expected storage format bound in a publisher-signed [`TrustedItemRef`] (spec/01, spec/06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemFormat {
    /// Single-shot sealed item ([`crate::item::SealedItem`]).
    SingleShot,
    /// Chunked sealed object ([`ChunkDescriptor`] + [`ChunkRecord`]s) pinned to `object_id`.
    Chunked { object_id: ObjectId },
}

/// Trusted item reference supplied by the caller independently of storage (spec/01, spec/06).
///
/// The sealing primitives provide cryptographic domain separation (`gotthard/v1/item` vs
/// `gotthard/v1/item-chunk` / `gotthard/v1/item-chunk-key`). Enforcement of "one object per
/// revision" belongs to the publication layer (S1 item store), which binds `format` (and
/// `object_id` for chunked objects) into the publisher-signed item metadata. Given a
/// `TrustedItemRef`, readers refuse any object whose format or `object_id` differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedItemRef {
    pub space: SpaceId,
    pub epoch: u64,
    pub item: ItemId,
    pub item_version: u32,
    pub content_type: ContentType,
    pub format: ItemFormat,
}

#[derive(TlsSerialize, TlsSize)]
struct ChunkRootInfo<'a> {
    label: VLByteSlice<'a>,
    header: ItemHeader,
}

#[derive(TlsSerialize, TlsSize)]
struct ChunkKeyInfo<'a> {
    label: VLByteSlice<'a>,
    version_tag: u16,
    object_id: ObjectId,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn chunk_count_for_len(total_len: u64) -> Result<u32, CoreError> {
    limits::item_bytes(total_len)?;
    if total_len == 0 {
        return Ok(1);
    }
    let chunks = total_len.div_ceil(CHUNK_BYTES as u64);
    let count = u32::try_from(chunks).map_err(|_| CoreError::LimitExceeded { what: "chunks" })?;
    if count == 0 || count > MAX_CHUNKS {
        return Err(CoreError::LimitExceeded { what: "chunks" });
    }
    Ok(count)
}

fn final_bucket_len(plaintext_len: usize) -> Option<usize> {
    if plaintext_len > CHUNK_BYTES {
        return None;
    }
    let min_len = plaintext_len.checked_add(1)?;
    FINAL_BUCKETS.iter().copied().find(|&b| min_len <= b)
}

fn is_valid_final_bucket(len: usize) -> bool {
    FINAL_BUCKETS.contains(&len)
}

fn is_valid_final_ct_len(ct_len: usize) -> bool {
    ct_len
        .checked_sub(TAG_LEN)
        .is_some_and(is_valid_final_bucket)
}

fn is_valid_record_ct_len(ct_len: usize) -> bool {
    ct_len == NON_FINAL_CT_LEN || is_valid_final_ct_len(ct_len)
}

fn pad_final(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    limits::chunk_bytes(plaintext.len())?;
    let target = final_bucket_len(plaintext.len()).ok_or(CoreError::Codec)?;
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

fn unpad_final(
    mut padded: Zeroizing<Vec<u8>>,
    allow_empty: bool,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !is_valid_final_bucket(padded.len()) {
        return Err(CoreError::ItemOpenFailed);
    }
    let Some(sep_idx) = padded.iter().rposition(|&b| b != 0x00) else {
        return Err(CoreError::ItemOpenFailed);
    };
    if padded.get(sep_idx).copied() != Some(0x80) {
        return Err(CoreError::ItemOpenFailed);
    }
    if sep_idx > CHUNK_BYTES
        || (!allow_empty && sep_idx == 0)
        || final_bucket_len(sep_idx) != Some(padded.len())
    {
        return Err(CoreError::ItemOpenFailed);
    }
    if let Some(tail) = padded.get_mut(sep_idx..) {
        tail.zeroize();
    }
    padded.truncate(sep_idx);
    Ok(padded)
}

fn make_nonce(prefix: &[u8; PREFIX_LEN], chunk_index: u32, is_last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..PREFIX_LEN].copy_from_slice(prefix);
    nonce[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[NONCE_LEN - 1] = u8::from(is_last);
    nonce
}

fn hkdf_bytes<const N: usize>(
    prk: &[u8],
    info: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<[u8; N]>, CoreError> {
    let secret = crypto
        .hkdf_expand(GOTTHARD_SUITE.hash_algorithm(), prk, info, N)
        .map_err(|_| CoreError::Mls("chunk hkdf_expand failed"))?;
    let slice = secret.as_slice();
    if slice.len() != N {
        return Err(CoreError::Mls("chunk key length mismatch"));
    }
    let mut raw = [0u8; N];
    raw.copy_from_slice(slice);
    let out = Zeroizing::new(raw);
    raw.zeroize();
    Ok(out)
}

fn derive_chunk_root(
    key: &HistoryKey,
    item_header: &ItemHeader,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<[u8; CHUNK_ROOT_LEN]>, CoreError> {
    let info = encode(&ChunkRootInfo {
        label: VLByteSlice(labels::ITEM_CHUNK.as_bytes()),
        header: *item_header,
    })?;
    hkdf_bytes::<CHUNK_ROOT_LEN>(key.as_bytes(), &info, crypto)
}

fn derive_chunk_key(
    chunk_root: &[u8; CHUNK_ROOT_LEN],
    object_id: ObjectId,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
    let info = encode(&ChunkKeyInfo {
        label: VLByteSlice(labels::ITEM_CHUNK_KEY.as_bytes()),
        version_tag: PROTOCOL_VERSION,
        object_id,
    })?;
    hkdf_bytes::<KEY_LEN>(chunk_root, &info, crypto)
}

/// Validate a [`ChunkDescriptor`] against `expected` (format, version, suite, chunk-count
/// bounds, and bound identifiers) before history-key lookup or allocation.
pub fn validate_descriptor(
    desc: &ChunkDescriptor,
    expected: &TrustedItemRef,
) -> Result<(), CoreError> {
    let ItemFormat::Chunked { object_id } = expected.format else {
        return Err(CoreError::ItemOpenFailed);
    };
    check_version(desc.header.version_tag)?;
    let suite =
        Ciphersuite::try_from(desc.header.suite).map_err(|_| CoreError::UnsupportedSuite)?;
    check_suite(suite)?;
    if desc.header.total_chunks > MAX_CHUNKS {
        return Err(CoreError::LimitExceeded { what: "chunks" });
    }
    if desc.header.total_chunks == 0 {
        return Err(CoreError::ItemOpenFailed);
    }
    if desc.header.space != expected.space
        || desc.header.epoch != expected.epoch
        || desc.header.item != expected.item
        || desc.header.item_version != expected.item_version
        || desc.header.object_id != object_id
    {
        return Err(CoreError::ItemOpenFailed);
    }
    Ok(())
}

fn read_exact_all(input: &mut impl Read, mut buf: &mut [u8]) -> Result<(), CoreError> {
    while !buf.is_empty() {
        match input.read(buf) {
            Ok(0) => return Err(CoreError::Codec),
            Ok(n) => {
                let (_, rest) = buf.split_at_mut(n);
                buf = rest;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(CoreError::Codec),
        }
    }
    Ok(())
}

fn ensure_eof(input: &mut impl Read) -> Result<bool, CoreError> {
    let mut probe = [0u8; 1];
    loop {
        match input.read(&mut probe) {
            Ok(0) => return Ok(true),
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(CoreError::Codec),
        }
    }
}

fn read_bounded_record_ct(input: &mut impl Read, is_last: bool) -> Result<Vec<u8>, CoreError> {
    let raw_len = wire::read_varint(input).map_err(|_| CoreError::ItemOpenFailed)?;
    if raw_len > MAX_WIRE_MESSAGE_BYTES as u64 {
        return Err(CoreError::LimitExceeded { what: "wire bytes" });
    }
    if raw_len > MAX_FINAL_CT_LEN as u64 {
        return Err(CoreError::LimitExceeded {
            what: "chunk bytes",
        });
    }
    let len = usize::try_from(raw_len).map_err(|_| CoreError::LimitExceeded {
        what: "chunk bytes",
    })?;
    if (!is_last && len != NON_FINAL_CT_LEN) || (is_last && !is_valid_final_ct_len(len)) {
        return Err(CoreError::ItemOpenFailed);
    }
    let mut ct = vec![0u8; len];
    read_exact_all(input, &mut ct).map_err(|_| CoreError::ItemOpenFailed)?;
    Ok(ct)
}

fn decrypt_chunk_ct(
    chunk_key: &[u8; KEY_LEN],
    desc: &ChunkDescriptor,
    aad: &[u8],
    chunk_index: u32,
    ct: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let is_last = chunk_index
        .checked_add(1)
        .is_some_and(|next| next == desc.header.total_chunks);
    let nonce = make_nonce(&desc.prefix, chunk_index, is_last);
    let plaintext = Zeroizing::new(
        crypto
            .aead_decrypt(GOTTHARD_SUITE.aead_algorithm(), chunk_key, ct, &nonce, aad)
            .map_err(|_| CoreError::ItemOpenFailed)?,
    );
    if is_last {
        unpad_final(plaintext, desc.header.total_chunks == 1)
    } else if plaintext.len() == CHUNK_BYTES {
        Ok(plaintext)
    } else {
        Err(CoreError::ItemOpenFailed)
    }
}

/// A chunk key with the history key it comes from.
type ReadKey<K> = (Zeroizing<[u8; KEY_LEN]>, K);

/// Chunk keys for every history key that may be the true one, and the associated data.
type ReadKeys<'a> = (Vec<ReadKey<&'a HistoryKey>>, Vec<u8>);

fn prepare_read_keys<'a>(
    desc: &ChunkDescriptor,
    expected: &TrustedItemRef,
    chain: &'a HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<ReadKeys<'a>, CoreError> {
    let ItemFormat::Chunked { object_id } = expected.format else {
        return Err(CoreError::ItemOpenFailed);
    };
    let item_header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space: expected.space,
        epoch: expected.epoch,
        item: expected.item,
        item_version: expected.item_version,
        content_type: expected.content_type,
    };
    let mut keys = Vec::new();
    for history_key in chain.candidates(expected.space, expected.epoch) {
        if history_key.as_bytes().len() != HISTORY_KEY_LEN {
            return Err(CoreError::ItemOpenFailed);
        }
        let chunk_root = derive_chunk_root(history_key, &item_header, crypto)
            .map_err(|_| CoreError::ItemOpenFailed)?;
        let chunk_key = derive_chunk_key(&chunk_root, object_id, crypto)
            .map_err(|_| CoreError::ItemOpenFailed)?;
        keys.push((chunk_key, history_key));
    }
    if keys.is_empty() {
        return Err(CoreError::ItemOpenFailed);
    }
    let aad = encode(&desc.header).map_err(|_| CoreError::ItemOpenFailed)?;
    Ok((keys, aad))
}

/// Open a record and keep only the key that opened it, so one object never mixes branches.
/// A record that opens under two keys is refused (see `HistoryChain::open_with`).
fn decrypt_and_settle_key<K>(
    keys: &mut Vec<ReadKey<K>>,
    desc: &ChunkDescriptor,
    aad: &[u8],
    index: u32,
    ct: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut plaintext = None;
    keys.retain(
        |(key, _)| match decrypt_chunk_ct(key, desc, aad, index, ct, crypto) {
            Ok(opened) => {
                plaintext = Some(opened);
                true
            }
            Err(_) => false,
        },
    );
    match plaintext {
        Some(plaintext) if keys.len() == 1 => Ok(plaintext),
        _ => Err(CoreError::ItemOpenFailed),
    }
}

/// Compute the byte offset of chunk `chunk_index` in a concatenated stream using checked 64-bit arithmetic.
pub fn chunk_offset(chunk_index: u32, total_chunks: u32) -> Result<u64, CoreError> {
    if total_chunks > MAX_CHUNKS {
        return Err(CoreError::LimitExceeded { what: "chunks" });
    }
    if total_chunks == 0 || chunk_index >= total_chunks {
        return Err(CoreError::ItemOpenFailed);
    }
    u64::from(chunk_index)
        .checked_mul(NON_FINAL_RECORD_WIRE_LEN)
        .and_then(|rel| DESCRIPTOR_WIRE_LEN.checked_add(rel))
        .ok_or(CoreError::LimitExceeded { what: "chunks" })
}

/// Seal streaming plaintext of known total length `total_len` into `output` as a
/// TLS-encoded [`ChunkDescriptor`] followed by `total_chunks` TLS-encoded [`ChunkRecord`]s.
///
/// Collects one 32-byte side-object hash per chunk (at most 2 MiB). Streams of unknown length are not supported:
/// callers must determine `total_len` first and abort publication if this call returns `Err`.
///
/// Key derivation is cryptographically separated from single-shot sealing (`gotthard/v1/item-chunk`
/// and `gotthard/v1/item-chunk-key` vs `gotthard/v1/item`). The upper publication layer (S1 item
/// store) owns ensuring at most one format and object is published per revision and binding
/// `format = ItemFormat::Chunked { object_id }` in the publisher-signed [`TrustedItemRef`].
#[allow(clippy::too_many_arguments)]
pub fn seal_object(
    key: &HistoryKey,
    item: ItemId,
    item_version: u32,
    content_type: ContentType,
    total_len: u64,
    mut input: impl Read,
    mut output: impl Write,
    signer: &impl Signer,
    author: AuthorRef,
    p: &impl OpenMlsProvider,
) -> Result<SealedChunks, CoreError> {
    if key.as_bytes().len() != HISTORY_KEY_LEN {
        return Err(CoreError::Mls("invalid history key length"));
    }
    let total_chunks = chunk_count_for_len(total_len)?;
    let object_id = ObjectId::random(p.rand())?;
    let prefix: [u8; PREFIX_LEN] = p
        .rand()
        .random_array()
        .map_err(|_| CoreError::Mls("chunk prefix generation failed"))?;

    let item_header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space: key.space,
        epoch: key.epoch,
        item,
        item_version,
        content_type,
    };
    let chunk_root = derive_chunk_root(key, &item_header, p.crypto())?;
    let chunk_key = derive_chunk_key(&chunk_root, object_id, p.crypto())?;

    let header = ChunkHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space: key.space,
        epoch: key.epoch,
        item,
        item_version,
        object_id,
        total_chunks,
    };
    let desc = ChunkDescriptor { header, prefix };
    let aad = encode(&header)?;
    let desc_bytes = encode(&desc)?;
    output
        .write_all(&desc_bytes)
        .map_err(|_| CoreError::Codec)?;

    let mut read_buf = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
    let mut leaves = ChunkLeaves::with_capacity(total_chunks as usize);
    let mut sealed_bytes: u64 = 0;

    for i in 0..total_chunks {
        let is_last = i.checked_add(1) == Some(total_chunks);
        let expected_chunk_len: usize = if !is_last {
            CHUNK_BYTES
        } else if total_len == 0 {
            0
        } else {
            let rem = total_len % (CHUNK_BYTES as u64);
            if rem == 0 {
                CHUNK_BYTES
            } else {
                usize::try_from(rem).map_err(|_| CoreError::Codec)?
            }
        };

        let slice = read_buf
            .get_mut(..expected_chunk_len)
            .ok_or(CoreError::Codec)?;
        read_exact_all(&mut input, slice)?;
        if is_last && !ensure_eof(&mut input)? {
            return Err(CoreError::Codec);
        }

        sealed_bytes = sealed_bytes
            .checked_add(expected_chunk_len as u64)
            .ok_or(CoreError::LimitExceeded { what: "item bytes" })?;

        let nonce = make_nonce(&prefix, i, is_last);
        let ct = if is_last {
            let padded = pad_final(slice)?;
            p.crypto()
                .aead_encrypt(
                    GOTTHARD_SUITE.aead_algorithm(),
                    chunk_key.as_slice(),
                    padded.as_slice(),
                    &nonce,
                    &aad,
                )
                .map_err(|_| CoreError::Mls("chunk encryption failed"))?
        } else {
            p.crypto()
                .aead_encrypt(
                    GOTTHARD_SUITE.aead_algorithm(),
                    chunk_key.as_slice(),
                    slice,
                    &nonce,
                    &aad,
                )
                .map_err(|_| CoreError::Mls("chunk encryption failed"))?
        };

        leaves
            .values
            .push(ciphertext_hash(&nonce, &ct, p.crypto())?);
        let record = ChunkRecord { ct };
        record
            .tls_serialize(&mut output)
            .map_err(|_| CoreError::Codec)?;
    }

    if sealed_bytes != total_len {
        return Err(CoreError::Codec);
    }

    let root = leaves.root(p.crypto())?;
    let commitment = ChunkObjectCommitment {
        descriptor: desc,
        root,
    };
    let (author, object_hash) = sign_object(
        SignedKind::ChunkedObject,
        &encode(&commitment)?,
        root,
        signer,
        author,
        p.crypto(),
    )?;
    Ok(SealedChunks {
        commitment,
        author,
        object_hash,
        leaves,
    })
}

/// Open and authenticate an entire chunked object stream (`ChunkDescriptor` followed by
/// `total_chunks` `ChunkRecord`s and exact EOF), writing verified plaintext to `output`.
///
/// Requires `expected.format` to be [`ItemFormat::Chunked`] and validates descriptor version,
/// suite, count bounds, and `expected` trusted reference (including `object_id`) before key
/// lookup or allocation. Refuses single-shot references and single-shot bytes. Streaming
/// consumers must wait for `Ok` before committing whole-object output. The caller supplies
/// the ordered leaf pages and detached signature. The reader authenticates their root before
/// key lookup, compares each record with its signed leaf before decrypting, and recomputes
/// the root from the records as it consumes the stream in one pass.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_object(
    expected: &TrustedItemRef,
    input: impl Read,
    output: impl Write,
    leaves: &ChunkLeaves,
    author: &AuthorSig,
    dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<ChunkDescriptor, CoreError> {
    open_object_with_receipt(
        expected, input, output, leaves, author, dir, now, sink, chain, crypto,
    )
    .map(|(desc, _)| desc)
}

/// Issue a receipt after validating the complete signed stream through EOF.
/// For retirement coverage, pass [`Account::lineage_sink`](crate::account::Account::lineage_sink).
/// A plain event sink leaves the device’s lineage index untouched.
#[allow(clippy::too_many_arguments)]
pub fn open_object_with_receipt(
    expected: &TrustedItemRef,
    mut input: impl Read,
    mut output: impl Write,
    leaves: &ChunkLeaves,
    author: &AuthorSig,
    dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<(ChunkDescriptor, crate::authorship::AcceptedObject), CoreError> {
    if !matches!(expected.format, ItemFormat::Chunked { .. }) {
        return Err(CoreError::ItemOpenFailed);
    }
    let mut desc_bytes = [0u8; DESCRIPTOR_WIRE_LEN as usize];
    read_exact_all(&mut input, &mut desc_bytes).map_err(|_| CoreError::ItemOpenFailed)?;
    let desc: ChunkDescriptor = decode_exact(&desc_bytes)?;
    validate_descriptor(&desc, expected)?;

    let (root, status) = leaves.classify_author(&desc, author, dir, now, crypto, sink)?;
    let held = matches!(&status, crate::authorship::AuthorVerification::Held(_));
    // With a tracking reader a held object gets a receipt only for a complete,
    // matching ciphertext stream. It never requests a key or writes plaintext.
    if held && sink.lineage_observer().is_none() {
        return Err(CoreError::AuthorRemovedUnsealed);
    }
    let (verified, mut decrypt) = match status {
        crate::authorship::AuthorVerification::Held(author) => (author, None),
        other => (
            other.accepted_content()?,
            Some(prepare_read_keys(&desc, expected, chain, crypto)?),
        ),
    };
    let mut i = 0;
    let actual_root = commitment::fold_tree(
        leaves.values.len(),
        &mut || {
            let is_last = i + 1 == desc.header.total_chunks;
            let ct = read_bounded_record_ct(&mut input, is_last)?;
            let hash = ciphertext_hash(&make_nonce(&desc.prefix, i, is_last), &ct, crypto)?;
            if hash != leaves.values[i as usize] {
                return Err(CoreError::ItemOpenFailed);
            }
            if let Some((keys, aad)) = &mut decrypt {
                let plaintext = decrypt_and_settle_key(keys, &desc, aad, i, &ct, crypto)?;
                output.write_all(&plaintext).map_err(|_| CoreError::Codec)?;
            }
            i += 1;
            Ok(hash)
        },
        crypto,
    )?;
    if actual_root != root {
        return Err(CoreError::ItemOpenFailed);
    }

    if !ensure_eof(&mut input).map_err(|_| CoreError::ItemOpenFailed)? {
        return Err(CoreError::ItemOpenFailed);
    }

    let status = if held {
        crate::history::lineage_index::Observation::Held
    } else {
        crate::history::lineage_index::Observation::Accepted
    };
    crate::history::lineage_index::observe(
        sink,
        desc.header.space,
        desc.header.epoch..=desc.header.epoch,
        verified.object_hash,
        status,
    )?;
    if held {
        return Err(CoreError::AuthorRemovedUnsealed);
    }
    for (_, opened_under) in decrypt.iter().flat_map(|(keys, _)| keys) {
        chain.report_disputed(opened_under, sink);
    }
    Ok((desc, crate::authorship::AcceptedObject(verified)))
}

impl ChunkLeaves {
    /// Authenticate the ordered leaf hashes and descriptor before requesting historical keys.
    /// Returns the authenticated chunk root.
    /// Partial reads and signature preflight cannot record a complete-object receipt.
    /// Use [`open_object`] with [`Account::lineage_sink`](crate::account::Account::lineage_sink) for retirement coverage.
    pub fn verify_author(
        &self,
        desc: &ChunkDescriptor,
        author: &AuthorSig,
        dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<[u8; 32], CoreError> {
        let (root, status) = self.classify_author(desc, author, dir, now, crypto, sink)?;
        status.accepted_content()?;
        Ok(root)
    }

    fn classify_author(
        &self,
        desc: &ChunkDescriptor,
        author: &AuthorSig,
        dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<([u8; 32], crate::authorship::AuthorVerification), CoreError> {
        if self.values.len() != desc.header.total_chunks as usize {
            return Err(CoreError::ItemOpenFailed);
        }
        let root = self.root(crypto)?;
        let commitment = ChunkObjectCommitment {
            descriptor: *desc,
            root,
        };
        let verified = dir.classify(
            SignedKind::ChunkedObject,
            &encode(&commitment)?,
            root,
            author,
            desc.header.space,
            desc.header.epoch,
            desc.header.version_tag,
            desc.header.suite,
            now,
            crypto,
            sink,
        )?;
        Ok((root, verified))
    }
}

/// Open a single chunk record at `chunk_index` given its `descriptor` and serialized `ChunkRecord` bytes.
///
/// Requires `expected.format` to be [`ItemFormat::Chunked`] and validates descriptor version,
/// suite, count bounds, trusted reference (including `object_id`), and `chunk_index` before
/// key lookup or allocation. Rejects trailing bytes in `record_bytes`. The proof and the
/// author's signature on the resulting commitment must verify before key lookup and AEAD.
/// Partial reads and signature preflight cannot record a complete-object receipt.
/// Use [`open_object`] with [`Account::lineage_sink`](crate::account::Account::lineage_sink) for retirement coverage.
#[allow(clippy::too_many_arguments)]
pub fn open_chunk(
    descriptor: &ChunkDescriptor,
    expected: &TrustedItemRef,
    chunk_index: u32,
    record_bytes: &[u8],
    path: &MerklePath,
    author: &AuthorSig,
    dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    validate_descriptor(descriptor, expected)?;
    if chunk_index >= descriptor.header.total_chunks {
        return Err(CoreError::ItemOpenFailed);
    }
    limits::wire(record_bytes.len())?;

    let is_last = chunk_index.checked_add(1) == Some(descriptor.header.total_chunks);
    let mut rest = record_bytes;
    let ct = read_bounded_record_ct(&mut rest, is_last)?;
    if !rest.is_empty() {
        return Err(CoreError::Codec);
    }
    open_proven_record(
        descriptor,
        expected,
        chunk_index,
        &ct,
        path,
        author,
        dir,
        now,
        sink,
        chain,
        crypto,
    )
}

/// Open a single chunk at `chunk_index` by seeking directly inside a concatenated object stream.
///
/// Requires `expected.format` to be [`ItemFormat::Chunked`] and validates the descriptor and
/// `chunk_index` before seeking. The selected record undergoes the same proof and signature
/// verification as [`open_chunk`] before key lookup and AEAD.
/// Partial reads and signature preflight cannot record a complete-object receipt.
/// Use [`open_object`] with [`Account::lineage_sink`](crate::account::Account::lineage_sink) for retirement coverage.
#[allow(clippy::too_many_arguments)]
pub fn open_chunk_at(
    expected: &TrustedItemRef,
    chunk_index: u32,
    mut input: impl Read + Seek,
    path: &MerklePath,
    author: &AuthorSig,
    dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !matches!(expected.format, ItemFormat::Chunked { .. }) {
        return Err(CoreError::ItemOpenFailed);
    }
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| CoreError::ItemOpenFailed)?;
    let mut desc_bytes = [0u8; DESCRIPTOR_WIRE_LEN as usize];
    read_exact_all(&mut input, &mut desc_bytes).map_err(|_| CoreError::ItemOpenFailed)?;
    let desc: ChunkDescriptor = decode_exact(&desc_bytes)?;
    validate_descriptor(&desc, expected)?;
    let offset = chunk_offset(chunk_index, desc.header.total_chunks)?;

    input
        .seek(SeekFrom::Start(offset))
        .map_err(|_| CoreError::ItemOpenFailed)?;
    let is_last = chunk_index.checked_add(1) == Some(desc.header.total_chunks);
    let ct = read_bounded_record_ct(&mut input, is_last)?;
    open_proven_record(
        &desc,
        expected,
        chunk_index,
        &ct,
        path,
        author,
        dir,
        now,
        sink,
        chain,
        crypto,
    )
}

#[allow(clippy::too_many_arguments)]
fn open_proven_record(
    descriptor: &ChunkDescriptor,
    expected: &TrustedItemRef,
    index: u32,
    ct: &[u8],
    path: &MerklePath,
    author: &AuthorSig,
    dir: &mut crate::authorship::ContentAuthorDirectory<'_, impl AuthorDirectory>,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
    chain: &HistoryChain,
    crypto: &impl OpenMlsCrypto,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let count = descriptor.header.total_chunks;
    let nonce = make_nonce(&descriptor.prefix, index, index + 1 == count);
    let value = ciphertext_hash(&nonce, ct, crypto)?;
    let root = path.root(index, count, &value, crypto)?;
    let commitment = ChunkObjectCommitment {
        descriptor: *descriptor,
        root,
    };
    dir.classify(
        SignedKind::ChunkedObject,
        &encode(&commitment)?,
        root,
        author,
        descriptor.header.space,
        descriptor.header.epoch,
        descriptor.header.version_tag,
        descriptor.header.suite,
        now,
        crypto,
        sink,
    )?
    .accepted_content()?;
    let (mut keys, aad) = prepare_read_keys(descriptor, expected, chain, crypto)?;
    let plaintext = decrypt_and_settle_key(&mut keys, descriptor, &aad, index, ct, crypto)?;
    for (_, opened_under) in &keys {
        chain.report_disputed(opened_under, sink);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::derive_item_key;
    use openmls_libcrux_crypto::Provider;

    #[test]
    fn wire_constants_match_tls_encoding() {
        let desc = ChunkDescriptor {
            header: ChunkHeader {
                version_tag: PROTOCOL_VERSION,
                suite: u16::from(GOTTHARD_SUITE),
                space: SpaceId([0x11; 32]),
                epoch: 9,
                item: ItemId([0x22; 16]),
                item_version: 3,
                object_id: ObjectId([0x33; 32]),
                total_chunks: 2,
            },
            prefix: [0x44; PREFIX_LEN],
        };
        assert_eq!(
            desc.tls_serialize_detached().unwrap().len() as u64,
            DESCRIPTOR_WIRE_LEN
        );
        let non_final_rec = ChunkRecord {
            ct: vec![0u8; NON_FINAL_CT_LEN],
        };
        assert_eq!(
            non_final_rec.tls_serialize_detached().unwrap().len() as u64,
            NON_FINAL_RECORD_WIRE_LEN
        );
    }

    #[test]
    fn record_settles_on_the_one_key_that_opens_it() {
        let p = Provider::new().unwrap();
        let desc = ChunkDescriptor {
            header: ChunkHeader {
                version_tag: PROTOCOL_VERSION,
                suite: u16::from(GOTTHARD_SUITE),
                space: SpaceId([0x11; 32]),
                epoch: 9,
                item: ItemId([0x22; 16]),
                item_version: 3,
                object_id: ObjectId([0x33; 32]),
                total_chunks: 2,
            },
            prefix: [0x44; PREFIX_LEN],
        };
        let aad = encode(&desc.header).unwrap();
        let key = |fill| Zeroizing::new([fill; KEY_LEN]);
        let body = vec![0x55; CHUNK_BYTES];
        let ct = p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                key(1).as_slice(),
                &body,
                &make_nonce(&desc.prefix, 0, false),
                &aad,
            )
            .unwrap();
        let open = |fills: &[u8]| {
            let mut keys: Vec<_> = fills.iter().map(|fill| (key(*fill), ())).collect();
            decrypt_and_settle_key(&mut keys, &desc, &aad, 0, &ct, p.crypto()).map(|text| {
                (
                    text.to_vec(),
                    keys.iter().map(|(k, ())| k[0]).collect::<Vec<_>>(),
                )
            })
        };
        assert_eq!(open(&[2, 1, 3]).unwrap(), (body, vec![1]));
        assert_eq!(open(&[2, 3]), Err(CoreError::ItemOpenFailed));
        // Two keys that both open the record stand for a record crafted for two branches.
        assert_eq!(open(&[1, 2, 1]), Err(CoreError::ItemOpenFailed));
    }

    #[test]
    fn nonce_layout_vectors_for_both_last_flags() {
        let prefix = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        assert_eq!(
            make_nonce(&prefix, 0x0809_0a0b, false),
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x00]
        );
        assert_eq!(
            make_nonce(&prefix, 0x0809_0a0b, true),
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x01]
        );
    }

    #[test]
    fn chunk_keys_differ_from_single_shot_item_key() {
        let p = Provider::new().unwrap();
        let space = SpaceId([0x10; 32]);
        let item = ItemId([0xAA; 16]);
        let h_epoch = HistoryKey::from_bytes(space, 7, [0x42; 32]);
        let header = ItemHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: 7,
            item,
            item_version: 1,
            content_type: ContentType::File,
        };

        let single_key = derive_item_key(&h_epoch, &header, p.crypto()).unwrap();
        let chunk_root = derive_chunk_root(&h_epoch, &header, p.crypto()).unwrap();
        let obj_a = ObjectId([0x01; 32]);
        let obj_b = ObjectId([0x02; 32]);
        let chunk_key_a = derive_chunk_key(&chunk_root, obj_a, p.crypto()).unwrap();
        let chunk_key_b = derive_chunk_key(&chunk_root, obj_b, p.crypto()).unwrap();

        // Compare like with like (same 16-byte length, identical ItemHeader fields):
        // HKDF-Expand is prefix-consistent, so if chunk_root reused gotthard/v1/item,
        // its first 16 bytes would equal single_key.
        assert_eq!(single_key.len(), KEY_LEN);
        assert_ne!(&single_key[..], &chunk_root[..KEY_LEN]);
        assert_ne!(&single_key[..], &chunk_key_a[..]);
        assert_ne!(&chunk_root[..KEY_LEN], &chunk_key_a[..]);
        assert_ne!(&chunk_key_a[..], &chunk_key_b[..]);

        // Independent RFC 5869 HKDF-Expand-SHA256 KAT vectors for all three labels
        // (computed directly from spec/01 ItemKeyInfo and spec/06 ChunkRootInfo / ChunkKeyInfo).
        let expected_single_key: [u8; 16] = [
            0x0e, 0x5e, 0xc5, 0x9f, 0x79, 0x07, 0xc6, 0x0a, 0x4a, 0xf1, 0x94, 0x9a, 0xb8, 0x07,
            0xd4, 0xe2,
        ];
        let expected_chunk_root: [u8; 32] = [
            0x82, 0xb4, 0xea, 0x9b, 0x6b, 0xf2, 0x0c, 0x67, 0x63, 0xb4, 0x5c, 0x9d, 0x12, 0x59,
            0x60, 0xca, 0x67, 0x88, 0x08, 0x31, 0xe8, 0x81, 0x00, 0x18, 0xa2, 0x71, 0x53, 0x4c,
            0x2f, 0x4e, 0xcc, 0x81,
        ];
        let expected_chunk_key_a: [u8; 16] = [
            0x6b, 0xd9, 0x25, 0xb6, 0x88, 0x05, 0xd6, 0x2c, 0x34, 0xd9, 0xff, 0x39, 0x5a, 0x7c,
            0x4a, 0xc1,
        ];
        assert_eq!(*single_key, expected_single_key);
        assert_eq!(*chunk_root, expected_chunk_root);
        assert_eq!(*chunk_key_a, expected_chunk_key_a);

        // Identical object_id across distinct revisions produces distinct roots and chunk keys.
        let mut header_v2 = header;
        header_v2.item_version = 2;
        let chunk_root_v2 = derive_chunk_root(&h_epoch, &header_v2, p.crypto()).unwrap();
        let chunk_key_v2 = derive_chunk_key(&chunk_root_v2, obj_a, p.crypto()).unwrap();
        assert_ne!(&chunk_root[..], &chunk_root_v2[..]);
        assert_ne!(&chunk_key_a[..], &chunk_key_v2[..]);

        // Check ChunkKeyInfo TLS layout: 1-byte varint + 26-byte label + 2-byte version + 32-byte object_id = 61.
        let ck_info = encode(&ChunkKeyInfo {
            label: VLByteSlice(labels::ITEM_CHUNK_KEY.as_bytes()),
            version_tag: PROTOCOL_VERSION,
            object_id: obj_a,
        })
        .unwrap();
        assert_eq!(ck_info.len(), 1 + labels::ITEM_CHUNK_KEY.len() + 2 + 32);
        assert_eq!(ck_info[0] as usize, labels::ITEM_CHUNK_KEY.len());
        assert_eq!(
            &ck_info[1..1 + labels::ITEM_CHUNK_KEY.len()],
            labels::ITEM_CHUNK_KEY.as_bytes()
        );
        assert_eq!(
            &ck_info[1 + labels::ITEM_CHUNK_KEY.len()..3 + labels::ITEM_CHUNK_KEY.len()],
            &PROTOCOL_VERSION.to_be_bytes()
        );
        assert_eq!(&ck_info[3 + labels::ITEM_CHUNK_KEY.len()..], &obj_a.0);
    }

    #[test]
    fn final_padding_buckets_and_malformed_rejection() {
        for (len, expected_bucket) in [
            (0usize, 256usize),
            (255, 256),
            (256, 1_024),
            (1_023, 1_024),
            (1_024, 4_096),
            (4_095, 4_096),
            (4_096, 16_384),
            (16_383, 16_384),
            (16_384, 65_536),
            (65_535, 65_536),
            (65_536, 131_072),
        ] {
            let pt = vec![0xAB; len];
            let padded = pad_final(&pt).unwrap();
            assert_eq!(padded.len(), expected_bucket);
            let unpadded = unpad_final(padded, len == 0).unwrap();
            assert_eq!(unpadded.as_slice(), pt.as_slice());
        }

        // Empty final chunk rejected when total_chunks > 1 (allow_empty = false).
        let empty_padded = pad_final(&[]).unwrap();
        assert_eq!(
            unpad_final(empty_padded, false).unwrap_err(),
            CoreError::ItemOpenFailed
        );

        // Non-canonical bucket (1 byte padded to 1024 instead of 256) rejected.
        let mut non_canonical = Zeroizing::new(vec![0u8; 1_024]);
        non_canonical[0] = 0x42;
        non_canonical[1] = 0x80;
        assert_eq!(
            unpad_final(non_canonical, true).unwrap_err(),
            CoreError::ItemOpenFailed
        );

        // Missing delimiter (all zeros) rejected.
        assert_eq!(
            unpad_final(Zeroizing::new(vec![0u8; 256]), true).unwrap_err(),
            CoreError::ItemOpenFailed
        );

        // Wrong delimiter (0x81) rejected.
        let mut bad_delim = Zeroizing::new(vec![0u8; 256]);
        bad_delim[0] = 0x81;
        assert_eq!(
            unpad_final(bad_delim, true).unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }
}
