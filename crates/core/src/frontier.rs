//! Append-ordered spec/02 accumulator and independently verifiable manifest pages.
use crate::{
    authorship::hash_32, wire::bounded_length, AccountId, CoreError, DeviceId,
    MAX_WIRE_MESSAGE_BYTES,
};
use openmls_traits::crypto::OpenMlsCrypto;
use std::{collections::BTreeSet, io::Read};
use tls_codec::{Deserialize, Error, TlsSerialize, TlsSize};

type Hash = [u8; 32];
// account, device, first_index and the four-byte TLS vector length at maximum size.
const PAGE_VALUES: usize = (MAX_WIRE_MESSAGE_BYTES - 32 - 16 - 8 - 4) / 32;

pub(crate) fn leaf(value: &Hash, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
    let mut bytes = [0; 33];
    bytes[1..].copy_from_slice(value);
    hash_32(&bytes, crypto)
}
pub(crate) fn node(
    left: &Hash,
    right: &Hash,
    crypto: &impl OpenMlsCrypto,
) -> Result<Hash, CoreError> {
    let mut bytes = [1; 65];
    bytes[1..33].copy_from_slice(left);
    bytes[33..].copy_from_slice(right);
    hash_32(&bytes, crypto)
}

fn bag(
    peaks: impl DoubleEndedIterator<Item = Hash>,
    crypto: &impl OpenMlsCrypto,
) -> Result<Hash, CoreError> {
    let mut iter = peaks.rev();
    match iter.next() {
        None => hash_32(&[2], crypto),
        Some(right) => iter.try_fold(right, |acc, left| node(&left, &acc, crypto)),
    }
}

/// At most 64 peaks in descending height. The caller owns uniqueness of appended values.
#[derive(Clone, Debug, Default, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct FrontierAccumulator {
    count: u64,
    peaks: Vec<Hash>,
}

impl Deserialize for FrontierAccumulator {
    fn tls_deserialize<R: Read>(input: &mut R) -> Result<Self, Error> {
        let count = u64::tls_deserialize(input)?;
        let expected = count.count_ones() as usize;
        // Exactly one peak per occupied height. Check the byte length before allocating.
        if crate::wire::read_varint(input)? != (expected * 32) as u64 {
            return Err(Error::InvalidInput);
        }
        let mut peaks = vec![[0; 32]; expected];
        input.read_exact(peaks.as_flattened_mut())?;
        Ok(Self { count, peaks })
    }
}

impl FrontierAccumulator {
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn peaks(&self) -> &[Hash] {
        &self.peaks
    }
    pub fn append(&mut self, value: Hash, crypto: &impl OpenMlsCrypto) -> Result<(), CoreError> {
        let count = self.count.checked_add(1).ok_or(CoreError::Codec)?;
        let merges = self.count.trailing_ones() as usize;
        let retain = self.peaks.len() - merges;
        let mut right = leaf(&value, crypto)?;
        for left in self.peaks[retain..].iter().rev() {
            right = node(left, &right, crypto)?;
        }
        self.peaks.truncate(retain);
        self.peaks.push(right);
        self.count = count;
        Ok(())
    }
    pub fn root(&self, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
        bag(self.peaks.iter().copied(), crypto)
    }
}

#[derive(Debug)]
pub struct RemovalManifest {
    values: Vec<Hash>,
    accumulator: FrontierAccumulator,
    root: Hash,
}
impl RemovalManifest {
    pub fn root(&self) -> Hash {
        self.root
    }
    pub fn count(&self) -> u64 {
        self.accumulator.count
    }
    pub fn pages(
        &self,
        account: AccountId,
        device: DeviceId,
    ) -> impl Iterator<Item = RemovalManifestPage> + '_ {
        self.values
            .chunks(PAGE_VALUES)
            .enumerate()
            .map(move |(page, values)| RemovalManifestPage {
                account,
                device,
                first_index: (page * PAGE_VALUES) as u64,
                hashes: values.to_vec(),
            })
    }
}

/// Build in acceptance order. No sorting, truncation, or global entry cap.
pub fn build(values: &[Hash], crypto: &impl OpenMlsCrypto) -> Result<RemovalManifest, CoreError> {
    let mut seen = BTreeSet::new();
    let mut accumulator = FrontierAccumulator::default();
    for value in values {
        if !seen.insert(value) {
            return Err(CoreError::Codec);
        }
        accumulator.append(*value, crypto)?;
    }
    Ok(RemovalManifest {
        root: accumulator.root(crypto)?,
        accumulator,
        values: values.to_vec(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct RemovalManifestPage {
    pub account: AccountId,
    pub device: DeviceId,
    pub first_index: u64,
    pub hashes: Vec<Hash>,
}

fn read_hashes(input: &mut impl Read, max: usize) -> Result<Vec<Hash>, Error> {
    let bytes = bounded_length(input, max * 32)?;
    if !bytes.is_multiple_of(32) {
        return Err(Error::InvalidInput);
    }
    let mut values = vec![[0; 32]; bytes / 32];
    input.read_exact(values.as_flattened_mut())?;
    Ok(values)
}
impl Deserialize for RemovalManifestPage {
    fn tls_deserialize<R: Read>(input: &mut R) -> Result<Self, Error> {
        let page = Self {
            account: AccountId::tls_deserialize(input)?,
            device: DeviceId::tls_deserialize(input)?,
            first_index: u64::tls_deserialize(input)?,
            hashes: read_hashes(input, PAGE_VALUES)?,
        };
        if page.hashes.is_empty() {
            return Err(Error::InvalidInput);
        }
        Ok(page)
    }
}

pub fn verify_pages<'a>(
    account: AccountId,
    device: DeviceId,
    root: Hash,
    count: u64,
    pages: impl IntoIterator<Item = &'a RemovalManifestPage>,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    let mut acc = FrontierAccumulator::default();
    let mut seen = BTreeSet::new();
    for page in pages {
        if page.account != account
            || page.device != device
            || page.first_index != acc.count
            || page.hashes.is_empty()
            || page.hashes.len() > PAGE_VALUES
            || page.hashes.len() as u64 > count - acc.count
        {
            return Err(CoreError::Codec);
        }
        for value in &page.hashes {
            if !seen.insert(*value) {
                return Err(CoreError::Codec);
            }
            acc.append(*value, crypto)?;
        }
    }
    if acc.count != count || acc.root(crypto)? != root {
        return Err(CoreError::AuthorNotCovered);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct AccumulatorProof {
    pub index: u64,
    pub count: u64,
    pub path: Vec<Hash>,
    pub peaks: Vec<Hash>,
}

struct Location {
    position: usize,
    start: u64,
    height: u32,
}
fn locate(count: u64, index: u64) -> Result<Location, CoreError> {
    let mut start = 0;
    for (position, height) in (0..64)
        .rev()
        .filter(|h| count & (1u64 << h) != 0)
        .enumerate()
    {
        let end = start + (1u64 << height);
        if index < end {
            return Ok(Location {
                position,
                start,
                height,
            });
        }
        start = end;
    }
    Err(CoreError::AuthorNotCovered)
}

impl AccumulatorProof {
    fn location(&self) -> Result<Location, CoreError> {
        let loc = locate(self.count, self.index)?;
        if self.path.len() != loc.height as usize
            || self.peaks.len() != self.count.count_ones() as usize - 1
        {
            return Err(CoreError::AuthorNotCovered);
        }
        Ok(loc)
    }
}
impl Deserialize for AccumulatorProof {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        let proof = Self {
            index: u64::tls_deserialize(r)?,
            count: u64::tls_deserialize(r)?,
            path: read_hashes(r, 63)?,
            peaks: read_hashes(r, 63)?,
        };
        proof.location().map_err(|_| Error::InvalidInput)?;
        Ok(proof)
    }
}

pub fn prove(
    manifest: &RemovalManifest,
    index: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<AccumulatorProof, CoreError> {
    prove_at(
        &manifest.accumulator,
        index,
        |i| manifest.values.get(usize::try_from(i).ok()?).copied(),
        crypto,
    )
}

pub(crate) fn prove_at(
    accumulator: &FrontierAccumulator,
    index: u64,
    value_at: impl Fn(u64) -> Option<Hash>,
    crypto: &impl OpenMlsCrypto,
) -> Result<AccumulatorProof, CoreError> {
    let count = accumulator.count();
    let loc = locate(count, index)?;
    let mut path = Vec::with_capacity(loc.height as usize);
    let offset = index - loc.start;
    for height in 0..loc.height {
        let size = 1u64 << height;
        let start = loc.start + (((offset >> height) ^ 1) << height);
        let mut subtree = FrontierAccumulator::default();
        for i in start..start.checked_add(size).ok_or(CoreError::Codec)? {
            subtree.append(value_at(i).ok_or(CoreError::Codec)?, crypto)?;
        }
        path.push(subtree.root(crypto)?);
    }
    let mut peaks = accumulator.peaks.clone();
    peaks.remove(loc.position);
    Ok(AccumulatorProof {
        index,
        count,
        path,
        peaks,
    })
}
pub fn verify(
    value: &Hash,
    root: Hash,
    count: u64,
    proof: &AccumulatorProof,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    if proof.count != count {
        return Err(CoreError::AuthorNotCovered);
    }
    let loc = proof.location()?;
    let mut offset = proof.index - loc.start;
    let mut peak = leaf(value, crypto)?;
    for sibling in &proof.path {
        peak = if offset & 1 == 0 {
            node(&peak, sibling, crypto)?
        } else {
            node(sibling, &peak, crypto)?
        };
        offset >>= 1;
    }
    let (left, right) = proof.peaks.split_at(loc.position);
    if bag(
        left.iter()
            .chain(std::iter::once(&peak))
            .chain(right)
            .copied(),
        crypto,
    )? != root
    {
        return Err(CoreError::AuthorNotCovered);
    }
    Ok(())
}

#[cfg(test)]
mod index_state_tests {
    use super::*;
    use openmls_traits::OpenMlsProvider;
    use tls_codec::Serialize;

    #[test]
    fn authored_index_state_encodes_only_count_and_canonical_peaks() {
        let p = openmls_libcrux_crypto::Provider::default();
        let mut acc = FrontierAccumulator::default();
        for i in 0..7 {
            acc.append([i; 32], p.crypto()).unwrap();
        }
        let encoded = acc.tls_serialize_detached().unwrap();
        let mut expected = 7u64.to_be_bytes().to_vec();
        expected.extend_from_slice(&[0x40, 96]);
        expected.extend_from_slice(acc.peaks().as_flattened());
        assert_eq!(encoded, expected);
        assert_eq!(
            crate::decode_exact::<FrontierAccumulator>(&encoded),
            Ok(acc)
        );
        let mut invalid = encoded;
        invalid[7] = 8;
        assert_eq!(
            crate::decode_exact::<FrontierAccumulator>(&invalid),
            Err(CoreError::Codec)
        );
    }
}
