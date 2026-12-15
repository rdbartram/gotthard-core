//! Chunk commitments and their bounded spec/02 accumulator proofs.
use super::*;
use crate::authorship::AuthorSig;
use std::sync::OnceLock;

type Hash = [u8; 32];
const MAX_DEPTH: usize = 16;

/// Detached signing input. The chunk stream itself still starts with the 107-byte descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct ChunkObjectCommitment {
    pub descriptor: ChunkDescriptor,
    pub root: [u8; 32],
}

/// Side data returned after sealing the last record and signing the complete object.
#[derive(Debug)]
pub struct SealedChunks {
    pub commitment: ChunkObjectCommitment,
    pub author: AuthorSig,
    pub object_hash: [u8; 32],
    pub leaves: ChunkLeaves,
}

use crate::frontier::{leaf, node};

// Consume exactly count successive values. Memory overhead is one stack frame
// per level, including when the values come directly from a stream of records.
pub(super) fn fold_tree(
    count: usize,
    next: &mut impl FnMut() -> Result<Hash, CoreError>,
    crypto: &impl OpenMlsCrypto,
) -> Result<Hash, CoreError> {
    match count {
        0 => Err(CoreError::ItemOpenFailed),
        1 => leaf(&next()?, crypto),
        _ => {
            let split = 1 << (count - 1).ilog2();
            node(
                &fold_tree(split, next, crypto)?,
                &fold_tree(count - split, next, crypto)?,
                crypto,
            )
        }
    }
}

fn peaks(count: u32) -> impl Iterator<Item = usize> {
    (0..=MAX_DEPTH)
        .rev()
        .map(|level| 1usize << level)
        .filter(move |size| count as usize & size != 0)
}

#[derive(Debug)]
struct ChunkTree {
    levels: Vec<Vec<Hash>>,
    peaks: Vec<Hash>,
    root: Hash,
}

impl ChunkTree {
    fn build(values: &[Hash], crypto: &impl OpenMlsCrypto) -> Result<Self, CoreError> {
        if values.is_empty() {
            return Err(CoreError::ItemOpenFailed);
        }
        let mut level_0 = Vec::with_capacity(values.len());
        for value in values {
            level_0.push(leaf(value, crypto)?);
        }
        let mut levels = Vec::new();
        levels.push(level_0);
        while let Some(prev) = levels.last() {
            let pairs = prev.len() / 2;
            if pairs == 0 {
                break;
            }
            let mut next = Vec::with_capacity(pairs);
            for j in 0..pairs {
                next.push(node(&prev[2 * j], &prev[2 * j + 1], crypto)?);
            }
            levels.push(next);
        }
        let mut peak_hashes = Vec::with_capacity((values.len() as u64).count_ones() as usize);
        for level in levels.iter().rev() {
            if level.len() % 2 == 1 {
                if let Some(&peak) = level.last() {
                    peak_hashes.push(peak);
                }
            }
        }
        let mut ordered = peak_hashes.iter().rev();
        let last = *ordered.next().ok_or(CoreError::ItemOpenFailed)?;
        let root = ordered.try_fold(last, |acc, next| node(next, &acc, crypto))?;
        Ok(Self {
            levels,
            peaks: peak_hashes,
            root,
        })
    }
}

/// Consecutive Hash(nonce || ct) values, held outside the object stream.
/// Each wire page is a concatenation of 32-byte hashes in chunk order.
///
/// Lazily caches the `2n - popcount(n) < 2n` internal Merkle nodes and peaks on the first
/// [`root`](Self::root) or [`proof`](Self::proof) call (roughly `~3 * 32 * n` bytes total once
/// built, bounded by `MAX_CHUNKS`), so subsequent [`proof`](Self::proof) calls run in `O(log n)`
/// lookups with zero extra hashing.
#[derive(Debug)]
pub struct ChunkLeaves {
    pub(super) values: Vec<Hash>,
    tree: OnceLock<ChunkTree>,
}

impl ChunkLeaves {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            values: Vec::with_capacity(capacity),
            tree: OnceLock::new(),
        }
    }

    fn tree(&self, crypto: &impl OpenMlsCrypto) -> Result<&ChunkTree, CoreError> {
        if let Some(tree) = self.tree.get() {
            return Ok(tree);
        }
        let built = ChunkTree::build(&self.values, crypto)?;
        Ok(self.tree.get_or_init(|| built))
    }

    /// Wire pages in publication order, each at most one bounded message.
    pub fn pages(&self) -> impl Iterator<Item = &[u8]> {
        self.values
            .chunks(MAX_WIRE_MESSAGE_BYTES / 32)
            .map(|page| page.as_flattened())
    }

    /// Assemble bounded consecutive pages. Authenticity is established against
    /// the author's signature when opening the object.
    pub fn from_pages<'a>(
        count: u32,
        pages: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Self, CoreError> {
        if !(1..=MAX_CHUNKS).contains(&count) {
            return Err(CoreError::ItemOpenFailed);
        }
        let mut leaves = Vec::new();
        for page in pages {
            limits::wire(page.len())?;
            let (hashes, tail) = page.as_chunks::<32>();
            if hashes.is_empty() || !tail.is_empty() || hashes.len() > count as usize - leaves.len()
            {
                return Err(CoreError::ItemOpenFailed);
            }
            leaves.extend_from_slice(hashes);
        }
        if leaves.len() != count as usize {
            return Err(CoreError::ItemOpenFailed);
        }
        Ok(Self {
            values: leaves,
            tree: OnceLock::new(),
        })
    }

    /// Bag the ordered peaks of the complete leaf list.
    pub fn root(&self, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
        Ok(self.tree(crypto)?.root)
    }

    /// Construct the bottom-up sibling path and left-to-right list of other peaks.
    ///
    /// Lazily builds the internal Merkle levels on first use (`O(n)` hashes once) and serves every
    /// proof in `O(log n)` array lookups with zero extra hashing.
    pub fn proof(&self, index: u32, crypto: &impl OpenMlsCrypto) -> Result<MerklePath, CoreError> {
        let count = self.values.len() as u32;
        if index >= count {
            return Err(CoreError::ItemOpenFailed);
        }
        let tree = self.tree(crypto)?;
        let idx = index as usize;
        let mut start = 0usize;
        let mut found = None;
        for (position, size) in peaks(count).enumerate() {
            let end = start + size;
            if idx < end {
                found = Some((position, size.ilog2() as usize));
                break;
            }
            start = end;
        }
        let (position, height) = found.ok_or(CoreError::ItemOpenFailed)?;
        let mut path = Vec::with_capacity(height);
        for h in 0..height {
            let sibling = tree
                .levels
                .get(h)
                .and_then(|level| level.get((idx >> h) ^ 1))
                .copied()
                .ok_or(CoreError::ItemOpenFailed)?;
            path.push(sibling);
        }
        let mut other_peaks = tree.peaks.clone();
        other_peaks.remove(position);
        Ok(MerklePath {
            index: index.into(),
            count: count.into(),
            path,
            peaks: other_peaks,
        })
    }
}

/// Spec/02 AccumulatorProof with the tighter chunk count and path bounds of spec/06.
/// TLS encodes both vectors as byte lengths followed by consecutive 32-byte hashes.
#[derive(Debug, Clone, PartialEq, Eq, TlsSize, TlsSerialize)]
pub struct MerklePath {
    pub index: u64,
    pub count: u64,
    pub path: Vec<Hash>,
    pub peaks: Vec<Hash>,
}

impl MerklePath {
    fn shape(&self) -> Result<(usize, usize), CoreError> {
        if self.index >= self.count || self.count > u64::from(MAX_CHUNKS) {
            return Err(CoreError::ItemOpenFailed);
        }
        let mut offset = self.index as usize;
        for (position, size) in peaks(self.count as u32).enumerate() {
            if offset < size {
                if self.path.len() != size.ilog2() as usize
                    || self.peaks.len() + 1 != self.count.count_ones() as usize
                {
                    return Err(CoreError::ItemOpenFailed);
                }
                return Ok((position, offset));
            }
            offset -= size;
        }
        Err(CoreError::ItemOpenFailed)
    }

    pub(super) fn root(
        &self,
        index: u32,
        count: u32,
        value: &Hash,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Hash, CoreError> {
        if self.index != u64::from(index) || self.count != u64::from(count) {
            return Err(CoreError::ItemOpenFailed);
        }
        let (position, mut offset) = self.shape()?;
        let mut peak = leaf(value, crypto)?;
        for sibling in &self.path {
            peak = if offset & 1 == 0 {
                node(&peak, sibling, crypto)?
            } else {
                node(sibling, &peak, crypto)?
            };
            offset >>= 1;
        }
        let (left, right) = self.peaks.split_at(position);
        let mut ordered = left.iter().chain(std::iter::once(&peak)).chain(right).rev();
        let last = *ordered.next().ok_or(CoreError::ItemOpenFailed)?;
        ordered.try_fold(last, |acc, next| node(next, &acc, crypto))
    }
}

impl Deserialize for MerklePath {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, TlsError> {
        fn hashes(r: &mut impl Read) -> Result<Vec<Hash>, TlsError> {
            let bytes = wire::bounded_length(r, MAX_DEPTH * 32)?;
            if bytes % 32 != 0 {
                return Err(TlsError::InvalidInput);
            }
            let mut hashes = vec![[0; 32]; bytes / 32];
            r.read_exact(hashes.as_flattened_mut())?;
            Ok(hashes)
        }
        let proof = Self {
            index: u64::tls_deserialize(r)?,
            count: u64::tls_deserialize(r)?,
            path: hashes(r)?,
            peaks: hashes(r)?,
        };
        proof.shape().map_err(|_| TlsError::InvalidInput)?;
        Ok(proof)
    }
}
