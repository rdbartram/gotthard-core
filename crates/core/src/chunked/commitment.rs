//! Chunk commitments and their bounded spec/02 accumulator proofs.
use super::*;
use crate::authorship::{hash_32, AuthorSig};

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

fn leaf(value: &Hash, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
    let mut input = [0; 33];
    input[1..].copy_from_slice(value);
    hash_32(&input, crypto)
}

fn node(left: &Hash, right: &Hash, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
    let mut input = [1; 65];
    input[1..33].copy_from_slice(left);
    input[33..].copy_from_slice(right);
    hash_32(&input, crypto)
}

// Split off the leftmost peak (half the tree for a perfect subtree). This
// computes the spec/02 right-bagged root, including for non-power-of-two counts.
fn root(values: &[Hash], crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
    let mut iter = values.iter().copied();
    fold_tree(
        values.len(),
        &mut || iter.next().ok_or(CoreError::ItemOpenFailed),
        crypto,
    )
}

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

/// Consecutive Hash(nonce || ct) values, held outside the object stream.
/// Each wire page is a concatenation of 32-byte hashes in chunk order.
#[derive(Debug)]
pub struct ChunkLeaves(pub(super) Vec<Hash>);

impl ChunkLeaves {
    /// Wire pages in publication order, each at most one bounded message.
    pub fn pages(&self) -> impl Iterator<Item = &[u8]> {
        self.0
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
        Ok(Self(leaves))
    }

    /// Bag the ordered peaks of the complete leaf list.
    pub fn root(&self, crypto: &impl OpenMlsCrypto) -> Result<Hash, CoreError> {
        root(&self.0, crypto)
    }

    /// Construct the bottom-up sibling path and left-to-right list of other peaks.
    pub fn proof(&self, index: u32, crypto: &impl OpenMlsCrypto) -> Result<MerklePath, CoreError> {
        let count = self.0.len() as u32;
        if index >= count {
            return Err(CoreError::ItemOpenFailed);
        }
        let mut path = Vec::new();
        let mut other_peaks = Vec::new();
        let mut start = 0;
        for size in peaks(count) {
            let end = start + size;
            let mut subtree = &self.0[start..end];
            if (start..end).contains(&(index as usize)) {
                let mut offset = index as usize - start;
                while subtree.len() > 1 {
                    let half = subtree.len() / 2;
                    let (left, right) = subtree.split_at(half);
                    let (next, sibling) = if offset < half {
                        (left, right)
                    } else {
                        offset -= half;
                        (right, left)
                    };
                    path.push(root(sibling, crypto)?);
                    subtree = next;
                }
                path.reverse();
            } else {
                other_peaks.push(root(subtree, crypto)?);
            }
            start = end;
        }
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
