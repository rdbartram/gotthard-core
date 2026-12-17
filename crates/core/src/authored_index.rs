//! Accepted objects in local acceptance order, shared by section 6 and removal manifests.
use crate::{
    frontier::{self, FrontierAccumulator, RemovalManifest},
    AccountId, CoreError, DeviceId,
};
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type ObjectHash = [u8; 32];
pub(crate) type Author = (AccountId, DeviceId, u64);

#[derive(Default, Clone)]
struct AuthorLog {
    values: Vec<ObjectHash>,
    seen: BTreeSet<ObjectHash>,
    frontier: FrontierAccumulator,
}

#[derive(Default, Clone)]
pub(crate) struct AuthoredIndex {
    logs: BTreeMap<Author, AuthorLog>,
}

impl AuthoredIndex {
    pub(crate) fn record(
        &mut self,
        author: Author,
        hash: ObjectHash,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if let Some(log) = self.logs.get_mut(&author) {
            if !log.seen.contains(&hash) {
                log.frontier.append(hash, crypto)?;
                log.seen.insert(hash);
                log.values.push(hash);
            }
        } else {
            let mut frontier = FrontierAccumulator::default();
            frontier.append(hash, crypto)?;
            self.logs.insert(
                author,
                AuthorLog {
                    values: vec![hash],
                    seen: BTreeSet::from([hash]),
                    frontier,
                },
            );
        }
        Ok(())
    }

    pub(crate) fn frontier(&self, author: Author) -> FrontierAccumulator {
        self.logs
            .get(&author)
            .map(|log| log.frontier.clone())
            .unwrap_or_default()
    }

    pub(crate) fn manifest(
        &self,
        author: Author,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RemovalManifest, CoreError> {
        let log = self.logs.get(&author);
        let values = log.map(|log| log.values.as_slice()).unwrap_or_default();
        let manifest = frontier::build(values, crypto)?;
        let expected = self.frontier(author);
        if manifest.count() != expected.count() || manifest.root() != expected.root(crypto)? {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        Ok(manifest)
    }
}

/// The platform stores each page durably under the device's protected storage key.
/// The checkpoint identifies an immutable version so preparing a successor cannot
/// overwrite pages referenced by a previously committed snapshot.
pub trait AuthoredPageStore {
    /// Store immutable retirement pages in a separate platform namespace.
    fn write_lineage_page(
        &self,
        _: &LineagePageCheckpoint,
        _: u64,
        _: &[ObjectHash],
    ) -> Result<(), CoreError> {
        Err(CoreError::AuthoredIndexMismatch)
    }
    fn read_lineage_page(
        &self,
        _: &LineagePageCheckpoint,
        _: u64,
        _: usize,
    ) -> Result<Vec<ObjectHash>, CoreError> {
        Err(CoreError::AuthoredIndexMismatch)
    }
    fn write_page(
        &self,
        checkpoint: &PageCheckpoint,
        first: u64,
        values: &[ObjectHash],
    ) -> Result<(), CoreError>;
    fn read_page(
        &self,
        checkpoint: &PageCheckpoint,
        first: u64,
        count: usize,
    ) -> Result<Vec<ObjectHash>, CoreError>;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LineagePageCheckpoint {
    pub device: DeviceId,
    pub space: crate::SpaceId,
    pub cutoff: u64,
    pub held: bool,
    pub count: u64,
    pub root: ObjectHash,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageCheckpoint {
    pub generation: u64,
    pub owner: DeviceId,
    pub account: AccountId,
    pub author: DeviceId,
    pub count: u64,
    pub root: ObjectHash,
}

pub(crate) type Checkpoints = BTreeMap<Author, FrontierAccumulator>;
const PAGE_HASHES: usize = 1024;

pub(crate) struct PeerRoot {
    pub key: [u8; 32],
    pub generation: u64,
    pub commitment: crate::recovery::IndexCommitment,
}
pub(crate) type PeerRoots = BTreeMap<DeviceId, PeerRoot>;

pub(crate) fn decode_checkpoints(mut input: &[u8]) -> Result<(Checkpoints, PeerRoots), CoreError> {
    use crate::store::read;
    let count = read::<u32>(&mut input)? as usize;
    let mut result = BTreeMap::new();
    for _ in 0..count {
        let author = (read(&mut input)?, read(&mut input)?, 0);
        if result
            .last_key_value()
            .is_some_and(|(prior, _)| prior >= &author)
        {
            return Err(CoreError::Codec);
        }
        let state: FrontierAccumulator = read(&mut input)?;
        result.insert(author, state);
    }
    let mut peers = PeerRoots::new();
    if !input.is_empty() {
        let n = usize::from(read::<u8>(&mut input)?);
        if (n == 0 && input.is_empty()) || n > crate::MAX_DEVICES_PER_ACCOUNT {
            return Err(CoreError::Codec);
        }
        for _ in 0..n {
            let key = read(&mut input)?;
            let generation = read(&mut input)?;
            let root: crate::recovery::IndexCommitment = read(&mut input)?;
            if peers
                .last_key_value()
                .is_some_and(|(id, _)| *id >= root.device)
                || root.count == 0
            {
                return Err(CoreError::Codec);
            }
            peers.insert(
                root.device,
                PeerRoot {
                    key,
                    generation,
                    commitment: root,
                },
            );
        }
    }
    if !input.is_empty() {
        let n = read::<u32>(&mut input)?;
        if n == 0 {
            return Err(CoreError::Codec);
        }
        let mut previous = None;
        for _ in 0..n {
            let author = (
                read(&mut input)?,
                read(&mut input)?,
                read::<u64>(&mut input)?,
            );
            if author.2 == 0 || previous.is_some_and(|old| old >= author) {
                return Err(CoreError::Codec);
            }
            result.insert(author, read(&mut input)?);
            previous = Some(author);
        }
    }
    if !input.is_empty() {
        return Err(CoreError::Codec);
    }
    Ok((result, peers))
}

pub(crate) fn encode_checkpoints(
    checkpoints: &Checkpoints,
    peers: &PeerRoots,
) -> Result<Vec<u8>, CoreError> {
    use crate::store::put;
    let mut bytes = Vec::new();
    let originals = checkpoints.iter().filter(|(author, _)| author.2 == 0);
    let rotated = checkpoints.iter().filter(|(author, _)| author.2 != 0);
    put(
        &mut bytes,
        &u32::try_from(originals.clone().count()).map_err(|_| CoreError::Codec)?,
    )?;
    for ((account, device, _), state) in originals {
        put(&mut bytes, account)?;
        put(&mut bytes, device)?;
        put(&mut bytes, state)?;
    }
    let rotated_count = u32::try_from(rotated.clone().count()).map_err(|_| CoreError::Codec)?;
    if !peers.is_empty() || rotated_count > 0 {
        put(
            &mut bytes,
            &u8::try_from(peers.len()).map_err(|_| CoreError::Codec)?,
        )?;
        for peer in peers.values() {
            put(&mut bytes, &peer.key)?;
            put(&mut bytes, &peer.generation)?;
            put(&mut bytes, &peer.commitment)?;
        }
    }
    if rotated_count != 0 {
        put(&mut bytes, &rotated_count)?;
        for ((account, device, generation), state) in rotated {
            put(&mut bytes, account)?;
            put(&mut bytes, device)?;
            put(&mut bytes, generation)?;
            put(&mut bytes, state)?;
        }
    }
    Ok(bytes)
}

impl AuthoredIndex {
    pub(crate) fn checkpoints(&self) -> Checkpoints {
        self.logs
            .iter()
            .map(|(author, log)| (*author, log.frontier.clone()))
            .collect()
    }

    pub(crate) fn persist(
        &self,
        backend: Option<&dyn AuthoredPageStore>,
        owner: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        for (&(account, author, generation), log) in &self.logs {
            let key = PageCheckpoint {
                generation,
                owner,
                account,
                author,
                count: log.frontier.count(),
                root: log.frontier.root(crypto)?,
            };
            for (index, values) in log.values.chunks(PAGE_HASHES).enumerate() {
                let first = u64::try_from(index.checked_mul(PAGE_HASHES).ok_or(CoreError::Codec)?)
                    .map_err(|_| CoreError::Codec)?;
                backend
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .write_page(&key, first, values)?;
            }
        }
        Ok(())
    }

    pub(crate) fn restore(
        backend: Option<&dyn AuthoredPageStore>,
        owner: DeviceId,
        checkpoints: &Checkpoints,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let mut result = Self::default();
        for (&(account, author, generation), expected) in checkpoints {
            let key = PageCheckpoint {
                generation,
                owner,
                account,
                author,
                count: expected.count(),
                root: expected.root(crypto)?,
            };
            let mut first = 0;
            while first < key.count {
                let count = (key.count - first).min(PAGE_HASHES as u64) as usize;
                let values = backend
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .read_page(&key, first, count)?;
                if values.len() != count {
                    return Err(CoreError::AuthoredIndexMismatch);
                }
                for hash in values {
                    result.record((account, author, generation), hash, crypto)?;
                }
                first += count as u64;
            }
            if &result.frontier((account, author, generation)) != expected {
                return Err(CoreError::AuthoredIndexMismatch);
            }
        }
        Ok(result)
    }
}

/// Plaintext of a device's signed, encrypted incremental archive. A structural
/// decode alone provides no evidence that the device signed or escrowed it.
#[derive(Clone, PartialEq, Eq, Debug, tls_codec::TlsSerialize, tls_codec::TlsSize)]
pub struct AuthoredIndexArchive {
    pub device: DeviceId,
    pub before: FrontierAccumulator,
    pub pages: Vec<frontier::RemovalManifestPage>,
    pub after: FrontierAccumulator,
}

impl tls_codec::Deserialize for AuthoredIndexArchive {
    fn tls_deserialize<R: std::io::Read>(input: &mut R) -> Result<Self, tls_codec::Error> {
        use std::io::Read;
        let device = DeviceId::tls_deserialize(input)?;
        let before = FrontierAccumulator::tls_deserialize(input)?;
        let len = crate::wire::bounded_length(input, crate::MAX_WIRE_MESSAGE_BYTES)?;
        let mut body = input.take(len as u64);
        let mut pages = Vec::new();
        while body.limit() > 0 {
            pages.push(frontier::RemovalManifestPage::tls_deserialize(&mut body)?);
        }
        let after = FrontierAccumulator::tls_deserialize(input)?;
        if pages.is_empty() || before.count() >= after.count() {
            return Err(tls_codec::Error::InvalidInput);
        }
        Ok(Self {
            device,
            before,
            pages,
            after,
        })
    }
}

impl AuthoredIndexArchive {
    /// Validate identities, consecutive indices and the full frontier transition.
    /// The caller separately authenticates the outer archive and its author.
    pub fn valid_transition(
        &self,
        account: AccountId,
        signer: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        if self.device != signer
            || self.pages.is_empty()
            || self.before.count() >= self.after.count()
        {
            return Err(CoreError::Codec);
        }
        let mut state = self.before.clone();
        let mut seen = BTreeSet::new();
        for page in &self.pages {
            if (page.account, page.device) != (account, signer)
                || page.first_index != state.count()
                || page.hashes.is_empty()
            {
                return Err(CoreError::Codec);
            }
            for hash in &page.hashes {
                if !seen.insert(*hash) {
                    return Err(CoreError::Codec);
                }
                state.append(*hash, crypto)?;
            }
        }
        if state.count() != self.after.count() {
            return Err(CoreError::Codec);
        }
        Ok(state == self.after)
    }
}

/// A delta decrypted only after its archive signature has been verified against
/// the signing roster. Neither untrusted hashes nor parsed plaintext mint this evidence.
pub(crate) struct SignedDelta {
    pub(crate) object_hash: ObjectHash,
    pub(crate) delta: AuthoredIndexArchive,
}

impl AuthoredIndex {
    pub(crate) fn next_delta(
        &self,
        author: Author,
        before: &FrontierAccumulator,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<AuthoredIndexArchive>, CoreError> {
        let (account, device, _) = author;
        let values = self
            .logs
            .get(&author)
            .map(|log| log.values.as_slice())
            .unwrap_or_default();
        let first =
            usize::try_from(before.count()).map_err(|_| CoreError::AuthoredIndexMismatch)?;
        let tail = values
            .get(first..)
            .ok_or(CoreError::AuthoredIndexMismatch)?;
        if tail.is_empty() {
            return Ok(None);
        }
        let hashes = tail[..tail.len().min(PAGE_HASHES)].to_vec();
        let mut after = before.clone();
        for hash in &hashes {
            after.append(*hash, crypto)?;
        }
        Ok(Some(AuthoredIndexArchive {
            device,
            before: before.clone(),
            pages: vec![frontier::RemovalManifestPage {
                account,
                device,
                first_index: before.count(),
                hashes,
            }],
            after,
        }))
    }
}

/// The root after the first `count` hashes of the author, if `delta` contains that point.
fn root_at(
    delta: &AuthoredIndexArchive,
    count: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<Option<ObjectHash>, CoreError> {
    let mut state = delta.before.clone();
    for hash in delta.pages.iter().flat_map(|page| &page.hashes) {
        if state.count() >= count {
            break;
        }
        state.append(*hash, crypto)?;
    }
    if state.count() != count {
        return Ok(None);
    }
    state.root(crypto).map(Some)
}

/// Counts topologically order the graph. Cache one complete predecessor per
/// endpoint, so alternative batch boundaries never trigger repeated searches.
///
/// If no chain ends at the commitment, a delta that runs past it may be cut there. Its leading
/// hashes count only if they give exactly the committed root, so the commitment itself proves
/// them. Nothing after the cut enters the manifest.
pub(crate) fn rebuild(
    commitment: &crate::recovery::IndexCommitment,
    entries: &[SignedDelta],
    crypto: &impl OpenMlsCrypto,
) -> Result<RemovalManifest, CoreError> {
    let empty = (0, FrontierAccumulator::default().root(crypto)?);
    let target = (commitment.count, commitment.root);
    let mut edges = Vec::new();
    let mut longer = Vec::new();
    for entry in entries {
        let delta = &entry.delta;
        if delta.device != commitment.device {
            continue;
        }
        if delta.after.count() > commitment.count {
            longer.push((entry.object_hash, delta));
        } else {
            let before = (delta.before.count(), delta.before.root(crypto)?);
            let after = (delta.after.count(), delta.after.root(crypto)?);
            edges.push((after, entry.object_hash, before, delta));
        }
    }
    edges.sort_unstable_by_key(|(after, hash, _, _)| (*after, *hash));
    let mut reachable = BTreeMap::new();
    for (after, _, before, delta) in edges {
        if before == empty || reachable.contains_key(&before) {
            reachable.entry(after).or_insert((before, delta));
        }
    }
    if !reachable.contains_key(&target) {
        longer.sort_unstable_by_key(|(hash, _)| *hash);
        for (_, delta) in longer {
            let before = (delta.before.count(), delta.before.root(crypto)?);
            if (before == empty || reachable.contains_key(&before))
                && root_at(delta, commitment.count, crypto)? == Some(commitment.root)
            {
                reachable.insert(target, (before, delta));
                break;
            }
        }
    }
    let mut state = target;
    let mut chain = Vec::new();
    while state != empty {
        let (before, delta) = reachable
            .get(&state)
            .ok_or(CoreError::RemovalSealNotEscrowed)?;
        chain.push(*delta);
        state = *before;
    }
    let mut hashes = chain
        .into_iter()
        .rev()
        .flat_map(|delta| &delta.pages)
        .flat_map(|page| page.hashes.iter().copied())
        .collect::<Vec<_>>();
    // Only the last delta can run past the commitment.
    hashes.truncate(usize::try_from(commitment.count).map_err(|_| CoreError::Codec)?);
    let manifest = frontier::build(&hashes, crypto).map_err(|err| match err {
        CoreError::Codec => CoreError::RemovalSealNotEscrowed,
        other => other,
    })?;
    if (manifest.count(), manifest.root()) != target {
        return Err(CoreError::RemovalSealNotEscrowed);
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_traits::OpenMlsProvider;
    use tls_codec::Serialize;

    #[test]
    fn different_batch_boundaries_can_reach_the_same_commitment() {
        let p = openmls_libcrux_crypto::Provider::default();
        let crypto = p.crypto();
        let account = AccountId([1; 32]);
        let device = DeviceId([2; 16]);
        let values = [[1; 32], [2; 32], [3; 32]];
        let empty = FrontierAccumulator::default();
        let mut first = empty.clone();
        first.append(values[0], crypto).unwrap();
        let mut after = first.clone();
        for hash in &values[1..] {
            after.append(*hash, crypto).unwrap();
        }
        for (before, hashes) in [(empty, &values[..]), (first, &values[1..])] {
            let delta = AuthoredIndexArchive {
                device,
                pages: vec![frontier::RemovalManifestPage {
                    account,
                    device,
                    first_index: before.count(),
                    hashes: hashes.to_vec(),
                }],
                before,
                after: after.clone(),
            };
            assert!(delta.valid_transition(account, device, crypto).unwrap());
        }
    }

    #[test]
    fn index_rebuild_picks_lowest_objecthash_among_equivalent_entries() {
        let p = openmls_libcrux_crypto::Provider::default();
        let crypto = p.crypto();
        let account = AccountId([1; 32]);
        let device = DeviceId([2; 16]);
        let hashes = [[1; 32], [2; 32], [3; 32]];
        let mut states = vec![FrontierAccumulator::default()];
        for hash in hashes {
            let mut state = states.last().unwrap().clone();
            state.append(hash, crypto).unwrap();
            states.push(state);
        }
        let commitment = crate::recovery::IndexCommitment {
            device,
            count: 3,
            root: states[3].root(crypto).unwrap(),
        };
        let entry = |start: usize, end: usize, order: u8| {
            let delta = AuthoredIndexArchive {
                device,
                before: states[start].clone(),
                after: states[end].clone(),
                pages: vec![frontier::RemovalManifestPage {
                    account,
                    device,
                    first_index: start as u64,
                    hashes: hashes[start..end].to_vec(),
                }],
            };
            assert!(delta.valid_transition(account, device, crypto).unwrap());
            SignedDelta {
                object_hash: [order; 32],
                delta,
            }
        };
        // The lowest terminal hash has no prefix. The alternate path is complete.
        for candidates in [
            vec![entry(1, 3, 0), entry(0, 2, 2), entry(2, 3, 1)],
            vec![entry(2, 3, 1), entry(0, 2, 2), entry(1, 3, 0)],
        ] {
            let manifest = rebuild(&commitment, &candidates, crypto).unwrap();
            let page = manifest.pages(account, device).next().unwrap();
            assert_eq!(page.hashes, hashes);
        }
        assert!(matches!(
            rebuild(&commitment, &[entry(1, 3, 0)], crypto),
            Err(CoreError::RemovalSealNotEscrowed)
        ));
    }

    /// The copy names the first three entries. The device's own piece runs on to the fifth.
    #[test]
    fn a_longer_piece_counts_up_to_the_commitment_only() {
        let p = openmls_libcrux_crypto::Provider::default();
        let crypto = p.crypto();
        let account = AccountId([1; 32]);
        let device = DeviceId([2; 16]);
        let piece = |device, start: usize, hashes: &[u8]| {
            let hashes: Vec<_> = hashes.iter().map(|h| [*h; 32]).collect();
            let mut states = vec![FrontierAccumulator::default()];
            for hash in &hashes {
                let mut state = states.last().unwrap().clone();
                state.append(*hash, crypto).unwrap();
                states.push(state);
            }
            let delta = AuthoredIndexArchive {
                device,
                before: states[start].clone(),
                after: states[hashes.len()].clone(),
                pages: vec![frontier::RemovalManifestPage {
                    account,
                    device,
                    first_index: start as u64,
                    hashes: hashes[start..].to_vec(),
                }],
            };
            assert!(delta.valid_transition(account, device, crypto).unwrap());
            SignedDelta {
                object_hash: [start as u8; 32],
                delta,
            }
        };
        let three = piece(device, 0, &[1, 2, 3]).delta.after;
        let commitment = crate::recovery::IndexCommitment {
            device,
            count: 3,
            root: three.root(crypto).unwrap(),
        };
        let read = |pieces: &[SignedDelta]| {
            let manifest = rebuild(&commitment, pieces, crypto)?;
            let page = manifest.pages(account, device).next().unwrap();
            Ok(page.hashes.iter().map(|hash| hash[0]).collect::<Vec<_>>())
        };
        let refused = Err(CoreError::RemovalSealNotEscrowed);
        assert_eq!(
            read(&[piece(device, 0, &[1, 2, 3, 4, 5])]),
            Ok(vec![1, 2, 3])
        );
        // In two pieces, in either order.
        let (first, second) = ([1, 2], [1, 2, 3, 4, 5]);
        let both = || [piece(device, 0, &first), piece(device, 2, &second)];
        assert_eq!(read(&both()), Ok(vec![1, 2, 3]));
        let [a, b] = both();
        assert_eq!(read(&[b, a]), Ok(vec![1, 2, 3]));
        // The longer piece alone has no beginning.
        assert_eq!(read(&[piece(device, 2, &second)]), refused);
        // One changed entry before the end of the commitment, or two swapped ones.
        for changed in [[9, 2, 3, 4, 5], [1, 2, 9, 4, 5], [2, 1, 3, 4, 5]] {
            assert_eq!(read(&[piece(device, 0, &changed)]), refused);
        }
        // A false beginning does not get in the way of the true one.
        let mixed = [
            piece(device, 0, &[9, 2, 3, 4, 5]),
            piece(device, 0, &[1, 2, 3, 4]),
        ];
        assert_eq!(read(&mixed), Ok(vec![1, 2, 3]));
        // Shorter than the commitment, or from another device.
        assert_eq!(read(&[piece(device, 0, &[1, 2])]), refused);
        let other = DeviceId([3; 16]);
        assert_eq!(read(&[piece(other, 0, &[1, 2, 3, 4])]), refused);
    }

    #[test]
    fn authored_delta_binds_identity_offsets_and_peaks() {
        let p = openmls_libcrux_crypto::Provider::default();
        let account = AccountId([7; 32]);
        let device = DeviceId([3; 16]);
        let mut before = FrontierAccumulator::default();
        before.append([1; 32], p.crypto()).unwrap();
        let mut after = before.clone();
        after.append([2; 32], p.crypto()).unwrap();
        let mut delta = AuthoredIndexArchive {
            device,
            before,
            pages: vec![frontier::RemovalManifestPage {
                account,
                device,
                first_index: 1,
                hashes: vec![[2; 32]],
            }],
            after,
        };
        let bytes = delta.tls_serialize_detached().unwrap();
        assert_eq!(
            crate::decode_exact::<AuthoredIndexArchive>(&bytes),
            Ok(delta.clone())
        );
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Ok(true)
        );
        delta.pages[0].hashes[0] = [9; 32];
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Ok(false)
        );
        delta.pages[0].first_index = 0;
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Err(CoreError::Codec)
        );
        assert_eq!(
            delta.valid_transition(AccountId([0; 32]), device, p.crypto()),
            Err(CoreError::Codec)
        );
    }
}
