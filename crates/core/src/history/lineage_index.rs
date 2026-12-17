//! Local, space-scoped evidence for the two retirement manifests (spec/01).
use crate::{
    frontier::{self, AccumulatorProof, FrontierAccumulator},
    store::lineage::LineageTable,
    CoreError, SecurityEvent, SecurityEventSink, SpaceId,
};
use openmls_traits::crypto::OpenMlsCrypto;
use std::ops::RangeInclusive;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

type Hash = [u8; 32];
const PAGE_HASHES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    Accepted,
    Held,
}

/// What this device accepted or held in one of its memberships.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observed(BTreeMap<Hash, (RangeInclusive<u64>, Observation)>);

impl Observed {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        use crate::store::put;
        let mut rows = Vec::new();
        for (hash, (epochs, state)) in &self.0 {
            put(&mut rows, hash)?;
            put(&mut rows, epochs.start())?;
            put(&mut rows, epochs.end())?;
            put(&mut rows, &u8::from(matches!(state, Observation::Held)))?;
        }
        put(out, &tls_codec::VLByteSlice(&rows))
    }

    pub(crate) fn decode(max_epoch: u64, input: &mut &[u8]) -> Result<Self, CoreError> {
        use crate::store::{read, vector};
        let mut rows = vector(input, crate::MAX_SNAPSHOT_BYTES)?;
        let mut observed = Self::default();
        while !rows.is_empty() {
            let hash = read(&mut rows)?;
            let first: u64 = read(&mut rows)?;
            let end: u64 = read(&mut rows)?;
            let observation = match read::<u8>(&mut rows)? {
                0 => Observation::Accepted,
                1 => Observation::Held,
                _ => return Err(CoreError::Codec),
            };
            if observed
                .0
                .last_key_value()
                .is_some_and(|(last, _)| *last >= hash)
                || first > end
                || end > max_epoch
            {
                return Err(CoreError::Codec);
            }
            observed.record(first..=end, hash, observation);
        }
        Ok(observed)
    }

    pub(crate) fn record(&mut self, epochs: RangeInclusive<u64>, hash: Hash, state: Observation) {
        // A successful local read is permanent evidence. A later read can be
        // held without revoking this device's earlier acceptance.
        let (_, observed) = self.0.entry(hash).or_insert((epochs, state));
        if matches!(state, Observation::Accepted) {
            *observed = Observation::Accepted;
        }
    }

    pub(crate) fn freeze(
        &self,
        space: SpaceId,
        floor: u64,
        device: crate::DeviceId,
        cutoff: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<LineageSeals, CoreError> {
        let mut ordinary = ManifestBuilder::default();
        let mut held = ManifestBuilder::default();
        for (&hash, (epochs, status)) in &self.0 {
            if floor <= *epochs.start() && *epochs.end() <= cutoff {
                match status {
                    Observation::Accepted => &mut ordinary,
                    Observation::Held => &mut held,
                }
                .append(hash, crypto)?;
            }
        }
        Ok(LineageSeals {
            space,
            device,
            cutoff,
            ordinary: ordinary.finish(crypto)?,
            held: held.finish(crypto)?,
        })
    }
}

/// Handle to a device's authenticated index. Only the typed core read paths
/// can record an observation, after checking its signed space and epoch.
#[derive(Clone)]
pub struct LineageObserver(pub(crate) Arc<Mutex<LineageTable>>);
impl LineageObserver {
    pub(crate) fn record(
        &self,
        space: SpaceId,
        epochs: RangeInclusive<u64>,
        hash: Hash,
        status: Observation,
    ) -> Result<(), CoreError> {
        self.0
            .lock()
            .map_err(|_| CoreError::AuthoredIndexMismatch)?
            .record(space, epochs, hash, status);
        Ok(())
    }
}

pub struct LineageSink<'a> {
    pub(crate) index: LineageObserver,
    pub(crate) events: &'a mut dyn SecurityEventSink,
}
impl SecurityEventSink for LineageSink<'_> {
    fn emit(&mut self, e: SecurityEvent) {
        self.events.emit(e);
    }
    fn wants_events(&self) -> bool {
        self.events.wants_events()
    }
    fn lineage_observer(&self) -> Option<&LineageObserver> {
        Some(&self.index)
    }
}

pub(crate) fn observe(
    sink: &dyn SecurityEventSink,
    space: SpaceId,
    epochs: RangeInclusive<u64>,
    hash: Hash,
    state: Observation,
) -> Result<(), CoreError> {
    if let Some(index) = sink.lineage_observer() {
        index.record(space, epochs, hash, state)?;
    }
    Ok(())
}

/// One immutable view of both partitions at the last content-bearing epoch.
pub struct LineageSeals {
    space: SpaceId,
    device: crate::DeviceId,
    cutoff: u64,
    ordinary: LineageManifest,
    held: LineageManifest,
}

impl LineageSeals {
    pub fn space(&self) -> SpaceId {
        self.space
    }
    pub fn device(&self) -> crate::DeviceId {
        self.device
    }
    pub fn cutoff(&self) -> u64 {
        self.cutoff
    }
    pub fn ordinary(&self) -> &LineageManifest {
        &self.ordinary
    }
    pub fn held(&self) -> &LineageManifest {
        &self.held
    }
}

#[derive(Default)]
struct ManifestBuilder {
    accumulator: FrontierAccumulator,
    pages: Vec<Vec<Hash>>,
}
impl ManifestBuilder {
    fn append(&mut self, hash: Hash, crypto: &impl OpenMlsCrypto) -> Result<(), CoreError> {
        self.accumulator.append(hash, crypto)?;
        if self.pages.last().is_none_or(|p| p.len() == PAGE_HASHES) {
            self.pages.push(Vec::with_capacity(PAGE_HASHES));
        }
        self.pages.last_mut().ok_or(CoreError::Codec)?.push(hash);
        Ok(())
    }
    fn finish(self, crypto: &impl OpenMlsCrypto) -> Result<LineageManifest, CoreError> {
        Ok(LineageManifest {
            root: self.accumulator.root(crypto)?,
            data: self,
        })
    }
}

pub struct LineageManifest {
    root: Hash,
    data: ManifestBuilder,
}
impl LineageManifest {
    pub fn root(&self) -> Hash {
        self.root
    }
    pub fn count(&self) -> u64 {
        self.data.accumulator.count()
    }
    pub(crate) fn contains(&self, hash: &Hash) -> bool {
        let pages = &self.data.pages;
        let first = pages.partition_point(|page| page.last().is_some_and(|last| last < hash));
        pages
            .get(first)
            .is_some_and(|page| page.binary_search(hash).is_ok())
    }
    /// Contiguous pages in canonical unsigned-byte order.
    pub fn pages(&self) -> impl Iterator<Item = (u64, &[Hash])> {
        self.data.pages.iter().scan(0u64, |first, page| {
            let start = *first;
            *first = first.checked_add(page.len() as u64)?;
            Some((start, page.as_slice()))
        })
    }
    pub fn prove(
        &self,
        index: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<AccumulatorProof, CoreError> {
        frontier::prove_at(
            &self.data.accumulator,
            index,
            |i| {
                let i = usize::try_from(i).ok()?;
                self.data
                    .pages
                    .get(i / PAGE_HASHES)?
                    .get(i % PAGE_HASHES)
                    .copied()
            },
            crypto,
        )
    }
}

impl LineageSeals {
    pub(crate) fn checkpoints(&self) -> [crate::store::LineagePageCheckpoint; 2] {
        [(&self.ordinary, false), (&self.held, true)].map(|(manifest, held)| {
            crate::store::LineagePageCheckpoint {
                device: self.device,
                space: self.space,
                cutoff: self.cutoff,
                held,
                count: manifest.count(),
                root: manifest.root(),
            }
        })
    }

    pub(crate) fn persist(
        &self,
        store: Option<&dyn crate::store::AuthoredPageStore>,
    ) -> Result<(), CoreError> {
        for (key, manifest) in self.checkpoints().iter().zip([&self.ordinary, &self.held]) {
            for (first, values) in manifest.pages() {
                store
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .write_lineage_page(key, first, values)?;
            }
        }
        Ok(())
    }

    pub(crate) fn restore(
        keys: &[crate::store::LineagePageCheckpoint; 2],
        store: Option<&dyn crate::store::AuthoredPageStore>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let restore = |key: &crate::store::LineagePageCheckpoint| {
            let mut builder = ManifestBuilder::default();
            let mut previous = None;
            let mut first = 0;
            while first < key.count {
                let count = (key.count - first).min(PAGE_HASHES as u64) as usize;
                let values = store
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .read_lineage_page(key, first, count)?;
                if values.len() != count {
                    return Err(CoreError::AuthoredIndexMismatch);
                }
                for hash in values {
                    if previous.is_some_and(|last| last >= hash) {
                        return Err(CoreError::AuthoredIndexMismatch);
                    }
                    builder.append(hash, crypto)?;
                    previous = Some(hash);
                }
                first += count as u64;
            }
            let manifest = builder.finish(crypto)?;
            if manifest.root() != key.root {
                return Err(CoreError::AuthoredIndexMismatch);
            }
            Ok(manifest)
        };
        let ordinary = restore(&keys[0])?;
        let held = restore(&keys[1])?;
        let mut accepted = ordinary.data.pages.iter().flatten().peekable();
        for hash in held.data.pages.iter().flatten() {
            while accepted.next_if(|value| *value < hash).is_some() {}
            if accepted.peek() == Some(&hash) {
                return Err(CoreError::AuthoredIndexMismatch);
            }
        }
        Ok(Self {
            device: keys[0].device,
            space: keys[0].space,
            cutoff: keys[0].cutoff,
            ordinary,
            held,
        })
    }
}
