//! Local, space-scoped evidence for the two retirement manifests (spec/01).
use crate::{
    authored_index::AuthoredIndex,
    frontier::{self, AccumulatorProof, FrontierAccumulator},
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

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    Accepted,
    Held,
}

#[derive(Default, Clone)]
pub(crate) struct ScopedHistory {
    records: BTreeMap<SpaceId, BTreeMap<Hash, (RangeInclusive<u64>, Observation)>>,
    missing_checkpoint: bool,
}

impl ScopedHistory {
    // The persisted authored index carries no space, reachability or hold evidence.
    pub(crate) fn without_checkpoint() -> Self {
        Self {
            missing_checkpoint: true,
            ..Self::default()
        }
    }

    pub(crate) fn record(
        &mut self,
        space: SpaceId,
        epochs: RangeInclusive<u64>,
        hash: Hash,
        state: Observation,
    ) {
        // A successful local read is permanent evidence. A later read can be
        // held without revoking this device's earlier acceptance.
        let (_, observed) = self
            .records
            .entry(space)
            .or_default()
            .entry(hash)
            .or_insert((epochs, state));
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
        if self.missing_checkpoint {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        let mut ordinary = ManifestBuilder::default();
        let mut held = ManifestBuilder::default();
        if let Some(records) = self.records.get(&space) {
            for (&hash, (epochs, status)) in records {
                if floor <= *epochs.start() && *epochs.end() <= cutoff {
                    match status {
                        Observation::Accepted => &mut ordinary,
                        Observation::Held => &mut held,
                    }
                    .append(hash, crypto)?;
                }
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
pub struct LineageObserver(pub(crate) Arc<Mutex<Arc<AuthoredIndex>>>);
impl LineageObserver {
    pub(crate) fn record(
        &self,
        space: SpaceId,
        epochs: RangeInclusive<u64>,
        hash: Hash,
        status: Observation,
    ) -> Result<(), CoreError> {
        let mut index = self
            .0
            .lock()
            .map_err(|_| CoreError::AuthoredIndexMismatch)?;
        Arc::make_mut(&mut *index)
            .scoped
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
