//! Local observations and freeze markers travel with the authenticated edge table.
use super::{lineage::LineageTable, *};
use crate::{
    history::lineage_index::{LineageSeals, ScopedHistory},
    migration::FrozenLineage,
    space::Space,
};
use openmls::prelude::{MlsGroup, ReInitProposal};
use tls_codec::VLByteSlice;

type FrozenMap = BTreeMap<SpaceId, FrozenLineage>;

pub(crate) struct Evidence {
    pub(crate) live: BTreeMap<SpaceId, (u64, [u8; 32])>,
    pub(crate) scoped: ScopedHistory,
    frozen: BTreeMap<SpaceId, FrozenRecord>,
}

struct FrozenRecord {
    proposal: ReInitProposal,
    authenticator: [u8; 32],
    keys: [LineagePageCheckpoint; 2],
}

impl Default for Evidence {
    fn default() -> Self {
        Self {
            live: BTreeMap::new(),
            scoped: ScopedHistory::without_checkpoint(),
            frozen: BTreeMap::new(),
        }
    }
}

fn ordered<T>(map: &BTreeMap<SpaceId, T>, id: SpaceId) -> Result<(), CoreError> {
    if map.last_key_value().is_some_and(|(&last, _)| last >= id) {
        Err(CoreError::Codec)
    } else {
        Ok(())
    }
}

impl Evidence {
    pub(crate) fn capture<'s>(
        spaces: impl Iterator<Item = &'s Space>,
        scoped: &ScopedHistory,
        frozen: &FrozenMap,
    ) -> Result<Self, CoreError> {
        let mut evidence = Self::default();
        for space in spaces {
            if let Some(floor) = space
                .lineage_floor
                .filter(|_| scoped.has_checkpoint(space.id()))
            {
                evidence.live.insert(
                    space.id(),
                    (
                        floor,
                        space
                            .epoch_authenticator()
                            .try_into()
                            .map_err(|_| CoreError::Codec)?,
                    ),
                );
            }
        }
        for (&id, record) in frozen {
            evidence.frozen.insert(
                id,
                FrozenRecord {
                    proposal: record.proposal.clone(),
                    authenticator: record
                        .old_authenticator
                        .as_slice()
                        .try_into()
                        .map_err(|_| CoreError::Codec)?,
                    keys: record.seals.checkpoints(),
                },
            );
        }
        Ok(evidence)
    }

    pub(crate) fn append(
        &self,
        table: &LineageTable,
        scoped: &ScopedHistory,
        out: &mut Vec<u8>,
    ) -> Result<(), CoreError> {
        if self.live.is_empty() && self.frozen.is_empty() && table.accepted_welcomes.is_empty() {
            return Ok(());
        }
        let mut live = Vec::new();
        for (id, (floor, auth)) in &self.live {
            put(&mut live, id)?;
            put(&mut live, floor)?;
            put(&mut live, auth)?;
            scoped.encode_space(*id, &mut live)?;
        }
        put(out, &VLByteSlice(&live))?;
        let mut frozen = Vec::new();
        for (id, record) in &self.frozen {
            put(&mut frozen, id)?;
            put(&mut frozen, &record.keys[0].cutoff)?;
            put(&mut frozen, &record.authenticator)?;
            let bytes = record
                .proposal
                .tls_serialize_detached()
                .map_err(|_| CoreError::Codec)?;
            put(&mut frozen, &VLByteSlice(&bytes))?;
            for key in &record.keys {
                put(&mut frozen, &key.count)?;
                put(&mut frozen, &key.root)?;
            }
        }
        put(out, &VLByteSlice(&frozen))?;
        let mut welcomes = Vec::new();
        for (id, digest) in &table.accepted_welcomes {
            put(&mut welcomes, id)?;
            put(&mut welcomes, digest)?;
        }
        put(out, &VLByteSlice(&welcomes))
    }

    pub(super) fn decode(
        input: &mut &[u8],
        inventory: &FreshnessSection,
        device: DeviceId,
        table: &mut LineageTable,
    ) -> Result<Self, CoreError> {
        let mut result = Self::default();
        if input.is_empty() {
            return Ok(result);
        }
        let mut live = vector(input, MAX_SNAPSHOT_BYTES)?;
        let mut frozen = vector(input, MAX_SNAPSHOT_BYTES)?;
        let mut welcomes = vector(input, MAX_SNAPSHOT_BYTES)?;
        if !input.is_empty() || (live.is_empty() && frozen.is_empty() && welcomes.is_empty()) {
            return Err(CoreError::Codec);
        }
        while !live.is_empty() {
            let id = read(&mut live)?;
            ordered(&result.live, id)?;
            let floor = read(&mut live)?;
            let auth = read(&mut live)?;
            if inventory.spaces.get(&id).is_none_or(|g| g.epoch < floor) {
                return Err(CoreError::Codec);
            }
            result.scoped.decode_space(id, &mut live)?;
            result.live.insert(id, (floor, auth));
        }
        let mut total_hashes = 0u64;
        while !frozen.is_empty() {
            let id = read(&mut frozen)?;
            ordered(&result.frozen, id)?;
            let cutoff = read(&mut frozen)?;
            let authenticator = read(&mut frozen)?;
            let proposal_bytes = vector(&mut frozen, crate::MAX_WIRE_MESSAGE_BYTES)?;
            let proposal_value =
                <ReInitProposal as tls_codec::DeserializeBytes>::tls_deserialize_exact_bytes(
                    proposal_bytes,
                )
                .map_err(|_| CoreError::Codec)?;
            let target = SpaceId::from_group_id(proposal_value.group_id())?;
            if proposal_value.version() != openmls::prelude::ProtocolVersion::Mls10 {
                return Err(CoreError::MigrationRejected);
            }
            crate::check_suite(proposal_value.ciphersuite())?;
            crate::space::SpaceRule::read(proposal_value.extensions(), target)?;
            let body = proposal_value
                .extensions()
                .unknown(crate::space::LINEAGE)
                .ok_or(CoreError::Codec)?;
            let binding = crate::history::bridge::Lineage::decode_for(&body.0, Some(target))?;
            if let Some(successor) = table.successor(id) {
                let context = table.historical_context(id)?;
                if successor != target || !context.matches_retirement(&body.0) {
                    return Err(CoreError::SuccessorForkDetected);
                }
            }
            let f = binding.fields;
            crate::check_version(f.old_protocol_version)?;
            if f.old_suite != u16::from(GOTTHARD_SUITE) {
                return Err(CoreError::UnsupportedSuite);
            }
            if f.old_space != id
                || f.old_last_epoch != cutoff
                || f.old_epoch_authenticator != authenticator
                || table
                    .successor(id)
                    .map_or_else(|| !inventory.spaces.contains_key(&id), |s| s != target)
            {
                return Err(CoreError::Codec);
            }
            let mut key = |held| -> Result<LineagePageCheckpoint, CoreError> {
                let count: u64 = read(&mut frozen)?;
                total_hashes = total_hashes.checked_add(count).ok_or(CoreError::Codec)?;
                bound(
                    usize::try_from(total_hashes).map_err(|_| CoreError::Codec)?,
                    MAX_SNAPSHOT_BYTES / 32,
                )?;
                Ok(LineagePageCheckpoint {
                    device,
                    space: id,
                    cutoff,
                    held,
                    count,
                    root: read(&mut frozen)?,
                })
            };
            let keys = [key(false)?, key(true)?];
            result.frozen.insert(
                id,
                FrozenRecord {
                    proposal: proposal_value,
                    authenticator,
                    keys,
                },
            );
        }
        while !welcomes.is_empty() {
            let id = read(&mut welcomes)?;
            ordered(&table.accepted_welcomes, id)?;
            if table.successor(id).is_none() {
                return Err(CoreError::Codec);
            }
            table.accepted_welcomes.insert(id, read(&mut welcomes)?);
        }
        Ok(result)
    }

    pub(super) fn has_frozen(&self) -> bool {
        !self.frozen.is_empty()
    }

    pub(super) fn continues(
        &self,
        previous: &Self,
        previous_table: &LineageTable,
        freshness: &FreshnessSection,
        lineage: &LineageTable,
    ) -> Result<(), CoreError> {
        for (&id, old) in &previous.frozen {
            if let Some(new) = self.frozen.get(&id) {
                if new.keys == old.keys
                    && new.authenticator == old.authenticator
                    && new.proposal == old.proposal
                {
                    continue;
                }
                if new.keys[0].cutoff <= old.keys[0].cutoff
                    || previous_table.successor(id).is_some()
                {
                    return Err(CoreError::SuccessorForkDetected);
                }
                continue;
            }
            // The only way out of a staged parent is an ordinary epoch advance.
            // Once adoption records an edge, both pinned local partitions are immutable.
            if lineage.successor(id).is_some()
                || freshness
                    .spaces
                    .get(&id)
                    .is_none_or(|g| g.epoch <= old.keys[0].cutoff)
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        }
        Ok(())
    }

    pub(crate) fn check_group(&self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        if self
            .live
            .get(&id)
            .is_some_and(|(_, auth)| auth != group.epoch_authenticator().as_slice())
        {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        if let Some(record) = self.frozen.get(&id) {
            if record.keys[0].cutoff > group.epoch().as_u64()
                || (group.epoch().as_u64() == record.keys[0].cutoff
                    && (group.epoch_authenticator().as_slice() != record.authenticator
                        || group
                            .pending_commit()
                            .and_then(|c| c.reinit_proposal())
                            .is_some_and(|p| p != &record.proposal)))
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        }
        Ok(())
    }

    pub(super) fn restore_seals(
        &self,
        store: Option<&dyn AuthoredPageStore>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<FrozenMap, CoreError> {
        self.frozen
            .iter()
            .map(|(&id, r)| {
                Ok((
                    id,
                    FrozenLineage {
                        old_authenticator: r.authenticator.to_vec(),
                        proposal: r.proposal.clone(),
                        seals: Arc::new(LineageSeals::restore(&r.keys, store, crypto)?),
                    },
                ))
            })
            .collect()
    }
}
