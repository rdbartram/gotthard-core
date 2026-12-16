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
    suspension: Option<crate::migration::Suspension>,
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
            if frozen
                .get(&space.id())
                .is_some_and(|r| r.suspension.is_some())
            {
                continue;
            }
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
                    suspension: record.suspension,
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
        if self.live.is_empty()
            && self.frozen.is_empty()
            && table.accepted_welcomes.is_empty()
            && table.opened.is_empty()
        {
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
        put(out, &VLByteSlice(&welcomes))?;
        // Optional suffix preserves existing staged and adopted section 8 records.
        let mut suspended = Vec::new();
        for (id, record) in &self.frozen {
            if let Some(stamp) = record.suspension {
                put(&mut suspended, id)?;
                put(&mut suspended, &stamp.committer.u32())?;
                put(&mut suspended, &stamp.authenticator)?;
            }
        }
        if !suspended.is_empty() || !table.opened.is_empty() {
            put(out, &VLByteSlice(&suspended))?;
        }
        if !table.opened.is_empty() {
            let mut opened = Vec::new();
            for (anchor, depth) in &table.opened {
                put(&mut opened, anchor)?;
                put(&mut opened, depth)?;
            }
            put(out, &VLByteSlice(&opened))?;
        }
        Ok(())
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
        let mut suspended: &[u8] = if input.is_empty() {
            &[]
        } else {
            let rows = vector(input, MAX_SNAPSHOT_BYTES)?;
            if rows.is_empty() && input.is_empty() {
                return Err(CoreError::Codec);
            }
            rows
        };
        if !input.is_empty() {
            let mut opened = vector(input, MAX_SNAPSHOT_BYTES)?;
            if opened.is_empty() {
                return Err(CoreError::Codec);
            }
            while !opened.is_empty() {
                let anchor = read(&mut opened)?;
                ordered(&table.opened, anchor)?;
                let depth = read::<u8>(&mut opened)?;
                if !inventory.spaces.contains_key(&anchor)
                    || depth == 0
                    || usize::from(depth) > crate::limits::MAX_BRIDGE_DEPTH
                {
                    return Err(CoreError::Codec);
                }
                table.opened.insert(anchor, depth);
            }
        }
        if !input.is_empty()
            || (live.is_empty()
                && frozen.is_empty()
                && welcomes.is_empty()
                && table.opened.is_empty())
        {
            return Err(CoreError::Codec);
        }
        while !live.is_empty() {
            let id = read(&mut live)?;
            ordered(&result.live, id)?;
            let floor = read(&mut live)?;
            let auth = read(&mut live)?;
            let max_epoch = inventory.spaces.get(&id).ok_or(CoreError::Codec)?.epoch;
            if max_epoch < floor {
                return Err(CoreError::Codec);
            }
            result.scoped.decode_space(id, max_epoch, &mut live)?;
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
                    suspension: None,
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
        let mut previous = None;
        while !suspended.is_empty() {
            let id = read(&mut suspended)?;
            let position: u32 = read(&mut suspended)?;
            if previous.is_some_and(|p| p >= id) || position as usize >= crate::MAX_GROUP_LEAVES {
                return Err(CoreError::Codec);
            }
            let record = result.frozen.get_mut(&id).ok_or(CoreError::Codec)?;
            record.suspension = Some(crate::migration::Suspension {
                committer: openmls::prelude::LeafNodeIndex::new(position),
                authenticator: read(&mut suspended)?,
            });
            previous = Some(id);
        }
        Ok(result)
    }

    /// Section bytes are public on DeviceSnapshot. Mint freeze/committer
    /// evidence only from the local record installed by migration admission.
    pub(super) fn check_capture(&self, local: &FrozenMap) -> Result<(), CoreError> {
        if self.frozen.len() != local.len()
            || self.frozen.iter().any(|(id, wire)| {
                local.get(id).is_none_or(|r| {
                    r.proposal != wire.proposal
                        || r.suspension != wire.suspension
                        || r.old_authenticator != wire.authenticator
                        || r.seals.checkpoints() != wire.keys
                })
            })
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(())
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
                    && ((new.proposal == old.proposal && new.suspension == old.suspension)
                        || (old.suspension.is_none()
                            && new.suspension.is_some()
                            && previous_table.successor(id).is_none()))
                {
                    continue;
                }
                if old.suspension.is_some()
                    || new.keys[0].cutoff <= old.keys[0].cutoff
                    || previous_table.successor(id).is_some()
                {
                    return Err(CoreError::SuccessorForkDetected);
                }
                continue;
            }
            // The only way out of a staged parent is an ordinary epoch advance.
            // Once adoption records an edge, both pinned local partitions are immutable.
            if old.suspension.is_some()
                || lineage.successor(id).is_some()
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

    pub(super) fn suspended_group(&self, id: SpaceId, group: &MlsGroup) -> bool {
        self.frozen.get(&id).is_some_and(|r| {
            r.suspension.is_some_and(|stamp| {
                !group.is_active()
                    && r.keys[0].cutoff.checked_add(1) == Some(group.epoch().as_u64())
                    && group.epoch_authenticator().as_slice() == stamp.authenticator
                    && group.member_at(stamp.committer).is_some()
            })
        })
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
            if record.suspension.is_some() && !self.suspended_group(id, group) {
                return Err(CoreError::SuccessorForkDetected);
            }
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
                        suspension: r.suspension,
                        old_authenticator: r.authenticator.to_vec(),
                        proposal: r.proposal.clone(),
                        seals: Arc::new(LineageSeals::restore(&r.keys, store, crypto)?),
                    },
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_libcrux_crypto::Provider;

    fn seed(name: &str) -> Vec<(u16, Vec<u8>)> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/seeds/snapshot_sections")
            .join(name);
        crate::decode_exact(&std::fs::read(path).unwrap()).unwrap()
    }

    // The four fields in section 8 are independently length-prefixed.
    fn parts(section: &[u8]) -> Vec<Vec<u8>> {
        let mut tail = section;
        let mut parts = Vec::new();
        while !tail.is_empty() {
            parts.push(vector(&mut tail, MAX_SNAPSHOT_BYTES).unwrap().to_vec());
        }
        assert!(tail.is_empty());
        parts
    }

    fn encode_parts(fields: &[Vec<u8>]) -> Vec<u8> {
        let mut section = Vec::new();
        for field in fields {
            put(&mut section, &VLByteSlice(field)).unwrap();
        }
        section
    }

    #[test]
    fn section_eight_parser_rejects_malformed_evidence_exactly() {
        let p = Provider::default();
        let mut snapshot = seed("adopted_lineage.bin");
        let good = parts(&snapshot[7].1);
        let original = snapshot.tls_serialize_detached().unwrap();
        assert_eq!(
            fuzz_snapshot_sections_roundtrip(&original, p.crypto()).unwrap(),
            original
        );
        let mut check = |body: Vec<u8>, expected| {
            snapshot[7].1 = body;
            assert_eq!(
                fuzz_snapshot_sections_roundtrip(
                    &snapshot.tls_serialize_detached().unwrap(),
                    p.crypto()
                )
                .err(),
                Some(expected)
            );
        };
        check(vec![0; 4], CoreError::Codec);
        let mut wire = encode_parts(&good);
        wire.pop();
        check(wire, CoreError::Codec);
        let mut wire = encode_parts(&good);
        wire.push(0);
        check(wire, CoreError::Codec);
        let mut cursor = good[0].as_slice();
        // Locate the two rows structurally, independently of random space IDs.
        let mut child_offset = None;
        let mut parent_offset = None;
        while !cursor.is_empty() {
            let row = good[0].len() - cursor.len();
            let _id: SpaceId = read(&mut cursor).unwrap();
            let _suite: u16 = read(&mut cursor).unwrap();
            let _version: u16 = read(&mut cursor).unwrap();
            if read::<u8>(&mut cursor).unwrap() == 1 {
                let _successor: SpaceId = read(&mut cursor).unwrap();
                parent_offset = Some(row);
            }
            if read::<u8>(&mut cursor).unwrap() == 1 {
                child_offset = Some(good[0].len() - cursor.len());
                let _: crate::history::bridge::LineageFields = read(&mut cursor).unwrap();
                assert_eq!(read::<u8>(&mut cursor).unwrap(), 0);
            }
        }
        let child = child_offset.unwrap();
        // Old suite and version embedded in the successor must match its parent row.
        for field in [40, 42] {
            let mut bad = good.clone();
            bad[0][child + field] ^= 1;
            check(encode_parts(&bad), CoreError::Codec);
        }
        let mut bad = good.clone();
        let parent = parent_offset.unwrap();
        let own: [u8; 32] = bad[0][parent..parent + 32].try_into().unwrap();
        bad[0][parent + 37..parent + 69].copy_from_slice(&own);
        check(encode_parts(&bad), CoreError::Codec);
        let mut bad = good.clone();
        bad[4].clear();
        check(encode_parts(&bad), CoreError::Codec);
        let mut bad = good.clone();
        bad[4][32..36].copy_from_slice(&(crate::MAX_GROUP_LEAVES as u32).to_be_bytes());
        check(encode_parts(&bad), CoreError::Codec);
        let mut bad = good.clone();
        bad[4][..32].copy_from_slice(&good[3][32..64]); // digest, not a frozen predecessor ID
        check(encode_parts(&bad), CoreError::Codec);
        // One duplicated ID per nonempty local table.
        for n in 1..good.len() {
            let mut bad = good.clone();
            assert!(!bad[n].is_empty());
            bad[n].extend_from_slice(&good[n]);
            check(encode_parts(&bad), CoreError::Codec);
        }
        let mut bad = good.clone();
        bad[1][32..40].copy_from_slice(&u64::MAX.to_be_bytes());
        check(encode_parts(&bad), CoreError::Codec);
        let mut bad = good.clone();
        bad[3][..32].fill(0);
        check(encode_parts(&bad), CoreError::Codec);
        for i in [32, 40] {
            let mut bad = good.clone();
            bad[2][i] ^= 1;
            check(encode_parts(&bad), CoreError::Codec);
        }
        let mut tail = &good[2][72..];
        vector(&mut tail, crate::MAX_WIRE_MESSAGE_BYTES).unwrap();
        let count = good[2].len() - tail.len();
        let mut bad = good.clone();
        bad[2][count..count + 8]
            .copy_from_slice(&(MAX_SNAPSHOT_BYTES as u64 / 32 + 1).to_be_bytes());
        check(
            encode_parts(&bad),
            CoreError::LimitExceeded {
                what: "device state",
            },
        );
        let mut bad = good.clone();
        bad[2][count..count + 8].copy_from_slice(&1u64.to_be_bytes());
        bad[2][count + 40..count + 48].copy_from_slice(&u64::MAX.to_be_bytes());
        check(encode_parts(&bad), CoreError::Codec);
        let mut bad = good.clone();
        bad[0][36] = 2; // invalid optional-successor tag
        check(encode_parts(&bad), CoreError::Codec);
    }

    #[test]
    fn observation_epochs_are_bounded_by_the_inventory_group_epoch() {
        let mut snapshot = seed("valid_scoped.bin");
        let good = parts(&snapshot[7].1);
        let p = Provider::default();
        for (first, end, tag, expected) in [
            (0u64, 0u64, 0, None),
            (1, 0, 0, Some(CoreError::Codec)),
            (0, 1, 0, Some(CoreError::Codec)),
            (0, 0, 2, Some(CoreError::Codec)),
        ] {
            let mut fields = good.clone();
            // One live epoch-zero group with an empty observations vector.
            fields[1].truncate(72);
            let mut row = vec![0x23; 32];
            row.extend(first.to_be_bytes());
            row.extend(end.to_be_bytes());
            row.push(tag);
            put(&mut fields[1], &VLByteSlice(&row)).unwrap();
            snapshot[7].1 = encode_parts(&fields);
            assert_eq!(
                fuzz_snapshot_sections_roundtrip(
                    &snapshot.tls_serialize_detached().unwrap(),
                    p.crypto()
                )
                .err(),
                expected
            );
        }
    }
}
