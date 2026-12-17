//! Local observations and freeze markers travel with the authenticated edge table.
use super::{
    lineage::{LineageTable, Membership},
    *,
};
use crate::{
    history::lineage_index::{LineageSeals, Observed},
    migration::FrozenLineage,
    space::Space,
};
use openmls::prelude::{MlsGroup, ReInitProposal};
use tls_codec::VLByteSlice;

/// How a membership ended. 1 is reserved for "left by the person" and refused until then.
const REMOVED: u8 = 0;

type FrozenMap = BTreeMap<Own, FrozenLineage>;

#[derive(Default)]
pub(crate) struct Evidence {
    pub(crate) live: BTreeMap<Own, (u64, [u8; 32])>,
    frozen: BTreeMap<Own, FrozenRecord>,
}

struct FrozenRecord {
    suspension: Option<crate::migration::Suspension>,
    proposal: ReInitProposal,
    authenticator: [u8; 32],
    keys: [LineagePageCheckpoint; 2],
}

fn ordered<K: Ord, T>(map: &BTreeMap<K, T>, id: K) -> Result<(), CoreError> {
    if map.last_key_value().is_some_and(|(last, _)| *last >= id) {
        Err(CoreError::Codec)
    } else {
        Ok(())
    }
}

fn read_own(input: &mut &[u8]) -> Result<Own, CoreError> {
    Ok((read(input)?, read(input)?))
}

impl Evidence {
    pub(crate) fn capture<'s>(
        spaces: impl Iterator<Item = &'s Space>,
        table: &LineageTable,
        frozen: &FrozenMap,
    ) -> Result<Self, CoreError> {
        let mut evidence = Self::default();
        for space in spaces {
            if frozen
                .get(&space.own())
                .is_some_and(|r| r.suspension.is_some())
            {
                continue;
            }
            if let Some(floor) = space
                .lineage_floor
                .filter(|_| table.observed(space.own()).is_some())
            {
                evidence.live.insert(
                    space.own(),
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

    pub(crate) fn append(&self, table: &LineageTable, out: &mut Vec<u8>) -> Result<(), CoreError> {
        if self.live.is_empty()
            && self.frozen.is_empty()
            && table.accepted_welcomes.is_empty()
            && table.opened.is_empty()
            && table.ended.is_empty()
        {
            return Ok(());
        }
        let mut live = Vec::new();
        for (own, (floor, auth)) in &self.live {
            put(&mut live, &own.0)?;
            put(&mut live, floor)?;
            put(&mut live, auth)?;
            let observed = table.observed(*own).ok_or(CoreError::Codec)?;
            observed.encode(&mut live)?;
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
        let mut suspended = Vec::new();
        for (id, record) in &self.frozen {
            if let Some(stamp) = record.suspension {
                put(&mut suspended, id)?;
                put(&mut suspended, &stamp.committer.u32())?;
                put(&mut suspended, &stamp.authenticator)?;
            }
        }
        put(out, &VLByteSlice(&suspended))?;
        let mut opened = Vec::new();
        for (anchor, depth) in &table.opened {
            put(&mut opened, anchor)?;
            put(&mut opened, depth)?;
        }
        put(out, &VLByteSlice(&opened))?;
        let mut ended = Vec::new();
        for (own, last_epoch) in &table.ended {
            put(&mut ended, own)?;
            put(&mut ended, last_epoch)?;
            put(&mut ended, &REMOVED)?;
        }
        put(out, &VLByteSlice(&ended))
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
        let mut suspended = vector(input, MAX_SNAPSHOT_BYTES)?;
        let mut opened = vector(input, MAX_SNAPSHOT_BYTES)?;
        let mut ended = vector(input, MAX_SNAPSHOT_BYTES)?;
        let empty = [live, frozen, welcomes, suspended, opened, ended];
        if !input.is_empty() || empty.iter().all(|rows| rows.is_empty()) {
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
        while !ended.is_empty() {
            let own = read_own(&mut ended)?;
            ordered(&table.ended, own)?;
            table.ended.insert(own, read(&mut ended)?);
            if read::<u8>(&mut ended)? != REMOVED {
                return Err(CoreError::Codec);
            }
        }
        while !live.is_empty() {
            let id = read(&mut live)?;
            let group = inventory.spaces.get(&id).ok_or(CoreError::Codec)?;
            let (own, max_epoch) = ((id, group.membership), group.epoch);
            ordered(&result.live, own)?;
            let floor = read(&mut live)?;
            let auth = read(&mut live)?;
            if max_epoch < floor {
                return Err(CoreError::Codec);
            }
            table.begin(own, max_epoch, Observed::decode(max_epoch, &mut live)?);
            result.live.insert(own, (floor, auth));
        }
        let mut total_hashes = 0u64;
        while !frozen.is_empty() {
            let own = read_own(&mut frozen)?;
            let id = own.0;
            ordered(&result.frozen, own)?;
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
            if let Some(successor) = table
                .successor(id)
                .filter(|_| table.replaced(id) == Some(own))
            {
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
                own,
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
            let own = read_own(&mut suspended)?;
            let position: u32 = read(&mut suspended)?;
            if previous.is_some_and(|p| p >= own) || position as usize >= crate::MAX_GROUP_LEAVES {
                return Err(CoreError::Codec);
            }
            let record = result.frozen.get_mut(&own).ok_or(CoreError::Codec)?;
            record.suspension = Some(crate::migration::Suspension {
                committer: openmls::prelude::LeafNodeIndex::new(position),
                authenticator: read(&mut suspended)?,
            });
            previous = Some(own);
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
        freshness: &FreshnessSection,
        lineage: &LineageTable,
    ) -> Result<(), CoreError> {
        for (own, old) in &previous.frozen {
            let id = own.0;
            if let Some(new) = self.frozen.get(own) {
                if new.keys == old.keys
                    && new.authenticator == old.authenticator
                    && ((new.proposal == old.proposal && new.suspension == old.suspension)
                        || (old.suspension.is_none() && new.suspension.is_some()))
                {
                    continue;
                }
                // Only a suspended record can be upgraded for good, so this covers it.
                if old.suspension.is_some() || new.keys[0].cutoff <= old.keys[0].cutoff {
                    return Err(CoreError::SuccessorForkDetected);
                }
                continue;
            }
            // The only ways out of a staged parent are an ordinary epoch advance and a
            // removal, both in the same membership. Another one proves nothing.
            let removed = lineage.ended.get(own).copied();
            if old.suspension.is_some()
                || lineage.replaced(id) == Some(*own)
                || removed.is_none_or(|last| last < old.keys[0].cutoff)
                    && freshness
                        .spaces
                        .get(&id)
                        .is_none_or(|g| g.membership != own.1 || g.epoch <= old.keys[0].cutoff)
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        }
        Ok(())
    }

    pub(super) fn suspended_group(&self, own: Own, group: &MlsGroup) -> bool {
        self.frozen.get(&own).is_some_and(|r| {
            r.suspension.is_some_and(|stamp| {
                !group.is_active()
                    && r.keys[0].cutoff.checked_add(1) == Some(group.epoch().as_u64())
                    && group.epoch_authenticator().as_slice() == stamp.authenticator
                    && group.member_at(stamp.committer).is_some()
            })
        })
    }

    pub(crate) fn check_group(
        &self,
        membership: Membership,
        group: &MlsGroup,
    ) -> Result<(), CoreError> {
        let own = (SpaceId::from_group_id(group.group_id())?, membership);
        if self
            .live
            .get(&own)
            .is_some_and(|(_, auth)| auth != group.epoch_authenticator().as_slice())
        {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        if let Some(record) = self.frozen.get(&own) {
            if record.suspension.is_some() && !self.suspended_group(own, group) {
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

    // The fields in section 8 are independently length-prefixed.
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
        let snapshot_freshness = snapshot[3].1.clone();
        let original = snapshot.tls_serialize_detached().unwrap();
        assert_eq!(
            fuzz_snapshot_sections_roundtrip(&original, p.crypto()).unwrap(),
            original
        );
        let mut check = |body: Vec<u8>, expected: Option<CoreError>| {
            snapshot[7].1 = body;
            assert_eq!(
                fuzz_snapshot_sections_roundtrip(
                    &snapshot.tls_serialize_detached().unwrap(),
                    p.crypto()
                )
                .err(),
                expected
            );
        };
        check(vec![0; 4], Some(CoreError::Codec));
        let mut wire = encode_parts(&good);
        wire.pop();
        check(wire, Some(CoreError::Codec));
        let mut wire = encode_parts(&good);
        wire.push(0);
        check(wire, Some(CoreError::Codec));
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
                let _successor: Own = read_own(&mut cursor).unwrap();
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
            check(encode_parts(&bad), Some(CoreError::Codec));
        }
        let mut bad = good.clone();
        let parent = parent_offset.unwrap();
        let own: [u8; 32] = bad[0][parent..parent + 32].try_into().unwrap();
        bad[0][parent + 37..parent + 69].copy_from_slice(&own);
        check(encode_parts(&bad), Some(CoreError::Codec));
        let mut bad = good.clone();
        bad[4][48..52].copy_from_slice(&(crate::MAX_GROUP_LEAVES as u32).to_be_bytes());
        check(encode_parts(&bad), Some(CoreError::Codec));
        let mut bad = good.clone();
        bad[4][..32].copy_from_slice(&good[3][32..64]); // digest, not a frozen predecessor ID
        check(encode_parts(&bad), Some(CoreError::Codec));
        // One duplicated ID per nonempty local table.
        for n in 1..good.len() {
            let mut bad = good.clone();
            if bad[n].is_empty() {
                assert!(n > 4);
                continue;
            }
            bad[n].extend_from_slice(&good[n]);
            check(encode_parts(&bad), Some(CoreError::Codec));
        }
        let mut bad = good.clone();
        bad[1][32..40].copy_from_slice(&u64::MAX.to_be_bytes());
        check(encode_parts(&bad), Some(CoreError::Codec));
        let mut bad = good.clone();
        bad[3][..32].fill(0);
        check(encode_parts(&bad), Some(CoreError::Codec));
        for i in [48, 56] {
            let mut bad = good.clone();
            bad[2][i] ^= 1;
            check(encode_parts(&bad), Some(CoreError::Codec));
        }
        let mut tail = &good[2][88..];
        vector(&mut tail, crate::MAX_WIRE_MESSAGE_BYTES).unwrap();
        let count = good[2].len() - tail.len();
        let mut bad = good.clone();
        bad[2][count..count + 8]
            .copy_from_slice(&(MAX_SNAPSHOT_BYTES as u64 / 32 + 1).to_be_bytes());
        check(
            encode_parts(&bad),
            Some(CoreError::LimitExceeded {
                what: "device state",
            }),
        );
        let mut bad = good.clone();
        bad[2][count..count + 8].copy_from_slice(&1u64.to_be_bytes());
        bad[2][count + 40..count + 48].copy_from_slice(&u64::MAX.to_be_bytes());
        check(encode_parts(&bad), Some(CoreError::Codec));
        // An ended membership is never live, and only a removal can end one for now.
        let live: SpaceId = read(&mut good[1].as_slice()).unwrap();
        let inventory = FreshnessSection::decode(&snapshot_freshness).unwrap();
        let own = (live, inventory.spaces[&live].membership);
        for (own, reason, expected) in [
            (own, false, Some(CoreError::Codec)),
            ((live, Membership::default()), false, None),
            ((live, Membership::default()), true, Some(CoreError::Codec)),
        ] {
            let mut bad = good.clone();
            put(&mut bad[6], &own).unwrap();
            put(&mut bad[6], &7u64).unwrap();
            put(&mut bad[6], &u8::from(reason)).unwrap();
            check(encode_parts(&bad), expected);
        }
        let mut bad = good.clone();
        bad[0][36] = 2; // invalid optional-successor tag
        check(encode_parts(&bad), Some(CoreError::Codec));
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
