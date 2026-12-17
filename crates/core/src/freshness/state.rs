//! TLS section 4 of an authenticated device snapshot.
use super::*;
use crate::{
    store::{
        bound,
        lineage::{Membership, Own},
        put, read,
    },
    MAX_DEVICES_PER_ACCOUNT, MAX_GROUP_LEAVES, MAX_SNAPSHOT_BYTES,
};

// ID, membership and epoch (56), clock with one boot (65), progress (40), latch and count (3).
const MIN_GROUP_BYTES: usize = 164;

pub(crate) struct SavedGroup {
    pub(crate) id: SpaceId,
    // All zeros for the account group, which has no list of its own.
    pub(crate) membership: Membership,
    pub(crate) epoch: u64,
    state: Freshness,
}

impl Freshness {
    pub(crate) fn encode_group(
        &self,
        out: &mut Vec<u8>,
        (id, membership): Own,
        epoch: u64,
        max_senders: usize,
    ) -> Result<(), CoreError> {
        bound(self.last_sent_at.len(), max_senders)?;
        put(out, &id)?;
        put(out, &membership)?;
        put(out, &epoch)?;
        self.clock.encode_state(out)?;
        put(out, &self.last_progress)?;
        put(out, &self.progress_mono)?;
        put(out, &self.progress_boot)?;
        put(out, &u8::from(self.warned))?;
        put(out, &(self.last_sent_at.len() as u16))?;
        for (leaf, sent_at) in &self.last_sent_at {
            put(out, &leaf.u32())?;
            put(out, sent_at)?;
        }
        Ok(())
    }
}

impl SavedGroup {
    fn read(bytes: &mut &[u8], max_senders: usize) -> Result<Self, CoreError> {
        let id = read(bytes)?;
        let membership = read(bytes)?;
        let epoch = read(bytes)?;
        let clock = ElapsedClock::decode_state(bytes)?;
        let last_progress = read(bytes)?;
        let progress_mono = read(bytes)?;
        let progress_boot = read(bytes)?;
        let warned = match read::<u8>(bytes)? {
            0 => false,
            1 => true,
            _ => return Err(CoreError::Codec),
        };
        if !clock.has_observed(last_progress)
            || (warned && clock.current().elapsed_since(last_progress) < FRESHNESS_WARN_SECS)
        {
            return Err(CoreError::Codec);
        }
        let count = usize::from(read::<u16>(bytes)?);
        bound(count, max_senders)?;
        if bytes.len() < count * 12 {
            return Err(CoreError::Codec);
        }
        let mut last_sent_at = BTreeMap::new();
        let mut prev_leaf: Option<LeafNodeIndex> = None;
        for _ in 0..count {
            let leaf = LeafNodeIndex::new(read(bytes)?);
            let sent_at = read(bytes)?;
            if prev_leaf.is_some_and(|prev| leaf <= prev)
                || last_sent_at.insert(leaf, sent_at).is_some()
            {
                return Err(CoreError::Codec);
            }
            prev_leaf = Some(leaf);
        }
        Ok(Self {
            id,
            membership,
            epoch,
            state: Freshness {
                clock,
                last_progress,
                progress_mono,
                progress_boot,
                warned,
                last_sent_at,
            },
        })
    }

    pub(crate) fn into_freshness(self, group: &MlsGroup) -> Result<Freshness, CoreError> {
        if self.id.0.as_slice() != group.group_id().as_slice()
            || self.epoch != group.epoch().as_u64()
        {
            return Err(CoreError::Codec);
        }
        let known_senders = group
            .members()
            .filter(|m| self.state.last_sent_at.contains_key(&m.index))
            .count();
        if known_senders != self.state.last_sent_at.len() {
            return Err(CoreError::Codec);
        }
        Ok(self.state)
    }
}

pub(crate) struct FreshnessSection {
    pub(crate) account: SavedGroup,
    pub(crate) spaces: BTreeMap<SpaceId, SavedGroup>,
}

impl FreshnessSection {
    pub(crate) fn start(space_count: usize) -> Result<Vec<u8>, CoreError> {
        let count = space_count.saturating_add(1);
        bound(count, MAX_SNAPSHOT_BYTES / MIN_GROUP_BYTES)?;
        let mut out = Vec::new();
        put(&mut out, &(count as u32))?;
        Ok(out)
    }

    pub(crate) fn decode(mut bytes: &[u8]) -> Result<Self, CoreError> {
        bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        let count = read::<u32>(&mut bytes)? as usize;
        bound(count, MAX_SNAPSHOT_BYTES / MIN_GROUP_BYTES)?;
        if count == 0 || count > bytes.len() / MIN_GROUP_BYTES {
            return Err(CoreError::Codec);
        }
        let account = SavedGroup::read(&mut bytes, MAX_DEVICES_PER_ACCOUNT)?;
        if account.membership != Membership::default() {
            return Err(CoreError::Codec);
        }
        let mut spaces = BTreeMap::new();
        let mut prev_space: Option<SpaceId> = None;
        // Each record is read in full from the bounded section before insertion.
        for _ in 1..count {
            let group = SavedGroup::read(&mut bytes, MAX_GROUP_LEAVES)?;
            let id = group.id;
            if id == account.id
                || group.membership == Membership::default()
                || prev_space.is_some_and(|prev| id <= prev)
                || spaces.insert(id, group).is_some()
            {
                return Err(CoreError::Codec);
            }
            prev_space = Some(id);
        }
        if !bytes.is_empty() {
            return Err(CoreError::Codec);
        }
        Ok(Self { account, spaces })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode(&self) -> Result<Vec<u8>, CoreError> {
        let mut out = Self::start(self.spaces.len())?;
        self.account.state.encode_group(
            &mut out,
            (self.account.id, self.account.membership),
            self.account.epoch,
            MAX_DEVICES_PER_ACCOUNT,
        )?;
        for group in self.spaces.values() {
            group.state.encode_group(
                &mut out,
                (group.id, group.membership),
                group.epoch,
                MAX_GROUP_LEAVES,
            )?;
        }
        Ok(out)
    }
}
