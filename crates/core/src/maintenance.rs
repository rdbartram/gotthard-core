//! Local timers for one MLS group, sealed alongside the corresponding MLS epoch.
use crate::clock::{ElapsedClock, Observation};
use crate::store::{bound, put, read};
use crate::{
    CoreError, SpaceId, TimeSample, DEVICE_EXPIRY_SECS, MAX_GROUP_LEAVES, SELF_UPDATE_SECS,
};
use openmls::prelude::*;
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard},
};

#[derive(Default)]
struct Timers {
    clock: Option<ElapsedClock>,
    own_update: Option<Observation>,
    peers: BTreeMap<LeafNodeIndex, Option<Observation>>,
}

impl Timers {
    fn observe(&mut self, sample: TimeSample) -> Observation {
        let obs = self
            .clock
            .get_or_insert_with(|| ElapsedClock::new(sample))
            .advance(sample);
        if self.own_update.is_none() {
            self.own_update = Some(obs);
            self.peers.values_mut().for_each(|seen| *seen = Some(obs));
        }
        obs
    }
}

pub(crate) struct GroupActivity(Mutex<Timers>);

impl GroupActivity {
    pub(crate) fn new(group: &MlsGroup, sample: TimeSample) -> Self {
        let activity = Self::unobserved(group);
        activity.observe(sample);
        activity
    }

    fn unobserved(group: &MlsGroup) -> Self {
        let mut activity = Self(Mutex::default());
        activity.reconcile(group, &[], false);
        activity
    }

    fn timers(&self) -> MutexGuard<'_, Timers> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn observe(&self, sample: TimeSample) {
        self.timers().observe(sample);
    }

    pub(crate) fn due(&self, now: TimeSample) -> bool {
        let mut timers = self.timers();
        let obs = timers.observe(now);
        timers
            .own_update
            .is_some_and(|start| obs.matured(start, SELF_UPDATE_SECS))
    }

    pub(crate) fn stale(&self, now: TimeSample) -> Vec<LeafNodeIndex> {
        let mut timers = self.timers();
        let obs = timers.observe(now);
        timers
            .peers
            .iter()
            .filter(|(_, seen)| seen.is_some_and(|start| obs.matured(start, DEVICE_EXPIRY_SECS)))
            .map(|(index, _)| *index)
            .take(MAX_GROUP_LEAVES)
            .collect()
    }

    pub(crate) fn stale_since(&self, index: LeafNodeIndex, now: TimeSample) -> Option<u64> {
        let mut timers = self.timers();
        let obs = timers.observe(now);
        timers
            .peers
            .get(&index)
            .copied()
            .flatten()
            .filter(|seen| obs.matured(*seen, DEVICE_EXPIRY_SECS))
            .map(|seen| seen.wall)
    }

    pub(crate) fn received(&mut self, index: LeafNodeIndex, now: TimeSample) {
        let mut timers = self.timers();
        let obs = timers.observe(now);
        if let Some(seen) = timers.peers.get_mut(&index) {
            *seen = Some(obs);
        }
    }

    pub(crate) fn reconcile(
        &mut self,
        group: &MlsGroup,
        removed: &[LeafNodeIndex],
        refreshed: bool,
    ) {
        let mut timers = self.timers();
        let now = timers.clock.as_ref().map(ElapsedClock::current);
        if refreshed {
            timers.own_update = now;
        }
        for index in removed {
            timers.peers.remove(index);
        }
        if !group.is_active() {
            timers.peers.clear();
            return;
        }
        for m in group.members().take(MAX_GROUP_LEAVES) {
            if m.index != group.own_leaf_index() {
                timers.peers.entry(m.index).or_insert(now);
            }
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>, group: &MlsGroup) -> Result<(), CoreError> {
        self.encode_at(
            out,
            SpaceId::from_group_id(group.group_id())?,
            group.epoch().as_u64(),
            group
                .epoch_authenticator()
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Codec)?,
        )
    }

    pub(crate) fn encode_at(
        &self,
        out: &mut Vec<u8>,
        id: SpaceId,
        epoch: u64,
        auth: &[u8; 32],
    ) -> Result<(), CoreError> {
        put(out, &id)?;
        put(out, &epoch)?;
        put(out, auth)?;
        self.timers().encode(out)
    }
}

impl Timers {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        put(out, &u8::from(self.clock.is_some()))?;
        if let Some(clock) = &self.clock {
            clock.encode_state(out)?;
            put(out, &self.own_update.ok_or(CoreError::Codec)?)?;
        }
        bound(self.peers.len(), MAX_GROUP_LEAVES)?;
        put(out, &(self.peers.len() as u16))?;
        for (index, seen) in &self.peers {
            put(out, &index.u32())?;
            if self.clock.is_some() {
                put(out, &seen.ok_or(CoreError::Codec)?)?;
            }
        }
        Ok(())
    }
}

pub(crate) struct SavedActivity {
    epoch: u64,
    authenticator: zeroize::Zeroizing<[u8; 32]>,
    timers: Timers,
}

impl SavedActivity {
    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode(&self, out: &mut Vec<u8>, id: SpaceId) -> Result<(), CoreError> {
        put(out, &id)?;
        put(out, &self.epoch)?;
        put(out, &*self.authenticator)?;
        self.timers.encode(out)
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, CoreError> {
        let epoch = read(input)?;
        let authenticator = zeroize::Zeroizing::new(read(input)?);
        let clock = match read::<u8>(input)? {
            0 => None,
            1 => Some(ElapsedClock::decode_state(input)?),
            _ => return Err(CoreError::Codec),
        };
        let observation = |bytes: &mut &[u8]| -> Result<Option<Observation>, CoreError> {
            let Some(clock) = &clock else { return Ok(None) };
            let obs = read(bytes)?;
            if !clock.has_observed(obs) {
                return Err(CoreError::Codec);
            }
            Ok(Some(obs))
        };
        let own_update = observation(input)?;
        let n = usize::from(read::<u16>(input)?);
        bound(n, MAX_GROUP_LEAVES)?;
        let mut peers = BTreeMap::new();
        for _ in 0..n {
            let index = LeafNodeIndex::new(read(input)?);
            if peers
                .last_key_value()
                .is_some_and(|(last, _)| *last >= index)
            {
                return Err(CoreError::Codec);
            }
            peers.insert(index, observation(input)?);
        }
        Ok(Self {
            epoch,
            authenticator,
            timers: Timers {
                clock,
                own_update,
                peers,
            },
        })
    }

    pub(crate) fn check(&self, group: &MlsGroup) -> Result<(), CoreError> {
        let mut peers = group
            .members()
            .filter(|m| m.index != group.own_leaf_index());
        if self.epoch != group.epoch().as_u64()
            || self.authenticator.as_slice() != group.epoch_authenticator().as_slice()
            || self.timers.peers.len() + 1 != group.members().count()
            || !peers.all(|m| self.timers.peers.contains_key(&m.index))
        {
            return Err(CoreError::Codec);
        }
        Ok(())
    }

    pub(crate) fn bind(self, group: &MlsGroup) -> Result<GroupActivity, CoreError> {
        self.check(group)?;
        Ok(GroupActivity(Mutex::new(self.timers)))
    }
}
/// Queue at most one local Update in this epoch. The peer committing it must
/// already hold the authenticated proposal and pass normal admission.
pub(crate) fn propose_leaf_update(
    group: &mut MlsGroup,
    p: &impl OpenMlsProvider,
    signer: &crate::device::SignatureKeyPair,
) -> Result<MlsMessageOut, CoreError> {
    let own = Sender::Member(group.own_leaf_index());
    let leaf = group.own_leaf().ok_or(CoreError::NotInRoster)?;
    if leaf.signature_key().as_slice() != signer.public() {
        return Err(CoreError::NotInRoster);
    }
    if group.pending_proposals().any(|q| q.sender() == &own) {
        return Err(CoreError::Codec);
    }
    group
        .propose_self_update(p, signer, LeafNodeParameters::default())
        .map(|(msg, _)| msg)
        .map_err(|_| CoreError::Mls("leaf update proposal failed"))
}

/// Accept leaf rekeys only while the admitted identity and signature key stay
/// attached to the same member. OpenMLS authenticates the Update's sender.
pub(crate) fn check_update(group: &MlsGroup, q: &QueuedProposal) -> Result<Member, CoreError> {
    let (Proposal::Update(update), Sender::Member(index)) = (q.proposal(), q.sender()) else {
        return Err(CoreError::Codec);
    };
    let m = group.member_at(*index).ok_or(CoreError::NotInRoster)?;
    let leaf = update.leaf_node();
    crate::account::check_leaf(leaf)?;
    if leaf.credential() != &m.credential || leaf.signature_key().as_slice() != m.signature_key {
        return Err(CoreError::NotInRoster);
    }
    Ok(m)
}

/// Capture membership changes before merge. A peer's own UpdatePath does not
/// replace our leaf. A peer can instead commit an Update that we authored.
pub(crate) fn changes(
    group: &MlsGroup,
    staged: &StagedCommit,
    own: bool,
) -> (Vec<LeafNodeIndex>, bool) {
    let removed = crate::freshness::Freshness::removed_leaves(staged);
    let refreshed = (own && staged.update_path_leaf_node().is_some())
        || staged
            .update_proposals()
            .any(|q| q.sender() == &Sender::Member(group.own_leaf_index()));
    (removed, refreshed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_list_bounded_by_max_group_leaves() {
        let start = TimeSample {
            wall_secs: 0,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let clock = ElapsedClock::new(start);
        let seen = clock.current();
        let tracker = GroupActivity(Mutex::new(Timers {
            clock: Some(clock),
            own_update: Some(seen),
            peers: (1..=MAX_GROUP_LEAVES as u32 + 1)
                .map(|i| (LeafNodeIndex::new(i), Some(seen)))
                .collect(),
        }));
        let now = TimeSample {
            wall_secs: DEVICE_EXPIRY_SECS,
            mono_secs: DEVICE_EXPIRY_SECS,
            ..start
        };
        assert_eq!(tracker.stale(now).len(), MAX_GROUP_LEAVES);
    }
}
