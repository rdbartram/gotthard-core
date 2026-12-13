//! Group-local delivery warnings. Only admitted inbound progress resets silence.
use crate::{
    clock::{ElapsedClock, Observation},
    CoreError, SecurityEvent, SecurityEventSink, SpaceId, TimeSample, FRESHNESS_WARN_SECS,
};
use openmls::prelude::{LeafNodeIndex, MlsGroup, MlsMessageOut, OpenMlsProvider, StagedCommit};
use openmls_basic_credential::SignatureKeyPair;
use std::collections::BTreeMap;

// Reserve this exact application frame so ordinary eight-byte data cannot
// silently reset the clock. MLS authenticates the tag, epoch and sender’s wall time.
struct Heartbeat {
    epoch: u64,
    sent_at: u64,
}

impl Heartbeat {
    const TAG: &[u8; 4] = b"GHB1";

    fn encode(self) -> [u8; 20] {
        let mut bytes = [0u8; 20];
        let (tag, body) = bytes.split_at_mut(4);
        let (epoch, sent_at) = body.split_at_mut(8);
        tag.copy_from_slice(Self::TAG);
        epoch.copy_from_slice(&self.epoch.to_be_bytes());
        sent_at.copy_from_slice(&self.sent_at.to_be_bytes());
        bytes
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let (epoch, sent_at) = bytes.strip_prefix(Self::TAG)?.split_first_chunk::<8>()?;
        Some(Self {
            epoch: u64::from_be_bytes(*epoch),
            sent_at: u64::from_be_bytes(sent_at.try_into().ok()?),
        })
    }
}

// TODO(A6): persist the clock, last_progress, warned and bounded last_sent_at map
// together in snapshot section 4 before release.
pub(crate) struct Freshness {
    clock: ElapsedClock,
    last_progress: Observation,
    warned: bool,
    // Only admitted current leaves have entries. Merges discard removed indices.
    last_sent_at: BTreeMap<LeafNodeIndex, u64>,
}

impl Freshness {
    pub(crate) fn new(now: TimeSample) -> Self {
        let clock = ElapsedClock::new(now);
        Self {
            last_progress: clock.current(),
            clock,
            warned: false,
            last_sent_at: BTreeMap::new(),
        }
    }

    // Capture removal indices before MLS consumes the commit. Retained leaves
    // keep their timestamps even when a merge advances the epoch.
    pub(crate) fn removed_leaves(commit: &StagedCommit) -> Vec<LeafNodeIndex> {
        commit
            .remove_proposals()
            .map(|p| p.remove_proposal().removed())
            .collect()
    }

    pub(crate) fn forget_removed(&mut self, removed: Vec<LeafNodeIndex>) {
        for index in removed {
            self.last_sent_at.remove(&index);
        }
    }

    pub(crate) fn progress(&mut self, now: TimeSample) {
        self.last_progress = self.clock.advance(now);
        self.warned = false;
    }

    pub(crate) fn send(
        &mut self,
        group: &mut MlsGroup,
        p: &impl OpenMlsProvider,
        signer: &SignatureKeyPair,
        now: TimeSample,
    ) -> Result<MlsMessageOut, CoreError> {
        // Observe local time without treating a send as evidence of delivery.
        self.clock.advance(now);
        let beat = Heartbeat {
            epoch: group.epoch().as_u64(),
            sent_at: now.wall_secs,
        };
        group
            .create_message(p, signer, &beat.encode())
            .map_err(|_| CoreError::Mls("heartbeat creation failed".into()))
    }

    /// Only call after authenticating the message and admitting its sender.
    /// Consume stale control frames without exposing them as application data.
    pub(crate) fn receive(
        &mut self,
        bytes: &[u8],
        current_epoch: u64,
        sender: LeafNodeIndex,
        now: TimeSample,
    ) -> bool {
        let Some(beat) = Heartbeat::parse(bytes) else {
            return false;
        };
        if beat.epoch == current_epoch
            && now.wall_secs.abs_diff(beat.sent_at) <= FRESHNESS_WARN_SECS / 2
            && self
                .last_sent_at
                .get(&sender)
                .is_none_or(|last| beat.sent_at > *last)
        {
            self.last_sent_at.insert(sender, beat.sent_at);
            self.progress(now);
        }
        true
    }

    pub(crate) fn check(
        &mut self,
        group: SpaceId,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) {
        let observed = self.clock.advance(now);
        if !self.warned
            && observed.elapsed_since(self.last_progress) >= FRESHNESS_WARN_SECS
            && sink.wants_events()
        {
            self.warned = true;
            sink.emit(SecurityEvent::FreshnessWarning {
                group,
                last_commit_at: self.last_progress.wall,
            });
        }
    }
}
