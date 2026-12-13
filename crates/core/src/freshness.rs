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

mod state;
pub(crate) use state::{FreshnessSection, SavedGroup};
pub(crate) struct Freshness {
    clock: ElapsedClock,
    last_progress: Observation,
    progress_mono: u64,
    progress_boot: [u8; 16],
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
            progress_mono: now.mono_secs,
            progress_boot: now.boot_id,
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
        self.progress_mono = now.mono_secs;
        self.progress_boot = now.boot_id;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VecSink;

    #[test]
    fn three_member_partition_warns_only_on_the_silent_view() {
        const HOUR: u64 = 3600;
        let sample = |hour| TimeSample {
            wall_secs: hour * HOUR,
            mono_secs: hour * HOUR,
            boot_id: [1; 16],
        };
        let group = SpaceId([1; 32]);
        let mut committer = Freshness::new(sample(0));
        let mut committer_events = VecSink::default();
        let mut peers = [
            (Freshness::new(sample(0)), LeafNodeIndex::new(2)),
            (Freshness::new(sample(0)), LeafNodeIndex::new(1)),
        ];
        let mut peer_events = VecSink::default();

        // Replay the review's local observations over 40 days. Each old-epoch
        // peer sees an admitted heartbeat from the other every 40 hours.
        let old_epoch = 1;
        for hour in (40..=40 * 24).step_by(40) {
            let now = sample(hour);
            let heartbeat = Heartbeat {
                epoch: old_epoch,
                sent_at: now.wall_secs,
            }
            .encode();
            for (peer, sender) in &mut peers {
                peer.check(group, now, &mut peer_events);
                assert!(peer.receive(&heartbeat, old_epoch, *sender, now));
            }
            committer.check(group, now, &mut committer_events);
            if now.mono_secs < FRESHNESS_WARN_SECS {
                assert!(committer_events.0.is_empty());
            } else {
                assert_eq!(
                    committer_events.0,
                    [SecurityEvent::FreshnessWarning {
                        group,
                        last_commit_at: 0
                    }]
                );
            }
        }
        assert!(peer_events.0.is_empty());
    }
}
