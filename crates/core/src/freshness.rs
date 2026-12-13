//! Group-local delivery warnings. Only admitted inbound progress resets silence.
use crate::{
    clock::{ElapsedClock, Observation},
    CoreError, SecurityEvent, SecurityEventSink, SpaceId, TimeSample, FRESHNESS_WARN_SECS,
};
use openmls::prelude::{MlsGroup, MlsMessageOut, OpenMlsProvider};
use openmls_basic_credential::SignatureKeyPair;

// Reserve this exact application frame so ordinary eight-byte data cannot
// silently reset the clock. MLS authenticates the discriminator and epoch.
struct Heartbeat {
    epoch: u64,
}

impl Heartbeat {
    const TAG: &[u8; 4] = b"GHB1";

    fn encode(self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        let (tag, epoch) = bytes.split_at_mut(4);
        tag.copy_from_slice(Self::TAG);
        epoch.copy_from_slice(&self.epoch.to_be_bytes());
        bytes
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let epoch = bytes.strip_prefix(Self::TAG)?.try_into().ok()?;
        Some(Self {
            epoch: u64::from_be_bytes(epoch),
        })
    }
}

// TODO(A6): persist the clock, observation and warning latch together per group.
pub(crate) struct Freshness {
    clock: ElapsedClock,
    last_progress: Observation,
    warned: bool,
}

impl Freshness {
    pub(crate) fn new(now: TimeSample) -> Self {
        let clock = ElapsedClock::new(now);
        Self {
            last_progress: clock.current(),
            clock,
            warned: false,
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
        };
        group
            .create_message(p, signer, &beat.encode())
            .map_err(|_| CoreError::Mls("heartbeat creation failed".into()))
    }

    /// Only call after authenticating the message and admitting its sender.
    /// Consume stale control frames without exposing them as application data.
    pub(crate) fn receive(&mut self, bytes: &[u8], current_epoch: u64, now: TimeSample) -> bool {
        let Some(beat) = Heartbeat::parse(bytes) else {
            return false;
        };
        if beat.epoch == current_epoch {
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
