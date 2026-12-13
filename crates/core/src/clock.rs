//! Platform-supplied time for local roster delays. No clock I/O in the core.

/// One observation from the local platform. Never take these values from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSample {
    /// Unix time in seconds.
    pub wall_secs: u64,
    /// Monotonic seconds since the start of this boot session.
    pub mono_secs: u64,
    /// Stable within a boot, different after a reboot.
    pub boot_id: [u8; 16],
}

pub const REBOOT_CREDIT_CAP_SECS: u64 = 6 * 3600;

/// Local state to persist together with the roster's timer starts (A6).
#[derive(Clone, Copy)]
pub(crate) struct ElapsedClock {
    elapsed_secs: u64,
    last_mono: u64,
    last_boot: [u8; 16],
    last_wall: u64,
}

/// A point on both local timelines. The elapsed coordinate spans boots.
#[derive(Clone, Copy)]
pub(crate) struct Observation {
    pub(crate) wall: u64,
    elapsed: u64,
}

impl ElapsedClock {
    pub(crate) fn new(sample: TimeSample) -> Self {
        Self {
            elapsed_secs: 0,
            last_mono: sample.mono_secs,
            last_boot: sample.boot_id,
            last_wall: sample.wall_secs,
        }
    }

    pub(crate) fn advance(&mut self, sample: TimeSample) -> Observation {
        let credit = if sample.boot_id == self.last_boot {
            sample.mono_secs.saturating_sub(self.last_mono)
        } else {
            sample
                .wall_secs
                .saturating_sub(self.last_wall)
                .min(REBOOT_CREDIT_CAP_SECS)
        };
        self.elapsed_secs = self.elapsed_secs.saturating_add(credit);
        self.last_mono = sample.mono_secs;
        self.last_boot = sample.boot_id;
        self.last_wall = sample.wall_secs;
        self.current()
    }

    pub(crate) fn current(&self) -> Observation {
        Observation {
            wall: self.last_wall,
            elapsed: self.elapsed_secs,
        }
    }
}

impl Observation {
    pub(crate) fn matured(self, first_seen: Self, delay: u64) -> bool {
        self.wall.saturating_sub(first_seen.wall) >= delay
            && self.elapsed.saturating_sub(first_seen.elapsed) >= delay
    }
}
