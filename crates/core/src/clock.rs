//! Platform-supplied time for local roster delays. No clock I/O in the core.

use std::collections::VecDeque;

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
pub const MAX_SEEN_BOOTS: usize = 64;

/// Local state to persist together with the roster's timer starts (A6).
#[derive(Clone)]
pub(crate) struct ElapsedClock {
    elapsed_secs: u64,
    last_mono: u64,
    last_boot: [u8; 16],
    last_wall: u64,
    max_wall: u64,
    seen_boots: VecDeque<[u8; 16]>,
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
            max_wall: sample.wall_secs,
            seen_boots: VecDeque::from([sample.boot_id]),
        }
    }

    pub(crate) fn advance(&mut self, sample: TimeSample) -> Observation {
        self.last_wall = sample.wall_secs;
        let credit = if sample.boot_id == self.last_boot {
            let delta = sample.mono_secs.saturating_sub(self.last_mono);
            self.last_mono = self.last_mono.max(sample.mono_secs);
            delta
        } else {
            // A stale boot can supply a raw wall reading but cannot change
            // either credit baseline or displace the active boot.
            if self.seen_boots.contains(&sample.boot_id) {
                return self.current();
            }
            if self.seen_boots.len() == MAX_SEEN_BOOTS {
                self.seen_boots.pop_front();
            }
            self.seen_boots.push_back(sample.boot_id);
            self.last_boot = sample.boot_id;
            self.last_mono = sample.mono_secs;
            sample
                .wall_secs
                .saturating_sub(self.max_wall)
                .min(REBOOT_CREDIT_CAP_SECS)
        };
        self.max_wall = self.max_wall.max(sample.wall_secs);
        self.elapsed_secs = self.elapsed_secs.saturating_add(credit);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_window_includes_current_and_evicts_oldest_first() {
        let sample = |id, wall_secs| TimeSample {
            wall_secs,
            mono_secs: 0,
            boot_id: [id; 16],
        };
        let mut clock = ElapsedClock::new(sample(1, 0));
        for id in 2..=64 {
            clock.advance(sample(id, 0));
        }
        assert_eq!(clock.advance(sample(1, 10)).elapsed, 0);
        assert_eq!(clock.advance(sample(65, 1)).elapsed, 1);
        assert_eq!(clock.advance(sample(2, 2)).elapsed, 1);
        assert_eq!(clock.advance(sample(1, 3)).elapsed, 3);
        assert_eq!(clock.seen_boots.len(), MAX_SEEN_BOOTS);
    }
}
