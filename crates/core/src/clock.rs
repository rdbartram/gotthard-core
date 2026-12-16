//! Platform-supplied time for local roster delays. No clock I/O in the core.

use crate::MAX_SEEN_BOOTS;
use crate::{
    store::{bound, put, read},
    CoreError,
};
use std::collections::VecDeque;
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsDeserialize, TlsSerialize, TlsSize)]
pub(crate) struct Observation {
    pub(crate) wall: u64,
    elapsed: u64,
}

impl ElapsedClock {
    pub(crate) fn encode_state(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        bound(self.seen_boots.len(), MAX_SEEN_BOOTS)?;
        put(out, &self.elapsed_secs)?;
        put(out, &self.last_mono)?;
        put(out, &self.last_boot)?;
        put(out, &self.last_wall)?;
        put(out, &self.max_wall)?;
        put(out, &(self.seen_boots.len() as u8))?;
        for boot in &self.seen_boots {
            put(out, boot)?;
        }
        Ok(())
    }

    pub(crate) fn decode_state(bytes: &mut &[u8]) -> Result<Self, CoreError> {
        let elapsed_secs = read(bytes)?;
        let last_mono = read(bytes)?;
        let last_boot = read(bytes)?;
        let last_wall = read(bytes)?;
        let max_wall = read(bytes)?;
        let n = usize::from(read::<u8>(bytes)?);
        bound(n, MAX_SEEN_BOOTS)?;
        let mut seen_boots = VecDeque::new();
        for _ in 0..n {
            let boot = read(bytes)?;
            if seen_boots.contains(&boot) {
                return Err(CoreError::Codec);
            }
            seen_boots.push_back(boot);
        }
        if seen_boots.back() != Some(&last_boot) {
            return Err(CoreError::Codec);
        }
        Ok(Self {
            elapsed_secs,
            last_mono,
            last_boot,
            last_wall,
            max_wall,
            seen_boots,
        })
    }

    pub(crate) fn has_observed(&self, start: Observation) -> bool {
        start.elapsed <= self.elapsed_secs
    }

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

    /// The current boot and its uptime. Two of them in one boot show which came first, whatever
    /// the wall clock does.
    pub(crate) fn uptime(&self) -> ([u8; 16], u64) {
        (self.last_boot, self.last_mono)
    }

    pub(crate) fn current(&self) -> Observation {
        Observation {
            wall: self.last_wall,
            elapsed: self.elapsed_secs,
        }
    }
}

impl Observation {
    /// Elapsed credit alone is suitable for advisory freshness warnings.
    pub(crate) fn elapsed_since(self, earlier: Self) -> u64 {
        self.elapsed.saturating_sub(earlier.elapsed)
    }

    pub(crate) fn matured(self, first_seen: Self, delay: u64) -> bool {
        self.wall.saturating_sub(first_seen.wall) >= delay
            && self.elapsed_since(first_seen) >= delay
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
