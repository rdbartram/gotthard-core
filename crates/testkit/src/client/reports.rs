//! Sync returns one error at a time. Replay suppression and delivery have different lifetimes.
use gotthard_core::{CoreError, MAX_FORK_EVENTS_RETAINED};
use openmls::prelude::{HashType, OpenMlsCrypto};
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Report {
    Fork,
    Vetoed,
    VetoRequired,
    RecoveryRateLimited,
}

impl Report {
    fn error(self) -> CoreError {
        match self {
            Self::Fork => CoreError::RosterFork,
            Self::Vetoed => CoreError::PendingVetoed,
            Self::VetoRequired => CoreError::PendingVetoRequired,
            Self::RecoveryRateLimited => CoreError::RecoveryRateLimited,
        }
    }
}

#[derive(Default)]
pub(super) struct SyncReports {
    pub(super) last_veto_scan: ScanPrefix,
    pub(super) last_roster_scan: ScanPrefix,
    // An observation here is either already delivered or still owed to the caller.
    recent: VecDeque<([u8; 32], Report)>,
    // Each public error carries only its kind. Count outstanding deliveries independently of
    // hash eviction, with at most one counter per kind. Rotate kinds so none can starve.
    due: VecDeque<(Report, u64)>,
}

impl SyncReports {
    pub(super) fn remember(&mut self, hash: [u8; 32], kind: Report) -> bool {
        if self.recent.contains(&(hash, kind)) {
            return false;
        }
        if self.recent.len() == MAX_FORK_EVENTS_RETAINED {
            self.recent.pop_front();
        }
        self.recent.push_back((hash, kind));
        true
    }

    pub(super) fn observe(&mut self, hash: [u8; 32], kind: Report) -> bool {
        let fresh = self.remember(hash, kind);
        if fresh {
            self.defer(kind, 1);
        }
        fresh
    }

    pub(super) fn defer(&mut self, kind: Report, count: u64) {
        if count == 0 {
            return;
        }
        if let Some((_, pending)) = self.due.iter_mut().find(|(report, _)| *report == kind) {
            *pending = pending.saturating_add(count);
        } else {
            self.due.push_back((kind, count));
        }
    }

    pub(super) fn pending(&self) -> bool {
        !self.due.is_empty()
    }

    pub(super) fn deliver(&mut self) -> Option<CoreError> {
        let (kind, count) = self.due.pop_front()?;
        if count > 1 {
            self.due.push_back((kind, count - 1));
        }
        Some(kind.error())
    }
}

/// A fingerprint of the ordered (signed hash, outcome) pairs from a completed scan.
/// An append-only replay larger than the FIFO would otherwise enqueue the entire log again.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ScanPrefix([u8; 32]);

pub(super) struct ReportScan {
    previous: ScanPrefix,
    current: ScanPrefix,
    due_before: VecDeque<(Report, u64)>,
}

impl ReportScan {
    pub(super) fn new(previous: ScanPrefix, reports: &SyncReports) -> Self {
        Self {
            previous,
            current: ScanPrefix::default(),
            due_before: reports.due.clone(),
        }
    }

    pub(super) fn observe(
        &mut self,
        reports: &mut SyncReports,
        hash: [u8; 32],
        kind: Report,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        // Queue first, so an interrupted scan retains every report it has authenticated.
        let fresh = reports.observe(hash, kind);
        let mut entry = [0; 65];
        entry[..32].copy_from_slice(&self.current.0);
        entry[32..64].copy_from_slice(&hash);
        entry[64] = kind as u8;
        self.current = ScanPrefix(
            crypto
                .hash(HashType::Sha2_256, &entry)
                .map_err(|_| CoreError::Mls("sync report hash failed"))?
                .try_into()
                .map_err(|_| CoreError::Codec)?,
        );
        if self.current == self.previous {
            // This whole prefix was accounted for on the preceding scan. Keep any older
            // undelivered counts, and continue normally for newly appended observations.
            reports.due.clone_from(&self.due_before);
        }
        Ok(fresh)
    }

    pub(super) fn prefix(self) -> ScanPrefix {
        self.current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_only_forgets_replays() {
        let mut reports = SyncReports::default();
        for i in 0..=MAX_FORK_EVENTS_RETAINED {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
            reports.observe(hash, Report::Fork);
            reports.observe(hash, Report::Fork);
        }
        assert_eq!(reports.recent.len(), MAX_FORK_EVENTS_RETAINED);
        assert!(!reports.recent.contains(&([0; 32], Report::Fork)));
        for _ in 0..=MAX_FORK_EVENTS_RETAINED {
            assert_eq!(reports.deliver(), Some(CoreError::RosterFork));
        }
        assert_eq!(reports.deliver(), None);
    }
}
