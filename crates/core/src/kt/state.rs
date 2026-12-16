//! Key transparency client state, staleness tracking, action gating, and pending-anchor
//! attested-time starts (`spec/08-key-transparency.md`, S0b T6b).
//!
//! Snapshot section 10 persistence waits for permissions T3b (separate PR). Until then, a
//! restored account starts as unchecked (`KtState::restored_unchecked`), warning on every poll
//! and blocking access-widening actions until its first successful own-entry audit.

use crate::{
    clock::{ElapsedClock, Observation},
    kt::{
        checkpoint::valid_key_name, verify_consistency, Checkpoint, EpochRoot, VerifiedEpochRoot,
    },
    limits::{
        KT_BLOCK_SECS, KT_MAX_EXTERNALS, KT_MAX_FUTURE_SECS, KT_MAX_STALENESS_SECS,
        KT_PENDING_EXPIRY_SECS, KT_WARN_SECS, MAX_KT_PENDING,
    },
    CoreError, SecurityEvent, SecurityEventSink, TimeSample,
};
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::BTreeMap;

/// Default directory transparency log origin (`spec/08-key-transparency.md`).
pub const KT_DIRECTORY_ORIGIN: &str = "gotthard.ch/kt-dir/v1";

/// Action checked against KT staleness policy (O12, `spec/08-key-transparency.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KtAction {
    ApproveDevice,
    WidenRoster,
    BulkExport,
    RemoveDevice,
    Veto,
    Cancel,
    DenyTenantHistory,
}

/// Gate outcome for a [`KtAction`] at a given local [`TimeSample`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KtGate {
    Allow,
    StepUp,
}

/// Outcome of recording a completed own-entry audit at the latest directory root (B-m2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// Freshness timer advanced to this epoch's `evidence_time` (clearing any post-restore
    /// unchecked state).
    Refreshed,
    /// This `akd_epoch` was already audited; freshness timer left unchanged.
    AlreadyCounted,
    /// Too few external cosignatures were within `KT_MAX_FUTURE_SECS` of the local wall clock
    /// (for example, the device's clock is slow); freshness timer left unchanged.
    WitnessTimeAhead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuditMark {
    pub(crate) akd_epoch: u64,
    pub(crate) evidence_time: u64,
    pub(crate) observed: Observation,
    /// The raw sample, to order the audit against a Stop (`RosterView::checked_after_stop`).
    pub(crate) at: TimeSample,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingAnchorEntry {
    first_seen: Observation,
    witness_times: BTreeMap<String, u64>,
}

/// Local key-transparency verification state (private fields).
#[derive(Clone)]
pub struct KtState {
    expected_origin: String,
    unchecked_after_restore: bool,
    clock: ElapsedClock,
    first_seen: Observation,
    trusted: Option<Checkpoint>,
    highest: Option<EpochRoot>,
    last_audit_ok: Option<AuditMark>,
    pending_anchors: BTreeMap<([u8; 32], u64), PendingAnchorEntry>,
}

impl KtState {
    /// Initialise fresh KT state on a newly created/joined device for `expected_origin` at `now`.
    pub fn new(expected_origin: impl Into<String>, now: TimeSample) -> Result<Self, CoreError> {
        let expected_origin = expected_origin.into();
        if !valid_key_name(&expected_origin) {
            return Err(CoreError::KtPolicyInvalid);
        }
        let clock = ElapsedClock::new(now);
        let first_seen = clock.current();
        Ok(Self {
            expected_origin,
            unchecked_after_restore: false,
            clock,
            first_seen,
            trusted: None,
            highest: None,
            last_audit_ok: None,
            pending_anchors: BTreeMap::new(),
        })
    }

    /// Initialise KT state for a restored account with no saved snapshot section 10 (B-I1).
    ///
    /// Until the first successful own-entry audit refreshes this state:
    /// - [`Self::check_freshness`] emits [`SecurityEvent::KtStaleWarning`] (`since: 0`) on every poll;
    /// - [`Self::gate`] refuses `ApproveDevice` and `WidenRoster` with `Err(CoreError::KtStale)` and
    ///   requires `KtGate::StepUp` for `BulkExport`;
    /// - protective actions (`RemoveDevice`, `Veto`, `Cancel`, `DenyTenantHistory`) remain `Allow`.
    pub fn restored_unchecked(
        expected_origin: impl Into<String>,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        let mut s = Self::new(expected_origin, now)?;
        s.unchecked_after_restore = true;
        Ok(s)
    }

    /// Expected directory-log origin enforced on every [`Self::advance`].
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
    }

    /// Whether this state belongs to a restored account that has not yet completed an audit.
    pub fn is_unchecked_after_restore(&self) -> bool {
        self.unchecked_after_restore && self.last_audit_ok.is_none()
    }

    pub fn trusted_checkpoint(&self) -> Option<&Checkpoint> {
        self.trusted.as_ref()
    }

    pub fn highest(&self) -> Option<&EpochRoot> {
        self.highest.as_ref()
    }

    pub fn last_audited_epoch(&self) -> Option<u64> {
        self.last_audit_ok.map(|m| m.akd_epoch)
    }

    /// When this device last audited a newer log entry, or `None` if it never did since it started.
    pub(crate) fn last_audit_at(&self) -> Option<TimeSample> {
        self.last_audit_ok.map(|m| m.at)
    }

    pub fn last_audit_evidence_time(&self) -> Option<u64> {
        self.last_audit_ok.map(|m| m.evidence_time)
    }

    /// Advance the trusted checkpoint and highest directory epoch root, checking `expected_origin`
    /// (including on the first checkpoint), verifying RFC 6962 consistency from the previous
    /// trusted checkpoint, and reporting [`SecurityEvent::KtSplitView`] on conflicting
    /// quorum-verified checkpoints or roots.
    pub fn advance(
        &mut self,
        new: &VerifiedEpochRoot,
        consistency: &[[u8; 32]],
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(), CoreError> {
        let new_cp = new.checkpoint().checkpoint();
        let new_er = new.epoch_root();

        if new_cp.origin != self.expected_origin {
            return Err(CoreError::KtInclusion);
        }

        let Some(old_cp) = self.trusted.as_ref() else {
            if !consistency.is_empty() {
                return Err(CoreError::KtInclusion);
            }
            self.trusted = Some(new_cp.clone());
            self.highest = Some(*new_er);
            return Ok(());
        };
        let Some(old_er) = self.highest.as_ref() else {
            return Err(CoreError::KtInclusion);
        };

        // Split view takes priority: two quorum-verified checkpoints at the same size with
        // different roots, or two leaves for the same akd_epoch with different directory roots.
        if (new_cp.size == old_cp.size && new_cp.root != old_cp.root)
            || (new_er.akd_epoch == old_er.akd_epoch && new_er.root != old_er.root)
        {
            if sink.wants_events() {
                sink.emit(SecurityEvent::KtSplitView {
                    size: new_cp.size,
                    akd_epoch: new_er.akd_epoch,
                });
            }
            return Err(CoreError::KtSplitView);
        }

        if new_cp.size < old_cp.size || new_er.akd_epoch < old_er.akd_epoch {
            return Err(CoreError::KtRollback);
        }

        verify_consistency(old_cp, new_cp, consistency, crypto)?;

        // Equal size with matching root is idempotent; do not refresh highest or audit timers.
        if new_cp.size == old_cp.size {
            return Ok(());
        }

        self.trusted = Some(new_cp.clone());
        self.highest = Some(*new_er);
        Ok(())
    }

    /// Record a completed own-entry audit at `root`.
    ///
    /// Refuses any `root` whose origin differs from `expected_origin` or that is not the current
    /// `highest`, refuses `logged_at` more than `KT_MAX_FUTURE_SECS` ahead of the local wall
    /// clock (`KtLoggedAtInvalid`), ignores cosignatures more than `KT_MAX_FUTURE_SECS` ahead of
    /// the local wall clock for freshness (returning [`AuditOutcome::WitnessTimeAhead`] if too
    /// few non-future externals remain), and resets the staleness timer only if
    /// `root.epoch_root().akd_epoch` strictly exceeds the previously audited `akd_epoch`
    /// (returning [`AuditOutcome::AlreadyCounted`] otherwise).
    #[allow(dead_code)] // Called by T7 (audit_own_history) and integration tests under `testkit`.
    pub(crate) fn record_audit(
        &mut self,
        root: &VerifiedEpochRoot,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<AuditOutcome, CoreError> {
        let new_cp = root.checkpoint().checkpoint();
        if new_cp.origin != self.expected_origin {
            return Err(CoreError::KtInclusion);
        }
        let Some(highest) = self.highest else {
            return Err(CoreError::KtInclusion);
        };
        let er = root.epoch_root();
        if er.akd_epoch < highest.akd_epoch {
            return Err(CoreError::KtRollback);
        }
        if er.akd_epoch == highest.akd_epoch && er.root != highest.root {
            if sink.wants_events() {
                sink.emit(SecurityEvent::KtSplitView {
                    size: new_cp.size,
                    akd_epoch: er.akd_epoch,
                });
            }
            return Err(CoreError::KtSplitView);
        }
        if er != &highest || self.trusted.as_ref() != Some(new_cp) {
            return Err(CoreError::KtInclusion);
        }

        let max_allowed = now.wall_secs.saturating_add(KT_MAX_FUTURE_SECS);
        if er.logged_at > max_allowed {
            return Err(CoreError::KtLoggedAtInvalid);
        }

        let observed = self.clock.advance(now);

        // Same size / same epoch with newer cosignatures never resets the staleness timer.
        if let Some(prev) = self.last_audit_ok {
            if er.akd_epoch <= prev.akd_epoch {
                return Ok(AuditOutcome::AlreadyCounted);
            }
        }

        // Cosignatures more than KT_MAX_FUTURE_SECS ahead of the device clock are ignored
        // for freshness (though they counted for quorum). If too few non-future externals
        // remain, leave last_audit_ok and unchecked_after_restore unchanged so staleness is
        // never masked, and tell the caller why via `AuditOutcome::WitnessTimeAhead`.
        let Some(ext_time) = root.checkpoint().external_time_capped(max_allowed) else {
            return Ok(AuditOutcome::WitnessTimeAhead);
        };
        let evidence_time = er.logged_at.min(ext_time);
        self.last_audit_ok = Some(AuditMark {
            akd_epoch: er.akd_epoch,
            evidence_time,
            observed,
            at: now,
        });
        self.unchecked_after_restore = false;
        Ok(AuditOutcome::Refreshed)
    }

    #[cfg(feature = "testkit")]
    pub fn record_audit_for_test(
        &mut self,
        root: &VerifiedEpochRoot,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<AuditOutcome, CoreError> {
        self.record_audit(root, now, sink)
    }

    fn age_and_since(&self, observed: Observation, now: TimeSample) -> (u64, u64) {
        match self.last_audit_ok {
            Some(mark) => {
                let wall_age = now.wall_secs.saturating_sub(mark.evidence_time);
                let elapsed_age = observed.elapsed_since(mark.observed);
                (wall_age.max(elapsed_age), mark.evidence_time)
            }
            None => {
                let wall_age = now.wall_secs.saturating_sub(self.first_seen.wall);
                let elapsed_age = observed.elapsed_since(self.first_seen);
                (wall_age.max(elapsed_age), self.first_seen.wall)
            }
        }
    }

    fn peek_age_and_since(&self, now: TimeSample) -> (u64, u64) {
        let mut clock = self.clock.clone();
        let observed = clock.advance(now);
        self.age_and_since(observed, now)
    }

    /// Poll KT freshness on both local clocks (wall age since `evidence_time` and elapsed credit).
    /// Repeats [`SecurityEvent::KtStaleWarning`] on every poll while stale or unchecked after
    /// restore until an audit at the latest root succeeds.
    pub fn check_freshness(&mut self, now: TimeSample, sink: &mut dyn SecurityEventSink) {
        let observed = self.clock.advance(now);
        if self.is_unchecked_after_restore() {
            if sink.wants_events() {
                sink.emit(SecurityEvent::KtStaleWarning { since: 0 });
            }
            return;
        }
        let (age, since) = self.age_and_since(observed, now);
        if age >= KT_WARN_SECS && sink.wants_events() {
            sink.emit(SecurityEvent::KtStaleWarning { since });
        }
    }

    /// Check whether this device's audited KT view is fresh enough for new-device admission or
    /// counting an admin set (`KT_MAX_STALENESS_SECS`, O13).
    pub fn check_admission_freshness(&self, now: TimeSample) -> Result<(), CoreError> {
        if self.last_audit_ok.is_none() {
            return Err(CoreError::KtStale);
        }
        let (age, _) = self.peek_age_and_since(now);
        if age >= KT_MAX_STALENESS_SECS {
            return Err(CoreError::KtStale);
        }
        Ok(())
    }

    /// Gate a user or device action against local KT staleness (O12) and post-restore unchecked
    /// state (B-I1).
    ///
    /// - Restored without saved KT state (until first successful audit): `ApproveDevice` and
    ///   `WidenRoster` return `Err(CoreError::KtStale)`, `BulkExport` requires `StepUp`, and
    ///   protective actions always `Allow`.
    /// - Fresh (`< KT_WARN_SECS`): all actions `Allow`.
    /// - Warning (`KT_WARN_SECS..KT_BLOCK_SECS`): `BulkExport` requires `StepUp`; others `Allow`.
    /// - Past block bound (`>= KT_BLOCK_SECS`): `ApproveDevice` and `WidenRoster` return
    ///   `Err(CoreError::KtStale)`, `BulkExport` requires `StepUp`, and protective actions
    ///   (`RemoveDevice`, `Veto`, `Cancel`, `DenyTenantHistory`) always `Allow`.
    pub fn gate(&self, action: KtAction, now: TimeSample) -> Result<KtGate, CoreError> {
        match action {
            KtAction::RemoveDevice
            | KtAction::Veto
            | KtAction::Cancel
            | KtAction::DenyTenantHistory => Ok(KtGate::Allow),
            KtAction::BulkExport => {
                if self.is_unchecked_after_restore() {
                    return Ok(KtGate::StepUp);
                }
                let (age, _) = self.peek_age_and_since(now);
                if age >= KT_WARN_SECS {
                    Ok(KtGate::StepUp)
                } else {
                    Ok(KtGate::Allow)
                }
            }
            KtAction::ApproveDevice | KtAction::WidenRoster => {
                if self.is_unchecked_after_restore() {
                    return Err(CoreError::KtStale);
                }
                let (age, _) = self.peek_age_and_since(now);
                if age >= KT_BLOCK_SECS {
                    Err(CoreError::KtStale)
                } else {
                    Ok(KtGate::Allow)
                }
            }
        }
    }

    /// Record earliest external witness timestamps for a pending entry observed at the latest root.
    ///
    /// Refuses a root that is not the current `highest` and never evicts an existing entry when
    /// `MAX_KT_PENDING` is reached (returns `LimitExceeded`).
    #[allow(dead_code)] // Called by T7/T9 and integration tests under `testkit`.
    pub(crate) fn record_pending_anchor(
        &mut self,
        roster_hash: [u8; 32],
        set_seq: u64,
        root: &VerifiedEpochRoot,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        let Some(highest) = self.highest else {
            return Err(CoreError::KtInclusion);
        };
        if root.epoch_root() != &highest
            || self.trusted.as_ref() != Some(root.checkpoint().checkpoint())
        {
            return Err(CoreError::KtInclusion);
        }

        let observed = self.clock.advance(now);
        self.prune_expired_with_observed(observed);

        let key = (roster_hash, set_seq);
        if let Some(entry) = self.pending_anchors.get_mut(&key) {
            for (witness, &time) in root.checkpoint().external_times() {
                if let Some(existing) = entry.witness_times.get_mut(witness) {
                    *existing = (*existing).min(time);
                } else if entry.witness_times.len() < KT_MAX_EXTERNALS {
                    entry.witness_times.insert(witness.clone(), time);
                }
            }
            return Ok(());
        }

        if self.pending_anchors.len() >= MAX_KT_PENDING {
            return Err(CoreError::LimitExceeded {
                what: "kt pending anchors",
            });
        }

        self.pending_anchors.insert(
            key,
            PendingAnchorEntry {
                first_seen: observed,
                witness_times: root.checkpoint().external_times().clone(),
            },
        );
        Ok(())
    }

    #[allow(dead_code)] // Called by T7/T9 and integration tests under `testkit`.
    pub(crate) fn clear_pending_anchor(&mut self, roster_hash: [u8; 32], set_seq: u64) {
        self.pending_anchors.remove(&(roster_hash, set_seq));
    }

    /// Drop any stored pending anchors that are no longer shown as active at the latest root.
    #[allow(dead_code)] // Called by T7/T9 and integration tests under `testkit`.
    pub(crate) fn reconcile_pending_anchor(&mut self, active: Option<([u8; 32], u64)>) {
        match active {
            Some(keep) => self.pending_anchors.retain(|k, _| *k == keep),
            None => self.pending_anchors.clear(),
        }
    }

    #[allow(dead_code)] // Called by T7/T9 and integration tests under `testkit`.
    pub(crate) fn prune_expired_pending_anchors(&mut self, now: TimeSample) {
        let observed = self.clock.advance(now);
        self.prune_expired_with_observed(observed);
    }

    fn prune_expired_with_observed(&mut self, observed: Observation) {
        self.pending_anchors
            .retain(|_, entry| !observed.matured(entry.first_seen, KT_PENDING_EXPIRY_SECS));
    }

    #[allow(dead_code)] // Called by T9 and integration tests under `testkit`.
    pub(crate) fn pending_anchor_times(
        &self,
        roster_hash: [u8; 32],
        set_seq: u64,
    ) -> Option<&BTreeMap<String, u64>> {
        self.pending_anchors
            .get(&(roster_hash, set_seq))
            .map(|e| &e.witness_times)
    }

    #[cfg(feature = "testkit")]
    pub fn record_pending_anchor_for_test(
        &mut self,
        roster_hash: [u8; 32],
        set_seq: u64,
        root: &VerifiedEpochRoot,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        self.record_pending_anchor(roster_hash, set_seq, root, now)
    }

    #[cfg(feature = "testkit")]
    pub fn clear_pending_anchor_for_test(&mut self, roster_hash: [u8; 32], set_seq: u64) {
        self.clear_pending_anchor(roster_hash, set_seq);
    }

    #[cfg(feature = "testkit")]
    pub fn reconcile_pending_anchor_for_test(&mut self, active: Option<([u8; 32], u64)>) {
        self.reconcile_pending_anchor(active);
    }

    #[cfg(feature = "testkit")]
    pub fn prune_expired_pending_anchors_for_test(&mut self, now: TimeSample) {
        self.prune_expired_pending_anchors(now);
    }

    #[cfg(feature = "testkit")]
    pub fn pending_anchor_times_for_test(
        &self,
        roster_hash: [u8; 32],
        set_seq: u64,
    ) -> Option<&BTreeMap<String, u64>> {
        self.pending_anchor_times(roster_hash, set_seq)
    }

    #[cfg(feature = "testkit")]
    pub fn pending_anchor_count_for_test(&self) -> usize {
        self.pending_anchors.len()
    }
}
