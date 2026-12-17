//! Typed security events for the apps (S0a A7, spec/00 "Security events").
//!
//! Events carry identifiers and local timestamps only. No variant carries key
//! material, signatures or message content, so deriving `Debug` is safe.
use crate::permissions::{Subject, TakeoverKind};
use crate::roster::SignerKind;
use crate::{AccountId, DeviceId, SpaceId};

/// An event the apps surface to the user or to monitoring. Times are trusted
/// local wall seconds. `effective_at` and `until` are earliest wall bounds.
/// Consult [`crate::roster::RosterView`] for actual two-clock maturity.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecurityEvent {
    /// Authenticated migration claims differ from this member’s local inventory.
    LineageMismatch { space: SpaceId, epoch: u64 },
    /// Draft for Ryan (GOT-41): one account signed two different keys for `from_epoch`, in history
    /// wraps for the edge `from_epoch -> from_epoch + 1` or in account archive entries. No honest device does this, so one of the account's
    /// devices is faulty or not under its owner's control. The walk follows its keys last, while
    /// branches are free. Different accounts that disagree do
    /// not raise an event, because a reader cannot tell which of them is wrong.
    HistoryKeyConflict {
        space: SpaceId,
        from_epoch: u64,
        account: AccountId,
    },
    /// Draft for Ryan: an object opened under a key from the history walk, while an account
    /// archive entry names a different key for the same epoch. `entry` signed the archive
    /// entry and `wrap` the history wrap. The two keys contradict each other, and this doesn't
    /// show which one is false. Possible causes: the device behind `entry` is stolen, the
    /// person behind `wrap` signed a false wrap and made the object, or the server has split
    /// the group, so that both keys are real and nobody signed anything false.
    /// Raised each time such an object opens, so the caller has to filter repeats.
    ArchiveKeyDisputed {
        space: SpaceId,
        epoch: u64,
        entry: crate::authorship::AuthorRef,
        wrap: crate::authorship::AuthorRef,
    },
    /// Draft for Ryan: an object by a verified author opens under none of the keys held for
    /// its epoch, and none of them comes from the device's own MLS state. The true key may be
    /// missing, or its author sealed it under a key that nobody has. This names nobody.
    /// Raised by [`HistoryChain::report_closed`](crate::history::HistoryChain::report_closed).
    MessageStaysClosed { space: SpaceId, epoch: u64 },
    /// Authenticated snapshot outside the trusted counter window.
    StateRollbackRefused {
        device: DeviceId,
        found: u64,
        expected: u64,
    },
    /// A recovery-signed roster is pending until `effective_at`.
    RecoveryPending {
        account: AccountId,
        effective_at: u64,
        signer_kind: SignerKind,
    },
    /// Another authenticated recovery attempt followed a veto under this parent.
    RecoveryRateLimited { account: AccountId, parent: u64 },
    /// A device-signed veto or ordinary update cancelled a pending recovery proposal.
    RecoveryCancelled { account: AccountId },
    /// A sensitive device-signed change (Q2.4) is pending until `effective_at`.
    DeviceChangePending {
        account: AccountId,
        effective_at: u64,
    },
    /// A device-signed veto or ordinary update cancelled a pending sensitive device change (Q2.4).
    DeviceChangeCancelled { account: AccountId },
    /// An expiry is pending. Both the group and last observation are local context.
    DeviceExpiryProposed {
        group: SpaceId,
        device: DeviceId,
        last_seen: u64,
    },
    /// First verified veto of this proposal at its effective parent.
    ExpiryCancelled {
        account: AccountId,
        device: DeviceId,
    },
    /// A conflicting roster for `version` was rejected. Never switch branches.
    ForkDetected { account: AccountId, version: u64 },
    /// A device became part of the effective roster.
    DeviceAdded {
        account: AccountId,
        device: DeviceId,
    },
    /// The authenticated author was removed without a coverage seal. Retain the object for retry.
    RemovalSealMissing {
        account: AccountId,
        device: DeviceId,
    },
    /// After a recovery, the opened copy is certainly older than the newest device list: it names a
    /// device that was removed since. A newer copy may open more, so go on looking for one.
    OlderCopyUsed { account: AccountId },
    /// After a recovery, the opened copy and the newest device list that the server showed name
    /// different devices, and nothing proves that the copy is older. Either a device was added
    /// shortly before the loss, or the server does not show the newest list.
    DeviceListMismatch { account: AccountId },
    /// A known device ID now has a different signature key; treat it as a new device.
    DeviceKeyChanged {
        account: AccountId,
        device: DeviceId,
    },
    /// A pending recovery-signed roster became effective.
    RecoveryCompleted { account: AccountId },
    /// A tenant-signed roster was applied at once under a `TenantRecoveryPolicy` with
    /// immediate account access (GOT-42 G4, spec/03). This is the notice to the person's
    /// devices. `admin_approvals` is the number of admin approvals this device holds for it;
    /// devices do not receive approvals before T11, so it is 0 for now.
    TenantRecoveryApplied {
        account: AccountId,
        admin_approvals: u8,
    },
    /// The device opened an R1 history tier with a released escrow share, after its own view
    /// showed the recovery roster as effective on both clocks (spec/02 R1, GOT-42 T9).
    EscrowReleased {
        account: AccountId,
        account_epoch: u64,
    },
    /// A device is in its new-device cool-off until `until`.
    DeviceInCoolOff {
        account: AccountId,
        device: DeviceId,
        until: u64,
    },
    /// One entry per account in a merged space commit. `by` identifies
    /// the committing device. Device IDs are sorted for stable reporting.
    DevicesRemoved {
        space: SpaceId,
        account: AccountId,
        devices: Vec<DeviceId>,
        by: DeviceId,
    },
    /// Silence since the local wall time of the last admitted inbound commit,
    /// current-epoch heartbeat, or initial group creation or join.
    FreshnessWarning { group: SpaceId, last_commit_at: u64 },
    /// A pairing attempt for `account` failed.
    PairingFailed { account: AccountId },
    /// An authenticated space commit removed an account holding `owner` (spec/01 P2).
    OwnerRemoved {
        space: SpaceId,
        account: AccountId,
        by: AccountId,
    },
    /// A `PendingTakeover` entered `SpacePolicy` (spec/01 P4, spec/03 P3).
    /// `effective_at` is the earliest local wall bound.
    TakeoverPending {
        space: SpaceId,
        kind: TakeoverKind,
        target: AccountId,
        effective_at: u64,
    },
    /// An active `PendingTakeover` was cancelled.
    TakeoverCancelled { space: SpaceId },
    /// A matured `PendingTakeover` activated and installed `target`'s role.
    TakeoverActivated {
        space: SpaceId,
        kind: TakeoverKind,
        target: AccountId,
    },
    /// An authenticated space commit changed a subject's role assignment.
    RoleChanged {
        space: SpaceId,
        subject: Subject,
        role_id: u16,
        by: Subject,
    },
    /// Conflicting quorum-verified checkpoints at the same tree size or conflicting
    /// directory roots at the same `akd_epoch` (S0b T6b, spec/08).
    KtSplitView { size: u64, akd_epoch: u64 },
    /// Local KT view has not completed a fresh audit at the latest root since `since`
    /// (S0b T6b, spec/08). Repeats on every poll until an audit at the latest root succeeds.
    KtStaleWarning { since: u64 },
}

/// Receives security events. Implementations must not block.
pub trait SecurityEventSink {
    /// Optional device-bound observer for complete reads and authenticated Q2.16 holds.
    fn lineage_observer(&self) -> Option<&crate::history::lineage_index::LineageObserver> {
        None
    }

    fn emit(&mut self, e: SecurityEvent);

    /// Whether this sink consumes events. If `false`, the core skips the
    /// bookkeeping that produces them.
    fn wants_events(&self) -> bool {
        true
    }
}

/// Collects events in order; for tests and simple callers.
#[derive(Debug, Default)]
pub struct VecSink(pub Vec<SecurityEvent>);

impl SecurityEventSink for VecSink {
    fn emit(&mut self, e: SecurityEvent) {
        self.0.push(e);
    }
}

/// Discards every event; used by the event-less wrappers.
pub(crate) struct NoopSink;

impl SecurityEventSink for NoopSink {
    fn emit(&mut self, _: SecurityEvent) {}

    fn wants_events(&self) -> bool {
        false
    }
}
