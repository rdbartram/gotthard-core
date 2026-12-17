//! Error type. Variants never carry key material.

use crate::{account::BackfillOmission, DeviceId};
use std::collections::BTreeMap;
use thiserror::Error;

/// Why a device admission was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AdmissionReason {
    #[error("pairing confirmation failed")]
    PairingConfirmation,
    #[error("key not in roster")]
    KeyNotInRoster,
    #[error("device is pending")]
    PendingDevice,
    #[error("unknown account")]
    UnknownAccount,
    #[error("external join not allowed")]
    ExternalJoinNotAllowed,
    #[error("incomplete device set")]
    IncompleteDeviceSet,
}

/// Why a space permission check or policy update was refused (spec/01 `0xF0A2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PermissionReason {
    #[error("missing required capability")]
    MissingCapability,
    #[error("capability ceiling exceeded")]
    CeilingExceeded,
    #[error("last owner cannot be removed or demoted")]
    LastOwnerProtected,
    #[error("built-in owner role is immutable")]
    ImmutableOwnerRole,
    #[error("invalid space policy diff")]
    InvalidPolicyDiff,
    #[error("takeover not eligible")]
    TakeoverNotEligible,
    #[error("takeover notice period not matured")]
    TakeoverNotMatured,
    #[error("agent device assignment requires expiry")]
    AgentExpiryRequired,
    #[error("owner removal record invalid")]
    OwnerRemovalRecordInvalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CoreError {
    #[error("input limit exceeded: {what}")]
    LimitExceeded { what: &'static str },
    #[error("device state counter refused: found {found}, expected {expected} or its successor")]
    StateRollback { found: u64, expected: u64 },
    #[error("published values disagree with the authenticated authored index")]
    AuthoredIndexMismatch,
    #[error("removal seal is outside the committed pre-loss index")]
    RemovalSealNotEscrowed,
    /// Every dropped device was excluded. Show each device and its reason.
    #[error("all dropped devices were omitted from the recovery backfill")]
    BackfillAllOmitted {
        omitted: BTreeMap<DeviceId, BackfillOmission>,
    },
    #[error("persisted state awaits counter commit: reopen it before sealing")]
    StatePendingCommit,
    #[error("lineage restore requires an authenticated MLS inventory")]
    StateInventoryRequired,
    #[error("migration not permitted")]
    MigrationNotPermitted,
    #[error("migration admission failed")]
    MigrationRejected,
    #[error("conflicting migration successor")]
    SuccessorForkDetected,
    /// Retry the invitation after this device has processed the upgrade of `space`.
    /// The refusal stored nothing and kept the KeyPackage (spec/01, Draft for Ryan).
    #[error("the invitation replaces a space that is still active here: upgrade it first")]
    PredecessorUpgradePending { space: crate::SpaceId },
    #[error("unsupported ciphersuite")]
    UnsupportedSuite,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("malformed encoding")]
    Codec,
    #[error("roster rollback: have {have}, got {got}")]
    RosterRollback { have: u64, got: u64 },
    #[error("roster fork")]
    RosterFork,
    #[error("roster signed by unauthorised signer")]
    RosterUnauthorisedSigner,
    #[error("roster signature invalid")]
    RosterBadSignature,
    #[error("roster chain missing")]
    RosterChainMissing,
    #[error("device not in roster")]
    NotInRoster,
    /// Create or restore the account before this device's first space.
    #[error("device has no live account")]
    AccountRequired,
    #[error("pairing code mismatch")]
    PairingCodeMismatch,
    #[error("admission denied: {0}")]
    AdmissionDenied(AdmissionReason),
    #[error("permission denied: {0}")]
    PermissionDenied(PermissionReason),
    #[error("MLS Remove target is still in the effective roster")]
    RemoveTargetStillEffective,
    #[error("history gap at epoch {epoch}")]
    HistoryGap { epoch: u64 },
    #[error("history wrap invalid")]
    HistoryWrapInvalid,
    #[error("item open failed")]
    ItemOpenFailed,
    #[error("author signature invalid")]
    AuthorSignatureInvalid,
    #[error("author signature key invalid")]
    AuthorKeyInvalid,
    #[error("author unknown")]
    AuthorUnknown,
    #[error("author was removed with no removal seal")]
    AuthorRemovedUnsealed,
    #[error("author object not covered by removal seal")]
    AuthorNotCovered,
    /// The server served no removal manifest that matches the removed author's seal:
    /// none at all, or one that does not rebuild to the seal's root and count. Fails closed;
    /// a later fetch may succeed (spec/01 step 5).
    #[error("no removal manifest matching the seal is available")]
    RemovalManifestUnavailable,
    #[error("recovery code format invalid")]
    RecoveryCodeFormat,
    #[error("recovery code checksum invalid")]
    RecoveryCodeChecksum,
    #[error("signing seed and public key do not match")]
    SigningKeyMismatch,
    /// A removed device comes back only under a new ID (spec/02).
    #[error("device ID was already used by another device of this account")]
    DeviceIdReused,
    /// A commit in the account group that names this device as its sender. Nothing was merged.
    /// If it is byte for byte the one this device has saved, the server has accepted that one:
    /// merge it. Otherwise somebody else in the group made it: skip it.
    #[error("commit names this device as its sender")]
    OwnCommit,
    #[error("recovery key mismatch")]
    RecoveryKeyMismatch,
    /// During removal backfill, another pending roster change can delay
    /// publication even after recovery is effective. Retry once it settles.
    #[error("roster change not yet effective until {at}")]
    RecoveryNotYetEffective { at: u64 },
    #[error("recovery vetoed under the current roster parent")]
    RecoveryRateLimited,
    #[error("pending proposal already vetoed")]
    PendingVetoed,
    #[error("veto does not name a delayed proposal")]
    PendingVetoInvalid,
    #[error("no matching proposal is pending")]
    NoPendingProposal,
    #[error("no-op roster successor cannot cancel a pending proposal; use deny_pending")]
    PendingVetoRequired,
    #[error("tenant policy or admin set not signed by the enrolled tenant")]
    TenantSignatureInvalid,
    #[error("admin set is not the one the tenant policy names")]
    AdminSetMismatch,
    #[error("admin set is older than the effective one")]
    AdminSetRollback,
    #[error("account already belongs to a tenant")]
    TenantAlreadyEnrolled,
    #[error("recovery cancelled")]
    RecoveryCancelled,
    #[error("key transparency checkpoint quorum not met")]
    KtQuorum,
    #[error("key transparency log inclusion or consistency proof invalid")]
    KtInclusion,
    #[error("key transparency quorum policy invalid")]
    KtPolicyInvalid,
    #[error("key transparency leaf logged_at timestamp invalid")]
    KtLoggedAtInvalid,
    #[error("key transparency conflicting checkpoints or roots detected (split view)")]
    KtSplitView,
    #[error("key transparency log size or akd epoch rollback refused")]
    KtRollback,
    #[error("key transparency seal anchor signature invalid")]
    KtAnchorInvalid,
    #[error("key transparency view is stale")]
    KtStale,
    /// A bare device list, or the call for contacts, can't install this stopped change. See
    /// [`crate::account::Account::accept_denied_change`] for the person's own account and
    /// [`crate::account::Account::accept_denied_contact_change`] for a contact.
    #[error("accept this stopped change through the account instead")]
    AcceptThroughAccount,
    /// The Welcome doesn't give this device every private key that the others expect it to
    /// have, so it could not read all later commits. Nothing was stored and the key package is
    /// kept, so the original Welcome still works.
    #[error("invitation is damaged: fetch it again or ask for a new one")]
    WelcomeDamaged,
    /// A device that the person has removed is still in the own device group and could open the
    /// entry. Keep it and try again once the device is out.
    #[error("archive entry held back: a removed device is still in the device group")]
    ArchiveOnHold,
    /// After a restore the app hasn't called `Account::hold_archive_for` yet, so a device that
    /// was taken out of a space might be forgotten and could open the entry.
    #[error("archive entry held back: call hold_archive_for first after a restore")]
    ArchiveHoldNotSet,
    /// Only a fixed operation description is retained for Debug diagnostics.
    #[error("MLS operation failed")]
    Mls(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mls_errors_display_only_the_category() {
        let err = CoreError::Mls("account group operation failed");
        assert_eq!(err.to_string(), "MLS operation failed");
        assert!(format!("{err:?}").contains("account group operation failed"));
    }
}
