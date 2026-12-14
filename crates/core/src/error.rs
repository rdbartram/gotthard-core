//! Error type. Variants never carry key material.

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

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    #[error("input limit exceeded: {what}")]
    LimitExceeded { what: &'static str },
    #[error("device state counter refused: found {found}, expected {expected} or its successor")]
    StateRollback { found: u64, expected: u64 },
    #[error("persisted state awaits counter commit: reopen it before sealing")]
    StatePendingCommit,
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
    #[error("pairing code mismatch")]
    PairingCodeMismatch,
    #[error("admission denied: {0}")]
    AdmissionDenied(AdmissionReason),
    #[error("history gap at epoch {epoch}")]
    HistoryGap { epoch: u64 },
    #[error("history wrap invalid")]
    HistoryWrapInvalid,
    #[error("item open failed")]
    ItemOpenFailed,
    #[error("recovery code format invalid")]
    RecoveryCodeFormat,
    #[error("recovery code checksum invalid")]
    RecoveryCodeChecksum,
    #[error("recovery key mismatch")]
    RecoveryKeyMismatch,
    #[error("recovery not yet effective until {at}")]
    RecoveryNotYetEffective { at: u64 },
    #[error("pending proposal already vetoed")]
    PendingVetoed,
    #[error("veto does not name a delayed proposal")]
    PendingVetoInvalid,
    #[error("no matching proposal is pending")]
    NoPendingProposal,
    #[error("no-op roster successor cannot cancel a pending proposal; use deny_pending")]
    PendingVetoRequired,
    #[error("recovery cancelled")]
    RecoveryCancelled,
    #[error("MLS error: {0}")]
    Mls(String),
}
