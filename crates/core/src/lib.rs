//! Gotthard core: the open-source crypto core (key model, MLS glue, recovery code).

#![forbid(unsafe_code)]

pub mod account;
mod authored_index;
pub mod authorship;
pub mod chunked;
mod clock;
mod crockford;
pub mod device;
pub mod error;
pub mod events;
mod freshness;
pub mod frontier;
pub mod history;
pub mod ids;
pub mod item;
pub mod kt;
pub mod labels;
pub mod limits;
mod maintenance;
mod migration;
pub mod permissions;
pub mod policy;
pub mod recovery;
pub mod recovery_code;
pub mod roster;
pub mod space;
pub mod store;
pub mod suite;
mod trial;
pub mod wire;

pub use clock::{TimeSample, REBOOT_CREDIT_CAP_SECS};
pub use error::{AdmissionReason, CoreError, PermissionReason};
pub use events::{SecurityEvent, SecurityEventSink, VecSink};
pub use ids::{AccountId, DeviceId, ItemId, SpaceId, TenantId};
pub use limits::{
    CHUNK_BYTES, DEVICE_EXPIRY_SECS, FRESHNESS_WARN_SECS, KEY_PACKAGE_DELETE_GRACE_SECS,
    KT_BLOCK_SECS, KT_MAX_EXTERNALS, KT_MAX_FUTURE_SECS, KT_MAX_KEY_NAME_BYTES, KT_MAX_NOTE_BYTES,
    KT_MAX_NOTE_SIGNATURES, KT_MAX_STALENESS_SECS, KT_PENDING_EXPIRY_SECS, KT_WARN_SECS,
    MAX_CONTENT_KIND_BYTES, MAX_CONTENT_RULES_PER_ROLE, MAX_DEVICES_PER_ACCOUNT,
    MAX_FORK_EVENTS_RETAINED, MAX_GROUP_LEAVES, MAX_HISTORY_WALK, MAX_ITEM_BYTES, MAX_KT_ANCHORS,
    MAX_KT_LABEL_EPOCH, MAX_KT_PENDING, MAX_PENDING_VETOES, MAX_RECOVERY_SIGNERS, MAX_ROLES,
    MAX_ROLE_NAME_BYTES, MAX_SEEN_BOOTS, MAX_SINGLE_ITEM_BYTES, MAX_SNAPSHOT_BYTES,
    MAX_SPACE_ACCOUNTS, MAX_WIRE_MESSAGE_BYTES, MAX_WRAP_CANDIDATES_PER_EDGE,
    MAX_WRAP_SLICE_PER_CALL, SELF_UPDATE_SECS,
};
pub use recovery_code::{generate_recovery_key, RecoveryCode};
pub use suite::{check_suite, check_version, GOTTHARD_SUITE};
pub use wire::decode_exact;

/// Wire/protocol version of the Gotthard key model.
pub const PROTOCOL_VERSION: u16 = 2;

// The account-capture KAT needs a fixed MLS leaf lifetime and device signer.
// Its setup and deterministic provider exist only in the unit-test binary.
#[cfg(test)]
extern crate self as gotthard_core;
#[cfg(test)]
#[path = "../tests/support/counting_crypto.rs"]
mod counting_crypto;
#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/kat_support/mod.rs"]
mod kat_support;
