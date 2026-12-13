//! Gotthard core: the open-source crypto core (key model, MLS glue, recovery code).

pub mod account;
mod clock;
mod crockford;
pub mod device;
pub mod error;
pub mod events;
pub mod history;
pub mod ids;
pub mod labels;
pub mod limits;
pub mod policy;
pub mod recovery_code;
pub mod roster;
pub mod space;
pub mod suite;
pub mod wire;

pub use clock::{TimeSample, REBOOT_CREDIT_CAP_SECS};
pub use error::{AdmissionReason, CoreError};
pub use events::{SecurityEvent, SecurityEventSink, VecSink};
pub use ids::{AccountId, DeviceId, ItemId, SpaceId};
pub use limits::*;
pub use recovery_code::{generate_recovery_key, RecoveryCode};
pub use suite::{check_suite, check_version, GOTTHARD_SUITE};
pub use wire::decode_exact;

/// Wire/protocol version of the Gotthard key model.
pub const PROTOCOL_VERSION: u16 = 1;
