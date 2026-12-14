//! Ciphersuite and protocol version gating.

use crate::error::CoreError;
use crate::PROTOCOL_VERSION;
use openmls::prelude::Ciphersuite;

/// The only ciphersuite Gotthard accepts (PQ hybrid, decision D-023).
pub const GOTTHARD_SUITE: Ciphersuite =
    Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

/// Accept only [`GOTTHARD_SUITE`].
pub fn check_suite(s: Ciphersuite) -> Result<(), CoreError> {
    if s == GOTTHARD_SUITE {
        Ok(())
    } else {
        Err(CoreError::UnsupportedSuite)
    }
}

/// Accept only [`PROTOCOL_VERSION`].
pub fn check_version(v: u16) -> Result<(), CoreError> {
    if v == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(CoreError::UnsupportedVersion(v))
    }
}
