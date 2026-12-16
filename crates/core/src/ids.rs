//! Fixed-size identifiers, encoded as raw bytes with no length prefix.

use crate::error::CoreError;
use openmls::prelude::GroupId;
use openmls_traits::random::OpenMlsRand;
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident, $len:expr) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord,
                 TlsSerialize, TlsDeserialize, TlsSize)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Fresh random identifier from the provider's randomness.
            pub fn random(rand: &impl OpenMlsRand) -> Result<Self, CoreError> {
                rand.random_array::<$len>()
                    .map(Self)
                    // Randomness failure is reported as CoreError::Mls because the error set is fixed by the plan.
                    .map_err(|_| CoreError::Mls("randomness unavailable"))
            }
        }
    };
}

id_type!(
    /// Identifies a space (equals its MLS group id).
    SpaceId,
    32
);
id_type!(
    /// Identifies an account.
    AccountId,
    32
);
id_type!(
    /// Identifies a device.
    DeviceId,
    16
);
id_type!(
    /// Identifies a tenant (a company).
    TenantId,
    32
);
id_type!(
    /// Identifies an item.
    ItemId,
    16
);

impl SpaceId {
    /// Succeeds only for a group id of exactly 32 bytes.
    pub fn from_group_id(g: &GroupId) -> Result<Self, CoreError> {
        crate::limits::wire(g.as_slice().len())?;
        let arr: [u8; 32] = g.as_slice().try_into().map_err(|_| CoreError::Codec)?;
        Ok(Self(arr))
    }
}
