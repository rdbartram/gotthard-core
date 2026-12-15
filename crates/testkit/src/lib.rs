//! Test harness for `gotthard-core`.
pub mod client;
mod keystore;
pub use keystore::InMemoryKeyStore;
pub mod malicious;
pub mod server;
pub use client::{
    archive_blob_key, chunked_blob_key, item_blob_key, recovery_history_seal_blob_key,
    recovery_seal_blob_key, select_settled_chain, wrap_blob_key, wrap_edge_prefix, TestClient,
};
pub use malicious::{Attack, MaliciousServer};
pub use server::{DeliveryServer, HonestServer};

/// Deterministic single-boot fixture with both clocks advancing together.
/// Tests involving skew or reboots supply explicit samples instead.
pub const fn sample(seconds: u64) -> gotthard_core::TimeSample {
    gotthard_core::TimeSample {
        wall_secs: seconds,
        mono_secs: seconds,
        boot_id: [1; 16],
    }
}

/// Load groups from the fixture provider after importing the saved MLS export.
pub fn snapshot_groups(
    p: &impl openmls::prelude::OpenMlsProvider,
    ids: &[gotthard_core::SpaceId],
) -> Result<Vec<openmls::prelude::MlsGroup>, gotthard_core::CoreError> {
    use openmls::prelude::{GroupId, MlsGroup};
    ids.iter()
        .map(|id| {
            MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
                .map_err(|_| gotthard_core::CoreError::Codec)?
                .ok_or(gotthard_core::CoreError::MigrationRejected)
        })
        .collect()
}
