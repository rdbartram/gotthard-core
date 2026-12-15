//! Test harness for `gotthard-core`.
pub mod client;
mod keystore;
pub use keystore::InMemoryKeyStore;
pub mod malicious;
pub mod server;
pub use client::{
    archive_blob_key, chunked_blob_key, deliver_tenant_history_denies, item_blob_key,
    post_tenant_history_deny, recovery_history_seal_blob_key, recovery_seal_blob_key,
    select_settled_chain, tenant_history_seal_blob_key, tenant_seal_blob_key, wrap_blob_key,
    wrap_edge_prefix, TestClient,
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
