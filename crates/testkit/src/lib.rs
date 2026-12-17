//! Test harness for `gotthard-core`.
mod at_once;
pub use at_once::AtOnce;
pub mod client;
mod keystore;
pub use keystore::InMemoryKeyStore;
pub mod log_server;
pub mod malicious;
pub mod server;
pub use client::{
    archive_blob_key, chunked_blob_key, deliver_tenant_history_denies, item_blob_key,
    post_tenant_history_deny, recovery_history_seal_blob_key, recovery_seal_blob_key,
    select_settled_chain, tenant_history_seal_blob_key, tenant_seal_blob_key, wrap_blob_key,
    wrap_edge_prefix, ArchiveSearch, OldHistory, TestClient,
};
pub use malicious::{Attack, MaliciousServer};
pub use server::{DeliveryServer, HonestServer, Login, PublishRefusal};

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

/// Portable export for tests that verify the exact section 1 bytes on seal.
pub fn snapshot_export(provider: &openmls_libcrux_crypto::Provider) -> Vec<u8> {
    use openmls::prelude::tls_codec::{Serialize, VLByteSlice};
    use openmls::prelude::OpenMlsProvider;
    let mut bytes = Vec::new();
    for (key, value) in provider.storage().values.read().unwrap().iter() {
        VLByteSlice(key).tls_serialize(&mut bytes).unwrap();
        VLByteSlice(value).tls_serialize(&mut bytes).unwrap();
    }
    bytes
}

pub fn snapshot_inventory(
    mut bytes: &[u8],
    ids: &[gotthard_core::SpaceId],
) -> Result<Vec<openmls::prelude::MlsGroup>, gotthard_core::CoreError> {
    use openmls::prelude::tls_codec::{DeserializeBytes, VLBytes};
    use openmls::prelude::OpenMlsProvider;
    let provider = openmls_libcrux_crypto::Provider::default();
    {
        let mut values = provider.storage().values.write().unwrap();
        while !bytes.is_empty() {
            let (key, remaining) = VLBytes::tls_deserialize_bytes(bytes)
                .map_err(|_| gotthard_core::CoreError::Codec)?;
            let (value, remaining) = VLBytes::tls_deserialize_bytes(remaining)
                .map_err(|_| gotthard_core::CoreError::Codec)?;
            bytes = remaining;
            if values
                .insert(key.as_slice().to_vec(), value.as_slice().to_vec())
                .is_some()
            {
                return Err(gotthard_core::CoreError::Codec);
            }
        }
    }
    snapshot_groups(&provider, ids)
}

/// Enrol `account` at `now` in a tenant without an admin set, and let the change take effect
/// 72 hours later. Returns the device-signed roster.
pub fn enrol_tenant(
    account: &mut gotthard_core::account::Account,
    p: &impl openmls::prelude::OpenMlsProvider,
    tenant_key: &gotthard_core::device::SignatureKeyPair,
    seal_key: Vec<u8>,
    (account_access, history): (
        gotthard_core::roster::TenantAccountAccess,
        gotthard_core::roster::TenantHistoryRelease,
    ),
    now: gotthard_core::TimeSample,
) -> Result<gotthard_core::roster::SignedRoster, gotthard_core::CoreError> {
    use gotthard_core::{roster::*, TenantId, VecSink};
    let id = TenantId::random(p.rand())?;
    let anchor = TenantEnrolmentAnchor::new(id, tenant_key.public().to_vec(), seal_key)?;
    let policy = TenantRecoveryPolicy {
        account_access,
        history,
        admin_set_version: 0,
        admin_set_hash: [0; 32],
    };
    let policy = SignedTenantPolicy::sign(id, 1, policy, tenant_key)?;
    let sink = &mut VecSink::default();
    let signed = account.enrol_tenant(&anchor, &policy, None, now, p.crypto(), sink)?;
    account.install_stored(&signed, now, p.crypto(), sink)?;
    let mut later = now;
    later.wall_secs += RECOVERY_DELAY_SECS;
    later.mono_secs += RECOVERY_DELAY_SECS;
    assert_eq!(account.roster().effective(later), &signed.roster);
    Ok(signed)
}
