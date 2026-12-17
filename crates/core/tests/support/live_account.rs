use openmls::prelude::OpenMlsProvider;
use openmls_libcrux_crypto::Provider;

/// A device needs its live account before its first space.
pub fn live_account(device: &gotthard_core::device::Device) -> gotthard_core::account::Account {
    let p = Provider::default();
    let (code, key) = gotthard_core::generate_recovery_key(&p).unwrap();
    let seal = code
        .seal_keypair(device.account, p.crypto())
        .unwrap()
        .public;
    let now = gotthard_core::TimeSample {
        wall_secs: 1_000,
        mono_secs: 1_000,
        boot_id: [1; 16],
    };
    gotthard_core::account::Account::create(&p, device, key, seal, now)
        .unwrap()
        .0
}
