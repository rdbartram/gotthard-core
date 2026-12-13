#![no_main]

use gotthard_core::device::Device;
use gotthard_core::roster::RosterView;
use gotthard_core::space::Space;
use gotthard_core::{AccountId, TimeSample};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use std::collections::BTreeMap;
use std::sync::OnceLock;

fn fixture_device() -> &'static Device {
    static DEVICE: OnceLock<Device> = OnceLock::new();
    DEVICE.get_or_init(|| {
        let provider = Provider::default();
        Device::generate(&provider, AccountId([0x33; 32])).expect("generate fixture device")
    })
}

fuzz_target!(|data: &[u8]| {
    let provider = Provider::default();
    let mut dir: BTreeMap<AccountId, RosterView> = BTreeMap::new();
    let now = TimeSample {
        wall_secs: 100_000,
        mono_secs: 0,
        boot_id: [1; 16],
    };
    assert!(
        Space::join(&provider, fixture_device(), data, &mut dir, now).is_err(),
        "Space::join must return Err with an empty RosterDirectory"
    );
});
