#![no_main]

use gotthard_core::store::{KeyStore, SealedState, StateStore};
use gotthard_core::{DeviceId, VecSink};
use gotthard_testkit::InMemoryKeyStore;
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const FIXED_DEVICE: DeviceId = DeviceId([0x55; 16]);

fuzz_target!(|data: &[u8]| {
    if let Ok(sealed) = SealedState::from_bytes(data, FIXED_DEVICE) {
        let reencoded = sealed
            .to_bytes()
            .expect("decoded SealedState must re-encode");
        assert_eq!(reencoded, data, "SealedState encoding must be canonical");
    }

    let provider = Provider::default();
    let mut keystore = InMemoryKeyStore::new().expect("keystore");
    let mut store = StateStore::new(&mut keystore, FIXED_DEVICE);
    let mut sink = VecSink::default();
    assert!(
        store.open(data, provider.crypto(), &mut sink).is_err(),
        "StateStore::open must return Err on arbitrary bytes"
    );
    assert_eq!(
        keystore.counter().expect("counter"),
        0,
        "failed StateStore::open must not advance counter"
    );
});
