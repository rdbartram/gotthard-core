#![no_main]

use gotthard_core::store::fuzz_snapshot_sections_roundtrip;
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

fuzz_target!(|data: &[u8]| {
    let provider = Provider::default();
    if let Ok(reencoded) = fuzz_snapshot_sections_roundtrip(data, provider.crypto()) {
        assert_eq!(
            reencoded, data,
            "snapshot sections encoding must be canonical"
        );
    }
});
