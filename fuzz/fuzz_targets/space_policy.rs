#![no_main]

use gotthard_core::{decode_exact, permissions::SpacePolicy};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = decode_exact::<SpacePolicy>(data) {
        assert_eq!(policy.tls_serialize_detached().unwrap(), data);
    }
    if let Ok(policy) = SpacePolicy::decode(data) {
        assert_eq!(policy.tls_serialize_detached().unwrap(), data);
        let provider = Provider::default();
        let _ = policy.hash(provider.crypto());
    }
});
