#![no_main]

use gotthard_core::{
    decode_exact,
    roster::{SignedTenantAdminSet, SignedTenantPolicy},
};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

// A fixed valid key that signed neither object.
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = decode_exact::<SignedTenantPolicy>(data) {
        assert_eq!(policy.tls_serialize_detached().unwrap(), data);
        let provider = Provider::default();
        policy.hash(provider.crypto()).unwrap();
        assert!(policy.verify(&KEY, provider.crypto()).is_err());
    }
    if let Ok(signed) = decode_exact::<SignedTenantAdminSet>(data) {
        assert_eq!(signed.tls_serialize_detached().unwrap(), data);
        signed.set.validate().unwrap();
        let provider = Provider::default();
        signed.set.hash(provider.crypto()).unwrap();
        assert!(signed.verify(&KEY, provider.crypto()).is_err());
    }
});
