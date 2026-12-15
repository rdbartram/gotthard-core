#![no_main]

use gotthard_core::{
    decode_exact,
    frontier::{verify, verify_pages, AccumulatorProof, RemovalManifestPage},
};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

fuzz_target!(|data: &[u8]| {
    if let Ok(page) = decode_exact::<RemovalManifestPage>(data) {
        assert_eq!(page.tls_serialize_detached().unwrap(), data);
        let provider = Provider::default();
        let _ = verify_pages(
            page.account,
            page.device,
            [0; 32],
            page.hashes.len() as u64,
            [&page],
            provider.crypto(),
        );
    }
    if let Ok(proof) = decode_exact::<AccumulatorProof>(data) {
        assert_eq!(proof.tls_serialize_detached().unwrap(), data);
        let provider = Provider::default();
        let _ = verify(&[0; 32], [0; 32], proof.count, &proof, provider.crypto());
    }
});
