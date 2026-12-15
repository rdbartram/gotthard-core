use gotthard_core::{
    decode_exact,
    frontier::{
        build, prove, verify, verify_pages, AccumulatorProof, FrontierAccumulator,
        RemovalManifestPage,
    },
    AccountId, CoreError, DeviceId, GOTTHARD_SUITE,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use tls_codec::Serialize;

#[test]
fn frontier_streaming_matches_batch_and_proofs() {
    let p = Provider::new().unwrap();
    let c = p.crypto();
    let mut values = Vec::new();
    let mut acc = FrontierAccumulator::default();
    assert_eq!(
        acc.root(c).unwrap().as_slice(),
        c.hash(GOTTHARD_SUITE.hash_algorithm(), &[2]).unwrap()
    );
    for n in 1..=33 {
        let value = [n; 32];
        values.push(value);
        acc.append(value, c).unwrap();
        let manifest = build(&values, c).unwrap();
        assert_eq!(manifest.root(), acc.root(c).unwrap());
        for (i, x) in values.iter().enumerate() {
            let proof = prove(&manifest, i as u64, c).unwrap();
            let saved: AccumulatorProof =
                decode_exact(&proof.tls_serialize_detached().unwrap()).unwrap();
            verify(x, manifest.root(), n.into(), &saved, c).unwrap();
            assert!(verify(&[99; 32], manifest.root(), n.into(), &saved, c).is_err());
            assert!(verify(x, manifest.root(), u64::from(n) + 1, &saved, c).is_err());
        }
    }
}

#[test]
fn manifest_tampered_root_mismatch() {
    let p = Provider::new().unwrap();
    let c = p.crypto();
    let account = AccountId([1; 32]);
    let device = DeviceId([2; 16]);
    let values = [[9; 32], [1; 32], [3; 32]];
    let manifest = build(&values, c).unwrap();
    let mut pages: Vec<_> = manifest.pages(account, device).collect();
    verify_pages(account, device, manifest.root(), 3, &pages, c).unwrap();
    pages[0].hashes.swap(0, 1);
    assert!(verify_pages(account, device, manifest.root(), 3, &pages, c).is_err());
    assert!(matches!(
        build(&[values[0], values[0]], c),
        Err(CoreError::Codec)
    ));
    let page: RemovalManifestPage =
        decode_exact(&pages[0].tls_serialize_detached().unwrap()).unwrap();
    assert_eq!(page, pages[0]);
}
