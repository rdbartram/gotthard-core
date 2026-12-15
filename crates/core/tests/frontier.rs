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

#[test]
fn proof_shape_and_tls_bounds() {
    let p = Provider::default();
    let c = p.crypto();
    let values: Vec<_> = (0..7).map(|i| [i; 32]).collect();
    let manifest = build(&values, c).unwrap();
    let proof = prove(&manifest, 1, c).unwrap();
    let reject = |edit: fn(&mut AccumulatorProof)| {
        let mut invalid = proof.clone();
        edit(&mut invalid);
        assert_eq!(
            verify(&values[1], manifest.root(), 7, &invalid, c),
            Err(CoreError::AuthorNotCovered)
        );
    };
    reject(|p| p.index = 7);
    reject(|p| {
        p.path.pop();
    });
    reject(|p| p.path.push([0; 32]));
    reject(|p| p.peaks.clear());
    reject(|p| p.peaks.swap(0, 1));
    reject(|p| p.path.swap(0, 1));
    reject(|p| p.path[0][0] ^= 1);
    reject(|p| p.peaks[0][0] ^= 1);
    let wire = proof.tls_serialize_detached().unwrap();
    for data in [
        &wire[..wire.len() - 1],
        &[wire.as_slice(), &[0]].concat(),
        &[&wire[..16], &[1, 0]].concat(),
        &[&wire[..16], &[0x48, 0]].concat(),
    ] {
        assert!(decode_exact::<AccumulatorProof>(data).is_err());
    }
    assert!(prove(&build(&[], c).unwrap(), 0, c).is_err());
}

#[test]
fn removal_manifest_page_paging_and_bounds() {
    use gotthard_core::MAX_WIRE_MESSAGE_BYTES;
    let p = Provider::default();
    let c = p.crypto();
    let values: Vec<_> = (0..(MAX_WIRE_MESSAGE_BYTES / 32) as u64)
        .map(|i| {
            let mut v = [0; 32];
            v[..8].copy_from_slice(&i.to_be_bytes());
            v
        })
        .collect();
    let m = build(&values, c).unwrap();
    let a = AccountId([1; 32]);
    let d = DeviceId([2; 16]);
    let pages: Vec<_> = m.pages(a, d).collect();
    assert_eq!(pages.len(), 2);
    for page in &pages {
        let wire = page.tls_serialize_detached().unwrap();
        assert!(wire.len() <= MAX_WIRE_MESSAGE_BYTES);
        assert_eq!(decode_exact::<RemovalManifestPage>(&wire).unwrap(), *page);
    }
    verify_pages(a, d, m.root(), m.count(), &pages, c).unwrap();
    let mut bad = pages.clone();
    bad[1].first_index -= 1;
    assert!(verify_pages(a, d, m.root(), m.count(), &bad, c).is_err());
    bad[1].first_index += 2;
    assert!(verify_pages(a, d, m.root(), m.count(), &bad, c).is_err());
    bad[1] = pages[1].clone();
    bad[1].hashes[0] = pages[0].hashes[0];
    assert!(verify_pages(a, d, m.root(), m.count(), &bad, c).is_err());
    assert!(verify_pages(AccountId([0; 32]), d, m.root(), m.count(), &pages, c).is_err());
    assert!(verify_pages(a, DeviceId([0; 16]), m.root(), m.count(), &pages, c).is_err());
    let first = &mut bad[0];
    first.hashes.push([4; 32]);
    assert!(matches!(
        decode_exact::<RemovalManifestPage>(&first.tls_serialize_detached().unwrap()),
        Err(CoreError::LimitExceeded { .. })
    ));
    let mut wire = pages[1].tls_serialize_detached().unwrap()[..56].to_vec();
    wire.extend([1, 0]);
    assert_eq!(
        decode_exact::<RemovalManifestPage>(&wire),
        Err(CoreError::Codec)
    );
}

#[test]
fn frontier_root_matches_spec_right_bagging_for_counts_1_through_17() {
    let p = Provider::default();
    let c = p.crypto();
    // A recursive split at the greatest power of two below the length computes the
    // perfect left subtree and independently bags the remaining peaks on its right.
    fn reference(values: &[[u8; 32]], c: &impl OpenMlsCrypto) -> Vec<u8> {
        let bytes = match values {
            [] => vec![2],
            [only] => [&[0][..], only].concat(),
            _ => {
                let split = 1usize << (values.len() - 1).ilog2();
                [
                    &[1][..],
                    reference(&values[..split], c).as_slice(),
                    reference(&values[split..], c).as_slice(),
                ]
                .concat()
            }
        };
        c.hash(GOTTHARD_SUITE.hash_algorithm(), &bytes).unwrap()
    }
    let values: Vec<_> = (0..17).rev().map(|i| [i; 32]).collect();
    for n in 0..=17 {
        assert_eq!(
            build(&values[..n], c).unwrap().root().as_slice(),
            reference(&values[..n], c)
        );
    }
}
