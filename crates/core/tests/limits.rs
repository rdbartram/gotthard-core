use gotthard_core::{account::PairingOffer, roster::*, *};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{KeyPackageIn, MlsMessageIn};
use openmls_traits::OpenMlsProvider;
use tls_codec::{Serialize, VLBytes};

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(1)).0
}

fn limited<T>(result: Result<T, CoreError>) {
    assert!(matches!(result, Err(CoreError::LimitExceeded { .. })));
}

macro_rules! boundary {
    ($name:ident,$check:path,$n:expr) => {
        #[test]
        fn $name() {
            $check($n).unwrap();
            limited($check($n + 1));
        }
    };
}
boundary!(space_accounts, limits::space_accounts, 1024);
boundary!(group_leaves, limits::group_leaves, 4096);
boundary!(history_edges, limits::history_walk, 4096);
boundary!(wrap_candidates, limits::wrap_candidates, 16);
boundary!(chunk, limits::chunk_bytes, 65536);
boundary!(item, limits::item_bytes, 4294967296u64);

#[test]
fn roster_vectors() {
    let mut a = client();
    let mut r = a.account.roster().history().last().unwrap().roster.clone();
    r.devices.resize(32, r.devices[0].clone());
    r.recovery_signers.resize(8, r.recovery_signers[0].clone());
    // Structural decoding only. Admission separately requires unique devices and signer roles.
    let decode =
        |r: &DeviceRoster| decode_exact::<DeviceRoster>(&r.tls_serialize_detached().unwrap());
    assert_eq!(decode(&r).unwrap(), r);
    r.devices.push(r.devices[0].clone());
    limited(decode(&r));
    limited(r.clone().sign(a.device.signer(), SignerKind::Device));
    r.devices.pop();
    r.recovery_signers.push(r.recovery_signers[0].clone());
    limited(decode(&r));
    limited(r.sign(a.device.signer(), SignerKind::Device));
}

#[test]
fn outstanding_pairings() {
    let a = client();
    let first = a.account.start_pairing(&a.p).unwrap();
    for _ in 1..32 {
        a.account.start_pairing(&a.p).unwrap();
    }
    limited(a.account.start_pairing(&a.p));
    a.account.cancel_pairing(&first).unwrap();
    a.account.start_pairing(&a.p).unwrap();
}

#[test]
fn wire_and_printable_bounds() {
    let mut a = client();
    let mut encoded = VLBytes::from(vec![1; 1048576 - 4])
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(encoded.len(), 1048576);
    decode_exact::<VLBytes>(&encoded).unwrap();
    encoded.push(0);
    limited(decode_exact::<VLBytes>(&encoded));
    limited(PairingOffer::from_bytes(&encoded));
    let text = " ".repeat(encoded.len());
    limited(PairingOffer::from_printable(&text));
    limited(RecoveryCode::parse(&text, a.p.crypto()));
    let offer = a.account.start_pairing(&a.p).unwrap();
    limited(a.account.approve_device(&a.p, &offer, &encoded, sample(2)));
    limited(a.account.process(&a.p, &encoded, sample(2)));
}

#[test]
fn forged_lengths() {
    let bad = u32::MAX.to_be_bytes();
    let forged = |n| [vec![0; n], bad.to_vec()].concat();
    assert!(decode_exact::<VLBytes>(&bad).is_err());
    assert!(decode_exact::<RosterEntry>(&forged(16)).is_err());
    assert!(decode_exact::<RecoverySigner>(&[&[1][..], &bad].concat()).is_err());
    assert!(decode_exact::<DeviceRoster>(&forged(74)).is_err());
    assert!(decode_exact::<SignedRoster>(&forged(74)).is_err());
    assert!(decode_exact::<KeyPackageIn>(&[&[0, 1, 0, 1][..], &bad].concat()).is_err());
    for header in [&[0, 1, 0, 2][..], &[0, 1, 0, 3, 0, 1]] {
        assert!(decode_exact::<MlsMessageIn>(&[header, &bad].concat()).is_err());
    }
    // Fixed-width and text forms have no length field.
    assert!(PairingOffer::from_bytes(&bad).is_err());
    assert!(PairingOffer::from_printable("FFFFFFFF").is_err());
    assert!(RecoveryCode::parse("FFFFFFFF", client().p.crypto()).is_err());
}

#[test]
fn fork_window_evicts_oldest_without_refresh() {
    let mut a = client();
    let view = a.account.roster();
    let mut next = view.history().last().unwrap().roster.clone();
    next.version = 1;
    next.prev = view.history().last().unwrap().hash(a.p.crypto()).unwrap();
    view.apply(
        next.clone()
            .sign(a.device.signer(), SignerKind::Device)
            .unwrap(),
        sample(2),
        a.p.crypto(),
    )
    .unwrap();
    let mut sink = VecSink::default();
    let mut conflict = |i| {
        next.devices[0].added_at = i;
        let r = next
            .clone()
            .sign(a.device.signer(), SignerKind::Device)
            .unwrap();
        assert_eq!(
            view.apply_with_events(r, sample(2), a.p.crypto(), &mut sink),
            Err(CoreError::RosterFork)
        );
        sink.0.len()
    };
    for i in 0..64 {
        assert_eq!(conflict(i + 10), i as usize + 1);
    }
    assert_eq!(conflict(10), 64);
    assert_eq!(conflict(74), 65);
    assert_eq!(conflict(11), 65);
    assert_eq!(conflict(10), 66);
}

#[test]
fn roster_batch_counts_edges_before_verifying_genesis() {
    let mut a = client();
    let genesis = a.account.roster().history().next().unwrap().clone();
    let mut chain = vec![genesis; MAX_HISTORY_WALK + 1];
    // The size fits. Verification reaches the deliberately repeated genesis.
    assert!(matches!(
        RosterView::from_history(&chain, sample(1), a.p.crypto()),
        Err(CoreError::RosterChainMissing)
    ));
    chain.push(chain[0].clone());
    limited(RosterView::from_history(&chain, sample(1), a.p.crypto()));
    limited(RosterView::from_chain(&chain, sample(1), a.p.crypto()));
}

#[test]
fn welcome_recipient_budget_precedes_mls_processing() {
    use std::collections::BTreeMap;
    let a = client();
    let join =
        |wire: &[u8]| space::Space::join(&a.p, &a.device, wire, &mut BTreeMap::new(), sample(1));
    let mut header = vec![0, 1, 0, 3];
    header.extend(u16::from(GOTTHARD_SUITE).to_be_bytes());
    let frame = |count: usize| {
        let mut bytes = header.clone();
        // Three empty vectors per recipient. The size is checked before
        // OpenMLS tries to find a matching key package.
        VLBytes::from(vec![0; 3 * count])
            .tls_serialize(&mut bytes)
            .unwrap();
        bytes.push(0);
        bytes
    };
    assert!(matches!(join(&frame(4096)), Err(CoreError::Mls(_))));
    limited(join(&frame(4097)));
    header.extend(u32::MAX.to_be_bytes());
    assert!(join(&header).is_err());
    limited(join(&vec![0; MAX_WIRE_MESSAGE_BYTES + 1]));
}

#[test]
fn malformed_fixed_and_nested_vectors() {
    let mut a = client();
    let signed = a.account.roster().history().next().unwrap().clone();
    let msg = signed.tls_serialize_detached().unwrap();
    let body = signed.roster.tls_serialize_detached().unwrap();
    let signers = 74
        + signed
            .roster
            .devices
            .tls_serialize_detached()
            .unwrap()
            .len();
    let seal = signers
        + signed
            .roster
            .recovery_signers
            .tls_serialize_detached()
            .unwrap()
            .len();
    for offset in [signers, seal, body.len() + 1, body.len() + 1 + 33] {
        let mut bad = msg[..offset].to_vec();
        bad.extend(u32::MAX.to_be_bytes());
        assert!(decode_exact::<SignedRoster>(&bad).is_err());
    }
    let mut bad = vec![0, 1, 0, 2];
    bad.extend(u32::MAX.to_be_bytes());
    assert!(a.account.process(&a.p, &bad, sample(1)).is_err());
    let offer = a.account.start_pairing(&a.p).unwrap();
    let huge = vec![0; MAX_WIRE_MESSAGE_BYTES + 1];
    for (welcome, confirmation) in [(&huge, &bad), (&bad, &huge)] {
        limited(account::Account::join(
            &a.p,
            &a.device,
            &offer,
            welcome,
            &[],
            confirmation,
            sample(1),
        ));
    }
}
