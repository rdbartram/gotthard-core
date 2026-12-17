use gotthard_core::{account::PairingOffer, roster::*, *};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls_traits::OpenMlsProvider;
use tls_codec::{Serialize, VLBytes};

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(1)).0
}

fn limited<T>(result: Result<T, CoreError>) {
    assert!(matches!(result, Err(CoreError::LimitExceeded { .. })));
}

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
    limited(a.account.approve_at_once(&a.p, &offer, &encoded, sample(2)));
    limited(a.account.process(&a.p, &encoded, sample(2)));
}

// Largest 30-bit MLS length and a complete eight-byte varint for u32::MAX.
const HUGE: [&[u8]; 2] = [
    &[0xbf, 0xff, 0xff, 0xff],
    &[0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
];

macro_rules! forged_roster {
    ($test:ident, $ty:ty, $prefix:expr) => {
        #[test]
        fn $test() {
            for len in HUGE {
                limited(decode_exact::<$ty>(&[$prefix, len].concat()));
            }
        }
    };
}
forged_roster!(forged_entry, RosterEntry, &[0; 16][..]);
forged_roster!(forged_signer, RecoverySigner, &[1][..]);
forged_roster!(forged_roster_devices, DeviceRoster, &[0; 74][..]);
forged_roster!(forged_signed_roster, SignedRoster, &[0; 74][..]);

#[test]
fn short_key_is_malformed() {
    let mut entry = vec![0; 16];
    entry.push(31);
    entry.extend([0; 31 + 8]);
    assert_eq!(decode_exact::<RosterEntry>(&entry), Err(CoreError::Codec));
    limited(decode_exact::<RosterEntry>(&[&[0; 16][..], &[33]].concat()));
}

#[test]
fn partial_entry_is_malformed() {
    let mut header = vec![0; 74];
    header.extend([1, 0]);
    assert_eq!(decode_exact::<DeviceRoster>(&header), Err(CoreError::Codec));
}

#[test]
fn malformed_prefix_is_not_an_overflow() {
    for bad in [&[0xff; 4][..], &[0x40, 32]] {
        assert_eq!(
            decode_exact::<RosterEntry>(&[&[0; 16][..], bad].concat()),
            Err(CoreError::Codec)
        );
        assert_eq!(decode_exact::<VLBytes>(bad), Err(CoreError::Codec));
    }
}

#[test]
fn account_rejects_public_header_without_decoding_body() {
    let mut a = client();
    assert_eq!(
        a.account.process(&a.p, &[0, 1, 0, 1], sample(1)),
        Err(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );
}

#[test]
fn forged_account_vectors() {
    let mut a = client();
    for len in HUGE {
        for prefix in private_prefixes() {
            limited(
                a.account
                    .process(&a.p, &[prefix.as_slice(), len].concat(), sample(1)),
            );
        }
    }
}

// Headers ending just before group ID, AAD, sender data and ciphertext.
fn private_prefixes() -> [Vec<u8>; 4] {
    let mut msg = vec![0, 1, 0, 2];
    let group = msg.clone();
    msg.push(32);
    msg.extend([0; 32 + 8]);
    msg.push(3);
    let aad = msg.clone();
    msg.push(0);
    let sender = msg.clone();
    msg.push(0);
    [group, aad, sender, msg]
}

#[test]
fn forged_space_vectors() {
    let a = client();
    let mut space = space::Space::create(&a.p, &a.device, Default::default(), sample(1)).unwrap();
    let mut dir = std::collections::BTreeMap::new();
    let mut process = |msg: &[u8]| space.process(&a.p, msg, &mut dir, sample(1));
    limited(process(&vec![0; MAX_WIRE_MESSAGE_BYTES + 1]));
    for len in HUGE {
        for prefix in private_prefixes() {
            limited(process(&[prefix.as_slice(), len].concat()));
        }
        limited(process(&[&[0, 1, 0, 1][..], len].concat()));
    }
}

#[test]
fn forged_welcome_vectors() {
    let a = client();
    let mut header = vec![0, 1, 0, 3];
    header.extend(u16::from(GOTTHARD_SUITE).to_be_bytes());
    let join = |msg: &[u8]| {
        space::Space::join(
            &a.p,
            &a.device,
            msg,
            &mut std::collections::BTreeMap::new(),
            sample(1),
        )
    };
    for len in HUGE {
        limited(join(&[header.as_slice(), len].concat()));
        limited(join(&[header.as_slice(), &[0], len].concat()));
        for field in 0..3 {
            let mut msg = header.clone();
            let recipient = [vec![0; field], len.to_vec()].concat();
            VLBytes::from(recipient).tls_serialize(&mut msg).unwrap();
            limited(join(&msg));
        }
    }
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
    limited(join(&vec![0; MAX_WIRE_MESSAGE_BYTES + 1]));
}

#[test]
fn forged_nested_vectors() {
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
        for len in HUGE {
            limited(decode_exact::<SignedRoster>(
                &[&msg[..offset], len].concat(),
            ));
        }
    }
}

#[test]
fn pairing_envelope_sizes() {
    let a = client();
    let bad = Vec::new();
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
