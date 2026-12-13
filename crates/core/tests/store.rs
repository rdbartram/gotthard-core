use gotthard_core::{
    account::seal_key_package,
    device::Device,
    roster::{RosterChange, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    store::*,
    CoreError, SecurityEvent, TimeSample, VecSink,
};
use gotthard_testkit::{sample, HonestServer, InMemoryKeyStore, TestClient};
use openmls_traits::OpenMlsProvider;
use std::collections::BTreeSet;

const H: u64 = 3600;
const T: u64 = 100_000;
fn at(hours: u64, mono: u64, boot: u8) -> TimeSample {
    TimeSample {
        wall_secs: T + hours * H,
        mono_secs: mono * H,
        boot_id: [boot; 16],
    }
}

fn fixture() -> (TestClient, InMemoryKeyStore) {
    let a = TestClient::first_device(&mut HonestServer::default(), at(0, 0, 1)).0;
    (a, InMemoryKeyStore::new().unwrap())
}

fn seal(a: &TestClient, k: &InMemoryKeyStore, prev_counter: u64) -> Vec<u8> {
    let snapshot = a.account.snapshot(vec![1, 2, 3]).unwrap();
    seal_state(&a.p, &snapshot, k, a.device.id, prev_counter).unwrap()
}

#[test]
fn seal_open_roundtrip_restores_roster_view_and_clock() {
    let (mut a, k) = fixture();
    let id = a.device.id;
    let v = a.account.roster();
    v.effective(at(5, 5, 1));
    v.effective(at(11, 0, 2));
    v.effective(at(12, 1, 2));
    v.effective(at(11, 0, 2)); // both clocks regress
    let bytes = seal(&a, &k, 0);
    assert_eq!(k.counter().unwrap(), 0);
    commit_sealed(&k, 1).unwrap();
    let mut state = open_state(&bytes, &k, id, a.p.crypto()).unwrap();
    assert_eq!(state.mls.as_slice(), [1, 2, 3]);
    let r = &mut state.roster;
    r.effective(at(30, 0, 1)); // stale boot must not earn six hours
    r.effective(at(12, 1, 2)); // no double credit
    r.effective(at(12, 0, 3)); // no credit back to the wall peak
    assert!(r.in_cool_off(id, at(25, 11, 3)));
    assert!(!r.in_cool_off(id, at(25, 12, 3)));
}

#[test]
fn older_snapshot_is_refused_with_state_rollback() {
    let (a, k) = fixture();
    let one = seal(&a, &k, 0);
    commit_sealed(&k, 1).unwrap();
    let two = seal(&a, &k, 1);
    commit_sealed(&k, 2).unwrap();
    let mut sink = VecSink::default();
    assert!(matches!(
        open_state_with_events(&one, &k, a.device.id, a.p.crypto(), &mut sink),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    ));
    assert_eq!(
        sink.0,
        [SecurityEvent::StateRollbackRefused {
            device: a.device.id,
            found: 1,
            expected: 2
        }]
    );
    open_state(&two, &k, a.device.id, a.p.crypto()).unwrap();
    assert!(k.advance_counter(1).is_err());
    assert_eq!(k.counter().unwrap(), 2);
}

#[test]
fn crash_between_persist_and_advance_is_accepted_once() {
    let (a, k) = fixture();
    let bytes = seal(&a, &k, 0);
    k.fail_next_advance();
    assert!(commit_sealed(&k, 1).is_err());
    assert_eq!(k.counter().unwrap(), 0);
    k.fail_next_advance();
    assert!(open_state(&bytes, &k, a.device.id, a.p.crypto()).is_err());
    open_state(&bytes, &k, a.device.id, a.p.crypto()).unwrap();
    assert_eq!(k.counter().unwrap(), 1);
    k.fail_next_advance();
    open_state(&bytes, &k, a.device.id, a.p.crypto()).unwrap();
    assert!(commit_sealed(&k, 2).is_err());
}

#[test]
fn counter_skip_ahead_rejected() {
    let (a, k) = fixture();
    let other = InMemoryKeyStore::new().unwrap();
    commit_sealed(&k, 1).unwrap();
    let two = seal(&a, &k, 1);
    assert!(matches!(
        open_state(&two, &other, a.device.id, a.p.crypto()),
        Err(CoreError::StateRollback {
            found: 2,
            expected: 0
        })
    ));
    assert!(commit_sealed(&other, 2).is_err());
    assert_eq!(other.counter().unwrap(), 0);
}

#[test]
fn tampered_header_or_ct_fails() {
    let (a, k) = fixture();
    let bytes = seal(&a, &k, 0);
    let mut sink = VecSink::default();
    for index in [1, 3, 4, 27, 30, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(open_state_with_events(&bad, &k, a.device.id, a.p.crypto(), &mut sink).is_err());
    }
    assert!(sink.0.is_empty());
    assert_eq!(k.counter().unwrap(), 0);
    let mut other = a.device.id;
    other.0[0] ^= 1;
    let mut switched = bytes.clone();
    switched[4] ^= 1;
    // Matching the changed ID gets past routing. Header authentication must still fail.
    assert!(open_state(&switched, &k, other, a.p.crypto()).is_err());
    let mut oversized = bytes[..28].to_vec();
    oversized.extend([0xbf, 0xff, 0xff, 0xff]);
    assert!(open_state(&oversized, &k, a.device.id, a.p.crypto()).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(open_state(&trailing, &k, a.device.id, a.p.crypto()).is_err());
    assert_eq!(k.counter().unwrap(), 0);
    commit_sealed(&k, 1).unwrap();
    assert_ne!(bytes, seal(&a, &k, 1));
}

#[test]
fn other_device_snapshot_rejected() {
    let (a, k) = fixture();
    let mut other = a.device.id;
    other.0[0] ^= 1;
    assert!(open_state(&seal(&a, &k, 0), &k, other, a.p.crypto()).is_err());
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn unknown_section_rejected() {
    let (a, k) = fixture();
    for id in [4, 1, 0] {
        let mut snap = a.account.snapshot(vec![]).unwrap();
        snap.sections[1].0 = id;
        assert!(seal_state(&a.p, &snap, &k, a.device.id, 0).is_err());
    }
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn roster_view_decode_rejects_oversized_counts() {
    let (mut a, _) = fixture();
    assert!(RosterView::decode_state(&4097u16.to_be_bytes(), a.p.crypto()).is_err());
    let mut bytes = vec![0, 0];
    bytes.extend([0; 74]);
    tls_codec::vlen::write_length(&mut bytes, 33 * 57).unwrap();
    assert!(RosterView::decode_state(&bytes, a.p.crypto()).is_err());

    use tls_codec::Size;
    let v = a.account.roster();
    let mut valid = v.encode_state().unwrap();
    let genesis_len = v.history().next().unwrap().tls_serialized_len();
    let boots = 2 + genesis_len + 1 + 48;
    assert_eq!(valid[boots], 1);
    let starts = boots + 1 + 16;
    assert_eq!(valid[starts], 1);
    let forks = valid.len() - 1;
    for (at, n) in [(boots, 65), (starts, 33), (forks, 65)] {
        let mut bad = valid.clone();
        bad[at] = n;
        assert!(RosterView::decode_state(&bad, a.p.crypto()).is_err());
    }
    // A complete 65-boot list must fail even with sufficient input.
    let mut boots65 = valid[..boots].to_vec();
    boots65.push(65);
    for i in 2..=65 {
        boots65.extend([i; 16]);
    }
    boots65.extend(&valid[boots + 1..]);
    assert!(RosterView::decode_state(&boots65, a.p.crypto()).is_err());
    valid.push(0);
    assert!(RosterView::decode_state(&valid, a.p.crypto()).is_err());
}

#[test]
fn restored_snapshot_keeps_veto_and_delay_state() {
    let (mut a, code) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let k = InMemoryKeyStore::new().unwrap();
    let v = a.account.roster();
    let genesis = v.history().next().unwrap().clone();
    let mut next = genesis.roster.clone();
    next.version += 1;
    next.prev = genesis.hash(a.p.crypto()).unwrap();
    let signer = code
        .bind(&next.recovery_signers[0].signature_key, a.p.crypto())
        .unwrap();
    let proposal = next.clone().sign(&signer, SignerKind::Recovery).unwrap();
    let veto = next.sign(a.device.signer(), SignerKind::Device).unwrap();
    let started = T + H;
    v.apply(proposal.clone(), sample(started), a.p.crypto())
        .unwrap();
    v.effective(sample(started + H));
    let bytes = seal(&a, &k, 0);
    let mut restored = open_state(&bytes, &k, a.device.id, a.p.crypto())
        .unwrap()
        .roster;
    let deadline = started + RECOVERY_DELAY_SECS;
    assert_eq!(restored.pending().unwrap().1, deadline);
    assert_eq!(
        restored.apply(proposal.clone(), sample(started + 2 * H), a.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: deadline
        })
    );
    let mut matured = restored.clone();
    assert_eq!(matured.effective(sample(deadline - 1)).version, 0);
    assert_eq!(matured.effective(sample(deadline)).version, 1);
    assert_eq!(
        restored.apply(veto, sample(deadline - 1), a.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    let snap = DeviceSnapshot::new(vec![], &restored, &BTreeSet::new()).unwrap();
    let next = seal_state(&a.p, &snap, &k, a.device.id, 1).unwrap();
    let mut again = open_state(&next, &k, a.device.id, a.p.crypto())
        .unwrap()
        .roster;
    assert!(again.pending().is_none());
    assert_eq!(
        again.apply(proposal, sample(deadline), a.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(again.history().count(), 2);
}

#[test]
fn approved_request_cannot_be_replayed_after_restore() {
    use gotthard_core::account::Account;
    let (mut a, k) = fixture();
    let approved = a.account.start_pairing(&a.p).unwrap();
    let cancelled = a.account.start_pairing(&a.p).unwrap();
    let pending = a.account.start_pairing(&a.p).unwrap();
    let before = seal(&a, &k, 0);
    commit_sealed(&k, 1).unwrap();
    let new = Device::generate(&a.p, a.device.account).unwrap();
    let sealed = seal_key_package(&a.p, &approved, &new.key_package(&a.p).unwrap()).unwrap();
    a.account
        .approve_device(&a.p, &approved, &sealed, at(1, 1, 1))
        .unwrap();
    a.account.cancel_pairing(&cancelled).unwrap();
    let after = seal(&a, &k, 1);
    commit_sealed(&k, 2).unwrap();
    assert!(matches!(
        open_state(&before, &k, a.device.id, a.p.crypto()),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    ));
    let state = open_state(&after, &k, a.device.id, a.p.crypto()).unwrap();
    assert_eq!(
        state.pending_requests(),
        &BTreeSet::from([pending.request_id])
    );
    // The fixture keeps the corresponding MLS storage in the provider.
    let id = a.account.id();
    drop(a.account);
    let mut restored = Account::from_restored(&a.p, &a.device, id, state).unwrap();
    let next = Device::generate(&a.p, a.device.account).unwrap();
    let kp = next.key_package(&a.p).unwrap();
    for offer in [&approved, &cancelled] {
        let sealed = seal_key_package(&a.p, offer, &kp).unwrap();
        assert!(matches!(
            restored.approve_device(&a.p, offer, &sealed, at(2, 2, 1)),
            Err(CoreError::PairingCodeMismatch)
        ));
    }
    let sealed = seal_key_package(&a.p, &pending, &kp).unwrap();
    restored
        .approve_device(&a.p, &pending, &sealed, at(2, 2, 1))
        .unwrap();
}

#[test]
fn local_snapshot_can_exceed_network_limit() {
    let (a, k) = fixture();
    let mls = vec![7; gotthard_core::MAX_WIRE_MESSAGE_BYTES + 1];
    let snapshot = a.account.snapshot(mls.clone()).unwrap();
    let bytes = seal_state(&a.p, &snapshot, &k, a.device.id, 0).unwrap();
    assert_eq!(
        open_state(&bytes, &k, a.device.id, a.p.crypto())
            .unwrap()
            .mls
            .as_slice(),
        mls
    );
}

#[test]
fn snapshot_envelope_limit_includes_framing() {
    use gotthard_core::MAX_SNAPSHOT_BYTES;
    let (a, k) = fixture();
    assert_eq!(MAX_SNAPSHOT_BYTES, 67_108_864);
    let mut bytes = seal(&a, &k, 0);
    let mut rest = &bytes[28..];
    let (wrapped, prefix) = tls_codec::vlen::read_length(&mut rest).unwrap();
    bytes.truncate(28 + prefix + wrapped + 12);
    let ct_len = MAX_SNAPSHOT_BYTES - bytes.len() - 4;
    tls_codec::vlen::write_length(&mut bytes, ct_len).unwrap();
    bytes.resize(MAX_SNAPSHOT_BYTES, 0);
    SealedState::from_bytes(&bytes, a.device.id).unwrap();
    bytes.push(0);
    assert!(matches!(
        SealedState::from_bytes(&bytes, a.device.id),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn pending_section_decode_rejects_33_ids() {
    use tls_codec::Serialize;
    let (a, k) = fixture();
    let mut snap = a.account.snapshot(vec![]).unwrap();
    snap.sections[2].1 = (0..33)
        .map(|i| [i; 32])
        .collect::<Vec<[u8; 32]>>()
        .tls_serialize_detached()
        .unwrap();
    assert!(matches!(
        seal_state(&a.p, &snap, &k, a.device.id, 0),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn counter_exhaustion_never_wraps() {
    let (a, k) = fixture();
    k.advance_counter(u64::MAX).unwrap();
    let snap = a.account.snapshot(Vec::new()).unwrap();
    assert!(seal_state(&a.p, &snap, &k, a.device.id, u64::MAX).is_err());
    assert!(commit_sealed(&k, 0).is_err());
    assert_eq!(k.counter().unwrap(), u64::MAX);
}

#[test]
fn restored_clock_keeps_both_high_water_marks() {
    let (mut a, k) = fixture();
    let id = a.device.id;
    let view = a.account.roster();
    view.effective(at(10, 10, 1));
    view.effective(at(4, 4, 1));
    let mut view = open_state(&seal(&a, &k, 0), &k, id, a.p.crypto())
        .unwrap()
        .roster;
    view.effective(at(10, 10, 1));
    assert!(view.in_cool_off(id, at(24, 23, 1)));
    assert!(!view.in_cool_off(id, at(24, 24, 1)));
    let mut reboot = open_state(&seal(&a, &k, 1), &k, id, a.p.crypto())
        .unwrap()
        .roster;
    reboot.effective(at(10, 0, 2));
    assert!(reboot.in_cool_off(id, at(24, 13, 2)));
    assert!(!reboot.in_cool_off(id, at(24, 14, 2)));
}

#[test]
fn request_window_is_bounded_and_never_silently_truncated() {
    let (mut a, k) = fixture();
    let mut ids: BTreeSet<_> = (0..32).map(|i| [i; 32]).collect();
    let snap = DeviceSnapshot::new(vec![], a.account.roster(), &ids).unwrap();
    let msg = seal_state(&a.p, &snap, &k, a.device.id, 0).unwrap();
    let decoded = open_state(&msg, &k, a.device.id, a.p.crypto()).unwrap();
    assert_eq!(decoded.pending_requests(), &ids);
    ids.insert([32; 32]);
    assert!(DeviceSnapshot::new(vec![], a.account.roster(), &ids).is_err());
}

#[test]
fn invalid_authenticated_section_cannot_commit_a_crash_recovery() {
    use gotthard_core::{GOTTHARD_SUITE, PROTOCOL_VERSION};
    use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand};
    use tls_codec::{Serialize, Size};

    let (a, k) = fixture();
    let mut snapshot = a.account.snapshot(vec![]).unwrap();
    snapshot.sections[2].0 = 99;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(snapshot.sections.tls_serialized_len()));
    snapshot.sections.tls_serialize(&mut *plaintext).unwrap();
    // Construct a cryptographically valid envelope independently of seal_state,
    // which also rejects the bad section on the write path.
    let mut bytes = PROTOCOL_VERSION.to_be_bytes().to_vec();
    bytes.extend(u16::from(GOTTHARD_SUITE).to_be_bytes());
    bytes.extend(a.device.id.0);
    bytes.extend(1u64.to_be_bytes());
    let dek = Zeroizing::new(a.p.rand().random_vec(16).unwrap());
    let nonce = a.p.rand().random_array::<12>().unwrap();
    let ct =
        a.p.crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &dek,
                &plaintext,
                &nonce,
                &bytes,
            )
            .unwrap();
    k.wrap(&dek).unwrap().tls_serialize(&mut bytes).unwrap();
    bytes.extend(nonce);
    ct.tls_serialize(&mut bytes).unwrap();
    assert_eq!(
        SealedState::from_bytes(&bytes, a.device.id)
            .unwrap()
            .counter(),
        1
    );
    assert!(matches!(
        open_state(&bytes, &k, a.device.id, a.p.crypto()),
        Err(CoreError::Codec)
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn version_and_suite_precede_device_and_unwrap() {
    let (a, k) = fixture();
    let mut bytes = seal(&a, &k, 0);
    bytes[4] ^= 1;
    bytes[3] ^= 1;
    bytes[1] = 2;
    assert!(matches!(
        open_state(&bytes, &k, a.device.id, a.p.crypto()),
        Err(CoreError::UnsupportedVersion(2))
    ));
    bytes[1] = 1;
    assert!(matches!(
        open_state(&bytes, &k, a.device.id, a.p.crypto()),
        Err(CoreError::UnsupportedSuite)
    ));
    bytes[3] ^= 1;
    assert!(matches!(
        open_state(&bytes, &k, a.device.id, a.p.crypto()),
        Err(CoreError::NotInRoster)
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn failed_advance_requires_reopen_before_another_seal() {
    let (a, k) = fixture();
    let id = a.device.id;
    let first = seal(&a, &k, 0);
    let persisted = SealedState::from_bytes(&first, id).unwrap().counter();
    k.fail_next_advance();
    assert!(commit_sealed(&k, persisted).is_err());
    let newer = a.account.snapshot(vec![9, 9, 9]).unwrap();
    assert!(matches!(
        seal_state(&a.p, &newer, &k, id, persisted),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 0
        })
    ));
    assert_eq!(k.counter().unwrap(), 0);
    assert_eq!(
        open_state(&first, &k, id, a.p.crypto())
            .unwrap()
            .mls
            .as_slice(),
        [1, 2, 3]
    );
    assert_eq!(k.counter().unwrap(), 1);
    // A stale persisted counter must also fail in the opposite direction.
    assert!(matches!(
        seal_state(&a.p, &newer, &k, id, 0),
        Err(CoreError::StateRollback {
            found: 0,
            expected: 1
        })
    ));
    let second = seal_state(&a.p, &newer, &k, id, persisted).unwrap();
    commit_sealed(&k, 2).unwrap();
    assert_eq!(
        open_state(&second, &k, id, a.p.crypto())
            .unwrap()
            .mls
            .as_slice(),
        [9, 9, 9]
    );
    assert!(matches!(
        open_state(&first, &k, id, a.p.crypto()),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    ));
}
