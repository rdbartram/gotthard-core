use gotthard_core::{
    account::seal_key_package,
    device::Device,
    roster::{RosterChange, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    store::*,
    CoreError, SecurityEvent, TimeSample, VecSink,
};
use gotthard_testkit::AtOnce;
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

fn seal(
    a: &TestClient,
    store: &mut StateStore<'_, InMemoryKeyStore>,
    prev: Option<&[u8]>,
) -> Vec<u8> {
    let snapshot = a.account.snapshot(vec![1, 2, 3]).unwrap();
    store.seal(prev, &snapshot, &a.p).unwrap()
}

#[test]
fn seal_open_roundtrip_restores_roster_view_and_clock() {
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let id = a.device.id;
    let v = a.account.roster();
    v.effective(at(5, 5, 1));
    v.effective(at(11, 0, 2));
    v.effective(at(12, 1, 2));
    v.effective(at(11, 0, 2)); // both clocks regress
    let bytes = seal(&a, &mut store, None);
    assert_eq!(k.counter().unwrap(), 0);
    let mut store = StateStore::new(&mut k, id);
    store.commit(1).unwrap();
    let mut state = store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .unwrap();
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
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let one = seal(&a, &mut store, None);
    store.commit(1).unwrap();
    let two = seal(&a, &mut store, Some(&one));
    store.commit(2).unwrap();
    let mut sink = VecSink::default();
    assert!(matches!(
        store.open(&one, a.p.crypto(), &mut sink),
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
    store
        .open(&two, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert!(k.advance_counter(1).is_err());
    assert_eq!(k.counter().unwrap(), 2);
}

#[test]
fn crash_between_persist_and_advance_is_accepted_once() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let bytes = seal(&a, &mut store, None);
    k.fail_next_advance();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(store.commit(1).is_err());
    assert_eq!(k.counter().unwrap(), 0);
    k.fail_next_advance();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .is_err());
    store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(k.counter().unwrap(), 1);
    k.fail_next_advance();
    let mut store = StateStore::new(&mut k, a.device.id);
    store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert!(store.commit(2).is_err());
}

#[test]
fn counter_skip_ahead_rejected() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut other = InMemoryKeyStore::new().unwrap();
    let mut other_store = StateStore::new(&mut other, a.device.id);
    let one = seal(&a, &mut store, None);
    store.commit(1).unwrap();
    let two = seal(&a, &mut store, Some(&one));
    assert!(matches!(
        other_store.open(&two, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::StateRollback {
            found: 2,
            expected: 0
        })
    ));
    let next = a.account.snapshot(vec![9]).unwrap();
    assert_eq!(
        other_store.seal(Some(&two), &next, &a.p),
        Err(CoreError::StateRollback {
            found: 2,
            expected: 0
        })
    );
    assert!(other_store.commit(2).is_err());
    assert_eq!(other.counter().unwrap(), 0);
}

#[test]
fn tampered_header_or_ct_fails() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let bytes = seal(&a, &mut store, None);
    let mut sink = VecSink::default();
    for index in [1, 3, 4, 27, 30, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(store.open(&bad, a.p.crypto(), &mut sink).is_err());
    }
    assert!(sink.0.is_empty());
    assert_eq!(k.counter().unwrap(), 0);
    let mut other = a.device.id;
    other.0[0] ^= 1;
    let mut switched = bytes.clone();
    switched[4] ^= 1;
    // Matching the changed ID gets past routing. Header authentication must still fail.
    assert!(StateStore::new(&mut k, other)
        .open(&switched, a.p.crypto(), &mut sink)
        .is_err());
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut oversized = bytes[..28].to_vec();
    oversized.extend([0xbf, 0xff, 0xff, 0xff]);
    assert!(store
        .open(&oversized, a.p.crypto(), &mut VecSink::default())
        .is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(store
        .open(&trailing, a.p.crypto(), &mut VecSink::default())
        .is_err());
    assert_eq!(k.counter().unwrap(), 0);
    let mut store = StateStore::new(&mut k, a.device.id);
    store.commit(1).unwrap();
    assert_ne!(bytes, seal(&a, &mut store, Some(&bytes)));
}

#[test]
fn other_device_snapshot_rejected() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut other = a.device.id;
    other.0[0] ^= 1;
    let bytes = seal(&a, &mut store, None);
    assert!(StateStore::new(&mut k, other)
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .is_err());
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn seal_authenticates_the_entire_predecessor_at_the_current_counter() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let prev = seal(&a, &mut store, None);
    store.commit(1).unwrap();
    let next = a.account.snapshot(vec![9]).unwrap();
    // Edits to the wrapped key or ciphertext keep the current counter in the header.
    for index in [30, prev.len() - 1] {
        let mut bad = prev.clone();
        bad[index] ^= 1;
        assert!(matches!(
            store.seal(Some(&bad), &next, &a.p),
            Err(CoreError::Mls(_))
        ));
    }
    let mut other = a.device.id;
    other.0[0] ^= 1;
    let mut other_store = StateStore::new(&mut k, other);
    assert_eq!(
        other_store.seal(Some(&prev), &next, &a.p),
        Err(CoreError::NotInRoster)
    );
    assert_eq!(k.counter().unwrap(), 1);
}

#[test]
fn unknown_section_rejected() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    for id in [4, 1, 0] {
        let mut snap = a.account.snapshot(vec![]).unwrap();
        snap.sections[1].0 = id;
        assert!(store.seal(None, &snap, &a.p).is_err());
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
    let mut k = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut k, a.device.id);
    let v = a.account.roster();
    let genesis = v.history().next().unwrap().clone();
    let mut next = genesis.roster.clone();
    next.version += 1;
    next.prev = genesis.hash(a.p.crypto()).unwrap();
    let signer = code
        .bind(&next.recovery_signers[0].signature_key, a.p.crypto())
        .unwrap();
    let proposal = next.clone().sign(&signer, SignerKind::Recovery).unwrap();
    let extra = gotthard_core::device::Device::generate(&a.p, a.device.account).unwrap();
    let mut supersede_roster = next;
    supersede_roster
        .devices
        .push(gotthard_core::roster::RosterEntry {
            device: extra.id,
            signature_key: extra.public_key().to_vec(),
            added_at: T + H,
        });
    let supersede = supersede_roster
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let started = T + H;
    v.apply(proposal.clone(), sample(started), a.p.crypto())
        .unwrap();
    v.effective(sample(started + H));
    let bytes = seal(&a, &mut store, None);
    let mut restored = store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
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
        restored.apply(supersede, sample(deadline - 1), a.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    *a.account.roster() = restored;
    let snap = a.account.snapshot(vec![]).unwrap();
    let next = store.seal(Some(&bytes), &snap, &a.p).unwrap();
    let mut again = store
        .open(&next, a.p.crypto(), &mut VecSink::default())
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
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let approved = a.account.start_pairing(&a.p).unwrap();
    let cancelled = a.account.start_pairing(&a.p).unwrap();
    let pending = a.account.start_pairing(&a.p).unwrap();
    let before = seal(&a, &mut store, None);
    store.commit(1).unwrap();
    let new = Device::generate(&a.p, a.device.account).unwrap();
    let sealed = seal_key_package(&a.p, &approved, &new.key_package(&a.p).unwrap()).unwrap();
    a.account
        .approve_at_once(&a.p, &approved, &sealed, at(1, 1, 1))
        .unwrap();
    a.account.cancel_pairing(&cancelled).unwrap();
    let after = seal(&a, &mut store, Some(&before));
    store.commit(2).unwrap();
    assert!(matches!(
        store.open(&before, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    ));
    let state = store
        .open(&after, a.p.crypto(), &mut VecSink::default())
        .unwrap();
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
            restored.approve_at_once(&a.p, offer, &sealed, at(2, 2, 1)),
            Err(CoreError::PairingCodeMismatch)
        ));
    }
    let sealed = seal_key_package(&a.p, &pending, &kp).unwrap();
    restored
        .approve_at_once(&a.p, &pending, &sealed, at(2, 2, 1))
        .unwrap();
}

#[test]
fn local_snapshot_can_exceed_network_limit() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mls = vec![7; gotthard_core::MAX_WIRE_MESSAGE_BYTES + 1];
    let snapshot = a.account.snapshot(mls.clone()).unwrap();
    let bytes = store.seal(None, &snapshot, &a.p).unwrap();
    assert_eq!(
        store
            .open(&bytes, a.p.crypto(), &mut VecSink::default())
            .unwrap()
            .mls
            .as_slice(),
        mls
    );
}

#[test]
fn snapshot_envelope_limit_includes_framing() {
    use gotthard_core::MAX_SNAPSHOT_BYTES;
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(MAX_SNAPSHOT_BYTES, 67_108_864);
    let mut bytes = seal(&a, &mut store, None);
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
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut snap = a.account.snapshot(vec![]).unwrap();
    snap.sections[2].1 = (0..33)
        .map(|i| [i; 32])
        .collect::<Vec<[u8; 32]>>()
        .tls_serialize_detached()
        .unwrap();
    assert!(matches!(
        store.seal(None, &snap, &a.p),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn counter_exhaustion_never_wraps() {
    let (a, mut k) = fixture();
    k.advance_counter(u64::MAX).unwrap();
    let snap = a.account.snapshot(Vec::new()).unwrap();
    let prev = authenticated_fixture(&a, &k, u64::MAX, &snap);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(store.seal(Some(&prev), &snap, &a.p).is_err());
    assert!(store.commit(0).is_err());
    assert_eq!(k.counter().unwrap(), u64::MAX);
}

#[test]
fn restored_clock_keeps_both_high_water_marks() {
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let id = a.device.id;
    let view = a.account.roster();
    view.effective(at(10, 10, 1));
    view.effective(at(4, 4, 1));
    let one = seal(&a, &mut store, None);
    let mut view = store
        .open(&one, a.p.crypto(), &mut VecSink::default())
        .unwrap()
        .roster;
    view.effective(at(10, 10, 1));
    assert!(view.in_cool_off(id, at(24, 23, 1)));
    assert!(!view.in_cool_off(id, at(24, 24, 1)));
    let two = seal(&a, &mut store, Some(&one));
    let mut reboot = store
        .open(&two, a.p.crypto(), &mut VecSink::default())
        .unwrap()
        .roster;
    reboot.effective(at(10, 0, 2));
    assert!(reboot.in_cool_off(id, at(24, 13, 2)));
    assert!(!reboot.in_cool_off(id, at(24, 14, 2)));
}

#[test]
fn request_window_is_bounded_and_never_silently_truncated() {
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut ids: BTreeSet<_> = (0..32).map(|i| [i; 32]).collect();
    let (id, freshness) = a.account.snapshot(vec![]).unwrap().sections.remove(3);
    assert_eq!(id, FRESHNESS);
    let snap = DeviceSnapshot::new(vec![], a.account.roster(), &ids, freshness.clone()).unwrap();
    let msg = store.seal(None, &snap, &a.p).unwrap();
    let decoded = store
        .open(&msg, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(decoded.pending_requests(), &ids);
    ids.insert([32; 32]);
    assert!(DeviceSnapshot::new(vec![], a.account.roster(), &ids, freshness).is_err());
}

#[test]
fn roster_only_snapshot_new_is_rejected_by_account_restore() {
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let (id, freshness) = a.account.snapshot(vec![]).unwrap().sections.remove(3);
    assert_eq!(id, FRESHNESS);
    let snap =
        DeviceSnapshot::new(vec![], a.account.roster(), &BTreeSet::new(), freshness).unwrap();
    let msg = store.seal(None, &snap, &a.p).unwrap();
    let restored = store
        .open(&msg, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert!(matches!(
        gotthard_core::account::Account::from_restored(&a.p, &a.device, a.account.id(), restored),
        Err(CoreError::Codec)
    ));
}

fn authenticated_fixture(
    a: &TestClient,
    k: &InMemoryKeyStore,
    counter: u64,
    snapshot: &DeviceSnapshot,
) -> Vec<u8> {
    use gotthard_core::{GOTTHARD_SUITE, PROTOCOL_VERSION};
    use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand};
    use tls_codec::{Serialize, Size};

    let mut plaintext = Zeroizing::new(Vec::with_capacity(snapshot.sections.tls_serialized_len()));
    snapshot.sections.tls_serialize(&mut *plaintext).unwrap();
    let mut bytes = PROTOCOL_VERSION.to_be_bytes().to_vec();
    bytes.extend(u16::from(GOTTHARD_SUITE).to_be_bytes());
    bytes.extend(a.device.id.0);
    bytes.extend(counter.to_be_bytes());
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
    bytes
}

#[test]
fn invalid_authenticated_section_cannot_commit_a_crash_recovery() {
    let (a, mut k) = fixture();
    let mut snapshot = a.account.snapshot(vec![]).unwrap();
    snapshot.sections[2].0 = 99;
    let bytes = authenticated_fixture(&a, &k, 1, &snapshot);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(
        SealedState::from_bytes(&bytes, a.device.id)
            .unwrap()
            .counter(),
        1
    );
    assert!(matches!(
        store.seal(Some(&bytes), &a.account.snapshot(vec![9]).unwrap(), &a.p),
        Err(CoreError::Codec)
    ));
    assert!(matches!(
        store.open(&bytes, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::Codec)
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn version_and_suite_precede_device_and_unwrap() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut bytes = seal(&a, &mut store, None);
    bytes[4] ^= 1;
    bytes[3] ^= 1;
    bytes[1] = 1;
    assert!(matches!(
        store.open(&bytes, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::UnsupportedVersion(1))
    ));
    bytes[..2].copy_from_slice(&gotthard_core::PROTOCOL_VERSION.to_be_bytes());
    assert!(matches!(
        store.open(&bytes, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::UnsupportedSuite)
    ));
    bytes[3] ^= 1;
    assert!(matches!(
        store.open(&bytes, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::NotInRoster)
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn crash_then_fresh_seal_requires_reopening_the_persisted_record() {
    let (a, mut k) = fixture();
    let persisted = seal(&a, &mut StateStore::new(&mut k, a.device.id), None);
    // Restart after durable replacement, before the first commit.
    assert_eq!(k.counter().unwrap(), 0);
    let newer = a.account.snapshot(vec![9]).unwrap();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(
        store.seal(Some(&persisted), &newer, &a.p),
        Err(CoreError::StatePendingCommit)
    );
    assert_eq!(k.counter().unwrap(), 0);
    let mut store = StateStore::new(&mut k, a.device.id);
    let mut sink = VecSink::default();
    assert_eq!(
        store
            .open(&persisted, a.p.crypto(), &mut sink)
            .unwrap()
            .mls
            .as_slice(),
        [1, 2, 3]
    );
    let next = store.seal(Some(&persisted), &newer, &a.p).unwrap();
    store.commit(2).unwrap();
    assert_eq!(
        store
            .open(&next, a.p.crypto(), &mut sink)
            .unwrap()
            .mls
            .as_slice(),
        [9]
    );
    assert!(matches!(
        store.open(&persisted, a.p.crypto(), &mut sink),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    ));
}

#[test]
fn failed_advance_then_fresh_seal_requires_reopening_the_persisted_record() {
    let (a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let committed = seal(&a, &mut store, None);
    store.commit(1).unwrap();
    let persisted = seal(&a, &mut store, Some(&committed));
    k.fail_next_advance();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(store.commit(2).is_err());
    let newer = a.account.snapshot(vec![9]).unwrap();
    assert_eq!(
        store.seal(Some(&persisted), &newer, &a.p),
        Err(CoreError::StatePendingCommit)
    );
    assert_eq!(
        store.seal(None, &newer, &a.p),
        Err(CoreError::StateRollback {
            found: 0,
            expected: 1
        })
    );
    assert_eq!(k.counter().unwrap(), 1);

    let mut store = StateStore::new(&mut k, a.device.id);
    store
        .open(&persisted, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        store.seal(Some(&committed), &newer, &a.p),
        Err(CoreError::StateRollback {
            found: 1,
            expected: 2
        })
    );
    let next = store.seal(Some(&persisted), &newer, &a.p).unwrap();
    store.commit(3).unwrap();
    assert_eq!(
        store
            .open(&next, a.p.crypto(), &mut VecSink::default())
            .unwrap()
            .mls
            .as_slice(),
        [9]
    );
}

#[test]
fn restore_preserves_due_freshness_and_warned_period() {
    use gotthard_core::{account::Account, FRESHNESS_WARN_SECS};
    let (mut a, mut k) = fixture();
    let mut store = StateStore::new(&mut k, a.device.id);
    let due = at(168, 168, 1);
    // A local send advances the clock but does not count as inbound progress.
    a.account.heartbeat(&a.p, due).unwrap();
    let first = seal(&a, &mut store, None);
    let id = a.account.id();
    let mut events = VecSink::default();
    let state = store.open(&first, a.p.crypto(), &mut events).unwrap();
    a.account = Account::from_restored(&a.p, &a.device, id, state).unwrap();
    a.account.check_freshness(due, &mut events);
    assert_eq!(
        events.0,
        [SecurityEvent::FreshnessWarning {
            group: id,
            last_commit_at: T
        }]
    );
    let second = seal(&a, &mut store, Some(&first));
    let state = store.open(&second, a.p.crypto(), &mut events).unwrap();
    a.account = Account::from_restored(&a.p, &a.device, id, state).unwrap();
    a.account
        .check_freshness(sample(due.wall_secs + FRESHNESS_WARN_SECS), &mut events);
    assert_eq!(events.0.len(), 1);
}

#[test]
fn restore_keeps_the_last_heartbeat_from_each_sender() {
    use gotthard_core::{account::Account, FRESHNESS_WARN_SECS};
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut b = a.add_own_device(&mut server, sample(T + 1));
    let older = a.account.heartbeat(&a.p, sample(T + 10)).unwrap();
    let newer = a.account.heartbeat(&a.p, sample(T + 20)).unwrap();
    b.account.process(&b.p, &newer, sample(T + 30)).unwrap();
    let mut k = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut k, b.device.id);
    let record = seal(&b, &mut store, None);
    let mut events = VecSink::default();
    let state = store.open(&record, b.p.crypto(), &mut events).unwrap();
    let id = b.account.id();
    b.account = Account::from_restored(&b.p, &b.device, id, state).unwrap();
    b.account.process(&b.p, &older, sample(T + 40)).unwrap();
    b.account
        .check_freshness(sample(T + 30 + FRESHNESS_WARN_SECS), &mut events);
    assert_eq!(
        events.0,
        [SecurityEvent::FreshnessWarning {
            group: id,
            last_commit_at: T + 30
        }]
    );
}

#[test]
fn missing_or_oversized_freshness_fails_before_counter_advance() {
    let (a, mut k) = fixture();
    let mut snapshot = a.account.snapshot(vec![]).unwrap();
    let (id, mut section) = snapshot.sections.remove(3);
    assert_eq!(id, FRESHNESS);
    let missing = authenticated_fixture(&a, &k, 1, &snapshot);
    // A sender count greater than the account limit, with no following entries.
    let count = section.len() - 2;
    section[count..].copy_from_slice(&33u16.to_be_bytes());
    snapshot.sections.insert(3, (id, section));
    let oversized = authenticated_fixture(&a, &k, 1, &snapshot);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(matches!(
        store.open(&missing, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::Codec)
    ));
    assert!(matches!(
        store.open(&oversized, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::LimitExceeded { .. })
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn space_freshness_round_trip_requires_every_imported_group() {
    use gotthard_core::{
        account::Account,
        space::{Space, SpaceRule},
    };
    let (a, mut k) = fixture();
    let space = Space::create(&a.p, &a.device, SpaceRule::default(), at(1, 1, 1)).unwrap();
    let other = Space::create(&a.p, &a.device, SpaceRule::default(), at(2, 2, 1)).unwrap();
    let ids = [space.id(), other.id()];
    let original = a
        .account
        .snapshot_with_spaces(gotthard_testkit::snapshot_export(&a.p), &[&space, &other])
        .unwrap();
    let mut store = StateStore::new(&mut k, a.device.id);
    let bytes = store
        .seal_with_inventory(None, &original, &a.p, gotthard_testkit::snapshot_inventory)
        .unwrap();
    let mut events = VecSink::default();
    let state = store
        .open_with_inventory(
            &bytes,
            a.p.crypto(),
            &mut events,
            gotthard_testkit::snapshot_inventory,
        )
        .unwrap();
    let (account, mut spaces) =
        Account::from_restored_with_spaces(&a.p, &a.device, a.account.id(), state, &ids).unwrap();
    // Reversing the caller's inventory preserves both canonical group sections.
    let snapshot = account
        .snapshot_with_spaces(
            gotthard_testkit::snapshot_export(&a.p),
            &[&spaces[&ids[1]], &spaces[&ids[0]]],
        )
        .unwrap();
    assert_eq!(original.sections, snapshot.sections);
    spaces
        .get_mut(&ids[0])
        .unwrap()
        .check_freshness(at(169, 169, 1), &mut events);
    assert_eq!(
        events.0,
        [SecurityEvent::FreshnessWarning {
            group: ids[0],
            last_commit_at: T + H
        }]
    );
    let incomplete = a.account.snapshot(vec![9]).unwrap();
    let bytes = store.seal(Some(&bytes), &incomplete, &a.p).unwrap();
    let state = store.open(&bytes, a.p.crypto(), &mut events).unwrap();
    assert!(matches!(
        Account::from_restored_with_spaces(&a.p, &a.device, a.account.id(), state, &ids),
        Err(CoreError::Codec)
    ));
}

#[test]
fn freshness_group_count_and_space_sender_limit_are_checked_before_allocation() {
    use gotthard_core::space::{Space, SpaceRule};
    let (a, mut k) = fixture();
    let space = Space::create(&a.p, &a.device, SpaceRule::default(), at(1, 1, 1)).unwrap();
    let mut snapshot = a.account.snapshot_with_spaces(vec![], &[&space]).unwrap();
    let account_only = a.account.snapshot(vec![]).unwrap();
    let (_, section) = &mut snapshot.sections[3];
    let count = section.len() - 2;
    section[count..].copy_from_slice(&4097u16.to_be_bytes());
    let oversized_senders = authenticated_fixture(&a, &k, 1, &snapshot);
    let (_, section) = &mut snapshot.sections[3];
    section.truncate(account_only.sections[3].1.len());
    let missing_space = authenticated_fixture(&a, &k, 1, &snapshot);
    let (_, section) = &mut snapshot.sections[3];
    section[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    let oversized_groups = authenticated_fixture(&a, &k, 1, &snapshot);
    let mut store = StateStore::new(&mut k, a.device.id);
    for oversized in [oversized_senders, oversized_groups] {
        assert!(matches!(
            store.open(&oversized, a.p.crypto(), &mut VecSink::default()),
            Err(CoreError::LimitExceeded { .. })
        ));
    }
    assert!(matches!(
        store.open(&missing_space, a.p.crypto(), &mut VecSink::default()),
        Err(CoreError::Codec)
    ));
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn unsorted_pending_requests_rejected() {
    use tls_codec::Serialize;
    let (a, mut k) = fixture();
    let mut snap = a.account.snapshot(vec![1, 2, 3]).unwrap();
    // Fuzz crash-c4a8062561bbc7fb6a89ef30c539a43810e6e4d2: descending pending request IDs.
    let mut first = [0x11u8; 32];
    first[0] = 0x95;
    let second = [0x22u8; 32];
    snap.sections[2].1 = vec![first, second].tls_serialize_detached().unwrap();
    let sealed = authenticated_fixture(&a, &k, 1, &snap);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(
        store
            .open(&sealed, a.p.crypto(), &mut VecSink::default())
            .err(),
        Some(CoreError::Codec)
    );
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn unsorted_roster_starts_rejected() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let _b = a.add_own_device(&mut server, sample(T + H));
    let encoded = a.account.roster().encode_state().unwrap();
    // Locate the 2-entry starts table at the end:
    // [..starts_count(1) = 2][entry0: 16B id + 16B obs][entry1: 16B id + 16B obs][pending=0][forks=0]
    let tail_len = 1 + 2 * 32 + 1 + 1;
    let starts_offset = encoded.len() - tail_len;
    assert_eq!(encoded[starts_offset], 2);
    assert_eq!(encoded[encoded.len() - 2], 0);
    assert_eq!(encoded[encoded.len() - 1], 0);
    let mut swapped = encoded.clone();
    let e0 = starts_offset + 1;
    let e1 = e0 + 32;
    swapped[e0..e0 + 32].copy_from_slice(&encoded[e1..e1 + 32]);
    swapped[e1..e1 + 32].copy_from_slice(&encoded[e0..e0 + 32]);
    assert_eq!(
        RosterView::decode_state(&swapped, a.p.crypto()).err(),
        Some(CoreError::Codec)
    );
}

#[test]
fn unsorted_freshness_senders_and_spaces_rejected() {
    use gotthard_core::space::{Space, SpaceRule};
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T + 1));
    let mut c = a.add_own_device(&mut server, sample(T + 2));
    b.sync(&mut server, sample(T + 3)).unwrap();
    let hb_b = b.account.heartbeat(&b.p, sample(T + 10)).unwrap();
    let hb_c = c.account.heartbeat(&c.p, sample(T + 20)).unwrap();
    a.account.process(&a.p, &hb_b, sample(T + 30)).unwrap();
    a.account.process(&a.p, &hb_c, sample(T + 40)).unwrap();

    // Unsorted sender leaf indices in section 4 must be rejected.
    let mut snap = a.account.snapshot(vec![]).unwrap();
    let section = &mut snap.sections[3].1;
    let senders_offset = section.len() - (2 + 2 * 12);
    assert_eq!(
        u16::from_be_bytes([section[senders_offset], section[senders_offset + 1]]),
        2
    );
    let e0 = senders_offset + 2;
    let e1 = e0 + 12;
    let orig = section.clone();
    section[e0..e0 + 12].copy_from_slice(&orig[e1..e1 + 12]);
    section[e1..e1 + 12].copy_from_slice(&orig[e0..e0 + 12]);
    let mut k = InMemoryKeyStore::new().unwrap();
    let sealed_senders = authenticated_fixture(&a, &k, 1, &snap);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(
        store
            .open(&sealed_senders, a.p.crypto(), &mut VecSink::default())
            .err(),
        Some(CoreError::Codec)
    );
    assert_eq!(k.counter().unwrap(), 0);

    // snapshot_with_spaces emits canonical space order regardless of slice order,
    // and decoding rejects out-of-order space records.
    let s1 = Space::create(&a.p, &a.device, SpaceRule::default(), at(1, 1, 1)).unwrap();
    let s2 = Space::create(&a.p, &a.device, SpaceRule::default(), at(1, 1, 1)).unwrap();
    let snap_ab = a.account.snapshot_with_spaces(vec![], &[&s1, &s2]).unwrap();
    let snap_ba = a.account.snapshot_with_spaces(vec![], &[&s2, &s1]).unwrap();
    assert_eq!(snap_ab.sections, snap_ba.sections);

    let acc_len = a.account.snapshot(vec![]).unwrap().sections[3].1.len();
    let mut swapped_spaces = snap_ab;
    let sec = &mut swapped_spaces.sections[3].1;
    let spaces_bytes = sec.len() - acc_len;
    assert_eq!(spaces_bytes % 2, 0);
    let half = spaces_bytes / 2;
    let orig_sec = sec.clone();
    sec[acc_len..acc_len + half].copy_from_slice(&orig_sec[acc_len + half..]);
    sec[acc_len + half..].copy_from_slice(&orig_sec[acc_len..acc_len + half]);
    let sealed_spaces = authenticated_fixture(&a, &k, 1, &swapped_spaces);
    let mut store = StateStore::new(&mut k, a.device.id);
    assert_eq!(
        store
            .open(&sealed_spaces, a.p.crypto(), &mut VecSink::default())
            .err(),
        Some(CoreError::Codec)
    );
    assert_eq!(k.counter().unwrap(), 0);
}

#[test]
fn missing_or_out_of_order_expiry_section_is_rejected() {
    for missing in [true, false] {
        let (a, mut k) = fixture();
        let mut snapshot = a.account.snapshot(vec![]).unwrap();
        if missing {
            assert_eq!(snapshot.sections.remove(6).0, ESCROW);
        } else {
            snapshot.sections.swap(5, 6);
        }
        let wire = authenticated_fixture(&a, &k, 1, &snapshot);
        let mut store = StateStore::new(&mut k, a.device.id);
        assert!(matches!(
            store.seal(None, &snapshot, &a.p),
            Err(CoreError::Codec)
        ));
        assert!(matches!(
            store.open(&wire, a.p.crypto(), &mut VecSink::default()),
            Err(CoreError::Codec)
        ));
        assert_eq!(k.counter().unwrap(), 0);
    }
}

#[test]
fn excessive_veto_count_is_rejected_before_reading_entries() {
    let (a, mut k) = fixture();
    let mut snapshot = a.account.snapshot(vec![]).unwrap();
    let section = snapshot
        .sections
        .iter_mut()
        .find(|(id, _)| *id == PENDING_VETO_STATE)
        .unwrap();
    section.1 = (gotthard_core::MAX_PENDING_VETOES as u16 + 1)
        .to_be_bytes()
        .to_vec();
    let mut store = StateStore::new(&mut k, a.device.id);
    assert!(matches!(
        store.seal(None, &snapshot, &a.p),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn authored_index_must_be_empty_and_escrow_section_is_strict() {
    let mut share_present = vec![1u8];
    share_present.extend_from_slice(&7u64.to_be_bytes());
    share_present.extend_from_slice(&[0x11; 32]);
    share_present.push(1);
    let truncated_share = {
        let mut b = share_present.clone();
        b.extend_from_slice(&[0x22; 31]);
        b
    };
    let trailing = {
        let mut b = share_present.clone();
        b.extend_from_slice(&[0x22; 33]);
        b
    };
    let cases: [(u16, Vec<u8>); 6] = [
        (AUTHORED_INDEX, vec![0, 0, 0, 1]),
        (AUTHORED_INDEX, vec![]),
        (ESCROW, vec![]),
        (ESCROW, vec![2]),
        (ESCROW, truncated_share),
        (ESCROW, trailing),
    ];
    for (target, body) in cases {
        let (a, mut k) = fixture();
        let mut snapshot = a.account.snapshot(vec![]).unwrap();
        snapshot
            .sections
            .iter_mut()
            .find(|(id, _)| *id == target)
            .unwrap()
            .1 = body;
        let wire = authenticated_fixture(&a, &k, 1, &snapshot);
        let mut store = StateStore::new(&mut k, a.device.id);
        assert!(matches!(
            store.open(&wire, a.p.crypto(), &mut VecSink::default()),
            Err(CoreError::Codec)
        ));
    }
}

#[test]
fn snapshot_round_trip_with_authored_index() {
    use gotthard_core::account::Account;
    let mut server = HonestServer::default();
    let (mut client, _) = TestClient::first_device(&mut server, at(0, 0, 1));
    client.create_space(&mut server, Default::default());
    let snapshot = client.account.snapshot(Vec::new()).unwrap();
    let body = &snapshot
        .sections
        .iter()
        .find(|s| s.0 == AUTHORED_INDEX)
        .unwrap()
        .1;
    assert_eq!(&body[..4], &1u32.to_be_bytes());

    let mut keys = InMemoryKeyStore::new().unwrap();
    let device = client.device.id;
    let mut store = StateStore::new(&mut keys, device);
    let sealed = store.seal(None, &snapshot, &client.p).unwrap();
    let state = store
        .open(&sealed, client.p.crypto(), &mut VecSink::default())
        .unwrap();
    let restored =
        Account::from_restored(&client.p, &client.device, client.account.id(), state).unwrap();
    let manifest = restored
        .removal_manifest(client.device.account, device, client.p.crypto())
        .unwrap();
    assert_eq!(manifest.count(), 1);
    let fresh = restored.snapshot(Vec::new()).unwrap();
    assert_eq!(
        &fresh
            .sections
            .iter()
            .find(|s| s.0 == AUTHORED_INDEX)
            .unwrap()
            .1,
        body
    );

    // Same fixture wrapping key, but the backend has lost all its authenticated pages.
    let mut missing = InMemoryKeyStore::new().unwrap();
    let mut events = VecSink::default();
    assert!(matches!(
        StateStore::new(&mut missing, device).open(&sealed, client.p.crypto(), &mut events),
        Err(CoreError::AuthoredIndexMismatch)
    ));
    assert!(matches!(
        events.0.as_slice(),
        [SecurityEvent::StateRollbackRefused { .. }]
    ));
    assert_eq!(missing.counter().unwrap(), 0);
}

#[test]
fn snapshot_section_numbers_match_spec07() {
    let (a, mut ks) = fixture();
    let snapshot = a.account.snapshot(Vec::new()).unwrap();
    let tags: Vec<_> = snapshot.sections.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(tags, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(snapshot.sections.last().unwrap().1, [0]);
    assert!(!tags.contains(&9));
    let mut store = StateStore::new(&mut ks, a.device.id);
    let sealed = store.seal(None, &snapshot, &a.p).unwrap();
    store
        .open(&sealed, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(ks.counter().unwrap(), 1);
}

#[test]
fn lineage_section_missing_duplicate_or_cyclic() {
    use gotthard_core::{
        history::bridge::{Lineage, LineageFields},
        SpaceId,
    };
    use tls_codec::{Serialize, VLByteSlice};
    let (a, mut k) = fixture();
    let id = a.account.id();
    let lineage = Lineage {
        fields: LineageFields {
            old_space: SpaceId(id.0),
            old_last_epoch: 0,
            old_suite: 0x10,
            old_protocol_version: 2,
            old_epoch_authenticator: [0; 32],
            old_key_commitment: [1; 32],
            lineage_root: [2; 32],
            lineage_count: 0,
            held_root: [3; 32],
            author_table_hash: [4; 32],
        },
        prev_lineage: None,
    }
    .encode()
    .unwrap();
    let mut entry = id.0.to_vec();
    entry.extend([0, 0x10, 0, 2, 1]);
    entry.extend(id.0);
    entry.push(1);
    entry.extend(lineage);
    let mut store = StateStore::new(&mut k, a.device.id);
    for mode in 0..3 {
        let mut snapshot = a.account.snapshot(Vec::new()).unwrap();
        match mode {
            0 => snapshot.sections.retain(|(id, _)| *id != 8),
            1 => snapshot.sections.push((8, vec![0])),
            _ => {
                snapshot.sections.last_mut().unwrap().1 =
                    VLByteSlice(&entry).tls_serialize_detached().unwrap()
            }
        }
        assert_eq!(store.seal(None, &snapshot, &a.p), Err(CoreError::Codec));
    }
    assert_eq!(k.counter().unwrap(), 0);
}
