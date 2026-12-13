//! Delivery attacks against real signed rosters, MLS Welcomes and private commits.
use gotthard_core::{
    decode_exact,
    device::Device,
    roster::{RosterChange, RosterEntry, RosterView, SignedRoster, SignerKind},
    space::SpaceRule,
    AdmissionReason::{KeyNotInRoster, PendingDevice},
    CoreError, RecoveryCode, SpaceId,
};
use gotthard_testkit::sample;
use gotthard_testkit::{Attack, DeliveryServer, MaliciousServer, TestClient};
use openmls::prelude::{
    tls_codec::Serialize, GroupId, MlsGroup, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider,
    WireFormat,
};

const T: u64 = 100_000;

fn client(s: &mut MaliciousServer) -> TestClient {
    TestClient::first_device(s, sample(T)).0
}

// Read the effective signed tip without advancing a pending timer.
fn tip(c: &TestClient, view: &RosterView) -> (u64, [u8; 32]) {
    let current = view.history().last().unwrap();
    (current.roster.version, current.hash(c.p.crypto()).unwrap())
}

#[derive(PartialEq, Eq)]
struct State {
    account_epoch: u64,
    roster_version: u64,
    tip_hash: [u8; 32],
    spaces: Vec<(SpaceId, u64, Vec<u8>)>,
}
fn state(c: &mut TestClient) -> State {
    let current = c.account.roster().history().last().unwrap();
    let roster_version = current.roster.version;
    let tip_hash = current.hash(c.p.crypto()).unwrap();
    State {
        account_epoch: c.account.epoch(),
        roster_version,
        tip_hash,
        spaces: c
            .spaces
            .iter()
            .map(|(id, space)| (*id, space.epoch(), space.epoch_authenticator().to_vec()))
            .collect(),
    }
}

fn pair() -> (MaliciousServer, TestClient, TestClient, SpaceId) {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    (s, a, b, id)
}
fn update(s: &mut MaliciousServer, a: &mut TestClient, id: SpaceId) -> u64 {
    let space = a.spaces.get_mut(&id).unwrap();
    let commit = space.stage_update(&a.p, &a.device).unwrap();
    space.merge_pending_commit(&a.p).unwrap();
    s.post(id.0, commit.commit)
}
fn raw_group(c: &TestClient, id: SpaceId) -> MlsGroup {
    MlsGroup::load(c.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap()
}
// A malicious member bypasses the sender's admission policy. The server
// still has to deliver a genuine MLS commit to exercise receiver admission.
fn post_unlisted(s: &mut MaliciousServer, a: &TestClient, id: SpaceId, d: &Device) {
    let kp = d.key_package(&a.p).unwrap();
    let msg = raw_group(a, id)
        .add_members(&a.p, a.device.signer(), &[kp])
        .unwrap()
        .0;
    s.post(id.0, msg.tls_serialize_detached().unwrap());
}

#[test]
fn a_substituted_roster_is_rejected() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = a.add_own_device(&mut s, sample(T));
    a.add_own_device(&mut s, sample(T + 1));
    let account = a.device.account;
    let mut forged: SignedRoster = decode_exact(s.rosters(account).last().unwrap()).unwrap();
    forged.signature[0] ^= 1;
    s.attack(Attack::SubstituteRoster {
        account,
        with: forged.tls_serialize_detached().unwrap(),
    });
    let before = state(&mut b);
    assert_eq!(
        b.sync(&mut s, sample(T + 2)),
        Err(CoreError::RosterBadSignature)
    );
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T + 2)).unwrap();
    assert_eq!(b.account.epoch(), a.account.epoch());
}

#[test]
fn a_commit_adding_unlisted_key_is_rejected() {
    let (mut s, a, mut b, id) = pair();
    let d = Device::generate(&a.p, a.device.account).unwrap();
    post_unlisted(&mut s, &a, id, &d);
    let before = state(&mut b);
    assert_eq!(
        b.sync(&mut s, sample(T)),
        Err(CoreError::AdmissionDenied(KeyNotInRoster))
    );
    assert!(state(&mut b) == before);
}

#[test]
fn b_replayed_commit_is_rejected() {
    let (mut s, mut a, mut b, id) = pair();
    let seq = update(&mut s, &mut a, id);
    b.sync(&mut s, sample(T)).unwrap();
    let before = state(&mut b);
    s.attack(Attack::Replay { group: id.0, seq });
    assert!(b.sync(&mut s, sample(T)).is_err());
    assert!(state(&mut b) == before);
}

#[test]
fn b_reordered_commits_do_not_fork_state() {
    let (mut s, mut a, mut b, id) = pair();
    update(&mut s, &mut a, id);
    update(&mut s, &mut a, id);
    let before = state(&mut b);
    s.attack(Attack::Reorder { group: id.0 });
    assert!(b.sync(&mut s, sample(T)).is_err());
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), a.spaces[&id].epoch());
    assert!(b.spaces[&id].epoch_authenticator() == a.spaces[&id].epoch_authenticator());
}

#[test]
fn b_withheld_commits_leave_client_at_last_good_epoch() {
    let (mut s, mut a, mut b, id) = pair();
    let seq = update(&mut s, &mut a, id);
    let before = state(&mut b);
    s.attack(Attack::Withhold {
        group: id.0,
        from_seq: seq,
    });
    assert!(b.sync(&mut s, sample(T)).unwrap().is_empty());
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), seq);
}

#[test]
fn c_downgraded_suite_welcome_is_refused() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    let before = state(&mut b);
    s.attack(Attack::DowngradeWelcome);
    assert_eq!(b.sync(&mut s, sample(T)), Err(CoreError::UnsupportedSuite));
    assert!(state(&mut b) == before);
}

#[test]
fn d_rolled_back_roster_is_rejected() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = a.add_own_device(&mut s, sample(T));
    let account = b.device.account;
    let before = state(&mut b);
    s.attack(Attack::RollbackRoster {
        account,
        to_version: 0,
    });
    let old = decode_exact(s.rosters(account).last().unwrap()).unwrap();
    assert_eq!(
        b.account.roster().apply(old, sample(T), b.p.crypto()),
        Err(CoreError::RosterRollback { have: 1, got: 0 })
    );
    assert!(state(&mut b) == before);
}

fn recovery(s: &mut MaliciousServer, a: &mut TestClient, code: &RecoveryCode) -> Device {
    let d = Device::generate(&a.p, a.device.account).unwrap();
    let tip = a.account.roster().history().last().unwrap();
    let mut next = tip.roster.clone();
    next.prev = tip.hash(a.p.crypto()).unwrap();
    next.version += 1;
    next.devices.push(RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    });
    let signer = code
        .bind(&next.recovery_signers[0].signature_key, a.p.crypto())
        .unwrap();
    let signed = next.sign(&signer, SignerKind::Recovery).unwrap();
    s.publish_roster(a.device.account, signed.tls_serialize_detached().unwrap());
    d
}

#[test]
fn d_suppressed_veto_still_blocks_join_at_honest_devices() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = client(&mut s);
    let mut c = client(&mut s);
    let account = a.device.account;
    let id = a.create_space(&mut s, SpaceRule::default());
    for m in [&b, &c] {
        a.add_person(&mut s, id, m.device.account).unwrap();
    }
    for m in [&mut b, &mut c] {
        m.sync(&mut s, sample(T)).unwrap();
    }
    let d = recovery(&mut s, &mut a, &code);
    // Both readers saw the recovery before the cancellation was published.
    let observe = |s: &mut MaliciousServer, reader: &TestClient| {
        let chain = s.rosters_for(account, reader.device.id);
        let [genesis, proposal] = chain.as_slice() else {
            panic!("expected genesis and recovery")
        };
        let mut view =
            RosterView::genesis(decode_exact(genesis).unwrap(), reader.p.crypto()).unwrap();
        assert!(matches!(
            view.apply(
                decode_exact(proposal).unwrap(),
                sample(T),
                reader.p.crypto()
            ),
            Ok(RosterChange::PendingRecovery { .. })
        ));
        view
    };
    let mut seen = observe(&mut s, &b);
    let isolated = observe(&mut s, &c);
    let current = a.account.roster().history().last().unwrap();
    let mut veto = current.roster.clone();
    veto.version += 1;
    veto.prev = current.hash(a.p.crypto()).unwrap();
    let veto = veto.sign(a.device.signer(), SignerKind::Device).unwrap();
    s.publish_roster(account, veto.tls_serialize_detached().unwrap());
    s.attack(Attack::SuppressRoster {
        account,
        version: 1,
        from_device: c.device.id,
    });
    let visible = s.rosters_for(account, b.device.id);
    let hidden = s.rosters_for(account, c.device.id);
    assert_eq!(visible.len(), 3);
    assert_eq!(hidden, visible[..1]);
    assert_eq!(
        seen.apply(
            decode_exact(visible.last().unwrap()).unwrap(),
            sample(T + 1),
            b.p.crypto()
        ),
        Ok(RosterChange::RecoveryCancelled)
    );
    post_unlisted(&mut s, &a, id, &d);
    // Before the deadline even the isolated observer must refuse admission.
    // The observer with the veto also refuses after the original deadline.
    for (m, view, now, reason) in [
        (&mut c, isolated, T + 259_199, PendingDevice),
        (&mut b, seen, T + 300_000, KeyNotInRoster),
    ] {
        let before = state(m);
        let prior = tip(m, &view);
        let mut dir = std::collections::BTreeMap::from([(account, view)]);
        let space = m.spaces.get_mut(&id).unwrap();
        let msgs = s.fetch(id.0, space.epoch());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            space.process(&m.p, &msgs[0].1, &mut dir, sample(now)),
            Err(CoreError::AdmissionDenied(reason))
        );
        assert!(state(m) == before);
        assert_eq!(tip(m, &dir[&account]), prior);
    }
}

#[test]
fn d_recovery_delay_starts_when_device_first_sees_it() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T));
    recovery(&mut s, &mut a, &code);
    let account = a.device.account;
    let before = state(&mut b);
    s.attack(Attack::SuppressRoster {
        account,
        version: 2,
        from_device: b.device.id,
    });
    assert_eq!(s.rosters_for(account, b.device.id).len(), 2);
    s.clear_attacks();
    let delivered = s.rosters_for(account, b.device.id);
    let pending = decode_exact(delivered.last().unwrap()).unwrap();
    assert_eq!(
        b.account
            .roster()
            .apply(pending, sample(T + 200_000), b.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 459_200
        })
    );
    assert_eq!(b.account.roster().effective(sample(T + 459_199)).version, 1);
    assert!(state(&mut b) == before);
    assert_eq!(b.account.roster().effective(sample(T + 459_200)).version, 2);
}

#[test]
fn i_server_never_holds_space_group_info_or_tree_in_plaintext() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    // Inspect while the Welcome is still queued.
    let before = state(&mut a);
    let group = raw_group(&a, id);
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let info = group
        .export_group_info(a.p.crypto(), a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    // Also cover an unframed GroupInfo without the tree extension.
    let bare = group
        .export_group_info(a.p.crypto(), a.device.signer(), false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let stored = s.all_stored_bytes();
    let mut welcome = false;
    for blob in stored {
        // Strip the four-byte MLSMessage version and wire format.
        for secret in [tree.as_slice(), &info[4..], &bare[4..]] {
            assert!(!blob.windows(secret.len()).any(|w| w == secret));
        }
        if let Ok(msg) = decode_exact::<MlsMessageIn>(&blob) {
            match msg.extract() {
                MlsMessageBodyIn::GroupInfo(_) => panic!("plaintext GroupInfo"),
                MlsMessageBodyIn::PublicMessage(_) => {
                    panic!("unexpected public message without external join")
                }
                MlsMessageBodyIn::Welcome(_) => welcome = true,
                _ => {}
            }
        }
    }
    assert!(welcome);
    let log = s.fetch(id.0, 0);
    assert_eq!(log.len(), 1);
    assert!(log.iter().all(
        |(_, raw)| decode_exact::<MlsMessageIn>(raw).unwrap().wire_format()
            == WireFormat::PrivateMessage
    ));
    assert!(state(&mut a) == before);
}

#[test]
#[ignore = "needs Task 10/11"]
fn a_swapped_history_wrap_is_rejected() {
    todo!()
}
#[test]
#[ignore = "needs Task 10/11"]
fn b_item_relabelled_to_other_space_fails_to_open() {
    todo!()
}
#[test]
#[ignore = "needs Task 10/11"]
fn b_item_epoch_rewritten_fails_to_open() {
    todo!()
}
#[test]
#[ignore = "needs Task 10/11"]
fn c_item_with_old_version_is_refused() {
    todo!()
}
#[test]
#[ignore = "needs Task 10/11"]
fn f_history_wrap_key_never_opens_item() {
    todo!()
}
