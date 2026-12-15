use gotthard_core::{
    roster::RosterView,
    space::{Space, SpaceEvent, SpaceRule},
    AccountId, SecurityEvent, SpaceId, VecSink, FRESHNESS_WARN_SECS,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup, OpenMlsProvider};
use std::collections::BTreeMap;

const T: u64 = 1_000_000;
const D: u64 = 604_800;
type Directory = BTreeMap<AccountId, RosterView>;
fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}
fn create(a: &TestClient) -> Space {
    Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap()
}
fn pair() -> (TestClient, Space, TestClient, Space, Directory) {
    let mut a = client();
    let mut b = client();
    let mut x = create(&a);
    let welcome = x
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            sample(T),
        )
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = Directory::from([
        (a.device.account, a.account.roster().clone()),
        (b.device.account, b.account.roster().clone()),
    ]);
    let y = Space::join(&b.p, &b.device, &welcome, &mut dir, sample(T)).unwrap();
    (a, x, b, y, dir)
}
fn warning(group: SpaceId, last_commit_at: u64) -> SecurityEvent {
    SecurityEvent::FreshnessWarning {
        group,
        last_commit_at,
    }
}
fn check(space: &mut Space, at: u64) -> Vec<SecurityEvent> {
    let mut sink = VecSink::default();
    space.check_freshness(sample(at), &mut sink);
    sink.0
}
fn application(a: &TestClient, x: &Space, payload: &[u8]) -> Vec<u8> {
    let mut raw = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&x.id().0))
        .unwrap()
        .unwrap();
    raw.create_message(&a.p, a.device.signer(), payload)
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
}

#[test]
fn no_warning_before_threshold() {
    assert_eq!(FRESHNESS_WARN_SECS, D);
    let mut x = create(&client());
    assert!(check(&mut x, T + D - 1).is_empty());
}

#[test]
fn warning_at_elapsed_threshold() {
    let mut x = create(&client());
    assert_eq!(check(&mut x, T + D), [warning(x.id(), T)]);
}

#[test]
fn wall_jump_alone_does_not_warn() {
    let mut x = create(&client());
    let mut sink = VecSink::default();
    let mut now = sample(T);
    now.wall_secs = u64::MAX;
    x.check_freshness(now, &mut sink);
    assert!(sink.0.is_empty());
}

#[test]
fn wall_rollback_does_not_suppress_warning() {
    let mut x = create(&client());
    let mut sink = VecSink::default();
    let mut now = sample(T + D);
    now.wall_secs = T - 1;
    x.check_freshness(now, &mut sink);
    assert_eq!(sink.0, [warning(x.id(), T)]);
}

#[test]
fn commit_resets_freshness() {
    let (a, mut x, b, mut y, mut dir) = pair();
    assert!(check(&mut x, T + 50).is_empty());
    let msg = x
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap()
        .commit;
    x.merge_pending_commit_at(&a.p, sample(T + 50)).unwrap();
    let mut received = sample(T + 100);
    received.wall_secs = T - 10;
    y.process(&b.p, &msg, &mut dir, received).unwrap();
    assert!(check(&mut y, T + D).is_empty());
    assert_eq!(check(&mut y, T + 100 + D), [warning(y.id(), T - 10)]);
    assert_eq!(check(&mut x, T + D), [warning(x.id(), T)]);
}

#[test]
fn heartbeat_resets_freshness() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let epoch = x.epoch();
    let mut sent = sample(10);
    sent.wall_secs = T + 10;
    let msg = x.heartbeat(&a.p, sent).unwrap();
    assert!(y
        .process(&b.p, &msg, &mut dir, sample(T + 30))
        .unwrap()
        .is_empty());
    assert_eq!(y.epoch(), epoch);
    assert!(y.process(&b.p, &msg, &mut dir, sample(T + D)).is_err());
    assert!(check(&mut y, T + D).is_empty());
    assert_eq!(check(&mut y, T + D + 30), [warning(y.id(), T + 30)]);
    assert_eq!(check(&mut x, T + D), [warning(x.id(), T)]);
}

#[test]
fn stored_heartbeats_allow_warning_at_ten_and_a_half_days() {
    let (a, mut x, b, mut y, mut dir) = pair();
    // Two distinct messages with increasing sender times from the old epoch.
    let first = x.heartbeat(&a.p, sample(T)).unwrap();
    let last = x.heartbeat(&a.p, sample(T + 1)).unwrap();
    x.stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    x.merge_pending_commit_at(&a.p, sample(T + 1)).unwrap();
    assert_ne!(x.epoch(), y.epoch());

    let boundary = T + D / 2;
    for (msg, at) in [(first, boundary), (last, boundary + 2)] {
        assert!(y
            .process(&b.p, &msg, &mut dir, sample(at))
            .unwrap()
            .is_empty());
    }
    assert!(check(&mut y, boundary + D - 1).is_empty());
    assert_eq!(check(&mut y, boundary + D), [warning(y.id(), boundary)]);
}

#[test]
fn future_heartbeat_does_not_reset_or_advance_sender_time() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let future = x.heartbeat(&a.p, sample(T + D / 2 + 2)).unwrap();
    assert!(y
        .process(&b.p, &future, &mut dir, sample(T + 1))
        .unwrap()
        .is_empty());
    assert_eq!(check(&mut y, T + D), [warning(y.id(), T)]);

    // The rejected timestamp must leave room for this earlier, fresh one.
    let sent = T + D / 2 + 1;
    let fresh = x.heartbeat(&a.p, sample(sent)).unwrap();
    y.process(&b.p, &fresh, &mut dir, sample(T + D + 1))
        .unwrap();
    assert_eq!(check(&mut y, T + 2 * D + 1), [warning(y.id(), T + D + 1)]);
}

#[test]
fn account_heartbeat_requires_increasing_time_per_sender_leaf() {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut b = a.add_own_device(&mut server, sample(T + 10));
    let mut c = a.add_own_device(&mut server, sample(T + 20));
    b.sync(&mut server, sample(T + 20)).unwrap();

    // Equal times on distinct leaves count independently. Equal or decreasing
    // times in fresh MLS messages from the same leaf leave the timer running.
    for (sender, sent, received) in [(&mut a, T + 50, T + 50), (&mut b, T + 50, T + 60)] {
        let msg = sender.account.heartbeat(&sender.p, sample(sent)).unwrap();
        c.account.process(&c.p, &msg, sample(received)).unwrap();
    }
    for (sent, received) in [(T + 50, T + 70), (T + 49, T + 80)] {
        let msg = b.account.heartbeat(&b.p, sample(sent)).unwrap();
        c.account.process(&c.p, &msg, sample(received)).unwrap();
    }
    let mut sink = VecSink::default();
    c.account.check_freshness(sample(T + 60 + D - 1), &mut sink);
    assert!(sink.0.is_empty());
    c.account.check_freshness(sample(T + 60 + D), &mut sink);
    assert_eq!(sink.0, [warning(c.account.id(), T + 60)]);
}

#[test]
fn surviving_leaf_keeps_its_timestamp_after_a_commit() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let sent = sample(T + 10);
    let first = x.heartbeat(&a.p, sent).unwrap();
    y.process(&b.p, &first, &mut dir, sent).unwrap();
    let commit = x
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap()
        .commit;
    x.merge_pending_commit_at(&a.p, sample(T + 20)).unwrap();
    y.process(&b.p, &commit, &mut dir, sample(T + 20)).unwrap();
    let second = x.heartbeat(&a.p, sent).unwrap();
    y.process(&b.p, &second, &mut dir, sample(T + 30)).unwrap();
    assert_eq!(check(&mut y, T + 20 + D), [warning(y.id(), T + 20)]);
}

#[test]
fn replacement_leaf_can_start_with_an_earlier_timestamp() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let first = y.heartbeat(&b.p, sample(T + 100)).unwrap();
    x.process(&a.p, &first, &mut dir, sample(T + 10)).unwrap();
    x.remove_person(
        &a.p,
        &a.device,
        a.account.author_ref().roster_version,
        b.device.account,
        &mut dir,
        sample(T + 15),
    )
    .unwrap();

    let mut c = client();
    let welcome = x
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            c.account.roster(),
            vec![c.device.key_package(&c.p).unwrap()],
            sample(T + 20),
        )
        .unwrap()
        .welcome
        .unwrap();
    dir.insert(c.device.account, c.account.roster().clone());
    let mut z = Space::join(&c.p, &c.device, &welcome, &mut dir, sample(T + 20)).unwrap();
    let replacement = z.heartbeat(&c.p, sample(T + 30)).unwrap();
    x.process(&a.p, &replacement, &mut dir, sample(T + 30))
        .unwrap();
    assert!(check(&mut x, T + 30 + D - 1).is_empty());
    assert_eq!(check(&mut x, T + 30 + D), [warning(x.id(), T + 30)]);
}

#[test]
fn stale_epoch_heartbeat_ignored() {
    let (a, x, b, mut y, mut dir) = pair();
    // Authenticated at the current MLS epoch, with a stale inner epoch.
    let mut payload = b"GHB1".to_vec();
    payload.extend((x.epoch() - 1).to_be_bytes());
    payload.extend(T.to_be_bytes());
    let msg = application(&a, &x, &payload);
    assert!(y
        .process(&b.p, &msg, &mut dir, sample(T + 100))
        .unwrap()
        .is_empty());
    assert_eq!(check(&mut y, T + D), [warning(y.id(), T)]);
}

#[test]
fn ordinary_application_does_not_reset() {
    let (a, x, b, mut y, mut dir) = pair();
    let payload = x.epoch().to_be_bytes();
    let msg = application(&a, &x, &payload);
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, sample(T + 1)).unwrap(),
        [SpaceEvent::Application(payload.to_vec())]
    );
    assert_eq!(check(&mut y, T + D), [warning(y.id(), T)]);
}

#[test]
fn unauthenticated_or_rejected_frame_does_not_reset() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let mut bad = x.heartbeat(&a.p, sample(T + 1)).unwrap();
    *bad.last_mut().unwrap() ^= 1;
    assert!(y.process(&b.p, &bad, &mut dir, sample(T + 1)).is_err());
    dir.remove(&a.device.account);
    let msg = x
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap()
        .commit;
    assert!(y.process(&b.p, &msg, &mut dir, sample(T + 2)).is_err());
    assert_eq!(check(&mut y, T + D), [warning(y.id(), T)]);
}

#[test]
fn warning_emitted_once_per_silence() {
    let (a, mut x, b, mut y, mut dir) = pair();
    assert_eq!(check(&mut y, T + D), [warning(y.id(), T)]);
    assert!(check(&mut y, T + 2 * D).is_empty());
    let msg = x.heartbeat(&a.p, sample(T + 2 * D)).unwrap();
    y.process(&b.p, &msg, &mut dir, sample(T + 2 * D)).unwrap();
    assert!(check(&mut y, T + 3 * D - 1).is_empty());
    assert_eq!(check(&mut y, T + 3 * D), [warning(y.id(), T + 2 * D)]);
}

#[test]
fn account_group_freshness_tracked() {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut b = a.add_own_device(&mut server, sample(T + 10));
    let id = a.account.id();
    let mut sink = VecSink::default();
    let msg = a.account.heartbeat(&a.p, sample(T + 30)).unwrap();
    b.account.process(&b.p, &msg, sample(T + 40)).unwrap();
    b.account.check_freshness(sample(T + D + 39), &mut sink);
    assert!(sink.0.is_empty());
    a.account.check_freshness(sample(T + D), &mut sink);
    b.account.check_freshness(sample(T + D + 40), &mut sink);
    b.account.check_freshness(sample(T + D + 41), &mut sink);
    assert_eq!(sink.0, [warning(id, T), warning(id, T + 40)]);
}

#[test]
fn inbound_account_commit_resets_freshness() {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut b = a.add_own_device(&mut server, sample(T + 10));
    a.add_own_device(&mut server, sample(T + 20));
    b.sync(&mut server, sample(T + 50)).unwrap();
    let mut sink = VecSink::default();
    b.account.check_freshness(sample(T + D + 49), &mut sink);
    assert!(sink.0.is_empty());
    b.account.check_freshness(sample(T + D + 50), &mut sink);
    assert_eq!(sink.0, [warning(b.account.id(), T + 50)]);
}
