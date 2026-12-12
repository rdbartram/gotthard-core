use gotthard_core::{
    device::Device,
    roster::{RosterEntry, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    space::{HistoryAccess, Space, SpaceEvent, SpaceRule},
    AccountId,
    AdmissionReason::*,
    CoreError::AdmissionDenied,
};
use gotthard_testkit::{HonestServer, TestClient};
use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup, OpenMlsProvider};
use std::collections::BTreeMap;

const T: u64 = 100_000;
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};
type Directory = BTreeMap<AccountId, RosterView>;

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), T).0
}
fn create(a: &TestClient) -> Space {
    Space::create(&a.p, &a.device, SpaceRule::default(), T).unwrap()
}
fn directory(a: &mut TestClient, b: &mut TestClient) -> Directory {
    [
        (a.device.account, a.account.roster().clone()),
        (b.device.account, b.account.roster().clone()),
    ]
    .into()
}
fn join(b: &TestClient, w: &[u8], dir: &mut Directory) -> Space {
    Space::join(&b.p, &b.device, w, dir, T).unwrap()
}
fn pair() -> (TestClient, Space, TestClient, Space, Directory) {
    let mut a = client();
    let mut b = client();
    let mut x = create(&a);
    let w = x
        .add_person(
            &a.p,
            &a.device,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = directory(&mut a, &mut b);
    let y = join(&b, &w, &mut dir);
    (a, x, b, y, dir)
}

#[test]
fn create_space_with_random_opaque_id() {
    let a = client();
    let x = create(&a);
    assert_ne!(x.id(), create(&a).id());
    assert_eq!(x.id().0.len(), 32);
    assert_eq!(x.rule().history_for_new_people, HistoryAccess::Allow);
    assert_eq!(x.epoch(), 0);
}

#[test]
fn add_person_adds_all_roster_devices() {
    let mut s = HonestServer::default();
    let mut a = client();
    let mut x = create(&a);
    let mut b = TestClient::first_device(&mut s, T).0;
    let c = b.add_own_device(&mut s, T);
    let kps = [&b, &c].map(|m| m.device.key_package(&m.p).unwrap());
    let w = x
        .add_person(&a.p, &a.device, b.account.roster(), kps.into(), T)
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = directory(&mut a, &mut b);
    for m in [&b, &c] {
        let y = join(m, &w, &mut dir);
        assert_eq!(x.epoch(), y.epoch());
        assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
    }
}

#[test]
fn add_person_missing_device_kp_rejected() {
    let mut s = HonestServer::default();
    let a = client();
    let mut x = create(&a);
    let mut b = TestClient::first_device(&mut s, T).0;
    b.add_own_device(&mut s, T);
    let kp = b.device.key_package(&b.p).unwrap();
    assert!(matches!(
        x.add_person(&a.p, &a.device, b.account.roster(), vec![kp], T),
        Err(AdmissionDenied(IncompleteDeviceSet))
    ));
    assert_eq!(x.epoch(), 0);
}

#[test]
fn commit_adding_key_not_in_roster_rejected_by_members() {
    let (a, x, b, mut y, mut dir) = pair();
    let mut s = HonestServer::default();
    let mut c = TestClient::first_device(&mut s, T).0;
    dir.insert(c.device.account, c.account.roster().clone());
    let d = c.add_own_device(&mut s, T);
    // B has only seen C's genesis. B must reject even a valid MLS commit.
    let mut raw = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&x.id().0))
        .unwrap()
        .unwrap();
    let kps = [&c, &d].map(|m| m.device.key_package(&m.p).unwrap());
    let msg = raw
        .add_members(&a.p, a.device.signer(), &kps)
        .unwrap()
        .0
        .tls_serialize_detached()
        .unwrap();
    let e = y.epoch();
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, T),
        Err(AdmissionDenied(KeyNotInRoster))
    );
    assert_eq!(y.epoch(), e);
    assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
    dir.insert(c.device.account, c.account.roster().clone());
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, T).unwrap(),
        vec![SpaceEvent::PersonAdded(c.device.account)]
    );
}

#[test]
fn pending_recovery_device_not_admitted_before_delay() {
    let a = client();
    let mut x = create(&a);
    let (mut b, code) = TestClient::first_device(&mut HonestServer::default(), T);
    let d = Device::generate(&b.p, b.device.account).unwrap();
    let view = b.account.roster();
    let tip = view.history().last().unwrap();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(b.p.crypto()).unwrap();
    let signer = code
        .bind(&next.recovery_signers[0].signature_key, b.p.crypto())
        .unwrap();
    next.devices.push(RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    });
    view.apply(
        next.sign(&signer, SignerKind::Recovery).unwrap(),
        T,
        b.p.crypto(),
    )
    .unwrap();
    let kps = vec![
        b.device.key_package(&b.p).unwrap(),
        d.key_package(&b.p).unwrap(),
    ];
    assert!(matches!(
        x.add_person(&a.p, &a.device, view, kps.clone(), T),
        Err(AdmissionDenied(PendingDevice))
    ));
    x.add_person(&a.p, &a.device, view, kps, T + RECOVERY_DELAY_SECS)
        .unwrap();
}

#[test]
fn removed_person_cannot_process_post_removal_commit() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let r = x.remove_person(&a.p, &a.device, b.device.account).unwrap();
    assert_eq!(
        y.process(&b.p, &r.commit, &mut dir, T).unwrap(),
        vec![SpaceEvent::PersonRemoved(b.device.account)]
    );
    let m = x.change_rule(&a.p, &a.device, DENY).unwrap();
    assert!(y.process(&b.p, &m.commit, &mut dir, T).is_err());
}

#[test]
fn space_rule_change_is_authenticated() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let m = x.change_rule(&a.p, &a.device, DENY).unwrap();
    let mut bad = m.commit.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(y.process(&b.p, &bad, &mut dir, T).is_err());
    assert_eq!(
        y.process(&b.p, &m.commit, &mut dir, T).unwrap(),
        vec![SpaceEvent::RuleChanged]
    );
    assert_eq!(y.rule(), DENY);
}

#[test]
fn concurrent_commits_loser_clears_pending_and_retries() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let e = x.epoch();
    let first = x.stage_update(&a.p, &a.device).unwrap();
    y.stage_update(&b.p, &b.device).unwrap();
    x.merge_pending_commit(&a.p).unwrap();
    y.clear_pending_commit(&b.p).unwrap();
    y.process(&b.p, &first.commit, &mut dir, T).unwrap();
    let retry = y.stage_update(&b.p, &b.device).unwrap();
    y.merge_pending_commit(&b.p).unwrap();
    x.process(&a.p, &retry.commit, &mut dir, T).unwrap();
    assert_eq!((x.epoch(), y.epoch()), (e + 2, e + 2));
    assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
}

#[test]
fn test_clients_deliver_welcomes_through_server() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, T).0;
    let mut b = TestClient::first_device(&mut s, T).0;
    let mut c = b.add_own_device(&mut s, T);
    let id = a.create_space(&mut s, DENY);
    a.add_person(&mut s, id, b.device.account).unwrap();
    for member in [&mut b, &mut c] {
        member.sync(&mut s, T).unwrap();
        let space = &member.spaces[&id];
        assert_eq!(space.rule(), DENY);
        assert_eq!(
            space.epoch_authenticator(),
            a.spaces[&id].epoch_authenticator()
        );
    }
}

fn external(a: &TestClient, x: &Space, b: &TestClient) -> Vec<u8> {
    use openmls::prelude::{LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn};
    let raw = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&x.id().0))
        .unwrap()
        .unwrap();
    let info = raw
        .export_group_info(a.p.crypto(), a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let MlsMessageBodyIn::GroupInfo(gi) = gotthard_core::decode_exact::<MlsMessageIn>(&info)
        .unwrap()
        .extract()
    else {
        panic!()
    };
    let caps = b
        .device
        .key_package(&b.p)
        .unwrap()
        .leaf_node()
        .capabilities()
        .clone();
    let params = LeafNodeParameters::builder()
        .with_capabilities(caps)
        .build();
    let (_, bundle) = MlsGroup::external_commit_builder()
        .build_group(&b.p, gi, b.device.credential_with_key())
        .unwrap()
        .leaf_node_parameters(params)
        .load_psks(b.p.storage())
        .unwrap()
        .build(b.p.rand(), b.p.crypto(), b.device.signer(), |_| true)
        .unwrap()
        .finalize(&b.p)
        .unwrap();
    bundle.commit().tls_serialize_detached().unwrap()
}

#[test]
fn external_join_requires_existing_account_and_effective_device() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, T).0;
    let mut x = create(&a);
    let mut b = client();
    let mut dir = directory(&mut a, &mut b);
    let outsider = external(&a, &x, &b);
    assert_eq!(
        x.process(&a.p, &outsider, &mut dir, T),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    let c = a.add_own_device(&mut s, T);
    let msg = external(&a, &x, &c);
    assert_eq!(
        x.process(&a.p, &msg, &mut dir, T),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    assert_eq!(x.epoch(), 0);
    dir.insert(a.device.account, a.account.roster().clone());
    x.process(&a.p, &msg, &mut dir, T).unwrap();
    assert_eq!(x.epoch(), 1);
}

#[test]
fn sync_replaces_a_dropped_device_in_one_commit() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let p = openmls_libcrux_crypto::Provider::new().unwrap();
    let replacement = Device::generate(&p, b.device.account).unwrap();
    let view = dir.get_mut(&b.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(b.p.crypto()).unwrap();
    next.devices = vec![RosterEntry {
        device: replacement.id,
        signature_key: replacement.public_key().to_vec(),
        added_at: T,
    }];
    view.apply(
        next.sign(b.device.signer(), SignerKind::Device).unwrap(),
        T,
        b.p.crypto(),
    )
    .unwrap();
    let now = T + RECOVERY_DELAY_SECS;
    let kp = replacement.key_package(&p).unwrap();
    let sync = x
        .sync_person(&a.p, &a.device, view, vec![kp], now)
        .unwrap()
        .unwrap();
    assert!(x
        .sync_person(&a.p, &a.device, view, vec![], now)
        .unwrap()
        .is_none());
    y.process(&b.p, &sync.commit, &mut dir, now).unwrap();
    let z = Space::join(&p, &replacement, &sync.welcome.unwrap(), &mut dir, now).unwrap();
    assert_eq!(x.epoch_authenticator(), z.epoch_authenticator());
}

#[test]
fn application_requires_effective_sender_without_consuming_ratchet_on_denial() {
    let (a, x, b, mut y, mut dir) = pair();
    let mut raw = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&x.id().0))
        .unwrap()
        .unwrap();
    let msg = raw
        .create_message(&a.p, a.device.signer(), b"hello")
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let view = dir.remove(&a.device.account).unwrap();
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, T),
        Err(AdmissionDenied(UnknownAccount))
    );
    dir.insert(a.device.account, view);
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, T).unwrap(),
        vec![SpaceEvent::Application(b"hello".to_vec())]
    );
    assert!(y.process(&b.p, &msg, &mut dir, T).is_err());
}
