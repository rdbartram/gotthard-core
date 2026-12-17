use gotthard_core::{
    device::Device,
    roster::{RosterEntry, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    space::{HistoryAccess, Space, SpaceEvent, SpaceRule},
    AccountId,
    AdmissionReason::*,
    CoreError::AdmissionDenied,
    SecurityEvent, VecSink,
};
use gotthard_testkit::sample;
use gotthard_testkit::{HonestServer, TestClient};
use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup, OpenMlsProvider};
use std::collections::BTreeMap;

#[path = "support/live_account.rs"]
mod live_account;

const T: u64 = 100_000;
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};
type Directory = BTreeMap<AccountId, RosterView>;

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}
fn create(a: &TestClient) -> Space {
    Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap()
}
fn directory(a: &mut TestClient, b: &mut TestClient) -> Directory {
    [
        (a.device.account, a.account.roster().clone()),
        (b.device.account, b.account.roster().clone()),
    ]
    .into()
}
fn join(b: &TestClient, w: &[u8], dir: &mut Directory) -> Space {
    Space::join(&b.p, &b.device, w, dir, sample(T)).unwrap()
}
fn pair() -> (TestClient, Space, TestClient, Space, Directory) {
    let mut a = client();
    let mut b = client();
    let mut x = create(&a);
    let w = x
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
    let mut b = TestClient::first_device(&mut s, sample(T)).0;
    let c = b.add_own_device(&mut s, sample(T));
    let kps = [&b, &c].map(|m| m.device.key_package(&m.p).unwrap());
    let w = x
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            kps.into(),
            sample(T),
        )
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
    let mut b = TestClient::first_device(&mut s, sample(T)).0;
    b.add_own_device(&mut s, sample(T));
    let kp = b.device.key_package(&b.p).unwrap();
    assert!(matches!(
        x.add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![kp],
            sample(T)
        ),
        Err(AdmissionDenied(IncompleteDeviceSet))
    ));
    assert_eq!(x.epoch(), 0);
}

#[test]
fn commit_adding_key_not_in_roster_rejected_by_members() {
    let (a, x, b, mut y, mut dir) = pair();
    let mut s = HonestServer::default();
    let mut c = TestClient::first_device(&mut s, sample(T)).0;
    dir.insert(c.device.account, c.account.roster().clone());
    let d = c.add_own_device(&mut s, sample(T));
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
        y.process(&b.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(KeyNotInRoster))
    );
    assert_eq!(y.epoch(), e);
    assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
    dir.insert(c.device.account, c.account.roster().clone());
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, sample(T)).unwrap(),
        vec![SpaceEvent::PersonAdded(c.device.account)]
    );
}

#[test]
fn pending_recovery_device_not_admitted_before_delay() {
    let a = client();
    let mut x = create(&a);
    let (mut b, code) = TestClient::first_device(&mut HonestServer::default(), sample(T));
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
        sample(T),
        b.p.crypto(),
    )
    .unwrap();
    let kps = vec![
        b.device.key_package(&b.p).unwrap(),
        d.key_package(&b.p).unwrap(),
    ];
    assert!(matches!(
        x.add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            view,
            kps.clone(),
            sample(T)
        ),
        Err(AdmissionDenied(PendingDevice))
    ));
    x.add_person(
        &a.p,
        &a.device,
        a.account.author_ref().roster_version,
        view,
        kps,
        sample(T + RECOVERY_DELAY_SECS),
    )
    .unwrap();
}

#[test]
fn removed_person_cannot_process_post_removal_commit() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let r = x
        .remove_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.device.account,
        )
        .unwrap();
    assert_eq!(
        y.process(&b.p, &r.commit, &mut dir, sample(T)).unwrap(),
        vec![SpaceEvent::PersonRemoved(b.device.account)]
    );
    let m = x
        .change_rule(&a.p, &a.device, a.account.author_ref().roster_version, DENY)
        .unwrap();
    assert!(y.process(&b.p, &m.commit, &mut dir, sample(T)).is_err());
}

#[test]
fn space_rule_change_is_authenticated() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let m = x
        .change_rule(&a.p, &a.device, a.account.author_ref().roster_version, DENY)
        .unwrap();
    let mut bad = m.commit.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(y.process(&b.p, &bad, &mut dir, sample(T)).is_err());
    assert_eq!(
        y.process(&b.p, &m.commit, &mut dir, sample(T)).unwrap(),
        vec![SpaceEvent::RuleChanged]
    );
    assert_eq!(y.rule(), DENY);
}

#[test]
fn concurrent_commits_loser_clears_pending_and_retries() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let e = x.epoch();
    let first = x
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    y.stage_update(&b.p, &b.device, b.account.author_ref().roster_version)
        .unwrap();
    x.merge_pending_commit_at(&a.p, sample(T)).unwrap();
    y.clear_pending_commit(&b.p).unwrap();
    y.process(&b.p, &first.commit, &mut dir, sample(T)).unwrap();
    let retry = y
        .stage_update(&b.p, &b.device, b.account.author_ref().roster_version)
        .unwrap();
    y.merge_pending_commit_at(&b.p, sample(T)).unwrap();
    x.process(&a.p, &retry.commit, &mut dir, sample(T)).unwrap();
    assert_eq!((x.epoch(), y.epoch()), (e + 2, e + 2));
    assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
}

#[test]
fn test_clients_deliver_welcomes_through_server() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut b = TestClient::first_device(&mut s, sample(T)).0;
    let mut c = b.add_own_device(&mut s, sample(T));
    let id = a.create_space(&mut s, DENY);
    a.add_person(&mut s, id, b.device.account).unwrap();
    for member in [&mut b, &mut c] {
        member.sync(&mut s, sample(T)).unwrap();
        let space = &member.spaces[&id];
        assert_eq!(space.rule(), DENY);
        assert_eq!(
            space.epoch_authenticator(),
            a.spaces[&id].epoch_authenticator()
        );
    }
}

fn external(a: &TestClient, x: &Space, b: &TestClient) -> Vec<u8> {
    external_taking(a, x, b, None)
}
/// `b` joins from outside and throws `victim` out in the same commit.
fn external_taking(
    a: &TestClient,
    x: &Space,
    b: &TestClient,
    victim: Option<&TestClient>,
) -> Vec<u8> {
    use openmls::prelude::{
        tls_codec::Deserialize, LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn, Proposal,
        RemoveProposal,
    };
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
    let removal = victim.map(|v| {
        let key = v.device.public_key();
        let leaf = raw.members().find(|m| m.signature_key == key).unwrap();
        let index = leaf.index.u32().to_be_bytes();
        let remove = RemoveProposal::tls_deserialize_exact(index).unwrap();
        Proposal::Remove(Box::new(remove))
    });
    let (_, bundle) = MlsGroup::external_commit_builder()
        .build_group(&b.p, gi, b.device.credential_with_key())
        .unwrap()
        .leaf_node_parameters(params)
        .add_proposals(removal)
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
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&a);
    let mut b = client();
    let mut dir = directory(&mut a, &mut b);
    let outsider = external(&a, &x, &b);
    assert_eq!(
        x.process(&a.p, &outsider, &mut dir, sample(T)),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    let c = a.add_own_device(&mut s, sample(T));
    let msg = external(&a, &x, &c);
    assert_eq!(
        x.process(&a.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    assert_eq!(x.epoch(), 0);
    dir.insert(a.device.account, a.account.roster().clone());
    x.process(&a.p, &msg, &mut dir, sample(T)).unwrap();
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
    next.removals = removal_fixture::empty_index_drops(&next, |_| true, b.p.crypto());
    next.devices = vec![RosterEntry {
        device: replacement.id,
        signature_key: replacement.public_key().to_vec(),
        added_at: T,
    }];
    view.apply(
        next.sign(b.device.signer(), SignerKind::Device).unwrap(),
        sample(T),
        b.p.crypto(),
    )
    .unwrap();
    let now = T + RECOVERY_DELAY_SECS;
    let kp = replacement.key_package(&p).unwrap();
    let _live = live_account::live_account(&replacement);
    let sync = x
        .sync_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            view,
            vec![kp],
            sample(now),
        )
        .unwrap()
        .unwrap();
    assert!(x
        .sync_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            view,
            vec![],
            sample(now)
        )
        .unwrap()
        .is_none());
    y.process(&b.p, &sync.commit, &mut dir, sample(now))
        .unwrap();
    let z = Space::join(
        &p,
        &replacement,
        &sync.welcome.unwrap(),
        &mut dir,
        sample(now),
    )
    .unwrap();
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
        y.process(&b.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(UnknownAccount))
    );
    dir.insert(a.device.account, view);
    assert_eq!(
        y.process(&b.p, &msg, &mut dir, sample(T)).unwrap(),
        vec![SpaceEvent::Application(b"hello".to_vec())]
    );
    assert!(y.process(&b.p, &msg, &mut dir, sample(T)).is_err());
}

fn raw(c: &TestClient, space: &Space) -> MlsGroup {
    MlsGroup::load(c.p.storage(), &GroupId::from_slice(&space.id().0))
        .unwrap()
        .unwrap()
}

// Give the raw group both capabilities so OpenMLS itself can stage the
// unknown extension. The rejection must come from Gotthard policy.
#[test]
fn extra_unknown_extension_is_not_a_rule_change() {
    use openmls::prelude::*;
    let a = client();
    let rule = ExtensionType::Unknown(0xF0A1);
    let extra = ExtensionType::Unknown(0xF0A2);
    let initial = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[rule], &[], &[])),
        Extension::Unknown(0xF0A1, UnknownExtension(vec![1])),
    ])
    .unwrap();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(gotthard_core::GOTTHARD_SUITE)
        .capabilities(
            Capabilities::builder()
                .credentials(vec![openmls::prelude::CredentialType::Basic])
                .ciphersuites(vec![gotthard_core::GOTTHARD_SUITE])
                .extensions(vec![rule, extra])
                .build(),
        )
        .with_group_context_extensions(initial)
        .build();
    let mut group = MlsGroup::new(
        &a.p,
        a.device.signer(),
        &config,
        a.device.credential_with_key(),
    )
    .unwrap();
    let proposed = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[rule, extra],
            &[],
            &[],
        )),
        Extension::Unknown(0xF0A1, UnknownExtension(vec![1])),
        Extension::Unknown(0xF0A2, UnknownExtension(vec![2])),
    ])
    .unwrap();
    group
        .update_group_context_extensions(&a.p, proposed, a.device.signer())
        .unwrap();
    assert!(gotthard_core::policy::admit(
        group.pending_commit().unwrap(),
        &group,
        &mut Directory::new(),
        sample(T)
    )
    .is_err());
}

#[test]
fn extra_external_sender_is_rejected_before_merge() {
    use openmls::prelude::{Extension, ExternalSender};
    let (a, x, b, mut y, mut dir) = pair();
    let mut group = raw(&a, &x);
    let mut proposed = group.extensions().clone();
    let key = client().device.credential_with_key();
    proposed
        .add(Extension::ExternalSenders(vec![ExternalSender::new(
            key.signature_key,
            key.credential,
        )]))
        .unwrap();
    let msg = group
        .update_group_context_extensions(&a.p, proposed, a.device.signer())
        .unwrap()
        .0
        .tls_serialize_detached()
        .unwrap();
    assert!(y.process(&b.p, &msg, &mut dir, sample(T)).is_err());
    assert_eq!(y.epoch(), x.epoch());
}

#[test]
fn external_join_cannot_leave_an_effective_device_out() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&a);
    let b = a.add_own_device(&mut s, sample(T));
    let msg = external(&a, &x, &b);
    a.add_own_device(&mut s, sample(T));
    let mut dir = Directory::from([(a.device.account, a.account.roster().clone())]);
    assert_eq!(
        x.process(&a.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(IncompleteDeviceSet))
    );
    assert_eq!(x.epoch(), 0);
}

#[test]
fn welcome_cannot_omit_an_inviters_effective_device() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&a);
    a.add_own_device(&mut s, sample(T));
    let mut b = client();
    let w = x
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
    let mut dir = directory(&mut a, &mut b);
    assert!(matches!(
        Space::join(&b.p, &b.device, &w, &mut dir, sample(T)),
        Err(AdmissionDenied(IncompleteDeviceSet))
    ));
}

fn two_devices() -> (TestClient, Space, TestClient, Space, TestClient, Directory) {
    let mut s = HonestServer::default();
    let mut a = client();
    let mut x = create(&a);
    let mut b = TestClient::first_device(&mut s, sample(T)).0;
    let c = b.add_own_device(&mut s, sample(T));
    let kps = [&b, &c].map(|m| m.device.key_package(&m.p).unwrap());
    let w = x
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            kps.into(),
            sample(T),
        )
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = directory(&mut a, &mut b);
    let y = join(&b, &w, &mut dir);
    (a, x, b, y, c, dir)
}

fn partial(sender: &TestClient, space: &Space, removed: &TestClient) -> Vec<u8> {
    let mut group = raw(sender, space);
    let index = group
        .members()
        .find(|m| m.signature_key == removed.device.public_key())
        .unwrap()
        .index;
    group
        .remove_members(&sender.p, sender.device.signer(), &[index])
        .unwrap()
        .0
        .tls_serialize_detached()
        .unwrap()
}

#[test]
fn partial_removal_of_another_persons_effective_device_fails() {
    let (a, x, b, mut y, c, mut dir) = two_devices();
    let msg = partial(&a, &x, &c);
    let mut sink = VecSink::default();
    assert_eq!(
        y.process_with_events(&b.p, &msg, &mut dir, sample(T), &mut sink),
        Err(AdmissionDenied(IncompleteDeviceSet))
    );
    assert!(sink.0.is_empty());
    assert_eq!(y.epoch(), x.epoch());
}

#[test]
fn whole_person_removal_emits_once_after_authentication() {
    let (a, mut x, b, mut y, c, mut dir) = two_devices();
    let mut local = VecSink::default();
    let msg = x
        .remove_person_with_events(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.device.account,
            &mut local,
        )
        .unwrap()
        .commit;
    let mut sink = VecSink::default();
    let mut forged = msg.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(y
        .process_with_events(&b.p, &forged, &mut dir, sample(T), &mut sink)
        .is_err());
    assert!(sink.0.is_empty());
    y.process_with_events(&b.p, &msg, &mut dir, sample(T), &mut sink)
        .unwrap();
    assert!(y
        .process_with_events(&b.p, &msg, &mut dir, sample(T), &mut sink)
        .is_err());
    let mut devices = vec![b.device.id, c.device.id];
    devices.sort();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::DevicesRemoved {
            space: x.id(),
            account: b.device.account,
            devices,
            by: a.device.id
        }]
    );
    assert_eq!(local.0, sink.0);
}

#[test]
fn removal_of_revoked_peer_is_admitted_and_reported() {
    let (a, mut x, b, mut y, c, mut dir) = two_devices();
    let view = dir.get_mut(&b.device.account).unwrap();
    let prior = view.history().last().unwrap();
    let mut next = prior.roster.clone();
    next.prev = prior.hash(b.p.crypto()).unwrap();
    next.version += 1;
    next.removals =
        removal_fixture::empty_index_drops(&next, |e| e.device == c.device.id, b.p.crypto());
    next.devices.retain(|d| d.device != c.device.id);
    view.apply(
        next.sign(b.device.signer(), SignerKind::Device).unwrap(),
        sample(T),
        b.p.crypto(),
    )
    .unwrap();
    // The sender's clock reaches activation first. The receiver must
    // retain its own deadline even for an authenticated sync commit.
    let mut sender_view = view.clone();
    let now = T + RECOVERY_DELAY_SECS;
    let mut local = VecSink::default();
    let msg = x
        .sync_person_with_events(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            &mut sender_view,
            vec![],
            sample(now),
            &mut local,
        )
        .unwrap()
        .unwrap()
        .commit;
    let mut sink = VecSink::default();
    let epoch = y.epoch();
    assert_eq!(
        y.process_with_events(&b.p, &msg, &mut dir, sample(now - 1), &mut sink),
        Err(AdmissionDenied(IncompleteDeviceSet))
    );
    assert_eq!(y.epoch(), epoch);
    assert!(sink.0.is_empty());
    y.process_with_events(&b.p, &msg, &mut dir, sample(now), &mut sink)
        .unwrap();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::DevicesRemoved {
            space: x.id(),
            account: b.device.account,
            devices: vec![c.device.id],
            by: a.device.id
        }]
    );
    assert_eq!(local.0, sink.0);
    assert!(x.epoch_authenticator() == y.epoch_authenticator());
}

#[test]
fn member_may_remove_an_effective_device_of_their_own_account() {
    let (a, mut x, b, y, c, mut dir) = two_devices();
    let msg = partial(&b, &y, &c);
    let mut sink = VecSink::default();
    x.process_with_events(&a.p, &msg, &mut dir, sample(T), &mut sink)
        .unwrap();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::DevicesRemoved {
            space: x.id(),
            account: b.device.account,
            devices: vec![c.device.id],
            by: b.device.id
        }]
    );
}

#[test]
fn external_join_rejects_a_stale_retained_leaf_even_at_equal_count() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&a);
    let b = a.add_own_device(&mut s, sample(T));
    let msg = external(&a, &x, &b);
    let c = a.add_own_device(&mut s, sample(T));
    // Space would contain A,B while the effective roster now says B,C.
    let mut view = a.account.roster().clone();
    let tip = view.history().last().unwrap();
    let mut next = tip.roster.clone();
    next.prev = tip.hash(a.p.crypto()).unwrap();
    next.version += 1;
    next.removals =
        removal_fixture::empty_index_drops(&next, |e| e.device == a.device.id, c.p.crypto());
    next.devices.retain(|d| d.device != a.device.id);
    view.apply(
        next.sign(c.device.signer(), SignerKind::Device).unwrap(),
        sample(T),
        a.p.crypto(),
    )
    .unwrap();
    let mut dir = Directory::from([(a.device.account, view)]);
    assert_eq!(
        x.process(&a.p, &msg, &mut dir, sample(T + RECOVERY_DELAY_SECS)),
        Err(AdmissionDenied(KeyNotInRoster))
    );
    assert_eq!(x.epoch(), 0);
}

#[test]
fn shared_space_peer_commits_our_leaf_update_and_checks_the_roster() {
    let (a, mut x, b, mut y, mut dir) = pair();
    let now = sample(T + gotthard_core::SELF_UPDATE_SECS);
    let proposal = y.propose_leaf_update(&b.p, &b.device).unwrap();
    x.process(&a.p, &proposal, &mut dir, now).unwrap();
    assert!(y.due_self_update(now));
    let missing = dir.remove(&b.device.account).unwrap();
    assert!(x.self_update(&a.p, &a.device, &mut dir, now).is_err());
    dir.insert(b.device.account, missing);
    let update = x.self_update(&a.p, &a.device, &mut dir, now).unwrap();
    y.process(&b.p, &update.commit, &mut dir, now).unwrap();
    assert!(!y.due_self_update(now));
    assert_eq!(x.epoch_authenticator(), y.epoch_authenticator());
}

#[test]
fn shared_space_target_commit_cancels_its_pending_roster_expiry() {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut x = create(&a);
    let b = a.add_own_device(&mut server, sample(T));
    let kp = b.device.key_package(&b.p).unwrap();
    let add = x
        .sync_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            a.account.roster(),
            vec![kp],
            sample(T),
        )
        .unwrap()
        .unwrap();
    let mut dir = Directory::from([(a.device.account, a.account.roster().clone())]);
    let mut y = join(&b, &add.welcome.unwrap(), &mut dir);
    let now = sample(T + gotthard_core::DEVICE_EXPIRY_SECS);
    let stale = x.stale_devices(now);
    assert_eq!(stale.len(), 1);
    let mut events = VecSink::default();
    let signed = x
        .propose_expiry(&a.p, &a.device, stale[0], &mut a.account, now, &mut events)
        .unwrap();
    a.account
        .install_stored(&signed, now, a.p.crypto(), &mut events)
        .unwrap();
    // Reported on installation, like on every other device, with the account group as context.
    assert!(events.0.contains(&SecurityEvent::DeviceExpiryProposed {
        group: a.account.id(),
        device: b.device.id,
        last_seen: T
    }));
    dir.insert(a.device.account, a.account.roster().clone());
    let update = y.self_update(&b.p, &b.device, &mut dir, now).unwrap();
    let delivered = x
        .process_with_events(&a.p, &update.commit, &mut dir, now, &mut events)
        .unwrap();
    assert!(delivered.iter().any(|event| matches!(event, SpaceEvent::BroadcastPendingVeto(message) if message.veto.signer_device == a.device.id)));
    assert!(events.0.contains(&SecurityEvent::ExpiryCancelled {
        account: b.device.account,
        device: b.device.id
    }));
    assert!(dir.get(&a.device.account).unwrap().pending().is_none());
    assert!(x.stale_devices(now).is_empty());
}

#[path = "support/removals.rs"]
mod removal_fixture;

/// A phone-signed roster that keeps the laptop's ID but lists the thief's key, and the thief's
/// client under that ID.
fn swap_key(
    phone: &TestClient,
    laptop: &TestClient,
    view: &mut RosterView,
    now: gotthard_core::TimeSample,
) -> (
    TestClient,
    Result<gotthard_core::roster::RosterChange, gotthard_core::CoreError>,
) {
    let mut thief = client();
    thief.device = Device::generate(&thief.p, phone.device.account).unwrap();
    thief.device.id = laptop.device.id;
    let tip = view.history().last().unwrap();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(phone.p.crypto()).unwrap();
    next.removals.clear();
    next.devices
        .iter_mut()
        .find(|d| d.device == laptop.device.id)
        .unwrap()
        .signature_key = thief.device.public_key().to_vec();
    let signed = next
        .sign(phone.device.signer(), SignerKind::Device)
        .unwrap();
    let result = view.apply(signed, now, phone.p.crypto());
    (thief, result)
}

#[test]
fn swapped_key_cannot_join_by_external_commit() {
    // Only this person is in the space, and the laptop not yet, so only the key decides.
    let mut s = HonestServer::default();
    let mut phone = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&phone);
    let laptop = phone.add_own_device(&mut s, sample(T));
    let mut dir = Directory::from([(phone.device.account, phone.account.roster().clone())]);
    let now = sample(T + RECOVERY_DELAY_SECS);
    let view = dir.get_mut(&phone.device.account).unwrap();
    view.effective(sample(T));
    let (thief, swap) = swap_key(&phone, &laptop, view, now);
    let msg = external(&phone, &x, &thief);
    assert_eq!(
        (swap, x.process(&phone.p, &msg, &mut dir, now).map(|_| ())),
        (
            Err(gotthard_core::CoreError::DeviceIdReused),
            Err(AdmissionDenied(ExternalJoinNotAllowed))
        )
    );
    // The real laptop still can.
    let msg = external(&phone, &x, &laptop);
    x.process(&phone.p, &msg, &mut dir, now).unwrap();
}

/// What `joiner` sends when it lets itself in through the core, with `a`'s view of the space.
fn rejoin(
    a: &TestClient,
    x: &Space,
    joiner: &TestClient,
    dir: &mut Directory,
) -> Result<(Space, Vec<u8>), gotthard_core::CoreError> {
    let info = x.export_group_info(&a.p, &a.device).unwrap();
    Space::rejoin_external(&joiner.p, &joiner.device, &info, dir, sample(T))
}

/// Anna's laptop takes her stolen phone out. Bob doesn't have her new device list yet, so for
/// him the phone still counts. It must not come back in by itself.
#[test]
fn removed_device_cannot_return_to_a_shared_space_by_itself() {
    let (bob, mut x, laptop, y, phone, mut dir) = two_devices();
    let removal = partial(&laptop, &y, &phone);
    x.process(&bob.p, &removal, &mut dir, sample(T)).unwrap();
    // An honest device doesn't even try, and stores nothing.
    let id = GroupId::from_slice(&x.id().0);
    let stored = || MlsGroup::load(phone.p.storage(), &id).unwrap();
    assert_eq!(
        rejoin(&bob, &x, &phone, &mut dir).err(),
        Some(AdmissionDenied(ExternalJoinNotAllowed))
    );
    assert!(stored().is_none());
    let epoch = x.epoch();
    let msg = external(&bob, &x, &phone);
    assert_eq!(
        x.process(&bob.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    assert_eq!(x.epoch(), epoch);
    stored().unwrap().delete(phone.p.storage()).unwrap();
    // A member can add it again.
    let kp = phone.device.key_package(&phone.p).unwrap();
    let mut view = dir[&phone.device.account].clone();
    let version = bob.account.author_ref().roster_version;
    let welcome = x
        .sync_person(&bob.p, &bob.device, version, &mut view, vec![kp], sample(T))
        .unwrap()
        .unwrap()
        .welcome
        .unwrap();
    assert_eq!(join(&phone, &welcome, &mut dir).epoch(), x.epoch());
}

/// A device whose state is damaged replaces its own place, also in a shared space.
#[test]
fn device_can_replace_its_own_place_in_a_shared_space() {
    let (bob, mut x, _, _, phone, mut dir) = two_devices();
    let members = x.member_devices().len();
    let (again, commit) = rejoin(&bob, &x, &phone, &mut dir).unwrap();
    x.process(&bob.p, &commit, &mut dir, sample(T)).unwrap();
    assert_eq!(x.epoch_authenticator(), again.epoch_authenticator());
    assert_eq!(x.member_devices().len(), members);
}

/// Replacing a place counts only for the device's own, not for that of another
/// device of the same person or of someone else.
#[test]
fn device_cannot_take_the_place_of_another() {
    let mut s = HonestServer::default();
    let (mut bob, mut carol, mut dave) = (client(), client(), client());
    let mut laptop = TestClient::first_device(&mut s, sample(T)).0;
    let mut x = create(&bob);
    let version = bob.account.author_ref().roster_version;
    for m in [&mut dave, &mut laptop, &mut carol] {
        let kps = vec![m.device.key_package(&m.p).unwrap()];
        let person = m.account.roster();
        x.add_person(&bob.p, &bob.device, version, person, kps, sample(T))
            .unwrap();
    }
    // Dave's empty place takes the phone. OpenMLS can't build a commit that puts it on the
    // very leaf it removes.
    x.remove_person(&bob.p, &bob.device, version, dave.device.account)
        .unwrap();
    let phone = laptop.add_own_device(&mut s, sample(T));
    let mut dir = directory(&mut bob, &mut laptop);
    dir.insert(carol.device.account, carol.account.roster().clone());
    let epoch = x.epoch();
    for victim in [&laptop, &carol] {
        let msg = external_taking(&bob, &x, &phone, Some(victim));
        assert_eq!(
            x.process(&bob.p, &msg, &mut dir, sample(T)),
            Err(AdmissionDenied(ExternalJoinNotAllowed))
        );
        assert_eq!(x.epoch(), epoch);
        raw(&phone, &x).delete(phone.p.storage()).unwrap();
    }
}

/// One other person in the space is enough to need a member.
#[test]
fn new_device_lets_itself_in_only_where_its_person_is_alone() {
    let mut s = HonestServer::default();
    let mut anna = TestClient::first_device(&mut s, sample(T)).0;
    let mut bob = client();
    let (alone, mut shared) = (create(&anna), create(&anna));
    shared
        .add_person(
            &anna.p,
            &anna.device,
            anna.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let laptop = anna.add_own_device(&mut s, sample(T));
    let mut dir = directory(&mut anna, &mut bob);
    assert_eq!(
        rejoin(&anna, &shared, &laptop, &mut dir).err(),
        Some(AdmissionDenied(ExternalJoinNotAllowed))
    );
    let epoch = shared.epoch();
    let msg = external(&anna, &shared, &laptop);
    assert_eq!(
        shared.process(&anna.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(ExternalJoinNotAllowed))
    );
    assert_eq!(shared.epoch(), epoch);
    rejoin(&anna, &alone, &laptop, &mut dir).unwrap();
}

#[test]
fn commit_cannot_replace_a_device_with_a_swapped_key() {
    let (a, mut x, phone, y, laptop, mut dir) = two_devices();
    let view = dir.get_mut(&phone.device.account).unwrap();
    let (thief, swap) = swap_key(&phone, &laptop, view, sample(T));
    let mut group = raw(&phone, &y);
    let index = group
        .members()
        .find(|m| m.signature_key == laptop.device.public_key())
        .unwrap()
        .index;
    let bundle = group
        .commit_builder()
        .propose_removals([index])
        .propose_adds([thief.device.key_package(&thief.p).unwrap()])
        .load_psks(phone.p.storage())
        .unwrap()
        .build(
            phone.p.rand(),
            phone.p.crypto(),
            phone.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&phone.p)
        .unwrap();
    let msg = bundle.commit().tls_serialize_detached().unwrap();
    // With two devices the swap used to wait 72 hours and then take effect.
    let now = sample(T + RECOVERY_DELAY_SECS);
    assert_eq!(
        (swap, x.process(&a.p, &msg, &mut dir, now).map(|_| ())),
        (
            Err(gotthard_core::CoreError::DeviceIdReused),
            Err(AdmissionDenied(KeyNotInRoster))
        )
    );
}
