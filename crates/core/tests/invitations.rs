//! Invitations that other people's devices can break: an expired key package of a silent
//! member.
use gotthard_core::{
    account::Account,
    device::Device,
    roster::{RosterView, RECOVERY_DELAY_SECS},
    space::{Space, SpaceCommit, SpaceRule},
    store::StateStore,
    AccountId, CoreError, VecSink, GOTTHARD_SUITE,
};
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, HonestServer, InMemoryKeyStore, TestClient,
};
use openmls::prelude::{KeyPackage, Lifetime, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const T: u64 = 100_000;
/// Long enough to send the invitation on a busy machine.
const SHORT: u64 = 10;

type Directory = BTreeMap<AccountId, RosterView>;

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}

fn directory<const N: usize>(clients: [&mut TestClient; N]) -> Directory {
    clients
        .into_iter()
        .map(|c| (c.device.account, c.account.roster().clone()))
        .collect()
}

fn unix_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs()
}

/// A key package that OpenMLS refuses after `SHORT` seconds. MLS reads the system clock.
fn short_lived(device: &Device, p: &Provider) -> KeyPackage {
    let usual = device.key_package(p).unwrap();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(usual.leaf_node().capabilities().clone())
        .key_package_lifetime(Lifetime::init(unix_now() - 60, unix_now() + SHORT))
        .build(
            GOTTHARD_SUITE,
            p,
            device.signer(),
            device.credential_with_key(),
        )
        .unwrap();
    bundle.key_package().clone()
}

fn wait_for_expiry() {
    std::thread::sleep(Duration::from_secs(SHORT + 1));
}

fn invite(
    by: &TestClient,
    space: &mut Space,
    who: &TestClient,
    dir: &mut Directory,
    kp: KeyPackage,
) -> SpaceCommit {
    let version = by.account.author_ref().roster_version;
    let roster = dir.get_mut(&who.device.account).unwrap();
    space
        .add_person(&by.p, &by.device, version, roster, vec![kp], sample(T))
        .unwrap()
}

fn join(who: &TestClient, welcome: &[u8], dir: &mut Directory) -> Result<Space, CoreError> {
    Space::join(&who.p, &who.device, welcome, dir, sample(T))
}

/// Save the device's state, then open it again as a new process does.
fn restart(client: &mut TestClient, space: Option<&mut Space>) {
    let live: Vec<&Space> = space.iter().map(|s| &**s).collect();
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    let storage = snapshot_export(&client.p);
    let snapshot = client.account.snapshot_with_spaces(storage, &live).unwrap();
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, client.device.id);
    let saved = store
        .seal_with_inventory(None, &snapshot, &client.p, snapshot_inventory)
        .unwrap();
    let (crypto, sink) = (client.p.crypto(), &mut VecSink::default());
    let state = store
        .open_with_inventory(&saved, crypto, sink, snapshot_inventory)
        .unwrap();
    let (account, mut spaces) = Account::from_restored_with_spaces(
        &client.p,
        &client.device,
        client.account.id(),
        state,
        &ids,
    )
    .unwrap();
    client.account = account;
    if let Some(space) = space {
        *space = spaces.remove(&ids[0]).unwrap();
    }
}

/// `space` follows the next commit of `by`.
fn follows(
    by: &TestClient,
    from: &mut Space,
    who: &TestClient,
    space: &mut Space,
    dir: &mut Directory,
) -> bool {
    let next = from.self_update(&by.p, &by.device, dir, sample(T)).unwrap();
    space
        .process(&who.p, &next.commit, dir, sample(T))
        .is_ok_and(|_| space.epoch_authenticator() == from.epoch_authenticator())
}

// ---- A silent member's key package expires ----

fn new_person_joins_next_to_an_expired_package(restarted: bool) {
    let (mut a, mut silent, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut silent, &mut c]);
    let kp = short_lived(&silent.device, &silent.p);
    // The silent device never opens its Welcome.
    invite(&a, &mut space, &silent, &mut dir, kp);
    wait_for_expiry();
    if restarted {
        restart(&mut a, Some(&mut space));
        restart(&mut c, None);
    }
    let kp = c.device.key_package(&c.p).unwrap();
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    let mut joined = join(&c, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    if restarted {
        restart(&mut c, Some(&mut joined));
    }
    assert!(follows(&a, &mut space, &c, &mut joined, &mut dir));
    assert!(follows(&c, &mut joined, &a, &mut space, &mut dir));
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_an_invitation() {
    new_person_joins_next_to_an_expired_package(false);
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_an_invitation_after_a_restart() {
    new_person_joins_next_to_an_expired_package(true);
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_a_rejoin() {
    let (mut a, mut silent, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut silent, &mut c]);
    let kp = c.device.key_package(&c.p).unwrap();
    invite(&a, &mut space, &c, &mut dir, kp);
    let kp = short_lived(&silent.device, &silent.p);
    invite(&a, &mut space, &silent, &mut dir, kp);
    wait_for_expiry();
    let info = space.export_group_info(&a.p, &a.device).unwrap();
    let (mut back, commit) =
        Space::rejoin_external(&c.p, &c.device, &info, &mut dir, sample(T)).unwrap();
    space.process(&a.p, &commit, &mut dir, sample(T)).unwrap();
    assert!(follows(&a, &mut space, &c, &mut back, &mut dir));
}

#[test]
fn expired_package_of_an_own_silent_device_does_not_block_a_new_device_or_a_recovery() {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(T));
    let account = a.device.account;
    // This device joins, but never commits afterwards. Its leaf keeps the old package.
    a.try_add_own_device_with(&mut server, sample(T), |d, p| Ok(short_lived(d, p)))
        .unwrap();
    wait_for_expiry();
    let third = a.try_add_own_device(&mut server, sample(T));
    assert_eq!(third.map(|_| ()), Ok(()), "new device");
    let done = sample(T + RECOVERY_DELAY_SECS);
    let recovered = TestClient::recover(&mut server, &code, account, sample(T), done);
    assert_eq!(recovered.map(|_| ()), Ok(()), "recovery");
}

/// What the lifetime is for: nobody is added with an expired package, and a device does not
/// enter a group through an invitation to its own expired package.
#[test]
fn expired_package_is_still_refused_for_the_invited_device_itself() {
    let (mut a, mut c) = (client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut c]);
    let (kp, unused) = (short_lived(&c.device, &c.p), short_lived(&c.device, &c.p));
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    wait_for_expiry();
    assert!(join(&c, sent.welcome.as_ref().unwrap(), &mut dir).is_err());

    let version = a.account.author_ref().roster_version;
    let mut other = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut roster = c.account.roster().clone();
    assert!(other
        .add_person(
            &a.p,
            &a.device,
            version,
            &mut roster,
            vec![unused],
            sample(T)
        )
        .is_err());
}
