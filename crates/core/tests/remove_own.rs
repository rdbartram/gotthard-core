//! Takes removed devices out of a person's own device group (spec/02, Account group).
use gotthard_core::{
    account::{Account, AccountEvent},
    device::Device,
    roster::{
        RosterEntry, SignedRoster, SignerKind, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    store::StateStore,
    CoreError, VecSink, DEVICE_EXPIRY_SECS,
};
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, HonestServer, InMemoryKeyStore, TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

const T: u64 = 10_000;
/// Every device is established, so a removal needs no wait.
const READY: u64 = T + NEW_DEVICE_COOL_OFF_SECS;

/// Laptop, phone, tablet and watch, all in one group.
fn home() -> [TestClient; 4] {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let [mut phone, mut tablet, mut watch] =
        [(); 3].map(|()| laptop.add_own_device(&mut server, sample(T)));
    for device in [&mut laptop, &mut phone, &mut tablet, &mut watch] {
        device.sync(&mut server, sample(T)).unwrap();
    }
    [laptop, phone, tablet, watch]
}

/// `by` signs the removal and learns it. The others get the returned list with [`learn`].
fn remove_from_list(by: &mut TestClient, target: &TestClient, at: u64) -> SignedRoster {
    let sink = &mut VecSink::default();
    let (id, crypto) = (target.device.id, by.p.crypto());
    let proposed = by.account.propose_revoke(id, sample(at), crypto, sink);
    let list = proposed.unwrap().0;
    learn(by, &list, at);
    list
}

fn learn(c: &mut TestClient, list: &SignedRoster, at: u64) {
    let crypto = c.p.crypto();
    let view = c.account.roster();
    if view.history().last() != Some(list) {
        view.apply(list.clone(), sample(at), crypto).unwrap();
    }
}

fn stage(c: &mut TestClient, at: u64) -> Result<Option<Vec<u8>>, CoreError> {
    c.account.stage_device_removals(&c.p, sample(at))
}

fn merge(c: &mut TestClient, at: u64) -> Result<(), CoreError> {
    let merged = c.account.merge_device_removals(&c.p, sample(at));
    merged.map(|_| ())
}

fn receive(c: &mut TestClient, msg: &[u8], at: u64) -> Result<Vec<AccountEvent>, CoreError> {
    c.account.process(&c.p, msg, sample(at))
}

/// Both are in the same epoch with the same keys, and no removed device is in the group.
fn in_step(a: &mut TestClient, b: &mut TestClient) {
    let now = sample(READY);
    assert_eq!(a.account.epoch(), b.account.epoch());
    for c in [&a, &b] {
        let newest = c.account.current_history_key().map(|k| k.epoch);
        assert_eq!(newest, Some(c.account.epoch()));
    }
    let hello = a.account.heartbeat(&a.p, now).unwrap();
    receive(b, &hello, READY).unwrap();
    assert!(a.account.members_match_roster(now));
    assert!(b.account.members_match_roster(now));
}

/// Close the app and open it again from its last snapshot, as a platform does.
fn reopen(c: &mut TestClient) {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let snapshot = c.account.snapshot_with_spaces(snapshot_export(&c.p), &[]);
    let wire = store.seal_with_inventory(None, &snapshot.unwrap(), &c.p, snapshot_inventory);
    let wire = wire.unwrap();
    store.commit(1).unwrap();
    let sink = &mut VecSink::default();
    let state = store.open_with_inventory(&wire, c.p.crypto(), sink, snapshot_inventory);
    let id = c.account.id();
    let opened = Account::from_restored_with_spaces(&c.p, &c.device, id, state.unwrap(), &[]);
    c.account = opened.unwrap().0;
}

#[test]
fn any_listed_device_takes_the_removed_one_out() {
    let [mut laptop, mut phone, mut tablet, mut watch] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    learn(&mut watch, &list, READY);
    let before = laptop.account.epoch();

    // Not the device that signed the removal.
    let commit = stage(&mut tablet, READY).unwrap().unwrap();
    merge(&mut tablet, READY).unwrap();
    let events = receive(&mut laptop, &commit, READY).unwrap();
    assert!(matches!(events[..], [AccountEvent::DeviceRemoved(id)] if id == phone.device.id));
    receive(&mut watch, &commit, READY).unwrap();
    in_step(&mut tablet, &mut laptop);
    in_step(&mut laptop, &mut watch);
    assert_eq!(laptop.account.epoch(), before + 1);
    assert_eq!(stage(&mut tablet, READY), Ok(None), "nothing left to do");

    // The phone reads nothing that comes afterwards, and never gets the new history key.
    let later = laptop.account.heartbeat(&laptop.p, sample(READY)).unwrap();
    let _ = receive(&mut phone, &commit, READY);
    assert!(receive(&mut phone, &later, READY).is_err());
    let newest = phone.account.current_history_key().map(|k| k.epoch);
    assert_eq!(newest, Some(before));
}

#[test]
fn nothing_happens_before_the_removal_is_in_effect() {
    let [mut laptop, phone, ..] = home();
    let epoch = laptop.account.epoch();
    assert_eq!(stage(&mut laptop, READY), Ok(None));
    // Expiry waits 72 hours.
    let at = T + DEVICE_EXPIRY_SECS;
    let (old, sink) = (phone.device.id, &mut VecSink::default());
    let account = &mut laptop.account;
    let expiry = account.propose_expiry(&laptop.p, old, sample(at), sink);
    learn(&mut laptop, &expiry.unwrap(), at);
    assert_eq!(stage(&mut laptop, at), Ok(None));
    assert!(merge(&mut laptop, at).is_err());
    assert_eq!(laptop.account.epoch(), epoch);
    // The wait is over, and nothing else has told the account so.
    let done = at + RECOVERY_DELAY_SECS;
    assert!(stage(&mut laptop, done).unwrap().is_some());
    merge(&mut laptop, done).unwrap();
    assert!(laptop.account.members_match_roster(sample(done)));
}

#[test]
fn two_devices_at_once_end_up_in_the_same_group() {
    let [mut laptop, phone, mut tablet, _] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    let first = stage(&mut laptop, READY).unwrap().unwrap();
    let second = stage(&mut tablet, READY).unwrap().unwrap();
    // The server accepts the laptop's. The tablet drops its own.
    merge(&mut laptop, READY).unwrap();
    receive(&mut tablet, &first, READY).unwrap();
    assert!(merge(&mut tablet, READY).is_err());
    assert_eq!(stage(&mut tablet, READY), Ok(None));
    assert!(receive(&mut laptop, &second, READY).is_err());
    in_step(&mut laptop, &mut tablet);
}

#[test]
fn a_restart_keeps_the_prepared_change() {
    let [mut laptop, phone, mut tablet, _] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    let commit = stage(&mut laptop, READY).unwrap().unwrap();
    reopen(&mut laptop);
    assert!(stage(&mut laptop, READY).is_err(), "only one at a time");
    merge(&mut laptop, READY).unwrap();
    receive(&mut tablet, &commit, READY).unwrap();
    in_step(&mut laptop, &mut tablet);
    reopen(&mut laptop);
    in_step(&mut tablet, &mut laptop);
}

#[test]
fn after_a_restart_the_other_devices_change_can_still_win() {
    let [mut laptop, phone, mut tablet, _] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    stage(&mut laptop, READY).unwrap().unwrap();
    let accepted = stage(&mut tablet, READY).unwrap().unwrap();
    merge(&mut tablet, READY).unwrap();
    reopen(&mut laptop);
    receive(&mut laptop, &accepted, READY).unwrap();
    reopen(&mut laptop);
    in_step(&mut laptop, &mut tablet);
}

#[test]
fn a_silent_server_changes_nothing() {
    let [mut laptop, phone, ..] = home();
    remove_from_list(&mut laptop, &phone, READY);
    let epoch = laptop.account.epoch();
    stage(&mut laptop, READY).unwrap().unwrap();
    assert!(stage(&mut laptop, READY + 1).is_err());
    let update = laptop.account.self_update(&laptop.p, sample(READY));
    assert!(update.is_err());
    assert_eq!(laptop.account.epoch(), epoch);
    assert!(!laptop.account.members_match_roster(sample(READY)));
    // Neither failed call has dropped the prepared change.
    merge(&mut laptop, READY).unwrap();
    assert_eq!(laptop.account.epoch(), epoch + 1);
}

#[test]
fn one_change_takes_out_all_of_them() {
    let [mut laptop, phone, mut tablet, watch] = home();
    for gone in [&phone, &watch] {
        let list = remove_from_list(&mut laptop, gone, READY);
        learn(&mut tablet, &list, READY);
    }
    let commit = stage(&mut laptop, READY).unwrap().unwrap();
    merge(&mut laptop, READY).unwrap();
    assert_eq!(receive(&mut tablet, &commit, READY).unwrap().len(), 2);
    in_step(&mut laptop, &mut tablet);
}

/// The tablet removes the watch while the laptop's change for the phone is on its way.
#[test]
fn a_second_removal_meanwhile_locks_nobody_out() {
    let [mut laptop, phone, mut tablet, watch] = home();
    let first = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &first, READY);
    let commit = stage(&mut laptop, READY).unwrap().unwrap();
    let second = remove_from_list(&mut tablet, &watch, READY);
    // The laptop even hears of it before the server's answer.
    learn(&mut laptop, &second, READY);
    merge(&mut laptop, READY).unwrap();
    receive(&mut tablet, &commit, READY).unwrap();
    assert!(!tablet.account.members_match_roster(sample(READY)));

    let next = stage(&mut tablet, READY).unwrap().unwrap();
    merge(&mut tablet, READY).unwrap();
    receive(&mut laptop, &next, READY).unwrap();
    in_step(&mut laptop, &mut tablet);
}

#[test]
fn a_removed_device_takes_no_listed_one_out() {
    let [mut laptop, mut phone, mut tablet, watch] = home();
    let first = remove_from_list(&mut laptop, &watch, READY);
    let second = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &first, READY);
    learn(&mut tablet, &second, READY);
    // The phone knows about the watch, but not yet about itself.
    learn(&mut phone, &first, READY);
    let from_phone = stage(&mut phone, READY).unwrap().unwrap();
    // It only takes out the watch, which is off the list too. It fits the list from before the
    // phone's own removal, so both follow it. Otherwise they could never go on in the group.
    for device in [&mut laptop, &mut tablet] {
        let events = receive(device, &from_phone, READY).unwrap();
        assert!(matches!(events[..], [AccountEvent::DeviceRemoved(id)] if id == watch.device.id));
    }

    let [mut laptop, mut phone, ..] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut phone, &list, READY);
    // It doesn't even start, although it could also take out itself.
    assert!(matches!(
        stage(&mut phone, READY),
        Err(CoreError::AdmissionDenied(_))
    ));
}

/// Another prepared change, such as the move to a new group, isn't this function's to finish.
#[test]
fn only_a_removal_is_taken_over() {
    let [mut laptop, ..] = home();
    let epoch = laptop.account.epoch();
    assert!(merge(&mut laptop, READY).is_err(), "nothing prepared");
    let id = GroupId::from_slice(&laptop.account.id().0);
    let mut group = MlsGroup::load(laptop.p.storage(), &id).unwrap().unwrap();
    let signer = laptop.device.signer();
    group
        .self_update(&laptop.p, signer, Default::default())
        .unwrap();
    reopen(&mut laptop);
    assert!(merge(&mut laptop, READY).is_err(), "another change");
    assert_eq!(laptop.account.epoch(), epoch);
}

/// Adding a device stays strict: the new one would get its keys together with a removed one.
#[test]
fn a_change_that_also_adds_a_device_leaves_no_removed_one_behind() {
    let [mut laptop, phone, mut tablet, watch] = home();
    let first = remove_from_list(&mut laptop, &phone, READY);
    let second = remove_from_list(&mut laptop, &watch, READY);
    let p = openmls_libcrux_crypto::Provider::new().unwrap();
    let new = Device::generate(&p, laptop.device.account).unwrap();
    let package = new.key_package(&p).unwrap();
    let tip = laptop.account.roster().history().last().unwrap().clone();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(laptop.p.crypto()).unwrap();
    next.removals.clear();
    next.devices.push(RosterEntry {
        device: new.id,
        signature_key: new.public_key().to_vec(),
        added_at: READY,
    });
    let third = next
        .sign(laptop.device.signer(), SignerKind::Device)
        .unwrap();
    for list in [&first, &second, &third] {
        learn(&mut tablet, list, READY);
    }
    // One commit takes the phone out and adds the new device, but keeps the watch.
    let commit = |gone: &[&TestClient]| {
        let id = GroupId::from_slice(&laptop.account.id().0);
        let mut group = MlsGroup::load(laptop.p.storage(), &id).unwrap().unwrap();
        let key = |k: &[u8]| gone.iter().any(|g| g.device.public_key() == k);
        let leaves = group.members().filter(|m| key(&m.signature_key));
        let leaves: Vec<_> = leaves.map(|m| m.index).collect();
        let bundle = group
            .commit_builder()
            .propose_removals(leaves)
            .propose_adds([package.clone()])
            .load_psks(laptop.p.storage())
            .unwrap()
            .build(
                laptop.p.rand(),
                laptop.p.crypto(),
                laptop.device.signer(),
                |_| true,
            )
            .unwrap()
            .stage_commit(&laptop.p)
            .unwrap();
        let wire = bundle.commit().tls_serialize_detached().unwrap();
        group.clear_pending_commit(laptop.p.storage()).unwrap();
        wire
    };
    let keeps_watch = commit(&[&phone]);
    assert!(receive(&mut tablet, &keeps_watch, READY).is_err());
    let clean = commit(&[&phone, &watch]);
    receive(&mut tablet, &clean, READY).unwrap();
}

#[test]
fn a_waiting_key_update_isnt_in_the_way() {
    let [mut laptop, mut phone, mut tablet, _] = home();
    let from_phone = phone.account.propose_leaf_update(&phone.p).unwrap();
    let from_tablet = tablet.account.propose_leaf_update(&tablet.p).unwrap();
    receive(&mut laptop, &from_phone, READY).unwrap();
    receive(&mut laptop, &from_tablet, READY).unwrap();
    receive(&mut tablet, &from_phone, READY).unwrap();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    let commit = stage(&mut laptop, READY).unwrap().unwrap();
    merge(&mut laptop, READY).unwrap();
    receive(&mut tablet, &commit, READY).unwrap();
    in_step(&mut laptop, &mut tablet);
}

#[test]
fn an_old_key_goes_although_its_device_is_listed() {
    let [mut laptop, _, mut tablet, mut watch] = home();
    let new = Device::generate(&laptop.p, laptop.device.account).unwrap();
    let (key, sink) = (new.public_key(), &mut VecSink::default());
    let account = &mut laptop.account;
    let rotated = account.propose_key_rotation(key, sample(READY), laptop.p.crypto(), sink);
    let list = rotated.unwrap().0;
    learn(&mut tablet, &list, READY);
    learn(&mut watch, &list, READY);
    let commit = stage(&mut tablet, READY).unwrap().unwrap();
    merge(&mut tablet, READY).unwrap();
    let events = receive(&mut watch, &commit, READY).unwrap();
    assert!(matches!(events[..], [AccountEvent::DeviceRemoved(id)] if id == laptop.device.id));
}

/// The watch asks for a new key, and the tablet removes it. The laptop doesn't know that yet.
/// If its commit for the phone took the watch's proposal along, the tablet would refuse it.
#[test]
fn a_proposal_of_another_removed_device_stays_out() {
    for tablet_has_it in [false, true] {
        let [mut laptop, phone, mut tablet, mut watch] = home();
        let list = remove_from_list(&mut laptop, &phone, READY);
        learn(&mut tablet, &list, READY);
        learn(&mut watch, &list, READY);
        let update = watch.account.propose_leaf_update(&watch.p).unwrap();
        receive(&mut laptop, &update, READY).unwrap();
        if tablet_has_it {
            receive(&mut tablet, &update, READY).unwrap();
        }
        let list = remove_from_list(&mut tablet, &watch, READY);
        if !tablet_has_it {
            // Kept but not used: the watch isn't listed any more (spec/02).
            let events = receive(&mut tablet, &update, READY).unwrap();
            assert_eq!(events, [AccountEvent::IgnoredUnlisted(watch.device.id)]);
        }

        let commit = stage(&mut laptop, READY).unwrap().unwrap();
        merge(&mut laptop, READY).unwrap();
        receive(&mut tablet, &commit, READY).unwrap();
        let commit = stage(&mut tablet, READY).unwrap().unwrap();
        merge(&mut tablet, READY).unwrap();
        learn(&mut laptop, &list, READY);
        receive(&mut laptop, &commit, READY).unwrap();
        in_step(&mut laptop, &mut tablet);
    }
}

/// The server's answer got lost, but it delivers the commit.
#[test]
fn the_own_commit_coming_back_is_reported() {
    let [mut laptop, phone, mut tablet, _] = home();
    let list = remove_from_list(&mut laptop, &phone, READY);
    learn(&mut tablet, &list, READY);
    let commit = stage(&mut laptop, READY).unwrap().unwrap();
    let epoch = laptop.account.epoch();
    for _ in 0..2 {
        let back = receive(&mut laptop, &commit, READY);
        assert_eq!(back, Err(CoreError::OwnCommit));
        assert_eq!(laptop.account.epoch(), epoch, "not merged yet");
        reopen(&mut laptop);
    }
    merge(&mut laptop, READY).unwrap();
    assert!(receive(&mut laptop, &commit, READY).is_err(), "merged");
    assert_eq!(laptop.account.epoch(), epoch + 1);
    receive(&mut tablet, &commit, READY).unwrap();
    in_step(&mut laptop, &mut tablet);
}

/// The saved state refuses a sign of life from a place that is empty.
#[test]
fn the_last_sign_of_life_goes_with_the_device() {
    let [mut laptop, mut phone, ..] = home();
    let hello = phone.account.heartbeat(&phone.p, sample(READY)).unwrap();
    receive(&mut laptop, &hello, READY).unwrap();
    remove_from_list(&mut laptop, &phone, READY);
    stage(&mut laptop, READY).unwrap().unwrap();
    merge(&mut laptop, READY).unwrap();
    reopen(&mut laptop);
}
