//! The app closes after a device was removed from the list and before it has left the group.
//! The account must open again, and the removed device must stay without any authority
//! (spec/02, Account group).
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent},
    device::Device,
    recovery::start_tenant_recovery,
    roster::{
        DeviceRoster, RosterChange, RosterEntry, SignedRoster, SignerKind, TenantAccountAccess,
        TenantHistoryRelease, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    store::StateStore,
    AdmissionReason, CoreError, DeviceId, VecSink, DEVICE_EXPIRY_SECS,
};
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, AtOnce, DeliveryServer, HonestServer,
    InMemoryKeyStore, TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

const T: u64 = 10_000;
/// Every device is established, so a removal needs no wait.
const READY: u64 = T + NEW_DEVICE_COOL_OFF_SECS;
const NOT_LISTED: CoreError = CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster);

struct Home {
    server: HonestServer,
    laptop: TestClient,
    phone: TestClient,
    tablet: TestClient,
}

fn home() -> Home {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let mut phone = laptop.add_own_device(&mut server, sample(T));
    let mut tablet = laptop.add_own_device(&mut server, sample(T));
    for device in [&mut laptop, &mut phone, &mut tablet] {
        device.sync(&mut server, sample(T)).unwrap();
    }
    Home {
        server,
        laptop,
        phone,
        tablet,
    }
}

/// Close the app and open it again from its last snapshot, as a platform does.
fn reopen(c: &mut TestClient) -> Result<(), CoreError> {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let export = snapshot_export(&c.p);
    let snapshot = c.account.snapshot_with_spaces(export, &[])?;
    let wire = store.seal_with_inventory(None, &snapshot, &c.p, snapshot_inventory)?;
    store.commit(1)?;
    let sink = &mut VecSink::default();
    let state = store.open_with_inventory(&wire, c.p.crypto(), sink, snapshot_inventory)?;
    let id = c.account.id();
    c.account = Account::from_restored_with_spaces(&c.p, &c.device, id, state, &[])?.0;
    Ok(())
}

fn remove_from_list(by: &mut TestClient, target: &TestClient, at: u64) -> SignedRoster {
    let sink = &mut VecSink::default();
    let (id, crypto) = (target.device.id, by.p.crypto());
    let proposed = by.account.propose_revoke(id, sample(at), crypto, sink);
    let list = proposed.unwrap().0;
    learn(by, &list, at);
    list
}

fn learn(c: &mut TestClient, list: &SignedRoster, at: u64) -> RosterChange {
    // Signing a change may already have installed it.
    if tip(c) == *list {
        return RosterChange::Applied;
    }
    let crypto = c.p.crypto();
    let view = c.account.roster();
    view.apply(list.clone(), sample(at), crypto).unwrap()
}

/// The MLS Remove that `by` would commit for `targets`.
fn remove_from_group(by: &TestClient, targets: &[&TestClient]) -> Vec<u8> {
    let id = GroupId::from_slice(&by.account.id().0);
    let mut group = MlsGroup::load(by.p.storage(), &id).unwrap().unwrap();
    let gone = |key: &[u8]| targets.iter().any(|t| t.device.public_key() == key);
    let leaves: Vec<_> = group
        .members()
        .filter(|m| gone(&m.signature_key))
        .map(|m| m.index)
        .collect();
    let (commit, _, _) = group
        .remove_members(&by.p, by.device.signer(), &leaves)
        .unwrap();
    commit.tls_serialize_detached().unwrap()
}

fn tip(c: &mut TestClient) -> SignedRoster {
    c.account.roster().history().last().unwrap().clone()
}

fn child(parent: &SignedRoster, p: &Provider) -> DeviceRoster {
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    next.removals = Vec::new();
    next
}

/// The removed phone gets nothing and is heard by nobody.
/// Its sign of life from before the removal is skipped and reported, not read.
fn phone_has_no_authority(laptop: &mut TestClient, from_phone: &[(Vec<u8>, DeviceId)], at: u64) {
    let now = sample(at);
    let epoch = laptop.account.epoch();
    for (message, phone) in from_phone {
        let skipped = laptop.account.process(&laptop.p, message, now);
        assert_eq!(skipped, Ok(vec![AccountEvent::IgnoredUnlisted(*phone)]));
    }
    // A new group key would also go to the phone.
    let update = laptop.account.self_update(&laptop.p, now);
    assert_eq!(update.err(), Some(NOT_LISTED));
    let offer = laptop.account.start_pairing(&laptop.p).unwrap();
    let p = Provider::new().unwrap();
    let new = Device::generate(&p, laptop.device.account).unwrap();
    let package = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let added = laptop
        .account
        .approve_at_once(&laptop.p, &offer, &package, now);
    assert_eq!(added.err(), Some(NOT_LISTED));
    laptop.account.cancel_pairing(&offer).unwrap();
    assert_eq!(laptop.account.epoch(), epoch);
    assert!(!laptop.account.members_match_roster(now));
}

#[test]
fn a_removal_that_took_effect_at_once_survives_a_restart() {
    let mut h = home();
    let now = sample(READY);
    // The phone hasn't heard of its removal and goes on sending.
    let hello = h.phone.account.heartbeat(&h.phone.p, now).unwrap();
    let from_phone = [(hello, h.phone.device.id)];
    let list = remove_from_list(&mut h.laptop, &h.phone, READY);
    assert_eq!(tip(&mut h.laptop), list);
    phone_has_no_authority(&mut h.laptop, &from_phone, READY);

    reopen(&mut h.laptop).unwrap();
    assert_eq!(tip(&mut h.laptop), list);
    // The skipped message was read once and isn't taken again.
    let again = h.laptop.account.process(&h.laptop.p, &from_phone[0].0, now);
    assert!(again.is_err());
    let hello = h.phone.account.heartbeat(&h.phone.p, now).unwrap();
    phone_has_no_authority(&mut h.laptop, &[(hello, h.phone.device.id)], READY);
    // The tablet doesn't have the new list yet. Its change fits the one before, so the laptop
    // follows it. The phone stays until its own Remove, still without any authority.
    let epoch = h.laptop.account.epoch();
    let from_before = h.tablet.account.self_update(&h.tablet.p, now).unwrap();
    let followed = h
        .laptop
        .account
        .process(&h.laptop.p, &from_before.commit, now);
    assert_eq!(followed, Ok(vec![]));
    assert_eq!(h.laptop.account.epoch(), epoch + 1);
    phone_has_no_authority(&mut h.laptop, &[], READY);
    reopen(&mut h.laptop).unwrap();
    phone_has_no_authority(&mut h.laptop, &[], READY);
}

#[test]
fn the_removal_is_finished_after_the_restart() {
    let mut h = home();
    let list = remove_from_list(&mut h.laptop, &h.phone, READY);
    assert_eq!(
        learn(&mut h.tablet, &list, READY),
        RosterChange::Applied,
        "also on a device that received it"
    );
    reopen(&mut h.laptop).unwrap();
    reopen(&mut h.tablet).unwrap();
    let wire = list.tls_serialize_detached().unwrap();
    h.server.publish_roster(list.roster.account, wire).unwrap();
    let commit = remove_from_group(&h.tablet, &[&h.phone]);
    h.server.post(h.tablet.account.id().0, commit);
    assert_eq!(
        h.laptop.sync(&mut h.server, sample(READY)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert!(h.laptop.account.members_match_roster(sample(READY)));
    reopen(&mut h.laptop).unwrap();
    let now = sample(READY);
    h.laptop.account.self_update(&h.laptop.p, now).unwrap();
}

#[test]
fn several_removed_devices_survive_a_restart() {
    let mut h = home();
    let watch = h.laptop.add_own_device(&mut h.server, sample(T));
    h.tablet.sync(&mut h.server, sample(T)).unwrap();
    remove_from_list(&mut h.laptop, &h.phone, READY);
    reopen(&mut h.laptop).unwrap();
    remove_from_list(&mut h.laptop, &watch, READY);
    reopen(&mut h.laptop).unwrap();
    // A later change that waited doesn't hide the earlier removals.
    let at = T + DEVICE_EXPIRY_SECS;
    let (old, sink) = (h.tablet.device.id, &mut VecSink::default());
    let expiry = h
        .laptop
        .account
        .propose_expiry(&h.laptop.p, old, sample(at), sink);
    // The group must be tidied first, after a restart as before it.
    assert_eq!(expiry.err(), Some(NOT_LISTED));
    let both = remove_from_group(&h.tablet, &[&h.phone, &watch]);
    let events = h
        .laptop
        .account
        .process(&h.laptop.p, &both, sample(at))
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(h.laptop.account.members_match_roster(sample(at)));
}

#[test]
fn an_expired_device_survives_a_restart() {
    let mut h = home();
    let at = T + DEVICE_EXPIRY_SECS;
    let (old, sink) = (h.phone.device.id, &mut VecSink::default());
    let account = &mut h.laptop.account;
    let expiry = account.propose_expiry(&h.laptop.p, old, sample(at), sink);
    let list = expiry.unwrap();
    learn(&mut h.laptop, &list, at);
    reopen(&mut h.laptop).unwrap();
    let done = sample(at + RECOVERY_DELAY_SECS);
    h.laptop.account.roster().effective(done);
    assert_eq!(tip(&mut h.laptop), list);
    reopen(&mut h.laptop).unwrap();
    assert!(!h.laptop.account.members_match_roster(done));
}

#[test]
fn a_recovery_survives_a_restart_on_old_and_new_devices() {
    let mut server = HonestServer::default();
    let (mut laptop, code) = TestClient::first_device(&mut server, sample(T));
    laptop.add_own_device(&mut server, sample(T));
    let (account, done) = (laptop.device.account, READY + RECOVERY_DELAY_SECS);
    let (start, end) = (sample(READY), sample(done));
    let (mut new, _) = TestClient::recover(&mut server, &code, account, start, end).unwrap();
    reopen(&mut new).unwrap();
    assert!(new.account.members_match_roster(end));

    // The old laptop sees the recovery, which drops it and the phone after the wait.
    let list = tip(&mut new);
    let change = learn(&mut laptop, &list, READY);
    assert!(matches!(change, RosterChange::PendingRecovery { .. }));
    reopen(&mut laptop).unwrap();
    laptop.account.roster().effective(end);
    assert_eq!(tip(&mut laptop), list);
    reopen(&mut laptop).unwrap();
    let update = laptop.account.self_update(&laptop.p, end);
    assert_eq!(update.err(), Some(NOT_LISTED));
}

#[test]
fn a_recovery_by_an_admin_survives_a_restart() {
    let mut h = home();
    let (p, account) = (&h.laptop.p, h.laptop.device.account);
    let tenant = Device::generate(p, account).unwrap();
    let (code, _) = gotthard_core::recovery_code::generate_recovery_key(p).unwrap();
    let seal = code.seal_keypair(account, p.crypto()).unwrap().public;
    gotthard_testkit::enrol_tenant(
        &mut h.laptop.account,
        p,
        tenant.signer(),
        seal,
        (
            TenantAccountAccess::Immediate,
            TenantHistoryRelease::AfterDelay,
        ),
        sample(READY),
    )
    .unwrap();
    let at = READY + RECOVERY_DELAY_SECS;
    let chain: Vec<_> = h.laptop.account.roster().history().cloned().collect();
    let new = Device::generate(p, account).unwrap();
    let list = start_tenant_recovery(p, tenant.signer(), &chain, &new, sample(at)).unwrap();
    assert_eq!(learn(&mut h.laptop, &list, at), RosterChange::Applied);
    reopen(&mut h.laptop).unwrap();
}

#[test]
fn a_device_that_just_joined_survives_a_restart() {
    let mut h = home();
    let mut new = h.laptop.add_own_device(&mut h.server, sample(READY));
    reopen(&mut new).unwrap();
    let list = remove_from_list(&mut h.laptop, &h.phone, READY);
    // To the new device everybody is new, so the removal waits there.
    let change = learn(&mut new, &list, READY);
    assert!(matches!(change, RosterChange::PendingRecovery { .. }));
    reopen(&mut new).unwrap();
    let done = READY + RECOVERY_DELAY_SECS;
    new.account.roster().effective(sample(done));
    assert_eq!(tip(&mut new), list);
    reopen(&mut new).unwrap();
}

/// The same gap on the device that leaves: it opens, but can't act for the account.
#[test]
fn the_removed_device_itself_opens_without_authority() {
    let mut h = home();
    let list = remove_from_list(&mut h.laptop, &h.phone, READY);
    let now = sample(READY);
    assert_eq!(learn(&mut h.phone, &list, READY), RosterChange::Applied);
    reopen(&mut h.phone).unwrap();
    let update = h.phone.account.self_update(&h.phone.p, now);
    assert_eq!(update.err(), Some(NOT_LISTED));
    let (laptop, sink) = (h.laptop.device.id, &mut VecSink::default());
    let crypto = h.phone.p.crypto();
    let revenge = h.phone.account.propose_revoke(laptop, now, crypto, sink);
    assert_eq!(revenge.err(), Some(CoreError::RosterUnauthorisedSigner));
}

#[test]
fn a_changed_key_survives_a_restart() {
    let mut h = home();
    let new = Device::generate(&h.laptop.p, h.laptop.device.account).unwrap();
    let (crypto, sink) = (h.laptop.p.crypto(), &mut VecSink::default());
    let (key, now) = (new.public_key(), sample(READY));
    let account = &mut h.laptop.account;
    let rotated = account.propose_key_rotation(key, now, crypto, sink);
    let list = rotated.unwrap().0;
    learn(&mut h.laptop, &list, READY);
    assert_eq!(learn(&mut h.tablet, &list, READY), RosterChange::Applied);
    reopen(&mut h.tablet).unwrap();
    reopen(&mut h.laptop).unwrap();
}

#[test]
fn a_device_that_was_never_listed_is_refused() {
    let mut h = home();
    let before = h.laptop.account.roster().clone();
    let stranger = h.laptop.add_own_device(&mut h.server, sample(T));
    // The group has the stranger, but this device's list never had it.
    *h.laptop.account.roster() = before.clone();
    assert_eq!(reopen(&mut h.laptop), Err(NOT_LISTED));

    // Its device ID was listed, but with another key.
    let p = Provider::new().unwrap();
    let other = Device::generate(&p, h.laptop.device.account).unwrap();
    let mut next = child(before.history().last().unwrap(), &h.laptop.p);
    next.devices.push(RosterEntry {
        device: stranger.device.id,
        signature_key: other.public_key().to_vec(),
        added_at: T,
    });
    let list = next
        .sign(h.laptop.device.signer(), SignerKind::Device)
        .unwrap();
    learn(&mut h.laptop, &list, T);
    assert_eq!(reopen(&mut h.laptop), Err(NOT_LISTED));
}
