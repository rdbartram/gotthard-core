//! Archive entries wait until a removed device has left the own device group (spec/02).
//! Example: Anna's phone is stolen. Her laptop removes it from her list, then from the group
//! with Bob. The phone must not find the new group's key in her archive.
use super::*;
use crate::{sample, HonestServer};
use gotthard_core::{
    roster::{NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS},
    DEVICE_EXPIRY_SECS,
};
use openmls::prelude::{GroupId, MlsGroup};

const T0: u64 = 1_000;
const T: u64 = T0 + NEW_DEVICE_COOL_OFF_SECS + 1;

struct World {
    s: HonestServer,
    code: RecoveryCode,
    bob: TestClient,
    /// What Bob's app has known about Anna's devices since the start.
    annas_list: RosterView,
    phone: TestClient,
    laptop: TestClient,
    tablet: TestClient,
    id: SpaceId,
}

fn world() -> World {
    let mut s = HonestServer::default();
    s.set_server_time(ServerTime(T0));
    let (mut phone, code) = TestClient::first_device(&mut s, sample(T0));
    let mut laptop = phone.add_own_device(&mut s, sample(T0));
    laptop.sync(&mut s, sample(T0)).unwrap();
    let mut tablet = phone.add_own_device(&mut s, sample(T0));
    let (mut bob, _) = TestClient::first_device(&mut s, sample(T0));
    let anna = phone.device.account;
    let annas_list = load_roster(&mut s, &bob.p, anna, bob.device.id, sample(T0)).unwrap();
    for at in [T0, T] {
        s.set_server_time(ServerTime(at));
        for c in [&mut phone, &mut laptop, &mut tablet, &mut bob] {
            c.sync(&mut s, sample(at)).unwrap();
        }
    }
    let id = bob.create_space(&mut s, SpaceRule::default());
    bob.add_person(&mut s, id, phone.device.account).unwrap();
    for c in [&mut phone, &mut laptop, &mut tablet, &mut bob] {
        c.sync(&mut s, sample(T)).unwrap();
    }
    assert_eq!(bob.spaces[&id].member_devices().len(), 4);
    World {
        s,
        code,
        bob,
        annas_list,
        phone,
        laptop,
        tablet,
        id,
    }
}

/// `by` commits the phone's Remove in Anna's device group. `Account` can't do that itself yet.
fn leaves_device_group(s: &mut HonestServer, by: &TestClient, phone: &Device) {
    let id = by.account.id();
    let mut group = MlsGroup::load(by.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == phone.public_key())
        .unwrap()
        .index;
    let (remove, _, _) = group
        .remove_members(&by.p, by.device.signer(), &[leaf])
        .unwrap();
    s.post(id.0, bytes(&remove).unwrap());
}

impl World {
    /// The laptop removes the phone from Anna's list, then from the group with Bob.
    fn phone_is_stolen(&mut self) -> ItemId {
        let phone = self.phone.device.id;
        self.laptop
            .revoke_device(&mut self.s, phone, sample(T))
            .unwrap();
        self.taken_out_of_space(T);
        self.bob.post_item(&mut self.s, self.id, b"between")
    }

    fn taken_out_of_space(&mut self, at: u64) {
        let mut list = self.laptop.account.roster().clone();
        let (id, account) = (self.id, self.phone.device.account);
        self.laptop
            .sync_person(&mut self.s, id, account, &mut list, sample(at))
            .unwrap();
        let (_, commit) = self
            .s
            .fetch(id.0, self.bob.spaces[&id].epoch())
            .pop()
            .unwrap();
        let mut lists = BTreeMap::from([
            (account, self.annas_list.clone()),
            (self.bob.device.account, self.bob.account.roster().clone()),
        ]);
        for raw in published_rosters(&mut self.s, account) {
            let _ = lists
                .get_mut(&account)
                .unwrap()
                .apply(raw, sample(at), self.bob.p.crypto());
        }
        let space = self.bob.spaces.get_mut(&id).unwrap();
        space
            .process(&self.bob.p, &commit, &mut lists, sample(at))
            .unwrap();
        assert_eq!(self.bob.spaces[&id].member_devices().len(), 3);
    }

    /// Every (space, epoch) whose key `who` gets out of Anna's archive. A thief's own app
    /// would accept the new list, so the phone gets it here.
    fn opens(&mut self, phone: bool, at: u64) -> BTreeSet<(SpaceId, u64)> {
        let who = if phone {
            let account = self.phone.device.account;
            for raw in published_rosters(&mut self.s, account) {
                let _ = self
                    .phone
                    .account
                    .roster()
                    .apply(raw, sample(at), self.phone.p.crypto());
            }
            &mut self.phone
        } else {
            &mut self.laptop
        };
        load_archives(&mut self.s, who.device.account)
            .iter()
            .filter_map(|e| {
                who.account
                    .open_all_archives(
                        std::slice::from_ref(e),
                        sample(at),
                        who.p.crypto(),
                        &mut VecSink::default(),
                    )
                    .ok()
            })
            .flatten()
            .map(|(space, key, _)| (space, key.epoch))
            .collect()
    }

    fn newest(&self) -> (SpaceId, u64) {
        (self.id, self.bob.spaces[&self.id].epoch())
    }
}

#[test]
fn a_removed_phone_finds_no_new_key_in_the_archive() {
    let mut w = world();
    let item = w.phone_is_stolen();
    let own = w.laptop.create_space(&mut w.s, SpaceRule::default());
    let newest = w.newest();
    let found = w.opens(true, T);
    assert!(!found.contains(&newest), "the group with Bob");
    assert!(!found.contains(&(own, 0)), "Anna's new private group");
    assert!(found.contains(&(w.id, newest.1 - 1)), "probe works");
    // The laptop's wrap is on the server, but it only opens with the newer key.
    assert!(w.phone.read_item(&mut w.s, w.id, item).is_err());
    // Anything else sealed for Anna's own devices is open to the phone until it is out.
    let shared = |w: &World| {
        let key = |c: &TestClient| c.account.current_history_key().unwrap().as_bytes().to_vec();
        key(&w.phone) == key(&w.laptop)
    };
    assert!(shared(&w));

    // Once the phone is out, everything that waited is saved.
    leaves_device_group(&mut w.s, &w.tablet, &w.phone.device);
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    let saved = w.opens(false, T);
    assert!(saved.contains(&newest) && saved.contains(&(own, 0)));
    let found = w.opens(true, T);
    assert!(!found.contains(&newest) && !found.contains(&(own, 0)));
    assert!(!shared(&w));
}

/// Anna then loses every device. The code still brings back the key from the gap.
#[test]
fn held_back_keys_survive_the_loss_of_all_devices() {
    let mut w = world();
    w.phone_is_stolen();
    leaves_device_group(&mut w.s, &w.tablet, &w.phone.device);
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    let account = w.laptop.device.account;
    w.laptop.checkpoint_history(&mut w.s, sample(T)).unwrap();
    let ready = T + RECOVERY_DELAY_SECS;
    let (mut found, _) =
        TestClient::recover(&mut w.s, &w.code, account, sample(T), sample(ready)).unwrap();
    // The tablet's index never reached the recovery copy, which every sync reports.
    let synced = found.sync(&mut w.s, sample(ready + RECOVERY_DELAY_SECS));
    assert_eq!(synced, Err(CoreError::RemovalSealNotEscrowed));
    // Bob still has to let the new device in. The key for the message is already there.
    let (space, epoch) = w.newest();
    let saved = found.archived_space_keys[&space].candidates(space, epoch);
    let bobs = w.bob.spaces[&space].current_history_key().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].as_bytes(), bobs.as_bytes());
}

/// The laptop is gone for good. The tablet held the same key back by itself.
#[test]
fn another_device_saves_what_was_held_back() {
    let mut w = world();
    w.phone_is_stolen();
    // The tablet doesn't follow the new list yet, because no commit came with it. It only sees
    // that the laptop took the phone out of the group with Bob.
    w.tablet.sync(&mut w.s, sample(T)).unwrap();
    let phone = w.phone.device.public_key().to_vec();
    assert!(w.tablet.account.roster().contains_key(&phone, sample(T)));
    w.tablet = reopen(w.tablet, sample(T));
    w.tablet.update_space(&mut w.s, w.id).unwrap();
    let newest = w.newest();
    let next = (newest.0, newest.1 + 1);
    let found = w.opens(true, T);
    assert!(!found.contains(&newest) && !found.contains(&next));
    leaves_device_group(&mut w.s, &w.laptop, &w.phone.device);
    w.tablet.sync(&mut w.s, sample(T)).unwrap();
    let found = w.opens(true, T);
    assert!(!found.contains(&newest) && !found.contains(&next));
    // The laptop never saw the Remove, so ask the tablet's own account.
    std::mem::swap(&mut w.laptop, &mut w.tablet);
    let saved = w.opens(false, T);
    assert!(saved.contains(&newest) && saved.contains(&next));
}

/// A server that never delivers the Remove. Sync still works, and the app can name the phone.
#[test]
fn a_silent_server_is_reported_and_loses_nothing() {
    let mut w = world();
    w.phone_is_stolen();
    let phone = w.phone.device.id;
    for at in [T, T + 100 * NEW_DEVICE_COOL_OFF_SECS] {
        w.laptop.sync(&mut w.s, sample(at)).unwrap();
        assert_eq!(w.laptop.account.archive_waits_for(sample(at)), [phone]);
    }
    let newest = w.newest();
    assert!(!w.opens(true, T).contains(&newest));
    let key = w.laptop.spaces[&w.id].current_history_key().unwrap();
    assert!(matches!(
        w.laptop.account.seal_archive(&w.laptop.p, key, b"info"),
        Err(CoreError::ArchiveOnHold)
    ));
    leaves_device_group(&mut w.s, &w.tablet, &w.phone.device);
    let late = T + 100 * NEW_DEVICE_COOL_OFF_SECS;
    w.laptop.sync(&mut w.s, sample(late)).unwrap();
    assert!(w.laptop.account.archive_waits_for(sample(late)).is_empty());
    assert!(w.opens(false, late).contains(&newest));
}

/// A phone that was silent for too long expires. The app restarts before the phone is out.
#[test]
fn an_expired_phone_and_a_restart_in_between() {
    let mut w = world();
    let start = T + DEVICE_EXPIRY_SECS;
    // The others show signs of life, the phone doesn't.
    let update = w.tablet.account.self_update(&w.tablet.p, sample(start));
    w.laptop
        .account
        .process(&w.laptop.p, &update.unwrap().commit, sample(start))
        .unwrap();
    let expiry = w
        .laptop
        .account
        .propose_expiry(
            &w.laptop.p,
            w.phone.device.id,
            sample(start),
            &mut VecSink::default(),
        )
        .unwrap();
    let account = w.phone.device.account;
    w.s.publish_roster(account, bytes(&expiry).unwrap())
        .unwrap();
    // Stored on the server first, then in effect here (store-first).
    let crypto = w.laptop.p.crypto();
    let sink = &mut VecSink::default();
    w.laptop
        .account
        .install_stored(&expiry, sample(start), crypto, sink)
        .unwrap();
    // While the phone can still object, it counts as a member.
    assert!(w.laptop.account.archive_waits_for(sample(start)).is_empty());
    let out = start + RECOVERY_DELAY_SECS;
    let phone = w.phone.device.id;
    assert_eq!(w.laptop.account.archive_waits_for(sample(out)), [phone]);
    // Nothing has synced since the 72 hours ended.
    w.laptop.now = sample(out);
    let own = w.laptop.create_space(&mut w.s, SpaceRule::default());
    assert!(!w.opens(true, out).contains(&(own, 0)));

    w.laptop = reopen(w.laptop, sample(out));
    assert_eq!(w.laptop.account.archive_waits_for(sample(out)), [phone]);
    w.laptop.update_space(&mut w.s, own).unwrap();
    assert!(!w.opens(true, out).iter().any(|(space, _)| *space == own));

    leaves_device_group(&mut w.s, &w.tablet, &w.phone.device);
    w.laptop.cursor = u64::MAX; // The probe hands over the one commit that is missing.
    let remove = w.s.fetch(w.laptop.account.id().0, 0).pop().unwrap().1;
    w.laptop
        .account
        .process(&w.laptop.p, &remove, sample(out))
        .unwrap();
    w.laptop.sync(&mut w.s, sample(out)).unwrap();
    let saved = w.opens(false, out);
    assert!(saved.contains(&(own, 0)) && saved.contains(&(own, 1)));
    assert!(!w.opens(true, out).iter().any(|(space, _)| *space == own));
}

/// Recovery with the code removes the old devices from the device group before anything else.
#[test]
fn after_a_recovery_the_old_devices_find_nothing_new() {
    let mut w = world();
    let account = w.phone.device.account;
    w.phone.checkpoint_history(&mut w.s, sample(T)).unwrap();
    let ready = T + RECOVERY_DELAY_SECS;
    let (mut new, _) =
        TestClient::recover(&mut w.s, &w.code, account, sample(T), sample(ready)).unwrap();
    assert!(new.account.archive_waits_for(sample(ready)).is_empty());
    let own = new.create_space(&mut w.s, SpaceRule::default());
    assert!(!w.opens(true, ready).contains(&(own, 0)));
    std::mem::swap(&mut w.laptop, &mut new);
    assert!(w.opens(false, ready).contains(&(own, 0)));
}

/// The company's admin removes the phone at once and keeps the laptop. The app restarts.
#[test]
fn a_phone_removed_by_the_company() {
    use gotthard_core::roster::{
        RecoverySigner, RecoverySignerKind, RemovalSeal, SignerKind, TenantAccountAccess,
        TenantHistoryRelease, TenantRecoveryPolicy,
    };
    let mut w = world();
    let crypto = w.laptop.p.crypto();
    let admin = Device::generate(&w.laptop.p, w.laptop.device.account).unwrap();
    let (code, _) = generate_recovery_key(&w.laptop.p).unwrap();
    let list = w.laptop.account.roster();
    let tip = list.history().last().unwrap().clone();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(crypto).unwrap();
    let keys = code.seal_keypair(next.account, crypto).unwrap();
    next.tenant_seal_key = Some(keys.public);
    next.recovery_signers.push(RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: admin.public_key().to_vec(),
        threshold: 1,
        tenant_policy: Some(TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: TenantAccountAccess::Immediate,
            history: TenantHistoryRelease::AfterDelay,
        }),
    });
    let joined = next
        .clone()
        .sign(w.laptop.device.signer(), SignerKind::Device)
        .unwrap();
    list.apply(joined.clone(), sample(T), crypto).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    list.effective(sample(at));
    next.version += 1;
    next.prev = joined.hash(crypto).unwrap();
    let phone = w.phone.device.id;
    let gone = next.devices.iter().position(|d| d.device == phone).unwrap();
    next.removals = vec![RemovalSeal::unsealed(&next.devices.remove(gone))];
    let removal = next.sign(admin.signer(), SignerKind::Recovery).unwrap();
    let change = list.apply(removal, sample(at), crypto).unwrap();
    assert_eq!(change, RosterChange::Applied);

    for _ in 0..2 {
        assert_eq!(w.laptop.account.archive_waits_for(sample(at)), [phone]);
        let own = w.laptop.create_space(&mut w.s, SpaceRule::default());
        assert!(!w.opens(true, at).contains(&(own, 0)));
        w.laptop = reopen(w.laptop, sample(at));
    }
}

/// The laptop gets a new signing key. Its old key counts as removed, so the tablet waits until
/// the old key has left the device group.
#[test]
fn a_replaced_key_counts_as_removed() {
    let mut w = world();
    let fresh = Device::generate(&w.laptop.p, w.laptop.device.account).unwrap();
    let (signed, _) = w
        .laptop
        .account
        .propose_key_rotation(
            fresh.public_key(),
            sample(T),
            w.laptop.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let list = w.tablet.account.roster();
    list.apply(signed, sample(T), w.tablet.p.crypto()).unwrap();
    let laptop = w.laptop.device.id;
    assert_eq!(w.tablet.account.archive_waits_for(sample(T)), [laptop]);
}

/// A device that is back in the space no longer holds anything up. A new device that was never
/// in the space doesn't either, because it needs the archive to get in.
#[test]
fn only_a_device_that_was_taken_out_is_waited_for() {
    let mut w = world();
    let (phone, laptop) = (w.phone.device.id, w.laptop.device.id);
    w.tablet
        .watch_own_devices(w.id, &[phone, laptop], &[laptop]);
    assert_eq!(w.tablet.account.archive_waits_for(sample(T)), [phone]);
    w.tablet
        .watch_own_devices(w.id, &[laptop], &[phone, laptop]);
    assert!(w.tablet.account.archive_waits_for(sample(T)).is_empty());
    w.tablet.watch_own_devices(w.id, &[laptop], &[laptop]);
    assert!(w.tablet.account.archive_waits_for(sample(T)).is_empty());
}

/// The tablet has seen the laptop take the phone out of the space, but doesn't have the new
/// list yet. After a restart its app forgets to pass the phone on.
#[test]
fn after_a_restart_nothing_is_saved_until_the_app_has_passed_on_the_devices() {
    let mut w = world();
    w.phone_is_stolen();
    w.tablet.sync(&mut w.s, sample(T)).unwrap();
    let held = w.newest();
    w.tablet = reopen_and_forget(w.tablet, sample(T));
    assert_eq!(
        w.tablet.save_held_archives(&mut w.s),
        Err(CoreError::ArchiveHoldNotSet)
    );
    assert!(!w.opens(true, T).contains(&held));
    // Nothing is lost. Once the app has passed the phone on, it waits as before.
    w.tablet.hold_archive_again();
    let phone = w.phone.device.id;
    assert_eq!(w.tablet.account.archive_waits_for(sample(T)), [phone]);
    w.tablet.save_held_archives(&mut w.s).unwrap();
    assert!(!w.tablet.archive_hold.borrow().entries.is_empty());
    assert!(!w.opens(true, T).contains(&held));
}

/// The removed phone renews its key in Anna's device group before the laptop can take it out.
/// Her devices follow that change, because it fits the list from before the removal, but the
/// phone is still in the group. The archive must wait until it is taken out.
#[test]
fn a_phone_that_blocks_its_own_removal_finds_no_new_key() {
    let mut w = world();
    w.phone_is_stolen();
    let renewal = w.phone.account.self_update(&w.phone.p, sample(T)).unwrap();
    w.s.post(w.phone.account.id().0, renewal.commit);
    let (phone, epoch) = (w.phone.device.id, w.laptop.account.epoch());
    for _ in 0..2 {
        w.laptop.sync(&mut w.s, sample(T)).unwrap();
        assert_eq!(w.laptop.account.epoch(), epoch + 1);
        assert_eq!(w.laptop.account.archive_waits_for(sample(T)), [phone]);
        assert!(!w.laptop.archive_hold.borrow().entries.is_empty());
        let newest = w.newest();
        assert!(!w.opens(true, T).contains(&newest));
    }
}

/// The price of waiting: a private space from that time is lost with the last device.
#[test]
fn a_private_space_made_during_the_wait_is_lost_with_all_devices() {
    let mut w = world();
    let account = w.laptop.device.account;
    let before = w.laptop.create_space(&mut w.s, SpaceRule::default());
    w.laptop.checkpoint_history(&mut w.s, sample(T)).unwrap();
    w.phone_is_stolen();
    let during = w.laptop.create_space(&mut w.s, SpaceRule::default());
    let note = w.laptop.post_item(&mut w.s, during, b"note");
    let ready = T + RECOVERY_DELAY_SECS;
    let (mut new, _) =
        TestClient::recover(&mut w.s, &w.code, account, sample(T), sample(ready)).unwrap();
    // The tablet's index never reached the recovery copy, which every sync reports.
    let synced = new.sync(&mut w.s, sample(ready + RECOVERY_DELAY_SECS));
    assert_eq!(synced, Err(CoreError::RemovalSealNotEscrowed));
    assert!(new.archived_space_keys.contains_key(&before));
    assert!(!new.archived_space_keys.contains_key(&during));
    assert!(!new.spaces.contains_key(&during));
    assert!(new.read_item(&mut w.s, during, note).is_err());
}

/// Close the app and open it again. What was held back is in the app's own protected storage.
fn reopen(client: TestClient, now: TimeSample) -> TestClient {
    let mut client = reopen_and_forget(client, now);
    client.hold_archive_again();
    client
}

/// Like [`reopen`], but the app doesn't tell the core which devices to wait for.
fn reopen_and_forget(client: TestClient, now: TimeSample) -> TestClient {
    let mut keys = crate::InMemoryKeyStore::new().unwrap();
    let mut store = gotthard_core::store::StateStore::new(&mut keys, client.device.id);
    let spaces: Vec<_> = client.spaces.values().collect();
    let snapshot = client
        .account
        .snapshot_with_spaces(crate::snapshot_export(&client.p), &spaces)
        .unwrap();
    let saved = store
        .seal_with_inventory(None, &snapshot, &client.p, crate::snapshot_inventory)
        .unwrap();
    store.commit(1).unwrap();
    let state = store
        .open_with_inventory(
            &saved,
            client.p.crypto(),
            &mut VecSink::default(),
            crate::snapshot_inventory,
        )
        .unwrap();
    let ids: Vec<_> = client.spaces.keys().copied().collect();
    let (account, spaces) = Account::from_restored_with_spaces(
        &client.p,
        &client.device,
        client.account.id(),
        state,
        &ids,
    )
    .unwrap();
    TestClient {
        account,
        spaces,
        now,
        index_cursor: Default::default(),
        ..client
    }
}

/// From unlisted-commit's joint tests: a stolen phone's renewal keeps the archives back until
/// the laptop has taken it out. The phone opens none of them.
#[test]
fn the_phone_is_taken_out_before_the_kept_archives_are_saved() {
    let mut w = world();
    w.phone_is_stolen();
    let renewal = w.phone.account.self_update(&w.phone.p, sample(T)).unwrap();
    w.s.post(w.phone.account.id().0, renewal.commit);
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert!(!w.laptop.archive_hold.borrow().entries.is_empty());
    let newest = w.newest();
    assert!(w
        .laptop
        .take_out_removed_devices(&mut w.s, sample(T))
        .unwrap());
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert!(w.laptop.archive_hold.borrow().entries.is_empty());
    assert!(!w.opens(true, T).contains(&newest));
    assert!(w.opens(false, T).contains(&newest));
}
