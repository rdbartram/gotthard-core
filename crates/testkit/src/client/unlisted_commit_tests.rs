//! A removed device must not be able to stop the group of Anna's own devices (spec/02).
//! Example: Anna's phone is stolen. The laptop removes it, and the phone posts changes of its own.
use super::*;
use crate::{sample, HonestServer, Login};
use gotthard_core::roster::{
    RosterEntry, SignerKind, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
};
use gotthard_core::FRESHNESS_WARN_SECS;
use openmls::prelude::{GroupId, LeafNodeParameters, MlsGroup};

const T0: u64 = 1_000;
const T: u64 = T0 + NEW_DEVICE_COOL_OFF_SECS + 1;
/// A removal made at `T` that had to wait is in effect.
const LATER: u64 = T + RECOVERY_DELAY_SECS + 1;
const OUT: Result<u64, PublishRefusal> = Err(PublishRefusal::NotOnList);

struct World {
    s: HonestServer,
    bob: TestClient,
    phone: TestClient,
    laptop: TestClient,
    tablet: TestClient,
    id: SpaceId,
}

fn world() -> World {
    let mut s = HonestServer::default();
    s.set_server_time(ServerTime(T0));
    let (mut phone, _) = TestClient::first_device(&mut s, sample(T0));
    let mut laptop = phone.add_own_device(&mut s, sample(T0));
    laptop.sync(&mut s, sample(T0)).unwrap();
    let mut tablet = phone.add_own_device(&mut s, sample(T0));
    let (mut bob, _) = TestClient::first_device(&mut s, sample(T0));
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
    World {
        s,
        bob,
        phone,
        laptop,
        tablet,
        id,
    }
}

/// A change in Anna's device group that takes `target` out, made but not merged by `by`.
fn remove(by: &TestClient, target: &Device) -> Vec<u8> {
    let id = GroupId::from_slice(&by.account.id().0);
    let mut group = MlsGroup::load(by.p.storage(), &id).unwrap().unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == target.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = group
        .remove_members(&by.p, by.device.signer(), &[leaf])
        .unwrap();
    group.clear_pending_commit(by.p.storage()).unwrap();
    bytes(&commit).unwrap()
}

impl World {
    fn group(&self) -> [u8; 32] {
        self.laptop.account.id().0
    }

    /// The phone renews its own keys in Anna's device group, as any listed device may.
    fn phone_renews(&mut self) -> Vec<u8> {
        let update = self.phone.account.self_update(&self.phone.p, sample(T));
        update.unwrap().commit
    }

    fn phone_posts(&mut self, msg: Vec<u8>) -> Result<u64, PublishRefusal> {
        let (login, group) = (Login::from(&self.phone.device), self.group());
        self.s.post_as(&login, group, msg)
    }

    fn laptop_removes_phone(&mut self) {
        let phone = self.phone.device.id;
        let removed = self.laptop.revoke_device(&mut self.s, phone, sample(T));
        removed.unwrap();
    }

    /// `Account` can't send the Remove itself yet, so the tablet's raw group does it here.
    fn tablet_takes_phone_out(&mut self) {
        let commit = remove(&self.tablet, &self.phone.device);
        let (login, group) = (Login::from(&self.tablet.device), self.group());
        self.s.post_as(&login, group, commit).unwrap();
    }

    /// A device removed by one that was only just added stays on the list for another 72 hours.
    fn new_watch_removes_phone(&mut self) {
        let mut watch = self.laptop.add_own_device(&mut self.s, sample(T));
        let phone = self.phone.device.id;
        self.phone.sync(&mut self.s, sample(T)).unwrap();
        watch.revoke_device(&mut self.s, phone, sample(T)).unwrap();
        for c in [&mut self.laptop, &mut self.tablet] {
            c.sync(&mut self.s, sample(T)).unwrap();
            let list = c.account.roster().effective(sample(T));
            assert!(list.devices.iter().any(|d| d.device == phone));
        }
    }

    /// The laptop's next list, with one more device.
    fn list_with(&mut self, device: &Device, at: u64) -> SignedRoster {
        let crypto = self.laptop.p.crypto();
        let tip = self.laptop.account.roster().history().last().unwrap();
        let mut next = tip.roster.clone();
        next.version += 1;
        next.prev = tip.hash(crypto).unwrap();
        next.removals.clear();
        next.devices.push(RosterEntry {
            device: device.id,
            signature_key: device.public_key().to_vec(),
            added_at: at,
        });
        let signer = self.laptop.device.signer();
        next.sign(signer, SignerKind::Device).unwrap()
    }

    fn laptop_follows_bob(&mut self) {
        self.bob.update_space(&mut self.s, self.id).unwrap();
        let _ = self.laptop.sync(&mut self.s, sample(T));
        let epoch = self.bob.spaces[&self.id].epoch();
        assert_eq!(self.laptop.spaces[&self.id].epoch(), epoch);
    }

    fn phone_is_out(&self) -> bool {
        let phone = self.phone.device.id;
        !self.laptop.account.member_devices().contains(&phone)
    }
}

#[test]
fn the_server_takes_nothing_from_a_removed_phone() {
    let mut w = world();
    let change = w.phone_renews();
    w.laptop_removes_phone();
    assert_eq!(w.phone_posts(change.clone()), OUT);
    // Not in the group with Bob either. The server can't tell the two groups apart.
    let login = Login::from(&w.phone.device);
    assert_eq!(w.s.post_as(&login, w.id.0, change.clone()), OUT);
    let before = w.laptop.account.epoch();
    w.tablet_takes_phone_out();
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert_eq!(w.laptop.account.epoch(), before + 1);
    assert!(w.phone_is_out());
    // Another account's name or a key that isn't listed doesn't help.
    let tablet = Login::from(&w.tablet.device);
    let mut forged = tablet.clone();
    forged.account = w.bob.device.account;
    assert_eq!(w.s.post_as(&forged, w.group(), change.clone()), OUT);
    forged.account = tablet.account;
    forged.key = login.key;
    assert_eq!(w.s.post_as(&forged, w.group(), change), OUT);
}

/// A removal that has to wait 72 hours leaves the device on the list until then.
#[test]
fn a_waiting_removal_counts_from_the_second_it_takes_effect() {
    let mut w = world();
    let tablet = w.tablet.device.id;
    w.laptop_removes_phone();
    // The second removal within a short time waits.
    w.laptop.revoke_device(&mut w.s, tablet, sample(T)).unwrap();
    let login = Login::from(&w.tablet.device);
    let end = T + RECOVERY_DELAY_SECS;
    w.s.set_server_time(ServerTime(end - 1));
    assert!(w.s.post_as(&login, [7; 32], vec![1]).is_ok());
    w.s.set_server_time(ServerTime(end));
    assert_eq!(w.s.post_as(&login, [7; 32], vec![1]), OUT);
    // A restart of the server or a clock that goes back changes nothing.
    w.s.restart();
    w.s.set_server_time(ServerTime(T));
    assert_eq!(w.s.post_as(&login, [7; 32], vec![1]), OUT);
}

/// The race: the phone was still listed when it posted. The laptop and the tablet must end up
/// in the same group, whichever list each of them already has.
#[test]
fn a_change_from_just_before_the_removal_is_followed() {
    for tablet_first in [false, true] {
        let mut w = world();
        let epoch = w.laptop.account.epoch();
        let too_late = remove(&w.tablet, &w.phone.device);
        let change = w.phone_renews();
        assert!(w.phone_posts(change).is_ok());
        if tablet_first {
            w.tablet.sync(&mut w.s, sample(T)).unwrap();
            assert_eq!(w.tablet.account.epoch(), epoch + 1);
        }
        w.laptop_removes_phone();
        // The first attempt is for the same epoch, so it doesn't count.
        let (tablet, group) = (Login::from(&w.tablet.device), w.group());
        w.s.post_as(&tablet, group, too_late).unwrap();
        for c in [&mut w.laptop, &mut w.tablet] {
            c.sync(&mut w.s, sample(T)).unwrap();
            assert_eq!(c.account.epoch(), epoch + 1);
        }
        let key = |c: &TestClient| c.account.current_history_key().unwrap().as_bytes().to_vec();
        assert_eq!(key(&w.laptop), key(&w.tablet));
        assert!(!w.phone_is_out());
        // The second attempt does. The phone can't get in between any more.
        let next = w.phone_renews();
        assert_eq!(w.phone_posts(next), OUT);
        w.tablet_takes_phone_out();
        w.laptop.sync(&mut w.s, sample(T)).unwrap();
        assert_eq!(w.laptop.account.epoch(), epoch + 2);
        assert!(w.phone_is_out());
    }
}

/// No race at all: the laptop renews its keys on Monday and removes the phone on Tuesday. The
/// tablet was off on both days.
#[test]
fn a_tablet_that_was_off_follows_a_change_from_before_the_removal() {
    let mut w = world();
    let epoch = w.laptop.account.epoch();
    w.laptop.checkpoint_history(&mut w.s, sample(T)).unwrap();
    w.laptop_removes_phone();
    w.tablet.sync(&mut w.s, sample(T)).unwrap();
    assert_eq!(w.tablet.account.epoch(), epoch + 1);
    let key = |c: &TestClient| c.account.current_history_key().unwrap().as_bytes().to_vec();
    assert_eq!(key(&w.laptop), key(&w.tablet));
}

/// The laptop has the new list, the tablet still the old one. For whatever the phone posts, they
/// either take the same change, or the one that can't judge it yet takes none.
#[test]
fn devices_with_different_lists_never_take_different_changes() {
    for kind in 0..4 {
        let mut w = world();
        let epoch = w.laptop.account.epoch();
        let change = match kind {
            0 => w.phone_renews(),
            1 => remove(&w.phone, &w.laptop.device),
            2 => remove(&w.phone, &w.tablet.device),
            _ => vec![1, 2, 3],
        };
        w.laptop_removes_phone();
        let mut took = Vec::new();
        for c in [&mut w.laptop, &mut w.tablet] {
            took.push(c.account.process(&c.p, &change, sample(T)).is_ok());
        }
        assert_eq!(took, [kind == 0; 2], "{kind}");
        let epochs = [&w.laptop, &w.tablet].map(|c| c.account.epoch());
        assert_eq!(epochs, [epoch + u64::from(kind == 0); 2]);
    }
    // The other way round: the Remove fits only the new list. The tablet waits for it.
    let mut w = world();
    let commit = remove(&w.laptop, &w.phone.device);
    w.laptop_removes_phone();
    let early = w.tablet.account.process(&w.tablet.p, &commit, sample(T));
    assert_eq!(early, Err(CoreError::RemoveTargetStillEffective));
    let list = w.laptop.account.roster().clone();
    *w.tablet.account.roster() = list;
    let now = w.tablet.account.process(&w.tablet.p, &commit, sample(T));
    assert_eq!(
        now,
        Ok(vec![AccountEvent::DeviceRemoved(w.phone.device.id)])
    );
}

/// The price: with a dishonest server, a removed phone's renewal is followed as long as the
/// phone is in the group. It stays in the group by that, but it is no sign of life, and the next
/// Remove still takes it out.
#[test]
fn a_dishonest_server_can_only_keep_the_phone_where_it_is() {
    let mut w = world();
    w.laptop_removes_phone();
    for _ in 0..3 {
        let change = w.phone_renews();
        let group = w.group();
        w.s.post(group, change);
        w.laptop.sync(&mut w.s, sample(T)).unwrap();
        w.tablet.sync(&mut w.s, sample(T)).unwrap();
    }
    assert!(!w.phone_is_out());
    w.tablet_takes_phone_out();
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert!(w.phone_is_out());
}

/// A known limit: a listed phone can post what no device follows, and the server can't see that.
/// No device skips it, because one that skips it could end up in another group than one that
/// doesn't. So the device group stands still, with a clear error. The other groups go on.
#[test]
fn a_bad_change_from_a_listed_phone_stops_only_the_device_group() {
    for take_laptop_out in [false, true] {
        let mut w = world();
        let epoch = w.laptop.account.epoch();
        let bad = if take_laptop_out {
            remove(&w.phone, &w.laptop.device)
        } else {
            vec![0xDE, 0xAD]
        };
        assert!(w.phone_posts(bad).is_ok());
        w.laptop_removes_phone();
        w.tablet_takes_phone_out();
        // The laptop has the new list, the tablet still the old one.
        let group = w.group();
        for c in [&mut w.laptop, &mut w.tablet] {
            let error = c.sync(&mut w.s, sample(T)).unwrap_err();
            assert_eq!(c.group_errors, BTreeMap::from([(group, error)]));
            assert_eq!(c.account.epoch(), epoch);
        }
        w.laptop_follows_bob();
    }
}

/// The phone sends a sign of life while it is still listed, and the laptop removes it before
/// reading that. Or a dishonest server takes the message later. The laptop doesn't count it,
/// says so, and goes on to the change that takes the phone out.
#[test]
fn a_message_from_a_removed_phone_is_skipped_and_named() {
    for honest in [true, false] {
        let mut w = world();
        let epoch = w.laptop.account.epoch();
        let hello = w.phone.account.heartbeat(&w.phone.p, sample(T)).unwrap();
        if honest {
            assert!(w.phone_posts(hello).is_ok());
            w.laptop_removes_phone();
        } else {
            w.laptop_removes_phone();
            let group = w.group();
            w.s.post(group, hello);
        }
        w.tablet_takes_phone_out();
        let events = w.laptop.sync(&mut w.s, sample(T)).unwrap();
        assert!(w.laptop.group_errors.is_empty());
        assert_eq!(events, ["IgnoredUnlisted", "DeviceRemoved"]);
        assert_eq!(w.laptop.account.epoch(), epoch + 1);
        assert!(w.phone_is_out());
        w.laptop_follows_bob();
    }
}

/// One group with Bob can't be read. The others go on.
#[test]
fn one_broken_group_does_not_stop_the_others() {
    let mut w = world();
    let mut ids = vec![w.id];
    for _ in 0..2 {
        let id = w.bob.create_space(&mut w.s, SpaceRule::default());
        let anna = w.phone.device.account;
        w.bob.add_person(&mut w.s, id, anna).unwrap();
        ids.push(id);
        for c in [&mut w.phone, &mut w.laptop, &mut w.tablet] {
            c.sync(&mut w.s, sample(T)).unwrap();
        }
    }
    ids.sort();
    let broken = w.laptop.spaces[&ids[0]].epoch();
    for id in &ids {
        w.bob.update_space(&mut w.s, *id).unwrap();
    }
    // The server damages the change in the first group.
    w.s.damage(ids[0].0, broken);
    let error = w.laptop.sync(&mut w.s, sample(T)).unwrap_err();
    assert_eq!(w.laptop.group_errors, BTreeMap::from([(ids[0].0, error)]));
    for id in &ids[1..] {
        assert_eq!(w.laptop.spaces[id].epoch(), w.bob.spaces[id].epoch());
    }
}

/// All of a change has to fit the same list. If the tablet takes the phone out and adds it again,
/// the laptop follows and reports it, because the three of them were once on a list together.
#[test]
fn a_change_has_to_fit_one_list() {
    fits_one_list(false);
}

/// The same with a watch paired after the removal, which adds the phone's old key again. With
/// the new watch in the group, no list fits any more, so the laptop refuses it.
#[test]
#[ignore = "known fault: a joining device gets no removal proofs; see list"]
fn a_watch_paired_after_the_removal_cannot_add_the_phone_back() {
    fits_one_list(true);
}

fn fits_one_list(new_watch: bool) {
    let mut w = world();
    let phone = w.phone.device.id;
    let package = w.phone.device.key_package(&w.phone.p).unwrap();
    w.laptop_removes_phone();
    let id = GroupId::from_slice(&w.group());
    let load = |c: &TestClient| MlsGroup::load(c.p.storage(), &id).unwrap().unwrap();
    let out = {
        let by = &w.tablet;
        let mut group = load(by);
        let leaf = group
            .members()
            .find(|m| m.signature_key == w.phone.device.public_key())
            .unwrap()
            .index;
        let (commit, _, _) = group
            .remove_members(&by.p, by.device.signer(), &[leaf])
            .unwrap();
        group.merge_pending_commit(&by.p).unwrap();
        bytes(&commit).unwrap()
    };
    let group = w.group();
    w.s.post(group, out);
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert!(w.phone_is_out());

    let watch = new_watch.then(|| w.laptop.add_own_device(&mut w.s, sample(T)));
    let by = watch.as_ref().unwrap_or(&w.tablet);
    let mut group = load(by);
    let (add, _, _) = group
        .add_members(&by.p, by.device.signer(), &[package])
        .unwrap();
    let commit = bytes(&add).unwrap();
    let got = w.laptop.account.process(&w.laptop.p, &commit, sample(T));
    if new_watch {
        let refused = AdmissionReason::KeyNotInRoster;
        assert_eq!(got, Err(CoreError::AdmissionDenied(refused)));
    } else {
        assert_eq!(got, Ok(vec![AccountEvent::DeviceAdded(phone)]));
        // The next Remove really takes it out.
        group.merge_pending_commit(&by.p).unwrap();
        let again = remove(by, &w.phone.device);
        let got = w.laptop.account.process(&w.laptop.p, &again, sample(T));
        assert_eq!(got, Ok(vec![AccountEvent::DeviceRemoved(phone)]));
        assert!(w.phone_is_out());
    }
}

/// A known limit: the group with Bob has no such exception. The laptop refuses the phone's change
/// from just before the removal. It names that group, and its own device group goes on.
#[test]
fn a_shared_group_has_no_exception_for_a_change_from_before() {
    let mut w = world();
    w.phone.update_space(&mut w.s, w.id).unwrap();
    w.laptop_removes_phone();
    w.tablet_takes_phone_out();
    let error = CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster);
    let got = w.laptop.sync(&mut w.s, sample(T));
    assert_eq!(got, Err(error.clone()));
    assert_eq!(w.laptop.group_errors, BTreeMap::from([(w.id.0, error)]));
    assert!(w.phone_is_out());
}

/// The new watch is on the newest list only. The removed phone can't take it out, although its
/// change would fit the list from before the watch. A dishonest server delivers the change.
#[test]
fn a_removed_phone_takes_out_no_listed_device() {
    let mut w = world();
    let watch = w.laptop.add_own_device(&mut w.s, sample(T));
    w.phone.sync(&mut w.s, sample(T)).unwrap();
    let change = remove(&w.phone, &watch.device);
    w.laptop_removes_phone();
    let got = w.laptop.account.process(&w.laptop.p, &change, sample(T));
    assert!(matches!(got, Err(CoreError::AdmissionDenied(_))));
    let members = w.laptop.account.member_devices();
    assert!(members.contains(&watch.device.id));
}

/// The removed phone and the new watch were never on a list together. So the phone can't bring
/// it in. The tablet can't either as long as the phone is still in the group.
#[test]
fn a_later_device_does_not_join_next_to_a_removed_phone() {
    let mut w = world();
    let watch = Device::generate(&w.phone.p, w.phone.device.account).unwrap();
    let package = watch.key_package(&w.phone.p).unwrap();
    let id = GroupId::from_slice(&w.group());
    let mut group = MlsGroup::load(w.phone.p.storage(), &id).unwrap().unwrap();
    let (by_phone, _, _) = group
        .add_members(
            &w.phone.p,
            w.phone.device.signer(),
            std::slice::from_ref(&package),
        )
        .unwrap();
    let mut group = MlsGroup::load(w.tablet.p.storage(), &id).unwrap().unwrap();
    let (by_tablet, _, _) = group
        .add_members(&w.tablet.p, w.tablet.device.signer(), &[package])
        .unwrap();
    w.laptop_removes_phone();
    let list = w.list_with(&watch, T);
    let crypto = w.laptop.p.crypto();
    let view = w.laptop.account.roster();
    view.apply(list, sample(T), crypto).unwrap();
    for add in [by_phone, by_tablet] {
        let commit = bytes(&add).unwrap();
        let got = w.laptop.account.process(&w.laptop.p, &commit, sample(T));
        let refused = AdmissionReason::KeyNotInRoster;
        assert_eq!(got, Err(CoreError::AdmissionDenied(refused)));
    }
}

/// The phone proposes a new key while it is listed, and the tablet's renewal includes that. The
/// laptop follows, whether it reads the proposal before or after it removes the phone.
#[test]
fn a_proposal_from_before_the_removal_is_kept_for_the_change_that_includes_it() {
    for read_first in [false, true] {
        let mut w = world();
        let epoch = w.laptop.account.epoch();
        let phone = w.phone.device.id;
        let proposal = w.phone.account.propose_leaf_update(&w.phone.p).unwrap();
        let tablet = &mut w.tablet;
        let got = tablet.account.process(&tablet.p, &proposal, sample(T));
        assert_eq!(got, Ok(vec![]));
        let change = tablet.account.self_update(&tablet.p, sample(T)).unwrap();
        if !read_first {
            w.laptop_removes_phone();
        }
        let got = w.laptop.account.process(&w.laptop.p, &proposal, sample(T));
        if read_first {
            assert_eq!(got, Ok(vec![]));
            w.laptop_removes_phone();
        } else {
            assert_eq!(got, Ok(vec![AccountEvent::IgnoredUnlisted(phone)]));
        }
        let got = w
            .laptop
            .account
            .process(&w.laptop.p, &change.commit, sample(T));
        assert_eq!(got, Ok(vec![]), "{read_first}");
        assert_eq!(w.laptop.account.epoch(), epoch + 1);
        let key = |c: &TestClient| c.account.current_history_key().unwrap().as_bytes().to_vec();
        assert_eq!(key(&w.laptop), key(&w.tablet));
        // The phone gains nothing: the next Remove still takes it out.
        let out = remove(&w.tablet, &w.phone.device);
        let got = w.laptop.account.process(&w.laptop.p, &out, sample(T));
        assert_eq!(got, Ok(vec![AccountEvent::DeviceRemoved(phone)]));
    }
}

/// Each device may have one proposal waiting. A removed phone's second one is dropped and doesn't
/// stop the laptop. The same from a listed phone is still an error.
#[test]
fn a_second_proposal_from_a_removed_phone_is_dropped() {
    for removed in [false, true] {
        let mut w = world();
        let phone = w.phone.device.id;
        let id = GroupId::from_slice(&w.group());
        let mut group = MlsGroup::load(w.phone.p.storage(), &id).unwrap().unwrap();
        let mut propose = || {
            let signer = w.phone.device.signer();
            let params = LeafNodeParameters::default();
            let made = group.propose_self_update(&w.phone.p, signer, params);
            bytes(&made.unwrap().0).unwrap()
        };
        let (first, second) = (propose(), propose());
        if removed {
            w.laptop_removes_phone();
        }
        let laptop = &mut w.laptop;
        let first = laptop.account.process(&laptop.p, &first, sample(T));
        let second = laptop.account.process(&laptop.p, &second, sample(T));
        let ignored = || Ok(vec![AccountEvent::IgnoredUnlisted(phone)]);
        if removed {
            assert_eq!([first, second], [ignored(), ignored()]);
        } else {
            assert_eq!([first, second], [Ok(vec![]), Err(CoreError::Codec)]);
        }
        // Only the first is kept, so a removed phone can't fill the laptop's memory.
        let held = MlsGroup::load(w.laptop.p.storage(), &id).unwrap().unwrap();
        assert_eq!(held.pending_proposals().count(), 1);
    }
}

/// The tablet is listed, so the laptop's renewal still includes the tablet's proposal.
#[test]
fn an_own_change_includes_a_listed_devices_proposal() {
    let mut w = world();
    let epoch = w.laptop.account.epoch();
    let id = GroupId::from_slice(&w.group());
    let tablet_key = |c: &TestClient| {
        let group = MlsGroup::load(c.p.storage(), &id).unwrap().unwrap();
        let me = w.tablet.device.public_key();
        let m = group.members().find(|m| m.signature_key == me).unwrap();
        m.encryption_key
    };
    let before = tablet_key(&w.laptop);
    let proposal = w.tablet.account.propose_leaf_update(&w.tablet.p).unwrap();
    let laptop = &mut w.laptop;
    laptop
        .account
        .process(&laptop.p, &proposal, sample(T))
        .unwrap();
    let own = laptop.account.self_update(&laptop.p, sample(T)).unwrap();
    // The tablet can only follow a change that includes its own proposal.
    let got = w
        .tablet
        .account
        .process(&w.tablet.p, &own.commit, sample(T));
    assert_eq!(got, Ok(vec![]));
    assert_eq!(w.tablet.account.epoch(), epoch + 1);
    let key = |c: &TestClient| c.account.current_history_key().unwrap().as_bytes().to_vec();
    assert_eq!(key(&w.laptop), key(&w.tablet));
    // The tablet's new key is in the group.
    assert_ne!(tablet_key(&w.laptop), before);
}

/// The removal waited 72 hours, so the laptop may renew its own keys while the phone is still in
/// the group. A proposal that the phone made before doesn't get into that renewal.
#[test]
fn an_own_change_leaves_out_a_removed_phones_proposal() {
    for proposed in [false, true] {
        let mut w = world();
        w.new_watch_removes_phone();
        let epoch = w.laptop.account.epoch();
        if proposed {
            let proposal = w.phone.account.propose_leaf_update(&w.phone.p).unwrap();
            for c in [&mut w.laptop, &mut w.tablet] {
                c.account.process(&c.p, &proposal, sample(T)).unwrap();
            }
        }
        let laptop = &mut w.laptop;
        let own = laptop.account.self_update(&laptop.p, sample(LATER));
        let own = own.unwrap().commit;
        let got = w.tablet.account.process(&w.tablet.p, &own, sample(LATER));
        assert_eq!(got, Ok(vec![]), "{proposed}");
        for c in [&w.laptop, &w.tablet] {
            assert_eq!(c.account.epoch(), epoch + 1);
            assert!(c.account.member_devices().contains(&w.phone.device.id));
        }
    }
}

/// A dishonest server holds back everything but what the removed phone sends. That doesn't keep
/// the laptop from warning that nothing new arrives.
#[test]
fn a_removed_phone_does_not_calm_the_freshness_warning() {
    for (removed, hello) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut w = world();
        let change = if hello {
            let phone = &mut w.phone;
            let at = sample(T + FRESHNESS_WARN_SECS - 1);
            phone.account.heartbeat(&phone.p, at).unwrap()
        } else {
            w.phone_renews()
        };
        if removed {
            w.laptop_removes_phone();
        }
        let later = sample(T + FRESHNESS_WARN_SECS - 1);
        w.laptop
            .account
            .process(&w.laptop.p, &change, later)
            .unwrap();
        let mut sink = VecSink::default();
        let at = sample(T + FRESHNESS_WARN_SECS);
        w.laptop.account.check_freshness(at, &mut sink);
        assert_eq!(!sink.0.is_empty(), removed, "{hello}");
    }
}

#[test]
fn errors_of_the_last_sync_are_forgotten() {
    let mut w = world();
    let old = CoreError::Codec;
    w.laptop.group_errors.insert(w.id.0, old);
    w.laptop.sync(&mut w.s, sample(T)).unwrap();
    assert!(w.laptop.group_errors.is_empty());
}

/// A device never gets a key back that it had before. Otherwise the tablet could take out the
/// phone's old place while the laptop already sees that key on the list again.
#[test]
fn a_device_never_returns_to_an_earlier_key() {
    let mut w = world();
    let old = w.phone.device.public_key().to_vec();
    let new = Device::generate(&w.phone.p, w.phone.device.account).unwrap();
    let crypto = w.phone.p.crypto();
    let sink = &mut VecSink::default();
    let (there, _) = w
        .phone
        .account
        .propose_key_rotation(new.public_key(), sample(T), crypto, sink)
        .unwrap();
    let mut back = there.roster.clone();
    back.version += 1;
    back.prev = there.hash(crypto).unwrap();
    back.removals.clear();
    for d in &mut back.devices {
        if d.device == w.phone.device.id {
            d.signature_key.clone_from(&old);
        }
    }
    let back = back.sign(new.signer(), SignerKind::Device).unwrap();
    let view = w.laptop.account.roster();
    view.apply(there, sample(T), crypto).unwrap();
    let got = view.apply(back, sample(T), crypto);
    assert_eq!(got, Err(CoreError::DeviceIdReused));
}

/// The phone's removal waited 72 hours, and then a new device joined while the phone was still in
/// the group. The two were never on a list together, so the phone's renewal fits none.
#[test]
fn a_removed_phone_does_not_renew_next_to_a_later_device() {
    let mut w = world();
    w.new_watch_removes_phone();
    let late = Device::generate(&w.laptop.p, w.laptop.device.account).unwrap();
    w.laptop.account.roster().effective(sample(LATER));
    let list = w.list_with(&late, LATER);
    let crypto = w.laptop.p.crypto();
    let view = w.laptop.account.roster();
    view.apply(list, sample(LATER), crypto).unwrap();
    let view = view.clone();
    let id = GroupId::from_slice(&w.group());
    let load = |c: &TestClient| MlsGroup::load(c.p.storage(), &id).unwrap().unwrap();
    let package = late.key_package(&w.laptop.p).unwrap();
    let (add, _, _) = load(&w.tablet)
        .add_members(&w.tablet.p, w.tablet.device.signer(), &[package])
        .unwrap();
    let add = bytes(&add).unwrap();
    *w.phone.account.roster() = view;
    for c in [&mut w.laptop, &mut w.phone] {
        let got = c.account.process(&c.p, &add, sample(LATER));
        assert_eq!(got, Ok(vec![AccountEvent::DeviceAdded(late.id)]));
    }
    let signer = w.phone.device.signer();
    let renewal = load(&w.phone)
        .self_update(&w.phone.p, signer, LeafNodeParameters::default())
        .unwrap();
    let renewal = bytes(renewal.commit()).unwrap();
    let got = w
        .laptop
        .account
        .process(&w.laptop.p, &renewal, sample(LATER));
    let refused = AdmissionReason::KeyNotInRoster;
    assert_eq!(got, Err(CoreError::AdmissionDenied(refused)));
}

/// The laptop's list changed twice since the phone renewed its keys: it removed the phone and
/// added a watch. It still follows the renewal, which fits the list from before both.
#[test]
fn a_change_from_before_two_lists_is_followed() {
    let mut w = world();
    let epoch = w.laptop.account.epoch();
    let change = w.phone_renews();
    w.laptop_removes_phone();
    let late = Device::generate(&w.laptop.p, w.laptop.device.account).unwrap();
    let list = w.list_with(&late, T);
    let crypto = w.laptop.p.crypto();
    let view = w.laptop.account.roster();
    view.apply(list, sample(T), crypto).unwrap();
    let got = w.laptop.account.process(&w.laptop.p, &change, sample(T));
    assert_eq!(got, Ok(vec![]));
    assert_eq!(w.laptop.account.epoch(), epoch + 1);
}

/// The server has no list for this account, so nobody can be on it.
#[test]
fn the_server_takes_nothing_for_an_unknown_account() {
    let mut s = HonestServer::default();
    let p = openmls_libcrux_crypto::Provider::default();
    let device = Device::generate(&p, AccountId([9; 32])).unwrap();
    assert_eq!(s.post_as(&Login::from(&device), [7; 32], vec![1]), OUT);
}

/// From unlisted-commit's joint tests: the phone's renewal comes first, so the laptop's first
/// attempt yields, and its second takes the phone out.
#[test]
fn the_second_attempt_takes_the_phone_out() {
    for staged_first in [false, true] {
        let mut w = world();
        let change = w.phone_renews();
        w.laptop_removes_phone();
        let group = w.group();
        let lost = staged_first.then(|| {
            let commit = w
                .laptop
                .account
                .stage_device_removals(&w.laptop.p, sample(T));
            commit.unwrap().unwrap()
        });
        w.s.post(group, change);
        if let Some(lost) = lost {
            w.s.post(group, lost);
        }
        assert!(!w
            .laptop
            .take_out_removed_devices(&mut w.s, sample(T))
            .unwrap());
        w.laptop.sync(&mut w.s, sample(T)).unwrap();
        assert!(!w.phone_is_out());
        assert!(w
            .laptop
            .take_out_removed_devices(&mut w.s, sample(T))
            .unwrap());
        assert!(w.phone_is_out());
        w.tablet.sync(&mut w.s, sample(T)).unwrap();
        assert_eq!(w.tablet.account.epoch(), w.laptop.account.epoch());
    }
}

/// A commit from the removed phone is refused at the login, whatever its epoch.
#[test]
fn a_removed_devices_commit_is_refused_before_its_epoch_counts() {
    let mut w = world();
    let change = w.phone_renews();
    let epoch = w.laptop.account.epoch();
    w.laptop_removes_phone();
    let (phone, group) = (Login::from(&w.phone.device), w.group());
    let refused = w.s.post_commit_as(&phone, group, epoch, change.clone());
    assert_eq!(refused, Err(PublishRefusal::NotOnList));
    // The refusal didn't use up the epoch: a listed device still gets it.
    let tablet = Login::from(&w.tablet.device);
    let won = w.s.post_commit_as(&tablet, group, epoch, change);
    assert!(matches!(won, Ok(Some(_))));
}

/// A listed device gets an epoch once. A second commit for the same epoch gets nothing.
#[test]
fn a_second_commit_for_the_same_epoch_gets_nothing() {
    let mut w = world();
    let change = w.phone_renews();
    let epoch = w.laptop.account.epoch();
    let (tablet, group) = (Login::from(&w.tablet.device), w.group());
    let first = w.s.post_commit_as(&tablet, group, epoch, change.clone());
    assert!(matches!(first, Ok(Some(_))));
    let second = w.s.post_commit_as(&tablet, group, epoch, change);
    assert_eq!(second, Ok(None));
}
