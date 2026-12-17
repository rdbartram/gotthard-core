//! Taking removed devices out of the account group, with a server in between.
use super::*;
use crate::{sample, HonestServer};
use gotthard_core::roster::{ServerTime, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS};

const T: u64 = 10_000;
/// Every device is established, so a removal needs no wait.
const READY: u64 = T + NEW_DEVICE_COOL_OFF_SECS;

struct Home {
    s: HonestServer,
    laptop: TestClient,
    phone: TestClient,
    tablet: TestClient,
    code: RecoveryCode,
}

fn home() -> Home {
    let mut s = HonestServer::default();
    let (mut laptop, code) = TestClient::first_device(&mut s, sample(T));
    let mut phone = laptop.add_own_device(&mut s, sample(T));
    let tablet = laptop.add_own_device(&mut s, sample(T));
    phone.sync(&mut s, sample(T)).unwrap();
    s.set_server_time(ServerTime(READY));
    Home {
        s,
        laptop,
        phone,
        tablet,
        code,
    }
}

#[test]
fn any_device_takes_the_phone_out_once() {
    let mut h = home();
    let (now, epoch) = (sample(READY), h.laptop.account.epoch());
    let phone = h.phone.device.id;
    h.laptop.revoke_device(&mut h.s, phone, now).unwrap();
    let took_out = h.laptop.take_out_removed_devices(&mut h.s, now);
    assert_eq!(took_out, Ok(true));
    assert_eq!(h.laptop.account.epoch(), epoch + 1);
    assert!(h.laptop.account.members_match_roster(now));
    // The tablet first has to take over what the laptop did.
    let too_early = h.tablet.take_out_removed_devices(&mut h.s, now);
    assert_eq!(too_early, Ok(false));
    let events = h.tablet.sync(&mut h.s, now).unwrap();
    assert!(events.contains(&"DeviceRemoved".to_owned()));
    assert_eq!(h.tablet.account.epoch(), epoch + 1);
    // Once is enough.
    for device in [&mut h.laptop, &mut h.tablet] {
        let again = device.take_out_removed_devices(&mut h.s, now);
        assert_eq!(again, Ok(false));
    }
    // The phone never gets the new keys, and it doesn't change the group.
    let _ = h.phone.sync(&mut h.s, now);
    let newest = h.phone.account.current_history_key().map(|k| k.epoch);
    assert!(newest.is_none_or(|newest| newest <= epoch));
    assert!(h.phone.take_out_removed_devices(&mut h.s, now) != Ok(true));
    h.laptop.sync(&mut h.s, now).unwrap();
    assert_eq!(h.laptop.account.epoch(), epoch + 1);
}

/// The printed code opens the copies from after the change, and the history before it.
#[test]
fn the_code_still_works_after_the_change() {
    let mut h = home();
    let space = h.laptop.create_space(&mut h.s, SpaceRule::default());
    let item = h.laptop.post_item(&mut h.s, space, b"before");
    let now = sample(READY);
    let phone = h.phone.device.id;
    h.laptop.revoke_device(&mut h.s, phone, now).unwrap();
    assert_eq!(h.laptop.take_out_removed_devices(&mut h.s, now), Ok(true));
    let (account, at) = (h.laptop.device.account, READY + 10);
    let done = sample(at + RECOVERY_DELAY_SECS);
    let (mut new, _) = TestClient::recover(&mut h.s, &h.code, account, sample(at), done).unwrap();
    // The recovery also waits once more before the old history opens.
    let settled = sample(at + 2 * RECOVERY_DELAY_SECS);
    for now in [done, settled] {
        new.sync(&mut h.s, now).unwrap();
    }
    assert_eq!(new.read_item(&mut h.s, space, item).unwrap(), b"before");
}
