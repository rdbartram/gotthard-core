//! The owner's updated laptop talks to a server that isn't updated yet (spec/02, Late changes).
use gotthard_core::{
    roster::{ServerTime, RECOVERY_DELAY_SECS},
    CoreError, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, DeliveryServer, HonestServer, TestClient};

const T: u64 = 100_000;
const LATER: u64 = T + 10 * 86_400;

fn outdated(s: &mut HonestServer) {
    s.set_roster_format(Some(PROTOCOL_VERSION - 1));
}

/// The error names the laptop's own format. Neither side keeps a part of the change, and the
/// same step works once the server is updated.
#[test]
fn an_outdated_server_gives_a_clear_error_and_nothing_is_half_done() {
    let refused = Some(CoreError::UnsupportedVersion(PROTOCOL_VERSION));
    let mut s = HonestServer::default();
    s.set_server_time(ServerTime(T));
    outdated(&mut s);
    assert_eq!(
        TestClient::try_first_device(&mut s, sample(T)).err(),
        refused
    );
    assert!(s.all_stored_bytes().is_empty());
    s.set_roster_format(None);
    let (mut laptop, code) = TestClient::first_device(&mut s, sample(T));
    let phone = laptop.add_own_device(&mut s, sample(T));

    s.set_server_time(ServerTime(LATER));
    laptop.sync(&mut s, sample(LATER)).unwrap();
    outdated(&mut s);
    let stored = s.all_stored_bytes();
    let saved = |c: &TestClient| {
        let snapshot = c.account.snapshot(Vec::new()).unwrap();
        (snapshot.sections.clone(), c.account.epoch())
    };
    let before = saved(&laptop);
    assert_eq!(
        laptop.try_add_own_device(&mut s, sample(LATER)).err(),
        refused
    );
    assert_eq!(
        laptop
            .revoke_device(&mut s, phone.device.id, sample(LATER))
            .err(),
        refused
    );
    let account = laptop.device.account;
    let now = sample(LATER);
    assert_eq!(
        TestClient::recover(&mut s, &code, account, now, now).err(),
        refused
    );
    // The app asks for the format before anything else, even before it uses the code.
    let (_, wrong) = TestClient::first_device(&mut HonestServer::default(), now);
    assert_eq!(
        TestClient::recover(&mut s, &wrong, account, now, now).err(),
        refused
    );
    assert_eq!(s.all_stored_bytes(), stored);
    assert!(saved(&laptop) == before);

    s.set_roster_format(None);
    let mut tablet = laptop
        .try_add_own_device(&mut s, sample(LATER))
        .unwrap_or_else(|e| panic!("{e:?}"));
    tablet.sync(&mut s, sample(LATER)).unwrap();
    laptop
        .revoke_device(&mut s, phone.device.id, sample(LATER))
        .unwrap();
    // A removal waits 72 hours.
    let end = LATER + RECOVERY_DELAY_SECS;
    s.set_server_time(ServerTime(end));
    laptop.sync(&mut s, sample(end)).unwrap();
    let now = laptop.account.roster().effective(sample(end)).clone();
    assert!(now.devices.iter().any(|d| d.device == tablet.device.id));
    assert!(now.devices.iter().all(|d| d.device != phone.device.id));
}
