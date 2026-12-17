//! Known fault: a device that pairs after a removal fails with `AuthorNotCovered`. A joining
//! device walks the history with a bare `RosterView`, which never supplies removal proofs, so an
//! edge that only the removed device wrapped can't be checked. These tests stay ignored until
//! that is fixed.
use super::*;
use crate::{sample, HonestServer};
use gotthard_core::history::{wrap, HistoryKey};
use gotthard_core::roster::NEW_DEVICE_COOL_OFF_SECS;
use openmls::prelude::{GroupId, MlsGroup};

const T0: u64 = 1_000;
const T: u64 = T0 + NEW_DEVICE_COOL_OFF_SECS + 1;

/// Phone first, then laptop and tablet, all synced past the new-device cool-off.
fn three_devices() -> (HonestServer, TestClient, TestClient, TestClient) {
    let mut s = HonestServer::default();
    s.set_server_time(ServerTime(T0));
    let (mut phone, _) = TestClient::first_device(&mut s, sample(T0));
    let mut laptop = phone.add_own_device(&mut s, sample(T0));
    laptop.sync(&mut s, sample(T0)).unwrap();
    let mut tablet = phone.add_own_device(&mut s, sample(T0));
    for at in [T0, T] {
        s.set_server_time(ServerTime(at));
        for c in [&mut phone, &mut laptop, &mut tablet] {
            c.sync(&mut s, sample(at)).unwrap();
        }
    }
    (s, phone, laptop, tablet)
}

fn pairing_works(s: &mut HonestServer, laptop: &mut TestClient, phone: &TestClient) {
    assert!(!laptop.account.member_devices().contains(&phone.device.id));
    let paired = laptop.try_add_own_device(s, sample(T));
    assert!(paired.is_ok(), "pairing failed: {:?}", paired.err());
}

/// The tablet commits the MLS Remove from its own group state and uploads its own wrap for that
/// edge, as an honest committer does.
#[test]
#[ignore = "known fault: a joining device gets no removal proofs; see list"]
fn pairing_after_a_wrapped_removal() {
    let (mut s, phone, mut laptop, tablet) = three_devices();
    laptop
        .revoke_device(&mut s, phone.device.id, sample(T))
        .unwrap();
    let account = tablet.account.id();
    let crypto = tablet.p.crypto();
    let mut group = MlsGroup::load(tablet.p.storage(), &GroupId::from_slice(&account.0))
        .unwrap()
        .unwrap();
    let older = HistoryKey::current(&group, account, crypto).unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == phone.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = group
        .remove_members(&tablet.p, tablet.device.signer(), &[leaf])
        .unwrap();
    group.merge_pending_commit(&tablet.p).unwrap();
    let newer = HistoryKey::current(&group, account, crypto).unwrap();
    let w = wrap(
        &older,
        &newer,
        &tablet.p,
        tablet.device.signer(),
        tablet.account.author_ref(),
    )
    .unwrap();
    let wire = bytes(&w).unwrap();
    s.put_blob(
        wrap_blob_key(account, w.to_epoch, &wire, crypto).unwrap(),
        wire,
    );
    s.post(account.0, bytes(&commit).unwrap());
    laptop.sync(&mut s, sample(T)).unwrap();
    pairing_works(&mut s, &mut laptop, &phone);
}

/// The laptop takes the phone out itself, with its own wrap, through the client API.
#[test]
#[ignore = "known fault: a joining device gets no removal proofs; see list"]
fn pairing_after_the_laptops_own_take_out() {
    let (mut s, phone, mut laptop, mut tablet) = three_devices();
    laptop
        .revoke_device(&mut s, phone.device.id, sample(T))
        .unwrap();
    laptop.sync(&mut s, sample(T)).unwrap();
    assert_eq!(laptop.take_out_removed_devices(&mut s, sample(T)), Ok(true));
    tablet.sync(&mut s, sample(T)).unwrap();
    laptop.sync(&mut s, sample(T)).unwrap();
    pairing_works(&mut s, &mut laptop, &phone);
}
