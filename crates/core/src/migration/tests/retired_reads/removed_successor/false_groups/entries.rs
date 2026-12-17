//! An entry belongs to the membership it was made or read in, not to the space ID.
use super::*;
use crate::authorship::{
    AuthorDirectory, AuthorRef, AuthorStatus, SpaceAuthorDirectory, SpaceMembershipInterval,
};
use crate::history::{HistoryChain, HistoryKey};
use openmls_traits::crypto::OpenMlsCrypto;

/// B's device, listed or lost without a removal seal.
struct BobRoster {
    key: Vec<u8>,
    lost: bool,
}

impl AuthorDirectory for BobRoster {
    fn status(
        &mut self,
        _: AccountId,
        _: crate::DeviceId,
        _: u64,
        _: crate::clock::TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn crate::SecurityEventSink,
    ) -> AuthorStatus {
        let pk = self.key.clone();
        if self.lost {
            AuthorStatus::Removed { pk, seal: None }
        } else {
            AuthorStatus::Listed(pk)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Late {
    Nothing,
    Post,
    Read,
    Held,
}

/// A queue still holds something from the false group when the device is in the real space.
#[test]
fn late_entries_of_the_first_group_do_not_stop_saving() {
    let mut failed = Vec::new();
    for late in [Late::Nothing, Late::Post, Late::Read, Late::Held] {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        saves.save(&pair, &[&pair.sender_space]).unwrap();
        leave_real(&mut pair, id);
        let (mut made, joined) = FalseGroup::join(&mut pair, id, 20);
        let mut old = joined.unwrap();
        let key = old.current_history_key().unwrap().clone();
        let bob = pair.b.device.account;
        let interval = [SpaceMembershipInterval::at_group_epoch(old.mls_group(), bob).unwrap()];
        let theirs = HistoryKey::current(&made.group, id, made.p.crypto()).unwrap();
        let item = crate::item::seal_item(
            &theirs,
            ItemId([7; 16]),
            1,
            ContentType::File,
            b"theirs",
            pair.b.device.signer(),
            AuthorRef {
                account: bob,
                device: pair.b.device.id,
                roster_version: 1,
            },
            &made.p,
        )
        .unwrap();
        made.remove(&mut pair, &mut old);
        delete_group(&pair, id);
        let real = join_real(&mut pair).unwrap();
        let mut events = crate::VecSink::default();
        let mut rosters = BobRoster {
            key: pair.b.device.public_key().to_vec(),
            lost: late == Late::Held,
        };
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut rosters,
            membership: &interval,
        }
        .for_content(pair.account.content_read_authority([&real]).unwrap());
        let mut chain = HistoryChain::new();
        chain.insert(key.clone());
        match late {
            Late::Nothing => {}
            Late::Post => {
                pair.account
                    .seal_item(&key, ItemId([8; 16]), 1, ContentType::File, b"x", &pair.a.p)
                    .unwrap();
            }
            Late::Read | Late::Held => {
                let opened = crate::item::open_item(
                    &item,
                    id,
                    ItemId([7; 16]),
                    &chain,
                    &mut dir,
                    NOW,
                    pair.a.p.crypto(),
                    &mut pair.account.lineage_sink(&mut events),
                );
                assert_eq!(opened.is_ok(), late == Late::Read, "{:?}", opened.err());
            }
        }
        if let Err(e) = saves.save(&pair, &[&real]) {
            failed.push((late, e));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Two devices with their real keys.
struct Keys(Vec<(AccountId, Vec<u8>)>);

impl AuthorDirectory for Keys {
    fn status(
        &mut self,
        account: AccountId,
        _: crate::DeviceId,
        _: u64,
        _: crate::clock::TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn crate::SecurityEventSink,
    ) -> AuthorStatus {
        let (_, key) = self.0.iter().find(|(id, _)| *id == account).unwrap();
        AuthorStatus::Listed(key.clone())
    }
}

/// A remaining limit. In a false group its maker can show this device posts under the real
/// space ID, in epochs the device never held: new ones of its own, and old ones that others
/// really wrote in the real space, if the maker had their key. It can't sign for others.
#[test]
fn a_false_group_can_replay_posts_but_not_forge_them() {
    let (mut pair, id) = real_space();
    let held = pair.sender_space.epoch();
    leave_real(&mut pair, id);
    let (mut made, joined) = FalseGroup::join(&mut pair, id, held + 2);
    let mut space = joined.unwrap();
    let first = space.current_history_key().unwrap().clone();
    let (carla, mut account) = crate::migration::tests::scoped_claims::person(66);
    let package = carla.device.key_package(&carla.p).unwrap();
    let mut dir = directory(&mut pair);
    let signer = pair.b.device.signer();
    let (commit, _, _) = made.group.add_members(&made.p, signer, &[package]).unwrap();
    made.group.merge_pending_commit(&made.p).unwrap();
    dir.insert(carla.device.account, account.roster().clone());
    space
        .process(&pair.a.p, &encode(&commit).unwrap(), &mut dir, NOW)
        .unwrap();

    let devices = [&pair.b.device, &carla.device];
    let keys = devices
        .map(|d| (d.account, d.public_key().to_vec()))
        .to_vec();
    let (mut rosters, mut again) = (Keys(keys.clone()), Keys(keys));
    // The maker decides who is in its group, and since when.
    let intervals = devices.map(|d| SpaceMembershipInterval {
        space: id,
        account: d.account,
        first_epoch: 0,
        last_epoch: space.epoch(),
    });
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut rosters,
        membership: &intervals,
    }
    .for_content(pair.account.content_read_authority([&space]).unwrap());
    let author = |device: &Device| AuthorRef {
        account: device.account,
        device: device.id,
        roster_version: 1,
    };
    let post = |key: &HistoryKey, by: &Device, named: &Device| {
        let (item, kind) = (ItemId([7; 16]), ContentType::File);
        crate::item::seal_item(
            key,
            item,
            1,
            kind,
            b"post",
            by.signer(),
            author(named),
            &made.p,
        )
        .unwrap()
    };

    // The device was removed at `held`, so it never had this key. B did.
    let real = HistoryKey::current(&pair.bob, id, pair.b.p.crypto()).unwrap();
    assert_eq!(real.epoch, held + 1);
    let wrap = crate::history::wrap(&real, &first, &made.p, signer, author(devices[0])).unwrap();
    let mut sink = crate::VecSink::default();
    let walked = crate::history::unwrap_chain(
        &first,
        &[wrap],
        real.epoch,
        pair.a.p.crypto(),
        &mut crate::history::WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut again,
                membership: &intervals,
            }
            .for_content(pair.account.content_read_authority([&space]).unwrap()),
            now: NOW,
            sink: &mut sink,
        },
    )
    .unwrap();
    let mut chain = HistoryChain::new();
    chain.insert(space.current_history_key().unwrap().clone());
    for key in walked {
        chain.insert(key);
    }

    let current = HistoryKey::current(&made.group, id, made.p.crypto()).unwrap();
    let [maker, other] = devices;
    let forged = Some(CoreError::AuthorSignatureInvalid);
    for (item, expected) in [
        (post(&current, maker, maker), None),
        (post(&current, maker, other), forged.clone()),
        (post(&real, other, other), None),
        (post(&real, maker, other), forged),
    ] {
        let opened = crate::item::open_item(
            &item,
            id,
            ItemId([7; 16]),
            &chain,
            &mut dir,
            NOW,
            pair.a.p.crypto(),
            &mut sink,
        );
        assert_eq!(opened.err(), expected);
    }
}
