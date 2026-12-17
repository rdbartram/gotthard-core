//! A group's origin and the target of an upgrade are chosen by whoever makes the group.
use super::*;
use crate::authorship::{SpaceAuthorDirectory, SpaceMembershipInterval};
use crate::item::SealedItem;

fn plain(pair: &Pair) -> Extensions<GroupContext> {
    pair.bob.extensions().clone()
}

/// B removes A again after an invitation that A refused.
pub(super) fn undo_invitation(pair: &mut Pair) {
    remove_a(pair);
    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
}

/// An attempt loses to an ordinary commit, the next one fails, and the device joins again
/// without having seen its removal. The older save stays explained.
#[test]
fn a_failed_retry_does_not_stop_saving_after_joining_again() {
    for denied in [false, true] {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let mut space = take_real(&mut pair);
        prepare_upgrade(&mut pair, &mut space);
        saves.save(&pair, &[&space]).unwrap();
        let mut dir = directory(&mut pair);
        let update = pair
            .receiver_space
            .self_update(&pair.b.p, &pair.b.device, &mut dir, NOW)
            .unwrap();
        space
            .process(&pair.a.p, &update.commit, &mut dir, NOW)
            .unwrap();
        pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
        let mut group = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
        let ext = lineage_extensions(&group, &pair.a.p);
        let refused = stage(
            &pair.a.p,
            if denied { &DENY } else { &ALLOW },
            MigrationHistory::space(&mut pair.account, &space).unwrap(),
            &mut group,
            &pair.a.device,
            GroupId::from_slice(&[85; 32]),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Err(CoreError::Codec),
        );
        assert_eq!(refused.err() == Some(CoreError::Codec), !denied);
        undo_invitation(&mut pair);
        delete_group(&pair, id);
        let mut again = join_real(&mut pair).unwrap();
        for _ in 0..2 {
            saves.save(&pair, &[&again]).unwrap();
        }
        saves.save(&pair, &[]).unwrap();
        saves.save(&pair, &[&again]).unwrap();
        again = saves.restart(&mut pair, &[id]).remove(&id).unwrap();
        prepare_upgrade(&mut pair, &mut again);
        saves.save(&pair, &[&again]).unwrap();
    }
}

/// A group with the ID of an upgraded space, but another origin, is refused before
/// anything is stored. The invitation's key package stays usable.
#[test]
fn a_group_with_another_origin_is_refused_before_it_is_stored() {
    for external in [false, true] {
        let (mut pair, id) = real_space();
        let first = plain(&pair);
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let space = take_real(&mut pair);
        let mut next = finish_real(&mut pair, space, SpaceId([86; 32]));
        delete_group(&pair, id);
        saves.save(&pair, &[&next]).unwrap();
        let tip = next.id();
        let removal = remove_a(&mut pair);
        pair.bob.merge_pending_commit(&pair.b.p).unwrap();
        let mut dir = directory(&mut pair);
        next.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
        delete_group(&pair, tip);
        saves.save(&pair, &[]).unwrap();

        let (made, welcome) = FalseGroup::invite_with(&mut pair, tip, 3, first);
        let refused = if external {
            let info = made
                .group
                .export_group_info(pair.b.p.crypto(), pair.b.device.signer(), true)
                .unwrap();
            let info = encode(&info).unwrap();
            Space::rejoin_external(&pair.a.p, &pair.a.device, &info, &mut dir, NOW).map(|_| ())
        } else {
            join(&mut pair, &welcome).map(|_| ())
        };
        assert_eq!(refused, Err(CoreError::SuccessorForkDetected));
        assert!(loaded(&pair.a.p, &[tip]).is_err());
        saves.save(&pair, &[]).unwrap();
        let real = join_real(&mut pair).unwrap();
        saves.save(&pair, &[&real]).unwrap();
        saves.restart(&mut pair, &[tip]);
    }
}

/// A remaining limit. A stored group hides what is wrong with an invitation for its ID. If
/// the app deletes an upgraded space first and the invitation is then refused, only the last
/// save helps.
#[test]
fn a_space_deleted_for_a_refused_invitation_comes_back_from_the_last_save() {
    let (mut pair, id) = real_space();
    let first = plain(&pair);
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let space = take_real(&mut pair);
    let next = finish_real(&mut pair, space, SpaceId([86; 32]));
    let tip = next.id();
    delete_group(&pair, id);
    saves.save(&pair, &[&next]).unwrap();
    let (_, welcome) = FalseGroup::invite_with(&mut pair, tip, 3, first);
    // The held group is in the way. Nothing changes.
    assert!(matches!(join(&mut pair, &welcome), Err(CoreError::Mls(_))));
    saves.save(&pair, &[&next]).unwrap();
    delete_group(&pair, tip);
    assert_eq!(
        join(&mut pair, &welcome).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert_eq!(saves.save(&pair, &[]), Err(CoreError::Codec));
    let mut next = saves.restart(&mut pair, &[tip]).remove(&tip).unwrap();
    prepare_upgrade(&mut pair, &mut next);
    saves.save(&pair, &[&next]).unwrap();
}

/// The limit above needs an upgraded space. Any other one can be left out of a save, also
/// with an open upgrade, or if the upgrade happened before this device joined.
#[test]
fn only_an_upgraded_space_must_be_in_every_save() {
    #[derive(Debug, PartialEq)]
    enum Space {
        Ordinary,
        Prepared,
        Accepted,
        JoinedAfterUpgrade,
    }
    for kind in [
        Space::Ordinary,
        Space::Prepared,
        Space::Accepted,
        Space::JoinedAfterUpgrade,
    ] {
        let (mut pair, mut id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let mut space = take_real(&mut pair);
        match kind {
            Space::Ordinary => {}
            Space::Prepared => prepare_upgrade(&mut pair, &mut space),
            Space::Accepted => {
                undo_invitation(&mut pair);
                delete_group(&pair, id);
                let (mut made, joined) = FalseGroup::join(&mut pair, id, 2);
                space = joined.unwrap();
                accept_upgrade(&mut pair, &mut made, &space);
            }
            Space::JoinedAfterUpgrade => {
                let next = finish_real(&mut pair, space, SpaceId([86; 32]));
                delete_group(&pair, id);
                id = next.id();
                undo_invitation(&mut pair);
                delete_group(&pair, id);
                // A new device that never saw the upgrade.
                *pair.account.lineage.lock().unwrap() = Default::default();
                pair.account.frozen_lineages.clear();
                space = join_real(&mut pair).unwrap();
            }
        }
        saves.save(&pair, &[&space]).unwrap();
        // A group can't descend from itself, so this invitation is always refused.
        let bad = lineage_extensions(&pair.bob, &pair.b.p);
        let (_, welcome) = FalseGroup::invite_with(&mut pair, id, 3, bad);
        delete_group(&pair, id);
        drop(space);
        assert!(join(&mut pair, &welcome).is_err());
        assert_eq!(saves.save(&pair, &[]), Ok(()), "{kind:?}");
        saves.restart(&mut pair, &[]);
        if kind != Space::Accepted {
            undo_invitation(&mut pair);
        }
        let real = join_real(&mut pair).unwrap();
        saves.save(&pair, &[&real]).unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum Known {
    Held,
    Ended,
    Upgraded,
}

/// Someone upgrades an unrelated group to the ID of a space this device knows.
#[test]
fn an_upgrade_to_a_known_space_is_refused_and_the_real_one_stays_usable() {
    for known in [Known::Held, Known::Ended, Known::Upgraded] {
        let (mut pair, mut id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let mut space = take_real(&mut pair);
        if let Known::Upgraded = known {
            space = finish_real(&mut pair, space, SpaceId([86; 32]));
            delete_group(&pair, id);
            id = space.id();
        }
        saves.save(&pair, &[&space]).unwrap();
        match known {
            // The app has deleted the group, so only the record in memory is left.
            Known::Held => undo_invitation(&mut pair),
            _ => {
                let removal = remove_a(&mut pair);
                pair.bob.merge_pending_commit(&pair.b.p).unwrap();
                let mut dir = directory(&mut pair);
                space.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
            }
        }
        delete_group(&pair, id);
        saves.save(&pair, &[]).unwrap();

        let (mut made, joined) = FalseGroup::join(&mut pair, SpaceId([50; 32]), 2);
        let other = joined.unwrap();
        let (message, _) = propose_upgrade(&mut pair, &mut made, id);
        let refused = receive_upgrade(&mut pair, &other, &message);
        assert_eq!(refused.err(), Some(CoreError::SuccessorForkDetected));
        saves.save(&pair, &[&other]).unwrap();
        let real = join_real(&mut pair).unwrap();
        saves.save(&pair, &[&real, &other]).unwrap();
        let mut spaces = saves.restart(&mut pair, &[id, other.id()]);
        let mut real = spaces.remove(&id).unwrap();
        prepare_upgrade(&mut pair, &mut real);
        saves.save(&pair, &[&real, &other]).unwrap();
    }
}

/// Nor can an upgrade lead back to a space that was already replaced.
#[test]
fn an_upgrade_to_a_replaced_space_is_refused() {
    let (mut pair, id) = real_space();
    let first = plain(&pair);
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let space = take_real(&mut pair);
    let next = finish_real(&mut pair, space, SpaceId([86; 32]));
    delete_group(&pair, id);
    let (mut made, welcome) = FalseGroup::invite_with(&mut pair, SpaceId([50; 32]), 2, first);
    let other = join(&mut pair, &welcome).unwrap();
    let (message, _) = propose_upgrade(&mut pair, &mut made, id);
    let refused = receive_upgrade(&mut pair, &other, &message);
    assert_eq!(refused.err(), Some(CoreError::SuccessorForkDetected));
    saves.save(&pair, &[&next, &other]).unwrap();
}

/// The device doesn't prepare such an upgrade itself either.
#[test]
fn preparing_an_upgrade_to_a_known_space_is_refused() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let mut space = take_real(&mut pair);
    let removal = remove_a(&mut pair);
    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
    let mut dir = directory(&mut pair);
    space.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
    delete_group(&pair, id);
    let (_, joined) = FalseGroup::join(&mut pair, SpaceId([50; 32]), 2);
    let other = joined.unwrap();
    let mut group = loaded(&pair.a.p, &[other.id()]).unwrap().pop().unwrap();
    let ext = lineage_extensions(&group, &pair.a.p);
    let refused = stage(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, &other).unwrap(),
        &mut group,
        &pair.a.device,
        GroupId::from_slice(&id.0),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    );
    assert_eq!(refused.err(), Some(CoreError::SuccessorForkDetected));
    saves.save(&pair, &[&other]).unwrap();
}

/// Once an upgrade targeting `id` is accepted, its reservation refuses an ordinary
/// join under `id`; even if a group under `id` were somehow held or ended, `resume`
/// still refuses to take its place.
#[test]
fn an_accepted_upgrade_cannot_take_the_place_of_a_space_joined_meanwhile() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    take_real(&mut pair);
    undo_invitation(&mut pair);
    delete_group(&pair, id);
    // A new device doesn't know the space yet.
    *pair.account.lineage.lock().unwrap() = Default::default();
    let (mut made, joined) = FalseGroup::join(&mut pair, SpaceId([50; 32]), 2);
    let other = joined.unwrap();
    let (message, theirs) = propose_upgrade(&mut pair, &mut made, id);
    let mut pending = receive_upgrade(&mut pair, &other, &message).unwrap();
    let welcome = build_upgrade(&mut pair, &mut made, &theirs);
    // The accepted upgrade reserves `id`, so joining the real space is refused.
    assert_eq!(
        join_real(&mut pair).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    undo_invitation(&mut pair);
    // Defense in depth: even without the reservation, `resume` checks `check_unknown`.
    pair.account
        .lineage
        .lock()
        .unwrap()
        .release_target(other.own());
    let mut real = join_real(&mut pair).unwrap();
    // While the real space is held, and after leaving it.
    assert!(pending.resume(&pair.a.p, &welcome, |_| Ok(())).is_err());
    saves.save(&pair, &[&real, &other]).unwrap();
    let removal = remove_a(&mut pair);
    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
    let mut dir = directory(&mut pair);
    real.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
    delete_group(&pair, id);
    let refused = pending.resume(&pair.a.p, &welcome, |_| Ok(()));
    assert_eq!(refused.err(), Some(CoreError::SuccessorForkDetected));
    assert!(loaded(&pair.a.p, &[id]).is_err());
    let real = join_real(&mut pair).unwrap();
    saves.save(&pair, &[&real, &other]).unwrap();
    saves.restart(&mut pair, &[id, other.id()]);
}

/// The same upgrade may be finished twice: by its committer after losing the new group, and by
/// a member after losing the last save.
#[test]
fn the_same_upgrade_can_be_finished_again() {
    let (mut pair, _) = real_space();
    let target = SpaceId([86; 32]);
    let (committer, _) = pair.suspend(&GroupId::from_slice(&target.0));
    pair.build(&committer).unwrap();
    delete_group(&pair, target);
    pair.build(&committer).unwrap();

    let (mut pair, _) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let (mut made, joined) = FalseGroup::join(&mut pair, SpaceId([50; 32]), 2);
    let space = joined.unwrap();
    let (message, theirs) = propose_upgrade(&mut pair, &mut made, target);
    receive_upgrade(&mut pair, &space, &message).unwrap();
    let welcome = build_upgrade(&mut pair, &mut made, &theirs);
    let id = space.id();
    saves.save(&pair, &[&space]).unwrap();
    for _ in 0..2 {
        saves.restart(&mut pair, &[id]);
        let group = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
        let mut pending = Pending::from_suspended(&pair.account, &group).unwrap();
        pending
            .resume(&pair.a.p, &welcome, |_| Ok(()))
            .unwrap()
            .unwrap();
    }
    let next = wrap(&pair.a, target);
    delete_group(&pair, id);
    saves.save(&pair, &[&next]).unwrap();
}

/// A remaining limit until the ID of an upgraded space is calculated from its origin. A
/// false group can take the ID of a space this device doesn't know yet.
#[test]
fn an_upgrade_to_an_unknown_real_space_closes_it() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let space = take_real(&mut pair);
    saves.save(&pair, &[&space]).unwrap();
    // The app drops the space without a removal. After a restart nothing is left of it.
    undo_invitation(&mut pair);
    delete_group(&pair, id);
    drop(space);
    saves.save(&pair, &[]).unwrap();
    saves.restart(&mut pair, &[]);
    let (mut made, joined) = FalseGroup::join(&mut pair, SpaceId([50; 32]), 2);
    let space = joined.unwrap();
    let (message, theirs) = propose_upgrade(&mut pair, &mut made, id);
    let mut pending = receive_upgrade(&mut pair, &space, &message).unwrap();
    let welcome = build_upgrade(&mut pair, &mut made, &theirs);
    pending
        .resume(&pair.a.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let mut next = wrap(&pair.a, id);
    saves.save(&pair, &[&next]).unwrap();
    made.remove(&mut pair, &mut next);
    delete_group(&pair, id);
    saves.save(&pair, &[]).unwrap();
    let real = join_real(&mut pair);
    assert_eq!(real.err(), Some(CoreError::SuccessorForkDetected));
    saves.save(&pair, &[]).unwrap();
}

/// The person was offline during a real upgrade and receives an invitation to the
/// successor. For a direct successor, an active predecessor must upgrade first and an
/// accepted upgrade reserves the target; for a deeper ancestor (two hops ahead), the
/// device joins the new space and the old one stays behind, readable and saved.
#[test]
fn a_space_left_behind_by_a_missed_upgrade_stays_readable() {
    let mut failed = Vec::new();
    for waiting in [false, true] {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let item = publish(&pair).item;
        let mut history = crate::history::HistoryChain::new();
        history.insert(pair.sender_space.current_history_key().unwrap().clone());
        let space = take_real(&mut pair);
        saves.save(&pair, &[&space]).unwrap();

        // Here the "false" group is the real one, seen from B's device.
        let p = std::mem::replace(&mut pair.b.p, Provider::new().unwrap());
        let group = loaded(&p, &[id]).unwrap().pop().unwrap();
        let mut made = FalseGroup { p, group };
        let tip = SpaceId([86; 32]);
        let (message, theirs) = propose_upgrade(&mut pair, &mut made, tip);
        let _pending = waiting.then(|| receive_upgrade(&mut pair, &space, &message).unwrap());
        let _welcome = build_upgrade(&mut pair, &mut made, &theirs);
        std::mem::swap(&mut pair.b.p, &mut made.p);
        std::mem::swap(&mut pair.bob, &mut made.group);
        undo_invitation(&mut pair);
        let expected = if waiting {
            CoreError::SuccessorForkDetected
        } else {
            CoreError::PredecessorUpgradePending { space: id }
        };
        assert_eq!(join_real(&mut pair).err(), Some(expected));
        if let Err(e) = open(&mut pair, &[&space], id, &item, &history) {
            failed.push((waiting, false, "before restart", e));
        }
        saves.save(&pair, &[&space]).unwrap();
        let restored = saves.restart(&mut pair, &[id]);
        let held: Vec<_> = restored.values().collect();
        if let Err(e) = open(&mut pair, &held, id, &item, &history) {
            failed.push((waiting, false, "after restart", e));
        }
        saves.save(&pair, &held).unwrap();
    }
    // Two hops ahead (`id -> mid -> tip`): `id` is a deeper ancestor, so joining `tip`
    // succeeds while `id` stays behind without a link, readable and saved.
    for removed in [false, true] {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let item = publish(&pair).item;
        let mut history = crate::history::HistoryChain::new();
        history.insert(pair.sender_space.current_history_key().unwrap().clone());
        let space = take_real(&mut pair);
        saves.save(&pair, &[&space]).unwrap();

        let p = std::mem::replace(&mut pair.b.p, Provider::new().unwrap());
        let group = loaded(&p, &[id]).unwrap().pop().unwrap();
        let mut made = FalseGroup { p, group };
        let mid = SpaceId([86; 32]);
        let (_, theirs) = propose_upgrade(&mut pair, &mut made, mid);
        build_upgrade(&mut pair, &mut made, &theirs);
        let tip = SpaceId([87; 32]);
        let (_, theirs) = propose_upgrade(&mut pair, &mut made, tip);
        build_upgrade(&mut pair, &mut made, &theirs);
        std::mem::swap(&mut pair.b.p, &mut made.p);
        std::mem::swap(&mut pair.bob, &mut made.group);
        undo_invitation(&mut pair);
        let mut next = join_real(&mut pair).unwrap();
        assert_eq!(next.id(), tip);
        saves.save(&pair, &[&space, &next]).unwrap();
        let mut held = vec![&space];
        if removed {
            let removal = remove_a(&mut pair);
            pair.bob.merge_pending_commit(&pair.b.p).unwrap();
            let mut dir = directory(&mut pair);
            next.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
            delete_group(&pair, tip);
        } else {
            held.push(&next);
        }
        if let Err(e) = open(&mut pair, &held, id, &item, &history) {
            failed.push((false, removed, "before restart (2-hop)", e));
        }
        saves.save(&pair, &held).unwrap();
        let ids: Vec<_> = held.iter().map(|s| s.id()).collect();
        let restored = saves.restart(&mut pair, &ids);
        held = restored.values().collect();
        if let Err(e) = open(&mut pair, &held, id, &item, &history) {
            failed.push((false, removed, "after restart (2-hop)", e));
        }
        saves.save(&pair, &held).unwrap();
    }
    assert!(failed.is_empty(), "{failed:?}");
}

fn open(
    pair: &mut Pair,
    held: &[&Space],
    id: SpaceId,
    item: &SealedItem,
    history: &crate::history::HistoryChain,
) -> Result<(), CoreError> {
    let account = pair.a.device.account;
    let membership = [SpaceMembershipInterval {
        space: id,
        account,
        first_epoch: 0,
        last_epoch: REAL,
    }];
    let authority = pair.account.content_read_authority(held.iter().copied())?;
    let mut dir = SpaceAuthorDirectory {
        rosters: pair.receiver_account.roster(),
        membership: &membership,
    }
    .for_content(authority);
    let opened = item::open_item_with_ref(
        item,
        &item.trusted_ref(),
        history,
        &mut dir,
        NOW,
        pair.a.p.crypto(),
        &mut VecSink::default(),
    )?;
    assert_eq!(opened.as_slice(), b"item");
    Ok(())
}
