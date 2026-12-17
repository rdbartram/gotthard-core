//! A removal must only end upgrades from the membership that ended. A second group with
//! the same ID and a lower epoch would let an old removal end a newer upgrade.
use super::*;
use crate::migration::tests::scoped_claims::group_with;

enum Attempt {
    None,
    Unsaved,
    Saved,
}

fn readmission(attempt: Attempt, restart: bool, later: bool) {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    for _ in 0..3 {
        let update = pair
            .receiver_space
            .self_update(&pair.b.p, &pair.b.device, &mut dir, NOW)
            .unwrap();
        pair.sender_space
            .process(&pair.a.p, &update.commit, &mut dir, NOW)
            .unwrap();
    }
    assert_eq!(pair.sender_space.epoch(), 4);
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    let target = GroupId::from_slice(&[85; 32]);
    if matches!(attempt, Attempt::Saved) {
        pair.propose(&target);
    }
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let first = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
        .unwrap();
    assert_eq!(first.holds_frozen(id), matches!(attempt, Attempt::Saved));
    let one = seal_export(&mut store, None, &first, &pair.a.p).unwrap();
    store.commit(1).unwrap();
    if restart {
        pair.sender_space = restart_a(&mut pair, &mut store, &one, &[id])
            .remove(&id)
            .unwrap();
        pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    }
    // A memory-only attempt must be staged after reopening the baseline.
    if matches!(attempt, Attempt::Unsaved) {
        pair.propose(&target);
    }
    let removal = remove_a(&mut pair);
    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
    assert!(!pair.sender_space.mls_group().is_active());
    loaded(&pair.a.p, &[id])
        .unwrap()
        .pop()
        .unwrap()
        .delete(pair.a.p.storage())
        .unwrap();

    let after = if later {
        pair.bob.merge_pending_commit(&pair.b.p).unwrap();
        let (_, welcome, _) = pair
            .bob
            .add_members(
                &pair.b.p,
                pair.b.device.signer(),
                &[pair.a.device.key_package(&pair.a.p).unwrap()],
            )
            .unwrap();
        pair.bob.merge_pending_commit(&pair.b.p).unwrap();
        let joined = Space::join(
            &pair.a.p,
            &pair.a.device,
            &encode(&welcome).unwrap(),
            &mut dir,
            NOW,
        )
        .unwrap();
        assert_eq!(joined.epoch(), 6);
        pair.account
            .snapshot_with_spaces(export_storage(&pair.a), &[&joined])
            .unwrap()
    } else {
        pair.bob.delete(pair.b.p.storage()).unwrap();
        let (other, welcome) = group_with(pair.alice.extensions().clone(), id, &pair.b, &[&pair.a]);
        assert_eq!(other.epoch().as_u64(), 1);
        // The old membership's attempt and removal have nothing to do with this group, nor
        // with the upgrade the device prepares in it.
        {
            let joined = Space::join(&pair.a.p, &pair.a.device, &welcome, &mut dir, NOW).unwrap();
            pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
            pair.sender_space = joined;
            if !restart {
                pair.propose(&target);
            }
            let after = pair
                .account
                .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
                .unwrap();
            assert_eq!(after.holds_frozen(id), !restart);
            let two = seal_export(&mut store, Some(&one), &after, &pair.a.p).unwrap();
            store.commit(2).unwrap();
            let spaces = restart_a(&mut pair, &mut store, &two, &[id]);
            assert_eq!(spaces[&id].epoch(), 1);
            assert_eq!(pair.account.frozen(id).is_some(), !restart);
            return;
        }
    };
    assert!(!after.holds_frozen(id));
    let two = seal_export(&mut store, Some(&one), &after, &pair.a.p).unwrap();
    store.commit(2).unwrap();
    let ids: &[SpaceId] = if later { &[id] } else { &[] };
    let spaces = restart_a(&mut pair, &mut store, &two, ids);
    assert_eq!(spaces.contains_key(&id), later);
    assert!(!pair.account.frozen(id).is_some());
}

#[test]
fn older_group_without_attempt_keeps_its_new_upgrade() {
    readmission(Attempt::None, false, false);
}

#[test]
fn older_group_without_attempt_after_restart() {
    readmission(Attempt::None, true, false);
}

#[test]
fn older_invitation_with_unsaved_attempt() {
    readmission(Attempt::Unsaved, false, false);
}

#[test]
fn older_invitation_with_unsaved_attempt_after_restart() {
    readmission(Attempt::Unsaved, true, false);
}

#[test]
fn older_invitation_with_saved_attempt() {
    readmission(Attempt::Saved, false, false);
}

#[test]
fn older_invitation_with_saved_attempt_after_restart() {
    readmission(Attempt::Saved, true, false);
}

#[test]
fn later_invitation_requires_live_space_in_save() {
    for restart in [false, true] {
        readmission(Attempt::Saved, restart, true);
    }
}

// The removal was saved, so after a restart its last epoch is unknown. Then no earlier
// upgrade attempt is left either, and the device can save and open the older group.
#[test]
fn older_group_after_a_saved_removal_and_a_restart_can_be_saved() {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    for _ in 0..3 {
        let update = pair
            .receiver_space
            .self_update(&pair.b.p, &pair.b.device, &mut dir, NOW)
            .unwrap();
        pair.sender_space
            .process(&pair.a.p, &update.commit, &mut dir, NOW)
            .unwrap();
    }
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    pair.propose(&GroupId::from_slice(&[85; 32]));
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let first = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
        .unwrap();
    let one = seal_export(&mut store, None, &first, &pair.a.p).unwrap();
    store.commit(1).unwrap();
    let removal = remove_a(&mut pair);
    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
    for p in [&pair.a.p, &pair.b.p] {
        let mut old = loaded(p, &[id]).unwrap().pop().unwrap();
        old.delete(p.storage()).unwrap();
    }
    let after = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    let two = seal_export(&mut store, Some(&one), &after, &pair.a.p).unwrap();
    store.commit(2).unwrap();
    assert!(restart_a(&mut pair, &mut store, &two, &[]).is_empty());

    let (_, welcome) = group_with(pair.alice.extensions().clone(), id, &pair.b, &[&pair.a]);
    let joined = Space::join(&pair.a.p, &pair.a.device, &welcome, &mut dir, NOW).unwrap();
    assert_eq!(joined.epoch(), 1);
    let again = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&joined])
        .unwrap();
    let three = seal_export(&mut store, Some(&two), &again, &pair.a.p).unwrap();
    store.commit(3).unwrap();
    let spaces = restart_a(&mut pair, &mut store, &three, &[id]);
    assert_eq!(spaces[&id].epoch(), 1);
}
