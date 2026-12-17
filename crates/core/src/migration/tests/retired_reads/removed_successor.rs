//! A real local retirement survives removal from its successor.
use super::*;
use crate::store::StateStore;
use std::collections::BTreeMap;

// Leave this upgraded space active while exercising removal in a second one.
fn keep_another_upgrade(pair: &mut Pair) -> Space {
    let target = SpaceId([77; 32]);
    migrate_pair(pair, target);
    let mut other = Space::create(&pair.a.p, &pair.a.device, Default::default(), NOW).unwrap();
    let mut roster = pair.account.roster().clone();
    let welcome = other
        .sync_person(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            &mut roster,
            vec![pair.b.device.key_package(&pair.b.p).unwrap()],
            NOW,
        )
        .unwrap()
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = BTreeMap::from([(pair.a.device.account, roster)]);
    let joined = Space::join(&pair.b.p, &pair.b.device, &welcome, &mut dir, NOW).unwrap();
    pair.alice = loaded(&pair.a.p, &[other.id()]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[other.id()]).unwrap().pop().unwrap();
    pair.sender_space = other;
    std::mem::replace(&mut pair.receiver_space, joined)
}

fn remove_receiver(pair: &mut Pair, space: &mut Space) {
    let mut sender = loaded(&pair.a.p, &[space.id()]).unwrap().pop().unwrap();
    let index = sender
        .members()
        .find(|m| m.signature_key == pair.b.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = sender
        .remove_members(&pair.a.p, pair.a.device.signer(), &[index])
        .unwrap();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    space
        .process(&pair.b.p, &encode(&commit).unwrap(), &mut dir, NOW)
        .unwrap();
    assert!(!space.mls_group().is_active());
    assert!(space.mls_group().own_leaf().is_none());
}

fn round_trip(keep_other: bool) {
    let mut pair = Pair::new(true);
    let kept = keep_other.then(|| keep_another_upgrade(&mut pair));
    let old = pair.receiver_space.id();
    let tip = SpaceId([88; 32]);
    // Keep the old key and the author's proof outside the snapshot, as an app would.
    let mut history = crate::history::HistoryChain::new();
    history.insert(pair.receiver_space.current_history_key().unwrap().clone());
    let item = pair
        .account
        .seal_item(
            pair.sender_space.current_history_key().unwrap(),
            ItemId([3; 16]),
            1,
            ContentType::File,
            b"before upgrade",
            &pair.a.p,
        )
        .unwrap();
    let (page, body) = retire(&mut pair);
    let key = historical_key(&mut pair);
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, pair.b.p.crypto()).unwrap();
    let proof = pair
        .account
        .retirement_seals(old)
        .unwrap()
        .unwrap()
        .ordinary()
        .prove(0, pair.b.p.crypto())
        .unwrap();
    let check_history = |account: &mut Account, live: &[&Space], p: &Provider| {
        let authority = account
            .content_read_authority(live.iter().copied())
            .unwrap();
        let mut dir = SpaceAuthorDirectory {
            rosters: account.roster(),
            membership: &[],
        }
        .for_content(authority);
        dir.retired = Some(RetiredReadEvidence {
            membership: &table,
            key: &key,
            coverage: ObjectCoverage::Ordinary(&proof),
        });
        assert_eq!(
            item::open_item_with_ref(
                &item,
                &item.trusted_ref(),
                &history,
                &mut dir,
                NOW,
                p.crypto(),
                &mut VecSink::default()
            )
            .unwrap()
            .as_slice(),
            b"before upgrade"
        );
        let local = account.lineage.lock().unwrap();
        assert_eq!(local.successor(old), Some(tip));
        assert!(!local.holds(old));
        assert!(!local.holds(tip));
    };
    let group = loaded(&pair.b.p, &[tip]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), tip).unwrap();
    let mut space =
        Space::from_admitted_group(group, tip, rule, &pair.b.device, NOW, &pair.b.p).unwrap();
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let before = pair
        .receiver_account
        .snapshot_with_spaces(
            export_storage(&pair.b),
            &kept.iter().chain([&space]).collect::<Vec<_>>(),
        )
        .unwrap();
    let one = seal_export(&mut store, None, &before, &pair.b.p).unwrap();
    store.commit(1).unwrap();

    // The same membership, restored from the save before the removal.
    let stale_p = Provider::new().unwrap();
    let state = store
        .open_with_inventory(&one, stale_p.crypto(), &mut VecSink::default(), |b, ids| {
            import_storage(&stale_p, b, ids)
        })
        .unwrap();
    let (_, mut stale) = Account::from_restored_with_spaces(
        &stale_p,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &kept.iter().map(Space::id).chain([tip]).collect::<Vec<_>>(),
    )
    .unwrap();
    let stale_space = stale.remove(&tip).unwrap();
    remove_receiver(&mut pair, &mut space);
    // The handle and export agree with each other, but contradict the
    // account's private record of the removal.
    let stale_live = pair
        .receiver_account
        .snapshot_with_spaces(
            before.sections[0].1.clone(),
            &kept.iter().chain([&stale_space]).collect::<Vec<_>>(),
        )
        .unwrap();
    assert_eq!(
        seal_export(&mut store, Some(&one), &stale_live, &pair.b.p).err(),
        Some(CoreError::Codec)
    );
    let live: Vec<_> = kept.iter().collect();
    check_history(&mut pair.receiver_account, &live, &pair.b.p);
    // The inactive handle can't be saved as live.
    assert_eq!(
        pair.receiver_account
            .snapshot_with_spaces(
                export_storage(&pair.b),
                &kept.iter().chain([&space]).collect::<Vec<_>>(),
            )
            .err(),
        Some(CoreError::MigrationRejected)
    );
    let after = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &live)
        .unwrap();
    let two = seal_export(&mut store, Some(&one), &after, &pair.b.p).unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let p = Provider::new().unwrap();
    let state = store
        .open_with_inventory(&two, p.crypto(), &mut VecSink::default(), |b, ids| {
            import_storage(&p, b, ids)
        })
        .unwrap();
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    let (mut account, spaces) = Account::from_restored_with_spaces(
        &p,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &ids,
    )
    .unwrap();
    assert_eq!(spaces.keys().copied().collect::<Vec<_>>(), ids);
    assert!(spaces.values().all(|s| s.mls_group().is_active()));
    for group in loaded(&p, &[old, tip]).unwrap() {
        assert!(!group.is_active());
    }
    let live: Vec<_> = spaces.values().collect();
    check_history(&mut account, &live, &p);
    let again = account
        .snapshot_with_spaces(export_provider(&p), &live)
        .unwrap();
    seal_export(&mut store, Some(&two), &again, &p).unwrap();
    store.commit(3).unwrap();
}

#[test]
fn save_after_removal_from_upgraded_space() {
    round_trip(false);
}

#[test]
fn save_after_removal_keeps_other_upgraded_space_active() {
    round_trip(true);
}

#[test]
fn save_after_removal_cannot_omit_a_still_active_successor() {
    let mut pair = Pair::new(true);
    migrate_pair(&mut pair, SpaceId([88; 32]));
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let snap = pair
        .receiver_account
        .snapshot(export_storage(&pair.b))
        .unwrap();
    assert!(seal_export(&mut store, None, &snap, &pair.b.p).is_err());
}

// Device B independently commits a removal of device A.
fn remove_a(pair: &mut Pair) -> Vec<u8> {
    let index = pair
        .bob
        .members()
        .find(|m| m.signature_key == pair.a.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = pair
        .bob
        .remove_members(&pair.b.p, pair.b.device.signer(), &[index])
        .unwrap();
    encode(&commit).unwrap()
}

fn restart_a(
    pair: &mut Pair,
    store: &mut StateStore<'_, keystore::InMemoryKeyStore>,
    bytes: &[u8],
    ids: &[SpaceId],
) -> BTreeMap<SpaceId, Space> {
    let p = Provider::new().unwrap();
    let state = store
        .open_with_inventory(bytes, p.crypto(), &mut VecSink::default(), |b, i| {
            import_storage(&p, b, i)
        })
        .unwrap();
    let (account, spaces) =
        Account::from_restored_with_spaces(&p, &pair.a.device, pair.account.id(), state, ids)
            .unwrap();
    pair.account = account;
    pair.a.p = p;
    spaces
}

fn removal_beats_staged(upgraded: bool, restart: bool) {
    let mut pair = Pair::new(true);
    let original = pair.sender_space.id();
    if upgraded {
        migrate_pair(&mut pair, SpaceId([84; 32]));
    }
    let id = pair.sender_space.id();
    let target = SpaceId([85; 32]);
    pair.propose(&GroupId::from_slice(&target.0));
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let previous = restart.then(|| {
        let staged = pair
            .account
            .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
            .unwrap();
        let one = seal_export(&mut store, None, &staged, &pair.a.p).unwrap();
        store.commit(1).unwrap();
        pair.sender_space = restart_a(&mut pair, &mut store, &one, &[id])
            .remove(&id)
            .unwrap();
        one
    });
    assert!(pair.account.frozen(id).is_some());
    let removal = remove_a(&mut pair);
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    // Dropping the handle or receiving a broken message proves nothing.
    assert!(pair
        .sender_space
        .process(&pair.a.p, &removal[..removal.len() - 1], &mut dir, NOW)
        .is_err());
    let omitted = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    assert!(omitted.holds_frozen(id));
    if restart && !upgraded {
        let own = pair.sender_space.own();
        // Even a consistent empty inventory cannot release a saved freeze
        // without private evidence of removal.
        let pending = pair.account.frozen_lineages.remove(&own).unwrap();
        let empty = pair.account.snapshot(export_storage(&pair.a)).unwrap();
        assert_eq!(
            seal_export(&mut store, previous.as_deref(), &empty, &pair.a.p).err(),
            Some(CoreError::SuccessorForkDetected)
        );
        pair.account.frozen_lineages.insert(own, pending);
    }

    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
    assert!(!pair.sender_space.mls_group().is_active());
    let after = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    let saved = seal_export(&mut store, previous.as_deref(), &after, &pair.a.p).unwrap();
    assert!(restart_a(&mut pair, &mut store, &saved, &[]).is_empty());
    assert!(!pair.account.frozen(id).is_some());
    let table = pair.account.lineage.lock().unwrap();
    assert!(!table.holds(id));
    assert_eq!(table.successor(id), None);
    if upgraded {
        assert_eq!(table.successor(original), Some(id));
        assert!(pair.account.frozen(original).is_some());
    }
    drop(table);
    let again = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    seal_export(&mut store, Some(&saved), &again, &pair.a.p).unwrap();
}

#[test]
fn removal_beats_first_upgrade() {
    removal_beats_staged(false, false);
}

#[test]
fn removal_beats_next_upgrade() {
    removal_beats_staged(true, false);
}

#[test]
fn removal_beats_first_upgrade_after_restart() {
    removal_beats_staged(false, true);
}

#[test]
fn removal_beats_next_upgrade_after_restart() {
    removal_beats_staged(true, true);
}

#[test]
fn ordinary_update_does_not_remove_or_end_another_spaces_upgrade() {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    pair.propose(&GroupId::from_slice(&[85; 32]));
    let mut other = Space::create(&pair.a.p, &pair.a.device, Default::default(), NOW).unwrap();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    other
        .self_update(&pair.a.p, &pair.a.device, &mut dir, NOW)
        .unwrap();
    let before = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space, &other])
        .unwrap();
    assert!(before.holds_frozen(id));
    // An ordinary commit that actually wins the watched parent supersedes
    // this proposal, but must leave membership intact.
    let update = pair
        .receiver_space
        .self_update(&pair.b.p, &pair.b.device, &mut dir, NOW)
        .unwrap();
    pair.sender_space
        .process(&pair.a.p, &update.commit, &mut dir, NOW)
        .unwrap();
    let after = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space, &other])
        .unwrap();
    assert!(!after.holds_frozen(id));
    assert!(pair.account.lineage.lock().unwrap().holds(id));
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let one = seal_export(&mut store, None, &before, &pair.a.p).unwrap();
    store.commit(1).unwrap();
    // Without the space its record stays. Only the space itself shows the update.
    let omitted = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&other])
        .unwrap();
    assert!(omitted.holds_frozen(id));
    seal_export(&mut store, Some(&one), &omitted, &pair.a.p).unwrap();
    seal_export(&mut store, Some(&one), &after, &pair.a.p).unwrap();
}

#[test]
fn losing_removal_keeps_the_suspended_upgrade() {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    pair.propose(&GroupId::from_slice(&[85; 32]));
    let removal = remove_a(&mut pair);
    let _winner = confirm(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    assert!(pair
        .sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .is_err());
    let snapshot = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
        .unwrap();
    assert!(snapshot.frozen[&pair.sender_space.own()]
        .suspension
        .is_some());
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let saved = seal_export(&mut store, None, &snapshot, &pair.a.p).unwrap();
    let spaces = restart_a(&mut pair, &mut store, &saved, &[id]);
    Pending::from_suspended(&pair.account, spaces[&id].mls_group()).unwrap();
}

mod false_groups;
mod readmission;
mod retry;
