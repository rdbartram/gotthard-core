//! The last saved upgrade can be older than the last local attempt.
use super::*;

enum Retry {
    None,
    Allowed,
    Denied,
}

fn remove_after_update(upgraded: bool, retry: Retry) {
    let mut pair = Pair::new(true);
    if upgraded {
        migrate_pair(&mut pair, SpaceId([84; 32]));
    }
    let id = pair.sender_space.id();
    let target = GroupId::from_slice(&[85; 32]);
    pair.propose(&target);
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, pair.a.device.id);
    let first = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
        .unwrap();
    let one = seal_export(&mut store, None, &first, &pair.a.p).unwrap();
    store.commit(1).unwrap();
    pair.sender_space = restart_a(&mut pair, &mut store, &one, &[id])
        .remove(&id)
        .unwrap();

    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let update = pair
        .receiver_space
        .self_update(&pair.b.p, &pair.b.device, &mut dir, NOW)
        .unwrap();
    pair.sender_space
        .process(&pair.a.p, &update.commit, &mut dir, NOW)
        .unwrap();
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    match retry {
        Retry::None => {}
        Retry::Allowed => {
            pair.propose(&target);
            assert_eq!(
                pair.account.frozen(id).unwrap().seals.cutoff(),
                pair.sender_space.epoch()
            );
        }
        Retry::Denied => {
            let ext = lineage_extensions(&pair.alice, &pair.a.p);
            assert_eq!(
                stage(
                    &pair.a.p,
                    &DENY,
                    MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
                    &mut pair.alice,
                    &pair.a.device,
                    target,
                    crate::GOTTHARD_SUITE,
                    ext,
                    |_, _, _| panic!("refused before staging")
                )
                .err(),
                Some(CoreError::PermissionDenied(
                    crate::error::PermissionReason::MissingCapability
                ))
            );
            // The refusal must not lose the record that explains the older save.
            assert!(pair.account.frozen(id).is_some());
        }
    }
    let removal = remove_a(&mut pair);
    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
    assert!(!pair.sender_space.mls_group().is_active());
    let after = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    let forged = crate::store::DeviceSnapshot::from_sections(after.sections.clone());
    assert!(seal_export(&mut store, Some(&one), &forged, &pair.a.p).is_err());
    let two = seal_export(&mut store, Some(&one), &after, &pair.a.p).unwrap();
    store.commit(2).unwrap();
    let mut damaged = two.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for bytes in [&one, &damaged] {
        assert!(store
            .open_with_inventory(
                bytes,
                pair.a.p.crypto(),
                &mut VecSink::default(),
                |b, ids| import_storage(&Provider::new().unwrap(), b, ids)
            )
            .is_err());
    }
    assert!(restart_a(&mut pair, &mut store, &two, &[]).is_empty());
    assert!(!pair.account.frozen(id).is_some());
    let again = pair.account.snapshot(export_storage(&pair.a)).unwrap();
    seal_export(&mut store, Some(&two), &again, &pair.a.p).unwrap();
}

#[test]
fn later_removal_ends_the_saved_attempt() {
    remove_after_update(false, Retry::None);
}

#[test]
fn removal_after_unsaved_retry() {
    remove_after_update(false, Retry::Allowed);
}

#[test]
fn removal_after_refused_retry() {
    remove_after_update(false, Retry::Denied);
}

#[test]
fn successor_removal_after_unsaved_retry() {
    remove_after_update(true, Retry::Allowed);
}

#[test]
fn successor_removal_after_refused_retry() {
    remove_after_update(true, Retry::Denied);
}

fn rejoin_and_upgrade(peer_stages: bool) {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    pair.propose(&GroupId::from_slice(&[85; 32]));
    let removal = remove_a(&mut pair);
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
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
    // Replace only the inactive MLS group. Keep the same running account.
    loaded(&pair.a.p, &[id])
        .unwrap()
        .pop()
        .unwrap()
        .delete(pair.a.p.storage())
        .unwrap();
    pair.sender_space = Space::join(
        &pair.a.p,
        &pair.a.device,
        &encode(&welcome).unwrap(),
        &mut dir,
        NOW,
    )
    .unwrap();
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    let group = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), id).unwrap();
    pair.receiver_space =
        Space::from_admitted_group(group, id, rule, &pair.b.device, NOW, &pair.b.p).unwrap();
    if peer_stages {
        std::mem::swap(&mut pair.a, &mut pair.b);
        std::mem::swap(&mut pair.alice, &mut pair.bob);
        std::mem::swap(&mut pair.sender_space, &mut pair.receiver_space);
        std::mem::swap(&mut pair.account, &mut pair.receiver_account);
    }
    let next = SpaceId([86; 32]);
    migrate_pair(&mut pair, next);
    for account in [&pair.account, &pair.receiver_account] {
        assert_eq!(account.lineage.lock().unwrap().successor(id), Some(next));
    }
}

#[test]
fn rejoined_device_can_stage_an_upgrade_without_restarting() {
    rejoin_and_upgrade(false);
}

#[test]
fn rejoined_device_can_accept_a_peer_upgrade_without_restarting() {
    rejoin_and_upgrade(true);
}
