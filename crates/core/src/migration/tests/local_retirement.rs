use super::*;
use crate::{
    authorship::SpaceAuthorDirectory,
    history::bridge::Lineage,
    item::{self, SealedItem},
    store::StateStore,
    VecSink,
};

// This group's Welcome is valid, but the local device never accepted a
// ReInit of the live space. Even matching epoch evidence cannot substitute for it.
fn join_unrelated(pair: &mut Pair, matching: bool) -> Space {
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    if !matching {
        let mut claim =
            Lineage::decode_exact(&ext.unknown(crate::space::LINEAGE).unwrap().0).unwrap();
        claim.fields.old_epoch_authenticator = [0; 32];
        claim.fields.old_key_commitment = [0; 32];
        let bytes = claim.encode().unwrap();
        ext.add_or_replace(Extension::Unknown(
            crate::space::LINEAGE,
            UnknownExtension(bytes),
        ))
        .unwrap();
    }
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::GOTTHARD_SUITE)
        .capabilities(crate::space::capabilities())
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(ext)
        .build();
    let mut unrelated = MlsGroup::new_with_group_id(
        &pair.a.p,
        pair.a.device.signer(),
        &config,
        GroupId::from_slice(&[177; 32]),
        pair.a.device.credential_with_key(),
    )
    .unwrap();
    let (_, welcome, _) = unrelated
        .add_members(
            &pair.a.p,
            pair.a.device.signer(),
            &[pair.b.device.key_package(&pair.b.p).unwrap()],
        )
        .unwrap();
    unrelated.merge_pending_commit(&pair.a.p).unwrap();
    let mut dir = std::collections::BTreeMap::from([(
        pair.b.device.account,
        pair.receiver_account.roster().clone(),
    )]);
    Space::join(
        &pair.b.p,
        &pair.b.device,
        &encode(&welcome).unwrap(),
        &mut dir,
        NOW,
    )
    .unwrap()
}

fn read_live(
    account: &mut Account,
    space: &Space,
    item: &SealedItem,
    p: &Provider,
) -> Result<Vec<u8>, CoreError> {
    let members = space.membership_at_current_epoch().unwrap();
    let authority = account.content_read_authority([])?;
    let mut dir = SpaceAuthorDirectory {
        rosters: account.roster(),
        membership: &members,
    }
    .for_content(authority);
    item::open_item_with_ref(
        item,
        &item.trusted_ref(),
        space.history(),
        &mut dir,
        NOW,
        p.crypto(),
        &mut VecSink::default(),
    )
    .map(|pt| pt.to_vec())
}

fn live_after_join(matching: bool, restore: bool) {
    let mut pair = Pair::new(true);
    let item = pair
        .account
        .seal_item(
            pair.sender_space.current_history_key().unwrap(),
            crate::ItemId([1; 16]),
            1,
            item::ContentType::File,
            b"live",
            &pair.a.p,
        )
        .unwrap();
    let live = &pair.receiver_space;
    assert_eq!(
        read_live(&mut pair.receiver_account, live, &item, &pair.b.p),
        Ok(b"live".to_vec())
    );
    let other = join_unrelated(&mut pair, matching);
    let live = &pair.receiver_space;
    let account = &mut pair.receiver_account;
    account.content_read_authority([live, &other]).unwrap();
    if restore {
        let snap = account
            .snapshot_with_spaces(export_storage(&pair.b), &[live, &other])
            .unwrap();
        let mut ks = keystore::InMemoryKeyStore::new().unwrap();
        let mut store = StateStore::new(&mut ks, pair.b.device.id);
        let sealed = seal_export(&mut store, None, &snap, &pair.b.p).unwrap();
        let p = Provider::new().unwrap();
        let state = store
            .open_with_inventory(
                &sealed,
                p.crypto(),
                &mut VecSink::default(),
                |bytes, ids| import_storage(&p, bytes, ids),
            )
            .unwrap();
        let (mut restored, spaces) = Account::from_restored_with_spaces(
            &p,
            &pair.b.device,
            account.id(),
            state,
            &[other.id(), live.id()],
        )
        .unwrap();
        assert_eq!(
            read_live(&mut restored, &spaces[&live.id()], &item, &p),
            Ok(b"live".to_vec())
        );
    } else {
        assert_eq!(
            read_live(account, live, &item, &pair.b.p),
            Ok(b"live".to_vec())
        );
    }
}

#[test]
fn unrelated_lineage_leaves_live_reads_open() {
    live_after_join(false, false);
}
#[test]
fn matching_lineage_leaves_live_reads_open() {
    live_after_join(true, false);
}
#[test]
fn restored_live_space_ignores_unrelated_lineage() {
    live_after_join(false, true);
}
#[test]
fn restored_live_space_ignores_matching_lineage() {
    live_after_join(true, true);
}

#[test]
fn bridge_cannot_retire_locally_held_space() {
    let mut pair = Pair::new(true);
    let other = join_unrelated(&mut pair, true);
    let account = &pair.receiver_account;
    account
        .content_read_authority([&other, &pair.receiver_space])
        .unwrap();
    let mut table = account.lineage.lock().unwrap();
    table.record_edge(other.mls_group(), None).unwrap();
    assert!(table
        .context_via(other.id(), pair.receiver_space.id())
        .is_ok());
    assert_eq!(table.successor(pair.receiver_space.id()), None);
}

#[test]
fn accepted_welcome_retires_a_previously_observed_space() {
    let mut pair = Pair::new(true);
    let old = pair.receiver_space.id();
    pair.receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let target = SpaceId([179; 32]);
    let welcome = migrate_pair(&mut pair, target);
    assert!(pair
        .receiver_account
        .accepted_migration_welcome(old, &welcome, pair.b.p.crypto())
        .unwrap());
    assert!(pair.receiver_account.historical_context(old).is_ok());
    let table = pair.receiver_account.lineage.lock().unwrap();
    assert!(!table.holds(old));
    assert!(table.holds(target));
}
