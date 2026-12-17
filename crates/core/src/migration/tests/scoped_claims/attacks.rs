//! Claims, reused IDs and restarts from the second review of GOT-41.
use super::*;

pub(super) fn restart(
    account: &Account,
    p: &Provider,
    device: &Device,
    live: &[&Space],
) -> Result<(Account, BTreeMap<SpaceId, Space>, Provider), CoreError> {
    let snap = account.snapshot_with_spaces(export_provider(p), live)?;
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, device.id);
    let sealed = seal_export(&mut store, None, &snap, p)?;
    let q = Provider::new().unwrap();
    let state =
        store.open_with_inventory(&sealed, q.crypto(), &mut VecSink::default(), |b, i| {
            import_storage(&q, b, i)
        })?;
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    let (account, spaces) =
        Account::from_restored_with_spaces(&q, device, account.id(), state, &ids)?;
    Ok((account, spaces, q))
}

/// A group with a chosen ID and extensions, made by `by`.
pub(in crate::migration::tests) fn group_with(
    ext: Extensions<GroupContext>,
    id: SpaceId,
    by: &Actor,
    others: &[&Actor],
) -> (MlsGroup, Vec<u8>) {
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::GOTTHARD_SUITE)
        .capabilities(crate::space::capabilities())
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(ext)
        .build();
    let mut group = MlsGroup::new_with_group_id(
        &by.p,
        by.device.signer(),
        &config,
        GroupId::from_slice(&id.0),
        by.device.credential_with_key(),
    )
    .unwrap();
    let packages: Vec<_> = others
        .iter()
        .map(|o| o.device.key_package(&o.p).unwrap())
        .collect();
    let (_, welcome, _) = group
        .add_members(&by.p, by.device.signer(), &packages)
        .unwrap();
    group.merge_pending_commit(&by.p).unwrap();
    (group, encode(&welcome).unwrap())
}

/// Add an outsider to the pair's space through an ordinary commit.
pub(super) fn add_member(
    pair: &mut Pair,
    m: &Actor,
    ma: &mut Account,
    dir: &mut BTreeMap<AccountId, RosterView>,
) -> Space {
    let version = pair.account.author_ref().roster_version;
    let commit = pair
        .sender_space
        .add_person(
            &pair.a.p,
            &pair.a.device,
            version,
            &mut ma.roster().clone(),
            vec![m.device.key_package(&m.p).unwrap()],
            NOW,
        )
        .unwrap();
    pair.receiver_space
        .process(&pair.b.p, &commit.commit, dir, NOW)
        .unwrap();
    let gid = pair.alice.group_id().clone();
    pair.alice = MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap();
    pair.bob = MlsGroup::load(pair.b.p.storage(), &gid).unwrap().unwrap();
    Space::join(&m.p, &m.device, &commit.welcome.unwrap(), dir, NOW).unwrap()
}

pub(super) fn rosters(
    pair: &mut Pair,
    other: &Actor,
    account: &mut Account,
) -> BTreeMap<AccountId, RosterView> {
    BTreeMap::from([
        (pair.a.device.account, pair.account.roster().clone()),
        (other.device.account, account.roster().clone()),
    ])
}

pub(super) fn delete_group(p: &Provider, id: SpaceId) {
    MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap()
        .delete(p.storage())
        .unwrap();
}

// Another member knows the accepted Lineage. Her own group with it, and a bridge
// she signs, must leave the waiting space alone. The target ID itself is reserved.
#[test]
fn insider_bridge_cannot_retire_a_waiting_space() {
    let mut pair = Pair::new(true);
    let (m, mut ma) = person(64);
    let mut dir = rosters(&mut pair, &m, &mut ma);
    let ms = add_member(&mut pair, &m, &mut ma, &mut dir);
    let s = ms.id();
    let target = SpaceId([42; 32]);
    let old = MlsGroup::load(m.p.storage(), &GroupId::from_slice(&s.0))
        .unwrap()
        .unwrap();
    let (c, _waiting) = pair.suspend(&GroupId::from_slice(&target.0));
    let ext = c.proposal.extensions().clone();
    let claiming = SpaceId([43; 32]);
    let (group, welcome) = group_with(ext, claiming, &m, &[&pair.b, &pair.a]);
    let fake = Space::join(&pair.b.p, &pair.b.device, &welcome, &mut dir, NOW).unwrap();
    bridge(
        &old,
        &group,
        &m,
        &mut ma,
        &pair.receiver_account,
        &fake,
        &pair.b.p,
    )
    .unwrap();

    let check = |account: &Account| {
        assert_eq!(
            account.historical_context(s).err(),
            Some(CoreError::MigrationRejected)
        );
        let table = account.lineage.lock().unwrap();
        assert_eq!(table.successor(s), None);
        assert!(table.holds(s));
        assert!(table.content_context(s).unwrap().is_none());
        assert!(table.context_via(claiming, s).is_ok());
    };
    check(&pair.receiver_account);
    // The claim can be restored before the suspended predecessor. Capture
    // must still preserve the accepted upgrade waiting for its Welcome.
    let (waiting, live, provider) = restart(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[&fake, &pair.receiver_space],
    )
    .unwrap();
    let snapshot = waiting
        .snapshot_with_spaces(export_provider(&provider), &[&live[&claiming], &live[&s]])
        .unwrap();
    assert!(snapshot.holds_frozen(s));

    let (restored, spaces, _) = restart(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[&pair.receiver_space, &fake],
    )
    .unwrap();
    check(&restored);
    // The accepted upgrade is still waiting for its real Welcome.
    Pending::from_suspended(&restored, spaces[&s].mls_group()).unwrap();
}

// A device removed from S keeps the reads it had, whatever another group claims.
#[test]
fn a_claim_cannot_block_reads_of_a_space_the_device_left() {
    for (claim_first, restarted) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut pair = Pair::new(true);
        let (mut l, mut la) = late();
        let mut dir = rosters(&mut pair, &l, &mut la);
        let mut s = add_member(&mut pair, &l, &mut la, &mut dir);
        let last = s.epoch();
        let it = pair
            .account
            .seal_item(
                pair.sender_space.current_history_key().unwrap(),
                crate::ItemId([1; 16]),
                1,
                item::ContentType::File,
                b"old",
                &pair.a.p,
            )
            .unwrap();
        let old = MlsGroup::load(pair.a.p.storage(), pair.alice.group_id())
            .unwrap()
            .unwrap();
        let members = s.membership_at_current_epoch().unwrap();
        let (m, mut ma) = person(64);
        dir.insert(m.device.account, ma.roster().clone());
        let (_, welcome) = group_with(
            lineage_extensions(&old, &pair.a.p),
            SpaceId([180; 32]),
            &m,
            &[&l],
        );
        let mut h = claim_first.then(|| admit_claim(&l, &welcome, &mut dir));
        let version = pair.account.author_ref().roster_version;
        let commit = pair
            .sender_space
            .remove_person(&pair.a.p, &pair.a.device, version, l.device.account)
            .unwrap();
        s.process(&l.p, &commit.commit, &mut dir, NOW).unwrap();
        assert!(!s.mls_group().is_active());
        if restarted {
            let live: Vec<_> = h.iter().collect();
            let (account, spaces, p) = restart(&la, &l.p, &l.device, &live).unwrap();
            la = account;
            h = spaces.into_values().next();
            l.p = p;
        }

        let h = h.unwrap_or_else(|| Space::join(&l.p, &l.device, &welcome, &mut dir, NOW).unwrap());
        let mut read = |account: &Account, live: &Space, p: &Provider| {
            let mut roster = pair.account.roster().clone();
            let authority = account.content_read_authority([live]).unwrap();
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut roster,
                membership: &members,
            }
            .for_content(authority);
            item::open_item_with_ref(
                &it,
                &it.trusted_ref(),
                s.history(),
                &mut dir,
                NOW,
                p.crypto(),
                &mut VecSink::default(),
            )
            .map(|text| text.to_vec())
        };
        assert_eq!(read(&la, &h, &l.p), Ok(b"old".to_vec()));
        {
            let table = la.lineage.lock().unwrap();
            assert!(!table.holds(s.id()));
            assert!(table.content_context_at(s.id(), last).unwrap().is_none());
            // Nothing after the removal was ever held here.
            assert_eq!(
                table.content_context_at(s.id(), last + 1).err(),
                Some(CoreError::MigrationRejected)
            );
        }
        // The claiming group is the only one left to list after a restart.
        let (restored, spaces, p) = restart(&la, &l.p, &l.device, &[&h]).unwrap();
        assert_eq!(read(&restored, &spaces[&h.id()], &p), Ok(b"old".to_vec()));
    }
}

// The app deleted the old MLS state. Its ID still cannot come back.
#[test]
fn a_retired_id_is_refused_before_anything_is_stored() {
    let mut pair = Pair::new(true);
    let (m, mut ma) = person(64);
    let mut dir = rosters(&mut pair, &m, &mut ma);
    let s = pair.receiver_space.id();
    let gid = GroupId::from_slice(&s.0);
    let info = pair
        .sender_space
        .export_group_info(&pair.a.p, &pair.a.device)
        .unwrap();
    migrate_pair(&mut pair, SpaceId([42; 32]));
    delete_group(&pair.b.p, s);

    let donor = Space::create(&m.p, &m.device, Default::default(), NOW).unwrap();
    // SpaceRule names no group, so an unrelated space's extensions are valid.
    let ext = donor.mls_group().extensions().clone();
    let (_, welcome) = group_with(ext, s, &m, &[&pair.b, &pair.a]);
    let before = export_provider(&pair.b.p).len();
    assert_eq!(
        Space::join(&pair.b.p, &pair.b.device, &welcome, &mut dir, NOW).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert_eq!(
        Space::rejoin_external(&pair.b.p, &pair.b.device, &info, &mut dir, NOW).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert!(MlsGroup::load(pair.b.p.storage(), &gid).unwrap().is_none());
    assert_eq!(export_provider(&pair.b.p).len(), before);
    save(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[&pair.receiver_space],
    )
    .unwrap();
}

#[test]
fn external_rejoin_registers_the_space() {
    let mut pair = Pair::new(true);
    let s = pair.receiver_space.id();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let info = pair
        .sender_space
        .export_group_info(&pair.a.p, &pair.a.device)
        .unwrap();
    delete_group(&pair.b.p, s);
    let table = &pair.receiver_account.lineage;
    table
        .lock()
        .unwrap()
        .leave(pair.receiver_space.own(), pair.receiver_space.epoch());
    assert!(!table.lock().unwrap().holds(s));
    let again = Space::rejoin_external(&pair.b.p, &pair.b.device, &info, &mut dir, NOW)
        .unwrap()
        .0;
    assert!(table.lock().unwrap().holds(s));
    assert_ne!(again.own(), pair.receiver_space.own());
}

#[test]
fn removal_after_a_restart_reaches_the_restored_account() {
    let mut pair = Pair::new(true);
    let (l, mut la) = late();
    let mut dir = rosters(&mut pair, &l, &mut la);
    let s = add_member(&mut pair, &l, &mut la, &mut dir);
    let id = s.id();
    let (restored, mut spaces, p) = restart(&la, &l.p, &l.device, &[&s]).unwrap();
    assert!(restored.lineage.lock().unwrap().holds(id));
    let version = pair.account.author_ref().roster_version;
    let commit = pair
        .sender_space
        .remove_person(&pair.a.p, &pair.a.device, version, l.device.account)
        .unwrap();
    spaces
        .get_mut(&id)
        .unwrap()
        .process(&p, &commit.commit, &mut dir, NOW)
        .unwrap();
    assert!(!restored.lineage.lock().unwrap().holds(id));
}

// A device that never held S has no local record to prefer. This is also the
// position of a recovering device that has not rejoined S yet.
#[test]
fn a_nested_claim_still_gates_a_space_never_held() {
    let mut pair = Pair::new(true);
    let s = pair.receiver_space.id();
    let middle = SpaceId([42; 32]);
    migrate_pair(&mut pair, middle);
    let (l, mut la) = late();
    let mut dir = rosters(&mut pair, &l, &mut la);
    let (m, mut ma) = person(64);
    dir.insert(m.device.account, ma.roster().clone());
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let (_, welcome) = group_with(ext, SpaceId([177; 32]), &m, &[&l]);
    let h = Space::join(&l.p, &l.device, &welcome, &mut dir, NOW).unwrap();
    let table = la.lineage.lock().unwrap();
    assert!(table.holds(h.id()));
    for claimed in [middle, s] {
        assert_eq!(
            table.content_context(claimed).err(),
            Some(CoreError::MigrationRejected)
        );
    }
}

#[test]
fn a_second_successor_cannot_replace_the_first() {
    let mut pair = Pair::new(true);
    let s = pair.receiver_space.id();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let (_, first) = hostile(&pair.alice, &pair.a, &pair.b, 177, &mut dir);
    let (_, second) = hostile(&pair.alice, &pair.a, &pair.b, 181, &mut dir);
    // The device joined both groups by invitation, so its own table accepts neither as an
    // upgrade.
    let mut own = pair.receiver_account.lineage.lock().unwrap().clone();
    assert_eq!(
        own.record_successor(first.mls_group(), Default::default()),
        Err(CoreError::SuccessorForkDetected)
    );
    let mut table = crate::store::lineage::LineageTable::default();
    table
        .record_successor(first.mls_group(), Default::default())
        .unwrap();
    let before = table.clone();
    assert_eq!(
        table.record_successor(second.mls_group(), Default::default()),
        Err(CoreError::SuccessorForkDetected)
    );
    assert_eq!(table, before);
    assert_eq!(table.successor(s), Some(first.id()));
}

#[test]
fn a_saved_successor_row_needs_its_local_link() {
    let mut pair = Pair::new(true);
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    // This group claims the live space, but no local transition leads to it.
    let (_, claiming) = hostile(&pair.alice, &pair.a, &pair.b, 177, &mut dir);
    let live = &claiming;
    let mut snap = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space, live])
        .unwrap();
    let body = &live
        .mls_group()
        .extensions()
        .unknown(crate::space::LINEAGE)
        .unwrap()
        .0;
    let mut rows = Vec::new();
    crate::store::put(&mut rows, &live.id()).unwrap();
    crate::store::put(&mut rows, &u16::from(crate::GOTTHARD_SUITE)).unwrap();
    crate::store::put(&mut rows, &crate::PROTOCOL_VERSION).unwrap();
    rows.extend([0, 1]);
    rows.extend(body);
    let mut section = tls_codec::VLByteSlice(&rows)
        .tls_serialize_detached()
        .unwrap();
    let mut suffix = snap.sections[7].1.as_slice();
    crate::store::vector(&mut suffix, crate::MAX_SNAPSHOT_BYTES).unwrap();
    section.extend(suffix);
    snap.sections[7].1 = section;
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    assert_eq!(
        seal_export(&mut store, None, &snap, &pair.b.p).err(),
        Some(CoreError::Codec)
    );
}

/// Run `work`, which waits for the storage lock that `held` keeps. It must not
/// hold the table meanwhile. A failure cannot hang: this thread waits for nothing.
fn table_stays_free<G>(
    table: &std::sync::Mutex<crate::store::lineage::LineageTable>,
    held: G,
    work: impl FnOnce() + Send,
) {
    std::thread::scope(|s| {
        let work = s.spawn(work);
        let free = (0..100).all(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            table.try_lock().is_ok()
        });
        let waited = !work.is_finished();
        drop(held);
        work.join().unwrap();
        assert!(waited, "the work never needed the lock");
        assert!(free, "the table was held while waiting for storage");
    });
}

#[test]
fn removal_takes_the_table_after_storage() {
    let mut pair = Pair::new(true);
    let (l, mut la) = late();
    let mut dir = rosters(&mut pair, &l, &mut la);
    let mut s = add_member(&mut pair, &l, &mut la, &mut dir);
    let version = pair.account.author_ref().roster_version;
    let removal = pair
        .sender_space
        .remove_person(&pair.a.p, &pair.a.device, version, l.device.account)
        .unwrap();
    // Reads still work, so the space stops at its first write: the merge.
    let held = l.p.storage().values.read().unwrap();
    table_stays_free(&la.lineage, held, || {
        s.process(&l.p, &removal.commit, &mut dir, NOW).unwrap();
    });
    assert!(!la.lineage.lock().unwrap().holds(s.id()));
}

#[test]
fn admission_takes_the_table_after_storage() {
    let pair = Pair::new(true);
    let held = pair.b.p.storage().values.write().unwrap();
    table_stays_free(&pair.receiver_account.lineage, held, || {
        Space::create(
            &pair.b.p,
            &pair.b.device,
            crate::space::SpaceRule::default(),
            NOW,
        )
        .unwrap();
    });
}
