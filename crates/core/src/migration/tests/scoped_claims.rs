use super::*;
use crate::{
    authorship::SpaceAuthorDirectory,
    history::{
        bridge::signed::{BridgeEpoch, CheckedLineage, Publication},
        HistoryKey,
    },
    item::{self, SealedItem},
    roster::RosterView,
    store::StateStore,
    VecSink,
};
use std::collections::BTreeMap;

mod account_claims;
mod attacks;
pub(super) use attacks::group_with;

fn wrap(g: MlsGroup, d: &Actor) -> Space {
    wrap_in(g, &d.device, &d.p)
}
fn wrap_in(g: MlsGroup, device: &Device, p: &Provider) -> Space {
    let id = SpaceId::from_group_id(g.group_id()).unwrap();
    let rule = crate::space::SpaceRule::read(g.extensions(), id).unwrap();
    Space::from_admitted_group(g, id, rule, device, NOW, p).unwrap()
}
// hostile group claiming `old`, created by `by`, inviting `victim`
fn hostile(
    old: &MlsGroup,
    by: &Actor,
    victim: &Actor,
    id: u8,
    dir: &mut BTreeMap<AccountId, RosterView>,
) -> (MlsGroup, Space) {
    // Zero every value the attacker could only know as a (former) member.
    let mut ext = lineage_extensions(old, &by.p);
    if id == 180 {
        let mut c = crate::history::bridge::Lineage::decode_exact(
            &ext.unknown(crate::space::LINEAGE).unwrap().0,
        )
        .unwrap();
        c.fields.old_epoch_authenticator = [0; 32];
        c.fields.old_key_commitment = [0; 32];
        c.fields.old_last_epoch = 0;
        let b = c.encode().unwrap();
        ext.add_or_replace(Extension::Unknown(
            crate::space::LINEAGE,
            UnknownExtension(b),
        ))
        .unwrap();
    }
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::GOTTHARD_SUITE)
        .capabilities(crate::space::capabilities())
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(ext)
        .build();
    let mut g = MlsGroup::new_with_group_id(
        &by.p,
        by.device.signer(),
        &config,
        GroupId::from_slice(&[id; 32]),
        by.device.credential_with_key(),
    )
    .unwrap();
    let (_, w, _) = g
        .add_members(
            &by.p,
            by.device.signer(),
            &[victim.device.key_package(&victim.p).unwrap()],
        )
        .unwrap();
    g.merge_pending_commit(&by.p).unwrap();
    let s = Space::join(&victim.p, &victim.device, &encode(&w).unwrap(), dir, NOW).unwrap();
    (g, s)
}
fn late() -> (Actor, Account) {
    person(63)
}
pub(super) fn person(n: u8) -> (Actor, Account) {
    let l = Actor::new(AccountId([n; 32]));
    let (code, pk) = crate::generate_recovery_key(&l.p).unwrap();
    let seal = code
        .seal_keypair(l.device.account, l.p.crypto())
        .unwrap()
        .public;
    let (a, _) = Account::create(&l.p, &l.device, pk, seal, NOW).unwrap();
    (l, a)
}
fn bridge(
    old: &MlsGroup,
    new: &MlsGroup,
    by: &Actor,
    acct: &mut Account,
    victim: &Account,
    vs: &Space,
    vp: &Provider,
) -> Result<HistoryKey, CoreError> {
    let (oe, ne) = (
        BridgeEpoch::capture(old).unwrap(),
        BridgeEpoch::capture(new).unwrap(),
    );
    let (oi, ni) = (
        SpaceId::from_group_id(old.group_id()).unwrap(),
        SpaceId::from_group_id(new.group_id()).unwrap(),
    );
    let ok = HistoryKey::current(old, oi, by.p.crypto()).unwrap();
    let nk = HistoryKey::current(new, ni, by.p.crypto()).unwrap();
    let mut r = acct.roster().clone();
    let b = CheckedLineage::from_successor(&oe, &ne, new)
        .unwrap()
        .seal(
            Publication::Initial,
            &nk,
            &ok,
            acct.author_ref(),
            by.device.signer(),
            &mut r,
            &ALLOW,
            NOW,
            &mut VecSink::default(),
            &by.p,
        )
        .unwrap();
    CheckedLineage::from_successor(&oe, &ne, vs.mls_group())
        .unwrap()
        .open_and_record(
            victim,
            vs,
            &[b.as_bytes()],
            &nk,
            &mut r,
            &ALLOW,
            NOW,
            &mut VecSink::default(),
            vp.crypto(),
        )
}
fn read(
    account: &Account,
    dirs: &mut RosterView,
    live: &[&Space],
    s: &Space,
    it: &SealedItem,
    p: &Provider,
) -> Result<Vec<u8>, CoreError> {
    let m = s.membership_at_current_epoch().unwrap();
    let au = account.content_read_authority(live.iter().copied())?;
    let mut d = SpaceAuthorDirectory {
        rosters: dirs,
        membership: &m,
    }
    .for_content(au);
    item::open_item_with_ref(
        it,
        &it.trusted_ref(),
        s.history(),
        &mut d,
        NOW,
        p.crypto(),
        &mut VecSink::default(),
    )
    .map(|x| x.to_vec())
}
fn save(account: &Account, p: &Provider, dev: &Device, live: &[&Space]) -> Result<(), CoreError> {
    let snap = account.snapshot_with_spaces(export_provider(p), live)?;
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut st = StateStore::new(&mut ks, dev.id);
    let sealed = seal_export(&mut st, None, &snap, p)?;
    let q = Provider::new().unwrap();
    let state = st.open_with_inventory(&sealed, q.crypto(), &mut VecSink::default(), |b, i| {
        import_storage(&q, b, i)
    })?;
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    Account::from_restored_with_spaces(&q, &dev.twin(), account.id(), state, &ids).map(|_| ())
}

fn order(with_bridge: bool) {
    let mut pair = Pair::new(true);
    let (l, mut la) = late();
    let (m, mut ma) = person(64);
    let mut dir = BTreeMap::from([
        (pair.a.device.account, pair.account.roster().clone()),
        (l.device.account, la.roster().clone()),
        (m.device.account, ma.roster().clone()),
    ]);
    let v = pair.account.author_ref().roster_version;
    let mut mp = ma.roster().clone();
    let c = pair
        .sender_space
        .add_person(
            &pair.a.p,
            &pair.a.device,
            v,
            &mut mp,
            vec![m.device.key_package(&m.p).unwrap()],
            NOW,
        )
        .unwrap();

    let ms = Space::join(&m.p, &m.device, &c.welcome.unwrap(), &mut dir, NOW).unwrap();
    let mg = MlsGroup::load(m.p.storage(), &GroupId::from_slice(&ms.id().0))
        .unwrap()
        .unwrap();
    let c = pair
        .sender_space
        .remove_person(&pair.a.p, &pair.a.device, v, m.device.account)
        .unwrap();

    drop(c); // mallory is now a former member, with the key of an old epoch
    let (hg, h) = hostile(&mg, &m, &l, 177, &mut dir);
    la.content_read_authority([&h]).unwrap();
    if with_bridge {
        bridge(&mg, &hg, &m, &mut ma, &la, &h, &l.p).unwrap();
    }
    // now really added to S
    let mut person = la.roster().clone();
    let c = pair
        .sender_space
        .add_person(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            &mut person,
            vec![l.device.key_package(&l.p).unwrap()],
            NOW,
        )
        .unwrap();

    let s = Space::join(&l.p, &l.device, &c.welcome.unwrap(), &mut dir, NOW).unwrap();
    let it = pair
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
    let mut r = pair.account.roster().clone();
    assert_eq!(
        read(&la, &mut r, &[&s, &h], &s, &it, &l.p),
        Ok(b"live".to_vec())
    );
    save(&la, &l.p, &l.device, &[&s, &h]).unwrap();
    save(&la, &l.p, &l.device, &[&s]).unwrap();
}
#[test]
fn claim_before_join() {
    order(false)
}
#[test]
fn verified_bridge_before_join() {
    order(true)
}

// S is held live but the inventory never mentions it
#[test]
fn join_registers_before_inventory_and_real_adoption_wins() {
    let mut pair = Pair::new(true);
    let it = pair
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
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let (hg, h) = hostile(&pair.alice, &pair.a, &pair.b, 177, &mut dir);
    let mut r = pair.account.roster().clone();
    let s = &pair.receiver_space;
    assert!(pair.receiver_account.lineage.lock().unwrap().holds(s.id()));
    assert_eq!(
        read(&pair.receiver_account, &mut r, &[&h], s, &it, &pair.b.p),
        Ok(b"live".to_vec())
    );
    bridge(
        &pair.alice,
        &hg,
        &pair.a,
        &mut pair.account,
        &pair.receiver_account,
        &h,
        &pair.b.p,
    )
    .unwrap();
    assert_eq!(
        read(&pair.receiver_account, &mut r, &[s, &h], s, &it, &pair.b.p),
        Ok(b"live".to_vec())
    );
    save(&pair.receiver_account, &pair.b.p, &pair.b.device, &[s, &h]).unwrap();
    let (second, other) = hostile(&pair.alice, &pair.a, &pair.b, 181, &mut dir);
    bridge(
        &pair.alice,
        &second,
        &pair.a,
        &mut pair.account,
        &pair.receiver_account,
        &other,
        &pair.b.p,
    )
    .unwrap();
    save(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[s, &h, &other],
    )
    .unwrap();
    let target = GroupId::from_slice(&[55; 32]);
    let (c, mut m) = pair.suspend(&target);
    let (_, w) = pair.build(&c).unwrap();
    m.resume(&pair.b.p, &w, |_| Ok(())).unwrap();
}

// hostile P claims S; P itself migrates natively (or by bridge) to H. S must stay usable.
fn nested(native: bool, pid: u8) {
    let mut pair = Pair::new(true);
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let (pa, pb) = hostile(&pair.alice, &pair.a, &pair.b, pid, &mut dir);
    let s_id = pair.receiver_space.id();
    pair.receiver_account
        .content_read_authority([&pair.receiver_space, &pb])
        .unwrap();
    save(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[&pair.receiver_space, &pb],
    )
    .unwrap();
    let h = if native {
        let live = std::mem::replace(&mut pair.receiver_space, pb);
        pair.sender_space = wrap(
            MlsGroup::load(pair.a.p.storage(), pa.group_id())
                .unwrap()
                .unwrap(),
            &pair.a,
        );
        pair.alice = pa;
        pair.bob = MlsGroup::load(pair.b.p.storage(), pair.alice.group_id())
            .unwrap()
            .unwrap();
        migrate_pair(&mut pair, SpaceId([178; 32]));
        std::mem::replace(&mut pair.receiver_space, live)
    } else {
        let (hg, hs) = hostile(&pa, &pair.a, &pair.b, 178, &mut dir);

        pair.receiver_account
            .content_read_authority([&pair.receiver_space])
            .unwrap();
        bridge(
            &pa,
            &hg,
            &pair.a,
            &mut pair.account,
            &pair.receiver_account,
            &hs,
            &pair.b.p,
        )
        .unwrap();
        hs
    };
    let t = pair
        .receiver_account
        .lineage
        .lock()
        .unwrap()
        .content_context(s_id)
        .map(|c| c.is_some());
    assert_eq!(t, Ok(false));
    save(
        &pair.receiver_account,
        &pair.b.p,
        &pair.b.device,
        &[&pair.receiver_space, &h],
    )
    .unwrap();
    if native {
        // S itself now migrates honestly
        let gid = GroupId::from_slice(&s_id.0);
        pair.alice = MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap();
        pair.bob = MlsGroup::load(pair.b.p.storage(), &gid).unwrap().unwrap();
        pair.sender_space = wrap(
            MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap(),
            &pair.a,
        );
        migrate_pair(&mut pair, SpaceId([190; 32]));
        save(
            &pair.receiver_account,
            &pair.b.p,
            &pair.b.device,
            &[&pair.receiver_space, &h],
        )
        .unwrap();
    }
}
#[test]
fn nested_matched_claim_during_both_migrations() {
    nested(true, 177)
}
#[test]
fn nested_unmatched_claim_during_both_migrations() {
    nested(true, 180)
}
#[test]
fn nested_claim_read_through_bridge() {
    nested(false, 177)
}

// Honest straggler: processed the ReInit, missed the epoch-1 Welcome, added to S' later.
#[test]
fn missed_welcome_then_readmitted() {
    for restart in [false, true] {
        let mut pair = Pair::new(true);
        if restart {
            pair.receiver_account
                .content_read_authority([&pair.receiver_space])
                .unwrap();
        }
        let old = MlsGroup::load(pair.a.p.storage(), pair.alice.group_id())
            .unwrap()
            .unwrap();
        let (c, _m) = pair.suspend(&GroupId::from_slice(&[42; 32]));
        if restart {
            let id = pair.receiver_space.id();
            let snap = pair
                .receiver_account
                .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space])
                .unwrap();
            let mut ks = keystore::InMemoryKeyStore::new().unwrap();
            let mut store = StateStore::new(&mut ks, pair.b.device.id);
            let sealed = seal_export(&mut store, None, &snap, &pair.b.p).unwrap();
            let imported = Provider::new().unwrap();
            let state = store
                .open_with_inventory(
                    &sealed,
                    imported.crypto(),
                    &mut VecSink::default(),
                    |b, i| import_storage(&imported, b, i),
                )
                .unwrap();
            let (account, mut spaces) = Account::from_restored_with_spaces(
                &imported,
                &pair.b.device,
                pair.receiver_account.id(),
                state,
                &[id],
            )
            .unwrap();
            pair.receiver_space = spaces.remove(&id).unwrap();
            pair.receiver_account = account;
            pair.b.p = imported;
        }
        let (mut new, _) = pair.build(&c).unwrap();
        let first = MlsGroup::load(pair.a.p.storage(), new.group_id())
            .unwrap()
            .unwrap();
        // Welcome withheld; the admin removes and re-adds the device
        let bi = new
            .members()
            .find(|x| x.signature_key == pair.b.device.public_key())
            .unwrap()
            .index;
        new.remove_members(&pair.a.p, pair.a.device.signer(), &[bi])
            .unwrap();
        new.merge_pending_commit(&pair.a.p).unwrap();
        let (_, w, _) = new
            .add_members(
                &pair.a.p,
                pair.a.device.signer(),
                &[pair.b.device.key_package(&pair.b.p).unwrap()],
            )
            .unwrap();
        new.merge_pending_commit(&pair.a.p).unwrap();
        let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
        let s2 = Space::join(
            &pair.b.p,
            &pair.b.device,
            &encode(&w).unwrap(),
            &mut dir,
            NOW,
        )
        .unwrap();
        bridge(
            &old,
            &first,
            &pair.a,
            &mut pair.account,
            &pair.receiver_account,
            &s2,
            &pair.b.p,
        )
        .unwrap();
        // The bridge opens history through S'. It does not end the wait for
        // the accepted upgrade, so S stays closed and stays in the saved list.
        let s = pair.receiver_space.id();
        let check = |account: &Account| {
            assert_eq!(
                account.historical_context(s).err(),
                Some(CoreError::MigrationRejected)
            );
            account.historical_context_via(s2.id(), s).unwrap();
            let table = account.lineage.lock().unwrap();
            assert!(table.holds(s));
            assert!(table.holds(s2.id()));
        };
        check(&pair.receiver_account);
        // Without S the save works, and S stays closed until its Welcome comes.
        let (without, _, _) =
            attacks::restart(&pair.receiver_account, &pair.b.p, &pair.b.device, &[&s2]).unwrap();
        assert!(without.frozen(s).unwrap().suspension.is_some());
        assert_eq!(
            without.historical_context(s).err(),
            Some(CoreError::MigrationRejected)
        );
        let (restored, spaces, _) = attacks::restart(
            &pair.receiver_account,
            &pair.b.p,
            &pair.b.device,
            &[&pair.receiver_space, &s2],
        )
        .unwrap();
        check(&restored);
        assert!(!spaces[&s].mls_group().is_active());
        assert!(spaces[&s2.id()].mls_group().is_active());
    }
}

/// Without the device's live account an invitation is refused before anything is stored,
/// and it can still be accepted once the account is there.
#[test]
fn an_invitation_waits_for_the_devices_live_account() {
    let (l, mut la) = person(63);
    let (m, mut ma) = person(64);
    let mut roster = la.roster().clone();
    let mut dir = BTreeMap::from([
        (l.device.account, roster.clone()),
        (m.device.account, ma.roster().clone()),
    ]);
    let mut space = Space::create(&m.p, &m.device, Default::default(), NOW).unwrap();
    let version = ma.author_ref().roster_version;
    let package = vec![l.device.key_package(&l.p).unwrap()];
    let welcome = space
        .add_person(&m.p, &m.device, version, &mut roster, package, NOW)
        .unwrap()
        .welcome
        .unwrap();
    drop(la);
    let refused = Space::join(&l.p, &l.device, &welcome, &mut dir, NOW);
    assert_eq!(refused.err(), Some(CoreError::AccountRequired));
    let gid = GroupId::from_slice(&space.id().0);
    assert!(MlsGroup::load(l.p.storage(), &gid).unwrap().is_none());
    let (code, key) = crate::generate_recovery_key(&l.p).unwrap();
    let seal = code.seal_keypair(l.device.account, l.p.crypto()).unwrap();
    let _live = Account::create(&l.p, &l.device, key, seal.public, NOW).unwrap();
    Space::join(&l.p, &l.device, &welcome, &mut dir, NOW).unwrap();
}

/// The app decides which spaces it saves. If it leaves out one with an accepted upgrade,
/// the Welcome still finishes the upgrade as long as the old group is in its MLS storage.
/// Without that group the invitation is lost, and somebody has to invite the device again.
#[test]
fn an_accepted_upgrade_left_out_of_a_save_needs_the_old_group() {
    for deleted in [false, true] {
        let mut pair = Pair::new(true);
        let s = pair.receiver_space.id();
        let (committer, _) = pair.suspend(&GroupId::from_slice(&[42; 32]));
        let (mut new, welcome) = pair.build(&committer).unwrap();
        let device = &pair.b.device;
        if deleted {
            attacks::delete_group(&pair.b.p, s);
        }
        let (account, _, q) =
            attacks::restart(&pair.receiver_account, &pair.b.p, device, &[]).unwrap();
        assert!(account.frozen(s).unwrap().suspension.is_some());
        let left = MlsGroup::load(q.storage(), &GroupId::from_slice(&s.0)).unwrap();
        assert_eq!(left.is_none(), deleted);
        if let Some(old) = left {
            let mut pending = Pending::from_suspended(&account, &old).unwrap();
            let joined = pending.resume(&q, &welcome, |_| Ok(())).unwrap();
            let joined = wrap_in(joined.unwrap(), device, &q);
            save(&account, &q, device, &[&joined]).unwrap();
            assert_eq!(
                account.lineage.lock().unwrap().successor(s),
                Some(joined.id())
            );
            continue;
        }
        let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
        assert!(Space::join(&q, device, &welcome, &mut dir, NOW).is_err());
        let old = new
            .members()
            .find(|m| m.signature_key == device.public_key())
            .unwrap();
        let (p, signer) = (&pair.a.p, pair.a.device.signer());
        new.remove_members(p, signer, &[old.index]).unwrap();
        new.merge_pending_commit(p).unwrap();
        let package = device.key_package(&q).unwrap();
        let (_, again, _) = new.add_members(p, signer, &[package]).unwrap();
        let joined = Space::join(&q, device, &encode(&again).unwrap(), &mut dir, NOW).unwrap();
        save(&account, &q, device, &[&joined]).unwrap();
    }
}

// Removed from S, S migrates, re-added to S' as a late joiner, same process lifetime.
#[test]
fn removed_then_admitted_to_successor() {
    {
        let mut pair = Pair::new(true);
        let (l, mut la) = late();
        let mut dir = BTreeMap::from([
            (pair.a.device.account, pair.account.roster().clone()),
            (l.device.account, la.roster().clone()),
        ]);
        let mut person = la.roster().clone();
        let v = pair.account.author_ref().roster_version;
        let c = pair
            .sender_space
            .add_person(
                &pair.a.p,
                &pair.a.device,
                v,
                &mut person,
                vec![l.device.key_package(&l.p).unwrap()],
                NOW,
            )
            .unwrap();

        pair.receiver_space
            .process(&pair.b.p, &c.commit, &mut dir, NOW)
            .unwrap();
        let mut s = Space::join(&l.p, &l.device, &c.welcome.unwrap(), &mut dir, NOW).unwrap();
        la.content_read_authority([&s]).unwrap();
        let c = pair
            .sender_space
            .remove_person(&pair.a.p, &pair.a.device, v, l.device.account)
            .unwrap();

        pair.receiver_space
            .process(&pair.b.p, &c.commit, &mut dir, NOW)
            .unwrap();
        s.process(&l.p, &c.commit, &mut dir, NOW).unwrap();
        assert!(!s.mls_group().is_active());
        assert!(!la.lineage.lock().unwrap().holds(s.id()));

        let gid = pair.alice.group_id().clone();
        pair.alice = MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap();
        pair.bob = MlsGroup::load(pair.b.p.storage(), &gid).unwrap().unwrap();
        let old = MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap();
        migrate_pair(&mut pair, SpaceId([42; 32]));
        let first = MlsGroup::load(pair.a.p.storage(), pair.alice.group_id())
            .unwrap()
            .unwrap();
        let (_, w, _) = pair
            .alice
            .add_members(
                &pair.a.p,
                pair.a.device.signer(),
                &[l.device.key_package(&l.p).unwrap()],
            )
            .unwrap();
        pair.alice.merge_pending_commit(&pair.a.p).unwrap();
        let s2 = Space::join(&l.p, &l.device, &encode(&w).unwrap(), &mut dir, NOW).unwrap();
        bridge(&old, &first, &pair.a, &mut pair.account, &la, &s2, &l.p).unwrap();
    }
}

// Stale live handle after native retirement; then migrated member reopens own bridge
#[test]
fn stale_handle_cannot_reverse_local_retirement() {
    let mut pair = Pair::new(true);
    pair.receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    // separate handle of S kept from before the migration
    let gid = pair.bob.group_id().clone();
    let stale = wrap(
        MlsGroup::load(pair.b.p.storage(), &gid).unwrap().unwrap(),
        &pair.b,
    );
    let (_hg, h) = hostile(&pair.alice, &pair.a, &pair.b, 177, &mut dir);
    let old = MlsGroup::load(pair.a.p.storage(), &gid).unwrap().unwrap();
    migrate_pair(&mut pair, SpaceId([42; 32]));
    let first = MlsGroup::load(pair.a.p.storage(), pair.alice.group_id())
        .unwrap()
        .unwrap();
    pair.receiver_account
        .content_read_authority([&h, &stale, &pair.receiver_space])
        .unwrap();
    let t = pair.receiver_account.lineage.lock().unwrap();
    assert!(!t.holds(stale.id()));
    assert!(stale.mls_group().is_active());
    assert!(t.content_context(stale.id()).unwrap().is_some());
    drop(t);
    assert_eq!(
        save(
            &pair.receiver_account,
            &pair.b.p,
            &pair.b.device,
            &[&stale, &pair.receiver_space]
        ),
        Err(CoreError::SuccessorForkDetected)
    );
    bridge(
        &old,
        &first,
        &pair.a,
        &mut pair.account,
        &pair.receiver_account,
        &pair.receiver_space,
        &pair.b.p,
    )
    .unwrap();
}

#[test]
fn foreign_inventory_is_not_a_local_membership() {
    let pair = Pair::new(true);
    let (other, foreign) = late();
    let space = Space::create(&other.p, &other.device, Default::default(), NOW).unwrap();
    assert!(foreign.lineage.lock().unwrap().holds(space.id()));
    pair.receiver_account
        .content_read_authority([&space])
        .unwrap();
    assert!(!pair
        .receiver_account
        .lineage
        .lock()
        .unwrap()
        .holds(space.id()));
}
