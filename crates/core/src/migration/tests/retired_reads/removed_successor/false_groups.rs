//! A member can make a second group with the real space's ID, invite this device and
//! remove it again. That must neither keep the device out of the real space nor end an
//! upgrade it prepares later.
use super::*;
use crate::roster::RosterView;

mod entries;
mod origins;
mod walk;

const REAL: u64 = 4;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Attempt {
    None,
    Unsaved,
    Saved,
}

/// The app's saves: the counter and the last sealed one.
struct Saves<'a> {
    store: StateStore<'a, keystore::InMemoryKeyStore>,
    last: Option<Vec<u8>>,
    n: u64,
}

impl<'a> Saves<'a> {
    fn new(keys: &'a mut keystore::InMemoryKeyStore, pair: &Pair) -> Self {
        Self {
            store: StateStore::new(keys, pair.a.device.id),
            last: None,
            n: 0,
        }
    }

    fn save(&mut self, pair: &Pair, held: &[&Space]) -> Result<(), CoreError> {
        let snapshot = pair
            .account
            .snapshot_with_spaces(export_storage(&pair.a), held)?;
        let saved = seal_export(&mut self.store, self.last.as_deref(), &snapshot, &pair.a.p)?;
        self.n += 1;
        self.store.commit(self.n)?;
        self.last = Some(saved);
        Ok(())
    }

    fn restart(&mut self, pair: &mut Pair, ids: &[SpaceId]) -> BTreeMap<SpaceId, Space> {
        restart_a(pair, &mut self.store, self.last.as_deref().unwrap(), ids)
    }
}

fn directory(pair: &mut Pair) -> BTreeMap<AccountId, RosterView> {
    BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())])
}

/// The real space at epoch `REAL`, held and saved by A.
fn real_space() -> (Pair, SpaceId) {
    let mut pair = Pair::new(true);
    let id = pair.sender_space.id();
    let mut dir = directory(&mut pair);
    while pair.sender_space.epoch() < REAL {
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
    (pair, id)
}

/// B removes A from the real space, and A's app deletes the inactive group.
fn leave_real(pair: &mut Pair, id: SpaceId) {
    let removal = remove_a(pair);
    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
    let mut dir = directory(pair);
    pair.sender_space
        .process(&pair.a.p, &removal, &mut dir, NOW)
        .unwrap();
    assert!(!pair.sender_space.mls_group().is_active());
    delete_group(pair, id);
}

fn delete_group(pair: &Pair, id: SpaceId) {
    let gid = GroupId::from_slice(&id.0);
    if let Some(mut old) = MlsGroup::load(pair.a.p.storage(), &gid).unwrap() {
        old.delete(pair.a.p.storage()).unwrap();
    }
}

/// B's honest invitation to the real space.
fn invite_real(pair: &mut Pair) -> Vec<u8> {
    let (_, welcome, _) = pair
        .bob
        .add_members(
            &pair.b.p,
            pair.b.device.signer(),
            &[pair.a.device.key_package(&pair.a.p).unwrap()],
        )
        .unwrap();
    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
    encode(&welcome).unwrap()
}

fn join(pair: &mut Pair, welcome: &[u8]) -> Result<Space, CoreError> {
    let mut dir = directory(pair);
    Space::join(&pair.a.p, &pair.a.device, welcome, &mut dir, NOW)
}

fn join_real(pair: &mut Pair) -> Result<Space, CoreError> {
    let welcome = invite_real(pair);
    join(pair, &welcome)
}

/// A group with the real ID and lineage, made with B's device and separate storage.
struct FalseGroup {
    p: Provider,
    group: MlsGroup,
}

impl FalseGroup {
    /// Invite A at `epoch`.
    fn invite(pair: &mut Pair, id: SpaceId, epoch: u64) -> (Self, Vec<u8>) {
        let copied = pair.bob.extensions().clone();
        Self::invite_with(pair, id, epoch, copied)
    }

    /// The maker also chooses the origin, which is one of the extensions.
    fn invite_with(
        pair: &mut Pair,
        id: SpaceId,
        epoch: u64,
        ext: Extensions<GroupContext>,
    ) -> (Self, Vec<u8>) {
        let real = std::mem::replace(&mut pair.b.p, Provider::new().unwrap());
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(crate::GOTTHARD_SUITE)
            .capabilities(crate::space::capabilities())
            .use_ratchet_tree_extension(true)
            .with_group_context_extensions(ext)
            .build();
        let (p, device) = (&pair.b.p, &pair.b.device);
        let mut group = MlsGroup::new_with_group_id(
            p,
            device.signer(),
            &config,
            GroupId::from_slice(&id.0),
            device.credential_with_key(),
        )
        .unwrap();
        while group.epoch().as_u64() + 1 < epoch {
            group
                .self_update(p, device.signer(), LeafNodeParameters::default())
                .unwrap();
            group.merge_pending_commit(p).unwrap();
        }
        let package = pair.a.device.key_package(&pair.a.p).unwrap();
        let (_, welcome, _) = group.add_members(p, device.signer(), &[package]).unwrap();
        group.merge_pending_commit(p).unwrap();
        let welcome = encode(&welcome).unwrap();
        assert_eq!(group.epoch().as_u64(), epoch);
        let p = std::mem::replace(&mut pair.b.p, real);
        (Self { p, group }, welcome)
    }

    fn join(pair: &mut Pair, id: SpaceId, epoch: u64) -> (Self, Result<Space, CoreError>) {
        let (made, welcome) = Self::invite(pair, id, epoch);
        let joined = join(pair, &welcome);
        (made, joined)
    }

    fn remove(&mut self, pair: &mut Pair, space: &mut Space) {
        let index = self
            .group
            .members()
            .find(|m| m.signature_key == pair.a.device.public_key())
            .unwrap()
            .index;
        let (removal, _, _) = self
            .group
            .remove_members(&self.p, pair.b.device.signer(), &[index])
            .unwrap();
        let mut dir = directory(pair);
        space
            .process(&pair.a.p, &encode(&removal).unwrap(), &mut dir, NOW)
            .unwrap();
        assert!(!space.mls_group().is_active());
    }
}

/// Prepare an upgrade in the group A holds now.
fn prepare_upgrade(pair: &mut Pair, space: &mut Space) {
    pair.alice = loaded(&pair.a.p, &[space.id()]).unwrap().pop().unwrap();
    std::mem::swap(&mut pair.sender_space, space);
    pair.propose(&GroupId::from_slice(&[85; 32]));
    std::mem::swap(&mut pair.sender_space, space);
}

/// Post with a key this device holds, as a queue would do it later.
fn post(pair: &mut Pair, key: &crate::history::HistoryKey) {
    pair.account
        .seal_item(key, ItemId([9; 16]), 1, ContentType::File, b"x", &pair.a.p)
        .unwrap();
}

/// What the device does in the first group before it joins the second one.
#[derive(Clone, Copy, Debug)]
struct Case {
    first: Group,
    second: Group,
    posted: bool,
    attempt: Attempt,
    removed: bool,
    restart: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Group {
    Real,
    False(u64),
}

impl Case {
    fn all() -> Vec<Self> {
        let mut all = Vec::new();
        for (first, second) in [
            (Group::Real, Group::Real), // the control without a false group
            (Group::Real, Group::False(1)),
            (Group::Real, Group::False(20)),
            (Group::False(1), Group::Real),
            (Group::False(20), Group::Real),
        ] {
            for attempt in [Attempt::None, Attempt::Unsaved, Attempt::Saved] {
                for bits in 0..8 {
                    all.push(Self {
                        first,
                        second,
                        posted: bits & 1 != 0,
                        attempt,
                        removed: bits & 2 != 0,
                        restart: bits & 4 != 0,
                    });
                }
            }
        }
        all
    }

    fn run(self) {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        let mut made = None;
        let mut space = if let Group::False(epoch) = self.first {
            saves.save(&pair, &[&pair.sender_space]).unwrap();
            leave_real(&mut pair, id);
            let (group, joined) = FalseGroup::join(&mut pair, id, epoch);
            made = Some(group);
            joined.unwrap()
        } else {
            take_real(&mut pair)
        };
        if self.posted {
            post(&mut pair, &space.current_history_key().unwrap().clone());
        }
        if self.attempt == Attempt::Saved {
            prepare_upgrade(&mut pair, &mut space);
        }
        saves.save(&pair, &[&space]).unwrap();
        if self.attempt == Attempt::Unsaved {
            prepare_upgrade(&mut pair, &mut space);
        }
        match &mut made {
            Some(made) if self.removed => made.remove(&mut pair, &mut space),
            None => {
                let removal = remove_a(&mut pair);
                pair.bob.merge_pending_commit(&pair.b.p).unwrap();
                if self.removed {
                    let mut dir = directory(&mut pair);
                    space.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
                }
            }
            _ => {}
        }
        if self.restart {
            let held: &[&Space] = if self.removed { &[] } else { &[&space] };
            let ids: &[SpaceId] = if self.removed { &[] } else { &[id] };
            saves.save(&pair, held).unwrap();
            saves.restart(&mut pair, ids);
        }
        // Only the app can make room for another group with this ID.
        delete_group(&pair, id);
        let next = match self.second {
            Group::Real => join_real(&mut pair),
            Group::False(epoch) => FalseGroup::join(&mut pair, id, epoch).1,
        }
        .unwrap();
        let own = next.own();
        assert_ne!(own, space.own());
        // An attempt ends with a removal. Without one its record stays and does nothing.
        let kept = self.attempt != Attempt::None && !self.removed;
        for _ in 0..2 {
            saves.save(&pair, &[&next]).unwrap();
            let epoch = next.epoch();
            assert_eq!(saves.restart(&mut pair, &[id])[&id].epoch(), epoch);
            let old = pair.account.frozen_lineages.contains_key(&space.own());
            assert_eq!(old, kept);
        }
        let mut next = saves.restart(&mut pair, &[id]).remove(&id).unwrap();
        assert_eq!(next.own(), own);
        prepare_upgrade(&mut pair, &mut next);
        saves.save(&pair, &[&next]).unwrap();
        saves.restart(&mut pair, &[id]);
        let record = &pair.account.frozen_lineages[&own];
        assert_eq!(record.seals.cutoff(), next.epoch());
    }
}

/// A's handle on the real space. The pair gets a spare one it never uses.
fn take_real(pair: &mut Pair) -> Space {
    let (p, device) = (&pair.a.p, &pair.a.device);
    let spare = Space::create(p, device, Default::default(), NOW).unwrap();
    std::mem::replace(&mut pair.sender_space, spare)
}

/// Whatever the device did before, it can join, save, restart and upgrade.
#[test]
fn every_second_group_can_be_joined_saved_and_upgraded() {
    let all = Case::all();
    let failed: Vec<_> = std::thread::scope(|scope| {
        let parts: Vec<_> = all
            .chunks(all.len() / 8)
            .map(|part| {
                scope.spawn(|| {
                    let fails = |c: &&Case| std::panic::catch_unwind(|| c.run()).is_err();
                    part.iter().filter(fails).collect::<Vec<_>>()
                })
            })
            .collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
}

/// The other member of `made` proposes an upgrade to `target`. An honest app refuses an ID
/// it knows, so this one forgets everything first.
fn propose_upgrade(pair: &mut Pair, made: &mut FalseGroup, target: SpaceId) -> (Vec<u8>, Space) {
    let id = SpaceId::from_group_id(made.group.group_id()).unwrap();
    *pair.receiver_account.lineage.lock().unwrap() = Default::default();
    let rule = crate::space::SpaceRule::read(made.group.extensions(), id).unwrap();
    let group = loaded(&made.p, &[id]).unwrap().pop().unwrap();
    let theirs = Space::from_admitted_group(group, id, rule, &pair.b.device, NOW, &made.p).unwrap();
    let ext = lineage_extensions(&made.group, &made.p);
    let message = stage(
        &made.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, &theirs).unwrap(),
        &mut made.group,
        &pair.b.device,
        GroupId::from_slice(&target.0),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    (message, theirs)
}

fn receive_upgrade(pair: &mut Pair, space: &Space, message: &[u8]) -> Result<Pending, CoreError> {
    let mut mine = loaded(&pair.a.p, &[space.id()]).unwrap().pop().unwrap();
    receive(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, space).unwrap(),
        &mut mine,
        message,
        |_, _, _, _| Ok(()),
    )
}

/// The other member makes the new group and invites A. `made` is the new group then.
fn build_upgrade(pair: &mut Pair, made: &mut FalseGroup, theirs: &Space) -> Vec<u8> {
    let committer = confirm(
        &made.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, theirs).unwrap(),
        &mut made.group,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let package = pair.a.device.key_package(&pair.a.p).unwrap();
    let (group, welcome) = committer
        .build(&made.p, &pair.b.device, vec![package], |_| Ok(()))
        .unwrap();
    made.group = group;
    welcome.unwrap()
}

/// Accept an upgrade that the false group's only other member proposes.
fn accept_upgrade(pair: &mut Pair, made: &mut FalseGroup, space: &Space) -> (Pending, Space) {
    accept_upgrade_to(pair, made, space, SpaceId([85; 32]))
}

fn accept_upgrade_to(
    pair: &mut Pair,
    made: &mut FalseGroup,
    space: &Space,
    target: SpaceId,
) -> (Pending, Space) {
    let (message, theirs) = propose_upgrade(pair, made, target);
    (receive_upgrade(pair, space, &message).unwrap(), theirs)
}

/// The false group is gone for good once its upgrade is accepted. Nobody can remove the
/// device from it any more, so nothing may depend on such a removal.
#[test]
fn an_upgrade_accepted_in_a_false_group_does_not_keep_the_device_out() {
    for epoch in [2, 20] {
        for restart in [false, true] {
            let (mut pair, id) = real_space();
            let mut keys = keystore::InMemoryKeyStore::new().unwrap();
            let mut saves = Saves::new(&mut keys, &pair);
            saves.save(&pair, &[&pair.sender_space]).unwrap();
            leave_real(&mut pair, id);
            let (mut made, joined) = FalseGroup::join(&mut pair, id, epoch);
            let space = joined.unwrap();
            accept_upgrade_to(&mut pair, &mut made, &space, SpaceId([84; 32]));
            saves.save(&pair, &[&space]).unwrap();
            if restart {
                saves.restart(&mut pair, &[id]);
            }
            delete_group(&pair, id);
            let real = join_real(&mut pair).unwrap();
            saves.save(&pair, &[&real]).unwrap();
            let mut real = saves.restart(&mut pair, &[id]).remove(&id).unwrap();
            assert!(pair.account.frozen_lineages[&space.own()]
                .suspension
                .is_some());
            prepare_upgrade(&mut pair, &mut real);
            saves.save(&pair, &[&real]).unwrap();
        }
    }
}

/// An app may join again from outside in a copy of its storage and throw the copy away.
#[test]
fn a_discarded_rejoin_changes_nothing_for_the_old_membership() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let mut space = take_real(&mut pair);
    let key = space.current_history_key().unwrap().clone();
    post(&mut pair, &key);
    let info = pair
        .receiver_space
        .export_group_info(&pair.b.p, &pair.b.device)
        .unwrap();
    let copy = Provider::new().unwrap();
    let mut dir = directory(&mut pair);
    let (again, _) = Space::rejoin_external(&copy, &pair.a.device, &info, &mut dir, NOW).unwrap();
    assert_ne!(again.own(), space.own());
    drop(again);
    post(&mut pair, &key);
    let list = pair.account.lineage.lock().unwrap();
    assert_eq!(list.observed(space.own()).unwrap().len(), 2);
    drop(list);
    prepare_upgrade(&mut pair, &mut space);
    saves.save(&pair, &[&space]).unwrap();
    saves.restart(&mut pair, &[id]);
    assert!(pair.account.frozen_lineages.contains_key(&space.own()));
}

/// Joining again from outside draws a new number, and what the person wrote before
/// stays provable.
#[test]
fn own_entries_from_before_an_external_rejoin_stay_provable() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    let space = take_real(&mut pair);
    let key = space.current_history_key().unwrap().clone();
    post(&mut pair, &key);
    let written = pair
        .account
        .snapshot(Vec::new())
        .unwrap()
        .index
        .checkpoints();
    assert!(!written.is_empty());
    saves.save(&pair, &[&space]).unwrap();
    let info = pair
        .receiver_space
        .export_group_info(&pair.b.p, &pair.b.device)
        .unwrap();
    delete_group(&pair, id);
    let mut dir = directory(&mut pair);
    let (again, _) =
        Space::rejoin_external(&pair.a.p, &pair.a.device, &info, &mut dir, NOW).unwrap();
    assert_ne!(again.own(), space.own());
    saves.save(&pair, &[&again]).unwrap();
    let spaces = saves.restart(&mut pair, &[id]);
    assert_eq!(spaces[&id].own(), again.own());
    let restored = pair.account.snapshot(Vec::new()).unwrap();
    assert_eq!(restored.index.checkpoints(), written);
}

/// Both members finish the upgrade of the real space. A gets the successor.
fn finish_real(pair: &mut Pair, space: Space, target: SpaceId) -> Space {
    let id = space.id();
    pair.sender_space = space;
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    let group = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), id).unwrap();
    pair.receiver_space =
        Space::from_admitted_group(group, id, rule, &pair.b.device, NOW, &pair.b.p).unwrap();
    migrate_pair(pair, target);
    take_real(pair)
}

/// The real space is upgraded for good while a record from a false group is still there.
#[test]
fn a_finished_upgrade_of_the_real_space_can_be_saved_next_to_an_old_record() {
    let mut failed = Vec::new();
    for attempt in [None, Some(false), Some(true)] {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        saves.save(&pair, &[&pair.sender_space]).unwrap();
        leave_real(&mut pair, id);
        let (mut made, joined) = FalseGroup::join(&mut pair, id, 20);
        let mut space = joined.unwrap();
        match attempt {
            None => {}
            Some(false) => prepare_upgrade(&mut pair, &mut space),
            Some(true) => drop(accept_upgrade(&mut pair, &mut made, &space)),
        }
        delete_group(&pair, id);
        let real = join_real(&mut pair).unwrap();
        saves.save(&pair, &[&real]).unwrap();
        let next = finish_real(&mut pair, real, SpaceId([86; 32]));
        if let Err(e) = saves.save(&pair, &[&next]) {
            failed.push((attempt, e));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// All between two saves: the false group removes the device, which ends its prepared
/// upgrade there, and the real space is upgraded for good.
#[test]
fn a_removal_and_the_real_upgrade_may_fall_into_one_save() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    saves.save(&pair, &[&pair.sender_space]).unwrap();
    leave_real(&mut pair, id);
    let (mut made, joined) = FalseGroup::join(&mut pair, id, 20);
    let mut space = joined.unwrap();
    prepare_upgrade(&mut pair, &mut space);
    saves.save(&pair, &[&space]).unwrap();
    made.remove(&mut pair, &mut space);
    delete_group(&pair, id);
    let real = join_real(&mut pair).unwrap();
    let next = finish_real(&mut pair, real, SpaceId([86; 32]));
    saves.save(&pair, &[&next]).unwrap();
}

/// Records from false groups must not be taken for those of the upgraded real space.
#[test]
fn old_content_stays_readable_next_to_records_from_false_groups() {
    for _ in 0..4 {
        let (mut pair, id) = real_space();
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut saves = Saves::new(&mut keys, &pair);
        saves.save(&pair, &[&pair.sender_space]).unwrap();
        leave_real(&mut pair, id);
        // Numbers are random, so several records make a wrong choice likely to show.
        for n in 0..3u8 {
            let (mut made, joined) = FalseGroup::join(&mut pair, id, 20);
            accept_upgrade_to(
                &mut pair,
                &mut made,
                &joined.unwrap(),
                SpaceId([80 + n; 32]),
            );
            delete_group(&pair, id);
        }
        pair.sender_space = join_real(&mut pair).unwrap();
        pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
        pair.receiver_space = wrap(&pair.b, id);
        let cutoff = pair.sender_space.epoch();
        let item = publish(&pair).item;
        let mut history = crate::history::HistoryChain::new();
        history.insert(pair.sender_space.current_history_key().unwrap().clone());
        let (page, body) = retire(&mut pair);
        let tip = SpaceId([88; 32]);
        let next = wrap(&pair.a, tip);
        saves.save(&pair, &[&next]).unwrap();
        let spaces = saves.restart(&mut pair, &[tip]);
        assert_eq!(pair.account.frozen_lineages.len(), 4);
        let seals = pair.account.retirement_seals(id).unwrap().unwrap();
        assert_eq!(seals.cutoff(), cutoff);

        let key = historical_key(&mut pair);
        let lineage = Lineage::decode_exact(&body).unwrap();
        let mut scratch = [0; 160];
        let crypto = pair.a.p.crypto();
        let table = verify_author_table([page], &lineage, &mut scratch, crypto).unwrap();
        let hash = crate::authorship::object_hash(
            crate::authorship::SignedKind::Item,
            &item.header.tls_serialize_detached().unwrap(),
            crate::authorship::ciphertext_hash(&item.nonce, &item.ct, crypto).unwrap(),
            pair.account.author_ref(),
            crypto,
        )
        .unwrap();
        let local = pair.account.local_acceptance(id, hash).unwrap();
        let authority = pair.account.content_read_authority(spaces.values());
        let mut dir = SpaceAuthorDirectory {
            rosters: pair.receiver_account.roster(),
            membership: &[],
        }
        .for_content(authority.unwrap());
        dir.retired = Some(RetiredReadEvidence {
            membership: &table,
            key: &key,
            coverage: ObjectCoverage::AcceptedHere(&local),
        });
        let opened = item::open_item_with_ref(
            &item,
            &item.trusted_ref(),
            &history,
            &mut dir,
            NOW,
            crypto,
            &mut VecSink::default(),
        );
        assert_eq!(opened.unwrap().as_slice(), b"item");
    }
}

fn wrap(actor: &Actor, id: SpaceId) -> Space {
    let group = loaded(&actor.p, &[id]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), id).unwrap();
    Space::from_admitted_group(group, id, rule, &actor.device, NOW, &actor.p).unwrap()
}

/// A remaining limit. Once an upgrade is finished inside a false group, its space ID is
/// closed on this device, and the real space with it. Opening it again would let a second
/// group lift the protection of old content in a space that was really replaced. Saving
/// still works, and a space with a new ID is the way out.
#[test]
fn an_upgrade_finished_in_a_false_group_closes_the_real_space() {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut saves = Saves::new(&mut keys, &pair);
    saves.save(&pair, &[&pair.sender_space]).unwrap();
    leave_real(&mut pair, id);
    let (mut made, joined) = FalseGroup::join(&mut pair, id, 20);
    let space = joined.unwrap();
    let (mut pending, theirs) = accept_upgrade(&mut pair, &mut made, &space);
    let welcome = build_upgrade(&mut pair, &mut made, &theirs);
    pending
        .resume(&pair.a.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let next = wrap(&pair.a, SpaceId([85; 32]));
    delete_group(&pair, id);
    for _ in 0..2 {
        let welcome = invite_real(&mut pair);
        let real = join(&mut pair, &welcome);
        assert_eq!(real.err(), Some(CoreError::SuccessorForkDetected));
        saves.save(&pair, &[&next]).unwrap();
        saves.restart(&mut pair, &[next.id()]);
        // Undo the invitation, so that the real space can invite the device again.
        remove_a(&mut pair);
        pair.bob.merge_pending_commit(&pair.b.p).unwrap();
    }
    let (_, fresh) = FalseGroup::join(&mut pair, SpaceId([99; 32]), 1);
    saves.save(&pair, &[&next, &fresh.unwrap()]).unwrap();
}
