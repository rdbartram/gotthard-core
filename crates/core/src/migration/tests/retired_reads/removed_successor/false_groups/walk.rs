//! Nothing another member causes may stop this device from saving.
use super::*;
use crate::history::{
    lineage_index::{LineageObserver, Observation},
    HistoryKey,
};
use crate::space::LINEAGE;
use proptest::{prelude::*, test_runner::TestRunner};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
enum Step {
    JoinReal,
    JoinFalse(u64, Name, Origin),
    /// An admin of the current group removes the device.
    Removed,
    Prepare,
    /// An ordinary commit of the other member. It beats a prepared upgrade.
    Update,
    /// A new attempt that is refused.
    Refused,
    /// The other member of a false group proposes an upgrade.
    Accept(Name),
    /// It also finishes that upgrade.
    Resume,
    /// The real space is upgraded for good. Later steps use its successor.
    Finish,
    /// A queued post for any group held so far.
    Post(usize),
    /// An object of the same space ID, with any epochs a dishonest member may invent.
    Object(u64, u64, bool),
    Restart,
}

/// The ID that the maker of a false group chooses for it, or for its upgrade.
#[derive(Clone, Copy, Debug)]
enum Name {
    Real,
    /// The first real space, also after its upgrade.
    First,
    Other(u8),
}

#[derive(Clone, Copy, Debug)]
enum Origin {
    Real,
    None,
    /// It claims to descend from the real space.
    Claimed,
}

fn name() -> impl Strategy<Value = Name> {
    prop_oneof![
        3 => Just(Name::Real),
        1 => Just(Name::First),
        2 => (50..53u8).prop_map(Name::Other),
    ]
}

fn origin() -> impl Strategy<Value = Origin> {
    prop_oneof![
        3 => Just(Origin::Real),
        2 => Just(Origin::None),
        1 => Just(Origin::Claimed),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    let epoch = || prop_oneof![0..30u64, Just(u64::MAX)];
    prop_oneof![
        3 => Just(Step::JoinReal),
        4 => (prop_oneof![Just(1), 2..24u64], name(), origin())
            .prop_map(|(epoch, name, origin)| Step::JoinFalse(epoch, name, origin)),
        2 => Just(Step::Removed),
        5 => Just(Step::Prepare),
        2 => Just(Step::Update),
        5 => Just(Step::Refused),
        3 => name().prop_map(Step::Accept),
        3 => Just(Step::Resume),
        2 => Just(Step::Finish),
        2 => (0..8usize).prop_map(Step::Post),
        4 => (epoch(), epoch(), any::<bool>()).prop_map(|(a, b, held)| {
            Step::Object(a.min(b), a.max(b), held)
        }),
        1 => Just(Step::Restart),
    ]
}

struct Walk<'a> {
    pair: Pair,
    id: SpaceId,
    saves: Saves<'a>,
    space: Option<Space>,
    made: Option<FalseGroup>,
    in_real: bool,
    open: bool,
    keys: Vec<HistoryKey>,
    objects: u8,
    finished: u8,
    plain: Extensions<GroupContext>,
    /// B's handle for the upgrade of a false group that A accepted.
    accepted: Option<Space>,
    /// What the device must remember. Anything else a false group may still claim.
    held: BTreeSet<SpaceId>,
    ended: BTreeSet<SpaceId>,
    closed: BTreeSet<SpaceId>,
    origins: BTreeMap<SpaceId, Option<Vec<u8>>>,
    reserved: BTreeMap<SpaceId, SpaceId>,
}

fn lineage(ext: &Extensions<GroupContext>) -> Option<Vec<u8>> {
    ext.unknown(LINEAGE).map(|body| body.0.clone())
}

/// Whether the group claims to descend from `id`. It can't be upgraded to that ID then, on
/// any device.
fn descends_from(ext: &Extensions<GroupContext>, id: SpaceId) -> bool {
    let body = lineage(ext);
    let mut next = body.as_deref();
    while let Some(bytes) = next {
        let parent = crate::history::bridge::Lineage::decode_exact(bytes).unwrap();
        if parent.fields.old_space == id {
            return true;
        }
        next = parent.prev_lineage;
    }
    false
}

impl Walk<'_> {
    fn save(&mut self) {
        let held: Vec<_> = self.space.iter().collect();
        self.saves.save(&self.pair, &held).unwrap();
    }

    /// The real space, or its successor. Only the app can make room for another group.
    fn real(&self) -> SpaceId {
        SpaceId::from_group_id(self.pair.bob.group_id()).unwrap()
    }

    fn id(&self, name: Name) -> SpaceId {
        match name {
            Name::Real => self.real(),
            Name::First => self.id,
            Name::Other(n) => SpaceId([n; 32]),
        }
    }

    fn knows(&self, id: SpaceId) -> bool {
        self.held.contains(&id)
            || self.ended.contains(&id)
            || self.closed.contains(&id)
            || self.origins.contains_key(&id)
            || self.reserved.contains_key(&id)
    }

    /// Whether a group with this ID and origin contradicts what the device knows.
    fn contradicts(&self, id: SpaceId, ext: &Extensions<GroupContext>) -> bool {
        self.closed.contains(&id)
            || self.reserved.contains_key(&id)
            || self.origins.get(&id).is_some_and(|o| *o != lineage(ext))
    }

    /// The group was upgraded to `next`.
    fn upgraded(&mut self, id: SpaceId, next: &Space) {
        self.closed.insert(id);
        self.held.remove(&id);
        let origin = lineage(next.mls_group().extensions());
        self.origins.insert(next.id(), origin);
    }

    fn suspended(&self) -> bool {
        self.space.as_ref().is_some_and(|s| {
            let record = self.pair.account.frozen_lineages.get(&s.own());
            record.is_some_and(|r| r.suspension.is_some())
        })
    }

    fn leave_group(&mut self) {
        if let Some(space) = &self.space {
            delete_group(&self.pair, space.id());
        }
        delete_group(&self.pair, self.real());
        self.accepted = None;
    }

    fn joined(&mut self, space: Space) {
        self.keys.push(space.current_history_key().unwrap().clone());
        self.held.insert(space.id());
        self.space = Some(space);
        self.open = true;
    }

    /// An upgraded space that is still open can't be left out of a save.
    fn must_be_saved(&self) -> Option<SpaceId> {
        let id = self.space.as_ref()?.id();
        (self.origins.contains_key(&id) && !self.closed.contains(&id)).then_some(id)
    }

    /// The app deleted `lost` to make room, and then the invitation was refused. It gets the
    /// space back from its last save.
    fn refused(&mut self, lost: Option<SpaceId>) {
        self.space = None;
        if let Some(id) = lost {
            let mut spaces = self.saves.restart(&mut self.pair, &[id]);
            self.space = spaces.remove(&id);
            self.held = BTreeSet::from([id]);
        } else {
            self.made = None;
        }
    }

    fn take(&mut self, step: Step) {
        let invited = match step {
            Step::JoinReal => Some(self.real()),
            Step::JoinFalse(_, name, _) => Some(self.id(name)),
            _ => None,
        };
        let mut lost = None;
        if let Some(id) = invited {
            lost = self.must_be_saved();
            if lost.is_some() && self.suspended() {
                return;
            }
            if lost.is_some_and(|held| held != id) {
                self.take(Step::Removed);
                lost = None;
            }
            if lost.is_some() {
                self.save();
            }
            self.leave_group();
        }
        let real = self.real();
        let suspended = self.suspended();
        let refused = Some(CoreError::SuccessorForkDetected);
        let pair = &mut self.pair;
        match step {
            Step::JoinReal => {
                if self.in_real {
                    remove_a(pair);
                    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
                }
                let joined = join_real(pair);
                // A false group may have taken the ID while the device didn't know it.
                if self.contradicts(real, self.pair.bob.extensions()) {
                    assert_eq!(joined.err(), refused);
                    self.in_real = false;
                    origins::undo_invitation(&mut self.pair);
                    self.refused(lost);
                } else {
                    (self.in_real, self.made) = (true, None);
                    self.joined(joined.unwrap());
                }
            }
            Step::JoinFalse(epoch, name, origin) => {
                let claimed = lineage_extensions(&self.pair.bob, &self.pair.b.p);
                // No group can descend from itself or from its successor.
                let fits = !matches!(name, Name::First) && real != self.id(name);
                let (id, ext) = (
                    self.id(name),
                    match origin {
                        Origin::Claimed if fits => claimed,
                        Origin::Real if fits => self.pair.bob.extensions().clone(),
                        Origin::Real if real == self.id(name) => self.pair.bob.extensions().clone(),
                        _ => self.plain.clone(),
                    },
                );
                if matches!(name, Name::Other(_)) {
                    delete_group(&self.pair, id);
                }
                let bad = self.contradicts(id, &ext);
                let (made, welcome) = FalseGroup::invite_with(&mut self.pair, id, epoch, ext);
                let joined = join(&mut self.pair, &welcome);
                if bad {
                    assert_eq!(joined.err(), refused);
                    self.refused(lost);
                } else {
                    self.made = Some(made);
                    self.joined(joined.unwrap());
                }
            }
            Step::Removed => {
                // An accepted upgrade has closed the group for removals.
                let Some(mut space) = self.space.take_if(|_| !suspended) else {
                    return;
                };
                self.held.remove(&space.id());
                self.ended.insert(space.id());
                if let Some(mut made) = self.made.take() {
                    made.remove(pair, &mut space);
                } else {
                    let removal = remove_a(pair);
                    pair.bob.merge_pending_commit(&pair.b.p).unwrap();
                    let mut dir = directory(pair);
                    space.process(&pair.a.p, &removal, &mut dir, NOW).unwrap();
                    self.in_real = false;
                }
                delete_group(pair, space.id());
            }
            Step::Prepare | Step::Accept(_) | Step::Finish if !self.open => {}
            Step::Prepare => {
                if let Some(space) = &mut self.space {
                    prepare_upgrade(pair, space);
                    self.open = false;
                }
            }
            Step::Update | Step::Refused if suspended => {}
            Step::Refused if !self.open && self.space.is_some() => {
                self.take(Step::Update);
                self.take(Step::Refused);
            }
            Step::Update => {
                let Some(space) = &mut self.space else {
                    return;
                };
                let (group, p) = match &mut self.made {
                    Some(made) => (&mut made.group, &made.p),
                    None => (&mut pair.bob, &pair.b.p),
                };
                let update = group
                    .self_update(p, pair.b.device.signer(), LeafNodeParameters::default())
                    .unwrap();
                let update = encode(update.commit()).unwrap();
                group.merge_pending_commit(p).unwrap();
                let mut dir = directory(pair);
                space.process(&pair.a.p, &update, &mut dir, NOW).unwrap();
                self.open = true;
            }
            Step::Refused => {
                let Some(space) = &self.space else {
                    return;
                };
                let mut group = loaded(&pair.a.p, &[space.id()]).unwrap().pop().unwrap();
                let ext = lineage_extensions(&group, &pair.a.p);
                let staged = stage(
                    &pair.a.p,
                    &DENY,
                    MigrationHistory::space(&mut pair.account, space).unwrap(),
                    &mut group,
                    &pair.a.device,
                    GroupId::from_slice(&[85; 32]),
                    crate::GOTTHARD_SUITE,
                    ext,
                    |_, _, _| Ok(()),
                );
                assert!(staged.is_err());
            }
            Step::Accept(name) => {
                let target = self.id(name);
                let known = self.knows(target);
                let pair = &mut self.pair;
                let (Some(space), Some(made)) = (&self.space, &mut self.made) else {
                    return;
                };
                if target == space.id() || descends_from(made.group.extensions(), target) {
                    return;
                }
                let (message, theirs) = propose_upgrade(pair, made, target);
                let received = receive_upgrade(pair, space, &message);
                if known {
                    assert_eq!(received.err(), refused);
                    made.group.clear_pending_commit(made.p.storage()).unwrap();
                } else {
                    received.unwrap();
                    self.reserved.insert(target, space.id());
                    self.accepted = Some(theirs);
                    self.open = false;
                }
            }
            Step::Resume => {
                let Some(theirs) = self.accepted.take() else {
                    return;
                };
                let id = theirs.id();
                let made = self.made.as_mut().unwrap();
                let welcome = build_upgrade(pair, made, &theirs);
                let group = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
                let mut pending = Pending::from_suspended(&pair.account, &group).unwrap();
                pending.resume(&pair.a.p, &welcome, |_| Ok(())).unwrap();
                self.reserved.retain(|_, old| *old != id);
                let next = wrap(
                    &pair.a,
                    SpaceId::from_group_id(made.group.group_id()).unwrap(),
                );
                delete_group(pair, id);
                self.upgraded(id, &next);
                self.joined(next);
            }
            Step::Finish => {
                let Some(space) = self.space.take_if(|_| self.made.is_none()) else {
                    return;
                };
                self.finished += 1;
                let next = finish_real(pair, space, SpaceId([100 + self.finished; 32]));
                self.upgraded(real, &next);
                let pair = &mut self.pair;
                // The replaced space is closed for good, whoever invites.
                delete_group(pair, real);
                let (_, again) = FalseGroup::join(pair, real, 20);
                assert_eq!(again.err(), Some(CoreError::SuccessorForkDetected));
                self.joined(next);
            }
            Step::Post(n) => {
                let key = self.keys[n % self.keys.len()].clone();
                post(pair, &key);
            }
            Step::Object(first, last, held) => {
                let state = if held {
                    Observation::Held
                } else {
                    Observation::Accepted
                };
                self.objects += 1;
                LineageObserver(pair.account.lineage.clone())
                    .record(self.id, first..=last, [self.objects; 32], state)
                    .unwrap();
            }
            Step::Restart => {
                self.save();
                let ids: Vec<_> = self.space.iter().map(Space::id).collect();
                let before = self.list();
                let mut spaces = self.saves.restart(&mut self.pair, &ids);
                self.space = ids.first().and_then(|id| spaces.remove(id));
                // Only what was saved is still known.
                self.held = ids.into_iter().collect();
                assert_eq!(self.list(), before, "a saved list is complete");
            }
        }
    }

    /// The current list, unless an upgrade has closed it.
    fn list(&self) -> Option<crate::history::lineage_index::Observed> {
        let own = self.space.as_ref()?.own();
        let record = self.pair.account.frozen_lineages.get(&own);
        if record.is_some_and(|r| r.suspension.is_some()) {
            return None;
        }
        self.pair
            .account
            .lineage
            .lock()
            .unwrap()
            .observed(own)
            .cloned()
    }
}

/// Faults that were found by hand, then sequences on which an earlier version of the random
/// test failed, as short as it could make them.
#[test]
fn sequences_that_failed_before() {
    use {Name::*, Step::*};
    for last in [Prepare, Finish] {
        for steps in [
            // Another group is upgraded to the ID of a space the device was in.
            vec![
                Removed,
                JoinFalse(2, Other(50), Origin::None),
                Accept(Name::Real),
                Resume,
                Removed,
                JoinReal,
            ],
            vec![Finish, JoinFalse(1, Name::Real, Origin::None)],
            vec![Finish, JoinFalse(1, First, Origin::Real)],
            vec![JoinFalse(1, Other(50), Origin::Claimed), Accept(Name::Real)],
        ] {
            run(
                steps.into_iter().map(|step| (step, true)).collect(),
                true,
                last,
            );
        }
        // A refused retry, then joining again without seeing the removal, and no save between.
        run(
            vec![
                (Prepare, true),
                (Update, false),
                (Refused, false),
                (JoinReal, true),
            ],
            true,
            last,
        );
    }
}

#[test]
fn saving_never_fails_because_of_someone_else() {
    // Each case takes most of a second. The macro would let PROPTEST_CASES raise the number.
    let config = ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..Default::default()
    };
    let last = prop_oneof![Just(Step::Prepare), Just(Step::Finish)];
    // The app doesn't save after every step.
    let steps = prop::collection::vec((step(), any::<bool>()), 1..16);
    let walks = (steps, any::<bool>(), last);
    let result = TestRunner::new(config).run(&walks, |(steps, restart, last)| {
        run(steps, restart, last);
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
}

fn run(steps: Vec<(Step, bool)>, restart: bool, last: Step) {
    let (mut pair, id) = real_space();
    let mut keys = keystore::InMemoryKeyStore::new().unwrap();
    let saves = Saves::new(&mut keys, &pair);
    let space = take_real(&mut pair);
    let plain = pair.bob.extensions().clone();
    let mut walk = Walk {
        pair,
        id,
        saves,
        space: None,
        made: None,
        in_real: true,
        open: true,
        keys: Vec::new(),
        objects: 0,
        finished: 0,
        plain,
        accepted: None,
        held: BTreeSet::new(),
        ended: BTreeSet::new(),
        closed: BTreeSet::new(),
        origins: BTreeMap::new(),
        reserved: BTreeMap::new(),
    };
    walk.joined(space);
    for (step, save) in steps {
        walk.take(step);
        if save {
            walk.save();
        }
    }
    if restart {
        walk.take(Step::Restart);
    }
    // The real space is within reach unless a false group took its ID before this device
    // knew it. So is its upgrade.
    walk.take(Step::JoinReal);
    walk.take(Step::Restart);
    walk.take(last);
    walk.save();
}
