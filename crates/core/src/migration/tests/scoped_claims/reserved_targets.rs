//! The ID of an accepted upgrade belongs to that upgrade until it ends (GOT-41 I1).
use super::attacks::{add_member, delete_group, group_with, restart, rosters};
use super::*;

const TARGET: SpaceId = SpaceId([42; 32]);
const NEVER: CoreError = CoreError::SuccessorForkDetected;

fn gid(id: SpaceId) -> GroupId {
    GroupId::from_slice(&id.0)
}

fn storage(p: &Provider) -> std::collections::HashMap<Vec<u8>, Vec<u8>> {
    p.storage().values.read().unwrap().clone()
}

fn section_8(account: &Account, space: &Space) -> Vec<u8> {
    let snap = account.snapshot_with_spaces(Vec::new(), &[space]).unwrap();
    snap.sections[7].1.clone()
}

/// A stranger who knows the target ID.
struct Mallory {
    actor: Actor,
    ext: Extensions<GroupContext>,
    dir: BTreeMap<AccountId, RosterView>,
}

impl Mallory {
    fn new(pair: &mut Pair) -> Self {
        let (actor, mut account) = person(64);
        let dir = rosters(pair, &actor, &mut account);
        // SpaceRule names no group, so an unrelated space's extensions are valid.
        let donor = Space::create(&actor.p, &actor.device, Default::default(), NOW).unwrap();
        let ext = donor.mls_group().extensions().clone();
        Self { actor, ext, dir }
    }
    /// An ordinary group under `id` with both devices of the pair in it.
    fn invite(&self, pair: &Pair, id: SpaceId) -> Invitation {
        self.invite_with(self.ext.clone(), pair, id)
    }
    fn invite_with(&self, ext: Extensions<GroupContext>, pair: &Pair, id: SpaceId) -> Invitation {
        let existing = MlsGroup::load(self.actor.p.storage(), &gid(id)).unwrap();
        if let Some(mut old) = existing {
            old.delete(self.actor.p.storage()).unwrap();
        }
        let (group, welcome) = group_with(ext, id, &self.actor, &[&pair.a, &pair.b]);
        let info = group
            .export_group_info(self.actor.p.crypto(), self.actor.device.signer(), true)
            .unwrap();
        Invitation {
            welcome,
            info: encode(&info).unwrap(),
        }
    }
}

struct Invitation {
    welcome: Vec<u8>,
    info: Vec<u8>,
}

impl Invitation {
    fn join(&self, by: &Actor, m: &mut Mallory) -> Result<Space, CoreError> {
        Space::join(&by.p, &by.device, &self.welcome, &mut m.dir, NOW)
    }
    /// Both ways in are refused and leave every stored byte as it was.
    #[track_caller]
    fn refused(&self, by: &Actor, m: &mut Mallory, expected: CoreError) {
        let before = storage(&by.p);
        assert_eq!(self.join(by, m).err(), Some(expected.clone()));
        assert_eq!(
            Space::rejoin_external(&by.p, &by.device, &self.info, &mut m.dir, NOW).err(),
            Some(expected)
        );
        assert!(storage(&by.p) == before, "a refusal changed the MLS store");
    }
}

fn reopen(pair: &mut Pair, committer: bool) {
    let (actor, account, space) = if committer {
        (&mut pair.a, &mut pair.account, &mut pair.sender_space)
    } else {
        (
            &mut pair.b,
            &mut pair.receiver_account,
            &mut pair.receiver_space,
        )
    };
    let id = space.id();
    let before = section_8(account, space);
    let (restored, mut spaces, p) = restart(account, &actor.p, &actor.device, &[&*space]).unwrap();
    *account = restored;
    *space = spaces.remove(&id).unwrap();
    actor.p = p;
    // The reservation is worked out again. It is never saved.
    assert_eq!(section_8(account, space), before);
}

#[test]
fn waiting_device_stores_no_other_group_under_the_target() {
    for restarted in [false, true] {
        let mut pair = Pair::new(true);
        let mut m = Mallory::new(&mut pair);
        let (committer, mut waiting) = pair.suspend(&gid(TARGET));
        let (_, welcome) = if restarted {
            reopen(&mut pair, false);
            waiting =
                Pending::from_suspended(&pair.receiver_account, pair.receiver_space.mls_group())
                    .unwrap();
            pair.build(&committer).unwrap()
        } else {
            pair.build(&committer).unwrap()
        };
        let before = section_8(&pair.receiver_account, &pair.receiver_space);
        let hostile = m.invite(&pair, TARGET);
        hostile.refused(&pair.b, &mut m, NEVER);
        // The exact Lineage of the accepted upgrade makes no difference.
        let ext = committer.proposal.extensions().clone();
        let copy = m.invite_with(ext, &pair, TARGET);
        copy.refused(&pair.b, &mut m, NEVER);
        assert_eq!(
            section_8(&pair.receiver_account, &pair.receiver_space),
            before
        );
        // Other invitations still work, and so does the real one.
        let other = m.invite(&pair, SpaceId([43; 32]));
        other.join(&pair.b, &mut m).unwrap();
        waiting
            .resume(&pair.b.p, &welcome, |_| Ok(()))
            .unwrap()
            .unwrap();
    }
}

#[test]
fn committer_stores_no_other_group_before_it_builds() {
    for restarted in [false, true] {
        let mut pair = Pair::new(true);
        let mut m = Mallory::new(&mut pair);
        let (mut committer, mut waiting) = pair.suspend(&gid(TARGET));
        if restarted {
            reopen(&mut pair, true);
            committer =
                Pending::from_suspended(&pair.account, pair.sender_space.mls_group()).unwrap();
        }
        let hostile = m.invite(&pair, TARGET);
        hostile.refused(&pair.a, &mut m, NEVER);
        let (_, welcome) = pair.build(&committer).unwrap();
        waiting
            .resume(&pair.b.p, &welcome, |_| Ok(()))
            .unwrap()
            .unwrap();
    }
}

// The finished upgrade keeps its frozen record, so a restart must not bring the
// reservation back. Here the app deleted the new space and the device is added again
// with the same origin (a different origin is still refused by check_origin).
#[test]
fn an_installed_successor_ends_the_reservation() {
    for restarted in [false, true] {
        let mut pair = Pair::new(true);
        let mut m = Mallory::new(&mut pair);
        migrate_pair(&mut pair, TARGET);
        let ext = pair.receiver_space.mls_group().extensions().clone();
        if restarted {
            reopen(&mut pair, false);
        }
        delete_group(&pair.b.p, TARGET);
        let again = m.invite_with(ext, &pair, TARGET);
        again.join(&pair.b, &mut m).unwrap();
    }
}

#[test]
fn an_abandoned_upgrade_ends_the_reservation() {
    for restarted in [false, true] {
        let mut pair = Pair::new(true);
        let mut m = Mallory::new(&mut pair);
        pair.suspend(&gid(TARGET));
        let hostile = m.invite(&pair, TARGET);
        hostile.refused(&pair.b, &mut m, NEVER);
        // An ordinary commit through the older handle wins the same parent.
        pair.receiver_space
            .self_update(&pair.b.p, &pair.b.device, &mut m.dir, NOW)
            .unwrap();
        if restarted {
            // Nothing can be saved until the next migration call drops the record.
            MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap();
            reopen(&mut pair, false);
        }
        let later = m.invite(&pair, TARGET);
        later.join(&pair.b, &mut m).unwrap();
    }
}

#[test]
fn a_losing_upgrade_reserves_nothing() {
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let lost = SpaceId([141; 32]);
    pair.propose(&gid(lost));
    let ext = lineage_extensions(&pair.bob, &pair.b.p);
    let wire = stage(
        &pair.b.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
        &mut pair.bob,
        &pair.b.device,
        gid(TARGET),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    // A staged proposal reserves nothing on its own device either.
    let early = m.invite(&pair, TARGET);
    early.join(&pair.b, &mut m).unwrap();
    receive(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
        &mut pair.alice,
        &wire,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let winner = m.invite(&pair, TARGET);
    winner.refused(&pair.a, &mut m, NEVER);
    let loser = m.invite(&pair, lost);
    loser.join(&pair.a, &mut m).unwrap();
}

// One ID cannot belong to two upgrades, or the first Welcome to arrive blocks the other.
#[test]
fn a_second_upgrade_cannot_name_a_reserved_target() {
    let mut pair = Pair::new(true);
    let mut dir = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    let mut theirs = Space::create(&pair.a.p, &pair.a.device, Default::default(), NOW).unwrap();
    let added = theirs
        .sync_person(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            &mut pair.account.roster().clone(),
            vec![pair.b.device.key_package(&pair.b.p).unwrap()],
            NOW,
        )
        .unwrap()
        .unwrap();
    let ours = Space::join(
        &pair.b.p,
        &pair.b.device,
        &added.welcome.unwrap(),
        &mut dir,
        NOW,
    )
    .unwrap();
    let mut group = loaded(&pair.a.p, &[theirs.id()]).unwrap().pop().unwrap();
    let ext = lineage_extensions(&group, &pair.a.p);
    let second = stage(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, &theirs).unwrap(),
        &mut group,
        &pair.a.device,
        gid(TARGET),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    // The same goes for an upgrade of the device's own account group.
    let later = TimeSample {
        wall_secs: NOW.wall_secs + 100_000,
        mono_secs: NOW.mono_secs + 100_000,
        ..NOW
    };
    let mut sink = VecSink::default();
    let third = pair
        .account
        .stage_reinit(
            &pair.a.p,
            &pair.a.device,
            TARGET,
            crate::GOTTHARD_SUITE,
            later,
            &mut sink,
        )
        .unwrap();
    let (committer, mut waiting) = pair.suspend(&gid(TARGET));

    let before = storage(&pair.b.p);
    let mut own = loaded(&pair.b.p, &[ours.id()]).unwrap().pop().unwrap();
    assert_eq!(
        receive(
            &pair.b.p,
            &ALLOW,
            MigrationHistory::space(&mut pair.receiver_account, &ours).unwrap(),
            &mut own,
            &second,
            |_, _, _, _| Ok(()),
        )
        .err(),
        Some(NEVER)
    );
    assert!(own.is_active());
    assert_eq!(
        pair.receiver_account
            .receive_reinit(&pair.b.p, &third, later, &mut sink)
            .err(),
        Some(NEVER)
    );
    // The committing device is bound by its reservation too.
    assert_eq!(
        confirm(
            &pair.a.p,
            &ALLOW,
            MigrationHistory::space(&mut pair.account, &theirs).unwrap(),
            &mut group,
            |_, _, _| Ok(()),
        )
        .err(),
        Some(NEVER)
    );
    assert_eq!(
        pair.account
            .confirm_reinit(&pair.a.p, later, &mut sink)
            .err(),
        Some(NEVER)
    );
    // The waiting device cannot propose either of them itself.
    let ext = lineage_extensions(&own, &pair.b.p);
    assert_eq!(
        stage(
            &pair.b.p,
            &ALLOW,
            MigrationHistory::space(&mut pair.receiver_account, &ours).unwrap(),
            &mut own,
            &pair.b.device,
            gid(TARGET),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Ok(()),
        )
        .err(),
        Some(NEVER)
    );
    assert_eq!(
        pair.receiver_account
            .stage_reinit(
                &pair.b.p,
                &pair.b.device,
                TARGET,
                crate::GOTTHARD_SUITE,
                later,
                &mut sink,
            )
            .err(),
        Some(NEVER)
    );
    assert!(storage(&pair.b.p) == before);
    let (_, welcome) = pair.build(&committer).unwrap();
    waiting
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
}

#[test]
fn an_active_space_is_upgraded_before_an_invitation_that_names_it() {
    for restarted in [false, true] {
        let mut pair = Pair::new(true);
        let mut m = Mallory::new(&mut pair);
        let space = pair.receiver_space.id();
        let ext = lineage_extensions(&pair.alice, &pair.a.p);
        if restarted {
            reopen(&mut pair, false);
            pair.bob = loaded(&pair.b.p, &[space]).unwrap().pop().unwrap();
        }
        let later = CoreError::PredecessorUpgradePending { space };
        let early = m.invite_with(ext.clone(), &pair, TARGET);
        early.refused(&pair.b, &mut m, later.clone());
        let elsewhere = m.invite_with(ext, &pair, SpaceId([43; 32]));
        elsewhere.refused(&pair.b, &mut m, later);

        let (committer, mut waiting) = pair.suspend(&gid(TARGET));
        // Now the reservation decides about the same Welcome.
        early.refused(&pair.b, &mut m, NEVER);
        let (_, welcome) = pair.build(&committer).unwrap();
        waiting
            .resume(&pair.b.p, &welcome, |_| Ok(()))
            .unwrap()
            .unwrap();
        // The retry worked because the first refusal kept the KeyPackage.
        elsewhere.join(&pair.b, &mut m).unwrap();
    }
    // The stored group decides, not whether the account has listed it.
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let space = pair.receiver_space.id();
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let (restored, _, p) = restart(&pair.receiver_account, &pair.b.p, &pair.b.device, &[]).unwrap();
    assert!(!restored.lineage.lock().unwrap().holds(space));
    pair.receiver_account = restored;
    pair.b.p = p;
    let later = CoreError::PredecessorUpgradePending { space };
    let early = m.invite_with(ext, &pair, TARGET);
    early.refused(&pair.b, &mut m, later);
}

#[test]
fn an_invitation_that_can_never_be_admitted_is_not_worth_a_retry() {
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let early = m.invite_with(ext, &pair, TARGET);
    m.dir.remove(&m.actor.device.account);
    let unknown = CoreError::AdmissionDenied(crate::AdmissionReason::UnknownAccount);
    early.refused(&pair.b, &mut m, unknown);
}

#[test]
fn only_a_direct_predecessor_space_has_to_go_first() {
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let (middle, _) = group_with(ext, SpaceId([50; 32]), &m.actor, &[&pair.a]);
    let deeper = lineage_extensions(&middle, &m.actor.p);
    let invitation = m.invite_with(deeper, &pair, SpaceId([51; 32]));
    invitation.join(&pair.b, &mut m).unwrap();

    // An account group is never the predecessor of a space, so it is refused
    // outright rather than asking for a retry (account-claim rule).
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    let mut claim = crate::history::bridge::Lineage::decode_exact(
        &ext.unknown(crate::space::LINEAGE).unwrap().0,
    )
    .unwrap();
    claim.fields.old_space = pair.receiver_account.id();
    let body = UnknownExtension(claim.encode().unwrap());
    ext.add_or_replace(Extension::Unknown(crate::space::LINEAGE, body))
        .unwrap();
    let invitation = m.invite_with(ext, &pair, SpaceId([52; 32]));
    invitation.refused(&pair.b, &mut m, NEVER);
}

#[test]
fn a_device_removed_from_the_space_need_not_wait() {
    let mut pair = Pair::new(true);
    let (l, mut la) = late();
    let mut dir = rosters(&mut pair, &l, &mut la);
    let mut s = add_member(&mut pair, &l, &mut la, &mut dir);
    let old = loaded(&pair.a.p, &[s.id()]).unwrap().pop().unwrap();
    let ext = lineage_extensions(&old, &pair.a.p);
    let (_, welcome) = group_with(ext, TARGET, &pair.a, &[&pair.b, &l]);
    let mut join = || Space::join(&l.p, &l.device, &welcome, &mut dir, NOW);
    assert_eq!(
        join().err(),
        Some(CoreError::PredecessorUpgradePending { space: s.id() })
    );
    let version = pair.account.author_ref().roster_version;
    let commit = pair
        .sender_space
        .remove_person(&pair.a.p, &pair.a.device, version, l.device.account)
        .unwrap();
    let mut rosters = rosters(&mut pair, &l, &mut la);
    s.process(&l.p, &commit.commit, &mut rosters, NOW).unwrap();
    Space::join(&l.p, &l.device, &welcome, &mut dir, NOW).unwrap();
}

// An ordinary join cannot open the real Welcome, because that needs the resumption
// secret. The client has to offer it to the waiting upgrade, and can still do so.
#[test]
fn an_ordinary_join_does_not_spoil_the_real_welcome() {
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let wire = pair.propose(&gid(TARGET));
    let committer = confirm(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let (_, welcome) = pair.build(&committer).unwrap();
    let real = Invitation {
        welcome,
        info: Vec::new(),
    };
    let unopened = Some(CoreError::Mls("Welcome processing failed"));
    // It arrives before the ReInit.
    let before = storage(&pair.b.p);
    assert_eq!(real.join(&pair.b, &mut m).err(), unopened);
    assert!(storage(&pair.b.p) == before);
    let ordinary = pair
        .sender_space
        .self_update(&pair.a.p, &pair.a.device, &mut m.dir, NOW)
        .unwrap();
    let mut waiting = receive(
        &pair.b.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
        &mut pair.bob,
        &wire,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let before = storage(&pair.b.p);
    assert_eq!(real.join(&pair.b, &mut m).err(), unopened);
    // Once accepted, a commit from another member cannot undo the upgrade.
    assert!(pair
        .receiver_space
        .process(&pair.b.p, &ordinary.commit, &mut m.dir, NOW)
        .is_err());
    assert!(storage(&pair.b.p) == before);
    let hostile = m.invite(&pair, TARGET);
    hostile.refused(&pair.b, &mut m, NEVER);
    waiting
        .resume(&pair.b.p, &real.welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
}

/// Runs `act` at the first roster lookup, like a second call on the same device.
struct Interrupted<'a, F: FnOnce()> {
    dir: &'a mut BTreeMap<AccountId, RosterView>,
    act: Option<F>,
}

impl<F: FnOnce()> crate::policy::RosterDirectory for Interrupted<'_, F> {
    fn view(&mut self, account: &AccountId) -> Option<&mut RosterView> {
        if let Some(act) = self.act.take() {
            act();
        }
        self.dir.get_mut(account)
    }
}

// The ID is free when the call starts. The upgrade takes it during the roster lookup.
fn upgrade_during_admission(external: bool, install: bool) {
    let mut pair = Pair::new(true);
    let mut m = Mallory::new(&mut pair);
    let wire = pair.propose(&gid(TARGET));
    let committer = confirm(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let (real, welcome) = pair.build(&committer).unwrap();
    let hostile = m.invite(&pair, TARGET);
    let mut stored = None;
    let mut waiting = None;
    let mut dir = Interrupted {
        dir: &mut m.dir,
        act: Some(|| {
            let mut pending = receive(
                &pair.b.p,
                &ALLOW,
                MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
                &mut pair.bob,
                &wire,
                |_, _, _, _| Ok(()),
            )
            .unwrap();
            if install {
                pending
                    .resume(&pair.b.p, &welcome, |_| Ok(()))
                    .unwrap()
                    .unwrap();
            }
            stored = Some(storage(&pair.b.p));
            waiting = Some(pending);
        }),
    };
    let result = if external {
        Space::rejoin_external(&pair.b.p, &pair.b.device, &hostile.info, &mut dir, NOW).err()
    } else {
        Space::join(&pair.b.p, &pair.b.device, &hostile.welcome, &mut dir, NOW).err()
    };
    let expected = match install {
        false => NEVER,
        true => CoreError::Mls("space group operation failed"),
    };
    assert_eq!(result, Some(expected), "external {external}");
    assert!(
        storage(&pair.b.p) == stored.unwrap(),
        "a refusal changed the MLS store"
    );
    if !install {
        waiting
            .unwrap()
            .resume(&pair.b.p, &welcome, |_| Ok(()))
            .unwrap()
            .unwrap();
    }
    let kept = MlsGroup::load(pair.b.p.storage(), &gid(TARGET))
        .unwrap()
        .unwrap();
    assert_eq!(
        kept.epoch_authenticator().as_slice(),
        real.epoch_authenticator().as_slice()
    );
}

#[test]
fn an_invitation_cannot_overtake_an_upgrade_accepted_meanwhile() {
    upgrade_during_admission(false, false);
}

#[test]
fn an_invitation_cannot_overwrite_a_successor_installed_meanwhile() {
    upgrade_during_admission(false, true);
}

#[test]
fn a_rejoin_cannot_overtake_an_upgrade_accepted_meanwhile() {
    upgrade_during_admission(true, false);
}

#[test]
fn a_rejoin_cannot_overwrite_a_successor_installed_meanwhile() {
    upgrade_during_admission(true, true);
}
