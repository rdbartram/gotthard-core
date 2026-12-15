//! Account-group ReInit preconditions on both sides (GOT-41 C3 T9a).
use super::*;
use crate::account::reinit::{AccountReinit, RevokedLeaf};
use crate::events::{NoopSink, SecurityEvent, SecurityEventSink, VecSink};
use crate::recovery::start_recovery;
use crate::roster::{
    RecoveryMode, RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, SignedRoster,
    SignerKind, TenantAccountAccess, TenantHistoryRelease, TenantRecoveryPolicy,
    NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
};

const SUITE: Ciphersuite = crate::GOTTHARD_SUITE;

fn at(secs: u64) -> TimeSample {
    TimeSample {
        wall_secs: NOW.wall_secs + secs,
        mono_secs: NOW.mono_secs + secs,
        ..NOW
    }
}
const SETTLED: u64 = NEW_DEVICE_COOL_OFF_SECS;

struct Side {
    actor: Actor,
    account: Account,
}

impl Side {
    fn stage(&mut self, target: u8, now: TimeSample) -> Result<Vec<u8>, CoreError> {
        self.account.stage_reinit(
            &self.actor.p,
            &self.actor.device,
            SpaceId([target; 32]),
            SUITE,
            now,
            &mut NoopSink,
        )
    }
    /// Confirm or receive where no leaf is revoked.
    fn confirm(&mut self, now: TimeSample) -> Result<Pending, CoreError> {
        self.account
            .confirm_reinit(&self.actor.p, now, &mut NoopSink)
            .map(settled)
    }
    fn receive(&mut self, wire: &[u8], now: TimeSample) -> Result<Pending, CoreError> {
        self.account
            .receive_reinit(&self.actor.p, wire, now, &mut NoopSink)
            .map(settled)
    }
    /// The revoked leaves reported on confirm, or on receive when given a commit.
    fn suspend_with_revoked(&mut self, wire: Option<&[u8]>, now: TimeSample) -> Vec<RevokedLeaf> {
        let result = match wire {
            None => self
                .account
                .confirm_reinit(&self.actor.p, now, &mut NoopSink),
            Some(wire) => self
                .account
                .receive_reinit(&self.actor.p, wire, now, &mut NoopSink),
        };
        let AccountReinit::RemoveFirst { pending, revoked } = result.unwrap() else {
            panic!("no revoked leaf reported")
        };
        assert!(!self.stored().is_active());
        assert_eq!(pending.predecessor, *self.stored().group_id());
        revoked
    }
    /// Stage as a client that skips its own checks.
    fn stage_unchecked(&mut self, target: u8) -> Vec<u8> {
        let mut group = self.stored();
        let extensions = group.extensions().clone();
        stage(
            &self.actor.p,
            &ALLOW,
            MigrationHistory::account(),
            &mut group,
            &self.actor.device,
            GroupId::from_slice(&[target; 32]),
            SUITE,
            extensions,
            |_, _, _| Ok(()),
        )
        .unwrap()
    }
    fn leaf(&self) -> RevokedLeaf {
        RevokedLeaf {
            device: self.actor.device.id,
            signature_key: self.actor.device.public_key().to_vec(),
        }
    }
    fn revoke(&mut self, target: &Side, now: TimeSample) -> SignedRoster {
        self.account
            .propose_revoke(
                target.actor.device.id,
                now,
                self.actor.p.crypto(),
                &mut NoopSink,
            )
            .unwrap()
            .0
    }
    /// Commit membership changes directly, then reload the account around the group.
    fn commit_members(
        &mut self,
        add: Vec<KeyPackage>,
        remove: Option<crate::DeviceId>,
        now: TimeSample,
    ) -> (Vec<u8>, Option<Vec<u8>>) {
        let mut group = self.stored();
        let signer = self.actor.device.signer();
        let (commit, welcome) = if let Some(id) = remove {
            let index = group
                .members()
                .find(|m| crate::device::identity_of(&m.credential).unwrap().1 == id)
                .unwrap()
                .index;
            let (commit, _, _) = group
                .remove_members(&self.actor.p, signer, &[index])
                .unwrap();
            (commit, None)
        } else {
            let (commit, welcome, _) = group.add_members(&self.actor.p, signer, &add).unwrap();
            (commit, Some(encode(&welcome).unwrap()))
        };
        group.merge_pending_commit(&self.actor.p).unwrap();
        self.reload(group, now);
        (encode(&commit).unwrap(), welcome)
    }
    fn reload(&mut self, group: MlsGroup, now: TimeSample) {
        let view = self.account.roster().clone();
        self.account = rebuilt(group, view, &self.actor, now);
    }
    fn stored(&self) -> MlsGroup {
        loaded(&self.actor.p, &[self.account.id()])
            .unwrap()
            .pop()
            .unwrap()
    }
    /// Durable state: every snapshot section, including the successor table.
    fn state(&self) -> Vec<(u16, Vec<u8>)> {
        let bytes = sorted_storage(&self.actor.p);
        self.account.snapshot(bytes).unwrap().sections.clone()
    }
    fn tip(&mut self) -> SignedRoster {
        self.account.roster().history().last().unwrap().clone()
    }
    fn apply(&mut self, next: &SignedRoster, now: TimeSample) -> RosterChange {
        self.account
            .roster()
            .apply(next.clone(), now, self.actor.p.crypto())
            .unwrap()
    }
}

// The in-memory map has no stable order between reads of different instances.
fn sorted_storage(p: &Provider) -> Vec<u8> {
    let map = p.storage().values.read().unwrap();
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort();
    entries
        .into_iter()
        .flat_map(|(k, v)| k.iter().chain(v).copied())
        .collect()
}

fn settled(result: AccountReinit) -> Pending {
    match result {
        AccountReinit::Settled(pending) => pending,
        AccountReinit::RemoveFirst { revoked, .. } => panic!("revoked leaves: {revoked:?}"),
    }
}

fn rebuilt(
    group: MlsGroup,
    view: crate::roster::RosterView,
    actor: &Actor,
    now: TimeSample,
) -> Account {
    let id = SpaceId::from_group_id(group.group_id()).unwrap();
    Account::from_recovered(group, id, view, &actor.device, Default::default(), now)
}

struct Fixture {
    a: Side,
    b: Side,
    code: crate::RecoveryCode,
    tenant: Device,
}

/// Two devices of one account with a delayed tenant signer, both past cool-off at SETTLED.
fn fixture() -> Fixture {
    fixture_with(TenantAccountAccess::Delayed)
}

fn fixture_with(account_access: TenantAccountAccess) -> Fixture {
    let id = AccountId([72; 32]);
    let (a, b, t) = (Actor::new(id), Actor::new(id), Actor::new(id));
    let (code, pk) = crate::generate_recovery_key(&a.p).unwrap();
    let seal = code.seal_keypair(id, a.p.crypto()).unwrap().public;
    let signer = RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: t.device.public_key().to_vec(),
        threshold: 1,
        tenant_policy: Some(TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access,
            history: TenantHistoryRelease::AfterDelay,
        }),
    };
    let tenant = Some((signer, seal.clone()));
    let (mut account, genesis) = Account::create(&a.p, &a.device, pk, seal, tenant, NOW).unwrap();
    assert_eq!(genesis.roster.recovery_mode, RecoveryMode::Escrowed);
    let offer = account.start_pairing(&a.p).unwrap();
    let kp = seal_key_package(&b.p, &offer, &b.device.key_package(&b.p).unwrap()).unwrap();
    let approval = account.approve_device(&a.p, &offer, &kp, NOW).unwrap();
    let joined = Account::join(
        &b.p,
        &b.device,
        &offer,
        &approval.welcome,
        &[genesis, approval.roster],
        &approval.confirmation,
        NOW,
    )
    .unwrap();
    Fixture {
        a: Side { actor: a, account },
        b: Side {
            actor: b,
            account: joined,
        },
        code,
        tenant: t.device,
    }
}

fn successor(parent: &SignedRoster, p: &Provider) -> crate::roster::DeviceRoster {
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    next.removals.clear();
    next
}

fn with_new_device(mut next: crate::roster::DeviceRoster) -> crate::roster::DeviceRoster {
    let d = Actor::new(next.account).device;
    next.devices.push(RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: NOW.wall_secs,
    });
    next
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Block {
    Recovery,
    Tenant,
    Veto,
}
const BLOCKS: [Block; 3] = [Block::Recovery, Block::Tenant, Block::Veto];

impl Fixture {
    /// Pair a third device through A. B follows both the roster and the commit.
    fn pair(&mut self, now: TimeSample) -> Side {
        let c = Actor::new(self.a.actor.device.account);
        let offer = self.a.account.start_pairing(&self.a.actor.p).unwrap();
        let kp = seal_key_package(&c.p, &offer, &c.device.key_package(&c.p).unwrap()).unwrap();
        let approval = self
            .a
            .account
            .approve_device(&self.a.actor.p, &offer, &kp, now)
            .unwrap();
        self.b.apply(&approval.roster, now);
        self.b
            .account
            .process(&self.b.actor.p, &approval.commit, now)
            .unwrap();
        let chain: Vec<_> = self.a.account.roster().history().cloned().collect();
        let account = Account::join(
            &c.p,
            &c.device,
            &offer,
            &approval.welcome,
            &chain,
            &approval.confirmation,
            now,
        )
        .unwrap();
        Side { actor: c, account }
    }

    /// A tenant-signed roster that drops one device, on hold as the tenant must leave it.
    fn tenant_removal(&mut self, target: crate::DeviceId) -> SignedRoster {
        self.tenant_roster(|r| {
            let index = r.devices.iter().position(|d| d.device == target).unwrap();
            r.removals = vec![crate::roster::RemovalSeal::unsealed(
                &r.devices.remove(index),
            )];
        })
    }

    fn tenant_roster(
        &mut self,
        edit: impl FnOnce(&mut crate::roster::DeviceRoster),
    ) -> SignedRoster {
        let mut next = successor(&self.a.tip(), &self.a.actor.p);
        edit(&mut next);
        next.sign(self.tenant.signer(), SignerKind::Recovery)
            .unwrap()
    }

    fn side(&mut self, first: bool) -> &mut Side {
        if first {
            &mut self.a
        } else {
            &mut self.b
        }
    }

    /// Only the chosen device observes the state.
    fn block(&mut self, first: bool, kind: Block, now: TimeSample) -> SignedRoster {
        let parent = self.a.tip();
        let chain: Vec<_> = self.a.account.roster().history().cloned().collect();
        let proposal = if kind == Block::Tenant {
            with_new_device(successor(&parent, &self.a.actor.p))
                .sign(self.tenant.signer(), SignerKind::Recovery)
                .unwrap()
        } else {
            let fresh = Actor::new(parent.roster.account);
            start_recovery(&fresh.p, &self.code, &chain, &fresh.device, now)
                .unwrap()
                .0
        };
        let side = self.side(first);
        assert!(matches!(
            side.apply(&proposal, now),
            RosterChange::PendingRecovery { .. }
        ));
        if kind == Block::Veto {
            let hash = proposal.hash(side.actor.p.crypto()).unwrap();
            side.account
                .roster()
                .deny_pending(
                    hash,
                    side.actor.device.signer(),
                    now,
                    side.actor.p.crypto(),
                    &mut NoopSink,
                )
                .unwrap();
            assert!(side.account.roster().pending().is_none());
        }
        proposal
    }
}

fn refused<T>(result: Result<T, CoreError>) {
    assert_eq!(result.err(), Some(CoreError::MigrationRejected));
}

#[test]
fn account_reinit_blocked_on_both_sides() {
    // Local cool-off alone, with the peer already past its own.
    let mut f = fixture();
    let early = at(SETTLED - 1);
    let before = f.a.state();
    refused(f.a.stage(1, early));
    assert_eq!(f.a.state(), before);
    let wire = f.a.stage(1, at(SETTLED)).unwrap();
    let before = f.b.state();
    refused(f.b.receive(&wire, early));
    assert_eq!(f.b.state(), before);
    f.b.receive(&wire, at(SETTLED)).unwrap();
    f.a.confirm(at(SETTLED)).unwrap();

    let now = at(SETTLED);
    for kind in BLOCKS {
        let mut f = fixture();
        f.block(true, kind, now);
        let before = f.a.state();
        refused(f.a.stage(1, now));
        assert_eq!(f.a.state(), before, "{kind:?}");
        assert!(f.a.stored().pending_commit().is_none());

        // The state arrives after staging and before the committer merges.
        let mut f = fixture();
        let wire = f.a.stage(1, now).unwrap();
        f.block(true, kind, now);
        let before = f.a.state();
        refused(f.a.confirm(now));
        assert_eq!(f.a.state(), before, "{kind:?}");
        assert!(f.a.stored().is_active() && f.a.stored().pending_commit().is_some());

        f.block(false, kind, now);
        let before = f.b.state();
        refused(f.b.receive(&wire, now));
        assert_eq!(f.b.state(), before, "{kind:?}");
        assert!(f.b.stored().is_active());
    }
}

#[test]
fn receiver_rejects_migration_despite_sender_clear_view() {
    let now = at(SETTLED);
    for kind in BLOCKS {
        let mut f = fixture();
        f.block(false, kind, now);
        let wire = f.a.stage(2, now).unwrap();
        f.a.confirm(now).unwrap();
        assert!(!f.a.stored().is_active());
        let (epoch, before) = (f.b.account.epoch(), f.b.state());
        refused(f.b.receive(&wire, now));
        assert_eq!(f.b.account.epoch(), epoch);
        assert_eq!(f.b.state(), before, "{kind:?}");
        assert!(f.b.stored().is_active());
        assert_eq!(
            f.b.account
                .lineage
                .lock()
                .unwrap()
                .successor(f.b.account.id()),
            None
        );
        assert!(
            MlsGroup::load(f.b.actor.p.storage(), &GroupId::from_slice(&[2; 32]))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn account_reinit_allowed_after_real_parent_advance_and_cooloff() {
    let now = at(SETTLED);
    // A device-signed ordinary successor really advances the parent.
    for kind in BLOCKS {
        let mut f = fixture();
        for first in [true, false] {
            f.block(first, kind, now);
        }
        refused(f.a.stage(3, now));
        // Time alone never clears a retained veto.
        if kind == Block::Veto {
            refused(f.a.stage(3, at(SETTLED + 2 * RECOVERY_DELAY_SECS)));
        }
        let next = with_new_device(successor(&f.a.tip(), &f.a.actor.p))
            .sign(f.a.actor.device.signer(), SignerKind::Device)
            .unwrap();
        f.a.apply(&next, now);
        let wire = f.a.stage(3, now).unwrap();
        refused(f.b.receive(&wire, now));
        f.b.apply(&next, now);
        f.b.receive(&wire, now).unwrap();
        f.a.confirm(now).unwrap();
    }

    // A recovery really matures. Its new device then waits out its own cool-off.
    let mut f = fixture();
    let seal = f.a.account.seal_recovery(&f.a.actor.p).unwrap().immediate;
    let mut view = f.a.account.roster().clone();
    let chain: Vec<_> = view.history().cloned().collect();
    let fresh = Actor::new(f.a.actor.device.account);
    let (proposal, _) = start_recovery(&fresh.p, &f.code, &chain, &fresh.device, now).unwrap();
    view.apply(proposal, now, fresh.p.crypto()).unwrap();
    let opened = crate::recovery::open_immediate_seal(
        &f.code,
        &seal,
        fresh.device.account,
        fresh.p.crypto(),
    )
    .unwrap();
    let done = SETTLED + RECOVERY_DELAY_SECS;
    let (account, _) = crate::recovery::complete_recovery(
        &fresh.p,
        &fresh.device,
        &mut view,
        &[],
        &opened.group_info,
        opened.account_group,
        opened.account_epoch,
        at(done),
    )
    .unwrap();
    let mut r = Side {
        actor: fresh,
        account,
    };
    let ready = done + NEW_DEVICE_COOL_OFF_SECS;
    refused(r.stage(4, at(done)));
    refused(r.stage(4, at(ready - 1)));
    // Both clocks must elapse.
    for (wall, mono) in [(ready, done), (done, ready)] {
        refused(r.stage(
            4,
            TimeSample {
                wall_secs: at(wall).wall_secs,
                mono_secs: at(mono).mono_secs,
                ..NOW
            },
        ));
    }
    r.stage(4, at(ready)).unwrap();
    r.confirm(at(ready)).unwrap();
}

#[test]
fn losing_account_committer_follows_the_winner() {
    let now = at(SETTLED);
    // A competing ReInit wins the epoch.
    let mut f = fixture();
    f.a.stage(5, now).unwrap();
    let wire = f.b.stage(6, now).unwrap();
    let mut member = f.a.receive(&wire, now).unwrap();
    assert_eq!(
        member.predecessor_binding().3.group_id(),
        &GroupId::from_slice(&[6; 32])
    );
    let committer = f.b.confirm(now).unwrap();
    let (a, b) = (&f.a.actor, &f.b.actor);
    let (group, welcome) = committer
        .build(
            &b.p,
            &b.device,
            vec![a.device.key_package(&a.p).unwrap()],
            |_| Ok(()),
        )
        .unwrap();
    let adopted = member
        .resume(&a.p, &welcome.unwrap(), |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(
        adopted.epoch_authenticator().as_slice(),
        group.epoch_authenticator().as_slice()
    );

    // An ordinary commit wins the epoch, and the loser can migrate from the next one.
    let mut f = fixture();
    f.a.stage(5, now).unwrap();
    let update = f.b.account.self_update(&f.b.actor.p, now).unwrap();
    f.a.account
        .process(&f.a.actor.p, &update.commit, now)
        .unwrap();
    assert!(f.a.stored().pending_commit().is_none());
    let wire = f.a.stage(7, now).unwrap();
    f.b.receive(&wire, now).unwrap();
    f.a.confirm(now).unwrap();

    // A refused competitor leaves the pending migration in place.
    let mut f = fixture();
    f.a.stage(5, now).unwrap();
    let wire = f.b.stage(6, now).unwrap();
    f.block(true, Block::Recovery, now);
    refused(f.a.receive(&wire, now));
    assert!(f.a.stored().pending_commit().is_some());
}

#[test]
fn revoked_device_neither_commits_nor_enters_the_successor() {
    let now = at(SETTLED);
    let denied = CoreError::AdmissionDenied(crate::AdmissionReason::KeyNotInRoster);
    let mut f = fixture();
    // An established third device makes the removal ordinary instead of delayed.
    let next = with_new_device(successor(&f.a.tip(), &f.a.actor.p))
        .sign(f.a.actor.device.signer(), SignerKind::Device)
        .unwrap();
    f.a.apply(&next, NOW);
    f.b.apply(&next, NOW);
    let wire = f.b.stage(8, now).unwrap();
    let target = f.b.actor.device.id;
    f.a.account
        .propose_revoke(target, now, f.a.actor.p.crypto(), &mut NoopSink)
        .unwrap();
    // Its MLS leaf is still present: no Remove commit has been merged.
    let tip = f.a.tip();
    assert!(tip.roster.devices.iter().all(|d| d.device != target));
    assert_eq!(f.a.stored().members().count(), 2);
    assert_eq!(f.a.receive(&wire, now).err(), Some(denied.clone()));
    assert_eq!(f.a.stage(9, now).err(), Some(denied));
    assert!(f.a.stored().is_active() && f.a.stored().pending_commit().is_none());
}

const NOT_LISTED: CoreError = CoreError::AdmissionDenied(crate::AdmissionReason::KeyNotInRoster);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Removal {
    Delayed,
    Recovery,
    Expiry,
    TenantImmediate,
}

/// B leaves A's effective roster while its leaf stays in the group. Returns the time.
fn removed_without_commit(kind: Removal) -> (Fixture, TimeSample) {
    let mut f = fixture_with(if kind == Removal::TenantImmediate {
        TenantAccountAccess::Immediate
    } else {
        TenantAccountAccess::Delayed
    });
    let target = f.b.actor.device.id;
    let start = match kind {
        Removal::Expiry => crate::DEVICE_EXPIRY_SECS,
        _ => SETTLED,
    };
    match kind {
        Removal::Delayed => {
            f.a.revoke(&f.b, at(start));
        }
        Removal::Expiry => {
            f.a.account
                .propose_expiry(&f.a.actor.p, target, at(start), &mut NoopSink)
                .unwrap();
        }
        Removal::Recovery | Removal::TenantImmediate => {
            let next = f.tenant_removal(target);
            f.a.apply(&next, at(start));
        }
    }
    let delay = match kind {
        Removal::TenantImmediate => 0,
        _ => {
            assert!(f.a.account.roster().pending().is_some(), "{kind:?}");
            RECOVERY_DELAY_SECS
        }
    };
    let now = at(start + delay);
    f.a.account.roster().effective(now);
    assert!(f.a.account.roster().pending().is_none());
    assert!(f.a.tip().roster.devices.iter().all(|d| d.device != target));
    assert_eq!(f.a.stored().members().count(), 2);
    (f, now)
}

const REMOVALS: [Removal; 4] = [
    Removal::Delayed,
    Removal::Recovery,
    Removal::Expiry,
    Removal::TenantImmediate,
];

#[test]
fn device_removed_after_delay_must_leave_before_staging() {
    for kind in REMOVALS {
        let (mut f, now) = removed_without_commit(kind);
        let before = f.a.state();
        assert_eq!(f.a.stage(1, now).err(), Some(NOT_LISTED), "{kind:?}");
        assert_eq!(f.a.state(), before, "{kind:?}");
        f.a.commit_members(vec![], Some(f.b.actor.device.id), now);
        f.a.stage(1, now).unwrap();
        f.a.confirm(now).unwrap();
    }
}

#[test]
fn committer_removed_after_delay_is_refused() {
    for kind in REMOVALS {
        let (mut f, now) = removed_without_commit(kind);
        // B has not seen its removal, so its own view lets it commit.
        let wire = f.b.stage(1, now).unwrap();
        let before = f.a.state();
        assert_eq!(f.a.receive(&wire, now).err(), Some(NOT_LISTED), "{kind:?}");
        assert_eq!(f.a.state(), before, "{kind:?}");
    }
}

#[test]
fn revocation_between_stage_and_merge_does_not_strand_a_device() {
    let now = at(2 * SETTLED);
    // The ReInit reaches C first, then C revokes B and A learns of it before confirming.
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    let wire = f.a.stage(1, now).unwrap();
    c.receive(&wire, now).unwrap();
    let next = c.revoke(&f.b, now);
    assert_eq!(f.a.apply(&next, now), RosterChange::Applied);
    assert_eq!(f.a.suspend_with_revoked(None, now), [f.b.leaf()]);

    // The revocation reaches C before the ReInit.
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    let wire = f.a.stage(1, now).unwrap();
    c.revoke(&f.b, now);
    assert_eq!(c.suspend_with_revoked(Some(&wire), now), [f.b.leaf()]);
    // The committer has not heard of it yet, so it reports nothing.
    f.a.confirm(now).unwrap();
}

#[test]
fn committer_revoked_after_staging_is_refused() {
    let now = at(2 * SETTLED);
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    let wire = f.a.stage(1, now).unwrap();
    let next = c.revoke(&f.a, now);
    let before = c.state();
    assert_eq!(c.receive(&wire, now).err(), Some(NOT_LISTED));
    assert_eq!(c.state(), before);
    f.a.apply(&next, now);
    let before = f.a.state();
    assert_eq!(f.a.confirm(now).err(), Some(NOT_LISTED));
    assert_eq!(f.a.state(), before);
}

#[test]
fn leaf_never_listed_is_refused_until_its_roster_arrives() {
    let now = at(2 * SETTLED);
    let mut f = fixture();
    let old = f.b.account.roster().clone();
    f.pair(at(SETTLED));
    let next = f.a.tip();
    let wire = f.a.stage(1, now).unwrap();
    *f.b.account.roster() = old;
    let before = f.b.state();
    assert_eq!(f.b.receive(&wire, now).err(), Some(NOT_LISTED));
    assert_eq!(f.b.state(), before);
    f.b.apply(&next, now);
    f.b.receive(&wire, now).unwrap();
}

#[test]
fn pending_expiry_or_sensitive_change_does_not_block() {
    for expiry in [false, true] {
        let now = at(if expiry {
            crate::DEVICE_EXPIRY_SECS
        } else {
            SETTLED
        });
        let pending = |f: &mut Fixture| {
            if expiry {
                f.a.account
                    .propose_expiry(&f.a.actor.p, f.b.actor.device.id, now, &mut NoopSink)
                    .unwrap();
            } else {
                f.a.revoke(&f.b, now);
            }
            assert!(f.a.account.roster().pending().is_some());
        };
        let mut f = fixture();
        pending(&mut f);
        f.a.stage(1, now).unwrap();
        f.a.confirm(now).unwrap();
        let mut f = fixture();
        pending(&mut f);
        let wire = f.b.stage(1, now).unwrap();
        f.a.receive(&wire, now).unwrap();
    }
}

#[test]
fn receiver_refuses_a_committer_in_post_recovery_cool_off() {
    for access in [TenantAccountAccess::Delayed, TenantAccountAccess::Immediate] {
        let mut f = fixture_with(access);
        let c = Actor::new(f.a.actor.device.account);
        let next = f.tenant_roster(|r| {
            r.devices.push(RosterEntry {
                device: c.device.id,
                signature_key: c.device.public_key().to_vec(),
                added_at: NOW.wall_secs,
            })
        });
        f.a.apply(&next, at(SETTLED));
        f.b.apply(&next, at(SETTLED));
        let done = if access == TenantAccountAccess::Delayed {
            SETTLED + RECOVERY_DELAY_SECS
        } else {
            SETTLED
        };
        f.a.account.roster().effective(at(done));
        let (commit, welcome) =
            f.a.commit_members(vec![c.device.key_package(&c.p).unwrap()], None, at(done));
        f.b.account
            .process(&f.b.actor.p, &commit, at(done))
            .unwrap();
        let welcome = wire::decode_welcome(&welcome.unwrap(), 4).unwrap();
        let group = StagedWelcome::new_from_welcome(
            &c.p,
            &MlsGroupJoinConfig::builder()
                .use_ratchet_tree_extension(true)
                .wire_format_policy(f.a.stored().configuration().wire_format_policy())
                .build(),
            welcome,
            None,
        )
        .unwrap()
        .into_group(&c.p)
        .unwrap();
        let account = rebuilt(group, f.a.account.roster().clone(), &c, at(done));
        let mut c = Side { actor: c, account };
        refused(c.stage(1, at(done)));
        let wire = c.stage_unchecked(1);

        // B is long past its own cool-off.
        assert!(!f
            .b
            .account
            .roster()
            .in_cool_off(f.b.actor.device.id, at(done)));
        let ready = done + NEW_DEVICE_COOL_OFF_SECS;
        for (wall, mono) in [
            (done, done),
            (ready - 1, ready - 1),
            (ready, done),
            (done, ready),
        ] {
            let now = TimeSample {
                wall_secs: at(wall).wall_secs,
                mono_secs: at(mono).mono_secs,
                ..NOW
            };
            // Each sample gets a fresh view: a clock that ran ahead is not set back.
            let live = f.b.account.roster().clone();
            let before = f.b.state();
            refused(f.b.receive(&wire, now));
            assert_eq!(f.b.state(), before, "{access:?}");
            *f.b.account.roster() = live;
        }
        f.b.receive(&wire, at(ready)).unwrap();
    }

    // Only the sender enforces an ordinarily paired device's cool-off.
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    refused(c.stage(1, at(SETTLED)));
    let wire = c.stage_unchecked(1);
    f.b.receive(&wire, at(SETTLED)).unwrap();
}

#[test]
fn local_work_keeps_a_staged_reinit() {
    let now = at(SETTLED);
    let mut f = fixture();
    f.a.stage(1, now).unwrap();
    f.block(true, Block::Veto, now);
    refused(f.a.confirm(now));

    let c = Actor::new(f.a.actor.device.account);
    let offer = f.a.account.start_pairing(&f.a.actor.p).unwrap();
    let kp = seal_key_package(&c.p, &offer, &c.device.key_package(&c.p).unwrap()).unwrap();
    let before = f.a.state();
    let busy = Some(CoreError::Mls("account group operation failed"));
    let approval = f.a.account.approve_device(&f.a.actor.p, &offer, &kp, now);
    assert_eq!(approval.err(), busy);
    assert_eq!(f.a.account.self_update(&f.a.actor.p, now).err(), busy);
    assert_eq!(f.a.state(), before);

    // Once the parent really advances, the kept commit can still be confirmed.
    let next = with_new_device(successor(&f.a.tip(), &f.a.actor.p))
        .sign(f.a.actor.device.signer(), SignerKind::Device)
        .unwrap();
    f.a.apply(&next, now);
    f.a.confirm(now).unwrap();
}

#[test]
fn view_and_events_follow_the_result() {
    let done = at(SETTLED + RECOVERY_DELAY_SECS);
    for refuse in [false, true] {
        for step in ["stage", "confirm", "receive"] {
            let mut f = fixture();
            let wire = match step {
                "confirm" => Some(f.a.stage(1, at(SETTLED)).unwrap()),
                "receive" => Some(f.b.stage(1, at(SETTLED)).unwrap()),
                _ => None,
            };
            // The recovery matures inside the call. Dropping the committer refuses it.
            let dropped = if step == "confirm" {
                f.a.actor.device.id
            } else {
                f.b.actor.device.id
            };
            let next = if refuse {
                f.tenant_removal(dropped)
            } else {
                f.tenant_roster(|r| *r = with_new_device(r.clone()))
            };
            f.a.apply(&next, at(SETTLED));
            let before = f.a.state();
            let mut sink = VecSink::default();
            let (p, account) = (&f.a.actor.p, &mut f.a.account);
            let events: &mut dyn SecurityEventSink = &mut sink;
            let result = match step {
                "stage" => account
                    .stage_reinit(p, &f.a.actor.device, SpaceId([1; 32]), SUITE, done, events)
                    .map(drop),
                "confirm" => account.confirm_reinit(p, done, events).map(drop),
                _ => account
                    .receive_reinit(p, wire.as_ref().unwrap(), done, events)
                    .map(drop),
            };
            let completed =
                |e: &SecurityEvent| matches!(e, SecurityEvent::RecoveryCompleted { .. });
            if refuse {
                assert_eq!(result, Err(NOT_LISTED), "{step}");
                assert!(sink.0.is_empty(), "{step}: {:?}", sink.0);
                assert_eq!(f.a.state(), before, "{step}");
                assert!(f.a.account.roster().pending().is_some());
            } else {
                assert_eq!(result, Ok(()), "{step}");
                assert_eq!(sink.0.iter().filter(|e| completed(e)).count(), 1, "{step}");
                assert!(f.a.account.roster().pending().is_none());
                assert_eq!(f.a.tip(), next, "{step}");
            }
        }
    }
}
