//! Account-group ReInit preconditions on both sides (GOT-41 C3 T9a).
use super::*;
use crate::account::reinit::{AccountReinit, RevokedLeaf};
use crate::events::{NoopSink, SecurityEvent, SecurityEventSink, VecSink};
use crate::recovery::start_recovery;
use crate::roster::{
    RecoveryMode, RosterChange, RosterEntry, SignedRoster, SignedTenantPolicy, SignerKind,
    TenantAccountAccess, TenantEnrolmentAnchor, TenantHistoryRelease, TenantRecoveryPolicy,
    NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
};

const SUITE: Ciphersuite = crate::GOTTHARD_SUITE;

/// Long enough after the parent module's `NOW` for a tenant enrolment to take effect.
const NOW: TimeSample = TimeSample {
    wall_secs: super::NOW.wall_secs + RECOVERY_DELAY_SECS,
    mono_secs: super::NOW.mono_secs + RECOVERY_DELAY_SECS,
    ..super::NOW
};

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
    /// Stage as a client that skips its own checks, keeping the staged commit on `self`.
    fn stage_unchecked_for_confirm(&mut self, target: u8, now: TimeSample) -> Vec<u8> {
        let mut group = self.stored();
        let extensions = group.extensions().clone();
        let wire = stage(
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
        .unwrap();
        self.reload(group, now);
        wire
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
        let crypto = self.actor.p.crypto();
        let target = target.actor.device.id;
        let (signed, _) = self
            .account
            .propose_revoke(target, now, crypto, &mut NoopSink)
            .unwrap();
        self.account.install_at_once(signed, now, crypto)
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
    build(Some(account_access))
}

/// With a tenant, A created the account 72 hours before NOW and is past its own cool-off.
/// Without one, A creates it at NOW.
fn build(tenant_access: Option<TenantAccountAccess>) -> Fixture {
    let id = AccountId([72; 32]);
    let (a, b, t) = (Actor::new(id), Actor::new(id), Actor::new(id));
    let (code, pk) = crate::generate_recovery_key(&a.p).unwrap();
    let seal = code.seal_keypair(id, a.p.crypto()).unwrap().public;
    let created = tenant_access.map_or(NOW, |_| super::NOW);
    let (mut account, genesis) =
        Account::create(&a.p, &a.device, pk, seal.clone(), created).unwrap();
    assert_eq!(genesis.roster.recovery_mode, RecoveryMode::Escrowed);
    let mut chain = vec![genesis];
    if let Some(account_access) = tenant_access {
        let tenant = crate::TenantId([9; 32]);
        let anchor =
            TenantEnrolmentAnchor::new(tenant, t.device.public_key().to_vec(), seal).unwrap();
        let policy = TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access,
            history: TenantHistoryRelease::AfterDelay,
        };
        let policy = SignedTenantPolicy::sign(tenant, 1, policy, t.device.signer()).unwrap();
        let crypto = a.p.crypto();
        let enrolled = account
            .enrol_tenant(&anchor, &policy, None, created, crypto, &mut NoopSink)
            .unwrap();
        let enrolled = account.install_at_once(enrolled, created, crypto);
        assert_eq!(account.roster().effective(NOW), &enrolled.roster);
        chain.push(enrolled);
    }
    let offer = account.start_pairing(&a.p).unwrap();
    let kp = seal_key_package(&b.p, &offer, &b.device.key_package(&b.p).unwrap()).unwrap();
    let approval = account.approve_at_once(&a.p, &offer, &kp, NOW).unwrap();
    chain.push(approval.roster);
    let joined = Account::join(
        &b.p,
        &b.device,
        &offer,
        &approval.welcome,
        &chain,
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
            .approve_at_once(&self.a.actor.p, &offer, &kp, now)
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
    // Ordinary new-device cool-off applies at stage; an ordinarily paired receiver accepts.
    let mut f = build(None);
    let early = at(SETTLED - 1);
    let before = f.a.state();
    refused(f.a.stage(1, early));
    assert_eq!(f.a.state(), before);
    let wire = f.a.stage(1, at(SETTLED)).unwrap();
    f.b.receive(&wire, early).unwrap();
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

/// A has prepared the commit that takes C out. The server accepts B's move to a new group first.
#[test]
fn a_prepared_removal_loses_to_a_migration() {
    let now = at(SETTLED);
    for restarted in [false, true] {
        let mut f = fixture();
        let c = f.pair(NOW);
        f.a.revoke(&c, now);
        let wire = f.b.stage(5, now).unwrap();
        let commit = f.a.account.stage_device_removals(&f.a.actor.p, now);
        let commit = commit.unwrap().unwrap();
        if restarted {
            let group = f.a.stored();
            f.a.reload(group, now);
        }
        assert_eq!(f.a.suspend_with_revoked(Some(&wire), now).len(), 1);
        assert!(f.a.stored().pending_commit().is_none());
        let (a, p) = (&mut f.a.account, &f.a.actor.p);
        assert!(a.merge_device_removals(p, now).is_err(), "a late yes");
        assert!(a.process(p, &commit, now).is_err());
    }
    // An own migration isn't a removal to merge, also not when it comes back.
    let mut f = fixture();
    let wire = f.a.stage(5, now).unwrap();
    let back = f.a.account.process(&f.a.actor.p, &wire, now);
    assert_eq!(back, Err(CoreError::OwnCommit));
    assert!(f
        .a
        .account
        .merge_device_removals(&f.a.actor.p, now)
        .is_err());
    f.a.confirm(now).unwrap();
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
    let crypto = f.a.actor.p.crypto();
    let (signed, _) =
        f.a.account
            .propose_revoke(target, now, crypto, &mut NoopSink)
            .unwrap();
    f.a.account.install_at_once(signed, now, crypto);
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
            let p = &f.a.actor.p;
            let signed =
                f.a.account
                    .propose_expiry(p, target, at(start), &mut NoopSink)
                    .unwrap();
            f.a.account.install_at_once(signed, at(start), p.crypto());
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
                let p = &f.a.actor.p;
                let signed =
                    f.a.account
                        .propose_expiry(p, f.b.actor.device.id, now, &mut NoopSink)
                        .unwrap();
                f.a.account.install_at_once(signed, now, p.crypto());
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
    let approval = f.a.account.approve_at_once(&f.a.actor.p, &offer, &kp, now);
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

/// Add a tenant-recovered device to `f` and return it along with the time it became effective.
fn add_tenant_recovered(f: &mut Fixture, access: TenantAccountAccess) -> (Side, u64) {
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
    (Side { actor: c, account }, done)
}

#[test]
fn never_listed_leaf_does_not_start_a_wait_for_a_recovered_committer() {
    let mut f = fixture_with(TenantAccountAccess::Immediate);
    let (recovered, done) = add_tenant_recovered(&mut f, TenantAccountAccess::Immediate);
    let now = at(done);
    let old = f.a.account.roster().clone();
    let committer = &recovered.actor.device;
    assert!(old.in_post_recovery_cool_off(committer.id, committer.public_key()));
    // Pair another device with the recovered committer following the change.
    f.b = recovered;
    f.pair(now);
    let next = f.a.tip();
    // The receiver knows the MLS leaf but has not seen its roster yet.
    *f.a.account.roster() = old;
    let wire = f.b.stage_unchecked(7);
    assert_eq!(f.a.receive(&wire, now).err(), Some(NOT_LISTED));

    // Only a ReInit refused solely for cool-off may block ordinary commits.
    f.a.apply(&next, now);
    f.a.account.self_update(&f.a.actor.p, now).unwrap();
}

#[test]
fn newly_paired_device_accepts_reinit_while_recovered_device_refused() {
    // Ordinarily paired device (< 24 h old): refused at stage, accepted on receive and confirm.
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    let before = c.state();
    refused(c.stage(1, at(SETTLED)));
    assert_eq!(c.state(), before);
    let wire = f.a.stage(1, at(SETTLED)).unwrap();
    c.receive(&wire, at(SETTLED)).unwrap();
    f.b.receive(&wire, at(SETTLED)).unwrap();
    f.a.confirm(at(SETTLED)).unwrap();

    // Confirm on an ordinarily paired device (< 24 h old) is also not blocked by ordinary cool-off.
    let mut f = fixture();
    let mut c = f.pair(at(SETTLED));
    c.stage_unchecked_for_confirm(2, at(SETTLED));
    c.confirm(at(SETTLED)).unwrap();

    // A recovered device in post-recovery cool-off is still refused as committer (stage, confirm,
    // and peer receive) and as a local receiver until its cool-off elapses on both clocks.
    for access in [TenantAccountAccess::Delayed, TenantAccountAccess::Immediate] {
        let mut f = fixture_with(access);
        let (mut r, done) = add_tenant_recovered(&mut f, access);
        let ready = done + NEW_DEVICE_COOL_OFF_SECS;

        let before = r.state();
        refused(r.stage(3, at(done)));
        assert_eq!(r.state(), before, "{access:?}");

        let r_wire = r.stage_unchecked_for_confirm(3, at(done));
        let before = r.state();
        refused(r.confirm(at(done)));
        assert_eq!(r.state(), before, "{access:?}");
        let before = f.b.state();
        refused(f.b.receive(&r_wire, at(done)));
        assert_eq!(f.b.state(), before, "{access:?}");
        r.confirm(at(ready)).unwrap();
        f.b.receive(&r_wire, at(ready)).unwrap();

        // Settled peer commits instead: recovered receiver still waits out its own cool-off.
        let mut f = fixture_with(access);
        let (mut r, done) = add_tenant_recovered(&mut f, access);
        let ready = done + NEW_DEVICE_COOL_OFF_SECS;
        let a_wire = f.a.stage(4, at(done)).unwrap();
        let before = r.state();
        refused(r.receive(&a_wire, at(done)));
        assert_eq!(r.state(), before, "{access:?}");
        r.receive(&a_wire, at(ready)).unwrap();
    }
}

#[test]
fn settled_history_joiner_waits_out_committer_cool_off_without_stranding() {
    // Recover R via user recovery and let R settle long past its own cool-off.
    let mut f = fixture();
    let seal = f.a.account.seal_recovery(&f.a.actor.p).unwrap().immediate;
    let mut view = f.a.account.roster().clone();
    let chain: Vec<_> = view.history().cloned().collect();
    let fresh = Actor::new(f.a.actor.device.account);
    let (proposal, _) =
        start_recovery(&fresh.p, &f.code, &chain, &fresh.device, at(SETTLED)).unwrap();
    view.apply(proposal, at(SETTLED), fresh.p.crypto()).unwrap();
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

    // R is long past cool-off and pairs D (also settled) and then C (joining from settled history).
    let t_d = done + 2 * NEW_DEVICE_COOL_OFF_SECS;
    let d_actor = Actor::new(r.actor.device.account);
    let offer_d = r.account.start_pairing(&r.actor.p).unwrap();
    let kp_d = seal_key_package(
        &d_actor.p,
        &offer_d,
        &d_actor.device.key_package(&d_actor.p).unwrap(),
    )
    .unwrap();
    let approval_d = r
        .account
        .approve_at_once(&r.actor.p, &offer_d, &kp_d, at(t_d))
        .unwrap();
    let chain_d: Vec<_> = r.account.roster().history().cloned().collect();
    let mut d = Side {
        account: Account::join(
            &d_actor.p,
            &d_actor.device,
            &offer_d,
            &approval_d.welcome,
            &chain_d,
            &approval_d.confirmation,
            at(t_d),
        )
        .unwrap(),
        actor: d_actor,
    };

    let t_pair = t_d + 2 * NEW_DEVICE_COOL_OFF_SECS;
    let c_actor = Actor::new(r.actor.device.account);
    let offer_c = r.account.start_pairing(&r.actor.p).unwrap();
    let kp_c = seal_key_package(
        &c_actor.p,
        &offer_c,
        &c_actor.device.key_package(&c_actor.p).unwrap(),
    )
    .unwrap();
    let approval_c = r
        .account
        .approve_at_once(&r.actor.p, &offer_c, &kp_c, at(t_pair))
        .unwrap();
    d.apply(&approval_c.roster, at(t_pair));
    d.account
        .process(&d.actor.p, &approval_c.commit, at(t_pair))
        .unwrap();
    let chain_c: Vec<_> = r.account.roster().history().cloned().collect();
    let mut c = Side {
        account: Account::join(
            &c_actor.p,
            &c_actor.device,
            &offer_c,
            &approval_c.welcome,
            &chain_c,
            &approval_c.confirmation,
            at(t_pair),
        )
        .unwrap(),
        actor: c_actor,
    };

    // R migrates immediately after pairing C. D is settled and accepts; C rebuilt from settled
    // history so it sees R in post-recovery cool-off and refuses fail-closed.
    let t_reinit = t_pair + 10;
    let wire = r.stage(9, at(t_reinit)).unwrap();
    let r_pending = r.confirm(at(t_reinit)).unwrap();
    // D produces a competing ordinary commit at the same epoch before hearing of the ReInit.
    let d_ordinary = d.account.self_update(&d.actor.p, at(t_reinit)).unwrap();

    let (epoch, before) = (c.account.epoch(), c.state());
    refused(c.receive(&wire, at(t_reinit)));
    assert_eq!(c.account.epoch(), epoch);
    assert_eq!(c.state(), before);
    assert!(c.stored().is_active());

    // While the valid ReInit is waiting, ordinary commits (local or inbound) are refused so C
    // cannot advance its epoch and strand itself.
    let mid = at(t_reinit + 10);
    let before = c.state();
    refused(c.account.self_update(&c.actor.p, mid));
    refused(c.account.stage_device_removals(&c.actor.p, mid));
    assert_eq!(c.account.epoch(), epoch);
    assert_eq!(c.state(), before);

    let e_actor = Actor::new(c.actor.device.account);
    let offer_e = c.account.start_pairing(&c.actor.p).unwrap();
    let kp_e = seal_key_package(
        &e_actor.p,
        &offer_e,
        &e_actor.device.key_package(&e_actor.p).unwrap(),
    )
    .unwrap();
    let before = c.state();
    refused(c.account.approve_at_once(&c.actor.p, &offer_e, &kp_e, mid));
    assert_eq!(c.account.epoch(), epoch);
    assert_eq!(c.state(), before);

    let before = c.state();
    refused(c.account.process(&c.actor.p, &d_ordinary.commit, mid));
    assert_eq!(c.account.epoch(), epoch);
    assert_eq!(c.state(), before);

    // Both clocks must elapse before C accepts.
    let ready = t_pair + NEW_DEVICE_COOL_OFF_SECS;
    for (wall, mono) in [(ready, t_pair), (t_pair, ready)] {
        let live = c.account.roster().clone();
        refused(c.receive(
            &wire,
            TimeSample {
                wall_secs: at(wall).wall_secs,
                mono_secs: at(mono).mono_secs,
                ..NOW
            },
        ));
        *c.account.roster() = live;
    }

    // Once cool-off has passed, the exact same ReInit wire is accepted and C joins the successor.
    let mut c_pending = c.receive(&wire, at(ready)).unwrap();
    let (group, welcome) = r_pending
        .build(
            &r.actor.p,
            &r.actor.device,
            vec![
                d.actor.device.key_package(&d.actor.p).unwrap(),
                c.actor.device.key_package(&c.actor.p).unwrap(),
            ],
            |_| Ok(()),
        )
        .unwrap();
    let adopted = c_pending
        .resume(&c.actor.p, &welcome.unwrap(), |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(
        adopted.epoch_authenticator().as_slice(),
        group.epoch_authenticator().as_slice()
    );

    // An unauthenticated wire does not block ordinary commits; revoking a waiting committer
    // clears the block so a revoked recovered device cannot lock ordinary commits.
    let mut f = fixture_with(TenantAccountAccess::Immediate);
    let (mut rec, rec_done) = add_tenant_recovered(&mut f, TenantAccountAccess::Immediate);
    // Garbage wire fails before cool-off and never blocks ordinary commits.
    assert!(f.b.receive(b"not-a-commit", at(rec_done)).is_err());
    // Valid ReInit from cooling recovered committer blocks ordinary commits until revoked.
    let rec_wire = rec.stage_unchecked(7);
    refused(f.b.receive(&rec_wire, at(rec_done)));
    refused(f.b.account.self_update(&f.b.actor.p, at(rec_done)));
    let revoked_roster = f.b.revoke(&rec, at(rec_done));
    f.a.apply(&revoked_roster, at(rec_done));
    let (rm_commit, _) =
        f.a.commit_members(vec![], Some(rec.actor.device.id), at(rec_done));
    f.b.account
        .process(&f.b.actor.p, &rm_commit, at(rec_done))
        .unwrap();
    f.b.account.self_update(&f.b.actor.p, at(rec_done)).unwrap();
}

#[test]
fn ordinary_roster_update_does_not_end_post_recovery_cool_off() {
    for access in [TenantAccountAccess::Delayed, TenantAccountAccess::Immediate] {
        let mut f = fixture_with(access);
        let (mut r, done) = add_tenant_recovered(&mut f, access);
        let during = at(done + 10);

        // An ordinary device-signed roster update lands during R's cool-off so the latest
        // roster is device-signed while R's introducing roster was recovery-signed.
        let next = with_new_device(successor(&f.a.tip(), &f.a.actor.p))
            .sign(f.a.actor.device.signer(), SignerKind::Device)
            .unwrap();
        assert_eq!(f.a.apply(&next, during), RosterChange::Applied);
        assert_eq!(f.b.apply(&next, during), RosterChange::Applied);
        assert_eq!(r.apply(&next, during), RosterChange::Applied);
        assert_eq!(f.b.tip().signer_kind, SignerKind::Device);

        let wire = r.stage_unchecked(1);
        let before = f.b.state();
        refused(f.b.receive(&wire, during));
        assert_eq!(f.b.state(), before, "{access:?}");

        let ready = done + NEW_DEVICE_COOL_OFF_SECS;
        f.b.receive(&wire, at(ready)).unwrap();
    }
}

#[test]
fn duplicate_device_id_is_refused_in_confirm_and_receive() {
    let now = at(2 * SETTLED);
    let mut f = fixture();
    // Create a second keypair sharing B's device ID and rotate B's roster entry to it.
    // Both keys are known to the chain: K1 was listed, K2 is currently listed.
    let mut dup = Actor::new(f.a.actor.device.account);
    dup.device.id = f.b.actor.device.id;
    let mut next = successor(&f.a.tip(), &f.a.actor.p);
    let entry = next
        .devices
        .iter_mut()
        .find(|d| d.device == f.b.actor.device.id)
        .unwrap();
    entry.signature_key = dup.device.public_key().to_vec();
    let rotated = next
        .sign(f.b.actor.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(f.a.apply(&rotated, now), RosterChange::Applied);
    assert_eq!(f.b.apply(&rotated, now), RosterChange::Applied);

    // Add (B, K2) to the MLS group without removing (B, K1), leaving two leaves with B's ID.
    let (commit, _) =
        f.a.commit_members(vec![dup.device.key_package(&dup.p).unwrap()], None, now);
    let mut b_group = f.b.stored();
    let msg = wire::protocol(&commit)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let processed = b_group.process_message(&f.b.actor.p, msg).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
        panic!("expected staged commit");
    };
    b_group.merge_staged_commit(&f.b.actor.p, *staged).unwrap();
    f.b.reload(b_group, now);
    assert_eq!(f.a.stored().members().count(), 3);
    assert_eq!(f.b.stored().members().count(), 3);

    let wire = f.a.stage_unchecked_for_confirm(5, now);
    let duplicate = CoreError::AdmissionDenied(crate::AdmissionReason::IncompleteDeviceSet);

    let before = f.a.state();
    assert_eq!(f.a.confirm(now).err(), Some(duplicate.clone()));
    assert_eq!(f.a.state(), before);

    let before = f.b.state();
    assert_eq!(f.b.receive(&wire, now).err(), Some(duplicate));
    assert_eq!(f.b.state(), before);
}
