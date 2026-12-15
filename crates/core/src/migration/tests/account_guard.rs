//! Account-group ReInit preconditions on both sides (GOT-41 C3 T9a).
use super::*;
use crate::events::NoopSink;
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
    fn confirm(&mut self, now: TimeSample) -> Result<Pending, CoreError> {
        self.account
            .confirm_reinit(&self.actor.p, now, &mut NoopSink)
    }
    fn receive(&mut self, wire: &[u8], now: TimeSample) -> Result<Pending, CoreError> {
        self.account
            .receive_reinit(&self.actor.p, wire, now, &mut NoopSink)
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

struct Fixture {
    a: Side,
    b: Side,
    code: crate::RecoveryCode,
    tenant: Device,
}

/// Two devices of one account with a delayed tenant signer, both past cool-off at SETTLED.
fn fixture() -> Fixture {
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
            account_access: TenantAccountAccess::Delayed,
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
        let epoch = f.a.account.epoch();
        let wire = f.a.stage(1, now).unwrap();
        f.block(true, kind, now);
        refused(f.a.confirm(now));
        assert!(f.a.stored().is_active() && f.a.stored().pending_commit().is_some());
        assert_eq!(f.a.account.epoch(), epoch);

        f.block(false, kind, now);
        refused(f.b.receive(&wire, now));
        assert!(f.b.stored().is_active());
        assert_eq!(f.b.account.epoch(), epoch);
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
