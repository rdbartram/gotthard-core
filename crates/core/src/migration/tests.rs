use super::*;
use crate::account::{seal_key_package, Account};
use crate::device::Device;
use crate::space::Space;
use crate::{AccountId, TimeSample};
use openmls_libcrux_crypto::Provider;
use tls_codec::Serialize;

const NOW: TimeSample = TimeSample {
    wall_secs: 1000,
    mono_secs: 1000,
    boot_id: [1; 16],
};
struct Actor {
    device: Device,
    p: Provider,
}
impl Actor {
    fn new(account: AccountId) -> Self {
        let p = Provider::new().unwrap();
        Self {
            device: Device::generate(&p, account).unwrap(),
            p,
        }
    }
}

struct Pair {
    a: Actor,
    b: Actor,
    alice: MlsGroup,
    bob: MlsGroup,
    alternate: GroupId,
    account: Account,
    recovery_code: crate::RecoveryCode,
}

impl Pair {
    fn new(space: bool) -> Self {
        let account = AccountId([71; 32]);
        let a = Actor::new(account);
        let b = Actor::new(account);
        let (code, pk) = crate::generate_recovery_key(&a.p).unwrap();
        let seal = code.seal_keypair(account, a.p.crypto()).unwrap().public;
        let (mut acct, genesis) = Account::create(&a.p, &a.device, pk, seal, None, NOW).unwrap();
        let offer = acct.start_pairing(&a.p).unwrap();
        let kp = b.device.key_package(&b.p).unwrap();
        let sealed = seal_key_package(&b.p, &offer, &kp).unwrap();
        let approval = acct.approve_device(&a.p, &offer, &sealed, NOW).unwrap();
        Account::join(
            &b.p,
            &b.device,
            &offer,
            &approval.welcome,
            &[genesis, approval.roster],
            &approval.confirmation,
            NOW,
        )
        .unwrap();
        let mut group = Space::create(&a.p, &a.device, Default::default(), NOW).unwrap();
        let mut roster = acct.roster().clone();
        let additions = group
            .sync_person(
                &a.p,
                &a.device,
                acct.author_ref().roster_version,
                &mut roster,
                vec![b.device.key_package(&b.p).unwrap()],
                NOW,
            )
            .unwrap();
        let mut dir = std::collections::BTreeMap::from([(account, roster)]);
        Space::join(
            &b.p,
            &b.device,
            &additions.unwrap().welcome.unwrap(),
            &mut dir,
            NOW,
        )
        .unwrap();
        let (id, other) = if space {
            (group.id(), acct.id())
        } else {
            (acct.id(), group.id())
        };
        let gid = GroupId::from_slice(&id.0);
        let alternate = GroupId::from_slice(&other.0);
        let alice = MlsGroup::load(a.p.storage(), &gid).unwrap().unwrap();
        let bob = MlsGroup::load(b.p.storage(), &gid).unwrap().unwrap();
        assert_eq!(alice.members().count(), 2);
        Self {
            a,
            b,
            alice,
            bob,
            alternate,
            account: acct,
            recovery_code: code,
        }
    }

    fn propose(&mut self, target: &GroupId) -> Vec<u8> {
        let ext = self.alice.extensions().clone();
        stage(
            &self.a.p,
            &mut self.alice,
            &self.a.device,
            target.clone(),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, proposal| {
                assert_eq!(proposal.group_id(), target);
                Ok(())
            },
        )
        .expect("stage native private ReInit")
    }

    fn suspend(&mut self, target: &GroupId) -> (Pending, Pending) {
        let msg = self.propose(target);
        let member = receive(&self.b.p, &mut self.bob, &msg, |_, _, _| Ok(())).unwrap();
        let committer = confirm(&self.a.p, &mut self.alice, |_, _, _| Ok(())).unwrap();
        assert!(!self.alice.is_active() && !self.bob.is_active());
        (committer, member)
    }

    fn build(&self, pending: &Pending) -> Result<(MlsGroup, Vec<u8>), CoreError> {
        pending
            .build(
                &self.a.p,
                &self.a.device,
                vec![self.b.device.key_package(&self.b.p).unwrap()],
                |_| Ok(()),
            )
            .map(|(g, w)| (g, w.unwrap()))
    }
}

#[test]
fn native_reinit_resumes_space_and_account_at_epoch_one() {
    for space in [true, false] {
        let mut pair = Pair::new(space);
        let target = GroupId::from_slice(&[31; 32]);
        let ext = pair.alice.extensions().clone();
        let (c, mut m) = pair.suspend(&target);
        let (a, wire) = pair.build(&c).unwrap();
        let b = m.resume(&pair.b.p, &wire, |_| Ok(())).unwrap().unwrap();
        assert!(m
            .resume(&pair.b.p, &wire, |_| panic!("replayed"))
            .unwrap()
            .is_none());
        assert_eq!(b.epoch().as_u64(), 1);
        assert_eq!(b.group_id(), &target);
        assert_eq!(b.extensions(), &ext);
        assert_eq!(
            a.epoch_authenticator().as_slice(),
            b.epoch_authenticator().as_slice()
        );
    }
}

#[test]
fn reinit_rejects_substituted_proposal_or_resumption() {
    let mut pair = Pair::new(false);
    let target = GroupId::from_slice(&[32; 32]);
    let msg = pair.propose(&target);
    let epoch = pair.bob.epoch();
    assert!(receive(&pair.b.p, &mut pair.bob, &msg, |_, _, proposal| {
        if proposal.group_id() == &GroupId::from_slice(&[33; 32]) {
            Ok(())
        } else {
            Err(CoreError::Codec)
        }
    })
    .is_err());
    assert!(pair.bob.is_active());
    assert_eq!(pair.bob.epoch(), epoch);
    let mut m = receive(&pair.b.p, &mut pair.bob, &msg, |_, _, _| Ok(())).unwrap();
    let c = confirm(&pair.a.p, &mut pair.alice, |_, _, _| Ok(())).unwrap();
    let (_, good) = pair.build(&c).unwrap();
    // Same two devices and provider stores. The wrong Welcome really addresses Bob,
    // but its resumption PSK belongs to their other MLS group.
    pair.alice = MlsGroup::load(pair.a.p.storage(), &pair.alternate)
        .unwrap()
        .unwrap();
    pair.bob = MlsGroup::load(pair.b.p.storage(), &pair.alternate)
        .unwrap()
        .unwrap();
    let (other_c, mut other_m) = pair.suspend(&GroupId::from_slice(&[42; 32]));
    let (_, wrong) = pair.build(&other_c).unwrap();
    assert!(m.resume(&pair.b.p, &wrong, |_| Ok(())).is_err());
    assert!(MlsGroup::load(pair.b.p.storage(), &target)
        .unwrap()
        .is_none());
    assert!(m
        .resume(&pair.b.p, &good, |_| Err(CoreError::Codec))
        .is_err());
    assert!(m.resume(&pair.b.p, &good, |_| Ok(())).is_ok());
    assert!(other_m.resume(&pair.b.p, &wrong, |_| Ok(())).is_ok());
}

#[test]
fn only_committer_builds_and_single_successor_is_pinned() {
    let mut pair = Pair::new(false);
    let target = GroupId::from_slice(&[35; 32]);
    let (c, mut m) = pair.suspend(&target);
    assert!(m
        .build(
            &pair.b.p,
            &pair.b.device,
            vec![pair.a.device.key_package(&pair.a.p).unwrap()],
            |_| Ok(())
        )
        .is_err());
    assert!(c
        .build(
            &pair.a.p,
            &pair.b.device,
            vec![pair.a.device.key_package(&pair.a.p).unwrap()],
            |_| Ok(())
        )
        .is_err());
    let (first, wire) = pair.build(&c).unwrap();
    // Pin each component of the expected Welcome signer independently.
    let original_key = std::mem::replace(
        &mut m.committer.signature_key,
        pair.b.device.public_key().to_vec(),
    );
    assert!(matches!(
        m.resume(&pair.b.p, &wire, |_| Ok(())),
        Err(CoreError::MigrationRejected)
    ));
    m.committer.signature_key = original_key;
    let original_cred = std::mem::replace(
        &mut m.committer.credential,
        pair.b.device.credential_with_key().credential,
    );
    assert!(matches!(
        m.resume(&pair.b.p, &wire, |_| Ok(())),
        Err(CoreError::MigrationRejected)
    ));
    m.committer.credential = original_cred;
    m.resume(&pair.b.p, &wire, |_| Ok(())).unwrap().unwrap();
    assert!(pair.build(&c).is_err());
    let saved = MlsGroup::load(pair.a.p.storage(), &target)
        .unwrap()
        .unwrap();
    assert_eq!(
        first.epoch_authenticator().as_slice(),
        saved.epoch_authenticator().as_slice()
    );
}

#[test]
fn suspended_predecessor_refuses_external_join() {
    let mut pair = Pair::new(true);
    let gi = pair
        .alice
        .export_group_info(pair.a.p.crypto(), pair.a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let id = crate::SpaceId::from_group_id(pair.alice.group_id()).unwrap();
    let epoch = pair.alice.epoch().as_u64();
    pair.suspend(&GroupId::from_slice(&[36; 32]));
    struct UnusedDirectory;
    impl crate::policy::RosterDirectory for UnusedDirectory {
        fn view(&mut self, _: &AccountId) -> Option<&mut crate::roster::RosterView> {
            panic!("suspended storage must refuse before consulting the roster")
        }
    }
    let result = Space::rejoin_external_for_recovery(
        &pair.b.p,
        &pair.b.device,
        &gi,
        id,
        epoch,
        &mut UnusedDirectory,
        NOW,
    );
    assert!(matches!(
        result,
        Err(CoreError::AdmissionDenied(
            crate::AdmissionReason::ExternalJoinNotAllowed
        ))
    ));
}

#[test]
fn solo_committer_advances_without_a_welcome() {
    let a = Actor::new(AccountId([25; 32]));
    let space = Space::create(&a.p, &a.device, Default::default(), NOW).unwrap();
    let mut old = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&space.id().0))
        .unwrap()
        .unwrap();
    let ext = old.extensions().clone();
    stage(
        &a.p,
        &mut old,
        &a.device,
        GroupId::from_slice(&[72; 32]),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let c = confirm(&a.p, &mut old, |_, _, _| Ok(())).unwrap();
    let (successor, welcome) = c.build(&a.p, &a.device, vec![], |_| Ok(())).unwrap();
    assert_eq!(successor.epoch().as_u64(), 1);
    assert!(welcome.is_none());
}

#[test]
fn locally_suspended_account_rejects_its_pre_migration_recovery_seal() {
    let mut pair = Pair::new(false);
    let seal = pair.account.seal_recovery(&pair.a.p).unwrap().immediate;
    let mut roster = pair.account.roster().clone();
    let opened = crate::recovery::open_immediate_seal(
        &pair.recovery_code,
        &seal,
        pair.b.device.account,
        pair.b.p.crypto(),
    )
    .unwrap();
    assert_eq!(opened.account_epoch, pair.bob.epoch().as_u64());
    assert_eq!(
        opened.account_group.0.as_slice(),
        pair.bob.group_id().as_slice()
    );
    pair.suspend(&GroupId::from_slice(&[54; 32]));
    let result = crate::recovery::complete_recovery(
        &pair.b.p,
        &pair.b.device,
        &mut roster,
        &[],
        &opened.group_info,
        opened.account_group,
        opened.account_epoch,
        NOW,
    );
    assert!(matches!(
        result,
        Err(CoreError::AdmissionDenied(
            crate::AdmissionReason::ExternalJoinNotAllowed
        ))
    ));
    assert!(!MlsGroup::load(pair.b.p.storage(), pair.bob.group_id())
        .unwrap()
        .unwrap()
        .is_active());
}
