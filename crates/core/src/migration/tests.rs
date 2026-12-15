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
struct TestAuthority(bool);
const ALLOW: TestAuthority = TestAuthority(true);
const DENY: TestAuthority = TestAuthority(false);
impl MigrateAuthority for TestAuthority {
    fn may_migrate(&self, _: SpaceId, _: &Member, _: u64) -> Result<(), CoreError> {
        if self.0 {
            Ok(())
        } else {
            Err(CoreError::PermissionDenied(
                crate::error::PermissionReason::MissingCapability,
            ))
        }
    }
}

fn history_for<'a>(
    old: &MlsGroup,
    account: &'a mut Account,
    space: &'a Space,
) -> MigrationHistory<'a> {
    if old.extensions().unknown(crate::space::RULE).is_some() {
        MigrationHistory::space(account, space).unwrap()
    } else {
        MigrationHistory::account()
    }
}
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
    receiver_account: Account,
    receiver_space: Space,
    sender_space: Space,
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
        let receiver_account = Account::join(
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
        let receiver_space = Space::join(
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
            receiver_account,
            receiver_space,
            sender_space: group,
            alternate,
            account: acct,
            recovery_code: code,
        }
    }

    fn propose(&mut self, target: &GroupId) -> Vec<u8> {
        let ext = if self
            .alice
            .extensions()
            .unknown(crate::space::RULE)
            .is_some()
        {
            lineage_extensions(&self.alice, &self.a.p)
        } else {
            self.alice.extensions().clone()
        };
        stage(
            &self.a.p,
            &ALLOW,
            history_for(&self.alice, &mut self.account, &self.sender_space),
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
        let member = receive(
            &self.b.p,
            &ALLOW,
            history_for(&self.bob, &mut self.receiver_account, &self.receiver_space),
            &mut self.bob,
            &msg,
            |_, _, _, _| Ok(()),
        )
        .unwrap();
        let committer = confirm(
            &self.a.p,
            &ALLOW,
            history_for(&self.alice, &mut self.account, &self.sender_space),
            &mut self.alice,
            |_, _, _| Ok(()),
        )
        .unwrap();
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
        let ext = if space {
            lineage_extensions(&pair.alice, &pair.a.p)
        } else {
            pair.alice.extensions().clone()
        };
        let predecessor = pair.alice.group_id().clone();
        let epoch = pair.alice.epoch().as_u64();
        let authenticator = pair.alice.epoch_authenticator().as_slice().to_vec();
        let (c, mut m) = pair.suspend(&target);
        for pending in [&c, &m] {
            let (id, last_epoch, auth, proposal) = pending.predecessor_binding();
            assert_eq!(
                (id, last_epoch, auth),
                (&predecessor, epoch, authenticator.as_slice())
            );
            assert_eq!(proposal.group_id(), &target);
        }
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
    assert_eq!(
        receive(
            &pair.b.p,
            &ALLOW,
            history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
            &mut pair.bob,
            &msg,
            |_, _, proposal, _| {
                if proposal.group_id() == &GroupId::from_slice(&[33; 32]) {
                    Ok(())
                } else {
                    Err(CoreError::Codec)
                }
            }
        )
        .err(),
        Some(CoreError::Codec)
    );
    assert!(pair.bob.is_active());
    assert_eq!(pair.bob.epoch(), epoch);
    let mut m = receive(
        &pair.b.p,
        &ALLOW,
        history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
        &mut pair.bob,
        &msg,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let c = confirm(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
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
    assert_eq!(
        m.resume(&pair.b.p, &wrong, |_| Ok(())).err(),
        Some(CoreError::MigrationRejected)
    );
    assert!(MlsGroup::load(pair.b.p.storage(), &target)
        .unwrap()
        .is_none());
    assert_eq!(
        m.resume(&pair.b.p, &good, |_| Err(CoreError::Codec)).err(),
        Some(CoreError::Codec)
    );
    let accepted = m.resume(&pair.b.p, &good, |_| Ok(())).unwrap().unwrap();
    assert_eq!(
        m.resume(&pair.b.p, &wrong, |_| panic!("fork reached admission"))
            .err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert!(m
        .resume(&pair.b.p, &good, |_| panic!("duplicate reached admission"))
        .unwrap()
        .is_none());
    let saved = MlsGroup::load(pair.b.p.storage(), &target)
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.epoch_authenticator().as_slice(),
        accepted.epoch_authenticator().as_slice()
    );
    other_m
        .resume(&pair.b.p, &wrong, |_| Ok(()))
        .unwrap()
        .expect("other predecessor resumes");
}

#[test]
fn only_committer_builds_and_single_successor_is_pinned() {
    let mut pair = Pair::new(false);
    let target = GroupId::from_slice(&[35; 32]);
    let (c, mut m) = pair.suspend(&target);
    assert_eq!(
        m.build(
            &pair.b.p,
            &pair.b.device,
            vec![pair.a.device.key_package(&pair.a.p).unwrap()],
            |_| Ok(())
        )
        .err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        c.build(
            &pair.a.p,
            &pair.b.device,
            vec![pair.a.device.key_package(&pair.a.p).unwrap()],
            |_| Ok(())
        )
        .err(),
        Some(CoreError::MigrationRejected)
    );
    // Independent storage models a second creator view of the same suspended
    // epoch. Both Welcomes are genuine and target exactly the same group ID.
    let twin = crate::trial::Trial::copy(&pair.a.p.storage().values.read().unwrap()).unwrap();
    let (other, other_wire) = c
        .build(
            &twin.0,
            &pair.a.device,
            vec![pair.b.device.key_package(&pair.b.p).unwrap()],
            |_| Ok(()),
        )
        .unwrap();
    let other_wire = other_wire.unwrap();
    let (first, wire) = pair.build(&c).unwrap();
    assert_eq!(other.group_id(), first.group_id());
    assert_ne!(
        other.epoch_authenticator().as_slice(),
        first.epoch_authenticator().as_slice()
    );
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
    assert_eq!(
        m.resume(&pair.b.p, &other_wire, |_| panic!("fork reached admission"))
            .err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert!(m
        .resume(&pair.b.p, &wire, |_| panic!("duplicate reached admission"))
        .unwrap()
        .is_none());
    let member = MlsGroup::load(pair.b.p.storage(), &target)
        .unwrap()
        .unwrap();
    assert_eq!(
        member.epoch_authenticator().as_slice(),
        first.epoch_authenticator().as_slice()
    );
    assert_eq!(pair.build(&c).err(), Some(CoreError::SuccessorForkDetected));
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
    let (code, pk) = crate::generate_recovery_key(&a.p).unwrap();
    let seal = code
        .seal_keypair(a.device.account, a.p.crypto())
        .unwrap()
        .public;
    let (mut account, _) = Account::create(&a.p, &a.device, pk, seal, None, NOW).unwrap();
    let ext = lineage_extensions(&old, &a.p);
    stage(
        &a.p,
        &ALLOW,
        MigrationHistory::space(&mut account, &space).unwrap(),
        &mut old,
        &a.device,
        GroupId::from_slice(&[72; 32]),
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let c = confirm(
        &a.p,
        &ALLOW,
        MigrationHistory::space(&mut account, &space).unwrap(),
        &mut old,
        |_, _, _| Ok(()),
    )
    .unwrap();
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

#[test]
fn offered_packages_must_match_the_predecessor_credentials_and_keys() {
    let mut pair = Pair::new(false);
    let target = GroupId::from_slice(&[83; 32]);
    let (pending, _) = pair.suspend(&target);
    let bob = pair.b.device.key_package(&pair.b.p).unwrap();
    let outsider = Actor::new(AccountId([91; 32]));
    let extra = outsider.device.key_package(&outsider.p).unwrap();
    let mut cred = outsider.device.credential_with_key();
    cred.credential = pair.b.device.credential_with_key().credential;
    let swapped = KeyPackage::builder()
        .leaf_node_capabilities(crate::space::capabilities())
        .build(
            crate::GOTTHARD_SUITE,
            &outsider.p,
            outsider.device.signer(),
            cred,
        )
        .unwrap();
    for packages in [
        vec![bob.clone(), extra],
        vec![],
        vec![swapped.key_package().clone()],
    ] {
        assert_eq!(
            pending
                .build(&pair.a.p, &pair.a.device, packages, |_| panic!(
                    "rejected packages reached admission"
                ))
                .err(),
            Some(CoreError::MigrationRejected)
        );
        assert!(MlsGroup::load(pair.a.p.storage(), &target)
            .unwrap()
            .is_none());
    }
    pair.build(&pending).unwrap();
}

#[test]
fn stage_refuses_wrong_device_pending_proposal_and_pending_commit() {
    let mut pair = Pair::new(false);
    let target = GroupId::from_slice(&[84; 32]);
    let ext = pair.alice.extensions().clone();
    let attempt = |old: &mut MlsGroup, device: &Device| {
        stage(
            &pair.a.p,
            &ALLOW,
            MigrationHistory::account(),
            old,
            device,
            target.clone(),
            crate::GOTTHARD_SUITE,
            ext.clone(),
            |_, _, _| panic!("ineligible migration reached admission"),
        )
    };
    assert_eq!(
        attempt(&mut pair.alice, &pair.b.device).err(),
        Some(CoreError::MigrationRejected)
    );
    assert!(pair.alice.pending_commit().is_none());
    let proposal = ReInitProposal::new(
        target.clone(),
        ProtocolVersion::Mls10,
        crate::GOTTHARD_SUITE,
        ext.clone(),
    );
    pair.alice
        .propose_reinit(&pair.a.p, proposal, pair.a.device.signer())
        .unwrap();
    assert_eq!(
        attempt(&mut pair.alice, &pair.a.device).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(pair.alice.pending_proposals().count(), 1);
    pair.alice
        .clear_pending_proposals(pair.a.p.storage())
        .unwrap();
    let epoch = pair.alice.epoch();
    pair.alice
        .self_update(
            &pair.a.p,
            pair.a.device.signer(),
            LeafNodeParameters::default(),
        )
        .unwrap();
    let context = pair.alice.pending_commit().unwrap().group_context().clone();
    assert_eq!(
        attempt(&mut pair.alice, &pair.a.device).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        pair.alice.pending_commit().unwrap().group_context(),
        &context
    );
    assert_eq!(pair.alice.epoch(), epoch);
    assert!(MlsGroup::load(pair.a.p.storage(), &target)
        .unwrap()
        .is_none());
}

#[test]
fn receive_rejects_ordinary_commit_and_reinit_by_reference() {
    for by_reference in [false, true] {
        let mut pair = Pair::new(false);
        if by_reference {
            let proposal = ReInitProposal::new(
                GroupId::from_slice(&[85; 32]),
                ProtocolVersion::Mls10,
                crate::GOTTHARD_SUITE,
                pair.alice.extensions().clone(),
            );
            let (msg, _) = pair
                .alice
                .propose_reinit(&pair.a.p, proposal, pair.a.device.signer())
                .unwrap();
            let protocol = wire::protocol(&encode(&msg).unwrap())
                .unwrap()
                .try_into_protocol_message()
                .unwrap();
            let queued = pair.bob.process_message(&pair.b.p, protocol).unwrap();
            let ProcessedMessageContent::ProposalMessage(queued) = queued.into_content() else {
                panic!("expected standalone proposal")
            };
            pair.bob
                .store_pending_proposal(pair.b.p.storage(), *queued)
                .unwrap();
        }
        let (commit, _, _) = pair
            .alice
            .commit_to_pending_proposals(&pair.a.p, pair.a.device.signer())
            .unwrap();
        let epoch = pair.bob.epoch();
        let wire = encode(&commit).unwrap();
        for _ in 0..2 {
            assert_eq!(
                receive(
                    &pair.b.p,
                    &ALLOW,
                    history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
                    &mut pair.bob,
                    &wire,
                    |_, _, _, _| panic!("wrong shape reached admission")
                )
                .err(),
                Some(CoreError::MigrationRejected)
            );
        }
        assert!(pair.bob.is_active());
        assert_eq!(pair.bob.epoch(), epoch);
        assert_eq!(
            pair.bob.pending_proposals().count(),
            usize::from(by_reference)
        );
    }
}

#[test]
fn mixed_reinit_is_rejected_by_the_native_validator() {
    let mut pair = Pair::new(false);
    let outsider = Actor::new(AccountId([86; 32]));
    let kp = outsider.device.key_package(&outsider.p).unwrap();
    let reinit = ReInitProposal::new(
        GroupId::from_slice(&[87; 32]),
        ProtocolVersion::Mls10,
        crate::GOTTHARD_SUITE,
        pair.alice.extensions().clone(),
    );
    let epoch = pair.alice.epoch();
    // The sender and receiver share OpenMLS's validate_reinit_proposals.
    // Its builder refuses to produce a wire message for this combination.
    let result = pair
        .alice
        .commit_builder()
        .add_proposal(Proposal::re_init(reinit))
        .propose_adds([kp.clone()])
        .load_psks(pair.a.p.storage())
        .unwrap()
        .build(
            pair.a.p.rand(),
            pair.a.p.crypto(),
            pair.a.device.signer(),
            |_| true,
        );
    let Err(CreateCommitError::ProposalValidationError(cause)) = result else {
        panic!("expected native shape rejection")
    };
    assert!(matches!(
        cause,
        ProposalValidationError::ReInitProposalNotAlone
    ));
    let receive_failure: ProcessMessageError<()> =
        ProcessMessageError::InvalidCommit(StageCommitError::ProposalValidationError(cause));
    assert_eq!(receive_error(receive_failure), CoreError::MigrationRejected);
    assert!(pair.alice.is_active());
    assert_eq!(pair.alice.epoch(), epoch);
    assert!(pair.alice.pending_commit().is_none());

    // Exercise the receiver's own proposal-count check using real queue entries,
    // since the native validator never forwards a mixed StagedCommit.
    pair.propose(&GroupId::from_slice(&[87; 32]));
    pair.bob
        .propose_add_member(&pair.b.p, pair.b.device.signer(), &kp)
        .unwrap();
    let staged = pair.alice.pending_commit().unwrap();
    let sender = pair.alice.own_leaf_index();
    assert_eq!(
        check_inline_proposal(staged.queued_proposals(), sender),
        Ok(())
    );
    assert_eq!(
        check_inline_proposal(
            staged
                .queued_proposals()
                .chain(pair.bob.pending_proposals()),
            sender
        ),
        Err(CoreError::MigrationRejected)
    );
    assert!(pair.bob.is_active());
    assert_eq!(pair.bob.epoch(), epoch);
}

fn lineage_extensions(group: &MlsGroup, p: &Provider) -> Extensions<GroupContext> {
    use crate::history::{
        bridge::{old_key_commitment, Lineage, LineageFields},
        HistoryKey,
    };
    let id = SpaceId::from_group_id(group.group_id()).unwrap();
    let key = HistoryKey::current(group, id, p.crypto()).unwrap();
    let record = Lineage {
        fields: LineageFields {
            old_space: id,
            old_last_epoch: group.epoch().as_u64(),
            old_suite: u16::from(group.ciphersuite()),
            old_protocol_version: crate::PROTOCOL_VERSION,
            old_epoch_authenticator: group.epoch_authenticator().as_slice().try_into().unwrap(),
            old_key_commitment: old_key_commitment(&key, p.crypto()).unwrap(),
            lineage_root: crate::frontier::build(&[], p.crypto()).unwrap().root(),
            lineage_count: 0,
            held_root: crate::frontier::build(&[], p.crypto()).unwrap().root(),
            author_table_hash: [6; 32],
        },
        prev_lineage: group.extensions().unknown(0xf0a3).map(|e| e.0.as_slice()),
    };
    let mut ext = group.extensions().clone();
    ext.add_or_replace(Extension::RequiredCapabilities(
        RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(0xf0a1),
                ExtensionType::Unknown(0xf0a3),
            ],
            &[],
            &[],
        ),
    ))
    .unwrap();
    ext.add_or_replace(Extension::Unknown(
        0xf0a3,
        UnknownExtension(record.encode().unwrap()),
    ))
    .unwrap();
    ext
}

#[test]
fn reinit_uses_local_proposal_and_precommit_epoch() {
    let mut pair = Pair::new(true);
    let original = lineage_extensions(&pair.alice, &pair.a.p);
    let bytes = &original.unknown(0xf0a3).unwrap().0;
    let epoch = pair.alice.epoch();
    for offset in [0, 39, 41, 43, 44, 76] {
        let mut bad = original.clone();
        let mut body = bytes.clone();
        body[offset] ^= 1;
        bad.add_or_replace(Extension::Unknown(0xf0a3, UnknownExtension(body)))
            .unwrap();
        let result = stage(
            &pair.a.p,
            &ALLOW,
            history_for(&pair.alice, &mut pair.account, &pair.sender_space),
            &mut pair.alice,
            &pair.a.device,
            GroupId::from_slice(&[81; 32]),
            crate::GOTTHARD_SUITE,
            bad,
            |_, _, _| Ok(()),
        );
        assert_eq!(
            result.err(),
            Some(CoreError::SuccessorForkDetected),
            "offset {offset}"
        );
        assert_eq!(pair.alice.epoch(), epoch);
        assert!(pair.alice.is_active() && pair.alice.pending_commit().is_none());
    }
}

#[test]
fn migration_cannot_change_policy_or_create_second_successor() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[82; 32]);
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    ext.add_or_replace(Extension::Unknown(0xf0a1, UnknownExtension(vec![0])))
        .unwrap();
    assert_eq!(
        stage(
            &pair.a.p,
            &ALLOW,
            history_for(&pair.alice, &mut pair.account, &pair.sender_space),
            &mut pair.alice,
            &pair.a.device,
            target,
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Ok(())
        )
        .err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert!(pair.alice.is_active() && pair.alice.pending_commit().is_none());
}

#[test]
fn lineage_is_required_and_immutable() {
    let mut pair = Pair::new(true);
    let no_lineage = pair.alice.extensions().clone();
    assert_eq!(
        stage(
            &pair.a.p,
            &ALLOW,
            history_for(&pair.alice, &mut pair.account, &pair.sender_space),
            &mut pair.alice,
            &pair.a.device,
            GroupId::from_slice(&[83; 32]),
            crate::GOTTHARD_SUITE,
            no_lineage,
            |_, _, _| Ok(())
        )
        .err(),
        Some(CoreError::SuccessorForkDetected)
    );
}

#[test]
fn lineage_advisory_roots_do_not_split_members() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[84; 32]);
    let key = pair.sender_space.current_history_key().unwrap();
    pair.account
        .seal_item(
            key,
            crate::ItemId([10; 16]),
            1,
            crate::item::ContentType::Mail,
            b"accepted before stage",
            &pair.a.p,
        )
        .unwrap();
    // This signed item is already in flight while Alice stages ReInit.
    let late = crate::item::seal_item(
        key,
        crate::ItemId([11; 16]),
        1,
        crate::item::ContentType::Mail,
        b"late receipt",
        pair.b.device.signer(),
        pair.receiver_account.author_ref(),
        &pair.b.p,
    )
    .unwrap();
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let msg = stage(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        &pair.a.device,
        target.clone(),
        crate::GOTTHARD_SUITE,
        ext.clone(),
        |_, _, _| Ok(()),
    )
    .unwrap();
    let mut events = crate::VecSink::default();
    let mut receiver = receive(
        &pair.b.p,
        &ALLOW,
        history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
        &mut pair.bob,
        &msg,
        |_, _, proposal, local| advise_local_claims(proposal, local.unwrap(), [0; 32], &mut events),
    )
    .unwrap();
    assert_eq!(
        events.0,
        vec![crate::SecurityEvent::LineageMismatch {
            space: pair.receiver_space.id(),
            epoch: pair.receiver_space.epoch()
        }]
    );
    // A later accepted receipt cannot enter the frozen proposal at confirmation.
    let authority = pair
        .account
        .content_read_authority([&pair.sender_space])
        .unwrap();
    let mut roster = pair.account.roster().clone();
    let members = pair.sender_space.membership_at_current_epoch().unwrap();
    let mut directory = crate::authorship::SpaceAuthorDirectory {
        rosters: &mut roster,
        membership: &members,
    }
    .for_content(authority);
    let (pt, receipt) = crate::item::open_item_with_receipt(
        &late,
        &late.trusted_ref(),
        pair.sender_space.history(),
        &mut directory,
        NOW,
        pair.a.p.crypto(),
        &mut pair.account.lineage_sink(&mut events),
    )
    .unwrap();
    assert_eq!(pt.as_slice(), b"late receipt");
    pair.account
        .record_accepted(receipt, pair.a.p.crypto())
        .unwrap();
    let sender = confirm(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let frozen = sender.local_seals.as_ref().unwrap();
    assert_eq!(frozen.ordinary().count(), 1);
    assert_eq!(receiver.local_seals.as_ref().unwrap().ordinary().count(), 0);
    let negotiated = sender.proposal.extensions();
    let record = crate::history::bridge::Lineage::decode_exact(
        &negotiated.unknown(crate::space::LINEAGE).unwrap().0,
    )
    .unwrap();
    assert_eq!(record.fields.lineage_count, 1);
    assert_eq!(record.fields.lineage_root, frozen.ordinary().root());
    assert_eq!(record.fields.held_root, frozen.held().root());
    let (created, wire) = pair.build(&sender).unwrap();
    let resumed = receiver
        .resume(&pair.b.p, &wire, |_| Ok(()))
        .unwrap()
        .unwrap();
    for g in [created, resumed] {
        assert_eq!(g.epoch().as_u64(), 1);
        assert_eq!(g.group_id(), &target);
        assert_eq!(g.extensions(), negotiated);
    }
}

#[test]
fn successor_id_is_rejected_at_every_lineage_depth() {
    use crate::history::bridge::Lineage;
    let pair = Pair::new(true);
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    let leaf = ext.unknown(crate::space::LINEAGE).unwrap().0.clone();
    let ancestor = SpaceId::from_group_id(pair.alice.group_id()).unwrap();
    let mut bytes = leaf;
    for depth in 1..=crate::limits::MAX_BRIDGE_DEPTH {
        ext.add_or_replace(Extension::Unknown(
            crate::space::LINEAGE,
            UnknownExtension(bytes.clone()),
        ))
        .unwrap();
        assert_eq!(
            crate::space::SpaceRule::read(&ext, ancestor),
            Err(CoreError::Codec)
        );
        assert!(crate::space::SpaceRule::read(&ext, SpaceId([90; 32])).is_ok());
        if depth < crate::limits::MAX_BRIDGE_DEPTH {
            let mut next = Lineage::decode_exact(&bytes).unwrap();
            next.fields.old_space = SpaceId([depth as u8; 32]);
            next.prev_lineage = Some(&bytes);
            bytes = next.encode().unwrap();
        }
    }
}

#[test]
fn wrong_nested_lineage_in_processed_commit_leaves_receiver_active() {
    use crate::history::bridge::Lineage;
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[85; 32]);
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    let bytes = ext.unknown(crate::space::LINEAGE).unwrap().0.clone();
    let mut child = Lineage::decode_exact(&bytes).unwrap();
    child.fields.old_space = SpaceId([86; 32]);
    let nested = child.encode().unwrap();
    let mut outer = Lineage::decode_exact(&bytes).unwrap();
    outer.prev_lineage = Some(&nested);
    ext.add_or_replace(Extension::Unknown(
        crate::space::LINEAGE,
        UnknownExtension(outer.encode().unwrap()),
    ))
    .unwrap();
    let proposal = ReInitProposal::new(
        target.clone(),
        ProtocolVersion::Mls10,
        crate::GOTTHARD_SUITE,
        ext,
    );
    let bundle = pair
        .alice
        .commit_builder()
        .add_proposal(Proposal::re_init(proposal))
        .load_psks(pair.a.p.storage())
        .unwrap()
        .build(
            pair.a.p.rand(),
            pair.a.p.crypto(),
            pair.a.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&pair.a.p)
        .unwrap();
    let wire = encode(&bundle.into_commit()).unwrap();
    let epoch = pair.bob.epoch();
    for _ in 0..2 {
        assert_eq!(
            receive(
                &pair.b.p,
                &ALLOW,
                history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
                &mut pair.bob,
                &wire,
                |_, _, _, _| panic!("invalid lineage reached policy")
            )
            .err(),
            Some(CoreError::SuccessorForkDetected)
        );
        assert!(pair.bob.is_active());
        assert_eq!(pair.bob.epoch(), epoch);
        assert!(MlsGroup::load(pair.b.p.storage(), &target)
            .unwrap()
            .is_none());
    }
}

#[test]
fn successor_rejects_a_package_without_lineage_support() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[91; 32]);
    let (sender, _) = pair.suspend(&target);
    let caps = Capabilities::builder()
        .ciphersuites(vec![crate::GOTTHARD_SUITE])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![ExtensionType::Unknown(crate::space::RULE)])
        .build();
    let kp = KeyPackage::builder()
        .leaf_node_capabilities(caps)
        .build(
            crate::GOTTHARD_SUITE,
            &pair.b.p,
            pair.b.device.signer(),
            pair.b.device.credential_with_key(),
        )
        .unwrap();
    assert_eq!(
        sender
            .build(
                &pair.a.p,
                &pair.a.device,
                vec![kp.key_package().clone()],
                |_| Ok(())
            )
            .err(),
        Some(CoreError::MigrationRejected)
    );
    assert!(MlsGroup::load(pair.a.p.storage(), &target)
        .unwrap()
        .is_none());
    let (first, _) = pair.build(&sender).unwrap();
    assert_eq!(
        pair.build(&sender).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert_eq!(first.group_id(), &target);
}

#[test]
fn negotiated_lineage_survives_ordinary_commits_and_rejects_epoch_zero() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[92; 32]);
    let genesis_extensions = pair.alice.extensions().clone();
    let (sender, mut receiver) = pair.suspend(&target);
    let isolated = Actor::new(AccountId([93; 32]));
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::GOTTHARD_SUITE)
        .capabilities(crate::space::capabilities())
        .with_group_context_extensions(sender.proposal.extensions().clone())
        .build();
    let zero = MlsGroup::new_with_group_id(
        &isolated.p,
        isolated.device.signer(),
        &config,
        target.clone(),
        isolated.device.credential_with_key(),
    )
    .unwrap();
    assert_eq!(zero.epoch().as_u64(), 0);
    assert_eq!(zero.extensions(), sender.proposal.extensions());
    assert_eq!(
        sender.check_successor(&zero),
        Err(CoreError::SuccessorForkDetected)
    );
    let (mut alice, welcome) = pair.build(&sender).unwrap();
    let bob = receiver
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let mut changed = bob.extensions().clone();
    let mut body = changed.unknown(crate::space::LINEAGE).unwrap().0.clone();
    body[108] ^= 1; // first byte of the ordinary root
    changed
        .add_or_replace(Extension::Unknown(
            crate::space::LINEAGE,
            UnknownExtension(body),
        ))
        .unwrap();
    for proposed in [genesis_extensions, changed] {
        let commit = alice
            .commit_builder()
            .propose_group_context_extensions(proposed)
            .unwrap()
            .load_psks(pair.a.p.storage())
            .unwrap()
            .build(
                pair.a.p.rand(),
                pair.a.p.crypto(),
                pair.a.device.signer(),
                |_| true,
            )
            .unwrap()
            .stage_commit(&pair.a.p)
            .unwrap();
        let msg = wire::protocol(&encode(&commit.into_commit()).unwrap())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let mut trial = MlsGroup::load(pair.b.p.storage(), bob.group_id())
            .unwrap()
            .unwrap();
        let processed = trial.process_message(&pair.b.p, msg).unwrap();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("expected staged commit")
        };
        let mut dir = std::collections::BTreeMap::from([(
            pair.b.device.account,
            pair.receiver_account.roster().clone(),
        )]);
        assert_eq!(
            crate::policy::admit(&staged, &trial, &mut dir, NOW),
            Err(CoreError::SuccessorForkDetected)
        );
        assert_eq!(trial.epoch(), bob.epoch());
        assert_eq!(trial.extensions(), bob.extensions());
        alice.clear_pending_commit(pair.a.p.storage()).unwrap();
    }
}

#[test]
fn staging_freezes_once_even_if_the_pending_commit_is_cleared() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[97; 32]);
    pair.propose(&target);
    assert_eq!(
        pair.account
            .build_lineage_seals(&pair.sender_space, pair.a.p.crypto())
            .err(),
        Some(CoreError::MigrationRejected)
    );
    pair.alice.clear_pending_commit(pair.a.p.storage()).unwrap();
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    assert_eq!(
        stage(
            &pair.a.p,
            &ALLOW,
            history_for(&pair.alice, &mut pair.account, &pair.sender_space),
            &mut pair.alice,
            &pair.a.device,
            target,
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Ok(())
        )
        .err(),
        Some(CoreError::MigrationRejected)
    );
}

#[test]
fn denied_authority_leaves_each_predecessor_active_and_retryable() {
    let mut pair = Pair::new(true);
    let target = GroupId::from_slice(&[98; 32]);
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let epoch = pair.alice.epoch();
    assert_eq!(
        stage(
            &pair.a.p,
            &DENY,
            MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
            &mut pair.alice,
            &pair.a.device,
            target.clone(),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| panic!("denied before staging")
        )
        .err(),
        Some(CoreError::PermissionDenied(
            crate::error::PermissionReason::MissingCapability
        ))
    );
    assert!(pair.alice.is_active() && pair.alice.pending_commit().is_none());
    assert_eq!(pair.alice.epoch(), epoch);
    let wire = pair.propose(&target);
    assert_eq!(
        confirm(
            &pair.a.p,
            &DENY,
            MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
            &mut pair.alice,
            |_, _, _| panic!("denied before confirmation")
        )
        .err(),
        Some(CoreError::PermissionDenied(
            crate::error::PermissionReason::MissingCapability
        ))
    );
    assert!(pair.alice.is_active() && pair.alice.pending_commit().is_some());
    assert_eq!(pair.alice.epoch(), epoch);
    assert_eq!(
        receive(
            &pair.b.p,
            &DENY,
            MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
            &mut pair.bob,
            &wire,
            |_, _, _, _| panic!("denied before merge")
        )
        .err(),
        Some(CoreError::PermissionDenied(
            crate::error::PermissionReason::MissingCapability
        ))
    );
    assert!(pair.bob.is_active() && pair.bob.pending_commit().is_none());
    assert_eq!(pair.bob.epoch(), epoch);
    receive(
        &pair.b.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
        &mut pair.bob,
        &wire,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    confirm(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
}

#[test]
fn restored_evidence_cannot_stage_or_confirm_native_reinit() {
    let mut pair = Pair::new(true);
    let id = pair.receiver_space.id();
    let mut snap = pair
        .receiver_account
        .snapshot_with_spaces(Vec::new(), &[&pair.receiver_space])
        .unwrap();
    // This fixture deliberately lacks a trusted scoped checkpoint.
    snap.sections[7].1 = vec![0];
    let state = crate::account::account_capture::roundtrip_snapshot(&snap, pair.b.device.id);
    let (mut restored, spaces) = Account::from_restored_with_spaces(
        &pair.b.p,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &[id],
    )
    .unwrap();
    assert_eq!(
        MigrationHistory::space(&mut restored, &spaces[&id]).err(),
        Some(CoreError::AuthoredIndexMismatch)
    );
    let target = GroupId::from_slice(&[99; 32]);
    let ext = lineage_extensions(&pair.bob, &pair.b.p);
    assert_eq!(
        stage(
            &pair.b.p,
            &ALLOW,
            MigrationHistory::space(&mut restored, &pair.receiver_space).unwrap(),
            &mut pair.bob,
            &pair.b.device,
            target.clone(),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Ok(())
        )
        .err(),
        Some(CoreError::AuthoredIndexMismatch)
    );
    assert!(pair.bob.is_active() && pair.bob.pending_commit().is_none());
    let ext = lineage_extensions(&pair.bob, &pair.b.p);
    stage(
        &pair.b.p,
        &ALLOW,
        MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
        &mut pair.bob,
        &pair.b.device,
        target,
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    assert_eq!(
        confirm(
            &pair.b.p,
            &ALLOW,
            MigrationHistory::space(&mut restored, &pair.receiver_space).unwrap(),
            &mut pair.bob,
            |_, _, _| Ok(())
        )
        .err(),
        Some(CoreError::AuthoredIndexMismatch)
    );
    assert!(pair.bob.is_active() && pair.bob.pending_commit().is_some());
}

#[test]
fn migrated_members_open_initial_bridge_and_device_repair() {
    late_joiner_bridge_roundtrip(false);
}

#[test]
fn late_joiner_opens_only_the_verified_edge_of_a_nested_lineage() {
    late_joiner_bridge_roundtrip(true);
}

fn late_joiner_bridge_roundtrip(nested: bool) {
    use crate::history::{
        bridge::signed::{BridgeEpoch, CheckedLineage, Publication},
        HistoryKey,
    };
    let mut pair = Pair::new(true);
    let earliest = pair.sender_space.id();
    if nested {
        migrate_pair(&mut pair, SpaceId([43; 32]));
    }
    let old_epoch = BridgeEpoch::capture(&pair.alice).unwrap();
    let old = HistoryKey::current(&pair.alice, pair.sender_space.id(), pair.a.p.crypto()).unwrap();
    let target = SpaceId([42; 32]);
    let (committer, mut member) = pair.suspend(&GroupId::from_slice(&target.0));
    let (mut alice, welcome) = pair.build(&committer).unwrap();
    let bob = member
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let first = BridgeEpoch::capture(&alice).unwrap();
    let new = HistoryKey::current(&bob, target, pair.b.p.crypto()).unwrap();
    let a = CheckedLineage::from_successor(&old_epoch, &first, &alice).unwrap();
    let b = CheckedLineage::from_successor(&old_epoch, &first, &bob).unwrap();
    let mut roster = pair.account.roster().clone();
    let mut sink = crate::VecSink::default();
    let initial = a
        .seal(
            Publication::Initial,
            &new,
            &old,
            pair.account.author_ref(),
            pair.a.device.signer(),
            &mut roster,
            &ALLOW,
            NOW,
            &mut sink,
            &pair.a.p,
        )
        .unwrap();
    let repair = b
        .seal(
            Publication::Repair,
            &new,
            &old,
            pair.receiver_account.author_ref(),
            pair.b.device.signer(),
            &mut roster,
            &ALLOW,
            NOW,
            &mut sink,
            &pair.b.p,
        )
        .unwrap();
    for valid in [initial.as_bytes(), repair.as_bytes()] {
        let mut invalid = valid.to_vec();
        *invalid.last_mut().unwrap() ^= 1;
        for candidates in [[invalid.as_slice(), valid], [valid, invalid.as_slice()]] {
            assert_eq!(
                a.open_candidates(
                    &candidates,
                    target,
                    &new,
                    &mut roster,
                    &ALLOW,
                    NOW,
                    &mut sink,
                    pair.a.p.crypto()
                )
                .unwrap()
                .as_bytes(),
                old.as_bytes()
            );
        }
    }
    // A subsequent joiner receives its own epoch-two Welcome. Its current
    // authenticated extension and retained edge evidence select the bridge.
    let late = Actor::new(AccountId([63; 32]));
    let (code, pk) = crate::generate_recovery_key(&late.p).unwrap();
    let seal = code
        .seal_keypair(late.device.account, late.p.crypto())
        .unwrap()
        .public;
    let (mut late_account, _) =
        Account::create(&late.p, &late.device, pk, seal, None, NOW).unwrap();
    let (_, welcome, _) = alice
        .add_members(
            &pair.a.p,
            pair.a.device.signer(),
            &[late.device.key_package(&late.p).unwrap()],
        )
        .unwrap();
    alice.merge_pending_commit(&pair.a.p).unwrap();
    let mut rosters = std::collections::BTreeMap::from([
        (pair.a.device.account, roster.clone()),
        (late.device.account, late_account.roster().clone()),
    ]);
    let joined = Space::join(
        &late.p,
        &late.device,
        &encode(&welcome).unwrap(),
        &mut rosters,
        NOW,
    )
    .unwrap();
    late_account.content_read_authority([&joined]).unwrap();
    assert_eq!(
        late_account
            .lineage
            .lock()
            .unwrap()
            .content_context(old.space)
            .err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(joined.epoch(), 2);
    use crate::store::{KeyStore, StateStore};
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let snap = late_account
        .snapshot_with_spaces(export_storage(&late), &[&joined])
        .unwrap();
    let mut store = StateStore::new(&mut ks, late.device.id);
    let first_save = seal_export(&mut store, None, &snap, &late.p).unwrap();
    assert_eq!(
        store.open(&first_save, late.p.crypto(), &mut sink).err(),
        Some(CoreError::StateInventoryRequired)
    );
    assert_eq!(ks.counter().unwrap(), 0);
    let imported = Provider::new().unwrap();
    let mut store = StateStore::new(&mut ks, late.device.id);
    let state = store
        .open_with_inventory(&first_save, imported.crypto(), &mut sink, |bytes, ids| {
            import_storage(&imported, bytes, ids)
        })
        .unwrap();
    let (late_account, spaces) = Account::from_restored_with_spaces(
        &imported,
        &late.device,
        late_account.id(),
        state,
        &[target],
    )
    .unwrap();
    let joined = &spaces[&target];
    assert_eq!(
        late_account
            .lineage
            .lock()
            .unwrap()
            .content_context(old.space)
            .err(),
        Some(CoreError::MigrationRejected)
    );
    let old_id = old.space;
    assert_eq!(
        late_account.historical_context(old_id).err(),
        Some(CoreError::MigrationRejected)
    );
    let edge = CheckedLineage::from_successor(&old_epoch, &first, joined.mls_group()).unwrap();
    let mut damaged = initial.as_bytes().to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    assert_eq!(
        edge.open_and_record(
            &late_account,
            joined,
            &[&damaged],
            &new,
            &mut rosters,
            &ALLOW,
            NOW,
            &mut sink,
            imported.crypto()
        )
        .err(),
        Some(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(
        late_account.historical_context(old_id).err(),
        Some(CoreError::MigrationRejected)
    );
    // Exercise publication of the binding as well as bridge decryption. The
    // authorized signer signs an AEAD-valid payload containing a different key.
    let c = pair.a.p.crypto();
    let info = crate::history::bridge::wrap_info(target, old.space, old.epoch).unwrap();
    let wrapping_key = c
        .hkdf_expand(
            crate::GOTTHARD_SUITE.hash_algorithm(),
            new.as_bytes(),
            &info,
            crate::GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let body = &joined
        .mls_group()
        .extensions()
        .unknown(crate::space::LINEAGE)
        .unwrap()
        .0;
    let mut wrong = [target.0.as_slice(), body].concat();
    let nonce = [0x75; 12];
    let mut substitute = old.as_bytes().to_vec();
    substitute[0] ^= 1;
    let ct = c
        .aead_encrypt(
            crate::GOTTHARD_SUITE.aead_algorithm(),
            wrapping_key.as_slice(),
            &substitute,
            &nonce,
            &wrong,
        )
        .unwrap();
    let (sig, _) = crate::authorship::sign_object(
        crate::authorship::SignedKind::HistoryBridge,
        &wrong,
        crate::authorship::ciphertext_hash(&nonce, &ct, c).unwrap(),
        pair.a.device.signer(),
        pair.account.author_ref(),
        c,
    )
    .unwrap();
    wrong.extend(nonce);
    tls_codec::VLByteSlice(&ct)
        .tls_serialize(&mut wrong)
        .unwrap();
    sig.tls_serialize(&mut wrong).unwrap();
    assert_eq!(
        edge.open_and_record(
            &late_account,
            joined,
            &[&wrong],
            &new,
            &mut rosters,
            &ALLOW,
            NOW,
            &mut sink,
            imported.crypto()
        )
        .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    assert_eq!(
        late_account.historical_context(old_id).err(),
        Some(CoreError::MigrationRejected)
    );
    let key = edge
        .open_and_record(
            &late_account,
            joined,
            &[initial.as_bytes()],
            &new,
            &mut rosters,
            &ALLOW,
            NOW,
            &mut sink,
            imported.crypto(),
        )
        .unwrap();
    assert_eq!(key.as_bytes(), old.as_bytes());
    late_account
        .historical_context(old_id)
        .unwrap()
        .check_header(
            old_id,
            crate::PROTOCOL_VERSION,
            u16::from(crate::GOTTHARD_SUITE),
        )
        .unwrap();
    assert!(late_account.retirement_seals(old_id).unwrap().is_none());
    let mut after = late_account
        .snapshot_with_spaces(export_storage(&late), &[joined])
        .unwrap();
    let second = seal_export(&mut store, Some(&first_save), &after, &imported).unwrap();
    let state = store
        .open_with_inventory(&second, imported.crypto(), &mut sink, |bytes, ids| {
            import_storage(&imported, bytes, ids)
        })
        .unwrap();
    let (restored, _) = Account::from_restored_with_spaces(
        &imported,
        &late.device,
        late_account.id(),
        state,
        &[target],
    )
    .unwrap();
    assert!(restored.historical_context(old_id).is_ok());
    if nested {
        assert_eq!(
            restored.historical_context(earliest).err(),
            Some(CoreError::MigrationRejected)
        );
    }

    // Replaying the pre-bridge snapshot cannot erase the recorded edge.
    assert_eq!(
        seal_export(&mut store, Some(&second), &snap, &imported),
        Err(CoreError::SuccessorForkDetected)
    );
    // Generate a coherent replacement edge for the same successor. Keep the
    // local evidence suffix of the authenticated snapshot exactly as captured.
    let replacement = if old_id == SpaceId([0; 32]) {
        SpaceId([1; 32])
    } else {
        SpaceId([0; 32])
    };
    let mut lineage = crate::history::bridge::Lineage::decode_exact(
        &joined
            .mls_group()
            .extensions()
            .unknown(crate::space::LINEAGE)
            .unwrap()
            .0,
    )
    .unwrap();
    lineage.fields.old_space = replacement;
    let mut rows = Vec::new();
    for id in std::collections::BTreeSet::from([replacement, target]) {
        crate::store::put(&mut rows, &id).unwrap();
        crate::store::put(&mut rows, &u16::from(crate::GOTTHARD_SUITE)).unwrap();
        crate::store::put(&mut rows, &crate::PROTOCOL_VERSION).unwrap();
        if id == replacement {
            rows.push(1);
            rows.extend(target.0);
            rows.push(u8::from(lineage.prev_lineage.is_some()));
            if let Some(body) = lineage.prev_lineage {
                rows.extend(body);
            }
        } else {
            rows.extend([0, 1]);
            rows.extend(lineage.encode().unwrap());
        }
    }
    let mut suffix = after.sections[7].1.as_slice();
    crate::store::vector(&mut suffix, crate::MAX_SNAPSHOT_BYTES).unwrap();
    let mut section = tls_codec::VLByteSlice(&rows)
        .tls_serialize_detached()
        .unwrap();
    section.extend(suffix);
    after.sections[7].1 = section;
    assert_eq!(
        seal_export(&mut store, Some(&second), &after, &imported),
        Err(CoreError::SuccessorForkDetected)
    );
    assert_eq!(ks.counter().unwrap(), 2);
}

// Compile the testkit backend against this unit-test crate, including its
// crate-private native admission paths and the same protected-page behavior.
#[path = "../../../testkit/src/keystore.rs"]
mod keystore;

fn loaded(p: &impl OpenMlsProvider, ids: &[SpaceId]) -> Result<Vec<MlsGroup>, CoreError> {
    ids.iter()
        .map(|id| {
            MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
                .map_err(mls)?
                .ok_or(CoreError::MigrationRejected)
        })
        .collect()
}

#[test]
fn receiver_restart_can_process_reinit_and_staged_parent_stays_frozen() {
    use crate::store::StateStore;
    let mut pair = Pair::new(true);
    let wire = pair.propose(&GroupId::from_slice(&[134; 32]));
    for receiver in [true, false] {
        let (actor, account, live) = if receiver {
            (&pair.b, &pair.receiver_account, &pair.receiver_space)
        } else {
            (&pair.a, &pair.account, &pair.sender_space)
        };
        let mut ks = keystore::InMemoryKeyStore::new().unwrap();
        let mut store = StateStore::new(&mut ks, actor.device.id);
        let snap = account
            .snapshot_with_spaces(export_storage(actor), &[live])
            .unwrap();
        let sealed = seal_export(&mut store, None, &snap, &actor.p).unwrap();
        let state = store
            .open_with_inventory(
                &sealed,
                actor.p.crypto(),
                &mut crate::VecSink::default(),
                |_, ids| loaded(&actor.p, ids),
            )
            .unwrap();
        let (mut account, spaces) = Account::from_restored_with_spaces(
            &actor.p,
            &actor.device,
            account.id(),
            state,
            &[live.id()],
        )
        .unwrap();
        let live = &spaces[&live.id()];
        let mut g = loaded(&actor.p, &[live.id()]).unwrap().pop().unwrap();
        if receiver {
            let recv = receive(
                &actor.p,
                &ALLOW,
                MigrationHistory::space(&mut account, live).unwrap(),
                &mut g,
                &wire,
                |_, _, _, _| Ok(()),
            )
            .unwrap();
            assert_eq!(recv.predecessor_binding().0, g.group_id());
        } else {
            assert_eq!(
                account.build_lineage_seals(live, actor.p.crypto()).err(),
                Some(CoreError::MigrationRejected)
            );
            confirm(
                &actor.p,
                &ALLOW,
                MigrationHistory::space(&mut account, live).unwrap(),
                &mut g,
                |_, _, _| Ok(()),
            )
            .unwrap();
        }
        assert!(!g.is_active());
    }
}

#[test]
fn abandoned_transition_clears_only_after_an_ordinary_winner() {
    let mut pair = Pair::new(true);
    pair.propose(&GroupId::from_slice(&[135; 32]));
    pair.alice.clear_pending_commit(pair.a.p.storage()).unwrap();
    assert_eq!(
        pair.account
            .build_lineage_seals(&pair.sender_space, pair.a.p.crypto())
            .err(),
        Some(CoreError::MigrationRejected)
    );
    let mut dir =
        std::collections::BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    pair.sender_space
        .self_update(&pair.a.p, &pair.a.device, &mut dir, NOW)
        .unwrap();
    let snap = pair
        .account
        .snapshot_with_spaces(Vec::new(), &[&pair.sender_space])
        .unwrap();
    assert!(snap.frozen.is_empty());
    pair.alice = loaded(&pair.a.p, &[pair.sender_space.id()])
        .unwrap()
        .pop()
        .unwrap();
    pair.propose(&GroupId::from_slice(&[136; 32]));
    assert!(pair
        .alice
        .pending_commit()
        .unwrap()
        .reinit_proposal()
        .is_some());
}

#[test]
fn historical_suite_cannot_downgrade_live_traffic() {
    let mut pair = Pair::new(true);
    let id = SpaceId([137; 32]);
    let old = pair.sender_space.id();
    let (committer, _) = pair.suspend(&GroupId::from_slice(&id.0));
    pair.build(&committer).unwrap();
    let historical = pair.account.historical_context(old).unwrap();
    historical.check_header(old, 2, 0x10).unwrap();
    assert_eq!(
        historical.check_header(old, 1, 0x10),
        Err(CoreError::UnsupportedVersion(1))
    );
    assert_eq!(
        historical.check_header(old, 2, 1),
        Err(CoreError::UnsupportedSuite)
    );
    assert_eq!(
        historical.check_header(id, 2, 0x10),
        Err(CoreError::MigrationRejected)
    );
    assert_eq!(
        pair.account.historical_context(id).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        pair.account.historical_context(SpaceId([0; 32])).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        crate::check_version(1),
        Err(CoreError::UnsupportedVersion(1))
    );
}

// The real platform owns its MLS export format. This fixture serializes the
// entire memory backend so recovery loads only the chosen durable generation.
fn export_storage(actor: &Actor) -> Vec<u8> {
    export_provider(&actor.p)
}

fn export_provider(provider: &Provider) -> Vec<u8> {
    use tls_codec::VLByteSlice;
    let mut result = Vec::new();
    for (key, value) in provider.storage().values.read().unwrap().iter() {
        crate::store::put(&mut result, &VLByteSlice(key)).unwrap();
        crate::store::put(&mut result, &VLByteSlice(value)).unwrap();
    }
    result
}

fn import_storage(
    p: &Provider,
    mut bytes: &[u8],
    ids: &[SpaceId],
) -> Result<Vec<MlsGroup>, CoreError> {
    let mut map = std::collections::HashMap::new();
    while !bytes.is_empty() {
        let key = crate::store::vector(&mut bytes, crate::MAX_SNAPSHOT_BYTES)?.to_vec();
        let value = crate::store::vector(&mut bytes, crate::MAX_SNAPSHOT_BYTES)?.to_vec();
        if map.insert(key, value).is_some() {
            return Err(CoreError::Codec);
        }
    }
    *p.storage().values.write().unwrap() = map;
    loaded(p, ids)
}

fn seal_export(
    store: &mut crate::store::StateStore<'_, keystore::InMemoryKeyStore>,
    prev: Option<&[u8]>,
    snapshot: &crate::store::DeviceSnapshot,
    p: &Provider,
) -> Result<Vec<u8>, CoreError> {
    store.seal_with_inventory(prev, snapshot, p, |bytes, ids| {
        import_storage(&Provider::new().unwrap(), bytes, ids)
    })
}

fn migrate_pair(pair: &mut Pair, target: SpaceId) -> Vec<u8> {
    let (committer, mut receiver) = pair.suspend(&GroupId::from_slice(&target.0));
    let (alice, welcome) = pair.build(&committer).unwrap();
    let bob = receiver
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let wrap = |group: MlsGroup, actor: &Actor| {
        let rule = crate::space::SpaceRule::read(group.extensions(), target).unwrap();
        Space::from_admitted_group(group, target, rule, &actor.device, NOW, &actor.p).unwrap()
    };
    pair.sender_space = wrap(alice, &pair.a);
    pair.receiver_space = wrap(bob, &pair.b);
    pair.alice = loaded(&pair.a.p, &[target]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[target]).unwrap().pop().unwrap();
    welcome
}

#[test]
fn lineage_snapshot_roundtrip_preserves_retirement_and_floor() {
    use crate::store::StateStore;
    let mut pair = Pair::new(true);
    let original = pair.receiver_space.id();
    let middle = SpaceId([138; 32]);
    let tip = SpaceId([139; 32]);
    let first_welcome = migrate_pair(&mut pair, middle);
    let second_welcome = migrate_pair(&mut pair, tip);
    let snapshot = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space])
        .unwrap();
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let sealed = seal_export(&mut store, None, &snapshot, &pair.b.p).unwrap();
    let imported = Provider::new().unwrap();
    let state = store
        .open_with_inventory(
            &sealed,
            imported.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&imported, bytes, ids),
        )
        .unwrap();
    let (account, spaces) = Account::from_restored_with_spaces(
        &imported,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &[tip],
    )
    .unwrap();
    assert_eq!(spaces[&tip].lineage_floor, Some(1));
    for (id, welcome) in [(original, first_welcome), (middle, second_welcome)] {
        account
            .historical_context(id)
            .unwrap()
            .check_header(id, 2, 0x10)
            .unwrap();
        assert!(account
            .accepted_migration_welcome(id, &welcome, imported.crypto())
            .unwrap());
        assert_eq!(
            account.accepted_migration_welcome(id, b"different", imported.crypto()),
            Err(CoreError::SuccessorForkDetected)
        );
        assert_eq!(
            account.frozen_lineages[&id].seals.device(),
            pair.b.device.id
        );
    }
    assert_eq!(
        account.historical_context(tip).err(),
        Some(CoreError::MigrationRejected)
    );
}

#[test]
fn retry_successor_adoption_after_interrupted_save() {
    use crate::store::{KeyStore, StateStore};
    let mut pair = Pair::new(true);
    let old = pair.receiver_space.id();
    let tip = SpaceId([140; 32]);
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let device = pair.b.device.id;
    let before = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space])
        .unwrap();
    let mut store = StateStore::new(&mut ks, device);
    let one = seal_export(&mut store, None, &before, &pair.b.p).unwrap();
    store.commit(1).unwrap();
    migrate_pair(&mut pair, tip);
    let after = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space])
        .unwrap();
    let two = seal_export(&mut store, Some(&one), &after, &pair.b.p).unwrap();
    let imported = Provider::new().unwrap();
    assert_eq!(
        store
            .open(&two, imported.crypto(), &mut crate::VecSink::default())
            .err(),
        Some(CoreError::StateInventoryRequired)
    );
    let prior = store
        .open_with_inventory(
            &one,
            imported.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&imported, bytes, ids),
        )
        .unwrap();
    let (prior, _) = Account::from_restored_with_spaces(
        &imported,
        &pair.b.device,
        pair.receiver_account.id(),
        prior,
        &[old],
    )
    .unwrap();
    assert_eq!(
        prior.historical_context(old).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        store
            .open_with_inventory(
                &two,
                imported.crypto(),
                &mut crate::VecSink::default(),
                |_, ids| loaded(&imported, ids)
            )
            .err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(ks.counter().unwrap(), 1);
    ks.fail_next_advance();
    assert!(matches!(
        StateStore::new(&mut ks, device).open_with_inventory(
            &two,
            imported.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&imported, bytes, ids)
        ),
        Err(CoreError::Mls("test keystore failure"))
    ));
    assert_eq!(ks.counter().unwrap(), 1);
    for _ in 0..2 {
        let state = StateStore::new(&mut ks, device)
            .open_with_inventory(
                &two,
                imported.crypto(),
                &mut crate::VecSink::default(),
                |bytes, ids| import_storage(&imported, bytes, ids),
            )
            .unwrap();
        let (account, spaces) = Account::from_restored_with_spaces(
            &imported,
            &pair.b.device,
            pair.receiver_account.id(),
            state,
            &[tip],
        )
        .unwrap();
        assert_eq!(spaces.len(), 1);
        assert!(account.historical_context(old).is_ok());
        assert_eq!(ks.counter().unwrap(), 2);
    }
}

#[test]
fn frozen_partitions_survive_late_receipts_and_require_the_pinned_pages() {
    use crate::history::lineage_index::{observe, Observation};
    use crate::store::{AuthoredPageStore, KeyStore, StateStore};
    let mut pair = Pair::new(true);
    let old = pair.receiver_space.id();
    let epoch = pair.receiver_space.epoch();
    let tip = SpaceId([141; 32]);
    let record = |pair: &Pair, hash, state| {
        let mut events = crate::VecSink::default();
        let sink = pair.receiver_account.lineage_sink(&mut events);
        observe(&sink, old, epoch..=epoch, [hash; 32], state).unwrap();
    };
    record(&pair, 1, Observation::Accepted);
    record(&pair, 2, Observation::Held);
    migrate_pair(&mut pair, tip);
    record(&pair, 2, Observation::Accepted);
    record(&pair, 3, Observation::Accepted);
    let keys = pair
        .receiver_account
        .retirement_seals(old)
        .unwrap()
        .unwrap()
        .checkpoints();
    let snapshot = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space])
        .unwrap();
    let mut valid = keystore::InMemoryKeyStore::new().unwrap();
    let device = pair.b.device.id;
    let sealed = seal_export(
        &mut StateStore::new(&mut valid, device),
        None,
        &snapshot,
        &pair.b.p,
    )
    .unwrap();
    let imported = Provider::new().unwrap();
    for replace in [false, true] {
        let mut incomplete = keystore::InMemoryKeyStore::new().unwrap();
        if replace {
            incomplete
                .write_lineage_page(&keys[0], 0, &[[2; 32]])
                .unwrap();
            incomplete
                .write_lineage_page(&keys[1], 0, &[[1; 32]])
                .unwrap();
        }
        assert_eq!(
            StateStore::new(&mut incomplete, device)
                .open_with_inventory(
                    &sealed,
                    imported.crypto(),
                    &mut crate::VecSink::default(),
                    |bytes, ids| import_storage(&imported, bytes, ids)
                )
                .err(),
            Some(CoreError::AuthoredIndexMismatch)
        );
        assert_eq!(incomplete.counter().unwrap(), 0);
    }
    let state = StateStore::new(&mut valid, device)
        .open_with_inventory(
            &sealed,
            imported.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&imported, bytes, ids),
        )
        .unwrap();
    let (account, _) = Account::from_restored_with_spaces(
        &imported,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &[tip],
    )
    .unwrap();
    let seals = account.retirement_seals(old).unwrap().unwrap();
    for (manifest, hash) in [(seals.ordinary(), 1), (seals.held(), 2)] {
        assert_eq!(manifest.count(), 1);
        assert_eq!(
            manifest.pages().next().unwrap(),
            (0, [[hash; 32]].as_slice())
        );
    }
}

#[test]
fn competing_reinit_reuses_the_losing_committers_frozen_partitions() {
    for staged in [false, true] {
        let mut pair = Pair::new(true);
        let id = pair.sender_space.id();
        let previous = staged.then(|| {
            pair.propose(&GroupId::from_slice(&[141; 32]));
            Arc::clone(&pair.account.frozen_lineages[&id].seals)
        });
        let mut keys = keystore::InMemoryKeyStore::new().unwrap();
        let mut store = crate::store::StateStore::new(&mut keys, pair.a.device.id);
        let before = pair
            .account
            .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
            .unwrap();
        let first = seal_export(&mut store, None, &before, &pair.a.p).unwrap();
        store.commit(1).unwrap();
        let target = GroupId::from_slice(&[142; 32]);
        let ext = lineage_extensions(&pair.bob, &pair.b.p);
        let wire = stage(
            &pair.b.p,
            &ALLOW,
            MigrationHistory::space(&mut pair.receiver_account, &pair.receiver_space).unwrap(),
            &mut pair.bob,
            &pair.b.device,
            target.clone(),
            crate::GOTTHARD_SUITE,
            ext,
            |_, _, _| Ok(()),
        )
        .unwrap();
        let take = |pair: &mut Pair, allow: bool| {
            receive(
                &pair.a.p,
                &ALLOW,
                MigrationHistory::space(&mut pair.account, &pair.sender_space).unwrap(),
                &mut pair.alice,
                &wire,
                |_, _, _, _| {
                    if allow {
                        Ok(())
                    } else {
                        Err(CoreError::PermissionDenied(
                            crate::error::PermissionReason::MissingCapability,
                        ))
                    }
                },
            )
        };
        assert_eq!(
            take(&mut pair, false).err(),
            Some(CoreError::PermissionDenied(
                crate::error::PermissionReason::MissingCapability
            ))
        );
        assert_eq!(pair.alice.pending_commit().is_some(), staged);
        let winner = take(&mut pair, true).unwrap();
        assert_eq!(winner.proposal.group_id(), &target);
        assert!(!pair.alice.is_active());
        let after = pair
            .account
            .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
            .unwrap();
        let second = seal_export(&mut store, Some(&first), &after, &pair.a.p).unwrap();
        let imported = Provider::default();
        let saved = store
            .open_with_inventory(
                &second,
                imported.crypto(),
                &mut crate::VecSink::default(),
                |bytes, ids| import_storage(&imported, bytes, ids),
            )
            .unwrap();
        let (restored, groups) = Account::from_restored_with_spaces(
            &imported,
            &pair.a.device,
            pair.account.id(),
            saved,
            &[id],
        )
        .unwrap();
        let restored_winner = Pending::from_suspended(&restored, groups[&id].mls_group()).unwrap();
        assert_eq!(restored_winner.proposal, winner.proposal);
        if let Some(previous) = previous {
            assert!(Arc::ptr_eq(
                &previous,
                &pair.account.frozen_lineages[&id].seals
            ));
        }
    }
}

#[test]
fn stale_export_is_rejected_before_sealing_the_current_inventory() {
    let mut pair = Pair::new(true);
    let stale = export_storage(&pair.a);
    let mut dir =
        std::collections::BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    pair.sender_space
        .self_update(&pair.a.p, &pair.a.device, &mut dir, NOW)
        .unwrap();
    let snapshot = pair
        .account
        .snapshot_with_spaces(stale, &[&pair.sender_space])
        .unwrap();
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = crate::store::StateStore::new(&mut ks, pair.a.device.id);
    assert_eq!(
        store.seal(None, &snapshot, &pair.a.p),
        Err(CoreError::StateInventoryRequired)
    );
    assert_eq!(
        seal_export(&mut store, None, &snapshot, &pair.a.p),
        Err(CoreError::MigrationRejected)
    );
    assert_eq!(crate::store::KeyStore::counter(&ks).unwrap(), 0);
}

#[test]
#[ignore = "explicit generator for section 8 parser seeds"]
fn generate_migrated_snapshot_seeds() {
    let mut pair = Pair::new(true);
    let prefix =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/snapshot_sections");
    let crypto = Provider::new().unwrap();
    let save = |name: &str, account: &Account, space: &Space| {
        // The parser corpus needs no MLS private storage or side-store secrets.
        let snapshot = account.snapshot_with_spaces(Vec::new(), &[space]).unwrap();
        let bytes = snapshot.sections.tls_serialize_detached().unwrap();
        assert_eq!(
            crate::store::fuzz_snapshot_sections_roundtrip(&bytes, crypto.crypto()).unwrap(),
            bytes
        );
        std::fs::write(prefix.join(name), bytes).unwrap();
    };
    let target = SpaceId([141; 32]);
    let (committer, mut receiver) = pair.suspend(&GroupId::from_slice(&target.0));
    save(
        "suspended_reinit.bin",
        &pair.receiver_account,
        &pair.receiver_space,
    );
    let (_, welcome) = pair.build(&committer).unwrap();
    let group = receiver
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), target).unwrap();
    let space =
        Space::from_admitted_group(group, target, rule, &pair.b.device, NOW, &pair.b.p).unwrap();
    save("adopted_lineage.bin", &pair.receiver_account, &space);
}
#[test]
fn suspended_space_saves_and_resumes_after_restart() {
    use crate::store::{KeyStore, StateStore};
    let mut pair = Pair::new(true);
    let predecessor = pair.receiver_space.id();
    let other = Space::create(&pair.b.p, &pair.b.device, Default::default(), NOW).unwrap();
    let target = SpaceId([143; 32]);
    pair.suspend(&GroupId::from_slice(&target.0));
    let kp = pair.b.device.key_package(&pair.b.p).unwrap();
    // No Welcome is available. Other activity and the account are still durable.
    pair.receiver_account.self_update(&pair.b.p, NOW).unwrap();
    let account_id = pair.receiver_account.id();
    let first = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&pair.receiver_space, &other])
        .unwrap();
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let sealed = seal_export(&mut store, None, &first, &pair.b.p).unwrap();
    let imported = Provider::new().unwrap();
    let state = store
        .open_with_inventory(
            &sealed,
            imported.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&imported, bytes, ids),
        )
        .unwrap();
    let (mut account, mut spaces) = Account::from_restored_with_spaces(
        &imported,
        &pair.b.device,
        account_id,
        state,
        &[predecessor, other.id()],
    )
    .unwrap();
    assert_eq!(account.epoch(), pair.receiver_account.epoch());
    assert!(!spaces[&predecessor].mls_group().is_active());
    assert!(spaces[&predecessor].current_history_key().is_none());
    assert!(account.frozen_lineages.contains_key(&predecessor));
    let mut dir =
        std::collections::BTreeMap::from([(pair.b.device.account, account.roster().clone())]);
    spaces
        .get_mut(&other.id())
        .unwrap()
        .self_update(&imported, &pair.b.device, &mut dir, NOW)
        .unwrap();
    let second = account
        .snapshot_with_spaces(
            export_provider(&imported),
            &[&spaces[&predecessor], &spaces[&other.id()]],
        )
        .unwrap();
    let _sealed_again = seal_export(&mut store, Some(&sealed), &second, &imported).unwrap();
    // The committer can also restart before it sends the Welcome.
    let sender_snapshot = pair
        .account
        .snapshot_with_spaces(export_storage(&pair.a), &[&pair.sender_space])
        .unwrap();
    let mut sender_keys = keystore::InMemoryKeyStore::new().unwrap();
    let mut sender_store = StateStore::new(&mut sender_keys, pair.a.device.id);
    let sender_sealed = seal_export(&mut sender_store, None, &sender_snapshot, &pair.a.p).unwrap();
    let sender_provider = Provider::default();
    let sender_state = sender_store
        .open_with_inventory(
            &sender_sealed,
            sender_provider.crypto(),
            &mut crate::VecSink::default(),
            |bytes, ids| import_storage(&sender_provider, bytes, ids),
        )
        .unwrap();
    let (sender_account, sender_spaces) = Account::from_restored_with_spaces(
        &sender_provider,
        &pair.a.device,
        pair.account.id(),
        sender_state,
        &[predecessor],
    )
    .unwrap();
    let committer =
        Pending::from_suspended(&sender_account, sender_spaces[&predecessor].mls_group()).unwrap();
    let (_, welcome) = committer
        .build(&sender_provider, &pair.a.device, vec![kp], |_| Ok(()))
        .unwrap();
    let welcome = welcome.unwrap();
    let mut pending = Pending::from_suspended(&account, spaces[&predecessor].mls_group()).unwrap();
    let successor = pending
        .resume(&imported, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(successor.group_id().as_slice(), target.0);
    assert_eq!(ks.counter().unwrap(), 1);
}

mod retired_reads;
mod local_retirement;

#[test]
fn pending_reinit_stops_old_writes() {
    use crate::{item::ContentType, ItemId};
    let mut pair = Pair::new(true);
    let send = |p: &Pair, key: &crate::history::HistoryKey| {
        p.account.seal_item(
            key,
            ItemId([17; 16]),
            1,
            ContentType::File,
            b"content",
            &p.a.p,
        )
    };
    let old = pair.sender_space.current_history_key().unwrap().clone();
    send(&pair, &old).unwrap();
    pair.propose(&GroupId::from_slice(&[150; 32]));
    assert_eq!(send(&pair, &old).err(), Some(CoreError::MigrationRejected));
    let mut wire = Vec::new();
    assert_eq!(
        pair.account
            .seal_chunks(
                &old,
                ItemId([18; 16]),
                1,
                ContentType::File,
                1,
                &b"x"[..],
                &mut wire,
                &pair.a.p
            )
            .err(),
        Some(CoreError::MigrationRejected)
    );
    assert!(wire.is_empty());
    pair.alice.clear_pending_commit(pair.a.p.storage()).unwrap();
    assert_eq!(send(&pair, &old).err(), Some(CoreError::MigrationRejected));
    let mut dir =
        std::collections::BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    pair.sender_space
        .self_update(&pair.a.p, &pair.a.device, &mut dir, NOW)
        .unwrap();
    send(&pair, pair.sender_space.current_history_key().unwrap()).unwrap();
    assert_eq!(send(&pair, &old).err(), Some(CoreError::MigrationRejected));
}
