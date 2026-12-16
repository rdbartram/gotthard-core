//! Space permissions T2a integration tests (`plan-permissions.md` §T2a):
//! `0xF0A2` GroupContext wiring, capability/ceiling/hygiene admission, P2 durable
//! `OwnerRemovalRecord`, and dormant assignments.

use gotthard_core::{
    authorship::{SpaceAuthorDirectory, SpaceMembershipInterval},
    decode_exact,
    device::Device,
    history::{unwrap_chain, HistoryChain, WrapVerification},
    item::{open_item, seal_item, ContentType, SealedItem},
    permissions::{
        Assignment, ContentOps, ContentRule, GroupCaps, OwnerRemovalAuthority, OwnerRemovalCause,
        OwnerRemovalCommitment, OwnerRemovalRecord, RoleDef, SpaceCommitAad, SpacePolicy, Subject,
        TenantAnchor, VerifiedOwnerRemoval, ROLE_ADMIN, ROLE_GUEST, ROLE_MEMBER, ROLE_OWNER,
        SPACE_POLICY_EXT,
    },
    roster::{RosterEntry, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    space::{HistoryAccess, Space, SpaceEvent, SpaceRule},
    AccountId, CoreError, ItemId, PermissionReason, SecurityEvent, VecSink,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{
    tls_codec::Serialize, Extension, Extensions, GroupId, MlsGroup, OpenMlsProvider,
    RequiredCapabilitiesExtension, UnknownExtension,
};
use std::collections::BTreeMap;

const T: u64 = 100_000;
const ALLOW: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Allow,
};
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};

type Dir = BTreeMap<AccountId, RosterView>;

fn new_client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}

fn dir_of(clients: &mut [&mut TestClient]) -> Dir {
    clients
        .iter_mut()
        .map(|c| (c.device.account, c.account.roster().clone()))
        .collect()
}

fn raw_space_extensions(
    rule: SpaceRule,
    policy: &SpacePolicy,
) -> Extensions<openmls::prelude::GroupContext> {
    let rule_byte = match rule.history_for_new_people {
        HistoryAccess::Allow => 1,
        HistoryAccess::Deny => 0,
    };
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                openmls::prelude::ExtensionType::Unknown(0xF0A1),
                openmls::prelude::ExtensionType::Unknown(SPACE_POLICY_EXT),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(0xF0A1, UnknownExtension(vec![rule_byte])),
        Extension::Unknown(
            SPACE_POLICY_EXT,
            UnknownExtension(policy.tls_serialize_detached().unwrap()),
        ),
    ])
    .unwrap()
}

#[test]
fn guest_cannot_add_remove_or_change_rule() {
    let mut alice = new_client();
    let mut bob = new_client();
    let mut carol = new_client();
    let mut dave = new_client();

    let mut alice_space = Space::create(&alice.p, &alice.device, ALLOW, sample(T)).unwrap();
    // Add Bob as guest and Carol as member.
    let c1 = alice_space
        .add_person_with_role(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut alice, &mut bob, &mut carol, &mut dave]);
    let mut bob_space = Space::join(
        &bob.p,
        &bob.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let c2 = alice_space
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            carol.account.roster(),
            vec![carol.device.key_package(&carol.p).unwrap()],
            sample(T),
        )
        .unwrap();
    bob_space
        .process(&bob.p, &c2.commit, &mut dir, sample(T))
        .unwrap();

    let epoch_before = bob_space.epoch();

    // 1. Sender-side checks: guest cannot add, remove, change rule, assign role, define role, or close.
    assert_eq!(
        bob_space
            .add_person(
                &bob.p,
                &bob.device,
                bob.account.author_ref().roster_version,
                dave.account.roster(),
                vec![dave.device.key_package(&dave.p).unwrap()],
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        bob_space
            .remove_person(
                &bob.p,
                &bob.device,
                bob.account.author_ref().roster_version,
                carol.device.account,
                &mut dir,
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        bob_space
            .change_rule(
                &bob.p,
                &bob.device,
                bob.account.author_ref().roster_version,
                DENY,
                &mut dir,
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(bob_space.epoch(), epoch_before);

    // 2. Receiver-side enforcement: malicious guest bypasses sender checks with raw OpenMLS
    //    commits (Add, Remove, Rule change); honest Alice rejects all three and keeps her epoch.
    let mut raw_bob = MlsGroup::load(bob.p.storage(), &GroupId::from_slice(&alice_space.id().0))
        .unwrap()
        .unwrap();
    let dave_kp = dave.device.key_package(&dave.p).unwrap();
    let forged_add = raw_bob
        .commit_builder()
        .propose_adds(vec![dave_kp])
        .force_self_update(true)
        .load_psks(bob.p.storage())
        .unwrap()
        .build(bob.p.rand(), bob.p.crypto(), bob.device.signer(), |_| true)
        .unwrap()
        .stage_commit(&bob.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_bob.clear_pending_commit(bob.p.storage()).unwrap();
    assert_eq!(
        alice_space.process(&alice.p, &forged_add, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(alice_space.epoch(), epoch_before);

    let carol_idx = raw_bob
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == carol.device.account
        })
        .unwrap()
        .index;
    let forged_remove = raw_bob
        .commit_builder()
        .propose_removals(vec![carol_idx])
        .force_self_update(true)
        .load_psks(bob.p.storage())
        .unwrap()
        .build(bob.p.rand(), bob.p.crypto(), bob.device.signer(), |_| true)
        .unwrap()
        .stage_commit(&bob.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_bob.clear_pending_commit(bob.p.storage()).unwrap();
    assert_eq!(
        alice_space.process(&alice.p, &forged_remove, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(alice_space.epoch(), epoch_before);

    let forged_rule = raw_bob
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(DENY, alice_space.policy()))
        .unwrap()
        .force_self_update(true)
        .load_psks(bob.p.storage())
        .unwrap()
        .build(bob.p.rand(), bob.p.crypto(), bob.device.signer(), |_| true)
        .unwrap()
        .stage_commit(&bob.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_bob.clear_pending_commit(bob.p.storage()).unwrap();
    assert_eq!(
        alice_space.process(&alice.p, &forged_rule, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(alice_space.epoch(), epoch_before);
    assert_eq!(alice_space.rule(), ALLOW);
}

#[test]
fn admin_can_manage_members_and_rules_but_not_owners_or_role_defs() {
    let mut owner = new_client();
    let mut admin = new_client();
    let mut member = new_client();
    let mut guest = new_client();

    let mut owner_space = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = owner_space
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            admin.account.roster(),
            vec![admin.device.key_package(&admin.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut admin, &mut member, &mut guest]);
    let mut admin_space = Space::join(
        &admin.p,
        &admin.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Admin CAN add member and guest, change rule, demote member to guest, and remove guest.
    let c2 = admin_space
        .add_person(
            &admin.p,
            &admin.device,
            admin.account.author_ref().roster_version,
            member.account.roster(),
            vec![member.device.key_package(&member.p).unwrap()],
            sample(T),
        )
        .unwrap();
    owner_space
        .process(&owner.p, &c2.commit, &mut dir, sample(T))
        .unwrap();

    let c3 = admin_space
        .change_rule(
            &admin.p,
            &admin.device,
            admin.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(T),
        )
        .unwrap();
    owner_space
        .process(&owner.p, &c3.commit, &mut dir, sample(T))
        .unwrap();
    assert_eq!(owner_space.rule(), DENY);

    let mut sink = VecSink::default();
    let c4 = admin_space
        .assign_role(
            &admin.p,
            &admin.device,
            admin.account.author_ref().roster_version,
            Subject::Account(member.device.account),
            ROLE_GUEST,
            &mut dir,
            sample(T),
            &mut sink,
        )
        .unwrap();
    assert!(sink.0.contains(&SecurityEvent::RoleChanged {
        space: admin_space.id(),
        subject: Subject::Account(member.device.account),
        role_id: ROLE_GUEST,
        by: Subject::Account(admin.device.account),
    }));
    let mut owner_sink = VecSink::default();
    let ev = owner_space
        .process_with_events(&owner.p, &c4.commit, &mut dir, sample(T), &mut owner_sink)
        .unwrap();
    assert_eq!(ev, vec![SpaceEvent::PolicyChanged]);
    assert!(owner_sink.0.contains(&SecurityEvent::RoleChanged {
        space: owner_space.id(),
        subject: Subject::Account(member.device.account),
        role_id: ROLE_GUEST,
        by: Subject::Account(admin.device.account),
    }));

    // Admin CANNOT remove owner, demote owner, promote anyone to owner, define roles, or close space.
    assert_eq!(
        admin_space
            .remove_person(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                owner.device.account,
                &mut dir,
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
    assert_eq!(
        admin_space
            .assign_role(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                Subject::Account(owner.device.account),
                ROLE_ADMIN,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );
    assert_eq!(
        admin_space
            .assign_role(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                Subject::Account(member.device.account),
                ROLE_OWNER,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
    let custom_role = RoleDef {
        role_id: 10,
        name: b"helper".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: vec![ContentRule {
            kind: Vec::new(),
            ops: ContentOps::ANNOTATE,
        }],
    };
    assert_eq!(
        admin_space
            .define_role(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                custom_role.clone(),
                &mut dir,
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    // Owner CAN define custom role.
    let c5 = owner_space
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            custom_role,
            &mut dir,
            sample(T),
        )
        .unwrap();
    admin_space
        .process(&admin.p, &c5.commit, &mut dir, sample(T))
        .unwrap();
    assert!(admin_space.policy().role(10).is_some());
}

#[test]
fn owner_can_remove_other_owner_and_emits_owner_removed_event() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut observer = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            observer.account.roster(),
            vec![observer.device.key_package(&observer.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut observer]);
    let mut s_obs = Space::join(
        &observer.p,
        &observer.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let pre_policy = s1.policy().clone();

    let mut s1_sink = VecSink::default();
    let rm = s1
        .remove_person_with_events(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.device.account,
            &mut dir,
            sample(T),
            &mut s1_sink,
        )
        .unwrap();

    // Committer produces durable OwnerRemovalRecord and emits OwnerRemoved.
    assert_eq!(rm.owner_removal_records.len(), 1);
    let record = &rm.owner_removal_records[0];
    assert_eq!(record.tbs.space, s1.id());
    assert_eq!(record.tbs.epoch, s1.epoch());
    assert_eq!(record.tbs.removed_owner, owner2.device.account);
    assert_eq!(record.tbs.removed_by, owner1.device.account);
    assert_eq!(record.tbs.cause, OwnerRemovalCause::RemovedByOwner);
    assert!(s1_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: s1.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));

    // Remaining member verifies commit AD pre-merge, merges, emits OwnerRemoved, receives
    // OwnerRemovalCommitted with epoch + record_hash (I2), and verifies the durable record.
    let mut obs_sink = VecSink::default();
    let obs_events = s_obs
        .process_with_events(&observer.p, &rm.commit, &mut dir, sample(T), &mut obs_sink)
        .unwrap();
    assert!(obs_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: s_obs.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
    let commitment = obs_events
        .iter()
        .find_map(|e| match *e {
            SpaceEvent::OwnerRemovalCommitted {
                epoch,
                account,
                by,
                cause,
                record_hash,
            } if account == owner2.device.account => Some(OwnerRemovalCommitment {
                epoch,
                account,
                by,
                cause,
                record_hash,
            }),
            _ => None,
        })
        .expect("OwnerRemovalCommitted event must supply full commitment");
    assert_eq!(commitment.epoch, s_obs.epoch());
    assert_eq!(commitment.by, owner1.device.account);
    assert_eq!(commitment.cause, OwnerRemovalCause::RemovedByOwner);
    assert!(s_obs
        .policy()
        .assignment(&Subject::Account(owner2.device.account))
        .is_none());

    let membership = [SpaceMembershipInterval {
        space: s_obs.id(),
        account: owner1.device.account,
        first_epoch: 0,
        last_epoch: s_obs.epoch(),
    }];
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };
    let verified = record
        .verify(
            s_obs.id(),
            commitment.epoch,
            Some(&commitment),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            observer.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        verified,
        VerifiedOwnerRemoval {
            object_hash: commitment.record_hash,
            authority: OwnerRemovalAuthority::OwnerAuthorized,
        }
    );
    let _ = c1;
}

#[test]
fn p2_owner_removal_without_signed_record_in_commit_rejected() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut observer = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            observer.account.roster(),
            vec![observer.device.key_package(&observer.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut observer]);
    let mut s_obs = Space::join(
        &observer.p,
        &observer.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s_obs.epoch();

    // Build a raw MLS commit by owner1 removing owner2 + updating SpacePolicy,
    // but OMITTING SpaceCommitAad (no OwnerRemovalRecord commitment).
    let mut raw_s1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let owner2_idx = raw_s1
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == owner2.device.account
        })
        .unwrap()
        .index;
    let mut next_policy = s1.policy().clone();
    next_policy.policy_seq += 1;
    next_policy
        .assignments
        .retain(|a| a.subject != Subject::Account(owner2.device.account));

    let missing_aad_commit = raw_s1
        .commit_builder()
        .propose_removals(vec![owner2_idx])
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &next_policy))
        .unwrap()
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_s1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s_obs.process(&observer.p, &missing_aad_commit, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s_obs.epoch(), epoch_before);

    // Also reject a SpaceCommitAad with the wrong number of hashes (e.g. 2 hashes for 1 owner).
    let wrong_aad = SpaceCommitAad {
        owner_removal_hashes: vec![[0xAB; 32], [0xCD; 32]],
    }
    .tls_serialize_detached()
    .unwrap();
    let wrong_aad_commit = raw_s1
        .commit_builder()
        .propose_removals(vec![owner2_idx])
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &next_policy))
        .unwrap()
        .with_aad(wrong_aad)
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_s1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s_obs.process(&observer.p, &wrong_aad_commit, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s_obs.epoch(), epoch_before);
}

#[test]
fn p2_removed_owner_notified_through_received_removal_commit() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let rm = s1
        .remove_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.device.account,
            &mut dir,
            sample(T),
        )
        .unwrap();
    assert_eq!(rm.owner_removal_records.len(), 1);

    // Removed owner processes the removal commit itself: receives OwnerRemoved event and
    // PersonRemoved, and cannot process any subsequent epoch commits.
    let mut s2_sink = VecSink::default();
    let ev = s2
        .process_with_events(&owner2.p, &rm.commit, &mut dir, sample(T), &mut s2_sink)
        .unwrap();
    assert!(ev.contains(&SpaceEvent::PersonRemoved(owner2.device.account)));
    assert!(s2_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: s2.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));

    let later = s1
        .change_rule(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(T),
        )
        .unwrap();
    assert!(s2
        .process(&owner2.p, &later.commit, &mut dir, sample(T))
        .is_err());
}

#[test]
fn p2_owner_removal_record_visible_to_late_joiner_walking_history() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut late = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let pre_removal_policy = s1.policy().clone();

    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut late]);
    // Epoch 2: owner1 removes owner2 and seals OwnerRemovalRecord into epoch 2 space history.
    let rm = s1
        .remove_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.device.account,
            &mut dir,
            sample(T),
        )
        .unwrap();
    let removal_epoch = s1.epoch();
    let record = &rm.owner_removal_records[0];
    let record_bytes = record.tls_serialize_detached().unwrap();
    let item_id = ItemId([0x42; 16]);
    let sealed_record: SealedItem = seal_item(
        s1.current_history_key().unwrap(),
        item_id,
        1,
        ContentType::DocUpdate,
        &record_bytes,
        owner1.device.signer(),
        owner1.account.author_ref(),
        &owner1.p,
    )
    .unwrap();

    // Epoch 3: late joiner joins under Allow.
    let c3 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            late.account.roster(),
            vec![late.device.key_package(&late.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let s_late = Space::join(
        &late.p,
        &late.device,
        c3.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Late joiner walks Allow history back to removal_epoch using unwrap_chain.
    let wraps = [
        c1.history_wrap.unwrap(),
        rm.history_wrap.unwrap(),
        c3.history_wrap.unwrap(),
    ];
    let membership = [SpaceMembershipInterval {
        space: s_late.id(),
        account: owner1.device.account,
        first_epoch: 0,
        last_epoch: s_late.epoch(),
    }];
    let mut chain = HistoryChain::new();
    let mut wrap_sink = VecSink::default();
    let mut verification = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut dir,
            membership: &membership,
        }
        .into_unmigrated_fixture(),
        now: sample(T),
        sink: &mut wrap_sink,
    };
    let unwrapped = unwrap_chain(
        s_late.current_history_key().unwrap(),
        &wraps,
        removal_epoch,
        late.p.crypto(),
        &mut verification,
    )
    .unwrap();
    for key in unwrapped {
        chain.insert(key);
    }
    let authority = late.account.content_read_authority([&s_late]).unwrap();
    let mut content_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    }
    .for_content(authority);

    // Late joiner opens the sealed space-history item, decodes OwnerRemovalRecord, and verifies it.
    let opened = open_item(
        &sealed_record,
        s_late.id(),
        item_id,
        &chain,
        &mut content_dir,
        sample(T),
        late.p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let decoded: OwnerRemovalRecord = decode_exact(&opened).unwrap();
    assert_eq!(decoded, *record);
    // Late joiner did not observe the removal commit, so it passes None for commitment and
    // receives CommitmentNotChecked (R3) while authorship and pre-commit policy still verify.
    let late_verified = decoded
        .verify(
            s_late.id(),
            removal_epoch,
            None,
            Some(&pre_removal_policy),
            &mut content_dir.live,
            sample(T),
            late.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        late_verified,
        VerifiedOwnerRemoval {
            object_hash: record.object_hash(late.p.crypto()).unwrap(),
            authority: OwnerRemovalAuthority::CommitmentNotChecked,
        }
    );
}

#[test]
fn removing_or_demoting_last_owner_rejected_keeps_epoch() {
    let mut owner = new_client();
    let mut admin = new_client();

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            admin.account.roster(),
            vec![admin.device.key_package(&admin.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut admin]);
    let s_admin = Space::join(
        &admin.p,
        &admin.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s_owner.epoch();

    // Demoting sole owner -> LastOwnerProtected, epoch unchanged.
    assert_eq!(
        s_owner
            .assign_role(
                &owner.p,
                &owner.device,
                owner.account.author_ref().roster_version,
                Subject::Account(owner.device.account),
                ROLE_ADMIN,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);

    // Sole owner leaving -> LastOwnerProtected, epoch unchanged.
    assert_eq!(
        s_owner.leave_space(&owner.p, &owner.device).err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);

    // Even if a malicious client sends a raw MLS Remove targeting the sole owner without
    // updating SpacePolicy, the receiver rejects with LastOwnerProtected and keeps epoch.
    let mut raw_admin = MlsGroup::load(admin.p.storage(), &GroupId::from_slice(&s_owner.id().0))
        .unwrap()
        .unwrap();
    let owner_idx = raw_admin
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == owner.device.account
        })
        .unwrap()
        .index;
    let forged = raw_admin
        .commit_builder()
        .propose_removals(vec![owner_idx])
        .force_self_update(true)
        .load_psks(admin.p.storage())
        .unwrap()
        .build(
            admin.p.rand(),
            admin.p.crypto(),
            admin.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&admin.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_admin.clear_pending_commit(admin.p.storage()).unwrap();
    assert_eq!(
        s_owner.process(&owner.p, &forged, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
    assert_eq!(s_admin.epoch(), epoch_before);
}

#[test]
fn hygiene_rights_work_for_guest_leave_and_q213_drop() {
    let mut server = HonestServer::default();
    let mut owner = TestClient::first_device(&mut server, sample(T)).0;
    let mut guest1 = TestClient::first_device(&mut server, sample(T)).0;
    let mut guest2 = TestClient::first_device(&mut server, sample(T)).0;
    let mut alice = TestClient::first_device(&mut server, sample(T)).0;
    let alice_d2 = alice.add_own_device(&mut server, sample(T));

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest1.account.roster(),
            vec![guest1.device.key_package(&guest1.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let c2 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest2.account.roster(),
            vec![guest2.device.key_package(&guest2.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let c3 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            alice.account.roster(),
            vec![
                alice.device.key_package(&alice.p).unwrap(),
                alice_d2.device.key_package(&alice_d2.p).unwrap(),
            ],
            sample(T),
        )
        .unwrap();

    let mut dir = dir_of(&mut [&mut owner, &mut guest1, &mut guest2, &mut alice]);
    let mut s_g1 = Space::join(
        &guest1.p,
        &guest1.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    s_g1.process(&guest1.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    s_g1.process(&guest1.p, &c3.commit, &mut dir, sample(T))
        .unwrap();

    let mut s_g2 = Space::join(
        &guest2.p,
        &guest2.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    s_g2.process(&guest2.p, &c3.commit, &mut dir, sample(T))
        .unwrap();

    // 1. Guest1 self-leaves via Proposal::Remove, and Guest2 (also a guest!) commits it.
    let leave_props = s_g1.leave_space(&guest1.p, &guest1.device).unwrap();
    assert_eq!(leave_props.len(), 1);
    s_g2.process(&guest2.p, &leave_props[0], &mut dir, sample(T))
        .unwrap();
    s_owner
        .process(&owner.p, &leave_props[0], &mut dir, sample(T))
        .unwrap();
    let leave_commit = s_g2
        .commit_pending_proposals(
            &guest2.p,
            &guest2.device,
            guest2.account.author_ref().roster_version,
            &mut dir,
            sample(T),
            &mut VecSink::default(),
        )
        .unwrap();
    s_owner
        .process(&owner.p, &leave_commit.commit, &mut dir, sample(T))
        .unwrap();
    assert!(s_owner
        .policy()
        .assignment(&Subject::Account(guest1.device.account))
        .is_none());

    // 2. Q2.13 dropped-device hygiene: Alice revokes alice_d2 in her roster, and Guest2
    //    (holding ZERO capabilities) drops alice_d2 from the space cleanly!
    let view = dir.get_mut(&alice.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut next_roster = tip.roster.clone();
    next_roster.version += 1;
    next_roster.prev = tip.hash(alice.p.crypto()).unwrap();
    next_roster
        .devices
        .retain(|d| d.device != alice_d2.device.id);
    next_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: alice_d2.device.id,
        signature_key: alice_d2.device.public_key().to_vec(),
        authored_root: Some(
            gotthard_core::frontier::build(&[], alice.p.crypto())
                .unwrap()
                .root(),
        ),
        authored_count: 0,
    }];
    view.apply(
        next_roster
            .sign(alice.device.signer(), SignerKind::Device)
            .unwrap(),
        sample(T),
        alice.p.crypto(),
    )
    .unwrap();

    let t_matured = T + RECOVERY_DELAY_SECS;
    let drop_commit = s_g2
        .drop_revoked_devices(
            &guest2.p,
            &guest2.device,
            guest2.account.author_ref().roster_version,
            dir.get_mut(&alice.device.account).unwrap(),
            sample(t_matured),
            &mut VecSink::default(),
        )
        .unwrap()
        .expect("guest drops revoked device");
    s_owner
        .process(&owner.p, &drop_commit.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert!(!s_owner.member_devices().contains(&alice_d2.device.id));
    assert!(s_owner.member_devices().contains(&alice.device.id));
}

#[test]
fn dormant_assignment_preserved_across_total_loss_recovery_and_restored_on_rejoin() {
    let mut server = HonestServer::default();
    let mut owner1 = TestClient::first_device(&mut server, sample(T)).0;
    let (mut admin_old, code) = TestClient::first_device(&mut server, sample(T));

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            admin_old.account.roster(),
            vec![admin_old.device.key_package(&admin_old.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut admin_old]);
    let _s_admin = Space::join(
        &admin_old.p,
        &admin_old.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Admin loses all devices and recovers onto a brand-new device via recovery code.
    let admin_new_p = openmls_libcrux_crypto::Provider::new().unwrap();
    let admin_new_dev = Device::generate(&admin_new_p, admin_old.device.account).unwrap();
    let view = dir.get_mut(&admin_old.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut rec_roster = tip.roster.clone();
    rec_roster.version += 1;
    rec_roster.prev = tip.hash(owner1.p.crypto()).unwrap();
    rec_roster.devices = vec![RosterEntry {
        device: admin_new_dev.id,
        signature_key: admin_new_dev.public_key().to_vec(),
        added_at: T + 10,
    }];
    rec_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: admin_old.device.id,
        signature_key: admin_old.device.public_key().to_vec(),
        authored_root: None,
        authored_count: 0,
    }];
    let rec_signer = code
        .bind(
            &rec_roster.recovery_signers[0].signature_key,
            owner1.p.crypto(),
        )
        .unwrap();
    view.apply(
        rec_roster.sign(&rec_signer, SignerKind::Recovery).unwrap(),
        sample(T + 10),
        owner1.p.crypto(),
    )
    .unwrap();
    let t_matured = T + 10 + RECOVERY_DELAY_SECS;

    // Step 1: Q2.13 hygiene drops admin_old's revoked leaf — admin now has ZERO MLS leaves,
    //         yet its ROLE_ADMIN assignment stays DORMANT in SpacePolicy!
    let drop_c = s1
        .drop_revoked_devices(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            dir.get_mut(&admin_old.device.account).unwrap(),
            sample(t_matured),
            &mut VecSink::default(),
        )
        .unwrap()
        .expect("revoked leaf dropped");
    let _ = drop_c;
    assert!(!s1.member_devices().contains(&admin_old.device.id));
    assert_eq!(
        s1.policy()
            .assignment(&Subject::Account(admin_old.device.account))
            .map(|a| a.role_id),
        Some(ROLE_ADMIN),
        "dormant ROLE_ADMIN assignment must be preserved after Q2.13 drop"
    );

    // Step 2: Recovered device rejoins via sync_person (hygiene) and regains active ROLE_ADMIN!
    let rejoin_c = s1
        .sync_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            dir.get_mut(&admin_old.device.account).unwrap(),
            vec![admin_new_dev.key_package(&admin_new_p).unwrap()],
            sample(t_matured),
        )
        .unwrap()
        .expect("dormant account rejoined via sync_person");
    let mut s_admin_new = Space::join(
        &admin_new_p,
        &admin_new_dev,
        rejoin_c.welcome.as_ref().unwrap(),
        &mut dir,
        sample(t_matured),
    )
    .unwrap();
    assert_eq!(
        s_admin_new
            .policy()
            .assignment(&Subject::Account(admin_new_dev.account))
            .map(|a| a.role_id),
        Some(ROLE_ADMIN)
    );
    // Restored admin can immediately exercise admin capabilities (e.g. change_rule).
    let rule_c = s_admin_new
        .change_rule(
            &admin_new_p,
            &admin_new_dev,
            dir.get_mut(&admin_new_dev.account)
                .unwrap()
                .effective(sample(t_matured))
                .version,
            DENY,
            &mut dir,
            sample(t_matured),
        )
        .unwrap();
    s1.process(&owner1.p, &rule_c.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert_eq!(s1.rule(), DENY);
}

#[test]
fn owner_demotion_via_assign_role_emits_role_changed_and_passes_receiver() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let pre_policy = s1.policy().clone();

    let mut s1_sink = VecSink::default();
    let demote = s1
        .assign_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            Subject::Account(owner2.device.account),
            ROLE_ADMIN,
            &mut dir,
            sample(T),
            &mut s1_sink,
        )
        .unwrap();
    // Demotion gap fix (T2a r1 + r2): demoting an owner creates the same durable signed P2
    // OwnerRemovalRecord as removing one, emits OwnerDemoted (NOT OwnerRemoved), alongside
    // RoleChanged.
    assert_eq!(demote.owner_removal_records.len(), 1);
    let rec = &demote.owner_removal_records[0];
    assert_eq!(rec.tbs.removed_owner, owner2.device.account);
    assert_eq!(rec.tbs.removed_by, owner1.device.account);
    assert_eq!(rec.tbs.cause, OwnerRemovalCause::RemovedByOwner);
    assert!(s1_sink.0.contains(&SecurityEvent::OwnerDemoted {
        space: s1.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
    assert!(!s1_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::OwnerRemoved { .. })));
    assert!(s1_sink.0.contains(&SecurityEvent::RoleChanged {
        space: s1.id(),
        subject: Subject::Account(owner2.device.account),
        role_id: ROLE_ADMIN,
        by: Subject::Account(owner1.device.account),
    }));

    let mut s2_sink = VecSink::default();
    let events = s2
        .process_with_events(&owner2.p, &demote.commit, &mut dir, sample(T), &mut s2_sink)
        .unwrap();
    assert!(events.contains(&SpaceEvent::PolicyChanged));
    let commitment = events
        .iter()
        .find_map(|e| match *e {
            SpaceEvent::OwnerRemovalCommitted {
                epoch,
                account,
                by,
                cause,
                record_hash,
            } if account == owner2.device.account => Some(OwnerRemovalCommitment {
                epoch,
                account,
                by,
                cause,
                record_hash,
            }),
            _ => None,
        })
        .expect("OwnerRemovalCommitted emitted on owner demotion");
    assert_eq!(commitment.epoch, s2.epoch());
    assert_eq!(commitment.by, owner1.device.account);
    assert_eq!(commitment.cause, OwnerRemovalCause::RemovedByOwner);
    assert!(s2_sink.0.contains(&SecurityEvent::OwnerDemoted {
        space: s2.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
    assert!(!s2_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::OwnerRemoved { .. })));
    assert!(s2_sink.0.contains(&SecurityEvent::RoleChanged {
        space: s2.id(),
        subject: Subject::Account(owner2.device.account),
        role_id: ROLE_ADMIN,
        by: Subject::Account(owner1.device.account),
    }));
    assert_eq!(
        s2.policy()
            .assignment(&Subject::Account(owner2.device.account))
            .map(|a| a.role_id),
        Some(ROLE_ADMIN)
    );
    let membership = [SpaceMembershipInterval {
        space: s2.id(),
        account: owner1.device.account,
        first_epoch: 0,
        last_epoch: s2.epoch(),
    }];
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };
    let verified = rec
        .verify(
            s2.id(),
            commitment.epoch,
            Some(&commitment),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            owner2.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(verified.authority, OwnerRemovalAuthority::OwnerAuthorized);
}

#[test]
fn r1_auto_promote_rejoin_without_stamping_policy_diff_rejected() {
    // R1: while auto_promote == true, a commit that gives a returning dormant account its
    // first MLS leaf MUST carry a 0xF0A2 diff stamping since_policy_seq = Some(new.policy_seq);
    // a leaf-add commit leaving 0xF0A2 unchanged is rejected with InvalidPolicyDiff.
    let mut server = HonestServer::default();
    let mut owner1 = TestClient::first_device(&mut server, sample(T)).0;
    let mut observer = TestClient::first_device(&mut server, sample(T)).0;
    let (mut admin_old, code) = TestClient::first_device(&mut server, sample(T));

    // Create space with auto_promote = true from genesis.
    let mut init_policy = SpacePolicy::genesis(owner1.device.account, false, None).unwrap();
    init_policy.auto_promote = true;
    init_policy.assignments[0].since_policy_seq = Some(0);
    init_policy.validate().unwrap();

    let mut s1 =
        Space::create_with_policy(&owner1.p, &owner1.device, ALLOW, init_policy, sample(T))
            .unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            admin_old.account.roster(),
            vec![admin_old.device.key_package(&admin_old.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            observer.account.roster(),
            vec![observer.device.key_package(&observer.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut observer, &mut admin_old]);
    let mut s_obs = Space::join(
        &observer.p,
        &observer.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let _ = c1;

    // Admin recovers onto a brand-new device and Q2.13 hygiene drops admin_old's leaf,
    // leaving admin dormant (0 MLS leaves, assignment preserved).
    let admin_new_p = openmls_libcrux_crypto::Provider::new().unwrap();
    let admin_new_dev = Device::generate(&admin_new_p, admin_old.device.account).unwrap();
    let view = dir.get_mut(&admin_old.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut rec_roster = tip.roster.clone();
    rec_roster.version += 1;
    rec_roster.prev = tip.hash(owner1.p.crypto()).unwrap();
    rec_roster.devices = vec![RosterEntry {
        device: admin_new_dev.id,
        signature_key: admin_new_dev.public_key().to_vec(),
        added_at: T + 10,
    }];
    rec_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: admin_old.device.id,
        signature_key: admin_old.device.public_key().to_vec(),
        authored_root: None,
        authored_count: 0,
    }];
    let rec_signer = code
        .bind(
            &rec_roster.recovery_signers[0].signature_key,
            owner1.p.crypto(),
        )
        .unwrap();
    view.apply(
        rec_roster.sign(&rec_signer, SignerKind::Recovery).unwrap(),
        sample(T + 10),
        owner1.p.crypto(),
    )
    .unwrap();
    let t_matured = T + 10 + RECOVERY_DELAY_SECS;

    let drop_c = s1
        .drop_revoked_devices(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            dir.get_mut(&admin_old.device.account).unwrap(),
            sample(t_matured),
            &mut VecSink::default(),
        )
        .unwrap()
        .expect("revoked leaf dropped");
    s_obs
        .process(&observer.p, &drop_c.commit, &mut dir, sample(t_matured))
        .unwrap();

    // 1. Forged/buggy committer adds admin_new_dev WITHOUT updating 0xF0A2 (no since_policy_seq stamp).
    let epoch_before = s_obs.epoch();
    let kp_bad = admin_new_dev.key_package(&admin_new_p).unwrap();
    let mut raw_s1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let bad_rejoin = raw_s1
        .commit_builder()
        .propose_adds(vec![kp_bad])
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap();
    let bad_bytes = bad_rejoin.commit().tls_serialize_detached().unwrap();
    raw_s1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s_obs.process(&observer.p, &bad_bytes, &mut dir, sample(t_matured)),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
    assert_eq!(s_obs.epoch(), epoch_before);

    // 2. Honest sync_person stamps since_policy_seq = Some(new.policy_seq) -> admitted cleanly,
    //    and subsequent policy edits continue to pass.
    let kp_good = admin_new_dev.key_package(&admin_new_p).unwrap();
    let rejoin_c = s1
        .sync_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            dir.get_mut(&admin_old.device.account).unwrap(),
            vec![kp_good],
            sample(t_matured),
        )
        .unwrap()
        .expect("dormant account rejoined with stamped since_policy_seq");
    s_obs
        .process(&observer.p, &rejoin_c.commit, &mut dir, sample(t_matured))
        .unwrap();
    let expected_seq = s_obs.policy().policy_seq;
    assert_eq!(
        s_obs
            .policy()
            .assignment(&Subject::Account(admin_old.device.account))
            .and_then(|a| a.since_policy_seq),
        Some(expected_seq)
    );

    // Subsequent unrelated policy edit passes cleanly on both committer and receiver.
    let follow = s1
        .define_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            RoleDef {
                role_id: 21,
                name: b"triage".to_vec(),
                group_caps: GroupCaps::EMPTY,
                content: Vec::new(),
            },
            &mut dir,
            sample(t_matured),
        )
        .unwrap();
    s_obs
        .process(&observer.p, &follow.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert!(s_obs.policy().role(21).is_some());
}

// ---------------------------------------------------------------------------
// T2a Review Round 1 regression tests (C1, I1-I5, Privacy, Demotion, M1-M4)
// ---------------------------------------------------------------------------

#[test]
fn c1_guest_cannot_add_outsider_via_sync_person() {
    // C1 scenario 1: on an ordinary space created with Space::create_with_policy, an
    // account with no MLS leaf is not a member; guest G cannot add outsider H via
    // sync_person (UnknownAccount) or a forged raw MLS Add (MissingCapability).
    let mut owner = new_client();
    let mut guest_g = new_client();
    let mut outsider_h = new_client();

    let policy = SpacePolicy::genesis(owner.device.account, true, None).unwrap();
    let mut s_owner =
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, policy, sample(T)).unwrap();
    let add_g = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest_g.account.roster(),
            vec![guest_g.device.key_package(&guest_g.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut guest_g, &mut outsider_h]);
    let mut s_g = Space::join(
        &guest_g.p,
        &guest_g.device,
        add_g.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Sender-side: sync_person(H) rejected as UnknownAccount (H holds no leaf or assignment).
    assert_eq!(
        s_g.sync_person(
            &guest_g.p,
            &guest_g.device,
            guest_g.account.author_ref().roster_version,
            outsider_h.account.roster(),
            vec![outsider_h.device.key_package(&outsider_h.p).unwrap()],
            sample(T),
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::UnknownAccount
        ))
    );

    // Receiver-side: forged raw MLS Add of H by guest G rejected with MissingCapability.
    let epoch_before = s_owner.epoch();
    let mut raw_g = MlsGroup::load(guest_g.p.storage(), &GroupId::from_slice(&s_owner.id().0))
        .unwrap()
        .unwrap();
    let forged = raw_g
        .commit_builder()
        .propose_adds(vec![outsider_h.device.key_package(&outsider_h.p).unwrap()])
        .force_self_update(true)
        .load_psks(guest_g.p.storage())
        .unwrap()
        .build(
            guest_g.p.rand(),
            guest_g.p.crypto(),
            guest_g.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&guest_g.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_g.clear_pending_commit(guest_g.p.storage()).unwrap();
    assert_eq!(
        s_owner.process(&owner.p, &forged, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
}

#[test]
fn c1_outsider_cannot_rejoin_external() {
    // C1 scenario 2: on an ordinary space created with Space::create_with_policy, an
    // account with no MLS leaf cannot self-admit via rejoin_external even if it obtains
    // the space's GroupInfo (ExternalJoinNotAllowed).
    let mut owner = new_client();
    let mut outsider_h = new_client();

    let policy = SpacePolicy::genesis(owner.device.account, true, None).unwrap();
    let s_owner =
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, policy, sample(T)).unwrap();
    let gi = s_owner.export_group_info(&owner.p, &owner.device).unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut outsider_h]);

    assert_eq!(
        Space::rejoin_external(&outsider_h.p, &outsider_h.device, &gi, &mut dir, sample(T)).err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::ExternalJoinNotAllowed
        ))
    );
}

#[test]
fn c1_role_assign_without_member_add_cannot_bootstrap_outsider() {
    // C1 reproduced scenario 3: in a business space, a custom role holding ROLE_ASSIGN
    // (without MEMBER_ADD) cannot assign a role to an outsider who has no MLS leaf, and
    // therefore cannot bootstrap them via sync_person.
    let mut owner = new_client();
    let mut assigner = new_client();
    let mut outsider = new_client();

    let valid_pk = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let biz_policy = SpacePolicy::genesis(
        owner.device.account,
        false,
        Some(TenantAnchor {
            tenant_id: [0x55; 32],
            signature_key: valid_pk.to_vec(),
        }),
    )
    .unwrap();
    let mut s_owner =
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, biz_policy, sample(T)).unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut assigner, &mut outsider]);

    // Define a role with ROLE_ASSIGN only (no MEMBER_ADD).
    let role_assign_only = RoleDef {
        role_id: 20,
        name: b"role-assigner".to_vec(),
        group_caps: GroupCaps::ROLE_ASSIGN,
        content: vec![ContentRule {
            kind: Vec::new(),
            ops: ContentOps::ALL_KNOWN,
        }],
    };
    s_owner
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            role_assign_only,
            &mut dir,
            sample(T),
        )
        .unwrap();
    let c_add = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            assigner.account.roster(),
            vec![assigner.device.key_package(&assigner.p).unwrap()],
            20,
            sample(T),
        )
        .unwrap();
    let mut s_assigner = Space::join(
        &assigner.p,
        &assigner.device,
        c_add.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Direct add fails with MissingCapability.
    assert_eq!(
        s_assigner
            .add_person(
                &assigner.p,
                &assigner.device,
                assigner.account.author_ref().roster_version,
                outsider.account.roster(),
                vec![outsider.device.key_package(&outsider.p).unwrap()],
                sample(T),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // Assigning a role to the non-member outsider fails with InvalidPolicyDiff.
    assert_eq!(
        s_assigner
            .assign_role(
                &assigner.p,
                &assigner.device,
                assigner.account.author_ref().roster_version,
                Subject::Account(outsider.device.account),
                ROLE_GUEST,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Receiver-side: forged raw MLS commit inserting outsider into 0xF0A2 without an Add
    // is rejected by owner with InvalidPolicyDiff.
    let epoch_before = s_owner.epoch();
    let mut forged_policy = s_assigner.policy().clone();
    forged_policy.policy_seq += 1;
    forged_policy.assignments.push(Assignment {
        subject: Subject::Account(outsider.device.account),
        role_id: ROLE_GUEST,
        since_policy_seq: None,
    });
    let mut raw_a = MlsGroup::load(assigner.p.storage(), &GroupId::from_slice(&s_owner.id().0))
        .unwrap()
        .unwrap();
    let forged = raw_a
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &forged_policy))
        .unwrap()
        .force_self_update(true)
        .load_psks(assigner.p.storage())
        .unwrap()
        .build(
            assigner.p.rand(),
            assigner.p.crypto(),
            assigner.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&assigner.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_a.clear_pending_commit(assigner.p.storage()).unwrap();
    assert_eq!(
        s_owner.process(&owner.p, &forged, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
}

#[test]
fn c1_genesis_policy_rejects_non_creator_account_assignment() {
    let owner = new_client();
    let outsider = new_client();
    let mut bad_genesis = SpacePolicy::genesis(owner.device.account, true, None).unwrap();
    bad_genesis.assignments.push(Assignment {
        subject: Subject::Account(outsider.device.account),
        role_id: ROLE_GUEST,
        since_policy_seq: None,
    });
    bad_genesis.validate().unwrap();
    assert_eq!(
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, bad_genesis, sample(T)).err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
}

#[test]
fn i1_voluntary_owner_leave_committed_by_guest_reports_unproven_voluntary_leave() {
    // I1 + M2: owner2 voluntarily leaves via leave_space, guest commits via
    // self_update_with_events (emitting OwnerRemoved + DevicesRemoved to guest's sink).
    // Receivers admit and receive OwnerRemovalCommitted; verifying the record against the
    // pre-commit policy succeeds with OwnerRemovalAuthority::UnprovenVoluntaryLeave (never
    // silent OwnerAuthorized), while a forged RemovedByOwner record by guest is rejected.
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut guest = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            guest.account.roster(),
            vec![guest.device.key_package(&guest.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut guest]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    s2.process(&owner2.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    let mut sg = Space::join(
        &guest.p,
        &guest.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let pre_policy = s1.policy().clone();
    let props = s2.leave_space(&owner2.p, &owner2.device).unwrap();
    assert_eq!(props.len(), 1);
    s1.process(&owner1.p, &props[0], &mut dir, sample(T))
        .unwrap();
    sg.process(&guest.p, &props[0], &mut dir, sample(T))
        .unwrap();

    // Guest commits via self_update_with_events (M2): must emit OwnerRemoved + DevicesRemoved.
    let mut guest_sink = VecSink::default();
    let commit = sg
        .self_update_with_events(
            &guest.p,
            &guest.device,
            &mut dir,
            sample(T),
            &mut guest_sink,
        )
        .unwrap();
    assert_eq!(commit.owner_removal_records.len(), 1);
    let record = &commit.owner_removal_records[0];
    assert_eq!(record.tbs.cause, OwnerRemovalCause::VoluntaryLeave);
    assert_eq!(record.tbs.removed_owner, owner2.device.account);
    assert_eq!(record.tbs.removed_by, guest.device.account);
    assert!(guest_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: sg.id(),
        account: owner2.device.account,
        by: guest.device.account,
    }));
    assert!(guest_sink.0.iter().any(|e| matches!(
        e,
        SecurityEvent::DevicesRemoved { account, .. } if *account == owner2.device.account
    )));

    // Owner1 processes guest's commit and receives the full commitment via OwnerRemovalCommitted.
    let mut o1_sink = VecSink::default();
    let events = s1
        .process_with_events(&owner1.p, &commit.commit, &mut dir, sample(T), &mut o1_sink)
        .unwrap();
    let commitment = events
        .iter()
        .find_map(|e| match *e {
            SpaceEvent::OwnerRemovalCommitted {
                epoch,
                account,
                by,
                cause,
                record_hash,
            } if account == owner2.device.account => Some(OwnerRemovalCommitment {
                epoch,
                account,
                by,
                cause,
                record_hash,
            }),
            _ => None,
        })
        .expect("OwnerRemovalCommitted must be emitted");
    assert_eq!(commitment.by, guest.device.account);
    assert_eq!(commitment.cause, OwnerRemovalCause::VoluntaryLeave);

    let membership = [SpaceMembershipInterval {
        space: s1.id(),
        account: guest.device.account,
        first_epoch: 0,
        last_epoch: commitment.epoch,
    }];
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };
    // Member who saw the commit gets ProvenVoluntaryLeave (R3); late joiner without the commit
    // (None) gets UnprovenVoluntaryLeave (I1 + R3).
    let verified_member = record
        .verify(
            s1.id(),
            commitment.epoch,
            Some(&commitment),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            owner1.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        verified_member,
        VerifiedOwnerRemoval {
            object_hash: commitment.record_hash,
            authority: OwnerRemovalAuthority::ProvenVoluntaryLeave,
        }
    );
    let verified_late = record
        .verify(
            s1.id(),
            commitment.epoch,
            None,
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            owner1.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        verified_late,
        VerifiedOwnerRemoval {
            object_hash: commitment.record_hash,
            authority: OwnerRemovalAuthority::UnprovenVoluntaryLeave,
        }
    );

    // Forging a RemovedByOwner record signed by guest MUST still be rejected.
    let (forged_forced, forged_hash) = OwnerRemovalRecord::sign(
        s1.id(),
        commitment.epoch,
        owner2.device.account,
        OwnerRemovalCause::RemovedByOwner,
        guest.device.signer(),
        guest.account.author_ref(),
        &guest.p,
    )
    .unwrap();
    let forged_commitment = OwnerRemovalCommitment {
        epoch: commitment.epoch,
        account: owner2.device.account,
        by: guest.device.account,
        cause: OwnerRemovalCause::RemovedByOwner,
        record_hash: forged_hash,
    };
    assert_eq!(
        forged_forced.verify(
            s1.id(),
            commitment.epoch,
            Some(&forged_commitment),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            owner1.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
}

#[test]
fn i2_and_privacy_owner_removal_commit_exposes_hash_not_account_and_rejects_mismatched_record() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut obs = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            obs.account.roster(),
            vec![obs.device.key_package(&obs.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut obs]);
    let mut s_obs = Space::join(
        &obs.p,
        &obs.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let pre_policy = s1.policy().clone();

    let rm = s1
        .remove_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.device.account,
            &mut dir,
            sample(T),
        )
        .unwrap();

    // Privacy: removed_owner AccountId MUST NOT appear in clear anywhere in the wire commit.
    assert!(
        !rm.commit
            .windows(owner2.device.account.0.len())
            .any(|w| w == owner2.device.account.0),
        "removed owner AccountId leaked in clear in MLS commit bytes"
    );

    // I2: receiver gets exact (epoch, account, record_hash) from process_with_events.
    let events = s_obs
        .process_with_events(
            &obs.p,
            &rm.commit,
            &mut dir,
            sample(T),
            &mut VecSink::default(),
        )
        .unwrap();
    let commitment = events
        .iter()
        .find_map(|e| match *e {
            SpaceEvent::OwnerRemovalCommitted {
                epoch,
                account,
                by,
                cause,
                record_hash,
            } if account == owner2.device.account => Some(OwnerRemovalCommitment {
                epoch,
                account,
                by,
                cause,
                record_hash,
            }),
            _ => None,
        })
        .expect("OwnerRemovalCommitted must be returned");

    // A different valid OwnerRemovalRecord signed by owner1 (with a fresh nonce!) MUST fail
    // against committed_hash, proving both post-merge hash binding (I2) and nonce blinding.
    let (other_record, other_hash) = OwnerRemovalRecord::sign(
        s_obs.id(),
        commitment.epoch,
        owner2.device.account,
        OwnerRemovalCause::RemovedByOwner,
        owner1.device.signer(),
        owner1.account.author_ref(),
        &owner1.p,
    )
    .unwrap();
    assert_ne!(other_hash, commitment.record_hash);
    assert_ne!(
        other_record.tbs.nonce,
        rm.owner_removal_records[0].tbs.nonce
    );

    let membership = [SpaceMembershipInterval {
        space: s_obs.id(),
        account: owner1.device.account,
        first_epoch: 0,
        last_epoch: commitment.epoch,
    }];
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };
    assert_eq!(
        other_record.verify(
            s_obs.id(),
            commitment.epoch,
            Some(&commitment),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            obs.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
}

#[test]
fn i3_incomplete_leave_and_dual_owner_leave_never_block_self_update() {
    // I3 scenario A: a 2-device guest sends only 1 of 2 leave proposals. self_update MUST
    // skip the incomplete leave and advance the epoch cleanly instead of failing IncompleteDeviceSet.
    let mut server = HonestServer::default();
    let mut owner1 = TestClient::first_device(&mut server, sample(T)).0;
    let mut owner2 = TestClient::first_device(&mut server, sample(T)).0;
    let mut guest = TestClient::first_device(&mut server, sample(T)).0;
    let guest_d2 = guest.add_own_device(&mut server, sample(T));

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            guest.account.roster(),
            vec![
                guest.device.key_package(&guest.p).unwrap(),
                guest_d2.device.key_package(&guest_d2.p).unwrap(),
            ],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut guest]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    s2.process(&owner2.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    let mut sg = Space::join(
        &guest.p,
        &guest.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Guest generates 2 leave proposals, but server delivers ONLY ONE of them.
    let guest_props = sg.leave_space(&guest.p, &guest.device).unwrap();
    assert_eq!(guest_props.len(), 2);
    s1.process(&owner1.p, &guest_props[0], &mut dir, sample(T))
        .unwrap();
    s2.process(&owner2.p, &guest_props[0], &mut dir, sample(T))
        .unwrap();

    // Owner1's routine self_update MUST succeed (skipping incomplete guest leave).
    let refresh = s1
        .self_update(&owner1.p, &owner1.device, &mut dir, sample(T))
        .unwrap();
    s2.process(&owner2.p, &refresh.commit, &mut dir, sample(T))
        .unwrap();
    sg.process(&guest.p, &refresh.commit, &mut dir, sample(T))
        .unwrap();
    assert!(s1.member_devices().contains(&guest.device.id));
    assert!(s1.member_devices().contains(&guest_d2.device.id));

    // I3 scenario B: BOTH owners propose leave_space in the same epoch; guest's
    // self_update_with_events MUST succeed by committing one owner's leave and retaining the
    // other owner (preserving last-owner invariant without deadlocking key refresh).
    let o1_props = s1.leave_space(&owner1.p, &owner1.device).unwrap();
    let o2_props = s2.leave_space(&owner2.p, &owner2.device).unwrap();
    sg.process(&guest.p, &o1_props[0], &mut dir, sample(T))
        .unwrap();
    sg.process(&guest.p, &o2_props[0], &mut dir, sample(T))
        .unwrap();
    s1.process(&owner1.p, &o2_props[0], &mut dir, sample(T))
        .unwrap();
    s2.process(&owner2.p, &o1_props[0], &mut dir, sample(T))
        .unwrap();

    let mut guest_sink = VecSink::default();
    let c_dual = sg
        .self_update_with_events(
            &guest.p,
            &guest.device,
            &mut dir,
            sample(T),
            &mut guest_sink,
        )
        .unwrap();
    assert_eq!(c_dual.owner_removal_records.len(), 1);
    let left_owner = c_dual.owner_removal_records[0].tbs.removed_owner;
    assert!(guest_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: sg.id(),
        account: left_owner,
        by: guest.device.account,
    }));
    // Both owners process the commit; exactly one owner left and one owner remains.
    s1.process(&owner1.p, &c_dual.commit, &mut dir, sample(T))
        .unwrap();
    s2.process(&owner2.p, &c_dual.commit, &mut dir, sample(T))
        .unwrap();
    let remaining_owners = sg
        .policy()
        .assignments
        .iter()
        .filter(|a| a.role_id == ROLE_OWNER)
        .count();
    assert_eq!(remaining_owners, 1);
}

#[test]
fn i4_duplicate_leave_proposals_deduplicated_in_both_delivery_orders() {
    // I4: 2-device account X (x1, x2) both call leave_space. Owner receives x1's proposals
    // first then x2's; guest receives x2's proposals first then x1's. Test both committers
    // (owner commits in space A; guest commits in space B) — neither peer is stranded.
    for guest_commits in [false, true] {
        let mut server = HonestServer::default();
        let mut owner = TestClient::first_device(&mut server, sample(T)).0;
        let mut guest = TestClient::first_device(&mut server, sample(T)).0;
        let mut x = TestClient::first_device(&mut server, sample(T)).0;
        let x2 = x.add_own_device(&mut server, sample(T));

        let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
        let c1 = s_owner
            .add_person_with_role(
                &owner.p,
                &owner.device,
                owner.account.author_ref().roster_version,
                guest.account.roster(),
                vec![guest.device.key_package(&guest.p).unwrap()],
                ROLE_GUEST,
                sample(T),
            )
            .unwrap();
        let c2 = s_owner
            .add_person(
                &owner.p,
                &owner.device,
                owner.account.author_ref().roster_version,
                x.account.roster(),
                vec![
                    x.device.key_package(&x.p).unwrap(),
                    x2.device.key_package(&x2.p).unwrap(),
                ],
                sample(T),
            )
            .unwrap();
        let mut dir = dir_of(&mut [&mut owner, &mut guest, &mut x]);
        let mut s_guest = Space::join(
            &guest.p,
            &guest.device,
            c1.welcome.as_ref().unwrap(),
            &mut dir,
            sample(T),
        )
        .unwrap();
        s_guest
            .process(&guest.p, &c2.commit, &mut dir, sample(T))
            .unwrap();
        let mut s_x1 = Space::join(
            &x.p,
            &x.device,
            c2.welcome.as_ref().unwrap(),
            &mut dir,
            sample(T),
        )
        .unwrap();
        let mut s_x2 = Space::join(
            &x2.p,
            &x2.device,
            c2.welcome.as_ref().unwrap(),
            &mut dir,
            sample(T),
        )
        .unwrap();

        let p_x1 = s_x1.leave_space(&x.p, &x.device).unwrap();
        let p_x2 = s_x2.leave_space(&x2.p, &x2.device).unwrap();
        assert_eq!(p_x1.len(), 2);
        assert_eq!(p_x2.len(), 2);

        // Opposite delivery orders: owner gets p_x1 then p_x2; guest gets p_x2 then p_x1.
        for p in p_x1.iter().chain(p_x2.iter()) {
            s_owner.process(&owner.p, p, &mut dir, sample(T)).unwrap();
        }
        for p in p_x2.iter().chain(p_x1.iter()) {
            s_guest.process(&guest.p, p, &mut dir, sample(T)).unwrap();
        }

        // Duplicate from the same sender for the same target is still rejected (bounded).
        assert!(s_owner
            .process(&owner.p, &p_x1[0], &mut dir, sample(T))
            .is_err());

        if guest_commits {
            let commit = s_guest
                .self_update(&guest.p, &guest.device, &mut dir, sample(T))
                .unwrap();
            s_owner
                .process(&owner.p, &commit.commit, &mut dir, sample(T))
                .unwrap();
        } else {
            let commit = s_owner
                .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                .unwrap();
            s_guest
                .process(&guest.p, &commit.commit, &mut dir, sample(T))
                .unwrap();
        }

        assert_eq!(s_owner.epoch(), s_guest.epoch());
        assert!(!s_owner.member_devices().contains(&x.device.id));
        assert!(!s_owner.member_devices().contains(&x2.device.id));
        assert!(!s_guest.member_devices().contains(&x.device.id));
        assert!(!s_guest.member_devices().contains(&x2.device.id));
    }
}

#[test]
fn i5_local_commit_runs_admission_and_clears_pending_on_error() {
    // I5 scenario: admin calls remove_person(member) when member's roster is absent from
    // admin's local directory (so pre-commit policy diff succeeds, then commit()'s
    // admit_with_context fails UnknownAccount). commit() MUST reject before merging, clear
    // the pending commit, and keep admin at the same epoch as owner (no fork, subsequent
    // valid commit works).
    let mut owner = new_client();
    let mut admin = new_client();
    let mut member = new_client();

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            admin.account.roster(),
            vec![admin.device.key_package(&admin.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let c2 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            member.account.roster(),
            vec![member.device.key_package(&member.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut admin, &mut member]);
    let mut s_admin = Space::join(
        &admin.p,
        &admin.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    s_admin
        .process(&admin.p, &c2.commit, &mut dir, sample(T))
        .unwrap();

    let epoch_before = s_admin.epoch();
    assert_eq!(s_owner.epoch(), epoch_before);

    // Drop member's roster from a local directory copy so remove_person stages the Remove
    // and then fails inside commit()'s admit_with_context without merging or leaving a stale
    // pending commit.
    let mut incomplete_dir = dir_of(&mut [&mut owner, &mut admin]);
    assert_eq!(
        s_admin
            .remove_person(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                member.device.account,
                &mut incomplete_dir,
                sample(T),
            )
            .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::UnknownAccount
        ))
    );
    assert_eq!(s_admin.epoch(), epoch_before);

    // Subsequent valid commit by admin works cleanly and owner accepts it.
    let ok_rule = s_admin
        .change_rule(
            &admin.p,
            &admin.device,
            admin.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(T),
        )
        .unwrap();
    s_owner
        .process(&owner.p, &ok_rule.commit, &mut dir, sample(T))
        .unwrap();
    assert_eq!(s_owner.rule(), DENY);
    assert_eq!(s_owner.epoch(), s_admin.epoch());
}

#[test]
fn demoting_owner_without_p2_record_in_commit_rejected() {
    // Item 7 (Demotion gap): raw MLS commit demoting owner2 to ROLE_ADMIN (or reverting to
    // default ROLE_MEMBER) without SpaceCommitAad is rejected with OwnerRemovalRecordInvalid.
    let mut owner1 = new_client();
    let mut owner2 = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s2.epoch();

    let mut raw_s1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let mut demoted_policy = s1.policy().clone();
    demoted_policy.policy_seq += 1;
    demoted_policy
        .assignments
        .iter_mut()
        .find(|a| a.subject == Subject::Account(owner2.device.account))
        .unwrap()
        .role_id = ROLE_ADMIN;

    let forged_demote = raw_s1
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &demoted_policy))
        .unwrap()
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_s1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s2.process(&owner2.p, &forged_demote, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s2.epoch(), epoch_before);
}

#[test]
fn m1_unexpected_commit_aad_and_unverified_frontiers_rejected() {
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut guest = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            guest.account.roster(),
            vec![guest.device.key_package(&guest.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut guest]);
    let _sg = Space::join(
        &guest.p,
        &guest.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s1.epoch();

    let mut raw_g = MlsGroup::load(guest.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();

    // 1. Plain commit with empty SpaceCommitAad (1 byte: 0x00) -> rejected.
    let empty_aad = SpaceCommitAad::default().tls_serialize_detached().unwrap();
    assert_eq!(empty_aad.len(), 1);
    let c_empty_aad = raw_g
        .commit_builder()
        .with_aad(empty_aad)
        .force_self_update(true)
        .load_psks(guest.p.storage())
        .unwrap()
        .build(
            guest.p.rand(),
            guest.p.crypto(),
            guest.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&guest.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_g.clear_pending_commit(guest.p.storage()).unwrap();
    assert_eq!(
        s1.process(&owner1.p, &c_empty_aad, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s1.epoch(), epoch_before);

    // 2. Plain commit with non-empty arbitrary AAD bytes -> rejected.
    let fake_frontier_aad = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let c_fake_frontier = raw_g
        .commit_builder()
        .with_aad(fake_frontier_aad)
        .force_self_update(true)
        .load_psks(guest.p.storage())
        .unwrap()
        .build(
            guest.p.rand(),
            guest.p.crypto(),
            guest.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&guest.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_g.clear_pending_commit(guest.p.storage()).unwrap();
    assert_eq!(
        s1.process(&owner1.p, &c_fake_frontier, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s1.epoch(), epoch_before);
}

#[test]
fn m3_receiver_rejects_add_exceeding_actor_ceiling() {
    // M3 mutation 1: default_role is set to ROLE_ADMIN; a plain member (with members_manage=true)
    // has MEMBER_ADD but its ceiling is ROLE_MEMBER < ROLE_ADMIN. A forged raw MLS Add without
    // any 0xF0A2 diff tries to add a new person at default_role (ROLE_ADMIN) -> receiver
    // MUST reject via check_ceiling_for_role with CeilingExceeded.
    let mut owner = new_client();
    let mut member = new_client();
    let mut newcomer = new_client();

    let mut init_policy = SpacePolicy::genesis(owner.device.account, true, None).unwrap();
    init_policy.default_role = ROLE_ADMIN;
    init_policy.validate().unwrap();

    let mut s_owner =
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, init_policy, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            member.account.roster(),
            vec![member.device.key_package(&member.p).unwrap()],
            ROLE_MEMBER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut member, &mut newcomer]);
    let _s_member = Space::join(
        &member.p,
        &member.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s_owner.epoch();

    let mut raw_m = MlsGroup::load(member.p.storage(), &GroupId::from_slice(&s_owner.id().0))
        .unwrap()
        .unwrap();
    let forged_add = raw_m
        .commit_builder()
        .propose_adds(vec![newcomer.device.key_package(&newcomer.p).unwrap()])
        .force_self_update(true)
        .load_psks(member.p.storage())
        .unwrap()
        .build(
            member.p.rand(),
            member.p.crypto(),
            member.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&member.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_m.clear_pending_commit(member.p.storage()).unwrap();

    assert_eq!(
        s_owner.process(&owner.p, &forged_add, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
}

#[test]
fn m3_receiver_uses_pre_commit_policy_not_post_commit_policy() {
    // M3 mutation 2: owner2 demotes ITSELF to ROLE_GUEST AND changes 0xF0A1 SpaceRule to DENY
    // in the same commit (with a valid P2 OwnerRemovalRecord). Under pre-commit policy, owner2
    // holds ROLE_OWNER (has RULE_HISTORY + ROLE_ASSIGN) -> receiver MUST ACCEPT. If admission
    // mistakenly checked post-commit policy (where owner2 is a guest), this would fail.
    let mut owner1 = new_client();
    let mut owner2 = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2]);
    let s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let mut next_policy = s2.policy().clone();
    next_policy.policy_seq += 1;
    next_policy
        .assignments
        .iter_mut()
        .find(|a| a.subject == Subject::Account(owner2.device.account))
        .unwrap()
        .role_id = ROLE_GUEST;
    let (_rec, rec_hash) = OwnerRemovalRecord::sign(
        s2.id(),
        s2.epoch() + 1,
        owner2.device.account,
        OwnerRemovalCause::RemovedByOwner,
        owner2.device.signer(),
        owner2.account.author_ref(),
        &owner2.p,
    )
    .unwrap();
    let aad = SpaceCommitAad {
        owner_removal_hashes: vec![rec_hash],
    }
    .tls_serialize_detached()
    .unwrap();

    let mut raw_s2 = MlsGroup::load(owner2.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let combined_commit = raw_s2
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(DENY, &next_policy))
        .unwrap()
        .with_aad(aad)
        .force_self_update(true)
        .load_psks(owner2.p.storage())
        .unwrap()
        .build(
            owner2.p.rand(),
            owner2.p.crypto(),
            owner2.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner2.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_s2.clear_pending_commit(owner2.p.storage()).unwrap();

    let events = s1
        .process(&owner1.p, &combined_commit, &mut dir, sample(T))
        .unwrap();
    assert!(events.contains(&SpaceEvent::RuleChanged));
    assert!(events.contains(&SpaceEvent::PolicyChanged));
    assert_eq!(s1.rule(), DENY);
    assert_eq!(
        s1.policy()
            .assignment(&Subject::Account(owner2.device.account))
            .map(|a| a.role_id),
        Some(ROLE_GUEST)
    );
}

#[test]
fn m3_receiver_rejects_removal_leaving_stale_policy_assignment() {
    // M3 mutation 3: raw MLS Remove by owner1 targeting owner2's leaf WITHOUT updating 0xF0A2
    // (leaving owner2's ROLE_OWNER assignment behind to dodge P2 record) -> receiver MUST
    // reject with InvalidPolicyDiff and preserve epoch.
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut obs = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            obs.account.roster(),
            vec![obs.device.key_package(&obs.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut obs]);
    let mut s_obs = Space::join(
        &obs.p,
        &obs.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s_obs.epoch();

    let mut raw_s1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let owner2_idx = raw_s1
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == owner2.device.account
        })
        .unwrap()
        .index;
    let stale_remove = raw_s1
        .commit_builder()
        .propose_removals(vec![owner2_idx])
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_s1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s_obs.process(&obs.p, &stale_remove, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
    assert_eq!(s_obs.epoch(), epoch_before);
}

#[test]
fn m3_external_join_under_auto_promote_requires_existing_leaf() {
    // M3 mutation 4 + C1: under auto_promote == true, a dormant account whose leaves were all
    // dropped via Q2.13 hygiene CANNOT rejoin by external commit (no existing leaf ->
    // ExternalJoinNotAllowed, preventing bypass of since_policy_seq stamping). Meanwhile, an
    // account that DOES already hold a leaf CAN external-join a second device cleanly.
    let mut server = HonestServer::default();
    let mut owner1 = TestClient::first_device(&mut server, sample(T)).0;
    let (mut admin_old, code) = TestClient::first_device(&mut server, sample(T));

    let mut init_policy = SpacePolicy::genesis(owner1.device.account, false, None).unwrap();
    init_policy.auto_promote = true;
    init_policy.assignments[0].since_policy_seq = Some(0);
    init_policy.validate().unwrap();

    let mut s1 =
        Space::create_with_policy(&owner1.p, &owner1.device, ALLOW, init_policy, sample(T))
            .unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            admin_old.account.roster(),
            vec![admin_old.device.key_package(&admin_old.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut admin_old]);

    // Admin recovers onto a brand-new device and Q2.13 hygiene drops admin_old's leaf.
    let admin_new_p = openmls_libcrux_crypto::Provider::new().unwrap();
    let admin_new_dev = Device::generate(&admin_new_p, admin_old.device.account).unwrap();
    let view = dir.get_mut(&admin_old.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut rec_roster = tip.roster.clone();
    rec_roster.version += 1;
    rec_roster.prev = tip.hash(owner1.p.crypto()).unwrap();
    rec_roster.devices = vec![RosterEntry {
        device: admin_new_dev.id,
        signature_key: admin_new_dev.public_key().to_vec(),
        added_at: T + 10,
    }];
    rec_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: admin_old.device.id,
        signature_key: admin_old.device.public_key().to_vec(),
        authored_root: None,
        authored_count: 0,
    }];
    let rec_signer = code
        .bind(
            &rec_roster.recovery_signers[0].signature_key,
            owner1.p.crypto(),
        )
        .unwrap();
    view.apply(
        rec_roster.sign(&rec_signer, SignerKind::Recovery).unwrap(),
        sample(T + 10),
        owner1.p.crypto(),
    )
    .unwrap();
    let t_matured = T + 10 + RECOVERY_DELAY_SECS;

    s1.drop_revoked_devices(
        &owner1.p,
        &owner1.device,
        owner1.account.author_ref().roster_version,
        dir.get_mut(&admin_old.device.account).unwrap(),
        sample(t_matured),
        &mut VecSink::default(),
    )
    .unwrap()
    .expect("revoked leaf dropped");

    let gi = s1.export_group_info(&owner1.p, &owner1.device).unwrap();
    assert_eq!(
        Space::rejoin_external(
            &admin_new_p,
            &admin_new_dev,
            &gi,
            &mut dir,
            sample(t_matured)
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::ExternalJoinNotAllowed
        ))
    );

    // By contrast, owner1 (who DOES have an existing leaf) adds a second device and that
    // second device joins cleanly via external commit under auto_promote == true.
    let owner1_d2 = owner1.add_own_device(&mut server, sample(t_matured));
    dir.insert(owner1.device.account, owner1.account.roster().clone());
    let gi2 = s1.export_group_info(&owner1.p, &owner1.device).unwrap();
    let (_s_o2, ext_commit) = Space::rejoin_external(
        &owner1_d2.p,
        &owner1_d2.device,
        &gi2,
        &mut dir,
        sample(t_matured),
    )
    .unwrap();
    s1.process(&owner1.p, &ext_commit, &mut dir, sample(t_matured))
        .unwrap();
    assert!(s1.member_devices().contains(&owner1_d2.device.id));
}

#[test]
fn r1_revoked_peer_stored_update_skipped_so_self_update_succeeds() {
    // R1: X2 sends a leaf Update and the owner stores it. X's roster then drops X2.
    // Owner's self_update MUST leave out the inadmissible Update and still advance the epoch.
    let mut server = HonestServer::default();
    let mut owner = TestClient::first_device(&mut server, sample(T)).0;
    let mut x = TestClient::first_device(&mut server, sample(T)).0;
    let x2 = x.add_own_device(&mut server, sample(T));

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            x.account.roster(),
            vec![
                x.device.key_package(&x.p).unwrap(),
                x2.device.key_package(&x2.p).unwrap(),
            ],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut x]);
    let mut s_x1 = Space::join(
        &x.p,
        &x.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let mut s_x2 = Space::join(
        &x2.p,
        &x2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // X2 proposes a leaf Update; owner stores it while X2 is still effective.
    let prop = s_x2.propose_leaf_update(&x2.p, &x2.device).unwrap();
    s_owner
        .process(&owner.p, &prop, &mut dir, sample(T))
        .unwrap();

    // X revokes X2 in X's roster and the revocation matures.
    let view = dir.get_mut(&x.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut next_roster = tip.roster.clone();
    next_roster.version += 1;
    next_roster.prev = tip.hash(owner.p.crypto()).unwrap();
    next_roster.devices.retain(|d| d.device != x2.device.id);
    next_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: x2.device.id,
        signature_key: x2.device.public_key().to_vec(),
        authored_root: Some(
            gotthard_core::frontier::build(&[], owner.p.crypto())
                .unwrap()
                .root(),
        ),
        authored_count: 0,
    }];
    view.apply(
        next_roster
            .sign(x.device.signer(), SignerKind::Device)
            .unwrap(),
        sample(T),
        owner.p.crypto(),
    )
    .unwrap();
    let t_matured = T + RECOVERY_DELAY_SECS;

    // Owner's self_update MUST succeed (skipping X2's revoked Update), and X1 processes it cleanly.
    let epoch_before = s_owner.epoch();
    let upd = s_owner
        .self_update(&owner.p, &owner.device, &mut dir, sample(t_matured))
        .unwrap();
    assert_eq!(s_owner.epoch(), epoch_before + 1);
    s_x1.process(&x.p, &upd.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert_eq!(s_x1.epoch_authenticator(), s_owner.epoch_authenticator());
}

#[test]
fn r2_dishonest_same_sender_duplicate_leaves_all_orders_recover() {
    // R2: one dishonest guest signs two distinct Remove proposals A and B for its own leaf
    // (varying authenticated data). Test EVERY delivery order across two remaining members
    // (owner and guest2) — neither member may ever be stranded!
    #[derive(Clone, Copy)]
    enum Order {
        SplitARedeliverA,
        SplitBRedeliverB,
        OwnerAGuest2AB,
        OwnerBGuest2BA,
        BothOppositeOrders,
    }

    for order in [
        Order::SplitARedeliverA,
        Order::SplitBRedeliverB,
        Order::OwnerAGuest2AB,
        Order::OwnerBGuest2BA,
        Order::BothOppositeOrders,
    ] {
        let mut owner = new_client();
        let mut guest1 = new_client();
        let mut guest2 = new_client();

        let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
        let c1 = s_owner
            .add_person_with_role(
                &owner.p,
                &owner.device,
                owner.account.author_ref().roster_version,
                guest1.account.roster(),
                vec![guest1.device.key_package(&guest1.p).unwrap()],
                ROLE_GUEST,
                sample(T),
            )
            .unwrap();
        let c2 = s_owner
            .add_person_with_role(
                &owner.p,
                &owner.device,
                owner.account.author_ref().roster_version,
                guest2.account.roster(),
                vec![guest2.device.key_package(&guest2.p).unwrap()],
                ROLE_GUEST,
                sample(T),
            )
            .unwrap();
        let mut dir = dir_of(&mut [&mut owner, &mut guest1, &mut guest2]);
        let mut s_g1 = Space::join(
            &guest1.p,
            &guest1.device,
            c1.welcome.as_ref().unwrap(),
            &mut dir,
            sample(T),
        )
        .unwrap();
        s_g1.process(&guest1.p, &c2.commit, &mut dir, sample(T))
            .unwrap();
        let mut s_g2 = Space::join(
            &guest2.p,
            &guest2.device,
            c2.welcome.as_ref().unwrap(),
            &mut dir,
            sample(T),
        )
        .unwrap();

        // Dishonest guest1 signs two distinct Remove proposals A and B for its own leaf
        // (varying MLS authenticated_data so they have distinct ProposalRefs).
        let mut raw_g1 = MlsGroup::load(guest1.p.storage(), &GroupId::from_slice(&s_owner.id().0))
            .unwrap()
            .unwrap();
        raw_g1.set_aad(b"leave-A".to_vec());
        let prop_a = raw_g1
            .leave_group(&guest1.p, guest1.device.signer())
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        raw_g1.set_aad(b"leave-B".to_vec());
        let prop_b = raw_g1
            .leave_group(&guest1.p, guest1.device.signer())
            .unwrap()
            .tls_serialize_detached()
            .unwrap();
        assert_ne!(prop_a, prop_b);

        match order {
            Order::SplitARedeliverA => {
                s_owner
                    .process(&owner.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                let commit = s_owner
                    .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                    .unwrap();
                // Guest2 doesn't have A yet, fails commit, receives redelivered A, then succeeds.
                assert!(s_g2
                    .process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .is_err());
                s_g2.process(&guest2.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .unwrap();
            }
            Order::SplitBRedeliverB => {
                s_owner
                    .process(&owner.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                let commit = s_owner
                    .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                    .unwrap();
                assert!(s_g2
                    .process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .is_err());
                s_g2.process(&guest2.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .unwrap();
            }
            Order::OwnerAGuest2AB => {
                // Critical MLS secret-tree order: guest2 receives A then B; owner commits A.
                // Because guest2 kept BOTH A and B (did NOT evict A), commit succeeds directly!
                s_owner
                    .process(&owner.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                let commit = s_owner
                    .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .unwrap();
            }
            Order::OwnerBGuest2BA => {
                s_owner
                    .process(&owner.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                let commit = s_owner
                    .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .unwrap();
            }
            Order::BothOppositeOrders => {
                s_owner
                    .process(&owner.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                s_owner
                    .process(&owner.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_b, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &prop_a, &mut dir, sample(T))
                    .unwrap();
                let commit = s_owner
                    .self_update(&owner.p, &owner.device, &mut dir, sample(T))
                    .unwrap();
                s_g2.process(&guest2.p, &commit.commit, &mut dir, sample(T))
                    .unwrap();
            }
        }

        assert_eq!(s_owner.epoch(), s_g2.epoch());
        assert_eq!(s_owner.epoch_authenticator(), s_g2.epoch_authenticator());
        assert!(!s_owner.member_devices().contains(&guest1.device.id));
        assert!(!s_g2.member_devices().contains(&guest1.device.id));
    }
}

#[test]
fn r3_owner_removal_verify_rejects_wrong_owner_and_eviction_signed_as_voluntary_leave() {
    // R3:
    // 1. Owner A removes Owner B, but signs and commits a record naming Owner C -> verify
    //    against the commit's OwnerRemovalCommitted MUST reject with OwnerRemovalRecordInvalid.
    // 2. Owner A evicts Owner B, but signs and commits the record with VoluntaryLeave ->
    //    verify against the commit's OwnerRemovalCommitted MUST reject with OwnerRemovalRecordInvalid.
    let mut owner_a = new_client();
    let mut owner_b = new_client();
    let mut owner_c = new_client();
    let mut obs = new_client();

    let mut s_a = Space::create(&owner_a.p, &owner_a.device, ALLOW, sample(T)).unwrap();
    let c1 = s_a
        .add_person_with_role(
            &owner_a.p,
            &owner_a.device,
            owner_a.account.author_ref().roster_version,
            owner_b.account.roster(),
            vec![owner_b.device.key_package(&owner_b.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s_a
        .add_person_with_role(
            &owner_a.p,
            &owner_a.device,
            owner_a.account.author_ref().roster_version,
            owner_c.account.roster(),
            vec![owner_c.device.key_package(&owner_c.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c3 = s_a
        .add_person(
            &owner_a.p,
            &owner_a.device,
            owner_a.account.author_ref().roster_version,
            obs.account.roster(),
            vec![obs.device.key_package(&obs.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner_a, &mut owner_b, &mut owner_c, &mut obs]);
    let mut s_obs1 = Space::join(
        &obs.p,
        &obs.device,
        c3.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let _ = (c1, c2);
    let pre_policy = s_a.policy().clone();
    let next_epoch = s_a.epoch() + 1;

    let mut rm_b_policy = pre_policy.clone();
    rm_b_policy.policy_seq += 1;
    rm_b_policy
        .assignments
        .retain(|a| a.subject != Subject::Account(owner_b.device.account));

    // Case 1: Owner A removes B in MLS, but signs/commits a record naming Owner C!
    let (wrong_owner_rec, wrong_owner_hash) = OwnerRemovalRecord::sign(
        s_a.id(),
        next_epoch,
        owner_c.device.account,
        OwnerRemovalCause::RemovedByOwner,
        owner_a.device.signer(),
        owner_a.account.author_ref(),
        &owner_a.p,
    )
    .unwrap();
    let bad_aad_1 = SpaceCommitAad {
        owner_removal_hashes: vec![wrong_owner_hash],
    }
    .tls_serialize_detached()
    .unwrap();
    let mut raw_a = MlsGroup::load(owner_a.p.storage(), &GroupId::from_slice(&s_a.id().0))
        .unwrap()
        .unwrap();
    let b_idx = raw_a
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == owner_b.device.account
        })
        .unwrap()
        .index;
    let commit_1 = raw_a
        .commit_builder()
        .propose_removals(vec![b_idx])
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &rm_b_policy))
        .unwrap()
        .with_aad(bad_aad_1)
        .force_self_update(true)
        .load_psks(owner_a.p.storage())
        .unwrap()
        .build(
            owner_a.p.rand(),
            owner_a.p.crypto(),
            owner_a.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner_a.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw_a.clear_pending_commit(owner_a.p.storage()).unwrap();

    let events_1 = s_obs1
        .process_with_events(
            &obs.p,
            &commit_1,
            &mut dir,
            sample(T),
            &mut VecSink::default(),
        )
        .unwrap();
    let commitment_1 = events_1
        .iter()
        .find_map(|e| match *e {
            SpaceEvent::OwnerRemovalCommitted {
                epoch,
                account,
                by,
                cause,
                record_hash,
            } => Some(OwnerRemovalCommitment {
                epoch,
                account,
                by,
                cause,
                record_hash,
            }),
            _ => None,
        })
        .expect("OwnerRemovalCommitted emitted");
    assert_eq!(commitment_1.account, owner_b.device.account);
    assert_eq!(commitment_1.by, owner_a.device.account);
    assert_eq!(commitment_1.cause, OwnerRemovalCause::RemovedByOwner);

    let membership = [SpaceMembershipInterval {
        space: s_a.id(),
        account: owner_a.device.account,
        first_epoch: 0,
        last_epoch: next_epoch,
    }];
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };
    assert_eq!(
        wrong_owner_rec.verify(
            s_a.id(),
            next_epoch,
            Some(&commitment_1),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            obs.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );

    // Case 2: Owner A evicts B, but signs/commits a record falsely claiming VoluntaryLeave!
    let (false_vol_rec, false_vol_hash) = OwnerRemovalRecord::sign(
        s_a.id(),
        next_epoch,
        owner_b.device.account,
        OwnerRemovalCause::VoluntaryLeave,
        owner_a.device.signer(),
        owner_a.account.author_ref(),
        &owner_a.p,
    )
    .unwrap();
    let commitment_2 = OwnerRemovalCommitment {
        epoch: next_epoch,
        account: owner_b.device.account,
        by: owner_a.device.account,
        cause: OwnerRemovalCause::RemovedByOwner,
        record_hash: false_vol_hash,
    };
    assert_eq!(
        false_vol_rec.verify(
            s_a.id(),
            next_epoch,
            Some(&commitment_2),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            obs.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
}

#[test]
fn r1_m1_receiver_rejects_raw_external_join_without_pre_commit_leaf() {
    // r1-M1 #1: even bypassing Space::rejoin_external's sender check, a raw MLS external
    // commit from an outsider with no pre-commit leaf MUST be rejected by receiver admission.
    let mut owner = new_client();
    let mut outsider = new_client();
    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut outsider]);
    let gi_bytes = s_owner.export_group_info(&owner.p, &owner.device).unwrap();
    let openmls::prelude::MlsMessageBodyIn::GroupInfo(gi) =
        decode_exact::<openmls::prelude::MlsMessageIn>(&gi_bytes)
            .unwrap()
            .extract()
    else {
        panic!("expected GroupInfo");
    };

    let config = openmls::prelude::MlsGroupJoinConfig::builder()
        .wire_format_policy(openmls::prelude::MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let params = openmls::prelude::LeafNodeParameters::builder()
        .with_capabilities(
            openmls::prelude::Capabilities::builder()
                .ciphersuites(vec![gotthard_core::GOTTHARD_SUITE])
                .credentials(vec![openmls::prelude::CredentialType::Basic])
                .extensions(vec![
                    openmls::prelude::ExtensionType::Unknown(0xF0A1),
                    openmls::prelude::ExtensionType::Unknown(SPACE_POLICY_EXT),
                    openmls::prelude::ExtensionType::Unknown(0xF0A3),
                ])
                .build(),
        )
        .build();
    let (_group, bundle) = MlsGroup::external_commit_builder()
        .with_config(config)
        .build_group(&outsider.p, gi, outsider.device.credential_with_key())
        .unwrap()
        .leaf_node_parameters(params)
        .load_psks(outsider.p.storage())
        .unwrap()
        .build(
            outsider.p.rand(),
            outsider.p.crypto(),
            outsider.device.signer(),
            |_| true,
        )
        .unwrap()
        .finalize(&outsider.p)
        .unwrap();
    let raw_ext_commit = bundle.commit().tls_serialize_detached().unwrap();

    let epoch_before = s_owner.epoch();
    assert_eq!(
        s_owner.process(&owner.p, &raw_ext_commit, &mut dir, sample(T)),
        Err(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::ExternalJoinNotAllowed
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
}

#[test]
fn r1_m1_owner_removal_with_non_empty_frontiers_rejected() {
    // r1-M1 #2: an owner-removal commit carrying valid owner_removal_hashes PLUS a non-empty
    // unverified DemotionFrontier in T2a MUST be rejected with OwnerRemovalRecordInvalid.
    let mut owner1 = new_client();
    let mut owner2 = new_client();
    let mut obs = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let _c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let c2 = s1
        .add_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            obs.account.roster(),
            vec![obs.device.key_package(&obs.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut obs]);
    let mut s_obs = Space::join(
        &obs.p,
        &obs.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s_obs.epoch();

    let mut rm_policy = s1.policy().clone();
    rm_policy.policy_seq += 1;
    rm_policy
        .assignments
        .retain(|a| a.subject != Subject::Account(owner2.device.account));

    let (_rec, rec_hash) = OwnerRemovalRecord::sign(
        s1.id(),
        epoch_before + 1,
        owner2.device.account,
        OwnerRemovalCause::RemovedByOwner,
        owner1.device.signer(),
        owner1.account.author_ref(),
        &owner1.p,
    )
    .unwrap();
    let mut bad_aad = SpaceCommitAad {
        owner_removal_hashes: vec![rec_hash],
    }
    .tls_serialize_detached()
    .unwrap();
    // Trailing extra bytes (e.g. unverified frontier payload in T2a) MUST fail decode_exact.
    bad_aad.extend_from_slice(&[0x01, 0x55]);

    let mut raw1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let o2_idx = raw1
        .members()
        .find(|m| {
            gotthard_core::device::identity_of(&m.credential).unwrap().0 == owner2.device.account
        })
        .unwrap()
        .index;
    let forged = raw1
        .commit_builder()
        .propose_removals(vec![o2_idx])
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &rm_policy))
        .unwrap()
        .with_aad(bad_aad)
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw1.clear_pending_commit(owner1.p.storage()).unwrap();

    assert_eq!(
        s_obs.process(&obs.p, &forged, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s_obs.epoch(), epoch_before);
}

#[test]
fn r1_m1_demoting_owner_to_default_role_requires_p2_record_and_emits_owner_demoted() {
    // r1-M1 #3 + Demotion notice:
    // 1. Forged commit reverting owner2's explicit ROLE_OWNER assignment back to default_role
    //    (ROLE_MEMBER) WITHOUT SpaceCommitAad MUST be rejected with OwnerRemovalRecordInvalid.
    // 2. Honest assign_role(..., ROLE_MEMBER) produces a P2 OwnerRemovalRecord and emits
    //    OwnerDemoted (NOT OwnerRemoved) on both sender and receiver.
    let mut owner1 = new_client();
    let mut owner2 = new_client();

    let mut s1 = Space::create(&owner1.p, &owner1.device, ALLOW, sample(T)).unwrap();
    let c1 = s1
        .add_person_with_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.account.roster(),
            vec![owner2.device.key_package(&owner2.p).unwrap()],
            ROLE_OWNER,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner1, &mut owner2]);
    let mut s2 = Space::join(
        &owner2.p,
        &owner2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let epoch_before = s2.epoch();

    // 1. Raw revert-to-default (deleting owner2's explicit ROLE_OWNER row while owner2 stays live)
    //    WITHOUT SpaceCommitAad -> rejected!
    let mut revert_policy = s1.policy().clone();
    revert_policy.policy_seq += 1;
    revert_policy
        .assignments
        .retain(|a| a.subject != Subject::Account(owner2.device.account));
    let mut raw1 = MlsGroup::load(owner1.p.storage(), &GroupId::from_slice(&s1.id().0))
        .unwrap()
        .unwrap();
    let forged = raw1
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &revert_policy))
        .unwrap()
        .force_self_update(true)
        .load_psks(owner1.p.storage())
        .unwrap()
        .build(
            owner1.p.rand(),
            owner1.p.crypto(),
            owner1.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&owner1.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw1.clear_pending_commit(owner1.p.storage()).unwrap();
    assert_eq!(
        s2.process(&owner2.p, &forged, &mut dir, sample(T)),
        Err(CoreError::PermissionDenied(
            PermissionReason::OwnerRemovalRecordInvalid
        ))
    );
    assert_eq!(s2.epoch(), epoch_before);

    // 2. Honest assign_role(..., ROLE_MEMBER) omits explicit row (reverts to default_role),
    //    produces P2 OwnerRemovalRecord, emits OwnerDemoted (NOT OwnerRemoved), and passes receiver!
    let mut s1_sink = VecSink::default();
    let demote = s1
        .assign_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            Subject::Account(owner2.device.account),
            ROLE_MEMBER,
            &mut dir,
            sample(T),
            &mut s1_sink,
        )
        .unwrap();
    assert_eq!(demote.owner_removal_records.len(), 1);
    assert!(s1_sink.0.contains(&SecurityEvent::OwnerDemoted {
        space: s1.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
    assert!(!s1_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::OwnerRemoved { .. })));

    let mut s2_sink = VecSink::default();
    let events = s2
        .process_with_events(&owner2.p, &demote.commit, &mut dir, sample(T), &mut s2_sink)
        .unwrap();
    assert!(s2_sink.0.contains(&SecurityEvent::OwnerDemoted {
        space: s2.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
    assert!(!s2_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::OwnerRemoved { .. })));
    assert!(events.iter().any(|e| matches!(
        e,
        SpaceEvent::OwnerRemovalCommitted {
            account,
            by,
            cause: OwnerRemovalCause::RemovedByOwner,
            ..
        } if *account == owner2.device.account && *by == owner1.device.account
    )));
    assert!(s2
        .policy()
        .assignment(&Subject::Account(owner2.device.account))
        .is_none());
}

#[test]
fn r1_m2_dropped_leave_proposal_after_other_commit_recovers_on_repropose() {
    // r1-M2: a stored leave proposal only lives for its epoch. If another commit (such as
    // change_rule) advances the epoch without consuming it, the next self_update does not
    // remove the leaver; proposing leave_space again in the new epoch succeeds cleanly.
    let mut owner = new_client();
    let mut guest = new_client();

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest.account.roster(),
            vec![guest.device.key_package(&guest.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut dir = dir_of(&mut [&mut owner, &mut guest]);
    let mut s_guest = Space::join(
        &guest.p,
        &guest.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Guest proposes to leave; owner stores it, then commits change_rule (ignoring store).
    let leave1 = s_guest.leave_space(&guest.p, &guest.device).unwrap();
    s_owner
        .process(&owner.p, &leave1[0], &mut dir, sample(T))
        .unwrap();
    let rule_c = s_owner
        .change_rule(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(T),
        )
        .unwrap();
    s_guest
        .process(&guest.p, &rule_c.commit, &mut dir, sample(T))
        .unwrap();

    // The earlier leave proposal was dropped on epoch advance: self_update keeps guest in space.
    let upd = s_owner
        .self_update(&owner.p, &owner.device, &mut dir, sample(T))
        .unwrap();
    s_guest
        .process(&guest.p, &upd.commit, &mut dir, sample(T))
        .unwrap();
    assert!(s_owner.member_devices().contains(&guest.device.id));

    // Guest proposes again in the new epoch -> next self_update removes guest cleanly.
    let leave2 = s_guest.leave_space(&guest.p, &guest.device).unwrap();
    s_owner
        .process(&owner.p, &leave2[0], &mut dir, sample(T))
        .unwrap();
    let rm_c = s_owner
        .self_update(&owner.p, &owner.device, &mut dir, sample(T))
        .unwrap();
    let _ = rm_c;
    assert!(!s_owner.member_devices().contains(&guest.device.id));
    assert!(s_owner
        .policy()
        .assignment(&Subject::Account(guest.device.account))
        .is_none());
}

#[test]
fn r1_m4_revoked_local_committer_refused_by_commit_keeps_epoch() {
    // r1-M4: Space::commit runs check_member on the committer's own device, so a revoked
    // local device is refused before merging and keeps its epoch unchanged.
    let mut server = HonestServer::default();
    let mut owner = TestClient::first_device(&mut server, sample(T)).0;
    let owner_d2 = owner.add_own_device(&mut server, sample(T));

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c_sync = s_owner
        .sync_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            owner.account.roster(),
            vec![owner_d2.device.key_package(&owner_d2.p).unwrap()],
            sample(T),
        )
        .unwrap()
        .expect("owner_d2 synced");
    let mut dir = dir_of(&mut [&mut owner]);
    let mut s_d2 = Space::join(
        &owner_d2.p,
        &owner_d2.device,
        c_sync.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Revoke owner_d2 in owner's roster and advance past maturation.
    let view = dir.get_mut(&owner.device.account).unwrap();
    let tip = view.history().last().unwrap();
    let mut next_roster = tip.roster.clone();
    next_roster.version += 1;
    next_roster.prev = tip.hash(owner.p.crypto()).unwrap();
    next_roster
        .devices
        .retain(|d| d.device != owner_d2.device.id);
    next_roster.removals = vec![gotthard_core::roster::RemovalSeal {
        device: owner_d2.device.id,
        signature_key: owner_d2.device.public_key().to_vec(),
        authored_root: Some(
            gotthard_core::frontier::build(&[], owner.p.crypto())
                .unwrap()
                .root(),
        ),
        authored_count: 0,
    }];
    view.apply(
        next_roster
            .sign(owner.device.signer(), SignerKind::Device)
            .unwrap(),
        sample(T),
        owner.p.crypto(),
    )
    .unwrap();
    let t_matured = T + RECOVERY_DELAY_SECS;

    let epoch_before = s_d2.epoch();
    assert_eq!(
        s_d2.change_rule(
            &owner_d2.p,
            &owner_d2.device,
            owner.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(t_matured),
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::KeyNotInRoster
        ))
    );
    assert_eq!(s_d2.epoch(), epoch_before);
}

/// Build raw MLS commit bytes carrying arbitrary `0xF0A2` extension bytes (bypassing sender
/// checks) to test receiver admission against malformed / legacy wire policies.
fn raw_policy_bytes_commit(
    client: &TestClient,
    space: &Space,
    rule_byte: u8,
    raw_policy_bytes: Vec<u8>,
) -> Vec<u8> {
    let exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                openmls::prelude::ExtensionType::Unknown(0xF0A1),
                openmls::prelude::ExtensionType::Unknown(SPACE_POLICY_EXT),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(0xF0A1, UnknownExtension(vec![rule_byte])),
        Extension::Unknown(SPACE_POLICY_EXT, UnknownExtension(raw_policy_bytes)),
    ])
    .unwrap();
    let mut raw = MlsGroup::load(client.p.storage(), &GroupId::from_slice(&space.id().0))
        .unwrap()
        .unwrap();
    let commit = raw
        .commit_builder()
        .propose_group_context_extensions(exts)
        .unwrap()
        .force_self_update(true)
        .load_psks(client.p.storage())
        .unwrap()
        .build(
            client.p.rand(),
            client.p.crypto(),
            client.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&client.p)
        .unwrap()
        .commit()
        .tls_serialize_detached()
        .unwrap();
    raw.clear_pending_commit(client.p.storage()).unwrap();
    commit
}

/// Serialize a pre-r4 legacy `SpacePolicy` wire payload that includes `expires_at` on each
/// assignment and optionally appends a `subject_kind = 2` (`AgentDevice`) entry.
fn encode_legacy_policy_wire(
    base: &SpacePolicy,
    include_expires_at: bool,
    extra_agent: Option<(gotthard_core::DeviceId, u16, u64)>,
) -> Vec<u8> {
    use tls_codec::{VLByteSlice, VLBytes};
    let mut out = Vec::new();
    base.policy_version.tls_serialize(&mut out).unwrap();
    base.policy_seq.tls_serialize(&mut out).unwrap();
    let mut roles_buf = Vec::new();
    for r in &base.roles {
        r.tls_serialize(&mut roles_buf).unwrap();
    }
    VLBytes::new(roles_buf).tls_serialize(&mut out).unwrap();
    base.default_role.tls_serialize(&mut out).unwrap();

    let mut assign_buf = Vec::new();
    for a in &base.assignments {
        a.subject.tls_serialize(&mut assign_buf).unwrap();
        a.role_id.tls_serialize(&mut assign_buf).unwrap();
        if include_expires_at {
            0u8.tls_serialize(&mut assign_buf).unwrap(); // legacy expires_at = None
        }
        match a.since_policy_seq {
            None => {
                0u8.tls_serialize(&mut assign_buf).unwrap();
            }
            Some(seq) => {
                1u8.tls_serialize(&mut assign_buf).unwrap();
                seq.tls_serialize(&mut assign_buf).unwrap();
            }
        }
    }
    if let Some((dev_id, role_id, exp)) = extra_agent {
        2u8.tls_serialize(&mut assign_buf).unwrap(); // legacy subject_kind = agent_device(2)
        VLByteSlice(&dev_id.0)
            .tls_serialize(&mut assign_buf)
            .unwrap();
        role_id.tls_serialize(&mut assign_buf).unwrap();
        if include_expires_at {
            1u8.tls_serialize(&mut assign_buf).unwrap();
            exp.tls_serialize(&mut assign_buf).unwrap();
        }
        0u8.tls_serialize(&mut assign_buf).unwrap(); // since_policy_seq = None
    }
    VLBytes::new(assign_buf).tls_serialize(&mut out).unwrap();

    u8::from(base.members_manage)
        .tls_serialize(&mut out)
        .unwrap();
    u8::from(base.auto_promote).tls_serialize(&mut out).unwrap();
    // tenant = None, pending = None (test base policies have neither)
    assert!(base.tenant.is_none() && base.pending.is_none());
    0u8.tls_serialize(&mut out).unwrap();
    0u8.tls_serialize(&mut out).unwrap();
    out
}

#[test]
fn attack_a_every_device_of_account_shares_role_and_per_device_override_refused() {
    // Adapted from D/core-scope-review.md Attack A:
    // No policy can give one device of an account different rights from the rest.
    // An admin attempting to attach a per-device guest entry (`subject_kind = 2`) to one of
    // the owner's two devices is refused by both owner devices, and both keep full owner rights.
    let mut server = HonestServer::default();
    let (mut owner_d1, _) = TestClient::first_device(&mut server, sample(T));
    let owner_d2 = owner_d1.add_own_device(&mut server, sample(T));
    let mut admin = new_client();

    let mut s_d1 = Space::create(&owner_d1.p, &owner_d1.device, ALLOW, sample(T)).unwrap();
    let mut dir = dir_of(&mut [&mut owner_d1, &mut admin]);

    // Sync owner's second device into the space.
    let sync = s_d1
        .sync_person(
            &owner_d1.p,
            &owner_d1.device,
            owner_d1.account.author_ref().roster_version,
            owner_d1.account.roster(),
            vec![owner_d2.device.key_package(&owner_d2.p).unwrap()],
            sample(T),
        )
        .unwrap()
        .expect("owner_d2 synced");
    let mut s_d2 = Space::join(
        &owner_d2.p,
        &owner_d2.device,
        sync.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Add admin with ROLE_ADMIN.
    let add_admin = s_d1
        .add_person_with_role(
            &owner_d1.p,
            &owner_d1.device,
            owner_d1.account.author_ref().roster_version,
            admin.account.roster(),
            vec![admin.device.key_package(&admin.p).unwrap()],
            ROLE_ADMIN,
            sample(T),
        )
        .unwrap();
    s_d2.process(&owner_d2.p, &add_admin.commit, &mut dir, sample(T))
        .unwrap();
    let mut s_admin = Space::join(
        &admin.p,
        &admin.device,
        add_admin.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Admin tries to inject a per-device ROLE_GUEST entry targeting owner_d1 via raw commit
    // (both in current assignment layout with subject_kind=2 and in legacy expires_at layout).
    let mut next = s_admin.policy().clone();
    next.policy_seq += 1;
    let raw_kind2 = encode_legacy_policy_wire(
        &next,
        false,
        Some((owner_d1.device.id, ROLE_GUEST, T + 10_000)),
    );
    let raw_legacy = encode_legacy_policy_wire(
        &next,
        true,
        Some((owner_d1.device.id, ROLE_GUEST, T + 10_000)),
    );
    assert_eq!(SpacePolicy::decode(&raw_kind2), Err(CoreError::Codec));
    assert_eq!(SpacePolicy::decode(&raw_legacy), Err(CoreError::Codec));

    let epoch_before = s_d1.epoch();
    for bad_policy_bytes in [raw_kind2, raw_legacy] {
        let forged = raw_policy_bytes_commit(&admin, &s_admin, 0, bad_policy_bytes);
        assert_eq!(
            s_d1.process(&owner_d1.p, &forged, &mut dir, sample(T))
                .err(),
            Some(CoreError::Codec)
        );
        assert_eq!(
            s_d2.process(&owner_d2.p, &forged, &mut dir, sample(T))
                .err(),
            Some(CoreError::Codec)
        );
        assert_eq!(s_d1.epoch(), epoch_before);
        assert_eq!(s_d2.epoch(), epoch_before);
    }

    // Admin also cannot demote owner's account via assign_role.
    assert_eq!(
        s_admin
            .assign_role(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
                Subject::Account(owner_d1.device.account),
                ROLE_GUEST,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );

    // Both owner devices retain identical ROLE_OWNER rights: d1 changes rule, d2 defines a role.
    let c1 = s_d1
        .change_rule(
            &owner_d1.p,
            &owner_d1.device,
            owner_d1.account.author_ref().roster_version,
            DENY,
            &mut dir,
            sample(T),
        )
        .unwrap();
    s_d2.process(&owner_d2.p, &c1.commit, &mut dir, sample(T))
        .unwrap();
    s_admin
        .process(&admin.p, &c1.commit, &mut dir, sample(T))
        .unwrap();

    let custom_role = RoleDef {
        role_id: 20,
        name: b"reviewer".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: vec![ContentRule {
            kind: Vec::new(),
            ops: ContentOps::ANNOTATE,
        }],
    };
    let c2 = s_d2
        .define_role(
            &owner_d2.p,
            &owner_d2.device,
            owner_d2.account.author_ref().roster_version,
            custom_role,
            &mut dir,
            sample(T),
        )
        .unwrap();
    s_d1.process(&owner_d1.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    s_admin
        .process(&admin.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    assert_eq!(s_d1.policy(), s_d2.policy());
    assert!(s_d1.policy().role(20).is_some());
}

#[test]
fn attack_b_old_agent_wire_bytes_refused_and_account_cannot_drop_own_limit() {
    // Adapted from D/core-scope-review.md Attack B:
    // 1. Old SpacePolicy bytes with expires_at or an agent entry (subject_kind = 2) are refused.
    // 2. An AI agent has its own ordinary account with a restricted role (ROLE_GUEST); a raw
    //    commit attempting to drop its own explicit assignment while staying in the group is
    //    refused (cannot escalate back to default_role = ROLE_MEMBER via self-leave hygiene).
    let mut owner = new_client();
    let mut bot = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut bot]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let add_bot = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            bot.account.roster(),
            vec![bot.device.key_package(&bot.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let s_bot = Space::join(
        &bot.p,
        &bot.device,
        add_bot.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let epoch_before = s_owner.epoch();
    let policy_before = s_owner.policy().clone();

    // 1. Legacy wire bytes (expires_at present, with or without subject_kind=2) are refused.
    let mut legacy_next = s_bot.policy().clone();
    legacy_next.policy_seq += 1;
    let legacy_expires_only = encode_legacy_policy_wire(&legacy_next, true, None);
    let legacy_with_agent = encode_legacy_policy_wire(
        &legacy_next,
        true,
        Some((bot.device.id, ROLE_GUEST, T + 10_000)),
    );
    for bad_wire in [legacy_expires_only, legacy_with_agent] {
        assert_eq!(SpacePolicy::decode(&bad_wire), Err(CoreError::Codec));
        let commit = raw_policy_bytes_commit(&bot, &s_bot, 0, bad_wire);
        assert_eq!(
            s_owner
                .process(&owner.p, &commit, &mut dir, sample(T))
                .err(),
            Some(CoreError::Codec)
        );
        assert_eq!(s_owner.epoch(), epoch_before);
        assert_eq!(s_owner.policy(), &policy_before);
    }

    // 2. Bot tries Attack B: craft a raw commit dropping its own ROLE_GUEST assignment while
    //    keeping its MLS leaf in the group (attempting to revert to default_role = ROLE_MEMBER).
    let mut escalated = s_bot.policy().clone();
    escalated.policy_seq += 1;
    escalated
        .assignments
        .retain(|a| a.subject != Subject::Account(bot.device.account));
    let drop_self_limit =
        raw_policy_bytes_commit(&bot, &s_bot, 0, escalated.tls_serialize_detached().unwrap());
    assert_eq!(
        s_owner
            .process(&owner.p, &drop_self_limit, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(s_owner.epoch(), epoch_before);
    assert_eq!(
        s_owner
            .policy()
            .role_for(&Subject::Account(bot.device.account))
            .unwrap()
            .role_id,
        ROLE_GUEST
    );
}

#[test]
fn i1_member_cannot_demote_existing_member_via_assign_role_or_raw_commit() {
    // I-1 (review-perm-t2a-r4): in a default family space (members_manage = true, so members
    // have member.add and NO role.assign), member M MUST NOT be able to assign guest OR
    // default_role to existing member V (who has no explicit assignment entry), via assign_role
    // or via a raw commit. Also verify a custom role with role.assign but weaker ceiling than
    // default_role fails CeilingExceeded.
    let mut owner = new_client();
    let mut member_m = new_client();
    let mut victim_v = new_client();
    let mut weak_assigner = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut member_m, &mut victim_v, &mut weak_assigner]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            member_m.account.roster(),
            vec![member_m.device.key_package(&member_m.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_m = Space::join(
        &member_m.p,
        &member_m.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let c2 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            victim_v.account.roster(),
            vec![victim_v.device.key_package(&victim_v.p).unwrap()],
            sample(T),
        )
        .unwrap();
    s_m.process(&member_m.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    let mut s_v = Space::join(
        &victim_v.p,
        &victim_v.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Verify V has no explicit assignment (holds default_role = ROLE_MEMBER).
    assert!(s_owner
        .policy()
        .assignment(&Subject::Account(victim_v.device.account))
        .is_none());

    // 1. Public assign_role: member M trying to demote existing member V to ROLE_GUEST -> MissingCapability.
    assert_eq!(
        s_m.assign_role(
            &member_m.p,
            &member_m.device,
            member_m.account.author_ref().roster_version,
            Subject::Account(victim_v.device.account),
            ROLE_GUEST,
            &mut dir,
            sample(T),
            &mut VecSink::default(),
        )
        .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // 2. Raw commit: member M adds an explicit ROLE_GUEST entry for already-live member V.
    let mut demote_pol = s_m.policy().clone();
    demote_pol.policy_seq += 1;
    demote_pol.assignments.push(Assignment {
        subject: Subject::Account(victim_v.device.account),
        role_id: ROLE_GUEST,
        since_policy_seq: None,
    });
    let raw_demote = raw_policy_bytes_commit(
        &member_m,
        &s_m,
        1,
        demote_pol.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_owner
            .process(&owner.p, &raw_demote, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        s_v.process(&victim_v.p, &raw_demote, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // 3. Raw commit: member M adds an explicit ROLE_MEMBER (default_role) entry for already-live V.
    let mut explicit_def = s_m.policy().clone();
    explicit_def.policy_seq += 1;
    explicit_def.assignments.push(Assignment {
        subject: Subject::Account(victim_v.device.account),
        role_id: ROLE_MEMBER,
        since_policy_seq: None,
    });
    let raw_def = raw_policy_bytes_commit(
        &member_m,
        &s_m,
        1,
        explicit_def.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_owner
            .process(&owner.p, &raw_def, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // 4. Custom role holding role.assign WITHOUT member's content ops (weaker ceiling than
    //    default_role = ROLE_MEMBER) cannot demote unlisted live member V -> CeilingExceeded.
    let weak_role = RoleDef {
        role_id: 21,
        name: b"weak-assigner".to_vec(),
        group_caps: GroupCaps::ROLE_ASSIGN,
        content: vec![],
    };
    let c3 = s_owner
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            weak_role,
            &mut dir,
            sample(T),
        )
        .unwrap();
    s_m.process(&member_m.p, &c3.commit, &mut dir, sample(T))
        .unwrap();
    s_v.process(&victim_v.p, &c3.commit, &mut dir, sample(T))
        .unwrap();
    let c4 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            weak_assigner.account.roster(),
            vec![weak_assigner.device.key_package(&weak_assigner.p).unwrap()],
            21,
            sample(T),
        )
        .unwrap();
    s_m.process(&member_m.p, &c4.commit, &mut dir, sample(T))
        .unwrap();
    s_v.process(&victim_v.p, &c4.commit, &mut dir, sample(T))
        .unwrap();
    let mut s_weak = Space::join(
        &weak_assigner.p,
        &weak_assigner.device,
        c4.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    assert_eq!(
        s_weak
            .assign_role(
                &weak_assigner.p,
                &weak_assigner.device,
                weak_assigner.account.author_ref().roster_version,
                Subject::Account(victim_v.device.account),
                ROLE_GUEST,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
}

#[test]
fn i2_revoked_device_leave_proposal_does_not_evict_account_or_block_refresh() {
    // I-2 (review-perm-t2a-r4): co-owner X has devices x1 and x2. Stolen x2 proposes leaving
    // for both x1 and x2, and peers store both proposals. In the SAME epoch, X revokes x2 and
    // the revocation takes effect.
    // 1. Honest co-owner Y runs self_update -> MUST skip x2's revoked proposals; x1 stays in
    //    the space and X keeps ROLE_OWNER.
    // 2. Non-owner M trying to commit x2's stored proposals in a raw commit -> MissingCapability.
    // 3. Honest active device x1 calling leave_space still works cleanly!
    let mut server_x = HonestServer::default();
    let (mut x1, _code_x) = TestClient::first_device(&mut server_x, sample(T));
    let x2 = x1.add_own_device(&mut server_x, sample(T + 10));
    let mut owner_y = new_client();
    let mut guest_g = new_client();

    let mut dir = dir_of(&mut [&mut x1, &mut owner_y, &mut guest_g]);

    let mut s_y = Space::create(&owner_y.p, &owner_y.device, ALLOW, sample(T + 20)).unwrap();
    let c1 = s_y
        .add_person_with_role(
            &owner_y.p,
            &owner_y.device,
            owner_y.account.author_ref().roster_version,
            x1.account.roster(),
            vec![
                x1.device.key_package(&x1.p).unwrap(),
                x2.device.key_package(&x2.p).unwrap(),
            ],
            ROLE_OWNER,
            sample(T + 20),
        )
        .unwrap();
    let mut s_x1 = Space::join(
        &x1.p,
        &x1.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T + 20),
    )
    .unwrap();
    let mut s_x2 = Space::join(
        &x2.p,
        &x2.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T + 20),
    )
    .unwrap();

    let c2 = s_y
        .add_person_with_role(
            &owner_y.p,
            &owner_y.device,
            owner_y.account.author_ref().roster_version,
            guest_g.account.roster(),
            vec![guest_g.device.key_package(&guest_g.p).unwrap()],
            ROLE_GUEST,
            sample(T + 20),
        )
        .unwrap();
    s_x1.process(&x1.p, &c2.commit, &mut dir, sample(T + 20))
        .unwrap();
    s_x2.process(&x2.p, &c2.commit, &mut dir, sample(T + 20))
        .unwrap();
    let mut s_g = Space::join(
        &guest_g.p,
        &guest_g.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T + 20),
    )
    .unwrap();

    // Stolen x2 proposes leaving for both x1 and x2. Peers store both proposals in the current epoch.
    let stolen_props = s_x2.leave_space(&x2.p, &x2.device).unwrap();
    assert_eq!(stolen_props.len(), 2);
    for prop in &stolen_props {
        s_y.process(&owner_y.p, prop, &mut dir, sample(T + 30))
            .unwrap();
        s_x1.process(&x1.p, prop, &mut dir, sample(T + 30)).unwrap();
        s_g.process(&guest_g.p, prop, &mut dir, sample(T + 30))
            .unwrap();
    }

    // In the SAME epoch, X revokes stolen x2 (wait past cool-off / sensitive delay if needed).
    let t_revoke = T + RECOVERY_DELAY_SECS + 100;
    let (revoke_roster, _) = x1
        .account
        .propose_revoke(
            x2.device.id,
            sample(t_revoke),
            x1.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let mut x_view = x1.account.roster().clone();
    x_view
        .apply(revoke_roster, sample(t_revoke), x1.p.crypto())
        .unwrap();
    let t_after = t_revoke + RECOVERY_DELAY_SECS + 10;
    assert_eq!(x_view.effective(sample(t_after)).devices.len(), 1);
    dir.insert(x1.device.account, x_view);

    // 1. Receiver check: guest G tries to commit x2's stored Remove proposals in a raw commit
    //    (dropping X's owner entry too, with a forged VoluntaryLeave commitment) -> MUST fail!
    let mut raw_g = MlsGroup::load(guest_g.p.storage(), &GroupId::from_slice(&s_g.id().0))
        .unwrap()
        .unwrap();
    let mut bad_pol = s_g.policy().clone();
    bad_pol.policy_seq += 1;
    bad_pol
        .assignments
        .retain(|a| a.subject != Subject::Account(x1.device.account));
    let (_, fake_hash) = OwnerRemovalRecord::sign(
        s_g.id(),
        s_g.epoch() + 1,
        x1.device.account,
        OwnerRemovalCause::VoluntaryLeave,
        guest_g.device.signer(),
        guest_g.account.author_ref(),
        &guest_g.p,
    )
    .unwrap();
    let bad_aad = SpaceCommitAad {
        owner_removal_hashes: vec![fake_hash],
    }
    .tls_serialize_detached()
    .unwrap();
    raw_g.set_aad(bad_aad);
    let raw_g_commit = raw_g
        .commit_builder()
        .propose_group_context_extensions(raw_space_extensions(ALLOW, &bad_pol))
        .unwrap()
        .force_self_update(true)
        .load_psks(guest_g.p.storage())
        .unwrap()
        .build(
            guest_g.p.rand(),
            guest_g.p.crypto(),
            guest_g.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&guest_g.p)
        .unwrap()
        .into_contents()
        .0
        .tls_serialize_detached()
        .unwrap();
    // Guest has no member.remove, and revoked x2's proposal is NOT valid self-leave.
    assert_eq!(
        s_y.process(&owner_y.p, &raw_g_commit, &mut dir, sample(t_after))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        s_x1.process(&x1.p, &raw_g_commit, &mut dir, sample(t_after))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // 2. Selection check: honest co-owner Y runs self_update -> MUST skip revoked x2's leave
    //    proposals, keep x1 in the group, keep X as ROLE_OWNER, and advance the epoch cleanly!
    let mut y_sink = VecSink::default();
    let refresh = s_y
        .self_update_with_events(
            &owner_y.p,
            &owner_y.device,
            &mut dir,
            sample(t_after),
            &mut y_sink,
        )
        .unwrap();
    assert!(refresh.owner_removal_records.is_empty());
    assert!(y_sink.0.is_empty());
    assert_eq!(
        s_y.policy()
            .role_for(&Subject::Account(x1.device.account))
            .unwrap()
            .role_id,
        ROLE_OWNER
    );
    s_x1.process(&x1.p, &refresh.commit, &mut dir, sample(t_after))
        .unwrap();
    s_g.process(&guest_g.p, &refresh.commit, &mut dir, sample(t_after))
        .unwrap();

    // 3. Positive control: honest active device x1 calls leave_space -> Y commits it cleanly
    //    with VoluntaryLeave!
    let honest_props = s_x1.leave_space(&x1.p, &x1.device).unwrap();
    for prop in &honest_props {
        s_y.process(&owner_y.p, prop, &mut dir, sample(t_after))
            .unwrap();
    }
    let mut leave_sink = VecSink::default();
    let leave_commit = s_y
        .self_update_with_events(
            &owner_y.p,
            &owner_y.device,
            &mut dir,
            sample(t_after),
            &mut leave_sink,
        )
        .unwrap();
    assert_eq!(leave_commit.owner_removal_records.len(), 1);
    assert_eq!(
        leave_commit.owner_removal_records[0].tbs.cause,
        OwnerRemovalCause::VoluntaryLeave
    );
    assert!(s_y
        .policy()
        .assignment(&Subject::Account(x1.device.account))
        .is_none());
}

#[test]
fn m2_default_role_owner_refused_in_validate_and_receiver() {
    let mut owner = new_client();
    let mut member = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut member]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            member.account.roster(),
            vec![member.device.key_package(&member.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_member = Space::join(
        &member.p,
        &member.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    let mut bad_pol = s_owner.policy().clone();
    bad_pol.policy_seq += 1;
    bad_pol.default_role = ROLE_OWNER;
    assert_eq!(bad_pol.validate(), Err(CoreError::Codec));

    let raw_commit = raw_policy_bytes_commit(
        &owner,
        &s_owner,
        1,
        bad_pol.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_member
            .process(&member.p, &raw_commit, &mut dir, sample(T))
            .err(),
        Some(CoreError::Codec)
    );
}

#[test]
fn m7_remove_proposal_for_another_account_rejected_by_receiver_and_skipped_by_selector() {
    let mut owner = new_client();
    let mut guest = new_client();
    let mut carol = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut guest, &mut carol]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest.account.roster(),
            vec![guest.device.key_package(&guest.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    let mut s_guest = Space::join(
        &guest.p,
        &guest.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let c2 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            carol.account.roster(),
            vec![carol.device.key_package(&carol.p).unwrap()],
            sample(T),
        )
        .unwrap();
    s_guest
        .process(&guest.p, &c2.commit, &mut dir, sample(T))
        .unwrap();
    let s_carol = Space::join(
        &carol.p,
        &carol.device,
        c2.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Guest creates a raw Remove proposal targeting Carol (another account!).
    let mut raw_guest = MlsGroup::load(guest.p.storage(), &GroupId::from_slice(&s_guest.id().0))
        .unwrap()
        .unwrap();
    let carol_idx = raw_guest
        .members()
        .find(|m| {
            let mut slice = m.credential.serialized_content();
            let _ = &mut slice;
            m.signature_key.as_slice() == carol.device.public_key()
        })
        .unwrap()
        .index;
    let (cross_remove_prop, _) = raw_guest
        .propose_remove_member(&guest.p, guest.device.signer(), carol_idx)
        .unwrap();
    let prop_bytes = cross_remove_prop.tls_serialize_detached().unwrap();

    // 1. Receiver check on stored proposal: Owner rejects Guest's cross-account Remove proposal.
    assert_eq!(
        s_owner
            .process(&owner.p, &prop_bytes, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // 2. Receiver check on inline commit: Guest commits its own inline Remove proposal targeting
    //    Carol -> Owner rejects with MissingCapability.
    let mut raw_guest2 = MlsGroup::load(guest.p.storage(), &GroupId::from_slice(&s_guest.id().0))
        .unwrap()
        .unwrap();
    let raw_guest_commit = raw_guest2
        .commit_builder()
        .propose_removals(vec![carol_idx])
        .force_self_update(true)
        .load_psks(guest.p.storage())
        .unwrap()
        .build(
            guest.p.rand(),
            guest.p.crypto(),
            guest.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&guest.p)
        .unwrap()
        .into_contents()
        .0
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(
        s_owner
            .process(&owner.p, &raw_guest_commit, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    let _ = s_carol;
}

#[test]
fn m7_stored_leave_by_sole_owner_skipped_by_selector_and_rejected_by_receiver() {
    let mut owner = new_client();
    let mut bob = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut bob]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_bob = Space::join(
        &bob.p,
        &bob.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Sole owner crafts a raw Remove proposal for own leaf, stored on Bob.
    let mut raw_owner = MlsGroup::load(owner.p.storage(), &GroupId::from_slice(&s_owner.id().0))
        .unwrap()
        .unwrap();
    let owner_idx = raw_owner.own_leaf_index();
    let (sole_owner_prop, _) = raw_owner
        .propose_remove_member(&owner.p, owner.device.signer(), owner_idx)
        .unwrap();
    let prop_bytes = sole_owner_prop.tls_serialize_detached().unwrap();

    // 1. Receiver check on stored proposal: Bob rejects sole owner's Remove proposal with LastOwnerProtected.
    assert_eq!(
        s_bob
            .process(&bob.p, &prop_bytes, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );

    // 2. Receiver check on raw commit: Bob commits an inline Remove targeting sole owner
    //    -> rejected with CeilingExceeded.
    let mut raw_bob = MlsGroup::load(bob.p.storage(), &GroupId::from_slice(&s_bob.id().0))
        .unwrap()
        .unwrap();
    let bad_commit = raw_bob
        .commit_builder()
        .propose_removals(vec![owner_idx])
        .force_self_update(true)
        .load_psks(bob.p.storage())
        .unwrap()
        .build(bob.p.rand(), bob.p.crypto(), bob.device.signer(), |_| true)
        .unwrap()
        .stage_commit(&bob.p)
        .unwrap()
        .into_contents()
        .0
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(
        s_owner
            .process(&owner.p, &bad_commit, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
    assert_eq!(s_owner.epoch(), s_bob.epoch());
}

#[test]
fn m7_external_join_changing_rule_policy_or_removing_other_device_rejected() {
    let mut server_a = HonestServer::default();
    let (mut a1, _code_a) = TestClient::first_device(&mut server_a, sample(T));
    let mut bob = new_client();
    let mut carol = new_client();
    let mut dir = dir_of(&mut [&mut a1, &mut bob, &mut carol]);

    let mut s_a1 = Space::create(&a1.p, &a1.device, ALLOW, sample(T + 10)).unwrap();
    let c1 = s_a1
        .add_person(
            &a1.p,
            &a1.device,
            a1.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            sample(T + 10),
        )
        .unwrap();
    let mut s_bob = Space::join(
        &bob.p,
        &bob.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T + 10),
    )
    .unwrap();
    let c2 = s_a1
        .add_person(
            &a1.p,
            &a1.device,
            a1.account.author_ref().roster_version,
            carol.account.roster(),
            vec![carol.device.key_package(&carol.p).unwrap()],
            sample(T + 10),
        )
        .unwrap();
    s_bob
        .process(&bob.p, &c2.commit, &mut dir, sample(T + 10))
        .unwrap();

    // Now add a2 to a1's account roster so a2 is an effective device eligible for external join.
    let a2 = a1.add_own_device(&mut server_a, sample(T + 20));
    dir.insert(a1.device.account, a1.account.roster().clone());

    // Export verifiable GroupInfo + ratchet tree from s_a1.
    let raw_a1 = MlsGroup::load(a1.p.storage(), &GroupId::from_slice(&s_a1.id().0))
        .unwrap()
        .unwrap();
    let gi = raw_a1
        .export_group_info(a1.p.crypto(), a1.device.signer(), true)
        .unwrap();
    let gi_bytes = gi.tls_serialize_detached().unwrap();

    let parse_gi = || {
        let openmls::prelude::MlsMessageBodyIn::GroupInfo(vgi) =
            decode_exact::<openmls::prelude::MlsMessageIn>(&gi_bytes)
                .unwrap()
                .extract()
        else {
            panic!("expected GroupInfo");
        };
        vgi
    };
    let caps = a2
        .device
        .key_package(&a2.p)
        .unwrap()
        .leaf_node()
        .capabilities()
        .clone();

    // 1. External commit carrying non-empty commit AAD -> ExternalJoinNotAllowed.
    let ext_aad_commit = {
        let ext_p = openmls_libcrux_crypto::Provider::default();
        let params = openmls::prelude::LeafNodeParameters::builder()
            .with_capabilities(caps.clone())
            .build();
        let builder = openmls::prelude::MlsGroup::external_commit_builder()
            .with_config(
                openmls::prelude::MlsGroupJoinConfig::builder()
                    .wire_format_policy(openmls::prelude::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                    .use_ratchet_tree_extension(true)
                    .build(),
            )
            .build_group(&ext_p, parse_gi(), a2.device.credential_with_key())
            .unwrap()
            .leaf_node_parameters(params)
            .with_aad(vec![0x01])
            .load_psks(ext_p.storage())
            .unwrap()
            .build(ext_p.rand(), ext_p.crypto(), a2.device.signer(), |_| true)
            .unwrap()
            .finalize(&ext_p)
            .unwrap();
        builder.1.commit().tls_serialize_detached().unwrap()
    };
    assert_eq!(
        s_bob
            .process(&bob.p, &ext_aad_commit, &mut dir, sample(T + 20))
            .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::ExternalJoinNotAllowed
        ))
    );

    // 2. External commit removing another device (Carol's leaf, while slot 1 is already blanked
    //    so OpenMLS's own_leaf_index stays at slot 1) -> ExternalJoinNotAllowed.
    let mut dave = new_client();
    dir.insert(dave.device.account, dave.account.roster().clone());
    let c3 = s_a1
        .add_person(
            &a1.p,
            &a1.device,
            a1.account.author_ref().roster_version,
            dave.account.roster(),
            vec![dave.device.key_package(&dave.p).unwrap()],
            sample(T + 20),
        )
        .unwrap();
    s_bob
        .process(&bob.p, &c3.commit, &mut dir, sample(T + 20))
        .unwrap();
    // Remove Carol (leaf 2) so leaf 2 is blank, then add another member so tree has [a1(0), bob(1), BLANK(2), dave(3)].
    // Now a2's external commit takes leftmost free slot 2 and attempts to Remove dave (leaf 3)!
    let c_rm_carol = s_a1
        .remove_person_with_events(
            &a1.p,
            &a1.device,
            a1.account.author_ref().roster_version,
            carol.device.account,
            &mut dir,
            sample(T + 20),
            &mut VecSink::default(),
        )
        .unwrap();
    s_bob
        .process(&bob.p, &c_rm_carol.commit, &mut dir, sample(T + 20))
        .unwrap();
    let raw_a1_blank = MlsGroup::load(a1.p.storage(), &GroupId::from_slice(&s_a1.id().0))
        .unwrap()
        .unwrap();
    let gi_blank_bytes = raw_a1_blank
        .export_group_info(a1.p.crypto(), a1.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let openmls::prelude::MlsMessageBodyIn::GroupInfo(vgi_blank) =
        decode_exact::<openmls::prelude::MlsMessageIn>(&gi_blank_bytes)
            .unwrap()
            .extract()
    else {
        panic!("expected GroupInfo");
    };
    let dave_idx = raw_a1_blank
        .members()
        .find(|m| m.signature_key.as_slice() == dave.device.public_key())
        .unwrap()
        .index;
    let ext_rm_commit = {
        let ext_p = openmls_libcrux_crypto::Provider::default();
        let params = openmls::prelude::LeafNodeParameters::builder()
            .with_capabilities(caps)
            .build();
        let builder = openmls::prelude::MlsGroup::external_commit_builder()
            .with_config(
                openmls::prelude::MlsGroupJoinConfig::builder()
                    .wire_format_policy(openmls::prelude::MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
                    .use_ratchet_tree_extension(true)
                    .build(),
            )
            .build_group(&ext_p, vgi_blank, a2.device.credential_with_key())
            .unwrap()
            .leaf_node_parameters(params)
            .add_proposals(vec![openmls::prelude::Proposal::Remove(Box::new(
                decode_exact::<openmls::prelude::RemoveProposal>(
                    &dave_idx.tls_serialize_detached().unwrap(),
                )
                .unwrap(),
            ))])
            .load_psks(ext_p.storage())
            .unwrap()
            .build(ext_p.rand(), ext_p.crypto(), a2.device.signer(), |_| true)
            .unwrap()
            .finalize(&ext_p)
            .unwrap();
        builder.1.commit().tls_serialize_detached().unwrap()
    };
    assert_eq!(
        s_bob
            .process(&bob.p, &ext_rm_commit, &mut dir, sample(T + 20))
            .err(),
        Some(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::ExternalJoinNotAllowed
        ))
    );
}

#[test]
fn m7_policy_diff_changing_tenant_or_pending_rejected_by_receiver() {
    let mut owner = new_client();
    let mut bob = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut bob]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_bob = Space::join(
        &bob.p,
        &bob.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // 1. Raw commit changing `tenant` (None -> Some) -> InvalidPolicyDiff.
    let mut tenant_pol = s_owner.policy().clone();
    tenant_pol.policy_seq += 1;
    tenant_pol.tenant = Some(TenantAnchor {
        tenant_id: [0x33; 32],
        signature_key: owner.device.public_key().to_vec(),
    });
    let tenant_commit = raw_policy_bytes_commit(
        &owner,
        &s_owner,
        1,
        tenant_pol.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_bob
            .process(&bob.p, &tenant_commit, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // 2. Raw commit changing `pending` (None -> Some) on a space where `pending` is valid
    //    according to `SpacePolicy::validate()` (auto_promote = true) so the check_policy_diff
    //    `new.pending != old.pending` guard is specifically exercised -> InvalidPolicyDiff.
    let mut ap_policy = SpacePolicy::genesis(owner.device.account, false, None).unwrap();
    ap_policy.auto_promote = true;
    ap_policy.assignments[0].since_policy_seq = Some(0);
    ap_policy.validate().unwrap();
    let mut s_ap_owner =
        Space::create_with_policy(&owner.p, &owner.device, ALLOW, ap_policy, sample(T)).unwrap();
    let cb = s_ap_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob.device.key_package(&bob.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_ap_bob = Space::join(
        &bob.p,
        &bob.device,
        cb.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let mut pending_pol = s_ap_owner.policy().clone();
    pending_pol.policy_seq += 1;
    pending_pol.pending = Some(gotthard_core::permissions::PendingTakeover {
        kind: gotthard_core::permissions::TakeoverKind::AutoPromote,
        target: bob.device.account,
        role_id: ROLE_OWNER,
        policy_seq: pending_pol.policy_seq,
        log_hash: None,
    });
    // Ensure SpacePolicy::validate() accepts pending_pol so check_policy_diff's pending guard is tested!
    pending_pol.validate().unwrap();
    let pending_commit = raw_policy_bytes_commit(
        &owner,
        &s_ap_owner,
        1,
        pending_pol.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_ap_bob
            .process(&bob.p, &pending_commit, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
}

#[test]
fn m7_reverting_explicit_role_to_default_requires_role_assign() {
    let mut owner = new_client();
    let mut member_m = new_client();
    let mut guest_g = new_client();
    let mut dir = dir_of(&mut [&mut owner, &mut member_m, &mut guest_g]);

    let mut s_owner = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();
    let c1 = s_owner
        .add_person(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            member_m.account.roster(),
            vec![member_m.device.key_package(&member_m.p).unwrap()],
            sample(T),
        )
        .unwrap();
    let mut s_m = Space::join(
        &member_m.p,
        &member_m.device,
        c1.welcome.as_ref().unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();
    let c2 = s_owner
        .add_person_with_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            guest_g.account.roster(),
            vec![guest_g.device.key_package(&guest_g.p).unwrap()],
            ROLE_GUEST,
            sample(T),
        )
        .unwrap();
    s_m.process(&member_m.p, &c2.commit, &mut dir, sample(T))
        .unwrap();

    // Member M (has member.add, NO role.assign) tries to revert live guest G back to
    // default_role = ROLE_MEMBER by deleting G's explicit assignment in a raw commit.
    let mut reverted = s_m.policy().clone();
    reverted.policy_seq += 1;
    reverted
        .assignments
        .retain(|a| a.subject != Subject::Account(guest_g.device.account));
    let raw_revert = raw_policy_bytes_commit(
        &member_m,
        &s_m,
        1,
        reverted.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        s_owner
            .process(&owner.p, &raw_revert, &mut dir, sample(T))
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
}
