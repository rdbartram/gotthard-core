//! Space permissions T2a integration tests (`plan-permissions.md` §T2a):
//! `0xF0A2` GroupContext wiring, capability/ceiling/hygiene admission, P2 durable
//! `OwnerRemovalRecord`, dormant assignments, and P7 sub-space one-time copy.

use gotthard_core::{
    authorship::{SpaceAuthorDirectory, SpaceMembershipInterval},
    decode_exact,
    device::Device,
    history::{unwrap_chain, HistoryChain, WrapVerification},
    item::{open_item, seal_item, ContentType, SealedItem},
    permissions::{
        ContentOps, ContentRule, GroupCaps, OwnerRemovalCommitment, OwnerRemovalRecord, RoleDef,
        SpaceCommitAad, SpacePolicy, Subject, ROLE_ADMIN, ROLE_GUEST, ROLE_OWNER, SPACE_POLICY_EXT,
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
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        bob_space
            .close_space(&bob.p, &bob.device, bob.account.author_ref().roster_version)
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
            None,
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
                None,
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
                None,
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
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        admin_space
            .close_space(
                &admin.p,
                &admin.device,
                admin.account.author_ref().roster_version,
            )
            .err(),
        Some(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );

    // Owner CAN define custom role and close space.
    let c5 = owner_space
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            custom_role,
        )
        .unwrap();
    admin_space
        .process(&admin.p, &c5.commit, &mut dir, sample(T))
        .unwrap();
    assert!(admin_space.policy().role(10).is_some());

    let c6 = owner_space
        .close_space(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
        )
        .unwrap();
    admin_space
        .process(&admin.p, &c6.commit, &mut dir, sample(T))
        .unwrap();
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
    assert!(s1_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: s1.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));

    // Remaining member verifies commit AD pre-merge, merges, emits OwnerRemoved, and can
    // verify the durable OwnerRemovalRecord post-merge.
    let mut obs_sink = VecSink::default();
    s_obs
        .process_with_events(&observer.p, &rm.commit, &mut dir, sample(T), &mut obs_sink)
        .unwrap();
    assert!(obs_sink.0.contains(&SecurityEvent::OwnerRemoved {
        space: s_obs.id(),
        account: owner2.device.account,
        by: owner1.device.account,
    }));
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
    let hash = record.object_hash(observer.p.crypto()).unwrap();
    let verified_hash = record
        .verify(
            s_obs.id(),
            s_obs.epoch(),
            Some(hash),
            Some(&pre_policy),
            &mut auth_dir,
            sample(T),
            observer.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(verified_hash, hash);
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

    // Also reject a SpaceCommitAad naming the wrong removed_owner.
    let wrong_aad = SpaceCommitAad {
        owner_removals: vec![OwnerRemovalCommitment {
            removed_owner: observer.device.account,
            record_hash: [0xAB; 32],
        }],
        frontiers: Vec::new(),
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

    // Epoch 2: owner1 removes owner2 and seals OwnerRemovalRecord into epoch 2 space history.
    let rm = s1
        .remove_person(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            owner2.device.account,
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

    let mut dir = dir_of(&mut [&mut owner1, &mut owner2, &mut late]);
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
        },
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
    let mut auth_dir = SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &membership,
    };

    // Late joiner opens the sealed space-history item, decodes OwnerRemovalRecord, and verifies it.
    let opened = open_item(
        &sealed_record,
        s_late.id(),
        item_id,
        &chain,
        &mut auth_dir,
        sample(T),
        late.p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let decoded: OwnerRemovalRecord = decode_exact(&opened).unwrap();
    assert_eq!(decoded, *record);
    decoded
        .verify(
            s_late.id(),
            removal_epoch,
            Some(record.object_hash(late.p.crypto()).unwrap()),
            Some(&pre_removal_policy),
            &mut auth_dir,
            sample(T),
            late.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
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
                None,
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
        )
        .unwrap();
    s1.process(&owner1.p, &rule_c.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert_eq!(s1.rule(), DENY);
}

#[test]
fn subspace_copies_policy_once_parent_edits_do_not_propagate() {
    let owner = new_client();
    let mut parent = Space::create(&owner.p, &owner.device, ALLOW, sample(T)).unwrap();

    // Add a custom role in parent before creating sub-space.
    let custom = RoleDef {
        role_id: 12,
        name: b"reviewer".to_vec(),
        group_caps: GroupCaps::SHARE_OUTSIDE,
        content: vec![ContentRule {
            kind: Vec::new(),
            ops: ContentOps::ANNOTATE,
        }],
    };
    parent
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            custom.clone(),
        )
        .unwrap();
    assert_eq!(parent.policy().policy_seq, 1);

    // P7: sub-space copies parent's policy once with policy_seq = 0 and pending = None.
    let mut sub =
        Space::create_subspace(&parent, &owner.p, &owner.device, DENY, sample(T)).unwrap();
    assert_ne!(sub.id(), parent.id());
    assert_eq!(sub.policy().policy_seq, 0);
    assert_eq!(sub.policy().pending, None);
    assert_eq!(sub.policy().role(12), Some(&custom));

    // Later edit to parent does NOT propagate to sub-space.
    let parent_only_role = RoleDef {
        role_id: 13,
        name: b"parent-only".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: Vec::new(),
    };
    parent
        .define_role(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
            parent_only_role,
        )
        .unwrap();
    assert!(parent.policy().role(13).is_some());
    assert!(sub.policy().role(13).is_none());

    // Sub-space evolves its own policy independently.
    let sub_only_role = RoleDef {
        role_id: 14,
        name: b"sub-only".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: Vec::new(),
    };
    sub.define_role(
        &owner.p,
        &owner.device,
        owner.account.author_ref().roster_version,
        sub_only_role,
    )
    .unwrap();
    assert!(sub.policy().role(14).is_some());
    assert!(parent.policy().role(14).is_none());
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

    let mut s1_sink = VecSink::default();
    let demote = s1
        .assign_role(
            &owner1.p,
            &owner1.device,
            owner1.account.author_ref().roster_version,
            Subject::Account(owner2.device.account),
            ROLE_ADMIN,
            None,
            &mut s1_sink,
        )
        .unwrap();
    // Demotion keeps owner2 in the space, so it emits RoleChanged (not OwnerRemovalRecord).
    assert!(demote.owner_removal_records.is_empty());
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
        )
        .unwrap();
    s_obs
        .process(&observer.p, &follow.commit, &mut dir, sample(t_matured))
        .unwrap();
    assert!(s_obs.policy().role(21).is_some());
}
