//! Space permissions T1 unit and integration tests (`plan-permissions.md` §T1).

use gotthard_core::{
    decode_exact,
    item::ContentType,
    permissions::{
        check_policy_diff, content_kind, Assignment, ContentOp, ContentOps, ContentRule, GroupCaps,
        PendingTakeover, RoleDef, SpacePolicy, Subject, TakeoverKind, TenantAnchor, ROLE_ADMIN,
        ROLE_GUEST, ROLE_MEMBER, ROLE_OWNER, SPACE_POLICY_EXT, SPACE_POLICY_VERSION,
    },
    AccountId, CoreError, DeviceId, PermissionReason, MAX_CONTENT_KIND_BYTES,
    MAX_CONTENT_RULES_PER_ROLE, MAX_ROLES, MAX_ROLE_NAME_BYTES,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use std::collections::BTreeSet;
use tls_codec::Serialize;

/// RFC 8032 test vector 1 Ed25519 public key (valid canonical non-small-order point).
const VALID_ED25519_PUB: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// Small-order identity point (0, 1) — rejected by `check_ed25519_key`.
const WEAK_ED25519_PUB: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn acct(byte: u8) -> AccountId {
    AccountId([byte; 32])
}

fn dev(byte: u8) -> DeviceId {
    DeviceId([byte; 16])
}

fn sample_tenant() -> TenantAnchor {
    TenantAnchor {
        tenant_id: [0x77; 32],
        signature_key: VALID_ED25519_PUB.to_vec(),
    }
}

#[test]
fn space_policy_tls_round_trip_and_limits() {
    assert_eq!(SPACE_POLICY_EXT, 0xF0A2);
    assert_eq!(SPACE_POLICY_VERSION, 1);

    let owner = acct(1);
    let admin = acct(2);
    let agent = dev(9);

    // Family genesis round-trip.
    let family = SpacePolicy::genesis(owner, true, None).unwrap();
    assert!(!family.is_business());
    let family_wire = family.tls_serialize_detached().unwrap();
    let family_decoded = SpacePolicy::decode(&family_wire).unwrap();
    assert_eq!(family_decoded, family);

    // Trailing bytes rejected.
    let mut with_trailing = family_wire.clone();
    with_trailing.push(0x00);
    assert_eq!(SpacePolicy::decode(&with_trailing), Err(CoreError::Codec));

    // Business policy with explicit assignments, tenant anchor, and pending takeover round-trip.
    let mut business = SpacePolicy::genesis(owner, false, Some(sample_tenant())).unwrap();
    assert!(business.is_business());
    business.policy_seq = 3;
    business.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    business.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: ROLE_GUEST,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    business.pending = Some(PendingTakeover {
        kind: TakeoverKind::TenantAppointment,
        target: acct(5),
        role_id: ROLE_ADMIN,
        policy_seq: 3,
        log_hash: Some([0xAA; 32]),
    });
    business.validate().unwrap();
    let biz_wire = business.tls_serialize_detached().unwrap();
    let biz_decoded = SpacePolicy::decode(&biz_wire).unwrap();
    assert_eq!(biz_decoded, business);

    // Provider hash is deterministic and sensitive to changes.
    let p = Provider::new().unwrap();
    let h1 = business.hash(p.crypto()).unwrap();
    let h2 = biz_decoded.hash(p.crypto()).unwrap();
    assert_eq!(h1, h2);
    assert_ne!(h1, family.hash(p.crypto()).unwrap());

    // Exact MAX_ROLES (32) succeeds; MAX_ROLES + 1 (33) rejected on both decode and validate.
    let mut max_roles = family.clone();
    for id in 5..=(MAX_ROLES as u16) {
        max_roles.roles.push(RoleDef {
            role_id: id,
            name: format!("custom-{id}").into_bytes(),
            group_caps: GroupCaps::EMPTY,
            content: Vec::new(),
        });
    }
    assert_eq!(max_roles.roles.len(), MAX_ROLES);
    max_roles.validate().unwrap();
    let max_roles_wire = max_roles.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SpacePolicy>(&max_roles_wire).unwrap(),
        max_roles
    );

    let mut too_many_roles = max_roles.clone();
    too_many_roles.roles.push(RoleDef {
        role_id: (MAX_ROLES as u16) + 1,
        name: b"overflow".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: Vec::new(),
    });
    assert_eq!(
        too_many_roles.validate(),
        Err(CoreError::LimitExceeded {
            what: "space roles"
        })
    );
    let too_many_roles_wire = too_many_roles.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SpacePolicy>(&too_many_roles_wire),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    // Exact MAX_CONTENT_RULES_PER_ROLE (32) succeeds; 33 rejected on decode and validate.
    let mut max_rules = family.clone();
    let rules_32: Vec<ContentRule> = (0..MAX_CONTENT_RULES_PER_ROLE)
        .map(|i| ContentRule {
            kind: format!("k{i}").into_bytes(),
            ops: ContentOps::CREATE,
        })
        .collect();
    max_rules.roles.push(RoleDef {
        role_id: 10,
        name: b"many-rules".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: rules_32,
    });
    max_rules.validate().unwrap();
    let max_rules_wire = max_rules.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SpacePolicy>(&max_rules_wire).unwrap(),
        max_rules
    );

    let mut too_many_rules = max_rules.clone();
    too_many_rules
        .roles
        .last_mut()
        .unwrap()
        .content
        .push(ContentRule {
            kind: b"k32".to_vec(),
            ops: ContentOps::CREATE,
        });
    assert_eq!(
        too_many_rules.validate(),
        Err(CoreError::LimitExceeded {
            what: "content rules per role"
        })
    );
    let too_many_rules_wire = too_many_rules.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SpacePolicy>(&too_many_rules_wire),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    // Role name > MAX_ROLE_NAME_BYTES (64) and content kind > MAX_CONTENT_KIND_BYTES (64).
    let mut long_name = family.clone();
    long_name.roles.push(RoleDef {
        role_id: 20,
        name: vec![b'a'; MAX_ROLE_NAME_BYTES + 1],
        group_caps: GroupCaps::EMPTY,
        content: Vec::new(),
    });
    assert_eq!(
        long_name.validate(),
        Err(CoreError::LimitExceeded {
            what: "role name bytes"
        })
    );
    assert_eq!(
        decode_exact::<SpacePolicy>(&long_name.tls_serialize_detached().unwrap()),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    let mut long_kind = family.clone();
    long_kind.roles.push(RoleDef {
        role_id: 21,
        name: b"ok".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: vec![ContentRule {
            kind: vec![b'k'; MAX_CONTENT_KIND_BYTES + 1],
            ops: ContentOps::CREATE,
        }],
    });
    assert_eq!(
        long_kind.validate(),
        Err(CoreError::LimitExceeded {
            what: "content kind bytes"
        })
    );
    assert_eq!(
        decode_exact::<SpacePolicy>(&long_kind.tls_serialize_detached().unwrap()),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    // Duplicate role_id rejected.
    let mut dup_role = family.clone();
    dup_role.roles.push(RoleDef::default_guest());
    assert_eq!(dup_role.validate(), Err(CoreError::Codec));

    // Duplicate content kind within the same role rejected.
    let mut dup_kind = family.clone();
    dup_kind.roles.push(RoleDef {
        role_id: 22,
        name: b"dup-kind".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: vec![
            ContentRule {
                kind: content_kind(ContentType::Mail).to_vec(),
                ops: ContentOps::CREATE,
            },
            ContentRule {
                kind: content_kind(ContentType::Mail).to_vec(),
                ops: ContentOps::ANNOTATE,
            },
        ],
    });
    assert_eq!(dup_kind.validate(), Err(CoreError::Codec));

    // Duplicate subject rejected.
    let mut dup_subj = family.clone();
    dup_subj.assignments.push(Assignment {
        subject: Subject::Account(owner),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    assert_eq!(dup_subj.validate(), Err(CoreError::Codec));

    // Weak Ed25519 TenantAnchor signature key rejected.
    let weak_anchor = TenantAnchor {
        tenant_id: [0x77; 32],
        signature_key: WEAK_ED25519_PUB.to_vec(),
    };
    assert_eq!(
        SpacePolicy::genesis(owner, false, Some(weak_anchor)),
        Err(CoreError::Codec)
    );

    // Wrong-length TenantAnchor key rejected.
    let short_anchor = TenantAnchor {
        tenant_id: [0x77; 32],
        signature_key: vec![0x42; 31],
    };
    assert_eq!(
        SpacePolicy::genesis(owner, false, Some(short_anchor)),
        Err(CoreError::Codec)
    );

    // Unsupported policy_version rejected.
    let mut bad_ver = family.clone();
    bad_ver.policy_version = 99;
    assert_eq!(bad_ver.validate(), Err(CoreError::UnsupportedVersion(99)));
}

#[test]
fn unknown_capability_bits_and_kinds_preserved_and_not_granted() {
    let owner = acct(1);
    let user = acct(2);
    let unknown_group_bit = GroupCaps::from_bits(1 << 40);
    let unknown_content_bit = ContentOps::from_bits(1 << 7);
    let future_kind = b"x-future-widget".to_vec();

    // Unknown bits return false from has() even when set in the bitmask.
    let caps_with_unknown = GroupCaps::MEMBER_ADD | unknown_group_bit;
    assert!(caps_with_unknown.has(GroupCaps::MEMBER_ADD));
    assert!(!caps_with_unknown.has(unknown_group_bit));
    assert!(!caps_with_unknown.has(caps_with_unknown));
    assert!(!caps_with_unknown.has(GroupCaps::EMPTY));

    // is_subset_of compares the full raw u64 so unknown bits cannot be escalated.
    assert!(!caps_with_unknown.is_subset_of(GroupCaps::ALL_KNOWN));
    assert!(GroupCaps::MEMBER_ADD.is_subset_of(caps_with_unknown));
    assert!(caps_with_unknown.is_subset_of(GroupCaps::ALL_KNOWN | unknown_group_bit));

    let ops_with_unknown = ContentOps::CREATE | unknown_content_bit;
    assert!(ops_with_unknown.has(ContentOps::CREATE));
    assert!(!ops_with_unknown.has(unknown_content_bit));
    assert!(!ops_with_unknown.is_subset_of(ContentOps::ALL_KNOWN));
    assert!(ops_with_unknown.is_subset_of(ContentOps::ALL_KNOWN | unknown_content_bit));

    // Build a policy with unknown GroupCaps bits, unknown ContentOps bits, and an unknown kind.
    let mut policy = SpacePolicy::genesis(owner, false, None).unwrap();
    policy.roles.push(RoleDef {
        role_id: 50,
        name: b"future-role".to_vec(),
        group_caps: caps_with_unknown,
        content: vec![
            ContentRule {
                kind: content_kind(ContentType::Mail).to_vec(),
                ops: ops_with_unknown,
            },
            ContentRule {
                kind: future_kind.clone(),
                ops: ContentOps::ALL_KNOWN | unknown_content_bit,
            },
        ],
    });
    policy.assignments.push(Assignment {
        subject: Subject::Account(user),
        role_id: 50,
        expires_at: None,
        since_policy_seq: None,
    });
    policy.validate().unwrap();

    // Byte-for-byte preservation across TLS encode -> decode -> re-encode.
    let wire1 = policy.tls_serialize_detached().unwrap();
    let decoded: SpacePolicy = decode_exact(&wire1).unwrap();
    assert_eq!(decoded, policy);
    assert_eq!(decoded.tls_serialize_detached().unwrap(), wire1);

    // Unknown group bit is preserved in bits() but NOT granted by has().
    let user_caps = decoded.effective_caps(&Subject::Account(user));
    assert_eq!(user_caps.bits(), caps_with_unknown.bits());
    assert!(user_caps.has(GroupCaps::MEMBER_ADD));
    assert!(!user_caps.has(unknown_group_bit));

    // Known kind ("mail") honors known CREATE bit; unknown kind fails closed even with exact rule
    // or owner's wildcard "*".
    assert!(decoded.allows_content(
        &Subject::Account(user),
        &content_kind(ContentType::Mail),
        ContentOp::Create,
        true
    ));
    assert!(!decoded.allows_content(
        &Subject::Account(user),
        &content_kind(ContentType::Chat),
        ContentOp::Create,
        true
    ));
    assert!(!decoded.allows_content(
        &Subject::Account(user),
        &future_kind,
        ContentOp::Create,
        true
    ));
    assert!(!decoded.allows_content(
        &Subject::Account(owner),
        &future_kind,
        ContentOp::Create,
        true
    ));
    assert!(!decoded.allows_content(&Subject::Account(owner), b"", ContentOp::Create, true));

    // An owner without unknown_group_bit cannot escalate a role by adding unknown_group_bit.
    let mut escalated = SpacePolicy::genesis(owner, false, None).unwrap();
    escalated.policy_seq = 1;
    escalated.roles.push(RoleDef {
        role_id: 51,
        name: b"escalated".to_vec(),
        group_caps: unknown_group_bit,
        content: Vec::new(),
    });
    let old = SpacePolicy::genesis(owner, false, None).unwrap();
    let live = BTreeSet::from([owner]);
    assert_eq!(
        check_policy_diff(&old, &escalated, &Subject::Account(owner), &live, &live),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );
}

#[test]
fn default_roles_match_spec_table() {
    let owner = acct(1);
    let admin = acct(2);
    let member = acct(3); // unlisted -> default_role = ROLE_MEMBER
    let guest = acct(4);

    let build = |members_manage: bool| {
        let mut p = SpacePolicy::genesis(owner, members_manage, None).unwrap();
        p.assignments.push(Assignment {
            subject: Subject::Account(admin),
            role_id: ROLE_ADMIN,
            expires_at: None,
            since_policy_seq: None,
        });
        p.assignments.push(Assignment {
            subject: Subject::Account(guest),
            role_id: ROLE_GUEST,
            expires_at: None,
            since_policy_seq: None,
        });
        p.validate().unwrap();
        p
    };

    let fam = build(true);
    let biz = build(false);

    // Owner: all known group caps + all content ops.
    let owner_caps = fam.effective_caps(&Subject::Account(owner));
    assert_eq!(owner_caps, GroupCaps::ALL_KNOWN);
    for op in [
        ContentOp::Create,
        ContentOp::Update,
        ContentOp::Delete,
        ContentOp::Annotate,
    ] {
        assert!(fam.allows_content(
            &Subject::Account(owner),
            &content_kind(ContentType::Mail),
            op,
            false
        ));
    }

    // Admin: all except role.define and space.close; all content ops.
    let admin_caps = fam.effective_caps(&Subject::Account(admin));
    assert!(admin_caps.has(GroupCaps::MEMBER_ADD));
    assert!(admin_caps.has(GroupCaps::MEMBER_REMOVE));
    assert!(admin_caps.has(GroupCaps::ROLE_ASSIGN));
    assert!(!admin_caps.has(GroupCaps::ROLE_DEFINE));
    assert!(admin_caps.has(GroupCaps::RULE_HISTORY));
    assert!(admin_caps.has(GroupCaps::SPACE_SETTINGS));
    assert!(admin_caps.has(GroupCaps::SPACE_MIGRATE));
    assert!(!admin_caps.has(GroupCaps::SPACE_CLOSE));
    assert!(admin_caps.has(GroupCaps::SHARE_OUTSIDE));
    for op in [
        ContentOp::Create,
        ContentOp::Update,
        ContentOp::Delete,
        ContentOp::Annotate,
    ] {
        assert!(fam.allows_content(
            &Subject::Account(admin),
            &content_kind(ContentType::File),
            op,
            false
        ));
    }

    // Member (P1): share.outside always; member.add + member.remove iff members_manage == true.
    let fam_member = fam.effective_caps(&Subject::Account(member));
    assert!(fam_member.has(GroupCaps::SHARE_OUTSIDE));
    assert!(fam_member.has(GroupCaps::MEMBER_ADD));
    assert!(fam_member.has(GroupCaps::MEMBER_REMOVE));
    assert!(!fam_member.has(GroupCaps::ROLE_ASSIGN));
    assert!(!fam_member.has(GroupCaps::RULE_HISTORY));
    assert!(!fam_member.has(GroupCaps::SPACE_MIGRATE));

    let biz_member = biz.effective_caps(&Subject::Account(member));
    assert!(biz_member.has(GroupCaps::SHARE_OUTSIDE));
    assert!(!biz_member.has(GroupCaps::MEMBER_ADD));
    assert!(!biz_member.has(GroupCaps::MEMBER_REMOVE));

    // Member content: create, update.own, delete.own, annotate; NOT update.any / delete.any.
    assert!(fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Create,
        false
    ));
    assert!(fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Update,
        true
    ));
    assert!(!fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Update,
        false
    ));
    assert!(fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Delete,
        true
    ));
    assert!(!fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Delete,
        false
    ));
    assert!(fam.allows_content(
        &Subject::Account(member),
        &content_kind(ContentType::Chat),
        ContentOp::Annotate,
        false
    ));

    // Guest (P6): no group caps, no content ops (annotate off by default).
    assert_eq!(
        fam.effective_caps(&Subject::Account(guest)),
        GroupCaps::EMPTY
    );
    for op in [
        ContentOp::Create,
        ContentOp::Update,
        ContentOp::Delete,
        ContentOp::Annotate,
    ] {
        assert!(!fam.allows_content(
            &Subject::Account(guest),
            &content_kind(ContentType::Mail),
            op,
            true
        ));
    }
}

#[test]
fn diff_enforces_ceilings_and_owner_immutability() {
    let owner1 = acct(1);
    let owner2 = acct(2);
    let admin = acct(3);
    let member = acct(4);
    let guest = acct(5);

    let mut base = SpacePolicy::genesis(owner1, true, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::Account(owner2),
        role_id: ROLE_OWNER,
        expires_at: None,
        since_policy_seq: None,
    });
    base.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    base.assignments.push(Assignment {
        subject: Subject::Account(guest),
        role_id: ROLE_GUEST,
        expires_at: None,
        since_policy_seq: None,
    });
    base.validate().unwrap();
    let live_all = BTreeSet::from([owner1, owner2, admin, member, guest]);

    // 1. policy_seq must increment strictly by +1.
    let mut bad_seq = base.clone();
    bad_seq.policy_seq = 2;
    bad_seq.members_manage = false;
    assert_eq!(
        check_policy_diff(
            &base,
            &bad_seq,
            &Subject::Account(owner1),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // 2. No-op seq bump rejected.
    let mut noop = base.clone();
    noop.policy_seq = 1;
    assert_eq!(
        check_policy_diff(
            &base,
            &noop,
            &Subject::Account(owner1),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // 3. ROLE_OWNER is immutable even for an owner (stripping a cap or renaming).
    let mut edit_owner = base.clone();
    edit_owner.policy_seq = 1;
    edit_owner.roles[0].name = b"superowner".to_vec();
    assert_eq!(
        check_policy_diff(
            &base,
            &edit_owner,
            &Subject::Account(owner1),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::ImmutableOwnerRole
        ))
    );
    // Even adding an unknown bit to ROLE_OWNER is rejected as ImmutableOwnerRole.
    let mut edit_owner_unknown = base.clone();
    edit_owner_unknown.policy_seq = 1;
    edit_owner_unknown.roles[0].group_caps |= GroupCaps::from_bits(1 << 40);
    assert_eq!(
        check_policy_diff(
            &base,
            &edit_owner_unknown,
            &Subject::Account(owner1),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::ImmutableOwnerRole
        ))
    );

    // 4. Admin cannot define roles or toggle members_manage (lacks role.define).
    let mut toggle_mm = base.clone();
    toggle_mm.policy_seq = 1;
    toggle_mm.members_manage = false;
    assert_eq!(
        check_policy_diff(
            &base,
            &toggle_mm,
            &Subject::Account(admin),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::MissingCapability
        ))
    );
    // Owner CAN toggle members_manage, and member is recorded in demoted_or_removed_accounts.
    let mm_diff = check_policy_diff(
        &base,
        &toggle_mm,
        &Subject::Account(owner1),
        &live_all,
        &live_all,
    )
    .unwrap();
    assert!(mm_diff.demoted_or_removed_accounts.contains(&member));
    assert!(!mm_diff.demoted_or_removed_accounts.contains(&owner1));

    // 5. Admin cannot promote a member to owner (CeilingExceeded) or demote/remove an owner.
    let mut admin_promotes_owner = base.clone();
    admin_promotes_owner.policy_seq = 1;
    admin_promotes_owner.assignments.push(Assignment {
        subject: Subject::Account(member),
        role_id: ROLE_OWNER,
        expires_at: None,
        since_policy_seq: None,
    });
    assert_eq!(
        check_policy_diff(
            &base,
            &admin_promotes_owner,
            &Subject::Account(admin),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );

    let mut admin_demotes_owner = base.clone();
    admin_demotes_owner.policy_seq = 1;
    admin_demotes_owner.assignments[1].role_id = ROLE_ADMIN;
    assert_eq!(
        check_policy_diff(
            &base,
            &admin_demotes_owner,
            &Subject::Account(admin),
            &live_all,
            &live_all
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );

    let mut admin_removes_owner = base.clone();
    admin_removes_owner.policy_seq = 1;
    admin_removes_owner
        .assignments
        .retain(|a| a.subject != Subject::Account(owner2));
    let mut live_without_owner2 = live_all.clone();
    live_without_owner2.remove(&owner2);
    assert_eq!(
        check_policy_diff(
            &base,
            &admin_removes_owner,
            &Subject::Account(admin),
            &live_all,
            &live_without_owner2
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );

    // 6. P2 equal owners: owner1 CAN remove owner2 while owner1 remains; reported in removed_owners.
    let p2_diff = check_policy_diff(
        &base,
        &admin_removes_owner,
        &Subject::Account(owner1),
        &live_all,
        &live_without_owner2,
    )
    .unwrap();
    assert_eq!(p2_diff.removed_owners, vec![owner2]);
    assert!(p2_diff.demoted_or_removed_accounts.contains(&owner2));

    // 7. Admin CAN demote a member to guest and promote a guest to admin.
    let mut admin_demotes_member = base.clone();
    admin_demotes_member.policy_seq = 1;
    admin_demotes_member.assignments.push(Assignment {
        subject: Subject::Account(member),
        role_id: ROLE_GUEST,
        expires_at: None,
        since_policy_seq: None,
    });
    let demote_diff = check_policy_diff(
        &base,
        &admin_demotes_member,
        &Subject::Account(admin),
        &live_all,
        &live_all,
    )
    .unwrap();
    assert!(demote_diff.demoted_or_removed_accounts.contains(&member));
    assert_eq!(
        demote_diff.role_changes,
        vec![(Subject::Account(member), ROLE_GUEST)]
    );

    // 8. Member with members_manage=true can remove guest (guest <= member) but NOT admin.
    let mut member_removes_guest = base.clone();
    member_removes_guest.policy_seq = 1;
    member_removes_guest
        .assignments
        .retain(|a| a.subject != Subject::Account(guest));
    let mut live_without_guest = live_all.clone();
    live_without_guest.remove(&guest);
    let rm_guest = check_policy_diff(
        &base,
        &member_removes_guest,
        &Subject::Account(member),
        &live_all,
        &live_without_guest,
    )
    .unwrap();
    assert_eq!(rm_guest.removed_subjects, vec![Subject::Account(guest)]);

    let mut member_removes_admin = base.clone();
    member_removes_admin.policy_seq = 1;
    member_removes_admin
        .assignments
        .retain(|a| a.subject != Subject::Account(admin));
    let mut live_without_admin = live_all.clone();
    live_without_admin.remove(&admin);
    assert_eq!(
        check_policy_diff(
            &base,
            &member_removes_admin,
            &Subject::Account(member),
            &live_all,
            &live_without_admin
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::CeilingExceeded
        ))
    );

    // 9. P6: owner with role.define can grant annotate to guest.
    let mut grant_annotate = base.clone();
    grant_annotate.policy_seq = 1;
    grant_annotate
        .roles
        .iter_mut()
        .find(|r| r.role_id == ROLE_GUEST)
        .unwrap()
        .content[0]
        .ops = ContentOps::ANNOTATE;
    check_policy_diff(
        &base,
        &grant_annotate,
        &Subject::Account(owner1),
        &live_all,
        &live_all,
    )
    .unwrap();
    assert!(grant_annotate.allows_content(
        &Subject::Account(guest),
        &content_kind(ContentType::Mail),
        ContentOp::Annotate,
        false
    ));
}

#[test]
fn diff_rejects_adding_tenant_anchor_by_non_owner_or_without_settings() {
    let owner = acct(1);
    let admin = acct(2);
    let member = acct(3);
    let custom_no_settings = acct(4);

    let mut family = SpacePolicy::genesis(owner, true, None).unwrap();
    family.roles.push(RoleDef {
        role_id: 10,
        name: b"role-editor-no-settings".to_vec(),
        group_caps: GroupCaps::ROLE_DEFINE | GroupCaps::ROLE_ASSIGN,
        content: vec![ContentRule {
            kind: Vec::new(),
            ops: ContentOps::ALL_KNOWN,
        }],
    });
    family.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    family.assignments.push(Assignment {
        subject: Subject::Account(custom_no_settings),
        role_id: 10,
        expires_at: None,
        since_policy_seq: None,
    });
    family.validate().unwrap();
    let live = BTreeSet::from([owner, admin, member, custom_no_settings]);

    let mut with_anchor = family.clone();
    with_anchor.policy_seq = 1;
    with_anchor.tenant = Some(sample_tenant());
    with_anchor.validate().unwrap();

    // Rejected for member, admin, custom role without space.settings, AND owner (I3:
    // family spaces cannot gain a TenantAnchor via an ordinary policy diff).
    for actor in [member, admin, custom_no_settings, owner] {
        assert_eq!(
            check_policy_diff(
                &family,
                &with_anchor,
                &Subject::Account(actor),
                &live,
                &live
            ),
            Err(CoreError::PermissionDenied(
                PermissionReason::InvalidPolicyDiff
            ))
        );
    }

    // Modifying or removing an existing TenantAnchor in a business space is also rejected
    // (must go through chained TenantAnchorRotation in T3a).
    let business = SpacePolicy::genesis(owner, false, Some(sample_tenant())).unwrap();
    let owner_only = BTreeSet::from([owner]);
    let mut rotated_directly = business.clone();
    rotated_directly.policy_seq = 1;
    rotated_directly.tenant.as_mut().unwrap().tenant_id = [0x88; 32];
    assert_eq!(
        check_policy_diff(
            &business,
            &rotated_directly,
            &Subject::Account(owner),
            &owner_only,
            &owner_only
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    let mut stripped_anchor = business.clone();
    stripped_anchor.policy_seq = 1;
    stripped_anchor.tenant = None;
    assert_eq!(
        check_policy_diff(
            &business,
            &stripped_anchor,
            &Subject::Account(owner),
            &owner_only,
            &owner_only
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
}

#[test]
fn last_owner_invariant_blocks_zero_owner_state() {
    let owner = acct(1);
    let admin = acct(2);
    let agent = dev(7);

    let mut base = SpacePolicy::genesis(owner, false, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    // Even if an agent device is assigned ROLE_OWNER with expiry, it does NOT satisfy the
    // account-based last-owner invariant.
    base.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: ROLE_OWNER,
        expires_at: Some(2_000_000_000),
        since_policy_seq: None,
    });
    base.validate().unwrap();

    // Demoting sole owner account -> LastOwnerProtected.
    let mut demoted = base.clone();
    demoted.policy_seq = 1;
    demoted.assignments[0].role_id = ROLE_ADMIN;
    assert_eq!(
        demoted.validate(),
        Err(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );
    let both_live = BTreeSet::from([owner, admin]);
    assert_eq!(
        check_policy_diff(
            &base,
            &demoted,
            &Subject::Account(owner),
            &both_live,
            &both_live
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );

    // Sole owner self-leaving -> LastOwnerProtected.
    let mut self_left = base.clone();
    self_left.policy_seq = 1;
    self_left
        .assignments
        .retain(|a| a.subject != Subject::Account(owner));
    assert_eq!(
        check_policy_diff(
            &base,
            &self_left,
            &Subject::Account(owner),
            &both_live,
            &BTreeSet::from([admin])
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::LastOwnerProtected
        ))
    );

    // Naming another owner in the same commit succeeds.
    let mut handoff = base.clone();
    handoff.policy_seq = 1;
    handoff.assignments[0].role_id = ROLE_ADMIN;
    handoff.assignments[1].role_id = ROLE_OWNER;
    let diff = check_policy_diff(
        &base,
        &handoff,
        &Subject::Account(owner),
        &both_live,
        &both_live,
    )
    .unwrap();
    assert_eq!(diff.removed_owners, vec![owner]);
    assert!(diff.demoted_or_removed_accounts.contains(&owner));
    assert!(!diff.demoted_or_removed_accounts.contains(&admin));
}

#[test]
fn agent_device_requires_expiry_and_does_not_inherit_account_role() {
    let owner = acct(1);
    let agent = dev(0xA1);
    let unassigned_agent = dev(0xA2);

    let mut policy = SpacePolicy::genesis(owner, true, None).unwrap();
    policy.roles.push(RoleDef {
        role_id: 20,
        name: b"mail-annotator".to_vec(),
        group_caps: GroupCaps::EMPTY,
        content: vec![ContentRule {
            kind: content_kind(ContentType::Mail).to_vec(),
            ops: ContentOps::ANNOTATE,
        }],
    });

    // Missing expires_at on AgentDevice rejected with AgentExpiryRequired.
    let mut no_expiry = policy.clone();
    no_expiry.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: 20,
        expires_at: None,
        since_policy_seq: None,
    });
    assert_eq!(
        no_expiry.validate(),
        Err(CoreError::PermissionDenied(
            PermissionReason::AgentExpiryRequired
        ))
    );

    // Adding an AgentDevice with expiry succeeds and is strictly scoped to its own role.
    let mut with_agent = policy.clone();
    with_agent.policy_seq = 1;
    with_agent.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: 20,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    let owner_live = BTreeSet::from([owner]);
    check_policy_diff(
        &policy,
        &with_agent,
        &Subject::Account(owner),
        &owner_live,
        &owner_live,
    )
    .unwrap();

    // Agent does NOT inherit owner's capabilities or default_role (ROLE_MEMBER).
    assert_eq!(
        with_agent.effective_caps(&Subject::AgentDevice(agent)),
        GroupCaps::EMPTY
    );
    assert!(with_agent.allows_content(
        &Subject::AgentDevice(agent),
        &content_kind(ContentType::Mail),
        ContentOp::Annotate,
        false
    ));
    assert!(!with_agent.allows_content(
        &Subject::AgentDevice(agent),
        &content_kind(ContentType::Mail),
        ContentOp::Create,
        true
    ));
    assert!(!with_agent.allows_content(
        &Subject::AgentDevice(agent),
        &content_kind(ContentType::Chat),
        ContentOp::Annotate,
        false
    ));

    // An unassigned AgentDevice gets ZERO capabilities (does not fall back to default_role).
    assert_eq!(
        with_agent.effective_caps(&Subject::AgentDevice(unassigned_agent)),
        GroupCaps::EMPTY
    );
    assert!(!with_agent.allows_content(
        &Subject::AgentDevice(unassigned_agent),
        &content_kind(ContentType::Mail),
        ContentOp::Create,
        true
    ));
}

#[test]
fn subspace_copy_resets_seq_and_pending() {
    let parent_owner = acct(1);
    let sub_creator = acct(2);
    let member = acct(3);
    let agent = dev(4);

    let mut parent = SpacePolicy::genesis(parent_owner, false, Some(sample_tenant())).unwrap();
    parent.policy_seq = 42;
    parent.auto_promote = true;
    parent.roles.push(RoleDef {
        role_id: 15,
        name: b"custom-auditor".to_vec(),
        group_caps: GroupCaps::from_bits(1 << 50),
        content: vec![ContentRule {
            kind: content_kind(ContentType::Mail).to_vec(),
            ops: ContentOps::ANNOTATE | ContentOps::from_bits(1 << 6),
        }],
    });
    parent.assignments[0].since_policy_seq = Some(0);
    parent.assignments.push(Assignment {
        subject: Subject::Account(sub_creator),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: Some(7),
    });
    parent.assignments.push(Assignment {
        subject: Subject::Account(member),
        role_id: ROLE_MEMBER,
        expires_at: None,
        since_policy_seq: Some(12),
    });
    parent.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: 15,
        expires_at: Some(2_000_000_000),
        since_policy_seq: None,
    });
    parent.pending = Some(PendingTakeover {
        kind: TakeoverKind::TenantAppointment,
        target: acct(9),
        role_id: ROLE_ADMIN,
        policy_seq: 42,
        log_hash: Some([0x55; 32]),
    });
    parent.validate().unwrap();

    let sub = parent.copy_for_subspace(sub_creator, 0).unwrap();
    assert_eq!(sub.policy_seq, 0);
    assert_eq!(sub.pending, None);
    assert_eq!(sub.roles, parent.roles);
    assert_eq!(sub.default_role, parent.default_role);
    assert_eq!(sub.members_manage, parent.members_manage);
    assert_eq!(sub.auto_promote, parent.auto_promote);
    assert_eq!(sub.tenant, parent.tenant);
    // Creator holds ROLE_OWNER in the new sub-space; C1: parent members and agents are NOT
    // copied as dormant assignments (other people get assignments only when added).
    assert_eq!(sub.assignments.len(), 1);
    assert_eq!(
        sub.assignment(&Subject::Account(sub_creator))
            .unwrap()
            .role_id,
        ROLE_OWNER
    );
    assert_eq!(
        sub.assignment(&Subject::Account(sub_creator))
            .unwrap()
            .since_policy_seq,
        Some(0)
    );
    assert!(sub.assignment(&Subject::Account(parent_owner)).is_none());
    assert!(sub.assignment(&Subject::Account(member)).is_none());
    assert!(sub.assignment(&Subject::AgentDevice(agent)).is_none());

    // Non-auto_promote parent clears since_policy_seq on sub-space copy and inserts ONLY creator as owner.
    let fam_parent = SpacePolicy::genesis(parent_owner, true, None).unwrap();
    let fam_sub = fam_parent.copy_for_subspace(acct(8), 0).unwrap();
    assert_eq!(fam_sub.policy_seq, 0);
    assert_eq!(fam_sub.pending, None);
    assert_eq!(fam_sub.assignments.len(), 1);
    assert_eq!(
        fam_sub
            .assignment(&Subject::Account(acct(8)))
            .unwrap()
            .role_id,
        ROLE_OWNER
    );
    assert_eq!(
        fam_sub
            .assignment(&Subject::Account(acct(8)))
            .unwrap()
            .since_policy_seq,
        None
    );
}

#[test]
fn auto_promote_completeness_and_since_policy_seq_immutability() {
    let owner = acct(1);
    let member = acct(2);
    let joiner = acct(3);
    let base = SpacePolicy::genesis(owner, false, None).unwrap();
    let live = BTreeSet::from([owner, member]);

    // Turning auto_promote on without listing every live account with since_policy_seq fails.
    let mut incomplete = base.clone();
    incomplete.policy_seq = 1;
    incomplete.auto_promote = true;
    incomplete.assignments[0].since_policy_seq = Some(1);
    assert_eq!(
        check_policy_diff(&base, &incomplete, &Subject::Account(owner), &live, &live),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Turning auto_promote on with a backdated since_policy_seq (!= new.policy_seq) fails (I4).
    let mut backdated_enable = incomplete.clone();
    backdated_enable.assignments.push(Assignment {
        subject: Subject::Account(member),
        role_id: ROLE_MEMBER,
        expires_at: None,
        since_policy_seq: Some(0),
    });
    assert_eq!(
        check_policy_diff(
            &base,
            &backdated_enable,
            &Subject::Account(owner),
            &live,
            &live
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Turning auto_promote on with all live accounts stamped at new.policy_seq (1) succeeds.
    let mut complete = incomplete.clone();
    complete.assignments.push(Assignment {
        subject: Subject::Account(member),
        role_id: ROLE_MEMBER,
        expires_at: None,
        since_policy_seq: Some(1),
    });
    check_policy_diff(&base, &complete, &Subject::Account(owner), &live, &live).unwrap();

    // Tampering with an existing since_policy_seq after auto_promote is on is rejected.
    let mut forged_since = complete.clone();
    forged_since.policy_seq = 2;
    forged_since.assignments[1].since_policy_seq = Some(0);
    assert_eq!(
        check_policy_diff(
            &complete,
            &forged_since,
            &Subject::Account(owner),
            &live,
            &live
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Adding a new joiner while auto_promote is on rejects backdated since_policy_seq != new.policy_seq (I4).
    let live_with_joiner = BTreeSet::from([owner, member, joiner]);
    let mut backdated_join = complete.clone();
    backdated_join.policy_seq = 2;
    backdated_join.assignments.push(Assignment {
        subject: Subject::Account(joiner),
        role_id: ROLE_MEMBER,
        expires_at: None,
        since_policy_seq: Some(0),
    });
    assert_eq!(
        check_policy_diff(
            &complete,
            &backdated_join,
            &Subject::Account(owner),
            &live,
            &live_with_joiner
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Stamping the new joiner at new.policy_seq (2) succeeds.
    let mut valid_join = backdated_join.clone();
    valid_join.assignments.last_mut().unwrap().since_policy_seq = Some(2);
    check_policy_diff(
        &complete,
        &valid_join,
        &Subject::Account(owner),
        &live,
        &live_with_joiner,
    )
    .unwrap();
}

#[test]
fn diff_reports_removed_default_role_member_without_explicit_assignment() {
    // I1: a default-role member has no row in SpacePolicy.assignments, yet removing them
    // (present in pre_live, absent from post_live) must report them in demoted_or_removed_accounts.
    let owner = acct(1);
    let default_member = acct(2);
    let base = SpacePolicy::genesis(owner, true, None).unwrap();
    let pre_live = BTreeSet::from([owner, default_member]);
    let post_live = BTreeSet::from([owner]);

    let mut next = base.clone();
    next.policy_seq = 1;
    next.members_manage = false;
    let diff = check_policy_diff(
        &base,
        &next,
        &Subject::Account(owner),
        &pre_live,
        &post_live,
    )
    .unwrap();
    assert_eq!(
        diff.demoted_or_removed_accounts,
        BTreeSet::from([default_member])
    );
    assert_eq!(
        diff.demoted_or_removed_subjects,
        BTreeSet::from([Subject::Account(default_member)])
    );
}

#[test]
fn dormant_account_rejoin_under_auto_promote_stamps_counter_and_unblocks_edits() {
    // I2 regression: dormant account has no leaves when auto_promote is turned on (so it
    // retains since_policy_seq = None). When it later rejoins, stamping since_policy_seq =
    // new.policy_seq succeeds and subsequent policy changes continue to pass.
    let owner = acct(1);
    let dormant_admin = acct(2);

    let mut base = SpacePolicy::genesis(owner, false, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::Account(dormant_admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    base.validate().unwrap();

    // Step 1: enable auto_promote while dormant_admin is offline (not in live set).
    let live_only_owner = BTreeSet::from([owner]);
    let mut enabled = base.clone();
    enabled.policy_seq = 1;
    enabled.auto_promote = true;
    enabled.assignments[0].since_policy_seq = Some(1);
    // dormant_admin stays None while dormant.
    check_policy_diff(
        &base,
        &enabled,
        &Subject::Account(owner),
        &live_only_owner,
        &live_only_owner,
    )
    .unwrap();

    // Step 2: dormant_admin rejoins -> keeping None or backdating to 0 is rejected (I2).
    let live_both = BTreeSet::from([owner, dormant_admin]);
    let mut bad_rejoin_none = enabled.clone();
    bad_rejoin_none.policy_seq = 2;
    bad_rejoin_none.members_manage = true;
    assert_eq!(
        check_policy_diff(
            &enabled,
            &bad_rejoin_none,
            &Subject::Account(owner),
            &live_only_owner,
            &live_both,
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    let mut bad_rejoin_backdated = enabled.clone();
    bad_rejoin_backdated.policy_seq = 2;
    bad_rejoin_backdated.assignments[1].since_policy_seq = Some(1);
    assert_eq!(
        check_policy_diff(
            &enabled,
            &bad_rejoin_backdated,
            &Subject::Account(owner),
            &live_only_owner,
            &live_both,
        ),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // Step 3: dormant_admin rejoins with since_policy_seq = Some(new.policy_seq) (2) -> succeeds.
    let mut rejoined = enabled.clone();
    rejoined.policy_seq = 2;
    rejoined.assignments[1].since_policy_seq = Some(2);
    check_policy_diff(
        &enabled,
        &rejoined,
        &Subject::Account(owner),
        &live_only_owner,
        &live_both,
    )
    .unwrap();

    // Step 4: later ordinary policy change succeeds cleanly.
    let mut later_edit = rejoined.clone();
    later_edit.policy_seq = 3;
    later_edit.members_manage = true;
    check_policy_diff(
        &rejoined,
        &later_edit,
        &Subject::Account(owner),
        &live_both,
        &live_both,
    )
    .unwrap();
}

#[test]
fn validate_rejects_invalid_since_policy_seq() {
    // M1: reject since_policy_seq when auto_promote == false, on AgentDevice, or > policy_seq.
    let owner = acct(1);
    let agent = dev(9);

    // 1. since_policy_seq set while auto_promote == false -> InvalidPolicyDiff.
    let mut off_with_since = SpacePolicy::genesis(owner, false, None).unwrap();
    off_with_since.policy_seq = 2;
    off_with_since.assignments[0].since_policy_seq = Some(1);
    assert_eq!(
        off_with_since.validate(),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
    let wire = off_with_since.tls_serialize_detached().unwrap();
    assert_eq!(
        SpacePolicy::decode(&wire),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // 2. since_policy_seq set on AgentDevice even when auto_promote == true -> InvalidPolicyDiff.
    let mut agent_with_since = SpacePolicy::genesis(owner, false, None).unwrap();
    agent_with_since.policy_seq = 2;
    agent_with_since.auto_promote = true;
    agent_with_since.assignments[0].since_policy_seq = Some(1);
    agent_with_since.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: ROLE_GUEST,
        expires_at: Some(2_000_000_000),
        since_policy_seq: Some(2),
    });
    assert_eq!(
        agent_with_since.validate(),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );

    // 3. since_policy_seq > policy_seq -> InvalidPolicyDiff.
    let mut future_since = SpacePolicy::genesis(owner, false, None).unwrap();
    future_since.policy_seq = 2;
    future_since.auto_promote = true;
    future_since.assignments[0].since_policy_seq = Some(3);
    assert_eq!(
        future_since.validate(),
        Err(CoreError::PermissionDenied(
            PermissionReason::InvalidPolicyDiff
        ))
    );
}

#[test]
fn diff_reports_removed_and_demoted_agent_devices() {
    // M5: agent devices removed/expired-out or demoted appear in demoted_or_removed_subjects.
    let owner = acct(1);
    let agent1 = dev(0xA1);
    let agent2 = dev(0xA2);
    let owner_live = BTreeSet::from([owner]);

    let mut base = SpacePolicy::genesis(owner, false, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent1),
        role_id: ROLE_ADMIN,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    base.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent2),
        role_id: ROLE_ADMIN,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    base.validate().unwrap();

    // Remove/expire-out agent1 and demote agent2 to guest.
    let mut next = base.clone();
    next.policy_seq = 1;
    next.assignments
        .retain(|a| a.subject != Subject::AgentDevice(agent1));
    next.assignments
        .iter_mut()
        .find(|a| a.subject == Subject::AgentDevice(agent2))
        .unwrap()
        .role_id = ROLE_GUEST;
    let diff = check_policy_diff(
        &base,
        &next,
        &Subject::Account(owner),
        &owner_live,
        &owner_live,
    )
    .unwrap();
    assert_eq!(diff.demoted_or_removed_accounts, BTreeSet::new());
    assert_eq!(
        diff.demoted_or_removed_subjects,
        BTreeSet::from([Subject::AgentDevice(agent1), Subject::AgentDevice(agent2)])
    );
}

#[test]
fn dormant_untouched_account_not_reported_on_unrelated_policy_change() {
    // R2: an already-dormant account whose assignment is unchanged must NOT be reported in
    // demoted_or_removed_accounts / demoted_or_removed_subjects on unrelated policy diffs;
    // only leaving pre_live, losing its explicit assignment, or losing capabilities reports it.
    let owner = acct(1);
    let dormant_admin = acct(2);
    let new_guest = acct(3);
    let owner_live = BTreeSet::from([owner]);

    let mut base = SpacePolicy::genesis(owner, false, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::Account(dormant_admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    base.validate().unwrap();

    // 1. Unrelated policy change (enabling auto_promote) while dormant_admin is untouched
    //    -> exact empty set (neither dormant_admin nor owner reported).
    let mut enabled = base.clone();
    enabled.policy_seq = 1;
    enabled.auto_promote = true;
    enabled.assignments[0].since_policy_seq = Some(1);
    let diff = check_policy_diff(
        &base,
        &enabled,
        &Subject::Account(owner),
        &owner_live,
        &owner_live,
    )
    .unwrap();
    assert_eq!(diff.demoted_or_removed_accounts, BTreeSet::new());
    assert_eq!(diff.demoted_or_removed_subjects, BTreeSet::new());

    // 2. Adding a brand-new guest while dormant_admin stays untouched -> exact empty set.
    let mut with_guest = enabled.clone();
    with_guest.policy_seq = 2;
    with_guest.assignments.push(Assignment {
        subject: Subject::Account(new_guest),
        role_id: ROLE_GUEST,
        expires_at: None,
        since_policy_seq: Some(2),
    });
    let live_with_guest = BTreeSet::from([owner, new_guest]);
    let diff_join = check_policy_diff(
        &enabled,
        &with_guest,
        &Subject::Account(owner),
        &owner_live,
        &live_with_guest,
    )
    .unwrap();
    assert_eq!(diff_join.demoted_or_removed_accounts, BTreeSet::new());
    assert_eq!(diff_join.demoted_or_removed_subjects, BTreeSet::new());

    // 3. Explicitly removing dormant_admin's assignment -> reports ONLY dormant_admin.
    let mut removed_dormant = with_guest.clone();
    removed_dormant.policy_seq = 3;
    removed_dormant
        .assignments
        .retain(|a| a.subject != Subject::Account(dormant_admin));
    let diff_rm = check_policy_diff(
        &with_guest,
        &removed_dormant,
        &Subject::Account(owner),
        &live_with_guest,
        &live_with_guest,
    )
    .unwrap();
    assert_eq!(
        diff_rm.demoted_or_removed_accounts,
        BTreeSet::from([dormant_admin])
    );
    assert_eq!(
        diff_rm.demoted_or_removed_subjects,
        BTreeSet::from([Subject::Account(dormant_admin)])
    );
}

#[test]
fn dormant_admin_demoted_to_guest_and_dormant_member_removed_report_exact_sets() {
    // #37 final review m1: verify exact demoted_or_removed_accounts / subjects sets for
    // (1) a dormant admin changed to guest (exercises capability-loss path on non-live
    //     explicit assignment), and
    // (2) a dormant member (explicit ROLE_MEMBER == default_role entry) whose assignment is
    //     removed while not live (exercises removed_dormant_entry path, where capability
    //     comparison alone would see ROLE_MEMBER -> default ROLE_MEMBER and miss it).
    let owner = acct(1);
    let dormant_admin = acct(2);
    let dormant_member = acct(3);
    let live_only_owner = BTreeSet::from([owner]);

    let mut base = SpacePolicy::genesis(owner, false, None).unwrap();
    base.assignments.push(Assignment {
        subject: Subject::Account(dormant_admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    base.assignments.push(Assignment {
        subject: Subject::Account(dormant_member),
        role_id: ROLE_MEMBER,
        expires_at: None,
        since_policy_seq: None,
    });
    base.validate().unwrap();

    // 1. Dormant admin changed to guest while offline -> exact set {dormant_admin}.
    let mut demoted_admin = base.clone();
    demoted_admin.policy_seq = 1;
    demoted_admin
        .assignments
        .iter_mut()
        .find(|a| a.subject == Subject::Account(dormant_admin))
        .unwrap()
        .role_id = ROLE_GUEST;
    let diff1 = check_policy_diff(
        &base,
        &demoted_admin,
        &Subject::Account(owner),
        &live_only_owner,
        &live_only_owner,
    )
    .unwrap();
    assert_eq!(
        diff1.demoted_or_removed_accounts,
        BTreeSet::from([dormant_admin])
    );
    assert_eq!(
        diff1.demoted_or_removed_subjects,
        BTreeSet::from([Subject::Account(dormant_admin)])
    );

    // 2. Dormant member (holding explicit ROLE_MEMBER == default_role) removed while offline
    //    -> exact set {dormant_member} (caught specifically by removed_dormant_entry).
    let mut removed_member = demoted_admin.clone();
    removed_member.policy_seq = 2;
    removed_member
        .assignments
        .retain(|a| a.subject != Subject::Account(dormant_member));
    let diff2 = check_policy_diff(
        &demoted_admin,
        &removed_member,
        &Subject::Account(owner),
        &live_only_owner,
        &live_only_owner,
    )
    .unwrap();
    assert_eq!(
        diff2.demoted_or_removed_accounts,
        BTreeSet::from([dormant_member])
    );
    assert_eq!(
        diff2.demoted_or_removed_subjects,
        BTreeSet::from([Subject::Account(dormant_member)])
    );
}
