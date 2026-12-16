//! A space's claim must not decide about this device's account group.
use super::{attacks::restart, *};
use crate::authorship::SpaceMembershipInterval;
use crate::history::{
    bridge::{Lineage, LineageFields},
    unwrap_chain, WrapVerification,
};
use crate::space::{LINEAGE, RULE};

/// A space whose Lineage names `claimed`, directly or one hop deeper, with
/// `package` invited. Every other field is made up: the ID is all it takes.
fn claiming(
    claimed: SpaceId,
    deeper: bool,
    by: &Actor,
    package: &KeyPackage,
) -> (MlsGroup, Vec<u8>) {
    let fields = |old_space| LineageFields {
        old_space,
        old_last_epoch: 0,
        old_suite: u16::from(crate::GOTTHARD_SUITE),
        old_protocol_version: crate::PROTOCOL_VERSION,
        old_epoch_authenticator: [0; 32],
        old_key_commitment: [0; 32],
        lineage_root: [0; 32],
        lineage_count: 0,
        held_root: [0; 32],
        author_table_hash: [0; 32],
    };
    let mut body = Lineage {
        fields: fields(claimed),
        prev_lineage: None,
    }
    .encode()
    .unwrap();
    if deeper {
        body = Lineage {
            fields: fields(SpaceId([205; 32])),
            prev_lineage: Some(&body),
        }
        .encode()
        .unwrap();
    }
    let extensions = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(RULE),
                ExtensionType::Unknown(LINEAGE),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(RULE, UnknownExtension(vec![1])),
        Extension::Unknown(LINEAGE, UnknownExtension(body)),
    ])
    .unwrap();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(crate::GOTTHARD_SUITE)
        .capabilities(crate::space::capabilities())
        .use_ratchet_tree_extension(true)
        .with_group_context_extensions(extensions)
        .build();
    let mut group = MlsGroup::new_with_group_id(
        &by.p,
        by.device.signer(),
        &config,
        GroupId::from_slice(&SpaceId::random(by.p.rand()).unwrap().0),
        by.device.credential_with_key(),
    )
    .unwrap();
    let (_, welcome, _) = group
        .add_members(&by.p, by.device.signer(), std::slice::from_ref(package))
        .unwrap();
    group.merge_pending_commit(&by.p).unwrap();
    (group, encode(&welcome).unwrap())
}

/// Admit a space without [`Space::join`], as an earlier version could have.
fn already_joined(welcome: &[u8], by: &Actor) -> Space {
    let (staged, package) =
        crate::wire::stage_welcome(&by.p, welcome, crate::MAX_GROUP_LEAVES).unwrap();
    let group = staged.into_group(&by.p).unwrap();
    package.consume();
    wrap(group, by)
}

fn directory(people: [(&Actor, &mut Account); 2]) -> BTreeMap<AccountId, RosterView> {
    people
        .into_iter()
        .map(|(actor, account)| (actor.device.account, account.roster().clone()))
        .collect()
}

/// Archive entries and the account's own wraps go through separate gates.
/// Each one must hold without help from the other.
fn check_account_history(archive: bool, deeper: bool) {
    let (l, mut la) = person(63);
    let (m, _) = person(64);
    // The account moves to epoch 1 and wraps its own older key.
    let update = la.self_update(&l.p, NOW).unwrap();
    let key = HistoryKey::from_bytes(SpaceId([9; 32]), 0, [7; 32]);
    let entry = la.seal_archive(&l.p, &key, b"info").unwrap();

    let package = l.device.key_package(&l.p).unwrap();
    let (_, welcome) = claiming(la.id(), deeper, &m, &package);
    let space = already_joined(&welcome, &l);
    la.lineage
        .lock()
        .unwrap()
        .observe_content_group(space.mls_group())
        .unwrap();

    let check = |account: &mut Account, space: &Space, p: &Provider| {
        if archive {
            let opened = account.open_archive(
                &entry,
                l.device.account,
                entry.account_epoch,
                entry.space,
                entry.space_epoch,
                NOW,
                p.crypto(),
                &mut VecSink::default(),
            );
            assert_eq!(opened.map(|(_, info)| info), Ok(b"info".to_vec()));
            return;
        }
        let authority = account.content_read_authority([space]).unwrap();
        let membership = [SpaceMembershipInterval {
            space: account.id(),
            account: l.device.account,
            first_epoch: 0,
            last_epoch: account.epoch(),
        }];
        let newest = account.current_history_key().unwrap().clone();
        let keys = unwrap_chain(
            &newest,
            std::slice::from_ref(&update.history_wrap),
            0,
            p.crypto(),
            &mut WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: account.roster(),
                    membership: &membership,
                }
                .for_content(authority),
                now: NOW,
                sink: &mut VecSink::default(),
            },
        );
        assert_eq!(keys.map(|k| k.len()), Ok(2));
    };
    // The restart comes first, so that it starts from the untouched table.
    let (mut restored, spaces, p) = restart(&la, &l.p, &l.device, &[&space]).unwrap();
    check(&mut restored, &spaces[&space.id()], &p);
    check(&mut la, &space, &l.p);
}

#[test]
fn a_joined_claim_does_not_close_the_account_archive() {
    check_account_history(true, false);
    check_account_history(true, true);
}

#[test]
fn a_joined_claim_does_not_close_older_account_keys() {
    check_account_history(false, false);
    check_account_history(false, true);
}

#[test]
fn an_invitation_claiming_the_account_group_is_refused() {
    for deeper in [false, true] {
        let (l, mut la) = person(63);
        let (m, mut ma) = person(64);
        let mut dir = directory([(&l, &mut la), (&m, &mut ma)]);
        let package = l.device.key_package(&l.p).unwrap();
        let (group, welcome) = claiming(la.id(), deeper, &m, &package);
        assert_eq!(
            Space::join(&l.p, &l.device, &welcome, &mut dir, NOW).err(),
            Some(CoreError::SuccessorForkDetected)
        );
        assert!(MlsGroup::load(l.p.storage(), group.group_id())
            .unwrap()
            .is_none());
        // The same KeyPackage still admits an honest invitation, whose claim
        // names a group this device does not know.
        let (_, honest) = claiming(SpaceId([206; 32]), deeper, &m, &package);
        Space::join(&l.p, &l.device, &honest, &mut dir, NOW).unwrap();
    }
}

#[test]
fn an_external_rejoin_claiming_the_account_group_is_refused() {
    for (deeper, recovery) in [(false, false), (true, false), (false, true), (true, true)] {
        let (l, mut la) = person(63);
        let (m, mut ma) = person(64);
        let mut dir = directory([(&l, &mut la), (&m, &mut ma)]);
        let package = l.device.key_package(&l.p).unwrap();
        let mut rejoin = |claimed| {
            let (group, _) = claiming(claimed, deeper, &m, &package);
            let info = group
                .export_group_info(m.p.crypto(), m.device.signer(), true)
                .unwrap();
            let info = encode(&info).unwrap();
            let id = SpaceId::from_group_id(group.group_id()).unwrap();
            let epoch = group.epoch().as_u64();
            let joined = if recovery {
                Space::rejoin_external_for_recovery(
                    &l.p, &l.device, &info, id, epoch, &mut dir, NOW,
                )
            } else {
                Space::rejoin_external(&l.p, &l.device, &info, &mut dir, NOW)
            };
            let stored = MlsGroup::load(l.p.storage(), group.group_id())
                .unwrap()
                .is_some();
            (joined.map(|_| ()), stored)
        };
        assert_eq!(
            rejoin(la.id()),
            (Err(CoreError::SuccessorForkDetected), false)
        );
        assert_eq!(rejoin(SpaceId([206; 32])), (Ok(()), true));
    }
}
