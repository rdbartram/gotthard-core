use gotthard_core::{
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{ArchiveEntry, HistoryKey},
    recovery::{
        complete_recovery, complete_recovery_with_events, observe_recovery, open_history_seal,
        open_immediate_seal, seal_account_for_recovery, start_recovery, ImmediateOpened,
        IndexCommitment, RecoverySeal, SealKind, ESCROW_SHARE_LEN, MAX_RECOVERY_SPACE_GROUP_INFOS,
    },
    roster::{
        RosterChange, RosterView, SignedRoster, SignerKind, NEW_DEVICE_COOL_OFF_SECS,
        RECOVERY_DELAY_SECS,
    },
    space::{HistoryAccess, Space, SpaceRule},
    store::StateStore,
    AccountId, AdmissionReason, CoreError, SecurityEvent, SpaceId, TimeSample, VecSink,
    FRESHNESS_WARN_SECS, MAX_HISTORY_WALK, PROTOCOL_VERSION,
};
use gotthard_testkit::{
    archive_blob_key, item_blob_key, recovery_history_seal_blob_key, recovery_seal_blob_key,
    sample, wrap_edge_prefix, DeliveryServer, HonestServer, InMemoryKeyStore, TestClient,
};
use openmls::prelude::{LeafNodeParameters, MlsGroup, MlsMessageBodyIn, MlsMessageIn};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use std::collections::BTreeMap;
use tls_codec::Serialize as _;

const ALLOW: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Allow,
};
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};

fn fetch_rosters(
    s: &mut dyn DeliveryServer,
    account: gotthard_core::AccountId,
) -> Vec<SignedRoster> {
    s.rosters(account)
        .iter()
        .map(|raw| decode_exact(raw).unwrap())
        .collect()
}

fn clocks(wall_secs: u64, mono_secs: u64, boot: u8) -> TimeSample {
    TimeSample {
        wall_secs,
        mono_secs,
        boot_id: [boot; 16],
    }
}

#[test]
fn recovery_with_code_alone_reads_first_epoch_item_in_personal_space() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;

    // Create a one-person space (epoch 0), advance to epoch 1, post an item, then advance 3 epochs.
    let space = alice.create_space(&mut server, ALLOW);
    alice.update_space(&mut server, space).unwrap();
    assert_eq!(alice.spaces[&space].epoch(), 1);
    let pt = b"epoch-1 personal item recovered from printed code alone";
    let item_id = alice.post_item(&mut server, space, pt);
    for _ in 0..3 {
        alice.update_space(&mut server, space).unwrap();
    }
    assert_eq!(alice.spaces[&space].epoch(), 4);
    let archive_raw = server
        .get_blob(&archive_blob_key(account, space, 4))
        .unwrap();
    let pre_loss_archive: ArchiveEntry = decode_exact(&archive_raw).unwrap();

    let checkpoint = alice.checkpoint_history(&mut server, sample(100)).unwrap();
    // Drop every client device Alice had. Only the printed recovery code remains.
    drop(alice);

    let t0 = 10_000;
    let t_done = sample(t0 + RECOVERY_DELAY_SECS);
    let (mut recovered, _new_code) =
        TestClient::recover(&mut server, &code, account, sample(t0), t_done).unwrap();

    // The tier yielded its account-epoch key. Until the sensitive backfill matures,
    // the archive still emits a hold and cannot supply space history.
    assert!(recovered
        .account
        .history()
        .get(recovered.account.id(), checkpoint)
        .is_some());
    assert!(!recovered.spaces.contains_key(&space));
    let mut sink = VecSink::default();
    assert_eq!(
        recovered
            .account
            .archives_to_rejoin(&[pre_loss_archive], t_done, recovered.p.crypto(), &mut sink)
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
    recovered.sync(&mut server, t_done).unwrap();
    assert!(!recovered.spaces.contains_key(&space));
    let mature = sample(t_done.wall_secs + RECOVERY_DELAY_SECS);
    recovered.sync(&mut server, mature).unwrap();
    assert_eq!(
        recovered.read_item(&mut server, space, item_id).unwrap(),
        pt
    );
}

#[test]
fn recovered_account_starts_fresh_clock_and_warns_after_window() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let space_id = alice.create_space(&mut server, ALLOW);
    let space_epoch = alice.spaces[&space_id].epoch();
    let space_gi = alice.spaces[&space_id]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    drop(alice);

    let start = clocks(1_000_000, 100, 2);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        2,
    );
    let (mut recovered, _) =
        TestClient::recover(&mut server, &code, account, start, complete).unwrap();
    let account_group = recovered.account.id();
    let mut dir = BTreeMap::from([(account, recovered.account.roster().clone())]);
    let (mut space, _) = Space::rejoin_external_for_recovery(
        &recovered.p,
        &recovered.device,
        &space_gi,
        space_id,
        space_epoch,
        &mut dir,
        complete,
    )
    .unwrap();
    let mut events = VecSink::default();

    // Wall time has already crossed the window. Same-boot elapsed credit is one second short.
    let early = clocks(
        complete.wall_secs + FRESHNESS_WARN_SECS + 100,
        complete.mono_secs + FRESHNESS_WARN_SECS - 1,
        2,
    );
    recovered.account.check_freshness(early, &mut events);
    space.check_freshness(early, &mut events);
    assert!(events.0.is_empty());

    let due = TimeSample {
        mono_secs: early.mono_secs + 1,
        ..early
    };
    recovered.account.check_freshness(due, &mut events);
    space.check_freshness(due, &mut events);
    assert_eq!(
        events.0,
        [account_group, space_id].map(|group| SecurityEvent::FreshnessWarning {
            group,
            last_commit_at: complete.wall_secs,
        })
    );
}

#[test]
fn recovered_device_is_added_to_shared_space_by_other_member() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(10));
    let alice_account = alice.device.account;

    let space = alice.create_space(&mut server, ALLOW);
    alice
        .add_person(&mut server, space, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(20)).unwrap();
    assert_eq!(alice.spaces[&space].epoch(), 1);

    let pt = b"shared space epoch-1 item";
    let item_id = alice.post_item(&mut server, space, pt);

    // Bob's local RosterView of Alice before recovery.
    let mut bob_view_of_alice = RosterView::from_chain(
        &fetch_rosters(&mut server, alice_account),
        sample(20),
        bob.p.crypto(),
    )
    .unwrap();

    // Alice loses her device and recovers after the full two-clock delay.
    let observed = alice.space_membership(space);
    drop(alice);
    let t0 = 10_000;
    let (mut recovered, _new_code) = TestClient::recover(
        &mut server,
        &code,
        alice_account,
        sample(t0),
        sample(t0 + RECOVERY_DELAY_SECS),
    )
    .unwrap();

    // Shared spaces are not rejoined via external commit; Bob's sync_person adds the recovered device.
    assert!(!recovered.spaces.contains_key(&space));

    // Bob observes Alice's recovery roster at t0, then waits the full two-clock delay.
    let latest_roster = fetch_rosters(&mut server, alice_account)
        .into_iter()
        .rev()
        .find(|r| r.signer_kind == SignerKind::Recovery)
        .unwrap();
    assert!(matches!(
        bob_view_of_alice
            .apply(latest_roster, sample(t0), bob.p.crypto())
            .unwrap(),
        RosterChange::PendingRecovery { .. }
    ));

    let t_done = sample(t0 + RECOVERY_DELAY_SECS);
    bob.sync_person(
        &mut server,
        space,
        alice_account,
        &mut bob_view_of_alice,
        t_done,
    )
    .unwrap();
    recovered.sync(&mut server, t_done).unwrap();

    let raw = server.get_blob(&item_blob_key(space, item_id)).unwrap();
    let item: gotthard_core::item::SealedItem = decode_exact(&raw).unwrap();
    assert_eq!(
        recovered.read_item(&mut server, space, item_id),
        Err(CoreError::AuthorUnknown)
    );
    assert_eq!(
        recovered.read_item_with_membership(&mut server, &item.trusted_ref(), &observed),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    assert!(recovered.spaces[&space]
        .member_devices()
        .contains(&recovered.device.id));
}

#[test]
fn indispensable_account_wrap_from_removed_signer_fails_closed() {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(10));
    // This archive needs epoch zero, which is no longer the epoch in the recovery seal.
    a.create_space(&mut server, ALLOW);
    a.add_own_device(&mut server, sample(20));
    let start = 50_000;
    let (mut recovered, _) = TestClient::recover(
        &mut server,
        &code,
        a.device.account,
        sample(start),
        sample(start + RECOVERY_DELAY_SECS),
    )
    .unwrap();
    assert!(recovered
        .account
        .history()
        .get(recovered.account.id(), 0)
        .is_none());
    assert!(recovered.spaces.is_empty());
    assert!(recovered
        .last_security_events
        .iter()
        .any(|e| matches!(e, SecurityEvent::RemovalSealMissing { .. })));
    recovered
        .sync(&mut server, sample(start + RECOVERY_DELAY_SECS))
        .unwrap();
    assert!(recovered
        .account
        .history()
        .get(recovered.account.id(), 0)
        .is_none());
}

#[test]
fn recovery_before_delay_is_refused() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);

    let t0 = 20_000;
    // 1 second early on both clocks -> refused with earliest wall-clock bound.
    let err = TestClient::recover(
        &mut server,
        &code,
        account,
        sample(t0),
        sample(t0 + RECOVERY_DELAY_SECS - 1),
    )
    .err()
    .expect("recovery before delay must fail");
    assert_eq!(
        err,
        CoreError::RecoveryNotYetEffective {
            at: t0 + RECOVERY_DELAY_SECS
        }
    );

    // Wall-clock jump alone without elapsed monotonic time (A2) is also refused.
    let mut server2 = HonestServer::default();
    let (alice2, code2) = TestClient::first_device(&mut server2, sample(10));
    let account2 = alice2.device.account;
    drop(alice2);

    let err_jump = TestClient::recover(
        &mut server2,
        &code2,
        account2,
        clocks(t0, 0, 1),
        clocks(t0 + RECOVERY_DELAY_SECS, 10, 1),
    )
    .err()
    .expect("wall-clock jump alone must not complete recovery");
    assert_eq!(
        err_jump,
        CoreError::RecoveryNotYetEffective {
            at: t0 + RECOVERY_DELAY_SECS
        }
    );
}

#[test]
fn recovery_with_wrong_code_fails_with_key_mismatch() {
    let mut server = HonestServer::default();
    let (alice, _real_code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let p_wrong = Provider::new().unwrap();
    let (wrong_code, _) = generate_recovery_key(&p_wrong).unwrap();
    let new_device = Device::generate(&p_wrong, account).unwrap();

    let chain = fetch_rosters(&mut server, account);
    assert_eq!(
        start_recovery(&p_wrong, &wrong_code, &chain, &new_device, sample(100))
            .err()
            .unwrap(),
        CoreError::RecoveryKeyMismatch
    );
    assert_eq!(
        TestClient::recover(
            &mut server,
            &wrong_code,
            account,
            sample(100),
            sample(100 + RECOVERY_DELAY_SECS)
        )
        .err()
        .unwrap(),
        CoreError::RecoveryKeyMismatch
    );
}

#[test]
fn recovery_rotates_code_and_old_code_no_longer_binds() {
    let mut server = HonestServer::default();
    let (mut alice, old_code) = TestClient::first_device(&mut server, sample(10));
    alice.checkpoint_history(&mut server, sample(11)).unwrap();
    let account = alice.device.account;
    drop(alice);

    let t0 = 30_000;
    let (_recovered, new_code) = TestClient::recover(
        &mut server,
        &old_code,
        account,
        sample(t0),
        sample(t0 + RECOVERY_DELAY_SECS),
    )
    .unwrap();

    // Old code no longer binds against the rotated roster.
    let p2 = Provider::new().unwrap();
    let another_device = Device::generate(&p2, account).unwrap();
    let chain = fetch_rosters(&mut server, account);
    assert_eq!(
        start_recovery(
            &p2,
            &old_code,
            &chain,
            &another_device,
            sample(t0 + RECOVERY_DELAY_SECS + 10)
        )
        .err()
        .unwrap(),
        CoreError::RecoveryKeyMismatch
    );

    // New rotated code binds and produces a valid next recovery roster.
    let (next_roster, _third_code) = start_recovery(
        &p2,
        &new_code,
        &chain,
        &another_device,
        sample(t0 + RECOVERY_DELAY_SECS + 10),
    )
    .unwrap();
    assert_eq!(chain.last().unwrap().signer_kind, SignerKind::Device);
    assert_eq!(
        next_roster.roster.version,
        chain.last().unwrap().roster.version + 1
    );
}

#[test]
fn lost_devices_removed_from_account_and_spaces_after_recovery() {
    let mut server = HonestServer::default();
    let (mut alice1, code) = TestClient::first_device(&mut server, sample(10));
    let mut alice2 = alice1.add_own_device(&mut server, sample(20));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(20));
    let alice_account = alice1.device.account;

    // Personal and shared spaces with both of Alice's devices present before recovery.
    let personal = alice1.create_space(&mut server, ALLOW);
    let mut alice_view = alice1.account.roster().clone();
    alice1
        .sync_person(
            &mut server,
            personal,
            alice_account,
            &mut alice_view,
            sample(20),
        )
        .unwrap();
    alice2.sync(&mut server, sample(20)).unwrap();

    let shared = alice1.create_space(&mut server, ALLOW);
    alice1
        .sync_person(
            &mut server,
            shared,
            alice_account,
            &mut alice_view,
            sample(20),
        )
        .unwrap();
    alice2.sync(&mut server, sample(20)).unwrap();
    alice1
        .add_person(&mut server, shared, bob.device.account)
        .unwrap();
    alice2.sync(&mut server, sample(30)).unwrap();
    bob.sync(&mut server, sample(30)).unwrap();

    let pre_personal = alice1.post_item(&mut server, personal, b"pre-recovery personal");
    assert_eq!(
        alice2
            .read_item(&mut server, personal, pre_personal)
            .unwrap(),
        b"pre-recovery personal"
    );

    let mut bob_view_of_alice = RosterView::from_chain(
        &fetch_rosters(&mut server, alice_account),
        sample(30),
        bob.p.crypto(),
    )
    .unwrap();
    let personal_epoch = alice1.spaces[&personal].epoch();
    let personal_gi = alice1.spaces[&personal]
        .export_group_info(&alice1.p, &alice1.device)
        .unwrap();

    // Recover Alice on a brand new device. (Keep alice1/alice2 as "lost" copies to prove they can't read new items.)
    let t0 = 50_000;
    let t_done = sample(t0 + RECOVERY_DELAY_SECS);
    let (mut recovered, _new_code) =
        TestClient::recover(&mut server, &code, alice_account, sample(t0), t_done).unwrap();

    // Account group now has only the recovered device.
    assert_eq!(
        recovered.account.member_devices(),
        vec![recovered.device.id]
    );
    assert!(!recovered
        .account
        .member_devices()
        .contains(&alice1.device.id));
    assert!(!recovered
        .account
        .member_devices()
        .contains(&alice2.device.id));

    // Unsealed pre-loss archive for `personal` is held (no verified archive for a live rejoin);
    // rejoin via explicit GroupInfo to keep exercising lost-device removal on personal spaces.
    assert!(!recovered.spaces.contains_key(&personal));
    let mut dir = BTreeMap::from([(alice_account, recovered.account.roster().clone())]);
    let (mut rejoined_personal, ext_commit) = Space::rejoin_external_for_recovery(
        &recovered.p,
        &recovered.device,
        &personal_gi,
        personal,
        personal_epoch,
        &mut dir,
        t_done,
    )
    .unwrap();
    server.post(personal.0, ext_commit);
    let mut own_view = recovered.account.roster().clone();
    let roster_version = recovered.account.author_ref().roster_version;
    if let Some(rm) = rejoined_personal
        .sync_person(
            &recovered.p,
            &recovered.device,
            roster_version,
            &mut own_view,
            vec![],
            t_done,
        )
        .unwrap()
    {
        server.post(personal.0, rm.commit);
    }
    recovered.spaces.insert(personal, rejoined_personal);

    // Personal space now has only the recovered device; lost devices cannot open new items.
    assert_eq!(
        recovered.spaces[&personal].member_devices(),
        vec![recovered.device.id]
    );
    let personal_post = recovered.post_item(&mut server, personal, b"post-recovery personal");
    assert_eq!(
        recovered
            .read_item(&mut server, personal, personal_post)
            .unwrap(),
        b"post-recovery personal"
    );
    assert_eq!(
        alice1
            .read_item(&mut server, personal, personal_post)
            .unwrap_err(),
        CoreError::AuthorUnknown
    );
    assert_eq!(
        alice2
            .read_item(&mut server, personal, personal_post)
            .unwrap_err(),
        CoreError::AuthorUnknown
    );

    // Bob observes Alice's recovery, syncs shared space -> adds recovered, removes lost devices.
    let recovery_roster = fetch_rosters(&mut server, alice_account)
        .into_iter()
        .rev()
        .find(|r| r.signer_kind == SignerKind::Recovery)
        .unwrap();
    bob_view_of_alice
        .apply(recovery_roster, sample(t0), bob.p.crypto())
        .unwrap();
    bob.sync_person(
        &mut server,
        shared,
        alice_account,
        &mut bob_view_of_alice,
        t_done,
    )
    .unwrap();
    recovered.sync(&mut server, t_done).unwrap();

    let shared_members = recovered.spaces[&shared].member_devices();
    assert!(shared_members.contains(&recovered.device.id));
    assert!(shared_members.contains(&bob.device.id));
    assert!(!shared_members.contains(&alice1.device.id));
    assert!(!shared_members.contains(&alice2.device.id));

    let shared_post = bob.post_item(&mut server, shared, b"post-recovery shared");
    assert_eq!(
        recovered
            .read_item(&mut server, shared, shared_post)
            .unwrap(),
        b"post-recovery shared"
    );
    assert_eq!(
        alice1
            .read_item(&mut server, shared, shared_post)
            .unwrap_err(),
        CoreError::AuthorUnknown
    );
    assert_eq!(
        alice2
            .read_item(&mut server, shared, shared_post)
            .unwrap_err(),
        CoreError::AuthorUnknown
    );

    // A lost device still lacks the new key when given authentic Bob membership.
    let raw = server
        .get_blob(&item_blob_key(shared, shared_post))
        .unwrap();
    let item: gotthard_core::item::SealedItem = decode_exact(&raw).unwrap();
    let members = bob.space_membership(shared);
    for lost in [&mut alice1, &mut alice2] {
        assert_eq!(
            lost.read_item_with_membership(&mut server, &item.trusted_ref(), &members),
            Err(CoreError::ItemOpenFailed)
        );
    }
}

#[test]
fn existing_device_veto_blocks_recovery() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let personal = alice.create_space(&mut server, ALLOW);

    let t0 = 60_000;
    let chain = fetch_rosters(&mut server, account);
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();

    // Attacker starts recovery at t0 and observes it in a local RosterView.
    let (pending, _new_code) =
        start_recovery(&p_new, &code, &chain, &new_device, sample(t0)).unwrap();
    let mut new_events = VecSink::default();
    let mut new_view = observe_recovery(
        &chain,
        pending.clone(),
        sample(t0),
        p_new.crypto(),
        &mut new_events,
    )
    .unwrap();
    assert!(new_events.0.iter().any(|e| matches!(
        e,
        SecurityEvent::RecoveryPending {
            account: a,
            signer_kind: SignerKind::Recovery,
            ..
        } if *a == account
    )));

    // Surviving device observes pending recovery and denies it at t0 + 1000 via PendingVeto.
    let mut alice_events = VecSink::default();
    let pending_hash = pending.hash(alice.p.crypto()).unwrap();
    assert!(matches!(
        alice
            .account
            .roster()
            .apply_with_events(
                pending,
                sample(t0 + 500),
                alice.p.crypto(),
                &mut alice_events
            )
            .unwrap(),
        RosterChange::PendingRecovery { .. }
    ));

    let veto = alice
        .account
        .roster()
        .deny_pending(
            pending_hash,
            alice.device.signer(),
            sample(t0 + 1000),
            alice.p.crypto(),
            &mut alice_events,
        )
        .unwrap();
    assert!(alice_events
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { account: a } if *a == account)));

    // Before t0 + 259_200, new_view applies the PendingVeto and complete_recovery returns RecoveryCancelled.
    new_view
        .apply_pending_veto(&veto, sample(t0 + 1000), p_new.crypto(), &mut new_events)
        .unwrap();
    let raw_seal = server.get_blob(&recovery_seal_blob_key(account)).unwrap();
    let seal: RecoverySeal = decode_exact(&raw_seal).unwrap();
    let h_acct = open_immediate_seal(&code, &seal, account, p_new.crypto()).unwrap();
    let acct_gi = h_acct.group_info.clone();
    let err = complete_recovery_with_events(
        &p_new,
        &new_device,
        &mut new_view,
        &[],
        &acct_gi,
        h_acct.account_group,
        h_acct.account_epoch,
        sample(t0 + 1000),
        &mut new_events,
    )
    .err()
    .expect("vetoed recovery must fail");
    assert_eq!(err, CoreError::RecoveryCancelled);
    assert!(new_events
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { account: a } if *a == account)));

    // Even after t0 + 259_200, complete_recovery still returns RecoveryCancelled.
    assert_eq!(
        complete_recovery(
            &p_new,
            &new_device,
            &mut new_view,
            &[],
            &acct_gi,
            h_acct.account_group,
            h_acct.account_epoch,
            sample(t0 + RECOVERY_DELAY_SECS),
        )
        .err()
        .unwrap(),
        CoreError::RecoveryCancelled
    );

    // Even if the attacker ignores the veto and crafts raw external commits against both the
    // account group and the space, the surviving device rejects both with ExternalJoinNotAllowed.
    let MlsMessageBodyIn::GroupInfo(gi_acct) =
        decode_exact::<MlsMessageIn>(&acct_gi).unwrap().extract()
    else {
        panic!("expected account GroupInfo");
    };
    let (_, acct_bundle) = MlsGroup::external_commit_builder()
        .build_group(&p_new, gi_acct, new_device.credential_with_key())
        .unwrap()
        .load_psks(p_new.storage())
        .unwrap()
        .build(p_new.rand(), p_new.crypto(), new_device.signer(), |_| true)
        .unwrap()
        .finalize(&p_new)
        .unwrap();
    let rogue_acct_commit = acct_bundle.commit().tls_serialize_detached().unwrap();
    assert_eq!(
        alice
            .account
            .process(
                &alice.p,
                &rogue_acct_commit,
                sample(t0 + RECOVERY_DELAY_SECS)
            )
            .unwrap_err(),
        CoreError::AdmissionDenied(AdmissionReason::ExternalJoinNotAllowed)
    );

    let space_gi = alice.spaces[&personal]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    let MlsMessageBodyIn::GroupInfo(gi_space) =
        decode_exact::<MlsMessageIn>(&space_gi).unwrap().extract()
    else {
        panic!("expected space GroupInfo");
    };
    let caps = new_device
        .key_package(&p_new)
        .unwrap()
        .leaf_node()
        .capabilities()
        .clone();
    let params = LeafNodeParameters::builder()
        .with_capabilities(caps)
        .build();
    let (_, space_bundle) = MlsGroup::external_commit_builder()
        .build_group(&p_new, gi_space, new_device.credential_with_key())
        .unwrap()
        .leaf_node_parameters(params)
        .load_psks(p_new.storage())
        .unwrap()
        .build(p_new.rand(), p_new.crypto(), new_device.signer(), |_| true)
        .unwrap()
        .finalize(&p_new)
        .unwrap();
    let rogue_space_commit = space_bundle.commit().tls_serialize_detached().unwrap();
    let mut dir = BTreeMap::new();
    dir.insert(account, alice.account.roster().clone());
    assert_eq!(
        alice
            .spaces
            .get_mut(&personal)
            .unwrap()
            .process(
                &alice.p,
                &rogue_space_commit,
                &mut dir,
                sample(t0 + RECOVERY_DELAY_SECS),
            )
            .unwrap_err(),
        CoreError::AdmissionDenied(AdmissionReason::ExternalJoinNotAllowed)
    );
}

#[test]
fn recovery_walks_history_across_deny_break_using_archive() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(10));
    let alice_account = alice.device.account;

    // Deny space: epoch 0 -> update to epoch 1 -> post pre-break item -> add Bob at epoch 2 (Deny break!) -> update to epoch 3.
    let space = alice.create_space(&mut server, DENY);
    alice.update_space(&mut server, space).unwrap();
    assert_eq!(alice.spaces[&space].epoch(), 1);
    let pre_break_pt = b"pre-deny-break item preserved by archive";
    let pre_break_item = alice.post_item(&mut server, space, pre_break_pt);

    // Adding Bob in a Deny space emits NO wrap on edge 1 -> 2.
    alice
        .add_person(&mut server, space, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(20)).unwrap();
    assert!(server.list_blobs(&wrap_edge_prefix(space, 2)).is_empty());

    let post_break_pt = b"post-deny-break item";
    let post_break_item = alice.post_item(&mut server, space, post_break_pt);
    alice.update_space(&mut server, space).unwrap();
    bob.sync(&mut server, sample(30)).unwrap();

    let mut bob_view_of_alice = RosterView::from_chain(
        &fetch_rosters(&mut server, alice_account),
        sample(30),
        bob.p.crypto(),
    )
    .unwrap();

    let pre_break_archive: ArchiveEntry = decode_exact(
        &server
            .get_blob(&archive_blob_key(alice_account, space, 1))
            .unwrap(),
    )
    .unwrap();

    alice.checkpoint_history(&mut server, sample(100)).unwrap();
    drop(alice);
    let t0 = 80_000;
    let t_done = sample(t0 + RECOVERY_DELAY_SECS);
    let (mut recovered, _new_code) =
        TestClient::recover(&mut server, &code, alice_account, sample(t0), t_done).unwrap();

    // Pre-loss archive entry from the dropped device fails closed with AuthorRemovedUnsealed
    // until the post-release escrow-derived removal seal matures locally.
    let mut arch_sink = VecSink::default();
    assert_eq!(
        recovered
            .account
            .open_all_archives(
                &[pre_break_archive],
                t_done,
                recovered.p.crypto(),
                &mut arch_sink
            )
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );

    // Bob adds recovered Alice back to the shared Deny space.
    let rec_roster = fetch_rosters(&mut server, alice_account)
        .into_iter()
        .rev()
        .find(|r| r.signer_kind == SignerKind::Recovery)
        .unwrap();
    bob_view_of_alice
        .apply(rec_roster, sample(t0), bob.p.crypto())
        .unwrap();
    bob.sync_person(
        &mut server,
        space,
        alice_account,
        &mut bob_view_of_alice,
        t_done,
    )
    .unwrap();
    recovered.sync(&mut server, t_done).unwrap();

    // Recovery MUST NOT have fabricated a wrap across the Deny break at edge 1 -> 2.
    assert!(server.list_blobs(&wrap_edge_prefix(space, 2)).is_empty());

    // Bob knows the epoch from his Welcome and has observed Alice's recovery
    // for the full local delay. He still holds the lost device's signed item.
    let item: gotthard_core::item::SealedItem = decode_exact(
        &server
            .get_blob(&item_blob_key(space, post_break_item))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        item.verify_author(
            &mut gotthard_core::authorship::SpaceAuthorDirectory {
                rosters: &mut bob_view_of_alice,
                membership: &bob.space_membership(space),
            }
            .unmigrated_fixture(),
            t_done,
            bob.p.crypto(),
            &mut VecSink::default()
        )
        .unwrap_err(),
        CoreError::AuthorRemovedUnsealed
    );
    let mature = sample(t_done.wall_secs + RECOVERY_DELAY_SECS);
    recovered.sync(&mut server, mature).unwrap();
    assert_eq!(
        recovered
            .read_item(&mut server, space, post_break_item)
            .unwrap(),
        post_break_pt
    );
    assert_eq!(
        recovered
            .read_item(&mut server, space, pre_break_item)
            .unwrap(),
        pre_break_pt
    );
    assert!(server.list_blobs(&wrap_edge_prefix(space, 2)).is_empty());
    assert!(bob.spaces[&space].history().get(space, 1).is_none());
    assert_eq!(
        bob.read_item(&mut server, space, pre_break_item),
        Err(CoreError::AuthorUnknown)
    );
}

#[test]
fn complete_recovery_emits_pending_and_completed_events() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);

    let chain = fetch_rosters(&mut server, account);
    let raw_seal = server.get_blob(&recovery_seal_blob_key(account)).unwrap();
    let seal: RecoverySeal = decode_exact(&raw_seal).unwrap();
    let p = Provider::new().unwrap();
    let h_acct = open_immediate_seal(&code, &seal, account, p.crypto()).unwrap();
    let acct_gi = h_acct.group_info.clone();
    let new_device = Device::generate(&p, account).unwrap();

    let t0 = 90_000;
    let (proposal, _) = start_recovery(&p, &code, &chain, &new_device, sample(t0)).unwrap();
    let mut sink = VecSink::default();
    let mut view = observe_recovery(&chain, proposal, sample(t0), p.crypto(), &mut sink).unwrap();
    assert!(sink.0.iter().any(|e| matches!(
        e,
        SecurityEvent::RecoveryPending {
            account: a,
            effective_at,
            signer_kind: SignerKind::Recovery,
        } if *a == account && *effective_at == t0 + RECOVERY_DELAY_SECS
    )));

    // Calling complete_recovery directly (non-event wrapper) before delay refuses cleanly.
    assert_eq!(
        complete_recovery(
            &p,
            &new_device,
            &mut view,
            &[],
            &acct_gi,
            h_acct.account_group,
            h_acct.account_epoch,
            sample(t0 + RECOVERY_DELAY_SECS - 1)
        )
        .err()
        .unwrap(),
        CoreError::RecoveryNotYetEffective {
            at: t0 + RECOVERY_DELAY_SECS
        }
    );

    // After delay, complete_recovery_with_events succeeds and emits RecoveryCompleted.
    let (_acct, commits) = complete_recovery_with_events(
        &p,
        &new_device,
        &mut view,
        &[],
        &acct_gi,
        h_acct.account_group,
        h_acct.account_epoch,
        sample(t0 + RECOVERY_DELAY_SECS),
        &mut sink,
    )
    .unwrap();
    assert_eq!(commits.len(), 2); // external join commit + removal of lost device
    assert!(sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCompleted { account: a } if *a == account)));
}

#[test]
fn recovery_seal_and_archive_bounds_and_tamper_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;

    let raw_seal = server.get_blob(&recovery_seal_blob_key(account)).unwrap();
    let seal: RecoverySeal = decode_exact(&raw_seal).unwrap();

    // Unsupported version -> UnsupportedVersion.
    let mut bad_ver = seal.clone();
    bad_ver.version_tag = PROTOCOL_VERSION + 1;
    assert_eq!(
        open_immediate_seal(&code, &bad_ver, account, alice.p.crypto()).err(),
        Some(CoreError::UnsupportedVersion(PROTOCOL_VERSION + 1))
    );

    // Wrong account -> RecoveryKeyMismatch.
    let other_account = AccountId::random(alice.p.rand()).unwrap();
    assert_eq!(
        open_immediate_seal(&code, &seal, other_account, alice.p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );

    // Wrong recovery code -> RecoveryKeyMismatch.
    let (wrong_code, _) = generate_recovery_key(&alice.p).unwrap();
    assert_eq!(
        open_immediate_seal(&wrong_code, &seal, account, alice.p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );

    // Tampered ciphertext -> RecoveryKeyMismatch.
    let mut tampered = seal.clone();
    tampered.ciphertext[0] ^= 0xff;
    assert_eq!(
        open_immediate_seal(&code, &tampered, account, alice.p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );

    // Conflicting archive entries for the same (space, epoch) -> HistoryWrapInvalid.
    let sp = SpaceId::random(alice.p.rand()).unwrap();
    let k1 = HistoryKey::from_bytes(sp, 3, [0x11; 32]);
    let k2 = HistoryKey::from_bytes(sp, 3, [0x22; 32]);
    let e1 = alice.account.seal_archive(&alice.p, &k1, b"gi-1").unwrap();
    let e2 = alice.account.seal_archive(&alice.p, &k2, b"gi-2").unwrap();
    let mut arch_sink = VecSink::default();
    assert_eq!(
        alice
            .account
            .archives_to_rejoin(
                &[e1.clone(), e2],
                sample(10),
                alice.p.crypto(),
                &mut arch_sink
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );

    // Over-limit archive list -> LimitExceeded before allocating.
    let over_limit: Vec<ArchiveEntry> = vec![e1; MAX_HISTORY_WALK + 1];
    assert_eq!(
        alice
            .account
            .archives_to_rejoin(&over_limit, sample(10), alice.p.crypto(), &mut arch_sink)
            .err(),
        Some(CoreError::LimitExceeded {
            what: "history edges"
        })
    );
}

#[test]
fn recovered_account_seals_and_restores_via_state_store() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account_id = alice.device.account;
    drop(alice);

    let t0 = 100_000;
    let t_done = t0 + RECOVERY_DELAY_SECS;
    let (recovered, _new_code) =
        TestClient::recover(&mut server, &code, account_id, sample(t0), sample(t_done)).unwrap();

    // Seal the recovered account state immediately after recovery via A6 StateStore.
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, recovered.device.id);
    let snap = recovered
        .account
        .snapshot(b"recovered-mls-bytes".to_vec())
        .unwrap();
    let sealed = store.seal(None, &snap, &recovered.p).unwrap();
    store.commit(1).unwrap();

    let mut sink = VecSink::default();
    let mut restored = store
        .open(&sealed, recovered.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(restored.mls.as_slice(), b"recovered-mls-bytes");
    assert_eq!(
        restored.roster.effective(sample(t_done)).account,
        account_id
    );
    assert_eq!(restored.roster.effective(sample(t_done)).devices.len(), 1);
    assert_eq!(
        restored.roster.effective(sample(t_done)).devices[0].device,
        recovered.device.id
    );
    // Cool-off for the recovered device started at t_done and survives StateStore roundtrip.
    assert!(restored.roster.in_cool_off(
        recovered.device.id,
        sample(t_done + NEW_DEVICE_COOL_OFF_SECS - 1)
    ));
    assert!(!restored.roster.in_cool_off(
        recovered.device.id,
        sample(t_done + NEW_DEVICE_COOL_OFF_SECS)
    ));

    // A second save advances the counter and makes the first recovery snapshot non-replayable.
    let snap2 = recovered
        .account
        .snapshot(b"post-recovery-mls-bytes".to_vec())
        .unwrap();
    let sealed2 = store.seal(Some(&sealed), &snap2, &recovered.p).unwrap();
    store.commit(2).unwrap();
    assert_eq!(
        store.open(&sealed, recovered.p.crypto(), &mut sink).err(),
        Some(CoreError::StateRollback {
            found: 1,
            expected: 2,
        })
    );
    let restored2 = store
        .open(&sealed2, recovered.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(restored2.mls.as_slice(), b"post-recovery-mls-bytes");
}

#[test]
fn rejoin_external_initialises_freshness_at_rejoin_sample() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    // Create a space without publishing its archive so TestClient::recover leaves it untouched
    // and Space::rejoin_external joins it for the first time below.
    let space_orig = Space::create(&alice.p, &alice.device, ALLOW, sample(10)).unwrap();
    let space_id = space_orig.id();
    let space_epoch = space_orig.epoch();
    let space_gi = space_orig
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    drop(space_orig);
    drop(alice);

    let start = clocks(1_000_000, 100, 3);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        3,
    );
    let (mut recovered, _) =
        TestClient::recover(&mut server, &code, account, start, complete).unwrap();

    // Call Space::rejoin_external_for_recovery directly at a distinct timestamp after recovery completion.
    let rejoin_at = clocks(complete.wall_secs + 3_600, complete.mono_secs + 3_600, 3);
    let mut dir = BTreeMap::from([(account, recovered.account.roster().clone())]);
    let (mut space, _commit) = Space::rejoin_external_for_recovery(
        &recovered.p,
        &recovered.device,
        &space_gi,
        space_id,
        space_epoch,
        &mut dir,
        rejoin_at,
    )
    .unwrap();
    assert_eq!(space.id(), space_id);

    // Sending a heartbeat works (signer initialised) and never resets own silence.
    let _beat = space
        .heartbeat(
            &recovered.p,
            clocks(rejoin_at.wall_secs + 60, rejoin_at.mono_secs + 60, 3),
        )
        .unwrap();

    // One second short of elapsed threshold (even with a forward wall jump): no warning.
    let mut sink = VecSink::default();
    let early = clocks(
        rejoin_at.wall_secs + FRESHNESS_WARN_SECS + 500,
        rejoin_at.mono_secs + FRESHNESS_WARN_SECS - 1,
        3,
    );
    space.check_freshness(early, &mut sink);
    assert!(sink.0.is_empty());

    // At the elapsed threshold: warns once with last_commit_at == rejoin_at.wall_secs.
    let due = TimeSample {
        mono_secs: early.mono_secs + 1,
        ..early
    };
    space.check_freshness(due, &mut sink);
    space.check_freshness(
        TimeSample {
            mono_secs: due.mono_secs + 10,
            ..due
        },
        &mut sink,
    );
    assert_eq!(
        sink.0,
        [SecurityEvent::FreshnessWarning {
            group: space_id,
            last_commit_at: rejoin_at.wall_secs,
        }]
    );
}

// ---- GOT-42 T8: R1 seal split (spec/02 "R1: immediate and history tiers") ----

fn r1_fixture() -> (
    HonestServer,
    gotthard_core::RecoveryCode,
    AccountId,
    RecoverySeal,
    RecoverySeal,
    [u8; ESCROW_SHARE_LEN],
    Provider,
) {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);
    let immediate: RecoverySeal =
        decode_exact(&server.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
    let history: RecoverySeal = decode_exact(
        &server
            .get_blob(&recovery_history_seal_blob_key(account))
            .unwrap(),
    )
    .unwrap();
    let share: [u8; ESCROW_SHARE_LEN] = server
        .stored_escrow_share(account, history.account_epoch)
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    (
        server,
        code,
        account,
        immediate,
        history,
        share,
        Provider::new().unwrap(),
    )
}

/// The immediate-tier binding a history-tier open must match (as recovery would have opened it).
fn bound_to(seal: &RecoverySeal) -> ImmediateOpened {
    ImmediateOpened {
        account_group: seal.account_group,
        account_epoch: seal.account_epoch,
        group_info: Vec::new(),
        space_group_infos: Vec::new(),
    }
}

#[test]
fn r1_code_alone_cannot_open_history_tier() {
    let (_s, code, account, _imm, history, _share, p) = r1_fixture();
    assert_eq!(history.kind, SealKind::History);
    // The immediate opener (code only) refuses the history tier.
    assert_eq!(
        open_immediate_seal(&code, &history, account, p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    // Guessing the share fails: an all-zero share does not open it.
    assert_eq!(
        open_history_seal(
            &code,
            &[0u8; ESCROW_SHARE_LEN],
            &history,
            &bound_to(&history),
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
}

#[test]
fn immediate_tier_has_no_history_key() {
    let (_s, code, account, imm, history, _share, p) = r1_fixture();
    assert_eq!(imm.kind, SealKind::Immediate);
    let opened = open_immediate_seal(&code, &imm, account, p.crypto()).unwrap();
    assert_eq!(
        (opened.account_group, opened.account_epoch),
        (history.account_group, history.account_epoch)
    );
    assert!(!opened.group_info.is_empty());
    // The history opener refuses the immediate tier, whatever the share.
    assert_eq!(
        open_history_seal(
            &code,
            &[7u8; ESCROW_SHARE_LEN],
            &imm,
            &opened,
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
}

#[test]
fn history_tier_opens_with_code_and_share() {
    let (_s, code, account, _imm, history, share, p) = r1_fixture();
    let (key, roots) = open_history_seal(
        &code,
        &share,
        &history,
        &bound_to(&history),
        account,
        p.crypto(),
    )
    .unwrap();
    assert_eq!(
        (key.space, key.epoch),
        (history.account_group, history.account_epoch)
    );
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].count, 0);
}

#[test]
fn wrong_share_or_epoch_fails() {
    let (_s, code, account, _imm, history, share, p) = r1_fixture();
    let mut wrong = share;
    wrong[31] ^= 0x80;
    assert_eq!(
        open_history_seal(
            &code,
            &wrong,
            &history,
            &bound_to(&history),
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    let mut moved = history.clone();
    moved.account_epoch += 1;
    assert_eq!(
        open_history_seal(
            &code,
            &share,
            &moved,
            &bound_to(&moved),
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    let mut other_group = history.clone();
    other_group.account_group = SpaceId::random(p.rand()).unwrap();
    assert_eq!(
        open_history_seal(
            &code,
            &share,
            &other_group,
            &bound_to(&other_group),
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    let mut relabelled = history.clone();
    relabelled.kind = SealKind::Immediate;
    assert_eq!(
        open_history_seal(
            &code,
            &share,
            &relabelled,
            &bound_to(&relabelled),
            account,
            p.crypto()
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
}

#[test]
fn index_roots_over_cap_unsorted_or_duplicate_rejected_on_seal() {
    let (_s, code, account, _imm, _history, _share, p) = r1_fixture();
    let seal_pk = code.seal_keypair(account, p.crypto()).unwrap().public;
    let key = HistoryKey::from_bytes(SpaceId::random(p.rand()).unwrap(), 0, [9; 32]);
    let c = |d: u8| IndexCommitment {
        device: gotthard_core::DeviceId([d; 16]),
        root: [0; 32],
        count: 1,
    };
    for roots in [
        vec![c(2), c(1)],
        vec![c(1), c(1)],
        (0..=gotthard_core::MAX_DEVICES_PER_ACCOUNT as u8)
            .map(c)
            .collect::<Vec<_>>(),
    ] {
        assert_eq!(
            seal_account_for_recovery(&p, account, &seal_pk, &key, b"gi", &[], &roots).err(),
            Some(CoreError::Codec)
        );
    }
    let ok =
        seal_account_for_recovery(&p, account, &seal_pk, &key, b"gi", &[], &[c(1), c(2)]).unwrap();
    let (_, roots) = open_history_seal(
        &code,
        &ok.escrow.share,
        &ok.history,
        &bound_to(&ok.history),
        account,
        p.crypto(),
    )
    .unwrap();
    assert_eq!(roots, vec![c(1), c(2)]);
}

#[test]
fn roster_recovery_mode_other_than_escrowed_is_codec() {
    let mut server = HonestServer::default();
    let (alice, _code) = TestClient::first_device(&mut server, sample(10));
    let raw = server.rosters(alice.device.account)[0].clone();
    let signed: SignedRoster = decode_exact(&raw).unwrap();
    let tbs = signed.roster.tls_serialize_detached().unwrap();
    // The genesis TBS ends with recovery_mode and a zero-length removals vector.
    let pos = tbs.len() - 2;
    assert_eq!(raw[pos], 1);
    for bad in [0u8, 2, 0xff] {
        let mut tampered = raw.clone();
        tampered[pos] = bad;
        assert_eq!(
            decode_exact::<SignedRoster>(&tampered).err(),
            Some(CoreError::Codec)
        );
    }
}

#[test]
fn history_tier_from_other_epoch_than_immediate_rejected() {
    // Direct API: a history seal is only accepted for the immediate tier recovery used.
    let (_s, code, account, imm, history, share, p) = r1_fixture();
    let opened = open_immediate_seal(&code, &imm, account, p.crypto()).unwrap();
    let mut later = bound_to(&history);
    later.account_epoch += 1;
    assert_eq!(
        open_history_seal(&code, &share, &history, &later, account, p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    let mut other = bound_to(&history);
    other.account_group = SpaceId::random(p.rand()).unwrap();
    assert_eq!(
        open_history_seal(&code, &share, &history, &other, account, p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    assert!(open_history_seal(&code, &share, &history, &opened, account, p.crypto()).is_ok());
}

#[test]
fn recovery_rejects_server_rollback_to_older_history_seal() {
    // A server keeps an older account epoch's history seal (and its share) and serves it
    // after the account has moved on. Recovery must refuse it rather than open old history.
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let old_history = server
        .get_blob(&recovery_history_seal_blob_key(account))
        .unwrap();
    let old: RecoverySeal = decode_exact(&old_history).unwrap();
    let bob = alice.add_own_device(&mut server, sample(20));
    let new: RecoverySeal = decode_exact(
        &server
            .get_blob(&recovery_history_seal_blob_key(account))
            .unwrap(),
    )
    .unwrap();
    assert!(
        new.account_epoch > old.account_epoch,
        "account epoch advanced"
    );
    assert!(server
        .stored_escrow_share(account, old.account_epoch)
        .is_some());
    drop(alice);
    drop(bob);

    // The server serves the old seal and its genuine old share under every key it is asked for.
    let old_share = server
        .stored_escrow_share(account, old.account_epoch)
        .unwrap();
    server.tamper_escrow_share(account, new.account_epoch, old_share);
    server.put_blob(recovery_history_seal_blob_key(account), old_history);
    let t0 = 10_000;
    let err = TestClient::recover(
        &mut server,
        &code,
        account,
        sample(t0),
        sample(t0 + RECOVERY_DELAY_SECS),
    )
    .err();
    assert_eq!(err, Some(CoreError::RecoveryKeyMismatch));
}

#[test]
fn space_group_infos_over_cap_rejected_on_seal() {
    let (_s, code, account, _imm, _history, _share, p) = r1_fixture();
    let seal_pk = code.seal_keypair(account, p.crypto()).unwrap().public;
    let key = HistoryKey::from_bytes(SpaceId::random(p.rand()).unwrap(), 0, [9; 32]);
    let many = vec![b"gi".to_vec(); MAX_RECOVERY_SPACE_GROUP_INFOS + 1];
    assert_eq!(
        seal_account_for_recovery(&p, account, &seal_pk, &key, b"gi", &many, &[]).err(),
        Some(CoreError::Codec)
    );
    let ok = vec![b"gi".to_vec(); MAX_RECOVERY_SPACE_GROUP_INFOS];
    assert!(seal_account_for_recovery(&p, account, &seal_pk, &key, b"gi", &ok, &[]).is_ok());
}

#[test]
fn index_roots_over_cap_unsorted_or_duplicate_rejected_on_open() {
    // Build authentic history-tier seals whose payload carries bad index_roots, using only the
    // provider and the spec/02 R1 layout, and check the opener rejects them with Codec.
    use gotthard_core::{labels, GOTTHARD_SUITE};
    use openmls_traits::crypto::OpenMlsCrypto;
    use tls_codec::{VLByteSlice, VLBytes};

    let (_s, code, account, _imm, history, _share, p) = r1_fixture();
    let crypto = p.crypto();
    let seal_pk = code.seal_keypair(account, crypto).unwrap().public;
    let (group, epoch) = (history.account_group, history.account_epoch);
    let ctx = |kind: u8| -> Vec<u8> {
        [
            &gotthard_core::PROTOCOL_VERSION.to_be_bytes()[..],
            &[kind],
            &account.0,
            &group.0,
            &epoch.to_be_bytes(),
        ]
        .concat()
    };
    let aad = ctx(2);
    let label = VLByteSlice(labels::RECOVERY_BIND.as_bytes())
        .tls_serialize_detached()
        .unwrap();
    let info = [label.clone(), aad.clone()].concat();
    let esc_info = [
        label,
        gotthard_core::PROTOCOL_VERSION.to_be_bytes().to_vec(),
        account.0.to_vec(),
        group.0.to_vec(),
        epoch.to_be_bytes().to_vec(),
        VLByteSlice(b"escrow").tls_serialize_detached().unwrap(),
    ]
    .concat();
    let c = |d: u8| IndexCommitment {
        device: gotthard_core::DeviceId([d; 16]),
        root: [0; 32],
        count: 1,
    };
    let bad_sets = [
        vec![c(2), c(1)],
        vec![c(1), c(1)],
        (0..=gotthard_core::MAX_DEVICES_PER_ACCOUNT as u8)
            .map(c)
            .collect::<Vec<_>>(),
    ];
    let share = [0x5au8; ESCROW_SHARE_LEN];
    let k_esc = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            &share,
            &esc_info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    for (i, roots) in bad_sets.iter().enumerate() {
        let pt = [
            vec![0x42u8; 32],
            epoch.to_be_bytes().to_vec(),
            roots.tls_serialize_detached().unwrap(),
        ]
        .concat();
        let inner = crypto
            .hpke_seal(GOTTHARD_SUITE.hpke_config(), &seal_pk, &info, &aad, &pt)
            .unwrap();
        let sealed_inner = [
            VLBytes::from(inner.kem_output.as_slice().to_vec())
                .tls_serialize_detached()
                .unwrap(),
            VLBytes::from(inner.ciphertext.as_slice().to_vec())
                .tls_serialize_detached()
                .unwrap(),
        ]
        .concat();
        let nonce = [i as u8; 12];
        let ct = crypto
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                k_esc.as_slice(),
                &sealed_inner,
                &nonce,
                &aad,
            )
            .unwrap();
        let crafted = RecoverySeal {
            kem_output: Vec::new(),
            ciphertext: [nonce.to_vec(), ct].concat(),
            ..history.clone()
        };
        assert_eq!(
            open_history_seal(
                &code,
                &share,
                &crafted,
                &bound_to(&crafted),
                account,
                crypto
            )
            .err(),
            Some(CoreError::Codec),
            "bad set {i}"
        );
    }
}

#[test]
fn history_seal_commits_one_root_per_roster_device() {
    let mut server = HonestServer::default();
    let (mut first, code) = TestClient::first_device(&mut server, sample(10));
    let second = first.add_own_device(&mut server, sample(11));
    let seals = first.account.seal_recovery(&first.p).unwrap();
    let immediate = open_immediate_seal(
        &code,
        &seals.immediate,
        first.device.account,
        first.p.crypto(),
    )
    .unwrap();
    let (_, roots) = open_history_seal(
        &code,
        &seals.escrow.share,
        &seals.history,
        &immediate,
        first.device.account,
        first.p.crypto(),
    )
    .unwrap();
    let mut devices = [first.device.id, second.device.id];
    devices.sort();
    assert_eq!(
        roots.iter().map(|root| root.device).collect::<Vec<_>>(),
        devices
    );
    let empty = gotthard_core::frontier::FrontierAccumulator::default()
        .root(first.p.crypto())
        .unwrap();
    assert!(roots
        .iter()
        .filter(|entry| entry.count == 0)
        .all(|entry| entry.root == empty));
}

#[test]
fn authored_index_is_escrowed_with_archive_writes() {
    let mut server = HonestServer::default();
    let (mut first, code) = TestClient::first_device(&mut server, sample(10));
    let mut peer = first.add_own_device(&mut server, sample(20));
    let space = first.create_space(&mut server, ALLOW);
    let item = first.post_item(&mut server, space, b"indexed and signed");
    assert!(server.get_blob(&item_blob_key(space, item)).is_some());
    let mut entries: Vec<ArchiveEntry> = server
        .list_blobs(b"authored-index/")
        .into_iter()
        .map(|key| decode_exact(&server.get_blob(&key).unwrap()).unwrap())
        .collect();
    entries.sort_by_key(|entry| entry.space_epoch);
    let manifest = first
        .account
        .removal_manifest(first.device.account, first.device.id, first.p.crypto())
        .unwrap();
    assert_eq!(entries.last().unwrap().space, SpaceId([0; 32]));
    assert_eq!(entries.last().unwrap().space_epoch, manifest.count());
    let mut events = VecSink::default();
    for entry in &entries {
        peer.account
            .observe_peer_index(entry, sample(20), peer.p.crypto(), &mut events)
            .unwrap();
    }
    let mut relabelled = entries.last().unwrap().clone();
    relabelled.space_epoch += 1;
    assert_eq!(
        peer.account
            .observe_peer_index(&relabelled, sample(20), peer.p.crypto(), &mut events),
        Err(CoreError::AuthorSignatureInvalid)
    );
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, peer.device.id);
    let snapshot = peer.account.snapshot(vec![]).unwrap();
    let sealed_state = store.seal(None, &snapshot, &peer.p).unwrap();
    store.commit(1).unwrap();
    let restored = store
        .open(&sealed_state, peer.p.crypto(), &mut events)
        .unwrap();
    peer.account = gotthard_core::account::Account::from_restored(
        &peer.p,
        &peer.device,
        peer.account.id(),
        restored,
    )
    .unwrap();
    let seals = peer.account.seal_recovery(&peer.p).unwrap();
    let immediate = open_immediate_seal(
        &code,
        &seals.immediate,
        peer.device.account,
        peer.p.crypto(),
    )
    .unwrap();
    let (_, roots) = open_history_seal(
        &code,
        &seals.escrow.share,
        &seals.history,
        &immediate,
        peer.device.account,
        peer.p.crypto(),
    )
    .unwrap();
    let observed = roots
        .iter()
        .find(|root| root.device == first.device.id)
        .unwrap();
    assert_eq!(
        (observed.root, observed.count),
        (manifest.root(), manifest.count())
    );
}

#[test]
fn recovered_device_holds_removed_authors_until_late_seal() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let space = alice.create_space(&mut server, ALLOW);
    let item = alice.post_item(&mut server, space, b"held until coverage");
    alice.checkpoint_history(&mut server, sample(20)).unwrap();
    let hidden: Vec<_> = server
        .list_blobs(b"authored-index/")
        .into_iter()
        .map(|k| {
            let wire = server.get_blob(&k).unwrap();
            server.put_blob(k.clone(), vec![]);
            (k, wire)
        })
        .collect();
    drop(alice);
    let t0 = 50_000;
    let done = sample(t0 + RECOVERY_DELAY_SECS);
    let (mut recovered, _) =
        TestClient::recover_before_backfill(&mut server, &code, account, sample(t0), done).unwrap();
    assert!(recovered
        .last_security_events
        .iter()
        .any(|e| matches!(e, SecurityEvent::RemovalSealMissing { .. })));
    assert_eq!(
        recovered.sync(&mut server, done),
        Err(CoreError::RemovalSealNotEscrowed)
    );
    assert!(recovered.account.roster().pending().is_none());
    for (key, wire) in hidden {
        server.put_blob(key, wire);
    }
    let delivered = sample(done.wall_secs + RECOVERY_DELAY_SECS);
    recovered.sync(&mut server, delivered).unwrap();
    assert!(recovered.account.roster().pending().is_some());
    assert!(recovered.read_item(&mut server, space, item).is_err());
    let mature = sample(delivered.wall_secs + RECOVERY_DELAY_SECS);
    recovered.sync(&mut server, mature).unwrap();
    assert_eq!(
        recovered.read_item(&mut server, space, item).unwrap(),
        b"held until coverage"
    );
}
