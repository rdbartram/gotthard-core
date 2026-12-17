use gotthard_core::{
    account::{Account, AccountEvent},
    device::Device,
    recovery::{
        complete_recovery, observe_recovery, open_immediate_seal, start_recovery, RecoverySeal,
    },
    roster::{
        PendingVeto, PendingVetoMessage, RosterChange, RosterEntry, RosterView, SignerKind,
        NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    space::{Space, SpaceRule},
    store::StateStore,
    CoreError, SecurityEvent, VecSink, DEVICE_EXPIRY_SECS, MAX_HISTORY_WALK, MAX_PENDING_VETOES,
    MAX_WRAP_SLICE_PER_CALL,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{
    recovery_seal_blob_key, sample, select_settled_chain, Attack, DeliveryServer, HonestServer,
    InMemoryKeyStore, MaliciousServer, PublishRefusal, TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

const T: u64 = 10_000;

fn three_devices() -> (
    HonestServer,
    TestClient,
    TestClient,
    TestClient,
    gotthard_core::RecoveryCode,
) {
    let mut server = HonestServer::default();
    let (a, b, c, code) = three_devices_on(&mut server);
    (server, a, b, c, code)
}

fn three_devices_on(
    server: &mut dyn DeliveryServer,
) -> (
    TestClient,
    TestClient,
    TestClient,
    gotthard_core::RecoveryCode,
) {
    let (mut a, code) = TestClient::first_device(server, sample(T));
    let mut b = a.add_own_device(server, sample(T));
    let c = a.add_own_device(server, sample(T));
    b.sync(server, sample(T)).unwrap();
    (a, b, c, code)
}

#[test]
fn concurrent_recovery_denies_converge() {
    let (mut server, mut a, mut b, mut c, code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _new_code) =
        start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();
    // Publish the recovery proposal onto the server log and have every peer stage it via sync (I5).
    server
        .publish_roster(account, proposal.tls_serialize_detached().unwrap())
        .unwrap();

    for peer in [&mut a, &mut b, &mut c] {
        let staged = peer.sync(&mut server, sample(t1)).unwrap();
        assert!(staged.iter().any(|e| e == "PendingRecovery"));
        assert!(peer.last_security_events.iter().any(|e| matches!(
            e,
            SecurityEvent::RecoveryPending { account: id, .. } if *id == account
        )));
        assert_eq!(
            peer.account.roster().pending().map(|(r, _)| r),
            Some(&proposal)
        );
    }

    // Two surviving devices deny the same pending recovery at the exact same moment.
    let mut sink = VecSink::default();
    let veto_a = a
        .deny_pending(&mut server, proposal_hash, sample(t1 + 10), &mut sink)
        .unwrap();
    let veto_b = b
        .deny_pending(&mut server, proposal_hash, sample(t1 + 10), &mut sink)
        .unwrap();
    assert_eq!(veto_a.veto.signer_device, a.device.id);
    assert_eq!(veto_b.veto.signer_device, b.device.id);
    assert_eq!(server.list_blobs(b"pending-veto/").len(), 2);

    // Every device syncs both vetoes: idempotent set, no RosterFork, tip unchanged.
    // C did not call deny_pending locally, so its first sync reports PendingVetoed for the
    // published recovery proposal while cancelling its pending state and emitting RecoveryCancelled.
    assert_eq!(
        c.sync_with_events(&mut server, sample(t1 + 20), &mut sink),
        Err(CoreError::PendingVetoed)
    );
    for peer in [&mut a, &mut b, &mut c] {
        peer.sync(&mut server, sample(t1 + 20)).unwrap();
    }

    let after = sample(t1 + RECOVERY_DELAY_SECS);
    for peer in [&mut a, &mut b, &mut c] {
        assert_eq!(peer.account.roster().effective(after), &parent.roster);
        assert_eq!(peer.account.roster().history().last(), Some(&parent));
        assert!(peer.account.roster().pending().is_none());
        assert_eq!(
            peer.account
                .roster()
                .apply(proposal.clone(), after, peer.p.crypto()),
            Err(CoreError::PendingVetoed)
        );
    }
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::ForkDetected { .. })));
    assert!(sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { account: id } if *id == account)));

    // The recovering device also fails closed once it sees the veto.
    let mut rec_view = observe_recovery(
        &chain,
        proposal,
        sample(t1),
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    rec_view
        .apply_pending_veto(
            &veto_a,
            sample(t1 + 20),
            p_new.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let raw_seal = server.get_blob(&recovery_seal_blob_key(account)).unwrap();
    let seal: RecoverySeal = gotthard_core::decode_exact(&raw_seal).unwrap();
    let h_acct = open_immediate_seal(&code, &seal, account, p_new.crypto()).unwrap();
    let acct_gi = h_acct.group_info.clone();
    assert_eq!(
        complete_recovery(
            &p_new,
            &new_device,
            &mut rec_view,
            &[],
            &acct_gi,
            h_acct.account_group,
            h_acct.account_epoch,
            after
        )
        .err()
        .unwrap(),
        CoreError::RecoveryCancelled
    );

    // A later ordinary update still advances cleanly on all surviving devices and clears vetoes.
    let d = a.add_own_device(&mut server, after);
    b.sync(&mut server, after).unwrap();
    c.sync(&mut server, after).unwrap();
    for peer in [&mut a, &mut b, &mut c] {
        assert!(peer
            .account
            .roster()
            .contains_key(d.device.public_key(), after));
        assert_eq!(peer.account.roster().pending_vetoes().count(), 0);
    }
}

#[test]
fn concurrent_sensitive_denies_converge() {
    let (mut server, mut a, mut b, mut c, _code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();

    let t1 = T + NEW_DEVICE_COOL_OFF_SECS + 100;
    // Sensitive device change: rotating the recovery seal key (Q2.4).
    let mut sensitive = parent.roster.clone();
    sensitive.version += 1;
    sensitive.prev = parent.hash(a.p.crypto()).unwrap();
    sensitive.recovery_seal_key[0] ^= 1;
    let proposal = sensitive
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    let mut sink = VecSink::default();
    for peer in [&mut a, &mut b, &mut c] {
        assert!(matches!(
            peer.account.roster().apply_with_events(
                proposal.clone(),
                sample(t1),
                peer.p.crypto(),
                &mut sink,
            ),
            Ok(RosterChange::PendingRecovery { .. })
        ));
    }

    // Both B and C concurrently deny the sensitive change.
    let veto_b = b
        .deny_pending(&mut server, proposal_hash, sample(t1 + 10), &mut sink)
        .unwrap();
    let veto_c = c
        .deny_pending(&mut server, proposal_hash, sample(t1 + 10), &mut sink)
        .unwrap();
    assert_eq!(veto_b.veto.signer_device, b.device.id);
    assert_eq!(veto_c.veto.signer_device, c.device.id);
    assert_eq!(server.list_blobs(b"pending-veto/").len(), 2);

    for peer in [&mut a, &mut b, &mut c] {
        peer.sync_pending_vetoes(&mut server, sample(t1 + 20), &mut sink)
            .unwrap();
    }

    let after = sample(t1 + RECOVERY_DELAY_SECS);
    for peer in [&mut a, &mut b, &mut c] {
        assert_eq!(peer.account.roster().effective(after), &parent.roster);
        assert_eq!(peer.account.roster().history().last(), Some(&parent));
        assert!(peer.account.roster().pending().is_none());
        assert_eq!(
            peer.account
                .roster()
                .apply(proposal.clone(), after, peer.p.crypto()),
            Err(CoreError::PendingVetoed)
        );
    }
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::ForkDetected { .. })));
    assert!(sink.0.iter().any(
        |e| matches!(e, SecurityEvent::DeviceChangeCancelled { account: id } if *id == account)
    ));
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { .. })));
}

#[test]
fn ordinary_update_still_supersedes_pending() {
    let (mut server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + DEVICE_EXPIRY_SECS;
    let p_extra = Provider::new().unwrap();
    let d_new = Device::generate(&p_extra, account).unwrap();

    // Build an ordinary update (adding device d_new) at parent + 1.
    let mut ordinary_roster = parent.roster.clone();
    ordinary_roster.version += 1;
    ordinary_roster.prev = parent.hash(a.p.crypto()).unwrap();
    ordinary_roster.devices.push(RosterEntry {
        device: d_new.id,
        signature_key: d_new.public_key().to_vec(),
        added_at: t1 + 10,
    });
    let ordinary_by_a = ordinary_roster
        .clone()
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let ordinary_by_b = ordinary_roster
        .sign(b.device.signer(), SignerKind::Device)
        .unwrap();

    // 1. Recovery superseded by ordinary update from any current device.
    let rec_dev = Device::generate(&p_extra, account).unwrap();
    let (rec_prop, _) = start_recovery(&p_extra, &code, &chain, &rec_dev, sample(t1)).unwrap();
    let mut view_rec = a.account.roster().clone();
    assert!(matches!(
        view_rec.apply(rec_prop, sample(t1), a.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let mut sink = VecSink::default();
    assert_eq!(
        view_rec.apply_with_events(
            ordinary_by_a.clone(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut sink
        ),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert_eq!(view_rec.effective(sample(t1 + 10)), &ordinary_by_a.roster);
    assert!(view_rec.pending().is_none());

    // 2. Sensitive change by A superseded by ordinary update from B (different device),
    //    while A's own ordinary update still triggers RosterFork and a no-op is refused.
    let mut sens_roster = parent.roster.clone();
    sens_roster.version += 1;
    sens_roster.prev = parent.hash(a.p.crypto()).unwrap();
    sens_roster.recovery_seal_key[0] ^= 0xFF;
    let sens_prop = sens_roster
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let mut noop_roster = parent.roster.clone();
    noop_roster.version += 1;
    noop_roster.prev = parent.hash(a.p.crypto()).unwrap();
    let noop_by_b = noop_roster
        .sign(b.device.signer(), SignerKind::Device)
        .unwrap();
    let mut view_sens = b.account.roster().clone();
    assert!(matches!(
        view_sens.apply(sens_prop, sample(t1), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    assert_eq!(
        view_sens.apply(noop_by_b, sample(t1 + 4), b.p.crypto()),
        Err(CoreError::PendingVetoRequired)
    );
    assert_eq!(
        view_sens.apply(ordinary_by_a.clone(), sample(t1 + 5), b.p.crypto()),
        Err(CoreError::RosterFork)
    );
    let mut sens_sink = VecSink::default();
    assert_eq!(
        view_sens.apply_with_events(
            ordinary_by_b.clone(),
            sample(t1 + 10),
            b.p.crypto(),
            &mut sens_sink,
        ),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert!(sens_sink
        .0
        .contains(&SecurityEvent::DeviceChangeCancelled { account }));
    assert_eq!(view_sens.effective(sample(t1 + 10)), &ordinary_by_b.roster);

    // 3. Expiry superseded by ordinary update from any current device.
    let _exp_prop = a
        .account
        .expire_at_once(&a.p, b.device.id, sample(t1), &mut VecSink::default())
        .unwrap();
    let mut exp_sink = VecSink::default();
    assert_eq!(
        a.account.roster().apply_with_events(
            ordinary_by_a.clone(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut exp_sink,
        ),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert!(exp_sink.0.contains(&SecurityEvent::ExpiryCancelled {
        account,
        device: b.device.id,
    }));
    assert_eq!(
        a.account.roster().effective(sample(t1 + 10)),
        &ordinary_by_a.roster
    );
    let _ = &mut server;
}

#[test]
fn late_recovery_veto_after_maturity_is_fork_detected() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    a.account
        .roster()
        .apply(proposal.clone(), sample(t1), a.p.crypto())
        .unwrap();
    b.account
        .roster()
        .apply(proposal.clone(), sample(t1), b.p.crypto())
        .unwrap();

    let veto = a
        .account
        .roster()
        .deny_pending(
            proposal_hash,
            a.device.signer(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // B misses the veto and matures the recovery after 72 h.
    let after = sample(t1 + RECOVERY_DELAY_SECS);
    assert_eq!(b.account.roster().effective(after), &proposal.roster);

    // Late veto arrives at B after maturity -> RosterFork + ForkDetected; chain stays intact.
    let mut sink = VecSink::default();
    assert_eq!(
        b.account
            .roster()
            .apply_pending_veto(&veto, after, b.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::ForkDetected {
            account,
            version: proposal.roster.version,
        }]
    );
    assert_eq!(b.account.roster().effective(after), &proposal.roster);
    // Repeat delivery still returns RosterFork without duplicating ForkDetected.
    assert_eq!(
        b.account
            .roster()
            .apply_pending_veto(&veto, after, b.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(sink.0.len(), 1);
}

#[test]
fn veto_for_other_proposal_rejected() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p1_prov = Provider::new().unwrap();
    let dev1 = Device::generate(&p1_prov, account).unwrap();
    let (p1, _) = start_recovery(&p1_prov, &code, &chain, &dev1, sample(t1)).unwrap();
    let p1_hash = p1.hash(a.p.crypto()).unwrap();

    let p2_prov = Provider::new().unwrap();
    let dev2 = Device::generate(&p2_prov, account).unwrap();
    let (p2, _) = start_recovery(&p2_prov, &code, &chain, &dev2, sample(t1 + 1)).unwrap();
    let p2_hash = p2.hash(a.p.crypto()).unwrap();
    assert_ne!(p1_hash, p2_hash);

    // A stages and denies P1.
    a.account
        .roster()
        .apply(p1.clone(), sample(t1), a.p.crypto())
        .unwrap();
    // Passing P2's hash while P1 is pending fails with NoPendingProposal and leaves P1 pending.
    assert_eq!(
        a.account.roster().deny_pending(
            p2_hash,
            a.device.signer(),
            sample(t1 + 5),
            a.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::NoPendingProposal)
    );
    let veto_p1 = a
        .account
        .roster()
        .deny_pending(
            p1_hash,
            a.device.signer(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // Carrying P1's veto with P2 must fail with RosterBadSignature and record nothing.
    let mismatched = PendingVetoMessage {
        proposal: p2.clone(),
        veto: veto_p1.veto,
    };
    let mut sink = VecSink::default();
    assert_eq!(
        b.account.roster().apply_pending_veto(
            &mismatched,
            sample(t1 + 20),
            b.p.crypto(),
            &mut sink
        ),
        Err(CoreError::RosterBadSignature)
    );
    assert_eq!(b.account.roster().pending_vetoes().count(), 0);
    assert!(sink.0.is_empty());

    // P2 itself can still be staged normally on B.
    assert!(matches!(
        b.account.roster().apply(p2, sample(t1 + 20), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
}

#[test]
fn outsider_and_other_account_veto_rejected() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    b.account
        .roster()
        .apply(proposal.clone(), sample(t1), b.p.crypto())
        .unwrap();

    // 1. Outsider signs a veto for A's proposal -> RosterUnauthorisedSigner.
    let mut other_server = HonestServer::default();
    let (mut outsider, other_code) = TestClient::first_device(&mut other_server, sample(T));
    let forged = PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(proposal_hash, &outsider.device).unwrap(),
    };
    assert_eq!(
        b.account.roster().apply_pending_veto(
            &forged,
            sample(t1 + 10),
            b.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    assert!(b.account.roster().pending().is_some());
    assert_eq!(b.account.roster().pending_vetoes().count(), 0);

    // 2. Genuine veto from another account (same parent version!) replayed into B -> rejected.
    let mut other_b = outsider.add_own_device(&mut other_server, sample(T));
    let _other_c = outsider.add_own_device(&mut other_server, sample(T));
    other_b.sync(&mut other_server, sample(T)).unwrap();
    let other_chain: Vec<_> = outsider.account.roster().history().cloned().collect();
    let p_other_new = Provider::new().unwrap();
    let other_rec_dev = Device::generate(&p_other_new, outsider.device.account).unwrap();
    let (other_prop, _) = start_recovery(
        &p_other_new,
        &other_code,
        &other_chain,
        &other_rec_dev,
        sample(t1),
    )
    .unwrap();
    assert_eq!(other_prop.roster.version, proposal.roster.version);
    let other_hash = other_prop.hash(outsider.p.crypto()).unwrap();
    outsider
        .account
        .roster()
        .apply(other_prop, sample(t1), outsider.p.crypto())
        .unwrap();
    let other_veto = outsider
        .account
        .roster()
        .deny_pending(
            other_hash,
            outsider.device.signer(),
            sample(t1 + 10),
            outsider.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // Cross-account veto returns PendingVetoInvalid (NOT RosterFork) before checking signatures,
    // so unauthenticated/wrong-account blobs never raise a fork error (Codex N2).
    assert_eq!(
        b.account.roster().apply_pending_veto(
            &other_veto,
            sample(t1 + 20),
            b.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PendingVetoInvalid)
    );
    assert!(b.account.roster().pending().is_some());
    assert_eq!(b.account.roster().pending_vetoes().count(), 0);
}

#[test]
fn restored_veto_retried_and_applied_by_missed_peer() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    let space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    // Both A and B observe the pending recovery.
    a.account
        .roster()
        .apply(proposal.clone(), sample(t1), a.p.crypto())
        .unwrap();
    b.account
        .roster()
        .apply(proposal.clone(), sample(t1), b.p.crypto())
        .unwrap();

    // A denies on an ephemeral transport that drops the broadcast before B sees it.
    let mut dropped = HonestServer::default();
    a.deny_pending(
        &mut dropped,
        proposal_hash,
        sample(t1 + 10),
        &mut VecSink::default(),
    )
    .unwrap();
    assert!(b.account.roster().pending().is_some());

    // A persists its snapshot (section 5 carries the veto) and restarts from restored state.
    let acct_id = a.account.id();
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, a.device.id);
    let snap = a
        .account
        .snapshot_with_spaces(gotthard_testkit::snapshot_export(&a.p), &[&space])
        .unwrap();
    let wire = store
        .seal_with_inventory(None, &snap, &a.p, gotthard_testkit::snapshot_inventory)
        .unwrap();
    let state = store
        .open_with_inventory(
            &wire,
            a.p.crypto(),
            &mut VecSink::default(),
            gotthard_testkit::snapshot_inventory,
        )
        .unwrap();
    let (restored_acct, _spaces) =
        Account::from_restored_with_spaces(&a.p, &a.device, acct_id, state, &[space.id()]).unwrap();
    a.account = restored_acct;
    assert_eq!(a.account.roster().pending_vetoes().count(), 1);
    assert_eq!(
        a.account
            .roster()
            .apply(proposal.clone(), sample(t1 + 15), a.p.crypto()),
        Err(CoreError::PendingVetoed)
    );

    let (retry, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1 + 16)).unwrap();
    assert_eq!(
        a.account
            .roster()
            .apply(retry.clone(), sample(t1 + 16), a.p.crypto()),
        Err(CoreError::RecoveryRateLimited)
    );

    // After restore, A retries its persisted vetoes onto a fresh transport, and B receives it.
    let mut fresh = HonestServer::default();
    // The lists go first: once the veto is there, the honest server refuses `retry` itself.
    for list in chain.iter().chain([&retry]) {
        fresh
            .publish_roster(account, list.tls_serialize_detached().unwrap())
            .unwrap();
    }
    a.retry_pending_vetoes(&mut fresh).unwrap();
    let mut b_sink = VecSink::default();
    b.sync_pending_vetoes(&mut fresh, sample(t1 + 20), &mut b_sink)
        .unwrap();

    assert!(b_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { account: id } if *id == account)));
    assert!(b.account.roster().pending().is_none());
    assert_eq!(b.account.roster().pending_vetoes().count(), 1);

    assert_eq!(
        b.sync_with_events(&mut fresh, sample(t1 + 21), &mut b_sink),
        Err(CoreError::RecoveryRateLimited)
    );
    assert!(b_sink.0.contains(&SecurityEvent::RecoveryRateLimited {
        account,
        parent: parent.roster.version
    }));
    let mut replay = VecSink::default();
    b.sync_with_events(&mut fresh, sample(t1 + 22), &mut replay)
        .unwrap();
    assert!(replay.0.is_empty());

    // After 72 h, both restored A and B converge on the original parent with no fork.
    let after = sample(t1 + RECOVERY_DELAY_SECS);
    for peer in [&mut a, &mut b] {
        assert_eq!(peer.account.roster().effective(after), &parent.roster);
        assert_eq!(peer.account.roster().history().last(), Some(&parent));
    }
    assert!(!b_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::ForkDetected { .. })));
}

#[test]
fn non_delayed_proposal_veto_rejected() {
    let (_server, mut a, b, mut c, _code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let t1 = T + NEW_DEVICE_COOL_OFF_SECS + 100;

    // 1. Pure device addition is never delayed -> PendingVetoInvalid.
    let p_extra = Provider::new().unwrap();
    let d_new = Device::generate(&p_extra, account).unwrap();
    let mut add = parent.roster.clone();
    add.version += 1;
    add.prev = parent.hash(a.p.crypto()).unwrap();
    add.devices.push(RosterEntry {
        device: d_new.id,
        signature_key: d_new.public_key().to_vec(),
        added_at: t1,
    });
    let signed_add = add.sign(a.device.signer(), SignerKind::Device).unwrap();
    let add_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_add.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: signed_add,
    };
    assert_eq!(
        c.account.roster().apply_pending_veto(
            &add_veto,
            sample(t1),
            c.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PendingVetoInvalid)
    );

    // 2. Ordinary revocation of B while established peer C remains is NEVER blocked by a veto
    //    from B (or another device), and under Ruling R1 both orders surface the conflict:
    //    - veto first -> AppliedDespiteVeto (plus ForkDetected when sink wants events);
    //    - install first -> Err(RosterFork) (plus ForkDetected), with no rollback.
    let mut revoke_b = parent.roster.clone();
    revoke_b.version += 1;
    revoke_b.prev = parent.hash(a.p.crypto()).unwrap();
    revoke_b.removals =
        removal_fixture::empty_index_drops(&revoke_b, |e| e.device == b.device.id, a.p.crypto());
    revoke_b.devices.retain(|d| d.device != b.device.id);
    let signed_revoke = revoke_b
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let b_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_revoke.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: signed_revoke.clone(),
    };
    // Order 1 (R1(a)+(d)): target B submits a veto BEFORE A's ordinary revocation arrives at C.
    let mut c_veto_first = c.account.roster().clone();
    let mut sink_first = VecSink::default();
    c_veto_first
        .apply_pending_veto(&b_veto, sample(t1), c.p.crypto(), &mut sink_first)
        .unwrap();
    assert!(sink_first.0.is_empty());
    assert_eq!(
        c_veto_first.apply_with_events(
            signed_revoke.clone(),
            sample(t1),
            c.p.crypto(),
            &mut sink_first,
        ),
        Ok(RosterChange::AppliedDespiteVeto)
    );
    assert!(sink_first.0.contains(&SecurityEvent::ForkDetected {
        account,
        version: signed_revoke.roster.version,
    }));
    assert!(!c_veto_first.contains_key(b.device.public_key(), sample(t1)));

    // Plain apply (NoopSink) also returns AppliedDespiteVeto and still installs the revocation.
    let c_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_revoke.hash(a.p.crypto()).unwrap(), &c.device).unwrap(),
        proposal: signed_revoke.clone(),
    };
    let mut c_peer_veto = c.account.roster().clone();
    c_peer_veto
        .apply_pending_veto(&c_veto, sample(t1), c.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        c_peer_veto.apply(signed_revoke.clone(), sample(t1), c.p.crypto()),
        Ok(RosterChange::AppliedDespiteVeto)
    );
    assert!(!c_peer_veto.contains_key(b.device.public_key(), sample(t1)));

    // Order 2 (R1(b)+(d)): C installs the ordinary revocation first, persists and restores its
    // snapshot, and THEN receives B's late veto -> Err(RosterFork) + ForkDetected, NO rollback!
    let mut sink_after = VecSink::default();
    assert_eq!(
        c.account.roster().apply_with_events(
            signed_revoke.clone(),
            sample(t1),
            c.p.crypto(),
            &mut sink_after
        ),
        Ok(RosterChange::Applied)
    );
    assert!(!c
        .account
        .roster()
        .contains_key(b.device.public_key(), sample(t1)));
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let snap = c.account.snapshot(Vec::new()).unwrap();
    let wire = store.seal(None, &snap, &c.p).unwrap();
    let state = store
        .open(&wire, c.p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored_c = state.roster;
    assert_eq!(
        restored_c.apply_pending_veto(&b_veto, sample(t1 + 10), c.p.crypto(), &mut sink_after),
        Err(CoreError::RosterFork)
    );
    assert!(sink_after.0.contains(&SecurityEvent::ForkDetected {
        account,
        version: signed_revoke.roster.version,
    }));
    // No rollback: B remains removed after the late veto.
    assert!(!restored_c.contains_key(b.device.public_key(), sample(t1 + 10)));
}

#[test]
fn pending_veto_cap_reserves_pending_slot() {
    let (_server, mut a, _b, _c, _code) = three_devices();
    let parent = a.account.roster().history().last().unwrap().clone();
    let parent_hash = parent.hash(a.p.crypto()).unwrap();
    let t1 = T + 500;
    let mut view: RosterView = a.account.roster().clone();
    let mut sink = VecSink::default();

    // Fill MAX_PENDING_VETOES - 1 slots with distinct verified vetoes.
    let make_veto = |i: u64| {
        let mut r = parent.roster.clone();
        r.version += 1;
        r.prev = parent_hash;
        r.recovery_seal_key[0] ^= 1;
        r.devices[0].added_at = i;
        let proposal = r.sign(a.device.signer(), SignerKind::Device).unwrap();
        let hash = proposal.hash(a.p.crypto()).unwrap();
        let veto = PendingVeto::sign(hash, &a.device).unwrap();
        (proposal.clone(), PendingVetoMessage { proposal, veto })
    };

    for i in 0..(MAX_PENDING_VETOES as u64 - 1) {
        let (_, msg) = make_veto(i + 1);
        view.apply_pending_veto(&msg, sample(t1), a.p.crypto(), &mut sink)
            .unwrap();
    }
    assert_eq!(view.pending_vetoes().count(), MAX_PENDING_VETOES - 1);

    // Stage one pending proposal using the final reserved slot.
    let (pending_prop, _) = make_veto(MAX_PENDING_VETOES as u64 + 10);
    let pending_hash = pending_prop.hash(a.p.crypto()).unwrap();
    assert!(matches!(
        view.apply(pending_prop, sample(t1), a.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));

    // An unrelated veto cannot consume the pending proposal's reserved slot or evict a guard.
    let (_, extra_veto) = make_veto(MAX_PENDING_VETOES as u64 + 11);
    assert!(matches!(
        view.apply_pending_veto(&extra_veto, sample(t1), a.p.crypto(), &mut sink),
        Err(CoreError::LimitExceeded { .. })
    ));
    assert_eq!(view.pending_vetoes().count(), MAX_PENDING_VETOES - 1);
    assert!(view.pending().is_some());

    // Vetoing the pending proposal itself ALWAYS succeeds using its reserved slot.
    view.deny_pending(
        pending_hash,
        a.device.signer(),
        sample(t1),
        a.p.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(view.pending_vetoes().count(), MAX_PENDING_VETOES);
    assert!(view.pending().is_none());

    // Once full, another delayed proposal is rejected with LimitExceeded.
    let (overflow_prop, _) = make_veto(MAX_PENDING_VETOES as u64 + 12);
    assert!(matches!(
        view.apply(overflow_prop, sample(t1), a.p.crypto()),
        Err(CoreError::LimitExceeded { .. })
    ));

    // Installing an ordinary successor clears the veto set.
    let mut ordinary = parent.roster.clone();
    ordinary.version += 1;
    ordinary.prev = parent_hash;
    let signed_ord = ordinary
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        view.apply(signed_ord, sample(t1), a.p.crypto()),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.pending_vetoes().count(), 0);
}

#[test]
fn sensitive_peer_removal_denied_after_cool_off_survives_restore() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T));
    // Advance past cool-off for A and B, then add C so C is still in cool-off.
    let t_add_c = T + NEW_DEVICE_COOL_OFF_SECS + 100;
    let mut c = a.add_own_device(&mut server, sample(t_add_c));
    b.sync(&mut server, sample(t_add_c)).unwrap();
    let parent = a.account.roster().history().last().unwrap().clone();

    // At t_add_c + 10 (C is still in 24 h cool-off), A proposes removing B.
    // Because no *established* peer remains, this is a Q2.4 sensitive change.
    let mut remove_b = parent.roster.clone();
    remove_b.version += 1;
    remove_b.prev = parent.hash(a.p.crypto()).unwrap();
    remove_b.removals =
        removal_fixture::empty_index_drops(&remove_b, |e| e.device == b.device.id, a.p.crypto());
    remove_b.devices.retain(|d| d.device != b.device.id);
    let proposal = remove_b
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    let t_stage = t_add_c + 10;
    for peer in [&mut a, &mut b, &mut c] {
        assert!(matches!(
            peer.account
                .roster()
                .apply(proposal.clone(), sample(t_stage), peer.p.crypto()),
            Ok(RosterChange::PendingRecovery { .. })
        ));
    }

    // At t_stage + 25 h (C's cool-off has ended, still inside the 72 h delay),
    // B and C concurrently deny the pending sensitive change.
    let t_deny = t_stage + NEW_DEVICE_COOL_OFF_SECS + 3_600;
    let mut sink = VecSink::default();
    b.deny_pending(&mut server, proposal_hash, sample(t_deny), &mut sink)
        .unwrap();
    c.deny_pending(&mut server, proposal_hash, sample(t_deny), &mut sink)
        .unwrap();
    for peer in [&mut a, &mut b, &mut c] {
        peer.sync_pending_vetoes(&mut server, sample(t_deny + 5), &mut sink)
            .unwrap();
    }

    // C persists and restores its snapshot after cool-off ended: section 5 must still verify cleanly.
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let snap = c.account.snapshot(Vec::new()).unwrap();
    let wire = store.seal(None, &snap, &c.p).unwrap();
    let state = store
        .open(&wire, c.p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored = Account::from_restored(&c.p, &c.device, c.account.id(), state).unwrap();
    assert_eq!(restored.roster().pending_vetoes().count(), 1);
    let after = sample(t_stage + RECOVERY_DELAY_SECS);
    assert_eq!(restored.roster().effective(after), &parent.roster);
    // Under Ruling R1(a)+(d), once C's cool-off has ended, C classifies `remove_b` as ordinary
    // when it arrives, so it installs with `AppliedDespiteVeto` (never blocking ordinary revocation,
    // and never installing silently).
    let mut replay_sink = VecSink::default();
    assert_eq!(
        restored.roster().apply_with_events(
            proposal.clone(),
            after,
            c.p.crypto(),
            &mut replay_sink
        ),
        Ok(RosterChange::AppliedDespiteVeto)
    );
    assert!(replay_sink.0.contains(&SecurityEvent::ForkDetected {
        account: a.device.account,
        version: proposal.roster.version,
    }));
}

#[test]
fn veto_first_across_cool_off_emits_fork_detected_never_silent() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T));
    let t_add_c = T + NEW_DEVICE_COOL_OFF_SECS + 100;
    let mut c = a.add_own_device(&mut server, sample(t_add_c));
    b.sync(&mut server, sample(t_add_c)).unwrap();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();

    // At t_add_c + 10 (C is still in 24 h cool-off), A proposes removing B.
    let mut remove_b = parent.roster.clone();
    remove_b.version += 1;
    remove_b.prev = parent.hash(a.p.crypto()).unwrap();
    remove_b.removals =
        removal_fixture::empty_index_drops(&remove_b, |e| e.device == b.device.id, a.p.crypto());
    remove_b.devices.retain(|d| d.device != b.device.id);
    let proposal = remove_b
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    // B sees the proposal while C is in cool-off, stages it, and vetoes it (staying on parent).
    let t_stage = t_add_c + 10;
    assert!(matches!(
        b.account
            .roster()
            .apply(proposal.clone(), sample(t_stage), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let veto_b = b
        .account
        .roster()
        .deny_pending(
            proposal_hash,
            b.device.signer(),
            sample(t_stage + 10),
            b.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // C MISSED the proposal. After C's cool-off has ended (t_stage + 25 h), C receives B's veto
    // FIRST, and THEN receives the proposal. C must NEVER silently install it: both plain `apply`
    // and `apply_with_events` return `AppliedDespiteVeto` (and `apply_with_events` emits ForkDetected).
    let t_after_cool_off = t_stage + NEW_DEVICE_COOL_OFF_SECS + 3_600;
    let mut c_plain = c.account.roster().clone();
    c_plain
        .apply_pending_veto(
            &veto_b,
            sample(t_after_cool_off),
            c.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        c_plain.apply(proposal.clone(), sample(t_after_cool_off + 1), c.p.crypto()),
        Ok(RosterChange::AppliedDespiteVeto)
    );

    let mut c_sink = VecSink::default();
    c.account
        .roster()
        .apply_pending_veto(&veto_b, sample(t_after_cool_off), c.p.crypto(), &mut c_sink)
        .unwrap();
    assert!(c_sink.0.is_empty());

    let res = c.account.roster().apply_with_events(
        proposal.clone(),
        sample(t_after_cool_off + 1),
        c.p.crypto(),
        &mut c_sink,
    );
    assert_eq!(res, Ok(RosterChange::AppliedDespiteVeto));
    assert!(
        c_sink.0.contains(&SecurityEvent::ForkDetected {
            account,
            version: proposal.roster.version,
        }),
        "veto-first cool-off race must emit ForkDetected, never install silently; got {:?}",
        c_sink.0
    );
}

#[test]
fn late_recovery_veto_after_restore_still_reports_fork_detected() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    a.account
        .roster()
        .apply(proposal.clone(), sample(t1), a.p.crypto())
        .unwrap();
    b.account
        .roster()
        .apply(proposal.clone(), sample(t1), b.p.crypto())
        .unwrap();
    let veto = a
        .account
        .roster()
        .deny_pending(
            proposal_hash,
            a.device.signer(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // B promotes the recovery after 72 h, then saves and restores its snapshot.
    let after = sample(t1 + RECOVERY_DELAY_SECS);
    assert_eq!(b.account.roster().effective(after), &proposal.roster);
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, b.device.id);
    let snap = b.account.snapshot(Vec::new()).unwrap();
    let wire = store.seal(None, &snap, &b.p).unwrap();
    let state = store
        .open(&wire, b.p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored_b = state.roster;

    // Late veto arriving after restore still detects the fork (no section-5 promotion metadata needed).
    let mut sink = VecSink::default();
    assert_eq!(
        restored_b.apply_pending_veto(&veto, after, b.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::ForkDetected {
            account,
            version: proposal.roster.version,
        }]
    );

    // A device that joined over that settled chain via `from_history` ALSO detects the late veto (N1).
    let history: Vec<_> = restored_b.history().cloned().collect();
    let mut joined = RosterView::from_history(&history, after, b.p.crypto()).unwrap();
    let mut joined_sink = VecSink::default();
    assert_eq!(
        joined.apply_pending_veto(&veto, after, b.p.crypto(), &mut joined_sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        joined_sink.0,
        vec![SecurityEvent::ForkDetected {
            account,
            version: proposal.roster.version,
        }]
    );
}

#[test]
fn deny_and_apply_veto_after_maturity_report_completed_transition() {
    let (_server, mut a, mut b, _c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    a.account
        .roster()
        .apply(proposal.clone(), sample(t1), a.p.crypto())
        .unwrap();
    b.account
        .roster()
        .apply(proposal.clone(), sample(t1), b.p.crypto())
        .unwrap();
    let veto_early = a
        .account
        .roster()
        .clone()
        .deny_pending(
            proposal_hash,
            a.device.signer(),
            sample(t1 + 10),
            a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

    // 1. deny_pending is the VERY FIRST call after both clocks have matured (no prior effective()).
    let after = sample(t1 + RECOVERY_DELAY_SECS);
    let mut deny_sink = VecSink::default();
    assert_eq!(
        a.account.roster().deny_pending(
            proposal_hash,
            a.device.signer(),
            after,
            a.p.crypto(),
            &mut deny_sink,
        ),
        Err(CoreError::NoPendingProposal)
    );
    assert!(deny_sink
        .0
        .contains(&SecurityEvent::RecoveryCompleted { account }));
    assert!(deny_sink.0.contains(&SecurityEvent::DeviceAdded {
        account,
        device: new_device.id,
    }));

    // 2. apply_pending_veto is the VERY FIRST call after both clocks have matured on B.
    let mut apply_sink = VecSink::default();
    assert_eq!(
        b.account
            .roster()
            .apply_pending_veto(&veto_early, after, b.p.crypto(), &mut apply_sink),
        Err(CoreError::RosterFork)
    );
    assert!(apply_sink
        .0
        .contains(&SecurityEvent::RecoveryCompleted { account }));
    assert!(apply_sink.0.contains(&SecurityEvent::DeviceAdded {
        account,
        device: new_device.id,
    }));
    assert!(apply_sink.0.contains(&SecurityEvent::ForkDetected {
        account,
        version: proposal.roster.version,
    }));
}

#[test]
fn veto_of_another_recovery_prevents_pending_recovery_from_maturing() {
    let (_, mut observer, mut survivor, _, code) = three_devices();
    let account = observer.device.account;
    let crypto = observer.p.crypto();
    let chain: Vec<_> = observer.account.roster().history().cloned().collect();
    let parent = chain.last().unwrap();
    let now = sample(T + 500);
    let proposal = || {
        let device = Device::generate(&observer.p, account).unwrap();
        start_recovery(&observer.p, &code, &chain, &device, now)
            .unwrap()
            .0
    };
    let pending = proposal();
    let other = proposal();
    let other_hash = other.hash(crypto).unwrap();
    let survivor_view = survivor.account.roster();
    survivor_view.apply(other, now, crypto).unwrap();
    let veto = survivor_view
        .deny_pending(
            other_hash,
            survivor.device.signer(),
            now,
            crypto,
            &mut VecSink::default(),
        )
        .unwrap();
    let roster = observer.account.roster();
    assert!(matches!(
        roster.apply(pending.clone(), now, crypto),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let before_veto = roster.encode_state().unwrap();
    let mut sink = VecSink::default();
    roster
        .apply_pending_veto(&veto, now, crypto, &mut sink)
        .unwrap();
    roster
        .apply_pending_veto(&veto, now, crypto, &mut sink)
        .unwrap();
    assert_eq!(roster.pending_vetoes().count(), 1);
    let after = sample(T + 500 + RECOVERY_DELAY_SECS);
    assert_eq!(
        roster.effective_with_events(after, crypto, &mut sink),
        &parent.roster
    );
    assert_eq!(sink.0, [SecurityEvent::RecoveryCancelled { account }]);

    // Older snapshots could retain A in section 2 alongside the valid veto for B in section 5.
    let mut legacy = observer.account.snapshot(Vec::new()).unwrap();
    let (_, section) = legacy
        .sections
        .iter_mut()
        .find(|(id, _)| *id == gotthard_core::store::ROSTER_VIEW)
        .unwrap();
    *section = before_veto;
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, observer.device.id);
    let wire = store.seal(None, &legacy, &observer.p).unwrap();
    let mut restored = store.open(&wire, crypto, &mut sink).unwrap().roster;
    assert!(restored.pending().is_none());
    for view in [observer.account.roster(), &mut restored] {
        assert_eq!(view.effective(after), &parent.roster);
        sink.0.clear();
        assert_eq!(
            view.apply_with_events(pending.clone(), after, crypto, &mut sink),
            Err(CoreError::RecoveryRateLimited)
        );
        assert_eq!(
            sink.0,
            [SecurityEvent::RecoveryRateLimited {
                account,
                parent: parent.roster.version
            }]
        );
    }
}

#[test]
fn sync_polls_vetoes_and_skips_junk_blobs() {
    let (mut server, mut a, mut b, mut c, code) = three_devices();
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();

    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_device = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_device, sample(t1)).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    // Publish recovery proposal to server log and stage it on A and C.
    server
        .publish_roster(account, proposal.tls_serialize_detached().unwrap())
        .unwrap();
    a.account
        .roster()
        .apply(proposal.clone(), sample(t1), a.p.crypto())
        .unwrap();
    c.account
        .roster()
        .apply(proposal.clone(), sample(t1), c.p.crypto())
        .unwrap();

    // Inject junk/garbled, cross-account (N2), wrong-parent (N2), and bad-sig blobs
    // lexicographically BEFORE the real veto.
    let mut acct_hex = String::new();
    for byte in &account.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut acct_hex, "{byte:02x}");
    }
    server.put_blob(
        format!("pending-veto/{acct_hex}/0000_garbled").into_bytes(),
        vec![0xFF, 0x00, 0x42],
    );
    // Cross-account valid veto at the exact same version (Codex N2).
    let mut other_server = HonestServer::default();
    let (mut other_a, other_code) = TestClient::first_device(&mut other_server, sample(T));
    let mut other_b = other_a.add_own_device(&mut other_server, sample(T));
    let _other_c = other_a.add_own_device(&mut other_server, sample(T));
    other_b.sync(&mut other_server, sample(T)).unwrap();
    let other_chain: Vec<_> = other_a.account.roster().history().cloned().collect();
    let p_other = Provider::new().unwrap();
    let other_rec_dev = Device::generate(&p_other, other_a.device.account).unwrap();
    let (other_prop, _) = start_recovery(
        &p_other,
        &other_code,
        &other_chain,
        &other_rec_dev,
        sample(t1),
    )
    .unwrap();
    let other_hash = other_prop.hash(other_a.p.crypto()).unwrap();
    other_a
        .account
        .roster()
        .apply(other_prop, sample(t1), other_a.p.crypto())
        .unwrap();
    let cross_acct_veto = other_a
        .account
        .roster()
        .deny_pending(
            other_hash,
            other_a.device.signer(),
            sample(t1 + 5),
            other_a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    server.put_blob(
        format!("pending-veto/{acct_hex}/0001_cross_account").into_bytes(),
        cross_acct_veto.tls_serialize_detached().unwrap(),
    );

    // Same-account wrong-parent veto at the same version (Codex N2).
    let mut wrong_parent_roster = proposal.roster.clone();
    wrong_parent_roster.prev[0] ^= 0xFF;
    let wrong_parent_prop = wrong_parent_roster
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let wrong_parent_veto = PendingVetoMessage {
        veto: PendingVeto::sign(wrong_parent_prop.hash(a.p.crypto()).unwrap(), &a.device).unwrap(),
        proposal: wrong_parent_prop,
    };
    server.put_blob(
        format!("pending-veto/{acct_hex}/0002_wrong_parent").into_bytes(),
        wrong_parent_veto.tls_serialize_detached().unwrap(),
    );

    let mut real_veto = a
        .deny_pending(
            &mut server,
            proposal_hash,
            sample(t1 + 10),
            &mut VecSink::default(),
        )
        .unwrap();
    real_veto.veto.sig[0] ^= 1;
    server.put_blob(
        format!("pending-veto/{acct_hex}/0003_bad_sig").into_bytes(),
        real_veto.tls_serialize_detached().unwrap(),
    );

    // Now A adds a new device D (ordinary successor at the same version as the vetoed recovery).
    let d = a.add_own_device(&mut server, sample(t1 + 20));

    // C still had the recovery pending and has not synced vetoes yet; B hasn't synced either.
    // Both call sync(): it polls vetoes up front, skips the garbled/cross-account/bad-sig blobs,
    // applies A's valid veto, skips the published vetoed recovery in the roster log, and installs D!
    for peer in [&mut b, &mut c] {
        peer.sync(&mut server, sample(t1 + 30)).unwrap();
        assert!(peer.account.roster().pending().is_none());
        assert!(peer
            .account
            .roster()
            .contains_key(d.device.public_key(), sample(t1 + 30)));
    }
}

/// Helper: publish an ordinary removal of `target` by `remover` (both signed roster and MLS Remove).
fn publish_ordinary_removal(
    server: &mut HonestServer,
    remover: &mut TestClient,
    target: &TestClient,
    now: u64,
) -> gotthard_core::roster::SignedRoster {
    let tip = remover.account.roster().history().last().unwrap().clone();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(remover.p.crypto()).unwrap();
    next.removals = removal_fixture::empty_index_drops(
        &next,
        |e| e.device == target.device.id,
        remover.p.crypto(),
    );
    next.devices.retain(|d| d.device != target.device.id);
    let signed = next
        .sign(remover.device.signer(), SignerKind::Device)
        .unwrap();
    let mut sender = MlsGroup::load(
        remover.p.storage(),
        &GroupId::from_slice(&remover.account.id().0),
    )
    .unwrap()
    .unwrap();
    let removed = sender
        .members()
        .find(|m| m.signature_key == target.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = sender
        .remove_members(&remover.p, remover.device.signer(), &[removed])
        .unwrap();
    server
        .publish_roster(
            remover.device.account,
            signed.tls_serialize_detached().unwrap(),
        )
        .unwrap();
    server.post(
        remover.account.id().0,
        commit.tls_serialize_detached().unwrap(),
    );
    let _ = now;
    signed
}

#[test]
fn r1_outcomes_through_plain_apply_and_testkit_sync() {
    let t_after_cool = T + NEW_DEVICE_COOL_OFF_SECS + 100;

    // 1. Veto first, then ordinary removal arrives (peer C never staged any proposal).
    //    Tested through BOTH plain `apply` (NoopSink) AND `TestClient::sync`.
    {
        let (mut server, mut a, b, mut c, _code) = three_devices();
        let account = a.device.account;
        let tip = a.account.roster().history().last().unwrap().clone();
        let mut next = tip.roster.clone();
        next.version += 1;
        next.prev = tip.hash(a.p.crypto()).unwrap();
        next.removals =
            removal_fixture::empty_index_drops(&next, |e| e.device == b.device.id, a.p.crypto());
        next.devices.retain(|d| d.device != b.device.id);
        let signed_remove = next.sign(a.device.signer(), SignerKind::Device).unwrap();
        let b_veto = PendingVetoMessage {
            veto: PendingVeto::sign(signed_remove.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
            proposal: signed_remove.clone(),
        };

        // 1a. Plain `apply` (NoopSink) on a clone of C that never staged the proposal.
        let mut c_plain = c.account.roster().clone();
        c_plain
            .apply_pending_veto(
                &b_veto,
                sample(t_after_cool),
                c.p.crypto(),
                &mut VecSink::default(),
            )
            .unwrap();
        assert_eq!(
            c_plain.apply(
                signed_remove.clone(),
                sample(t_after_cool + 1),
                c.p.crypto()
            ),
            Ok(RosterChange::AppliedDespiteVeto)
        );
        assert!(!c_plain.contains_key(b.device.public_key(), sample(t_after_cool + 1)));

        // 1b. Through `TestClient::sync`: B puts its veto on the server BEFORE A publishes the
        //     ordinary removal + MLS Remove commit; C syncs and observes "AppliedDespiteVeto"
        //     while the ordinary revocation still goes through.
        let mut acct_hex = String::new();
        for byte in &account.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut acct_hex, "{byte:02x}");
        }
        server.put_blob(
            format!("pending-veto/{acct_hex}/b_veto").into_bytes(),
            b_veto.tls_serialize_detached().unwrap(),
        );
        c.sync(&mut server, sample(t_after_cool)).unwrap();
        assert_eq!(c.account.roster().pending_vetoes().count(), 1);
        let published = publish_ordinary_removal(&mut server, &mut a, &b, t_after_cool + 1);
        assert_eq!(published, signed_remove);
        let events = c.sync(&mut server, sample(t_after_cool + 1)).unwrap();
        assert!(
            events.iter().any(|e| e == "AppliedDespiteVeto"),
            "sync must surface AppliedDespiteVeto; got {events:?}"
        );
        assert!(events.iter().any(|e| e == "DeviceRemoved"));
        assert!(!c
            .account
            .roster()
            .contains_key(b.device.public_key(), sample(t_after_cool + 1)));
    }

    // 2. Veto first, then delayed proposal arrives (peer C never staged it).
    //    Plain `apply` -> Err(PendingVetoed); `TestClient::sync` -> stays on parent, not staged.
    {
        let (mut server, mut a, _b, mut c, code) = three_devices();
        let account = a.device.account;
        let parent = a.account.roster().history().last().unwrap().clone();
        let chain: Vec<_> = a.account.roster().history().cloned().collect();
        let p_new = Provider::new().unwrap();
        let new_dev = Device::generate(&p_new, account).unwrap();
        let (proposal, _) =
            start_recovery(&p_new, &code, &chain, &new_dev, sample(t_after_cool)).unwrap();
        let veto = PendingVetoMessage {
            veto: PendingVeto::sign(proposal.hash(a.p.crypto()).unwrap(), &a.device).unwrap(),
            proposal: proposal.clone(),
        };
        let mut c_plain = c.account.roster().clone();
        c_plain
            .apply_pending_veto(
                &veto,
                sample(t_after_cool),
                c.p.crypto(),
                &mut VecSink::default(),
            )
            .unwrap();
        assert_eq!(
            c_plain.apply(proposal.clone(), sample(t_after_cool + 1), c.p.crypto()),
            Err(CoreError::PendingVetoed)
        );
        assert!(c_plain.pending().is_none());

        let mut acct_hex = String::new();
        for byte in &account.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut acct_hex, "{byte:02x}");
        }
        server.put_blob(
            format!("pending-veto/{acct_hex}/a_veto").into_bytes(),
            veto.tls_serialize_detached().unwrap(),
        );
        server
            .publish_roster(account, proposal.tls_serialize_detached().unwrap())
            .unwrap();
        assert_eq!(
            c.sync(&mut server, sample(t_after_cool + 1)),
            Err(CoreError::PendingVetoed)
        );
        assert!(c.account.roster().pending().is_none());
        assert_eq!(
            c.account
                .roster()
                .effective(sample(t_after_cool + RECOVERY_DELAY_SECS)),
            &parent.roster
        );
    }

    // 3. Ordinary install first, then late veto (peer C never staged any proposal).
    //    Plain `apply_pending_veto` AND `TestClient::sync` return Err(RosterFork) with NO rollback.
    {
        let (mut server, mut a, b, mut c, _code) = three_devices();
        let account = a.device.account;
        let signed_remove = publish_ordinary_removal(&mut server, &mut a, &b, t_after_cool);
        let events = c.sync(&mut server, sample(t_after_cool)).unwrap();
        assert!(events.iter().any(|e| e == "DeviceRemoved"));
        assert!(!c
            .account
            .roster()
            .contains_key(b.device.public_key(), sample(t_after_cool)));

        let late_veto = PendingVetoMessage {
            veto: PendingVeto::sign(signed_remove.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
            proposal: signed_remove.clone(),
        };
        // Plain `apply_pending_veto` on a clone (NoopSink & VecSink).
        let mut c_plain = c.account.roster().clone();
        let mut sink = VecSink::default();
        assert_eq!(
            c_plain.apply_pending_veto(
                &late_veto,
                sample(t_after_cool + 5),
                c.p.crypto(),
                &mut sink
            ),
            Err(CoreError::RosterFork)
        );
        assert_eq!(
            sink.0,
            vec![SecurityEvent::ForkDetected {
                account,
                version: signed_remove.roster.version,
            }]
        );
        assert!(!c_plain.contains_key(b.device.public_key(), sample(t_after_cool + 5)));

        // Through `TestClient::sync`: late veto in `pending-veto/` returns Err(RosterFork), no rollback.
        let mut acct_hex = String::new();
        for byte in &account.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut acct_hex, "{byte:02x}");
        }
        server.put_blob(
            format!("pending-veto/{acct_hex}/late_veto").into_bytes(),
            late_veto.tls_serialize_detached().unwrap(),
        );
        assert_eq!(
            c.sync(&mut server, sample(t_after_cool + 5)),
            Err(CoreError::RosterFork)
        );
        assert!(!c
            .account
            .roster()
            .contains_key(b.device.public_key(), sample(t_after_cool + 5)));
    }

    // 4. Promoted delayed install first, then late veto through `TestClient::sync` -> Err(RosterFork).
    {
        let (mut server, mut a, _b, mut c, code) = three_devices();
        let account = a.device.account;
        let chain: Vec<_> = a.account.roster().history().cloned().collect();
        let p_new = Provider::new().unwrap();
        let new_dev = Device::generate(&p_new, account).unwrap();
        let (proposal, _) =
            start_recovery(&p_new, &code, &chain, &new_dev, sample(t_after_cool)).unwrap();
        let late_veto = PendingVetoMessage {
            veto: PendingVeto::sign(proposal.hash(a.p.crypto()).unwrap(), &a.device).unwrap(),
            proposal: proposal.clone(),
        };
        server
            .publish_roster(account, proposal.tls_serialize_detached().unwrap())
            .unwrap();
        c.sync(&mut server, sample(t_after_cool)).unwrap();
        assert!(c.account.roster().pending().is_some());
        let after = sample(t_after_cool + RECOVERY_DELAY_SECS);
        assert_eq!(c.account.roster().effective(after), &proposal.roster);
        let mut acct_hex = String::new();
        for byte in &account.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut acct_hex, "{byte:02x}");
        }
        server.put_blob(
            format!("pending-veto/{acct_hex}/late_rec_veto").into_bytes(),
            late_veto.tls_serialize_detached().unwrap(),
        );
        assert_eq!(c.sync(&mut server, after), Err(CoreError::RosterFork));
        assert_eq!(c.account.roster().effective(after), &proposal.roster);
    }
}

#[test]
fn sync_propagates_local_veto_capacity_error_not_swallowed() {
    let (mut server, mut a, _b, mut c, _code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let parent_hash = parent.hash(a.p.crypto()).unwrap();
    let t1 = T + 500;

    let make_veto = |i: u64| {
        let mut r = parent.roster.clone();
        r.version += 1;
        r.prev = parent_hash;
        r.recovery_seal_key[0] ^= 1;
        r.devices[0].added_at = i;
        let proposal = r.sign(a.device.signer(), SignerKind::Device).unwrap();
        let hash = proposal.hash(a.p.crypto()).unwrap();
        let veto = PendingVeto::sign(hash, &a.device).unwrap();
        PendingVetoMessage { proposal, veto }
    };

    // Saturate C's local veto table to MAX_PENDING_VETOES.
    let mut sink = VecSink::default();
    for i in 0..MAX_PENDING_VETOES as u64 {
        let msg = make_veto(i + 1);
        c.account
            .roster()
            .apply_pending_veto(&msg, sample(t1), c.p.crypto(), &mut sink)
            .unwrap();
    }
    assert_eq!(
        c.account.roster().pending_vetoes().count(),
        MAX_PENDING_VETOES
    );

    // Publish one more valid veto on the server: sync_pending_vetoes MUST return Err(LimitExceeded),
    // never log and skip it as invalid input (Codex N2).
    let overflow = make_veto(MAX_PENDING_VETOES as u64 + 10);
    let mut acct_hex = String::new();
    for byte in &account.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut acct_hex, "{byte:02x}");
    }
    server.put_blob(
        format!("pending-veto/{acct_hex}/overflow").into_bytes(),
        overflow.tls_serialize_detached().unwrap(),
    );
    assert!(matches!(
        c.sync_pending_vetoes(&mut server, sample(t1 + 1), &mut sink),
        Err(CoreError::LimitExceeded {
            what: "pending vetoes"
        })
    ));
}

#[test]
fn sync_broadcasts_auto_expiry_veto_and_keeps_retry_state() {
    let t_exp = T + DEVICE_EXPIRY_SECS + 100;

    // 1. Standalone self-targeted expiry (no commit): B syncs, immediately broadcasts its veto,
    //    and retains retry state in `pending_vetoes()`.
    {
        let (mut server, mut a, mut b, mut c, _code) = three_devices();
        let account = a.device.account;
        let expiry = a
            .account
            .expire_at_once(&a.p, b.device.id, sample(t_exp), &mut VecSink::default())
            .unwrap();
        server
            .publish_roster(account, expiry.tls_serialize_detached().unwrap())
            .unwrap();

        let events = b.sync(&mut server, sample(t_exp + 1)).unwrap();
        assert!(events.iter().any(|e| e == "PendingVeto"));
        assert_eq!(b.account.roster().pending_vetoes().count(), 1);
        assert_eq!(server.list_blobs(b"pending-veto/").len(), 1);

        // Peer C syncs and receives B's auto-broadcast veto, reporting PendingVetoed for the
        // published expiry while staying on the parent roster and not blocking later syncs.
        assert_eq!(
            c.sync(&mut server, sample(t_exp + 2)),
            Err(CoreError::PendingVetoed)
        );
        assert!(c.sync(&mut server, sample(t_exp + 3)).unwrap().is_empty());
        assert!(c.account.roster().pending().is_none());
        assert_eq!(c.account.roster().pending_vetoes().count(), 1);
    }

    // 2. Self-targeted expiry AND an ordinary successor (+ commit) at the SAME version `next_version`,
    //    testing BOTH orderings (expiry before ordinary AND ordinary before expiry): the auto-veto
    //    returned by core MUST be broadcast onto the server (never dropped, Codex N3).
    //    An honest server refuses an expiry that comes second as "already took effect", so this
    //    one is dishonest.
    for expiry_first in [true, false] {
        let mut server = gotthard_testkit::MaliciousServer::default();
        let (mut a, mut b, mut c, _code) = three_devices_on(&mut server);
        let account = a.device.account;
        server.attack(gotthard_testkit::Attack::DeliverLateObjects { account });
        let expiry = a
            .account
            .expire_at_once(&a.p, b.device.id, sample(t_exp), &mut VecSink::default())
            .unwrap();
        if expiry_first {
            server
                .publish_roster(account, expiry.tls_serialize_detached().unwrap())
                .unwrap();
        }
        // C (at the same parent version) approves a new device D (ordinary successor + commit).
        let d = c.add_own_device(&mut server, sample(t_exp + 1));
        if !expiry_first {
            server
                .publish_roster(account, expiry.tls_serialize_detached().unwrap())
                .unwrap();
        }

        let events = b.sync(&mut server, sample(t_exp + 2)).unwrap();
        assert!(
            events.iter().any(|e| e == "PendingVeto"),
            "expiry_first={expiry_first}: sync must emit/broadcast auto-expiry veto; got {events:?}"
        );
        assert!(events.iter().any(|e| e == "DeviceAdded"));
        assert!(b
            .account
            .roster()
            .contains_key(d.device.public_key(), sample(t_exp + 2)));
        assert_eq!(
            server.list_blobs(b"pending-veto/").len(),
            1,
            "expiry_first={expiry_first}: auto-expiry veto must be broadcast on server"
        );
    }

    // 3. Account commit queued with ONLY a self-targeted expiry at `next_version`:
    //    `sync` broadcasts the veto, persists retry state in `pending_vetoes()`, and returns PendingVetoed.
    {
        let (mut server, mut a, mut b, _c, _code) = three_devices();
        let account = a.device.account;
        let expiry = a
            .account
            .expire_at_once(&a.p, b.device.id, sample(t_exp), &mut VecSink::default())
            .unwrap();
        server
            .publish_roster(account, expiry.tls_serialize_detached().unwrap())
            .unwrap();
        server.post(a.account.id().0, vec![0xDE, 0xAD]);

        assert_eq!(
            b.sync(&mut server, sample(t_exp + 1)),
            Err(CoreError::PendingVetoed)
        );
        assert_eq!(b.account.roster().pending_vetoes().count(), 1);
        assert_eq!(server.list_blobs(b"pending-veto/").len(), 1);
        // With the queue entry gone, that same local veto has no second report due.
        assert!(b
            .sync(&mut HonestServer::default(), sample(t_exp + 2))
            .unwrap()
            .is_empty());
    }
}

#[test]
fn select_settled_chain_bounds_history_and_indexes_once() {
    let (mut server, mut a, _b, _c, code) = three_devices();
    let account = a.device.account;
    let base: Vec<_> = a.account.roster().history().cloned().collect();
    let t1 = T + 500;
    let p_new = Provider::new().unwrap();
    let new_dev = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &base, &new_dev, sample(t1)).unwrap();

    // Publish a recovery proposal at version 3, then add a real device D at version 3.
    server
        .publish_roster(account, proposal.tls_serialize_detached().unwrap())
        .unwrap();
    let _d = a.add_own_device(&mut server, sample(t1 + 10));
    let all: Vec<_> = server
        .rosters(account)
        .iter()
        .map(|raw| gotthard_core::decode_exact(raw).unwrap())
        .collect();
    assert_eq!(all.len(), 5); // v0, v1, v2, v3-recovery, v3-add
    let settled = select_settled_chain(all, a.p.crypto()).unwrap();
    assert_eq!(settled.len(), 4); // v0, v1, v2, v3-add
    assert_eq!(
        settled.last().unwrap(),
        a.account.roster().history().last().unwrap()
    );

    // 1. Linear log exceeding MAX_HISTORY_WALK edges -> LimitExceeded.
    let genesis = base[0].clone();
    let mut too_long_linear = Vec::with_capacity(MAX_HISTORY_WALK + 2);
    for v in 0..=(MAX_HISTORY_WALK as u64 + 1) {
        let mut r = genesis.clone();
        r.roster.version = v;
        too_long_linear.push(r);
    }
    assert!(matches!(
        select_settled_chain(too_long_linear, a.p.crypto()),
        Err(CoreError::LimitExceeded {
            what: "history edges"
        })
    ));

    // 2. Non-linear log whose tip version exceeds MAX_HISTORY_WALK -> LimitExceeded before indexing.
    let mut high_tip = genesis.clone();
    high_tip.roster.version = MAX_HISTORY_WALK as u64 + 1;
    assert!(matches!(
        select_settled_chain(vec![genesis.clone(), high_tip], a.p.crypto()),
        Err(CoreError::LimitExceeded {
            what: "history edges"
        })
    ));

    // 3. Oversized duplicate-version log exceeding MAX_WRAP_SLICE_PER_CALL -> LimitExceeded.
    let too_many_dups = vec![genesis; MAX_WRAP_SLICE_PER_CALL + 1];
    assert!(matches!(
        select_settled_chain(too_many_dups, a.p.crypto()),
        Err(CoreError::LimitExceeded {
            what: "history edges"
        })
    ));
}

#[test]
fn semantic_noop_refused_before_same_signer_fork() {
    let (_server, mut a, mut b, _c, _code) = three_devices();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();
    let t1 = T + NEW_DEVICE_COOL_OFF_SECS + 100;

    // A stages a sensitive device change (rotating recovery seal key).
    let mut sens = parent.roster.clone();
    sens.version += 1;
    sens.prev = parent.hash(a.p.crypto()).unwrap();
    sens.recovery_seal_key[0] ^= 0xAA;
    let sens_prop = sens.sign(a.device.signer(), SignerKind::Device).unwrap();

    let mut view = b.account.roster().clone();
    assert!(matches!(
        view.apply(sens_prop.clone(), sample(t1), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));

    // 1. Reordering devices (same set of (device, key) pairs) is a semantic no-op (Opus m1):
    //    must return PendingVetoRequired for BOTH another signer (B) AND the same signer (A),
    //    with ZERO ForkDetected events (Codex minor remainder)!
    let mut reordered = parent.roster.clone();
    reordered.version += 1;
    reordered.prev = parent.hash(a.p.crypto()).unwrap();
    reordered.devices.reverse();
    let reordered_by_b = reordered
        .clone()
        .sign(b.device.signer(), SignerKind::Device)
        .unwrap();
    let reordered_by_a = reordered
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();

    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(reordered_by_b, sample(t1 + 1), b.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoRequired)
    );
    assert_eq!(
        view.apply_with_events(reordered_by_a, sample(t1 + 2), b.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoRequired)
    );

    // 2. Editing cosmetic `added_at` metadata on a retained device is ALSO a semantic no-op (Opus m1).
    let mut bumped_meta = parent.roster.clone();
    bumped_meta.version += 1;
    bumped_meta.prev = parent.hash(a.p.crypto()).unwrap();
    bumped_meta.devices[0].added_at = t1 + 999;
    let bumped_by_b = bumped_meta
        .clone()
        .sign(b.device.signer(), SignerKind::Device)
        .unwrap();
    let bumped_by_a = bumped_meta
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        view.apply_with_events(bumped_by_b, sample(t1 + 3), b.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoRequired)
    );
    assert_eq!(
        view.apply_with_events(bumped_by_a, sample(t1 + 4), b.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoRequired)
    );

    // 3. Exact no-op by the SAME signer (A) also returns PendingVetoRequired, NOT RosterFork.
    let mut exact_noop = parent.roster.clone();
    exact_noop.version += 1;
    exact_noop.prev = parent.hash(a.p.crypto()).unwrap();
    let noop_by_a = exact_noop
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        view.apply_with_events(noop_by_a, sample(t1 + 5), b.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoRequired)
    );

    // Pending proposal is still intact and ZERO ForkDetected events fired for any no-op!
    assert_eq!(view.pending().map(|(r, _)| r), Some(&sens_prop));
    assert!(
        sink.0.is_empty(),
        "semantic no-ops must never emit ForkDetected; got {:?}",
        sink.0
    );

    // 4. Genuine ordinary change (adding a device) by the SAME signer (A) STILL triggers RosterFork
    //    and ForkDetected, while by a DIFFERENT signer (B) it supersedes with RecoveryCancelled.
    let p_extra = Provider::new().unwrap();
    let d_new = Device::generate(&p_extra, account).unwrap();
    let mut genuine = parent.roster.clone();
    genuine.version += 1;
    genuine.prev = parent.hash(a.p.crypto()).unwrap();
    genuine.devices.push(RosterEntry {
        device: d_new.id,
        signature_key: d_new.public_key().to_vec(),
        added_at: t1 + 10,
    });
    let genuine_by_a = genuine
        .clone()
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let genuine_by_b = genuine.sign(b.device.signer(), SignerKind::Device).unwrap();

    assert_eq!(
        view.apply_with_events(genuine_by_a, sample(t1 + 6), b.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert!(sink.0.contains(&SecurityEvent::ForkDetected {
        account,
        version: sens_prop.roster.version,
    }));
    assert_eq!(
        view.apply_with_events(genuine_by_b, sample(t1 + 7), b.p.crypto(), &mut sink),
        Ok(RosterChange::RecoveryCancelled)
    );
}

fn acct_hex(account: gotthard_core::AccountId) -> String {
    let mut out = String::new();
    for byte in &account.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Helper: post an MLS Remove commit for `target` without publishing a new roster
/// (used when a matured expiry already removed `target` from the effective roster, spec/02:133).
fn post_mls_remove_only(server: &mut HonestServer, remover: &mut TestClient, target: &TestClient) {
    let mut sender = MlsGroup::load(
        remover.p.storage(),
        &GroupId::from_slice(&remover.account.id().0),
    )
    .unwrap()
    .unwrap();
    let removed = sender
        .members()
        .find(|m| m.signature_key == target.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = sender
        .remove_members(&remover.p, remover.device.signer(), &[removed])
        .unwrap();
    server.post(
        remover.account.id().0,
        commit.tls_serialize_detached().unwrap(),
    );
}

#[test]
fn s1_multi_commit_catchup_surfaces_vetoed_middle_removal() {
    let (mut server, mut a, mut b, mut c, _code) = three_devices();
    let account = a.device.account;
    let t_v3 = T + 100;
    let t_v4 = t_v3 + NEW_DEVICE_COOL_OFF_SECS + 100;

    // C stays offline at v2 while three commits happen:
    //   v3: A adds D (at t_v3)
    //   v4: A revokes B (ordinary removal after cool-off, at t_v4) AND B broadcasts a veto for v4
    //   v5: D adds E (at t_v4 + 3)
    let mut d = a.add_own_device(&mut server, sample(t_v3));
    b.sync(&mut server, sample(t_v3)).unwrap();

    let signed_remove_b = publish_ordinary_removal(&mut server, &mut a, &b, t_v4);
    assert_eq!(signed_remove_b.roster.version, 4);
    let b_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_remove_b.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: signed_remove_b.clone(),
    };
    server.put_blob(
        format!("pending-veto/{}/b_v4_veto", acct_hex(account)).into_bytes(),
        b_veto.tls_serialize_detached().unwrap(),
    );

    // D catches up on v4 (installing the removal despite B's veto), then adds E at v5.
    let d_events = d.sync(&mut server, sample(t_v4 + 2)).unwrap();
    assert!(d_events.iter().any(|e| e == "AppliedDespiteVeto"));
    let e = d.add_own_device(&mut server, sample(t_v4 + 3));

    // Now C catches up from v2 -> v5 in a SINGLE sync call, with B's v4 veto present from the start.
    // Sync MUST reconsider the deferred v4 veto once v3 is installed and surface AppliedDespiteVeto
    // (and ForkDetected), never installing silently!
    let mut sink = VecSink::default();
    let events = c
        .sync_with_events(&mut server, sample(t_v4 + 4), &mut sink)
        .unwrap();
    assert!(
        events.iter().any(|ev| ev == "AppliedDespiteVeto"),
        "multi-commit catch-up must surface AppliedDespiteVeto; got {events:?}"
    );
    assert!(events.iter().any(|ev| ev == "DeviceRemoved"));
    assert_eq!(events.iter().filter(|ev| *ev == "DeviceAdded").count(), 2);
    assert!(sink.0.contains(&SecurityEvent::ForkDetected {
        account,
        version: 4,
    }));
    assert!(!c
        .account
        .roster()
        .contains_key(b.device.public_key(), sample(t_v4 + 4)));
    assert!(c
        .account
        .roster()
        .contains_key(e.device.public_key(), sample(t_v4 + 4)));
    assert!(c.account.members_match_roster(sample(t_v4 + 4)));
}

#[test]
fn s2_historical_veto_and_overflow_veto_do_not_block_later_work() {
    let t = T + NEW_DEVICE_COOL_OFF_SECS + 100;

    // Part A: one retained historical late veto must report its conflict once AND allow both
    // concurrent and subsequent unrelated ordinary revocations to proceed cleanly.
    {
        let (mut server, mut a, mut b, mut c, _code) = three_devices();
        let account = a.device.account;
        let mut d = a.add_own_device(&mut server, sample(T));
        b.sync(&mut server, sample(T)).unwrap();
        c.sync(&mut server, sample(T)).unwrap();
        let e = a.add_own_device(&mut server, sample(T));
        b.sync(&mut server, sample(T)).unwrap();
        c.sync(&mut server, sample(T)).unwrap();
        d.sync(&mut server, sample(T)).unwrap();

        // v5: A revokes B; C and D install v5 normally.
        let remove_b = publish_ordinary_removal(&mut server, &mut a, &b, t);
        c.sync(&mut server, sample(t)).unwrap();
        d.sync(&mut server, sample(t)).unwrap();
        assert!(!c
            .account
            .roster()
            .contains_key(b.device.public_key(), sample(t)));

        // B posts a late veto for v5 (retained permanently on server).
        // Meanwhile D revokes E (v6, an unrelated ordinary revocation!).
        let late_v5_veto = PendingVetoMessage {
            veto: PendingVeto::sign(remove_b.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
            proposal: remove_b,
        };
        server.put_blob(
            format!("pending-veto/{}/late_v5_veto", acct_hex(account)).into_bytes(),
            late_v5_veto.tls_serialize_detached().unwrap(),
        );
        let _remove_e = publish_ordinary_removal(&mut server, &mut d, &e, t + 1);

        // Sync 1 on C: preserves Err(RosterFork) for the first conflict WHILE STILL processing
        // the queued unrelated ordinary revocation of E!
        assert_eq!(
            c.sync(&mut server, sample(t + 2)),
            Err(CoreError::RosterFork)
        );
        assert!(c
            .last_sync_error_events
            .iter()
            .any(|e| e == "DeviceRemoved"));
        assert!(!c
            .account
            .roster()
            .contains_key(e.device.public_key(), sample(t + 2)));
        assert!(c.account.members_match_roster(sample(t + 2)));

        // Sync 2 on C: B's historical v5 veto is STILL on the server, and C adds a new device F
        // (and another device G) -> later syncs proceed with Ok(...) and are NEVER wedged!
        let f = c.add_own_device(&mut server, sample(t + 3));
        assert!(c
            .account
            .roster()
            .contains_key(f.device.public_key(), sample(t + 3)));
        assert!(c.sync(&mut server, sample(t + 4)).unwrap().is_empty());
        assert!(c.last_sync_error_events.is_empty());
    }

    // Part B: a persistent overflow veto on a full parent guard set preserves LimitExceeded for
    // the caller while STILL letting an ordinary successor clear the full set (spec/02:150).
    {
        let (mut server, mut a, _b, mut c, _code) = three_devices();
        let account = a.device.account;
        let parent = a.account.roster().history().last().unwrap().clone();
        let parent_hash = parent.hash(a.p.crypto()).unwrap();

        let make_veto = |i: u64| {
            let mut r = parent.roster.clone();
            r.version += 1;
            r.prev = parent_hash;
            r.recovery_seal_key[0] ^= 1;
            r.devices[0].added_at = i;
            let proposal = r.sign(a.device.signer(), SignerKind::Device).unwrap();
            let hash = proposal.hash(a.p.crypto()).unwrap();
            let veto = PendingVeto::sign(hash, &a.device).unwrap();
            PendingVetoMessage { proposal, veto }
        };

        let mut sink = VecSink::default();
        for i in 0..MAX_PENDING_VETOES as u64 {
            let msg = make_veto(i + 1);
            c.account
                .roster()
                .apply_pending_veto(&msg, sample(t), c.p.crypto(), &mut sink)
                .unwrap();
        }
        assert_eq!(
            c.account.roster().pending_vetoes().count(),
            MAX_PENDING_VETOES
        );

        // Persistent overflow veto on server at parent + 1.
        let overflow = make_veto(MAX_PENDING_VETOES as u64 + 10);
        server.put_blob(
            format!("pending-veto/{}/overflow", acct_hex(account)).into_bytes(),
            overflow.tls_serialize_detached().unwrap(),
        );

        // A publishes an ordinary successor (adding device D) at parent + 1.
        let d = a.add_own_device(&mut server, sample(t + 1));

        // C syncs: preserves Err(LimitExceeded) for the overflow while STILL installing D and
        // clearing the full guard set!
        assert!(matches!(
            c.sync(&mut server, sample(t + 2)),
            Err(CoreError::LimitExceeded {
                what: "pending vetoes"
            })
        ));
        assert!(c
            .account
            .roster()
            .contains_key(d.device.public_key(), sample(t + 2)));
        assert_eq!(c.account.roster().pending_vetoes().count(), 0);

        // Subsequent work proceeds cleanly with Ok(...) because the superseded overflow blob is ignored.
        let e = a.add_own_device(&mut server, sample(t + 3));
        let events = c.sync(&mut server, sample(t + 4)).unwrap();
        assert!(events.iter().any(|ev| ev == "DeviceAdded"));
        assert!(c
            .account
            .roster()
            .contains_key(e.device.public_key(), sample(t + 4)));
    }
}

#[test]
fn s3_standalone_scan_emits_pending_notification_and_surfaces_competing_delayed_child() {
    let mut server = MaliciousServer::default();
    let (mut a, _b, mut c, code) = three_devices_on(&mut server);
    let account = a.device.account;
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    let t1 = T + 500;

    let p1_prov = Provider::new().unwrap();
    let dev1 = Device::generate(&p1_prov, account).unwrap();
    let (p1, _) = start_recovery(&p1_prov, &code, &chain, &dev1, sample(t1)).unwrap();

    // Publish P1 (no commit) plus a malformed roster blob (must be skipped cleanly). An honest
    // server refuses the blob, so a dishonest one delivers it.
    let junk = vec![0xFF, 0x00, 0x11];
    assert_eq!(
        server.publish_roster(account, junk.clone()),
        Err(PublishRefusal::UnknownFormat)
    );
    server.attack(Attack::DeliverLateObjects { account });
    server.publish_roster(account, junk.clone()).unwrap();
    assert!(server.rosters(account).contains(&junk));
    server
        .publish_roster(account, p1.tls_serialize_detached().unwrap())
        .unwrap();

    let mut sink = VecSink::default();
    let events = c
        .sync_with_events(&mut server, sample(t1), &mut sink)
        .unwrap();
    assert!(events.iter().any(|e| e == "PendingRecovery"));
    assert!(
        sink.0.iter().any(|e| matches!(
            e,
            SecurityEvent::RecoveryPending { account: id, .. } if *id == account
        )),
        "standalone scan must emit RecoveryPending notification (spec/02:97); got {:?}",
        sink.0
    );
    assert_eq!(c.account.roster().pending().map(|(r, _)| r), Some(&p1));

    // Now publish a second competing delayed recovery P2 at the same version!
    let p2_prov = Provider::new().unwrap();
    let dev2 = Device::generate(&p2_prov, account).unwrap();
    let (p2, _) = start_recovery(&p2_prov, &code, &chain, &dev2, sample(t1 + 5)).unwrap();
    server
        .publish_roster(account, p2.tls_serialize_detached().unwrap())
        .unwrap();

    // Standalone scan MUST surface Err(RosterFork) and emit ForkDetected while keeping P1 pending.
    assert_eq!(
        c.sync_with_events(&mut server, sample(t1 + 10), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert!(
        sink.0.contains(&SecurityEvent::ForkDetected {
            account,
            version: p2.roster.version,
        }),
        "competing delayed child must emit ForkDetected; got {:?}",
        sink.0
    );
    assert_eq!(c.account.roster().pending().map(|(r, _)| r), Some(&p1));
}

#[test]
fn early_mls_remove_retries_after_local_maturity() {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let start = T + DEVICE_EXPIRY_SECS + 100;
    let expiry = a
        .account
        .expire_at_once(&a.p, b.device.id, sample(start), &mut VecSink::default())
        .unwrap();
    let sender_ready = start + RECOVERY_DELAY_SECS;
    assert_eq!(
        a.account.roster().effective(sample(sender_ready)),
        &expiry.roster
    );
    post_mls_remove_only(&mut server, &mut a, &b);
    let (_, ciphertext) = server.fetch(a.account.id().0, 0).pop().unwrap();

    let mut sink = VecSink::default();
    // A signed MLS Remove alone cannot change the receiver's roster.
    assert_eq!(
        c.account
            .process_with_events(&c.p, &ciphertext, sample(sender_ready), &mut sink),
        Err(CoreError::RemoveTargetStillEffective)
    );
    c.account
        .roster()
        .apply(expiry, sample(sender_ready), c.p.crypto())
        .unwrap();
    let receiver_ready = sender_ready + RECOVERY_DELAY_SECS;
    let before = c.account.snapshot(Vec::new()).unwrap();
    let storage = c.p.storage().values.read().unwrap().clone();
    assert_eq!(
        c.account
            .process_with_events(&c.p, &ciphertext, sample(receiver_ready - 1), &mut sink),
        Err(CoreError::RemoveTargetStillEffective)
    );
    assert!(before.sections == c.account.snapshot(Vec::new()).unwrap().sections);
    assert!(storage == *c.p.storage().values.read().unwrap());
    assert!(sink.0.is_empty());

    assert_eq!(
        c.account
            .process(&c.p, &ciphertext, sample(receiver_ready))
            .unwrap(),
        vec![AccountEvent::DeviceRemoved(b.device.id)]
    );
    assert!(c.account.members_match_roster(sample(receiver_ready)));
}

#[test]
fn queued_remove_starts_the_wait_on_first_sync() {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let proposed = T + DEVICE_EXPIRY_SECS + 100;
    let expiry = a
        .account
        .expire_at_once(&a.p, b.device.id, sample(proposed), &mut VecSink::default())
        .unwrap();
    server
        .publish_roster(a.device.account, expiry.tls_serialize_detached().unwrap())
        .unwrap();

    // C was offline until A's wait elapsed and the matching Remove was queued.
    let first = proposed + RECOVERY_DELAY_SECS;
    assert_eq!(a.account.roster().effective(sample(first)), &expiry.roster);
    post_mls_remove_only(&mut server, &mut a, &b);
    let ready = first + RECOVERY_DELAY_SECS;
    let initial = c.sync(&mut server, sample(first));
    let pending = c
        .account
        .roster()
        .pending()
        .map(|(r, at)| (r == &expiry, at));
    let early = c.sync(&mut server, sample(ready - 1));
    let mature = c.sync(&mut server, sample(ready));
    assert_eq!(
        (initial, pending, early, mature),
        (
            Err(CoreError::RecoveryNotYetEffective { at: ready }),
            Some((true, ready)),
            Err(CoreError::RecoveryNotYetEffective { at: ready }),
            Ok(vec!["DeviceRemoved".to_owned()]),
        )
    );
    assert_eq!(c.account.roster().effective(sample(ready)), &expiry.roster);
    assert!(c.account.members_match_roster(sample(ready)));
}

#[test]
fn s4_sync_staged_expiry_promotes_and_processes_mls_remove() {
    let (mut server, mut a, b, mut c, _code) = three_devices();
    let account = a.device.account;
    let t_exp = T + DEVICE_EXPIRY_SECS + 100;

    // 1. A proposes expiry of silent device B and publishes it (no MLS Remove yet, spec/02:133).
    let expiry = a
        .account
        .expire_at_once(&a.p, b.device.id, sample(t_exp), &mut VecSink::default())
        .unwrap();
    server
        .publish_roster(account, expiry.tls_serialize_detached().unwrap())
        .unwrap();

    // 2. Peer C stages the expiry through sync (emitting DeviceExpiryProposed & DeviceChangePending).
    let mut c_sink = VecSink::default();
    let staged = c
        .sync_with_events(&mut server, sample(t_exp), &mut c_sink)
        .unwrap();
    assert!(staged.iter().any(|e| e == "PendingRecovery"));
    assert!(c_sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::DeviceExpiryProposed { device, .. } if *device == b.device.id)));
    assert_eq!(c.account.roster().pending().map(|(r, _)| r), Some(&expiry));

    // 3. 72 h elapse: expiry matures and promotes on A; A posts the MLS Remove commit for B
    //    WITHOUT publishing a new roster beyond the already-effective expiry.
    let t_mature = t_exp + RECOVERY_DELAY_SECS;
    assert_eq!(
        a.account.roster().effective(sample(t_mature)),
        &expiry.roster
    );
    post_mls_remove_only(&mut server, &mut a, &b);

    // 4. C syncs at maturity: expiry promotes, C processes the matching MLS Remove commit
    //    (NOT RosterChainMissing!), and roster + MLS membership are back in exact step!
    let events = c
        .sync_with_events(&mut server, sample(t_mature), &mut c_sink)
        .unwrap();
    assert_eq!(events, vec!["DeviceRemoved"]);
    assert_eq!(
        c.account.roster().effective(sample(t_mature)),
        &expiry.roster
    );
    assert!(!c
        .account
        .roster()
        .contains_key(b.device.public_key(), sample(t_mature)));
    assert!(c.account.members_match_roster(sample(t_mature)));

    // 5. Subsequent ordinary operation (C adding device D) succeeds because MLS and roster match.
    let d = c.add_own_device(&mut server, sample(t_mature + 10));
    assert!(c
        .account
        .roster()
        .contains_key(d.device.public_key(), sample(t_mature + 10)));
    assert!(c.account.members_match_roster(sample(t_mature + 10)));
}

#[test]
fn r1_account_process_surfaces_applied_despite_veto_without_testkit() {
    let (mut server, mut a, b, mut c, _code) = three_devices();
    let t = T + NEW_DEVICE_COOL_OFF_SECS + 100;

    // Prepare an ordinary removal of B + its raw MLS Remove commit bytes, and a veto from B.
    let signed_remove = publish_ordinary_removal(&mut server, &mut a, &b, t);
    let commits = server.fetch(a.account.id().0, 2);
    assert_eq!(commits.len(), 1);
    let remove_commit_bytes = commits[0].1.clone();
    let b_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_remove.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: signed_remove.clone(),
    };

    // Exercise raw `Account` + `RosterView` DIRECTLY (zero TestClient::sync / wrapper, NoopSink!).
    let c_provider = &c.p;
    let c_account: &mut Account = &mut c.account;

    c_account
        .roster()
        .apply_pending_veto(
            &b_veto,
            sample(t),
            c_provider.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        c_account
            .roster()
            .apply(signed_remove.clone(), sample(t + 1), c_provider.crypto()),
        Ok(RosterChange::AppliedDespiteVeto)
    );

    // Direct `Account::process` (with NoopSink) surfaces BOTH DeviceRemoved AND AppliedDespiteVeto!
    let acct_events = c_account
        .process(c_provider, &remove_commit_bytes, sample(t + 1))
        .unwrap();
    assert!(
        acct_events.contains(&AccountEvent::AppliedDespiteVeto(
            signed_remove.roster.version
        )),
        "direct Account::process must surface AppliedDespiteVeto; got {acct_events:?}"
    );
    assert!(acct_events.contains(&AccountEvent::DeviceRemoved(b.device.id)));
    assert!(!c_account
        .roster()
        .contains_key(b.device.public_key(), sample(t + 1)));
    assert!(c_account.members_match_roster(sample(t + 1)));
}

struct DisabledEvents;
impl gotthard_core::SecurityEventSink for DisabledEvents {
    fn wants_events(&self) -> bool {
        false
    }
    fn emit(&mut self, _: SecurityEvent) {}
}

fn publish_test_veto(
    server: &mut HonestServer,
    proposal: &gotthard_core::roster::SignedRoster,
    signer: &TestClient,
) {
    let hash = proposal.hash(signer.p.crypto()).unwrap();
    let msg = PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(hash, &signer.device).unwrap(),
    };
    server.put_blob(
        format!("pending-veto/{}/test", acct_hex(signer.device.account)).into_bytes(),
        msg.tls_serialize_detached().unwrap(),
    );
}

fn queued_conflict_and_missing_roster() -> (TestClient, HonestServer, gotthard_core::TimeSample) {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let now = sample(T + NEW_DEVICE_COOL_OFF_SECS + 100);
    let removed = publish_ordinary_removal(&mut server, &mut a, &b, now.wall_secs);
    c.sync(&mut server, now).unwrap();
    publish_test_veto(&mut server, &removed, &b);
    // The roster for the next queued operation is unavailable.
    server.post(a.account.id().0, Vec::new());
    (c, server, now)
}

#[test]
fn sync_retries_first_conflict_after_queue_error() {
    let (mut c, mut server, now) = queued_conflict_and_missing_roster();
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterChainMissing)
    );
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterChainMissing)
    );
}

#[test]
fn sync_exposes_queue_error_displaced_by_a_conflict_report() {
    let (mut c, mut server, now) = queued_conflict_and_missing_roster();
    assert_eq!(c.sync(&mut server, now), Err(CoreError::RosterChainMissing));
    assert_eq!(c.last_displaced_sync_error, None);
    assert_eq!(c.sync(&mut server, now), Err(CoreError::RosterFork));
    assert_eq!(
        c.last_displaced_sync_error,
        Some(CoreError::RosterChainMissing)
    );
    assert_eq!(c.sync(&mut server, now), Err(CoreError::RosterChainMissing));
    assert_eq!(c.last_displaced_sync_error, None);
}

#[test]
fn sync_keeps_merged_conflict_when_later_message_fails() {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let now = sample(T + NEW_DEVICE_COOL_OFF_SECS + 100);
    let removed = publish_ordinary_removal(&mut server, &mut a, &b, now.wall_secs);
    publish_test_veto(&mut server, &removed, &b);

    // A signed successor is available for the second message, but its MLS frame is incomplete.
    // It brings a removed device back, so only a dishonest server delivers it.
    let mut next = removed.roster.clone();
    next.version += 1;
    next.prev = removed.hash(a.p.crypto()).unwrap();
    next.devices.push(RosterEntry {
        device: b.device.id,
        signature_key: b.device.public_key().to_vec(),
        added_at: now.wall_secs,
    });
    let next = next.sign(a.device.signer(), SignerKind::Device).unwrap();
    server
        .publish_unverified_roster(a.device.account, next.tls_serialize_detached().unwrap())
        .unwrap();
    server.post(a.account.id().0, Vec::new());

    let failure = c
        .sync_with_events(&mut server, now, &mut DisabledEvents)
        .unwrap_err();
    assert_eq!(failure, CoreError::Codec);
    assert!(c
        .last_sync_error_events
        .iter()
        .any(|e| e == "AppliedDespiteVeto"));
    assert_eq!(c.account.roster().effective(now), &removed.roster);
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(failure)
    );
}

#[test]
fn sync_heartbeat_before_remove_preserves_conflict() {
    for remove_in_same_sync in [false, true] {
        let (mut server, mut a, b, mut c, _) = three_devices();
        let now = sample(T + NEW_DEVICE_COOL_OFF_SECS + 100);
        let epoch = c.account.epoch();
        let parent = a.account.roster().history().last().unwrap().clone();
        let mut child = parent.roster.clone();
        child.version += 1;
        child.prev = parent.hash(a.p.crypto()).unwrap();
        child.removals =
            removal_fixture::empty_index_drops(&child, |e| e.device == b.device.id, a.p.crypto());
        child.devices.retain(|d| d.device != b.device.id);
        let removal = child.sign(a.device.signer(), SignerKind::Device).unwrap();
        publish_test_veto(&mut server, &removal, &b);
        server
            .publish_roster(a.device.account, removal.tls_serialize_detached().unwrap())
            .unwrap();
        server.post(a.account.id().0, a.account.heartbeat(&a.p, now).unwrap());
        if !remove_in_same_sync {
            assert_eq!(
                c.sync_with_events(&mut server, now, &mut DisabledEvents),
                Err(CoreError::RosterFork)
            );
            assert_eq!(c.account.epoch(), epoch);
        }
        post_mls_remove_only(&mut server, &mut a, &b);
        let events = c
            .sync_with_events(&mut server, now, &mut DisabledEvents)
            .unwrap();
        assert!(events.iter().any(|e| e == "DeviceRemoved"));
        assert!(events.iter().any(|e| e == "AppliedDespiteVeto"));
        assert_eq!(c.account.epoch(), epoch + 1);
        assert!(c.account.members_match_roster(now));
        assert!(c
            .sync_with_events(&mut server, now, &mut DisabledEvents)
            .unwrap()
            .is_empty());
    }
}

#[test]
fn sync_delivers_each_standalone_outcome_even_after_parent_advances() {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let now = sample(T + NEW_DEVICE_COOL_OFF_SECS + 100);
    let parent = a.account.roster().history().last().unwrap().clone();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(a.p.crypto()).unwrap();
    let noop = next
        .clone()
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let proposal = |tag| {
        let mut child = next.clone();
        child.recovery_seal_key[0] ^= tag;
        child.sign(b.device.signer(), SignerKind::Device).unwrap()
    };
    let denied = proposal(1);
    publish_test_veto(&mut server, &denied, &a);
    for r in [denied, proposal(2), proposal(3), noop] {
        server
            .publish_roster(a.device.account, r.tls_serialize_detached().unwrap())
            .unwrap();
    }
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::PendingVetoed)
    );
    let added = a.add_own_device(&mut server, now);
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterFork)
    );
    assert!(c
        .account
        .roster()
        .contains_key(added.device.public_key(), now));
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::PendingVetoRequired)
    );
    assert!(c
        .sync_with_events(&mut server, now, &mut DisabledEvents)
        .unwrap()
        .is_empty());
}

#[test]
fn sync_delivers_outstanding_forks_beyond_replay_cache_capacity() {
    let (mut server, mut a, b, mut c, _) = three_devices();
    let now = sample(T + NEW_DEVICE_COOL_OFF_SECS + 100);
    let parent = a.account.roster().history().last().unwrap().clone();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(a.p.crypto()).unwrap();
    next.recovery_seal_key[0] ^= 1;
    let forks = gotthard_core::MAX_FORK_EVENTS_RETAINED + 1;
    for i in 0..=forks {
        next.devices[0].added_at = i as u64;
        let child = next
            .clone()
            .sign(b.device.signer(), SignerKind::Device)
            .unwrap();
        server
            .publish_roster(a.device.account, child.tls_serialize_detached().unwrap())
            .unwrap();
    }
    // The first child is pending. Every subsequent child conflicts with it.
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterFork)
    );
    // Re-reading the same over-cap log must not multiply outstanding deliveries.
    assert_eq!(
        c.sync_with_events(&mut server, now, &mut DisabledEvents),
        Err(CoreError::RosterFork)
    );
    let added = a.add_own_device(&mut server, now);
    for _ in 2..forks {
        assert_eq!(
            c.sync_with_events(&mut server, now, &mut DisabledEvents),
            Err(CoreError::RosterFork)
        );
        assert!(c
            .account
            .roster()
            .contains_key(added.device.public_key(), now));
    }
    assert!(c
        .sync_with_events(&mut server, now, &mut DisabledEvents)
        .unwrap()
        .is_empty());
}

#[path = "support/removals.rs"]
mod removal_fixture;

/// The local preconditions for account-group ReInit survive a restart (GOT-41 C3 T9a).
#[test]
fn account_reinit_check_survives_restore_and_needs_both_clocks() {
    let (_, mut a, _, _, code) = three_devices();
    let (id, account) = (a.device.id, a.device.account);
    let settled = T + NEW_DEVICE_COOL_OFF_SECS;
    let blocked = Err(CoreError::MigrationRejected);
    let mut half = sample(settled);
    half.mono_secs = sample(T).mono_secs;
    let roster = a.account.roster();
    assert_eq!(
        roster.check_account_reinit(id, sample(settled - 1)),
        blocked
    );
    assert_eq!(roster.clone().check_account_reinit(id, half), blocked);
    assert_eq!(roster.check_account_reinit(id, sample(settled)), Ok(()));

    let chain: Vec<_> = roster.history().cloned().collect();
    let fresh = Device::generate(&a.p, account).unwrap();
    let (proposal, _) = start_recovery(&a.p, &code, &chain, &fresh, sample(settled)).unwrap();
    let hash = proposal.hash(a.p.crypto()).unwrap();
    roster
        .apply(proposal, sample(settled), a.p.crypto())
        .unwrap();
    let restored = |a: &TestClient| {
        let mut keys = InMemoryKeyStore::new().unwrap();
        let mut store = StateStore::new(&mut keys, id);
        let snapshot = a.account.snapshot(Vec::new()).unwrap();
        let wire = store.seal(None, &snapshot, &a.p).unwrap();
        store
            .open(&wire, a.p.crypto(), &mut VecSink::default())
            .unwrap()
            .roster
    };
    let mut pending = restored(&a);
    assert!(pending.pending().is_some());
    assert_eq!(
        pending.check_account_reinit(id, sample(settled + RECOVERY_DELAY_SECS - 1)),
        blocked
    );
    a.account
        .roster()
        .deny_pending(
            hash,
            a.device.signer(),
            sample(settled),
            a.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let mut vetoed = restored(&a);
    assert!(vetoed.pending().is_none());
    assert_eq!(
        vetoed.check_account_reinit(id, sample(settled + 2 * RECOVERY_DELAY_SECS)),
        blocked
    );
}
