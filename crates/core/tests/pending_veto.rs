use gotthard_core::{
    account::Account,
    device::Device,
    recovery::{
        complete_recovery, observe_recovery, open_recovery_seal, start_recovery, RecoverySeal,
    },
    roster::{
        PendingVeto, PendingVetoMessage, RosterChange, RosterEntry, RosterView, SignerKind,
        NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    space::{Space, SpaceRule},
    store::StateStore,
    CoreError, SecurityEvent, VecSink, DEVICE_EXPIRY_SECS, MAX_PENDING_VETOES,
};
use gotthard_testkit::{
    recovery_seal_blob_key, sample, DeliveryServer, HonestServer, InMemoryKeyStore, TestClient,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const T: u64 = 10_000;

fn three_devices() -> (
    HonestServer,
    TestClient,
    TestClient,
    TestClient,
    gotthard_core::RecoveryCode,
) {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T));
    let c = a.add_own_device(&mut server, sample(T));
    b.sync(&mut server, sample(T)).unwrap();
    (server, a, b, c, code)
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

    // Two surviving devices deny the same pending recovery at the exact same moment.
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
    let (_, acct_gi) = open_recovery_seal(&code, &seal, account, p_new.crypto()).unwrap();
    assert_eq!(
        complete_recovery(&p_new, &new_device, &mut rec_view, &[], &acct_gi, after)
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
    assert!(sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RecoveryCancelled { account: id } if *id == account)));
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
    //    while A's own ordinary update still triggers RosterFork.
    let mut sens_roster = parent.roster.clone();
    sens_roster.version += 1;
    sens_roster.prev = parent.hash(a.p.crypto()).unwrap();
    sens_roster.recovery_seal_key[0] ^= 0xFF;
    let sens_prop = sens_roster
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let mut view_sens = b.account.roster().clone();
    assert!(matches!(
        view_sens.apply(sens_prop, sample(t1), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    assert_eq!(
        view_sens.apply(ordinary_by_a.clone(), sample(t1 + 5), b.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        view_sens.apply(ordinary_by_b.clone(), sample(t1 + 10), b.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert_eq!(view_sens.effective(sample(t1 + 10)), &ordinary_by_b.roster);

    // 3. Expiry superseded by ordinary update from any current device.
    let exp_prop = a
        .account
        .propose_expiry(&a.p, b.device.id, sample(t1), &mut VecSink::default())
        .unwrap();
    let _ = exp_prop;
    assert_eq!(
        a.account
            .roster()
            .apply(ordinary_by_a.clone(), sample(t1 + 10), a.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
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

    assert_eq!(
        b.account.roster().apply_pending_veto(
            &other_veto,
            sample(t1 + 20),
            b.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::RosterFork)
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
        .snapshot_with_spaces(Vec::new(), &[&space])
        .unwrap();
    let wire = store.seal(None, &snap, &a.p).unwrap();
    let state = store
        .open(&wire, a.p.crypto(), &mut VecSink::default())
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

    // After restore, A retries its persisted vetoes onto a fresh transport, and B receives it.
    let mut fresh = HonestServer::default();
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

    // 2. Ordinary revocation of B while established peer C remains is NOT delayed on C ->
    //    B cannot pre-emptively block its own revocation with a PendingVeto.
    let mut revoke_b = parent.roster.clone();
    revoke_b.version += 1;
    revoke_b.prev = parent.hash(a.p.crypto()).unwrap();
    revoke_b.devices.retain(|d| d.device != b.device.id);
    let signed_revoke = revoke_b
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    let b_veto = PendingVetoMessage {
        veto: PendingVeto::sign(signed_revoke.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: signed_revoke.clone(),
    };
    assert_eq!(
        c.account.roster().apply_pending_veto(
            &b_veto,
            sample(t1),
            c.p.crypto(),
            &mut VecSink::default(),
        ),
        Err(CoreError::PendingVetoInvalid)
    );
    assert_eq!(c.account.roster().pending_vetoes().count(), 0);
    assert_eq!(
        c.account
            .roster()
            .apply(signed_revoke, sample(t1), c.p.crypto()),
        Ok(RosterChange::Applied)
    );
    assert!(!c
        .account
        .roster()
        .contains_key(b.device.public_key(), sample(t1)));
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
    assert_eq!(
        restored.roster().apply(proposal, after, c.p.crypto()),
        Err(CoreError::PendingVetoed)
    );
}
