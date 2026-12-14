use gotthard_core::{
    account::AccountEvent,
    roster::{PendingVeto, RosterChange, RECOVERY_DELAY_SECS},
    space::{Space, SpaceRule},
    CoreError, SecurityEvent, VecSink, DEVICE_EXPIRY_SECS, SELF_UPDATE_SECS,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup, OpenMlsProvider};
const T: u64 = 1_000;
fn first() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}
fn pair() -> (TestClient, TestClient) {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let b = a.add_own_device(&mut server, sample(T));
    (a, b)
}
fn app(b: &TestClient) -> Vec<u8> {
    let mut group = MlsGroup::load(b.p.storage(), &GroupId::from_slice(&b.account.id().0))
        .unwrap()
        .unwrap();
    group
        .create_message(&b.p, b.device.signer(), b"online")
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
}
#[test]
fn self_update_due_after_seven_days_both_clocks() {
    let mut a = first();
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let due = sample(T + SELF_UPDATE_SECS);
    assert!(!a.account.due_self_update(sample(due.wall_secs - 1)));
    assert!(a.account.due_self_update(due));
    assert!(space.due_self_update(due));
    a.account.self_update(&a.p, due).unwrap();
    let mut dir =
        std::collections::BTreeMap::from([(a.device.account, a.account.roster().clone())]);
    space.self_update(&a.p, &a.device, &mut dir, due).unwrap();
    assert!(!a.account.due_self_update(due));
    assert!(!space.due_self_update(due));
}
#[test]
fn self_update_not_due_if_only_wall_clock_jumped() {
    let a = first();
    let mut now = sample(T);
    now.wall_secs += SELF_UPDATE_SECS;
    assert!(!a.account.due_self_update(now));
}
#[test]
fn own_path_update_by_peer_commit_resets_timer() {
    let (mut a, mut b) = pair();
    let now = sample(T + SELF_UPDATE_SECS);
    let msg = b.account.self_update(&b.p, now).unwrap();
    a.account.process(&a.p, &msg.commit, now).unwrap();
    assert!(a.account.due_self_update(now));
    let proposal = a.account.propose_leaf_update(&a.p).unwrap();
    b.account.process(&b.p, &proposal, now).unwrap();
    let update = b.account.self_update(&b.p, now).unwrap();
    a.account.process(&a.p, &update.commit, now).unwrap();
    assert!(!a.account.due_self_update(now));
}
#[test]
fn stale_device_listed_after_ninety_days() {
    let (a, b) = pair();
    assert!(a
        .account
        .stale_devices(sample(T + DEVICE_EXPIRY_SECS - 1))
        .is_empty());
    assert_eq!(
        a.account.stale_devices(sample(T + DEVICE_EXPIRY_SECS)),
        vec![b.device.id]
    );
}
#[test]
fn active_device_not_listed() {
    let (mut a, b) = pair();
    a.account.process(&a.p, &app(&b), sample(T + 1)).unwrap();
    assert!(a
        .account
        .stale_devices(sample(T + DEVICE_EXPIRY_SECS))
        .is_empty());
}
#[test]
fn propose_expiry_creates_pending_not_removal() {
    let (mut a, b) = pair();
    let mut events = VecSink::default();
    let now = sample(T + DEVICE_EXPIRY_SECS);
    let epoch = a.account.epoch();
    a.account
        .propose_expiry(&a.p, b.device.id, now, &mut events)
        .unwrap();
    assert_eq!(a.account.epoch(), epoch);
    assert!(a.account.roster().pending().is_some());
    assert!(a.account.roster().contains_key(b.device.public_key(), now));
    assert!(events.0.contains(&SecurityEvent::DeviceExpiryProposed {
        group: a.account.id(),
        device: b.device.id,
        last_seen: T
    }));
}
#[test]
fn expiry_cancelled_by_activity_during_delay() {
    let (mut a, b) = pair();
    let at = T + DEVICE_EXPIRY_SECS;
    let proposal = a
        .account
        .propose_expiry(&a.p, b.device.id, sample(at), &mut VecSink::default())
        .unwrap();
    a.account.process(&a.p, &app(&b), sample(at + 1)).unwrap();
    assert!(a.account.roster().pending().is_none());
    assert!(a
        .account
        .roster()
        .apply(proposal, sample(at + 2), a.p.crypto())
        .is_err());
    assert!(a
        .account
        .roster()
        .contains_key(b.device.public_key(), sample(at + RECOVERY_DELAY_SECS)));
}
#[test]
fn last_device_never_expired() {
    let mut a = first();
    let now = sample(T + DEVICE_EXPIRY_SECS);
    assert!(a.account.stale_devices(now).is_empty());
    assert!(a
        .account
        .propose_expiry(&a.p, a.device.id, now, &mut VecSink::default())
        .is_err());
}

#[test]
fn self_expiry_broadcasts_veto_and_both_keep_the_parent() {
    let (mut a, mut b) = pair();
    let at = sample(T + DEVICE_EXPIRY_SECS);
    let mut sink = VecSink::default();
    let original = a.account.roster().history().last().unwrap().clone();
    let proposal = a
        .account
        .propose_expiry(&a.p, b.device.id, at, &mut sink)
        .unwrap();
    // The first transport accepts the broadcast, then loses it before delivery.
    let RosterChange::BroadcastPendingVeto(message) = b
        .receive_roster(&mut HonestServer::default(), proposal.clone(), at)
        .unwrap()
    else {
        panic!("self-expiry must return a signed veto to broadcast")
    };
    assert_eq!(message.veto.signer_device, b.device.id);
    let wire = message.veto.tls_serialize_detached().unwrap();
    assert_eq!(wire.len(), 112);
    assert_eq!(
        gotthard_core::decode_exact::<PendingVeto>(&wire).unwrap(),
        message.veto
    );
    assert!(gotthard_core::decode_exact::<PendingVeto>(&wire[..111]).is_err());
    let mut trailing = wire;
    trailing.push(0);
    assert!(gotthard_core::decode_exact::<PendingVeto>(&trailing).is_err());
    // Retry through a fresh transport from the veto retained by B.
    let mut retry = HonestServer::default();
    b.retry_pending_vetoes(&mut retry).unwrap();
    a.sync_pending_vetoes(&mut retry, at, &mut sink).unwrap();
    let target_key = b.device.public_key().to_vec();
    for peer in [&mut a, &mut b] {
        let now = sample(at.wall_secs + RECOVERY_DELAY_SECS);
        assert!(peer.account.roster().contains_key(&target_key, now));
        assert_eq!(peer.account.roster().history().last(), Some(&original));
        assert_eq!(
            peer.account
                .roster()
                .apply(proposal.clone(), now, peer.p.crypto()),
            Err(CoreError::PendingVetoed)
        );
    }
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::ForkDetected { .. })));
}

#[test]
fn concurrent_vetoes_converge_and_only_a_late_veto_reports_a_fork() {
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(T)).0;
    let mut b = a.add_own_device(&mut server, sample(T));
    let mut c = a.add_own_device(&mut server, sample(T));
    b.sync(&mut server, sample(T)).unwrap();
    let at = sample(T + DEVICE_EXPIRY_SECS);
    let mut sink = VecSink::default();
    let parent = a.account.roster().history().last().unwrap().clone();
    let proposal = a
        .account
        .propose_expiry(&a.p, b.device.id, at, &mut sink)
        .unwrap();
    let mut early = c.account.roster().clone();
    c.account
        .roster()
        .apply_with_events(proposal.clone(), at, c.p.crypto(), &mut sink)
        .unwrap();
    let mut late = c.account.roster().clone();
    let RosterChange::BroadcastPendingVeto(from_b) =
        b.receive_roster(&mut server, proposal.clone(), at).unwrap()
    else {
        panic!("missing self veto")
    };
    let activity = a
        .receive_account_message(&mut server, &app(&b), at)
        .unwrap();
    let [AccountEvent::BroadcastPendingVeto(from_a)] = activity.as_slice() else {
        panic!("missing activity veto")
    };
    assert_eq!(from_a.veto.signer_device, a.device.id);
    assert_eq!(from_b.veto.signer_device, b.device.id);
    use gotthard_testkit::DeliveryServer;
    assert_eq!(server.list_blobs(b"pending-veto/").len(), 2);
    let mut observer = c.account.roster().clone();
    observer
        .apply_pending_veto(from_a, at, c.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        observer.effective(sample(at.wall_secs + RECOVERY_DELAY_SECS)),
        &parent.roster
    );
    let mut invalid = from_a.clone();
    invalid.proposal = parent.clone();
    assert_eq!(
        c.account
            .roster()
            .apply_pending_veto(&invalid, at, c.p.crypto(), &mut sink),
        Err(CoreError::PendingVetoInvalid)
    );
    invalid.proposal = proposal.clone();
    invalid.veto.sig[0] ^= 1;
    assert_eq!(
        c.account
            .roster()
            .apply_pending_veto(&invalid, at, c.p.crypto(), &mut sink),
        Err(CoreError::RosterBadSignature)
    );
    let outsider = first();
    invalid.veto = PendingVeto::sign(from_a.veto.proposal_hash, &outsider.device).unwrap();
    assert_eq!(
        c.account
            .roster()
            .apply_pending_veto(&invalid, at, c.p.crypto(), &mut sink),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    assert!(c.account.roster().pending().is_some());
    let mut other = early.clone();
    other
        .apply_pending_veto(from_a, at, c.p.crypto(), &mut sink)
        .unwrap();
    // Another established author can propose expiry of the same target at this parent.
    let distinct = proposal
        .roster
        .clone()
        .sign_with_reason(
            c.device.signer(),
            gotthard_core::roster::SignerKind::Device,
            gotthard_core::roster::ChangeReason::Expiry,
        )
        .unwrap();
    assert!(matches!(
        other.apply(distinct, at, c.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    early
        .apply_pending_veto(from_a, at, c.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        early.apply(proposal.clone(), at, c.p.crypto()),
        Err(CoreError::PendingVetoed)
    );
    let after = sample(at.wall_secs + RECOVERY_DELAY_SECS);
    for peer in [&mut a, &mut b, &mut c] {
        peer.sync_pending_vetoes(&mut server, at, &mut sink)
            .unwrap();
        assert_eq!(peer.account.roster().effective(after), &parent.roster);
        assert_eq!(peer.account.roster().history().last(), Some(&parent));
    }
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::ForkDetected { .. })));
    assert_eq!(
        late.apply_pending_veto(from_b.as_ref(), after, c.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert!(
        matches!(sink.0.last(), Some(SecurityEvent::ForkDetected { version, .. }) if *version == proposal.roster.version)
    );
}

#[test]
fn snapshot_restores_vetoes_and_group_timers() {
    use gotthard_core::{account::Account, store::StateStore};
    use gotthard_testkit::InMemoryKeyStore;
    let (mut a, b) = pair();
    let space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let at = sample(T + DEVICE_EXPIRY_SECS);
    let proposal = a
        .account
        .propose_expiry(&a.p, b.device.id, at, &mut VecSink::default())
        .unwrap();
    a.account.process(&a.p, &app(&b), at).unwrap();
    let id = a.account.id();
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, a.device.id);
    let snap = a
        .account
        .snapshot_with_spaces(Vec::new(), &[&space])
        .unwrap();
    assert!(snap.sections.iter().map(|(id, _)| *id).eq(1..=5));
    let wire = store.seal(None, &snap, &a.p).unwrap();
    let state = store
        .open(&wire, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    let (mut restored, spaces) =
        Account::from_restored_with_spaces(&a.p, &a.device, id, state, &[space.id()]).unwrap();
    assert!(restored.due_self_update(at));
    assert!(spaces[&space.id()].due_self_update(at));
    assert!(restored
        .stale_devices(sample(at.wall_secs + DEVICE_EXPIRY_SECS - 1))
        .is_empty());
    assert_eq!(
        restored.stale_devices(sample(at.wall_secs + DEVICE_EXPIRY_SECS)),
        vec![b.device.id]
    );
    assert_eq!(restored.roster().pending_vetoes().count(), 1);
    assert_eq!(
        restored.roster().apply(proposal, at, a.p.crypto()),
        Err(CoreError::PendingVetoed)
    );
}

#[test]
fn owner_veto_must_verify_before_it_cancels_locally() {
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme};
    use zeroize::Zeroizing;

    let (mut a, b) = pair();
    let at = sample(T + DEVICE_EXPIRY_SECS);
    let mut sink = VecSink::default();
    let proposal = a
        .account
        .propose_expiry(&a.p, b.device.id, at, &mut sink)
        .unwrap();
    let (secret, _) =
        a.p.crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .unwrap();
    let mut secret = Zeroizing::new(secret);
    let mismatched = SignatureKeyPair::from_raw(
        SignatureScheme::ED25519,
        std::mem::take(&mut *secret),
        a.device.public_key().to_vec(),
    );
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();
    let view = a.account.roster();
    assert_eq!(
        view.deny_pending(proposal_hash, &mismatched, at, a.p.crypto(), &mut sink),
        Err(CoreError::RosterBadSignature)
    );
    assert_eq!(view.pending().unwrap().0, &proposal);
    assert_eq!(view.pending_vetoes().count(), 0);
    let message = view
        .deny_pending(
            proposal_hash,
            a.device.signer(),
            at,
            a.p.crypto(),
            &mut sink,
        )
        .unwrap();
    assert_eq!(
        view.deny_pending(
            proposal_hash,
            a.device.signer(),
            at,
            a.p.crypto(),
            &mut sink
        ),
        Err(CoreError::NoPendingProposal)
    );
    assert_eq!(message.veto.proposal_hash, proposal_hash);
    let mut input = b"gotthard/v1/pending-veto"
        .to_vec()
        .tls_serialize_detached()
        .unwrap();
    input.extend(gotthard_core::PROTOCOL_VERSION.to_be_bytes());
    input.extend(message.veto.proposal_hash);
    input.extend(a.device.id.0);
    a.p.crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &input,
            a.device.public_key(),
            &message.veto.sig,
        )
        .unwrap();
}
