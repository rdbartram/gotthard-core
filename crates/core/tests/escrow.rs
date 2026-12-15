//! GOT-42 T9: R1 escrow release policy, client gate and escrow state (spec/02 R1, spec/07).
use gotthard_core::{
    account::Account,
    decode_exact,
    device::Device,
    recovery::{
        complete_recovery, observe_recovery, open_immediate_seal, open_released_history_seal,
        start_recovery, EscrowRequest, ImmediateOpened, RecoverySeal, ESCROW_SHARE_LEN,
    },
    roster::{
        escrow_release_allowed, ReleaseDecision, RosterEntry, ServerTime, SignedRoster, SignerKind,
        RECOVERY_DELAY_SECS,
    },
    store::{StateStore, ESCROW},
    AccountId, CoreError, RecoveryCode, SecurityEvent, VecSink,
};
use gotthard_testkit::{
    recovery_history_seal_blob_key, recovery_seal_blob_key, sample, Attack, DeliveryServer,
    HonestServer, InMemoryKeyStore, MaliciousServer, TestClient,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;

const T0: u64 = 50_000;

fn chain(s: &mut dyn DeliveryServer, account: AccountId) -> Vec<SignedRoster> {
    s.rosters(account)
        .iter()
        .map(|r| decode_exact(r).unwrap())
        .collect()
}

fn seals(s: &mut dyn DeliveryServer, account: AccountId) -> (RecoverySeal, RecoverySeal) {
    let immediate = decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
    let history = decode_exact(
        &s.get_blob(&recovery_history_seal_blob_key(account))
            .unwrap(),
    )
    .unwrap();
    (immediate, history)
}

fn escrow_released(events: &[SecurityEvent], account: AccountId) -> bool {
    events
        .iter()
        .any(|e| matches!(e, SecurityEvent::EscrowReleased { account: a, .. } if *a == account))
}

/// A recovering device's state: its proposal published at server time `T0`.
struct Recovering {
    p: Provider,
    device: Device,
    proposal: SignedRoster,
    immediate: ImmediateOpened,
    request: EscrowRequest,
}

fn begin_recovery(
    s: &mut dyn DeliveryServer,
    code: &RecoveryCode,
    account: AccountId,
) -> Recovering {
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, account).unwrap();
    // Build on the settled chain, so sibling proposals share one parent.
    let initial: Vec<SignedRoster> = chain(s, account)
        .into_iter()
        .filter(|r| r.signer_kind != SignerKind::Recovery)
        .collect();
    let (proposal, _new_code) = start_recovery(&p, code, &initial, &device, sample(T0)).unwrap();
    let (immediate_seal, _) = seals(s, account);
    let immediate = open_immediate_seal(code, &immediate_seal, account, p.crypto()).unwrap();
    let request = EscrowRequest::for_recovery(account, &immediate, &proposal, p.crypto()).unwrap();
    s.set_server_time(ServerTime(T0));
    s.publish_roster(account, proposal.tls_serialize_detached().unwrap());
    Recovering {
        p,
        device,
        proposal,
        immediate,
        request,
    }
}

#[test]
fn r1_server_releases_after_matured_unvetoed_recovery_then_history_opens() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);

    let (recovered, _new_code) = TestClient::recover(
        &mut server,
        &code,
        account,
        sample(T0),
        sample(T0 + RECOVERY_DELAY_SECS),
    )
    .unwrap();
    // The history tier opened through the released share, behind the client gate.
    assert!(escrow_released(&recovered.last_security_events, account));

    // The server's own decision for the recovery roster it timestamped at T0.
    let p = Provider::new().unwrap();
    let recovery = chain(&mut server, account)
        .into_iter()
        .find(|r| r.signer_kind == SignerKind::Recovery)
        .unwrap();
    let hash = recovery.hash(p.crypto()).unwrap();
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS - 1));
    assert_eq!(
        server.escrow_decision(account, hash),
        ReleaseDecision::NotYet {
            release_at: ServerTime(T0 + RECOVERY_DELAY_SECS)
        }
    );
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    assert_eq!(
        server.escrow_decision(account, hash),
        ReleaseDecision::Release
    );
    // Not a recovery roster: never released.
    let genesis = chain(&mut server, account)[0].hash(p.crypto()).unwrap();
    assert_eq!(
        server.escrow_decision(account, genesis),
        ReleaseDecision::Unverified
    );
}

#[test]
fn r1_server_refuses_release_before_delay() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);
    let r = begin_recovery(&mut server, &code, account);
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS - 1));
    assert_eq!(
        server.escrow_release(account, r.request.account_epoch, r.request.roster_hash),
        None
    );
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    assert!(server
        .escrow_release(account, r.request.account_epoch, r.request.roster_hash)
        .is_some());
}

#[test]
fn r1_policy_checks_the_account() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);
    let r = begin_recovery(&mut server, &code, account);
    let rosters = chain(&mut server, account);
    let now = ServerTime(T0 + RECOVERY_DELAY_SECS);
    assert_eq!(
        escrow_release_allowed(
            account,
            &rosters,
            &[],
            r.request.roster_hash,
            ServerTime(T0),
            now,
            r.p.crypto(),
        ),
        ReleaseDecision::Release
    );
    // The same chain named under another account is never released.
    let mut other = account.0;
    other[0] ^= 1;
    assert_eq!(
        escrow_release_allowed(
            AccountId(other),
            &rosters,
            &[],
            r.request.roster_hash,
            ServerTime(T0),
            now,
            r.p.crypto(),
        ),
        ReleaseDecision::Unverified
    );
}

#[test]
fn r1_release_is_bound_to_one_epoch_and_shares_are_write_once() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);
    let r = begin_recovery(&mut server, &code, account);
    let epoch = r.request.account_epoch;
    let genuine = server.stored_escrow_share(account, epoch).unwrap();

    // A stolen device cannot replace the share for a sealed epoch.
    server.escrow_upload(account, epoch, vec![0u8; ESCROW_SHARE_LEN]);
    assert_eq!(
        server.stored_escrow_share(account, epoch),
        Some(genuine.clone())
    );
    // A share for another epoch is stored, but this recovery never releases it.
    server.escrow_upload(account, epoch + 1, vec![7u8; ESCROW_SHARE_LEN]);

    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    assert_eq!(
        server.escrow_release(account, epoch, r.request.roster_hash),
        Some(genuine.clone())
    );
    assert_eq!(
        server.escrow_release(account, epoch + 1, r.request.roster_hash),
        None
    );
    // Asking again for the bound epoch still works.
    assert_eq!(
        server.escrow_release(account, epoch, r.request.roster_hash),
        Some(genuine)
    );
}

#[test]
fn r1_veto_blocks_release() {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(10));
    let mut b = a.add_own_device(&mut server, sample(10));
    b.sync(&mut server, sample(10)).unwrap();
    let account = a.device.account;

    let r = begin_recovery(&mut server, &code, account);
    // A sibling recovery proposal under the same parent.
    let sibling = begin_recovery(&mut server, &code, account);
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    // Without a veto the matured recovery would be released.
    assert_eq!(
        server.escrow_decision(account, r.request.roster_hash),
        ReleaseDecision::Release
    );

    // A surviving device stages and denies the first proposal.
    let _ = b.sync(&mut server, sample(T0));
    let mut sink = VecSink::default();
    b.deny_pending(
        &mut server,
        r.request.roster_hash,
        sample(T0 + 10),
        &mut sink,
    )
    .unwrap();

    for hash in [r.request.roster_hash, sibling.request.roster_hash] {
        assert_eq!(
            server.escrow_decision(account, hash),
            ReleaseDecision::Vetoed
        );
        assert_eq!(
            server.escrow_release(account, r.request.account_epoch, hash),
            None
        );
    }
}

#[test]
fn r1_cancel_blocks_release() {
    let mut server = HonestServer::default();
    let (a, code) = TestClient::first_device(&mut server, sample(10));
    let account = a.device.account;
    let parent = chain(&mut server, account).pop().unwrap();

    let r = begin_recovery(&mut server, &code, account);
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    assert_eq!(
        server.escrow_decision(account, r.request.roster_hash),
        ReleaseDecision::Release
    );

    // The surviving device signs an ordinary n+1 under the same parent: a cancel.
    let extra = Device::generate(&r.p, account).unwrap();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(r.p.crypto()).unwrap();
    next.devices.push(RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T0 + 10,
    });
    let cancel = next.sign(a.device.signer(), SignerKind::Device).unwrap();
    server.publish_roster(account, cancel.tls_serialize_detached().unwrap());

    assert_eq!(
        server.escrow_decision(account, r.request.roster_hash),
        ReleaseDecision::Cancelled
    );
    assert_eq!(
        server.escrow_release(account, r.request.account_epoch, r.request.roster_hash),
        None
    );

    // A forged cancel (signed by a key outside the parent roster) is ignored.
    let mut server2 = HonestServer::default();
    let (a2, code2) = TestClient::first_device(&mut server2, sample(10));
    let account2 = a2.device.account;
    let parent2 = chain(&mut server2, account2).pop().unwrap();
    let r2 = begin_recovery(&mut server2, &code2, account2);
    let mut forged = parent2.roster.clone();
    forged.version += 1;
    forged.prev = parent2.hash(r2.p.crypto()).unwrap();
    let forged = forged.sign(extra.signer(), SignerKind::Device).unwrap();
    server2.publish_roster(account2, forged.tls_serialize_detached().unwrap());
    server2.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    assert_eq!(
        server2.escrow_decision(account2, r2.request.roster_hash),
        ReleaseDecision::Release
    );
}

#[test]
fn r1_client_refuses_released_share_before_local_effectiveness() {
    let mut server = MaliciousServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);
    server.attack(Attack::EarlyEscrowRelease { account });

    let r = begin_recovery(&mut server, &code, account);
    let (_, history) = seals(&mut server, account);
    let mut sink = VecSink::default();
    let mut view = observe_recovery(
        &chain(&mut server, account)[..1],
        r.proposal.clone(),
        sample(T0),
        r.p.crypto(),
        &mut sink,
    )
    .unwrap();

    // The malicious server releases at once, with no delay.
    let raw = server
        .escrow_release(account, r.request.account_epoch, r.request.roster_hash)
        .expect("early release");
    let share: [u8; ESCROW_SHARE_LEN] = raw.as_slice().try_into().unwrap();

    let mut events = VecSink::default();
    let early = sample(T0 + RECOVERY_DELAY_SECS - 1);
    assert_eq!(
        open_released_history_seal(
            &code,
            &share,
            &history,
            &r.immediate,
            &r.request,
            &mut view,
            early,
            r.p.crypto(),
            &mut events,
        )
        .err(),
        Some(CoreError::RecoveryNotYetEffective {
            at: T0 + RECOVERY_DELAY_SECS
        })
    );
    assert!(!escrow_released(&events.0, account));

    // A request naming a roster this view never saw is refused even after maturity.
    let mut wrong = r.request;
    wrong.roster_hash = [0xAA; 32];
    let late = sample(T0 + RECOVERY_DELAY_SECS);
    assert_eq!(
        open_released_history_seal(
            &code,
            &share,
            &history,
            &r.immediate,
            &wrong,
            &mut view,
            late,
            r.p.crypto(),
            &mut events,
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    // A request whose epoch differs from the opened immediate tier is refused.
    let mut other_epoch = r.request;
    other_epoch.account_epoch += 1;
    assert_eq!(
        open_released_history_seal(
            &code,
            &share,
            &history,
            &r.immediate,
            &other_epoch,
            &mut view,
            late,
            r.p.crypto(),
            &mut events,
        )
        .err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    assert!(!escrow_released(&events.0, account));

    // Once this device's own view shows the recovery as effective, the same share opens.
    open_released_history_seal(
        &code,
        &share,
        &history,
        &r.immediate,
        &r.request,
        &mut view,
        late,
        r.p.crypto(),
        &mut events,
    )
    .unwrap();
    assert!(escrow_released(&events.0, account));
}

#[test]
fn r1_rotation_deletes_old_shares_honest_server() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    let bob = alice.add_own_device(&mut server, sample(10));
    let before = server.escrow_epochs(account);
    assert!(before.len() >= 2, "one share per sealed epoch: {before:?}");
    drop(alice);
    drop(bob);

    let (_recovered, _new_code) = TestClient::recover(
        &mut server,
        &code,
        account,
        sample(T0),
        sample(T0 + RECOVERY_DELAY_SECS),
    )
    .unwrap();
    let (_, history) = seals(&mut server, account);
    assert_eq!(server.escrow_epochs(account), vec![history.account_epoch]);
    for epoch in before {
        assert!(server.stored_escrow_share(account, epoch).is_none());
    }
}

#[test]
fn escrow_state_survives_restart() {
    let mut server = HonestServer::default();
    let (alice, code) = TestClient::first_device(&mut server, sample(10));
    let account = alice.device.account;
    drop(alice);

    let r = begin_recovery(&mut server, &code, account);
    let (_, history) = seals(&mut server, account);
    let done = sample(T0 + RECOVERY_DELAY_SECS);
    let mut sink = VecSink::default();
    let mut view = observe_recovery(
        &chain(&mut server, account)[..1],
        r.proposal.clone(),
        sample(T0),
        r.p.crypto(),
        &mut sink,
    )
    .unwrap();
    let (mut acct, _commits): (Account, _) = complete_recovery(
        &r.p,
        &r.device,
        &mut view,
        &[],
        &r.immediate.group_info,
        r.immediate.account_group,
        r.immediate.account_epoch,
        done,
    )
    .unwrap();
    acct.begin_escrow(r.request).unwrap();
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
    let raw = server
        .escrow_release(account, r.request.account_epoch, r.request.roster_hash)
        .unwrap();
    let share: [u8; ESCROW_SHARE_LEN] = raw.as_slice().try_into().unwrap();
    acct.store_released_share(r.request.account_epoch, &share)
        .unwrap();
    // The share is stored for the requested epoch only.
    assert_eq!(
        acct.store_released_share(r.request.account_epoch + 1, &share),
        Err(CoreError::RecoveryKeyMismatch)
    );

    // Persist, drop, restore: section 7 carries the request and the share.
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, r.device.id);
    let snap = acct.snapshot(b"mls".to_vec()).unwrap();
    let section = &snap
        .sections
        .iter()
        .find(|(id, _)| *id == ESCROW)
        .unwrap()
        .1;
    assert_eq!(section.len(), 1 + 8 + 32 + 1 + ESCROW_SHARE_LEN);
    let sealed = store.seal(None, &snap, &r.p).unwrap();
    let id = acct.id();
    drop(acct);
    let state = store
        .open(&sealed, r.p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored = Account::from_restored(&r.p, &r.device, id, state).unwrap();
    let escrow = restored.escrow().expect("escrow state restored");
    assert_eq!(escrow.request(), &r.request);
    assert!(escrow.has_share());

    // The restored device re-checks local effectiveness, opens the history tier, then clears
    // section 7.
    let mut events = VecSink::default();
    restored
        .open_escrowed_history(
            &code,
            &history,
            &r.immediate,
            done,
            r.p.crypto(),
            &mut events,
        )
        .unwrap();
    assert!(escrow_released(&events.0, account));
    assert!(restored.escrow().is_none());
    let cleared = restored.snapshot(b"mls".to_vec()).unwrap();
    assert_eq!(
        cleared
            .sections
            .iter()
            .find(|(id, _)| *id == ESCROW)
            .unwrap()
            .1,
        vec![0]
    );
}
