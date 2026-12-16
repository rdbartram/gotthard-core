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
    HonestServer, InMemoryKeyStore, MaliciousServer, PublishRefusal, TestClient,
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
    s.publish_roster(account, proposal.tls_serialize_detached().unwrap())
        .unwrap();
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
    // A surviving device stages and denies the first proposal one second before the release.
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS - 1));
    let _ = b.sync(&mut server, sample(T0));
    let mut sink = VecSink::default();
    b.deny_pending(
        &mut server,
        r.request.roster_hash,
        sample(T0 + 10),
        &mut sink,
    )
    .unwrap();

    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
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

/// Once the server's 72 hours are over, the recovery is in effect: a veto or cancel is refused
/// and the release goes ahead.
#[test]
fn r1_late_veto_or_cancel_does_not_block_release() {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(10));
    let mut b = a.add_own_device(&mut server, sample(10));
    b.sync(&mut server, sample(10)).unwrap();
    let account = a.device.account;
    let parent = chain(&mut server, account).pop().unwrap();
    let r = begin_recovery(&mut server, &code, account);
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));

    let _ = b.sync(&mut server, sample(T0));
    let hash = r.request.roster_hash;
    b.deny_pending(&mut server, hash, sample(T0 + 10), &mut VecSink::default())
        .unwrap();
    assert!(b.already_took_effect.contains(&hash));
    assert!(server.list_blobs(b"pending-veto/").is_empty());
    let cancel = cancel_by_adding_a_device(&r.p, &a, &parent);
    assert_eq!(
        server.publish_roster(account, cancel.tls_serialize_detached().unwrap()),
        Err(PublishRefusal::AlreadyTookEffect)
    );

    assert_eq!(
        server.escrow_decision(account, hash),
        ReleaseDecision::Release
    );
    assert!(server
        .escrow_release(account, r.request.account_epoch, hash)
        .is_some());
}

/// An ordinary `n+1` by `signer` under `parent`.
fn cancel_by_adding_a_device(
    p: &Provider,
    signer: &TestClient,
    parent: &SignedRoster,
) -> SignedRoster {
    let extra = Device::generate(p, signer.device.account).unwrap();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    next.devices.push(RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T0 + 10,
    });
    next.sign(signer.device.signer(), SignerKind::Device)
        .unwrap()
}

#[test]
fn r1_cancel_blocks_release() {
    let mut server = HonestServer::default();
    let (a, code) = TestClient::first_device(&mut server, sample(10));
    let account = a.device.account;
    let parent = chain(&mut server, account).pop().unwrap();

    let r = begin_recovery(&mut server, &code, account);
    // The surviving device signs an ordinary n+1 under the same parent one second before the
    // release: a cancel.
    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS - 1));
    let cancel = cancel_by_adding_a_device(&r.p, &a, &parent);
    server
        .publish_roster(account, cancel.tls_serialize_detached().unwrap())
        .unwrap();

    server.set_server_time(ServerTime(T0 + RECOVERY_DELAY_SECS));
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
    let extra = Device::generate(&r.p, account).unwrap();
    let forged = forged.sign(extra.signer(), SignerKind::Device).unwrap();
    server2
        .publish_roster(account2, forged.tls_serialize_detached().unwrap())
        .unwrap();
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

use gotthard_core::authorship::{
    ciphertext_hash, object_hash, AuthorDirectory, AuthorRef, SignedKind, SpaceAuthorDirectory,
};
use gotthard_core::history::ArchiveEntry;
use gotthard_core::item::SealedItem;
use gotthard_core::space::{HistoryAccess, SpaceRule};

struct IndexRelease {
    signer: Device,
    committed_count: usize,
    acct: Account,
    released: gotthard_core::account::ReleasedIndex,
    p: Provider,
    old: TestClient,
    entries: Vec<ArchiveEntry>,
    early: SealedItem,
    late: SealedItem,
    early_hash: [u8; 32],
    late_hash: [u8; 32],
    done: gotthard_core::TimeSample,
    space: gotthard_core::SpaceId,
}

fn index_release() -> IndexRelease {
    index_release_after(|acct, _, _, _, now| (acct, now))
}

fn index_release_after(
    change: impl FnOnce(
        Account,
        &Device,
        &Device,
        &Provider,
        gotthard_core::TimeSample,
    ) -> (Account, gotthard_core::TimeSample),
) -> IndexRelease {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let account = old.device.account;
    let space = old.create_space(
        &mut s,
        SpaceRule {
            history_for_new_people: HistoryAccess::Allow,
        },
    );
    let early = old.post_item(&mut s, space, b"before checkpoint");
    old.checkpoint_history(&mut s, sample(20)).unwrap();
    let committed_count = old
        .account
        .removal_manifest(account, old.device.id, old.p.crypto())
        .unwrap()
        .count() as usize;
    let initial = chain(&mut s, account);
    let recovery = begin_recovery(&mut s, &code, account);
    let (_, history) = seals(&mut s, account);
    let late = old.post_item(&mut s, space, b"after checkpoint at same space epoch");
    let entries: Vec<ArchiveEntry> = s
        .list_blobs(b"authored-index/")
        .iter()
        .map(|key| decode_exact(&s.get_blob(key).unwrap()).unwrap())
        .collect();
    let read = |s: &mut HonestServer, id| -> SealedItem {
        decode_exact(
            &s.get_blob(&gotthard_testkit::item_blob_key(space, id))
                .unwrap(),
        )
        .unwrap()
    };
    let early = read(&mut s, early);
    let late = read(&mut s, late);
    assert_eq!(early.header.epoch, late.header.epoch);
    let hash = |item: &SealedItem| {
        object_hash(
            SignedKind::Item,
            &item.header.tls_serialize_detached().unwrap(),
            ciphertext_hash(&item.nonce, &item.ct, old.p.crypto()).unwrap(),
            AuthorRef {
                account,
                device: old.device.id,
                roster_version: item.author.roster_version,
            },
            old.p.crypto(),
        )
        .unwrap()
    };
    let mut sink = VecSink::default();
    let done = sample(T0 + RECOVERY_DELAY_SECS);
    let crypto = recovery.p.crypto();
    let mut view =
        observe_recovery(&initial, recovery.proposal, sample(T0), crypto, &mut sink).unwrap();
    let (mut acct, _) = complete_recovery(
        &recovery.p,
        &recovery.device,
        &mut view,
        &[],
        &recovery.immediate.group_info,
        recovery.immediate.account_group,
        recovery.immediate.account_epoch,
        done,
    )
    .unwrap();
    acct.begin_escrow(recovery.request).unwrap();
    let (mut acct, done) = change(acct, &recovery.device, &old.device, &recovery.p, done);
    s.set_server_time(ServerTime(done.wall_secs));
    let share = s
        .escrow_release(
            account,
            recovery.request.account_epoch,
            recovery.request.roster_hash,
        )
        .unwrap();
    acct.store_released_share(
        recovery.request.account_epoch,
        share.as_slice().try_into().unwrap(),
    )
    .unwrap();
    let released = acct
        .open_escrowed_index(
            &code,
            &history,
            &recovery.immediate,
            done,
            crypto,
            &mut sink,
        )
        .unwrap();
    let early_hash = hash(&early);
    let late_hash = hash(&late);
    IndexRelease {
        signer: recovery.device,
        committed_count,
        acct,
        released,
        p: recovery.p,
        old,
        entries,
        early,
        late,
        early_hash,
        late_hash,
        done,
        space,
    }
}

#[test]
fn stolen_dropped_device_backdated_item_rejected_after_release() {
    let IndexRelease {
        signer: _,
        committed_count: _,
        mut acct,
        released,
        p,
        old,
        entries,
        early,
        late,
        early_hash,
        late_hash,
        done,
        space,
    } = index_release();
    let crypto = p.crypto();
    let mut sink = VecSink::default();
    let device = old.device.id;
    let account = old.device.account;
    let update = acct
        .propose_released_removals(
            &released,
            &entries,
            &[(device, early_hash)],
            done,
            crypto,
            &mut sink,
        )
        .unwrap();
    let manifest = &update.manifests[0].1;
    let values: Vec<_> = manifest
        .pages(account, device)
        .flat_map(|p| p.hashes)
        .collect();
    let proof = gotthard_core::frontier::prove(
        manifest,
        values.iter().position(|h| h == &early_hash).unwrap() as u64,
        crypto,
    )
    .unwrap();
    assert!(!values.contains(&late_hash));
    let proofs = [(early_hash, proof)].into_iter().collect();
    let membership = old.space_membership(space);
    let mut read_at = |item: &SealedItem, now| {
        gotthard_core::item::open_item_with_receipt(
            item,
            &item.trusted_ref(),
            old.spaces[&space].history(),
            &mut SpaceAuthorDirectory {
                rosters: &mut acct.roster().with_proofs(&proofs),
                membership: &membership,
            }
            .unmigrated_fixture(),
            now,
            crypto,
            &mut sink,
        )
        .map(|(pt, _)| pt.to_vec())
    };
    assert_eq!(read_at(&early, done), Err(CoreError::AuthorRemovedUnsealed));
    let mature = sample(done.wall_secs + RECOVERY_DELAY_SECS);
    assert_eq!(read_at(&early, mature).unwrap(), b"before checkpoint");
    assert_eq!(read_at(&late, mature), Err(CoreError::AuthorNotCovered));
}

#[test]
fn index_entries_not_reproducing_committed_root_give_empty_pre_loss_index() {
    let mut f = index_release();
    let entries = f.entries.iter().filter(|e| e.space_epoch == 1);
    let version = f.acct.author_ref().roster_version;
    assert!(matches!(
        f.acct.propose_released_removals(
            &f.released,
            entries,
            &[],
            f.done,
            f.p.crypto(),
            &mut VecSink::default()
        ),
        Err(CoreError::RemovalSealNotEscrowed)
    ));
    assert_eq!(f.acct.author_ref().roster_version, version);
    assert!(f.acct.roster().pending().is_none());
}

#[test]
fn post_loss_index_entry_with_old_epoch_label_rejected() {
    let mut f = index_release();
    let after = f.entries.iter().max_by_key(|e| e.space_epoch).unwrap();
    assert_eq!(after.account_epoch, f.released.history_key().epoch);
    assert!(matches!(
        f.acct.propose_released_removals(
            &f.released,
            &f.entries,
            &[(f.old.device.id, f.late_hash)],
            f.done,
            f.p.crypto(),
            &mut VecSink::default()
        ),
        Err(CoreError::RemovalSealNotEscrowed)
    ));
    assert!(f.acct.roster().pending().is_none());
}

#[test]
fn post_release_seal_ignores_index_entries_after_a_loss() {
    let mut f = index_release();
    f.old.account.self_update(&f.old.p, f.done).unwrap();
    let (newer, _) = f
        .old
        .account
        .next_index_archive(&f.old.p, &Default::default())
        .unwrap()
        .unwrap();
    assert!(newer.account_epoch > f.released.history_key().epoch);
    f.entries.insert(0, newer);
    let update = f
        .acct
        .propose_released_removals(
            &f.released,
            &f.entries,
            &[(f.old.device.id, f.early_hash)],
            f.done,
            f.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert!(update.manifests[0]
        .1
        .pages(f.old.device.account, f.old.device.id)
        .all(|p| !p.hashes.contains(&f.late_hash)));
}

#[test]
fn rebuild_candidate_budget_exhaustion_is_retryable() {
    use std::cell::Cell;
    let mut f = index_release();
    let budget = f.committed_count + gotthard_core::MAX_HISTORY_WALK;
    let version = f.acct.author_ref().roster_version;
    // The complete checkpoint is present first. Even a valid prefix cannot
    // authorize signing when the rest of the delivery exceeds the budget.
    let checkpoint = f
        .entries
        .iter()
        .find(|e| {
            e.account_epoch == f.released.history_key().epoch
                && e.space_epoch == f.committed_count as u64
        })
        .unwrap();
    let mut invalid = checkpoint.clone();
    invalid.author.sig[0] ^= 1;
    let consumed = Cell::new(0usize);
    let flood = std::iter::once(checkpoint)
        .chain(std::iter::repeat_n(&invalid, 10 * budget - 1))
        .inspect(|_| {
            consumed.set(consumed.get() + 1);
            assert!(
                consumed.get() <= budget + 1,
                "continued reading beyond the candidate budget"
            );
        });
    let mut events = VecSink::default();
    assert!(matches!(
        f.acct.propose_released_removals(
            &f.released,
            flood,
            &[],
            f.done,
            f.p.crypto(),
            &mut events
        ),
        Err(CoreError::RemovalSealNotEscrowed)
    ));
    assert_eq!(consumed.get(), budget + 1);
    assert_eq!(f.acct.author_ref().roster_version, version);
    assert!(f.acct.roster().pending().is_none());
    assert!(!events
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RemovalSealMissing { .. })));

    // Header-ineligible entries use no budget. Exactly budget eligible entries
    // (including invalid signatures) leave the final honest checkpoint admissible.
    let mut wrong_space = checkpoint.clone();
    wrong_space.space = gotthard_core::SpaceId([1; 32]);
    let mut wrong_count = checkpoint.clone();
    wrong_count.space_epoch = (f.committed_count as u64) + 1;
    let retry = std::iter::repeat_n(&wrong_space, budget)
        .chain(std::iter::repeat_n(&wrong_count, budget))
        .chain(std::iter::repeat_n(&invalid, budget - 1))
        .chain(std::iter::once(checkpoint));
    let update = f
        .acct
        .propose_released_removals(
            &f.released,
            retry,
            &[(f.old.device.id, f.early_hash)],
            f.done,
            f.p.crypto(),
            &mut events,
        )
        .unwrap();
    assert_eq!(update.manifests[0].1.count() as usize, f.committed_count);
    assert!(!events
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::RemovalSealMissing { .. })));
}

fn change_before_release(remove: bool, restart: bool, readd: bool) -> IndexRelease {
    use gotthard_core::roster::{RemovalSeal, RosterChange};
    index_release_after(|mut acct, signer, old, p, mut now| {
        let c = p.crypto();
        let extra = Device::generate(p, signer.account).unwrap();
        let joiner = if readd { old } else { &extra };
        let parent = acct.roster().history().last().unwrap().clone();
        let mut add = parent.roster.clone();
        add.prev = parent.hash(c).unwrap();
        add.version += 1;
        add.removals.clear();
        add.devices.push(RosterEntry {
            device: joiner.id,
            signature_key: joiner.public_key().to_vec(),
            added_at: now.wall_secs,
        });
        let add = add.sign(signer.signer(), SignerKind::Device).unwrap();
        assert_eq!(
            acct.roster().apply(add.clone(), now, c),
            Ok(RosterChange::Applied)
        );
        if remove {
            let mut drop = add.roster.clone();
            drop.prev = add.hash(c).unwrap();
            drop.version += 1;
            let entry = drop.devices.pop().unwrap();
            drop.removals
                .push(RemovalSeal::from_index(&entry, &Default::default(), c).unwrap());
            let drop = drop.sign(signer.signer(), SignerKind::Device).unwrap();
            assert!(matches!(
                acct.roster().apply(drop, now, c),
                Ok(RosterChange::PendingRecovery { .. })
            ));
            now = sample(now.wall_secs + RECOVERY_DELAY_SECS);
            assert_eq!(acct.roster().effective(now).version, add.roster.version + 1);
        }
        if restart {
            let mut ks = InMemoryKeyStore::new().unwrap();
            let mut store = StateStore::new(&mut ks, signer.id);
            let id = acct.id();
            let sealed = store
                .seal(None, &acct.snapshot(b"mls".to_vec()).unwrap(), p)
                .unwrap();
            drop(acct);
            let state = store.open(&sealed, c, &mut VecSink::default()).unwrap();
            acct = Account::from_restored(p, signer, id, state).unwrap();
        }
        (acct, now)
    })
}

#[test]
fn late_backfill_after_add() {
    check_late_backfill(change_before_release(false, false, false));
}

#[test]
fn late_backfill_after_add_and_removal() {
    check_late_backfill(change_before_release(true, false, false));
}

#[test]
fn late_backfill_after_add_removal_and_restart() {
    check_late_backfill(change_before_release(true, true, false));
}

fn check_late_backfill(mut f: IndexRelease) {
    let c = f.p.crypto();
    let mut sink = VecSink::default();
    let id = f.old.device.id;
    let tip = f.acct.roster().history().last().unwrap().clone();
    let update = f
        .acct
        .propose_released_removals(
            &f.released,
            &f.entries,
            &[(id, f.early_hash)],
            f.done,
            c,
            &mut sink,
        )
        .unwrap();
    assert_eq!(update.roster.roster.prev, tip.hash(c).unwrap());
    assert_eq!(update.roster.roster.devices, tip.roster.devices);
    assert_eq!(update.roster.roster.removals.len(), 1);
    assert_eq!(update.roster.roster.removals[0].device, id);
    let hashes: Vec<_> = update.manifests[0]
        .1
        .pages(f.old.device.account, id)
        .flat_map(|p| p.hashes)
        .collect();
    assert_eq!(hashes.len(), f.committed_count);
    assert!(hashes.contains(&f.early_hash));
    assert!(!hashes.contains(&f.late_hash));
    let mature = sample(f.done.wall_secs + RECOVERY_DELAY_SECS);
    let mut vetoed = f.acct.roster().clone();
    assert_eq!(vetoed.pending().unwrap().0, &update.roster);
    vetoed
        .deny_pending(
            update.roster.hash(c).unwrap(),
            f.signer.signer(),
            f.done,
            c,
            &mut sink,
        )
        .unwrap();
    assert_eq!(vetoed.effective(mature), &tip.roster);
    assert_eq!(
        f.acct.roster().effective(sample(mature.wall_secs - 1)),
        &tip.roster
    );
    assert_eq!(f.acct.roster().effective(mature), &update.roster.roster);
    assert!(matches!(
        f.acct
            .propose_released_removals(&f.released, &f.entries, &[], mature, c, &mut sink),
        Err(CoreError::RemovalSealNotEscrowed)
    ));
}

#[test]
fn late_backfill_refuses_readded_device_even_after_another_removal() {
    for removed in [false, true] {
        let mut f = change_before_release(removed, false, true);
        assert!(matches!(
            f.acct.propose_released_removals(
                &f.released,
                &f.entries,
                &[],
                f.done,
                f.p.crypto(),
                &mut VecSink::default()
            ),
            Err(CoreError::RemovalSealNotEscrowed)
        ));
        assert!(f.acct.roster().pending().is_none());
    }
}
