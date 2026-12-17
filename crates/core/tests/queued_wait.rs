//! A waiting change that arrives together with its queued account commit (spec/02).
//! The 72 hours start at the first sync and no later sync moves them.
use gotthard_core::{
    account::{seal_key_package, Account},
    device::Device,
    recovery::{complete_recovery, observe_tenant_recovery, start_tenant_recovery},
    recovery_code::generate_recovery_key,
    roster::{
        RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, ServerTime, SignedRoster,
        SignerKind, TenantAccountAccess, TenantHistoryRelease, TenantRecoveryPolicy,
        NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    store::StateStore,
    CoreError, SecurityEvent, TimeSample, VecSink, DEVICE_EXPIRY_SECS,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, DeliveryServer, HonestServer, InMemoryKeyStore,
    TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

#[path = "support/removals.rs"]
mod removal_fixture;

const T: u64 = 10_000;

/// A and B are online and C is the device that comes back later.
struct Late {
    server: HonestServer,
    a: TestClient,
    b: TestClient,
    c: TestClient,
    code: gotthard_core::RecoveryCode,
}

fn devices() -> Late {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(T));
    let b = a.add_own_device(&mut server, sample(T));
    let c = a.add_own_device(&mut server, sample(T));
    Late {
        server,
        a,
        b,
        c,
        code,
    }
}

fn publish(server: &mut HonestServer, roster: &SignedRoster) {
    server
        .publish_roster(
            roster.roster.account,
            roster.tls_serialize_detached().unwrap(),
        )
        .unwrap();
}

/// Queue the MLS Remove of `target` without a new roster.
fn post_remove(server: &mut HonestServer, by: &TestClient, target: &TestClient) {
    let id = by.account.id().0;
    let mut group = MlsGroup::load(by.p.storage(), &GroupId::from_slice(&id))
        .unwrap()
        .unwrap();
    let index = group
        .members()
        .find(|m| m.signature_key == target.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = group
        .remove_members(&by.p, by.device.signer(), &[index])
        .unwrap();
    server.post(id, commit.tls_serialize_detached().unwrap());
}

/// A expires the silent B and, after its own wait, queues the Remove. Returns C's first sync.
fn queued_expiry(l: &mut Late) -> (SignedRoster, u64) {
    let proposed = T + DEVICE_EXPIRY_SECS + 100;
    let expiry =
        l.a.account
            .expire_at_once(
                &l.a.p,
                l.b.device.id,
                sample(proposed),
                &mut VecSink::default(),
            )
            .unwrap();
    publish(&mut l.server, &expiry);
    let first = proposed + RECOVERY_DELAY_SECS;
    assert_eq!(
        l.a.account.roster().effective(sample(first)),
        &expiry.roster
    );
    post_remove(&mut l.server, &l.a, &l.b);
    (expiry, first)
}

/// Like `queued_expiry`, with the server's clock set: the server stored the expiry on time, so
/// it is in effect there when C comes back.
fn expiry_in_effect_on_server(l: &mut Late) -> (SignedRoster, u64) {
    l.server
        .set_server_time(ServerTime(T + DEVICE_EXPIRY_SECS + 100));
    let (expiry, first) = queued_expiry(l);
    l.server.set_server_time(ServerTime(first));
    (expiry, first)
}

/// Save C's account and open it again, as an app does after a restart.
fn restart(c: &mut TestClient) {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let snap = c
        .account
        .snapshot_with_spaces(snapshot_export(&c.p), &[])
        .unwrap();
    let wire = store
        .seal_with_inventory(None, &snap, &c.p, snapshot_inventory)
        .unwrap();
    let state = store
        .open_with_inventory(
            &wire,
            c.p.crypto(),
            &mut VecSink::default(),
            snapshot_inventory,
        )
        .unwrap();
    let id = c.account.id();
    c.account = Account::from_restored_with_spaces(&c.p, &c.device, id, state, &[])
        .unwrap()
        .0;
}

/// Sync C at `first`, then often, with a restart, until just before the deadline.
/// The wait stays the same and the commit stays queued. Returns the deadline.
fn wait_is_fixed(
    server: &mut HonestServer,
    c: &mut TestClient,
    change: &SignedRoster,
    first: u64,
) -> u64 {
    let ready = first + RECOVERY_DELAY_SECS;
    let waiting = Err(CoreError::RecoveryNotYetEffective { at: ready });
    let mut epoch = None;
    for (n, at) in [first, first, first + 3_600, ready - 3_600, ready - 1]
        .into_iter()
        .enumerate()
    {
        assert_eq!(c.sync(server, sample(at)), waiting, "sync {n}");
        assert_eq!(c.account.roster().pending(), Some((change, ready)));
        assert_eq!(
            *epoch.get_or_insert(c.account.epoch()),
            c.account.epoch(),
            "the queued commit is not processed early"
        );
        // The owner is told once, at the start of the wait.
        let told = c
            .last_security_events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    SecurityEvent::RecoveryPending { effective_at, .. }
                    | SecurityEvent::DeviceChangePending { effective_at, .. }
                        if *effective_at == ready
                )
            })
            .count();
        assert_eq!(told, usize::from(n == 0));
        assert_eq!(
            c.last_sync_error_events
                .iter()
                .filter(|e| *e == "PendingRecovery")
                .count(),
            usize::from(n == 0)
        );
        if n == 2 {
            restart(c);
        }
    }
    ready
}

fn child(parent: &SignedRoster, p: &Provider) -> gotthard_core::roster::DeviceRoster {
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    next.removals = Vec::new();
    next
}

fn tip(client: &mut TestClient) -> SignedRoster {
    client.account.roster().history().last().unwrap().clone()
}

/// A's signed tenant enrolment, which waits 72 hours on every device.
fn enrolment(a: &mut TestClient) -> (SignedRoster, Device) {
    let tenant = Device::generate(&a.p, a.device.account).unwrap();
    let (code, _) = generate_recovery_key(&a.p).unwrap();
    let parent = tip(a);
    let mut next = child(&parent, &a.p);
    next.tenant_seal_key = Some(
        code.seal_keypair(a.device.account, a.p.crypto())
            .unwrap()
            .public,
    );
    next.recovery_signers.push(RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: tenant.public_key().to_vec(),
        threshold: 1,
        tenant_policy: Some(TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: TenantAccountAccess::Delayed,
            history: TenantHistoryRelease::AfterDelay,
        }),
    });
    let signed = next.sign(a.device.signer(), SignerKind::Device).unwrap();
    (signed, tenant)
}

#[test]
fn queued_expiry_keeps_its_deadline() {
    let mut l = devices();
    let (expiry, first) = queued_expiry(&mut l);
    let ready = wait_is_fixed(&mut l.server, &mut l.c, &expiry, first);
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert_eq!(
        l.c.account.roster().effective(sample(ready)),
        &expiry.roster
    );
    assert!(l.c.account.members_match_roster(sample(ready)));
    assert_eq!(l.c.sync(&mut l.server, sample(ready + 1)), Ok(vec![]));
}

/// spec/02: a device that was offline sees the added signer as new and holds its removal,
/// although the others applied it at once. Roster and commit always arrive together here.
#[test]
fn queued_removal_by_a_new_signer_keeps_its_deadline() {
    let mut l = devices();
    let added = T + NEW_DEVICE_COOL_OFF_SECS;
    let d = l.a.add_own_device(&mut l.server, sample(added));
    let first = added + NEW_DEVICE_COOL_OFF_SECS + 100;
    let mut d = d;
    let parent = tip(&mut d);
    let mut next = child(&parent, &d.p);
    next.removals =
        removal_fixture::empty_index_drops(&next, |e| e.device == l.b.device.id, d.p.crypto());
    next.devices.retain(|e| e.device != l.b.device.id);
    let removal = next.sign(d.device.signer(), SignerKind::Device).unwrap();
    publish(&mut l.server, &removal);
    post_remove(&mut l.server, &d, &l.b);
    // A was online throughout and applies it without a wait.
    assert_eq!(
        l.a.sync(&mut l.server, sample(first)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );

    // The addition before it is applied normally, then the removal waits.
    let ready = first + RECOVERY_DELAY_SECS;
    assert_eq!(
        l.c.sync(&mut l.server, sample(first)),
        Err(CoreError::RecoveryNotYetEffective { at: ready })
    );
    assert_eq!(
        l.c.last_sync_error_events,
        ["DeviceAdded", "PendingRecovery"]
    );
    assert_eq!(l.c.account.roster().pending(), Some((&removal, ready)));
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready - 1)),
        Err(CoreError::RecoveryNotYetEffective { at: ready })
    );
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert!(l.c.account.members_match_roster(sample(ready)));
}

/// An enrolment has no commit of its own, but the next change's commit is queued behind it.
#[test]
fn queued_commit_behind_an_enrolment_keeps_its_deadline() {
    let mut l = devices();
    let (enrol, _) = enrolment(&mut l.a);
    l.a.account
        .roster()
        .apply(enrol.clone(), sample(T), l.a.p.crypto())
        .unwrap();
    publish(&mut l.server, &enrol);
    let first = T + RECOVERY_DELAY_SECS;
    let offer = l.a.account.start_pairing(&l.a.p).unwrap();
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, l.a.device.account).unwrap();
    let package = device.key_package(&p).unwrap();
    let sealed = seal_key_package(&p, &offer, &package).unwrap();
    let approval =
        l.a.account
            .approve_at_once(&l.a.p, &offer, &sealed, sample(first))
            .unwrap();
    publish(&mut l.server, &approval.roster);
    l.server.post(l.a.account.id().0, approval.commit);

    let ready = wait_is_fixed(&mut l.server, &mut l.c, &enrol, first);
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready)),
        Ok(vec!["DeviceAdded".to_owned()])
    );
    assert_eq!(
        l.c.account.roster().effective(sample(ready)),
        &approval.roster.roster
    );
    assert!(l.c.account.members_match_roster(sample(ready)));
}

/// The recovery drops C. C cannot follow the external commit, but its time to object is fixed.
fn recovery_wait_ends(l: &mut Late, recovery: &SignedRoster, first: u64) {
    let epoch = l.c.account.epoch();
    let ready = wait_is_fixed(&mut l.server, &mut l.c, recovery, first);
    let refused = l.c.sync(&mut l.server, sample(ready));
    assert!(refused.is_err(), "got {refused:?}");
    assert!(!matches!(
        refused,
        Err(CoreError::RecoveryNotYetEffective { .. })
    ));
    assert_eq!(
        l.c.account.roster().effective(sample(ready)),
        &recovery.roster
    );
    assert!(l.c.account.roster().pending().is_none());
    assert_eq!(l.c.account.epoch(), epoch);
}

#[test]
fn queued_code_recovery_keeps_its_deadline() {
    let mut l = devices();
    let start = T + 500;
    let first = start + RECOVERY_DELAY_SECS;
    let (mut recovered, _) = TestClient::recover(
        &mut l.server,
        &l.code,
        l.a.device.account,
        sample(start),
        sample(first),
    )
    .unwrap();
    let recovery = tip(&mut recovered);
    recovery_wait_ends(&mut l, &recovery, first);
}

#[test]
fn queued_admin_recovery_keeps_its_deadline() {
    let mut l = devices();
    l.b.sync(&mut l.server, sample(T)).unwrap();
    let (enrol, tenant) = enrolment(&mut l.a);
    publish(&mut l.server, &enrol);
    let start = T + RECOVERY_DELAY_SECS;
    for peer in [&mut l.a, &mut l.b, &mut l.c] {
        peer.sync(&mut l.server, sample(T)).unwrap();
        peer.sync(&mut l.server, sample(start)).unwrap();
        assert_eq!(peer.account.roster().pending(), None);
    }
    // B and C may have made a commit for their copies after A's sync. The recovery starts
    // from the newest epoch.
    l.a.sync(&mut l.server, sample(start)).unwrap();
    let chain: Vec<_> = l.a.account.roster().history().cloned().collect();
    let p = Provider::new().unwrap();
    let fresh = Device::generate(&p, l.a.device.account).unwrap();
    let recovery =
        start_tenant_recovery(&p, tenant.signer(), &chain, &fresh, sample(start)).unwrap();
    let mut view = observe_tenant_recovery(
        &chain,
        recovery.clone(),
        sample(start),
        p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    publish(&mut l.server, &recovery);
    let first = start + RECOVERY_DELAY_SECS;
    let id = l.a.account.id();
    let info = MlsGroup::load(l.a.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap()
        .export_group_info(l.a.p.crypto(), l.a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let (_, commits) = complete_recovery(
        &p,
        &fresh,
        &mut view,
        &[],
        &info,
        id,
        l.a.account.epoch(),
        sample(first),
    )
    .unwrap();
    for commit in commits {
        l.server.post(id.0, commit);
    }
    recovery_wait_ends(&mut l, &recovery, first);
}

#[test]
fn veto_during_a_queued_wait_wins() {
    let mut l = devices();
    l.b.sync(&mut l.server, sample(T)).unwrap();
    let (expiry, first) = queued_expiry(&mut l);
    let ready = first + RECOVERY_DELAY_SECS;
    assert_eq!(
        l.c.sync(&mut l.server, sample(first)),
        Err(CoreError::RecoveryNotYetEffective { at: ready })
    );
    restart(&mut l.c);
    // B comes back and objects to its own expiry.
    let _ = l.b.sync(&mut l.server, sample(first + 60));
    assert_eq!(l.b.account.roster().pending_vetoes().count(), 1);
    for at in [first + 120, ready - 1, ready, ready + RECOVERY_DELAY_SECS] {
        assert_eq!(
            l.c.sync(&mut l.server, sample(at)),
            Err(CoreError::PendingVetoed)
        );
        assert!(l.c.account.roster().pending().is_none());
        assert!(l
            .c
            .account
            .roster()
            .contains_key(l.b.device.public_key(), sample(at)));
    }
    assert_ne!(tip(&mut l.c), expiry);
}

#[test]
fn own_denial_during_a_queued_wait_wins() {
    let mut l = devices();
    let (expiry, first) = queued_expiry(&mut l);
    let ready = first + RECOVERY_DELAY_SECS;
    assert!(l.c.sync(&mut l.server, sample(first)).is_err());
    let hash = expiry.hash(l.c.p.crypto()).unwrap();
    // Without a saved wait there would be nothing to deny here.
    l.c.deny_pending(
        &mut l.server,
        hash,
        sample(first + 60),
        &mut VecSink::default(),
    )
    .unwrap();
    restart(&mut l.c);
    for at in [first + 120, ready, ready + 60] {
        assert_eq!(
            l.c.sync(&mut l.server, sample(at)),
            Err(CoreError::PendingVetoed)
        );
        assert_ne!(tip(&mut l.c), expiry);
    }
}

/// spec/02: the server refuses an objection to a change that is in effect there. It keeps
/// nothing that could stop C, so C's wait goes on and ends as if nobody had objected.
#[test]
fn late_veto_during_a_queued_wait_is_refused_and_the_change_installs() {
    let mut l = devices();
    l.b.sync(&mut l.server, sample(T)).unwrap();
    let (expiry, first) = expiry_in_effect_on_server(&mut l);
    let hash = expiry.hash(l.c.p.crypto()).unwrap();
    let ready = first + RECOVERY_DELAY_SECS;
    let waiting = Err(CoreError::RecoveryNotYetEffective { at: ready });
    assert_eq!(l.c.sync(&mut l.server, sample(first)), waiting);
    restart(&mut l.c);

    // B comes back and objects to its own expiry, but too late.
    let late = first + 60;
    l.server.set_server_time(ServerTime(late));
    assert_eq!(
        l.b.sync(&mut l.server, sample(late)),
        Err(CoreError::PendingVetoed)
    );
    assert!(l.b.already_took_effect.contains(&hash));
    assert_eq!(
        l.b.last_sync_error_events,
        ["PendingVeto", "AlreadyTookEffect"]
    );
    assert_eq!(l.b.account.roster().pending_vetoes().count(), 1);
    assert!(l.server.list_blobs(b"pending-veto/").is_empty());

    for at in [first + 120, ready - 1] {
        l.server.set_server_time(ServerTime(at));
        assert_eq!(l.c.sync(&mut l.server, sample(at)), waiting);
        assert_eq!(l.c.account.roster().pending(), Some((&expiry, ready)));
        assert_eq!(l.c.account.roster().pending_vetoes().count(), 0);
    }
    l.server.set_server_time(ServerTime(ready));
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert_eq!(
        l.c.account.roster().effective(sample(ready)),
        &expiry.roster
    );
    assert!(l.c.account.members_match_roster(sample(ready)));
}

/// spec/02: C objects to a change that is in effect on the server. C is told once and keeps its
/// objection. Only the person settles it, and then the queued commit is applied.
#[test]
fn late_own_denial_during_a_queued_wait_is_settled_by_the_person() {
    let mut l = devices();
    let (expiry, first) = expiry_in_effect_on_server(&mut l);
    let hash = expiry.hash(l.c.p.crypto()).unwrap();
    let ready = first + RECOVERY_DELAY_SECS;
    assert_eq!(
        l.c.sync(&mut l.server, sample(first)),
        Err(CoreError::RecoveryNotYetEffective { at: ready })
    );
    let sink = &mut VecSink::default();
    l.c.account
        .roster()
        .deny_pending(
            hash,
            l.c.device.signer(),
            sample(first + 60),
            l.c.p.crypto(),
            sink,
        )
        .unwrap();
    restart(&mut l.c);

    // The server's word installs nothing, not even after C's own 72 hours.
    let epoch = l.c.account.epoch();
    let mut told = 0;
    let last = ready + 60;
    for at in [first + 120, ready, last] {
        l.server.set_server_time(ServerTime(at));
        assert_eq!(
            l.c.sync(&mut l.server, sample(at)),
            Err(CoreError::PendingVetoed)
        );
        told +=
            l.c.last_sync_error_events
                .iter()
                .filter(|e| *e == "AlreadyTookEffect")
                .count();
        assert_eq!(told, 1, "told at the first sync, then never again");
        assert!(l.c.already_took_effect.contains(&hash));
        assert_eq!(l.c.account.roster().pending_vetoes().count(), 1);
        assert_ne!(tip(&mut l.c), expiry);
        assert_eq!(l.c.account.epoch(), epoch);
    }
    assert!(l.server.list_blobs(b"pending-veto/").is_empty());

    // The person says that the change is right.
    assert_eq!(
        l.c.account
            .roster()
            .accept_denied_change(hash, sample(last), l.c.p.crypto(), sink),
        Ok(RosterChange::Applied)
    );
    restart(&mut l.c);
    assert_eq!(
        l.c.sync(&mut l.server, sample(last)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert_eq!(l.c.account.roster().effective(sample(last)), &expiry.roster);
    assert_eq!(l.c.account.roster().pending_vetoes().count(), 0);
    assert!(l.c.account.members_match_roster(sample(last)));
}

#[test]
fn another_change_during_a_queued_wait_cancels_it() {
    let mut l = devices();
    l.b.sync(&mut l.server, sample(T)).unwrap();
    let proposed = T + DEVICE_EXPIRY_SECS + 100;
    let expiry =
        l.a.account
            .expire_at_once(
                &l.a.p,
                l.b.device.id,
                sample(proposed),
                &mut VecSink::default(),
            )
            .unwrap();
    publish(&mut l.server, &expiry);
    // First view: the proposal with a commit that C cannot use.
    let mut early = HonestServer::default();
    for raw in l.server.rosters(l.a.device.account) {
        early.publish_roster(l.a.device.account, raw).unwrap();
    }
    let since = l.server.fetch(l.a.account.id().0, 0);
    for (_, msg) in since {
        early.post(l.a.account.id().0, msg);
    }
    early.post(l.a.account.id().0, vec![0xDE, 0xAD]);
    let ready = proposed + RECOVERY_DELAY_SECS;
    assert_eq!(
        l.c.sync(&mut early, sample(proposed)),
        Err(CoreError::RecoveryNotYetEffective { at: ready })
    );
    // B adds a device. This ordinary change replaces the waiting expiry.
    let added = l.b.add_own_device(&mut l.server, sample(proposed + 60));
    assert_eq!(
        l.c.sync(&mut l.server, sample(proposed + 120)),
        Ok(vec!["DeviceAdded".to_owned()])
    );
    assert!(l.c.account.roster().pending().is_none());
    for key in [l.b.device.public_key(), added.device.public_key()] {
        assert!(l.c.account.roster().contains_key(key, sample(ready + 1)));
    }
}

/// Only C's own two clocks count. Repeats, a server clock and a wall-clock jump add nothing.
#[test]
fn server_cannot_shorten_a_queued_wait() {
    let mut l = devices();
    let (expiry, first) = queued_expiry(&mut l);
    let ready = first + RECOVERY_DELAY_SECS;
    let waiting = Err(CoreError::RecoveryNotYetEffective { at: ready });
    assert_eq!(l.c.sync(&mut l.server, sample(first)), waiting);
    l.server.set_server_time(ServerTime(ready * 2));
    let id = l.a.account.id().0;
    let (_, remove) = l.server.fetch(id, 0).pop().unwrap();
    for _ in 0..5 {
        publish(&mut l.server, &expiry);
        l.server.post(id, remove.clone());
        assert_eq!(l.c.sync(&mut l.server, sample(first + 1)), waiting);
    }
    let jumped = TimeSample {
        wall_secs: ready + 1,
        ..sample(first + 2)
    };
    assert_eq!(l.c.sync(&mut l.server, jumped), waiting);
    assert_eq!(l.c.account.roster().pending(), Some((&expiry, ready)));
    assert!(l
        .c
        .account
        .roster()
        .contains_key(l.b.device.public_key(), jumped));
}

/// A rival ordinary roster without its commit must not keep the wait from starting.
#[test]
fn rival_roster_does_not_hide_a_queued_wait() {
    let mut l = devices();
    let parent = tip(&mut l.a);
    let mut next = child(&parent, &l.a.p);
    let extra = Device::generate(&l.a.p, l.a.device.account).unwrap();
    next.devices.push(RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T,
    });
    let rival = next.sign(l.b.device.signer(), SignerKind::Device).unwrap();
    let (expiry, first) = queued_expiry(&mut l);
    publish(&mut l.server, &rival);
    let ready = first + RECOVERY_DELAY_SECS;
    for at in [first, first + 3_600, ready - 1] {
        assert!(l.c.sync(&mut l.server, sample(at)).is_err());
        assert_eq!(l.c.account.roster().pending(), Some((&expiry, ready)));
        assert_eq!(tip(&mut l.c), parent);
    }
    assert_eq!(
        l.c.sync(&mut l.server, sample(ready)),
        Ok(vec!["DeviceRemoved".to_owned()])
    );
    assert!(l.c.account.members_match_roster(sample(ready)));
}

/// Two valid changes that both have to wait. With a queued commit the conflict is reported
/// like without one: on the first sync, once, and without moving the deadline.
fn rival_waits(expiry_first: bool, queued: bool) {
    let mut l = devices();
    let (enrol, _) = enrolment(&mut l.a);
    let proposed = T + DEVICE_EXPIRY_SECS + 100;
    let expiry =
        l.a.account
            .expire_at_once(
                &l.a.p,
                l.b.device.id,
                sample(proposed),
                &mut VecSink::default(),
            )
            .unwrap();
    let (kept, rival) = if expiry_first {
        (&expiry, &enrol)
    } else {
        (&enrol, &expiry)
    };
    publish(&mut l.server, kept);
    publish(&mut l.server, rival);
    if queued {
        post_remove(&mut l.server, &l.a, &l.b);
    }
    let first = proposed + RECOVERY_DELAY_SECS;
    let ready = first + RECOVERY_DELAY_SECS;
    let waiting = CoreError::RecoveryNotYetEffective { at: ready };
    let fork = SecurityEvent::ForkDetected {
        account: l.c.device.account,
        version: kept.roster.version,
    };
    let forks = |c: &TestClient| {
        c.last_security_events
            .iter()
            .filter(|e| **e == fork)
            .count()
    };

    assert_eq!(
        l.c.sync(&mut l.server, sample(first)),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        l.c.last_displaced_sync_error,
        queued.then(|| waiting.clone())
    );
    assert_eq!(l.c.last_sync_error_events, ["PendingRecovery"]);
    assert_eq!(forks(&l.c), 1);
    for (n, at) in [first + 1, first + 3_600, ready - 1]
        .into_iter()
        .enumerate()
    {
        assert_eq!(l.c.account.roster().pending(), Some((kept, ready)));
        let expected = if queued {
            Err(waiting.clone())
        } else {
            Ok(vec![])
        };
        assert_eq!(l.c.sync(&mut l.server, sample(at)), expected);
        assert_eq!(forks(&l.c), 0);
        if n == 0 {
            restart(&mut l.c);
        }
    }
    // At the deadline the first one is installed, with or without a commit.
    let done = l.c.sync(&mut l.server, sample(ready));
    assert_eq!(forks(&l.c), 0);
    assert_eq!(tip(&mut l.c), *kept);
    assert!(l.c.account.roster().pending().is_none());
    match (queued, expiry_first) {
        (true, true) => assert_eq!(done, Ok(vec!["DeviceRemoved".to_owned()])),
        // The commit belongs to the other change and stays refused.
        (true, false) => assert_eq!(done, Err(CoreError::RosterChainMissing)),
        (false, _) => assert_eq!(done, Ok(vec![])),
    }
}

#[test]
fn rival_waits_are_reported_with_a_queued_commit() {
    rival_waits(true, true);
}

#[test]
fn rival_waits_are_reported_with_a_queued_commit_for_the_second_change() {
    rival_waits(false, true);
}

#[test]
fn rival_waits_are_reported_without_a_queued_commit() {
    rival_waits(true, false);
    rival_waits(false, false);
}

/// An ordinary roster that does not fit the queued commit hides neither of two waiting ones.
#[test]
fn stray_roster_does_not_hide_rival_waits() {
    let mut l = devices();
    let parent = tip(&mut l.a);
    let mut next = child(&parent, &l.a.p);
    let extra = Device::generate(&l.a.p, l.a.device.account).unwrap();
    next.devices.push(RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T,
    });
    let stray = next.sign(l.b.device.signer(), SignerKind::Device).unwrap();
    let (enrol, _) = enrolment(&mut l.a);
    publish(&mut l.server, &enrol);
    let (_, first) = queued_expiry(&mut l);
    publish(&mut l.server, &stray);
    let ready = first + RECOVERY_DELAY_SECS;
    for (n, at) in [first, first + 1, ready - 1].into_iter().enumerate() {
        let result = l.c.sync(&mut l.server, sample(at));
        assert_eq!(result == Err(CoreError::RosterFork), n == 0, "{result:?}");
        assert!(result.is_err());
        assert_eq!(l.c.account.roster().pending(), Some((&enrol, ready)));
        let forks =
            l.c.last_security_events
                .iter()
                .filter(|e| matches!(e, SecurityEvent::ForkDetected { .. }))
                .count();
        assert_eq!(forks, usize::from(n == 0));
    }
}
