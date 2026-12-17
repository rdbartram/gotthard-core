//! A device installs its own change to the device list only after the server has stored it
//! (spec/02, "First stored, then installed").
use gotthard_core::{
    account::{seal_key_package, Account},
    device::Device,
    generate_recovery_key,
    roster::{
        PendingVeto, PendingVetoMessage, RosterChange, RosterEntry, ServerTime, SignedRoster,
        SignedTenantPolicy, SignerKind, TenantAccountAccess, TenantEnrolmentAnchor,
        TenantHistoryRelease, TenantRecoveryPolicy, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    space::{Space, SpaceRule},
    store::StateStore,
    AdmissionReason, CoreError, DeviceId, SecurityEvent, TenantId, VecSink, DEVICE_EXPIRY_SECS,
    MAX_PENDING_VETOES,
};
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, DeliveryServer, HonestServer, InMemoryKeyStore,
    PublishRefusal, TestClient,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

const T: u64 = 10_000;
/// Every device is established, so a removal needs no wait.
const READY: u64 = T + NEW_DEVICE_COOL_OFF_SECS;

struct Home {
    server: HonestServer,
    laptop: TestClient,
    phone: TestClient,
    tablet: TestClient,
}

fn home() -> Home {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let mut phone = laptop.add_own_device(&mut server, sample(T));
    let mut tablet = laptop.add_own_device(&mut server, sample(T));
    for device in [&mut laptop, &mut phone, &mut tablet] {
        device.sync(&mut server, sample(T)).unwrap();
    }
    server.set_server_time(gotthard_core::roster::ServerTime(READY));
    Home {
        server,
        laptop,
        phone,
        tablet,
    }
}

fn publish(server: &mut HonestServer, list: &SignedRoster) -> Result<(), PublishRefusal> {
    server.publish_roster(list.roster.account, list.tls_serialize_detached().unwrap())
}

fn revoke(by: &mut TestClient, target: DeviceId) -> SignedRoster {
    let sink = &mut VecSink::default();
    by.account
        .propose_revoke(target, sample(READY), by.p.crypto(), sink)
        .unwrap()
        .0
}

fn lists(device: &mut TestClient, target: DeviceId, at: u64) -> bool {
    let list = device.account.roster().effective(sample(at));
    list.devices.iter().any(|d| d.device == target)
}

#[test]
fn a_removal_that_never_reached_the_server_changes_nothing() {
    let mut h = home();
    let stolen = h.phone.device.id;
    let _lost = revoke(&mut h.laptop, stolen);
    h.tablet.sync(&mut h.server, sample(READY)).unwrap();
    assert!(lists(&mut h.tablet, stolen, READY));
    assert!(
        lists(&mut h.laptop, stolen, READY),
        "only the laptop dropped it"
    );
}

#[test]
fn a_refused_removal_changes_nothing() {
    let mut h = home();
    let (stolen, laptop) = (h.phone.device.id, h.laptop.device.id);
    // The phone was faster.
    let theirs = revoke(&mut h.phone, laptop);
    publish(&mut h.server, &theirs).unwrap();
    let ours = revoke(&mut h.laptop, stolen);
    assert_eq!(
        publish(&mut h.server, &ours),
        Err(PublishRefusal::AlreadyTookEffect)
    );
    assert!(
        lists(&mut h.laptop, stolen, READY),
        "only the laptop dropped it"
    );
}

#[test]
fn an_expiry_that_never_reached_the_server_does_not_mature() {
    let mut h = home();
    let old = h.phone.device.id;
    let at = T + DEVICE_EXPIRY_SECS;
    h.laptop
        .account
        .propose_expiry(&h.laptop.p, old, sample(at), &mut VecSink::default())
        .unwrap();
    assert!(lists(&mut h.laptop, old, at + RECOVERY_DELAY_SECS));
}

#[test]
fn an_unpublished_pairing_changes_neither_list_nor_group() {
    let mut h = home();
    let offer = h.laptop.account.start_pairing(&h.laptop.p).unwrap();
    let p = Provider::new().unwrap();
    let new = Device::generate(&p, h.laptop.device.account).unwrap();
    let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let epoch = h.laptop.account.epoch();
    let _lost = h
        .laptop
        .account
        .sign_device_addition(
            &h.laptop.p,
            &offer,
            &sealed,
            sample(READY),
            &mut VecSink::default(),
        )
        .unwrap();
    assert!(!lists(&mut h.laptop, new.id, READY));
    assert_eq!(h.laptop.account.epoch(), epoch);
}

fn install(device: &mut TestClient, signed: &SignedRoster) -> Result<RosterChange, CoreError> {
    let sink = &mut VecSink::default();
    device
        .account
        .install_stored(signed, sample(READY), device.p.crypto(), sink)
}

/// Close the app and open it again from its last snapshot.
fn restart(device: &mut TestClient) {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, device.device.id);
    let snapshot = device.account.snapshot(vec![]).unwrap();
    let bytes = store.seal(None, &snapshot, &device.p).unwrap();
    store.commit(1).unwrap();
    let state = store
        .open(&bytes, device.p.crypto(), &mut VecSink::default())
        .unwrap();
    let id = device.account.id();
    device.account = Account::from_restored(&device.p, &device.device, id, state).unwrap();
}

#[test]
fn a_lost_answer_and_a_restart_are_settled_by_sending_the_same_bytes_again() {
    let mut h = home();
    let (account, stolen) = (h.laptop.device.account, h.phone.device.id);
    let saved = revoke(&mut h.laptop, stolen);
    // The server stores the change, but its answer is lost and the app closes.
    publish(&mut h.server, &saved).unwrap();
    let stored = h.server.rosters(account).len();
    restart(&mut h.laptop);
    assert!(lists(&mut h.laptop, stolen, READY));

    publish(&mut h.server, &saved).unwrap();
    assert_eq!(h.server.rosters(account).len(), stored);
    assert_eq!(install(&mut h.laptop, &saved), Ok(RosterChange::Applied));
    assert!(!lists(&mut h.laptop, stolen, READY));
    // The app may ask again, for example because it hasn't deleted the saved bytes yet.
    assert_eq!(install(&mut h.laptop, &saved), Ok(RosterChange::Applied));
    assert_eq!(h.laptop.account.roster().history().last(), Some(&saved));
}

#[test]
fn after_a_refusal_the_device_can_follow_the_version_in_effect() {
    let mut h = home();
    // The tablet was faster and removed the same phone.
    let stolen = h.phone.device.id;
    let theirs = revoke(&mut h.tablet, stolen);
    publish(&mut h.server, &theirs).unwrap();
    let ours = revoke(&mut h.laptop, stolen);
    assert_ne!(ours, theirs);
    assert_eq!(
        publish(&mut h.server, &ours),
        Err(PublishRefusal::AlreadyTookEffect)
    );
    let crypto = h.laptop.p.crypto();
    let view = h.laptop.account.roster();
    assert_eq!(
        view.apply(theirs.clone(), sample(READY), crypto),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.history().last(), Some(&theirs));
}

#[test]
fn a_pairing_resumes_after_a_restart() {
    let mut h = home();
    let offer = h.laptop.account.start_pairing(&h.laptop.p).unwrap();
    let p = Provider::new().unwrap();
    let new = Device::generate(&p, h.laptop.device.account).unwrap();
    let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let list = h
        .laptop
        .account
        .sign_device_addition(
            &h.laptop.p,
            &offer,
            &sealed,
            sample(READY),
            &mut VecSink::default(),
        )
        .unwrap();
    publish(&mut h.server, &list).unwrap();
    restart(&mut h.laptop);

    // The list alone would name a device that the group doesn't have.
    assert_eq!(
        install(&mut h.laptop, &list),
        Err(CoreError::AdmissionDenied(AdmissionReason::PendingDevice))
    );
    assert!(h.laptop.account.members_match_roster(sample(READY)));

    let later = sample(READY + 60);
    let approval = h
        .laptop
        .account
        .approve_device(&h.laptop.p, &offer, &sealed, &list, later)
        .unwrap();
    assert_eq!(approval.roster, list);
    assert!(h.laptop.account.members_match_roster(later));
    let chain: Vec<_> = h.laptop.account.roster().history().cloned().collect();
    let joined = Account::join(
        &p,
        &new,
        &offer,
        &approval.welcome,
        &chain,
        &approval.confirmation,
        later,
    )
    .unwrap();
    assert_eq!(joined.epoch(), h.laptop.account.epoch());
}

#[test]
fn a_pairing_takes_only_the_list_for_its_own_offer() {
    let mut h = home();
    let pair = |laptop: &mut TestClient| {
        let offer = laptop.account.start_pairing(&laptop.p).unwrap();
        let p = Provider::new().unwrap();
        let new = Device::generate(&p, laptop.device.account).unwrap();
        let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
        let list = laptop
            .account
            .sign_device_addition(
                &laptop.p,
                &offer,
                &sealed,
                sample(READY),
                &mut VecSink::default(),
            )
            .unwrap();
        (offer, sealed, list)
    };
    let (offer, sealed, list) = pair(&mut h.laptop);
    let (_, _, other) = pair(&mut h.laptop);
    let epoch = h.laptop.account.epoch();
    let refused =
        h.laptop
            .account
            .approve_device(&h.laptop.p, &offer, &sealed, &other, sample(READY));
    assert_eq!(refused.err(), Some(CoreError::PairingCodeMismatch));
    assert_eq!(h.laptop.account.epoch(), epoch);
    // The request is still available for the right list.
    h.laptop
        .account
        .approve_device(&h.laptop.p, &offer, &sealed, &list, sample(READY))
        .unwrap();
}

#[test]
fn only_this_devices_own_change_is_installed_this_way() {
    let mut h = home();
    let stolen = h.phone.device.id;
    let theirs = revoke(&mut h.tablet, stolen);
    assert_eq!(
        install(&mut h.laptop, &theirs),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    assert!(lists(&mut h.laptop, stolen, READY));
}

/// Sign joining a company. It has to wait 72 hours once it is installed.
fn join_company(device: &mut TestClient) -> SignedRoster {
    let p = Provider::new().unwrap();
    let account = device.device.account;
    let company = Device::generate(&p, account).unwrap();
    let (code, _) = generate_recovery_key(&p).unwrap();
    let seal = code.seal_keypair(account, p.crypto()).unwrap();
    let id = TenantId([8; 32]);
    let anchor = TenantEnrolmentAnchor::new(id, company.public_key().to_vec(), seal.public.clone());
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Immediate,
        history: TenantHistoryRelease::AfterDelay,
        admin_set_version: 0,
        admin_set_hash: [0; 32],
    };
    let policy = SignedTenantPolicy::sign(id, 1, policy, company.signer()).unwrap();
    let sink = &mut VecSink::default();
    device
        .account
        .enrol_tenant(
            &anchor.unwrap(),
            &policy,
            None,
            sample(READY),
            device.p.crypto(),
            sink,
        )
        .unwrap()
}

#[test]
fn signing_a_company_or_a_new_key_changes_nothing() {
    let mut h = home();
    let before = h.laptop.account.roster().history().last().cloned();
    let _lost = join_company(&mut h.laptop);
    assert!(h.laptop.account.roster().pending().is_none());

    let new = Device::generate(&h.laptop.p, h.laptop.device.account).unwrap();
    let sink = &mut VecSink::default();
    let _lost = h
        .laptop
        .account
        .propose_key_rotation(new.public_key(), sample(READY), h.laptop.p.crypto(), sink)
        .unwrap();
    let view = h.laptop.account.roster();
    view.effective(sample(READY + 2 * RECOVERY_DELAY_SECS));
    assert_eq!(view.history().last().cloned(), before);
}

/// Otherwise the app would save and send a list that can never be installed.
#[test]
fn a_change_that_would_be_refused_is_not_signed() {
    let mut h = home();
    let join = join_company(&mut h.laptop);
    install(&mut h.laptop, &join).unwrap();
    let (phone, crypto) = (h.phone.device.id, h.laptop.p.crypto());
    let sink = &mut VecSink::default();
    let removal = h
        .laptop
        .account
        .propose_revoke(phone, sample(READY), crypto, sink);
    assert_eq!(removal.err(), Some(CoreError::RosterFork));

    let offer = h.laptop.account.start_pairing(&h.laptop.p).unwrap();
    let p = Provider::new().unwrap();
    let new = Device::generate(&p, h.laptop.device.account).unwrap();
    let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let addition = h.laptop.account.sign_device_addition(
        &h.laptop.p,
        &offer,
        &sealed,
        sample(READY),
        &mut VecSink::default(),
    );
    assert_eq!(addition.err(), Some(CoreError::RosterFork));
}

/// Anna's laptop is new, so its removal of the phone has to wait. The server stores it, the
/// answer is lost, and the tablet stops it. A day later the removal would no longer have to wait.
#[test]
fn a_stop_wins_over_sending_again() {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let mut tablet = laptop.add_own_device(&mut server, sample(T));
    let phone = laptop.add_own_device(&mut server, sample(T)).device.id;
    tablet.sync(&mut server, sample(T)).unwrap();
    let at = T + 10;
    let sink = &mut VecSink::default();
    let (saved, _) = laptop
        .account
        .propose_revoke(phone, sample(at), laptop.p.crypto(), sink)
        .unwrap();
    server.set_server_time(ServerTime(at));
    publish(&mut server, &saved).unwrap();
    tablet.sync(&mut server, sample(at)).unwrap();
    let hash = saved.hash(tablet.p.crypto()).unwrap();
    tablet
        .deny_pending(&mut server, hash, sample(at + 1), sink)
        .unwrap();

    // Before it sends again, the app fetches the Stops.
    let day = at + NEW_DEVICE_COOL_OFF_SECS;
    server.set_server_time(ServerTime(day));
    assert!(!laptop.account.was_stopped(&saved));
    let _ = laptop.sync(&mut server, sample(day));
    assert!(laptop.account.was_stopped(&saved));

    // Even if the app calls it anyway, nothing is installed and there is no alarm.
    let mut sink = VecSink::default();
    let installed =
        laptop
            .account
            .install_stored(&saved, sample(day), laptop.p.crypto(), &mut sink);
    assert_eq!(installed, Err(CoreError::PendingVetoed));
    assert_eq!(sink.0, []);
    assert!(lists(&mut laptop, phone, day));
    // Signing the same removal again is no way around the Stop either.
    let again = laptop.account.propose_revoke(
        phone,
        sample(day),
        laptop.p.crypto(),
        &mut VecSink::default(),
    );
    assert_eq!(again.err(), Some(CoreError::PendingVetoed));

    // Nothing took effect, so the tablet's next change is in time.
    let (next, _) = tablet
        .account
        .propose_revoke(
            laptop.device.id,
            sample(day),
            tablet.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    publish(&mut server, &next).unwrap();

    // Only the person's own yes installs the stopped change.
    laptop
        .account
        .accept_denied_change(
            hash,
            sample(day),
            laptop.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert!(!lists(&mut laptop, phone, day));
}

/// The list that names the new device is stored, but the app has lost the offer. Until the new
/// device is removed again, the server refuses every other change. Returns that list.
fn lost_pairing(laptop: &mut TestClient, server: &mut HonestServer) -> (SignedRoster, DeviceId) {
    let offer = laptop.account.start_pairing(&laptop.p).unwrap();
    let p = Provider::new().unwrap();
    let new = Device::generate(&p, laptop.device.account).unwrap();
    let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let list = laptop
        .account
        .sign_device_addition(
            &laptop.p,
            &offer,
            &sealed,
            sample(READY),
            &mut VecSink::default(),
        )
        .unwrap();
    publish(server, &list).unwrap();
    (list, new.id)
}

/// The way out: install the stored list without the group, then remove the new device again.
fn undo_pairing(
    laptop: &mut TestClient,
    server: &mut HonestServer,
    list: &SignedRoster,
    new: DeviceId,
) -> (SignedRoster, RosterChange) {
    let view = laptop.account.roster();
    view.apply(list.clone(), sample(READY), laptop.p.crypto())
        .unwrap();
    let removal = revoke(laptop, new);
    publish(server, &removal).unwrap();
    let change = install(laptop, &removal).unwrap();
    (removal, change)
}

#[test]
fn a_pairing_with_a_lost_offer_can_be_undone() {
    let mut h = home();
    let stolen = h.phone.device.id;
    let (list, new) = lost_pairing(&mut h.laptop, &mut h.server);
    for device in [&mut h.laptop, &mut h.tablet] {
        let removal = revoke(device, stolen);
        assert_eq!(
            publish(&mut h.server, &removal),
            Err(PublishRefusal::AlreadyTookEffect)
        );
    }

    let (removal, change) = undo_pairing(&mut h.laptop, &mut h.server, &list, new);
    assert_eq!(change, RosterChange::Applied);
    assert!(h.laptop.account.members_match_roster(sample(READY)));
    restart(&mut h.laptop);

    // The other devices take over both lists, then every device can change the list again.
    for signed in [&list, &removal] {
        let crypto = h.tablet.p.crypto();
        let view = h.tablet.account.roster();
        view.apply(signed.clone(), sample(READY), crypto).unwrap();
    }
    h.tablet.sync(&mut h.server, sample(READY)).unwrap();
    let removal = revoke(&mut h.tablet, stolen);
    publish(&mut h.server, &removal).unwrap();
    assert_eq!(install(&mut h.tablet, &removal), Ok(RosterChange::Applied));
}

/// With one device, nobody else could stop a thief who removes it. So the way out has to wait.
#[test]
fn a_lost_pairing_on_the_only_device_is_undone_after_72_hours() {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    server.set_server_time(ServerTime(READY));
    let (list, new) = lost_pairing(&mut laptop, &mut server);
    let (_, change) = undo_pairing(&mut laptop, &mut server, &list, new);
    let end = READY + RECOVERY_DELAY_SECS;
    assert_eq!(change, RosterChange::PendingRecovery { effective_at: end });
    assert!(lists(&mut laptop, new, end - 1));
    assert!(!lists(&mut laptop, new, end));
    assert!(laptop.account.members_match_roster(sample(end)));
}

/// The server lost the laptop's last changes, and the newest one has just finished waiting. The
/// laptop sends them again with its next change, before it installs that.
#[test]
fn the_next_change_brings_the_missing_lists_along() {
    for pairing in [true, false] {
        let mut h = home();
        let join = join_company(&mut h.laptop);
        publish(&mut h.server, &join).unwrap();
        install(&mut h.laptop, &join).unwrap();
        let account = h.laptop.device.account;
        let mut log = h.server.rosters(account);
        log.truncate(1);
        h.server.replace_rosters(account, log);
        let now = sample(READY + RECOVERY_DELAY_SECS);
        if pairing {
            h.laptop.try_add_own_device(&mut h.server, now).unwrap();
        } else {
            let phone = h.phone.device.id;
            h.laptop.revoke_device(&mut h.server, phone, now).unwrap();
        }
        let held: Vec<_> = h.laptop.account.roster().history().collect();
        let held: Vec<_> = held
            .iter()
            .map(|r| r.tls_serialize_detached().unwrap())
            .collect();
        assert_eq!(h.server.rosters(account), held, "pairing: {pairing}");
    }
}

/// As above, but the laptop never heard of the Stop and sends the removal again. The app fetches
/// the Stops before it installs, also after an answer.
#[test]
fn a_stop_that_came_before_the_answer_is_found() {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let mut tablet = laptop.add_own_device(&mut server, sample(T));
    let phone = laptop.add_own_device(&mut server, sample(T)).device.id;
    tablet.sync(&mut server, sample(T)).unwrap();
    let now = sample(T + 10);
    let sink = &mut VecSink::default();
    let (saved, _) = laptop
        .account
        .propose_revoke(phone, now, laptop.p.crypto(), sink)
        .unwrap();
    server.set_server_time(ServerTime(T + 10));
    publish(&mut server, &saved).unwrap();
    tablet.sync(&mut server, now).unwrap();
    let hash = saved.hash(tablet.p.crypto()).unwrap();
    tablet.deny_pending(&mut server, hash, now, sink).unwrap();

    let again = laptop.revoke_device(&mut server, phone, now);
    assert_eq!(again.err(), Some(CoreError::PendingVetoed));
    assert!(laptop.account.was_stopped(&saved));
    assert!(laptop.account.roster().pending().is_none());
}

/// The phone adds a TV and changes the recovery seal key, so the change has to wait. The wait is
/// over on the laptop, which hasn't noticed yet. Whatever the laptop signs next, the person hears
/// of the TV, also after a restart with a live space and its per-membership table.
#[test]
fn signing_reports_a_change_that_has_just_finished_waiting() {
    for restart_first in [false, true] {
        for call in ["removal", "expiry", "expiry in a space"] {
            let mut h = home();
            let early = sample(T + 10);
            let tablet = h.tablet.device.id;
            let tv = Device::generate(&h.phone.p, h.phone.device.account).unwrap();
            let (code, _) = generate_recovery_key(&h.phone.p).unwrap();
            let seal = code.seal_keypair(h.phone.device.account, h.phone.p.crypto());
            let parent = h.phone.account.roster().history().last().unwrap().clone();
            let mut list = parent.roster.clone();
            list.version += 1;
            list.prev = parent.hash(h.phone.p.crypto()).unwrap();
            list.recovery_seal_key = seal.unwrap().public;
            list.devices.push(RosterEntry {
                device: tv.id,
                signature_key: tv.public_key().to_vec(),
                added_at: T + 10,
            });
            let change = list
                .sign(h.phone.device.signer(), SignerKind::Device)
                .unwrap();
            let laptop = &mut h.laptop;
            let rule = SpaceRule::default();
            let mut space = Space::create(&laptop.p, &laptop.device, rule, sample(T)).unwrap();
            let others = [&h.phone, &h.tablet].map(|d| d.device.key_package(&d.p).unwrap());
            let version = laptop.account.author_ref().roster_version;
            let view = laptop.account.roster();
            let (p, own, new) = (&laptop.p, &laptop.device, others.to_vec());
            space
                .sync_person(p, own, version, view, new, sample(T))
                .unwrap();
            let view = laptop.account.roster();
            let waits = view.apply(change.clone(), early, laptop.p.crypto());
            assert!(
                matches!(waits, Ok(RosterChange::PendingRecovery { .. })),
                "{waits:?}"
            );
            if restart_first {
                let mut keys = InMemoryKeyStore::new().unwrap();
                let mut store = StateStore::new(&mut keys, laptop.device.id);
                let export = snapshot_export(&laptop.p);
                let snapshot = laptop
                    .account
                    .snapshot_with_spaces(export, &[&space])
                    .unwrap();
                let bytes = store
                    .seal_with_inventory(None, &snapshot, &laptop.p, snapshot_inventory)
                    .unwrap();
                store.commit(1).unwrap();
                let state = store
                    .open_with_inventory(
                        &bytes,
                        laptop.p.crypto(),
                        &mut VecSink::default(),
                        snapshot_inventory,
                    )
                    .unwrap();
                let id = laptop.account.id();
                let sid = space.id();
                let (account, mut spaces) = Account::from_restored_with_spaces(
                    &laptop.p,
                    &laptop.device,
                    id,
                    state,
                    &[sid],
                )
                .unwrap();
                laptop.account = account;
                space = spaces.remove(&sid).unwrap();
            }

            let now = sample(T + 10 + DEVICE_EXPIRY_SECS);
            let mut sink = VecSink::default();
            match call {
                "removal" => {
                    let crypto = laptop.p.crypto();
                    let _ = laptop
                        .account
                        .propose_revoke(tablet, now, crypto, &mut sink);
                }
                "expiry" => {
                    let _ = laptop
                        .account
                        .propose_expiry(&laptop.p, tablet, now, &mut sink);
                }
                _ => {
                    let stale = space.stale_devices(now)[0];
                    let (p, own) = (&laptop.p, &laptop.device);
                    let _ =
                        space.propose_expiry(p, own, stale, &mut laptop.account, now, &mut sink);
                }
            }
            let newest = laptop.account.roster().history().last();
            assert!(newest == Some(&change), "{restart_first} {call}");
            let heard = sink.0.iter().any(
                |e| matches!(e, SecurityEvent::DeviceAdded { device, .. } if *device == tv.id),
            );
            assert!(heard, "{restart_first} {call}: {:?}", sink.0);
            let export = snapshot_export(&laptop.p);
            laptop
                .account
                .snapshot_with_spaces(export, &[&space])
                .unwrap();
        }
    }
}

/// A pairing that is refused changes nothing, also when a waiting change has just finished
/// waiting, and also after a restart. Here the new device claims the phone's ID.
#[test]
fn a_refused_pairing_changes_nothing() {
    for restart_first in [false, true] {
        let mut h = home();
        let phone = h.phone.device.id;
        let before = h.laptop.account.roster().history().last().unwrap().clone();
        let p = &h.phone.p;
        let (code, _) = generate_recovery_key(p).unwrap();
        let seal = code
            .seal_keypair(h.phone.device.account, p.crypto())
            .unwrap();
        let mut list = before.roster.clone();
        list.version += 1;
        list.prev = before.hash(p.crypto()).unwrap();
        list.removals.clear();
        list.recovery_seal_key = seal.public;
        let change = list
            .sign(h.phone.device.signer(), SignerKind::Device)
            .unwrap();
        let view = h.laptop.account.roster();
        let waits = view.apply(change, sample(READY), h.laptop.p.crypto());
        assert!(matches!(waits, Ok(RosterChange::PendingRecovery { .. })));
        if restart_first {
            restart(&mut h.laptop);
        }

        let end = sample(READY + RECOVERY_DELAY_SECS);
        let laptop = &mut h.laptop;
        let offer = laptop.account.start_pairing(&laptop.p).unwrap();
        let p = Provider::new().unwrap();
        let mut reused = Device::generate(&p, laptop.device.account).unwrap();
        reused.id = phone;
        let sealed = seal_key_package(&p, &offer, &reused.key_package(&p).unwrap()).unwrap();
        let mut sink = VecSink::default();
        let signed = laptop
            .account
            .sign_device_addition(&laptop.p, &offer, &sealed, end, &mut sink);
        assert!(signed.is_err(), "{restart_first}: {signed:?}");
        assert_eq!(sink.0, [], "{restart_first}");
        let view = laptop.account.roster();
        assert!(view.pending().is_some(), "{restart_first}");
        assert_eq!(view.history().last(), Some(&before), "{restart_first}");
    }
}

/// A Stop that the device can't keep stops the removal too: nothing is installed.
#[test]
fn a_stop_that_cannot_be_kept_stops_the_install() {
    let mut h = home();
    let account = h.laptop.device.account;
    let parent = h.laptop.account.roster().history().last().unwrap().clone();
    let crypto = h.phone.p.crypto();
    let stop = |i: u64| {
        let mut list = parent.roster.clone();
        list.version += 1;
        list.prev = parent.hash(crypto).unwrap();
        list.removals.clear();
        list.recovery_seal_key[0] ^= 1;
        list.devices[0].added_at = i;
        let proposal = list
            .sign(h.phone.device.signer(), SignerKind::Device)
            .unwrap();
        let hash = proposal.hash(crypto).unwrap();
        let veto = PendingVeto::sign(hash, &h.phone.device).unwrap();
        PendingVetoMessage { proposal, veto }
    };
    let mut sink = VecSink::default();
    for i in 0..MAX_PENDING_VETOES as u64 {
        let view = h.laptop.account.roster();
        view.apply_pending_veto(&stop(i + 1), sample(READY), h.laptop.p.crypto(), &mut sink)
            .unwrap();
    }
    let hex: String = account.0.iter().map(|b| format!("{b:02x}")).collect();
    let extra = stop(MAX_PENDING_VETOES as u64 + 10);
    h.server.put_blob(
        format!("pending-veto/{hex}/extra").into_bytes(),
        extra.tls_serialize_detached().unwrap(),
    );

    let phone = h.phone.device.id;
    let removed = h.laptop.revoke_device(&mut h.server, phone, sample(READY));
    assert!(
        matches!(removed, Err(CoreError::LimitExceeded { .. })),
        "{removed:?}"
    );
    assert!(lists(&mut h.laptop, phone, READY));
}

/// The answer to the laptop's removal is lost, the tablet stops it, and a day later the laptop
/// tries again through the test client. It fetches the Stops before it sends, so the server
/// doesn't put the stopped change into effect.
#[test]
fn the_client_fetches_the_stops_before_it_sends_again() {
    let mut server = HonestServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut server, sample(T));
    let mut tablet = laptop.add_own_device(&mut server, sample(T));
    let phone = laptop.add_own_device(&mut server, sample(T)).device.id;
    tablet.sync(&mut server, sample(T)).unwrap();
    let at = T + 10;
    let sink = &mut VecSink::default();
    let (saved, _) = laptop
        .account
        .propose_revoke(phone, sample(at), laptop.p.crypto(), sink)
        .unwrap();
    server.set_server_time(ServerTime(at));
    publish(&mut server, &saved).unwrap();
    tablet.sync(&mut server, sample(at)).unwrap();
    let hash = saved.hash(tablet.p.crypto()).unwrap();
    tablet
        .deny_pending(&mut server, hash, sample(at + 1), sink)
        .unwrap();

    let day = at + NEW_DEVICE_COOL_OFF_SECS;
    server.set_server_time(ServerTime(day));
    let again = laptop.revoke_device(&mut server, phone, sample(day));
    assert_eq!(again.err(), Some(CoreError::PendingVetoed));
    let (next, _) = tablet
        .account
        .propose_revoke(laptop.device.id, sample(day), tablet.p.crypto(), sink)
        .unwrap();
    assert_eq!(publish(&mut server, &next), Ok(()));
}
