//! A veto or rival that arrives after a change took effect: the server's rule, and the
//! person's way out on a device that still refuses the change (spec/02, Late changes).
use gotthard_core::{
    account::Account, device::Device, roster::*, store::StateStore, AccountId, CoreError,
    SecurityEvent, VecSink, DEVICE_EXPIRY_SECS, PROTOCOL_VERSION,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{
    sample, Attack, DeliveryServer, HonestServer, InMemoryKeyStore, MaliciousServer,
    PublishRefusal, TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;

#[path = "support/removals.rs"]
mod removal_fixture;

const T: u64 = 100_000;
const DAY: u64 = NEW_DEVICE_COOL_OFF_SECS;
const WAIT: u64 = RECOVERY_DELAY_SECS;
const HOUR: u64 = 3_600;
/// When the change under test is published. Every device of the genesis is established then.
const T0: u64 = T + 10 * DAY;
const LATE: Result<(), PublishRefusal> = Err(PublishRefusal::AlreadyTookEffect);
const LOST: Result<(), PublishRefusal> = Err(PublishRefusal::BuiltOnLostChange);
const UNKNOWN: Result<(), PublishRefusal> = Err(PublishRefusal::UnknownFormat);

fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    }
}

/// `a` is the laptop, `b` the phone that gets stolen. `fresh` is listed later, `code` is the
/// recovery code's signer.
struct Setup {
    p: Provider,
    a: Device,
    b: Device,
    fresh: Device,
    code: Device,
    g: SignedRoster,
}

impl Setup {
    fn new() -> Self {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = || Device::generate(&p, account).unwrap();
        let (a, b, fresh, code) = (make(), make(), make(), make());
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: vec![entry(&a), entry(&b)],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: code.public_key().to_vec(),
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key: vec![1; 1216],
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        }
        .sign(a.signer(), SignerKind::Device)
        .unwrap();
        Self {
            p,
            a,
            b,
            fresh,
            code,
            g,
        }
    }

    fn account(&self) -> AccountId {
        self.a.account
    }

    fn device(&self) -> Device {
        Device::generate(&self.p, self.account()).unwrap()
    }

    fn view(&self, at: u64) -> RosterView {
        let mut view = RosterView::genesis(self.g.clone(), self.p.crypto()).unwrap();
        view.effective(sample(at));
        view
    }

    fn next(&self, parent: &SignedRoster) -> DeviceRoster {
        DeviceRoster {
            version: parent.roster.version + 1,
            prev: parent.hash(self.p.crypto()).unwrap(),
            removals: Vec::new(),
            ..parent.roster.clone()
        }
    }

    fn add(&self, parent: &SignedRoster, new: &Device, signer: &Device) -> SignedRoster {
        let mut n = self.next(parent);
        n.devices.push(entry(new));
        n.sign(signer.signer(), SignerKind::Device).unwrap()
    }

    fn without(&self, parent: &SignedRoster, gone: &Device) -> DeviceRoster {
        let mut n = self.next(parent);
        n.removals =
            removal_fixture::empty_index_drops(&n, |e| e.device == gone.id, self.p.crypto());
        n.devices.retain(|d| d.device != gone.id);
        n
    }

    fn remove(&self, parent: &SignedRoster, gone: &Device, signer: &Device) -> SignedRoster {
        self.without(parent, gone)
            .sign(signer.signer(), SignerKind::Device)
            .unwrap()
    }

    /// The printed code puts `new` in place of the phone.
    fn recover(&self, new: &Device) -> SignedRoster {
        let mut n = self.without(&self.g, &self.b);
        // The code holder can't know what the phone wrote, so it leaves the seal open.
        n.removals = vec![RemovalSeal::unsealed(&entry(&self.b))];
        n.devices.push(entry(new));
        n.sign(self.code.signer(), SignerKind::Recovery).unwrap()
    }

    fn rotate(&self, parent: &SignedRoster, signer: &Device) -> SignedRoster {
        let mut n = self.next(parent);
        let own = n.devices.iter_mut().find(|d| d.device == signer.id);
        own.unwrap().signature_key = self.device().public_key().to_vec();
        n.sign(signer.signer(), SignerKind::Device).unwrap()
    }

    fn veto(&self, proposal: &SignedRoster, signer: &Device) -> PendingVetoMessage {
        PendingVetoMessage {
            veto: PendingVeto::sign(self.hash(proposal), signer).unwrap(),
            proposal: proposal.clone(),
        }
    }

    fn hash(&self, r: &SignedRoster) -> [u8; 32] {
        r.hash(self.p.crypto()).unwrap()
    }

    fn publish(
        &self,
        s: &mut dyn DeliveryServer,
        r: &SignedRoster,
        at: u64,
    ) -> Result<(), PublishRefusal> {
        s.set_server_time(ServerTime(at));
        s.publish_roster(self.account(), r.tls_serialize_detached().unwrap())
    }

    fn post(
        &self,
        s: &mut dyn DeliveryServer,
        veto: &PendingVetoMessage,
        at: u64,
    ) -> Result<(), PublishRefusal> {
        s.set_server_time(ServerTime(at));
        s.post_veto(veto)
    }

    fn vetoes(&self, s: &mut dyn DeliveryServer) -> Vec<PendingVetoMessage> {
        s.list_blobs(b"pending-veto/")
            .iter()
            .map(|k| s.get_blob(k).unwrap())
            .filter_map(|b| gotthard_core::decode_exact(&b).ok())
            .collect()
    }

    /// What a device or contact does when it comes online: vetoes first, then every roster.
    fn deliver(&self, s: &mut dyn DeliveryServer, view: &mut RosterView, at: u64) {
        s.set_server_time(ServerTime(at));
        let (now, crypto) = (sample(at), self.p.crypto());
        for veto in self.vetoes(s) {
            let _ = view.apply_pending_veto(&veto, now, crypto, &mut VecSink::default());
        }
        for raw in s.rosters(self.account()) {
            if let Ok(next) = gotthard_core::decode_exact::<SignedRoster>(&raw) {
                let _ = view.apply(next, now, crypto);
            }
        }
    }

    /// A server that stored the genesis at `T`.
    fn server(&self) -> HonestServer {
        let mut s = HonestServer::default();
        self.publish(&mut s, &self.g, T).unwrap();
        s
    }

    /// The two ways to get rid of the phone: with the code, and by the other of two devices.
    fn changes(&self) -> [SignedRoster; 2] {
        [
            self.recover(&self.fresh),
            self.remove(&self.g, &self.b, &self.a),
        ]
    }
}

// --- The server's rule ---

#[test]
fn late_veto_refused_as_already_took_effect() {
    let f = Setup::new();
    for change in f.changes() {
        let mut s = f.server();
        f.publish(&mut s, &change, T0).unwrap();
        let late = f.veto(&change, &f.b);
        assert_eq!(f.post(&mut s, &late, T0 + WAIT), LATE);
        assert_eq!(f.post(&mut s, &late, T0 + 30 * DAY), LATE);
        assert!(s.list_blobs(b"pending-veto/").is_empty());

        // A device that was offline since `T`, and a contact that sees the account first now.
        let back = T0 + WAIT + 8 * HOUR;
        for mut view in [f.view(T), f.view(back)] {
            f.deliver(&mut s, &mut view, back);
            assert_eq!(view.pending().map(|(r, _)| r), Some(&change));
            f.deliver(&mut s, &mut view, back + WAIT);
            assert_eq!(view.effective(sample(back + WAIT)), &change.roster);
        }
    }
}

#[test]
fn late_rival_refused_as_already_took_effect() {
    let f = Setup::new();
    for change in f.changes() {
        let mut s = f.server();
        f.publish(&mut s, &change, T0).unwrap();
        for rival in [
            f.add(&f.g, &f.device(), &f.b),
            f.remove(&f.g, &f.b, &f.b),
            f.rotate(&f.g, &f.b),
        ] {
            // Devices that were offline would install it.
            assert!(f
                .view(T)
                .apply(rival.clone(), sample(T0), f.p.crypto())
                .is_ok());
            assert_eq!(f.publish(&mut s, &rival, T0 + WAIT), LATE);
        }
        assert_eq!(s.rosters(f.account()).len(), 2);
    }
}

/// The offline tablet from `device_that_was_offline_falls_behind_a_removal_by_a_new_device`:
/// the removal applied at once for everyone else and waits only on the tablet.
#[test]
fn late_rival_of_an_immediate_removal_refused() {
    let f = Setup::new();
    let mut s = f.server();
    let tablet = f.device();
    let with_tablet = f.add(&f.g, &tablet, &f.a);
    f.publish(&mut s, &with_tablet, T).unwrap();
    let mut offline = f.view(T);
    f.deliver(&mut s, &mut offline, T);

    let added = f.add(&with_tablet, &f.fresh, &f.a);
    f.publish(&mut s, &added, T0).unwrap();
    let removal = f.remove(&added, &f.b, &f.fresh);
    let at = T0 + 2 * DAY;
    f.publish(&mut s, &removal, at).unwrap();
    let rival = f.add(&added, &f.device(), &f.b);
    assert_eq!(f.publish(&mut s, &rival, at), LATE);
    assert_eq!(f.post(&mut s, &f.veto(&removal, &f.b), at), LATE);

    f.deliver(&mut s, &mut offline, at + 1);
    assert_eq!(offline.pending().map(|(r, _)| r), Some(&removal));
    assert_eq!(f.publish(&mut s, &rival, at + 2), LATE);
    f.deliver(&mut s, &mut offline, at + 1 + WAIT);
    assert_eq!(offline.effective(sample(at + 1 + WAIT)), &removal.roster);
}

#[test]
fn veto_one_second_before_the_end_still_works() {
    let f = Setup::new();
    for change in f.changes() {
        let mut s = f.server();
        f.publish(&mut s, &change, T0).unwrap();
        let veto = f.veto(&change, &f.b);
        let mut too_late = f.server();
        f.publish(&mut too_late, &change, T0).unwrap();
        assert_eq!(f.post(&mut too_late, &veto, T0 + WAIT), LATE);

        assert_eq!(f.post(&mut s, &veto, T0 + WAIT - 1), Ok(()));
        assert_eq!(f.vetoes(&mut s), [veto]);
        // The change never takes effect here, so the next ordinary change is not late.
        let other = f.add(&f.g, &f.device(), &f.a);
        assert_eq!(f.publish(&mut s, &other, T0 + 30 * DAY), Ok(()));
    }
}

#[test]
fn retry_of_a_veto_in_time_is_not_late() {
    let f = Setup::new();
    let mut s = f.server();
    // A removal that applies at once, with a veto of it already stored.
    let with_fresh = f.add(&f.g, &f.fresh, &f.a);
    f.publish(&mut s, &with_fresh, T).unwrap();
    let removal = f.remove(&with_fresh, &f.b, &f.a);
    let early = f.veto(&removal, &f.b);
    f.post(&mut s, &early, T0 - 1).unwrap();
    f.publish(&mut s, &removal, T0).unwrap();
    assert_eq!(f.post(&mut s, &early, T0 + 1), Ok(()));
    assert_eq!(f.vetoes(&mut s), [early]);
    // Only that veto was in time.
    assert_eq!(f.post(&mut s, &f.veto(&removal, &f.fresh), T0 + 1), LATE);
}

#[test]
fn same_roster_twice_is_not_late() {
    let f = Setup::new();
    for change in f.changes() {
        let mut s = f.server();
        for at in [T0, T0 + 1, T0 + WAIT, T0 + 30 * DAY] {
            assert_eq!(f.publish(&mut s, &change, at), Ok(()));
        }
        assert_eq!(f.publish(&mut s, &f.g, T0 + 30 * DAY), Ok(()));
        assert_eq!(s.rosters(f.account()).len(), 2);
        // The second delivery did not restart the wait.
        assert_eq!(f.post(&mut s, &f.veto(&change, &f.b), T0 + WAIT), LATE);
    }
}

#[test]
fn invalid_or_foreign_objects_never_count_as_late() {
    let f = Setup::new();
    let change = f.remove(&f.g, &f.b, &f.a);
    let mut s = f.server();
    f.publish(&mut s, &change, T0).unwrap();
    let after = T0 + WAIT;

    let mut bad_sig = f.add(&f.g, &f.device(), &f.b);
    bad_sig.roster.devices[0].added_at += 1;
    let mut wrong_parent = f.next(&f.g);
    wrong_parent.prev = [9; 32];
    let wrong_parent = wrong_parent.sign(f.b.signer(), SignerKind::Device).unwrap();
    let rival_genesis = f.g.roster.clone();
    let rival_genesis = rival_genesis
        .sign(f.b.signer(), SignerKind::Device)
        .unwrap();
    let other = Setup::new();
    for r in [
        bad_sig,
        wrong_parent,
        f.add(&f.g, &f.device(), &f.fresh), // signed by an outsider
        rival_genesis,
        other.remove(&other.g, &other.b, &other.a), // another account's roster
    ] {
        let honest = f.publish(&mut s, &r, after);
        let unverified = [PublishRefusal::DoesNotVerify, PublishRefusal::ParentMissing];
        assert!(unverified.iter().any(|e| honest == Err(*e)), "{honest:?}");
        // Stored without that check, it isn't late and doesn't move the server's view.
        let raw = r.tls_serialize_detached().unwrap();
        assert_eq!(s.publish_unverified_roster(f.account(), raw), Ok(()));
    }
    assert_eq!(s.publish_roster(f.account(), vec![0xFF; 7]), UNKNOWN);

    let mut bad_veto = f.veto(&change, &f.b);
    bad_veto.veto.sig[0] ^= 1;
    let outsider = f.veto(&change, &f.fresh);
    // Nobody may veto a plain addition, so this one blocks nothing.
    let addition = f.veto(&f.add(&f.g, &f.fresh, &f.a), &f.b);
    let foreign = other.veto(&other.remove(&other.g, &other.b, &other.a), &other.b);
    for veto in [bad_veto, outsider, addition, foreign] {
        assert_eq!(f.post(&mut s, &veto, after), Ok(()));
    }

    // None of it counts as the next version, so the first valid one is not late.
    let outsider = f.add(&change, &f.device(), &f.b);
    s.set_server_time(ServerTime(after + 1));
    let raw = outsider.tls_serialize_detached().unwrap();
    s.publish_unverified_roster(f.account(), raw).unwrap();
    let next = f.add(&change, &f.fresh, &f.a);
    assert_eq!(f.publish(&mut s, &next, after + 2), Ok(()));
    let rival = f.add(&change, &f.device(), &f.a);
    assert_eq!(f.publish(&mut s, &rival, after + 3), LATE);
}

#[test]
fn late_veto_cannot_bypass_through_put_blob() {
    let f = Setup::new();
    let change = f.recover(&f.fresh);
    let mut s = f.server();
    f.publish(&mut s, &change, T0).unwrap();
    let wire = |signer| f.veto(&change, signer).tls_serialize_detached().unwrap();
    s.set_server_time(ServerTime(T0 + WAIT));
    for key in ["pending-veto/x", "pending-veto/", "pending-veto/a/b/c"] {
        s.put_blob(key.as_bytes().to_vec(), wire(&f.b));
        assert_eq!(s.get_blob(key.as_bytes()), None);
    }
    // In time it is stored, and a late one can't take its place.
    let mut s = f.server();
    let removal = f.remove(&f.g, &f.b, &f.a);
    f.publish(&mut s, &removal, T0).unwrap();
    let key = b"pending-veto/x".to_vec();
    s.put_blob(key.clone(), wire(&f.b));
    assert_eq!(s.get_blob(&key), Some(wire(&f.b)));
    s.set_server_time(ServerTime(T0 + WAIT));
    let late = f.veto(&removal, &f.b).tls_serialize_detached().unwrap();
    s.put_blob(key.clone(), late);
    assert_eq!(s.get_blob(&key), Some(wire(&f.b)));
}

/// Any recovery veto blocks every recovery under the same parent on a device. So the veto of an
/// abandoned attempt is as harmful as one of the recovery that took effect.
#[test]
fn late_veto_of_an_abandoned_recovery_is_refused_too() {
    let f = Setup::new();
    let (change, abandoned) = (f.recover(&f.fresh), f.recover(&f.device()));
    let mut s = f.server();
    f.publish(&mut s, &change, T0).unwrap();
    f.publish(&mut s, &abandoned, T0 + 1).unwrap();
    let veto = f.veto(&abandoned, &f.b);
    let mut offline = f.view(T);
    offline
        .apply_pending_veto(&veto, sample(T0), f.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        offline.apply(change.clone(), sample(T0), f.p.crypto()),
        Err(CoreError::RecoveryRateLimited)
    );
    assert_eq!(f.post(&mut s, &veto, T0 + WAIT), LATE);
    // Without a recovery in effect it blocks nothing that is in effect.
    let mut s = f.server();
    f.publish(&mut s, &f.add(&f.g, &f.device(), &f.a), T0)
        .unwrap();
    assert_eq!(f.post(&mut s, &veto, T0 + 1), Ok(()));
}

/// The clock can jump over several steps. Each step counts from its own start.
#[test]
fn server_follows_a_queued_version_through_a_clock_jump() {
    let f = Setup::new();
    let mut s = f.server();
    let change = f.remove(&f.g, &f.b, &f.a);
    f.publish(&mut s, &change, T0).unwrap();
    // Stored while its parent still waits.
    let mut next = f.next(&change);
    next.recovery_seal_key = vec![3; 1216];
    let next = next.sign(f.a.signer(), SignerKind::Device).unwrap();
    f.publish(&mut s, &next, T0 + 1).unwrap();
    let veto = f.veto(&next, &f.a);
    let mut early = f.server();
    f.publish(&mut early, &change, T0).unwrap();
    f.publish(&mut early, &next, T0 + 1).unwrap();
    assert_eq!(f.post(&mut early, &veto, T0 + 2 * WAIT - 1), Ok(()));
    assert_eq!(f.post(&mut s, &veto, T0 + 2 * WAIT), LATE);
}

/// A thief's new device asks to remove the laptop, the laptop says no, and later removes the
/// thief. The thief's change would no longer have to wait by then, but it was vetoed in time.
#[test]
fn a_change_vetoed_in_time_does_not_block_the_persons_next_change() {
    let f = Setup::new();
    let mut s = f.server();
    let added = f.add(&f.g, &f.fresh, &f.b);
    f.publish(&mut s, &added, T0).unwrap();
    let theft = f.remove(&added, &f.a, &f.fresh);
    f.publish(&mut s, &theft, T0 + 1).unwrap();
    f.post(&mut s, &f.veto(&theft, &f.a), T0 + 2).unwrap();
    let answer = f.remove(&added, &f.fresh, &f.a);
    assert_eq!(f.publish(&mut s, &answer, T0 + 3 * DAY), Ok(()));
    assert_eq!(f.publish(&mut s, &theft, T0 + 3 * DAY), Ok(())); // stored in time
    assert_eq!(
        f.publish(&mut s, &f.add(&added, &f.device(), &f.fresh), T0 + 3 * DAY),
        LATE
    );
}

/// The laptop is new when it removes the stolen phone, so the phone can veto that in time. Two
/// days later the person removes the phone again, with the same signed bytes. Devices install
/// it then, so the server has to count it too.
#[test]
fn a_vetoed_removal_published_again_takes_effect() {
    let f = Setup::new();
    let mut s = f.server();
    let added = f.add(&f.g, &f.fresh, &f.a);
    f.publish(&mut s, &added, T0).unwrap();
    let mut laptop = f.view(T);
    laptop
        .apply(added.clone(), sample(T0), f.p.crypto())
        .unwrap();
    let removal = f.remove(&added, &f.b, &f.fresh);
    f.publish(&mut s, &removal, T0 + HOUR).unwrap();
    let veto = f.veto(&removal, &f.b);
    f.post(&mut s, &veto, T0 + HOUR + 1).unwrap();
    let sink = &mut VecSink::default();
    laptop
        .apply_pending_veto(&veto, sample(T0 + HOUR + 1), f.p.crypto(), sink)
        .unwrap();
    let (again, rival) = (T0 + 2 * DAY, f.add(&added, &f.device(), &f.b));

    // Without a new publish nothing takes effect, so a change by the phone isn't late yet.
    let mut silent = f.server();
    f.publish(&mut silent, &added, T0).unwrap();
    f.publish(&mut silent, &removal, T0 + HOUR).unwrap();
    f.post(&mut silent, &veto, T0 + HOUR + 1).unwrap();
    assert_eq!(f.publish(&mut silent, &rival, again), Ok(()));

    // Publishing it again too early changes nothing either.
    f.publish(&mut s, &removal, T0 + 2 * HOUR).unwrap();
    assert_eq!(f.post(&mut s, &f.veto(&removal, &f.a), again - 1), Ok(()));

    f.publish(&mut s, &removal, again).unwrap();
    assert_eq!(
        laptop.apply(removal.clone(), sample(again), f.p.crypto()),
        Ok(RosterChange::AppliedDespiteVeto)
    );
    assert_eq!(f.publish(&mut s, &rival, again + 1), LATE);
    let stored = s.rosters(f.account());
    assert_eq!(stored.len(), 3); // the repeat is stored once
    assert!(!stored.contains(&rival.tls_serialize_detached().unwrap()));
}

/// A stopped change can take effect later, when it is published again. Devices show a recovery
/// built on it only from then on, so the old messages wait 72 hours from that moment too.
#[test]
fn a_recovery_on_a_change_published_again_still_waits_72_hours() {
    let f = Setup::new();
    let mut s = f.server();
    s.escrow_upload(f.account(), 5, vec![3; 32]);
    let added = f.add(&f.g, &f.fresh, &f.a);
    f.publish(&mut s, &added, T0).unwrap();
    let removal = f.remove(&added, &f.b, &f.fresh);
    f.publish(&mut s, &removal, T0 + HOUR).unwrap();
    f.post(&mut s, &f.veto(&removal, &f.b), T0 + HOUR + 1)
        .unwrap();
    let mut n = f.next(&removal);
    let parent_devices = std::mem::take(&mut n.devices);
    n.devices = vec![entry(&f.device())];
    n.removals = parent_devices.iter().map(RemovalSeal::unsealed).collect();
    n.removals.sort_by_key(|s| s.device);
    let recovery = n.sign(f.code.signer(), SignerKind::Recovery).unwrap();
    f.publish(&mut s, &recovery, T0 + HOUR + 2).unwrap();
    let again = T0 + 2 * WAIT;
    s.set_server_time(ServerTime(again));
    let hash = f.hash(&recovery);
    assert_eq!(
        s.escrow_decision(f.account(), hash),
        ReleaseDecision::Cancelled
    );
    f.publish(&mut s, &removal, again).unwrap();
    for at in [again, again + WAIT - 1] {
        s.restart();
        s.set_server_time(ServerTime(at));
        assert_eq!(
            s.escrow_decision(f.account(), hash),
            ReleaseDecision::NotYet {
                release_at: ServerTime(again + WAIT)
            }
        );
        assert_eq!(s.escrow_release(f.account(), 5, hash), None);
    }
    s.set_server_time(ServerTime(again + WAIT));
    assert_eq!(
        s.escrow_decision(f.account(), hash),
        ReleaseDecision::Release
    );
}

/// The limit: the rule does nothing against a server that helps the thief.
#[test]
fn dishonest_server_still_blocks_is_a_stated_limit() {
    let f = Setup::new();
    let change = f.recover(&f.fresh);
    let account = f.account();
    let late_server = || {
        let mut s = MaliciousServer::default();
        f.publish(&mut s, &f.g, T).unwrap();
        f.publish(&mut s, &change, T0).unwrap();
        assert_eq!(f.post(&mut s, &f.veto(&change, &f.b), T0 + WAIT), LATE);
        s.attack(Attack::DeliverLateObjects { account });
        s
    };
    let back = T0 + WAIT + DAY;

    let mut s = late_server();
    f.post(&mut s, &f.veto(&change, &f.b), T0 + WAIT).unwrap();
    let mut offline = f.view(T);
    for at in [back, back + WAIT, back + 30 * DAY] {
        f.deliver(&mut s, &mut offline, at);
        assert_eq!(offline.effective(sample(at)), &f.g.roster);
    }

    let mut s = late_server();
    let rival = f.add(&f.g, &f.device(), &f.b);
    f.publish(&mut s, &rival, T0 + WAIT).unwrap();
    let mut offline = f.view(T);
    f.deliver(&mut s, &mut offline, back);
    f.deliver(&mut s, &mut offline, back + WAIT);
    assert_eq!(offline.effective(sample(back + WAIT)), &rival.roster);

    let mut s = late_server();
    let wire = f.veto(&change, &f.b).tls_serialize_detached().unwrap();
    s.put_blob(b"pending-veto/x".to_vec(), wire.clone());
    assert_eq!(s.get_blob(b"pending-veto/x"), Some(wire));
}

// --- The test client ---

/// Laptop `a` and tablet `c` are established and the phone `b` was silent, so `a` proposes its
/// expiry at `t0`. The server's clock runs along.
fn three_clients<S: DeliveryServer + Default>() -> (S, [TestClient; 3], SignedRoster, u64) {
    let mut s = S::default();
    s.set_server_time(ServerTime(T));
    let (mut a, _code) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T));
    let c = a.add_own_device(&mut s, sample(T));
    b.sync(&mut s, sample(T)).unwrap();
    let t0 = T + DEVICE_EXPIRY_SECS + 100;
    let expiry = a
        .account
        .expire_at_once(&a.p, b.device.id, sample(t0), &mut VecSink::default())
        .unwrap();
    s.set_server_time(ServerTime(t0));
    s.publish_roster(a.device.account, expiry.tls_serialize_detached().unwrap())
        .unwrap();
    (s, [a, b, c], expiry, t0)
}

fn count(events: &[String], name: &str) -> usize {
    events.iter().filter(|e| *e == name).count()
}

#[test]
fn laptop_online_after_80_hours_learns_it_took_effect() {
    for told_by_sync in [false, true] {
        let (mut s, [a, _, mut c], change, t0) = three_clients::<HonestServer>();
        let hash = change.hash(a.p.crypto()).unwrap();
        let back = t0 + 80 * HOUR;
        s.set_server_time(ServerTime(back));
        assert_eq!(c.sync(&mut s, sample(back)).unwrap(), ["PendingRecovery"]);
        // Its own clock still shows the full wait.
        assert_eq!(c.account.roster().pending().unwrap().1, back + WAIT);
        let (now, sink) = (sample(back + 1), &mut VecSink::default());
        let mut told = 0;
        if told_by_sync {
            let roster = c.account.roster();
            roster
                .deny_pending(hash, c.device.signer(), now, c.p.crypto(), sink)
                .unwrap();
            assert!(c.already_took_effect.is_empty());
        } else {
            c.deny_pending(&mut s, hash, now, sink).unwrap();
            assert!(c.already_took_effect.contains(&hash));
            told += 1;
        }
        for day in 1..=30 {
            let at = back + day * DAY;
            s.set_server_time(ServerTime(at));
            match c.sync(&mut s, sample(at)) {
                Ok(events) => told += count(&events, "AlreadyTookEffect"),
                Err(err) => {
                    assert_eq!((err, day), (CoreError::PendingVetoed, 1));
                    told += count(&c.last_sync_error_events, "AlreadyTookEffect");
                }
            }
            // The server's word cancels nothing and installs nothing.
            assert_eq!(c.account.roster().effective(sample(at)).version, 2);
            assert_eq!(c.account.roster().pending_vetoes().count(), 1);
        }
        assert_eq!(told, 1);
        assert_eq!(c.already_took_effect.len(), 1);
        assert!(s.list_blobs(b"pending-veto/").is_empty());
    }
}

/// A device that was offline and publishes its own rival learns of the conflict.
#[test]
fn sender_of_a_late_roster_is_told() {
    let (mut s, [_, b, mut c], change, t0) = three_clients::<HonestServer>();
    let late = t0 + WAIT;
    s.set_server_time(ServerTime(late));
    assert_eq!(
        c.revoke_device(&mut s, b.device.id, sample(late)).err(),
        Some(CoreError::RosterFork)
    );
    let stored = s.rosters(change.roster.account);
    assert_eq!(
        stored.last(),
        Some(&change.tls_serialize_detached().unwrap())
    );
}

/// `remover` removes the MLS leaf of `target`, which its own roster no longer lists.
fn post_mls_remove(s: &mut dyn DeliveryServer, remover: &TestClient, target: &TestClient) {
    let group = GroupId::from_slice(&remover.account.id().0);
    let mut group = MlsGroup::load(remover.p.storage(), &group)
        .unwrap()
        .unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == target.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = group
        .remove_members(&remover.p, remover.device.signer(), &[leaf])
        .unwrap();
    s.post(
        remover.account.id().0,
        commit.tls_serialize_detached().unwrap(),
    );
}

#[test]
fn accepted_device_follows_the_group_again() {
    let (mut s, [mut a, b, mut c], change, t0) = three_clients::<HonestServer>();
    let hash = change.hash(a.p.crypto()).unwrap();
    let back = t0 + 80 * HOUR;
    s.set_server_time(ServerTime(back));
    c.sync(&mut s, sample(back)).unwrap();
    let sink = &mut VecSink::default();
    c.deny_pending(&mut s, hash, sample(back), sink).unwrap();
    c.sync(&mut s, sample(back)).unwrap();

    let asked = sample(back + HOUR);
    let crypto = c.p.crypto();
    assert_eq!(
        c.account
            .roster()
            .accept_denied_change(hash, asked, crypto, sink),
        Ok(RosterChange::Applied)
    );
    assert_eq!(c.account.roster().effective(asked), &change.roster);
    assert!(c.sync(&mut s, asked).unwrap().is_empty());

    // The laptop removes the phone's MLS leaf only now.
    let later = back + 2 * HOUR;
    s.set_server_time(ServerTime(later));
    assert_eq!(a.account.roster().effective(sample(later)), &change.roster);
    post_mls_remove(&mut s, &a, &b);
    assert_eq!(c.sync(&mut s, sample(later)).unwrap(), ["DeviceRemoved"]);
    assert!(c.account.members_match_roster(sample(later)));
    let d = c.add_own_device(&mut s, sample(later + 1));
    assert!(c
        .account
        .roster()
        .contains_key(d.device.public_key(), sample(later + 1)));
    assert!(c.account.members_match_roster(sample(later + 1)));
}

#[test]
fn nothing_is_accepted_without_the_call() {
    let (mut s, [a, b, mut c], change, t0) = three_clients::<MaliciousServer>();
    let account = a.device.account;
    let late = t0 + WAIT;
    s.set_server_time(ServerTime(late));
    let veto = PendingVetoMessage {
        veto: PendingVeto::sign(change.hash(a.p.crypto()).unwrap(), &b.device).unwrap(),
        proposal: change.clone(),
    };
    assert_eq!(s.post_veto(&veto), LATE);
    s.attack(Attack::DeliverLateObjects { account });
    s.post_veto(&veto).unwrap();
    for day in 0..30 {
        for hour in [0, 9, 18] {
            let at = late + day * DAY + hour * HOUR;
            s.set_server_time(ServerTime(at));
            let _ = c.sync(&mut s, sample(at));
            assert_eq!(c.account.roster().effective(sample(at)).version, 2);
        }
    }
    assert_eq!(c.account.roster().pending_vetoes().count(), 1);
}

// --- The person accepts a change that the device refuses ---

/// A view that was offline, saw `change` at `back`, and holds the phone's late veto of it, which
/// the server refuses by then.
fn refusing(f: &Setup, change: &SignedRoster, back: u64) -> RosterView {
    let mut s = f.server();
    f.publish(&mut s, change, T0).unwrap();
    let veto = f.veto(change, &f.b);
    assert_eq!(f.post(&mut s, &veto, back), LATE);
    let mut view = f.view(T);
    f.deliver(&mut s, &mut view, back);
    view.apply_pending_veto(&veto, sample(back), f.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        view.apply(change.clone(), sample(back), f.p.crypto()),
        Err(CoreError::PendingVetoed)
    );
    view
}

const BACK: u64 = T0 + 80 * HOUR;

fn accept(
    f: &Setup,
    view: &mut RosterView,
    change: &SignedRoster,
    at: u64,
) -> (Result<RosterChange, CoreError>, Vec<SecurityEvent>) {
    let mut sink = VecSink::default();
    let hash = f.hash(change);
    // The list is a contact's here. The key log rule for the own account is in kt_freshness.
    let (p, id) = (&f.p, AccountId::random(f.p.rand()).unwrap());
    let (own, code) = (
        Device::generate(p, id).unwrap(),
        f.code.public_key().to_vec(),
    );
    let (account, _) = Account::create(p, &own, code, vec![1; 1216], sample(at)).unwrap();
    let result =
        account.accept_denied_contact_change(view, hash, sample(at), p.crypto(), &mut sink);
    (result, sink.0)
}

/// After the call the phone is out, the next roster applies, and the veto changes nothing.
fn assert_accepted(f: &Setup, view: &mut RosterView, change: &SignedRoster, at: u64) {
    assert_eq!(view.effective(sample(at)), &change.roster);
    assert!(!view.contains_key(f.b.public_key(), sample(at)));
    assert_eq!(view.pending_vetoes().count(), 0);
    assert_eq!(view.pending(), None);
    let before = view.encode_state().unwrap();
    assert_eq!(
        view.apply_pending_veto(
            &f.veto(change, &f.b),
            sample(at),
            f.p.crypto(),
            &mut VecSink::default()
        ),
        Err(CoreError::RosterFork)
    );
    assert_eq!(view.encode_state().unwrap(), before);
    let next = f.add(change, &f.device(), &f.a);
    assert_eq!(
        view.apply(next, sample(at), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn person_accepts_a_denied_recovery() {
    let f = Setup::new();
    let (account, change) = (f.account(), f.recover(&f.fresh));
    let mut view = refusing(&f, &change, BACK);
    let (result, events) = accept(&f, &mut view, &change, BACK + 1);
    assert_eq!(result, Ok(RosterChange::Applied));
    assert_eq!(
        events,
        [
            SecurityEvent::RecoveryCompleted { account },
            SecurityEvent::DeviceAdded {
                account,
                device: f.fresh.id
            },
            SecurityEvent::DeviceInCoolOff {
                account,
                device: f.fresh.id,
                until: BACK + 1 + DAY
            },
        ]
    );
    assert_accepted(&f, &mut view, &change, BACK + 1);
}

#[test]
fn person_accepts_a_denied_removal() {
    let f = Setup::new();
    let change = f.remove(&f.g, &f.b, &f.a);
    let mut view = refusing(&f, &change, BACK);
    let (result, events) = accept(&f, &mut view, &change, BACK + 1);
    assert_eq!(result, Ok(RosterChange::Applied));
    assert_eq!(events, []);
    assert_accepted(&f, &mut view, &change, BACK + 1);
}

#[test]
fn accept_needs_a_held_veto() {
    let f = Setup::new();
    let refused = Err(CoreError::NoPendingProposal);
    let change = f.recover(&f.fresh);
    let unchanged = |view: &mut RosterView, target: &SignedRoster, at: u64| {
        view.effective(sample(at));
        let before = view.encode_state().unwrap();
        assert_eq!(accept(&f, view, target, at), (refused.clone(), vec![]));
        assert_eq!(view.encode_state().unwrap(), before);
    };
    // An unknown hash.
    let mut view = refusing(&f, &change, BACK);
    unchanged(&mut view, &f.recover(&f.device()), BACK);
    // A proposal that only waits.
    let mut s = f.server();
    f.publish(&mut s, &change, T0).unwrap();
    let mut waiting = f.view(T);
    f.deliver(&mut s, &mut waiting, BACK);
    assert_eq!(waiting.pending().map(|(r, _)| r), Some(&change));
    unchanged(&mut waiting, &change, BACK);
    // A veto held under an older version.
    let other = f.add(&f.g, &f.device(), &f.a);
    view.apply(other.clone(), sample(BACK), f.p.crypto())
        .unwrap();
    unchanged(&mut view, &change, BACK);
    assert_eq!(view.effective(sample(BACK)), &other.roster);
}

#[test]
fn accept_drops_another_waiting_proposal_and_reports_it() {
    let f = Setup::new();
    let account = f.account();
    let (recovery, removal) = (f.recover(&f.fresh), f.remove(&f.g, &f.b, &f.a));
    for (change, waiting, cancelled) in [
        (
            &recovery,
            &removal,
            SecurityEvent::DeviceChangeCancelled { account },
        ),
        (
            &removal,
            &recovery,
            SecurityEvent::RecoveryCancelled { account },
        ),
    ] {
        let mut view = refusing(&f, change, BACK);
        assert!(matches!(
            view.apply(waiting.clone(), sample(BACK), f.p.crypto()),
            Ok(RosterChange::PendingRecovery { .. })
        ));
        let (result, events) = accept(&f, &mut view, change, BACK + 1);
        assert_eq!(result, Ok(RosterChange::Applied));
        assert_eq!(events.iter().filter(|e| **e == cancelled).count(), 1);
        let completed = SecurityEvent::RecoveryCompleted { account };
        assert_eq!(events.contains(&completed), change == &recovery);
        assert_eq!(view.pending(), None);
        let later = sample(BACK + 30 * DAY);
        assert_eq!(view.effective(later), &change.roster);
    }
}

#[test]
fn accept_never_replaces_an_installed_rival() {
    let f = Setup::new();
    let change = f.recover(&f.fresh);
    let mut view = refusing(&f, &change, BACK);
    // A rival that waits, and whose wait ends before the person answers.
    let rival = f.remove(&f.g, &f.b, &f.a);
    view.apply(rival.clone(), sample(BACK), f.p.crypto())
        .unwrap();
    let (result, _) = accept(&f, &mut view, &change, BACK + WAIT);
    assert_eq!(result, Err(CoreError::NoPendingProposal));
    assert_eq!(view.effective(sample(BACK + WAIT)), &rival.roster);
    assert_eq!(view.history().count(), 2);
}

/// Both the veto and the person's answer survive a restart, and so does the mark that the wait
/// is over: the MLS Remove that comes afterwards is still processed.
#[test]
fn accept_survives_restore() {
    let (mut s, [mut a, b, mut c], change, t0) = three_clients::<HonestServer>();
    let hash = change.hash(a.p.crypto()).unwrap();
    let at = t0 + 80 * HOUR;
    s.set_server_time(ServerTime(at));
    c.sync(&mut s, sample(at)).unwrap();
    let sink = &mut VecSink::default();
    c.deny_pending(&mut s, hash, sample(at), sink).unwrap();
    assert!(c.already_took_effect.contains(&hash));

    restart(&mut c);
    assert_eq!(c.account.roster().pending_vetoes().count(), 1);
    let result = c
        .account
        .roster()
        .accept_denied_change(hash, sample(at), c.p.crypto(), sink);
    assert_eq!(result, Ok(RosterChange::Applied));
    restart(&mut c);
    assert_eq!(c.account.roster().effective(sample(at)), &change.roster);
    assert_eq!(c.account.roster().pending_vetoes().count(), 0);

    a.account.roster().effective(sample(at));
    post_mls_remove(&mut s, &a, &b);
    assert_eq!(c.sync(&mut s, sample(at)).unwrap(), ["DeviceRemoved"]);
    assert!(c.account.members_match_roster(sample(at)));
}

fn restart(c: &mut TestClient) {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, c.device.id);
    let snapshot = c.account.snapshot(Vec::new()).unwrap();
    let wire = store.seal(None, &snapshot, &c.p).unwrap();
    let state = store
        .open(&wire, c.p.crypto(), &mut VecSink::default())
        .unwrap();
    c.account = Account::from_restored(&c.p, &c.device, c.account.id(), state).unwrap();
}

#[test]
fn recovered_devices_start_cool_off_after_accept() {
    let f = Setup::new();
    let change = f.recover(&f.fresh);
    let mut view = refusing(&f, &change, BACK);
    let at = BACK + 10 * DAY;
    accept(&f, &mut view, &change, at).0.unwrap();
    assert!(view.in_cool_off(f.fresh.id, sample(at + DAY - 1)));
    assert!(!view.in_cool_off(f.a.id, sample(at + DAY - 1)));
    assert!(!view.in_cool_off(f.fresh.id, sample(at + DAY)));
}

// --- Lists built on a change that lost ---

/// A thief with the printed code tries a recovery, the laptop stops it, and the person makes
/// another change instead. The thief builds two lists on the stopped attempt.
struct Theft {
    attempt: SignedRoster,
    stop: PendingVetoMessage,
    child: SignedRoster,
    grandchild: SignedRoster,
}

impl Theft {
    fn new(f: &Setup, instead: &SignedRoster) -> Self {
        let attempt = f.recover(&f.fresh);
        let mut child = f.next(&attempt);
        // The thief copies the public keys of the person's new code.
        child
            .recovery_signers
            .clone_from(&instead.roster.recovery_signers);
        child
            .recovery_seal_key
            .clone_from(&instead.roster.recovery_seal_key);
        let child = child.sign(f.fresh.signer(), SignerKind::Device).unwrap();
        Self {
            stop: f.veto(&attempt, &f.a),
            grandchild: f.add(&child, &f.device(), &f.fresh),
            attempt,
            child,
        }
    }
}

/// The person replaces the recovery code, which waits 72 hours.
fn new_code(f: &Setup) -> SignedRoster {
    let mut n = f.next(&f.g);
    n.recovery_signers[0].signature_key = f.device().public_key().to_vec();
    n.recovery_seal_key = vec![7; 1216];
    n.sign(f.a.signer(), SignerKind::Device).unwrap()
}

fn stored(f: &Setup, s: &mut dyn DeliveryServer, r: &SignedRoster) -> bool {
    s.rosters(f.account())
        .contains(&r.tls_serialize_detached().unwrap())
}

/// Every order of `0..n`.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let shorter = orders(n - 1);
    let insert = |at: usize| {
        shorter.iter().map(move |order| {
            let mut order = order.clone();
            order.insert(at, n - 1);
            order
        })
    };
    (0..n).flat_map(insert).collect()
}

#[test]
fn a_list_built_on_a_stopped_or_lost_attempt_is_refused() {
    let f = Setup::new();
    // One change waits, the other applies at once.
    for instead in [new_code(&f), f.add(&f.g, &f.device(), &f.a)] {
        for with_stop in [true, false] {
            let t = Theft::new(&f, &instead);
            let mut s = f.server();
            f.publish(&mut s, &t.attempt, T0).unwrap();
            if with_stop {
                f.post(&mut s, &t.stop, T0 + 1).unwrap();
            }
            f.publish(&mut s, &instead, T0 + 2).unwrap();
            // While the attempt itself waits and wasn't stopped, it can still win.
            let open = !with_stop && instead.roster.devices == f.g.roster.devices;
            let expected = if open { Ok(()) } else { LOST };
            let before = s.all_stored_bytes();
            assert_eq!(f.publish(&mut s, &t.child, T0 + 3), expected);
            if open {
                continue;
            }
            // Refused alone, the first list leaves the second without a parent.
            assert_eq!(s.all_stored_bytes(), before);
            for at in [T0 + 4, T0 + WAIT + 2, T0 + 30 * DAY] {
                assert_eq!(f.publish(&mut s, &t.child, at), LOST);
            }
            assert_eq!(s.all_stored_bytes(), before);
            // The person's own next change is fine.
            let next = f.add(&instead, &f.device(), &f.a);
            assert_eq!(f.publish(&mut s, &next, T0 + 31 * DAY), Ok(()));
            assert!(stored(&f, &mut s, &next));
            // The server still knows all of this after a restart.
            s.restart();
            assert_eq!(f.publish(&mut s, &t.child, T0 + 31 * DAY), LOST);
            assert!(stored(&f, &mut s, &next));
        }
    }
}

/// In every order, also when the server starts again from what it accepted: no device gets a
/// list together with the lost attempt under it.
#[test]
fn no_order_delivers_a_list_built_on_a_lost_attempt() {
    let f = Setup::new();
    for instead in [new_code(&f), f.add(&f.g, &f.device(), &f.a)] {
        let t = Theft::new(&f, &instead);
        let lists = [&t.attempt, &instead, &t.child, &t.grandchild];
        for order in orders(5) {
            let mut s = f.server();
            let mut accepted = Vec::new();
            let send = |s: &mut HonestServer, what: usize, at| match lists.get(what) {
                Some(list) => f.publish(s, list, at),
                None => f.post(s, &t.stop, at),
            };
            for (what, at) in order.iter().zip(T0..) {
                if send(&mut s, *what, at).is_ok() {
                    accepted.push((*what, at));
                }
            }
            let mut again = f.server();
            for (what, at) in accepted {
                assert_eq!(send(&mut again, what, at), Ok(()), "{order:?}");
            }
            assert!(stored(&f, &mut s, &instead), "{order:?}");
            for at in [T0 + 5, T0 + 2 * WAIT] {
                for s in [&mut s, &mut again] {
                    s.set_server_time(ServerTime(at));
                    let attempt = stored(&f, s, &t.attempt);
                    let child = stored(&f, s, &t.child);
                    assert!(!(attempt && child), "{order:?}");
                    if attempt {
                        assert_eq!(f.publish(s, &t.child, at), LOST, "{order:?}");
                    }
                }
                assert_eq!(s.rosters(f.account()), again.rosters(f.account()));
            }
        }
    }
}

/// The laptop stopped a change and the person then accepts it. The server can't know that.
#[test]
fn a_list_built_on_a_change_accepted_after_a_stop_is_not_refused() {
    let f = Setup::new();
    for change in f.changes() {
        // Stopped in time. The person changes their mind later.
        let mut s = f.server();
        f.publish(&mut s, &change, T0).unwrap();
        let veto = f.veto(&change, &f.a);
        f.post(&mut s, &veto, T0 + 1).unwrap();
        let mut view = f.view(T);
        f.deliver(&mut s, &mut view, T0 + 2);
        assert_eq!(view.pending_vetoes().count(), 1);
        accept(&f, &mut view, &change, T0 + 3).0.unwrap();
        let next = f.add(&change, &f.device(), &f.a);
        assert!(view
            .apply(next.clone(), sample(T0 + 4), f.p.crypto())
            .is_ok());
        assert_eq!(f.publish(&mut s, &next, T0 + 4), Ok(()));
        assert!(stored(&f, &mut s, &next));

        // Stopped too late. The change is in effect at the server.
        let mut s = f.server();
        f.publish(&mut s, &change, T0).unwrap();
        assert_eq!(f.post(&mut s, &veto, T0 + WAIT), LATE);
        assert_eq!(f.publish(&mut s, &next, T0 + WAIT + 1), Ok(()));
        assert!(stored(&f, &mut s, &next));
    }
}

/// The laptop removes the stolen phone (or recovers), the phone sends a Stop, and the person
/// accepts the change on the laptop. Returns the laptop's view and its next list.
fn accepted_after_a_stop(
    f: &Setup,
    s: &mut HonestServer,
    change: &SignedRoster,
) -> (RosterView, SignedRoster) {
    f.publish(s, change, T0).unwrap();
    f.post(s, &f.veto(change, &f.b), T0 + 1).unwrap();
    let mut view = f.view(T);
    f.deliver(s, &mut view, T0 + 2);
    accept(f, &mut view, change, T0 + 2).0.unwrap();
    let next = f.add(change, &f.device(), &f.a);
    view.apply(next.clone(), sample(T0 + 2), f.p.crypto())
        .unwrap();
    (view, next)
}

/// A change by the phone that waits 72 hours. `n` makes it differ from the others.
fn phones_change(f: &Setup, n: u8) -> SignedRoster {
    let mut rival = f.next(&f.g);
    rival.recovery_seal_key = vec![n; 1216];
    rival.sign(f.b.signer(), SignerKind::Device).unwrap()
}

/// After the person accepted a change, the phone sends another one that waits. The server would
/// now refuse and hide what the laptop builds, so the laptop can still stop the phone's change.
#[test]
fn after_accepting_a_change_the_device_can_still_stop_a_rival() {
    let f = Setup::new();
    for change in f.changes() {
        for stored_first in [true, false] {
            let mut s = f.server();
            let (mut view, next) = accepted_after_a_stop(&f, &mut s, &change);
            if stored_first {
                f.publish(&mut s, &next, T0 + 2).unwrap();
            }
            let mut at = T0 + 3;
            // The phone tries again after the first Stop.
            for n in [7, 8] {
                let rival = phones_change(&f, n);
                f.publish(&mut s, &rival, at).unwrap();
                assert_eq!(f.publish(&mut s, &next, at), LOST);
                assert!(!stored(&f, &mut s, &next));

                // The laptop has moved on to its next list. Also after a restart, the rival
                // still counts as one, and the laptop refuses it.
                assert_eq!(
                    view.apply(rival.clone(), sample(at), f.p.crypto()),
                    Err(CoreError::RosterRollback { have: 2, got: 1 })
                );
                let state = view.encode_state().unwrap();
                view = RosterView::decode_state(&state, f.p.crypto()).unwrap();
                let stop = view.deny_rival(&rival, f.a.signer(), f.p.crypto()).unwrap();
                assert_eq!(view.encode_state().unwrap(), state);
                // Signing again gives the same message, so a retry is safe.
                assert_eq!(
                    view.deny_rival(&rival, f.a.signer(), f.p.crypto()),
                    Ok(stop.clone())
                );
                at += WAIT - 1;
                assert_eq!(f.post(&mut s, &stop, at), Ok(()));
                assert_eq!(f.post(&mut s, &stop, at + 30 * DAY), Ok(()));
                assert_eq!(f.publish(&mut s, &next, at + 30 * DAY), Ok(()));
                assert!(stored(&f, &mut s, &next));
                at += 30 * DAY;
            }
            s.restart();
            assert!(stored(&f, &mut s, &next));
            assert_eq!(view.effective(sample(at)), &next.roster);
        }
    }
}

/// The limit: without a Stop within 72 hours, the server's view wins. The same holds at once for
/// a rival that doesn't have to wait, because nobody can stop that one.
#[test]
fn a_rival_that_nobody_stops_in_time_wins_at_the_server() {
    let f = Setup::new();
    for change in f.changes() {
        let mut s = f.server();
        let (view, next) = accepted_after_a_stop(&f, &mut s, &change);
        let rival = phones_change(&f, 7);
        f.publish(&mut s, &rival, T0 + 3).unwrap();
        let stop = view.deny_rival(&rival, f.a.signer(), f.p.crypto()).unwrap();
        assert_eq!(f.post(&mut s, &stop, T0 + 3 + WAIT), LATE);
        assert_eq!(f.publish(&mut s, &next, T0 + 3 + WAIT), LOST);

        let mut s = f.server();
        let (view, next) = accepted_after_a_stop(&f, &mut s, &change);
        let rival = f.add(&f.g, &f.device(), &f.b);
        f.publish(&mut s, &rival, T0 + 3).unwrap();
        assert_eq!(
            view.deny_rival(&rival, f.a.signer(), f.p.crypto()),
            Err(CoreError::PendingVetoInvalid)
        );
        assert_eq!(f.publish(&mut s, &next, T0 + 3), LOST);
    }
}

#[test]
fn only_a_real_rival_can_be_stopped_afterwards() {
    let f = Setup::new();
    let [recovery, removal] = f.changes();
    let mut s = f.server();
    let (view, next) = accepted_after_a_stop(&f, &mut s, &removal);
    let deny = |view: &RosterView, r: &SignedRoster, by: &Device| {
        view.deny_rival(r, by.signer(), f.p.crypto()).err()
    };
    let none = Some(CoreError::NoPendingProposal);
    // What is installed, what comes next, and the first version.
    let mut later = f.next(&next);
    later.recovery_seal_key = vec![7; 1216];
    let later = later.sign(f.a.signer(), SignerKind::Device).unwrap();
    for r in [&removal, &next, &later, &f.g] {
        assert_eq!(deny(&view, r, &f.a), none);
    }
    // A rival needs a valid signature, and so does the Stop: from a device of the old version.
    let rival = phones_change(&f, 7);
    let mut forged = rival.clone();
    forged.roster.recovery_seal_key = vec![9; 1216];
    assert!(deny(&view, &forged, &f.a).is_some());
    assert_eq!(
        deny(&view, &rival, &f.fresh),
        Some(CoreError::RosterUnauthorisedSigner)
    );
    assert_eq!(deny(&view, &rival, &f.a), None);
    // A recovery can be a rival too. But a Stop of one recovery stops all under the same
    // version, so it must never come from a device that has installed one of them.
    assert_eq!(deny(&view, &recovery, &f.a), None);
    let (view, _) = accepted_after_a_stop(&f, &mut f.server(), &recovery);
    assert_eq!(deny(&view, &f.recover(&f.device()), &f.a), none);
}

/// The same through the client: tablet `c` stopped the laptop's change and then accepts it.
#[test]
fn the_client_sends_the_stop_of_a_rival() {
    let (mut s, [mut a, b, mut c], change, t0) = three_clients::<HonestServer>();
    let (now, sink) = (sample(t0 + 1), &mut VecSink::default());
    s.set_server_time(ServerTime(t0 + 1));
    c.sync(&mut s, now).unwrap();
    let hash = change.hash(c.p.crypto()).unwrap();
    c.deny_pending(&mut s, hash, now, sink).unwrap();
    c.account
        .roster()
        .accept_denied_change(hash, now, c.p.crypto(), sink)
        .unwrap();
    let parent = a.account.roster().history().last().unwrap().clone();
    let mut rival = parent.roster.clone();
    rival.version += 1;
    rival.prev = parent.hash(a.p.crypto()).unwrap();
    rival.removals.clear();
    rival.recovery_seal_key = vec![7; 1216];
    let rival = rival.sign(b.device.signer(), SignerKind::Device).unwrap();
    let account = a.device.account;
    s.publish_roster(account, rival.tls_serialize_detached().unwrap())
        .unwrap();
    // The tablet's next list is built on the change that the person accepted.
    let mut next = change.roster.clone();
    next.version += 1;
    next.prev = hash;
    next.removals.clear();
    next.recovery_seal_key = vec![8; 1216];
    let next = next.sign(c.device.signer(), SignerKind::Device).unwrap();
    let next = next.tls_serialize_detached().unwrap();
    assert_eq!(s.publish_roster(account, next.clone()), LOST);
    c.deny_rival(&mut s, &rival).unwrap();
    assert_eq!(s.publish_roster(account, next), Ok(()));
    assert!(c.already_took_effect.is_empty());
    // Too late, the server says so, and the person learns it.
    let mut other = rival.roster.clone();
    other.recovery_seal_key = vec![9; 1216];
    let other = other.sign(b.device.signer(), SignerKind::Device).unwrap();
    s.publish_roster(account, other.tls_serialize_detached().unwrap())
        .unwrap();
    s.set_server_time(ServerTime(t0 + 1 + WAIT));
    c.deny_rival(&mut s, &other).unwrap();
    let late = other.hash(c.p.crypto()).unwrap();
    assert!(c.already_took_effect.contains(&late));
}

/// A Stop of the change that came instead reopens the question, so nothing stays hidden.
#[test]
fn a_list_counts_again_when_the_other_change_is_stopped_too() {
    let f = Setup::new();
    let instead = new_code(&f);
    let t = Theft::new(&f, &instead);
    let mut s = f.server();
    f.publish(&mut s, &t.attempt, T0).unwrap();
    f.post(&mut s, &t.stop, T0 + 1).unwrap();
    f.publish(&mut s, &t.child, T0 + 2).unwrap();
    assert!(stored(&f, &mut s, &t.child));
    f.publish(&mut s, &instead, T0 + 3).unwrap();
    assert!(!stored(&f, &mut s, &t.child));
    f.post(&mut s, &f.veto(&instead, &f.a), T0 + 4).unwrap();
    assert!(stored(&f, &mut s, &t.child));
}

/// The first list arrived before the Stop. A second one on top of it is refused as well, and
/// so is a list built on the thief's next attempt, because one Stop ends them all.
#[test]
fn deeper_lists_and_further_attempts_are_refused_too() {
    let f = Setup::new();
    let instead = new_code(&f);
    let t = Theft::new(&f, &instead);
    let other = f.device();
    let again = f.recover(&other);
    let on_again = f.add(&again, &f.device(), &other);
    for grandchild_first in [true, false] {
        let mut s = f.server();
        f.publish(&mut s, &t.attempt, T0).unwrap();
        f.publish(&mut s, &t.child, T0 + 1).unwrap();
        if grandchild_first {
            f.publish(&mut s, &t.grandchild, T0 + 2).unwrap();
            assert!(stored(&f, &mut s, &t.grandchild));
        }
        f.post(&mut s, &t.stop, T0 + 3).unwrap();
        f.publish(&mut s, &instead, T0 + 4).unwrap();
        assert_eq!(f.publish(&mut s, &t.grandchild, T0 + 5), LOST);
        assert!(!stored(&f, &mut s, &t.grandchild));
        // The server now refuses the next attempt under the stopped list itself, and so the list
        // built on it has no parent there.
        let stopped = Err(PublishRefusal::RecoveryStopped);
        assert_eq!(f.publish(&mut s, &again, T0 + 6), stopped);
        let missing = Err(PublishRefusal::ParentMissing);
        assert_eq!(f.publish(&mut s, &on_again, T0 + 7), missing);
    }
}

/// Two changes wait for the person's decision and nobody stopped either. Both can still win,
/// so a list built on the later one isn't refused.
#[test]
fn a_list_built_on_a_change_that_nobody_stopped_is_not_refused() {
    let f = Setup::new();
    let instead = new_code(&f);
    let t = Theft::new(&f, &instead);
    let mut s = f.server();
    f.publish(&mut s, &instead, T0).unwrap();
    f.publish(&mut s, &t.attempt, T0 + 1).unwrap();
    assert_eq!(f.publish(&mut s, &t.child, T0 + 2), Ok(()));
    assert!(stored(&f, &mut s, &t.child));
    // Once the first one is in effect, the other has lost.
    s.set_server_time(ServerTime(T0 + WAIT));
    assert!(!stored(&f, &mut s, &t.child));
    assert_eq!(f.publish(&mut s, &t.child, T0 + WAIT), LOST);
}

/// A removal that was stopped takes effect when it is published again after the cool-off.
#[test]
fn a_list_built_on_a_removal_published_again_is_not_refused() {
    let f = Setup::new();
    let mut s = f.server();
    let added = f.add(&f.g, &f.fresh, &f.a);
    f.publish(&mut s, &added, T0).unwrap();
    let removal = f.remove(&added, &f.b, &f.fresh);
    f.publish(&mut s, &removal, T0 + 1).unwrap();
    f.post(&mut s, &f.veto(&removal, &f.b), T0 + 2).unwrap();
    // The phone has its own change waiting.
    let mut rival = f.next(&added);
    rival.recovery_seal_key = vec![7; 1216];
    let rival = rival.sign(f.b.signer(), SignerKind::Device).unwrap();
    f.publish(&mut s, &rival, T0 + 3).unwrap();
    let next = f.add(&removal, &f.device(), &f.a);
    assert_eq!(f.publish(&mut s, &next, T0 + 4), LOST);
    f.publish(&mut s, &removal, T0 + 2 * DAY).unwrap();
    assert_eq!(f.publish(&mut s, &next, T0 + 2 * DAY), Ok(()));
    assert!(stored(&f, &mut s, &next));
}

/// The limit: a dishonest server delivers such a list. A device that holds the person's change
/// still refuses it, and one that was offline doesn't trust the thief either.
#[test]
fn a_dishonest_server_can_deliver_a_list_built_on_a_lost_attempt() {
    let f = Setup::new();
    let instead = new_code(&f);
    let t = Theft::new(&f, &instead);
    let mut s = MaliciousServer::default();
    f.publish(&mut s, &f.g, T).unwrap();
    s.attack(Attack::DeliverLateObjects {
        account: f.account(),
    });
    f.publish(&mut s, &t.attempt, T0).unwrap();
    f.post(&mut s, &t.stop, T0 + 1).unwrap();
    f.publish(&mut s, &instead, T0 + 2).unwrap();
    f.publish(&mut s, &t.child, T0 + 3).unwrap();
    assert!(stored(&f, &mut s, &t.child));
    let mut view = f.view(T);
    for at in [T0 + 4, T0 + 4 + WAIT] {
        f.deliver(&mut s, &mut view, at);
        assert!(!view.contains_key(f.fresh.public_key(), sample(at)));
    }
    assert_eq!(view.effective(sample(T0 + 4 + WAIT)), &instead.roster);
}

// --- Formats that the server doesn't know ---

/// `roster` in a newer format, properly signed by `signer`.
fn newer(roster: &SignedRoster, signer: &Device) -> SignedRoster {
    let mut n = roster.roster.clone();
    n.version_tag = PROTOCOL_VERSION + 1;
    n.sign(signer.signer(), roster.signer_kind).unwrap()
}

#[test]
fn a_list_in_an_unknown_format_is_refused_and_stores_nothing() {
    let f = Setup::new();
    let change = f.remove(&f.g, &f.b, &f.a);
    let recovery = f.recover(&f.fresh);
    // Before and after another change took effect, and as the very first list.
    for start in 0..3 {
        let mut s = HonestServer::default();
        s.set_server_time(ServerTime(T));
        if start > 0 {
            f.publish(&mut s, &f.g, T).unwrap();
        }
        if start > 1 {
            f.publish(&mut s, &change, T0).unwrap();
            s.set_server_time(ServerTime(T0 + WAIT));
        }
        let before = s.all_stored_bytes();
        let mut wires: Vec<_> = [
            newer(&f.g, &f.a),
            newer(&change, &f.a),
            newer(&change, &f.b),
            newer(&recovery, &f.code),
        ]
        .iter()
        .map(|r| r.tls_serialize_detached().unwrap())
        .collect();
        // A newer format can have another layout.
        let mut longer = change.tls_serialize_detached().unwrap();
        longer.push(0);
        wires.push(longer);
        for wire in wires {
            for _ in 0..2 {
                assert_eq!(s.publish_roster(f.account(), wire.clone()), UNKNOWN);
            }
        }
        assert_eq!(s.all_stored_bytes(), before);
        let next = if start == 0 { &f.g } else { &change };
        assert_eq!(f.publish(&mut s, next, T0 + WAIT), Ok(()));
    }
}

/// The limit: a dishonest server delivers such a list. Devices that run still ignore it.
#[test]
fn a_dishonest_server_can_deliver_an_unknown_format() {
    let f = Setup::new();
    let change = f.remove(&f.g, &f.b, &f.a);
    let mut s = MaliciousServer::default();
    f.publish(&mut s, &f.g, T).unwrap();
    let list = newer(&change, &f.b);
    assert_eq!(f.publish(&mut s, &list, T0), UNKNOWN);
    s.attack(Attack::DeliverLateObjects {
        account: f.account(),
    });
    f.publish(&mut s, &list, T0).unwrap();
    assert!(stored(&f, &mut s, &list));
    let mut view = f.view(T);
    assert_eq!(
        view.apply(list, sample(T0), f.p.crypto()),
        Err(CoreError::UnsupportedVersion(PROTOCOL_VERSION + 1))
    );
    f.publish(&mut s, &change, T0 + 1).unwrap();
    f.deliver(&mut s, &mut view, T0 + 1);
    f.deliver(&mut s, &mut view, T0 + 1 + WAIT);
    assert_eq!(view.effective(sample(T0 + 1 + WAIT)), &change.roster);
}
