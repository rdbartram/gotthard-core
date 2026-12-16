//! Let each cryptographic step fail once, one after the other. Whatever fails,
//! the caller gets an error, nothing has changed, and a retry works.
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent},
    device::Device,
    recovery::{complete_recovery, observe_recovery, start_recovery},
    roster::{RosterEntry, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    space::{Space, SpaceRule},
    store::StateStore,
    AdmissionReason, CoreError, SpaceId, VecSink, DEVICE_EXPIRY_SECS,
};
use gotthard_testkit::{sample, HonestServer, InMemoryKeyStore, TestClient};
use openmls_libcrux_crypto::{CryptoProvider, Provider};
use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;
use std::collections::{BTreeMap, HashMap};

#[allow(dead_code)]
#[path = "support/counting_crypto.rs"]
mod counting_crypto;
use counting_crypto::CountingCrypto;

const T: u64 = 10_000;

struct Faulty<'a>(&'a Provider, CountingCrypto<'a, CryptoProvider>);

impl<'a> OpenMlsProvider for Faulty<'a> {
    type CryptoProvider = CountingCrypto<'a, CryptoProvider>;
    type RandProvider = CryptoProvider;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &MemoryStorage {
        self.0.storage()
    }
    fn rand(&self) -> &CryptoProvider {
        self.0.rand()
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.1
    }
}

/// Run `step` with one more working call each time, until it succeeds.
/// Every failure must leave `state` as it was.
fn each_failure<S: PartialEq, T>(
    p: &Provider,
    mut step: impl FnMut(&Faulty) -> Result<T, CoreError>,
    mut state: impl FnMut() -> S,
) -> T {
    for calls in 0..1000 {
        let before = state();
        match step(&Faulty(p, CountingCrypto::fail_after(p.crypto(), calls))) {
            Ok(done) => {
                assert!(calls > 0, "the step must use the provider it is given");
                return done;
            }
            Err(e) => assert!(state() == before, "{e:?} after {calls} calls left a trace"),
        }
    }
    panic!("never succeeds")
}

fn stored(p: &Provider) -> HashMap<Vec<u8>, Vec<u8>> {
    p.storage().values.read().unwrap().clone()
}

/// Encrypting a commit moves this device's sending ratchet on. A dropped commit
/// must not move it back, or the next one would reuse its key.
fn stored_except_ratchet(p: &Provider) -> HashMap<Vec<u8>, Vec<u8>> {
    let mut all = stored(p);
    all.retain(|k, _| !k.starts_with(b"MessageSecrets"));
    all
}

/// A reopened space has no prepared history key for its staged commit.
#[test]
fn merging_a_reopened_commit() {
    let (alice, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let (p, device) = (&alice.p, &alice.device);
    let mut space = Space::create(p, device, SpaceRule::default(), sample(T)).unwrap();
    space.stage_update(p, device, 0).unwrap();
    let snap = alice
        .account
        .snapshot_with_spaces(gotthard_testkit::snapshot_export(p), &[&space])
        .unwrap();
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, device.id);
    let inventory = gotthard_testkit::snapshot_inventory;
    let sealed = store
        .seal_with_inventory(None, &snap, p, inventory)
        .unwrap();
    store.commit(1).unwrap();
    let restored = store
        .open_with_inventory(&sealed, p.crypto(), &mut VecSink::default(), inventory)
        .unwrap();
    let ids = [space.id()];
    let (_, mut spaces) =
        Account::from_restored_with_spaces(p, device, alice.account.id(), restored, &ids).unwrap();
    let space = std::cell::RefCell::new(spaces.remove(&ids[0]).unwrap());
    each_failure(
        p,
        |p| space.borrow_mut().merge_pending_commit_at(p, sample(T)),
        || (stored(p), space.borrow().epoch()),
    );
    let space = space.into_inner();
    assert_eq!(space.epoch(), 1);
    assert_eq!(space.current_history_key().unwrap().epoch, 1);
}

#[test]
fn account_self_update() {
    let (mut alice, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let account = std::cell::RefCell::new(&mut alice.account);
    let update = each_failure(
        &alice.p,
        |p| account.borrow_mut().self_update(p, sample(T)),
        || (stored_except_ratchet(&alice.p), account.borrow().epoch()),
    );
    assert_eq!(update.history_wrap.to_epoch, alice.account.epoch());
}

#[test]
fn approving_a_device() {
    let (mut alice, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let offer = alice.account.start_pairing(&alice.p).unwrap();
    let p_new = Provider::default();
    let new = Device::generate(&p_new, alice.device.account).unwrap();
    let kp = new.key_package(&p_new).unwrap();
    let sealed = seal_key_package(&p_new, &offer, &kp).unwrap();
    let account = std::cell::RefCell::new(&mut alice.account);
    let approval = each_failure(
        &alice.p,
        |p| {
            let mut account = account.borrow_mut();
            account.approve_device(p, &offer, &sealed, sample(T))
        },
        || {
            let account = account.borrow();
            let version = account.author_ref().roster_version;
            (stored_except_ratchet(&alice.p), account.epoch(), version)
        },
    );
    assert_eq!(approval.roster.roster.version, 1);
    assert_eq!(approval.history_wrap.to_epoch, alice.account.epoch());
}

/// Receiving runs in one storage transaction. The change also cancels a removal
/// of its sender, which signs a message after the merge.
#[test]
fn receiving_an_account_commit() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T));
    let mut c = a.add_own_device(&mut server, sample(T));
    b.sync(&mut server, sample(T)).unwrap();
    let now = sample(T + DEVICE_EXPIRY_SECS + 100);
    let sink = &mut VecSink::default();
    let expiry = a.account.propose_expiry(&a.p, b.device.id, now, sink);
    let view = c.account.roster();
    view.apply_with_events(expiry.unwrap(), now, c.p.crypto(), sink)
        .unwrap();
    let commit = b.account.self_update(&b.p, now).unwrap().commit;
    let account = std::cell::RefCell::new(&mut c.account);
    let events = each_failure(
        &c.p,
        |p| account.borrow_mut().process(p, &commit, now),
        || {
            let mut account = account.borrow_mut();
            let pending = account.roster().pending().is_some();
            (stored(&c.p), account.epoch(), pending)
        },
    );
    assert!(matches!(
        events[..],
        [AccountEvent::BroadcastPendingVeto(_)]
    ));
}

struct Recovery {
    p: Provider,
    device: Device,
    view: RosterView,
    info: Vec<u8>,
    group: SpaceId,
    epoch: u64,
}

impl Recovery {
    /// With `missing`, the recovered roster also lists a device the group lacks.
    fn new(missing: bool) -> Self {
        let (mut alice, code) = TestClient::first_device(&mut HonestServer::default(), sample(T));
        let info = alice.account.export_group_info(&alice.p).unwrap();
        let p = Provider::default();
        let device = Device::generate(&p, alice.device.account).unwrap();
        let first = alice.account.roster().history().next().unwrap().clone();
        let chain = std::slice::from_ref(&first);
        let (mut roster, _) = start_recovery(&p, &code, chain, &device, sample(T)).unwrap();
        if missing {
            let other = Device::generate(&p, alice.device.account).unwrap();
            roster.roster.devices.push(RosterEntry {
                device: other.id,
                signature_key: other.public_key().to_vec(),
                added_at: T,
            });
            let key = &first.roster.recovery_signers[0].signature_key;
            let signer = code.bind(key, p.crypto()).unwrap();
            roster = roster.roster.sign(&signer, SignerKind::Recovery).unwrap();
        }
        let sink = &mut VecSink::default();
        let view = observe_recovery(chain, roster, sample(T), p.crypto(), sink).unwrap();
        Self {
            p,
            device,
            view,
            info,
            group: alice.account.id(),
            epoch: alice.account.epoch(),
        }
    }

    fn complete(
        &self,
        p: &impl OpenMlsProvider<StorageProvider = MemoryStorage>,
    ) -> Result<(), CoreError> {
        let mut view = self.view.clone();
        let now = sample(T + RECOVERY_DELAY_SECS);
        let (device, info) = (&self.device, &self.info);
        complete_recovery(p, device, &mut view, &[], info, self.group, self.epoch, now).map(drop)
    }
}

#[test]
fn completing_a_recovery() {
    let r = Recovery::new(false);
    each_failure(&r.p, |p| r.complete(p), || stored(&r.p));
}

#[test]
fn recovery_into_a_group_without_a_listed_device() {
    let r = Recovery::new(true);
    let before = stored(&r.p);
    let missing = CoreError::AdmissionDenied(AdmissionReason::IncompleteDeviceSet);
    assert_eq!(r.complete(&r.p), Err(missing));
    assert!(stored(&r.p) == before);
}

#[test]
fn rejoining_from_outside() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let (mut c, _) = TestClient::first_device(&mut server, sample(T));
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let kp = c.device.key_package(&c.p).unwrap();
    space
        .add_person(&a.p, &a.device, 0, c.account.roster(), vec![kp], sample(T))
        .unwrap();
    let info = space.export_group_info(&a.p, &a.device).unwrap();
    let mut dir = BTreeMap::from([
        (a.device.account, a.account.roster().clone()),
        (c.device.account, c.account.roster().clone()),
    ]);
    each_failure(
        &c.p,
        |p| Space::rejoin_external(p, &c.device, &info, &mut dir, sample(T)),
        || stored(&c.p),
    );
}
