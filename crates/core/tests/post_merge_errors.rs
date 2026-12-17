//! Let each cryptographic step fail once, one after the other. Whatever fails,
//! the caller gets an error, nothing has changed, and a retry works.
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent},
    device::Device,
    policy::RosterDirectory,
    recovery::{complete_recovery, observe_recovery, start_recovery},
    roster::{RosterEntry, RosterView, SignerKind, RECOVERY_DELAY_SECS},
    space::{Space, SpaceRule},
    store::StateStore,
    AccountId, AdmissionReason, CoreError, SpaceId, VecSink, DEVICE_EXPIRY_SECS,
};
use gotthard_testkit::{sample, AtOnce, HonestServer, InMemoryKeyStore, TestClient};
use openmls::prelude::{Ciphersuite, KeyPackageBundle, KeyPackageRef};
use openmls_libcrux_crypto::{CryptoProvider, Provider};
use openmls_memory_storage::MemoryStorage;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    storage::StorageProvider,
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
        SignatureScheme,
    },
    OpenMlsProvider,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tls_codec::SecretVLBytes;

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
            account.approve_at_once(p, &offer, &sealed, sample(T))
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
    let expiry = a.account.expire_at_once(&a.p, b.device.id, now, sink);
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

#[test]
fn staging_a_space_change() {
    for kind in ["stage_update", "change_rule", "add_person"] {
        let (a, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
        let (mut c, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
        let space = std::cell::RefCell::new(
            Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap(),
        );
        let kp = (kind == "add_person").then(|| c.device.key_package(&c.p).unwrap());
        let commit = each_failure(
            &a.p,
            |p| {
                let mut s = space.borrow_mut();
                match kind {
                    "stage_update" => s.stage_update(p, &a.device, 0),
                    "change_rule" => s.change_rule(p, &a.device, 0, SpaceRule::default()),
                    _ => s.add_person(
                        p,
                        &a.device,
                        0,
                        c.account.roster(),
                        vec![kp.clone().unwrap()],
                        sample(T),
                    ),
                }
            },
            || (stored_except_ratchet(&a.p), space.borrow().epoch()),
        );
        let mut space = space.into_inner();
        if kind == "stage_update" {
            assert_eq!(space.epoch(), 0);
            space.merge_pending_commit_at(&a.p, sample(T)).unwrap();
        }
        assert_eq!(space.epoch(), 1, "{kind}");
        assert!(commit.history_wrap.is_some(), "{kind}");
    }
}

#[test]
fn failed_space_change_keeps_validly_waiting_commit() {
    let (a, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let (mut c, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    space.stage_update(&a.p, &a.device, 0).unwrap();
    let before = stored(&a.p);

    assert!(space.stage_update(&a.p, &a.device, 0).is_err());
    assert!(space
        .change_rule(&a.p, &a.device, 0, SpaceRule::default())
        .is_err());
    let kp = c.device.key_package(&c.p).unwrap();
    assert!(space
        .add_person(&a.p, &a.device, 0, c.account.roster(), vec![kp], sample(T))
        .is_err());
    assert!(stored(&a.p) == before);

    space.merge_pending_commit_at(&a.p, sample(T)).unwrap();
    assert_eq!(space.epoch(), 1);
}

#[test]
fn joining_a_space_by_invitation() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let (mut c, _) = TestClient::first_device(&mut server, sample(T));
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let kp = c.device.key_package(&c.p).unwrap();
    let kp_ref = kp.hash_ref(c.p.crypto()).unwrap();
    let welcome = space
        .add_person(&a.p, &a.device, 0, c.account.roster(), vec![kp], sample(T))
        .unwrap()
        .welcome
        .unwrap();
    let dir = std::cell::RefCell::new(BTreeMap::from([
        (a.device.account, a.account.roster().clone()),
        (c.device.account, c.account.roster().clone()),
    ]));
    let joined = each_failure(
        &c.p,
        |p| Space::join(p, &c.device, &welcome, &mut *dir.borrow_mut(), sample(T)),
        || stored(&c.p),
    );
    assert_eq!(joined.id(), space.id());
    assert_eq!(joined.epoch(), space.epoch());
    // A successfully used invitation consumed its key package and must not work twice.
    assert!(c
        .p
        .storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
        .unwrap()
        .is_none());
    assert_eq!(
        Space::join(&c.p, &c.device, &welcome, &mut *dir.borrow_mut(), sample(T)).map(drop),
        Err(CoreError::Mls("Welcome processing failed"))
    );
}

#[test]
fn joining_an_account() {
    let (mut a, _) = TestClient::first_device(&mut HonestServer::default(), sample(T));
    let offer = a.account.start_pairing(&a.p).unwrap();
    let p = Provider::default();
    let new = Device::generate(&p, a.device.account).unwrap();
    let kp = new.key_package(&p).unwrap();
    let kp_ref = kp.hash_ref(p.crypto()).unwrap();
    let sealed = seal_key_package(&p, &offer, &kp).unwrap();
    let ok = a
        .account
        .approve_at_once(&a.p, &offer, &sealed, sample(T))
        .unwrap();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    let joined = each_failure(
        &p,
        |p| {
            Account::join(
                p,
                &new,
                &offer,
                &ok.welcome,
                &chain,
                &ok.confirmation,
                sample(T),
            )
        },
        || stored(&p),
    );
    assert_eq!(joined.id(), a.account.id());
    assert_eq!(joined.epoch(), a.account.epoch());
    // A successfully used pairing invitation consumed its key package and must not work twice.
    assert!(p
        .storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
        .unwrap()
        .is_none());
    assert_eq!(
        Account::join(
            &p,
            &new,
            &offer,
            &ok.welcome,
            &chain,
            &ok.confirmation,
            sample(T),
        )
        .map(drop),
        Err(CoreError::Mls("Welcome processing failed"))
    );
}

/// Directory that checks the storage write lock is free before reading storage,
/// so a regression fails immediately instead of deadlocking.
struct StorageReadingDir<'a> {
    provider: &'a Provider,
    views: BTreeMap<AccountId, RosterView>,
    calls: usize,
}

impl RosterDirectory for StorageReadingDir<'_> {
    fn view(&mut self, id: &AccountId) -> Option<&mut RosterView> {
        assert!(
            self.provider.storage().values.try_write().is_ok(),
            "storage write lock must not be held while calling RosterDirectory"
        );
        let _ = self.provider.storage().values.read().unwrap().len();
        self.calls += 1;
        self.views.get_mut(id)
    }
}

#[test]
fn joining_a_space_directory_can_read_storage() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let (mut c, _) = TestClient::first_device(&mut server, sample(T));
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let kp = c.device.key_package(&c.p).unwrap();
    let kp_ref = kp.hash_ref(c.p.crypto()).unwrap();
    let welcome = space
        .add_person(&a.p, &a.device, 0, c.account.roster(), vec![kp], sample(T))
        .unwrap()
        .welcome
        .unwrap();

    let before = stored(&c.p);
    // A refusal by the directory must neither deadlock nor consume the key package in pass 1.
    let mut empty_dir = StorageReadingDir {
        provider: &c.p,
        views: BTreeMap::new(),
        calls: 0,
    };
    assert_eq!(
        Space::join(&c.p, &c.device, &welcome, &mut empty_dir, sample(T)).map(drop),
        Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount))
    );
    assert!(empty_dir.calls > 0);
    assert!(stored(&c.p) == before);
    assert!(c
        .p
        .storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
        .unwrap()
        .is_some());

    // Now admit with a directory that reads the same storage during view().
    let mut dir = StorageReadingDir {
        provider: &c.p,
        views: BTreeMap::from([
            (a.device.account, a.account.roster().clone()),
            (c.device.account, c.account.roster().clone()),
        ]),
        calls: 0,
    };
    let joined = Space::join(&c.p, &c.device, &welcome, &mut dir, sample(T)).unwrap();
    assert!(dir.calls > 0);
    assert_eq!(joined.id(), space.id());
    assert!(c
        .p
        .storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(&kp_ref)
        .unwrap()
        .is_none());

    // After restart with the saved storage, the invitation still cannot be replayed.
    let restarted = Provider::default();
    *restarted.storage().values.write().unwrap() = stored(&c.p);
    let mut restart_dir = StorageReadingDir {
        provider: &restarted,
        views: dir.views,
        calls: 0,
    };
    assert_eq!(
        Space::join(&restarted, &c.device, &welcome, &mut restart_dir, sample(T)).map(drop),
        Err(CoreError::Mls("Welcome processing failed"))
    );
}

#[derive(Default)]
struct RecordedWelcome {
    secrets: Option<Vec<u8>>,
    info: Option<Vec<u8>>,
}

/// Crypto wrapper that either records the first Welcome decryption outputs or
/// swaps in replacement outputs once `swap_active` is armed between passes of `Space::join`.
struct SwapWelcomeCrypto<'a> {
    inner: &'a CryptoProvider,
    swapped_hpke: AtomicUsize,
    swapped_aead: AtomicUsize,
    recorded: Mutex<RecordedWelcome>,
    swap_active: Arc<AtomicBool>,
    swap_second: Option<(Vec<u8>, Vec<u8>)>,
}

impl<'a> SwapWelcomeCrypto<'a> {
    fn recording(inner: &'a CryptoProvider) -> Self {
        Self {
            inner,
            swapped_hpke: AtomicUsize::new(0),
            swapped_aead: AtomicUsize::new(0),
            recorded: Mutex::default(),
            swap_active: Arc::new(AtomicBool::new(false)),
            swap_second: None,
        }
    }

    fn swapping_after_dir(
        inner: &'a CryptoProvider,
        swap_active: Arc<AtomicBool>,
        secrets: Vec<u8>,
        info: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            swapped_hpke: AtomicUsize::new(0),
            swapped_aead: AtomicUsize::new(0),
            recorded: Mutex::default(),
            swap_active,
            swap_second: Some((secrets, info)),
        }
    }
}

impl OpenMlsCrypto for SwapWelcomeCrypto<'_> {
    fn supports(&self, cs: Ciphersuite) -> Result<(), CryptoError> {
        self.inner.supports(cs)
    }
    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.inner.supported_ciphersuites()
    }
    fn hkdf_extract(&self, h: HashType, s: &[u8], i: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_extract(h, s, i)
    }
    fn hmac(&self, h: HashType, k: &[u8], m: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hmac(h, k, m)
    }
    fn hkdf_expand(
        &self,
        h: HashType,
        p: &[u8],
        i: &[u8],
        l: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_expand(h, p, i, l)
    }
    fn hash(&self, h: HashType, d: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.hash(h, d)
    }
    fn aead_encrypt(
        &self,
        a: AeadType,
        k: &[u8],
        d: &[u8],
        n: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_encrypt(a, k, d, n, aad)
    }
    fn aead_decrypt(
        &self,
        a: AeadType,
        k: &[u8],
        c: &[u8],
        n: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if self.swap_active.load(Ordering::Relaxed) {
            if let Some((_, info)) = &self.swap_second {
                self.swapped_aead.fetch_add(1, Ordering::Relaxed);
                return Ok(info.clone());
            }
        }
        let out = self.inner.aead_decrypt(a, k, c, n, aad)?;
        let mut rec = self.recorded.lock().unwrap();
        if rec.info.is_none() {
            rec.info = Some(out.clone());
        }
        Ok(out)
    }
    fn signature_key_gen(&self, a: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.inner.signature_key_gen(a)
    }
    fn verify_signature(
        &self,
        a: SignatureScheme,
        d: &[u8],
        pk: &[u8],
        s: &[u8],
    ) -> Result<(), CryptoError> {
        self.inner.verify_signature(a, d, pk, s)
    }
    fn sign(&self, a: SignatureScheme, d: &[u8], k: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.sign(a, d, k)
    }
    fn hpke_seal(
        &self,
        c: HpkeConfig,
        pk: &[u8],
        i: &[u8],
        aad: &[u8],
        p: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner.hpke_seal(c, pk, i, aad, p)
    }
    fn hpke_open(
        &self,
        c: HpkeConfig,
        input: &HpkeCiphertext,
        sk: &[u8],
        i: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if self.swap_active.load(Ordering::Relaxed) {
            if let Some((secrets, _)) = &self.swap_second {
                self.swapped_hpke.fetch_add(1, Ordering::Relaxed);
                return Ok(secrets.clone());
            }
        }
        let out = self.inner.hpke_open(c, input, sk, i, aad)?;
        let mut rec = self.recorded.lock().unwrap();
        if rec.secrets.is_none() {
            rec.secrets = Some(out.clone());
        }
        Ok(out)
    }
    fn hpke_setup_sender_and_export(
        &self,
        c: HpkeConfig,
        pk: &[u8],
        i: &[u8],
        ctx: &[u8],
        l: usize,
    ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
        self.inner.hpke_setup_sender_and_export(c, pk, i, ctx, l)
    }
    fn hpke_setup_receiver_and_export(
        &self,
        c: HpkeConfig,
        e: &[u8],
        sk: &[u8],
        i: &[u8],
        ctx: &[u8],
        l: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        self.inner
            .hpke_setup_receiver_and_export(c, e, sk, i, ctx, l)
    }
    fn derive_hpke_keypair(&self, c: HpkeConfig, ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError> {
        self.inner.derive_hpke_keypair(c, ikm)
    }
}

struct SwapWelcomeProvider<'a>(&'a Provider, SwapWelcomeCrypto<'a>);

impl<'a> OpenMlsProvider for SwapWelcomeProvider<'a> {
    type CryptoProvider = SwapWelcomeCrypto<'a>;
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

#[test]
fn joining_a_space_refuses_member_change_between_passes() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let (mut b, _) = TestClient::first_device(&mut server, sample(T));
    let (mut c, _) = TestClient::first_device(&mut server, sample(T));
    let (mut d, _) = TestClient::first_device(&mut server, sample(T));

    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let kp_b = b.device.key_package(&b.p).unwrap();
    space
        .add_person(
            &a.p,
            &a.device,
            0,
            b.account.roster(),
            vec![kp_b],
            sample(T),
        )
        .unwrap();
    // Welcome 1: same SpaceId, own_leaf = 2, members = {a, b, c}.
    let kp_c = c.device.key_package(&c.p).unwrap();
    let welcome1 = space
        .add_person(
            &a.p,
            &a.device,
            0,
            c.account.roster(),
            vec![kp_c.clone()],
            sample(T),
        )
        .unwrap()
        .welcome
        .unwrap();

    // Welcome 2: same SpaceId, same SpaceRule, same own_leaf = 2, same key package for c,
    // but leaf 1 is unapproved account d instead of b.
    space
        .remove_person(&a.p, &a.device, 0, b.device.account)
        .unwrap();
    let kp_d = d.device.key_package(&d.p).unwrap();
    space
        .add_person(
            &a.p,
            &a.device,
            0,
            d.account.roster(),
            vec![kp_d],
            sample(T),
        )
        .unwrap();
    space
        .remove_person(&a.p, &a.device, 0, c.device.account)
        .unwrap();
    let welcome2 = space
        .add_person(
            &a.p,
            &a.device,
            0,
            c.account.roster(),
            vec![kp_c],
            sample(T),
        )
        .unwrap()
        .welcome
        .unwrap();

    // Record welcome2's decrypted GroupSecrets and GroupInfo on a throwaway copy of c's storage.
    let scratch = Provider::default();
    *scratch.storage().values.write().unwrap() = stored(&c.p);
    let rec = SwapWelcomeProvider(&scratch, SwapWelcomeCrypto::recording(scratch.crypto()));
    let mut dir_with_d = BTreeMap::from([
        (a.device.account, a.account.roster().clone()),
        (d.device.account, d.account.roster().clone()),
        (c.device.account, c.account.roster().clone()),
    ]);
    Space::join(&rec, &c.device, &welcome2, &mut dir_with_d, sample(T)).unwrap();
    let (secrets2, info2) = {
        let guard = rec.1.recorded.lock().unwrap();
        (guard.secrets.clone().unwrap(), guard.info.clone().unwrap())
    };

    // Pass 1 sees {a, b, c} (all approved by dir); once dir runs, pass 2 sees {a, d, c} (d was never checked).
    struct ArmSwapDir {
        views: BTreeMap<AccountId, RosterView>,
        swap_active: Arc<AtomicBool>,
    }
    impl RosterDirectory for ArmSwapDir {
        fn view(&mut self, id: &AccountId) -> Option<&mut RosterView> {
            self.swap_active.store(true, Ordering::Relaxed);
            self.views.get_mut(id)
        }
    }

    let before = stored(&c.p);
    let swap_active = Arc::new(AtomicBool::new(false));
    let swap = SwapWelcomeProvider(
        &c.p,
        SwapWelcomeCrypto::swapping_after_dir(
            c.p.crypto(),
            Arc::clone(&swap_active),
            secrets2,
            info2,
        ),
    );
    let mut dir = ArmSwapDir {
        views: BTreeMap::from([
            (a.device.account, a.account.roster().clone()),
            (b.device.account, b.account.roster().clone()),
            (c.device.account, c.account.roster().clone()),
        ]),
        swap_active,
    };
    assert_eq!(
        Space::join(&swap, &c.device, &welcome1, &mut dir, sample(T)).map(drop),
        Err(CoreError::AdmissionDenied(
            AdmissionReason::IncompleteDeviceSet
        ))
    );
    assert!(swap.1.swapped_hpke.load(Ordering::Relaxed) >= 1);
    assert_eq!(swap.1.swapped_aead.load(Ordering::Relaxed), 1);
    assert!(stored(&c.p) == before);
}
