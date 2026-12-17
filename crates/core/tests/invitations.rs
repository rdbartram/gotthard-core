//! Invitations that other people's devices can break: an expired key package of a silent
//! member, a Welcome that another member repackaged, and commits that a member processes
//! after the added package expired.
use gotthard_core::{
    account::{seal_key_package, Account, PairingOffer},
    device::Device,
    roster::{RosterView, RECOVERY_DELAY_SECS},
    space::{Space, SpaceCommit, SpaceRule},
    store::StateStore,
    AccountId, AdmissionReason, CoreError, VecSink, GOTTHARD_SUITE,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, HonestServer, InMemoryKeyStore, TestClient,
};
use openmls::prelude::{
    tls_codec::{Deserialize, Serialize, VLBytes},
    GroupId, HpkeCiphertext, KeyPackage, KeyPackageBundle, KeyPackageRef, LeafNodeIndex,
    LeafNodeLifetimePolicy, LeafNodeParameters, Lifetime, MlsGroup, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, OpenMlsCrypto, OpenMlsProvider, ProcessedMessageContent,
    StagedCommit, StagedWelcome, MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::storage::StorageProvider;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const T: u64 = 100_000;
/// Long enough to send the invitation on a busy machine.
const SHORT: u64 = 10;

type Directory = BTreeMap<AccountId, RosterView>;

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), sample(T)).0
}

fn directory<const N: usize>(clients: [&mut TestClient; N]) -> Directory {
    clients
        .into_iter()
        .map(|c| (c.device.account, c.account.roster().clone()))
        .collect()
}

fn unix_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs()
}

/// A key package that OpenMLS refuses after `SHORT` seconds. MLS reads the system clock.
fn short_lived(device: &Device, p: &Provider) -> KeyPackage {
    let usual = device.key_package(p).unwrap();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(usual.leaf_node().capabilities().clone())
        .key_package_lifetime(Lifetime::init(unix_now() - 60, unix_now() + SHORT))
        .build(
            GOTTHARD_SUITE,
            p,
            device.signer(),
            device.credential_with_key(),
        )
        .unwrap();
    bundle.key_package().clone()
}

fn wait_for_expiry() {
    std::thread::sleep(Duration::from_secs(SHORT + 1));
}

fn invite(
    by: &TestClient,
    space: &mut Space,
    who: &TestClient,
    dir: &mut Directory,
    kp: KeyPackage,
) -> SpaceCommit {
    let version = by.account.author_ref().roster_version;
    let roster = dir.get_mut(&who.device.account).unwrap();
    space
        .add_person(&by.p, &by.device, version, roster, vec![kp], sample(T))
        .unwrap()
}

fn join(who: &TestClient, welcome: &[u8], dir: &mut Directory) -> Result<Space, CoreError> {
    Space::join(&who.p, &who.device, welcome, dir, sample(T))
}

/// Everything in the device's MLS storage, in a fixed order. The export has no fixed order.
fn stored(p: &Provider) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let values = p.storage().values.read().unwrap();
    values.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Save the device's state, then open it again as a new process does.
fn restart(client: &mut TestClient, space: Option<&mut Space>) {
    let live: Vec<&Space> = space.iter().map(|s| &**s).collect();
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    let storage = snapshot_export(&client.p);
    let snapshot = client.account.snapshot_with_spaces(storage, &live).unwrap();
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, client.device.id);
    let saved = store
        .seal_with_inventory(None, &snapshot, &client.p, snapshot_inventory)
        .unwrap();
    let (crypto, sink) = (client.p.crypto(), &mut VecSink::default());
    let state = store
        .open_with_inventory(&saved, crypto, sink, snapshot_inventory)
        .unwrap();
    let (account, mut spaces) = Account::from_restored_with_spaces(
        &client.p,
        &client.device,
        client.account.id(),
        state,
        &ids,
    )
    .unwrap();
    client.account = account;
    if let Some(space) = space {
        *space = spaces.remove(&ids[0]).unwrap();
    }
}

/// `space` follows the next commit of `by`.
fn follows(
    by: &TestClient,
    from: &mut Space,
    who: &TestClient,
    space: &mut Space,
    dir: &mut Directory,
) -> bool {
    let next = from.self_update(&by.p, &by.device, dir, sample(T)).unwrap();
    space
        .process(&who.p, &next.commit, dir, sample(T))
        .is_ok_and(|_| space.epoch_authenticator() == from.epoch_authenticator())
}

// ---- A silent member's key package expires ----

fn new_person_joins_next_to_an_expired_package(restarted: bool) {
    let (mut a, mut silent, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut silent, &mut c]);
    let kp = short_lived(&silent.device, &silent.p);
    // The silent device never opens its Welcome.
    invite(&a, &mut space, &silent, &mut dir, kp);
    wait_for_expiry();
    if restarted {
        restart(&mut a, Some(&mut space));
        restart(&mut c, None);
    }
    let kp = c.device.key_package(&c.p).unwrap();
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    let mut joined = join(&c, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    if restarted {
        restart(&mut c, Some(&mut joined));
    }
    assert!(follows(&a, &mut space, &c, &mut joined, &mut dir));
    assert!(follows(&c, &mut joined, &a, &mut space, &mut dir));
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_an_invitation() {
    new_person_joins_next_to_an_expired_package(false);
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_an_invitation_after_a_restart() {
    new_person_joins_next_to_an_expired_package(true);
}

#[test]
fn expired_package_of_a_silent_member_does_not_block_a_rejoin() {
    let (mut a, mut silent, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut silent, &mut c]);
    let kp = c.device.key_package(&c.p).unwrap();
    invite(&a, &mut space, &c, &mut dir, kp);
    let kp = short_lived(&silent.device, &silent.p);
    invite(&a, &mut space, &silent, &mut dir, kp);
    wait_for_expiry();
    let info = space.export_group_info(&a.p, &a.device).unwrap();
    let (mut back, commit) =
        Space::rejoin_external(&c.p, &c.device, &info, &mut dir, sample(T)).unwrap();
    space.process(&a.p, &commit, &mut dir, sample(T)).unwrap();
    assert!(follows(&a, &mut space, &c, &mut back, &mut dir));
}

#[test]
fn expired_package_of_an_own_silent_device_does_not_block_a_new_device_or_a_recovery() {
    let mut server = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut server, sample(T));
    let account = a.device.account;
    // This device joins, but never commits afterwards. Its leaf keeps the old package.
    a.try_add_own_device_with(&mut server, sample(T), |d, p| Ok(short_lived(d, p)))
        .unwrap();
    wait_for_expiry();
    let third = a.try_add_own_device(&mut server, sample(T));
    assert_eq!(third.map(|_| ()), Ok(()), "new device");
    let done = sample(T + RECOVERY_DELAY_SECS);
    let recovered = TestClient::recover(&mut server, &code, account, sample(T), done);
    assert_eq!(recovered.map(|_| ()), Ok(()), "recovery");
}

/// A tablet is off its owner's roster, but nobody has removed it from the space yet.
/// Joining again accepts such a group, an invitation does not. The tablet has no say.
#[test]
fn a_removed_device_that_is_still_in_the_space_does_not_block_a_rejoin_and_has_no_say() {
    let mut server = HonestServer::default();
    let (mut a, mut c, mut d) = (client(), client(), client());
    let (mut phone, _) = TestClient::first_device(&mut server, sample(T));
    let tablet = phone.add_own_device(&mut server, sample(T));
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut phone, &mut c, &mut d]);
    let kp = c.device.key_package(&c.p).unwrap();
    invite(&a, &mut space, &c, &mut dir, kp);
    let version = a.account.author_ref().roster_version;
    let owner = phone.device.account;
    let kps = vec![
        phone.device.key_package(&phone.p).unwrap(),
        short_lived(&tablet.device, &tablet.p),
    ];
    let roster = dir.get_mut(&owner).unwrap();
    let sent = space
        .add_person(&a.p, &a.device, version, roster, kps, sample(T))
        .unwrap();
    let mut at_tablet = join(&tablet, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();

    let revoked = phone
        .revoke_device(&mut server, tablet.device.id, sample(T))
        .unwrap();
    phone
        .receive_roster(&mut server, revoked, sample(T))
        .unwrap();
    dir.insert(owner, phone.account.roster().clone());
    let later = sample(T + RECOVERY_DELAY_SECS);
    assert_eq!(
        dir.get_mut(&owner).unwrap().effective(later).devices.len(),
        1
    );
    wait_for_expiry();

    let refused = Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster));
    let from_tablet = at_tablet
        .stage_update(&tablet.p, &tablet.device, 0)
        .unwrap();
    let result = space.process(&a.p, &from_tablet.commit, &mut dir, later);
    assert_eq!(result.map(|_| ()), refused);

    let info = space.export_group_info(&a.p, &a.device).unwrap();
    let (mut back, commit) =
        Space::rejoin_external(&c.p, &c.device, &info, &mut dir, later).unwrap();
    space.process(&a.p, &commit, &mut dir, later).unwrap();

    let kp = d.device.key_package(&d.p).unwrap();
    let roster = dir.get_mut(&d.device.account).unwrap();
    let sent = space
        .add_person(&a.p, &a.device, version, roster, vec![kp], later)
        .unwrap();
    let invited = Space::join(
        &d.p,
        &d.device,
        sent.welcome.as_ref().unwrap(),
        &mut dir,
        later,
    );
    assert_eq!(invited.map(|_| ()), refused);
    back.process(&c.p, &sent.commit, &mut dir, later).unwrap();

    // Any member removes it.
    let version = c.account.author_ref().roster_version;
    let roster = dir.get_mut(&owner).unwrap();
    let removal = back
        .sync_person(&c.p, &c.device, version, roster, vec![], later)
        .unwrap()
        .unwrap();
    space
        .process(&a.p, &removal.commit, &mut dir, later)
        .unwrap();
    assert!(!space.member_devices().contains(&tablet.device.id));
    assert_eq!(space.epoch_authenticator(), back.epoch_authenticator());
}

/// What the lifetime is for: nobody is added with an expired package, and a device does not
/// enter a group through an invitation to its own expired package.
#[test]
fn expired_package_is_still_refused_for_the_invited_device_itself() {
    let (mut a, mut c) = (client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut c]);
    let (kp, unused) = (short_lived(&c.device, &c.p), short_lived(&c.device, &c.p));
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    wait_for_expiry();
    assert!(join(&c, sent.welcome.as_ref().unwrap(), &mut dir).is_err());

    let version = a.account.author_ref().roster_version;
    let mut other = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut roster = c.account.roster().clone();
    assert!(other
        .add_person(
            &a.p,
            &a.device,
            version,
            &mut roster,
            vec![unused],
            sample(T)
        )
        .is_err());
}

// ---- Another member repackages the Welcome without the secret for the new device's path ----

/// RFC 9420, section 5.1.3: HPKE with the label "MLS 1.0 Welcome" and the encrypted GroupInfo.
fn welcome_context(encrypted_group_info: &[u8]) -> Vec<u8> {
    (
        VLBytes::from(b"MLS 1.0 Welcome".as_slice()),
        VLBytes::from(encrypted_group_info),
    )
        .tls_serialize_detached()
        .unwrap()
}

fn take<T: Deserialize>(bytes: &mut &[u8]) -> T {
    T::tls_deserialize(bytes).unwrap()
}

/// RFC 9420, section 8: ExpandWithLabel with an empty context.
fn expand(crypto: &impl OpenMlsCrypto, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let label = VLBytes::from(format!("MLS 1.0 {label}").into_bytes());
    let info = (u16::try_from(len).unwrap(), label, VLBytes::from(vec![]))
        .tls_serialize_detached()
        .unwrap();
    let hash = GOTTHARD_SUITE.hash_algorithm();
    let out = crypto.hkdf_expand(hash, secret, &info, len).unwrap();
    out.as_slice().to_vec()
}

/// One device's part of a Welcome, opened. Every existing member knows these secrets from the
/// commit and can change them. The test takes them from the invited device's key package.
#[derive(Clone)]
struct Invitation {
    head: Vec<u8>,
    group_info: VLBytes,
    package: KeyPackage,
    joiner: VLBytes,
    path: Option<VLBytes>,
    psks: Vec<u8>,
}

impl Invitation {
    fn open(invited: &TestClient, welcome: &[u8]) -> Self {
        Self::open_with(&invited.p, welcome)
    }

    fn open_with(p: &Provider, welcome: &[u8]) -> Self {
        let (head, mut rest) = welcome.split_at(6);
        let secrets: Vec<(VLBytes, HpkeCiphertext)> = take(&mut rest);
        let group_info: VLBytes = take(&mut rest);
        assert!(rest.is_empty());
        let (bundle, sealed) = secrets
            .into_iter()
            .find_map(|(name, sealed)| {
                let name = name.tls_serialize_detached().unwrap();
                let key: KeyPackageRef = take(&mut name.as_slice());
                let bundle: Option<KeyPackageBundle> = p.storage().key_package(&key).unwrap();
                Some((bundle?, sealed))
            })
            .unwrap();
        let context = welcome_context(group_info.as_slice());
        let config = GOTTHARD_SUITE.hpke_config();
        let crypto = p.crypto();
        let open = crypto
            .hpke_open(config, &sealed, bundle.init_private_key(), &context, &[])
            .unwrap();
        let mut rest = open.as_slice();
        Self {
            head: head.to_vec(),
            group_info,
            package: bundle.key_package().clone(),
            joiner: take(&mut rest),
            path: take(&mut rest),
            psks: rest.to_vec(),
        }
    }

    /// The same epoch, but `by` signs the GroupInfo.
    fn signed_by(&mut self, by: &TestClient, group: &MlsGroup) {
        let (crypto, signer) = (by.p.crypto(), by.device.signer());
        let message = group.export_group_info(crypto, signer, true).unwrap();
        let info = message.tls_serialize_detached().unwrap();
        // RFC 9420, sections 8 and 12.4.3.1. There is no PSK, so that input is zero.
        let hash = GOTTHARD_SUITE.hash_algorithm();
        let no_psk = vec![0; GOTTHARD_SUITE.hash_length()];
        let member = crypto
            .hkdf_extract(hash, self.joiner.as_slice(), &no_psk)
            .unwrap();
        let welcome = expand(crypto, member.as_slice(), "welcome", no_psk.len());
        let key = expand(crypto, &welcome, "key", GOTTHARD_SUITE.aead_key_length());
        let nonce = expand(
            crypto,
            &welcome,
            "nonce",
            GOTTHARD_SUITE.aead_nonce_length(),
        );
        let aead = GOTTHARD_SUITE.aead_algorithm();
        // Without the version and the wire format of the MLS message.
        let sealed = crypto.aead_encrypt(aead, &key, &info[4..], &nonce, &[]);
        self.group_info = sealed.unwrap().into();
    }

    /// Replace the path secret with the one for the next node above that has a key.
    fn raise_path_secret(&mut self, crypto: &impl OpenMlsCrypto) {
        let path = self.path.take().unwrap();
        let next = expand(
            crypto,
            path.as_slice(),
            "path",
            GOTTHARD_SUITE.hash_length(),
        );
        self.path = Some(next.into());
    }

    /// A Welcome for this device only.
    fn seal(&self, crypto: &impl OpenMlsCrypto) -> Vec<u8> {
        let mut secrets = self.joiner.tls_serialize_detached().unwrap();
        self.path.tls_serialize(&mut secrets).unwrap();
        secrets.extend(&self.psks);
        let context = welcome_context(self.group_info.as_slice());
        let config = GOTTHARD_SUITE.hpke_config();
        let to = self.package.hpke_init_key().as_slice();
        let sealed = crypto
            .hpke_seal(config, to, &context, &[], &secrets)
            .unwrap();
        let name = self.package.hash_ref(crypto).unwrap();
        let name = VLBytes::from(name.as_slice().to_vec());
        let mut out = self.head.clone();
        vec![(name, sealed)].tls_serialize(&mut out).unwrap();
        self.group_info.tls_serialize(&mut out).unwrap();
        out
    }
}

fn without_path_secret(invited: &TestClient, welcome: &[u8]) -> Vec<u8> {
    let mut invitation = Invitation::open(invited, welcome);
    assert!(invitation.path.take().is_some());
    invitation.seal(invited.p.crypto())
}

#[derive(Clone, Copy, PartialEq)]
enum Attack {
    /// Leave the path secret out.
    NoPathSecret,
    /// Sign the GroupInfo as another member and give only the secret of a higher node.
    HigherPathSecret,
    /// Seal it to another package of the same device. The tree holds the first one's leaf.
    OtherPackage,
}

/// Bob, a member, spoils Alice's invitation for Carol. Carol's device must notice before it
/// stores anything or uses up its key package, so that the original still works.
fn a_spoiled_invitation_is_refused(attack: Attack, restarted: bool) {
    let (mut a, mut gone, mut b, mut c) = (client(), client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut gone, &mut b, &mut c]);
    let kp = gone.device.key_package(&gone.p).unwrap();
    invite(&a, &mut space, &gone, &mut dir, kp);
    let kp = b.device.key_package(&b.p).unwrap();
    let sent = invite(&a, &mut space, &b, &mut dir, kp);
    let mut at_b = join(&b, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    // The new device takes the free place next to the inviter. Bob's next commit then
    // encrypts to their common node, not to the new device's leaf.
    let version = a.account.author_ref().roster_version;
    let removal = space
        .remove_person(&a.p, &a.device, version, gone.device.account)
        .unwrap();
    at_b.process(&b.p, &removal.commit, &mut dir, sample(T))
        .unwrap();
    let kp = c.device.key_package(&c.p).unwrap();
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    at_b.process(&b.p, &sent.commit, &mut dir, sample(T))
        .unwrap();
    let mut invitation = Invitation::open(&c, sent.welcome.as_ref().unwrap());
    match attack {
        Attack::NoPathSecret => invitation.path = None,
        Attack::HigherPathSecret => {
            let id = GroupId::from_slice(&space.id().0);
            let group = MlsGroup::load(b.p.storage(), &id).unwrap().unwrap();
            invitation.signed_by(&b, &group);
            invitation.raise_path_secret(b.p.crypto());
        }
        Attack::OtherPackage => invitation.package = c.device.key_package(&c.p).unwrap(),
    }
    let spoiled = invitation.seal(b.p.crypto());
    if restarted {
        restart(&mut c, None);
    }
    let before = stored(&c.p);
    match join(&c, &spoiled, &mut dir) {
        Err(error) => assert_eq!(format!("{error:?}"), "WelcomeDamaged"),
        Ok(mut joined) => {
            if restarted {
                restart(&mut c, Some(&mut joined));
            }
            // Alice's commit encrypts to Carol's leaf, Bob's to the node above it.
            let follows = if attack == Attack::OtherPackage {
                follows(&a, &mut space, &c, &mut joined, &mut dir)
            } else {
                follows(&b, &mut at_b, &c, &mut joined, &mut dir)
            };
            let original = join(&c, sent.welcome.as_ref().unwrap(), &mut dir).is_ok();
            panic!("joined, follows the next commit: {follows}, original works: {original}");
        }
    }
    // Nothing is stored and the key package is still there.
    assert!(stored(&c.p) == before);
    if restarted {
        restart(&mut c, None);
    }
    let mut joined = join(&c, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    assert!(follows(&b, &mut at_b, &c, &mut joined, &mut dir));
    assert!(follows(&c, &mut joined, &b, &mut at_b, &mut dir));
}

#[test]
fn an_invitation_without_the_path_secret_is_refused_and_the_original_still_works() {
    a_spoiled_invitation_is_refused(Attack::NoPathSecret, false);
}

#[test]
fn an_invitation_without_the_path_secret_is_refused_after_a_restart_too() {
    a_spoiled_invitation_is_refused(Attack::NoPathSecret, true);
}

#[test]
fn an_invitation_with_a_higher_path_secret_is_refused_and_the_original_still_works() {
    a_spoiled_invitation_is_refused(Attack::HigherPathSecret, false);
}

#[test]
fn an_invitation_with_a_higher_path_secret_is_refused_after_a_restart_too() {
    a_spoiled_invitation_is_refused(Attack::HigherPathSecret, true);
}

#[test]
fn an_invitation_for_another_package_of_the_device_is_refused_and_the_original_still_works() {
    a_spoiled_invitation_is_refused(Attack::OtherPackage, false);
}

#[test]
fn an_invitation_for_another_package_of_the_device_is_refused_after_a_restart_too() {
    a_spoiled_invitation_is_refused(Attack::OtherPackage, true);
}

/// The same repackaging cannot get around the lifetime: the leaf in the tree has expired, the
/// other package has not.
#[test]
fn an_expired_invitation_cannot_be_moved_to_a_current_package() {
    let (mut a, mut c) = (client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut c]);
    let kp = short_lived(&c.device, &c.p);
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    let mut invitation = Invitation::open(&c, sent.welcome.as_ref().unwrap());
    invitation.package = c.device.key_package(&c.p).unwrap();
    let moved = invitation.seal(c.p.crypto());
    wait_for_expiry();
    let error = join(&c, &moved, &mut dir).map(|_| ()).unwrap_err();
    assert_eq!(format!("{error:?}"), "WelcomeDamaged");
}

/// A silent member's expired package does not block Carol, and it does not hide the damage.
#[test]
fn a_spoiled_invitation_next_to_an_expired_package_is_still_reported_as_damaged() {
    let (mut a, mut silent, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut silent, &mut c]);
    let kp = short_lived(&silent.device, &silent.p);
    invite(&a, &mut space, &silent, &mut dir, kp);
    wait_for_expiry();
    let kp = c.device.key_package(&c.p).unwrap();
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    let original = sent.welcome.as_ref().unwrap();
    let spoiled = without_path_secret(&c, original);

    let before = stored(&c.p);
    assert_eq!(
        join(&c, &spoiled, &mut dir).map(|_| ()),
        Err(CoreError::WelcomeDamaged)
    );
    assert!(stored(&c.p) == before);
    restart(&mut c, None);
    let mut joined = join(&c, original, &mut dir).unwrap();
    assert!(follows(&a, &mut space, &c, &mut joined, &mut dir));
}

/// Carol's own package has expired and Bob spoiled the invitation. The spoiled copy is reported
/// as damaged and the original as a failed invitation, in any order. Neither uses up a package.
#[test]
fn damage_and_an_expired_own_package_do_not_hide_each_other() {
    let (mut a, mut c) = (client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut c]);
    let kp = short_lived(&c.device, &c.p);
    let sent = invite(&a, &mut space, &c, &mut dir, kp);
    let original = sent.welcome.as_ref().unwrap();
    let spoiled = without_path_secret(&c, original);
    let fresh = c.device.key_package(&c.p).unwrap();
    wait_for_expiry();

    let before = stored(&c.p);
    for _ in 0..2 {
        assert_eq!(
            join(&c, &spoiled, &mut dir).map(|_| ()),
            Err(CoreError::WelcomeDamaged)
        );
        assert!(stored(&c.p) == before);
        assert_eq!(
            join(&c, original, &mut dir).map(|_| ()),
            Err(CoreError::Mls("Welcome processing failed"))
        );
        assert!(stored(&c.p) == before);
        restart(&mut c, None);
    }

    // The device's other package still opens a new invitation.
    let mut other = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let sent = invite(&a, &mut other, &c, &mut dir, fresh);
    let mut joined = join(&c, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    assert!(follows(&a, &mut other, &c, &mut joined, &mut dir));
}

// ---- Every member as a false signer, on random trees ----
// The honest counterpart is in invite_honest.rs.

/// Small and repeatable, so that a failure can be run again. (xorshift)
struct Random(u64);

impl Random {
    /// A number from 0 to `max`.
    fn upto(&mut self, max: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % (max + 1)
    }
}

struct Peer {
    client: TestClient,
    group: MlsGroup,
}

fn receive(p: &Provider, group: &mut MlsGroup, commit: &[u8]) -> Option<StagedCommit> {
    let message = MlsMessageIn::tls_deserialize(&mut &commit[..]).unwrap();
    let message = message.try_into_protocol_message().unwrap();
    match group.process_message(p, message).ok()?.into_content() {
        ProcessedMessageContent::StagedCommitMessage(commit) => Some(*commit),
        _ => None,
    }
}

/// Random changes to one group. Each commit comes from a random member, adds and removes
/// several devices at once, and has a path or not. Every invited device must accept its
/// invitation and end up in the same state. `inspect` sees each commit before the devices join.
fn random_changes(
    seed: u64,
    max: usize,
    commits: usize,
    mut inspect: impl FnMut(&[Peer], &TestClient, &[u8], &mut Directory),
) {
    let mut random = Random(seed);
    let mut dir = Directory::new();
    let mut outside: Vec<TestClient> = (0..max).map(|_| client()).collect();
    for c in &mut outside {
        dir.insert(c.device.account, c.account.roster().clone());
    }
    let first = outside.pop().unwrap();
    let space = Space::create(&first.p, &first.device, SpaceRule::default(), sample(T)).unwrap();
    let id = GroupId::from_slice(&space.id().0);
    let group = MlsGroup::load(first.p.storage(), &id).unwrap().unwrap();
    let mut peers = vec![Peer {
        client: first,
        group,
    }];
    for step in 0..commits {
        let at = format!("seed {seed}, commit {step}, {} devices", peers.len());
        let by = random.upto(peers.len() - 1);
        // Grow at first, fill the group once, then replace devices.
        let adds = if step == commits / 2 {
            outside.len()
        } else {
            random.upto(outside.len().min(1 + max / 4))
        };
        let adds = if peers.len() == 1 { adds.max(1) } else { adds };
        let removals = if outside.is_empty() || random.upto(2) == 0 {
            random.upto((peers.len() - 1).min(1 + max / 6))
        } else {
            0
        };
        let mut leaving = std::collections::BTreeSet::new();
        for _ in 0..removals {
            let who = random.upto(peers.len() - 1);
            if who != by {
                leaving.insert(who);
            }
        }
        let new: Vec<TestClient> = (0..adds)
            .map(|_| outside.swap_remove(random.upto(outside.len() - 1)))
            .collect();
        let packages: Vec<KeyPackage> = new
            .iter()
            .map(|c| c.device.key_package(&c.p).unwrap())
            .collect();
        let remove: Vec<LeafNodeIndex> = leaving
            .iter()
            .map(|who| peers[*who].group.own_leaf_index())
            .collect();
        let with_path = random.upto(2) > 0;
        let Peer { client: c, group } = &mut peers[by];
        let sent = group
            .commit_builder()
            .propose_adds(packages)
            .propose_removals(remove)
            .force_self_update(with_path)
            .load_psks(c.p.storage())
            .unwrap()
            .build(c.p.rand(), c.p.crypto(), c.device.signer(), |_| true)
            .unwrap()
            .stage_commit(&c.p)
            .unwrap();
        group.merge_pending_commit(&c.p).unwrap();
        let commit = sent.commit().tls_serialize_detached().unwrap();
        for (who, peer) in peers.iter_mut().enumerate() {
            if who != by && !leaving.contains(&who) {
                let staged = receive(&peer.client.p, &mut peer.group, &commit).expect(&at);
                peer.group
                    .merge_staged_commit(&peer.client.p, staged)
                    .unwrap();
            }
        }
        for who in leaving.into_iter().rev() {
            let mut gone = peers.remove(who);
            gone.group.delete(gone.client.p.storage()).unwrap();
            outside.push(gone.client);
        }
        let state = peers[0].group.epoch_authenticator().as_slice().to_vec();
        let Some(welcome) = sent.to_welcome_msg() else {
            continue;
        };
        let welcome = welcome.tls_serialize_detached().unwrap();
        if let Some(c) = new.first() {
            inspect(&peers, c, &welcome, &mut dir);
        }
        for c in new {
            let space = join(&c, &welcome, &mut dir).map_err(|e| format!("{at}: {e:?}"));
            assert_eq!(space.unwrap().epoch_authenticator(), state, "{at}");
            let group = MlsGroup::load(c.p.storage(), &id).unwrap().unwrap();
            peers.push(Peer { client: c, group });
        }
    }
}

fn copy(p: &Provider) -> Provider {
    let copy = Provider::default();
    *copy.storage().values.write().unwrap() = p.storage().values.read().unwrap().clone();
    copy
}

/// Whether a device that accepts everything OpenMLS accepts can read a commit of every member.
/// `None` if OpenMLS already refuses.
fn reads_everybody(peers: &[Peer], c: &TestClient, welcome: &[u8]) -> Option<bool> {
    let p = copy(&c.p);
    let message = MlsMessageIn::tls_deserialize(&mut &welcome[..]).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
        panic!("no Welcome");
    };
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let staged = StagedWelcome::build_from_welcome(&p, &config, welcome).ok()?;
    let group = staged.build().ok()?.into_group(&p).unwrap();
    Some(peers.iter().all(|peer| {
        let sender = copy(&peer.client.p);
        let mut at_peer = MlsGroup::load(sender.storage(), group.group_id())
            .unwrap()
            .unwrap();
        let sent = at_peer
            .self_update(
                &sender,
                peer.client.device.signer(),
                LeafNodeParameters::default(),
            )
            .unwrap();
        let commit = sent.commit().tls_serialize_detached().unwrap();
        let receiver = copy(&p);
        let mut at_c = MlsGroup::load(receiver.storage(), group.group_id())
            .unwrap()
            .unwrap();
        receive(&receiver, &mut at_c, &commit).is_some()
    }))
}

/// Every member signs the GroupInfo in turn and gives each path secret that it can derive, or
/// none. The check must agree with what the device can read afterwards.
fn false_signers(runs: &[(u64, usize, usize)]) {
    let (mut accepted, mut refused, mut locked_out) = (0, 0, 0);
    for &(seed, max, commits) in runs {
        random_changes(seed, max, commits, |peers, c, welcome, dir| {
            let original = Invitation::open(c, welcome);
            for by in peers {
                let mut invitation = original.clone();
                invitation.signed_by(&by.client, &by.group);
                for _ in 0..5 {
                    let sealed = invitation.seal(by.client.p.crypto());
                    let reads = reads_everybody(peers, c, &sealed);
                    let result = Space::join(&copy(&c.p), &c.device, &sealed, dir, sample(T));
                    match (result.map(|_| ()), reads) {
                        (Ok(()), reads) => {
                            assert_eq!(reads, Some(true), "seed {seed}: accepted");
                            accepted += 1;
                        }
                        (Err(_), None) => {}
                        (Err(error), Some(reads)) => {
                            assert_eq!(format!("{error:?}"), "WelcomeDamaged");
                            refused += 1;
                            locked_out += usize::from(!reads);
                        }
                    }
                    if invitation.path.is_none() {
                        break;
                    }
                    invitation.raise_path_secret(by.client.p.crypto());
                }
                let mut without = original.clone();
                without.signed_by(&by.client, &by.group);
                if without.path.take().is_some() {
                    let sealed = without.seal(by.client.p.crypto());
                    let error = Space::join(&copy(&c.p), &c.device, &sealed, dir, sample(T));
                    let error = format!("{:?}", error.map(|_| ()).unwrap_err());
                    assert_eq!(error, "WelcomeDamaged");
                }
            }
        });
    }
    println!("accepted {accepted}, refused {refused}, of these locked out {locked_out}");
    // Never too strict: what is refused could not have read somebody.
    assert_eq!(refused, locked_out);
    assert!(accepted > 0 && locked_out > 0);
}

#[test]
fn no_member_can_make_a_device_join_that_cannot_read_everybody() {
    false_signers(&[(6, 6, 6), (25, 6, 4)]);
}

#[test]
#[ignore = "full run, in the release step of scripts/ci-local.sh"]
fn no_member_can_make_a_device_join_that_cannot_read_everybody_full() {
    let sizes = [4, 6, 8, 9, 12, 17];
    let runs: Vec<_> = (0..24)
        .map(|n| (21 + n, sizes[n as usize % 6], 14))
        .collect();
    false_signers(&runs);
}

// ---- Pairing a device in the account group ----

/// The approving device's confirmation for a Welcome. Only the two paired devices know the
/// secret of the offer, so nobody else can make it (spec 02, Q2.12).
fn confirmation(p: &Provider, offer: &PairingOffer, old: &[u8], welcome: &[u8]) -> Vec<u8> {
    let (suite, offer) = (GOTTHARD_SUITE, offer.to_bytes());
    let (names, secret) = offer.split_at(64);
    let label = || VLBytes::from(gotthard_core::labels::PAIRING_CODE.as_bytes());
    let version = gotthard_core::PROTOCOL_VERSION.to_be_bytes();
    let encoded = label().tls_serialize_detached().unwrap();
    let info = [&encoded[..], &version, names].concat();
    let aad = [&version[..], names, &[2]].concat();
    let hash = suite.hash_algorithm();
    let length = suite.aead_key_length();
    let key = p.crypto().hkdf_expand(hash, secret, &info, length).unwrap();
    let (nonce, sealed) = old.split_at(suite.aead_nonce_length());
    let aead = suite.aead_algorithm();
    let open = p
        .crypto()
        .aead_decrypt(aead, key.as_slice(), sealed, nonce, &aad);
    // The roster tip and the group stay, the hash of the Welcome changes.
    let mut data = open.unwrap();
    let mut input = encoded;
    input.extend(version);
    VLBytes::from(welcome).tls_serialize(&mut input).unwrap();
    data.splice(64.., p.crypto().hash(hash, &input).unwrap());
    let sealed = p
        .crypto()
        .aead_encrypt(aead, key.as_slice(), &data, nonce, &aad);
    [nonce, &sealed.unwrap()[..]].concat()
}

/// One of the owner's devices spoils the invitation for a new one.
fn a_spoiled_pairing_is_refused(attack: Attack) {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T));
    let mut d = a.add_own_device(&mut server, sample(T));
    b.sync(&mut server, sample(T)).unwrap();

    // The last device approves the new one next to it, so that they share the lowest node.
    let p = Provider::default();
    let new = Device::generate(&p, d.device.account).unwrap();
    let offer = d.account.start_pairing(&d.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &new.key_package(&p).unwrap()).unwrap();
    let approval = d.account.approve_at_once(&d.p, &offer, &sealed, sample(T));
    let approval = approval.unwrap();
    b.receive_roster(&mut server, approval.roster.clone(), sample(T))
        .unwrap();
    b.receive_account_message(&mut server, &approval.commit, sample(T))
        .unwrap();

    let mut invitation = Invitation::open_with(&p, &approval.welcome);
    match attack {
        Attack::NoPathSecret => invitation.path = None,
        Attack::HigherPathSecret => {
            let id = GroupId::from_slice(&b.account.id().0);
            let group = MlsGroup::load(b.p.storage(), &id).unwrap().unwrap();
            invitation.signed_by(&b, &group);
            invitation.raise_path_secret(b.p.crypto());
        }
        Attack::OtherPackage => invitation.package = new.key_package(&p).unwrap(),
    }
    let spoiled = invitation.seal(b.p.crypto());
    let chain = d.account.roster().history().cloned().collect::<Vec<_>>();
    let join = |welcome: &[u8], confirmation: &[u8]| {
        Account::join(&p, &new, &offer, welcome, &chain, confirmation, sample(T))
    };
    let before = stored(&p);
    // Another device cannot confirm the changed Welcome.
    let refused = join(&spoiled, &approval.confirmation).map(|_| ());
    let mismatch = CoreError::AdmissionDenied(AdmissionReason::PairingConfirmation);
    assert_eq!(refused, Err(mismatch));
    assert!(stored(&p) == before);
    // The approving device can. Then the check of the keys must hold.
    let confirmed = confirmation(&p, &offer, &approval.confirmation, &spoiled);
    let refused = join(&spoiled, &confirmed).map(|_| ());
    let refused = refused.expect_err("joined with a spoiled invitation");
    assert_eq!(format!("{refused:?}"), "WelcomeDamaged");
    assert!(stored(&p) == before);

    let mut joined = join(&approval.welcome, &approval.confirmation).unwrap();
    let update = b.account.self_update(&b.p, sample(T)).unwrap();
    joined.process(&p, &update.commit, sample(T)).unwrap();
    assert_eq!(joined.epoch(), b.account.epoch());
}

#[test]
fn a_pairing_without_the_path_secret_is_refused_and_the_original_still_works() {
    a_spoiled_pairing_is_refused(Attack::NoPathSecret);
}

#[test]
fn a_pairing_with_a_higher_path_secret_is_refused_and_the_original_still_works() {
    a_spoiled_pairing_is_refused(Attack::HigherPathSecret);
}

#[test]
fn a_pairing_for_another_package_of_the_device_is_refused_and_the_original_still_works() {
    a_spoiled_pairing_is_refused(Attack::OtherPackage);
}

/// Any device can approve, and devices change their keys in between. Everyone stays able to
/// read everybody.
#[test]
fn honest_pairings_are_never_refused() {
    let mut server = HonestServer::default();
    let mut random = Random(5);
    let (first, _) = TestClient::first_device(&mut server, sample(T));
    let mut devices = vec![first];
    while devices.len() < 9 {
        for _ in 0..random.upto(2) {
            let by = random.upto(devices.len() - 1);
            let c = &mut devices[by];
            let update = c.account.self_update(&c.p, sample(T)).unwrap();
            for (who, c) in devices.iter_mut().enumerate() {
                if who != by {
                    c.account.process(&c.p, &update.commit, sample(T)).unwrap();
                }
            }
        }
        let by = random.upto(devices.len() - 1);
        let new = devices[by].try_add_own_device(&mut server, sample(T));
        let new = new.unwrap_or_else(|e| panic!("{} devices: {e:?}", devices.len()));
        for (who, c) in devices.iter_mut().enumerate() {
            if who != by {
                c.sync(&mut server, sample(T)).unwrap();
            }
            assert_eq!(c.account.epoch(), new.account.epoch());
        }
        devices.push(new);
    }
}

/// No false alarm: MLS also allows adding people without a path. Then no secret is missing.
/// Try both kinds on trees with free places and with nodes that don't cover everybody.
#[test]
fn honest_invitations_with_and_without_a_path_are_accepted_on_many_trees() {
    let mut a = client();
    let mut people: Vec<_> = (0..8).map(|_| client()).collect();
    let space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let id = GroupId::from_slice(&space.id().0);
    let mut dir = directory([&mut a]);
    for c in &mut people {
        dir.insert(c.device.account, c.account.roster().clone());
    }
    let mut group = MlsGroup::load(a.p.storage(), &id).unwrap().unwrap();
    for (step, with_path) in [true, true, false, true, false, false, true, false]
        .into_iter()
        .enumerate()
    {
        let c = &people[step];
        let kp = [c.device.key_package(&c.p).unwrap()];
        let signer = a.device.signer();
        let welcome = if with_path {
            group.add_members(&a.p, signer, &kp).unwrap().1
        } else {
            let sent = group.add_members_without_update(&a.p, signer, &kp);
            sent.unwrap().1
        };
        group.merge_pending_commit(&a.p).unwrap();
        let welcome = welcome.tls_serialize_detached().unwrap();
        if with_path {
            let spoiled = without_path_secret(c, &welcome);
            let error = join(c, &spoiled, &mut dir).map(|_| ()).unwrap_err();
            assert_eq!(format!("{error:?}"), "WelcomeDamaged", "step {step}");
        }
        let joined = join(c, &welcome, &mut dir).unwrap();
        let same = joined.epoch_authenticator() == group.epoch_authenticator().as_slice();
        assert!(same, "step {step}");
        if step % 3 == 2 {
            // Free the place of the person before, which the next one takes.
            let gone = people[step - 1].device.public_key();
            let leaf = group.members().find(|m| m.signature_key == gone).unwrap();
            group
                .remove_members(&a.p, a.device.signer(), &[leaf.index])
                .unwrap();
            group.merge_pending_commit(&a.p).unwrap();
        }
    }
}

// ---- A member was offline when somebody was added, and the package has expired since ----

/// The state of the group as every member must compute it.
fn group_state(p: &Provider, id: &[u8]) -> Vec<u8> {
    let group = MlsGroup::load(p.storage(), &GroupId::from_slice(id)).unwrap();
    group.unwrap().epoch_authenticator().as_slice().to_vec()
}

fn an_offline_member_catches_up_in_a_space(restarted: bool) {
    let (mut a, mut online, mut late) = (client(), client(), client());
    let (mut c, mut d, mut e) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut online, &mut late, &mut c, &mut d, &mut e]);
    let kp = online.device.key_package(&online.p).unwrap();
    let sent = invite(&a, &mut space, &online, &mut dir, kp);
    let mut at_online = join(&online, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    let kp = late.device.key_package(&late.p).unwrap();
    let sent = invite(&a, &mut space, &late, &mut dir, kp);
    let mut at_late = join(&late, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    at_online
        .process(&online.p, &sent.commit, &mut dir, sample(T))
        .unwrap();

    // Make all the packages first, so that they expire together.
    let packages = [&c, &d, &e].map(|who| short_lived(&who.device, &who.p));
    let mut missed = Vec::new();
    for (who, kp) in [&c, &d, &e].into_iter().zip(packages) {
        missed.push(invite(&a, &mut space, who, &mut dir, kp).commit);
        let update = space.self_update(&a.p, &a.device, &mut dir, sample(T));
        missed.push(update.unwrap().commit);
    }
    for commit in &missed {
        at_online
            .process(&online.p, commit, &mut dir, sample(T))
            .unwrap();
    }
    wait_for_expiry();
    if restarted {
        restart(&mut late, Some(&mut at_late));
    }
    for (step, commit) in missed.iter().enumerate() {
        let result = at_late.process(&late.p, commit, &mut dir, sample(T));
        assert_eq!(result.map(|_| ()), Ok(()), "missed commit {step}");
        if restarted {
            restart(&mut late, Some(&mut at_late));
        }
    }
    assert_eq!(at_late.epoch_authenticator(), space.epoch_authenticator());
    assert_eq!(
        at_late.epoch_authenticator(),
        at_online.epoch_authenticator()
    );
    assert!(follows(&a, &mut space, &late, &mut at_late, &mut dir));
    assert!(follows(&late, &mut at_late, &a, &mut space, &mut dir));
}

#[test]
fn an_offline_member_follows_commits_that_added_people_whose_packages_expired() {
    an_offline_member_catches_up_in_a_space(false);
}

#[test]
fn an_offline_member_follows_commits_that_added_people_whose_packages_expired_after_a_restart() {
    an_offline_member_catches_up_in_a_space(true);
}

fn an_offline_own_device_catches_up(restarted: bool) {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut online = a.add_own_device(&mut server, sample(T));
    let mut late = a.add_own_device(&mut server, sample(T));
    for _ in 0..2 {
        a.try_add_own_device_with(&mut server, sample(T), |d, p| Ok(short_lived(d, p)))
            .unwrap();
    }
    online.sync(&mut server, sample(T)).unwrap();
    wait_for_expiry();
    if restarted {
        restart(&mut late, None);
    }
    assert_eq!(late.sync(&mut server, sample(T)).map(|_| ()), Ok(()));
    let id = a.account.id().0;
    assert_eq!(group_state(&late.p, &id), group_state(&a.p, &id));
    assert_eq!(group_state(&late.p, &id), group_state(&online.p, &id));
    // The device is a full member again: it can add a device that the others accept.
    late.add_own_device(&mut server, sample(T));
    a.sync(&mut server, sample(T)).unwrap();
    assert_eq!(group_state(&late.p, &id), group_state(&a.p, &id));
}

#[test]
fn an_offline_own_device_follows_commits_that_added_devices_whose_packages_expired() {
    an_offline_own_device_catches_up(false);
}

#[test]
fn an_offline_own_device_follows_commits_that_added_devices_whose_packages_expired_after_a_restart()
{
    an_offline_own_device_catches_up(true);
}

/// An own device is not added with an expired package either.
#[test]
fn an_own_device_with_an_expired_package_is_refused() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let before = a.account.epoch();
    let added = a.try_add_own_device_with(&mut server, sample(T), |d, p| {
        let kp = short_lived(d, p);
        wait_for_expiry();
        Ok(kp)
    });
    assert_eq!(added.map(|_| ()), Err(CoreError::PairingCodeMismatch));
    assert_eq!(a.account.epoch(), before);
}

/// The commit of a member that ignores the sender's duty to check the lifetime.
fn careless_add(by: &TestClient, space: &Space, kp: KeyPackage) -> (Vec<u8>, Vec<u8>) {
    let id = GroupId::from_slice(&space.id().0);
    let mut group = MlsGroup::load(by.p.storage(), &id).unwrap().unwrap();
    let bundle = group
        .commit_builder()
        .propose_adds([kp])
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .load_psks(by.p.storage())
        .unwrap()
        .build(by.p.rand(), by.p.crypto(), by.device.signer(), |_| true)
        .unwrap()
        .stage_commit(&by.p)
        .unwrap();
    group.clear_pending_commit(by.p.storage()).unwrap();
    let welcome = bundle.to_welcome_msg().unwrap();
    (
        bundle.commit().tls_serialize_detached().unwrap(),
        welcome.tls_serialize_detached().unwrap(),
    )
}

/// A dishonest member adds people with packages that expired before the commit. The others
/// cannot know when the commit was made, so they accept it, whenever they process it. The
/// roster still refuses a key that it does not list, and the invited device does not join.
#[test]
fn a_commit_with_an_already_expired_package_is_judged_by_the_roster_only() {
    let (mut a, mut b, mut c) = (client(), client(), client());
    let mut space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
    let mut dir = directory([&mut a, &mut b, &mut c]);
    let kp = b.device.key_package(&b.p).unwrap();
    let sent = invite(&a, &mut space, &b, &mut dir, kp);
    let mut at_b = join(&b, sent.welcome.as_ref().unwrap(), &mut dir).unwrap();
    let listed = short_lived(&c.device, &c.p);
    let stranger = Device::generate(&c.p, c.device.account).unwrap();
    let unlisted = short_lived(&stranger, &c.p);
    wait_for_expiry();

    let (commit, _) = careless_add(&a, &space, unlisted);
    let refused = at_b.process(&b.p, &commit, &mut dir, sample(T));
    assert_eq!(
        refused.map(|_| ()),
        Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    let (commit, welcome) = careless_add(&a, &space, listed);
    let accepted = at_b.process(&b.p, &commit, &mut dir, sample(T));
    assert_eq!(accepted.map(|_| ()), Ok(()));
    assert!(join(&c, &welcome, &mut dir).is_err());
    // The silent leaf can be removed like any other.
    let version = b.account.author_ref().roster_version;
    at_b.remove_person(&b.p, &b.device, version, c.device.account)
        .unwrap();
}
