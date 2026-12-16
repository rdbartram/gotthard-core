use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, PairingOffer},
    decode_exact,
    device::Device,
    roster::{RecoverySignerKind, RosterView, SignedRoster, SignerKind},
    AccountId, AdmissionReason, CoreError,
};
use gotthard_testkit::sample;
use gotthard_testkit::{DeliveryServer, HonestServer, TestClient};
use openmls::prelude::{MlsMessageIn, WireFormat};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const T: u64 = 100_000;
fn history(s: &mut HonestServer, id: AccountId) -> Vec<SignedRoster> {
    s.rosters(id)
        .iter()
        .map(|r| decode_exact(r).unwrap())
        .collect()
}

#[test]
fn first_device_creates_account_and_genesis_roster() {
    let mut s = HonestServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let r = a.account.roster().effective(sample(T));
    assert_eq!(r.version, 0);
    assert_eq!(r.devices.len(), 1);
    assert_eq!(r.devices[0].device, a.device.id);
    let signer = &r.recovery_signers[0];
    assert_eq!(signer.kind, RecoverySignerKind::UserRecovery);
    let key = code.bind(&signer.signature_key, a.p.crypto()).unwrap();
    assert_eq!(key.public(), signer.signature_key);
    assert_eq!(
        code.seal_keypair(a.device.account, a.p.crypto())
            .unwrap()
            .public,
        r.recovery_seal_key
    );
    assert_eq!(history(&mut s, a.device.account)[0].roster, *r);
}

#[test]
fn second_device_joins_after_code_confirmation() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    assert_eq!(a.account.id(), b.account.id());
    assert_eq!(a.account.epoch(), b.account.epoch());
    let r = a.account.roster().effective(sample(T + 1));
    assert_eq!(r.version, 1);
    assert_eq!(r.devices[1].added_at, T + 1);
    assert_eq!(b.account.roster().effective(sample(T + 1)), r);
}

#[test]
fn wrong_pairing_secret_rejected() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let kp = b.key_package(&p).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let mut wire = offer.to_bytes();
    assert_eq!(wire.len(), 96);
    assert!(PairingOffer::from_bytes(&wire[..95]).is_err());
    wire[95] ^= 1;
    let wrong = PairingOffer::from_bytes(&wire).unwrap();
    let bad = seal_key_package(&p, &wrong, &kp).unwrap();
    let epoch = a.account.epoch();
    let before = a.account.roster().effective(sample(T)).clone();
    assert!(matches!(
        a.account.approve_device(&a.p, &offer, &bad, sample(T)),
        Err(CoreError::PairingCodeMismatch)
    ));
    assert_eq!(a.account.epoch(), epoch);
    assert_eq!(a.account.roster().effective(sample(T)), &before);
    let good = seal_key_package(&p, &offer, &kp).unwrap();
    let approval = a
        .account
        .approve_device(&a.p, &offer, &good, sample(T))
        .unwrap();
    assert_eq!(approval.roster.roster.version, 1);
    assert_eq!(a.account.epoch(), epoch + 1);
}

#[test]
fn server_substituted_key_package_rejected() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let attacker = Device::generate(&p, a.device.account).unwrap();
    let attacker_offer = a.account.start_pairing(&a.p).unwrap();
    let fake = seal_key_package(&p, &attacker_offer, &attacker.key_package(&p).unwrap()).unwrap();
    s.publish_key_package(attacker.id, fake);
    let substituted = s.claim_key_package(attacker.id).unwrap();
    let epoch = a.account.epoch();
    assert!(matches!(
        a.account
            .approve_device(&a.p, &offer, &substituted, sample(T)),
        Err(CoreError::PairingCodeMismatch)
    ));
    assert_eq!(a.account.epoch(), epoch);
    assert_eq!(a.account.roster().effective(sample(T)).version, 0);
}

#[test]
fn device_from_other_account_rejected() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, AccountId::random(p.rand()).unwrap()).unwrap();
    let kp = b.key_package(&p).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &kp).unwrap();
    assert!(matches!(
        a.account.approve_device(&a.p, &offer, &sealed, sample(T)),
        Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount))
    ));
}

#[test]
fn account_group_id_is_random() {
    let mut s = HonestServer::default();
    let (a, _) = TestClient::first_device(&mut s, sample(T));
    let (b, _) = TestClient::first_device(&mut s, sample(T));
    assert_ne!(a.account.id(), b.account.id());
    for client in [a, b] {
        assert_ne!(client.account.id().0, client.device.account.0);
    }
}

#[test]
fn account_commits_are_private_messages() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let _b = a.add_own_device(&mut s, sample(T + 1));
    let _c = a.add_own_device(&mut s, sample(T + 2));
    let commits = s.fetch(a.account.id().0, 0);
    assert_eq!(commits.len(), 2);
    for (_, msg) in commits {
        assert_eq!(
            decode_exact::<MlsMessageIn>(&msg).unwrap().wire_format(),
            WireFormat::PrivateMessage
        );
    }
}

#[test]
fn from_history_accepts_settled_removal_and_rejects_tampering() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let b = a.add_own_device(&mut s, sample(T + 1));
    let c = a.add_own_device(&mut s, sample(T + 2));
    let mut chain = history(&mut s, a.device.account);
    let tip = chain.last().unwrap();
    let mut r = tip.roster.clone();
    r.version += 1;
    r.prev = tip.hash(a.p.crypto()).unwrap();
    r.removals = removal_fixture::empty_index_drops(&r, |e| e.device == b.device.id, a.p.crypto());
    r.devices.retain(|e| e.device != b.device.id);
    chain.push(r.sign(a.device.signer(), SignerKind::Device).unwrap());
    let now = T + 200_000;
    assert!(RosterView::from_chain(&chain, sample(now), a.p.crypto()).is_err());
    let mut v = RosterView::from_history(&chain, sample(now), a.p.crypto()).unwrap();
    assert!(!v.contains_key(b.device.public_key(), sample(now)));
    for id in [a.device.id, c.device.id] {
        assert!(v.in_cool_off(id, sample(now + 86399)));
        assert!(!v.in_cool_off(id, sample(now + 86400)));
    }
    chain[1].roster.prev[0] ^= 1;
    assert!(RosterView::from_history(&chain, sample(now), a.p.crypto()).is_err());
}

#[test]
fn process_maps_add_and_sync_does_not_replay() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    let c = a.add_own_device(&mut s, sample(T + 2));
    let next = history(&mut s, a.device.account).pop().unwrap();
    b.account
        .roster()
        .apply(next, sample(T + 2), b.p.crypto())
        .unwrap();
    let (_, msg) = s.fetch(a.account.id().0, 1).pop().unwrap();
    assert_eq!(
        b.account.process(&b.p, &msg, sample(T + 2)).unwrap(),
        vec![AccountEvent::DeviceAdded(c.device.id)]
    );
    assert_eq!(a.account.epoch(), b.account.epoch());
    assert!(a.sync(&mut s, sample(T + 2)).unwrap().is_empty());
}

#[test]
fn real_removal_then_paired_welcome_uses_settled_history() {
    use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup};
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    let c = a.add_own_device(&mut s, sample(T + 2));
    assert_eq!(b.sync(&mut s, sample(T + 2)).unwrap(), ["DeviceAdded"]);
    assert!(b.sync(&mut s, sample(T + 3)).unwrap().is_empty());
    // Drive the sender with OpenMLS directly. Task 8 exposes receive-side removals.
    let mut sender = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&a.account.id().0))
        .unwrap()
        .unwrap();
    let removed = sender
        .members()
        .find(|m| m.signature_key == c.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = sender
        .remove_members(&a.p, a.device.signer(), &[removed])
        .unwrap();
    let now = T + 100_000;
    let tip = history(&mut s, a.device.account).pop().unwrap();
    let mut next = tip.roster.clone();
    next.prev = tip.hash(a.p.crypto()).unwrap();
    next.version += 1;
    next.removals =
        removal_fixture::empty_index_drops(&next, |e| e.device == c.device.id, a.p.crypto());
    next.devices.retain(|d| d.device != c.device.id);
    let signed = next.sign(a.device.signer(), SignerKind::Device).unwrap();
    b.account
        .roster()
        .apply(signed.clone(), sample(now), b.p.crypto())
        .unwrap();
    s.publish_roster(a.device.account, signed.tls_serialize_detached().unwrap())
        .unwrap();
    s.post(a.account.id().0, commit.tls_serialize_detached().unwrap());
    assert_eq!(
        b.account
            .process(&b.p, &commit.tls_serialize_detached().unwrap(), sample(now))
            .unwrap(),
        vec![AccountEvent::DeviceRemoved(c.device.id)]
    );
    let mut d = b.add_own_device(&mut s, sample(now + 1));
    assert_eq!(d.account.epoch(), b.account.epoch());
    let roster = d.account.roster();
    assert!(!roster.contains_key(c.device.public_key(), sample(now + 1)));
    assert!(roster.in_cool_off(a.device.id, sample(now + 1)));
    assert_eq!(roster.effective(sample(now + 1)).version, 4);
}

#[test]
fn join_rejects_signed_history_with_wrong_leaf_identity() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let kp = b.key_package(&p).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &kp).unwrap();
    let approval = a
        .account
        .approve_device(&a.p, &offer, &sealed, sample(T + 1))
        .unwrap();
    let mut chain = history(&mut s, a.device.account);
    let mut wrong = approval.roster.roster;
    wrong.devices[0].device.0[0] ^= 1;
    chain.push(wrong.sign(a.device.signer(), SignerKind::Device).unwrap());
    assert!(matches!(
        Account::join(
            &p,
            &b,
            &offer,
            &approval.welcome,
            &chain,
            &approval.confirmation,
            sample(T + 1)
        ),
        Err(CoreError::AdmissionDenied(
            AdmissionReason::PairingConfirmation
        ))
    ));
}

#[test]
fn from_history_checks_each_signature_role_and_version() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let b = a.add_own_device(&mut s, sample(T + 1));
    let good = history(&mut s, a.device.account);
    let mut skipped = good[1].roster.clone();
    skipped.version = 3;
    let mut tampered = good[1].clone();
    tampered.signature[0] ^= 1;
    for bad in [
        skipped.sign(a.device.signer(), SignerKind::Device).unwrap(),
        tampered,
        good[1]
            .roster
            .clone()
            .sign(b.device.signer(), SignerKind::Device)
            .unwrap(),
        good[1]
            .roster
            .clone()
            .sign(a.device.signer(), SignerKind::Recovery)
            .unwrap(),
    ] {
        assert!(
            RosterView::from_history(&[good[0].clone(), bad], sample(T + 2), a.p.crypto()).is_err()
        );
    }
}

#[test]
fn server_queues_are_isolated_and_one_shot() {
    let mut s = HonestServer::default();
    let id = gotthard_core::DeviceId([1; 16]);
    s.publish_key_package(id, vec![1]);
    s.publish_key_package(id, vec![2]);
    s.send_welcome(id, vec![3]);
    s.put_blob(vec![4, 0], vec![5]);
    s.put_blob(vec![6], vec![7]);
    assert!(s.all_stored_bytes().contains(&vec![3]));
    assert_eq!(s.claim_key_package(id), Some(vec![1]));
    assert_eq!(s.claim_key_package(id), Some(vec![2]));
    assert_eq!(s.claim_key_package(id), None);
    assert_eq!(s.take_welcomes(id), vec![vec![3]]);
    assert!(s.take_welcomes(id).is_empty());
    assert_eq!(s.list_blobs(&[4]), vec![vec![4, 0]]);
    assert_eq!(s.get_blob(&[4, 0]), Some(vec![5]));
    assert_eq!(s.post([1; 32], vec![8]), 1);
    assert!(s.fetch([2; 32], 0).is_empty());
    assert!(s.fetch([1; 32], 1).is_empty());
}

#[test]
fn commit_cannot_admit_an_unlisted_device() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    let epoch = b.account.epoch();
    let c = a.add_own_device(&mut s, sample(T + 2));
    let (_, msg) = s.fetch(a.account.id().0, 1).pop().unwrap();
    let before = b.account.snapshot(Vec::new()).unwrap();
    let storage = b.p.storage().values.read().unwrap().clone();
    let mut events = gotthard_core::VecSink::default();
    assert!(matches!(
        b.account
            .process_with_events(&b.p, &msg, sample(T + 2), &mut events),
        Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    ));
    assert!(events.0.is_empty());
    assert!(before.sections == b.account.snapshot(Vec::new()).unwrap().sections);
    assert!(storage == *b.p.storage().values.read().unwrap());
    assert_eq!(b.account.epoch(), epoch);
    assert!(!b
        .account
        .roster()
        .contains_key(c.device.public_key(), sample(T + 2)));

    // Delivery may legitimately precede the signed roster by one message.
    let next = history(&mut s, a.device.account).pop().unwrap();
    b.account
        .roster()
        .apply(next, sample(T + 3), b.p.crypto())
        .unwrap();
    assert_eq!(
        b.account.process(&b.p, &msg, sample(T + 3)).unwrap(),
        vec![AccountEvent::DeviceAdded(c.device.id)]
    );
    assert_eq!(b.account.epoch(), a.account.epoch());
}

#[test]
fn honest_sync_applies_multiple_commits_in_order() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    let _c = a.add_own_device(&mut s, sample(T + 2));
    let _d = a.add_own_device(&mut s, sample(T + 3));
    assert_eq!(
        b.sync(&mut s, sample(T + 4)).unwrap(),
        ["DeviceAdded", "DeviceAdded"]
    );
    assert_eq!(a.account.epoch(), b.account.epoch());
    assert_eq!(
        a.account.roster().effective(sample(T + 4)),
        b.account.roster().effective(sample(T + 4))
    );
    assert!(b.sync(&mut s, sample(T + 5)).unwrap().is_empty());
}

#[test]
fn create_binds_generated_user_and_tenant_material() {
    use gotthard_core::{generate_recovery_key, roster::RecoverySigner};
    let p = Provider::new().unwrap();
    let id = AccountId::random(p.rand()).unwrap();
    let device = Device::generate(&p, id).unwrap();
    let (user, pk) = generate_recovery_key(&p).unwrap();
    let (tenant, tenant_pk) = generate_recovery_key(&p).unwrap();
    let seal = user.seal_keypair(id, p.crypto()).unwrap().public;
    let tenant_seal = tenant.seal_keypair(id, p.crypto()).unwrap().public;
    let signer = RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: tenant_pk,
        threshold: 1,
        tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: gotthard_core::roster::TenantAccountAccess::Delayed,
            history: gotthard_core::roster::TenantHistoryRelease::AfterDelay,
        }),
    };
    let (_, first) = Account::create(
        &p,
        &device,
        pk.clone(),
        seal.clone(),
        Some((signer.clone(), tenant_seal.clone())),
        sample(T),
    )
    .unwrap();
    assert_eq!(first.roster.recovery_signers[0].signature_key, pk);
    assert_eq!(first.roster.recovery_signers[1], signer);
    assert_eq!(first.roster.recovery_seal_key, seal);
    assert_eq!(first.roster.tenant_seal_key, Some(tenant_seal));
}

#[test]
fn server_fake_account_chain_and_welcome_rejected() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let id = a.device.account;
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, id).unwrap();
    let kp = b.key_package(&p).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let honest = a
        .account
        .approve_device(
            &a.p,
            &offer,
            &seal_key_package(&p, &offer, &kp).unwrap(),
            sample(T + 1),
        )
        .unwrap();

    // Give the adversary even the plaintext public package. Build a real second
    // group, with a self-signed genesis for the victim's account and a valid v1.
    let evil = Provider::new().unwrap();
    let attacker = Device::generate(&evil, id).unwrap();
    let (code, pk) = gotthard_core::generate_recovery_key(&evil).unwrap();
    let (mut fake, genesis) = Account::create(
        &evil,
        &attacker,
        pk,
        code.seal_keypair(id, evil.crypto()).unwrap().public,
        None,
        sample(T),
    )
    .unwrap();
    let other = fake.start_pairing(&evil).unwrap();
    let forged = fake
        .approve_device(
            &evil,
            &other,
            &seal_key_package(&evil, &other, &kp).unwrap(),
            sample(T + 1),
        )
        .unwrap();
    let chain = [genesis, forged.roster];
    RosterView::from_history(&chain, sample(T + 1), p.crypto()).unwrap();
    for confirmation in [&forged.confirmation, &honest.confirmation] {
        assert!(matches!(
            Account::join(
                &p,
                &b,
                &offer,
                &forged.welcome,
                &chain,
                confirmation,
                sample(T + 1)
            ),
            Err(CoreError::AdmissionDenied(
                AdmissionReason::PairingConfirmation
            ))
        ));
    }
    // The fraudulent group and Welcome really do match under the attacker's offer.
    let joined = Account::join(
        &p,
        &b,
        &other,
        &forged.welcome,
        &chain,
        &forged.confirmation,
        sample(T + 1),
    )
    .unwrap();
    assert_eq!(joined.id(), fake.id());
}

#[test]
fn replayed_confirmation_for_other_request_rejected() {
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &b.key_package(&p).unwrap()).unwrap();
    let approval = a
        .account
        .approve_device(&a.p, &offer, &sealed, sample(T + 1))
        .unwrap();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    let mut bytes = offer.to_bytes();
    bytes[32] ^= 1;
    let other = PairingOffer::from_bytes(&bytes).unwrap();
    let mut corrupt = approval.welcome.clone();
    corrupt[0] ^= 1;
    for (request, welcome, confirmation) in [
        (&other, &approval.welcome, &approval.confirmation),
        (&offer, &corrupt, &approval.confirmation),
        (&offer, &approval.welcome, &sealed),
    ] {
        assert!(matches!(
            Account::join(
                &p,
                &b,
                request,
                welcome,
                &chain,
                confirmation,
                sample(T + 1)
            ),
            Err(CoreError::AdmissionDenied(
                AdmissionReason::PairingConfirmation
            ))
        ));
    }
    Account::join(
        &p,
        &b,
        &offer,
        &approval.welcome,
        &chain,
        &approval.confirmation,
        sample(T + 1),
    )
    .unwrap();
}

#[test]
fn confirmation_nonce_failure_clears_pending_commit_for_retry() {
    use openmls_traits::random::OpenMlsRand;
    use std::cell::Cell;
    struct FailNonce<'a>(&'a Provider, Cell<bool>);
    impl OpenMlsProvider for FailNonce<'_> {
        type CryptoProvider = <Provider as OpenMlsProvider>::CryptoProvider;
        type StorageProvider = <Provider as OpenMlsProvider>::StorageProvider;
        type RandProvider = Self;
        fn crypto(&self) -> &Self::CryptoProvider {
            self.0.crypto()
        }
        fn storage(&self) -> &Self::StorageProvider {
            self.0.storage()
        }
        fn rand(&self) -> &Self {
            self
        }
    }
    impl OpenMlsRand for FailNonce<'_> {
        type Error = std::io::Error;
        fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
            self.0.rand().random_array().map_err(std::io::Error::other)
        }
        fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
            if len == gotthard_core::GOTTHARD_SUITE.aead_nonce_length() {
                self.1.set(true);
                return Err(std::io::Error::other("injected nonce failure"));
            }
            self.0.rand().random_vec(len).map_err(std::io::Error::other)
        }
    }
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &b.key_package(&p).unwrap()).unwrap();
    let failing = FailNonce(&a.p, Cell::new(false));
    let epoch = a.account.epoch();
    assert!(a
        .account
        .approve_device(&failing, &offer, &sealed, sample(T))
        .is_err());
    assert!(failing.1.get());
    assert_eq!(a.account.epoch(), epoch);
    assert_eq!(a.account.roster().effective(sample(T)).version, 0);
    let approval = a
        .account
        .approve_device(&a.p, &offer, &sealed, sample(T))
        .unwrap();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    Account::join(
        &p,
        &b,
        &offer,
        &approval.welcome,
        &chain,
        &approval.confirmation,
        sample(T),
    )
    .unwrap();
}

#[test]
fn process_reports_each_add_in_a_single_commit() {
    use gotthard_core::roster::RosterEntry;
    use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup};
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T + 1));
    let mut sender = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&a.account.id().0))
        .unwrap()
        .unwrap();
    let p = Provider::new().unwrap();
    let c = Device::generate(&p, a.device.account).unwrap();
    let d = Device::generate(&p, a.device.account).unwrap();
    let (commit, _, _) = sender
        .add_members(
            &a.p,
            a.device.signer(),
            &[c.key_package(&p).unwrap(), d.key_package(&p).unwrap()],
        )
        .unwrap();
    let tip = history(&mut s, a.device.account).pop().unwrap();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(a.p.crypto()).unwrap();
    for device in [&c, &d] {
        next.devices.push(RosterEntry {
            device: device.id,
            signature_key: device.public_key().to_vec(),
            added_at: T + 2,
        });
    }
    b.account
        .roster()
        .apply(
            next.sign(a.device.signer(), SignerKind::Device).unwrap(),
            sample(T + 2),
            b.p.crypto(),
        )
        .unwrap();
    let events = b
        .account
        .process(
            &b.p,
            &commit.tls_serialize_detached().unwrap(),
            sample(T + 2),
        )
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.contains(&AccountEvent::DeviceAdded(c.id)));
    assert!(events.contains(&AccountEvent::DeviceAdded(d.id)));
}

#[test]
fn confirmation_transcript_and_group_id_are_checked_independently() {
    use gotthard_core::{GOTTHARD_SUITE as suite, PROTOCOL_VERSION};
    use openmls::prelude::{
        tls_codec::{Serialize, VLByteSlice},
        OpenMlsCrypto, OpenMlsRand,
    };
    let mut s = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut s, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let kp = b.key_package(&p).unwrap();
    let sealed = seal_key_package(&p, &offer, &kp).unwrap();
    assert_ne!(sealed, seal_key_package(&p, &offer, &kp).unwrap());
    let approval = a
        .account
        .approve_device(&a.p, &offer, &sealed, sample(T))
        .unwrap();
    let chain: Vec<_> = a.account.roster().history().cloned().collect();
    let bytes = offer.to_bytes();
    let mut domain = VLByteSlice(b"gotthard/v1/pairing-code")
        .tls_serialize_detached()
        .unwrap();
    domain.extend(PROTOCOL_VERSION.to_be_bytes());
    let mut info = domain.clone();
    info.extend(&bytes[..64]);
    let key = p
        .crypto()
        .hkdf_expand(
            suite.hash_algorithm(),
            &bytes[64..],
            &info,
            suite.aead_key_length(),
        )
        .unwrap();
    let mut aad = PROTOCOL_VERSION.to_be_bytes().to_vec();
    aad.extend(&bytes[..64]);
    aad.push(1);
    let (nonce, ct) = sealed.split_at(suite.aead_nonce_length());
    let plaintext = p
        .crypto()
        .aead_decrypt(suite.aead_algorithm(), key.as_slice(), ct, nonce, &aad)
        .unwrap();
    assert_eq!(plaintext, kp.tls_serialize_detached().unwrap());
    let (nonce, ct) = approval.confirmation.split_at(suite.aead_nonce_length());
    assert!(p
        .crypto()
        .aead_decrypt(suite.aead_algorithm(), key.as_slice(), ct, nonce, &aad)
        .is_err());
    *aad.last_mut().unwrap() = 2;
    let mut binding = p
        .crypto()
        .aead_decrypt(suite.aead_algorithm(), key.as_slice(), ct, nonce, &aad)
        .unwrap();
    assert_eq!(binding.len(), 96);
    assert_eq!(&binding[..32], approval.roster.hash(p.crypto()).unwrap());
    assert_eq!(&binding[32..64], a.account.id().0);
    domain.extend(
        VLByteSlice(&approval.welcome)
            .tls_serialize_detached()
            .unwrap(),
    );
    assert_eq!(
        &binding[64..],
        p.crypto().hash(suite.hash_algorithm(), &domain).unwrap()
    );
    binding[32] ^= 1;
    let mut altered = p.rand().random_vec(suite.aead_nonce_length()).unwrap();
    let ciphertext = p
        .crypto()
        .aead_encrypt(
            suite.aead_algorithm(),
            key.as_slice(),
            &binding,
            &altered,
            &aad,
        )
        .unwrap();
    altered.extend(ciphertext);
    assert!(matches!(
        Account::join(
            &p,
            &b,
            &offer,
            &approval.welcome,
            &chain,
            &altered,
            sample(T + 1)
        ),
        Err(CoreError::AdmissionDenied(
            AdmissionReason::PairingConfirmation
        ))
    ));
}

#[test]
fn successful_pairing_consumes_offer_even_after_serialization() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let c = Device::generate(&p, a.device.account).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let copy = PairingOffer::from_bytes(&offer.to_bytes()).unwrap();
    let first = seal_key_package(&p, &offer, &b.key_package(&p).unwrap()).unwrap();
    a.account
        .approve_device(&a.p, &offer, &first, sample(T))
        .unwrap();
    let epoch = a.account.epoch();
    let before = a.account.roster().effective(sample(T)).clone();
    let another = c.key_package(&p).unwrap();
    let second = seal_key_package(&p, &copy, &another).unwrap();
    for used in [&offer, &copy] {
        assert!(matches!(
            a.account.approve_device(&a.p, used, &second, sample(T + 1)),
            Err(CoreError::PairingCodeMismatch)
        ));
        assert_eq!(a.account.epoch(), epoch);
        assert_eq!(a.account.roster().effective(sample(T + 1)), &before);
    }
    let fresh = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &fresh, &another).unwrap();
    a.account
        .approve_device(&a.p, &fresh, &sealed, sample(T + 2))
        .unwrap();
}

#[test]
fn pairing_mismatch_leaves_offer_available_for_retry() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let p = Provider::new().unwrap();
    let b = Device::generate(&p, a.device.account).unwrap();
    let offer = a.account.start_pairing(&a.p).unwrap();
    let sealed = seal_key_package(&p, &offer, &b.key_package(&p).unwrap()).unwrap();
    let mut damaged = sealed.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(matches!(
        a.account.approve_device(&a.p, &offer, &damaged, sample(T)),
        Err(CoreError::PairingCodeMismatch)
    ));
    a.account
        .approve_device(&a.p, &offer, &sealed, sample(T + 1))
        .unwrap();
    assert!(a
        .account
        .roster()
        .contains_key(b.public_key(), sample(T + 1)));
}

#[test]
fn joining_client_uses_delivery_cursor_independent_of_epoch() {
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    // Earlier queue traffic makes delivery sequence numbers differ from MLS epochs.
    server.post(a.account.id().0, vec![0]);
    let mut b = a.add_own_device(&mut server, sample(T + 1));
    assert!(b.sync(&mut server, sample(T + 1)).unwrap().is_empty());
    let _c = a.add_own_device(&mut server, sample(T + 2));
    assert_eq!(b.sync(&mut server, sample(T + 2)).unwrap(), ["DeviceAdded"]);
}

#[test]
fn honest_self_update_across_expiry_maturity() {
    use gotthard_core::{roster::RECOVERY_DELAY_SECS, VecSink, DEVICE_EXPIRY_SECS};
    let mut server = HonestServer::default();
    let (mut a, _) = TestClient::first_device(&mut server, sample(T));
    let mut b = a.add_own_device(&mut server, sample(T + 1));
    let c = a.add_own_device(&mut server, sample(T + 2));
    b.sync(&mut server, sample(T + 2)).unwrap();
    let start = T + 2 + DEVICE_EXPIRY_SECS;
    let expiry = a
        .account
        .propose_expiry(&a.p, c.device.id, sample(start), &mut VecSink::default())
        .unwrap();
    b.account
        .roster()
        .apply(expiry, sample(start + 30), b.p.crypto())
        .unwrap();

    let now = sample(start + RECOVERY_DELAY_SECS);
    assert!(!a.account.roster().contains_key(c.device.public_key(), now));
    assert!(b.account.roster().contains_key(c.device.public_key(), now));
    let snapshot = a.account.snapshot(Vec::new()).unwrap();
    let mut keys = gotthard_testkit::InMemoryKeyStore::new().unwrap();
    let mut store = gotthard_core::store::StateStore::new(&mut keys, a.device.id);
    let bytes = store.seal(None, &snapshot, &a.p).unwrap();
    let restored = store
        .open(&bytes, a.p.crypto(), &mut VecSink::default())
        .unwrap();
    a.account = Account::from_restored(&a.p, &a.device, a.account.id(), restored).unwrap();
    let update = b.account.self_update(&b.p, now).unwrap();
    a.account.process(&a.p, &update.commit, now).unwrap();
    assert_eq!(a.account.epoch(), b.account.epoch());
    assert!(!a.account.roster().contains_key(c.device.public_key(), now));
}

#[test]
fn tenant_seal_is_sealed_to_the_tenant_key_with_its_own_share() {
    use gotthard_core::{
        generate_recovery_key,
        recovery::{open_history_seal_with_keypair, open_immediate_seal_with_keypair},
        roster::RecoverySigner,
    };
    let p = Provider::new().unwrap();
    let id = AccountId::random(p.rand()).unwrap();
    let device = Device::generate(&p, id).unwrap();
    let (user, pk) = generate_recovery_key(&p).unwrap();
    let (tenant, tenant_pk) = generate_recovery_key(&p).unwrap();
    let user_kp = user.seal_keypair(id, p.crypto()).unwrap();
    let tenant_kp = tenant.seal_keypair(id, p.crypto()).unwrap();
    let signer = RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: tenant_pk,
        threshold: 1,
        tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: gotthard_core::roster::TenantAccountAccess::Immediate,
            history: gotthard_core::roster::TenantHistoryRelease::TwoAdminsImmediate,
        }),
    };
    let (account, _) = Account::create(
        &p,
        &device,
        pk.clone(),
        user_kp.public.clone(),
        Some((signer, tenant_kp.public.clone())),
        sample(T),
    )
    .unwrap();
    account
        .seal_item(
            account.current_history_key().unwrap(),
            gotthard_core::ItemId([7; 16]),
            1,
            gotthard_core::item::ContentType::Mail,
            b"pre-loss",
            &p,
        )
        .unwrap();
    let manifest = account.removal_manifest(id, device.id, p.crypto()).unwrap();
    let user_seals = account.seal_recovery(&p).unwrap();
    let tenant_seals = account.seal_tenant_recovery(&p).unwrap().unwrap();
    assert_ne!(user_seals.escrow.share, tenant_seals.escrow.share);
    assert_eq!(
        user_seals.escrow.account_epoch,
        tenant_seals.escrow.account_epoch
    );
    // Only the tenant key opens the tenant seal.
    assert!(
        open_immediate_seal_with_keypair(&user_kp, &tenant_seals.immediate, id, p.crypto())
            .is_err()
    );
    let immediate =
        open_immediate_seal_with_keypair(&tenant_kp, &tenant_seals.immediate, id, p.crypto())
            .unwrap();
    assert!(open_history_seal_with_keypair(
        &tenant_kp,
        &user_seals.escrow.share,
        &tenant_seals.history,
        &immediate,
        id,
        p.crypto()
    )
    .is_err());
    let (_, roots) = open_history_seal_with_keypair(
        &tenant_kp,
        &tenant_seals.escrow.share,
        &tenant_seals.history,
        &immediate,
        id,
        p.crypto(),
    )
    .unwrap();
    assert_eq!(
        roots,
        vec![gotthard_core::recovery::IndexCommitment {
            device: device.id,
            root: manifest.root(),
            count: 1,
        }]
    );

    // No tenant recovery: no tenant seal.
    let (plain, _) =
        Account::create(&p, &device, pk, user_kp.public.clone(), None, sample(T)).unwrap();
    assert!(plain.seal_tenant_recovery(&p).unwrap().is_none());
}

#[path = "support/removals.rs"]
mod removal_fixture;
