//! Tests for deleting private keys of expired, unused MLS key packages
//! (`Device::prune_expired_key_packages` and `KEY_PACKAGE_DELETE_GRACE_SECS`).
use gotthard_core::{
    account::Account,
    decode_exact,
    device::Device,
    space::{Space, SpaceRule},
    store::StateStore,
    CoreError, VecSink, GOTTHARD_SUITE, KEY_PACKAGE_DELETE_GRACE_SECS,
};
use gotthard_testkit::{
    sample, snapshot_export, snapshot_inventory, DeliveryServer, HonestServer, InMemoryKeyStore,
    TestClient,
};
use openmls::prelude::{
    tls_codec::{DeserializeBytes, Serialize as _, VLBytes},
    KeyPackage, KeyPackageBundle, KeyPackageIn, KeyPackageRef, LeafNodeLifetimePolicy, Lifetime,
    MlsGroup, MlsGroupJoinConfig, OpenMlsProvider, ProtocolVersion, StagedWelcome,
    MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::storage::StorageProvider;
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

const T: u64 = 100_000;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn key_package_with_lifetime(device: &Device, p: &Provider, lifetime: Lifetime) -> KeyPackage {
    let usual = device.key_package(p).unwrap();
    let usual_ref = usual.hash_ref(p.crypto()).unwrap();
    // Delete the temporary helper package so it doesn't clutter storage.
    p.storage().delete_key_package(&usual_ref).unwrap();
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(usual.leaf_node().capabilities().clone())
        .key_package_lifetime(lifetime)
        .build(
            GOTTHARD_SUITE,
            p,
            device.signer(),
            device.credential_with_key(),
        )
        .unwrap();
    bundle.key_package().clone()
}

fn has_key_package(p: &Provider, hash_ref: &KeyPackageRef) -> bool {
    p.storage()
        .key_package::<KeyPackageRef, KeyPackageBundle>(hash_ref)
        .unwrap()
        .is_some()
}

fn import_provider(mut bytes: &[u8]) -> Provider {
    let p = Provider::default();
    let mut map = p.storage().values.write().unwrap();
    while !bytes.is_empty() {
        let (k, rem) = VLBytes::tls_deserialize_bytes(bytes).unwrap();
        let (v, rem) = VLBytes::tls_deserialize_bytes(rem).unwrap();
        bytes = rem;
        map.insert(k.into(), v.into());
    }
    drop(map);
    p
}

fn restart_client(client: &mut TestClient, space: Option<&mut Space>) {
    let live: Vec<&Space> = space.iter().map(|s| &**s).collect();
    let ids: Vec<_> = live.iter().map(|s| s.id()).collect();
    let snap = client
        .account
        .snapshot_with_spaces(snapshot_export(&client.p), &live)
        .unwrap();
    let mut ks = InMemoryKeyStore::new().unwrap();
    let sealed = StateStore::new(&mut ks, client.device.id)
        .seal_with_inventory(None, &snap, &client.p, snapshot_inventory)
        .unwrap();
    StateStore::new(&mut ks, client.device.id)
        .commit(1)
        .unwrap();
    let restored = StateStore::new(&mut ks, client.device.id)
        .open_with_inventory(
            &sealed,
            client.p.crypto(),
            &mut VecSink::default(),
            snapshot_inventory,
        )
        .unwrap();
    let p_re = import_provider(&restored.mls);
    let (acct_re, mut spaces_re) = Account::from_restored_with_spaces(
        &p_re,
        &client.device,
        client.account.id(),
        restored,
        &ids,
    )
    .unwrap();
    client.p = p_re;
    client.account = acct_re;
    if let Some(s) = space {
        *s = spaces_re.remove(&s.id()).unwrap();
    }
}

// Unused key packages are kept through `not_after` and through `not_after + grace - 1`,
// deleted at `not_after + grace`, absent from snapshots written after deletion, and
// reported as `absent` on subsequent calls.
#[test]
fn prune_deletes_only_after_expiry_plus_grace_and_removes_from_snapshot() {
    let mut server = HonestServer::default();
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    let now = unix_now();
    let exp = now + 3_600;
    let kp_old = key_package_with_lifetime(&bob.device, &bob.p, Lifetime::init(now - 60, exp));
    let kp_fresh = key_package_with_lifetime(
        &bob.device,
        &bob.p,
        Lifetime::init(now - 60, exp + 30 * 86_400),
    );
    let ref_old = kp_old.hash_ref(bob.p.crypto()).unwrap();
    let ref_fresh = kp_fresh.hash_ref(bob.p.crypto()).unwrap();

    // Before deletion, both survive a snapshot save and restart.
    restart_client(&mut bob, None);
    assert!(has_key_package(&bob.p, &ref_old));
    assert!(has_key_package(&bob.p, &ref_fresh));

    // At exact expiry and 1 second before grace ends: neither package is deleted.
    for t in [exp, exp + KEY_PACKAGE_DELETE_GRACE_SECS - 1] {
        let res = bob
            .device
            .prune_expired_key_packages(&bob.p, &[ref_old.clone(), ref_fresh.clone()], sample(t))
            .unwrap();
        assert!(res.deleted.is_empty(), "must not delete before grace ends");
        assert!(res.absent.is_empty());
        assert!(has_key_package(&bob.p, &ref_old));
        assert!(has_key_package(&bob.p, &ref_fresh));
    }

    // At `not_after + KEY_PACKAGE_DELETE_GRACE_SECS`: `kp_old` is deleted, `kp_fresh` stays.
    let at_delete = exp + KEY_PACKAGE_DELETE_GRACE_SECS;
    let res = bob
        .device
        .prune_expired_key_packages(
            &bob.p,
            &[ref_old.clone(), ref_fresh.clone()],
            sample(at_delete),
        )
        .unwrap();
    assert_eq!(res.deleted, vec![ref_old.clone()]);
    assert!(res.absent.is_empty());
    assert!(!has_key_package(&bob.p, &ref_old));
    assert!(has_key_package(&bob.p, &ref_fresh));

    // A snapshot saved after pruning no longer carries `kp_old`'s private keys after restart.
    restart_client(&mut bob, None);
    assert!(!has_key_package(&bob.p, &ref_old));
    assert!(has_key_package(&bob.p, &ref_fresh));

    // A second call reports `ref_old` as already absent and keeps `ref_fresh`.
    let res2 = bob
        .device
        .prune_expired_key_packages(
            &bob.p,
            &[ref_old.clone(), ref_fresh.clone()],
            sample(at_delete + 10),
        )
        .unwrap();
    assert!(res2.deleted.is_empty());
    assert_eq!(res2.absent, vec![ref_old]);
    assert!(has_key_package(&bob.p, &ref_fresh));
}

// Pruning never deletes keys of packages that already led to a space or account membership,
// and never touches the device's signature key.
#[test]
fn prune_never_breaks_joined_space_account_or_signature_key() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let mut bob_kp_acct_ref = None;
    let mut bob = alice
        .try_add_own_device_with(&mut server, sample(T + 10), |dev, p| {
            let kp = dev.key_package(p)?;
            bob_kp_acct_ref = Some(kp.hash_ref(p.crypto()).unwrap());
            Ok(kp)
        })
        .unwrap();
    let ref_acct = bob_kp_acct_ref.unwrap();

    // Alice invites Bob to a space using a separate key package `kp_space`.
    let mut dir = BTreeMap::from([(alice.device.account, alice.account.roster().clone())]);
    let mut sa = Space::create(
        &alice.p,
        &alice.device,
        SpaceRule::default(),
        sample(T + 20),
    )
    .unwrap();
    let kp_space = bob.device.key_package(&bob.p).unwrap();
    let ref_space = kp_space.hash_ref(bob.p.crypto()).unwrap();
    let ver = alice.account.author_ref().roster_version;
    let sync = sa
        .sync_person(
            &alice.p,
            &alice.device,
            ver,
            alice.account.roster(),
            vec![kp_space],
            sample(T + 20),
        )
        .unwrap()
        .unwrap();
    let mut sb = Space::join(
        &bob.p,
        &bob.device,
        &sync.welcome.unwrap(),
        &mut dir,
        sample(T + 20),
    )
    .unwrap();

    // Also create one unused key package on Bob.
    let kp_unused = bob.device.key_package(&bob.p).unwrap();
    let ref_unused = kp_unused.hash_ref(bob.p.crypto()).unwrap();
    let pubkey_before = bob.device.public_key().to_vec();

    // Jump well past expiry + grace for all three packages.
    let far_future = unix_now() + 365 * 86_400;
    let res = bob
        .device
        .prune_expired_key_packages(
            &bob.p,
            &[ref_acct.clone(), ref_space.clone(), ref_unused.clone()],
            sample(far_future),
        )
        .unwrap();
    assert_eq!(res.deleted, vec![ref_unused]);
    assert_eq!(res.absent, vec![ref_acct, ref_space]);

    // Signature key is untouched.
    assert_eq!(bob.device.public_key(), pubkey_before.as_slice());

    // Both the space and the account group continue sending, receiving, and restarting cleanly.
    let c_space = sb
        .self_update(&bob.p, &bob.device, &mut dir, sample(T + 30))
        .unwrap();
    sa.process(&alice.p, &c_space.commit, &mut dir, sample(T + 30))
        .unwrap();
    let c_space2 = sa
        .self_update(&alice.p, &alice.device, &mut dir, sample(T + 40))
        .unwrap();
    sb.process(&bob.p, &c_space2.commit, &mut dir, sample(T + 40))
        .unwrap();

    let upd_acct = bob.account.self_update(&bob.p, sample(T + 50)).unwrap();
    alice
        .account
        .process(&alice.p, &upd_acct.commit, sample(T + 50))
        .unwrap();

    restart_client(&mut bob, Some(&mut sb));
    let c_space3 = sa
        .self_update(&alice.p, &alice.device, &mut dir, sample(T + 60))
        .unwrap();
    sb.process(&bob.p, &c_space3.commit, &mut dir, sample(T + 60))
        .unwrap();
    assert_eq!(sb.epoch(), sa.epoch());
}

// Ownership check, deduplication, and overflow safety: a device never deletes another device's
// key packages on a shared provider, duplicate candidate refs are reported only once, and
// `not_after + grace` overflow fails safe.
#[test]
fn prune_ignores_other_device_packages_and_deduplicates_candidates() {
    let p = Provider::default();
    let acct = gotthard_core::AccountId([0x11; 32]);
    let dev_a = Device::generate(&p, acct).unwrap();
    let dev_b = Device::generate(&p, acct).unwrap();

    let now = unix_now();
    let exp = now + 60;
    let kp_a = key_package_with_lifetime(&dev_a, &p, Lifetime::init(now - 60, exp));
    let kp_b = key_package_with_lifetime(&dev_b, &p, Lifetime::init(now - 60, exp));
    let kp_max = key_package_with_lifetime(&dev_a, &p, Lifetime::init(now - 60, u64::MAX));
    let ref_a = kp_a.hash_ref(p.crypto()).unwrap();
    let ref_b = kp_b.hash_ref(p.crypto()).unwrap();
    let ref_max = kp_max.hash_ref(p.crypto()).unwrap();

    let at_delete = exp + KEY_PACKAGE_DELETE_GRACE_SECS;
    let res = dev_a
        .prune_expired_key_packages(
            &p,
            &[ref_a.clone(), ref_a.clone(), ref_b.clone(), ref_max.clone()],
            sample(at_delete),
        )
        .unwrap();
    assert_eq!(res.deleted, vec![ref_a.clone()]);
    assert!(res.absent.is_empty());
    assert!(!has_key_package(&p, &ref_a));
    assert!(
        has_key_package(&p, &ref_b),
        "device A must not delete device B's key package"
    );
    assert!(
        has_key_package(&p, &ref_max),
        "not_after + grace overflow must fail safe and keep the package"
    );
}

// Clock jump ahead: if the system clock jumps forward by a year and prunes all unused
// packages, existing groups keep working, Welcomes to the deleted packages fail, and once the
// clock returns to real time the device can simply publish new packages and join new spaces
// without any roster change or re-pairing.
#[test]
fn clock_jump_ahead_recovers_by_publishing_new_key_packages() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    let mut dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
    ]);

    // Alice and Bob already share space 1.
    let mut s1_a = Space::create(&alice.p, &alice.device, SpaceRule::default(), sample(T)).unwrap();
    let kp_s1 = bob.device.key_package(&bob.p).unwrap();
    let add1 = s1_a
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            dir.get_mut(&bob.device.account).unwrap(),
            vec![kp_s1],
            sample(T),
        )
        .unwrap();
    let mut s1_b = Space::join(
        &bob.p,
        &bob.device,
        &add1.welcome.unwrap(),
        &mut dir,
        sample(T),
    )
    .unwrap();

    // Bob has two unused published key packages.
    let kp_unused_1 = bob.device.key_package(&bob.p).unwrap();
    let kp_unused_2 = bob.device.key_package(&bob.p).unwrap();
    let ref_1 = kp_unused_1.hash_ref(bob.p.crypto()).unwrap();
    let ref_2 = kp_unused_2.hash_ref(bob.p.crypto()).unwrap();

    // Clock jumps ahead by 1 year -> both unused packages are pruned.
    let jumped = unix_now() + 365 * 86_400;
    let res = bob
        .device
        .prune_expired_key_packages(&bob.p, &[ref_1.clone(), ref_2.clone()], sample(jumped))
        .unwrap();
    assert_eq!(res.deleted, vec![ref_1, ref_2]);

    // Existing space 1 still works cleanly.
    let upd = s1_a
        .self_update(&alice.p, &alice.device, &mut dir, sample(T + 10))
        .unwrap();
    s1_b.process(&bob.p, &upd.commit, &mut dir, sample(T + 10))
        .unwrap();

    // An invitation to the deleted `kp_unused_1` fails because its private keys are gone.
    let mut s2_a = Space::create(
        &alice.p,
        &alice.device,
        SpaceRule::default(),
        sample(T + 20),
    )
    .unwrap();
    let add_deleted = s2_a
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            dir.get_mut(&bob.device.account).unwrap(),
            vec![kp_unused_1],
            sample(T + 20),
        )
        .unwrap();
    assert!(matches!(
        Space::join(
            &bob.p,
            &bob.device,
            &add_deleted.welcome.unwrap(),
            &mut dir,
            sample(T + 20),
        ),
        Err(CoreError::Mls(_))
    ));

    // Way back: after clock is fixed, Bob simply publishes a fresh package (no roster change!).
    let roster_ver_before = bob.account.author_ref().roster_version;
    let kp_new = bob.device.key_package(&bob.p).unwrap();
    assert_eq!(bob.account.author_ref().roster_version, roster_ver_before);

    let mut s3_a = Space::create(
        &alice.p,
        &alice.device,
        SpaceRule::default(),
        sample(T + 30),
    )
    .unwrap();
    let add_new = s3_a
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            dir.get_mut(&bob.device.account).unwrap(),
            vec![kp_new],
            sample(T + 30),
        )
        .unwrap();
    let mut s3_b = Space::join(
        &bob.p,
        &bob.device,
        &add_new.welcome.unwrap(),
        &mut dir,
        sample(T + 30),
    )
    .expect("fresh key package after clock-jump wipe must join cleanly");
    let c3 = s3_b
        .self_update(&bob.p, &bob.device, &mut dir, sample(T + 40))
        .unwrap();
    s3_a.process(&alice.p, &c3.commit, &mut dir, sample(T + 40))
        .unwrap();
    assert_eq!(s3_a.epoch(), s3_b.epoch());
}

// Threat-model proof: after Bob prunes an expired unused package and saves a new snapshot,
// even a dishonest member who skips lifetime checks to add that expired package produces a
// Welcome that cannot be decrypted from Bob's live storage or post-prune snapshot.
#[test]
fn pruned_expired_package_cannot_decrypt_dishonest_add_welcome() {
    let mut server = HonestServer::default();
    let (alice, _) = TestClient::first_device(&mut server, sample(T));
    let (bob, _) = TestClient::first_device(&mut server, sample(T));

    let now = unix_now();
    // Already expired 2 hours ago, plus grace elapsed at `now + KEY_PACKAGE_DELETE_GRACE_SECS`.
    let exp = now - 7_200;
    let kp_expired =
        key_package_with_lifetime(&bob.device, &bob.p, Lifetime::init(exp - 3_600, exp));
    let ref_expired = kp_expired.hash_ref(bob.p.crypto()).unwrap();

    // Dishonest Alice skips lifetime checks to add Bob's expired package and capture the Welcome.
    let sa = Space::create(&alice.p, &alice.device, SpaceRule::default(), sample(T)).unwrap();
    let mut g = MlsGroup::load(
        alice.p.storage(),
        &openmls::prelude::GroupId::from_slice(&sa.id().0),
    )
    .unwrap()
    .unwrap();
    let bundle = g
        .commit_builder()
        .propose_adds(vec![kp_expired])
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip)
        .load_psks(alice.p.storage())
        .unwrap()
        .build(
            alice.p.rand(),
            alice.p.crypto(),
            alice.device.signer(),
            |_| true,
        )
        .unwrap()
        .stage_commit(&alice.p)
        .unwrap();
    let welcome = bundle.into_welcome_msg().unwrap();

    // Control: BEFORE pruning, an attacker who copies Bob's storage CAN open that Welcome
    // (skipping lifetime checks) and read the group!
    let stolen_before = import_provider(&snapshot_export(&bob.p));
    let cfg = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let openmls::prelude::MlsMessageBodyIn::Welcome(w_before) =
        openmls::prelude::MlsMessageIn::from(welcome.clone()).extract()
    else {
        panic!("expected Welcome");
    };
    StagedWelcome::build_from_welcome(&stolen_before, &cfg, w_before)
        .expect("before pruning, stolen storage holds the expired package's private keys")
        .skip_lifetime_validation()
        .build()
        .unwrap();

    // Now Bob prunes the expired package after the grace period.
    let res = bob
        .device
        .prune_expired_key_packages(
            &bob.p,
            std::slice::from_ref(&ref_expired),
            sample(exp + KEY_PACKAGE_DELETE_GRACE_SECS),
        )
        .unwrap();
    assert_eq!(res.deleted, vec![ref_expired]);

    // After pruning, an attacker copying Bob's live storage / post-prune snapshot CANNOT open it.
    let stolen_after = import_provider(&snapshot_export(&bob.p));
    let openmls::prelude::MlsMessageBodyIn::Welcome(w_after) =
        openmls::prelude::MlsMessageIn::from(welcome).extract()
    else {
        panic!("expected Welcome");
    };
    assert!(
        StagedWelcome::build_from_welcome(&stolen_after, &cfg, w_after).is_err(),
        "after pruning, stolen storage must no longer contain the expired package's private keys"
    );
}

// I-1 crash rule: if the device crashes after pruning but before saving a new snapshot, the prior
// snapshot restores the expired package's private keys. Dropping the ref early leaves those keys
// behind forever; retaining the ref until a post-prune snapshot is saved lets the next prune delete
// them.
#[test]
fn crash_before_snapshot_save_requires_retaining_ref_until_saved() {
    let mut server = HonestServer::default();
    let (bob, _) = TestClient::first_device(&mut server, sample(T));
    let now = unix_now();
    let kp = key_package_with_lifetime(&bob.device, &bob.p, Lifetime::init(now - 60, now + 60));
    let r = kp.hash_ref(bob.p.crypto()).unwrap();

    // Snapshot saved before pruning.
    let saved_before_prune = snapshot_export(&bob.p);
    let late = sample(now + 60 + KEY_PACKAGE_DELETE_GRACE_SECS);
    let mut list = vec![r.clone()];
    let out = bob
        .device
        .prune_expired_key_packages(&bob.p, &list, late)
        .unwrap();
    assert_eq!(out.deleted, vec![r.clone()]);
    assert!(!has_key_package(&bob.p, &r));

    // Wrong order: app drops `r` from its list before saving, then crashes and restarts from
    // `saved_before_prune`. The restored key stays behind with no warning.
    list.retain(|x| !out.deleted.contains(x) && !out.absent.contains(x));
    assert!(list.is_empty());
    let after_crash = import_provider(&saved_before_prune);
    let missed = bob
        .device
        .prune_expired_key_packages(&after_crash, &list, late)
        .unwrap();
    assert!(missed.deleted.is_empty());
    assert!(
        has_key_package(&after_crash, &r),
        "dropping the ref before saving leaves the restored key behind after a crash"
    );

    // Right order: keeping `r` until a post-prune snapshot is saved deletes the restored key on
    // the next call after restart.
    let retried = bob
        .device
        .prune_expired_key_packages(&after_crash, std::slice::from_ref(&r), late)
        .unwrap();
    assert_eq!(retried.deleted, vec![r.clone()]);
    assert!(
        !has_key_package(&after_crash, &r),
        "retaining the ref until after save allows retry after a crash to delete the key"
    );
}

// I-2 server withdrawal rule: after a clock jump wipes unused packages locally, merely publishing
// new packages leaves deleted packages on the server for up to 84 days, causing honest inviters to
// add unreachable silent leaves. Withdrawing the deleted packages ensures an honest member claims
// only the fresh package and Bob joins cleanly.
#[test]
fn withdrawing_deleted_package_prevents_honest_member_from_claiming_it() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    while server.claim_key_package(bob.device.id).is_some() {}

    let mut dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
    ]);
    let decode_kp = |raw: &[u8], p: &Provider| -> KeyPackage {
        let kp_in: KeyPackageIn = decode_exact(raw).unwrap();
        kp_in.validate(p.crypto(), ProtocolVersion::Mls10).unwrap()
    };

    // Bob publishes `old_a` and `old_b`, then a clock jump ahead prunes both locally.
    let old_a = bob.device.key_package(&bob.p).unwrap();
    let old_b = bob.device.key_package(&bob.p).unwrap();
    let old_a_bytes = old_a.tls_serialize_detached().unwrap();
    let old_b_bytes = old_b.tls_serialize_detached().unwrap();
    server.publish_key_package(bob.device.id, old_a_bytes.clone());
    server.publish_key_package(bob.device.id, old_b_bytes.clone());
    let ref_a = old_a.hash_ref(bob.p.crypto()).unwrap();
    let ref_b = old_b.hash_ref(bob.p.crypto()).unwrap();

    let jumped = sample(unix_now() + 365 * 86_400);
    let out = bob
        .device
        .prune_expired_key_packages(&bob.p, &[ref_a, ref_b], jumped)
        .unwrap();
    assert_eq!(out.deleted.len(), 2);

    // Control (without withdrawing): Bob publishes `fresh_1`, but the server still hands out
    // `old_a` first; Alice's honest `add_person` succeeds, and Bob cannot open the Welcome.
    let fresh_1 = bob.device.key_package(&bob.p).unwrap();
    let fresh_1_bytes = fresh_1.tls_serialize_detached().unwrap();
    server.publish_key_package(bob.device.id, fresh_1_bytes.clone());

    let claimed_stale = server.claim_key_package(bob.device.id).unwrap();
    assert_eq!(claimed_stale, old_a_bytes);
    let mut s_stale =
        Space::create(&alice.p, &alice.device, SpaceRule::default(), sample(T)).unwrap();
    let add_stale = s_stale
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            dir.get_mut(&bob.device.account).unwrap(),
            vec![decode_kp(&claimed_stale, &alice.p)],
            sample(T),
        )
        .unwrap();
    assert!(matches!(
        Space::join(
            &bob.p,
            &bob.device,
            &add_stale.welcome.unwrap(),
            &mut dir,
            sample(T),
        ),
        Err(CoreError::Mls(_))
    ));

    // Fix: Bob withdraws the remaining deleted package (`old_b`) on the server while keeping
    // `fresh_1` intact (and publishing `fresh_2`). Now an honest inviter never gets `old_b`
    // and Bob joins cleanly.
    let fresh_2 = bob.device.key_package(&bob.p).unwrap();
    let fresh_2_bytes = fresh_2.tls_serialize_detached().unwrap();
    server.withdraw_key_packages(bob.device.id, &[old_a_bytes, old_b_bytes.clone()]);
    server.publish_key_package(bob.device.id, fresh_2_bytes.clone());

    let claimed_fresh = server.claim_key_package(bob.device.id).unwrap();
    assert_ne!(claimed_fresh, old_b_bytes);
    assert_eq!(claimed_fresh, fresh_1_bytes);
    let mut s_ok = Space::create(
        &alice.p,
        &alice.device,
        SpaceRule::default(),
        sample(T + 10),
    )
    .unwrap();
    let add_ok = s_ok
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            dir.get_mut(&bob.device.account).unwrap(),
            vec![decode_kp(&claimed_fresh, &alice.p)],
            sample(T + 10),
        )
        .unwrap();
    let mut sb_ok = Space::join(
        &bob.p,
        &bob.device,
        &add_ok.welcome.unwrap(),
        &mut dir,
        sample(T + 10),
    )
    .expect(
        "after withdrawing deleted packages, honest inviter claims a fresh package and Bob joins",
    );
    let upd = sb_ok
        .self_update(&bob.p, &bob.device, &mut dir, sample(T + 20))
        .unwrap();
    s_ok.process(&alice.p, &upd.commit, &mut dir, sample(T + 20))
        .unwrap();
    assert_eq!(s_ok.epoch(), sb_ok.epoch());
    // The next claim also yields only `fresh_2`, never `old_b`.
    assert_eq!(server.claim_key_package(bob.device.id), Some(fresh_2_bytes));
    assert_eq!(server.claim_key_package(bob.device.id), None);
}

// The app's order is prune, save the state, withdraw, drop the names. After a crash at any point
// the names that are left are enough to finish: no key stays, and the server no longer hands out
// a package that nobody can open.
#[test]
fn a_crash_after_any_step_loses_neither_the_deletion_nor_the_withdrawal() {
    for state_saved_before_publishing in [true, false] {
        for crash_after in 0..=4 {
            let case = format!("{state_saved_before_publishing}, {crash_after}");
            let mut server = HonestServer::default();
            let (bob, _) = TestClient::first_device(&mut server, sample(T));
            while server.claim_key_package(bob.device.id).is_some() {}
            let mut saved = snapshot_export(&bob.p);
            let kp = bob.device.key_package(&bob.p).unwrap();
            let kp_bytes = kp.tls_serialize_detached().unwrap();
            let kp_ref = kp.hash_ref(bob.p.crypto()).unwrap();
            let mut names = vec![kp_ref.clone()];
            if state_saved_before_publishing {
                saved = snapshot_export(&bob.p);
            }
            server.publish_key_package(bob.device.id, kp_bytes.clone());

            let jumped = sample(unix_now() + 365 * 86_400);
            // The first pass stops after `crash_after` steps. The second starts again from what
            // was saved and goes to the end.
            for steps in [crash_after, 4] {
                let live = import_provider(&saved);
                if steps == 0 {
                    continue;
                }
                let out = bob
                    .device
                    .prune_expired_key_packages(&live, &names, jumped)
                    .unwrap();
                let gone = [out.deleted, out.absent].concat();
                if steps >= 2 {
                    saved = snapshot_export(&live);
                }
                if steps >= 3 && gone.contains(&kp_ref) {
                    server.withdraw_key_packages(bob.device.id, std::slice::from_ref(&kp_bytes));
                }
                if steps >= 4 {
                    names.retain(|name| !gone.contains(name));
                }
            }
            assert!(
                !has_key_package(&import_provider(&saved), &kp_ref),
                "{case}"
            );
            assert!(names.is_empty(), "{case}");
            assert_eq!(server.claim_key_package(bob.device.id), None, "{case}");
        }
    }
}
