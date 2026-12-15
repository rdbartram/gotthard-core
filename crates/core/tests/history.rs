#[path = "support/wraps.rs"]
mod wrap_fixture;
use gotthard_core::{
    history::{
        unwrap_chain, wrap, ArchiveEntry, HistoryChain, HistoryKey, HistoryWalker, WalkStep,
        WrappedHistoryKey, MAX_WRAP_SLICE_PER_CALL,
    },
    labels,
    roster::RosterView,
    space::{HistoryAccess, Space, SpaceEvent, SpaceRule},
    AccountId, CoreError, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::{
    archive_blob_key, wrap_blob_key, wrap_edge_prefix, DeliveryServer, HonestServer, TestClient,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::time::Instant;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize, VLByteSlice};
use wrap_fixture::{genesis_author, WrapFixture};

const T: gotthard_core::TimeSample = gotthard_testkit::sample(100_000);
const ALLOW: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Allow,
};
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};

type Directory = BTreeMap<AccountId, RosterView>;

fn client() -> TestClient {
    TestClient::first_device(&mut HonestServer::default(), T).0
}

fn directory(clients: &mut [&mut TestClient]) -> Directory {
    clients
        .iter_mut()
        .map(|c| (c.device.account, c.account.roster().clone()))
        .collect()
}

fn advance_epoch(space: &mut Space, owner: &TestClient) -> WrappedHistoryKey {
    let commit = space
        .stage_update(
            &owner.p,
            &owner.device,
            owner.account.author_ref().roster_version,
        )
        .unwrap();
    space.merge_pending_commit_at(&owner.p, T).unwrap();
    commit.history_wrap.expect("self-update must emit wrap")
}

#[test]
fn late_joiner_requires_independent_epoch_membership_for_old_wraps() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, T);
    let (mut bob, _) = TestClient::first_device(&mut server, T);
    let space = alice.create_space(&mut server, ALLOW);
    let item = alice.post_item(&mut server, space, b"before join");
    alice.update_space(&mut server, space).unwrap();
    alice
        .add_person(&mut server, space, bob.device.account)
        .unwrap();
    bob.sync(&mut server, T).unwrap();
    assert_eq!(
        bob.read_item(&mut server, space, item),
        Err(CoreError::AuthorUnknown)
    );
    assert!(bob.spaces[&space].history().get(space, 0).is_none());
    // Simulate the caller providing the independently authenticated Add/Remove history.
    bob.historical_membership
        .extend_from_slice(&alice.historical_membership);
    assert_eq!(
        bob.read_item(&mut server, space, item).unwrap(),
        b"before join"
    );
}

#[test]
fn wrap_without_or_with_bad_author_sig_rejected() {
    let a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let valid = advance_epoch(&mut space, &a);
    let key = space.current_history_key().unwrap();
    let wire = valid.tls_serialize_detached().unwrap();
    let unsigned_len = wire.len() - tls_codec::Size::tls_serialized_len(&valid.author);
    assert_eq!(
        gotthard_core::decode_exact::<WrappedHistoryKey>(&wire[..unsigned_len]),
        Err(CoreError::Codec)
    );
    let mut forged = valid.clone();
    forged.author.sig[0] ^= 1;
    let mut fixture = WrapFixture::new(&a.device, space.id());
    // A wrong history key would fail AEAD. The signature error must occur first.
    let wrong_key = HistoryKey::from_bytes(space.id(), key.epoch, [0x66; 32]);
    assert_eq!(
        unwrap_chain(
            &wrong_key,
            std::slice::from_ref(&forged),
            0,
            a.p.crypto(),
            &mut fixture.verification()
        )
        .err(),
        Some(CoreError::AuthorSignatureInvalid)
    );
    for candidates in [[forged.clone(), valid.clone()], [valid.clone(), forged]] {
        let recovered = unwrap_chain(
            key,
            &candidates,
            0,
            a.p.crypto(),
            &mut fixture.verification(),
        )
        .unwrap();
        assert!(recovered[1].as_bytes() == space.history().get(space.id(), 0).unwrap().as_bytes());
    }
}

#[test]
fn wrap_signed_by_device_not_in_roster_rejected() {
    use gotthard_core::{
        authorship::{SpaceAuthorDirectory, SpaceMembershipInterval},
        device::Device,
        history::WrapVerification,
        VecSink,
    };
    let mut a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let valid = advance_epoch(&mut space, &a);
    let old = space.history().get(space.id(), 0).unwrap();
    let new = space.current_history_key().unwrap();
    let unlisted = Device::generate(&a.p, a.device.account).unwrap();
    let forged = wrap(old, new, &a.p, unlisted.signer(), genesis_author(&unlisted)).unwrap();
    let membership = space.membership_at_current_epoch().unwrap();
    let mut sink = VecSink::default();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: a.account.roster(),
            membership: &membership,
        }
        .into_unmigrated_fixture(),
        now: T,
        sink: &mut sink,
    };
    assert_eq!(
        unwrap_chain(new, &[forged], 0, a.p.crypto(), &mut check).err(),
        Some(CoreError::AuthorUnknown)
    );
    let prior_only = [SpaceMembershipInterval {
        first_epoch: 0,
        last_epoch: 0,
        ..membership[0]
    }];
    check.authors.live.membership = &prior_only;
    assert_eq!(
        unwrap_chain(new, &[valid], 0, a.p.crypto(), &mut check).err(),
        Some(CoreError::AuthorUnknown)
    );
}

#[test]
fn member_reads_keys_of_all_previous_epochs_via_wrap_chain() {
    let a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let id = space.id();

    let mut expected = vec![space.current_history_key().unwrap().clone()];
    let mut wraps = Vec::new();
    for _ in 0..4 {
        let w = advance_epoch(&mut space, &a);
        wraps.push(w);
        expected.push(space.current_history_key().unwrap().clone());
    }
    assert_eq!(space.epoch(), 4);
    assert_eq!(expected.len(), 5);

    let newest = expected[4].clone();
    let recovered = unwrap_chain(
        &newest,
        &wraps,
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, newest.space).verification(),
    )
    .unwrap();
    assert_eq!(recovered.len(), 5);

    for (i, key) in recovered.iter().enumerate() {
        let epoch = 4 - i as u64;
        assert_eq!(key.space, id);
        assert_eq!(key.epoch, epoch);
        assert!(key.as_bytes() == expected[epoch as usize].as_bytes());
    }

    let mut chain = HistoryChain::new();
    chain.extend(recovered);
    for epoch in 0..=4 {
        let got = chain.get(id, epoch).expect("epoch must be in chain");
        assert!(got.as_bytes() == expected[epoch as usize].as_bytes());
    }
}

#[test]
fn missing_wrap_reports_gap_epoch() {
    let a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();

    let mut wraps = Vec::new();
    for _ in 0..4 {
        wraps.push(advance_epoch(&mut space, &a));
    }
    // Drop the wrap covering 2 -> 3 so epoch 2 cannot be recovered from epoch 3.
    wraps.retain(|w| !(w.from_epoch == 2 && w.to_epoch == 3));

    let newest = space.current_history_key().unwrap().clone();
    let err = unwrap_chain(
        &newest,
        &wraps,
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, newest.space).verification(),
    )
    .err()
    .expect("missing wrap must fail");
    assert_eq!(err, CoreError::HistoryGap { epoch: 2 });
}

#[test]
fn wrap_from_other_space_rejected() {
    let a = client();
    let mut space_a = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let mut space_b = Space::create(&a.p, &a.device, ALLOW, T).unwrap();

    let _wrap_a = advance_epoch(&mut space_a, &a);
    let wrap_b = advance_epoch(&mut space_b, &a);

    let h_a1 = space_a.current_history_key().unwrap().clone();

    // Unmodified wrap from space B is filtered out (leaves a gap, never yields a key).
    let err = unwrap_chain(
        &h_a1,
        std::slice::from_ref(&wrap_b),
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, h_a1.space).verification(),
    )
    .err()
    .expect("wrap from other space must fail");
    assert_eq!(err, CoreError::HistoryGap { epoch: 0 });

    // Even if a malicious server rewrites the plaintext space header to space A,
    // HKDF info + AEAD AAD reject it.
    let mut spliced = wrap_b;
    spliced.space = space_a.id();
    let err = unwrap_chain(
        &h_a1,
        &[spliced],
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, h_a1.space).verification(),
    )
    .err()
    .expect("spliced wrap must fail AEAD");
    assert_eq!(err, CoreError::AuthorSignatureInvalid);
}

#[test]
fn wrap_with_swapped_epochs_rejected() {
    let a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let h0 = space.current_history_key().unwrap().clone();
    let valid_wrap = advance_epoch(&mut space, &a);
    let h1 = space.current_history_key().unwrap().clone();

    // Direct wrap with swapped epochs must fail precondition check.
    let err = wrap(&h1, &h0, &a.p, a.device.signer(), a.account.author_ref())
        .expect_err("swapped epochs in wrap must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);

    // Non-consecutive epochs must also fail.
    let _ = advance_epoch(&mut space, &a);
    let h2 = space.current_history_key().unwrap().clone();
    let err = wrap(&h0, &h2, &a.p, a.device.signer(), a.account.author_ref())
        .expect_err("non-consecutive epochs in wrap must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);

    // Swapping from_epoch and to_epoch on an existing wrap is ignored as non-edge
    // (leaves a gap, never yields a key).
    let mut swapped = valid_wrap;
    std::mem::swap(&mut swapped.from_epoch, &mut swapped.to_epoch);
    let err = unwrap_chain(
        &h1,
        &[swapped],
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, h1.space).verification(),
    )
    .err()
    .expect("swapped wrap headers must fail");
    assert_eq!(err, CoreError::HistoryGap { epoch: 0 });
}

#[test]
fn allow_rule_new_person_reads_history() {
    let mut a = client();
    let mut b = client();
    let mut space_a = Space::create(&a.p, &a.device, ALLOW, T).unwrap();

    let h0 = space_a.current_history_key().unwrap().clone();
    let w01 = advance_epoch(&mut space_a, &a);
    let h1 = space_a.current_history_key().unwrap().clone();

    let add_b = space_a
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    let w12 = add_b
        .history_wrap
        .expect("Allow space must emit wrap on add_person");
    let h2_a = space_a.current_history_key().unwrap().clone();

    let mut dir = directory(&mut [&mut a, &mut b]);
    let space_b = Space::join(
        &b.p,
        &b.device,
        add_b.welcome.as_ref().unwrap(),
        &mut dir,
        T,
    )
    .unwrap();
    let h2_b = space_b.current_history_key().unwrap().clone();
    assert!(h2_a.as_bytes() == h2_b.as_bytes());

    let recovered = unwrap_chain(
        &h2_b,
        &[w01, w12],
        0,
        b.p.crypto(),
        &mut WrapFixture::new(&a.device, h2_b.space).verification(),
    )
    .unwrap();
    assert_eq!(recovered.len(), 3);
    assert!(recovered[0].as_bytes() == h2_a.as_bytes());
    assert!(recovered[1].as_bytes() == h1.as_bytes());
    assert!(recovered[2].as_bytes() == h0.as_bytes());
}

#[test]
fn deny_rule_new_person_cannot_read_pre_join_keys() {
    let mut a = client();
    let mut b = client();
    let mut space_a = Space::create(&a.p, &a.device, DENY, T).unwrap();

    let w01 = advance_epoch(&mut space_a, &a);

    let add_b = space_a
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    assert!(
        add_b.history_wrap.is_none(),
        "Deny space must not emit a wrap across the join edge"
    );

    let mut dir = directory(&mut [&mut a, &mut b]);
    let mut space_b = Space::join(
        &b.p,
        &b.device,
        add_b.welcome.as_ref().unwrap(),
        &mut dir,
        T,
    )
    .unwrap();
    assert_eq!(space_b.epoch(), 2);

    // Later commits still emit wraps for existing members (R2).
    let post = space_a
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    space_a.merge_pending_commit_at(&a.p, T).unwrap();
    let w23 = post
        .history_wrap
        .expect("post-join commit under Deny must still emit a wrap");
    space_b.process(&b.p, &post.commit, &mut dir, T).unwrap();
    assert_eq!(space_b.epoch(), 3);

    let h3_b = space_b.current_history_key().unwrap().clone();
    let wraps = [w01, w23];

    // Bob can walk down to his join epoch (2).
    let post_join = unwrap_chain(
        &h3_b,
        &wraps,
        2,
        b.p.crypto(),
        &mut WrapFixture::new(&a.device, h3_b.space).verification(),
    )
    .unwrap();
    assert_eq!(post_join.len(), 2);
    assert_eq!(post_join[0].epoch, 3);
    assert_eq!(post_join[1].epoch, 2);

    // Walking past the join break (1 -> 2) hits HistoryGap { epoch: 1 }.
    let err = unwrap_chain(
        &h3_b,
        &wraps,
        0,
        b.p.crypto(),
        &mut WrapFixture::new(&a.device, h3_b.space).verification(),
    )
    .err()
    .expect("new person under Deny must not reach pre-join epochs");
    assert_eq!(err, CoreError::HistoryGap { epoch: 1 });
}

#[test]
fn deny_rule_existing_persons_new_device_reads_pre_join_via_archive() {
    let mut s = HonestServer::default();
    let mut a1 = TestClient::first_device(&mut s, T).0;
    let mut b = TestClient::first_device(&mut s, T).0;

    // Alice (device 1) creates a Deny space at epoch 0; testkit archives H_S(0) under H_acct(0).
    let space_id = a1.create_space(&mut s, DENY);
    let pre_break_key = a1.spaces[&space_id].current_history_key().unwrap().clone();
    assert_eq!(pre_break_key.epoch, 0);

    // Verify archive blob exists at the required key path.
    let key_path = archive_blob_key(a1.device.account, space_id, 0);
    let raw_entry = s
        .get_blob(&key_path)
        .expect("archive entry must be stored under archive/<account>/<space>/<epoch>");
    let entry: ArchiveEntry = gotthard_core::decode_exact(&raw_entry).unwrap();
    assert_eq!(entry.space, space_id);
    assert_eq!(entry.space_epoch, 0);
    assert_eq!(entry.account_epoch, 0);

    // Alice adds Bob under Deny: epoch 0 -> 1 has NO wrap.
    a1.add_person(&mut s, space_id, b.device.account).unwrap();
    assert!(
        s.list_blobs(&wrap_edge_prefix(space_id, 1)).is_empty(),
        "Deny join edge must not store a wrap"
    );
    b.sync(&mut s, T).unwrap();

    // Alice pairs a second device (a2), advancing Alice's account group from epoch 0 -> 1.
    let mut a2 = a1.add_own_device(&mut s, T);
    assert_eq!(a2.account.epoch(), 1);
    assert!(
        !s.list_blobs(&wrap_edge_prefix(a1.account.id(), 1))
            .is_empty(),
        "Account group must emit a wrap on device addition"
    );

    // Device 2 recovers H_S(0) and GroupInfo from Alice's epoch-0 archive entry.
    let mut sink = gotthard_core::VecSink::default();
    let (recovered_key, group_info) = a2
        .account
        .open_archive(
            &entry,
            a1.device.account,
            0,
            space_id,
            0,
            T,
            a2.p.crypto(),
            &mut sink,
        )
        .unwrap();
    assert_eq!(recovered_key.space, space_id);
    assert_eq!(recovered_key.epoch, 0);
    assert!(recovered_key.as_bytes() == pre_break_key.as_bytes());
    assert!(!group_info.is_empty());

    // Bob cannot open Alice's archive entry (neither with his own account nor claiming Alice's).
    assert!(b
        .account
        .open_archive(
            &entry,
            b.device.account,
            0,
            space_id,
            0,
            T,
            b.p.crypto(),
            &mut sink
        )
        .is_err());
    assert!(b
        .account
        .open_archive(
            &entry,
            a1.device.account,
            0,
            space_id,
            0,
            T,
            b.p.crypto(),
            &mut sink
        )
        .is_err());

    // Adding Alice's second device to the existing Deny space via sync_person is NOT a new-person
    // join, so epoch 1 -> 2 still produces a wrap (R2).
    let a2_kp = a2.device.key_package(&a2.p).unwrap();
    let sync_commit = a1
        .spaces
        .get_mut(&space_id)
        .unwrap()
        .sync_person(
            &a1.p,
            &a1.device,
            a1.account.author_ref().roster_version,
            a1.account.roster(),
            vec![a2_kp],
            T,
        )
        .unwrap()
        .expect("sync_person must commit for new device");
    assert!(
        sync_commit.history_wrap.is_some(),
        "adding a device of an existing member under Deny must still emit a wrap"
    );
}

#[test]
fn removed_person_cannot_derive_post_removal_history_key() {
    let mut a = client();
    let mut b = client();
    let mut space_a = Space::create(&a.p, &a.device, ALLOW, T).unwrap();

    let add_b = space_a
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    let mut dir = directory(&mut [&mut a, &mut b]);
    let mut space_b = Space::join(
        &b.p,
        &b.device,
        add_b.welcome.as_ref().unwrap(),
        &mut dir,
        T,
    )
    .unwrap();
    let h1_b = space_b.current_history_key().unwrap().clone();
    assert_eq!(h1_b.epoch, 1);

    // Alice removes Bob at epoch 2.
    let remove_b = space_a
        .remove_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.device.account,
            &mut dir,
            T,
        )
        .unwrap();
    let w12 = remove_b
        .history_wrap
        .expect("removal commit must emit wrap for remaining members");

    // Bob processes his own removal commit, but must NOT acquire H(2).
    let events = space_b
        .process(&b.p, &remove_b.commit, &mut dir, T)
        .unwrap();
    assert_eq!(events, vec![SpaceEvent::PersonRemoved(b.device.account)]);
    assert!(space_b.history().get(space_a.id(), 2).is_none());

    // Alice advances to epoch 3.
    let post = space_a
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    space_a.merge_pending_commit_at(&a.p, T).unwrap();
    let w23 = post.history_wrap.expect("post-removal commit emits wrap");

    // Bob cannot process post-removal commit or open post-removal wraps with H(1).
    assert!(space_b.process(&b.p, &post.commit, &mut dir, T).is_err());
    let fake_h2 = HistoryKey::from_bytes(space_a.id(), 2, h1_b.as_bytes().try_into().unwrap());
    assert_eq!(
        unwrap_chain(
            &fake_h2,
            &[w12],
            1,
            b.p.crypto(),
            &mut WrapFixture::new(&a.device, fake_h2.space).verification()
        )
        .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    let fake_h3 = HistoryKey::from_bytes(space_a.id(), 3, h1_b.as_bytes().try_into().unwrap());
    assert_eq!(
        unwrap_chain(
            &fake_h3,
            &[w23],
            2,
            b.p.crypto(),
            &mut WrapFixture::new(&a.device, fake_h3.space).verification()
        )
        .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
}

#[test]
fn unwrap_chain_of_10k_epochs_completes() {
    const N: usize = 10_000;
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();

    let mut keys = Vec::with_capacity(N + 1);
    for epoch in 0..=N as u64 {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&epoch.to_be_bytes());
        raw[8..16].copy_from_slice(&(!epoch).to_be_bytes());
        keys.push(HistoryKey::from_bytes(space, epoch, raw));
    }

    let mut wraps = Vec::with_capacity(N);
    for e in 0..N {
        wraps.push(
            wrap(
                &keys[e],
                &keys[e + 1],
                &p,
                device.signer(),
                genesis_author(&device),
            )
            .unwrap(),
        );
    }

    // Walk in paginated chunks of at most MAX_HISTORY_WALK (4096) edges per call.
    let start = Instant::now();
    let mut recovered = Vec::with_capacity(N + 1);
    let mut cur = keys[N].clone();
    recovered.push(cur.clone());
    while cur.epoch > 0 {
        let target = cur
            .epoch
            .saturating_sub(gotthard_core::MAX_HISTORY_WALK as u64);
        let chunk = unwrap_chain(
            &cur,
            &wraps,
            target,
            p.crypto(),
            &mut WrapFixture::new(&device, cur.space).verification(),
        )
        .unwrap();
        cur = chunk.last().unwrap().clone();
        recovered.extend(chunk.into_iter().skip(1));
    }
    let elapsed = start.elapsed();

    assert_eq!(recovered.len(), N + 1);
    for (i, key) in recovered.iter().enumerate() {
        let epoch = (N - i) as u64;
        assert_eq!(key.space, space);
        assert_eq!(key.epoch, epoch);
        assert!(key.as_bytes() == keys[epoch as usize].as_bytes());
    }

    #[cfg(not(debug_assertions))]
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "10k-epoch paginated unwrap_chain took {:.3}s (limit: 5s)",
        elapsed.as_secs_f64()
    );
    let _ = elapsed;
}

#[test]
fn history_walk_over_limit_in_one_call_rejected() {
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let max = gotthard_core::MAX_HISTORY_WALK;

    // Exactly MAX_HISTORY_WALK edges fits one call; MAX_HISTORY_WALK + 1 is rejected with LimitExceeded.
    let newest = HistoryKey::from_bytes(space, max as u64 + 1, [0x42; 32]);
    assert_eq!(
        unwrap_chain(
            &newest,
            &[],
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, newest.space).verification()
        )
        .err(),
        Some(CoreError::LimitExceeded {
            what: "history edges"
        })
    );
    // At exactly MAX_HISTORY_WALK edges (from max + 1 down to 1), limit passes and reaches HistoryGap.
    assert_eq!(
        unwrap_chain(
            &newest,
            &[],
            1,
            p.crypto(),
            &mut WrapFixture::new(&device, newest.space).verification()
        )
        .err(),
        Some(CoreError::HistoryGap { epoch: max as u64 })
    );

    // MAX_WRAP_CANDIDATES_PER_EDGE (16) candidates on one edge is accepted; 17 is rejected with LimitExceeded.
    let h0 = HistoryKey::from_bytes(space, 0, [0x10; 32]);
    let h1 = HistoryKey::from_bytes(space, 1, [0x20; 32]);
    let w = wrap(&h0, &h1, &p, device.signer(), genesis_author(&device)).unwrap();
    let at_cap = vec![w.clone(); gotthard_core::MAX_WRAP_CANDIDATES_PER_EDGE];
    let ok = unwrap_chain(
        &h1,
        &at_cap,
        0,
        p.crypto(),
        &mut WrapFixture::new(&device, h1.space).verification(),
    )
    .unwrap();
    assert_eq!(ok.len(), 2);

    let over_cap = vec![w; gotthard_core::MAX_WRAP_CANDIDATES_PER_EDGE + 1];
    assert_eq!(
        unwrap_chain(
            &h1,
            &over_cap,
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, h1.space).verification()
        )
        .err(),
        Some(CoreError::LimitExceeded {
            what: "wrap candidates"
        })
    );
}

#[derive(TlsSerialize, TlsSize)]
struct ProbeWrapInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    space_id: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct ProbeWrapAad {
    version: u16,
    space_id: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
}

proptest! {
    #[test]
    fn wrapped_key_never_opens_under_wrong_label_or_context(
        space_bytes in any::<[u8; 32]>(),
        other_space_bytes in any::<[u8; 32]>(),
        older_bytes in any::<[u8; 32]>(),
        newer_bytes in any::<[u8; 32]>(),
        epoch in 0u64..(u64::MAX - 2),
    ) {
        prop_assume!(space_bytes != other_space_bytes);

        let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
        let space = SpaceId(space_bytes);
        let other_space = SpaceId(other_space_bytes);
        let older = HistoryKey::from_bytes(space, epoch, older_bytes);
        let newer = HistoryKey::from_bytes(space, epoch + 1, newer_bytes);

        let wrapped = wrap(&older, &newer, &p, device.signer(), genesis_author(&device)).unwrap();

        // 1. Every other label in labels::ALL must fail to open the ciphertext.
        let aad = ProbeWrapAad {
            version: PROTOCOL_VERSION,
            space_id: space,
            from_epoch: epoch,
            to_epoch: epoch + 1,
        }
        .tls_serialize_detached()
        .unwrap();
        for &wrong_label in labels::ALL {
            if wrong_label == labels::HISTORY_WRAP {
                continue;
            }
            let info = ProbeWrapInfo {
                label: VLByteSlice(wrong_label.as_bytes()),
                version: PROTOCOL_VERSION,
                space_id: space,
                from_epoch: epoch,
                to_epoch: epoch + 1,
            }
            .tls_serialize_detached()
            .unwrap();
            let wrong_key = p
                .crypto()
                .hkdf_expand(
                    GOTTHARD_SUITE.hash_algorithm(),
                    newer.as_bytes(),
                    &info,
                    GOTTHARD_SUITE.aead_key_length(),
                )
                .unwrap();
            prop_assert!(p
                .crypto()
                .aead_decrypt(
                    GOTTHARD_SUITE.aead_algorithm(),
                    wrong_key.as_slice(),
                    &wrapped.ct,
                    &wrapped.nonce,
                    &aad,
                )
                .is_err());
        }

        // 2. Opening under another space (even with rewritten header) must fail.
        let mut wrong_space_wrap = wrapped.clone();
        wrong_space_wrap.space = other_space;
        let other_newer = HistoryKey::from_bytes(other_space, epoch + 1, newer_bytes);
        prop_assert_eq!(
            unwrap_chain(&other_newer, &[wrong_space_wrap], epoch, p.crypto(), &mut WrapFixture::new(&device, other_newer.space).verification()).err(),
            Some(CoreError::AuthorSignatureInvalid)
        );

        // 3. Opening under shifted epochs (even with rewritten header) must fail.
        let mut shifted_wrap = wrapped;
        shifted_wrap.from_epoch = epoch + 1;
        shifted_wrap.to_epoch = epoch + 2;
        let shifted_newer = HistoryKey::from_bytes(space, epoch + 2, newer_bytes);
        prop_assert_eq!(
            unwrap_chain(&shifted_newer, &[shifted_wrap], epoch + 1, p.crypto(), &mut WrapFixture::new(&device, shifted_newer.space).verification()).err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
    }
}

// m2: a wrap from a losing (cleared) staged commit does not poison the winning chain,
// and content-addressed wrap blob keys prevent the losing wrap from overwriting the winner.
#[test]
fn zz_losing_stage_wrap_poisons_chain() {
    let a = client();
    let mut sp = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let h0 = sp.current_history_key().unwrap().clone();
    let lost = sp
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    sp.clear_pending_commit(&a.p).unwrap();
    let won = sp
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    sp.merge_pending_commit_at(&a.p, T).unwrap();
    let h1 = sp.current_history_key().unwrap().clone();
    let w_ok = won.history_wrap.unwrap();
    let w_lost = lost.history_wrap.unwrap();

    // Walking succeeds whether the losing wrap comes before or after the winning wrap.
    let ok = unwrap_chain(
        &h1,
        &[w_ok.clone(), w_lost.clone()],
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, h1.space).verification(),
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
    assert!(ok[1].as_bytes() == h0.as_bytes());
    let ok_rev = unwrap_chain(
        &h1,
        &[w_lost.clone(), w_ok.clone()],
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, h1.space).verification(),
    )
    .unwrap();
    assert_eq!(ok_rev.len(), 2);
    assert!(ok_rev[1].as_bytes() == h0.as_bytes());

    // Storing both wraps in testkit preserves both under distinct content-addressed keys.
    let mut server = HonestServer::default();
    let b_ok = w_ok.tls_serialize_detached().unwrap();
    let b_lost = w_lost.tls_serialize_detached().unwrap();
    let k_ok = wrap_blob_key(sp.id(), 1, &b_ok, a.p.crypto()).unwrap();
    let k_lost = wrap_blob_key(sp.id(), 1, &b_lost, a.p.crypto()).unwrap();
    assert_ne!(k_ok, k_lost);
    server.put_blob(k_ok, b_ok);
    server.put_blob(k_lost, b_lost);
    assert_eq!(server.list_blobs(&wrap_edge_prefix(sp.id(), 1)).len(), 2);
}

// m2: irrelevant foreign-space, non-edge, or malformed wraps in the set are skipped.
#[test]
fn zz_irrelevant_foreign_wrap_kills_walk() {
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let s = SpaceId::random(p.rand()).unwrap();
    let t = SpaceId::random(p.rand()).unwrap();
    let k0 = HistoryKey::from_bytes(s, 0, [1; 32]);
    let k1 = HistoryKey::from_bytes(s, 1, [2; 32]);
    let w = wrap(&k0, &k1, &p, device.signer(), genesis_author(&device)).unwrap();

    let mut far = w.clone();
    far.from_epoch = 900;
    far.to_epoch = 901;

    let mut foreign = w.clone();
    foreign.space = t;

    let mut malformed = w.clone();
    malformed.from_epoch = 5;
    malformed.to_epoch = 2;

    let mut wrong_ver_other_space = w.clone();
    wrong_ver_other_space.space = t;
    wrong_ver_other_space.version_tag = 99;

    let chain = unwrap_chain(
        &k1,
        &[far, foreign, malformed, wrong_ver_other_space, w],
        0,
        p.crypto(),
        &mut WrapFixture::new(&device, k1.space).verification(),
    )
    .unwrap();
    assert_eq!(chain.len(), 2);
    assert!(chain[1].as_bytes() == k0.as_bytes());
}

// m3: open_archive checks expected (account, account_epoch, space, space_epoch) and rejects swaps.
#[test]
fn zz_archive_swap_across_space_and_epoch_opens() {
    let mut a = client();
    let s1 = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let mut s2 = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let _c = s2
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    s2.merge_pending_commit_at(&a.p, T).unwrap();
    let gi = s1.export_group_info(&a.p, &a.device).unwrap();
    let e_s1_0 = a
        .account
        .seal_archive(&a.p, s1.current_history_key().unwrap(), &gi)
        .unwrap();
    let mut sink = gotthard_core::VecSink::default();

    // Client asked for (a, 0, s2, 1); server returns the authentic (s1, 0) entry -> rejected.
    assert_eq!(
        a.account
            .open_archive(
                &e_s1_0,
                a.device.account,
                0,
                s2.id(),
                1,
                T,
                a.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    // Wrong space with matching epoch -> rejected.
    assert_eq!(
        a.account
            .open_archive(
                &e_s1_0,
                a.device.account,
                0,
                s2.id(),
                0,
                T,
                a.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    // Wrong space_epoch -> rejected.
    assert_eq!(
        a.account
            .open_archive(
                &e_s1_0,
                a.device.account,
                0,
                s1.id(),
                1,
                T,
                a.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    // Wrong account_epoch -> rejected.
    assert_eq!(
        a.account
            .open_archive(
                &e_s1_0,
                a.device.account,
                1,
                s1.id(),
                0,
                T,
                a.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    // Wrong account -> rejected.
    let other_account = AccountId::random(a.p.rand()).unwrap();
    assert_eq!(
        a.account
            .open_archive(
                &e_s1_0,
                other_account,
                0,
                s1.id(),
                0,
                T,
                a.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    // Matching expected tuple succeeds.
    let (k, _) = a
        .account
        .open_archive(
            &e_s1_0,
            a.device.account,
            0,
            s1.id(),
            0,
            T,
            a.p.crypto(),
            &mut sink,
        )
        .unwrap();
    assert!(k.space == s1.id() && k.epoch == 0);
}

// Deny->Allow and Allow->Deny rule switches apply from the next epoch (spec/01 Q1.4).
#[test]
fn zz_rule_switch_then_add() {
    let mut a = client();
    let mut b = client();
    let mut dir = directory(&mut [&mut a, &mut b]);
    let mut sa = Space::create(&a.p, &a.device, DENY, T).unwrap();
    let ch = sa
        .change_rule(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            ALLOW,
            &mut dir,
            T,
        )
        .unwrap();
    assert!(ch.history_wrap.is_some());
    let add_b = sa
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    assert!(add_b.history_wrap.is_some());

    let mut sa2 = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    sa2.change_rule(
        &a.p,
        &a.device,
        a.account.author_ref().roster_version,
        DENY,
        &mut dir,
        T,
    )
    .unwrap();
    let add_b2 = sa2
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    assert!(add_b2.history_wrap.is_none());
}

// Committer H(e+1) == receiver H(e+1) across add, change_rule, and remove.
#[test]
fn zz_committer_receiver_keys_agree() {
    let mut a = client();
    let mut b = client();
    let mut c = client();
    let mut sa = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let add_b = sa
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            b.account.roster(),
            vec![b.device.key_package(&b.p).unwrap()],
            T,
        )
        .unwrap();
    let mut dir = directory(&mut [&mut a, &mut b, &mut c]);
    let mut sb = Space::join(
        &b.p,
        &b.device,
        add_b.welcome.as_ref().unwrap(),
        &mut dir,
        T,
    )
    .unwrap();
    let add_c = sa
        .add_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            c.account.roster(),
            vec![c.device.key_package(&c.p).unwrap()],
            T,
        )
        .unwrap();
    sb.process(&b.p, &add_c.commit, &mut dir, T).unwrap();
    let rule = sa
        .change_rule(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            DENY,
            &mut dir,
            T,
        )
        .unwrap();
    sb.process(&b.p, &rule.commit, &mut dir, T).unwrap();
    let rm = sa
        .remove_person(
            &a.p,
            &a.device,
            a.account.author_ref().roster_version,
            c.device.account,
            &mut dir,
            T,
        )
        .unwrap();
    sb.process(&b.p, &rm.commit, &mut dir, T).unwrap();
    for e in 1..=sa.epoch() {
        assert!(
            sa.history().get(sa.id(), e).unwrap().as_bytes()
                == sb.history().get(sb.id(), e).unwrap().as_bytes(),
            "epoch {e}"
        );
    }
    let hb = sb.current_history_key().unwrap().clone();
    let wraps: Vec<_> = [add_c.history_wrap, rule.history_wrap, rm.history_wrap]
        .into_iter()
        .flatten()
        .collect();
    let chain = unwrap_chain(
        &hb,
        &wraps,
        1,
        b.p.crypto(),
        &mut WrapFixture::new(&a.device, hb.space).verification(),
    )
    .unwrap();
    assert_eq!(chain.len() as u64, sa.epoch());
}

#[test]
fn history_walker_pages_10k_epochs_and_tracks_cursor() {
    const N: usize = 10_000;
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let mut fixture = WrapFixture::new(&device, space);

    let mut keys = Vec::with_capacity(N + 1);
    for epoch in 0..=N as u64 {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&epoch.to_be_bytes());
        raw[8..16].copy_from_slice(&(!epoch).to_be_bytes());
        keys.push(HistoryKey::from_bytes(space, epoch, raw));
    }
    let mut wraps = Vec::with_capacity(N);
    for e in 0..N {
        wraps.push(
            wrap(
                &keys[e],
                &keys[e + 1],
                &p,
                device.signer(),
                genesis_author(&device),
            )
            .unwrap(),
        );
    }

    let mut walker = HistoryWalker::new(keys[N].clone(), &wraps, 0).unwrap();
    assert_eq!(walker.cursor_epoch(), N as u64);
    assert_eq!(walker.down_to(), 0);
    assert!(!walker.is_done());

    let mut recovered = vec![keys[N].clone()];
    let mut pages = 0usize;
    while let Some(page) = walker
        .next_page(p.crypto(), &mut fixture.verification())
        .unwrap()
    {
        assert!(page.len() <= gotthard_core::MAX_HISTORY_WALK);
        recovered.extend(page);
        pages += 1;
    }
    assert_eq!(pages, 3); // 4096 + 4096 + 1808 = 10_000
    assert!(walker.is_done());
    assert_eq!(walker.cursor_epoch(), 0);
    assert!(walker
        .next_page(p.crypto(), &mut fixture.verification())
        .unwrap()
        .is_none());
    assert_eq!(recovered.len(), N + 1);
    for (i, key) in recovered.iter().enumerate() {
        let epoch = (N - i) as u64;
        assert_eq!(key.epoch, epoch);
        assert!(key.as_bytes() == keys[epoch as usize].as_bytes());
    }
}

#[test]
fn history_walker_custom_page_size_and_deny_break_resume() {
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let mut fixture = WrapFixture::new(&device, space);
    let keys: Vec<HistoryKey> = (0u64..=6)
        .map(|ep| HistoryKey::from_bytes(space, ep, [ep as u8 + 1; 32]))
        .collect();
    let mut wraps = Vec::new();
    for ep in 0..6 {
        // Omit edge 2 -> 3 to simulate a Deny break.
        if ep == 2 {
            continue;
        }
        wraps.push(
            wrap(
                &keys[ep],
                &keys[ep + 1],
                &p,
                device.signer(),
                genesis_author(&device),
            )
            .unwrap(),
        );
    }

    // Invalid page sizes rejected.
    assert_eq!(
        HistoryWalker::new(keys[6].clone(), &wraps, 0)
            .unwrap()
            .with_page_size(0)
            .err(),
        Some(CoreError::LimitExceeded {
            what: "history page size"
        })
    );
    assert_eq!(
        HistoryWalker::new(keys[6].clone(), &wraps, 0)
            .unwrap()
            .with_page_size(gotthard_core::MAX_HISTORY_WALK + 1)
            .err(),
        Some(CoreError::LimitExceeded {
            what: "history edges"
        })
    );

    let mut walker = HistoryWalker::new(keys[6].clone(), &wraps, 0)
        .unwrap()
        .with_page_size(2)
        .unwrap();
    let mut chain = HistoryChain::new();

    // First page covers 6 -> 5 -> 4.
    assert_eq!(
        walker
            .next_page_into(&mut chain, p.crypto(), &mut fixture.verification())
            .unwrap(),
        WalkStep::More
    );
    assert_eq!(walker.cursor_epoch(), 4);
    assert!(chain.get(space, 6).is_some());
    assert!(chain.get(space, 5).is_some());
    assert!(chain.get(space, 4).is_some());
    assert!(chain.get(space, 3).is_none());

    // Second page covers 4 -> 3, then hits the missing Deny break at epoch 2.
    assert_eq!(
        walker
            .next_page_into(&mut chain, p.crypto(), &mut fixture.verification())
            .unwrap(),
        WalkStep::Gap { epoch: 2 }
    );
    assert_eq!(walker.cursor_epoch(), 3);
    assert!(chain.get(space, 3).is_some());
    assert!(chain.get(space, 2).is_none());

    // Supplying the archived pre-break key for epoch 2 lets the same walker resume cleanly.
    chain.insert(keys[2].clone());
    assert_eq!(
        walker
            .next_page_into(&mut chain, p.crypto(), &mut fixture.verification())
            .unwrap(),
        WalkStep::More
    );
    assert_eq!(walker.cursor_epoch(), 1);
    assert_eq!(
        walker
            .next_page_into(&mut chain, p.crypto(), &mut fixture.verification())
            .unwrap(),
        WalkStep::Done
    );
    assert!(walker.is_done());
    for ep in 0u64..=6 {
        let got = chain.get(space, ep).expect("all epochs must be recovered");
        assert!(got.as_bytes() == keys[ep as usize].as_bytes());
    }

    // Tampered wrap on an edge still fails even if chain already holds the target epoch key.
    let mut bad_wrap = wrap(
        &keys[0],
        &keys[1],
        &p,
        device.signer(),
        genesis_author(&device),
    )
    .unwrap();
    bad_wrap.ct[0] ^= 0xff;
    let bad_wraps = [bad_wrap];
    let mut bad_walker = HistoryWalker::new(keys[1].clone(), &bad_wraps, 0).unwrap();
    let mut prefilled = HistoryChain::new();
    prefilled.insert(keys[0].clone());
    assert_eq!(
        bad_walker.next_page_into(&mut prefilled, p.crypto(), &mut fixture.verification()),
        Err(CoreError::AuthorSignatureInvalid)
    );
}

#[test]
fn unwrap_chain_rejects_oversized_wrap_slice() {
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let other_space = SpaceId::random(p.rand()).unwrap();
    let h0 = HistoryKey::from_bytes(space, 0, [0x11; 32]);
    let h1 = HistoryKey::from_bytes(space, 1, [0x22; 32]);
    let dummy = WrappedHistoryKey {
        version_tag: PROTOCOL_VERSION,
        space: other_space,
        from_epoch: 0,
        to_epoch: 1,
        nonce: [0; 12],
        ct: Vec::new(),
        author: wrap(&h0, &h1, &p, device.signer(), genesis_author(&device))
            .unwrap()
            .author,
    };
    let mut oversized = vec![dummy; MAX_WRAP_SLICE_PER_CALL];
    oversized.push(wrap(&h0, &h1, &p, device.signer(), genesis_author(&device)).unwrap());
    assert_eq!(
        unwrap_chain(
            &h1,
            &oversized,
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, h1.space).verification()
        )
        .err(),
        Some(CoreError::LimitExceeded { what: "wrap slice" })
    );
}

#[test]
fn next_page_into_keeps_progress_before_mid_page_error() {
    let p = Provider::new().unwrap();
    let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let mut fixture = WrapFixture::new(&device, space);
    let keys: Vec<HistoryKey> = (0u64..=4)
        .map(|ep| HistoryKey::from_bytes(space, ep, [ep as u8 + 10; 32]))
        .collect();

    // Valid edges 4 -> 3 and 3 -> 2, tampered edge 2 -> 1, valid edge 1 -> 0.
    let mut bad_2_to_1 = wrap(
        &keys[1],
        &keys[2],
        &p,
        device.signer(),
        genesis_author(&device),
    )
    .unwrap();
    bad_2_to_1.ct[0] ^= 0xff;
    let wraps = vec![
        wrap(
            &keys[0],
            &keys[1],
            &p,
            device.signer(),
            genesis_author(&device),
        )
        .unwrap(),
        bad_2_to_1,
        wrap(
            &keys[2],
            &keys[3],
            &p,
            device.signer(),
            genesis_author(&device),
        )
        .unwrap(),
        wrap(
            &keys[3],
            &keys[4],
            &p,
            device.signer(),
            genesis_author(&device),
        )
        .unwrap(),
    ];

    // next_page_into keeps keys recovered and cursor progress made before the mid-page error.
    let mut walker = HistoryWalker::new(keys[4].clone(), &wraps, 0)
        .unwrap()
        .with_page_size(4)
        .unwrap();
    let mut chain = HistoryChain::new();
    assert_eq!(
        walker.next_page_into(&mut chain, p.crypto(), &mut fixture.verification()),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(walker.cursor_epoch(), 2);
    for ep in [4u64, 3, 2] {
        let got = chain
            .get(space, ep)
            .expect("earlier edges must be retained in chain");
        assert!(got.as_bytes() == keys[ep as usize].as_bytes());
    }
    assert!(chain.get(space, 1).is_none());
    assert!(chain.get(space, 0).is_none());

    // By contrast, next_page leaves the cursor unchanged on mid-page error.
    let mut atomic_walker = HistoryWalker::new(keys[4].clone(), &wraps, 0)
        .unwrap()
        .with_page_size(4)
        .unwrap();
    assert_eq!(
        atomic_walker
            .next_page(p.crypto(), &mut fixture.verification())
            .err(),
        Some(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(atomic_walker.cursor_epoch(), 4);
}
