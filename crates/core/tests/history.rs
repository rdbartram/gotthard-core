use gotthard_core::{
    history::{unwrap_chain, wrap, ArchiveEntry, HistoryChain, HistoryKey, WrappedHistoryKey},
    labels,
    roster::RosterView,
    space::{HistoryAccess, Space, SpaceEvent, SpaceRule},
    AccountId, CoreError, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::{archive_blob_key, wrap_blob_key, DeliveryServer, HonestServer, TestClient};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::time::Instant;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize, VLByteSlice};

const T: u64 = 100_000;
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
    let commit = space.stage_update(&owner.p, &owner.device).unwrap();
    space.merge_pending_commit(&owner.p).unwrap();
    commit.history_wrap.expect("self-update must emit wrap")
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
    let recovered = unwrap_chain(&newest, &wraps, 0, a.p.crypto()).unwrap();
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
    let err = unwrap_chain(&newest, &wraps, 0, a.p.crypto())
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

    // Unmodified wrap from space B fails header space check.
    let err = unwrap_chain(&h_a1, std::slice::from_ref(&wrap_b), 0, a.p.crypto())
        .err()
        .expect("wrap from other space must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);

    // Even if a malicious server rewrites the plaintext space header to space A,
    // HKDF info + AEAD AAD reject it.
    let mut spliced = wrap_b;
    spliced.space = space_a.id();
    let err = unwrap_chain(&h_a1, &[spliced], 0, a.p.crypto())
        .err()
        .expect("spliced wrap must fail AEAD");
    assert_eq!(err, CoreError::HistoryWrapInvalid);
}

#[test]
fn wrap_with_swapped_epochs_rejected() {
    let a = client();
    let mut space = Space::create(&a.p, &a.device, ALLOW, T).unwrap();
    let h0 = space.current_history_key().unwrap().clone();
    let valid_wrap = advance_epoch(&mut space, &a);
    let h1 = space.current_history_key().unwrap().clone();

    // Direct wrap with swapped epochs must fail precondition check.
    let err = wrap(&h1, &h0, &a.p).expect_err("swapped epochs in wrap must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);

    // Non-consecutive epochs must also fail.
    let _ = advance_epoch(&mut space, &a);
    let h2 = space.current_history_key().unwrap().clone();
    let err = wrap(&h0, &h2, &a.p).expect_err("non-consecutive epochs in wrap must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);

    // Swapping from_epoch and to_epoch on an existing wrap must be rejected.
    let mut swapped = valid_wrap;
    std::mem::swap(&mut swapped.from_epoch, &mut swapped.to_epoch);
    let err = unwrap_chain(&h1, &[swapped], 0, a.p.crypto())
        .err()
        .expect("swapped wrap headers must fail");
    assert_eq!(err, CoreError::HistoryWrapInvalid);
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

    let recovered = unwrap_chain(&h2_b, &[w01, w12], 0, b.p.crypto()).unwrap();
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
    let post = space_a.stage_update(&a.p, &a.device).unwrap();
    space_a.merge_pending_commit(&a.p).unwrap();
    let w23 = post
        .history_wrap
        .expect("post-join commit under Deny must still emit a wrap");
    space_b.process(&b.p, &post.commit, &mut dir, T).unwrap();
    assert_eq!(space_b.epoch(), 3);

    let h3_b = space_b.current_history_key().unwrap().clone();
    let wraps = [w01, w23];

    // Bob can walk down to his join epoch (2).
    let post_join = unwrap_chain(&h3_b, &wraps, 2, b.p.crypto()).unwrap();
    assert_eq!(post_join.len(), 2);
    assert_eq!(post_join[0].epoch, 3);
    assert_eq!(post_join[1].epoch, 2);

    // Walking past the join break (1 -> 2) hits HistoryGap { epoch: 1 }.
    let err = unwrap_chain(&h3_b, &wraps, 0, b.p.crypto())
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
        s.get_blob(&wrap_blob_key(space_id, 1)).is_none(),
        "Deny join edge must not store a wrap"
    );
    b.sync(&mut s, T).unwrap();

    // Alice pairs a second device (a2), advancing Alice's account group from epoch 0 -> 1.
    let a2 = a1.add_own_device(&mut s, T);
    assert_eq!(a2.account.epoch(), 1);
    assert!(
        s.get_blob(&wrap_blob_key(a1.account.id(), 1)).is_some(),
        "Account group must emit a wrap on device addition"
    );

    // Device 2 recovers H_S(0) and GroupInfo from Alice's epoch-0 archive entry.
    let (recovered_key, group_info) = a2.account.open_archive(&entry, a2.p.crypto()).unwrap();
    assert_eq!(recovered_key.space, space_id);
    assert_eq!(recovered_key.epoch, 0);
    assert!(recovered_key.as_bytes() == pre_break_key.as_bytes());
    assert!(!group_info.is_empty());

    // Bob cannot open Alice's archive entry.
    assert!(b.account.open_archive(&entry, b.p.crypto()).is_err());

    // Adding Alice's second device to the existing Deny space via sync_person is NOT a new-person
    // join, so epoch 1 -> 2 still produces a wrap (R2).
    let a2_kp = a2.device.key_package(&a2.p).unwrap();
    let sync_commit = a1
        .spaces
        .get_mut(&space_id)
        .unwrap()
        .sync_person(&a1.p, &a1.device, a1.account.roster(), vec![a2_kp], T)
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
        .remove_person(&a.p, &a.device, b.device.account)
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
    let post = space_a.stage_update(&a.p, &a.device).unwrap();
    space_a.merge_pending_commit(&a.p).unwrap();
    let w23 = post.history_wrap.expect("post-removal commit emits wrap");

    // Bob cannot process post-removal commit or open post-removal wraps with H(1).
    assert!(space_b.process(&b.p, &post.commit, &mut dir, T).is_err());
    let fake_h2 = HistoryKey::from_bytes(space_a.id(), 2, h1_b.as_bytes().try_into().unwrap());
    assert_eq!(
        unwrap_chain(&fake_h2, &[w12], 1, b.p.crypto()).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    let fake_h3 = HistoryKey::from_bytes(space_a.id(), 3, h1_b.as_bytes().try_into().unwrap());
    assert_eq!(
        unwrap_chain(&fake_h3, &[w23], 2, b.p.crypto()).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
}

#[test]
fn unwrap_chain_of_10k_epochs_completes() {
    const N: usize = 10_000;
    let p = Provider::new().unwrap();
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
        wraps.push(wrap(&keys[e], &keys[e + 1], &p).unwrap());
    }

    let start = Instant::now();
    let recovered = unwrap_chain(&keys[N], &wraps, 0, p.crypto()).unwrap();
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
        "10k-epoch unwrap_chain took {:.3}s (limit: 5s)",
        elapsed.as_secs_f64()
    );
    let _ = elapsed;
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
        let space = SpaceId(space_bytes);
        let other_space = SpaceId(other_space_bytes);
        let older = HistoryKey::from_bytes(space, epoch, older_bytes);
        let newer = HistoryKey::from_bytes(space, epoch + 1, newer_bytes);

        let wrapped = wrap(&older, &newer, &p).unwrap();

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
            unwrap_chain(&other_newer, &[wrong_space_wrap], epoch, p.crypto()).err(),
            Some(CoreError::HistoryWrapInvalid)
        );

        // 3. Opening under shifted epochs (even with rewritten header) must fail.
        let mut shifted_wrap = wrapped;
        shifted_wrap.from_epoch = epoch + 1;
        shifted_wrap.to_epoch = epoch + 2;
        let shifted_newer = HistoryKey::from_bytes(space, epoch + 2, newer_bytes);
        prop_assert_eq!(
            unwrap_chain(&shifted_newer, &[shifted_wrap], epoch + 1, p.crypto()).err(),
            Some(CoreError::HistoryWrapInvalid)
        );
    }
}
