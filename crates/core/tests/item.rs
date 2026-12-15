use gotthard_core::{
    decode_exact,
    history::{HistoryChain, HistoryKey},
    item::{
        open_item, open_item_version, seal_item, ContentType, ItemHeader, SealedItem,
        MAX_SINGLE_ITEM_BYTES,
    },
    labels,
    space::{HistoryAccess, SpaceRule},
    CoreError, ItemId, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, Attack, HonestServer, MaliciousServer, TestClient};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use proptest::prelude::*;
use tls_codec::{Serialize, TlsSerialize, TlsSize, VLByteSlice};

const TAG_LEN: usize = 16;

fn test_key(p: &Provider, space: SpaceId, epoch: u64, byte: u8) -> HistoryKey {
    let _ = p;
    HistoryKey::from_bytes(space, epoch, [byte; 32])
}

#[test]
fn seal_open_roundtrip() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x11);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());

    let cases: &[(ContentType, &[u8])] = &[
        (ContentType::Mail, b""),
        (ContentType::File, b"hello gotthard"),
        (ContentType::DocUpdate, &[0x80]),
        (ContentType::Chat, &[0x00, 0x80, 0x00, 0x00]),
        (ContentType::Calendar, &[0x80; 255]),
        (ContentType::Contact, &[0x00; 256]),
    ];

    for &(ct_kind, pt) in cases {
        let item_id = ItemId::random(p.rand()).unwrap();
        let sealed = seal_item(&key, item_id, 1, ct_kind, pt, &p).unwrap();
        assert_eq!(sealed.header.version_tag, PROTOCOL_VERSION);
        assert_eq!(sealed.header.suite, u16::from(GOTTHARD_SUITE));
        assert_eq!(sealed.header.space, space);
        assert_eq!(sealed.header.epoch, 1);
        assert_eq!(sealed.header.item, item_id);
        assert_eq!(sealed.header.item_version, 1);
        assert_eq!(sealed.header.content_type, ct_kind);

        // Wire round-trip via decode_exact.
        let wire = sealed.tls_serialize_detached().unwrap();
        let decoded: SealedItem = decode_exact(&wire).unwrap();
        assert_eq!(decoded, sealed);

        let opened = open_item(&decoded, space, item_id, &chain, p.crypto()).unwrap();
        assert_eq!(opened.as_slice(), pt);
    }
}

#[test]
fn same_item_id_twice_gives_distinct_nonce_and_ct() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 2, 0x22);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();

    let a = seal_item(&key, item_id, 1, ContentType::Mail, b"same body", &p).unwrap();
    let b = seal_item(&key, item_id, 1, ContentType::Mail, b"same body", &p).unwrap();

    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ct, b.ct);
    assert_eq!(
        open_item(&a, space, item_id, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        b"same body"
    );
    assert_eq!(
        open_item(&b, space, item_id, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        b"same body"
    );
}

#[test]
fn tampered_header_field_fails() {
    let p = Provider::new().unwrap();
    let space_a = SpaceId::random(p.rand()).unwrap();
    let space_b = SpaceId::random(p.rand()).unwrap();
    let key_a1 = test_key(&p, space_a, 1, 0x31);
    let key_a2 = test_key(&p, space_a, 2, 0x32);
    let key_b1 = test_key(&p, space_b, 1, 0x33);

    let mut chain = HistoryChain::new();
    chain.insert(key_a1.clone());
    chain.insert(key_a2);
    chain.insert(key_b1);

    let item_id = ItemId::random(p.rand()).unwrap();
    let sealed = seal_item(&key_a1, item_id, 1, ContentType::Mail, b"secret", &p).unwrap();

    // Tampering space (both to a space present in chain and an absent space) -> ItemOpenFailed.
    let mut bad_space = sealed.clone();
    bad_space.header.space = space_b;
    assert_eq!(
        open_item(
            &bad_space,
            bad_space.header.space,
            item_id,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    bad_space.header.space = SpaceId::random(p.rand()).unwrap();
    assert_eq!(
        open_item(
            &bad_space,
            bad_space.header.space,
            item_id,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Tampering epoch (both to an epoch present in chain and an absent epoch) -> ItemOpenFailed.
    let mut bad_epoch = sealed.clone();
    bad_epoch.header.epoch = 2;
    assert_eq!(
        open_item(&bad_epoch, space_a, item_id, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    bad_epoch.header.epoch = 99;
    assert_eq!(
        open_item(&bad_epoch, space_a, item_id, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Tampering item ID -> ItemOpenFailed.
    let mut bad_item = sealed.clone();
    bad_item.header.item.0[0] ^= 0xff;
    assert_eq!(
        open_item(&bad_item, space_a, item_id, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Both the item version and content type are authenticated.
    let mut changed = sealed.clone();
    changed.header.item_version += 1;
    assert_eq!(
        open_item(&changed, space_a, item_id, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut bad_ct = sealed.clone();
    bad_ct.header.content_type = ContentType::File;
    assert_eq!(
        open_item(&bad_ct, space_a, item_id, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Version check runs before key lookup / derivation (even against an empty chain).
    let empty_chain = HistoryChain::new();
    let mut bad_version = sealed.clone();
    bad_version.header.version_tag = 1;
    assert_eq!(
        open_item(&bad_version, space_a, item_id, &empty_chain, p.crypto()).unwrap_err(),
        CoreError::UnsupportedVersion(1)
    );

    // Classic suite check runs before key lookup / derivation (even against an empty chain).
    let mut bad_suite = sealed.clone();
    bad_suite.header.suite = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    assert_eq!(
        open_item(&bad_suite, space_a, item_id, &empty_chain, p.crypto()).unwrap_err(),
        CoreError::UnsupportedSuite
    );
}

#[test]
fn item_key_differs_per_item_and_epoch() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    // Use identical raw H bytes at epochs 1 and 2 so any difference comes purely from HKDF info.
    let h1 = test_key(&p, space, 1, 0x44);
    let h2 = test_key(&p, space, 2, 0x44);
    let mut chain = HistoryChain::new();
    chain.insert(h1.clone());
    chain.insert(h2);

    let item_a = ItemId::random(p.rand()).unwrap();
    let item_b = ItemId::random(p.rand()).unwrap();
    let sealed = seal_item(&h1, item_a, 1, ContentType::File, b"payload", &p).unwrap();

    // Opening the ciphertext under a different item ID fails.
    let mut other_item = sealed.clone();
    other_item.header.item = item_b;
    assert_eq!(
        open_item(&other_item, space, item_b, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Opening the ciphertext under a different epoch (even with identical H bytes) fails.
    let mut other_epoch = sealed.clone();
    other_epoch.header.epoch = 2;
    assert_eq!(
        open_item(&other_epoch, space, item_a, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn first_epoch_item_opens_after_ten_epochs() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(1));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(1));
    let (mut charlie, _) = TestClient::first_device(&mut server, sample(1));

    let space = alice.create_space(
        &mut server,
        SpaceRule {
            history_for_new_people: HistoryAccess::Allow,
        },
    );
    // Epoch 1: add Bob.
    alice
        .add_person(&mut server, space, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(2)).unwrap();
    assert_eq!(alice.spaces[&space].epoch(), 1);
    assert_eq!(bob.spaces[&space].epoch(), 1);

    // Post item at epoch 1.
    let pt = b"epoch-1 message that must survive ten commits";
    let item_id = alice.post_item(&mut server, space, pt);

    // Ten commits follow (epochs 2..=11).
    for step in 0..10 {
        alice.update_space(&mut server, space).unwrap();
        bob.sync(&mut server, sample(3 + step)).unwrap();
    }
    assert_eq!(alice.spaces[&space].epoch(), 11);
    assert_eq!(bob.spaces[&space].epoch(), 11);

    // Both existing members open the epoch-1 item at epoch 11.
    assert_eq!(alice.read_item(&mut server, space, item_id).unwrap(), pt);
    assert_eq!(bob.read_item(&mut server, space, item_id).unwrap(), pt);

    // A new member joining after the 10 commits under Allow unwraps the chain and reads it too.
    alice
        .add_person(&mut server, space, charlie.device.account)
        .unwrap();
    charlie.sync(&mut server, sample(20)).unwrap();
    assert_eq!(charlie.spaces[&space].epoch(), 12);
    // Alice observed the earlier epochs that Charlie's Welcome does not cover.
    charlie
        .historical_membership
        .extend_from_slice(&alice.historical_membership);
    assert_eq!(charlie.read_item(&mut server, space, item_id).unwrap(), pt);
}

#[test]
fn removed_member_cannot_open_post_removal_item() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(1));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(1));

    let space = alice.create_space(
        &mut server,
        SpaceRule {
            history_for_new_people: HistoryAccess::Allow,
        },
    );
    alice
        .add_person(&mut server, space, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(2)).unwrap();

    let before = alice.post_item(&mut server, space, b"before removal");
    assert_eq!(
        bob.read_item(&mut server, space, before).unwrap(),
        b"before removal"
    );

    // Alice removes Bob and posts an item in the new epoch.
    alice
        .remove_person(&mut server, space, bob.device.account)
        .unwrap();
    let after = alice.post_item(&mut server, space, b"after removal");

    assert_eq!(
        alice.read_item(&mut server, space, after).unwrap(),
        b"after removal"
    );
    assert_eq!(
        bob.read_item(&mut server, space, after).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn padded_lengths_hit_buckets() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x55);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());

    let expected: &[(usize, usize)] = &[
        (0, 256),
        (255, 256),
        (256, 1_024),
        (1_000, 1_024),
        (1_023, 1_024),
        (1_024, 4_096),
        (4_095, 4_096),
        (4_096, 16_384),
        (16_383, 16_384),
        (16_384, 65_536),
        (65_535, 65_536),
        (65_536, 131_072),
        (70_000, 131_072),
    ];

    for &(pt_len, bucket) in expected {
        let pt = vec![0xAB; pt_len];
        let item_id = ItemId::random(p.rand()).unwrap();
        let sealed = seal_item(&key, item_id, 1, ContentType::File, &pt, &p).unwrap();
        assert_eq!(
            sealed.ct.len(),
            bucket + TAG_LEN,
            "plaintext len {pt_len} should land in bucket {bucket}"
        );
        let opened = open_item(&sealed, space, item_id, &chain, p.crypto()).unwrap();
        assert_eq!(opened.as_slice(), pt.as_slice());
    }
}

#[derive(TlsSerialize, TlsSize)]
struct RawItemKeyInfo<'a> {
    label: VLByteSlice<'a>,
    header: ItemHeader,
}

fn encrypt_raw_payload(
    p: &Provider,
    key: &HistoryKey,
    header: ItemHeader,
    raw_plaintext: &[u8],
) -> SealedItem {
    let info = RawItemKeyInfo {
        label: VLByteSlice(labels::ITEM.as_bytes()),
        header,
    }
    .tls_serialize_detached()
    .unwrap();
    let aad = header.tls_serialize_detached().unwrap();
    let k_item = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            key.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let nonce: [u8; 12] = p.rand().random_array().unwrap();
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_item.as_slice(),
            raw_plaintext,
            &nonce,
            &aad,
        )
        .unwrap();
    SealedItem { header, nonce, ct }
}

#[test]
fn bad_padding_fails() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x66);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());

    let header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space,
        epoch: 1,
        item: ItemId::random(p.rand()).unwrap(),
        item_version: 1,
        content_type: ContentType::Mail,
    };

    // 1. All-zero 256-byte block (missing 0x80 marker).
    let all_zeros = vec![0x00; 256];
    let s1 = encrypt_raw_payload(&p, &key, header, &all_zeros);
    assert_eq!(
        open_item(&s1, space, header.item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 2. Last non-zero byte is 0x01 instead of 0x80.
    let mut wrong_marker = vec![0x00; 256];
    wrong_marker[0] = b'x';
    wrong_marker[1] = 0x01;
    let s2 = encrypt_raw_payload(&p, &key, header, &wrong_marker);
    assert_eq!(
        open_item(&s2, space, header.item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 3. Empty decrypted payload (0 bytes, no marker, not a bucket).
    let s3 = encrypt_raw_payload(&p, &key, header, &[]);
    assert_eq!(
        open_item(&s3, space, header.item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 4. Valid 0x80 + zeros but non-bucket total length (100 bytes).
    let mut non_bucket = vec![0x00; 100];
    non_bucket[0] = b'a';
    non_bucket[1] = 0x80;
    let s4 = encrypt_raw_payload(&p, &key, header, &non_bucket);
    assert_eq!(
        open_item(&s4, space, header.item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 5. Valid 0x80 + zeros in a valid bucket, but over-padded (10 bytes padded to 1 KiB instead of 256 B).
    let mut over_padded = vec![0x00; 1_024];
    over_padded[..10].fill(b'b');
    over_padded[10] = 0x80;
    let s5 = encrypt_raw_payload(&p, &key, header, &over_padded);
    assert_eq!(
        open_item(&s5, space, header.item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn single_shot_size_cap_enforced() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x77);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();

    let max_pt = vec![0x42; MAX_SINGLE_ITEM_BYTES];
    let sealed = seal_item(&key, item_id, 1, ContentType::File, &max_pt, &p).unwrap();
    assert_eq!(sealed.ct.len(), 983_040 + TAG_LEN);
    let opened = open_item(&sealed, space, item_id, &chain, p.crypto()).unwrap();
    assert_eq!(opened.as_slice(), max_pt.as_slice());

    let too_big = vec![0x42; MAX_SINGLE_ITEM_BYTES + 1];
    assert_eq!(
        seal_item(&key, item_id, 1, ContentType::File, &too_big, &p).unwrap_err(),
        CoreError::LimitExceeded { what: "item" }
    );
}

proptest! {
    #[test]
    fn any_flipped_ciphertext_byte_fails(
        pt in proptest::collection::vec(any::<u8>(), 0..=4096),
        flip_idx_seed in any::<usize>(),
        flip_bit in 0u8..8u8,
    ) {
        let p = Provider::new().unwrap();
        let space = SpaceId::random(p.rand()).unwrap();
        let key = HistoryKey::from_bytes(space, 1, [0x99; 32]);
        let mut chain = HistoryChain::new();
        chain.insert(key.clone());
        let item_id = ItemId::random(p.rand()).unwrap();

        let mut sealed = seal_item(&key, item_id, 1, ContentType::Chat, &pt, &p).unwrap();
        let idx = flip_idx_seed % sealed.ct.len();
        sealed.ct[idx] ^= 1u8 << flip_bit;

        prop_assert_eq!(
            open_item(&sealed, space, item_id, &chain, p.crypto()).unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }
}

#[test]
fn max_item_serialises_under_wire_cap() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 1);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();
    let pt = vec![0x41; MAX_SINGLE_ITEM_BYTES];
    let sealed = seal_item(&key, item_id, 1, ContentType::File, &pt, &p).unwrap();
    let wire = sealed.tls_serialize_detached().unwrap();
    assert!(wire.len() <= gotthard_core::MAX_WIRE_MESSAGE_BYTES);
    let decoded = decode_exact::<SealedItem>(&wire).unwrap();
    assert_eq!(
        open_item(&decoded, space, item_id, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        pt
    );
    assert_eq!(MAX_SINGLE_ITEM_BYTES, 983_039);
}

// Layer coverage for the four server-tampering integration tests below:
// - `RelabelItem` and `SwapItem` are caught before key lookup / AEAD by the expected
//   `(space, item)` check (AEAD binding of `space` and `item` under attacker-consistent IDs
//   is verified separately in `tampered_header_field_fails` and `item_key_differs_per_item_and_epoch`).
// - `RewriteItemEpoch` and `FlipContentType` pass the expected `(space, item)` check and
//   are caught by HKDF key derivation and AEAD authentication.
fn reject_attack(attack: impl FnOnce(ItemId, ItemId) -> Attack) {
    let mut s = MaliciousServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let it = a.post_item(&mut s, sp, b"hello");
    let other = a.post_item(&mut s, sp, b"other");
    s.attack(attack(it, other));
    assert_eq!(a.read_item(&mut s, sp, it), Err(CoreError::ItemOpenFailed));
    s.clear_attacks();
    assert_eq!(a.read_item(&mut s, sp, it).unwrap(), b"hello");
}
#[test]
fn relabel_space_rejected() {
    reject_attack(|item, _| Attack::RelabelItem {
        item,
        to_space: SpaceId([7; 32]),
    });
}
#[test]
fn rewrite_epoch_rejected() {
    reject_attack(|item, _| Attack::RewriteItemEpoch { item, epoch: 5 });
}

#[test]
fn swap_item_rejected() {
    reject_attack(|item, other| Attack::SwapItem { item, with: other });
}
#[test]
fn flip_content_type_rejected() {
    reject_attack(|item, _| Attack::FlipContentType { item });
}

#[test]
fn authentic_item_b_cannot_answer_request_for_a() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 1);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let a = ItemId::random(p.rand()).unwrap();
    let b = ItemId::random(p.rand()).unwrap();
    let sealed = seal_item(&key, b, 7, ContentType::Chat, b"other", &p).unwrap();
    assert_eq!(sealed.header.item_version, 7);
    assert_eq!(
        open_item(&sealed, space, a, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_item(&sealed, SpaceId([0; 32]), b, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn read_item_reports_history_failure() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let item = a.post_item(&mut s, sp, b"old");
    a.update_space(&mut s, sp).unwrap();
    let group = a.spaces.get_mut(&sp).unwrap();
    let newest = group.current_history_key().unwrap().clone();
    *group.history_mut() = HistoryChain::new();
    group.history_mut().insert(newest);
    use gotthard_testkit::DeliveryServer;
    for k in s.list_blobs(b"wrap/") {
        let mut wrap = s.get_blob(&k).unwrap();
        *wrap.last_mut().unwrap() ^= 1;
        s.put_blob(k, wrap);
    }
    assert_eq!(
        a.read_item(&mut s, sp, item),
        Err(CoreError::AuthorSignatureInvalid)
    );
}

#[test]
fn open_item_version_checks_revision_and_format() {
    use gotthard_core::chunked::{ItemFormat, ObjectId};
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x88);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();

    let v1 = seal_item(&key, item_id, 1, ContentType::Mail, b"rev 1", &p).unwrap();
    let v2 = seal_item(&key, item_id, 2, ContentType::Mail, b"rev 2", &p).unwrap();

    let open = |sealed: &SealedItem, revision, format, keys: &HistoryChain| {
        open_item_version(sealed, space, item_id, revision, format, keys, p.crypto())
    };

    assert_eq!(
        open(&v1, 1, ItemFormat::SingleShot, &chain)
            .unwrap()
            .as_slice(),
        b"rev 1"
    );
    assert_eq!(
        open(&v2, 2, ItemFormat::SingleShot, &chain)
            .unwrap()
            .as_slice(),
        b"rev 2"
    );
    let chunked = ItemFormat::Chunked {
        object_id: ObjectId([1; 32]),
    };
    assert_eq!(
        open(&v2, 2, chunked, &chain).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    let empty = HistoryChain::new();
    assert_eq!(
        open(&v2, 2, chunked, &empty).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    // Serving genuine v1 when v2 is expected fails.
    assert_eq!(
        open(&v1, 2, ItemFormat::SingleShot, &chain).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    // Rewriting header version on v1 to 2 also fails AEAD.
    let mut forged = v1.clone();
    forged.header.item_version = 2;
    assert_eq!(
        open(&forged, 2, ItemFormat::SingleShot, &chain).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    // Protocol version and suite checks still run before item_version and key lookup.
    let mut bad_proto = v1.clone();
    bad_proto.header.version_tag = PROTOCOL_VERSION + 1;
    assert_eq!(
        open(&bad_proto, 2, ItemFormat::SingleShot, &empty).unwrap_err(),
        CoreError::UnsupportedVersion(PROTOCOL_VERSION + 1)
    );
    let mut bad_suite = v1;
    bad_suite.header.suite = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    assert_eq!(
        open(&bad_suite, 2, ItemFormat::SingleShot, &empty).unwrap_err(),
        CoreError::UnsupportedSuite
    );
}

#[test]
fn read_item_with_ref_and_version_client_paths() {
    use gotthard_core::chunked::{ItemFormat, ObjectId};
    use gotthard_testkit::{item_blob_key, DeliveryServer};

    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let item = a.post_item(&mut s, sp, b"trusted ref payload");
    let sealed: SealedItem = decode_exact(&s.get_blob(&item_blob_key(sp, item)).unwrap()).unwrap();
    let single_ref = sealed.trusted_ref();

    // Advance one epoch and drop the older epoch key so opening must unwrap history.
    a.update_space(&mut s, sp).unwrap();
    let group = a.spaces.get_mut(&sp).unwrap();
    let newest = group.current_history_key().unwrap().clone();
    *group.history_mut() = HistoryChain::new();
    group.history_mut().insert(newest);

    // A chunked TrustedItemRef is rejected before any history unwrap or decrypt.
    let mut chunked_ref = single_ref;
    chunked_ref.format = ItemFormat::Chunked {
        object_id: ObjectId([0xAB; 32]),
    };
    assert_eq!(
        a.read_item_with_ref(&mut s, &chunked_ref),
        Err(CoreError::ItemOpenFailed)
    );
    assert!(a.spaces[&sp].history().get(sp, single_ref.epoch).is_none());

    // A mismatched expected version is also rejected before any history unwrap.
    assert_eq!(
        a.read_item_version(&mut s, sp, item, 2),
        Err(CoreError::ItemOpenFailed)
    );
    assert!(a.spaces[&sp].history().get(sp, single_ref.epoch).is_none());

    // Matching single-shot TrustedItemRef unwraps history and opens the item.
    assert_eq!(
        a.read_item_with_ref(&mut s, &single_ref).unwrap(),
        b"trusted ref payload"
    );
    assert_eq!(
        a.read_item_version(&mut s, sp, item, 1).unwrap(),
        b"trusted ref payload"
    );
}
