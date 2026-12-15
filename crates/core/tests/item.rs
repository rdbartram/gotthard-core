use gotthard_core::{
    account::Account,
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    chunked::ItemFormat,
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{HistoryChain, HistoryKey},
    item::{
        open_item, open_item_version, open_item_with_ref, seal_item, seal_item_with_hash,
        ContentType, ItemHeader, SealedItem, MAX_SINGLE_ITEM_BYTES,
    },
    labels,
    recovery::{observe_recovery, start_recovery},
    roster::{RosterView, RECOVERY_DELAY_SECS},
    space::{HistoryAccess, SpaceRule},
    AccountId, CoreError, ItemId, SpaceId, VecSink, GOTTHARD_SUITE, MAX_WIRE_MESSAGE_BYTES,
    PROTOCOL_VERSION,
};
use gotthard_testkit::{
    item_blob_key, sample, Attack, DeliveryServer, HonestServer, MaliciousServer, TestClient,
};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
        SignatureScheme,
    },
    OpenMlsProvider,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use tls_codec::{SecretVLBytes, Serialize, TlsSerialize, TlsSize, VLByteSlice};

const TAG_LEN: usize = 16;

fn test_key(p: &Provider, space: SpaceId, epoch: u64, byte: u8) -> HistoryKey {
    let _ = p;
    HistoryKey::from_bytes(space, epoch, [byte; 32])
}

struct TestAuthor {
    device: Device,
    roster: RosterView,
}

impl TestAuthor {
    fn new(p: &Provider) -> Self {
        let account_id = AccountId::random(p.rand()).unwrap();
        let device = Device::generate(p, account_id).unwrap();
        let (code, rec_pk) = generate_recovery_key(p).unwrap();
        let rec_seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
        let (mut account, _) =
            Account::create(p, &device, rec_pk, rec_seal_pk, None, sample(1_000)).unwrap();
        let roster = account.roster().clone();
        Self { device, roster }
    }

    fn author_ref(&self) -> AuthorRef {
        AuthorRef {
            account: self.device.account,
            device: self.device.id,
            roster_version: 0,
        }
    }

    fn member(&self, space: SpaceId, first_epoch: u64, last_epoch: u64) -> SpaceMembershipInterval {
        SpaceMembershipInterval {
            space,
            account: self.device.account,
            first_epoch,
            last_epoch,
        }
    }
}

struct CountingCrypto<'a, C> {
    inner: &'a C,
    aead_decrypt_calls: AtomicUsize,
    hkdf_expand_calls: AtomicUsize,
    verify_sig_calls: AtomicUsize,
}

impl<'a, C> CountingCrypto<'a, C> {
    fn new(inner: &'a C) -> Self {
        Self {
            inner,
            aead_decrypt_calls: AtomicUsize::new(0),
            hkdf_expand_calls: AtomicUsize::new(0),
            verify_sig_calls: AtomicUsize::new(0),
        }
    }

    fn reset(&self) {
        self.aead_decrypt_calls.store(0, Ordering::Relaxed);
        self.hkdf_expand_calls.store(0, Ordering::Relaxed);
        self.verify_sig_calls.store(0, Ordering::Relaxed);
    }

    fn aead_decrypts(&self) -> usize {
        self.aead_decrypt_calls.load(Ordering::Relaxed)
    }

    fn hkdf_expands(&self) -> usize {
        self.hkdf_expand_calls.load(Ordering::Relaxed)
    }

    fn verify_sigs(&self) -> usize {
        self.verify_sig_calls.load(Ordering::Relaxed)
    }
}

impl<C: OpenMlsCrypto> OpenMlsCrypto for CountingCrypto<'_, C> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        self.inner.supports(ciphersuite)
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.inner.supported_ciphersuites()
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.hkdf_expand_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_nonce: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.aead_decrypt_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.aead_decrypt(alg, key, ct_nonce, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.inner.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.verify_sig_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
        self.inner.hpke_setup_sender_and_export(
            config,
            pk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        self.inner.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        self.inner.derive_hpke_keypair(config, ikm)
    }
}

#[test]
fn seal_open_roundtrip() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x11);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let mut sink = VecSink::default();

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
        let (sealed, obj_hash) = seal_item_with_hash(
            &key,
            item_id,
            1,
            ct_kind,
            pt,
            author.device.signer(),
            author.author_ref(),
            &p,
        )
        .unwrap();
        assert_eq!(sealed.header.version_tag, PROTOCOL_VERSION);
        assert_eq!(sealed.header.suite, u16::from(GOTTHARD_SUITE));
        assert_eq!(sealed.header.space, space);
        assert_eq!(sealed.header.epoch, 1);
        assert_eq!(sealed.header.item, item_id);
        assert_eq!(sealed.header.item_version, 1);
        assert_eq!(sealed.header.content_type, ct_kind);
        assert_eq!(sealed.author.account, author.device.account);
        assert_eq!(sealed.author.device, author.device.id);
        assert_eq!(sealed.author.roster_version, 0);
        assert_ne!(obj_hash, [0u8; 32]);

        // Wire round-trip via decode_exact.
        let wire = sealed.tls_serialize_detached().unwrap();
        let decoded: SealedItem = decode_exact(&wire).unwrap();
        assert_eq!(decoded, sealed);

        let membership = [author.member(space, 1, 1)];
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        let opened = open_item(
            &decoded,
            space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap();
        assert_eq!(opened.as_slice(), pt);
    }
    assert!(sink.0.is_empty());
}

#[test]
fn same_item_id_twice_gives_distinct_nonce_and_ct() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 2, 0x22);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();
    let mut sink = VecSink::default();

    let a = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"same body",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    let b = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"same body",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();

    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ct, b.ct);
    let membership = [author.member(space, 2, 2)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &a,
            space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap()
        .as_slice(),
        b"same body"
    );
    assert_eq!(
        open_item(
            &b,
            space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap()
        .as_slice(),
        b"same body"
    );
}

#[test]
fn tampered_header_field_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space_a = SpaceId::random(p.rand()).unwrap();
    let space_b = SpaceId::random(p.rand()).unwrap();
    let key_a1 = test_key(&p, space_a, 1, 0x31);
    let key_a2 = test_key(&p, space_a, 2, 0x32);
    let key_b1 = test_key(&p, space_b, 1, 0x33);

    let mut chain = HistoryChain::new();
    chain.insert(key_a1.clone());
    chain.insert(key_a2);
    chain.insert(key_b1);
    let mut sink = VecSink::default();

    let item_id = ItemId::random(p.rand()).unwrap();
    let sealed = seal_item(
        &key_a1,
        item_id,
        1,
        ContentType::Mail,
        b"secret",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();

    let space_c = SpaceId::random(p.rand()).unwrap();
    let membership = [
        author.member(space_a, 1, 99),
        author.member(space_b, 1, 99),
        author.member(space_c, 1, 99),
    ];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };

    // Tampering space without re-signing fails authorship before key lookup / AEAD.
    let mut bad_space = sealed.clone();
    bad_space.header.space = space_b;
    assert_eq!(
        open_item(
            &bad_space,
            bad_space.header.space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    bad_space.header.space = space_c;
    assert_eq!(
        open_item(
            &bad_space,
            bad_space.header.space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );

    // Tampering epoch without re-signing fails authorship before key lookup / AEAD.
    let mut bad_epoch = sealed.clone();
    bad_epoch.header.epoch = 2;
    assert_eq!(
        open_item(
            &bad_epoch,
            space_a,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    bad_epoch.header.epoch = 99;
    assert_eq!(
        open_item(
            &bad_epoch,
            space_a,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );

    // Tampering item ID with mismatched expected_item -> ItemOpenFailed before signature lookup.
    let mut bad_item = sealed.clone();
    bad_item.header.item.0[0] ^= 0xff;
    assert_eq!(
        open_item(
            &bad_item,
            space_a,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Both the item version and content type are authenticated by AuthorSig before AEAD.
    let mut changed = sealed.clone();
    changed.header.item_version += 1;
    assert_eq!(
        open_item(
            &changed,
            space_a,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );

    let mut bad_ct = sealed.clone();
    bad_ct.header.content_type = ContentType::File;
    assert_eq!(
        open_item(
            &bad_ct,
            space_a,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );

    // Version check runs before authorship and key lookup (even against an empty chain).
    let empty_chain = HistoryChain::new();
    let mut bad_version = sealed.clone();
    bad_version.header.version_tag = 1;
    assert_eq!(
        open_item(
            &bad_version,
            space_a,
            item_id,
            &empty_chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::UnsupportedVersion(1)
    );

    // Classic suite check runs before authorship and key lookup (even against an empty chain).
    let mut bad_suite = sealed;
    bad_suite.header.suite = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    assert_eq!(
        open_item(
            &bad_suite,
            space_a,
            item_id,
            &empty_chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::UnsupportedSuite
    );
}

fn resign_item(sealed: &mut SealedItem, author: &TestAuthor, crypto: &impl OpenMlsCrypto) {
    let aad = sealed.header.tls_serialize_detached().unwrap();
    let ct_hash = ciphertext_hash(&sealed.nonce, &sealed.ct, crypto).unwrap();
    sealed.author = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        author.device.signer(),
        author.author_ref(),
        crypto,
    )
    .unwrap()
    .0;
}

#[test]
fn item_key_differs_per_item_and_epoch() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    // Use identical raw H bytes at epochs 1 and 2 so any difference comes purely from HKDF info.
    let h1 = test_key(&p, space, 1, 0x44);
    let h2 = test_key(&p, space, 2, 0x44);
    let mut chain = HistoryChain::new();
    chain.insert(h1.clone());
    chain.insert(h2);
    let mut sink = VecSink::default();

    let item_a = ItemId::random(p.rand()).unwrap();
    let item_b = ItemId::random(p.rand()).unwrap();
    let sealed = seal_item(
        &h1,
        item_a,
        1,
        ContentType::File,
        b"payload",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();

    let membership = [author.member(space, 1, 2)];

    // Without re-signing, opening under a different item ID or epoch fails authorship first.
    let mut other_item = sealed.clone();
    other_item.header.item = item_b;
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        assert_eq!(
            open_item(
                &other_item,
                space,
                item_b,
                &chain,
                &mut dir,
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::AuthorSignatureInvalid
        );
    }
    // Even if re-signed by the valid author, HKDF + AEAD still refuse opening under another item ID.
    resign_item(&mut other_item, &author, p.crypto());
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        assert_eq!(
            open_item(
                &other_item,
                space,
                item_b,
                &chain,
                &mut dir,
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }

    // Same for another epoch (even with identical H bytes).
    let mut other_epoch = sealed;
    other_epoch.header.epoch = 2;
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        assert_eq!(
            open_item(
                &other_epoch,
                space,
                item_a,
                &chain,
                &mut dir,
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::AuthorSignatureInvalid
        );
    }
    resign_item(&mut other_epoch, &author, p.crypto());
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        assert_eq!(
            open_item(
                &other_epoch,
                space,
                item_a,
                &chain,
                &mut dir,
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }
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

    // A new member joining after the 10 commits under Allow unwraps the chain, but without
    // authenticated historical membership records from epoch 1 default `read_item` fails closed.
    alice
        .add_person(&mut server, space, charlie.device.account)
        .unwrap();
    charlie.sync(&mut server, sample(20)).unwrap();
    assert_eq!(charlie.spaces[&space].epoch(), 12);
    assert_eq!(
        charlie.read_item(&mut server, space, item_id),
        Err(CoreError::AuthorUnknown)
    );
    // Supplying Alice's authenticated observed membership records lets Charlie verify and open it.
    let sealed: SealedItem =
        decode_exact(&server.get_blob(&item_blob_key(space, item_id)).unwrap()).unwrap();
    let item_ref = sealed.trusted_ref();
    assert_eq!(
        charlie
            .read_item_with_membership(&mut server, &item_ref, &alice.space_membership(space))
            .unwrap(),
        pt
    );
}

#[test]
fn late_joiner_backdated_item_rejected_via_default_read_item() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(1_000));
    let (mut charlie, _) = TestClient::first_device(&mut server, sample(1_000));

    // Epoch 0: Alice creates an Allow space and posts an item.
    let space = alice.create_space(
        &mut server,
        SpaceRule {
            history_for_new_people: HistoryAccess::Allow,
        },
    );
    let alice_e0_id = alice.post_item(&mut server, space, b"alice epoch 0");
    let alice_e0_sealed: SealedItem =
        decode_exact(&server.get_blob(&item_blob_key(space, alice_e0_id)).unwrap()).unwrap();
    let alice_e0_ref = alice_e0_sealed.trusted_ref();

    // Epoch 1: Alice advances, then Epoch 2: Alice adds Charlie.
    alice.update_space(&mut server, space).unwrap();
    alice
        .add_person(&mut server, space, charlie.device.account)
        .unwrap();
    charlie.sync(&mut server, sample(1_100)).unwrap();
    assert_eq!(charlie.spaces[&space].epoch(), 2);

    // Under Allow, Charlie reads Alice's epoch-0 item with Alice's observed membership records,
    // which legitimately unwraps H(0) into Charlie's local history chain.
    assert_eq!(
        charlie
            .read_item_with_membership(&mut server, &alice_e0_ref, &alice.space_membership(space))
            .unwrap(),
        b"alice epoch 0"
    );
    let h0 = charlie.spaces[&space]
        .history()
        .get(space, 0)
        .unwrap()
        .clone();

    // Charlie (who only joined at epoch 2) now attempts to backdate a validly signed item to
    // epoch 0 using H(0) and Charlie's own active device key.
    let backdated_id = ItemId::random(charlie.p.rand()).unwrap();
    let backdated = seal_item(
        &h0,
        backdated_id,
        1,
        ContentType::Mail,
        b"backdated by late joiner",
        charlie.device.signer(),
        AuthorRef {
            account: charlie.device.account,
            device: charlie.device.id,
            roster_version: 0,
        },
        &charlie.p,
    )
    .unwrap();
    let backdated_ref = backdated.trusted_ref();
    server.put_blob(
        item_blob_key(space, backdated_id),
        backdated.tls_serialize_detached().unwrap(),
    );

    // Default `read_item` on BOTH Alice (who observed epochs 0..=2) and Charlie (who observed
    // epoch 2) MUST reject the backdated item with AuthorUnknown.
    assert_eq!(
        alice.read_item(&mut server, space, backdated_id),
        Err(CoreError::AuthorUnknown)
    );
    assert_eq!(
        charlie.read_item(&mut server, space, backdated_id),
        Err(CoreError::AuthorUnknown)
    );

    // Prove directly against core with CountingCrypto that rejection happens before signature
    // verification, HKDF, or AEAD decryption even when Charlie's valid roster is present.
    let mut rosters = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (charlie.device.account, charlie.account.roster().clone()),
    ]);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut rosters,
        membership: &alice.space_membership(space),
    };
    let counting_p = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_p.crypto());
    let mut sink = VecSink::default();
    assert_eq!(
        open_item_with_ref(
            &backdated,
            &backdated_ref,
            alice.spaces[&space].history(),
            &mut dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
    assert_eq!(counting.verify_sigs(), 0);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    // Positive control: an item Charlie posts at epoch 2 (when Charlie IS a member) opens via
    // default `read_item` on both Alice and Charlie.
    let charlie_e2_id = charlie.post_item(&mut server, space, b"charlie epoch 2");
    assert_eq!(
        alice.read_item(&mut server, space, charlie_e2_id).unwrap(),
        b"charlie epoch 2"
    );
    assert_eq!(
        charlie
            .read_item(&mut server, space, charlie_e2_id)
            .unwrap(),
        b"charlie epoch 2"
    );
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
    // Bob is stuck at epoch 1 and has no authenticated membership record for epoch 2.
    assert_eq!(
        bob.read_item(&mut server, space, after).unwrap_err(),
        CoreError::AuthorUnknown
    );
    // Even if Bob is handed an epoch-2 membership interval for Alice, Bob lacks H(2) and still cannot open it.
    let after_sealed: SealedItem =
        decode_exact(&server.get_blob(&item_blob_key(space, after)).unwrap()).unwrap();
    let after_ref = after_sealed.trusted_ref();
    let forged_interval = [SpaceMembershipInterval {
        space,
        account: alice.device.account,
        first_epoch: 0,
        last_epoch: 2,
    }];
    assert_eq!(
        bob.read_item_with_membership(&mut server, &after_ref, &forged_interval)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn padded_lengths_hit_buckets() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x55);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let mut sink = VecSink::default();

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
        let sealed = seal_item(
            &key,
            item_id,
            1,
            ContentType::File,
            &pt,
            author.device.signer(),
            author.author_ref(),
            &p,
        )
        .unwrap();
        assert_eq!(
            sealed.ct.len(),
            bucket + TAG_LEN,
            "plaintext len {pt_len} should land in bucket {bucket}"
        );
        let membership = [author.member(space, 1, 1)];
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        let opened = open_item(
            &sealed,
            space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap();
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
    author: &TestAuthor,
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
    let ct_hash = ciphertext_hash(&nonce, &ct, p.crypto()).unwrap();
    let (author_sig, _) = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        author.device.signer(),
        author.author_ref(),
        p.crypto(),
    )
    .unwrap();
    SealedItem {
        header,
        nonce,
        ct,
        author: author_sig,
    }
}

#[test]
fn bad_padding_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x66);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let mut sink = VecSink::default();

    let header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space,
        epoch: 1,
        item: ItemId::random(p.rand()).unwrap(),
        item_version: 1,
        content_type: ContentType::Mail,
    };

    let membership = [author.member(space, 1, 1)];

    // 1. All-zero 256-byte block (missing 0x80 marker).
    let all_zeros = vec![0x00; 256];
    let s1 = encrypt_raw_payload(&p, &key, header, &all_zeros, &author);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &s1,
            space,
            header.item,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 2. Last non-zero byte is 0x01 instead of 0x80.
    let mut wrong_marker = vec![0x00; 256];
    wrong_marker[0] = b'x';
    wrong_marker[1] = 0x01;
    let s2 = encrypt_raw_payload(&p, &key, header, &wrong_marker, &author);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &s2,
            space,
            header.item,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 3. Empty decrypted payload (0 bytes, no marker, not a bucket).
    let s3 = encrypt_raw_payload(&p, &key, header, &[], &author);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &s3,
            space,
            header.item,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 4. Valid 0x80 + zeros but non-bucket total length (100 bytes).
    let mut non_bucket = vec![0x00; 100];
    non_bucket[0] = b'a';
    non_bucket[1] = 0x80;
    let s4 = encrypt_raw_payload(&p, &key, header, &non_bucket, &author);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &s4,
            space,
            header.item,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 5. Valid 0x80 + zeros in a valid bucket, but over-padded (10 bytes padded to 1 KiB instead of 256 B).
    let mut over_padded = vec![0x00; 1_024];
    over_padded[..10].fill(b'b');
    over_padded[10] = 0x80;
    let s5 = encrypt_raw_payload(&p, &key, header, &over_padded, &author);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &s5,
            space,
            header.item,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn single_shot_cap_unchanged_with_signature() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x77);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();
    let mut sink = VecSink::default();

    assert_eq!(MAX_SINGLE_ITEM_BYTES, 983_039);

    let max_pt = vec![0x42; MAX_SINGLE_ITEM_BYTES];
    let sealed = seal_item(
        &key,
        item_id,
        1,
        ContentType::File,
        &max_pt,
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    assert_eq!(sealed.ct.len(), 983_040 + TAG_LEN);

    // Exact wire size with AuthorSig.sig encoded as TLS opaque sig<V> (spec/01 at 35b16b4):
    // 65 (ItemHeader) + 12 (nonce) + 4 (ct length varint) + 983_056 (960 KiB bucket + 16 tag)
    // + 122 (AuthorSig: 32 account + 16 device + 8 roster_version + 2 varint 0x4040 + 64 Ed25519 sig)
    // = 983_259 bytes (2 bytes over fixed sig[64]'s 983_257 due to the 2-byte TLS varint).
    let wire = sealed.tls_serialize_detached().unwrap();
    assert_eq!(wire.len(), 983_259);
    assert!(wire.len() <= MAX_WIRE_MESSAGE_BYTES);

    let decoded = decode_exact::<SealedItem>(&wire).unwrap();
    let membership = [author.member(space, 1, 1)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    let opened = open_item(
        &decoded,
        space,
        item_id,
        &chain,
        &mut dir,
        sample(1_100),
        p.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), max_pt.as_slice());

    let too_big = vec![0x42; MAX_SINGLE_ITEM_BYTES + 1];
    assert_eq!(
        seal_item(
            &key,
            item_id,
            1,
            ContentType::File,
            &too_big,
            author.device.signer(),
            author.author_ref(),
            &p,
        )
        .unwrap_err(),
        CoreError::LimitExceeded { what: "item" }
    );
}

#[test]
fn item_bitflip_fails_signature_before_aead() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x51);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();
    let mut sink = VecSink::default();

    let sealed = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"verify before decrypt",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    let trusted = sealed.trusted_ref();
    let counting = CountingCrypto::new(p.crypto());
    let membership = [author.member(space, 1, 1)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };

    // Positive control: intact item runs signature verification, HKDF, and AEAD once each.
    let opened = open_item_with_ref(
        &sealed,
        &trusted,
        &chain,
        &mut dir,
        sample(1_100),
        &counting,
        &mut sink,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), b"verify before decrypt");
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 1);
    assert_eq!(counting.aead_decrypts(), 1);

    // 1. Ciphertext bitflip fails signature before HKDF or AEAD.
    counting.reset();
    let mut bad_ct = sealed.clone();
    bad_ct.ct[0] ^= 0x01;
    assert_eq!(
        open_item_with_ref(
            &bad_ct,
            &trusted,
            &chain,
            &mut dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    // 2. Nonce bitflip fails signature before HKDF or AEAD.
    counting.reset();
    let mut bad_nonce = sealed.clone();
    bad_nonce.nonce[0] ^= 0x80;
    assert_eq!(
        open_item_with_ref(
            &bad_nonce,
            &trusted,
            &chain,
            &mut dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    // 3. Signature bitflip fails signature before HKDF or AEAD.
    counting.reset();
    let mut bad_sig = sealed.clone();
    bad_sig.author.sig[0] ^= 0x40;
    assert_eq!(
        open_item_with_ref(
            &bad_sig,
            &trusted,
            &chain,
            &mut dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    // 4. Header mutation (under open_item where content_type is not pinned) fails signature before HKDF or AEAD.
    counting.reset();
    let mut bad_header = sealed;
    bad_header.header.content_type = ContentType::Chat;
    assert_eq!(
        open_item(
            &bad_header,
            space,
            item_id,
            &chain,
            &mut dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);
}

#[test]
fn item_signed_by_non_member_device_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let (eve, _) = TestClient::first_device(&mut server, sample(1_000));
    let space = alice.create_space(&mut server, SpaceRule::default());
    let key = alice.spaces[&space].current_history_key().unwrap().clone();
    let item_id = ItemId::random(alice.p.rand()).unwrap();

    // 1. An outsider account (Eve, NOT a member of `space`) somehow obtains `H(e)` and seals a valid item.
    //    Both `open_item_with_ref` (against Alice's roster) and `TestClient::read_item` (against the
    //    space-scoped directory) must reject with AuthorUnknown before AEAD.
    let eve_sealed = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"forged by non-member account",
        eve.device.signer(),
        AuthorRef {
            account: eve.device.account,
            device: eve.device.id,
            roster_version: 0,
        },
        &eve.p,
    )
    .unwrap();
    let eve_ref = eve_sealed.trusted_ref();
    let counting_provider = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_provider.crypto());
    let mut sink = VecSink::default();
    let mut alice_roster = alice.account.roster().clone();
    let alice_membership = [SpaceMembershipInterval {
        space,
        account: alice.device.account,
        first_epoch: 0,
        last_epoch: 0,
    }];
    let mut alice_dir = SpaceAuthorDirectory {
        rosters: &mut alice_roster,
        membership: &alice_membership,
    };
    assert_eq!(
        open_item_with_ref(
            &eve_sealed,
            &eve_ref,
            alice.spaces[&space].history(),
            &mut alice_dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
    assert_eq!(counting.aead_decrypts(), 0);

    server.put_blob(
        item_blob_key(space, item_id),
        eve_sealed.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        alice.read_item(&mut server, space, item_id),
        Err(CoreError::AuthorUnknown)
    );

    // 2. An unlisted rogue device claiming Alice's own account is rejected with AuthorUnknown before AEAD.
    let rogue = Device::generate(&alice.p, alice.device.account).unwrap();
    let rogue_sealed = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"forged by unlisted device",
        rogue.signer(),
        AuthorRef {
            account: alice.device.account,
            device: rogue.id,
            roster_version: 0,
        },
        &alice.p,
    )
    .unwrap();
    counting.reset();
    assert_eq!(
        open_item_with_ref(
            &rogue_sealed,
            &rogue_sealed.trusted_ref(),
            alice.spaces[&space].history(),
            &mut alice_dir,
            sample(1_100),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
    assert_eq!(counting.aead_decrypts(), 0);

    // 3. A device removed by recovery (with no removal seal installed) fails closed with
    //    AuthorRemovedUnsealed before AEAD.
    let legit_sealed = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"written before loss",
        alice.device.signer(),
        AuthorRef {
            account: alice.device.account,
            device: alice.device.id,
            roster_version: 0,
        },
        &alice.p,
    )
    .unwrap();
    let chain: Vec<_> = alice_roster.history().cloned().collect();
    let p_new = Provider::new().unwrap();
    let new_dev = Device::generate(&p_new, alice.device.account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_dev, sample(2_000)).unwrap();
    let mut recovered_roster = observe_recovery(
        &chain,
        proposal,
        sample(2_000),
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let mut recovered_dir = SpaceAuthorDirectory {
        rosters: &mut recovered_roster,
        membership: &alice_membership,
    };
    counting.reset();
    assert_eq!(
        open_item_with_ref(
            &legit_sealed,
            &legit_sealed.trusted_ref(),
            alice.spaces[&space].history(),
            &mut recovered_dir,
            sample(2_000 + RECOVERY_DELAY_SECS),
            &counting,
            &mut sink,
        ),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);
}

#[test]
fn item_valid_roster_without_space_membership_at_epoch_rejected() {
    let p = Provider::new().unwrap();
    let alice = TestAuthor::new(&p);
    let eve = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let other_space = SpaceId::random(p.rand()).unwrap();
    let item_id = ItemId::random(p.rand()).unwrap();

    // Populate the history chain with valid keys for all tested spaces and epochs so
    // rejection can come ONLY from the core SpaceAuthorDirectory membership check.
    let h_e0 = test_key(&p, space, 0, 0x10);
    let h_e1 = test_key(&p, space, 1, 0x11);
    let h_e2 = test_key(&p, space, 2, 0x12);
    let h_e3 = test_key(&p, space, 3, 0x13);
    let h_other = test_key(&p, other_space, 1, 0x14);
    let mut chain = HistoryChain::new();
    for k in [&h_e0, &h_e1, &h_e2, &h_e3, &h_other] {
        chain.insert(k.clone());
    }

    // Both Alice and Eve have valid, active account rosters in the directory, but ONLY Alice
    // has an authenticated space membership interval — and only for `(space, 1..=2)`.
    let mut rosters = BTreeMap::from([
        (alice.device.account, alice.roster.clone()),
        (eve.device.account, eve.roster.clone()),
    ]);
    let membership = [alice.member(space, 1, 2)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut rosters,
        membership: &membership,
    };

    let counting = CountingCrypto::new(p.crypto());
    let mut sink = VecSink::default();

    // 1. Eve has a valid roster and genuine signature over H(space, 1), but NO membership interval.
    let eve_item = seal_item(
        &h_e1,
        item_id,
        1,
        ContentType::Mail,
        b"eve has valid roster but is not a space member",
        eve.device.signer(),
        eve.author_ref(),
        &p,
    )
    .unwrap();
    // 2. Alice before her membership interval (epoch 0 < first_epoch 1).
    let alice_before = seal_item(
        &h_e0,
        item_id,
        1,
        ContentType::Mail,
        b"before alice joined",
        alice.device.signer(),
        alice.author_ref(),
        &p,
    )
    .unwrap();
    // 3. Alice after her membership interval (epoch 3 > last_epoch 2).
    let alice_after = seal_item(
        &h_e3,
        item_id,
        1,
        ContentType::Mail,
        b"after alice left",
        alice.device.signer(),
        alice.author_ref(),
        &p,
    )
    .unwrap();
    // 4. Alice in another space where she has no membership interval.
    let alice_other_space = seal_item(
        &h_other,
        item_id,
        1,
        ContentType::Mail,
        b"wrong space",
        alice.device.signer(),
        alice.author_ref(),
        &p,
    )
    .unwrap();

    for rejected in [&eve_item, &alice_before, &alice_after, &alice_other_space] {
        let trusted = rejected.trusted_ref();
        counting.reset();
        assert_eq!(
            open_item_with_ref(
                rejected,
                &trusted,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            ),
            Err(CoreError::AuthorUnknown)
        );
        assert_eq!(
            open_item_version(
                rejected,
                rejected.header.space,
                rejected.header.item,
                rejected.header.item_version,
                ItemFormat::SingleShot,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            ),
            Err(CoreError::AuthorUnknown)
        );
        assert_eq!(
            open_item(
                rejected,
                rejected.header.space,
                rejected.header.item,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            ),
            Err(CoreError::AuthorUnknown)
        );
        assert_eq!(counting.verify_sigs(), 0);
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);
    }

    // Positive controls: Alice inside `(space, 1..=2)` opens cleanly on all three entry points.
    for (h, msg) in [(&h_e1, b"epoch 1 ok".as_slice()), (&h_e2, b"epoch 2 ok")] {
        let valid = seal_item(
            h,
            item_id,
            1,
            ContentType::Mail,
            msg,
            alice.device.signer(),
            alice.author_ref(),
            &p,
        )
        .unwrap();
        let trusted = valid.trusted_ref();
        assert_eq!(
            open_item_with_ref(
                &valid,
                &trusted,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            )
            .unwrap()
            .as_slice(),
            msg
        );
        assert_eq!(
            open_item_version(
                &valid,
                space,
                item_id,
                1,
                ItemFormat::SingleShot,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            )
            .unwrap()
            .as_slice(),
            msg
        );
        assert_eq!(
            open_item(
                &valid,
                space,
                item_id,
                &chain,
                &mut dir,
                sample(1_100),
                &counting,
                &mut sink,
            )
            .unwrap()
            .as_slice(),
            msg
        );
    }
}

#[test]
fn wrong_domain_kdf_fails_with_valid_signature() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let item = ItemId::random(p.rand()).unwrap();
    let history = HistoryKey::from_bytes(space, 1, [0x42; 32]);
    let mut chain = HistoryChain::new();
    chain.insert(history.clone());

    let mut sealed = seal_item(
        &history,
        item,
        1,
        ContentType::Mail,
        b"",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    let aad = sealed.header.tls_serialize_detached().unwrap();
    let wrong_info = RawItemKeyInfo {
        label: VLByteSlice(labels::HISTORY_WRAP.as_bytes()),
        header: sealed.header,
    }
    .tls_serialize_detached()
    .unwrap();
    let wrong_key = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            history.as_bytes(),
            &wrong_info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let mut padded = [0u8; 256];
    padded[0] = 0x80;
    sealed.ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            wrong_key.as_slice(),
            &padded,
            &sealed.nonce,
            &aad,
        )
        .unwrap();
    resign_item(&mut sealed, &author, p.crypto());

    let mut sink = VecSink::default();
    let membership = [author.member(space, 1, 1)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item_with_ref(
            &sealed,
            &sealed.trusted_ref(),
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        ),
        Err(CoreError::ItemOpenFailed)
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
        let mut author = TestAuthor::new(&p);
        let space = SpaceId::random(p.rand()).unwrap();
        let key = HistoryKey::from_bytes(space, 1, [0x99; 32]);
        let mut chain = HistoryChain::new();
        chain.insert(key.clone());
        let item_id = ItemId::random(p.rand()).unwrap();
        let mut sink = VecSink::default();

        let mut sealed = seal_item(
            &key,
            item_id,
            1,
            ContentType::Chat,
            &pt,
            author.device.signer(),
            author.author_ref(),
            &p,
        )
        .unwrap();
        let idx = flip_idx_seed % sealed.ct.len();
        sealed.ct[idx] ^= 1u8 << flip_bit;

        let membership = [author.member(space, 1, 1)];
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        prop_assert_eq!(
            open_item(
                &sealed,
                space,
                item_id,
                &chain,
                &mut dir,
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::AuthorSignatureInvalid
        );
    }
}

// Layer coverage for the four server-tampering integration tests below:
// - `RelabelItem` and `SwapItem` are caught before authorship and key lookup by the expected
//   `(space, item)` check (`ItemOpenFailed`).
// - `RewriteItemEpoch` to an unreached epoch (5 on an epoch-0 space) is caught by the space
//   membership epoch check before signature verification and key lookup (`AuthorUnknown`);
//   rewriting to a member epoch is covered in `malicious_server::b_item_epoch_rewritten_fails_to_open`.
// - `FlipContentType` passes the unauthenticated `(space, item)` and membership checks and is
//   caught by authorship signature verification before key lookup / AEAD (`AuthorSignatureInvalid`).
fn reject_attack(attack: impl FnOnce(ItemId, ItemId) -> Attack, expected_err: CoreError) {
    let mut s = MaliciousServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let it = a.post_item(&mut s, sp, b"hello");
    let other = a.post_item(&mut s, sp, b"other");
    s.attack(attack(it, other));
    assert_eq!(a.read_item(&mut s, sp, it), Err(expected_err));
    s.clear_attacks();
    assert_eq!(a.read_item(&mut s, sp, it).unwrap(), b"hello");
}
#[test]
fn relabel_space_rejected() {
    reject_attack(
        |item, _| Attack::RelabelItem {
            item,
            to_space: SpaceId([7; 32]),
        },
        CoreError::ItemOpenFailed,
    );
}
#[test]
fn rewrite_epoch_rejected() {
    reject_attack(
        |item, _| Attack::RewriteItemEpoch { item, epoch: 5 },
        CoreError::AuthorUnknown,
    );
}

#[test]
fn swap_item_rejected() {
    reject_attack(
        |item, other| Attack::SwapItem { item, with: other },
        CoreError::ItemOpenFailed,
    );
}
#[test]
fn flip_content_type_rejected() {
    reject_attack(
        |item, _| Attack::FlipContentType { item },
        CoreError::AuthorSignatureInvalid,
    );
}

#[test]
fn authentic_item_b_cannot_answer_request_for_a() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 1);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let a = ItemId::random(p.rand()).unwrap();
    let b = ItemId::random(p.rand()).unwrap();
    let mut sink = VecSink::default();
    let sealed = seal_item(
        &key,
        b,
        7,
        ContentType::Chat,
        b"other",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    assert_eq!(sealed.header.item_version, 7);
    let membership = [author.member(space, 1, 1)];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut author.roster,
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &sealed,
            space,
            a,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_item(
            &sealed,
            SpaceId([0; 32]),
            b,
            &chain,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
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
    use gotthard_core::chunked::ObjectId;
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new(&p);
    let space = SpaceId::random(p.rand()).unwrap();
    let key = test_key(&p, space, 1, 0x88);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    let item_id = ItemId::random(p.rand()).unwrap();

    let v1 = seal_item(
        &key,
        item_id,
        1,
        ContentType::Mail,
        b"rev 1",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();
    let v2 = seal_item(
        &key,
        item_id,
        2,
        ContentType::Mail,
        b"rev 2",
        author.device.signer(),
        author.author_ref(),
        &p,
    )
    .unwrap();

    let membership = [author.member(space, 1, 1)];
    let mut open = |sealed: &SealedItem, revision, format, keys: &HistoryChain| {
        let mut sink = VecSink::default();
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut author.roster,
            membership: &membership,
        };
        open_item_version(
            sealed,
            space,
            item_id,
            revision,
            format,
            keys,
            &mut dir,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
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
    // Serving genuine v1 when v2 is expected fails before authorship.
    assert_eq!(
        open(&v1, 2, ItemFormat::SingleShot, &chain).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    // Rewriting header version on v1 to 2 fails signature verification before AEAD.
    let mut forged = v1.clone();
    forged.header.item_version = 2;
    assert_eq!(
        open(&forged, 2, ItemFormat::SingleShot, &chain).unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    // Protocol version and suite checks still run before item_version, authorship, and key lookup.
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
    use gotthard_core::chunked::ObjectId;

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

    let mut invalid = sealed.clone();
    invalid.author.sig[0] ^= 1;
    s.put_blob(
        item_blob_key(sp, item),
        invalid.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        a.read_item_with_ref(&mut s, &single_ref),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert!(a.spaces[&sp].history().get(sp, single_ref.epoch).is_none());
    s.put_blob(
        item_blob_key(sp, item),
        sealed.tls_serialize_detached().unwrap(),
    );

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

#[path = "support/removal_coverage.rs"]
mod removal_coverage;
