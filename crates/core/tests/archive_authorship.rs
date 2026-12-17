//! Authorship tests for GOT-42 T5 signed account archive entries
//! (`crates/core/src/history.rs` archive functions and `crates/core/src/account.rs`).

use gotthard_core::{
    authorship::{ciphertext_hash, sign_object, AuthorRef, AuthorSig, SignedKind},
    decode_exact,
    device::Device,
    history::{ArchiveEntry, HistoryKey},
    labels,
    recovery::start_recovery,
    roster::{RosterChange, SignedRoster, SignerKind, RECOVERY_DELAY_SECS},
    space::SpaceRule,
    AccountId, CoreError, SecurityEvent, SpaceId, VecSink, GOTTHARD_SUITE, MAX_WIRE_MESSAGE_BYTES,
    PROTOCOL_VERSION,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{sample, DeliveryServer, HonestServer, TestClient};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    signatures::Signer,
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
        SignatureScheme,
    },
    OpenMlsProvider,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tls_codec::{SecretVLBytes, Serialize, TlsSerialize, TlsSize, VLByteSlice};

#[derive(TlsSerialize, TlsSize)]
struct RawArchiveInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account_id: AccountId,
    account_epoch: u64,
    space_id: SpaceId,
    space_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct RawArchiveAad {
    version: u16,
    account_id: AccountId,
    account_epoch: u64,
    space_id: SpaceId,
    space_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct RawArchivePayload {
    space_id: SpaceId,
    epoch: u64,
    history_key: [u8; 32],
    group_info: Vec<u8>,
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

/// Encrypt a genuine `ArchiveEntry` AEAD payload using only `H_acct(a)` (simulating a code
/// holder or other party holding `H_acct`), then attach a caller-chosen `AuthorSig`.
fn craft_archive_with_hacct(
    p: &Provider,
    account_id: AccountId,
    h_acct: &HistoryKey,
    space_key: &HistoryKey,
    group_info: &[u8],
    sign_fn: impl FnOnce(&[u8], [u8; 32]) -> AuthorSig,
) -> ArchiveEntry {
    let info = RawArchiveInfo {
        label: VLByteSlice(labels::ACCOUNT_ARCHIVE.as_bytes()),
        version: PROTOCOL_VERSION,
        account_id,
        account_epoch: h_acct.epoch,
        space_id: space_key.space,
        space_epoch: space_key.epoch,
    }
    .tls_serialize_detached()
    .unwrap();
    let aad = RawArchiveAad {
        version: PROTOCOL_VERSION,
        account_id,
        account_epoch: h_acct.epoch,
        space_id: space_key.space,
        space_epoch: space_key.epoch,
    }
    .tls_serialize_detached()
    .unwrap();
    let payload = RawArchivePayload {
        space_id: space_key.space,
        epoch: space_key.epoch,
        history_key: space_key.as_bytes().try_into().unwrap(),
        group_info: group_info.to_vec(),
    }
    .tls_serialize_detached()
    .unwrap();

    let k_arch = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            h_acct.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let nonce: [u8; 12] = p.rand().random_array().unwrap();
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_arch.as_slice(),
            &payload,
            &nonce,
            &aad,
        )
        .unwrap();
    let ct_hash = ciphertext_hash(&nonce, &ct, p.crypto()).unwrap();
    let author = sign_fn(&aad, ct_hash);
    ArchiveEntry {
        version_tag: PROTOCOL_VERSION,
        space: space_key.space,
        space_epoch: space_key.epoch,
        account_epoch: h_acct.epoch,
        nonce,
        ct,
        author,
    }
}

fn sign_with(
    p: &Provider,
    aad: &[u8],
    ct_hash: [u8; 32],
    signer: &impl Signer,
    author: AuthorRef,
) -> AuthorSig {
    sign_object(
        SignedKind::ArchiveEntry,
        aad,
        ct_hash,
        signer,
        author,
        p.crypto(),
    )
    .unwrap()
    .0
}

#[test]
fn archive_entry_forged_with_hacct_only_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let account = alice.device.account;
    let space = alice.create_space(&mut server, SpaceRule::default());
    let h_acct = alice.account.current_history_key().unwrap().clone();
    let legit_key = alice.spaces[&space].current_history_key().unwrap().clone();
    let legit_gi = alice.spaces[&space]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();

    // Positive control: authentic entry opens and runs verify + HKDF + AEAD.
    let legit_entry = alice
        .account
        .seal_archive(&alice.p, &legit_key, &legit_gi)
        .unwrap();
    let counting_p = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_p.crypto());
    let mut sink = VecSink::default();
    let (opened_key, opened_gi) = alice
        .account
        .open_archive(
            &legit_entry,
            account,
            h_acct.epoch,
            space,
            legit_key.epoch,
            sample(1_100),
            &counting,
            &mut sink,
        )
        .unwrap();
    assert_eq!(opened_key.as_bytes(), legit_key.as_bytes());
    assert_eq!(opened_gi, legit_gi);
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 1);
    assert_eq!(counting.aead_decrypts(), 1);

    // Code holder has H_acct(0) and the user recovery signing key, NOT Alice's device key.
    let rec_pk = alice
        .account
        .roster()
        .effective(sample(1_100))
        .recovery_signers[0]
        .signature_key
        .clone();
    let rec_signer = code.bind(&rec_pk, counting_p.crypto()).unwrap();
    let forged_space_key = HistoryKey::from_bytes(space, 0, [0xDE; 32]);
    let claimed_author = AuthorRef {
        account,
        device: alice.device.id,
        roster_version: 0,
    };

    // 1. Valid AEAD ciphertext signed with the user recovery key under Alice's device AuthorRef.
    let forged_rec_sig = craft_archive_with_hacct(
        &counting_p,
        account,
        &h_acct,
        &forged_space_key,
        &legit_gi,
        |aad, ct_hash| sign_with(&counting_p, aad, ct_hash, &rec_signer, claimed_author),
    );

    // 2. Valid AEAD ciphertext with fabricated 64-byte signature bytes.
    let forged_bogus_sig = craft_archive_with_hacct(
        &counting_p,
        account,
        &h_acct,
        &forged_space_key,
        &legit_gi,
        |_, _| AuthorSig {
            account,
            device: alice.device.id,
            roster_version: 0,
            sig: vec![0xAA; 64],
        },
    );

    // 3. Valid AEAD ciphertext reusing the authentic entry's detached AuthorSig.
    let forged_reused_sig = craft_archive_with_hacct(
        &counting_p,
        account,
        &h_acct,
        &forged_space_key,
        &legit_gi,
        |_, _| legit_entry.author.clone(),
    );

    for forged in [&forged_rec_sig, &forged_bogus_sig, &forged_reused_sig] {
        counting.reset();
        assert_eq!(
            alice
                .account
                .open_archive(
                    forged,
                    account,
                    h_acct.epoch,
                    space,
                    0,
                    sample(1_100),
                    &counting,
                    &mut sink,
                )
                .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
        assert_eq!(counting.verify_sigs(), 1);
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);

        counting.reset();
        assert_eq!(
            alice
                .account
                .open_all_archives(
                    std::slice::from_ref(forged),
                    sample(1_100),
                    &counting,
                    &mut sink
                )
                .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);

        counting.reset();
        assert_eq!(
            alice
                .account
                .archives_to_rejoin(
                    std::slice::from_ref(forged),
                    sample(1_100),
                    &counting,
                    &mut sink
                )
                .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);
    }
}

#[test]
fn archive_entry_signed_by_other_account_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(1_000));
    let (bob, _) = TestClient::first_device(&mut server, sample(1_000));
    let alice_acct = alice.device.account;
    let space = alice.create_space(&mut server, SpaceRule::default());
    let h_acct = alice.account.current_history_key().unwrap().clone();
    let space_key = HistoryKey::from_bytes(space, 0, [0x77; 32]);
    let gi = alice.spaces[&space]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();

    let counting_p = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_p.crypto());
    let mut sink = VecSink::default();

    // 1. Bob seals a valid AEAD payload under Alice's H_acct and signs with Bob's account AuthorRef.
    let bob_signed_own_acct = craft_archive_with_hacct(
        &counting_p,
        alice_acct,
        &h_acct,
        &space_key,
        &gi,
        |aad, ct_hash| {
            sign_with(
                &counting_p,
                aad,
                ct_hash,
                bob.device.signer(),
                AuthorRef {
                    account: bob.device.account,
                    device: bob.device.id,
                    roster_version: 0,
                },
            )
        },
    );

    // 2. Bob claims Alice's account ID with Bob's unlisted device ID.
    let bob_claimed_alice_acct_own_dev = craft_archive_with_hacct(
        &counting_p,
        alice_acct,
        &h_acct,
        &space_key,
        &gi,
        |aad, ct_hash| {
            sign_with(
                &counting_p,
                aad,
                ct_hash,
                bob.device.signer(),
                AuthorRef {
                    account: alice_acct,
                    device: bob.device.id,
                    roster_version: 0,
                },
            )
        },
    );

    // 3. Bob claims Alice's account ID and Alice's device ID, signing with Bob's key.
    let bob_claimed_alice_dev = craft_archive_with_hacct(
        &counting_p,
        alice_acct,
        &h_acct,
        &space_key,
        &gi,
        |aad, ct_hash| {
            sign_with(
                &counting_p,
                aad,
                ct_hash,
                bob.device.signer(),
                AuthorRef {
                    account: alice_acct,
                    device: alice.device.id,
                    roster_version: 0,
                },
            )
        },
    );

    for (entry, expected_err) in [
        (&bob_signed_own_acct, CoreError::AuthorUnknown),
        (&bob_claimed_alice_acct_own_dev, CoreError::AuthorUnknown),
        (&bob_claimed_alice_dev, CoreError::AuthorSignatureInvalid),
    ] {
        counting.reset();
        assert_eq!(
            alice
                .account
                .open_archive(
                    entry,
                    alice_acct,
                    h_acct.epoch,
                    space,
                    0,
                    sample(1_100),
                    &counting,
                    &mut sink,
                )
                .err(),
            Some(expected_err.clone())
        );
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);

        counting.reset();
        assert_eq!(
            alice
                .account
                .open_all_archives(
                    std::slice::from_ref(entry),
                    sample(1_100),
                    &counting,
                    &mut sink
                )
                .err(),
            Some(expected_err.clone())
        );
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);
    }
}

#[test]
fn archive_entry_removed_device_fails_closed_including_recovery() {
    let mut server = HonestServer::default();
    let (mut alice1, code) = TestClient::first_device(&mut server, sample(1_000));
    let account = alice1.device.account;
    let space = alice1.create_space(&mut server, SpaceRule::default());

    // Pair alice2 (v1) and alice3 (v2), and sync them into `space`.
    let mut alice2 = alice1.add_own_device(&mut server, sample(1_100));
    let mut alice3 = alice1.add_own_device(&mut server, sample(1_200));
    alice1.sync(&mut server, sample(1_300)).unwrap();
    alice2.sync(&mut server, sample(1_300)).unwrap();
    alice3.sync(&mut server, sample(1_300)).unwrap();
    let mut view_v2 = alice1.account.roster().clone();
    alice1
        .sync_person(&mut server, space, account, &mut view_v2, sample(1_300))
        .unwrap();
    alice2.sync(&mut server, sample(1_300)).unwrap();
    alice3.sync(&mut server, sample(1_300)).unwrap();

    // alice1 seals an archive entry while still listed (v2).
    let k_s = alice1.spaces[&space].current_history_key().unwrap().clone();
    let gi_s = alice2.spaces[&space]
        .export_group_info(&alice2.p, &alice2.device)
        .unwrap();
    let (entry_by_alice1, object_hash) = alice1
        .account
        .seal_archive_with_hash(&alice1.p, &k_s, &gi_s)
        .unwrap();

    // Advance the account group to a fresh epoch (3) on alice2 so alice2's refreshed
    // recovery seals target an unused escrow-share epoch slot (T9 honest-server invariant).
    let prior_account_epoch = alice2.account.epoch();
    let acct_upd = alice2
        .account
        .self_update(&alice2.p, sample(1_300))
        .unwrap();
    let upd_wrap_bytes = acct_upd.history_wrap.tls_serialize_detached().unwrap();
    server.put_blob(
        gotthard_testkit::wrap_blob_key(
            alice2.account.id(),
            acct_upd.history_wrap.to_epoch,
            &upd_wrap_bytes,
            alice2.p.crypto(),
        )
        .unwrap(),
        upd_wrap_bytes,
    );
    server.post(alice2.account.id().0, acct_upd.commit);

    // alice2 seals an archive entry. Once alice1 is removed, it would first have to leave the group.
    let entry_by_alice2 = alice2.account.seal_archive(&alice2.p, &k_s, &gi_s).unwrap();

    // Wait past cool-off so alice2 and alice3 are established; alice2 revokes alice1 (immediate v3)
    // and refreshes the recovery seals so the GroupInfo is signed by alice2 (in v3).
    let t_revoke = sample(1_300 + gotthard_core::roster::NEW_DEVICE_COOL_OFF_SECS + 10);
    let tip = alice2.account.roster().history().last().unwrap().clone();
    let mut next = tip.roster.clone();
    next.prev = tip.hash(alice2.p.crypto()).unwrap();
    next.version += 1;
    let mut index = gotthard_core::frontier::FrontierAccumulator::default();
    index.append(object_hash, alice2.p.crypto()).unwrap();
    let removed = next
        .devices
        .iter()
        .find(|d| d.device == alice1.device.id)
        .unwrap();
    next.removals =
        vec![
            gotthard_core::roster::RemovalSeal::from_index(removed, &index, alice2.p.crypto())
                .unwrap(),
        ];
    next.devices.retain(|d| d.device != alice1.device.id);
    let v3 = next
        .sign(alice2.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        alice2
            .account
            .roster()
            .apply(v3.clone(), t_revoke, alice2.p.crypto())
            .unwrap(),
        RosterChange::Applied
    );
    // By the server's clock too, alice2 is established, so the removal takes effect at once.
    server.set_server_time(gotthard_core::roster::ServerTime(t_revoke.wall_secs));
    server
        .publish_roster(account, v3.tls_serialize_detached().unwrap())
        .unwrap();
    let fresh_seals = alice2.account.seal_recovery(&alice2.p).unwrap();
    assert_eq!(fresh_seals.escrow.account_epoch, prior_account_epoch + 1);
    server.put_blob(
        gotthard_testkit::recovery_seal_blob_key(account),
        fresh_seals.immediate.tls_serialize_detached().unwrap(),
    );
    server.put_blob(
        gotthard_testkit::recovery_history_seal_blob_key(account),
        fresh_seals.history.tls_serialize_detached().unwrap(),
    );
    server.escrow_upload(
        fresh_seals.escrow.account,
        fresh_seals.escrow.account_epoch,
        fresh_seals.escrow.share.to_vec(),
    );

    // Publish alice2's entry (replacing alice1's pre-revocation epoch-0 and epoch-1 entries).
    server.put_blob(
        gotthard_testkit::archive_blob_key(account, space, 0),
        entry_by_alice2.tls_serialize_detached().unwrap(),
    );
    server.put_blob(
        gotthard_testkit::archive_blob_key(account, space, k_s.epoch),
        entry_by_alice2.tls_serialize_detached().unwrap(),
    );

    // On alice2's non-recovery roster (v3), entry_by_alice1 (revoked device) fails closed on BOTH
    // open_archive and open_all_archives.
    let mut sink = VecSink::default();
    assert_eq!(
        alice2
            .account
            .open_archive(
                &entry_by_alice1,
                account,
                entry_by_alice1.account_epoch,
                space,
                k_s.epoch,
                t_revoke,
                alice2.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert_eq!(
        alice2
            .account
            .open_all_archives(
                std::slice::from_ref(&entry_by_alice1),
                t_revoke,
                alice2.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::AuthorNotCovered)
    );

    let manifest = gotthard_core::frontier::build(&[object_hash], alice2.p.crypto()).unwrap();
    let proofs = gotthard_core::authorship::RemovalProofs::from([(
        object_hash,
        gotthard_core::frontier::prove(&manifest, 0, alice2.p.crypto()).unwrap(),
    )]);
    let opened = alice2
        .account
        .open_all_archives_with_proofs(
            std::slice::from_ref(&entry_by_alice1),
            &proofs,
            t_revoke,
            alice2.p.crypto(),
            &mut sink,
        )
        .unwrap();
    assert_eq!(opened[0].1.as_bytes(), k_s.as_bytes());

    // Total loss: drop alice1/alice2/alice3, recover onto `recovered` (v4, SignerKind::Recovery).
    drop(alice1);
    drop(alice2);
    drop(alice3);
    let t_rec_start = sample(200_000);
    let t_rec_done = sample(200_000 + RECOVERY_DELAY_SECS);
    // This hand-built recovery tier omits the authored-index upload. Inspect
    // held entries before publication and assert that the missing index surfaces.
    let (mut recovered, _) =
        TestClient::recover_before_backfill(&mut server, &code, account, t_rec_start, t_rec_done)
            .unwrap();

    assert_eq!(
        recovered.sync(&mut server, t_rec_done),
        Err(CoreError::RemovalSealNotEscrowed)
    );

    // Recovery holds the newly dropped author and preserves earlier authenticated seals.
    for (unsealed, expected) in [
        (&entry_by_alice2, CoreError::AuthorRemovedUnsealed),
        (&entry_by_alice1, CoreError::AuthorNotCovered),
    ] {
        assert_eq!(
            recovered
                .account
                .open_archive(
                    unsealed,
                    account,
                    unsealed.account_epoch,
                    space,
                    k_s.epoch,
                    t_rec_done,
                    recovered.p.crypto(),
                    &mut sink,
                )
                .err(),
            Some(expected.clone())
        );
        assert_eq!(
            recovered
                .account
                .open_all_archives(
                    std::slice::from_ref(unsealed),
                    t_rec_done,
                    recovered.p.crypto(),
                    &mut sink,
                )
                .err(),
            Some(expected.clone())
        );
        assert_eq!(
            recovered
                .account
                .archives_to_rejoin(
                    std::slice::from_ref(unsealed),
                    t_rec_done,
                    recovered.p.crypto(),
                    &mut sink,
                )
                .err(),
            Some(expected.clone())
        );
    }

    // 2. Positive control: an archive entry sealed by the recovered active device (v4) opens
    //    cleanly on open_archive, open_all_archives, and archives_to_rejoin.
    let new_space = recovered.create_space(&mut server, SpaceRule::default());
    let new_key = recovered.spaces[&new_space]
        .current_history_key()
        .unwrap()
        .clone();
    let new_gi = recovered.spaces[&new_space]
        .export_group_info(&recovered.p, &recovered.device)
        .unwrap();
    let entry_by_recovered = recovered
        .account
        .seal_archive(&recovered.p, &new_key, &new_gi)
        .unwrap();
    assert_eq!(
        recovered
            .account
            .open_all_archives(
                std::slice::from_ref(&entry_by_recovered),
                t_rec_done,
                recovered.p.crypto(),
                &mut sink,
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        recovered
            .account
            .archives_to_rejoin(
                &[entry_by_recovered],
                t_rec_done,
                recovered.p.crypto(),
                &mut sink,
            )
            .unwrap()
            .len(),
        1
    );

    // 3. After a subsequent non-recovery roster update (v5 Device-signed),
    //    unsealed entries from dropped devices still fail closed.
    let t_v5 = sample(200_000 + RECOVERY_DELAY_SECS + 100);
    let extra = Device::generate(&recovered.p, account).unwrap();
    let tip_v4 = recovered.account.roster().history().last().unwrap().clone();
    let mut next_v5 = tip_v4.roster.clone();
    // This hand-built device addition drops nobody. Removal records describe only this edge.
    next_v5.removals.clear();
    next_v5.prev = tip_v4.hash(recovered.p.crypto()).unwrap();
    next_v5.version += 1;
    next_v5.devices.push(gotthard_core::roster::RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: t_v5.wall_secs,
    });
    let v5 = next_v5
        .sign(recovered.device.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        recovered
            .account
            .roster()
            .apply(v5, t_v5, recovered.p.crypto())
            .unwrap(),
        RosterChange::Applied
    );
    assert_eq!(
        recovered
            .account
            .open_all_archives(&[entry_by_alice2], t_v5, recovered.p.crypto(), &mut sink)
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
}

#[test]
fn archive_entry_uploaded_after_recovery_by_dropped_device_rejected() {
    let mut server = HonestServer::default();
    let (mut stolen, code) = TestClient::first_device(&mut server, sample(1_000));
    let account = stolen.device.account;
    let legit_space = stolen.create_space(&mut server, SpaceRule::default());
    let _ = stolen.post_item(&mut server, legit_space, b"pre-loss");

    // Victim loses `stolen` and recovers onto `recovered` (v1, SignerKind::Recovery).
    // Keep `stolen` alive to simulate a thief who still holds H_acct(0) and its signing key.
    let t_start = sample(100_000);
    let t_done = sample(100_000 + RECOVERY_DELAY_SECS);
    let (mut recovered, _) =
        TestClient::recover(&mut server, &code, account, t_start, t_done).unwrap();

    // AFTER recovery completes, the dropped/stolen device builds a malicious space and uploads
    // a validly signed ArchiveEntry at pre-loss account_epoch 0 using its still-held H_acct(0)
    // and signing key.
    let attacker_space = stolen.create_space(&mut server, SpaceRule::default());
    let attacker_key = stolen.spaces[&attacker_space]
        .current_history_key()
        .unwrap()
        .clone();
    let attacker_gi = stolen.spaces[&attacker_space]
        .export_group_info(&stolen.p, &stolen.device)
        .unwrap();
    let post_recovery_entry = stolen
        .account
        .seal_archive(&stolen.p, &attacker_key, &attacker_gi)
        .unwrap();
    server.put_blob(
        gotthard_testkit::archive_blob_key(account, attacker_space, attacker_key.epoch),
        post_recovery_entry.tls_serialize_detached().unwrap(),
    );

    // Recovered device MUST reject the dropped device's post-recovery archive entry across
    // all archive openers with AuthorRemovedUnsealed and zero HKDF / AEAD calls.
    let counting_p = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_p.crypto());
    let mut sink = VecSink::default();

    assert_eq!(
        recovered
            .account
            .open_archive(
                &post_recovery_entry,
                account,
                post_recovery_entry.account_epoch,
                attacker_space,
                attacker_key.epoch,
                t_done,
                &counting,
                &mut sink,
            )
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    counting.reset();
    assert_eq!(
        recovered
            .account
            .open_all_archives(
                std::slice::from_ref(&post_recovery_entry),
                t_done,
                &counting,
                &mut sink,
            )
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    counting.reset();
    assert_eq!(
        recovered
            .account
            .archives_to_rejoin(&[post_recovery_entry], t_done, &counting, &mut sink,)
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(counting.verify_sigs(), 1);
    assert_eq!(counting.hkdf_expands(), 0);
    assert_eq!(counting.aead_decrypts(), 0);

    // And the recovered client never rejoined either unsealed space.
    assert!(!recovered.spaces.contains_key(&attacker_space));
    assert!(!recovered.spaces.contains_key(&legit_space));
}

#[test]
fn archive_entry_matured_roster_promotion_emits_events() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let account = alice.device.account;
    let space = alice.create_space(&mut server, SpaceRule::default());
    let key = alice.spaces[&space].current_history_key().unwrap().clone();
    let gi = alice.spaces[&space]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    let entry = alice.account.seal_archive(&alice.p, &key, &gi).unwrap();

    // Stage a pending recovery proposal (removing alice) on alice's roster at t = 2_000.
    let chain: Vec<SignedRoster> = alice.account.roster().history().cloned().collect();
    let p_new = Provider::new().unwrap();
    let new_dev = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_dev, sample(2_000)).unwrap();
    alice
        .account
        .roster()
        .apply(proposal, sample(2_000), alice.p.crypto())
        .unwrap();

    // Opening at maturity advances the roster through effective_with_events, emits
    // RecoveryCompleted + DeviceAdded, and fails closed with AuthorRemovedUnsealed.
    let at_maturity = sample(2_000 + RECOVERY_DELAY_SECS);
    let mut sink = VecSink::default();
    assert_eq!(
        alice
            .account
            .open_archive(
                &entry,
                account,
                entry.account_epoch,
                space,
                0,
                at_maturity,
                alice.p.crypto(),
                &mut sink,
            )
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
    assert!(sink
        .0
        .contains(&SecurityEvent::RecoveryCompleted { account }));
    assert!(sink.0.contains(&SecurityEvent::DeviceAdded {
        account,
        device: new_dev.id,
    }));
}

#[test]
fn archive_entry_decode_bounds_and_tamper_before_aead() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(1_000));
    let account = alice.device.account;
    let space = alice.create_space(&mut server, SpaceRule::default());
    let key = alice.spaces[&space].current_history_key().unwrap().clone();
    let gi = alice.spaces[&space]
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    let entry = alice.account.seal_archive(&alice.p, &key, &gi).unwrap();
    let wire = entry.tls_serialize_detached().unwrap();

    // Exact round-trip, trailing byte, truncation.
    assert_eq!(decode_exact::<ArchiveEntry>(&wire).unwrap(), entry);
    let mut trailing = wire.clone();
    trailing.push(0);
    assert_eq!(
        decode_exact::<ArchiveEntry>(&trailing),
        Err(CoreError::Codec)
    );
    assert_eq!(
        decode_exact::<ArchiveEntry>(&wire[..wire.len() - 1]),
        Err(CoreError::Codec)
    );

    // Forged ct length > MAX_WIRE_MESSAGE_BYTES is rejected before allocation.
    // Header before ct varint: 2 (version) + 32 (space) + 8 (space_epoch) + 8 (account_epoch) + 12 (nonce) = 62 bytes.
    let mut huge_ct = wire[..62].to_vec();
    let over: u32 = (MAX_WIRE_MESSAGE_BYTES as u32) + 1;
    // RFC 9420 4-byte TLS varint (top two bits = 0b10).
    let varint = 0x8000_0000u32 | over;
    huge_ct.extend_from_slice(&varint.to_be_bytes());
    assert_eq!(
        decode_exact::<ArchiveEntry>(&huge_ct),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    // Bitflip in nonce, ct, or author.sig fails signature verification before HKDF or AEAD.
    let counting_p = Provider::new().unwrap();
    let counting = CountingCrypto::new(counting_p.crypto());
    let mut sink = VecSink::default();

    let mut bad_nonce = entry.clone();
    bad_nonce.nonce[0] ^= 0x01;
    let mut bad_ct = entry.clone();
    bad_ct.ct[0] ^= 0x80;
    let mut bad_sig = entry;
    bad_sig.author.sig[0] ^= 0x40;

    for tampered in [&bad_nonce, &bad_ct, &bad_sig] {
        counting.reset();
        assert_eq!(
            alice
                .account
                .open_archive(
                    tampered,
                    account,
                    tampered.account_epoch,
                    space,
                    0,
                    sample(1_100),
                    &counting,
                    &mut sink,
                )
                .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
        assert_eq!(counting.verify_sigs(), 1);
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);
    }
}

#[test]
fn revoke_builds_manifest_from_accepted_objects() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(10));
    let peer = alice.add_own_device(&mut server, sample(11));
    let space = alice.create_space(&mut server, Default::default());
    let group = &alice.spaces[&space];
    let key = group.current_history_key().unwrap();
    let info = group.export_group_info(&alice.p, &alice.device).unwrap();
    let (entry, hash) = peer
        .account
        .seal_archive_with_hash(&peer.p, key, &info)
        .unwrap();
    let account = alice.device.account;
    let now = sample(200_000);
    for _ in 0..2 {
        alice
            .account
            .open_archive(
                &entry,
                account,
                entry.account_epoch,
                space,
                key.epoch,
                now,
                alice.p.crypto(),
                &mut VecSink::default(),
            )
            .unwrap();
    }
    let (roster, manifest) = alice
        .account
        .revoke_at_once(
            peer.device.id,
            now,
            alice.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(manifest.count(), 1);
    let seal = &roster.roster.removals[0];
    let proof = gotthard_core::frontier::prove(&manifest, 0, alice.p.crypto()).unwrap();
    gotthard_core::frontier::verify(
        &hash,
        seal.authored_root.unwrap(),
        seal.authored_count,
        &proof,
        alice.p.crypto(),
    )
    .unwrap();
}

#[test]
fn surviving_device_reseals_archive_for_new_device_rejoin_and_read() {
    use gotthard_core::{item::SealedItem, space::Space};
    use std::collections::BTreeMap;
    let mut server = HonestServer::default();
    let (mut survivor, _) = TestClient::first_device(&mut server, sample(100));
    let account = survivor.device.account;
    let old = survivor.add_own_device(&mut server, sample(110));
    let other_survivor = survivor.add_own_device(&mut server, sample(115));
    let space = survivor.create_space(&mut server, SpaceRule::default());
    let mut view = survivor.account.roster().clone();
    survivor
        .sync_person(&mut server, space, account, &mut view, sample(120))
        .unwrap();
    let now = sample(120 + gotthard_core::roster::NEW_DEVICE_COOL_OFF_SECS + 1);
    survivor
        .revoke_device(&mut server, old.device.id, now)
        .unwrap();
    survivor.sync(&mut server, now).unwrap();
    let now = sample(now.wall_secs + RECOVERY_DELAY_SECS + 1);
    survivor.sync(&mut server, now).unwrap();
    assert!(!survivor
        .account
        .roster()
        .effective(now)
        .devices
        .iter()
        .any(|d| d.device == old.device.id));

    // The core currently exposes ordinary MLS removal on the receive side.
    // A second surviving member commits it before pairing the replacement.
    use openmls::prelude::{GroupId, MlsGroup};
    let mut group = MlsGroup::load(
        other_survivor.p.storage(),
        &GroupId::from_slice(&other_survivor.account.id().0),
    )
    .unwrap()
    .unwrap();
    let dropped = group
        .members()
        .find(|m| m.signature_key == old.device.public_key())
        .unwrap()
        .index;
    let (remove, _, _) = group
        .remove_members(
            &other_survivor.p,
            other_survivor.device.signer(),
            &[dropped],
        )
        .unwrap();
    server.post(
        survivor.account.id().0,
        remove.tls_serialize_detached().unwrap(),
    );
    survivor.sync(&mut server, now).unwrap();
    let mut effective = survivor.account.roster().clone();
    survivor
        .sync_person(&mut server, space, account, &mut effective, now)
        .unwrap();
    let item = survivor.post_item(&mut server, space, b"resealed history");
    let sealed: SealedItem = decode_exact(
        &server
            .get_blob(&gotthard_testkit::item_blob_key(space, item))
            .unwrap(),
    )
    .unwrap();
    let sp = &survivor.spaces[&space];
    let key = sp.current_history_key().unwrap().clone();
    let membership = sp.membership_at_current_epoch().unwrap();
    let info = sp.export_group_info(&survivor.p, &survivor.device).unwrap();
    let entry = survivor
        .account
        .seal_archive(&survivor.p, &key, &info)
        .unwrap();
    server.put_blob(
        gotthard_testkit::archive_blob_key(account, space, key.epoch),
        entry.tls_serialize_detached().unwrap(),
    );

    let mut new = survivor.try_add_own_device(&mut server, now).unwrap();
    assert!(!new.spaces.contains_key(&space));
    let bytes = server
        .get_blob(&gotthard_testkit::archive_blob_key(
            account, space, key.epoch,
        ))
        .unwrap();
    let recovered = new
        .account
        .archives_to_rejoin(
            &[decode_exact(&bytes).unwrap()],
            now,
            new.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let [(id, archived, group_info)] = recovered.try_into().ok().unwrap();
    assert_eq!(id, space);
    let mut rosters = BTreeMap::from([(account, new.account.roster().clone())]);
    let (mut joined, commit) =
        Space::rejoin_external(&new.p, &new.device, &group_info, &mut rosters, now).unwrap();
    survivor
        .spaces
        .get_mut(&space)
        .unwrap()
        .process(&survivor.p, &commit, &mut rosters, now)
        .unwrap();
    joined.history_mut().insert(archived);
    new.spaces.insert(space, joined);
    assert_eq!(
        new.read_item_with_membership(&mut server, &sealed.trusted_ref(), &membership)
            .unwrap(),
        b"resealed history"
    );
}
