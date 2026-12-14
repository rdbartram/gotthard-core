//! Tests for GOT-42 T1 authorship signatures (`crates/core/src/authorship.rs`).

use gotthard_core::{
    account::Account,
    authorship::{
        ciphertext_hash, encode_author_sig_input, object_hash, sign_object, verify_object,
        AuthorDirectory, AuthorRef, AuthorSig, AuthorStatus, RemovalSealRef, SignedKind,
    },
    decode_exact,
    device::Device,
    generate_recovery_key,
    recovery::{observe_recovery, start_recovery},
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterEntry, RosterView, SignerKind,
        RECOVERY_DELAY_SECS,
    },
    AccountId, CoreError, DeviceId, VecSink, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme, OpenMlsProvider};
use std::collections::BTreeMap;
use tls_codec::Serialize;

const ALL_KINDS: [SignedKind; 4] = [
    SignedKind::Item,
    SignedKind::ChunkedObject,
    SignedKind::HistoryWrap,
    SignedKind::ArchiveEntry,
];

#[test]
fn round_trip_all_signed_kinds() {
    let mut server = HonestServer::default();
    let (mut alice, _code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();

    let author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 0,
    };
    let nonce = [0x42u8; 12];
    let ct = b"opaque-authenticated-ciphertext";
    let ct_hash = ciphertext_hash(&nonce, ct, crypto).unwrap();
    let aad = b"example-object-aad";

    let view = alice.account.roster().clone();
    let dir: BTreeMap<AccountId, RosterView> =
        BTreeMap::from([(alice.device.account, view.clone())]);

    for kind in ALL_KINDS {
        let sig = sign_object(kind, aad, ct_hash, alice.device.signer(), author, crypto).unwrap();
        assert_eq!(sig.account, author.account);
        assert_eq!(sig.device, author.device);
        assert_eq!(sig.roster_version, author.roster_version);
        assert_eq!(sig.sig.len(), 64);

        let expected_hash = object_hash(kind, aad, ct_hash, author, crypto).unwrap();

        // Direct RosterView lookup and BTreeMap lookup both succeed.
        for verified in [
            verify_object(kind, aad, ct_hash, &sig, &view, crypto).unwrap(),
            verify_object(kind, aad, ct_hash, &sig, &dir, crypto).unwrap(),
        ] {
            assert_eq!(verified.account, author.account);
            assert_eq!(verified.device, author.device);
            assert_eq!(verified.roster_version, 0);
            assert_eq!(verified.object_hash, expected_hash);
            assert!(!verified.is_removed);
            assert_eq!(verified.removed_seal, None);
        }
    }
}

#[test]
fn recovery_or_tenant_key_rejected_as_author() {
    let p = Provider::new().unwrap();
    let crypto = p.crypto();
    let account_id = AccountId::random(p.rand()).unwrap();
    let dev = Device::generate(&p, account_id).unwrap();

    // User recovery signer.
    let (rec_code, rec_pk) = generate_recovery_key(&p).unwrap();
    let rec_seal_pk = rec_code.seal_keypair(account_id, crypto).unwrap().public;
    let rec_signer = rec_code.bind(&rec_pk, crypto).unwrap();

    // Tenant recovery signer.
    let tenant_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let tenant_pk = tenant_signer.public().to_vec();
    let (tenant_code, _) = generate_recovery_key(&p).unwrap();
    let tenant_seal_pk = tenant_code.seal_keypair(account_id, crypto).unwrap().public;

    let (mut account, _) = Account::create(
        &p,
        &dev,
        rec_pk.clone(),
        rec_seal_pk.clone(),
        Some((
            RecoverySigner {
                kind: RecoverySignerKind::TenantRecovery,
                signature_key: tenant_pk.clone(),
                threshold: 1,
            },
            tenant_seal_pk.clone(),
        )),
        sample(1_000),
    )
    .unwrap();
    let view = account.roster().clone();

    let author = AuthorRef {
        account: account_id,
        device: dev.id,
        roster_version: 0,
    };
    let aad = b"item-aad";
    let ct_hash = [0x11u8; 32];

    // 1. Recovery key signing under a listed device's AuthorRef fails signature verification.
    let rec_sig = sign_object(SignedKind::Item, aad, ct_hash, &rec_signer, author, crypto).unwrap();
    assert_eq!(
        verify_object(SignedKind::Item, aad, ct_hash, &rec_sig, &view, crypto),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // 2. Tenant recovery key signing under a listed device's AuthorRef fails signature verification.
    let tenant_sig = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &tenant_signer,
        author,
        crypto,
    )
    .unwrap();
    assert_eq!(
        verify_object(SignedKind::Item, aad, ct_hash, &tenant_sig, &view, crypto),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // 3. A roster attempting to list a recovery/tenant key as a device entry is rejected at genesis,
    //    and RosterView::status never returns recovery/tenant keys as valid authors.
    let rogue_device = DeviceId::random(p.rand()).unwrap();
    let overlap_roster = DeviceRoster {
        version_tag: PROTOCOL_VERSION,
        account: account_id,
        version: 0,
        prev: [0u8; 32],
        devices: vec![RosterEntry {
            device: rogue_device,
            signature_key: tenant_pk.clone(),
            added_at: 1_000,
        }],
        recovery_signers: vec![
            RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: rec_pk,
                threshold: 1,
            },
            RecoverySigner {
                kind: RecoverySignerKind::TenantRecovery,
                signature_key: tenant_pk,
                threshold: 1,
            },
        ],
        recovery_seal_key: rec_seal_pk,
        tenant_seal_key: Some(tenant_seal_pk),
    }
    .sign(&tenant_signer, SignerKind::Device)
    .unwrap();
    assert_eq!(
        RosterView::genesis(overlap_roster, crypto).err(),
        Some(CoreError::Codec)
    );
    assert_eq!(
        view.status(account_id, rogue_device, 0),
        AuthorStatus::Unknown
    );
}

#[test]
fn unknown_device_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();
    let view = alice.account.roster().clone();

    let aad = b"aad";
    let ct_hash = [0x22u8; 32];

    // 1. Unknown device under Alice's account.
    let unknown_dev = Device::generate(&alice.p, alice.device.account).unwrap();
    let sig_unknown_dev = sign_object(
        SignedKind::HistoryWrap,
        aad,
        ct_hash,
        unknown_dev.signer(),
        AuthorRef {
            account: alice.device.account,
            device: unknown_dev.id,
            roster_version: 0,
        },
        crypto,
    )
    .unwrap();
    assert_eq!(
        verify_object(
            SignedKind::HistoryWrap,
            aad,
            ct_hash,
            &sig_unknown_dev,
            &view,
            crypto
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 2. Unknown account.
    let other_account = AccountId::random(alice.p.rand()).unwrap();
    let other_dev = Device::generate(&alice.p, other_account).unwrap();
    let sig_other_acct = sign_object(
        SignedKind::HistoryWrap,
        aad,
        ct_hash,
        other_dev.signer(),
        AuthorRef {
            account: other_account,
            device: other_dev.id,
            roster_version: 0,
        },
        crypto,
    )
    .unwrap();
    assert_eq!(
        verify_object(
            SignedKind::HistoryWrap,
            aad,
            ct_hash,
            &sig_other_acct,
            &view,
            crypto
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 3. Roster version ahead of effective tip (including a pending recovery proposal).
    let chain: Vec<_> = view.history().cloned().collect();
    let p_new = Provider::new().unwrap();
    let new_dev = Device::generate(&p_new, alice.device.account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_dev, sample(2_000)).unwrap();
    let mut pending_view = observe_recovery(
        &chain,
        proposal,
        sample(2_000),
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let sig_pending = sign_object(
        SignedKind::ArchiveEntry,
        aad,
        ct_hash,
        new_dev.signer(),
        AuthorRef {
            account: alice.device.account,
            device: new_dev.id,
            roster_version: 1,
        },
        p_new.crypto(),
    )
    .unwrap();
    assert_eq!(
        verify_object(
            SignedKind::ArchiveEntry,
            aad,
            ct_hash,
            &sig_pending,
            &pending_view,
            p_new.crypto()
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 4. Once recovery matures to v1, old device at v0 resolves as Removed (still verifiable
    //    against its v0 key, carrying is_removed = true), while claiming v1 is AuthorUnknown.
    pending_view.effective(sample(2_000 + RECOVERY_DELAY_SECS));
    let sig_old_at_v0 = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        alice.device.signer(),
        AuthorRef {
            account: alice.device.account,
            device: alice.device.id,
            roster_version: 0,
        },
        p_new.crypto(),
    )
    .unwrap();
    let verified_removed = verify_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_at_v0,
        &pending_view,
        p_new.crypto(),
    )
    .unwrap();
    assert!(verified_removed.is_removed);
    assert_eq!(verified_removed.removed_seal, None);

    let sig_old_at_v1 = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        alice.device.signer(),
        AuthorRef {
            account: alice.device.account,
            device: alice.device.id,
            roster_version: 1,
        },
        p_new.crypto(),
    )
    .unwrap();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_old_at_v1,
            &pending_view,
            p_new.crypto()
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 5. Custom AuthorDirectory returning Removed with a placeholder RemovalSealRef propagates it.
    struct SealedDir {
        pk: Vec<u8>,
        seal: RemovalSealRef,
    }
    impl AuthorDirectory for SealedDir {
        fn status(&self, _: AccountId, _: DeviceId, _: u64) -> AuthorStatus {
            AuthorStatus::Removed {
                pk: self.pk.clone(),
                seal: Some(self.seal.clone()),
            }
        }
    }
    let seal_ref = RemovalSealRef {
        authored_root: [0xAB; 32],
        authored_count: 7,
    };
    let sealed_dir = SealedDir {
        pk: alice.device.public_key().to_vec(),
        seal: seal_ref.clone(),
    };
    let verified_with_seal = verify_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_at_v0,
        &sealed_dir,
        p_new.crypto(),
    )
    .unwrap();
    assert!(verified_with_seal.is_removed);
    assert_eq!(verified_with_seal.removed_seal, Some(seal_ref));
}

#[test]
fn wrong_kind_or_aad_or_ct_hash_fails() {
    let mut server = HonestServer::default();
    let (mut alice, _code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();
    let view = alice.account.roster().clone();

    let author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 0,
    };
    let aad = b"original-aad";
    let ct_hash = [0x33u8; 32];
    let sig = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        alice.device.signer(),
        author,
        crypto,
    )
    .unwrap();

    // Wrong SignedKind.
    for other_kind in [
        SignedKind::ChunkedObject,
        SignedKind::HistoryWrap,
        SignedKind::ArchiveEntry,
    ] {
        assert_eq!(
            verify_object(other_kind, aad, ct_hash, &sig, &view, crypto),
            Err(CoreError::AuthorSignatureInvalid)
        );
    }

    // Wrong AAD.
    assert_eq!(
        verify_object(
            SignedKind::Item,
            b"mutated-aad",
            ct_hash,
            &sig,
            &view,
            crypto
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Wrong ct_hash.
    let mut bad_hash = ct_hash;
    bad_hash[0] ^= 0x01;
    assert_eq!(
        verify_object(SignedKind::Item, aad, bad_hash, &sig, &view, crypto),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Bitflip in signature bytes.
    let mut bad_sig = sig.clone();
    bad_sig.sig[0] ^= 0x80;
    assert_eq!(
        verify_object(SignedKind::Item, aad, ct_hash, &bad_sig, &view, crypto),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Truncated signature passed directly to verify_object returns Codec.
    let mut short_sig = sig;
    short_sig.sig.pop();
    assert_eq!(
        verify_object(SignedKind::Item, aad, ct_hash, &short_sig, &view, crypto),
        Err(CoreError::Codec)
    );
}

#[test]
fn author_sig_encode_decode_exact_and_bounds() {
    let mut server = HonestServer::default();
    let (alice, _code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();

    let author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 42,
    };
    let sig = sign_object(
        SignedKind::ChunkedObject,
        b"commitment-bytes",
        [0x55u8; 32],
        alice.device.signer(),
        author,
        crypto,
    )
    .unwrap();

    let wire = sig.tls_serialize_detached().unwrap();
    // 32 (account) + 16 (device) + 8 (roster_version) + 2 (TLS varint 64 = 0x40 0x40) + 64 (sig) = 122
    assert_eq!(wire.len(), 122);
    let decoded: AuthorSig = decode_exact(&wire).unwrap();
    assert_eq!(decoded, sig);

    // Trailing byte rejected with Codec.
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(decode_exact::<AuthorSig>(&trailing), Err(CoreError::Codec));

    // Truncated bytes rejected with Codec.
    assert_eq!(
        decode_exact::<AuthorSig>(&wire[..wire.len() - 1]),
        Err(CoreError::Codec)
    );

    // 63-byte signature rejected with Codec (TLS varint 63 = 0x3f).
    let mut short_wire = wire[..56].to_vec();
    short_wire.push(63);
    short_wire.extend_from_slice(&[0u8; 63]);
    assert_eq!(
        decode_exact::<AuthorSig>(&short_wire),
        Err(CoreError::Codec)
    );

    // 65-byte signature rejected before allocation with LimitExceeded (TLS varint 65 = 0x40 0x41).
    let mut over_wire = wire[..56].to_vec();
    over_wire.extend_from_slice(&[0x40, 0x41]);
    over_wire.extend_from_slice(&[0u8; 65]);
    assert_eq!(
        decode_exact::<AuthorSig>(&over_wire),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );

    // Oversized object_aad rejected with LimitExceeded.
    let huge_aad = vec![0u8; gotthard_core::MAX_WIRE_MESSAGE_BYTES + 1];
    assert_eq!(
        encode_author_sig_input(SignedKind::Item, &huge_aad, [0u8; 32], author),
        Err(CoreError::LimitExceeded { what: "wire bytes" })
    );
}

#[test]
#[ignore = "GOT-49: defer vectors/author_sig.json until openmls 0.10 bumps PROTOCOL_VERSION to 2"]
fn author_sig_kat_vectors() {
    let p = Provider::new().unwrap();
    let crypto = p.crypto();
    let account = AccountId([0x10; 32]);
    let dev = Device::generate(&p, account).unwrap();
    let author = AuthorRef {
        account,
        device: dev.id,
        roster_version: 0,
    };
    let ct_hash = [0xAA; 32];

    for kind in ALL_KINDS {
        let aad = format!("kat-aad-{kind:?}");
        let input = encode_author_sig_input(kind, aad.as_bytes(), ct_hash, author).unwrap();
        let sig = sign_object(kind, aad.as_bytes(), ct_hash, dev.signer(), author, crypto).unwrap();
        let digest = object_hash(kind, aad.as_bytes(), ct_hash, author, crypto).unwrap();
        assert!(!input.is_empty());
        assert_eq!(sig.sig.len(), 64);
        assert_eq!(
            crypto
                .hash(gotthard_core::GOTTHARD_SUITE.hash_algorithm(), &input)
                .unwrap()
                .as_slice(),
            digest.as_slice()
        );
    }
}
