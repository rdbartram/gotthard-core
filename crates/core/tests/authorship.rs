//! Tests for GOT-42 T1 authorship signatures (`crates/core/src/authorship.rs`).

use gotthard_core::{
    account::Account,
    authorship::{
        ciphertext_hash, encode_author_sig_input, object_hash, sign_object, verify_object,
        verify_object_or_hold, AuthorDirectory, AuthorRef, AuthorSig, AuthorStatus,
        AuthorVerification, RemovalSealRef, SignedKind,
    },
    decode_exact,
    device::Device,
    generate_recovery_key,
    recovery::{observe_recovery, start_recovery},
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterEntry, RosterView, SignerKind,
        RECOVERY_DELAY_SECS,
    },
    AccountId, CoreError, DeviceId, SecurityEvent, SecurityEventSink, TimeSample, VecSink,
    GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme, OpenMlsProvider};
use std::collections::BTreeMap;
use tls_codec::Serialize;

const ALL_KINDS: [SignedKind; 5] = [
    SignedKind::Item,
    SignedKind::ChunkedObject,
    SignedKind::HistoryWrap,
    SignedKind::ArchiveEntry,
    SignedKind::HistoryBridge,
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

    let mut view = alice.account.roster().clone();
    let mut dir: BTreeMap<AccountId, RosterView> =
        BTreeMap::from([(alice.device.account, view.clone())]);
    let mut sink = VecSink::default();

    for kind in ALL_KINDS {
        let (sig, signed_hash) =
            sign_object(kind, aad, ct_hash, alice.device.signer(), author, crypto).unwrap();
        assert_eq!(sig.account, author.account);
        assert_eq!(sig.device, author.device);
        assert_eq!(sig.roster_version, author.roster_version);
        assert_eq!(sig.sig.len(), 64);

        let expected_hash = object_hash(kind, aad, ct_hash, author, crypto).unwrap();
        assert_eq!(signed_hash, expected_hash);

        // Direct RosterView lookup and BTreeMap lookup both succeed.
        for verified in [
            verify_object(
                kind,
                aad,
                ct_hash,
                &sig,
                &mut view,
                sample(1_100),
                crypto,
                &mut sink,
            )
            .unwrap(),
            verify_object(
                kind,
                aad,
                ct_hash,
                &sig,
                &mut dir,
                sample(1_100),
                crypto,
                &mut sink,
            )
            .unwrap(),
        ] {
            assert_eq!(verified.account, author.account);
            assert_eq!(verified.device, author.device);
            assert_eq!(verified.roster_version, 0);
            assert_eq!(verified.object_hash, expected_hash);
        }

        let outcome = verify_object_or_hold(
            kind,
            aad,
            ct_hash,
            &sig,
            &mut view,
            sample(1_100),
            crypto,
            &mut sink,
        )
        .unwrap();
        assert_eq!(
            outcome,
            AuthorVerification::Accepted(gotthard_core::authorship::VerifiedAuthor {
                account: author.account,
                device: author.device,
                roster_version: 0,
                object_hash: expected_hash,
            })
        );
    }
    assert!(sink.0.is_empty());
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
    // A tenant signer is an Ed25519 key from the provider; a second recovery key gives one.
    let (tenant_code, tenant_pk) = generate_recovery_key(&p).unwrap();
    let tenant_signer = tenant_code.bind(&tenant_pk, crypto).unwrap();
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
                tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
                    admin_set_version: 0,
                    admin_set_hash: [0; 32],
                    account_access: gotthard_core::roster::TenantAccountAccess::Delayed,
                    history: gotthard_core::roster::TenantHistoryRelease::AfterDelay,
                }),
            },
            tenant_seal_pk.clone(),
        )),
        sample(1_000),
    )
    .unwrap();
    let mut view = account.roster().clone();
    let mut sink = VecSink::default();

    let author = AuthorRef {
        account: account_id,
        device: dev.id,
        roster_version: 0,
    };
    let aad = b"item-aad";
    let ct_hash = [0x11u8; 32];

    // 1. Recovery key signing under a listed device's AuthorRef fails signature verification.
    let (rec_sig, _) =
        sign_object(SignedKind::Item, aad, ct_hash, &rec_signer, author, crypto).unwrap();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &rec_sig,
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // 2. Tenant recovery key signing under a listed device's AuthorRef fails signature verification.
    let (tenant_sig, _) = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &tenant_signer,
        author,
        crypto,
    )
    .unwrap();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &tenant_sig,
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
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
                tenant_policy: None,
            },
            RecoverySigner {
                kind: RecoverySignerKind::TenantRecovery,
                signature_key: tenant_pk,
                threshold: 1,
                tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
                    admin_set_version: 0,
                    admin_set_hash: [0; 32],
                    account_access: gotthard_core::roster::TenantAccountAccess::Delayed,
                    history: gotthard_core::roster::TenantHistoryRelease::AfterDelay,
                }),
            },
        ],
        recovery_seal_key: rec_seal_pk,
        tenant_seal_key: Some(tenant_seal_pk),
        recovery_mode: Default::default(),
        removals: Vec::new(),
    }
    .sign(&tenant_signer, SignerKind::Device)
    .unwrap();
    assert_eq!(
        RosterView::genesis(overlap_roster, crypto).err(),
        Some(CoreError::Codec)
    );
    assert_eq!(
        view.status(
            account_id,
            rogue_device,
            0,
            sample(1_000),
            crypto,
            &mut sink
        ),
        AuthorStatus::Unknown
    );
    assert!(sink.0.is_empty());
}

#[test]
fn unknown_device_rejected() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();
    let mut view = alice.account.roster().clone();
    let mut sink = VecSink::default();

    let aad = b"aad";
    let ct_hash = [0x22u8; 32];

    // 1. Unknown device under Alice's account.
    let unknown_dev = Device::generate(&alice.p, alice.device.account).unwrap();
    let (sig_unknown_dev, _) = sign_object(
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
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 2. Unknown account.
    let other_account = AccountId::random(alice.p.rand()).unwrap();
    let other_dev = Device::generate(&alice.p, other_account).unwrap();
    let (sig_other_acct, _) = sign_object(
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
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );

    // 3. Roster version ahead of effective tip (including an unmatured recovery proposal).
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
    let (sig_pending, _) = sign_object(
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
            &mut pending_view,
            sample(2_000),
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
    assert!(sink.0.is_empty());

    // 4. Old device claiming v1 after recovery matures is AuthorUnknown.
    let (sig_old_at_v1, _) = sign_object(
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
            &mut pending_view,
            sample(2_000 + RECOVERY_DELAY_SECS),
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
}

#[test]
fn removed_author_fails_closed_and_hold_requires_opt_in() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let chain: Vec<_> = alice.account.roster().history().cloned().collect();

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
    let mut sink = VecSink::default();

    let aad = b"removed-author-aad";
    let ct_hash = [0x44u8; 32];
    let old_author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 0,
    };
    let (sig_old_v0, old_obj_hash) = sign_object(
        SignedKind::Item,
        aad,
        ct_hash,
        alice.device.signer(),
        old_author,
        p_new.crypto(),
    )
    .unwrap();
    let (sig_new_v1, new_obj_hash) = sign_object(
        SignedKind::Item,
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

    // Before maturation, Alice's v0 device is still Listed and new_dev at v1 is Unknown.
    let just_before = sample(2_000 + RECOVERY_DELAY_SECS - 1);
    let verified_before = verify_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_v0,
        &mut pending_view,
        just_before,
        p_new.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(verified_before.object_hash, old_obj_hash);
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_new_v1,
            &mut pending_view,
            just_before,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorUnknown)
    );
    assert!(sink.0.is_empty());

    // At maturation (WITHOUT manually calling pending_view.effective first — m1),
    // the directory advances maturity: old v0 device is now Removed with no seal, so
    // default verify_object FAILS CLOSED with AuthorRemovedUnsealed (I1).
    let at_maturity = sample(2_000 + RECOVERY_DELAY_SECS);
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_old_v0,
            &mut pending_view,
            at_maturity,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorRemovedUnsealed)
    );

    // Explicit opt-in via verify_object_or_hold yields Held for O1 callers.
    let held = verify_object_or_hold(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_v0,
        &mut pending_view,
        at_maturity,
        p_new.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        held,
        AuthorVerification::Held(gotthard_core::authorship::VerifiedAuthor {
            account: alice.device.account,
            device: alice.device.id,
            roster_version: 0,
            object_hash: old_obj_hash,
        })
    );

    let advisory = SecurityEvent::RemovalSealMissing {
        account: alice.device.account,
        device: alice.device.id,
    };
    assert_eq!(sink.0.last(), Some(&advisory));
    let events_before_invalid = sink.0.len();

    // An invalid signature claiming a removed unsealed device still fails signature verification
    // rather than returning Held or AuthorRemovedUnsealed.
    let mut forged_old = sig_old_v0.clone();
    forged_old.sig[0] ^= 0xFF;
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &forged_old,
            &mut pending_view,
            at_maturity,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(
        verify_object_or_hold(
            SignedKind::Item,
            aad,
            ct_hash,
            &forged_old,
            &mut pending_view,
            at_maturity,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    assert_eq!(sink.0.len(), events_before_invalid);

    // The newly matured v1 device is now Listed and accepted by verify_object.
    let verified_new = verify_object(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_new_v1,
        &mut pending_view,
        at_maturity,
        p_new.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(verified_new.device, new_dev.id);
    assert_eq!(verified_new.object_hash, new_obj_hash);

    // A removed author with a removal seal installed also fails closed on verify_object
    // (AuthorNotCovered until T6 checks a proof), while verify_object_or_hold returns NeedsCoverage.
    struct SealedDir {
        pk: Vec<u8>,
        seal: RemovalSealRef,
    }
    impl AuthorDirectory for SealedDir {
        fn status(
            &mut self,
            _: AccountId,
            _: DeviceId,
            _: u64,
            _: TimeSample,
            _: &impl OpenMlsCrypto,
            _: &mut dyn SecurityEventSink,
        ) -> AuthorStatus {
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
    let mut sealed_dir = SealedDir {
        pk: alice.device.public_key().to_vec(),
        seal: seal_ref.clone(),
    };
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_old_v0,
            &mut sealed_dir,
            at_maturity,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorNotCovered)
    );
    let needs_coverage = verify_object_or_hold(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_v0,
        &mut sealed_dir,
        at_maturity,
        p_new.crypto(),
        &mut sink,
    )
    .unwrap();
    assert_eq!(
        needs_coverage,
        AuthorVerification::NeedsCoverage {
            author: gotthard_core::authorship::VerifiedAuthor {
                account: alice.device.account,
                device: alice.device.id,
                roster_version: 0,
                object_hash: old_obj_hash,
            },
            seal: seal_ref,
        }
    );
    assert_eq!(
        verify_object_or_hold(
            SignedKind::Item,
            aad,
            ct_hash,
            &forged_old,
            &mut sealed_dir,
            at_maturity,
            p_new.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    let manifest = gotthard_core::frontier::build(&[old_obj_hash], p_new.crypto()).unwrap();
    let proof = gotthard_core::frontier::prove(&manifest, 0, p_new.crypto()).unwrap();
    sealed_dir.seal = RemovalSealRef {
        authored_root: manifest.root(),
        authored_count: 1,
    };
    let proofs = BTreeMap::from([(old_obj_hash, proof)]);
    let mut dir = sealed_dir.with_proofs(&proofs);
    let check = |dir: &mut _, signature: &_| {
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            signature,
            dir,
            at_maturity,
            p_new.crypto(),
            &mut VecSink::default(),
        )
    };
    assert_eq!(
        check(&mut dir, &sig_old_v0).unwrap().object_hash,
        old_obj_hash
    );
    assert_eq!(
        check(&mut dir, &forged_old),
        Err(CoreError::AuthorSignatureInvalid)
    );
}

#[test]
fn matured_roster_promotion_during_verify_emits_roster_events() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(1_000));
    let chain: Vec<_> = alice.account.roster().history().cloned().collect();

    let p_new = Provider::new().unwrap();
    let new_dev = Device::generate(&p_new, alice.device.account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &new_dev, sample(2_000)).unwrap();
    let pending_view = observe_recovery(
        &chain,
        proposal,
        sample(2_000),
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();

    let aad = b"event-parity-aad";
    let ct_hash = [0x88u8; 32];
    let (sig_old_v0, _) = sign_object(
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

    let at_maturity = sample(2_000 + RECOVERY_DELAY_SECS);

    // Baseline: advancing directly through RosterView::effective_with_events.
    let mut direct_view = pending_view.clone();
    let mut direct_sink = VecSink::default();
    direct_view.effective_with_events(at_maturity, p_new.crypto(), &mut direct_sink);
    assert!(direct_sink.0.contains(&SecurityEvent::RecoveryCompleted {
        account: alice.device.account,
    }));
    assert!(direct_sink.0.contains(&SecurityEvent::DeviceAdded {
        account: alice.device.account,
        device: new_dev.id,
    }));

    // Advancing via verify_object on a RosterView emits the exact same roster events.
    let mut verify_view = pending_view.clone();
    let mut verify_sink = VecSink::default();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_old_v0,
            &mut verify_view,
            at_maturity,
            p_new.crypto(),
            &mut verify_sink,
        ),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    let missing = SecurityEvent::RemovalSealMissing {
        account: alice.device.account,
        device: alice.device.id,
    };
    direct_sink.0.push(missing.clone());
    assert_eq!(verify_sink.0, direct_sink.0);
    verify_sink.0.clear();

    // A retry emits the hold advisory again, without duplicating promotion events.
    let _ = verify_object_or_hold(
        SignedKind::Item,
        aad,
        ct_hash,
        &sig_old_v0,
        &mut verify_view,
        at_maturity,
        p_new.crypto(),
        &mut verify_sink,
    )
    .unwrap();
    assert_eq!(verify_sink.0, vec![missing]);

    // Advancing via a BTreeMap<AccountId, RosterView> directory also emits the exact same events.
    let mut map_dir: BTreeMap<AccountId, RosterView> =
        BTreeMap::from([(alice.device.account, pending_view)]);
    let mut map_sink = VecSink::default();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &sig_old_v0,
            &mut map_dir,
            at_maturity,
            p_new.crypto(),
            &mut map_sink,
        ),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(map_sink.0, direct_sink.0);
}

#[test]
fn bad_author_key_returns_typed_error() {
    let mut server = HonestServer::default();
    let (alice, _code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();
    let author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 0,
    };
    let (sig, _) = sign_object(
        SignedKind::Item,
        b"bad-key-aad",
        [0x66u8; 32],
        alice.device.signer(),
        author,
        crypto,
    )
    .unwrap();

    struct BadKeyDir(Vec<u8>);
    impl AuthorDirectory for BadKeyDir {
        fn status(
            &mut self,
            _: AccountId,
            _: DeviceId,
            _: u64,
            _: TimeSample,
            _: &impl OpenMlsCrypto,
            _: &mut dyn SecurityEventSink,
        ) -> AuthorStatus {
            AuthorStatus::Listed(self.0.clone())
        }
    }

    let mut non_canonical = [0xffu8; 32];
    non_canonical[0] = 0xed;
    non_canonical[31] = 0x7f;

    let mut identity_point = [0u8; 32];
    identity_point[0] = 1;

    let mut sink = VecSink::default();
    for bad_pk in [
        vec![0xAA; 16],          // wrong length
        vec![0x00; 32],          // small-order Ed25519 torsion point (y = 0)
        identity_point.to_vec(), // small-order Ed25519 identity point (y = 1)
        non_canonical.to_vec(),  // non-canonical y >= 2^255 - 19
    ] {
        let mut dir = BadKeyDir(bad_pk);
        assert_eq!(
            verify_object(
                SignedKind::Item,
                b"bad-key-aad",
                [0x66u8; 32],
                &sig,
                &mut dir,
                sample(1_000),
                crypto,
                &mut sink,
            ),
            Err(CoreError::AuthorKeyInvalid)
        );
        assert_eq!(
            verify_object_or_hold(
                SignedKind::Item,
                b"bad-key-aad",
                [0x66u8; 32],
                &sig,
                &mut dir,
                sample(1_000),
                crypto,
                &mut sink,
            ),
            Err(CoreError::AuthorKeyInvalid)
        );
    }
    assert!(sink.0.is_empty());
}

#[test]
fn non_suite_signer_rejected() {
    let p = Provider::new().unwrap();
    let account = AccountId::random(p.rand()).unwrap();
    let device = DeviceId::random(p.rand()).unwrap();
    // A signer that reports a non-suite scheme; sign_object must refuse before signing.
    struct WrongScheme;
    impl openmls_traits::signatures::Signer for WrongScheme {
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, openmls_traits::signatures::SignerError> {
            Ok(vec![0; 64])
        }
        fn signature_scheme(&self) -> SignatureScheme {
            SignatureScheme::ECDSA_SECP256R1_SHA256
        }
    }
    let wrong_scheme_signer = WrongScheme;
    assert_eq!(
        sign_object(
            SignedKind::Item,
            b"aad",
            [0x12u8; 32],
            &wrong_scheme_signer,
            AuthorRef {
                account,
                device,
                roster_version: 0,
            },
            p.crypto(),
        ),
        Err(CoreError::UnsupportedSuite)
    );
}

#[test]
fn wrong_kind_or_aad_or_ct_hash_fails() {
    let mut server = HonestServer::default();
    let (mut alice, _code) = TestClient::first_device(&mut server, sample(1_000));
    let crypto = alice.p.crypto();
    let mut view = alice.account.roster().clone();
    let mut sink = VecSink::default();

    let author = AuthorRef {
        account: alice.device.account,
        device: alice.device.id,
        roster_version: 0,
    };
    let aad = b"original-aad";
    let ct_hash = [0x33u8; 32];
    let (sig, _) = sign_object(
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
        SignedKind::HistoryBridge,
    ] {
        assert_eq!(
            verify_object(
                other_kind,
                aad,
                ct_hash,
                &sig,
                &mut view,
                sample(1_000),
                crypto,
                &mut sink,
            ),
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
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Wrong ct_hash.
    let mut bad_hash = ct_hash;
    bad_hash[0] ^= 0x01;
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            bad_hash,
            &sig,
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Bitflip in signature bytes.
    let mut bad_sig = sig.clone();
    bad_sig.sig[0] ^= 0x80;
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &bad_sig,
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );

    // Truncated signature passed directly to verify_object returns Codec.
    let mut short_sig = sig;
    short_sig.sig.pop();
    assert_eq!(
        verify_object(
            SignedKind::Item,
            aad,
            ct_hash,
            &short_sig,
            &mut view,
            sample(1_000),
            crypto,
            &mut sink,
        ),
        Err(CoreError::Codec)
    );
    assert!(sink.0.is_empty());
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
    let (sig, _) = sign_object(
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
        let (sig, signed_hash) =
            sign_object(kind, aad.as_bytes(), ct_hash, dev.signer(), author, crypto).unwrap();
        let digest = object_hash(kind, aad.as_bytes(), ct_hash, author, crypto).unwrap();
        assert!(!input.is_empty());
        assert_eq!(sig.sig.len(), 64);
        assert_eq!(signed_hash, digest);
        assert_eq!(
            crypto
                .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
                .unwrap()
                .as_slice(),
            digest.as_slice()
        );
    }
}

#[test]
fn old_key_rotation_coverage_requires_the_retiring_signer() {
    use gotthard_core::frontier::{build, prove};
    use gotthard_core::roster::RemovalSeal;
    let mut server = HonestServer::default();
    let (mut old, _) = TestClient::first_device(&mut server, sample(10));
    let peer = old.add_own_device(&mut server, sample(11));
    let replacement = Device::generate(&old.p, old.device.account).unwrap();
    let base = old.account.roster().clone();
    let parent = base.history().last().unwrap();
    let crypto = old.p.crypto();
    let (signature, hash) = sign_object(
        SignedKind::Item,
        b"rotation",
        [3; 32],
        old.device.signer(),
        old.account.author_ref(),
        crypto,
    )
    .unwrap();
    let manifest = build(&[hash], crypto).unwrap();
    let proof = prove(&manifest, 0, crypto).unwrap();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(crypto).unwrap();
    let entry = next
        .devices
        .iter_mut()
        .find(|entry| entry.device == old.device.id)
        .unwrap();
    let retired_key =
        std::mem::replace(&mut entry.signature_key, replacement.public_key().to_vec());
    for sealed in [false, true] {
        if sealed {
            next.removals = vec![RemovalSeal {
                device: old.device.id,
                signature_key: retired_key.clone(),
                authored_count: 1,
                authored_root: Some(manifest.root()),
            }];
            let other = next
                .clone()
                .sign(peer.device.signer(), SignerKind::Device)
                .unwrap();
            assert_eq!(
                base.clone().apply(other, sample(200_000), crypto),
                Err(CoreError::DeviceIdReused)
            );
        }
        let mut view = base.clone();
        let update = next
            .clone()
            .sign(old.device.signer(), SignerKind::Device)
            .unwrap();
        view.apply(update, sample(200_000), crypto).unwrap();
        let result = gotthard_core::authorship::verify_object_with_proof(
            SignedKind::Item,
            b"rotation",
            [3; 32],
            &signature,
            &mut view,
            Some(&proof),
            sample(200_000 + RECOVERY_DELAY_SECS),
            crypto,
            &mut VecSink::default(),
        );
        if sealed {
            assert_eq!(result.unwrap().object_hash, hash);
        } else {
            assert_eq!(result, Err(CoreError::AuthorRemovedUnsealed));
        }
    }
    let expected = old
        .account
        .removal_manifest(old.device.account, old.device.id, crypto)
        .unwrap();
    let (rotation, built) = old
        .account
        .propose_key_rotation(
            replacement.public_key(),
            sample(200_000),
            crypto,
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(rotation.signer_key, retired_key);
    assert_eq!(
        (built.count(), built.root()),
        (expected.count(), expected.root())
    );
    assert_eq!(
        rotation.roster.removals[0].authored_root,
        Some(built.root())
    );
}

use gotthard_core::authorship::RetiredAuthorDirectory;
use gotthard_core::history::{
    author_table::{encode_author_page, verify_author_table, AuthorTableEntry},
    bridge::{author_table_prefix, Lineage, LineageFields},
};

fn retired_membership(
    account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> (Lineage<'static>, Vec<u8>) {
    let row = AuthorTableEntry {
        account,
        first_epoch: 1,
        last_epoch: 3,
    };
    let page = encode_author_page(0, &[row]).unwrap();
    let mut transcript = author_table_prefix(1).unwrap();
    transcript.extend(&page[9..]);
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &transcript)
        .unwrap()
        .try_into()
        .unwrap();
    (
        Lineage {
            fields: LineageFields {
                old_space: gotthard_core::SpaceId([7; 32]),
                old_last_epoch: 4,
                old_suite: u16::from(GOTTHARD_SUITE),
                old_protocol_version: PROTOCOL_VERSION,
                old_epoch_authenticator: [1; 32],
                old_key_commitment: [2; 32],
                lineage_root: [3; 32],
                lineage_count: 1,
                held_root: [4; 32],
                author_table_hash: digest,
            },
            prev_lineage: None,
        },
        page,
    )
}

#[test]
fn false_membership_cannot_supply_signing_key() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(100));
    let author = alice.account.author_ref();
    let crypto = alice.p.crypto();
    let impostor = Device::generate(&alice.p, author.account).unwrap();
    let (sig, _) = sign_object(
        SignedKind::Item,
        b"retired",
        [1; 32],
        impostor.signer(),
        author,
        crypto,
    )
    .unwrap();
    let (mut lineage, page) = retired_membership(author.account, crypto);
    let mut scratch = [0; 128];
    let table = verify_author_table([page], &lineage, &mut scratch, crypto).unwrap();
    let mut view = alice.account.roster().clone();
    let evidence = view
        .history()
        .next()
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let key = view
        .historical_author_key(
            author,
            [&evidence],
            sample(100),
            crypto,
            &mut VecSink::default(),
        )
        .unwrap();
    let directory = RetiredAuthorDirectory::at(&lineage, 1, &table, &key).unwrap();
    assert_eq!(
        directory.verify(SignedKind::Item, b"retired", [1; 32], &sig, crypto),
        Err(CoreError::AuthorSignatureInvalid)
    );
    // Epoch 4 is past the member's last interval. Epoch 5 is past retirement.
    for epoch in [4, 5] {
        assert_eq!(
            RetiredAuthorDirectory::at(&lineage, epoch, &table, &key).err(),
            Some(CoreError::AuthorUnknown)
        );
    }
    lineage.fields.old_suite = 0xffff;
    assert!(matches!(
        RetiredAuthorDirectory::at(&lineage, 1, &table, &key),
        Err(CoreError::UnsupportedSuite)
    ));
    lineage.fields.old_suite = u16::from(GOTTHARD_SUITE);
    lineage.fields.author_table_hash[0] ^= 1;
    assert_eq!(
        RetiredAuthorDirectory::at(&lineage, 1, &table, &key).err(),
        Some(CoreError::AuthorUnknown)
    );
    // Even an internally valid, self-signed genesis for this same account
    // and device cannot replace the independently authenticated roster tip.
    let mut forged = view.history().next().unwrap().roster.clone();
    forged.devices[0].signature_key = impostor.public_key().to_vec();
    let signed = forged.sign(impostor.signer(), SignerKind::Device).unwrap();
    RosterView::genesis(signed.clone(), crypto).unwrap();
    let fork = signed.tls_serialize_detached().unwrap();
    assert!(matches!(
        view.historical_author_key(author, [fork], sample(100), crypto, &mut VecSink::default()),
        Err(CoreError::RosterFork)
    ));
    let mut changed = evidence;
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        view.historical_author_key(
            author,
            [changed],
            sample(100),
            crypto,
            &mut VecSink::default()
        )
        .err(),
        Some(CoreError::RosterFork)
    );
}

// Reuse the published RFC 8032 KAT identities for a reproducible paged chain.
#[allow(dead_code)]
mod kat_support;

#[test]
fn retired_author_requires_full_authenticated_roster() {
    let provider = kat_support::provider::SeededProvider::new("historical_author");
    let identity = kat_support::identity::Identity::new();
    let author = AuthorRef {
        account: AccountId([1; 32]),
        device: DeviceId([2; 16]),
        roster_version: 0,
    };
    let crypto = provider.crypto();
    let genesis = identity.roster(&provider, author.account, author.device);
    let mut view = RosterView::genesis(genesis, crypto).unwrap();
    let (sig, hash) = sign_object(
        SignedKind::HistoryWrap,
        b"wrap",
        [7; 32],
        &identity.signer,
        author,
        crypto,
    )
    .unwrap();
    for _ in 0..=gotthard_core::limits::MAX_HISTORY_WALK {
        let parent = view.history().last().unwrap();
        let mut next = parent.roster.clone();
        next.version += 1;
        next.prev = parent.hash(crypto).unwrap();
        view.apply(
            next.sign(&identity.signer, SignerKind::Device).unwrap(),
            sample(100),
            crypto,
        )
        .unwrap();
    }
    assert_eq!(
        view.status(
            author.account,
            author.device,
            0,
            sample(100),
            crypto,
            &mut VecSink::default()
        ),
        AuthorStatus::Unknown
    );
    let pages: Vec<_> = view
        .history()
        .map(|s| s.tls_serialize_detached().unwrap())
        .collect();
    let incomplete = pages
        .iter()
        .rev()
        .enumerate()
        .filter_map(|(i, p)| (i != 32).then_some(p));
    assert_eq!(
        view.historical_author_key(
            author,
            incomplete,
            sample(100),
            crypto,
            &mut VecSink::default()
        )
        .err(),
        Some(CoreError::RosterFork)
    );
    assert_eq!(
        view.historical_author_key(
            author,
            pages[1..].iter().rev(),
            sample(100),
            crypto,
            &mut VecSink::default()
        )
        .err(),
        Some(CoreError::RosterChainMissing)
    );
    // Omitting the effective tip disagrees with the independently pinned hash.
    assert_eq!(
        view.historical_author_key(
            author,
            pages[..pages.len() - 1].iter().rev(),
            sample(100),
            crypto,
            &mut VecSink::default()
        )
        .err(),
        Some(CoreError::RosterFork)
    );
    let key = view
        .historical_author_key(
            author,
            pages.iter().rev(),
            sample(100),
            crypto,
            &mut VecSink::default(),
        )
        .unwrap();
    let (lineage, page) = retired_membership(author.account, crypto);
    let mut scratch = [0; 128];
    let table = verify_author_table([page], &lineage, &mut scratch, crypto).unwrap();
    let directory = RetiredAuthorDirectory::at(&lineage, 3, &table, &key).unwrap();
    assert_eq!(
        directory
            .verify(SignedKind::HistoryWrap, b"wrap", [7; 32], &sig, crypto)
            .unwrap()
            .object_hash,
        hash
    );
}
