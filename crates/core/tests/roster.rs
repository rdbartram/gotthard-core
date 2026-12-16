use gotthard_core::{
    decode_exact,
    device::{identity_of, Device},
    roster::*,
    AccountId, CoreError, DeviceId, PROTOCOL_VERSION,
};
use gotthard_testkit::sample;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use proptest::prelude::*;
use tls_codec::Serialize;

const T: u64 = 100_000;
fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    }
}
struct Setup {
    p: Provider,
    a: Device,
    b: Device,
    c: Device,
    r: Device,
    g: SignedRoster,
}
impl Setup {
    fn new() -> Self {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = || Device::generate(&p, account).unwrap();
        let (a, b, c, r) = (make(), make(), make(), make());
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: vec![entry(&a), entry(&b)],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: r.public_key().to_vec(),
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key: vec![1; 1216],
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        }
        .sign(a.signer(), SignerKind::Device)
        .unwrap();
        Self { p, a, b, c, r, g }
    }

    fn with_tenant_recovery() -> Self {
        let mut f = Self::new();
        let mut genesis = f.g.roster.clone();
        let tenant = Device::generate(&f.p, f.a.account).unwrap();
        genesis.recovery_signers.push(RecoverySigner {
            kind: RecoverySignerKind::TenantRecovery,
            signature_key: tenant.public_key().to_vec(),
            threshold: 1,
            tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
                admin_set_version: 0,
                admin_set_hash: [0; 32],
                account_access: gotthard_core::roster::TenantAccountAccess::Delayed,
                history: gotthard_core::roster::TenantHistoryRelease::AfterDelay,
            }),
        });
        genesis.tenant_seal_key = Some(vec![2; 1216]);
        f.g = device(genesis, &f.a);
        f
    }

    fn view(&self) -> RosterView {
        RosterView::genesis(self.g.clone(), self.p.crypto()).unwrap()
    }

    fn next(&self) -> DeviceRoster {
        let mut n = self.g.roster.clone();
        n.version = 1;
        n.prev = self.g.hash(self.p.crypto()).unwrap();
        n
    }

    fn add(&self) -> DeviceRoster {
        let mut n = self.next();
        n.devices.push(entry(&self.c));
        n
    }

    fn recovery(&self) -> SignedRoster {
        self.add()
            .sign(self.r.signer(), SignerKind::Recovery)
            .unwrap()
    }

    fn sensitive(&self) -> SignedRoster {
        let mut n = self.next();
        n.recovery_signers[0].signature_key = self.c.public_key().to_vec();
        device(n, &self.a)
    }
}
fn device(n: DeviceRoster, d: &Device) -> SignedRoster {
    n.sign(d.signer(), SignerKind::Device).unwrap()
}

#[test]
fn reordering_recovery_signers_is_an_ordinary_device_update() {
    let f = Setup::with_tenant_recovery();
    let mut next = f.next();
    next.recovery_signers.reverse();
    assert_eq!(
        f.view().apply(device(next, &f.a), sample(T), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn ordinary_updates_with_reordered_recovery_signers_reject_vetoes() {
    let f = Setup::with_tenant_recovery();
    let crypto = f.p.crypto();
    for mut next in [f.next(), f.add()] {
        next.recovery_signers.reverse();
        let proposal = device(next, &f.a);
        let message = PendingVetoMessage {
            veto: PendingVeto::sign(proposal.hash(crypto).unwrap(), &f.b).unwrap(),
            proposal,
        };
        let mut view = f.view();
        assert_eq!(
            view.apply_pending_veto(
                &message,
                sample(T),
                crypto,
                &mut gotthard_core::VecSink::default()
            ),
            Err(CoreError::PendingVetoInvalid)
        );
        assert_eq!(
            view.apply(message.proposal, sample(T), crypto),
            Ok(RosterChange::Applied)
        );
    }
}

#[test]
fn genesis_roster_verifies() {
    let f = Setup::new();
    assert_eq!(f.view().effective(sample(T)), &f.g.roster);
    let credential = f.a.credential_with_key();
    assert_eq!(
        identity_of(&credential.credential).unwrap(),
        (f.a.account, f.a.id)
    );
    assert_eq!(
        f.a.key_package(&f.p).unwrap().ciphersuite(),
        gotthard_core::GOTTHARD_SUITE
    );
}

#[test]
fn roster_rollback_rejected() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    assert_eq!(
        v.apply(f.g.clone(), sample(T), f.p.crypto()),
        Err(CoreError::RosterRollback { have: 1, got: 0 })
    );
}

#[test]
fn roster_fork_rejected() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    assert_eq!(
        v.apply(device(f.next(), &f.b), sample(T), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert!(v.contains_key(f.c.public_key(), sample(T)));
}

#[test]
fn roster_signed_by_non_device_rejected() {
    let f = Setup::new();
    assert_eq!(
        f.view()
            .apply(device(f.add(), &f.c), sample(T), f.p.crypto()),
        Err(CoreError::RosterUnauthorisedSigner)
    );
}

#[test]
fn device_signed_update_is_immediate() {
    let f = Setup::new();
    let mut v = f.view();
    assert_eq!(
        v.apply(device(f.add(), &f.a), sample(T), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    assert!(v.contains_key(f.c.public_key(), sample(T)));
}

#[test]
fn recovery_signed_update_pending_until_delay() {
    let f = Setup::new();
    let mut v = f.view();
    assert_eq!(
        v.apply(f.recovery(), sample(T), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 259200
        })
    );
    assert!(!v.contains_key(f.c.public_key(), sample(T + 259199)));
    assert!(v.contains_key(f.c.public_key(), sample(T + 259200)));
    assert!(v.in_cool_off(f.c.id, sample(T + 259200)));
    assert!(!v.in_cool_off(f.c.id, sample(T + 259200 + 86400)));
}

#[test]
fn device_veto_cancels_pending_recovery() {
    let f = Setup::new();
    let mut v = f.view();
    let rec = f.recovery();
    let hash = rec.hash(f.p.crypto()).unwrap();
    v.apply(rec, sample(T), f.p.crypto()).unwrap();
    // A no-op successor cannot cancel a pending proposal; callers must use deny_pending.
    assert_eq!(
        v.apply(device(f.next(), &f.a), sample(T + 1), f.p.crypto()),
        Err(CoreError::PendingVetoRequired)
    );
    assert!(v.pending().is_some());
    v.deny_pending(
        hash,
        f.a.signer(),
        sample(T + 1),
        f.p.crypto(),
        &mut gotthard_core::VecSink::default(),
    )
    .unwrap();
    assert!(!v.contains_key(f.c.public_key(), sample(T + 259200)));
}

#[test]
fn new_device_in_cool_off_for_24h() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    assert!(v.in_cool_off(f.c.id, sample(T + 86399)));
    assert!(!v.in_cool_off(f.c.id, sample(T + 86400)));
}

#[test]
fn backdated_entry_uses_local_first_seen() {
    let f = Setup::new();
    let mut v = f.view();
    let mut n = f.add();
    n.devices.last_mut().unwrap().added_at = 0;
    let first = device(n, &f.a);
    let next = DeviceRoster {
        version: 2,
        prev: first.hash(f.p.crypto()).unwrap(),
        ..first.roster.clone()
    };
    v.apply(first, sample(T), f.p.crypto()).unwrap();
    v.apply(device(next, &f.b), sample(T + 100), f.p.crypto())
        .unwrap();
    assert!(v.in_cool_off(f.c.id, sample(T + 86399)));
    assert!(!v.in_cool_off(f.c.id, sample(T + 86400)));
}

#[test]
fn roster_tip_without_chain_is_rejected() {
    let f = Setup::new();
    let mut n = f.next();
    n.version = 2;
    assert!(matches!(
        RosterView::from_chain(&[device(n, &f.a)], sample(T), f.p.crypto()),
        Err(CoreError::RosterChainMissing)
    ));
}

#[test]
fn device_signed_recovery_signer_change_is_pending() {
    let f = Setup::new();
    let mut v = f.view();
    assert_eq!(
        v.apply(f.sensitive(), sample(T), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 259200
        })
    );
    assert_eq!(v.effective(sample(T + 259199)).version, 0);
    assert_eq!(v.effective(sample(T + 259200)).version, 1);
}

#[test]
fn other_device_cancels_pending_device_change() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(f.sensitive(), sample(T), f.p.crypto()).unwrap();
    assert_eq!(
        v.apply(device(f.add(), &f.b), sample(T + 1), f.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert!(v.pending().is_none());
    assert_eq!(v.effective(sample(T + 259200)), &f.add());
}
proptest! {
 #[test] fn any_flipped_byte_breaks_signed_roster(index in any::<u16>(), bit in 0..8u8){
 let f=Setup::new();let mut bytes=f.g.tls_serialize_detached().unwrap();let pos=index as usize%bytes.len();bytes[pos]^=1<<bit;
 prop_assert!(decode_exact::<SignedRoster>(&bytes).and_then(|s|RosterView::genesis(s,f.p.crypto())).is_err());
 }
}

#[test]
fn invalid_signer_sets_fail_at_genesis_and_update() {
    let f = Setup::new();
    let mut duplicate = f.g.roster.recovery_signers.clone();
    duplicate.push(RecoverySigner {
        kind: RecoverySignerKind::UserRecovery,
        signature_key: f.c.public_key().to_vec(),
        threshold: 1,
        tenant_policy: None,
    });
    let mut threshold = f.g.roster.recovery_signers.clone();
    threshold[0].threshold = 2;
    let mut tenants = duplicate.clone();
    for signer in &mut tenants {
        signer.kind = RecoverySignerKind::TenantRecovery;
    }
    for invalid in [vec![], duplicate, threshold, tenants] {
        let mut g = f.g.roster.clone();
        g.recovery_signers = invalid.clone();
        assert!(RosterView::genesis(device(g, &f.a), f.p.crypto()).is_err());
        let mut n = f.next();
        n.recovery_signers = invalid;
        assert!(f
            .view()
            .apply(device(n, &f.a), sample(T), f.p.crypto())
            .is_err());
    }
}

#[test]
fn tenant_recovery_requires_seal_and_observes_delay() {
    let f = Setup::new();
    let mut g = f.g.roster.clone();
    g.recovery_signers.push(RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: f.c.public_key().to_vec(),
        threshold: 1,
        tenant_policy: Some(gotthard_core::roster::TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: gotthard_core::roster::TenantAccountAccess::Delayed,
            history: gotthard_core::roster::TenantHistoryRelease::AfterDelay,
        }),
    });
    assert!(RosterView::genesis(device(g.clone(), &f.a), f.p.crypto()).is_err());
    g.tenant_seal_key = Some(vec![3; 1216]);
    let first = device(g, &f.a);
    let mut n = first.roster.clone();
    n.version = 1;
    n.prev = first.hash(f.p.crypto()).unwrap();
    let mut v = RosterView::genesis(first, f.p.crypto()).unwrap();
    let signed = n.sign(f.c.signer(), SignerKind::Recovery).unwrap();
    assert_eq!(
        v.apply(signed.clone(), sample(T), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 259200
        })
    );
    assert_eq!(
        v.apply(signed, sample(T + 100), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + RECOVERY_DELAY_SECS
        })
    );
    assert_eq!(v.pending().unwrap().1, T + 259200);
}

#[test]
fn device_seal_rotation_and_removing_all_peers_are_delayed() {
    let f = Setup::new();
    let mut seal = f.next();
    seal.recovery_seal_key[0] ^= 1;
    let mut remove = f.add();
    remove.removals =
        removal_fixture::empty_index_drops(&remove, |e| e.device == f.b.id, f.p.crypto());
    remove.devices.retain(|d| d.device != f.b.id);
    for n in [seal, remove] {
        assert_eq!(
            f.view().apply(device(n, &f.a), sample(T), f.p.crypto()),
            Ok(RosterChange::PendingRecovery {
                effective_at: T + 259200
            })
        );
    }
}

#[test]
fn sensitive_change_cannot_cancel_a_recovery() {
    let f = Setup::new();
    let mut v = f.view();
    let first = f.recovery();
    v.apply(first.clone(), sample(T), f.p.crypto()).unwrap();
    assert_eq!(
        v.apply(f.sensitive(), sample(T + 100), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(v.pending(), Some((&first, T + RECOVERY_DELAY_SECS)));
    assert_eq!(v.effective(sample(T + RECOVERY_DELAY_SECS)), &first.roster);
}

#[test]
fn competing_tip_cannot_displace_the_effective_chain() {
    let f = Setup::new();
    let mut v = f.view();
    let one = device(f.add(), &f.a);
    v.apply(one.clone(), sample(T), f.p.crypto()).unwrap();
    let other = device(f.next(), &f.b);
    let mut forged = other.clone();
    forged.signature[0] ^= 1;
    assert_eq!(
        v.apply(forged, sample(T), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert!(v.contains_key(f.c.public_key(), sample(T)));
    assert_eq!(
        v.apply(other, sample(T), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    let two = DeviceRoster {
        version: 2,
        prev: one.hash(f.p.crypto()).unwrap(),
        ..one.roster.clone()
    };
    assert_eq!(
        v.apply(device(two, &f.b), sample(T + 1), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    assert!(v.contains_key(f.c.public_key(), sample(T + 1)));
}

#[test]
fn chain_and_credential_boundaries() {
    use openmls::prelude::{Credential, CredentialType};
    let f = Setup::new();
    for len in [0, 47, 49] {
        assert!(identity_of(&Credential::new(CredentialType::Basic, vec![0; len])).is_err());
    }
    let mut wrong_account = f.next();
    wrong_account.account.0[0] ^= 1;
    let mut wrong_prev = f.next();
    wrong_prev.prev[0] ^= 1;
    let mut skipped = f.next();
    skipped.version = 2;
    let mut protocol = f.next();
    protocol.version_tag += 1;
    for n in [wrong_account, wrong_prev, skipped, protocol] {
        assert!(f
            .view()
            .apply(device(n, &f.a), sample(T), f.p.crypto())
            .is_err());
    }
    let mut bytes = f.g.tls_serialize_detached().unwrap();
    assert_eq!(decode_exact::<SignedRoster>(&bytes).unwrap(), f.g);
    bytes.push(0);
    assert!(decode_exact::<SignedRoster>(&bytes).is_err());
    let mut view = RosterView::from_chain(
        &[f.g.clone(), device(f.add(), &f.a)],
        sample(T),
        f.p.crypto(),
    )
    .unwrap();
    assert!(view.contains_key(f.c.public_key(), sample(T)));
}

#[test]
fn signature_and_hash_bind_the_spec_02_transcripts() {
    use openmls_traits::{
        crypto::OpenMlsCrypto,
        types::{HashType, SignatureScheme},
    };
    let f = Setup::new();
    let mut transcript = b"\x12gotthard/v1/roster\x00\x02".to_vec();
    transcript.extend(f.g.roster.tls_serialize_detached().unwrap());
    // Device role (1), MLS variable-length public key (32).
    transcript.extend([1, 32]);
    transcript.extend(f.a.public_key());
    f.p.crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &transcript,
            f.a.public_key(),
            &f.g.signature,
        )
        .unwrap();
    // A 64-byte signature requires the two-byte MLS length.
    transcript.extend([0x40, 0x40]);
    transcript.extend(&f.g.signature);
    assert_eq!(
        f.g.hash(f.p.crypto()).unwrap().as_slice(),
        f.p.crypto().hash(HashType::Sha2_256, &transcript).unwrap()
    );
}

#[test]
fn same_device_cannot_supersede_and_bad_signatures_leave_pending_intact() {
    let f = Setup::new();
    let mut view = f.view();
    view.apply(f.sensitive(), sample(T), f.p.crypto()).unwrap();
    let mut forged = device(f.add(), &f.b);
    forged.signature[0] ^= 1;
    assert_eq!(
        view.apply(forged, sample(T + 20), f.p.crypto()),
        Err(CoreError::RosterBadSignature)
    );
    assert_eq!(view.pending().unwrap().1, T + 259200);
    // A no-op successor from another device is also refused while pending.
    assert_eq!(
        view.apply(device(f.next(), &f.b), sample(T + 25), f.p.crypto()),
        Err(CoreError::PendingVetoRequired)
    );
    // The same device cannot supersede its own pending sensitive change with an ordinary update.
    assert_eq!(
        view.apply(device(f.add(), &f.a), sample(T + 30), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(view.effective(sample(T + 259200)), &f.sensitive().roster);
}

#[test]
fn original_addition_time_survives_later_metadata_changes() {
    let f = Setup::new();
    let first = device(f.add(), &f.a);
    let mut n = DeviceRoster {
        version: 2,
        prev: first.hash(f.p.crypto()).unwrap(),
        ..first.roster.clone()
    };
    n.devices.last_mut().unwrap().added_at = T + 500;
    let mut v = f.view();
    v.apply(first, sample(T), f.p.crypto()).unwrap();
    v.apply(device(n, &f.a), sample(T + 500), f.p.crypto())
        .unwrap();
    assert!(!v.in_cool_off(f.c.id, sample(T + 86400)));
}

#[test]
fn accepts_provider_hybrid_public_key_and_rejects_truncation() {
    use openmls_traits::crypto::OpenMlsCrypto;
    let f = Setup::new();
    let mut g = f.g.roster.clone();
    // Public test input, never used for a real recovery code.
    g.recovery_seal_key =
        f.p.crypto()
            .derive_hpke_keypair(gotthard_core::GOTTHARD_SUITE.hpke_config(), &[42; 32])
            .unwrap()
            .public;
    RosterView::genesis(device(g.clone(), &f.a), f.p.crypto()).unwrap();
    g.recovery_seal_key.pop();
    assert!(RosterView::genesis(device(g, &f.a), f.p.crypto()).is_err());
}

#[test]
fn delay_overflow_cannot_grant_early_access() {
    let f = Setup::new();
    let mut v = f.view();
    assert!(
        matches!(v.apply(f.recovery(), sample(u64::MAX - 1), f.p.crypto()),Err(CoreError::Mls(message)) if message.contains("overflow"))
    );
    assert!(!v.contains_key(f.c.public_key(), sample(u64::MAX)));
}

#[test]
fn role_confusion_and_duplicate_device_identifiers_are_rejected() {
    let f = Setup::new();
    let mut v = f.view();
    let mislabeled = f.next().sign(f.r.signer(), SignerKind::Device).unwrap();
    assert_eq!(
        v.apply(mislabeled, sample(T), f.p.crypto()),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    let mut same_id = f.add();
    same_id.devices.last_mut().unwrap().device = f.b.id;
    let mut same_key = f.add();
    same_key.devices.last_mut().unwrap().signature_key = f.a.public_key().to_vec();
    let mut ambiguous = f.add();
    ambiguous.devices.last_mut().unwrap().signature_key = f.r.public_key().to_vec();
    for n in [same_id, same_key, ambiguous] {
        assert!(v.apply(device(n, &f.a), sample(T), f.p.crypto()).is_err());
    }
    assert_eq!(v.effective(sample(T)), &f.g.roster);
}

fn successor(f: &Setup, parent: &SignedRoster) -> DeviceRoster {
    DeviceRoster {
        version: parent.roster.version + 1,
        prev: parent.hash(f.p.crypto()).unwrap(),
        removals: Vec::new(),
        ..parent.roster.clone()
    }
}

#[test]
fn double_recovery_cannot_block_device_cancel() {
    let f = Setup::new();
    let mut v = f.view();
    let mut n = f.next();
    n.removals = n
        .devices
        .iter()
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    n.removals.sort_by_key(|s| s.device);
    n.devices = vec![entry(&f.c)];
    let r1 = n.clone().sign(f.r.signer(), SignerKind::Recovery).unwrap();
    n.devices[0].added_at += 1;
    let r2 = n.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    v.apply(r1.clone(), sample(T), f.p.crypto()).unwrap();
    assert_eq!(
        v.apply(r2, sample(T + 1), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    let d = Device::generate(&f.p, f.a.account).unwrap();
    let mut supersede = f.next();
    supersede.devices.push(entry(&d));
    assert_eq!(
        v.apply(device(supersede, &f.b), sample(T + 10), f.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    let end = T + RECOVERY_DELAY_SECS;
    assert_eq!(
        v.apply(device(successor(&f, &r1), &f.c), sample(end), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert!(v.contains_key(f.b.public_key(), sample(end)));
    assert!(!v.contains_key(f.c.public_key(), sample(end)));
    assert!(v.pending().is_none());
}

#[test]
fn second_sensitive_device_change_cannot_block_other_device_cancel() {
    let f = Setup::new();
    let mut v = f.view();
    let first = f.sensitive();
    v.apply(first.clone(), sample(T), f.p.crypto()).unwrap();
    let mut other = f.add();
    other.recovery_seal_key[0] ^= 1;
    for signer in [&f.a, &f.b] {
        assert_eq!(
            v.apply(device(other.clone(), signer), sample(T + 20), f.p.crypto()),
            Err(CoreError::RosterFork)
        );
        assert_eq!(v.pending(), Some((&first, T + RECOVERY_DELAY_SECS)));
    }
    assert_eq!(
        v.apply(device(f.add(), &f.b), sample(T + 30), f.p.crypto()),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert_eq!(
        v.apply(first, sample(T + 31), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(v.effective(sample(T + RECOVERY_DELAY_SECS)), &f.add());
}

#[test]
fn removed_device_cannot_revert_removal() {
    let f = Setup::new();
    let mut v = f.view();
    let one = device(f.add(), &f.a);
    v.apply(one.clone(), sample(T), f.p.crypto()).unwrap();
    // C is now mature so removing B is an ordinary update under R4.
    let now = T + NEW_DEVICE_COOL_OFF_SECS;
    let mut n = successor(&f, &one);
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, f.p.crypto());
    n.devices.retain(|d| d.device != f.b.id);
    let two = device(n, &f.a);
    assert_eq!(
        v.apply(two.clone(), sample(now), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    assert!(!v.contains_key(f.b.public_key(), sample(now)));
    let mut rival = successor(&f, &one);
    rival.devices[0].added_at += 1;
    let b2 = device(rival, &f.b);
    assert_eq!(
        v.apply(b2.clone(), sample(now + 1), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert!(!v.contains_key(f.b.public_key(), sample(now + 1)));
    assert_eq!(
        v.apply(
            device(successor(&f, &b2), &f.b),
            sample(now + 2),
            f.p.crypto()
        ),
        Err(CoreError::RosterFork)
    );
    assert_eq!(v.effective(sample(now + 2)), &two.roster);
    assert!(!v.contains_key(f.b.public_key(), sample(now + 2)));
}

#[test]
fn adding_fresh_peer_cannot_hide_removal_of_last_mature_peer() {
    let f = Setup::new();
    let mut v = f.view();
    v.effective(sample(T));
    let now = T + NEW_DEVICE_COOL_OFF_SECS;
    let one = device(f.add(), &f.a);
    v.apply(one.clone(), sample(now), f.p.crypto()).unwrap();
    assert!(v.in_cool_off(f.c.id, sample(now)));
    assert!(!v.in_cool_off(f.b.id, sample(now)));
    let mut n = successor(&f, &one);
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, f.p.crypto());
    n.devices.retain(|d| d.device != f.b.id);
    let pending_removal = device(n, &f.a);
    let removal_hash = pending_removal.hash(f.p.crypto()).unwrap();
    assert_eq!(
        v.apply(pending_removal, sample(now), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: now + RECOVERY_DELAY_SECS
        })
    );
    assert!(v.contains_key(f.b.public_key(), sample(now)));
    v.deny_pending(
        removal_hash,
        f.b.signer(),
        sample(now + 1),
        f.p.crypto(),
        &mut gotthard_core::VecSink::default(),
    )
    .unwrap();
    assert!(v.pending().is_none());
    assert!(v.contains_key(f.b.public_key(), sample(now + RECOVERY_DELAY_SECS)));
}

#[test]
fn skipped_version_takes_precedence_over_wrong_hash() {
    let f = Setup::new();
    let mut n = f.next();
    n.version = 2;
    n.prev = [0; 32];
    assert_eq!(
        f.view().apply(device(n, &f.a), sample(T), f.p.crypto()),
        Err(CoreError::RosterChainMissing)
    );
}

#[test]
fn future_addition_time_cannot_extend_cool_off_indefinitely() {
    let f = Setup::new();
    let mut n = f.add();
    n.devices.last_mut().unwrap().added_at = u64::MAX;
    let mut v = f.view();
    v.apply(device(n, &f.a), sample(T), f.p.crypto()).unwrap();
    assert!(!v.in_cool_off(f.c.id, sample(T + NEW_DEVICE_COOL_OFF_SECS)));
}

#[test]
fn replay_cannot_use_a_pending_step_as_an_effective_parent() {
    let f = Setup::new();
    let pending = f.recovery();
    let child = device(successor(&f, &pending), &f.c);
    for tail in [vec![], vec![child], vec![device(f.next(), &f.b)]] {
        let mut chain = vec![f.g.clone(), pending.clone()];
        chain.extend(tail);
        assert!(
            matches!(RosterView::from_chain(&chain,sample(T),f.p.crypto()),Err(CoreError::RecoveryNotYetEffective{at}) if at==T+RECOVERY_DELAY_SECS)
        );
    }
}

#[test]
fn deadline_wins_over_late_cancellation() {
    let f = Setup::new();
    let mut v = f.view();
    let pending = f.recovery();
    v.apply(pending.clone(), sample(T), f.p.crypto()).unwrap();
    let end = T + RECOVERY_DELAY_SECS;
    assert_eq!(
        v.apply(device(f.next(), &f.b), sample(end), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(v.effective(sample(end)), &pending.roster);
    assert!(v.pending().is_none());
}

#[test]
fn exact_pending_replay_preserves_original_deadline() {
    let f = Setup::new();
    let effective_at = T + RECOVERY_DELAY_SECS;
    for proposal in [f.recovery(), f.sensitive()] {
        let mut v = f.view();
        let bytes = proposal.tls_serialize_detached().unwrap();
        for now in [T, T + 1, effective_at - 1] {
            let replay = decode_exact::<SignedRoster>(&bytes).unwrap();
            assert_eq!(
                v.apply(replay, sample(now), f.p.crypto()),
                Ok(RosterChange::PendingRecovery { effective_at })
            );
            assert_eq!(v.pending(), Some((&proposal, effective_at)));
        }
        assert_eq!(
            v.apply(proposal.clone(), sample(effective_at), f.p.crypto()),
            Err(CoreError::RosterRollback { have: 1, got: 1 })
        );
        assert_eq!(v.effective(sample(effective_at)), &proposal.roster);
        assert!(v.pending().is_none());
    }
}

#[test]
fn cold_chain_cannot_establish_peer_maturity_for_removal() {
    let f = Setup::new();
    let one = device(f.add(), &f.a);
    let mut removal = successor(&f, &one);
    removal.removals =
        removal_fixture::empty_index_drops(&removal, |e| e.device == f.b.id, f.p.crypto());
    removal.devices.retain(|d| d.device != f.b.id);
    let two = device(removal, &f.a);
    let now = T + NEW_DEVICE_COOL_OFF_SECS;
    assert!(matches!(
        RosterView::from_chain(&[f.g.clone(), one, two], sample(now), f.p.crypto()),
        Err(CoreError::RecoveryNotYetEffective { at }) if at == now + RECOVERY_DELAY_SECS
    ));
}

mod two_clock {
    use super::*;
    use gotthard_core::{SecurityEvent, VecSink};
    const H: u64 = 3600;
    fn clocks(wall_secs: u64, mono_secs: u64, boot: u8) -> TimeSample {
        TimeSample {
            wall_secs,
            mono_secs,
            boot_id: [boot; 16],
        }
    }
    fn pending(f: &Setup) -> RosterView {
        let mut v = f.view();
        v.apply(f.recovery(), clocks(T, 0, 1), f.p.crypto())
            .unwrap();
        v
    }

    #[test]
    fn wall_jump_cannot_activate_recovery_or_skip_recovered_cool_off() {
        let f = Setup::new();
        let mut v = f.view();
        let mut sink = VecSink::default();
        v.apply_with_events(f.recovery(), clocks(T, 0, 1), f.p.crypto(), &mut sink)
            .unwrap();
        assert!(
            matches!(sink.0.as_slice(),[SecurityEvent::RecoveryPending{effective_at,..}] if *effective_at==T+72*H)
        );
        sink.0.clear();
        assert_eq!(
            v.effective_with_events(clocks(T + 72 * H, H, 1), f.p.crypto(), &mut sink)
                .version,
            0
        );
        assert!(sink.0.is_empty());
        let active = clocks(T + 144 * H, 72 * H, 1);
        assert_eq!(
            v.effective_with_events(active, f.p.crypto(), &mut sink)
                .version,
            1
        );
        assert!(sink.0.contains(&SecurityEvent::RecoveryCompleted {
            account: f.a.account
        }));
        assert!(sink.0.contains(&SecurityEvent::DeviceInCoolOff {
            account: f.a.account,
            device: f.c.id,
            until: active.wall_secs + 24 * H
        }));
        assert!(v.in_cool_off(f.c.id, clocks(T + 168 * H, 96 * H - 1, 1)));
        assert!(!v.in_cool_off(f.c.id, clocks(T + 168 * H, 96 * H, 1)));
    }

    #[test]
    fn monotonic_time_alone_cannot_activate_recovery() {
        let f = Setup::new();
        let mut v = pending(&f);
        assert_eq!(v.effective(clocks(T - 1, 72 * H, 1)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H - 1, 72 * H, 1)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 1)).version, 1);
    }

    #[test]
    fn both_clocks_at_the_boundary_activate_recovery() {
        let f = Setup::new();
        let mut v = pending(&f);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 1)).version, 1);
    }

    #[test]
    fn reboot_credit_is_capped_and_survives_view_clone() {
        let f = Setup::new();
        let mut v = pending(&f);
        assert_eq!(REBOOT_CREDIT_CAP_SECS, 6 * H);
        assert_eq!(v.effective(clocks(T + 72 * H, 300, 2)).version, 0);
        let mut resumed = v.clone();
        assert_eq!(
            resumed
                .effective(clocks(T + 72 * H, 300 + 66 * H - 1, 2))
                .version,
            0
        );
        assert_eq!(
            resumed
                .effective(clocks(T + 72 * H, 300 + 66 * H, 2))
                .version,
            1
        );
    }

    #[test]
    fn honest_reboots_credit_short_gaps_once() {
        let f = Setup::new();
        let mut v = pending(&f);
        // Each day has 22 h of observed uptime followed by a 2 h boot gap.
        for boot in 1..=3u8 {
            let end = T + u64::from(boot) * 24 * H;
            assert_eq!(v.effective(clocks(end - 2 * H, 22 * H, boot)).version, 0);
            assert_eq!(
                v.effective(clocks(end, 0, boot + 1)).version,
                u64::from(boot == 3)
            );
        }
    }

    #[test]
    fn monotonic_regression_only_credits_excess_above_peak() {
        let f = Setup::new();
        let mut v = pending(&f);
        assert_eq!(v.effective(clocks(T + 71 * H, 71 * H, 1)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 10, 1)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H - 1, 1)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 1)).version, 1);
    }

    #[test]
    fn reboot_back_to_original_wall_credits_zero() {
        let f = Setup::new();
        let mut v = pending(&f);
        v.effective(clocks(T - H, 999, 2));
        v.effective(clocks(T, 0, 3));
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H - 1, 3)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 3)).version, 1);
    }

    #[test]
    fn alternating_six_hour_wall_steps_earn_no_reboot_credit() {
        let f = Setup::new();
        let mut v = pending(&f);
        for boot in (2..=24).step_by(2) {
            v.effective(clocks(T - 6 * H, 0, boot));
            v.effective(clocks(T, 0, boot + 1));
        }
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H - 1, 25)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 25)).version, 1);
    }

    #[test]
    fn replayed_boot_does_not_restart_reboot_or_monotonic_credit() {
        let f = Setup::new();
        let mut v = pending(&f);
        v.effective(clocks(T + 6 * H, H, 2));
        v.effective(clocks(T + 12 * H, 0, 1));
        v.effective(clocks(T + 18 * H, H, 2));
        // Only the first reboot earned six hours. Boot 2 started at mono = H.
        assert_eq!(v.effective(clocks(T + 72 * H, 67 * H - 1, 2)).version, 0);
        assert_eq!(v.effective(clocks(T + 72 * H, 67 * H, 2)).version, 1);
    }

    #[test]
    fn q24_delayed_change_still_allows_veto_after_wall_jump() {
        let f = Setup::new();
        let mut v = f.view();
        let sens = f.sensitive();
        let hash = sens.hash(f.p.crypto()).unwrap();
        v.apply(sens, clocks(T, 0, 1), f.p.crypto()).unwrap();
        let jumped = clocks(T + 72 * H, H, 1);
        assert_eq!(v.effective(jumped).version, 0);
        let mut unopposed = v.clone();
        v.deny_pending(
            hash,
            f.b.signer(),
            jumped,
            f.p.crypto(),
            &mut gotthard_core::VecSink::default(),
        )
        .unwrap();
        assert_eq!(v.effective(clocks(T + 72 * H, 72 * H, 1)).version, 0);
        assert_eq!(
            unopposed.effective(clocks(T + 72 * H, 72 * H, 1)).version,
            1
        );
    }

    #[test]
    fn cool_off_checks_both_clocks_including_for_peer_removal() {
        let f = Setup::new();
        let mut v = f.view();
        let add = device(f.add(), &f.a);
        v.apply(add.clone(), clocks(T, 0, 1), f.p.crypto()).unwrap();
        let mut slow_wall = v.clone();
        assert!(slow_wall.in_cool_off(f.c.id, clocks(T, 24 * H, 1)));
        let jumped = clocks(T + 24 * H, H, 1);
        assert!(v.in_cool_off(f.c.id, jumped));
        let mut remove = successor(&f, &add);
        remove.removals =
            removal_fixture::empty_index_drops(&remove, |e| e.device == f.b.id, f.p.crypto());
        remove.devices.retain(|e| e.device != f.b.id);
        assert!(matches!(
            v.apply(device(remove, &f.a), jumped, f.p.crypto()),
            Ok(RosterChange::PendingRecovery { .. })
        ));
        assert!(!v.in_cool_off(f.c.id, clocks(T + 24 * H, 24 * H, 1)));
    }

    #[test]
    fn earlier_uptime_and_duplicate_samples_never_pay_for_a_new_delay() {
        let f = Setup::new();
        let mut v = f.view();
        v.effective(clocks(T, 0, 1));
        let start = clocks(T + 100 * H, 100 * H, 1);
        let proposal = f.recovery();
        let pending = v.apply(proposal.clone(), start, f.p.crypto()).unwrap();
        let jumped = clocks(start.wall_secs + 72 * H, start.mono_secs + H, 1);
        for _ in 0..3 {
            assert_eq!(
                v.apply(proposal.clone(), jumped, f.p.crypto()).unwrap(),
                pending
            );
            assert_eq!(v.effective(jumped).version, 0);
        }
        assert_eq!(
            v.effective(clocks(jumped.wall_secs, start.mono_secs + 72 * H, 1))
                .version,
            1
        );
    }
}

#[test]
fn peer_receiving_signed_expiry_waits_for_both_clocks() {
    let f = Setup::new();
    let mut v = f.view();
    let one = device(f.add(), &f.a);
    v.apply(one.clone(), sample(T), f.p.crypto()).unwrap();
    let now = T + NEW_DEVICE_COOL_OFF_SECS;
    let mut next = successor(&f, &one);
    next.removals = removal_fixture::empty_index_drops(&next, |e| e.device == f.b.id, f.p.crypto());
    next.devices.retain(|d| d.device != f.b.id);
    let signed = next
        .sign_with_reason(f.a.signer(), SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    let wire = signed.tls_serialize_detached().unwrap();
    assert!(matches!(
        v.apply(decode_exact(&wire).unwrap(), sample(now), f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let mut later = sample(now + RECOVERY_DELAY_SECS);
    later.mono_secs -= 1;
    assert!(v.contains_key(f.b.public_key(), later));
    later.mono_secs += 1;
    assert!(!v.contains_key(f.b.public_key(), later));
}

#[test]
fn tampered_reason_fails_signature_check() {
    let f = Setup::new();
    let mut n = f.next();
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, f.p.crypto());
    n.devices.retain(|d| d.device != f.b.id);
    let mut signed = n
        .sign_with_reason(f.a.signer(), SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    signed.reason = ChangeReason::Revoke;
    assert_eq!(
        f.view().apply(signed, sample(T), f.p.crypto()),
        Err(CoreError::RosterBadSignature)
    );
}

#[test]
fn unknown_reason_rejected_and_legacy_revoke_round_trips() {
    use tls_codec::Size;
    let f = Setup::new();
    let mut wire = f.g.tls_serialize_detached().unwrap();
    let offset = f.g.roster.tls_serialized_len();
    assert_eq!(wire[offset], SignerKind::Device as u8);
    let decoded: SignedRoster = decode_exact(&wire).unwrap();
    assert_eq!(decoded.reason, ChangeReason::Revoke);
    assert_eq!(decoded.tls_serialize_detached().unwrap(), wire);
    wire.insert(offset, 0xfe);
    assert_eq!(decode_exact::<SignedRoster>(&wire), Err(CoreError::Codec));
}

#[test]
fn recovery_signer_not_expired_via_this_path() {
    let f = Setup::new();
    let mut n = f.next();
    let removed = n.devices.pop().unwrap();
    n.removals =
        vec![RemovalSeal::from_index(&removed, &Default::default(), f.p.crypto()).unwrap()];
    n.recovery_signers[0].signature_key = f.c.public_key().to_vec();
    let next = n
        .sign_with_reason(f.a.signer(), SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    assert!(f.view().apply(next, sample(T), f.p.crypto()).is_err());
}

#[test]
fn removal_seal_names_wrong_device_rejected() {
    let f = Setup::new();
    let mut n = f.next();
    n.devices.retain(|d| d.device != f.b.id);
    let missing = device(n.clone(), &f.a);
    assert_eq!(
        f.view().apply(missing, sample(T), f.p.crypto()),
        Err(CoreError::Codec)
    );
    n.removals.push(RemovalSeal {
        device: f.a.id,
        signature_key: f.a.public_key().to_vec(),
        authored_root: Some([3; 32]),
        authored_count: 1,
    });
    assert_eq!(
        f.view().apply(device(n, &f.a), sample(T), f.p.crypto()),
        Err(CoreError::Codec)
    );
}

#[test]
fn late_seal_backfill_after_recovery_is_sensitive_and_accepted() {
    use gotthard_core::authorship::{AuthorDirectory, AuthorStatus};
    let f = Setup::new();
    let mut n = f.next();
    n.devices.retain(|d| d.device != f.b.id);
    let mut seal = RemovalSeal {
        device: f.b.id,
        signature_key: f.b.public_key().to_vec(),
        authored_root: None,
        authored_count: 0,
    };
    n.removals = vec![seal.clone()];
    let recovery = n.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    let c = f.p.crypto();
    let mut view = f.view();
    assert!(matches!(
        view.apply(recovery.clone(), sample(T), c),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let later = T + RECOVERY_DELAY_SECS;
    let mut next = view.effective(sample(later)).clone();
    assert_eq!(next.version, 1);
    next.version += 1;
    next.prev = recovery.hash(c).unwrap();
    use gotthard_core::authorship::{sign_object, verify_object_with_proof, AuthorRef, SignedKind};
    let author = AuthorRef {
        account: f.a.account,
        device: f.b.id,
        roster_version: 0,
    };
    let (sig, hash) =
        sign_object(SignedKind::Item, b"item", [8; 32], f.b.signer(), author, c).unwrap();
    let manifest = gotthard_core::frontier::build(&[hash], c).unwrap();
    let proof = gotthard_core::frontier::prove(&manifest, 0, c).unwrap();
    seal.authored_root = Some(manifest.root());
    seal.authored_count = 1;
    next.removals = vec![seal];
    let mut absent = next.clone();
    absent.removals[0].authored_root = None;
    absent.removals[0].authored_count = 0;
    assert_eq!(
        view.apply(device(absent, &f.a), sample(later), c),
        Err(CoreError::Codec)
    );
    let expiry = next
        .clone()
        .sign_with_reason(f.a.signer(), SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    assert_eq!(view.apply(expiry, sample(later), c), Err(CoreError::Codec));
    let late = device(next, &f.a);
    assert!(matches!(
        view.apply(late.clone(), sample(later), c),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let status = |view: &mut RosterView, t| {
        view.status(
            f.a.account,
            f.b.id,
            0,
            sample(t),
            c,
            &mut gotthard_core::VecSink::default(),
        )
    };
    assert!(matches!(
        status(&mut view, later),
        AuthorStatus::Removed { seal: None, .. }
    ));
    let check = |view: &mut RosterView, t| {
        verify_object_with_proof(
            SignedKind::Item,
            b"item",
            [8; 32],
            &sig,
            view,
            Some(&proof),
            sample(t),
            c,
            &mut gotthard_core::VecSink::default(),
        )
    };
    assert_eq!(
        check(&mut view, later),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    let mut vetoed = view.clone();
    vetoed
        .deny_pending(
            late.hash(c).unwrap(),
            f.a.signer(),
            sample(later),
            c,
            &mut gotthard_core::VecSink::default(),
        )
        .unwrap();
    assert_eq!(
        check(&mut vetoed, later + RECOVERY_DELAY_SECS),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    assert_eq!(
        check(&mut view, later + RECOVERY_DELAY_SECS)
            .unwrap()
            .object_hash,
        hash
    );
    assert!(
        matches!(status(&mut view,later+RECOVERY_DELAY_SECS),AuthorStatus::Removed{seal:Some(s),..} if s.authored_root==manifest.root())
    );
}

#[path = "support/removals.rs"]
mod removal_fixture;

#[test]
fn malformed_removal_seals_do_not_change_the_effective_roster() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut next = f.next();
    let b = next.devices.pop().unwrap();
    let sealed = RemovalSeal::from_index(&b, &Default::default(), c).unwrap();
    let unsealed = RemovalSeal::unsealed(&b);
    let mut genesis = f.g.roster.clone();
    genesis.removals.push(sealed.clone());
    assert_eq!(
        RosterView::genesis(device(genesis, &f.a), c).err(),
        Some(CoreError::Codec)
    );

    let mut wrong_count = sealed.clone();
    wrong_count.authored_count = 1;
    let mut wrong_root = sealed.clone();
    wrong_root.authored_root = Some([3; 32]);
    let mut wrong_key = sealed.clone();
    wrong_key.signature_key = f.c.public_key().to_vec();
    let mut small_order = sealed.clone();
    small_order.signature_key = vec![0; 32];
    let mut unknown = sealed.clone();
    unknown.device = f.c.id;
    let mut view = f.view();
    for removals in [
        vec![unsealed.clone()],
        vec![wrong_count],
        vec![wrong_root],
        vec![wrong_key],
        vec![small_order],
        vec![unknown],
        vec![sealed.clone(), sealed.clone()],
    ] {
        next.removals = removals;
        assert_eq!(
            view.apply(device(next.clone(), &f.a), sample(T), c),
            Err(CoreError::Codec)
        );
        assert!(view.pending().is_none());
        assert_eq!(view.effective(sample(T)).version, 0);
    }
    let mut all_dropped = f.next();
    all_dropped.removals = all_dropped
        .devices
        .iter()
        .map(RemovalSeal::unsealed)
        .collect();
    all_dropped.devices = vec![entry(&f.c)];
    all_dropped
        .removals
        .sort_by_key(|s| std::cmp::Reverse(s.device));
    assert_eq!(
        view.apply(
            all_dropped
                .sign(f.r.signer(), SignerKind::Recovery)
                .unwrap(),
            sample(T),
            c
        ),
        Err(CoreError::Codec)
    );
    let mut nonzero = unsealed;
    nonzero.authored_count = 1;
    for invalid in [sealed, nonzero] {
        next.removals = vec![invalid];
        let proposal = next
            .clone()
            .sign(f.r.signer(), SignerKind::Recovery)
            .unwrap();
        assert_eq!(view.apply(proposal, sample(T), c), Err(CoreError::Codec));
    }
}

#[test]
fn rotated_device_matches_seal_by_device_and_key_pair() {
    use gotthard_core::authorship::{AuthorDirectory, AuthorStatus};
    let f = Setup::new();
    let c = f.p.crypto();
    let old = entry(&f.b);
    let mut replacement = old.clone();
    replacement.signature_key = f.c.public_key().to_vec();
    let seal = |e: &RosterEntry, root| RemovalSeal {
        authored_count: 1,
        authored_root: Some(root),
        ..RemovalSeal::unsealed(e)
    };
    let mut rotation = key_swap(&f.g, &f, &f.b).roster;
    rotation.removals = vec![seal(&old, [1; 32])];
    let rotation = device(rotation, &f.b);
    let mut last = successor(&f, &rotation);
    last.devices.retain(|e| e.device != old.device);
    last.removals = vec![seal(&replacement, [2; 32])];
    let removals = last.removals.clone();
    let last = device(last, &f.a);
    let chain = [f.g.clone(), rotation, last.clone()];
    let mut view = RosterView::from_history(&chain, sample(T), c).unwrap();
    for (version, entry, root) in [(0, old, [1; 32]), (1, replacement, [2; 32])] {
        assert!(
            matches!(view.status(f.a.account,entry.device,version,sample(T),c,&mut gotthard_core::VecSink::default()),
            AuthorStatus::Removed { pk, seal:Some(seal) } if pk == entry.signature_key && seal.authored_root == root)
        );
    }
    let mut edit = successor(&f, &last);
    edit.removals = removals;
    edit.removals[0].authored_root = Some([4; 32]);
    assert_eq!(
        view.apply(device(edit, &f.a), sample(T), c),
        Err(CoreError::Codec)
    );
}

#[test]
fn removal_wire_rejects_invalid_key_lengths_optional_tags_and_excess_entries() {
    let f = Setup::new();
    let entry = &f.g.roster.devices[0];
    let wire = RemovalSeal::unsealed(entry)
        .tls_serialize_detached()
        .unwrap();
    let mut bad_tag = wire.clone();
    bad_tag[16 + 1 + 32] = 2;
    let mut bad_key = wire.clone();
    bad_key[16] = 31;
    let mut trailing = wire.clone();
    trailing.push(0);
    for bytes in [bad_tag, bad_key, trailing] {
        assert!(decode_exact::<RemovalSeal>(&bytes).is_err());
    }
    let mut oversized = f.next();
    oversized.removals =
        vec![RemovalSeal::unsealed(entry); gotthard_core::MAX_DEVICES_PER_ACCOUNT + 1];
    assert!(decode_exact::<DeviceRoster>(&oversized.tls_serialize_detached().unwrap()).is_err());
}

/// A phone-signed roster that keeps the laptop's ID and `added_at` but lists the thief's key.
fn key_swap(parent: &SignedRoster, f: &Setup, signer: &Device) -> SignedRoster {
    let mut n = successor(f, parent);
    let laptop = n.devices.iter_mut().find(|d| d.device == f.b.id).unwrap();
    laptop.signature_key = f.c.public_key().to_vec();
    device(n, signer)
}

fn with_tablet(f: &Setup) -> (Device, SignedRoster) {
    let tablet = Device::generate(&f.p, f.a.account).unwrap();
    let mut n = f.next();
    n.devices.push(entry(&tablet));
    (tablet, device(n, &f.a))
}

#[test]
fn key_swap_by_other_device_refused() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (_, parent) = with_tablet(&f);
    let mut view = f.view();
    view.apply(parent.clone(), sample(T), c).unwrap();
    let now = sample(T + 2 * NEW_DEVICE_COOL_OFF_SECS);
    assert_eq!(
        view.apply(key_swap(&parent, &f, &f.a), now, c),
        Err(CoreError::DeviceIdReused)
    );
    assert_eq!(view.effective(now), &parent.roster);
    // The laptop itself may rotate to the same key.
    assert_eq!(
        view.apply(key_swap(&parent, &f, &f.b), now, c),
        Ok(RosterChange::Applied)
    );
    assert!(view.contains_key(f.c.public_key(), now));
}

#[test]
fn a_device_cannot_rotate_itself_and_another_device_together() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut n = key_swap(&f.g, &f, &f.a).roster;
    let replacement = Device::generate(&f.p, f.a.account).unwrap();
    n.devices[0].signature_key = replacement.public_key().to_vec();
    assert_eq!(
        f.view().apply(device(n, &f.a), sample(T), c),
        Err(CoreError::DeviceIdReused)
    );
}

#[test]
fn key_swap_with_two_devices_never_becomes_pending() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut view = f.view();
    assert_eq!(
        view.apply(key_swap(&f.g, &f, &f.a), sample(T), c),
        Err(CoreError::DeviceIdReused)
    );
    assert!(view.pending().is_none());
    let later = sample(T + RECOVERY_DELAY_SECS);
    assert_eq!(view.effective(later), &f.g.roster);
}

#[test]
fn key_swap_leaves_a_pending_proposal_in_place() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (_, parent) = with_tablet(&f);
    let mut view = f.view();
    view.apply(parent.clone(), sample(T), c).unwrap();
    let now = sample(T + 2 * NEW_DEVICE_COOL_OFF_SECS);
    let mut n = successor(&f, &parent);
    n.devices[0].added_at += 1;
    let recovery = n.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    assert!(matches!(
        view.apply(recovery.clone(), now, c),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    assert_eq!(
        view.apply(key_swap(&parent, &f, &f.a), now, c),
        Err(CoreError::DeviceIdReused)
    );
    assert_eq!(view.pending().map(|(p, _)| p), Some(&recovery));
}

fn replace_once(state: &[u8], from: &SignedRoster, to: &SignedRoster) -> Vec<u8> {
    let [from, to] = [from, to].map(|r| r.tls_serialize_detached().unwrap());
    assert_eq!(from.len(), to.len());
    let at: Vec<_> = state
        .windows(from.len())
        .enumerate()
        .filter_map(|(i, w)| (w == from).then_some(i))
        .collect();
    assert_eq!(at.len(), 1);
    let mut out = state.to_vec();
    out[at[0]..at[0] + to.len()].copy_from_slice(&to);
    out
}

#[test]
fn key_swap_is_refused_on_replay_and_restart() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (_, parent) = with_tablet(&f);
    let honest = key_swap(&parent, &f, &f.b);
    let swapped = key_swap(&parent, &f, &f.a);
    let chain = |tip: &SignedRoster| [f.g.clone(), parent.clone(), tip.clone()];
    assert!(RosterView::from_history(&chain(&honest), sample(T), c).is_ok());
    assert_eq!(
        RosterView::from_history(&chain(&swapped), sample(T), c).err(),
        Some(CoreError::DeviceIdReused)
    );

    // Same encoded state, with only the signed roster replaced.
    let state = RosterView::from_history(&chain(&honest), sample(T), c)
        .unwrap()
        .encode_state()
        .unwrap();
    assert!(RosterView::decode_state(&state, c).is_ok());
    assert_eq!(
        RosterView::decode_state(&replace_once(&state, &honest, &swapped), c).err(),
        Some(CoreError::DeviceIdReused)
    );
}

#[test]
fn pending_key_swap_is_refused_on_restart() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut view = f.view();
    let mut n = f.next();
    n.recovery_seal_key = vec![3; 1216];
    let sensitive = device(n, &f.a);
    assert!(matches!(
        view.apply(sensitive.clone(), sample(T), c),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let state = view.encode_state().unwrap();
    assert!(RosterView::decode_state(&state, c).is_ok());
    let swapped = key_swap(&f.g, &f, &f.a);
    assert_eq!(
        RosterView::decode_state(&replace_once(&state, &sensitive, &swapped), c).err(),
        Some(CoreError::DeviceIdReused)
    );
}

const DAY: u64 = NEW_DEVICE_COOL_OFF_SECS;

/// Phone (`a`) and laptop (`b`) are established at `T + 2 * DAY`, when the phone adds X (`c`).
fn x_added(f: &Setup) -> (RosterView, SignedRoster, u64) {
    let at = T + 2 * DAY;
    let mut view = f.view();
    view.effective(sample(T));
    let added = device(f.add(), &f.a);
    assert_eq!(
        view.apply(added.clone(), sample(at), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    (view, added, at)
}

fn removal(f: &Setup, parent: &SignedRoster, target: &Device, signer: &Device) -> SignedRoster {
    let mut n = successor(f, parent);
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == target.id, f.p.crypto());
    n.devices.retain(|d| d.device != target.id);
    device(n, signer)
}

fn assert_pending(view: &mut RosterView, next: &SignedRoster, at: u64, f: &Setup) {
    assert_eq!(
        view.apply(next.clone(), sample(at), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: at + RECOVERY_DELAY_SECS
        })
    );
}

#[test]
fn device_in_cool_off_cannot_remove_a_peer_at_once() {
    let f = Setup::new();
    let (view, added, at) = x_added(&f);
    let next = removal(&f, &added, &f.b, &f.c);
    for delay in [1, DAY - 1] {
        let mut view = view.clone();
        assert_pending(&mut view, &next, at + delay, &f);
        let veto = PendingVetoMessage {
            veto: PendingVeto::sign(next.hash(f.p.crypto()).unwrap(), &f.b).unwrap(),
            proposal: next.clone(),
        };
        view.apply_pending_veto(
            &veto,
            sample(at + delay + 1),
            f.p.crypto(),
            &mut gotthard_core::VecSink::default(),
        )
        .unwrap();
        assert!(view.pending().is_none());
        let later = sample(at + delay + RECOVERY_DELAY_SECS);
        assert!(view.contains_key(f.b.public_key(), later));
    }
    // The stated limit: after X's own cool-off the removal is ordinary again.
    assert_eq!(
        view.clone().apply(next, sample(at + DAY), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    // An established device may still remove X at once.
    assert_eq!(
        view.clone().apply(
            removal(&f, &added, &f.c, &f.b),
            sample(at + 1),
            f.p.crypto()
        ),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn device_in_cool_off_may_remove_only_itself_at_once() {
    let f = Setup::new();
    let (mut view, added, at) = x_added(&f);
    let mut both = removal(&f, &added, &f.c, &f.c).roster;
    both.removals =
        removal_fixture::empty_index_drops(&added.roster, |e| e.device != f.a.id, f.p.crypto());
    both.devices.retain(|d| d.device == f.a.id);
    assert_pending(&mut view.clone(), &device(both, &f.c), at + 1, &f);
    assert_eq!(
        view.apply(
            removal(&f, &added, &f.c, &f.c),
            sample(at + 1),
            f.p.crypto()
        ),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn chained_new_device_starts_its_own_cool_off() {
    let f = Setup::new();
    let (mut view, added, at) = x_added(&f);
    let y = Device::generate(&f.p, f.a.account).unwrap();
    let mut n = successor(&f, &added);
    n.devices.push(entry(&y));
    let chained = device(n, &f.c);
    view.apply(chained.clone(), sample(at + DAY - 1), f.p.crypto())
        .unwrap();
    // X is established by now. Y isn't.
    let next = removal(&f, &chained, &f.b, &y);
    assert_pending(&mut view, &next, at + DAY, &f);
}

#[test]
fn rotation_restarts_the_signers_cool_off() {
    let f = Setup::new();
    let (view, added, at) = x_added(&f);
    let fresh = Device::generate(&f.p, f.a.account).unwrap();
    let rotate = |mut n: DeviceRoster| {
        n.devices
            .iter_mut()
            .find(|d| d.device == f.c.id)
            .unwrap()
            .signature_key = fresh.public_key().to_vec();
        device(n, &f.c)
    };
    // Rotating and removing in one roster doesn't escape the timer.
    let both = rotate(removal(&f, &added, &f.b, &f.c).roster);
    assert_pending(&mut view.clone(), &both, at + 1, &f);
    // Rotating first starts it again.
    let mut view = view;
    let rotated = rotate(successor(&f, &added));
    view.apply(rotated.clone(), sample(at + DAY - 1), f.p.crypto())
        .unwrap();
    let next = removal(&f, &rotated, &f.b, &fresh);
    assert_pending(&mut view.clone(), &next, at + DAY, &f);
    assert_eq!(
        view.apply(next, sample(at + 2 * DAY - 1), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn signer_cool_off_survives_a_restart() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (view, added, at) = x_added(&f);
    let restart = |v: &RosterView| RosterView::decode_state(&v.encode_state().unwrap(), c).unwrap();
    let mut view = restart(&view);
    let next = removal(&f, &added, &f.b, &f.c);
    assert_pending(&mut view, &next, at + DAY - 1, &f);
    // The stored proposal is still a valid pending one, with its first deadline.
    let mut view = restart(&view);
    assert_eq!(
        view.pending(),
        Some((&next, at + DAY - 1 + RECOVERY_DELAY_SECS))
    );
    let before = sample(at + DAY - 2 + RECOVERY_DELAY_SECS);
    assert!(view.contains_key(f.b.public_key(), before));
    let due = sample(at + DAY - 1 + RECOVERY_DELAY_SECS);
    assert!(!view.contains_key(f.b.public_key(), due));
}

#[test]
fn late_joiner_delays_removals_until_the_signer_is_old_enough_locally() {
    let f = Setup::new();
    let (_, added, at) = x_added(&f);
    let joined = at + 10 * DAY;
    let chain = [f.g.clone(), added.clone()];
    let view = RosterView::from_history(&chain, sample(joined), f.p.crypto()).unwrap();
    // Every device looks new to the joiner, so even an old device's removal waits here.
    for signer in [&f.a, &f.c] {
        let next = removal(&f, &added, &f.b, signer);
        assert_pending(&mut view.clone(), &next, joined + DAY - 1, &f);
        assert_eq!(
            view.clone().apply(next, sample(joined + DAY), f.p.crypto()),
            Ok(RosterChange::Applied)
        );
    }
}

#[test]
fn first_device_removal_on_day_one_is_delayed() {
    let f = Setup::new();
    let added = device(f.add(), &f.a);
    let mut view = f.view();
    assert_pending(&mut view.clone(), &removal(&f, &f.g, &f.b, &f.a), T + 1, &f);
    view.apply(added.clone(), sample(T), f.p.crypto()).unwrap();
    assert_pending(&mut view, &removal(&f, &added, &f.b, &f.a), T + 1, &f);
}

#[test]
fn recovered_device_waits_before_it_removes_a_kept_device() {
    let f = Setup::new();
    let mut view = f.view();
    let recovery = f.recovery();
    view.apply(recovery.clone(), sample(T), f.p.crypto())
        .unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    assert_eq!(view.effective(sample(at)).version, 1);
    let next = removal(&f, &recovery, &f.b, &f.c);
    assert_pending(&mut view, &next, at + 1, &f);
}

/// The stated price of the signer's cool-off: a device that was offline sees a new signer as
/// young and falls behind, and in that time it can follow a rival signed by the removed device.
#[test]
fn device_that_was_offline_falls_behind_a_removal_by_a_new_device() {
    let f = Setup::new();
    let c = f.p.crypto();
    // Phone (a), old laptop (b) and tablet are established. The tablet then goes offline.
    let (tablet, with_tablet) = with_tablet(&f);
    let mut online = f.view();
    online.apply(with_tablet.clone(), sample(T), c).unwrap();
    online.effective(sample(T + 2 * DAY));
    let mut offline = online.clone();
    // Day 5: a new laptop (c) is added. Day 7: it removes the old one.
    let mut n = successor(&f, &with_tablet);
    n.devices.push(entry(&f.c));
    let added = device(n, &f.a);
    let true_next = removal(&f, &added, &f.b, &f.c);
    let (day5, day7) = (T + 5 * DAY, T + 7 * DAY);
    online.apply(added.clone(), sample(day5), c).unwrap();
    assert_eq!(
        online.apply(true_next.clone(), sample(day7), c),
        Ok(RosterChange::Applied)
    );

    // The tablet comes back and receives both at once.
    offline.apply(added.clone(), sample(day7), c).unwrap();
    // A removal signed by a long-standing device applies at once here too.
    assert_eq!(
        offline
            .clone()
            .apply(removal(&f, &added, &f.b, &f.a), sample(day7), c),
        Ok(RosterChange::Applied)
    );
    assert_pending(&mut offline, &true_next, day7, &f);
    let mut waiting = offline.clone();
    let mut later = successor(&f, &true_next);
    later.devices[0].added_at += 1;
    assert_eq!(
        waiting.apply(device(later, &tablet), sample(day7 + DAY), c),
        Err(CoreError::RosterChainMissing)
    );
    assert_eq!(
        waiting.effective(sample(day7 + RECOVERY_DELAY_SECS)),
        &true_next.roster
    );

    // Until then a rival signed by the removed laptop wins here and the true one is refused.
    let mut n = successor(&f, &added);
    let thief = Device::generate(&f.p, f.a.account).unwrap();
    n.devices.push(entry(&thief));
    let rival = device(n, &f.b);
    assert_eq!(
        offline.apply(rival, sample(day7 + 1), c),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert_eq!(
        offline.apply(true_next, sample(day7 + 2), c),
        Err(CoreError::RosterFork)
    );
}

/// The stated limit of a veto: it holds only while the removal would still wait here.
#[test]
fn vetoed_removal_installs_once_its_signer_is_established() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (mut view, added, at) = x_added(&f);
    let next = removal(&f, &added, &f.b, &f.c);
    assert_pending(&mut view, &next, at + 1, &f);
    let veto = PendingVetoMessage {
        veto: PendingVeto::sign(next.hash(c).unwrap(), &f.b).unwrap(),
        proposal: next.clone(),
    };
    let mut sink = gotthard_core::VecSink::default();
    view.apply_pending_veto(&veto, sample(at + 2), c, &mut sink)
        .unwrap();
    assert_eq!(
        view.clone().apply(next.clone(), sample(at + DAY - 1), c),
        Err(CoreError::PendingVetoed)
    );
    assert_eq!(
        view.clone().apply(next.clone(), sample(at + DAY), c),
        Ok(RosterChange::AppliedDespiteVeto)
    );
    // Removing X in time is what settles it.
    assert_eq!(
        view.apply(removal(&f, &added, &f.c, &f.b), sample(at + 3), c),
        Ok(RosterChange::Applied)
    );
    assert_eq!(
        view.apply(next, sample(at + DAY), c),
        Err(CoreError::RosterFork)
    );
}

/// `b` is out of the effective chain, removed by `a`.
fn without_b(f: &Setup) -> Vec<SignedRoster> {
    vec![f.g.clone(), removal(f, &f.g, &f.b, &f.a)]
}

fn with_entry(f: &Setup, parent: &SignedRoster, id: DeviceId, key: &Device) -> DeviceRoster {
    let mut n = successor(f, parent);
    n.devices.push(RosterEntry {
        device: id,
        ..entry(key)
    });
    n
}

#[test]
fn removed_device_id_never_returns_whoever_signs() {
    let mut f = Setup::with_tenant_recovery();
    let tenant = Device::generate(&f.p, f.a.account).unwrap();
    let mut genesis = f.g.roster.clone();
    genesis.recovery_signers[1].signature_key = tenant.public_key().to_vec();
    f.g = device(genesis, &f.a);
    let c = f.p.crypto();
    let mut chain = without_b(&f);
    // The same holds right after the removal and one version later.
    for _ in 0..2 {
        let tip = chain.last().unwrap().clone();
        for key in [&f.b, &f.c] {
            for (signer, kind) in [
                (&f.a, SignerKind::Device),
                (&f.r, SignerKind::Recovery),
                (&tenant, SignerKind::Recovery),
            ] {
                let returning = with_entry(&f, &tip, f.b.id, key)
                    .sign(signer.signer(), kind)
                    .unwrap();
                let mut view = RosterView::from_history(&chain, sample(T), c).unwrap();
                assert_eq!(
                    view.apply(returning, sample(T), c),
                    Err(CoreError::DeviceIdReused)
                );
                assert!(view.pending().is_none());
                assert_eq!(view.effective(sample(T)), &tip.roster);
                // The same device under a new ID is fine.
                let fresh = with_entry(&f, &tip, f.c.id, key)
                    .sign(signer.signer(), kind)
                    .unwrap();
                assert!(view.apply(fresh, sample(T), c).is_ok());
            }
        }
        chain.push(device(successor(&f, &tip), &f.a));
    }
}

#[test]
fn chain_that_reuses_a_device_id_is_refused_on_replay_and_restart() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut honest = without_b(&f);
    let reused = device(with_entry(&f, &honest[1], f.b.id, &f.c), &f.a);
    honest.push(device(with_entry(&f, &honest[1], f.c.id, &f.c), &f.a));
    let mut bad = honest.clone();
    bad[2] = reused.clone();
    assert!(RosterView::from_history(&honest, sample(T), c).is_ok());
    assert_eq!(
        RosterView::from_history(&bad, sample(T), c).err(),
        Some(CoreError::DeviceIdReused)
    );
    // Same encoded state, with only the signed roster replaced.
    let state = RosterView::from_history(&honest, sample(T), c)
        .unwrap()
        .encode_state()
        .unwrap();
    assert!(RosterView::decode_state(&state, c).is_ok());
    assert!(matches!(
        RosterView::decode_state(&replace_once(&state, &honest[2], &reused), c),
        Err(CoreError::DeviceIdReused)
    ));
}

#[test]
fn pending_change_that_reuses_a_device_id_is_refused_on_restart() {
    let f = Setup::new();
    let c = f.p.crypto();
    let chain = without_b(&f);
    let signed = |id| {
        with_entry(&f, &chain[1], id, &f.c)
            .sign(f.r.signer(), SignerKind::Recovery)
            .unwrap()
    };
    let mut view = RosterView::from_history(&chain, sample(T), c).unwrap();
    let honest = signed(f.c.id);
    assert_pending(&mut view, &honest, T, &f);
    let state = view.encode_state().unwrap();
    assert!(RosterView::decode_state(&state, c).is_ok());
    assert!(matches!(
        RosterView::decode_state(&replace_once(&state, &honest, &signed(f.b.id)), c),
        Err(CoreError::DeviceIdReused)
    ));
}

#[test]
fn undone_removal_leaves_the_device_listed_under_its_id() {
    let f = Setup::new();
    let c = f.p.crypto();
    let (mut view, added, at) = x_added(&f);
    let next = removal(&f, &added, &f.b, &f.c);
    assert_pending(&mut view, &next, at + 1, &f);
    let hash = next.hash(c).unwrap();
    let mut sink = gotthard_core::VecSink::default();
    view.deny_pending(hash, f.b.signer(), sample(at + 2), c, &mut sink)
        .unwrap();
    let later = sample(at + 2 + RECOVERY_DELAY_SECS);
    assert_eq!(view.effective(later), &added.roster);
    // The chain goes on with `b` in it.
    let onward = device(successor(&f, &added), &f.b);
    assert_eq!(
        view.apply(onward.clone(), later, c),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.effective(later), &onward.roster);
}

#[test]
fn id_from_a_stopped_addition_is_not_used_up() {
    let f = Setup::new();
    let c = f.p.crypto();
    let mut view = f.view();
    let recovery = f.recovery();
    assert_pending(&mut view, &recovery, T, &f);
    let mut sink = gotthard_core::VecSink::default();
    let hash = recovery.hash(c).unwrap();
    view.deny_pending(hash, f.a.signer(), sample(T + 1), c, &mut sink)
        .unwrap();
    assert_eq!(
        view.apply(device(f.add(), &f.a), sample(T + 2), c),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn rotated_device_id_cannot_return_after_its_removal() {
    let f = Setup::new();
    let c = f.p.crypto();
    let rotated = key_swap(&f.g, &f, &f.b);
    let mut n = successor(&f, &rotated);
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, c);
    n.devices.retain(|d| d.device != f.b.id);
    let removed = device(n, &f.a);
    let chain = [f.g.clone(), rotated, removed.clone()];
    let mut view = RosterView::from_history(&chain, sample(T), c).unwrap();
    for key in [&f.b, &f.c] {
        assert_eq!(
            view.apply(
                device(with_entry(&f, &removed, f.b.id, key), &f.a),
                sample(T),
                c
            ),
            Err(CoreError::DeviceIdReused)
        );
    }
}
