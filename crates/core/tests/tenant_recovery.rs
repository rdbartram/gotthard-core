//! GOT-42 T10: G4 part 1, immediate account access for business admin recovery
//! (spec/02 "Tenant-signed rosters", spec/03 "Business recovery policy").
use gotthard_core::{
    device::Device,
    events::{SecurityEvent, VecSink},
    recovery::{complete_recovery, observe_tenant_recovery, start_tenant_recovery},
    roster::*,
    AccountId, CoreError, SpaceId, PROTOCOL_VERSION,
};
use gotthard_testkit::sample;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const T: u64 = 100_000;

fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    }
}

fn policy(account_access: TenantAccountAccess) -> TenantRecoveryPolicy {
    TenantRecoveryPolicy {
        admin_set_version: 0,
        admin_set_hash: [0; 32],
        account_access,
        history: TenantHistoryRelease::AfterDelay,
    }
}

struct Setup {
    p: Provider,
    a: Device,
    b: Device,
    /// The person's replacement device D'.
    fresh: Device,
    /// The user recovery-code key.
    user: Device,
    /// The tenant recovery key held by the admin device.
    tenant: Device,
    g: SignedRoster,
}

impl Setup {
    fn new(access: TenantAccountAccess) -> Self {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = || Device::generate(&p, account).unwrap();
        let (a, b, fresh, user, tenant) = (make(), make(), make(), make(), make());
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: vec![entry(&a), entry(&b)],
            recovery_signers: vec![
                RecoverySigner {
                    kind: RecoverySignerKind::UserRecovery,
                    signature_key: user.public_key().to_vec(),
                    threshold: 1,
                    tenant_policy: None,
                },
                RecoverySigner {
                    kind: RecoverySignerKind::TenantRecovery,
                    signature_key: tenant.public_key().to_vec(),
                    threshold: 1,
                    tenant_policy: Some(policy(access)),
                },
            ],
            recovery_seal_key: vec![1; 1216],
            tenant_seal_key: Some(vec![2; 1216]),
            recovery_mode: Default::default(),
            removals: Vec::new(),
        }
        .sign(a.signer(), SignerKind::Device)
        .unwrap();
        Self {
            p,
            a,
            b,
            fresh,
            user,
            tenant,
            g,
        }
    }

    fn view(&self) -> RosterView {
        let mut v = RosterView::genesis(self.g.clone(), self.p.crypto()).unwrap();
        v.effective(sample(T));
        v
    }

    /// Roster n+1 for the recovery: only D', all recovery signers and seals kept.
    fn replacement(&self, parent: &SignedRoster) -> DeviceRoster {
        let mut n = parent.roster.clone();
        n.version += 1;
        n.prev = parent.hash(self.p.crypto()).unwrap();
        n.devices = vec![entry(&self.fresh)];
        n.removals = unsealed_removals(&parent.roster, &n);
        n
    }

    fn tenant_signed(&self, parent: &SignedRoster) -> SignedRoster {
        self.replacement(parent)
            .sign(self.tenant.signer(), SignerKind::Recovery)
            .unwrap()
    }

    fn code_signed(&self, parent: &SignedRoster) -> SignedRoster {
        self.replacement(parent)
            .sign(self.user.signer(), SignerKind::Recovery)
            .unwrap()
    }

    /// Device-signed n+1 setting the tenant policy's account access.
    fn flip(&self, parent: &SignedRoster, access: TenantAccountAccess) -> SignedRoster {
        let mut n = parent.roster.clone();
        n.version += 1;
        n.prev = parent.hash(self.p.crypto()).unwrap();
        for r in &mut n.recovery_signers {
            if r.kind == RecoverySignerKind::TenantRecovery {
                r.tenant_policy = Some(policy(access));
            }
        }
        n.sign(self.a.signer(), SignerKind::Device).unwrap()
    }
}

#[test]
fn tenant_signed_roster_applies_immediately_when_policy_immediate() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut view = f.view();
    let next = f.tenant_signed(&f.g);
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(next.clone(), sample(T + 1), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.pending(), None);
    assert!(view.contains_key(f.fresh.public_key(), sample(T + 1)));
    assert!(!view.contains_key(f.a.public_key(), sample(T + 1)));
    assert!(sink.0.contains(&SecurityEvent::TenantRecoveryApplied {
        account: f.a.account,
        admin_approvals: 0,
    }));

    // A device-signed cancel at the same version cannot undo it.
    let mut cancel = f.g.roster.clone();
    cancel.version = 1;
    cancel.prev = f.g.hash(f.p.crypto()).unwrap();
    cancel.devices.pop();
    let cancel = cancel.sign(f.a.signer(), SignerKind::Device).unwrap();
    assert_eq!(
        view.apply(cancel, sample(T + 2), f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    assert_eq!(view.history().last(), Some(&next));

    // Only a later ordinary update by a current device replaces it.
    let mut later = next.roster.clone();
    later.version = 2;
    later.prev = next.hash(f.p.crypto()).unwrap();
    let added = Device::generate(&f.p, f.a.account).unwrap();
    later.devices.push(entry(&added));
    later.removals = Vec::new();
    let later = later.sign(f.fresh.signer(), SignerKind::Device).unwrap();
    assert_eq!(
        view.apply(later, sample(T + 3), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
}

#[test]
fn tenant_signed_roster_delayed_when_policy_delayed() {
    let f = Setup::new(TenantAccountAccess::Delayed);
    let mut view = f.view();
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(
            f.tenant_signed(&f.g),
            sample(T + 1),
            f.p.crypto(),
            &mut sink
        ),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 1 + RECOVERY_DELAY_SECS
        })
    );
    assert!(!sink
        .0
        .iter()
        .any(|e| matches!(e, SecurityEvent::TenantRecoveryApplied { .. })));
    assert!(!view.contains_key(f.fresh.public_key(), sample(T + 2)));
}

#[test]
fn user_code_roster_still_delayed() {
    // The tenant policy is immediate, but it governs only the tenant key.
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut view = f.view();
    assert_eq!(
        view.apply(f.code_signed(&f.g), sample(T + 1), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 1 + RECOVERY_DELAY_SECS
        })
    );
    assert!(!view.contains_key(f.fresh.public_key(), sample(T + 2)));
}

#[test]
fn tenant_immediate_supersedes_pending_user_recovery() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut view = f.view();
    view.apply(f.code_signed(&f.g), sample(T + 1), f.p.crypto())
        .unwrap();
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(
            f.tenant_signed(&f.g),
            sample(T + 2),
            f.p.crypto(),
            &mut sink
        ),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.pending(), None);
    assert!(sink.0.contains(&SecurityEvent::RecoveryCancelled {
        account: f.a.account
    }));
    assert!(sink.0.contains(&SecurityEvent::TenantRecoveryApplied {
        account: f.a.account,
        admin_approvals: 0,
    }));
}

#[test]
fn tenant_immediate_blocked_by_device_veto_of_any_recovery() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut view = f.view();
    // A surviving device vetoes a code recovery under this parent.
    let code = f.code_signed(&f.g);
    view.apply(code.clone(), sample(T + 1), f.p.crypto())
        .unwrap();
    view.deny_pending(
        code.hash(f.p.crypto()).unwrap(),
        f.b.signer(),
        sample(T + 1),
        f.p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    assert_eq!(
        view.apply(f.tenant_signed(&f.g), sample(T + 2), f.p.crypto()),
        Err(CoreError::RecoveryRateLimited)
    );
    assert!(!view.contains_key(f.fresh.public_key(), sample(T + 2)));
}

#[test]
fn tenant_roster_changing_signers_or_seals_stays_delayed() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut n = f.replacement(&f.g);
    n.recovery_seal_key = vec![3; 1216];
    let next = n.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    assert!(matches!(
        f.view().apply(next, sample(T + 1), f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    let mut n = f.replacement(&f.g);
    n.recovery_signers[1].tenant_policy = Some(policy(TenantAccountAccess::Delayed));
    let next = n.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    assert!(matches!(
        f.view().apply(next, sample(T + 1), f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    // Reordering the signers alone also falls back to the delayed path (ordered comparison).
    let mut n = f.replacement(&f.g);
    n.recovery_signers.reverse();
    let next = n.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    assert!(matches!(
        f.view().apply(next, sample(T + 1), f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
}

#[test]
fn tenant_policy_change_is_sensitive() {
    for (from, to) in [
        (TenantAccountAccess::Delayed, TenantAccountAccess::Immediate),
        (TenantAccountAccess::Immediate, TenantAccountAccess::Delayed),
    ] {
        let f = Setup::new(from);
        let mut view = f.view();
        let mut sink = VecSink::default();
        // Both devices are established peers, so only the policy change can delay this.
        let later = sample(T + NEW_DEVICE_COOL_OFF_SECS + 1);
        view.effective(later);
        assert_eq!(
            view.apply_with_events(f.flip(&f.g, to), later, f.p.crypto(), &mut sink),
            Ok(RosterChange::PendingRecovery {
                effective_at: later.wall_secs + RECOVERY_DELAY_SECS
            })
        );
        assert!(sink
            .0
            .iter()
            .any(|e| matches!(e, SecurityEvent::DeviceChangePending { .. })));
    }
}

#[test]
fn stolen_device_cannot_flip_policy_within_delay() {
    let f = Setup::new(TenantAccountAccess::Delayed);
    let mut view = f.view();
    let later = sample(T + NEW_DEVICE_COOL_OFF_SECS + 1);
    // A thief with device A flips the tenant to immediate.
    let flip = f.flip(&f.g, TenantAccountAccess::Immediate);
    assert!(matches!(
        view.apply(flip.clone(), later, f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    // While the flip is pending, the effective policy is still delayed: a
    // tenant-signed roster cannot apply at once (it competes as a delayed change).
    assert_eq!(
        view.apply(f.tenant_signed(&f.g), later, f.p.crypto()),
        Err(CoreError::RosterFork)
    );
    let tenant_entry = view
        .effective(later)
        .recovery_signers
        .iter()
        .find(|r| r.kind == RecoverySignerKind::TenantRecovery)
        .unwrap()
        .clone();
    assert_eq!(
        tenant_entry.tenant_policy,
        Some(policy(TenantAccountAccess::Delayed))
    );
    // Device B vetoes the flip, so it never takes effect.
    view.deny_pending(
        flip.hash(f.p.crypto()).unwrap(),
        f.b.signer(),
        later,
        f.p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let much_later = sample(later.wall_secs + RECOVERY_DELAY_SECS + 1);
    assert_eq!(view.effective(much_later).version, 0);
}

#[test]
fn tenant_policy_must_match_signer_kind() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let crypto = f.p.crypto();
    // A user recovery signer with a policy, or a tenant signer without one, is invalid.
    let mut bad = f.g.roster.clone();
    bad.recovery_signers[0].tenant_policy = Some(policy(TenantAccountAccess::Immediate));
    let bad = bad.sign(f.a.signer(), SignerKind::Device).unwrap();
    assert!(matches!(
        RosterView::genesis(bad, crypto),
        Err(CoreError::Codec)
    ));
    let mut bad = f.g.roster.clone();
    bad.recovery_signers[1].tenant_policy = None;
    let bad = bad.sign(f.a.signer(), SignerKind::Device).unwrap();
    assert!(matches!(
        RosterView::genesis(bad, crypto),
        Err(CoreError::Codec)
    ));
}

#[test]
fn admin_flow_builds_and_observes_tenant_recovery() {
    for (access, immediate) in [
        (TenantAccountAccess::Immediate, true),
        (TenantAccountAccess::Delayed, false),
    ] {
        let f = Setup::new(access);
        let chain = vec![f.g.clone()];
        let proposal =
            start_tenant_recovery(&f.p, f.tenant.signer(), &chain, &f.fresh, sample(T + 1))
                .unwrap();
        assert_eq!(
            proposal.roster.recovery_signers,
            f.g.roster.recovery_signers
        );
        assert_eq!(
            proposal.roster.devices,
            vec![RosterEntry {
                device: f.fresh.id,
                signature_key: f.fresh.public_key().to_vec(),
                added_at: T + 1,
            }]
        );
        // T6: the builder seals each dropped device, unsealed and sorted.
        assert_eq!(
            proposal.roster.removals,
            unsealed_removals(&f.g.roster, &proposal.roster)
        );
        assert!(!proposal.roster.removals.is_empty());
        let mut sink = VecSink::default();
        let view = observe_tenant_recovery(
            &chain,
            proposal.clone(),
            sample(T + 1),
            f.p.crypto(),
            &mut sink,
        )
        .unwrap();
        assert_eq!(view.pending().is_none(), immediate);
        assert_eq!(
            sink.0
                .iter()
                .any(|e| matches!(e, SecurityEvent::TenantRecoveryApplied { .. })),
            immediate
        );
        // The user recovery key is not the tenant key.
        assert_eq!(
            start_tenant_recovery(&f.p, f.user.signer(), &chain, &f.fresh, sample(T + 1)),
            Err(CoreError::RosterUnauthorisedSigner)
        );
        assert!(matches!(
            observe_tenant_recovery(
                &chain,
                f.code_signed(&f.g),
                sample(T + 1),
                f.p.crypto(),
                &mut VecSink::default()
            ),
            Err(CoreError::RosterUnauthorisedSigner)
        ));
    }
}

/// A thief's laptop publishes its own next version while an admin recovers the person. The new
/// phone can't tell which came first, so it stops, also when the recovery applied at once.
#[test]
fn a_valid_rival_in_the_log_stops_admin_recovery() {
    for access in [TenantAccountAccess::Immediate, TenantAccountAccess::Delayed] {
        let f = Setup::new(access);
        let crypto = f.p.crypto();
        let chain = [f.g.clone()];
        let now = sample(T + 1);
        let done = sample(T + 1 + RECOVERY_DELAY_SECS);
        let proposal =
            start_tenant_recovery(&f.p, f.tenant.signer(), &chain, &f.fresh, now).unwrap();
        let mut rival = f.g.roster.clone();
        rival.version = 1;
        rival.prev = f.g.hash(crypto).unwrap();
        let added = Device::generate(&f.p, f.a.account).unwrap();
        rival.devices.push(entry(&added));
        let rival = rival.sign(f.a.signer(), SignerKind::Device).unwrap();
        let complete = |updates: &[SignedRoster]| {
            let sink = &mut VecSink::default();
            let mut view =
                observe_tenant_recovery(&chain, proposal.clone(), now, crypto, sink).unwrap();
            let group = f.a.account;
            let got = complete_recovery(
                &f.p,
                &f.fresh,
                &mut view,
                updates,
                &[],
                SpaceId(group.0),
                0,
                done,
            );
            got.map(|_| ()).unwrap_err()
        };
        // Without a rival the log check passes, and only the missing GroupInfo stops it here.
        assert_eq!(complete(std::slice::from_ref(&proposal)), CoreError::Codec);
        for log in [[&proposal, &rival], [&rival, &proposal]] {
            let log = log.map(Clone::clone);
            assert_eq!(complete(&log), CoreError::RosterFork, "{access:?}");
        }
    }
}

#[test]
fn escrow_gate_refuses_tenant_immediate_roster() {
    use gotthard_core::recovery::{check_escrow_usable, EscrowRequest};
    let f = Setup::new(TenantAccountAccess::Immediate);
    let crypto = f.p.crypto();
    let mut view = f.view();
    let tenant = f.tenant_signed(&f.g);
    view.apply(tenant.clone(), sample(T + 1), crypto).unwrap();
    let request = EscrowRequest {
        account: f.a.account,
        account_epoch: 0,
        roster_hash: tenant.hash(crypto).unwrap(),
    };
    // Applied at once is not evidence that the delay passed: no history through T9.
    assert_eq!(
        check_escrow_usable(&mut view, &request, sample(T + 2), crypto),
        Err(CoreError::RecoveryKeyMismatch)
    );

    // A code recovery that matured on this device's clocks still passes the gate.
    let mut view = f.view();
    let code = f.code_signed(&f.g);
    view.apply(code.clone(), sample(T + 1), crypto).unwrap();
    let request = EscrowRequest {
        account: f.a.account,
        account_epoch: 0,
        roster_hash: code.hash(crypto).unwrap(),
    };
    let after = sample(T + 1 + RECOVERY_DELAY_SECS);
    assert_eq!(
        check_escrow_usable(&mut view, &request, after, crypto),
        Ok(())
    );
}

#[test]
fn tenant_policy_wire_is_strict() {
    use gotthard_core::decode_exact;
    use tls_codec::Serialize as _;
    let f = Setup::new(TenantAccountAccess::Immediate);
    let tenant = f.g.roster.recovery_signers[1].clone();
    let bytes = tenant.tls_serialize_detached().unwrap();
    // kind ‖ key<32> ‖ threshold ‖ present ‖ account_access ‖ history ‖ admin set
    // version<8> ‖ admin set hash<32> (T11b r1, I1)
    assert_eq!(bytes.len(), 1 + 1 + 32 + 1 + 1 + 2 + 8 + 32);
    assert_eq!(decode_exact::<RecoverySigner>(&bytes).unwrap(), tenant);
    let user = f.g.roster.recovery_signers[0].clone();
    let user_bytes = user.tls_serialize_detached().unwrap();
    assert_eq!(user_bytes.len(), 1 + 1 + 32 + 1 + 1);
    assert_eq!(decode_exact::<RecoverySigner>(&user_bytes).unwrap(), user);
    let n = bytes.len() - 40;
    for (at, value) in [(n - 3, 2u8), (n - 2, 0), (n - 2, 3), (n - 1, 0), (n - 1, 3)] {
        let mut bad = bytes.clone();
        bad[at] = value;
        assert!(
            decode_exact::<RecoverySigner>(&bad).is_err(),
            "byte {at} = {value}"
        );
    }
    // A policy cut short in the admin set hash is refused.
    assert_eq!(
        decode_exact::<RecoverySigner>(&bytes[..bytes.len() - 1]),
        Err(CoreError::Codec)
    );
    // The whole roster round-trips with mixed signer widths.
    let wire = f.g.tls_serialize_detached().unwrap();
    assert_eq!(decode_exact::<SignedRoster>(&wire).unwrap(), f.g);
}

/// T6: every parent device a recovery-signed roster drops needs an unsealed removal seal,
/// sorted by device.
fn unsealed_removals(parent: &DeviceRoster, next: &DeviceRoster) -> Vec<RemovalSeal> {
    let mut seals: Vec<_> = parent
        .devices
        .iter()
        .filter(|d| !next.devices.iter().any(|n| n.device == d.device))
        .map(RemovalSeal::unsealed)
        .collect();
    seals.sort_by_key(|s| s.device);
    seals
}

#[test]
fn tenant_roster_needs_sorted_unsealed_removal_seals() {
    // T6 x T11: a tenant-signed roster drops a and b, so it must carry an unsealed removal
    // seal for each, sorted by device; anything else is refused before it applies.
    let f = Setup::new(TenantAccountAccess::Immediate);
    let good = f.replacement(&f.g);
    assert_eq!(good.removals.len(), 2);
    let apply = |r: DeviceRoster| {
        let signed = r.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
        let mut view = f.view();
        let mut sink = VecSink::default();
        view.apply_with_events(signed, sample(T + 1), f.p.crypto(), &mut sink)
    };
    assert_eq!(apply(good.clone()), Ok(RosterChange::Applied));
    let mut missing = good.clone();
    missing.removals.pop();
    assert_eq!(apply(missing), Err(CoreError::Codec));
    let mut unsorted = good.clone();
    unsorted.removals.reverse();
    assert_eq!(apply(unsorted), Err(CoreError::Codec));
    let mut sealed = good.clone();
    sealed.removals[0].authored_count = 1;
    assert_eq!(apply(sealed), Err(CoreError::Codec));
}

// --- S2 (Ryan ruled NO, 2026-12-15): tenant-immediate supersedes only a pending user recovery.

fn pending_then_tenant(
    f: &Setup,
    pending: SignedRoster,
) -> (RosterView, Result<RosterChange, CoreError>) {
    let mut view = f.view();
    let mut sink = VecSink::default();
    let first = view.apply_with_events(pending, sample(T + 1), f.p.crypto(), &mut sink);
    assert!(
        matches!(first, Ok(RosterChange::PendingRecovery { .. })),
        "fixture must be pending: {first:?}"
    );
    let tenant = f.tenant_signed(&f.g);
    let got = view.apply_with_events(tenant, sample(T + 2), f.p.crypto(), &mut sink);
    (view, got)
}

/// Device-signed n+1 that drops the tenant recovery signer (leaves the tenant).
fn leave_tenant(f: &Setup) -> SignedRoster {
    let mut n = f.g.roster.clone();
    n.version += 1;
    n.prev = f.g.hash(f.p.crypto()).unwrap();
    n.recovery_signers
        .retain(|r| r.kind != RecoverySignerKind::TenantRecovery);
    n.tenant_seal_key = None;
    n.sign(f.a.signer(), SignerKind::Device).unwrap()
}

#[test]
fn s2_pending_leave_tenant_blocks_tenant_immediate() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let leave = leave_tenant(&f);
    let (view, got) = pending_then_tenant(&f, leave.clone());
    // Not installed at once: it takes the delayed path, which a pending proposal refuses.
    assert_eq!(got, Err(CoreError::RosterFork));
    assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(leave));
    assert_eq!(view.history().last(), Some(&f.g));
}

#[test]
fn s2_pending_switch_to_delayed_blocks_tenant_immediate() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let flip = f.flip(&f.g, TenantAccountAccess::Delayed);
    let (view, got) = pending_then_tenant(&f, flip.clone());
    assert_eq!(got, Err(CoreError::RosterFork));
    assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(flip));
}

#[test]
fn s2_pending_user_recovery_is_still_superseded() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let code = f.code_signed(&f.g);
    let (view, got) = pending_then_tenant(&f, code);
    assert_eq!(got, Ok(RosterChange::Applied));
    assert!(view.pending().is_none());
    assert_eq!(view.history().last(), Some(&f.tenant_signed(&f.g)));
}

#[test]
fn s2_unrelated_pending_proposal_also_blocks_tenant_immediate() {
    // Decision (fail-safe default): any pending proposal other than a user recovery blocks the
    // immediate path, here a device-signed rotation of the user's recovery seal key.
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut n = f.g.roster.clone();
    n.version += 1;
    n.prev = f.g.hash(f.p.crypto()).unwrap();
    n.recovery_seal_key[0] ^= 1;
    let rotation = n.sign(f.a.signer(), SignerKind::Device).unwrap();
    let (view, got) = pending_then_tenant(&f, rotation.clone());
    assert_eq!(got, Err(CoreError::RosterFork));
    // S2 m3: the person's proposal and the history are untouched.
    assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(rotation));
    assert_eq!(
        view.history().cloned().collect::<Vec<_>>(),
        vec![f.g.clone()]
    );
}

#[test]
fn s2_pending_expiry_blocks_tenant_immediate() {
    // S2 m2: a pending device-signed expiry of b is the person's own proposal too.
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut n = f.g.roster.clone();
    n.version += 1;
    n.prev = f.g.hash(f.p.crypto()).unwrap();
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, f.p.crypto());
    n.devices.retain(|d| d.device != f.b.id);
    let expiry = n
        .sign_with_reason(f.a.signer(), SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    let (view, got) = pending_then_tenant(&f, expiry.clone());
    assert_eq!(got, Err(CoreError::RosterFork));
    assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(expiry));
    assert_eq!(
        view.history().cloned().collect::<Vec<_>>(),
        vec![f.g.clone()]
    );
}

#[test]
fn s2_pending_tenant_key_recovery_blocks_tenant_immediate() {
    // S2 m2: a tenant-signed roster that changes the seals is delayed (S1) and pending; a
    // second tenant roster does not supersede it, only a user recovery is superseded.
    let f = Setup::new(TenantAccountAccess::Immediate);
    let mut n = f.replacement(&f.g);
    n.recovery_seal_key[0] ^= 1;
    let rotation = n.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    let (view, got) = pending_then_tenant(&f, rotation.clone());
    assert_eq!(got, Err(CoreError::RosterFork));
    assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(rotation));
    assert_eq!(
        view.history().cloned().collect::<Vec<_>>(),
        vec![f.g.clone()]
    );
}

#[path = "support/removals.rs"]
mod removal_fixture;

/// A recovery that keeps b's device ID but lists another key for it. Nothing is removed.
fn swap_b(f: &Setup) -> DeviceRoster {
    let mut n = f.g.roster.clone();
    n.version += 1;
    n.prev = f.g.hash(f.p.crypto()).unwrap();
    n.devices[1].signature_key = f.fresh.public_key().to_vec();
    n
}

#[test]
fn recovery_signers_cannot_change_a_key_under_a_kept_device_id() {
    for access in [TenantAccountAccess::Immediate, TenantAccountAccess::Delayed] {
        let f = Setup::new(access);
        let c = f.p.crypto();
        for signer in [&f.tenant, &f.user] {
            let swap = swap_b(&f)
                .sign(signer.signer(), SignerKind::Recovery)
                .unwrap();
            let mut view = f.view();
            let mut sink = VecSink::default();
            assert_eq!(
                view.apply_with_events(swap.clone(), sample(T + 1), c, &mut sink),
                Err(CoreError::DeviceIdReused)
            );
            assert!(sink.0.is_empty(), "{:?}", sink.0);
            assert!(view.pending().is_none());
            let later = sample(T + 2 * RECOVERY_DELAY_SECS);
            assert_eq!(view.effective(later), &f.g.roster);
            // Nor does a chain that already contains the change verify.
            assert_eq!(
                RosterView::from_history(&[f.g.clone(), swap], later, c).err(),
                Some(CoreError::DeviceIdReused)
            );
        }
    }
}

#[test]
fn refused_key_change_keeps_a_pending_recovery() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let c = f.p.crypto();
    let mut view = f.view();
    let honest = f.code_signed(&f.g);
    view.apply(honest.clone(), sample(T + 1), c).unwrap();
    let swap = swap_b(&f)
        .sign(f.tenant.signer(), SignerKind::Recovery)
        .unwrap();
    assert_eq!(
        view.apply(swap, sample(T + 2), c),
        Err(CoreError::DeviceIdReused)
    );
    assert_eq!(view.pending().map(|(p, _)| p), Some(&honest));
}

#[test]
fn recovery_may_keep_a_device_and_replace_another_under_a_new_id() {
    let f = Setup::new(TenantAccountAccess::Immediate);
    let c = f.p.crypto();
    let mut n = swap_b(&f);
    n.devices[1] = entry(&f.fresh);
    n.removals = unsealed_removals(&f.g.roster, &n);
    let by_tenant = n
        .clone()
        .sign(f.tenant.signer(), SignerKind::Recovery)
        .unwrap();
    let mut view = f.view();
    assert_eq!(
        view.apply(by_tenant, sample(T + 1), c),
        Ok(RosterChange::Applied)
    );
    assert_eq!(view.effective(sample(T + 1)), &n);

    let by_code = n
        .clone()
        .sign(f.user.signer(), SignerKind::Recovery)
        .unwrap();
    let mut view = f.view();
    assert!(matches!(
        view.apply(by_code, sample(T + 1), c),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    assert_eq!(view.effective(sample(T + 1 + RECOVERY_DELAY_SECS)), &n);
}

#[test]
fn recovery_still_works_under_both_policies_but_not_with_a_lost_id() {
    for access in [TenantAccountAccess::Immediate, TenantAccountAccess::Delayed] {
        let f = Setup::new(access);
        let c = f.p.crypto();
        for signer in [&f.tenant, &f.user] {
            let mut n = swap_b(&f);
            let lost = f.g.roster.devices[1].device;
            n.devices = vec![entry(&f.fresh)];
            n.removals = unsealed_removals(&f.g.roster, &n);
            let recovery = n
                .clone()
                .sign(signer.signer(), SignerKind::Recovery)
                .unwrap();
            let mut view = f.view();
            view.apply(recovery.clone(), sample(T + 1), c).unwrap();
            let later = sample(T + 1 + RECOVERY_DELAY_SECS);
            assert_eq!(view.effective(later), &n);

            // A second recovery can't bring the lost ID back.
            let mut again = n;
            again.version += 1;
            again.prev = recovery.hash(c).unwrap();
            again.removals.clear();
            again.devices[0].device = lost;
            again.removals = unsealed_removals(&recovery.roster, &again);
            let again = again.sign(signer.signer(), SignerKind::Recovery).unwrap();
            assert_eq!(view.apply(again, later, c), Err(CoreError::DeviceIdReused));
            assert!(view.pending().is_none());
        }
    }
}

/// The company's admin recovers Anna's account at once. The stolen laptop, listed until then,
/// posts a list whose parent it invented. Her new phone must still get in.
#[test]
fn an_invented_parent_cannot_stop_an_immediate_admin_recovery() {
    use gotthard_testkit::{DeliveryServer, HonestServer, PublishRefusal};
    use tls_codec::Serialize;
    let f = Setup::new(TenantAccountAccess::Immediate);
    let (crypto, account) = (f.p.crypto(), f.a.account);
    let (chain, now) = ([f.g.clone()], sample(T + 1));
    let wire = |l: &SignedRoster| l.tls_serialize_detached().unwrap();
    let proposal = start_tenant_recovery(&f.p, f.tenant.signer(), &chain, &f.fresh, now).unwrap();
    for honest in [true, false] {
        let mut s = HonestServer::default();
        s.set_server_time(ServerTime(T + 1));
        for list in [&f.g, &proposal] {
            s.publish_roster(account, wire(list)).unwrap();
        }
        for version in [1, 2, 3] {
            let mut list = f.g.roster.clone();
            (list.version, list.prev) = (version, [9; 32]);
            let list = list.sign(f.a.signer(), SignerKind::Device).unwrap();
            if honest {
                let got = s.publish_roster(account, wire(&list));
                assert_eq!(got, Err(PublishRefusal::ParentMissing));
            } else {
                s.publish_unverified_roster(account, wire(&list)).unwrap();
            }
        }
        let log = s.rosters(account);
        let log: Vec<SignedRoster> = log
            .iter()
            .map(|r| gotthard_core::decode_exact(r).unwrap())
            .collect();
        let sink = &mut VecSink::default();
        let mut view =
            observe_tenant_recovery(&chain, proposal.clone(), now, crypto, sink).unwrap();
        let group = SpaceId(account.0);
        // There is no group info here, so `Codec` means that the whole log was read.
        let got = complete_recovery(&f.p, &f.fresh, &mut view, &log, &[], group, 0, now);
        let expected = if honest {
            CoreError::Codec
        } else {
            CoreError::RosterFork
        };
        assert_eq!(got.err(), Some(expected));
    }
}
