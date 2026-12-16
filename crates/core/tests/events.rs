use gotthard_core::{
    device::Device, roster::*, AccountId, CoreError, SecurityEvent, SecurityEventSink, VecSink,
    PROTOCOL_VERSION,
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

fn device(n: DeviceRoster, d: &Device) -> SignedRoster {
    n.sign(d.signer(), SignerKind::Device).unwrap()
}

struct Setup {
    p: Provider,
    account: AccountId,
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
        Self {
            p,
            account,
            a,
            b,
            c,
            r,
            g,
        }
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
}

#[test]
fn pending_recovery_emits_recovery_pending_once() {
    let f = Setup::new();
    let mut v = f.view();
    let mut sink = VecSink::default();
    v.apply_with_events(f.recovery(), sample(T), f.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::RecoveryPending {
            account: f.account,
            effective_at: T + RECOVERY_DELAY_SECS,
            signer_kind: SignerKind::Recovery,
        }]
    );
    // An exact replay of the pending proposal reports nothing new.
    v.apply_with_events(f.recovery(), sample(T + 1), f.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(sink.0.len(), 1);
}

#[test]
fn pending_device_change_emits_device_change_pending() {
    let f = Setup::new();
    let mut v = f.view();
    let mut sink = VecSink::default();
    let mut n = f.next();
    n.recovery_signers[0].signature_key = f.c.public_key().to_vec();
    v.apply_with_events(device(n, &f.a), sample(T), f.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::DeviceChangePending {
            account: f.account,
            effective_at: T + RECOVERY_DELAY_SECS,
        }]
    );
}

#[test]
fn device_veto_emits_recovery_cancelled() {
    let f = Setup::new();
    let mut v = f.view();
    let rec = f.recovery();
    let hash = rec.hash(f.p.crypto()).unwrap();
    v.apply(rec, sample(T), f.p.crypto()).unwrap();
    let mut sink = VecSink::default();
    v.deny_pending(hash, f.a.signer(), sample(T + 1), f.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        sink.0,
        vec![SecurityEvent::RecoveryCancelled { account: f.account }]
    );
}

#[test]
fn competing_version_emits_fork_detected() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(f.next(), &f.b), sample(T), f.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::ForkDetected {
            account: f.account,
            version: 1,
        }]
    );
}

#[test]
fn validly_signed_conflicting_roster_emits_fork_detected() {
    let f = Setup::new();
    let mut v = f.view();
    // Signed by a device that version 0 authorises, but it does not chain to version 0.
    let mut forged = f.add();
    forged.prev = [9; 32];
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(forged, &f.a), sample(T), f.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::ForkDetected {
            account: f.account,
            version: 1,
        }]
    );
    // The rejected roster added nothing.
    assert!(!v.contains_key(f.c.public_key(), sample(T)));
}

#[test]
fn device_addition_emits_added_and_cool_off() {
    let f = Setup::new();
    let mut v = f.view();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(f.add(), &f.a), sample(T), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::DeviceAdded {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: T + NEW_DEVICE_COOL_OFF_SECS,
            },
        ]
    );
}

#[test]
fn matured_recovery_emits_added_with_cool_off_from_activation() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(f.recovery(), sample(T), f.p.crypto()).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    let mut sink = VecSink::default();
    // The pending roster activates inside `effective`; the replay itself is then a rollback.
    assert!(matches!(
        v.apply_with_events(f.recovery(), sample(at), f.p.crypto(), &mut sink),
        Err(CoreError::RosterRollback { .. })
    ));
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::RecoveryCompleted { account: f.account },
            SecurityEvent::DeviceAdded {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: at + NEW_DEVICE_COOL_OFF_SECS,
            },
        ]
    );
}

#[test]
fn from_chain_with_events_reports_each_step() {
    let f = Setup::new();
    let chain = [f.g.clone(), device(f.add(), &f.a)];
    let mut sink = VecSink::default();
    RosterView::from_chain_with_events(&chain, sample(T), f.p.crypto(), &mut sink).unwrap();
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::DeviceAdded {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: T + NEW_DEVICE_COOL_OFF_SECS,
            },
        ]
    );
}

#[test]
fn first_timed_apply_does_not_report_genesis_devices_as_added() {
    let f = Setup::new();
    let mut v = f.view();
    let mut sink = VecSink::default();
    v.apply_with_events(device(f.next(), &f.a), sample(T), f.p.crypto(), &mut sink)
        .unwrap();
    assert!(sink.0.is_empty());
}

fn junk(mut s: SignedRoster) -> SignedRoster {
    s.signature = vec![0; 64];
    s.signer_key = vec![7; 32];
    s
}

#[test]
fn unsigned_junk_at_version_n_or_n_plus_1_emits_nothing() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    let tip = device(f.add(), &f.a);
    let mut sink = VecSink::default();
    // Version n (1): a competing tip with no valid signature.
    let mut at_n = f.next();
    at_n.recovery_seal_key = vec![2; 1216];
    assert_eq!(
        v.apply_with_events(junk(device(at_n, &f.a)), sample(T), f.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    // Version n+1 (2) with a wrong prev and no valid signature.
    let mut at_n1 = tip.roster.clone();
    at_n1.version = 2;
    at_n1.prev = [3; 32];
    assert_eq!(
        v.apply_with_events(
            junk(device(at_n1, &f.a)),
            sample(T),
            f.p.crypto(),
            &mut sink
        ),
        Err(CoreError::RosterFork)
    );
    // Version 0 junk against a fresh view.
    let mut fresh = f.view();
    let mut at_0 = f.g.clone();
    at_0.roster.recovery_seal_key = vec![2; 1216];
    assert_eq!(
        fresh.apply_with_events(junk(at_0), sample(T), f.p.crypto(), &mut sink),
        Err(CoreError::RosterFork)
    );
    assert!(
        sink.0.is_empty(),
        "unauthenticated input emitted {:?}",
        sink.0
    );
}

#[test]
fn matured_recovery_then_new_recovery_reports_both() {
    let f = Setup::new();
    let mut v = f.view();
    let r1 = f.recovery();
    v.apply(r1.clone(), sample(T), f.p.crypto()).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    let mut n = r1.roster.clone();
    n.version = 2;
    n.removals.clear();
    n.prev = r1.hash(f.p.crypto()).unwrap();
    n.removals = n
        .devices
        .iter()
        .filter(|e| e.device == f.a.id)
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    n.devices.retain(|d| d.device != f.a.id);
    let r2 = n.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(r2, sample(at), f.p.crypto(), &mut sink),
        Ok(RosterChange::PendingRecovery {
            effective_at: at + RECOVERY_DELAY_SECS
        })
    );
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::RecoveryCompleted { account: f.account },
            SecurityEvent::DeviceAdded {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: at + NEW_DEVICE_COOL_OFF_SECS,
            },
            SecurityEvent::RecoveryPending {
                account: f.account,
                effective_at: at + RECOVERY_DELAY_SECS,
                signer_kind: SignerKind::Recovery,
            },
        ]
    );
}

#[test]
fn key_change_under_known_device_id_emits_key_changed_and_cool_off() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    let parent = device(f.add(), &f.a);
    let later = T + 2 * NEW_DEVICE_COOL_OFF_SECS;
    // c rotates its own key while a and b stay: not sensitive, so it applies at once.
    let d = Device::generate(&f.p, f.account).unwrap();
    let mut n = parent.roster.clone();
    n.version = 2;
    n.removals.clear();
    n.prev = parent.hash(f.p.crypto()).unwrap();
    n.devices[2].signature_key = d.public_key().to_vec();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(n, &f.c), sample(later), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::DeviceKeyChanged {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: later + NEW_DEVICE_COOL_OFF_SECS,
            },
        ]
    );
}

#[test]
fn effective_with_events_reports_a_matured_recovery() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(f.recovery(), sample(T), f.p.crypto()).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    let mut sink = VecSink::default();
    assert!(v
        .effective_with_events(sample(at), f.p.crypto(), &mut sink)
        .devices
        .iter()
        .any(|d| d.device == f.c.id));
    assert_eq!(
        sink.0,
        vec![
            SecurityEvent::RecoveryCompleted { account: f.account },
            SecurityEvent::DeviceAdded {
                account: f.account,
                device: f.c.id,
            },
            SecurityEvent::DeviceInCoolOff {
                account: f.account,
                device: f.c.id,
                until: at + NEW_DEVICE_COOL_OFF_SECS,
            },
        ]
    );
}

#[test]
fn failed_chain_reports_nothing() {
    let f = Setup::new();
    let chain = [f.g.clone(), f.recovery()];
    let mut sink = VecSink::default();
    assert!(matches!(
        RosterView::from_chain_with_events(&chain, sample(T), f.p.crypto(), &mut sink),
        Err(CoreError::RecoveryNotYetEffective { .. })
    ));
    assert!(sink.0.is_empty());
}

/// Applies, at R1's deadline, a harmless device-signed child of R1 and returns the events.
fn child_at_deadline(f: &Setup, r1: SignedRoster) -> Vec<SecurityEvent> {
    let mut v = f.view();
    v.apply(r1.clone(), sample(T), f.p.crypto()).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    let mut n = r1.roster.clone();
    n.version = 2;
    n.removals.clear();
    n.prev = r1.hash(f.p.crypto()).unwrap();
    n.devices[0].added_at = T + 5;
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(n, &f.a), sample(at), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    sink.0
}

#[test]
fn recovery_completed_when_child_applies_in_the_same_call() {
    let f = Setup::new();
    let events = child_at_deadline(&f, f.recovery());
    assert_eq!(
        events.first(),
        Some(&SecurityEvent::RecoveryCompleted { account: f.account })
    );
    assert!(events.contains(&SecurityEvent::DeviceAdded {
        account: f.account,
        device: f.c.id,
    }));
}

#[test]
fn remove_only_recovery_completed_when_child_applies_in_the_same_call() {
    let f = Setup::new();
    let mut n = f.next();
    n.removals = n
        .devices
        .iter()
        .filter(|e| e.device == f.b.id)
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    n.devices.retain(|d| d.device != f.b.id);
    let r1 = n.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    assert_eq!(
        child_at_deadline(&f, r1),
        vec![SecurityEvent::RecoveryCompleted { account: f.account }]
    );
}

struct Refusing;
impl SecurityEventSink for Refusing {
    fn emit(&mut self, e: SecurityEvent) {
        panic!("emit called on a sink that wants no events: {e:?}");
    }
    fn wants_events(&self) -> bool {
        false
    }
}

#[test]
fn sink_that_wants_no_events_is_never_called() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply_with_events(f.recovery(), sample(T), f.p.crypto(), &mut Refusing)
        .unwrap();
    v.effective_with_events(sample(T + RECOVERY_DELAY_SECS), f.p.crypto(), &mut Refusing);
    let chain = [f.g.clone(), device(f.add(), &f.a)];
    RosterView::from_chain_with_events(&chain, sample(T), f.p.crypto(), &mut Refusing).unwrap();
}

#[test]
fn replaying_the_cancelled_recovery_never_reports_a_fork() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(f.recovery(), sample(T), f.p.crypto()).unwrap();
    let mut sink = VecSink::default();
    v.apply_with_events(
        device(f.add(), &f.a),
        sample(T + 1),
        f.p.crypto(),
        &mut sink,
    )
    .unwrap();
    assert!(sink
        .0
        .contains(&SecurityEvent::RecoveryCancelled { account: f.account }));
    let before_replays = sink.0.len();
    for i in 0..3 {
        assert_eq!(
            v.apply_with_events(f.recovery(), sample(T + 2 + i), f.p.crypto(), &mut sink),
            Err(CoreError::RosterFork)
        );
    }
    assert_eq!(
        sink.0.len(),
        before_replays,
        "replays of the cancelled proposal emitted {:?}",
        sink.0
    );
}

#[test]
fn each_distinct_conflict_is_reported_once() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), sample(T), f.p.crypto())
        .unwrap();
    let mut sink = VecSink::default();
    let competing = device(f.next(), &f.b);
    let mut other = f.next();
    other.devices[0].added_at = T + 9;
    let other = device(other, &f.b);
    for r in [&competing, &competing, &other, &other] {
        assert_eq!(
            v.apply_with_events(r.clone(), sample(T), f.p.crypto(), &mut sink),
            Err(CoreError::RosterFork)
        );
    }
    let fork = SecurityEvent::ForkDetected {
        account: f.account,
        version: 1,
    };
    assert_eq!(sink.0, vec![fork.clone(), fork]);
}

#[test]
fn from_history_with_events_reports_every_device_only_on_success() {
    let f = Setup::new();
    let chain = [f.g.clone(), device(f.add(), &f.a)];
    let mut sink = VecSink::default();
    RosterView::from_history_with_events(&chain, sample(T), f.p.crypto(), &mut sink).unwrap();
    for d in [&f.a, &f.b, &f.c] {
        assert!(sink.0.contains(&SecurityEvent::DeviceAdded {
            account: f.account,
            device: d.id,
        }));
        assert!(sink.0.contains(&SecurityEvent::DeviceInCoolOff {
            account: f.account,
            device: d.id,
            until: T + NEW_DEVICE_COOL_OFF_SECS,
        }));
    }
    assert_eq!(sink.0.len(), 6);

    let mut broken = f.add();
    broken.prev = [9; 32];
    let mut none = VecSink::default();
    assert!(RosterView::from_history_with_events(
        &[f.g.clone(), device(broken, &f.a)],
        sample(T),
        f.p.crypto(),
        &mut none
    )
    .is_err());
    assert!(none.0.is_empty());
}

#[test]
fn recovery_retry_requires_an_advanced_parent_after_veto() {
    let f = Setup::new();
    let mut view = f.view();
    let crypto = f.p.crypto();
    let first = f.recovery();
    let hash = first.hash(crypto).unwrap();
    let mut sink = VecSink::default();
    view.apply(first, sample(T), crypto).unwrap();
    view.deny_pending(hash, f.a.signer(), sample(T + 1), crypto, &mut sink)
        .unwrap();
    let mut different = f.add();
    different.devices.last_mut().unwrap().added_at += 1;
    let retry = different.sign(f.r.signer(), SignerKind::Recovery).unwrap();
    let now = sample(T + 2 * RECOVERY_DELAY_SECS);
    sink.0.clear();
    assert_eq!(
        view.apply_with_events(retry, now, crypto, &mut sink),
        Err(CoreError::RecoveryRateLimited)
    );
    assert!(view.pending().is_none());
    assert_eq!(
        sink.0,
        [SecurityEvent::RecoveryRateLimited {
            account: f.account,
            parent: 0
        }]
    );

    view.apply(device(f.add(), &f.a), now, crypto).unwrap();
    let parent = view.history().last().unwrap();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(crypto).unwrap();
    next.removals = next
        .devices
        .iter()
        .filter(|e| e.device == f.b.id)
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    next.devices.retain(|d| d.device != f.b.id);
    assert!(matches!(
        view.apply(
            next.sign(f.r.signer(), SignerKind::Recovery).unwrap(),
            now,
            crypto
        ),
        Ok(RosterChange::PendingRecovery { .. })
    ));
}
