use gotthard_core::{
    device::Device, roster::*, AccountId, CoreError, SecurityEvent, VecSink, PROTOCOL_VERSION,
};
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
            }],
            recovery_seal_key: vec![1; 1216],
            tenant_seal_key: None,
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
    v.apply_with_events(f.recovery(), T, f.p.crypto(), &mut sink)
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
    v.apply_with_events(f.recovery(), T + 1, f.p.crypto(), &mut sink)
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
    v.apply_with_events(device(n, &f.a), T, f.p.crypto(), &mut sink)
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
    v.apply(f.recovery(), T, f.p.crypto()).unwrap();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(f.next(), &f.a), T + 1, f.p.crypto(), &mut sink),
        Ok(RosterChange::RecoveryCancelled)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::RecoveryCancelled { account: f.account }]
    );
}

#[test]
fn competing_version_emits_fork_detected() {
    let f = Setup::new();
    let mut v = f.view();
    v.apply(device(f.add(), &f.a), T, f.p.crypto()).unwrap();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(f.next(), &f.b), T, f.p.crypto(), &mut sink),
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
fn forged_roster_rejected_as_fork_emits_fork_detected() {
    let f = Setup::new();
    let mut v = f.view();
    // Validly signed by a listed device, but it does not chain to our genesis.
    let mut forged = f.add();
    forged.prev = [9; 32];
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(forged, &f.a), T, f.p.crypto(), &mut sink),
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
    assert!(!v.contains_key(f.c.public_key(), T));
}

#[test]
fn device_addition_emits_added_and_cool_off() {
    let f = Setup::new();
    let mut v = f.view();
    let mut sink = VecSink::default();
    assert_eq!(
        v.apply_with_events(device(f.add(), &f.a), T, f.p.crypto(), &mut sink),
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
    v.apply(f.recovery(), T, f.p.crypto()).unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    let mut sink = VecSink::default();
    // The pending roster activates inside `effective`; the replay itself is then a rollback.
    assert!(matches!(
        v.apply_with_events(f.recovery(), at, f.p.crypto(), &mut sink),
        Err(CoreError::RosterRollback { .. })
    ));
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
    RosterView::from_chain_with_events(&chain, T, f.p.crypto(), &mut sink).unwrap();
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
    v.apply_with_events(device(f.next(), &f.a), T, f.p.crypto(), &mut sink)
        .unwrap();
    assert!(sink.0.is_empty());
}
