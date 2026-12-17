use super::*;
use crate::roster::{RemovalSeal, RECOVERY_DELAY_SECS};
use openmls_libcrux_crypto::Provider;

struct Fixture {
    p: Provider,
    account: Account,
    owner: Device,
    recovery: SignatureKeyPair,
    now: TimeSample,
}

impl Fixture {
    fn new() -> Self {
        let p = Provider::default();
        let id = AccountId([9; 32]);
        let owner = Device::generate(&p, id).unwrap();
        let (code, public) = crate::generate_recovery_key(&p).unwrap();
        let recovery = code.bind(&public, p.crypto()).unwrap();
        let now = TimeSample {
            wall_secs: 100,
            mono_secs: 100,
            boot_id: [1; 16],
        };
        let (account, _) = Account::create(
            &p,
            &owner,
            public,
            code.seal_keypair(id, p.crypto()).unwrap().public,
            now,
        )
        .unwrap();
        Self {
            p,
            account,
            owner,
            recovery,
            now,
        }
    }
    fn next(&self) -> DeviceRoster {
        let tip = self.account.roster.tip();
        DeviceRoster {
            version: tip.roster.version + 1,
            prev: tip.hash(self.p.crypto()).unwrap(),
            removals: vec![],
            ..tip.roster.clone()
        }
    }
    fn add(&mut self, d: &Device) {
        let mut r = self.next();
        r.devices.push(RosterEntry {
            device: d.id,
            signature_key: d.public_key().to_vec(),
            added_at: self.now.wall_secs,
        });
        let signed = r.sign(self.owner.signer(), SignerKind::Device).unwrap();
        assert_eq!(
            self.account.roster.apply(signed, self.now, self.p.crypto()),
            Ok(RosterChange::Applied)
        );
    }
    fn settle(&mut self) {
        self.now.wall_secs += RECOVERY_DELAY_SECS;
        self.now.mono_secs += RECOVERY_DELAY_SECS;
        self.account.roster.effective(self.now);
        assert!(self.account.roster.pending().is_none());
    }
    fn recover(&mut self, drops: &[DeviceId]) -> ReleasedIndex {
        let mut r = self.next();
        r.removals = r
            .devices
            .iter()
            .filter(|d| drops.contains(&d.device))
            .map(RemovalSeal::unsealed)
            .collect();
        r.removals.sort_by_key(|s| s.device);
        r.devices.retain(|d| !drops.contains(&d.device));
        let signed = r.sign(&self.recovery, SignerKind::Recovery).unwrap();
        let recovery = signed.hash(self.p.crypto()).unwrap();
        self.account
            .roster
            .apply(signed, self.now, self.p.crypto())
            .unwrap();
        self.settle();
        // Isolate publisher selection with empty pre-loss indexes. The escrow
        // integration suite covers the gated construction and nonempty proofs.
        ReleasedIndex {
            recovery,
            key: self.account.current_history_key().unwrap().clone(),
            roots: vec![],
        }
    }
    fn propose(
        &mut self,
        released: &ReleasedIndex,
        events: &mut crate::VecSink,
    ) -> Result<SignedRoster, CoreError> {
        self.publish(released, events).map(|u| u.roster)
    }
    fn publish(
        &mut self,
        released: &ReleasedIndex,
        events: &mut crate::VecSink,
    ) -> Result<RecoveryManifests, CoreError> {
        let crypto = self.p.crypto();
        let update = self.account.propose_released_removals(
            released,
            std::iter::empty::<ArchiveEntry>(),
            &[],
            self.now,
            crypto,
            events,
        )?;
        self.account
            .install_stored(&update.roster, self.now, crypto, events)?;
        Ok(update)
    }
}

/// The same fault as for a removal: this device alone would believe that the list changed.
#[test]
fn signing_the_missing_proofs_changes_nothing() {
    let mut f = Fixture::new();
    let lost = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&lost);
    let release = f.recover(&[lost.id]);
    let before = f.account.roster.tip().clone();
    let signed = f
        .account
        .propose_released_removals(
            &release,
            std::iter::empty::<ArchiveEntry>(),
            &[],
            f.now,
            f.p.crypto(),
            &mut crate::VecSink::default(),
        )
        .unwrap()
        .roster;
    assert!(f.account.roster.pending().is_none());
    f.now.wall_secs += 2 * RECOVERY_DELAY_SECS;
    f.now.mono_secs += 2 * RECOVERY_DELAY_SECS;
    f.account.roster.effective(f.now);
    assert_eq!(f.account.roster.tip(), &before);
    f.account
        .install_stored(&signed, f.now, f.p.crypto(), &mut crate::VecSink::default())
        .unwrap();
    assert!(f.account.roster.pending().is_some());
}

#[test]
fn second_release_uses_the_second_recovery_only() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    f.add(&b);
    f.recover(&[a.id]);
    let release = f.recover(&[b.id]);
    let proposal = f.propose(&release, &mut Default::default()).unwrap();
    assert_eq!(proposal.roster.removals.len(), 1);
    assert_eq!(proposal.roster.removals[0].device, b.id);
}

#[test]
fn release_without_drops_does_not_sign_an_empty_change() {
    let mut f = Fixture::new();
    let release = f.recover(&[]);
    let tip = f.account.roster.tip().clone();
    assert_eq!(
        f.propose(&release, &mut Default::default()),
        Err(CoreError::RemovalSealNotEscrowed)
    );
    assert_eq!(f.account.roster.tip(), &tip);
    assert!(f.account.roster.pending().is_none());
}

#[test]
fn dropped_id_cannot_return_to_keep_its_list_back() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    f.add(&b);
    let release = f.recover(&[a.id, b.id]);
    let mut returning = f.next();
    returning.devices.push(RosterEntry {
        device: a.id,
        signature_key: a.public_key().to_vec(),
        added_at: f.now.wall_secs,
    });
    let returning = returning
        .sign(f.owner.signer(), SignerKind::Device)
        .unwrap();
    assert_eq!(
        f.account.roster.apply(returning, f.now, f.p.crypto()),
        Err(CoreError::DeviceIdReused)
    );
    let update = f.publish(&release, &mut Default::default()).unwrap();
    assert!(update.omitted.is_empty());
    let listed: BTreeSet<_> = update.manifests.iter().map(|(id, _)| *id).collect();
    assert_eq!(listed, BTreeSet::from([a.id, b.id]));

    // Once that list settles, the same release has nothing left to publish.
    f.settle();
    let tip = f.account.roster.tip().clone();
    assert_eq!(
        f.propose(&release, &mut Default::default()),
        Err(CoreError::BackfillAllOmitted {
            omitted: BTreeMap::from([
                (a.id, BackfillOmission::AlreadySealed),
                (b.id, BackfillOmission::AlreadySealed),
            ]),
        })
    );
    assert_eq!(f.account.roster.tip(), &tip);
    assert!(f.account.roster.pending().is_none());
}

#[test]
fn already_sealed_device_is_omitted_without_blocking_the_other_drop() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    f.add(&b);
    let entry = f
        .account
        .roster
        .tip()
        .roster
        .devices
        .last()
        .unwrap()
        .clone();
    assert_eq!(entry.device, b.id);
    let release = f.recover(&[a.id, b.id]);
    let mut partial = f.next();
    partial
        .removals
        .push(RemovalSeal::from_index(&entry, &Default::default(), f.p.crypto()).unwrap());
    let sealed = partial.sign(f.owner.signer(), SignerKind::Device).unwrap();
    f.account.roster.apply(sealed, f.now, f.p.crypto()).unwrap();
    f.settle();
    let update = f.publish(&release, &mut Default::default()).unwrap();
    assert_eq!(
        update.omitted,
        BTreeMap::from([(b.id, BackfillOmission::AlreadySealed)])
    );
    assert_eq!(update.manifests.len(), 1);
    assert_eq!(update.manifests[0].0, a.id);
    assert_eq!(update.roster.roster.removals.len(), 1);
    assert_eq!(update.roster.roster.removals[0].device, a.id);
}

#[test]
fn pending_device_change_is_retryable_without_a_fork() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    let release = f.recover(&[a.id]);
    f.add(&b);
    let mut removal = f.next();
    let peer = removal.devices.pop().unwrap();
    removal
        .removals
        .push(RemovalSeal::from_index(&peer, &Default::default(), f.p.crypto()).unwrap());
    let pending = removal.sign(f.owner.signer(), SignerKind::Device).unwrap();
    f.account
        .roster
        .apply(pending.clone(), f.now, f.p.crypto())
        .unwrap();
    let at = f.account.roster.pending().unwrap().1;
    let mut events = crate::VecSink::default();
    assert_eq!(
        f.propose(&release, &mut events),
        Err(CoreError::RecoveryNotYetEffective { at })
    );
    assert!(events.0.is_empty());
    assert_eq!(f.account.roster.pending().unwrap().0, &pending);
    f.settle();
    assert_eq!(
        f.propose(&release, &mut events).unwrap().roster.prev,
        pending.hash(f.p.crypto()).unwrap()
    );
}
