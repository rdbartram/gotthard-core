use super::*;
use crate::frontier::RemovalManifestPage;
use crate::roster::{RemovalSeal, RECOVERY_DELAY_SECS};
use openmls_libcrux_crypto::Provider;

struct Fixture {
    p: Provider,
    account: Account,
    owner: Device,
    recovery: SignatureKeyPair,
    now: TimeSample,
    /// What each added device wrote: one object, with its list.
    entries: Vec<ArchiveEntry>,
    roots: BTreeMap<DeviceId, IndexCommitment>,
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
            entries: Vec::new(),
            roots: BTreeMap::new(),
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
        let crypto = self.p.crypto();
        let (account, hash) = (self.owner.account, [self.entries.len() as u8 + 1; 32]);
        let mut after = FrontierAccumulator::default();
        after.append(hash, crypto).unwrap();
        let root = IndexCommitment {
            device: d.id,
            count: 1,
            root: after.root(crypto).unwrap(),
        };
        self.roots.insert(d.id, root);
        let list = AuthoredIndexArchive {
            device: d.id,
            before: Default::default(),
            pages: vec![RemovalManifestPage {
                account,
                device: d.id,
                first_index: 0,
                hashes: vec![hash],
            }],
            after,
        };
        let (entry, _) = seal_archive_payload(
            &self.p,
            account,
            self.account.current_archive_binding(),
            self.account.current_history_key().unwrap(),
            INDEX_SPACE,
            1,
            &encode(&list).unwrap(),
            d.signer(),
            crate::authorship::AuthorRef {
                device: d.id,
                ..self.account.author_ref()
            },
        )
        .unwrap();
        self.entries.push(entry);
    }
    fn nothing(&self, device: DeviceId) -> IndexCommitment {
        IndexCommitment {
            device,
            count: 0,
            root: FrontierAccumulator::default()
                .root(self.p.crypto())
                .unwrap(),
        }
    }
    fn settle(&mut self) {
        self.now.wall_secs += RECOVERY_DELAY_SECS;
        self.now.mono_secs += RECOVERY_DELAY_SECS;
        self.account.roster.effective(self.now);
        assert!(self.account.roster.pending().is_none());
    }
    fn recover(&mut self, drops: &[DeviceId]) -> ReleasedIndex {
        let mut r = self.next();
        // Like every real copy, name each listed device.
        let name = |d: &RosterEntry| match self.roots.get(&d.device) {
            Some(root) => root.clone(),
            None => self.nothing(d.device),
        };
        let roots = r.devices.iter().map(name).collect();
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
        // The escrow integration suite covers the gated construction.
        ReleasedIndex {
            recovery,
            key: self.account.current_history_key().unwrap().clone(),
            roots,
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
            &self.entries,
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
            &f.entries,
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

/// The first list for a device is final, so an empty one would close its messages for good.
#[test]
fn a_device_that_the_copy_does_not_cover_gets_no_list() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    let c = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    f.add(&c);
    let d = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&d);
    let earlier = f.recover(&[a.id]);
    f.add(&b);
    let mut release = f.recover(&[b.id, c.id, d.id]);
    release.roots = earlier.roots;
    // The copy was made before its maker had seen a list of `a` or `d`. An earlier recovery
    // removed `a`, this one removes `d`. `b` is newer than the copy.
    for root in &mut release.roots {
        if [a.id, d.id].contains(&root.device) {
            *root = f.nothing(root.device);
        }
    }
    let update = f.publish(&release, &mut Default::default()).unwrap();
    let listed: Vec<_> = update.manifests.iter().map(|(id, _)| *id).collect();
    assert_eq!(listed, [c.id]);
    assert_eq!(
        update.omitted,
        BTreeMap::from([
            (a.id, BackfillOmission::NotInCopy),
            (b.id, BackfillOmission::NotInCopy),
            (d.id, BackfillOmission::NotInCopy),
        ])
    );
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

/// A copy names the devices of the list it was made from. The log removes `z` before it adds
/// `b`, and then this recovery removes `a` and `b`.
#[test]
fn a_copy_and_a_list_that_contradict_each_other_raise_the_alarm() {
    use BackfillOmission::{ListMismatch, NotInList};
    for (copy, doubtful, listed) in [
        ("ab", "", "ab"),
        // Made before `b` was added, or after a removal of `b` that nobody showed.
        ("a", "b", "a"),
        ("b", "a", "b"),
        ("", "ab", ""),
        // Names a device that the log never showed.
        ("abx", "x", "ab"),
        ("ax", "bx", "a"),
        // Names `z`, which the newest list lacks, and fits a list from before that.
        ("az", "", "az"),
        ("z", "", "z"),
        // Names `z`, but no list with these devices was shown.
        ("abz", "", "abz"),
    ] {
        let mut f = Fixture::new();
        let [z, a, b, x] = [0; 4].map(|_| Device::generate(&f.p, f.owner.account).unwrap());
        f.add(&z);
        f.add(&a);
        f.recover(&[z.id]);
        f.add(&b);
        let mut release = f.recover(&[a.id, b.id]);
        let names = [('z', &z), ('a', &a), ('b', &b), ('x', &x)];
        let chosen = |which: &str| -> Vec<DeviceId> {
            let mut ids: Vec<_> = names
                .iter()
                .filter(|(name, _)| which.contains(*name))
                .map(|(_, device)| device.id)
                .collect();
            ids.sort();
            ids
        };
        let named = |id: &DeviceId| f.roots.get(id).cloned().unwrap_or_else(|| f.nothing(*id));
        release.roots = [f.owner.id]
            .iter()
            .chain(&chosen(copy))
            .map(named)
            .collect();

        let mut events = crate::VecSink::default();
        let (omitted, lists) = match f.publish(&release, &mut events) {
            Ok(update) => (
                update.omitted,
                update.manifests.iter().map(|(id, _)| *id).collect(),
            ),
            Err(CoreError::BackfillAllOmitted { omitted }) => (omitted, vec![]),
            Err(err) => panic!("copy {copy:?}: {err:?}"),
        };
        let told: Vec<_> = omitted
            .into_iter()
            .filter(|(_, reason)| matches!(reason, ListMismatch | NotInList))
            .map(|(id, reason)| {
                assert_eq!(reason == NotInList, id == x.id);
                id
            })
            .collect();
        assert_eq!(told, chosen(doubtful), "copy {copy:?}");
        // The alarm doesn't hold back the list of any device that the copy proves.
        assert_eq!(lists, chosen(listed), "copy {copy:?}");
        let alarm =
            |e: &crate::SecurityEvent| matches!(e, crate::SecurityEvent::DeviceListMismatch { .. });
        assert_eq!(
            events.0.iter().any(alarm),
            !["ab", "az", "z"].contains(&copy),
            "copy {copy:?}"
        );
        let older =
            |e: &crate::SecurityEvent| matches!(e, crate::SecurityEvent::OlderCopyUsed { .. });
        assert_eq!(
            events.0.iter().any(older),
            ["az", "z"].contains(&copy),
            "copy {copy:?}"
        );
    }
}

#[test]
fn required_objects_are_checked_when_every_device_is_omitted() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    let mut release = f.recover(&[a.id]);
    for root in &mut release.roots {
        *root = f.nothing(root.device);
    }
    let mut ask = |required: &[(DeviceId, [u8; 32])]| {
        f.account
            .propose_released_removals(
                &release,
                &f.entries,
                required,
                f.now,
                f.p.crypto(),
                &mut crate::VecSink::default(),
            )
            .map(|_| ())
    };
    let omitted = BTreeMap::from([(a.id, BackfillOmission::NotInCopy)]);
    assert_eq!(ask(&[]), Err(CoreError::BackfillAllOmitted { omitted }));
    assert_eq!(
        ask(&[(a.id, [1; 32])]),
        Err(CoreError::RemovalSealNotEscrowed)
    );
}

/// `NotInCopy` is not the last word. The copy named `b` with no objects yet.
#[test]
fn a_better_copy_that_arrives_later_still_counts() {
    let mut f = Fixture::new();
    let a = Device::generate(&f.p, f.owner.account).unwrap();
    let b = Device::generate(&f.p, f.owner.account).unwrap();
    f.add(&a);
    f.add(&b);
    let better = f.recover(&[a.id, b.id]);
    let empty = f.nothing(b.id);
    let first = ReleasedIndex {
        recovery: better.recovery,
        key: better.key.clone(),
        roots: better
            .roots
            .iter()
            .map(|root| match root.device == b.id {
                true => empty.clone(),
                false => root.clone(),
            })
            .collect(),
    };
    let update = f.publish(&first, &mut Default::default()).unwrap();
    assert_eq!(update.manifests[0].0, a.id);
    assert_eq!(
        update.omitted,
        BTreeMap::from([(b.id, BackfillOmission::NotInCopy)])
    );
    f.settle();
    let update = f.publish(&better, &mut Default::default()).unwrap();
    assert_eq!(update.manifests[0].0, b.id);
    assert_eq!(
        update.omitted,
        BTreeMap::from([(a.id, BackfillOmission::AlreadySealed)])
    );
}
