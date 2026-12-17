//! S0b T5: the entries of the key log and the steps from one to the next (spec/08).
use gotthard_core::{
    device::Device,
    kt::{
        check_kt_history, check_kt_tenant_successor, kt_label, kt_label_tenant, AccountKtValue,
        EpochRoot, InstalledKt, KtEntry, KtHistory, KtTombstone, KtTransition, PendingKind,
        PendingKt, SealAnchor, TenantKtValue, KT_DIRECTORY_ORIGIN as LOG,
    },
    roster::*,
    AccountId, CoreError, SpaceId, TenantId, MAX_HISTORY_WALK, MAX_KT_ANCHORS, MAX_KT_LABEL_EPOCH,
    PROTOCOL_VERSION,
};
use gotthard_testkit::sample;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

#[path = "support/removals.rs"]
mod removal_fixture;

const T: u64 = 100_000;
const DAY: u64 = NEW_DEVICE_COOL_OFF_SECS;
/// Another log, whose entries look the same.
const OTHER_LOG: &str = "other.example/kt-dir/v1";
const REFUSED: Result<(), CoreError> = Err(CoreError::KtRollback);

fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    }
}

/// `a`, `b` and `c` are the person's devices, `code` signs with the printed recovery code and
/// `company` with the tenant's recovery key.
struct Setup {
    p: Provider,
    a: Device,
    b: Device,
    c: Device,
    code: Device,
    company: Device,
    g: SignedRoster,
}

impl Setup {
    fn new() -> Self {
        Self::with(3, TenantAccountAccess::Immediate)
    }

    fn with(devices: usize, access: TenantAccountAccess) -> Self {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = || Device::generate(&p, account).unwrap();
        let (a, b, c, code, company) = (make(), make(), make(), make(), make());
        let signer = |kind, d: &Device, tenant_policy| RecoverySigner {
            kind,
            signature_key: d.public_key().to_vec(),
            threshold: 1,
            tenant_policy,
        };
        let policy = TenantRecoveryPolicy {
            account_access: access,
            history: TenantHistoryRelease::AfterDelay,
            admin_set_version: 0,
            admin_set_hash: [0; 32],
        };
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: [&a, &b, &c].into_iter().take(devices).map(entry).collect(),
            recovery_signers: vec![
                signer(RecoverySignerKind::UserRecovery, &code, None),
                signer(RecoverySignerKind::TenantRecovery, &company, Some(policy)),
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
            c,
            code,
            company,
            g,
        }
    }

    fn account(&self) -> AccountId {
        self.a.account
    }

    fn device(&self) -> Device {
        Device::generate(&self.p, self.account()).unwrap()
    }

    fn hash(&self, r: &SignedRoster) -> [u8; 32] {
        r.hash(self.p.crypto()).unwrap()
    }

    fn next(&self, parent: &SignedRoster) -> DeviceRoster {
        DeviceRoster {
            version: parent.roster.version + 1,
            prev: self.hash(parent),
            removals: Vec::new(),
            ..parent.roster.clone()
        }
    }

    fn add(&self, parent: &SignedRoster, new: &Device, signer: &Device) -> SignedRoster {
        let mut n = self.next(parent);
        n.devices.push(entry(new));
        n.sign(signer.signer(), SignerKind::Device).unwrap()
    }

    fn without(&self, parent: &SignedRoster, gone: &[&Device]) -> DeviceRoster {
        let mut n = self.next(parent);
        let drop = |e: &RosterEntry| gone.iter().any(|d| d.id == e.device);
        n.removals = removal_fixture::empty_index_drops(&n, drop, self.p.crypto());
        n.devices.retain(|d| !drop(d));
        n
    }

    fn remove(&self, parent: &SignedRoster, gone: &Device, signer: &Device) -> SignedRoster {
        self.without(parent, &[gone])
            .sign(signer.signer(), SignerKind::Device)
            .unwrap()
    }

    fn expire(&self, parent: &SignedRoster, gone: &Device, signer: &Device) -> SignedRoster {
        self.without(parent, &[gone])
            .sign_with_reason(signer.signer(), SignerKind::Device, ChangeReason::Expiry)
            .unwrap()
    }

    /// `key` replaces every device by `new`.
    fn recover(&self, parent: &SignedRoster, new: &Device, key: &Device) -> SignedRoster {
        let mut n = self.next(parent);
        n.removals = n.devices.iter().map(RemovalSeal::unsealed).collect();
        n.removals.sort_by_key(|s| s.device);
        n.devices = vec![entry(new)];
        n.sign(key.signer(), SignerKind::Recovery).unwrap()
    }

    /// A change of everything but the devices, signed by `a`.
    fn edit(&self, parent: &SignedRoster, edit: impl FnOnce(&mut DeviceRoster)) -> SignedRoster {
        let mut n = self.next(parent);
        edit(&mut n);
        n.sign(self.a.signer(), SignerKind::Device).unwrap()
    }

    fn log(&self) -> Log<'_> {
        let first = AccountKtValue {
            kt_seq: 1,
            roster_version: 0,
            roster_hash: self.hash(&self.g),
            installed: InstalledKt {
                kt_seq: 1,
                from_set_seq: None,
            },
            pending: None,
            anchors: Vec::new(),
            transition: KtTransition::Genesis,
        };
        Log {
            f: self,
            values: vec![first],
            chain: vec![self.g.clone()],
        }
    }

    fn anchor(&self, device: &Device, group: u8, epoch: u64, kt_seq: u64) -> SealAnchor {
        SealAnchor {
            device: device.id,
            account_group: SpaceId([group; 32]),
            account_epoch: epoch,
            group_info_hash: [3; 32],
            history_seal_hash: [4; 32],
            predecessor: None,
            replaces: 0,
            after_epoch: kt_seq,
            after_root: [5; 32],
            kt_seq,
            signature: [0; 64],
        }
        .sign(LOG, device)
        .unwrap()
    }
}

/// What an honest directory publishes. Each builder returns the entry without adding it.
#[derive(Clone)]
struct Log<'a> {
    f: &'a Setup,
    values: Vec<AccountKtValue>,
    chain: Vec<SignedRoster>,
}

impl Log<'_> {
    fn last(&self) -> &AccountKtValue {
        self.values.last().unwrap()
    }

    fn blank(&self, transition: KtTransition) -> AccountKtValue {
        let mut v = self.last().clone();
        v.kt_seq += 1;
        v.transition = transition;
        v
    }

    fn know(&mut self, r: &SignedRoster) -> [u8; 32] {
        if !self.chain.contains(r) {
            self.chain.push(r.clone());
        }
        self.f.hash(r)
    }

    fn set(&mut self, r: &SignedRoster, kind: PendingKind) -> AccountKtValue {
        let mut v = self.blank(KtTransition::PendingSet);
        v.pending = Some(PendingKt {
            roster_hash: self.know(r),
            kind,
            set_seq: v.kt_seq,
        });
        v
    }

    fn put(&mut self, r: &SignedRoster, how: KtTransition, from: Option<u64>) -> AccountKtValue {
        let mut v = self.blank(how);
        let listed = |r: &SignedRoster, a: &SealAnchor| {
            r.roster.devices.iter().any(|d| d.device == a.device)
        };
        let before = self
            .chain
            .iter()
            .find(|c| self.f.hash(c) == v.roster_hash)
            .unwrap();
        v.anchors.retain(|a| listed(r, a) || listed(before, a));
        v.roster_hash = self.know(r);
        v.roster_version = r.roster.version;
        v.installed = InstalledKt {
            kt_seq: v.kt_seq,
            from_set_seq: from,
        };
        v.pending = None;
        v
    }

    fn install(&mut self, r: &SignedRoster) -> AccountKtValue {
        self.put(r, KtTransition::RosterInstalled, None)
    }

    fn mature(&mut self, r: &SignedRoster) -> AccountKtValue {
        let from = self.last().pending.map(|p| p.set_seq);
        self.put(r, KtTransition::PendingMatured, from)
    }

    fn stop(&mut self, r: &SignedRoster, by: &Device) -> AccountKtValue {
        let veto = PendingVeto::sign(self.know(r), by).unwrap();
        let mut v = self.blank(KtTransition::PendingVetoed(veto));
        v.pending = None;
        v
    }

    /// The next anchor of `device`, in the next entry.
    fn note(&self, device: &Device, group: u8, epoch: u64) -> SealAnchor {
        let mut anchor = self.f.anchor(device, group, epoch, self.last().kt_seq + 1);
        let own = |v: &AccountKtValue| v.anchors.iter().find(|a| a.device == device.id).cloned();
        anchor.replaces = self
            .values
            .iter()
            .rev()
            .find_map(own)
            .map_or(0, |a| a.kt_seq);
        anchor.sign(LOG, device).unwrap()
    }

    fn seal(&self, anchor: SealAnchor) -> AccountKtValue {
        let mut v = self.blank(KtTransition::AnchorPublished);
        v.anchors.retain(|a| a.device != anchor.device);
        v.anchors.push(anchor);
        v.anchors.sort_by_key(|a| a.device);
        v
    }

    fn check(&self, next: &AccountKtValue) -> Result<(), CoreError> {
        let (f, crypto) = (self.f, self.f.p.crypto());
        let (first, rest) = self.values.split_first().unwrap();
        let mut history = KtHistory::start(LOG, f.account(), first, &self.chain, crypto)?;
        for value in rest.iter().chain([next]) {
            history = history.step(value)?;
        }
        assert_eq!(history.last(), next);
        Ok(())
    }

    fn check_all(&self) -> Result<(), CoreError> {
        let crypto = self.f.p.crypto();
        check_kt_history(LOG, self.f.account(), &self.values, &self.chain, crypto)
    }

    /// Add an entry that must be allowed.
    fn push(&mut self, next: AccountKtValue) {
        assert_eq!(self.check(&next), Ok(()), "{:?}", next.transition);
        self.values.push(next);
    }
}

// ---- Format ----

/// An entry with every optional field filled.
fn full(f: &Setup) -> AccountKtValue {
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let mut moved = log.note(&f.a, 2, 1);
    moved.predecessor = Some((SpaceId([1; 32]), 5));
    log.push(log.seal(moved.sign(LOG, &f.a).unwrap()));
    log.push(log.seal(f.anchor(&f.b, 1, 9, 4)));
    let r = f.recover(&f.g, &f.device(), &f.code);
    let set = log.set(&r, PendingKind::UserRecovery);
    log.push(set);
    log.last().clone()
}

#[test]
fn kt_value_roundtrip_exact() {
    let f = Setup::new();
    let value = full(&f);
    let wire = KtEntry::Account(value.clone()).encode().unwrap();
    assert_eq!(wire[..3], [0, 1, 1]);
    assert_eq!(KtEntry::decode(&wire), Ok(KtEntry::Account(value.clone())));
    assert_eq!(
        KtEntry::decode(&[&wire[..], &[0]].concat()),
        Err(CoreError::Codec)
    );
    assert_eq!(
        KtEntry::decode(&wire[..wire.len() - 1]),
        Err(CoreError::Codec)
    );
    for edit in [
        |a: &mut Vec<SealAnchor>| a.reverse(),
        |a: &mut Vec<SealAnchor>| a[1] = a[0].clone(),
    ] {
        let mut bad = value.clone();
        edit(&mut bad.anchors);
        let wire = KtEntry::Account(bad).encode().unwrap();
        assert_eq!(KtEntry::decode(&wire), Err(CoreError::Codec));
    }
}

#[test]
fn anchor_count_is_bounded() {
    let f = Setup::new();
    let short = f.anchor(&f.a, 1, 1, 1);
    let mut long = short.clone();
    long.predecessor = Some((SpaceId([1; 32]), 1));
    for anchor in [short, long] {
        let with = |n: usize| {
            let mut v = f.log().values[0].clone();
            v.anchors = vec![anchor.clone(); n];
            for (i, a) in v.anchors.iter_mut().enumerate() {
                a.device.0 = [0; 16];
                a.device.0[15] = i as u8;
            }
            KtEntry::decode(&KtEntry::Account(v).encode().unwrap())
        };
        assert!(with(MAX_KT_ANCHORS).is_ok());
        assert_eq!(
            with(MAX_KT_ANCHORS + 1),
            Err(CoreError::LimitExceeded { what: "TLS vector" })
        );
    }
}

/// A newer entry means "update the app". A wrong byte inside a known version is damage.
#[test]
fn unknown_version_is_not_called_damaged() {
    let f = Setup::new();
    let mut wire = KtEntry::Account(full(&f)).encode().unwrap();
    for (version, want) in [(0, 0), (2, 2)] {
        wire[1] = version;
        assert_eq!(
            KtEntry::decode(&wire),
            Err(CoreError::UnsupportedVersion(want))
        );
    }
    wire[1] = 1;
    for kind in [0, 4] {
        wire[2] = kind;
        assert_eq!(KtEntry::decode(&wire), Err(CoreError::Codec));
    }
    assert_eq!(KtEntry::decode(&[0]), Err(CoreError::Codec));
}

#[test]
fn labels_keep_accounts_tenants_and_epochs_apart() {
    let id = [7; 32];
    let label = kt_label(AccountId(id), 1);
    assert_eq!(label, [&[1][..], &id, &[0, 0, 0, 1]].concat());
    assert_ne!(label, kt_label(AccountId(id), 2));
    assert_ne!(label, kt_label_tenant(TenantId(id), 1));
}

// ---- Steps ----

#[test]
fn first_entry_is_exact() {
    let f = Setup::new();
    let good = f.log();
    assert_eq!(good.check_all(), Ok(()));
    let edits: [fn(&mut AccountKtValue); 7] = [
        |v| v.kt_seq = 2,
        |v| v.roster_version = 1,
        |v| v.installed.kt_seq = 0,
        |v| v.installed.from_set_seq = Some(1),
        |v| {
            v.pending = Some(PendingKt {
                roster_hash: v.roster_hash,
                kind: PendingKind::Expiry,
                set_seq: 1,
            })
        },
        |v| v.transition = KtTransition::RosterInstalled,
        |v| v.transition = KtTransition::PendingSet,
    ];
    for edit in edits {
        let mut log = good.clone();
        edit(&mut log.values[0]);
        assert_eq!(log.check_all(), REFUSED);
    }
    let mut log = good.clone();
    log.values[0].anchors = vec![f.anchor(&f.a, 1, 1, 1)];
    assert_eq!(log.check_all(), REFUSED);
    let crypto = f.p.crypto();
    let other = AccountId([9; 32]);
    assert_eq!(
        check_kt_history(LOG, other, &good.values, &good.chain, crypto),
        REFUSED
    );
    assert_eq!(
        check_kt_history(LOG, f.account(), &good.values, &[], crypto),
        Err(CoreError::RosterChainMissing)
    );
    assert_eq!(
        check_kt_history(LOG, f.account(), &[], &good.chain, crypto),
        REFUSED
    );
}

/// Every allowed step, then the same step with one field changed at a time.
#[test]
fn each_step_accepted_and_every_other_change_refused() {
    let f = Setup::new();
    let added = f.add(&f.g, &f.device(), &f.a);
    let recovery = f.recover(&f.g, &f.device(), &f.code);

    let mut base = f.log();
    base.push(base.seal(f.anchor(&f.a, 1, 5, 2)));
    let mut waiting = base.clone();
    let set = waiting.set(&recovery, PendingKind::UserRecovery);
    waiting.push(set.clone());

    let mut steps = Vec::new();
    let installed = base.install(&added);
    steps.push((base.clone(), installed));
    steps.push((base.clone(), base.seal(f.anchor(&f.b, 1, 6, 3))));
    let tombstone = KtTombstone::for_account(LOG, 0, base.last(), &f.a).unwrap();
    steps.push((
        base.clone(),
        base.blank(KtTransition::Relabelled(tombstone)),
    ));
    base.know(&recovery);
    steps.push((base, set));
    let stopped = waiting.stop(&recovery, &f.b);
    steps.push((waiting.clone(), stopped));
    let matured = waiting.mature(&recovery);
    steps.push((waiting.clone(), matured));
    let overtaken = waiting.install(&added);
    steps.push((waiting.clone(), overtaken));
    steps.push((waiting.clone(), waiting.seal(f.anchor(&f.b, 1, 6, 4))));

    let other = f.hash(&added);
    type Change = Box<dyn Fn(&mut AccountKtValue)>;
    let edits: [(&str, Change); 11] = [
        ("kt_seq same", Box::new(|v| v.kt_seq -= 1)),
        ("kt_seq skipped", Box::new(|v| v.kt_seq += 1)),
        ("kt_seq max", Box::new(|v| v.kt_seq = u64::MAX)),
        ("roster_version", Box::new(|v| v.roster_version += 1)),
        ("installed.kt_seq", Box::new(|v| v.installed.kt_seq += 1)),
        (
            "installed.from_set_seq",
            Box::new(|v| {
                v.installed.from_set_seq = match v.installed.from_set_seq {
                    Some(_) => None,
                    None => Some(1),
                }
            }),
        ),
        (
            "earlier start",
            Box::new(|v| v.installed.from_set_seq = Some(2)),
        ),
        (
            "pending",
            Box::new(move |v| {
                v.pending = match v.pending {
                    Some(_) => None,
                    None => Some(PendingKt {
                        roster_hash: other,
                        kind: PendingKind::SensitiveDevice,
                        set_seq: v.kt_seq,
                    }),
                }
            }),
        ),
        (
            "set_seq",
            Box::new(|v| match &mut v.pending {
                Some(p) => p.set_seq -= 1,
                None => v.kt_seq = 0,
            }),
        ),
        (
            "kind",
            Box::new(|v| match &mut v.pending {
                Some(p) => p.kind = PendingKind::TenantRecovery,
                None => v.kt_seq = 0,
            }),
        ),
        ("anchors", Box::new(|v| v.anchors.clear())),
    ];
    for (log, next) in &steps {
        assert_eq!(log.check(next), Ok(()), "{:?}", next.transition);
        for (what, edit) in &edits {
            let mut bad = next.clone();
            edit(&mut bad);
            if bad == *next {
                continue;
            }
            assert!(log.check(&bad).is_err(), "{what}: {:?}", next.transition);
        }
        for tag in [
            KtTransition::Genesis,
            KtTransition::RosterInstalled,
            KtTransition::PendingSet,
            KtTransition::PendingMatured,
            KtTransition::AnchorPublished,
        ] {
            if tag == next.transition {
                continue;
            }
            let mut bad = next.clone();
            bad.transition = tag.clone();
            assert!(log.check(&bad).is_err(), "{tag:?}: {:?}", next.transition);
        }
    }
}

/// The wait and where it began stay readable until the next list, whatever comes in between.
#[test]
fn installed_names_the_wait_until_the_next_list() {
    let f = Setup::new();
    let new = f.device();
    let recovery = f.recover(&f.g, &new, &f.code);
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let set = log.set(&recovery, PendingKind::UserRecovery);
    log.push(set);
    let matured = log.mature(&recovery);
    log.push(matured);
    let came = InstalledKt {
        kt_seq: 4,
        from_set_seq: Some(3),
    };
    assert_eq!(log.last().installed, came);

    log.push(log.seal(f.anchor(&new, 1, 6, 5)));
    let mut moved = log.note(&new, 2, 1);
    moved.predecessor = Some((SpaceId([1; 32]), 6));
    log.push(log.seal(moved.sign(LOG, &new).unwrap()));
    let tombstone = KtTombstone::for_account(LOG, 0, log.last(), &new).unwrap();
    log.push(log.blank(KtTransition::Relabelled(tombstone)));
    let expiring = f.edit(&recovery, |r| r.recovery_seal_key = vec![8; 1216]);
    // `edit` signs as `a`, which is no longer listed.
    let set = log.set(&expiring, PendingKind::SensitiveDevice);
    assert_eq!(log.check(&set), Err(CoreError::RosterUnauthorisedSigner));
    let again = f.recover(&recovery, &f.device(), &f.code);
    let set = log.set(&again, PendingKind::UserRecovery);
    log.push(set);
    assert_eq!(log.last().installed, came, "a later wait changes nothing");
    let stop = log.stop(&again, &new);
    log.push(stop);
    assert_eq!(log.last().installed, came);

    let added = f.add(&recovery, &f.device(), &new);
    let next = log.install(&added);
    log.push(next);
    assert_eq!(
        log.last().installed,
        InstalledKt {
            kt_seq: 10,
            from_set_seq: None
        }
    );
    // A later recovery replaces the list. Its own start counts, not the first one's.
    let later = f.recover(&added, &f.device(), &f.code);
    let set = log.set(&later, PendingKind::UserRecovery);
    log.push(set);
    let right = log.mature(&later);
    assert_eq!(
        right.installed,
        InstalledKt {
            kt_seq: 12,
            from_set_seq: Some(11)
        }
    );
    for wrong in [
        came,
        InstalledKt {
            from_set_seq: Some(3),
            ..right.installed
        },
    ] {
        let mut bad = right.clone();
        bad.installed = wrong;
        assert_eq!(log.check(&bad), REFUSED);
    }
    log.push(right);
    assert_eq!(log.check_all(), Ok(()));
}

/// Stopped, then another change waits: the list came from the second start, never the first.
#[test]
fn an_earlier_start_cannot_be_claimed() {
    let f = Setup::with(2, TenantAccountAccess::Immediate);
    let first = f.remove(&f.g, &f.b, &f.a);
    let second = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let mut log = f.log();
    let set = log.set(&first, PendingKind::SensitiveDevice);
    log.push(set);
    let stop = log.stop(&first, &f.b);
    log.push(stop);
    let set = log.set(&second, PendingKind::SensitiveDevice);
    log.push(set);
    let right = log.mature(&second);
    assert_eq!(right.installed.from_set_seq, Some(4));
    for wrong in [None, Some(1), Some(2), Some(3), Some(5)] {
        let mut bad = right.clone();
        bad.installed.from_set_seq = wrong;
        assert_eq!(log.check(&bad), REFUSED, "{wrong:?}");
    }
    let mut wrong_list = log.mature(&first);
    assert_eq!(log.check(&wrong_list), REFUSED);
    wrong_list.installed.from_set_seq = Some(2);
    assert_eq!(log.check(&wrong_list), REFUSED);
    log.push(right);
}

/// For each kind of change: the log and an established device agree on whether it waits.
#[test]
fn the_log_follows_the_devices_rule() {
    type Make = fn(&Setup) -> SignedRoster;
    use PendingKind::*;
    use TenantAccountAccess::{Delayed, Immediate};
    let cases: [(&str, usize, TenantAccountAccess, Make, Option<PendingKind>); 15] = [
        (
            "add",
            3,
            Immediate,
            |f| f.add(&f.g, &f.device(), &f.a),
            None,
        ),
        ("remove", 3, Immediate, |f| f.remove(&f.g, &f.b, &f.a), None),
        (
            "sign out",
            2,
            Immediate,
            |f| f.remove(&f.g, &f.b, &f.b),
            None,
        ),
        (
            "remove the last peer",
            2,
            Immediate,
            |f| f.remove(&f.g, &f.b, &f.a),
            Some(SensitiveDevice),
        ),
        (
            "remove every peer",
            3,
            Immediate,
            |f| {
                let n = f.without(&f.g, &[&f.b, &f.c]);
                n.sign(f.a.signer(), SignerKind::Device).unwrap()
            },
            Some(SensitiveDevice),
        ),
        (
            "own key",
            2,
            Immediate,
            |f| {
                f.edit(&f.g, |r| {
                    r.devices[0].signature_key = f.device().public_key().to_vec()
                })
            },
            None,
        ),
        (
            "recovery key",
            3,
            Immediate,
            |f| {
                f.edit(&f.g, |r| {
                    r.recovery_signers[0].signature_key = f.device().public_key().to_vec()
                })
            },
            Some(SensitiveDevice),
        ),
        (
            "seal key",
            3,
            Immediate,
            |f| f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]),
            Some(SensitiveDevice),
        ),
        (
            "company seal key",
            3,
            Immediate,
            |f| f.edit(&f.g, |r| r.tenant_seal_key = Some(vec![8; 1216])),
            Some(SensitiveDevice),
        ),
        (
            "company policy",
            3,
            Immediate,
            |f| {
                f.edit(&f.g, |r| {
                    r.recovery_signers[1]
                        .tenant_policy
                        .as_mut()
                        .unwrap()
                        .account_access = Delayed
                })
            },
            Some(SensitiveDevice),
        ),
        (
            "leave the company",
            3,
            Immediate,
            |f| {
                f.edit(&f.g, |r| {
                    r.recovery_signers.truncate(1);
                    r.tenant_seal_key = None;
                })
            },
            Some(SensitiveDevice),
        ),
        (
            "expiry",
            3,
            Immediate,
            |f| f.expire(&f.g, &f.b, &f.a),
            Some(Expiry),
        ),
        (
            "code",
            3,
            Immediate,
            |f| f.recover(&f.g, &f.device(), &f.code),
            Some(UserRecovery),
        ),
        (
            "company at once",
            3,
            Immediate,
            |f| f.recover(&f.g, &f.device(), &f.company),
            None,
        ),
        (
            "company delayed",
            3,
            Delayed,
            |f| f.recover(&f.g, &f.device(), &f.company),
            Some(TenantRecovery),
        ),
    ];
    for (what, devices, access, make, waits) in cases {
        let f = Setup::with(devices, access);
        let change = make(&f);
        let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
        view.effective(sample(T));
        let device = view.apply(change.clone(), sample(T + 10 * DAY), f.p.crypto());
        let mut log = f.log();
        let (install, set) = (
            log.install(&change),
            log.set(&change, waits.unwrap_or(SensitiveDevice)),
        );
        if waits.is_some() {
            assert!(
                matches!(device, Ok(RosterChange::PendingRecovery { .. })),
                "{what}: {device:?}"
            );
            assert_eq!(log.check(&install), REFUSED, "{what}");
            log.push(set);
            let install = log.install(&change);
            assert_eq!(log.check(&install), REFUSED, "{what}: wait skipped");
            let mature = log.mature(&change);
            log.push(mature);
        } else {
            assert_eq!(device, Ok(RosterChange::Applied), "{what}");
            log.push(install);
        }
    }
}

/// Stated gap: an entry alone doesn't show the 24-hour cool-off. A new device that removes another one
/// has to wait on the person's devices, and the log accepts both ways of writing that down.
#[test]
fn removal_in_the_cool_off_is_logged_either_way() {
    let f = Setup::new();
    let new = f.device();
    let added = f.add(&f.g, &new, &f.a);
    let removal = f.remove(&added, &f.b, &new);
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let at = sample(T + 10 * DAY);
    view.apply(added.clone(), at, f.p.crypto()).unwrap();
    assert!(matches!(
        view.apply(removal.clone(), at, f.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));

    let mut log = f.log();
    let install = log.install(&added);
    log.push(install);
    let mut direct = log.clone();
    let install = direct.install(&removal);
    direct.push(install);
    assert_eq!(direct.last().installed.from_set_seq, None);

    let set = log.set(&removal, PendingKind::SensitiveDevice);
    log.push(set);
    let mut stopped = log.clone();
    let mature = log.mature(&removal);
    log.push(mature);
    assert_eq!(log.last().installed.from_set_seq, Some(3));

    let stop = stopped.stop(&removal, &f.b);
    stopped.push(stop);
    assert_eq!(stopped.last().roster_version, 1);
    assert_eq!(stopped.last().pending, None);
    let again = stopped.set(&removal, PendingKind::SensitiveDevice);
    assert_eq!(stopped.check(&again), REFUSED);
    // spec/02 "Late changes": it may still apply once it no longer has to wait.
    let install = stopped.install(&removal);
    stopped.push(install);
    let message = PendingVetoMessage {
        veto: PendingVeto::sign(f.hash(&removal), &f.b).unwrap(),
        proposal: removal.clone(),
    };
    let sink = &mut gotthard_core::VecSink::default();
    view.apply_pending_veto(&message, at, f.p.crypto(), sink)
        .unwrap();
    let later = sample(T + 12 * DAY);
    assert_eq!(
        view.apply(removal, later, f.p.crypto()),
        Ok(RosterChange::AppliedDespiteVeto)
    );
}

/// A change that no device would ever hold back can't be shown as waiting.
#[test]
fn only_changes_that_can_wait_are_set() {
    let f = Setup::new();
    let mut log = f.log();
    for (change, kind) in [
        (f.add(&f.g, &f.device(), &f.a), PendingKind::SensitiveDevice),
        (
            f.recover(&f.g, &f.device(), &f.company),
            PendingKind::TenantRecovery,
        ),
    ] {
        let set = log.set(&change, kind);
        assert_eq!(log.check(&set), REFUSED);
    }
    let code = f.recover(&f.g, &f.device(), &f.code);
    let set = log.set(&code, PendingKind::UserRecovery);
    log.push(set);
    // One waiting change at a time.
    let other = f.recover(&f.g, &f.device(), &f.code);
    let set = log.set(&other, PendingKind::UserRecovery);
    assert_eq!(log.check(&set), REFUSED);
}

/// What may take effect while something waits (spec/02, as on a device).
#[test]
fn what_may_overtake_a_waiting_change() {
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let device = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let expiry = f.expire(&f.g, &f.b, &f.a);
    let add_by = |d: &Device| f.add(&f.g, &f.device(), d);
    let company = f.recover(&f.g, &f.device(), &f.company);
    let nothing = f.edit(&f.g, |_| {});
    // Signed by the company too, but it changes a key and so has to wait.
    let mut slow = f.recover(&f.g, &f.device(), &f.company).roster;
    slow.recovery_seal_key = vec![8; 1216];
    let slow = slow.sign(f.company.signer(), SignerKind::Recovery).unwrap();
    let cases = [
        ("device over code", &code, add_by(&f.b), true),
        ("company over code", &code, company.clone(), true),
        ("company over device", &device, company.clone(), false),
        ("company over expiry", &expiry, company.clone(), false),
        ("company over its own slow one", &slow, company, false),
        ("other device over device", &device, add_by(&f.b), true),
        ("same device over its own", &device, add_by(&f.a), false),
        ("same device over its expiry", &expiry, add_by(&f.a), true),
        ("empty change", &code, nothing, false),
        ("itself", &code, code.clone(), false),
        ("another waiting one", &code, device.clone(), false),
    ];
    for (what, pending, change, ok) in cases {
        let kind = if *pending == code {
            PendingKind::UserRecovery
        } else if *pending == slow {
            PendingKind::TenantRecovery
        } else if *pending == expiry {
            PendingKind::Expiry
        } else {
            PendingKind::SensitiveDevice
        };
        let mut log = f.log();
        let set = log.set(pending, kind);
        log.push(set);
        let install = log.install(&change);
        assert_eq!(log.check(&install).is_ok(), ok, "{what}");

        let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
        view.effective(sample(T));
        let at = sample(T + 10 * DAY);
        view.apply(pending.clone(), at, f.p.crypto()).unwrap();
        let result = view.apply(change, at, f.p.crypto());
        let installed = view.history().count() == 2;
        assert_eq!(installed, ok, "device, {what}: {result:?}");
        // What can't overtake doesn't take the waiting change's place either.
        if !ok {
            assert_eq!(view.pending().map(|p| p.0), Some(pending), "{what}");
        }
        assert!(view.pending().is_none() == ok, "device, {what}: {result:?}");
    }
}

/// The company overtakes a stopped change or the person's own code recovery. Whoever checks the
/// log needs that list too, although the server no longer delivers it with the device lists.
#[test]
fn an_overtaken_list_is_still_needed_to_check_the_log() {
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let device = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let company = f.recover(&f.g, &f.device(), &f.company);
    for (rival, kind, stopped) in [
        (&device, PendingKind::SensitiveDevice, true),
        (&code, PendingKind::UserRecovery, false),
    ] {
        let mut log = f.log();
        let set = log.set(rival, kind);
        log.push(set);
        if stopped {
            let stop = log.stop(rival, &f.b);
            log.push(stop);
        }
        let install = log.install(&company);
        log.push(install);
        assert_eq!(log.check_all(), Ok(()));
        log.chain.retain(|r| r != rival);
        assert_eq!(log.check_all(), Err(CoreError::RosterChainMissing));
    }
}

/// spec/02: one Stop ends every recovery under that list, and a stopped change never waits
/// again. The next list starts afresh.
#[test]
fn a_stop_holds_until_the_next_list() {
    let f = Setup::with(3, TenantAccountAccess::Delayed);
    let (one, two) = (
        f.recover(&f.g, &f.device(), &f.code),
        f.recover(&f.g, &f.device(), &f.code),
    );
    let company = f.recover(&f.g, &f.device(), &f.company);
    let mut log = f.log();
    let set = log.set(&one, PendingKind::UserRecovery);
    log.push(set);
    // The stop may name another recovery under the same list.
    let mut sibling = log.clone();
    let stop = sibling.stop(&two, &f.b);
    sibling.push(stop);
    let stop = log.stop(&one, &f.b);
    log.push(stop);
    for log in [&mut log, &mut sibling] {
        for (r, kind) in [
            (&one, PendingKind::UserRecovery),
            (&two, PendingKind::UserRecovery),
            (&company, PendingKind::TenantRecovery),
        ] {
            let set = log.set(r, kind);
            assert_eq!(log.check(&set), REFUSED);
        }
    }
    // A change by a device may still wait. Its stop ends only that one.
    let device = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let set = log.set(&device, PendingKind::SensitiveDevice);
    log.push(set);
    let stop = log.stop(&device, &f.b);
    log.push(stop);
    let set = log.set(&device, PendingKind::SensitiveDevice);
    assert_eq!(log.check(&set), REFUSED);

    let added = f.add(&f.g, &f.device(), &f.a);
    let install = log.install(&added);
    log.push(install);
    let fresh = f.recover(&added, &f.device(), &f.code);
    let set = log.set(&fresh, PendingKind::UserRecovery);
    log.push(set);
}

/// After a Stop, a company whose policy says "at once" doesn't get in at once either.
#[test]
fn a_stop_also_holds_back_the_company() {
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let company = f.recover(&f.g, &f.device(), &f.company);
    let mut log = f.log();
    let set = log.set(&code, PendingKind::UserRecovery);
    log.push(set);
    let stop = log.stop(&code, &f.b);
    log.push(stop);
    let install = log.install(&company);
    assert_eq!(log.check(&install), REFUSED);
}

/// What a device does after a Stop is what the log allows after it.
#[test]
fn after_a_stop_the_log_follows_the_device() {
    use PendingKind::*;
    let now = sample(T + 10 * DAY);
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let sibling = f.recover(&f.g, &f.device(), &f.code);
    let company = f.recover(&f.g, &f.device(), &f.company);
    let key = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let other_key = f.edit(&f.g, |r| r.recovery_seal_key = vec![9; 1216]);
    let expiry = f.expire(&f.g, &f.c, &f.a);
    let add = f.add(&f.g, &f.device(), &f.a);
    let remove = f.remove(&f.g, &f.c, &f.a);
    let kind = |r: &SignedRoster| match r {
        r if r.reason == ChangeReason::Expiry => Expiry,
        r if r.signer_kind == SignerKind::Device => SensitiveDevice,
        r if *r == company => TenantRecovery,
        _ => UserRecovery,
    };
    // Waiting, named by the Stop.
    let stops = [
        (&code, &code),
        (&code, &sibling),
        (&key, &key),
        (&expiry, &expiry),
    ];
    let nexts = [
        &code, &sibling, &company, &key, &other_key, &expiry, &add, &remove,
    ];
    for (waiting, named) in stops {
        for next in nexts {
            let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
            view.effective(sample(T));
            view.apply(waiting.clone(), now, f.p.crypto()).unwrap();
            let veto = PendingVeto::sign(f.hash(named), &f.b).unwrap();
            let message = PendingVetoMessage {
                proposal: named.clone(),
                veto,
            };
            let sink = &mut gotthard_core::VecSink::default();
            view.apply_pending_veto(&message, now, f.p.crypto(), sink)
                .unwrap();
            assert!(view.pending().is_none());
            let result = view.apply(next.clone(), now, f.p.crypto());
            let installed = view.history().count() == 2;
            let waits = view.pending().is_some();

            let mut log = f.log();
            let set = log.set(waiting, kind(waiting));
            log.push(set);
            let stop = log.stop(named, &f.b);
            log.push(stop);
            let what = format!("{:?} {:?}: {result:?}", kind(named), kind(next));
            let install = log.install(next);
            assert_eq!(log.check(&install).is_ok(), installed, "{what}");
            // The log may show a wait that only some devices need, so compare one way there.
            let set = log.set(next, kind(next));
            let may_wait = log.check(&set).is_ok();
            assert!(may_wait || !waits, "{what}");
            assert!(!may_wait || waits || installed, "{what}");
        }
    }
}

#[test]
fn a_stop_needs_its_evidence() {
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let device = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let mut log = f.log();
    let nothing_waits = log.stop(&code, &f.b);
    assert_eq!(log.check(&nothing_waits), REFUSED);
    let set = log.set(&code, PendingKind::UserRecovery);
    log.push(set);
    let stranger = log.stop(&code, &f.device());
    assert_eq!(
        log.check(&stranger),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    let good = log.stop(&code, &f.b);
    let mut forged = good.clone();
    let KtTransition::PendingVetoed(veto) = &mut forged.transition else {
        unreachable!()
    };
    veto.sig[0] ^= 1;
    assert_eq!(log.check(&forged), Err(CoreError::RosterBadSignature));
    // A Stop of something else doesn't stop the recovery.
    let other = log.stop(&device, &f.b);
    assert_eq!(log.check(&other), REFUSED);
    // Neither does one that only refuses old messages to the company.
    let company = f.recover(&f.g, &f.device(), &f.company);
    let early_no = log.stop(&company, &f.b);
    assert!(log.check(&early_no).is_err());
    log.push(good);
}

/// A Stop of a recovery doesn't stop a device's change.
#[test]
fn a_recovery_stop_does_not_clear_a_device_change() {
    let f = Setup::new();
    let code = f.recover(&f.g, &f.device(), &f.code);
    let device = f.edit(&f.g, |r| r.recovery_seal_key = vec![8; 1216]);
    let mut log = f.log();
    let set = log.set(&device, PendingKind::SensitiveDevice);
    log.push(set);
    let stop = log.stop(&code, &f.b);
    assert_eq!(log.check(&stop), REFUSED);
}

/// Why a change whose Stop is in the log must never be accepted later (spec/02): the device and
/// the log would part for good.
#[test]
fn accepting_a_logged_stop_would_part_device_and_log() {
    let f = Setup::with(2, TenantAccountAccess::Immediate);
    let crypto = f.p.crypto();
    let removal = f.remove(&f.g, &f.b, &f.a);
    let mut log = f.log();
    let set = log.set(&removal, PendingKind::SensitiveDevice);
    log.push(set);
    let stop = log.stop(&removal, &f.b);
    log.push(stop);

    let mut view = RosterView::genesis(f.g.clone(), crypto).unwrap();
    view.effective(sample(T));
    let at = sample(T + 10 * DAY);
    view.apply(removal.clone(), at, crypto).unwrap();
    let sink = &mut gotthard_core::VecSink::default();
    let message = PendingVetoMessage {
        veto: PendingVeto::sign(f.hash(&removal), &f.b).unwrap(),
        proposal: removal.clone(),
    };
    view.apply_pending_veto(&message, at, crypto, sink).unwrap();
    assert_eq!(
        view.accept_denied_change(f.hash(&removal), at, crypto, sink),
        Ok(RosterChange::Applied)
    );
    let again = log.set(&removal, PendingKind::SensitiveDevice);
    assert_eq!(log.check(&again), REFUSED);
    let at_once = log.install(&removal);
    assert_eq!(log.check(&at_once), REFUSED);
    let later = f.add(&removal, &f.device(), &f.a);
    view.apply(later.clone(), at, crypto).unwrap();
    let next = log.install(&later);
    assert_eq!(log.check(&next), REFUSED);
    // What the person does instead: sign a new removal.
    let mut fresh = f.without(&f.g, &[&f.b]);
    fresh.recovery_seal_key = vec![9; 1216];
    let fresh = fresh.sign(f.a.signer(), SignerKind::Device).unwrap();
    let set = log.set(&fresh, PendingKind::SensitiveDevice);
    log.push(set);
}

/// Why the server may log a removal as waiting only if it really waits (spec/08): the log can't
/// be corrected, and the removed device can overtake.
#[test]
fn a_removal_logged_as_waiting_can_be_overtaken() {
    let f = Setup::new();
    let removal = f.remove(&f.g, &f.b, &f.a);
    let mut log = f.log();
    let set = log.set(&removal, PendingKind::SensitiveDevice);
    log.push(set);
    let corrected = log.install(&removal);
    assert_eq!(log.check(&corrected), REFUSED);
    let thief = log.install(&f.add(&f.g, &f.device(), &f.b));
    log.push(thief);
    let after = log.install(&removal);
    assert!(log.check(&after).is_err());
}

/// Whatever a device accepts in a long life must fit into the log.
#[test]
fn everything_a_device_accepts_fits_into_the_log() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut pick = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) as usize % n
    };
    let [mut at_once, mut waited, mut matured, mut stopped, mut sealed] = [0; 5];
    for life in 0..40 {
        let access = if life % 2 == 0 {
            TenantAccountAccess::Immediate
        } else {
            TenantAccountAccess::Delayed
        };
        let f = Setup::with(1 + life % 3, access);
        let crypto = f.p.crypto();
        let sink = &mut gotthard_core::VecSink::default();
        let spare: Vec<Device> = (0..30).map(|_| f.device()).collect();
        let known: Vec<&Device> = [&f.a, &f.b, &f.c].into_iter().chain(&spare).collect();
        let mut view = RosterView::genesis(f.g.clone(), crypto).unwrap();
        let mut now = T;
        view.effective(sample(now));
        let mut log = f.log();
        let mut current = f.g.clone();
        for (step, fresh) in spare.iter().enumerate() {
            now += [1_800, 20 * 3_600, 2 * DAY, 4 * DAY][pick(4)];
            let waiting = view.pending().map(|p| p.0.clone());
            view.effective(sample(now));
            let on = |list: &SignedRoster| -> Vec<&Device> {
                let listed = |d: &&Device| list.roster.devices.iter().any(|e| e.device == d.id);
                known.iter().copied().filter(listed).collect()
            };
            let mut listed = on(&current);
            if let Some(change) = waiting {
                if view.pending().is_none() {
                    let v = log.mature(&change);
                    log.push(v);
                    current = change;
                    listed = on(&current);
                    matured += 1;
                } else if pick(4) == 0 {
                    let by = listed[pick(listed.len())];
                    view.deny_pending(f.hash(&change), by.signer(), sample(now), crypto, sink)
                        .unwrap();
                    let v = log.stop(&change, by);
                    log.push(v);
                    stopped += 1;
                }
            }
            let (signer, target) = (listed[pick(listed.len())], listed[pick(listed.len())]);
            if pick(5) == 0 {
                log.push(log.seal(log.note(signer, 1, step as u64)));
                sealed += 1;
                continue;
            }
            let signed = |r: DeviceRoster| r.sign(signer.signer(), SignerKind::Device).unwrap();
            let has_company = current.roster.recovery_signers.len() == 2;
            let change = match pick(9) {
                0 | 1 => f.add(&current, fresh, signer),
                2 | 3 if listed.len() > 1 => f.remove(&current, target, signer),
                4 if signer.id != target.id => f.expire(&current, target, signer),
                5 => f.recover(&current, fresh, &f.code),
                6 if has_company => f.recover(&current, fresh, &f.company),
                7 => {
                    let mut n = f.next(&current);
                    if has_company {
                        n.recovery_signers.truncate(1);
                        n.tenant_seal_key = None;
                    } else {
                        n.recovery_signers = f.g.roster.recovery_signers.clone();
                        n.tenant_seal_key = f.g.roster.tenant_seal_key.clone();
                    }
                    signed(n)
                }
                _ => {
                    let mut n = f.next(&current);
                    n.recovery_seal_key = vec![pick(250) as u8; 1216];
                    signed(n)
                }
            };
            match view.apply(change.clone(), sample(now), crypto) {
                Ok(
                    RosterChange::Applied
                    | RosterChange::RecoveryCancelled
                    | RosterChange::AppliedDespiteVeto,
                ) => {
                    let v = log.install(&change);
                    log.push(v);
                    current = change;
                    at_once += 1;
                }
                Ok(RosterChange::PendingRecovery { .. }) if log.last().pending.is_none() => {
                    let kind = if change.reason == ChangeReason::Expiry {
                        PendingKind::Expiry
                    } else if change.signer_kind == SignerKind::Device {
                        PendingKind::SensitiveDevice
                    } else if change.signer_key == f.code.public_key() {
                        PendingKind::UserRecovery
                    } else {
                        PendingKind::TenantRecovery
                    };
                    let v = log.set(&change, kind);
                    log.push(v);
                    waited += 1;
                }
                _ => {}
            }
            assert_eq!(log.last().roster_hash, f.hash(&current));
        }
    }
    // Every kind of step really happened.
    for (count, least) in [
        (at_once, 200),
        (waited, 150),
        (matured, 80),
        (stopped, 40),
        (sealed, 100),
    ] {
        assert!(count >= least, "{count} < {least}");
    }
}

/// The lists themselves are checked, not only their hashes.
#[test]
fn lists_must_verify() {
    let f = Setup::new();
    let mut log = f.log();
    let unsigned = f
        .next(&f.g)
        .sign(f.device().signer(), SignerKind::Device)
        .unwrap();
    let next = log.install(&unsigned);
    assert_eq!(log.check(&next), Err(CoreError::RosterUnauthorisedSigner));
    let added = f.add(&f.g, &f.device(), &f.a);
    let later = f.add(&added, &f.device(), &f.a);
    let next = log.install(&later);
    assert_eq!(log.check(&next), Err(CoreError::RosterChainMissing));
    let next = log.install(&added);
    log.chain.retain(|r| *r != added);
    assert_eq!(log.check(&next), Err(CoreError::RosterChainMissing));
}

/// Late removal data waits on the devices, so the log may not show it as immediate.
#[test]
fn late_removal_data_always_waits() {
    let f = Setup::new();
    let new = f.device();
    let recovery = f.recover(&f.g, &new, &f.code);
    let mut log = f.log();
    let set = log.set(&recovery, PendingKind::UserRecovery);
    log.push(set);
    let mature = log.mature(&recovery);
    log.push(mature);
    let mut late = f.next(&recovery);
    let manifest = gotthard_core::frontier::build(&[[8; 32]], f.p.crypto()).unwrap();
    late.removals = vec![RemovalSeal {
        authored_root: Some(manifest.root()),
        authored_count: 1,
        ..RemovalSeal::unsealed(&entry(&f.b))
    }];
    let late = late.sign(new.signer(), SignerKind::Device).unwrap();
    let install = log.install(&late);
    assert_eq!(log.check(&install), REFUSED);
    let set = log.set(&late, PendingKind::SensitiveDevice);
    log.push(set);
}

/// A stolen phone publishes one seal anchor after another. The laptop can still remove it.
#[test]
fn a_full_log_never_blocks_a_removal() {
    let f = Setup::new();
    let mut log = f.log();
    for seq in 2..=MAX_HISTORY_WALK as u64 + 1 {
        let v = log.seal(log.note(&f.b, 1, seq));
        log.values.push(v);
    }
    let out = log.install(&f.remove(&f.g, &f.b, &f.a));
    log.push(out);
}

/// Nobody can make the check fail by adding lists that no entry names.
/// A stolen phone sends list after list. Anna's removal builds on the last one and still gets
/// into the next entry.
#[test]
fn many_lists_in_a_row_fit_into_one_entry() {
    let f = Setup::new();
    let mut lists = vec![f.g.clone()];
    for i in 0..100u8 {
        let newest = lists.last().unwrap();
        let mut empty = f.next(newest);
        empty.recovery_seal_key = vec![1; 1216];
        let signer = if i % 2 == 0 { &f.b } else { &f.a };
        lists.push(empty.sign(signer.signer(), SignerKind::Device).unwrap());
    }
    let removal = f.remove(lists.last().unwrap(), &f.b, &f.a);
    lists.push(removal.clone());

    let mut one = f.log();
    one.push(one.seal(f.anchor(&f.b, 1, 5, 2)));
    let mut many = one.clone();
    one.chain = lists.clone();
    let entry = one.install(&removal);
    assert_eq!(one.check(&entry), Ok(()));
    for list in &lists[1..] {
        let next = many.install(list);
        many.values.push(next);
    }
    assert_eq!(many.check_all(), Ok(()));
    let (a, b) = (entry.clone(), many.last());
    assert_eq!((a.roster_hash, a.roster_version), (b.roster_hash, 101));

    // Every list in between has to be shown.
    for hidden in [1, 50, 100] {
        let mut gap = one.clone();
        gap.chain.remove(hidden);
        assert_eq!(gap.check(&entry), Err(CoreError::RosterChainMissing));
    }
    // The history goes on from the last list.
    one.push(entry);
    let next = one.install(&f.add(&removal, &f.device(), &f.a));
    one.push(next);
}

#[test]
fn a_row_of_lists_keeps_the_rules_of_each_list() {
    let f = Setup::new();
    let same = |parent: &SignedRoster| f.edit(parent, |_| ());
    let one = same(&f.g);
    let check = |lists: &[&SignedRoster]| {
        let mut log = f.log();
        for list in lists {
            log.know(list);
        }
        let next = log.install(lists.last().unwrap());
        log.check(&next)
    };
    let two = same(&one);
    assert_eq!(check(&[&one, &two]), Ok(()));
    // One that has to wait, at the end, in the middle and at the start.
    let waits = f.expire(&one, &f.c, &f.a);
    assert_eq!(check(&[&one, &waits]), REFUSED);
    assert_eq!(check(&[&one, &waits, &same(&waits)]), REFUSED);
    let first = f.expire(&f.g, &f.c, &f.a);
    assert_eq!(check(&[&first, &same(&first)]), REFUSED);
    // The company's immediate recovery gets its own entry.
    let recovery = f.recover(&f.g, &f.device(), &f.company);
    assert_eq!(check(&[&recovery]), Ok(()));
    let later = f.recover(&one, &f.device(), &f.company);
    assert_eq!(check(&[&one, &later]), REFUSED);
    let new = f.device();
    let recovery = f.recover(&f.g, &new, &f.company);
    let after = f.add(&recovery, &f.device(), &new);
    assert_eq!(check(&[&recovery, &after]), REFUSED);
    // A list signed by a device that an earlier one in the row removed.
    let gone = f.remove(&f.g, &f.b, &f.a);
    let mut by_gone = f.next(&gone);
    by_gone.recovery_seal_key = vec![1; 1216];
    let by_gone = by_gone.sign(f.b.signer(), SignerKind::Device).unwrap();
    assert!(check(&[&gone, &by_gone]).is_err());
    // A row that starts from an older list, not from the one in effect.
    let mut log = f.log();
    let installed = log.install(&one);
    log.push(installed);
    let other = f.remove(&f.g, &f.c, &f.a);
    let end = same(&same(&other));
    for list in [&other, &same(&other), &end] {
        log.know(list);
    }
    let next = log.install(&end);
    assert!(log.check(&next).is_err());
}

/// The first list has to be allowed to overtake the waiting change. The others follow it.
#[test]
fn a_row_of_lists_can_overtake_a_waiting_change() {
    let f = Setup::new();
    let mut log = f.log();
    let waiting = f.recover(&f.g, &f.device(), &f.code);
    let set = log.set(&waiting, PendingKind::UserRecovery);
    log.push(set);
    let removal = f.remove(&f.g, &f.b, &f.a);
    let end = f.edit(&removal, |_| ());
    let alone = log.clone().install(&removal);
    log.know(&removal);
    let row = log.install(&end);
    assert_eq!(log.check(&row), log.check(&alone));
    let addition = f.add(&f.g, &f.device(), &f.a);
    let end = f.edit(&addition, |_| ());
    let alone = log.clone().install(&addition);
    log.know(&addition);
    let row = log.install(&end);
    assert_eq!(log.check(&row), log.check(&alone));
}

#[test]
fn lists_that_no_entry_names_do_no_harm() {
    let f = Setup::new();
    let mut junk = f.g.clone();
    junk.signer_key = vec![0; 40];
    let mut short = f.g.clone();
    short.roster.recovery_seal_key = vec![1; 10];
    let mut log = f.log();
    log.chain = vec![junk; MAX_HISTORY_WALK + 1];
    log.chain.push(short.clone());
    log.chain.push(f.g.clone());
    assert_eq!(log.check_all(), Ok(()));
    // An entry that needs such a list is still refused.
    log.chain = vec![short];
    assert_eq!(log.check_all(), Err(CoreError::RosterChainMissing));
}

/// An account that had no log until now is entered list by list, from version 0 on.
#[test]
fn an_existing_account_is_entered_from_its_first_list() {
    let f = Setup::new();
    let one = f.add(&f.g, &f.device(), &f.a);
    let two = f.edit(&one, |r| r.recovery_seal_key = vec![8; 1216]);
    let three = f.recover(&two, &f.device(), &f.code);
    let mut log = f.log();
    let v = log.install(&one);
    log.push(v);
    for (list, kind) in [
        (&two, PendingKind::SensitiveDevice),
        (&three, PendingKind::UserRecovery),
    ] {
        let v = log.set(list, kind);
        log.push(v);
        let v = log.mature(list);
        log.push(v);
    }
    let mut from_the_middle = f.log();
    from_the_middle.know(&one);
    from_the_middle.values[0].roster_version = 1;
    from_the_middle.values[0].roster_hash = f.hash(&one);
    assert!(from_the_middle.check_all().is_err());
}

#[test]
fn first_list_must_be_signed_by_its_own_device() {
    let mut f = Setup::new();
    let first = f.g.roster.clone();
    f.g = first.sign(f.device().signer(), SignerKind::Device).unwrap();
    assert_eq!(
        f.log().check_all(),
        Err(CoreError::RosterUnauthorisedSigner)
    );
}

// ---- Seal anchors ----

#[test]
fn anchor_rules() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    log.push(log.seal(f.anchor(&f.b, 1, 5, 3)));
    let with = |edit: &dyn Fn(&mut SealAnchor)| {
        let mut a = log.note(&f.a, 1, 6);
        edit(&mut a);
        log.check(&log.seal(a.sign(LOG, &f.a).unwrap()))
    };
    let before = (SpaceId([1; 32]), 5);
    assert_eq!(with(&|_| {}), Ok(()));
    assert_eq!(with(&|a| a.account_epoch = 5), REFUSED);
    assert_eq!(with(&|a| a.kt_seq = 2), REFUSED);
    assert_eq!(with(&|a| a.replaces = 0), REFUSED);
    assert_eq!(with(&|a| a.replaces = 3), REFUSED, "another device's");
    assert_eq!(with(&|a| a.predecessor = Some(before)), REFUSED);
    let moved = |a: &mut SealAnchor, from| {
        a.account_group = SpaceId([2; 32]);
        a.account_epoch = 1;
        a.predecessor = from;
    };
    assert_eq!(with(&|a| moved(a, Some(before))), Ok(()));
    assert_eq!(with(&|a| moved(a, None)), REFUSED);
    assert_eq!(with(&|a| moved(a, Some((before.0, 4)))), REFUSED);
    assert_eq!(with(&|a| moved(a, Some((SpaceId([3; 32]), 5)))), REFUSED);

    // The first anchor of a device replaces nothing.
    let mut first = f.anchor(&f.c, 2, 1, 4);
    for (from, replaces, expected) in [
        (None, 0, Ok(())),
        (None, 2, REFUSED),
        (Some(before), 0, REFUSED),
    ] {
        first.predecessor = from;
        first.replaces = replaces;
        first = first.sign(LOG, &f.c).unwrap();
        assert_eq!(log.check(&log.seal(first.clone())), expected);
    }

    // Each device replaces only its own.
    let mut both = log.seal(log.note(&f.a, 1, 6));
    both.anchors.retain(|a| a.device != f.b.id);
    assert_eq!(log.check(&both), REFUSED);
    both.anchors.push(log.note(&f.b, 1, 6));
    both.anchors.sort_by_key(|a| a.device);
    assert_eq!(log.check(&both), Ok(()));
    let none = log.blank(KtTransition::AnchorPublished);
    assert_eq!(log.check(&none), REFUSED);
}

#[test]
fn anchor_is_signed_by_its_device() {
    let f = Setup::new();
    let log = f.log();
    let good = f.anchor(&f.a, 1, 5, 2);
    let mut claimed = f.anchor(&f.b, 1, 5, 2);
    claimed.device = f.a.id;
    let edits: [fn(&mut SealAnchor); 8] = [
        |a| a.group_info_hash[0] ^= 1,
        |a| a.history_seal_hash[0] ^= 1,
        |a| a.account_epoch += 1,
        |a| a.account_group = SpaceId([7; 32]),
        |a| a.replaces += 1,
        |a| a.after_epoch += 1,
        |a| a.after_root[0] ^= 1,
        |a| a.signature[0] ^= 1,
    ];
    let mut bad = vec![claimed, f.anchor(&f.device(), 1, 5, 2)];
    bad.extend(edits.map(|edit| {
        let mut a = good.clone();
        edit(&mut a);
        a
    }));
    for a in bad {
        assert_eq!(log.check(&log.seal(a)), Err(CoreError::KtAnchorInvalid));
    }
    assert_eq!(log.check(&log.seal(good.clone())), Ok(()));
    let (key, crypto) = (f.a.public_key(), f.p.crypto());
    assert_eq!(good.verify(LOG, f.account(), key, crypto), Ok(()));
    assert_eq!(
        good.verify(LOG, AccountId([1; 32]), key, crypto),
        Err(CoreError::KtAnchorInvalid)
    );
}

/// A stolen device can't lock the others out with a huge epoch.
#[test]
fn huge_epoch_anchor_is_harmless() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.c, 1, u64::MAX, 2)));
    log.push(log.seal(f.anchor(&f.a, 1, 5, 3)));
}

/// An epoch can go back when the device changes group in between, so only `kt_seq` says which
/// anchor is newer.
#[test]
fn anchor_epoch_can_go_back_through_another_group() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 10, 2)));
    for (group, epoch, from) in [(2, 1, (1, 10)), (1, 5, (2, 1))] {
        let mut anchor = log.note(&f.a, group, epoch);
        anchor.predecessor = Some((SpaceId([from.0; 32]), from.1));
        log.push(log.seal(anchor.sign(LOG, &f.a).unwrap()));
    }
}

/// After a lost answer, the device must look for its own anchor first (spec/08).
#[test]
fn the_same_seal_is_not_entered_twice() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 10, 2)));
    assert_eq!(log.check(&log.seal(log.note(&f.a, 1, 10))), REFUSED);
}

/// Laptop and tablet sign at the same time, or the laptop goes offline: the same bytes count
/// later too. Only the number of the entry is the log's own.
#[test]
fn a_waiting_anchor_still_counts_after_other_entries() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let mut waiting = log.note(&f.a, 1, 6);
    log.push(log.seal(log.note(&f.b, 1, 6)));
    let removed = log.install(&f.remove(&f.g, &f.c, &f.b));
    log.push(removed);
    assert_eq!(log.check(&log.seal(waiting.clone())), REFUSED);
    waiting.kt_seq = log.last().kt_seq + 1;
    log.push(log.seal(waiting));
}

#[test]
fn an_old_anchor_never_counts_again() {
    let f = Setup::new();
    let mut log = f.log();
    let again = |log: &Log, old: &SealAnchor| {
        let mut a = old.clone();
        a.kt_seq = log.last().kt_seq + 1;
        log.check(&log.seal(a))
    };
    // Two for the same predecessor: whichever enters first ends the other.
    let (first, rival) = (log.note(&f.a, 1, 5), log.note(&f.a, 1, 6));
    log.push(log.seal(first.clone()));
    assert_eq!(again(&log, &rival), REFUSED);
    // Through another group and back, so that group and epoch would fit once more.
    for (group, epoch, from) in [(2, 1, (1, 5)), (1, 4, (2, 1))] {
        let mut a = log.note(&f.a, group, epoch);
        a.predecessor = Some((SpaceId([from.0; 32]), from.1));
        log.push(log.seal(a.sign(LOG, &f.a).unwrap()));
        assert_eq!(again(&log, &first), REFUSED);
        assert_eq!(again(&log, &rival), REFUSED);
    }
    // A new key for the same device starts no new count, even when its old anchor is gone.
    let mut new = f.device();
    new.id = f.a.id;
    let rotated = f.edit(&f.g, |r| {
        r.devices[0].signature_key = new.public_key().to_vec()
    });
    let v = log.install(&rotated);
    log.push(v);
    let mut v = log.install(&f.add(&rotated, &f.device(), &f.b));
    v.anchors.clear();
    log.push(v);
    let mut fresh = log.note(&new, 1, 9);
    assert_eq!(log.check(&log.seal(fresh.clone())), Ok(()));
    fresh.replaces = 0;
    let fresh = log.seal(fresh.sign(LOG, &new).unwrap());
    assert_eq!(log.check(&fresh), REFUSED);
}

#[test]
fn every_listed_device_can_seal_in_one_entry() {
    let f = Setup::new();
    let more: Vec<_> = (3..gotthard_core::MAX_DEVICES_PER_ACCOUNT)
        .map(|_| f.device())
        .collect();
    let list = f.edit(&f.g, |r| r.devices.extend(more.iter().map(entry)));
    let mut log = f.log();
    let v = log.install(&list);
    log.push(v);
    let all = |log: &Log, epoch| {
        let mut v = log.blank(KtTransition::AnchorPublished);
        let devices = [&f.a, &f.b, &f.c].into_iter().chain(&more);
        v.anchors = devices.map(|d| log.note(d, 1, epoch)).collect();
        v.anchors.sort_by_key(|a| a.device);
        v
    };
    let first = all(&log, 5);
    assert_eq!(first.anchors.len(), gotthard_core::MAX_DEVICES_PER_ACCOUNT);
    // One bad anchor spoils the entry, and nobody outside the list gets in.
    let mut bad = first.clone();
    bad.anchors[7].replaces = 1;
    assert_eq!(log.check(&bad), Err(CoreError::KtAnchorInvalid));
    let mut bad = first.clone();
    bad.anchors.push(log.note(&f.device(), 1, 5));
    bad.anchors.sort_by_key(|a| a.device);
    assert_eq!(log.check(&bad), Err(CoreError::KtAnchorInvalid));
    log.push(first);
    log.push(all(&log, 6));
}

/// The server holds back the note for an old copy and enters it after the phone was removed.
/// Who recovers must see the old copy's age, not the date of the entry.
#[test]
fn an_anchor_entered_late_looks_old() {
    let f = Setup::new();
    let mut log = f.log();
    let (removal_epoch, late_epoch) = (20, 50);
    let mut held = log.note(&f.a, 1, 5);
    held.after_epoch = 8;
    let mut held = held.sign(LOG, &f.a).unwrap();
    let v = log.install(&f.remove(&f.g, &f.c, &f.a));
    log.push(v);
    held.kt_seq = log.last().kt_seq + 1;
    log.push(log.seal(held));
    let page = |akd_epoch, root| EpochRoot {
        akd_epoch,
        root: [root; 32],
        logged_at: T,
    };
    let seen = log.last().anchors[0]
        .sealed(late_epoch, &page(8, 5))
        .unwrap();
    assert_eq!(seen, 8..=50);
    assert!(
        *seen.start() < removal_epoch,
        "may be from before the removal"
    );
    // Another page, and an epoch that didn't exist yet when the anchor was entered.
    for (entered, page) in [(50, page(8, 6)), (50, page(9, 5)), (8, page(8, 5))] {
        let refused = log.last().anchors[0].sealed(entered, &page);
        assert_eq!(refused, Err(CoreError::KtAnchorInvalid));
    }
}

/// A stolen phone can sign any number. Only its own anchor then proves nothing.
#[test]
fn an_anchor_from_the_future_stops_nobody() {
    let f = Setup::new();
    let mut log = f.log();
    let mut future = log.note(&f.b, 1, 5);
    future.after_epoch = u64::MAX;
    log.push(log.seal(future.sign(LOG, &f.b).unwrap()));
    let v = log.install(&f.remove(&f.g, &f.b, &f.a));
    log.push(v);
    log.push(log.seal(log.note(&f.a, 1, 6)));
    assert_eq!(log.check_all(), Ok(()));
}

/// A recovery keeps the old devices' anchors, the list after it drops them.
#[test]
fn recovery_keeps_the_anchors_of_the_list_before() {
    let f = Setup::new();
    let new = f.device();
    let recovery = f.recover(&f.g, &new, &f.code);
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let set = log.set(&recovery, PendingKind::UserRecovery);
    log.push(set);
    let mature = log.mature(&recovery);
    log.push(mature);
    assert_eq!(log.last().anchors.len(), 1);
    // A removed device can't publish any more.
    let late = log.seal(log.note(&f.a, 1, 6));
    assert_eq!(log.check(&late), Err(CoreError::KtAnchorInvalid));
    let added = f.add(&recovery, &f.device(), &new);
    let install = log.install(&added);
    assert!(install.anchors.is_empty());
    let mut kept = install.clone();
    kept.anchors = log.last().anchors.clone();
    assert_eq!(log.check(&kept), REFUSED);
    log.push(install);
}

#[test]
fn recovered_device_names_the_group_it_continues() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    log.push(log.seal(log.note(&f.a, 1, 6)));
    log.push(log.seal(f.anchor(&f.b, 1, 7, 4)));
    // A thief with `b` removes the others first, so their anchors leave the entry.
    let alone = f.remove(&f.g, &f.a, &f.b);
    let v = log.set(&alone, PendingKind::SensitiveDevice);
    log.push(v);
    let v = log.mature(&alone);
    log.push(v);
    let alone = f.remove(&alone, &f.c, &f.b);
    let v = log.set(&alone, PendingKind::SensitiveDevice);
    log.push(v);
    let v = log.mature(&alone);
    log.push(v);
    let (new, late) = (f.device(), f.device());
    let list = f.recover(&alone, &new, &f.code);
    let v = log.set(&list, PendingKind::UserRecovery);
    log.push(v);
    let v = log.mature(&list);
    log.push(v);
    assert!(log.last().anchors.iter().all(|a| a.device == f.b.id));
    let more = f.add(&list, &late, &new);
    let v = log.install(&more);
    log.push(v);

    let with = |by: &Device, group, from| {
        let mut a = log.note(by, group, 1);
        a.predecessor = from;
        log.check(&log.seal(a.sign(LOG, by).unwrap()))
    };
    let old = |epoch| Some((SpaceId([1; 32]), epoch));
    assert_eq!(with(&new, 2, old(6)), Ok(()));
    assert_eq!(with(&new, 2, old(7)), Ok(()));
    assert_eq!(with(&new, 2, None), Ok(()));
    assert_eq!(with(&new, 2, old(5)), REFUSED, "not the last one");
    assert_eq!(with(&new, 2, old(9)), REFUSED, "nobody sealed it");
    assert_eq!(with(&new, 2, Some((SpaceId([3; 32]), 6))), REFUSED);
    assert_eq!(with(&new, 1, old(6)), REFUSED, "the same group");
    assert_eq!(with(&late, 2, old(6)), REFUSED, "not from a recovery");

    // The device renews its key before its first anchor is in the log.
    let mut renewed = f.device();
    renewed.id = new.id;
    let mut next = f.next(&more);
    next.devices[0].signature_key = renewed.public_key().to_vec();
    let next = next.sign(new.signer(), SignerKind::Device).unwrap();
    let v = log.install(&next);
    log.push(v);
    let with = |by: &Device, from| {
        let mut a = log.note(by, 2, 1);
        a.predecessor = from;
        log.check(&log.seal(a.sign(LOG, by).unwrap()))
    };
    assert_eq!(with(&renewed, old(6)), Ok(()));
    assert_eq!(with(&renewed, old(5)), REFUSED);
    assert_eq!(with(&new, old(6)), Err(CoreError::KtAnchorInvalid));
    assert_eq!(with(&late, old(6)), REFUSED, "still not from a recovery");
}

/// A device that changed its key keeps its old anchor for one list, like a removed one.
#[test]
fn anchor_of_a_replaced_key_is_dropped_too() {
    let f = Setup::new();
    let rotated = f.edit(&f.g, |r| {
        r.devices[0].signature_key = f.device().public_key().to_vec()
    });
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let install = log.install(&rotated);
    log.push(install);
    assert_eq!(log.last().anchors.len(), 1);
    let added = f.add(&rotated, &f.device(), &f.b);
    let mut install = log.install(&added);
    assert_eq!(log.check(&install), REFUSED);
    install.anchors.clear();
    log.push(install);
}

// ---- Labels ----

#[test]
fn tombstone_needs_a_listed_device_and_the_next_entry_continues() {
    let f = Setup::new();
    let mut log = f.log();
    log.push(log.seal(f.anchor(&f.a, 1, 5, 2)));
    let last = log.last().clone();
    let with = |t: KtTombstone| log.check(&log.blank(KtTransition::Relabelled(t)));
    let good = KtTombstone::for_account(LOG, 0, &last, &f.a).unwrap();
    assert_eq!((good.kt_seq, good.successor_label_epoch), (2, 1));
    assert_eq!(with(good.clone()), Ok(()));
    let stranger = KtTombstone::for_account(LOG, 0, &last, &f.device()).unwrap();
    assert_eq!(with(stranger), Err(CoreError::RosterUnauthorisedSigner));
    let wrong_epoch = KtTombstone::for_account(LOG, 1, &last, &f.a).unwrap();
    assert_eq!(with(wrong_epoch), REFUSED);
    let older = KtTombstone::for_account(LOG, 0, &log.values[0], &f.a).unwrap();
    assert_eq!(with(older), REFUSED);
    let edits: [fn(&mut KtTombstone); 2] = [|t| t.signature[0] ^= 1, |t| t.signer = None];
    for (edit, want) in edits.into_iter().zip([
        CoreError::RosterBadSignature,
        CoreError::RosterUnauthorisedSigner,
    ]) {
        let mut t = good.clone();
        edit(&mut t);
        assert_eq!(with(t), Err(want));
    }
    assert_eq!(
        KtTombstone::for_account(LOG, u32::MAX, &last, &f.a),
        Err(CoreError::KtRollback)
    );

    // The caller has to bring the list that the entry names.
    let other = f.add(&f.g, &f.device(), &f.a);
    assert_eq!(
        good.verify_account(LOG, 0, &last, &other, f.p.crypto()),
        Err(CoreError::RosterChainMissing)
    );

    log.push(log.blank(KtTransition::Relabelled(good)));
    let again = KtTombstone::for_account(LOG, 0, log.last(), &f.a).unwrap();
    let next = log.blank(KtTransition::Relabelled(again));
    assert_eq!(log.check(&next), REFUSED);
    let second = KtTombstone::for_account(LOG, 1, log.last(), &f.a).unwrap();
    log.push(log.blank(KtTransition::Relabelled(second.clone())));
    let entry = KtEntry::Retired(second);
    assert_eq!(KtEntry::decode(&entry.encode().unwrap()), Ok(entry));
}

/// One stolen device can use up the renewals, but the account stays readable.
#[test]
fn labels_can_be_renewed_sixteen_times() {
    let f = Setup::new();
    let mut log = f.log();
    for epoch in 0..MAX_KT_LABEL_EPOCH {
        let t = KtTombstone::for_account(LOG, epoch, log.last(), &f.b).unwrap();
        log.push(log.blank(KtTransition::Relabelled(t)));
    }
    let full = MAX_KT_LABEL_EPOCH;
    let refused = KtTombstone::for_account(LOG, full, log.last(), &f.b);
    assert_eq!(refused, Err(CoreError::KtRollback));
    // A signed one is refused too, for the same reason and not for its signature.
    let mut forged = KtTombstone::for_account(LOG, 0, log.last(), &f.b).unwrap();
    forged.successor_label_epoch = full + 1;
    let next = log.blank(KtTransition::Relabelled(forged));
    assert_eq!(log.check(&next), REFUSED);
    // The account works on: the laptop removes the phone.
    let out = log.install(&f.remove(&f.g, &f.b, &f.a));
    log.push(out);
}

// ---- The name of the log ----

/// An anchor, a company's entry and a retired label count only in the log they were signed for.
#[test]
fn signatures_count_only_in_their_own_log() {
    let f = Setup::new();
    let crypto = f.p.crypto();
    let anchor = f.anchor(&f.a, 1, 5, 2);
    let verify = |log| anchor.verify(log, f.account(), f.a.public_key(), crypto);
    assert_eq!(verify(LOG), Ok(()));
    assert_eq!(verify(OTHER_LOG), Err(CoreError::KtAnchorInvalid));

    let mut log = f.log();
    let t = KtTombstone::for_account(LOG, 0, log.last(), &f.a).unwrap();
    let verify = |name| t.verify_account(name, 0, log.last(), &f.g, crypto);
    assert_eq!(verify(LOG), Ok(()));
    assert_eq!(verify(OTHER_LOG), Err(CoreError::RosterBadSignature));
    // The same through a whole history.
    log.push(log.seal(anchor));
    let check = |name| check_kt_history(name, f.account(), &log.values, &log.chain, crypto);
    assert_eq!(check(LOG), Ok(()));
    assert_eq!(check(OTHER_LOG), Err(CoreError::KtAnchorInvalid));

    let c = Company::new();
    let value = c.value(1, (1, [1; 32]), &c.key, &c.key);
    let check = |name| check_kt_tenant_successor(name, None, &value, c.p.crypto());
    assert_eq!(check(LOG), Ok(()));
    assert_eq!(check(OTHER_LOG), Err(CoreError::TenantSignatureInvalid));
    let t = KtTombstone::for_tenant(LOG, 0, &value, c.key.signer()).unwrap();
    let verify = |name| t.verify_tenant(name, 0, &value, c.p.crypto());
    assert_eq!(verify(LOG), Ok(()));
    assert_eq!(verify(OTHER_LOG), Err(CoreError::RosterBadSignature));
}

/// Nothing is signed for, or checked against, a name that no log can have.
#[test]
fn a_log_needs_a_valid_name() {
    let f = Setup::new();
    let c = Company::new();
    let value = c.value(1, (1, [1; 32]), &c.key, &c.key);
    let log = f.log();
    let long = "x".repeat(256);
    for name in ["", "two words", "a+b", &long] {
        let refused = CoreError::KtPolicyInvalid;
        let anchor = f.anchor(&f.a, 1, 5, 2);
        assert_eq!(anchor.sign(name, &f.a), Err(refused.clone()));
        assert_eq!(
            KtTombstone::for_account(name, 0, log.last(), &f.a),
            Err(refused.clone())
        );
        assert_eq!(
            check_kt_history(name, f.account(), &log.values, &log.chain, f.p.crypto()),
            Err(refused.clone())
        );
        assert_eq!(
            check_kt_tenant_successor(name, None, &value, c.p.crypto()),
            Err(refused)
        );
    }
}

// ---- Companies ----

struct Company {
    p: Provider,
    key: Device,
    id: TenantId,
}

impl Company {
    fn new() -> Self {
        let p = Provider::new().unwrap();
        let key = Device::generate(&p, AccountId([1; 32])).unwrap();
        Self {
            p,
            key,
            id: TenantId([7; 32]),
        }
    }

    fn policy(&self, set: (u64, [u8; 32]), key: &Device) -> SignedTenantPolicy {
        let policy = TenantRecoveryPolicy {
            account_access: TenantAccountAccess::Delayed,
            history: TenantHistoryRelease::AfterDelay,
            admin_set_version: set.0,
            admin_set_hash: set.1,
        };
        SignedTenantPolicy::sign(self.id, 1, policy, key.signer()).unwrap()
    }

    /// An entry that names `key`, signed by `signer`.
    fn value(
        &self,
        version: u64,
        set: (u64, [u8; 32]),
        key: &Device,
        signer: &Device,
    ) -> TenantKtValue {
        let anchor =
            TenantEnrolmentAnchor::new(self.id, key.public_key().to_vec(), vec![2; 1216]).unwrap();
        let policy = self.policy(set, key);
        TenantKtValue::sign(
            LOG,
            &anchor,
            version,
            &policy,
            signer.signer(),
            self.p.crypto(),
        )
        .unwrap()
    }

    fn check(&self, prev: Option<&TenantKtValue>, next: &TenantKtValue) -> Result<(), CoreError> {
        check_kt_tenant_successor(LOG, prev, next, self.p.crypto())
    }
}

#[test]
fn tenant_entries_follow_each_other() {
    let c = Company::new();
    let new = Device::generate(&c.p, AccountId([2; 32])).unwrap();
    let (none, one, two) = ((0, [0; 32]), (1, [1; 32]), (2, [2; 32]));
    let first = c.value(1, one, &c.key, &c.key);
    assert_eq!(
        first.policy_hash,
        c.policy(one, &c.key).hash(c.p.crypto()).unwrap()
    );
    assert_eq!(c.check(None, &first), Ok(()));
    let refused = Err(CoreError::TenantSignatureInvalid);
    assert_eq!(c.check(None, &c.value(1, one, &c.key, &new)), refused);
    assert_eq!(c.check(None, &c.value(2, one, &c.key, &c.key)), REFUSED);

    let next = |v, set, key: &Device, by: &Device| c.check(Some(&first), &c.value(v, set, key, by));
    assert_eq!(next(2, one, &c.key, &c.key), Ok(()));
    assert_eq!(next(2, two, &c.key, &c.key), Ok(()));
    assert_eq!(next(1, two, &c.key, &c.key), REFUSED);
    assert_eq!(next(3, two, &c.key, &c.key), REFUSED);
    assert_eq!(next(2, none, &c.key, &c.key), REFUSED);
    assert_eq!(next(2, (1, [9; 32]), &c.key, &c.key), REFUSED);
    // The old key names the new one, never the new one itself.
    assert_eq!(next(2, one, &new, &c.key), Ok(()));
    assert_eq!(next(2, one, &new, &new), refused);
    let rotated = c.value(2, one, &new, &c.key);
    let by_old = c.value(3, one, &c.key, &c.key);
    assert_eq!(c.check(Some(&rotated), &by_old), refused);

    let other = Company {
        id: TenantId([8; 32]),
        ..Company::new()
    };
    let foreign = other.value(2, one, &c.key, &c.key);
    assert_eq!(c.check(Some(&first), &foreign), REFUSED);
}

#[test]
fn tenant_entry_is_exact_and_fully_signed() {
    let c = Company::new();
    let good = c.value(1, (1, [1; 32]), &c.key, &c.key);
    let entry = KtEntry::Tenant(good.clone());
    let wire = entry.encode().unwrap();
    assert_eq!(wire[..3], [0, 1, 2]);
    assert_eq!(KtEntry::decode(&wire), Ok(entry));
    for len in [1215, 1217] {
        let mut bad = good.clone();
        bad.seal_key.resize(len, 0);
        let wire = KtEntry::Tenant(bad).encode().unwrap();
        assert!(KtEntry::decode(&wire).is_err());
    }
    // A length of 1,215 that leaves the last key byte to the next field.
    let mut short = wire.clone();
    let length = 3 + 32 + 8 + 32;
    assert_eq!(short[length..length + 2], [0x44, 0xc0]);
    short[length + 1] = 0xbf;
    assert_eq!(KtEntry::decode(&short), Err(CoreError::Codec));
    let edits: [fn(&mut TenantKtValue); 6] = [
        |v| v.tenant.0[0] ^= 1,
        |v| v.seal_key[0] ^= 1,
        |v| v.policy_hash[0] ^= 1,
        |v| v.admin_set_version += 1,
        |v| v.admin_set_hash[0] ^= 1,
        |v| v.signature[0] ^= 1,
    ];
    for edit in edits {
        let mut bad = good.clone();
        edit(&mut bad);
        assert_eq!(c.check(None, &bad), Err(CoreError::TenantSignatureInvalid));
    }
    let mut weak = good;
    weak.recovery_key = [0; 32];
    assert_eq!(c.check(None, &weak), Err(CoreError::Codec));
}

#[test]
fn tenant_entry_needs_a_policy_by_its_own_key() {
    let c = Company::new();
    let new = Device::generate(&c.p, AccountId([2; 32])).unwrap();
    let anchor =
        TenantEnrolmentAnchor::new(c.id, c.key.public_key().to_vec(), vec![2; 1216]).unwrap();
    let other = Company {
        id: TenantId([8; 32]),
        ..Company::new()
    };
    let set = (1, [1; 32]);
    for policy in [c.policy(set, &new), other.policy(set, &c.key)] {
        assert_eq!(
            TenantKtValue::sign(LOG, &anchor, 1, &policy, c.key.signer(), c.p.crypto()),
            Err(CoreError::TenantSignatureInvalid)
        );
    }
}

#[test]
fn tenant_tombstone_is_signed_by_the_current_key() {
    let c = Company::new();
    let new = Device::generate(&c.p, AccountId([2; 32])).unwrap();
    let last = c.value(1, (1, [1; 32]), &c.key, &c.key);
    let check = |t: &KtTombstone, epoch| t.verify_tenant(LOG, epoch, &last, c.p.crypto());
    let good = KtTombstone::for_tenant(LOG, 0, &last, c.key.signer()).unwrap();
    assert_eq!(check(&good, 0), Ok(()));
    assert_eq!(check(&good, 1), REFUSED);
    let forged = KtTombstone::for_tenant(LOG, 0, &last, new.signer()).unwrap();
    assert_eq!(check(&forged, 0), Err(CoreError::RosterBadSignature));
    let mut device = good;
    device.signer = Some(c.key.id);
    assert_eq!(check(&device, 0), Err(CoreError::RosterUnauthorisedSigner));

    let full = KtTombstone::for_tenant(LOG, MAX_KT_LABEL_EPOCH, &last, c.key.signer());
    assert_eq!(full, Err(CoreError::KtRollback));
    let newest = KtTombstone::for_tenant(LOG, MAX_KT_LABEL_EPOCH - 1, &last, c.key.signer());
    assert_eq!(check(&newest.unwrap(), MAX_KT_LABEL_EPOCH - 1), Ok(()));
}
