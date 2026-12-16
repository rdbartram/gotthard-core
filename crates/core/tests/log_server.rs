//! S0b T8c: the orders that only the log's server can keep (spec/08).
//!
//! `KtHistory` would accept most of the wrong orders too. So each test first shows with
//! `would_log` that the log's own rules allow the wrong entry, and then that the server doesn't
//! enter it. Every test runs with two different sets of settings.
use gotthard_core::{
    device::Device,
    kt::{
        check_kt_history, kt_label, AccountKtValue, KtEntry, KtTombstone, KtTransition, SealAnchor,
        KT_DIRECTORY_ORIGIN as LOG,
    },
    roster::*,
    AccountId, SpaceId, PROTOCOL_VERSION,
};
use gotthard_testkit::log_server::{
    BlobKind, Directory, LogServer, Outcome, Settings, Signer, Step, QUIET_LABEL,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, types::HashType, OpenMlsProvider};
use std::rc::Rc;

#[path = "support/removals.rs"]
mod removal_fixture;

const START: u64 = 1_000_000;
const DAY: u64 = NEW_DEVICE_COOL_OFF_SECS;
const WAIT: u64 = RECOVERY_DELAY_SECS;
/// Two sets that differ in every field, so that no test depends on one value.
const SETTINGS: [Settings; 2] = [
    Settings {
        busy_interval: 60,
        quiet_interval: 6 * 3600,
        notes_per_day: 8,
        notes_per_wait: 32,
        reserved_per_device: 1,
        witnesses: 2,
    },
    Settings {
        busy_interval: 600,
        quiet_interval: 3600,
        notes_per_day: 3,
        notes_per_wait: 8,
        reserved_per_device: 2,
        witnesses: 1,
    },
];

/// The signer wrote `added_at` itself, so it claims to be old. The server must not believe it.
fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: 1,
    }
}

/// Three devices, the printed recovery code and the company's recovery key, with the first page
/// already shown at `START`.
struct World {
    p: Provider,
    set: Settings,
    s: LogServer,
    account: AccountId,
    a: Rc<Device>,
    b: Rc<Device>,
    c: Rc<Device>,
    code: Device,
    company: Device,
    g: SignedRoster,
    /// The date of the last page.
    now: u64,
    epoch: u64,
}

fn each(test: impl Fn(World)) {
    SETTINGS.into_iter().for_each(|set| test(World::new(set)));
}

impl World {
    fn new(set: Settings) -> Self {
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
            account_access: TenantAccountAccess::Immediate,
            history: TenantHistoryRelease::AfterDelay,
            admin_set_version: 0,
            admin_set_hash: [0; 32],
        };
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: [&a, &b, &c].map(entry).to_vec(),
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
        let mut w = Self {
            s: LogServer::new(set),
            p,
            set,
            account,
            a: Rc::new(a),
            b: Rc::new(b),
            c: Rc::new(c),
            code,
            company,
            g,
            now: START,
            epoch: 0,
        };
        w.list(&w.g.clone(), START);
        assert_eq!(w.page(START).transition, KtTransition::Genesis);
        w
    }

    fn device(&self) -> Device {
        Device::generate(&self.p, self.account).unwrap()
    }

    fn hash(&self, r: &SignedRoster) -> [u8; 32] {
        r.hash(self.p.crypto()).unwrap()
    }

    // ---- Lists ----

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

    fn remove(&self, parent: &SignedRoster, gone: &[&Device], signer: &Device) -> SignedRoster {
        self.without(parent, gone, signer, ChangeReason::Revoke)
    }

    fn without(
        &self,
        parent: &SignedRoster,
        gone: &[&Device],
        signer: &Device,
        reason: ChangeReason,
    ) -> SignedRoster {
        let mut n = self.next(parent);
        let drop = |e: &RosterEntry| gone.iter().any(|d| d.id == e.device);
        n.removals = removal_fixture::empty_index_drops(&n, drop, self.p.crypto());
        n.devices.retain(|d| !drop(d));
        n.sign_with_reason(signer.signer(), SignerKind::Device, reason)
            .unwrap()
    }

    /// `old` replaces its own key by the one of `new`, which has the same ID.
    fn change_key(&self, parent: &SignedRoster, old: &Device, new: &Device) -> SignedRoster {
        let mut n = self.next(parent);
        let is_old = |e: &RosterEntry| e.device == old.id;
        n.removals = removal_fixture::empty_index_drops(&n, is_old, self.p.crypto());
        *n.devices.iter_mut().find(|e| is_old(e)).unwrap() = entry(new);
        n.sign(old.signer(), SignerKind::Device).unwrap()
    }

    /// `key` replaces every device by a new one.
    fn recover(&self, key: &Device) -> SignedRoster {
        let mut n = self.next(&self.g);
        n.removals = n.devices.iter().map(RemovalSeal::unsealed).collect();
        n.removals.sort_by_key(|s| s.device);
        n.devices = vec![entry(&self.device())];
        n.sign(key.signer(), SignerKind::Recovery).unwrap()
    }

    /// `a` changes the recovery code's seal key. This always waits.
    fn new_code(&self) -> SignedRoster {
        let mut n = self.next(&self.g);
        n.recovery_seal_key = vec![7; 1216];
        n.sign(self.a.signer(), SignerKind::Device).unwrap()
    }

    fn veto(&self, r: &SignedRoster, by: &Device) -> PendingVetoMessage {
        PendingVetoMessage {
            proposal: r.clone(),
            veto: PendingVeto::sign(self.hash(r), by).unwrap(),
        }
    }

    /// `a` adds a new device, and the log lists it from the returned date on.
    fn with_new_device(&mut self) -> (SignedRoster, Device, u64) {
        let new = self.device();
        let added = self.add(&self.g, &new, &self.a);
        self.list(&added, self.now);
        assert!(installs(&self.soon(), self.hash(&added)));
        (added, new, self.now)
    }

    // ---- Server ----

    fn list(&mut self, r: &SignedRoster, date: u64) -> u64 {
        self.s.publish_list(self.account, r.clone(), date)
    }

    fn stop(&mut self, r: &SignedRoster, by: &Device, date: u64) -> u64 {
        let message = self.veto(r, by);
        self.s.publish_stop(self.account, message, date)
    }

    /// Whether the log's own rules allow this entry next.
    fn allowed(&self, step: Step) -> bool {
        self.s.would_log(self.account, &step).is_some()
    }

    fn make(&mut self, date: u64) -> bool {
        self.s.make_page(date).is_some()
    }

    fn sign(&mut self, date: u64) {
        assert!(self.s.sign_page(Signer::Auditor, date));
        for i in 0..self.set.witnesses {
            assert!(self.s.sign_page(Signer::Witness(i), date));
        }
        self.now = date;
        self.check();
    }

    /// Make, sign and show a page on this date. Returns the account's newest entry.
    fn page(&mut self, date: u64) -> AccountKtValue {
        assert!(self.make(date), "no page was due");
        self.sign(date);
        self.last()
    }

    /// The next page as early as the settings allow.
    fn soon(&mut self) -> AccountKtValue {
        self.page(self.now + self.set.busy_interval)
    }

    /// On this date the server has nothing to enter for the account.
    fn nothing_on(&mut self, date: u64) {
        let before = self.last();
        if self.make(date) {
            self.sign(date);
        }
        assert_eq!(self.last(), before);
    }

    fn last(&self) -> AccountKtValue {
        self.s.entries(self.account).pop().unwrap()
    }

    /// What a reader does: check all shown entries with the lists that the server hands out.
    fn check(&self) {
        let (values, lists) = (self.s.entries(self.account), self.s.lists(self.account));
        let checked = check_kt_history(LOG, self.account, &values, lists, self.p.crypto());
        assert_eq!(checked, Ok(()));
    }

    // ---- Seal notes ----

    /// A new seal with a note for the entry after the last one that is shown.
    fn sealed(&mut self, device: &Device) -> Sealed {
        self.epoch += 1;
        let [group, history] = ["group", "history"].map(|s| format!("{s} {}", self.epoch));
        let hash = |text: &str| -> [u8; 32] {
            let hash = self.p.crypto().hash(HashType::Sha2_256, text.as_bytes());
            hash.unwrap().try_into().unwrap()
        };
        let (group_hash, history_hash) = (hash(&group), hash(&history));
        let anchor = SealAnchor {
            device: device.id,
            account_group: SpaceId([1; 32]),
            account_epoch: self.epoch,
            group_info_hash: group_hash,
            history_seal_hash: history_hash,
            predecessor: None,
            kt_seq: self.last().kt_seq + 1,
            signature: [0; 64],
        };
        Sealed {
            anchor: anchor.sign(LOG, device).unwrap(),
            blobs: [
                (BlobKind::GroupSeal, group_hash, group.into_bytes()),
                (BlobKind::HistorySeal, history_hash, history.into_bytes()),
                (BlobKind::Share, history_hash, b"share".to_vec()),
            ],
        }
    }

    /// Seal, upload and publish the note.
    fn note(&mut self, device: &Device, date: u64) -> (u64, Sealed) {
        let sealed = self.sealed(device);
        for (kind, hash, bytes) in sealed.blobs.clone() {
            assert!(self.s.upload(self.account, kind, hash, bytes));
        }
        (self.send_note(&sealed, date), sealed)
    }

    fn send_note(&mut self, sealed: &Sealed, date: u64) -> u64 {
        let anchor = sealed.anchor.clone();
        self.s.publish_note(self.account, anchor, date)
    }

    fn outcome(&self, ticket: u64) -> Outcome {
        self.s.outcome(self.account, ticket)
    }

    /// Publish a note and make a page if one is due. True if the note got in.
    fn note_enters(&mut self, device: &Device) -> bool {
        let date = self.now + self.set.busy_interval;
        let (ticket, _) = self.note(device, date);
        if self.make(date) {
            self.sign(date);
        }
        self.now = date;
        matches!(self.outcome(ticket), Outcome::Shown { .. })
    }
}

struct Sealed {
    anchor: SealAnchor,
    blobs: [(BlobKind, [u8; 32], Vec<u8>); 3],
}

fn is_stop_of(v: &AccountKtValue, hash: [u8; 32]) -> bool {
    matches!(&v.transition, KtTransition::PendingVetoed(s) if s.proposal_hash == hash)
}

fn waits(v: &AccountKtValue, hash: [u8; 32]) -> bool {
    v.transition == KtTransition::PendingSet && v.pending.is_some_and(|p| p.roster_hash == hash)
}

fn installs(v: &AccountKtValue, hash: [u8; 32]) -> bool {
    v.transition == KtTransition::RosterInstalled && v.roster_hash == hash
}

// ---- Stops and waits ----

/// Anna's new code is waiting when her tablet stops a recovery with the old one. The log can't
/// take that Stop yet. The company's immediate recovery is older in the queue, but goes last.
#[test]
fn hidden_recovery_and_its_stop_are_entered_before_any_other_recovery() {
    each(|mut w| {
        let b = w.b.clone();
        let (code, hidden, company) = (w.new_code(), w.recover(&w.code), w.recover(&w.company));
        w.list(&code, w.now);
        assert!(waits(&w.soon(), w.hash(&code)));
        let refused = w.list(&company, w.now + 1);
        let stop = w.stop(&hidden, &b, w.now + 2);
        assert!(!w.allowed(Step::Stop(w.veto(&hidden, &b))));
        w.stop(&code, &b, w.now + 3);
        assert!(is_stop_of(&w.soon(), w.hash(&code)));

        assert!(w.allowed(Step::Install(company.clone())));
        assert!(waits(&w.soon(), w.hash(&hidden)));
        assert!(is_stop_of(&w.soon(), w.hash(&hidden)));
        assert_eq!(w.outcome(stop), Outcome::Shown { kt_seq: 5 });
        assert_eq!(w.outcome(refused), Outcome::Refused);
        assert!(!w.allowed(Step::Install(company)));
    });
    // If the log already showed the recovery when the Stop arrived, the older one goes first.
    each(|mut w| {
        let (r, company) = (w.recover(&w.code), w.recover(&w.company));
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        w.list(&company, w.now);
        w.stop(&r, &w.b.clone(), w.now + 1);
        assert!(w.allowed(Step::Stop(w.veto(&r, &w.b))));
        assert!(installs(&w.soon(), w.hash(&company)));
    });
}

/// Forged Stops of `r`: from a device that was never listed, without a signature, with the
/// signature of another Stop, and a real Stop of another change with `r` attached.
fn forged_stops(w: &World, r: &SignedRoster) -> Vec<PendingVetoMessage> {
    let mut no_signature = w.veto(r, &w.b);
    no_signature.veto.sig = [0; 64];
    let mut borrowed = w.veto(r, &w.b);
    borrowed.veto.sig = w.veto(&w.new_code(), &w.b).veto.sig;
    let mut wrong_change = w.veto(&w.new_code(), &w.b);
    wrong_change.proposal = r.clone();
    vec![w.veto(r, &w.device()), no_signature, borrowed, wrong_change]
}

/// Anybody can send a Stop. Only one that a listed device signed may change the order.
#[test]
fn forged_stop_is_refused_and_never_changes_the_order() {
    let refused = |w: &mut World, r: &SignedRoster, date: u64| {
        for forged in forged_stops(w, r) {
            let ticket = w.s.publish_stop(w.account, forged, date);
            assert_eq!(w.outcome(ticket), Outcome::Refused);
        }
    };
    // A new device removes another one. A day later that takes effect at once. A real Stop from
    // a second earlier makes it wait, a forged one doesn't.
    for real in [false, true] {
        each(|mut w| {
            let b = w.b.clone();
            let (added, new, listed) = w.with_new_device();
            let r = w.remove(&added, &[&w.c], &new);
            refused(&mut w, &r, listed + DAY - 1);
            if real {
                let stop = w.stop(&r, &b, listed + DAY - 1);
                // The tablet crashed and sends the same Stop again.
                assert_eq!(w.stop(&r, &b, listed + DAY), stop);
                assert!(waits(&w.page(listed + DAY), w.hash(&r)));
                assert!(is_stop_of(&w.soon(), w.hash(&r)));
                assert_eq!(w.stop(&r, &b, w.now), stop);
                assert!(matches!(w.outcome(stop), Outcome::Shown { .. }));
            } else {
                w.list(&r, listed + DAY);
                assert!(installs(&w.page(listed + DAY), w.hash(&r)));
            }
        });
    }
    // Two recoveries. The older one goes first, unless a real Stop names the younger one.
    for by_company in [false, true] {
        for real in [false, true] {
            each(|mut w| {
                let older = w.recover(if by_company { &w.company } else { &w.code });
                let younger = w.recover(&w.code);
                w.list(&older, w.now);
                w.list(&younger, w.now + 1);
                let date = w.now + 2;
                refused(&mut w, &younger, date);
                if real {
                    w.stop(&younger, &w.b.clone(), w.now + 3);
                    assert!(waits(&w.soon(), w.hash(&younger)));
                    assert!(is_stop_of(&w.soon(), w.hash(&younger)));
                } else {
                    let v = w.soon();
                    let (hash, at_once) = (w.hash(&older), by_company);
                    assert!(if at_once {
                        installs(&v, hash)
                    } else {
                        waits(&v, hash)
                    });
                }
            });
        }
    }
    // The log already shows the change as waiting.
    each(|mut w| {
        let r = w.recover(&w.code);
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        let date = w.now;
        refused(&mut w, &r, date);
        w.nothing_on(w.now + w.set.quiet_interval);
        w.stop(&r, &w.b.clone(), w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
    });
    // While another change waits, the log can't take the Stop yet. A forged one is refused
    // right away, a real one gets in later.
    each(|mut w| {
        let b = w.b.clone();
        let (code, r) = (w.new_code(), w.recover(&w.code));
        w.list(&code, w.now);
        assert!(waits(&w.soon(), w.hash(&code)));
        let date = w.now;
        refused(&mut w, &r, date);
        let stop = w.stop(&r, &b, w.now);
        assert_eq!(w.outcome(stop), Outcome::Queued);
        w.stop(&code, &b, w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&code)));
        assert!(waits(&w.soon(), w.hash(&r)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        assert!(matches!(w.outcome(stop), Outcome::Shown { .. }));
    });
}

/// A Stop can arrive before the list that its change builds on. Only then can the server check
/// it. Until then it counts for nothing.
#[test]
fn early_stop_is_checked_once_the_list_below_it_takes_effect() {
    each(|mut w| {
        let (new, stranger) = (w.device(), w.device());
        let added = w.add(&w.g, &new, &w.a);
        let mut n = w.next(&added);
        n.recovery_seal_key = vec![7; 1216];
        let change = n.sign(w.a.signer(), SignerKind::Device).unwrap();
        let forged = w.stop(&change, &stranger, w.now);
        // Only the new list names this device.
        let real = w.stop(&change, &new, w.now);
        for ticket in [forged, real] {
            assert_eq!(w.outcome(ticket), Outcome::Queued);
        }
        w.nothing_on(w.now + w.set.quiet_interval);
        w.list(&added, w.now);
        assert!(installs(&w.soon(), w.hash(&added)));
        assert_eq!(w.outcome(forged), Outcome::Refused);
        assert!(waits(&w.soon(), w.hash(&change)));
        assert!(is_stop_of(&w.soon(), w.hash(&change)));
        assert!(matches!(w.outcome(real), Outcome::Shown { .. }));
    });
}

#[test]
fn stop_that_arrives_before_the_page_still_gets_both_entries() {
    each(|mut w| {
        let b = w.b.clone();
        let r = w.recover(&w.code);
        w.list(&r, w.now + 1);
        w.stop(&r, &b, w.now + 2);
        assert!(waits(&w.soon(), w.hash(&r)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
    });
    // A removal by a new device was stopped while it had to wait. The page comes only later.
    each(|mut w| {
        let b = w.b.clone();
        let (added, new, listed) = w.with_new_device();
        let r = w.remove(&added, &[&w.c], &new);
        w.list(&r, listed + DAY - 2);
        w.stop(&r, &b, listed + DAY - 1);
        assert!(w.allowed(Step::Install(r.clone())));
        assert!(waits(&w.page(listed + DAY), w.hash(&r)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
    });
}

#[test]
fn stop_received_in_time_is_entered_before_the_change_takes_effect() {
    for (early, stopped) in [(1, true), (0, false)] {
        each(|mut w| {
            let b = w.b.clone();
            let r = w.recover(&w.code);
            w.list(&r, w.now);
            assert!(waits(&w.soon(), w.hash(&r)));
            let end = w.now + WAIT;
            let stop = w.stop(&r, &b, end - early);
            // The log's rules allow both entries here.
            assert!(w.allowed(Step::Mature));
            assert!(w.allowed(Step::Stop(w.veto(&r, &b))));
            let v = w.page(end);
            assert_eq!(is_stop_of(&v, w.hash(&r)), stopped);
            assert_eq!(v.transition == KtTransition::PendingMatured, !stopped);
            assert_eq!(w.outcome(stop) == Outcome::Refused, !stopped);
        });
    }
}

#[test]
fn finished_wait_is_entered_before_changes_that_arrived_after_its_end() {
    for (early, overtakes) in [(1, true), (0, false)] {
        each(|mut w| {
            let r = w.without(&w.g, &[&w.c], &w.a, ChangeReason::Expiry);
            w.list(&r, w.now);
            assert!(waits(&w.soon(), w.hash(&r)));
            let end = w.now + WAIT;
            let late = w.add(&w.g, &w.device(), &w.b);
            let ticket = w.list(&late, end - early);
            assert!(w.allowed(Step::Mature));
            assert!(w.allowed(Step::Install(late.clone())));
            let v = w.page(end);
            assert_eq!(installs(&v, w.hash(&late)), overtakes);
            assert_eq!(v.transition == KtTransition::PendingMatured, !overtakes);
            assert_eq!(w.outcome(ticket) == Outcome::Refused, !overtakes);
        });
    }
}

/// Not from the arrival, not from when the server made the page, but from the last witness.
#[test]
fn wait_counts_from_the_date_of_the_page_that_shows_it() {
    // The witness with the latest date doesn't have to be the last one to answer.
    for latest_answers_first in [false, true] {
        each(|mut w| {
            let r = w.recover(&w.code);
            w.list(&r, w.now);
            let made = w.now + w.set.busy_interval;
            let shown = made + 2 * w.set.busy_interval;
            assert!(w.make(made));
            assert!(w.s.sign_page(Signer::Auditor, made));
            for i in 0..w.set.witnesses {
                let latest = if latest_answers_first {
                    i == 0
                } else {
                    i + 1 == w.set.witnesses
                };
                let date = if latest { shown } else { made };
                assert!(w.s.sign_page(Signer::Witness(i), date));
            }
            assert!(w.allowed(Step::Mature));
            w.nothing_on(made + WAIT);
            w.nothing_on(shown + WAIT - 1);
            assert_eq!(
                w.page(shown + WAIT).transition,
                KtTransition::PendingMatured
            );
        });
    }
}

#[test]
fn removal_is_entered_as_waiting_only_if_the_logs_dates_say_so() {
    // Whether the new device signs, whether only the new device stays beside the signer, how
    // long after the new device was listed, and whether the removal waits.
    let cases = [
        (true, false, DAY - 1, true),
        (true, false, DAY, false),
        (false, false, DAY - 1, false),
        (false, true, DAY - 1, true),
        (false, true, DAY, false),
    ];
    for (new_signs, only_new_stays, age, must_wait) in cases {
        each(|mut w| {
            // The first devices count as listed since `START`, so let a day pass.
            w.nothing_on(START + DAY);
            let (added, new, listed) = w.with_new_device();
            let gone: &[&Device] = if only_new_stays {
                &[&w.b, &w.c]
            } else {
                &[&w.c]
            };
            let r = w.remove(&added, gone, if new_signs { &new } else { &w.a });
            w.list(&r, listed + age);
            assert!(w.allowed(Step::Install(r.clone())));
            assert!(w.allowed(Step::Wait(r.clone())));
            let v = w.page(listed + age);
            assert_eq!(waits(&v, w.hash(&r)), must_wait);
            assert_eq!(installs(&v, w.hash(&r)), !must_wait);
        });
    }
    // A device with a new key counts as new, even under its old ID.
    for (age, must_wait) in [(DAY - 1, true), (DAY, false)] {
        each(|mut w| {
            let b = w.b.clone();
            w.nothing_on(START + DAY);
            let mut renewed = w.device();
            renewed.id = b.id;
            let changed = w.change_key(&w.g, &b, &renewed);
            w.list(&changed, w.now);
            assert!(installs(&w.soon(), w.hash(&changed)));
            let date = w.now + age;
            let r = w.remove(&changed, &[&w.c], &renewed);
            w.list(&r, date);
            assert!(w.allowed(Step::Install(r.clone())));
            let v = w.page(date);
            assert_eq!(waits(&v, w.hash(&r)), must_wait);
            assert_eq!(installs(&v, w.hash(&r)), !must_wait);
        });
    }
    // If a device goes back to its old key, it starts again.
    for (age, must_wait) in [(DAY - 1, true), (DAY, false)] {
        each(|mut w| {
            let b = w.b.clone();
            w.nothing_on(START + DAY);
            let mut renewed = w.device();
            renewed.id = b.id;
            let changed = w.change_key(&w.g, &b, &renewed);
            w.list(&changed, w.now);
            assert!(installs(&w.soon(), w.hash(&changed)));
            let back = w.change_key(&changed, &renewed, &b);
            w.list(&back, w.now);
            assert!(installs(&w.soon(), w.hash(&back)));
            let date = w.now + age;
            let r = w.remove(&back, &[&w.c], &b);
            w.list(&r, date);
            assert!(w.allowed(Step::Install(r.clone())));
            let v = w.page(date);
            assert_eq!(waits(&v, w.hash(&r)), must_wait);
            assert_eq!(installs(&v, w.hash(&r)), !must_wait);
        });
    }
    // Under its old ID, a removed device never returns at all.
    each(|mut w| {
        let gone = w.remove(&w.g, &[&w.b], &w.a);
        w.nothing_on(START + DAY);
        w.list(&gone, w.now);
        assert!(installs(&w.soon(), w.hash(&gone)));
        let back = w.add(&gone, &w.b, &w.a);
        let ticket = w.list(&back, w.now);
        assert_eq!(w.outcome(ticket), Outcome::Refused);
    });
}

#[test]
fn stopped_removal_is_entered_only_once_it_no_longer_has_to_wait() {
    each(|mut w| {
        let (a, b) = (w.a.clone(), w.b.clone());
        let (added, new, listed) = w.with_new_device();
        let r = w.remove(&added, &[&w.c], &new);
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        w.stop(&r, &b, w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        assert!(w.allowed(Step::Install(r.clone())));
        let again = w.list(&r, w.now);
        w.nothing_on(listed + DAY - 1);
        assert_eq!(w.outcome(again), Outcome::Queued);
        // Another Stop can't hold it back any longer.
        let second = w.stop(&r, &a, w.now);
        assert_eq!(w.outcome(second), Outcome::Refused);
        let free = (listed + DAY).max(w.now + w.set.busy_interval);
        assert!(installs(&w.page(free), w.hash(&r)));
        let shown = w.outcome(again);
        assert!(matches!(shown, Outcome::Shown { .. }));
        // The phone crashed before it read the answer. It gets the same one, no new entry.
        let retry = w.list(&r, w.now);
        assert_eq!((retry, w.outcome(retry)), (again, shown));
        w.nothing_on(w.now + w.set.quiet_interval);
        // The same once another list has followed.
        let next = w.add(&r, &w.device(), &a);
        w.list(&next, w.now);
        assert!(installs(&w.soon(), w.hash(&next)));
        let retry = w.list(&r, w.now);
        assert_eq!((retry, w.outcome(retry)), (again, shown));
    });
    // If nobody sends it again, it stays out.
    each(|mut w| {
        let b = w.b.clone();
        let (added, new, _) = w.with_new_device();
        let r = w.remove(&added, &[&w.c], &new);
        w.stop(&r, &b, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        assert!(w.allowed(Step::Install(r)));
        w.nothing_on(w.now + 2 * DAY);
    });
}

#[test]
fn first_stored_of_two_rival_changes_is_entered_first() {
    for swap in [false, true] {
        each(|mut w| {
            let mut rivals = [&w.a, &w.b].map(|by| w.add(&w.g, &w.device(), by));
            if swap {
                rivals.reverse();
            }
            let [first, second] = rivals;
            w.list(&first, w.now + 1);
            let lost = w.list(&second, w.now + 1);
            assert!(w.allowed(Step::Install(second)));
            assert!(installs(&w.soon(), w.hash(&first)));
            assert_eq!(w.outcome(lost), Outcome::Refused);
        });
    }
}

// ---- Queue for one account ----

#[test]
fn one_entry_per_account_and_page_the_next_one_waits() {
    each(|mut w| {
        // Bob's account shares the server, not the queue.
        let bob = World::new(w.set);
        w.s.publish_list(bob.account, bob.g.clone(), w.now);
        let first = w.add(&w.g, &w.device(), &w.a);
        let second = w.add(&first, &w.device(), &w.a);
        w.list(&first, w.now);
        let waiting = w.list(&second, w.now);
        assert!(installs(&w.soon(), w.hash(&first)));
        let entries = &w.s.page().unwrap().entries;
        assert_eq!(entries.len(), 2);
        for account in [w.account, bob.account] {
            assert!(entries.contains_key(&kt_label(account, 0)));
        }
        assert_eq!(w.outcome(waiting), Outcome::Queued);
        assert!(installs(&w.soon(), w.hash(&second)));
        assert_eq!(w.s.page().unwrap().entries.len(), 1);
    });
}

/// If one label comes twice, the directory refuses the whole page, with everybody in it. So the
/// queue picks one entry for each account before the page is made.
#[test]
fn doubled_account_never_stops_the_page() {
    let mut directory = Directory::default();
    let change = |label: &[u8], value| (label.to_vec(), vec![value]);
    let twice = vec![change(b"anna", 1), change(b"bob", 1), change(b"anna", 2)];
    assert!(directory.publish(twice).is_none());
    assert_eq!(directory.newest(b"bob"), None);
    assert!(directory
        .publish(vec![change(b"anna", 1), change(b"bob", 1)])
        .is_some());
    // Anna sends everything at once, some of it twice. Bob still gets in on the first page.
    each(|mut w| {
        let bob = World::new(w.set);
        let (a, b) = (w.a.clone(), w.b.clone());
        let (r, date) = (w.recover(&w.code), w.now);
        let (x, y) = (w.device(), w.device());
        let first = w.add(&w.g, &x, &a);
        let second = w.add(&first, &y, &b);
        let tombstone = KtTombstone::for_account(LOG, 0, &w.last(), &a).unwrap();
        w.s.renew_label(w.account, tombstone, date);
        for _ in 0..2 {
            w.note(&a, date);
            w.note(&b, date);
            w.stop(&r, &b, date);
            w.list(&second, date);
            w.list(&first, date);
        }
        w.s.publish_list(bob.account, bob.g.clone(), date);
        for expected in [w.hash(&r), w.hash(&r), w.hash(&first), w.hash(&second)] {
            let seq = w.last().kt_seq;
            let v = w.soon();
            assert_eq!(v.kt_seq, seq + 1);
            assert!(w
                .s
                .page()
                .unwrap()
                .entries
                .contains_key(&kt_label(w.account, 0)));
            assert_eq!(w.s.entries(bob.account).len(), 1);
            assert!(waits(&v, expected) || is_stop_of(&v, expected) || installs(&v, expected));
        }
    });
}

/// **An open limit, not a goal.** A stolen phone that is still listed can delay its own removal
/// in the log, because each of its queued changes takes a page of its own. So 100 changes without
/// content would put the removal on page 101.
#[test]
fn queued_changes_of_a_stolen_phone_delay_its_removal() {
    let pages_until_removed = |w: &mut World, removal: &SignedRoster| {
        let ticket = w.list(removal, w.now);
        let mut pages = 0;
        while w.outcome(ticket) == Outcome::Queued {
            w.soon();
            pages += 1;
        }
        assert!(installs(&w.last(), w.hash(removal)));
        pages
    };
    // 10 changes without content, each built on the one before.
    let mut w = World::new(SETTINGS[0]);
    // So that the removal doesn't have to wait itself.
    w.nothing_on(START + DAY);
    let (phone, laptop) = (w.a.clone(), w.b.clone());
    let mut last = w.g.clone();
    for _ in 0..10 {
        last = w
            .next(&last)
            .sign(phone.signer(), SignerKind::Device)
            .unwrap();
        w.list(&last, w.now);
    }
    // A removal built on the list that the log shows loses against the first of them.
    let early = w.remove(&w.g, &[&phone], &laptop);
    let early = w.list(&early, w.now);
    let removal = w.remove(&last, &[&phone], &laptop);
    w.nothing_on(w.now + w.set.busy_interval - 1);
    assert_eq!(pages_until_removed(&mut w, &removal), 11);
    assert_eq!(w.outcome(early), Outcome::Refused);

    // The same with 3 changes that have to wait, each stopped by the phone itself.
    let mut w = World::new(SETTINGS[0]);
    // So that the removal doesn't have to wait itself.
    w.nothing_on(START + DAY);
    let (phone, laptop) = (w.a.clone(), w.b.clone());
    for i in 0..3 {
        let mut n = w.next(&w.g);
        n.recovery_seal_key = vec![10 + i; 1216];
        let change = n.sign(phone.signer(), SignerKind::Device).unwrap();
        w.stop(&change, &phone, w.now);
    }
    let removal = w.remove(&w.g, &[&phone], &laptop);
    assert_eq!(pages_until_removed(&mut w, &removal), 7);
}

#[test]
fn list_changes_and_stops_go_before_seal_notes() {
    each(|mut w| {
        let a = w.a.clone();
        let r = w.recover(&w.code);
        let (ticket, sealed) = w.note(&a, w.now);
        w.list(&r, w.now + 1);
        assert!(w.allowed(Step::Note(sealed.anchor)));
        assert!(waits(&w.soon(), w.hash(&r)));
        assert_eq!(w.outcome(ticket), Outcome::SignAgain);

        let (ticket, sealed) = w.note(&a, w.now);
        w.stop(&r, &a, w.now + 1);
        assert!(w.allowed(Step::Note(sealed.anchor)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        assert_eq!(w.outcome(ticket), Outcome::SignAgain);
        assert!(w.note_enters(&a));
    });
}

/// A device signs the entry's number into its note. If another entry takes that number, the
/// log refuses the note, and the device has to sign again.
#[test]
fn overtaken_note_has_to_be_signed_again_even_after_a_crash() {
    each(|mut w| {
        let (a, b) = (w.a.clone(), w.b.clone());
        // Both devices sign the same number. One gets in.
        let (first, _) = w.note(&a, w.now);
        let (second, overtaken) = w.note(&b, w.now);
        w.soon();
        assert_eq!(w.outcome(first), Outcome::Shown { kt_seq: 2 });
        assert_eq!(w.outcome(second), Outcome::SignAgain);
        assert!(!w.allowed(Step::Note(overtaken.anchor.clone())));
        // The tablet crashed before it read the answer. It sends the same bytes again.
        let retry = w.send_note(&overtaken, w.now);
        assert_eq!(w.outcome(retry), Outcome::SignAgain);
        w.nothing_on(w.now + w.set.quiet_interval);

        // It crashed before it sent the note, and a list change got in meanwhile.
        let lost = w.sealed(&b);
        let x = w.add(&w.g, &w.device(), &w.a);
        w.list(&x, w.now);
        assert!(installs(&w.soon(), w.hash(&x)));
        let late = w.send_note(&lost, w.now);
        assert_eq!(w.outcome(late), Outcome::SignAgain);

        // It crashed after the note got in. The same bytes get the same answer, no new entry.
        let (ticket, sealed) = w.note(&b, w.now);
        let seq = w.soon().kt_seq;
        assert_eq!(w.send_note(&sealed, w.now), ticket);
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: seq });
        w.nothing_on(w.now + w.set.quiet_interval);
    });
}

#[test]
fn limit_for_seal_notes_never_holds_back_a_list_change_or_stop() {
    each(|mut w| {
        let a = w.a.clone();
        let first = w.now + w.set.busy_interval;
        for _ in 0..w.set.notes_per_day {
            assert!(w.note_enters(&a));
        }
        let (ticket, sealed) = w.note(&a, w.now);
        w.nothing_on(w.now + w.set.quiet_interval);
        assert!(w.allowed(Step::Note(sealed.anchor)));
        assert_eq!(w.outcome(ticket), Outcome::Queued);
        // Another device still has its own places.
        assert!(w.note_enters(&w.b.clone()));
        let r = w.recover(&w.code);
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        w.stop(&r, &a, w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        let x = w.add(&w.g, &w.device(), &a);
        w.list(&x, w.now);
        assert!(installs(&w.soon(), w.hash(&x)));
        // A day after the page with the first note, one place is free again.
        let (ticket, _) = w.note(&a, w.now);
        w.nothing_on(first + DAY - 1);
        let date = (first + DAY).max(w.now + w.set.busy_interval);
        w.page(date);
        assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));
    });
}

#[test]
fn reserved_place_stays_free_for_each_device_during_a_wait() {
    for mut set in SETTINGS {
        // So that only the limit of the wait counts.
        set.notes_per_day = 1000;
        let mut w = World::new(set);
        let (a, b, c) = (w.a.clone(), w.b.clone(), w.c.clone());
        // A note from before the wait doesn't count.
        assert!(w.note_enters(&a));
        let r = w.recover(&w.code);
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        // One device takes all it can.
        let reserved = set.reserved_per_device;
        for _ in 0..set.notes_per_wait - 2 * reserved {
            assert!(w.note_enters(&a));
        }
        let (_, sealed) = w.note(&a, w.now);
        assert!(w.allowed(Step::Note(sealed.anchor)));
        assert!(!w.note_enters(&a));
        for other in [b, c] {
            for _ in 0..reserved {
                assert!(w.note_enters(&other));
            }
            assert!(!w.note_enters(&other));
        }
        // All places are used, but the Stop gets in. Then nothing waits, and notes are free.
        w.stop(&r, &a, w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        assert!(w.note_enters(&a));
    }
}

// ---- Storing and showing ----

#[test]
fn list_is_stored_before_the_entry_that_names_it() {
    each(|mut w| {
        let stored = |w: &World, r| w.s.lists(w.account).contains(r);
        // Nobody published this recovery. The server knows it only from the Stop.
        let r = w.recover(&w.code);
        w.stop(&r, &w.b.clone(), w.now);
        assert!(stored(&w, &r));
        assert!(waits(&w.soon(), w.hash(&r)));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        // The second list arrives before the one it builds on.
        let first = w.add(&w.g, &w.device(), &w.a);
        let second = w.add(&first, &w.device(), &w.a);
        w.list(&second, w.now);
        w.nothing_on(w.now + w.set.quiet_interval);
        w.list(&first, w.now);
        assert!(installs(&w.soon(), w.hash(&first)));
        assert!(installs(&w.soon(), w.hash(&second)));
    });
}

#[test]
fn seals_and_share_are_stored_before_their_note_is_entered() {
    for missing in 0..3 {
        each(|mut w| {
            let a = w.a.clone();
            let sealed = w.sealed(&a);
            let ticket = w.send_note(&sealed, w.now);
            let send = |w: &mut World, i: usize| {
                let (kind, hash, bytes) = sealed.blobs[i].clone();
                assert!(w.s.upload(w.account, kind, hash, bytes));
            };
            for i in (0..3).filter(|i| *i != missing) {
                send(&mut w, i);
            }
            assert!(w.allowed(Step::Note(sealed.anchor.clone())));
            w.nothing_on(w.now + w.set.quiet_interval);
            assert_eq!(w.outcome(ticket), Outcome::Queued);
            send(&mut w, missing);
            assert_eq!(w.soon().anchors, std::slice::from_ref(&sealed.anchor));
        });
    }
    // A seal that doesn't match its hash isn't stored.
    each(|mut w| {
        let a = w.a.clone();
        for (kind, hash, _) in w.sealed(&a).blobs {
            let stored = w.s.upload(w.account, kind, hash, b"other".to_vec());
            assert_eq!(stored, kind == BlobKind::Share);
        }
    });
}

/// The server can't tell whether a share is right. So the first one stays, and whoever comes
/// later learns that it isn't theirs.
#[test]
fn stored_share_is_never_replaced() {
    each(|mut w| {
        let a = w.a.clone();
        let (ticket, sealed) = w.note(&a, w.now);
        let (kind, hash, share) = sealed.blobs[2].clone();
        assert_eq!(kind, BlobKind::Share);
        let other = b"other".to_vec();
        assert!(!w.s.upload(w.account, kind, hash, other.clone()));
        w.soon();
        assert!(!w.s.upload(w.account, kind, hash, other.clone()));
        // Anna's laptop crashed and uploads the same share again: still its own.
        assert!(w.s.upload(w.account, kind, hash, share));
        assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));

        // Somebody was faster. The laptop sees the refusal, seals again and gets in.
        let taken = w.sealed(&a);
        let (kind, hash, share) = taken.blobs[2].clone();
        assert!(w.s.upload(w.account, kind, hash, other));
        assert!(!w.s.upload(w.account, kind, hash, share));
        assert!(w.note_enters(&a));
    });
}

/// Nobody needs a listed device to send something. A note that can't get in must not keep
/// Anna's old seals from being deleted.
#[test]
fn invalid_note_is_refused_and_never_blocks_deleting() {
    each(|mut w| {
        let (a, b, c) = (w.a.clone(), w.b.clone(), w.c.clone());
        let without_c = w.remove(&w.g, &[&c], &a);
        w.nothing_on(START + DAY);
        w.list(&without_c, w.now);
        assert!(installs(&w.soon(), w.hash(&without_c)));
        assert!(w.note_enters(&a));
        let (_, old) = w.note(&a, w.now);
        w.soon();
        assert!(w.note_enters(&a));

        // All of them name Anna's old seal.
        let (next, stranger) = (w.last().kt_seq + 1, w.device());
        let names_old = |w: &World, kt_seq, by: &Device| {
            let mut anchor = old.anchor.clone();
            (anchor.kt_seq, anchor.account_epoch) = (kt_seq, w.epoch + 1);
            anchor.sign(LOG, by).unwrap()
        };
        let mut no_signature = names_old(&w, next, &a);
        no_signature.signature = [0; 64];
        let mut far = names_old(&w, u64::MAX, &a);
        far.signature = [0; 64];
        let mut used = names_old(&w, 1, &a);
        used.signature = [0; 64];
        let mut older = old.anchor.clone();
        older.kt_seq = next;
        let mut other_group = names_old(&w, next, &a);
        other_group.account_group = SpaceId([9; 32]);
        let invalid = [
            ("no signature", no_signature),
            ("no signature, number far ahead", far),
            ("no signature, number already used", used),
            ("a stranger", names_old(&w, next, &stranger)),
            ("a removed device", names_old(&w, next, &c)),
            (
                "a listed phone, number far ahead",
                names_old(&w, u64::MAX, &b),
            ),
            ("an older seal again", older.sign(LOG, &a).unwrap()),
            ("another group", other_group.sign(LOG, &a).unwrap()),
        ];
        for (name, anchor) in invalid {
            let ticket = w.s.publish_note(w.account, anchor, w.now);
            assert_eq!(w.outcome(ticket), Outcome::Refused, "{name}");
        }
        for (kind, hash, _) in old.blobs.clone() {
            assert!(w.s.delete(w.account, kind, hash));
        }

        // An honest note gets in, and sent again after a crash it gets the same answer.
        let (ticket, sealed) = w.note(&b, w.now);
        assert_eq!(w.outcome(ticket), Outcome::Queued);
        assert_eq!(w.send_note(&sealed, w.now), ticket);
        assert_eq!(w.soon().kt_seq, next);
        assert_eq!(w.send_note(&sealed, w.now), ticket);
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: next });

        // A note whose turn is only later is refused too, but the same bytes get in then.
        // A day later, so that the daily limit doesn't count.
        w.nothing_on(w.now + DAY);
        let mut early = w.sealed(&a);
        early.anchor.kt_seq += 1;
        early.anchor = early.anchor.sign(LOG, &a).unwrap();
        let refused = w.send_note(&early, w.now);
        assert_eq!(w.outcome(refused), Outcome::Refused);
        assert!(w.note_enters(&b));
        for (kind, hash, bytes) in early.blobs.clone() {
            assert!(w.s.upload(w.account, kind, hash, bytes));
        }
        let ticket = w.send_note(&early, w.now);
        w.soon();
        assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));
    });
}

#[test]
fn old_seal_is_deleted_only_after_the_new_note_is_in_a_signed_page() {
    each(|mut w| {
        let a = w.a.clone();
        let delete = |w: &mut World, sealed: &Sealed| {
            let blobs = sealed.blobs.clone();
            blobs.map(|(kind, hash, _)| w.s.delete(w.account, kind, hash))
        };
        let (_, old) = w.note(&a, w.now);
        assert_eq!(delete(&mut w, &old), [false; 3], "its note is queued");
        w.soon();
        let (_, new) = w.note(&a, w.now);
        assert_eq!(delete(&mut w, &old), [false; 3]);
        let date = w.now + w.set.busy_interval;
        assert!(w.make(date));
        assert_eq!(delete(&mut w, &old), [false; 3], "nobody signed the page");
        assert_eq!(delete(&mut w, &new), [false; 3]);
        w.sign(date);
        assert_eq!(delete(&mut w, &old), [true; 3]);
        assert_eq!(delete(&mut w, &new), [false; 3]);
    });
}

/// The server saves what dates an entry as soon as its page is shown, not when somebody asks.
#[test]
fn proof_of_a_wait_is_saved_before_the_next_page() {
    each(|mut w| {
        let a = w.a.clone();
        let r = w.recover(&w.code);
        w.list(&r, w.now);
        let set = w.soon();
        let (number, date) = (w.s.page().unwrap().number, w.now);
        let saved = |w: &World| w.s.saved(w.account, set.kt_seq).cloned();
        let proof = saved(&w).expect("saved when the page is shown");
        assert_eq!((proof.page, proof.date), (number, date));
        let wire = KtEntry::Account(set.clone()).encode().unwrap();
        assert_eq!(proof.value, wire);
        assert!(w.note_enters(&a));
        let newest = w.s.directory().newest(&kt_label(w.account, 0));
        assert_ne!(newest, Some(&wire));
        assert_eq!(saved(&w), Some(proof));
        // The start and the end of the wait show the 72 hours.
        let installed = w.page(date + WAIT);
        assert_eq!(installed.installed.from_set_seq, Some(set.kt_seq));
        let end = w.s.saved(w.account, installed.kt_seq).unwrap();
        assert!(end.date - date >= WAIT);
        // The first list too, so that a reader can date its devices.
        assert_eq!(w.s.saved(w.account, 1).unwrap().date, START);
    });
}

#[test]
fn page_is_shown_only_after_auditor_and_witnesses_signed() {
    for auditor_last in [false, true] {
        each(|mut w| {
            let r = w.recover(&w.code);
            w.list(&r, w.now);
            let date = w.now + w.set.busy_interval;
            assert!(w.make(date));
            let mut signers = vec![Signer::Auditor];
            signers.extend((0..w.set.witnesses).map(Signer::Witness));
            if auditor_last {
                signers.reverse();
            }
            // Not a witness of this log, and a date before the page.
            assert!(!w.s.sign_page(Signer::Witness(w.set.witnesses), date));
            assert!(!w.s.sign_page(Signer::Auditor, date - 1));
            let before = w.s.page().unwrap().number;
            for signer in signers {
                assert_eq!(w.s.page().unwrap().number, before);
                assert_eq!(w.last().kt_seq, 1);
                assert!(!w.make(date + w.set.quiet_interval), "one at a time");
                assert!(w.s.sign_page(signer, date));
                assert!(!w.s.sign_page(signer, date), "twice");
            }
            assert_eq!(w.s.page().unwrap().number, before + 1);
            assert!(waits(&w.last(), w.hash(&r)));
        });
    }
}

#[test]
fn success_is_reported_only_after_the_page_is_shown() {
    each(|mut w| {
        let x = w.add(&w.g, &w.device(), &w.a);
        let ticket = w.list(&x, w.now);
        assert_eq!(w.outcome(ticket), Outcome::Queued);
        let date = w.now + w.set.busy_interval;
        assert!(w.make(date));
        assert!(w.s.sign_page(Signer::Auditor, date));
        for i in 0..w.set.witnesses {
            assert_eq!(w.outcome(ticket), Outcome::Queued);
            assert!(w.s.sign_page(Signer::Witness(i), date));
        }
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: 2 });
        // Sending it again gives the same answer.
        assert_eq!(w.list(&x, date), ticket);
    });
}

#[test]
fn renewed_label_and_its_first_entry_share_one_page() {
    each(|mut w| {
        let renew = |w: &World| KtTombstone::for_account(LOG, 0, &w.last(), &w.a).unwrap();
        // A list change goes first, so this one has to be signed again.
        let early = w.s.renew_label(w.account, renew(&w), w.now);
        let x = w.add(&w.g, &w.device(), &w.a);
        w.list(&x, w.now);
        assert!(installs(&w.soon(), w.hash(&x)));
        assert_eq!(w.outcome(early), Outcome::SignAgain);

        let tombstone = renew(&w);
        let ticket = w.s.renew_label(w.account, tombstone.clone(), w.now);
        let first = w.soon();
        let transition = KtTransition::Relabelled(tombstone.clone());
        assert_eq!(first.transition, transition);
        let expected = [
            (kt_label(w.account, 0), KtEntry::Retired(tombstone)),
            (kt_label(w.account, 1), KtEntry::Account(first)),
        ];
        let entries = &w.s.page().unwrap().entries;
        assert_eq!(entries.len(), expected.len());
        for (label, entry) in expected {
            assert_eq!(entries.get(&label), Some(&entry.encode().unwrap()));
        }
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: 3 });
        // From now on everything goes under the new label.
        assert!(w.note_enters(&w.a.clone()));
        let labels: Vec<_> = w.s.page().unwrap().entries.keys().cloned().collect();
        assert_eq!(labels, [kt_label(w.account, 1)]);
    });
}

#[test]
fn invalid_renewal_is_refused() {
    each(|mut w| {
        let a = w.a.clone();
        assert!(w.note_enters(&a));
        let (last, stranger) = (w.last(), w.device());
        let good = KtTombstone::for_account(LOG, 0, &last, &a).unwrap();
        let mut no_signature = good.clone();
        no_signature.signature = [0; 64];
        let mut used = no_signature.clone();
        used.kt_seq = 1;
        let mut over_limit = no_signature.clone();
        over_limit.successor_label_epoch = 17;
        let mut later = last.clone();
        later.kt_seq += 1;
        let invalid = [
            ("no signature", no_signature),
            ("no signature, number already used", used),
            ("over the limit", over_limit),
            (
                "a stranger",
                KtTombstone::for_account(LOG, 0, &last, &stranger).unwrap(),
            ),
            (
                "another label",
                KtTombstone::for_account(LOG, 1, &last, &a).unwrap(),
            ),
            (
                "number too high",
                KtTombstone::for_account(LOG, 0, &later, &a).unwrap(),
            ),
        ];
        for (name, tombstone) in invalid {
            let ticket = w.s.renew_label(w.account, tombstone, w.now);
            assert_eq!(w.outcome(ticket), Outcome::Refused, "{name}");
        }
        // The honest one gets in. Sent again after a crash, it gets the same answer.
        let ticket = w.s.renew_label(w.account, good.clone(), w.now);
        assert_eq!(w.s.renew_label(w.account, good.clone(), w.now), ticket);
        let kt_seq = w.soon().kt_seq;
        assert_eq!(w.s.renew_label(w.account, good, w.now), ticket);
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq });
    });
}

/// **An open limit, not a goal.** A listed phone can use up all 16 renewals of an account for
/// good. Each one makes the waiting seal notes sign again, but holds up no list change.
#[test]
fn listed_phone_can_use_up_all_label_renewals() {
    each(|mut w| {
        let (phone, laptop) = (w.a.clone(), w.b.clone());
        for epoch in 0..16 {
            let (note, _) = w.note(&laptop, w.now);
            let tombstone = KtTombstone::for_account(LOG, epoch, &w.last(), &phone).unwrap();
            let ticket = w.s.renew_label(w.account, tombstone, w.now);
            w.soon();
            assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));
            assert_eq!(w.outcome(note), Outcome::SignAgain);
        }
        assert!(KtTombstone::for_account(LOG, 16, &w.last(), &phone).is_err());
        assert!(w.note_enters(&laptop));
        let x = w.add(&w.g, &w.device(), &laptop);
        w.list(&x, w.now);
        assert!(installs(&w.soon(), w.hash(&x)));
    });
}

/// A directory without a change makes no new page, so the server changes an entry of its own.
#[test]
fn quiet_directory_still_makes_a_page_every_six_hours() {
    assert!(Directory::default().publish(Vec::new()).is_none());
    each(|mut w| {
        let mut own = Vec::new();
        for _ in 0..3 {
            let due = w.now + w.set.quiet_interval;
            assert!(!w.make(due - 1));
            w.page(due);
            let entries = &w.s.page().unwrap().entries;
            assert_eq!(entries.len(), 1);
            own.push(entries[QUIET_LABEL].clone());
        }
        own.dedup();
        assert_eq!(own.len(), 3);
        assert_eq!(w.last().kt_seq, 1);
        // With something to enter, the short interval counts and the own entry isn't needed.
        let x = w.add(&w.g, &w.device(), &w.a);
        w.list(&x, w.now);
        assert!(!w.make(w.now + w.set.busy_interval - 1));
        assert!(installs(&w.soon(), w.hash(&x)));
        assert!(!w.s.page().unwrap().entries.contains_key(QUIET_LABEL));
    });
}
