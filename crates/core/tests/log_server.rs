//! S0b T8c: the orders that only the log's server can keep (spec/08).
//!
//! `KtHistory` would accept most of the wrong orders too. So each test first shows with
//! `would_log` that the log's own rules allow the wrong entry, and then that the server doesn't
//! enter it. Every test runs with two different sets of settings.
use gotthard_core::{
    device::Device,
    kt::{
        check_kt_history, kt_label, AccountKtValue, EpochRoot, KtEntry, KtTombstone, KtTransition,
        SealAnchor, KT_DIRECTORY_ORIGIN as LOG,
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
        notes_per_wait: 1,
        witnesses: 2,
    },
    Settings {
        busy_interval: 600,
        quiet_interval: 3600,
        notes_per_day: 3,
        notes_per_wait: 2,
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

    /// `kt_seq` of the device's last note that is shown, 0 if there is none.
    fn last_note(&self, device: &Device) -> u64 {
        let entries = self.s.entries(self.account);
        let notes = entries.iter().flat_map(|v| &v.anchors);
        let own = notes.filter(|n| n.device == device.id);
        own.map(|n| n.kt_seq).max().unwrap_or(0)
    }

    /// A new seal with a note that replaces the device's last one and names the newest page.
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
            replaces: self.last_note(device),
            after_epoch: self.s.page().unwrap().number,
            after_root: self.s.page().unwrap().root,
            kt_seq: 0,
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

/// The note as the entry with this number shows it.
fn entered(anchor: &SealAnchor, kt_seq: u64) -> SealAnchor {
    SealAnchor {
        kt_seq,
        ..anchor.clone()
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
    // A device can't go back to its old key: that pair of ID and key stays retired (spec/02).
    each(|mut w| {
        let b = w.b.clone();
        w.nothing_on(START + DAY);
        let mut renewed = w.device();
        renewed.id = b.id;
        let changed = w.change_key(&w.g, &b, &renewed);
        w.list(&changed, w.now);
        assert!(installs(&w.soon(), w.hash(&changed)));
        let back = w.change_key(&changed, &renewed, &b);
        let ticket = w.list(&back, w.now);
        w.nothing_on(w.now + w.set.busy_interval);
        assert_eq!(w.outcome(ticket), Outcome::Refused);
    });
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
        // The two lists go into one entry, which names the second.
        for expected in [w.hash(&r), w.hash(&r), w.hash(&second)] {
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
        let notes = || Step::Notes(vec![sealed.anchor.clone()]);
        w.list(&r, w.now + 1);
        assert!(w.allowed(notes()));
        assert!(waits(&w.soon(), w.hash(&r)));
        w.stop(&r, &a, w.now + 1);
        assert!(w.allowed(notes()));
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        // The note waited and is still valid.
        assert_eq!(w.outcome(ticket), Outcome::Queued);
        let kt_seq = w.soon().kt_seq;
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq });
    });
}

/// A note names its device's last one, not the number of its entry. So the device never has to
/// sign again because something else went first, and sends the same bytes after a crash.
#[test]
fn note_stays_valid_after_a_crash_and_other_entries() {
    each(|mut w| {
        let b = w.b.clone();
        // It crashed before it sent the note, and a list change got in meanwhile.
        let lost = w.sealed(&b);
        let x = w.add(&w.g, &w.device(), &w.a);
        w.list(&x, w.now);
        assert!(installs(&w.soon(), w.hash(&x)));
        for (kind, hash, bytes) in lost.blobs.clone() {
            assert!(w.s.upload(w.account, kind, hash, bytes));
        }
        let ticket = w.send_note(&lost, w.now);
        assert_eq!(w.send_note(&lost, w.now), ticket);
        let v = w.soon();
        assert_eq!(v.anchors, [entered(&lost.anchor, v.kt_seq)]);
        // It crashed after the note got in. The same bytes get the same answer, no new entry.
        // That the sender wrote another number in doesn't matter, because it isn't signed.
        let shown = Outcome::Shown { kt_seq: v.kt_seq };
        for kt_seq in [0, v.kt_seq, 99] {
            let again = entered(&lost.anchor, kt_seq);
            assert_eq!(w.s.publish_note(w.account, again, w.now), ticket);
        }
        assert_eq!(w.outcome(ticket), shown);
        w.nothing_on(w.now + w.set.quiet_interval);
        // The same after a newer note of the device.
        assert!(w.note_enters(&b));
        assert_eq!(w.send_note(&lost, w.now), ticket);
        assert_eq!(w.outcome(ticket), shown);
    });
}

/// Each note is judged alone, so a bad or unfinished one never holds up the others.
#[test]
fn ready_notes_of_several_devices_share_one_entry() {
    each(|mut w| {
        let (a, b, c) = (w.a.clone(), w.b.clone(), w.c.clone());
        let unfinished = w.sealed(&c);
        let third = w.send_note(&unfinished, w.now);
        let mut forged = w.sealed(&c).anchor;
        forged.signature = [0; 64];
        let forged = w.s.publish_note(w.account, forged, w.now);
        assert_eq!(w.outcome(forged), Outcome::Refused);
        let (first, one) = w.note(&b, w.now);
        let (second, two) = w.note(&a, w.now);
        let v = w.soon();
        let mut expected = [&one, &two].map(|s| entered(&s.anchor, v.kt_seq));
        expected.sort_by_key(|n| n.device);
        assert_eq!(v.anchors, expected);
        for ticket in [first, second] {
            assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: v.kt_seq });
        }
        assert_eq!(w.outcome(third), Outcome::Queued);
        // Two pages later the last upload arrives. A reader sees that the seal is older.
        w.nothing_on(w.now + w.set.quiet_interval);
        for (kind, hash, bytes) in unfinished.blobs.clone() {
            assert!(w.s.upload(w.account, kind, hash, bytes));
        }
        let v = w.soon();
        let note = entered(&unfinished.anchor, v.kt_seq);
        assert!(v.anchors.contains(&note));
        let named = EpochRoot {
            akd_epoch: 1,
            root: note.after_root,
            logged_at: START,
        };
        let page = w.s.page().unwrap().number;
        assert_eq!((page, note.sealed(page, &named)), (4, Ok(1..=4)));
    });
}

/// An honest device signs two such notes only if it lost its saved state or its key changed.
#[test]
fn first_of_two_notes_that_replace_the_same_one_wins() {
    for first_is_unfinished in [false, true] {
        each(|mut w| {
            let a = w.a.clone();
            let one = w.sealed(&a);
            let first = w.send_note(&one, w.now);
            let (second, two) = w.note(&a, w.now);
            assert_eq!(one.anchor.replaces, two.anchor.replaces);
            if !first_is_unfinished {
                for (kind, hash, bytes) in one.blobs.clone() {
                    assert!(w.s.upload(w.account, kind, hash, bytes));
                }
            }
            assert!(w.allowed(Step::Notes(vec![one.anchor.clone()])));
            assert!(w.allowed(Step::Notes(vec![two.anchor.clone()])));
            // If the seal of the first one never arrives, it must not block the device.
            let (won, lost, winner, loser) = if first_is_unfinished {
                (second, first, &two, &one)
            } else {
                (first, second, &one, &two)
            };
            let v = w.soon();
            assert_eq!(v.anchors, [entered(&winner.anchor, v.kt_seq)]);
            assert_eq!(w.outcome(won), Outcome::Shown { kt_seq: v.kt_seq });
            assert_eq!(w.outcome(lost), Outcome::SignAgain);
            assert!(!w.allowed(Step::Notes(vec![loser.anchor.clone()])));
            let retry = w.send_note(loser, w.now);
            assert_eq!(w.outcome(retry), Outcome::SignAgain);
            w.nothing_on(w.now + w.set.quiet_interval);
            assert!(w.note_enters(&a));
        });
    }
}

#[test]
fn queued_note_is_dropped_after_a_removal_or_key_change() {
    each(|mut w| {
        let (a, b, c) = (w.a.clone(), w.b.clone(), w.c.clone());
        w.nothing_on(START + DAY);
        assert!(w.note_enters(&b));
        let (from_b, _) = w.note(&b, w.now);
        let (from_c, _) = w.note(&c, w.now);
        let (from_a, _) = w.note(&a, w.now);

        // The phone is removed, then the tablet changes its key. What the old key signed
        // doesn't count any more.
        let gone = w.remove(&w.g, &[&c], &a);
        w.list(&gone, w.now);
        assert!(installs(&w.soon(), w.hash(&gone)));
        assert_eq!(w.outcome(from_c), Outcome::Refused);
        let mut renewed = w.device();
        renewed.id = b.id;
        let changed = w.change_key(&gone, &b, &renewed);
        w.list(&changed, w.now);
        assert!(installs(&w.soon(), w.hash(&changed)));
        assert_eq!(w.outcome(from_b), Outcome::Refused);

        // The same seal, signed with the new key, gets in together with the laptop's note. It
        // replaces the same note as before, although the old key signed that one.
        let (again, sealed) = w.note(&renewed, w.now);
        assert_eq!(sealed.anchor.replaces, w.last_note(&b));
        assert_ne!(sealed.anchor.replaces, 0);
        let kt_seq = w.soon().kt_seq;
        for ticket in [from_a, again] {
            assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq });
        }
        let devices: Vec<_> = w.last().anchors.iter().map(|n| n.device).collect();
        assert_eq!(devices.len(), 2);
        assert!(!devices.contains(&c.id));
    });
}

/// A renewal names the number of the last entry, so a note in between would end it.
#[test]
fn notes_wait_for_a_renewal_and_stay_valid() {
    each(|mut w| {
        let (a, b) = (w.a.clone(), w.b.clone());
        let (note, sealed) = w.note(&b, w.now);
        let tombstone = KtTombstone::for_account(LOG, 0, &w.last(), &a).unwrap();
        let renewal = w.s.renew_label(w.account, tombstone, w.now + 1);
        assert!(w.allowed(Step::Notes(vec![sealed.anchor.clone()])));
        let v = w.soon();
        assert_eq!(w.outcome(renewal), Outcome::Shown { kt_seq: v.kt_seq });
        assert_eq!(w.outcome(note), Outcome::Queued);
        let v = w.soon();
        assert_eq!(v.anchors, [entered(&sealed.anchor, v.kt_seq)]);
        assert_eq!(w.outcome(note), Outcome::Shown { kt_seq: v.kt_seq });
        let entries = &w.s.page().unwrap().entries;
        assert!(entries.contains_key(&kt_label(w.account, 1)));
    });
}

/// In the same group the epoch has to rise, and the note has to name a page that was shown. An
/// old page is fine, because a note may wait.
#[test]
fn note_over_an_outdated_epoch_is_refused() {
    each(|mut w| {
        let a = w.a.clone();
        w.epoch = 5;
        let first = w.sealed(&a);
        assert!(w.note_enters(&a));
        let newest = w.last().anchors[0].account_epoch;
        assert_eq!(first.anchor.account_epoch + 1, newest);
        let refused = |w: &mut World, edit: &dyn Fn(&mut SealAnchor)| {
            let mut anchor = w.sealed(&a).anchor;
            edit(&mut anchor);
            let anchor = anchor.sign(LOG, &a).unwrap();
            let ticket = w.s.publish_note(w.account, anchor, w.now);
            w.outcome(ticket) == Outcome::Refused
        };
        assert!(refused(&mut w, &|n| n.account_epoch = newest - 1));
        assert!(refused(&mut w, &|n| n.account_epoch = newest));
        assert!(refused(&mut w, &|n| n.after_root = [9; 32]));
        assert!(refused(&mut w, &|n| n.after_epoch -= 1));
        assert!(refused(&mut w, &|n| n.after_epoch = 0));

        // The page after this one is made, but not shown. Its root isn't public yet.
        let early = w.sealed(&a);
        let old_page = early.anchor.after_epoch;
        let x = w.add(&w.g, &w.device(), &a);
        w.list(&x, w.now);
        let date = w.now + w.set.busy_interval;
        assert!(w.make(date));
        let made = w.s.last_made().unwrap();
        let (number, root) = (made.number, made.root);
        assert_eq!(number, old_page + 1);
        let names_made = |n: &mut SealAnchor| (n.after_epoch, n.after_root) = (number, root);
        assert!(refused(&mut w, &names_made));
        w.sign(date);
        // Once it is shown, the same page may be named.
        let mut later = w.sealed(&a).anchor;
        names_made(&mut later);
        let later = later.sign(LOG, &a).unwrap();
        let ticket = w.s.publish_note(w.account, later, w.now);
        assert_ne!(w.outcome(ticket), Outcome::Refused);
        w.nothing_on(w.now + w.set.quiet_interval);
        for (kind, hash, bytes) in early.blobs.clone() {
            assert!(w.s.upload(w.account, kind, hash, bytes));
        }
        let ticket = w.send_note(&early, w.now);
        let v = w.soon();
        assert_eq!(v.anchors, [entered(&early.anchor, v.kt_seq)]);
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq: v.kt_seq });
        assert!(old_page + 2 < w.s.page().unwrap().number);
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
        assert!(w.allowed(Step::Notes(vec![sealed.anchor])));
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
        w.nothing_on(first + DAY - 1);
        let date = (first + DAY).max(w.now + w.set.busy_interval);
        w.page(date);
        assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));
    });
}

#[test]
fn reserved_place_stays_free_for_each_device_during_a_wait() {
    for mut set in SETTINGS {
        // The laptop uses up its day before the wait. During the wait that doesn't count.
        set.notes_per_day = 1;
        let mut w = World::new(set);
        let devices = [w.a.clone(), w.b.clone(), w.c.clone()];
        assert!(w.note_enters(&devices[0]));
        assert!(!w.note_enters(&devices[0]));
        let r = w.recover(&w.code);
        w.list(&r, w.now);
        assert!(waits(&w.soon(), w.hash(&r)));
        // The laptop's note from before gets the first place.
        assert_eq!(w.soon().anchors.len(), 1);
        for _ in 1..set.notes_per_wait {
            assert!(w.note_enters(&devices[0]));
        }
        // Whatever the laptop sends, the others keep their own places.
        let mut left = vec![w.note(&devices[0], w.now)];
        for other in &devices[1..] {
            for _ in 0..set.notes_per_wait {
                assert!(w.note_enters(other));
            }
            left.push(w.note(other, w.now));
        }
        w.nothing_on(w.now + set.quiet_interval);
        for (ticket, sealed) in &left {
            assert_eq!(w.outcome(*ticket), Outcome::Queued);
            assert!(w.allowed(Step::Notes(vec![sealed.anchor.clone()])));
        }
        // All places are used, but the Stop gets in. A day later the rest does, in one entry.
        w.stop(&r, &devices[0], w.now);
        assert!(is_stop_of(&w.soon(), w.hash(&r)));
        let kt_seq = w.page(w.now + DAY).kt_seq;
        for (ticket, _) in left {
            assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq });
        }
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
        // Then both go into one entry, which names the second (spec/08, several lists in one
        // entry). The log finds the first among the stored lists.
        w.list(&first, w.now);
        assert!(installs(&w.soon(), w.hash(&second)));
        w.nothing_on(w.now + w.set.quiet_interval);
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
            assert!(w.allowed(Step::Notes(vec![sealed.anchor.clone()])));
            w.nothing_on(w.now + w.set.quiet_interval);
            assert_eq!(w.outcome(ticket), Outcome::Queued);
            send(&mut w, missing);
            let v = w.soon();
            assert_eq!(v.anchors, [entered(&sealed.anchor, v.kt_seq)]);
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
        let (last, stranger) = (w.last_note(&a), w.device());
        let names_old = |w: &World, replaces, by: &Device| {
            let mut anchor = SealAnchor {
                account_epoch: w.epoch + 1,
                replaces,
                ..old.anchor.clone()
            };
            anchor.kt_seq = 0;
            anchor.sign(LOG, by).unwrap()
        };
        let unsigned = |replaces| SealAnchor {
            signature: [0; 64],
            ..names_old(&w, replaces, &a)
        };
        let mut older = old.anchor.clone();
        older.replaces = last;
        let mut other_group = names_old(&w, last, &a);
        other_group.account_group = SpaceId([9; 32]);
        let invalid = [
            ("no signature", unsigned(last)),
            ("no signature, replaces a future note", unsigned(u64::MAX)),
            ("no signature, replaces an older note", unsigned(0)),
            ("a stranger", names_old(&w, 0, &stranger)),
            ("a removed device", names_old(&w, 0, &c)),
            (
                "a listed phone, replaces a future note",
                names_old(&w, u64::MAX, &b),
            ),
            ("replaces another device's note", names_old(&w, last, &b)),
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
        let kt_seq = w.soon().kt_seq;
        assert_eq!(w.send_note(&sealed, w.now), ticket);
        assert_eq!(w.outcome(ticket), Outcome::Shown { kt_seq });

        // A note of a device that isn't listed yet is refused too. Once it is, the same bytes
        // get in.
        let new = w.device();
        let (refused, early) = w.note(&new, w.now);
        assert_eq!(w.outcome(refused), Outcome::Refused);
        let added = w.add(&without_c, &new, &a);
        w.list(&added, w.now);
        assert!(installs(&w.soon(), w.hash(&added)));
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
/// good. Each one holds up the waiting seal notes by a page, but no list change.
#[test]
fn listed_phone_can_use_up_all_label_renewals() {
    each(|mut w| {
        let (phone, laptop) = (w.a.clone(), w.b.clone());
        let (note, _) = w.note(&laptop, w.now);
        for epoch in 0..16 {
            let tombstone = KtTombstone::for_account(LOG, epoch, &w.last(), &phone).unwrap();
            let ticket = w.s.renew_label(w.account, tombstone, w.now);
            w.soon();
            assert!(matches!(w.outcome(ticket), Outcome::Shown { .. }));
            assert_eq!(w.outcome(note), Outcome::Queued);
        }
        assert!(KtTombstone::for_account(LOG, 16, &w.last(), &phone).is_err());
        let kt_seq = w.soon().kt_seq;
        assert_eq!(w.outcome(note), Outcome::Shown { kt_seq });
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
