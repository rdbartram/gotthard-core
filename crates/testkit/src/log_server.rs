//! The server of the key log in tests (spec/08): a queue for each account, and pages with a
//! date. The service has to pass the same tests (`crates/core/tests/log_server.rs`) later.
//!
//! `KtHistory` says which entries are **possible**. Which of them goes first is decided here,
//! because only the server knows what is still in the queue and when a page was shown.
//!
//! **Dates come from the caller, never from a clock.** The 72 hours and the 24 hours count from
//! the dates of shown pages. The time of arrival only says what came first, or in time.
//!
//! **Stand-ins.** [`Directory`] is a plain map without proofs, and [`LogServer::sign_page`]
//! only notes who signed. The real directory, its proofs and the signed checkpoints go in
//! there. The tests for the order don't need them.
//!
//! **Anybody can send anything.** A list, a Stop, a seal note or a renewal proves itself by its
//! signature. As long as the server can't check one, it counts for nothing. Who may upload and
//! delete seals is not checked here.
//!
//! Nothing here depends on whether a removed device is suspended until the log confirms it.
use gotthard_core::{
    kt::{
        check_kt_history, kt_label, AccountKtValue, InstalledKt, KtEntry, KtTombstone,
        KtTransition, PendingKind, PendingKt, SealAnchor, KT_DIRECTORY_ORIGIN as LOG,
    },
    roster::{
        PendingVetoMessage, RosterEntry, SignedRoster, SignerKind, NEW_DEVICE_COOL_OFF_SECS,
        RECOVERY_DELAY_SECS,
    },
    AccountId, DeviceId,
};
use openmls::prelude::{HashType, OpenMlsCrypto, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;
use std::collections::{BTreeMap, BTreeSet};

/// The server's own entry, for pages without any other. No account or tenant label has this
/// length.
pub const QUIET_LABEL: &[u8] = b"quiet-page";

/// Nothing here is decided yet, so there are no default values.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// Seconds between two pages if something can be entered.
    pub busy_interval: u64,
    /// Seconds between two pages if nothing can.
    pub quiet_interval: u64,
    /// Seal notes per device in any 24 hours.
    pub notes_per_day: usize,
    /// Seal notes of the whole account while one change waits.
    pub notes_per_wait: usize,
    /// How many of those stay free for each listed device.
    pub reserved_per_device: usize,
    pub witnesses: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signer {
    Auditor,
    Witness(u8),
}

/// What a sender may know about its submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Not shown yet. The entry may already be on a page that isn't fully signed.
    Queued,
    Shown {
        kt_seq: u64,
    },
    /// Another entry took the number that the device signed.
    SignAgain,
    /// It can't be entered. The same bytes are judged again if they are sent again.
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlobKind {
    GroupSeal,
    HistorySeal,
    /// The server's share for the history seal, stored under that seal's hash.
    Share,
}

/// One possible next entry of an account.
#[derive(Clone, Debug)]
pub enum Step {
    /// The list takes effect. For an account without entries, its first list.
    Install(SignedRoster),
    Wait(SignedRoster),
    Stop(PendingVetoMessage),
    Mature,
    Note(SealAnchor),
    Renew(KtTombstone),
}

/// The entries of one page by label, with the page's dates.
#[derive(Clone, Debug)]
pub struct Page {
    pub number: u64,
    pub made: u64,
    pub entries: Entries,
    signed: BTreeSet<Signer>,
    /// The date of the last witness.
    witnessed: u64,
    /// `witnessed`, once everybody signed.
    shown: Option<u64>,
}

pub type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// What a later reader needs to date an entry. A real proof goes here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedProof {
    pub page: u64,
    pub date: u64,
    pub value: Vec<u8>,
}

/// Stand-in for the directory. It keeps the newest value of each label.
#[derive(Default)]
pub struct Directory(Entries);

impl Directory {
    /// Make the next page. Without a change there is none. If a label comes twice, the
    /// directory refuses the **whole** page, so one account could hold up all the others.
    pub fn publish(&mut self, changes: Vec<(Vec<u8>, Vec<u8>)>) -> Option<Entries> {
        let count = changes.len();
        let page: Entries = changes.into_iter().collect();
        if count == 0 || page.len() != count {
            return None;
        }
        self.0.extend(page.clone());
        Some(page)
    }

    pub fn newest(&self, label: &[u8]) -> Option<&Vec<u8>> {
        self.0.get(label)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Queued,
    Entered(u64),
    SignAgain,
    Refused,
}

#[derive(Clone, PartialEq)]
enum What {
    List(SignedRoster),
    Stop(PendingVetoMessage),
    Note(SealAnchor),
    Renew(KtTombstone),
}

struct Item {
    received: u64,
    what: What,
    state: State,
}

#[derive(Default)]
struct Account {
    lists: Vec<SignedRoster>,
    by_hash: BTreeMap<[u8; 32], usize>,
    /// Each entry with the index of its page.
    entered: Vec<(AccountKtValue, usize)>,
    /// In order of arrival. The index is the ticket.
    items: Vec<Item>,
    blobs: BTreeMap<(BlobKind, [u8; 32]), Vec<u8>>,
    saved: BTreeMap<u64, SavedProof>,
    label_epoch: u32,
}

pub struct LogServer {
    set: Settings,
    crypto: Provider,
    accounts: BTreeMap<AccountId, Account>,
    directory: Directory,
    pages: Vec<Page>,
}

/// An entry that goes on the next page, with the ticket it answers.
type Chosen = (Option<usize>, AccountKtValue);

impl LogServer {
    pub fn new(set: Settings) -> Self {
        Self {
            set,
            crypto: Provider::default(),
            accounts: BTreeMap::new(),
            directory: Directory::default(),
            pages: Vec::new(),
        }
    }

    // ---- What devices send. Each call returns a ticket for `outcome`. ----

    /// Store a signed list and queue it. The first one opens the account.
    pub fn publish_list(&mut self, account: AccountId, list: SignedRoster, date: u64) -> u64 {
        let hash = list.hash(self.crypto.crypto());
        let a = self.accounts.entry(account).or_default();
        if let (Ok(hash), false) = (hash, a.lists.contains(&list)) {
            a.by_hash.insert(hash, a.lists.len());
            a.lists.push(list.clone());
        }
        self.queue(account, What::List(list), date)
    }

    /// Queue a Stop. The change it names may be new to the server, so store and queue that
    /// first: the log has to show it as waiting before it can show the Stop.
    pub fn publish_stop(&mut self, account: AccountId, m: PendingVetoMessage, date: u64) -> u64 {
        if !self.lists(account).contains(&m.proposal) {
            self.publish_list(account, m.proposal.clone(), date);
        }
        self.queue(account, What::Stop(m), date)
    }

    pub fn publish_note(&mut self, account: AccountId, anchor: SealAnchor, date: u64) -> u64 {
        self.queue(account, What::Note(anchor), date)
    }

    pub fn renew_label(&mut self, account: AccountId, tombstone: KtTombstone, date: u64) -> u64 {
        self.queue(account, What::Renew(tombstone), date)
    }

    /// False if a seal doesn't have the hash that it is sent under, or if another share is
    /// already stored there. The server can't tell whether a share is right, so the first one
    /// stays. Its device seals again if it gets `false`.
    pub fn upload(
        &mut self,
        account: AccountId,
        kind: BlobKind,
        hash: [u8; 32],
        bytes: Vec<u8>,
    ) -> bool {
        let actual = self.crypto.crypto().hash(HashType::Sha2_256, &bytes);
        if kind != BlobKind::Share && !actual.is_ok_and(|h| h.as_slice() == hash) {
            return false;
        }
        let blobs = &mut self.accounts.entry(account).or_default().blobs;
        *blobs.entry((kind, hash)).or_insert_with(|| bytes.clone()) == bytes
    }

    /// Delete a seal or share. False while a queued note, the newest entry or the newest
    /// **shown** entry still names it.
    pub fn delete(&mut self, account: AccountId, kind: BlobKind, hash: [u8; 32]) -> bool {
        let shown = self.entries(account).pop();
        let Some(a) = self.accounts.get_mut(&account) else {
            return false;
        };
        let queued = a.queued().filter_map(|(_, i)| match &i.what {
            What::Note(note) => Some(note),
            _ => None,
        });
        let entered = a.entered.last().map(|(v, _)| v);
        let named = shown.iter().chain(entered).flat_map(|v| &v.anchors);
        if named
            .chain(queued)
            .any(|n| blobs_of(n).contains(&(kind, hash)))
        {
            return false;
        }
        a.blobs.remove(&(kind, hash));
        true
    }

    // ---- What anyone can read. ----

    pub fn outcome(&self, account: AccountId, ticket: u64) -> Outcome {
        let a = self.accounts.get(&account);
        let item = a.and_then(|a| a.items.get(ticket as usize));
        match item.map(|i| i.state) {
            Some(State::Entered(kt_seq)) => {
                let shown = self.entries(account).iter().any(|v| v.kt_seq == kt_seq);
                match shown {
                    true => Outcome::Shown { kt_seq },
                    false => Outcome::Queued,
                }
            }
            Some(State::Queued) => Outcome::Queued,
            Some(State::SignAgain) => Outcome::SignAgain,
            Some(State::Refused) | None => Outcome::Refused,
        }
    }

    /// The account's entries on shown pages.
    pub fn entries(&self, account: AccountId) -> Vec<AccountKtValue> {
        let entered = self.accounts.get(&account).into_iter();
        entered
            .flat_map(|a| &a.entered)
            .filter(|(_, page)| self.pages[*page].shown.is_some())
            .map(|(v, _)| v.clone())
            .collect()
    }

    pub fn lists(&self, account: AccountId) -> &[SignedRoster] {
        self.accounts.get(&account).map_or(&[], |a| &a.lists)
    }

    /// The newest shown page.
    pub fn page(&self) -> Option<&Page> {
        self.pages.iter().rev().find(|p| p.shown.is_some())
    }

    pub fn saved(&self, account: AccountId, kt_seq: u64) -> Option<&SavedProof> {
        self.accounts.get(&account)?.saved.get(&kt_seq)
    }

    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// The next entry for this step if the log's own rules allow it, whatever the server's
    /// order says.
    pub fn would_log(&self, account: AccountId, step: &Step) -> Option<AccountKtValue> {
        let a = self.accounts.get(&account)?;
        a.draft(account, step, self.crypto.crypto())
    }

    // ---- Pages ----

    /// Make a page on this date, with at most one entry per account. `None` if it isn't due yet
    /// or if the last page isn't shown.
    pub fn make_page(&mut self, date: u64) -> Option<u64> {
        let since = match self.pages.last() {
            Some(last) if last.shown? > date => return None,
            Some(last) => date - last.made,
            None => u64::MAX,
        };
        // One choice for each account, so no label can come twice.
        let choose = |(id, a): (&AccountId, &Account)| Some((*id, self.choose(*id, a, date)?));
        let next: Vec<_> = self.accounts.iter().filter_map(choose).collect();
        let quiet = since >= self.set.quiet_interval;
        if !quiet && (next.is_empty() || since < self.set.busy_interval) {
            return None;
        }
        let number = self.pages.len() as u64 + 1;
        let mut changes = Vec::new();
        for (id, (item, value)) in next {
            let a = self.accounts.get_mut(&id)?;
            if let KtTransition::Relabelled(tombstone) = &value.transition {
                let retired = KtEntry::Retired(tombstone.clone());
                changes.push((kt_label(id, a.label_epoch), retired.encode().ok()?));
                a.label_epoch = tombstone.successor_label_epoch;
            }
            let wire = KtEntry::Account(value.clone()).encode().ok()?;
            changes.push((kt_label(id, a.label_epoch), wire));
            if let Some(n) = item {
                a.items[n].state = State::Entered(value.kt_seq);
            }
            a.entered.push((value, self.pages.len()));
            a.tidy(id, self.crypto.crypto());
        }
        if changes.is_empty() {
            changes.push((QUIET_LABEL.to_vec(), number.to_be_bytes().to_vec()));
        }
        let entries = self.directory.publish(changes);
        self.pages.push(Page {
            number,
            made: date,
            entries: entries.expect("each label once"),
            signed: BTreeSet::new(),
            witnessed: 0,
            shown: None,
        });
        Some(number)
    }

    /// Sign the last page. With the last signature it is shown. False if this signature doesn't
    /// count: no open page, an unknown signer, twice, or a date before the page was made.
    pub fn sign_page(&mut self, signer: Signer, date: u64) -> bool {
        let known = !matches!(signer, Signer::Witness(i) if i >= self.set.witnesses);
        let Some(page) = self.pages.last_mut().filter(|p| p.shown.is_none()) else {
            return false;
        };
        if !known || date < page.made || !page.signed.insert(signer) {
            return false;
        }
        if signer != Signer::Auditor {
            page.witnessed = page.witnessed.max(date);
        }
        if page.signed.len() == usize::from(self.set.witnesses) + 1 {
            page.shown = Some(page.witnessed);
            let (number, date) = (page.number, page.witnessed);
            self.save_proofs(number, date);
        }
        true
    }

    /// Save what a later reader needs to date the start of a wait and each list that takes
    /// effect.
    fn save_proofs(&mut self, page: u64, date: u64) {
        let last = self.pages.len() - 1;
        for (id, a) in &mut self.accounts {
            let Some((v, _)) = a.entered.last().filter(|(_, page)| *page == last) else {
                continue;
            };
            let starts = v.transition == KtTransition::PendingSet;
            let value = self.directory.newest(&kt_label(*id, a.label_epoch));
            if let Some(value) = value.filter(|_| starts || v.installed.kt_seq == v.kt_seq) {
                let value = value.clone();
                a.saved.insert(v.kt_seq, SavedProof { page, date, value });
            }
        }
    }

    // ---- Which entry is next ----

    /// Lists, Stops and finished waits first, by time of arrival. Then label renewals, then
    /// seal notes.
    fn choose(&self, id: AccountId, a: &Account, date: u64) -> Option<Chosen> {
        let draft = |step: Step| a.draft(id, &step, self.crypto.crypto());
        let pending = a.entered.last().and_then(|(v, _)| v.pending);
        // The wait began on the page that shows it.
        let began = pending.and_then(|p| {
            let (_, page) = a.entered.iter().find(|(v, _)| v.kt_seq == p.set_seq)?;
            self.pages[*page].shown
        });
        let end = began.map(|began| began + RECOVERY_DELAY_SECS);
        let in_time = |i: &Item| end.is_none_or(|end| i.received < end);
        let matured = end.is_some_and(|end| date >= end);

        for (n, item) in a.queued().filter(|(_, i)| !matured || in_time(i)) {
            let value = match &item.what {
                What::List(r) => {
                    if r.signer_kind == SignerKind::Recovery {
                        let mut stops = a.queued().filter(|(_, i)| in_time(i));
                        if let Some(first) = stops.find_map(|stop| self.hidden(id, a, stop, began))
                        {
                            return Some(first);
                        }
                    }
                    // The log would take a removal at once, even if the dates make it wait.
                    let at_once = match self.still_waits(a, r, date) {
                        true => None,
                        false => draft(Step::Install(r.clone())),
                    };
                    at_once.or_else(|| draft(Step::Wait(r.clone())))
                }
                What::Stop(m) => draft(Step::Stop(m.clone())),
                What::Note(_) | What::Renew(_) => None,
            };
            if let Some(value) = value {
                return Some((Some(n), value));
            }
        }
        if matured {
            return Some((None, draft(Step::Mature)?));
        }
        let renewal = a.queued().find_map(|(n, i)| match &i.what {
            What::Renew(t) => Some((Some(n), draft(Step::Renew(t.clone()))?)),
            _ => None,
        });
        renewal.or_else(|| {
            a.queued().find_map(|(n, i)| match &i.what {
                What::Note(note) if a.stored(note) && self.has_place(a, note.device, date) => {
                    Some((Some(n), draft(Step::Note(note.clone()))?))
                }
                _ => None,
            })
        })
    }

    /// If this is a Stop of a recovery that the log didn't show as waiting when the Stop
    /// arrived, what has to be entered before any other recovery: that recovery, then the Stop.
    fn hidden(
        &self,
        id: AccountId,
        a: &Account,
        (n, item): (usize, &Item),
        began: Option<u64>,
    ) -> Option<Chosen> {
        let What::Stop(m) = &item.what else {
            return None;
        };
        let pending = a.entered.last().and_then(|(v, _)| v.pending);
        let waits = pending.is_some_and(|p| p.roster_hash == m.veto.proposal_hash);
        let shown = waits && began.is_some_and(|began| item.received >= began);
        if shown || m.proposal.signer_kind != SignerKind::Recovery {
            return None;
        }
        let draft = |step: Step| a.draft(id, &step, self.crypto.crypto());
        if let Some(stop) = draft(Step::Stop(m.clone())) {
            return Some((Some(n), stop));
        }
        let is_it = |i: &Item| matches!(&i.what, What::List(r) if *r == m.proposal);
        let list = a.queued().find(|(_, i)| is_it(i)).map(|(n, _)| n);
        Some((list, draft(Step::Wait(m.proposal.clone()))?))
    }

    /// True if, by the dates of the pages, the signer of this removal or every other device it
    /// keeps was listed less than 24 hours ago. If its Stop is in the queue, what counts is
    /// when that arrived: a late page must not turn a stopped removal into a finished one.
    fn still_waits(&self, a: &Account, r: &SignedRoster, date: u64) -> bool {
        let Some(current) = a.current() else {
            return false;
        };
        let stop = a.queued().find_map(|(_, i)| match &i.what {
            What::Stop(m) if m.proposal == *r => Some(i.received),
            _ => None,
        });
        let at = stop.unwrap_or(date).min(date);
        let old = |d: &RosterEntry| {
            let since = self.listed_since(a, d);
            since.is_some_and(|since| at.saturating_sub(since) >= NEW_DEVICE_COOL_OFF_SECS)
        };
        let (mut removes, mut old_signer, mut old_peer) = (false, false, false);
        for d in &current.roster.devices {
            if d.signature_key == r.signer_key {
                old_signer = old(d);
            } else if lists(r, d) {
                old_peer |= old(d);
            } else {
                removes = true;
            }
        }
        r.signer_kind == SignerKind::Device && removes && !(old_signer && old_peer)
    }

    /// The date of the page since which every list names this device with this key.
    fn listed_since(&self, a: &Account, d: &RosterEntry) -> Option<u64> {
        let installed = a
            .entered
            .iter()
            .filter(|(v, _)| v.installed.kt_seq == v.kt_seq);
        installed.fold(None, |since, (v, page)| {
            let list = a.list(v.roster_hash);
            let listed = list.is_some_and(|r| lists(r, d));
            listed.then(|| since.or(self.pages[*page].shown)).flatten()
        })
    }

    /// Whether the limits leave a place for another note of this device.
    fn has_place(&self, a: &Account, device: DeviceId, date: u64) -> bool {
        let notes = || {
            a.entered.iter().filter_map(|(v, page)| {
                let new = v.anchors.iter().find(|n| n.kt_seq == v.kt_seq)?;
                Some((new.device, v.kt_seq, self.pages[*page].shown?))
            })
        };
        let today = notes().filter(|(d, _, shown)| *d == device && date - shown < 24 * 3600);
        if today.count() >= self.set.notes_per_day {
            return false;
        }
        let Some(wait) = a.entered.last().and_then(|(v, _)| v.pending) else {
            return true;
        };
        let used = |by: DeviceId| {
            let in_wait = notes().filter(|(d, seq, _)| *d == by && *seq > wait.set_seq);
            in_wait.count()
        };
        let reserved = self.set.reserved_per_device;
        if used(device) < reserved {
            return true;
        }
        // Count each other device with at least its reserved places.
        let current = a.current().into_iter();
        let others = current
            .flat_map(|r| &r.roster.devices)
            .filter(|d| d.device != device);
        let taken: usize = others.map(|d| used(d.device).max(reserved)).sum();
        used(device) + taken < self.set.notes_per_wait
    }

    /// Queue a submission, or return the ticket it already has. A stopped change gets a new
    /// one: a removal may come back, but only if somebody sends it again.
    fn queue(&mut self, account: AccountId, what: What, received: u64) -> u64 {
        let crypto = self.crypto.crypto();
        let a = self.accounts.entry(account).or_default();
        let stopped = matches!(&what, What::List(r) if a.stopped(r, crypto));
        let known = a.items.iter().rposition(|i| {
            let open = match i.state {
                State::Queued => true,
                State::Entered(_) => !stopped,
                State::SignAgain | State::Refused => false,
            };
            open && i.what == what
        });
        let ticket = known.unwrap_or_else(|| {
            a.items.push(Item {
                received,
                what,
                state: State::Queued,
            });
            a.tidy(account, crypto);
            a.items.len() - 1
        });
        ticket as u64
    }
}

impl Account {
    fn queued(&self) -> impl Iterator<Item = (usize, &Item)> {
        let items = self.items.iter().enumerate();
        items.filter(|(_, i)| i.state == State::Queued)
    }

    fn list(&self, hash: [u8; 32]) -> Option<&SignedRoster> {
        self.lists.get(*self.by_hash.get(&hash)?)
    }

    /// The list in effect.
    fn current(&self) -> Option<&SignedRoster> {
        self.list(self.entered.last()?.0.roster_hash)
    }

    fn stored(&self, note: &SealAnchor) -> bool {
        blobs_of(note).iter().all(|b| self.blobs.contains_key(b))
    }

    /// Whether the log shows a Stop of this change and it didn't take effect afterwards.
    fn stopped(&self, r: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        let hash = r.hash(crypto).ok();
        let last = self
            .entered
            .iter()
            .rev()
            .find_map(|(v, _)| match &v.transition {
                KtTransition::PendingVetoed(s) if Some(s.proposal_hash) == hash => Some(true),
                _ if Some(v.roster_hash) == hash => Some(false),
                _ => None,
            });
        last == Some(true)
    }

    /// Whether a listed device signed this Stop of a change to the list in effect, and that
    /// change can wait. The log can't always take the Stop now, so ask it what it would do
    /// right after that list: first the change waits, then the Stop.
    fn may_stop(&self, id: AccountId, m: &PendingVetoMessage, crypto: &impl OpenMlsCrypto) -> bool {
        let mut values = self.values();
        while values
            .last()
            .is_some_and(|v| v.installed.kt_seq != v.kt_seq)
        {
            values.pop();
        }
        let wait = Step::Wait(m.proposal.clone());
        let Some(waits) = self.draft_after(&values, id, &wait, crypto) else {
            return false;
        };
        values.push(waits);
        let stop = Step::Stop(m.clone());
        self.draft_after(&values, id, &stop, crypto).is_some()
    }

    /// True for a seal note that no device in the current list signed, and for a renewal
    /// without a valid signature for the entry it names. The numbers are checked elsewhere.
    fn forged(&self, id: AccountId, what: &What, crypto: &impl OpenMlsCrypto) -> bool {
        match what {
            What::Note(n) => {
                let mut devices = self.current().into_iter().flat_map(|r| &r.roster.devices);
                let signer = devices.find(|d| d.device == n.device);
                signer.is_none_or(|d| n.verify(LOG, id, &d.signature_key, crypto).is_err())
            }
            What::Renew(t) => {
                let valid = || {
                    let label_epoch = t.successor_label_epoch.checked_sub(1)?;
                    let (v, _) = self.entered.iter().find(|(v, _)| v.kt_seq == t.kt_seq)?;
                    let list = self.list(v.roster_hash)?;
                    t.verify_account(LOG, label_epoch, v, list, crypto).ok()
                };
                valid().is_none()
            }
            What::List(_) | What::Stop(_) => false,
        }
    }

    /// Whether another entry took the number that the device signed. **The only place that
    /// decides this.** A note signs the number of its own entry, a tombstone that of the entry
    /// before.
    fn overtaken(&self, what: &What) -> bool {
        let last = self.entered.last().map_or(0, |(v, _)| v.kt_seq);
        match what {
            What::Note(note) => note.kt_seq <= last,
            What::Renew(tombstone) => tombstone.kt_seq < last,
            What::List(_) | What::Stop(_) => false,
        }
    }

    /// Give every queued submission that can't be entered any more its answer.
    fn tidy(&mut self, id: AccountId, crypto: &impl OpenMlsCrypto) {
        let answer = |(n, i): (usize, &Item)| {
            if self.forged(id, &i.what, crypto) {
                return Some((n, State::Refused));
            }
            if self.overtaken(&i.what) {
                return Some((n, State::SignAgain));
            }
            let hopeless = self.hopeless(id, &i.what, crypto);
            hopeless.then_some((n, State::Refused))
        };
        let answers: Vec<_> = self.queued().filter_map(answer).collect();
        for (n, state) in answers {
            self.items[n].state = state;
        }
    }

    /// True for what the log can't take any more:
    /// - a seal note or renewal that it doesn't take as the very next entry. Every entry uses
    ///   up a number, so later it would be too late;
    /// - a change of an older list, and its Stop;
    /// - an invalid Stop of a change to the current list;
    /// - if nothing is waiting, a change to the current list that the log takes neither as
    ///   waiting nor as installed. The same for its Stop.
    fn hopeless(&self, id: AccountId, what: &What, crypto: &impl OpenMlsCrypto) -> bool {
        let can = |step: Step| self.draft(id, &step, crypto).is_some();
        let (r, stop) = match what {
            What::List(r) => (r, None),
            What::Stop(m) => (&m.proposal, Some(m)),
            What::Note(n) => return !can(Step::Note(n.clone())),
            What::Renew(t) => return !can(Step::Renew(t.clone())),
        };
        let Some((last, _)) = self.entered.last() else {
            return false;
        };
        if r.roster.version <= last.roster_version {
            return true;
        }
        if r.roster.prev != last.roster_hash {
            return false;
        }
        if stop.is_some_and(|m| !self.may_stop(id, m, crypto)) {
            return true;
        }
        last.pending.is_none()
            && (stop.is_some() || !can(Step::Install(r.clone())))
            && !can(Step::Wait(r.clone()))
    }

    fn values(&self) -> Vec<AccountKtValue> {
        self.entered.iter().map(|(v, _)| v.clone()).collect()
    }

    /// Build the next entry and check it together with all before it.
    fn draft(
        &self,
        id: AccountId,
        step: &Step,
        crypto: &impl OpenMlsCrypto,
    ) -> Option<AccountKtValue> {
        self.draft_after(&self.values(), id, step, crypto)
    }

    /// The same after other entries than the account's own. The list in effect has to be the
    /// same.
    fn draft_after(
        &self,
        before: &[AccountKtValue],
        id: AccountId,
        step: &Step,
        crypto: &impl OpenMlsCrypto,
    ) -> Option<AccountKtValue> {
        let passes = |v: &AccountKtValue| {
            let values = [before, std::slice::from_ref(v)].concat();
            check_kt_history(LOG, id, &values, &self.lists, crypto).is_ok()
        };
        let Some(last) = before.last() else {
            let Step::Install(first) = step else {
                return None;
            };
            let v = AccountKtValue {
                kt_seq: 1,
                roster_version: 0,
                roster_hash: first.hash(crypto).ok()?,
                installed: InstalledKt {
                    kt_seq: 1,
                    from_set_seq: None,
                },
                pending: None,
                anchors: Vec::new(),
                transition: KtTransition::Genesis,
            };
            return passes(&v).then_some(v);
        };
        let mut v = last.clone();
        v.kt_seq += 1;
        match step {
            Step::Install(r) => {
                v.transition = KtTransition::RosterInstalled;
                self.install(&mut v, id, r, None, crypto)?;
            }
            Step::Mature => {
                let p = last.pending?;
                v.transition = KtTransition::PendingMatured;
                let r = self.list(p.roster_hash)?;
                self.install(&mut v, id, r, Some(p.set_seq), crypto)?;
            }
            Step::Wait(r) => {
                v.transition = KtTransition::PendingSet;
                let roster_hash = r.hash(crypto).ok()?;
                // Only the log's check knows the kind, so ask it.
                let kinds = [
                    PendingKind::UserRecovery,
                    PendingKind::TenantRecovery,
                    PendingKind::SensitiveDevice,
                    PendingKind::Expiry,
                ];
                return kinds.into_iter().find_map(|kind| {
                    v.pending = Some(PendingKt {
                        roster_hash,
                        kind,
                        set_seq: v.kt_seq,
                    });
                    passes(&v).then(|| v.clone())
                });
            }
            Step::Stop(m) => {
                v.transition = KtTransition::PendingVetoed(m.veto.clone());
                v.pending = None;
            }
            Step::Note(note) => {
                v.transition = KtTransition::AnchorPublished;
                v.anchors.retain(|old| old.device != note.device);
                v.anchors.push(note.clone());
                v.anchors.sort_by_key(|n| n.device);
            }
            Step::Renew(tombstone) => v.transition = KtTransition::Relabelled(tombstone.clone()),
        }
        passes(&v).then_some(v)
    }

    fn install(
        &self,
        v: &mut AccountKtValue,
        id: AccountId,
        r: &SignedRoster,
        from_set_seq: Option<u64>,
        crypto: &impl OpenMlsCrypto,
    ) -> Option<()> {
        // The notes of the devices in this list and the one before it stay.
        let old = self.current()?;
        v.anchors.retain(|n| {
            let mut devices = r.roster.devices.iter().chain(&old.roster.devices);
            devices.any(|d| {
                d.device == n.device && n.verify(LOG, id, &d.signature_key, crypto).is_ok()
            })
        });
        v.roster_version = r.roster.version;
        v.roster_hash = r.hash(crypto).ok()?;
        v.installed = InstalledKt {
            kt_seq: v.kt_seq,
            from_set_seq,
        };
        v.pending = None;
        Some(())
    }
}

fn blobs_of(note: &SealAnchor) -> [(BlobKind, [u8; 32]); 3] {
    [
        (BlobKind::GroupSeal, note.group_info_hash),
        (BlobKind::HistorySeal, note.history_seal_hash),
        (BlobKind::Share, note.history_seal_hash),
    ]
}

fn lists(r: &SignedRoster, d: &RosterEntry) -> bool {
    let same = |e: &RosterEntry| e.device == d.device && e.signature_key == d.signature_key;
    r.roster.devices.iter().any(same)
}
