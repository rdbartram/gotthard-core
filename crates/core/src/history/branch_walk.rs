//! Backward walk over history wraps that follows disagreeing wraps as separate branches.
//!
//! Any member of the destination epoch can sign a wrap for a false key, and a newcomer cannot
//! tell it from the true one. The walk therefore keeps each key as a branch and leaves the
//! choice to the content, which opens only under the key it was sealed with.
use super::*;
use crate::authorship::{AcceptedObject, VerifiedAuthor};
use crate::DeviceId;
use std::collections::{BTreeSet, VecDeque};

/// Outcome of one bounded page step in [`HistoryWalker::next_page_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkStep {
    /// The page used its edge or signature budget and epochs remain above `down_to`.
    More,
    /// Reached `down_to` cleanly.
    Done,
    /// Stopped at a missing wrap for `epoch` with no pre-populated archived key in `chain`.
    /// All keys recovered before the gap have been inserted into `chain`, and calling
    /// [`HistoryWalker::next_page_into`] again after supplying `epoch` in `chain` resumes from there.
    Gap { epoch: u64 },
}

/// One key that a device signed for the edge being read, with the wraps that contain it.
#[derive(Clone)]
struct Signed<'a> {
    device: DeviceId,
    /// How many other keys this device had already signed for the edge, in canonical order.
    rank: usize,
    key: HistoryKey,
    wraps: Vec<(&'a WrappedHistoryKey, VerifiedAuthor)>,
}

/// Progress inside one edge. It survives a page that ends between two wraps.
#[derive(Clone, Default)]
struct Edge<'a> {
    next: usize,
    accounts: BTreeMap<AccountId, Vec<Signed<'a>>>,
    error: Option<CoreError>,
}

impl<'a> Edge<'a> {
    /// Report a wrap that may become readable later ahead of one that is simply bad, so
    /// rubbish next to a held wrap cannot hide that the reader should retry.
    fn note(&mut self, err: CoreError) {
        let weight = |e: &CoreError| match e {
            CoreError::AuthorRemovedUnsealed | CoreError::RemovalManifestUnavailable => 2,
            CoreError::AuthorNotCovered => 1,
            _ => 0,
        };
        if self
            .error
            .as_ref()
            .is_none_or(|old| weight(&err) >= weight(old))
        {
            self.error = Some(err);
        }
    }

    /// Wraps arrive grouped by device, because [`index_wraps`] sorts them that way.
    fn record(&mut self, wrap: &'a WrappedHistoryKey, author: VerifiedAuthor, opened: HistoryKey) {
        let signed = self.accounts.entry(author.account).or_default();
        let by_device = signed
            .iter()
            .rev()
            .take_while(|s| s.device == author.device);
        let rank = by_device.count();
        let first = signed.len() - rank;
        let same = |s: &&mut Signed<'a>| s.key.as_bytes() == opened.as_bytes();
        if let Some(held) = signed[first..].iter_mut().find(same) {
            held.wraps.push((wrap, author));
        } else if rank < crate::MAX_WRAP_CANDIDATES_PER_EDGE {
            // One device cannot fill more branches than there are, so more keys need no memory.
            signed.push(Signed {
                device: author.device,
                rank,
                key: opened,
                wraps: vec![(wrap, author)],
            });
        }
    }
}

/// Whether one account signed different keys for the same edge.
fn conflicting(signed: &[Signed<'_>]) -> bool {
    signed
        .windows(2)
        .any(|pair| pair[0].key.as_bytes() != pair[1].key.as_bytes())
}

/// Keys chosen for an edge, with the wraps that lead to them.
struct Kept<'a> {
    keys: Vec<HistoryKey>,
    receipts: Vec<(&'a WrappedHistoryKey, VerifiedAuthor)>,
}

impl<'a> Kept<'a> {
    /// Follow this key too, unless it disagrees with the device's own key or every branch is in use.
    /// Returns whether the key is followed.
    fn add_key(&mut self, key: HistoryKey) -> bool {
        if self.keys.iter().any(|k| k.as_bytes() == key.as_bytes()) {
            return true;
        }
        let own = self.keys.first().is_some_and(HistoryKey::is_own);
        if own || self.keys.len() == crate::MAX_WRAP_CANDIDATES_PER_EDGE {
            return false;
        }
        self.keys.push(key);
        true
    }

    /// Share the places as `make_room` does: each signer of archive keys is a group, and so are
    /// all keys from wraps. Every group gets one place in turn, so a group with many keys ends
    /// no branch of one with fewer. Within a group, the first keys win.
    fn share(&mut self, held: &[HistoryKey], walked: Vec<Signed<'a>>) {
        let mut groups: Vec<(Group, VecDeque<&HistoryKey>)> = Vec::new();
        for key in held.iter().filter(|key| key.is_claimed()) {
            match groups.iter_mut().find(|(group, _)| *group == key.group()) {
                Some((_, keys)) => keys.push_back(key),
                None => groups.push((key.group(), VecDeque::from([key]))),
            }
        }
        let mut walked = walked.into_iter();
        loop {
            let before = self.keys.len();
            for (_, keys) in &mut groups {
                let count = self.keys.len();
                while let Some(key) = keys.pop_front() {
                    self.add_key(key.clone());
                    if self.keys.len() > count {
                        break;
                    }
                }
            }
            let count = self.keys.len();
            for signed in walked.by_ref() {
                if self.add_key(signed.key) {
                    self.receipts.extend(signed.wraps);
                }
                if self.keys.len() > count {
                    break;
                }
            }
            // Without a new key, this round has gone through everything that was left.
            if self.keys.len() == before {
                break;
            }
        }
    }
}

enum EdgeStep {
    Advanced,
    /// The signature budget ran out before every wrap on the edge was checked.
    Paused,
    Gap,
}

/// Group relevant wraps by edge in a canonical order without duplicates, so the result of a
/// walk does not depend on the order in which the server delivered them.
fn index_wraps(
    space: SpaceId,
    down_to: u64,
    newest_epoch: u64,
    wraps: &[WrappedHistoryKey],
) -> HashMap<u64, Vec<&WrappedHistoryKey>> {
    let mut by_to_epoch: HashMap<u64, Vec<&WrappedHistoryKey>> = HashMap::new();
    for w in wraps {
        if w.space == space
            && w.from_epoch.checked_add(1) == Some(w.to_epoch)
            && w.to_epoch > down_to
            && w.to_epoch <= newest_epoch
        {
            by_to_epoch.entry(w.to_epoch).or_default().push(w);
        }
    }
    for edge in by_to_epoch.values_mut() {
        edge.sort_unstable_by(|a, b| {
            let order = |w: &WrappedHistoryKey| {
                (
                    w.author.account.0,
                    w.author.device.0,
                    w.author.roster_version,
                    w.version_tag,
                    w.nonce,
                )
            };
            order(a)
                .cmp(&order(b))
                .then_with(|| a.ct.cmp(&b.ct))
                .then_with(|| a.author.sig.cmp(&b.author.sig))
        });
        edge.dedup();
    }
    by_to_epoch
}

/// Iteratively walk backward from `newest` down to `down_to` (inclusive) using `wraps`.
///
/// Returns `[H(newest.epoch), H(newest.epoch - 1), ..., H(down_to)]`. If members signed
/// different keys for an edge, the affected epochs appear once per branch.
/// Filters `wraps` to `newest.space` and valid `(e, e+1)` edges within `(down_to, newest.epoch]`;
/// foreign-space, malformed, or out-of-range wraps are ignored rather than failing the walk.
/// Rejects `wraps.len() > MAX_WRAP_SLICE_PER_CALL` with [`CoreError::LimitExceeded`] so one
/// call cannot be forced to scan an unbounded slice; callers paging across larger histories
/// should use [`HistoryWalker`].
///
/// This function cannot rank current members first, so accounts with lower IDs can push out the
/// true key more easily. For a space, use [`HistoryWalker::with_current_members`]. An account
/// group has only one account, so nothing is lost there.
///
/// If an edge has matching candidates and none open, returns a failure from that edge; if no
/// candidate matches the edge, returns [`CoreError::HistoryGap`].
/// Supply the reader's lineage authority and evidence for the exact retired wraps. Use
/// [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations
/// for the reader's next retirement checkpoint.
pub fn unwrap_chain(
    newest: &HistoryKey,
    wraps: &[WrappedHistoryKey],
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
) -> Result<Vec<HistoryKey>, CoreError> {
    if newest.key.len() != HISTORY_KEY_LEN || down_to > newest.epoch {
        return Err(CoreError::HistoryWrapInvalid);
    }

    // Enforce MAX_HISTORY_WALK and MAX_WRAP_SLICE_PER_CALL per call before scanning or
    // allocating (spec/00 §4). Callers walking further use HistoryWalker.
    let span = usize::try_from(newest.epoch - down_to).map_err(|_| CoreError::LimitExceeded {
        what: "history edges",
    })?;
    crate::limits::history_walk(span)?;
    crate::limits::wrap_slice(wraps.len())?;

    let mut walker = HistoryWalker::new(newest.clone(), wraps, down_to)?;
    let mut out = vec![newest.clone()];
    while let Some(page) = walker.next_page(crypto, verification)? {
        out.extend(page);
    }
    Ok(out)
}

/// Bounded, resumable backward history walker that pre-filters `wraps` once per walk.
///
/// Each [`next_page`](Self::next_page) or [`next_page_into`](Self::next_page_into) call steps
/// across at most `page_size` edges (default [`crate::MAX_HISTORY_WALK`]) and checks at most
/// [`MAX_WRAP_SLICE_PER_CALL`] signatures. A page can end inside an edge; the next one resumes
/// there. Page size and delivery order do not change which keys are recovered.
///
/// Work over the whole walk is linear in the wraps supplied: one signature check per distinct
/// wrap, and at most [`crate::MAX_WRAP_CANDIDATES_PER_EDGE`] opens for each verified wrap.
/// Wraps with a bad signature or an unknown author never use up a branch.
///
/// The walker does not limit that total: the caller does, by how much it fetches. It must not
/// cut an edge short to stay below a number of its own, because the true wrap could be among
/// those left out. Spend the time page by page instead, and stop or resume between pages.
///
/// An account that signed different keys for one edge raises
/// [`SecurityEvent::HistoryKeyConflict`](crate::SecurityEvent::HistoryKeyConflict), at most once
/// per edge in one walk. Its keys rank last and are followed only while branches are free.
///
/// Recovered keys are [unconfirmed](HistoryKey::is_unconfirmed).
///
/// Intentionally does not implement `Debug` so key material cannot leak in logs or panic messages.
pub struct HistoryWalker<'a> {
    space: SpaceId,
    epoch: u64,
    /// Distinct keys still possible for `epoch`, best ranked first.
    branches: Vec<HistoryKey>,
    edge: Edge<'a>,
    down_to: u64,
    page_size: usize,
    page_checks: usize,
    current_members: BTreeSet<AccountId>,
    /// Conflicts on edges from this epoch up are reported already. A page that rolls back does
    /// not report them again.
    reported_down_to: u64,
    by_to_epoch: HashMap<u64, Vec<&'a WrappedHistoryKey>>,
}

impl<'a> HistoryWalker<'a> {
    /// Create a walker from `newest` down to `down_to` (inclusive), indexing relevant wraps once.
    pub fn new(
        newest: HistoryKey,
        wraps: &'a [WrappedHistoryKey],
        down_to: u64,
    ) -> Result<Self, CoreError> {
        if newest.key.len() != HISTORY_KEY_LEN || down_to > newest.epoch {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(Self {
            space: newest.space,
            epoch: newest.epoch,
            reported_down_to: newest.epoch,
            by_to_epoch: index_wraps(newest.space, down_to, newest.epoch, wraps),
            branches: vec![newest],
            edge: Edge::default(),
            down_to,
            page_size: crate::MAX_HISTORY_WALK,
            page_checks: MAX_WRAP_SLICE_PER_CALL,
            current_members: BTreeSet::new(),
        })
    }

    /// Like [`new`](Self::new), starting from every key that `chain` holds for `epoch`. An
    /// archive entry there can be false or disputed, so one key alone may be the wrong start.
    pub fn from_held(
        chain: &HistoryChain,
        space: SpaceId,
        epoch: u64,
        wraps: &'a [WrappedHistoryKey],
        down_to: u64,
    ) -> Result<Self, CoreError> {
        let held = chain.candidates(space, epoch);
        let first = held.first().ok_or(CoreError::HistoryGap { epoch })?;
        let mut walker = Self::new(first.clone(), wraps, down_to)?;
        walker.branches = held.to_vec();
        Ok(walker)
    }

    /// After a [`WalkStep::Gap`] or an error, go on from the newest epoch below the cursor that
    /// `chain` holds keys for, such as one from the account archive. Returns `false`, changing
    /// nothing, if there is none. Each call moves the cursor down, so this ends.
    pub fn resume_below_gap(&mut self, chain: &HistoryChain) -> bool {
        let below = (self.space, self.down_to)..(self.space, self.epoch);
        let Some((&(_, epoch), held)) = chain.keys.range(below).next_back() else {
            return false;
        };
        (self.epoch, self.branches, self.edge) = (epoch, held.clone(), Edge::default());
        true
    }

    /// Name the accounts in the group now, taken from the reader's own MLS state.
    ///
    /// Their keys are kept first when an edge has more distinct keys than the branch limit.
    /// This only ranks wraps. It never admits one that fails the author check. Without it,
    /// enough other accounts can push out the true key.
    pub fn with_current_members(mut self, accounts: impl IntoIterator<Item = AccountId>) -> Self {
        self.current_members = accounts.into_iter().collect();
        self
    }

    /// Override the maximum number of edges stepped per page (`1..=MAX_HISTORY_WALK`).
    ///
    /// Returns [`CoreError::LimitExceeded`] if `page_size` is `0` or exceeds
    /// [`crate::MAX_HISTORY_WALK`].
    pub fn with_page_size(mut self, page_size: usize) -> Result<Self, CoreError> {
        if page_size == 0 {
            return Err(CoreError::LimitExceeded {
                what: "history page size",
            });
        }
        crate::limits::history_walk(page_size)?;
        self.page_size = page_size;
        Ok(self)
    }

    /// Override the maximum number of wrap signatures checked per page
    /// (`1..=MAX_WRAP_SLICE_PER_CALL`).
    pub fn with_page_checks(mut self, checks: usize) -> Result<Self, CoreError> {
        if checks == 0 {
            return Err(CoreError::LimitExceeded {
                what: "history page checks",
            });
        }
        crate::limits::wrap_slice(checks)?;
        self.page_checks = checks;
        Ok(self)
    }

    /// Current epoch cursor; starts at `newest.epoch` and moves down toward `down_to`.
    pub fn cursor_epoch(&self) -> u64 {
        self.epoch
    }

    /// Target lower-bound epoch (inclusive) for this walk.
    pub fn down_to(&self) -> u64 {
        self.down_to
    }

    /// Returns `true` once the cursor has reached `down_to`.
    pub fn is_done(&self) -> bool {
        self.epoch == self.down_to
    }

    /// Check the remaining wraps on the current edge, then replace `branches` by the keys of
    /// the next older epoch. `held` is what the caller's chain already has for that epoch.
    fn step(
        &mut self,
        held: &[HistoryKey],
        checks: &mut usize,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        accepted: &mut impl FnMut(AcceptedObject),
    ) -> Result<EdgeStep, CoreError> {
        let wraps = self.by_to_epoch.get(&self.epoch);
        for &w in wraps.into_iter().flatten().skip(self.edge.next) {
            if *checks == 0 {
                return Ok(EdgeStep::Paused);
            }
            *checks -= 1;
            self.edge.next += 1;
            let author = match verify_wrap(self.space, self.epoch, w, crypto, verification) {
                Ok(author) => author,
                Err(err) => {
                    self.edge.note(err);
                    continue;
                }
            };
            let mut opened = false;
            // Every branch is tried: AES-GCM does not commit to its key, so one crafted wrap
            // can open under two branches. That counts as signing two keys.
            for branch in &self.branches {
                if let Ok(key) = open_wrap(branch, w, crypto) {
                    opened = true;
                    self.edge.record(w, author.clone(), key);
                }
            }
            if !opened {
                self.edge.note(CoreError::HistoryWrapInvalid);
            }
        }

        let edge = std::mem::take(&mut self.edge);
        let from_epoch = self.epoch - 1;
        if from_epoch < self.reported_down_to {
            self.reported_down_to = from_epoch;
            for (account, _) in edge.accounts.iter().filter(|(_, s)| conflicting(s)) {
                verification
                    .sink
                    .emit(crate::SecurityEvent::HistoryKeyConflict {
                        space: self.space,
                        from_epoch,
                        account: *account,
                    });
            }
        }
        let mut kept = Kept {
            keys: held.iter().filter(|key| key.is_own()).cloned().collect(),
            receipts: Vec::new(),
        };
        // How many different keys each device has wrapped so far, now or in an earlier walk.
        let mut provided: BTreeMap<(AccountId, DeviceId), usize> = BTreeMap::new();
        // The keys from wraps, best ranked first.
        let mut walked = Vec::new();
        // Current members first, then ascending account ID.
        let (current, other): (Vec<_>, Vec<_>) = edge
            .accounts
            .into_iter()
            .partition(|(account, _)| self.current_members.contains(account));
        let mut several = Vec::new();
        for (account, signed) in current.into_iter().chain(other) {
            if conflicting(&signed) {
                several.extend(signed.into_iter().map(|s| (account, s)));
                continue;
            }
            for mut s in signed {
                // A held key keeps the signer it came from. Otherwise someone who signs the same
                // key later could take it over, and then push it out with other keys.
                if let Some(key) = held.iter().find(|k| k.as_bytes() == s.key.as_bytes()) {
                    s.key = key.clone();
                }
                provided.insert((account, s.device), 1);
                walked.push(s);
            }
        }
        // One stolen device is enough to make an honest account sign several keys, so these stay
        // while branches are free. Every device's first key goes ahead of any device's second,
        // and held keys count first. An honest device signs one key per edge, so once its key is
        // held, only as many other devices as there are branches can drop it.
        let mut last = Vec::new();
        for key in held {
            if let Source::Walk(from) = &key.source {
                last.push((
                    from.wrap.account,
                    Signed {
                        device: from.wrap.device,
                        rank: 0,
                        key: key.clone(),
                        wraps: Vec::new(),
                    },
                ));
            }
        }
        last.extend(several);
        for (account, s) in &mut last {
            let next = provided.entry((*account, s.device)).or_default();
            s.rank = *next;
            *next += 1;
        }
        last.sort_by_key(|(_, s)| s.rank);
        walked.extend(last.into_iter().map(|(_, s)| s));
        kept.share(held, walked);
        if kept.keys.is_empty() {
            return if wraps.is_some() {
                Err(edge.error.unwrap_or(CoreError::HistoryWrapInvalid))
            } else {
                Ok(EdgeStep::Gap)
            };
        }
        for (wrap, author) in kept.receipts {
            lineage_index::observe(
                verification.sink,
                wrap.space,
                wrap.from_epoch..=wrap.to_epoch,
                author.object_hash,
                lineage_index::Observation::Accepted,
            )?;
            accepted(AcceptedObject(author));
        }
        self.branches = kept.keys;
        self.epoch = from_epoch;
        Ok(EdgeStep::Advanced)
    }

    /// Advance backward by at most one bounded page, returning newly unwrapped keys in
    /// descending epoch order, or `Ok(None)` when done. An epoch appears once per branch, and
    /// a page that used its signature budget inside an edge can be empty.
    ///
    /// Fails with [`CoreError::HistoryGap`] on a missing wrap or an author or wrap error when
    /// no wrap on an edge can be used, without advancing the cursor.
    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page(
        &mut self,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    ) -> Result<Option<Vec<HistoryKey>>, CoreError> {
        self.next_page_observing(crypto, verification, |_| {})
    }

    /// The callback receives each accepted receipt. To retain it for retirement,
    /// also attach [`Account::lineage_sink`](crate::account::Account::lineage_sink) to the verification context.
    pub fn next_page_observing(
        &mut self,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        mut accepted: impl FnMut(AcceptedObject),
    ) -> Result<Option<Vec<HistoryKey>>, CoreError> {
        if self.is_done() {
            return Ok(None);
        }
        let start = (self.epoch, self.branches.clone(), self.edge.clone());
        let mut out = Vec::new();
        let mut checks = self.page_checks;
        for _ in 0..self.page_size {
            if self.is_done() {
                break;
            }
            let epoch = self.epoch - 1;
            let err = match self.step(&[], &mut checks, crypto, verification, &mut accepted) {
                Ok(EdgeStep::Advanced) => {
                    out.extend_from_slice(&self.branches);
                    continue;
                }
                Ok(EdgeStep::Paused) => break,
                Ok(EdgeStep::Gap) => CoreError::HistoryGap { epoch },
                Err(err) => err,
            };
            (self.epoch, self.branches, self.edge) = start;
            return Err(err);
        }
        Ok(Some(out))
    }

    /// Advance backward by at most one bounded page, inserting recovered keys into `chain`.
    /// A key in `chain` for the next epoch bridges a missing wrap edge. One from the device's own
    /// MLS state also ends every branch that disagrees with it. One from the account archive
    /// doesn't: both keys stay, unconfirmed.
    ///
    /// Never fabricates wraps and never replaces the device's own key in `chain`.
    ///
    /// Progress made before a [`WalkStep::Gap`] or error is kept: keys recovered on earlier
    /// edges remain in `chain` and [`cursor_epoch`](Self::cursor_epoch) stays at the last
    /// recovered epoch (unlike [`next_page`](Self::next_page), which leaves the cursor
    /// unchanged on error).
    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page_into(
        &mut self,
        chain: &mut HistoryChain,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    ) -> Result<WalkStep, CoreError> {
        self.next_page_into_observing(chain, crypto, verification, |_| {})
    }

    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page_into_observing(
        &mut self,
        chain: &mut HistoryChain,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        mut accepted: impl FnMut(AcceptedObject),
    ) -> Result<WalkStep, CoreError> {
        if chain.candidates(self.space, self.epoch).is_empty() {
            chain.extend(self.branches.iter().cloned());
        }
        let mut checks = self.page_checks;
        for _ in 0..self.page_size {
            if self.is_done() {
                break;
            }
            let epoch = self.epoch - 1;
            let held = chain.candidates(self.space, epoch);
            if held.iter().any(|key| key.key.len() != HISTORY_KEY_LEN) {
                return Err(CoreError::HistoryWrapInvalid);
            }
            match self.step(held, &mut checks, crypto, verification, &mut accepted)? {
                EdgeStep::Advanced => chain.settle_walked(&self.branches),
                EdgeStep::Paused => break,
                EdgeStep::Gap => return Ok(WalkStep::Gap { epoch }),
            }
        }
        Ok(if self.is_done() {
            WalkStep::Done
        } else {
            WalkStep::More
        })
    }
}
