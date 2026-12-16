//! Looks for old archive entries after history release.
//!
//! The server chooses what it lists, and nothing in the core commits to the set
//! of archive entries. Opening everything that was delivered therefore does not mean
//! that everything that exists was opened.
use super::*;

/// Entries fetched in one look. Entries that stay closed take turns.
pub(super) const ENTRIES_PER_LOOK: usize = 64;
/// Account epochs walked in one look, counted separately for old history and for later
/// epochs. Recovered keys are kept for the next look.
pub(super) const EPOCHS_PER_LOOK: u64 = 64;

/// What an app can tell the person about messages from before a recovery.
/// No variant means "complete": that cannot be known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldHistory {
    /// This client is not looking. A restart also ends here, so the app has to remember
    /// that a search was running and reopen the saved tiers.
    NotLooking,
    /// The history is released, but the backfill has not settled.
    Restoring,
    /// Every sync looks again. `unopened` is the number of entries the server listed in
    /// the last look that have not opened. Zero means only that nothing more was delivered.
    LookingForMore { unopened: usize },
}

/// What the app saves before publishing, and the only thing it keeps once publication has
/// finished, to go on searching after a restart.
/// Neither part is secret. The released key comes back through the account's own wraps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveSearch {
    /// Account epoch of the released key.
    pub released_epoch: u64,
    /// This device's own wrap right above it, so the server cannot withhold that step.
    pub first_wrap: WrappedHistoryKey,
}

pub(super) struct ArchiveWatch {
    /// Account epoch of the released key. Later entries are not old history.
    released_epoch: u64,
    /// Names of entries that opened under the name their own content gives them.
    opened: BTreeSet<Vec<u8>>,
    /// Contradictions already reported, as `(space, epoch)`.
    reported: BTreeSet<(SpaceId, u64)>,
    /// Where a walk that used up its epochs goes on, by the epoch of the known key it began
    /// at. Any other walk starts at that key again, to find wraps that were missing before.
    resume: BTreeMap<u64, u64>,
    /// Last blob name tried, where the next look continues.
    last_tried: Option<Vec<u8>>,
    unopened: usize,
}

/// Account wrap work left in one look.
struct Walks {
    /// Separate, so a spoiled wrap above the released epoch cannot starve the old history.
    old_epochs_left: u64,
    later_epochs_left: u64,
    released_epoch: u64,
    /// How far each walk has come, by the epoch of the known key it began at.
    reached: BTreeMap<u64, u64>,
    /// Walks whose next wrap is missing or bad.
    stuck: BTreeSet<u64>,
}

/// Passes each contradiction on once, however often the entries are tried again.
struct ReportOnce<'a> {
    reported: BTreeSet<(SpaceId, u64)>,
    sink: &'a mut dyn gotthard_core::SecurityEventSink,
}

impl gotthard_core::SecurityEventSink for ReportOnce<'_> {
    fn emit(&mut self, event: gotthard_core::SecurityEvent) {
        if let gotthard_core::SecurityEvent::HistoryKeyConflict {
            space, from_epoch, ..
        } = &event
        {
            if !self.reported.insert((*space, *from_epoch)) {
                return;
            }
        }
        self.sink.emit(event);
    }
}

impl ArchiveWatch {
    pub(super) fn new(released_epoch: u64) -> Self {
        Self {
            released_epoch,
            opened: BTreeSet::new(),
            reported: BTreeSet::new(),
            resume: BTreeMap::new(),
            last_tried: None,
            unopened: 0,
        }
    }
}

impl TestClient {
    pub fn old_history(&self) -> OldHistory {
        match &self.archive_watch {
            _ if self.recovery_checkpoint.is_some() => OldHistory::Restoring,
            Some(watch) => OldHistory::LookingForMore {
                unopened: watch.unopened,
            },
            None => OldHistory::NotLooking,
        }
    }

    /// The record for searching after a restart. Save it with the request, share and tiers,
    /// before publishing. It exists from the start of the recovery until the search ends, so it
    /// does not mean that those can be deleted. Publication has to finish first.
    pub fn archive_search(&self) -> Option<ArchiveSearch> {
        let released = self.recovery_checkpoint.as_ref().map(|key| key.epoch);
        let searching = self.archive_watch.as_ref().map(|w| w.released_epoch);
        Some(ArchiveSearch {
            released_epoch: released.or(searching)?,
            first_wrap: self.first_wrap.clone()?,
        })
    }

    /// Go on searching after a restart. Needs no share, sealed tier or recovery code.
    /// If publication had not finished, reopen the saved tiers as well.
    pub fn resume_archive_search(&mut self, search: ArchiveSearch) {
        self.archive_watch = Some(ArchiveWatch::new(search.released_epoch));
        self.first_wrap = Some(search.first_wrap);
    }

    /// Try a bounded number of listed entries that have not opened yet. The server
    /// controls all of this input, so an entry that stays closed never fails the sync.
    pub(super) fn look_for_archives(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) {
        let Some(mut watch) = self.archive_watch.take() else {
            return;
        };
        let account = self.device.account;
        let mut once = ReportOnce {
            reported: std::mem::take(&mut watch.reported),
            sink,
        };
        let sink = &mut once;
        let mut names = s.list_blobs(format!("archive/{}/", hex(&account.0)).as_bytes());
        names.retain(|name| !watch.opened.contains(name));
        names.sort();
        let listed = names.len();
        if let Some(last) = &watch.last_tried {
            let next = names.partition_point(|name| name <= last);
            names.rotate_left(next);
        }
        names.truncate(ENTRIES_PER_LOOK);
        if let Some(last) = names.last() {
            watch.last_tried = Some(last.clone());
        }
        let entries: Vec<(Vec<u8>, ArchiveEntry)> = names
            .into_iter()
            .filter_map(|name| {
                let entry = decode_exact(&s.get_blob(&name)?).ok()?;
                Some((name, entry))
            })
            .collect();
        let mut walks = Walks {
            old_epochs_left: EPOCHS_PER_LOOK,
            later_epochs_left: EPOCHS_PER_LOOK,
            released_epoch: watch.released_epoch,
            reached: std::mem::take(&mut watch.resume),
            stuck: BTreeSet::new(),
        };
        let mut opened_now = 0;
        for (name, entry) in entries {
            if !self.reach_account_epoch(s, entry.account_epoch, &mut walks, now, sink) {
                continue;
            }
            let mut source = Directory::new(s, &self.p, self.device.id, now);
            let Ok((key, info)) = self.account.open_archived_space_with_proof_source(
                &entry,
                &mut source,
                now,
                self.p.crypto(),
                sink,
            ) else {
                continue;
            };
            let Ok(accounts) = group_info_accounts(&info, key.space, key.epoch) else {
                continue;
            };
            if !accounts.contains(&account) {
                continue;
            }
            // Any other name stays in the search, so an entry served or uploaded under a false
            // name cannot end the search for the true one.
            let own_name = name == archive_blob_key(account, key.space, key.epoch);
            // The live group covers later entries; only old ones add anything here.
            if entry.account_epoch <= watch.released_epoch {
                self.record_archive(key, accounts, sink);
            }
            if own_name && watch.opened.insert(name) {
                opened_now += 1;
            }
        }
        watch.unopened = listed.saturating_sub(opened_now);
        watch.resume = walks.unfinished();
        watch.reported = once.reported;
        self.archive_watch = Some(watch);
    }

    /// Walk the account wraps back to `epoch` within the look's limit, keeping every
    /// recovered key. A gap blocks only walks from the same known key: after a restart
    /// there can be a hole between the live epoch and the reopened one.
    fn reach_account_epoch(
        &mut self,
        s: &mut dyn DeliveryServer,
        epoch: u64,
        walks: &mut Walks,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> bool {
        let group = self.account.id();
        let Some(known) = self.account.history().nearest_at_or_after(group, epoch) else {
            return false;
        };
        let known = known.epoch;
        loop {
            let from = *walks.reached.get(&known).unwrap_or(&known);
            let (left, floor) = if from > walks.released_epoch {
                (&mut walks.later_epochs_left, walks.released_epoch)
            } else {
                (&mut walks.old_epochs_left, 0)
            };
            let down_to = epoch.max(floor).max(from.saturating_sub(*left));
            if from <= epoch || down_to == from || walks.stuck.contains(&known) {
                break;
            }
            *left -= from - down_to;
            let reached = self.walk_account_wraps(s, from, down_to, now, sink);
            walks.reached.insert(known, reached);
            if reached > down_to {
                walks.stuck.insert(known);
            }
        }
        // A key from an earlier look counts too, even if this walk has not come back to it.
        !self.account.history().candidates(group, epoch).is_empty()
    }

    /// Returns the lowest epoch reached. Every key held for `from` is followed, since
    /// contradictory wraps can leave several.
    fn walk_account_wraps(
        &mut self,
        s: &mut dyn DeliveryServer,
        from: u64,
        down_to: u64,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> u64 {
        let group = self.account.id();
        let mut wraps: Vec<WrappedHistoryKey> = Vec::new();
        for to_epoch in (down_to + 1..=from).rev() {
            let own = self.first_wrap.iter().filter(|w| w.to_epoch == to_epoch);
            let before = wraps.len();
            wraps.extend(own.cloned());
            // Every wrap of the edge: the true one could be among those left out.
            let names = s.list_blobs(&wrap_edge_prefix(group, to_epoch));
            wraps.extend(
                names
                    .iter()
                    .filter_map(|name| decode_exact(&s.get_blob(name)?).ok()),
            );
            if wraps.len() == before {
                break;
            }
        }
        let membership = [account_membership(
            group,
            self.device.account,
            self.account.epoch(),
        )];
        let mut found = HistoryChain::new();
        let mut receipts = Vec::new();
        for start in self.account.history().candidates(group, from).to_vec() {
            let Ok(authority) = self.account.content_read_authority(self.spaces.values()) else {
                return from;
            };
            let mut tracked = self.account.lineage_sink(sink);
            let mut directory = Directory::new(s, &self.p, self.device.id, now);
            directory.own = Some((self.device.account, self.account.roster()));
            let Ok(mut walker) = HistoryWalker::new(start, &wraps, down_to) else {
                continue;
            };
            let mut verification = WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: &mut directory,
                    membership: &membership,
                }
                .for_content(authority),
                now,
                sink: &mut tracked,
            };
            // Keys found before a gap or a bad wrap stay in `found`.
            while let Ok(WalkStep::More) = walker.next_page_into_observing(
                &mut found,
                self.p.crypto(),
                &mut verification,
                |receipt| receipts.push(receipt),
            ) {}
        }
        for receipt in receipts {
            if self
                .account
                .record_accepted(receipt, self.p.crypto())
                .is_err()
            {
                return from;
            }
        }
        let keys = (down_to..from).flat_map(|epoch| found.candidates(group, epoch));
        self.account.history_mut().extend(keys.cloned());
        (down_to..from)
            .find(|epoch| !found.candidates(group, *epoch).is_empty())
            .unwrap_or(from)
    }
}

impl Walks {
    /// Walks that stopped only because the look was over.
    fn unfinished(self) -> BTreeMap<u64, u64> {
        let (old, later) = (self.old_epochs_left == 0, self.later_epochs_left == 0);
        let (released, stuck) = (self.released_epoch, self.stuck);
        let mut reached = self.reached;
        reached.retain(|known, epoch| {
            let used_up = if *epoch > released { later } else { old };
            used_up && *epoch > 0 && !stuck.contains(known)
        });
        reached
    }
}
