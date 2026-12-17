//! Authorize archive entries against their signing account group before opening history keys.
use super::*;
use crate::{
    authorship::{ciphertext_hash, AcceptedObject, RetiredAuthorDirectory, SignedKind},
    frontier::{self, AccumulatorProof},
    history::{archive_info_and_aad, decrypt_archive_with_key},
    store::lineage::HistoricalContext,
};

/// Issued by Account only for its live signing group.
pub(crate) struct LiveArchiveGroup {
    id: SpaceId,
    pub(crate) binding: Option<SpaceId>,
}
impl LiveArchiveGroup {
    pub(crate) fn id(self) -> SpaceId {
        self.id
    }
}

/// The escrow token is minted by the local history-release gate. Both paths are
/// untrusted inclusion proofs over the exact signed archive entry.
pub struct ArchiveIndexProof<'a> {
    pub released: &'a ReleasedIndex,
    pub inclusion: &'a AccumulatorProof,
    /// Supply a separate path if an ordinary removal sealed a different index.
    pub removal: Option<&'a AccumulatorProof>,
}

impl Account {
    /// Devices that may no longer read, but are still in the device group: the list in effect
    /// at `now` doesn't name them, or the app holds back for them
    /// ([`Self::hold_archive_for`]). They can open everything saved under the group's current
    /// key, so [`Self::seal_archive`] refuses until they are out (spec/02, "Account archive
    /// entries"). The app keeps the entries and tells the person which device it waits for.
    pub fn archive_waits_for(&self, now: TimeSample) -> Vec<DeviceId> {
        self.unwanted_readers(self.roster.clone().effective(now))
    }

    /// Hold back for these devices too, as long as they are in the device group. Pass every own
    /// device that was taken out of a space and isn't back in it, also when the list still
    /// names it: this device may not have the newest list yet. Each call replaces the last one.
    /// Not part of the snapshot: after a restore, nothing can be archived until the app has
    /// called this once, with an empty set if there is nothing to wait for.
    pub fn hold_archive_for(&mut self, devices: BTreeSet<DeviceId>) {
        self.archive_held_for = Some(devices);
    }

    fn unwanted_readers(&self, list: &DeviceRoster) -> Vec<DeviceId> {
        self.group
            .members()
            .filter_map(|m| {
                let (_, device) = identity_of(&m.credential).ok()?;
                if device == self.own_device {
                    return None;
                }
                let held = self.archive_held_for.as_ref();
                let wanted = crate::policy::listed(list, device, &m.signature_key)
                    && !held.is_some_and(|h| h.contains(&device));
                (!wanted).then_some(device)
            })
            .collect()
    }

    pub(super) fn check_archive_readers(&self) -> Result<(), CoreError> {
        if self.archive_held_for.is_none() {
            return Err(CoreError::ArchiveHoldNotSet);
        }
        if self.unwanted_readers(&self.roster.tip().roster).is_empty() {
            Ok(())
        } else {
            Err(CoreError::ArchiveOnHold)
        }
    }

    pub(super) fn current_archive_binding(&self) -> Option<SpaceId> {
        self.group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .map(|_| self.id)
    }

    pub(super) fn live_archive_group(
        &self,
        entry: &ArchiveEntry,
    ) -> Result<LiveArchiveGroup, CoreError> {
        if entry.author.account != self.roster.tip().roster.account {
            return Err(CoreError::AuthorUnknown);
        }
        if self.archive_context(self.id)?.is_some() {
            return Err(CoreError::AuthorNotCovered);
        }
        Ok(LiveArchiveGroup {
            id: self.id,
            binding: self.current_archive_binding(),
        })
    }

    fn archive_context(&self, group: SpaceId) -> Result<Option<HistoricalContext>, CoreError> {
        let mut table = self
            .lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?;
        table.observe_content_group(&self.group)?;
        // Held like a space, so that another group's claim cannot close it.
        table.observe_local_space(self.id);
        let context = table.content_context(group)?;
        if context.is_none() && (group != self.id || !self.group.is_active()) {
            return Err(CoreError::MigrationRejected);
        }
        // A retired space in the same table cannot act as a predecessor of this account.
        let mut current = group;
        for _ in 0..=crate::limits::MAX_BRIDGE_DEPTH {
            if current == self.id {
                return Ok(context);
            }
            current = table
                .successor(current)
                .ok_or(CoreError::MigrationRejected)?;
        }
        Err(CoreError::MigrationRejected)
    }

    /// Open an archive using its signing group’s escrowed pre-loss index. Authenticate its device
    /// through roster pages from the local effective tip to genesis, including the
    /// recovery whose released history tier committed the device's pre-loss index.
    #[allow(clippy::too_many_arguments)]
    pub fn open_archive_with_released_index<P: AsRef<[u8]>>(
        &mut self,
        entry: &ArchiveEntry,
        expected_account_epoch: u64,
        expected_space: SpaceId,
        expected_space_epoch: u64,
        proof: &ArchiveIndexProof<'_>,
        roster_pages: impl IntoIterator<Item = P>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(HistoryKey, Vec<u8>), CoreError> {
        let account = self.roster.tip().roster.account;
        if entry.author.account != account {
            return Err(CoreError::AuthorUnknown);
        }
        if entry.account_epoch != expected_account_epoch
            || entry.space != expected_space
            || entry.space_epoch != expected_space_epoch
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        limits::wire(entry.ct.len())?;
        let anchor = proof.released.history_key();
        let context = self.archive_context(anchor.space)?;
        let (scheme, binding) = if let Some(context) = &context {
            context.check_header(anchor.space, entry.version_tag, u16::from(GOTTHARD_SUITE))?;
            let retirement = context.lineage()?;
            if anchor.epoch > retirement.fields.old_last_epoch {
                return Err(CoreError::AuthorNotCovered);
            }
            (
                context.signature_scheme(),
                retirement.prev_lineage.map(|_| anchor.space),
            )
        } else {
            crate::check_version(entry.version_tag)?;
            (
                GOTTHARD_SUITE.signature_algorithm(),
                self.current_archive_binding(),
            )
        };
        if entry.account_epoch > anchor.epoch {
            return Err(CoreError::AuthorNotCovered);
        }
        let author = AuthorRef {
            account,
            device: entry.author.device,
            roster_version: entry.author.roster_version,
        };
        let key = self.roster.historical_author_key_for_recovery(
            author,
            roster_pages,
            Some(proof.released.recovery),
            now,
            crypto,
            sink,
        )?;
        let (info, aad) = archive_info_and_aad(
            account,
            binding,
            entry.account_epoch,
            entry.space,
            entry.space_epoch,
        )?;
        let verified = RetiredAuthorDirectory::for_account_archive(&key, scheme).verify(
            SignedKind::ArchiveEntry,
            &aad,
            ciphertext_hash(&entry.nonce, &entry.ct, crypto)?,
            &entry.author,
            crypto,
        )?;
        if key.removed {
            let seal = key
                .removal
                .as_ref()
                .or(key.release.as_ref())
                .ok_or(CoreError::AuthorRemovedUnsealed)?;
            frontier::verify(
                &verified.object_hash,
                seal.authored_root,
                seal.authored_count,
                proof.removal.unwrap_or(proof.inclusion),
                crypto,
            )?;
        }
        let commitment = proof
            .released
            .roots
            .iter()
            .find(|root| root.device == author.device)
            .ok_or(CoreError::AuthorNotCovered)?;
        frontier::verify(
            &verified.object_hash,
            commitment.root,
            commitment.count,
            proof.inclusion,
            crypto,
        )?;
        let open = |key: &HistoryKey| decrypt_archive_with_key(crypto, &info, &aad, key, entry);
        let opened = if entry.account_epoch == anchor.epoch {
            open(anchor)?
        } else {
            self.history
                .open_with(anchor.space, entry.account_epoch, open)?
        };
        self.record_accepted(AcceptedObject(verified), crypto)?;
        Ok(opened)
    }
}
/// All author status decisions come from the account's locally observed roster.
/// The delivery service supplies only untrusted Merkle inclusion proofs.
pub(super) struct ArchiveDirectory<'a, F> {
    roster: &'a mut RosterView,
    fetch: F,
}

impl<'a, F> ArchiveDirectory<'a, F>
where
    F: FnMut(
        &crate::authorship::VerifiedAuthor,
        &crate::authorship::RemovalSealRef,
    ) -> Option<AccumulatorProof>,
{
    pub(super) fn new(roster: &'a mut RosterView, fetch: F) -> Self {
        Self { roster, fetch }
    }
}

impl<F> AuthorDirectory for ArchiveDirectory<'_, F>
where
    F: FnMut(
        &crate::authorship::VerifiedAuthor,
        &crate::authorship::RemovalSealRef,
    ) -> Option<AccumulatorProof>,
{
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> crate::authorship::AuthorStatus {
        self.roster
            .status(account, device, version, now, crypto, sink)
    }

    fn fetch_removal_proof(
        &mut self,
        author: &crate::authorship::VerifiedAuthor,
        seal: &crate::authorship::RemovalSealRef,
    ) -> Option<crate::frontier::AccumulatorProof> {
        // RosterView::status selects the seal for this signing lifetime.
        // The verifier checks the supplied proof against that exact seal.
        (self.fetch)(author, seal)
    }
}
