//! Authenticated local view persistence. No wall or monotonic sample is consumed.
use super::*;
use crate::{
    store::{bound, put, read},
    MAX_DEVICES_PER_ACCOUNT, MAX_FORK_EVENTS_RETAINED, MAX_HISTORY_WALK, MAX_RECOVERY_SIGNERS,
    MAX_SNAPSHOT_BYTES,
};

fn count(bytes: &mut &[u8], max: usize) -> Result<usize, CoreError> {
    let n = usize::from(read::<u8>(bytes)?);
    bound(n, max)?;
    Ok(n)
}

impl RosterView {
    /// TLS section 2 of a device snapshot. Persist only inside a sealed state.
    pub fn encode_state(&self) -> Result<Vec<u8>, CoreError> {
        bound(self.history.len(), MAX_HISTORY_WALK)?;
        bound(self.starts.len(), MAX_DEVICES_PER_ACCOUNT)?;
        bound(self.quiet_forks.len(), MAX_FORK_EVENTS_RETAINED)?;
        let mut out = Vec::new();
        put(&mut out, &(self.history.len() as u16))?;
        for r in self.history().chain(self.pending.iter().map(|p| &p.signed)) {
            bound(r.roster.devices.len(), MAX_DEVICES_PER_ACCOUNT)?;
            bound(r.roster.recovery_signers.len(), MAX_RECOVERY_SIGNERS)?;
        }
        for r in self.history() {
            put(&mut out, r)?;
        }
        put(&mut out, &u8::from(self.clock.is_some()))?;
        if let Some(clock) = &self.clock {
            clock.encode_state(&mut out)?;
        }
        put(&mut out, &(self.starts.len() as u8))?;
        for (id, (_, start)) in &self.starts {
            put(&mut out, id)?;
            put(&mut out, start)?;
        }
        put(&mut out, &u8::from(self.pending.is_some()))?;
        if let Some(p) = &self.pending {
            put(&mut out, &p.signed)?;
            put(&mut out, &p.first_seen)?;
        }
        put(&mut out, &(self.quiet_forks.len() as u8))?;
        for hash in &self.quiet_forks {
            put(&mut out, hash)?;
        }
        // Trailing, both optional: matured versions, then the tenant install (T11b). With a
        // tenant install and no matured versions the count is 0.
        if !self.matured_versions.is_empty() || self.tenant_install.is_some() {
            let count = u16::try_from(self.matured_versions.len()).map_err(|_| CoreError::Codec)?;
            put(&mut out, &count)?;
            for &version in &self.matured_versions {
                let version = u16::try_from(version).map_err(|_| CoreError::Codec)?;
                put(&mut out, &version)?;
            }
        }
        if let Some(t) = &self.tenant_install {
            put(&mut out, &t.version)?;
            put(&mut out, &t.installed)?;
            put(&mut out, &u8::from(t.denied))?;
        }
        Ok(out)
    }

    /// Decode **only authenticated local state**. Signatures establish the
    /// chain, but cannot authenticate the genesis anchor or local timer data.
    /// Use [crate::store::StateStore::open] on disk bytes.
    pub fn decode_state(mut bytes: &[u8], crypto: &impl OpenMlsCrypto) -> Result<Self, CoreError> {
        bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        let edges = usize::from(read::<u16>(&mut bytes)?);
        bound(edges, MAX_HISTORY_WALK)?;
        let mut view = Self::genesis(read::<SignedRoster>(&mut bytes)?, crypto)?;
        for _ in 0..edges {
            let next = read::<SignedRoster>(&mut bytes)?;
            next.verify_child(&view.current, view.history.iter(), crypto)?;
            view.history
                .push(std::mem::replace(&mut view.current, next));
        }
        if count(&mut bytes, 1)? == 1 {
            view.clock = Some(ElapsedClock::decode_state(&mut bytes)?);
        }
        let starts = count(&mut bytes, MAX_DEVICES_PER_ACCOUNT)?;
        if let Some(clock) = &view.clock {
            if starts != view.current.roster.devices.len() {
                return Err(CoreError::Codec);
            }
            let mut prev_id: Option<DeviceId> = None;
            for _ in 0..starts {
                let id: DeviceId = read(&mut bytes)?;
                let start = read(&mut bytes)?;
                let entry = view
                    .current
                    .roster
                    .devices
                    .iter()
                    .find(|d| d.device == id)
                    .ok_or(CoreError::Codec)?;
                if prev_id.is_some_and(|prev| id <= prev)
                    || !clock.has_observed(start)
                    || view
                        .starts
                        .insert(id, (entry.signature_key.clone(), start))
                        .is_some()
                {
                    return Err(CoreError::Codec);
                }
                prev_id = Some(id);
            }
        } else if starts != 0 || edges != 0 {
            return Err(CoreError::Codec);
        }
        if count(&mut bytes, 1)? == 1 {
            let clock = view.clock.as_ref().ok_or(CoreError::Codec)?;
            let proposed = read::<SignedRoster>(&mut bytes)?;
            proposed.verify_child(&view.current, view.history.iter(), crypto)?;
            let first_seen: Observation = read(&mut bytes)?;
            if !clock.has_observed(first_seen)
                || (proposed.signer_kind == SignerKind::Device
                    && proposed.reason != ChangeReason::Expiry
                    && !view.sensitive(&proposed, first_seen))
            {
                return Err(CoreError::Codec);
            }
            let effective_at = first_seen
                .wall
                .checked_add(RECOVERY_DELAY_SECS)
                .ok_or(CoreError::Codec)?;
            view.pending = Some(Pending {
                signed: proposed,
                first_seen,
                effective_at,
            });
        }
        for _ in 0..count(&mut bytes, MAX_FORK_EVENTS_RETAINED)? {
            if !view.remember_fork(read(&mut bytes)?) {
                return Err(CoreError::Codec);
            }
        }
        if !bytes.is_empty() {
            let n = usize::from(read::<u16>(&mut bytes)?);
            // A zero count is canonical only when a tenant install follows.
            if (n == 0 && bytes.is_empty()) || n > edges {
                return Err(CoreError::Codec);
            }
            for _ in 0..n {
                let version = u64::from(read::<u16>(&mut bytes)?);
                if version == 0
                    || version > edges as u64
                    || view.matured_versions.last().is_some_and(|v| *v >= version)
                {
                    return Err(CoreError::Codec);
                }
                view.matured_versions.insert(version);
            }
        }
        if !bytes.is_empty() {
            let version: u64 = read(&mut bytes)?;
            let installed: Observation = read(&mut bytes)?;
            let denied = match read::<u8>(&mut bytes)? {
                0 => false,
                1 => true,
                _ => return Err(CoreError::Codec),
            };
            let observed = view
                .clock
                .as_ref()
                .is_some_and(|clock| clock.has_observed(installed));
            let immediate = view
                .effective_version(version)
                .is_some_and(|r| view.installed_immediately(r));
            if !observed || !immediate {
                return Err(CoreError::Codec);
            }
            view.tenant_install = Some(TenantInstall {
                version,
                installed,
                denied,
            });
        }
        if !bytes.is_empty() {
            return Err(CoreError::Codec);
        }
        Ok(view)
    }
}

impl RosterView {
    pub(crate) fn encode_pending_vetoes(&self, out: &mut Vec<u8>) -> Result<(), CoreError> {
        bound(self.vetoes.denied.len(), limits::MAX_PENDING_VETOES)?;
        put(out, &(self.vetoes.denied.len() as u16))?;
        for message in self.vetoes.denied.values() {
            put(out, message)?;
        }
        bound(self.vetoes.seen.len(), MAX_DEVICES_PER_ACCOUNT)?;
        put(out, &(self.vetoes.seen.len() as u8))?;
        for (id, (group, obs)) in &self.vetoes.seen {
            put(out, id)?;
            put(out, group)?;
            put(out, obs)?;
        }
        Ok(())
    }

    pub(crate) fn restore_pending_vetoes(
        &mut self,
        input: &mut &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let n = usize::from(read::<u16>(input)?);
        bound(
            n + usize::from(self.pending.is_some()),
            limits::MAX_PENDING_VETOES,
        )?;
        for _ in 0..n {
            let message: PendingVetoMessage = read(input)?;
            message.verify(&self.current, self.history.iter(), crypto)?;
            if self
                .pending
                .as_ref()
                .is_some_and(|p| p.signed == message.proposal)
                || self
                    .vetoes
                    .denied
                    .last_key_value()
                    .is_some_and(|(last, _)| *last >= message.veto.proposal_hash)
            {
                return Err(CoreError::Codec);
            }
            self.vetoes
                .denied
                .insert(message.veto.proposal_hash, message);
        }
        // Older snapshots could retain a recovery alongside a veto for a different
        // recovery under this parent. Apply the cap before exposing its timer.
        if self.has_recovery_veto() {
            self.pending
                .take_if(|p| p.signed.signer_kind == SignerKind::Recovery);
        }
        for _ in 0..count(input, MAX_DEVICES_PER_ACCOUNT)? {
            let id = read(input)?;
            let group = read(input)?;
            let obs = read(input)?;
            if !self.starts.contains_key(&id)
                || !self
                    .clock
                    .as_ref()
                    .is_some_and(|clock| clock.has_observed(obs))
                || self
                    .vetoes
                    .seen
                    .last_key_value()
                    .is_some_and(|(last, _)| *last >= id)
            {
                return Err(CoreError::Codec);
            }
            self.vetoes.seen.insert(id, (group, obs));
        }
        Ok(())
    }

    pub(crate) fn protect_restored_device(&mut self, device: DeviceId) -> Result<(), CoreError> {
        if self.pending_expiry() == Some(device) {
            return Err(CoreError::Codec);
        }
        self.vetoes.local = Some((device, std::sync::Weak::new()));
        Ok(())
    }
}

impl crate::authorship::AuthorDirectory for RosterView {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        roster_version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> crate::authorship::AuthorStatus {
        use crate::authorship::AuthorStatus;
        if self.current.roster.account != account {
            return AuthorStatus::Unknown;
        }
        self.effective_with_events(now, crypto, sink);
        let tip_version = self.current.roster.version;
        if roster_version > tip_version || tip_version - roster_version > MAX_HISTORY_WALK as u64 {
            return AuthorStatus::Unknown;
        }
        let Some(target) = self
            .history()
            .find(|signed| signed.roster.version == roster_version)
        else {
            return AuthorStatus::Unknown;
        };
        let Some(entry) = target
            .roster
            .devices
            .iter()
            .find(|entry| entry.device == device)
        else {
            return AuthorStatus::Unknown;
        };
        // Recovery and tenant signer keys are never valid authors.
        let is_recovery_or_tenant = target
            .roster
            .recovery_signers
            .iter()
            .chain(self.current.roster.recovery_signers.iter())
            .any(|signer| signer.signature_key == entry.signature_key);
        if is_recovery_or_tenant {
            return AuthorStatus::Unknown;
        }
        // Use the first drop after the signing version, even if the same ID
        // (or key) was later re-added. Only a backfill for this drop can cover it.
        let mut later = self.history().filter(|s| s.roster.version > roster_version);
        let matches = |seal: &&RemovalSeal| {
            seal.device == device && seal.signature_key == entry.signature_key
        };
        let Some(transition) = later.find(|s| {
            !s.roster
                .devices
                .iter()
                .any(|d| d.device == device && d.signature_key == entry.signature_key)
        }) else {
            return AuthorStatus::Listed(entry.signature_key.clone());
        };
        // Older same-ID rotations may lack a seal from the retired key.
        let Some(drop) = transition.roster.removals.iter().find(matches) else {
            return AuthorStatus::Removed {
                pk: entry.signature_key.clone(),
                seal: None,
            };
        };
        let seal = if drop.authored_root.is_some() {
            Some(drop)
        } else {
            later
                .take_while(|s| {
                    !s.roster
                        .devices
                        .iter()
                        .any(|d| d.device == device && d.signature_key == entry.signature_key)
                })
                .find_map(|s| s.roster.removals.iter().find(matches))
        };
        AuthorStatus::Removed {
            pk: entry.signature_key.clone(),
            seal: seal.and_then(|s| {
                Some(crate::authorship::RemovalSealRef {
                    authored_root: s.authored_root?,
                    authored_count: s.authored_count,
                })
            }),
        }
    }
}

impl crate::authorship::AuthorDirectory for std::collections::BTreeMap<AccountId, RosterView> {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        roster_version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> crate::authorship::AuthorStatus {
        self.get_mut(&account)
            .map_or(crate::authorship::AuthorStatus::Unknown, |view| {
                view.status(account, device, roster_version, now, crypto, sink)
            })
    }
}

/// Device key at an exact authenticated roster version. Only a complete walk
/// from the locally effective tip can issue this evidence.
pub struct HistoricalAuthorKey {
    pub(crate) author: crate::authorship::AuthorRef,
    pub(crate) public_key: Vec<u8>,
    // First removal of this exact signing lifetime, including ordinary removals.
    pub(crate) removed: bool,
    pub(crate) removal: Option<crate::authorship::RemovalSealRef>,
    // Only the authenticated recovery backfill for this signing lifetime.
    pub(crate) release: Option<crate::authorship::RemovalSealRef>,
}

/// Called after the historical walk verifies this direct child against the
/// parent account's roster and checks its parent hash and consecutive version.
fn release_for_device(
    parent: &SignedRoster,
    child: &SignedRoster,
    device: DeviceId,
) -> Option<(Vec<u8>, crate::authorship::RemovalSealRef)> {
    if parent.signer_kind != SignerKind::Recovery
        || child.signer_kind != SignerKind::Device
        || child.reason != ChangeReason::Revoke
    {
        return None;
    }
    let empty = parent
        .roster
        .removals
        .iter()
        .find(|r| r.device == device && r.authored_root.is_none() && r.authored_count == 0)?;
    let filled = child
        .roster
        .removals
        .iter()
        .find(|r| r.device == device && r.signature_key == empty.signature_key)?;
    Some((
        empty.signature_key.clone(),
        crate::authorship::RemovalSealRef {
            authored_root: filled.authored_root?,
            authored_count: filled.authored_count,
        },
    ))
}

impl RosterView {
    /// An ordinary device-signed drop seals this signing lifetime directly.
    /// A recovery drop requires the exact device-signed backfill on its child.
    pub(crate) fn archive_removal_seal(
        &self,
        author: &crate::authorship::VerifiedAuthor,
    ) -> Option<crate::authorship::RemovalSealRef> {
        let mut chain = self
            .history()
            .skip_while(|row| row.roster.version != author.roster_version);
        let signing = chain.next()?;
        let signer = signing
            .roster
            .devices
            .iter()
            .find(|d| d.device == author.device)?;
        let parent = chain.find(|row| {
            !row.roster
                .devices
                .iter()
                .any(|d| d.device == signer.device && d.signature_key == signer.signature_key)
        })?;
        if parent.signer_kind == SignerKind::Device {
            let sealed = parent.roster.removals.iter().find(|seal| {
                seal.device == signer.device && seal.signature_key == signer.signature_key
            })?;
            return Some(crate::authorship::RemovalSealRef {
                authored_root: sealed.authored_root?,
                authored_count: sealed.authored_count,
            });
        }
        let (key, seal) = release_for_device(parent, chain.next()?, signer.device)?;
        (key == signer.signature_key).then_some(seal)
    }

    /// Read one exactly encoded signed roster per page, newest first, through
    /// genesis. The independently authenticated effective tip pins *all* bytes
    /// of the settled chain, including its signatures and removal decisions.
    /// No supplied page can establish the anchor or advance a local delay.
    pub fn historical_author_key<P: AsRef<[u8]>>(
        &mut self,
        author: crate::authorship::AuthorRef,
        pages: impl IntoIterator<Item = P>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<HistoricalAuthorKey, CoreError> {
        self.historical_author_key_for_recovery(author, pages, None, now, crypto, sink)
    }

    pub(crate) fn historical_author_key_for_recovery<P: AsRef<[u8]>>(
        &mut self,
        author: crate::authorship::AuthorRef,
        pages: impl IntoIterator<Item = P>,
        recovery: Option<[u8; 32]>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<HistoricalAuthorKey, CoreError> {
        self.effective_with_events(now, crypto, sink);
        let tip = &self.current;
        if tip.roster.account != author.account || author.roster_version > tip.roster.version {
            return Err(CoreError::AuthorUnknown);
        }
        let mut expected_version = Some(tip.roster.version);
        let mut expected_hash = tip.hash(crypto)?;
        let mut child: Option<SignedRoster> = None;
        let mut key = None;
        let mut removed = false;
        let mut removal = None;
        let mut anchored_recovery = recovery.is_none();
        let mut next_release = None;
        let mut release = None;
        for page in pages {
            let version = expected_version.ok_or(CoreError::RosterChainMissing)?;
            let signed: SignedRoster = crate::decode_exact(page.as_ref())?;
            if signed.roster.account != author.account
                || signed.roster.version != version
                || signed.hash(crypto)? != expected_hash
            {
                return Err(CoreError::RosterFork);
            }
            if signed.signer_kind == SignerKind::Recovery && recovery == Some(expected_hash) {
                anchored_recovery = true;
            }
            if let Some(child) = child.take() {
                child.verify(&signed.roster, crypto)?;
                if version >= author.roster_version {
                    // Walking newest first, the last drop seen is the first drop
                    // after signing. A later re-addition starts a different lifetime.
                    if let Some(old) = signed
                        .roster
                        .devices
                        .iter()
                        .find(|d| d.device == author.device)
                    {
                        if !child
                            .roster
                            .devices
                            .iter()
                            .any(|d| d.device == old.device && d.signature_key == old.signature_key)
                        {
                            removed = true;
                            removal = child
                                .roster
                                .removals
                                .iter()
                                .find(|s| {
                                    s.device == old.device && s.signature_key == old.signature_key
                                })
                                .and_then(|s| {
                                    Some(crate::authorship::RemovalSealRef {
                                        authored_root: s.authored_root?,
                                        authored_count: s.authored_count,
                                    })
                                });
                            release = next_release
                                .take()
                                .and_then(|(key, seal)| (key == old.signature_key).then_some(seal));
                        }
                    }
                    next_release = release_for_device(&signed, &child, author.device);
                }
            }
            if version == author.roster_version {
                let entry = signed
                    .roster
                    .devices
                    .iter()
                    .find(|d| d.device == author.device)
                    .ok_or(CoreError::AuthorUnknown)?;
                if signed
                    .roster
                    .recovery_signers
                    .iter()
                    .chain(&tip.roster.recovery_signers)
                    .any(|s| s.signature_key == entry.signature_key)
                {
                    return Err(CoreError::AuthorUnknown);
                }
                key = Some(entry.signature_key.clone());
            }
            expected_version = version.checked_sub(1);
            expected_hash = signed.roster.prev;
            if version == 0 {
                Self::genesis(signed, crypto)?;
            } else {
                child = Some(signed);
            }
        }
        if expected_version.is_some() {
            return Err(CoreError::RosterChainMissing);
        }
        if !anchored_recovery {
            return Err(CoreError::RemovalSealNotEscrowed);
        }
        Ok(HistoricalAuthorKey {
            removed,
            removal,
            author,
            public_key: key.ok_or(CoreError::AuthorUnknown)?,
            release,
        })
    }
}
