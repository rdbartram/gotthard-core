//! Authenticated authored-index archives and post-release removal proposals.
use super::*;
use crate::{
    authored_index::{rebuild, Author, AuthoredIndexArchive, ObjectHash, SignedDelta},
    authorship::{ciphertext_hash, verify_object_or_hold, AuthorVerification, SignedKind},
    frontier::{FrontierAccumulator, RemovalManifest},
    history::{archive_info_and_aad, decrypt_archive_payload, seal_archive_payload},
    recovery::{list_mismatch, IndexCommitment},
};
use zeroize::Zeroizing;

const INDEX_SPACE: SpaceId = SpaceId([0; 32]);

/// Cursor for incremental local archive publication. Advance it only after the
/// returned entry is durable. Starting again at zero is safe after interruption.
#[derive(Default)]
pub struct IndexArchiveCursor {
    state: FrontierAccumulator,
    owner: Option<(Author, Vec<u8>)>,
}

/// Authority to rebuild roots for exactly the recovery whose history tier opened.
/// Only the gated opener constructs this value. Keep it until the signed
/// proposal is effective, including through the veto window. Save the manifests
/// before publishing. This capability is not serialized in a device snapshot.
/// For restart, protect the pre-open escrow request, share and matching
/// encrypted tiers. Keep the code used for this recovery separate from the
/// share and tiers. The newly issued code cannot reopen them. Retry through
/// the local release gate. Once every dropped device has a list, either because
/// the backfill took effect or because `BackfillAllOmitted` names only
/// [`BackfillOmission::AlreadySealed`], stop publishing and delete the request, share, tiers
/// and any stored copy of the old code. The search for old history needs only
/// the released epoch and this device's first wrap above it. Save those two
/// before publishing, not only when deleting the rest.
/// While any other reason remains, publication is not finished: a missing index can still
/// arrive, and another copy can cover the other devices.
pub struct ReleasedIndex {
    pub(crate) recovery: [u8; 32],
    pub(crate) roots: Vec<IndexCommitment>,
    pub(crate) key: HistoryKey,
}

impl ReleasedIndex {
    pub fn history_key(&self) -> &HistoryKey {
        &self.key
    }
}

/// Why a dropped device is left out of a backfill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackfillOmission {
    AlreadySealed,
    /// Its committed index could not be rebuilt from what was delivered. Not final:
    /// keep the release and publish again once this backfill is effective.
    IndexMissing,
    /// The opened copy commits to no object of this device, for example because the device is
    /// newer than the copy. Nothing is signed for it, so another copy can still cover it.
    NotInCopy,
    /// The opened copy and the newest device list disagree about this device, and nothing proves
    /// that the copy is older. Tell the user, and keep the release. An honest person can see this
    /// too, after losing every device right after adding one.
    ListMismatch,
    /// The opened copy names this device, and no list that the server showed does. The server is
    /// not showing every list. Ask the user before you publish the proposal.
    NotInList,
}

pub struct RecoveryManifests {
    /// Show the user each omitted device and its reason, even on success.
    pub omitted: BTreeMap<DeviceId, BackfillOmission>,
    pub roster: SignedRoster,
    pub manifests: Vec<(DeviceId, RemovalManifest)>,
}

impl Account {
    /// Index an outgoing wrap after checking its actual local signer and signed transcript.
    pub fn record_published_wrap(
        &self,
        wrap: &WrappedHistoryKey,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let (owner, hash) = self.check_published_wrap(wrap, crypto)?;
        let mut index = self.index.lock().map_err(mls)?;
        Arc::make_mut(&mut *index).record(owner, hash, crypto)?;
        self.lineage.lock().map_err(mls)?.record(
            wrap.space,
            wrap.from_epoch..=wrap.to_epoch,
            hash,
            crate::history::lineage_index::Observation::Accepted,
        );
        Ok(())
    }

    pub(super) fn check_published_wrap(
        &self,
        wrap: &WrappedHistoryKey,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(Author, ObjectHash), CoreError> {
        use crate::authorship::{encode_author_sig_input, AuthorRef};
        let own = self.checked_author_ref()?;
        if wrap.author.account != own.account
            || wrap.author.device != own.device
            || !self.roster.history().any(|r| {
                r.roster.version == wrap.author.roster_version
                    && r.roster
                        .devices
                        .iter()
                        .any(|d| d.device == own.device && d.signature_key == self.signer.public())
            })
        {
            return Err(CoreError::AuthorUnknown);
        }
        let (_, aad) =
            crate::history::wrap_info_and_aad(wrap.space, wrap.from_epoch, wrap.to_epoch)?;
        let author = AuthorRef {
            account: wrap.author.account,
            device: wrap.author.device,
            roster_version: wrap.author.roster_version,
        };
        let input = encode_author_sig_input(
            SignedKind::HistoryWrap,
            &aad,
            ciphertext_hash(&wrap.nonce, &wrap.ct, crypto)?,
            author,
        )?;
        crypto
            .verify_signature(
                openmls_traits::types::SignatureScheme::ED25519,
                &input,
                self.signer.public(),
                &wrap.author.sig,
            )
            .map_err(|_| CoreError::AuthorSignatureInvalid)?;
        let hash = crate::authorship::hash_32(&input, crypto)?;
        crate::check_version(wrap.version_tag)?;
        if wrap.from_epoch.checked_add(1) != Some(wrap.to_epoch)
            || wrap.ct.len()
                != crate::history::HISTORY_KEY_LEN
                    + crate::GOTTHARD_SUITE.aead_algorithm().tag_size()
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok((
            self.index_author(author.account, author.device, author.roster_version),
            hash,
        ))
    }

    pub fn next_index_archive(
        &self,
        p: &impl OpenMlsProvider,
        cursor: &IndexArchiveCursor,
    ) -> Result<Option<(ArchiveEntry, IndexArchiveCursor)>, CoreError> {
        let author = self.checked_author_ref()?;
        let lifetime = self.index_author(author.account, author.device, author.roster_version);
        let owner = (lifetime, self.signer.to_public_vec());
        if cursor.owner.as_ref().is_some_and(|saved| saved != &owner) {
            return Err(CoreError::NotInRoster);
        }
        let index = self.index.lock().map_err(mls)?;
        let Some(delta) = index.next_delta(lifetime, &cursor.state, p.crypto())? else {
            return Ok(None);
        };
        let key = self.current_history_key().ok_or(CoreError::HistoryGap {
            epoch: self.epoch(),
        })?;
        let pt = Zeroizing::new(encode(&delta)?);
        let (entry, _) = seal_archive_payload(
            p,
            author.account,
            self.current_archive_binding(),
            key,
            INDEX_SPACE,
            delta.after.count(),
            &pt,
            self.signer.as_ref(),
            author,
        )?;
        Ok(Some((
            entry,
            IndexArchiveCursor {
                state: delta.after,
                owner: Some(owner),
            },
        )))
    }

    fn verified_index_delta(
        &mut self,
        entry: &ArchiveEntry,
        released: Option<(&ReleasedIndex, &[crate::roster::RemovalSeal])>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedDelta, CoreError> {
        crate::check_version(entry.version_tag)?;
        crate::limits::wire(entry.ct.len())?;
        let account = self.author_ref().account;
        if entry.space != INDEX_SPACE || entry.author.account != account {
            return Err(CoreError::Codec);
        }
        let (info, aad) = archive_info_and_aad(
            account,
            self.current_archive_binding(),
            entry.account_epoch,
            INDEX_SPACE,
            entry.space_epoch,
        )?;
        let hash = ciphertext_hash(&entry.nonce, &entry.ct, crypto)?;
        let checked = verify_object_or_hold(
            SignedKind::ArchiveEntry,
            &aad,
            hash,
            &entry.author,
            &mut self.roster,
            now,
            crypto,
            sink,
        )?;
        let verified = match checked {
            AuthorVerification::Accepted(author) if released.is_none() => author,
            AuthorVerification::Held(author) if released.is_some() => author,
            _ => return Err(CoreError::RemovalSealNotEscrowed),
        };
        if let Some((release, removals)) = released {
            let signer = self
                .roster
                .history()
                .find(|v| v.roster.version == verified.roster_version)
                .and_then(|v| {
                    v.roster
                        .devices
                        .iter()
                        .find(|d| d.device == verified.device)
                })
                .ok_or(CoreError::AuthorUnknown)?;
            if !removals.iter().any(|s| {
                s.device == signer.device
                    && s.signature_key == signer.signature_key
                    && s.authored_root.is_none()
            }) || !release.roots.iter().any(|r| r.device == signer.device)
            {
                return Err(CoreError::RemovalSealNotEscrowed);
            }
        }
        let open = |key: &HistoryKey| decrypt_archive_payload(crypto, &info, &aad, key, entry);
        let pt = match released
            .map(|(release, _)| &release.key)
            .filter(|k| k.epoch == entry.account_epoch)
        {
            Some(key) => open(key)?,
            None => self.history.open_with(self.id, entry.account_epoch, open)?,
        };
        let delta: AuthoredIndexArchive = crate::decode_exact(&pt)?;
        if delta.after.count() != entry.space_epoch
            || !delta.valid_transition(account, verified.device, crypto)?
        {
            return Err(CoreError::RemovalSealNotEscrowed);
        }
        Ok(SignedDelta {
            object_hash: verified.object_hash,
            delta,
        })
    }

    /// One entry for a backfill. `None` if it is not usable: never a reason to stop.
    fn backfill_delta(
        &mut self,
        entry: &ArchiveEntry,
        released: &ReleasedIndex,
        removals: &[crate::roster::RemovalSeal],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<SignedDelta>, CoreError> {
        match self.verified_index_delta(
            entry,
            Some((released, removals)),
            now,
            crypto,
            &mut NoopSink,
        ) {
            Ok(delta) => Ok(Some(delta)),
            Err(
                CoreError::Codec
                | CoreError::HistoryWrapInvalid
                | CoreError::AuthorUnknown
                | CoreError::AuthorSignatureInvalid
                | CoreError::RemovalSealNotEscrowed
                | CoreError::HistoryGap { .. }
                | CoreError::UnsupportedVersion(_)
                | CoreError::LimitExceeded { .. },
            ) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Observe a peer's self-signed cumulative index while its signing key is listed.
    pub fn observe_peer_index(
        &mut self,
        entry: &ArchiveEntry,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(), CoreError> {
        let delta = self
            .verified_index_delta(entry, None, now, crypto, sink)?
            .delta;
        let candidate = IndexCommitment {
            device: delta.device,
            count: delta.after.count(),
            root: delta.after.root(crypto)?,
        };
        let generation = self
            .index_author(
                entry.author.account,
                delta.device,
                entry.author.roster_version,
            )
            .2;
        let devices = &self.roster.tip().roster.devices;
        let key = devices
            .iter()
            .find(|d| d.device == delta.device)
            .ok_or(CoreError::AuthorUnknown)?
            .signature_key
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Codec)?;
        self.peer_index_roots.retain(|id, prior| {
            devices
                .iter()
                .any(|d| d.device == *id && d.signature_key == prior.key.as_slice())
        });
        // This is the listed peer's signed claim. Extension of the earlier
        // claim is not authority for a removal: release must independently
        // reconstruct the entire chain matching the commitment actually opened.
        if let Some(prior) = self
            .peer_index_roots
            .get(&delta.device)
            .filter(|r| r.generation == generation)
        {
            if prior.commitment.count > candidate.count || prior.commitment == candidate {
                return Ok(());
            }
            if prior.commitment.count == candidate.count {
                return Err(CoreError::AuthoredIndexMismatch);
            }
        }
        self.peer_index_roots.insert(
            delta.device,
            crate::authored_index::PeerRoot {
                key,
                generation,
                commitment: candidate,
            },
        );
        Ok(())
    }

    /// Publish only complete manifests bound to the opened tier and its recovery edge. Publish the
    /// signed change with them, then call [`Account::install_stored`].
    /// A device that an earlier recovery removed is included if the opened tier commits to its
    /// index and no list for it has been published since. A device for which the tier commits to
    /// no object gets no list, not even an empty one, and is omitted as
    /// [`BackfillOmission::NotInCopy`]: the first list is final.
    /// A device whose index cannot be rebuilt yet is omitted as
    /// [`BackfillOmission::IndexMissing`], so it does not hold back the others. If no
    /// device with a pre-loss index is complete, this returns
    /// [`CoreError::RemovalSealNotEscrowed`] and signs nothing.
    /// If every dropped device was excluded, [`CoreError::BackfillAllOmitted`]
    /// carries the same reasons as [`RecoveryManifests::omitted`] on partial success.
    pub fn propose_released_removals<E: std::borrow::Borrow<ArchiveEntry>>(
        &mut self,
        released: &ReleasedIndex,
        entries: impl IntoIterator<Item = E>,
        required: &[(DeviceId, [u8; 32])],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RecoveryManifests, CoreError> {
        self.roster.effective_with_events(now, crypto, sink);
        let parent = self.roster.tip();
        if released.key.space != self.id {
            return Err(CoreError::RemovalSealNotEscrowed);
        }
        // Only settled, verified versions can connect the opened tier to our tip.
        // Never publish a drop twice. A dropped device ID can't return (spec/02).
        let mut omitted = BTreeMap::new();
        let dropped = {
            let mut chain = self.roster.history();
            // Drops by this recovery and by earlier ones that still have no list.
            let mut dropped = BTreeMap::new();
            loop {
                let row = chain.next().ok_or(CoreError::RemovalSealNotEscrowed)?;
                for seal in &row.roster.removals {
                    if seal.authored_root.is_none() {
                        dropped.insert(seal.device, seal.clone());
                    } else {
                        dropped.remove(&seal.device);
                    }
                }
                if row.signer_kind == SignerKind::Recovery && row.hash(crypto)? == released.recovery
                {
                    if row.roster.removals.is_empty() {
                        return Err(CoreError::RemovalSealNotEscrowed);
                    }
                    break;
                }
            }
            for row in chain {
                for seal in &row.roster.removals {
                    if dropped.remove(&seal.device).is_some() {
                        omitted.insert(seal.device, BackfillOmission::AlreadySealed);
                    }
                }
            }
            // The first list is final, so never sign an empty one for a device that this
            // copy doesn't know. Another copy may still cover it.
            dropped.retain(|device, _| {
                let covered = released
                    .roots
                    .iter()
                    .any(|root| root.device == *device && root.count > 0);
                if !covered {
                    omitted.insert(*device, BackfillOmission::NotInCopy);
                }
                covered
            });
            let mismatch = list_mismatch(
                &self.roster,
                released.recovery,
                &released.roots,
                crypto,
                sink,
            )?;
            for (device, reason) in mismatch {
                if !dropped.contains_key(&device) {
                    omitted.insert(device, reason);
                }
            }
            if dropped.is_empty() {
                // No list can cover a required object.
                if !required.is_empty() {
                    return Err(CoreError::RemovalSealNotEscrowed);
                }
                return Err(CoreError::BackfillAllOmitted { omitted });
            }
            dropped
        };
        let mut next = parent.roster.clone();
        next.prev = parent.hash(crypto)?;
        next.removals = dropped.values().cloned().collect();
        let mut budgets: BTreeMap<_, _> = released
            .roots
            .iter()
            .filter(|r| r.count != 0 && dropped.contains_key(&r.device))
            .map(|r| {
                (
                    r.device,
                    (
                        r.count,
                        u128::from(r.count) + crate::MAX_HISTORY_WALK as u128,
                    ),
                )
            })
            .collect();
        let mut candidates = BTreeMap::<DeviceId, Vec<SignedDelta>>::new();
        // Entries that run past the commitment, the nearest first.
        let mut longer = BTreeMap::<DeviceId, BTreeMap<(u64, usize), E>>::new();
        for (position, item) in entries.into_iter().enumerate() {
            let entry: &ArchiveEntry = item.borrow();
            if entry.space != INDEX_SPACE
                || entry.author.account != next.account
                || entry.space_epoch == 0
            {
                continue;
            }
            let Some((count, remaining)) = budgets.get_mut(&entry.author.device) else {
                continue;
            };
            if entry.space_epoch > *count {
                // The device may have written more than the copy's maker had seen. Such an entry
                // is opened only if no chain ends at the commitment. Keep those nearest to it.
                if entry.account_epoch == released.key.epoch {
                    let kept: &mut BTreeMap<_, _> = longer.entry(entry.author.device).or_default();
                    kept.insert((entry.space_epoch, position), item);
                    if kept.len() > crate::MAX_HISTORY_WALK {
                        kept.pop_last();
                    }
                }
                continue;
            }
            // Charge before signature verification or AEAD, including duplicates
            // and entries that turn out to be invalid. Never sign a partial result: a
            // device over its budget counts as missing.
            let Some(left) = remaining.checked_sub(1) else {
                budgets.remove(&entry.author.device);
                candidates.remove(&entry.author.device);
                if budgets.is_empty() {
                    break;
                }
                continue;
            };
            *remaining = left;
            let delta = self.backfill_delta(entry, released, &next.removals, now, crypto)?;
            if let Some(delta) = delta {
                candidates
                    .entry(delta.delta.device)
                    .or_default()
                    .push(delta);
            }
        }
        let mut rebuilt = BTreeMap::new();
        for device in dropped.keys() {
            let commitment = released
                .roots
                .iter()
                .find(|root| root.device == *device)
                .ok_or(CoreError::RemovalSealNotEscrowed)?;
            let mut deltas = candidates.remove(device).unwrap_or_default();
            let mut manifest = rebuild(commitment, &deltas, crypto);
            if matches!(manifest, Err(CoreError::RemovalSealNotEscrowed)) {
                for item in longer.remove(device).unwrap_or_default().into_values() {
                    let entry = item.borrow();
                    deltas.extend(self.backfill_delta(
                        entry,
                        released,
                        &next.removals,
                        now,
                        crypto,
                    )?);
                }
                manifest = rebuild(commitment, &deltas, crypto);
            }
            match manifest {
                Ok(manifest) => {
                    rebuilt.insert(*device, manifest);
                }
                Err(CoreError::RemovalSealNotEscrowed) => (),
                Err(err) => return Err(err),
            }
        }
        let mut manifests = Vec::new();
        let mut missing = BTreeSet::new();
        for seal in &mut next.removals {
            let Some(manifest) = rebuilt.remove(&seal.device) else {
                missing.insert(seal.device);
                continue;
            };
            seal.authored_count = manifest.count();
            seal.authored_root = Some(manifest.root());
            manifests.push((seal.device, manifest));
        }
        if !missing.is_empty() {
            if manifests.is_empty() {
                return Err(CoreError::RemovalSealNotEscrowed);
            }
            next.removals.retain(|seal| !missing.contains(&seal.device));
            omitted.extend(missing.iter().map(|d| (*d, BackfillOmission::IndexMissing)));
        }
        // Caller requests do not contribute values to a seal. Every requested
        // hash must already occur in the authenticated, completely rebuilt manifest.
        if !required.is_empty() {
            let mut missing: BTreeSet<_> = required.iter().copied().collect();
            for (device, manifest) in &manifests {
                for page in manifest.pages(next.account, *device) {
                    for hash in page.hashes {
                        missing.remove(&(*device, hash));
                    }
                }
            }
            if !missing.is_empty() {
                return Err(CoreError::RemovalSealNotEscrowed);
            }
        }
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        // Re-delivery after a partial upload must return the identical
        // proposal. Never sign a competing child of a pending change.
        if let Some((pending, at)) = self.roster.pending() {
            if pending.signer_kind == SignerKind::Device
                && pending.reason == crate::roster::ChangeReason::Revoke
                && pending.signer_key == self.local_signature_key()
                && pending.roster == next
            {
                return Ok(RecoveryManifests {
                    omitted,
                    roster: pending.clone(),
                    manifests,
                });
            }
            return Err(CoreError::RecoveryNotYetEffective { at });
        }
        let roster = next.sign(&self.signer, SignerKind::Device)?;
        self.check_own_change(&roster, now, crypto)?;
        Ok(RecoveryManifests {
            omitted,
            roster,
            manifests,
        })
    }
}

impl Account {
    pub fn open_archived_space_with_proof_source(
        &mut self,
        entry: &ArchiveEntry,
        source: &mut impl AuthorDirectory,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(HistoryKey, Vec<u8>), CoreError> {
        let account = self.author_ref().account;
        let (key, info, receipt) = open_archive_from_chain(
            crypto,
            account,
            self.live_archive_group(entry)?,
            &self.history,
            entry,
            &mut archive::ArchiveDirectory::new(&mut self.roster, |author, seal| {
                source.fetch_removal_proof(author, seal)
            }),
            now,
            sink,
        )?;
        self.record_accepted(receipt, crypto)?;
        Ok((key, info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontier::RemovalManifestPage;

    #[test]
    fn rotated_key_keeps_a_separate_index_across_a_snapshot() {
        let p = openmls_libcrux_crypto::Provider::default();
        let account = AccountId([5; 32]);
        let device = Device::generate(&p, account).unwrap();
        let (code, public) = crate::generate_recovery_key(&p).unwrap();
        let now = TimeSample {
            wall_secs: 100,
            mono_secs: 100,
            boot_id: [1; 16],
        };
        let (mut acct, _) = Account::create(
            &p,
            &device,
            public,
            code.seal_keypair(account, p.crypto()).unwrap().public,
            now,
        )
        .unwrap();
        let replacement = Device::generate(&p, account).unwrap();
        let receipt = |version, byte| {
            crate::authorship::AcceptedObject(crate::authorship::VerifiedAuthor {
                account,
                device: device.id,
                roster_version: version,
                object_hash: [byte; 32],
            })
        };
        acct.record_accepted(receipt(0, 1), p.crypto()).unwrap();
        let (proposal, old) = acct
            .propose_key_rotation(replacement.public_key(), now, p.crypto(), &mut NoopSink)
            .unwrap();
        let proposal = acct.install_at_once(proposal, now, p.crypto());
        assert_eq!(old.count(), 1);
        let mature = TimeSample {
            wall_secs: now.wall_secs + crate::roster::RECOVERY_DELAY_SECS,
            mono_secs: now.mono_secs + crate::roster::RECOVERY_DELAY_SECS,
            ..now
        };
        assert_eq!(
            acct.roster.effective(mature).version,
            proposal.roster.version
        );
        acct.record_accepted(receipt(proposal.roster.version, 2), p.crypto())
            .unwrap();
        acct.record_accepted(receipt(0, 1), p.crypto()).unwrap();
        let current = acct
            .removal_manifest(account, device.id, p.crypto())
            .unwrap();
        assert_eq!(
            current.pages(account, device.id).next().unwrap().hashes,
            [[2; 32]]
        );
        let snapshot = acct.snapshot(vec![]).unwrap();
        let (frontiers, peers) =
            crate::authored_index::decode_checkpoints(&snapshot.sections[5].1).unwrap();
        assert!(peers.is_empty());
        assert_eq!(
            frontiers[&(account, device.id, 0)]
                .root(p.crypto())
                .unwrap(),
            old.root()
        );
        assert_eq!(
            frontiers[&(account, device.id, proposal.roster.version)]
                .root(p.crypto())
                .unwrap(),
            current.root()
        );
    }

    /// All five envelopes have genuine signatures from the same device at the
    /// same account epoch. The checkpoint root and count distinguish the paths.
    #[test]
    fn conflicting_injected_index_entry_does_not_wipe_honest_pre_loss_index() {
        let p = openmls_libcrux_crypto::Provider::default();
        let id = AccountId([4; 32]);
        let device = Device::generate(&p, id).unwrap();
        let (code, public) = crate::generate_recovery_key(&p).unwrap();
        let now = TimeSample {
            wall_secs: 100,
            mono_secs: 100,
            boot_id: [1; 16],
        };
        let (mut acct, _) = Account::create(
            &p,
            &device,
            public,
            code.seal_keypair(id, p.crypto()).unwrap().public,
            now,
        )
        .unwrap();
        let honest = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
        let state = |values: &[[u8; 32]]| {
            let mut result = FrontierAccumulator::default();
            for v in values {
                result.append(*v, p.crypto()).unwrap();
            }
            result
        };
        let committed = IndexCommitment {
            device: device.id,
            count: 5,
            root: state(&honest).root(p.crypto()).unwrap(),
        };
        let mut delta = |prefix: &[[u8; 32]], batch: &[[u8; 32]]| {
            let before = state(prefix);
            let after = state(&[prefix, batch].concat());
            let body = AuthoredIndexArchive {
                device: device.id,
                pages: vec![RemovalManifestPage {
                    account: id,
                    device: device.id,
                    first_index: before.count(),
                    hashes: batch.to_vec(),
                }],
                before,
                after,
            };
            let (entry, _) = seal_archive_payload(
                &p,
                id,
                acct.current_archive_binding(),
                acct.current_history_key().unwrap(),
                INDEX_SPACE,
                body.after.count(),
                &encode(&body).unwrap(),
                device.signer(),
                acct.author_ref(),
            )
            .unwrap();
            acct.verified_index_delta(&entry, None, now, p.crypto(), &mut NoopSink)
                .unwrap()
        };
        let alternate_prefix = delta(&[], &[[8; 32], [9; 32]]);
        let alternate_tail = delta(&honest[..2], &[[6; 32], [7; 32], [8; 32]]);
        let too_late = delta(&honest, &[[6; 32], [7; 32]]);
        let first = delta(&[], &honest[..2]);
        let tail = delta(&honest[..2], &honest[2..]);
        let mut entries = vec![alternate_prefix, alternate_tail, too_late, tail];
        assert!(matches!(
            rebuild(&committed, &entries, p.crypto()),
            Err(CoreError::RemovalSealNotEscrowed)
        ));
        entries.push(first);
        for _ in 0..2 {
            let manifest = rebuild(&committed, &entries, p.crypto()).unwrap();
            assert_eq!(manifest.pages(id, device.id).next().unwrap().hashes, honest);
            entries.reverse();
        }
    }
}

#[cfg(test)]
mod backfill_tests;
