//! Resumable backward reads through authenticated history bridges (spec/01).
use super::{
    bridge::{
        signed::{CheckedLineage, Publication},
        BridgeEpoch, HistoryBridge, Lineage,
    },
    ArchiveEntry, HistoryChain, HistoryKey, WrapVerification, WrappedHistoryKey,
};
use crate::{
    account::Account,
    authorship::AuthorDirectory,
    device::Device,
    limits,
    migration::MigrateAuthority,
    space::{HistoryAccess, Space, LINEAGE},
    CoreError, SecurityEventSink, SpaceId, TimeSample,
};
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};

/// The permissions implementation supplies the existing predecessor-policy check.
pub struct BridgePermission<'a>(pub(crate) &'a dyn MigrateAuthority);

#[cfg(any(test, feature = "testkit"))]
impl<F: Fn(SpaceId, &openmls::prelude::Member, u64) -> Result<(), CoreError>> MigrateAuthority
    for F
{
    fn may_migrate(
        &self,
        space: SpaceId,
        actor: &openmls::prelude::Member,
        epoch: u64,
    ) -> Result<(), CoreError> {
        self(space, actor, epoch)
    }
}
#[cfg(any(test, feature = "testkit"))]
impl<'a> BridgePermission<'a> {
    /// Simulates a platform permission policy only in tests.
    pub fn fixture<F: Fn(SpaceId, &openmls::prelude::Member, u64) -> Result<(), CoreError>>(
        check: &'a F,
    ) -> Self {
        Self(check)
    }
}

/// Transport supplies untrusted bytes. Requests address one successor or one wrap edge.
pub trait LineageBlobs {
    fn wraps(&mut self, space: SpaceId, to_epoch: u64) -> Result<Vec<Vec<u8>>, CoreError>;
    fn bridges(&mut self, successor: SpaceId) -> Result<Vec<Vec<u8>>, CoreError>;
}

/// Authenticated local MLS history, independent of the delivery service.
/// A platform can return only a snapshot captured from authenticated MLS state.
pub trait MembershipHistory {
    fn epoch(&self, space: SpaceId, epoch: u64) -> Option<&BridgeEpoch>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineageStep {
    More,
    Done,
    Denied,
    MissingWrap { space: SpaceId, epoch: u64 },
    MissingBridge { successor: SpaceId },
    MissingMembership { space: SpaceId, epoch: u64 },
    NotAncestor,
}

/// Each step consumes at most one wrap edge or bridge. Failed steps retain their cursor.
pub struct LineageWalker<'a> {
    account: &'a Account,
    start: &'a Space,
    cursor: HistoryKey,
    target: (SpaceId, u64),
    visited: Vec<SpaceId>,
    group_edges: usize,
    epoch: Option<BridgeEpoch>,
}

impl<'a> LineageWalker<'a> {
    pub fn new(
        account: &'a Account,
        start: &'a Space,
        target: SpaceId,
        epoch: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let owner = account.author_ref();
        Space::check_local_member(
            start.mls_group(),
            owner.account,
            owner.device,
            account.local_signature_key(),
        )?;
        if !start.mls_group().is_active() {
            return Err(CoreError::MigrationRejected);
        }
        if let Some(ext) = start.mls_group().extensions().unknown(LINEAGE) {
            Lineage::decode_for(&ext.0, Some(start.id()))?;
        }
        account.content_read_authority([start])?;
        if account
            .lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?
            .content_context(start.id())?
            .is_some()
        {
            return Err(CoreError::MigrationRejected);
        }
        let cursor = HistoryKey::current(start.mls_group(), start.id(), crypto)?;
        Ok(Self {
            account,
            start,
            cursor,
            target: (target, epoch),
            visited: vec![start.id()],
            group_edges: 0,
            epoch: None,
        })
    }

    pub fn cursor(&self) -> (SpaceId, u64) {
        (self.cursor.space, self.cursor.epoch)
    }

    pub fn next_page(
        &mut self,
        source: &mut impl LineageBlobs,
        members: &impl MembershipHistory,
        permission: &BridgePermission<'_>,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        into: &mut HistoryChain,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<LineageStep, CoreError> {
        let (id, epoch) = self.cursor();
        if self.target == (id, epoch) {
            into.insert(self.cursor.clone());
            return Ok(LineageStep::Done);
        }
        if self.target.0 == id && self.target.1 > epoch {
            return Ok(LineageStep::NotAncestor);
        }
        let ext = match &self.epoch {
            Some(old) => old.lineage.as_deref(),
            None => self
                .start
                .mls_group()
                .extensions()
                .unknown(LINEAGE)
                .map(|e| e.0.as_slice()),
        };
        let rule = self
            .epoch
            .as_ref()
            .map(|e| e.rule)
            .unwrap_or(self.start.rule().history_for_new_people);
        if self.target.0 != id && ext.is_none() {
            return Ok(LineageStep::NotAncestor);
        }
        if self.target.0 != id && rule == HistoryAccess::Deny {
            return Ok(LineageStep::Denied);
        }
        if self.target.0 == id || epoch > 1 {
            let older = epoch.checked_sub(1).ok_or(CoreError::HistoryWrapInvalid)?;
            if self.epoch.is_none()
                && rule == HistoryAccess::Deny
                && self.start.lineage_floor.is_none_or(|floor| older < floor)
            {
                return Ok(LineageStep::Denied);
            }
            limits::history_walk(self.group_edges + 1)?;
            let bytes = source.wraps(id, epoch)?;
            limits::wrap_candidates(bytes.len())?;
            if bytes.is_empty() {
                return Ok(LineageStep::MissingWrap {
                    space: id,
                    epoch: older,
                });
            }
            let mut wraps = Vec::new();
            let mut invalid = CoreError::HistoryWrapInvalid;
            for bytes in bytes {
                limits::wire(bytes.len())?;
                match crate::decode_exact::<WrappedHistoryKey>(&bytes) {
                    Ok(w) if (w.space, w.from_epoch, w.to_epoch) == (id, older, epoch) => {
                        wraps.push(w)
                    }
                    Ok(_) => (),
                    Err(err) => invalid = err,
                }
            }
            if wraps.is_empty() {
                return Err(invalid);
            }
            verification.authors.authority = self.account.content_read_authority([self.start])?;
            let refs = wraps.iter().collect::<Vec<_>>();
            let mut receipts = Vec::new();
            let key = super::unwrap_edge(&self.cursor, &refs, older, crypto, verification, |r| {
                receipts.push(r)
            })?;
            for receipt in receipts {
                self.account.record_accepted(receipt, crypto)?;
            }
            self.cursor = key;
            self.group_edges += 1;
        } else {
            if epoch != 1 {
                return Err(CoreError::HistoryWrapInvalid);
            }
            let bytes = ext.ok_or(CoreError::HistoryWrapInvalid)?;
            let lineage = Lineage::decode_for(bytes, Some(id))?;
            let parent = lineage.fields.old_space;
            if self.visited.contains(&parent) {
                return Err(CoreError::Codec);
            }
            limits::check(
                self.visited.len(),
                limits::MAX_BRIDGE_DEPTH,
                "history bridge hops",
            )?;
            let cutoff = lineage.fields.old_last_epoch;
            let Some(old) = members.epoch(parent, cutoff) else {
                return Ok(LineageStep::MissingMembership {
                    space: parent,
                    epoch: cutoff,
                });
            };
            let Some(first) = members.epoch(id, 1) else {
                return Ok(LineageStep::MissingMembership {
                    space: id,
                    epoch: 1,
                });
            };
            let checked = if self.epoch.is_none() {
                CheckedLineage::from_successor(old, first, self.start.mls_group())?
            } else {
                CheckedLineage::from_epochs(old, first, id, epoch, rule, Some(bytes))?
            };
            let candidates = source.bridges(id)?;
            limits::wrap_candidates(candidates.len())?;
            if candidates.is_empty() {
                return Ok(LineageStep::MissingBridge { successor: id });
            }
            let refs = candidates.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let old_key = if self.epoch.is_none() {
                checked.open_and_record(
                    self.account,
                    self.start,
                    &refs,
                    &self.cursor,
                    verification.authors.live.rosters,
                    permission.0,
                    verification.now,
                    verification.sink,
                    crypto,
                )?
            } else {
                let key = checked.open_candidates(
                    &refs,
                    id,
                    &self.cursor,
                    verification.authors.live.rosters,
                    permission.0,
                    verification.now,
                    verification.sink,
                    crypto,
                )?;
                self.account
                    .lineage
                    .lock()
                    .map_err(|_| CoreError::MigrationRejected)?
                    .record_nested_edge(id, bytes)?;
                key
            };
            self.cursor = old_key;
            self.visited.push(parent);
            self.group_edges = 0;
            self.epoch = Some(old.clone());
        }
        into.insert(self.cursor.clone());
        Ok(if self.cursor() == self.target {
            LineageStep::Done
        } else {
            LineageStep::More
        })
    }
}

/// The publisher retains this signed batch until its archive and optional bridge
/// are both durable. Retries upload the same bytes under the same addresses.
pub struct MigrationPublication {
    successor: SpaceId,
    account: crate::AccountId,
    archive: ArchiveEntry,
    bridge: Option<HistoryBridge>,
}
/// The platform stores each signed object at its stable address. An error can
/// be retried from the beginning with the same publication.
pub trait MigrationHistorySink {
    fn put_archive(
        &mut self,
        account: crate::AccountId,
        entry: &ArchiveEntry,
    ) -> Result<(), CoreError>;
    fn put_bridge(
        &mut self,
        successor: SpaceId,
        signer: crate::DeviceId,
        bridge: &HistoryBridge,
    ) -> Result<(), CoreError>;
}

impl MigrationPublication {
    pub fn publish_migration_history(
        &self,
        sink: &mut impl MigrationHistorySink,
    ) -> Result<(), CoreError> {
        sink.put_archive(self.account, &self.archive)?;
        if let Some(bridge) = &self.bridge {
            sink.put_bridge(self.successor, self.archive.author.device, bridge)?;
        }
        Ok(())
    }

    pub fn successor(&self) -> SpaceId {
        self.successor
    }
    pub fn account(&self) -> crate::AccountId {
        self.account
    }
    pub fn archive(&self) -> &ArchiveEntry {
        &self.archive
    }
    pub fn bridge(&self) -> Option<&HistoryBridge> {
        self.bridge.as_ref()
    }
}

impl Account {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_migration_publication(
        &self,
        old: &Space,
        successor: &Space,
        first: &BridgeEpoch,
        device: &Device,
        repair: bool,
        permission: &BridgePermission<'_>,
        authors: &mut impl AuthorDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
        p: &impl OpenMlsProvider,
    ) -> Result<MigrationPublication, CoreError> {
        crate::migration::current(p, successor.mls_group())?;
        let id = successor.id();
        let owner = self.author_ref();
        if (device.id, device.account, device.public_key())
            != (owner.device, owner.account, self.local_signature_key())
        {
            return Err(CoreError::AuthorUnknown);
        }
        Space::check_local_member(
            successor.mls_group(),
            owner.account,
            owner.device,
            device.public_key(),
        )?;
        let old_key = old
            .current_history_key()
            .ok_or(CoreError::HistoryGap { epoch: old.epoch() })?;
        let context = self.historical_context(old.id())?;
        let ext = successor
            .mls_group()
            .extensions()
            .unknown(LINEAGE)
            .ok_or(CoreError::MigrationRejected)?;
        if self
            .lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?
            .successor(old.id())
            != Some(id)
            || !context.matches_retirement(&ext.0)
            || first.position() != (id, 1)
            || (!repair && successor.epoch() != 1)
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        let old_epoch = BridgeEpoch::from_space(old)?;
        let f = context.lineage()?.fields;
        if old_key.epoch != f.old_last_epoch
            || old.epoch_authenticator() != f.old_epoch_authenticator
            || !super::bridge::signed::commitments_equal(
                &super::bridge::old_key_commitment(old_key, p.crypto())?,
                &f.old_key_commitment,
            )?
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let bridge = if successor.rule().history_for_new_people == HistoryAccess::Allow {
            let new = successor
                .history()
                .get(id, 1)
                .ok_or(CoreError::HistoryGap { epoch: 1 })?;
            Some(
                CheckedLineage::from_successor(&old_epoch, first, successor.mls_group())?.seal(
                    if repair {
                        Publication::Repair
                    } else {
                        Publication::Initial
                    },
                    new,
                    old_key,
                    owner,
                    device.signer(),
                    authors,
                    permission.0,
                    now,
                    sink,
                    p,
                )?,
            )
        } else {
            None
        };
        let info = old.export_group_info(p, device)?;
        let archive = self.seal_archive(p, old_key, &info)?;
        Ok(MigrationPublication {
            successor: id,
            account: owner.account,
            archive,
            bridge,
        })
    }
}

/// Side objects live under the authenticated successor. A missing page is retryable.
pub trait LineageProofBlobs {
    fn author_page(&mut self, successor: SpaceId, page: u64) -> Option<Vec<u8>>;
    fn ordinary_proof(&mut self, successor: SpaceId, hash: [u8; 32]) -> Option<Vec<u8>>;
}

impl Account {
    fn proof_successor(&self, predecessor: SpaceId) -> Result<SpaceId, CoreError> {
        self.lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?
            .successor(predecessor)
            .ok_or(CoreError::MigrationRejected)
    }

    pub fn fetch_historical_authors<'s>(
        &self,
        predecessor: SpaceId,
        source: &mut impl LineageProofBlobs,
        scratch: &'s mut [u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<super::author_table::VerifiedAuthorTable<'s>, CoreError> {
        let context = self.historical_context(predecessor)?;
        let successor = self.proof_successor(predecessor)?;
        let mut pages = (0..)
            .map_while(|index| source.author_page(successor, index))
            .peekable();
        if pages.peek().is_none() {
            return Err(CoreError::AuthorUnknown);
        }
        super::author_table::verify_author_table(pages, &context.lineage()?, scratch, crypto)
    }

    pub fn fetch_lineage_inclusion(
        &self,
        predecessor: SpaceId,
        hash: [u8; 32],
        source: &mut impl LineageProofBlobs,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<crate::frontier::AccumulatorProof, CoreError> {
        let context = self.historical_context(predecessor)?;
        let lineage = context.lineage()?;
        let bytes = source
            .ordinary_proof(self.proof_successor(predecessor)?, hash)
            .ok_or(CoreError::AuthorNotCovered)?;
        let proof = crate::decode_exact(&bytes)?;
        crate::frontier::verify(
            &hash,
            lineage.fields.lineage_root,
            lineage.fields.lineage_count,
            &proof,
            crypto,
        )?;
        Ok(proof)
    }
}
