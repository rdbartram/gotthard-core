//! Admission inputs live only in the process that observed the predecessor.
use super::*;
use crate::account::Account;
use crate::history::bridge::Lineage;
use crate::history::lineage_index::LineageSeals;
use crate::space::{Space, LINEAGE, RULE};
use std::sync::Arc;

/// Permissions supplies the implementation from the authenticated predecessor policy.
/// An actor without `space.migrate` is refused with `PermissionDenied(MissingCapability)`.
pub(crate) trait MigrateAuthority {
    fn may_migrate(&self, space: SpaceId, actor: &Member, epoch: u64) -> Result<(), CoreError>;
}

pub(super) fn authorize(
    authority: &dyn MigrateAuthority,
    group: &MlsGroup,
    actor: &Member,
) -> Result<(), CoreError> {
    authority.may_migrate(
        SpaceId::from_group_id(group.group_id())?,
        actor,
        group.epoch().as_u64(),
    )
}

/// Only the exact local staged proposal may consume this frozen inventory.
#[derive(Clone)]
pub(crate) struct FrozenLineage {
    pub(crate) suspension: Option<Suspension>,
    pub(crate) proposal: ReInitProposal,
    pub(crate) old_authenticator: Vec<u8>,
    pub(crate) seals: Arc<LineageSeals>,
}

/// Identity of the commit that actually suspended this parent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Suspension {
    pub(crate) committer: LeafNodeIndex,
    pub(crate) authenticator: [u8; 32],
}

impl FrozenLineage {
    pub(crate) fn matches_suspension(&self, group: &MlsGroup) -> bool {
        !group.is_active()
            && self.seals.space().0.as_slice() == group.group_id().as_slice()
            && self.seals.cutoff().checked_add(1) == Some(group.epoch().as_u64())
            && self
                .suspension
                .is_some_and(|s| group.epoch_authenticator().as_slice() == s.authenticator)
    }
}

pub(crate) struct MigrationHistory<'a>(Option<SpaceSource<'a>>);

struct SpaceSource<'a> {
    account: &'a mut Account,
    source: &'a Space,
    space: SpaceId,
    epoch: u64,
    authenticator: Vec<u8>,
    floor: u64,
}

impl<'a> MigrationHistory<'a> {
    // Remove the two constructor dead-code allowances when the platform calls them.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "account migration admission integration")
    )]
    pub(crate) fn account() -> Self {
        Self(None)
    }

    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "space migration admission integration")
    )]
    pub(crate) fn space(account: &'a mut Account, space: &'a Space) -> Result<Self, CoreError> {
        let floor = account.lineage_floor(space)?;
        Ok(Self(Some(SpaceSource {
            source: space,
            account,
            space: space.id(),
            epoch: space.epoch(),
            authenticator: space.epoch_authenticator().to_vec(),
            floor,
        })))
    }

    pub(super) fn is_account(&self) -> bool {
        self.0.is_none()
    }

    pub(super) fn table(&self) -> Option<(super::SharedTable, Membership)> {
        let source = self.0.as_ref()?;
        Some((source.account.lineage.clone(), source.source.own().1))
    }

    /// An upgrade can't lead to a space this device knows or to a reserved target.
    /// Its ID would then have two origins, or one Welcome would block the other.
    pub(super) fn check_target(&self, target: &GroupId) -> Result<(), CoreError> {
        match &self.0 {
            Some(source) => {
                let id = SpaceId::from_group_id(target)?;
                let table = source.account.lineage.lock().map_err(mls)?;
                table.check_unknown(id)?;
                if table.reserved(id) {
                    return Err(CoreError::SuccessorForkDetected);
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn source(&self, old: &MlsGroup) -> Result<Option<&SpaceSource<'_>>, CoreError> {
        let is_space = old.extensions().unknown(RULE).is_some();
        let Some(source) = &self.0 else {
            return if is_space {
                Err(CoreError::AuthoredIndexMismatch)
            } else {
                Ok(None)
            };
        };
        if !is_space
            || source.space != SpaceId::from_group_id(old.group_id())?
            || source.epoch != old.epoch().as_u64()
            || source.authenticator != old.epoch_authenticator().as_slice()
        {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        let owner = source.account.author_ref();
        Space::check_local_member(
            old,
            owner.account,
            owner.device,
            source.account.local_signature_key(),
        )?;
        Ok(Some(source))
    }

    pub(super) fn freeze(
        &self,
        old: &MlsGroup,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<Arc<LineageSeals>>, CoreError> {
        self.source(old)?
            .map(|s| {
                s.account
                    .build_lineage_at(s.source, s.floor, s.epoch, crypto)
                    .map(Arc::new)
            })
            .transpose()
    }

    /// An authenticated competing ReInit uses the original local partitions.
    /// The winner is installed only after its MLS transaction commits.
    pub(super) fn receiver_seals(
        &self,
        old: &MlsGroup,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Option<Arc<LineageSeals>>, CoreError> {
        if let Some(source) = self.source(old)? {
            if let Some(record) = source.account.prepared(source.source) {
                if record.old_authenticator != source.authenticator
                    || record.seals.cutoff() != source.epoch
                {
                    return Err(CoreError::SuccessorForkDetected);
                }
                return Ok(Some(record.seals.clone()));
            }
        }
        self.freeze(old, crypto)
    }

    pub(super) fn confirmed(
        &self,
        old: &MlsGroup,
        proposal: &ReInitProposal,
    ) -> Result<Option<Arc<LineageSeals>>, CoreError> {
        self.source(old)?
            .map(|s| {
                let frozen = s
                    .account
                    .prepared(s.source)
                    .ok_or(CoreError::AuthoredIndexMismatch)?;
                if &frozen.proposal != proposal || frozen.old_authenticator != s.authenticator {
                    return Err(CoreError::SuccessorForkDetected);
                }
                Ok(Arc::clone(&frozen.seals))
            })
            .transpose()
    }

    // Called only after MLS storage has committed. Exclusive account access spans
    // the transaction, so failed admissions can retry and concurrent builds cannot race.
    pub(super) fn install(
        self,
        proposal: ReInitProposal,
        seals: Option<Arc<LineageSeals>>,
        suspension: Option<Suspension>,
    ) {
        if let (Some(s), Some(seals)) = (self.0, seals) {
            let record = FrozenLineage {
                suspension,
                proposal,
                old_authenticator: s.authenticator,
                seals,
            };
            s.source.watch_transition(&record);
            // Only an accepted ReInit fixes the target. A staged one can still lose.
            if let (true, Ok(target)) = (
                record.suspension.is_some(),
                SpaceId::from_group_id(record.proposal.group_id()),
            ) {
                let mut table = s.account.lineage.lock().unwrap_or_else(|p| p.into_inner());
                table.reserve_target(target, s.source.own());
            }
            s.account.frozen_lineages.insert(s.source.own(), record);
        }
    }
}

/// A reserved target belongs to an accepted upgrade, so it is never free for another.
pub(crate) fn check_unreserved(
    table: &super::SharedTable,
    proposal: &ReInitProposal,
) -> Result<(), CoreError> {
    let target = SpaceId::from_group_id(proposal.group_id())?;
    if table.lock().map_err(mls)?.reserved(target) {
        return Err(CoreError::SuccessorForkDetected);
    }
    Ok(())
}

pub(super) fn bind_seals(
    ext: &mut Extensions<GroupContext>,
    seals: &LineageSeals,
) -> Result<(), CoreError> {
    let body = ext
        .unknown(LINEAGE)
        .ok_or(CoreError::SuccessorForkDetected)?;
    let mut lineage =
        Lineage::decode_exact(&body.0).map_err(|_| CoreError::SuccessorForkDetected)?;
    lineage.fields.lineage_root = seals.ordinary().root();
    lineage.fields.lineage_count = seals.ordinary().count();
    lineage.fields.held_root = seals.held().root();
    let bytes = lineage.encode()?;
    ext.add_or_replace(Extension::Unknown(LINEAGE, UnknownExtension(bytes)))
        .map_err(|_| CoreError::Codec)?;
    Ok(())
}
