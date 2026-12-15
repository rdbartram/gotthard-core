//! Admission inputs live only in the process that observed the predecessor.
use super::*;
use crate::account::Account;
use crate::history::bridge::Lineage;
use crate::history::lineage_index::LineageSeals;
use crate::space::{Space, LINEAGE, RULE};
use std::sync::Arc;

/// Permissions supplies the implementation from the authenticated predecessor policy.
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
    pub(crate) proposal: ReInitProposal,
    pub(crate) old_authenticator: Vec<u8>,
    pub(crate) seals: Arc<LineageSeals>,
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
        if account
            .frozen_lineages
            .get(&space.id())
            .is_some_and(|record| space.ordinary_won(record))
        {
            account.frozen_lineages.remove(&space.id());
        }
        Ok(Self(Some(SpaceSource {
            source: space,
            account,
            space: space.id(),
            epoch: space.epoch(),
            authenticator: space.epoch_authenticator().to_vec(),
            floor,
        })))
    }

    pub(super) fn table(&self) -> Option<super::SharedTable> {
        self.0.as_ref().map(|s| s.account.lineage.clone())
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
                    .build_lineage_at(s.space, s.floor, s.epoch, crypto)
                    .map(Arc::new)
            })
            .transpose()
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
                    .frozen_lineages
                    .get(&s.space)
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
    pub(super) fn install(self, proposal: ReInitProposal, seals: Option<Arc<LineageSeals>>) {
        if let (Some(s), Some(seals)) = (self.0, seals) {
            let record = FrozenLineage {
                proposal,
                old_authenticator: s.authenticator,
                seals,
            };
            s.source.watch_transition(&record);
            s.account.frozen_lineages.insert(s.space, record);
        }
    }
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
