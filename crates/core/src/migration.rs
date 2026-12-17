//! Native ReInit. Each admission hook runs inside the MLS storage transaction.
//! The account and space layers supply their own policy before suspension and adoption.

mod admission;
use crate::history::lineage_index::LineageSeals;
use crate::store::lineage::Membership;
use crate::trial::{AccountReceiveStorage, ReceiveProvider};
use crate::{limits, wire, CoreError, SpaceId};
use admission::{authorize, bind_seals};
pub(crate) use admission::{
    check_unreserved, FrozenLineage, MigrateAuthority, MigrationHistory, Suspension,
};
use openmls::prelude::*;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::sync::Arc;
use tls_codec::Serialize;

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("native ReInit operation failed")
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    limits::wire(value.tls_serialized_len())?;
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn transaction<P: OpenMlsProvider, T>(
    p: &P,
    f: impl FnOnce(
        &ReceiveProvider<
            '_,
            P,
            <P::StorageProvider as AccountReceiveStorage<P>>::TransactionStorage<'_>,
        >,
    ) -> Result<T, CoreError>,
) -> Result<T, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    p.storage().with_account_transaction(p, |storage| {
        f(&ReceiveProvider {
            provider: p,
            storage,
        })
    })
}

// Reload under the transaction lock. A stale owner must not publish a transition
// from a different epoch, leaf or branch of this group.
fn current(p: &impl OpenMlsProvider, old: &MlsGroup) -> Result<MlsGroup, CoreError> {
    let group = MlsGroup::load(p.storage(), old.group_id())
        .map_err(mls)?
        .ok_or(CoreError::MigrationRejected)?;
    if !group.is_active()
        || group.epoch() != old.epoch()
        || group.own_leaf_index() != old.own_leaf_index()
        || group.epoch_authenticator().as_slice() != old.epoch_authenticator().as_slice()
    {
        return Err(CoreError::MigrationRejected);
    }
    Ok(group)
}

fn available(p: &impl OpenMlsProvider, target: &GroupId) -> Result<(), CoreError> {
    SpaceId::from_group_id(target)?;
    if MlsGroup::load(p.storage(), target).map_err(mls)?.is_some() {
        return Err(CoreError::SuccessorForkDetected);
    }
    Ok(())
}

fn check_inline_proposal<'a>(
    mut proposals: impl Iterator<Item = &'a QueuedProposal>,
    committer: LeafNodeIndex,
) -> Result<(), CoreError> {
    let entry = proposals.next().ok_or(CoreError::MigrationRejected)?;
    if proposals.next().is_some()
        || entry.proposal_or_ref_type() != ProposalOrRefType::Proposal
        || entry.sender() != &Sender::Member(committer)
    {
        return Err(CoreError::MigrationRejected);
    }
    Ok(())
}

// The space layer alone carries the authenticated history-rule extension.
// Account migration supplies its separate admission guard.
fn check_space_lineage(
    old: &MlsGroup,
    proposal: &ReInitProposal,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    use crate::history::{
        bridge::{old_key_commitment, Lineage},
        HistoryKey,
    };
    use crate::space::{SpaceRule, LINEAGE, RULE};
    if old.extensions().unknown(RULE).is_none() {
        return Ok(());
    }
    let mismatch = CoreError::SuccessorForkDetected;
    let id = SpaceId::from_group_id(old.group_id())?;
    let target = SpaceId::from_group_id(proposal.group_id())?;
    let next = proposal.extensions();
    SpaceRule::read(old.extensions(), id)?;
    SpaceRule::read(next, target).map_err(|_| mismatch.clone())?;
    // Retain each authenticated policy extension byte-for-byte. The strict
    // SpaceRule parser rejects any unsupported type in the negotiated set.
    for ext in old.extensions().iter() {
        if ext.extension_type() != ExtensionType::RequiredCapabilities
            && ext.extension_type() != ExtensionType::Unknown(LINEAGE)
            && !next.iter().any(|value| value == ext)
        {
            return Err(mismatch);
        }
    }
    let body = next.unknown(LINEAGE).ok_or(mismatch.clone())?;
    let record = Lineage::decode_for(&body.0, Some(target)).map_err(|_| mismatch.clone())?;
    let f = &record.fields;
    if f.old_space != id
        || f.old_last_epoch != old.epoch().as_u64()
        || f.old_protocol_version != crate::PROTOCOL_VERSION
        || f.old_suite != u16::from(old.ciphersuite())
        || old.ciphersuite() != crate::GOTTHARD_SUITE
        || f.old_epoch_authenticator.as_slice() != old.epoch_authenticator().as_slice()
        || record.prev_lineage != old.extensions().unknown(LINEAGE).map(|b| b.0.as_slice())
    {
        return Err(mismatch);
    }
    // The authenticated predecessor suite above selects the pinned hash used by
    // old_key_commitment. The proposal's successor suite cannot select it.
    let history = HistoryKey::current(old, id, crypto)?;
    if old_key_commitment(&history, crypto)? != f.old_key_commitment {
        return Err(mismatch);
    }
    limits::group_leaves(old.members().take(crate::MAX_GROUP_LEAVES + 1).count())?;
    if !old.export_ratchet_tree().leaves().all(supports_lineage) {
        return Err(CoreError::MigrationRejected);
    }
    Ok(())
}

/// Called by the space admission hook with local evidence for this predecessor.
/// An authenticated difference in the migrator's inventory is advisory only.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "used by space migration admission")
)]
pub(crate) fn advise_local_claims(
    proposal: &ReInitProposal,
    local: &crate::history::lineage_index::LineageSeals,
    author_table_hash: [u8; 32],
    sink: &mut dyn crate::SecurityEventSink,
) -> Result<(), CoreError> {
    let body = proposal
        .extensions()
        .unknown(crate::space::LINEAGE)
        .ok_or(CoreError::SuccessorForkDetected)?;
    let record = crate::history::bridge::Lineage::decode_exact(&body.0)?;
    let f = record.fields;
    if (f.old_space, f.old_last_epoch) != (local.space(), local.cutoff()) {
        return Err(CoreError::AuthoredIndexMismatch);
    }
    if f.lineage_root != local.ordinary().root()
        || f.lineage_count != local.ordinary().count()
        || f.held_root != local.held().root()
        || f.author_table_hash != author_table_hash
    {
        sink.emit(crate::SecurityEvent::LineageMismatch {
            space: local.space(),
            epoch: local.cutoff(),
        });
    }
    Ok(())
}

fn supports_lineage(leaf: &LeafNode) -> bool {
    leaf.capabilities()
        .extensions()
        .contains(&ExtensionType::Unknown(crate::space::LINEAGE))
}

fn check<'a>(
    p: &impl OpenMlsProvider,
    old: &MlsGroup,
    staged: &'a StagedCommit,
    sender: &Member,
) -> Result<&'a ReInitProposal, CoreError> {
    let proposal = staged
        .reinit_proposal()
        .ok_or(CoreError::MigrationRejected)?;
    check_inline_proposal(staged.queued_proposals(), sender.index)?;
    if proposal.version() != ProtocolVersion::Mls10 {
        return Err(CoreError::MigrationRejected);
    }
    crate::check_suite(proposal.ciphersuite())?;
    available(p, proposal.group_id())?;
    wire::check_staged_commit_tree(staged, old, p.crypto())?;
    check_space_lineage(old, proposal, p.crypto())?;
    Ok(proposal)
}

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "private integration point for the history bridge")
)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage<P: OpenMlsProvider>(
    p: &P,
    authority: &dyn MigrateAuthority,
    history: MigrationHistory<'_>,
    old: &mut MlsGroup,
    device: &crate::device::Device,
    target: GroupId,
    suite: Ciphersuite,
    mut ext: Extensions<GroupContext>,
    admit: impl FnOnce(&MlsGroup, &Member, &ReInitProposal) -> Result<(), CoreError>,
) -> Result<Vec<u8>, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    let (next, wire, proposal, seals) = transaction(p, |tx| {
        let mut g = current(tx, old)?;
        if g.pending_commit().is_some() || g.pending_proposals().next().is_some() {
            return Err(CoreError::MigrationRejected);
        }
        crate::check_suite(suite)?;
        available(tx, &target)?;
        history.check_target(&target)?;
        let sender = g
            .member_at(g.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        if sender.credential != device.credential_with_key().credential
            || sender.signature_key != device.public_key()
        {
            return Err(CoreError::MigrationRejected);
        }
        authorize(authority, &g, &sender)?;
        let seals = history.freeze(&g, tx.crypto())?;
        if let Some(seals) = &seals {
            bind_seals(&mut ext, seals)?;
        }
        let proposal = ReInitProposal::new(target, ProtocolVersion::Mls10, suite, ext);
        let bundle = g
            .commit_builder()
            .add_proposal(Proposal::re_init(proposal.clone()))
            .load_psks(tx.storage())
            .map_err(mls)?
            .build(tx.rand(), tx.crypto(), device.signer(), |_| true)
            .map_err(mls)?
            .stage_commit(tx)
            .map_err(mls)?;
        let staged_proposal = check(
            tx,
            &g,
            g.pending_commit().ok_or(CoreError::MigrationRejected)?,
            &sender,
        )?;
        admit(&g, &sender, staged_proposal)?;
        let wire = encode(&bundle.into_commit())?;
        if wire::protocol(&wire)?.wire_format() != WireFormat::PrivateMessage {
            return Err(CoreError::MigrationRejected);
        }
        Ok((g, wire, proposal, seals))
    })?;
    history.install(proposal, seals, None);
    *old = next;
    Ok(wire)
}

pub(crate) type SharedTable = Arc<std::sync::Mutex<crate::store::lineage::LineageTable>>;

struct BindingWrite<'a> {
    guard: std::sync::MutexGuard<'a, crate::store::lineage::LineageTable>,
    next: crate::store::lineage::LineageTable,
}

impl BindingWrite<'_> {
    fn publish(write: Option<Self>) {
        if let Some(mut write) = write {
            *write.guard = write.next;
        }
    }
}

/// The resumption PSK remains in the suspended group's MLS storage.
pub(crate) struct Pending {
    table: Option<(SharedTable, Membership)>,
    local_seals: Option<Arc<LineageSeals>>,
    proposal: ReInitProposal,
    predecessor: GroupId,
    last_epoch: u64,
    last_authenticator: Vec<u8>,
    suspended_authenticator: [u8; 32],
    committer: Member,
    own: LeafNodeIndex,
    // Account migration also uses this handle before it has space bindings.
    accepted_welcome: Option<Vec<u8>>,
}

impl Pending {
    // Lock after application admission. `LocalTable` states the lock order.
    // Return the locked candidate so a backend commit failure drops it intact.
    fn prepare_binding(
        &self,
        group: &MlsGroup,
        digest: Option<&[u8]>,
    ) -> Result<Option<BindingWrite<'_>>, CoreError> {
        let Some((table, replaced)) = &self.table else {
            return Ok(None);
        };
        let guard = table.lock().map_err(mls)?;
        let mut next = guard.clone();
        next.record_successor(group, *replaced)?;
        if let Some(digest) = digest {
            next.accepted_welcomes.insert(
                SpaceId::from_group_id(&self.predecessor)?,
                digest.try_into().map_err(mls)?,
            );
        }
        Ok(Some(BindingWrite { guard, next }))
    }

    /// Authenticated inputs needed to persist the predecessor edge in section 8.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "private integration point for the history bridge")
    )]
    pub(crate) fn predecessor_binding(&self) -> (&GroupId, u64, &[u8], &ReInitProposal) {
        (
            &self.predecessor,
            self.last_epoch,
            &self.last_authenticator,
            &self.proposal,
        )
    }

    fn capture(
        old: &MlsGroup,
        committer: Member,
        proposal: ReInitProposal,
        local_seals: Option<Arc<LineageSeals>>,
        table: Option<(SharedTable, Membership)>,
    ) -> Self {
        Self {
            table,
            local_seals,
            proposal,
            predecessor: old.group_id().clone(),
            last_epoch: old.epoch().as_u64(),
            last_authenticator: old.epoch_authenticator().as_slice().to_vec(),
            suspended_authenticator: [0; 32],
            committer,
            own: old.own_leaf_index(),
            accepted_welcome: None,
        }
    }
    fn finish(mut self, g: MlsGroup) -> Result<(Self, MlsGroup), CoreError> {
        if g.is_active() || self.last_epoch.checked_add(1) != Some(g.epoch().as_u64()) {
            return Err(CoreError::MigrationRejected);
        }
        self.suspended_authenticator =
            g.epoch_authenticator().as_slice().try_into().map_err(mls)?;
        Ok((self, g))
    }
    fn suspension(&self) -> Suspension {
        Suspension {
            authenticator: self.suspended_authenticator,
            committer: self.committer.index,
        }
    }

    /// Reattach to the exact authenticated commit after importing the sealed generation.
    #[cfg_attr(not(test), allow(dead_code, reason = "platform migration integration"))]
    pub(crate) fn from_suspended(
        account: &crate::account::Account,
        group: &MlsGroup,
    ) -> Result<Self, CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        let (own, frozen) = account
            .frozen_lineages
            .iter()
            .find(|(_, frozen)| frozen.matches_suspension(group))
            .ok_or(CoreError::MigrationRejected)?;
        let stamp = frozen.suspension.ok_or(CoreError::MigrationRejected)?;
        if account.lineage.lock().map_err(mls)?.successor(id).is_some() {
            return Err(CoreError::MigrationRejected);
        }
        let committer = group
            .member_at(stamp.committer)
            .ok_or(CoreError::NotInRoster)?;
        Ok(Self {
            table: Some((account.lineage.clone(), own.1)),
            local_seals: Some(frozen.seals.clone()),
            proposal: frozen.proposal.clone(),
            predecessor: group.group_id().clone(),
            last_epoch: frozen.seals.cutoff(),
            last_authenticator: frozen.old_authenticator.clone(),
            suspended_authenticator: stamp.authenticator,
            committer,
            own: group.own_leaf_index(),
            accepted_welcome: None,
        })
    }

    fn check_successor(&self, group: &MlsGroup) -> Result<(), CoreError> {
        self.check_parameters(
            group.group_id(),
            group.epoch(),
            group.ciphersuite(),
            group.extensions(),
        )
    }

    fn check_parameters(
        &self,
        id: &GroupId,
        epoch: GroupEpoch,
        suite: Ciphersuite,
        extensions: &Extensions<GroupContext>,
    ) -> Result<(), CoreError> {
        if epoch.as_u64() != 1
            || extensions != self.proposal.extensions()
            || id != self.proposal.group_id()
            || suite != self.proposal.ciphersuite()
        {
            return Err(
                if self
                    .proposal
                    .extensions()
                    .unknown(crate::space::LINEAGE)
                    .is_some()
                {
                    CoreError::SuccessorForkDetected
                } else {
                    CoreError::MigrationRejected
                },
            );
        }
        Ok(())
    }

    fn suspended(&self, p: &impl OpenMlsProvider) -> Result<MlsGroup, CoreError> {
        let g = MlsGroup::load(p.storage(), &self.predecessor)
            .map_err(mls)?
            .ok_or(CoreError::MigrationRejected)?;
        if g.is_active()
            || g.own_leaf_index() != self.own
            || g.epoch_authenticator().as_slice() != self.suspended_authenticator.as_slice()
            || self.last_epoch.checked_add(1) != Some(g.epoch().as_u64())
        {
            return Err(CoreError::MigrationRejected);
        }
        available(p, self.proposal.group_id())?;
        Ok(g)
    }
}

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "private integration point for the history bridge")
)]
pub(crate) fn confirm<P: OpenMlsProvider>(
    p: &P,
    authority: &dyn MigrateAuthority,
    history: MigrationHistory<'_>,
    old: &mut MlsGroup,
    admit: impl FnOnce(&MlsGroup, &Member, &ReInitProposal) -> Result<(), CoreError>,
) -> Result<Pending, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    let (pending, next) = transaction(p, |tx| {
        let mut g = current(tx, old)?;
        let sender = g
            .member_at(g.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        authorize(authority, &g, &sender)?;
        let staged = g.pending_commit().ok_or(CoreError::MigrationRejected)?;
        // Confirm exactly the pending commit held by the caller, even if another
        // handle cleared and replaced it at the same predecessor epoch.
        if old.pending_commit().map(|s| s.group_context()) != Some(staged.group_context()) {
            return Err(CoreError::MigrationRejected);
        }
        let proposal = check(tx, &g, staged, &sender)?.clone();
        history.check_target(proposal.group_id())?;
        let seals = history.confirmed(&g, &proposal)?;
        admit(&g, &sender, &proposal)?;
        let pending = Pending::capture(&g, sender, proposal, seals, history.table());
        g.merge_pending_commit(tx).map_err(mls)?;
        pending.finish(g)
    })?;
    history.install(
        pending.proposal.clone(),
        pending.local_seals.clone(),
        Some(pending.suspension()),
    );
    *old = next;
    Ok(pending)
}

fn receive_error<E>(error: ProcessMessageError<E>) -> CoreError {
    match error {
        ProcessMessageError::InvalidCommit(StageCommitError::ProposalValidationError(
            ProposalValidationError::ReInitProposalNotAlone,
        )) => CoreError::MigrationRejected,
        other => mls(other),
    }
}

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "private integration point for the history bridge")
)]
pub(crate) fn receive<P: OpenMlsProvider>(
    p: &P,
    authority: &dyn MigrateAuthority,
    history: MigrationHistory<'_>,
    old: &mut MlsGroup,
    bytes: &[u8],
    admit: impl FnOnce(
        &MlsGroup,
        &Member,
        &ReInitProposal,
        Option<&LineageSeals>,
    ) -> Result<(), CoreError>,
) -> Result<Pending, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    let msg = wire::protocol(bytes)?
        .try_into_protocol_message()
        .map_err(mls)?;
    if msg.wire_format() != WireFormat::PrivateMessage
        || msg.group_id() != old.group_id()
        || msg.epoch() != old.epoch()
    {
        return Err(CoreError::MigrationRejected);
    }
    let (pending, next) = transaction(p, |tx| {
        let mut g = current(tx, old)?;
        if let Some(staged) = g.pending_commit() {
            // A space must hold the matching frozen inventory. An account group has
            // none, so its own prepared commit simply loses to the winning one.
            match staged.reinit_proposal() {
                Some(local) => drop(history.confirmed(&g, local)?),
                None if history.is_account() => {}
                None => return Err(CoreError::MigrationRejected),
            }
            g.clear_pending_commit(tx.storage()).map_err(mls)?;
        }
        // MLS authenticates the committer before the authority lookup. A denial
        // rolls back this in-memory staging and its storage transaction.
        let msg = g.process_message(tx, msg).map_err(receive_error)?;
        let Sender::Member(index) = *msg.sender() else {
            return Err(CoreError::MigrationRejected);
        };
        let sender = g.member_at(index).ok_or(CoreError::NotInRoster)?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = msg.into_content() else {
            return Err(CoreError::MigrationRejected);
        };
        authorize(authority, &g, &sender)?;
        let proposal = check(tx, &g, &staged, &sender)?.clone();
        history.check_target(proposal.group_id())?;
        let seals = history.receiver_seals(&g, tx.crypto())?;
        admit(&g, &sender, &proposal, seals.as_deref())?;
        let pending = Pending::capture(&g, sender, proposal, seals, history.table());
        g.merge_staged_commit(tx, *staged).map_err(mls)?;
        pending.finish(g)
    })?;
    history.install(
        pending.proposal.clone(),
        pending.local_seals.clone(),
        Some(pending.suspension()),
    );
    *old = next;
    Ok(pending)
}

impl Pending {
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "private integration point for the history bridge")
    )]
    pub(crate) fn build<P: OpenMlsProvider>(
        &self,
        p: &P,
        device: &crate::device::Device,
        kps: Vec<KeyPackage>,
        admit: impl FnOnce(&MlsGroup) -> Result<(), CoreError>,
    ) -> Result<(MlsGroup, Option<Vec<u8>>), CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        if self.own != self.committer.index
            || device.credential_with_key().credential != self.committer.credential
            || device.public_key() != self.committer.signature_key
        {
            return Err(CoreError::MigrationRejected);
        }
        limits::group_leaves(kps.len().checked_add(1).ok_or(CoreError::Codec)?)?;
        let (result, binding) = transaction(p, |tx| {
            let old = self.suspended(tx)?;
            // OpenMLS checks credential multisets on the recipient side. Bind
            // each signature key as well, including before the creator adopts.
            let mut expected: Vec<_> = old
                .members()
                .filter(|m| m.index != self.own)
                .map(|m| (m.credential.serialized_content().to_vec(), m.signature_key))
                .collect();
            let mut offered = Vec::with_capacity(kps.len());
            for kp in &kps {
                crate::account::check_package(kp)?;
                let leaf = kp.leaf_node();
                if self
                    .proposal
                    .extensions()
                    .unknown(crate::space::LINEAGE)
                    .is_some()
                    && !supports_lineage(leaf)
                {
                    return Err(CoreError::MigrationRejected);
                }
                crate::device::identity_of(leaf.credential())?;
                offered.push((
                    leaf.credential().serialized_content().to_vec(),
                    leaf.signature_key().as_slice().to_vec(),
                ));
            }
            expected.sort_unstable();
            offered.sort_unstable();
            if offered != expected {
                return Err(CoreError::MigrationRejected);
            }
            let info = old
                .reinit_info(self.proposal.clone())
                .ok_or(CoreError::MigrationRejected)?;
            let (mut new, bundle) = MlsGroup::builder()
                .with_capabilities(crate::space::capabilities())
                .with_wire_format_policy(old.configuration().wire_format_policy())
                .use_ratchet_tree_extension(true)
                .reinit(info)
                .build_reinit(tx, device.signer(), device.credential_with_key(), kps)
                .map_err(mls)?;
            let wire = bundle.into_welcome_msg().as_ref().map(encode).transpose()?;
            new.merge_pending_commit(tx).map_err(mls)?;
            self.check_successor(&new)?;
            admit(&new)?;
            let binding = self.prepare_binding(&new, None)?;
            Ok(((new, wire), binding))
        })?;
        BindingWrite::publish(binding);
        Ok(result)
    }

    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "private integration point for the history bridge")
    )]
    pub(crate) fn resume<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        admit: impl FnOnce(&StagedWelcome) -> Result<(), CoreError>,
    ) -> Result<Option<MlsGroup>, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        if self.own == self.committer.index {
            return Err(CoreError::MigrationRejected);
        }
        limits::wire(bytes.len())?;
        let digest = p
            .crypto()
            .hash(crate::GOTTHARD_SUITE.hash_algorithm(), bytes)
            .map_err(mls)?;
        if let Some(accepted) = &self.accepted_welcome {
            return if accepted == &digest {
                Ok(None)
            } else {
                Err(CoreError::SuccessorForkDetected)
            };
        }
        let welcome = wire::decode_welcome(bytes, crate::MAX_GROUP_LEAVES)?;
        let (group, binding) = transaction(p, |tx| {
            let old = self.suspended(tx)?;
            let info = old
                .reinit_info(self.proposal.clone())
                .ok_or(CoreError::MigrationRejected)?;
            let builder = StagedWelcome::build_from_reinit(tx, old.configuration(), welcome, info)
                .map_err(|error| match error {
                    WelcomeError::ReInitPredecessorMismatch => CoreError::MigrationRejected,
                    other => mls(other),
                })?;
            let tree = builder
                .processed_welcome()
                .unverified_group_info()
                .extensions()
                .ratchet_tree()
                .ok_or(CoreError::Codec)?
                .ratchet_tree();
            wire::check_ratchet_tree(tree, crate::MAX_GROUP_LEAVES, "migration Welcome leaves")?;
            let staged = builder.build().map_err(mls)?;
            let sender = staged.welcome_sender().map_err(mls)?;
            if sender.credential() != &self.committer.credential
                || sender.signature_key().as_slice() != self.committer.signature_key
            {
                return Err(CoreError::MigrationRejected);
            }
            let keys = |m: Member| (m.credential.serialized_content().to_vec(), m.signature_key);
            let mut expected: Vec<_> = old.members().map(keys).collect();
            let mut actual: Vec<_> = staged.members().map(keys).collect();
            expected.sort_unstable();
            actual.sort_unstable();
            if expected != actual {
                return Err(CoreError::MigrationRejected);
            }
            let ctx = staged.group_context();
            if ctx.protocol_version() != self.proposal.version() {
                return Err(CoreError::MigrationRejected);
            }
            self.check_parameters(
                ctx.group_id(),
                ctx.epoch(),
                ctx.ciphersuite(),
                ctx.extensions(),
            )?;
            admit(&staged)?;
            let new = staged.into_group(tx).map_err(mls)?;
            self.check_successor(&new)?;
            let binding = self.prepare_binding(&new, Some(&digest))?;
            Ok((new, binding))
        })?;
        BindingWrite::publish(binding);
        self.accepted_welcome = Some(digest);
        Ok(Some(group))
    }
}

#[cfg(test)]
mod tests;
