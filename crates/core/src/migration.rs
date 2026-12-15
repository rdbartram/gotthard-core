//! Native ReInit. Each admission hook runs inside the MLS storage transaction.
//! The account and space layers supply their own policy before suspension and adoption.

use crate::trial::{AccountReceiveStorage, ReceiveProvider};
use crate::{limits, wire, CoreError, SpaceId};
use openmls::prelude::*;
use openmls_traits::{crypto::OpenMlsCrypto, types::HashType, OpenMlsProvider};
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

fn check<'a>(
    p: &impl OpenMlsProvider,
    old: &MlsGroup,
    staged: &'a StagedCommit,
    sender: &Member,
    admit: impl FnOnce(&MlsGroup, &Member, &ReInitProposal) -> Result<(), CoreError>,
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
    admit(old, sender, proposal)?;
    Ok(proposal)
}

#[cfg_attr(
    not(test),
    allow(dead_code, reason = "private integration point for the history bridge")
)]
pub(crate) fn stage<P: OpenMlsProvider>(
    p: &P,
    old: &mut MlsGroup,
    device: &crate::device::Device,
    target: GroupId,
    suite: Ciphersuite,
    ext: Extensions<GroupContext>,
    admit: impl FnOnce(&MlsGroup, &Member, &ReInitProposal) -> Result<(), CoreError>,
) -> Result<Vec<u8>, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    let (next, wire) = transaction(p, |tx| {
        let mut g = current(tx, old)?;
        if g.pending_commit().is_some() || g.pending_proposals().next().is_some() {
            return Err(CoreError::MigrationRejected);
        }
        crate::check_suite(suite)?;
        available(tx, &target)?;
        let sender = g
            .member_at(g.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        if sender.credential != device.credential_with_key().credential
            || sender.signature_key != device.public_key()
        {
            return Err(CoreError::MigrationRejected);
        }
        let proposal = ReInitProposal::new(target, ProtocolVersion::Mls10, suite, ext);
        let bundle = g
            .commit_builder()
            .add_proposal(Proposal::re_init(proposal))
            .load_psks(tx.storage())
            .map_err(mls)?
            .build(tx.rand(), tx.crypto(), device.signer(), |_| true)
            .map_err(mls)?
            .stage_commit(tx)
            .map_err(mls)?;
        check(
            tx,
            &g,
            g.pending_commit().ok_or(CoreError::MigrationRejected)?,
            &sender,
            admit,
        )?;
        let wire = encode(&bundle.into_commit())?;
        if wire::protocol(&wire)?.wire_format() != WireFormat::PrivateMessage {
            return Err(CoreError::MigrationRejected);
        }
        Ok((g, wire))
    })?;
    *old = next;
    Ok(wire)
}

/// The handles contain the authenticated proposal and predecessor identity. The
/// resumption PSK remains in the suspended group's MLS storage.
pub(crate) struct Pending {
    proposal: ReInitProposal,
    predecessor: GroupId,
    last_epoch: u64,
    last_authenticator: Vec<u8>,
    suspended_authenticator: Vec<u8>,
    committer: Member,
    own: LeafNodeIndex,
    // T6 persists this digest with the successor binding for replay after restart.
    accepted_welcome: Option<Vec<u8>>,
}

impl Pending {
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

    fn capture(old: &MlsGroup, committer: Member, proposal: ReInitProposal) -> Self {
        Self {
            proposal,
            predecessor: old.group_id().clone(),
            last_epoch: old.epoch().as_u64(),
            last_authenticator: old.epoch_authenticator().as_slice().to_vec(),
            suspended_authenticator: Vec::new(),
            committer,
            own: old.own_leaf_index(),
            accepted_welcome: None,
        }
    }
    fn finish(mut self, g: MlsGroup) -> Result<(Self, MlsGroup), CoreError> {
        if g.is_active() || self.last_epoch.checked_add(1) != Some(g.epoch().as_u64()) {
            return Err(CoreError::MigrationRejected);
        }
        self.suspended_authenticator
            .extend_from_slice(g.epoch_authenticator().as_slice());
        Ok((self, g))
    }
    fn check_successor(&self, group: &MlsGroup) -> Result<(), CoreError> {
        if group.epoch().as_u64() != 1
            || group.extensions() != self.proposal.extensions()
            || group.group_id() != self.proposal.group_id()
            || group.ciphersuite() != self.proposal.ciphersuite()
        {
            return Err(CoreError::MigrationRejected);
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
        let staged = g.pending_commit().ok_or(CoreError::MigrationRejected)?;
        // Confirm exactly the pending commit held by the caller, even if another
        // handle cleared and replaced it at the same predecessor epoch.
        if old.pending_commit().map(|s| s.group_context()) != Some(staged.group_context()) {
            return Err(CoreError::MigrationRejected);
        }
        let proposal = check(tx, &g, staged, &sender, admit)?.clone();
        let pending = Pending::capture(&g, sender, proposal);
        g.merge_pending_commit(tx).map_err(mls)?;
        pending.finish(g)
    })?;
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
    old: &mut MlsGroup,
    bytes: &[u8],
    admit: impl FnOnce(&MlsGroup, &Member, &ReInitProposal) -> Result<(), CoreError>,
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
        if g.pending_commit().is_some() {
            return Err(CoreError::MigrationRejected);
        }
        let msg = g.process_message(tx, msg).map_err(receive_error)?;
        let Sender::Member(index) = *msg.sender() else {
            return Err(CoreError::MigrationRejected);
        };
        let sender = g.member_at(index).ok_or(CoreError::NotInRoster)?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = msg.into_content() else {
            return Err(CoreError::MigrationRejected);
        };
        let proposal = check(tx, &g, &staged, &sender, admit)?.clone();
        let pending = Pending::capture(&g, sender, proposal);
        g.merge_staged_commit(tx, *staged).map_err(mls)?;
        pending.finish(g)
    })?;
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
        transaction(p, |tx| {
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
                // T3 adds Lineage (0xF0A3) to these leaf capabilities and to the
                // required capabilities checked in the negotiated extensions.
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
            Ok((new, wire))
        })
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
        let digest = p.crypto().hash(HashType::Sha2_256, bytes).map_err(mls)?;
        if let Some(accepted) = &self.accepted_welcome {
            return if accepted == &digest {
                Ok(None)
            } else {
                Err(CoreError::SuccessorForkDetected)
            };
        }
        let welcome = wire::decode_welcome(bytes, crate::MAX_GROUP_LEAVES)?;
        let group = transaction(p, |tx| {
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
            admit(&staged)?;
            let new = staged.into_group(tx).map_err(mls)?;
            self.check_successor(&new)?;
            Ok(new)
        })?;
        self.accepted_welcome = Some(digest);
        Ok(Some(group))
    }
}

#[cfg(test)]
mod tests;
