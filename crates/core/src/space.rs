//! Shared MLS groups. The history rule (`0xF0A1`) and space permission policy (`0xF0A2`)
//! travel in the authenticated GroupContext.
use crate::freshness::Freshness;
use crate::trial::Trial;
use crate::{
    device::{identity_of, Device},
    events::{NoopSink, SecurityEvent, SecurityEventSink},
    history::{wrap, HistoryChain, HistoryKey, WrappedHistoryKey},
    limits,
    maintenance::{changes, check_update, GroupActivity},
    permissions::{
        check_policy_diff, check_policy_diff_with_hygiene, Assignment, GroupCaps,
        OwnerRemovalCause, OwnerRemovalRecord, RoleDef, SpaceCommitAad, SpacePolicy, Subject,
        ROLE_OWNER, SPACE_POLICY_EXT,
    },
    policy::{
        admit_with_context, check_add, check_archived_leaf, check_cover, check_group_info_signer,
        check_member, listed, MembershipBudget, RosterDirectory,
    },
    roster::RosterView,
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied, PermissionDenied},
    DeviceId, PermissionReason, SpaceId, TimeSample, GOTTHARD_SUITE,
};
use openmls::prelude::*;
use openmls_libcrux_crypto::Provider;
use std::collections::{BTreeMap, BTreeSet};
use tls_codec::Serialize;

pub(crate) const LINEAGE: u16 = 0xF0A3;
pub(crate) const RULE: u16 = 0xF0A1;

pub(crate) fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![GOTTHARD_SUITE])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![
            ExtensionType::Unknown(RULE),
            ExtensionType::Unknown(SPACE_POLICY_EXT),
            ExtensionType::Unknown(LINEAGE),
        ])
        .build()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HistoryAccess {
    #[default]
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SpaceRule {
    pub history_for_new_people: HistoryAccess,
}

/// Encode the exact space GroupContext extension set:
/// `RequiredCapabilities([0xF0A1, 0xF0A2])` (plus `0xF0A3` on migrated groups),
/// `0xF0A1 SpaceRule`, `0xF0A2 SpacePolicy`, and optional `0xF0A3 Lineage`.
pub(crate) fn space_extensions(
    rule: SpaceRule,
    policy: &SpacePolicy,
) -> Result<Extensions<GroupContext>, CoreError> {
    space_extensions_with_lineage(rule, policy, None)
}

pub(crate) fn space_extensions_with_lineage(
    rule: SpaceRule,
    policy: &SpacePolicy,
    lineage: Option<&UnknownExtension>,
) -> Result<Extensions<GroupContext>, CoreError> {
    policy.validate()?;
    let rule_byte = match rule.history_for_new_people {
        HistoryAccess::Allow => 1,
        HistoryAccess::Deny => 0,
    };
    let policy_bytes = encode(policy)?;
    let mut required = vec![
        ExtensionType::Unknown(RULE),
        ExtensionType::Unknown(SPACE_POLICY_EXT),
    ];
    let mut entries = vec![
        Extension::Unknown(RULE, UnknownExtension(vec![rule_byte])),
        Extension::Unknown(SPACE_POLICY_EXT, UnknownExtension(policy_bytes)),
    ];
    if let Some(body) = lineage {
        required.push(ExtensionType::Unknown(LINEAGE));
        entries.push(Extension::Unknown(LINEAGE, body.clone()));
    }
    entries.insert(
        0,
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&required, &[], &[])),
    );
    Extensions::from_vec(entries).map_err(mls)
}

/// Validate an ordinary GroupContext transition, ensuring `0xF0A3 Lineage` is immutable.
pub(crate) fn read_space_extensions_ordinary(
    old: &Extensions<GroupContext>,
    next: &Extensions<GroupContext>,
    id: SpaceId,
) -> Result<(SpaceRule, SpacePolicy), CoreError> {
    if old.unknown(LINEAGE) != next.unknown(LINEAGE) {
        return Err(CoreError::SuccessorForkDetected);
    }
    read_space_extensions(next, id)
}

/// Read and strictly validate the exact `[0xF0A1, 0xF0A2]` (plus optional `0xF0A3`)
/// GroupContext extension set. Rejects missing, malformed, or extra unknown extensions.
pub(crate) fn read_space_extensions(
    ctx: &Extensions<GroupContext>,
    id: SpaceId,
) -> Result<(SpaceRule, SpacePolicy), CoreError> {
    let lineage = ctx.unknown(LINEAGE);
    if ctx.iter().count() != 3 + usize::from(lineage.is_some()) {
        return Err(CoreError::Codec);
    }
    if let Some(body) = lineage {
        crate::history::bridge::Lineage::decode_for(&body.0, Some(id))?;
    }
    let rule_ext = ctx.unknown(RULE).ok_or(CoreError::Codec)?;
    let history_for_new_people = match rule_ext.0.as_slice() {
        [1] => HistoryAccess::Allow,
        [0] => HistoryAccess::Deny,
        _ => return Err(CoreError::Codec),
    };
    let rule = SpaceRule {
        history_for_new_people,
    };
    let policy_ext = ctx.unknown(SPACE_POLICY_EXT).ok_or(CoreError::Codec)?;
    let policy = SpacePolicy::decode(&policy_ext.0)?;
    // Check the complete set, including exact RequiredCapabilities and canonical encodings.
    let expected = space_extensions_with_lineage(rule, &policy, lineage)?;
    if !expected
        .iter()
        .all(|want| ctx.iter().any(|ext| ext == want))
    {
        return Err(CoreError::Codec);
    }
    Ok((rule, policy))
}

impl SpaceRule {
    pub(crate) fn read(ctx: &Extensions<GroupContext>, id: SpaceId) -> Result<Self, CoreError> {
        read_space_extensions(ctx, id).map(|(rule, _)| rule)
    }
}

pub struct SpaceCommit {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    /// History wrap for `e -> e+1` (`None` when adding a new person under `Deny`).
    /// For staged commits (`stage_update`), publish this wrap only after the commit
    /// wins the epoch and `merge_pending_commit_at` succeeds.
    pub history_wrap: Option<WrappedHistoryKey>,
    /// Durable signed P2 owner-removal records produced when this commit removes one or
    /// more `ROLE_OWNER` accounts (`spec/01` P2, I2). Publish into the removal epoch's
    /// space history after merging.
    pub owner_removal_records: Vec<OwnerRemovalRecord>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SpaceEvent {
    /// The caller MUST publish this veto immediately and retry it from
    /// [`crate::roster::RosterView::pending_vetoes`] until delivered, even with security events
    /// disabled. A peer that misses it can install the delayed proposal and fork the roster.
    BroadcastPendingVeto(Box<crate::roster::PendingVetoMessage>),
    PersonAdded(AccountId),
    PersonRemoved(AccountId),
    RuleChanged,
    PolicyChanged,
    /// Authenticated P2 owner-removal/demotion commitment from a merged commit (`spec/01` P2,
    /// T2a r2 R3). Remaining members MUST verify the fetched `OwnerRemovalRecord` against
    /// `(epoch, account, by, cause, record_hash)` post-merge.
    OwnerRemovalCommitted {
        epoch: u64,
        account: AccountId,
        by: AccountId,
        cause: OwnerRemovalCause,
        record_hash: [u8; 32],
    },
    Application(Vec<u8>),
    Other,
}

struct SingleRoster<'a>(&'a mut RosterView);

impl RosterDirectory for SingleRoster<'_> {
    fn view(&mut self, account: &AccountId) -> Option<&mut RosterView> {
        (self.0.tip().roster.account == *account).then_some(self.0)
    }
}

pub struct Space {
    freshness: Freshness,
    own_account: AccountId,
    signer: std::sync::Arc<crate::device::SignatureKeyPair>,
    activity: GroupActivity,
    group: MlsGroup,
    id: SpaceId,
    rule: SpaceRule,
    policy: SpacePolicy,
    history: HistoryChain,
    pending_history_key: Option<HistoryKey>,
    pub(crate) lineage_floor: Option<u64>,
    // This process-local witness fails closed on restart. The freeze and MLS
    // state share one generation. Once an ordinary commit wins, keep its witness until
    // the account clears the abandoned transition or captures its next generation.
    watched: std::sync::Mutex<Option<WatchedParent>>,
}

struct WatchedParent {
    epoch: u64,
    authenticator: Vec<u8>,
    ordinary_won: bool,
}

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("space group operation failed")
}
fn encode(msg: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    limits::wire(tls_codec::Size::tls_serialized_len(msg))?;
    msg.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

impl Space {
    /// Create a new space with the default family genesis [`SpacePolicy`] (creator as
    /// `ROLE_OWNER`, `members_manage = true`, `tenant = None`).
    pub fn create(
        p: &impl OpenMlsProvider,
        device: &Device,
        rule: SpaceRule,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        let policy = SpacePolicy::genesis(device.account, true, None)?;
        Self::create_with_policy(p, device, rule, policy, now)
    }

    /// Create a new space carrying an explicit genesis [`SpacePolicy`] in `0xF0A2`.
    pub fn create_with_policy(
        p: &impl OpenMlsProvider,
        device: &Device,
        rule: SpaceRule,
        policy: SpacePolicy,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        policy.validate()?;
        if policy.policy_seq != 0 {
            return Err(PermissionDenied(PermissionReason::InvalidPolicyDiff));
        }
        if !policy
            .assignment(&Subject::Account(device.account))
            .is_some_and(|a| a.role_id == ROLE_OWNER)
        {
            return Err(PermissionDenied(PermissionReason::MissingCapability));
        }
        // C1: genesis policies may list ONLY the creator's account assignment (no
        // non-member accounts that have never joined).
        if policy
            .assignments
            .iter()
            .any(|a| a.subject != Subject::Account(device.account))
        {
            return Err(PermissionDenied(PermissionReason::InvalidPolicyDiff));
        }
        let id = SpaceId::random(p.rand())?;
        let exts = space_extensions(rule, &policy)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(GOTTHARD_SUITE)
            .capabilities(capabilities())
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .with_group_context_extensions(exts)
            .build();
        let group = MlsGroup::new_with_group_id(
            p,
            device.signer(),
            &config,
            GroupId::from_slice(&id.0),
            device.credential_with_key(),
        )
        .map_err(mls)?;
        let h0 = HistoryKey::current(&group, id, p.crypto())?;
        let mut history = HistoryChain::new();
        history.insert(h0);
        Ok(Self {
            freshness: Freshness::new(now),
            watched: Default::default(),
            lineage_floor: Some(0),
            own_account: device.account,
            signer: device.shared_signer(),
            activity: GroupActivity::new(&group, now),
            group,
            id,
            rule,
            policy,
            history,
            pending_history_key: None,
        })
    }

    pub(crate) fn watch_transition(&self, frozen: &crate::migration::FrozenLineage) {
        *self.watched.lock().unwrap_or_else(|p| p.into_inner()) = Some(WatchedParent {
            epoch: frozen.seals.cutoff(),
            authenticator: frozen.old_authenticator.clone(),
            ordinary_won: false,
        });
    }

    pub(crate) fn ordinary_won(&self, frozen: &crate::migration::FrozenLineage) -> bool {
        self.group.is_active()
            && self
                .watched
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .is_some_and(|w| {
                    w.ordinary_won
                        && w.epoch == frozen.seals.cutoff()
                        && w.authenticator == frozen.old_authenticator
                })
    }

    fn observe_ordinary_merge(&mut self, epoch: u64, authenticator: &[u8]) {
        if let Some(w) = self.watched.get_mut().unwrap_or_else(|p| p.into_inner()) {
            if w.epoch == epoch && w.authenticator == authenticator && self.group.is_active() {
                w.ordinary_won = true;
            }
        }
    }

    pub(crate) fn mls_group(&self) -> &MlsGroup {
        &self.group
    }

    pub(crate) fn lineage_floor(
        &self,
        account: AccountId,
        device: DeviceId,
        key: &[u8],
    ) -> Result<u64, CoreError> {
        Self::check_local_member(&self.group, account, device, key)?;
        self.lineage_floor.ok_or(CoreError::AuthoredIndexMismatch)
    }

    fn lineage_break(&self, rule: SpaceRule, events: &[SpaceEvent]) -> bool {
        (self.rule.history_for_new_people == HistoryAccess::Deny
            || rule.history_for_new_people == HistoryAccess::Deny)
            && events
                .iter()
                .any(|e| matches!(e, SpaceEvent::PersonAdded(_)))
    }

    // Native migration commits update a separate MLS handle. While waiting for
    // a Welcome, capture the authenticated suspended epoch, even if the platform
    // still holds the predecessor Space from immediately before that commit.
    pub(crate) fn snapshot_epoch(
        &self,
        frozen: Option<&crate::migration::FrozenLineage>,
    ) -> Result<(u64, [u8; 32]), CoreError> {
        if let Some((record, stamp)) = frozen.and_then(|r| Some((r, r.suspension?))) {
            if !record.matches_suspension(&self.group)
                && (!self.group.is_active()
                    || self.epoch() != record.seals.cutoff()
                    || self.epoch_authenticator() != record.old_authenticator)
            {
                return Err(CoreError::SuccessorForkDetected);
            }
            return Ok((
                record
                    .seals
                    .cutoff()
                    .checked_add(1)
                    .ok_or(CoreError::Codec)?,
                stamp.authenticator,
            ));
        }
        if !self.group.is_active() {
            return Err(CoreError::MigrationRejected);
        }
        Ok((
            self.epoch(),
            self.epoch_authenticator()
                .try_into()
                .map_err(|_| CoreError::Codec)?,
        ))
    }
    pub(crate) fn encode_freshness(
        &self,
        out: &mut Vec<u8>,
        epoch: u64,
        account: AccountId,
        device: DeviceId,
    ) -> Result<(), CoreError> {
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if identity_of(own.credential())? != (account, device) {
            return Err(CoreError::NotInRoster);
        }
        self.freshness
            .encode_group(out, self.id, epoch, crate::MAX_GROUP_LEAVES)
    }

    pub(crate) fn from_saved_group(
        p: &impl OpenMlsProvider,
        device: &Device,
        saved: crate::freshness::SavedGroup,
        timers: crate::maintenance::SavedActivity,
        frozen: Option<&crate::migration::FrozenLineage>,
    ) -> Result<Self, CoreError> {
        let id = saved.id;
        let group = MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
            .map_err(mls)?
            .ok_or(CoreError::Codec)?;
        crate::check_suite(group.ciphersuite())?;
        let suspended = frozen.is_some_and(|r| r.matches_suspension(&group));
        if !group.is_active() && !suspended {
            return Err(CoreError::MigrationRejected);
        }
        Self::check_local_identity(&group, device.account, device.id, device.public_key())?;
        MembershipBudget::retained(&group, &BTreeSet::new())?;
        let (rule, policy) = read_space_extensions(group.extensions(), id)?;
        let freshness = saved.into_freshness(&group)?;
        let mut history = HistoryChain::new();
        if !suspended {
            history.insert(HistoryKey::current(&group, id, p.crypto())?);
        }
        Ok(Self {
            activity: timers.bind(&group)?,
            watched: Default::default(),
            lineage_floor: None,
            own_account: device.account,
            group,
            id,
            signer: device.shared_signer(),
            rule,
            policy,
            freshness,
            history,
            pending_history_key: None,
        })
    }

    /// Create an MLS heartbeat. The caller schedules at most one per device
    /// in this group per `FRESHNESS_WARN_SECS / 4`. Sending never resets silence.
    pub fn heartbeat(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<Vec<u8>, CoreError> {
        encode(
            &self
                .freshness
                .send(&mut self.group, p, self.signer.as_ref(), now)?,
        )
    }

    /// Poll even when the delivery server sends nothing.
    pub fn check_freshness(&mut self, now: TimeSample, sink: &mut dyn SecurityEventSink) {
        self.freshness.check(self.id, now, sink);
    }

    pub(crate) fn encode_activity(
        &self,
        out: &mut Vec<u8>,
        account: AccountId,
        device: DeviceId,
        key: &[u8],
        epoch: (u64, [u8; 32]),
    ) -> Result<(), CoreError> {
        Self::check_local_identity(&self.group, account, device, key)?;
        self.activity.encode_at(out, self.id, epoch.0, &epoch.1)
    }

    pub(crate) fn check_local_member(
        group: &MlsGroup,
        account: AccountId,
        device: DeviceId,
        key: &[u8],
    ) -> Result<(), CoreError> {
        if !group.is_active() {
            return Err(CoreError::NotInRoster);
        }
        Self::check_local_identity(group, account, device, key)
    }

    fn check_local_identity(
        group: &MlsGroup,
        account: AccountId,
        device: DeviceId,
        key: &[u8],
    ) -> Result<(), CoreError> {
        let own = group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if identity_of(own.credential())? != (account, device)
            || own.signature_key().as_slice() != key
        {
            return Err(CoreError::NotInRoster);
        }
        Ok(())
    }

    fn actor_subject(&self, device: &Device) -> Subject {
        Subject::Account(device.account)
    }

    fn current_accounts(&self) -> Result<BTreeSet<AccountId>, CoreError> {
        let mut accounts = BTreeSet::new();
        for m in self.group.members() {
            accounts.insert(identity_of(&m.credential)?.0);
        }
        Ok(accounts)
    }

    pub fn due_self_update(&self, now: TimeSample) -> bool {
        self.group.is_active() && self.activity.due(now)
    }

    pub fn stale_devices(&self, now: TimeSample) -> Vec<LeafNodeIndex> {
        self.activity.stale(now)
    }

    /// Only an owning device may sign an account-roster expiry. The caller
    /// distributes the signed successor; this never stages an MLS Remove.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_expiry(
        &self,
        p: &impl OpenMlsProvider,
        device: &Device,
        target: LeafNodeIndex,
        owner: &mut crate::account::Account,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<crate::roster::SignedRoster, CoreError> {
        let seen = self
            .activity
            .stale_since(target, now)
            .ok_or(CoreError::NotInRoster)?;
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        let member = self.group.member_at(target).ok_or(CoreError::NotInRoster)?;
        let (account, id) = identity_of(&member.credential)?;
        owner.roster().effective(now);
        let index = owner.authored_frontier(account, id)?;
        let owner = owner.roster();
        let roster = owner.effective(now);
        if device.account != account
            || roster.account != account
            || identity_of(own.credential())? != (account, device.id)
            || own.signature_key().as_slice() != device.public_key()
            || !listed(roster, id, &member.signature_key)
        {
            return Err(CoreError::NotInRoster);
        }
        owner.propose_expiry(
            id,
            device.signer(),
            (self.id, seen),
            &index,
            now,
            p.crypto(),
            sink,
        )
    }

    /// Send an identity-preserving MLS Update for another member to commit.
    pub fn propose_leaf_update(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
    ) -> Result<Vec<u8>, CoreError> {
        encode(&crate::maintenance::propose_leaf_update(
            &mut self.group,
            p,
            device.signer(),
        )?)
    }

    /// Hygiene right (any member, including guests): propose removing all of the calling
    /// account's leaves from the space. Rejected with `LastOwnerProtected` if the caller
    /// is the sole `ROLE_OWNER`.
    ///
    /// Returns one private MLS `Proposal::Remove` message per own-account leaf for any
    /// remaining member to commit via [`Self::commit_pending_proposals`] or [`Self::self_update`].
    /// Because an MLS proposal only lives for its epoch, a stored leave can be dropped if
    /// another commit (such as `change_rule`) advances the epoch without consuming it; the
    /// leaving account MUST call `leave_space` again after any epoch change that did not
    /// remove it (r1-M2).
    pub fn leave_space(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
    ) -> Result<Vec<Vec<u8>>, CoreError> {
        Self::check_local_member(&self.group, device.account, device.id, device.public_key())?;
        if self.policy.is_sole_owner(device.account) {
            return Err(PermissionDenied(PermissionReason::LastOwnerProtected));
        }
        let own_idx = self.group.own_leaf_index();
        let mut other_own_leaves = Vec::new();
        for m in self.group.members() {
            if identity_of(&m.credential)?.0 == device.account && m.index != own_idx {
                other_own_leaves.push(m.index);
            }
        }
        let mut out = Vec::with_capacity(other_own_leaves.len() + 1);
        for idx in other_own_leaves {
            let (msg, _) = self
                .group
                .propose_remove_member(p, device.signer(), idx)
                .map_err(mls)?;
            out.push(encode(&msg)?);
        }
        let leave_msg = self.group.leave_group(p, device.signer()).map_err(mls)?;
        out.push(encode(&leave_msg)?);
        Ok(out)
    }

    /// Commit pending stored proposals (leaf updates and self-leave removals). Any member
    /// (including guests) may commit self-leave hygiene proposals.
    ///
    /// Incomplete or inadmissible stored leave proposals (e.g., missing one device of a
    /// multi-device account, or leaving zero owners) are skipped so routine key refresh
    /// remains possible (I3). Duplicate self-leave proposals for the same leaf from different
    /// devices of the leaving account are deduplicated deterministically (I4).
    pub fn commit_pending_proposals(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let own = self
            .group
            .member_at(self.group.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        check_member(&own, dir, now)?;

        // Group current member leaves by account.
        let mut leaves_by_account: BTreeMap<AccountId, BTreeSet<LeafNodeIndex>> = BTreeMap::new();
        for m in self.group.members() {
            let (acct, _) = identity_of(&m.credential)?;
            leaves_by_account.entry(acct).or_default().insert(m.index);
        }

        // Collect admissible stored Update proposals and deduplicated self-leave Remove proposals.
        let mut update_refs: Vec<(LeafNodeIndex, Vec<u8>)> = Vec::new();
        // (target_acct -> (target_idx -> smallest ProposalRef bytes))
        let mut leave_refs_by_account: BTreeMap<AccountId, BTreeMap<LeafNodeIndex, Vec<u8>>> =
            BTreeMap::new();

        for q in self.group.pending_proposals() {
            match q.proposal() {
                Proposal::Update(_) => {
                    if let Sender::Member(sender_idx) = q.sender() {
                        if *sender_idx != self.group.own_leaf_index() {
                            // R1: leave out stored Updates that admission would refuse
                            // (e.g. a device since revoked or missing from dir) so routine
                            // key refresh always succeeds.
                            if let Ok(member) = check_update(&self.group, q) {
                                if check_member(&member, dir, now).is_ok() {
                                    update_refs.push((
                                        *sender_idx,
                                        q.proposal_reference_ref().as_slice().to_vec(),
                                    ));
                                }
                            }
                        }
                    }
                }
                Proposal::Remove(r) => {
                    let target_idx = r.removed();
                    let (Sender::Member(prop_idx), Some(target)) =
                        (q.sender(), self.group.member_at(target_idx))
                    else {
                        continue;
                    };
                    let (Some(prop_m), Ok((target_acct, _))) = (
                        self.group.member_at(*prop_idx),
                        identity_of(&target.credential),
                    ) else {
                        continue;
                    };
                    // Committer cannot commit their own removal; self-leave must be proposed by
                    // a currently effective device of target_acct (I-2).
                    if target_acct == device.account {
                        continue;
                    }
                    if identity_of(&prop_m.credential).ok().map(|(a, _)| a) != Some(target_acct)
                        || check_member(&prop_m, dir, now).is_err()
                    {
                        continue;
                    }
                    // I4: deduplicate distinct proposals for the same leaf deterministically.
                    let prop_ref = q.proposal_reference_ref().as_slice().to_vec();
                    let entry = leave_refs_by_account
                        .entry(target_acct)
                        .or_default()
                        .entry(target_idx)
                        .or_insert_with(|| prop_ref.clone());
                    if prop_ref < *entry {
                        *entry = prop_ref;
                    }
                }
                _ => {}
            }
        }

        // I3a: keep ONLY accounts whose stored self-leave proposals cover ALL of their
        // current leaves AND whose roster view is available in `dir`.
        let mut complete_leaves: BTreeMap<AccountId, BTreeMap<LeafNodeIndex, Vec<u8>>> =
            BTreeMap::new();
        for (acct, proposed) in leave_refs_by_account {
            let Some(all_leaves) = leaves_by_account.get(&acct) else {
                continue;
            };
            if all_leaves.iter().all(|idx| proposed.contains_key(idx)) && dir.view(&acct).is_some()
            {
                complete_leaves.insert(acct, proposed);
            }
        }

        // I3b: enforce last-owner invariant across complete self-leaves so two owners
        // leaving concurrently never deadlock key refresh.
        let total_owners = self
            .policy
            .assignments
            .iter()
            .filter(|a| matches!(a.subject, Subject::Account(_)) && a.role_id == ROLE_OWNER)
            .count();
        let leaving_owners: Vec<AccountId> = complete_leaves
            .keys()
            .copied()
            .filter(|acct| {
                self.policy
                    .assignment(&Subject::Account(*acct))
                    .is_some_and(|a| a.role_id == ROLE_OWNER)
            })
            .collect();
        if leaving_owners.len() >= total_owners {
            let keep = total_owners.saturating_sub(1);
            for skip_owner in leaving_owners.into_iter().skip(keep) {
                complete_leaves.remove(&skip_owner);
            }
        }

        let mut selected_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut selected_removed: BTreeSet<LeafNodeIndex> = BTreeSet::new();
        let mut self_left_accounts: BTreeSet<AccountId> = BTreeSet::new();
        for (acct, leaf_map) in complete_leaves {
            self_left_accounts.insert(acct);
            for (idx, prop_ref) in leaf_map {
                selected_removed.insert(idx);
                selected_refs.insert(prop_ref);
            }
        }
        for (sender_idx, prop_ref) in update_refs {
            if !selected_removed.contains(&sender_idx) {
                selected_refs.insert(prop_ref);
            }
        }

        let mut remaining_accounts = BTreeSet::new();
        for m in self
            .group
            .members()
            .filter(|m| !selected_removed.contains(&m.index))
        {
            remaining_accounts.insert(identity_of(&m.credential)?.0);
        }

        let mut new_policy: Option<SpacePolicy> = None;
        let mut removed_owners: Vec<AccountId> = Vec::new();
        if !self_left_accounts.is_empty() {
            let mut candidate = self.policy.clone();
            let mut changed = false;
            for &acct in &self_left_accounts {
                if let Some(a) = candidate.assignment(&Subject::Account(acct)) {
                    if a.role_id == ROLE_OWNER {
                        removed_owners.push(acct);
                    }
                    candidate
                        .assignments
                        .retain(|a| a.subject != Subject::Account(acct));
                    changed = true;
                }
            }
            if changed {
                candidate.policy_seq = candidate
                    .policy_seq
                    .checked_add(1)
                    .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
                let actor = self.actor_subject(device);
                let pre_live = self.current_accounts()?;
                check_policy_diff_with_hygiene(
                    &self.policy,
                    &candidate,
                    &actor,
                    &pre_live,
                    &remaining_accounts,
                    &self_left_accounts,
                )?;
                new_policy = Some(candidate);
            }
        }
        removed_owners.sort_unstable();

        let (records, aad_bytes) = self.build_owner_removal_aad(
            p,
            device,
            roster_version,
            &removed_owners,
            OwnerRemovalCause::VoluntaryLeave,
        )?;
        let removals = self.removal_events(selected_removed.iter().copied(), device.id, sink)?;

        let commit = self.stage(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            new_policy.as_ref(),
            aad_bytes.clone(),
            records,
            true,
            Some(&selected_refs),
        )?;
        let pending = self.group.pending_commit().ok_or_else(|| mls(()))?;
        let aad_slice = aad_bytes.as_deref().unwrap_or(&[]);
        let outcome = match admit_with_context(
            pending,
            &self.group,
            Some((device.account, device.id)),
            aad_slice,
            dir,
            now,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.clear_pending_commit(p)?;
                return Err(error);
            }
        };
        self.merge_pending_commit_at(p, now)?;
        for event in removals {
            sink.emit(event);
        }
        for (owner, _cause, is_demotion, _) in outcome.owner_removals {
            sink.emit(if is_demotion {
                SecurityEvent::OwnerDemoted {
                    space: self.id,
                    account: owner,
                    by: device.account,
                }
            } else {
                SecurityEvent::OwnerRemoved {
                    space: self.id,
                    account: owner,
                    by: device.account,
                }
            });
        }
        Ok(commit)
    }

    pub fn self_update(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        self.self_update_with_events(p, device, dir, now, &mut NoopSink)
    }

    /// Like [`Self::self_update`], reporting `DevicesRemoved` and `OwnerRemoved` to `sink`
    /// when stored self-leave proposals are committed (M2).
    pub fn self_update_with_events(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let roster_version = dir
            .view(&device.account)
            .ok_or(CoreError::AuthorUnknown)?
            .effective(now)
            .version;
        self.commit_pending_proposals(p, device, roster_version, dir, now, sink)
    }

    pub fn merge_pending_commit_at(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        self.activity.observe(now);
        self.merge_pending_commit(p)
    }

    pub fn id(&self) -> SpaceId {
        self.id
    }
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }
    pub fn epoch_authenticator(&self) -> &[u8] {
        self.group.epoch_authenticator().as_slice()
    }
    pub fn rule(&self) -> SpaceRule {
        self.rule
    }
    pub fn policy(&self) -> &SpacePolicy {
        &self.policy
    }
    pub fn history(&self) -> &HistoryChain {
        &self.history
    }
    /// Install recovered space history keys for reading items from older epochs.
    pub fn history_mut(&mut self) -> &mut HistoryChain {
        &mut self.history
    }
    pub fn current_history_key(&self) -> Option<&HistoryKey> {
        self.history.get(self.id, self.epoch())
    }
    pub fn export_group_info(
        &self,
        p: &impl OpenMlsProvider,
        device: &Device,
    ) -> Result<Vec<u8>, CoreError> {
        let info = self
            .group
            .export_group_info(p.crypto(), device.signer(), true)
            .map_err(mls)?;
        encode(&info)
    }

    /// Membership records for the currently authenticated MLS epoch.
    /// Retain authenticated records across epochs to verify historical wraps.
    /// A Welcome supplies records only from the epoch at which the device joins.
    pub fn membership_at_current_epoch(
        &self,
    ) -> Result<Vec<crate::authorship::SpaceMembershipInterval>, CoreError> {
        let accounts = self
            .group
            .members()
            .map(|m| identity_of(&m.credential).map(|(account, _)| account))
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(accounts
            .into_iter()
            .map(|account| crate::authorship::SpaceMembershipInterval {
                space: self.id,
                account,
                first_epoch: self.epoch(),
                last_epoch: self.epoch(),
            })
            .collect())
    }

    /// Device IDs currently listed as members of this space's MLS group.
    pub fn member_devices(&self) -> Vec<DeviceId> {
        self.group
            .members()
            .filter_map(|m| identity_of(&m.credential).ok().map(|(_, d)| d))
            .collect()
    }

    /// Rejoin a space by MLS external commit from an archived `GroupInfo` (spec/02).
    ///
    /// Requires `device` to be in `dir`'s effective roster for `device.account` at `now`,
    /// `device.account` to already have a leaf in the archived group's ratchet tree,
    /// and the `GroupInfo` signer leaf to be in the current effective roster
    /// (non-signer leaves are authenticated against the trusted roster history).
    pub fn rejoin_external(
        p: &impl OpenMlsProvider,
        device: &Device,
        group_info: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError> {
        Self::rejoin_external_inner(p, device, group_info, None, dir, now)
    }

    /// Rejoin a space by MLS external commit during post-recovery restore (spec/02).
    ///
    /// Binds the `GroupInfo`'s `(group_id, epoch)` to `(expected_space, expected_epoch)`
    /// from the opened archive entry. Identical to [`Self::rejoin_external`], except when
    /// `device.account`'s current effective roster was installed by
    /// [`crate::roster::SignerKind::Recovery`], the `GroupInfo` signer leaf may also match
    /// that account's immediate predecessor roster (`version - 1`). Once any subsequent
    /// roster update is installed, or for devices removed earlier than `version - 1`, the
    /// signer must be in the current effective roster.
    pub fn rejoin_external_for_recovery(
        p: &impl OpenMlsProvider,
        device: &Device,
        group_info: &[u8],
        expected_space: SpaceId,
        expected_epoch: u64,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError> {
        Self::rejoin_external_inner(
            p,
            device,
            group_info,
            Some((expected_space, expected_epoch)),
            dir,
            now,
        )
    }

    fn rejoin_external_inner(
        p: &impl OpenMlsProvider,
        device: &Device,
        group_info: &[u8],
        expected: Option<(SpaceId, u64)>,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError> {
        let recovery = expected.is_some();
        let gi = crate::wire::decode_group_info(group_info, crate::MAX_GROUP_LEAVES)?;
        let id = SpaceId::from_group_id(gi.group_id())?;
        let (rule, policy) = read_space_extensions(gi.group_context().extensions(), id)?;

        let denied = AdmissionDenied(ExternalJoinNotAllowed);
        if let Some((expected_space, expected_epoch)) = expected {
            if id != expected_space || gi.epoch().as_u64() != expected_epoch {
                return Err(denied);
            }
        }
        if MlsGroup::load(p.storage(), gi.group_id())
            .map_err(mls)?
            .is_some()
        {
            return Err(denied);
        }
        let view = dir.view(&device.account).ok_or_else(|| denied.clone())?;
        let effective = view.effective(now);
        if effective.account != device.account || !listed(effective, device.id, device.public_key())
        {
            return Err(denied);
        }

        let signer_idx = crate::wire::group_info_signer(&gi)?;
        let tree = gi
            .extensions()
            .ratchet_tree()
            .ok_or(CoreError::Codec)?
            .ratchet_tree();
        // Authenticate the GroupInfo signer leaf against the current effective
        // roster (or, on the recovery path only when the current roster was
        // installed by Recovery, its immediate predecessor), and non-signer
        // leaves against the trusted roster history.
        let mut seen = BTreeSet::<(AccountId, DeviceId)>::new();
        // C1 / spec/01 line 32: external join requires an existing leaf in the GroupInfo tree.
        let mut account_present = false;
        let mut saw_signer = false;
        for leaf in crate::wire::ratchet_tree_leaves(tree)? {
            let (owner, device_id) = identity_of(leaf.credential)?;
            if !seen.insert((owner, device_id)) {
                return Err(AdmissionDenied(IncompleteDeviceSet));
            }
            let view = dir.view(&owner).ok_or(AdmissionDenied(UnknownAccount))?;
            if leaf.index == signer_idx {
                let allow_prev = recovery && owner == device.account;
                check_group_info_signer(
                    view,
                    owner,
                    device_id,
                    leaf.signature_key,
                    now,
                    allow_prev,
                )?;
                saw_signer = true;
            } else {
                check_archived_leaf(view, owner, device_id, leaf.signature_key, now)?;
            }
            if owner == device.account {
                account_present = true;
            }
        }
        if !saw_signer {
            return Err(CoreError::Codec);
        }
        if !account_present {
            return Err(denied);
        }

        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let params = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(config)
            .build_group(p, gi, device.credential_with_key())
            .map_err(mls)?
            .leaf_node_parameters(params)
            .load_psks(p.storage())
            .map_err(mls)?
            .build(p.rand(), p.crypto(), device.signer(), |_| true)
            .map_err(mls)?
            .finalize(p)
            .map_err(mls)?;

        let commit = encode(bundle.commit())?;
        let h = HistoryKey::current(&group, id, p.crypto())?;
        let mut history = HistoryChain::new();
        history.insert(h);
        Ok((
            Self {
                freshness: Freshness::new(now),
                activity: GroupActivity::new(&group, now),
                watched: Default::default(),
                lineage_floor: Some(group.epoch().as_u64()),
                own_account: device.account,
                signer: device.shared_signer(),
                group,
                id,
                rule,
                policy,
                history,
                pending_history_key: None,
            },
            commit,
        ))
    }

    pub fn join(
        p: &impl OpenMlsProvider,
        device: &Device,
        welcome: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        let (staged, kp_guard) = crate::wire::stage_welcome(p, welcome, crate::MAX_GROUP_LEAVES)?;
        let result = (|| {
            let id = SpaceId::from_group_id(staged.group_context().group_id())?;
            let (rule, policy) = read_space_extensions(staged.group_context().extensions(), id)?;
            let mut devices = BTreeMap::<AccountId, BTreeSet<DeviceId>>::new();
            let mut own = false;
            for m in staged.members() {
                let (account, id) = check_member(&m, dir, now)?;
                if !devices.entry(account).or_default().insert(id) {
                    return Err(AdmissionDenied(IncompleteDeviceSet));
                }
                if m.index == staged.own_leaf_index() {
                    own = m.signature_key == device.public_key()
                        && (account, id) == (device.account, device.id);
                }
            }
            if !own {
                return Err(AdmissionDenied(KeyNotInRoster));
            }
            for (account, ids) in devices {
                check_cover(account, &ids, dir, now)?;
            }
            let group = staged.into_group(p).map_err(mls)?;
            Ok((id, rule, policy, group))
        })();
        let (id, rule, _policy, group) = match result {
            Ok(ok) => {
                kp_guard.consume();
                ok
            }
            Err(err) => {
                kp_guard.restore()?;
                return Err(err);
            }
        };
        Self::from_admitted_group(group, id, rule, device, now, p)
    }

    pub(crate) fn from_admitted_group(
        group: MlsGroup,
        id: SpaceId,
        rule: SpaceRule,
        device: &Device,
        now: TimeSample,
        p: &impl OpenMlsProvider,
    ) -> Result<Self, CoreError> {
        Self::check_local_member(&group, device.account, device.id, device.public_key())?;
        let (ext_rule, policy) = read_space_extensions(group.extensions(), id)?;
        if ext_rule != rule {
            return Err(CoreError::Codec);
        }
        let h = HistoryKey::current(&group, id, p.crypto())?;
        let mut history = HistoryChain::new();
        history.insert(h);
        Ok(Self {
            freshness: Freshness::new(now),
            watched: Default::default(),
            lineage_floor: Some(group.epoch().as_u64()),
            own_account: device.account,
            signer: device.shared_signer(),
            activity: GroupActivity::new(&group, now),
            group,
            id,
            rule,
            policy,
            history,
            pending_history_key: None,
        })
    }

    /// Add a person with the space's `default_role` (or preserving an existing dormant
    /// assignment if one exists in `SpacePolicy`).
    pub fn add_person(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        kps: Vec<KeyPackage>,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        let account = person.effective(now).account;
        let role_id = self
            .policy
            .assignment(&Subject::Account(account))
            .map(|a| a.role_id)
            .unwrap_or(self.policy.default_role);
        self.add_person_with_role(p, device, roster_version, person, kps, role_id, now)
    }

    /// Add a person to the space and assign them `role_id` (requires `member.add` and
    /// `role_id <= actor`, unless `person` already holds a matching dormant assignment).
    #[allow(clippy::too_many_arguments)]
    pub fn add_person_with_role(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        kps: Vec<KeyPackage>,
        role_id: u16,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        limits::devices(kps.len())?;
        let account = person.effective(now).account;
        for m in self.group.members() {
            if identity_of(&m.credential)?.0 == account {
                return Err(AdmissionDenied(IncompleteDeviceSet));
            }
        }
        let ids = Self::validate_packages(person, &kps, now)?;
        if ids.len() != person.effective(now).devices.len() {
            return Err(AdmissionDenied(IncompleteDeviceSet));
        }

        let actor = self.actor_subject(device);
        let existing_assignment = self.policy.assignment(&Subject::Account(account));
        let is_dormant_same_role = existing_assignment.is_some_and(|a| a.role_id == role_id);

        if !is_dormant_same_role {
            if !self
                .policy
                .effective_caps(&actor)
                .has(GroupCaps::MEMBER_ADD)
            {
                return Err(PermissionDenied(PermissionReason::MissingCapability));
            }
            self.policy.check_ceiling(&actor, role_id)?;
        }

        let needs_policy_update = if is_dormant_same_role {
            self.policy.auto_promote
        } else {
            existing_assignment.is_some()
                || role_id != self.policy.default_role
                || self.policy.auto_promote
        };

        let new_policy = if needs_policy_update {
            let mut candidate = self.policy.clone();
            candidate.policy_seq = candidate
                .policy_seq
                .checked_add(1)
                .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
            let since = candidate.auto_promote.then_some(candidate.policy_seq);
            let subj = Subject::Account(account);
            if let Some(a) = candidate.assignments.iter_mut().find(|a| a.subject == subj) {
                a.role_id = role_id;
                a.since_policy_seq = since;
            } else {
                candidate.assignments.push(Assignment {
                    subject: subj,
                    role_id,
                    since_policy_seq: since,
                });
            }
            let pre_live = self.current_accounts()?;
            let mut post_live = pre_live.clone();
            post_live.insert(account);
            check_policy_diff(&self.policy, &candidate, &actor, &pre_live, &post_live)?;
            Some(candidate)
        } else {
            None
        };

        self.commit(
            p,
            device,
            roster_version,
            kps,
            vec![],
            None,
            new_policy.as_ref(),
            &[],
            OwnerRemovalCause::RemovedByOwner,
            false,
            &mut SingleRoster(person),
            now,
            &mut NoopSink,
        )
    }

    fn validate_packages(
        person: &mut RosterView,
        kps: &[KeyPackage],
        now: TimeSample,
    ) -> Result<BTreeSet<crate::DeviceId>, CoreError> {
        limits::devices(kps.len())?;
        let mut ids = BTreeSet::new();
        for kp in kps {
            if !ids.insert(check_add(kp, person, now)?) {
                return Err(AdmissionDenied(IncompleteDeviceSet));
            }
        }
        Ok(ids)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remove_person(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        account: AccountId,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        self.remove_person_with_events(p, device, roster_version, account, dir, now, &mut NoopSink)
    }

    /// Remove all leaves of `account` and clear any explicit role assignment from `0xF0A2`.
    /// When removing a `ROLE_OWNER` (P2), signs an [`OwnerRemovalRecord`], commits its hash in
    /// `SpaceCommitAad`, returns it in [`SpaceCommit::owner_removal_records`], and emits
    /// `SecurityEvent::OwnerRemoved` after merge.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_person_with_events(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        account: AccountId,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let mut remove = Vec::new();
        for m in self.group.members() {
            if identity_of(&m.credential)?.0 == account {
                remove.push(m.index)
            }
        }
        if remove.is_empty() {
            return Err(AdmissionDenied(UnknownAccount));
        }

        let actor = self.actor_subject(device);
        if account != device.account {
            if !self
                .policy
                .effective_caps(&actor)
                .has(GroupCaps::MEMBER_REMOVE)
            {
                return Err(PermissionDenied(PermissionReason::MissingCapability));
            }
            let target_role_id = self
                .policy
                .role_for(&Subject::Account(account))
                .map(|r| r.role_id)
                .ok_or(CoreError::Codec)?;
            self.policy.check_ceiling(&actor, target_role_id)?;
        }

        let removed_owner = self
            .policy
            .assignment(&Subject::Account(account))
            .is_some_and(|a| a.role_id == ROLE_OWNER);

        let new_policy = if self.policy.assignment(&Subject::Account(account)).is_some() {
            let mut candidate = self.policy.clone();
            candidate.policy_seq = candidate
                .policy_seq
                .checked_add(1)
                .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
            candidate
                .assignments
                .retain(|a| a.subject != Subject::Account(account));
            let pre_live = self.current_accounts()?;
            let mut post_live = pre_live.clone();
            post_live.remove(&account);
            check_policy_diff(&self.policy, &candidate, &actor, &pre_live, &post_live)?;
            Some(candidate)
        } else {
            None
        };

        let removed_owners = if removed_owner {
            vec![account]
        } else {
            Vec::new()
        };

        self.commit(
            p,
            device,
            roster_version,
            vec![],
            remove,
            None,
            new_policy.as_ref(),
            &removed_owners,
            OwnerRemovalCause::RemovedByOwner,
            true,
            dir,
            now,
            sink,
        )
    }

    /// Q2.13 dropped-device hygiene right (any member, including guests): remove every leaf
    /// of `person` that is absent from `person.effective(now)` without altering `0xF0A2`
    /// `SpacePolicy`. If all leaves of `person` are dropped, its role assignment stays
    /// **dormant** in `SpacePolicy` until a recovered device rejoins.
    #[allow(clippy::too_many_arguments)]
    pub fn drop_revoked_devices(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Option<SpaceCommit>, CoreError> {
        let roster = person.effective(now);
        let mut remove = Vec::new();
        for m in self.group.members() {
            let (owner, id) = identity_of(&m.credential)?;
            if owner == roster.account && !listed(roster, id, &m.signature_key) {
                remove.push(m.index);
            }
        }
        if remove.is_empty() {
            return Ok(None);
        }
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            remove,
            None,
            None,
            &[],
            OwnerRemovalCause::RemovedByOwner,
            false,
            &mut SingleRoster(person),
            now,
            sink,
        )
        .map(Some)
    }

    pub fn sync_person(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        kps: Vec<KeyPackage>,
        now: TimeSample,
    ) -> Result<Option<SpaceCommit>, CoreError> {
        self.sync_person_with_events(p, device, roster_version, person, kps, now, &mut NoopSink)
    }

    /// Report removals from a successful sync against the effective roster.
    /// Also supports restoring an account whose leaves were all dropped by Q2.13 hygiene
    /// while its assignment remained dormant in `SpacePolicy`.
    #[allow(clippy::too_many_arguments)]
    pub fn sync_person_with_events(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        kps: Vec<KeyPackage>,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Option<SpaceCommit>, CoreError> {
        let mut supplied = Self::validate_packages(person, &kps, now)?;
        let roster = person.effective(now);
        let mut remove = Vec::new();
        let mut retained = BTreeSet::new();
        for m in self.group.members() {
            let (owner, id) = identity_of(&m.credential)?;
            if owner == roster.account {
                if listed(roster, id, &m.signature_key) {
                    retained.insert(id);
                } else {
                    remove.push(m.index)
                }
            }
        }
        let has_dormant = self
            .policy
            .assignment(&Subject::Account(roster.account))
            .is_some();
        if retained.is_empty() && remove.is_empty() && !has_dormant {
            return Err(AdmissionDenied(UnknownAccount));
        }
        supplied.extend(&retained);
        if supplied.len() != roster.devices.len() {
            return Err(AdmissionDenied(IncompleteDeviceSet));
        }
        let mut add = Vec::new();
        for kp in kps {
            if !retained.contains(&identity_of(kp.leaf_node().credential())?.1) {
                add.push(kp)
            }
        }
        if remove.is_empty() && add.is_empty() {
            return Ok(None);
        }
        let rejoined_dormant_under_auto_promote =
            has_dormant && retained.is_empty() && remove.is_empty() && self.policy.auto_promote;
        let new_policy = if rejoined_dormant_under_auto_promote {
            let mut candidate = self.policy.clone();
            candidate.policy_seq = candidate
                .policy_seq
                .checked_add(1)
                .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
            if let Some(a) = candidate
                .assignments
                .iter_mut()
                .find(|a| a.subject == Subject::Account(roster.account))
            {
                a.since_policy_seq = Some(candidate.policy_seq);
            }
            let pre_live = self.current_accounts()?;
            let mut post_live = pre_live.clone();
            post_live.insert(roster.account);
            let actor = self.actor_subject(device);
            check_policy_diff(&self.policy, &candidate, &actor, &pre_live, &post_live)?;
            Some(candidate)
        } else {
            None
        };
        self.commit(
            p,
            device,
            roster_version,
            add,
            remove,
            None,
            new_policy.as_ref(),
            &[],
            OwnerRemovalCause::RemovedByOwner,
            false,
            &mut SingleRoster(person),
            now,
            sink,
        )
        .map(Some)
    }

    /// Change the `0xF0A1` history rule (requires `rule.history`).
    #[allow(clippy::too_many_arguments)]
    pub fn change_rule(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        rule: SpaceRule,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        let actor = self.actor_subject(device);
        if !self
            .policy
            .effective_caps(&actor)
            .has(GroupCaps::RULE_HISTORY)
        {
            return Err(PermissionDenied(PermissionReason::MissingCapability));
        }
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            Some(rule),
            None,
            &[],
            OwnerRemovalCause::RemovedByOwner,
            true,
            dir,
            now,
            &mut NoopSink,
        )
    }

    /// Assign or update `subject`'s role in `0xF0A2 SpacePolicy` (requires `role.assign`
    /// and both old and new roles within the actor's ceiling). Demoting a `ROLE_OWNER`
    /// produces the same signed [`OwnerRemovalRecord`] and commitment as removing one.
    #[allow(clippy::too_many_arguments)]
    pub fn assign_role(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        subject: Subject,
        role_id: u16,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let actor = self.actor_subject(device);
        let mut candidate = self.policy.clone();
        candidate.policy_seq = candidate
            .policy_seq
            .checked_add(1)
            .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
        let omit_default = role_id == candidate.default_role && !candidate.auto_promote;
        if omit_default {
            candidate.assignments.retain(|a| a.subject != subject);
        } else if let Some(a) = candidate
            .assignments
            .iter_mut()
            .find(|a| a.subject == subject)
        {
            a.role_id = role_id;
        } else {
            let since = candidate.auto_promote.then_some(candidate.policy_seq);
            candidate.assignments.push(Assignment {
                subject,
                role_id,
                since_policy_seq: since,
            });
        }
        let live = self.current_accounts()?;
        let diff = check_policy_diff(&self.policy, &candidate, &actor, &live, &live)?;
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            Some(&candidate),
            &diff.removed_owners,
            OwnerRemovalCause::RemovedByOwner,
            true,
            dir,
            now,
            sink,
        )
    }

    /// Create or edit a non-`owner` role definition in `0xF0A2 SpacePolicy` (requires
    /// `role.define` and both old and new capabilities within the actor's ceiling).
    #[allow(clippy::too_many_arguments)]
    pub fn define_role(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        role: RoleDef,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        let actor = self.actor_subject(device);
        let mut candidate = self.policy.clone();
        candidate.policy_seq = candidate
            .policy_seq
            .checked_add(1)
            .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
        if let Some(existing) = candidate
            .roles
            .iter_mut()
            .find(|r| r.role_id == role.role_id)
        {
            *existing = role;
        } else {
            candidate.roles.push(role);
        }
        let live = self.current_accounts()?;
        check_policy_diff(&self.policy, &candidate, &actor, &live, &live)?;
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            Some(&candidate),
            &[],
            OwnerRemovalCause::RemovedByOwner,
            true,
            dir,
            now,
            &mut NoopSink,
        )
    }

    fn build_owner_removal_aad(
        &self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        removed_owners: &[AccountId],
        cause: OwnerRemovalCause,
    ) -> Result<(Vec<OwnerRemovalRecord>, Option<Vec<u8>>), CoreError> {
        if removed_owners.is_empty() {
            return Ok((Vec::new(), None));
        }
        let next_epoch = self.epoch().checked_add(1).ok_or(CoreError::Codec)?;
        let mut sorted: Vec<AccountId> = removed_owners.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut records = Vec::with_capacity(sorted.len());
        let mut hashes = Vec::with_capacity(sorted.len());
        for owner in sorted {
            let (record, hash) = OwnerRemovalRecord::sign(
                self.id,
                next_epoch,
                owner,
                cause,
                device.signer(),
                device.author_ref(roster_version),
                p,
            )?;
            records.push(record);
            hashes.push(hash);
        }
        let aad = SpaceCommitAad {
            owner_removal_hashes: hashes,
        };
        aad.validate()?;
        Ok((records, Some(encode(&aad)?)))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        add: Vec<KeyPackage>,
        remove: Vec<LeafNodeIndex>,
        rule: Option<SpaceRule>,
        policy: Option<&SpacePolicy>,
        removed_owners: &[AccountId],
        cause: OwnerRemovalCause,
        require_own_roster: bool,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        // r1-M4: run the same check_member verification on the committer's own device that
        // receivers run, so a revoked local device cannot advance itself into an epoch peers
        // refuse.
        if require_own_roster || dir.view(&device.account).is_some() {
            let own = self
                .group
                .member_at(self.group.own_leaf_index())
                .ok_or(CoreError::NotInRoster)?;
            check_member(&own, dir, now)?;
        }
        let removals = self.removal_events(remove.iter().copied(), device.id, sink)?;
        let (records, aad_bytes) =
            self.build_owner_removal_aad(p, device, roster_version, removed_owners, cause)?;
        let commit = self.stage(
            p,
            device,
            roster_version,
            add,
            remove,
            rule,
            policy,
            aad_bytes.clone(),
            records,
            false,
            None,
        )?;
        // I5: every local commit passes the exact receiver admission check before merging;
        // on error, clear the pending commit so epoch and state stay unchanged.
        let pending = self.group.pending_commit().ok_or_else(|| mls(()))?;
        let aad_slice = aad_bytes.as_deref().unwrap_or(&[]);
        let outcome = match admit_with_context(
            pending,
            &self.group,
            Some((device.account, device.id)),
            aad_slice,
            dir,
            now,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.clear_pending_commit(p)?;
                return Err(error);
            }
        };
        self.merge_pending_commit_at(p, now)?;
        for event in removals {
            sink.emit(event)
        }
        for (owner, _cause, is_demotion, _) in outcome.owner_removals {
            sink.emit(if is_demotion {
                SecurityEvent::OwnerDemoted {
                    space: self.id,
                    account: owner,
                    by: device.account,
                }
            } else {
                SecurityEvent::OwnerRemoved {
                    space: self.id,
                    account: owner,
                    by: device.account,
                }
            });
        }
        if let Some(by_subj) = outcome.committer_subject {
            for (subj, new_role) in outcome.role_changes {
                sink.emit(SecurityEvent::RoleChanged {
                    space: self.id,
                    subject: subj,
                    role_id: new_role,
                    by: by_subj,
                });
            }
        }
        Ok(commit)
    }

    /// Stage a self-update for an ordered delivery service. Merge only after
    /// winning the epoch, or clear and retry on the winning branch.
    ///
    /// Publish `SpaceCommit::history_wrap` only after the commit is accepted and
    /// `merge_pending_commit_at` succeeds.
    pub fn stage_update(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
    ) -> Result<SpaceCommit, CoreError> {
        self.stage(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            None,
            None,
            Vec::new(),
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn stage(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        add: Vec<KeyPackage>,
        remove: Vec<LeafNodeIndex>,
        rule: Option<SpaceRule>,
        policy: Option<&SpacePolicy>,
        commit_aad: Option<Vec<u8>>,
        owner_removal_records: Vec<OwnerRemovalRecord>,
        include_updates: bool,
        selected_refs: Option<&BTreeSet<Vec<u8>>>,
    ) -> Result<SpaceCommit, CoreError> {
        // The commit builder would replace a commit staged earlier, such as a ReInit
        // awaiting confirmation, and a failure below would clear it.
        if self.group.pending_commit().is_some() {
            return Err(mls(()));
        }
        let own = self.group.own_leaf_node().ok_or(CoreError::NotInRoster)?;
        if own.signature_key().as_slice() != device.public_key()
            || identity_of(own.credential())? != (device.account, device.id)
        {
            return Err(CoreError::NotInRoster);
        }
        limits::devices(add.len())?;
        limits::devices(remove.len())?;
        let mut budget =
            MembershipBudget::retained(&self.group, &remove.iter().copied().collect())?;
        for kp in &add {
            budget.include(kp.leaf_node().credential())?;
        }
        let h_prev = match self.current_history_key() {
            Some(k) => k.clone(),
            None => HistoryKey::current(&self.group, self.id, p.crypto())?,
        };
        let ext_update = if rule.is_some() || policy.is_some() {
            let next_rule = rule.unwrap_or(self.rule);
            let next_policy = policy.unwrap_or(&self.policy);
            Some(space_extensions_with_lineage(
                next_rule,
                next_policy,
                self.group.extensions().unknown(LINEAGE),
            )?)
        } else {
            None
        };
        let mut builder = self
            .group
            .commit_builder()
            .consume_proposal_store(include_updates)
            .propose_adds(add)
            .propose_removals(remove)
            .force_self_update(true);
        if let Some(update) = ext_update {
            builder = builder
                .propose_group_context_extensions(update)
                .map_err(mls)?;
        }
        if let Some(aad) = commit_aad {
            builder = builder.with_aad(aad);
        }
        let bundle = builder
            .load_psks(p.storage())
            .map_err(mls)?
            .build(p.rand(), p.crypto(), device.signer(), |q| {
                q.proposal_or_ref_type() == ProposalOrRefType::Proposal
                    || selected_refs
                        .is_none_or(|refs| refs.contains(q.proposal_reference_ref().as_slice()))
            })
            .map_err(mls)?
            .stage_commit(p)
            .map_err(mls)?;
        let result = (|| {
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            let next_epoch = staged.group_context().epoch().as_u64();
            let h_next = HistoryKey::from_staged(staged, self.id, next_epoch, p.crypto())?;
            let (staged_rule, staged_policy) = read_space_extensions_ordinary(
                self.group.extensions(),
                staged.group_context().extensions(),
                self.id,
            )?;
            let deny_join = self.lineage_break(
                staged_rule,
                &self.events(staged, staged_rule, &staged_policy)?,
            );
            let history_wrap = if deny_join {
                None
            } else {
                Some(wrap(
                    &h_prev,
                    &h_next,
                    p,
                    device.signer(),
                    device.author_ref(roster_version),
                )?)
            };
            let commit = encode(bundle.commit())?;
            let welcome = bundle.to_welcome_msg().as_ref().map(encode).transpose()?;
            Ok((
                SpaceCommit {
                    commit,
                    welcome,
                    history_wrap,
                    owner_removal_records,
                },
                h_next,
            ))
        })();
        match result {
            Ok((space_commit, h_next)) => {
                self.pending_history_key = Some(h_next);
                Ok(space_commit)
            }
            Err(err) => {
                self.clear_pending_commit(p)?;
                Err(err)
            }
        }
    }

    fn merge_pending_commit(&mut self, p: &impl OpenMlsProvider) -> Result<(), CoreError> {
        let pending = self.group.pending_commit().ok_or_else(|| mls(()))?;
        let pending_epoch = pending.group_context().epoch().as_u64();
        let (removed, refreshed) = changes(&self.group, pending, true);
        if let Some(ref k) = self.pending_history_key {
            if k.epoch != pending_epoch {
                return Err(CoreError::HistoryWrapInvalid);
            }
        }
        let (rule, policy) = read_space_extensions_ordinary(
            self.group.extensions(),
            pending.group_context().extensions(),
            self.id,
        )?;
        let deny_break = self.lineage_break(rule, &self.events(pending, rule, &policy)?);
        let parent = (self.epoch(), self.epoch_authenticator().to_vec());
        let ordinary = pending.reinit_proposal().is_none();
        self.group.merge_pending_commit(p).map_err(mls)?;
        if ordinary {
            self.observe_ordinary_merge(parent.0, &parent.1);
        }
        if deny_break {
            self.lineage_floor = Some(pending_epoch);
        }
        self.activity.reconcile(&self.group, &removed, refreshed);
        self.freshness.forget_removed(removed);
        let (rule, policy) = read_space_extensions(self.group.extensions(), self.id)?;
        self.rule = rule;
        self.policy = policy;
        let key = match self.pending_history_key.take() {
            Some(k) => k,
            None => HistoryKey::current(&self.group, self.id, p.crypto())?,
        };
        self.history.insert(key);
        Ok(())
    }

    pub fn clear_pending_commit(&mut self, p: &impl OpenMlsProvider) -> Result<(), CoreError> {
        self.pending_history_key = None;
        self.group.clear_pending_commit(p.storage()).map_err(mls)
    }

    /// OpenMLS persists the receive ratchet before returning a StagedCommit.
    /// Validate on an isolated copy so a denial leaves even the ciphertext
    /// retryable. Only the admitted transition reaches the live store.
    pub fn process(
        &mut self,
        p: &Provider,
        msg: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<Vec<SpaceEvent>, CoreError> {
        self.process_with_events(p, msg, dir, now, &mut NoopSink)
    }

    /// Report device removals, owner removals, and role changes only after authenticating,
    /// admitting and merging the commit.
    /// Before calling `admit`, authenticate the commit in the trial group,
    /// admit the member sender and resolve trusted rosters through `dir`.
    /// For an external commit, `admit` checks the joining leaf itself.
    pub fn process_with_events(
        &mut self,
        p: &Provider,
        msg: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<SpaceEvent>, CoreError> {
        limits::wire(msg.len())?;
        limits::group_leaves(
            self.group
                .members()
                .take(crate::MAX_GROUP_LEAVES + 1)
                .count(),
        )?;
        let message = crate::wire::protocol(msg)?
            .try_into_protocol_message()
            .map_err(mls)?;
        if message.wire_format() != WireFormat::PrivateMessage && !message.is_external() {
            return Err(AdmissionDenied(ExternalJoinNotAllowed));
        }
        // Spaces retain no past epochs. Reject misrouted or stale frames
        // before allocating a trial store. These headers confer no authority.
        if message.group_id() != self.group.group_id() || message.epoch() != self.group.epoch() {
            return Err(mls(()));
        }
        let scratch = Trial::copy(&*p.storage().values.read().map_err(mls)?)?;
        let mut trial = MlsGroup::load(scratch.0.storage(), self.group.group_id())
            .map_err(mls)?
            .ok_or_else(|| mls(()))?;
        if trial.own_leaf_index() != self.group.own_leaf_index()
            || trial.epoch() != self.group.epoch()
            || trial.epoch_authenticator().as_slice() != self.epoch_authenticator()
        {
            return Err(mls(()));
        }
        let processed = trial.process_message(&scratch.0, message).map_err(mls)?;
        let commit_aad = processed.aad().to_vec();
        let sender = match *processed.sender() {
            Sender::Member(index) => {
                let member = self.group.member_at(index).ok_or(CoreError::NotInRoster)?;
                let identity = check_member(&member, dir, now)?;
                Some((member, identity))
            }
            Sender::NewMemberCommit => None,
            _ => return Err(AdmissionDenied(ExternalJoinNotAllowed)),
        };
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                if sender.is_none()
                    != commit
                        .queued_proposals()
                        .any(|q| matches!(q.proposal(), Proposal::ExternalInit(_)))
                {
                    return Err(AdmissionDenied(ExternalJoinNotAllowed));
                }
                if let (Some((m, _)), Some(path)) = (&sender, commit.update_path_leaf_node()) {
                    if path.credential() != &m.credential
                        || path.signature_key().as_slice() != m.signature_key
                    {
                        return Err(AdmissionDenied(KeyNotInRoster));
                    }
                }
                crate::wire::check_staged_commit_tree(&commit, &trial, p.crypto())?;
                let sender_id = sender.as_ref().map(|(_, id)| *id);
                let outcome =
                    admit_with_context(&commit, &self.group, sender_id, &commit_aad, dir, now)?;
                let (rule, policy) = read_space_extensions_ordinary(
                    self.group.extensions(),
                    commit.group_context().extensions(),
                    self.id,
                )?;
                let mut events = self.events(&commit, rule, &policy)?;
                let deny_break = self.lineage_break(rule, &events);
                let removals = if let Some(path) = commit.update_path_leaf_node() {
                    let (_, by) = identity_of(path.credential())?;
                    self.removal_events(
                        commit
                            .remove_proposals()
                            .map(|p| p.remove_proposal().removed()),
                        by,
                        sink,
                    )?
                } else {
                    Vec::new()
                };
                let next_key = if commit.self_removed() {
                    None
                } else {
                    let next_epoch = commit.group_context().epoch().as_u64();
                    Some(HistoryKey::from_staged(
                        &commit,
                        self.id,
                        next_epoch,
                        p.crypto(),
                    )?)
                };
                let (removed, refreshed) = changes(&self.group, &commit, false);
                let parent = (self.epoch(), self.epoch_authenticator().to_vec());
                let ordinary = commit.reinit_proposal().is_none();
                trial.merge_staged_commit(p, *commit).map_err(mls)?;
                self.activity.observe(now);
                if let Some((member, _)) = &sender {
                    self.activity.received(member.index, now);
                }
                self.activity.reconcile(&trial, &removed, refreshed);
                self.freshness.forget_removed(removed);
                self.group = trial;
                if ordinary {
                    self.observe_ordinary_merge(parent.0, &parent.1);
                }
                if deny_break {
                    self.lineage_floor = Some(self.epoch());
                }
                self.freshness.progress(now);
                self.rule = rule;
                self.policy = policy;
                self.pending_history_key = None;
                if let Some(key) = next_key {
                    self.history.insert(key);
                }
                for event in removals {
                    sink.emit(event)
                }
                let merged_epoch = self.epoch();
                for (removed_owner, cause, is_demotion, record_hash) in outcome.owner_removals {
                    if let Some((by_acct, _)) = outcome.committer {
                        sink.emit(if is_demotion {
                            SecurityEvent::OwnerDemoted {
                                space: self.id,
                                account: removed_owner,
                                by: by_acct,
                            }
                        } else {
                            SecurityEvent::OwnerRemoved {
                                space: self.id,
                                account: removed_owner,
                                by: by_acct,
                            }
                        });
                        // I2 + R3: return full authenticated commitment so remaining members can
                        // verify (epoch, account, by, cause, record_hash) post-merge.
                        events.push(SpaceEvent::OwnerRemovalCommitted {
                            epoch: merged_epoch,
                            account: removed_owner,
                            by: by_acct,
                            cause,
                            record_hash,
                        });
                    }
                }
                if let Some(by_subj) = outcome.committer_subject {
                    for (subject, role_id) in outcome.role_changes {
                        sink.emit(SecurityEvent::RoleChanged {
                            space: self.id,
                            subject,
                            role_id,
                            by: by_subj,
                        });
                    }
                }
                if let Some(event) = self.record_activity(sender, dir, now, p.crypto(), sink)? {
                    events.push(event);
                }
                Ok(events)
            }
            ProcessedMessageContent::ApplicationMessage(data) => {
                // Persist the authenticated application's receive ratchet.
                let message = crate::wire::protocol(msg)?
                    .try_into_protocol_message()
                    .map_err(mls)?;
                self.group.process_message(p, message).map_err(mls)?;
                let bytes = data.into_bytes();
                let mut heartbeat = false;
                if let Some((member, _)) = &sender {
                    heartbeat = self.freshness.receive(
                        &bytes,
                        self.group.epoch().as_u64(),
                        member.index,
                        now,
                    );
                    self.activity.received(member.index, now);
                }
                let mut events = Vec::new();
                if !heartbeat {
                    events.push(SpaceEvent::Application(bytes));
                }
                events.extend(self.record_activity(sender, dir, now, p.crypto(), sink)?);
                Ok(events)
            }
            ProcessedMessageContent::ProposalMessage(q)
                if matches!(q.proposal(), Proposal::Update(_)) =>
            {
                check_update(&self.group, &q)?;
                if sender.is_none()
                    || self.group.pending_proposals().any(|p| {
                        p.sender() == q.sender() && matches!(p.proposal(), Proposal::Update(_))
                    })
                {
                    return Err(CoreError::Codec);
                }
                let message = crate::wire::protocol(msg)?
                    .try_into_protocol_message()
                    .map_err(mls)?;
                self.group.process_message(p, message).map_err(mls)?;
                self.group
                    .store_pending_proposal(p.storage(), *q)
                    .map_err(mls)?;
                Ok(Vec::new())
            }
            ProcessedMessageContent::ProposalMessage(q)
                if matches!(q.proposal(), Proposal::Remove(_)) =>
            {
                // Self-leave hygiene: only accept a Remove proposal targeting the sender's own account.
                let Some((_, (sender_acct, _))) = &sender else {
                    return Err(AdmissionDenied(ExternalJoinNotAllowed));
                };
                let Proposal::Remove(ref rem) = q.proposal() else {
                    return Err(CoreError::Codec);
                };
                let target_idx = rem.removed();
                let target = self
                    .group
                    .member_at(target_idx)
                    .ok_or(CoreError::NotInRoster)?;
                let (target_acct, _) = identity_of(&target.credential)?;
                if target_acct != *sender_acct {
                    return Err(PermissionDenied(PermissionReason::MissingCapability));
                }
                if self.policy.is_sole_owner(*sender_acct) {
                    return Err(PermissionDenied(PermissionReason::LastOwnerProtected));
                }
                // I4 + R2: keep distinct valid self-leave proposals for the same leaf (even
                // from the same sender), bounded by MAX_DEVICES_PER_ACCOUNT per target, and
                // deduplicate deterministically at commit time. Replacing an older proposal
                // would drop a message whose single-use MLS secret-tree key was already
                // consumed on receipt, allowing the server to strand a member in the
                // [A, B] delivery order if a peer commits A.
                let mut same_target_count = 0usize;
                for existing in self.group.pending_proposals() {
                    if existing.proposal_reference_ref() == q.proposal_reference_ref() {
                        return Err(CoreError::Codec);
                    }
                    if matches!(existing.proposal(), Proposal::Remove(r) if r.removed() == target_idx)
                    {
                        same_target_count += 1;
                    }
                }
                if same_target_count >= crate::MAX_DEVICES_PER_ACCOUNT {
                    return Err(CoreError::LimitExceeded {
                        what: "pending remove proposals",
                    });
                }
                let message = crate::wire::protocol(msg)?
                    .try_into_protocol_message()
                    .map_err(mls)?;
                self.group.process_message(p, message).map_err(mls)?;
                self.group
                    .store_pending_proposal(p.storage(), *q)
                    .map_err(mls)?;
                Ok(Vec::new())
            }
            _ => Err(CoreError::Codec),
        }
    }

    fn record_activity(
        &mut self,
        sender: Option<(Member, (AccountId, DeviceId))>,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Option<SpaceEvent>, CoreError> {
        if let Some((member, (account, device))) = sender {
            if let Some(view) = dir.view(&account) {
                let veto = view.received(
                    self.id,
                    (device, &member.signature_key),
                    (account == self.own_account).then_some(self.signer.as_ref()),
                    now,
                    crypto,
                    sink,
                )?;
                return Ok(veto.map(SpaceEvent::BroadcastPendingVeto));
            }
        }
        Ok(None)
    }

    // Resolve indices against the pre-commit tree. A merged tree can reuse
    // the same index for a new leaf. Publish only once the merge succeeds.
    fn removal_events(
        &self,
        indices: impl Iterator<Item = LeafNodeIndex>,
        by: DeviceId,
        sink: &dyn SecurityEventSink,
    ) -> Result<Vec<SecurityEvent>, CoreError> {
        if !sink.wants_events() {
            return Ok(Vec::new());
        }
        let mut accounts = BTreeMap::<AccountId, Vec<DeviceId>>::new();
        for index in indices {
            let m = self.group.member_at(index).ok_or(CoreError::NotInRoster)?;
            let (account, id) = identity_of(&m.credential)?;
            accounts.entry(account).or_default().push(id);
        }
        Ok(accounts
            .into_iter()
            .map(|(account, mut devices)| {
                devices.sort_unstable();
                SecurityEvent::DevicesRemoved {
                    space: self.id,
                    account,
                    devices,
                    by,
                }
            })
            .collect())
    }

    fn events(
        &self,
        commit: &StagedCommit,
        rule: SpaceRule,
        policy: &SpacePolicy,
    ) -> Result<Vec<SpaceEvent>, CoreError> {
        let mut before = BTreeSet::new();
        let mut after = BTreeSet::new();
        let removed: BTreeSet<_> = commit
            .remove_proposals()
            .map(|q| q.remove_proposal().removed())
            .collect();
        for m in self.group.members() {
            let (owner, _) = identity_of(&m.credential)?;
            before.insert(owner);
            if !removed.contains(&m.index) {
                after.insert(owner);
            }
        }
        for q in commit.add_proposals() {
            after.insert(identity_of(q.add_proposal().key_package().leaf_node().credential())?.0);
        }
        if let Some(path) = commit.update_path_leaf_node() {
            after.insert(identity_of(path.credential())?.0);
        }
        let mut events: Vec<_> = before
            .difference(&after)
            .copied()
            .map(SpaceEvent::PersonRemoved)
            .chain(
                after
                    .difference(&before)
                    .copied()
                    .map(SpaceEvent::PersonAdded),
            )
            .collect();
        if rule != self.rule {
            events.push(SpaceEvent::RuleChanged)
        }
        if policy != &self.policy {
            events.push(SpaceEvent::PolicyChanged)
        }
        if events.is_empty() {
            events.push(SpaceEvent::Other)
        }
        Ok(events)
    }
}

#[cfg(test)]
mod rule_tests {
    use super::*;
    #[test]
    fn exact_extension_set() {
        let policy = SpacePolicy::genesis(AccountId([1; 32]), true, None).unwrap();
        let valid = space_extensions(SpaceRule::default(), &policy).unwrap();
        let mut entries: Vec<_> = valid.iter().cloned().collect();
        entries.reverse();
        read_space_extensions(
            &Extensions::from_vec(entries.clone()).unwrap(),
            SpaceId([0; 32]),
        )
        .unwrap();
        // Extra unknown extension rejected.
        entries.push(Extension::Unknown(
            SPACE_POLICY_EXT + 2,
            UnknownExtension(vec![1]),
        ));
        assert_eq!(
            read_space_extensions(&Extensions::from_vec(entries).unwrap(), SpaceId([0; 32])),
            Err(CoreError::Codec)
        );
        // Missing 0xF0A2 rejected.
        let missing_policy = Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(RULE)],
                &[],
                &[],
            )),
            Extension::Unknown(RULE, UnknownExtension(vec![1])),
        ])
        .unwrap();
        assert_eq!(
            read_space_extensions(&missing_policy, SpaceId([0; 32])),
            Err(CoreError::Codec)
        );
        // Missing RequiredCapabilities rejected.
        let missing_req = Extensions::from_vec(vec![
            Extension::Unknown(RULE, UnknownExtension(vec![1])),
            Extension::Unknown(
                SPACE_POLICY_EXT,
                UnknownExtension(policy.tls_serialize_detached().unwrap()),
            ),
        ])
        .unwrap();
        assert_eq!(
            read_space_extensions(&missing_req, SpaceId([0; 32])),
            Err(CoreError::Codec)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_pending_commit_epoch_mismatch_does_not_merge() {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let device = Device::generate(&p, account).unwrap();
        let now = TimeSample {
            wall_secs: 1,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let mut space = Space::create(&p, &device, SpaceRule::default(), now).unwrap();
        assert_eq!(space.epoch(), 0);

        space.stage_update(&p, &device, 0).unwrap();
        assert_eq!(space.pending_history_key.as_ref().map(|k| k.epoch), Some(1));
        // Simulate a desynced pending_history_key epoch: merge must reject before merging the group.
        space.pending_history_key = Some(HistoryKey::from_bytes(space.id(), 99, [0x11; 32]));

        assert_eq!(
            space.merge_pending_commit(&p).unwrap_err(),
            CoreError::HistoryWrapInvalid
        );
        assert_eq!(space.epoch(), 0);
        assert!(space.group.pending_commit().is_some());
    }

    #[test]
    fn local_commit_does_not_replace_a_staged_one() {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let device = Device::generate(&p, account).unwrap();
        let now = TimeSample {
            wall_secs: 1,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let mut space = Space::create(&p, &device, SpaceRule::default(), now).unwrap();
        space.stage_update(&p, &device, 0).unwrap();
        let staged = |space: &Space| {
            let commit = space.group.pending_commit().unwrap();
            commit.group_context().confirmed_transcript_hash().to_vec()
        };
        let before = staged(&space);
        assert_eq!(
            space.stage_update(&p, &device, 0).err(),
            Some(CoreError::Mls("space group operation failed"))
        );
        assert_eq!(staged(&space), before);
        space.merge_pending_commit_at(&p, now).unwrap();
        assert_eq!(space.epoch(), 1);
    }

    #[test]
    fn m7_selector_skips_cross_account_and_sole_owner_remove_proposals() {
        use crate::{
            account::Account, generate_recovery_key, permissions::ROLE_GUEST, roster::RosterView,
        };
        let now = TimeSample {
            wall_secs: 100_000,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let mk = |now: TimeSample| {
            let p = Provider::new().unwrap();
            let acct = AccountId::random(p.rand()).unwrap();
            let dev = Device::generate(&p, acct).unwrap();
            let (code, rec_pk) = generate_recovery_key(&p).unwrap();
            let seal_pk = code.seal_keypair(acct, p.crypto()).unwrap().public;
            let (account, _) = Account::create(&p, &dev, rec_pk, seal_pk, None, now).unwrap();
            (p, dev, account)
        };
        let (p_owner, dev_owner, mut acct_owner) = mk(now);
        let (p_guest, dev_guest, mut acct_guest) = mk(now);
        let (p_carol, dev_carol, mut acct_carol) = mk(now);

        let mut dir: BTreeMap<AccountId, RosterView> = BTreeMap::from([
            (dev_owner.account, acct_owner.roster().clone()),
            (dev_guest.account, acct_guest.roster().clone()),
            (dev_carol.account, acct_carol.roster().clone()),
        ]);

        let mut s_owner = Space::create(&p_owner, &dev_owner, SpaceRule::default(), now).unwrap();
        let c1 = s_owner
            .add_person_with_role(
                &p_owner,
                &dev_owner,
                0,
                acct_guest.roster(),
                vec![dev_guest.key_package(&p_guest).unwrap()],
                ROLE_GUEST,
                now,
            )
            .unwrap();
        let mut s_guest = Space::join(
            &p_guest,
            &dev_guest,
            c1.welcome.as_ref().unwrap(),
            &mut dir,
            now,
        )
        .unwrap();
        let c2 = s_owner
            .add_person(
                &p_owner,
                &dev_owner,
                0,
                acct_carol.roster(),
                vec![dev_carol.key_package(&p_carol).unwrap()],
                now,
            )
            .unwrap();
        s_guest
            .process(&p_guest, &c2.commit, &mut dir, now)
            .unwrap();
        let mut s_carol = Space::join(
            &p_carol,
            &dev_carol,
            c2.welcome.as_ref().unwrap(),
            &mut dir,
            now,
        )
        .unwrap();

        // 1. Cross-account Remove proposal (guest targeting carol) injected directly into s_owner's
        //    pending queue -> selector at space.rs:688 MUST skip it so Carol is NOT evicted.
        let carol_idx = s_guest
            .group
            .members()
            .find(|m| m.signature_key.as_slice() == dev_carol.public_key())
            .unwrap()
            .index;
        let (cross_prop, _) = s_guest
            .group
            .propose_remove_member(&p_guest, dev_guest.signer(), carol_idx)
            .unwrap();
        let cross_msg = crate::wire::protocol(&encode(&cross_prop).unwrap())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let ProcessedMessageContent::ProposalMessage(q_cross) = s_owner
            .group
            .process_message(&p_owner, cross_msg)
            .unwrap()
            .into_content()
        else {
            panic!("expected ProposalMessage");
        };
        s_owner
            .group
            .store_pending_proposal(p_owner.storage(), *q_cross)
            .unwrap();

        let refresh1 = s_owner
            .self_update(&p_owner, &dev_owner, &mut dir, now)
            .unwrap();
        s_carol
            .process(&p_carol, &refresh1.commit, &mut dir, now)
            .unwrap();
        s_guest
            .process(&p_guest, &refresh1.commit, &mut dir, now)
            .unwrap();

        // 2. Sole-owner self-leave Remove proposal injected directly into s_carol's pending queue
        //    -> selector (last-owner guard) MUST skip it so self_update succeeds and owner stays.
        let owner_idx = s_owner.group.own_leaf_index();
        let (owner_prop, _) = s_owner
            .group
            .propose_remove_member(&p_owner, dev_owner.signer(), owner_idx)
            .unwrap();
        let owner_msg = crate::wire::protocol(&encode(&owner_prop).unwrap())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let ProcessedMessageContent::ProposalMessage(q_owner) = s_carol
            .group
            .process_message(&p_carol, owner_msg)
            .unwrap()
            .into_content()
        else {
            panic!("expected ProposalMessage");
        };
        s_carol
            .group
            .store_pending_proposal(p_carol.storage(), *q_owner)
            .unwrap();

        let refresh2 = s_carol
            .self_update(&p_carol, &dev_carol, &mut dir, now)
            .unwrap();
        s_owner
            .process(&p_owner, &refresh2.commit, &mut dir, now)
            .unwrap();
        assert_eq!(s_owner.epoch(), s_carol.epoch());
    }
}
