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
        OwnerRemovalCommitment, OwnerRemovalRecord, RoleDef, SpaceCommitAad, SpacePolicy, Subject,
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

const RULE: u16 = 0xF0A1;

pub(crate) fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![GOTTHARD_SUITE])
        .credentials(vec![CredentialType::Basic])
        .extensions(vec![
            ExtensionType::Unknown(RULE),
            ExtensionType::Unknown(SPACE_POLICY_EXT),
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
/// `RequiredCapabilities([0xF0A1, 0xF0A2])`, `0xF0A1 SpaceRule`, and `0xF0A2 SpacePolicy`.
pub(crate) fn space_extensions(
    rule: SpaceRule,
    policy: &SpacePolicy,
) -> Result<Extensions<GroupContext>, CoreError> {
    policy.validate()?;
    let rule_byte = match rule.history_for_new_people {
        HistoryAccess::Allow => 1,
        HistoryAccess::Deny => 0,
    };
    let policy_bytes = encode(policy)?;
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[
                ExtensionType::Unknown(RULE),
                ExtensionType::Unknown(SPACE_POLICY_EXT),
            ],
            &[],
            &[],
        )),
        Extension::Unknown(RULE, UnknownExtension(vec![rule_byte])),
        Extension::Unknown(SPACE_POLICY_EXT, UnknownExtension(policy_bytes)),
    ])
    .map_err(mls)
}

/// Read and strictly validate the exact `[0xF0A1, 0xF0A2]` GroupContext extension set.
/// Rejects missing, malformed, or extra unknown extensions.
pub(crate) fn read_space_extensions(
    ctx: &Extensions<GroupContext>,
) -> Result<(SpaceRule, SpacePolicy), CoreError> {
    if ctx.iter().take(4).count() != 3 {
        return Err(CoreError::Codec);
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
    let expected = space_extensions(rule, &policy)?;
    if !expected
        .iter()
        .all(|want| ctx.iter().any(|ext| ext == want))
    {
        return Err(CoreError::Codec);
    }
    Ok((rule, policy))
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
    Application(Vec<u8>),
    Other,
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

    /// Create a sub-space by copying `parent`'s [`SpacePolicy`] once at creation (P7:
    /// `policy_seq = 0`, `pending = None`, no live inheritance).
    pub fn create_subspace(
        parent: &Space,
        p: &impl OpenMlsProvider,
        device: &Device,
        rule: SpaceRule,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        let policy = parent.policy().copy_for_subspace(device.account, 0)?;
        Self::create_with_policy(p, device, rule, policy, now)
    }

    pub(crate) fn encode_freshness(
        &self,
        out: &mut Vec<u8>,
        account: AccountId,
        device: DeviceId,
    ) -> Result<(), CoreError> {
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if identity_of(own.credential())? != (account, device) {
            return Err(CoreError::NotInRoster);
        }
        self.freshness
            .encode_group(out, self.id, self.epoch(), crate::MAX_GROUP_LEAVES)
    }

    pub(crate) fn from_saved_group(
        p: &impl OpenMlsProvider,
        device: &Device,
        saved: crate::freshness::SavedGroup,
        timers: crate::maintenance::SavedActivity,
    ) -> Result<Self, CoreError> {
        let id = saved.id;
        let group = MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
            .map_err(mls)?
            .ok_or(CoreError::Codec)?;
        crate::check_suite(group.ciphersuite())?;
        Self::check_local_member(&group, device.account, device.id, device.public_key())?;
        MembershipBudget::retained(&group, &BTreeSet::new())?;
        let (rule, policy) = read_space_extensions(group.extensions())?;
        let freshness = saved.into_freshness(&group)?;
        let mut history = HistoryChain::new();
        history.insert(HistoryKey::current(&group, id, p.crypto())?);
        Ok(Self {
            activity: timers.bind(&group)?,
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
    ) -> Result<(), CoreError> {
        Self::check_local_member(&self.group, account, device, key)?;
        self.activity.encode(out, &self.group)
    }

    fn check_local_member(
        group: &MlsGroup,
        account: AccountId,
        device: DeviceId,
        key: &[u8],
    ) -> Result<(), CoreError> {
        let own = group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if !group.is_active()
            || identity_of(own.credential())? != (account, device)
            || own.signature_key().as_slice() != key
        {
            return Err(CoreError::NotInRoster);
        }
        Ok(())
    }

    fn actor_subject(&self, device: &Device) -> Subject {
        let agent = Subject::AgentDevice(device.id);
        if self.policy.assignment(&agent).is_some() {
            agent
        } else {
            Subject::Account(device.account)
        }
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
        owner: &mut RosterView,
        index: &crate::frontier::FrontierAccumulator,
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
            index,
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

        // Inspect pending self-leave Remove proposals to update SpacePolicy and sign any P2 records.
        let mut pending_removed: BTreeSet<LeafNodeIndex> = BTreeSet::new();
        let mut self_left_leaves: BTreeMap<AccountId, usize> = BTreeMap::new();
        for q in self.group.pending_proposals() {
            if let Proposal::Remove(r) = q.proposal() {
                let idx = r.removed();
                pending_removed.insert(idx);
                if let (Sender::Member(prop_idx), Some(target)) =
                    (q.sender(), self.group.member_at(idx))
                {
                    if let (Some(prop_m), Ok((target_acct, _))) = (
                        self.group.member_at(*prop_idx),
                        identity_of(&target.credential),
                    ) {
                        if identity_of(&prop_m.credential)?.0 == target_acct {
                            *self_left_leaves.entry(target_acct).or_default() += 1;
                        }
                    }
                }
            }
        }

        let mut remaining_accounts = BTreeSet::new();
        for m in self
            .group
            .members()
            .filter(|m| !pending_removed.contains(&m.index))
        {
            remaining_accounts.insert(identity_of(&m.credential)?.0);
        }

        let self_left_accounts: BTreeSet<AccountId> = self_left_leaves
            .into_keys()
            .filter(|acct| !remaining_accounts.contains(acct))
            .collect();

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

        let (records, aad_bytes) =
            self.build_owner_removal_aad(p, device, roster_version, &removed_owners)?;
        let removals = self.removal_events(pending_removed.iter().copied(), device.id, sink)?;

        let commit = self.stage(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            new_policy.as_ref(),
            aad_bytes,
            records,
            true,
        )?;
        let pending = self.group.pending_commit().ok_or_else(|| mls(()))?;
        let aad_slice = if removed_owners.is_empty() {
            Vec::new()
        } else {
            let commitments = commit
                .owner_removal_records
                .iter()
                .map(|r| {
                    Ok(OwnerRemovalCommitment {
                        removed_owner: r.tbs.removed_owner,
                        record_hash: r.object_hash(p.crypto())?,
                    })
                })
                .collect::<Result<Vec<_>, CoreError>>()?;
            encode(&SpaceCommitAad {
                owner_removals: commitments,
                frontiers: Vec::new(),
            })?
        };
        if let Err(error) = admit_with_context(
            pending,
            &self.group,
            Some((device.account, device.id)),
            &aad_slice,
            dir,
            now,
        ) {
            self.clear_pending_commit(p)?;
            return Err(error);
        }
        self.merge_pending_commit_at(p, now)?;
        for event in removals {
            sink.emit(event);
        }
        for owner in removed_owners {
            sink.emit(SecurityEvent::OwnerRemoved {
                space: self.id,
                account: owner,
                by: device.account,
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
        let roster_version = dir
            .view(&device.account)
            .ok_or(CoreError::AuthorUnknown)?
            .effective(now)
            .version;
        self.commit_pending_proposals(p, device, roster_version, dir, now, &mut NoopSink)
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
        let (rule, policy) = read_space_extensions(gi.group_context().extensions())?;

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
        let mut seen = BTreeSet::<(AccountId, DeviceId)>::new();
        let mut account_present = policy
            .assignment(&Subject::Account(device.account))
            .is_some();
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
            let (rule, policy) = read_space_extensions(staged.group_context().extensions())?;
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
        let (id, rule, policy, group) = match result {
            Ok(ok) => {
                kp_guard.consume();
                ok
            }
            Err(err) => {
                kp_guard.restore()?;
                return Err(err);
            }
        };
        let h = HistoryKey::current(&group, id, p.crypto())?;
        let mut history = HistoryChain::new();
        history.insert(h);
        Ok(Self {
            freshness: Freshness::new(now),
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
                    expires_at: None,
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

        self.activity.observe(now);
        self.commit(
            p,
            device,
            roster_version,
            kps,
            vec![],
            None,
            new_policy.as_ref(),
            &[],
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

    pub fn remove_person(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        account: AccountId,
    ) -> Result<SpaceCommit, CoreError> {
        self.remove_person_with_events(p, device, roster_version, account, &mut NoopSink)
    }

    /// Remove all leaves of `account` and clear any explicit role assignment from `0xF0A2`.
    /// When removing a `ROLE_OWNER` (P2), signs an [`OwnerRemovalRecord`], commits its hash in
    /// `SpaceCommitAad`, returns it in [`SpaceCommit::owner_removal_records`], and emits
    /// `SecurityEvent::OwnerRemoved` after merge.
    pub fn remove_person_with_events(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        account: AccountId,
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
        self.activity.observe(now);
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            remove,
            None,
            None,
            &[],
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
        self.activity.observe(now);
        self.commit(
            p,
            device,
            roster_version,
            add,
            remove,
            None,
            new_policy.as_ref(),
            &[],
            sink,
        )
        .map(Some)
    }

    /// Change the `0xF0A1` history rule (requires `rule.history`).
    pub fn change_rule(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        rule: SpaceRule,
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
            &mut NoopSink,
        )
    }

    /// Assign or update `subject`'s role in `0xF0A2 SpacePolicy` (requires `role.assign`
    /// and both old and new roles within the actor's ceiling).
    #[allow(clippy::too_many_arguments)]
    pub fn assign_role(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        subject: Subject,
        role_id: u16,
        expires_at: Option<u64>,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let actor = self.actor_subject(device);
        let mut candidate = self.policy.clone();
        candidate.policy_seq = candidate
            .policy_seq
            .checked_add(1)
            .ok_or(PermissionDenied(PermissionReason::InvalidPolicyDiff))?;
        let omit_default = matches!(subject, Subject::Account(_))
            && role_id == candidate.default_role
            && !candidate.auto_promote
            && expires_at.is_none();
        if omit_default {
            candidate.assignments.retain(|a| a.subject != subject);
        } else if let Some(a) = candidate
            .assignments
            .iter_mut()
            .find(|a| a.subject == subject)
        {
            a.role_id = role_id;
            a.expires_at = expires_at;
        } else {
            let since = (candidate.auto_promote && matches!(subject, Subject::Account(_)))
                .then_some(candidate.policy_seq);
            candidate.assignments.push(Assignment {
                subject,
                role_id,
                expires_at,
                since_policy_seq: since,
            });
        }
        let live = self.current_accounts()?;
        let diff = check_policy_diff(&self.policy, &candidate, &actor, &live, &live)?;
        let commit = self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            None,
            Some(&candidate),
            &diff.removed_owners,
            sink,
        )?;
        for (subj, new_role) in diff.role_changes {
            sink.emit(SecurityEvent::RoleChanged {
                space: self.id,
                subject: subj,
                role_id: new_role,
                by: actor,
            });
        }
        Ok(commit)
    }

    /// Create or edit a non-`owner` role definition in `0xF0A2 SpacePolicy` (requires
    /// `role.define` and both old and new capabilities within the actor's ceiling).
    pub fn define_role(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        role: RoleDef,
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
            &mut NoopSink,
        )
    }

    /// Close/archive the space (requires `space.close`).
    pub fn close_space(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
    ) -> Result<SpaceCommit, CoreError> {
        let actor = self.actor_subject(device);
        if !self
            .policy
            .effective_caps(&actor)
            .has(GroupCaps::SPACE_CLOSE)
        {
            return Err(PermissionDenied(PermissionReason::MissingCapability));
        }
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            Some(SpaceRule {
                history_for_new_people: HistoryAccess::Deny,
            }),
            None,
            &[],
            &mut NoopSink,
        )
    }

    fn build_owner_removal_aad(
        &self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        removed_owners: &[AccountId],
    ) -> Result<(Vec<OwnerRemovalRecord>, Option<Vec<u8>>), CoreError> {
        if removed_owners.is_empty() {
            return Ok((Vec::new(), None));
        }
        let next_epoch = self.epoch().checked_add(1).ok_or(CoreError::Codec)?;
        let mut sorted: Vec<AccountId> = removed_owners.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut records = Vec::with_capacity(sorted.len());
        let mut commitments = Vec::with_capacity(sorted.len());
        for owner in sorted {
            let (record, hash) = OwnerRemovalRecord::sign(
                self.id,
                next_epoch,
                owner,
                device.signer(),
                device.author_ref(roster_version),
                p.crypto(),
            )?;
            records.push(record);
            commitments.push(OwnerRemovalCommitment {
                removed_owner: owner,
                record_hash: hash,
            });
        }
        let aad = SpaceCommitAad {
            owner_removals: commitments,
            frontiers: Vec::new(),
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
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let removals = self.removal_events(remove.iter().copied(), device.id, sink)?;
        let (records, aad_bytes) =
            self.build_owner_removal_aad(p, device, roster_version, removed_owners)?;
        let commit = self.stage(
            p,
            device,
            roster_version,
            add,
            remove,
            rule,
            policy,
            aad_bytes,
            records,
            false,
        )?;
        self.merge_pending_commit(p)?;
        for event in removals {
            sink.emit(event)
        }
        for &owner in removed_owners {
            sink.emit(SecurityEvent::OwnerRemoved {
                space: self.id,
                account: owner,
                by: device.account,
            });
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
    ) -> Result<SpaceCommit, CoreError> {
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
        let mut existing_accounts = BTreeSet::new();
        for m in self.group.members() {
            existing_accounts.insert(identity_of(&m.credential)?.0);
        }
        let mut builder = self
            .group
            .commit_builder()
            .consume_proposal_store(include_updates)
            .propose_adds(add)
            .propose_removals(remove)
            .force_self_update(true);
        if rule.is_some() || policy.is_some() {
            let next_rule = rule.unwrap_or(self.rule);
            let next_policy = policy.unwrap_or(&self.policy);
            builder = builder
                .propose_group_context_extensions(space_extensions(next_rule, next_policy)?)
                .map_err(mls)?;
        }
        if let Some(aad) = commit_aad {
            builder = builder.with_aad(aad);
        }
        let bundle = builder
            .load_psks(p.storage())
            .map_err(mls)?
            .build(p.rand(), p.crypto(), device.signer(), |_| true)
            .map_err(mls)?
            .stage_commit(p)
            .map_err(mls)?;
        let result = (|| {
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            let next_epoch = staged.group_context().epoch().as_u64();
            let h_next = HistoryKey::from_staged(staged, self.id, next_epoch, p.crypto())?;
            let mut adds_new_person = false;
            for q in staged.add_proposals() {
                let owner = identity_of(q.add_proposal().key_package().leaf_node().credential())?.0;
                if !existing_accounts.contains(&owner) {
                    adds_new_person = true;
                    break;
                }
            }
            let (staged_rule, _) = read_space_extensions(staged.group_context().extensions())?;
            // TODO(m1): receivers do not yet record Deny break epochs; before any Q1.2
            // wrap-repair path is added, compute and persist break epochs in process_with_events
            // so repair refuses to bridge a Deny join edge.
            let deny_join = adds_new_person
                && (self.rule.history_for_new_people == HistoryAccess::Deny
                    || staged_rule.history_for_new_people == HistoryAccess::Deny);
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
        self.group.merge_pending_commit(p).map_err(mls)?;
        self.activity.reconcile(&self.group, &removed, refreshed);
        self.freshness.forget_removed(removed);
        let (rule, policy) = read_space_extensions(self.group.extensions())?;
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
                let (rule, policy) = read_space_extensions(commit.group_context().extensions())?;
                let mut events = self.events(&commit, rule, &policy)?;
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
                trial.merge_staged_commit(p, *commit).map_err(mls)?;
                self.activity.observe(now);
                if let Some((member, _)) = &sender {
                    self.activity.received(member.index, now);
                }
                self.activity.reconcile(&trial, &removed, refreshed);
                self.freshness.forget_removed(removed);
                self.group = trial;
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
                if let Some((by_acct, _)) = outcome.committer {
                    for removed_owner in outcome.removed_owners {
                        sink.emit(SecurityEvent::OwnerRemoved {
                            space: self.id,
                            account: removed_owner,
                            by: by_acct,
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
                if self.group.pending_proposals().any(
                    |p| matches!(p.proposal(), Proposal::Remove(r) if r.removed() == target_idx),
                ) {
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
        read_space_extensions(&Extensions::from_vec(entries.clone()).unwrap()).unwrap();
        // Extra unknown extension rejected.
        entries.push(Extension::Unknown(
            SPACE_POLICY_EXT + 1,
            UnknownExtension(vec![1]),
        ));
        assert_eq!(
            read_space_extensions(&Extensions::from_vec(entries).unwrap()),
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
            read_space_extensions(&missing_policy),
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
        assert_eq!(read_space_extensions(&missing_req), Err(CoreError::Codec));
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
}
