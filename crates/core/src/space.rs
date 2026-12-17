//! Shared MLS groups. The history rule travels in the authenticated GroupContext.
use crate::freshness::Freshness;
use crate::store::lineage::{Membership, Own};
use crate::trial::{AccountReceiveStorage, ReceiveProvider, Trial};
use crate::{
    device::{identity_of, Device},
    events::{NoopSink, SecurityEvent, SecurityEventSink},
    history::{wrap, HistoryChain, HistoryKey, WrappedHistoryKey},
    policy::{
        admit, check_add, check_archived_leaf, check_cover, check_group_info_signer, check_member,
        listed, MembershipBudget, RosterDirectory,
    },
    roster::RosterView,
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied},
    DeviceId, SpaceId, TimeSample, GOTTHARD_SUITE,
};
use crate::{
    limits,
    maintenance::{changes, check_update, GroupActivity},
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

impl SpaceRule {
    fn extensions(self) -> Result<Extensions<GroupContext>, CoreError> {
        self.with_lineage(None)
    }

    fn with_lineage(
        self,
        lineage: Option<&UnknownExtension>,
    ) -> Result<Extensions<GroupContext>, CoreError> {
        let byte = match self.history_for_new_people {
            HistoryAccess::Allow => 1,
            HistoryAccess::Deny => 0,
        };
        let mut entries = vec![Extension::Unknown(RULE, UnknownExtension(vec![byte]))];
        let mut required = vec![ExtensionType::Unknown(RULE)];
        if let Some(body) = lineage {
            required.push(ExtensionType::Unknown(LINEAGE));
            entries.push(Extension::Unknown(LINEAGE, body.clone()));
        }
        entries.insert(
            0,
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &required,
                &[],
                &[],
            )),
        );
        Extensions::from_vec(entries).map_err(mls)
    }

    pub(crate) fn ordinary(
        old: &Extensions<GroupContext>,
        next: &Extensions<GroupContext>,
        id: SpaceId,
    ) -> Result<Self, CoreError> {
        if old.unknown(LINEAGE) != next.unknown(LINEAGE) {
            return Err(CoreError::SuccessorForkDetected);
        }
        Self::read(next, id)
    }

    pub(crate) fn read(ctx: &Extensions<GroupContext>, id: SpaceId) -> Result<Self, CoreError> {
        let lineage = ctx.unknown(LINEAGE);
        if ctx.iter().count() != 2 + usize::from(lineage.is_some()) {
            return Err(CoreError::Codec);
        }
        if let Some(body) = lineage {
            crate::history::bridge::Lineage::decode_for(&body.0, Some(id))?;
        }
        let ext = ctx.unknown(RULE).ok_or(CoreError::Codec)?;
        let history_for_new_people = match ext.0.as_slice() {
            [1] => HistoryAccess::Allow,
            [0] => HistoryAccess::Deny,
            _ => return Err(CoreError::Codec),
        };
        let rule = Self {
            history_for_new_people,
        };
        // Check the complete set, including RequiredCapabilities. Only the
        // rule byte may vary, even when MLS supports additional extensions.
        let allowed = rule.with_lineage(lineage)?;
        if !allowed
            .iter()
            .all(|expected| ctx.iter().any(|ext| ext == expected))
        {
            return Err(CoreError::Codec);
        }
        Ok(rule)
    }
}

pub struct SpaceCommit {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    /// History wrap for `e -> e+1` (`None` when adding a new person under `Deny`).
    /// For staged commits (`stage_update`), publish this wrap only after the commit
    /// wins the epoch and `merge_pending_commit_at` succeeds.
    pub history_wrap: Option<WrappedHistoryKey>,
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
    Application(Vec<u8>),
    Other,
}

pub struct Space {
    pub(crate) local_table: crate::device::LocalTable,
    freshness: Freshness,
    own_account: AccountId,
    signer: std::sync::Arc<crate::device::SignatureKeyPair>,
    activity: GroupActivity,
    group: MlsGroup,
    id: SpaceId,
    membership: Membership,
    rule: SpaceRule,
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

fn same_members(expected: &[Member], mut actual: impl Iterator<Item = Member>) -> bool {
    for a in expected {
        let Some(b) = actual.next() else {
            return false;
        };
        if a.index != b.index
            || a.credential != b.credential
            || a.signature_key != b.signature_key
            || a.encryption_key != b.encryption_key
        {
            return false;
        }
    }
    actual.next().is_none()
}

impl Space {
    /// An account group is never upgraded into a space. Refuse a space that
    /// names one held here as an ancestor, at any depth. The stored group
    /// decides: only a space carries a rule.
    fn check_no_account_ancestor(
        next: &Extensions<GroupContext>,
        p: &impl OpenMlsProvider,
    ) -> Result<(), CoreError> {
        let mut bytes = next.unknown(LINEAGE).map(|e| e.0.as_slice());
        while let Some(body) = bytes {
            let claim = crate::history::bridge::Lineage::decode_exact(body)?;
            let old = GroupId::from_slice(&claim.fields.old_space.0);
            let held = MlsGroup::load(p.storage(), &old).map_err(mls)?;
            if held.is_some_and(|g| g.extensions().unknown(RULE).is_none()) {
                return Err(CoreError::SuccessorForkDetected);
            }
            bytes = claim.prev_lineage;
        }
        Ok(())
    }

    /// A retired space keeps its successor after the app deletes its MLS state, an
    /// upgraded one keeps its origin, and an accepted upgrade owns its target ID until
    /// it ends. Refuse a group that contradicts this before it is stored. Without a
    /// live account nothing would be recorded and the space could never be upgraded.
    fn check_admission(
        id: SpaceId,
        suite: Ciphersuite,
        extensions: &Extensions<GroupContext>,
        device: &Device,
    ) -> Result<(), CoreError> {
        let table = device.local_table().upgrade();
        let table = table.ok_or(CoreError::AccountRequired)?;
        let lineage = extensions.unknown(LINEAGE).map(|e| e.0.as_slice());
        let table = table.lock().map_err(mls)?;
        if table.reserved(id) {
            return Err(CoreError::SuccessorForkDetected);
        }
        table.check_origin(id, suite, lineage)
    }

    /// Repeat the admission rules directly before a group is stored. The roster lookups
    /// before it run app code, and an upgrade can take the ID meanwhile. OpenMLS
    /// looks for an existing group only when it opens a Welcome.
    fn check_still_free(
        id: SpaceId,
        suite: Ciphersuite,
        extensions: &Extensions<GroupContext>,
        device: &Device,
        p: &impl OpenMlsProvider,
    ) -> Result<(), CoreError> {
        if MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
            .map_err(mls)?
            .is_some()
        {
            return Err(mls(()));
        }
        Self::check_admission(id, suite, extensions, device)
    }

    /// A space still active here is upgraded through its own ReInit. Until then
    /// refuse a group that names it as direct predecessor. The stored group
    /// decides, because the account may not have listed it yet.
    fn check_predecessor_upgraded(
        next: &Extensions<GroupContext>,
        p: &impl OpenMlsProvider,
    ) -> Result<(), CoreError> {
        let Some(body) = next.unknown(LINEAGE) else {
            return Ok(());
        };
        let space = crate::history::bridge::Lineage::decode_exact(&body.0)?
            .fields
            .old_space;
        let held = MlsGroup::load(p.storage(), &GroupId::from_slice(&space.0)).map_err(mls)?;
        // Only a space can be upgraded into a space, so no account group matches.
        if held.is_some_and(|g| g.is_active() && g.extensions().unknown(RULE).is_some()) {
            return Err(CoreError::PredecessorUpgradePending { space });
        }
        Ok(())
    }

    /// Every admission is a membership of its own, with a list that starts here.
    fn register_admission(self) -> Result<Self, CoreError> {
        if let Some(shared) = self.local_table.upgrade() {
            let mut table = shared.lock().map_err(mls)?;
            table.observe_content_group(&self.group)?;
            table.begin(self.own(), self.epoch(), Default::default());
        }
        Ok(self)
    }

    pub(crate) fn own(&self) -> Own {
        (self.id, self.membership)
    }

    /// The table follows the epoch, so it knows what this membership has reached.
    fn note_epoch(&self) {
        if let Some(shared) = self.local_table.upgrade() {
            let mut table = shared.lock().unwrap_or_else(|p| p.into_inner());
            table.hold(self.own(), self.epoch());
        }
    }

    /// The device needs its live [`Account`](crate::account::Account) first, as it does
    /// for joining. Otherwise this returns [`CoreError::AccountRequired`].
    pub fn create(
        p: &impl OpenMlsProvider,
        device: &Device,
        rule: SpaceRule,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        let id = SpaceId::random(p.rand())?;
        let extensions = rule.extensions()?;
        Self::check_admission(id, GOTTHARD_SUITE, &extensions, device)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(GOTTHARD_SUITE)
            .capabilities(capabilities())
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .with_group_context_extensions(extensions)
            .build();
        let group = MlsGroup::new_with_group_id(
            p,
            device.signer(),
            &config,
            GroupId::from_slice(&id.0),
            device.credential_with_key(),
        )
        .map_err(mls)?;
        Self::from_admitted_group(group, id, rule, device, now, p)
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
                // The upgrade of this parent lost, so its target is free again.
                if let Some(shared) = self.local_table.upgrade() {
                    let mut table = shared.lock().unwrap_or_else(|p| p.into_inner());
                    table.release_target(self.own());
                }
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
            .encode_group(out, self.own(), epoch, crate::MAX_GROUP_LEAVES)
    }

    pub(crate) fn from_saved_group(
        p: &impl OpenMlsProvider,
        device: &Device,
        saved: crate::freshness::SavedGroup,
        timers: crate::maintenance::SavedActivity,
        frozen: Option<&crate::migration::FrozenLineage>,
    ) -> Result<Self, CoreError> {
        let (id, membership) = (saved.id, saved.membership);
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
        let rule = SpaceRule::read(group.extensions(), id)?;
        let freshness = saved.into_freshness(&group)?;
        let mut history = HistoryChain::new();
        if !suspended {
            history.insert(HistoryKey::current(&group, id, p.crypto())?);
        }
        Ok(Self {
            activity: timers.bind(&group)?,
            watched: Default::default(),
            lineage_floor: None,
            membership,
            own_account: device.account,
            group,
            id,
            local_table: device.local_table(),
            signer: device.shared_signer(),
            rule,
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

    pub fn due_self_update(&self, now: TimeSample) -> bool {
        self.group.is_active() && self.activity.due(now)
    }

    pub fn stale_devices(&self, now: TimeSample) -> Vec<LeafNodeIndex> {
        self.activity.stale(now)
    }

    /// Only an owning device may sign an account-roster expiry. The caller
    /// distributes the signed successor and then calls
    /// [`crate::account::Account::install_stored`]; this never stages an MLS Remove.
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
        self.activity
            .stale_since(target, now)
            .ok_or(CoreError::NotInRoster)?;
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        let member = self.group.member_at(target).ok_or(CoreError::NotInRoster)?;
        let (account, id) = identity_of(&member.credential)?;
        owner.roster().effective_with_events(now, p.crypto(), sink);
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
        owner.propose_expiry(id, device.signer(), &index, now, p.crypto(), sink)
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

    pub fn self_update(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<SpaceCommit, CoreError> {
        let own = self
            .group
            .member_at(self.group.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        check_member(&own, dir, now)?;
        let roster_version = dir
            .view(&device.account)
            .ok_or(CoreError::AuthorUnknown)?
            .effective(now)
            .version;
        let commit = self.stage(p, device, roster_version, vec![], vec![], None, true)?;
        let pending = self.group.pending_commit().ok_or_else(|| mls(()))?;
        if let Err(error) = admit(pending, &self.group, dir, now) {
            self.clear_pending_commit(p)?;
            return Err(error);
        }
        self.merge_pending_commit_at(p, now)?;
        Ok(commit)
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
    pub fn history(&self) -> &HistoryChain {
        &self.history
    }
    /// Install recovered space history keys for reading items from older epochs.
    pub fn history_mut(&mut self) -> &mut HistoryChain {
        &mut self.history
    }
    pub fn current_history_key(&self) -> Option<&HistoryKey> {
        self.history.known(self.id, self.epoch())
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
    /// the archived group to hold this very device or nobody but its person (otherwise a
    /// member has to add it, `ExternalJoinNotAllowed`), and the `GroupInfo` signer leaf to be
    /// in the current effective roster (non-signer leaves are authenticated against the
    /// trusted roster history).
    pub fn rejoin_external<P: OpenMlsProvider>(
        p: &P,
        device: &Device,
        group_info: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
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
    pub fn rejoin_external_for_recovery<P: OpenMlsProvider>(
        p: &P,
        device: &Device,
        group_info: &[u8],
        expected_space: SpaceId,
        expected_epoch: u64,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        Self::rejoin_external_inner(
            p,
            device,
            group_info,
            Some((expected_space, expected_epoch)),
            dir,
            now,
        )
    }

    fn rejoin_external_inner<P: OpenMlsProvider>(
        p: &P,
        device: &Device,
        group_info: &[u8],
        expected: Option<(SpaceId, u64)>,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<(Space, Vec<u8>), CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        let recovery = expected.is_some();
        let gi = crate::wire::decode_group_info(group_info, crate::MAX_GROUP_LEAVES)?;
        let id = SpaceId::from_group_id(gi.group_id())?;
        let rule = SpaceRule::read(gi.group_context().extensions(), id)?;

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
        let context = gi.group_context();
        Self::check_admission(id, context.ciphersuite(), context.extensions(), device)?;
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
        let (mut own_place, mut alone) = (false, true);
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
            alone &= owner == device.account;
            own_place |= (owner, device_id) == (device.account, device.id)
                && leaf.signature_key == device.public_key();
        }
        if !saw_signer {
            return Err(CoreError::Codec);
        }
        if !(own_place || alone) {
            return Err(denied);
        }
        let suite = gi.group_context().ciphersuite();
        let extensions = gi.group_context().extensions().clone();
        Self::check_no_account_ancestor(&extensions, p)?;

        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let params = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .build();
        // An error leaves nothing stored, so the caller can try again.
        let (space, commit) = p.storage().with_account_transaction(p, |storage| {
            let p = &ReceiveProvider {
                provider: p,
                storage,
            };
            let commit = MlsGroup::external_commit_builder()
                .with_config(config)
                // As in `wire::stage_welcome`: a silent member's expired package blocks nobody.
                .skip_lifetime_validation()
                .build_group(p, gi, device.credential_with_key())
                .map_err(mls)?
                .leaf_node_parameters(params)
                .load_psks(p.storage())
                .map_err(mls)?
                .build(p.rand(), p.crypto(), device.signer(), |_| true)
                .map_err(mls)?;
            Self::check_still_free(id, suite, &extensions, device, p)?;
            // Last, so that only an otherwise admissible group asks for a retry.
            Self::check_predecessor_upgraded(&extensions, p)?;
            let (group, bundle) = commit.finalize(p).map_err(mls)?;

            let commit = encode(bundle.commit())?;
            let space = Self::admitted(group, id, rule, device, now, p)?;
            Ok((space, commit))
        })?;
        Ok((space.register_admission()?, commit))
    }

    /// Join from an invitation. A refusal stores no group and keeps the KeyPackage.
    ///
    /// Retry after [`CoreError::PredecessorUpgradePending`] once this device has
    /// processed the upgrade of the named space. [`CoreError::SuccessorForkDetected`]
    /// is final: the ID belongs to a retired space or to an upgrade that this device
    /// has accepted, and only the migration path may store that upgrade's group.
    ///
    /// Make one call at a time for each device, also while `dir` looks up a roster.
    /// The ID is checked again before the group is stored, but check and store are
    /// two steps.
    pub fn join<P: OpenMlsProvider>(
        p: &P,
        device: &Device,
        welcome: &[u8],
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
    ) -> Result<Self, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        // Pass 1: open the invitation in a transaction that is always discarded
        // so we learn the members without consuming the key package or holding
        // the storage lock while calling the app's RosterDirectory.
        const PEEK_ABORT: &str = "welcome peek";
        let mut peeked = None;
        let peek_err: Result<(), CoreError> = p.storage().with_account_transaction(p, |storage| {
            let p = &ReceiveProvider {
                provider: p,
                storage,
            };
            let (staged, kp_guard) =
                crate::wire::stage_welcome(p, welcome, crate::MAX_GROUP_LEAVES)?;
            let id = SpaceId::from_group_id(staged.group_context().group_id());
            let own_leaf = staged.own_leaf_index();
            let members: Vec<Member> = staged.members().collect();
            let context = staged.group_context();
            let (suite, extensions) = (context.ciphersuite(), context.extensions().clone());
            kp_guard.restore()?;
            let id = id?;
            peeked = Some((id, suite, extensions, own_leaf, members));
            Err(CoreError::Mls(PEEK_ABORT))
        });
        let (peek_id, suite, extensions, peek_own, peek_members) = match (peek_err, peeked) {
            (Err(CoreError::Mls(PEEK_ABORT)), Some(data)) => data,
            (Err(err), _) => return Err(err),
            (Ok(()), _) => return Err(CoreError::Mls("welcome peek transaction committed")),
        };

        // Check membership against the caller's directory outside any storage
        // transaction so directory implementations that read MLS storage or
        // query the network cannot deadlock or hold the storage lock across I/O.
        Self::check_admission(peek_id, suite, &extensions, device)?;
        SpaceRule::read(&extensions, peek_id)?;
        let mut devices = BTreeMap::<AccountId, BTreeSet<DeviceId>>::new();
        let mut own = false;
        for m in &peek_members {
            let (account, id) = check_member(m, dir, now)?;
            if !devices.entry(account).or_default().insert(id) {
                return Err(AdmissionDenied(IncompleteDeviceSet));
            }
            if m.index == peek_own {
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

        // Pass 2: perform the real join in a second transaction without calling
        // `dir`, verifying the invitation still produces the exact members that
        // `dir` approved before consuming the key package and committing.
        let space = p.storage().with_account_transaction(p, |storage| {
            let p = &ReceiveProvider {
                provider: p,
                storage,
            };
            Self::check_still_free(peek_id, suite, &extensions, device, p)?;
            let (staged, kp_guard) =
                crate::wire::stage_welcome(p, welcome, crate::MAX_GROUP_LEAVES)?;
            let result = (|| {
                let id = SpaceId::from_group_id(staged.group_context().group_id())?;
                let context = staged.group_context();
                Self::check_still_free(id, context.ciphersuite(), context.extensions(), device, p)?;
                let rule = SpaceRule::read(context.extensions(), id)?;
                if id != peek_id
                    || staged.own_leaf_index() != peek_own
                    || !same_members(&peek_members, staged.members())
                {
                    return Err(AdmissionDenied(IncompleteDeviceSet));
                }
                if !staged.members().any(|m| {
                    m.index == staged.own_leaf_index()
                        && m.signature_key == device.public_key()
                        && identity_of(&m.credential) == Ok((device.account, device.id))
                }) {
                    return Err(AdmissionDenied(KeyNotInRoster));
                }
                Self::check_no_account_ancestor(context.extensions(), p)?;
                // Last, so that only an otherwise admissible group asks for a retry.
                Self::check_predecessor_upgraded(context.extensions(), p)?;
                let group = staged.into_group(p).map_err(mls)?;
                Ok((id, rule, group))
            })();
            let (id, rule, group) = match result {
                Ok(ok) => {
                    kp_guard.consume();
                    ok
                }
                Err(err) => {
                    kp_guard.restore()?;
                    return Err(err);
                }
            };
            Self::admitted(group, id, rule, device, now, p)
        })?;
        space.register_admission()
    }

    pub(crate) fn from_admitted_group(
        group: MlsGroup,
        id: SpaceId,
        rule: SpaceRule,
        device: &Device,
        now: TimeSample,
        p: &impl OpenMlsProvider,
    ) -> Result<Self, CoreError> {
        Self::admitted(group, id, rule, device, now, p)?.register_admission()
    }

    /// Inside a storage transaction. Call [`Self::register_admission`] only after the commit,
    /// so that a failed one leaves no membership in the table.
    fn admitted(
        group: MlsGroup,
        id: SpaceId,
        rule: SpaceRule,
        device: &Device,
        now: TimeSample,
        p: &impl OpenMlsProvider,
    ) -> Result<Self, CoreError> {
        Self::check_local_member(&group, device.account, device.id, device.public_key())?;
        let h = HistoryKey::current(&group, id, p.crypto())?;
        let mut history = HistoryChain::new();
        history.insert(h);
        Ok(Self {
            freshness: Freshness::new(now),
            membership: Membership::random(p.rand())?,
            watched: Default::default(),
            lineage_floor: Some(group.epoch().as_u64()),
            own_account: device.account,
            local_table: device.local_table(),
            signer: device.shared_signer(),
            activity: GroupActivity::new(&group, now),
            group,
            id,
            rule,
            history,
            pending_history_key: None,
        })
    }

    pub fn add_person(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        person: &mut RosterView,
        kps: Vec<KeyPackage>,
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
        self.activity.observe(now);
        self.commit(p, device, roster_version, kps, vec![], None, &mut NoopSink)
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

    /// Report the removed devices after the local commit merges.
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
        self.commit(p, device, roster_version, vec![], remove, None, sink)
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
        if retained.is_empty() && remove.is_empty() {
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
        self.activity.observe(now);
        self.commit(p, device, roster_version, add, remove, None, sink)
            .map(Some)
    }

    pub fn change_rule(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        roster_version: u64,
        rule: SpaceRule,
    ) -> Result<SpaceCommit, CoreError> {
        self.commit(
            p,
            device,
            roster_version,
            vec![],
            vec![],
            Some(rule),
            &mut NoopSink,
        )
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
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SpaceCommit, CoreError> {
        let removals = self.removal_events(remove.iter().copied(), device.id, sink)?;
        let commit = self.stage(p, device, roster_version, add, remove, rule, false)?;
        self.merge_pending_commit(p)?;
        for event in removals {
            sink.emit(event)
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
        self.stage(p, device, roster_version, vec![], vec![], None, false)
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
        include_updates: bool,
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
        let rule_update = rule
            .map(|new| new.with_lineage(self.group.extensions().unknown(LINEAGE)))
            .transpose()?;
        let mut builder = self
            .group
            .commit_builder()
            .consume_proposal_store(include_updates)
            .propose_adds(add)
            .propose_removals(remove)
            .force_self_update(true);
        if let Some(update) = rule_update {
            builder = builder
                .propose_group_context_extensions(update)
                .map_err(mls)?;
        }
        let staged = builder
            .load_psks(p.storage())
            .map_err(mls)?
            .build(p.rand(), p.crypto(), device.signer(), |_| true)
            .map_err(mls)?
            .stage_commit(p)
            .map_err(mls);
        let result = (|| {
            let bundle = staged?;
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            let next_epoch = staged.group_context().epoch().as_u64();
            let h_next = HistoryKey::from_staged(staged, self.id, next_epoch, p.crypto())?;
            let staged_rule = SpaceRule::ordinary(
                self.group.extensions(),
                staged.group_context().extensions(),
                self.id,
            )?;
            let deny_join = self.lineage_break(staged_rule, &self.events(staged, staged_rule)?);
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
        let key = match &self.pending_history_key {
            Some(k) if k.epoch != pending_epoch => return Err(CoreError::HistoryWrapInvalid),
            Some(k) => k.clone(),
            None => HistoryKey::from_staged(pending, self.id, pending_epoch, p.crypto())?,
        };
        let rule = SpaceRule::ordinary(
            self.group.extensions(),
            pending.group_context().extensions(),
            self.id,
        )?;
        let deny_break = self.lineage_break(rule, &self.events(pending, rule)?);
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
        self.rule = rule;
        self.pending_history_key = None;
        self.history.insert(key);
        self.note_epoch();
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

    /// Report device removals only after authenticating, admitting and merging the commit.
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
        let processed =
            crate::wire::process_message(&mut trial, &scratch.0, message).map_err(mls)?;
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
                admit(&commit, &self.group, dir, now)?;
                let rule = SpaceRule::ordinary(
                    self.group.extensions(),
                    commit.group_context().extensions(),
                    self.id,
                )?;
                let mut events = self.events(&commit, rule)?;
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
                // Nothing may fail once the commit is merged.
                let activity = self.record_activity(sender.as_ref(), dir, now, p.crypto(), sink)?;
                trial.merge_staged_commit(p, *commit).map_err(mls)?;
                self.activity.observe(now);
                if let Some((member, _)) = &sender {
                    self.activity.received(member.index, now);
                }
                self.activity.reconcile(&trial, &removed, refreshed);
                self.freshness.forget_removed(removed);
                self.group = trial;
                if ordinary && !self.group.is_active() {
                    if let Some(shared) = self.local_table.upgrade() {
                        shared
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .leave(self.own(), parent.0);
                    }
                }
                self.note_epoch();
                if ordinary {
                    self.observe_ordinary_merge(parent.0, &parent.1);
                }
                if deny_break {
                    self.lineage_floor = Some(self.epoch());
                }
                self.freshness.progress(now);
                self.rule = rule;
                self.pending_history_key = None;
                if let Some(key) = next_key {
                    self.history.insert(key);
                }
                for event in removals {
                    sink.emit(event)
                }
                events.extend(activity);
                Ok(events)
            }
            ProcessedMessageContent::ApplicationMessage(data) => {
                // Persist the authenticated application's receive ratchet.
                let message = crate::wire::protocol(msg)?
                    .try_into_protocol_message()
                    .map_err(mls)?;
                let activity = self.record_activity(sender.as_ref(), dir, now, p.crypto(), sink)?;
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
                events.extend(activity);
                Ok(events)
            }
            ProcessedMessageContent::ProposalMessage(q)
                if matches!(q.proposal(), Proposal::Update(_)) =>
            {
                check_update(&self.group, &q)?;
                if sender.is_none()
                    || self
                        .group
                        .pending_proposals()
                        .any(|p| p.sender() == q.sender())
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
            _ => Err(CoreError::Codec),
        }
    }

    fn record_activity(
        &mut self,
        sender: Option<&(Member, (AccountId, DeviceId))>,
        dir: &mut dyn RosterDirectory,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Option<SpaceEvent>, CoreError> {
        if let Some((member, (account, device))) = sender {
            if let Some(view) = dir.view(account) {
                let veto = view.received(
                    self.id,
                    (*device, &member.signature_key),
                    (*account == self.own_account).then_some(self.signer.as_ref()),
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

    fn events(&self, commit: &StagedCommit, rule: SpaceRule) -> Result<Vec<SpaceEvent>, CoreError> {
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
        let valid = SpaceRule::default().extensions().unwrap();
        let mut entries: Vec<_> = valid.iter().cloned().collect();
        entries.reverse();
        SpaceRule::read(
            &Extensions::from_vec(entries.clone()).unwrap(),
            SpaceId([0; 32]),
        )
        .unwrap();
        entries.push(Extension::Unknown(RULE + 1, UnknownExtension(vec![1])));
        assert_eq!(
            SpaceRule::read(&Extensions::from_vec(entries).unwrap(), SpaceId([0; 32])),
            Err(CoreError::Codec)
        );
        let missing =
            Extensions::from_vec(vec![Extension::Unknown(RULE, UnknownExtension(vec![1]))])
                .unwrap();
        assert_eq!(
            SpaceRule::read(&missing, SpaceId([0; 32])),
            Err(CoreError::Codec)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: TimeSample = TimeSample {
        wall_secs: 1,
        mono_secs: 0,
        boot_id: [1; 16],
    };

    fn live_account(device: &Device) -> crate::account::Account {
        let p = Provider::new().unwrap();
        let (code, key) = crate::generate_recovery_key(&p).unwrap();
        let seal = code.seal_keypair(device.account, p.crypto()).unwrap();
        let created = crate::account::Account::create(&p, device, key, seal.public, START);
        created.unwrap().0
    }

    /// Without one the space could be used but never upgraded, so refuse it at the start.
    #[test]
    fn a_space_needs_the_devices_live_account() {
        let p = Provider::new().unwrap();
        let device = Device::generate(&p, AccountId::random(p.rand()).unwrap()).unwrap();
        let create = || Space::create(&p, &device, SpaceRule::default(), START);
        assert_eq!(create().err(), Some(CoreError::AccountRequired));
        let account = live_account(&device);
        create().unwrap();
        drop(account);
        assert_eq!(create().err(), Some(CoreError::AccountRequired));
    }

    #[test]
    fn merge_pending_commit_epoch_mismatch_does_not_merge() {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let device = Device::generate(&p, account).unwrap();
        let _live = live_account(&device);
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
        let _live = live_account(&device);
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
    fn rejoin_external_commit_error_leaves_table_and_storage_unchanged() {
        use crate::account::Account;
        use crate::generate_recovery_key;

        let now = TimeSample {
            wall_secs: 10_000,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let pa = Provider::new().unwrap();
        let acct_a_id = AccountId::random(pa.rand()).unwrap();
        let dev_a = Device::generate(&pa, acct_a_id).unwrap();
        let (code_a, pub_a) = generate_recovery_key(&pa).unwrap();
        let seal_a = code_a.seal_keypair(acct_a_id, pa.crypto()).unwrap().public;
        let (mut acct_a, _) = Account::create(&pa, &dev_a, pub_a, seal_a, now).unwrap();

        let pc = Provider::new().unwrap();
        let acct_c_id = AccountId::random(pc.rand()).unwrap();
        let dev_c = Device::generate(&pc, acct_c_id).unwrap();
        let (code_c, pub_c) = generate_recovery_key(&pc).unwrap();
        let seal_c = code_c.seal_keypair(acct_c_id, pc.crypto()).unwrap().public;
        let (mut acct_c, _) = Account::create(&pc, &dev_c, pub_c, seal_c, now).unwrap();

        let mut space = Space::create(&pa, &dev_a, SpaceRule::default(), now).unwrap();
        let kp_c = dev_c.key_package(&pc).unwrap();
        let add = space
            .add_person(&pa, &dev_a, 0, acct_c.roster(), vec![kp_c], now)
            .unwrap();
        let welcome = add.welcome.unwrap();
        let info = space.export_group_info(&pa, &dev_a).unwrap();
        let mut dir = BTreeMap::from([
            (acct_a_id, acct_a.roster().clone()),
            (acct_c_id, acct_c.roster().clone()),
        ]);

        let before = pc.storage().values.read().unwrap().clone();
        let table = dev_c.local_table().upgrade().unwrap();

        // Failed storage commit in Space::join leaves table, storage, and invitation untouched.
        let err = crate::trial::fail_next_transaction_commit(|| {
            Space::join(&pc, &dev_c, &welcome, &mut dir, now)
        })
        .map(|_| ())
        .unwrap_err();
        assert_eq!(err, CoreError::Mls("storage commit failed"));
        assert_eq!(*pc.storage().values.read().unwrap(), before);
        assert!(!table.lock().unwrap().holds(space.id()));

        // Failed storage commit in Space::rejoin_external leaves table and storage untouched.
        let err = crate::trial::fail_next_transaction_commit(|| {
            Space::rejoin_external(&pc, &dev_c, &info, &mut dir, now)
        })
        .map(|_| ())
        .unwrap_err();
        assert_eq!(err, CoreError::Mls("storage commit failed"));
        assert_eq!(*pc.storage().values.read().unwrap(), before);
        assert!(
            !table.lock().unwrap().holds(space.id()),
            "table must not list the space after a failed storage commit"
        );

        // Retry after the commit failure succeeds and updates the table.
        let (rejoined, _) = Space::rejoin_external(&pc, &dev_c, &info, &mut dir, now).unwrap();
        assert_eq!(rejoined.id(), space.id());
        assert!(table.lock().unwrap().holds(space.id()));
    }

    #[test]
    fn same_members_detects_any_change() {
        let now = TimeSample {
            wall_secs: 10_000,
            mono_secs: 0,
            boot_id: [1; 16],
        };
        let p = Provider::new().unwrap();
        let a_id = AccountId::random(p.rand()).unwrap();
        let dev_a = Device::generate(&p, a_id).unwrap();
        let _live = live_account(&dev_a);
        let space = Space::create(&p, &dev_a, SpaceRule::default(), now).unwrap();
        let members: Vec<Member> = space.group.members().collect();
        assert_eq!(members.len(), 1);
        assert!(same_members(&members, members.clone().into_iter()));

        // Missing or extra member.
        assert!(!same_members(&members, std::iter::empty()));
        let mut extra = members.clone();
        extra.push(members[0].clone());
        assert!(!same_members(&members, extra.into_iter()));

        // Changed leaf index.
        let mut diff_index = members.clone();
        diff_index[0].index = LeafNodeIndex::new(1);
        assert!(!same_members(&members, diff_index.into_iter()));

        // Changed signature key.
        let mut diff_sig = members.clone();
        diff_sig[0].signature_key[0] ^= 0xff;
        assert!(!same_members(&members, diff_sig.into_iter()));

        // Changed encryption key.
        let mut diff_enc = members.clone();
        diff_enc[0].encryption_key[0] ^= 0xff;
        assert!(!same_members(&members, diff_enc.into_iter()));

        // Changed credential.
        let b_id = AccountId::random(p.rand()).unwrap();
        let dev_b = Device::generate(&p, b_id).unwrap();
        let mut diff_cred = members.clone();
        diff_cred[0].credential = dev_b.credential_with_key().credential;
        assert!(!same_members(&members, diff_cred.into_iter()));
    }
}
