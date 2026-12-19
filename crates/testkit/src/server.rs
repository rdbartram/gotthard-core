//! In-memory delivery queues. Message cursors are exclusive and local to a group.
use gotthard_core::{
    decode_exact,
    device::Device,
    roster::{
        escrow_release_allowed, tenant_escrow_release_allowed, AdminApproval, EscrowApprovals,
        PendingVetoMessage, RecoverySignerKind, ReleaseDecision, RosterChange, RosterView,
        ServerTime, SignedRoster, SignedTenantAdminSet, SignerKind,
    },
    AccountId, CoreError, DeviceId, TimeSample, VecSink, PROTOCOL_VERSION,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Why the server did not take a published object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishRefusal {
    /// "already took effect": by the server's clock, the version that the object opposes is in
    /// effect. The sender must not take this as proof, because a dishonest server can claim it.
    AlreadyTookEffect,
    /// The server doesn't know the format of this roster, so it can't check it. The server has
    /// to be updated first. Then the same signed bytes are accepted.
    UnknownFormat,
    /// The roster is built on a change that lost: another version took effect instead, or the
    /// change was stopped and another one is waiting in its place. Like `AlreadyTookEffect`,
    /// this proves nothing to the sender.
    BuiltOnLostChange,
    /// The server doesn't hold the list that this one is built on, so it can't check it. The
    /// sender publishes that list first, then the same signed bytes again.
    ParentMissing,
    /// The list isn't a valid next version of the one that it names.
    DoesNotVerify,
    /// The server holds a change by one of the person's devices under the same parent, and no
    /// device has stopped it, so this admin recovery can't apply at once. Nothing is stored. The
    /// same signed bytes are accepted once a device has stopped the change. If another version
    /// takes effect instead, the admin signs a new recovery on top of that.
    ChangeWaiting,
    /// "recovery stopped": a device stopped a recovery under the same parent, so no recovery under
    /// that list may take effect (spec/02), and these bytes never work. A recovery with the code is
    /// refused once a recovery with the code there was stopped; an admin recovery that would apply
    /// at once, once any recovery there was stopped. The admin signs a new recovery on the next
    /// version. Like `AlreadyTookEffect`, this proves nothing to the sender.
    RecoveryStopped,
    /// The device that is logged in isn't on its account's list in effect by the server's clock.
    NotOnList,
}

/// Who is logged in when a message is posted. Group messages are encrypted, so this is all that
/// the server knows about the sender. A real server has checked the key at login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub account: AccountId,
    pub device: DeviceId,
    pub key: Vec<u8>,
}

impl From<&Device> for Login {
    fn from(device: &Device) -> Self {
        Self {
            account: device.account,
            device: device.id,
            key: device.public_key().to_vec(),
        }
    }
}

pub trait DeliveryServer {
    /// Store a message without asking who sends it, as a dishonest server would.
    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64;
    /// Post a message as the device that is logged in. An honest server refuses it, in every
    /// group, if that device isn't on its account's list in effect (spec/02).
    fn post_as(
        &mut self,
        _login: &Login,
        group: [u8; 32],
        msg: Vec<u8>,
    ) -> Result<u64, PublishRefusal> {
        Ok(self.post(group, msg))
    }
    /// Post a commit made in `epoch`. `None` if another one has already won that epoch.
    /// No default, so that a server around another one can't bypass its check by accident.
    fn post_commit(&mut self, group: [u8; 32], epoch: u64, commit: Vec<u8>) -> Option<u64>;
    /// Post a commit made in `epoch` as the device that is logged in. An honest server checks
    /// the login first (`NotOnList`), then the epoch (`Ok(None)` if another commit won it). No
    /// default, so that a server around another one can't skip either check by accident.
    fn post_commit_as(
        &mut self,
        login: &Login,
        group: [u8; 32],
        epoch: u64,
        commit: Vec<u8>,
    ) -> Result<Option<u64>, PublishRefusal>;
    fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)>;
    /// Store a blob. A late veto under `pending-veto/` is dropped, as [`Self::post_veto`] would.
    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>);
    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>>;
    /// A recipient-aware read lets test servers model selective withholding of veto blobs.
    fn get_blob_for(&mut self, key: &[u8], _recipient: DeviceId) -> Option<Vec<u8>> {
        self.get_blob(key)
    }
    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>>;
    /// A recipient-aware listing lets test servers model selective withholding of veto blobs.
    fn list_blobs_for(&mut self, prefix: &[u8], _recipient: DeviceId) -> Vec<Vec<u8>> {
        self.list_blobs(prefix)
    }
    fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>);
    fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>>;
    /// Whether the server can check rosters of this format. A device asks before it prepares a
    /// change, so that a refusal leaves nothing behind on either side.
    fn knows_roster_format(&mut self, version_tag: u16) -> bool {
        version_tag == PROTOCOL_VERSION
    }
    /// Publish a signed roster. The server refuses one in a format it doesn't know, one that
    /// doesn't verify under a list it holds, a valid rival of a version that is already in effect
    /// by its own clock, and one built on a change that lost (spec/02, Late changes). A refusal
    /// stores nothing.
    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) -> Result<(), PublishRefusal>;
    /// Publish a veto on the account's veto channel. The server refuses a valid veto against a
    /// version that is already in effect, except a person's history deny for a tenant recovery
    /// that applied at once.
    fn post_veto(&mut self, message: &PendingVetoMessage) -> Result<(), PublishRefusal>;
    /// The stored rosters in order, without those built on a change that has lost since.
    fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>>;
    /// A recipient-aware read lets test servers model selective withholding.
    fn rosters_for(&mut self, account: AccountId, _recipient: DeviceId) -> Vec<Vec<u8>> {
        self.rosters(account)
    }
    fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>);
    fn withdraw_key_packages(&mut self, _device: DeviceId, _kps: &[Vec<u8>]) {}
    fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>>;
    fn all_stored_bytes(&self) -> Vec<Vec<u8>>;

    /// Testkit-only escrow endpoints (GOT-42 T9; the service API is S0b).
    ///
    /// Store the R1 escrow share for the history-tier seal at `account_epoch`. An honest
    /// server keeps the first share for an epoch and ignores later writes (S0b: reject them).
    fn escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>);
    /// Store the tenant seal's escrow share for `account_epoch` (GOT-42 T11). First write
    /// wins, as for the user seal.
    fn tenant_escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>);
    /// Ask for the share at `account_epoch` for the recovery roster `recovery_hash`. An honest
    /// server answers only when [`escrow_release_allowed`] says [`ReleaseDecision::Release`],
    /// and only for the one epoch the recovery roster was first released for.
    fn escrow_release(
        &mut self,
        account: AccountId,
        account_epoch: u64,
        recovery_hash: [u8; 32],
    ) -> Option<Vec<u8>>;
    /// Rotation: delete every share for a seal older than `keep_epoch`.
    fn escrow_delete_before(&mut self, account: AccountId, keep_epoch: u64);
    /// The simulation sets the server's own clock. Pending recovery rosters are timestamped
    /// with it when published, and releases are checked against it.
    fn set_server_time(&mut self, now: ServerTime);
}

#[derive(Default)]
pub struct HonestServer {
    /// Blobs fetched by exact name, to check that clients do bounded work.
    #[cfg(test)]
    pub(crate) blob_reads: usize,
    /// Blobs that the server lists but doesn't hand over, for tests.
    #[cfg(test)]
    pub(crate) listed_only: Option<Vec<u8>>,
    messages: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    // Epochs whose commit has been accepted.
    won: BTreeSet<([u8; 32], u64)>,
    blobs: BTreeMap<Vec<u8>, Vec<u8>>,
    welcomes: BTreeMap<DeviceId, Vec<Vec<u8>>>,
    rosters: BTreeMap<AccountId, Vec<Vec<u8>>>,
    packages: BTreeMap<DeviceId, VecDeque<Vec<u8>>>,
    escrow: BTreeMap<(AccountId, u64), Vec<u8>>,
    // First server-clock observation of each recovery-signed roster, by roster hash.
    pending_since: BTreeMap<[u8; 32], ServerTime>,
    // The one sealed epoch each recovery roster was released for, by roster hash.
    released_epoch: BTreeMap<[u8; 32], u64>,
    // The tenant seal's escrow shares, separate from the user seal's (spec/03, GOT-42 T11).
    tenant_escrow: BTreeMap<(AccountId, u64), Vec<u8>>,
    // The tenant's admin set, signed by the tenant recovery key. Its transport is S0b.
    admin_set: Option<SignedTenantAdminSet>,
    admin_approvals: Vec<AdminApproval>,
    // What is in effect for each account by this server's clock.
    in_effect: BTreeMap<AccountId, InEffect>,
    // The only roster format this server knows, if not the current one.
    roster_format: Option<u16>,
    now: ServerTime,
    // Writes of recovery copies and key shares that still arrive, if a test cuts the device off.
    copy_writes_left: Option<usize>,
}

/// Which version of an account is in effect by the server's clock. The server uses it only to
/// refuse late objects (spec/02, Late changes). Nothing else here decides what is stored.
struct InEffect {
    view: RosterView,
    // The latest server time seen. A clock that goes back undoes nothing.
    clock: u64,
    // Tenant recoveries that applied at once.
    immediate: BTreeSet<u64>,
    // Device changes that such a recovery overtook and that a device had stopped by then.
    stopped_in_time: BTreeSet<[u8; 32]>,
    // When each version took effect by `clock`.
    since: BTreeMap<u64, u64>,
    // Everything stored in time, decoded once.
    rosters: Vec<SignedRoster>,
    // The same rosters by hash: the position in `rosters`.
    by_hash: BTreeMap<[u8; 32], usize>,
    vetoes: Vec<PendingVetoMessage>,
}

/// The server has one uninterrupted boot, so both clocks read the server's time.
const fn server_sample(secs: u64) -> TimeSample {
    TimeSample {
        wall_secs: secs,
        mono_secs: secs,
        boot_id: [0; 16],
    }
}

impl InEffect {
    fn tip(&self) -> u64 {
        self.view.history().last().map_or(0, |r| r.roster.version)
    }

    fn version(&self, version: u64) -> Option<&SignedRoster> {
        self.view.history().find(|r| r.roster.version == version)
    }

    /// For an object that opposes version `version`, already in effect: that version, and a
    /// fresh view of its parent, where a valid object still applies.
    fn opposed(
        &self,
        version: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Option<(&SignedRoster, RosterView)> {
        let installed = self.version(version)?;
        let parents: Vec<_> = self
            .view
            .history()
            .take_while(|r| r.roster.version < version)
            .cloned()
            .collect();
        let parent = RosterView::from_history(&parents, server_sample(self.clock), crypto).ok()?;
        Some((installed, parent))
    }

    /// A valid rival of a version that is in effect.
    fn late_roster(&self, rival: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        self.opposed(rival.roster.version, crypto)
            .is_some_and(|(installed, mut parent)| {
                installed != rival
                    && parent
                        .apply(rival.clone(), server_sample(self.clock), crypto)
                        .is_ok()
            })
    }

    /// A valid rival of an admin recovery that took effect at once. No device follows it: such a
    /// recovery takes effect only with nothing waiting, or over the person's own code recovery.
    /// A rival of any other version is a warning, so devices must still get it: beside a code
    /// recovery it can be the owner's answer to a thief.
    fn overtaken(&self, rival: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        self.immediate.contains(&rival.roster.version) && self.late_roster(rival, crypto)
    }

    /// An overtaken device change that a device had stopped in time. Only such a change is no "no"
    /// to the old messages. Any other closes the company's share, because it can be the person's
    /// answer to something else. What counts is the moment when the recovery took effect.
    fn overtaken_and_stopped(&self, rival: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        rival
            .hash(crypto)
            .is_ok_and(|hash| self.stopped_in_time.contains(&hash))
    }

    /// Stored device changes beside `recovery`, with whether a device has stopped each. `parent`
    /// is a fresh view of the version that they all build on. Invalid ones don't count.
    fn changes_beside<'a>(
        &'a self,
        recovery: &'a SignedRoster,
        parent: &'a RosterView,
        crypto: &'a impl OpenMlsCrypto,
    ) -> impl Iterator<Item = (&'a SignedRoster, bool)> {
        let now = server_sample(self.clock);
        self.rosters
            .iter()
            .filter(|r| r.signer_kind == SignerKind::Device)
            .filter(|r| r.roster.prev == recovery.roster.prev)
            .filter(move |r| {
                parent
                    .clone()
                    .apply(SignedRoster::clone(r), now, crypto)
                    .is_ok()
            })
            .map(move |change| {
                let stopped = self.vetoes.iter().any(|v| {
                    let sink = &mut VecSink::default();
                    v.proposal == *change
                        && parent
                            .clone()
                            .apply_pending_veto(v, now, crypto, sink)
                            .is_ok()
                });
                (change, stopped)
            })
    }

    /// Why no device would take this admin recovery, although it applies at once. In the log it
    /// would only block the next one. It is judged on the version that it names, which may
    /// itself still wait.
    fn refuses(
        &self,
        recovery: &SignedRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Option<PublishRefusal> {
        if recovery.signer_kind != SignerKind::Recovery {
            return None;
        }
        let now = server_sample(self.clock);
        let mut chain = Vec::new();
        let mut next = self.stored(recovery.roster.prev);
        // Hashes link these lists, so they can't form a circle.
        while let Some(list) = next {
            chain.push(list.clone());
            next = self.stored(list.roster.prev);
        }
        chain.reverse();
        let mut parent = RosterView::from_history(&chain, now, crypto).ok()?;
        if parent.clone().apply(recovery.clone(), now, crypto) != Ok(RosterChange::Applied) {
            return None;
        }
        let change_waits = self
            .changes_beside(recovery, &parent, crypto)
            .any(|(_, stopped)| !stopped);
        for veto in &self.vetoes {
            let _ = parent.apply_pending_veto(veto, now, crypto, &mut VecSink::default());
        }
        // This one first: it is final for these bytes.
        if parent.apply(recovery.clone(), now, crypto) == Err(CoreError::RecoveryRateLimited) {
            return Some(PublishRefusal::RecoveryStopped);
        }
        change_waits.then_some(PublishRefusal::ChangeWaiting)
    }

    /// A valid veto that could stop a version that is in effect: one that names it, or one of
    /// another recovery under the same parent, because a recovery veto stops them all. A Stop of
    /// anything that an immediate tenant recovery overtook is late too: it would open the old
    /// messages afterwards. The history deny of that recovery stops nothing and is never late.
    fn late_veto(&self, message: &PendingVetoMessage, crypto: &impl OpenMlsCrypto) -> bool {
        let version = message.proposal.roster.version;
        let Some((installed, mut parent)) = self.opposed(version, crypto) else {
            return false;
        };
        let names_it = installed == &message.proposal;
        if names_it && self.immediate.contains(&version) {
            return false;
        }
        let both_recoveries = installed.signer_kind == SignerKind::Recovery
            && message.proposal.signer_kind == SignerKind::Recovery;
        (names_it || both_recoveries || self.immediate.contains(&version))
            && parent
                .apply_pending_veto(
                    message,
                    server_sample(self.clock),
                    crypto,
                    &mut VecSink::default(),
                )
                .is_ok()
    }

    /// A device stopped a recovery with the code under the list that this recovery builds on.
    /// No recovery under that list may take effect any more (spec/02). Otherwise a thief with an
    /// outdated code could add a rival under that list while the person's code replacement still
    /// waits, and block the new code.
    fn recovery_stopped(&self, recovery: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        let prev = recovery.roster.prev;
        let Some(parent) = self.stored(prev).filter(|p| self.is_in_effect(p)) else {
            return false;
        };
        let code_signed = |list: &SignedRoster| {
            list.signer_kind == SignerKind::Recovery
                && parent.roster.recovery_signers.iter().any(|r| {
                    r.kind == RecoverySignerKind::UserRecovery && r.signature_key == list.signer_key
                })
        };
        let now = server_sample(self.clock);
        let chain: Vec<_> = self
            .view
            .history()
            .take_while(|r| r.roster.version <= parent.roster.version)
            .cloned()
            .collect();
        recovery.signer_kind == SignerKind::Recovery
            && self.vetoes.iter().any(|v| {
                v.proposal.roster.prev == prev
                    // The stopped recovery itself may still arrive after its veto.
                    && v.proposal != *recovery
                    && code_signed(&v.proposal)
                    && RosterView::from_history(&chain, now, crypto).is_ok_and(|mut view| {
                        let sink = &mut VecSink::default();
                        view.apply_pending_veto(v, now, crypto, sink).is_ok()
                    })
            })
    }

    fn is_in_effect(&self, signed: &SignedRoster) -> bool {
        self.version(signed.roster.version) == Some(signed)
    }

    /// Whether a held veto of `proposal`, the next version, stops it. The history deny of an
    /// admin recovery that applies at once stops nothing (see `late_veto`).
    fn is_stop(&self, proposal: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        let now = server_sample(self.clock);
        let tip: Vec<_> = self.view.history().cloned().collect();
        proposal.signer_kind != SignerKind::Recovery
            || RosterView::from_history(&tip, now, crypto)
                .and_then(|mut view| view.apply(proposal.clone(), now, crypto))
                != Ok(RosterChange::Applied)
    }

    /// This version can't take effect any more: another one took its place, or a valid veto
    /// stopped it. A veto of one recovery stops every recovery under the same parent.
    fn lost(&self, signed: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        let replaced = self
            .version(signed.roster.version)
            .is_some_and(|winner| winner != signed);
        let both_recoveries = |other: &SignedRoster| {
            signed.signer_kind == SignerKind::Recovery
                && other.signer_kind == SignerKind::Recovery
                && other.roster.prev == signed.roster.prev
        };
        replaced
            || self.view.pending_vetoes().any(|v| {
                self.is_stop(&v.proposal, crypto)
                    && (v.proposal == *signed || both_recoveries(&v.proposal))
            })
    }

    fn stored(&self, hash: [u8; 32]) -> Option<&SignedRoster> {
        self.rosters.get(*self.by_hash.get(&hash)?)
    }

    /// When the version that this recovery builds on took effect. Devices show the recovery
    /// only from then on, so its wait can't start earlier.
    fn parent_since(&self, recovery_hash: [u8; 32]) -> Option<u64> {
        let recovery = self.stored(recovery_hash)?;
        let parent = self.stored(recovery.roster.prev)?;
        let since = self.since.get(&parent.roster.version)?;
        self.is_in_effect(parent).then_some(*since)
    }

    /// Limit an open release decision by what is in effect, which the core's rule can't know.
    /// A recovery gets nothing if it lost or builds on a version that lost, and nothing yet
    /// while the version it builds on still waits.
    fn limit_release(
        &self,
        recovery_hash: [u8; 32],
        decision: ReleaseDecision,
        crypto: &impl OpenMlsCrypto,
    ) -> ReleaseDecision {
        // Walk up to a version in effect. Every step lowers the version, so this ends.
        let mut next = self.stored(recovery_hash);
        let mut below = u64::MAX;
        while let Some(current) = next.filter(|r| r.roster.version < below) {
            if self.is_in_effect(current) {
                if decision != ReleaseDecision::Release
                    || self.parent_since(recovery_hash).is_some()
                {
                    return decision;
                }
                let due = self.view.pending().map_or(0, |(_, at)| at);
                return ReleaseDecision::NotYet {
                    release_at: ServerTime(due.max(self.clock.saturating_add(1))),
                };
            }
            if self.lost(current, crypto) {
                return ReleaseDecision::Cancelled;
            }
            below = current.roster.version;
            next = self.stored(current.roster.prev);
        }
        ReleaseDecision::Cancelled
    }

    fn store(&mut self, roster: &SignedRoster, crypto: &impl OpenMlsCrypto) {
        if let Ok(hash) = roster.hash(crypto) {
            self.by_hash.entry(hash).or_insert(self.rosters.len());
        }
        self.rosters.push(roster.clone());
    }

    /// `roster` is built, at any depth, on a change that lost. A roster whose parent isn't
    /// stored here proves nothing. Once that parent is stored, this looks again. `known` keeps
    /// the answer for each parent, so that checking every stored roster stays linear.
    fn built_on_lost_change(
        &self,
        roster: &SignedRoster,
        known: &mut BTreeMap<[u8; 32], bool>,
        crypto: &impl OpenMlsCrypto,
    ) -> bool {
        let mut passed = Vec::new();
        let mut prev = roster.roster.prev;
        // Hashes link these lists, so they can't form a circle.
        let lost = loop {
            if let Some(answer) = known.get(&prev) {
                break *answer;
            }
            passed.push(prev);
            let Some(parent) = self.stored(prev) else {
                break false;
            };
            match self.version(parent.roster.version) {
                Some(winner) => break winner != parent,
                None if self.replaced_after_stop(parent, crypto) => break true,
                None => prev = parent.roster.prev,
            }
        };
        known.extend(passed.into_iter().map(|hash| (hash, lost)));
        lost
    }

    /// A device stopped `change`, and another change waits under the same version instead. The
    /// Stop alone isn't enough: a person can still accept the change on their device
    /// (`Account::accept_denied_change`), and the server never hears about that. This
    /// differs from `lost`, which decides about old messages: there a Stop alone counts,
    /// because releasing them can't be undone.
    /// Nothing stops an immediate admin recovery: a veto of it is only a "no" to old messages.
    fn replaced_after_stop(&self, change: &SignedRoster, crypto: &impl OpenMlsCrypto) -> bool {
        Some(change.roster.version) == self.tip().checked_add(1)
            && self.view.pending().is_some_and(|(next, _)| next != change)
            && self.is_stop(change, crypto)
            && matches!(
                self.view
                    .clone()
                    .apply(change.clone(), server_sample(self.clock), crypto),
                Err(CoreError::PendingVetoed | CoreError::RecoveryRateLimited)
            )
    }

    fn apply(&mut self, roster: &SignedRoster, crypto: &impl OpenMlsCrypto) {
        let now = server_sample(self.clock);
        let applied = self.view.apply(roster.clone(), now, crypto);
        if applied == Ok(RosterChange::Applied) && roster.signer_kind == SignerKind::Recovery {
            self.immediate.insert(roster.roster.version);
            let Some((_, parent)) = self.opposed(roster.roster.version, crypto) else {
                return;
            };
            let stopped: Vec<_> = self
                .changes_beside(roster, &parent, crypto)
                .filter(|(_, stopped)| *stopped)
                .filter_map(|(change, _)| change.hash(crypto).ok())
                .collect();
            self.stopped_in_time.extend(stopped);
        }
    }

    /// Run the clock to `now`, stopping where each wait ends, so that a stored successor starts
    /// its own wait at that moment.
    fn advance(&mut self, now: ServerTime, crypto: &impl OpenMlsCrypto) {
        loop {
            let due = self.view.pending().map(|(_, at)| at);
            let due = due.filter(|at| *at > self.clock && *at <= now.0);
            self.clock = self.clock.max(due.unwrap_or(now.0));
            self.view.effective(server_sample(self.clock));
            self.replay(crypto);
            if due.is_none() {
                return;
            }
        }
    }

    /// Offer the stored objects for the next version again, because what came too early may
    /// count now. A stored veto keeps counting: a vetoed change that would no longer have to
    /// wait is installed only when it is published again, as on a device. Otherwise a thief's
    /// vetoed removal would later make the person's own next change "late" by itself. A history
    /// deny is no such veto: the admin recovery it names takes effect here as on a device.
    fn replay(&mut self, crypto: &impl OpenMlsCrypto) {
        self.offer_stored(crypto);
        for version in 0..=self.tip() {
            self.since.entry(version).or_insert(self.clock);
        }
    }

    fn offer_stored(&mut self, crypto: &impl OpenMlsCrypto) {
        let now = server_sample(self.clock);
        loop {
            let Some(next) = self.tip().checked_add(1) else {
                return;
            };
            let held: BTreeSet<_> = self
                .view
                .pending_vetoes()
                .map(|v| v.veto.proposal_hash)
                .collect();
            for veto in self.vetoes.iter().filter(|v| {
                v.proposal.roster.version == next && !held.contains(&v.veto.proposal_hash)
            }) {
                let sink = &mut VecSink::default();
                let _ = self.view.apply_pending_veto(veto, now, crypto, sink);
            }
            let stopped: BTreeSet<_> = self
                .view
                .pending_vetoes()
                .filter(|v| self.is_stop(&v.proposal, crypto))
                .map(|v| v.veto.proposal_hash)
                .collect();
            let waiting: Vec<_> = self
                .rosters
                .iter()
                .filter(|r| r.roster.version == next)
                .filter(|r| r.hash(crypto).is_ok_and(|hash| !stopped.contains(&hash)))
                .cloned()
                .collect();
            for roster in &waiting {
                self.apply(roster, crypto);
            }
            if self.tip() < next {
                return;
            }
        }
    }
}

impl HonestServer {
    /// Damage one stored message of a group.
    #[cfg(test)]
    pub(crate) fn damage(&mut self, group: [u8; 32], position: u64) {
        let log = self.messages.get_mut(&group).expect("the group exists");
        log[position as usize] = vec![0xDE, 0xAD];
    }

    /// The uploading device is lost after `writes` more writes of a recovery copy or a key share.
    /// Later ones don't arrive. `None` lets everything through again.
    pub fn lose_device_after_copy_writes(&mut self, writes: Option<usize>) {
        self.copy_writes_left = writes;
    }

    /// False if a test has cut the device off before this write of a copy or a share.
    fn copy_write_arrives(&mut self) -> bool {
        match &mut self.copy_writes_left {
            None => true,
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
        }
    }

    /// Simulates a server that isn't updated yet and knows only `version_tag`. `None` is the
    /// update.
    pub fn set_roster_format(&mut self, version_tag: Option<u16>) {
        self.roster_format = version_tag;
    }

    /// Simulates a compromised escrow store: replaces a share outright, bypassing the honest
    /// first-write-wins rule. Tests only.
    pub fn tamper_escrow_share(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        self.escrow.insert((account, account_epoch), share);
    }

    /// Withhold every blob under `prefix`. Put the returned blobs back to deliver them late.
    /// Tests only.
    pub fn withhold_blobs(&mut self, prefix: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let (held, kept) = std::mem::take(&mut self.blobs)
            .into_iter()
            .partition(|(key, _)| key.starts_with(prefix));
        self.blobs = kept;
        held
    }

    /// The release policy for `recovery_hash` against this server's public state and clock.
    pub fn escrow_decision(&self, account: AccountId, recovery_hash: [u8; 32]) -> ReleaseDecision {
        let p = openmls_libcrux_crypto::Provider::default();
        let (chain, vetoes) = self.public_state(account);
        let Some(since) = self.wait_start(account, recovery_hash) else {
            return ReleaseDecision::Unverified;
        };
        let decision = escrow_release_allowed(
            account,
            &chain,
            &vetoes,
            recovery_hash,
            since,
            self.now,
            p.crypto(),
        );
        self.limit_release(account, recovery_hash, decision)
    }

    /// When the 72 hours of this recovery start: when it was stored, or when the version that it
    /// builds on took effect, whichever is later.
    fn wait_start(&self, account: AccountId, recovery_hash: [u8; 32]) -> Option<ServerTime> {
        let stored = self.pending_since.get(&recovery_hash)?;
        let parent = self
            .in_effect
            .get(&account)
            .and_then(|state| state.parent_since(recovery_hash));
        Some(ServerTime(stored.0.max(parent.unwrap_or(0))))
    }

    /// The core's release rule sees vetoes and changes signed by a device, but not which version
    /// is in effect. Only this server knows that, and by then a Stop may be late.
    fn limit_release(
        &self,
        account: AccountId,
        recovery_hash: [u8; 32],
        decision: ReleaseDecision,
    ) -> ReleaseDecision {
        let open = matches!(
            decision,
            ReleaseDecision::Release | ReleaseDecision::NotYet { .. }
        );
        let p = openmls_libcrux_crypto::Provider::default();
        match self.in_effect.get(&account) {
            Some(state) if open => state.limit_release(recovery_hash, decision, p.crypto()),
            _ => decision,
        }
    }

    /// Replace the tenant's admin set. The release rule verifies its tenant signature, so a set
    /// this server edits counts no approvals.
    pub fn set_tenant_admin_set(&mut self, set: SignedTenantAdminSet) {
        self.admin_set = Some(set);
    }

    /// Hold an admin approval. Approvals are checked only when a release is decided.
    pub fn put_admin_approval(&mut self, approval: AdminApproval) {
        self.admin_approvals.push(approval);
    }

    /// The tenant-seal release policy for `recovery_hash` against this server's state.
    pub fn tenant_escrow_decision(
        &self,
        account: AccountId,
        recovery_hash: [u8; 32],
    ) -> ReleaseDecision {
        let p = openmls_libcrux_crypto::Provider::default();
        let (mut chain, vetoes) = self.public_state(account);
        let Some(since) = self.wait_start(account, recovery_hash) else {
            return ReleaseDecision::Unverified;
        };
        // The core takes every device change beside a recovery for a "no".
        if let Some(state) = self.in_effect.get(&account) {
            chain.retain(|r| !state.overtaken_and_stopped(r, p.crypto()));
        }
        let approvals = self.admin_set.as_ref().map(|admin_set| EscrowApprovals {
            admin_set,
            approvals: &self.admin_approvals,
        });
        let decision = tenant_escrow_release_allowed(
            account,
            &chain,
            &vetoes,
            recovery_hash,
            since,
            self.now,
            approvals,
            p.crypto(),
        );
        self.limit_release(account, recovery_hash, decision)
    }

    /// Release the tenant share for the tenant-signed recovery `recovery_hash`.
    ///
    /// The request names no epoch: the server picks its latest tenant share, so a first
    /// asker cannot bind the release to a wrong epoch (the S0b note from T9 r1). Returns the
    /// epoch with the share.
    pub fn tenant_escrow_release(
        &mut self,
        account: AccountId,
        recovery_hash: [u8; 32],
    ) -> Option<(u64, Vec<u8>)> {
        if self.tenant_escrow_decision(account, recovery_hash) != ReleaseDecision::Release {
            return None;
        }
        self.tenant_escrow
            .range((account, 0)..=(account, u64::MAX))
            .next_back()
            .map(|((_, epoch), share)| (*epoch, share.clone()))
    }

    /// The first valid genesis starts the account's view. Without one, nothing is late.
    fn start_view(&mut self, account: AccountId, first: &SignedRoster, p: &impl OpenMlsProvider) {
        if first.roster.account != account || self.in_effect.contains_key(&account) {
            return;
        }
        let Ok(mut view) = RosterView::genesis(first.clone(), p.crypto()) else {
            return;
        };
        view.effective(server_sample(self.now.0));
        let (rosters, vetoes) = self.public_state(account);
        let mut state = InEffect {
            view,
            clock: self.now.0,
            immediate: BTreeSet::new(),
            stopped_in_time: BTreeSet::new(),
            since: BTreeMap::new(),
            rosters: Vec::new(),
            by_hash: BTreeMap::new(),
            vetoes,
        };
        for roster in &rosters {
            state.store(roster, p.crypto());
        }
        state.replay(p.crypto());
        self.in_effect.insert(account, state);
    }

    /// Stop this server and start it again: it keeps only what it has saved. That includes which
    /// versions are in effect, because their waits can't be worked out again from the lists.
    pub fn restart(&mut self) {
        let p = openmls_libcrux_crypto::Provider::default();
        for (account, old) in std::mem::take(&mut self.in_effect) {
            let saved = old.view.encode_state().expect("the view can be saved");
            let (rosters, vetoes) = self.public_state(account);
            let mut state = InEffect {
                view: RosterView::decode_state(&saved, p.crypto()).expect("the view was saved"),
                clock: old.clock,
                immediate: old.immediate,
                stopped_in_time: old.stopped_in_time,
                since: old.since,
                rosters: Vec::new(),
                by_hash: BTreeMap::new(),
                vetoes,
            };
            for roster in &rosters {
                state.store(roster, p.crypto());
            }
            state.replay(p.crypto());
            self.in_effect.insert(account, state);
        }
    }

    /// Store a veto under `key`, unless it is late.
    fn accept_veto(
        &mut self,
        key: Vec<u8>,
        wire: Vec<u8>,
        message: &PendingVetoMessage,
    ) -> Result<(), PublishRefusal> {
        // The same veto again, stored in time, is a retry.
        let retry = self.blobs.get(&veto_key(message)) == Some(&wire);
        let p = openmls_libcrux_crypto::Provider::default();
        if let Some(state) = self.in_effect.get_mut(&message.proposal.roster.account) {
            if !retry && !state.vetoes.contains(message) {
                if state.late_veto(message, p.crypto()) {
                    return Err(PublishRefusal::AlreadyTookEffect);
                }
                state.vetoes.push(message.clone());
                state.replay(p.crypto());
            }
        }
        self.keep_veto(key, wire);
        Ok(())
    }

    /// Anyone can post under any key, so nothing on the veto channel replaces what is there. A
    /// forged veto would otherwise erase the real one of the same device.
    fn keep_veto(&mut self, mut key: Vec<u8>, bytes: Vec<u8>) {
        while self.blobs.get(&key).is_some_and(|held| *held != bytes) {
            key.push(b'+');
        }
        self.store_blob(key, bytes);
    }

    /// Whether `signed` is a valid next version of a list held here, or the account's one first
    /// list. This is the check that devices make, on the whole chain. A real server can remember
    /// what it has already checked.
    ///
    /// A list whose parent isn't held is refused and not kept: keeping it needs a store with its
    /// own limit, and the sender has the parent anyway.
    fn verify_roster(
        &self,
        account: AccountId,
        signed: &SignedRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), PublishRefusal> {
        const FIRST: [u8; 32] = [0; 32];
        let (held, _) = self.public_state(account);
        let held: BTreeMap<_, _> = held
            .iter()
            .filter_map(|r| Some((r.hash(crypto).ok()?, r)))
            .collect();
        let mut chain = vec![signed.clone()];
        let mut prev = signed.roster.prev;
        while prev != FIRST {
            let parent = held.get(&prev).ok_or(PublishRefusal::ParentMissing)?;
            chain.push(SignedRoster::clone(parent));
            prev = parent.roster.prev;
        }
        chain.reverse();
        let own_first = |state: &InEffect| state.view.history().next() == chain.first();
        let verified = signed.roster.account == account
            && self.in_effect.get(&account).is_none_or(own_first)
            && RosterView::from_history(&chain, server_sample(self.now.0), crypto).is_ok();
        verified.then_some(()).ok_or(PublishRefusal::DoesNotVerify)
    }

    /// Publish a list as a **dishonest** server would: it skips the check whether the list
    /// verifies and the refusals `ChangeWaiting` and `RecoveryStopped`, and nothing else. For
    /// tests of what devices do with such a list.
    pub fn publish_unverified_roster(
        &mut self,
        account: AccountId,
        r: Vec<u8>,
    ) -> Result<(), PublishRefusal> {
        self.take_roster(account, r, false)
    }

    fn take_roster(
        &mut self,
        account: AccountId,
        r: Vec<u8>,
        verify: bool,
    ) -> Result<(), PublishRefusal> {
        let p = openmls_libcrux_crypto::Provider::default();
        // A newer format may not even decode here.
        let signed = decode_exact::<SignedRoster>(&r)
            .ok()
            .filter(|signed| self.knows_roster_format(signed.roster.version_tag))
            .ok_or(PublishRefusal::UnknownFormat)?;
        // Also for a roster stored earlier, so that its sender learns what became of it.
        if let Some(state) = self.in_effect.get(&account) {
            if state.built_on_lost_change(&signed, &mut BTreeMap::new(), p.crypto()) {
                return Err(PublishRefusal::BuiltOnLostChange);
            }
        }
        if self.rosters.get(&account).is_some_and(|l| l.contains(&r)) {
            // Stored once, but offered again: devices install a vetoed change that no longer has
            // to wait when they receive it again.
            if let Some(state) = self.in_effect.get_mut(&account) {
                state.apply(&signed, p.crypto());
                state.replay(p.crypto());
            }
            return Ok(());
        }
        if verify {
            self.verify_roster(account, &signed, p.crypto())?;
        }
        if let Some(state) = self.in_effect.get_mut(&account) {
            if state.recovery_stopped(&signed, p.crypto()) {
                return Err(PublishRefusal::RecoveryStopped);
            }
            if state.late_roster(&signed, p.crypto()) {
                return Err(PublishRefusal::AlreadyTookEffect);
            }
            if let Some(why) = state.refuses(&signed, p.crypto()).filter(|_| verify) {
                return Err(why);
            }
            // On first delivery a veto stored earlier stops only a change that has to wait, as
            // on a device.
            state.apply(&signed, p.crypto());
            state.store(&signed, p.crypto());
            state.replay(p.crypto());
        }
        self.store_roster(account, r);
        if signed.signer_kind == SignerKind::Recovery {
            if let Ok(hash) = signed.hash(p.crypto()) {
                self.pending_since.entry(hash).or_insert(self.now);
            }
        }
        self.start_view(account, &signed, &p);
        Ok(())
    }

    /// Store a roster whatever is in effect. Only the dishonest server calls it directly.
    pub(crate) fn store_roster(&mut self, account: AccountId, r: Vec<u8>) {
        self.rosters.entry(account).or_default().push(r);
    }

    /// Store a blob whatever is in effect. Only the dishonest server calls it directly.
    pub(crate) fn store_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
        self.blobs.insert(key, bytes);
    }

    fn public_state(&self, account: AccountId) -> (Vec<SignedRoster>, Vec<PendingVetoMessage>) {
        let chain: Vec<SignedRoster> = self
            .rosters
            .get(&account)
            .into_iter()
            .flatten()
            .filter_map(|r| decode_exact(r).ok())
            .collect();
        let prefix = format!("pending-veto/{}/", hex(&account.0)).into_bytes();
        let vetoes: Vec<PendingVetoMessage> = self
            .blobs
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .filter_map(|(_, v)| decode_exact(v).ok())
            .collect();
        (chain, vetoes)
    }

    /// Serve exactly `log` for `account`, as a server that drops or reorders entries would.
    /// What was in effect belongs to the old log, so it is forgotten.
    pub fn replace_rosters(&mut self, account: AccountId, log: Vec<Vec<u8>>) {
        self.in_effect.remove(&account);
        self.rosters.insert(account, log);
    }

    /// Read-only snapshot of stored roster bytes for `account`.
    pub(crate) fn rosters_snapshot(&self, account: AccountId) -> Vec<Vec<u8>> {
        self.rosters.get(&account).cloned().unwrap_or_default()
    }

    /// Read-only snapshot of decoded `PendingVetoMessage` blobs for `account`.
    pub(crate) fn vetoes_snapshot(&self, account: AccountId) -> Vec<PendingVetoMessage> {
        let prefix = format!("pending-veto/{}/", hex(&account.0)).into_bytes();
        self.blobs
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .filter_map(|(_, v)| decode_exact(v).ok())
            .collect()
    }

    /// The stored share, ignoring the release policy (inspection by tests and the malicious server).
    pub fn stored_escrow_share(&self, account: AccountId, account_epoch: u64) -> Option<Vec<u8>> {
        self.escrow.get(&(account, account_epoch)).cloned()
    }

    /// The stored tenant share at `account_epoch`, ignoring the release policy (inspection by tests
    /// and the malicious server).
    pub fn stored_tenant_escrow_share(
        &self,
        account: AccountId,
        account_epoch: u64,
    ) -> Option<Vec<u8>> {
        self.tenant_escrow.get(&(account, account_epoch)).cloned()
    }

    /// The latest stored tenant share for `account`, ignoring the release policy.
    pub fn latest_tenant_escrow_share(&self, account: AccountId) -> Option<(u64, Vec<u8>)> {
        self.tenant_escrow
            .range((account, 0)..=(account, u64::MAX))
            .next_back()
            .map(|((_, epoch), share)| (*epoch, share.clone()))
    }

    /// The currently configured signed tenant admin set, if any.
    pub fn tenant_admin_set(&self) -> Option<&SignedTenantAdminSet> {
        self.admin_set.as_ref()
    }

    /// The currently held admin approvals.
    pub fn admin_approvals(&self) -> &[AdminApproval] {
        &self.admin_approvals
    }

    /// Epochs for which this server still holds a share of `account`.
    pub fn escrow_epochs(&self, account: AccountId) -> Vec<u64> {
        self.escrow
            .keys()
            .filter(|(a, _)| *a == account)
            .map(|(_, e)| *e)
            .collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Vetoes use a separate transport channel from the append-only roster log.
pub(crate) fn veto_key(message: &PendingVetoMessage) -> Vec<u8> {
    format!(
        "pending-veto/{}/{}/{}",
        hex(&message.proposal.roster.account.0),
        hex(&message.veto.proposal_hash),
        hex(&message.veto.signer_device.0)
    )
    .into_bytes()
}

impl HonestServer {
    /// The device that is logged in must be on its account's list in effect (spec/02).
    fn check_login(&self, login: &Login) -> Result<(), PublishRefusal> {
        let listed = match self.in_effect.get(&login.account) {
            Some(state) => state.view.history().last().is_some_and(|list| {
                let mut devices = list.roster.devices.iter();
                devices.any(|d| d.device == login.device && d.signature_key == login.key)
            }),
            // After [`Self::replace_rosters`] this is a dishonest server, which asks nothing.
            None => self.rosters.contains_key(&login.account),
        };
        if listed {
            Ok(())
        } else {
            Err(PublishRefusal::NotOnList)
        }
    }
}

impl DeliveryServer for HonestServer {
    /// The server can't see which group belongs to whom, so the rule is the same for every one.
    fn post_as(
        &mut self,
        login: &Login,
        group: [u8; 32],
        msg: Vec<u8>,
    ) -> Result<u64, PublishRefusal> {
        self.check_login(login)?;
        Ok(self.post(group, msg))
    }

    fn post_commit_as(
        &mut self,
        login: &Login,
        group: [u8; 32],
        epoch: u64,
        commit: Vec<u8>,
    ) -> Result<Option<u64>, PublishRefusal> {
        self.check_login(login)?;
        Ok(self.post_commit(group, epoch, commit))
    }

    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64 {
        let log = self.messages.entry(group).or_default();
        log.push(msg);
        log.len() as u64
    }

    fn post_commit(&mut self, group: [u8; 32], epoch: u64, commit: Vec<u8>) -> Option<u64> {
        self.won
            .insert((group, epoch))
            .then(|| self.post(group, commit))
    }

    fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)> {
        self.messages
            .get(&group)
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(i, _)| *i as u64 >= since)
            .map(|(i, b)| (i as u64 + 1, b.clone()))
            .collect()
    }

    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
        let copy = [&b"recovery_seal"[..], b"tenant_seal"];
        if copy.iter().any(|p| key.starts_with(p)) && !self.copy_write_arrives() {
            return;
        }
        if key.starts_with(b"pending-veto/") {
            match decode_exact::<PendingVetoMessage>(&bytes) {
                Ok(message) => drop(self.accept_veto(key, bytes, &message)),
                Err(_) => self.keep_veto(key, bytes),
            }
            return;
        }
        self.store_blob(key, bytes);
    }

    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        #[cfg(test)]
        {
            self.blob_reads += 1;
            let muted = self.listed_only.as_ref();
            if muted.is_some_and(|prefix| key.starts_with(prefix)) {
                return None;
            }
        }
        self.blobs.get(key).cloned()
    }

    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.blobs
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>) {
        self.welcomes.entry(device).or_default().push(bytes);
    }

    fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>> {
        self.welcomes.remove(&device).unwrap_or_default()
    }

    fn post_veto(&mut self, message: &PendingVetoMessage) -> Result<(), PublishRefusal> {
        use openmls::prelude::tls_codec::Serialize;
        match message.tls_serialize_detached() {
            Ok(wire) => self.accept_veto(veto_key(message), wire, message),
            Err(_) => Ok(()),
        }
    }

    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) -> Result<(), PublishRefusal> {
        self.take_roster(account, r, true)
    }

    fn knows_roster_format(&mut self, version_tag: u16) -> bool {
        version_tag == self.roster_format.unwrap_or(PROTOCOL_VERSION)
    }

    fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>> {
        let mut stored = self.rosters_snapshot(account);
        if let Some(state) = self.in_effect.get(&account) {
            let p = openmls_libcrux_crypto::Provider::default();
            let mut known = BTreeMap::new();
            stored.retain(|r| {
                decode_exact(r).map_or(true, |r| {
                    !state.built_on_lost_change(&r, &mut known, p.crypto())
                        && !state.overtaken(&r, p.crypto())
                })
            });
        }
        stored
    }

    fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>) {
        self.packages.entry(device).or_default().push_back(kp);
    }

    fn withdraw_key_packages(&mut self, device: DeviceId, kps: &[Vec<u8>]) {
        if let Some(q) = self.packages.get_mut(&device) {
            q.retain(|stored| !kps.iter().any(|drop| drop == stored));
        }
    }

    fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>> {
        self.packages.get_mut(&device)?.pop_front()
    }

    fn all_stored_bytes(&self) -> Vec<Vec<u8>> {
        self.messages
            .values()
            .flatten()
            .chain(self.blobs.keys())
            .chain(self.blobs.values())
            .chain(self.welcomes.values().flatten())
            .chain(self.rosters.values().flatten())
            .chain(self.packages.values().flatten())
            .chain(self.escrow.values())
            .cloned()
            .collect()
    }

    fn escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        if !self.copy_write_arrives() {
            return;
        }
        // First write wins: a stolen device must not be able to replace the share for a seal
        // and so block a later recovery.
        self.escrow.entry((account, account_epoch)).or_insert(share);
    }

    fn tenant_escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        if !self.copy_write_arrives() {
            return;
        }
        self.tenant_escrow
            .entry((account, account_epoch))
            .or_insert(share);
    }

    fn escrow_release(
        &mut self,
        account: AccountId,
        account_epoch: u64,
        recovery_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        if self.escrow_decision(account, recovery_hash) != ReleaseDecision::Release {
            return None;
        }
        // Release only the epoch the request named, and only one epoch per recovery roster:
        // the first epoch asked for (the opened immediate tier's) binds the recovery.
        if let Some(bound) = self.released_epoch.get(&recovery_hash) {
            if *bound != account_epoch {
                return None;
            }
        }
        let share = self.escrow.get(&(account, account_epoch)).cloned()?;
        self.released_epoch.insert(recovery_hash, account_epoch);
        Some(share)
    }

    fn escrow_delete_before(&mut self, account: AccountId, keep_epoch: u64) {
        self.escrow
            .retain(|(a, epoch), _| *a != account || *epoch >= keep_epoch);
    }

    fn set_server_time(&mut self, now: ServerTime) {
        self.now = now;
        let p = openmls_libcrux_crypto::Provider::default();
        for state in self.in_effect.values_mut() {
            state.advance(now, p.crypto());
        }
    }
}

fn removal_page_key(account: AccountId, device: DeviceId, root: [u8; 32], first: u64) -> Vec<u8> {
    let mut key = b"removal-manifest/".to_vec();
    key.extend(account.0);
    key.extend(device.0);
    key.extend(root);
    key.extend(first.to_be_bytes());
    key
}

/// Publish immutable manifest pages before publishing the signed roster.
pub fn publish_removal_manifest(
    server: &mut dyn DeliveryServer,
    account: AccountId,
    device: DeviceId,
    manifest: &gotthard_core::frontier::RemovalManifest,
) -> Result<(), gotthard_core::CoreError> {
    use openmls::prelude::tls_codec::Serialize;
    for page in manifest.pages(account, device) {
        let bytes = page
            .tls_serialize_detached()
            .map_err(|_| gotthard_core::CoreError::Codec)?;
        server.put_blob(
            removal_page_key(account, device, manifest.root(), page.first_index),
            bytes,
        );
    }
    Ok(())
}

/// Fetch the removed author's manifest pages and answer one of three (spec/01 step 5):
/// - `Proven`: the pages rebuild to the seal's root and count and hold the object;
/// - `NoEvidence`: a page is missing, or the pages do not decode as this author's pages, or do
///   not rebuild to the seal's root and count. Only the seal, which comes from the list the
///   reader already checked, decides what matches; the server can hide a manifest but not
///   forge one;
/// - `NotCovered`: the pages rebuild to the seal's root and count and leave the object out.
pub(crate) fn removal_evidence(
    server: &mut dyn DeliveryServer,
    recipient: DeviceId,
    author: &gotthard_core::authorship::VerifiedAuthor,
    seal: &gotthard_core::authorship::RemovalSealRef,
    crypto: &impl openmls::prelude::OpenMlsCrypto,
) -> gotthard_core::authorship::RemovalEvidence {
    use gotthard_core::authorship::RemovalEvidence;
    use gotthard_core::frontier;
    let Some(hashes) = removal_manifest_hashes(server, recipient, author, seal) else {
        return RemovalEvidence::NoEvidence;
    };
    let Ok(manifest) = frontier::build(&hashes, crypto) else {
        return RemovalEvidence::NoEvidence;
    };
    if manifest.root() != seal.authored_root || manifest.count() != seal.authored_count {
        return RemovalEvidence::NoEvidence;
    }
    let Some(index) = hashes.iter().position(|hash| hash == &author.object_hash) else {
        return RemovalEvidence::NotCovered;
    };
    frontier::prove(&manifest, index as u64, crypto)
        .map_or(RemovalEvidence::NoEvidence, RemovalEvidence::Proven)
}

/// The hashes of every manifest page for this author and seal, in order, or `None` if a page
/// is missing, does not decode, names another author or index, or runs past the seal's count.
fn removal_manifest_hashes(
    server: &mut dyn DeliveryServer,
    recipient: DeviceId,
    author: &gotthard_core::authorship::VerifiedAuthor,
    seal: &gotthard_core::authorship::RemovalSealRef,
) -> Option<Vec<[u8; 32]>> {
    use gotthard_core::frontier::RemovalManifestPage;
    let mut hashes = Vec::new();
    let mut first = 0u64;
    while first < seal.authored_count {
        let key = removal_page_key(author.account, author.device, seal.authored_root, first);
        let wire = server.get_blob_for(&key, recipient)?;
        let page: RemovalManifestPage = decode_exact(&wire).ok()?;
        if (page.account, page.device, page.first_index) != (author.account, author.device, first) {
            return None;
        }
        first = first.checked_add(page.hashes.len() as u64)?;
        if first > seal.authored_count {
            return None;
        }
        hashes.extend(page.hashes);
    }
    Some(hashes)
}

pub(crate) fn fetch_removal_proof(
    server: &mut dyn DeliveryServer,
    recipient: DeviceId,
    author: &gotthard_core::authorship::VerifiedAuthor,
    seal: &gotthard_core::authorship::RemovalSealRef,
    crypto: &impl openmls::prelude::OpenMlsCrypto,
) -> Option<gotthard_core::frontier::AccumulatorProof> {
    match removal_evidence(server, recipient, author, seal, crypto) {
        gotthard_core::authorship::RemovalEvidence::Proven(proof) => Some(proof),
        _ => None,
    }
}
