//! Per-person MLS account group and in-person device approval (spec 02).
use crate::authorship::{AuthorDirectory, RemovalProofs};
use crate::device::SignatureKeyPair;
use crate::freshness::Freshness;
use crate::store::lineage::Own;
pub use crate::trial::AccountReceiveStorage;
use crate::trial::ReceiveProvider;
use crate::{
    authorship::AuthorRef,
    check_suite,
    device::{identity_of, Device},
    history::{
        open_archive_from_chain, seal_archive_with_key, wrap, ArchiveEntry, HistoryChain,
        HistoryKey, WrappedHistoryKey,
    },
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, RosterView,
        SignedRoster, SignedTenantAdminSet, SignedTenantPolicy, SignerKind, TenantEnrolmentAnchor,
    },
    AccountId, AdmissionReason, CoreError, DeviceId, RecoveryCode, SecurityEventSink, SpaceId,
    TimeSample, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use crate::{
    events::NoopSink,
    limits,
    maintenance::{changes, check_update, GroupActivity},
};
use openmls::prelude::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
mod archive;
pub use archive::ArchiveIndexProof;
pub(crate) use archive::LiveArchiveGroup;
mod index;
pub use index::{BackfillOmission, IndexArchiveCursor, RecoveryManifests, ReleasedIndex};
mod own_list;
mod pairing;
pub(crate) mod reinit;
pub use pairing::{seal_key_package, PairingOffer};
use pairing::{welcome_hash, Confirmation};

pub struct Account {
    pub(crate) lineage: Arc<Mutex<crate::store::lineage::LineageTable>>,
    pub(crate) frozen_lineages: BTreeMap<Own, crate::migration::FrozenLineage>,
    index: Arc<Mutex<Arc<crate::authored_index::AuthoredIndex>>>,
    peer_index_roots: crate::authored_index::PeerRoots,
    freshness: Freshness,
    kt_state: Option<crate::kt::KtState>,
    activity: GroupActivity,
    group: MlsGroup,
    signer: Arc<SignatureKeyPair>,
    own_device: DeviceId,
    pending_requests: Mutex<BTreeSet<[u8; 32]>>,
    id: SpaceId,
    roster: RosterView,
    history: HistoryChain,
    // R1 escrow request and released share (snapshot section 7, GOT-42 T9).
    pub(crate) escrow: Option<crate::recovery::EscrowState>,
    waiting_reinit: Option<reinit::WaitingReinit>,
    /// `None` after a restore, until the app has called `hold_archive_for`.
    archive_held_for: Option<BTreeSet<DeviceId>>,
}

pub struct AccountUpdate {
    pub commit: Vec<u8>,
    pub history_wrap: WrappedHistoryKey,
}

pub struct DeviceApproval {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    pub confirmation: Vec<u8>,
    pub roster: SignedRoster,
    pub history_wrap: WrappedHistoryKey,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AccountEvent {
    /// The caller MUST publish this veto immediately and retry it from
    /// [`crate::roster::RosterView::pending_vetoes`] until delivered, even with security events
    /// disabled. A peer that misses it can install the delayed proposal and fork the roster.
    BroadcastPendingVeto(Box<crate::roster::PendingVetoMessage>),
    /// The indicated roster version was installed via [`RosterChange::AppliedDespiteVeto`]
    /// before this MLS commit was merged. The version identifies the roster conflict. Ordinary revocations are never blocked, but the
    /// caller MUST surface this conflict for investigation even when security events are disabled.
    AppliedDespiteVeto(u64),
    DeviceAdded(DeviceId),
    DeviceRemoved(DeviceId),
    /// A message or proposal came from a device whose ID and key were on an earlier list but
    /// aren't on the current one. It doesn't count for anything. The device may have sent it just
    /// before it was removed, or a dishonest server let it through.
    IgnoredUnlisted(DeviceId),
    Other,
}

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("account group operation failed")
}

fn deny(reason: AdmissionReason) -> CoreError {
    CoreError::AdmissionDenied(reason)
}

fn encode(value: &impl tls_codec::Serialize) -> Result<Vec<u8>, CoreError> {
    limits::wire(value.tls_serialized_len())?;
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

// RUSTSEC-2026-0331: ML-KEM-768 plus X25519. OpenMLS exposes a leaf's
// encryption key as an opaque TLS vector, without a public byte accessor.
pub(crate) const HYBRID_LEN: usize = 1184 + 32;

// All 8 canonical Ed25519 torsion points (orders 1, 2, 4, 8) share these five
// little-endian y-coordinates (with the top sign bit cleared). Rejecting them
// together with non-canonical y >= p (= 2^255 - 19) excludes every small-order
// Ed25519 public-key encoding without adding a curve crate dependency.
const SMALL_ORDER_ED25519_Y: [[u8; 32]; 5] = [
    // y = 0: order-4 points (+/- sqrt(-1), 0)
    [0x00; 32],
    // y = 1: identity (0, 1) and its non-canonical sign=1 encoding
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // y = p - 1: order-2 point (0, -1) and its non-canonical sign=1 encoding
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // y = y1: order-8 points (+/- x1, y1)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // y = p - y1: order-8 points (+/- x1, -y1)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
];

/// Reject malformed, non-canonical (`y >= 2^255 - 19`), and small-order Ed25519
/// signature public keys.
pub(crate) fn check_ed25519_key(key: &[u8]) -> Result<(), CoreError> {
    let bytes: &[u8; 32] = key.try_into().map_err(|_| CoreError::Codec)?;
    let mut y = *bytes;
    y[31] &= 0x7f;
    // Non-canonical y >= p = 2^255 - 19 ([0xed, 0xff, ..., 0xff, 0x7f]).
    let non_canonical = y[31] == 0x7f && y[1..31].iter().all(|&b| b == 0xff) && y[0] >= 0xed;
    if non_canonical || SMALL_ORDER_ED25519_Y.contains(&y) {
        return Err(CoreError::Codec);
    }
    Ok(())
}

pub(crate) fn check_leaf(leaf: &LeafNode) -> Result<(), CoreError> {
    let encoded = encode(leaf.encryption_key())?;
    let mut rest = encoded.as_slice();
    let key = crate::wire::vector(&mut rest)?;
    if !rest.is_empty() || key.len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    check_ed25519_key(leaf.signature_key().as_slice())
}

pub(crate) fn check_package(kp: &KeyPackage) -> Result<(), CoreError> {
    limits::wire(tls_codec::Size::tls_serialized_len(kp))?;
    check_suite(kp.ciphersuite())?;
    if kp.hpke_init_key().as_slice().len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    check_leaf(kp.leaf_node())
}

pub(crate) fn entry_for(
    credential: &Credential,
    key: &[u8],
    roster: &DeviceRoster,
) -> Result<DeviceId, CoreError> {
    let (account, id) = identity_of(credential)?;
    if account != roster.account {
        return Err(deny(AdmissionReason::UnknownAccount));
    }
    if !roster
        .devices
        .iter()
        .any(|d| d.device == id && d.signature_key == key)
    {
        return Err(deny(AdmissionReason::KeyNotInRoster));
    }
    Ok(id)
}

pub(crate) fn check_members(
    members: impl Iterator<Item = Member>,
    roster: &DeviceRoster,
) -> Result<(), CoreError> {
    let mut seen = BTreeSet::new();
    for member in members {
        if member.encryption_key.len() != HYBRID_LEN {
            return Err(CoreError::Codec);
        }
        check_ed25519_key(&member.signature_key)?;
        let id = entry_for(&member.credential, &member.signature_key, roster)?;
        if !seen.insert(id) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    if seen.len() != roster.devices.len() {
        return Err(deny(AdmissionReason::IncompleteDeviceSet));
    }
    Ok(())
}

impl Account {
    /// Create a fresh account group. The caller supplies the user recovery material.
    ///
    /// A new account belongs to no tenant. A business account is created like any other and
    /// then joins with [`Self::enrol_tenant`], with all its checks, the wait and the veto.
    pub fn create(
        p: &impl OpenMlsProvider,
        device: &Device,
        recovery_public: Vec<u8>,
        recovery_seal_key: Vec<u8>,
        now: TimeSample,
    ) -> Result<(Self, SignedRoster), CoreError> {
        Self::create_with_lifetime(
            p,
            device,
            recovery_public,
            recovery_seal_key,
            now,
            Lifetime::default(),
        )
    }

    fn create_with_lifetime(
        p: &impl OpenMlsProvider,
        device: &Device,
        recovery_public: Vec<u8>,
        recovery_seal_key: Vec<u8>,
        now: TimeSample,
        lifetime: Lifetime,
    ) -> Result<(Self, SignedRoster), CoreError> {
        let first = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account: device.account,
            version: 0,
            prev: [0; 32],
            devices: vec![RosterEntry {
                device: device.id,
                signature_key: device.public_key().to_vec(),
                added_at: now.wall_secs,
            }],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: recovery_public,
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key,
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        }
        .sign(device.signer(), SignerKind::Device)?;
        let mut roster = RosterView::genesis(first.clone(), p.crypto())?;
        roster.effective(now);
        let id = SpaceId::random(p.rand())?;
        let config = MlsGroupCreateConfig::builder()
            .capabilities(crate::space::capabilities())
            .ciphersuite(GOTTHARD_SUITE)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .lifetime(lifetime)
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
        roster.bind_group(id, device);
        Ok((
            Self {
                freshness: Freshness::new(now),
                kt_state: Some(
                    crate::kt::KtState::new(crate::kt::KT_DIRECTORY_ORIGIN, now)
                        .expect("default KT directory origin is valid"),
                ),
                activity: GroupActivity::new(&group, now),
                group,
                id,
                roster,
                signer: device.shared_signer(),
                own_device: device.id,
                pending_requests: Mutex::default(),
                lineage: device.bind_lineage(Default::default()),
                frozen_lineages: BTreeMap::new(),
                index: Arc::default(),
                peer_index_roots: BTreeMap::new(),
                escrow: None,
                waiting_reinit: None,
                archive_held_for: Some(BTreeSet::new()),
                history,
            },
            first,
        ))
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

    /// Poll KT freshness on the device's local clocks even when the server sends nothing
    /// (S0b T6b, `spec/08-key-transparency.md`).
    ///
    /// Emits [`SecurityEvent::KtStaleWarning`] on every poll while stale until an audit at the
    /// latest root succeeds. On a restored account (until snapshot section 10 lands), initialises
    /// KT state as unchecked (`KtState::restored_unchecked`, never as a brand-new device), so the
    /// warning fires immediately and access-widening actions remain blocked until the first
    /// successful audit. Rollback and split-view memory from before the restart is still lost
    /// until snapshot section 10 lands.
    pub fn check_kt_freshness(&mut self, now: TimeSample, sink: &mut dyn SecurityEventSink) {
        self.kt_state
            .get_or_insert_with(|| {
                crate::kt::KtState::restored_unchecked(crate::kt::KT_DIRECTORY_ORIGIN, now)
                    .expect("default KT directory origin is valid")
            })
            .check_freshness(now, sink);
    }

    /// Gate a user or device action against local KT staleness (O12) and post-restore unchecked
    /// state (B-I1).
    ///
    /// On a restored account with no saved snapshot section 10, treats the account as unchecked
    /// until its first successful audit: `ApproveDevice` and `WidenRoster` return
    /// `Err(CoreError::KtStale)`, `BulkExport` returns `Ok(KtGate::StepUp)`, and protective
    /// actions (`RemoveDevice`, `Veto`, `Cancel`, `DenyTenantHistory`) always return
    /// `Ok(KtGate::Allow)`.
    pub fn kt_gate(
        &self,
        action: crate::kt::KtAction,
        now: TimeSample,
    ) -> Result<crate::kt::KtGate, CoreError> {
        match &self.kt_state {
            Some(kt) => kt.gate(action, now),
            None => match action {
                crate::kt::KtAction::RemoveDevice
                | crate::kt::KtAction::Veto
                | crate::kt::KtAction::Cancel
                | crate::kt::KtAction::DenyTenantHistory => Ok(crate::kt::KtGate::Allow),
                crate::kt::KtAction::BulkExport => Ok(crate::kt::KtGate::StepUp),
                crate::kt::KtAction::ApproveDevice | crate::kt::KtAction::WidenRoster => {
                    Err(CoreError::KtStale)
                }
            },
        }
    }

    /// Read-only access to the account's KT state (`None` after restore until snapshot section 10
    /// lands or [`Self::check_kt_freshness`]/[`Self::kt_state_mut`] initialises an unchecked
    /// post-restore state).
    pub fn kt_state(&self) -> Option<&crate::kt::KtState> {
        self.kt_state.as_ref()
    }

    /// Mutable access to the account's KT state.
    ///
    /// On a restored account with no saved snapshot section 10, initialises as unchecked
    /// (`KtState::restored_unchecked`) rather than as a brand-new device so restarts never clear
    /// warnings or access-widening blocks.
    pub fn kt_state_mut(&mut self, now: TimeSample) -> &mut crate::kt::KtState {
        self.kt_state.get_or_insert_with(|| {
            crate::kt::KtState::restored_unchecked(crate::kt::KT_DIRECTORY_ORIGIN, now)
                .expect("default KT directory origin is valid")
        })
    }

    pub fn id(&self) -> SpaceId {
        self.id
    }

    /// Recognize a receiver's previously adopted Welcome across restarts.
    /// A different ciphertext for a pinned predecessor is a fork.
    pub fn accepted_migration_welcome(
        &self,
        predecessor: SpaceId,
        bytes: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        crate::limits::wire(bytes.len())?;
        let table = self.lineage.lock().map_err(mls)?;
        let Some(accepted) = table.accepted_welcomes.get(&predecessor) else {
            return Ok(false);
        };
        let digest = crypto
            .hash(crate::GOTTHARD_SUITE.hash_algorithm(), bytes)
            .map_err(mls)?;
        if digest.as_slice() != accepted {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(true)
    }

    /// Pinned local observations for this retired predecessor, if the device
    /// witnessed retirement and successfully verified its protected pages.
    pub fn retirement_seals(
        &self,
        space: SpaceId,
    ) -> Result<Option<&crate::history::lineage_index::LineageSeals>, CoreError> {
        self.historical_context(space)?;
        let replaced = self.lineage.lock().map_err(mls)?.replaced(space);
        Ok(replaced
            .and_then(|own| self.frozen_lineages.get(&own))
            .map(|record| record.seals.as_ref()))
    }

    /// Select historical verification parameters only for a bound predecessor.
    pub fn historical_context(
        &self,
        space: SpaceId,
    ) -> Result<crate::store::HistoricalContext, CoreError> {
        self.lineage.lock().map_err(mls)?.historical_context(space)
    }

    /// Read an opened bridge only via the authenticated successor that supplied it.
    pub fn historical_context_via(
        &self,
        successor: SpaceId,
        space: SpaceId,
    ) -> Result<crate::store::HistoricalContext, CoreError> {
        self.lineage
            .lock()
            .map_err(mls)?
            .context_via(successor, space)
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Capture the local view and pending pairing IDs alongside a consistent
    /// platform export of this account's MLS storage.
    pub fn snapshot(&self, storage: Vec<u8>) -> Result<crate::store::DeviceSnapshot, CoreError> {
        self.snapshot_with_spaces(storage, &[])
    }

    /// Capture the account and every space in the platform's quiesced MLS export.
    ///
    /// The app may leave a space out, and then doesn't have it after a restart. If that
    /// space has an accepted upgrade whose Welcome is still missing, keep its group in
    /// the MLS storage. Once the group is deleted, the invitation is lost and somebody
    /// has to invite the device again.
    pub fn snapshot_with_spaces(
        &self,
        storage: Vec<u8>,
        spaces: &[&crate::space::Space],
    ) -> Result<crate::store::DeviceSnapshot, CoreError> {
        let mut storage = zeroize::Zeroizing::new(storage);
        let mut freshness = crate::freshness::FreshnessSection::start(spaces.len())?;
        self.freshness.encode_group(
            &mut freshness,
            (self.id, Default::default()),
            self.epoch(),
            crate::MAX_DEVICES_PER_ACCOUNT,
        )?;
        let mut spaces = spaces.to_vec();
        spaces.sort_unstable_by_key(|space| space.id());
        for space in &spaces {
            let frozen = self
                .frozen_lineages
                .get(&space.own())
                .filter(|f| !space.ordinary_won(f));
            space.encode_freshness(
                &mut freshness,
                space.snapshot_epoch(frozen)?.0,
                self.roster.tip().roster.account,
                self.own_device,
            )?;
        }
        let requests = self.pending_requests.lock().map_err(mls)?;
        let mut snapshot = crate::store::DeviceSnapshot::with_activity(
            std::mem::take(&mut *storage),
            &self.roster,
            &requests,
            freshness,
            spaces.len().saturating_add(1),
            |out| {
                self.activity.encode(out, &self.group)?;
                let mut previous = None;
                for space in &spaces {
                    if space.id() == self.id || previous == Some(space.id()) {
                        return Err(CoreError::Codec);
                    }
                    previous = Some(space.id());
                    let frozen = self
                        .frozen_lineages
                        .get(&space.own())
                        .filter(|f| !space.ordinary_won(f));
                    space.encode_activity(
                        out,
                        self.roster.tip().roster.account,
                        self.own_device,
                        self.signer.public(),
                        space.snapshot_epoch(frozen)?,
                    )?;
                }
                Ok(())
            },
            self.escrow.as_ref(),
        )?;
        snapshot.index = self.index.lock().map_err(mls)?.clone();
        snapshot.sections[5].1 = crate::authored_index::encode_checkpoints(
            &snapshot.index.checkpoints(),
            &self.peer_index_roots,
        )?;
        let mut table = self.lineage.lock().map_err(mls)?.clone();
        // A path leaves the snapshot with its anchor, including when an app
        // deliberately omits that group. Local retirements are never filtered.
        table
            .opened
            .retain(|id, _| spaces.binary_search_by_key(id, |s| s.id()).is_ok());
        snapshot.opened.clone_from(&table.opened);
        snapshot.ended.clone_from(&table.ended);
        table.check_group(&self.group)?;
        for space in &spaces {
            table.check_group(space.mls_group())?;
        }
        snapshot.sections[7].1 = table.encode()?;
        snapshot.frozen = self.frozen_lineages.clone();
        // A removal ends what was only prepared in the same membership.
        snapshot
            .frozen
            .retain(|own, record| record.suspension.is_some() || !table.ended.contains_key(own));
        for space in &spaces {
            if snapshot
                .frozen
                .get(&space.own())
                .is_some_and(|f| space.ordinary_won(f))
            {
                snapshot.frozen.remove(&space.own());
            }
        }
        let evidence = crate::store::evidence::Evidence::capture(
            spaces.into_iter(),
            &table,
            &snapshot.frozen,
        )?;
        evidence.append(&table, &mut snapshot.sections[7].1)?;
        Ok(snapshot)
    }

    /// Reopen after importing this snapshot's MLS bytes into the provider.
    /// Use the corresponding device and account group ID from local storage.
    /// Outstanding offers require their original, locally retained secrets.
    pub fn from_restored(
        p: &impl OpenMlsProvider,
        device: &Device,
        id: SpaceId,
        state: crate::store::RestoredState,
    ) -> Result<Self, CoreError> {
        Ok(Self::from_restored_with_spaces(p, device, id, state, &[])?.0)
    }

    /// Supply the complete space inventory from the imported MLS storage.
    /// Return the groups together only after every freshness record matches.
    pub fn from_restored_with_spaces(
        p: &impl OpenMlsProvider,
        device: &Device,
        id: SpaceId,
        mut state: crate::store::RestoredState,
        space_ids: &[SpaceId],
    ) -> Result<(Self, BTreeMap<SpaceId, crate::space::Space>), CoreError> {
        let mut saved = state.freshness;
        if saved.account.id != id || saved.spaces.len() != space_ids.len() {
            return Err(CoreError::Codec);
        }
        if state.device != device.id || state.roster.tip().roster.account != device.account {
            return Err(CoreError::NotInRoster);
        }
        limits::check(
            state.pending_requests.len(),
            crate::MAX_DEVICES_PER_ACCOUNT,
            "pending approvals",
        )?;
        let group = MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0))
            .map_err(mls)?
            .ok_or_else(|| mls(()))?;
        check_suite(group.ciphersuite())?;
        let own = group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if identity_of(own.credential())? != (device.account, device.id)
            || own.signature_key().as_slice() != device.public_key()
        {
            return Err(CoreError::NotInRoster);
        }
        limits::devices(
            group
                .members()
                .take(crate::MAX_DEVICES_PER_ACCOUNT + 1)
                .count(),
        )?;
        let mut retained = BTreeSet::new();
        for member in group.members() {
            if member.encryption_key.len() != HYBRID_LEN
                || !retained.insert(restored_id(&member, &state.roster)?)
            {
                return Err(CoreError::Codec);
            }
        }
        state.roster.bind_group(id, device);
        let mut history = HistoryChain::new();
        history.insert(HistoryKey::current(&group, id, p.crypto())?);
        let freshness = saved.account.into_freshness(&group)?;
        let activity = state
            .activity
            .remove(&id)
            .ok_or(CoreError::Codec)?
            .bind(&group)?;
        if state.activity.len() != space_ids.len() {
            return Err(CoreError::Codec);
        }
        let mut spaces = BTreeMap::new();
        for space_id in space_ids {
            let record = saved.spaces.remove(space_id).ok_or(CoreError::Codec)?;
            let timers = state.activity.remove(space_id).ok_or(CoreError::Codec)?;
            let own = (*space_id, record.membership);
            let mut space = crate::space::Space::from_saved_group(
                p,
                device,
                record,
                timers,
                state.frozen.get(&own),
            )?;
            state.lineage.check_group(space.mls_group())?;
            state.lineage.observe_content_group(space.mls_group())?;
            state.lineage.hold(own, space.epoch());
            if let Some((floor, auth)) = state.floors.remove(&own) {
                if space.epoch_authenticator() != auth {
                    return Err(CoreError::AuthoredIndexMismatch);
                }
                space.lineage_floor = Some(floor);
            }
            if let Some(record) = state.frozen.get(&own) {
                space.watch_transition(record);
            }
            spaces.insert(*space_id, space);
        }
        state.lineage.check_group(&group)?;
        // A finished upgrade keeps its frozen record, but its target is in use.
        for (own, record) in &state.frozen {
            if record.suspension.is_some() && state.lineage.successor(own.0).is_none() {
                let target = SpaceId::from_group_id(record.proposal.group_id())?;
                state.lineage.reserve_target(target, *own);
            }
        }
        let lineage = device.bind_lineage(state.lineage);
        for space in spaces.values_mut() {
            space.local_table = Arc::downgrade(&lineage);
        }
        Ok((
            Self {
                freshness,
                kt_state: None,
                activity,
                group,
                id,
                roster: state.roster,
                signer: device.shared_signer(),
                own_device: device.id,
                pending_requests: Mutex::new(state.pending_requests),
                lineage,
                frozen_lineages: state.frozen,
                index: Arc::new(Mutex::new(Arc::new(state.index))),
                peer_index_roots: state.peers,
                escrow: state.escrow.take(),
                waiting_reinit: None,
                archive_held_for: None,
                history,
            },
            spaces,
        ))
    }

    // The first key for an ID uses the original section-6 record. Once the
    // account rotates that ID's key, separate the new lifetime by its
    // first effective roster version. A late read still uses its signing version.
    fn index_author(
        &self,
        account: AccountId,
        device: DeviceId,
        version: u64,
    ) -> crate::authored_index::Author {
        let mut generation = 0;
        if account == self.roster.tip().roster.account {
            let mut seen = false;
            let mut previous = None;
            for roster in self
                .roster
                .history()
                .take_while(|r| r.roster.version <= version)
            {
                let member = roster.roster.devices.iter().find(|d| d.device == device);
                let key = member.map(|d| d.signature_key.as_slice());
                if seen && key.is_some() && key != previous {
                    generation = roster.roster.version;
                }
                seen |= key.is_some();
                previous = key;
            }
        }
        (account, device, generation)
    }

    /// Record an object only after a successful authenticated read; a retry is idempotent.
    pub fn record_accepted(
        &self,
        receipt: crate::authorship::AcceptedObject,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let verified = receipt.0;
        let mut index = self.index.lock().map_err(mls)?;
        Arc::make_mut(&mut *index).record(
            self.index_author(verified.account, verified.device, verified.roster_version),
            verified.object_hash,
            crypto,
        )
    }

    fn checked_author_ref(&self) -> Result<AuthorRef, CoreError> {
        let author = self.author_ref();
        if !self
            .roster
            .tip()
            .roster
            .devices
            .iter()
            .any(|d| d.device == author.device && d.signature_key == self.signer.public())
        {
            return Err(CoreError::NotInRoster);
        }
        Ok(author)
    }

    /// Bind verified reads and Q2.16 holds to this device while forwarding security events.
    /// Keep the observer on the reader for both preflight verification and the full open.
    pub fn lineage_sink<'a>(
        &self,
        events: &'a mut dyn SecurityEventSink,
    ) -> crate::history::lineage_index::LineageSink<'a> {
        crate::history::lineage_index::LineageSink {
            index: crate::history::lineage_index::LineageObserver(self.lineage.clone()),
            events,
        }
    }

    /// Freeze both manifests at the live MLS epoch using this device's scoped receipts.
    pub fn build_lineage_seals(
        &self,
        space: &crate::space::Space,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<crate::history::lineage_index::LineageSeals, CoreError> {
        self.build_lineage_at(space, self.lineage_floor(space)?, space.epoch(), crypto)
    }

    pub(crate) fn local_signature_key(&self) -> &[u8] {
        self.signer.public()
    }

    pub(crate) fn lineage_floor(&self, space: &crate::space::Space) -> Result<u64, CoreError> {
        space.lineage_floor(
            self.author_ref().account,
            self.own_device,
            self.signer.public(),
        )
    }

    #[cfg(test)]
    pub(crate) fn frozen(&self, id: SpaceId) -> Option<&crate::migration::FrozenLineage> {
        self.frozen_lineages
            .values()
            .find(|f| f.seals.space() == id)
    }

    /// The upgrade prepared in this membership. One that an ordinary commit has beaten no
    /// longer counts, but its record stays until a new attempt succeeds: if this device is
    /// removed before that, only the record explains the older save.
    pub(crate) fn prepared(
        &self,
        space: &crate::space::Space,
    ) -> Option<&crate::migration::FrozenLineage> {
        let record = self.frozen_lineages.get(&space.own())?;
        (!space.ordinary_won(record)).then_some(record)
    }

    pub(crate) fn build_lineage_at(
        &self,
        space: &crate::space::Space,
        floor: u64,
        epoch: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<crate::history::lineage_index::LineageSeals, CoreError> {
        if self.prepared(space).is_some() {
            return Err(CoreError::MigrationRejected);
        }
        let own = space.own();
        let table = self.lineage.lock().map_err(mls)?;
        let observed = table.observed(own);
        observed.ok_or(CoreError::AuthoredIndexMismatch)?.freeze(
            own.0,
            floor,
            self.own_device,
            epoch,
            crypto,
        )
    }

    fn record_output(
        &self,
        author: AuthorRef,
        hash: [u8; 32],
        scope: Option<(SpaceId, std::ops::RangeInclusive<u64>)>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let owner = self.index_author(author.account, author.device, author.roster_version);
        let mut locked = self.index.lock().map_err(mls)?;
        let index = Arc::make_mut(&mut *locked);
        index.record(owner, hash, crypto)?;
        if let Some((space, epochs)) = scope {
            self.lineage.lock().map_err(mls)?.record(
                space,
                epochs,
                hash,
                crate::history::lineage_index::Observation::Accepted,
            );
        }
        Ok(())
    }

    pub fn seal_item(
        &self,
        key: &HistoryKey,
        item: crate::ItemId,
        version: u32,
        content_type: crate::item::ContentType,
        plaintext: &[u8],
        provider: &impl OpenMlsProvider,
    ) -> Result<crate::item::SealedItem, CoreError> {
        let (sealed, hash) = crate::item::seal_item_with_hash(
            key,
            item,
            version,
            content_type,
            plaintext,
            self.signer.as_ref(),
            self.checked_author_ref()?,
            provider,
        )?;
        self.record_output(
            self.author_ref(),
            hash,
            Some((key.space, key.epoch..=key.epoch)),
            provider.crypto(),
        )?;
        Ok(sealed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_chunks(
        &self,
        key: &HistoryKey,
        item: crate::ItemId,
        version: u32,
        content_type: crate::item::ContentType,
        length: u64,
        input: impl std::io::Read,
        output: impl std::io::Write,
        provider: &impl OpenMlsProvider,
    ) -> Result<crate::chunked::SealedChunks, CoreError> {
        let sealed = crate::chunked::seal_object(
            key,
            item,
            version,
            content_type,
            length,
            input,
            output,
            self.signer.as_ref(),
            self.checked_author_ref()?,
            provider,
        )?;
        self.record_output(
            self.author_ref(),
            sealed.object_hash,
            Some((key.space, key.epoch..=key.epoch)),
            provider.crypto(),
        )?;
        Ok(sealed)
    }

    pub(crate) fn authored_frontier(
        &self,
        author: AccountId,
        device: DeviceId,
    ) -> Result<crate::frontier::FrontierAccumulator, CoreError> {
        Ok(self.index.lock().map_err(mls)?.frontier(self.index_author(
            author,
            device,
            self.roster.tip().roster.version,
        )))
    }

    /// Rebuild the append-ordered manifest over locally accepted objects of this author.
    pub fn removal_manifest(
        &self,
        account: AccountId,
        device: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<crate::frontier::RemovalManifest, CoreError> {
        self.index.lock().map_err(mls)?.manifest(
            self.index_author(account, device, self.roster.tip().roster.version),
            crypto,
        )
    }

    /// Reference the local signer at the installed roster version.
    pub fn author_ref(&self) -> crate::authorship::AuthorRef {
        let roster = &self.roster.tip().roster;
        crate::authorship::AuthorRef {
            account: roster.account,
            device: self.own_device,
            roster_version: roster.version,
        }
    }

    pub fn roster(&mut self) -> &mut RosterView {
        &mut self.roster
    }

    /// Install a change to the person's own account that this device refuses because of a veto.
    /// Call it only after the person has said that the change is right (spec/02, Late changes).
    ///
    /// A change that only removes devices always goes through. Any other, such as one that lists
    /// a new device or key or changes a recovery signer, the tenant policy or a seal key, needs
    /// [`crate::kt::KtAction::WidenRoster`] from [`Self::kt_gate`] and an audit of a new log entry
    /// that is newer than the Stop, also on a new device that never checked. Without them the call
    /// gives [`CoreError::KtStale`] and changes nothing: check the key log, then call again. A
    /// check proves only a recent view of the log, not that the log holds this change.
    ///
    /// If the change arrives again meanwhile and no longer has to wait on this device, it is
    /// installed with [`crate::roster::RosterChange::AppliedDespiteVeto`] (spec/02). The rest is as
    /// for [`RosterView::accept_denied_change`].
    pub fn accept_denied_change(
        &mut self,
        proposal_hash: [u8; 32],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<crate::roster::RosterChange, CoreError> {
        let audited = self.kt_state.as_ref().and_then(|kt| kt.last_audit_at());
        let may_widen = matches!(
            self.kt_gate(crate::kt::KtAction::WidenRoster, now),
            Ok(crate::kt::KtGate::Allow)
        ) && audited
            .is_some_and(|at| self.roster.checked_after_stop(&proposal_hash, at));
        let widening = may_widen.then_some(()).ok_or(CoreError::KtStale);
        self.roster
            .accept_denied(proposal_hash, now, widening, crypto, sink)
    }

    /// Install a contact's change that this device refuses because of a veto. Call it only after
    /// the person has asked the contact another way. The key log doesn't cover contacts yet.
    ///
    /// The person's own list, or any list that belongs to an [`Account`], gives
    /// [`CoreError::AcceptThroughAccount`] and changes nothing. If this device has a second
    /// account, its list counts as a contact's here: the app must accept changes to its own
    /// lists through the account they belong to, with [`Self::accept_denied_change`].
    ///
    /// The rest is as for [`RosterView::accept_denied_change`].
    pub fn accept_denied_contact_change(
        &self,
        contact: &mut RosterView,
        proposal_hash: [u8; 32],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<crate::roster::RosterChange, CoreError> {
        if contact.has_group() || contact.tip().roster.account == self.roster.tip().roster.account {
            return Err(CoreError::AcceptThroughAccount);
        }
        contact.accept_denied(proposal_hash, now, Ok(()), crypto, sink)
    }

    pub fn due_self_update(&self, now: TimeSample) -> bool {
        self.group.is_active() && self.activity.due(now)
    }

    pub fn stale_devices(&self, now: TimeSample) -> Vec<DeviceId> {
        self.activity
            .stale(now)
            .into_iter()
            .filter_map(|i| {
                let member = self.group.member_at(i)?;
                entry_for(
                    &member.credential,
                    &member.signature_key,
                    &self.roster.tip().roster,
                )
                .ok()
            })
            .collect()
    }

    /// Sign an ordinary device removal with the manifest of objects accepted by this device.
    /// The caller publishes the signed successor and its manifest together. The device stays on
    /// this device's own list until [`Self::install_stored`].
    pub fn propose_revoke(
        &mut self,
        target: DeviceId,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(SignedRoster, crate::frontier::RemovalManifest), CoreError> {
        self.roster.effective_with_events(now, crypto, sink);
        let parent = self.roster.tip();
        let mut next = parent.roster.clone();
        let position = next
            .devices
            .iter()
            .position(|member| member.device == target)
            .ok_or(CoreError::NotInRoster)?;
        let removed = next.devices.remove(position);
        self.sign_retirement(next, removed, now, crypto)
    }

    /// Prepare the same-ID successor while the retiring signing key is still
    /// available. Its manifest and roster are published together and installed afterwards, as
    /// for revoke.
    pub fn propose_key_rotation(
        &mut self,
        replacement_key: &[u8],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(SignedRoster, crate::frontier::RemovalManifest), CoreError> {
        check_ed25519_key(replacement_key)?;
        self.roster.effective_with_events(now, crypto, sink);
        let mut next = self.roster.tip().roster.clone();
        let member = next
            .devices
            .iter_mut()
            .find(|d| d.device == self.own_device && d.signature_key == self.signer.public())
            .ok_or(CoreError::NotInRoster)?;
        if member.signature_key == replacement_key {
            return Err(CoreError::Codec);
        }
        let retired = member.clone();
        member.signature_key = replacement_key.to_vec();
        self.sign_retirement(next, retired, now, crypto)
    }

    fn sign_retirement(
        &mut self,
        mut next: DeviceRoster,
        removed: RosterEntry,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(SignedRoster, crate::frontier::RemovalManifest), CoreError> {
        let manifest = self.removal_manifest(next.account, removed.device, crypto)?;
        next.removals = vec![crate::roster::RemovalSeal {
            device: removed.device,
            signature_key: removed.signature_key,
            authored_count: manifest.count(),
            authored_root: Some(manifest.root()),
        }];
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        next.prev = self.roster.tip().hash(crypto)?;
        let proposal = next.sign(&self.signer, SignerKind::Device)?;
        self.check_own_change(&proposal, now, crypto)?;
        Ok((proposal, manifest))
    }

    /// Join a tenant (spec/03). Publish the signed change, then call [`Self::install_stored`].
    /// It is sensitive: 72 hours, and any device can veto it. On an error nothing
    /// is proposed. While another installed change is pending it fails with
    /// `RecoveryNotYetEffective`; repeating the same call returns the same signed change again.
    /// A change that is signed but not yet installed isn't seen here: install or drop it first.
    pub fn enrol_tenant(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        let current = self.roster.effective_with_events(now, crypto, sink);
        let next = anchor.enrol(current, policy, set, crypto)?;
        self.sign_sensitive_change(next, now, crypto)
    }

    /// Change the tenant policy, the admin set or both, under the keys already enrolled;
    /// delayed and vetoable like [`Self::enrol_tenant`]. The tenant can also change them, and
    /// its keys, in a roster it signs itself: a delayed recovery with the same wait and veto
    /// (spec/02).
    pub fn propose_tenant_policy_update(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        let current = self.roster.effective_with_events(now, crypto, sink);
        let next = anchor.update(current, policy, set, crypto)?;
        self.sign_sensitive_change(next, now, crypto)
    }

    /// Replace the printed recovery code (spec/03 step 6). `code` and its public key come from
    /// [`crate::generate_recovery_key`]; only public keys enter the device list. The change is
    /// sensitive: 72 hours, and any device can veto it.
    ///
    /// During the 72 hours neither code alone starts a recovery: the old one is no longer the
    /// list's newest, and the new one doesn't count yet (spec/03 step 6). A recovery started with
    /// both codes waits for the change to take effect. After a Stop, the old code is the newest
    /// again, but no code brings the person back: not the old one, not the new one, not both,
    /// and not after later changes either (`RosterFork`). This lasts until the restored-list
    /// repair (F4), so the person must keep a device. With only one sheet there is no way back
    /// during the 72 hours, and with only the old sheet none afterwards either.
    ///
    /// The new code opens only a copy that was sealed to it, so once the change has taken effect
    /// the app must commit an account epoch and upload both tiers at once, trying again until
    /// that has worked. Until then the person must keep a device.
    ///
    /// Publish the signed change, then call [`Self::install_stored`].
    ///
    /// Retry with the same code, as with [`Self::enrol_tenant`]. A public key that is not the
    /// code's, or the code already in effect, gives `RecoveryKeyMismatch`.
    pub fn propose_new_recovery_code(
        &mut self,
        code: &RecoveryCode,
        code_key: &[u8],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        // A list with a key that no printed code opens would lock the person out.
        code.bind(code_key, crypto)?;
        let mut next = self.roster.effective_with_events(now, crypto, sink).clone();
        let signer = next
            .recovery_signers
            .iter_mut()
            .find(|signer| signer.kind == RecoverySignerKind::UserRecovery)
            .filter(|signer| signer.signature_key != code_key)
            .ok_or(CoreError::RecoveryKeyMismatch)?;
        signer.signature_key = code_key.to_vec();
        next.recovery_seal_key = code.seal_keypair(next.account, crypto)?.public;
        self.sign_sensitive_change(next, now, crypto)
    }

    fn sign_sensitive_change(
        &mut self,
        mut next: DeviceRoster,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<SignedRoster, CoreError> {
        next.removals = Vec::new();
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        next.prev = self.roster.tip().hash(crypto)?;
        // Never sign a competing child of a pending change: applying it would report a fork
        // that nobody made. A retry gets the identical proposal back. This sees a change only
        // after `install_stored`. Until then the app has to keep to one own change at a time.
        if let Some((pending, at)) = self.roster.pending() {
            if pending.signer_kind == SignerKind::Device
                && pending.signer_key == self.signer.public()
                && pending.roster == next
            {
                return Ok(pending.clone());
            }
            return Err(CoreError::RecoveryNotYetEffective { at });
        }
        let proposal = next.sign(&self.signer, SignerKind::Device)?;
        self.check_own_change(&proposal, now, crypto)?;
        Ok(proposal)
    }

    /// Bind the expiry to all objects accepted locally for this device. Publish the signed change,
    /// then call [`Self::install_stored`].
    pub fn propose_expiry(
        &mut self,
        p: &impl OpenMlsProvider,
        device: DeviceId,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<SignedRoster, CoreError> {
        let roster = self.roster.effective_with_events(now, p.crypto(), sink);
        check_members(self.group.members(), roster)?;
        let member = self
            .group
            .members()
            .find(|m| identity_of(&m.credential).is_ok_and(|(_, id)| id == device))
            .ok_or(CoreError::NotInRoster)?;
        self.activity
            .stale_since(member.index, now)
            .ok_or(CoreError::NotInRoster)?;
        let account = roster.account;
        let index = self.authored_frontier(account, device)?;
        self.roster
            .propose_expiry(device, &self.signer, &index, now, p.crypto(), sink)
    }

    /// An optional MLS Update for a peer to commit. Sending does not reset the timer.
    pub fn propose_leaf_update(&mut self, p: &impl OpenMlsProvider) -> Result<Vec<u8>, CoreError> {
        encode(&crate::maintenance::propose_leaf_update(
            &mut self.group,
            p,
            &self.signer,
        )?)
    }

    fn waiting_reinit_active(&self, effective: &DeviceRoster) -> bool {
        self.waiting_reinit.as_ref().is_some_and(|w| {
            self.epoch() == w.epoch
                && self.group.epoch_authenticator().as_slice() == w.authenticator.as_slice()
                && crate::policy::listed(effective, w.committer_device, &w.committer_key)
        })
    }

    fn has_waiting_reinit(&self, now: TimeSample) -> bool {
        if self.waiting_reinit.is_none() {
            return false;
        }
        let mut view = self.roster.clone();
        let effective = view.effective(now);
        self.waiting_reinit_active(effective)
    }

    pub fn self_update(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<AccountUpdate, CoreError> {
        if self.has_waiting_reinit(now) {
            return Err(CoreError::MigrationRejected);
        }
        let member = self
            .group
            .member_at(self.group.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        // Not ours to replace or clear.
        if self.group.pending_commit().is_some() {
            return Err(mls(()));
        }
        // A proposal from a device that isn't listed any more must not get into this change. MLS
        // can only include all waiting proposals or none. Whoever made the others can try again.
        let roster = self.roster.effective(now);
        let all_listed = self.group.pending_proposals().all(|q| {
            let Sender::Member(index) = *q.sender() else {
                return false;
            };
            self.group
                .member_at(index)
                .is_some_and(|m| entry_for(&m.credential, &m.signature_key, roster).is_ok())
        });
        let result = (|| {
            let bundle = self
                .group
                .commit_builder()
                .leaf_node_parameters(LeafNodeParameters::default())
                .consume_proposal_store(all_listed)
                .load_psks(p.storage())
                .map_err(mls)?
                .build(p.rand(), p.crypto(), self.signer.as_ref(), |_| true)
                .map_err(mls)?
                .stage_commit(p)
                .map_err(mls)?;
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            check_commit(&self.group, staged, &self.roster, &member)?;
            Ok(AccountUpdate {
                commit: encode(bundle.commit())?,
                history_wrap: self.merge_own_commit(p, now)?,
            })
        })();
        if result.is_err() {
            self.group.clear_pending_commit(p.storage()).map_err(mls)?;
        }
        result
    }

    /// Prepare the commit that takes every device out of the group whose removal is in effect.
    /// It also makes a new group key. `None` if there is none to take out.
    ///
    /// Several devices may start this at the same moment, so nothing is merged yet. Save the
    /// state and the bytes together, then send them. Call [`Self::merge_device_removals`] only
    /// once the server has accepted this commit as the one for its epoch. If it delivers exactly
    /// the saved bytes, that counts too ([`CoreError::OwnCommit`]). If it accepted another one,
    /// [`Self::process`] that: it drops this commit. Until then the device can send the same
    /// bytes again, but nothing else in this group.
    pub fn stage_device_removals(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<Option<Vec<u8>>, CoreError> {
        if self.has_waiting_reinit(now) {
            return Err(CoreError::MigrationRejected);
        }
        // Not ours to replace: the server may already have accepted it.
        if self.group.pending_commit().is_some() {
            return Err(mls(()));
        }
        let own = self
            .group
            .member_at(self.group.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        let roster = self.roster.effective(now);
        entry_for(&own.credential, &own.signature_key, roster)?;
        let dropped: Vec<_> = self
            .group
            .members()
            .filter(|m| entry_for(&m.credential, &m.signature_key, roster).is_err())
            .map(|m| m.index)
            .collect();
        if dropped.is_empty() {
            return Ok(None);
        }
        let result = (|| {
            // Waiting proposals stay out. One may come from a device that others have already
            // removed, and they would refuse the whole commit. Its sender can propose again.
            let bundle = self
                .group
                .commit_builder()
                .consume_proposal_store(false)
                .propose_removals(dropped)
                .load_psks(p.storage())
                .map_err(mls)?
                .build(p.rand(), p.crypto(), self.signer.as_ref(), |_| true)
                .map_err(mls)?
                .stage_commit(p)
                .map_err(mls)?;
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            check_commit(&self.group, staged, &self.roster, &own)?;
            encode(bundle.commit())
        })();
        if result.is_err() {
            self.group.clear_pending_commit(p.storage()).map_err(mls)?;
        }
        result.map(Some)
    }

    /// Merge the commit of [`Self::stage_device_removals`] after the server has accepted it.
    /// Upload the returned wrap first, then new recovery copies.
    pub fn merge_device_removals(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<WrappedHistoryKey, CoreError> {
        // Checked when it was staged. A later list can only drop more devices, because a
        // dropped one never returns, so there is no reason to refuse what the others accepted.
        let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
        if staged.remove_proposals().next().is_none() {
            return Err(mls(()));
        }
        self.roster.effective(now);
        self.merge_own_commit(p, now)
    }

    fn merge_own_commit(
        &mut self,
        p: &impl OpenMlsProvider,
        now: TimeSample,
    ) -> Result<WrappedHistoryKey, CoreError> {
        let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
        let prev = HistoryKey::current(&self.group, self.id, p.crypto())?;
        let epoch = staged.group_context().epoch().as_u64();
        let next = HistoryKey::from_staged(staged, self.id, epoch, p.crypto())?;
        let history_wrap = wrap(&prev, &next, p, self.signer.as_ref(), self.author_ref())?;
        let (removed, refreshed) = changes(&self.group, staged, true);
        self.record_and_merge(&history_wrap, p)?;
        self.history.insert(next);
        self.activity.observe(now);
        self.activity.reconcile(&self.group, &removed, refreshed);
        self.freshness.forget_removed(removed);
        Ok(history_wrap)
    }

    /// Index our wrap and merge together. No error can follow the merge.
    fn record_and_merge(
        &mut self,
        wrap: &WrappedHistoryKey,
        p: &impl OpenMlsProvider,
    ) -> Result<(), CoreError> {
        let (owner, hash) = self.check_published_wrap(wrap, p.crypto())?;
        let mut index = self.index.lock().map_err(mls)?;
        let mut next = index.clone();
        Arc::make_mut(&mut next).record(owner, hash, p.crypto())?;
        self.group.merge_pending_commit(p).map_err(mls)?;
        *index = next;
        Ok(())
    }

    pub fn history(&self) -> &HistoryChain {
        &self.history
    }

    /// Install recovered account history keys before opening archives from older epochs.
    pub fn history_mut(&mut self) -> &mut HistoryChain {
        &mut self.history
    }

    /// Wrap the key of the previous account epoch once more, signed by this device (Q1.2). Call
    /// it after processing another device's commit, and upload the wrap before this device's own
    /// index and any recovery seal. Call it again before sealing copies, because the first wrap
    /// may never have reached the server if the app stopped in between.
    ///
    /// A recovery seal commits to each device's index. If the committer's index has not arrived
    /// yet, the seal does not cover the committer's wrap, and after a total loss everything older
    /// stays closed. Our own wrap is in our own index, so our seal always covers it.
    ///
    /// `None` if this device does not know both keys, or while the roster in effect comes from a
    /// recovery: a recovered device must not get older keys early (Q2.14).
    pub fn rewrap_previous_epoch(
        &self,
        p: &impl OpenMlsProvider,
    ) -> Result<Option<WrappedHistoryKey>, CoreError> {
        if self.roster.tip().signer_kind == SignerKind::Recovery {
            return Ok(None);
        }
        let known = |epoch| {
            self.history
                .get(self.id, epoch)
                .filter(|key| !key.is_unconfirmed())
        };
        let Some(older) = self.epoch().checked_sub(1).and_then(known) else {
            return Ok(None);
        };
        let Some(newer) = known(self.epoch()) else {
            return Ok(None);
        };
        let author = self.checked_author_ref()?;
        let wrap = wrap(older, newer, p, self.signer.as_ref(), author)?;
        self.record_published_wrap(&wrap, p.crypto())?;
        Ok(Some(wrap))
    }

    pub(crate) fn from_recovered(
        group: MlsGroup,
        id: SpaceId,
        mut roster: RosterView,
        device: &Device,
        history: HistoryChain,
        now: TimeSample,
    ) -> Self {
        roster.bind_group(id, device);
        Self {
            freshness: Freshness::new(now),
            kt_state: Some(
                crate::kt::KtState::new(crate::kt::KT_DIRECTORY_ORIGIN, now)
                    .expect("default KT directory origin is valid"),
            ),
            activity: GroupActivity::new(&group, now),
            group,
            id,
            roster,
            signer: device.shared_signer(),
            own_device: device.id,
            pending_requests: Mutex::default(),
            lineage: device.bind_lineage(Default::default()),
            frozen_lineages: BTreeMap::new(),
            index: Arc::default(),
            peer_index_roots: BTreeMap::new(),
            escrow: None,
            waiting_reinit: None,
            archive_held_for: Some(BTreeSet::new()),
            history,
        }
    }

    /// Export this account group's signed `GroupInfo` (with ratchet tree) for recovery.
    pub fn export_group_info(&self, p: &impl OpenMlsProvider) -> Result<Vec<u8>, CoreError> {
        let info = self
            .group
            .export_group_info(p.crypto(), self.signer.as_ref(), true)
            .map_err(mls)?;
        encode(&info)
    }

    /// Device IDs currently listed as members of the account MLS group.
    pub fn member_devices(&self) -> Vec<DeviceId> {
        self.group
            .members()
            .filter_map(|m| identity_of(&m.credential).ok().map(|(_, d)| d))
            .collect()
    }

    /// Seal both R1 tiers (spec/02 "R1: immediate and history tiers") for the account group's
    /// current epoch to the roster's `recovery_seal_key`: the immediate tier (`GroupInfo` only)
    /// and the escrowed history tier (`H_acct` plus per-device authored-index roots), with the
    /// escrow share to upload.
    ///
    /// Includes the local frontier and each listed peer’s last accepted index commitment.
    pub fn seal_recovery(
        &self,
        p: &impl OpenMlsProvider,
    ) -> Result<crate::recovery::RecoverySeals, CoreError> {
        self.seal_recovery_to(p, &self.roster.tip().roster.recovery_seal_key)
    }

    fn seal_recovery_to(
        &self,
        p: &impl OpenMlsProvider,
        seal_key: &[u8],
    ) -> Result<crate::recovery::RecoverySeals, CoreError> {
        let account_epoch = self.epoch();
        let account_key =
            self.history
                .get(self.id, account_epoch)
                .ok_or(CoreError::HistoryGap {
                    epoch: account_epoch,
                })?;
        let tip = &self.roster.tip().roster;
        let index = self.index.lock().map_err(mls)?;
        let own = index.frontier(self.index_author(tip.account, self.own_device, tip.version));
        let empty = crate::frontier::FrontierAccumulator::default().root(p.crypto())?;
        let mut roots = Vec::with_capacity(tip.devices.len());
        for member in &tip.devices {
            let (root, count) = if member.device == self.own_device {
                (own.root(p.crypto())?, own.count())
            } else if let Some(peer) = self.peer_index_roots.get(&member.device).filter(|peer| {
                member.signature_key == peer.key.as_slice()
                    && peer.generation
                        == self.index_author(tip.account, member.device, tip.version).2
            }) {
                (peer.commitment.root, peer.commitment.count)
            } else {
                (empty, 0)
            };
            roots.push(crate::recovery::IndexCommitment {
                device: member.device,
                root,
                count,
            });
        }
        roots.sort_by_key(|entry| entry.device);
        let group_info = self.export_group_info(p)?;
        crate::recovery::seal_account_for_recovery(
            p,
            tip.account,
            seal_key,
            account_key,
            &group_info,
            &[],
            &roots,
        )
    }

    /// Seal both R1 tiers to the roster's `tenant_seal_key` (GOT-42 T11 m3), with its own
    /// fresh escrow share for the tenant share slot. `None` when tenant recovery is off.
    pub fn seal_tenant_recovery(
        &self,
        p: &impl OpenMlsProvider,
    ) -> Result<Option<crate::recovery::RecoverySeals>, CoreError> {
        let tip = &self.roster.tip().roster;
        let Some(tenant_seal_key) = tip.tenant_seal_key.as_deref() else {
            return Ok(None);
        };
        self.seal_recovery_to(p, tenant_seal_key).map(Some)
    }

    /// Open every archive entry in `entries` under this account's recovered `HistoryChain`.
    ///
    /// Bounds `entries.len()` by `MAX_HISTORY_WALK` before allocating. Verifies same-account
    /// authorship before `H_acct` lookup, HKDF, or AEAD decryption, failing closed with
    /// [`CoreError::AuthorRemovedUnsealed`] for any entry signed by a removed device without a
    /// removal seal (including a device dropped by recovery, until escrow-derived coverage
    /// exists).
    ///
    /// Archive entries intentionally do **not** use [`crate::authorship::SpaceAuthorDirectory`]:
    /// `spec/02` ("Account archive entries") requires the stricter rule that the author be a
    /// device of the same account (`entry.author.account == self.account`). That same-account
    /// check runs before roster lookup, so a wrong-account entry returns
    /// [`CoreError::AuthorUnknown`] without consulting `self.roster` or emitting roster events.
    pub fn open_all_archives(
        &mut self,
        entries: &[ArchiveEntry],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<(SpaceId, HistoryKey, Vec<u8>)>, CoreError> {
        self.open_all_archives_with_proofs(entries, &RemovalProofs::new(), now, crypto, sink)
    }

    /// In a live signing group the proof must match the signing key's ordinary
    /// removal seal or its authenticated recovery backfill. Use [`Self::open_archive_with_released_index`]
    /// to present the opened escrow commitment directly or read from a retired group.
    pub fn open_all_archives_with_proofs(
        &mut self,
        entries: &[ArchiveEntry],
        proofs: &RemovalProofs,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<(SpaceId, HistoryKey, Vec<u8>)>, CoreError> {
        limits::history_walk(entries.len())?;
        let account_id = self.roster.tip().roster.account;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let (key, group_info, receipt) = open_archive_from_chain(
                crypto,
                account_id,
                self.live_archive_group(entry)?,
                &self.history,
                entry,
                &mut self.roster.with_proofs(proofs),
                now,
                sink,
            )?;
            self.record_accepted(receipt, crypto)?;
            out.push((entry.space, key, group_info));
        }
        Ok(out)
    }

    /// Return the latest verified archive entry per space for rejoining after recovery.
    ///
    /// Delegates authorship verification to [`Self::open_all_archives`] (failing closed with
    /// [`CoreError::AuthorRemovedUnsealed`] for unsealed entries from removed/dropped devices
    /// until escrow-derived coverage exists) and rejects conflicting entries for the same `(space, epoch)`
    /// with [`CoreError::HistoryWrapInvalid`].
    pub fn archives_to_rejoin(
        &mut self,
        entries: &[ArchiveEntry],
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<(SpaceId, HistoryKey, Vec<u8>)>, CoreError> {
        self.archives_to_rejoin_with_proofs(entries, &RemovalProofs::new(), now, crypto, sink)
    }

    /// In a live signing group the proof must match the signing key's ordinary
    /// removal seal or its authenticated recovery backfill. Use [`Self::open_archive_with_released_index`]
    /// to present the opened escrow commitment directly or read from a retired group.
    pub fn archives_to_rejoin_with_proofs(
        &mut self,
        entries: &[ArchiveEntry],
        proofs: &RemovalProofs,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<(SpaceId, HistoryKey, Vec<u8>)>, CoreError> {
        let opened = self.open_all_archives_with_proofs(entries, proofs, now, crypto, sink)?;
        let mut latest: std::collections::BTreeMap<SpaceId, (HistoryKey, Vec<u8>)> =
            std::collections::BTreeMap::new();
        for (space, key, group_info) in opened {
            match latest.get(&space) {
                Some((existing, _)) if existing.epoch > key.epoch => {}
                Some((existing, _)) if existing.epoch == key.epoch => {
                    if existing.as_bytes() != key.as_bytes() {
                        return Err(CoreError::HistoryWrapInvalid);
                    }
                }
                _ => {
                    if !latest.contains_key(&space) {
                        limits::space_accounts(latest.len() + 1)?;
                    }
                    latest.insert(space, (key, group_info));
                }
            }
        }
        Ok(latest
            .into_iter()
            .map(|(space, (key, gi))| (space, key, gi))
            .collect())
    }

    pub fn current_history_key(&self) -> Option<&HistoryKey> {
        self.history.known(self.id, self.epoch())
    }

    /// Seal a space `HistoryKey` and its `GroupInfo` into a signed account archive entry
    /// under this account group's current history key (`H_acct(a)`), returning both the
    /// [`ArchiveEntry`] and its `ObjectHash` for authored-index recording.
    ///
    /// Gives [`CoreError::ArchiveOnHold`] while a device that may no longer read is still in the
    /// device group. Ask [`Self::archive_waits_for`] first: it also sees a change whose 72
    /// hours have just ended, even if this view hasn't installed it yet.
    /// After a restore it gives [`CoreError::ArchiveHoldNotSet`] until the app has called
    /// [`Self::hold_archive_for`].
    pub fn seal_archive_with_hash(
        &self,
        p: &impl OpenMlsProvider,
        key: &HistoryKey,
        group_info: &[u8],
    ) -> Result<(ArchiveEntry, [u8; 32]), CoreError> {
        let account_epoch = self.epoch();
        let account_key =
            self.history
                .get(self.id, account_epoch)
                .ok_or(CoreError::HistoryGap {
                    epoch: account_epoch,
                })?;
        let tip = &self.roster.tip().roster;
        if !tip
            .devices
            .iter()
            .any(|d| d.device == self.own_device && d.signature_key == self.signer.public())
        {
            return Err(CoreError::NotInRoster);
        }
        self.check_archive_readers()?;
        let author = AuthorRef {
            account: tip.account,
            device: self.own_device,
            roster_version: tip.version,
        };
        let sealed = seal_archive_with_key(
            p,
            tip.account,
            self.current_archive_binding(),
            account_key,
            key,
            group_info,
            self.signer.as_ref(),
            author,
        )?;
        self.record_output(self.author_ref(), sealed.1, None, p.crypto())?;
        Ok(sealed)
    }

    /// Seal a space `HistoryKey` and its `GroupInfo` into a signed account archive entry
    /// under this account group's current history key (`H_acct(a)`).
    pub fn seal_archive(
        &self,
        p: &impl OpenMlsProvider,
        key: &HistoryKey,
        group_info: &[u8],
    ) -> Result<ArchiveEntry, CoreError> {
        Ok(self.seal_archive_with_hash(p, key, group_info)?.0)
    }

    /// Open an account archive entry after verifying it matches the expected
    /// `(account, account_epoch, space, space_epoch)` and carries a valid same-account
    /// authorship signature from an effective device of this account (failing closed before
    /// history key lookup, HKDF, or AEAD decryption).
    ///
    /// Archive entries intentionally do **not** use [`crate::authorship::SpaceAuthorDirectory`]:
    /// `spec/02` ("Account archive entries") requires a stricter same-account rule rather than
    /// space membership. The same-account check (`e.author.account == account_id`) runs before
    /// roster lookup, so a wrong-account entry returns [`CoreError::AuthorUnknown`] without
    /// consulting `self.roster` or emitting roster transition events.
    #[allow(clippy::too_many_arguments)]
    pub fn open_archive(
        &mut self,
        e: &ArchiveEntry,
        expected_account: AccountId,
        expected_account_epoch: u64,
        expected_space: SpaceId,
        expected_space_epoch: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(HistoryKey, Vec<u8>), CoreError> {
        self.open_archive_with_proofs(
            e,
            expected_account,
            expected_account_epoch,
            expected_space,
            expected_space_epoch,
            &RemovalProofs::new(),
            now,
            crypto,
            sink,
        )
    }

    /// In a live signing group the proof must match the signing key's ordinary
    /// removal seal or its authenticated recovery backfill. Use [`Self::open_archive_with_released_index`]
    /// to present the opened escrow commitment directly or read from a retired group.
    #[allow(clippy::too_many_arguments)]
    pub fn open_archive_with_proofs(
        &mut self,
        e: &ArchiveEntry,
        expected_account: AccountId,
        expected_account_epoch: u64,
        expected_space: SpaceId,
        expected_space_epoch: u64,
        proofs: &RemovalProofs,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(HistoryKey, Vec<u8>), CoreError> {
        let account_id = self.roster.tip().roster.account;
        if expected_account != account_id
            || e.account_epoch != expected_account_epoch
            || e.space != expected_space
            || e.space_epoch != expected_space_epoch
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let (key, group_info, receipt) = open_archive_from_chain(
            crypto,
            account_id,
            self.live_archive_group(e)?,
            &self.history,
            e,
            &mut self.roster.with_proofs(proofs),
            now,
            sink,
        )?;
        self.record_accepted(receipt, crypto)?;
        Ok((key, group_info))
    }

    /// Retain this locally and show its bytes to the new device in person.
    pub fn start_pairing(&self, p: &impl OpenMlsProvider) -> Result<PairingOffer, CoreError> {
        let mut requests = self.pending_requests.lock().map_err(mls)?;
        limits::check(
            requests.len() + 1,
            crate::MAX_DEVICES_PER_ACCOUNT,
            "pending approvals",
        )?;
        let offer = PairingOffer::new(p, self.roster.tip().roster.account)?;
        if !requests.insert(offer.request_id) {
            return Err(CoreError::PairingCodeMismatch);
        }
        Ok(offer)
    }

    /// Release an abandoned request. Copies of the offer can no longer be approved.
    pub fn cancel_pairing(&self, offer: &PairingOffer) -> Result<(), CoreError> {
        if !self
            .pending_requests
            .lock()
            .map_err(mls)?
            .remove(&offer.request_id)
        {
            return Err(CoreError::PairingCodeMismatch);
        }
        Ok(())
    }

    /// Second step of adding a device, after the server has stored `roster` from
    /// [`Self::sign_device_addition`]: install the list and the MLS Add together. Pass the same
    /// offer and sealed key package.
    ///
    /// Only the locally generated offer may be used here. Never accept an
    /// offer supplied by the delivery server. Successful approval consumes the
    /// request ID on this account, including copies of the serialized offer.
    /// A pairing mismatch leaves an unused request available for retry.
    pub fn approve_device(
        &mut self,
        p: &impl OpenMlsProvider,
        offer: &PairingOffer,
        sealed_kp: &[u8],
        roster: &SignedRoster,
        now: TimeSample,
    ) -> Result<DeviceApproval, CoreError> {
        let added_at = roster.roster.devices.last().map_or(0, |d| d.added_at);
        let (new_kp, next) = self.device_addition(p, offer, sealed_kp, now, added_at)?;
        let roster = roster.clone();
        let mut candidate = self.roster.clone();
        if candidate.apply(roster.clone(), now, p.crypto())? != RosterChange::Applied {
            return Err(deny(AdmissionReason::PendingDevice));
        }
        // The stored list must add exactly the device that this offer admits.
        if roster.roster != next || roster.signer_key != self.signer.public() {
            return Err(CoreError::PairingCodeMismatch);
        }
        let tip = roster.hash(p.crypto())?;
        let h_prev = match self.history.known(self.id, self.group.epoch().as_u64()) {
            Some(k) => k.clone(),
            None => HistoryKey::current(&self.group, self.id, p.crypto())?,
        };
        // Finish every fallible encoding and sealing step before merging.
        let before = std::mem::replace(&mut self.roster, candidate);
        let result = (|| {
            let (commit, welcome, _) = self
                .group
                .add_members(p, self.signer.as_ref(), &[new_kp])
                .map_err(mls)?;
            let staged = self.group.pending_commit().ok_or_else(|| mls(()))?;
            let next_epoch = staged.group_context().epoch().as_u64();
            let h_next = HistoryKey::from_staged(staged, self.id, next_epoch, p.crypto())?;
            let history_wrap = wrap(
                &h_prev,
                &h_next,
                p,
                self.signer.as_ref(),
                crate::authorship::AuthorRef {
                    account: roster.roster.account,
                    device: self.own_device,
                    roster_version: roster.roster.version,
                },
            )?;
            let commit = encode(&commit)?;
            let welcome = encode(&welcome)?;
            let confirmation = offer.confirm(
                p,
                &Confirmation {
                    tip,
                    group_id: self.id.0,
                    welcome_hash: welcome_hash(p.crypto(), &welcome)?,
                },
            )?;
            let (removed, refreshed) = changes(&self.group, staged, true);
            self.record_and_merge(&history_wrap, p)?;
            self.activity.observe(now);
            self.activity.reconcile(&self.group, &removed, refreshed);
            Ok((
                DeviceApproval {
                    commit,
                    welcome,
                    roster,
                    confirmation,
                    history_wrap,
                },
                h_next,
            ))
        })();
        match result {
            Ok((approval, h_next)) => {
                let requests = self.pending_requests.get_mut();
                requests
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&offer.request_id);
                self.history.insert(h_next);
                Ok(approval)
            }
            Err(error) => {
                self.roster = before;
                if self.group.clear_pending_commit(p.storage()).is_err() {
                    // Preserve the original error and keep provider details out of logs.
                    use std::io::Write;
                    let _ = writeln!(
                        std::io::stderr(),
                        "account approval: pending commit cleanup failed"
                    );
                }
                Err(error)
            }
        }
    }

    /// Authenticate the response before processing a Welcome, which consumes
    /// the matching key package in provider storage only once the whole join commits.
    pub fn join<P: OpenMlsProvider>(
        p: &P,
        device: &Device,
        offer: &PairingOffer,
        welcome: &[u8],
        chain: &[SignedRoster],
        confirmation: &[u8],
        now: TimeSample,
    ) -> Result<Self, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        limits::wire(welcome.len())?;
        limits::wire(confirmation.len())?;
        let mismatch = || deny(AdmissionReason::PairingConfirmation);
        let binding = offer
            .open_confirmation(p, confirmation)
            .map_err(|_| mismatch())?;
        if device.account != offer.account
            || binding.welcome_hash != welcome_hash(p.crypto(), welcome)?
        {
            return Err(mismatch());
        }
        let mut roster = RosterView::from_history(chain, now, p.crypto()).map_err(|e| match e {
            CoreError::LimitExceeded { .. } => e,
            _ => mismatch(),
        })?;
        if binding.tip != roster.tip().hash(p.crypto())?
            || roster.tip().roster.account != offer.account
        {
            return Err(mismatch());
        }
        let effective = roster.effective(now).clone();
        entry_for(
            &device.credential_with_key().credential,
            device.public_key(),
            &effective,
        )?;

        let (id, group, h) = p.storage().with_account_transaction(p, |storage| {
            let p = &ReceiveProvider {
                provider: p,
                storage,
            };
            let (staged, kp_guard) =
                crate::wire::stage_welcome(p, welcome, crate::MAX_DEVICES_PER_ACCOUNT)?;
            let result = (|| {
                let id = SpaceId::from_group_id(staged.group_context().group_id())
                    .map_err(|_| mismatch())?;
                if id.0 != binding.group_id {
                    return Err(mismatch());
                }
                check_members(staged.members(), &effective)?;
                if !staged.members().any(|m| {
                    m.index == staged.own_leaf_index() && m.signature_key == device.public_key()
                }) {
                    return Err(CoreError::NotInRoster);
                }
                let group = staged.into_group(p).map_err(mls)?;
                Ok((id, group))
            })();
            let (id, group) = match result {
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
            Ok((id, group, h))
        })?;
        let mut history = HistoryChain::new();
        history.insert(h);
        roster.bind_group(id, device);
        Ok(Self {
            freshness: Freshness::new(now),
            kt_state: Some(
                crate::kt::KtState::new(crate::kt::KT_DIRECTORY_ORIGIN, now)
                    .expect("default KT directory origin is valid"),
            ),
            activity: GroupActivity::new(&group, now),
            group,
            id,
            roster,
            signer: device.shared_signer(),
            own_device: device.id,
            pending_requests: Mutex::default(),
            lineage: device.bind_lineage(Default::default()),
            frozen_lineages: BTreeMap::new(),
            index: Arc::default(),
            peer_index_roots: BTreeMap::new(),
            escrow: None,
            waiting_reinit: None,
            archive_held_for: Some(BTreeSet::new()),
            history,
        })
    }

    /// True iff the MLS account group's current members match the effective roster at `now`.
    /// Returns `false` when a delayed roster change (such as a matured expiry) has promoted
    /// ahead of its corresponding MLS Remove commit.
    pub fn members_match_roster(&mut self, now: TimeSample) -> bool {
        let effective = self.roster.effective(now);
        check_members(self.group.members(), effective).is_ok()
    }

    /// Apply the signed roster update first. Only merge a private commit if
    /// its sender and changed leaves are admitted by the effective roster.
    /// Admission uses the provider’s [storage transaction](AccountReceiveStorage).
    ///
    /// Surface [`RosterChange::AppliedDespiteVeto`] when [`RosterView::apply`] returns it.
    /// As a second notification, the first commit merged while that version is current
    /// returns [`AccountEvent::AppliedDespiteVeto`], even with notifications disabled.
    /// The notification identifies the roster version. An unrelated commit may deliver it,
    /// and restoring a snapshot clears it.
    pub fn process<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        msg: &[u8],
        now: TimeSample,
    ) -> Result<Vec<AccountEvent>, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        self.process_with_events(p, msg, now, &mut NoopSink)
    }

    /// [`Self::process`], forwarding roster transitions and activity-triggered veto events to `sink`.
    pub fn process_with_events<P: OpenMlsProvider>(
        &mut self,
        p: &P,
        msg: &[u8],
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<Vec<AccountEvent>, CoreError>
    where
        P::StorageProvider: AccountReceiveStorage<P>,
    {
        limits::wire(msg.len())?;
        // MLS 1.0 PublicMessage is never allowed in the account group.
        if msg.starts_with(&[0, 1, 0, 1]) {
            return Err(deny(AdmissionReason::ExternalJoinNotAllowed));
        }
        limits::devices(
            self.group
                .members()
                .take(crate::MAX_DEVICES_PER_ACCOUNT + 1)
                .count(),
        )?;
        let wire = crate::wire::protocol(msg)?;
        if wire.wire_format() != WireFormat::PrivateMessage {
            return Err(deny(AdmissionReason::ExternalJoinNotAllowed));
        }
        let message = wire.try_into_protocol_message().map_err(mls)?;
        if message.group_id() != self.group.group_id() || message.epoch() != self.group.epoch() {
            return Err(mls(()));
        }
        let mut buffered = crate::VecSink::default();
        let events: &mut dyn SecurityEventSink = if sink.wants_events() {
            &mut buffered
        } else {
            &mut NoopSink
        };
        let mut view = self.roster.clone();
        let AdmittedMessage {
            group,
            sender,
            effect,
            result,
        } = p.storage().with_account_transaction(p, |storage| {
            self.admit_message(
                &ReceiveProvider {
                    provider: p,
                    storage,
                },
                message,
                now,
                &mut view,
                events,
            )
        })?;
        // Publishing the storage transaction can fail even after MLS admission.
        // Update live timers, history and the event sink only after commit succeeds.
        match effect {
            ReceiveEffect::Commit {
                sender_listed,
                removed,
                refreshed,
                key,
            } => {
                self.activity.received(sender, now);
                self.activity.reconcile(&group, &removed, refreshed);
                self.freshness.forget_removed(removed);
                if sender_listed {
                    self.freshness.progress(now);
                }
                if let Some(key) = key {
                    self.history.insert(key);
                }
                self.waiting_reinit = None;
            }
            ReceiveEffect::Application(bytes) => {
                self.freshness
                    .receive(&bytes, group.epoch().as_u64(), sender, now);
                self.activity.received(sender, now);
            }
            ReceiveEffect::None => {}
        }
        self.group = group;
        self.roster = view;
        for event in buffered.0 {
            sink.emit(event);
        }
        Ok(result)
    }
    fn admit_message(
        &self,
        p: &impl OpenMlsProvider,
        message: ProtocolMessage,
        now: TimeSample,
        view: &mut RosterView,
        events: &mut dyn SecurityEventSink,
    ) -> Result<AdmittedMessage, CoreError> {
        let mut group = MlsGroup::load(p.storage(), self.group.group_id())
            .map_err(mls)?
            .ok_or_else(|| mls(()))?;
        if group.own_leaf_index() != self.group.own_leaf_index()
            || group.epoch() != self.group.epoch()
            || group.epoch_authenticator().as_slice() != self.group.epoch_authenticator().as_slice()
        {
            return Err(mls(()));
        }
        let is_commit = message.content_type() == ContentType::Commit;
        let processed = crate::wire::process_message(&mut group, p, message).map_err(mls)?;
        let Sender::Member(sender) = *processed.sender() else {
            return Err(deny(AdmissionReason::ExternalJoinNotAllowed));
        };
        let roster = view.effective_with_events(now, p.crypto(), events);
        let member = group.member_at(sender).ok_or(CoreError::NotInRoster)?;
        let listed = entry_for(&member.credential, &member.signature_key, roster);
        let mut result = Vec::new();
        let effect = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(commit) => {
                if self.waiting_reinit_active(roster) {
                    return Err(CoreError::MigrationRejected);
                }
                crate::wire::check_staged_commit_tree(&commit, &group, p.crypto())?;
                result = check_received_commit(&group, &commit, view, &member)?;
                let key = if commit.self_removed() {
                    None
                } else {
                    Some(HistoryKey::from_staged(
                        &commit,
                        self.id,
                        commit.group_context().epoch().as_u64(),
                        p.crypto(),
                    )?)
                };
                let (removed, refreshed) = changes(&group, &commit, false);
                group.merge_staged_commit(p, *commit).map_err(mls)?;
                if let Some(version) = view.take_applied_despite_veto() {
                    result.push(AccountEvent::AppliedDespiteVeto(version));
                }
                // A removed device's change is followed, but it is no sign of life and opposes
                // nothing.
                if let Ok(id) = listed {
                    if let Some(veto) = view.received(
                        self.id,
                        (id, &member.signature_key),
                        Some(&self.signer),
                        now,
                        p.crypto(),
                        events,
                    )? {
                        result.push(AccountEvent::BroadcastPendingVeto(veto));
                    }
                }
                ReceiveEffect::Commit {
                    sender_listed: listed.is_ok(),
                    removed,
                    refreshed,
                    key,
                }
            }
            // It can't be opened, and any member could have put our name on it.
            ProcessedMessageContent::OwnPrivateMessage if is_commit => {
                return Err(CoreError::OwnCommit);
            }
            // A removed device may have sent this while it was still listed. An error would keep
            // this device from every later change of the group (spec/02).
            content => {
                let ignored = match listed {
                    Ok(_) => None,
                    Err(_) => Some(earlier_id(&member, view)?),
                };
                result.extend(ignored.map(AccountEvent::IgnoredUnlisted));
                match content {
                    ProcessedMessageContent::ApplicationMessage(data) if ignored.is_none() => {
                        if let Some(veto) = view.received(
                            self.id,
                            (listed?, &member.signature_key),
                            Some(&self.signer),
                            now,
                            p.crypto(),
                            events,
                        )? {
                            result.push(AccountEvent::BroadcastPendingVeto(veto));
                        }
                        ReceiveEffect::Application(data.into_bytes())
                    }
                    // Kept also from a removed device: another device's change may include it, and
                    // can't be applied without it. `self_update` leaves it out.
                    ProcessedMessageContent::ProposalMessage(q)
                        if matches!(q.proposal(), Proposal::Update(_)) =>
                    {
                        let again = group.pending_proposals().any(|p| p.sender() == q.sender());
                        let fits = match check_update(&group, &q) {
                            Ok(_) if again => Err(CoreError::Codec),
                            other => other,
                        };
                        // Nobody includes one that doesn't fit, so a removed device's is dropped.
                        if fits.is_ok() {
                            group.store_pending_proposal(p.storage(), *q).map_err(mls)?;
                        } else if ignored.is_none() {
                            fits?;
                        }
                        ReceiveEffect::None
                    }
                    _ => ReceiveEffect::None,
                }
            }
        };
        Ok(AdmittedMessage {
            group,
            sender,
            effect,
            result,
        })
    }
}

struct AdmittedMessage {
    group: MlsGroup,
    sender: LeafNodeIndex,
    effect: ReceiveEffect,
    result: Vec<AccountEvent>,
}

enum ReceiveEffect {
    Commit {
        sender_listed: bool,
        removed: Vec<LeafNodeIndex>,
        refreshed: bool,
        key: Option<HistoryKey>,
    },
    Application(Vec<u8>),
    None,
}

pub(crate) fn retained_id(member: &Member, view: &RosterView) -> Result<DeviceId, CoreError> {
    let roster = &view.tip().roster;
    match entry_for(&member.credential, &member.signature_key, roster) {
        Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster)) => {
            let (_, id) = identity_of(&member.credential)?;
            if view.removed_after_delay(id, &member.signature_key) {
                Ok(id)
            } else {
                Err(deny(AdmissionReason::KeyNotInRoster))
            }
        }
        other => other,
    }
}

/// The ID of a device that isn't on the current list but was on an earlier one, with this key.
fn earlier_id(member: &Member, view: &RosterView) -> Result<DeviceId, CoreError> {
    let (account, id) = identity_of(&member.credential)?;
    if account == view.tip().roster.account && view.was_listed(id, &member.signature_key) {
        Ok(id)
    } else {
        Err(deny(AdmissionReason::KeyNotInRoster))
    }
}

/// [`retained_id`] for opening saved state. Before the restart, this device already had
/// every leaf that its own authenticated chain has ever listed, so a removal that took
/// effect at once may still wait for its MLS Remove. This only lets the group open: sending,
/// receiving and commits keep their own, stricter checks.
pub(crate) fn restored_id(member: &Member, view: &RosterView) -> Result<DeviceId, CoreError> {
    let (_, id) = identity_of(&member.credential)?;
    match retained_id(member, view) {
        Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
            if view.was_listed(id, &member.signature_key) =>
        {
            Ok(id)
        }
        other => other,
    }
}

// Validate the projected membership before committing any staged changes.
fn check_commit(
    group: &MlsGroup,
    commit: &StagedCommit,
    view: &RosterView,
    sender: &Member,
) -> Result<Vec<AccountEvent>, CoreError> {
    let retained = |m: &Member| retained_id(m, view);
    check_commit_under(&view.tip().roster, retained, group, commit, view, sender)
}

/// [`check_commit`] for another device's change. It also counts if it fits an earlier list of
/// this device's own chain, because the sender may have posted it before that list was replaced.
/// Example: the laptop removes the phone while the phone or the tablet renews its keys. The
/// server has already taken that change, so a laptop that refused it could never follow the
/// group again. All of it has to fit the **same** list. Only a change that adds nobody may leave
/// a device in the group that was removed before that list. It waits for its own Remove.
///
/// Devices with different lists never take different changes: what fits a list in one chain fits
/// the same list in every longer one, and a device with a shorter chain waits.
fn check_received_commit(
    group: &MlsGroup,
    commit: &StagedCommit,
    view: &RosterView,
    sender: &Member,
) -> Result<Vec<AccountEvent>, CoreError> {
    let lists: Vec<_> = view.history().map(|signed| &signed.roster).collect();
    let under = |count: usize| {
        let (Some(list), known) = (lists[..count].last(), &lists[..count]) else {
            return Err(CoreError::RosterChainMissing);
        };
        let retained = |m: &Member| {
            if commit.add_proposals().next().is_some() {
                let (_, id) = identity_of(&m.credential)?;
                if !view.removed_after_delay(id, &m.signature_key) {
                    return entry_for(&m.credential, &m.signature_key, list);
                }
            }
            let mut error = deny(AdmissionReason::KeyNotInRoster);
            for list in known.iter().rev() {
                match entry_for(&m.credential, &m.signature_key, list) {
                    Ok(id) => return Ok(id),
                    Err(err) => error = err,
                }
            }
            Err(error)
        };
        check_commit_under(list, retained, group, commit, view, sender)
    };
    let current = under(lists.len());
    if current != Err(deny(AdmissionReason::KeyNotInRoster)) {
        return current;
    }
    (1..lists.len())
        .rev()
        .find_map(|count| under(count).ok())
        .map_or(current, Ok)
}

fn check_commit_under(
    roster: &DeviceRoster,
    retained: impl Fn(&Member) -> Result<DeviceId, CoreError>,
    group: &MlsGroup,
    commit: &StagedCommit,
    view: &RosterView,
    sender: &Member,
) -> Result<Vec<AccountEvent>, CoreError> {
    entry_for(&sender.credential, &sender.signature_key, roster)?;
    let cap = crate::MAX_DEVICES_PER_ACCOUNT;
    let adds = commit.add_proposals().take(cap + 1).count();
    let removes = commit.remove_proposals().take(cap + 1).count();
    limits::devices(adds)?;
    limits::devices(removes)?;
    limits::devices(group.members().count().saturating_sub(removes) + adds)?;
    if let Some(path) = commit.update_path_leaf_node() {
        check_leaf(path)?;
        if path.signature_key().as_slice() != sender.signature_key
            || path.credential() != &sender.credential
        {
            return Err(CoreError::NotInRoster);
        }
    }
    let mut removed = BTreeSet::new();
    let mut added = Vec::new();
    let mut events = Vec::new();
    for q in commit.queued_proposals() {
        match q.proposal() {
            Proposal::Add(add) => {
                let kp = add.key_package();
                check_package(kp)?;
                let leaf = kp.leaf_node();
                let id = entry_for(leaf.credential(), leaf.signature_key().as_slice(), roster)?;
                added.push(id);
                events.push(AccountEvent::DeviceAdded(id));
            }
            Proposal::Update(_) => {
                let m = check_update(group, q)?;
                entry_for(&m.credential, &m.signature_key, roster)?;
            }
            Proposal::Remove(remove) => {
                let m = group
                    .member_at(remove.removed())
                    .ok_or(CoreError::NotInRoster)?;
                let (account, id) = identity_of(&m.credential)?;
                if account != roster.account {
                    return Err(deny(AdmissionReason::UnknownAccount));
                }
                // Nobody takes out a device that is on the current list.
                if [roster, &view.tip().roster]
                    .iter()
                    .any(|list| crate::policy::listed(list, id, &m.signature_key))
                {
                    return Err(CoreError::RemoveTargetStillEffective);
                }
                removed.insert(remove.removed());
                events.push(AccountEvent::DeviceRemoved(id));
            }
            _ => return Err(deny(AdmissionReason::IncompleteDeviceSet)),
        }
    }
    let mut ids = BTreeSet::new();
    for m in group.members().filter(|m| !removed.contains(&m.index)) {
        if !ids.insert(retained(&m)?) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    for id in added {
        if !ids.insert(id) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    Ok(events)
}

#[cfg(test)]
#[path = "../tests/kat_support/account_capture.rs"]
pub(crate) mod account_capture;
