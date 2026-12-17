//! Honest fixtures for pairing and processing account-group delivery.
mod archive_hold;
#[cfg(test)]
mod archive_order_tests;
#[cfg(test)]
mod archive_retry_tests;
mod archive_watch;
#[cfg(test)]
mod backfill_tests;
#[cfg(test)]
mod index_withheld_tests;
#[cfg(test)]
mod pairing_after_removal_tests;
#[cfg(test)]
mod remove_own_tests;
mod reports;
#[cfg(test)]
mod unlisted_commit_tests;

use self::archive_watch::ArchiveWatch;
pub use self::archive_watch::{ArchiveSearch, OldHistory};
use self::reports::{Report, ReportScan, SyncReports};
use crate::{DeliveryServer, Login, PublishRefusal};
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, BackfillOmission, PairingOffer},
    authorship::{
        AuthorDirectory, AuthorSig, AuthorStatus, RemovalProofs, RetiredReadProofs,
        SpaceAuthorDirectory, SpaceMembershipInterval,
    },
    chunked::{
        open_object_with_receipt, validate_descriptor, ChunkDescriptor, ChunkLeaves, ItemFormat,
        TrustedItemRef, DESCRIPTOR_WIRE_LEN,
    },
    decode_exact,
    device::{identity_of, Device},
    generate_recovery_key,
    history::{
        wrap, ArchiveEntry, HistoryChain, HistoryKey, HistoryWalker, KeyOrigin, WalkStep,
        WrapVerification, WrappedHistoryKey,
    },
    item::{open_item_with_receipt, ContentType, SealedItem},
    policy::RosterDirectory,
    recovery::{
        complete_recovery, copy_names_unlisted_device, is_single_account_group_info,
        observe_recovery, open_immediate_seal, start_recovery, EscrowRequest, RecoverySeal,
        ESCROW_SHARE_LEN,
    },
    roster::{PendingVetoMessage, RosterChange, RosterView, ServerTime, SignedRoster},
    space::{Space, SpaceEvent, SpaceRule},
    AccountId, AdmissionReason, CoreError, DeviceId, ItemId, RecoveryCode, SpaceId, TimeSample,
    VecSink, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls::prelude::{
    tls_codec::Serialize, KeyPackage, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, OpenMlsCrypto,
    OpenMlsProvider, ProtocolVersion,
};
use openmls_libcrux_crypto::Provider;

use std::collections::{BTreeMap, BTreeSet};

/// How long another device's copies may be missing before this one makes a commit for them.
const COPY_WAIT_SECS: u64 = 3600;
const LOST_EPOCH: CoreError = CoreError::Mls("another commit won this account epoch");

/// What limits the search from the device's own keys, see [`HistoryChain::full_walk`].
#[derive(Default)]
struct FullWalks {
    /// Spaces searched since the last sync.
    walked: BTreeSet<SpaceId>,
    /// What the last search of a space had to go on. The same again would find the same.
    /// Not saved, so a restart searches once more.
    basis: BTreeMap<SpaceId, Vec<u8>>,
    /// How many wraps the server handed over for the last walk of any kind.
    served: usize,
    /// Spaces with a message reported as closed since the last sync.
    reported: BTreeSet<SpaceId>,
}

pub struct TestClient {
    archive_hold: std::cell::RefCell<archive_hold::ArchiveHold>,
    index_cursor: std::cell::RefCell<gotthard_core::account::IndexArchiveCursor>,
    full_walk: FullWalks,
    /// Number of those walks so far, for tests.
    #[cfg(test)]
    full_walks: usize,
    recovery_index: Option<gotthard_core::account::ReleasedIndex>,
    recovery_checkpoint: Option<HistoryKey>,
    /// This device's own wrap from the first account epoch after the released one.
    first_wrap: Option<WrappedHistoryKey>,
    /// Set once the backfill has settled and the old history is being opened.
    archive_watch: Option<ArchiveWatch>,
    recovery_backfill: Option<[u8; 32]>,
    /// The seal key of the printed code for which this device last uploaded a copy.
    code_copy_for: Vec<u8>,
    /// The company's seal key for which this device last uploaded a company copy.
    company_copy_for: Option<Vec<u8>>,
    /// The account epoch for which this device last uploaded its copies.
    copies_for: Option<u64>,
    /// An epoch whose copies another device still owes, and when this device first noticed.
    copies_missing: Option<(u64, TimeSample)>,
    /// Omitted devices from the latest proposal or final all-omitted result.
    pub backfill_omissions: BTreeMap<DeviceId, BackfillOmission>,
    personal_archive_epochs: BTreeSet<(SpaceId, u64)>,
    pub spaces: BTreeMap<SpaceId, Space>,
    /// Membership intervals from locally observed MLS epochs and independently trusted fixtures.
    pub historical_membership: Vec<SpaceMembershipInterval>,
    /// Untrusted side-object proofs. Core verifies each against the effective roster.
    pub removal_proofs: RemovalProofs,
    archived_space_keys: BTreeMap<SpaceId, HistoryChain>,
    /// Invitations to retry after this device has upgraded the space they replace.
    deferred_welcomes: Vec<(SpaceId, Vec<u8>)>,
    sync_reports: SyncReports,
    /// Completed work from the most recent sync that returned an error. Cleared on success.
    pub last_sync_error_events: Vec<String>,
    /// Work error displaced by an owed report in the latest sync or veto-only sync.
    pub last_displaced_sync_error: Option<CoreError>,
    pub last_security_events: Vec<gotthard_core::SecurityEvent>,
    /// The groups that the latest sync couldn't read to the end, each with the reason. The own
    /// device group is among them under its group ID. The app names the group to the person.
    pub group_errors: BTreeMap<[u8; 32], CoreError>,
    /// Proposals whose veto the server refused with "already took effect". The device still
    /// refuses them. The app must show this to the person, once for each proposal.
    pub already_took_effect: BTreeSet<[u8; 32]>,
    now: TimeSample,
    pub p: Provider,
    pub device: Device,
    pub account: Account,
    cursor: u64,
}

/// Strangers choose these invitations, so the list needs a limit.
const MAX_DEFERRED_WELCOMES: usize = 16;
/// Invitations that name one space must not push out those for another.
const MAX_DEFERRED_PER_SPACE: usize = 4;

#[derive(Default)]
struct SyncEvents {
    events: Vec<String>,
    awaiting_remove: Option<u64>,
    applied_despite_veto: u64,
    pending_veto: u64,
    /// The account queue waits behind a delayed change, so owed reports come first.
    waiting: bool,
}

impl SyncEvents {
    fn record_veto(&mut self) {
        self.pending_veto += 1;
        self.events.push("PendingVeto".into());
    }

    fn account_changes(&mut self, changes: Vec<AccountEvent>) {
        for event in changes {
            match event {
                AccountEvent::DeviceAdded(_) => self.events.push("DeviceAdded".into()),
                AccountEvent::DeviceRemoved(_) => self.events.push("DeviceRemoved".into()),
                AccountEvent::AppliedDespiteVeto(version) => {
                    if self.awaiting_remove == Some(version) {
                        self.awaiting_remove = None;
                    }
                    self.applied_despite_veto += 1;
                    self.events.push("AppliedDespiteVeto".into());
                }
                AccountEvent::BroadcastPendingVeto(_) => self.record_veto(),
                AccountEvent::IgnoredUnlisted(_) => self.events.push("IgnoredUnlisted".into()),
                AccountEvent::Other => {}
            }
        }
    }
}

fn forward_events(
    events: Vec<gotthard_core::SecurityEvent>,
    sink: &mut dyn gotthard_core::SecurityEventSink,
) {
    if sink.wants_events() {
        for event in events {
            sink.emit(event);
        }
    }
}

fn provider() -> Result<Provider, CoreError> {
    Provider::new().map_err(|_| CoreError::Mls("test provider unavailable"))
}

fn bytes(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn hex(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Blob key for the R1 immediate-tier recovery seal: `recovery_seal/<account id>`.
pub fn recovery_seal_blob_key(account: AccountId) -> Vec<u8> {
    format!("recovery_seal/{}", hex(&account.0)).into_bytes()
}

/// Blob key for the R1 history-tier recovery seal: `recovery_seal_history/<account id>`.
pub fn recovery_history_seal_blob_key(account: AccountId) -> Vec<u8> {
    format!("recovery_seal_history/{}", hex(&account.0)).into_bytes()
}

/// Blob key for the tenant seal's immediate tier: `tenant_seal/<account id>` (GOT-42 T11).
pub fn tenant_seal_blob_key(account: AccountId) -> Vec<u8> {
    format!("tenant_seal/{}", hex(&account.0)).into_bytes()
}

/// Blob key for the tenant seal's history tier: `tenant_seal_history/<account id>`.
pub fn tenant_history_seal_blob_key(account: AccountId) -> Vec<u8> {
    format!("tenant_seal_history/{}", hex(&account.0)).into_bytes()
}

/// Blob key for a sealed item: `item/<space id>/<item id>`.
pub fn item_blob_key(space: SpaceId, item: ItemId) -> Vec<u8> {
    format!("item/{}/{}", hex(&space.0), hex(&item.0)).into_bytes()
}

/// Blob key for a chunked sealed object: `chunked/<space id>/<item id>`.
pub fn chunked_blob_key(space: SpaceId, item: ItemId) -> Vec<u8> {
    format!("chunked/{}/{}", hex(&space.0), hex(&item.0)).into_bytes()
}

/// Blob key for a member device's account archive entry: `archive/<account id>/<space id>/<epoch>`.
pub fn archive_blob_key(account: AccountId, space: SpaceId, epoch: u64) -> Vec<u8> {
    format!("archive/{}/{}/{}", hex(&account.0), hex(&space.0), epoch).into_bytes()
}

/// Blob key prefix for all history wraps targeting `(space, to_epoch)`: `wrap/<space id>/<to_epoch>/`.
pub fn wrap_edge_prefix(space: SpaceId, to_epoch: u64) -> Vec<u8> {
    format!("wrap/{}/{}/", hex(&space.0), to_epoch).into_bytes()
}

/// Content-addressed blob key for a history wrap: `wrap/<space id>/<to_epoch>/<sha256>`.
///
/// Keying by the wrap hash ensures a losing-branch wrap cannot overwrite the winning wrap.
pub fn wrap_blob_key(
    space: SpaceId,
    to_epoch: u64,
    wrap_bytes: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Vec<u8>, CoreError> {
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), wrap_bytes)
        .map_err(|_| CoreError::Mls("wrap hash failed"))?;
    Ok(format!("wrap/{}/{}/{}", hex(&space.0), to_epoch, hex(&digest)).into_bytes())
}

/// A version at the server conflicts with the one this device published, or with the one it is
/// built on. Like every `RosterFork`, it needs the person's attention. The server's word installs
/// nothing. `UnsupportedVersion` names this device's own format: the server has to be updated.
fn roster_refused(refusal: PublishRefusal) -> CoreError {
    match refusal {
        PublishRefusal::AlreadyTookEffect | PublishRefusal::BuiltOnLostChange => {
            CoreError::RosterFork
        }
        PublishRefusal::UnknownFormat => CoreError::UnsupportedVersion(PROTOCOL_VERSION),
        PublishRefusal::ParentMissing => CoreError::RosterChainMissing,
        PublishRefusal::DoesNotVerify | PublishRefusal::ChangeWaiting => CoreError::RosterFork,
        // As a device would answer the same recovery.
        PublishRefusal::RecoveryStopped => CoreError::RecoveryRateLimited,
        PublishRefusal::NotOnList => CoreError::NotInRoster,
    }
}

/// Post as the device that is logged in. A refusal can also be a server that is a little behind
/// this device. An app keeps the bytes and sends the same ones again.
fn post_as(
    s: &mut dyn DeliveryServer,
    device: &Device,
    group: SpaceId,
    msg: Vec<u8>,
) -> Result<u64, CoreError> {
    s.post_as(&Login::from(device), group.0, msg)
        .map_err(roster_refused)
}

/// Whether the message is for an epoch that this group has left behind. Another change was
/// first, so this one can't count any more. The group ID and the epoch are readable by anyone.
fn is_past(msg: &[u8], group: SpaceId, epoch: u64) -> bool {
    decode_exact::<MlsMessageIn>(msg)
        .ok()
        .and_then(|msg| msg.try_into_protocol_message().ok())
        .is_some_and(|msg| msg.group_id().as_slice() == group.0 && msg.epoch().as_u64() < epoch)
}

/// Ask before preparing a change to the device list. Afterwards this device or the server could
/// already hold a part of it.
fn check_server_format(s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
    if s.knows_roster_format(PROTOCOL_VERSION) {
        Ok(())
    } else {
        Err(roster_refused(PublishRefusal::UnknownFormat))
    }
}

/// Post a parent device's tenant history deny ([`RosterView::deny_tenant_history`]) on the
/// pending-veto channel, where the server's release rule and the tenant seal opener read it.
pub fn post_tenant_history_deny(
    s: &mut dyn DeliveryServer,
    message: &PendingVetoMessage,
) -> Result<(), PublishRefusal> {
    s.post_veto(message)
}

/// Hand the opener's view every tenant history deny the server holds for the tenant roster
/// it installed at once (T11b r1). Each is checked by
/// [`RosterView::receive_tenant_history_deny`]; one that does not name that roster or does
/// not verify against its parent is skipped, so a server can only add valid denies. Returns
/// how many were recorded.
pub fn deliver_tenant_history_denies(
    s: &mut dyn DeliveryServer,
    view: &mut RosterView,
    account: AccountId,
    recipient: DeviceId,
    crypto: &impl OpenMlsCrypto,
) -> usize {
    let prefix = format!("pending-veto/{}/", hex(&account.0));
    let mut recorded = 0;
    for key in s.list_blobs_for(prefix.as_bytes(), recipient) {
        let Some(wire) = s.get_blob_for(&key, recipient) else {
            continue;
        };
        let Ok(message) = decode_exact::<PendingVetoMessage>(&wire) else {
            continue;
        };
        if view.receive_tenant_history_deny(&message, crypto).is_ok() {
            recorded += 1;
        }
    }
    recorded
}

/// Errors that identify an unauthenticated, malformed, or inapplicable remote veto blob.
/// Genuine authenticated conflicts (`RosterFork`) and local errors (e.g. `LimitExceeded`,
/// provider errors) are never classified as invalid input and MUST propagate to the caller.
fn is_invalid_pending_veto_input(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Codec
            | CoreError::DeviceIdReused
            | CoreError::UnsupportedVersion { .. }
            | CoreError::UnsupportedSuite
            | CoreError::RosterChainMissing
            | CoreError::RosterUnauthorisedSigner
            | CoreError::RosterBadSignature
            | CoreError::PendingVetoInvalid
    )
}

fn wrap_prefix(space: SpaceId) -> Vec<u8> {
    format!("wrap/{}/", hex(&space.0)).into_bytes()
}

/// The wraps of a space, and how many blobs the server handed over, also unreadable ones.
fn served_wraps(s: &mut dyn DeliveryServer, space: SpaceId) -> (Vec<WrappedHistoryKey>, usize) {
    let mut wraps = Vec::new();
    let mut served = 0;
    for key in s.list_blobs(&wrap_prefix(space)) {
        if let Some(raw) = s.get_blob(&key) {
            served += 1;
            wraps.extend(decode_exact(&raw));
        }
    }
    (wraps, served)
}

fn load_wraps(
    s: &mut dyn DeliveryServer,
    space: SpaceId,
) -> Result<Vec<WrappedHistoryKey>, CoreError> {
    Ok(served_wraps(s, space).0)
}

/// Record only epochs actually observed through the local MLS state. Adjacent
/// observations can share an interval; gaps have to be proven independently.
fn record_membership(
    records: &mut Vec<SpaceMembershipInterval>,
    space: &Space,
) -> Result<(), CoreError> {
    for record in space.membership_at_current_epoch()? {
        let last = records
            .iter_mut()
            .rev()
            .find(|m| m.space == record.space && m.account == record.account);
        if let Some(last) = last {
            if last.last_epoch == record.first_epoch {
                continue;
            }
            if last.last_epoch.checked_add(1) == Some(record.first_epoch) {
                last.last_epoch = record.last_epoch;
                continue;
            }
        }
        records.push(record);
    }
    Ok(())
}

fn load_index_archives(
    s: &mut dyn DeliveryServer,
    account: AccountId,
    recipient: DeviceId,
) -> impl Iterator<Item = ArchiveEntry> + '_ {
    let prefix = format!("authored-index/{}/", hex(&account.0));
    s.list_blobs_for(prefix.as_bytes(), recipient)
        .into_iter()
        .filter_map(move |key| {
            let raw = s.get_blob_for(&key, recipient)?;
            let entry: ArchiveEntry = decode_exact(&raw).ok()?;
            (entry.author.account == account && entry.space == SpaceId([0; 32])).then_some(entry)
        })
}

fn load_archives(s: &mut dyn DeliveryServer, account: AccountId) -> Vec<ArchiveEntry> {
    let prefix = format!("archive/{}/", hex(&account.0)).into_bytes();
    s.list_blobs(&prefix)
        .iter()
        .filter_map(|key| decode_exact(&s.get_blob(key)?).ok())
        .collect()
}

// An authenticated account group contains exactly one account for its entire lifetime.
fn account_membership(space: SpaceId, account: AccountId, epoch: u64) -> SpaceMembershipInterval {
    SpaceMembershipInterval {
        space,
        account,
        first_epoch: 0,
        last_epoch: epoch,
    }
}

/// Walk a wrap chain backward in bounded pages using [`HistoryWalker`].
fn unwrap_chain_paginated(
    newest: &HistoryKey,
    wraps: &[WrappedHistoryKey],
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    receipts: &mut Vec<gotthard_core::authorship::AcceptedObject>,
) -> Result<Vec<HistoryKey>, CoreError> {
    let mut walker = HistoryWalker::new(newest.clone(), wraps, down_to)?;
    let mut out = vec![newest.clone()];
    while let Some(page) = walker.next_page_observing(crypto, verification, |r| receipts.push(r))? {
        out.extend(page);
    }
    Ok(out)
}

/// Walk backward from `start_epoch` toward `down_to` in bounded pages, stepping across
/// any `Deny` breaks using archived keys already stored in `space.history()` without
/// fabricating wraps. Returns the first error, after going on below it where keys are held.
fn unwrap_space_history(
    space: &mut Space,
    wraps: &[WrappedHistoryKey],
    start_epoch: u64,
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    receipts: &mut Vec<gotthard_core::authorship::AcceptedObject>,
) -> Result<(), CoreError> {
    if start_epoch <= down_to {
        return Ok(());
    }
    let (chain, id) = (space.history(), space.id());
    if chain.candidates(id, start_epoch).is_empty() {
        return Ok(());
    }
    let members = space.membership_at_current_epoch()?;
    let mut walker = HistoryWalker::from_held(chain, id, start_epoch, wraps, down_to)?
        .with_current_members(members.into_iter().map(|m| m.account));
    let mut failed = Ok(());
    loop {
        let history = space.history_mut();
        let step = walker.next_page_into_observing(history, crypto, verification, |r| {
            receipts.push(r);
        });
        match step {
            Ok(WalkStep::More) => continue,
            Ok(WalkStep::Done) => break,
            Ok(WalkStep::Gap { .. }) => {}
            Err(err) => failed = failed.and(Err(err)),
        }
        if !walker.resume_below_gap(space.history()) {
            break;
        }
    }
    failed
}

impl TestClient {
    /// Infallible convenience for trusted test fixture setup only.
    pub fn first_device(s: &mut dyn DeliveryServer, now: TimeSample) -> (Self, RecoveryCode) {
        match Self::try_first_device(s, now) {
            Ok(pair) => pair,
            Err(_) => panic!("first-device test fixture failed"),
        }
    }

    pub fn try_first_device(
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        check_server_format(s)?;
        let p = provider()?;
        let id = AccountId::random(p.rand())?;
        let device = Device::generate(&p, id)?;
        let (code, public) = generate_recovery_key(&p)?;
        let seal = code.seal_keypair(id, p.crypto())?.public;
        let (account, first) = Account::create(&p, &device, public, seal, now)?;
        s.publish_roster(id, bytes(&first)?)
            .map_err(roster_refused)?;
        s.publish_key_package(device.id, bytes(&device.key_package(&p)?)?);
        let mut client = Self {
            p,
            device,
            account,
            cursor: 0,
            spaces: BTreeMap::new(),
            historical_membership: Vec::new(),
            removal_proofs: RemovalProofs::new(),
            recovery_index: None,
            recovery_checkpoint: None,
            first_wrap: None,
            archive_watch: None,
            recovery_backfill: None,
            code_copy_for: Vec::new(),
            company_copy_for: None,
            copies_for: None,
            copies_missing: None,
            backfill_omissions: BTreeMap::new(),
            personal_archive_epochs: BTreeSet::new(),
            index_cursor: Default::default(),
            full_walk: Default::default(),
            #[cfg(test)]
            full_walks: 0,
            archive_hold: Default::default(),
            archived_space_keys: BTreeMap::new(),
            deferred_welcomes: Vec::new(),
            sync_reports: SyncReports::default(),
            last_sync_error_events: Vec::new(),
            last_displaced_sync_error: None,
            group_errors: BTreeMap::new(),
            last_security_events: Vec::new(),
            already_took_effect: BTreeSet::new(),
            now,
        };
        client.publish_account_recovery_state(s)?;
        Ok((client, code))
    }

    /// Publish this device's next list. If the server lacks the one it is built on, send that
    /// one first. The device holds all of them.
    fn publish_list(
        &mut self,
        s: &mut dyn DeliveryServer,
        list: &SignedRoster,
    ) -> Result<(), CoreError> {
        let account = self.device.account;
        let mut unsent = vec![list.clone()];
        // Go down until the server takes one, then up again. Each way ends, whatever it answers.
        while let Some(next) = unsent.last() {
            match s.publish_roster(account, bytes(next)?) {
                Ok(()) => break,
                Err(PublishRefusal::ParentMissing) => {}
                Err(refusal) => return Err(roster_refused(refusal)),
            }
            let below = next.roster.version.checked_sub(1);
            let mut own = self.account.roster().history();
            let parent = own.find(|r| Some(r.roster.version) == below).cloned();
            unsent.push(parent.ok_or(CoreError::RosterChainMissing)?);
        }
        unsent.pop();
        for next in unsent.iter().rev() {
            s.publish_roster(account, bytes(next)?)
                .map_err(roster_refused)?;
        }
        Ok(())
    }

    /// Install this device's own change once the server has stored it. Fetch the Stops first,
    /// also after an answer: a stopped change stays in the server's list (spec/02, "First
    /// stored, then installed"). If a Stop can't be kept, nothing is installed.
    fn install_own(
        &mut self,
        s: &mut dyn DeliveryServer,
        list: &SignedRoster,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<(), CoreError> {
        self.fetch_stops(s, now, sink)?;
        self.account
            .install_stored(list, now, self.p.crypto(), sink)
            .map(drop)
    }

    /// Fetch the Stops, before signing or sending an own change and before installing it. A
    /// Stop that can't be kept is an error.
    fn fetch_stops(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<(), CoreError> {
        let mut failed = None;
        self.poll_veto_blobs(s, now, sink, &mut failed)?;
        failed.map_or(Ok(()), Err)
    }

    pub fn revoke_device(
        &mut self,
        s: &mut dyn DeliveryServer,
        target: DeviceId,
        now: TimeSample,
    ) -> Result<SignedRoster, CoreError> {
        check_server_format(s)?;
        // A change sent again after a lost answer must not override a Stop (spec/02, step 3).
        let mut events = VecSink::default();
        let fetched = self.fetch_stops(s, now, &mut events);
        self.last_security_events.extend(events.0);
        fetched?;
        let mut events = VecSink::default();
        let result = self
            .account
            .propose_revoke(target, now, self.p.crypto(), &mut events);
        self.last_security_events.extend(events.0);
        let (proposal, manifest) = result?;
        crate::server::publish_removal_manifest(s, self.device.account, target, &manifest)?;
        self.publish_list(s, &proposal)?;
        let mut events = VecSink::default();
        let installed = self.install_own(s, &proposal, now, &mut events);
        self.last_security_events.extend(events.0);
        installed?;
        Ok(proposal)
    }

    /// Convenience for an honest test fixture. Use `try_add_own_device`
    /// when exercising failed or adversarial deliveries.
    pub fn add_own_device(&mut self, s: &mut dyn DeliveryServer, now: TimeSample) -> Self {
        match self.try_add_own_device(s, now) {
            Ok(client) => client,
            Err(_) => panic!("device pairing test fixture failed"),
        }
    }

    pub fn try_add_own_device(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        self.try_add_own_device_with(s, now, |device, p| device.key_package(p))
    }

    /// [`Self::try_add_own_device`] with a key package made by the test, such as one that
    /// expires soon.
    pub fn try_add_own_device_with(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        key_package: impl FnOnce(&Device, &Provider) -> Result<KeyPackage, CoreError>,
    ) -> Result<Self, CoreError> {
        check_server_format(s)?;
        // Simulate the QR scan. This is the only out-of-band transfer.
        let epoch = self.account.epoch();
        let offer = self.account.start_pairing(&self.p)?;
        let scanned = PairingOffer::from_bytes(&offer.to_bytes())?;
        let p = provider()?;
        let device = Device::generate(&p, scanned.account)?;
        let kp = key_package(&device, &p)?;
        s.publish_key_package(device.id, seal_key_package(&p, &scanned, &kp)?);
        let incoming = s
            .claim_key_package(device.id)
            .ok_or(CoreError::PairingCodeMismatch)?;
        let mut events = VecSink::default();
        let signed =
            self.account
                .sign_device_addition(&self.p, &offer, &incoming, now, &mut events);
        self.last_security_events.extend(events.0);
        let signed = signed?;
        self.publish_list(s, &signed)?;
        let approval = self
            .account
            .approve_device(&self.p, &offer, &incoming, &signed, now)?;
        let wrap_bytes = bytes(&approval.history_wrap)?;
        s.put_blob(
            wrap_blob_key(
                self.account.id(),
                approval.history_wrap.to_epoch,
                &wrap_bytes,
                self.p.crypto(),
            )?,
            wrap_bytes,
        );
        self.cursor = self.post_commit_to(s, epoch, approval.commit)?;
        // Carry the delivery cursor as queue metadata alongside the paired response.
        s.send_welcome(
            device.id,
            bytes(&(self.cursor, (approval.welcome, approval.confirmation)))?,
        );
        let deliveries = s.take_welcomes(device.id);
        let [envelope] = deliveries.as_slice() else {
            return Err(CoreError::Codec);
        };
        let (cursor, (welcome, confirmation)): (u64, (Vec<u8>, Vec<u8>)) = decode_exact(envelope)?;
        let raw_rosters = s.rosters_for(device.account, device.id);
        if raw_rosters.len() > gotthard_core::MAX_WRAP_SLICE_PER_CALL {
            return Err(CoreError::LimitExceeded {
                what: "history edges",
            });
        }
        let all = raw_rosters
            .iter()
            .map(|raw| decode_exact(raw))
            .collect::<Result<Vec<SignedRoster>, _>>()?;
        let chain = select_settled_chain(all, p.crypto())?;
        let mut account =
            Account::join(&p, &device, &scanned, &welcome, &chain, &confirmation, now)?;
        if account.epoch() > 0 {
            let wraps = load_wraps(s, account.id())?;
            if let Some(newest) = account.current_history_key().cloned() {
                let membership = [account_membership(
                    account.id(),
                    device.account,
                    newest.epoch,
                )];
                let mut events = VecSink::default();
                let authority = account.content_read_authority([])?;
                let mut tracked = account.lineage_sink(&mut events);
                // Removal proofs come from the server, but the seal they must verify against
                // comes from the list this device checked in `Account::join`, never from a
                // re-fetched chain.
                let mut dir = Directory::new(s, &p, device.id, now);
                dir.own = Some((device.account, account.roster()));
                let mut verification = WrapVerification {
                    authors: SpaceAuthorDirectory {
                        rosters: &mut dir,
                        membership: &membership,
                    }
                    .for_content(authority),
                    now,
                    sink: &mut tracked,
                };
                let mut receipts = Vec::new();
                match unwrap_chain_paginated(
                    &newest,
                    &wraps,
                    0,
                    p.crypto(),
                    &mut verification,
                    &mut receipts,
                ) {
                    Ok(recovered) => account.history_mut().extend(recovered),
                    Err(CoreError::HistoryGap { epoch }) => {
                        if epoch < newest.epoch {
                            let partial = unwrap_chain_paginated(
                                &newest,
                                &wraps,
                                epoch + 1,
                                p.crypto(),
                                &mut verification,
                                &mut receipts,
                            )?;
                            account.history_mut().extend(partial);
                        }
                    }
                    Err(e) => return Err(e),
                }
                for receipt in receipts {
                    account.record_accepted(receipt, p.crypto())?;
                }
            }
        }
        s.publish_key_package(device.id, bytes(&device.key_package(&p)?)?);
        self.now = now;
        self.publish_account_recovery_state(s)?;
        Ok(Self {
            p,
            device,
            cursor,
            spaces: BTreeMap::new(),
            historical_membership: Vec::new(),
            removal_proofs: RemovalProofs::new(),
            recovery_index: None,
            recovery_checkpoint: None,
            first_wrap: None,
            archive_watch: None,
            recovery_backfill: None,
            code_copy_for: self.code_copy_for.clone(),
            company_copy_for: self.company_copy_for.clone(),
            copies_for: None,
            copies_missing: None,
            backfill_omissions: BTreeMap::new(),
            personal_archive_epochs: BTreeSet::new(),
            index_cursor: Default::default(),
            full_walk: Default::default(),
            #[cfg(test)]
            full_walks: 0,
            archive_hold: Default::default(),
            archived_space_keys: BTreeMap::new(),
            deferred_welcomes: Vec::new(),
            sync_reports: SyncReports::default(),
            last_sync_error_events: Vec::new(),
            last_displaced_sync_error: None,
            group_errors: BTreeMap::new(),
            last_security_events: Vec::new(),
            already_took_effect: BTreeSet::new(),
            now,
            account,
        })
    }

    pub fn receive_roster(
        &mut self,
        s: &mut dyn DeliveryServer,
        proposal: SignedRoster,
        now: TimeSample,
    ) -> Result<RosterChange, CoreError> {
        let change = self
            .account
            .roster()
            .apply(proposal, now, self.p.crypto())?;
        if let RosterChange::BroadcastPendingVeto(message) = &change {
            self.post_veto(s, message);
        }
        Ok(change)
    }

    pub fn deny_pending(
        &mut self,
        s: &mut dyn DeliveryServer,
        proposal_hash: [u8; 32],
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<PendingVetoMessage, CoreError> {
        let message = self.account.roster().deny_pending(
            proposal_hash,
            self.device.signer(),
            now,
            self.p.crypto(),
            sink,
        )?;
        self.post_veto(s, &message);
        self.sync_reports.remember(proposal_hash, Report::Vetoed);
        Ok(message)
    }

    /// Stop a rival of a version that this device has installed, after the person said so.
    pub fn deny_rival(
        &mut self,
        s: &mut dyn DeliveryServer,
        rival: &SignedRoster,
    ) -> Result<PendingVetoMessage, CoreError> {
        let signer = self.device.signer();
        let message = self
            .account
            .roster()
            .deny_rival(rival, signer, self.p.crypto())?;
        self.post_veto(s, &message);
        Ok(message)
    }

    pub fn receive_account_message(
        &mut self,
        s: &mut dyn DeliveryServer,
        msg: &[u8],
        now: TimeSample,
    ) -> Result<Vec<AccountEvent>, CoreError> {
        self.receive_account_message_with_events(s, msg, now, &mut VecSink::default())
    }

    pub fn receive_account_message_with_events(
        &mut self,
        s: &mut dyn DeliveryServer,
        msg: &[u8],
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<Vec<AccountEvent>, CoreError> {
        let events = self.account.process_with_events(&self.p, msg, now, sink)?;
        for event in &events {
            if let AccountEvent::BroadcastPendingVeto(message) = event {
                self.post_veto(s, message);
            }
        }
        Ok(events)
    }

    /// Republish retained vetoes on each sync so a lost broadcast can be delivered.
    pub fn retry_pending_vetoes(&mut self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        let held: Vec<_> = self.account.roster().pending_vetoes().cloned().collect();
        for veto in &held {
            self.post_veto(s, veto);
        }
        Ok(())
    }

    /// Send a veto. If the server says that the change already took effect, tell the person
    /// once, and keep the veto. Only the person can settle it
    /// ([`Account::accept_denied_change`]), because a dishonest server could otherwise cancel
    /// a Stop.
    fn post_veto(&mut self, s: &mut dyn DeliveryServer, message: &PendingVetoMessage) {
        match s.post_veto(message) {
            Ok(()) => {}
            Err(PublishRefusal::AlreadyTookEffect) => {
                self.already_took_effect.insert(message.veto.proposal_hash);
            }
            // Only for rosters. The device keeps the veto and sends it again with each sync.
            Err(
                PublishRefusal::UnknownFormat
                | PublishRefusal::BuiltOnLostChange
                | PublishRefusal::ParentMissing
                | PublishRefusal::DoesNotVerify
                | PublishRefusal::ChangeWaiting
                | PublishRefusal::RecoveryStopped
                | PublishRefusal::NotOnList,
            ) => {}
        }
    }

    pub fn sync_pending_vetoes(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<(), CoreError> {
        let retry = self.sync_reports.pending();
        let mut deferred = None;
        let work = self.poll_veto_blobs(s, now, sink, &mut deferred);
        self.finish_sync(work.and_then(|()| deferred.map_or(Ok(()), Err)), retry)
    }

    fn broadcast_batch_veto(
        &mut self,
        server: &mut dyn DeliveryServer,
        message: &PendingVetoMessage,
        batch: &mut SyncEvents,
    ) -> Result<(), CoreError> {
        self.post_veto(server, message);
        self.sync_reports
            .remember(message.veto.proposal_hash, Report::Vetoed);
        batch.record_veto();
        Ok(())
    }

    fn finish_sync(&mut self, work: Result<(), CoreError>, retry: bool) -> Result<(), CoreError> {
        // Preserve a queue failure on first encounter. On retry, attempt work again but give
        // an outstanding report its return slot even if the queue still fails.
        self.last_displaced_sync_error = None;
        if retry || work.is_ok() {
            if let Some(err) = self.sync_reports.deliver() {
                self.last_displaced_sync_error = work.err();
                return Err(err);
            }
        }
        work
    }

    fn poll_veto_blobs(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
        deferred_err: &mut Option<CoreError>,
    ) -> Result<(), CoreError> {
        self.retry_pending_vetoes(s)?;
        let prefix = format!("pending-veto/{}/", hex(&self.device.account.0));
        let mut scan = ReportScan::new(self.sync_reports.last_veto_scan, &self.sync_reports);
        for key in s.list_blobs_for(prefix.as_bytes(), self.device.id) {
            let Some(wire) = s.get_blob_for(&key, self.device.id) else {
                eprintln!("testkit: skipping missing pending-veto blob");
                continue;
            };
            let message: PendingVetoMessage = match decode_exact(&wire) {
                Ok(msg) => msg,
                Err(err) => {
                    eprintln!("testkit: skipping malformed pending-veto blob: {err}");
                    continue;
                }
            };
            match self
                .account
                .roster()
                .apply_pending_veto(&message, now, self.p.crypto(), sink)
            {
                Ok(()) => {}
                Err(err) if is_invalid_pending_veto_input(&err) => {
                    eprintln!("testkit: skipping invalid pending-veto blob: {err}");
                }
                Err(CoreError::RosterFork) => {
                    scan.observe(
                        &mut self.sync_reports,
                        message.veto.proposal_hash,
                        Report::Fork,
                        self.p.crypto(),
                    )?;
                }
                Err(err) => {
                    deferred_err.get_or_insert(err);
                }
            }
        }
        self.sync_reports.last_veto_scan = scan.prefix();
        Ok(())
    }

    /// Honest pairing publishes one signed successor per account commit.
    pub fn sync(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<Vec<String>, CoreError> {
        let mut sink = VecSink::default();
        let res = self.sync_with_events(s, now, &mut sink);
        self.last_security_events = sink.0;
        res
    }

    /// Like [`Self::sync`], forwarding security events to `sink`. When several reports
    /// coincide, successive calls deliver them one at a time while continuing queued work.
    /// On error, [`Self::last_sync_error_events`] contains the completed work from this call.
    /// An owed report can take the return slot on retry. [`Self::last_displaced_sync_error`]
    /// then holds any work error from the same call, including a one-off failure.
    /// Reordering more than 64 distinct authenticated conflicts can repeat previously
    /// delivered `RosterFork` reports after eviction from the replay cache.
    pub fn sync_with_events(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<Vec<String>, CoreError> {
        self.full_walk.walked.clear();
        self.full_walk.reported.clear();
        let retry = self.sync_reports.pending();
        let mut batch = SyncEvents::default();
        let told = self.already_took_effect.len();
        let work = self.sync_work(s, now, sink, &mut batch);
        for _ in told..self.already_took_effect.len() {
            batch.events.push("AlreadyTookEffect".into());
        }
        if batch.awaiting_remove.is_some() {
            self.sync_reports.defer(Report::Fork, 1);
        }
        match self.finish_sync(work, retry || batch.waiting) {
            Ok(()) => {
                self.last_sync_error_events.clear();
                Ok(batch.events)
            }
            Err(err) => {
                // The completed work survives a queue or deferred error. Its conflict strings
                // did not reach the return value, so also owe the corresponding typed reports.
                self.sync_reports
                    .defer(Report::Fork, batch.applied_despite_veto);
                self.sync_reports.defer(Report::Vetoed, batch.pending_veto);
                self.last_sync_error_events = batch.events;
                Err(err)
            }
        }
    }

    fn post_to(
        &self,
        s: &mut dyn DeliveryServer,
        group: SpaceId,
        msg: Vec<u8>,
    ) -> Result<u64, CoreError> {
        post_as(s, &self.device, group, msg)
    }

    /// Post a commit to the account group, made in `epoch`, as this device. The honest server
    /// checks the login and that no other commit won the epoch.
    fn post_commit_to(
        &self,
        s: &mut dyn DeliveryServer,
        epoch: u64,
        commit: Vec<u8>,
    ) -> Result<u64, CoreError> {
        let login = Login::from(&self.device);
        s.post_commit_as(&login, self.account.id().0, epoch, commit)
            .map_err(roster_refused)?
            .ok_or(LOST_EPOCH)
    }

    fn sync_work(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
        batch: &mut SyncEvents,
    ) -> Result<(), CoreError> {
        self.now = now;
        self.group_errors.clear();
        let mut deferred_err: Option<CoreError> = None;
        // Poll the veto channel up front without blocking queued work on a retained historical
        // conflict or persistent overflow veto (S2).
        self.poll_veto_blobs(s, now, sink, &mut deferred_err)?;
        // A group that can't be read doesn't stop the others. Its own error comes first.
        let own = self.sync_device_group(s, now, sink, batch, &mut deferred_err);
        if let Err(err) = &own {
            self.group_errors.insert(self.account.id().0, err.clone());
        }
        let others = self.sync_spaces(s, now, batch);
        // What the spaces kept back is saved once they are read, also if the device group failed.
        self.save_held_archives(s)?;
        own?;
        self.finish_retries(s, now, sink, others.err().or(deferred_err))
    }

    fn sync_device_group(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
        batch: &mut SyncEvents,
        deferred_err: &mut Option<CoreError>,
    ) -> Result<(), CoreError> {
        let rosters = s.rosters_for(self.device.account, self.device.id);
        let mut blocked: Option<CoreError> = None;
        for (seq, msg) in s.fetch(self.account.id().0, self.cursor) {
            if is_past(&msg, self.account.id(), self.account.epoch()) {
                self.cursor = seq;
                continue;
            }
            // Re-poll vetoes for the current parent before each queued commit so multi-commit
            // catch-up applies deferred vetoes as soon as their parent is installed (S1).
            self.poll_veto_blobs(s, now, sink, deferred_err)?;
            let _ = self
                .account
                .roster()
                .effective_with_events(now, self.p.crypto(), sink);
            // If a delayed roster change (such as a matured expiry) already promoted ahead of
            // its MLS Remove commit, process the commit directly against the promoted roster (S4).
            if !self.account.members_match_roster(now) {
                let changes = self.receive_account_message_with_events(s, &msg, now, sink)?;
                batch.account_changes(changes);
                self.cursor = seq;
                if self.account.current_history_key().is_some() {
                    self.after_other_commit(s)?;
                }
                continue;
            }
            // Select the authenticated effective successor by version and parent,
            // not by append index, so a published vetoed proposal never blocks progress.
            let version = self.account.roster().effective(now).version;
            let next_version = version
                .checked_add(1)
                .ok_or(CoreError::RosterChainMissing)?;
            let parent_hash = self
                .account
                .roster()
                .history()
                .last()
                .ok_or(CoreError::RosterChainMissing)?
                .hash(self.p.crypto())?;
            let mut chosen: Option<(
                RosterView,
                Option<[u8; 32]>,
                Vec<gotthard_core::SecurityEvent>,
            )> = None;
            let mut auto_veto: Option<RosterView> = None;
            let mut pending_at: Option<u64> = None;
            let mut first_err: Option<CoreError> = None;
            let mut saw_vetoed = false;
            let mut saw_rate_limit = false;
            for raw in &rosters {
                let next: SignedRoster = match decode_exact(raw) {
                    Ok(r) => r,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                };
                if next.roster.version != next_version {
                    continue;
                }
                let mut view = auto_veto
                    .as_ref()
                    .unwrap_or_else(|| self.account.roster())
                    .clone();
                let mut cand_sink = VecSink::default();
                match view.apply_with_events(next.clone(), now, self.p.crypto(), &mut cand_sink) {
                    Ok(RosterChange::Applied | RosterChange::RecoveryCancelled)
                        if next.roster.prev == parent_hash =>
                    {
                        if chosen.is_none() {
                            chosen = Some((view, None, cand_sink.0));
                        }
                    }
                    Ok(RosterChange::AppliedDespiteVeto) if next.roster.prev == parent_hash => {
                        if chosen.is_none() {
                            let conflict_hash = Some(next.hash(self.p.crypto())?);
                            chosen = Some((view, conflict_hash, cand_sink.0));
                        }
                    }
                    Ok(RosterChange::BroadcastPendingVeto(message)) => {
                        self.broadcast_batch_veto(s, &message, batch)?;
                        forward_events(cand_sink.0, sink);
                        auto_veto = Some(view);
                    }
                    Ok(RosterChange::PendingRecovery { effective_at }) => {
                        if pending_at.is_none() {
                            pending_at = Some(effective_at);
                        }
                    }
                    Ok(
                        RosterChange::Applied
                        | RosterChange::AppliedDespiteVeto
                        | RosterChange::RecoveryCancelled,
                    ) => {}
                    Err(CoreError::RecoveryRateLimited) => {
                        saw_rate_limit = true;
                        if self
                            .sync_reports
                            .remember(next.hash(self.p.crypto())?, Report::RecoveryRateLimited)
                        {
                            forward_events(cand_sink.0, sink);
                            self.sync_reports.defer(Report::RecoveryRateLimited, 1);
                        }
                    }
                    Err(CoreError::PendingVetoed) => {
                        saw_vetoed = true;
                    }
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            if chosen.is_none() && auto_veto.is_none() {
                // A commit that changes no device needs no new list, such as the one that
                // another own device makes for a fresh copy. Any other is refused here.
                let mut events = VecSink::default();
                if let Ok(changes) =
                    self.receive_account_message_with_events(s, &msg, now, &mut events)
                {
                    forward_events(events.0, sink);
                    batch.account_changes(changes);
                    self.cursor = seq;
                    self.after_other_commit(s)?;
                    continue;
                }
            }
            let (view, conflict_hash, chosen_events) = if let Some(selected) = chosen {
                selected
            } else if let Some(view) = auto_veto {
                *self.account.roster() = view;
                // The return slot reports one of this batch's automatic vetoes directly.
                batch.pending_veto -= 1;
                self.sync_reports.defer(Report::Vetoed, 1);
                return Ok(());
            } else if let Some(at) = pending_at {
                // The commit stays queued. The scan below keeps the first observation, so a
                // later sync does not restart the wait, and reports every rival change.
                blocked = Some(CoreError::RecoveryNotYetEffective { at });
                break;
            } else if let Some(err) = first_err {
                return Err(err);
            } else if saw_rate_limit {
                return Err(self
                    .sync_reports
                    .deliver()
                    .unwrap_or(CoreError::RecoveryRateLimited));
            } else if saw_vetoed {
                return Err(CoreError::PendingVetoed);
            } else {
                // A commit without a new list was tried above, such as a key renewal.
                return Err(CoreError::RosterChainMissing);
            };
            let old = std::mem::replace(self.account.roster(), view);
            let changes = match self.receive_account_message_with_events(s, &msg, now, sink) {
                Ok(event) => event,
                Err(e) => {
                    let vetoed = auto_veto.is_some();
                    *self.account.roster() = auto_veto.unwrap_or(old);
                    if pending_at.is_some() && !vetoed {
                        // The queued commit can belong to the waiting change instead.
                        blocked = Some(e);
                        break;
                    }
                    return Err(e);
                }
            };
            forward_events(chosen_events, sink);
            if let Some(hash) = conflict_hash {
                // An authenticated application or proposal can succeed before the matching
                // Remove. Only the merge event below discharges this provisional report.
                if self.sync_reports.remember(hash, Report::Fork) {
                    if batch.awaiting_remove.is_some() {
                        self.sync_reports.defer(Report::Fork, 1);
                    }
                    batch.awaiting_remove = Some(next_version);
                }
            }
            batch.account_changes(changes);
            self.cursor = seq;
            if self.account.current_history_key().is_some() {
                self.after_other_commit(s)?;
            }
        }
        // Poll vetoes again now that any newly installed commits have advanced the parent tip.
        self.poll_veto_blobs(s, now, sink, deferred_err)?;
        // Observe any published delayed proposals or self-targeted expiries at next_version
        // even when no account MLS commit is queued yet, forwarding security events and
        // preserving authenticated fork/veto outcomes (S3).
        let version = self
            .account
            .roster()
            .effective_with_events(now, self.p.crypto(), sink)
            .version;
        if let Some(next_version) = version.checked_add(1) {
            let parent_hash = self
                .account
                .roster()
                .history()
                .last()
                .ok_or(CoreError::RosterChainMissing)?
                .hash(self.p.crypto())?;
            let mut scan = ReportScan::new(self.sync_reports.last_roster_scan, &self.sync_reports);
            for raw in &rosters {
                let Ok(next) = decode_exact::<SignedRoster>(raw) else {
                    continue;
                };
                if next.roster.account != self.device.account
                    || next.roster.version != next_version
                    || next.roster.prev != parent_hash
                {
                    continue;
                }
                let had_pending = self.account.roster().pending().is_some();
                let mut view = self.account.roster().clone();
                let mut step_sink = VecSink::default();
                match view.apply_with_events(next.clone(), now, self.p.crypto(), &mut step_sink) {
                    Ok(RosterChange::BroadcastPendingVeto(message)) => {
                        *self.account.roster() = view;
                        self.broadcast_batch_veto(s, &message, batch)?;
                        forward_events(step_sink.0, sink);
                    }
                    Ok(RosterChange::PendingRecovery { .. }) => {
                        if !had_pending {
                            *self.account.roster() = view;
                            forward_events(step_sink.0, sink);
                            batch.events.push("PendingRecovery".into());
                        }
                    }
                    Ok(
                        RosterChange::Applied
                        | RosterChange::AppliedDespiteVeto
                        | RosterChange::RecoveryCancelled,
                    ) => {
                        // Ordinary successor waits for its matching MLS account commit.
                    }
                    Err(
                        err @ (CoreError::RosterFork
                        | CoreError::PendingVetoed
                        | CoreError::RecoveryRateLimited
                        | CoreError::PendingVetoRequired),
                    ) => {
                        let kind = match err {
                            CoreError::RosterFork => {
                                *self.account.roster() = view;
                                Report::Fork
                            }
                            CoreError::RecoveryRateLimited => Report::RecoveryRateLimited,
                            CoreError::PendingVetoed => Report::Vetoed,
                            _ => Report::VetoRequired,
                        };
                        let fresh = scan.observe(
                            &mut self.sync_reports,
                            next.hash(self.p.crypto())?,
                            kind,
                            self.p.crypto(),
                        )?;
                        if kind == Report::Fork || (fresh && kind == Report::RecoveryRateLimited) {
                            forward_events(step_sink.0, sink);
                        }
                    }
                    Err(
                        CoreError::Codec
                        | CoreError::DeviceIdReused
                        | CoreError::UnsupportedVersion { .. }
                        | CoreError::UnsupportedSuite
                        | CoreError::RosterChainMissing
                        | CoreError::RosterUnauthorisedSigner
                        | CoreError::RosterBadSignature
                        | CoreError::RosterRollback { .. },
                    ) => {
                        // Skip malformed, unauthenticated, or stale entries.
                    }
                    Err(err) => {
                        deferred_err.get_or_insert(err);
                    }
                }
            }
            self.sync_reports.last_roster_scan = scan.prefix();
        }
        if let Some(err) = blocked {
            batch.waiting = true;
            return Err(err);
        }
        Ok(())
    }

    /// Join new spaces, then follow each one. The first error is returned at the end.
    fn sync_spaces(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        batch: &mut SyncEvents,
    ) -> Result<(), CoreError> {
        let mut result = Ok(());
        // Earlier refusals first. Errors in a new invitation must not lose them.
        let waiting = std::mem::take(&mut self.deferred_welcomes);
        let retries = waiting.len();
        let welcomes = waiting
            .into_iter()
            .map(|(_, welcome)| welcome)
            .chain(s.take_welcomes(self.device.id))
            .enumerate();
        for (i, welcome) in welcomes {
            let retry = i < retries;
            result = result.and(self.join_space(s, welcome, retry, now, batch));
        }
        // Honest space queues, like account queues, carry one commit per epoch.
        let space_ids: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for space_id in space_ids {
            if let Err(err) = self.sync_space(s, space_id, now, batch) {
                self.group_errors.insert(space_id.0, err.clone());
                result = result.and(Err(err));
            }
        }
        result
    }

    /// A refused invitation is reported and kept for a retry, not returned as an error.
    fn join_space(
        &mut self,
        s: &mut dyn DeliveryServer,
        welcome: Vec<u8>,
        retry: bool,
        now: TimeSample,
        batch: &mut SyncEvents,
    ) -> Result<(), CoreError> {
        let own_roster = self.account.roster().clone();
        let mut dir = Directory::new(s, &self.p, self.device.id, now);
        dir.views.insert(self.device.account, own_roster);
        let mut space = match Space::join(&self.p, &self.device, &welcome, &mut dir, now) {
            Ok(space) => space,
            Err(err) => {
                let event = self.refused_invitation(s, welcome, err, retry)?;
                batch.events.extend(event.map(Into::into));
                return Ok(());
            }
        };
        if let Some(archived) = self.archived_space_keys.remove(&space.id()) {
            space.history_mut().extend(archived.keys().cloned());
        }
        self.write_archive(s, &space)?;
        record_membership(&mut self.historical_membership, &space)?;
        self.spaces.insert(space.id(), space);
        s.publish_key_package(self.device.id, bytes(&self.device.key_package(&self.p)?)?);
        Ok(())
    }

    fn sync_space(
        &mut self,
        s: &mut dyn DeliveryServer,
        space_id: SpaceId,
        now: TimeSample,
        batch: &mut SyncEvents,
    ) -> Result<(), CoreError> {
        let since = self.spaces[&space_id].epoch();
        for (_, msg) in s.fetch(space_id.0, since) {
            let mut dir = Directory::new(s, &self.p, self.device.id, now);
            dir.own = Some((self.device.account, self.account.roster()));
            let space = self
                .spaces
                .get_mut(&space_id)
                .ok_or(CoreError::NotInRoster)?;
            let epoch_before = space.epoch();
            let devices_before = space.member_devices();
            let changes = space.process(&self.p, &msg, &mut dir, now)?;
            let epoch_after = space.epoch();
            let has_key = space.current_history_key().is_some();
            let devices = space.member_devices();
            self.watch_own_devices(space_id, &devices_before, &devices);
            if epoch_after > epoch_before && has_key {
                let space = &self.spaces[&space_id];
                self.write_archive(s, space)?;
                record_membership(&mut self.historical_membership, space)?;
            }
            for event in changes {
                let name = match event {
                    SpaceEvent::PersonAdded(_) => "PersonAdded",
                    SpaceEvent::PersonRemoved(_) => "PersonRemoved",
                    SpaceEvent::Application(_) => "Application",
                    SpaceEvent::RuleChanged => "RuleChanged",
                    SpaceEvent::BroadcastPendingVeto(message) => {
                        self.broadcast_batch_veto(s, &message, batch)?;
                        continue;
                    }
                    SpaceEvent::Other => "Other",
                };
                batch.events.push(name.into());
            }
        }
        Ok(())
    }

    /// An invitation that this device cannot accept now, or ever, must not end the
    /// sync. Otherwise a stranger could keep a device from its other spaces.
    /// Return the event to report, or the error if it is not such a refusal.
    fn refused_invitation(
        &mut self,
        s: &mut dyn DeliveryServer,
        welcome: Vec<u8>,
        err: CoreError,
        retry: bool,
    ) -> Result<Option<&'static str>, CoreError> {
        let event = match err {
            CoreError::PredecessorUpgradePending { space } => {
                let kept = &mut self.deferred_welcomes;
                if kept.iter().any(|(_, w)| *w == welcome) {
                    return Ok(None);
                }
                let same = kept.iter().filter(|(named, _)| *named == space).count();
                if kept.len() < MAX_DEFERRED_WELCOMES && same < MAX_DEFERRED_PER_SPACE {
                    kept.push((space, welcome));
                    "InvitationDeferred"
                } else {
                    "InvitationRefused"
                }
            }
            CoreError::SuccessorForkDetected => "InvitationRefused",
            _ if retry => "InvitationRefused",
            err => return Err(err),
        };
        if retry {
            return Ok((event == "InvitationRefused").then_some(event));
        }
        // The server handed out one KeyPackage for this invitation. Replace it, or
        // enough refusals would leave nothing for an honest one.
        s.publish_key_package(self.device.id, bytes(&self.device.key_package(&self.p)?)?);
        Ok(Some(event))
    }

    fn finish_retries(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
        deferred_err: Option<CoreError>,
    ) -> Result<(), CoreError> {
        // Complete retry work, preserving the earliest error for this sync.
        let retry = self
            .retry_pending_vetoes(s)
            .and_then(|()| self.make_new_copies(s, now))
            .and_then(|()| self.replace_missing_copies(s, now))
            .and_then(|()| self.restore_released_history(s, now, sink));
        deferred_err.map_or(Ok(()), Err).and(retry)
    }

    /// Take the devices out of the account group whose removal is in effect. True if this device
    /// did it. Messages that still wait go first, because another device may have done it already.
    /// An app calls this in every sync. Here it is a call of its own, so that tests can look at
    /// the time in between.
    pub fn take_out_removed_devices(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<bool, CoreError> {
        let group = self.account.id().0;
        if !s.fetch(group, self.cursor).is_empty() {
            return Ok(false);
        }
        let epoch = self.account.epoch();
        let Some(commit) = self.account.stage_device_removals(&self.p, now)? else {
            return Ok(false);
        };
        self.now = now;
        self.cursor = self.post_commit_to(s, epoch, commit)?;
        let wrap = self.account.merge_device_removals(&self.p, now)?;
        let wire = bytes(&wrap)?;
        let key = wrap_blob_key(self.account.id(), wrap.to_epoch, &wire, self.p.crypto())?;
        s.put_blob(key, wire);
        self.publish_account_recovery_state(s)?;
        Ok(true)
    }

    /// Once a new printed code counts, or joining a company has taken effect, seal to the new key
    /// at once instead of at the next ordinary commit. It takes a new account epoch, because the
    /// server keeps one share per epoch. Every sync tries again until this has worked.
    fn make_new_copies(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        let tip = self.account.roster().effective(now);
        if tip.tenant_seal_key.is_none() {
            // Anna may join the same company again later. That needs a new copy.
            self.company_copy_for = None;
        }
        let code_done = tip.recovery_seal_key == self.code_copy_for;
        let company_done = tip.tenant_seal_key == self.company_copy_for;
        if (code_done && company_done) || !self.account.members_match_roster(now) {
            return Ok(());
        }
        self.commit_for_copies(s, now)
    }

    /// A commit only for copies is useless while the server's log doesn't show the code in
    /// effect: no copy would be sealed. The app warns Anna instead (`code_not_logged`).
    fn commit_for_copies(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        if self.code_not_logged(s, now) {
            return Ok(());
        }
        self.checkpoint_history(s, now).map(|_| ())
    }

    /// True if the server's log doesn't name the code in effect. The app tells Anna that the
    /// server doesn't show her new code, and to keep her old sheet and a device.
    pub fn code_not_logged(&mut self, s: &mut dyn DeliveryServer, now: TimeSample) -> bool {
        let key = self
            .account
            .roster()
            .effective(now)
            .recovery_seal_key
            .clone();
        !self.logged_code(s, &key)
    }

    /// True once the app may tell the person to destroy the sheet with the replaced code: the
    /// copy for the code in effect is stored, and every listed device has signed a history wrap
    /// under a list that names that code. A device that hasn't may still replace the copy with
    /// one for the old code (spec/03 step 6). A real app reads this from history wraps whose signatures
    /// it has checked.
    pub fn old_code_may_go(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<bool, CoreError> {
        let tip = self.account.roster().effective(now).clone();
        let key = tip.recovery_seal_key;
        if self.account.roster().pending().is_some()
            || self.code_copy_for != key
            || !self.copy_stored(s, &recovery_seal_blob_key(self.device.account))
        {
            return Ok(false);
        }
        let mut since = 0;
        for list in self.account.roster().history() {
            if list.roster.recovery_seal_key != key {
                since = list.roster.version + 1;
            }
        }
        let wraps = load_wraps(s, self.account.id())?;
        Ok(tip.devices.iter().all(|entry| {
            since == 0
                || wraps.iter().any(|wrap| {
                    wrap.to_epoch <= self.account.epoch()
                        && wrap.author.device == entry.device
                        && wrap.author.roster_version >= since
                })
        }))
    }

    /// True if the stored copy is labelled for the current account epoch. The label is unsigned,
    /// so this is only a hint.
    fn copy_stored(&self, s: &mut dyn DeliveryServer, name: &[u8]) -> bool {
        s.get_blob(name)
            .and_then(|raw| decode_exact::<RecoverySeal>(&raw).ok())
            .is_some_and(|seal| {
                seal.account_group == self.account.id()
                    && seal.account_epoch >= self.account.epoch()
            })
    }

    /// If another device's commit was accepted but its copies never arrived, for example because
    /// that device was lost, make them with a commit of our own. The stored label is unsigned, so
    /// it only starts a wait of an hour: whoever falsifies it gets one commit an hour at most.
    fn replace_missing_copies(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        let epoch = self.account.epoch();
        let mut names = vec![recovery_seal_blob_key(self.device.account)];
        if self
            .account
            .roster()
            .effective(now)
            .tenant_seal_key
            .is_some()
        {
            names.push(tenant_seal_blob_key(self.device.account));
        }
        let stored = names.iter().all(|name| self.copy_stored(s, name));
        if stored || self.copies_for == Some(epoch) || !self.account.members_match_roster(now) {
            self.copies_missing = None;
            return Ok(());
        }
        // The wait goes on across new epochs. Otherwise a listed device that commits again and
        // again without copies would put it off for good.
        let (_, since) = *self.copies_missing.insert(
            self.copies_missing
                .map_or((epoch, now), |(_, since)| (epoch, since)),
        );
        if now.wall_secs.saturating_sub(since.wall_secs) < COPY_WAIT_SECS
            || now.mono_secs.saturating_sub(since.mono_secs) < COPY_WAIT_SECS
        {
            return Ok(());
        }
        self.commit_for_copies(s, now)
    }

    /// Commit an account epoch and upload its immutable history tier, including
    /// the current accepted-object frontier. An earlier epoch's share stays immutable.
    pub fn checkpoint_history(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<u64, CoreError> {
        // The wrap after another device's commit may be lost, if the app stopped before it was
        // uploaded. Make it again before every copy: at most one more wrap per copy.
        self.upload_rewrap(s)?;
        self.commit_epoch(s, now)?;
        self.publish_account_recovery_state(s)
    }

    /// The first half of [`Self::checkpoint_history`]: the server has accepted the commit, but no
    /// copy for it is stored yet. A test can lose the device here. If another commit won the
    /// epoch, this fails and nothing may be uploaded: such a copy leads to a group that nobody
    /// else is in.
    pub fn commit_epoch(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        self.now = now;
        let epoch = self.account.epoch();
        let update = self.account.self_update(&self.p, now)?;
        self.cursor = self.post_commit_to(s, epoch, update.commit)?;
        let wire = bytes(&update.history_wrap)?;
        s.put_blob(
            wrap_blob_key(
                self.account.id(),
                update.history_wrap.to_epoch,
                &wire,
                self.p.crypto(),
            )?,
            wire,
        );
        Ok(())
    }

    fn restore_released_history(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<(), CoreError> {
        let published = self.publish_backfill(s, now, sink);
        // Other devices' lists can be effective while one index is missing. From here the
        // server's blobs decide what opens, so a bad or missing one only keeps its own
        // entries closed until a later look.
        if matches!(published, Ok(true) | Err(CoreError::RemovalSealNotEscrowed)) {
            if let Some(released) = self.recovery_checkpoint.take() {
                self.archive_watch = Some(ArchiveWatch::new(released.epoch));
                self.account.history_mut().insert(released);
            }
        }
        self.look_for_archives(s, now, sink);
        published.map(|_| ())
    }

    /// Returns whether publication is settled. A missing index is an error on every call.
    fn publish_backfill(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<bool, CoreError> {
        if self.recovery_index.is_none() {
            return Ok(true);
        }
        let crypto = self.p.crypto();
        let view = self.account.roster();
        view.effective_with_events(now, crypto, sink);
        if let Some(expected) = self.recovery_backfill {
            if let Some((pending, _)) = view.pending() {
                if pending.hash(crypto)? == expected {
                    // Also while the proposal waits, the person hears about the mismatch.
                    return self.check_mismatch().map(|()| false);
                }
            }
            // A veto or intervening change can displace our proposal. Only a settled
            // match with a list for every device consumes the release, otherwise try again.
            let incomplete = self
                .backfill_omissions
                .values()
                .any(|reason| *reason != BackfillOmission::AlreadySealed);
            for row in view.history() {
                if !incomplete && row.hash(crypto)? == expected {
                    self.recovery_index = None;
                    break;
                }
            }
        }
        if self.recovery_index.is_some() {
            // Sent again until it settles, so fetch the Stops first (spec/02, step 3).
            self.fetch_stops(s, now, sink)?;
        }
        if let Some(released) = &self.recovery_index {
            check_server_format(s)?;
            let entries = load_index_archives(s, self.device.account, self.device.id);
            match self.account.propose_released_removals(
                released,
                entries,
                &[],
                now,
                self.p.crypto(),
                sink,
            ) {
                Ok(update) => {
                    self.backfill_omissions = update.omitted;
                    let unlisted = |reason| reason == &BackfillOmission::NotInList;
                    if self.backfill_omissions.values().any(unlisted) {
                        // An app asks the person here. Asking again gives the same proposal.
                        return self.check_mismatch().map(|()| false);
                    }
                    for (device, manifest) in &update.manifests {
                        crate::server::publish_removal_manifest(
                            s,
                            self.device.account,
                            *device,
                            manifest,
                        )?;
                    }
                    self.recovery_backfill = Some(update.roster.hash(self.p.crypto())?);
                    self.publish_list(s, &update.roster)?;
                    self.install_own(s, &update.roster, now, sink)?;
                    return self.check_mismatch().map(|()| false);
                }
                Err(CoreError::BackfillAllOmitted { omitted }) => {
                    // Publication is final once every device has a list, even if history still
                    // needs a proof. Another copy can still cover the other devices.
                    let sealed = |reason| reason == &BackfillOmission::AlreadySealed;
                    if omitted.values().all(sealed) {
                        self.recovery_index = None;
                    }
                    self.backfill_omissions = omitted;
                    self.recovery_backfill = None;
                }
                Err(err) => return Err(err),
            }
        }
        self.check_mismatch().map(|()| true)
    }

    /// True while the release is kept, because a list is still missing or doesn't fit. The search
    /// for a better copy goes on.
    pub fn still_searching(&self) -> bool {
        self.recovery_index.is_some()
    }

    /// The lists that the copy proves are out. Tell the person about the rest on every sync.
    fn check_mismatch(&self) -> Result<(), CoreError> {
        use BackfillOmission::{ListMismatch, NotInList};
        let mismatch = |reason: &_| matches!(reason, ListMismatch | NotInList);
        if self.backfill_omissions.values().any(mismatch) {
            return Err(CoreError::RemovalSealNotEscrowed);
        }
        Ok(())
    }

    /// Keep an authenticated archived key with the membership its GroupInfo shows.
    fn record_archive(
        &mut self,
        key: HistoryKey,
        accounts: BTreeSet<AccountId>,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) {
        let (space, epoch) = (key.space, key.epoch);
        if accounts.len() == 1 {
            self.personal_archive_epochs.insert((space, epoch));
        }
        for account in accounts {
            if !self.historical_membership.iter().any(|m| {
                m.space == space
                    && m.account == account
                    && m.first_epoch <= epoch
                    && epoch <= m.last_epoch
            }) {
                self.historical_membership.push(SpaceMembershipInterval {
                    space,
                    account,
                    first_epoch: epoch,
                    last_epoch: epoch,
                });
            }
        }
        if let Some(joined) = self.spaces.get_mut(&space) {
            joined.history_mut().insert_archived(key, sink);
        } else {
            let keys = self.archived_space_keys.entry(space).or_default();
            keys.insert_archived(key, sink);
        }
    }

    /// Upload both seal tiers and the escrow share; returns the sealed account epoch.
    /// Only for the device that made the commit of the current epoch, once the server has
    /// accepted it. The server keeps the first share of an epoch, so a second device's copy would
    /// not open.
    fn publish_account_recovery_state(
        &mut self,
        s: &mut dyn DeliveryServer,
    ) -> Result<u64, CoreError> {
        self.share_index(s)?;
        self.upload_copies(s)
    }

    /// Another device's commit is processed. Our copies must not depend on its list arriving, so
    /// sign the step to the previous key ourselves too.
    fn after_other_commit(&mut self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        self.upload_rewrap(s)?;
        self.share_index(s)
    }

    fn upload_rewrap(&mut self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        if let Some(wrap) = self.account.rewrap_previous_epoch(&self.p)? {
            let wire = bytes(&wrap)?;
            let name = wrap_blob_key(self.account.id(), wrap.to_epoch, &wire, self.p.crypto())?;
            s.put_blob(name, wire);
        }
        Ok(())
    }

    /// Every device does this in every epoch, so that the newest copy can vouch for its messages.
    fn share_index(&mut self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        // Include a complete checkpoint encrypted under this tier's own H_acct.
        // A recovering reader cannot open older wraps until it proves their coverage.
        *self.index_cursor.borrow_mut() = Default::default();
        self.flush_index_archives(s)?;
        for entry in load_index_archives(s, self.device.account, self.device.id) {
            if entry.author.device != self.device.id {
                match self.account.observe_peer_index(
                    &entry,
                    self.now,
                    self.p.crypto(),
                    &mut VecSink::default(),
                ) {
                    Ok(())
                    | Err(
                        CoreError::AuthorUnknown
                        | CoreError::AuthorSignatureInvalid
                        | CoreError::AuthoredIndexMismatch
                        | CoreError::RemovalSealNotEscrowed
                        | CoreError::HistoryGap { .. }
                        | CoreError::HistoryWrapInvalid
                        | CoreError::Codec
                        | CoreError::UnsupportedVersion(_)
                        | CoreError::LimitExceeded { .. },
                    ) => (),
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(())
    }

    /// The copy with the label goes last, after its other tier and its key share. Another device
    /// reads only the label, so a label for this epoch means that all of it has arrived. If this
    /// device is lost before, the old label stays, and another device steps in after an hour.
    fn logged_code(&mut self, s: &mut dyn DeliveryServer, code_key: &[u8]) -> bool {
        s.rosters(self.device.account).iter().any(|wire| {
            decode_exact::<SignedRoster>(wire)
                .is_ok_and(|list| list.roster.recovery_seal_key == code_key)
        })
    }

    fn upload_copies(&mut self, s: &mut dyn DeliveryServer) -> Result<u64, CoreError> {
        let tip = self.account.roster().effective(self.now);
        let (code_key, company_key) = (tip.recovery_seal_key.clone(), tip.tenant_seal_key.clone());
        // Seal only to a code that the server's log shows. Otherwise the stored copy stays, and
        // the code that it was sealed to still opens it.
        if !self.logged_code(s, &code_key) {
            return Ok(self.account.epoch());
        }
        let seals = self.account.seal_recovery(&self.p)?;
        s.put_blob(
            recovery_history_seal_blob_key(self.device.account),
            bytes(&seals.history)?,
        );
        s.escrow_upload(
            seals.escrow.account,
            seals.escrow.account_epoch,
            seals.escrow.share.to_vec(),
        );
        s.put_blob(
            recovery_seal_blob_key(self.device.account),
            bytes(&seals.immediate)?,
        );
        self.code_copy_for = code_key;
        // The tenant seal, when tenant recovery is on, with its own share (T11 m3).
        if let Some(tenant) = self.account.seal_tenant_recovery(&self.p)? {
            s.put_blob(
                tenant_history_seal_blob_key(self.device.account),
                bytes(&tenant.history)?,
            );
            s.tenant_escrow_upload(
                tenant.escrow.account,
                tenant.escrow.account_epoch,
                tenant.escrow.share.to_vec(),
            );
            s.put_blob(
                tenant_seal_blob_key(self.device.account),
                bytes(&tenant.immediate)?,
            );
            self.company_copy_for = company_key;
        }
        self.copies_for = Some(seals.escrow.account_epoch);
        self.copies_missing = None;
        Ok(seals.escrow.account_epoch)
    }

    fn archive_observed_space(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
    ) -> Result<(), CoreError> {
        let space = self.spaces.get(&id).ok_or(CoreError::NotInRoster)?;
        self.write_archive(s, space)?;
        record_membership(&mut self.historical_membership, space)
    }

    fn write_archive(&self, s: &mut dyn DeliveryServer, space: &Space) -> Result<(), CoreError> {
        let Some(key) = space.current_history_key() else {
            return Ok(());
        };
        let group_info = space.export_group_info(&self.p, &self.device)?;
        let entry = (key.clone(), group_info);
        self.archive_hold.borrow_mut().entries.push_back(entry);
        self.save_held_archives(s)?;
        self.flush_index_archives(s)
    }

    fn flush_index_archives(&self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        let mut cursor = self.index_cursor.borrow_mut();
        while let Some((entry, next)) = self.account.next_index_archive(&self.p, &cursor)? {
            let wire = bytes(&entry)?;
            let hash = self
                .p
                .crypto()
                .hash(GOTTHARD_SUITE.hash_algorithm(), &wire)
                .map_err(|_| CoreError::Codec)?;
            let key = format!(
                "authored-index/{}/{}",
                hex(&self.device.account.0),
                hex(&hash)
            );
            s.put_blob(key.into_bytes(), wire);
            *cursor = next;
        }
        Ok(())
    }

    /// Infallible setup for honest fixtures, like first_device.
    pub fn create_space(&mut self, s: &mut dyn DeliveryServer, rule: SpaceRule) -> SpaceId {
        let Ok(space) = Space::create(&self.p, &self.device, rule, self.now) else {
            panic!("space fixture creation failed")
        };
        if self
            .write_archive(s, &space)
            .and_then(|()| record_membership(&mut self.historical_membership, &space))
            .is_err()
        {
            panic!("space fixture archive failed")
        }
        let id = space.id();
        self.spaces.insert(id, space);
        id
    }

    pub fn add_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
    ) -> Result<(), CoreError> {
        let mut person = load_roster(s, &self.p, other, self.device.id, self.now)?;
        let devices: Vec<_> = person
            .effective(self.now)
            .devices
            .iter()
            .map(|d| d.device)
            .collect();
        let mut kps = Vec::new();
        for device in &devices {
            let raw = s
                .claim_key_package(*device)
                .ok_or(CoreError::AdmissionDenied(
                    AdmissionReason::IncompleteDeviceSet,
                ))?;
            let kp = decode_exact::<KeyPackageIn>(&raw)?
                .validate(self.p.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| CoreError::Codec)?;
            kps.push(kp);
        }
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.add_person(
                &self.p,
                &self.device,
                self.account.author_ref().roster_version,
                &mut person,
                kps,
                self.now,
            )?
        };
        let welcome = result.welcome.ok_or(CoreError::Codec)?;
        if let Some(wrap) = &result.history_wrap {
            self.account.record_published_wrap(wrap, self.p.crypto())?;
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.archive_observed_space(s, id)?;
        self.post_to(s, id, result.commit)?;
        for device in devices {
            s.send_welcome(device, welcome.clone())
        }
        Ok(())
    }

    /// Stage, merge, and publish a self-update commit in `id` along with its history wrap.
    pub fn update_space(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
    ) -> Result<(), CoreError> {
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            let commit = space.stage_update(
                &self.p,
                &self.device,
                self.account.author_ref().roster_version,
            )?;
            space.merge_pending_commit_at(&self.p, self.now)?;
            commit
        };
        if let Some(wrap) = &result.history_wrap {
            self.account.record_published_wrap(wrap, self.p.crypto())?;
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.archive_observed_space(s, id)?;
        self.post_to(s, id, result.commit)?;
        Ok(())
    }

    /// Remove `other` from `id`, publish the commit and history wrap, and update the archive.
    pub fn remove_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
    ) -> Result<(), CoreError> {
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.remove_person(
                &self.p,
                &self.device,
                self.account.author_ref().roster_version,
                other,
            )?
        };
        if let Some(wrap) = &result.history_wrap {
            self.account.record_published_wrap(wrap, self.p.crypto())?;
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.archive_observed_space(s, id)?;
        self.post_to(s, id, result.commit)?;
        Ok(())
    }

    /// Seal `pt` under the space's current history key and store it at `item/<space>/<item>`.
    pub fn try_post_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        ct: ContentType,
        pt: &[u8],
    ) -> Result<ItemId, CoreError> {
        let sp = self.spaces.get(&space).ok_or(CoreError::NotInRoster)?;
        let key = sp.current_history_key().ok_or(CoreError::ItemOpenFailed)?;
        let item = ItemId::random(self.p.rand())?;
        self.account.roster().effective(self.now);
        let sealed = self.account.seal_item(key, item, 1, ct, pt, &self.p)?;
        s.put_blob(item_blob_key(space, item), bytes(&sealed)?);
        self.flush_index_archives(s)?;
        Ok(item)
    }

    /// Infallible convenience for honest fixtures; seals `pt` as [`ContentType::Mail`].
    pub fn post_item(&mut self, s: &mut dyn DeliveryServer, space: SpaceId, pt: &[u8]) -> ItemId {
        match self.try_post_item(s, space, ContentType::Mail, pt) {
            Ok(id) => id,
            Err(_) => panic!("post_item test fixture failed"),
        }
    }

    /// Unauthenticated-reference convenience path for fixtures. The caller supplies the space
    /// and item IDs. The served object supplies the revision, epoch and content type.
    /// Use [`Self::read_item_version`] to pin a revision or [`Self::read_item_with_ref`] to
    /// validate a publisher-authenticated reference, including its format.
    pub fn read_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        item: ItemId,
    ) -> Result<Vec<u8>, CoreError> {
        let raw = s
            .get_blob(&item_blob_key(space, item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        let mut expected = sealed.trusted_ref();
        expected.space = space;
        expected.item = item;
        self.open_decoded_item(s, &sealed, &expected)
    }

    /// Fetch `item/<space>/<item>`, require the authenticated `expected_item_version`, unwrap
    /// earlier history keys if needed, and open the item through [`gotthard_core::item::open_item_with_ref`].
    pub fn read_item_version(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        item: ItemId,
        expected_item_version: u32,
    ) -> Result<Vec<u8>, CoreError> {
        let raw = s
            .get_blob(&item_blob_key(space, item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        let mut expected = sealed.trusted_ref();
        expected.space = space;
        expected.item = item;
        expected.item_version = expected_item_version;
        self.open_decoded_item(s, &sealed, &expected)
    }

    /// Fetch `item/<space>/<item>`, validate the header against an authenticated single-shot
    /// [`TrustedItemRef`] before touching history wraps, unwrap earlier history keys if needed,
    /// and open the item through [`gotthard_core::item::open_item_with_ref`].
    pub fn read_item_with_ref(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
    ) -> Result<Vec<u8>, CoreError> {
        if expected.format != ItemFormat::SingleShot {
            return Err(CoreError::ItemOpenFailed);
        }
        let raw = s
            .get_blob(&item_blob_key(expected.space, expected.item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        self.open_decoded_item(s, &sealed, expected)
    }

    fn fetch_item_history(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        epoch: u64,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<(), CoreError> {
        let history = self.space_history(space)?;
        let Some(start) = history.nearest_at_or_after(space, epoch) else {
            return Ok(());
        };
        let start = start.epoch;
        let result = self.walk_space_history(s, space, start, epoch, membership, evidence);
        if self
            .space_history(space)?
            .candidates(space, epoch)
            .is_empty()
        {
            // The walk may have begun at a false archive key.
            self.walk_from_own_key(s, space, epoch, membership, evidence)?;
        }
        // A bad wrap doesn't matter once a key is held for the epoch.
        if self
            .space_history(space)?
            .candidates(space, epoch)
            .is_empty()
        {
            result
        } else {
            Ok(())
        }
    }

    fn space_history(&self, space: SpaceId) -> Result<&HistoryChain, CoreError> {
        let joined = self.spaces.get(&space).ok_or(CoreError::ItemOpenFailed)?;
        Ok(joined.history())
    }

    /// An archive key can be false, so look for another one from the device's own key down, for
    /// the whole space at once. It can be a long walk, so do it at most once per sync, and only
    /// if there is something new since the last time. Returns whether it ran.
    fn walk_from_own_key(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        epoch: u64,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<bool, CoreError> {
        let Some(joined) = self.spaces.get(&space) else {
            return Ok(false);
        };
        let Some((own, down_to)) = joined.history().full_walk(space, epoch) else {
            return Ok(false);
        };
        if self.full_walk.walked.contains(&space) {
            return Ok(false);
        }
        let before = self.search_basis(s, space, membership, evidence)?;
        if self.full_walk.basis.get(&space) == Some(&before) {
            return Ok(false);
        }
        self.full_walk.walked.insert(space);
        #[cfg(test)]
        {
            self.full_walks += 1;
        }
        // Whatever the walk found before it failed is kept, and the caller tries again with it.
        let _ = self.walk_space_history(s, space, own, down_to, membership, evidence);
        // A wrap that the server lists but doesn't hand over may come later.
        let names = s.list_blobs(&wrap_prefix(space));
        if names.len() == self.full_walk.served {
            let after = self.search_basis(s, space, membership, evidence)?;
            self.full_walk.basis.insert(space, after);
        }
        Ok(true)
    }

    /// Hash of everything that decides what a search finds: the wraps that the server lists,
    /// the archive keys, and the proofs of who was in the space. Reads no blob.
    fn search_basis(
        &self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<Vec<u8>, CoreError> {
        let mut parts: BTreeSet<Vec<u8>> = s.list_blobs(&wrap_prefix(space)).into_iter().collect();
        for key in self.space_history(space)?.keys_to_save() {
            let (origin, secret) = key.to_save().ok_or(CoreError::HistoryWrapInvalid)?;
            if origin != KeyOrigin::Own {
                parts.insert([&b"key"[..], &key.epoch.to_be_bytes(), secret].concat());
            }
        }
        for m in self.historical_membership.iter().chain(membership) {
            let epochs = [m.first_epoch.to_be_bytes(), m.last_epoch.to_be_bytes()];
            parts.insert([&b"member"[..], &m.account.0, &epochs.concat()].concat());
        }
        let proofs = evidence.keys().chain(self.removal_proofs.keys());
        parts.extend(proofs.map(|hash| [&b"proof"[..], hash].concat()));
        let mut all = Vec::new();
        for part in parts {
            all.extend((part.len() as u64).to_be_bytes());
            all.extend(part);
        }
        let hash = self
            .p
            .crypto()
            .hash(GOTTHARD_SUITE.hash_algorithm(), &all)
            .map_err(|_| CoreError::Mls("hash failed"))?;
        Ok(hash)
    }

    /// Tell the person once per space and sync that a message stays closed.
    fn report_closed(&mut self, expected: &TrustedItemRef, archived: &HistoryChain) {
        let mut sink = VecSink::default();
        let joined = self.spaces.get(&expected.space);
        let history = joined.map_or(archived, Space::history);
        history.report_closed(expected.space, expected.epoch, &mut sink);
        if !sink.0.is_empty() && self.full_walk.reported.insert(expected.space) {
            self.last_security_events.extend(sink.0);
        }
    }

    fn walk_space_history(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        start_epoch: u64,
        epoch: u64,
        supplied_membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<(), CoreError> {
        let authority = self.account.content_read_authority(self.spaces.values())?;
        let sp = self
            .spaces
            .get_mut(&space)
            .ok_or(CoreError::ItemOpenFailed)?;
        if start_epoch == epoch || start_epoch > sp.epoch() {
            return Ok(());
        }
        let (wraps, served) = served_wraps(s, space);
        self.full_walk.served = served;
        let mut membership = sp.membership_at_current_epoch()?;
        membership.extend_from_slice(&self.historical_membership);
        membership.extend_from_slice(supplied_membership);
        let mut events = VecSink::default();
        let mut tracked = self.account.lineage_sink(&mut events);
        let mut dir = Directory::new(s, &self.p, self.device.id, self.now);
        dir.own = Some((self.device.account, self.account.roster()));
        let mut receipts = Vec::new();
        let result = unwrap_space_history(
            sp,
            &wraps,
            start_epoch,
            epoch,
            self.p.crypto(),
            &mut WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: &mut dir.with_proofs(&self.removal_proofs),
                    membership: &membership,
                }
                .for_content(authority)
                .with_retired_objects(evidence),
                now: self.now,
                sink: &mut tracked,
            },
            &mut receipts,
        );
        for receipt in receipts {
            self.account.record_accepted(receipt, self.p.crypto())?;
        }
        self.last_security_events.extend(events.0);
        result
    }

    /// Fetch `item/<space>/<item>`, validate the header against an authenticated single-shot
    /// [`TrustedItemRef`] before touching history wraps, unwrap earlier history keys if needed,
    /// and open the item through [`gotthard_core::item::open_item_with_ref`] with explicit membership intervals.
    pub fn read_item_with_membership(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
    ) -> Result<Vec<u8>, CoreError> {
        self.read_item_with_evidence(s, expected, membership, &RetiredReadProofs::new())
    }

    pub fn read_item_with_evidence(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<Vec<u8>, CoreError> {
        if expected.format != ItemFormat::SingleShot {
            return Err(CoreError::ItemOpenFailed);
        }
        let raw = s
            .get_blob(&item_blob_key(expected.space, expected.item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        self.open_decoded_item_with_membership(s, &sealed, expected, membership, evidence)
    }

    pub fn space_membership(&self, space: SpaceId) -> Vec<SpaceMembershipInterval> {
        self.historical_membership
            .iter()
            .filter(|m| m.space == space)
            .copied()
            .collect()
    }

    fn open_decoded_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        sealed: &SealedItem,
        expected: &TrustedItemRef,
    ) -> Result<Vec<u8>, CoreError> {
        let mut membership = self.space_membership(expected.space);
        if let Some(space) = self.spaces.get(&expected.space) {
            membership.extend(space.membership_at_current_epoch()?);
        } else if !self
            .personal_archive_epochs
            .contains(&(expected.space, expected.epoch))
        {
            return Err(CoreError::NotInRoster);
        }
        self.open_decoded_item_with_membership(
            s,
            sealed,
            expected,
            &membership,
            &RetiredReadProofs::new(),
        )
    }

    fn open_decoded_item_with_membership(
        &mut self,
        s: &mut dyn DeliveryServer,
        sealed: &SealedItem,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<Vec<u8>, CoreError> {
        if expected.format != ItemFormat::SingleShot {
            return Err(CoreError::ItemOpenFailed);
        }
        gotthard_core::check_version(sealed.header.version_tag)?;
        let suite = openmls::prelude::Ciphersuite::try_from(sealed.header.suite)
            .map_err(|_| CoreError::UnsupportedSuite)?;
        gotthard_core::check_suite(suite)?;
        if sealed.header.space != expected.space
            || sealed.header.epoch != expected.epoch
            || sealed.header.item != expected.item
            || sealed.header.item_version != expected.item_version
            || sealed.header.content_type != expected.content_type
        {
            return Err(CoreError::ItemOpenFailed);
        }
        let mut events = VecSink::default();
        let content_authority = self.account.content_read_authority(self.spaces.values())?;
        let mut tracked = self.account.lineage_sink(&mut events);
        let mut lookup = Directory::new(s, &self.p, self.device.id, self.now);
        lookup.own = Some((self.device.account, self.account.roster()));
        let verified = sealed.verify_author(
            &mut SpaceAuthorDirectory {
                rosters: &mut lookup.with_proofs(&self.removal_proofs),
                membership,
            }
            .for_content(content_authority)
            .with_retired_objects(evidence),
            self.now,
            self.p.crypto(),
            &mut tracked,
        );
        self.last_security_events.extend(events.0);
        verified?;
        // A covered account archive permits a historical read even when the
        // device has not joined the live space. It grants no MLS membership.
        let archived = self.prepare_read_history(s, expected, membership, evidence)?;
        let mut searched = false;
        let (plaintext, receipt) = loop {
            let history = self
                .spaces
                .get(&expected.space)
                .map_or(&archived, Space::history);
            let mut sink = VecSink::default();
            let content_authority = self.account.content_read_authority(self.spaces.values())?;
            let mut tracked = self.account.lineage_sink(&mut sink);
            let mut dir = Directory::new(s, &self.p, self.device.id, self.now);
            dir.own = Some((self.device.account, self.account.roster()));
            let mut proofs = dir.with_proofs(&self.removal_proofs);
            let mut author_dir = SpaceAuthorDirectory {
                rosters: &mut proofs,
                membership,
            }
            .for_content(content_authority)
            .with_retired_objects(evidence);
            let opened = open_item_with_receipt(
                sealed,
                expected,
                history,
                &mut author_dir,
                self.now,
                self.p.crypto(),
                &mut tracked,
            );
            if !sink.0.is_empty() {
                self.last_security_events.extend(sink.0);
            }
            // An archive key can be false. Look for another one, then try once more.
            if !searched
                && matches!(opened, Err(CoreError::ItemOpenFailed))
                && self.walk_from_own_key(
                    s,
                    expected.space,
                    expected.epoch,
                    membership,
                    evidence,
                )?
            {
                searched = true;
                continue;
            }
            if matches!(opened, Err(CoreError::ItemOpenFailed)) {
                self.report_closed(expected, &archived);
            }
            break opened?;
        };
        self.account.record_accepted(receipt, self.p.crypto())?;
        Ok(plaintext.to_vec())
    }

    fn prepare_read_history(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<HistoryChain, CoreError> {
        let mut archived = HistoryChain::new();
        if self.spaces.contains_key(&expected.space) {
            self.fetch_item_history(s, expected.space, expected.epoch, membership, evidence)?;
        } else {
            if !self
                .personal_archive_epochs
                .contains(&(expected.space, expected.epoch))
            {
                return Err(CoreError::NotInRoster);
            }
            let keys = self
                .archived_space_keys
                .get(&expected.space)
                .map_or(&[][..], |keys| {
                    keys.candidates(expected.space, expected.epoch)
                });
            if keys.is_empty() {
                return Err(CoreError::NotInRoster);
            }
            archived.extend(keys.iter().cloned());
        }
        Ok(archived)
    }

    /// Seal `pt` as a chunked object under the space's current history key and store it at `chunked/<space>/<item>`.
    pub fn post_chunked_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        ct: ContentType,
        pt: &[u8],
    ) -> Result<TrustedItemRef, CoreError> {
        let sp = self.spaces.get(&space).ok_or(CoreError::NotInRoster)?;
        let key = sp.current_history_key().ok_or(CoreError::ItemOpenFailed)?;
        let item = ItemId::random(self.p.rand())?;
        let mut wire = Vec::new();
        let mut sink = VecSink::default();
        self.account
            .roster()
            .effective_with_events(self.now, self.p.crypto(), &mut sink);
        self.last_security_events.extend(sink.0);
        let sealed =
            self.account
                .seal_chunks(key, item, 1, ct, pt.len() as u64, pt, &mut wire, &self.p)?;
        let desc = sealed.commitment.descriptor;
        let side = format!("chunked-auth/{}", hex(&desc.header.object_id.0));
        let signature = sealed
            .author
            .tls_serialize_detached()
            .map_err(|_| CoreError::Codec)?;
        s.put_blob(format!("{side}/author").into_bytes(), signature);
        for (index, page) in sealed.leaves.pages().enumerate() {
            s.put_blob(format!("{side}/leaves/{index}").into_bytes(), page.to_vec());
        }
        s.put_blob(chunked_blob_key(space, item), wire);
        self.flush_index_archives(s)?;
        Ok(desc.trusted_ref(ct))
    }

    /// Fetch `chunked/<space>/<item>`, validate the fixed descriptor against `expected`,
    /// unwrap earlier history keys if needed, and open the chunked object. Supply
    /// authenticated membership evidence from the object epoch independently of the blob.
    pub fn read_chunked_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
    ) -> Result<Vec<u8>, CoreError> {
        self.read_chunked_with_evidence(s, expected, membership, &RetiredReadProofs::new())
    }

    pub fn read_chunked_with_evidence(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
        membership: &[SpaceMembershipInterval],
        evidence: &RetiredReadProofs,
    ) -> Result<Vec<u8>, CoreError> {
        if !matches!(expected.format, ItemFormat::Chunked { .. }) {
            return Err(CoreError::ItemOpenFailed);
        }
        let raw = s
            .get_blob(&chunked_blob_key(expected.space, expected.item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let desc_bytes = raw
            .get(..DESCRIPTOR_WIRE_LEN as usize)
            .ok_or(CoreError::ItemOpenFailed)?;
        let desc: ChunkDescriptor = decode_exact(desc_bytes)?;
        validate_descriptor(&desc, expected)?;
        let side = format!("chunked-auth/{}", hex(&desc.header.object_id.0));
        let sig: AuthorSig = decode_exact(
            &s.get_blob(format!("{side}/author").as_bytes())
                .ok_or(CoreError::ItemOpenFailed)?,
        )?;
        let page_count = (desc.header.total_chunks as usize)
            .div_ceil(gotthard_core::MAX_WIRE_MESSAGE_BYTES / 32);
        let pages = (0..page_count)
            .map(|index| {
                s.get_blob(format!("{side}/leaves/{index}").as_bytes())
                    .ok_or(CoreError::ItemOpenFailed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let leaves =
            ChunkLeaves::from_pages(desc.header.total_chunks, pages.iter().map(Vec::as_slice))?;
        let mut events = VecSink::default();
        let content_authority = self.account.content_read_authority(self.spaces.values())?;
        let mut tracked = self.account.lineage_sink(&mut events);
        let mut lookup = Directory::new(s, &self.p, self.device.id, self.now);
        lookup.own = Some((self.device.account, self.account.roster()));
        let verified = leaves.verify_author(
            &desc,
            &sig,
            &mut SpaceAuthorDirectory {
                rosters: &mut lookup.with_proofs(&self.removal_proofs),
                membership,
            }
            .for_content(content_authority)
            .with_retired_objects(evidence),
            self.now,
            self.p.crypto(),
            &mut tracked,
        );
        self.last_security_events.extend(events.0);
        let archived = match verified {
            Ok(_) => self.prepare_read_history(s, expected, membership, evidence)?,
            Err(CoreError::AuthorRemovedUnsealed) => HistoryChain::new(),
            Err(err) => return Err(err),
        };
        let mut out = Vec::new();
        let mut searched = false;
        let (_, receipt) = loop {
            let history = self
                .spaces
                .get(&expected.space)
                .map_or(&archived, Space::history);
            let mut sink = VecSink::default();
            let content_authority = self.account.content_read_authority(self.spaces.values())?;
            let mut tracked = self.account.lineage_sink(&mut sink);
            let mut dir = Directory::new(s, &self.p, self.device.id, self.now);
            dir.own = Some((self.device.account, self.account.roster()));
            out.clear();
            let opened = open_object_with_receipt(
                expected,
                &raw[..],
                &mut out,
                &leaves,
                &sig,
                &mut SpaceAuthorDirectory {
                    rosters: &mut dir.with_proofs(&self.removal_proofs),
                    membership,
                }
                .for_content(content_authority)
                .with_retired_objects(evidence),
                self.now,
                &mut tracked,
                history,
                self.p.crypto(),
            );
            self.last_security_events.extend(sink.0);
            // An archive key can be false. Look for another one, then try once more.
            if !searched
                && matches!(opened, Err(CoreError::ItemOpenFailed))
                && self.walk_from_own_key(
                    s,
                    expected.space,
                    expected.epoch,
                    membership,
                    evidence,
                )?
            {
                searched = true;
                continue;
            }
            if matches!(opened, Err(CoreError::ItemOpenFailed)) {
                self.report_closed(expected, &archived);
            }
            break opened?;
        };
        self.account.record_accepted(receipt, self.p.crypto())?;
        Ok(out)
    }

    /// Sync `other`'s effective roster devices into `id` (adding new devices and removing dropped ones).
    pub fn sync_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
        person: &mut RosterView,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        let effective = person.effective(now).clone();
        if effective.account != other {
            return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
        }
        let current_devices: std::collections::BTreeSet<DeviceId> = self
            .spaces
            .get(&id)
            .ok_or(CoreError::NotInRoster)?
            .member_devices()
            .into_iter()
            .collect();
        let mut added_devices = Vec::new();
        let mut kps = Vec::new();
        for entry in &effective.devices {
            if !current_devices.contains(&entry.device) {
                let raw = s
                    .claim_key_package(entry.device)
                    .ok_or(CoreError::AdmissionDenied(
                        AdmissionReason::IncompleteDeviceSet,
                    ))?;
                let kp = decode_exact::<KeyPackageIn>(&raw)?
                    .validate(self.p.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| CoreError::Codec)?;
                added_devices.push(entry.device);
                kps.push(kp);
            }
        }
        let maybe_commit = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.sync_person(
                &self.p,
                &self.device,
                self.account.author_ref().roster_version,
                person,
                kps,
                now,
            )?
        };
        if let Some(result) = maybe_commit {
            if let Some(wrap) = &result.history_wrap {
                self.account.record_published_wrap(wrap, self.p.crypto())?;
                let wrap_bytes = bytes(wrap)?;
                s.put_blob(
                    wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                    wrap_bytes,
                );
            }
            self.archive_observed_space(s, id)?;
            self.post_to(s, id, result.commit)?;
            if let Some(welcome) = result.welcome {
                for device in added_devices {
                    s.send_welcome(device, welcome.clone());
                }
            }
        }
        Ok(())
    }

    /// Recover `account` using only the printed `code`, observing the two-clock delay from
    /// `start` to `complete`, rejoining single-person spaces, and restoring archived history.
    pub fn recover(
        s: &mut dyn DeliveryServer,
        code: &RecoveryCode,
        account: AccountId,
        start: TimeSample,
        complete: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        Self::recover_with_old_code(s, code, None, account, start, complete)
    }

    /// As [`Self::recover`], for a person who also has the code that `code` replaced. `code`
    /// signs the recovery. `old` is used only if `code` doesn't open the stored copy, because no
    /// device has sealed one to it yet (spec/03 step 6).
    pub fn recover_with_old_code(
        s: &mut dyn DeliveryServer,
        code: &RecoveryCode,
        old: Option<&RecoveryCode>,
        account: AccountId,
        start: TimeSample,
        complete: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        let (mut client, new_code) = Self::recover_account(s, code, old, account, start, complete)?;
        let mut sink = VecSink::default();
        client.restore_released_history(s, complete, &mut sink)?;
        client.last_security_events.extend(sink.0);
        Ok((client, new_code))
    }

    /// Pause before publication so a test can keep the recovered device and retry
    /// with `sync` if the delivery server withholds the pre-loss index.
    pub fn recover_before_backfill(
        s: &mut dyn DeliveryServer,
        code: &RecoveryCode,
        account: AccountId,
        start: TimeSample,
        complete: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        Self::recover_account(s, code, None, account, start, complete)
    }

    fn recover_account(
        s: &mut dyn DeliveryServer,
        code: &RecoveryCode,
        old: Option<&RecoveryCode>,
        account: AccountId,
        start: TimeSample,
        complete: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        check_server_format(s)?;
        let p = provider()?;
        let device = Device::generate(&p, account)?;
        let initial_chain = {
            let lists = published_rosters(s, account);
            let vetoes = published_vetoes(s, account, device.id);
            RosterView::settled_chain_for_code(&lists, &vetoes, code, account, p.crypto())?
        };

        let (proposal, new_code) = start_recovery(&p, code, &initial_chain, &device, start)?;
        // R1 immediate tier: the printed code alone recovers the account GroupInfo (no history key).
        let raw_seal = s
            .get_blob(&recovery_seal_blob_key(account))
            .ok_or(CoreError::Codec)?;
        let seal: RecoverySeal = decode_exact(&raw_seal)?;
        let mut opener = code;
        let mut opened = open_immediate_seal(code, &seal, account, p.crypto());
        if let (Err(CoreError::RecoveryKeyMismatch), Some(old)) = (&opened, old) {
            opener = old;
            opened = open_immediate_seal(old, &seal, account, p.crypto());
        }
        let immediate = opened?;
        // Before anything is published on top of a list that isn't the newest one.
        if copy_names_unlisted_device(&immediate, &initial_chain)? {
            return Err(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster));
        }
        let acct_gi = immediate.group_info.clone();
        // The escrow request binds the share to this immediate tier and this recovery roster.
        let request = EscrowRequest::for_recovery(account, &immediate, &proposal, p.crypto())?;

        // Simulation: the server's own clock reads `start` when it first sees the proposal.
        s.set_server_time(ServerTime(start.wall_secs));
        s.publish_roster(account, bytes(&proposal)?)
            .map_err(roster_refused)?;
        let mut sink = VecSink::default();
        let mut view = observe_recovery(&initial_chain, proposal, start, p.crypto(), &mut sink)?;

        for msg in published_vetoes(s, account, device.id) {
            match view.apply_pending_veto(&msg, complete, p.crypto(), &mut sink) {
                Ok(()) => {}
                Err(err) if is_invalid_pending_veto_input(&err) => {}
                Err(err) => return Err(err),
            }
        }

        let updates = published_rosters(s, account);
        let (mut account_grp, commits) = complete_recovery(
            &p,
            &device,
            &mut view,
            &updates,
            &acct_gi,
            immediate.account_group,
            immediate.account_epoch,
            complete,
        )?;

        // R1 history tier: needs the code plus the escrow share, which the server releases only
        // after the recovery has been pending RECOVERY_DELAY_SECS by its own clock with no
        // cancel and no veto. The share is requested at the epoch recovery used, and the
        // history open is bound to the same (account_group, account_epoch) as the immediate tier.
        let raw_history = s
            .get_blob(&recovery_history_seal_blob_key(account))
            .ok_or(CoreError::Codec)?;
        let history_seal: RecoverySeal = decode_exact(&raw_history)?;
        account_grp.begin_escrow(request)?;
        s.set_server_time(ServerTime(complete.wall_secs));
        let raw_share = s
            .escrow_release(account, request.account_epoch, request.roster_hash)
            .ok_or(CoreError::RecoveryKeyMismatch)?;
        let share = <[u8; ESCROW_SHARE_LEN]>::try_from(raw_share.as_slice())
            .map_err(|_| CoreError::RecoveryKeyMismatch)?;
        account_grp.store_released_share(request.account_epoch, &share)?;
        // Client gate: the share is used only once this device's own view shows the recovery
        // roster as effective on both clocks; emits EscrowReleased.
        let released = account_grp.open_escrowed_index(
            opener,
            &history_seal,
            &immediate,
            complete,
            p.crypto(),
            &mut sink,
        )?;

        let h_acct_prev = released.history_key().clone();
        // Only walk old account wraps when an archive actually needs an older key.
        let entries = load_archives(s, account);
        let oldest_required = entries
            .iter()
            .map(|entry| entry.account_epoch)
            .min()
            .unwrap_or(h_acct_prev.epoch)
            .min(h_acct_prev.epoch);
        let acct_wraps = load_wraps(s, account_grp.id())?;
        let membership = [account_membership(
            account_grp.id(),
            account,
            account_grp.epoch(),
        )];
        let authority = account_grp.content_read_authority([])?;
        let mut tracked = account_grp.lineage_sink(&mut sink);
        let mut verification = WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: account_grp.roster(),
                membership: &membership,
            }
            .for_content(authority),
            now: complete,
            sink: &mut tracked,
        };
        let mut receipts = Vec::new();
        let mut recovered_acct = HistoryChain::new();
        recovered_acct.insert(h_acct_prev.clone());
        // Keep what was reached before a missing or bad wrap. Later looks continue there.
        if let Ok(mut walker) =
            HistoryWalker::new(h_acct_prev.clone(), &acct_wraps, oldest_required)
        {
            while let Ok(WalkStep::More) = walker.next_page_into_observing(
                &mut recovered_acct,
                p.crypto(),
                &mut verification,
                |receipt| receipts.push(receipt),
            ) {}
        }
        for receipt in receipts {
            account_grp.record_accepted(receipt, p.crypto())?;
        }
        let group = account_grp.id();
        account_grp.history_mut().extend(
            (oldest_required..=h_acct_prev.epoch)
                .flat_map(|epoch| recovered_acct.candidates(group, epoch))
                .cloned(),
        );
        // Open verified account archive entries; hold (fail closed, do not open or rejoin)
        // all others. Unsealed pre-loss entries from devices dropped by recovery wait for
        // their escrow-derived removal seals. Later looks try every closed entry again.
        let mut all_archives = Vec::new();
        let mut openable_entries = Vec::new();
        for entry in &entries {
            if let Ok(mut opened) = account_grp.open_all_archives(
                std::slice::from_ref(entry),
                complete,
                p.crypto(),
                &mut sink,
            ) {
                all_archives.append(&mut opened);
                openable_entries.push(entry.clone());
            }
        }
        let latest_spaces =
            account_grp.archives_to_rejoin(&openable_entries, complete, p.crypto(), &mut sink)?;

        let mut cursor = 0;
        for commit in commits {
            cursor = post_as(s, &device, account_grp.id(), commit)?;
        }

        // Publish signed wraps bridging the external join and lost-device removal commits.
        let mut first_wrap = None;
        for ep in h_acct_prev.epoch.saturating_add(1)..=account_grp.epoch() {
            if let (Some(older), Some(newer)) = (
                account_grp.history().get(account_grp.id(), ep - 1),
                account_grp.history().get(account_grp.id(), ep),
            ) {
                let w = wrap(older, newer, &p, device.signer(), account_grp.author_ref())?;
                account_grp.record_published_wrap(&w, p.crypto())?;
                if older.epoch == h_acct_prev.epoch {
                    first_wrap = Some(w.clone());
                }
                let wrap_bytes = bytes(&w)?;
                s.put_blob(
                    wrap_blob_key(account_grp.id(), ep, &wrap_bytes, p.crypto())?,
                    wrap_bytes,
                );
            }
        }

        let mut archived_by_space: BTreeMap<SpaceId, Vec<HistoryKey>> = BTreeMap::new();
        let mut archived_membership: Vec<(SpaceId, u64, BTreeSet<AccountId>)> = Vec::new();
        for (space_id, key, group_info) in all_archives {
            let accounts = group_info_accounts(&group_info, space_id, key.epoch)?;
            archived_membership.push((space_id, key.epoch, accounts));
            archived_by_space.entry(space_id).or_default().push(key);
        }

        let mut client = Self {
            p,
            device,
            account: account_grp,
            cursor,
            spaces: BTreeMap::new(),
            historical_membership: Vec::new(),
            removal_proofs: RemovalProofs::new(),
            recovery_index: None,
            recovery_checkpoint: None,
            first_wrap: None,
            archive_watch: None,
            recovery_backfill: None,
            code_copy_for: Vec::new(),
            company_copy_for: None,
            copies_for: None,
            copies_missing: None,
            backfill_omissions: BTreeMap::new(),
            personal_archive_epochs: BTreeSet::new(),
            index_cursor: Default::default(),
            full_walk: Default::default(),
            #[cfg(test)]
            full_walks: 0,
            archive_hold: Default::default(),
            archived_space_keys: BTreeMap::new(),
            deferred_welcomes: Vec::new(),
            sync_reports: SyncReports::default(),
            last_sync_error_events: Vec::new(),
            last_displaced_sync_error: None,
            group_errors: BTreeMap::new(),
            last_security_events: Vec::new(),
            already_took_effect: BTreeSet::new(),
            now: complete,
        };
        client.recovery_index = Some(released);
        client.recovery_checkpoint = Some(h_acct_prev);
        client.first_wrap = first_wrap;
        for (space_id, epoch, accounts) in archived_membership {
            client
                .historical_membership
                .extend(accounts.into_iter().map(|account| SpaceMembershipInterval {
                    space: space_id,
                    account,
                    first_epoch: epoch,
                    last_epoch: epoch,
                }));
        }

        for (space_id, latest_key, space_gi) in latest_spaces {
            let space_keys = archived_by_space.remove(&space_id).unwrap_or_default();
            if is_single_account_group_info(&space_gi, account)? {
                let mut dir = BTreeMap::new();
                dir.insert(account, client.account.roster().clone());
                let (mut space, ext_commit) = Space::rejoin_external_for_recovery(
                    &client.p,
                    &client.device,
                    &space_gi,
                    latest_key.space,
                    latest_key.epoch,
                    &mut dir,
                    complete,
                )?;
                if let Some(h_ext) = space.current_history_key() {
                    if latest_key.epoch.checked_add(1) == Some(h_ext.epoch) {
                        let w = wrap(
                            &latest_key,
                            h_ext,
                            &client.p,
                            client.device.signer(),
                            client.account.author_ref(),
                        )?;
                        client
                            .account
                            .record_published_wrap(&w, client.p.crypto())?;
                        let wrap_bytes = bytes(&w)?;
                        s.put_blob(
                            wrap_blob_key(space_id, h_ext.epoch, &wrap_bytes, client.p.crypto())?,
                            wrap_bytes,
                        );
                    }
                }
                space.history_mut().insert(latest_key.clone());
                space.history_mut().extend(space_keys);
                let wraps = load_wraps(s, space_id)?;
                // Independently opened account archives already provide keys for observed epochs.
                // Only missing epochs need additional wrap verification.
                if (0..latest_key.epoch).any(|epoch| space.history().get(space_id, epoch).is_none())
                {
                    let membership = space.membership_at_current_epoch()?;
                    let mut receipts = Vec::new();
                    let authority = client.account.content_read_authority(
                        client.spaces.values().chain(std::iter::once(&space)),
                    )?;
                    let mut tracked = client.account.lineage_sink(&mut sink);
                    unwrap_space_history(
                        &mut space,
                        &wraps,
                        latest_key.epoch,
                        0,
                        client.p.crypto(),
                        &mut WrapVerification {
                            authors: SpaceAuthorDirectory {
                                rosters: client.account.roster(),
                                membership: &membership,
                            }
                            .for_content(authority),
                            now: complete,
                            sink: &mut tracked,
                        },
                        &mut receipts,
                    )?;
                    for receipt in receipts {
                        client.account.record_accepted(receipt, client.p.crypto())?;
                    }
                }
                client.post_to(s, space_id, ext_commit)?;

                // Immediately remove dropped/lost leaves from the single-person space.
                let mut own_view = client.account.roster().clone();
                if let Some(rm) = space.sync_person(
                    &client.p,
                    &client.device,
                    client.account.author_ref().roster_version,
                    &mut own_view,
                    vec![],
                    complete,
                )? {
                    if let Some(wrap) = &rm.history_wrap {
                        client
                            .account
                            .record_published_wrap(wrap, client.p.crypto())?;
                        let wrap_bytes = bytes(wrap)?;
                        s.put_blob(
                            wrap_blob_key(space_id, wrap.to_epoch, &wrap_bytes, client.p.crypto())?,
                            wrap_bytes,
                        );
                    }
                    client.post_to(s, space_id, rm.commit)?;
                }
                client.write_archive(s, &space)?;
                record_membership(&mut client.historical_membership, &space)?;
                client.spaces.insert(space_id, space);
            } else {
                // Shared space: wait for another member's sync_person; retain archived keys across Deny breaks.
                let mut retained = space_keys;
                retained.push(latest_key);
                let keys = client.archived_space_keys.entry(space_id).or_default();
                for key in retained {
                    keys.insert_archived(key, &mut sink);
                }
            }
        }

        s.publish_key_package(
            client.device.id,
            bytes(&client.device.key_package(&client.p)?)?,
        );
        // Rotation: the new code's seals replace the old ones, so ask the server to delete the
        // shares for every older seal (honest-server behaviour).
        let sealed_epoch = client.publish_account_recovery_state(s)?;
        s.escrow_delete_before(account, sealed_epoch);
        client.last_security_events = sink.0;
        Ok((client, new_code))
    }
}

fn group_info_accounts(
    group_info: &[u8],
    space: SpaceId,
    epoch: u64,
) -> Result<BTreeSet<AccountId>, CoreError> {
    let msg: MlsMessageIn = decode_exact(group_info)?;
    let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else {
        return Err(CoreError::Codec);
    };
    if gi.group_id().as_slice() != space.0 || gi.epoch().as_u64() != epoch {
        return Err(CoreError::Codec);
    }
    let mut accounts = BTreeSet::new();
    let tree_ext = gi.extensions().ratchet_tree().ok_or(CoreError::Codec)?;
    for leaf in tree_ext.ratchet_tree().leaves() {
        let (account, _) = identity_of(leaf.credential())?;
        accounts.insert(account);
    }
    Ok(accounts)
}

/// The published log without the entries that don't decode.
fn published_rosters(s: &mut dyn DeliveryServer, account: AccountId) -> Vec<SignedRoster> {
    let log = s.rosters(account);
    log.iter().filter_map(|r| decode_exact(r).ok()).collect()
}

/// The veto channel without the entries that don't decode.
fn published_vetoes(
    s: &mut dyn DeliveryServer,
    account: AccountId,
    recipient: DeviceId,
) -> Vec<PendingVetoMessage> {
    let prefix = format!("pending-veto/{}/", hex(&account.0));
    let keys = s.list_blobs_for(prefix.as_bytes(), recipient);
    keys.iter()
        .filter_map(|key| decode_exact(&s.get_blob_for(key, recipient)?).ok())
        .collect()
}

/// Reconstruct the hash-linked chain ending at the latest entry when an append-only
/// roster log contains both a vetoed proposal and a later successor at the same version.
/// Bounds total entries and walked history edges before indexing, indexes candidate
/// parents once, and moves winning entries without cloning. Preserves linear
/// single-entry-per-version logs verbatim so tamper tests reach `Account::join` unmodified.
pub fn select_settled_chain(
    all: Vec<SignedRoster>,
    crypto: &impl OpenMlsCrypto,
) -> Result<Vec<SignedRoster>, CoreError> {
    if all.is_empty() {
        return Ok(all);
    }
    if all.len() > gotthard_core::MAX_WRAP_SLICE_PER_CALL {
        return Err(CoreError::LimitExceeded {
            what: "history edges",
        });
    }
    let linear = all
        .iter()
        .enumerate()
        .all(|(i, r)| r.roster.version == i as u64);
    if linear {
        if all.len().saturating_sub(1) > gotthard_core::MAX_HISTORY_WALK {
            return Err(CoreError::LimitExceeded {
                what: "history edges",
            });
        }
        return Ok(all);
    }
    let tip_idx = all.len() - 1;
    let tip_version = all[tip_idx].roster.version;
    if tip_version > gotthard_core::MAX_HISTORY_WALK as u64 {
        return Err(CoreError::LimitExceeded {
            what: "history edges",
        });
    }
    // Index candidate parents once in O(n log n) with no SignedRoster cloning.
    let mut index: BTreeMap<(u64, [u8; 32]), usize> = BTreeMap::new();
    for (idx, entry) in all.iter().enumerate() {
        if entry.roster.version >= tip_version {
            continue;
        }
        if let Ok(hash) = entry.hash(crypto) {
            index.entry((entry.roster.version, hash)).or_insert(idx);
        }
    }
    let mut indices = Vec::with_capacity(usize::try_from(tip_version).unwrap_or(0) + 1);
    let mut cur_idx = tip_idx;
    indices.push(cur_idx);
    while all[cur_idx].roster.version > 0 {
        if indices.len() > gotthard_core::MAX_HISTORY_WALK {
            return Err(CoreError::LimitExceeded {
                what: "history edges",
            });
        }
        let parent_version = all[cur_idx].roster.version - 1;
        let parent_prev = all[cur_idx].roster.prev;
        let Some(&parent_idx) = index.get(&(parent_version, parent_prev)) else {
            if all.len().saturating_sub(1) > gotthard_core::MAX_HISTORY_WALK {
                return Err(CoreError::LimitExceeded {
                    what: "history edges",
                });
            }
            return Ok(all);
        };
        cur_idx = parent_idx;
        indices.push(cur_idx);
    }
    indices.reverse();
    let mut slots: Vec<Option<SignedRoster>> = all.into_iter().map(Some).collect();
    let mut chain = Vec::with_capacity(indices.len());
    for idx in indices {
        if let Some(item) = slots[idx].take() {
            chain.push(item);
        }
    }
    Ok(chain)
}

// Honest fixture only. Cold replay fails closed on delayed transitions.
// A production directory needs authenticated roots and persisted local timers.
fn load_roster(
    s: &mut dyn DeliveryServer,
    p: &Provider,
    id: AccountId,
    recipient: DeviceId,
    now: TimeSample,
) -> Result<RosterView, CoreError> {
    let chain = s
        .rosters_for(id, recipient)
        .iter()
        .map(|r| decode_exact(r))
        .collect::<Result<Vec<SignedRoster>, _>>()?;
    let mut view = RosterView::from_chain(&chain, now, p.crypto())?;
    if view.effective(now).account != id {
        return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
    }
    Ok(view)
}

struct Directory<'a> {
    server: &'a mut dyn DeliveryServer,
    p: &'a Provider,
    recipient: DeviceId,
    now: TimeSample,
    views: BTreeMap<AccountId, RosterView>,
    own: Option<(AccountId, &'a mut RosterView)>,
}
impl<'a> Directory<'a> {
    fn new(
        server: &'a mut dyn DeliveryServer,
        p: &'a Provider,
        recipient: DeviceId,
        now: TimeSample,
    ) -> Self {
        Self {
            server,
            recipient,
            p,
            now,
            views: BTreeMap::new(),
            own: None,
        }
    }
}
impl RosterDirectory for Directory<'_> {
    fn view(&mut self, id: &AccountId) -> Option<&mut RosterView> {
        if let Some((_, view)) = self.own.as_mut().filter(|(account, _)| account == id) {
            return Some(view);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = self.views.entry(*id) {
            slot.insert(load_roster(self.server, self.p, *id, self.recipient, self.now).ok()?);
        }
        self.views.get_mut(id)
    }
}

impl AuthorDirectory for Directory<'_> {
    fn fetch_removal_proof(
        &mut self,
        author: &gotthard_core::authorship::VerifiedAuthor,
        seal: &gotthard_core::authorship::RemovalSealRef,
    ) -> Option<gotthard_core::frontier::AccumulatorProof> {
        crate::server::fetch_removal_proof(
            self.server,
            self.recipient,
            author,
            seal,
            self.p.crypto(),
        )
    }

    fn fetch_removal_evidence(
        &mut self,
        author: &gotthard_core::authorship::VerifiedAuthor,
        seal: &gotthard_core::authorship::RemovalSealRef,
    ) -> gotthard_core::authorship::RemovalEvidence {
        crate::server::removal_evidence(self.server, self.recipient, author, seal, self.p.crypto())
    }

    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> AuthorStatus {
        self.view(&account).map_or(AuthorStatus::Unknown, |view| {
            view.status(account, device, version, now, crypto, sink)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sample, HonestServer};

    #[test]
    fn group_info_without_ratchet_tree_returns_codec() {
        use openmls::prelude::{GroupId, MlsGroup};
        let mut server = HonestServer::default();
        let (mut client, _) = TestClient::first_device(&mut server, sample(1));
        let space = client.create_space(&mut server, SpaceRule::default());
        let group = MlsGroup::load(client.p.storage(), &GroupId::from_slice(&space.0))
            .unwrap()
            .unwrap();
        let export = |tree| {
            bytes(
                &group
                    .export_group_info(client.p.crypto(), client.device.signer(), tree)
                    .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(
            group_info_accounts(&export(true), space, 0).unwrap(),
            BTreeSet::from([client.device.account])
        );
        assert_eq!(
            group_info_accounts(&export(true), space, 1),
            Err(CoreError::Codec)
        );
        assert_eq!(
            group_info_accounts(&export(true), SpaceId([9; 32]), 0),
            Err(CoreError::Codec)
        );
        let bare = export(false);
        assert_eq!(group_info_accounts(&bare, space, 0), Err(CoreError::Codec));
        assert_eq!(
            Space::rejoin_external(
                &client.p,
                &client.device,
                &bare,
                &mut BTreeMap::new(),
                sample(2)
            )
            .err(),
            Some(CoreError::Codec)
        );
    }

    #[test]
    fn backfill_exposes_the_omitted_device_while_publishing_the_other_list() {
        use gotthard_core::roster::{RemovalSeal, RosterEntry, SignerKind, RECOVERY_DELAY_SECS};
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        let mut other = old.add_own_device(&mut s, sample(20));
        other.checkpoint_history(&mut s, sample(21)).unwrap();
        old.sync(&mut s, sample(22)).unwrap();
        let account = old.device.account;
        let done = sample(50000 + RECOVERY_DELAY_SECS);
        let (mut client, _) =
            TestClient::recover_before_backfill(&mut s, &code, account, sample(50000), done)
                .unwrap();
        let tip = client.account.roster().history().last().unwrap();
        let mut next = tip.roster.clone();
        next.prev = tip.hash(client.p.crypto()).unwrap();
        next.version += 1;
        next.removals.clear();
        let lost = RosterEntry {
            device: old.device.id,
            signature_key: old.device.public_key().to_vec(),
            added_at: done.wall_secs,
        };
        let mut returning = next.clone();
        returning.devices.push(lost.clone());
        let returning = returning
            .sign(client.device.signer(), SignerKind::Device)
            .unwrap();
        assert_eq!(
            client.receive_roster(&mut s, returning, done),
            Err(CoreError::DeviceIdReused)
        );
        // A list for the lost device that took effect earlier is not published again.
        next.removals =
            vec![RemovalSeal::from_index(&lost, &Default::default(), client.p.crypto()).unwrap()];
        let sealed = next
            .sign(client.device.signer(), SignerKind::Device)
            .unwrap();
        assert!(matches!(
            client.receive_roster(&mut s, sealed, done),
            Ok(RosterChange::PendingRecovery { .. })
        ));
        client
            .sync(&mut s, sample(done.wall_secs + RECOVERY_DELAY_SECS))
            .unwrap();
        assert_eq!(
            client.backfill_omissions,
            BTreeMap::from([(old.device.id, BackfillOmission::AlreadySealed)])
        );
        let (pending, _) = client.account.roster().pending().unwrap();
        assert_eq!(pending.roster.removals.len(), 1);
        assert_eq!(pending.roster.removals[0].device, other.device.id);
    }

    /// The laptop signs the removal, and the watch commits the matching MLS Remove.
    fn remove_fully(
        s: &mut HonestServer,
        laptop: &mut TestClient,
        watch: &TestClient,
        target: &Device,
        now: TimeSample,
    ) {
        use openmls::prelude::{GroupId, MlsGroup};
        laptop.revoke_device(s, target.id, now).unwrap();
        let id = laptop.account.id();
        let mut group = MlsGroup::load(watch.p.storage(), &GroupId::from_slice(&id.0))
            .unwrap()
            .unwrap();
        let leaf = group
            .members()
            .find(|m| m.signature_key == target.public_key())
            .unwrap()
            .index;
        let (remove, _, _) = group
            .remove_members(&watch.p, watch.device.signer(), &[leaf])
            .unwrap();
        group.merge_pending_commit(&watch.p).unwrap();
        s.post(id.0, bytes(&remove).unwrap());
        laptop.sync(s, now).unwrap();
        let key = target.public_key();
        assert!(!laptop.account.roster().contains_key(key, now));
    }

    struct ReusedIds {
        laptop: TestClient,
        watch: TestClient,
        phone: TestClient,
        code: RecoveryCode,
        now: TimeSample,
        lists: [SignedRoster; 2],
    }

    /// The laptop removed a tablet; the hostile phone is still listed. The phone signs two lists
    /// that reuse a device ID: one lists the tablet again, one gives the laptop another key.
    fn lists_that_reuse_an_id(s: &mut HonestServer) -> ReusedIds {
        use gotthard_core::roster::{RosterEntry, SignerKind, NEW_DEVICE_COOL_OFF_SECS};
        let (mut laptop, code) = TestClient::first_device(s, sample(10));
        let phone = laptop.add_own_device(s, sample(20));
        let tablet = laptop.add_own_device(s, sample(30));
        let watch = laptop.add_own_device(s, sample(40));
        let now = sample(100 + 2 * NEW_DEVICE_COOL_OFF_SECS);
        s.set_server_time(ServerTime(now.wall_secs));
        remove_fully(s, &mut laptop, &watch, &tablet.device, now);

        let tip = laptop.account.roster().history().last().unwrap();
        let mut next = tip.roster.clone();
        next.version += 1;
        next.prev = tip.hash(laptop.p.crypto()).unwrap();
        next.removals.clear();
        // Both are sensitive, so that they also fit into a veto message.
        next.recovery_seal_key[0] ^= 1;
        let mut returned = next.clone();
        returned.devices.push(RosterEntry {
            device: tablet.device.id,
            signature_key: tablet.device.public_key().to_vec(),
            added_at: now.wall_secs,
        });
        let mut swapped = next;
        let other = Device::generate(&laptop.p, laptop.device.account).unwrap();
        let entry = swapped
            .devices
            .iter_mut()
            .find(|d| d.device == laptop.device.id)
            .unwrap();
        entry.signature_key = other.public_key().to_vec();
        let lists =
            [returned, swapped].map(|r| r.sign(phone.device.signer(), SignerKind::Device).unwrap());
        for list in &lists {
            assert_eq!(
                laptop
                    .account
                    .roster()
                    .clone()
                    .apply(list.clone(), now, laptop.p.crypto()),
                Err(CoreError::DeviceIdReused)
            );
        }
        ReusedIds {
            laptop,
            watch,
            phone,
            code,
            now,
            lists,
        }
    }

    /// The laptop removes the phone, which then posts both lists as veto messages.
    fn posted_as_vetoes(s: &mut HonestServer) -> ReusedIds {
        use gotthard_core::roster::PendingVeto;
        let mut f = lists_that_reuse_an_id(s);
        remove_fully(s, &mut f.laptop, &f.watch, &f.phone.device, f.now);
        for proposal in f.lists.clone() {
            let hash = proposal.hash(f.phone.p.crypto()).unwrap();
            let veto = PendingVeto::sign(hash, &f.phone.device).unwrap();
            s.post_veto(&PendingVetoMessage { proposal, veto }).unwrap();
        }
        f
    }

    #[test]
    fn published_list_that_reuses_an_id_does_not_stop_sync() {
        for i in 0..2 {
            let mut s = HonestServer::default();
            let ReusedIds {
                mut laptop,
                watch,
                phone,
                now,
                lists,
                ..
            } = lists_that_reuse_an_id(&mut s);
            let before = laptop.account.roster().effective(now).clone();
            let (account, raw) = (laptop.device.account, bytes(&lists[i]).unwrap());
            let honest = s.publish_roster(account, raw.clone());
            assert_eq!(honest, Err(PublishRefusal::DoesNotVerify));
            s.publish_unverified_roster(account, raw).unwrap();
            for _ in 0..3 {
                laptop.sync(&mut s, now).unwrap();
            }
            assert_eq!(laptop.account.roster().effective(now), &before);
            assert!(laptop.account.roster().pending().is_none());
            // The laptop can still remove the phone.
            remove_fully(&mut s, &mut laptop, &watch, &phone.device, now);
        }
    }

    #[test]
    fn veto_message_that_reuses_an_id_does_not_stop_sync() {
        let mut s = HonestServer::default();
        let ReusedIds {
            mut laptop, now, ..
        } = posted_as_vetoes(&mut s);
        for _ in 0..3 {
            laptop.sync(&mut s, now).unwrap();
        }
        assert_eq!(laptop.account.roster().pending_vetoes().count(), 0);
        let tv = laptop.add_own_device(&mut s, now);
        assert!(laptop
            .account
            .roster()
            .contains_key(tv.device.public_key(), now));
    }

    #[test]
    fn veto_message_that_reuses_an_id_does_not_stop_recovery() {
        use gotthard_core::roster::RECOVERY_DELAY_SECS;
        let mut s = HonestServer::default();
        let ReusedIds {
            laptop,
            phone,
            code,
            now,
            ..
        } = posted_as_vetoes(&mut s);
        let done = sample(now.wall_secs + RECOVERY_DELAY_SECS);
        let (mut client, _) =
            TestClient::recover(&mut s, &code, laptop.device.account, now, done).unwrap();
        let key = client.device.public_key().to_vec();
        assert!(client.account.roster().contains_key(&key, done));
        let key = phone.device.public_key();
        assert!(!client.account.roster().contains_key(key, done));
    }

    #[test]
    fn sync_does_not_publish_our_pending_backfill_twice() {
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        old.checkpoint_history(&mut s, sample(11)).unwrap();
        let account = old.device.account;
        let done = sample(50000 + gotthard_core::roster::RECOVERY_DELAY_SECS);
        let (mut client, _) =
            TestClient::recover(&mut s, &code, account, sample(50000), done).unwrap();
        let published = s.rosters(account);
        assert!(client.account.roster().pending().is_some());
        client.sync(&mut s, done).unwrap();
        assert_eq!(s.rosters(account).len(), published.len());
    }

    #[test]
    fn backfill_release_survives_until_effective() {
        use gotthard_core::roster::RECOVERY_DELAY_SECS;
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        old.checkpoint_history(&mut s, sample(11)).unwrap();
        let done = sample(50000 + RECOVERY_DELAY_SECS);
        let (mut client, _) =
            TestClient::recover(&mut s, &code, old.device.account, sample(50000), done).unwrap();
        let proposal = client.recovery_backfill.unwrap();
        assert!(client.recovery_index.is_some());
        client.sync(&mut s, done).unwrap();
        assert_eq!(client.recovery_backfill, Some(proposal));
        assert!(client.recovery_index.is_some());
        client
            .sync(&mut s, sample(done.wall_secs + RECOVERY_DELAY_SECS))
            .unwrap();
        assert!(client.recovery_index.is_none());
    }

    #[test]
    fn deferred_error_precedes_cancelled_backfill_and_release_stays_available() {
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        old.checkpoint_history(&mut s, sample(11)).unwrap();
        let done = sample(50000 + gotthard_core::roster::RECOVERY_DELAY_SECS);
        let (mut client, _) =
            TestClient::recover(&mut s, &code, old.device.account, sample(50000), done).unwrap();
        let mut sink = VecSink::default();
        client
            .account
            .roster()
            .deny_pending(
                client.recovery_backfill.unwrap(),
                client.device.signer(),
                done,
                client.p.crypto(),
                &mut sink,
            )
            .unwrap();
        assert_eq!(
            client.finish_retries(&mut s, done, &mut sink, Some(CoreError::Codec)),
            Err(CoreError::Codec)
        );
        assert_eq!(
            client.finish_retries(&mut s, done, &mut sink, None),
            Err(CoreError::PendingVetoed)
        );
        assert!(client.recovery_index.is_some());
    }

    /// Another account's group that claims to replace `old`, with `to` invited.
    fn claim_on(
        old: SpaceId,
        id: SpaceId,
        by: &mut TestClient,
        to: &TestClient,
        s: &mut HonestServer,
    ) -> Vec<u8> {
        use gotthard_core::history::bridge::{Lineage, LineageFields};
        use openmls::prelude::{
            Extension, ExtensionType, GroupId, MlsGroup, MlsGroupCreateConfig,
            RequiredCapabilitiesExtension, UnknownExtension,
        };
        let donor = by.create_space(s, SpaceRule::default());
        let donor = MlsGroup::load(by.p.storage(), &GroupId::from_slice(&donor.0))
            .unwrap()
            .unwrap();
        let claim = Lineage {
            fields: LineageFields {
                old_space: old,
                old_last_epoch: 1,
                old_suite: u16::from(donor.ciphersuite()),
                old_protocol_version: gotthard_core::PROTOCOL_VERSION,
                old_epoch_authenticator: [1; 32],
                old_key_commitment: [2; 32],
                lineage_root: [3; 32],
                lineage_count: 0,
                held_root: [4; 32],
                author_table_hash: [5; 32],
            },
            prev_lineage: None,
        };
        let mut ext = donor.extensions().clone();
        let required = [0xf0a1, 0xf0a3].map(ExtensionType::Unknown);
        ext.add_or_replace(Extension::RequiredCapabilities(
            RequiredCapabilitiesExtension::new(&required, &[], &[]),
        ))
        .unwrap();
        let body = UnknownExtension(claim.encode().unwrap());
        ext.add_or_replace(Extension::Unknown(0xf0a3, body))
            .unwrap();
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(donor.ciphersuite())
            .capabilities(donor.own_leaf_node().unwrap().capabilities().clone())
            .use_ratchet_tree_extension(true)
            .with_group_context_extensions(ext)
            .build();
        let credential = openmls::prelude::CredentialWithKey {
            credential: donor.own_leaf_node().unwrap().credential().clone(),
            signature_key: donor.own_leaf_node().unwrap().signature_key().clone(),
        };
        let mut group = MlsGroup::new_with_group_id(
            &by.p,
            by.device.signer(),
            &config,
            GroupId::from_slice(&id.0),
            credential,
        )
        .unwrap();
        let raw = s.claim_key_package(to.device.id).unwrap();
        let kp = decode_exact::<KeyPackageIn>(&raw)
            .unwrap()
            .validate(by.p.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        let (_, welcome, _) = group.add_members(&by.p, by.device.signer(), &[kp]).unwrap();
        bytes(&welcome).unwrap()
    }

    #[test]
    fn a_claim_on_an_active_space_does_not_stop_the_sync() {
        use openmls::prelude::{GroupId, MlsGroup};
        let now = sample(1000);
        let mut s = HonestServer::default();
        let (mut a, _) = TestClient::first_device(&mut s, now);
        let (mut mallory, _) = TestClient::first_device(&mut s, now);
        let (mut friend, _) = TestClient::first_device(&mut s, now);
        let old = a.create_space(&mut s, SpaceRule::default());
        let target = SpaceId([42; 32]);
        let claim = claim_on(old, target, &mut mallory, &a, &mut s);
        s.send_welcome(a.device.id, claim.clone());
        s.send_welcome(a.device.id, claim);

        assert_eq!(a.sync(&mut s, now).unwrap(), ["InvitationDeferred"]);
        assert!(!a.spaces.contains_key(&target));
        // The refusal replaced the used KeyPackage, so a friend can still invite.
        let honest = friend.create_space(&mut s, SpaceRule::default());
        friend.add_person(&mut s, honest, a.device.account).unwrap();
        assert!(a.sync(&mut s, now).unwrap().is_empty());
        assert!(a.spaces.contains_key(&honest));
        assert_eq!(a.deferred_welcomes.len(), 1);

        // A broken invitation ends the sync as before, but keeps the waiting one.
        s.send_welcome(a.device.id, vec![0]);
        assert!(a.sync(&mut s, now).is_err());
        assert_eq!(a.deferred_welcomes.len(), 1);

        // It is accepted as soon as the old space is no longer active here.
        MlsGroup::load(a.p.storage(), &GroupId::from_slice(&old.0))
            .unwrap()
            .unwrap()
            .delete(a.p.storage())
            .unwrap();
        a.spaces.remove(&old);
        a.sync(&mut s, now).unwrap();
        assert!(a.spaces.contains_key(&target));
        assert!(a.deferred_welcomes.is_empty());
    }

    #[test]
    fn refused_invitations_are_bounded_and_final_ones_are_dropped() {
        let mut s = HonestServer::default();
        let (mut a, _) = TestClient::first_device(&mut s, sample(1000));
        let later = |i: usize| CoreError::PredecessorUpgradePending {
            space: SpaceId([(i / MAX_DEFERRED_PER_SPACE) as u8; 32]),
        };
        let never = CoreError::SuccessorForkDetected;
        let refused = Ok(Some("InvitationRefused"));
        assert_eq!(
            a.refused_invitation(&mut s, vec![99], never, false),
            refused
        );
        assert!(a.deferred_welcomes.is_empty());
        for i in 0..MAX_DEFERRED_WELCOMES as u8 {
            assert_eq!(
                a.refused_invitation(&mut s, vec![i], later(i.into()), false),
                Ok(Some("InvitationDeferred"))
            );
        }
        assert_eq!(
            a.refused_invitation(&mut s, vec![50], later(50), false),
            refused
        );
        assert_eq!(a.deferred_welcomes.len(), MAX_DEFERRED_WELCOMES);
        // Each refusal published one KeyPackage, next to the first one.
        let published = std::iter::from_fn(|| s.claim_key_package(a.device.id)).count();
        assert_eq!(published, MAX_DEFERRED_WELCOMES + 3);

        let other = CoreError::Codec;
        assert_eq!(
            a.refused_invitation(&mut s, vec![51], other.clone(), true),
            refused
        );
        assert_eq!(
            a.refused_invitation(&mut s, vec![51], other.clone(), false),
            Err(other)
        );
    }

    // Invitations that name one space must leave room for the other spaces.
    #[test]
    fn one_named_space_cannot_fill_the_retry_list() {
        let mut s = HonestServer::default();
        let (mut a, _) = TestClient::first_device(&mut s, sample(1000));
        let naming = |n| CoreError::PredecessorUpgradePending {
            space: SpaceId([n; 32]),
        };
        let deferred = Ok(Some("InvitationDeferred"));
        for i in 0..16 {
            let expected = if i < 4 {
                deferred.clone()
            } else {
                Ok(Some("InvitationRefused"))
            };
            assert_eq!(
                a.refused_invitation(&mut s, vec![i], naming(1), false),
                expected
            );
        }
        assert_eq!(
            a.refused_invitation(&mut s, vec![99], naming(2), false),
            deferred
        );
        // A retry that is still too early keeps its place.
        for (_, welcome) in std::mem::take(&mut a.deferred_welcomes) {
            let space = if welcome == [99] { 2 } else { 1 };
            assert_eq!(
                a.refused_invitation(&mut s, welcome, naming(space), true),
                Ok(None)
            );
        }
        assert_eq!(a.deferred_welcomes.len(), 5);
    }

    #[test]
    fn retry_exposes_work_error_displaced_by_an_owed_report() {
        let (mut client, _) = TestClient::first_device(&mut HonestServer::default(), sample(1000));
        client.sync_reports.defer(Report::Fork, 1);
        assert_eq!(
            client.finish_sync(Err(CoreError::Codec), true),
            Err(CoreError::RosterFork)
        );
        assert_eq!(client.last_displaced_sync_error, Some(CoreError::Codec));
        assert_eq!(client.finish_sync(Ok(()), false), Ok(()));
        assert_eq!(client.last_displaced_sync_error, None);
    }

    #[test]
    fn space_veto_is_reported_when_an_older_report_uses_the_return_slot() {
        let now = sample(1000);
        let mut server = HonestServer::default();
        let (mut a, _) = TestClient::first_device(&mut server, now);
        let id = a.create_space(&mut server, SpaceRule::default());
        let mut b = a.add_own_device(&mut server, now);
        let account = a.device.account;
        let mut view = a.account.roster().clone();
        a.sync_person(&mut server, id, account, &mut view, now)
            .unwrap();
        b.sync(&mut server, now).unwrap();

        let later = sample(1000 + gotthard_core::DEVICE_EXPIRY_SECS);
        let space = &a.spaces[&id];
        let stale = space.stale_devices(later);
        assert_eq!(stale.len(), 1);
        let proposal = space
            .propose_expiry(
                &a.p,
                &a.device,
                stale[0],
                &mut a.account,
                later,
                &mut VecSink::default(),
            )
            .unwrap();
        a.account
            .install_stored(&proposal, later, a.p.crypto(), &mut VecSink::default())
            .unwrap();
        let hash = proposal.hash(a.p.crypto()).unwrap();
        b.update_space(&mut server, id).unwrap();

        a.sync_reports.defer(Report::Fork, 1);
        assert_eq!(a.sync(&mut server, later), Err(CoreError::RosterFork));
        assert_eq!(a.last_sync_error_events, ["Other", "PendingVeto"]);
        assert_eq!(a.sync(&mut server, later), Err(CoreError::PendingVetoed));
        assert!(!a.sync_reports.remember(hash, Report::Vetoed));
        assert!(a.sync(&mut server, later).unwrap().is_empty());
    }
}
