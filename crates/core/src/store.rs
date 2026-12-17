//! Device-local sealed state. Persist atomically before committing the counter (spec/07).
pub(crate) mod evidence;
pub(crate) mod lineage;
use crate::authored_index::{decode_checkpoints, AuthoredIndex, Checkpoints};
pub use crate::authored_index::{AuthoredPageStore, LineagePageCheckpoint, PageCheckpoint};
use crate::{
    check_version,
    freshness::FreshnessSection,
    limits,
    roster::RosterView,
    wire::{bounded_length, decode_error},
    CoreError, DeviceId, SecurityEvent, SecurityEventSink, GOTTHARD_SUITE, MAX_DEVICES_PER_ACCOUNT,
    MAX_SNAPSHOT_BYTES, PROTOCOL_VERSION,
};
use crate::{maintenance::SavedActivity, SpaceId};
pub use lineage::HistoricalContext;
use lineage::{LineageTable, Own};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider, OpenMlsRand};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tls_codec::{Deserialize, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize};
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

const HEADER_LEN: usize = 2 + 2 + 16 + 8;
const DEK_LEN: usize = 16;

pub const MLS_STORAGE: u16 = 1;
pub const ROSTER_VIEW: u16 = 2;
pub const PENDING_REQUESTS: u16 = 3;
pub const FRESHNESS: u16 = 4;
pub const PENDING_VETO_STATE: u16 = 5;
/// Authored-object index peaks in canonical author order (spec/07).
pub const AUTHORED_INDEX: u16 = 6;
/// R1 escrow request and released share (spec/07 "Escrow", GOT-42 T9).
pub const ESCROW: u16 = 7;
/// Device-local retirement and migration bindings.
pub const LINEAGE_TABLE: u16 = 8;

/// One trusted device namespace. Wrap authenticated DEKs with a non-exportable
/// platform key dedicated to [crate::labels::STATE]. Both wrap and unwrap
/// must require that secret. Serialize writers and
/// make advancement atomic and durable. Never allow the counter to decrease.
pub trait KeyStore {
    /// Protected, append-only storage outside the snapshot size limit.
    fn authored_pages(&self) -> Option<&dyn AuthoredPageStore> {
        None
    }
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, CoreError>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError>;
    fn counter(&self) -> Result<u64, CoreError>;
    fn advance_counter(&self, to: u64) -> Result<(), CoreError>;
}

/// Exclusive access to one device's state store. Hold the per-device lock from
/// reading the predecessor through durable replacement and counter commit.
///
/// Two concurrent saves cannot borrow the same handle:
/// ```compile_fail
/// use gotthard_core::store::{DeviceSnapshot, KeyStore, StateStore};
/// use openmls_traits::OpenMlsProvider;
///
/// fn race<K: KeyStore + Sync, P: OpenMlsProvider + Sync>(
///     store: &mut StateStore<'_, K>, prev: &[u8], snapshot: &DeviceSnapshot, p: &P,
/// ) {
///     std::thread::scope(|scope| {
///         scope.spawn(|| store.seal(Some(prev), snapshot, p));
///         scope.spawn(|| store.seal(Some(prev), snapshot, p));
///     });
/// }
/// ```
pub struct StateStore<'k, K: KeyStore> {
    keystore: &'k K,
    device: DeviceId,
}

impl<'k, K: KeyStore> StateStore<'k, K> {
    /// Borrow the platform handle exclusively for this store's lifetime.
    pub fn new(keystore: &'k mut K, device: DeviceId) -> Self {
        Self { keystore, device }
    }

    /// Supply the currently persisted record, or `None` on first creation.
    /// Reopen the record on [CoreError::StatePendingCommit] before retrying.
    pub fn seal(
        &mut self,
        prev: Option<&[u8]>,
        snapshot: &DeviceSnapshot,
        provider: &impl OpenMlsProvider,
    ) -> Result<Vec<u8>, CoreError> {
        self.seal_with_inventory(prev, snapshot, provider, |_, _| {
            Err(CoreError::StateInventoryRequired)
        })
    }

    /// Validate groups imported from the exact section 1 export before sealing
    /// a generation containing migration state. Import into isolated storage.
    pub fn seal_with_inventory(
        &mut self,
        prev: Option<&[u8]>,
        snapshot: &DeviceSnapshot,
        provider: &impl OpenMlsProvider,
        load: impl FnOnce(&[u8], &[SpaceId]) -> Result<Vec<openmls::prelude::MlsGroup>, CoreError>,
    ) -> Result<Vec<u8>, CoreError> {
        seal_state(provider, snapshot, self.keystore, self.device, prev, load)
    }

    /// Advance the trusted counter after the successor is durable.
    pub fn commit(&mut self, counter: u64) -> Result<(), CoreError> {
        commit_sealed(self.keystore, counter)
    }

    /// Check one isolated import of the authenticated MLS export before advancing
    /// the counter. Return the account and spaces in the requested ID order.
    pub fn open_with_inventory(
        &mut self,
        bytes: &[u8],
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
        load: impl FnOnce(&[u8], &[SpaceId]) -> Result<Vec<openmls::prelude::MlsGroup>, CoreError>,
    ) -> Result<RestoredState, CoreError> {
        open_validated(bytes, self.keystore, self.device, crypto, sink, |state| {
            validate_inventory(state, load)
        })
    }

    /// Open an empty lineage section. Local evidence or retirement bindings require
    /// [Self::open_with_inventory] before a pending counter can advance.
    pub fn open(
        &mut self,
        bytes: &[u8],
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<RestoredState, CoreError> {
        open_state_with_events(bytes, self.keystore, self.device, crypto, sink)
    }
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct Header {
    version_tag: u16,
    suite: u16,
    device: DeviceId,
    counter: u64,
}

/// Borrow the ciphertext and wrapped key directly from the bounded input.
pub struct SealedState<'a> {
    header: Header,
    wrapped_dek: &'a [u8],
    nonce: [u8; 12],
    ct: &'a [u8],
}

impl<'a> SealedState<'a> {
    /// Parse for persistence bookkeeping only. The header is untrusted until open.
    pub fn from_bytes(mut bytes: &'a [u8], expected_device: DeviceId) -> Result<Self, CoreError> {
        bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        let header: Header = read(&mut bytes)?;
        check_version(header.version_tag)?;
        if header.suite != u16::from(GOTTHARD_SUITE) {
            return Err(CoreError::UnsupportedSuite);
        }
        if header.device != expected_device {
            return Err(CoreError::NotInRoster);
        }
        let wrapped_dek = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
        let nonce = read(&mut bytes)?;
        let ct = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
        if !bytes.is_empty()
            || wrapped_dek.is_empty()
            || ct.len() < GOTTHARD_SUITE.aead_algorithm().tag_size()
        {
            return Err(CoreError::Codec);
        }
        Ok(Self {
            header,
            wrapped_dek,
            nonce,
            ct,
        })
    }

    pub fn counter(&self) -> u64 {
        self.header.counter
    }

    /// Re-encode a parsed `SealedState` for canonical-encoding fuzz checks.
    #[cfg(fuzzing)]
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::new();
        put(&mut out, &self.header)?;
        put(&mut out, &tls_codec::VLByteSlice(self.wrapped_dek))?;
        put(&mut out, &self.nonce)?;
        put(&mut out, &tls_codec::VLByteSlice(self.ct))?;
        Ok(out)
    }
}

pub(crate) fn bound(n: usize, max: usize) -> Result<(), CoreError> {
    limits::check(n, max, "device state")
}
pub(crate) fn read<T: Deserialize>(bytes: &mut &[u8]) -> Result<T, CoreError> {
    T::tls_deserialize(bytes).map_err(decode_error)
}
pub(crate) fn put(out: &mut Vec<u8>, value: &impl Serialize) -> Result<(), CoreError> {
    bound(
        out.len().saturating_add(value.tls_serialized_len()),
        MAX_SNAPSHOT_BYTES,
    )?;
    value.tls_serialize(out).map_err(|_| CoreError::Codec)?;
    Ok(())
}
pub(crate) fn vector<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a [u8], CoreError> {
    let len = bounded_length(input, max).map_err(decode_error)?;
    let (body, rest) = input.split_at_checked(len).ok_or(CoreError::Codec)?;
    *input = rest;
    Ok(body)
}

/// Plaintext sections. Never log or persist these bytes outside the envelope.
pub struct DeviceSnapshot {
    pub(crate) opened: BTreeMap<SpaceId, u8>,
    pub(crate) ended: BTreeMap<Own, u64>,
    pub(crate) frozen: BTreeMap<Own, crate::migration::FrozenLineage>,
    pub(crate) index: Arc<AuthoredIndex>,
    pub sections: Vec<(u16, Vec<u8>)>,
}
impl Drop for DeviceSnapshot {
    fn drop(&mut self) {
        for (_, bytes) in &mut self.sections {
            bytes.zeroize();
        }
    }
}

pub struct RestoredState {
    pub(crate) floors: BTreeMap<Own, (u64, [u8; 32])>,
    pub(crate) frozen: BTreeMap<Own, crate::migration::FrozenLineage>,
    pub(crate) lineage: LineageTable,
    pub(crate) index: AuthoredIndex,
    pub(crate) peers: crate::authored_index::PeerRoots,
    pub(crate) device: DeviceId,
    pub mls: Zeroizing<Vec<u8>>,
    pub roster: RosterView,
    pub(crate) pending_requests: BTreeSet<[u8; 32]>,
    pub(crate) freshness: FreshnessSection,
    pub(crate) activity: BTreeMap<SpaceId, SavedActivity>,
    pub(crate) escrow: Option<crate::recovery::EscrowState>,
}

impl RestoredState {
    /// Only outstanding IDs can authorize a retry. Keep this set read-only
    /// until the account consumes the authenticated state.
    pub fn pending_requests(&self) -> &BTreeSet<[u8; 32]> {
        &self.pending_requests
    }
}

impl DeviceSnapshot {
    #[cfg(test)]
    pub(crate) fn holds_frozen(&self, id: SpaceId) -> bool {
        self.frozen.keys().any(|own| own.0 == id)
    }

    /// Import plaintext sections backed by an existing protected side store.
    pub fn from_sections(sections: Vec<(u16, Vec<u8>)>) -> Self {
        Self {
            sections,
            opened: BTreeMap::new(),
            ended: BTreeMap::new(),
            frozen: BTreeMap::new(),
            index: Arc::default(),
        }
    }

    /// Assemble a roster-only snapshot with all eight sections and a group-activity
    /// count of zero (spec/07).
    ///
    /// Because no account group activity record is encoded, [`crate::account::Account::from_restored`]
    /// and [`crate::account::Account::from_restored_with_spaces`] will reject snapshots built with
    /// this constructor. Callers restoring an [`crate::account::Account`] MUST capture snapshots via
    /// [`crate::account::Account::snapshot`] or [`crate::account::Account::snapshot_with_spaces`].
    pub fn new(
        mls: Vec<u8>,
        view: &RosterView,
        pending: &BTreeSet<[u8; 32]>,
        freshness: Vec<u8>,
    ) -> Result<Self, CoreError> {
        Self::with_activity(mls, view, pending, freshness, 0, |_| Ok(()), None)
    }

    pub(crate) fn with_activity(
        mls: Vec<u8>,
        view: &RosterView,
        pending: &BTreeSet<[u8; 32]>,
        freshness: Vec<u8>,
        groups: usize,
        encode_groups: impl FnOnce(&mut Vec<u8>) -> Result<(), CoreError>,
        escrow: Option<&crate::recovery::EscrowState>,
    ) -> Result<Self, CoreError> {
        let mut mls = Zeroizing::new(mls);
        bound(mls.len(), MAX_SNAPSHOT_BYTES)?;
        bound(pending.len(), MAX_DEVICES_PER_ACCOUNT)?;
        bound(freshness.len(), MAX_SNAPSHOT_BYTES)?;
        let mut result = Self {
            opened: BTreeMap::new(),
            ended: BTreeMap::new(),
            frozen: BTreeMap::new(),
            index: Arc::default(),
            sections: vec![(MLS_STORAGE, std::mem::take(&mut *mls))],
        };
        result.sections.push((ROSTER_VIEW, view.encode_state()?));
        let ids: Vec<_> = pending.iter().copied().collect();
        result.sections.push((
            PENDING_REQUESTS,
            ids.tls_serialize_detached().map_err(|_| CoreError::Codec)?,
        ));
        result.sections.push((FRESHNESS, freshness));
        let mut pending_vetoes = Zeroizing::new(Vec::new());
        view.encode_pending_vetoes(&mut pending_vetoes)?;
        put(
            &mut pending_vetoes,
            &u16::try_from(groups).map_err(|_| CoreError::LimitExceeded {
                what: "snapshot groups",
            })?,
        )?;
        encode_groups(&mut pending_vetoes)?;
        result
            .sections
            .push((PENDING_VETO_STATE, std::mem::take(&mut *pending_vetoes)));
        result
            .sections
            .push((AUTHORED_INDEX, 0u32.to_be_bytes().to_vec()));
        let mut escrow = crate::recovery::EscrowState::encode_section(escrow)?;
        result.sections.push((ESCROW, std::mem::take(&mut *escrow)));
        result.sections.push((LINEAGE_TABLE, vec![0]));
        Ok(result)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !self.sections.iter().map(|(id, _)| *id).eq([
            MLS_STORAGE,
            ROSTER_VIEW,
            PENDING_REQUESTS,
            FRESHNESS,
            PENDING_VETO_STATE,
            AUTHORED_INDEX,
            ESCROW,
            LINEAGE_TABLE,
        ]) {
            return Err(CoreError::Codec);
        }
        for (_, bytes) in &self.sections {
            bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        }
        let body: usize = self
            .sections
            .iter()
            .map(|(_, bytes)| 2 + tls_codec::VLByteSlice(bytes).tls_serialized_len())
            .sum();
        bound(body, MAX_SNAPSHOT_BYTES)?;
        let prefix = tls_codec::vlen::write_length(&mut std::io::sink(), body)
            .map_err(|_| CoreError::Codec)?;
        bound(body + prefix, MAX_SNAPSHOT_BYTES)?;
        let mut out = Zeroizing::new(Vec::with_capacity(body + prefix));
        tls_codec::vlen::write_length(&mut *out, body).map_err(|_| CoreError::Codec)?;
        for (id, bytes) in &self.sections {
            put(&mut out, id)?;
            put(&mut out, &tls_codec::VLByteSlice(bytes))?;
        }
        Ok(out)
    }
}

// Borrow the opaque storage while validating, so sealing large records does
// not require a second owned copy of the MLS database.
struct Sections<'a> {
    device: DeviceId,
    evidence: evidence::Evidence,
    lineage: LineageTable,
    index: Checkpoints,
    peers: crate::authored_index::PeerRoots,
    mls: &'a [u8],
    activity: BTreeMap<SpaceId, SavedActivity>,
    roster: RosterView,
    pending_requests: BTreeSet<[u8; 32]>,
    freshness: FreshnessSection,
    escrow: Option<crate::recovery::EscrowState>,
}

impl Sections<'_> {
    fn requires_inventory(&self) -> bool {
        self.lineage.needs_inventory()
            || self.evidence.has_frozen()
            || !self.evidence.live.is_empty()
    }

    fn check_group(
        &self,
        record: &crate::freshness::SavedGroup,
        group: &openmls::prelude::MlsGroup,
    ) -> Result<(), CoreError> {
        if (!group.is_active()
            && (record.id == self.freshness.account.id
                || self.lineage.successor(record.id).is_some()
                || !self
                    .evidence
                    .suspended_group((record.id, record.membership), group)))
            || group.group_id().as_slice() != record.id.0
            || group.epoch().as_u64() != record.epoch
        {
            return Err(CoreError::MigrationRejected);
        }
        let own = group
            .member_at(group.own_leaf_index())
            .ok_or(CoreError::NotInRoster)?;
        if crate::device::identity_of(&own.credential)?
            != (self.roster.tip().roster.account, self.device)
            || crate::account::restored_id(&own, &self.roster)? != self.device
        {
            return Err(CoreError::NotInRoster);
        }
        self.lineage.check_group(group)?;
        self.evidence.check_group(record.membership, group)?;
        self.activity
            .get(&record.id)
            .ok_or(CoreError::Codec)?
            .check(group)
    }
}

// The loader imports the authenticated platform export into isolated storage.
// Only real MLS groups reach these checks. Callers cannot supply suite/floor flags.
fn validate_inventory(
    state: &Sections<'_>,
    load: impl FnOnce(&[u8], &[SpaceId]) -> Result<Vec<openmls::prelude::MlsGroup>, CoreError>,
) -> Result<(), CoreError> {
    let records = std::iter::once(&state.freshness.account).chain(state.freshness.spaces.values());
    let ids = records.clone().map(|g| g.id).collect::<Vec<_>>();
    let groups = load(state.mls, &ids)?;
    if groups.len() != ids.len() {
        return Err(CoreError::Codec);
    }
    for (record, group) in records.zip(groups) {
        state.check_group(record, &group)?;
    }
    Ok(())
}

fn restore<'a>(
    mut bytes: &'a [u8],
    device: DeviceId,
    crypto: &impl OpenMlsCrypto,
) -> Result<Sections<'a>, CoreError> {
    bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
    let mut body = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
    if !bytes.is_empty() {
        return Err(CoreError::Codec);
    }
    let mut section = |expected: u16| {
        if read::<u16>(&mut body)? != expected {
            return Err(CoreError::Codec);
        }
        vector(&mut body, MAX_SNAPSHOT_BYTES)
    };
    let mls = section(MLS_STORAGE)?;
    let roster = section(ROSTER_VIEW)?;
    let mut requests = section(PENDING_REQUESTS)?;
    let freshness = FreshnessSection::decode(section(FRESHNESS)?)?;
    let mut roster = RosterView::decode_state(roster, crypto)?;
    roster.protect_restored_device(device)?;
    let mut activity = BTreeMap::new();
    let mut pending_vetoes = section(PENDING_VETO_STATE)?;
    roster.restore_pending_vetoes(&mut pending_vetoes, crypto)?;
    let groups = usize::from(read::<u16>(&mut pending_vetoes)?);
    if groups > 0 {
        if groups != 1 + freshness.spaces.len() {
            return Err(CoreError::Codec);
        }
        for expected in std::iter::once(&freshness.account.id).chain(freshness.spaces.keys()) {
            if read::<SpaceId>(&mut pending_vetoes)? != *expected {
                return Err(CoreError::Codec);
            }
            activity.insert(*expected, SavedActivity::decode(&mut pending_vetoes)?);
        }
    }
    if !pending_vetoes.is_empty() {
        return Err(CoreError::Codec);
    }
    let (index, peers) = decode_checkpoints(section(AUTHORED_INDEX)?)?;
    let escrow = crate::recovery::EscrowState::decode_section(
        section(ESCROW)?,
        roster.tip().roster.account,
    )?;
    let inventory = std::iter::once(freshness.account.id)
        .chain(freshness.spaces.keys().copied())
        .collect();
    let mut local = section(LINEAGE_TABLE)?;
    let mut lineage = LineageTable::decode(&mut local, &inventory)?;
    let evidence = evidence::Evidence::decode(&mut local, &freshness, device, &mut lineage)?;
    lineage.check_inventory(&freshness.spaces, freshness.account.id)?;
    let mut ids = vector(&mut requests, MAX_DEVICES_PER_ACCOUNT * 32)?;
    if !body.is_empty() || !requests.is_empty() || !ids.len().is_multiple_of(32) {
        return Err(CoreError::Codec);
    }
    let mut pending_requests = BTreeSet::new();
    let mut prev_id: Option<[u8; 32]> = None;
    while !ids.is_empty() {
        let id: [u8; 32] = read(&mut ids)?;
        if prev_id.is_some_and(|prev| id <= prev) || !pending_requests.insert(id) {
            return Err(CoreError::Codec);
        }
        prev_id = Some(id);
    }
    Ok(Sections {
        device,
        evidence,
        lineage,
        index,
        peers,
        activity,
        mls,
        roster,
        pending_requests,
        freshness,
        escrow,
    })
}

/// Decode snapshot sections and re-encode them for canonical-encoding fuzz checks.
#[cfg(any(test, fuzzing))]
pub fn fuzz_snapshot_sections_roundtrip(
    bytes: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Vec<u8>, CoreError> {
    // Plaintext seeds omit the envelope; use a fixed local device for its binding check.
    let sections = restore(bytes, DeviceId([0x55; 16]), crypto)?;
    let mut snapshot = DeviceSnapshot::with_activity(
        sections.mls.to_vec(),
        &sections.roster,
        &sections.pending_requests,
        sections.freshness.encode()?,
        sections.activity.len(),
        |out| {
            if let Some(account) = sections.activity.get(&sections.freshness.account.id) {
                account.encode(out, sections.freshness.account.id)?;
                for id in sections.freshness.spaces.keys() {
                    sections
                        .activity
                        .get(id)
                        .ok_or(CoreError::Codec)?
                        .encode(out, *id)?;
                }
            }
            Ok(())
        },
        sections.escrow.as_ref(),
    )?;
    snapshot.sections[5].1 =
        crate::authored_index::encode_checkpoints(&sections.index, &sections.peers)?;
    snapshot.sections[7].1 = sections.lineage.encode()?;
    sections
        .evidence
        .append(&sections.lineage, &mut snapshot.sections[7].1)?;
    Ok(snapshot.encode()?.to_vec())
}

fn failed<E>(_: E) -> CoreError {
    CoreError::Mls("device state operation failed")
}

pub(crate) fn seal_state(
    p: &impl OpenMlsProvider,
    snapshot: &DeviceSnapshot,
    keystore: &dyn KeyStore,
    device: DeviceId,
    prev: Option<&[u8]>,
    load: impl FnOnce(&[u8], &[SpaceId]) -> Result<Vec<openmls::prelude::MlsGroup>, CoreError>,
) -> Result<Vec<u8>, CoreError> {
    let (found, previous) = match prev {
        Some(bytes) => {
            let (counter, plaintext) = open_state(bytes, keystore, device, p.crypto())?;
            let sections = restore(&plaintext, device, p.crypto())?;
            (counter, Some((sections.lineage, sections.evidence)))
        }
        None => (0, None),
    };
    let expected = keystore.counter()?;
    if expected.checked_add(1) == Some(found) {
        return Err(CoreError::StatePendingCommit);
    }
    if found != expected {
        return Err(CoreError::StateRollback { found, expected });
    }
    let counter = expected.checked_add(1).ok_or_else(|| failed(()))?;
    let header = Header {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        device,
        counter,
    };
    let plaintext = snapshot.encode()?;
    // Public section construction must never let a bad record strand the counter.
    let sections = restore(&plaintext, device, p.crypto())?;
    let was_frozen = previous.as_ref().is_some_and(|(_, e)| e.has_frozen());
    if let Some((previous, evidence)) = previous {
        sections.lineage.continues(&previous)?;
        sections
            .evidence
            .continues(&evidence, &sections.freshness, &sections.lineage)?;
    }
    if sections.lineage.opened != snapshot.opened || sections.lineage.ended != snapshot.ended {
        return Err(CoreError::MigrationRejected);
    }
    sections.evidence.check_capture(&snapshot.frozen)?;
    if was_frozen || sections.requires_inventory() {
        validate_inventory(&sections, load)?;
    }
    snapshot
        .index
        .persist(keystore.authored_pages(), device, p.crypto())?;
    AuthoredIndex::restore(
        keystore.authored_pages(),
        device,
        &sections.index,
        p.crypto(),
    )?;
    for record in snapshot.frozen.values() {
        record.seals.persist(keystore.authored_pages())?;
    }
    sections
        .evidence
        .restore_seals(keystore.authored_pages(), p.crypto())?;
    let dek = Zeroizing::new(p.rand().random_array::<DEK_LEN>().map_err(failed)?);
    let nonce = p.rand().random_array::<12>().map_err(failed)?;
    let wrapped = keystore.wrap(dek.as_slice())?;
    if wrapped.is_empty() {
        return Err(CoreError::Codec);
    }
    bound(wrapped.len(), MAX_SNAPSHOT_BYTES)?;
    let mut out = Vec::new();
    put(&mut out, &header)?;
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            dek.as_slice(),
            &plaintext,
            &nonce,
            &out,
        )
        .map_err(failed)?;
    put(&mut out, &tls_codec::VLByteSlice(&wrapped))?;
    put(&mut out, &nonce)?;
    put(&mut out, &tls_codec::VLByteSlice(&ct))?;
    Ok(out)
}

/// Advance only after the successor record is durably stored.
pub(crate) fn commit_sealed(keystore: &dyn KeyStore, to: u64) -> Result<(), CoreError> {
    let expected = keystore.counter()?;
    if expected.checked_add(1) != Some(to) {
        return Err(CoreError::StateRollback {
            found: to,
            expected,
        });
    }
    keystore.advance_counter(to)
}

/// Authenticate a record without advancing the counter or releasing state.
pub(crate) fn open_state(
    bytes: &[u8],
    keystore: &dyn KeyStore,
    expected_device: DeviceId,
    crypto: &impl OpenMlsCrypto,
) -> Result<(u64, Zeroizing<Vec<u8>>), CoreError> {
    let sealed = SealedState::from_bytes(bytes, expected_device)?;
    let dek = keystore.unwrap(sealed.wrapped_dek)?;
    if dek.len() != DEK_LEN {
        return Err(CoreError::Codec);
    }
    let aad = bytes.get(..HEADER_LEN).ok_or(CoreError::Codec)?;
    let pt = Zeroizing::new(
        crypto
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &dek,
                sealed.ct,
                &sealed.nonce,
                aad,
            )
            .map_err(failed)?,
    );
    Ok((sealed.counter(), pt))
}

pub(crate) fn open_state_with_events(
    bytes: &[u8],
    keystore: &dyn KeyStore,
    expected_device: DeviceId,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<RestoredState, CoreError> {
    open_validated(bytes, keystore, expected_device, crypto, sink, |state| {
        if state.requires_inventory() {
            return Err(CoreError::StateInventoryRequired);
        }
        Ok(())
    })
}

fn open_validated(
    bytes: &[u8],
    keystore: &dyn KeyStore,
    expected_device: DeviceId,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
    validate: impl FnOnce(&Sections<'_>) -> Result<(), CoreError>,
) -> Result<RestoredState, CoreError> {
    let (found, pt) = open_state(bytes, keystore, expected_device, crypto)?;
    let expected = keystore.counter()?;
    if found != expected && expected.checked_add(1) != Some(found) {
        sink.emit(SecurityEvent::StateRollbackRefused {
            device: expected_device,
            found,
            expected,
        });
        return Err(CoreError::StateRollback { found, expected });
    }
    let state = restore(&pt, expected_device, crypto)?;
    validate(&state)?;
    let index = AuthoredIndex::restore(
        keystore.authored_pages(),
        expected_device,
        &state.index,
        crypto,
    )
    .inspect_err(|err| {
        if matches!(err, CoreError::AuthoredIndexMismatch) {
            sink.emit(SecurityEvent::StateRollbackRefused {
                device: expected_device,
                found,
                expected,
            });
        }
    })?;
    let frozen = state
        .evidence
        .restore_seals(keystore.authored_pages(), crypto)?;
    if found != expected {
        commit_sealed(keystore, found)?;
    }
    Ok(RestoredState {
        floors: state.evidence.live,
        frozen,
        lineage: state.lineage,
        index,
        peers: state.peers,
        device: expected_device,
        mls: Zeroizing::new(state.mls.to_vec()),
        activity: state.activity,
        roster: state.roster,
        pending_requests: state.pending_requests,
        freshness: state.freshness,
        escrow: state.escrow,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn snapshot_seed_reencodes_all_eight_sections() {
        use openmls_traits::OpenMlsProvider;
        let p = openmls_libcrux_crypto::Provider::default();
        for seed in [
            include_bytes!("../../../fuzz/seeds/snapshot_sections/valid_snapshot.bin").as_slice(),
            include_bytes!("../../../fuzz/seeds/snapshot_sections/valid_scoped.bin").as_slice(),
            include_bytes!("../../../fuzz/seeds/snapshot_sections/suspended_reinit.bin").as_slice(),
            include_bytes!("../../../fuzz/seeds/snapshot_sections/adopted_lineage.bin").as_slice(),
        ] {
            assert_eq!(
                super::fuzz_snapshot_sections_roundtrip(seed, p.crypto()).unwrap(),
                seed
            );
        }
    }

    #[test]
    fn tenant_install_seed_reencodes() {
        // T11b r1 (review m3): section 2 with a tenant-immediate install is canonical too.
        use openmls_traits::OpenMlsProvider;
        let seed = include_bytes!("../../../fuzz/seeds/snapshot_sections/tenant_install.bin");
        let p = openmls_libcrux_crypto::Provider::default();
        assert_eq!(
            super::fuzz_snapshot_sections_roundtrip(seed, p.crypto()).unwrap(),
            seed.as_slice()
        );
    }
}
