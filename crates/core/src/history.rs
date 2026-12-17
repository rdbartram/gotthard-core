//! Epoch history keys, backward wrap chains, and account archive entries (spec 01 and 02).

pub mod author_table;
mod branch_walk;
pub mod bridge;
pub mod lineage_index;
pub use crate::authored_index::AuthoredIndexArchive;
use crate::authorship::{
    ciphertext_hash, sign_object, AuthorDirectory, AuthorRef, AuthorSig, ContentAuthorDirectory,
    SignedKind,
};
use crate::{
    check_suite, check_version, decode_exact, labels, AccountId, CoreError, SpaceId,
    GOTTHARD_SUITE, PROTOCOL_VERSION,
};
pub use branch_walk::{unwrap_chain, HistoryWalker, WalkStep};
use openmls::prelude::{MlsGroup, StagedCommit};
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use std::collections::{BTreeMap, HashMap};
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice};
use zeroize::{Zeroize, Zeroizing};

/// Length of an exported epoch history key (`Nh = 32` in spec/00 and spec/01).
pub const HISTORY_KEY_LEN: usize = 32;

/// Maximum number of wraps inspected in a single [`unwrap_chain`] call
/// (`MAX_HISTORY_WALK * MAX_WRAP_CANDIDATES_PER_EDGE`, defined in [`crate::limits`]).
///
/// Callers with larger wrap sets should page once with [`HistoryWalker`], which
/// pre-filters the slice once per walk rather than rescanning on every page.
pub use crate::limits::MAX_WRAP_SLICE_PER_CALL;

/// Verified signers on the path from a known key to an unconfirmed one.
///
/// They provided the key. This says nothing about who wrote or checked the content under it.
/// If several wraps lead to the same key, the best ranked signer is named: current members
/// first, then the lowest account ID. Delivery order does not matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkedFrom {
    /// Signer of the first wrap after the last known key, where this branch began.
    pub entry: AuthorRef,
    /// Signer of the wrap that contained this key.
    pub wrap: AuthorRef,
}

/// Per-epoch history key exported from an MLS group (`H(e)`).
///
/// Intentionally does not implement `Debug` so key material cannot leak in logs or panic messages.
#[derive(Clone)]
pub struct HistoryKey {
    pub space: SpaceId,
    pub epoch: u64,
    key: Zeroizing<Vec<u8>>,
    /// Clones keep it, so it cannot be lost by copying.
    source: Source,
    /// Another key is held for the epoch, and this one isn't the device's own.
    disputed: bool,
}

/// Where a key came from.
#[derive(Clone)]
enum Source {
    /// This device's own MLS state.
    Own,
    /// An account archive entry by this signer.
    Archive(Box<AuthorRef>),
    /// Saved by an app without its signer.
    Unknown,
    /// A history wrap.
    Walk(Box<WalkedFrom>),
}

/// Where a saved key came from. Save it with the bytes, or a false key from the archive would
/// come back after a restart as one that nothing can correct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOrigin {
    /// The device's own MLS state, a verified group bridge, or the history key that the recovery
    /// code opened. Nothing disputes such a key.
    Own,
    /// An account archive entry by this signer.
    Archive(AuthorRef),
    /// Saved without its origin. Another key can dispute it, like one from the archive.
    Unknown,
}

/// The keys of one epoch that share their places, see [`make_room`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Device(crate::DeviceId),
    Unknown,
    Walk,
}

impl HistoryKey {
    /// Export the current epoch's history key from an active MLS group.
    pub fn current(
        group: &MlsGroup,
        space: SpaceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        check_suite(group.ciphersuite())?;
        if SpaceId::from_group_id(group.group_id())? != space {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let exported = group
            .export_secret(crypto, labels::HISTORY, &space.0, HISTORY_KEY_LEN)
            .map_err(|_| CoreError::Mls("history key export failed"))?;
        if exported.as_slice().len() != HISTORY_KEY_LEN {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(Self {
            space,
            epoch: group.epoch().as_u64(),
            key: Zeroizing::new(exported.as_slice().to_vec()),
            source: Source::Own,
            disputed: false,
        })
    }

    /// Export the next epoch's history key from an accepted `StagedCommit` before merging.
    pub fn from_staged(
        staged: &StagedCommit,
        space: SpaceId,
        epoch: u64,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        let ctx = staged.group_context();
        check_suite(ctx.ciphersuite())?;
        if SpaceId::from_group_id(ctx.group_id())? != space || ctx.epoch().as_u64() != epoch {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let exported = staged
            .export_secret(crypto, labels::HISTORY, &space.0, HISTORY_KEY_LEN)
            .map_err(|_| CoreError::Mls("staged history key export failed"))?;
        if exported.as_slice().len() != HISTORY_KEY_LEN {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(Self {
            space,
            epoch,
            key: Zeroizing::new(exported.as_slice().to_vec()),
            source: Source::Own,
            disputed: false,
        })
    }

    /// A key of [unknown origin](KeyOrigin::Unknown). To restore a saved key, use
    /// [`restore`](Self::restore).
    pub fn from_bytes(space: SpaceId, epoch: u64, bytes: [u8; HISTORY_KEY_LEN]) -> Self {
        Self::restore(space, epoch, KeyOrigin::Unknown, bytes)
    }

    /// Restore a key saved with [`to_save`](Self::to_save).
    ///
    /// Doubt isn't saved. The next walk or entry that names another key raises it again. Walk
    /// again after a restart to recover the keys from history wraps.
    pub fn restore(
        space: SpaceId,
        epoch: u64,
        origin: KeyOrigin,
        mut bytes: [u8; HISTORY_KEY_LEN],
    ) -> Self {
        let key = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Self {
            space,
            epoch,
            key,
            source: match origin {
                KeyOrigin::Own => Source::Own,
                KeyOrigin::Archive(signer) => Source::Archive(Box::new(signer)),
                KeyOrigin::Unknown => Source::Unknown,
            },
            disputed: false,
        }
    }

    /// A key from an account archive entry by `signer`.
    pub fn from_archive(
        space: SpaceId,
        epoch: u64,
        bytes: [u8; HISTORY_KEY_LEN],
        signer: AuthorRef,
    ) -> Self {
        Self::restore(space, epoch, KeyOrigin::Archive(signer), bytes)
    }

    /// Signer of the account archive entry that contained this key, also if it is disputed.
    pub fn archived(&self) -> Option<AuthorRef> {
        match &self.source {
            Source::Archive(signer) => Some(**signer),
            _ => None,
        }
    }

    /// Origin and raw bytes, for saving both across a restart. Treat the bytes as secret.
    ///
    /// Also available for a disputed key. `None` for a key from a history wrap: walk again.
    pub fn to_save(&self) -> Option<(KeyOrigin, &[u8])> {
        let origin = match &self.source {
            Source::Own => KeyOrigin::Own,
            Source::Archive(signer) => KeyOrigin::Archive(**signer),
            Source::Unknown => KeyOrigin::Unknown,
            Source::Walk(_) => return None,
        };
        Some((origin, &self.key))
    }

    /// A key from this device's own MLS state. Nothing disputes it.
    fn is_own(&self) -> bool {
        matches!(self.source, Source::Own)
    }

    fn is_walked(&self) -> bool {
        matches!(self.source, Source::Walk(_))
    }

    /// From the account archive, or saved without its signer. Such a key can be false.
    fn is_claimed(&self) -> bool {
        !self.is_own() && !self.is_walked()
    }

    fn group(&self) -> Group {
        match &self.source {
            Source::Archive(signer) => Group::Device(signer.device),
            Source::Walk(_) => Group::Walk,
            Source::Own | Source::Unknown => Group::Unknown,
        }
    }

    /// `true` for a key recovered by walking history wraps, or for one from an account archive
    /// entry or of unknown origin that another key contradicts.
    ///
    /// A wrap proves who signed it, not that its key is the true one. The mark is permanent:
    /// whoever signed a false wrap can also seal an object that opens under the false key, so
    /// opening one object does not show that a key is true for others. Such a key opens
    /// content, but it never replaces a known key and cannot be wrapped or archived.
    pub fn is_unconfirmed(&self) -> bool {
        self.disputed || self.is_walked()
    }

    /// Who signed the wraps that led to an unconfirmed key, or the entry of a disputed archive
    /// key. `None` for a known key and for one of unknown origin.
    pub fn walked_from(&self) -> Option<WalkedFrom> {
        match &self.source {
            Source::Walk(from) => Some(**from),
            Source::Archive(signer) if self.disputed => Some(WalkedFrom {
                entry: **signer,
                wrap: **signer,
            }),
            _ => None,
        }
    }

    /// Raw bytes of any key, also an unconfirmed one. Public in test builds only.
    #[cfg(feature = "testkit")]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }

    #[cfg(not(feature = "testkit"))]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.key
    }
}

/// Authenticated wrap of `H(from_epoch)` sealed under a key derived from `H(to_epoch)` (spec 01).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct WrappedHistoryKey {
    pub version_tag: u16,
    pub space: SpaceId,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
    pub author: AuthorSig,
}

impl tls_codec::Deserialize for WrappedHistoryKey {
    fn tls_deserialize<R: std::io::Read>(r: &mut R) -> Result<Self, tls_codec::Error> {
        let version_tag = u16::tls_deserialize(r)?;
        let space = SpaceId::tls_deserialize(r)?;
        let from_epoch = u64::tls_deserialize(r)?;
        let to_epoch = u64::tls_deserialize(r)?;
        let nonce = <[u8; 12]>::tls_deserialize(r)?;
        let expected = HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size();
        if crate::wire::bounded_length(r, expected)? != expected {
            return Err(tls_codec::Error::InvalidInput);
        }
        let mut ct = vec![0; expected];
        r.read_exact(&mut ct)?;
        let author = AuthorSig::tls_deserialize(r)?;
        Ok(Self {
            version_tag,
            space,
            from_epoch,
            to_epoch,
            nonce,
            ct,
            author,
        })
    }
}

/// Local in-memory store of recovered and exported history keys, keyed by `(SpaceId, epoch)`.
///
/// Each epoch holds either one known key or up to [`crate::MAX_WRAP_CANDIDATES_PER_EDGE`]
/// [unconfirmed](HistoryKey::is_unconfirmed) candidates from the history walk and from account
/// archive entries that are contradicted.
///
/// Intentionally does not implement `Debug`.
#[derive(Default)]
pub struct HistoryChain {
    /// Never an empty vector. A known key is always the only entry.
    keys: BTreeMap<(SpaceId, u64), Vec<HistoryKey>>,
}

impl HistoryChain {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a key. One from this device's own MLS state replaces whatever the epoch held and is
    /// never disputed. For keys from the account archive, use
    /// [`insert_archived`](Self::insert_archived), which also reports a contradiction.
    pub fn insert(&mut self, key: HistoryKey) {
        self.insert_archived(key, &mut crate::VecSink::default());
    }

    /// Store a key from an account archive entry.
    ///
    /// Such a key is known until another entry or the history walk names a different one. Then
    /// all of them stay as unconfirmed candidates, so the content decides and not the order of
    /// delivery. Two entries that differ raise
    /// [`SecurityEvent::HistoryKeyConflict`](crate::SecurityEvent::HistoryKeyConflict) on
    /// every call, so a caller that retries entries has to filter repeats. An entry and a walk
    /// that differ raise nothing here, because different people signed them.
    pub fn insert_archived(&mut self, key: HistoryKey, sink: &mut dyn crate::SecurityEventSink) {
        let slot = self.keys.entry((key.space, key.epoch)).or_default();
        if key.is_own() {
            *slot = vec![key];
            return;
        }
        if let Some(signer) = key.archived() {
            let disagrees =
                |held: &HistoryKey| !held.is_walked() && held.as_bytes() != key.as_bytes();
            if slot.iter().any(disagrees) {
                sink.emit(crate::SecurityEvent::HistoryKeyConflict {
                    space: key.space,
                    from_epoch: key.epoch,
                    account: signer.account,
                });
            }
        }
        if slot.iter().any(HistoryKey::is_own) {
            return;
        }
        if let Some(same) = slot.iter().position(|k| k.as_bytes() == key.as_bytes()) {
            // Neither a walk nor the same entry again removes an archive key's mark or place.
            // A key of unknown origin gains a signer.
            let held = &mut slot[same];
            if held.is_claimed() {
                if held.archived().is_none() && key.archived().is_some() {
                    held.source = key.source;
                }
                return;
            }
            slot.remove(same);
        }
        if slot.len() == crate::MAX_WRAP_CANDIDATES_PER_EDGE && !make_room(slot, &key) {
            return;
        }
        slot.push(key);
        dispute_all(slot);
    }

    /// Replace the candidates for an epoch by the ones that a walk chose from them and its wraps.
    /// The walk keeps the device's own key as the only one.
    fn settle_walked(&mut self, branches: &[HistoryKey]) {
        let Some(first) = branches.first() else {
            return;
        };
        let mut chosen = branches.to_vec();
        dispute_all(&mut chosen);
        self.keys.insert((first.space, first.epoch), chosen);
    }

    /// The only key held for this epoch, or `None` if there is none or several branches remain.
    /// Check [`HistoryKey::is_unconfirmed`] before relying on it for more than opening content.
    pub fn get(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        match self.candidates(space, epoch) {
            [key] => Some(key),
            _ => None,
        }
    }

    /// Every key that may be the true one for this epoch. To save keys, use
    /// [`keys_to_save`](Self::keys_to_save).
    pub fn candidates(&self, space: SpaceId, epoch: u64) -> &[HistoryKey] {
        self.keys.get(&(space, epoch)).map_or(&[], Vec::as_slice)
    }

    /// The key this device or its account vouches for, never one from the history walk.
    pub fn known(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        self.get(space, epoch).filter(|key| !key.is_unconfirmed())
    }

    /// Every key held, for moving them to another chain.
    pub fn keys(&self) -> impl Iterator<Item = &HistoryKey> {
        self.keys.values().flatten()
    }

    /// The keys to save across a restart, each with [`HistoryKey::to_save`]: the device's own
    /// and those from the archive, also disputed ones. Never save a key without its origin.
    pub fn keys_to_save(&self) -> impl Iterator<Item = &HistoryKey> {
        self.keys.values().flatten().filter(|key| !key.is_walked())
    }

    /// All known keys. Not the list to save: that is [`keys_to_save`](Self::keys_to_save).
    pub fn known_keys(&self) -> impl Iterator<Item = &HistoryKey> {
        self.keys
            .values()
            .flatten()
            .filter(|key| !key.is_unconfirmed())
    }

    /// Nearest known or archive key from which a missing epoch can be reached by walking
    /// backward. Starting there lets a later walk find wraps that were missing before.
    ///
    /// An archive key counts even when disputed, since it may be the only way to older epochs.
    /// Begin with [`HistoryWalker::from_held`], which follows every key held for that epoch. An
    /// archive key can be false, so if nothing opens, make the [`full_walk`](Self::full_walk).
    pub fn nearest_at_or_after(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        self.held_from(space, epoch).find(|key| !key.is_walked())
    }

    /// First and last epoch of the walk that looks for the true key next to every archive key
    /// of the space at once. It begins at a key of the device's own MLS state, which no archive
    /// entry can spoil, and goes down to the oldest archive key, or to `epoch` if that is older.
    ///
    /// `None` if no archive key lies between `epoch` and the next own key: the walk from
    /// [`nearest_at_or_after`](Self::nearest_at_or_after) was then already the full one. Make it
    /// once per space, and again only when there is something new, such as another wrap.
    pub fn full_walk(&self, space: SpaceId, epoch: u64) -> Option<(u64, u64)> {
        let own = self.held_from(space, epoch).find(|key| key.is_own())?.epoch;
        let mut doubtful = self.held_from(space, epoch).filter(|key| key.is_claimed());
        doubtful.next().filter(|key| key.epoch < own)?;
        let mut claimed = self.held_from(space, 0).filter(|key| key.is_claimed());
        let oldest = claimed.next()?.epoch;
        let newest = claimed.last().map_or(oldest, |key| key.epoch);
        let above = self.held_from(space, newest).find(|key| key.is_own());
        let own_keys = self.held_from(space, 0).filter(|key| key.is_own());
        let start = above.or(own_keys.last())?.epoch;
        Some((start, oldest.min(epoch)))
    }

    /// Report that an object of `epoch` stays closed, although its author is verified and keys
    /// for the epoch are held, none of them from the device's own MLS state. Call this after
    /// the last attempt, at most once per space and sync.
    pub fn report_closed(
        &self,
        space: SpaceId,
        epoch: u64,
        sink: &mut dyn crate::SecurityEventSink,
    ) {
        if self
            .candidates(space, epoch)
            .iter()
            .any(|key| !key.is_own())
        {
            sink.emit(crate::SecurityEvent::MessageStaysClosed { space, epoch });
        }
    }

    fn held_from(&self, space: SpaceId, epoch: u64) -> impl Iterator<Item = &HistoryKey> {
        let epochs = self.keys.range((space, epoch)..=(space, u64::MAX));
        epochs.flat_map(|(_, keys)| keys)
    }

    /// Report the archive entries that name another key than the walked one that just opened an
    /// object. Nothing to report if that key is in the archive as well.
    pub(crate) fn report_disputed(
        &self,
        opened: &HistoryKey,
        sink: &mut dyn crate::SecurityEventSink,
    ) {
        let Source::Walk(from) = &opened.source else {
            return;
        };
        for held in self.candidates(opened.space, opened.epoch) {
            if let Some(entry) = held.archived() {
                sink.emit(crate::SecurityEvent::ArchiveKeyDisputed {
                    space: opened.space,
                    epoch: opened.epoch,
                    entry,
                    wrap: from.wrap,
                });
            }
        }
    }

    /// Open one authenticated object under every candidate key for its epoch.
    ///
    /// AES-GCM does not commit to its key, so a dishonest author can build an object that opens
    /// under two branches. Refuse it instead of letting the order of the branches decide.
    pub(crate) fn open_with<'a, T>(
        &'a self,
        space: SpaceId,
        epoch: u64,
        mut open: impl FnMut(&'a HistoryKey) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut result = Err(CoreError::HistoryGap { epoch });
        for key in self.candidates(space, epoch) {
            match (open(key), &result) {
                (Ok(_), Ok(_)) => return Err(CoreError::HistoryWrapInvalid),
                (Ok(value), Err(_)) => result = Ok(value),
                (Err(err), Err(_)) => result = Err(err),
                (Err(_), Ok(_)) => {}
            }
        }
        result
    }

    pub fn extend(&mut self, keys: impl IntoIterator<Item = HistoryKey>) {
        for key in keys {
            self.insert(key);
        }
    }

    /// Number of epochs with at least one key.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// An archive entry proves who signed it, not that its key is true. Next to any other key, its
/// key is no longer known, and neither is one of unknown origin.
fn dispute_all(slot: &mut [HistoryKey]) {
    if slot.len() > 1 {
        slot.iter_mut().for_each(|key| key.disputed = true);
    }
}

/// Make room for `key` in a full slot. Each device's archive keys form a group, and so do all
/// walked keys. A group gives up a key only while it holds more than the new key's group, so
/// one stolen device can push out neither the keys other devices signed nor those from the walk.
/// Otherwise a walked key replaces the oldest walked one. The walk shares the places in the
/// same way.
fn make_room(slot: &mut Vec<HistoryKey>, key: &HistoryKey) -> bool {
    let count = |of| slot.iter().filter(|held| held.group() == of).count();
    let heaviest = (0..slot.len()).max_by_key(|i| count(slot[*i].group()));
    let gives = heaviest.filter(|i| count(slot[*i].group()) > count(key.group()) + 1);
    let oldest_walked = || slot.iter().position(HistoryKey::is_walked);
    let out = match gives {
        Some(i) if !slot[i].is_walked() => Some(i),
        Some(_) => oldest_walked(),
        None if key.is_walked() => oldest_walked(),
        None => None,
    };
    out.map(|i| slot.remove(i)).is_some()
}

/// Sealed space `HistoryKey` plus `GroupInfo` stored in a person's account archive (spec 02).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct ArchiveEntry {
    pub version_tag: u16,
    pub space: SpaceId,
    pub space_epoch: u64,
    pub account_epoch: u64,
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
    pub author: crate::authorship::AuthorSig,
}

impl tls_codec::Deserialize for ArchiveEntry {
    fn tls_deserialize<R: std::io::Read>(r: &mut R) -> Result<Self, tls_codec::Error> {
        let version_tag = u16::tls_deserialize(r)?;
        let space = SpaceId::tls_deserialize(r)?;
        let space_epoch = u64::tls_deserialize(r)?;
        let account_epoch = u64::tls_deserialize(r)?;
        let mut nonce = [0u8; 12];
        r.read_exact(&mut nonce)?;
        let ct_len = crate::wire::bounded_length(r, crate::MAX_WIRE_MESSAGE_BYTES)?;
        let mut ct = vec![0u8; ct_len];
        r.read_exact(&mut ct)?;
        let author = crate::authorship::AuthorSig::tls_deserialize(r)?;
        Ok(Self {
            version_tag,
            space,
            space_epoch,
            account_epoch,
            nonce,
            ct,
            author,
        })
    }
}

#[derive(TlsSerialize, TlsSize)]
struct HistoryWrapInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    space_id: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct HistoryWrapAad {
    version: u16,
    space_id: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct ArchiveInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account_id: AccountId,
    account_epoch: u64,
    space_id: SpaceId,
    space_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct ArchiveAad {
    version: u16,
    account_id: AccountId,
    account_epoch: u64,
    space_id: SpaceId,
    space_epoch: u64,
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct ArchivePayload {
    space_id: SpaceId,
    epoch: u64,
    history_key: [u8; HISTORY_KEY_LEN],
    group_info: Vec<u8>,
}

fn encode(value: &impl tls_codec::Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

pub(crate) fn wrap_info_and_aad(
    space: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let info = encode(&HistoryWrapInfo {
        label: VLByteSlice(labels::HISTORY_WRAP.as_bytes()),
        version: PROTOCOL_VERSION,
        space_id: space,
        from_epoch,
        to_epoch,
    })?;
    let aad = encode(&HistoryWrapAad {
        version: PROTOCOL_VERSION,
        space_id: space,
        from_epoch,
        to_epoch,
    })?;
    Ok((info, aad))
}

/// Seal `older` (`H(e)`) under a wrap key derived from `newer` (`H(e+1)`).
///
/// Requires `older.space == newer.space` and `newer.epoch == older.epoch + 1`, and refuses
/// [unconfirmed](HistoryKey::is_unconfirmed) keys so that nobody repeats a false key in good faith.
// TODO(m1): only the account group has a repair path. A Q1.2 repair helper for spaces must
// refuse Deny break edges computed by receivers.
pub fn wrap(
    older: &HistoryKey,
    newer: &HistoryKey,
    p: &impl OpenMlsProvider,
    signer: &impl openmls_traits::signatures::Signer,
    author_ref: AuthorRef,
) -> Result<WrappedHistoryKey, CoreError> {
    Ok(wrap_with_hash(older, newer, p, signer, author_ref)?.0)
}

/// Seal a history edge and return its signed transcript hash for the authored index.
pub fn wrap_with_hash(
    older: &HistoryKey,
    newer: &HistoryKey,
    p: &impl OpenMlsProvider,
    signer: &impl openmls_traits::signatures::Signer,
    author_ref: AuthorRef,
) -> Result<(WrappedHistoryKey, [u8; 32]), CoreError> {
    if older.space != newer.space
        || older.epoch.checked_add(1) != Some(newer.epoch)
        || older.is_unconfirmed()
        || newer.is_unconfirmed()
        || older.key.len() != HISTORY_KEY_LEN
        || newer.key.len() != HISTORY_KEY_LEN
    {
        return Err(CoreError::HistoryWrapInvalid);
    }

    let (info, aad) = wrap_info_and_aad(newer.space, older.epoch, newer.epoch)?;
    let k_wrap = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            newer.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(|_| CoreError::Mls("history wrap hkdf_expand failed"))?;
    let nonce: [u8; 12] = p
        .rand()
        .random_array()
        .map_err(|_| CoreError::Mls("history wrap nonce generation failed"))?;
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_wrap.as_slice(),
            older.as_bytes(),
            &nonce,
            &aad,
        )
        .map_err(|_| CoreError::Mls("history wrap encryption failed"))?;

    let (author, object_hash) = sign_object(
        SignedKind::HistoryWrap,
        &aad,
        ciphertext_hash(&nonce, &ct, p.crypto())?,
        signer,
        author_ref,
        p.crypto(),
    )?;
    Ok((
        WrappedHistoryKey {
            version_tag: PROTOCOL_VERSION,
            space: newer.space,
            from_epoch: older.epoch,
            to_epoch: newer.epoch,
            nonce,
            ct,
            author,
        },
        object_hash,
    ))
}

/// Trusted roster and space membership evidence, verification time, and event destination
/// for a history walk. Membership is checked separately at each edge's destination epoch.
/// Supply the reader's lineage authority and evidence for the exact retired wraps. Use
/// [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations
/// for the reader's next retirement checkpoint.
pub struct WrapVerification<'a, D> {
    pub authors: ContentAuthorDirectory<'a, D>,
    pub now: crate::TimeSample,
    pub sink: &'a mut dyn crate::SecurityEventSink,
}

/// Check one wrap's shape, author and membership at `to_epoch`. Opens nothing.
fn verify_wrap(
    space: SpaceId,
    to_epoch: u64,
    w: &WrappedHistoryKey,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
) -> Result<crate::authorship::VerifiedAuthor, CoreError> {
    check_version(w.version_tag)?;
    if w.space != space
        || w.to_epoch != to_epoch
        || w.from_epoch.checked_add(1) != Some(w.to_epoch)
        || w.ct.len() != HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size()
    {
        return Err(CoreError::HistoryWrapInvalid);
    }

    let (_, aad) = wrap_info_and_aad(w.space, w.from_epoch, w.to_epoch)?;
    let status = verification.authors.classify(
        SignedKind::HistoryWrap,
        &aad,
        ciphertext_hash(&w.nonce, &w.ct, crypto)?,
        &w.author,
        w.space,
        w.to_epoch,
        w.version_tag,
        u16::from(GOTTHARD_SUITE),
        verification.now,
        crypto,
        verification.sink,
    )?;
    if let crate::authorship::AuthorVerification::Held(author) = &status {
        lineage_index::observe(
            verification.sink,
            w.space,
            w.from_epoch..=w.to_epoch,
            author.object_hash,
            lineage_index::Observation::Held,
        )?;
    }
    status.accepted_content()
}

/// Open a wrap that [`verify_wrap`] accepted. The result is always unconfirmed.
fn open_wrap(
    newer: &HistoryKey,
    w: &WrappedHistoryKey,
    crypto: &impl OpenMlsCrypto,
) -> Result<HistoryKey, CoreError> {
    let (info, aad) = wrap_info_and_aad(w.space, w.from_epoch, w.to_epoch)?;
    let k_wrap = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            newer.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(|_| CoreError::HistoryWrapInvalid)?;
    let plaintext = Zeroizing::new(
        crypto
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                k_wrap.as_slice(),
                &w.ct,
                &w.nonce,
                &aad,
            )
            .map_err(|_| CoreError::HistoryWrapInvalid)?,
    );
    if plaintext.len() != HISTORY_KEY_LEN {
        return Err(CoreError::HistoryWrapInvalid);
    }
    let wrap = AuthorRef {
        account: w.author.account,
        device: w.author.device,
        roster_version: w.author.roster_version,
    };
    Ok(HistoryKey {
        space: w.space,
        epoch: w.from_epoch,
        key: plaintext,
        source: Source::Walk(Box::new(WalkedFrom {
            entry: newer.walked_from().map_or(wrap, |from| from.entry),
            wrap,
        })),
        disputed: false,
    })
}

pub(crate) fn archive_info_and_aad(
    account_id: AccountId,
    successor_group: Option<SpaceId>,
    account_epoch: u64,
    space: SpaceId,
    space_epoch: u64,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let info = encode(&ArchiveInfo {
        label: VLByteSlice(labels::ACCOUNT_ARCHIVE.as_bytes()),
        version: PROTOCOL_VERSION,
        account_id,
        account_epoch,
        space_id: space,
        space_epoch,
    })?;
    let mut aad = encode(&ArchiveAad {
        version: PROTOCOL_VERSION,
        account_id,
        account_epoch,
        space_id: space,
        space_epoch,
    })?;
    // The authenticated account lineage selects the transcript before checking
    // the signature. The genesis group has no suffix (including no presence tag).
    if let Some(group) = successor_group {
        aad.extend_from_slice(&group.0);
    }
    Ok((info, aad))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_archive_with_key(
    p: &impl OpenMlsProvider,
    account_id: AccountId,
    successor_group: Option<SpaceId>,
    account_key: &HistoryKey,
    space_key: &HistoryKey,
    group_info: &[u8],
    signer: &impl openmls_traits::signatures::Signer,
    author: crate::authorship::AuthorRef,
) -> Result<(ArchiveEntry, [u8; 32]), CoreError> {
    crate::limits::wire(group_info.len())?;
    if author.account != account_id {
        return Err(CoreError::AuthorUnknown);
    }
    // An archived key becomes a known key on the account's other devices.
    if account_key.is_unconfirmed()
        || space_key.is_unconfirmed()
        || account_key.key.len() != HISTORY_KEY_LEN
        || space_key.key.len() != HISTORY_KEY_LEN
    {
        return Err(CoreError::HistoryWrapInvalid);
    }
    let mut key_arr: [u8; HISTORY_KEY_LEN] = space_key
        .as_bytes()
        .try_into()
        .map_err(|_| CoreError::HistoryWrapInvalid)?;
    let mut payload = ArchivePayload {
        space_id: space_key.space,
        epoch: space_key.epoch,
        history_key: key_arr,
        group_info: group_info.to_vec(),
    };
    key_arr.zeroize();
    let encoded = encode(&payload);
    payload.history_key.zeroize();
    let pt = Zeroizing::new(encoded?);

    if space_key.space == SpaceId([0; 32]) {
        return Err(CoreError::Codec);
    }
    seal_archive_payload(
        p,
        account_id,
        successor_group,
        account_key,
        space_key.space,
        space_key.epoch,
        &pt,
        signer,
        author,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_archive_payload(
    p: &impl OpenMlsProvider,
    account_id: AccountId,
    successor_group: Option<SpaceId>,
    account_key: &HistoryKey,
    space: SpaceId,
    space_epoch: u64,
    pt: &[u8],
    signer: &impl openmls_traits::signatures::Signer,
    author: AuthorRef,
) -> Result<(ArchiveEntry, [u8; 32]), CoreError> {
    use crate::authorship::SignedKind;
    crate::limits::wire(pt.len())?;
    let (info, aad) = archive_info_and_aad(
        account_id,
        successor_group,
        account_key.epoch,
        space,
        space_epoch,
    )?;
    let k_arch = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            account_key.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(|_| CoreError::Mls("archive hkdf_expand failed"))?;
    let nonce: [u8; 12] = p
        .rand()
        .random_array()
        .map_err(|_| CoreError::Mls("archive nonce generation failed"))?;
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_arch.as_slice(),
            pt,
            &nonce,
            &aad,
        )
        .map_err(|_| CoreError::Mls("archive encryption failed"))?;
    let ct_hash = ciphertext_hash(&nonce, &ct, p.crypto())?;
    let (author_sig, obj_hash) = sign_object(
        SignedKind::ArchiveEntry,
        &aad,
        ct_hash,
        signer,
        author,
        p.crypto(),
    )?;

    Ok((
        ArchiveEntry {
            version_tag: PROTOCOL_VERSION,
            space,
            space_epoch,
            account_epoch: account_key.epoch,
            nonce,
            ct,
            author: author_sig,
        },
        obj_hash,
    ))
}

/// Verify same-account authorship for an account archive entry before any history key lookup,
/// HKDF, or AEAD decryption (`spec/02` "Account archive entries").
///
/// Archive entries intentionally do **not** use [`crate::authorship::ContentAuthorDirectory`]:
/// `spec/02` requires a stricter rule than space membership — the signer must be an effective
/// device of the **same account** (`entry.author.account == account_id`).
///
/// The same-account check runs **before** [`crate::authorship::verify_object`], so an entry
/// claiming a different account returns [`CoreError::AuthorUnknown`] without consulting
/// `roster` (and therefore without advancing roster maturity or emitting roster events).
///
/// Fails closed via [`crate::authorship::verify_object`]: removed devices without a removal
/// seal (including a device dropped by total-loss recovery) return
/// [`CoreError::AuthorRemovedUnsealed`] until escrow-derived coverage is supplied.
#[allow(clippy::too_many_arguments)]
fn verify_archive_author(
    crypto: &impl OpenMlsCrypto,
    account_id: AccountId,
    entry: &ArchiveEntry,
    aad: &[u8],
    roster: &mut impl AuthorDirectory,
    now: crate::TimeSample,
    sink: &mut dyn crate::SecurityEventSink,
) -> Result<crate::authorship::VerifiedAuthor, CoreError> {
    use crate::authorship::{ciphertext_hash, verify_object, SignedKind};

    if entry.author.account != account_id {
        return Err(CoreError::AuthorUnknown);
    }
    let ct_hash = ciphertext_hash(&entry.nonce, &entry.ct, crypto)?;
    verify_object(
        SignedKind::ArchiveEntry,
        aad,
        ct_hash,
        &entry.author,
        roster,
        now,
        crypto,
        sink,
    )
}

pub(crate) fn decrypt_archive_payload(
    crypto: &impl OpenMlsCrypto,
    info: &[u8],
    aad: &[u8],
    account_key: &HistoryKey,
    entry: &ArchiveEntry,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if account_key.epoch != entry.account_epoch
        || account_key.key.len() != HISTORY_KEY_LEN
        || entry.ct.len() < GOTTHARD_SUITE.aead_algorithm().tag_size()
    {
        return Err(CoreError::HistoryWrapInvalid);
    }

    let k_arch = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            account_key.as_bytes(),
            info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(|_| CoreError::HistoryWrapInvalid)?;
    Ok(Zeroizing::new(
        crypto
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                k_arch.as_slice(),
                &entry.ct,
                &entry.nonce,
                aad,
            )
            .map_err(|_| CoreError::HistoryWrapInvalid)?,
    ))
}

pub(crate) fn decrypt_archive_with_key(
    crypto: &impl OpenMlsCrypto,
    info: &[u8],
    aad: &[u8],
    account_key: &HistoryKey,
    entry: &ArchiveEntry,
) -> Result<(HistoryKey, Vec<u8>), CoreError> {
    if entry.space == SpaceId([0; 32]) {
        return Err(CoreError::HistoryWrapInvalid);
    }
    let pt = decrypt_archive_payload(crypto, info, aad, account_key, entry)?;
    let mut payload: ArchivePayload =
        decode_exact(&pt).map_err(|_| CoreError::HistoryWrapInvalid)?;
    if payload.space_id != entry.space
        || payload.epoch != entry.space_epoch
        || crate::wire::check_optional_group_info_binding(
            &payload.group_info,
            entry.space,
            entry.space_epoch,
        )
        .is_err()
    {
        payload.history_key.zeroize();
        return Err(CoreError::HistoryWrapInvalid);
    }
    let signer = AuthorRef {
        account: entry.author.account,
        device: entry.author.device,
        roster_version: entry.author.roster_version,
    };
    let key =
        HistoryKey::from_archive(payload.space_id, payload.epoch, payload.history_key, signer);
    payload.history_key.zeroize();
    Ok((key, payload.group_info))
}

/// Open a signed [`ArchiveEntry`] from `history` after verifying same-account authorship.
///
/// Check the version and wire bounds, then authenticate the same-account author
/// and any required inclusion proof against the ordinary removal seal or exact
/// recovery backfill. Only a verified entry reaches history lookup, HKDF and AEAD.
/// Retired signing groups use the escrow-authorized opener on Account.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_archive_from_chain(
    crypto: &impl OpenMlsCrypto,
    account_id: AccountId,
    signing_group: crate::account::LiveArchiveGroup,
    history: &HistoryChain,
    entry: &ArchiveEntry,
    roster: &mut impl AuthorDirectory,
    now: crate::TimeSample,
    sink: &mut dyn crate::SecurityEventSink,
) -> Result<(HistoryKey, Vec<u8>, crate::authorship::AcceptedObject), CoreError> {
    check_version(entry.version_tag)?;
    crate::limits::wire(entry.ct.len())?;
    let (info, aad) = archive_info_and_aad(
        account_id,
        signing_group.binding,
        entry.account_epoch,
        entry.space,
        entry.space_epoch,
    )?;
    // Verify authorship BEFORE history key lookup, HKDF, or AEAD (spec/01, spec/02).
    let verified = verify_archive_author(crypto, account_id, entry, &aad, roster, now, sink)?;
    let (key, group_info) =
        history.open_with(signing_group.id(), entry.account_epoch, |account_key| {
            decrypt_archive_with_key(crypto, &info, &aad, account_key, entry)
        })?;
    Ok((key, group_info, crate::authorship::AcceptedObject(verified)))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_archive_with_key(
    crypto: &impl OpenMlsCrypto,
    account_id: AccountId,
    account_key: &HistoryKey,
    entry: &ArchiveEntry,
    roster: &mut impl AuthorDirectory,
    now: crate::TimeSample,
    sink: &mut dyn crate::SecurityEventSink,
) -> Result<(HistoryKey, Vec<u8>), CoreError> {
    check_version(entry.version_tag)?;
    crate::limits::wire(entry.ct.len())?;
    let (info, aad) = archive_info_and_aad(
        account_id,
        None,
        entry.account_epoch,
        entry.space,
        entry.space_epoch,
    )?;
    verify_archive_author(crypto, account_id, entry, &aad, roster, now, sink)?;
    decrypt_archive_with_key(crypto, &info, &aad, account_key, entry)
}

#[cfg(test)]
#[path = "../tests/support/wraps.rs"]
mod wrap_fixture;
#[cfg(test)]
mod tests {
    use super::wrap_fixture::WrapFixture;
    use super::*;
    use openmls_libcrux_crypto::Provider;

    #[test]
    fn only_account_on_an_edge_keeps_both_keys_it_signed() {
        let p = Provider::new().unwrap();
        let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
        let space = SpaceId::random(p.rand()).unwrap();
        let h0 = HistoryKey::from_bytes(space, 0, [0x11; 32]);
        let h0_fork = HistoryKey::from_bytes(space, 0, [0x22; 32]);
        let h1 = HistoryKey::from_bytes(space, 1, [0x33; 32]);

        let w_a = wrap(&h0, &h1, &p, device.signer(), device.author_ref(0)).unwrap();
        let w_b = wrap(&h0, &h1, &p, device.signer(), device.author_ref(0)).unwrap();
        assert_ne!(w_a.nonce, w_b.nonce);

        // Two honest wraps for the same edge (distinct nonces, same plaintext) succeed.
        let ok = unwrap_chain(
            &h1,
            &[w_a.clone(), w_b],
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, h1.space).verification(),
        )
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert!(ok[1].as_bytes() == h0.as_bytes());

        // One account signed different keys and nobody else signed the edge, so both stay.
        let w_fork = wrap(&h0_fork, &h1, &p, device.signer(), device.author_ref(0)).unwrap();
        let both = unwrap_chain(
            &h1,
            &[w_a.clone(), w_fork],
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, h1.space).verification(),
        )
        .unwrap();
        assert_eq!(both.len(), 3);
        assert!(both[1..].iter().all(HistoryKey::is_unconfirmed));
        for key in [&h0, &h0_fork] {
            assert!(both.iter().any(|k| k.as_bytes() == key.as_bytes()));
        }

        // A tampered or losing-branch wrap alongside a valid wrap on the same edge is skipped.
        let mut w_bad = w_a.clone();
        w_bad.ct[0] ^= 1;
        let ok_with_bad = unwrap_chain(
            &h1,
            &[w_bad.clone(), w_a],
            0,
            p.crypto(),
            &mut WrapFixture::new(&device, h1.space).verification(),
        )
        .unwrap();
        assert_eq!(ok_with_bad.len(), 2);
        assert!(ok_with_bad[1].as_bytes() == h0.as_bytes());

        // When no valid wrap exists on the edge, the failed candidate reports its signature error.
        assert_eq!(
            unwrap_chain(
                &h1,
                &[w_bad],
                0,
                p.crypto(),
                &mut WrapFixture::new(&device, h1.space).verification()
            )
            .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );
    }

    #[test]
    fn object_opening_under_two_branches_is_refused_in_any_order() {
        let space = SpaceId([3; 32]);
        let author = AuthorRef {
            account: AccountId([1; 32]),
            device: crate::DeviceId([1; 16]),
            roster_version: 0,
        };
        let branch = |fill| {
            let from = WalkedFrom {
                entry: author,
                wrap: author,
            };
            HistoryKey {
                source: Source::Walk(Box::new(from)),
                ..HistoryKey::from_bytes(space, 4, [fill; 32])
            }
        };
        for order in [[1, 2, 3], [3, 2, 1], [2, 1, 3]] {
            let mut chain = HistoryChain::new();
            chain.extend(order.map(branch));
            assert!(chain.get(space, 4).is_none());
            assert!(chain.known(space, 4).is_none());
            let open = |accepts: &[u8]| {
                chain.open_with(space, 4, |key| {
                    let fill = key.as_bytes()[0];
                    accepts
                        .contains(&fill)
                        .then_some(fill)
                        .ok_or(CoreError::ItemOpenFailed)
                })
            };
            assert_eq!(open(&[2]), Ok(2));
            assert_eq!(open(&[1, 3]), Err(CoreError::HistoryWrapInvalid));
            assert_eq!(open(&[]), Err(CoreError::ItemOpenFailed));
            // Opening on one branch leaves the others usable.
            assert_eq!(open(&[1]), Ok(1));
            assert_eq!(open(&[3]), Ok(3));
        }
        assert_eq!(
            HistoryChain::new().open_with(space, 4, |_| Ok(())),
            Err(CoreError::HistoryGap { epoch: 4 })
        );
    }

    #[test]
    fn unwrap_chain_bounds_and_huge_epoch_gap_no_oom() {
        let p = Provider::new().unwrap();
        let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
        let space = SpaceId::random(p.rand()).unwrap();

        let h0 = HistoryKey::from_bytes(space, 5, [0x55; 32]);
        let same = unwrap_chain(
            &h0,
            &[],
            5,
            p.crypto(),
            &mut WrapFixture::new(&device, h0.space).verification(),
        )
        .unwrap();
        assert_eq!(same.len(), 1);
        assert!(same[0].as_bytes() == h0.as_bytes());

        assert_eq!(
            unwrap_chain(
                &h0,
                &[],
                6,
                p.crypto(),
                &mut WrapFixture::new(&device, h0.space).verification()
            )
            .err(),
            Some(CoreError::HistoryWrapInvalid)
        );

        let huge = HistoryKey::from_bytes(space, u64::MAX, [0x99; 32]);
        assert_eq!(
            unwrap_chain(
                &huge,
                &[],
                0,
                p.crypto(),
                &mut WrapFixture::new(&device, huge.space).verification()
            )
            .err(),
            Some(CoreError::LimitExceeded {
                what: "history edges"
            })
        );
        assert_eq!(
            unwrap_chain(
                &huge,
                &[],
                u64::MAX - 10,
                p.crypto(),
                &mut WrapFixture::new(&device, huge.space).verification()
            )
            .err(),
            Some(CoreError::HistoryGap {
                epoch: u64::MAX - 1
            })
        );
    }

    #[test]
    fn wrapped_history_key_and_archive_entry_tls_roundtrip_and_tamper() {
        let p = Provider::new().unwrap();
        let device = gotthard_core::device::Device::generate(&p, AccountId([7; 32])).unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let dev = crate::device::Device::generate(&p, account).unwrap();
        let (code, rec_pk) = crate::generate_recovery_key(&p).unwrap();
        let rec_seal_pk = code.seal_keypair(account, p.crypto()).unwrap().public;
        let now = crate::TimeSample {
            wall_secs: 1_000,
            mono_secs: 1,
            boot_id: [1; 16],
        };
        let (mut acct, _) =
            crate::account::Account::create(&p, &dev, rec_pk, rec_seal_pk, now).unwrap();
        let mut roster = acct.roster().clone();
        let author = crate::authorship::AuthorRef {
            account,
            device: dev.id,
            roster_version: 0,
        };
        let mut sink = crate::VecSink::default();

        let space = SpaceId::random(p.rand()).unwrap();
        let acct_key = HistoryKey::from_bytes(SpaceId::random(p.rand()).unwrap(), 3, [0xAA; 32]);
        let space_key = HistoryKey::from_bytes(space, 7, [0xBB; 32]);

        let (entry, obj_hash) = seal_archive_with_key(
            &p,
            account,
            None,
            &acct_key,
            &space_key,
            b"gi-bytes",
            dev.signer(),
            author,
        )
        .unwrap();
        assert_ne!(obj_hash, [0u8; 32]);
        let wire = encode(&entry).unwrap();
        let decoded: ArchiveEntry = decode_exact(&wire).unwrap();
        assert_eq!(decoded, entry);

        let (k, gi) = open_archive_with_key(
            p.crypto(),
            account,
            &acct_key,
            &decoded,
            &mut roster,
            now,
            &mut sink,
        )
        .unwrap();
        assert_eq!((k.space, k.epoch), (space, 7));
        assert!(k.as_bytes() == space_key.as_bytes());
        assert_eq!(gi, b"gi-bytes");

        // Wrong version tag -> UnsupportedVersion
        let mut bad_ver = decoded.clone();
        bad_ver.version_tag = PROTOCOL_VERSION + 1;
        assert_eq!(
            open_archive_with_key(
                p.crypto(),
                account,
                &acct_key,
                &bad_ver,
                &mut roster,
                now,
                &mut sink,
            )
            .err(),
            Some(CoreError::UnsupportedVersion(PROTOCOL_VERSION + 1))
        );

        // Tampered space_epoch -> AuthorSignatureInvalid before AEAD
        let mut bad_ep = decoded.clone();
        bad_ep.space_epoch = 8;
        assert_eq!(
            open_archive_with_key(
                p.crypto(),
                account,
                &acct_key,
                &bad_ep,
                &mut roster,
                now,
                &mut sink,
            )
            .err(),
            Some(CoreError::AuthorSignatureInvalid)
        );

        // Wrong account -> AuthorUnknown before AEAD
        let other_account = AccountId::random(p.rand()).unwrap();
        assert_eq!(
            open_archive_with_key(
                p.crypto(),
                other_account,
                &acct_key,
                &decoded,
                &mut roster,
                now,
                &mut sink,
            )
            .err(),
            Some(CoreError::AuthorUnknown)
        );

        // WrappedHistoryKey TLS roundtrip
        let h0 = HistoryKey::from_bytes(space, 0, [0x01; 32]);
        let h1 = HistoryKey::from_bytes(space, 1, [0x02; 32]);
        let w = wrap(&h0, &h1, &p, device.signer(), device.author_ref(0)).unwrap();
        let w_wire = encode(&w).unwrap();
        let w_dec: WrappedHistoryKey = decode_exact(&w_wire).unwrap();
        assert_eq!(w_dec, w);
    }

    fn archived_key(device: u8, fill: u8) -> HistoryKey {
        let signer = AuthorRef {
            account: crate::AccountId([1; 32]),
            device: crate::DeviceId([device; 16]),
            roster_version: 0,
        };
        HistoryKey::from_archive(SpaceId([7; 32]), 5, [fill; 32], signer)
    }

    #[test]
    fn contradictory_archive_keys_are_both_kept_and_reported() {
        let (space, epoch) = (SpaceId([7; 32]), 5);
        let held = |chain: &HistoryChain| -> Vec<u8> {
            let keys = chain.candidates(space, epoch).iter();
            keys.map(|key| key.as_bytes()[0]).collect()
        };
        let mut chain = HistoryChain::new();
        let mut sink = crate::VecSink::default();
        for _ in 0..2 {
            chain.insert_archived(archived_key(1, 0x11), &mut sink);
        }
        assert!(sink.0.is_empty());
        assert!(chain.known(space, epoch).is_some());

        chain.insert_archived(archived_key(2, 0x22), &mut sink);
        assert_eq!(
            sink.0,
            [crate::SecurityEvent::HistoryKeyConflict {
                space,
                from_epoch: epoch,
                account: crate::AccountId([1; 32]),
            }]
        );
        assert_eq!(held(&chain), [0x11, 0x22]);
        assert!(chain.known(space, epoch).is_none());
        for key in chain.candidates(space, epoch) {
            let signer = key.archived().unwrap();
            assert_eq!(key.walked_from().unwrap().entry, signer);
            let saved = (KeyOrigin::Archive(signer), key.as_bytes());
            assert!(key.is_unconfirmed() && key.to_save() == Some(saved));
        }

        // The own MLS state settles it, and no later entry disputes that key.
        chain.insert(HistoryKey::restore(
            space,
            epoch,
            KeyOrigin::Own,
            [0x33; 32],
        ));
        assert_eq!(held(&chain), [0x33]);
        sink.0.clear();
        chain.insert_archived(archived_key(1, 0x11), &mut sink);
        assert_eq!(held(&chain), [0x33]);
        assert!(chain.known(space, epoch).is_some());
        assert_eq!(sink.0.len(), 1);
    }

    #[test]
    fn one_device_cannot_push_out_the_archive_key_of_another() {
        let limit = crate::MAX_WRAP_CANDIDATES_PER_EDGE as u8;
        for honest_first in [true, false] {
            let mut chain = HistoryChain::new();
            if honest_first {
                chain.insert(archived_key(1, 0xFF));
            }
            for fill in 0..2 * limit {
                chain.insert(archived_key(2, fill));
            }
            if !honest_first {
                chain.insert(archived_key(1, 0xFF));
            }
            let held = chain.candidates(SpaceId([7; 32]), 5);
            assert_eq!(held.len(), usize::from(limit));
            assert!(held.iter().any(|key| key.as_bytes() == [0xFF; 32]));
        }
    }

    /// The exact limit: a device gives up a key only to one that then holds no more than it does.
    #[test]
    fn a_closed_message_is_reported_only_without_an_own_key() {
        let space = SpaceId([7; 32]);
        let own = || HistoryKey::restore(space, 5, KeyOrigin::Own, [9; 32]);
        let unknown = HistoryKey::from_bytes(space, 5, [8; 32]);
        let cases = [
            (vec![], 0),
            (vec![own()], 0),
            (vec![own(), walked(1)], 0),
            (vec![walked(1)], 1),
            (vec![archived_key(1, 1)], 1),
            (vec![unknown], 1),
        ];
        for (index, (keys, expected)) in cases.into_iter().enumerate() {
            let mut chain = HistoryChain::new();
            chain.extend(keys);
            let mut sink = crate::VecSink::default();
            chain.report_closed(space, 5, &mut sink);
            assert_eq!(sink.0.len(), expected, "case {index}");
        }
    }

    #[test]
    fn devices_share_the_places_evenly() {
        let limit = crate::MAX_WRAP_CANDIDATES_PER_EDGE as u8;
        let count = |chain: &HistoryChain, device: u8| {
            let held = chain.candidates(SpaceId([7; 32]), 5).iter();
            held.filter(|key| key.archived().unwrap().device == crate::DeviceId([device; 16]))
                .count()
        };
        // With a third device that has one entry, 15 places are left for two.
        for (third, expected) in [(false, (8, 8)), (true, (8, 7))] {
            let mut chain = HistoryChain::new();
            if third {
                chain.insert(archived_key(3, 0xFF));
            }
            chain.extend((0..limit).map(|fill| archived_key(1, fill)));
            chain.extend((0..2 * limit).map(|fill| archived_key(2, 0x40 + fill)));
            assert_eq!((count(&chain, 1), count(&chain, 2)), expected);
            assert_eq!(count(&chain, 3), usize::from(third));
        }
    }

    fn walked(fill: u8) -> HistoryKey {
        let key = archived_key(1, fill);
        let signer = key.archived().unwrap();
        let from = WalkedFrom {
            entry: signer,
            wrap: signer,
        };
        HistoryKey {
            source: Source::Walk(Box::new(from)),
            ..key
        }
    }

    /// An entry and a walk disagree. The order doesn't matter, also if both come again.
    #[test]
    fn a_walk_disputes_an_archive_key_in_either_order() {
        let (space, epoch) = (SpaceId([7; 32]), 5);
        let (entry, walk) = (|| archived_key(1, 0x11), || walked(0x22));
        for order in [
            vec![entry(), walk()],
            vec![walk(), entry()],
            vec![entry(), walk(), entry(), walk()],
            vec![walk(), entry(), walk(), entry()],
            // The walk agrees at first, and then finds the other key as well.
            vec![walked(0x11), entry(), walk(), entry()],
            vec![entry(), walked(0x11), walk(), entry()],
        ] {
            let mut chain = HistoryChain::new();
            let mut sink = crate::VecSink::default();
            for key in order {
                chain.insert_archived(key, &mut sink);
            }
            // Two different signers, so this says nothing about the account.
            assert!(sink.0.is_empty());
            let held = chain.candidates(space, epoch);
            let mut fills: Vec<_> = held.iter().map(|key| key.as_bytes()[0]).collect();
            fills.sort_unstable();
            assert_eq!(fills, [0x11, 0x22]);
            assert!(held.iter().all(HistoryKey::is_unconfirmed));
            assert!(chain.known(space, epoch).is_none());
            for key in held {
                assert_eq!(key.archived().is_some(), key.as_bytes()[0] == 0x11);
            }
            // A later walk can begin here.
            assert!(chain.nearest_at_or_after(space, 0).is_some());

            chain.insert(HistoryKey::restore(
                space,
                epoch,
                KeyOrigin::Own,
                [0x33; 32],
            ));
            chain.insert(entry());
            chain.insert(walk());
            assert_eq!(chain.known(space, epoch).unwrap().as_bytes(), [0x33; 32]);
        }
    }

    /// An entry and a walk that agree leave the key known.
    #[test]
    fn a_walk_that_agrees_does_not_dispute_an_archive_key() {
        let (space, epoch) = (SpaceId([7; 32]), 5);
        for archive_first in [true, false] {
            let mut keys = [archived_key(1, 0x11), walked(0x11)];
            if !archive_first {
                keys.reverse();
            }
            let mut chain = HistoryChain::new();
            chain.extend(keys);
            assert!(chain.known(space, epoch).unwrap().archived().is_some());
        }
    }

    /// One stolen device fills every place with false entries. A key from the walk still gets
    /// one, and walked keys never push out the only entry of a device.
    #[test]
    fn neither_entries_nor_walks_can_fill_every_place() {
        let (space, epoch) = (SpaceId([7; 32]), 5);
        let limit = crate::MAX_WRAP_CANDIDATES_PER_EDGE as u8;
        for walk_first in [true, false] {
            let mut chain = HistoryChain::new();
            if walk_first {
                chain.insert(walked(0xFF));
            }
            for fill in 0..2 * limit {
                chain.insert(archived_key(2, fill));
            }
            if !walk_first {
                chain.insert(walked(0xFF));
            }
            let held = chain.candidates(space, epoch);
            assert_eq!(held.len(), usize::from(limit));
            assert!(
                held.iter().any(|key| key.as_bytes() == [0xFF; 32]),
                "{walk_first}"
            );
        }
        let mut chain = HistoryChain::new();
        chain.insert(archived_key(1, 0xFF));
        chain.extend((0..2 * limit).map(walked));
        let held = chain.candidates(space, epoch);
        assert_eq!(held.len(), usize::from(limit));
        assert!(held.iter().any(|key| key.archived().is_some()));
    }

    #[test]
    fn a_new_walked_key_replaces_the_oldest_walked_one() {
        let limit = crate::MAX_WRAP_CANDIDATES_PER_EDGE as u8;
        let mut chain = HistoryChain::new();
        chain.insert(archived_key(1, 0xFF));
        chain.extend((0..2 * limit).map(walked));
        let held = chain.candidates(SpaceId([7; 32]), 5);
        let fills: Vec<_> = held.iter().map(|key| key.as_bytes()[0]).collect();
        let newest = limit + 1..2 * limit;
        assert_eq!(
            fills,
            std::iter::once(0xFF).chain(newest).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_walk_does_not_settle_a_contradiction_in_the_archive() {
        let mut chain = HistoryChain::new();
        chain.insert(archived_key(1, 0x11));
        chain.insert(archived_key(1, 0x22));
        for fill in 0x22..0x60 {
            chain.insert(walked(fill));
        }
        // The same entry is tried again at every look.
        chain.insert(archived_key(1, 0x11));
        let (space, epoch) = (SpaceId([7; 32]), 5);
        assert!(chain.known(space, epoch).is_none());
        let held = chain.candidates(space, epoch);
        assert_eq!(held.len(), crate::MAX_WRAP_CANDIDATES_PER_EDGE);
        assert!(held[..2].iter().all(|key| key.archived().is_some()));
    }
}
