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
    /// Set for a key opened from a history wrap. Clones keep it, so it cannot be lost by copying.
    walked: Option<WalkedFrom>,
    /// Signer of the account archive entry that contained this key.
    archived: Option<Box<AuthorRef>>,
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
            walked: None,
            archived: None,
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
            walked: None,
            archived: None,
        })
    }

    /// Construct a known `HistoryKey` from persisted or synthetic 32-byte key material.
    ///
    /// Use this only for bytes from [`known_bytes`](Self::known_bytes). Walk again after a
    /// restart to recover [unconfirmed](Self::is_unconfirmed) keys.
    pub fn from_bytes(space: SpaceId, epoch: u64, mut bytes: [u8; HISTORY_KEY_LEN]) -> Self {
        let key = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Self {
            space,
            epoch,
            key,
            walked: None,
            archived: None,
        }
    }

    /// Restore a key saved with [`archived`](Self::archived), naming the signer of its entry.
    /// Restored this way, it can still be disputed by an entry that arrives later.
    pub fn from_archive(
        space: SpaceId,
        epoch: u64,
        bytes: [u8; HISTORY_KEY_LEN],
        signer: AuthorRef,
    ) -> Self {
        let mut key = Self::from_bytes(space, epoch, bytes);
        key.archived = Some(Box::new(signer));
        key
    }

    /// Signer and raw bytes of a key from an account archive entry, for saving both across a
    /// restart. Also available for a disputed key. Treat the bytes as secret.
    pub fn archived(&self) -> Option<(AuthorRef, &[u8])> {
        self.archived
            .as_deref()
            .map(|signer| (*signer, self.key.as_slice()))
    }

    /// An archive entry proves who signed it, not that its key is true. Once two disagree,
    /// neither key is known, and both name their signer.
    fn dispute(&mut self) {
        if let Some(signer) = self.archived.as_deref().copied() {
            self.walked = Some(WalkedFrom {
                entry: signer,
                wrap: signer,
            });
        }
    }

    /// `true` for a key recovered by walking history wraps, or from an account archive entry
    /// that another entry contradicts.
    ///
    /// A wrap proves who signed it, not that its key is the true one. The mark is permanent:
    /// whoever signed a false wrap can also seal an object that opens under the false key, so
    /// opening one object does not show that a key is true for others. Such a key opens
    /// content, but it never replaces a known key and cannot be wrapped or archived.
    pub fn is_unconfirmed(&self) -> bool {
        self.walked.is_some()
    }

    /// Who signed the wraps that led to an unconfirmed key. `None` for a known key.
    pub fn walked_from(&self) -> Option<WalkedFrom> {
        self.walked
    }

    /// The raw key, for saving it across a restart. Treat the returned slice as secret.
    ///
    /// Fails with [`CoreError::HistoryWrapInvalid`] for an
    /// [unconfirmed](Self::is_unconfirmed) key. [`from_bytes`](Self::from_bytes) would turn it
    /// into a known one, which wins over the walk and can be wrapped and archived.
    pub fn known_bytes(&self) -> Result<&[u8], CoreError> {
        if self.is_unconfirmed() {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(&self.key)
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
/// [unconfirmed](HistoryKey::is_unconfirmed) candidates from the history walk or from account
/// archive entries that contradict each other.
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

    /// Store a key. A known key replaces whatever the epoch held. An unconfirmed key joins the
    /// other candidates, dropping the oldest at the limit, and is ignored next to a known key.
    /// For keys from the account archive, use [`insert_archived`](Self::insert_archived),
    /// which also reports a contradiction.
    pub fn insert(&mut self, key: HistoryKey) {
        self.insert_archived(key, &mut crate::VecSink::default());
    }

    /// Store a key from an account archive entry.
    ///
    /// Such a key is known until a second entry names a different one. Then both stay as
    /// unconfirmed candidates, so the content decides and not the order of delivery. A key
    /// from this device's own MLS state is never disputed. A contradiction raises
    /// [`SecurityEvent::HistoryKeyConflict`](crate::SecurityEvent::HistoryKeyConflict) on
    /// every call, so a caller that retries entries has to filter repeats.
    pub fn insert_archived(
        &mut self,
        mut key: HistoryKey,
        sink: &mut dyn crate::SecurityEventSink,
    ) {
        let slot = self.keys.entry((key.space, key.epoch)).or_default();
        if let Some(signer) = key.archived.as_deref().copied() {
            let own = |held: &HistoryKey| !held.is_unconfirmed() && held.archived.is_none();
            let disagrees = slot.iter().any(|held| {
                (own(held) || held.archived.is_some()) && held.as_bytes() != key.as_bytes()
            });
            if disagrees {
                sink.emit(crate::SecurityEvent::HistoryKeyConflict {
                    space: key.space,
                    from_epoch: key.epoch,
                    account: signer.account,
                });
            }
            if slot.iter().any(own) {
                return;
            }
            if disagrees {
                key.dispute();
                slot.iter_mut().for_each(HistoryKey::dispute);
                insert_disputed(slot, key);
                return;
            }
        }
        if !key.is_unconfirmed() {
            slot.clear();
        } else {
            if slot.iter().any(|held| !held.is_unconfirmed()) {
                return;
            }
            // A walk that finds an archive key again must not remove its mark or its place.
            let from_archive = |held: &HistoryKey| held.archived.is_some();
            let same = |held: &HistoryKey| held.as_bytes() == key.as_bytes();
            if slot.iter().any(|held| from_archive(held) && same(held)) {
                return;
            }
            slot.retain(|held| !same(held));
            if slot.len() == crate::MAX_WRAP_CANDIDATES_PER_EDGE {
                match slot.iter().position(|held| !from_archive(held)) {
                    Some(oldest) => slot.remove(oldest),
                    None => return,
                };
            }
        }
        slot.push(key);
    }

    /// The only key held for this epoch, or `None` if there is none or several branches remain.
    /// Check [`HistoryKey::is_unconfirmed`] before relying on it for more than opening content.
    pub fn get(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        match self.candidates(space, epoch) {
            [key] => Some(key),
            _ => None,
        }
    }

    /// Every key that may be the true one for this epoch. Do not save these: use
    /// [`known_keys`](Self::known_keys) for that.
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

    /// All known keys. These are the keys to save across a restart, with
    /// [`HistoryKey::known_bytes`].
    pub fn known_keys(&self) -> impl Iterator<Item = &HistoryKey> {
        self.keys
            .values()
            .flatten()
            .filter(|key| !key.is_unconfirmed())
    }

    /// Nearest known key from which a missing epoch can be reached by walking backward.
    /// Starting from a known key lets a later walk find wraps that were missing before.
    pub fn nearest_at_or_after(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        self.keys
            .range((space, epoch)..=(space, u64::MAX))
            .flat_map(|(_, keys)| keys)
            .find(|key| !key.is_unconfirmed())
    }

    /// Open one authenticated object under every candidate key for its epoch.
    ///
    /// AES-GCM does not commit to its key, so a dishonest author can build an object that opens
    /// under two branches. Refuse it instead of letting the order of the branches decide.
    pub(crate) fn open_with<T>(
        &self,
        space: SpaceId,
        epoch: u64,
        mut open: impl FnMut(&HistoryKey) -> Result<T, CoreError>,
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

/// Add one of several contradictory archive keys. At the limit, a device makes room only
/// while it holds more keys than the new one's signer, so one stolen device cannot push out
/// the keys that other devices signed.
fn insert_disputed(slot: &mut Vec<HistoryKey>, key: HistoryKey) {
    if slot.iter().any(|held| held.as_bytes() == key.as_bytes()) {
        return;
    }
    let device = |key: &HistoryKey| key.archived.as_ref().map(|signer| signer.device);
    let count = |slot: &[HistoryKey], of| slot.iter().filter(|held| device(held) == of).count();
    if slot.len() == crate::MAX_WRAP_CANDIDATES_PER_EDGE {
        let heaviest = (0..slot.len()).max_by_key(|i| count(slot, device(&slot[*i])));
        match heaviest {
            Some(i) if count(slot, device(&slot[i])) > count(slot, device(&key)) + 1 => {
                slot.remove(i);
            }
            _ => return,
        }
    }
    slot.push(key);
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
// TODO(m1): no wrap-repair path exists yet; any future Q1.2 wrap-repair helper must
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
        walked: Some(WalkedFrom {
            entry: newer.walked.map_or(wrap, |from| from.entry),
            wrap,
        }),
        archived: None,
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
            let mut key = HistoryKey::from_bytes(space, 4, [fill; 32]);
            key.walked = Some(WalkedFrom {
                entry: author,
                wrap: author,
            });
            key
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
            assert!(key.known_bytes().is_err());
            let (signer, bytes) = key.archived().unwrap();
            assert_eq!(key.walked_from().unwrap().entry, signer);
            assert_eq!(bytes, key.as_bytes());
        }

        // The own MLS state settles it, and no later entry disputes that key.
        chain.insert(HistoryKey::from_bytes(space, epoch, [0x33; 32]));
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

    #[test]
    fn a_walk_does_not_settle_a_contradiction_in_the_archive() {
        let walked = |fill: u8| {
            let mut key = archived_key(1, fill);
            key.dispute();
            key.archived = None;
            key
        };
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
