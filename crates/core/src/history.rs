//! Epoch history keys, backward wrap chains, and account archive entries (spec 01 and 02).

pub mod author_table;
pub mod bridge;
pub mod lineage_index;
pub mod walk;
pub use crate::authored_index::AuthoredIndexArchive;
use crate::authorship::{
    ciphertext_hash, sign_object, AuthorDirectory, AuthorRef, AuthorSig, ContentAuthorDirectory,
    SignedKind,
};
use crate::{
    check_suite, check_version, decode_exact, labels, AccountId, CoreError, SpaceId,
    GOTTHARD_SUITE, PROTOCOL_VERSION,
};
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

/// Per-epoch history key exported from an MLS group (`H(e)`).
///
/// Intentionally does not implement `Debug` so key material cannot leak in logs or panic messages.
#[derive(Clone)]
pub struct HistoryKey {
    pub space: SpaceId,
    pub epoch: u64,
    key: Zeroizing<Vec<u8>>,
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
        })
    }

    /// Construct a `HistoryKey` from persisted or synthetic 32-byte key material.
    pub fn from_bytes(space: SpaceId, epoch: u64, mut bytes: [u8; HISTORY_KEY_LEN]) -> Self {
        let key = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Self { space, epoch, key }
    }

    /// Read the raw 32-byte history key. Treat the returned slice as secret key material.
    pub fn as_bytes(&self) -> &[u8] {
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
/// Intentionally does not implement `Debug`.
#[derive(Default)]
pub struct HistoryChain {
    keys: BTreeMap<(SpaceId, u64), HistoryKey>,
}

impl HistoryChain {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: HistoryKey) {
        self.keys.insert((key.space, key.epoch), key);
    }

    pub fn get(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        self.keys.get(&(space, epoch))
    }

    /// Nearest locally held key from which a missing epoch can be reached by walking backward.
    pub fn nearest_at_or_after(&self, space: SpaceId, epoch: u64) -> Option<&HistoryKey> {
        self.keys
            .range((space, epoch)..=(space, u64::MAX))
            .next()
            .map(|(_, key)| key)
    }

    pub fn extend(&mut self, keys: impl IntoIterator<Item = HistoryKey>) {
        for key in keys {
            self.insert(key);
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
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
/// Requires `older.space == newer.space` and `newer.epoch == older.epoch + 1`.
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

fn unwrap_one(
    newer: &HistoryKey,
    w: &WrappedHistoryKey,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
) -> Result<(HistoryKey, crate::authorship::AcceptedObject), CoreError> {
    check_version(w.version_tag)?;
    if w.space != newer.space
        || w.to_epoch != newer.epoch
        || w.from_epoch.checked_add(1) != Some(w.to_epoch)
        || newer.key.len() != HISTORY_KEY_LEN
        || w.ct.len() != HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size()
    {
        return Err(CoreError::HistoryWrapInvalid);
    }

    let (info, aad) = wrap_info_and_aad(w.space, w.from_epoch, w.to_epoch)?;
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
    let verified = status.accepted_content()?;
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

    Ok((
        HistoryKey {
            space: w.space,
            epoch: w.from_epoch,
            key: plaintext,
        },
        crate::authorship::AcceptedObject(verified),
    ))
}

fn index_wraps<'a>(
    space: SpaceId,
    down_to: u64,
    newest_epoch: u64,
    wraps: &'a [WrappedHistoryKey],
) -> Result<HashMap<u64, Vec<&'a WrappedHistoryKey>>, CoreError> {
    let mut by_to_epoch: HashMap<u64, Vec<&'a WrappedHistoryKey>> = HashMap::new();
    for w in wraps {
        if w.space != space
            || w.from_epoch.checked_add(1) != Some(w.to_epoch)
            || w.to_epoch <= down_to
            || w.to_epoch > newest_epoch
        {
            continue;
        }
        let bucket = by_to_epoch.entry(w.to_epoch).or_default();
        crate::limits::wrap_candidates(bucket.len() + 1)?;
        bucket.push(w);
    }
    Ok(by_to_epoch)
}

fn unwrap_edge(
    cur: &HistoryKey,
    candidates: &[&WrappedHistoryKey],
    target_epoch: u64,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    mut accepted: impl FnMut(crate::authorship::AcceptedObject),
) -> Result<HistoryKey, CoreError> {
    // Open every candidate on this edge: skip failed candidates (e.g. losing-branch wraps),
    // and reject as a fork if two candidates both open to different keys.
    let mut receipts = Vec::new();
    let mut recovered: Option<HistoryKey> = None;
    let mut last_err: Option<CoreError> = None;
    for w in candidates {
        match unwrap_one(cur, w, crypto, verification) {
            Ok((candidate, receipt)) => {
                receipts.push((*w, receipt));
                if let Some(prev) = &recovered {
                    if prev.as_bytes() != candidate.as_bytes() {
                        return Err(CoreError::HistoryWrapInvalid);
                    }
                } else {
                    recovered = Some(candidate);
                }
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    match recovered {
        Some(key) => {
            for (wrap, receipt) in receipts {
                lineage_index::observe(
                    verification.sink,
                    wrap.space,
                    wrap.from_epoch..=wrap.to_epoch,
                    receipt.0.object_hash,
                    lineage_index::Observation::Accepted,
                )?;
                accepted(receipt);
            }
            Ok(key)
        }
        None => Err(last_err.unwrap_or(CoreError::HistoryGap {
            epoch: target_epoch,
        })),
    }
}

/// Iteratively walk backward from `newest` down to `down_to` (inclusive) using `wraps`.
///
/// Returns `[H(newest.epoch), H(newest.epoch - 1), ..., H(down_to)]`.
/// Filters `wraps` to `newest.space` and valid `(e, e+1)` edges within `(down_to, newest.epoch]`;
/// foreign-space, malformed, or out-of-range wraps are ignored rather than failing the walk.
/// Rejects `wraps.len() > MAX_WRAP_SLICE_PER_CALL` with [`CoreError::LimitExceeded`] so one
/// call cannot be forced to scan an unbounded slice; callers paging across larger histories
/// should use [`HistoryWalker`].
/// On each visited edge, candidates that fail to open (for example from a losing concurrent
/// commit branch) are skipped; if two candidates both open to different keys (a fork), returns
/// [`CoreError::HistoryWrapInvalid`]. If an edge has matching candidates and none open, returns
/// the last failure; if no candidate matches the edge, returns [`CoreError::HistoryGap`].
/// Supply the reader's lineage authority and evidence for the exact retired wraps. Use
/// [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations
/// for the reader's next retirement checkpoint.
pub fn unwrap_chain(
    newest: &HistoryKey,
    wraps: &[WrappedHistoryKey],
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
    verification: &mut WrapVerification<'_, impl AuthorDirectory>,
) -> Result<Vec<HistoryKey>, CoreError> {
    if newest.key.len() != HISTORY_KEY_LEN || down_to > newest.epoch {
        return Err(CoreError::HistoryWrapInvalid);
    }

    // Enforce MAX_HISTORY_WALK and MAX_WRAP_SLICE_PER_CALL per call before scanning or
    // allocating (spec/00 §4). Callers walking further use HistoryWalker.
    let span = newest.epoch - down_to;
    let span_usize = usize::try_from(span).map_err(|_| CoreError::LimitExceeded {
        what: "history edges",
    })?;
    crate::limits::history_walk(span_usize)?;
    crate::limits::wrap_slice(wraps.len())?;

    let by_to_epoch = index_wraps(newest.space, down_to, newest.epoch, wraps)?;

    // Bound pre-allocation by the number of relevant wraps so a large epoch span with
    // missing wraps cannot trigger unbounded allocation.
    let initial_cap = span_usize.min(by_to_epoch.len()).saturating_add(1);
    let mut out = Vec::with_capacity(initial_cap);
    out.push(newest.clone());

    let mut cur_epoch = newest.epoch;
    while cur_epoch > down_to {
        let target_epoch = cur_epoch - 1;
        let candidates = by_to_epoch.get(&cur_epoch).ok_or(CoreError::HistoryGap {
            epoch: target_epoch,
        })?;
        let cur = out.last().ok_or(CoreError::HistoryWrapInvalid)?;
        let next_key = unwrap_edge(cur, candidates, target_epoch, crypto, verification, |_| {})?;
        cur_epoch = next_key.epoch;
        out.push(next_key);
    }

    Ok(out)
}

/// Outcome of one bounded page step in [`HistoryWalker::next_page_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkStep {
    /// Completed a full page and more epochs remain above `down_to`.
    More,
    /// Reached `down_to` cleanly.
    Done,
    /// Stopped at a missing wrap for `epoch` with no pre-populated archived key in `chain`.
    /// All keys recovered before the gap have been inserted into `chain`, and calling
    /// [`HistoryWalker::next_page_into`] again after supplying `epoch` in `chain` resumes from there.
    Gap { epoch: u64 },
}

/// Bounded, resumable backward history walker that pre-filters `wraps` once per walk.
///
/// Each [`next_page`](Self::next_page) or [`next_page_into`](Self::next_page_into) call steps
/// across at most `page_size` edges (default [`crate::MAX_HISTORY_WALK`]), avoiding repeated
/// O(N) slice scans across pages and letting production clients share the same paging and
/// Deny-break bridging logic.
///
/// Intentionally does not implement `Debug` so key material cannot leak in logs or panic messages.
pub struct HistoryWalker<'a> {
    cur: HistoryKey,
    down_to: u64,
    page_size: usize,
    by_to_epoch: HashMap<u64, Vec<&'a WrappedHistoryKey>>,
}

impl<'a> HistoryWalker<'a> {
    /// Create a walker from `newest` down to `down_to` (inclusive), indexing relevant wraps once.
    pub fn new(
        newest: HistoryKey,
        wraps: &'a [WrappedHistoryKey],
        down_to: u64,
    ) -> Result<Self, CoreError> {
        if newest.key.len() != HISTORY_KEY_LEN || down_to > newest.epoch {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let by_to_epoch = index_wraps(newest.space, down_to, newest.epoch, wraps)?;
        Ok(Self {
            cur: newest,
            down_to,
            page_size: crate::MAX_HISTORY_WALK,
            by_to_epoch,
        })
    }

    /// Override the maximum number of edges stepped per page (`1..=MAX_HISTORY_WALK`).
    ///
    /// Returns [`CoreError::LimitExceeded`] if `page_size` is `0` or exceeds
    /// [`crate::MAX_HISTORY_WALK`].
    pub fn with_page_size(mut self, page_size: usize) -> Result<Self, CoreError> {
        if page_size == 0 {
            return Err(CoreError::LimitExceeded {
                what: "history page size",
            });
        }
        crate::limits::history_walk(page_size)?;
        self.page_size = page_size;
        Ok(self)
    }

    /// Current epoch cursor; starts at `newest.epoch` and moves down toward `down_to`.
    pub fn cursor_epoch(&self) -> u64 {
        self.cur.epoch
    }

    /// Target lower-bound epoch (inclusive) for this walk.
    pub fn down_to(&self) -> u64 {
        self.down_to
    }

    /// Returns `true` once the cursor has reached `down_to`.
    pub fn is_done(&self) -> bool {
        self.cur.epoch == self.down_to
    }

    /// Advance backward by at most one bounded page, returning newly unwrapped keys in
    /// descending epoch order `[H(cursor - 1), ..., H(next_cursor)]`, or `Ok(None)` when done.
    ///
    /// Fails with [`CoreError::HistoryGap`] on a missing wrap or [`CoreError::HistoryWrapInvalid`]
    /// on tampered/forked wraps without advancing the cursor.
    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page(
        &mut self,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    ) -> Result<Option<Vec<HistoryKey>>, CoreError> {
        self.next_page_observing(crypto, verification, |_| {})
    }

    /// The callback receives each accepted receipt. To retain it for retirement,
    /// also attach [`Account::lineage_sink`](crate::account::Account::lineage_sink) to the verification context.
    pub fn next_page_observing(
        &mut self,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        mut accepted: impl FnMut(crate::authorship::AcceptedObject),
    ) -> Result<Option<Vec<HistoryKey>>, CoreError> {
        if self.is_done() {
            return Ok(None);
        }
        let target = self
            .cur
            .epoch
            .saturating_sub(self.page_size as u64)
            .max(self.down_to);
        let steps =
            usize::try_from(self.cur.epoch - target).map_err(|_| CoreError::LimitExceeded {
                what: "history edges",
            })?;
        let mut out = Vec::with_capacity(steps.min(self.by_to_epoch.len()));
        let mut cur = self.cur.clone();
        while cur.epoch > target {
            let target_epoch = cur.epoch - 1;
            let candidates = self
                .by_to_epoch
                .get(&cur.epoch)
                .ok_or(CoreError::HistoryGap {
                    epoch: target_epoch,
                })?;
            let next_key = unwrap_edge(
                &cur,
                candidates,
                target_epoch,
                crypto,
                verification,
                &mut accepted,
            )?;
            cur = next_key.clone();
            out.push(next_key);
        }
        self.cur = cur;
        Ok(Some(out))
    }

    /// Advance backward by at most one bounded page, inserting recovered keys into `chain` and
    /// bridging missing wrap edges (such as `Deny` breaks) whenever `chain` already holds an
    /// authenticated archived key for the target epoch.
    ///
    /// Never fabricates wraps. Tampered or forked wraps still fail immediately with
    /// [`CoreError::HistoryWrapInvalid`].
    ///
    /// Progress made before a mid-page [`WalkStep::Gap`] or error (for example a tampered or
    /// forked wrap on a later edge in the page) is kept: keys recovered on earlier edges remain
    /// in `chain` and [`cursor_epoch`](Self::cursor_epoch) stays at the last recovered epoch
    /// (unlike [`next_page`](Self::next_page), which leaves the cursor unchanged on error).
    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page_into(
        &mut self,
        chain: &mut HistoryChain,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
    ) -> Result<WalkStep, CoreError> {
        self.next_page_into_observing(chain, crypto, verification, |_| {})
    }

    /// For retired wraps, supply each object’s coverage with
    /// [`with_retired_objects`](crate::authorship::ContentAuthorDirectory::with_retired_objects).
    /// Use [`Account::lineage_sink`](crate::account::Account::lineage_sink) to record live observations.
    pub fn next_page_into_observing(
        &mut self,
        chain: &mut HistoryChain,
        crypto: &impl OpenMlsCrypto,
        verification: &mut WrapVerification<'_, impl AuthorDirectory>,
        mut accepted: impl FnMut(crate::authorship::AcceptedObject),
    ) -> Result<WalkStep, CoreError> {
        if chain.get(self.cur.space, self.cur.epoch).is_none() {
            chain.insert(self.cur.clone());
        }
        if self.is_done() {
            return Ok(WalkStep::Done);
        }
        for _ in 0..self.page_size {
            if self.is_done() {
                return Ok(WalkStep::Done);
            }
            let target_epoch = self.cur.epoch - 1;
            if let Some(candidates) = self.by_to_epoch.get(&self.cur.epoch) {
                let next_key = unwrap_edge(
                    &self.cur,
                    candidates,
                    target_epoch,
                    crypto,
                    verification,
                    &mut accepted,
                )?;
                chain.insert(next_key.clone());
                self.cur = next_key;
            } else if let Some(archived) = chain.get(self.cur.space, target_epoch).cloned() {
                if archived.key.len() != HISTORY_KEY_LEN {
                    return Err(CoreError::HistoryWrapInvalid);
                }
                self.cur = archived;
            } else {
                return Ok(WalkStep::Gap {
                    epoch: target_epoch,
                });
            }
        }
        if self.is_done() {
            Ok(WalkStep::Done)
        } else {
            Ok(WalkStep::More)
        }
    }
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
    if account_key.key.len() != HISTORY_KEY_LEN || space_key.key.len() != HISTORY_KEY_LEN {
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
    let key = HistoryKey::from_bytes(payload.space_id, payload.epoch, payload.history_key);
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
    let account_key =
        history
            .get(signing_group.id(), entry.account_epoch)
            .ok_or(CoreError::HistoryGap {
                epoch: entry.account_epoch,
            })?;
    let (key, group_info) = decrypt_archive_with_key(crypto, &info, &aad, account_key, entry)?;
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
    fn two_valid_signed_wraps_disagree_is_fork() {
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

        // Two valid wraps opening to different keys on the same edge are a fork (spec/01 Q1.2).
        let w_fork = wrap(&h0_fork, &h1, &p, device.signer(), device.author_ref(0)).unwrap();
        assert_eq!(
            unwrap_chain(
                &h1,
                &[w_a.clone(), w_fork],
                0,
                p.crypto(),
                &mut WrapFixture::new(&device, h1.space).verification()
            )
            .err(),
            Some(CoreError::HistoryWrapInvalid)
        );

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
            crate::account::Account::create(&p, &dev, rec_pk, rec_seal_pk, None, now).unwrap();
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
}
