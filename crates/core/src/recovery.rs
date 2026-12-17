//! Recovery with the printed recovery code (spec/02-device-group.md).

use crate::{
    account::{check_members, entry_for, Account, HYBRID_LEN},
    check_version, decode_exact,
    device::{identity_of, Device, SignatureKeyPair},
    events::{NoopSink, SecurityEventSink},
    generate_recovery_key,
    history::{HistoryChain, HistoryKey, HISTORY_KEY_LEN},
    labels, limits,
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, RosterView,
        SignedRoster, SignerKind,
    },
    trial::{AccountReceiveStorage, ReceiveProvider},
    AccountId, AdmissionReason, CoreError, DeviceId, RecoveryCode, SpaceId, TimeSample,
    GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls::prelude::*;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    random::OpenMlsRand,
    types::{HpkeCiphertext, HpkeKeyPair},
    OpenMlsProvider,
};
use tls_codec::{Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice, VLBytes};
use zeroize::{Zeroize, Zeroizing};

mod escrow;
pub(crate) use escrow::list_mismatch;
pub use escrow::{
    check_escrow_usable, open_released_history_seal, open_released_history_seal_with_keypair,
    open_tenant_history_seal, EscrowRequest, EscrowState,
};

/// Which R1 tier a [`RecoverySeal`] carries (spec/02 "R1: immediate and history tiers").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SealKind {
    /// The account `GroupInfo` (plus optional single-person-space GroupInfos), no history key.
    Immediate = 1,
    /// `H_acct` and the per-device authored-index roots, HPKE-sealed and then wrapped under
    /// the escrow share's `K_esc`.
    History = 2,
}

impl tls_codec::Size for SealKind {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}
impl Serialize for SealKind {
    fn tls_serialize<W: std::io::Write>(&self, out: &mut W) -> Result<usize, tls_codec::Error> {
        (*self as u8).tls_serialize(out)
    }
}
impl tls_codec::Deserialize for SealKind {
    fn tls_deserialize<R: std::io::Read>(r: &mut R) -> Result<Self, tls_codec::Error> {
        match u8::tls_deserialize(r)? {
            1 => Ok(Self::Immediate),
            2 => Ok(Self::History),
            _ => Err(tls_codec::Error::InvalidInput),
        }
    }
}

/// R1 recovery seal (spec/02, GOT-42 G2/G3), sealed to the roster's `recovery_seal_key`
/// (or `tenant_seal_key`).
///
/// For [`SealKind::Immediate`], `kem_output`/`ciphertext` are the HPKE output. For
/// [`SealKind::History`], `kem_output` is empty and `ciphertext` is
/// `nonce[12] ‖ AEAD(K_esc, tls(HpkeCiphertext))`.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct RecoverySeal {
    pub version_tag: u16,
    pub kind: SealKind,
    pub account: AccountId,
    pub account_group: SpaceId,
    pub account_epoch: u64,
    pub kem_output: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// One device's authored-index commitment in the history tier (spec/02 Q2.16 round 2).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct IndexCommitment {
    pub device: DeviceId,
    pub root: [u8; 32],
    pub count: u64,
}

/// Escrow share the sealing device uploads to the server, bound to `(account, account_epoch)`.
///
/// Intentionally does not implement `Debug`: `share` is secret.
pub struct EscrowUpload {
    pub account: AccountId,
    pub account_epoch: u64,
    pub share: Zeroizing<[u8; ESCROW_SHARE_LEN]>,
}

/// Both R1 tiers for one account epoch, plus the escrow share for the history tier.
pub struct RecoverySeals {
    pub immediate: RecoverySeal,
    pub history: RecoverySeal,
    pub escrow: EscrowUpload,
}

/// Contents of an opened immediate-tier seal. There is no history key in this tier.
///
/// Intentionally does not implement `Debug`: the account `GroupInfo` is confidential (D-021).
///
/// `space_group_infos` are **not** binding-checked here: a caller must check each entry with
/// [`crate::wire::check_optional_group_info_binding`] against the space id and epoch it
/// expects before using it.
pub struct ImmediateOpened {
    pub account_group: SpaceId,
    pub account_epoch: u64,
    pub group_info: Vec<u8>,
    pub space_group_infos: Vec<Vec<u8>>,
}

/// Most single-person-space GroupInfos one immediate-tier seal may carry (spec/02 R1).
pub const MAX_RECOVERY_SPACE_GROUP_INFOS: usize = 64;

/// Length of the escrow share (32 fresh bytes per history-tier seal).
pub const ESCROW_SHARE_LEN: usize = 32;
const NONCE_LEN: usize = 12;

#[derive(TlsSerialize, TlsSize)]
struct RecoverySealInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    kind: SealKind,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct RecoverySealAad {
    version: u16,
    kind: SealKind,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct EscrowKeyInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
    purpose: VLByteSlice<'a>,
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct RecoveryImmediatePayload {
    account_group: SpaceId,
    account_epoch: u64,
    group_info: Vec<u8>,
    space_group_infos: Vec<VLBytes>,
}

#[derive(TlsDeserialize, TlsSize)]
struct RecoveryHistoryPayload {
    history_key: [u8; HISTORY_KEY_LEN],
    account_epoch: u64,
    index_roots: Vec<IndexCommitment>,
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct SealedInner {
    kem_output: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("recovery operation failed")
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    limits::wire(value.tls_serialized_len())?;
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn recovery_seal_info_and_aad(
    kind: SealKind,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let info = encode(&RecoverySealInfo {
        label: VLByteSlice(labels::RECOVERY_BIND.as_bytes()),
        version: PROTOCOL_VERSION,
        kind,
        account,
        account_group,
        account_epoch,
    })?;
    let aad = encode(&RecoverySealAad {
        version: PROTOCOL_VERSION,
        kind,
        account,
        account_group,
        account_epoch,
    })?;
    Ok((info, aad))
}

fn escrow_key(
    crypto: &impl OpenMlsCrypto,
    share: &[u8; ESCROW_SHARE_LEN],
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let info = encode(&EscrowKeyInfo {
        label: VLByteSlice(labels::RECOVERY_BIND.as_bytes()),
        version: PROTOCOL_VERSION,
        account,
        account_group,
        account_epoch,
        purpose: VLByteSlice(b"escrow"),
    })?;
    let k = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            share,
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(mls)?;
    Ok(Zeroizing::new(k.as_slice().to_vec()))
}

/// Strictly ascending by device (so unique), at most `MAX_DEVICES_PER_ACCOUNT`; else `Codec`.
fn check_space_group_infos<T: AsRef<[u8]>>(infos: &[T]) -> Result<(), CoreError> {
    if infos.len() > MAX_RECOVERY_SPACE_GROUP_INFOS {
        return Err(CoreError::Codec);
    }
    for gi in infos {
        limits::wire(gi.as_ref().len())?;
    }
    Ok(())
}

fn check_index_roots(roots: &[IndexCommitment]) -> Result<(), CoreError> {
    if roots.len() > crate::MAX_DEVICES_PER_ACCOUNT {
        return Err(CoreError::Codec);
    }
    if roots.windows(2).any(|w| match w {
        [a, b] => a.device >= b.device,
        _ => false,
    }) {
        return Err(CoreError::Codec);
    }
    Ok(())
}

fn hpke_seal_parts(
    crypto: &impl OpenMlsCrypto,
    recipient: &[u8],
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let sealed = crypto
        .hpke_seal(GOTTHARD_SUITE.hpke_config(), recipient, info, aad, pt)
        .map_err(mls)?;
    let kem_output = sealed.kem_output.as_slice().to_vec();
    let ciphertext = sealed.ciphertext.as_slice().to_vec();
    limits::wire(kem_output.len())?;
    limits::wire(ciphertext.len())?;
    Ok((kem_output, ciphertext))
}

/// Seal both R1 tiers for `account_key`'s epoch to `seal_key` (the roster's
/// `recovery_seal_key`, or `tenant_seal_key` for the tenant seal).
///
/// The immediate tier carries `account_group_info` (and `space_group_infos`) and **no**
/// history key. The history tier carries `H_acct`, the epoch and `index_roots`, HPKE-sealed
/// and then AEAD-wrapped under `K_esc` derived from a fresh 32-byte escrow share.
pub fn seal_account_for_recovery(
    p: &impl OpenMlsProvider,
    account: AccountId,
    seal_key: &[u8],
    account_key: &HistoryKey,
    account_group_info: &[u8],
    space_group_infos: &[Vec<u8>],
    index_roots: &[IndexCommitment],
) -> Result<RecoverySeals, CoreError> {
    if seal_key.len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    limits::wire(account_group_info.len())?;
    check_space_group_infos(space_group_infos)?;
    check_index_roots(index_roots)?;
    let crypto = p.crypto();
    let group = account_key.space;
    let epoch = account_key.epoch;

    // Immediate tier: GroupInfo(s) only.
    let immediate_pt = encode(&RecoveryImmediatePayload {
        account_group: group,
        account_epoch: epoch,
        group_info: account_group_info.to_vec(),
        space_group_infos: space_group_infos
            .iter()
            .map(|g| VLBytes::from(g.clone()))
            .collect(),
    })?;
    let (info, aad) = recovery_seal_info_and_aad(SealKind::Immediate, account, group, epoch)?;
    let (kem_output, ciphertext) = hpke_seal_parts(crypto, seal_key, &info, &aad, &immediate_pt)?;
    let immediate = RecoverySeal {
        version_tag: PROTOCOL_VERSION,
        kind: SealKind::Immediate,
        account,
        account_group: group,
        account_epoch: epoch,
        kem_output,
        ciphertext,
    };

    // History tier: H_acct ‖ epoch ‖ index roots, HPKE then AEAD under K_esc.
    let mut key_arr = Zeroizing::new([0u8; HISTORY_KEY_LEN]);
    let key_bytes = account_key.as_bytes();
    if key_bytes.len() != HISTORY_KEY_LEN {
        return Err(CoreError::HistoryWrapInvalid);
    }
    key_arr.copy_from_slice(key_bytes);
    // tls(RecoveryHistoryPayload): history_key[32] ‖ uint64 account_epoch ‖ index_roots<V>.
    let roots = index_roots.to_vec();
    let mut history_pt = Zeroizing::new(Vec::with_capacity(
        HISTORY_KEY_LEN + 8 + roots.tls_serialized_len(),
    ));
    history_pt.extend_from_slice(key_arr.as_slice());
    epoch
        .tls_serialize(&mut *history_pt)
        .map_err(|_| CoreError::Codec)?;
    roots
        .tls_serialize(&mut *history_pt)
        .map_err(|_| CoreError::Codec)?;
    limits::wire(history_pt.len())?;
    let (info, aad) = recovery_seal_info_and_aad(SealKind::History, account, group, epoch)?;
    let (kem_output, ciphertext) = hpke_seal_parts(crypto, seal_key, &info, &aad, &history_pt)?;
    let inner = encode(&SealedInner {
        kem_output,
        ciphertext,
    })?;
    let share: Zeroizing<[u8; ESCROW_SHARE_LEN]> = Zeroizing::new(
        p.rand()
            .random_array()
            .map_err(|_| CoreError::Mls("escrow share generation failed"))?,
    );
    let k_esc = escrow_key(crypto, &share, account, group, epoch)?;
    let nonce: [u8; NONCE_LEN] = p
        .rand()
        .random_array()
        .map_err(|_| CoreError::Mls("escrow nonce generation failed"))?;
    let ct = crypto
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_esc.as_slice(),
            &inner,
            &nonce,
            &aad,
        )
        .map_err(mls)?;
    let mut outer = Vec::with_capacity(NONCE_LEN + ct.len());
    outer.extend_from_slice(&nonce);
    outer.extend_from_slice(&ct);
    limits::wire(outer.len())?;
    let history = RecoverySeal {
        version_tag: PROTOCOL_VERSION,
        kind: SealKind::History,
        account,
        account_group: group,
        account_epoch: epoch,
        kem_output: Vec::new(),
        ciphertext: outer,
    };

    Ok(RecoverySeals {
        immediate,
        history,
        escrow: EscrowUpload {
            account,
            account_epoch: epoch,
            share,
        },
    })
}

fn check_outer(
    seal: &RecoverySeal,
    kind: SealKind,
    expected_account: AccountId,
) -> Result<(), CoreError> {
    check_version(seal.version_tag)?;
    limits::wire(seal.kem_output.len())?;
    limits::wire(seal.ciphertext.len())?;
    if seal.kind != kind || seal.account != expected_account {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    Ok(())
}

fn hpke_open_parts(
    crypto: &impl OpenMlsCrypto,
    kp: &HpkeKeyPair,
    kem_output: Vec<u8>,
    ciphertext: Vec<u8>,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let input = HpkeCiphertext {
        kem_output: VLBytes::from(kem_output),
        ciphertext: VLBytes::from(ciphertext),
    };
    Ok(Zeroizing::new(
        crypto
            .hpke_open(GOTTHARD_SUITE.hpke_config(), &input, &kp.private, info, aad)
            .map_err(|_| CoreError::RecoveryKeyMismatch)?,
    ))
}

/// Open an immediate-tier [`RecoverySeal`] with the printed recovery code alone.
///
/// Keeps the F1 binding: the GroupInfo's `(group_id, epoch)` must equal the seal's.
pub fn open_immediate_seal(
    code: &RecoveryCode,
    seal: &RecoverySeal,
    expected_account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> Result<ImmediateOpened, CoreError> {
    let kp = code.seal_keypair(expected_account, crypto)?;
    open_immediate_seal_with_keypair(&kp, seal, expected_account, crypto)
}

/// Open an immediate-tier seal with an explicit HPKE keypair (tenant seals, T10/T11).
pub fn open_immediate_seal_with_keypair(
    kp: &HpkeKeyPair,
    seal: &RecoverySeal,
    expected_account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> Result<ImmediateOpened, CoreError> {
    check_outer(seal, SealKind::Immediate, expected_account)?;
    let (info, aad) = recovery_seal_info_and_aad(
        SealKind::Immediate,
        expected_account,
        seal.account_group,
        seal.account_epoch,
    )?;
    let pt = hpke_open_parts(
        crypto,
        kp,
        seal.kem_output.clone(),
        seal.ciphertext.clone(),
        &info,
        &aad,
    )?;
    let payload: RecoveryImmediatePayload =
        decode_exact(&pt).map_err(|_| CoreError::RecoveryKeyMismatch)?;
    if payload.account_group != seal.account_group
        || payload.account_epoch != seal.account_epoch
        || limits::wire(payload.group_info.len()).is_err()
        || check_space_group_infos(&payload.space_group_infos).is_err()
        || crate::wire::check_optional_group_info_binding(
            &payload.group_info,
            seal.account_group,
            seal.account_epoch,
        )
        .is_err()
    {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    Ok(ImmediateOpened {
        account_group: payload.account_group,
        account_epoch: payload.account_epoch,
        group_info: payload.group_info,
        space_group_infos: payload
            .space_group_infos
            .into_iter()
            .map(|g| g.as_slice().to_vec())
            .collect(),
    })
}

/// Open a history-tier [`RecoverySeal`] with the printed recovery code **and** the released
/// escrow share. The code alone cannot open it. Verifies the outer AEAD before HPKE.
///
/// `immediate` is the opened immediate tier that recovery actually used: the history tier
/// must name the same `(account_group, account_epoch)` (F1, spec/02 Q2.16), so a server
/// cannot roll recovery back to an older history seal. A mismatch gives
/// [`CoreError::RecoveryKeyMismatch`] before any cryptography.
pub fn open_history_seal(
    code: &RecoveryCode,
    share: &[u8; ESCROW_SHARE_LEN],
    seal: &RecoverySeal,
    immediate: &ImmediateOpened,
    expected_account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
    let kp = code.seal_keypair(expected_account, crypto)?;
    open_history_seal_with_keypair(&kp, share, seal, immediate, expected_account, crypto)
}

/// Open a history-tier seal with an explicit HPKE keypair (tenant seals, T10/T11).
/// Same `immediate` binding as [`open_history_seal`].
pub fn open_history_seal_with_keypair(
    kp: &HpkeKeyPair,
    share: &[u8; ESCROW_SHARE_LEN],
    seal: &RecoverySeal,
    immediate: &ImmediateOpened,
    expected_account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
    check_outer(seal, SealKind::History, expected_account)?;
    if seal.account_group != immediate.account_group
        || seal.account_epoch != immediate.account_epoch
    {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    if !seal.kem_output.is_empty()
        || seal.ciphertext.len() < NONCE_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size()
    {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    let Some((nonce, ct)) = seal.ciphertext.split_at_checked(NONCE_LEN) else {
        return Err(CoreError::RecoveryKeyMismatch);
    };
    let (info, aad) = recovery_seal_info_and_aad(
        SealKind::History,
        expected_account,
        seal.account_group,
        seal.account_epoch,
    )?;
    let k_esc = escrow_key(
        crypto,
        share,
        expected_account,
        seal.account_group,
        seal.account_epoch,
    )?;
    let inner = crypto
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_esc.as_slice(),
            ct,
            nonce,
            &aad,
        )
        .map_err(|_| CoreError::RecoveryKeyMismatch)?;
    let inner: SealedInner = decode_exact(&inner).map_err(|_| CoreError::RecoveryKeyMismatch)?;
    let pt = hpke_open_parts(crypto, kp, inner.kem_output, inner.ciphertext, &info, &aad)?;
    let mut payload: RecoveryHistoryPayload = decode_exact(&pt).map_err(|_| CoreError::Codec)?;
    if payload.account_epoch != seal.account_epoch {
        payload.history_key.zeroize();
        return Err(CoreError::RecoveryKeyMismatch);
    }
    if let Err(e) = check_index_roots(&payload.index_roots) {
        payload.history_key.zeroize();
        return Err(e);
    }
    let key = HistoryKey::restore(
        seal.account_group,
        payload.account_epoch,
        crate::history::KeyOrigin::Own,
        payload.history_key,
    );
    payload.history_key.zeroize();
    Ok((key, payload.index_roots))
}

/// Inspect a serialized MLS `GroupInfo` (after wire and ratchet-tree limit checks) and return
/// `true` iff every leaf in its ratchet tree belongs to `account`.
pub fn is_single_account_group_info(
    group_info: &[u8],
    account: AccountId,
) -> Result<bool, CoreError> {
    let gi = crate::wire::decode_group_info(group_info, crate::MAX_GROUP_LEAVES)?;
    let tree = gi
        .extensions()
        .ratchet_tree()
        .ok_or(CoreError::Codec)?
        .ratchet_tree();
    let mut saw_any = false;
    for leaf in tree.leaves() {
        let (owner, _) = identity_of(leaf.credential())?;
        if owner != account {
            return Ok(false);
        }
        saw_any = true;
    }
    Ok(saw_any)
}

/// Whether the account group in an opened copy has a device that no list in `chain` names. The
/// server is then not showing every list, and [`complete_recovery`] would refuse the copy after
/// the wait. Ask this before publishing the recovery.
pub fn copy_names_unlisted_device(
    copy: &ImmediateOpened,
    chain: &[SignedRoster],
) -> Result<bool, CoreError> {
    let gi = crate::wire::decode_group_info(&copy.group_info, crate::MAX_DEVICES_PER_ACCOUNT)?;
    let tree = gi
        .extensions()
        .ratchet_tree()
        .ok_or(CoreError::Codec)?
        .ratchet_tree();
    let listed = |device| {
        chain
            .iter()
            .any(|list| list.roster.devices.iter().any(|d| d.device == device))
    };
    for leaf in crate::wire::ratchet_tree_leaves(tree)? {
        if !listed(identity_of(leaf.credential)?.1) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Start account recovery with the printed recovery code (spec/02).
///
/// Verifies `chain`, binds `code` to the tip's `user_recovery` key, builds roster `n+1` with
/// `devices = [new_device]` and a freshly generated recovery code (preserving any tenant
/// recovery configuration), signs it with the old code, and returns `(signed_next, new_code)`.
pub fn start_recovery(
    p: &impl OpenMlsProvider,
    code: &RecoveryCode,
    chain: &[SignedRoster],
    new_device: &Device,
    now: TimeSample,
) -> Result<(SignedRoster, RecoveryCode), CoreError> {
    let view = RosterView::from_history(chain, now, p.crypto())?;
    let tip = view.tip();
    let account = tip.roster.account;
    if new_device.account != account {
        return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
    }

    let user_recovery = tip
        .roster
        .recovery_signers
        .iter()
        .find(|r| r.kind == RecoverySignerKind::UserRecovery)
        .ok_or(CoreError::RecoveryKeyMismatch)?;
    let recovery_signer = code.bind(&user_recovery.signature_key, p.crypto())?;

    let (new_code, new_recovery_pk) = generate_recovery_key(p)?;
    let new_seal_pk = new_code.seal_keypair(account, p.crypto())?.public;
    let mut recovery_signers = vec![RecoverySigner {
        kind: RecoverySignerKind::UserRecovery,
        signature_key: new_recovery_pk,
        threshold: 1,
        tenant_policy: None,
    }];
    for r in &tip.roster.recovery_signers {
        if r.kind == RecoverySignerKind::TenantRecovery {
            recovery_signers.push(r.clone());
        }
    }

    let next_version = tip
        .roster
        .version
        .checked_add(1)
        .ok_or(CoreError::RosterChainMissing)?;
    let mut removals: Vec<_> = tip
        .roster
        .devices
        .iter()
        .filter(|d| d.device != new_device.id)
        .map(crate::roster::RemovalSeal::unsealed)
        .collect();
    removals.sort_by_key(|s| s.device);
    let next = DeviceRoster {
        version_tag: PROTOCOL_VERSION,
        account,
        version: next_version,
        prev: tip.hash(p.crypto())?,
        devices: vec![RosterEntry {
            device: new_device.id,
            signature_key: new_device.public_key().to_vec(),
            added_at: now.wall_secs,
        }],
        recovery_signers,
        recovery_seal_key: new_seal_pk,
        tenant_seal_key: tip.roster.tenant_seal_key.clone(),
        recovery_mode: Default::default(),
        removals,
    };
    let signed = next.sign(&recovery_signer, SignerKind::Recovery)?;
    Ok((signed, new_code))
}

/// Business admin recovery, step 4 (spec/03, GOT-42 G4): the admin device builds roster `n+1`
/// from the person's latest effective roster with `devices = [new_device]`, keeping every
/// recovery signer (and so the tenant policy) and both seal keys, and signs it with the tenant
/// recovery key. Keeping them is what lets an `immediate` policy apply it at once; a roster
/// that changes them stays a delayed recovery.
///
/// `tenant_signer` must be the `tenant_recovery` signer of the tip, else
/// [`CoreError::RosterUnauthorisedSigner`]. The admin writes the change-log entry before
/// calling this; the pairing that delivered `new_device` is the caller's.
pub fn start_tenant_recovery(
    p: &impl OpenMlsProvider,
    tenant_signer: &SignatureKeyPair,
    chain: &[SignedRoster],
    new_device: &Device,
    now: TimeSample,
) -> Result<SignedRoster, CoreError> {
    let view = RosterView::from_history(chain, now, p.crypto())?;
    let tip = view.tip();
    let account = tip.roster.account;
    if new_device.account != account {
        return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
    }
    if !tip.roster.recovery_signers.iter().any(|r| {
        r.kind == RecoverySignerKind::TenantRecovery && r.signature_key == tenant_signer.public()
    }) {
        return Err(CoreError::RosterUnauthorisedSigner);
    }
    let mut next = tip.roster.clone();
    next.version = next
        .version
        .checked_add(1)
        .ok_or(CoreError::RosterChainMissing)?;
    next.prev = tip.hash(p.crypto())?;
    next.devices = vec![RosterEntry {
        device: new_device.id,
        signature_key: new_device.public_key().to_vec(),
        added_at: now.wall_secs,
    }];
    // T6: every dropped device gets an unsealed removal seal, sorted by device.
    let mut removals: Vec<_> = tip
        .roster
        .devices
        .iter()
        .filter(|d| d.device != new_device.id)
        .map(crate::roster::RemovalSeal::unsealed)
        .collect();
    removals.sort_by_key(|s| s.device);
    next.removals = removals;
    next.sign(tenant_signer, SignerKind::Recovery)
}

/// Observe a tenant-signed recovery roster on the new device (GOT-42 G4). Under an `immediate`
/// policy of the effective parent it is installed at once (`TenantRecoveryApplied`); otherwise
/// it is pending as any recovery. Then call [`complete_recovery`] as for a code recovery.
pub fn observe_tenant_recovery(
    chain: &[SignedRoster],
    proposal: SignedRoster,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<RosterView, CoreError> {
    let mut view = RosterView::from_history(chain, now, crypto)?;
    let parent = view.tip().roster.clone();
    if proposal.signer_kind != SignerKind::Recovery
        || !parent.recovery_signers.iter().any(|r| {
            r.kind == RecoverySignerKind::TenantRecovery && r.signature_key == proposal.signer_key
        })
    {
        return Err(CoreError::RosterUnauthorisedSigner);
    }
    match view.apply_with_events(proposal.clone(), now, crypto, sink)? {
        RosterChange::PendingRecovery { .. } => Ok(view),
        RosterChange::Applied if view.tip() == &proposal => Ok(view),
        RosterChange::BroadcastPendingVeto(_) => Err(CoreError::PendingVetoed),
        RosterChange::RecoveryCancelled => Err(CoreError::RecoveryCancelled),
        RosterChange::Applied | RosterChange::AppliedDespiteVeto => Err(CoreError::RosterFork),
    }
}

/// Build a local [`RosterView`] from the settled `chain` and observe `proposal` at `now`,
/// recording the two-clock `first_seen` timestamp and emitting `SecurityEvent::RecoveryPending`.
pub fn observe_recovery(
    chain: &[SignedRoster],
    proposal: SignedRoster,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<RosterView, CoreError> {
    let mut view = RosterView::from_history(chain, now, crypto)?;
    match view.apply_with_events(proposal, now, crypto, sink)? {
        RosterChange::PendingRecovery { .. } => Ok(view),
        RosterChange::BroadcastPendingVeto(_) => Err(CoreError::PendingVetoed),
        RosterChange::RecoveryCancelled => Err(CoreError::RecoveryCancelled),
        RosterChange::Applied | RosterChange::AppliedDespiteVeto => Err(CoreError::RosterFork),
    }
}

/// Complete account recovery once both wall and elapsed clocks have passed `RECOVERY_DELAY_SECS`.
///
/// Convenience wrapper over [`complete_recovery_with_events`] using a no-op event sink.
/// Callers should immediately seal the recovered state through [`crate::store::StateStore`]
/// (spec/07) right after completion so the recovered `RosterView` and cool-off timers are
/// durably protected against rollback.
#[allow(clippy::too_many_arguments)]
pub fn complete_recovery<P: OpenMlsProvider>(
    p: &P,
    new_device: &Device,
    view: &mut RosterView,
    updates: &[SignedRoster],
    account_group_info: &[u8],
    expected_group: SpaceId,
    expected_epoch: u64,
    now: TimeSample,
) -> Result<(Account, Vec<Vec<u8>>), CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    complete_recovery_with_events(
        p,
        new_device,
        view,
        updates,
        account_group_info,
        expected_group,
        expected_epoch,
        now,
        &mut NoopSink,
    )
}

/// Complete account recovery, reporting transitions (`RecoveryCompleted`, `RecoveryCancelled`,
/// `DeviceAdded`, `DeviceInCoolOff`) to `sink`.
///
/// Callers MUST apply any incoming [`crate::roster::PendingVetoMessage`]s from the veto channel
/// via [`RosterView::apply_pending_veto`] before calling this function. `updates` carries genuine
/// ordinary successor rosters (which may also supersede the pending recovery):
/// - An invalid entry is skipped; one that shows a fork or a missing list is an error (spec/02,
///   "Reading a published log").
/// - If a surviving device vetoed or superseded the recovery: returns [`CoreError::RecoveryCancelled`].
/// - If the two-clock 72 h delay has not yet elapsed: returns
///   [`CoreError::RecoveryNotYetEffective`] with the earliest wall-clock bound.
/// - Otherwise joins the account group by external commit and commits the removal of every leaf
///   not listed in the new effective roster, returning `(Account, commits)`.
///
/// Callers should immediately capture [`Account::snapshot`] and persist it through
/// [`crate::store::StateStore`] (spec/07) right after completion so the recovered `RosterView`,
/// two-clock state, and new-device cool-off baseline survive restarts without cold replay.
#[allow(clippy::too_many_arguments)]
pub fn complete_recovery_with_events<P: OpenMlsProvider>(
    p: &P,
    new_device: &Device,
    view: &mut RosterView,
    updates: &[SignedRoster],
    account_group_info: &[u8],
    expected_group: SpaceId,
    expected_epoch: u64,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
) -> Result<(Account, Vec<Vec<u8>>), CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    limits::wire(account_group_info.len())?;
    // The version this recovery started from. The recovery can take effect while a veto message or
    // an update is applied, and a list that competes with it must still be seen then.
    let tip = view.tip();
    let in_effect = tip.signer_kind == SignerKind::Recovery
        && tip.roster.devices.iter().any(|d| d.device == new_device.id);
    let settled = tip.roster.version - u64::from(in_effect && tip.roster.version > 0);
    let account = tip.roster.account;
    let newer = || {
        updates
            .iter()
            .filter(|u| u.roster.account == account && u.roster.version > settled)
    };

    let mut index = Default::default();
    for update in newer() {
        // Before applying: even a refused list moves the clock, the recovery then takes effect,
        // and a genuine cancellation behind it would look old.
        if view.may_skip(update, &mut index, p.crypto())? {
            continue;
        }
        match view.apply_with_events(update.clone(), now, p.crypto(), sink) {
            Ok(RosterChange::BroadcastPendingVeto(_)) => return Err(CoreError::PendingVetoed),
            Ok(RosterChange::RecoveryCancelled) => return Err(CoreError::RecoveryCancelled),
            Ok(RosterChange::AppliedDespiteVeto) => return Err(CoreError::RosterFork),
            Ok(RosterChange::PendingRecovery { .. }) => {}
            Ok(RosterChange::Applied) => {}
            Err(CoreError::RosterRollback { .. }) => {}
            Err(err) => return Err(err),
        }
    }

    let _ = view.effective_with_events(now, p.crypto(), sink);
    if let Some((_, at)) = view.pending() {
        return Err(CoreError::RecoveryNotYetEffective { at });
    }

    let effective = view.effective(now).clone();
    if entry_for(
        &new_device.credential_with_key().credential,
        new_device.public_key(),
        &effective,
    )
    .is_err()
    {
        return Err(CoreError::RecoveryCancelled);
    }

    let gi = crate::wire::decode_group_info(account_group_info, crate::MAX_DEVICES_PER_ACCOUNT)?;
    let gi_id = SpaceId::from_group_id(gi.group_id())?;
    if gi_id != expected_group || gi.epoch().as_u64() != expected_epoch {
        return Err(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed,
        ));
    }
    if MlsGroup::load(p.storage(), gi.group_id())
        .map_err(mls)?
        .is_some()
    {
        return Err(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed,
        ));
    }
    // Authenticate the GroupInfo signer leaf against the current effective
    // roster (or, only when the current roster was installed by Recovery, its
    // immediate predecessor), and non-signer leaves against roster history.
    let signer_idx = crate::wire::group_info_signer(&gi)?;
    let tree = gi
        .extensions()
        .ratchet_tree()
        .ok_or(CoreError::Codec)?
        .ratchet_tree();
    let mut seen = std::collections::BTreeSet::new();
    let mut saw_signer = false;
    for leaf in crate::wire::ratchet_tree_leaves(tree)? {
        let (owner, device_id) = identity_of(leaf.credential)?;
        if owner != effective.account {
            return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
        }
        if !seen.insert(device_id) {
            return Err(CoreError::AdmissionDenied(
                AdmissionReason::IncompleteDeviceSet,
            ));
        }
        if leaf.index == signer_idx {
            crate::policy::check_group_info_signer(
                view,
                effective.account,
                device_id,
                leaf.signature_key,
                now,
                true,
            )?;
            saw_signer = true;
        } else {
            crate::policy::check_archived_leaf(
                view,
                effective.account,
                device_id,
                leaf.signature_key,
                now,
            )?;
        }
    }
    if !saw_signer || seen.is_empty() {
        return Err(CoreError::Codec);
    }

    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    // An error leaves nothing stored, so the caller can try again.
    let (group, id, history, commits) = p.storage().with_account_transaction(p, |storage| {
        let p = &ReceiveProvider {
            provider: p,
            storage,
        };
        let (mut group, bundle) = MlsGroup::external_commit_builder()
            .with_config(config)
            // As in `wire::stage_welcome`: a silent device's expired package blocks nobody.
            .skip_lifetime_validation()
            .build_group(p, gi, new_device.credential_with_key())
            .map_err(mls)?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(crate::space::capabilities())
                    .build(),
            )
            .load_psks(p.storage())
            .map_err(mls)?
            .build(p.rand(), p.crypto(), new_device.signer(), |_| true)
            .map_err(mls)?
            .finalize(p)
            .map_err(mls)?;

        let id = SpaceId::from_group_id(group.group_id())?;
        let mut commits = vec![encode(bundle.commit())?];
        let mut history = HistoryChain::new();
        let h_ext = HistoryKey::current(&group, id, p.crypto())?;
        history.insert(h_ext);

        let own_index = group.own_leaf_index();
        let mut to_remove = Vec::new();
        for m in group.members() {
            if m.index == own_index {
                continue;
            }
            let keep = entry_for(&m.credential, &m.signature_key, &effective).is_ok();
            if !keep {
                to_remove.push(m.index);
            }
        }
        if !to_remove.is_empty() {
            limits::devices(to_remove.len())?;
            let (remove_commit, _, _) = group
                .remove_members(p, new_device.signer(), &to_remove)
                .map_err(mls)?;
            let remove_bytes = encode(&remove_commit)?;
            group.merge_pending_commit(p).map_err(mls)?;
            let h_after = HistoryKey::current(&group, id, p.crypto())?;
            history.insert(h_after);
            commits.push(remove_bytes);
        }

        check_members(group.members(), &effective)?;
        Ok((group, id, history, commits))
    })?;
    let account = Account::from_recovered(group, id, view.clone(), new_device, history, now);
    Ok((account, commits))
}
