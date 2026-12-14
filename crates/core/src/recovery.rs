//! Recovery with the printed recovery code (spec/02-device-group.md).

use crate::{
    account::{check_members, entry_for, Account, HYBRID_LEN},
    check_version, decode_exact,
    device::{identity_of, Device},
    events::{NoopSink, SecurityEventSink},
    generate_recovery_key,
    history::{HistoryChain, HistoryKey, HISTORY_KEY_LEN},
    labels, limits,
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, RosterView,
        SignedRoster, SignerKind,
    },
    AccountId, AdmissionReason, CoreError, RecoveryCode, SpaceId, TimeSample, GOTTHARD_SUITE,
    PROTOCOL_VERSION,
};
use openmls::prelude::*;
use openmls_traits::{crypto::OpenMlsCrypto, types::HpkeCiphertext, OpenMlsProvider};
use tls_codec::{Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice, VLBytes};
use zeroize::{Zeroize, Zeroizing};

/// Q2.1(A) HPKE recovery seal carrying the account group's latest `H_acct` and `GroupInfo`
/// sealed to the roster's `recovery_seal_key` so data survives losing every device.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct RecoverySeal {
    pub version_tag: u16,
    pub account: AccountId,
    pub account_group: SpaceId,
    pub account_epoch: u64,
    pub kem_output: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(TlsSerialize, TlsSize)]
struct RecoverySealInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
}

#[derive(TlsSerialize, TlsSize)]
struct RecoverySealAad {
    version: u16,
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct RecoverySealPayload {
    account_group: SpaceId,
    account_epoch: u64,
    history_key: [u8; HISTORY_KEY_LEN],
    group_info: Vec<u8>,
}

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("recovery operation failed")
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    limits::wire(value.tls_serialized_len())?;
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn recovery_seal_info_and_aad(
    account: AccountId,
    account_group: SpaceId,
    account_epoch: u64,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let info = encode(&RecoverySealInfo {
        label: VLByteSlice(labels::RECOVERY_BIND.as_bytes()),
        version: PROTOCOL_VERSION,
        account,
        account_group,
        account_epoch,
    })?;
    let aad = encode(&RecoverySealAad {
        version: PROTOCOL_VERSION,
        account,
        account_group,
        account_epoch,
    })?;
    Ok((info, aad))
}

/// Seal `account_key` (`H_acct`) and `account_group_info` to `recovery_seal_key` (Q2.1(A)).
pub fn seal_account_for_recovery(
    crypto: &impl OpenMlsCrypto,
    account: AccountId,
    recovery_seal_key: &[u8],
    account_key: &HistoryKey,
    account_group_info: &[u8],
) -> Result<RecoverySeal, CoreError> {
    if recovery_seal_key.len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    limits::wire(account_group_info.len())?;
    if account_key.as_bytes().len() != HISTORY_KEY_LEN {
        return Err(CoreError::HistoryWrapInvalid);
    }
    let mut key_arr = [0u8; HISTORY_KEY_LEN];
    key_arr.copy_from_slice(account_key.as_bytes());
    let mut payload = RecoverySealPayload {
        account_group: account_key.space,
        account_epoch: account_key.epoch,
        history_key: key_arr,
        group_info: account_group_info.to_vec(),
    };
    key_arr.zeroize();
    let encoded = encode(&payload);
    payload.history_key.zeroize();
    let pt = Zeroizing::new(encoded?);

    let (info, aad) = recovery_seal_info_and_aad(account, account_key.space, account_key.epoch)?;
    let sealed = crypto
        .hpke_seal(
            GOTTHARD_SUITE.hpke_config(),
            recovery_seal_key,
            &info,
            &aad,
            &pt,
        )
        .map_err(mls)?;
    let kem_output = sealed.kem_output.as_slice().to_vec();
    let ciphertext = sealed.ciphertext.as_slice().to_vec();
    limits::wire(kem_output.len())?;
    limits::wire(ciphertext.len())?;

    Ok(RecoverySeal {
        version_tag: PROTOCOL_VERSION,
        account,
        account_group: account_key.space,
        account_epoch: account_key.epoch,
        kem_output,
        ciphertext,
    })
}

/// Open a Q2.1(A) [`RecoverySeal`] using the printed recovery code's HPKE keypair.
pub fn open_recovery_seal(
    code: &RecoveryCode,
    seal: &RecoverySeal,
    expected_account: AccountId,
    crypto: &impl OpenMlsCrypto,
) -> Result<(HistoryKey, Vec<u8>), CoreError> {
    check_version(seal.version_tag)?;
    limits::wire(seal.kem_output.len())?;
    limits::wire(seal.ciphertext.len())?;
    if seal.account != expected_account {
        return Err(CoreError::RecoveryKeyMismatch);
    }

    let kp = code.seal_keypair(expected_account, crypto)?;
    let (info, aad) =
        recovery_seal_info_and_aad(expected_account, seal.account_group, seal.account_epoch)?;
    let input = HpkeCiphertext {
        kem_output: VLBytes::from(seal.kem_output.clone()),
        ciphertext: VLBytes::from(seal.ciphertext.clone()),
    };
    let pt = Zeroizing::new(
        crypto
            .hpke_open(
                GOTTHARD_SUITE.hpke_config(),
                &input,
                &kp.private,
                &info,
                &aad,
            )
            .map_err(|_| CoreError::RecoveryKeyMismatch)?,
    );

    let mut payload: RecoverySealPayload =
        decode_exact(&pt).map_err(|_| CoreError::RecoveryKeyMismatch)?;
    if payload.account_group != seal.account_group
        || payload.account_epoch != seal.account_epoch
        || limits::wire(payload.group_info.len()).is_err()
        || crate::wire::check_optional_group_info_binding(
            &payload.group_info,
            seal.account_group,
            seal.account_epoch,
        )
        .is_err()
    {
        payload.history_key.zeroize();
        return Err(CoreError::RecoveryKeyMismatch);
    }
    let key = HistoryKey::from_bytes(
        payload.account_group,
        payload.account_epoch,
        payload.history_key,
    );
    payload.history_key.zeroize();
    Ok((key, payload.group_info))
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
    };
    let signed = next.sign(&recovery_signer, SignerKind::Recovery)?;
    Ok((signed, new_code))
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
pub fn complete_recovery(
    p: &impl OpenMlsProvider,
    new_device: &Device,
    view: &mut RosterView,
    updates: &[SignedRoster],
    account_group_info: &[u8],
    expected_group: SpaceId,
    expected_epoch: u64,
    now: TimeSample,
) -> Result<(Account, Vec<Vec<u8>>), CoreError> {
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
pub fn complete_recovery_with_events(
    p: &impl OpenMlsProvider,
    new_device: &Device,
    view: &mut RosterView,
    updates: &[SignedRoster],
    account_group_info: &[u8],
    expected_group: SpaceId,
    expected_epoch: u64,
    now: TimeSample,
    sink: &mut dyn SecurityEventSink,
) -> Result<(Account, Vec<Vec<u8>>), CoreError> {
    limits::wire(account_group_info.len())?;
    limits::history_walk(updates.len())?;

    for update in updates {
        let tip_ver = view.tip().roster.version;
        if update.roster.version <= tip_ver {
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
    let (mut group, bundle) = MlsGroup::external_commit_builder()
        .with_config(config)
        .build_group(p, gi, new_device.credential_with_key())
        .map_err(mls)?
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
    let account = Account::from_recovered(group, id, view.clone(), new_device, history, now);
    Ok((account, commits))
}
