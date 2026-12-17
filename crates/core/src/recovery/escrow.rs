//! R1 escrow: the recovering device's release request, its stored share (snapshot section 7)
//! and the client gate (spec/02 "R1", spec/07 "Escrow", GOT-42 T9).
use super::*;
use crate::account::BackfillOmission;
use crate::events::SecurityEvent;
use std::collections::{BTreeMap, BTreeSet};

/// A recovering device's request for the escrow share of one history-tier seal.
///
/// It is bound to the immediate tier the device actually opened (`account_epoch`) and to the
/// recovery roster it is waiting on (`roster_hash`), as I1 binds the history tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowRequest {
    pub account: AccountId,
    pub account_epoch: u64,
    pub roster_hash: [u8; 32],
}

impl EscrowRequest {
    /// Build the request for `recovery`, a recovery-signed roster for `account`, using the
    /// epoch of the immediate tier that was opened for this recovery.
    pub fn for_recovery(
        account: AccountId,
        immediate: &ImmediateOpened,
        recovery: &SignedRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        if recovery.signer_kind != SignerKind::Recovery || recovery.roster.account != account {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        Ok(Self {
            account,
            account_epoch: immediate.account_epoch,
            roster_hash: recovery.hash(crypto)?,
        })
    }
}

/// Escrow state kept in snapshot section 7: the pending request and, once the server has
/// released it, the share.
///
/// Intentionally does not implement `Debug`: the share is secret. It is zeroized on drop.
pub struct EscrowState {
    request: EscrowRequest,
    share: Option<Zeroizing<[u8; ESCROW_SHARE_LEN]>>,
}

impl EscrowState {
    pub fn new(request: EscrowRequest) -> Self {
        Self {
            request,
            share: None,
        }
    }

    pub fn request(&self) -> &EscrowRequest {
        &self.request
    }

    pub fn has_share(&self) -> bool {
        self.share.is_some()
    }

    /// Store a share the server released for this request's epoch. Using it is gated
    /// separately ([`check_escrow_usable`]).
    pub fn store_share(
        &mut self,
        account_epoch: u64,
        share: &[u8; ESCROW_SHARE_LEN],
    ) -> Result<(), CoreError> {
        if account_epoch != self.request.account_epoch {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        self.share = Some(Zeroizing::new(*share));
        Ok(())
    }

    /// Section 7 body: `uint8 present` and, if present, `uint64 account_epoch`,
    /// `opaque roster_hash[32]`, `uint8 share_present` and, if present, `opaque share[32]`.
    pub(crate) fn encode_section(state: Option<&Self>) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let mut out = Zeroizing::new(Vec::with_capacity(1 + 8 + 32 + 1 + ESCROW_SHARE_LEN));
        let Some(state) = state else {
            out.push(0);
            return Ok(out);
        };
        out.push(1);
        state
            .request
            .account_epoch
            .tls_serialize(&mut *out)
            .map_err(|_| CoreError::Codec)?;
        out.extend_from_slice(&state.request.roster_hash);
        match &state.share {
            None => out.push(0),
            Some(share) => {
                out.push(1);
                out.extend_from_slice(share.as_slice());
            }
        }
        Ok(out)
    }

    /// Decode a section 7 body exactly. `account` comes from the restored roster view.
    pub(crate) fn decode_section(
        bytes: &[u8],
        account: AccountId,
    ) -> Result<Option<Self>, CoreError> {
        let (&present, rest) = bytes.split_first().ok_or(CoreError::Codec)?;
        match present {
            0 if rest.is_empty() => Ok(None),
            1 => {
                let (epoch, rest) = rest.split_at_checked(8).ok_or(CoreError::Codec)?;
                let (hash, rest) = rest.split_at_checked(32).ok_or(CoreError::Codec)?;
                let (&share_present, rest) = rest.split_first().ok_or(CoreError::Codec)?;
                let account_epoch =
                    u64::from_be_bytes(epoch.try_into().map_err(|_| CoreError::Codec)?);
                let roster_hash: [u8; 32] = hash.try_into().map_err(|_| CoreError::Codec)?;
                let share = match share_present {
                    0 if rest.is_empty() => None,
                    1 if rest.len() == ESCROW_SHARE_LEN => {
                        let mut s = Zeroizing::new([0u8; ESCROW_SHARE_LEN]);
                        s.copy_from_slice(rest);
                        Some(s)
                    }
                    _ => return Err(CoreError::Codec),
                };
                Ok(Some(Self {
                    request: EscrowRequest {
                        account,
                        account_epoch,
                        roster_hash,
                    },
                    share,
                }))
            }
            _ => Err(CoreError::Codec),
        }
    }
}

/// The client gate: a released share may be used only once this device's **own** view shows
/// the recovery roster named by `request` as effective, on both clocks.
///
/// - While that roster is still pending here: [`CoreError::RecoveryNotYetEffective`].
/// - If the view has never seen it as a recovery-signed roster of this account, or it was
///   installed at once as a tenant-immediate recovery: [`CoreError::RecoveryKeyMismatch`].
///
/// A restored device runs this again before using a stored share.
pub fn check_escrow_usable(
    view: &mut RosterView,
    request: &EscrowRequest,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    view.effective(now);
    if let Some((pending, at)) = view.pending() {
        if pending.hash(crypto)? == request.roster_hash {
            return Err(CoreError::RecoveryNotYetEffective { at });
        }
    }
    for roster in view.history() {
        if roster.roster.account == request.account
            && roster.signer_kind == SignerKind::Recovery
            && roster.hash(crypto)? == request.roster_hash
        {
            // A tenant-immediate recovery (GOT-42 G4) took effect with no delay here, so it is
            // not evidence that 72 h passed. Its history release is the tenant rule (T11).
            if view.installed_immediately(roster) {
                return Err(CoreError::RecoveryKeyMismatch);
            }
            return Ok(());
        }
    }
    Err(CoreError::RecoveryKeyMismatch)
}

/// Open the history tier with a released share, behind the client gate.
///
/// Requires `request.account_epoch == immediate.account_epoch` (the binding of I1), runs
/// [`check_escrow_usable`], opens with [`open_history_seal`] and only then emits
/// [`SecurityEvent::EscrowReleased`].
#[allow(clippy::too_many_arguments)]
pub fn open_released_history_seal(
    code: &RecoveryCode,
    share: &[u8; ESCROW_SHARE_LEN],
    seal: &RecoverySeal,
    immediate: &ImmediateOpened,
    request: &EscrowRequest,
    view: &mut RosterView,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
    let kp = code.seal_keypair(request.account, crypto)?;
    open_released_history_seal_with_keypair(
        &kp, share, seal, immediate, request, view, now, crypto, sink,
    )
}

/// [`open_released_history_seal`] with an explicit HPKE keypair (tenant seals, T10/T11).
#[allow(clippy::too_many_arguments)]
pub fn open_released_history_seal_with_keypair(
    kp: &HpkeKeyPair,
    share: &[u8; ESCROW_SHARE_LEN],
    seal: &RecoverySeal,
    immediate: &ImmediateOpened,
    request: &EscrowRequest,
    view: &mut RosterView,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
    if request.account_epoch != immediate.account_epoch {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    check_escrow_usable(view, request, now, crypto)?;
    let opened =
        open_history_seal_with_keypair(kp, share, seal, immediate, request.account, crypto)?;
    sink.emit(SecurityEvent::EscrowReleased {
        account: request.account,
        account_epoch: request.account_epoch,
    });
    Ok(opened)
}

impl Account {
    /// Record the escrow request for the recovery that installed this account (section 7).
    pub fn begin_escrow(&mut self, request: EscrowRequest) -> Result<(), CoreError> {
        if request.account != self.roster().tip().roster.account {
            return Err(CoreError::RecoveryKeyMismatch);
        }
        self.escrow = Some(EscrowState::new(request));
        Ok(())
    }

    /// The pending escrow state, if any.
    pub fn escrow(&self) -> Option<&EscrowState> {
        self.escrow.as_ref()
    }

    /// Store a share the server released. It is not used until
    /// [`Account::open_escrowed_history`] passes the client gate.
    pub fn store_released_share(
        &mut self,
        account_epoch: u64,
        share: &[u8; ESCROW_SHARE_LEN],
    ) -> Result<(), CoreError> {
        self.escrow
            .as_mut()
            .ok_or(CoreError::RecoveryKeyMismatch)?
            .store_share(account_epoch, share)
    }

    /// Open the history tier with the stored share, behind the client gate, then clear
    /// section 7. Install the returned keys before persisting the next snapshot.
    pub fn open_escrowed_history(
        &mut self,
        code: &RecoveryCode,
        seal: &RecoverySeal,
        immediate: &ImmediateOpened,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
        let released = self.open_escrowed_index(code, seal, immediate, now, crypto, sink)?;
        Ok((released.key, released.roots))
    }

    /// Mint recovery-index authority only after the local escrow gate and both seal bindings.
    pub fn open_escrowed_index(
        &mut self,
        code: &RecoveryCode,
        seal: &RecoverySeal,
        immediate: &ImmediateOpened,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<crate::account::ReleasedIndex, CoreError> {
        let state = self.escrow.as_ref().ok_or(CoreError::RecoveryKeyMismatch)?;
        let share = state.share.as_ref().ok_or(CoreError::RecoveryKeyMismatch)?;
        let request = state.request;
        let share: Zeroizing<[u8; ESCROW_SHARE_LEN]> = share.clone();
        let opened = open_released_history_seal(
            code,
            &share,
            seal,
            immediate,
            &request,
            self.roster(),
            now,
            crypto,
            sink,
        )?;
        self.escrow = None;
        Ok(crate::account::ReleasedIndex {
            key: opened.0,
            roots: opened.1,
            recovery: request.roster_hash,
        })
    }
}

/// The devices about which the opened copy and the newest list before `recovery` disagree. Empty
/// if they agree or if the copy is certainly older, which the person hears as well.
///
/// A copy names every device of the list it was made from. A device ID never returns, so a copy
/// that names a device missing from the newest list is certainly older, if the server showed
/// the list that it was made from. Finding that list alone proves nothing: a device that is added
/// and removed again leaves the same devices as before, and the server could hide the removal.
pub(crate) fn list_mismatch(
    view: &RosterView,
    recovery: [u8; 32],
    roots: &[IndexCommitment],
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<BTreeMap<DeviceId, BackfillOmission>, CoreError> {
    let copy: BTreeSet<_> = roots.iter().map(|root| root.device).collect();
    let (mut newest, mut ever) = (BTreeSet::new(), BTreeSet::<DeviceId>::new());
    let mut shown = false;
    for row in view.history() {
        if row.hash(crypto)? == recovery {
            let older = shown && !copy.is_subset(&newest);
            let account = row.roster.account;
            if older {
                sink.emit(SecurityEvent::OlderCopyUsed { account });
            }
            if copy == newest || older {
                return Ok(BTreeMap::new());
            }
            sink.emit(SecurityEvent::DeviceListMismatch { account });
            let reason = |device| match ever.contains(device) {
                true => BackfillOmission::ListMismatch,
                false => BackfillOmission::NotInList,
            };
            let devices = copy.symmetric_difference(&newest);
            return Ok(devices.map(|device| (*device, reason(device))).collect());
        }
        newest = row.roster.devices.iter().map(|d| d.device).collect();
        ever.extend(&newest);
        shown |= copy == newest;
    }
    Err(CoreError::RemovalSealNotEscrowed)
}

/// Open the tenant seal's history tier with a released tenant share, behind the tenant gate
/// (GOT-42 T11b, spec/03 "Client gate for the tenant history tier").
///
/// Requires `request.account_epoch == immediate.account_epoch`, runs the tenant gate on
/// `view` (cancel/veto and history deny first, then 72 h on both clocks since this view's
/// install, or two distinct admin accounts under `two_admins_immediate`), opens with the
/// tenant seal keypair and only then emits [`SecurityEvent::EscrowReleased`].
#[allow(clippy::too_many_arguments)]
pub fn open_tenant_history_seal(
    kp: &HpkeKeyPair,
    share: &[u8; ESCROW_SHARE_LEN],
    seal: &RecoverySeal,
    immediate: &ImmediateOpened,
    request: &EscrowRequest,
    view: &mut RosterView,
    now: TimeSample,
    approvals: Option<crate::roster::EscrowApprovals<'_>>,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<(HistoryKey, Vec<IndexCommitment>), CoreError> {
    if request.account_epoch != immediate.account_epoch {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    view.check_tenant_history(request.account, request.roster_hash, now, approvals, crypto)?;
    let opened =
        open_history_seal_with_keypair(kp, share, seal, immediate, request.account, crypto)?;
    // The admin hears of a mismatch. It does not withhold the key: an honest person can also lose
    // every device right after adding one.
    list_mismatch(view, request.roster_hash, &opened.1, crypto, sink)?;
    sink.emit(SecurityEvent::EscrowReleased {
        account: request.account,
        account_epoch: request.account_epoch,
    });
    Ok(opened)
}
