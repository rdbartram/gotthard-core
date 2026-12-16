//! R1 escrow release policy (spec/02 "R1: immediate and history tiers", GOT-42 T9), and the
//! tenant seal's release with admin approvals (spec/03, GOT-42 T11).
//!
//! The user seal and the tenant seal each have their own escrow share. A user-code recovery
//! roster can only release the user share, and a tenant-signed one only the tenant share.
//!
//! Pure and server-usable: the decision depends only on public signed data and the server's
//! own clock. It reuses the roster chain and pending-veto verification, so every signature is
//! checked against the public chain.
use super::*;

/// The server's wall clock in Unix seconds. It is the server's, not the client's: the client
/// applies its own two-clock rule separately (the client gate).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServerTime(pub u64);

/// Outcome of [`escrow_release_allowed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseDecision {
    /// The recovery has been pending for `RECOVERY_DELAY_SECS` with no cancel and no veto.
    Release,
    /// Not yet: the earliest server time at which a release may happen.
    NotYet { release_at: ServerTime },
    /// A verified device veto exists for a recovery under the same parent.
    Vetoed,
    /// A verified device-signed successor under the same parent cancels the recovery.
    Cancelled,
    /// The named roster is missing, is not recovery-signed, does not verify against the
    /// public chain, or was signed by the other seal's recovery signer.
    Unverified,
}

/// Decide whether the server may release the escrow share for the recovery roster named by
/// `recovery_hash`.
///
/// `chain` is every roster the server holds for the account, in any order (forks and sibling
/// proposals included). `vetoes` are the pending-veto messages on the account's channel. Hand
/// over everything and select nothing: only the recovery's path to genesis and valid objects
/// under its parent count, and neither list has a limit that junk could fill. The work grows
/// with the number of objects, so the server limits what it stores.
/// `pending_since` is when the server first saw the recovery roster, by its own clock.
///
/// Release only if:
/// - the roster belongs to `account`;
/// - the roster is recovery-signed, is version `n + 1`, and verifies against its parent `n`,
///   which itself chains to a valid genesis;
/// - no device-signed roster `n + 1` under the same parent verifies (a cancel);
/// - no pending veto of **any** recovery-signed proposal under that parent verifies,
///   including a sibling proposal (the F2 rule);
/// - `now - pending_since >= RECOVERY_DELAY_SECS`.
///
/// Invalid vetoes and unverifiable successors are ignored rather than treated as blocking.
///
/// This is the **user** seal's rule: the roster must be signed by the parent's
/// `user_recovery` signer. Use [`tenant_escrow_release_allowed`] for the tenant seal.
pub fn escrow_release_allowed(
    account: AccountId,
    chain: &[SignedRoster],
    vetoes: &[PendingVetoMessage],
    recovery_hash: [u8; 32],
    pending_since: ServerTime,
    now: ServerTime,
    crypto: &impl OpenMlsCrypto,
) -> ReleaseDecision {
    match decide(
        account,
        chain,
        vetoes,
        recovery_hash,
        pending_since,
        now,
        RecoverySignerKind::UserRecovery,
        None,
        crypto,
    ) {
        Ok(decision) => decision,
        Err(_) => ReleaseDecision::Unverified,
    }
}

/// Decide whether the server may release the **tenant** seal's escrow share for the
/// tenant-signed recovery roster named by `recovery_hash` (spec/03 "Business recovery policy").
///
/// The same checks as [`escrow_release_allowed`], with the parent's `tenant_recovery` signer.
/// A verified cancel or veto blocks first. Then, only if the parent's tenant policy has
/// `history = two_admins_immediate`, valid approvals from two distinct admin accounts of the
/// current `admin_set` release at once. Otherwise the 72-hour rule applies.
#[allow(clippy::too_many_arguments)]
pub fn tenant_escrow_release_allowed(
    account: AccountId,
    chain: &[SignedRoster],
    vetoes: &[PendingVetoMessage],
    recovery_hash: [u8; 32],
    pending_since: ServerTime,
    now: ServerTime,
    approvals: Option<EscrowApprovals<'_>>,
    crypto: &impl OpenMlsCrypto,
) -> ReleaseDecision {
    match decide(
        account,
        chain,
        vetoes,
        recovery_hash,
        pending_since,
        now,
        RecoverySignerKind::TenantRecovery,
        approvals,
        crypto,
    ) {
        Ok(decision) => decision,
        Err(_) => ReleaseDecision::Unverified,
    }
}

#[allow(clippy::too_many_arguments)]
fn decide(
    account: AccountId,
    chain: &[SignedRoster],
    vetoes: &[PendingVetoMessage],
    recovery_hash: [u8; 32],
    pending_since: ServerTime,
    now: ServerTime,
    seal: RecoverySignerKind,
    approvals: Option<EscrowApprovals<'_>>,
    crypto: &impl OpenMlsCrypto,
) -> Result<ReleaseDecision, CoreError> {
    let mut by_hash: BTreeMap<[u8; 32], &SignedRoster> = BTreeMap::new();
    for roster in chain {
        // A roster over a size limit never verifies, so it can't be part of the path or a cancel.
        if roster.check_sizes().is_ok() {
            by_hash.insert(roster.hash(crypto)?, roster);
        }
    }
    let recovery = *by_hash
        .get(&recovery_hash)
        .ok_or(CoreError::RosterChainMissing)?;
    if recovery.signer_kind != SignerKind::Recovery {
        return Err(CoreError::RosterUnauthorisedSigner);
    }
    if recovery.roster.account != account {
        return Err(CoreError::RecoveryKeyMismatch);
    }
    let parent = *by_hash
        .get(&recovery.roster.prev)
        .ok_or(CoreError::RosterChainMissing)?;
    // Follow the authenticated hashes, then verify forward so late removal
    // seals are checked against this branch's own previous transitions.
    let mut path = vec![parent];
    let mut cur = parent;
    while cur.roster.version > 0 {
        // Each ancestor in the path accounts for one edge to the recovery,
        // including the parent already present. Count the next one before adding it.
        limits::history_walk(path.len() + 1)?;
        let up = *by_hash
            .get(&cur.roster.prev)
            .ok_or(CoreError::RosterChainMissing)?;
        if up.roster.version.checked_add(1) != Some(cur.roster.version) {
            return Err(CoreError::RosterChainMissing);
        }
        path.push(up);
        cur = up;
    }
    RosterView::genesis(cur.clone(), crypto)?;
    path.reverse();
    for (i, pair) in path.windows(2).enumerate() {
        pair[1].verify_child(pair[0], path[..i].iter().copied(), crypto)?;
    }
    let ancestors = path[..path.len() - 1].iter().copied();
    recovery.verify_child(parent, ancestors.clone(), crypto)?;
    // The roster's signer must be the parent's recovery signer for this seal (T11).
    let signer = parent
        .roster
        .recovery_signers
        .iter()
        .find(|r| r.signature_key == recovery.signer_key)
        .ok_or(CoreError::RosterUnauthorisedSigner)?;
    if signer.kind != seal {
        return Err(CoreError::RecoveryKeyMismatch);
    }

    let parent_hash = recovery.roster.prev;
    let cancelled = by_hash.values().any(|c| {
        c.signer_kind == SignerKind::Device
            && c.roster.prev == parent_hash
            && c.roster.version == recovery.roster.version
            && c.verify_child(parent, ancestors.clone(), crypto).is_ok()
    });
    if cancelled {
        return Ok(ReleaseDecision::Cancelled);
    }
    let vetoed = vetoes.iter().any(|m| {
        m.proposal.signer_kind == SignerKind::Recovery
            && m.proposal.roster.prev == parent_hash
            && m.verify(parent, ancestors.clone(), crypto).is_ok()
    });
    if vetoed {
        return Ok(ReleaseDecision::Vetoed);
    }

    // Two distinct admins release the tenant share at once, but only under the parent's policy.
    let two_admins =
        signer.tenant_policy.map(|p| p.history) == Some(TenantHistoryRelease::TwoAdminsImmediate);
    if let (true, Some(given)) = (two_admins, approvals) {
        let count = admin::distinct_admin_approvals(account, recovery_hash, signer, given, crypto)?;
        if count >= 2 {
            return Ok(ReleaseDecision::Release);
        }
    }

    let release_at =
        pending_since
            .0
            .checked_add(RECOVERY_DELAY_SECS)
            .ok_or(CoreError::LimitExceeded {
                what: "escrow release time",
            })?;
    if now.0 < release_at {
        return Ok(ReleaseDecision::NotYet {
            release_at: ServerTime(release_at),
        });
    }
    Ok(ReleaseDecision::Release)
}
