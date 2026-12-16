//! Which entry may follow which (spec/08 "Allowed steps").
//!
//! The check always starts at the first entry. Two neighbours alone can't show that a change
//! was stopped earlier, or which key signed an anchor that is still listed.
use super::checkpoint::valid_key_name;
use super::entry::{
    AccountKtValue, InstalledKt, KtTransition, PendingKind, PendingKt, SealAnchor, TenantKtValue,
};
use crate::roster::{
    ChangeReason, DeviceRoster, PendingVetoMessage, RecoverySignerKind, RosterView, SignedRoster,
    SignerKind,
};
use crate::{policy, AccountId, CoreError, DeviceId};
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::{BTreeMap, BTreeSet};

/// Check every step of an account's history, from its first entry on. See [`KtHistory`].
pub fn check_kt_history(
    log: &str,
    account: AccountId,
    values: &[AccountKtValue],
    chain: &[SignedRoster],
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    let (first, rest) = values.split_first().ok_or(CoreError::KtRollback)?;
    let start = KtHistory::start(log, account, first, chain, crypto)?;
    rest.iter().try_fold(start, KtHistory::step)?;
    Ok(())
}

/// Check a tenant's next entry. `prev` is `None` for the first one, which only its own key
/// signs: the tenant's admins compare it with what they published.
pub fn check_kt_tenant_successor(
    log: &str,
    prev: Option<&TenantKtValue>,
    next: &TenantKtValue,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    crate::account::check_ed25519_key(&next.recovery_key)?;
    let (signer, expected) = match prev {
        None => (&next.recovery_key, Some(1)),
        Some(prev) => {
            let older = next.admin_set_version < prev.admin_set_version;
            let other = next.admin_set_version == prev.admin_set_version
                && next.admin_set_hash != prev.admin_set_hash;
            if prev.tenant != next.tenant || older || other {
                return Err(CoreError::KtRollback);
            }
            (&prev.recovery_key, prev.version.checked_add(1))
        }
    };
    if expected != Some(next.version) {
        return Err(CoreError::KtRollback);
    }
    next.verify(log, signer, crypto)
}

/// An account's history, checked one entry at a time. It keeps only the last entry and the
/// lists, so its memory doesn't grow with the number of entries.
///
/// `chain` holds the signed lists that the entries name, waiting and stopped ones included, in
/// any order. A step that isn't allowed gives `KtRollback`, a list that isn't there
/// `RosterChainMissing`, an invalid anchor signature `KtAnchorInvalid`. A list, veto or
/// tombstone that doesn't verify gives its own error.
///
/// `log` is the name of the log that the device has fixed. This proves nothing about time.
/// Whether 72 hours passed between two entries is a question for the checkpoints that hold them.
pub struct KtHistory<'a, C> {
    log: &'a str,
    crypto: &'a C,
    last: AccountKtValue,
    account: AccountId,
    by_hash: BTreeMap<[u8; 32], &'a SignedRoster>,
    current: &'a SignedRoster,
    /// Lists that were in effect before the current one, oldest first.
    ancestors: Vec<&'a SignedRoster>,
    /// The key that signed each anchor still listed.
    anchor_keys: BTreeMap<DeviceId, &'a [u8]>,
    /// Stopped changes of the current list, and whether its recoveries are stopped too.
    stopped: BTreeSet<[u8; 32]>,
    recoveries_stopped: bool,
    label_epoch: u32,
}

impl<'a, C: OpenMlsCrypto> KtHistory<'a, C> {
    pub fn start(
        log: &'a str,
        account: AccountId,
        first: &AccountKtValue,
        chain: &'a [SignedRoster],
        crypto: &'a C,
    ) -> Result<Self, CoreError> {
        if !valid_key_name(log) {
            return Err(CoreError::KtPolicyInvalid);
        }
        let mut by_hash = BTreeMap::new();
        for roster in chain {
            // A list over a size limit never verifies, so it can't be one that counts.
            if roster.check_sizes().is_ok() {
                by_hash.insert(roster.hash(crypto)?, roster);
            }
        }
        let current = *by_hash
            .get(&first.roster_hash)
            .ok_or(CoreError::RosterChainMissing)?;
        RosterView::genesis(current.clone(), crypto)?;
        let expected = AccountKtValue {
            kt_seq: 1,
            roster_version: 0,
            roster_hash: first.roster_hash,
            installed: InstalledKt {
                kt_seq: 1,
                from_set_seq: None,
            },
            pending: None,
            anchors: Vec::new(),
            transition: KtTransition::Genesis,
        };
        if *first != expected || current.roster.account != account {
            return Err(CoreError::KtRollback);
        }
        Ok(Self {
            log,
            last: expected,
            crypto,
            account,
            by_hash,
            current,
            ancestors: Vec::new(),
            anchor_keys: BTreeMap::new(),
            stopped: BTreeSet::new(),
            recoveries_stopped: false,
            label_epoch: 0,
        })
    }

    /// The last entry that was checked.
    pub fn last(&self) -> &AccountKtValue {
        &self.last
    }

    /// Add the next entry. After an error the history is gone, so nothing builds on half a step.
    pub fn step(mut self, next: &AccountKtValue) -> Result<Self, CoreError> {
        // Build what this step must make of the last entry, then compare. So everything that a
        // step doesn't mention has to stay as it was.
        let mut expected = self.last.clone();
        expected.kt_seq = expected
            .kt_seq
            .checked_add(1)
            .ok_or(CoreError::KtRollback)?;
        let waiting = expected.pending;
        expected.transition = next.transition.clone();
        let parent = &self.current.roster;
        match &next.transition {
            KtTransition::Genesis => return Err(CoreError::KtRollback),
            KtTransition::RosterInstalled => {
                let change = self.change(&next.roster_hash)?;
                let allowed = match &waiting {
                    Some(p) => change.may_overtake(self.change(&p.roster_hash)?, parent),
                    None => !change.always_waits(parent),
                };
                if !allowed || (self.recoveries_stopped && is_recovery(change)) {
                    return Err(CoreError::KtRollback);
                }
                self.install(&mut expected, change, next.roster_hash, None);
            }
            KtTransition::PendingMatured => {
                let p = waiting.ok_or(CoreError::KtRollback)?;
                let change = self.change(&p.roster_hash)?;
                self.install(&mut expected, change, p.roster_hash, Some(p.set_seq));
            }
            KtTransition::PendingSet => {
                let set = next.pending.ok_or(CoreError::KtRollback)?;
                let change = self.change(&set.roster_hash)?;
                if waiting.is_some()
                    || !change.may_wait(parent)
                    || self.stopped.contains(&set.roster_hash)
                    || (self.recoveries_stopped && is_recovery(change))
                {
                    return Err(CoreError::KtRollback);
                }
                expected.pending = Some(PendingKt {
                    roster_hash: set.roster_hash,
                    kind: kind(change, parent),
                    set_seq: expected.kt_seq,
                });
            }
            KtTransition::PendingVetoed(veto) => {
                let pending = waiting.ok_or(CoreError::KtRollback)?;
                let message = PendingVetoMessage {
                    proposal: self.change(&veto.proposal_hash)?.clone(),
                    veto: veto.clone(),
                };
                message.verify(self.current, self.ancestors.iter().copied(), self.crypto)?;
                let stops_all = message.proposal.stop_ends_recoveries(parent);
                let waiting = self.change(&pending.roster_hash)?;
                if veto.proposal_hash != pending.roster_hash && !(stops_all && is_recovery(waiting))
                {
                    return Err(CoreError::KtRollback);
                }
                self.stopped.insert(veto.proposal_hash);
                self.recoveries_stopped |= stops_all;
                expected.pending = None;
            }
            KtTransition::AnchorPublished => self.anchor(&mut expected, next)?,
            KtTransition::Relabelled(tombstone) => {
                tombstone.verify_account(
                    self.log,
                    self.label_epoch,
                    &self.last,
                    self.current,
                    self.crypto,
                )?;
                self.label_epoch = tombstone.successor_label_epoch;
            }
        }
        if *next != expected {
            return Err(CoreError::KtRollback);
        }
        self.last = expected;
        Ok(self)
    }

    /// The list with this hash, verified as a successor of the current one.
    fn change(&self, hash: &[u8; 32]) -> Result<&'a SignedRoster, CoreError> {
        let change = *self
            .by_hash
            .get(hash)
            .ok_or(CoreError::RosterChainMissing)?;
        change.verify_child(self.current, self.ancestors.iter().copied(), self.crypto)?;
        Ok(change)
    }

    fn install(
        &mut self,
        expected: &mut AccountKtValue,
        change: &'a SignedRoster,
        roster_hash: [u8; 32],
        from_set_seq: Option<u64>,
    ) {
        // Keep the anchors of the devices in the new list and the one before, so that a
        // recovery doesn't erase the ones it needs.
        let replaced = &self.current.roster;
        self.anchor_keys.retain(|device, key| {
            policy::listed(&change.roster, *device, key) || policy::listed(replaced, *device, key)
        });
        let kept = &self.anchor_keys;
        expected.anchors.retain(|a| kept.contains_key(&a.device));
        expected.roster_version = change.roster.version;
        expected.roster_hash = roster_hash;
        expected.installed = InstalledKt {
            kt_seq: expected.kt_seq,
            from_set_seq,
        };
        expected.pending = None;
        self.ancestors.push(self.current);
        self.current = change;
        self.stopped.clear();
        self.recoveries_stopped = false;
    }

    /// Put the one new anchor in `next` into `expected`, if its device may publish it.
    fn anchor(
        &mut self,
        expected: &mut AccountKtValue,
        next: &AccountKtValue,
    ) -> Result<(), CoreError> {
        let mut new = next.anchors.iter().filter(|a| a.kt_seq == expected.kt_seq);
        let (Some(anchor), None) = (new.next(), new.next()) else {
            return Err(CoreError::KtRollback);
        };
        let signer = self
            .current
            .roster
            .devices
            .iter()
            .find(|d| d.device == anchor.device)
            .ok_or(CoreError::KtAnchorInvalid)?;
        anchor.verify(self.log, self.account, &signer.signature_key, self.crypto)?;
        let place = expected
            .anchors
            .binary_search_by_key(&anchor.device, |a| a.device);
        let old = place.ok().and_then(|i| expected.anchors.get(i));
        if !follows(old, anchor) {
            return Err(CoreError::KtRollback);
        }
        expected.anchors.retain(|a| a.device != anchor.device);
        let at = place.unwrap_or_else(|i| i);
        expected.anchors.insert(at, anchor.clone());
        self.anchor_keys
            .insert(anchor.device, &signer.signature_key);
        Ok(())
    }
}

/// Same group: a higher epoch. Another group: it names the anchor it replaces.
fn follows(old: Option<&SealAnchor>, new: &SealAnchor) -> bool {
    match old {
        None => new.predecessor.is_none(),
        Some(old) if old.account_group == new.account_group => {
            new.predecessor.is_none() && new.account_epoch > old.account_epoch
        }
        Some(old) => new.predecessor == Some((old.account_group, old.account_epoch)),
    }
}

fn is_recovery(change: &SignedRoster) -> bool {
    change.signer_kind == SignerKind::Recovery
}

fn kind(change: &SignedRoster, parent: &DeviceRoster) -> PendingKind {
    if change.reason == ChangeReason::Expiry {
        PendingKind::Expiry
    } else if !is_recovery(change) {
        PendingKind::SensitiveDevice
    } else if parent
        .recovery_signers
        .iter()
        .any(|r| r.kind == RecoverySignerKind::UserRecovery && r.signature_key == change.signer_key)
    {
        PendingKind::UserRecovery
    } else {
        PendingKind::TenantRecovery
    }
}
