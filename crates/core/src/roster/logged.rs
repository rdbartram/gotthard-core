//! What the key log can say about a list change from signed data alone (spec/08 "Allowed steps").
//!
//! These are the device's own rules (`RosterView::sensitive`, `applies_at_once`) without its
//! clock. The 24-hour cool-off needs dates, and an entry holds none. A reader with dated
//! checkpoints could estimate it (a later S0b task).
use super::*;

impl SignedRoster {
    /// True if this change waits 72 hours on every device, whatever its clock says.
    pub(crate) fn always_waits(&self, parent: &DeviceRoster) -> bool {
        let new = &self.roster;
        if self.reason == ChangeReason::Expiry {
            return true;
        }
        if self.signer_kind == SignerKind::Recovery {
            return !self.is_tenant_immediate(parent);
        }
        if self.backfills_removal(parent)
            || !new.same_recovery_signers(parent)
            || new.recovery_seal_key != parent.recovery_seal_key
            || new.tenant_seal_key != parent.tenant_seal_key
        {
            return true;
        }
        // A removal that keeps no device except the signer's own.
        let (kept, removed): (Vec<_>, Vec<_>) = parent
            .devices
            .iter()
            .filter(|d| d.signature_key != self.signer_key)
            .partition(|d| crate::policy::listed(new, d.device, &d.signature_key));
        kept.is_empty() && !removed.is_empty()
    }

    /// True if this change may be logged as waiting. One that the tenant applies at once may not.
    pub(crate) fn may_wait(&self, parent: &DeviceRoster) -> bool {
        self.is_potentially_delayed(parent) && !self.is_tenant_immediate(parent)
    }

    /// True if a Stop of this change stops every recovery under its parent (spec/02).
    pub(crate) fn stop_ends_recoveries(&self, parent: &DeviceRoster) -> bool {
        self.signer_kind == SignerKind::Recovery && !self.is_tenant_immediate(parent)
    }

    /// True if this change may take effect while `pending` waits, as in `apply_inner`.
    pub(crate) fn may_overtake(&self, pending: &Self, parent: &DeviceRoster) -> bool {
        if self == pending || self.always_waits(parent) {
            return false;
        }
        if self.signer_kind == SignerKind::Recovery {
            // The tenant at once: only over a recovery with the person's own code.
            return parent.recovery_signers.iter().any(|r| {
                r.kind == RecoverySignerKind::UserRecovery
                    && pending.signer_kind == SignerKind::Recovery
                    && r.signature_key == pending.signer_key
            });
        }
        let says_nothing = self.roster.removals.is_empty() && self.roster.same_content(parent);
        let own = pending.signer_key == self.signer_key && pending.reason != ChangeReason::Expiry;
        !says_nothing && !own
    }
}
