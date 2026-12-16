//! Inclusive resource limits from spec/00 §4. Check counts before growing state.
use crate::CoreError;

pub const FRESHNESS_WARN_SECS: u64 = 604_800;
pub const SELF_UPDATE_SECS: u64 = 604_800;
pub const DEVICE_EXPIRY_SECS: u64 = 7_776_000;
/// Draft for Ryan: grace period after a key package's `not_after` before deleting its unused
/// private keys (`Device::prune_expired_key_packages`).
pub const KEY_PACKAGE_DELETE_GRACE_SECS: u64 = 86_400;

pub const MAX_DEVICES_PER_ACCOUNT: usize = 32;
/// Fail-closed per-parent resource bound on retained pending-veto guards (spec/00 §4).
/// Not a protocol maximum (one signer may author multiple distinct proposals). When full,
/// new delayed proposals fail closed with `LimitExceeded` without evicting guards, while one
/// slot remains reserved for any active pending proposal; installing the next effective roster
/// version clears the set.
pub const MAX_PENDING_VETOES: usize =
    MAX_DEVICES_PER_ACCOUNT * MAX_DEVICES_PER_ACCOUNT + MAX_RECOVERY_SIGNERS;
pub const MAX_RECOVERY_SIGNERS: usize = 8;
pub const MAX_SPACE_ACCOUNTS: usize = 1024;
pub const MAX_GROUP_LEAVES: usize = 4096;
pub const MAX_BRIDGE_DEPTH: usize = 8;
pub const MAX_LINEAGE_BYTES: usize = 4096;
/// Total work budget for one streamed held manifest, measured in object hashes.
pub const MAX_HELD_MANIFEST_HASHES: usize = 65_536;
pub const MAX_HISTORY_WALK: usize = 4096;
/// Distinct history keys followed per epoch, and bridge candidates read per migration.
pub const MAX_WRAP_CANDIDATES_PER_EDGE: usize = 16;
pub const MAX_WRAP_SLICE_PER_CALL: usize = MAX_HISTORY_WALK * MAX_WRAP_CANDIDATES_PER_EDGE;
pub const CHUNK_BYTES: usize = 65_536;
pub const MAX_SINGLE_ITEM_BYTES: usize = 983_039;
pub const MAX_ITEM_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_SNAPSHOT_BYTES: usize = 67_108_864;
pub const MAX_WIRE_MESSAGE_BYTES: usize = 1_048_576;
pub const MAX_FORK_EVENTS_RETAINED: usize = 64;
pub const MAX_SEEN_BOOTS: usize = 64;
pub const MAX_ROLES: usize = 32;
pub const MAX_CONTENT_RULES_PER_ROLE: usize = 32;
pub const MAX_ROLE_NAME_BYTES: usize = 64;
pub const MAX_CONTENT_KIND_BYTES: usize = 64;
pub const KT_MAX_NOTE_BYTES: usize = 131_072;
pub const KT_MAX_NOTE_SIGNATURES: usize = 32;
pub const KT_MAX_KEY_NAME_BYTES: usize = 255;
pub const KT_MAX_EXTERNALS: usize = 7;
pub const KT_MAX_FUTURE_SECS: u64 = 300;
/// Draft for Ryan (O12): age before the device emits `SecurityEvent::KtStaleWarning` (24 h).
pub const KT_WARN_SECS: u64 = 86_400;
/// Draft for Ryan (O12): age after which access-widening actions fail closed with `KtStale` (48 h).
pub const KT_BLOCK_SECS: u64 = 172_800;
/// Draft for Ryan (O13): oldest audited KT view accepted for device admission or admin counting (24 h).
pub const KT_MAX_STALENESS_SECS: u64 = 86_400;
/// Draft for Ryan (S0b T6b): maximum retained pending-recovery attested-time anchor entries in
/// `KtState` (T6b/T9).
pub const MAX_KT_PENDING: usize = 8;
/// Seal anchors in one account entry: the devices of the current list and the one before.
pub const MAX_KT_ANCHORS: usize = 2 * MAX_DEVICES_PER_ACCOUNT;
/// How often a key log label can be renewed. A reader has to follow every renewal.
pub const MAX_KT_LABEL_EPOCH: u32 = 16;
/// Draft for Ryan (S0b T6b): expiry window after which an unreferenced pending anchor entry is
/// dropped (30 days).
pub const KT_PENDING_EXPIRY_SECS: u64 = 30 * 86_400;

pub(crate) fn check(n: usize, max: usize, what: &'static str) -> Result<(), CoreError> {
    if n > max {
        return Err(CoreError::LimitExceeded { what });
    }
    Ok(())
}

pub(crate) fn wire(n: usize) -> Result<(), CoreError> {
    check(n, MAX_WIRE_MESSAGE_BYTES, "wire bytes")
}

pub(crate) fn devices(n: usize) -> Result<(), CoreError> {
    check(n, MAX_DEVICES_PER_ACCOUNT, "account devices")
}

pub(crate) fn space_accounts(n: usize) -> Result<(), CoreError> {
    check(n, MAX_SPACE_ACCOUNTS, "space accounts")
}

pub(crate) fn group_leaves(n: usize) -> Result<(), CoreError> {
    check(n, MAX_GROUP_LEAVES, "group leaves")
}

/// Preflight a history open before fetching any wraps.
pub(crate) fn history_walk(edges: usize) -> Result<(), CoreError> {
    check(edges, MAX_HISTORY_WALK, "history edges")
}

pub(crate) fn single_item(n: usize) -> Result<(), CoreError> {
    check(n, MAX_SINGLE_ITEM_BYTES, "item")
}

pub(crate) fn wrap_candidates(n: usize) -> Result<(), CoreError> {
    check(n, MAX_WRAP_CANDIDATES_PER_EDGE, "wrap candidates")
}

pub(crate) fn wrap_slice(n: usize) -> Result<(), CoreError> {
    check(n, MAX_WRAP_SLICE_PER_CALL, "wrap slice")
}

pub(crate) fn chunk_bytes(n: usize) -> Result<(), CoreError> {
    check(n, CHUNK_BYTES, "chunk bytes")
}

pub(crate) fn item_bytes(n: u64) -> Result<(), CoreError> {
    if n > MAX_ITEM_BYTES {
        return Err(CoreError::LimitExceeded { what: "item bytes" });
    }
    Ok(())
}

pub(crate) fn roles(n: usize) -> Result<(), CoreError> {
    check(n, MAX_ROLES, "space roles")
}

pub(crate) fn content_rules_per_role(n: usize) -> Result<(), CoreError> {
    check(n, MAX_CONTENT_RULES_PER_ROLE, "content rules per role")
}

pub(crate) fn role_name_bytes(n: usize) -> Result<(), CoreError> {
    check(n, MAX_ROLE_NAME_BYTES, "role name bytes")
}

pub(crate) fn content_kind_bytes(n: usize) -> Result<(), CoreError> {
    check(n, MAX_CONTENT_KIND_BYTES, "content kind bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    macro_rules! boundary {
        ($name:ident,$check:path,$n:expr) => {
            #[test]
            fn $name() {
                $check($n).unwrap();
                assert!(matches!(
                    $check($n + 1),
                    Err(CoreError::LimitExceeded { .. })
                ));
            }
        };
    }
    boundary!(space_accounts, super::space_accounts, 1024);
    boundary!(group_leaves, super::group_leaves, 4096);
    boundary!(history_edges, super::history_walk, 4096);
    boundary!(wrap_candidates, super::wrap_candidates, 16);
    boundary!(wrap_slice, super::wrap_slice, 65_536);
    boundary!(chunk, super::chunk_bytes, 65536);
    boundary!(single_item, super::single_item, 983_039);
    boundary!(item, super::item_bytes, 4294967296u64);
    boundary!(roles, super::roles, 32);
    boundary!(content_rules_per_role, super::content_rules_per_role, 32);
    boundary!(role_name_bytes, super::role_name_bytes, 64);
    boundary!(content_kind_bytes, super::content_kind_bytes, 64);
}
