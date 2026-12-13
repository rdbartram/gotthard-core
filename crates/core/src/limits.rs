//! Inclusive resource limits from spec/00 §4. Check counts before growing state.
use crate::CoreError;

pub const MAX_DEVICES_PER_ACCOUNT: usize = 32;
pub const MAX_RECOVERY_SIGNERS: usize = 8;
pub const MAX_SPACE_ACCOUNTS: usize = 1024;
pub const MAX_GROUP_LEAVES: usize = 4096;
pub const MAX_HISTORY_WALK: usize = 4096;
pub const MAX_WRAP_CANDIDATES_PER_EDGE: usize = 16;
pub const CHUNK_BYTES: usize = 65_536;
pub const MAX_ITEM_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_WIRE_MESSAGE_BYTES: usize = 1_048_576;
pub const MAX_FORK_EVENTS_RETAINED: usize = 64;
pub const MAX_SEEN_BOOTS: usize = 64;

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

pub fn space_accounts(n: usize) -> Result<(), CoreError> {
    check(n, MAX_SPACE_ACCOUNTS, "space accounts")
}

pub fn group_leaves(n: usize) -> Result<(), CoreError> {
    check(n, MAX_GROUP_LEAVES, "group leaves")
}

/// Preflight a history open before fetching any wraps.
pub fn history_walk(edges: usize) -> Result<(), CoreError> {
    check(edges, MAX_HISTORY_WALK, "history edges")
}

pub fn wrap_candidates(n: usize) -> Result<(), CoreError> {
    check(n, MAX_WRAP_CANDIDATES_PER_EDGE, "wrap candidates")
}

/// Size preflight only. A10 defines final-chunk handling.
pub fn chunk_bytes(n: usize) -> Result<(), CoreError> {
    check(n, CHUNK_BYTES, "chunk bytes")
}

pub fn item_bytes(n: u64) -> Result<(), CoreError> {
    if n > MAX_ITEM_BYTES {
        return Err(CoreError::LimitExceeded { what: "item bytes" });
    }
    Ok(())
}
