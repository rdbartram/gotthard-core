//! Label registry. Every label is listed in spec/00-overview.md section 6.

pub const STATE: &str = "gotthard/v1/state";
pub const HISTORY: &str = "gotthard/v1/history";
pub const HISTORY_BRIDGE: &str = "gotthard/v1/history-bridge";
pub const HISTORY_WRAP: &str = "gotthard/v1/history-wrap";
pub const ITEM: &str = "gotthard/v1/item";
/// Chunked item root key (D-024, spec/06).
pub const ITEM_CHUNK: &str = "gotthard/v1/item-chunk";
/// Per-object chunk key (D-024, spec/06).
pub const ITEM_CHUNK_KEY: &str = "gotthard/v1/item-chunk-key";
pub const ACCOUNT_ARCHIVE: &str = "gotthard/v1/account-archive";
pub const PENDING_VETO: &str = "gotthard/v1/pending-veto";
pub const ROSTER: &str = "gotthard/v1/roster";
pub const PAIRING_CODE: &str = "gotthard/v1/pairing-code";
pub const RECOVERY_CODE: &str = "gotthard/v1/recovery-code";
pub const RECOVERY_BIND: &str = "gotthard/v1/recovery-bind";
pub const INDEX_SEGMENT: &str = "gotthard/v1/index-segment";
pub const SHARE_LINK: &str = "gotthard/v1/share-link";
/// Manifest signatures (search index); adopted at G0 (spec/04, Q4.2).
pub const INDEX_MANIFEST: &str = "gotthard/v1/index-manifest";
/// Author signatures on items; adopted at G0 (spec/01, Q1.7).
pub const ITEM_SIG: &str = "gotthard/v1/item-sig";
/// Business admin approvals of a tenant recovery; version 2 only (spec/03, GOT-42 G4).
pub const ADMIN_APPROVAL: &str = "gotthard/v1/admin-approval";
/// Key-transparency directory epoch-root leaf prefix (spec/08, S0b T6a).
pub const KT_EPOCH_ROOT: &str = "gotthard/v1/kt-epoch-root";

/// Tenant recovery policy signed by the tenant; version 2 only (spec/03, S0b T3).
pub const TENANT_POLICY: &str = "gotthard/v1/tenant-policy";
/// A device's note in the key log of what it sealed; version 2 only (spec/08, S0b T5).
pub const SEAL_ANCHOR: &str = "gotthard/v1/seal-anchor";
/// A tenant's key log entry, signed by the key in the one before; version 2 only (spec/08).
pub const KT_TENANT_PUBLISH: &str = "gotthard/v1/kt-tenant-publish";
/// Retires a key log label and names its successor; version 2 only (spec/08).
pub const KT_RETIRE: &str = "gotthard/v1/kt-retire";

/// Every label, for uniqueness and prefix checks.
pub const ALL: &[&str] = &[
    STATE,
    HISTORY,
    HISTORY_WRAP,
    HISTORY_BRIDGE,
    ITEM,
    ITEM_CHUNK,
    ITEM_CHUNK_KEY,
    ACCOUNT_ARCHIVE,
    ROSTER,
    PENDING_VETO,
    PAIRING_CODE,
    RECOVERY_CODE,
    RECOVERY_BIND,
    INDEX_SEGMENT,
    SHARE_LINK,
    INDEX_MANIFEST,
    ITEM_SIG,
    ADMIN_APPROVAL,
    TENANT_POLICY,
    KT_EPOCH_ROOT,
    SEAL_ANCHOR,
    KT_TENANT_PUBLISH,
    KT_RETIRE,
];
