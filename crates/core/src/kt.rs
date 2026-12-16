//! Key transparency verification (S0b, `spec/08-key-transparency.md`).
//!
//! T6a implements C2SP signed-note/checkpoint decoding, `0x04` Ed25519 witness quorum
//! verification, latest directory root verification (`EpochRoot` at `size - 1`), and
//! RFC 6962 consistency proofs. `0x06` ML-DSA-44 cosignatures wait on O2.
//! T5 adds the directory entries (`entry`) and the rules from one to the next (`history`).

pub mod base64;
pub mod checkpoint;
mod entry;
mod history;
pub mod state;

pub use checkpoint::{
    decode_note, key_id, verify_checkpoint, verify_consistency, verify_latest_root, Checkpoint,
    EpochRoot, NoteSignature, QuorumPolicy, SignedNote, VerifiedCheckpoint, VerifiedEpochRoot,
    WitnessKey, EPOCH_ROOT_LEN,
};
pub use entry::{
    kt_label, kt_label_tenant, AccountKtValue, InstalledKt, KtEntry, KtTombstone, KtTransition,
    PendingKind, PendingKt, SealAnchor, TenantKtValue, KT_ENTRY_VERSION,
};
pub use history::{check_kt_history, check_kt_tenant_successor, KtHistory};
pub use state::{AuditOutcome, KtAction, KtGate, KtState, KT_DIRECTORY_ORIGIN};
