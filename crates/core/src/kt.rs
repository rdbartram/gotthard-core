//! Key transparency verification (S0b, `spec/08-key-transparency.md`).
//!
//! T6a implements C2SP signed-note/checkpoint decoding, `0x04` Ed25519 witness quorum
//! verification, latest directory root verification (`EpochRoot` at `size - 1`), and
//! RFC 6962 consistency proofs. `0x06` ML-DSA-44 cosignatures wait on O2.

pub mod base64;
pub mod checkpoint;
pub mod state;

pub use checkpoint::{
    decode_note, key_id, verify_checkpoint, verify_consistency, verify_latest_root, Checkpoint,
    EpochRoot, NoteSignature, QuorumPolicy, SignedNote, VerifiedCheckpoint, VerifiedEpochRoot,
    WitnessKey, EPOCH_ROOT_LEN,
};
pub use state::{AuditOutcome, KtAction, KtGate, KtState, KT_DIRECTORY_ORIGIN};
