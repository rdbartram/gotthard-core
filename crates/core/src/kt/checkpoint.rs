//! C2SP signed notes, checkpoints, `0x04` Ed25519 witness quorum, latest directory root,
//! and RFC 6962 consistency proofs (`spec/08-key-transparency.md`, S0b T6a).

use crate::{
    account::check_ed25519_key,
    kt::base64,
    labels,
    limits::{
        KT_MAX_EXTERNALS, KT_MAX_FUTURE_SECS, KT_MAX_KEY_NAME_BYTES, KT_MAX_NOTE_BYTES,
        KT_MAX_NOTE_SIGNATURES,
    },
    CoreError, GOTTHARD_SUITE,
};
use openmls_traits::{crypto::OpenMlsCrypto, types::SignatureScheme};
use std::collections::{BTreeMap, BTreeSet};

/// Exact byte length of a directory-log [`EpochRoot`] leaf (`25 + 8 + 32 + 8`).
pub const EPOCH_ROOT_LEN: usize = 73;

const LOG_KEY_TYPE: u8 = 0x01;
const COSIG_ED25519_KEY_TYPE: u8 = 0x04;
const MAX_TREE_PROOF_LEN: usize = 64;

fn sha256(data: &[u8], crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), data)
        .map_err(|_| CoreError::Codec)?;
    digest.try_into().map_err(|_| CoreError::Codec)
}

fn node_hash(
    left: &[u8; 32],
    right: &[u8; 32],
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 32], CoreError> {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf, crypto)
}

pub(crate) fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= KT_MAX_KEY_NAME_BYTES
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '+')
}

fn parse_decimal_u64(s: &str) -> Result<u64, CoreError> {
    if s == "0" {
        return Ok(0);
    }
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(CoreError::Codec);
    };
    if !(b'1'..=b'9').contains(&first) || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(CoreError::Codec);
    }
    s.parse::<u64>().map_err(|_| CoreError::Codec)
}

/// Directory-log leaf anchoring one akd epoch root.
///
/// Fixed 73-byte big-endian layout (shared with T12b Go code):
/// `25-byte ASCII "gotthard/v1/kt-epoch-root" || u64 akd_epoch || [u8; 32] root || u64 logged_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochRoot {
    pub akd_epoch: u64,
    pub root: [u8; 32],
    pub logged_at: u64,
}

impl EpochRoot {
    /// Encode to the canonical 73-byte directory-log leaf.
    pub fn encode(&self) -> [u8; EPOCH_ROOT_LEN] {
        let mut out = [0u8; EPOCH_ROOT_LEN];
        let prefix = labels::KT_EPOCH_ROOT.as_bytes();
        out[..25].copy_from_slice(prefix);
        out[25..33].copy_from_slice(&self.akd_epoch.to_be_bytes());
        out[33..65].copy_from_slice(&self.root);
        out[65..73].copy_from_slice(&self.logged_at.to_be_bytes());
        out
    }

    /// Decode an exact 73-byte directory-log leaf, verifying the label prefix.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: &[u8; EPOCH_ROOT_LEN] = bytes.try_into().map_err(|_| CoreError::Codec)?;
        if &arr[..25] != labels::KT_EPOCH_ROOT.as_bytes() {
            return Err(CoreError::Codec);
        }
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&arr[25..33]);
        let mut root = [0u8; 32];
        root.copy_from_slice(&arr[33..65]);
        let mut logged_bytes = [0u8; 8];
        logged_bytes.copy_from_slice(&arr[65..73]);
        Ok(Self {
            akd_epoch: u64::from_be_bytes(epoch_bytes),
            root,
            logged_at: u64::from_be_bytes(logged_bytes),
        })
    }

    /// Compute the RFC 6962 Merkle leaf hash `SHA-256(0x00 || encode())`.
    pub fn leaf_hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        let mut buf = [0u8; 1 + EPOCH_ROOT_LEN];
        buf[0] = 0x00;
        buf[1..].copy_from_slice(&self.encode());
        sha256(&buf, crypto)
    }
}

/// Parsed three-line C2SP tlog-checkpoint body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
}

/// One decoded signature line from a C2SP signed note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: [u8; 4],
    pub signature: Vec<u8>,
}

/// Decoded C2SP signed note carrying a strict three-line checkpoint and its signature lines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedNote {
    text: String,
    checkpoint: Checkpoint,
    signatures: Vec<NoteSignature>,
}

impl SignedNote {
    /// Exact signed note text, including the newline after the third line and excluding the
    /// separating empty line.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Parsed checkpoint header.
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Decoded signature lines in wire order.
    pub fn signatures(&self) -> &[NoteSignature] {
        &self.signatures
    }

    /// Re-encode to the canonical C2SP signed-note wire form.
    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(self.text.len() + 1 + self.signatures.len() * 128);
        out.push_str(&self.text);
        out.push('\n');
        for sig in &self.signatures {
            let mut raw = Vec::with_capacity(4 + sig.signature.len());
            raw.extend_from_slice(&sig.key_id);
            raw.extend_from_slice(&sig.signature);
            out.push_str("— ");
            out.push_str(&sig.name);
            out.push(' ');
            out.push_str(&base64::encode(&raw));
            out.push('\n');
        }
        out
    }
}

/// Witness verification key (`0x04` Ed25519 cosignature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessKey {
    pub name: String,
    pub ed25519: Vec<u8>,
}

/// Validated witness quorum policy (`own` plus `external_needed` of `external`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumPolicy {
    own: WitnessKey,
    external: Vec<WitnessKey>,
    external_needed: u8,
    time_externals_needed: u8,
}

impl QuorumPolicy {
    /// Validate witness names, Ed25519 keys, uniqueness, and quorum/time thresholds.
    pub fn new(
        own: WitnessKey,
        external: Vec<WitnessKey>,
        external_needed: u8,
        time_externals_needed: u8,
    ) -> Result<Self, CoreError> {
        if external.len() > KT_MAX_EXTERNALS
            || external_needed == 0
            || usize::from(external_needed) > external.len()
            || time_externals_needed == 0
            || time_externals_needed > external_needed
        {
            return Err(CoreError::KtPolicyInvalid);
        }
        let mut seen_names: BTreeSet<&str> = BTreeSet::new();
        let mut seen_keys: BTreeSet<&[u8]> = BTreeSet::new();
        for w in std::iter::once(&own).chain(external.iter()) {
            if !valid_key_name(&w.name) {
                return Err(CoreError::KtPolicyInvalid);
            }
            check_ed25519_key(&w.ed25519).map_err(|_| CoreError::KtPolicyInvalid)?;
            if !seen_names.insert(w.name.as_str()) {
                return Err(CoreError::KtPolicyInvalid);
            }
            if !seen_keys.insert(w.ed25519.as_slice()) {
                return Err(CoreError::KtPolicyInvalid);
            }
        }
        Ok(Self {
            own,
            external,
            external_needed,
            time_externals_needed,
        })
    }

    pub fn own(&self) -> &WitnessKey {
        &self.own
    }

    pub fn external(&self) -> &[WitnessKey] {
        &self.external
    }

    pub fn external_needed(&self) -> u8 {
        self.external_needed
    }

    pub fn time_externals_needed(&self) -> u8 {
        self.time_externals_needed
    }
}

/// Checkpoint whose origin, log signature, own witness, and external quorum have verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    checkpoint: Checkpoint,
    own_name: String,
    own_time: u64,
    external_times: BTreeMap<String, u64>,
    time_externals_needed: u8,
}

impl VerifiedCheckpoint {
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Verified non-zero cosignature timestamp for `witness` (own or external), if present.
    pub fn cosig_time(&self, witness: &str) -> Option<u64> {
        if witness == self.own_name {
            Some(self.own_time)
        } else {
            self.external_times.get(witness).copied()
        }
    }

    /// The `time_externals_needed`-th latest external witness timestamp.
    pub fn external_time(&self) -> u64 {
        let mut times: Vec<u64> = self.external_times.values().copied().collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        let idx = usize::from(self.time_externals_needed).saturating_sub(1);
        times.get(idx).copied().unwrap_or(0)
    }

    /// Verified non-zero timestamps for all external witnesses that signed this checkpoint.
    pub fn external_times(&self) -> &BTreeMap<String, u64> {
        &self.external_times
    }

    /// Configured `time_externals_needed` threshold from the policy that verified this checkpoint.
    pub fn time_externals_needed(&self) -> u8 {
        self.time_externals_needed
    }

    /// The `time_externals_needed`-th latest external witness timestamp among those at or below
    /// `max_time`, or `None` if fewer than `time_externals_needed` non-future externals remain.
    #[allow(dead_code)] // Called by KtState::record_audit (T7 and integration tests under `testkit`).
    pub(crate) fn external_time_capped(&self, max_time: u64) -> Option<u64> {
        let mut times: Vec<u64> = self
            .external_times
            .values()
            .copied()
            .filter(|&t| t <= max_time)
            .collect();
        times.sort_unstable_by(|a, b| b.cmp(a));
        let idx = usize::from(self.time_externals_needed).checked_sub(1)?;
        times.get(idx).copied()
    }
}

/// Latest directory-log [`EpochRoot`] verified at index `size - 1` under a [`VerifiedCheckpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEpochRoot {
    checkpoint: VerifiedCheckpoint,
    epoch_root: EpochRoot,
}

impl VerifiedEpochRoot {
    /// Log origin of the verified checkpoint carrying this epoch root.
    ///
    /// Directory callers (T7) must verify that this matches the expected directory-log origin.
    pub fn origin(&self) -> &str {
        &self.checkpoint.checkpoint.origin
    }

    pub fn checkpoint(&self) -> &VerifiedCheckpoint {
        &self.checkpoint
    }

    pub fn epoch_root(&self) -> &EpochRoot {
        &self.epoch_root
    }
}

/// Compute the 4-byte C2SP note key ID: `SHA-256(name || 0x0A || key_type || public_key)[..4]`.
pub fn key_id(
    name: &str,
    key_type: u8,
    public_key: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 4], CoreError> {
    let mut buf = Vec::with_capacity(
        name.len()
            .saturating_add(2)
            .saturating_add(public_key.len()),
    );
    buf.extend_from_slice(name.as_bytes());
    buf.push(0x0A);
    buf.push(key_type);
    buf.extend_from_slice(public_key);
    let digest = sha256(&buf, crypto)?;
    Ok([digest[0], digest[1], digest[2], digest[3]])
}

/// Decode a C2SP signed note carrying a strict three-line checkpoint.
///
/// Enforces `KT_MAX_NOTE_BYTES` and `KT_MAX_NOTE_SIGNATURES` before decoding, rejects
/// extension lines, leading-zero sizes, malformed base64, and duplicate `(name, key_id)` lines.
pub fn decode_note(bytes: &[u8]) -> Result<SignedNote, CoreError> {
    if bytes.len() > KT_MAX_NOTE_BYTES {
        return Err(CoreError::Codec);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| CoreError::Codec)?;
    if s.contains('\r') {
        return Err(CoreError::Codec);
    }
    let Some(without_final_nl) = s.strip_suffix('\n') else {
        return Err(CoreError::Codec);
    };
    let Some((body, sig_block)) = without_final_nl.split_once("\n\n") else {
        return Err(CoreError::Codec);
    };
    if sig_block.is_empty() {
        return Err(CoreError::Codec);
    }

    // Check signature-line bound before allocating.
    let mut sig_count = 0usize;
    for _ in sig_block.split('\n') {
        sig_count += 1;
        if sig_count > KT_MAX_NOTE_SIGNATURES {
            return Err(CoreError::Codec);
        }
    }

    // Strict three-line checkpoint text (no extension lines).
    let mut body_lines = body.split('\n');
    let Some(origin) = body_lines.next() else {
        return Err(CoreError::Codec);
    };
    let Some(size_str) = body_lines.next() else {
        return Err(CoreError::Codec);
    };
    let Some(root_b64) = body_lines.next() else {
        return Err(CoreError::Codec);
    };
    if body_lines.next().is_some() {
        return Err(CoreError::Codec);
    }
    if !valid_key_name(origin) {
        return Err(CoreError::Codec);
    }
    let size = parse_decimal_u64(size_str)?;
    let root_bytes = base64::decode(root_b64.as_bytes())?;
    let root: [u8; 32] = root_bytes.try_into().map_err(|_| CoreError::Codec)?;

    let mut text = String::with_capacity(body.len() + 1);
    text.push_str(body);
    text.push('\n');

    let mut signatures = Vec::with_capacity(sig_count);
    let mut seen: BTreeSet<(&str, [u8; 4])> = BTreeSet::new();
    for line in sig_block.split('\n') {
        let Some(rest) = line.strip_prefix("— ") else {
            return Err(CoreError::Codec);
        };
        let Some((name, sig_b64)) = rest.split_once(' ') else {
            return Err(CoreError::Codec);
        };
        if !valid_key_name(name) || sig_b64.is_empty() || sig_b64.contains(' ') {
            return Err(CoreError::Codec);
        }
        let raw = base64::decode(sig_b64.as_bytes())?;
        if raw.len() < 5 {
            return Err(CoreError::Codec);
        }
        let kid: [u8; 4] = [raw[0], raw[1], raw[2], raw[3]];
        if !seen.insert((name, kid)) {
            return Err(CoreError::Codec);
        }
        signatures.push(NoteSignature {
            name: name.to_owned(),
            key_id: kid,
            signature: raw[4..].to_vec(),
        });
    }

    Ok(SignedNote {
        text,
        checkpoint: Checkpoint {
            origin: origin.to_owned(),
            size,
            root,
        },
        signatures,
    })
}

fn verify_cosig_0x04(
    sig_payload: &[u8],
    note_text: &str,
    public_key: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<u64, CoreError> {
    if sig_payload.len() != 72 {
        return Err(CoreError::KtQuorum);
    }
    let mut time_bytes = [0u8; 8];
    time_bytes.copy_from_slice(&sig_payload[..8]);
    let time = u64::from_be_bytes(time_bytes);
    let sig = &sig_payload[8..72];
    let signed = format!("cosignature/v1\ntime {time}\n{note_text}");
    crypto
        .verify_signature(SignatureScheme::ED25519, signed.as_bytes(), public_key, sig)
        .map_err(|_| CoreError::KtQuorum)?;
    Ok(time)
}

/// Verify a decoded checkpoint note's origin, log `0x01` signature, and witness `0x04` quorum.
///
/// Unknown signature lines are ignored. Any signature line matching a known key (log, own
/// witness, or configured external) with an invalid signature refuses the entire note.
pub fn verify_checkpoint(
    note: &SignedNote,
    origin: &str,
    log_key: &[u8],
    policy: &QuorumPolicy,
    crypto: &impl OpenMlsCrypto,
) -> Result<VerifiedCheckpoint, CoreError> {
    if !valid_key_name(origin) || note.checkpoint.origin != origin {
        return Err(CoreError::KtQuorum);
    }
    check_ed25519_key(log_key).map_err(|_| CoreError::KtQuorum)?;
    if log_key == policy.own.ed25519.as_slice()
        || policy
            .external
            .iter()
            .any(|w| w.ed25519.as_slice() == log_key)
    {
        return Err(CoreError::KtPolicyInvalid);
    }

    let log_kid = key_id(origin, LOG_KEY_TYPE, log_key, crypto)?;
    let own_kid = key_id(
        &policy.own.name,
        COSIG_ED25519_KEY_TYPE,
        &policy.own.ed25519,
        crypto,
    )?;
    let mut ext_keys: BTreeMap<(&str, [u8; 4]), &[u8]> = BTreeMap::new();
    for w in &policy.external {
        let kid = key_id(&w.name, COSIG_ED25519_KEY_TYPE, &w.ed25519, crypto)?;
        ext_keys.insert((w.name.as_str(), kid), w.ed25519.as_slice());
    }

    let mut log_verified = false;
    let mut own_time: Option<u64> = None;
    let mut external_times: BTreeMap<String, u64> = BTreeMap::new();

    for sig in &note.signatures {
        if sig.name == origin && sig.key_id == log_kid {
            if sig.signature.len() != 64 {
                return Err(CoreError::KtQuorum);
            }
            crypto
                .verify_signature(
                    SignatureScheme::ED25519,
                    note.text.as_bytes(),
                    log_key,
                    &sig.signature,
                )
                .map_err(|_| CoreError::KtQuorum)?;
            log_verified = true;
            continue;
        }
        if sig.name == policy.own.name && sig.key_id == own_kid {
            let time = verify_cosig_0x04(&sig.signature, &note.text, &policy.own.ed25519, crypto)?;
            if time > 0 {
                own_time = Some(time);
            }
            continue;
        }
        if let Some(&ext_pub) = ext_keys.get(&(sig.name.as_str(), sig.key_id)) {
            let time = verify_cosig_0x04(&sig.signature, &note.text, ext_pub, crypto)?;
            if time > 0 {
                external_times.insert(sig.name.clone(), time);
            }
        }
    }

    if !log_verified {
        return Err(CoreError::KtQuorum);
    }
    let Some(own_time) = own_time else {
        return Err(CoreError::KtQuorum);
    };
    if external_times.len() < usize::from(policy.external_needed) {
        return Err(CoreError::KtQuorum);
    }

    Ok(VerifiedCheckpoint {
        checkpoint: note.checkpoint.clone(),
        own_name: policy.own.name.clone(),
        own_time,
        external_times,
        time_externals_needed: policy.time_externals_needed,
    })
}

fn verify_inclusion_at(
    leaf_hash: [u8; 32],
    index: u64,
    size: u64,
    proof: &[[u8; 32]],
    expected_root: [u8; 32],
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    if size == 0 || index >= size || proof.len() > MAX_TREE_PROOF_LEN {
        return Err(CoreError::KtInclusion);
    }
    let mut fn_idx = index;
    let mut sn = size - 1;
    let mut r = leaf_hash;
    for p in proof {
        if sn == 0 {
            return Err(CoreError::KtInclusion);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = node_hash(p, &r, crypto)?;
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p, crypto)?;
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 || r != expected_root {
        return Err(CoreError::KtInclusion);
    }
    Ok(())
}

/// Verify that `leaf` is the latest leaf (index `size - 1`) under `checkpoint` and that
/// `leaf.logged_at` is at most `KT_MAX_FUTURE_SECS` after `checkpoint.external_time()`.
pub fn verify_latest_root(
    checkpoint: &VerifiedCheckpoint,
    leaf: &EpochRoot,
    inclusion: &[[u8; 32]],
    crypto: &impl OpenMlsCrypto,
) -> Result<VerifiedEpochRoot, CoreError> {
    let size = checkpoint.checkpoint.size;
    if size == 0 {
        return Err(CoreError::KtInclusion);
    }
    let leaf_hash = leaf.leaf_hash(crypto)?;
    verify_inclusion_at(
        leaf_hash,
        size - 1,
        size,
        inclusion,
        checkpoint.checkpoint.root,
        crypto,
    )?;
    if leaf.logged_at
        > checkpoint
            .external_time()
            .saturating_add(KT_MAX_FUTURE_SECS)
    {
        return Err(CoreError::KtLoggedAtInvalid);
    }
    Ok(VerifiedEpochRoot {
        checkpoint: checkpoint.clone(),
        epoch_root: *leaf,
    })
}

/// Verify an RFC 6962 consistency proof from `old` to `new`.
///
/// Both `old` and `new` **must already be verified** via [`verify_checkpoint`] (or restored from
/// a sealed local snapshot of a prior [`VerifiedCheckpoint`]). This function checks the Merkle
/// tree relationship only and does not re-verify checkpoint signatures.
///
/// Equal sizes require equal roots and an empty proof. `old.size == 0` requires the
/// empty-tree root `SHA-256("")` and an empty proof. `new.size < old.size` returns
/// `Err(CoreError::KtInclusion)`.
pub fn verify_consistency(
    old: &Checkpoint,
    new: &Checkpoint,
    proof: &[[u8; 32]],
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    if old.origin != new.origin || new.size < old.size || proof.len() > MAX_TREE_PROOF_LEN {
        return Err(CoreError::KtInclusion);
    }
    if old.size == 0 {
        let empty = sha256(&[], crypto)?;
        if old.root != empty || !proof.is_empty() {
            return Err(CoreError::KtInclusion);
        }
        if new.size == 0 && new.root != empty {
            return Err(CoreError::KtInclusion);
        }
        return Ok(());
    }
    if old.size == new.size {
        if old.root != new.root || !proof.is_empty() {
            return Err(CoreError::KtInclusion);
        }
        return Ok(());
    }

    let mut fn_idx = old.size - 1;
    let mut sn = new.size - 1;
    let mut iter = proof.iter();
    let (mut fr, mut sr) = if old.size.is_power_of_two() {
        (old.root, old.root)
    } else {
        let Some(&first) = iter.next() else {
            return Err(CoreError::KtInclusion);
        };
        (first, first)
    };
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }
    for c in iter {
        if sn == 0 {
            return Err(CoreError::KtInclusion);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = node_hash(c, &fr, crypto)?;
            sr = node_hash(c, &sr, crypto)?;
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c, crypto)?;
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 || fr != old.root || sr != new.root {
        return Err(CoreError::KtInclusion);
    }
    Ok(())
}
