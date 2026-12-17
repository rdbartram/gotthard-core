//! Authorship signatures for items, chunked objects, history wraps, and archive entries
//! (spec/01 "Authorship signatures (Q1.7 resolved)", GOT-42 T1).
//!
//! Signatures use [`GOTTHARD_SUITE`]'s signature scheme (currently Ed25519) under
//! [`crate::labels::ITEM_SIG`] (`"gotthard/v1/item-sig"`) with a domain-separating
//! [`SignedKind`]. Recovery and tenant signer keys are never valid authors.
//!
//! [`verify_object`] fails closed for removed authors: an unsealed removed author returns
//! [`CoreError::AuthorRemovedUnsealed`] and a sealed removed author whose coverage has not
//! been proven returns [`CoreError::AuthorNotCovered`]. Callers that explicitly hold
//! post-recovery objects awaiting a removal seal (O1) or perform removal-seal coverage
//! verification (T6) must opt in via [`verify_object_or_hold`].

use crate::{
    account::check_ed25519_key, labels, limits, wire::bounded_length, AccountId, CoreError,
    DeviceId, SecurityEventSink, TimeSample, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls_traits::{crypto::OpenMlsCrypto, signatures::Signer, types::SignatureScheme};
use std::io::Read;
use tls_codec::{
    Deserialize, Error as TlsError, Serialize, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice,
};

fn suite_signature_scheme() -> SignatureScheme {
    GOTTHARD_SUITE.signature_algorithm()
}

fn signature_len(scheme: SignatureScheme) -> Result<usize, CoreError> {
    match scheme {
        SignatureScheme::ED25519 => Ok(64),
        _ => Err(CoreError::UnsupportedSuite),
    }
}

fn check_author_key(scheme: SignatureScheme, pk: &[u8]) -> Result<(), CoreError> {
    match scheme {
        SignatureScheme::ED25519 => check_ed25519_key(pk).map_err(|_| CoreError::AuthorKeyInvalid),
        _ => Err(CoreError::UnsupportedSuite),
    }
}

/// Object category bound into [`AuthorSigInput`] under [`crate::labels::ITEM_SIG`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub enum SignedKind {
    Item = 1,
    ChunkedObject = 2,
    HistoryWrap = 3,
    ArchiveEntry = 4,
    HistoryBridge = 5,
}

/// Identifies the signing device and the roster version that authorizes its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorRef {
    pub account: AccountId,
    pub device: DeviceId,
    pub roster_version: u64,
}

impl crate::device::Device {
    /// Identify this signing device at the supplied authenticated roster version.
    pub(crate) fn author_ref(&self, roster_version: u64) -> AuthorRef {
        AuthorRef {
            account: self.account,
            device: self.id,
            roster_version,
        }
    }
}

/// Detached authorship signature carried on signed Gotthard objects (`spec/01`).
///
/// Wire encoding: `account[32] || device[16] || uint64 roster_version || opaque sig<V>`.
/// Uses variable-length `sig<V>` for post-quantum suite agility (matching `SignedRoster`);
/// in the current Ed25519 suite `sig` is always 64 bytes (122 bytes encoded: 2-byte varint length).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct AuthorSig {
    pub account: AccountId,
    pub device: DeviceId,
    pub roster_version: u64,
    pub sig: Vec<u8>,
}

impl Deserialize for AuthorSig {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, TlsError> {
        let expected_len =
            signature_len(suite_signature_scheme()).map_err(|_| TlsError::InvalidInput)?;
        let account = AccountId::tls_deserialize(r)?;
        let device = DeviceId::tls_deserialize(r)?;
        let roster_version = u64::tls_deserialize(r)?;
        let sig_len = bounded_length(r, expected_len)?;
        if sig_len != expected_len {
            return Err(TlsError::InvalidInput);
        }
        let mut sig = vec![0u8; expected_len];
        r.read_exact(&mut sig)?;
        Ok(Self {
            account,
            device,
            roster_version,
            sig,
        })
    }
}

/// Commitment authenticated by the effective roster transition for this author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalSealRef {
    pub authored_root: [u8; 32],
    pub authored_count: u64,
}

/// Lookup result from an [`AuthorDirectory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorStatus {
    /// Device is currently listed in `account`'s effective roster with this signature key.
    Listed(Vec<u8>),
    /// Device was listed at `roster_version` with `pk`, and has since been removed from
    /// `account`'s effective roster.
    Removed {
        pk: Vec<u8>,
        seal: Option<RemovalSealRef>,
    },
    /// Unknown account, device, or roster version (including ahead-of-tip or beyond
    /// `MAX_HISTORY_WALK`, or a non-device recovery/tenant signer key).
    Unknown,
}

/// Resolves `(account, device, roster_version)` against authenticated roster state at `now`.
///
/// Implementations MUST advance any pending delayed roster changes that have matured by `now`
/// through [`crate::roster::RosterView::effective_with_events`] (emitting the same roster
/// transition events to `sink`) and MUST NEVER return recovery or tenant signer keys as valid
/// authors.
pub trait AuthorDirectory {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        roster_version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> AuthorStatus;

    /// Optional side-object evidence. The effective roster supplies the trusted root and count.
    fn removal_proof(&self, _object: &[u8; 32]) -> Option<&crate::frontier::AccumulatorProof> {
        None
    }

    /// Fetch a detached proof after authenticating both the author and the removal commitment.
    fn fetch_removal_proof(
        &mut self,
        author: &VerifiedAuthor,
        _seal: &RemovalSealRef,
    ) -> Option<crate::frontier::AccumulatorProof> {
        self.removal_proof(&author.object_hash).cloned()
    }

    /// [`Self::fetch_removal_proof`] with "the source has nothing" told apart from "the
    /// manifest leaves this object out". The default knows no source, so it answers
    /// [`RemovalEvidence::NotCovered`] whenever there is no proof, as before. A directory
    /// that fetches manifests overrides it. Any proof it gives is still checked against
    /// the seal before it counts.
    fn fetch_removal_evidence(
        &mut self,
        author: &VerifiedAuthor,
        seal: &RemovalSealRef,
    ) -> RemovalEvidence {
        self.fetch_removal_proof(author, seal)
            .map_or(RemovalEvidence::NotCovered, RemovalEvidence::Proven)
    }

    fn with_proofs<'a>(&'a mut self, proofs: &'a RemovalProofs) -> ProofDirectory<'a, Self>
    where
        Self: Sized,
    {
        ProofDirectory {
            directory: self,
            proofs,
        }
    }
}

/// What a directory found for a sealed-removed author's object (spec/01 step 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemovalEvidence {
    /// An inclusion proof. Untrusted until it verifies against the seal.
    Proven(crate::frontier::AccumulatorProof),
    /// No manifest that matches the seal: the server served none, or only one that fails
    /// to rebuild to the seal's root and count. Fails closed with
    /// [`CoreError::RemovalManifestUnavailable`].
    NoEvidence,
    /// A manifest that rebuilds to the seal's root and count and leaves the object out.
    /// Fails closed with [`CoreError::AuthorNotCovered`].
    NotCovered,
}

/// Untrusted membership proofs keyed by the hash of the signed transcript.
pub type RemovalProofs = std::collections::BTreeMap<[u8; 32], crate::frontier::AccumulatorProof>;

pub struct ProofDirectory<'a, D> {
    directory: &'a mut D,
    proofs: &'a RemovalProofs,
}

impl<D: AuthorDirectory> AuthorDirectory for ProofDirectory<'_, D> {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        self.directory
            .status(account, device, version, now, crypto, sink)
    }
    fn fetch_removal_proof(
        &mut self,
        author: &VerifiedAuthor,
        seal: &RemovalSealRef,
    ) -> Option<crate::frontier::AccumulatorProof> {
        self.proofs
            .get(&author.object_hash)
            .cloned()
            .or_else(|| self.directory.fetch_removal_proof(author, seal))
    }
    fn fetch_removal_evidence(
        &mut self,
        author: &VerifiedAuthor,
        seal: &RemovalSealRef,
    ) -> RemovalEvidence {
        match self.proofs.get(&author.object_hash) {
            Some(proof) => RemovalEvidence::Proven(proof.clone()),
            None => self.directory.fetch_removal_evidence(author, seal),
        }
    }
    fn removal_proof(&self, object: &[u8; 32]) -> Option<&crate::frontier::AccumulatorProof> {
        self.proofs.get(object)
    }
}

/// Inclusive membership interval taken from an authenticated space epoch record
/// or authenticated Add/Remove history (spec/01). Supply this independently of
/// the object and its untrusted author fields, like a trusted item reference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceMembershipInterval {
    pub space: crate::SpaceId,
    pub account: AccountId,
    pub first_epoch: u64,
    pub last_epoch: u64,
}

impl SpaceMembershipInterval {
    /// Capture a single-epoch record directly from a locally authenticated MLS group.
    pub fn at_group_epoch(
        group: &openmls::prelude::MlsGroup,
        account: AccountId,
    ) -> Result<Self, CoreError> {
        let space = crate::SpaceId::from_group_id(group.group_id())?;
        for member in group.members() {
            if crate::device::identity_of(&member.credential)?.0 == account {
                let epoch = group.epoch().as_u64();
                return Ok(Self {
                    space,
                    account,
                    first_epoch: epoch,
                    last_epoch: epoch,
                });
            }
        }
        Err(CoreError::AuthorUnknown)
    }
}

/// The two authenticated inputs to space authorship verification. A device
/// roster alone cannot establish membership of the account in the space.
pub struct SpaceAuthorDirectory<'a, D> {
    pub rosters: &'a mut D,
    pub membership: &'a [SpaceMembershipInterval],
}

impl<D: AuthorDirectory> SpaceAuthorDirectory<'_, D> {
    /// Bind the directory to the space and epoch from the validated object header.
    pub fn at(&mut self, space: crate::SpaceId, epoch: u64) -> impl AuthorDirectory + '_ {
        EpochLookup {
            rosters: self.rosters,
            intervals: self.membership,
            space,
            epoch,
        }
    }
}

struct EpochLookup<'a, D> {
    rosters: &'a mut D,
    intervals: &'a [SpaceMembershipInterval],
    space: crate::SpaceId,
    epoch: u64,
}
impl<D: AuthorDirectory> AuthorDirectory for EpochLookup<'_, D> {
    fn fetch_removal_proof(
        &mut self,
        author: &VerifiedAuthor,
        seal: &RemovalSealRef,
    ) -> Option<crate::frontier::AccumulatorProof> {
        self.rosters.fetch_removal_proof(author, seal)
    }
    fn fetch_removal_evidence(
        &mut self,
        author: &VerifiedAuthor,
        seal: &RemovalSealRef,
    ) -> RemovalEvidence {
        self.rosters.fetch_removal_evidence(author, seal)
    }
    fn removal_proof(&self, object: &[u8; 32]) -> Option<&crate::frontier::AccumulatorProof> {
        self.rosters.removal_proof(object)
    }

    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        version: u64,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        let status = self
            .rosters
            .status(account, device, version, now, crypto, sink);
        if self.intervals.iter().any(|m| {
            m.space == self.space
                && m.account == account
                && (m.first_epoch..=m.last_epoch).contains(&self.epoch)
        }) {
            status
        } else {
            AuthorStatus::Unknown
        }
    }
}

/// Signature verification for a retired group. The caller must independently
/// check lineage coverage (including held-object release) before opening bytes.
/// This type deliberately does not implement the live group's AuthorDirectory.
pub struct RetiredAuthorDirectory<'a> {
    key: &'a crate::roster::HistoricalAuthorKey,
    scheme: SignatureScheme,
}

impl<'a> RetiredAuthorDirectory<'a> {
    /// Use the immutable Lineage authenticated in the successor GroupContext.
    pub fn at(
        lineage: &crate::history::bridge::Lineage<'_>,
        epoch: u64,
        membership: &crate::history::author_table::VerifiedAuthorTable<'_>,
        key: &'a crate::roster::HistoricalAuthorKey,
    ) -> Result<Self, CoreError> {
        crate::check_version(lineage.fields.old_protocol_version)?;
        let suite = openmls::prelude::Ciphersuite::try_from(lineage.fields.old_suite)
            .map_err(|_| CoreError::UnsupportedSuite)?;
        crate::check_suite(suite)?;
        Self::with_scheme(lineage, epoch, membership, key, suite.signature_algorithm())
    }

    pub(crate) fn with_scheme(
        lineage: &crate::history::bridge::Lineage<'_>,
        epoch: u64,
        membership: &crate::history::author_table::VerifiedAuthorTable<'_>,
        key: &'a crate::roster::HistoricalAuthorKey,
        scheme: SignatureScheme,
    ) -> Result<Self, CoreError> {
        if !membership.matches(lineage) || !membership.contains(key.author.account, epoch) {
            return Err(CoreError::AuthorUnknown);
        }
        Ok(Self { key, scheme })
    }

    /// Account archive ownership is established by the authenticated account roster itself.
    pub(crate) fn for_account_archive(
        key: &'a crate::roster::HistoricalAuthorKey,
        scheme: SignatureScheme,
    ) -> Self {
        Self { key, scheme }
    }

    /// Verify original signed bytes at the caller's authenticated object epoch.
    /// Returns author metadata, never an acceptance receipt or plaintext.
    pub fn verify(
        &self,
        kind: SignedKind,
        object_aad: &[u8],
        ct_hash: [u8; 32],
        sig: &AuthorSig,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<VerifiedAuthor, CoreError> {
        if sig.sig.len() != signature_len(self.scheme)? {
            return Err(CoreError::Codec);
        }
        let author = self.key.author;
        if (sig.account, sig.device, sig.roster_version)
            != (author.account, author.device, author.roster_version)
        {
            return Err(CoreError::AuthorUnknown);
        }
        let input = encode_author_sig_input(kind, object_aad, ct_hash, author)?;
        verify_signature_input(
            author,
            self.scheme,
            &self.key.public_key,
            &input,
            &sig.sig,
            crypto,
        )
    }
}

fn verify_signature_input(
    author: AuthorRef,
    scheme: SignatureScheme,
    pk: &[u8],
    input: &[u8],
    signature: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<VerifiedAuthor, CoreError> {
    check_author_key(scheme, pk)?;
    crypto
        .verify_signature(scheme, input, pk, signature)
        .map_err(|_| CoreError::AuthorSignatureInvalid)?;
    Ok(VerifiedAuthor {
        account: author.account,
        device: author.device,
        roster_version: author.roster_version,
        object_hash: hash_32(input, crypto)?,
    })
}

/// Authenticated author metadata produced after signature verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthor {
    pub account: AccountId,
    pub device: DeviceId,
    pub roster_version: u64,
    /// `ObjectHash = Hash(AuthorSigInput)` used in removal seals (GOT-42 T6).
    pub object_hash: [u8; 32],
}

/// A receipt issued after a complete, authenticated read. Its fields are private so a
/// caller cannot substitute the identity or transcript hash before indexing it.
pub struct AcceptedObject(pub(crate) VerifiedAuthor);

/// Explicit verification outcome returned by [`verify_object_or_hold`].
///
/// Callers MUST NOT decrypt or accept objects in the [`Held`](Self::Held) or
/// [`NeedsCoverage`](Self::NeedsCoverage) states without satisfying the removal-seal rules
/// (`spec/01` / GOT-42 T6).
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorVerification {
    /// Author is currently listed in the effective roster and the signature verified.
    Accepted(VerifiedAuthor),
    /// Author was removed with no removal seal (e.g., recovery- or tenant-signed removal
    /// awaiting a post-release device seal under O1). Signature verified; caller must hold
    /// the object until a seal covers `object_hash`.
    Held(VerifiedAuthor),
    /// Author was removed with a removal seal installed. Signature verified; caller must
    /// verify an inclusion proof of `author.object_hash` against `seal` before accepting (T6).
    NeedsCoverage {
        author: VerifiedAuthor,
        seal: RemovalSealRef,
    },
}

#[derive(TlsSerialize, TlsSize)]
struct AuthorSigInput<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    kind: SignedKind,
    account: AccountId,
    device: DeviceId,
    roster_version: u64,
    object_aad: VLByteSlice<'a>,
    ct_hash: [u8; 32],
}

/// Encode the canonical TLS `AuthorSigInput` signed by [`sign_object`] and verified by
/// [`verify_object`] / [`verify_object_or_hold`].
pub fn encode_author_sig_input(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    author: AuthorRef,
) -> Result<Vec<u8>, CoreError> {
    limits::wire(object_aad.len())?;
    let input = AuthorSigInput {
        label: VLByteSlice(labels::ITEM_SIG.as_bytes()),
        version: PROTOCOL_VERSION,
        kind,
        account: author.account,
        device: author.device,
        roster_version: author.roster_version,
        object_aad: VLByteSlice(object_aad),
        ct_hash,
    };
    limits::wire(tls_codec::Size::tls_serialized_len(&input))?;
    input.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

/// Compute `Hash(nonce || ciphertext)` for single-shot items, history wraps, and archive entries.
pub fn ciphertext_hash(
    nonce: &[u8],
    ciphertext: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 32], CoreError> {
    let total = nonce
        .len()
        .checked_add(ciphertext.len())
        .ok_or(CoreError::LimitExceeded { what: "wire bytes" })?;
    limits::wire(total)?;
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(ciphertext);
    hash_32(&buf, crypto)
}

/// Compute `ObjectHash = Hash(AuthorSigInput)` for removal-seal indexing and proofs.
pub fn object_hash(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    author: AuthorRef,
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 32], CoreError> {
    let input = encode_author_sig_input(kind, object_aad, ct_hash, author)?;
    hash_32(&input, crypto)
}

pub(crate) fn hash_32(data: &[u8], crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), data)
        .map_err(|_| CoreError::Mls("author hash failed"))?;
    digest.try_into().map_err(|_| CoreError::Codec)
}

/// Sign an authored object under [`crate::labels::ITEM_SIG`].
///
/// Returns the detached [`AuthorSig`] together with `ObjectHash = Hash(AuthorSigInput)` so
/// callers can record the authored object in their local index without re-encoding or re-hashing
/// `AuthorSigInput`.
pub fn sign_object(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    signer: &impl Signer,
    author: AuthorRef,
    crypto: &impl OpenMlsCrypto,
) -> Result<(AuthorSig, [u8; 32]), CoreError> {
    let scheme = suite_signature_scheme();
    if signer.signature_scheme() != scheme {
        return Err(CoreError::UnsupportedSuite);
    }
    let expected_len = signature_len(scheme)?;
    let input = encode_author_sig_input(kind, object_aad, ct_hash, author)?;
    let obj_hash = hash_32(&input, crypto)?;
    let sig = signer
        .sign(&input)
        .map_err(|_| CoreError::Mls("author signing failed"))?;
    if sig.len() != expected_len {
        return Err(CoreError::Codec);
    }
    Ok((
        AuthorSig {
            account: author.account,
            device: author.device,
            roster_version: author.roster_version,
            sig,
        },
        obj_hash,
    ))
}

/// Verify an authored object's [`AuthorSig`] before AEAD decryption, returning an explicit
/// [`AuthorVerification`] outcome for callers that support holding unsealed post-recovery
/// objects (O1) or checking removal-seal coverage (T6).
///
/// Verification order (`spec/01`): signature length → directory lookup (advancing roster
/// maturity at `now` and forwarding any roster transition events to `sink`, returning
/// [`CoreError::AuthorUnknown`] if unknown) → public-key validation
/// ([`CoreError::AuthorKeyInvalid`]) → signature verification
/// ([`CoreError::AuthorSignatureInvalid`]) → listed / held / needs-coverage classification.
#[allow(clippy::too_many_arguments)]
pub fn verify_object_or_hold(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    sig: &AuthorSig,
    dir: &mut impl AuthorDirectory,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<AuthorVerification, CoreError> {
    let scheme = suite_signature_scheme();
    let expected_len = signature_len(scheme)?;
    if sig.sig.len() != expected_len {
        return Err(CoreError::Codec);
    }
    let author = AuthorRef {
        account: sig.account,
        device: sig.device,
        roster_version: sig.roster_version,
    };
    let input = encode_author_sig_input(kind, object_aad, ct_hash, author)?;
    let status = dir.status(
        sig.account,
        sig.device,
        sig.roster_version,
        now,
        crypto,
        sink,
    );
    verify_resolved_object(author, &input, sig, status, crypto, sink)
}

/// Verify against the same roster result used for edge-specific authorization.
pub(crate) fn verify_resolved_object(
    author: AuthorRef,
    input: &[u8],
    sig: &AuthorSig,
    status: AuthorStatus,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<AuthorVerification, CoreError> {
    let pk = match &status {
        AuthorStatus::Listed(pk) | AuthorStatus::Removed { pk, .. } => pk.as_slice(),
        AuthorStatus::Unknown => return Err(CoreError::AuthorUnknown),
    };
    let verified = verify_signature_input(
        author,
        suite_signature_scheme(),
        pk,
        input,
        &sig.sig,
        crypto,
    )?;
    match status {
        AuthorStatus::Listed(_) => Ok(AuthorVerification::Accepted(verified)),
        AuthorStatus::Removed { seal: None, .. } => {
            sink.emit(crate::SecurityEvent::RemovalSealMissing {
                account: verified.account,
                device: verified.device,
            });
            Ok(AuthorVerification::Held(verified))
        }
        AuthorStatus::Removed {
            seal: Some(seal), ..
        } => Ok(AuthorVerification::NeedsCoverage {
            author: verified,
            seal,
        }),
        AuthorStatus::Unknown => Err(CoreError::AuthorUnknown),
    }
}

/// Verify the signature and any required removal proof before opening the object.
/// An authenticated, unsealed removal returns the retryable O1 hold.
#[allow(clippy::too_many_arguments)]
pub fn verify_object(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    sig: &AuthorSig,
    dir: &mut impl AuthorDirectory,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<VerifiedAuthor, CoreError> {
    verify_object_with_proof(kind, object_aad, ct_hash, sig, dir, None, now, crypto, sink)
}

/// Verify an optional detached coverage proof against the authenticated effective roster.
/// With no explicit proof, consult the directory for evidence after verifying the signature.
#[allow(clippy::too_many_arguments)]
pub fn verify_object_with_proof(
    kind: SignedKind,
    object_aad: &[u8],
    ct_hash: [u8; 32],
    sig: &AuthorSig,
    dir: &mut impl AuthorDirectory,
    proof: Option<&crate::frontier::AccumulatorProof>,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<VerifiedAuthor, CoreError> {
    let result = verify_object_or_hold(kind, object_aad, ct_hash, sig, dir, now, crypto, sink)?;
    resolve_coverage(result, dir, proof, crypto)
}

pub(crate) fn resolve_coverage(
    result: AuthorVerification,
    dir: &mut impl AuthorDirectory,
    proof: Option<&crate::frontier::AccumulatorProof>,
    crypto: &impl OpenMlsCrypto,
) -> Result<VerifiedAuthor, CoreError> {
    match result {
        AuthorVerification::Accepted(verified) => Ok(verified),
        AuthorVerification::Held(_) => Err(CoreError::AuthorRemovedUnsealed),
        AuthorVerification::NeedsCoverage { author, seal } => {
            let fetched;
            let proof = match proof {
                Some(proof) => proof,
                None => {
                    fetched = match dir.fetch_removal_evidence(&author, &seal) {
                        RemovalEvidence::Proven(proof) => proof,
                        RemovalEvidence::NoEvidence => {
                            return Err(CoreError::RemovalManifestUnavailable)
                        }
                        RemovalEvidence::NotCovered => return Err(CoreError::AuthorNotCovered),
                    };
                    &fetched
                }
            };
            crate::frontier::verify(
                &author.object_hash,
                seal.authored_root,
                seal.authored_count,
                proof,
                crypto,
            )?;
            Ok(author)
        }
    }
}

mod coverage;
pub use coverage::{
    ContentAuthorDirectory, ContentReadAuthority, LocalAcceptance, LocalHold, ObjectCoverage,
    RetiredReadEvidence, RetiredReadProofs, VerifiedHeldManifest,
};
