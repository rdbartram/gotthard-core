//! Cross-group history wraps for a single independently authenticated ReInit edge.
use super::{old_key_commitment, wrap_info, HistoryBridge, Lineage};
use crate::authorship::{
    ciphertext_hash, encode_author_sig_input, resolve_coverage, sign_object,
    verify_resolved_object, AuthorDirectory, AuthorRef, AuthorSig, AuthorStatus, SignedKind,
};
use crate::device::{identity_of, SignatureKeyPair};
use crate::history::{HistoryKey, HISTORY_KEY_LEN};
use crate::migration::MigrateAuthority;
use crate::space::{HistoryAccess, SpaceRule, LINEAGE};
use crate::{limits, wire, CoreError, SecurityEventSink, SpaceId, TimeSample, GOTTHARD_SUITE};
use openmls::prelude::{LeafNodeIndex, Member, MlsGroup};
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use tls_codec::{SecretVLBytes, Serialize, VLByteSlice};
use zeroize::Zeroizing;

/// Retained public evidence from an authenticated MLS epoch. The history
/// store supplies snapshots from the reader's accepted branch, never from a blob.
#[derive(Clone)]
pub struct BridgeEpoch {
    space: SpaceId,
    epoch: u64,
    authenticator: [u8; 32],
    pub(in crate::history) rule: HistoryAccess,
    pub(in crate::history) lineage: Option<Vec<u8>>,
    members: Vec<Member>,
}
impl BridgeEpoch {
    /// Capture public membership evidence from this device’s authenticated MLS state.
    pub fn from_space(space: &crate::space::Space) -> Result<Self, CoreError> {
        Self::capture(space.mls_group())
    }
    pub fn position(&self) -> (SpaceId, u64) {
        (self.space, self.epoch)
    }

    pub(crate) fn capture(group: &MlsGroup) -> Result<Self, CoreError> {
        crate::check_suite(group.ciphersuite())?;
        let space = SpaceId::from_group_id(group.group_id())?;
        let rule = SpaceRule::read(group.extensions(), space)?.history_for_new_people;
        limits::group_leaves(group.members().take(crate::MAX_GROUP_LEAVES + 1).count())?;
        Ok(Self {
            space,
            epoch: group.epoch().as_u64(),
            authenticator: group
                .epoch_authenticator()
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Codec)?,
            rule,
            lineage: group.extensions().unknown(LINEAGE).map(|e| e.0.clone()),
            members: group.members().collect(),
        })
    }

    fn member(&self, author: AuthorRef, pk: &[u8]) -> Result<&Member, CoreError> {
        self.members
            .iter()
            .find(|m| {
                m.signature_key == pk
                    && identity_of(&m.credential) == Ok((author.account, author.device))
            })
            .ok_or(CoreError::AuthorUnknown)
    }
}

pub(crate) enum Publication {
    Initial,
    Repair,
}

/// Borrows the successor extension and the two authenticated membership epochs.
pub(crate) struct CheckedLineage<'a> {
    predecessor: &'a BridgeEpoch,
    start: &'a BridgeEpoch,
    agreed: Lineage<'a>,
    bytes: &'a [u8],
}
impl<'a> CheckedLineage<'a> {
    /// The successor may already be beyond epoch one when a late joiner reads.
    /// Both historical snapshots must come from the accepted history of this edge.
    pub(crate) fn from_successor(
        old: &'a BridgeEpoch,
        start: &'a BridgeEpoch,
        current: &'a MlsGroup,
    ) -> Result<Self, CoreError> {
        crate::check_suite(current.ciphersuite())?;
        let id = SpaceId::from_group_id(current.group_id())?;
        let rule = SpaceRule::read(current.extensions(), id)?.history_for_new_people;
        if !current.is_active()
            || (current.epoch().as_u64() == 1
                && current.epoch_authenticator().as_slice() != start.authenticator)
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Self::from_epochs(
            old,
            start,
            id,
            current.epoch().as_u64(),
            rule,
            current
                .extensions()
                .unknown(LINEAGE)
                .map(|e| e.0.as_slice()),
        )
    }

    pub(in crate::history) fn from_epochs(
        old: &'a BridgeEpoch,
        start: &'a BridgeEpoch,
        id: SpaceId,
        epoch: u64,
        rule: HistoryAccess,
        extension: Option<&'a [u8]>,
    ) -> Result<Self, CoreError> {
        if [old.rule, start.rule, rule].contains(&HistoryAccess::Deny) {
            return Err(CoreError::MigrationNotPermitted);
        }
        let bytes = extension.ok_or(CoreError::HistoryWrapInvalid)?;
        if start.epoch != 1
            || epoch < 1
            || start.space != id
            || start.lineage.as_deref() != Some(bytes)
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let agreed = Lineage::decode_for(bytes, Some(id))?;
        let f = &agreed.fields;
        crate::check_version(f.old_protocol_version)?;
        if f.old_suite != u16::from(GOTTHARD_SUITE) {
            return Err(CoreError::UnsupportedSuite);
        }
        if (f.old_space, f.old_last_epoch, f.old_epoch_authenticator)
            != (old.space, old.epoch, old.authenticator)
            || agreed.prev_lineage != old.lineage.as_deref()
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(Self {
            predecessor: old,
            start,
            agreed,
            bytes,
        })
    }

    fn key_context(&self, id: SpaceId, new: &HistoryKey) -> Result<(), CoreError> {
        if id != self.start.space || (new.space, new.epoch) != (id, 1) {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(())
    }

    fn authorize(
        &self,
        author: AuthorRef,
        pk: &[u8],
        authority: &dyn MigrateAuthority,
    ) -> Result<LeafNodeIndex, CoreError> {
        let old = self.predecessor.member(author, pk)?;
        let new = self.start.member(author, pk)?;
        authority.may_migrate(self.predecessor.space, old, self.predecessor.epoch)?;
        Ok(new.index)
    }

    fn key(&self, new: &HistoryKey, c: &impl OpenMlsCrypto) -> Result<SecretVLBytes, CoreError> {
        let info = wrap_info(
            self.start.space,
            self.predecessor.space,
            self.predecessor.epoch,
        )?;
        c.hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            new.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .map_err(|_| CoreError::HistoryWrapInvalid)
    }

    fn check_old(&self, old: &HistoryKey, c: &impl OpenMlsCrypto) -> Result<(), CoreError> {
        if (old.space, old.epoch) != (self.predecessor.space, self.predecessor.epoch) {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let commitment = old_key_commitment(old, c)?;
        if !commitments_equal(&commitment, &self.agreed.fields.old_key_commitment)? {
            return Err(CoreError::HistoryWrapInvalid);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn seal(
        &self,
        purpose: Publication,
        new: &HistoryKey,
        old: &HistoryKey,
        author: AuthorRef,
        signer: &SignatureKeyPair,
        authors: &mut impl AuthorDirectory,
        authority: &dyn MigrateAuthority,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
        p: &impl OpenMlsProvider,
    ) -> Result<HistoryBridge, CoreError> {
        self.key_context(new.space, new)?;
        let status = authors.status(
            author.account,
            author.device,
            author.roster_version,
            now,
            p.crypto(),
            sink,
        );
        if !matches!(status,AuthorStatus::Listed(ref pk) if pk==signer.public()) {
            return Err(CoreError::AuthorUnknown);
        }
        let index = self.authorize(author, signer.public(), authority)?;
        // Native ReInit builds a single-creator group. Its epoch-one Welcome
        // authenticates the continuity of the creator (leaf zero) with the old committer.
        if matches!(purpose, Publication::Initial) && index != LeafNodeIndex::new(0) {
            return Err(CoreError::MigrationNotPermitted);
        }
        self.check_old(old, p.crypto())?;
        let aad = [new.space.0.as_slice(), self.bytes].concat();
        let nonce: [u8; 12] = p
            .rand()
            .random_array()
            .map_err(|_| CoreError::Mls("bridge nonce generation failed"))?;
        let key = self.key(new, p.crypto())?;
        let ct = p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                key.as_slice(),
                old.as_bytes(),
                &nonce,
                &aad,
            )
            .map_err(|_| CoreError::HistoryWrapInvalid)?;
        if ct.len() != HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let digest = ciphertext_hash(&nonce, &ct, p.crypto())?;
        let (sig, _) = sign_object(
            SignedKind::HistoryBridge,
            &aad,
            digest,
            signer,
            author,
            p.crypto(),
        )?;
        let mut out = aad;
        out.extend(nonce);
        VLByteSlice(&ct)
            .tls_serialize(&mut out)
            .map_err(|_| CoreError::Codec)?;
        sig.tls_serialize(&mut out).map_err(|_| CoreError::Codec)?;
        Ok(HistoryBridge(out))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        &self,
        bytes: &[u8],
        expected_new: SpaceId,
        new: &HistoryKey,
        authors: &mut impl AuthorDirectory,
        authority: &dyn MigrateAuthority,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
        c: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        self.key_context(expected_new, new)?;
        limits::wire(bytes.len())?;
        // Consume the independently authenticated AAD verbatim. No length or
        // suite supplied by the candidate can determine how to parse Lineage.
        let mut rest = bytes
            .strip_prefix(&expected_new.0)
            .and_then(|b| b.strip_prefix(self.bytes))
            .ok_or(CoreError::HistoryWrapInvalid)?;
        let aad = &bytes[..bytes.len() - rest.len()];
        let (nonce, tail) = rest.split_first_chunk::<12>().ok_or(CoreError::Codec)?;
        rest = tail;
        let ct = wire::vector(&mut rest)?;
        if ct.len() != HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(CoreError::Codec);
        }
        let sig: AuthorSig = crate::decode_exact(rest)?;
        let author = AuthorRef {
            account: sig.account,
            device: sig.device,
            roster_version: sig.roster_version,
        };
        let status = authors.status(
            author.account,
            author.device,
            author.roster_version,
            now,
            c,
            sink,
        );
        let pk = match &status {
            AuthorStatus::Listed(pk) | AuthorStatus::Removed { pk, .. } => pk,
            AuthorStatus::Unknown => return Err(CoreError::AuthorUnknown),
        };
        self.authorize(author, pk, authority)?;
        let input = encode_author_sig_input(
            SignedKind::HistoryBridge,
            aad,
            ciphertext_hash(nonce, ct, c)?,
            author,
        )?;
        let verified = verify_resolved_object(author, &input, &sig, status, c, sink)?;
        resolve_coverage(verified, authors, None, c)?;
        let key = self.key(new, c)?;
        let plaintext = Zeroizing::new(
            c.aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                key.as_slice(),
                ct,
                nonce,
                aad,
            )
            .map_err(|_| CoreError::HistoryWrapInvalid)?,
        );
        if plaintext.len() != HISTORY_KEY_LEN {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let old = HistoryKey {
            space: self.predecessor.space,
            epoch: self.predecessor.epoch,
            key: plaintext,
        };
        self.check_old(&old, c)?;
        Ok(old)
    }

    /// Bind a late joiner's history only after the verified bridge opens to the
    /// committed key. Saving the live group by itself grants no retired access.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_and_record(
        &self,
        account: &crate::account::Account,
        successor: &crate::space::Space,
        candidates: &[&[u8]],
        new: &HistoryKey,
        authors: &mut impl AuthorDirectory,
        authority: &dyn MigrateAuthority,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        let group = successor.mls_group();
        let owner = account.author_ref();
        crate::space::Space::check_local_member(
            group,
            owner.account,
            owner.device,
            account.local_signature_key(),
        )?;
        if successor.id() != self.start.space
            || group.extensions().unknown(LINEAGE).map(|e| e.0.as_slice()) != Some(self.bytes)
            || SpaceRule::read(group.extensions(), successor.id())?.history_for_new_people
                == HistoryAccess::Deny
        {
            return Err(CoreError::HistoryWrapInvalid);
        }
        let key = self.open_candidates(
            candidates,
            successor.id(),
            new,
            authors,
            authority,
            now,
            sink,
            crypto,
        )?;
        account
            .lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?
            .record_edge(group)?;
        Ok(key)
    }

    /// Every valid candidate commits to the same predecessor key. Malformed
    /// candidates cannot suppress an authorized repair within the edge budget.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_candidates(
        &self,
        candidates: &[&[u8]],
        expected_new: SpaceId,
        new: &HistoryKey,
        authors: &mut impl AuthorDirectory,
        authority: &dyn MigrateAuthority,
        now: TimeSample,
        sink: &mut dyn SecurityEventSink,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        limits::wrap_candidates(candidates.len())?;
        self.key_context(expected_new, new)?;
        let mut last = CoreError::HistoryGap {
            epoch: self.predecessor.epoch,
        };
        for candidate in candidates {
            match self.open(
                candidate,
                expected_new,
                new,
                authors,
                authority,
                now,
                sink,
                crypto,
            ) {
                Ok(key) => return Ok(key),
                Err(err) => last = err,
            }
        }
        Err(last)
    }
}

/// OpenMLS compares confirmation tags through its constant-time MAC comparator.
/// Adapt our two fixed-size commitments locally. The MLS tag encoding never
/// enters the bridge wire format or any derivation input.
pub(in crate::history) fn commitments_equal(
    actual: &[u8; 32],
    expected: &[u8; 32],
) -> Result<bool, CoreError> {
    fn tag(bytes: &[u8; 32]) -> Result<openmls::prelude::ConfirmationTag, CoreError> {
        let mut encoded = [32u8; 33];
        encoded[1..].copy_from_slice(bytes);
        crate::decode_exact(&encoded)
    }
    Ok(tag(actual)? == tag(expected)?)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
