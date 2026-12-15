//! Authenticated coverage for reads after a space retires (spec/01).
use super::*;
use crate::{
    frontier::{self, AccumulatorProof, FrontierAccumulator},
    history::{author_table::VerifiedAuthorTable, bridge::Lineage},
    roster::HistoricalAuthorKey,
    store::lineage::LineageTable,
    SpaceId,
};
use std::sync::{Arc, Mutex};

/// Checked count of a complete, canonically ordered held manifest.
/// Use only with the same immutable retirement record.
pub struct VerifiedHeldManifest {
    lineage: Vec<u8>,
    count: u64,
}

impl VerifiedHeldManifest {
    pub fn verify<P: AsRef<[[u8; 32]]>>(
        lineage: &Lineage<'_>,
        pages: impl IntoIterator<Item = (u64, P)>,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let mut frontier = FrontierAccumulator::default();
        let mut last = None;
        for (first, hashes) in pages {
            let hashes = hashes.as_ref();
            // Reserve eight bytes for first_index and four for the maximum TLS length prefix.
            crate::limits::wire(12usize.saturating_add(std::mem::size_of_val(hashes)))?;
            if first != frontier.count() || hashes.is_empty() {
                return Err(CoreError::Codec);
            }
            for hash in hashes {
                if last.is_some_and(|v| v >= *hash) {
                    return Err(CoreError::Codec);
                }
                frontier.append(*hash, crypto)?;
                last = Some(*hash);
            }
        }
        if frontier.root(crypto)? != lineage.fields.held_root {
            return Err(CoreError::AuthorNotCovered);
        }
        Ok(Self {
            lineage: lineage.encode()?,
            count: frontier.count(),
        })
    }

    pub fn count(&self) -> u64 {
        self.count
    }
}

/// Untrusted inclusion paths. Membership and the roster key come from the
/// independently authenticated historical table and settled roster chain.
pub struct RetiredReadEvidence<'a> {
    pub membership: &'a VerifiedAuthorTable<'a>,
    pub key: &'a HistoricalAuthorKey,
    pub coverage: ObjectCoverage<'a>,
}

pub enum ObjectCoverage<'a> {
    Ordinary(&'a AccumulatorProof),
    AcceptedHere(&'a LocalAcceptance),
    /// Required pages or the compact held proof have not arrived yet.
    AwaitingHeldEvidence,
    Held {
        manifest: &'a VerifiedHeldManifest,
        held: &'a AccumulatorProof,
        release: Option<&'a AccumulatorProof>,
    },
}

/// An exact object in this reader's authenticated pre-retirement ordinary partition.
pub struct LocalAcceptance {
    reader: ContentReadAuthority,
    space: SpaceId,
    hash: [u8; 32],
}

/// A shared view of the reader's authenticated lineage table. A handle
/// obtained before adoption observes newly recorded retirement edges.
#[derive(Clone)]
pub struct ContentReadAuthority(Arc<Mutex<LineageTable>>, ReadPath);

#[derive(Clone, Copy)]
enum ReadPath {
    Local,
    History(SpaceId),
}

impl ContentReadAuthority {
    /// Restrict historical verification to bridges opened through this anchor.
    pub fn via(mut self, anchor: SpaceId) -> Self {
        self.1 = ReadPath::History(anchor);
        self
    }
}

impl crate::account::Account {
    /// Supply the authenticated live space inventory, including successor Welcomes
    /// whose bridges have not arrived. Local membership takes precedence over claims.
    /// Use [`ContentReadAuthority::via`] to select a verified historical path.
    pub fn content_read_authority<'a>(
        &self,
        spaces: impl IntoIterator<Item = &'a crate::space::Space>,
    ) -> Result<ContentReadAuthority, CoreError> {
        let mut table = self
            .lineage
            .lock()
            .map_err(|_| CoreError::MigrationRejected)?;
        let owner = self.author_ref();
        for space in spaces {
            let group = space.mls_group();

            if crate::space::Space::check_local_member(
                group,
                owner.account,
                owner.device,
                self.local_signature_key(),
            )
            .is_ok()
            {
                table.observe_content_group(group)?;
                table.observe_local_space(space.id());
            }
        }
        Ok(ContentReadAuthority(self.lineage.clone(), ReadPath::Local))
    }

    pub fn local_acceptance(
        &self,
        space: SpaceId,
        hash: [u8; 32],
    ) -> Result<LocalAcceptance, CoreError> {
        let partition = self
            .retirement_seals(space)?
            .ok_or(CoreError::AuthorNotCovered)?;
        if !partition.ordinary().contains(&hash) {
            return Err(CoreError::AuthorNotCovered);
        }
        Ok(LocalAcceptance {
            reader: ContentReadAuthority(self.lineage.clone(), ReadPath::Local),
            space,
            hash,
        })
    }
}

pub struct ContentAuthorDirectory<'a, D> {
    pub authority: ContentReadAuthority,
    pub live: SpaceAuthorDirectory<'a, D>,
    pub retired: Option<RetiredReadEvidence<'a>>,
    privileged_operation: bool,
}

impl<D> ContentAuthorDirectory<'_, D> {
    /// Require authorization for a privileged use. Content coverage alone
    /// cannot authorize an operation on behalf of a recovered author.
    pub fn for_privileged_operation(mut self) -> Self {
        self.privileged_operation = true;
        self
    }
}

impl<'a, D> SpaceAuthorDirectory<'a, D> {
    pub fn for_content(self, authority: ContentReadAuthority) -> ContentAuthorDirectory<'a, D> {
        ContentAuthorDirectory {
            live: self,
            authority,
            retired: None,
            privileged_operation: false,
        }
    }

    #[cfg(any(feature = "testkit", fuzzing))]
    pub fn unmigrated_fixture(&mut self) -> ContentAuthorDirectory<'_, D> {
        SpaceAuthorDirectory {
            rosters: &mut *self.rosters,
            membership: self.membership,
        }
        .for_content(ContentReadAuthority(Arc::default(), ReadPath::Local))
    }
}

impl AuthorVerification {
    pub(crate) fn accepted_content(self) -> Result<VerifiedAuthor, CoreError> {
        match self {
            Self::Accepted(author) => Ok(author),
            Self::Held(_) => Err(CoreError::AuthorRemovedUnsealed),
            Self::NeedsCoverage { .. } => Err(CoreError::AuthorNotCovered),
        }
    }
}

impl<D: AuthorDirectory> ContentAuthorDirectory<'_, D> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn classify(
        &mut self,
        kind: SignedKind,
        aad: &[u8],
        digest: [u8; 32],
        sig: &AuthorSig,
        space: SpaceId,
        epoch: u64,
        version: u16,
        suite: u16,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<AuthorVerification, CoreError> {
        let context = {
            let table = self
                .authority
                .0
                .lock()
                .map_err(|_| CoreError::MigrationRejected)?;
            match self.authority.1 {
                ReadPath::Local => table.content_context(space)?,
                ReadPath::History(anchor) => Some(table.context_via(anchor, space)?),
            }
        };
        let Some(context) = context else {
            if self.retired.is_some() {
                return Err(CoreError::MigrationRejected);
            }
            let mut lookup = self.live.at(space, epoch);
            let status =
                verify_object_or_hold(kind, aad, digest, sig, &mut lookup, now, crypto, sink)?;
            return match status {
                AuthorVerification::Held(_) => Ok(status),
                other => Ok(AuthorVerification::Accepted(resolve_coverage(
                    other,
                    &mut lookup,
                    None,
                    crypto,
                )?)),
            };
        };
        context.check_header(space, version, suite)?;
        let evidence = self.retired.as_ref().ok_or(CoreError::AuthorNotCovered)?;
        let author = context
            .author_directory(epoch, evidence.membership, evidence.key)?
            .verify(kind, aad, digest, sig, crypto)?;
        let lineage = context.lineage()?;
        match &evidence.coverage {
            ObjectCoverage::AwaitingHeldEvidence => return Err(CoreError::AuthorRemovedUnsealed),
            ObjectCoverage::Ordinary(proof) => {
                frontier::verify(
                    &author.object_hash,
                    lineage.fields.lineage_root,
                    lineage.fields.lineage_count,
                    proof,
                    crypto,
                )?;
            }
            ObjectCoverage::AcceptedHere(accepted) => {
                if !matches!(self.authority.1, ReadPath::Local)
                    || !Arc::ptr_eq(&self.authority.0, &accepted.reader.0)
                    || accepted.space != space
                    || accepted.hash != author.object_hash
                {
                    return Err(CoreError::AuthorNotCovered);
                }
            }
            ObjectCoverage::Held {
                manifest,
                held,
                release,
            } => {
                if !context.matches_retirement(&manifest.lineage) {
                    return Err(CoreError::AuthorNotCovered);
                }
                frontier::verify(
                    &author.object_hash,
                    lineage.fields.held_root,
                    manifest.count,
                    held,
                    crypto,
                )?;
                // The locally settled recovery child attests the escrowed root and
                // count for this signing lifetime. Readers need only its public proof.
                let Some(seal) = &evidence.key.release else {
                    return Ok(AuthorVerification::Held(author));
                };
                frontier::verify(
                    &author.object_hash,
                    seal.authored_root,
                    seal.authored_count,
                    release.ok_or(CoreError::AuthorNotCovered)?,
                    crypto,
                )?;
                // TODO(permissions T5): check the author's release-time capabilities
                // before admitting a privileged operation on a held object.
                if self.privileged_operation
                    || !matches!(kind, SignedKind::Item | SignedKind::ChunkedObject)
                {
                    return Err(CoreError::PermissionDenied(
                        crate::error::PermissionReason::MissingCapability,
                    ));
                }
            }
        }
        Ok(AuthorVerification::Accepted(author))
    }
}
