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
            crate::limits::check(
                (frontier.count() as usize).saturating_add(hashes.len()),
                crate::limits::MAX_HELD_MANIFEST_HASHES,
                "held manifest hashes",
            )?;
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

/// Per-object evidence for reads that visit several signed objects, such as a wrap chain.
pub type RetiredReadProofs<'a> = std::collections::BTreeMap<[u8; 32], RetiredReadEvidence<'a>>;

pub enum ObjectCoverage<'a> {
    Ordinary(&'a AccumulatorProof),
    AcceptedHere(&'a LocalAcceptance),
    /// Required pages or the compact held proof have not arrived yet.
    AwaitingHeldEvidence,
    LocallyHeld {
        receipt: &'a LocalHold,
        release: Option<&'a AccumulatorProof>,
    },
    Held {
        manifest: &'a VerifiedHeldManifest,
        held: &'a AccumulatorProof,
        release: Option<&'a AccumulatorProof>,
    },
}

/// An exact object in this reader's authenticated pre-retirement ordinary partition.
pub struct LocalAcceptance(LocalReceipt);

/// A hold recorded in this reader's authenticated pre-retirement partition.
pub struct LocalHold(LocalReceipt);

struct LocalReceipt {
    reader: ContentReadAuthority,
    space: SpaceId,
    hash: [u8; 32],
}

impl LocalReceipt {
    fn check(
        &self,
        reader: &ContentReadAuthority,
        space: SpaceId,
        hash: [u8; 32],
    ) -> Result<(), CoreError> {
        if matches!(reader.1, ReadPath::Local)
            && Arc::ptr_eq(&reader.0, &self.reader.0)
            && self.space == space
            && self.hash == hash
        {
            Ok(())
        } else {
            Err(CoreError::AuthorNotCovered)
        }
    }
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
        // The account group's own older keys are read through this gate too.
        table.observe_local_space(self.id());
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
        Ok(LocalAcceptance(LocalReceipt {
            reader: ContentReadAuthority(self.lineage.clone(), ReadPath::Local),
            space,
            hash,
        }))
    }

    /// Retrieve an exact local hold. The author account must also release this hash.
    pub fn local_hold(&self, space: SpaceId, hash: [u8; 32]) -> Result<LocalHold, CoreError> {
        let partition = self
            .retirement_seals(space)?
            .ok_or(CoreError::AuthorNotCovered)?;
        if !partition.held().contains(&hash) {
            return Err(CoreError::AuthorNotCovered);
        }
        Ok(LocalHold(LocalReceipt {
            reader: ContentReadAuthority(self.lineage.clone(), ReadPath::Local),
            space,
            hash,
        }))
    }
}

pub struct ContentAuthorDirectory<'a, D> {
    pub authority: ContentReadAuthority,
    pub live: SpaceAuthorDirectory<'a, D>,
    pub retired: Option<RetiredReadEvidence<'a>>,
    objects: Option<&'a RetiredReadProofs<'a>>,
    privileged_operation: bool,
}

impl<'a, D> ContentAuthorDirectory<'a, D> {
    pub fn with_retired_objects(mut self, objects: &'a RetiredReadProofs<'a>) -> Self {
        self.objects = Some(objects);
        self
    }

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
            objects: None,
            privileged_operation: false,
        }
    }

    /// Synthetic live-only authority for tests and fuzzing. Absent from production builds.
    #[cfg(any(test, feature = "testkit", fuzzing))]
    pub fn into_unmigrated_fixture(self) -> ContentAuthorDirectory<'a, D> {
        self.for_content(ContentReadAuthority(Arc::default(), ReadPath::Local))
    }

    /// Synthetic live-only authority for tests and fuzzing. Absent from production builds.
    #[cfg(any(test, feature = "testkit", fuzzing))]
    pub fn unmigrated_fixture(&mut self) -> ContentAuthorDirectory<'_, D> {
        SpaceAuthorDirectory {
            rosters: &mut *self.rosters,
            membership: self.membership,
        }
        .into_unmigrated_fixture()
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
                ReadPath::Local => table.content_context_at(space, epoch)?,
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
        let evidence = if let Some(objects) = self.objects {
            // This untrusted selector only chooses a proof. The historical directory
            // authenticates the original signed bytes before any inclusion decision.
            let hash = object_hash(
                kind,
                aad,
                digest,
                AuthorRef {
                    account: sig.account,
                    device: sig.device,
                    roster_version: sig.roster_version,
                },
                crypto,
            )?;
            objects.get(&hash)
        } else {
            self.retired.as_ref()
        }
        .ok_or(CoreError::AuthorNotCovered)?;
        let author = context
            .author_directory(epoch, evidence.membership, evidence.key)?
            .verify(kind, aad, digest, sig, crypto)?;
        let lineage = context.lineage()?;
        let release = match &evidence.coverage {
            ObjectCoverage::AwaitingHeldEvidence => return Err(CoreError::AuthorRemovedUnsealed),
            ObjectCoverage::Ordinary(proof) => {
                frontier::verify(
                    &author.object_hash,
                    lineage.fields.lineage_root,
                    lineage.fields.lineage_count,
                    proof,
                    crypto,
                )?;
                None
            }
            ObjectCoverage::AcceptedHere(accepted) => {
                accepted
                    .0
                    .check(&self.authority, space, author.object_hash)?;
                None
            }
            ObjectCoverage::LocallyHeld { receipt, release } => {
                receipt
                    .0
                    .check(&self.authority, space, author.object_hash)?;
                Some(release)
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
                Some(release)
            }
        };
        if let Some(release) = release {
            // The settled device-signed backfill attests the escrowed root and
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
                || !matches!(
                    kind,
                    SignedKind::Item | SignedKind::ChunkedObject | SignedKind::HistoryWrap
                )
            {
                return Err(CoreError::PermissionDenied(
                    crate::error::PermissionReason::MissingCapability,
                ));
            }
        }
        Ok(AuthorVerification::Accepted(author))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Coverage checked through one group's bridge says nothing about local receipts.
    #[test]
    fn local_receipt_needs_the_local_path() {
        let (space, hash) = (SpaceId([1; 32]), [2; 32]);
        let reader = ContentReadAuthority(Arc::default(), ReadPath::Local);
        let receipt = LocalReceipt {
            reader: reader.clone(),
            space,
            hash,
        };
        assert_eq!(receipt.check(&reader, space, hash), Ok(()));
        assert_eq!(
            receipt.check(&reader.via(SpaceId([3; 32])), space, hash),
            Err(CoreError::AuthorNotCovered)
        );
    }
}
