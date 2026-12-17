//! Snapshot section 8. Only authenticated terminal MLS groups anchor ancestry.
use super::{bound, put, read, vector};
use crate::{
    history::{
        bridge::{Lineage, LineageFields},
        lineage_index::{Observation, Observed},
    },
    limits::{MAX_BRIDGE_DEPTH, MAX_LINEAGE_BYTES},
    CoreError, SpaceId, MAX_SNAPSHOT_BYTES, PROTOCOL_VERSION,
};
use openmls::prelude::{Ciphersuite, MlsGroup, OpenMlsRand, SignatureScheme};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeInclusive,
    sync::Arc,
};
use tls_codec::VLByteSlice;

/// Drawn by this device for each membership of its own and never shown to anyone. A member
/// can copy everything in a group, including its ID, but not this. A new number says nothing
/// about whether an older membership has ended.
#[derive(
    Clone,
    Copy,
    Default,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    tls_codec::TlsSerialize,
    tls_codec::TlsDeserialize,
    tls_codec::TlsSize,
)]
pub(crate) struct Membership([u8; 16]);

impl Membership {
    pub(crate) fn random(rand: &impl OpenMlsRand) -> Result<Self, CoreError> {
        let number = rand.random_array();
        Ok(Self(
            number.map_err(|_| CoreError::Mls("randomness failed"))?,
        ))
    }
}

/// One membership of this device. Several can share a space ID.
pub(crate) type Own = (SpaceId, Membership);

fn same_space<T>(map: &BTreeMap<Own, T>, id: SpaceId) -> impl Iterator<Item = (&Own, &T)> {
    map.range((id, Membership([0; 16]))..=(id, Membership([255; 16])))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Current {
    epoch: u64,
    // Missing when this device can't vouch for a complete list.
    observed: Option<Arc<Observed>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    suite: u16,
    version: u16,
    // "Replaced by", and which membership of this device was replaced.
    successor: Option<(SpaceId, Membership)>,
    lineage: Option<Vec<u8>>,
}

/// Dispatch parameters for reads of one authenticated, retired space.
pub struct HistoricalContext {
    retirement: Vec<u8>,
    space: SpaceId,
    version: u16,
    suite: Ciphersuite,
}

impl HistoricalContext {
    pub(crate) fn lineage(&self) -> Result<Lineage<'_>, CoreError> {
        Lineage::decode_exact(&self.retirement)
    }

    pub(crate) fn matches_retirement(&self, bytes: &[u8]) -> bool {
        self.retirement == bytes
    }
    pub fn check_header(&self, space: SpaceId, version: u16, suite: u16) -> Result<(), CoreError> {
        if space != self.space {
            return Err(CoreError::MigrationRejected);
        }
        if version != self.version {
            return Err(CoreError::UnsupportedVersion(version));
        }
        if suite != u16::from(self.suite) {
            return Err(CoreError::UnsupportedSuite);
        }
        Ok(())
    }

    /// Verify authors using the membership table committed by this retirement.
    pub fn author_directory<'a>(
        &self,
        epoch: u64,
        membership: &crate::history::author_table::VerifiedAuthorTable<'_>,
        key: &'a crate::roster::HistoricalAuthorKey,
    ) -> Result<crate::authorship::RetiredAuthorDirectory<'a>, CoreError> {
        let lineage = Lineage::decode_exact(&self.retirement)?;
        crate::authorship::RetiredAuthorDirectory::with_scheme(
            &lineage,
            epoch,
            membership,
            key,
            self.signature_scheme(),
        )
    }

    pub fn signature_scheme(&self) -> SignatureScheme {
        self.suite.signature_algorithm()
    }
}

fn registered(version: u16, suite: u16) -> Result<Ciphersuite, CoreError> {
    // Extend only for pairs registered by spec/00, independently of live MLS admission.
    if version != 2 {
        return Err(CoreError::UnsupportedVersion(version));
    }
    let registered = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
    if suite != u16::from(registered) {
        return Err(CoreError::UnsupportedSuite);
    }
    Ok(registered)
}

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(crate) struct LineageTable {
    entries: BTreeMap<SpaceId, Entry>,
    // Rebuilt from this device's authenticated inventory. An unrelated group's
    // ancestry cannot retire a locally held space, even with matching evidence.
    current: BTreeMap<Own, Current>,
    // Last epoch held in each membership that ended by removal.
    pub(crate) ended: BTreeMap<Own, u64>,
    // Target ID of each accepted, unfinished upgrade, with its predecessor membership.
    // Rebuilt from the frozen records after a restart. Not in section 8.
    reserved_targets: BTreeMap<SpaceId, Own>,
    // The key is the authenticated group making the claim. Embedded ancestors
    // never enter the local transition map. Only checked hops confer history.
    // One entry per group joined. It goes on removal, retirement or restart.
    claims: BTreeMap<SpaceId, Vec<u8>>,
    pub(crate) opened: BTreeMap<SpaceId, u8>,
    pub(crate) accepted_welcomes: BTreeMap<SpaceId, [u8; 32]>,
}

fn present(bytes: &mut &[u8]) -> Result<bool, CoreError> {
    match read::<u8>(bytes)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CoreError::Codec),
    }
}

fn inline_lineage(bytes: &mut &[u8], id: SpaceId) -> Result<Vec<u8>, CoreError> {
    let initial = *bytes;
    read::<LineageFields>(bytes)?;
    if present(bytes)? {
        vector(bytes, MAX_LINEAGE_BYTES)?;
    }
    let record = &initial[..initial.len() - bytes.len()];
    Lineage::decode_for(record, Some(id))?;
    Ok(record.to_vec())
}

impl LineageTable {
    pub(super) fn decode(
        bytes: &mut &[u8],
        inventory: &BTreeSet<SpaceId>,
    ) -> Result<Self, CoreError> {
        let mut entries = vector(bytes, MAX_SNAPSHOT_BYTES)?;
        let mut table = Self::default();
        while !entries.is_empty() {
            let id = read(&mut entries)?;
            if table
                .entries
                .last_key_value()
                .is_some_and(|(last, _)| *last >= id)
            {
                return Err(CoreError::Codec);
            }
            let suite = read(&mut entries)?;
            let version = read(&mut entries)?;
            registered(version, suite)?;
            let successor = present(&mut entries)?
                .then(|| read(&mut entries))
                .transpose()?;
            let lineage = present(&mut entries)?
                .then(|| inline_lineage(&mut entries, id))
                .transpose()?;
            if successor.is_some_and(|(next, _)| next == id || inventory.contains(&id)) {
                return Err(CoreError::Codec);
            }
            table.entries.insert(
                id,
                Entry {
                    suite,
                    version,
                    successor,
                    lineage,
                },
            );
        }
        for (&id, entry) in &table.entries {
            if let Some((next, _)) = entry.successor {
                let body = table
                    .entries
                    .get(&next)
                    .and_then(|e| e.lineage.as_deref())
                    .ok_or(CoreError::Codec)?;
                let parent = Lineage::decode_for(body, Some(next))?;
                if parent.fields.old_space != id
                    || parent.fields.old_suite != entry.suite
                    || parent.fields.old_protocol_version != entry.version
                    || parent.prev_lineage != entry.lineage.as_deref()
                {
                    return Err(CoreError::Codec);
                }
            }
            if let Some(body) = &entry.lineage {
                let parent = Lineage::decode_for(body, Some(id))?.fields.old_space;
                // Only the terminal row requires an incoming local edge. A
                // retired group's own extension may contain unrelated ancestry.
                if entry.successor.is_none() && table.successor(parent) != Some(id) {
                    return Err(CoreError::Codec);
                }
            }
        }
        Ok(table)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, CoreError> {
        let mut entries = Vec::new();
        for (id, entry) in &self.entries {
            put(&mut entries, id)?;
            put(&mut entries, &entry.suite)?;
            put(&mut entries, &entry.version)?;
            put(&mut entries, &u8::from(entry.successor.is_some()))?;
            if let Some(next) = entry.successor {
                put(&mut entries, &next)?;
            }
            put(&mut entries, &u8::from(entry.lineage.is_some()))?;
            if let Some(body) = &entry.lineage {
                bound(entries.len() + body.len(), MAX_SNAPSHOT_BYTES)?;
                entries.extend(body);
            }
        }
        let mut out = Vec::new();
        put(&mut out, &VLByteSlice(&entries))?;
        Ok(out)
    }

    /// Whether a group with this ID and origin can be held and saved next to what this
    /// device already knows. Joining asks before it stores anything.
    pub(crate) fn check_origin(
        &self,
        id: SpaceId,
        suite: Ciphersuite,
        lineage: Option<&[u8]>,
    ) -> Result<(), CoreError> {
        crate::check_suite(suite)?;
        if self.entries.get(&id).is_some_and(|e| {
            e.successor.is_some()
                || e.suite != u16::from(suite)
                || e.version != PROTOCOL_VERSION
                || e.lineage.as_deref() != lineage
        }) {
            return Err(CoreError::SuccessorForkDetected);
        }
        // An authenticated live successor can precede its first verified bridge.
        if let Some(bytes) = lineage {
            Lineage::decode_for(bytes, Some(id))?;
        }
        Ok(())
    }

    /// An upgrade may only lead to a space that is new to this device.
    pub(crate) fn check_unknown(&self, id: SpaceId) -> Result<(), CoreError> {
        if self.entries.contains_key(&id)
            || self.holds(id)
            || same_space(&self.ended, id).next().is_some()
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(())
    }

    pub(crate) fn check_group(&self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        let body = group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .map(|e| e.0.as_slice());
        self.check_origin(id, group.ciphersuite(), body)?;
        let mut cursor = body;
        for _ in 0..self.opened.get(&id).copied().unwrap_or_default() {
            cursor = Lineage::decode_exact(cursor.ok_or(CoreError::Codec)?)?.prev_lineage;
        }
        Ok(())
    }

    /// A bridge opens history through its own group and nothing else. It never
    /// retires a space, including one waiting for its upgrade's Welcome.
    pub(crate) fn record_edge(&mut self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        let body = group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .ok_or(CoreError::MigrationRejected)?;
        Lineage::decode_for(&body.0, Some(id))?;
        self.observe_content_group(group)?;
        self.opened.entry(id).or_insert(1);
        Ok(())
    }

    pub(crate) fn record_successor(
        &mut self,
        group: &MlsGroup,
        replaced: Membership,
    ) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        crate::check_suite(group.ciphersuite())?;
        let body = group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .ok_or(CoreError::MigrationRejected)?;
        let lineage = Lineage::decode_for(&body.0, Some(id))?;
        let parent = lineage.fields.old_space;
        let old = Entry {
            suite: lineage.fields.old_suite,
            version: lineage.fields.old_protocol_version,
            successor: Some((id, replaced)),
            lineage: lineage.prev_lineage.map(<[u8]>::to_vec),
        };
        registered(old.version, old.suite)?;
        let new = Entry {
            suite: u16::from(group.ciphersuite()),
            version: PROTOCOL_VERSION,
            successor: None,
            lineage: Some(body.0.clone()),
        };
        if let Some(existing) = self.entries.get(&parent) {
            if existing.suite != old.suite
                || existing.version != old.version
                || existing.lineage != old.lineage
                || existing.successor.is_some() && existing.successor != old.successor
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        }
        if self
            .reserved_targets
            .get(&id)
            .is_some_and(|&owner| owner != (parent, replaced))
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        // The same upgrade may be accepted again, for example after a lost save.
        if self.entries.get(&parent) != Some(&old) || self.entries.get(&id) != Some(&new) {
            self.check_unknown(id)?;
        }
        self.observe_content_group(group)?;
        self.release_target((parent, replaced));
        self.current.retain(|own, _| own.0 != parent);
        self.forget_claim(parent);
        self.entries.insert(parent, old);
        self.entries.insert(id, new);
        Ok(())
    }

    pub(super) fn needs_inventory(&self) -> bool {
        !self.entries.is_empty() || !self.opened.is_empty()
    }

    pub(super) fn continues(&self, previous: &Self) -> Result<(), CoreError> {
        for (id, old) in &previous.entries {
            let next = self
                .entries
                .get(id)
                .ok_or(CoreError::SuccessorForkDetected)?;
            if old.version != next.version
                || old.suite != next.suite
                || old.lineage != next.lineage
                || (old.successor.is_some() && old.successor != next.successor)
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        }
        if previous
            .ended
            .iter()
            .any(|(own, last)| self.ended.get(own) != Some(last))
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        if previous
            .accepted_welcomes
            .iter()
            .any(|(id, digest)| self.accepted_welcomes.get(id) != Some(digest))
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(())
    }

    pub(crate) fn successor(&self, id: SpaceId) -> Option<SpaceId> {
        Some(self.entries.get(&id)?.successor?.0)
    }

    /// The membership an upgrade has replaced. A record of another one with the same
    /// space ID has nothing to do with that upgrade.
    pub(crate) fn replaced(&self, id: SpaceId) -> Option<Own> {
        Some((id, self.entries.get(&id)?.successor?.1))
    }

    /// Note a membership this device holds, and its epoch. Stale handles cannot
    /// undo a retirement or a removal.
    pub(crate) fn hold(&mut self, own: Own, epoch: u64) {
        if self.successor(own.0).is_none() && !self.ended.contains_key(&own) {
            let current = self.current.entry(own).or_insert(Current {
                epoch,
                observed: None,
            });
            current.epoch = current.epoch.max(epoch);
        }
    }

    /// The account group has no membership number of its own. Hold it like a space, so that
    /// another group's claim cannot close it.
    pub(crate) fn hold_account(&mut self, id: SpaceId) {
        self.hold((id, Membership([0; 16])), 0);
    }

    /// Hold a membership whose list is complete: it starts here or was saved.
    /// This only adds. The app may still throw the new group away.
    pub(crate) fn begin(&mut self, own: Own, epoch: u64, observed: Observed) {
        self.hold(own, epoch);
        if let Some(current) = self.current.get_mut(&own) {
            current.observed.get_or_insert_with(|| Arc::new(observed));
        }
    }

    pub(crate) fn observed(&self, own: Own) -> Option<&Observed> {
        self.current.get(&own)?.observed.as_deref()
    }

    /// The only way into a list. A signed header names a space ID and an epoch, not
    /// a membership, so a late object can come from another group with this ID. A
    /// membership takes nothing from an epoch it hasn't reached.
    pub(crate) fn record(
        &mut self,
        space: SpaceId,
        epochs: RangeInclusive<u64>,
        hash: [u8; 32],
        state: Observation,
    ) {
        for (own, current) in &mut self.current {
            if own.0 == space && *epochs.end() <= current.epoch {
                if let Some(observed) = &mut current.observed {
                    Arc::make_mut(observed).record(epochs.clone(), hash, state);
                }
            }
        }
    }

    fn forget_claim(&mut self, id: SpaceId) {
        if !self.holds(id) {
            self.claims.remove(&id);
            self.opened.remove(&id);
        }
    }

    /// Keep the target ID of an accepted upgrade of `predecessor` free until the
    /// successor is installed or the upgrade is abandoned.
    pub(crate) fn reserve_target(&mut self, target: SpaceId, predecessor: Own) {
        self.reserved_targets.insert(target, predecessor);
    }

    pub(crate) fn release_target(&mut self, predecessor: Own) {
        self.reserved_targets.retain(|_, old| *old != predecessor);
    }

    /// Whether an accepted upgrade owns this ID.
    pub(crate) fn reserved(&self, id: SpaceId) -> bool {
        self.reserved_targets.contains_key(&id)
    }

    /// Membership ended by removal. `last_epoch` is the last one held here.
    pub(crate) fn leave(&mut self, own: Own, last_epoch: u64) {
        self.current.remove(&own);
        self.release_target(own);
        self.forget_claim(own.0);
        self.ended.insert(own, last_epoch);
    }

    /// A space without a successor must be saved as live, unless this device was
    /// removed from it.
    pub(super) fn check_inventory(
        &self,
        inventory: &BTreeMap<SpaceId, crate::freshness::SavedGroup>,
        account: SpaceId,
    ) -> Result<(), CoreError> {
        let live = |id: &SpaceId| *id == account || inventory.contains_key(id);
        let returned = |own: &Own| inventory.get(&own.0).is_some_and(|g| g.membership == own.1);
        if self.ended.keys().any(returned)
            || self.entries.iter().any(|(id, e)| {
                e.successor.is_none() && !live(id) && same_space(&self.ended, *id).next().is_none()
            })
        {
            return Err(CoreError::Codec);
        }
        let groups = inventory.len() + self.ended.len() + 1;
        bound(
            self.entries.len(),
            groups.saturating_mul(MAX_BRIDGE_DEPTH + 1),
        )
    }

    pub(crate) fn holds(&self, id: SpaceId) -> bool {
        same_space(&self.current, id).next().is_some()
    }

    pub(crate) fn observe_content_group(&mut self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        if self.successor(id).is_some() {
            return Ok(());
        }
        if let Some(body) = group.extensions().unknown(crate::space::LINEAGE) {
            Lineage::decode_for(&body.0, Some(id))?;
            if self.claims.get(&id).is_some_and(|old| old != &body.0) {
                self.opened.remove(&id);
            }
            self.claims.insert(id, body.0.clone());
        } else {
            self.claims.remove(&id);
            self.opened.remove(&id);
        }
        Ok(())
    }

    /// Traverse only the authenticated bytes under this particular live anchor.
    pub(crate) fn context_via(
        &self,
        anchor: SpaceId,
        id: SpaceId,
    ) -> Result<HistoricalContext, CoreError> {
        let mut bytes = self.claims.get(&anchor).map(Vec::as_slice);
        for _ in 0..self.opened.get(&anchor).copied().unwrap_or_default() {
            let body = bytes.ok_or(CoreError::MigrationRejected)?;
            let edge = Lineage::decode_exact(body)?;
            if edge.fields.old_space == id {
                return Ok(HistoricalContext {
                    space: id,
                    retirement: body.to_vec(),
                    version: edge.fields.old_protocol_version,
                    suite: registered(edge.fields.old_protocol_version, edge.fields.old_suite)?,
                });
            }
            bytes = edge.prev_lineage;
        }
        Err(CoreError::MigrationRejected)
    }

    pub(crate) fn content_context(
        &self,
        id: SpaceId,
    ) -> Result<Option<HistoricalContext>, CoreError> {
        if self.successor(id).is_some() {
            return self.historical_context(id).map(Some);
        }
        if !self.holds(id) {
            // A recovering reader may use independently archived history
            // before rejoining. An unheld ancestor needs an explicit path,
            // even before its bridge arrives. This never changes membership.
            for body in self.claims.values() {
                let mut bytes = Some(body.as_slice());
                while let Some(b) = bytes {
                    let edge = Lineage::decode_exact(b)?;
                    if edge.fields.old_space == id {
                        return Err(CoreError::MigrationRejected);
                    }
                    bytes = edge.prev_lineage;
                }
            }
        }
        Ok(None)
    }

    /// The read gate for one object of `id`, sealed in `epoch`. A claim cannot
    /// gate epochs the device held before its removal. Later epochs can only
    /// have come through a bridge, so they need that bridge's path.
    pub(crate) fn content_context_at(
        &self,
        id: SpaceId,
        epoch: u64,
    ) -> Result<Option<HistoricalContext>, CoreError> {
        if self.successor(id).is_none()
            && same_space(&self.ended, id).any(|(_, last)| epoch <= *last)
        {
            return Ok(None);
        }
        self.content_context(id)
    }

    pub(crate) fn historical_context(&self, id: SpaceId) -> Result<HistoricalContext, CoreError> {
        let e = self
            .entries
            .get(&id)
            .filter(|e| e.successor.is_some())
            .ok_or(CoreError::MigrationRejected)?;
        let retirement = e
            .successor
            .and_then(|(id, _)| self.entries.get(&id))
            .and_then(|e| e.lineage.clone())
            .ok_or(CoreError::MigrationRejected)?;
        Ok(HistoricalContext {
            retirement,
            space: id,
            version: e.version,
            suite: registered(e.version, e.suite)?,
        })
    }
}
