//! Snapshot section 8. Only authenticated terminal MLS groups anchor ancestry.
use super::{bound, put, read, vector};
use crate::{
    history::bridge::{Lineage, LineageFields},
    limits::{MAX_BRIDGE_DEPTH, MAX_LINEAGE_BYTES},
    CoreError, SpaceId, MAX_SNAPSHOT_BYTES, PROTOCOL_VERSION,
};
use openmls::prelude::{Ciphersuite, MlsGroup, SignatureScheme};
use std::collections::{BTreeMap, BTreeSet};
use tls_codec::VLByteSlice;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    suite: u16,
    version: u16,
    successor: Option<SpaceId>,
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
    local_spaces: BTreeSet<SpaceId>,
    // Deny-only hints for groups absent from the local inventory.
    observed_predecessors: BTreeSet<SpaceId>,
    // A successor observed from its first content epoch starts a complete
    // local inventory. After restart the authenticated live checkpoint supplies it.
    pub(crate) fresh_scopes: BTreeSet<SpaceId>,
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
        let edge_limit = inventory
            .len()
            .checked_mul(MAX_BRIDGE_DEPTH)
            .ok_or(CoreError::Codec)?;
        let limit = inventory
            .len()
            .checked_add(edge_limit)
            .ok_or(CoreError::Codec)?;
        let mut table = Self::default();
        let mut edges = 0;
        while !entries.is_empty() {
            bound(table.entries.len() + 1, limit)?;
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
            if successor == Some(id) || successor.is_none() != inventory.contains(&id) {
                return Err(CoreError::Codec);
            }
            if successor.is_some() {
                edges += 1;
                bound(edges, edge_limit)?;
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
            if let Some(next) = entry.successor {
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
                // A newly verified bridge can stop above an older, unopened
                // bridge. Embedded bytes alone confer no lookup for that parent.
                if match table.entries.get(&parent) {
                    Some(p) => p.successor != Some(id),
                    None => entry.successor.is_none() || inventory.contains(&parent),
                } {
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

    pub(crate) fn check_group(&self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        crate::check_suite(group.ciphersuite())?;
        let body = group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .map(|e| e.0.as_slice());
        // An authenticated live successor can precede its first verified bridge.
        if let Some(bytes) = body {
            Lineage::decode_for(bytes, Some(id))?;
        }
        if self.entries.get(&id).is_some_and(|e| {
            e.successor.is_some()
                || e.suite != u16::from(group.ciphersuite())
                || e.version != PROTOCOL_VERSION
                || e.lineage.as_deref() != body
        }) {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(())
    }

    pub(crate) fn record_successor(&mut self, group: &MlsGroup) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        let first = !self.entries.contains_key(&id);
        self.install_edge(group, true)?;
        if first {
            self.fresh_scopes.insert(id);
        }
        Ok(())
    }

    /// A verified bridge can recover history for a late joiner. It cannot
    /// replace local ReInit admission for a space this device already holds.
    pub(crate) fn record_edge(&mut self, group: &MlsGroup) -> Result<(), CoreError> {
        self.install_edge(group, false)
    }

    fn install_edge(&mut self, group: &MlsGroup, native: bool) -> Result<(), CoreError> {
        let id = SpaceId::from_group_id(group.group_id())?;
        crate::check_suite(group.ciphersuite())?;
        let body = group
            .extensions()
            .unknown(crate::space::LINEAGE)
            .ok_or(CoreError::MigrationRejected)?;
        let lineage = Lineage::decode_for(&body.0, Some(id))?;
        let parent = lineage.fields.old_space;
        if !native && self.local_spaces.contains(&parent) {
            return Err(CoreError::MigrationRejected);
        }
        let old = Entry {
            suite: lineage.fields.old_suite,
            version: lineage.fields.old_protocol_version,
            successor: Some(id),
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
                || existing.successor.is_some_and(|s| s != id)
            {
                return Err(CoreError::SuccessorForkDetected);
            }
        } else if lineage
            .prev_lineage
            .map(Lineage::decode_exact)
            .transpose()?
            .is_some_and(|previous| self.entries.contains_key(&previous.fields.old_space))
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        if self
            .entries
            .get(&id)
            .is_some_and(|existing| existing != &new)
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        self.observe_content_group(group)?;
        self.local_spaces.remove(&parent);
        self.local_spaces.insert(id);
        self.entries.insert(parent, old);
        self.entries.insert(id, new);
        Ok(())
    }

    /// The child edge has already authenticated this exact nested extension.
    /// Install its predecessor only after opening the inner bridge.
    pub(crate) fn record_nested_edge(
        &mut self,
        successor: SpaceId,
        bytes: &[u8],
    ) -> Result<(), CoreError> {
        let child = self
            .entries
            .get(&successor)
            .ok_or(CoreError::MigrationRejected)?;
        if child.successor.is_none() || child.lineage.as_deref() != Some(bytes) {
            return Err(CoreError::SuccessorForkDetected);
        }
        let lineage = Lineage::decode_for(bytes, Some(successor))?;
        let id = lineage.fields.old_space;
        registered(
            lineage.fields.old_protocol_version,
            lineage.fields.old_suite,
        )?;
        let parent = Entry {
            suite: lineage.fields.old_suite,
            version: lineage.fields.old_protocol_version,
            lineage: lineage.prev_lineage.map(<[u8]>::to_vec),
            successor: Some(successor),
        };
        if self.entries.get(&id).is_some_and(|entry| entry != &parent) {
            return Err(CoreError::SuccessorForkDetected);
        }
        self.entries.insert(id, parent);
        Ok(())
    }

    pub(super) fn needs_inventory(&self) -> bool {
        !self.entries.is_empty()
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
            .accepted_welcomes
            .iter()
            .any(|(id, digest)| self.accepted_welcomes.get(id) != Some(digest))
        {
            return Err(CoreError::SuccessorForkDetected);
        }
        Ok(())
    }

    pub(crate) fn successor(&self, id: SpaceId) -> Option<SpaceId> {
        self.entries.get(&id).and_then(|e| e.successor)
    }

    /// Record local membership independently of inventory order. Stale handles
    /// cannot undo a retirement that has already been accepted.
    pub(crate) fn observe_local_space(&mut self, id: SpaceId) {
        if self.successor(id).is_none() {
            self.local_spaces.insert(id);
        }
    }

    pub(crate) fn observe_content_group(&mut self, group: &MlsGroup) -> Result<(), CoreError> {
        let Some(body) = group.extensions().unknown(crate::space::LINEAGE) else {
            return Ok(());
        };
        let mut lineage =
            Lineage::decode_for(&body.0, Some(SpaceId::from_group_id(group.group_id())?))?;
        loop {
            self.observed_predecessors.insert(lineage.fields.old_space);
            let Some(prev) = lineage.prev_lineage else {
                return Ok(());
            };
            lineage = Lineage::decode_exact(prev)?;
        }
    }

    pub(crate) fn content_context(
        &self,
        id: SpaceId,
    ) -> Result<Option<HistoricalContext>, CoreError> {
        if self.successor(id).is_some() {
            return self.historical_context(id).map(Some);
        }
        if self.observed_predecessors.contains(&id) && !self.local_spaces.contains(&id) {
            return Err(CoreError::MigrationRejected);
        }
        Ok(None)
    }

    pub(crate) fn historical_context(&self, id: SpaceId) -> Result<HistoricalContext, CoreError> {
        let e = self
            .entries
            .get(&id)
            .filter(|e| e.successor.is_some())
            .ok_or(CoreError::MigrationRejected)?;
        let retirement = e
            .successor
            .and_then(|id| self.entries.get(&id))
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
