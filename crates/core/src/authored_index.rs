//! Accepted objects in local acceptance order, shared by section 6 and removal manifests.
use crate::{
    frontier::{self, FrontierAccumulator, RemovalManifest},
    AccountId, CoreError, DeviceId,
};
use openmls_traits::crypto::OpenMlsCrypto;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type ObjectHash = [u8; 32];
type Author = (AccountId, DeviceId);

#[derive(Default, Clone)]
struct AuthorLog {
    values: Vec<ObjectHash>,
    seen: BTreeSet<ObjectHash>,
    frontier: FrontierAccumulator,
}

#[derive(Default, Clone)]
pub(crate) struct AuthoredIndex(BTreeMap<Author, AuthorLog>);

impl AuthoredIndex {
    pub(crate) fn record(
        &mut self,
        account: AccountId,
        device: DeviceId,
        hash: ObjectHash,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        let author = (account, device);
        if let Some(log) = self.0.get_mut(&author) {
            if !log.seen.contains(&hash) {
                log.frontier.append(hash, crypto)?;
                log.seen.insert(hash);
                log.values.push(hash);
            }
        } else {
            let mut frontier = FrontierAccumulator::default();
            frontier.append(hash, crypto)?;
            self.0.insert(
                author,
                AuthorLog {
                    values: vec![hash],
                    seen: BTreeSet::from([hash]),
                    frontier,
                },
            );
        }
        Ok(())
    }

    pub(crate) fn frontier(&self, account: AccountId, device: DeviceId) -> FrontierAccumulator {
        self.0
            .get(&(account, device))
            .map(|log| log.frontier.clone())
            .unwrap_or_default()
    }

    pub(crate) fn manifest(
        &self,
        account: AccountId,
        device: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<RemovalManifest, CoreError> {
        let log = self.0.get(&(account, device));
        let values = log.map(|log| log.values.as_slice()).unwrap_or_default();
        let manifest = frontier::build(values, crypto)?;
        let expected = self.frontier(account, device);
        if manifest.count() != expected.count() || manifest.root() != expected.root(crypto)? {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        Ok(manifest)
    }
}

/// The platform stores each page durably under the device's protected storage key.
/// The checkpoint identifies an immutable version so preparing a successor cannot
/// overwrite pages referenced by a previously committed snapshot.
pub trait AuthoredPageStore {
    fn write_page(
        &self,
        checkpoint: &PageCheckpoint,
        first: u64,
        values: &[ObjectHash],
    ) -> Result<(), CoreError>;
    fn read_page(
        &self,
        checkpoint: &PageCheckpoint,
        first: u64,
        count: usize,
    ) -> Result<Vec<ObjectHash>, CoreError>;
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageCheckpoint {
    pub owner: DeviceId,
    pub account: AccountId,
    pub author: DeviceId,
    pub count: u64,
    pub root: ObjectHash,
}

pub(crate) type Checkpoints = BTreeMap<Author, FrontierAccumulator>;
const PAGE_HASHES: usize = 1024;

pub(crate) fn decode_checkpoints(mut input: &[u8]) -> Result<Checkpoints, CoreError> {
    use crate::store::read;
    let count = read::<u32>(&mut input)? as usize;
    let mut result = BTreeMap::new();
    for _ in 0..count {
        let author = (read(&mut input)?, read(&mut input)?);
        if result
            .last_key_value()
            .is_some_and(|(prior, _)| prior >= &author)
        {
            return Err(CoreError::Codec);
        }
        let state: FrontierAccumulator = read(&mut input)?;
        result.insert(author, state);
    }
    if !input.is_empty() {
        return Err(CoreError::Codec);
    }
    Ok(result)
}

pub(crate) fn encode_checkpoints(checkpoints: &Checkpoints) -> Result<Vec<u8>, CoreError> {
    use crate::store::put;
    let mut bytes = Vec::new();
    put(
        &mut bytes,
        &u32::try_from(checkpoints.len()).map_err(|_| CoreError::Codec)?,
    )?;
    for ((account, device), state) in checkpoints {
        put(&mut bytes, account)?;
        put(&mut bytes, device)?;
        put(&mut bytes, state)?;
    }
    Ok(bytes)
}

impl AuthoredIndex {
    pub(crate) fn checkpoints(&self) -> Checkpoints {
        self.0
            .iter()
            .map(|(author, log)| (*author, log.frontier.clone()))
            .collect()
    }

    pub(crate) fn persist(
        &self,
        backend: Option<&dyn AuthoredPageStore>,
        owner: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        for (&(account, author), log) in &self.0 {
            let key = PageCheckpoint {
                owner,
                account,
                author,
                count: log.frontier.count(),
                root: log.frontier.root(crypto)?,
            };
            for (index, values) in log.values.chunks(PAGE_HASHES).enumerate() {
                let first = u64::try_from(index.checked_mul(PAGE_HASHES).ok_or(CoreError::Codec)?)
                    .map_err(|_| CoreError::Codec)?;
                backend
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .write_page(&key, first, values)?;
            }
        }
        Ok(())
    }

    pub(crate) fn restore(
        backend: Option<&dyn AuthoredPageStore>,
        owner: DeviceId,
        checkpoints: &Checkpoints,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let mut result = Self::default();
        for (&(account, author), expected) in checkpoints {
            let key = PageCheckpoint {
                owner,
                account,
                author,
                count: expected.count(),
                root: expected.root(crypto)?,
            };
            let mut first = 0;
            while first < key.count {
                let count = (key.count - first).min(PAGE_HASHES as u64) as usize;
                let values = backend
                    .ok_or(CoreError::AuthoredIndexMismatch)?
                    .read_page(&key, first, count)?;
                if values.len() != count {
                    return Err(CoreError::AuthoredIndexMismatch);
                }
                for hash in values {
                    result.record(account, author, hash, crypto)?;
                }
                first += count as u64;
            }
            if &result.frontier(account, author) != expected {
                return Err(CoreError::AuthoredIndexMismatch);
            }
        }
        Ok(result)
    }
}

/// Plaintext of a device's signed, encrypted incremental archive. A structural
/// decode alone provides no evidence that the device signed or escrowed it.
#[derive(Clone, PartialEq, Eq, Debug, tls_codec::TlsSerialize, tls_codec::TlsSize)]
pub struct AuthoredIndexArchive {
    pub device: DeviceId,
    pub before: FrontierAccumulator,
    pub pages: Vec<frontier::RemovalManifestPage>,
    pub after: FrontierAccumulator,
}

impl tls_codec::Deserialize for AuthoredIndexArchive {
    fn tls_deserialize<R: std::io::Read>(input: &mut R) -> Result<Self, tls_codec::Error> {
        use std::io::Read;
        let device = DeviceId::tls_deserialize(input)?;
        let before = FrontierAccumulator::tls_deserialize(input)?;
        let len = crate::wire::bounded_length(input, crate::MAX_WIRE_MESSAGE_BYTES)?;
        let mut body = input.take(len as u64);
        let mut pages = Vec::new();
        while body.limit() > 0 {
            pages.push(frontier::RemovalManifestPage::tls_deserialize(&mut body)?);
        }
        let after = FrontierAccumulator::tls_deserialize(input)?;
        if pages.is_empty() || before.count() >= after.count() {
            return Err(tls_codec::Error::InvalidInput);
        }
        Ok(Self {
            device,
            before,
            pages,
            after,
        })
    }
}

impl AuthoredIndexArchive {
    /// Validate identities, consecutive indices and the full frontier transition.
    /// The caller separately authenticates the outer archive and its author.
    pub fn valid_transition(
        &self,
        account: AccountId,
        signer: DeviceId,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<bool, CoreError> {
        if self.device != signer
            || self.pages.is_empty()
            || self.before.count() >= self.after.count()
        {
            return Err(CoreError::Codec);
        }
        let mut state = self.before.clone();
        let mut seen = BTreeSet::new();
        for page in &self.pages {
            if (page.account, page.device) != (account, signer)
                || page.first_index != state.count()
                || page.hashes.is_empty()
            {
                return Err(CoreError::Codec);
            }
            for hash in &page.hashes {
                if !seen.insert(*hash) {
                    return Err(CoreError::Codec);
                }
                state.append(*hash, crypto)?;
            }
        }
        if state.count() != self.after.count() {
            return Err(CoreError::Codec);
        }
        Ok(state == self.after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls_traits::OpenMlsProvider;
    use tls_codec::Serialize;

    #[test]
    fn different_batch_boundaries_can_reach_the_same_commitment() {
        let p = openmls_libcrux_crypto::Provider::default();
        let crypto = p.crypto();
        let account = AccountId([1; 32]);
        let device = DeviceId([2; 16]);
        let values = [[1; 32], [2; 32], [3; 32]];
        let empty = FrontierAccumulator::default();
        let mut first = empty.clone();
        first.append(values[0], crypto).unwrap();
        let mut after = first.clone();
        for hash in &values[1..] {
            after.append(*hash, crypto).unwrap();
        }
        for (before, hashes) in [(empty, &values[..]), (first, &values[1..])] {
            let delta = AuthoredIndexArchive {
                device,
                pages: vec![frontier::RemovalManifestPage {
                    account,
                    device,
                    first_index: before.count(),
                    hashes: hashes.to_vec(),
                }],
                before,
                after: after.clone(),
            };
            assert!(delta.valid_transition(account, device, crypto).unwrap());
        }
    }

    #[test]
    fn authored_delta_binds_identity_offsets_and_peaks() {
        let p = openmls_libcrux_crypto::Provider::default();
        let account = AccountId([7; 32]);
        let device = DeviceId([3; 16]);
        let mut before = FrontierAccumulator::default();
        before.append([1; 32], p.crypto()).unwrap();
        let mut after = before.clone();
        after.append([2; 32], p.crypto()).unwrap();
        let mut delta = AuthoredIndexArchive {
            device,
            before,
            pages: vec![frontier::RemovalManifestPage {
                account,
                device,
                first_index: 1,
                hashes: vec![[2; 32]],
            }],
            after,
        };
        let bytes = delta.tls_serialize_detached().unwrap();
        assert_eq!(
            crate::decode_exact::<AuthoredIndexArchive>(&bytes),
            Ok(delta.clone())
        );
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Ok(true)
        );
        delta.pages[0].hashes[0] = [9; 32];
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Ok(false)
        );
        delta.pages[0].first_index = 0;
        assert_eq!(
            delta.valid_transition(account, device, p.crypto()),
            Err(CoreError::Codec)
        );
        assert_eq!(
            delta.valid_transition(AccountId([0; 32]), device, p.crypto()),
            Err(CoreError::Codec)
        );
    }
}
