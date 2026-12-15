//! Test-only wrapping key shared across instances for counter recovery tests.
use gotthard_core::{
    labels,
    store::{KeyStore, Zeroizing},
    CoreError, GOTTHARD_SUITE,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider, OpenMlsRand};
use openmls_libcrux_crypto::Provider;
use std::cell::Cell;

type SidePages<K> = std::collections::BTreeMap<(K, u64), Vec<u8>>;

pub struct InMemoryKeyStore {
    pages: std::cell::RefCell<SidePages<gotthard_core::store::PageCheckpoint>>,
    lineage: std::cell::RefCell<SidePages<gotthard_core::store::LineagePageCheckpoint>>,
    p: Provider,
    counter: Cell<u64>,
    fail: Cell<bool>,
}

fn failed<E>(_: E) -> CoreError {
    CoreError::Mls("test keystore failure")
}

impl InMemoryKeyStore {
    pub fn new() -> Result<Self, CoreError> {
        Ok(Self {
            p: Provider::new().map_err(failed)?,
            pages: Default::default(),
            lineage: Default::default(),
            counter: Cell::new(0),
            fail: Cell::new(false),
        })
    }
    pub fn fail_next_advance(&self) {
        self.fail.set(true);
    }
}

// Public fixture material only. Never use this implementation for real data.
const TEST_KEY: [u8; 16] = [0x42; 16];

impl KeyStore for InMemoryKeyStore {
    fn authored_pages(&self) -> Option<&dyn gotthard_core::store::AuthoredPageStore> {
        Some(self)
    }
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut nonce = self.p.rand().random_vec(12).map_err(failed)?;
        let ct = self
            .p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &TEST_KEY,
                dek,
                &nonce,
                labels::STATE.as_bytes(),
            )
            .map_err(failed)?;
        nonce.extend(ct);
        Ok(nonce)
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let (nonce, ct) = wrapped.split_at_checked(12).ok_or(CoreError::Codec)?;
        if ct.len() != 16 + GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(CoreError::Codec);
        }
        self.p
            .crypto()
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &TEST_KEY,
                ct,
                nonce,
                labels::STATE.as_bytes(),
            )
            .map(Zeroizing::new)
            .map_err(failed)
    }
    fn counter(&self) -> Result<u64, CoreError> {
        Ok(self.counter.get())
    }
    fn advance_counter(&self, to: u64) -> Result<(), CoreError> {
        if self.fail.replace(false) || to <= self.counter.get() {
            return Err(failed(()));
        }
        self.counter.set(to);
        Ok(())
    }
}

// Test-only platform backend. Fresh nonces cover each encrypted page and the core
// verifies its position and contents against the authenticated snapshot peaks.
impl InMemoryKeyStore {
    fn write_values<K: Copy + Ord>(
        &self,
        pages: &std::cell::RefCell<SidePages<K>>,
        key: &K,
        first: u64,
        values: &[[u8; 32]],
    ) -> Result<(), CoreError> {
        let slot = (*key, first);
        if pages.borrow().contains_key(&slot) {
            return Ok(());
        }
        let encrypted = self.wrap(values.as_flattened())?;
        pages.borrow_mut().insert(slot, encrypted);
        Ok(())
    }
    fn read_values<K: Copy + Ord>(
        &self,
        pages: &std::cell::RefCell<SidePages<K>>,
        key: &K,
        first: u64,
        count: usize,
    ) -> Result<Vec<[u8; 32]>, CoreError> {
        let pages = pages.borrow();
        let encrypted = pages
            .get(&(*key, first))
            .ok_or(CoreError::AuthoredIndexMismatch)?;
        let (nonce, ct) = encrypted
            .split_at_checked(12)
            .ok_or(CoreError::AuthoredIndexMismatch)?;
        if ct.len() != count * 32 + GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        let bytes = Zeroizing::new(
            self.p
                .crypto()
                .aead_decrypt(
                    GOTTHARD_SUITE.aead_algorithm(),
                    &TEST_KEY,
                    ct,
                    nonce,
                    labels::STATE.as_bytes(),
                )
                .map_err(|_| CoreError::AuthoredIndexMismatch)?,
        );
        let (hashes, remainder) = bytes.as_chunks::<32>();
        if !remainder.is_empty() {
            return Err(CoreError::AuthoredIndexMismatch);
        }
        Ok(hashes.to_vec())
    }
}

impl gotthard_core::store::AuthoredPageStore for InMemoryKeyStore {
    fn write_page(
        &self,
        key: &gotthard_core::store::PageCheckpoint,
        first: u64,
        values: &[[u8; 32]],
    ) -> Result<(), CoreError> {
        self.write_values(&self.pages, key, first, values)
    }
    fn read_page(
        &self,
        key: &gotthard_core::store::PageCheckpoint,
        first: u64,
        count: usize,
    ) -> Result<Vec<[u8; 32]>, CoreError> {
        self.read_values(&self.pages, key, first, count)
    }
    fn write_lineage_page(
        &self,
        key: &gotthard_core::store::LineagePageCheckpoint,
        first: u64,
        values: &[[u8; 32]],
    ) -> Result<(), CoreError> {
        self.write_values(&self.lineage, key, first, values)
    }
    fn read_lineage_page(
        &self,
        key: &gotthard_core::store::LineagePageCheckpoint,
        first: u64,
        count: usize,
    ) -> Result<Vec<[u8; 32]>, CoreError> {
        self.read_values(&self.lineage, key, first, count)
    }
}
