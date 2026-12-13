//! Test-only wrapping key shared across instances for counter recovery tests.
use gotthard_core::{
    labels,
    store::{KeyStore, Zeroizing},
    CoreError, GOTTHARD_SUITE,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider, OpenMlsRand};
use openmls_libcrux_crypto::Provider;
use std::cell::Cell;

pub struct InMemoryKeyStore {
    p: Provider,
    counter: Cell<u64>,
    fail: Cell<bool>,
}

fn failed<E>(_: E) -> CoreError {
    CoreError::Mls("test keystore failure".into())
}

impl InMemoryKeyStore {
    pub fn new() -> Result<Self, CoreError> {
        Ok(Self {
            p: Provider::new().map_err(failed)?,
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
