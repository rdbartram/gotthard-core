//! OpenMLS writes receive ratchets during decryption, before application admission.
use crate::CoreError;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{
    storage::{StorageProvider, CURRENT_VERSION},
    OpenMlsProvider,
};
use std::collections::HashMap;
use zeroize::Zeroize;

pub(crate) struct Trial(pub(crate) Provider);

impl Trial {
    pub(crate) fn copy(values: &HashMap<Vec<u8>, Vec<u8>>) -> Result<Self, CoreError> {
        let trial = Self(Provider::new().map_err(|_| CoreError::Mls("trial provider"))?);
        trial
            .0
            .storage()
            .values
            .write()
            .map_err(|_| CoreError::Mls("trial storage"))?
            .clone_from(values);
        Ok(trial)
    }

    /// The caller holds the live store's write lock from snapshot to admission.
    pub(crate) fn publish(&self, live: &mut HashMap<Vec<u8>, Vec<u8>>) {
        std::mem::swap(
            live,
            &mut *self
                .0
                .storage()
                .values
                .write()
                .unwrap_or_else(|e| e.into_inner()),
        );
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let mut store = self
            .0
            .storage()
            .values
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for value in store.values_mut() {
            value.zeroize();
        }
    }
}

/// Supplies the atomic storage operation required by account message admission.
/// Implement this for the OpenMLS storage backend of your provider `P`.
/// The core supplies the implementation for the pinned memory store. A database
/// backend can borrow the transaction connection in `TransactionStorage<'tx>`.
/// The `provider` argument gives access to the owning provider's transaction manager.
pub trait AccountReceiveStorage<P> {
    /// A view of the provider's MLS storage inside one isolated transaction.
    type TransactionStorage<'tx>: StorageProvider<CURRENT_VERSION>;

    /// Run `receive` once, commit its writes on success and return its result.
    /// On a callback or commit error, discard all writes. Serialize conflicting
    /// writes or reject a conflicting commit. Release the transaction before returning.
    fn with_account_transaction<T>(
        &self,
        provider: &P,
        receive: impl FnOnce(&Self::TransactionStorage<'_>) -> Result<T, CoreError>,
    ) -> Result<T, CoreError>;
}

#[cfg(test)]
std::thread_local! {
    static FAIL_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_next_transaction_commit<T>(f: impl FnOnce() -> T) -> T {
    FAIL_COMMIT.with(|flag| {
        let prev = flag.replace(true);
        let out = f();
        flag.set(prev);
        out
    })
}

impl<P> AccountReceiveStorage<P> for openmls_memory_storage::MemoryStorage {
    type TransactionStorage<'tx> = Self;

    fn with_account_transaction<T>(
        &self,
        _provider: &P,
        receive: impl FnOnce(&Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let mut live = self
            .values
            .write()
            .map_err(|_| CoreError::Mls("account storage lock"))?;
        let scratch = Trial::copy(&live)?;
        let result = receive(scratch.0.storage())?;
        #[cfg(test)]
        if FAIL_COMMIT.with(|flag| flag.replace(false)) {
            return Err(CoreError::Mls("storage commit failed"));
        }
        scratch.publish(&mut live);
        Ok(result)
    }
}

/// Only storage changes inside a transaction. Use the caller's crypto and RNG.
pub(crate) struct ReceiveProvider<'a, P, S> {
    pub(crate) provider: &'a P,
    pub(crate) storage: &'a S,
}

impl<P: OpenMlsProvider, S: StorageProvider<CURRENT_VERSION>> OpenMlsProvider
    for ReceiveProvider<'_, P, S>
{
    type CryptoProvider = P::CryptoProvider;
    type RandProvider = P::RandProvider;
    type StorageProvider = S;

    fn crypto(&self) -> &Self::CryptoProvider {
        self.provider.crypto()
    }
    fn rand(&self) -> &Self::RandProvider {
        self.provider.rand()
    }
    fn storage(&self) -> &S {
        self.storage
    }
}
