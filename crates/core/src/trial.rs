//! OpenMLS writes receive ratchets during decryption, before application admission.
use crate::CoreError;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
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
