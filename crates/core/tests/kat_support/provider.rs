use super::unhex;
use gotthard_core::GOTTHARD_SUITE;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{
    crypto::OpenMlsCrypto, random::OpenMlsRand, types::CryptoError, OpenMlsProvider,
};
use std::{cell::RefCell, collections::VecDeque};
use zeroize::Zeroizing;

// Public RFC 8032 section 7.1 Ed25519 seeds (tests 1 and 2).
const ROOT: &str = concat!(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
);

struct Stream {
    buffered: VecDeque<u8>,
    block: u64,
}

pub struct SeededProvider {
    inner: Provider,
    stream: RefCell<Stream>,
    domain: Vec<u8>,
    seed: Zeroizing<Vec<u8>>,
}

impl SeededProvider {
    pub fn new(domain: &str) -> Self {
        let seed = Zeroizing::new(unhex(ROOT));
        // The identity stream starts with the two published signing seeds.
        // Their public keys are supplied by the same RFC.
        let buffered = if domain == "identities" {
            seed.iter().copied().collect()
        } else {
            VecDeque::new()
        };
        Self {
            inner: Provider::new().unwrap(),
            seed,
            domain: domain.as_bytes().to_owned(),
            stream: RefCell::new(Stream { buffered, block: 0 }),
        }
    }
    pub fn draw<const N: usize>(&self) -> [u8; N] {
        self.rand().random_array().unwrap()
    }
}

impl OpenMlsRand for SeededProvider {
    type Error = CryptoError;
    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        self.random_vec(N)?
            .try_into()
            .map_err(|_| CryptoError::CryptoLibraryError)
    }
    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        let mut stream = self.stream.borrow_mut();
        while stream.buffered.len() < len {
            let info = [self.domain.as_slice(), &stream.block.to_be_bytes()].concat();
            let block = self.crypto().hkdf_expand(
                GOTTHARD_SUITE.hash_algorithm(),
                &self.seed,
                &info,
                32,
            )?;
            stream.buffered.extend(block.as_slice());
            stream.block += 1;
        }
        Ok(stream.buffered.drain(..len).collect())
    }
}

impl OpenMlsProvider for SeededProvider {
    type CryptoProvider = <Provider as OpenMlsProvider>::CryptoProvider;
    type RandProvider = Self;
    type StorageProvider = <Provider as OpenMlsProvider>::StorageProvider;
    fn crypto(&self) -> &Self::CryptoProvider {
        self.inner.crypto()
    }
    fn rand(&self) -> &Self::RandProvider {
        self
    }
    fn storage(&self) -> &Self::StorageProvider {
        self.inner.storage()
    }
}
