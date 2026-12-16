use openmls::prelude::Ciphersuite;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
        SignatureScheme,
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tls_codec::SecretVLBytes;
pub(crate) struct CountingCrypto<'a, C> {
    inner: &'a C,
    aead_decrypt_calls: AtomicUsize,
    hkdf_expand_calls: AtomicUsize,
    verify_sig_calls: AtomicUsize,
    calls: AtomicUsize,
    limit: usize,
}

impl<'a, C> CountingCrypto<'a, C> {
    pub(crate) fn new(inner: &'a C) -> Self {
        Self {
            inner,
            aead_decrypt_calls: AtomicUsize::new(0),
            hkdf_expand_calls: AtomicUsize::new(0),
            verify_sig_calls: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            limit: usize::MAX,
        }
    }

    /// Every derivation, signature and check fails after `calls` of them.
    #[allow(dead_code)]
    pub(crate) fn fail_after(inner: &'a C, calls: usize) -> Self {
        Self {
            limit: calls,
            ..Self::new(inner)
        }
    }

    fn spend(&self) -> Result<(), CryptoError> {
        if self.calls.fetch_add(1, Ordering::Relaxed) >= self.limit {
            return Err(CryptoError::CryptoLibraryError);
        }
        Ok(())
    }

    pub(crate) fn reset(&self) {
        self.aead_decrypt_calls.store(0, Ordering::Relaxed);
        self.hkdf_expand_calls.store(0, Ordering::Relaxed);
        self.verify_sig_calls.store(0, Ordering::Relaxed);
    }

    pub(crate) fn aead_decrypts(&self) -> usize {
        self.aead_decrypt_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn hkdf_expands(&self) -> usize {
        self.hkdf_expand_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn verify_sigs(&self) -> usize {
        self.verify_sig_calls.load(Ordering::Relaxed)
    }
}

impl<C: OpenMlsCrypto> OpenMlsCrypto for CountingCrypto<'_, C> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        self.inner.supports(ciphersuite)
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.inner.supported_ciphersuites()
    }

    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.spend()?;
        self.hkdf_expand_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_nonce: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.aead_decrypt_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.aead_decrypt(alg, key, ct_nonce, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.inner.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.spend()?;
        self.verify_sig_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.spend()?;
        self.inner.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
        self.inner.hpke_setup_sender_and_export(
            config,
            pk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        self.inner.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }

    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        self.inner.derive_hpke_keypair(config, ikm)
    }
}
