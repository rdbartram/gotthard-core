use crate::kat_support::{provider::SeededProvider, Vectors};
use gotthard_core::{
    labels,
    store::{DeviceSnapshot, KeyStore, RestoredState, StateStore},
    CoreError, DeviceId, VecSink, GOTTHARD_SUITE,
};
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::cell::Cell;
use tls_codec::{Deserialize, Serialize, VLBytes};
use zeroize::Zeroizing;

// One public test namespace. Prefix the wrapped DEK with its GCM nonce as in testkit.
pub(super) struct FixtureKeyStore<'a> {
    provider: &'a SeededProvider,
    key: Zeroizing<[u8; 16]>,
    counter: Cell<u64>,
}

impl<'a> FixtureKeyStore<'a> {
    pub(super) fn new(provider: &'a SeededProvider) -> Self {
        Self {
            provider,
            key: Zeroizing::new(provider.draw()),
            counter: Cell::new(0),
        }
    }
}

impl KeyStore for FixtureKeyStore<'_> {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, CoreError> {
        let nonce: [u8; 12] = self.provider.draw();
        let ct = self
            .provider
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                self.key.as_slice(),
                dek,
                &nonce,
                labels::STATE.as_bytes(),
            )
            .map_err(|_| CoreError::Codec)?;
        Ok([&nonce[..], &ct].concat())
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let (nonce, ct) = wrapped.split_at_checked(12).ok_or(CoreError::Codec)?;
        self.provider
            .crypto()
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                self.key.as_slice(),
                ct,
                nonce,
                labels::STATE.as_bytes(),
            )
            .map(Zeroizing::new)
            .map_err(|_| CoreError::Codec)
    }
    fn counter(&self) -> Result<u64, CoreError> {
        Ok(self.counter.get())
    }
    fn advance_counter(&self, to: u64) -> Result<(), CoreError> {
        assert_eq!(to, self.counter.get() + 1);
        self.counter.set(to);
        Ok(())
    }
}

pub fn envelope(v: &mut Vectors, device: DeviceId, snapshot: &DeviceSnapshot) -> RestoredState {
    let p = SeededProvider::new("state_store");
    let plaintext = snapshot.sections.tls_serialize_detached().unwrap();
    let mls = b"opaque MLS storage";
    let mut ks = FixtureKeyStore::new(&p);
    let case = "first_save";
    v.bytes(case, "wrapping_key", ks.key.as_slice());
    v.bytes(case, "wrap_aad", labels::STATE.as_bytes());
    v.bytes(case, "mls", mls);
    v.text(case, "expect", "ok");
    let sealed = StateStore::new(&mut ks, device)
        .seal(None, snapshot, &p)
        .unwrap();
    let frozen = v.sealed(case, &sealed);
    let (header, mut rest) = frozen.split_at(28);
    v.bytes(case, "header", header);
    v.bytes(case, "aad", header);
    let wrapped = VLBytes::tls_deserialize(&mut rest).unwrap();
    let nonce = <[u8; 12]>::tls_deserialize(&mut rest).unwrap();
    let ct = VLBytes::tls_deserialize_exact(rest).unwrap();
    let dek = ks.unwrap(wrapped.as_slice()).unwrap();
    v.bytes(case, "dek", &dek);
    v.bytes(case, "wrapped_dek", wrapped.as_slice());
    v.bytes(case, "nonce", &nonce);
    // This independently authenticates exactly the declared AAD and plaintext.
    let clear = Zeroizing::new(
        p.crypto()
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &dek,
                ct.as_slice(),
                &nonce,
                header,
            )
            .unwrap(),
    );
    assert!(clear.as_slice() == plaintext);
    let mut store = StateStore::new(&mut ks, device);
    let state = store
        .open(&frozen, p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.mls.as_slice(), mls);
    assert_eq!(state.pending_requests().len(), 1);
    v.bytes(
        case,
        "pending_request",
        state.pending_requests().first().unwrap(),
    );

    let mut corrupt = frozen.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let bad = v.sealed("ciphertext_bit", &corrupt);
    v.error(
        "ciphertext_bit",
        store.open(&bad, p.crypto(), &mut VecSink::default()),
        CoreError::Mls("device state operation failed"),
    );

    let mut other = device;
    other.0[0] ^= 1;
    let case = "wrong_device";
    v.bytes(case, "expected_device", &other.0);
    let bad = v.sealed(case, &frozen);
    v.error(
        case,
        StateStore::new(&mut ks, other).open(&bad, p.crypto(), &mut VecSink::default()),
        CoreError::NotInRoster,
    );

    // Authenticate an actual reordered snapshot, so the parser reaches the section check.
    for case in ["reordered_sections", "missing_lineage_section"] {
        let mut reordered = snapshot.sections.clone();
        if case == "reordered_sections" {
            reordered.swap(3, 4);
        } else {
            assert_eq!(
                reordered.pop().unwrap(),
                (gotthard_core::store::LINEAGE_TABLE, vec![0])
            );
        }
        let bad_nonce: [u8; 12] = p.draw();
        let bad_ct = p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &dek,
                &reordered.tls_serialize_detached().unwrap(),
                &bad_nonce,
                header,
            )
            .unwrap();
        let mut bad = header.to_vec();
        wrapped.tls_serialize(&mut bad).unwrap();
        bad.extend(bad_nonce);
        bad_ct.tls_serialize(&mut bad).unwrap();
        let bad = v.sealed(case, &bad);
        v.error(
            case,
            StateStore::new(&mut ks, device).open(&bad, p.crypto(), &mut VecSink::default()),
            CoreError::Codec,
        );
    }
    state
}
