#![no_main]

use gotthard_core::history::{unwrap_chain, HistoryKey, WrappedHistoryKey};
use gotthard_core::{decode_exact, SpaceId};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use std::sync::OnceLock;
use tls_codec::Serialize;

const FIXED_SPACE: SpaceId = SpaceId([0x10; 32]);

fn newest_key() -> &'static HistoryKey {
    static KEY: OnceLock<HistoryKey> = OnceLock::new();
    KEY.get_or_init(|| HistoryKey::from_bytes(FIXED_SPACE, 1, [0x22; 32]))
}

fuzz_target!(|data: &[u8]| {
    if let Ok(wrapped) = decode_exact::<WrappedHistoryKey>(data) {
        let reencoded = wrapped
            .tls_serialize_detached()
            .expect("decoded WrappedHistoryKey must re-encode");
        assert_eq!(
            reencoded, data,
            "WrappedHistoryKey encoding must be canonical"
        );

        let provider = Provider::default();
        let crypto = provider.crypto();
        assert!(
            unwrap_chain(newest_key(), &[wrapped], 0, crypto).is_err(),
            "unwrap_chain must return Err for arbitrary wrapped key under a fixed newest key"
        );
    }
});
