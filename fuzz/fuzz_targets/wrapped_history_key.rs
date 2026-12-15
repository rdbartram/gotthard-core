#![no_main]

use gotthard_core::history::{unwrap_chain, HistoryKey, WrappedHistoryKey};
use gotthard_core::{
    authorship::{AuthorDirectory, AuthorStatus, SpaceAuthorDirectory, SpaceMembershipInterval},
    decode_exact,
    history::WrapVerification,
    AccountId, DeviceId, SecurityEventSink, SpaceId, TimeSample, VecSink,
};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::OpenMlsProvider;
use std::sync::OnceLock;
use tls_codec::Serialize;

const FIXED_SPACE: SpaceId = SpaceId([0x10; 32]);

// RFC 8032 test key used by the signed seed.
struct SeedAuthor;
impl AuthorDirectory for SeedAuthor {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        version: u64,
        _: TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        if account == AccountId([1; 32]) && device == DeviceId([2; 16]) && version == 0 {
            AuthorStatus::Listed(vec![
                0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                0xf7, 0x07, 0x51, 0x1a,
            ])
        } else {
            AuthorStatus::Unknown
        }
    }
}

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
        let membership = [SpaceMembershipInterval {
            space: FIXED_SPACE,
            account: AccountId([1; 32]),
            first_epoch: 1,
            last_epoch: 1,
        }];
        let mut seed_author = SeedAuthor;
        let mut verification = WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut seed_author,
                membership: &membership,
            }
            .into_unmigrated_fixture(),
            now: gotthard_testkit::sample(1),
            sink: &mut VecSink::default(),
        };
        if let Ok(keys) = unwrap_chain(newest_key(), &[wrapped], 0, crypto, &mut verification) {
            assert_eq!(keys.len(), 2);
            assert_eq!((keys[1].space, keys[1].epoch), (FIXED_SPACE, 0));
        }
    }
});
