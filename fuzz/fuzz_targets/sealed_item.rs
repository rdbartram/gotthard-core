#![no_main]

use gotthard_core::authorship::{AuthorDirectory, AuthorStatus, SpaceAuthorDirectory};
use gotthard_core::history::{HistoryChain, HistoryKey};
use gotthard_core::item::{open_item, SealedItem};
use gotthard_core::{
    decode_exact, AccountId, DeviceId, ItemId, SecurityEventSink, SpaceId, TimeSample, VecSink,
};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::sync::OnceLock;
use tls_codec::Serialize;

// Matches the space/item/epoch of the committed seed while using a different
// history key and an empty author directory so open_item must return Err for
// every arbitrary input without panicking.
const FIXED_SPACE: SpaceId = SpaceId([0x10; 32]);
const FIXED_ITEM: ItemId = ItemId([0xAA; 16]);
const FIXED_EPOCH: u64 = 0;

struct EmptyAuthorDir;

impl AuthorDirectory for EmptyAuthorDir {
    fn status(
        &mut self,
        _: AccountId,
        _: DeviceId,
        _: u64,
        _: TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        AuthorStatus::Unknown
    }
}

fn chain() -> &'static HistoryChain {
    static CHAIN: OnceLock<HistoryChain> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let mut c = HistoryChain::new();
        c.insert(HistoryKey::from_bytes(FIXED_SPACE, FIXED_EPOCH, [0x22; 32]));
        c
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(item) = decode_exact::<SealedItem>(data) {
        let reencoded = item
            .tls_serialize_detached()
            .expect("decoded SealedItem must re-encode");
        assert_eq!(reencoded, data, "SealedItem encoding must be canonical");

        let provider = Provider::default();
        let crypto = provider.crypto();
        let now = TimeSample {
            wall_secs: 1_000,
            mono_secs: 1,
            boot_id: [1; 16],
        };
        let mut empty = EmptyAuthorDir;
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut empty,
            membership: &[],
        };
        let mut sink = VecSink::default();
        assert!(
            open_item(
                &item,
                FIXED_SPACE,
                FIXED_ITEM,
                chain(),
                &mut dir.unmigrated_fixture(),
                now,
                crypto,
                &mut sink,
            )
            .is_err(),
            "open_item must return Err for arbitrary bytes under a fixed chain"
        );
        assert!(
            open_item(
                &item,
                item.header.space,
                item.header.item,
                chain(),
                &mut dir.unmigrated_fixture(),
                now,
                crypto,
                &mut sink,
            )
            .is_err(),
            "open_item must return Err even when expected IDs match decoded header"
        );
    }
});
