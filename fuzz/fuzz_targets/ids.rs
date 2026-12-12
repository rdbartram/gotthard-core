#![no_main]

use gotthard_core::{decode_exact, AccountId, DeviceId, ItemId, SpaceId};
use libfuzzer_sys::fuzz_target;
use tls_codec::Serialize;

fuzz_target!(|data: &[u8]| {
    match decode_exact::<ItemId>(data) {
        Ok(id) => {
            assert_eq!(data.len(), 16);
            assert_eq!(id.tls_serialize_detached().unwrap(), data);
        }
        Err(_) => assert_ne!(data.len(), 16),
    }

    match decode_exact::<DeviceId>(data) {
        Ok(id) => {
            assert_eq!(data.len(), 16);
            assert_eq!(id.tls_serialize_detached().unwrap(), data);
        }
        Err(_) => assert_ne!(data.len(), 16),
    }

    match decode_exact::<SpaceId>(data) {
        Ok(id) => {
            assert_eq!(data.len(), 32);
            assert_eq!(id.tls_serialize_detached().unwrap(), data);
        }
        Err(_) => assert_ne!(data.len(), 32),
    }

    match decode_exact::<AccountId>(data) {
        Ok(id) => {
            assert_eq!(data.len(), 32);
            assert_eq!(id.tls_serialize_detached().unwrap(), data);
        }
        Err(_) => assert_ne!(data.len(), 32),
    }
});
