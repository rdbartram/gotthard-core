#![no_main]

use gotthard_core::decode_exact;
use gotthard_core::history::ArchiveEntry;
use libfuzzer_sys::fuzz_target;
use tls_codec::Serialize;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = decode_exact::<ArchiveEntry>(data) {
        let reencoded = entry
            .tls_serialize_detached()
            .expect("decoded ArchiveEntry must re-encode");
        assert_eq!(reencoded, data, "ArchiveEntry encoding must be canonical");
    }
});
