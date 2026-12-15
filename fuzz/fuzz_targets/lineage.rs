#![no_main]

use gotthard_core::history::bridge::Lineage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(lineage) = Lineage::decode_exact(bytes) {
        assert_eq!(lineage.encode().unwrap(), bytes);
    }
});
