#![no_main]

use gotthard_core::account::PairingOffer;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(offer) = PairingOffer::from_bytes(data) {
        assert_eq!(offer.to_bytes().as_slice(), data);
    }

    let input = String::from_utf8_lossy(data);
    if let Ok(offer) = PairingOffer::from_printable(&input) {
        let Ok(canonical) = offer.to_printable() else {
            panic!("valid GP1 offer failed to encode");
        };
        let Ok(parsed) = PairingOffer::from_printable(&canonical) else {
            panic!("canonical GP1 offer failed to parse");
        };
        assert!(parsed.to_bytes() == offer.to_bytes());
    }
});
