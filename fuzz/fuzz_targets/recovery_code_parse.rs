#![no_main]

use gotthard_core::RecoveryCode;
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

fuzz_target!(|data: &[u8]| {
    let provider = Provider::default();
    let crypto = provider.crypto();
    let input = String::from_utf8_lossy(data);
    if let Ok(code) = RecoveryCode::parse(&input, crypto) {
        let printable = code
            .to_printable(crypto)
            .expect("parsed RecoveryCode must format cleanly");
        let reparsed = RecoveryCode::parse(&printable, crypto)
            .expect("reformatted RecoveryCode must parse cleanly");
        let reprintable = reparsed
            .to_printable(crypto)
            .expect("reparsed RecoveryCode must format cleanly");
        assert_eq!(
            &*reprintable, &*printable,
            "RecoveryCode canonical form must be a fixed point"
        );
    }
});
