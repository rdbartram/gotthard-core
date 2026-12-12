#![no_main]

use gotthard_core::roster::{RosterView, SignedRoster, SignerKind};
use gotthard_core::{decode_exact, labels, PROTOCOL_VERSION};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

fuzz_target!(|data: &[u8]| {
    if let Ok(signed) = decode_exact::<SignedRoster>(data) {
        let reencoded = signed
            .tls_serialize_detached()
            .expect("decoded SignedRoster must re-encode");
        assert_eq!(reencoded, data, "SignedRoster encoding must be canonical");

        let provider = Provider::default();
        let crypto = provider.crypto();

        let _ = signed.hash(crypto);

        if RosterView::genesis(signed.clone(), crypto).is_ok() {
            // Independently verify that genesis only succeeds when the signer is authorised
            // and the Ed25519 signature verifies.
            assert_eq!(signed.roster.version, 0);
            assert_eq!(signed.roster.prev, [0u8; 32]);
            assert_eq!(signed.signer_kind, SignerKind::Device);
            assert_eq!(signed.signature.len(), 64);
            assert!(
                signed
                    .roster
                    .devices
                    .iter()
                    .any(|d| d.signature_key == signed.signer_key),
                "RosterView::genesis returned Ok for an unauthorised signer_key"
            );

            let mut msg = Vec::new();
            labels::ROSTER
                .as_bytes()
                .to_vec()
                .tls_serialize(&mut msg)
                .expect("label serialize");
            PROTOCOL_VERSION
                .tls_serialize(&mut msg)
                .expect("version serialize");
            signed
                .roster
                .tls_serialize(&mut msg)
                .expect("roster serialize");
            signed
                .signer_kind
                .tls_serialize(&mut msg)
                .expect("signer_kind serialize");
            signed
                .signer_key
                .tls_serialize(&mut msg)
                .expect("signer_key serialize");

            crypto
                .verify_signature(
                    SignatureScheme::ED25519,
                    &msg,
                    &signed.signer_key,
                    &signed.signature,
                )
                .expect("RosterView::genesis returned Ok without a valid Ed25519 signature");
        }
    }
});
