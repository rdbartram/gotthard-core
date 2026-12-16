use gotthard_core::{
    check_suite, check_version, decode_exact, labels, CoreError, ItemId, SpaceId, GOTTHARD_SUITE,
};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

#[test]
fn default_suite_is_supported_by_provider() {
    let p = Provider::default();
    assert_eq!(u16::from(GOTTHARD_SUITE), 0x0010);
    assert!(p.crypto().supports(GOTTHARD_SUITE).is_ok());
    assert!(p
        .crypto()
        .supported_ciphersuites()
        .contains(&GOTTHARD_SUITE));
}

#[test]
fn other_suites_are_rejected() {
    for s in [
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    ] {
        assert!(matches!(check_suite(s), Err(CoreError::UnsupportedSuite)));
    }
    assert!(check_suite(GOTTHARD_SUITE).is_ok());
}

#[test]
fn versions_other_than_two_rejected() {
    assert!(check_version(2).is_ok());
    assert!(matches!(
        check_version(0),
        Err(CoreError::UnsupportedVersion(0))
    ));
    assert!(matches!(
        check_version(1),
        Err(CoreError::UnsupportedVersion(1))
    ));
}

#[test]
fn labels_are_unique_and_prefixed() {
    let set: std::collections::HashSet<_> = labels::ALL.iter().collect();
    assert_eq!(set.len(), labels::ALL.len());
    // 16 + HISTORY_BRIDGE (GOT-41 C3) + ADMIN_APPROVAL (GOT-42 T11) + TENANT_POLICY (S0b T3)
    // + KT_EPOCH_ROOT (S0b T6a).
    assert_eq!(labels::ALL.len(), 23);
    assert!(set.contains(&labels::ADMIN_APPROVAL));
    assert!(set.contains(&labels::HISTORY_BRIDGE));
    assert!(set.contains(&labels::KT_EPOCH_ROOT));
    assert!(set.contains(&labels::PENDING_VETO));
    assert!(set.contains(&labels::SEAL_ANCHOR));
    assert!(set.contains(&labels::KT_TENANT_PUBLISH));
    assert!(set.contains(&labels::KT_RETIRE));
    assert!(labels::ALL.iter().all(|l| l.starts_with("gotthard/v1/")));
}

#[test]
fn ids_are_random_and_distinct() {
    let p = Provider::default();
    assert_ne!(
        SpaceId::random(p.rand()).unwrap(),
        SpaceId::random(p.rand()).unwrap()
    );
}

#[test]
fn trailing_bytes_rejected() {
    let mut b = ItemId([7; 16]).tls_serialize_detached().unwrap();
    assert_eq!(b.len(), 16);
    assert_eq!(decode_exact::<ItemId>(&b).unwrap(), ItemId([7; 16]));
    b.push(0);
    assert!(matches!(decode_exact::<ItemId>(&b), Err(CoreError::Codec)));
}

#[test]
fn space_id_from_group_id_requires_32_bytes() {
    use openmls::prelude::GroupId;
    assert_eq!(
        SpaceId::from_group_id(&GroupId::from_slice(&[9; 32])).unwrap(),
        SpaceId([9; 32])
    );
    assert!(matches!(
        SpaceId::from_group_id(&GroupId::from_slice(&[9; 16])),
        Err(CoreError::Codec)
    ));
}

#[test]
fn short_input_rejected() {
    assert!(matches!(
        decode_exact::<ItemId>(&[7u8; 15]),
        Err(CoreError::Codec)
    ));
}

#[test]
fn space_id_from_33_byte_group_id_rejected() {
    use openmls::prelude::GroupId;
    assert!(matches!(
        SpaceId::from_group_id(&GroupId::from_slice(&[9; 33])),
        Err(CoreError::Codec)
    ));
}
