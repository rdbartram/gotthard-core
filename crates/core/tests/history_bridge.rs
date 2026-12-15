use gotthard_core::{
    history::{bridge::*, HistoryKey},
    CoreError, SpaceId,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Serialize, VLByteSlice};

fn fixture(id: u8, prev: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![id; 32];
    out.extend(9u64.to_be_bytes());
    out.extend(0x0010u16.to_be_bytes());
    out.extend(2u16.to_be_bytes());
    for field in [2, 3, 4] {
        out.extend([field; 32]);
    }
    out.extend(7u64.to_be_bytes());
    out.extend([5; 32]);
    out.extend([6; 32]);
    out.push(u8::from(prev.is_some()));
    if let Some(bytes) = prev {
        VLByteSlice(bytes).tls_serialize(&mut out).unwrap();
    }
    out
}

#[test]
fn lineage_nested_limits() {
    let mut bytes = fixture(1, None);
    for id in 1..=8 {
        if id > 1 {
            bytes = fixture(id, Some(&bytes));
        }
        let record = Lineage::decode_exact(&bytes).expect("valid nested Lineage");
        assert_eq!(record.fields.old_space, SpaceId([id; 32]));
        assert_eq!(record.fields.old_last_epoch, 9);
        assert_eq!(
            (record.fields.old_suite, record.fields.old_protocol_version),
            (0x10, 2)
        );
        assert_eq!(record.fields.old_epoch_authenticator, [2; 32]);
        assert_eq!(record.fields.old_key_commitment, [3; 32]);
        assert_eq!(record.fields.lineage_root, [4; 32]);
        assert_eq!(record.fields.lineage_count, 7);
        assert_eq!(record.fields.held_root, [5; 32]);
        assert_eq!(record.fields.author_table_hash, [6; 32]);
        assert_eq!(record.encode().unwrap(), bytes);
    }
    assert!(matches!(
        Lineage::decode_exact(&fixture(9, Some(&bytes))),
        Err(CoreError::Codec)
    ));
    // Eight fixed-size records plus seven two-byte nested lengths. A canonical
    // record cannot reach the independent 4,096-byte input ceiling.
    assert_eq!(bytes.len(), 8 * 213 + 7 * 2);
    for len in [0, 1, 4095, 4096, 4097] {
        assert!(matches!(
            Lineage::decode_exact(&vec![0; len]),
            Err(CoreError::Codec)
        ));
    }
    let simple = fixture(1, None);
    let last = simple.len() - 1;
    let mut nonminimal = fixture(2, Some(&simple));
    nonminimal.splice(last + 1..last + 3, [0x80, 0, 0, 213]);
    assert!(matches!(
        Lineage::decode_exact(&nonminimal),
        Err(CoreError::Codec)
    ));
    let mut oversized = Lineage::decode_exact(&simple).unwrap();
    let excessive = vec![0; 4097];
    oversized.prev_lineage = Some(&excessive);
    assert!(matches!(oversized.encode(), Err(CoreError::Codec)));
    for tail in [
        &[2][..],
        &[1, 0],
        &[0, 0],
        &[1, 0x40, 1, 0],
        &[1, 0x51, 0x00],
    ] {
        let mut bad = simple[..last].to_vec();
        bad.extend(tail);
        assert!(matches!(Lineage::decode_exact(&bad), Err(CoreError::Codec)));
    }
    assert!(matches!(
        Lineage::decode_exact(&fixture(1, Some(&simple))),
        Err(CoreError::Codec)
    ));
}

#[test]
fn lineage_commitment_vector() {
    let p = Provider::new().unwrap();
    for (id, epoch, expected) in [
        (
            17,
            1,
            "7615320c0bfc2cae6f185304e30a943ce39357dfa16bd973d43979c3626fcb8f",
        ),
        (
            18,
            1,
            "025e83c339a21c35c521e44365209c678de77907cb04b7026c0f3cce1f8c2242",
        ),
        (
            17,
            2,
            "251862c857052a5a3b15e51ad139bce19b4349c636864278af8147ca01a86d91",
        ),
    ] {
        let old = HistoryKey::from_bytes(SpaceId([id; 32]), epoch, [9; 32]);
        let got = old_key_commitment(&old, p.crypto()).unwrap();
        assert_eq!(got.map(|b| format!("{b:02x}")).concat(), expected);
    }
}

#[test]
fn history_bridge_domains_do_not_alias() {
    let label = b"gotthard/v1/history-bridge";
    let d = |ctx: &[u8]| [&[26][..], &label[..], &[0, 2], &[ctx.len() as u8], ctx].concat();
    let new = SpaceId([3; 32]);
    let old = SpaceId([4; 32]);
    let epoch = 8u64;
    assert_eq!(
        commitment_info(old, epoch).unwrap(),
        [&d(b"commit")[..], &old.0, &epoch.to_be_bytes()].concat()
    );
    assert_eq!(
        wrap_info(new, old, epoch).unwrap(),
        [&d(b"wrap")[..], &new.0, &old.0, &epoch.to_be_bytes()].concat()
    );
    assert_eq!(
        author_table_prefix(2).unwrap(),
        [&d(b"authors")[..], &[0x40, 96]].concat()
    );
    assert!(author_table_prefix(u64::MAX).is_err());
}
