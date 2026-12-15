//! Construct the bridge vector independently of the bridge sealer.
use super::*;
use gotthard_core::authorship::{encode_author_sig_input, AuthorRef};
use gotthard_core::history::bridge::{
    commitment_info, old_key_commitment, wrap_info, Lineage, LineageFields,
};

pub(super) fn cases(v: &mut Vectors) {
    let p = SeededProvider::new("signed_history_bridge");
    let c = p.crypto();
    let identity = Identity::new();
    let old = HistoryKey::from_bytes(SpaceId([1; 32]), 7, [5; 32]);
    let new = HistoryKey::from_bytes(SpaceId([2; 32]), 1, [6; 32]);
    let author = AuthorRef {
        account: AccountId([3; 32]),
        device: DeviceId([4; 16]),
        roster_version: 0,
    };
    let record = Lineage {
        fields: LineageFields {
            old_space: old.space,
            old_last_epoch: 7,
            old_suite: 0x0010,
            old_protocol_version: 2,
            old_epoch_authenticator: [7; 32],
            old_key_commitment: old_key_commitment(&old, c).unwrap(),
            lineage_root: [8; 32],
            lineage_count: 0,
            held_root: [9; 32],
            author_table_hash: [10; 32],
        },
        prev_lineage: None,
    };
    let aad = [new.space.0.as_slice(), &record.encode().unwrap()].concat();
    let info = wrap_info(new.space, old.space, 7).unwrap();
    let key = c
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            new.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let nonce: [u8; 12] = p.draw();
    let alg = GOTTHARD_SUITE.aead_algorithm();
    let seal = |plaintext: &[u8], wrap_key: &[u8], nonce: [u8; 12]| {
        let ct = c
            .aead_encrypt(alg, wrap_key, plaintext, &nonce, &aad)
            .unwrap();
        let digest = ciphertext_hash(&nonce, &ct, c).unwrap();
        let (sig, _) = sign_object(
            SignedKind::HistoryBridge,
            &aad,
            digest,
            &identity.signer,
            author,
            c,
        )
        .unwrap();
        let input =
            encode_author_sig_input(SignedKind::HistoryBridge, &aad, digest, author).unwrap();
        let bytes = [
            aad.as_slice(),
            &nonce,
            &wire(&VLByteSlice(&ct)),
            &wire(&sig),
        ]
        .concat();
        (bytes, input, ct)
    };
    let (good, input, ct) = seal(old.as_bytes(), key.as_slice(), nonce);
    let case = "signed_bridge";
    v.bytes(case, "commit_info", &commitment_info(old.space, 7).unwrap());
    v.bytes(case, "wrap_info", &info);
    v.bytes(case, "new_epoch_one_key", new.as_bytes());
    v.bytes(case, "bridge_key", key.as_slice());
    v.bytes(case, "aad", &aad);
    v.bytes(case, "author_input", &input);
    v.bytes(case, "public_key", identity.signer.public());
    v.bytes(
        case,
        "opened_key",
        &c.aead_decrypt(alg, key.as_slice(), &ct, &nonce, &aad)
            .unwrap(),
    );
    v.sealed(case, &good);
    let flip = |offset: usize| {
        let mut b = good.clone();
        b[offset] ^= 1;
        b
    };
    let author_start = aad.len() + 12 + 1 + ct.len();
    for (name, bytes, error) in [
        ("deny", good.clone(), "MigrationNotPermitted"),
        ("successor_id", flip(0), "HistoryWrapInvalid"),
        ("successor_epoch", good.clone(), "HistoryWrapInvalid"),
        ("lineage", flip(32 + 44), "HistoryWrapInvalid"),
        ("ciphertext_length", flip(aad.len() + 12), "Codec"),
        ("unknown_author", flip(author_start), "AuthorUnknown"),
        (
            "old_permission",
            good.clone(),
            "PermissionDenied(MissingCapability)",
        ),
        ("old_membership", good.clone(), "AuthorUnknown"),
        ("new_membership", good.clone(), "AuthorUnknown"),
        ("signature", flip(good.len() - 1), "AuthorSignatureInvalid"),
        (
            "aead",
            seal(old.as_bytes(), &[99; 16], p.draw()).0,
            "HistoryWrapInvalid",
        ),
        (
            "old_key_commitment",
            seal(&[77; 32], key.as_slice(), p.draw()).0,
            "HistoryWrapInvalid",
        ),
    ] {
        let name = format!("bridge_reject_{name}");
        v.sealed(&name, &bytes);
        v.text(&name, "error", error);
    }
}
