use super::*;
use gotthard_core::chunked::{open_object, seal_object, ChunkRecord, DESCRIPTOR_WIRE_LEN};

#[test]
fn signed_chunked_item_kat() {
    let p = SeededProvider::new("chunked_item");
    let fields = Vectors::read("chunked_item", true);
    let answer = |field: &str| unhex(&fields[&("authorship".into(), field.into())]);
    let author: gotthard_core::authorship::AuthorSig = decode_exact(&answer("author_sig")).unwrap();
    let input = answer("author_sig_input");
    p.crypto()
        .verify_signature(
            GOTTHARD_SUITE.signature_algorithm(),
            &input,
            &unhex(kat_support::identity::DEVICE_PUBLIC),
            &author.sig,
        )
        .unwrap();
    assert_eq!(
        p.crypto()
            .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
            .unwrap(),
        answer("object_hash")
    );
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed signed chunk vector"]
fn generate_signed_chunked_item() {
    Vectors::write("chunked_item", cases);
}

pub fn cases(v: &mut Vectors) {
    let p = SeededProvider::new("chunked_item");
    let space = SpaceId([0x10; 32]);
    let item = ItemId([0xaa; 16]);
    let history = HistoryKey::from_bytes(space, 7, [0x42; 32]);
    let kind = ContentType::File;
    let version = 1;
    let pt = b"chunked item fixture";
    let mut encoded = Vec::new();
    let identity = Identity::new();
    let author = gotthard_core::authorship::AuthorRef {
        account: AccountId([1; 32]),
        device: DeviceId([2; 16]),
        roster_version: 0,
    };
    let mut dir = RosterView::genesis(
        identity.roster(&p, author.account, author.device),
        p.crypto(),
    )
    .unwrap();
    let mut dir = gotthard_core::authorship::SpaceAuthorDirectory {
        rosters: &mut dir,
        membership: &[gotthard_core::authorship::SpaceMembershipInterval {
            space,
            account: author.account,
            first_epoch: history.epoch,
            last_epoch: history.epoch,
        }],
    };
    let sealed = seal_object(
        &history,
        item,
        version,
        kind,
        pt.len() as u64,
        &pt[..],
        &mut encoded,
        &identity.signer,
        author,
        &p,
    )
    .unwrap();
    let desc = sealed.commitment.descriptor;
    {
        let case = "authorship";
        v.bytes(case, "commitment", &wire(&sealed.commitment));
        v.bytes(case, "leaf_page", sealed.leaves.pages().next().unwrap());
        v.bytes(case, "root", &sealed.commitment.root);
        v.bytes(case, "author_sig", &wire(&sealed.author));
        v.bytes(case, "object_hash", &sealed.object_hash);
        let proof = sealed.leaves.proof(0, p.crypto()).unwrap();
        v.bytes(case, "proof", &wire(&proof));
        v.bytes(
            case,
            "author_sig_input",
            &gotthard_core::authorship::encode_author_sig_input(
                gotthard_core::authorship::SignedKind::ChunkedObject,
                &wire(&sealed.commitment),
                sealed.commitment.root,
                author,
            )
            .unwrap(),
        );
    }
    let case = "single_final_chunk";
    v.text(case, "expect", "ok");
    v.bytes(case, "plaintext", pt);
    v.bytes(case, "history_key", history.as_bytes());
    let header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space,
        epoch: history.epoch,
        item,
        item_version: version,
        content_type: kind,
    };
    let root_info = info(labels::ITEM_CHUNK, &wire(&header));
    let object_key_info = |id: &[u8; 32]| {
        info(
            labels::ITEM_CHUNK_KEY,
            &[&PROTOCOL_VERSION.to_be_bytes()[..], id].concat(),
        )
    };
    let key_info = object_key_info(&desc.header.object_id.0);
    let hash = GOTTHARD_SUITE.hash_algorithm();
    let root = p
        .crypto()
        .hkdf_expand(hash, history.as_bytes(), &root_info, 32)
        .unwrap();
    let key = p
        .crypto()
        .hkdf_expand(hash, root.as_slice(), &key_info, 16)
        .unwrap();
    v.bytes(case, "root_info", &root_info);
    v.bytes(case, "chunk_root", root.as_slice());
    v.bytes(case, "key_info", &key_info);
    v.bytes(case, "chunk_key", key.as_slice());
    // Publish the same three answers as the independent spec/06 core KAT.
    let separation = "key_separation";
    let single_info = info(labels::ITEM, &wire(&header));
    let single_key = p
        .crypto()
        .hkdf_expand(hash, history.as_bytes(), &single_info, 16)
        .unwrap();
    let object_id = [1; 32];
    let fixed_info = object_key_info(&object_id);
    let fixed_key = p
        .crypto()
        .hkdf_expand(hash, root.as_slice(), &fixed_info, 16)
        .unwrap();
    v.text(separation, "expect", "ok");
    v.bytes(separation, "history_key", history.as_bytes());
    v.bytes(separation, "single_info", &single_info);
    v.bytes(separation, "single_key", single_key.as_slice());
    v.bytes(separation, "root_info", &root_info);
    v.bytes(separation, "chunk_root", root.as_slice());
    v.bytes(separation, "object_id", &object_id);
    v.bytes(separation, "key_info", &fixed_info);
    v.bytes(separation, "chunk_key", fixed_key.as_slice());
    assert_ne!(single_key.as_slice(), &root.as_slice()[..16]);
    assert_ne!(single_key.as_slice(), fixed_key.as_slice());
    assert_ne!(&root.as_slice()[..16], fixed_key.as_slice());
    let aad = wire(&desc.header);
    let nonce = [&desc.prefix[..], &[0, 0, 0, 0, 1]].concat();
    v.bytes(case, "aad", &aad);
    v.bytes(case, "nonce", &nonce);
    let mut frozen = v.sealed(case, &encoded);
    let record: ChunkRecord = decode_exact(&frozen[DESCRIPTOR_WIRE_LEN as usize..]).unwrap();
    let mut padded = [0; 256];
    padded[..pt.len()].copy_from_slice(pt);
    padded[pt.len()] = 0x80;
    assert_eq!(
        p.crypto()
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                key.as_slice(),
                &record.ct,
                &nonce,
                &aad
            )
            .unwrap(),
        padded
    );
    let mut chain = HistoryChain::new();
    chain.insert(history);
    let trusted = desc.trusted_ref(kind);
    let mut opened = Vec::new();
    open_object(
        &trusted,
        &frozen[..],
        &mut opened,
        &sealed.leaves,
        &sealed.author,
        &mut dir.unmigrated_fixture(),
        gotthard_testkit::sample(1700000000),
        &mut gotthard_core::VecSink::default(),
        &chain,
        p.crypto(),
    )
    .unwrap();
    assert_eq!(opened, pt);
    *frozen.last_mut().unwrap() ^= 1;
    let bad = v.sealed("tag_bit", &frozen);
    v.error(
        "tag_bit",
        open_object(
            &trusted,
            &bad[..],
            &mut Vec::new(),
            &sealed.leaves,
            &sealed.author,
            &mut dir.unmigrated_fixture(),
            gotthard_testkit::sample(1700000000),
            &mut gotthard_core::VecSink::default(),
            &chain,
            p.crypto(),
        ),
        CoreError::ItemOpenFailed,
    );
}
