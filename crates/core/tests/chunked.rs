use gotthard_core::{
    chunked::{
        chunk_offset, open_chunk, open_chunk_at, open_object, seal_object, ChunkDescriptor,
        ChunkHeader, ChunkRecord, ObjectId, TrustedItemRef, DESCRIPTOR_WIRE_LEN, MAX_CHUNKS,
        NON_FINAL_RECORD_WIRE_LEN,
    },
    decode_exact,
    history::{HistoryChain, HistoryKey},
    item::{open_item, seal_item, ContentType, ItemHeader, SealedItem},
    space::SpaceRule,
    CoreError, ItemId, SpaceId, CHUNK_BYTES, GOTTHARD_SUITE, MAX_ITEM_BYTES, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, Attack, MaliciousServer, TestClient};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use std::io::Cursor;
use tls_codec::{Deserialize, Serialize};

fn setup_chain(p: &Provider) -> (SpaceId, HistoryKey, HistoryChain) {
    let space = SpaceId::random(p.rand()).unwrap();
    let key = HistoryKey::from_bytes(space, 3, [0x5A; 32]);
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    (space, key, chain)
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}

/// Split a concatenated wire object into its descriptor and raw TLS-encoded record slices.
fn split_wire_object(wire: &[u8]) -> (ChunkDescriptor, Vec<Vec<u8>>) {
    let desc_len = DESCRIPTOR_WIRE_LEN as usize;
    let desc: ChunkDescriptor = decode_exact(&wire[..desc_len]).unwrap();
    let mut rest = &wire[desc_len..];
    let mut records = Vec::new();
    for _ in 0..desc.header.total_chunks {
        let before = rest.len();
        let ct = Vec::<u8>::tls_deserialize(&mut rest).unwrap();
        let consumed = before - rest.len();
        let raw_record = &wire[wire.len() - before..wire.len() - before + consumed];
        assert_eq!(
            ChunkRecord { ct }.tls_serialize_detached().unwrap(),
            raw_record
        );
        records.push(raw_record.to_vec());
    }
    assert!(rest.is_empty());
    (desc, records)
}

fn reassemble(desc: &ChunkDescriptor, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = desc.tls_serialize_detached().unwrap();
    for r in records {
        out.extend_from_slice(r);
    }
    out
}

#[test]
fn roundtrip_zero_one_exact_plus_one_and_three_mib() {
    let p = Provider::new().unwrap();
    let (space, key, chain) = setup_chain(&p);

    let cases: &[(usize, u32)] = &[
        (0, 1),
        (17, 1),
        (CHUNK_BYTES - 1, 1),
        (CHUNK_BYTES, 1),
        (CHUNK_BYTES + 1, 2),
        (3 * 1024 * 1024 + 123, 49), // ~3 MiB (48 full + 1 tail)
    ];

    for &(len, expected_chunks) in cases {
        let item = ItemId::random(p.rand()).unwrap();
        let pt = pattern_bytes(len, (len & 0xff) as u8);
        let mut wire = Vec::new();
        let desc = seal_object(
            &key,
            item,
            1,
            ContentType::File,
            len as u64,
            &pt[..],
            &mut wire,
            &p,
        )
        .unwrap();

        assert_eq!(desc.header.version_tag, PROTOCOL_VERSION);
        assert_eq!(desc.header.suite, u16::from(GOTTHARD_SUITE));
        assert_eq!(desc.header.space, space);
        assert_eq!(desc.header.epoch, key.epoch);
        assert_eq!(desc.header.item, item);
        assert_eq!(desc.header.item_version, 1);
        assert_eq!(desc.header.total_chunks, expected_chunks);

        let trusted = desc.trusted_ref(ContentType::File);
        let mut opened = Vec::new();
        let opened_desc =
            open_object(&trusted, &wire[..], &mut opened, &chain, p.crypto()).unwrap();
        assert_eq!(opened_desc, desc);
        assert_eq!(opened, pt);

        // Verify exact 64 KiB pads to 131,072 + 16 = 131,088 within the same final record.
        if len == CHUNK_BYTES {
            let (_, recs) = split_wire_object(&wire);
            assert_eq!(recs.len(), 1);
            let mut slice = &recs[0][..];
            let ct = Vec::<u8>::tls_deserialize(&mut slice).unwrap();
            assert_eq!(ct.len(), 131_072 + 16);
        }
    }
}

#[test]
fn truncation_dropping_last_chunk_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 100, 0x11);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, records) = split_wire_object(&wire);
    assert_eq!(records.len(), 3);

    // Drop the last chunk without changing descriptor.
    let truncated = reassemble(&desc, &records[..2]);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted, &truncated[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Drop the last chunk AND lower descriptor.total_chunks to 2.
    let mut forged_desc = desc;
    forged_desc.header.total_chunks = 2;
    let truncated_rewritten = reassemble(&forged_desc, &records[..2]);
    out.clear();
    assert_eq!(
        open_object(
            &trusted,
            &truncated_rewritten[..],
            &mut out,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn extension_adding_chunk_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 10, 0x22);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, records) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Append an extra record without changing descriptor (trailing record).
    let mut extended = wire.clone();
    extended.extend_from_slice(&records[1]);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted, &extended[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Append an extra byte.
    let mut extra_byte = wire.clone();
    extra_byte.push(0x00);
    out.clear();
    assert_eq!(
        open_object(&trusted, &extra_byte[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Increment descriptor.total_chunks and append an extra record.
    let mut forged_desc = desc;
    forged_desc.header.total_chunks = 3;
    let mut extended_recs = records.clone();
    extended_recs.push(records[1].clone());
    let extended_rewritten = reassemble(&forged_desc, &extended_recs);
    out.clear();
    assert_eq!(
        open_object(
            &trusted,
            &extended_rewritten[..],
            &mut out,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn reorder_swapping_two_chunks_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 50, 0x33);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, mut records) = split_wire_object(&wire);
    records.swap(0, 1);

    let reordered = reassemble(&desc, &records);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted, &reordered[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn duplicate_chunk_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 50, 0x44);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, mut records) = split_wire_object(&wire);
    records[1] = records[0].clone();

    let duplicated = reassemble(&desc, &records);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted, &duplicated[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn cross_object_splice_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt_a = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x51);
    let pt_b = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x52);

    let mut wire_a = Vec::new();
    let desc_a = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt_a.len() as u64,
        &pt_a[..],
        &mut wire_a,
        &p,
    )
    .unwrap();
    let mut wire_b = Vec::new();
    let desc_b = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt_b.len() as u64,
        &pt_b[..],
        &mut wire_b,
        &p,
    )
    .unwrap();
    assert_ne!(desc_a.header.object_id, desc_b.header.object_id);

    let (_, mut recs_a) = split_wire_object(&wire_a);
    let (_, recs_b) = split_wire_object(&wire_b);
    recs_a[1] = recs_b[1].clone();

    let spliced = reassemble(&desc_a, &recs_a);
    let trusted_a = desc_a.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted_a, &spliced[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_chunk(&desc_a, &trusted_a, 1, &recs_b[1], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn cross_version_splice_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x61);

    let mut wire_v1 = Vec::new();
    let desc_v1 = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire_v1,
        &p,
    )
    .unwrap();
    let mut wire_v2 = Vec::new();
    let desc_v2 = seal_object(
        &key,
        item,
        2,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire_v2,
        &p,
    )
    .unwrap();

    let (_, mut recs_v1) = split_wire_object(&wire_v1);
    let (_, recs_v2) = split_wire_object(&wire_v2);
    recs_v1[0] = recs_v2[0].clone();

    let spliced = reassemble(&desc_v1, &recs_v1);
    let trusted_v1 = desc_v1.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(&trusted_v1, &spliced[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Also try presenting all of v2's bytes with a v1 trusted ref.
    out.clear();
    assert_eq!(
        open_object(&trusted_v1, &wire_v2[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    let _ = desc_v2;
}

#[test]
fn last_flag_forgery_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    // 2 chunks where chunk 0 is non-final (65,536 B) and chunk 1 is final (65,535 B -> 65,536 B padded).
    let pt = pattern_bytes(CHUNK_BYTES + (CHUNK_BYTES - 1), 0x71);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Try presenting non-final chunk 0 as the final chunk of a 1-chunk object (forging last=1).
    let mut desc_one = desc;
    desc_one.header.total_chunks = 1;
    assert_eq!(
        open_chunk(&desc_one, &trusted, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Try presenting final chunk 1 (which happens to have 65,552 B ct) as non-final chunk 1 of a 3-chunk object.
    let mut desc_three = desc;
    desc_three.header.total_chunks = 3;
    assert_eq!(
        open_chunk(&desc_three, &trusted, 1, &recs[1], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn wrong_count_in_descriptor_fails() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 100, 0x81);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Claim 4 chunks instead of 3 on a range read of chunk 0 (tests AAD total_chunks binding!).
    let mut wrong_desc = desc;
    wrong_desc.header.total_chunks = 4;
    assert_eq!(
        open_chunk(&wrong_desc, &trusted, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Claim 0 chunks -> rejected before key lookup.
    let mut zero_desc = desc;
    zero_desc.header.total_chunks = 0;
    let empty_chain = HistoryChain::new();
    assert_eq!(
        open_chunk(&zero_desc, &trusted, 0, &recs[0], &empty_chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn random_access_middle_final_and_out_of_range() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 3 + 777, 0x91);
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    assert_eq!(desc.header.total_chunks, 4);

    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Middle chunk (index 1 and 2) via open_chunk and open_chunk_at.
    let c1 = open_chunk(&desc, &trusted, 1, &recs[1], &chain, p.crypto()).unwrap();
    assert_eq!(c1.as_slice(), &pt[CHUNK_BYTES..2 * CHUNK_BYTES]);
    let c2 = open_chunk_at(&trusted, 2, Cursor::new(&wire), &chain, p.crypto()).unwrap();
    assert_eq!(c2.as_slice(), &pt[2 * CHUNK_BYTES..3 * CHUNK_BYTES]);

    // Final chunk (index 3) via open_chunk and open_chunk_at.
    let c3 = open_chunk(&desc, &trusted, 3, &recs[3], &chain, p.crypto()).unwrap();
    assert_eq!(c3.as_slice(), &pt[3 * CHUNK_BYTES..]);
    let c3_seek = open_chunk_at(&trusted, 3, Cursor::new(&wire), &chain, p.crypto()).unwrap();
    assert_eq!(c3_seek.as_slice(), &pt[3 * CHUNK_BYTES..]);

    // Out-of-range index fails.
    assert_eq!(
        open_chunk(&desc, &trusted, 4, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_chunk_at(&trusted, 4, Cursor::new(&wire), &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn oversize_declared_count_fails_before_allocation() {
    let p = Provider::new().unwrap();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let object_id = ObjectId::random(p.rand()).unwrap();

    // Oversize total_len on seal_object (> 4 GiB) fails before reading/allocating.
    let mut out = Vec::new();
    assert!(matches!(
        seal_object(
            &key,
            item,
            1,
            ContentType::File,
            MAX_ITEM_BYTES + 1,
            std::io::empty(),
            &mut out,
            &p,
        ),
        Err(CoreError::LimitExceeded { .. })
    ));

    // Oversize total_chunks in descriptor fails with LimitExceeded before key lookup or allocation.
    let empty_chain = HistoryChain::new();
    let trusted = TrustedItemRef {
        space,
        epoch: key.epoch,
        item,
        item_version: 1,
        content_type: ContentType::File,
        object_id,
    };
    for bad_count in [MAX_CHUNKS + 1, u32::MAX] {
        let desc = ChunkDescriptor {
            header: ChunkHeader {
                version_tag: PROTOCOL_VERSION,
                suite: u16::from(GOTTHARD_SUITE),
                space,
                epoch: key.epoch,
                item,
                item_version: 1,
                object_id,
                total_chunks: bad_count,
            },
            prefix: [0u8; 7],
        };
        let wire = desc.tls_serialize_detached().unwrap();
        let mut pt_out = Vec::new();
        assert!(matches!(
            open_object(&trusted, &wire[..], &mut pt_out, &empty_chain, p.crypto()),
            Err(CoreError::LimitExceeded { .. })
        ));
        assert!(matches!(
            open_chunk(&desc, &trusted, 0, &[], &empty_chain, p.crypto()),
            Err(CoreError::LimitExceeded { .. })
        ));
    }

    // Oversize declared TLS vector length in a chunk record fails before allocating.
    let valid_desc = ChunkDescriptor {
        header: ChunkHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: key.epoch,
            item,
            item_version: 1,
            object_id,
            total_chunks: 1,
        },
        prefix: [0u8; 7],
    };
    let mut forged_stream = valid_desc.tls_serialize_detached().unwrap();
    forged_stream.extend_from_slice(&[0xbf, 0xff, 0xff, 0xff]); // ~1 GiB MLS varint
    let mut pt_out = Vec::new();
    assert!(matches!(
        open_object(
            &trusted,
            &forged_stream[..],
            &mut pt_out,
            &chain,
            p.crypto()
        ),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn single_shot_revision_refused_as_chunked() {
    let p = Provider::new().unwrap();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"single shot secret payload";

    let sealed = seal_item(&key, item, 7, ContentType::File, pt, &p).unwrap();
    let single_wire = sealed.tls_serialize_detached().unwrap();
    let object_id = ObjectId::random(p.rand()).unwrap();
    let trusted = TrustedItemRef {
        space,
        epoch: key.epoch,
        item,
        item_version: 7,
        content_type: ContentType::File,
        object_id,
    };

    // 1. Presenting raw single-shot wire bytes directly to open_object fails.
    let mut out = Vec::new();
    assert!(open_object(&trusted, &single_wire[..], &mut out, &chain, p.crypto()).is_err());

    // 2. Even if an attacker wraps the single-shot ciphertext into a valid ChunkDescriptor + ChunkRecord
    //    for the exact same (space, epoch, item, version, content_type), key separation & AAD refuse it.
    let mut prefix = [0u8; 7];
    prefix.copy_from_slice(&sealed.nonce[..7]);
    let forged_desc = ChunkDescriptor {
        header: ChunkHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: key.epoch,
            item,
            item_version: 7,
            object_id,
            total_chunks: 1,
        },
        prefix,
    };
    let rec = ChunkRecord { ct: sealed.ct }
        .tls_serialize_detached()
        .unwrap();
    let forged_wire = reassemble(&forged_desc, std::slice::from_ref(&rec));
    out.clear();
    assert_eq!(
        open_object(&trusted, &forged_wire[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_chunk(&forged_desc, &trusted, 0, &rec, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn chunked_revision_refused_as_single_shot() {
    let p = Provider::new().unwrap();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"chunked secret payload";

    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        7,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();

    // 1. Presenting raw chunked wire bytes directly to single-shot decode/open fails.
    if let Ok(decoded) = decode_exact::<SealedItem>(&wire) {
        assert_eq!(
            open_item(&decoded, space, item, &chain, p.crypto()).unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }

    // 2. Repacking chunk 0's ciphertext and exact nonce into a SealedItem for the same revision fails.
    let (_, recs) = split_wire_object(&wire);
    let mut slice = &recs[0][..];
    let ct = Vec::<u8>::tls_deserialize(&mut slice).unwrap();
    let mut nonce = [0u8; 12];
    nonce[..7].copy_from_slice(&desc.prefix);
    nonce[7..11].copy_from_slice(&0u32.to_be_bytes());
    nonce[11] = 1;
    let forged_single = SealedItem {
        header: ItemHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: key.epoch,
            item,
            item_version: 7,
            content_type: ContentType::File,
        },
        nonce,
        ct,
    };
    assert_eq!(
        open_item(&forged_single, space, item, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn descriptor_checked_against_trusted_ref_before_key_lookup() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"hello";
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        4,
        ContentType::Mail,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::Mail);
    let empty_chain = HistoryChain::new();

    // Wrong version -> UnsupportedVersion even with empty chain.
    let mut bad_ver = desc;
    bad_ver.header.version_tag = 2;
    assert_eq!(
        open_chunk(&bad_ver, &trusted, 0, &recs[0], &empty_chain, p.crypto()).unwrap_err(),
        CoreError::UnsupportedVersion(2)
    );

    // Wrong suite -> UnsupportedSuite even with empty chain.
    let mut bad_suite = desc;
    bad_suite.header.suite = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    assert_eq!(
        open_chunk(&bad_suite, &trusted, 0, &recs[0], &empty_chain, p.crypto()).unwrap_err(),
        CoreError::UnsupportedSuite
    );

    // Wrong content type in trusted reference -> fails AEAD because chunk_root binds content_type.
    let wrong_ct = desc.trusted_ref(ContentType::File);
    assert_eq!(
        open_chunk(&desc, &wrong_ct, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Each trusted-ref field mismatch rejected.
    let mut wrong_space = trusted;
    wrong_space.space = SpaceId([0xff; 32]);
    assert_eq!(
        open_chunk(&desc, &wrong_space, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_epoch = trusted;
    wrong_epoch.epoch = 99;
    assert_eq!(
        open_chunk(&desc, &wrong_epoch, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_item = trusted;
    wrong_item.item = ItemId([0xee; 16]);
    assert_eq!(
        open_chunk(&desc, &wrong_item, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_ver = trusted;
    wrong_ver.item_version = 5;
    assert_eq!(
        open_chunk(&desc, &wrong_ver, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_obj = trusted;
    wrong_obj.object_id = ObjectId([0xdd; 32]);
    assert_eq!(
        open_chunk(&desc, &wrong_obj, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn seal_aborts_on_stream_length_mismatch() {
    let p = Provider::new().unwrap();
    let (_, key, _) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();

    // Stream shorter than declared.
    let mut out = Vec::new();
    assert_eq!(
        seal_object(
            &key,
            item,
            1,
            ContentType::File,
            100,
            &[0x11u8; 50][..],
            &mut out,
            &p,
        )
        .unwrap_err(),
        CoreError::Codec
    );

    // Stream longer than declared (including declared 0 with 1 byte).
    out.clear();
    assert_eq!(
        seal_object(
            &key,
            item,
            1,
            ContentType::File,
            0,
            &[0x22u8; 1][..],
            &mut out,
            &p,
        )
        .unwrap_err(),
        CoreError::Codec
    );

    out.clear();
    assert_eq!(
        seal_object(
            &key,
            item,
            1,
            ContentType::File,
            50,
            &[0x33u8; 51][..],
            &mut out,
            &p,
        )
        .unwrap_err(),
        CoreError::Codec
    );
}

#[test]
fn chunk_offset_checked_wide_arithmetic() {
    assert_eq!(chunk_offset(0, 1).unwrap(), DESCRIPTOR_WIRE_LEN);
    assert_eq!(
        chunk_offset(1, 2).unwrap(),
        DESCRIPTOR_WIRE_LEN + NON_FINAL_RECORD_WIRE_LEN
    );
    // Max valid chunk index (65,535) exceeds u32::MAX in bytes and must succeed with u64 arithmetic.
    let max_off = chunk_offset(MAX_CHUNKS - 1, MAX_CHUNKS).unwrap();
    assert_eq!(
        max_off,
        DESCRIPTOR_WIRE_LEN + u64::from(MAX_CHUNKS - 1) * NON_FINAL_RECORD_WIRE_LEN
    );
    assert!(max_off > u64::from(u32::MAX));

    // Out-of-range and over-limit counts fail.
    assert_eq!(chunk_offset(1, 1).unwrap_err(), CoreError::ItemOpenFailed);
    assert_eq!(chunk_offset(0, 0).unwrap_err(), CoreError::ItemOpenFailed);
    assert!(matches!(
        chunk_offset(0, MAX_CHUNKS + 1),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn chunk_record_bounded_decode_and_trailing_bytes_rejected() {
    // Forged ~1 GiB MLS vector length fails before allocating.
    assert!(matches!(
        decode_exact::<ChunkRecord>(&[0xbf, 0xff, 0xff, 0xff]),
        Err(CoreError::LimitExceeded { .. })
    ));

    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"trailing check";
    let mut wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        &p,
    )
    .unwrap();
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    let mut with_trailing = recs[0].clone();
    with_trailing.push(0x00);
    assert_eq!(
        open_chunk(&desc, &trusted, 0, &with_trailing, &chain, p.crypto()).unwrap_err(),
        CoreError::Codec
    );
}

fn reject_chunked_attack(attack: impl FnOnce(ItemId, ItemId) -> Attack) {
    let mut s = MaliciousServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let pt_a = pattern_bytes(CHUNK_BYTES + 42, 0xA1);
    let pt_b = pattern_bytes(CHUNK_BYTES + 42, 0xB2);
    let ref_a = a
        .post_chunked_item(&mut s, sp, ContentType::File, &pt_a)
        .unwrap();
    let ref_b = a
        .post_chunked_item(&mut s, sp, ContentType::File, &pt_b)
        .unwrap();

    s.attack(attack(ref_a.item, ref_b.item));
    assert_eq!(
        a.read_chunked_item(&mut s, &ref_a),
        Err(CoreError::ItemOpenFailed)
    );
    s.clear_attacks();
    assert_eq!(a.read_chunked_item(&mut s, &ref_a).unwrap(), pt_a);
}

#[test]
fn malicious_server_chunked_relabel_space_rejected() {
    reject_chunked_attack(|item, _| Attack::RelabelItem {
        item,
        to_space: SpaceId([7; 32]),
    });
}

#[test]
fn malicious_server_chunked_rewrite_epoch_rejected() {
    reject_chunked_attack(|item, _| Attack::RewriteItemEpoch { item, epoch: 5 });
}

#[test]
fn malicious_server_chunked_swap_item_rejected() {
    reject_chunked_attack(|item, other| Attack::SwapItem { item, with: other });
}
