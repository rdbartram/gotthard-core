use gotthard_core::{
    account::Account,
    authorship::{ciphertext_hash, sign_object, AuthorRef, SignedKind},
    chunked::{
        chunk_offset, open_chunk, open_chunk_at, open_object, seal_object, ChunkDescriptor,
        ChunkHeader, ChunkRecord, ItemFormat, ObjectId, TrustedItemRef, DESCRIPTOR_WIRE_LEN,
        MAX_CHUNKS, NON_FINAL_RECORD_WIRE_LEN,
    },
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{HistoryChain, HistoryKey},
    item::{open_item, open_item_with_ref, seal_item, ContentType, ItemHeader, SealedItem},
    labels,
    roster::RosterView,
    space::SpaceRule,
    AccountId, CoreError, DeviceId, ItemId, SpaceId, VecSink, CHUNK_BYTES, GOTTHARD_SUITE,
    MAX_ITEM_BYTES, PROTOCOL_VERSION,
};
use gotthard_testkit::{
    chunked_blob_key, sample, Attack, DeliveryServer, HonestServer, MaliciousServer, TestClient,
};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use tls_codec::{Deserialize, Serialize, TlsSerialize, TlsSize, VLByteSlice};

fn setup_author(p: &Provider) -> (Device, AuthorRef, RosterView) {
    let account_id = AccountId::random(p.rand()).unwrap();
    let device = Device::generate(p, account_id).unwrap();
    let (code, rec_pk) = generate_recovery_key(p).unwrap();
    let rec_seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
    let (mut account, _) =
        Account::create(p, &device, rec_pk, rec_seal_pk, None, sample(1_000)).unwrap();
    let roster = account.roster().clone();
    let author_ref = AuthorRef {
        account: device.account,
        device: device.id,
        roster_version: 0,
    };
    (device, author_ref, roster)
}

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

#[derive(TlsSerialize, TlsSize)]
struct SpecChunkRootInfo<'a> {
    label: VLByteSlice<'a>,
    header: ItemHeader,
}

#[derive(TlsSerialize, TlsSize)]
struct SpecChunkKeyInfo<'a> {
    label: VLByteSlice<'a>,
    version_tag: u16,
    object_id: ObjectId,
}

/// Independently derive `chunk_key` straight from spec/06 for isolated vector tests.
fn spec_derive_chunk_key(
    key: &HistoryKey,
    item: ItemId,
    item_version: u32,
    content_type: ContentType,
    object_id: ObjectId,
    crypto: &impl OpenMlsCrypto,
) -> [u8; 16] {
    let root_info = SpecChunkRootInfo {
        label: VLByteSlice(labels::ITEM_CHUNK.as_bytes()),
        header: ItemHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space: key.space,
            epoch: key.epoch,
            item,
            item_version,
            content_type,
        },
    }
    .tls_serialize_detached()
    .unwrap();
    let chunk_root = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            key.as_bytes(),
            &root_info,
            32,
        )
        .unwrap();
    let key_info = SpecChunkKeyInfo {
        label: VLByteSlice(labels::ITEM_CHUNK_KEY.as_bytes()),
        version_tag: PROTOCOL_VERSION,
        object_id,
    }
    .tls_serialize_detached()
    .unwrap();
    let chunk_key = crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            chunk_root.as_slice(),
            &key_info,
            16,
        )
        .unwrap();
    let mut out = [0u8; 16];
    out.copy_from_slice(chunk_key.as_slice());
    out
}

fn spec_encrypt_record(
    chunk_key: &[u8; 16],
    nonce: &[u8; 12],
    header: &ChunkHeader,
    payload: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Vec<u8> {
    let aad = header.tls_serialize_detached().unwrap();
    let ct = crypto
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            chunk_key,
            payload,
            nonce,
            &aad,
        )
        .unwrap();
    ChunkRecord { ct }.tls_serialize_detached().unwrap()
}

fn pad_a4_64k(plaintext: &[u8]) -> Vec<u8> {
    assert!(plaintext.len() < CHUNK_BYTES);
    let mut padded = vec![0u8; CHUNK_BYTES];
    padded[..plaintext.len()].copy_from_slice(plaintext);
    padded[plaintext.len()] = 0x80;
    padded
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
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x61);

    // 1. Isolated revision-binding check: identical object_id, prefix, space, epoch, item,
    //    content_type, total_chunks, index, and last flag across revisions 1 and 2.
    let shared_object_id = ObjectId([0xAB; 32]);
    let shared_prefix = [0xCD; 7];
    let desc_v1 = ChunkDescriptor {
        header: ChunkHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: key.epoch,
            item,
            item_version: 1,
            object_id: shared_object_id,
            total_chunks: 2,
        },
        prefix: shared_prefix,
    };
    let mut desc_v2 = desc_v1;
    desc_v2.header.item_version = 2;
    let trusted_v1 = desc_v1.trusted_ref(ContentType::File);
    let trusted_v2 = desc_v2.trusted_ref(ContentType::File);

    let key_v1 = spec_derive_chunk_key(
        &key,
        item,
        1,
        ContentType::File,
        shared_object_id,
        p.crypto(),
    );
    let key_v2 = spec_derive_chunk_key(
        &key,
        item,
        2,
        ContentType::File,
        shared_object_id,
        p.crypto(),
    );
    assert_ne!(key_v1, key_v2);

    let mut nonce_0 = [0u8; 12];
    nonce_0[..7].copy_from_slice(&shared_prefix);
    nonce_0[7..11].copy_from_slice(&0u32.to_be_bytes());
    nonce_0[11] = 0;

    let chunk0_pt = &pt[..CHUNK_BYTES];
    // Positive control: v2 record opens cleanly under v2.
    let rec_v2 = spec_encrypt_record(&key_v2, &nonce_0, &desc_v2.header, chunk0_pt, p.crypto());
    assert_eq!(
        open_chunk(&desc_v2, &trusted_v2, 0, &rec_v2, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        chunk0_pt
    );

    // Splicing the v2 record (with identical object_id and prefix) into v1 fails.
    assert_eq!(
        open_chunk(&desc_v1, &trusted_v1, 0, &rec_v2, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Isolate revision binding in chunk_root key derivation alone (identical AAD, object_id, prefix).
    let rec_v2_key_v1_aad =
        spec_encrypt_record(&key_v2, &nonce_0, &desc_v1.header, chunk0_pt, p.crypto());
    assert_eq!(
        open_chunk(
            &desc_v1,
            &trusted_v1,
            0,
            &rec_v2_key_v1_aad,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Isolate revision binding in ChunkHeader AAD alone (identical key, object_id, prefix).
    let rec_v1_key_v2_aad =
        spec_encrypt_record(&key_v1, &nonce_0, &desc_v2.header, chunk0_pt, p.crypto());
    assert_eq!(
        open_chunk(
            &desc_v1,
            &trusted_v1,
            0,
            &rec_v1_key_v2_aad,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 2. End-to-end seal_object across two revisions also rejects full-object and chunk splices.
    let mut wire_v1 = Vec::new();
    let sealed_desc_v1 = seal_object(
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
    let _sealed_desc_v2 = seal_object(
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

    let spliced = reassemble(&sealed_desc_v1, &recs_v1);
    let sealed_trusted_v1 = sealed_desc_v1.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        open_object(
            &sealed_trusted_v1,
            &spliced[..],
            &mut out,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    out.clear();
    assert_eq!(
        open_object(
            &sealed_trusted_v1,
            &wire_v2[..],
            &mut out,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn last_flag_forgery_fails() {
    let p = Provider::new().unwrap();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();

    // Isolated last-flag vectors with total_chunks = 2 UNCHANGED in both cases so that key,
    // AAD (including total_chunks), prefix, index, and record length stay identical and only
    // nonce[11] (the last flag) differs.
    let object_id = ObjectId([0x77; 32]);
    let prefix = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let desc = ChunkDescriptor {
        header: ChunkHeader {
            version_tag: PROTOCOL_VERSION,
            suite: u16::from(GOTTHARD_SUITE),
            space,
            epoch: key.epoch,
            item,
            item_version: 1,
            object_id,
            total_chunks: 2,
        },
        prefix,
    };
    let trusted = desc.trusted_ref(ContentType::File);
    let chunk_key = spec_derive_chunk_key(&key, item, 1, ContentType::File, object_id, p.crypto());

    // Case 1: non-final chunk (index 0 of 2, total_chunks = 2 unchanged).
    let non_final_pt = pattern_bytes(CHUNK_BYTES, 0x71);
    let nonce_0_non_final = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0, 0, 0, 0, 0x00];
    let nonce_0_wrong_last = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0, 0, 0, 0, 0x01];

    let good_non_final = spec_encrypt_record(
        &chunk_key,
        &nonce_0_non_final,
        &desc.header,
        &non_final_pt,
        p.crypto(),
    );
    assert_eq!(
        open_chunk(&desc, &trusted, 0, &good_non_final, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        non_final_pt.as_slice()
    );
    let wrong_flag_non_final = spec_encrypt_record(
        &chunk_key,
        &nonce_0_wrong_last,
        &desc.header,
        &non_final_pt,
        p.crypto(),
    );
    assert_eq!(
        open_chunk(
            &desc,
            &trusted,
            0,
            &wrong_flag_non_final,
            &chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Case 2: final chunk (index 1 of 2, total_chunks = 2 unchanged).
    let final_pt = pattern_bytes(CHUNK_BYTES - 1, 0x72);
    let final_padded = pad_a4_64k(&final_pt);
    let nonce_1_final = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0, 0, 0, 1, 0x01];
    let nonce_1_wrong_last = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0, 0, 0, 1, 0x00];

    let good_final = spec_encrypt_record(
        &chunk_key,
        &nonce_1_final,
        &desc.header,
        &final_padded,
        p.crypto(),
    );
    assert_eq!(
        open_chunk(&desc, &trusted, 1, &good_final, &chain, p.crypto())
            .unwrap()
            .as_slice(),
        final_pt.as_slice()
    );
    let wrong_flag_final = spec_encrypt_record(
        &chunk_key,
        &nonce_1_wrong_last,
        &desc.header,
        &final_padded,
        p.crypto(),
    );
    assert_eq!(
        open_chunk(&desc, &trusted, 1, &wrong_flag_final, &chain, p.crypto()).unwrap_err(),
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

    // Out-of-range index fails at the early range guard BEFORE record parsing or seeking.
    // Without the early guard:
    //  - an oversize varint would return CoreError::LimitExceeded instead of ItemOpenFailed;
    //  - a record with trailing bytes would return CoreError::Codec instead of ItemOpenFailed;
    //  - open_chunk_at would seek to a non-zero record offset.
    let empty_chain = HistoryChain::new();
    assert_eq!(
        open_chunk(
            &desc,
            &trusted,
            4,
            &[0xbf, 0xff, 0xff, 0xff],
            &empty_chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    let mut rec_with_trailing = recs[0].clone();
    rec_with_trailing.push(0x00);
    assert_eq!(
        open_chunk(
            &desc,
            &trusted,
            4,
            &rec_with_trailing,
            &empty_chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    struct SpySeekReader<'a> {
        inner: Cursor<&'a [u8]>,
        non_zero_seeks: usize,
    }
    impl Read for SpySeekReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }
    impl Seek for SpySeekReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let new_pos = self.inner.seek(pos)?;
            if new_pos != 0 {
                self.non_zero_seeks += 1;
            }
            Ok(new_pos)
        }
    }

    let mut spy = SpySeekReader {
        inner: Cursor::new(&wire),
        non_zero_seeks: 0,
    };
    assert_eq!(
        open_chunk_at(&trusted, 4, &mut spy, &empty_chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(spy.non_zero_seeks, 0);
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
        format: ItemFormat::Chunked { object_id },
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

    let (dev, author_ref, _) = setup_author(&p);
    let sealed = seal_item(
        &key,
        item,
        7,
        ContentType::File,
        pt,
        dev.signer(),
        author_ref,
        &p,
    )
    .unwrap();
    let single_wire = sealed.tls_serialize_detached().unwrap();
    let object_id = ObjectId::random(p.rand()).unwrap();
    let trusted = TrustedItemRef {
        space,
        epoch: key.epoch,
        item,
        item_version: 7,
        content_type: ContentType::File,
        format: ItemFormat::Chunked { object_id },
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

    let (dev, author_ref, mut roster) = setup_author(&p);
    let mut sink = VecSink::default();

    // 1. Presenting raw chunked wire bytes directly to single-shot decode/open fails.
    if let Ok(decoded) = decode_exact::<SealedItem>(&wire) {
        assert!(open_item(
            &decoded,
            space,
            item,
            &chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .is_err());
    }

    // 2. Repacking chunk 0's ciphertext and exact nonce into a validly signed SealedItem for the same revision fails HKDF/AEAD.
    let (_, recs) = split_wire_object(&wire);
    let mut slice = &recs[0][..];
    let ct = Vec::<u8>::tls_deserialize(&mut slice).unwrap();
    let mut nonce = [0u8; 12];
    nonce[..7].copy_from_slice(&desc.prefix);
    nonce[7..11].copy_from_slice(&0u32.to_be_bytes());
    nonce[11] = 1;
    let header = ItemHeader {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        space,
        epoch: key.epoch,
        item,
        item_version: 7,
        content_type: ContentType::File,
    };
    let aad = header.tls_serialize_detached().unwrap();
    let ct_hash = ciphertext_hash(&nonce, &ct, p.crypto()).unwrap();
    let (author, _) = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        dev.signer(),
        author_ref,
        p.crypto(),
    )
    .unwrap();
    let forged_single = SealedItem {
        header,
        nonce,
        ct,
        author,
    };
    assert_eq!(
        open_item(
            &forged_single,
            space,
            item,
            &chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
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
    wrong_obj.format = ItemFormat::Chunked {
        object_id: ObjectId([0xdd; 32]),
    };
    assert_eq!(
        open_chunk(&desc, &wrong_obj, 0, &recs[0], &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_format = trusted;
    wrong_format.format = ItemFormat::SingleShot;
    assert_eq!(
        open_chunk(&desc, &wrong_format, 0, &recs[0], &empty_chain, p.crypto()).unwrap_err(),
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
    // Forged ~1 GiB MLS vector length and > 131,088 fail with LimitExceeded before allocating.
    assert!(matches!(
        decode_exact::<ChunkRecord>(&[0xbf, 0xff, 0xff, 0xff]),
        Err(CoreError::LimitExceeded { .. })
    ));
    let mut over_max_len = Vec::new();
    tls_codec::vlen::write_length(&mut over_max_len, 131_088 + 1).unwrap();
    assert!(matches!(
        decode_exact::<ChunkRecord>(&over_max_len),
        Err(CoreError::LimitExceeded { .. })
    ));

    // Impossible record lengths within 0..=131,088 fail membership check BEFORE allocating,
    // even when only the length prefix is present (no body bytes).
    for impossible_len in [
        0usize, 1, 16, 256, 271, 273, 1_039, 1_041, 4_111, 16_399, 65_551, 65_553, 131_087,
    ] {
        let mut prefix_only = Vec::new();
        tls_codec::vlen::write_length(&mut prefix_only, impossible_len).unwrap();
        assert_eq!(
            decode_exact::<ChunkRecord>(&prefix_only).unwrap_err(),
            CoreError::Codec,
            "impossible length {impossible_len} must be rejected"
        );
    }

    // Every legal record length (final buckets + 16 B tag, which includes non-final 65,552)
    // decodes cleanly when body bytes are present.
    for valid_len in [272usize, 1_040, 4_112, 16_400, 65_552, 131_088] {
        let rec = ChunkRecord {
            ct: vec![0x55; valid_len],
        };
        let encoded = rec.tls_serialize_detached().unwrap();
        assert_eq!(decode_exact::<ChunkRecord>(&encoded).unwrap(), rec);
    }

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

#[test]
fn conflicting_format_trusted_ref_rejected_in_both_orders() {
    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let empty_chain = HistoryChain::new();
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"same revision sealed in both formats";

    // Suppose a faulty publisher seals the same revision as both single-shot and chunked.
    let (dev, author_ref, mut roster) = setup_author(&p);
    let mut sink = VecSink::default();
    let sealed_single = seal_item(
        &key,
        item,
        3,
        ContentType::File,
        pt,
        dev.signer(),
        author_ref,
        &p,
    )
    .unwrap();
    let single_wire = sealed_single.tls_serialize_detached().unwrap();
    let single_ref = sealed_single.trusted_ref();
    assert_eq!(single_ref.format, ItemFormat::SingleShot);

    let mut chunked_wire = Vec::new();
    let desc = seal_object(
        &key,
        item,
        3,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut chunked_wire,
        &p,
    )
    .unwrap();
    let (_, recs) = split_wire_object(&chunked_wire);
    let chunked_ref = desc.trusted_ref(ContentType::File);
    assert_eq!(
        chunked_ref.format,
        ItemFormat::Chunked {
            object_id: desc.header.object_id
        }
    );

    // Order 1: trusted reference says Chunked, storage serves single-shot bytes.
    let mut out = Vec::new();
    assert!(open_object(&chunked_ref, &single_wire[..], &mut out, &chain, p.crypto()).is_err());
    assert_eq!(
        open_item_with_ref(
            &sealed_single,
            &chunked_ref,
            &chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_item_with_ref(
            &sealed_single,
            &chunked_ref,
            &empty_chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Order 2: trusted reference says SingleShot, storage serves chunked bytes.
    out.clear();
    assert_eq!(
        open_object(&single_ref, &chunked_wire[..], &mut out, &chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_object(
            &single_ref,
            &chunked_wire[..],
            &mut out,
            &empty_chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_chunk(&desc, &single_ref, 0, &recs[0], &empty_chain, p.crypto()).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        open_chunk_at(
            &single_ref,
            0,
            Cursor::new(&chunked_wire),
            &empty_chain,
            p.crypto()
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    if let Ok(decoded_as_single) = decode_exact::<SealedItem>(&chunked_wire) {
        assert!(open_item_with_ref(
            &decoded_as_single,
            &single_ref,
            &chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .is_err());
    }

    // Positive controls: matching trusted references open cleanly.
    assert_eq!(
        open_item_with_ref(
            &sealed_single,
            &single_ref,
            &chain,
            &mut roster,
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap()
        .as_slice(),
        pt
    );
    out.clear();
    open_object(
        &chunked_ref,
        &chunked_wire[..],
        &mut out,
        &chain,
        p.crypto(),
    )
    .unwrap();
    assert_eq!(out, pt);
}

#[test]
fn seal_object_writes_chunks_with_slice_write_all_not_byte_loop() {
    struct CountingWriter {
        buf: Vec<u8>,
        calls: usize,
        max_per_write: usize,
    }
    impl Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            let n = buf.len().min(self.max_per_write);
            self.buf.extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 123, 0x3A);

    let mut sink = CountingWriter {
        buf: Vec::new(),
        calls: 0,
        max_per_write: usize::MAX,
    };
    let desc = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut sink,
        &p,
    )
    .unwrap();

    // 1 write_all for descriptor + 2 writes per record (varint length + ciphertext slice) = 5.
    assert_eq!(sink.calls, 5);

    // Wire bytes are canonical and open cleanly.
    let mut opened = Vec::new();
    let trusted = desc.trusted_ref(ContentType::File);
    open_object(&trusted, &sink.buf[..], &mut opened, &chain, p.crypto()).unwrap();
    assert_eq!(opened, pt);

    // Verify standalone ChunkRecord::tls_serialize also uses slice write_all (<= 2 calls)
    // and matches VLByteSlice byte-for-byte.
    let rec = ChunkRecord {
        ct: vec![0xAA; CHUNK_BYTES + 16],
    };
    let mut rec_sink = CountingWriter {
        buf: Vec::new(),
        calls: 0,
        max_per_write: usize::MAX,
    };
    let written = rec.tls_serialize(&mut rec_sink).unwrap();
    assert_eq!(written, NON_FINAL_RECORD_WIRE_LEN as usize);
    assert_eq!(rec_sink.calls, 2);
    assert_eq!(
        rec_sink.buf,
        VLByteSlice(&rec.ct).tls_serialize_detached().unwrap()
    );

    // Partial-write sink confirms write_all completes the entire record cleanly.
    let mut partial_sink = CountingWriter {
        buf: Vec::new(),
        calls: 0,
        max_per_write: 4_096,
    };
    rec.tls_serialize(&mut partial_sink).unwrap();
    assert_eq!(partial_sink.buf, rec_sink.buf);
}

#[test]
fn interrupted_reads_on_length_prefix_and_body_succeed() {
    struct InterruptingReader<'a> {
        data: &'a [u8],
        pos: usize,
        interrupt_at: Vec<usize>,
        max_chunk: usize,
        interrupted_count: usize,
    }
    impl Read for InterruptingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(idx) = self.interrupt_at.iter().position(|&p| p == self.pos) {
                self.interrupt_at.remove(idx);
                self.interrupted_count += 1;
                return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let avail = (self.data.len() - self.pos)
                .min(buf.len())
                .min(self.max_chunk);
            buf[..avail].copy_from_slice(&self.data[self.pos..self.pos + avail]);
            self.pos += avail;
            Ok(avail)
        }
    }
    impl Seek for InterruptingReader<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let next = match pos {
                SeekFrom::Start(n) => n as usize,
                SeekFrom::Current(d) => (self.pos as i64 + d) as usize,
                SeekFrom::End(d) => (self.data.len() as i64 + d) as usize,
            };
            self.pos = next;
            Ok(self.pos as u64)
        }
    }

    let p = Provider::new().unwrap();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 100, 0x4C);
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
    let trusted = desc.trusted_ref(ContentType::File);
    let rec0_offset = DESCRIPTOR_WIRE_LEN as usize;
    let rec1_offset = (DESCRIPTOR_WIRE_LEN + NON_FINAL_RECORD_WIRE_LEN) as usize;

    // 1. Interrupt once on the first byte of record 0's 4-byte length prefix.
    let mut r1 = InterruptingReader {
        data: &wire,
        pos: 0,
        interrupt_at: vec![rec0_offset],
        max_chunk: usize::MAX,
        interrupted_count: 0,
    };
    let mut out = Vec::new();
    open_object(&trusted, &mut r1, &mut out, &chain, p.crypto()).unwrap();
    assert_eq!(out, pt);
    assert_eq!(r1.interrupted_count, 1);

    // 2. Partial 1-byte reads + interruption in the middle of the 4-byte length prefix
    //    AND on the first byte of record 1's 2-byte length prefix AND at EOF.
    let mut r2 = InterruptingReader {
        data: &wire,
        pos: 0,
        interrupt_at: vec![0, rec0_offset + 1, rec1_offset, wire.len()],
        max_chunk: 1,
        interrupted_count: 0,
    };
    out.clear();
    open_object(&trusted, &mut r2, &mut out, &chain, p.crypto()).unwrap();
    assert_eq!(out, pt);
    assert_eq!(r2.interrupted_count, 4);

    // 3. Random-access open_chunk_at interrupted on record 1's length prefix.
    let mut r3 = InterruptingReader {
        data: &wire,
        pos: 0,
        interrupt_at: vec![rec1_offset],
        max_chunk: 1,
        interrupted_count: 0,
    };
    let tail = open_chunk_at(&trusted, 1, &mut r3, &chain, p.crypto()).unwrap();
    assert_eq!(tail.as_slice(), &pt[CHUNK_BYTES..]);
    assert_eq!(r3.interrupted_count, 1);

    // 4. Standalone ChunkRecord::tls_deserialize interrupted on the first and second length bytes.
    let (_, recs) = split_wire_object(&wire);
    let mut r4 = InterruptingReader {
        data: &recs[0],
        pos: 0,
        interrupt_at: vec![0, 1],
        max_chunk: 1,
        interrupted_count: 0,
    };
    let decoded = ChunkRecord::tls_deserialize(&mut r4).unwrap();
    assert_eq!(decoded.ct.len(), CHUNK_BYTES + 16);
    assert_eq!(r4.interrupted_count, 2);
}

#[test]
fn testkit_read_chunked_item_validates_descriptor_before_fetching_wraps() {
    struct WrapCountingServer<S> {
        inner: S,
        wrap_list_calls: usize,
        wrap_get_calls: usize,
    }
    impl<S: DeliveryServer> DeliveryServer for WrapCountingServer<S> {
        fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64 {
            self.inner.post(group, msg)
        }
        fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)> {
            self.inner.fetch(group, since)
        }
        fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
            self.inner.put_blob(key, bytes)
        }
        fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>> {
            if key.starts_with(b"wrap/") {
                self.wrap_get_calls += 1;
            }
            self.inner.get_blob(key)
        }
        fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>> {
            if prefix.starts_with(b"wrap/") {
                self.wrap_list_calls += 1;
            }
            self.inner.list_blobs(prefix)
        }
        fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>) {
            self.inner.send_welcome(device, bytes)
        }
        fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>> {
            self.inner.take_welcomes(device)
        }
        fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) {
            self.inner.publish_roster(account, r)
        }
        fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>> {
            self.inner.rosters(account)
        }
        fn rosters_for(&mut self, account: AccountId, recipient: DeviceId) -> Vec<Vec<u8>> {
            self.inner.rosters_for(account, recipient)
        }
        fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>) {
            self.inner.publish_key_package(device, kp)
        }
        fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>> {
            self.inner.claim_key_package(device)
        }
        fn all_stored_bytes(&self) -> Vec<Vec<u8>> {
            self.inner.all_stored_bytes()
        }
    }

    let mut srv = WrapCountingServer {
        inner: HonestServer::default(),
        wrap_list_calls: 0,
        wrap_get_calls: 0,
    };
    let t0 = sample(1);
    let mut alice = TestClient::first_device(&mut srv, t0).0;
    let mut bob = TestClient::first_device(&mut srv, t0).0;

    // Alice creates a space (epoch 0, Allow history by default) and posts a chunked item at epoch 0.
    let sp = alice.create_space(&mut srv, SpaceRule::default());
    let pt = pattern_bytes(CHUNK_BYTES + 77, 0x5E);
    let ref_a = alice
        .post_chunked_item(&mut srv, sp, ContentType::File, &pt)
        .unwrap();
    assert_eq!(ref_a.epoch, 0);

    // Bob joins at epoch 1, so Bob lacks H(0) locally and must fetch wraps to open epoch-0 items.
    alice.add_person(&mut srv, sp, bob.device.account).unwrap();
    bob.sync(&mut srv, sample(2)).unwrap();
    assert!(bob.spaces[&sp].history().get(sp, 0).is_none());
    assert!(bob.spaces[&sp].epoch() > 0);

    // Corrupt the stored descriptor's object_id (keeping valid length/TLS framing).
    let blob_key = chunked_blob_key(sp, ref_a.item);
    let original = srv.get_blob(&blob_key).unwrap();
    let mut bad_desc: ChunkDescriptor =
        decode_exact(&original[..DESCRIPTOR_WIRE_LEN as usize]).unwrap();
    bad_desc.header.object_id = ObjectId([0xEE; 32]);
    let mut tampered = bad_desc.tls_serialize_detached().unwrap();
    tampered.extend_from_slice(&original[DESCRIPTOR_WIRE_LEN as usize..]);
    srv.put_blob(blob_key.clone(), tampered);

    srv.wrap_list_calls = 0;
    srv.wrap_get_calls = 0;
    assert_eq!(
        bob.read_chunked_item(&mut srv, &ref_a).unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(srv.wrap_list_calls, 0);
    assert_eq!(srv.wrap_get_calls, 0);
    assert!(bob.spaces[&sp].history().get(sp, 0).is_none());

    // Restore original object: Bob fetches wraps and reads the epoch-0 item cleanly.
    srv.put_blob(blob_key, original);
    let opened = bob.read_chunked_item(&mut srv, &ref_a).unwrap();
    assert_eq!(opened, pt);
    assert!(srv.wrap_list_calls > 0);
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
