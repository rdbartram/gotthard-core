use gotthard_core::{
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    chunked::{
        chunk_offset, open_chunk, open_chunk_at, open_object, seal_object, ChunkDescriptor,
        ChunkHeader, ChunkLeaves, ChunkObjectCommitment, ChunkRecord, ItemFormat, ObjectId,
        SealedChunks, TrustedItemRef, DESCRIPTOR_WIRE_LEN, MAX_CHUNKS, NON_FINAL_RECORD_WIRE_LEN,
    },
    decode_exact,
    history::{HistoryChain, HistoryKey},
    item::{open_item, open_item_with_ref, seal_item, ContentType, ItemHeader, SealedItem},
    labels,
    space::SpaceRule,
    AccountId, CoreError, DeviceId, ItemId, SpaceId, VecSink, CHUNK_BYTES, GOTTHARD_SUITE,
    MAX_ITEM_BYTES, PROTOCOL_VERSION,
};
use gotthard_testkit::{
    chunked_blob_key, sample, Attack, DeliveryServer, HonestServer, Login, MaliciousServer,
    PublishRefusal, TestClient,
};
use openmls::prelude::Ciphersuite;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use std::io::{self, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use tls_codec::{Deserialize, Serialize, TlsSerialize, TlsSize, VLByteSlice};

struct TestAuthor {
    client: TestClient,
    id: AuthorRef,
}

impl TestAuthor {
    fn new() -> Self {
        let client = TestClient::first_device(&mut HonestServer::default(), sample(1)).0;
        let id = AuthorRef {
            account: client.device.account,
            device: client.device.id,
            roster_version: 0,
        };
        Self { client, id }
    }

    fn membership(&self, expected: &TrustedItemRef) -> SpaceMembershipInterval {
        SpaceMembershipInterval {
            space: expected.space,
            account: self.id.account,
            first_epoch: expected.epoch,
            last_epoch: expected.epoch,
        }
    }

    // For the existing AEAD-specific tests, sign the deliberately constructed
    // ciphertext so that it passes authorship and reaches the AEAD check.
    fn sign_record(&self, desc: ChunkDescriptor, index: u32, bytes: &[u8]) -> SealedChunks {
        let crypto = self.client.p.crypto();
        let mut values = vec![[0u8; 32]; desc.header.total_chunks as usize];
        if !bytes.is_empty() {
            let nonce = [
                &desc.prefix[..],
                &index.to_be_bytes(),
                &[u8::from(index + 1 == desc.header.total_chunks)],
            ]
            .concat();
            let record: ChunkRecord = decode_exact(bytes).unwrap();
            values[index as usize] = ciphertext_hash(&nonce, &record.ct, crypto).unwrap();
        }
        let leaves =
            ChunkLeaves::from_pages(desc.header.total_chunks, [values.as_flattened()]).unwrap();
        let root = leaves.root(crypto).unwrap();
        let commitment = ChunkObjectCommitment {
            descriptor: desc,
            root,
        };
        let (author, object_hash) = sign_object(
            SignedKind::ChunkedObject,
            &commitment.tls_serialize_detached().unwrap(),
            root,
            self.client.device.signer(),
            self.id,
            crypto,
        )
        .unwrap();
        SealedChunks {
            commitment,
            leaves,
            author,
            object_hash,
        }
    }

    fn open_object(
        &mut self,
        signed: &SealedChunks,
        expected: &TrustedItemRef,
        input: impl Read,
        output: impl Write,
        chain: &HistoryChain,
    ) -> Result<ChunkDescriptor, CoreError> {
        let crypto = self.client.p.crypto();
        open_object(
            expected,
            input,
            output,
            &signed.leaves,
            &signed.author,
            &mut SpaceAuthorDirectory {
                membership: &[self.membership(expected)],
                rosters: self.client.account.roster(),
            }
            .unmigrated_fixture(),
            sample(1),
            &mut gotthard_core::VecSink::default(),
            chain,
            crypto,
        )
    }

    fn open_chunk(
        &mut self,
        signed: &SealedChunks,
        desc: &ChunkDescriptor,
        expected: &TrustedItemRef,
        index: u32,
        record: &[u8],
        chain: &HistoryChain,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
        let crypto = self.client.p.crypto();
        let proof = signed.leaves.proof(
            index.min(signed.commitment.descriptor.header.total_chunks - 1),
            crypto,
        )?;
        open_chunk(
            desc,
            expected,
            index,
            record,
            &proof,
            &signed.author,
            &mut SpaceAuthorDirectory {
                membership: &[self.membership(expected)],
                rosters: self.client.account.roster(),
            }
            .unmigrated_fixture(),
            sample(1),
            &mut gotthard_core::VecSink::default(),
            chain,
            crypto,
        )
    }

    fn open_at(
        &mut self,
        signed: &SealedChunks,
        expected: &TrustedItemRef,
        index: u32,
        input: impl Read + Seek,
        chain: &HistoryChain,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
        let crypto = self.client.p.crypto();
        let proof = signed.leaves.proof(
            index.min(signed.commitment.descriptor.header.total_chunks - 1),
            crypto,
        )?;
        open_chunk_at(
            expected,
            index,
            input,
            &proof,
            &signed.author,
            &mut SpaceAuthorDirectory {
                membership: &[self.membership(expected)],
                rosters: self.client.account.roster(),
            }
            .unmigrated_fixture(),
            sample(1),
            &mut gotthard_core::VecSink::default(),
            chain,
            crypto,
        )
    }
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
    let mut author = TestAuthor::new();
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
        let signed = seal_object(
            &key,
            item,
            1,
            ContentType::File,
            len as u64,
            &pt[..],
            &mut wire,
            author.client.device.signer(),
            author.id,
            &p,
        )
        .unwrap();
        let desc = signed.commitment.descriptor;

        assert_eq!(desc.header.version_tag, PROTOCOL_VERSION);
        assert_eq!(desc.header.suite, u16::from(GOTTHARD_SUITE));
        assert_eq!(desc.header.space, space);
        assert_eq!(desc.header.epoch, key.epoch);
        assert_eq!(desc.header.item, item);
        assert_eq!(desc.header.item_version, 1);
        assert_eq!(desc.header.total_chunks, expected_chunks);

        let trusted = desc.trusted_ref(ContentType::File);
        let mut opened = Vec::new();
        let opened_desc = author
            .open_object(&signed, &trusted, &wire[..], &mut opened, &chain)
            .unwrap();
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
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 100, 0x11);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, records) = split_wire_object(&wire);
    assert_eq!(records.len(), 3);

    // Drop the last chunk without changing descriptor.
    let truncated = reassemble(&desc, &records[..2]);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        author
            .open_object(&signed, &trusted, &truncated[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Drop the last chunk AND lower descriptor.total_chunks to 2.
    let mut forged_desc = desc;
    forged_desc.header.total_chunks = 2;
    let truncated_rewritten = reassemble(&forged_desc, &records[..2]);
    out.clear();
    assert_eq!(
        author
            .open_object(
                &signed,
                &trusted,
                &truncated_rewritten[..],
                &mut out,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn extension_adding_chunk_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 10, 0x22);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, records) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Append an extra record without changing descriptor (trailing record).
    let mut extended = wire.clone();
    extended.extend_from_slice(&records[1]);
    let mut out = Vec::new();
    assert_eq!(
        author
            .open_object(&signed, &trusted, &extended[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Append an extra byte.
    let mut extra_byte = wire.clone();
    extra_byte.push(0x00);
    out.clear();
    assert_eq!(
        author
            .open_object(&signed, &trusted, &extra_byte[..], &mut out, &chain,)
            .unwrap_err(),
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
        author
            .open_object(&signed, &trusted, &extended_rewritten[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn reorder_swapping_two_chunks_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 50, 0x33);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, mut records) = split_wire_object(&wire);
    records.swap(0, 1);

    let reordered = reassemble(&desc, &records);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        author
            .open_object(&signed, &trusted, &reordered[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn duplicate_chunk_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 50, 0x44);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, mut records) = split_wire_object(&wire);
    records[1] = records[0].clone();

    let duplicated = reassemble(&desc, &records);
    let trusted = desc.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        author
            .open_object(&signed, &trusted, &duplicated[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn cross_object_splice_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt_a = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x51);
    let pt_b = pattern_bytes(CHUNK_BYTES * 2 + 10, 0x52);

    let mut wire_a = Vec::new();
    let signed_a = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt_a.len() as u64,
        &pt_a[..],
        &mut wire_a,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc_a = signed_a.commitment.descriptor;
    let mut wire_b = Vec::new();
    let signed_b = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt_b.len() as u64,
        &pt_b[..],
        &mut wire_b,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc_b = signed_b.commitment.descriptor;
    assert_ne!(desc_a.header.object_id, desc_b.header.object_id);

    let (_, mut recs_a) = split_wire_object(&wire_a);
    let (_, recs_b) = split_wire_object(&wire_b);
    recs_a[1] = recs_b[1].clone();

    let spliced = reassemble(&desc_a, &recs_a);
    let trusted_a = desc_a.trusted_ref(ContentType::File);
    let mut out = Vec::new();
    assert_eq!(
        author
            .open_object(&signed_a, &trusted_a, &spliced[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        author
            .open_chunk(&signed_a, &desc_a, &trusted_a, 1, &recs_b[1], &chain,)
            .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
}

#[test]
fn cross_version_splice_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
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
        author
            .open_chunk(
                &author.sign_record(desc_v2, 0, &rec_v2,),
                &desc_v2,
                &trusted_v2,
                0,
                &rec_v2,
                &chain,
            )
            .unwrap()
            .as_slice(),
        chunk0_pt
    );

    // Splicing the v2 record (with identical object_id and prefix) into v1 fails.
    assert_eq!(
        author
            .open_chunk(
                &author.sign_record(desc_v1, 0, &rec_v2,),
                &desc_v1,
                &trusted_v1,
                0,
                &rec_v2,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Isolate revision binding in chunk_root key derivation alone (identical AAD, object_id, prefix).
    let rec_v2_key_v1_aad =
        spec_encrypt_record(&key_v2, &nonce_0, &desc_v1.header, chunk0_pt, p.crypto());
    assert_eq!(
        author
            .open_chunk(
                &author.sign_record(desc_v1, 0, &rec_v2_key_v1_aad,),
                &desc_v1,
                &trusted_v1,
                0,
                &rec_v2_key_v1_aad,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Isolate revision binding in ChunkHeader AAD alone (identical key, object_id, prefix).
    let rec_v1_key_v2_aad =
        spec_encrypt_record(&key_v1, &nonce_0, &desc_v2.header, chunk0_pt, p.crypto());
    assert_eq!(
        author
            .open_chunk(
                &author.sign_record(desc_v1, 0, &rec_v1_key_v2_aad,),
                &desc_v1,
                &trusted_v1,
                0,
                &rec_v1_key_v2_aad,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // 2. End-to-end seal_object across two revisions also rejects full-object and chunk splices.
    let mut wire_v1 = Vec::new();
    let signed_v1 = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire_v1,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let sealed_desc_v1 = signed_v1.commitment.descriptor;
    let mut wire_v2 = Vec::new();
    let _ = seal_object(
        &key,
        item,
        2,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire_v2,
        author.client.device.signer(),
        author.id,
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
        author
            .open_object(
                &signed_v1,
                &sealed_trusted_v1,
                &spliced[..],
                &mut out,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    out.clear();
    assert_eq!(
        author
            .open_object(
                &signed_v1,
                &sealed_trusted_v1,
                &wire_v2[..],
                &mut out,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn last_flag_forgery_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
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
        author
            .open_chunk(
                &author.sign_record(desc, 0, &good_non_final,),
                &desc,
                &trusted,
                0,
                &good_non_final,
                &chain,
            )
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
        author
            .open_chunk(
                &author.sign_record(desc, 0, &wrong_flag_non_final,),
                &desc,
                &trusted,
                0,
                &wrong_flag_non_final,
                &chain,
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
        author
            .open_chunk(
                &author.sign_record(desc, 1, &good_final,),
                &desc,
                &trusted,
                1,
                &good_final,
                &chain,
            )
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
        author
            .open_chunk(
                &author.sign_record(desc, 1, &wrong_flag_final,),
                &desc,
                &trusted,
                1,
                &wrong_flag_final,
                &chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn wrong_count_in_descriptor_fails() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 2 + 100, 0x81);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Claim 4 chunks instead of 3 on a range read of chunk 0 (tests AAD total_chunks binding!).
    let mut wrong_desc = desc;
    wrong_desc.header.total_chunks = 4;
    assert_eq!(
        author
            .open_chunk(&signed, &wrong_desc, &trusted, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Claim 0 chunks -> rejected before key lookup.
    let mut zero_desc = desc;
    zero_desc.header.total_chunks = 0;
    let empty_chain = HistoryChain::new();
    assert_eq!(
        author
            .open_chunk(&signed, &zero_desc, &trusted, 0, &recs[0], &empty_chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn random_access_middle_final_and_out_of_range() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES * 3 + 777, 0x91);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    assert_eq!(desc.header.total_chunks, 4);

    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    // Middle chunk (index 1 and 2) via open_chunk and open_chunk_at.
    let c1 = author
        .open_chunk(&signed, &desc, &trusted, 1, &recs[1], &chain)
        .unwrap();
    assert_eq!(c1.as_slice(), &pt[CHUNK_BYTES..2 * CHUNK_BYTES]);
    let c2 = author
        .open_at(&signed, &trusted, 2, Cursor::new(&wire), &chain)
        .unwrap();
    assert_eq!(c2.as_slice(), &pt[2 * CHUNK_BYTES..3 * CHUNK_BYTES]);

    // Final chunk (index 3) via open_chunk and open_chunk_at.
    let c3 = author
        .open_chunk(&signed, &desc, &trusted, 3, &recs[3], &chain)
        .unwrap();
    assert_eq!(c3.as_slice(), &pt[3 * CHUNK_BYTES..]);
    let c3_seek = author
        .open_at(&signed, &trusted, 3, Cursor::new(&wire), &chain)
        .unwrap();
    assert_eq!(c3_seek.as_slice(), &pt[3 * CHUNK_BYTES..]);

    // Out-of-range index fails at the early range guard BEFORE record parsing or seeking.
    // Without the early guard:
    //  - an oversize varint would return CoreError::LimitExceeded instead of ItemOpenFailed;
    //  - a record with trailing bytes would return CoreError::Codec instead of ItemOpenFailed;
    //  - open_chunk_at would seek to a non-zero record offset.
    let empty_chain = HistoryChain::new();
    assert_eq!(
        author
            .open_chunk(
                &signed,
                &desc,
                &trusted,
                4,
                &[0xbf, 0xff, 0xff, 0xff],
                &empty_chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    let mut rec_with_trailing = recs[0].clone();
    rec_with_trailing.push(0x00);
    assert_eq!(
        author
            .open_chunk(
                &signed,
                &desc,
                &trusted,
                4,
                &rec_with_trailing,
                &empty_chain,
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
        author
            .open_at(&signed, &trusted, 4, &mut spy, &empty_chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(spy.non_zero_seeks, 0);
}

#[test]
fn oversize_declared_count_fails_before_allocation() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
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
            author.client.device.signer(),
            author.id,
            &p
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
    let placeholder = author.sign_record(valid_desc, 0, &[]);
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
            author.open_object(&placeholder, &trusted, &wire[..], &mut pt_out, &empty_chain,),
            Err(CoreError::LimitExceeded { .. })
        ));
        assert!(matches!(
            author.open_chunk(&placeholder, &desc, &trusted, 0, &[], &empty_chain,),
            Err(CoreError::LimitExceeded { .. })
        ));
    }

    // Oversize declared TLS vector length in a chunk record fails before allocating.
    let mut forged_stream = valid_desc.tls_serialize_detached().unwrap();
    forged_stream.extend_from_slice(&[0xbf, 0xff, 0xff, 0xff]); // ~1 GiB MLS varint
    let mut pt_out = Vec::new();
    assert!(matches!(
        author.open_object(
            &placeholder,
            &trusted,
            &forged_stream[..],
            &mut pt_out,
            &chain,
        ),
        Err(CoreError::LimitExceeded { .. })
    ));
}

#[test]
fn single_shot_revision_refused_as_chunked() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"single shot secret payload";

    let sealed = seal_item(
        &key,
        item,
        7,
        ContentType::File,
        pt,
        author.client.device.signer(),
        author.id,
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
    let fixture = author.sign_record(forged_desc, 0, &rec);
    assert!(author
        .open_object(&fixture, &trusted, &single_wire[..], &mut out, &chain,)
        .is_err());

    let forged_wire = reassemble(&forged_desc, std::slice::from_ref(&rec));
    out.clear();
    assert_eq!(
        author
            .open_object(&fixture, &trusted, &forged_wire[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        author
            .open_chunk(&fixture, &forged_desc, &trusted, 0, &rec, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn chunked_revision_refused_as_single_shot() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (space, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"chunked secret payload";

    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        7,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let membership = [SpaceMembershipInterval {
        space,
        account: author.id.account,
        first_epoch: key.epoch,
        last_epoch: key.epoch,
    }];
    let mut sink = VecSink::default();

    // 1. Presenting raw chunked wire bytes directly to single-shot decode/open fails.
    if let Ok(decoded) = decode_exact::<SealedItem>(&wire) {
        let mut dir = SpaceAuthorDirectory {
            rosters: author.client.account.roster(),
            membership: &membership,
        };
        assert!(open_item(
            &decoded,
            space,
            item,
            &chain,
            &mut dir.unmigrated_fixture(),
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
    let (author_sig, _) = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        author.client.device.signer(),
        author.id,
        p.crypto(),
    )
    .unwrap();
    let forged_single = SealedItem {
        header,
        nonce,
        ct,
        author: author_sig,
    };
    let mut dir = SpaceAuthorDirectory {
        rosters: author.client.account.roster(),
        membership: &membership,
    };
    assert_eq!(
        open_item(
            &forged_single,
            space,
            item,
            &chain,
            &mut dir.unmigrated_fixture(),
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
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"hello";
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        4,
        ContentType::Mail,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::Mail);
    let empty_chain = HistoryChain::new();

    // Wrong version -> UnsupportedVersion even with empty chain.
    let mut bad_ver = desc;
    bad_ver.header.version_tag = 1;
    assert_eq!(
        author
            .open_chunk(&signed, &bad_ver, &trusted, 0, &recs[0], &empty_chain,)
            .unwrap_err(),
        CoreError::UnsupportedVersion(1)
    );

    // Wrong suite -> UnsupportedSuite even with empty chain.
    let mut bad_suite = desc;
    bad_suite.header.suite = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    assert_eq!(
        author
            .open_chunk(&signed, &bad_suite, &trusted, 0, &recs[0], &empty_chain,)
            .unwrap_err(),
        CoreError::UnsupportedSuite
    );

    // Wrong content type in trusted reference -> fails AEAD because chunk_root binds content_type.
    let wrong_ct = desc.trusted_ref(ContentType::File);
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_ct, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // Each trusted-ref field mismatch rejected.
    let mut wrong_space = trusted;
    wrong_space.space = SpaceId([0xff; 32]);
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_space, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_epoch = trusted;
    wrong_epoch.epoch = 99;
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_epoch, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_item = trusted;
    wrong_item.item = ItemId([0xee; 16]);
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_item, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_ver = trusted;
    wrong_ver.item_version = 5;
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_ver, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_obj = trusted;
    wrong_obj.format = ItemFormat::Chunked {
        object_id: ObjectId([0xdd; 32]),
    };
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_obj, 0, &recs[0], &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut wrong_format = trusted;
    wrong_format.format = ItemFormat::SingleShot;
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &wrong_format, 0, &recs[0], &empty_chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn seal_aborts_on_stream_length_mismatch() {
    let p = Provider::new().unwrap();
    let author = TestAuthor::new();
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
            author.client.device.signer(),
            author.id,
            &p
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
            author.client.device.signer(),
            author.id,
            &p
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
            author.client.device.signer(),
            author.id,
            &p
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
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"trailing check";
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, recs) = split_wire_object(&wire);
    let trusted = desc.trusted_ref(ContentType::File);

    let mut with_trailing = recs[0].clone();
    with_trailing.push(0x00);
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &trusted, 0, &with_trailing, &chain,)
            .unwrap_err(),
        CoreError::Codec
    );
}

#[test]
fn conflicting_format_trusted_ref_rejected_in_both_orders() {
    let p = Provider::new().unwrap();
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let empty_chain = HistoryChain::new();
    let item = ItemId::random(p.rand()).unwrap();
    let pt = b"same revision sealed in both formats";

    // Suppose a faulty publisher seals the same revision as both single-shot and chunked.
    let mut sink = VecSink::default();
    let sealed_single = seal_item(
        &key,
        item,
        3,
        ContentType::File,
        pt,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let single_wire = sealed_single.tls_serialize_detached().unwrap();
    let single_ref = sealed_single.trusted_ref();
    assert_eq!(single_ref.format, ItemFormat::SingleShot);

    let mut chunked_wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        3,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut chunked_wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
    let (_, recs) = split_wire_object(&chunked_wire);
    let chunked_ref = desc.trusted_ref(ContentType::File);
    assert_eq!(
        chunked_ref.format,
        ItemFormat::Chunked {
            object_id: desc.header.object_id
        }
    );
    let membership = [author.membership(&single_ref)];

    // Order 1: trusted reference says Chunked, storage serves single-shot bytes.
    let mut out = Vec::new();
    assert!(author
        .open_object(&signed, &chunked_ref, &single_wire[..], &mut out, &chain,)
        .is_err());
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: author.client.account.roster(),
            membership: &membership,
        };
        assert_eq!(
            open_item_with_ref(
                &sealed_single,
                &chunked_ref,
                &chain,
                &mut dir.unmigrated_fixture(),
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
                &mut dir.unmigrated_fixture(),
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap_err(),
            CoreError::ItemOpenFailed
        );
    }

    // Order 2: trusted reference says SingleShot, storage serves chunked bytes.
    out.clear();
    assert_eq!(
        author
            .open_object(&signed, &single_ref, &chunked_wire[..], &mut out, &chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        author
            .open_object(
                &signed,
                &single_ref,
                &chunked_wire[..],
                &mut out,
                &empty_chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        author
            .open_chunk(&signed, &desc, &single_ref, 0, &recs[0], &empty_chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(
        author
            .open_at(
                &signed,
                &single_ref,
                0,
                Cursor::new(&chunked_wire),
                &empty_chain,
            )
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    if let Ok(decoded_as_single) = decode_exact::<SealedItem>(&chunked_wire) {
        let mut dir = SpaceAuthorDirectory {
            rosters: author.client.account.roster(),
            membership: &membership,
        };
        assert!(open_item_with_ref(
            &decoded_as_single,
            &single_ref,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .is_err());
    }

    // Positive controls: matching trusted references open cleanly.
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: author.client.account.roster(),
            membership: &membership,
        };
        assert_eq!(
            open_item_with_ref(
                &sealed_single,
                &single_ref,
                &chain,
                &mut dir.unmigrated_fixture(),
                sample(1_100),
                p.crypto(),
                &mut sink,
            )
            .unwrap()
            .as_slice(),
            pt
        );
    }
    out.clear();
    author
        .open_object(&signed, &chunked_ref, &chunked_wire[..], &mut out, &chain)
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
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 123, 0x3A);

    let mut sink = CountingWriter {
        buf: Vec::new(),
        calls: 0,
        max_per_write: usize::MAX,
    };
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut sink,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;

    // 1 write_all for descriptor + 2 writes per record (varint length + ciphertext slice) = 5.
    assert_eq!(sink.calls, 5);

    // Wire bytes are canonical and open cleanly.
    let mut opened = Vec::new();
    let trusted = desc.trusted_ref(ContentType::File);
    author
        .open_object(&signed, &trusted, &sink.buf[..], &mut opened, &chain)
        .unwrap();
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
    let mut author = TestAuthor::new();
    let (_, key, chain) = setup_chain(&p);
    let item = ItemId::random(p.rand()).unwrap();
    let pt = pattern_bytes(CHUNK_BYTES + 100, 0x4C);
    let mut wire = Vec::new();
    let signed = seal_object(
        &key,
        item,
        1,
        ContentType::File,
        pt.len() as u64,
        &pt[..],
        &mut wire,
        author.client.device.signer(),
        author.id,
        &p,
    )
    .unwrap();
    let desc = signed.commitment.descriptor;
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
    author
        .open_object(&signed, &trusted, &mut r1, &mut out, &chain)
        .unwrap();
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
    author
        .open_object(&signed, &trusted, &mut r2, &mut out, &chain)
        .unwrap();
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
    let tail = author
        .open_at(&signed, &trusted, 1, &mut r3, &chain)
        .unwrap();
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
        fn post_commit(&mut self, group: [u8; 32], epoch: u64, commit: Vec<u8>) -> Option<u64> {
            self.inner.post_commit(group, epoch, commit)
        }
        fn post_as(
            &mut self,
            login: &Login,
            group: [u8; 32],
            msg: Vec<u8>,
        ) -> Result<u64, PublishRefusal> {
            self.inner.post_as(login, group, msg)
        }
        fn post_commit_as(
            &mut self,
            login: &Login,
            group: [u8; 32],
            epoch: u64,
            commit: Vec<u8>,
        ) -> Result<Option<u64>, PublishRefusal> {
            self.inner.post_commit_as(login, group, epoch, commit)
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
        fn publish_roster(
            &mut self,
            account: AccountId,
            r: Vec<u8>,
        ) -> Result<(), gotthard_testkit::PublishRefusal> {
            self.inner.publish_roster(account, r)
        }
        fn post_veto(
            &mut self,
            message: &gotthard_core::roster::PendingVetoMessage,
        ) -> Result<(), gotthard_testkit::PublishRefusal> {
            self.inner.post_veto(message)
        }
        fn escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
            self.inner.escrow_upload(account, account_epoch, share)
        }
        fn tenant_escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
            self.inner
                .tenant_escrow_upload(account, account_epoch, share)
        }
        fn escrow_release(
            &mut self,
            account: AccountId,
            account_epoch: u64,
            recovery_hash: [u8; 32],
        ) -> Option<Vec<u8>> {
            self.inner
                .escrow_release(account, account_epoch, recovery_hash)
        }
        fn escrow_delete_before(&mut self, account: AccountId, keep_epoch: u64) {
            self.inner.escrow_delete_before(account, keep_epoch)
        }
        fn set_server_time(&mut self, now: gotthard_core::roster::ServerTime) {
            self.inner.set_server_time(now)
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
    let membership = fixture_epoch_record(&alice, sp);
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
        bob.read_chunked_item(&mut srv, &ref_a, &[membership])
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(srv.wrap_list_calls, 0);
    assert_eq!(srv.wrap_get_calls, 0);
    assert!(bob.spaces[&sp].history().get(sp, 0).is_none());

    // Restore original object: Bob fetches wraps and reads the epoch-0 item cleanly.
    srv.put_blob(blob_key, original);
    let opened = bob
        .read_chunked_item(&mut srv, &ref_a, &[membership])
        .unwrap();
    assert_eq!(opened, pt);
    assert!(srv.wrap_list_calls > 0);
}

// Retain a trusted record from the publishing epoch before the group advances.
fn fixture_epoch_record(client: &TestClient, space: SpaceId) -> SpaceMembershipInterval {
    let id = openmls::prelude::GroupId::from_slice(&space.0);
    let group = openmls::prelude::MlsGroup::load(client.p.storage(), &id)
        .unwrap()
        .unwrap();
    SpaceMembershipInterval::at_group_epoch(&group, client.device.account).unwrap()
}

fn reject_chunked_attack(attack: impl FnOnce(ItemId, ItemId) -> Attack) {
    let mut s = MaliciousServer::default();
    let mut a = TestClient::first_device(&mut s, sample(1)).0;
    let sp = a.create_space(&mut s, SpaceRule::default());
    let membership = fixture_epoch_record(&a, sp);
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
        a.read_chunked_item(&mut s, &ref_a, &[membership]),
        Err(CoreError::ItemOpenFailed)
    );
    s.clear_attacks();
    assert_eq!(
        a.read_chunked_item(&mut s, &ref_a, &[membership]).unwrap(),
        pt_a
    );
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

/// Seven leaves exercise perfect subtrees of size 4, 2 and 1 and right-to-left bagging.
struct SignedFixture {
    author: TestAuthor,
    sealed: SealedChunks,
    records: Vec<Vec<u8>>,
    wire: Vec<u8>,
    plaintext: Vec<u8>,
    chain: HistoryChain,
}

impl SignedFixture {
    fn new() -> Self {
        let author = TestAuthor::new();
        let p = &author.client.p;
        let (_, key, chain) = setup_chain(p);
        let plaintext = pattern_bytes(6 * CHUNK_BYTES + 33, 0x6b);
        let mut wire = Vec::new();
        let sealed = seal_object(
            &key,
            ItemId([5; 16]),
            9,
            ContentType::File,
            plaintext.len() as u64,
            plaintext.as_slice(),
            &mut wire,
            author.client.device.signer(),
            author.id,
            p,
        )
        .unwrap();
        let (_, records) = split_wire_object(&wire);
        Self {
            author,
            sealed,
            records,
            wire,
            plaintext,
            chain,
        }
    }

    fn read(
        &mut self,
        index: u32,
        proof: &gotthard_core::chunked::MerklePath,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, CoreError> {
        let desc = self.sealed.commitment.descriptor;
        open_chunk(
            &desc,
            &desc.trusted_ref(ContentType::File),
            index,
            &self.records[index as usize],
            proof,
            &self.sealed.author,
            &mut SpaceAuthorDirectory {
                membership: &[self.author.membership(&desc.trusted_ref(ContentType::File))],
                rosters: self.author.client.account.roster(),
            }
            .unmigrated_fixture(),
            sample(1),
            &mut gotthard_core::VecSink::default(),
            &self.chain,
            self.author.client.p.crypto(),
        )
    }
}

#[test]
fn chunked_random_access_verifies_merkle_path() {
    use gotthard_core::chunked::MerklePath;
    let mut f = SignedFixture::new();
    let desc = f.sealed.commitment.descriptor;
    assert_eq!(DESCRIPTOR_WIRE_LEN, 107);
    let commitment = f.sealed.commitment.tls_serialize_detached().unwrap();
    assert_eq!(&commitment[..107], &f.wire[..107]);
    assert_eq!(&commitment[107..], &f.sealed.commitment.root);
    for (i, expected) in f.plaintext.clone().chunks(CHUNK_BYTES).enumerate() {
        let proof = f
            .sealed
            .leaves
            .proof(i as u32, f.author.client.p.crypto())
            .unwrap();
        let encoded = proof.tls_serialize_detached().unwrap();
        let decoded: MerklePath = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, proof);
        assert_eq!(f.read(i as u32, &decoded).unwrap().as_slice(), expected);
    }
    let proof = f
        .sealed
        .leaves
        .proof(3, f.author.client.p.crypto())
        .unwrap();
    // An invalid signature must fail even with an empty key chain (before key lookup or AEAD).
    f.chain = HistoryChain::new();
    f.sealed.author.sig[0] ^= 1;
    assert_eq!(
        f.read(3, &proof).unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    f.sealed.author.device = DeviceId([0; 16]);
    assert_eq!(f.read(3, &proof).unwrap_err(), CoreError::AuthorUnknown);
    assert_eq!(desc.header.total_chunks, 7);
}

#[test]
fn chunked_full_read_recomputes_root() {
    let mut f = SignedFixture::new();
    let expected = f
        .sealed
        .commitment
        .descriptor
        .trusted_ref(ContentType::File);
    let mut out = vec![];
    f.author
        .open_object(&f.sealed, &expected, f.wire.as_slice(), &mut out, &f.chain)
        .unwrap();
    assert_eq!(out, f.plaintext);
    let last = f.wire.last_mut().unwrap();
    *last ^= 1;
    out.clear();
    assert_eq!(
        f.author
            .open_object(&f.sealed, &expected, f.wire.as_slice(), &mut out, &f.chain,)
            .unwrap_err(),
        CoreError::ItemOpenFailed
    );
    assert_eq!(out.len(), 6 * CHUNK_BYTES);
    // The detached signature is checked before writing even the first chunk.
    f.sealed.author.sig[0] ^= 1;
    out.clear();
    assert_eq!(
        f.author
            .open_object(
                &f.sealed,
                &expected,
                f.wire.as_slice(),
                &mut out,
                &HistoryChain::new(),
            )
            .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    assert!(out.is_empty());
}

#[test]
fn chunked_swapped_or_truncated_path_rejected() {
    let mut f = SignedFixture::new();
    let original = f
        .sealed
        .leaves
        .proof(0, f.author.client.p.crypto())
        .unwrap();
    assert_eq!((original.path.len(), original.peaks.len()), (2, 2));
    let mut swapped = original.clone();
    swapped.path.swap(0, 1);
    assert_eq!(
        f.read(0, &swapped).unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    swapped = original.clone();
    swapped.peaks.swap(0, 1);
    assert_eq!(
        f.read(0, &swapped).unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    let mut missing_sibling = original.clone();
    missing_sibling.path.pop();
    let mut missing_peak = original.clone();
    missing_peak.peaks.pop();
    for short in [missing_sibling, missing_peak] {
        assert_eq!(f.read(0, &short).unwrap_err(), CoreError::ItemOpenFailed);
        assert!(decode_exact::<gotthard_core::chunked::MerklePath>(
            &short.tls_serialize_detached().unwrap()
        )
        .is_err());
    }
    assert_eq!(f.read(1, &original).unwrap_err(), CoreError::ItemOpenFailed);
    let mut wrong_count = original;
    wrong_count.count += 1;
    assert_eq!(
        f.read(0, &wrong_count).unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn chunked_reordered_leaves_rejected() {
    let mut f = SignedFixture::new();
    let mut bytes = f.sealed.leaves.pages().next().unwrap().to_vec();
    let (values, _) = bytes.as_chunks_mut::<32>();
    values.swap(0, 1);
    let desc = f.sealed.commitment.descriptor;
    f.sealed.leaves =
        ChunkLeaves::from_pages(desc.header.total_chunks, [bytes.as_slice()]).unwrap();
    let mut out = Vec::new();
    assert_eq!(
        f.author
            .open_object(
                &f.sealed,
                &desc.trusted_ref(ContentType::File),
                f.wire.as_slice(),
                &mut out,
                &f.chain,
            )
            .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    assert!(out.is_empty());
}

#[test]
fn leaf_pages_and_proofs_respect_chunk_limits() {
    use gotthard_core::chunked::MerklePath;
    let page = vec![0xa5; gotthard_core::MAX_WIRE_MESSAGE_BYTES];
    let pages = [page.as_slice(); 2];
    let leaves = ChunkLeaves::from_pages(MAX_CHUNKS, pages).unwrap();
    assert!(leaves.pages().eq(pages));
    let p = Provider::new().unwrap();
    let proof = leaves.proof(MAX_CHUNKS - 1, p.crypto()).unwrap();
    assert_eq!((proof.path.len(), proof.peaks.len()), (16, 0));
    let mut encoded = proof.tls_serialize_detached().unwrap();
    assert_eq!(decode_exact::<MerklePath>(&encoded).unwrap(), proof);
    encoded[16..18].copy_from_slice(&[0x42, 0x20]); // 544 bytes / 17 siblings.
    assert!(decode_exact::<MerklePath>(&encoded).is_err());
    assert!(ChunkLeaves::from_pages(MAX_CHUNKS, [page.as_slice()]).is_err());
    assert!(ChunkLeaves::from_pages(MAX_CHUNKS - 1, pages).is_err());
    assert!(ChunkLeaves::from_pages(1, [&[0; 31][..]]).is_err());
    assert!(ChunkLeaves::from_pages(MAX_CHUNKS, [vec![0; page.len() + 32].as_slice()]).is_err());
}

#[test]
fn chunked_accumulator_uses_spec_domains_and_bags_peaks_from_the_right() {
    let f = SignedFixture::new();
    let p = &f.author.client.p;
    let desc = f.sealed.commitment.descriptor;
    let hash = |input: &[u8]| -> [u8; 32] {
        p.crypto()
            .hash(GOTTHARD_SUITE.hash_algorithm(), input)
            .unwrap()
            .try_into()
            .unwrap()
    };
    let node = |l: &[u8; 32], r: &[u8; 32]| hash(&[&[1][..], l, r].concat());
    let mut leaves = Vec::new();
    for (i, wire) in f.records.iter().enumerate() {
        let record: ChunkRecord = decode_exact(wire).unwrap();
        let i = i as u32;
        let value = hash(
            &[
                &desc.prefix[..],
                &i.to_be_bytes(),
                &[u8::from(i == 6)],
                &record.ct,
            ]
            .concat(),
        );
        leaves.push(hash(&[&[0][..], &value].concat()));
    }
    let ab = node(&leaves[0], &leaves[1]);
    let abcd = node(&ab, &node(&leaves[2], &leaves[3]));
    let ef = node(&leaves[4], &leaves[5]);
    assert_eq!(
        f.sealed.commitment.root,
        node(&abcd, &node(&ef, &leaves[6]))
    );
    let proof = f.sealed.leaves.proof(3, p.crypto()).unwrap();
    assert_eq!(proof.path, [leaves[2], ab]);
    assert_eq!(proof.peaks, [ef, leaves[6]]);
}

#[test]
fn chunked_author_requires_space_membership_at_the_object_epoch() {
    let mut f = SignedFixture::new();
    let desc = f.sealed.commitment.descriptor;
    let expected = desc.trusted_ref(ContentType::File);
    let member = f.author.membership(&expected);
    let p = &f.author.client.p;
    let proof = f.sealed.leaves.proof(0, p.crypto()).unwrap();
    // The genuine signature and the device's valid account roster are insufficient.
    for membership in [
        None,
        Some(SpaceMembershipInterval {
            space: SpaceId([0; 32]),
            ..member
        }),
        Some(SpaceMembershipInterval {
            account: AccountId([0; 32]),
            ..member
        }),
        Some(SpaceMembershipInterval {
            first_epoch: expected.epoch + 1,
            last_epoch: u64::MAX,
            ..member
        }),
        Some(SpaceMembershipInterval {
            first_epoch: 0,
            last_epoch: expected.epoch - 1,
            ..member
        }),
    ] {
        let mut dir = SpaceAuthorDirectory {
            rosters: f.author.client.account.roster(),
            membership: membership.as_slice(),
        };
        let now = sample(1);
        let mut sink = gotthard_core::VecSink::default();
        let chain = HistoryChain::new();
        assert_eq!(
            open_chunk(
                &desc,
                &expected,
                0,
                &f.records[0],
                &proof,
                &f.sealed.author,
                &mut dir.unmigrated_fixture(),
                now,
                &mut sink,
                &chain,
                p.crypto()
            )
            .unwrap_err(),
            CoreError::AuthorUnknown
        );
        assert_eq!(
            open_chunk_at(
                &expected,
                0,
                Cursor::new(&f.wire),
                &proof,
                &f.sealed.author,
                &mut dir.unmigrated_fixture(),
                now,
                &mut sink,
                &chain,
                p.crypto()
            )
            .unwrap_err(),
            CoreError::AuthorUnknown
        );
        let mut out = Vec::new();
        assert_eq!(
            open_object(
                &expected,
                &f.wire[..],
                &mut out,
                &f.sealed.leaves,
                &f.sealed.author,
                &mut dir.unmigrated_fixture(),
                now,
                &mut sink,
                &chain,
                p.crypto()
            )
            .unwrap_err(),
            CoreError::AuthorUnknown
        );
        assert!(out.is_empty());
    }
}

/// Exact pre-optimization naive reference for `ChunkLeaves::root` and `ChunkLeaves::proof`.
fn chunk_leaves_naive_root(values: &[[u8; 32]], crypto: &impl OpenMlsCrypto) -> [u8; 32] {
    let hash = |input: &[u8]| -> [u8; 32] {
        crypto
            .hash(GOTTHARD_SUITE.hash_algorithm(), input)
            .unwrap()
            .try_into()
            .unwrap()
    };
    fn fold(values: &[[u8; 32]], hash: &impl Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
        match values.len() {
            1 => hash(&[&[0u8][..], &values[0]].concat()),
            n => {
                let split = 1usize << (n - 1).ilog2();
                let l = fold(&values[..split], hash);
                let r = fold(&values[split..], hash);
                hash(&[&[1u8][..], &l, &r].concat())
            }
        }
    }
    fold(values, &hash)
}

fn chunk_leaves_naive_proof(
    values: &[[u8; 32]],
    index: u32,
    crypto: &impl OpenMlsCrypto,
) -> gotthard_core::chunked::MerklePath {
    let count = values.len() as u32;
    let mut path = Vec::new();
    let mut other_peaks = Vec::new();
    let mut start = 0usize;
    for level in (0..=16).rev() {
        let size = 1usize << level;
        if count as usize & size == 0 {
            continue;
        }
        let end = start + size;
        let mut subtree = &values[start..end];
        if (start..end).contains(&(index as usize)) {
            let mut offset = index as usize - start;
            while subtree.len() > 1 {
                let half = subtree.len() / 2;
                let (left, right) = subtree.split_at(half);
                let (next, sibling) = if offset < half {
                    (left, right)
                } else {
                    offset -= half;
                    (right, left)
                };
                path.push(chunk_leaves_naive_root(sibling, crypto));
                subtree = next;
            }
            path.reverse();
        } else {
            other_peaks.push(chunk_leaves_naive_root(subtree, crypto));
        }
        start = end;
    }
    gotthard_core::chunked::MerklePath {
        index: index.into(),
        count: count.into(),
        path,
        peaks: other_peaks,
    }
}

#[test]
fn chunk_leaves_proof_matches_naive_reference_byte_for_byte() {
    const SEED: u64 = 0x5EED_C804_1EAF_0002;
    let mut state = SEED;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let p = Provider::new().unwrap();
    let c = p.crypto();
    let make_values = |n: usize| -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| {
                let mut v = [0u8; 32];
                v[..8].copy_from_slice(&(i as u64).to_be_bytes());
                v[8] = 0xC3;
                v
            })
            .collect()
    };

    // Exhaustive differential check for counts 1..=65 and every index 0..n (plus out-of-range).
    let small = make_values(65);
    for n in 1..=65usize {
        let slice = &small[..n];
        let leaves = ChunkLeaves::from_pages(n as u32, [slice.as_flattened()]).unwrap();
        // Exercise proof-first lazy init on odd counts and root-first on even counts.
        if n % 2 == 0 {
            assert_eq!(
                leaves.root(c).unwrap(),
                chunk_leaves_naive_root(slice, c),
                "root mismatch at seed={SEED:#x}, n={n}"
            );
        }
        assert_eq!(
            leaves.proof(n as u32, c).unwrap_err(),
            CoreError::ItemOpenFailed
        );
        for i in 0..n as u32 {
            let fast = leaves.proof(i, c).unwrap();
            let naive = chunk_leaves_naive_proof(slice, i, c);
            assert_eq!(
                fast, naive,
                "chunk proof mismatch at seed={SEED:#x}, n={n}, i={i}"
            );
            assert_eq!(
                fast.tls_serialize_detached().unwrap(),
                naive.tls_serialize_detached().unwrap(),
                "chunk proof wire mismatch at seed={SEED:#x}, n={n}, i={i}"
            );
        }
        assert_eq!(
            leaves.root(c).unwrap(),
            chunk_leaves_naive_root(slice, c),
            "post-proof root mismatch at seed={SEED:#x}, n={n}"
        );
    }

    // Boundary counts + 12 deterministically seeded counts in 66..=512 across every peak boundary.
    let mut counts = vec![127usize, 128, 129, 255, 256, 257, 511, 512, 513];
    for _ in 0..12 {
        counts.push(66 + (next_u64() as usize % (512 - 66 + 1)));
    }
    let big = make_values(513);
    for n in counts {
        let slice = &big[..n];
        let leaves = ChunkLeaves::from_pages(n as u32, [slice.as_flattened()]).unwrap();
        assert_eq!(
            leaves.root(c).unwrap(),
            chunk_leaves_naive_root(slice, c),
            "root mismatch at seed={SEED:#x}, n={n}"
        );
        let mut indices = vec![0u32, (n / 2) as u32, (n - 1) as u32];
        let mut start = 0u32;
        for level in (0..=16).rev() {
            let size = 1u32 << level;
            if n as u32 & size != 0 {
                indices.push(start);
                indices.push(start + size / 2);
                indices.push(start + size - 1);
                start += size;
            }
        }
        indices.sort_unstable();
        indices.dedup();
        for i in indices {
            let fast = leaves.proof(i, c).unwrap();
            let naive = chunk_leaves_naive_proof(slice, i, c);
            assert_eq!(
                fast, naive,
                "chunk proof mismatch at seed={SEED:#x}, n={n}, i={i}"
            );
            assert_eq!(
                fast.tls_serialize_detached().unwrap(),
                naive.tls_serialize_detached().unwrap(),
                "chunk proof wire mismatch at seed={SEED:#x}, n={n}, i={i}"
            );
        }
    }
}

#[test]
fn chunk_leaves_10k_proofs_is_subquadratic() {
    use std::time::Instant;

    let p = Provider::new().unwrap();
    let c = p.crypto();
    let n = 10_000usize;
    let values: Vec<[u8; 32]> = (0..n)
        .map(|i| {
            let mut v = [0u8; 32];
            v[..8].copy_from_slice(&(i as u64).to_be_bytes());
            v
        })
        .collect();
    let leaves = ChunkLeaves::from_pages(n as u32, [values.as_flattened()]).unwrap();

    let start = Instant::now();
    let root = leaves.root(c).unwrap();
    let root_elapsed = start.elapsed();

    let prove_start = Instant::now();
    let proofs: Vec<_> = (0..n as u32).map(|i| leaves.proof(i, c).unwrap()).collect();
    let prove_elapsed = prove_start.elapsed();
    let elapsed = root_elapsed + prove_elapsed;
    println!(
        "chunk_leaves 10k: root={root_elapsed:?}, prove_10k={prove_elapsed:?}, total={elapsed:?}"
    );

    #[cfg(not(debug_assertions))]
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "10k chunk_leaves root + prove regressed to quadratic: {elapsed:?}"
    );

    // Spot-check proof shape and exact match against frontier::verify across all 5 peaks of 10_000.
    for idx in [
        0usize, 1, 4095, 4096, 8191, 8192, 9215, 9216, 9727, 9728, 9983, 9984, 9999,
    ] {
        let proof = &proofs[idx];
        let acc_proof = gotthard_core::frontier::AccumulatorProof {
            index: proof.index,
            count: proof.count,
            path: proof.path.clone(),
            peaks: proof.peaks.clone(),
        };
        gotthard_core::frontier::verify(&values[idx], root, n as u64, &acc_proof, c).unwrap();
    }
}
