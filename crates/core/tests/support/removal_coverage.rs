//! Exercise every reader against the same authenticated removal commitment.
use super::*;
use gotthard_core::{
    authorship::{AuthorDirectory, RemovalProofs},
    chunked::{open_object, seal_object, SealedChunks},
    frontier::{build, prove, FrontierAccumulator},
    history::{unwrap_chain, wrap_with_hash, ArchiveEntry, WrapVerification, WrappedHistoryKey},
    roster::{RemovalSeal, SignerKind},
};

struct Objects {
    item: SealedItem,
    chunks: SealedChunks,
    stream: Vec<u8>,
    wrap: WrappedHistoryKey,
    archive: ArchiveEntry,
    hashes: [[u8; 32]; 4],
}

fn signed_objects(writer: &TestClient, older: &HistoryKey, newer: &HistoryKey) -> Objects {
    let p = &writer.p;
    let signer = writer.device.signer();
    let author = writer.account.author_ref();
    let (item, item_hash) = seal_item_with_hash(
        newer,
        ItemId([10; 16]),
        1,
        ContentType::File,
        b"item",
        signer,
        author,
        p,
    )
    .unwrap();
    let mut stream = Vec::new();
    let chunks = seal_object(
        newer,
        ItemId([11; 16]),
        1,
        ContentType::File,
        5,
        b"chunk".as_slice(),
        &mut stream,
        signer,
        author,
        p,
    )
    .unwrap();
    let (wrap, wrap_hash) = wrap_with_hash(older, newer, p, signer, author).unwrap();
    let (archive, archive_hash) = writer
        .account
        .seal_archive_with_hash(p, newer, b"archived group info")
        .unwrap();
    let hashes = [item_hash, chunks.object_hash, wrap_hash, archive_hash];
    Objects {
        item,
        chunks,
        stream,
        wrap,
        archive,
        hashes,
    }
}

struct Fixture {
    writer: TestClient,
    reader: TestClient,
    newer: HistoryKey,
    older: HistoryKey,
    membership: Vec<SpaceMembershipInterval>,
    sealed: Objects,
    proofs: RemovalProofs,
    now: TimeSample,
}
use gotthard_core::TimeSample;

impl Fixture {
    fn new() -> Self {
        let mut server = HonestServer::default();
        let (mut writer, _) = TestClient::first_device(&mut server, sample(1_000));
        let mut reader = writer.add_own_device(&mut server, sample(1_100));
        let space = writer.create_space(&mut server, SpaceRule::default());
        let older = writer.spaces[&space].current_history_key().unwrap().clone();
        writer.update_space(&mut server, space).unwrap();
        let newer = writer.spaces[&space].current_history_key().unwrap().clone();
        let membership = writer.spaces[&space].membership_at_current_epoch().unwrap();
        let sealed = signed_objects(&writer, &older, &newer);
        let c = reader.p.crypto();
        let manifest = build(&sealed.hashes, c).unwrap();
        let proofs = sealed
            .hashes
            .iter()
            .enumerate()
            .map(|(i, h)| (*h, prove(&manifest, i as u64, c).unwrap()))
            .collect();
        let mut index = FrontierAccumulator::default();
        for h in sealed.hashes {
            index.append(h, c).unwrap();
        }
        let view = reader.account.roster();
        let parent = view.history().last().unwrap();
        let mut next = parent.roster.clone();
        next.prev = parent.hash(c).unwrap();
        next.version += 1;
        let removed = next
            .devices
            .iter()
            .find(|e| e.device == writer.device.id)
            .unwrap();
        next.removals = vec![RemovalSeal::from_index(removed, &index, c).unwrap()];
        next.devices.retain(|e| e.device != writer.device.id);
        let now = 200_000;
        view.apply(
            next.sign(reader.device.signer(), SignerKind::Device)
                .unwrap(),
            sample(now),
            c,
        )
        .unwrap();
        let now = sample(now + RECOVERY_DELAY_SECS);
        assert!(view
            .effective(now)
            .devices
            .iter()
            .all(|d| d.device != writer.device.id));
        Self {
            writer,
            reader,
            newer,
            older,
            membership,
            sealed,
            proofs,
            now,
        }
    }
}

fn check_open(
    reader: &mut TestClient,
    newer: &HistoryKey,
    membership: &[SpaceMembershipInterval],
    objects: &Objects,
    proofs: &RemovalProofs,
    now: TimeSample,
    expected: Option<CoreError>,
) {
    let provider = Provider::default();
    let c = CountingCrypto::new(provider.crypto());
    let check = |result: Result<(), CoreError>| {
        assert_eq!(result.err(), expected);
        if expected.is_some() {
            assert_eq!(c.hkdf_expands(), 0);
            assert_eq!(c.aead_decrypts(), 0);
        } else {
            assert!(c.hkdf_expands() > 0);
            assert!(c.aead_decrypts() > 0);
        }
        c.reset();
    };
    let mut chain = HistoryChain::new();
    chain.insert(newer.clone());
    let mut sink = VecSink::default();
    let mut roster = reader.account.roster().with_proofs(proofs);
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut roster,
        membership,
    };
    check(
        open_item_with_ref(
            &objects.item,
            &objects.item.trusted_ref(),
            &chain,
            &mut dir.unmigrated_fixture(),
            now,
            &c,
            &mut sink,
        )
        .map(|pt| assert_eq!(pt.as_slice(), b"item")),
    );
    let mut out = Vec::new();
    check(
        open_object(
            &objects
                .chunks
                .commitment
                .descriptor
                .trusted_ref(ContentType::File),
            objects.stream.as_slice(),
            &mut out,
            &objects.chunks.leaves,
            &objects.chunks.author,
            &mut dir.unmigrated_fixture(),
            now,
            &mut sink,
            &chain,
            &c,
        )
        .map(|_| assert_eq!(out, b"chunk")),
    );
    if expected.is_some() {
        assert!(out.is_empty());
    }
    check(
        unwrap_chain(
            newer,
            std::slice::from_ref(&objects.wrap),
            newer.epoch - 1,
            &c,
            &mut WrapVerification {
                authors: dir.into_unmigrated_fixture(),
                now,
                sink: &mut sink,
            },
        )
        .map(|keys| assert_eq!(keys.last().unwrap().epoch, newer.epoch - 1)),
    );
    // An ordinary removal manifest alone cannot authorize account-key distribution.
    // The live and retired positive controls use the escrowed pre-loss index.
    assert_eq!(
        reader
            .account
            .open_all_archives_with_proofs(
                std::slice::from_ref(&objects.archive),
                proofs,
                now,
                &c,
                &mut sink
            )
            .err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert_eq!((c.hkdf_expands(), c.aead_decrypts()), (0, 0));
}

#[test]
fn removed_device_item_in_manifest_accepted() {
    let mut f = Fixture::new();
    check_open(
        &mut f.reader,
        &f.newer,
        &f.membership,
        &f.sealed,
        &f.proofs,
        f.now,
        None,
    );
}

#[test]
fn removed_device_item_not_in_manifest_rejected() {
    let mut f = Fixture::new();
    for proofs in [
        RemovalProofs::new(),
        f.sealed
            .hashes
            .iter()
            .enumerate()
            .map(|(i, h)| (*h, f.proofs[&f.sealed.hashes[(i + 1) % 4]].clone()))
            .collect(),
    ] {
        check_open(
            &mut f.reader,
            &f.newer,
            &f.membership,
            &f.sealed,
            &proofs,
            f.now,
            Some(CoreError::AuthorNotCovered),
        );
    }
}

#[test]
fn backdated_item_by_revoked_device_rejected_unless_covered() {
    let mut f = Fixture::new();
    let later = signed_objects(&f.writer, &f.older, &f.newer);
    let proofs = later
        .hashes
        .iter()
        .zip(f.sealed.hashes)
        .map(|(later, earlier)| (*later, f.proofs[&earlier].clone()))
        .collect();
    check_open(
        &mut f.reader,
        &f.newer,
        &f.membership,
        &later,
        &proofs,
        f.now,
        Some(CoreError::AuthorNotCovered),
    );
}
