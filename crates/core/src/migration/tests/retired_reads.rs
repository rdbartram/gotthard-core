use super::*;
use crate::{
    authorship::{ObjectCoverage, RetiredReadEvidence, SpaceAuthorDirectory},
    chunked::{self, SealedChunks},
    history::{author_table::*, bridge::Lineage},
    item::{self, ContentType, SealedItem},
    ItemId, VecSink,
};

use crate::counting_crypto::CountingCrypto;

struct Published {
    item: SealedItem,
    chunks: SealedChunks,
    stream: Vec<u8>,
}

fn publish(pair: &Pair) -> Published {
    let key = pair.sender_space.current_history_key().unwrap();
    let item = pair
        .account
        .seal_item(
            key,
            ItemId([1; 16]),
            1,
            ContentType::File,
            b"item",
            &pair.a.p,
        )
        .unwrap();
    let mut stream = Vec::new();
    let chunks = pair
        .account
        .seal_chunks(
            key,
            ItemId([2; 16]),
            1,
            ContentType::File,
            5,
            &b"chunk"[..],
            &mut stream,
            &pair.a.p,
        )
        .unwrap();
    Published {
        item,
        chunks,
        stream,
    }
}

/// Install an authenticated successor carrying a real one-row membership table.
fn retire(pair: &mut Pair) -> (Vec<u8>, Vec<u8>) {
    let epoch = pair.alice.epoch().as_u64();
    let page = encode_author_page(
        0,
        &[AuthorTableEntry {
            account: pair.a.device.account,
            first_epoch: epoch,
            last_epoch: epoch,
        }],
    )
    .unwrap();
    let digest = author_table_digest([&page], epoch, &mut [0; 160], pair.a.p.crypto()).unwrap();
    let target = GroupId::from_slice(&[88; 32]);
    let mut ext = lineage_extensions(&pair.alice, &pair.a.p);
    let mut lineage =
        Lineage::decode_exact(&ext.unknown(crate::space::LINEAGE).unwrap().0).unwrap();
    lineage.fields.author_table_hash = digest;
    let body = lineage.encode().unwrap();
    ext.add_or_replace(Extension::Unknown(
        crate::space::LINEAGE,
        UnknownExtension(body),
    ))
    .unwrap();
    let msg = stage(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        &pair.a.device,
        target,
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let mut receiver = receive(
        &pair.b.p,
        &ALLOW,
        history_for(&pair.bob, &mut pair.receiver_account, &pair.receiver_space),
        &mut pair.bob,
        &msg,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let pending = confirm(
        &pair.a.p,
        &ALLOW,
        history_for(&pair.alice, &mut pair.account, &pair.sender_space),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let (successor, welcome) = pair.build(&pending).unwrap();
    let joined = receiver
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    for account in [&pair.account, &pair.receiver_account] {
        account.historical_context(pair.sender_space.id()).unwrap();
    }
    assert_eq!(successor.extensions(), joined.extensions());
    (
        page,
        successor
            .extensions()
            .unknown(crate::space::LINEAGE)
            .unwrap()
            .0
            .clone(),
    )
}

fn historical_key(pair: &mut Pair) -> crate::roster::HistoricalAuthorKey {
    let author = pair.account.author_ref();
    let view = pair.receiver_account.roster();
    let mut pages: Vec<_> = view
        .history()
        .map(|r| r.tls_serialize_detached().unwrap())
        .collect();
    pages.reverse();
    view.historical_author_key(
        author,
        pages,
        NOW,
        pair.b.p.crypto(),
        &mut VecSink::default(),
    )
    .unwrap()
}

#[test]
fn retired_item_and_each_chunk_entry_require_coverage() {
    let mut pair = Pair::new(true);
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let Published {
        item,
        chunks,
        stream,
    } = publish(&pair);
    let (page, body) = retire(&mut pair);
    let key = historical_key(&mut pair);
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([&page], &lineage, &mut scratch, pair.b.p.crypto()).unwrap();
    let manifest = pair
        .account
        .retirement_seals(item.header.space)
        .unwrap()
        .unwrap()
        .ordinary();
    assert_eq!(manifest.count(), 2);
    let chunk_index = manifest
        .pages()
        .next()
        .unwrap()
        .1
        .iter()
        .position(|h| *h == chunks.object_hash)
        .unwrap() as u64;
    let chunk_proof = manifest.prove(chunk_index, pair.b.p.crypto()).unwrap();
    let item_proof = manifest.prove(1 - chunk_index, pair.b.p.crypto()).unwrap();
    let desc = chunks.commitment.descriptor;
    let expected = desc.trusted_ref(ContentType::File);
    let path = chunks.leaves.proof(0, pair.b.p.crypto()).unwrap();
    let crypto = CountingCrypto::new(pair.b.p.crypto());
    let history = pair.receiver_space.history();
    let mut sink = VecSink::default();
    let mut dir = SpaceAuthorDirectory {
        rosters: pair.receiver_account.roster(),
        membership: &[],
    }
    .for_content(authority);
    for covered in [false, true] {
        dir.retired = Some(RetiredReadEvidence {
            membership: &table,
            key: &key,
            coverage: ObjectCoverage::Ordinary(if covered { &item_proof } else { &chunk_proof }),
        });
        crypto.reset();
        let opened = item::open_item_with_ref(
            &item,
            &item.trusted_ref(),
            history,
            &mut dir,
            NOW,
            &crypto,
            &mut sink,
        );
        if covered {
            assert_eq!(opened.unwrap().as_slice(), b"item");
        } else {
            assert_eq!(opened.unwrap_err(), CoreError::AuthorNotCovered);
            assert_eq!(
                (
                    crypto.verify_sigs(),
                    crypto.hkdf_expands(),
                    crypto.aead_decrypts()
                ),
                (1, 0, 0)
            );
        }
        dir.retired.as_mut().unwrap().coverage =
            ObjectCoverage::Ordinary(if covered { &chunk_proof } else { &item_proof });
        for read in 0..3 {
            crypto.reset();
            let mut output = Vec::new();
            let result = match read {
                0 => chunked::open_object(
                    &expected,
                    stream.as_slice(),
                    &mut output,
                    &chunks.leaves,
                    &chunks.author,
                    &mut dir,
                    NOW,
                    &mut sink,
                    history,
                    &crypto,
                )
                .map(|_| ()),
                1 => chunked::open_chunk(
                    &desc,
                    &expected,
                    0,
                    &stream[chunked::DESCRIPTOR_WIRE_LEN as usize..],
                    &path,
                    &chunks.author,
                    &mut dir,
                    NOW,
                    &mut sink,
                    history,
                    &crypto,
                )
                .map(|pt| output.extend_from_slice(&pt)),
                _ => chunked::open_chunk_at(
                    &expected,
                    0,
                    std::io::Cursor::new(&stream),
                    &path,
                    &chunks.author,
                    &mut dir,
                    NOW,
                    &mut sink,
                    history,
                    &crypto,
                )
                .map(|pt| output.extend_from_slice(&pt)),
            };
            if covered {
                result.unwrap();
                assert_eq!(output, b"chunk");
            } else {
                assert_eq!(result, Err(CoreError::AuthorNotCovered));
                assert!(output.is_empty());
                assert_eq!(
                    (
                        crypto.verify_sigs(),
                        crypto.hkdf_expands(),
                        crypto.aead_decrypts()
                    ),
                    (1, 0, 0)
                );
            }
        }
    }
}

#[test]
fn later_removal_does_not_hide_lineage_covered_item() {
    let mut pair = Pair::new(true);
    let Published { item, .. } = publish(&pair);
    let (page, body) = retire(&mut pair);
    let crypto = pair.b.p.crypto();
    let key = pair.receiver_space.current_history_key().unwrap();
    let (sibling, _) = item::seal_item_with_hash(
        key,
        item.header.item,
        item.header.item_version,
        item.header.content_type,
        b"uncovered sibling",
        pair.a.device.signer(),
        pair.account.author_ref(),
        &pair.a.p,
    )
    .unwrap();
    let removed = pair.a.device.id;
    let mut sink = VecSink::default();
    let (signed, _) = pair
        .receiver_account
        .propose_revoke(removed, NOW, crypto, &mut sink)
        .unwrap();
    pair.receiver_account.install_at_once(signed, NOW, crypto);
    let done = TimeSample {
        wall_secs: NOW.wall_secs + crate::roster::RECOVERY_DELAY_SECS,
        mono_secs: NOW.mono_secs + crate::roster::RECOVERY_DELAY_SECS,
        ..NOW
    };
    assert!(!pair
        .receiver_account
        .roster()
        .effective(done)
        .devices
        .iter()
        .any(|d| d.device == removed));
    let key = historical_key(&mut pair);
    assert!(key.release.is_none());
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, pair.b.p.crypto()).unwrap();
    let id = item.header.space;
    let manifest = pair
        .account
        .retirement_seals(id)
        .unwrap()
        .unwrap()
        .ordinary();
    let hash = crate::authorship::object_hash(
        crate::authorship::SignedKind::Item,
        &item.header.tls_serialize_detached().unwrap(),
        crate::authorship::ciphertext_hash(&item.nonce, &item.ct, pair.b.p.crypto()).unwrap(),
        pair.account.author_ref(),
        pair.b.p.crypto(),
    )
    .unwrap();
    let index = manifest
        .pages()
        .next()
        .unwrap()
        .1
        .iter()
        .position(|h| *h == hash)
        .unwrap();
    let proof = manifest.prove(index as u64, pair.b.p.crypto()).unwrap();
    let local = pair.account.local_acceptance(id, hash).unwrap();
    assert!(matches!(
        pair.receiver_account.local_acceptance(id, hash),
        Err(CoreError::AuthorNotCovered)
    ));
    let alice_authority = pair
        .account
        .content_read_authority([&pair.sender_space])
        .unwrap();
    let bob_authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let mut dir = SpaceAuthorDirectory {
        rosters: pair.receiver_account.roster(),
        membership: &[],
    }
    .for_content(bob_authority);
    dir.retired = Some(RetiredReadEvidence {
        membership: &table,
        key: &key,
        coverage: ObjectCoverage::Ordinary(&proof),
    });
    let history = pair.receiver_space.history();
    let crypto = CountingCrypto::new(pair.b.p.crypto());
    assert_eq!(
        item::open_item_with_ref(
            &item,
            &item.trusted_ref(),
            history,
            &mut dir,
            done,
            &crypto,
            &mut sink
        )
        .unwrap()
        .as_slice(),
        b"item"
    );
    dir.retired.as_mut().unwrap().coverage = ObjectCoverage::AcceptedHere(&local);
    assert_eq!(
        item.verify_author(&mut dir, done, &crypto, &mut sink),
        Err(CoreError::AuthorNotCovered)
    );
    dir.authority = alice_authority;
    assert!(item
        .verify_author(&mut dir, done, &crypto, &mut sink)
        .is_ok());
    for evidence in [
        ObjectCoverage::AcceptedHere(&local),
        ObjectCoverage::Ordinary(&proof),
    ] {
        dir.retired.as_mut().unwrap().coverage = evidence;
        crypto.reset();
        assert_eq!(
            item::open_item_with_ref(
                &sibling,
                &sibling.trusted_ref(),
                history,
                &mut dir,
                done,
                &crypto,
                &mut sink
            )
            .unwrap_err(),
            CoreError::AuthorNotCovered
        );
        assert_eq!(
            (
                crypto.verify_sigs(),
                crypto.hkdf_expands(),
                crypto.aead_decrypts()
            ),
            (1, 0, 0)
        );
    }
}

fn advance(t: TimeSample) -> TimeSample {
    TimeSample {
        wall_secs: t.wall_secs + crate::roster::RECOVERY_DELAY_SECS,
        mono_secs: t.mono_secs + crate::roster::RECOVERY_DELAY_SECS,
        ..t
    }
}

#[test]
fn held_retired_read_requires_both_proofs_for_same_hash_and_device() {
    check_held(false);
}

#[test]
fn backdated_after_loss_outside_escrow_stays_unreadable() {
    check_held(true);
}

fn check_held(backdated: bool) {
    use crate::{
        authorship::{AuthorRef, SignedKind, VerifiedHeldManifest},
        frontier,
        recovery::*,
        roster::RosterView,
    };
    let mut pair = Pair::new(true);
    let sources = history_sources::HistorySources::capture(&pair);
    let author = pair.receiver_account.author_ref();
    let key = pair.receiver_space.current_history_key().unwrap();
    let post = |id, text: &[u8]| {
        pair.receiver_account
            .seal_item(key, ItemId([id; 16]), 1, ContentType::File, text, &pair.b.p)
            .unwrap()
    };
    let early = post(1, b"before loss");
    let mut stream = Vec::new();
    let chunks = pair
        .receiver_account
        .seal_chunks(
            key,
            ItemId([3; 16]),
            1,
            ContentType::File,
            5,
            &b"chunk"[..],
            &mut stream,
            &pair.b.p,
        )
        .unwrap();
    let older = pair
        .sender_space
        .history()
        .get(key.space, key.epoch - 1)
        .unwrap()
        .clone();
    let newest = key.clone();
    let (wrap, wrap_hash) =
        crate::history::wrap_with_hash(&older, key, &pair.b.p, pair.b.device.signer(), author)
            .unwrap();
    pair.receiver_account
        .record_published_wrap(&wrap, pair.b.p.crypto())
        .unwrap();
    let seals = pair.receiver_account.seal_recovery(&pair.b.p).unwrap();
    let mut entries = Vec::new();
    let mut cursor = Default::default();
    while let Some((entry, next)) = pair
        .receiver_account
        .next_index_archive(&pair.b.p, &cursor)
        .unwrap()
    {
        entries.push(entry);
        cursor = next;
    }
    let late = post(2, b"after loss");
    assert_eq!(early.header.epoch, late.header.epoch);
    let hash = |item: &SealedItem| {
        crate::authorship::object_hash(
            SignedKind::Item,
            &item.header.tls_serialize_detached().unwrap(),
            crate::authorship::ciphertext_hash(&item.nonce, &item.ct, pair.b.p.crypto()).unwrap(),
            author,
            pair.b.p.crypto(),
        )
        .unwrap()
    };
    let (early_hash, late_hash) = (hash(&early), hash(&late));
    let initial: Vec<_> = pair.receiver_account.roster().history().cloned().collect();
    let recovering = Actor::new(author.account);
    let crypto = recovering.p.crypto();
    let (proposal, _) = start_recovery(
        &recovering.p,
        &pair.recovery_code,
        &initial,
        &recovering.device,
        NOW,
    )
    .unwrap();
    let immediate = open_immediate_seal(
        &pair.recovery_code,
        &seals.immediate,
        author.account,
        crypto,
    )
    .unwrap();
    let request =
        EscrowRequest::for_recovery(author.account, &immediate, &proposal, crypto).unwrap();
    let mut sink = VecSink::default();
    let mut view = observe_recovery(&initial, proposal, NOW, crypto, &mut sink).unwrap();
    let done = advance(NOW);
    let (mut recovered, _) = complete_recovery(
        &recovering.p,
        &recovering.device,
        &mut view,
        &[],
        &immediate.group_info,
        immediate.account_group,
        immediate.account_epoch,
        done,
    )
    .unwrap();
    let mut before = view.clone();
    before.effective(done);
    recovered.begin_escrow(request).unwrap();
    recovered
        .store_released_share(request.account_epoch, &seals.escrow.share)
        .unwrap();
    let released = recovered
        .open_escrowed_index(
            &pair.recovery_code,
            &seals.history,
            &immediate,
            done,
            crypto,
            &mut sink,
        )
        .unwrap();
    let mut events = VecSink::default();
    let members =
        [
            crate::authorship::SpaceMembershipInterval::at_group_epoch(&pair.alice, author.account)
                .unwrap(),
        ];
    for held in [&early, &late] {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut before,
            membership: &members,
        }
        .for_content(
            pair.account
                .content_read_authority([&pair.sender_space])
                .unwrap(),
        );
        assert_eq!(
            held.verify_author(
                &mut dir,
                done,
                crypto,
                &mut pair.account.lineage_sink(&mut events)
            ),
            Err(CoreError::AuthorRemovedUnsealed)
        );
    }
    let desc = chunks.commitment.descriptor;
    let expected = desc.trusted_ref(ContentType::File);
    let mut held_dir = SpaceAuthorDirectory {
        rosters: &mut before,
        membership: &members,
    }
    .for_content(
        pair.account
            .content_read_authority([&pair.sender_space])
            .unwrap(),
    );
    let mut output = Vec::new();
    assert_eq!(
        chunked::open_object(
            &expected,
            stream.as_slice(),
            &mut output,
            &chunks.leaves,
            &chunks.author,
            &mut held_dir,
            done,
            &mut pair.account.lineage_sink(&mut events),
            pair.sender_space.history(),
            crypto
        ),
        Err(CoreError::AuthorRemovedUnsealed)
    );
    assert!(output.is_empty());
    let counter = CountingCrypto::new(crypto);
    let observed = crate::history::unwrap_chain(
        &newest,
        std::slice::from_ref(&wrap),
        older.epoch,
        &counter,
        &mut crate::history::WrapVerification {
            authors: held_dir,
            now: done,
            sink: &mut pair.account.lineage_sink(&mut events),
        },
    );
    assert_eq!(observed.err(), Some(CoreError::AuthorRemovedUnsealed));
    assert_eq!((counter.hkdf_expands(), counter.aead_decrypts()), (0, 0));
    let (page, body) = retire(&mut pair);
    let histories = sources.open(&mut pair);
    let update = recovered
        .propose_released_removals(
            &released,
            &entries,
            &[(author.device, early_hash)],
            done,
            crypto,
            &mut sink,
        )
        .unwrap();
    recovered.install_at_once(update.roster.clone(), done, crypto);
    let manifest = &update
        .manifests
        .iter()
        .find(|(id, _)| *id == author.device)
        .unwrap()
        .1;
    let early_index = manifest
        .pages(author.account, author.device)
        .flat_map(|p| p.hashes)
        .position(|h| h == early_hash)
        .unwrap();
    let release_proof = frontier::prove(manifest, early_index as u64, crypto).unwrap();
    let mature = advance(done);
    drop(recovered);
    drop(released);
    let mut remote = before.clone();
    remote.apply(update.roster.clone(), done, crypto).unwrap();
    remote.effective(mature);
    let lookup = |view: &mut RosterView, who: AuthorRef| {
        let mut pages: Vec<_> = view
            .history()
            .map(|r| r.tls_serialize_detached().unwrap())
            .collect();
        pages.reverse();
        view.historical_author_key(who, pages, mature, crypto, &mut VecSink::default())
            .unwrap()
    };
    // Q2.16 permits a device update between recovery and the history release.
    let mut indirect = before.clone();
    let mut intermediate = update.roster.roster.clone();
    intermediate.removals.clear();
    let sign = |r: crate::roster::DeviceRoster| {
        r.sign(
            recovering.device.signer(),
            crate::roster::SignerKind::Device,
        )
        .unwrap()
    };
    let intermediate = sign(intermediate);
    let mut descendant = update.roster.roster.clone();
    descendant.version += 1;
    descendant.prev = intermediate.hash(crypto).unwrap();
    indirect.apply(intermediate, done, crypto).unwrap();
    indirect.apply(sign(descendant), done, crypto).unwrap();
    indirect.effective(mature);
    let indirect_key = lookup(&mut indirect, author);
    // Keep the trusted indirect tip and every other honest roster page. Substitute
    // the signed direct filler for the equal-version intermediate it actually links to.
    let mut forged_pages: Vec<_> = indirect
        .history()
        .map(|row| {
            if row.roster.version == update.roster.roster.version {
                update.roster.tls_serialize_detached().unwrap()
            } else {
                row.tls_serialize_detached().unwrap()
            }
        })
        .collect();
    forged_pages.reverse();
    assert_eq!(
        indirect
            .historical_author_key(author, forged_pages, mature, crypto, &mut sink)
            .err(),
        Some(CoreError::RosterFork)
    );
    // A remote reader verifies the public proof against the signed commitment,
    // even when the substituted root/count are themselves signed correctly.
    let substituted_key = |change_count: bool| {
        let mut roster = update.roster.roster.clone();
        let seal = roster
            .removals
            .iter_mut()
            .find(|r| r.device == author.device)
            .unwrap();
        if change_count {
            seal.authored_count += 1;
        } else {
            seal.authored_root.as_mut().unwrap()[0] ^= 1;
        }
        let mut view = before.clone();
        view.apply(sign(roster), done, crypto).unwrap();
        view.effective(mature);
        lookup(&mut view, author)
    };
    let wrong_root = substituted_key(false);
    let wrong_count = substituted_key(true);
    let pending_key = lookup(&mut before, author);
    let key = lookup(&mut remote, author);
    assert!(pending_key.release.is_none());
    assert!(key.release.is_some());
    let other_key = lookup(&mut remote, pair.account.author_ref());
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, crypto).unwrap();
    let frozen = pair
        .account
        .retirement_seals(early.header.space)
        .unwrap()
        .unwrap();
    assert_eq!(frozen.held().count(), 4);
    let checked = VerifiedHeldManifest::verify(&lineage, frozen.held().pages(), crypto).unwrap();
    let held_proof = |hash| {
        let at = frozen
            .held()
            .pages()
            .flat_map(|(_, page)| page.iter())
            .position(|h| *h == hash)
            .unwrap();
        frozen.held().prove(at as u64, crypto).unwrap()
    };
    let early_held = held_proof(early_hash);
    let late_held = held_proof(late_hash);
    let chunk_held = held_proof(chunks.object_hash);
    let chunk_index = manifest
        .pages(author.account, author.device)
        .flat_map(|p| p.hashes)
        .position(|h| h == chunks.object_hash)
        .unwrap();
    let chunk_release = frontier::prove(manifest, chunk_index as u64, crypto).unwrap();
    assert_ne!(early_hash, late_hash);
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let local_authority = pair
        .account
        .content_read_authority([&pair.sender_space])
        .unwrap();
    let local_hold = pair
        .account
        .local_hold(early.header.space, early_hash)
        .unwrap();
    for (reader, historical, proof, expected) in [
        (
            &authority,
            &key,
            &release_proof,
            Err(CoreError::AuthorNotCovered),
        ),
        (
            &local_authority,
            &pending_key,
            &release_proof,
            Err(CoreError::AuthorRemovedUnsealed),
        ),
        (
            &local_authority,
            &key,
            &chunk_release,
            Err(CoreError::AuthorNotCovered),
        ),
        (
            &local_authority,
            &key,
            &release_proof,
            Ok(b"before loss".to_vec()),
        ),
    ] {
        let mut directory = SpaceAuthorDirectory {
            rosters: &mut remote,
            membership: &[],
        }
        .for_content(reader.clone());
        directory.retired = Some(RetiredReadEvidence {
            membership: &table,
            key: historical,
            coverage: ObjectCoverage::LocallyHeld {
                receipt: &local_hold,
                release: Some(proof),
            },
        });
        for history in &histories {
            assert_eq!(
                item::open_item_with_ref(
                    &early,
                    &early.trusted_ref(),
                    history,
                    &mut directory,
                    mature,
                    crypto,
                    &mut sink
                )
                .map(|pt| pt.to_vec()),
                expected
            );
        }
    }
    let history = pair.receiver_space.history();
    let crypto = CountingCrypto::new(crypto);
    let wrap_held = held_proof(wrap_hash);
    let wrap_index = manifest
        .pages(author.account, author.device)
        .flat_map(|p| p.hashes)
        .position(|h| h == wrap_hash)
        .unwrap();
    let wrap_release = frontier::prove(manifest, wrap_index as u64, &crypto).unwrap();
    for (historical, released) in [(&pending_key, false), (&key, true)] {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut remote,
            membership: &[],
        }
        .for_content(authority.clone());
        dir.retired = Some(RetiredReadEvidence {
            membership: &table,
            key: historical,
            coverage: ObjectCoverage::Held {
                manifest: &checked,
                held: &wrap_held,
                release: released.then_some(&wrap_release),
            },
        });
        crypto.reset();
        let opened = crate::history::unwrap_chain(
            &newest,
            std::slice::from_ref(&wrap),
            older.epoch,
            &crypto,
            &mut crate::history::WrapVerification {
                authors: dir,
                now: mature,
                sink: &mut sink,
            },
        );
        if released {
            assert_eq!(opened.unwrap().last().unwrap().as_bytes(), older.as_bytes());
        } else {
            assert_eq!(opened.err(), Some(CoreError::AuthorRemovedUnsealed));
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        }
    }
    let privileged = std::cell::Cell::new(false);
    let mut read = |item: &SealedItem,
                    key: &crate::roster::HistoricalAuthorKey,
                    coverage: ObjectCoverage<'_>| {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut remote,
            membership: &[],
        }
        .for_content(authority.clone());
        dir.retired = Some(RetiredReadEvidence {
            membership: &table,
            key,
            coverage,
        });
        if privileged.get() {
            dir = dir.for_privileged_operation();
        }
        crypto.reset();
        let result = item::open_item_with_ref(
            item,
            &item.trusted_ref(),
            history,
            &mut dir,
            mature,
            &crypto,
            &mut sink,
        )
        .map(|pt| pt.to_vec());
        if result.is_err() {
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        }
        result
    };
    let held = |h, r| ObjectCoverage::Held {
        manifest: &checked,
        held: h,
        release: r,
    };
    if backdated {
        assert_eq!(
            read(&late, &key, held(&late_held, Some(&release_proof))),
            Err(CoreError::AuthorNotCovered)
        );
    } else {
        assert_eq!(
            read(&early, &key, ObjectCoverage::AwaitingHeldEvidence),
            Err(CoreError::AuthorRemovedUnsealed)
        );
        assert_eq!(
            read(&early, &pending_key, held(&early_held, None)),
            Err(CoreError::AuthorRemovedUnsealed)
        );
        assert_eq!(
            read(&early, &key, held(&early_held, None)),
            Err(CoreError::AuthorNotCovered)
        );
        assert_eq!(
            read(
                &early,
                &pending_key,
                held(&early_held, Some(&release_proof))
            ),
            Err(CoreError::AuthorRemovedUnsealed)
        );
        assert_eq!(
            read(&early, &other_key, held(&early_held, Some(&release_proof))),
            Err(CoreError::AuthorUnknown)
        );
        assert_eq!(
            read(&early, &key, held(&late_held, Some(&release_proof))),
            Err(CoreError::AuthorNotCovered)
        );
        assert_eq!(
            read(
                &early,
                &indirect_key,
                held(&early_held, Some(&release_proof))
            ),
            Ok(b"before loss".to_vec())
        );
        for substituted in [&wrong_root, &wrong_count] {
            assert_eq!(
                read(&early, substituted, held(&early_held, Some(&release_proof))),
                Err(CoreError::AuthorNotCovered)
            );
        }
        assert_eq!(
            read(&early, &key, held(&early_held, Some(&chunk_release))),
            Err(CoreError::AuthorNotCovered)
        );
        privileged.set(true);
        assert_eq!(
            read(&early, &key, held(&early_held, Some(&release_proof))),
            Err(CoreError::PermissionDenied(
                crate::error::PermissionReason::MissingCapability
            ))
        );
        privileged.set(false);
        assert_eq!(
            read(&early, &key, held(&early_held, Some(&release_proof))).unwrap(),
            b"before loss"
        );
        for privileged in [true, false] {
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut remote,
                membership: &[],
            }
            .for_content(authority.clone());
            dir.retired = Some(RetiredReadEvidence {
                membership: &table,
                key: &key,
                coverage: held(&chunk_held, Some(&chunk_release)),
            });
            if privileged {
                dir = dir.for_privileged_operation();
            }
            crypto.reset();
            let mut output = Vec::new();
            let result = chunked::open_object(
                &expected,
                stream.as_slice(),
                &mut output,
                &chunks.leaves,
                &chunks.author,
                &mut dir,
                mature,
                &mut sink,
                history,
                &crypto,
            );
            if privileged {
                assert_eq!(
                    result,
                    Err(CoreError::PermissionDenied(
                        crate::error::PermissionReason::MissingCapability
                    ))
                );
                assert!(output.is_empty());
                assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
            } else {
                assert_eq!(result, Ok(desc));
                assert_eq!(output, b"chunk");
            }
        }
    }
}

#[test]
fn release_attestation_checks_recovery_parent_and_same_account_signer() {
    use crate::{
        recovery::{observe_recovery, start_recovery},
        roster::SignerKind,
    };
    let mut pair = Pair::new(true);
    let author = pair.account.author_ref();
    let recovering = Actor::new(author.account);
    let foreign = Actor::new(AccountId([99; 32]));
    let crypto = recovering.p.crypto();
    let initial: Vec<_> = pair.account.roster().history().cloned().collect();
    let (proposal, _) = start_recovery(
        &recovering.p,
        &pair.recovery_code,
        &initial,
        &recovering.device,
        NOW,
    )
    .unwrap();
    let mut view =
        observe_recovery(&initial, proposal, NOW, crypto, &mut VecSink::default()).unwrap();
    let now = advance(NOW);
    view.effective(now);
    let parent = view.tip();
    let mut backfill = parent.roster.clone();
    backfill.prev = parent.hash(crypto).unwrap();
    backfill.version += 1;
    backfill.removals.retain(|r| r.device == author.device);
    assert_eq!(backfill.removals.len(), 1);
    let seal = &mut backfill.removals[0];
    assert_eq!(seal.authored_root, None);
    seal.authored_root = Some(crate::frontier::build(&[[7; 32]], crypto).unwrap().root());
    seal.authored_count = 1;
    let apply = |roster: crate::roster::DeviceRoster, signer: &Device| {
        let signed = roster.sign(signer.signer(), SignerKind::Device).unwrap();
        view.clone().apply(signed, now, crypto)
    };

    let mut wrong_parent = backfill.clone();
    wrong_parent.prev[0] ^= 1;
    assert_eq!(
        apply(wrong_parent, &recovering.device).err(),
        Some(CoreError::RosterFork),
        "parent hash"
    );
    let mut wrong_account = backfill.clone();
    wrong_account.account = foreign.device.account;
    assert_eq!(
        apply(wrong_account, &recovering.device).err(),
        Some(CoreError::RosterFork),
        "account id"
    );
    assert_eq!(
        apply(backfill.clone(), &foreign.device).err(),
        Some(CoreError::RosterUnauthorisedSigner),
        "foreign signer"
    );
    let mut wrong_device = backfill.clone();
    wrong_device.removals[0].device = foreign.device.id;
    assert_eq!(
        apply(wrong_device, &recovering.device).err(),
        Some(CoreError::Codec),
        "removed device id"
    );
    let mut wrong_key = backfill.clone();
    wrong_key.removals[0].signature_key = foreign.device.public_key().to_vec();
    assert_eq!(
        apply(wrong_key, &recovering.device).err(),
        Some(CoreError::Codec),
        "removed signature key"
    );
    let mut bad_signature = backfill
        .clone()
        .sign(recovering.device.signer(), SignerKind::Device)
        .unwrap();
    bad_signature.signature[0] ^= 1;
    assert_eq!(
        view.clone().apply(bad_signature, now, crypto).err(),
        Some(CoreError::RosterBadSignature)
    );
    apply(backfill, &recovering.device).unwrap();
}

mod archive_entries;
mod history_sources;
mod removed_successor;
