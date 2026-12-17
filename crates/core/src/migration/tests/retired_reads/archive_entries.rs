use super::*;
use crate::history::HistoryChain;

/// Install the authenticated successor edge that the account migration hands to section 8.
fn retire_account_group(pair: &mut Pair) -> MlsGroup {
    retire_account_group_to(pair, SpaceId([98; 32]))
}

fn retire_account_group_to(pair: &mut Pair, id: SpaceId) -> MlsGroup {
    let target = GroupId::from_slice(&id.0);
    let ext = lineage_extensions(&pair.alice, &pair.a.p);
    let msg = stage(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::account(),
        &mut pair.alice,
        &pair.a.device,
        target,
        crate::GOTTHARD_SUITE,
        ext,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let mut member = receive(
        &pair.b.p,
        &ALLOW,
        MigrationHistory::account(),
        &mut pair.bob,
        &msg,
        |_, _, _, _| Ok(()),
    )
    .unwrap();
    let committer = confirm(
        &pair.a.p,
        &ALLOW,
        MigrationHistory::account(),
        &mut pair.alice,
        |_, _, _| Ok(()),
    )
    .unwrap();
    let (successor, welcome) = pair.build(&committer).unwrap();
    member
        .resume(&pair.b.p, &welcome, |_| Ok(()))
        .unwrap()
        .unwrap();
    pair.account
        .lineage
        .lock()
        .unwrap()
        .record_successor(&successor, Default::default())
        .unwrap();
    successor
}

#[test]
fn retired_signing_account_denies_archive_before_key_work() {
    let mut pair = Pair::new(false);
    let archived = pair.receiver_space.current_history_key().unwrap();
    let entry = pair
        .receiver_account
        .seal_archive(&pair.b.p, archived, b"info")
        .unwrap();
    retire_account_group(&mut pair);
    let crypto = CountingCrypto::new(pair.a.p.crypto());
    assert_eq!(
        pair.account
            .open_archive(
                &entry,
                pair.a.device.account,
                entry.account_epoch,
                entry.space,
                entry.space_epoch,
                NOW,
                &crypto,
                &mut VecSink::default()
            )
            .err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
}

#[test]
fn escrowed_archive_entry_opens_in_live_and_retired_signing_group() {
    check_escrowed_archive(Pair::new(false), false);
}

#[test]
fn escrowed_successor_archive_opens_before_and_after_second_migration() {
    let mut pair = Pair::new(false);
    let id = SpaceId([97; 32]);
    let successor = retire_account_group_to(&mut pair, id);
    let gid = successor.group_id();
    let lineage = pair.account.lineage.clone();
    let restore = |actor: &Actor, old: &mut Account| {
        let group = MlsGroup::load(actor.p.storage(), gid).unwrap().unwrap();
        let mut history = HistoryChain::new();
        history.insert(crate::history::HistoryKey::current(&group, id, actor.p.crypto()).unwrap());
        let mut account =
            Account::from_recovered(group, id, old.roster().clone(), &actor.device, history, NOW);
        account.lineage = lineage.clone();
        account
    };
    pair.alice = MlsGroup::load(pair.a.p.storage(), gid).unwrap().unwrap();
    pair.bob = MlsGroup::load(pair.b.p.storage(), gid).unwrap().unwrap();
    pair.account = restore(&pair.a, &mut pair.account);
    pair.receiver_account = restore(&pair.b, &mut pair.receiver_account);
    check_escrowed_archive(pair, false);
}

#[test]
fn item_and_archive_agree_on_backfill_after_device_addition() {
    check_escrowed_archive(Pair::new(false), true);
}

fn install_late_backfill(
    observer: &mut crate::roster::RosterView,
    actor: &Actor,
    roster: &crate::roster::DeviceRoster,
    done: TimeSample,
) {
    // Use the same escrow-derived roots on a chain with a real intervening add.
    use crate::roster::{RosterEntry, SignerKind};
    let crypto = actor.p.crypto();
    let extra = Actor::new(actor.device.account);
    let sign =
        |r: crate::roster::DeviceRoster| r.sign(actor.device.signer(), SignerKind::Device).unwrap();
    let mut add = roster.clone();
    add.removals.clear();
    add.devices.push(RosterEntry {
        device: extra.device.id,
        signature_key: extra.device.public_key().to_vec(),
        added_at: done.wall_secs,
    });
    let add = sign(add);
    observer.apply(add.clone(), done, crypto).unwrap();
    assert_eq!(observer.tip().roster.version, add.roster.version);
    let mut backfill = add.roster.clone();
    backfill.version += 1;
    backfill.prev = add.hash(crypto).unwrap();
    backfill.removals = roster.removals.clone();
    observer.apply(sign(backfill), done, crypto).unwrap();
}

fn check_live_backfill(
    reader: &mut Account,
    space: &Space,
    item: &SealedItem,
    covered: &crate::history::ArchiveEntry,
    proofs: &crate::authorship::RemovalProofs,
    done: TimeSample,
    provider: &Provider,
) {
    use crate::authorship::AuthorDirectory;
    let crypto = CountingCrypto::new(provider.crypto());
    let mut sink = VecSink::default();
    let key = space.current_history_key().unwrap();
    let membership = space.membership_at_current_epoch().unwrap();
    let authority = reader.content_read_authority([space]).unwrap();
    let missing = crate::authorship::RemovalProofs::new();
    for (now, proofs, expected) in [
        (done, proofs, Some(CoreError::AuthorRemovedUnsealed)),
        (advance(done), &missing, Some(CoreError::AuthorNotCovered)),
        (advance(done), proofs, None),
    ] {
        crypto.reset();
        let mut roster = reader.roster().with_proofs(proofs);
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &membership,
        }
        .for_content(authority.clone());
        let opened = item::open_item_with_ref(
            item,
            &item.trusted_ref(),
            space.history(),
            &mut dir,
            now,
            &crypto,
            &mut sink,
        );
        if expected.is_none() {
            assert_eq!(opened.unwrap().as_slice(), b"before loss");
        } else {
            assert_eq!(opened.err(), expected);
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        }
        crypto.reset();
        let archive = reader.open_archive_with_proofs(
            covered,
            covered.author.account,
            covered.account_epoch,
            key.space,
            key.epoch,
            proofs,
            now,
            &crypto,
            &mut sink,
        );
        if expected.is_none() {
            assert_eq!(archive.unwrap().0.as_bytes(), key.as_bytes());
        } else {
            assert_eq!(archive.err(), expected);
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        }
    }
}

fn check_escrowed_archive(mut pair: Pair, intervening_add: bool) {
    use crate::{account::ArchiveIndexProof, frontier, recovery::*};
    let key = pair.receiver_space.current_history_key().unwrap().clone();
    let author = pair.receiver_account.author_ref();
    let (covered, hash) = pair
        .receiver_account
        .seal_archive_with_hash(&pair.b.p, &key, b"covered")
        .unwrap();
    let item = intervening_add.then(|| {
        pair.receiver_account
            .seal_item(
                &key,
                ItemId([8; 16]),
                1,
                ContentType::File,
                b"before loss",
                &pair.b.p,
            )
            .unwrap()
    });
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
    // The same signing key and both epoch labels remain valid on this later entry.
    let late = pair
        .receiver_account
        .seal_archive(&pair.b.p, &key, b"after seal")
        .unwrap();
    let actor = Actor::new(author.account);
    let crypto = CountingCrypto::new(actor.p.crypto());
    let mut sink = VecSink::default();
    let initial: Vec<_> = pair.receiver_account.roster().history().cloned().collect();
    let (proposal, _) =
        start_recovery(&actor.p, &pair.recovery_code, &initial, &actor.device, NOW).unwrap();
    let immediate = open_immediate_seal(
        &pair.recovery_code,
        &seals.immediate,
        author.account,
        &crypto,
    )
    .unwrap();
    let request =
        EscrowRequest::for_recovery(author.account, &immediate, &proposal, &crypto).unwrap();
    let mut view = observe_recovery(&initial, proposal, NOW, &crypto, &mut sink).unwrap();
    let done = advance(NOW);
    let (mut reader, _) = complete_recovery(
        &actor.p,
        &actor.device,
        &mut view,
        &[],
        &immediate.group_info,
        immediate.account_group,
        immediate.account_epoch,
        done,
    )
    .unwrap();
    reader.begin_escrow(request).unwrap();
    reader
        .store_released_share(request.account_epoch, &seals.escrow.share)
        .unwrap();
    let released = reader
        .open_escrowed_index(
            &pair.recovery_code,
            &seals.history,
            &immediate,
            done,
            &crypto,
            &mut sink,
        )
        .unwrap();
    let mut observer = reader.roster().clone();
    let update = reader
        .propose_released_removals(
            &released,
            &entries,
            &[(author.device, hash)],
            done,
            &crypto,
            &mut sink,
        )
        .unwrap();
    reader.install_at_once(update.roster.clone(), done, &crypto);
    let mature = advance(done);
    let manifest = &update
        .manifests
        .iter()
        .find(|(device, _)| *device == author.device)
        .unwrap()
        .1;
    let inclusion_for = |object| {
        let index = manifest
            .pages(author.account, author.device)
            .flat_map(|p| p.hashes)
            .position(|v| v == object)
            .unwrap();
        frontier::prove(manifest, index as u64, &crypto).unwrap()
    };
    let inclusion = inclusion_for(hash);
    reader.history_mut().insert(released.history_key().clone());
    if let Some(item) = item {
        install_late_backfill(&mut observer, &actor, &update.roster.roster, done);
        *reader.roster() = observer;
        use crate::authorship::{self, RemovalProofs, SignedKind};
        let item_hash = authorship::object_hash(
            SignedKind::Item,
            &item.header.tls_serialize_detached().unwrap(),
            authorship::ciphertext_hash(&item.nonce, &item.ct, &crypto).unwrap(),
            author,
            &crypto,
        )
        .unwrap();
        let proofs = RemovalProofs::from([
            (item_hash, inclusion_for(item_hash)),
            (hash, inclusion.clone()),
        ]);
        check_live_backfill(
            &mut reader,
            &pair.receiver_space,
            &item,
            &covered,
            &proofs,
            done,
            &actor.p,
        );
    }
    reader.roster().effective(mature);
    let proof = ArchiveIndexProof {
        released: &released,
        inclusion: &inclusion,
        removal: None,
    };
    let mut pages: Vec<_> = reader
        .roster()
        .history()
        .map(|v| v.tls_serialize_detached().unwrap())
        .collect();
    pages.reverse();
    let proofs = crate::authorship::RemovalProofs::from([(hash, inclusion.clone())]);
    let mut installed_successor = None;
    for retired in [false, true] {
        if retired {
            let successor = retire_account_group(&mut pair);
            reader
                .lineage
                .lock()
                .unwrap()
                .record_successor(&successor, Default::default())
                .unwrap();
            installed_successor = Some(successor);
        }
        // The ordinary archive API accepts the device-signed escrow backfill for a
        // live group. A retired signing group additionally requires the group-bound token.
        crypto.reset();
        let without_token = reader.open_archive_with_proofs(
            &covered,
            author.account,
            covered.account_epoch,
            key.space,
            key.epoch,
            &proofs,
            mature,
            &crypto,
            &mut sink,
        );
        if retired {
            assert_eq!(without_token.err(), Some(CoreError::AuthorNotCovered));
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        } else {
            assert_eq!(without_token.unwrap().0.as_bytes(), key.as_bytes());
        }
        if retired {
            // Same group and device key, but a reader whose verified roster does
            // not contain the recovery cannot borrow its escrow authority.
            let mut stale: Vec<_> = pair
                .account
                .roster()
                .history()
                .map(|r| r.tls_serialize_detached().unwrap())
                .collect();
            stale.reverse();
            crypto.reset();
            assert_eq!(
                pair.account
                    .open_archive_with_released_index(
                        &covered,
                        covered.account_epoch,
                        key.space,
                        key.epoch,
                        &proof,
                        &stale,
                        mature,
                        &crypto,
                        &mut sink
                    )
                    .err(),
                Some(CoreError::RemovalSealNotEscrowed)
            );
            assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        }
        for (entry, expected) in [
            (&covered, Ok(b"covered".to_vec())),
            (&late, Err(CoreError::AuthorNotCovered)),
        ] {
            crypto.reset();
            let result = reader
                .open_archive_with_released_index(
                    entry,
                    entry.account_epoch,
                    key.space,
                    key.epoch,
                    &proof,
                    &pages,
                    mature,
                    &crypto,
                    &mut sink,
                )
                .map(|(opened, info)| {
                    assert_eq!(opened.as_bytes(), key.as_bytes());
                    info
                });
            assert_eq!(result, expected);
            if result.is_err() {
                assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
            }
        }
        // Supply the correct removal proof separately. A bad escrow proof must
        // still reject even when the removal commitment and signature are genuine.
        let mut wrong = inclusion.clone();
        wrong.index = manifest.count();
        let wrong_proof = ArchiveIndexProof {
            released: &released,
            inclusion: &wrong,
            removal: Some(&inclusion),
        };
        crypto.reset();
        assert_eq!(
            reader
                .open_archive_with_released_index(
                    &covered,
                    covered.account_epoch,
                    key.space,
                    key.epoch,
                    &wrong_proof,
                    &pages,
                    mature,
                    &crypto,
                    &mut sink
                )
                .err(),
            Some(CoreError::AuthorNotCovered)
        );
        assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
    }
    let mut committer = installed_successor.unwrap();
    let (_, welcome, _) = committer
        .add_members(
            &pair.a.p,
            pair.a.device.signer(),
            &[actor.device.key_package(&actor.p).unwrap()],
        )
        .unwrap();
    committer.merge_pending_commit(&pair.a.p).unwrap();
    let (staged, guard) = crate::wire::stage_welcome(
        &actor.p,
        &encode(&welcome).unwrap(),
        crate::MAX_DEVICES_PER_ACCOUNT,
    )
    .unwrap();
    let successor = staged.into_group(&actor.p).unwrap();
    guard.consume();
    let id = SpaceId::from_group_id(successor.group_id()).unwrap();
    let table = reader.lineage.clone();
    let mut successor_reader = Account::from_recovered(
        successor,
        id,
        reader.roster().clone(),
        &actor.device,
        HistoryChain::new(),
        mature,
    );
    crypto.reset();
    // Its authenticated successor GroupContext only marks an unopened predecessor.
    assert_eq!(
        successor_reader
            .open_archive_with_released_index(
                &covered,
                covered.account_epoch,
                key.space,
                key.epoch,
                &proof,
                &pages,
                mature,
                &crypto,
                &mut sink
            )
            .err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
    successor_reader.lineage = table;
    let (opened, info) = successor_reader
        .open_archive_with_released_index(
            &covered,
            covered.account_epoch,
            key.space,
            key.epoch,
            &proof,
            &pages,
            mature,
            &crypto,
            &mut sink,
        )
        .unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    assert_eq!(info, b"covered");
}

#[test]
fn plain_successor_archive_open_rejects_predecessor_at_same_epoch_before_key_work() {
    let mut pair = Pair::new(false);
    let key = pair.receiver_space.current_history_key().unwrap().clone();
    let mut old = pair
        .receiver_account
        .seal_archive(&pair.b.p, &key, b"old")
        .unwrap();
    // Check genesis -> successor, then two distinct migrated groups. Both
    // comparisons use the same account and overlapping numeric epoch.
    for id in [SpaceId([98; 32]), SpaceId([99; 32])] {
        let successor = retire_account_group_to(&mut pair, id);
        pair.alice = MlsGroup::load(pair.a.p.storage(), successor.group_id())
            .unwrap()
            .unwrap();
        pair.bob = MlsGroup::load(pair.b.p.storage(), successor.group_id())
            .unwrap()
            .unwrap();
        let fresh = crate::history::HistoryKey::current(&successor, id, pair.a.p.crypto()).unwrap();
        assert_eq!(old.account_epoch, fresh.epoch);
        let mut history = HistoryChain::new();
        history.insert(fresh);
        let mut reader = Account::from_recovered(
            successor,
            id,
            pair.account.roster().clone(),
            &pair.a.device,
            history,
            NOW,
        );
        reader.lineage = pair.account.lineage.clone();
        let crypto = CountingCrypto::new(pair.a.p.crypto());
        let mut sink = VecSink::default();
        let result = reader.open_archive(
            &old,
            pair.a.device.account,
            old.account_epoch,
            key.space,
            key.epoch,
            NOW,
            &crypto,
            &mut sink,
        );
        assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
        assert_eq!(result.err(), Some(CoreError::AuthorSignatureInvalid));
        let local = reader.seal_archive(&pair.a.p, &key, b"successor").unwrap();
        let (opened, info) = reader
            .open_archive(
                &local,
                pair.a.device.account,
                local.account_epoch,
                key.space,
                key.epoch,
                NOW,
                &crypto,
                &mut sink,
            )
            .unwrap();
        assert_eq!(info, b"successor");
        assert_eq!(opened.as_bytes(), key.as_bytes());
        old = local;
    }
}
