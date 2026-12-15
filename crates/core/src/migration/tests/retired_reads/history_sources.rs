use super::*;
use crate::{
    authorship::SpaceMembershipInterval,
    history::{wrap, HistoryChain, HistoryKey, HistoryWalker, WrapVerification},
};

#[test]
fn retired_wrap_rejection_yields_no_key() {
    let mut pair = Pair::new(true);
    let newest = pair.sender_space.current_history_key().unwrap().clone();
    let older = HistoryKey::from_bytes(newest.space, newest.epoch - 1, [5; 32]);
    let unindexed = wrap(
        &older,
        &newest,
        &pair.a.p,
        pair.a.device.signer(),
        pair.account.author_ref(),
    )
    .unwrap();
    let membership =
        [SpaceMembershipInterval::at_group_epoch(&pair.alice, pair.a.device.account).unwrap()];
    retire(&mut pair);
    let crypto = CountingCrypto::new(pair.b.p.crypto());
    let mut sink = VecSink::default();
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: pair.receiver_account.roster(),
            membership: &membership,
        }
        .for_content(authority),
        now: NOW,
        sink: &mut sink,
    };
    let wraps = [unindexed];
    let mut walker = HistoryWalker::new(newest.clone(), &wraps, older.epoch).unwrap();
    assert_eq!(
        walker.next_page(&crypto, &mut check).err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert_eq!(walker.cursor_epoch(), newest.epoch);
    let mut cache = HistoryChain::new();
    assert_eq!(
        walker.next_page_into(&mut cache, &crypto, &mut check).err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert!(cache.get(older.space, older.epoch).is_none());
    assert_eq!(walker.cursor_epoch(), newest.epoch);
    assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
}

use crate::history::{
    bridge::signed::{BridgeEpoch, CheckedLineage, Publication},
    ArchiveEntry,
};

pub(super) struct HistorySources {
    old: BridgeEpoch,
    cached: HistoryKey,
    archive: ArchiveEntry,
}

impl HistorySources {
    pub(super) fn capture(pair: &Pair) -> Self {
        let cached = pair.sender_space.current_history_key().unwrap().clone();
        let info = pair
            .sender_space
            .export_group_info(&pair.a.p, &pair.a.device)
            .unwrap();
        let archive = pair
            .account
            .seal_archive(&pair.a.p, &cached, &info)
            .unwrap();
        Self {
            old: BridgeEpoch::capture(&pair.alice).unwrap(),
            cached,
            archive,
        }
    }

    fn publish_bridge(
        &self,
        pair: &mut Pair,
    ) -> (
        MlsGroup,
        BridgeEpoch,
        HistoryKey,
        crate::history::bridge::HistoryBridge,
    ) {
        let target = SpaceId([88; 32]);
        let successor = loaded(&pair.a.p, &[target]).unwrap().pop().unwrap();
        let first = BridgeEpoch::capture(&successor).unwrap();
        let edge = CheckedLineage::from_successor(&self.old, &first, &successor).unwrap();
        let new = HistoryKey::current(&successor, target, pair.a.p.crypto()).unwrap();
        let mut sink = VecSink::default();
        let mut roster = pair.account.roster().clone();
        let bridge = edge
            .seal(
                Publication::Initial,
                &new,
                &self.cached,
                pair.account.author_ref(),
                pair.a.device.signer(),
                &mut roster,
                &ALLOW,
                NOW,
                &mut sink,
                &pair.a.p,
            )
            .unwrap();
        (successor, first, new, bridge)
    }

    pub(super) fn open(self, pair: &mut Pair) -> [HistoryChain; 3] {
        let (successor, first, new, bridge) = self.publish_bridge(pair);
        let edge = CheckedLineage::from_successor(&self.old, &first, &successor).unwrap();
        let target = new.space;
        let mut roster = pair.receiver_account.roster().clone();
        let mut sink = VecSink::default();
        let bridged = edge
            .open_candidates(
                &[bridge.as_bytes()],
                target,
                &new,
                &mut roster,
                &ALLOW,
                NOW,
                &mut sink,
                pair.b.p.crypto(),
            )
            .unwrap();
        let (archived, _) = pair
            .receiver_account
            .open_archive(
                &self.archive,
                pair.a.device.account,
                self.archive.account_epoch,
                self.cached.space,
                self.cached.epoch,
                NOW,
                pair.b.p.crypto(),
                &mut sink,
            )
            .unwrap();
        [bridged, archived, self.cached].map(|key| {
            let mut chain = HistoryChain::new();
            chain.insert(key);
            chain
        })
    }
}

#[test]
fn retired_coverage_same_via_bridge_archive_or_cache() {
    let mut pair = Pair::new(true);
    let sources = HistorySources::capture(&pair);
    let Published { item, chunks, .. } = publish(&pair);
    let (page, body) = retire(&mut pair);
    let histories = sources.open(&mut pair);
    let key = historical_key(&mut pair);
    let lineage = Lineage::decode_exact(&body).unwrap();
    let crypto = CountingCrypto::new(pair.b.p.crypto());
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, &crypto).unwrap();
    let manifest = pair
        .account
        .retirement_seals(item.header.space)
        .unwrap()
        .unwrap()
        .ordinary();
    let chunk = manifest
        .pages()
        .flat_map(|(_, p)| p)
        .position(|h| *h == chunks.object_hash)
        .unwrap() as u64;
    let correct = manifest.prove(1 - chunk, &crypto).unwrap();
    let other = manifest.prove(chunk, &crypto).unwrap();
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    for history in &histories {
        for (coverage, expected) in [
            (ObjectCoverage::Ordinary(&correct), Ok(b"item".to_vec())),
            (
                ObjectCoverage::Ordinary(&other),
                Err(CoreError::AuthorNotCovered),
            ),
            (
                ObjectCoverage::AwaitingHeldEvidence,
                Err(CoreError::AuthorRemovedUnsealed),
            ),
        ] {
            let mut dir = SpaceAuthorDirectory {
                rosters: pair.receiver_account.roster(),
                membership: &[],
            }
            .for_content(authority.clone());
            dir.retired = Some(RetiredReadEvidence {
                membership: &table,
                key: &key,
                coverage,
            });
            crypto.reset();
            let result = item::open_item_with_ref(
                &item,
                &item.trusted_ref(),
                history,
                &mut dir,
                NOW,
                &crypto,
                &mut VecSink::default(),
            )
            .map(|pt| pt.to_vec());
            assert_eq!(result, expected);
            if result.is_err() {
                assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (0, 0));
            }
        }
    }
}

#[test]
fn preaccepted_exception_is_local_and_hash_exact() {
    use crate::store::StateStore;
    let mut pair = Pair::new(true);
    let sources = HistorySources::capture(&pair);
    let id = pair.sender_space.id();
    let old = pair.receiver_space.current_history_key().unwrap().clone();
    let make = |text: &[u8]| {
        item::seal_item_with_hash(
            &old,
            ItemId([17; 16]),
            1,
            ContentType::File,
            text,
            pair.a.device.signer(),
            pair.account.author_ref(),
            &pair.a.p,
        )
        .unwrap()
    };
    let (item, hash) = make(b"accepted before migration");
    let (sibling, _) = make(b"signed sibling");
    let mut history = HistoryChain::new();
    history.insert(old);
    let mut sink = VecSink::default();
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let mut tracked = pair.receiver_account.lineage_sink(&mut sink);
    let members = pair.receiver_space.membership_at_current_epoch().unwrap();
    let mut dir = SpaceAuthorDirectory {
        rosters: pair.receiver_account.roster(),
        membership: &members,
    }
    .for_content(authority);
    item::open_item_with_ref(
        &item,
        &item.trusted_ref(),
        &history,
        &mut dir,
        NOW,
        pair.b.p.crypto(),
        &mut tracked,
    )
    .unwrap();
    let (page, body) = retire(&mut pair);
    let target = SpaceId([88; 32]);
    let successor = loaded(&pair.b.p, &[target]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(successor.extensions(), target).unwrap();
    let joined =
        Space::from_admitted_group(successor, target, rule, &pair.b.device, NOW, &pair.b.p)
            .unwrap();
    let snapshot = pair
        .receiver_account
        .snapshot_with_spaces(export_storage(&pair.b), &[&joined])
        .unwrap();
    let mut ks = keystore::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, pair.b.device.id);
    let sealed = seal_export(&mut store, None, &snapshot, &pair.b.p).unwrap();
    let imported = Provider::new().unwrap();
    let state = store
        .open_with_inventory(&sealed, imported.crypto(), &mut sink, |bytes, ids| {
            import_storage(&imported, bytes, ids)
        })
        .unwrap();
    let (mut restored, spaces) = Account::from_restored_with_spaces(
        &imported,
        &pair.b.device,
        pair.receiver_account.id(),
        state,
        &[target],
    )
    .unwrap();
    let receipt = restored.local_acceptance(id, hash).unwrap();
    let key = historical_key(&mut pair);
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, imported.crypto()).unwrap();
    let authority = restored.content_read_authority(spaces.values()).unwrap();
    let mut dir = SpaceAuthorDirectory {
        rosters: restored.roster(),
        membership: &[],
    }
    .for_content(authority);
    dir.retired = Some(RetiredReadEvidence {
        membership: &table,
        key: &key,
        coverage: ObjectCoverage::AcceptedHere(&receipt),
    });
    let mut damaged = item.clone();
    damaged.ct[0] ^= 1;
    for (object, expected) in [
        (&item, Ok(b"accepted before migration".to_vec())),
        (&sibling, Err(CoreError::AuthorNotCovered)),
        (&damaged, Err(CoreError::AuthorSignatureInvalid)),
    ] {
        assert_eq!(
            item::open_item_with_ref(
                object,
                &object.trusted_ref(),
                &history,
                &mut dir,
                NOW,
                imported.crypto(),
                &mut sink
            )
            .map(|pt| pt.to_vec()),
            expected
        );
    }
    assert_eq!(
        pair.account.local_acceptance(id, hash).err(),
        Some(CoreError::AuthorNotCovered)
    );
    // A device whose first space state is a successor Welcome starts with no local receipt.
    let late = Actor::new(AccountId([63; 32]));
    let (code, pk) = crate::generate_recovery_key(&late.p).unwrap();
    let seal = code
        .seal_keypair(late.device.account, late.p.crypto())
        .unwrap()
        .public;
    let (mut late_account, _) =
        Account::create(&late.p, &late.device, pk, seal, None, NOW).unwrap();
    let (mut successor, first, new, bridge) = sources.publish_bridge(&mut pair);
    let (_, welcome, _) = successor
        .add_members(
            &pair.a.p,
            pair.a.device.signer(),
            &[late.device.key_package(&late.p).unwrap()],
        )
        .unwrap();
    successor.merge_pending_commit(&pair.a.p).unwrap();
    let mut rosters = std::collections::BTreeMap::from([
        (pair.a.device.account, pair.account.roster().clone()),
        (late.device.account, late_account.roster().clone()),
    ]);
    let joined = Space::join(
        &late.p,
        &late.device,
        &encode(&welcome).unwrap(),
        &mut rosters,
        NOW,
    )
    .unwrap();
    dir.authority = late_account.content_read_authority([&joined]).unwrap();
    assert_eq!(
        item.verify_author(&mut dir, NOW, late.p.crypto(), &mut sink),
        Err(CoreError::MigrationRejected)
    );
    let edge = CheckedLineage::from_successor(&sources.old, &first, joined.mls_group()).unwrap();
    edge.open_and_record(
        &late_account,
        &joined,
        &[bridge.as_bytes()],
        &new,
        &mut rosters,
        &ALLOW,
        NOW,
        &mut sink,
        late.p.crypto(),
    )
    .unwrap();
    assert_eq!(
        late_account.local_acceptance(id, hash).err(),
        Some(CoreError::MigrationRejected)
    );
    // An opened bridge confers no unscoped retirement or local receipt.
    assert_eq!(
        item.verify_author(&mut dir, NOW, imported.crypto(), &mut sink),
        Err(CoreError::MigrationRejected)
    );
    dir.authority = dir.authority.via(joined.id());
    assert_eq!(
        item.verify_author(&mut dir, NOW, imported.crypto(), &mut sink),
        Err(CoreError::AuthorNotCovered)
    );
}

#[test]
fn held_manifest_caps_total_hashes_across_pages() {
    use crate::{authorship::VerifiedHeldManifest, limits::MAX_HELD_MANIFEST_HASHES};
    let mut pair = Pair::new(true);
    let (_, body) = retire(&mut pair);
    let lineage = Lineage::decode_exact(&body).unwrap();
    // Each page fits its individual wire limit. The complete canonical stream exceeds the budget by one.
    let hashes: Vec<_> = (0..=MAX_HELD_MANIFEST_HASHES)
        .map(|i| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
            hash
        })
        .collect();
    let pages = |n| {
        hashes[..n]
            .chunks(4096)
            .enumerate()
            .map(|(i, page)| ((i * 4096) as u64, page))
    };
    assert_eq!(
        VerifiedHeldManifest::verify(&lineage, pages(MAX_HELD_MANIFEST_HASHES), pair.a.p.crypto())
            .err(),
        Some(CoreError::AuthorNotCovered)
    );
    assert_eq!(
        VerifiedHeldManifest::verify(
            &lineage,
            pages(MAX_HELD_MANIFEST_HASHES + 1),
            pair.a.p.crypto()
        )
        .err(),
        Some(CoreError::LimitExceeded {
            what: "held manifest hashes"
        })
    );
}

#[test]
fn covered_wrap_selected_by_hash_in_either_candidate_order() {
    use crate::{authorship::RetiredReadProofs, history::wrap_with_hash};
    let mut pair = Pair::new(true);
    let newest = pair.sender_space.current_history_key().unwrap().clone();
    let older = HistoryKey::from_bytes(newest.space, newest.epoch - 1, [7; 32]);
    let alternative = HistoryKey::from_bytes(older.space, older.epoch, [9; 32]);
    let make = |prior| {
        wrap_with_hash(
            prior,
            &newest,
            &pair.a.p,
            pair.a.device.signer(),
            pair.account.author_ref(),
        )
        .unwrap()
    };
    let (covered, hash) = make(&older);
    let (uncovered, _) = make(&alternative);
    pair.account
        .record_published_wrap(&covered, pair.a.p.crypto())
        .unwrap();
    let (page, body) = retire(&mut pair);
    let key = historical_key(&mut pair);
    let crypto = CountingCrypto::new(pair.b.p.crypto());
    let lineage = Lineage::decode_exact(&body).unwrap();
    let mut scratch = [0; 160];
    let table = verify_author_table([page], &lineage, &mut scratch, &crypto).unwrap();
    let ordinary = pair
        .account
        .retirement_seals(newest.space)
        .unwrap()
        .unwrap()
        .ordinary();
    let index = ordinary
        .pages()
        .flat_map(|(_, p)| p)
        .position(|h| *h == hash)
        .unwrap();
    let proof = ordinary.prove(index as u64, &crypto).unwrap();
    let proofs = RetiredReadProofs::from([(
        hash,
        RetiredReadEvidence {
            membership: &table,
            key: &key,
            coverage: ObjectCoverage::Ordinary(&proof),
        },
    )]);
    let authority = pair
        .receiver_account
        .content_read_authority([&pair.receiver_space])
        .unwrap();
    let mut sink = VecSink::default();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: pair.receiver_account.roster(),
            membership: &[],
        }
        .for_content(authority)
        .with_retired_objects(&proofs),
        now: NOW,
        sink: &mut sink,
    };
    for wraps in [[uncovered.clone(), covered.clone()], [covered, uncovered]] {
        let mut walker = HistoryWalker::new(newest.clone(), &wraps, older.epoch).unwrap();
        let mut into = HistoryChain::new();
        crypto.reset();
        walker
            .next_page_into(&mut into, &crypto, &mut check)
            .unwrap();
        assert_eq!(
            into.get(older.space, older.epoch).unwrap().as_bytes(),
            older.as_bytes()
        );
        assert_eq!((crypto.hkdf_expands(), crypto.aead_decrypts()), (1, 1));
    }
}
