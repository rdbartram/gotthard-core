use super::*;
use crate::history::{bridge::BridgeEpoch, walk::*, HistoryChain, WrapVerification};
use crate::space::{HistoryAccess, SpaceRule};
use std::collections::BTreeMap;

#[derive(Default)]
struct Epochs(BTreeMap<(SpaceId, u64), BridgeEpoch>);
impl MembershipHistory for Epochs {
    fn epoch(&self, id: SpaceId, n: u64) -> Option<&BridgeEpoch> {
        self.0.get(&(id, n))
    }
}
#[derive(Default)]
struct Blobs {
    bridges: BTreeMap<SpaceId, Vec<u8>>,
    wraps: BTreeMap<(SpaceId, u64), Vec<u8>>,
    tables: BTreeMap<SpaceId, Vec<u8>>,
    proofs: BTreeMap<(SpaceId, [u8; 32]), Vec<u8>>,
    bridge_requests: usize,
    wrap_requests: usize,
}
impl LineageBlobs for Blobs {
    fn bridges(&mut self, id: SpaceId) -> Result<Vec<Vec<u8>>, CoreError> {
        self.bridge_requests += 1;
        Ok(self.bridges.get(&id).cloned().into_iter().collect())
    }
    fn wraps(&mut self, id: SpaceId, n: u64) -> Result<Vec<Vec<u8>>, CoreError> {
        self.wrap_requests += 1;
        Ok(self.wraps.get(&(id, n)).cloned().into_iter().collect())
    }
}
impl LineageProofBlobs for Blobs {
    fn author_page(&mut self, id: SpaceId, n: u64) -> Option<Vec<u8>> {
        (n == 0).then(|| self.tables.get(&id).cloned()).flatten()
    }
    fn ordinary_proof(&mut self, id: SpaceId, hash: [u8; 32]) -> Option<Vec<u8>> {
        self.proofs.get(&(id, hash)).cloned()
    }
}

fn space_at(p: &Provider, dev: &Device, id: SpaceId) -> Space {
    let group = loaded(p, &[id]).unwrap().pop().unwrap();
    let rule = crate::space::SpaceRule::read(group.extensions(), id).unwrap();
    Space::from_admitted_group(group, id, rule, dev, NOW, p).unwrap()
}

fn migrate(
    pair: &mut Pair,
    id: SpaceId,
    epochs: &mut Epochs,
    blobs: &mut Blobs,
) -> MigrationPublication {
    let old = BridgeEpoch::from_space(&pair.sender_space).unwrap();
    epochs.0.insert(old.position(), old);
    let (page, _) = retire_to(pair, id, 0);
    let successor = space_at(&pair.a.p, &pair.a.device, id);
    let first = BridgeEpoch::from_space(&successor).unwrap();
    let mut authors = pair.account.roster().clone();
    let publication = pair
        .account
        .prepare_migration_publication(
            &pair.sender_space,
            &successor,
            &first,
            &pair.a.device,
            false,
            &BridgePermission(&ALLOW),
            &mut authors,
            NOW,
            &mut VecSink::default(),
            &pair.a.p,
        )
        .unwrap();
    if let Some(bridge) = publication.bridge() {
        blobs.bridges.insert(id, bridge.as_bytes().to_vec());
    }
    epochs.0.insert(first.position(), first);
    blobs.tables.insert(id, page);
    pair.sender_space = successor;
    pair.receiver_space = space_at(&pair.b.p, &pair.b.device, id);
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
    publication
}

fn late_join(pair: &mut Pair, blobs: &mut Blobs) -> (Actor, Account, Space) {
    let actor = Actor::new(AccountId([63; 32]));
    let (code, pk) = crate::generate_recovery_key(&actor.p).unwrap();
    let seal = code
        .seal_keypair(actor.device.account, actor.p.crypto())
        .unwrap()
        .public;
    let (mut account, _) = Account::create(&actor.p, &actor.device, pk, seal, None, NOW).unwrap();
    let commit = pair
        .sender_space
        .add_person(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            account.roster(),
            vec![actor.device.key_package(&actor.p).unwrap()],
            NOW,
        )
        .unwrap();
    if let Some(w) = commit.history_wrap {
        blobs
            .wraps
            .insert((w.space, w.to_epoch), w.tls_serialize_detached().unwrap());
    }
    let mut rosters = BTreeMap::from([
        (pair.a.device.account, pair.account.roster().clone()),
        (actor.device.account, account.roster().clone()),
    ]);
    pair.receiver_space
        .process(&pair.b.p, &commit.commit, &mut rosters, NOW)
        .unwrap();
    let joined = Space::join(
        &actor.p,
        &actor.device,
        &commit.welcome.unwrap(),
        &mut rosters,
        NOW,
    )
    .unwrap();
    (actor, account, joined)
}

#[test]
fn late_allow_join_reads_predecessor() {
    late_read(false);
}
#[test]
fn withheld_bridge_or_author_page_does_not_poison_retry() {
    late_read(true);
}

fn late_read(withhold: bool) {
    let mut pair = Pair::new(true);
    let mut epochs = Epochs::default();
    let mut blobs = Blobs::default();
    let item = publish(&pair).item;
    let hash = crate::authorship::object_hash(
        crate::authorship::SignedKind::Item,
        &item.header.tls_serialize_detached().unwrap(),
        crate::authorship::ciphertext_hash(&item.nonce, &item.ct, pair.a.p.crypto()).unwrap(),
        pair.account.author_ref(),
        pair.a.p.crypto(),
    )
    .unwrap();
    let old = item.header.space;
    let id = SpaceId([96; 32]);
    migrate(&mut pair, id, &mut epochs, &mut blobs);
    let manifest = pair
        .account
        .retirement_seals(old)
        .unwrap()
        .unwrap()
        .ordinary();
    let index = manifest
        .pages()
        .flat_map(|(_, p)| p)
        .position(|h| *h == hash)
        .unwrap();
    blobs.proofs.insert(
        (id, hash),
        manifest
            .prove(index as u64, pair.a.p.crypto())
            .unwrap()
            .tls_serialize_detached()
            .unwrap(),
    );
    let (late, account, joined) = late_join(&mut pair, &mut blobs);
    assert!(joined.history().get(id, 1).is_none());
    let key = historical_key(&mut pair);
    let mut roster = pair.account.roster().clone();
    let membership = joined.membership_at_current_epoch().unwrap();
    let mut sink = VecSink::default();
    let crypto = late.p.crypto();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &membership,
        }
        .for_content(account.content_read_authority([&joined]).unwrap()),
        now: NOW,
        sink: &mut sink,
    };
    let mut walker = LineageWalker::new(&account, &joined, old, item.header.epoch, crypto).unwrap();
    let mut chain = HistoryChain::new();
    let permit = BridgePermission(&ALLOW);
    assert_eq!(
        walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
        Ok(LineageStep::More)
    );
    if withhold {
        for missing in [(old, item.header.epoch), (id, 1)] {
            let epoch = epochs.0.remove(&missing).unwrap();
            assert_eq!(
                walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
                Ok(LineageStep::MissingMembership {
                    space: missing.0,
                    epoch: missing.1
                })
            );
            assert_eq!(blobs.bridge_requests, 0);
            assert!(chain.get(old, item.header.epoch).is_none());
            epochs.0.insert(missing, epoch);
        }
        let bridge = blobs.bridges.remove(&id).unwrap();
        assert_eq!(
            walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
            Ok(LineageStep::MissingBridge { successor: id })
        );
        blobs.bridges.insert(id, vec![0; 64]);
        assert_eq!(
            walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
            Err(CoreError::HistoryWrapInvalid)
        );
        assert!(chain.get(old, item.header.epoch).is_none());
        assert_eq!(
            account.historical_context(old).err(),
            Some(CoreError::MigrationRejected)
        );
        blobs.bridges.insert(id, bridge);
    }
    assert_eq!(
        walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
        Ok(LineageStep::Done)
    );
    let mut scratch = [0; 160];
    if withhold {
        let page = blobs.tables.remove(&id).unwrap();
        assert_eq!(
            account
                .fetch_historical_authors(old, &mut blobs, &mut scratch, crypto)
                .err(),
            Some(CoreError::AuthorUnknown)
        );
        assert_eq!(
            item.verify_author(&mut check.authors, NOW, crypto, check.sink),
            Err(CoreError::AuthorNotCovered)
        );
        blobs.tables.insert(id, page);
    }
    let table = account
        .fetch_historical_authors(old, &mut blobs, &mut scratch, crypto)
        .unwrap();
    let proof = account
        .fetch_lineage_inclusion(old, hash, &mut blobs, crypto)
        .unwrap();
    check.authors.retired = Some(RetiredReadEvidence {
        membership: &table,
        key: &key,
        coverage: ObjectCoverage::Ordinary(&proof),
    });
    assert_eq!(
        item::open_item_with_ref(
            &item,
            &item.trusted_ref(),
            &chain,
            &mut check.authors,
            NOW,
            crypto,
            check.sink
        )
        .unwrap()
        .as_slice(),
        b"item"
    );
}

fn change_rule(pair: &mut Pair, access: HistoryAccess) -> crate::space::SpaceCommit {
    let commit = pair
        .sender_space
        .change_rule(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            SpaceRule {
                history_for_new_people: access,
            },
        )
        .unwrap();
    deliver(pair, &commit);
    commit
}

fn deliver(pair: &mut Pair, commit: &crate::space::SpaceCommit) {
    let mut rosters = BTreeMap::from([(pair.a.device.account, pair.account.roster().clone())]);
    pair.receiver_space
        .process(&pair.b.p, &commit.commit, &mut rosters, NOW)
        .unwrap();
    let id = pair.sender_space.id();
    pair.alice = loaded(&pair.a.p, &[id]).unwrap().pop().unwrap();
    pair.bob = loaded(&pair.b.p, &[id]).unwrap().pop().unwrap();
}

#[test]
fn deny_join_cannot_bridge_but_own_device_can_use_archive() {
    let mut pair = Pair::new(true);
    change_rule(&mut pair, HistoryAccess::Deny);
    let old = pair.sender_space.current_history_key().unwrap().clone();
    let mut epochs = Epochs::default();
    let mut blobs = Blobs::default();
    let id = SpaceId([97; 32]);
    let publication = migrate(&mut pair, id, &mut epochs, &mut blobs);
    assert!(publication.bridge().is_none());
    let (late, account, joined) = late_join(&mut pair, &mut blobs);
    let mut walker =
        LineageWalker::new(&account, &joined, old.space, old.epoch, late.p.crypto()).unwrap();
    let mut roster = pair.account.roster().clone();
    let mut sink = VecSink::default();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &[],
        }
        .for_content(account.content_read_authority([&joined]).unwrap()),
        now: NOW,
        sink: &mut sink,
    };
    let mut chain = HistoryChain::new();
    assert_eq!(
        walker.next_page(
            &mut blobs,
            &epochs,
            &BridgePermission(&ALLOW),
            &mut check,
            &mut chain,
            late.p.crypto()
        ),
        Ok(LineageStep::Denied)
    );
    assert_eq!((blobs.wrap_requests, blobs.bridge_requests), (0, 0));
    assert!(chain.get(old.space, old.epoch).is_none());
    let entry = publication.archive();
    let (opened, _) = pair
        .receiver_account
        .open_archive(
            entry,
            pair.a.device.account,
            entry.account_epoch,
            old.space,
            old.epoch,
            NOW,
            pair.b.p.crypto(),
            &mut sink,
        )
        .unwrap();
    assert_eq!(opened.as_bytes(), old.as_bytes());
}

#[test]
fn eight_hops_allowed_ninth_and_cycles_rejected() {
    let mut pair = Pair::new(true);
    let mut epochs = Epochs::default();
    let mut blobs = Blobs::default();
    let old = pair.sender_space.current_history_key().unwrap().clone();
    for n in 0..crate::limits::MAX_BRIDGE_DEPTH {
        migrate(
            &mut pair,
            SpaceId([100 + n as u8; 32]),
            &mut epochs,
            &mut blobs,
        );
    }
    let (late, account, joined) = late_join(&mut pair, &mut blobs);
    let mut walker =
        LineageWalker::new(&account, &joined, old.space, old.epoch, late.p.crypto()).unwrap();
    let membership = joined.membership_at_current_epoch().unwrap();
    let mut roster = pair.account.roster().clone();
    let mut sink = VecSink::default();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &membership,
        }
        .for_content(account.content_read_authority([&joined]).unwrap()),
        now: NOW,
        sink: &mut sink,
    };
    let mut chain = HistoryChain::new();
    for page in 0..=8 {
        let step = walker.next_page(
            &mut blobs,
            &epochs,
            &BridgePermission(&ALLOW),
            &mut check,
            &mut chain,
            late.p.crypto(),
        );
        assert_eq!(
            step,
            Ok(if page == 8 {
                LineageStep::Done
            } else {
                LineageStep::More
            }),
            "page {page}"
        );
    }
    assert_eq!(
        chain.get(old.space, old.epoch).unwrap().as_bytes(),
        old.as_bytes()
    );
    assert_eq!((blobs.wrap_requests, blobs.bridge_requests), (1, 8));
    let bytes = &joined
        .mls_group()
        .extensions()
        .unknown(crate::space::LINEAGE)
        .unwrap()
        .0;
    let current = Lineage::decode_exact(bytes).unwrap();
    let ninth = Lineage {
        fields: current.fields,
        prev_lineage: Some(bytes),
    };
    let mut outer = ninth.fields.tls_serialize_detached().unwrap();
    outer[..32].copy_from_slice(&joined.id().0);
    outer.push(1);
    tls_codec::VLByteSlice(bytes)
        .tls_serialize(&mut outer)
        .unwrap();
    assert_eq!(
        Lineage::decode_for(&outer, Some(SpaceId([110; 32]))).err(),
        Some(CoreError::Codec)
    );
    assert_eq!(
        Lineage::decode_for(bytes, Some(old.space)).err(),
        Some(CoreError::Codec)
    );
}

#[test]
fn two_migrations_stop_at_old_deny_break() {
    let mut pair = Pair::new(true);
    let mut blobs = Blobs::default();
    let mut epochs = Epochs::default();
    change_rule(&mut pair, HistoryAccess::Deny);
    let (visitor, _, _) = late_join(&mut pair, &mut blobs);
    let floor = pair.sender_space.current_history_key().unwrap().clone();
    assert!(!blobs.wraps.contains_key(&(floor.space, floor.epoch)));
    let remove = pair
        .sender_space
        .remove_person(
            &pair.a.p,
            &pair.a.device,
            pair.account.author_ref().roster_version,
            visitor.device.account,
        )
        .unwrap();
    deliver(&mut pair, &remove);
    let allow = change_rule(&mut pair, HistoryAccess::Allow);
    for w in [remove.history_wrap.unwrap(), allow.history_wrap.unwrap()] {
        pair.account
            .record_published_wrap(&w, pair.a.p.crypto())
            .unwrap();
        blobs
            .wraps
            .insert((w.space, w.to_epoch), w.tls_serialize_detached().unwrap());
    }
    let cutoff = pair.sender_space.epoch();
    let mid = SpaceId([92; 32]);
    migrate(&mut pair, mid, &mut epochs, &mut blobs);
    migrate(&mut pair, SpaceId([93; 32]), &mut epochs, &mut blobs);
    let (late, account, joined) = late_join(&mut pair, &mut blobs);
    let key = historical_key(&mut pair);
    let mut roster = pair.account.roster().clone();
    let membership = joined.membership_at_current_epoch().unwrap();
    let crypto = late.p.crypto();
    let mut walker = LineageWalker::new(&account, &joined, floor.space, 0, crypto).unwrap();
    let mut sink = VecSink::default();
    let mut check = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &membership,
        }
        .for_content(account.content_read_authority([&joined]).unwrap()),
        now: NOW,
        sink: &mut sink,
    };
    let mut chain = HistoryChain::new();
    let permit = BridgePermission(&ALLOW);
    for _ in 0..3 {
        assert_eq!(
            walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
            Ok(LineageStep::More)
        );
    }
    assert_eq!(walker.cursor(), (floor.space, cutoff));
    let mut scratch = [0; 160];
    let table = account
        .fetch_historical_authors(floor.space, &mut blobs, &mut scratch, crypto)
        .unwrap();
    let manifest = pair
        .account
        .retirement_seals(floor.space)
        .unwrap()
        .unwrap()
        .ordinary();
    let proofs = manifest
        .pages()
        .flat_map(|(_, p)| p)
        .enumerate()
        .map(|(i, h)| (*h, manifest.prove(i as u64, crypto).unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(proofs.len(), 2);
    let evidence = proofs
        .iter()
        .map(|(h, p)| {
            (
                *h,
                RetiredReadEvidence {
                    membership: &table,
                    key: &key,
                    coverage: ObjectCoverage::Ordinary(p),
                },
            )
        })
        .collect();
    check.authors = check.authors.with_retired_objects(&evidence);
    for _ in floor.epoch..cutoff {
        assert_eq!(
            walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
            Ok(LineageStep::More)
        );
    }
    assert_eq!(
        chain.get(floor.space, floor.epoch).unwrap().as_bytes(),
        floor.as_bytes()
    );
    assert_eq!(
        walker.next_page(&mut blobs, &epochs, &permit, &mut check, &mut chain, crypto),
        Ok(LineageStep::MissingWrap {
            space: floor.space,
            epoch: floor.epoch - 1
        })
    );
    assert!(chain.get(floor.space, floor.epoch - 1).is_none());
}

#[test]
fn interrupted_publication_reuploads_the_same_archive_and_bridge() {
    use crate::history::{bridge::HistoryBridge, ArchiveEntry};
    #[derive(Default)]
    struct Upload {
        fail: bool,
        archive: BTreeMap<(AccountId, SpaceId, u64), Vec<u8>>,
        bridge: BTreeMap<(SpaceId, crate::DeviceId), Vec<u8>>,
    }
    impl MigrationHistorySink for Upload {
        fn put_archive(
            &mut self,
            account: AccountId,
            entry: &ArchiveEntry,
        ) -> Result<(), CoreError> {
            self.archive.insert(
                (account, entry.space, entry.space_epoch),
                entry.tls_serialize_detached().unwrap(),
            );
            Ok(())
        }
        fn put_bridge(
            &mut self,
            id: SpaceId,
            signer: crate::DeviceId,
            bridge: &HistoryBridge,
        ) -> Result<(), CoreError> {
            if self.fail {
                return Err(CoreError::StatePendingCommit);
            }
            self.bridge.insert((id, signer), bridge.as_bytes().to_vec());
            Ok(())
        }
    }
    let mut pair = Pair::new(true);
    let old = (
        pair.a.device.account,
        pair.sender_space.id(),
        pair.sender_space.epoch(),
    );
    let id = SpaceId([98; 32]);
    let batch = migrate(&mut pair, id, &mut Epochs::default(), &mut Blobs::default());
    let mut upload = Upload {
        fail: true,
        ..Default::default()
    };
    assert_eq!(
        batch.publish_migration_history(&mut upload),
        Err(CoreError::StatePendingCommit)
    );
    let archive = upload.archive[&old].clone();
    assert!(upload.bridge.is_empty());
    upload.fail = false;
    for _ in 0..2 {
        batch.publish_migration_history(&mut upload).unwrap();
        assert_eq!(upload.archive.len(), 1);
        assert_eq!(upload.archive[&old], archive);
        assert_eq!(upload.bridge.len(), 1);
        assert_eq!(
            upload.bridge[&(id, pair.a.device.id)],
            batch.bridge().unwrap().as_bytes()
        );
    }
}

#[test]
fn stale_successor_cannot_publish_and_authorized_repair_can() {
    let mut pair = Pair::new(true);
    let old = space_at(&pair.a.p, &pair.a.device, pair.sender_space.id());
    let mut blobs = Blobs::default();
    let mut epochs = Epochs::default();
    let id = SpaceId([99; 32]);
    migrate(&mut pair, id, &mut epochs, &mut blobs);
    let stale = space_at(&pair.a.p, &pair.a.device, id);
    late_join(&mut pair, &mut blobs);
    let mut authors = pair.account.roster().clone();
    let first = epochs.epoch(id, 1).unwrap();
    let mut prepare = |space, repair| {
        pair.account.prepare_migration_publication(
            &old,
            space,
            first,
            &pair.a.device,
            repair,
            &BridgePermission(&ALLOW),
            &mut authors,
            NOW,
            &mut VecSink::default(),
            &pair.a.p,
        )
    };
    assert_eq!(
        prepare(&stale, false).err(),
        Some(CoreError::MigrationRejected)
    );
    assert_eq!(
        prepare(&pair.sender_space, false).err(),
        Some(CoreError::SuccessorForkDetected)
    );
    assert!(prepare(&pair.sender_space, true)
        .unwrap()
        .bridge()
        .is_some());
}
