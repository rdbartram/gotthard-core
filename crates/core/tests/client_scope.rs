//! Can two devices of one account get different read access (GOT-51, GOT-52)?
//!
//! Synthetic scenario only: one account with devices A and B, two spaces with ten invented
//! contact records each. Every record has a prior version, sealed before B is set up, and a
//! current version, sealed after B is in. These tests pin what the core does today. They are
//! not the target: GOT-54 decides that.
use gotthard_core::{
    history::{ArchiveEntry, HistoryKey},
    item::{ContentType, SealedItem},
    roster::RosterView,
    space::{HistoryAccess, Space, SpaceRule},
    AccountId,
    AdmissionReason::*,
    CoreError::{self, AdmissionDenied},
    ItemId, SpaceId,
};
use gotthard_testkit::{
    archive_blob_key, item_blob_key, sample, DeliveryServer, HonestServer, TestClient,
};
use openmls::prelude::{tls_codec::Serialize, GroupId, MlsGroup, OpenMlsProvider};
use std::collections::{BTreeMap, BTreeSet};

const T: u64 = 100_000;
const ALLOW: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Allow,
};
const DENY: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Deny,
};
const RECORDS: usize = 10;

type Directory = BTreeMap<AccountId, RosterView>;

fn contact(space: usize, n: usize, version: u32) -> Vec<u8> {
    format!("contact {space}-{n} v{version}: Example Person {n}, +00 000 000 {n:02}").into_bytes()
}

fn encode(sealed: &SealedItem) -> Vec<u8> {
    sealed.tls_serialize_detached().unwrap()
}

/// One record: where it is, and both sealed versions as stored bytes.
struct Record {
    space: SpaceId,
    item: ItemId,
    prior: Vec<u8>,
    current: Vec<u8>,
}

struct World {
    s: HonestServer,
    a: TestClient,
    b: TestClient,
    spaces: [SpaceId; 2],
    records: Vec<Record>,
    /// Version-1 blobs served to B before A replaced them with version 2.
    prior_served: usize,
    /// A's own key for the epoch the prior versions were sealed in, per space.
    prior_keys: Vec<HistoryKey>,
}

/// A creates two spaces and seals the prior versions. Then B is set up and brought into both
/// spaces, and A seals the current versions.
fn world(rule: SpaceRule) -> World {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let spaces = [a.create_space(&mut s, rule), a.create_space(&mut s, rule)];
    let mut records = Vec::new();
    let mut prior_keys = Vec::new();
    for (i, &space) in spaces.iter().enumerate() {
        prior_keys.push(a.spaces[&space].current_history_key().unwrap().clone());
        for n in 0..RECORDS {
            let item = a.post_item(&mut s, space, &contact(i, n, 1));
            let prior = s.get_blob(&item_blob_key(space, item)).unwrap();
            records.push(Record {
                space,
                item,
                prior,
                current: Vec::new(),
            });
        }
        a.update_space(&mut s, space).unwrap();
    }
    let mut b = a.add_own_device(&mut s, sample(T));
    let account = a.device.account;
    // A's sync_person sends a Welcome for each space. B processes it on sync
    // and publishes a fresh key package for the next Add.
    b.sync(&mut s, sample(T)).unwrap();
    for &space in &spaces {
        a.sync(&mut s, sample(T)).unwrap();
        if !b.spaces.contains_key(&space) {
            let mut list = a.account.roster().clone();
            a.sync_person(&mut s, space, account, &mut list, sample(T))
                .unwrap();
            b.sync(&mut s, sample(T)).unwrap();
        }
    }
    a.sync(&mut s, sample(T)).unwrap();
    assert!(spaces.iter().all(|id| b.spaces.contains_key(id)));
    let mut prior_served = 0;
    for (i, &space) in spaces.iter().enumerate() {
        let key = a.spaces[&space].current_history_key().unwrap().clone();
        for (n, r) in records.iter_mut().filter(|r| r.space == space).enumerate() {
            let blob = item_blob_key(space, r.item);
            let prior = s.get_blob_for(&blob, b.device.id).unwrap();
            assert_eq!(prior, r.prior);
            let header = gotthard_core::decode_exact::<SealedItem>(&prior)
                .unwrap()
                .header;
            assert_eq!(
                (header.space, header.item, header.item_version),
                (space, r.item, 1)
            );
            prior_served += 1;
            let sealed = a
                .account
                .seal_item(&key, r.item, 2, ContentType::Mail, &contact(i, n, 2), &a.p)
                .unwrap();
            r.current = encode(&sealed);
            s.put_blob(blob, r.current.clone());
        }
    }
    World {
        s,
        a,
        b,
        spaces,
        records,
        prior_served,
        prior_keys,
    }
}

/// Every epoch of `space` whose key B gets out of A's account archive, opened with the core.
fn archive_keys(w: &mut World, space: SpaceId) -> Vec<HistoryKey> {
    let account = w.a.device.account;
    let top = w.a.spaces[&space].epoch();
    let mut keys = Vec::new();
    for epoch in 0..=top {
        let Some(raw) = w.s.get_blob(&archive_blob_key(account, space, epoch)) else {
            continue;
        };
        let entry: ArchiveEntry = gotthard_core::decode_exact(&raw).unwrap();
        let mut sink = gotthard_core::VecSink::default();
        if let Ok((key, _)) = w.b.account.open_archive(
            &entry,
            account,
            entry.account_epoch,
            space,
            epoch,
            sample(T),
            w.b.p.crypto(),
            &mut sink,
        ) {
            keys.push(key);
        }
    }
    keys
}

/// Opens one stored version as `who`. The server keeps one blob per record, so the version
/// to read is put in place first and the current one put back afterwards.
fn open(
    s: &mut HonestServer,
    who: &mut TestClient,
    r: &Record,
    version: u32,
) -> Result<Vec<u8>, CoreError> {
    let stored = if version == 1 { &r.prior } else { &r.current };
    s.put_blob(item_blob_key(r.space, r.item), stored.clone());
    let read = who.read_item_version(s, r.space, r.item, version);
    s.put_blob(item_blob_key(r.space, r.item), r.current.clone());
    read
}

fn readable(w: &mut World, b: bool, space: Option<SpaceId>, version: u32) -> usize {
    let World {
        s,
        a,
        b: dev_b,
        records,
        ..
    } = w;
    let who = if b { dev_b } else { a };
    records
        .iter()
        .filter(|r| space.is_none_or(|id| r.space == id))
        .filter(|r| open(s, who, r, version).is_ok())
        .count()
}

fn epoch_of(bytes: &[u8]) -> u64 {
    gotthard_core::decode_exact::<SealedItem>(bytes)
        .unwrap()
        .header
        .epoch
}

/// `b` joins `x` from outside with an external commit built from `a`'s GroupInfo.
fn external(a: &TestClient, x: &Space, b: &TestClient) -> Vec<u8> {
    use openmls::prelude::{LeafNodeParameters, MlsMessageBodyIn, MlsMessageIn};
    let raw = MlsGroup::load(a.p.storage(), &GroupId::from_slice(&x.id().0))
        .unwrap()
        .unwrap();
    let info = raw
        .export_group_info(a.p.crypto(), a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let MlsMessageBodyIn::GroupInfo(gi) = gotthard_core::decode_exact::<MlsMessageIn>(&info)
        .unwrap()
        .extract()
    else {
        panic!("not a GroupInfo")
    };
    let caps = b
        .device
        .key_package(&b.p)
        .unwrap()
        .leaf_node()
        .capabilities()
        .clone();
    let params = LeafNodeParameters::builder()
        .with_capabilities(caps)
        .build();
    let (_, bundle) = MlsGroup::external_commit_builder()
        .build_group(&b.p, gi, b.device.credential_with_key())
        .unwrap()
        .leaf_node_parameters(params)
        .load_psks(b.p.storage())
        .unwrap()
        .build(b.p.rand(), b.p.crypto(), b.device.signer(), |_| true)
        .unwrap()
        .finalize(&b.p)
        .unwrap();
    bundle.commit().tls_serialize_detached().unwrap()
}

fn list(clients: &mut [&mut TestClient]) -> Directory {
    clients
        .iter_mut()
        .map(|c| (c.device.account, c.account.roster().clone()))
        .collect()
}

// Characterises current behaviour; target decided in GOT-54.
/// Carol refuses an Add and a Welcome that omit B. In the external join case,
/// B makes the commit and A refuses it because the roster also lists C.
#[test]
fn client_b_cannot_be_left_out_of_space_two() {
    let mut s = HonestServer::default();
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let carol = TestClient::first_device(&mut s, sample(T)).0;

    // Add: Carol adds A's account with A's key package only.
    let mut space_two = Space::create(&carol.p, &carol.device, DENY, sample(T)).unwrap();
    let _b = a.add_own_device(&mut s, sample(T));
    let only_a = vec![a.device.key_package(&a.p).unwrap()];
    assert!(matches!(
        space_two.add_person(
            &carol.p,
            &carol.device,
            carol.account.author_ref().roster_version,
            a.account.roster(),
            only_a,
            sample(T),
        ),
        Err(AdmissionDenied(IncompleteDeviceSet))
    ));
    assert_eq!(space_two.epoch(), 0);

    // Welcome: A creates a space alone, B is set up later and not synced in, and A invites
    // Carol. Carol refuses the Welcome because B is missing.
    let mut s2 = HonestServer::default();
    let mut a2 = TestClient::first_device(&mut s2, sample(T)).0;
    let mut x = Space::create(&a2.p, &a2.device, DENY, sample(T)).unwrap();
    let _b2 = a2.add_own_device(&mut s2, sample(T));
    let mut carol2 = TestClient::first_device(&mut s2, sample(T)).0;
    let w = x
        .add_person(
            &a2.p,
            &a2.device,
            a2.account.author_ref().roster_version,
            carol2.account.roster(),
            vec![carol2.device.key_package(&carol2.p).unwrap()],
            sample(T),
        )
        .unwrap()
        .welcome
        .unwrap();
    let mut dir = list(&mut [&mut a2, &mut carol2]);
    assert!(matches!(
        Space::join(&carol2.p, &carol2.device, &w, &mut dir, sample(T)),
        Err(AdmissionDenied(IncompleteDeviceSet))
    ));

    // External join: B joins A's space from outside while a third device, C, is listed and
    // not in it. The members refuse it, because C is still left out.
    let mut s3 = HonestServer::default();
    let mut a3 = TestClient::first_device(&mut s3, sample(T)).0;
    let mut y = Space::create(&a3.p, &a3.device, DENY, sample(T)).unwrap();
    let b3 = a3.add_own_device(&mut s3, sample(T));
    let msg = external(&a3, &y, &b3);
    a3.add_own_device(&mut s3, sample(T));
    let mut dir = list(&mut [&mut a3]);
    assert_eq!(
        y.process(&a3.p, &msg, &mut dir, sample(T)),
        Err(AdmissionDenied(IncompleteDeviceSet))
    );
    assert_eq!(y.epoch(), 0);
}

// Characterises current behaviour; target decided in GOT-54.
#[test]
fn client_b_reads_ten_current_records_in_space_one() {
    let mut w = world(DENY);
    let one = w.spaces[0];
    assert_eq!(readable(&mut w, true, Some(one), 2), RECORDS);
}

// Characterises current behaviour; target decided in GOT-54.
/// B is a further device of a member, not a new person, so under both rules it gets the key
/// that sealed the prior versions from A's account archive. Under Deny no break is made for
/// it (spec/01 "Adding a further device … is not a join").
///
/// B joined by Welcome and lacks membership evidence for A's account at epoch 0.
/// The reference client checks the author before fetching history, so these reads
/// return AuthorUnknown even though B can open the archive key. The recovery
/// watch imports both membership and keys, but ordinary pairing skips that step.
#[test]
fn client_b_reaches_prior_versions_through_account_archive_or_wraps() {
    for rule in [ALLOW, DENY] {
        let mut w = world(rule);
        let label = format!("{:?}", rule.history_for_new_people);
        let mut prior_reads = 0;
        for i in 0..2 {
            let space = w.spaces[i];
            let prior = w.prior_keys[i].clone();
            assert_eq!(prior.epoch, 0, "{label}");
            let keys = archive_keys(&mut w, space);
            let found = keys.iter().find(|k| k.epoch == prior.epoch);
            let found = found.unwrap_or_else(|| panic!("{label}: no archive key for epoch"));
            assert!(found.as_bytes() == prior.as_bytes(), "{label}");
            for r in w.records.iter().filter(|r| r.space == space) {
                assert_eq!(epoch_of(&r.prior), prior.epoch, "{label}");
                assert_eq!(
                    open(&mut w.s, &mut w.b, r, 1),
                    Err(CoreError::AuthorUnknown),
                    "{label}: space {i}, prior read {prior_reads}"
                );
                prior_reads += 1;
            }
        }
        assert_eq!(prior_reads, 2 * RECORDS, "{label}");
    }
}

// Characterises current behaviour; target decided in GOT-54.
#[test]
fn client_a_reads_twenty_current_and_twenty_prior() {
    let mut w = world(DENY);
    assert_eq!(readable(&mut w, false, None, 2), 2 * RECORDS);
    assert_eq!(readable(&mut w, false, None, 1), 2 * RECORDS);
}

// Characterises current behaviour; target decided in GOT-54.
/// The server serves one version per item at a time. Count each version while
/// available to B, then check B's epoch keys independently in each space.
#[test]
fn client_b_keys_and_ciphertext_reach_both_spaces() {
    let mut w = world(DENY);
    for &space in &w.spaces {
        assert!(w.b.spaces.contains_key(&space), "B is a member of both");
    }
    assert_eq!(w.prior_served, 2 * RECORDS);
    let mut current_served = 0;
    for r in &w.records {
        let blob = item_blob_key(r.space, r.item);
        let current = w.s.get_blob_for(&blob, w.b.device.id).unwrap();
        assert_eq!(current, r.current);
        let header = gotthard_core::decode_exact::<SealedItem>(&current)
            .unwrap()
            .header;
        assert_eq!(
            (header.space, header.item, header.item_version),
            (r.space, r.item, 2)
        );
        current_served += 1;
    }
    assert_eq!(current_served, 2 * RECORDS);

    let spaces = w.spaces;
    for space in spaces {
        let sealed_at: BTreeSet<u64> = w
            .records
            .iter()
            .filter(|r| r.space == space)
            .flat_map(|r| [epoch_of(&r.prior), epoch_of(&r.current)])
            .collect();
        assert_eq!(sealed_at.len(), 2, "prior and current epoch");
        // Usable keys: B's own MLS epoch plus every key it opens from the archive.
        let mut usable: BTreeSet<u64> = archive_keys(&mut w, space)
            .iter()
            .map(|k| k.epoch)
            .collect();
        let own = w.b.spaces[&space].current_history_key().unwrap().epoch;
        usable.insert(own);
        assert!(sealed_at.is_subset(&usable), "{sealed_at:?} {usable:?}");
        // Every epoch of the space up to now.
        assert_eq!(usable.len() as u64, w.a.spaces[&space].epoch() + 1);
    }
}

/// GOT-52: Carol's space with A and B in it, and a third own device C that stays out of the
/// space's business but follows the account group.
struct Shared {
    s: HonestServer,
    a: TestClient,
    b: TestClient,
    c: TestClient,
    carol: TestClient,
    id: SpaceId,
}

fn shared() -> Shared {
    let mut s = HonestServer::default();
    let mut carol = TestClient::first_device(&mut s, sample(T)).0;
    let mut a = TestClient::first_device(&mut s, sample(T)).0;
    let mut b = a.add_own_device(&mut s, sample(T));
    let mut c = a.add_own_device(&mut s, sample(T));
    let id = carol.create_space(&mut s, DENY);
    carol.add_person(&mut s, id, a.device.account).unwrap();
    for d in [&mut a, &mut b, &mut c, &mut carol] {
        d.sync(&mut s, sample(T)).unwrap();
    }
    assert_eq!(carol.spaces[&id].member_devices().len(), 4);
    Shared {
        s,
        a,
        b,
        c,
        carol,
        id,
    }
}

/// `by` removes `target` from group `group` with a plain MLS Remove, as a modified app could.
fn remove_raw(by: &TestClient, group: &[u8; 32], target: &TestClient) -> Vec<u8> {
    let mut raw = MlsGroup::load(by.p.storage(), &GroupId::from_slice(group))
        .unwrap()
        .unwrap();
    let leaf = raw
        .members()
        .find(|m| m.signature_key == target.device.public_key())
        .unwrap()
        .index;
    raw.remove_members(&by.p, by.device.signer(), &[leaf])
        .unwrap()
        .0
        .tls_serialize_detached()
        .unwrap()
}

/// A takes its listed sibling B out of Carol's space; Carol processes it.
fn take_b_out(w: &mut Shared) -> Result<(), gotthard_core::CoreError> {
    let msg = remove_raw(&w.a, &w.id.0, &w.b);
    let mut dir = list(&mut [&mut w.a, &mut w.carol]);
    let space = w.carol.spaces.get_mut(&w.id).unwrap();
    space
        .process(&w.carol.p, &msg, &mut dir, sample(T))
        .map(drop)
}

// Characterises current behaviour; target decided in GOT-54.
/// The space check skips removals of the committer's own account, so a third member admits
/// A taking out B although B is still on A's list.
#[test]
fn own_sibling_removal_from_a_space_is_admitted_by_a_third_member() {
    let mut w = shared();
    let before = w.carol.spaces[&w.id].epoch();
    take_b_out(&mut w).unwrap();
    let space = &w.carol.spaces[&w.id];
    assert_eq!(space.epoch(), before + 1);
    assert!(!space.member_devices().contains(&w.b.device.id));
    assert_eq!(space.member_devices().len(), 3);
    // B is still listed for A's account.
    let listed = w.a.account.roster().effective(sample(T)).devices.clone();
    assert!(listed.iter().any(|e| e.device == w.b.device.id));
}

// Characterises current behaviour; target decided in GOT-54.
/// Any member's sync adds every listed device that is missing, so B comes back.
#[test]
fn sync_person_re_adds_the_removed_sibling() {
    let mut w = shared();
    take_b_out(&mut w).unwrap();
    w.b.sync(&mut w.s, sample(T)).unwrap();
    let account = w.a.device.account;
    let mut a_list = w.a.account.roster().clone();
    w.carol
        .sync_person(&mut w.s, w.id, account, &mut a_list, sample(T))
        .unwrap();
    let space = &w.carol.spaces[&w.id];
    assert!(space.member_devices().contains(&w.b.device.id));
    assert_eq!(space.member_devices().len(), 4);
}

// Characterises current behaviour; target decided in GOT-54.
/// While the app names B as taken out of a space, the account saves no archive entry.
#[test]
fn archive_is_held_while_the_sibling_is_out() {
    let mut w = shared();
    take_b_out(&mut w).unwrap();
    let key = w.c.spaces[&w.id].current_history_key().unwrap().clone();
    let info = b"group info".to_vec();
    w.c.account
        .hold_archive_for(BTreeSet::from([w.b.device.id]));
    assert_eq!(w.c.account.archive_waits_for(sample(T)), [w.b.device.id]);
    assert_eq!(
        w.c.account.seal_archive(&w.c.p, &key, &info).err(),
        Some(gotthard_core::CoreError::ArchiveOnHold)
    );
    // With nobody taken out, the same entry is sealed.
    w.c.account.hold_archive_for(BTreeSet::new());
    assert!(w.c.account.archive_waits_for(sample(T)).is_empty());
    w.c.account.seal_archive(&w.c.p, &key, &info).unwrap();
}

// Characterises current behaviour; target decided in GOT-54.
/// The account group, unlike a space, refuses taking out a device that is on the list.
#[test]
fn account_group_refuses_removing_an_effective_sibling() {
    let mut w = shared();
    let group = w.a.account.id().0;
    let msg = remove_raw(&w.a, &group, &w.b);
    assert_eq!(
        w.c.receive_account_message(&mut w.s, &msg, sample(T)).err(),
        Some(gotthard_core::CoreError::RemoveTargetStillEffective)
    );
}
