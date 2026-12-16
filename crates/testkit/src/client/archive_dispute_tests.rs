//! A stolen device signs the only archive entry for an epoch, with a wrong key. The wraps of
//! the other members lead to the true one.
use super::*;
use gotthard_core::{authorship::AuthorRef, space::HistoryAccess, SecurityEvent};

/// A shared space that the recovered device has been let back into.
struct Shared {
    lost: Lost,
    client: TestClient,
    bob: TestClient,
    space: SpaceId,
    /// Bob's first message, then one from the stolen phone in its last epoch.
    texts: [&'static [u8]; 2],
    /// The stolen phone's false entries, one for each epoch it was in the space.
    wrong: Blobs,
    /// The phone's true entries.
    hidden: Blobs,
    /// The last epoch the phone was in.
    epoch: u64,
    now: u64,
}

impl Shared {
    /// The phone stays in the space for `epochs` epochs. `early` entries are delivered
    /// before Bob lets the new device in, which then has no key of its own yet.
    fn new(epochs: u64, early: impl Fn(&Blobs, &Blobs) -> Blobs) -> Self {
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        let (mut bob, _) = TestClient::first_device(&mut s, sample(10));
        let id = old.device.account;
        let allow = SpaceRule {
            history_for_new_people: HistoryAccess::Allow,
        };
        let space = bob.create_space(&mut s, allow);
        let texts = [&b"before anna joined"[..], b"shared"];
        let earlier = bob.post_item(&mut s, space, texts[0]);
        bob.add_person(&mut s, space, id).unwrap();
        old.sync(&mut s, sample(11)).unwrap();
        let mut wrong = Blobs::new();
        for n in 0..epochs {
            if n > 0 {
                bob.update_space(&mut s, space).unwrap();
                old.sync(&mut s, sample(11 + n)).unwrap();
            }
            let epoch = old.spaces[&space].epoch();
            let info = old.spaces[&space]
                .export_group_info(&old.p, &old.device)
                .unwrap();
            let key = HistoryKey::from_bytes(space, epoch, [0x90 + n as u8; 32]);
            let entry = old.account.seal_archive(&old.p, &key, &info).unwrap();
            let name = format!("archive/{}/!wrong-{n}", hex(&id.0));
            wrong.insert(name.into_bytes(), bytes(&entry).unwrap());
        }
        let epoch = old.spaces[&space].epoch();
        let shared = old.post_item(&mut s, space, texts[1]);
        let mut view = load_roster(&mut s, &bob.p, id, bob.device.id, sample(30)).unwrap();
        let released = old.checkpoint_history(&mut s, sample(30)).unwrap();
        let mut lost = Lost {
            s,
            code,
            id,
            epoch: released,
            items: [(space, earlier), (space, shared)],
        };
        // At least two epochs then lie between the phone's last one and the new device's first.
        bob.update_space(&mut lost.s, space).unwrap();
        let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
        lost.deliver(early(&hidden, &wrong));
        client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();

        let chain = lost.s.rosters(id);
        for (wire, now) in chain[1..].iter().zip([sample(START), sample(SETTLED)]) {
            let roster = decode_exact(wire).unwrap();
            view.apply(roster, now, bob.p.crypto()).unwrap();
        }
        bob.sync_person(&mut lost.s, space, id, &mut view, sample(SETTLED + 1))
            .unwrap();
        client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
        // Another member supplies the proof of who was in the space.
        let last_epoch = client.spaces[&space].epoch();
        assert!(last_epoch > epoch + 1);
        for account in [id, bob.device.account] {
            client.historical_membership.push(SpaceMembershipInterval {
                space,
                account,
                first_epoch: 0,
                last_epoch,
            });
        }
        Self {
            lost,
            client,
            bob,
            space,
            texts,
            wrong,
            hidden,
            epoch,
            now: SETTLED + 2,
        }
    }

    fn sync(&mut self) {
        self.now += 1;
        self.client
            .sync(&mut self.lost.s, sample(self.now))
            .unwrap();
    }

    fn assert_readable(&mut self) {
        for (n, (space, item)) in self.lost.items.into_iter().enumerate() {
            let read = self.client.read_item(&mut self.lost.s, space, item);
            assert_eq!(read.as_deref(), Ok(self.texts[n]), "message {n}");
        }
    }

    /// Epochs of the messages reported as closed since the last sync.
    fn closed(&self) -> Vec<u64> {
        let events = self.client.last_security_events.iter();
        events
            .filter_map(|event| match event {
                SecurityEvent::MessageStaysClosed { space, epoch } => {
                    assert_eq!(*space, self.space);
                    Some(*epoch)
                }
                _ => None,
            })
            .collect()
    }

    /// Epochs of the disputed archive keys reported since the last sync.
    fn disputed(&self) -> BTreeSet<u64> {
        let phone = self.lost.id;
        let mut epochs = BTreeSet::new();
        for event in &self.client.last_security_events {
            if let SecurityEvent::ArchiveKeyDisputed {
                space,
                epoch,
                entry,
                wrap,
            } = event
            {
                assert_eq!((*space, entry.account), (self.space, phone));
                assert_eq!(wrap.account, self.bob.device.account);
                epochs.insert(*epoch);
            }
        }
        epochs
    }
}

fn both(a: &Blobs, b: &Blobs) -> Blobs {
    a.iter()
        .chain(b)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Nothing, the true entries, both, or only the false one. Bob's wraps lead to the true key.
#[test]
fn a_single_false_entry_does_not_hide_a_message() {
    type Deliver = fn(&Blobs, &Blobs) -> Blobs;
    let rows: [(Deliver, bool, bool); 4] = [
        (|_, _| Blobs::new(), false, false),
        (|hidden, _| hidden.clone(), false, false),
        // Two entries of one account: reported as before.
        (|hidden, wrong| both(hidden, wrong), true, false),
        (|_, wrong| wrong.clone(), false, true),
    ];
    for (n, (deliver, conflict, disputed)) in rows.into_iter().enumerate() {
        let mut w = Shared::new(1, deliver);
        let id = w.lost.id;
        for _ in 0..3 {
            w.assert_readable();
            let expected = BTreeSet::from_iter(disputed.then_some(w.epoch));
            assert_eq!(w.disputed(), expected, "row {n}");
            assert!(conflict || conflicts(&w.client, id).is_empty(), "row {n}");
            w.sync();
        }
    }
}

/// The false entry is retried at every look, because its name is not its own. It must not
/// replace the key that the walk has already found.
#[test]
fn a_false_entry_that_arrives_late_closes_nothing() {
    let mut w = Shared::new(1, |_, _| Blobs::new());
    let id = w.lost.id;
    w.assert_readable();
    w.lost.deliver(w.wrong.clone());
    for _ in 0..4 {
        w.sync();
        assert!(conflicts(&w.client, id).is_empty());
        w.assert_readable();
        assert_eq!(w.disputed(), BTreeSet::from([w.epoch]));
    }
    // The true entry comes last. Now the account itself has signed two keys.
    w.lost.deliver(w.hidden.clone());
    w.sync();
    assert_eq!(conflicts(&w.client, id), [(w.space, w.epoch)]);
    w.assert_readable();
}

/// The next archive key up is false as well, so the walk has to begin at the device's own key.
#[test]
fn false_entries_for_neighbouring_epochs_hide_nothing() {
    let mut w = Shared::new(3, |_, wrong| wrong.clone());
    w.assert_readable();
    assert_eq!(w.disputed(), BTreeSet::from([w.epoch]));
}

/// No wrap leads from the live epoch to the archive, so the search begins at the archive
/// keys. A false one next to the true one must not stop it.
#[test]
fn a_disputed_archive_key_still_leads_to_older_messages() {
    for with_false in [false, true] {
        let mut w = Shared::new(3, |hidden, wrong| {
            if with_false {
                both(hidden, wrong)
            } else {
                hidden.clone()
            }
        });
        for to_epoch in w.epoch + 1..=w.client.spaces[&w.space].epoch() {
            let edge = wrap_edge_prefix(w.space, to_epoch);
            assert!(!w.lost.s.withhold_blobs(&edge).is_empty());
        }
        w.assert_readable();
    }
}

/// The nearest entry is false, and no wrap leads from the live epoch to the archive. The walk
/// from the device's own key has to go on at the true entry below the gap.
#[test]
fn a_walk_goes_on_below_a_gap() {
    let mut w = Shared::new(3, |_, _| Blobs::new());
    let true_entry = archive_blob_key(w.lost.id, w.space, w.epoch);
    let wire = w.hidden[&true_entry].clone();
    let name = format!("archive/{}/!wrong-1", hex(&w.lost.id.0)).into_bytes();
    let false_entry = w.wrong[&name].clone();
    w.lost
        .deliver(Blobs::from([(true_entry, wire), (name, false_entry)]));
    w.sync();
    for to_epoch in w.epoch + 1..=w.client.spaces[&w.space].epoch() {
        let edge = wrap_edge_prefix(w.space, to_epoch);
        assert!(!w.lost.s.withhold_blobs(&edge).is_empty());
    }
    w.assert_readable();
}

#[test]
fn a_chunked_message_is_found_and_reported_too() {
    for false_entry in [false, true] {
        let mut w = Shared::new(1, |_, _| Blobs::new());
        let key = w.bob.spaces[&w.space]
            .history()
            .known(w.space, w.epoch)
            .unwrap()
            .clone();
        let item = ItemId([7; 16]);
        let mut wire = Vec::new();
        let (kind, text) = (ContentType::Mail, &b"in pieces"[..]);
        let sealed = w
            .bob
            .account
            .seal_chunks(&key, item, 1, kind, 9, text, &mut wire, &w.bob.p)
            .unwrap();
        let desc = sealed.commitment.descriptor;
        let side = format!("chunked-auth/{}", hex(&desc.header.object_id.0));
        let author = bytes(&sealed.author).unwrap();
        let server = &mut w.lost.s;
        server.put_blob(format!("{side}/author").into_bytes(), author);
        for (index, page) in sealed.leaves.pages().enumerate() {
            server.put_blob(format!("{side}/leaves/{index}").into_bytes(), page.to_vec());
        }
        server.put_blob(chunked_blob_key(w.space, item), wire);
        if false_entry {
            w.lost.deliver(w.wrong.clone());
        }
        w.sync();
        let membership = w.client.space_membership(w.space);
        let expected = desc.trusted_ref(kind);
        let read = w
            .client
            .read_chunked_item(&mut w.lost.s, &expected, &membership);
        assert_eq!(read.as_deref(), Ok(text));
        let disputed = BTreeSet::from_iter(false_entry.then_some(w.epoch));
        assert_eq!(w.disputed(), disputed);
    }
}

/// Messages that open under no key, one in each epoch. They cost one full walk for the whole
/// space, and no other one until there is something new to find.
#[test]
fn messages_that_never_open_cost_one_walk() {
    for epochs in [4, 8, 16] {
        for false_entries in [false, true] {
            let mut w = Shared::new(epochs, |hidden, wrong| {
                if false_entries { wrong } else { hidden }.clone()
            });
            let junk: Vec<_> = (w.epoch + 1 - epochs..=w.epoch).rev().collect();
            let junk: Vec<_> = junk.into_iter().map(|epoch| w.junk(epoch)).collect();
            for expected in [1, 0, 0] {
                w.sync();
                let (walks, reads) = w.read_junk(&junk);
                println!("{epochs} epochs: {walks} full walks, {reads} reads");
                assert_eq!(walks, expected);
                // One read for each message, and one for each wrap in the space.
                let wraps = w.lost.s.list_blobs(&wrap_prefix(w.space)).len();
                assert_eq!(reads, junk.len() + walks * wraps);
            }
            // A new wrap is something new.
            w.bob.update_space(&mut w.lost.s, w.space).unwrap();
            w.sync();
            assert_eq!(w.read_junk(&junk).0, 1);
            w.assert_readable();
        }
    }
}

/// The server withholds Bob's wraps at first. The search is repeated once it delivers them.
#[test]
fn a_search_is_repeated_once_the_server_delivers_more() {
    let mut w = Shared::new(3, |_, wrong| wrong.clone());
    let withheld = w.lost.s.withhold_blobs(&wrap_prefix(w.space));
    assert!(!withheld.is_empty());
    let (space, item) = w.lost.items[1];
    for expected in [1, 0] {
        w.sync();
        let before = w.client.full_walks;
        for _ in 0..2 {
            assert!(w.client.read_item(&mut w.lost.s, space, item).is_err());
        }
        assert_eq!(w.client.full_walks, before + expected);
        // The false entry is the only key, so nothing contradicts it. The person still hears
        // that a message stays closed, once per sync.
        assert!(w.disputed().is_empty());
        assert_eq!(w.closed(), [w.epoch]);
    }
    w.lost.deliver(withheld);
    w.sync();
    w.assert_readable();
    assert!(w.closed().is_empty());
}

/// Another archive entry arrives after a search that found nothing. No wrap leads from the
/// device's own key to the archive, so only the new entry shows where to go on.
#[test]
fn a_search_is_repeated_once_another_entry_arrives() {
    let mut w = Shared::new(3, |_, _| Blobs::new());
    let name = format!("archive/{}/!wrong-1", hex(&w.lost.id.0)).into_bytes();
    w.lost
        .deliver(Blobs::from([(name.clone(), w.wrong[&name].clone())]));
    for to_epoch in w.epoch + 1..=w.client.spaces[&w.space].epoch() {
        let edge = wrap_edge_prefix(w.space, to_epoch);
        assert!(!w.lost.s.withhold_blobs(&edge).is_empty());
    }
    let (space, item) = w.lost.items[0];
    w.sync();
    assert!(w.client.read_item(&mut w.lost.s, space, item).is_err());
    let true_entry = archive_blob_key(w.lost.id, w.space, w.epoch);
    let wire = w.hidden[&true_entry].clone();
    w.lost.deliver(Blobs::from([(true_entry, wire)]));
    w.sync();
    let before = w.client.full_walks;
    let read = w.client.read_item(&mut w.lost.s, space, item);
    assert_eq!(read.as_deref(), Ok(w.texts[0]));
    assert_eq!(w.client.full_walks, before + 1);
    w.assert_readable();
}

/// Without proof that Bob was in the space, his wraps don't count. The proof comes later.
#[test]
fn a_search_is_repeated_once_there_is_a_new_proof() {
    let mut w = Shared::new(3, |_, wrong| wrong.clone());
    let (space, item) = w.lost.items[1];
    let sealed: SealedItem =
        decode_exact(&w.lost.s.get_blob(&item_blob_key(space, item)).unwrap()).unwrap();
    let (expected, id) = (sealed.trusted_ref(), w.lost.id);
    let proofs = std::mem::take(&mut w.client.historical_membership);
    let own: Vec<_> = proofs.iter().filter(|m| m.account == id).copied().collect();
    let read = |w: &mut Shared, membership: &[SpaceMembershipInterval]| {
        let s = &mut w.lost.s;
        w.client.read_item_with_membership(s, &expected, membership)
    };
    for walks in [1, 0] {
        w.sync();
        let before = w.client.full_walks;
        assert!(read(&mut w, &own).is_err());
        assert_eq!(w.client.full_walks, before + walks);
    }
    w.sync();
    assert_eq!(read(&mut w, &proofs).as_deref(), Ok(w.texts[1]));
}

/// The server lists Bob's wraps but doesn't hand them over. It can do so later.
#[test]
fn a_search_is_repeated_while_a_listed_wrap_is_missing() {
    let mut w = Shared::new(3, |_, wrong| wrong.clone());
    let (space, item) = w.lost.items[1];
    w.lost.s.listed_only = Some(wrap_prefix(space));
    for _ in 0..2 {
        w.sync();
        let before = w.client.full_walks;
        for _ in 0..2 {
            assert!(w.client.read_item(&mut w.lost.s, space, item).is_err());
        }
        assert_eq!(w.client.full_walks, before + 1);
    }
    w.lost.s.listed_only = None;
    w.sync();
    w.assert_readable();
}

impl Shared {
    /// A message by Bob under a key that nobody holds.
    fn junk(&mut self, epoch: u64) -> TrustedItemRef {
        let key = HistoryKey::from_bytes(self.space, epoch, [0x44; 32]);
        let item = ItemId([epoch as u8 + 50; 16]);
        let author: AuthorRef = self.bob.account.author_ref();
        let (kind, signer) = (ContentType::Mail, self.bob.device.signer());
        let p = &self.bob.p;
        let sealed =
            gotthard_core::item::seal_item(&key, item, 1, kind, b"junk", signer, author, p)
                .unwrap();
        let name = item_blob_key(self.space, item);
        self.lost.s.put_blob(name, bytes(&sealed).unwrap());
        sealed.trusted_ref()
    }

    /// Try each message once. Returns the number of full walks and of blobs read.
    fn read_junk(&mut self, junk: &[TrustedItemRef]) -> (usize, usize) {
        let membership = self.client.space_membership(self.space);
        let before = (self.client.full_walks, self.lost.s.blob_reads);
        for expected in junk {
            let s = &mut self.lost.s;
            let read = self
                .client
                .read_item_with_membership(s, expected, &membership);
            assert_eq!(read, Err(CoreError::ItemOpenFailed));
        }
        let after = (self.client.full_walks, self.lost.s.blob_reads);
        (after.0 - before.0, after.1 - before.1)
    }
}

/// Without an archive key in between, the usual walk was already the full one.
#[test]
fn without_an_archive_key_there_is_no_second_walk() {
    let mut w = Shared::new(1, |_, _| Blobs::new());
    let junk = [w.junk(w.epoch)];
    w.sync();
    assert_eq!(w.read_junk(&junk).0, 0);
    w.assert_readable();
    assert!(w.disputed().is_empty());
}
