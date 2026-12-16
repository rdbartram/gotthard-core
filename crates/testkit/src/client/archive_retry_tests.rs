//! An empty or short archive list does not prove that nothing more exists.
use super::archive_watch::{ENTRIES_PER_LOOK, EPOCHS_PER_LOOK};
use super::*;
use crate::{sample, HonestServer, InMemoryKeyStore};
use gotthard_core::{roster::RECOVERY_DELAY_SECS, store::StateStore};

#[path = "archive_dispute_tests.rs"]
mod disputed;

type Blobs = BTreeMap<Vec<u8>, Vec<u8>>;

const ARCHIVES: &[u8] = b"archive/";
const START: u64 = 50_000;
const RELEASED: u64 = START + RECOVERY_DELAY_SECS;
const SETTLED: u64 = RELEASED + RECOVERY_DELAY_SECS;

/// Two archived spaces from different account epochs, and what recovery needs.
struct Lost {
    s: HonestServer,
    code: RecoveryCode,
    id: AccountId,
    epoch: u64,
    /// The older one lies one more account history wrap back.
    items: [(SpaceId, ItemId); 2],
}

fn lose_device() -> Lost {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let mut post = |old: &mut TestClient, text: &[u8]| {
        let space = old.create_space(&mut s, SpaceRule::default());
        (space, old.post_item(&mut s, space, text))
    };
    let older = post(&mut old, b"older");
    old.checkpoint_history(&mut s, sample(20)).unwrap();
    let mut post = |old: &mut TestClient, text: &[u8]| {
        let space = old.create_space(&mut s, SpaceRule::default());
        (space, old.post_item(&mut s, space, text))
    };
    let newer = post(&mut old, b"newer");
    let epoch = old.checkpoint_history(&mut s, sample(30)).unwrap();
    Lost {
        s,
        code,
        id: old.device.account,
        epoch,
        items: [older, newer],
    }
}

impl Lost {
    /// Recover and settle the backfill while `prefix` is hidden.
    fn recover_hiding(&mut self, prefix: &[u8]) -> (TestClient, Blobs) {
        let hidden = self.s.withhold_blobs(prefix);
        assert!(!hidden.is_empty());
        let (mut client, _) = TestClient::recover(
            &mut self.s,
            &self.code,
            self.id,
            sample(START),
            sample(RELEASED),
        )
        .unwrap();
        assert_eq!(client.old_history(), OldHistory::Restoring);
        client.sync(&mut self.s, sample(SETTLED)).unwrap();
        assert_eq!(client.old_history(), looking(0));
        (client, hidden)
    }

    fn deliver(&mut self, blobs: Blobs) {
        for (key, wire) in blobs {
            self.s.put_blob(key, wire);
        }
    }

    fn readable(&mut self, client: &mut TestClient) -> [bool; 2] {
        self.items
            .map(|(space, item)| client.read_item(&mut self.s, space, item).is_ok())
    }

    fn archive_of(&self, space: SpaceId, hidden: &Blobs) -> (Vec<u8>, Vec<u8>) {
        let prefix = format!("archive/{}/{}/", hex(&self.id.0), hex(&space.0));
        let mut found = hidden
            .iter()
            .filter(|(key, _)| key.starts_with(prefix.as_bytes()));
        let (key, wire) = found.next().unwrap();
        assert!(found.next().is_none());
        (key.clone(), wire.clone())
    }
}

fn looking(unopened: usize) -> OldHistory {
    OldHistory::LookingForMore { unopened }
}

/// The server hides every entry until the sync that settles the backfill is over.
#[test]
fn archives_hidden_through_the_settling_sync_are_found_later() {
    let mut lost = lose_device();
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    assert_eq!(lost.readable(&mut client), [false, false]);

    lost.deliver(hidden);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert_eq!(client.old_history(), looking(0));
}

#[test]
fn archives_arriving_in_parts_open_as_they_arrive() {
    let mut lost = lose_device();
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    let (older, newer) = (lost.items[0].0, lost.items[1].0);

    let part = lost.archive_of(newer, &hidden);
    lost.deliver(Blobs::from([part]));
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(lost.readable(&mut client), [false, true]);
    assert_eq!(client.old_history(), looking(0));

    let part = lost.archive_of(older, &hidden);
    lost.deliver(Blobs::from([part]));
    client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// An entry can arrive before the account wrap that leads to its key.
#[test]
fn entry_waits_for_its_account_wrap_without_failing_the_sync() {
    let mut lost = lose_device();
    let (mut client, archives) = lost.recover_hiding(ARCHIVES);
    let group = client.account.id();
    let wraps = lost
        .s
        .withhold_blobs(&wrap_edge_prefix(group, lost.epoch - 1));
    assert!(!wraps.is_empty());

    lost.deliver(archives);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(lost.readable(&mut client), [false, true]);
    assert_eq!(client.old_history(), looking(1));

    lost.deliver(wraps);
    client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert_eq!(client.old_history(), looking(0));
}

const JUNK_KINDS: usize = 5;

/// What a server can make of the true entry `wire` without any key.
fn junk_entry(kind: usize, wire: &[u8]) -> Vec<u8> {
    let mut entry: ArchiveEntry = decode_exact(wire).unwrap();
    match kind {
        0 => return b"garbage".to_vec(),
        1 => entry.account_epoch = 0,
        2 => entry.account_epoch = u64::MAX,
        3 => entry.ct[0] ^= 1,
        // Unchanged, to be served under a false name.
        _ => {}
    }
    bytes(&entry).unwrap()
}

/// Entries that never open take turns, so they can delay real ones but not block them.
#[test]
fn unopenable_entries_cannot_fail_the_sync_or_crowd_out_real_ones() {
    let mut lost = lose_device();
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    let wire = lost.archive_of(lost.items[0].0, &hidden).1;
    let junk = ENTRIES_PER_LOOK * 2;
    for n in 0..junk {
        let wire = junk_entry(n % JUNK_KINDS, &wire);
        lost.s.put_blob(
            format!("archive/{}/!{n:04}", hex(&lost.id.0)).into_bytes(),
            wire,
        );
    }
    let real = hidden.len();
    lost.deliver(hidden);
    // Every listed name gets a turn within this many looks.
    let looks = (junk + real).div_ceil(ENTRIES_PER_LOOK) as u64;
    for n in 1..=looks {
        client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
    }
    assert_eq!(lost.readable(&mut client), [true, true]);
    for n in 1..=looks {
        client
            .sync(&mut lost.s, sample(SETTLED + looks + n))
            .unwrap();
        assert!(client.last_security_events.is_empty());
    }
    assert_eq!(client.old_history(), looking(junk));
}

/// The client never calls the history complete, and its work does not grow.
#[test]
fn entries_hidden_for_good_cost_bounded_work_and_never_look_complete() {
    let mut lost = lose_device();
    let (mut client, _) = lost.recover_hiding(ARCHIVES);
    let mut reads_per_sync = |lost: &mut Lost, n| {
        let before = lost.s.blob_reads;
        client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
        (lost.s.blob_reads - before, client.old_history())
    };
    let idle = reads_per_sync(&mut lost, 1);
    assert_eq!(idle.1, looking(0));
    for n in 2..20 {
        assert_eq!(reads_per_sync(&mut lost, n), idle);
    }
    // A server that lists names but delivers nothing costs one fixed batch.
    let listed = ENTRIES_PER_LOOK * 5;
    for n in 0..listed {
        let key = format!("archive/{}/{n}", hex(&lost.id.0));
        lost.s.put_blob(key.into_bytes(), Vec::new());
    }
    for n in 20..40 {
        assert_eq!(
            reads_per_sync(&mut lost, n),
            (idle.0 + ENTRIES_PER_LOOK, looking(listed))
        );
    }
}

/// A far older account epoch is reached over several looks, and progress is kept.
#[test]
fn long_account_history_is_walked_in_bounded_steps() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = old.create_space(&mut s, SpaceRule::default());
    let item = old.post_item(&mut s, space, b"older");
    for _ in 0..=EPOCHS_PER_LOOK {
        old.checkpoint_history(&mut s, sample(20)).unwrap();
    }
    let mut lost = Lost {
        s,
        code,
        id,
        epoch: old.account.epoch(),
        items: [(space, item); 2],
    };
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    lost.deliver(hidden);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(lost.readable(&mut client), [false, false]);
    assert_eq!(client.old_history(), looking(1));
    client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// With an honest server, a history larger than one look opens over the next syncs.
#[test]
fn a_large_honest_history_opens_over_several_syncs() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    for _ in 0..=ENTRIES_PER_LOOK {
        old.create_space(&mut s, SpaceRule::default());
    }
    old.checkpoint_history(&mut s, sample(30)).unwrap();
    let (mut client, _) =
        TestClient::recover(&mut s, &code, id, sample(START), sample(RELEASED)).unwrap();
    client.sync(&mut s, sample(SETTLED)).unwrap();
    assert_eq!(client.archived_space_keys.len(), ENTRIES_PER_LOOK);
    assert_eq!(client.old_history(), looking(1));
    client.sync(&mut s, sample(SETTLED + 1)).unwrap();
    assert_eq!(client.archived_space_keys.len(), ENTRIES_PER_LOOK + 1);
    assert_eq!(client.old_history(), looking(0));
}

/// Spaces created after the recovery are live, not old history.
#[test]
fn later_entries_are_not_recorded_as_old_history() {
    let mut lost = lose_device();
    let (mut client, _) = lost.recover_hiding(ARCHIVES);
    let space = client.create_space(&mut lost.s, SpaceRule::default());
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(client.old_history(), looking(0));
    assert!(!client
        .personal_archive_epochs
        .iter()
        .any(|(archived, _)| *archived == space));
}

/// What the app saved to open the released history again after a restart.
struct SavedTiers {
    recovery: SignedRoster,
    immediate: Vec<u8>,
    history: Vec<u8>,
    share: [u8; ESCROW_SHARE_LEN],
}

/// Recover and stop before publication, with every archive entry hidden.
fn recover_and_save_tiers(lost: &mut Lost) -> (TestClient, SavedTiers, Blobs) {
    let id = lost.id;
    let immediate = lost.s.get_blob(&recovery_seal_blob_key(id)).unwrap();
    let history = recovery_history_seal_blob_key(id);
    let history = lost.s.get_blob(&history).unwrap();
    let share = lost.s.stored_escrow_share(id, lost.epoch).unwrap();
    let hidden = lost.s.withhold_blobs(ARCHIVES);
    let (client, _) = TestClient::recover_before_backfill(
        &mut lost.s,
        &lost.code,
        id,
        sample(START),
        sample(RELEASED),
    )
    .unwrap();
    let tiers = SavedTiers {
        recovery: decode_exact(lost.s.rosters(id).last().unwrap()).unwrap(),
        immediate,
        history,
        share: share.try_into().unwrap(),
    };
    (client, tiers, hidden)
}

impl SavedTiers {
    fn reopen(
        &self,
        client: &mut TestClient,
        lost: &Lost,
        now: TimeSample,
    ) -> gotthard_core::account::ReleasedIndex {
        let crypto = client.p.crypto();
        let seal = decode_exact(&self.immediate).unwrap();
        let immediate = open_immediate_seal(&lost.code, &seal, lost.id, crypto).unwrap();
        let request =
            EscrowRequest::for_recovery(lost.id, &immediate, &self.recovery, crypto).unwrap();
        client.account.begin_escrow(request).unwrap();
        client
            .account
            .store_released_share(lost.epoch, &self.share)
            .unwrap();
        client
            .account
            .open_escrowed_index(
                &lost.code,
                &decode_exact(&self.history).unwrap(),
                &immediate,
                now,
                crypto,
                &mut VecSink::default(),
            )
            .unwrap()
    }
}

/// Restart after a clean first pass that found nothing, then reopen the saved tiers.
/// `epochs` account epochs pass before the restart.
fn restart_and_reopen(epochs: u64) -> (Lost, TestClient, Blobs, TimeSample) {
    let mut lost = lose_device();
    let (mut client, tiers, hidden) = recover_and_save_tiers(&mut lost);
    client.sync(&mut lost.s, sample(RELEASED)).unwrap();
    client.sync(&mut lost.s, sample(SETTLED)).unwrap();
    assert_eq!(client.old_history(), looking(0));

    for _ in 0..epochs {
        client
            .checkpoint_history(&mut lost.s, sample(SETTLED))
            .unwrap();
    }

    let now = TimeSample {
        boot_id: [2; 16],
        mono_secs: 1,
        ..sample(SETTLED + 1)
    };
    let mut client = restart(client, now);
    client.sync(&mut lost.s, now).unwrap();
    assert_eq!(client.old_history(), OldHistory::NotLooking);

    let index = tiers.reopen(&mut client, &lost, now);
    client.recovery_checkpoint = Some(index.history_key().clone());
    client.sync(&mut lost.s, now).unwrap();
    assert_eq!(client.old_history(), looking(0));
    (lost, client, hidden, now)
}

/// A restart while the backfill still waits must not cost the copy of the first wrap: the
/// app deletes the tiers later, and the server can withhold its own copy.
#[test]
fn the_search_record_survives_a_restart_during_publication() {
    let mut lost = lose_device();
    let (mut client, tiers, archives) = recover_and_save_tiers(&mut lost);
    // Saved with the tiers, before anything is published for the release.
    let search = client
        .archive_search()
        .expect("the record exists from the start");
    assert_eq!(search.released_epoch, lost.epoch);
    client.sync(&mut lost.s, sample(RELEASED)).unwrap();
    assert!(client.account.roster().pending().is_some());
    assert_eq!(client.archive_search(), Some(search.clone()));
    let edge = wrap_edge_prefix(client.account.id(), lost.epoch + 1);
    assert!(!lost.s.withhold_blobs(&edge).is_empty());

    let booted = |boot: u8, wall: u64| TimeSample {
        boot_id: [boot; 16],
        mono_secs: 1,
        ..sample(wall)
    };
    let mut client = restart(client, booted(2, RELEASED + 1));
    let index = tiers.reopen(&mut client, &lost, booted(2, RELEASED + 1));
    client.recovery_checkpoint = Some(index.history_key().clone());
    client.recovery_index = Some(index);
    client.resume_archive_search(search.clone());
    assert_eq!(client.old_history(), OldHistory::Restoring);
    let settled = TimeSample {
        mono_secs: 1 + RECOVERY_DELAY_SECS,
        ..booted(2, SETTLED + 1)
    };
    client.sync(&mut lost.s, settled).unwrap();
    assert_eq!(client.old_history(), looking(0));
    assert!(client.recovery_index.is_none());
    assert_eq!(client.archive_search(), Some(search.clone()));

    // Now the tiers are gone, and only the record is left.
    drop(tiers);
    let later = booted(3, SETTLED + 2);
    let mut client = restart(client, later);
    client.resume_archive_search(search);
    lost.deliver(archives);
    client.sync(&mut lost.s, later).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// A snapshot does not hold the released key. The app reopens it from the saved tiers.
#[test]
fn restart_looks_again_after_reopening_the_saved_tiers() {
    let (mut lost, mut client, hidden, now) = restart_and_reopen(0);
    let published = lost.s.rosters(lost.id);
    assert_eq!(lost.readable(&mut client), [false, false]);

    lost.deliver(hidden);
    client.sync(&mut lost.s, now).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert_eq!(lost.s.rosters(lost.id), published);
}

/// Once publication has finished, the released epoch and the first wrap are enough to go on
/// searching: no share, no sealed tier, no old code. The server withholds that wrap here.
#[test]
fn restart_goes_on_searching_without_the_saved_tiers() {
    for epochs in [0, 3, EPOCHS_PER_LOOK + 6] {
        let mut lost = lose_device();
        let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
        let search = client.archive_search().unwrap();
        assert_eq!(search.released_epoch, lost.epoch);
        for _ in 0..epochs {
            client
                .checkpoint_history(&mut lost.s, sample(SETTLED))
                .unwrap();
        }
        let now = TimeSample {
            boot_id: [2; 16],
            mono_secs: 1,
            ..sample(SETTLED + 1)
        };
        let mut client = restart(client, now);
        let group = client.account.id();
        assert!(client.archive_search().is_none());
        assert!(client.account.history().get(group, lost.epoch).is_none());
        let edge = wrap_edge_prefix(group, lost.epoch + 1);
        assert!(!lost.s.withhold_blobs(&edge).is_empty());

        client.resume_archive_search(search.clone());
        assert_eq!(client.archive_search(), Some(search));
        lost.deliver(hidden);
        let looks = 1 + epochs / EPOCHS_PER_LOOK;
        for look in 1..=looks {
            client.sync(&mut lost.s, now).unwrap();
            assert_eq!(lost.readable(&mut client), [look == looks; 2]);
        }
        assert_eq!(client.old_history(), looking(0));
    }
}

/// One look ends exactly where several keys are held. The next one follows all of them.
#[test]
fn a_walk_goes_on_from_every_key_held_where_it_stopped() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = old.create_space(&mut s, SpaceRule::default());
    let item = old.post_item(&mut s, space, b"older");
    for _ in 0..3 {
        old.checkpoint_history(&mut s, sample(20)).unwrap();
    }
    let (group, top) = (old.account.id(), old.account.epoch());
    let newer = old.account.history().get(group, top).unwrap().clone();
    for fill in 1..=8 {
        let wrong = HistoryKey::from_bytes(group, top - 1, [fill; 32]);
        let author = old.account.author_ref();
        let false_wrap = wrap(&wrong, &newer, &old.p, old.device.signer(), author).unwrap();
        old.account
            .record_published_wrap(&false_wrap, old.p.crypto())
            .unwrap();
        let mut name = wrap_edge_prefix(group, top);
        name.extend(format!("!{fill}").bytes());
        s.put_blob(name, bytes(&false_wrap).unwrap());
    }
    while old.account.epoch() < top - 1 + EPOCHS_PER_LOOK {
        old.checkpoint_history(&mut s, sample(30)).unwrap();
    }
    let mut lost = Lost {
        epoch: old.account.epoch(),
        s,
        code,
        id,
        items: [(space, item); 2],
    };
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    lost.deliver(hidden);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(client.account.history().candidates(group, top - 1).len(), 9);
    assert_eq!(lost.readable(&mut client), [false, false]);
    client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// A walk that met only a false wrap starts over, so the true one still counts later.
#[test]
fn a_true_wrap_that_arrives_after_a_false_one_is_followed() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = old.create_space(&mut s, SpaceRule::default());
    let item = old.post_item(&mut s, space, b"older");
    for _ in 0..EPOCHS_PER_LOOK + 6 {
        old.checkpoint_history(&mut s, sample(20)).unwrap();
    }
    let (group, top) = (old.account.id(), old.account.epoch());
    let newer = old.account.history().get(group, top).unwrap().clone();
    let wrong = HistoryKey::from_bytes(group, top - 1, [9; 32]);
    let author = old.account.author_ref();
    let false_wrap = wrap(&wrong, &newer, &old.p, old.device.signer(), author).unwrap();
    old.account
        .record_published_wrap(&false_wrap, old.p.crypto())
        .unwrap();
    let mut lost = Lost {
        epoch: old.checkpoint_history(&mut s, sample(30)).unwrap(),
        s,
        code,
        id,
        items: [(space, item); 2],
    };
    let edge = wrap_edge_prefix(group, top);
    let true_wraps = lost.s.withhold_blobs(&edge);
    let mut name = edge.clone();
    name.extend(b"!");
    lost.s.put_blob(name, bytes(&false_wrap).unwrap());
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    lost.deliver(hidden);
    for n in 1..4 {
        client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
    }
    assert_eq!(lost.readable(&mut client), [false, false]);
    lost.deliver(true_wraps);
    for n in 4..8 {
        client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
    }
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// After a restart the held account keys have a hole between the reopened epoch and the
/// live one. An entry that claims an epoch in the hole must not stop walks below it.
#[test]
fn gap_above_the_reopened_epoch_does_not_block_older_entries() {
    let (mut lost, mut client, hidden, now) = restart_and_reopen(3);
    let group = client.account.id();
    let live = client.account.epoch();
    assert!(live > lost.epoch + 2);
    lost.s.withhold_blobs(&wrap_edge_prefix(group, live));
    let mut entry: ArchiveEntry =
        decode_exact(&lost.archive_of(lost.items[0].0, &hidden).1).unwrap();
    entry.account_epoch = lost.epoch + 1;
    let name = format!("archive/{}/!", hex(&lost.id.0));
    lost.s.put_blob(name.into_bytes(), bytes(&entry).unwrap());

    lost.deliver(hidden);
    client.sync(&mut lost.s, now).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert_eq!(client.old_history(), looking(1));
}

/// Two entries the lost device signed itself: a second key for an epoch the client already
/// holds, and a space it was never in. The first must not decide what opens in a shared
/// space the person is back in. The second changes nothing.
#[test]
fn contradictory_entries_do_not_decide_what_opens() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let (mut bob, _) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = bob.create_space(&mut s, SpaceRule::default());
    bob.add_person(&mut s, space, id).unwrap();
    old.sync(&mut s, sample(11)).unwrap();
    let key = old.spaces[&space].current_history_key().unwrap().clone();
    let item = old.post_item(&mut s, space, b"shared");
    let info = old.spaces[&space]
        .export_group_info(&old.p, &old.device)
        .unwrap();
    let wrong = HistoryKey::from_bytes(space, key.epoch, [9; 32]);
    let second_key = old.account.seal_archive(&old.p, &wrong, &info).unwrap();

    let foreign = bob.create_space(&mut s, SpaceRule::default());
    let info = bob.spaces[&foreign]
        .export_group_info(&bob.p, &bob.device)
        .unwrap();
    let foreign_key = bob.spaces[&foreign].current_history_key().unwrap();
    let not_ours = old
        .account
        .seal_archive(&old.p, foreign_key, &info)
        .unwrap();

    let mut view = load_roster(&mut s, &bob.p, id, bob.device.id, sample(30)).unwrap();
    let epoch = old.checkpoint_history(&mut s, sample(30)).unwrap();
    let mut lost = Lost {
        s,
        code,
        id,
        epoch,
        items: [(space, item); 2],
    };
    let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
    lost.deliver(hidden);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(client.old_history(), looking(0));

    // Bob lets the new device in, so the space is live and holds the archived key.
    let chain = lost.s.rosters(id);
    for (wire, now) in chain[1..].iter().zip([sample(START), sample(SETTLED)]) {
        view.apply(decode_exact(wire).unwrap(), now, bob.p.crypto())
            .unwrap();
    }
    let (carol, _) = TestClient::first_device(&mut lost.s, sample(SETTLED + 1));
    bob.add_person(&mut lost.s, space, carol.device.account)
        .unwrap();
    bob.sync_person(&mut lost.s, space, id, &mut view, sample(SETTLED + 1))
        .unwrap();
    client.sync(&mut lost.s, sample(SETTLED + 2)).unwrap();
    // A damaged wrap further up must not close the keys already held.
    let live = client.spaces[&space].epoch();
    let wraps = lost.s.withhold_blobs(&wrap_edge_prefix(space, live));
    assert!(live > key.epoch + 1 && !wraps.is_empty());
    for (name, wire) in wraps {
        let mut wrap: WrappedHistoryKey = decode_exact(&wire).unwrap();
        wrap.ct[0] ^= 1;
        lost.s.put_blob(name, bytes(&wrap).unwrap());
    }
    assert_eq!(lost.readable(&mut client), [true, true]);

    for (name, entry) in [("second-key", second_key), ("not-ours", not_ours)] {
        let name = format!("archive/{}/!{name}", hex(&id.0));
        lost.s.put_blob(name.into_bytes(), bytes(&entry).unwrap());
    }
    for n in 3..6 {
        client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
        let expected = if n == 3 {
            vec![(space, key.epoch)]
        } else {
            vec![]
        };
        assert_eq!(conflicts(&client, id), expected);
        assert_eq!(lost.readable(&mut client), [true, true]);
    }
    let history = client.spaces[&space].history();
    assert_eq!(history.candidates(space, key.epoch).len(), 2);
    assert!(history.known(space, key.epoch).is_none());
    assert!(client.space_membership(foreign).is_empty());
    assert!(!client.archived_space_keys.contains_key(&foreign));
    assert_eq!(client.old_history(), looking(2));
}

/// What the last sync reported about two signed keys for one epoch.
fn conflicts(client: &TestClient, id: AccountId) -> Vec<(SpaceId, u64)> {
    let events = client.last_security_events.iter();
    events
        .filter_map(|event| match event {
            gotthard_core::SecurityEvent::HistoryKeyConflict {
                space,
                from_epoch,
                account,
            } => {
                assert_eq!(*account, id);
                Some((*space, *from_epoch))
            }
            _ => None,
        })
        .collect()
}

/// A thief with the stolen phone signs a second entry with a wrong key and picks its name,
/// so it comes first, last, or a whole sync before the true one.
#[test]
fn a_wrong_key_from_a_stolen_device_cannot_hide_a_message() {
    for (name, true_entry_late) in [("!", false), ("~", false), ("!", true)] {
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        let id = old.device.account;
        let space = old.create_space(&mut s, SpaceRule::default());
        let item = old.post_item(&mut s, space, b"kept");
        let epoch = old.spaces[&space].epoch();
        let info = old.spaces[&space]
            .export_group_info(&old.p, &old.device)
            .unwrap();
        let wrong = HistoryKey::from_bytes(space, epoch, [9; 32]);
        let wrong = old.account.seal_archive(&old.p, &wrong, &info).unwrap();
        let released = old.checkpoint_history(&mut s, sample(30)).unwrap();
        let mut lost = Lost {
            s,
            code,
            id,
            epoch: released,
            items: [(space, item); 2],
        };
        let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
        let name = format!("archive/{}/{name}", hex(&id.0));
        lost.s.put_blob(name.into_bytes(), bytes(&wrong).unwrap());
        let mut reported = Vec::new();
        if true_entry_late {
            client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
            reported.extend(conflicts(&client, id));
        }
        lost.deliver(hidden);
        for n in 2..5 {
            client.sync(&mut lost.s, sample(SETTLED + n)).unwrap();
            reported.extend(conflicts(&client, id));
            assert_eq!(lost.readable(&mut client), [true, true]);
        }
        assert_eq!(reported, [(space, epoch)]);
    }
}

/// The thief also signs a second account wrap, or the server adds damaged ones whose names
/// sort first. Neither closes the older history.
#[test]
fn false_account_wraps_cannot_hide_older_entries() {
    for (count, damaged) in [(1, false), (17, true)] {
        let mut s = HonestServer::default();
        let (mut old, code) = TestClient::first_device(&mut s, sample(10));
        let id = old.device.account;
        let space = old.create_space(&mut s, SpaceRule::default());
        let item = old.post_item(&mut s, space, b"older");
        old.checkpoint_history(&mut s, sample(20)).unwrap();
        let (group, top) = (old.account.id(), old.account.epoch());
        let newer = old.account.history().get(group, top).unwrap().clone();
        for n in 0..count {
            let wrong = HistoryKey::from_bytes(group, top - 1, [9; 32]);
            let author = old.account.author_ref();
            let mut false_wrap = wrap(&wrong, &newer, &old.p, old.device.signer(), author).unwrap();
            if damaged {
                false_wrap.ct[0] ^= 1;
            } else {
                old.account
                    .record_published_wrap(&false_wrap, old.p.crypto())
                    .unwrap();
            }
            let mut name = wrap_edge_prefix(group, top);
            name.extend(format!("!{n}").bytes());
            s.put_blob(name, bytes(&false_wrap).unwrap());
        }
        let epoch = old.checkpoint_history(&mut s, sample(30)).unwrap();
        let mut lost = Lost {
            s,
            code,
            id,
            epoch,
            items: [(space, item); 2],
        };
        let (mut client, hidden) = lost.recover_hiding(ARCHIVES);
        lost.deliver(hidden);
        client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
        let expected = if damaged {
            vec![]
        } else {
            vec![(group, top - 1)]
        };
        assert_eq!(conflicts(&client, id), expected);
        assert_eq!(lost.readable(&mut client), [true, true]);
    }
}

/// One bad entry must not cost the person the rest, whether the server serves it from
/// the start of the recovery or only for the sync that settles the backfill.
#[test]
fn a_bad_entry_is_set_aside_and_the_rest_is_restored() {
    for kind in 0..JUNK_KINDS {
        for from_the_start in [true, false] {
            let mut lost = lose_device();
            let held = lost.s.withhold_blobs(ARCHIVES);
            let wire = lost.archive_of(lost.items[0].0, &held).1;
            lost.deliver(held);
            let name = format!("archive/{}/!", hex(&lost.id.0)).into_bytes();
            let junk = junk_entry(kind, &wire);
            if from_the_start {
                lost.s.put_blob(name.clone(), junk.clone());
            }
            let case = format!("kind {kind}, from the start: {from_the_start}");
            let (mut client, _) = TestClient::recover(
                &mut lost.s,
                &lost.code,
                lost.id,
                sample(START),
                sample(RELEASED),
            )
            .unwrap_or_else(|err| panic!("{case}: {err:?}"));
            lost.s.put_blob(name, junk);
            client
                .sync(&mut lost.s, sample(SETTLED))
                .unwrap_or_else(|err| panic!("{case}: {err:?}"));
            assert_eq!(lost.readable(&mut client), [true, true], "{case}");
            assert_eq!(client.old_history(), looking(1), "{case}");
        }
    }
}

/// The account wrap that the older entry needs is missing during the whole recovery.
#[test]
fn a_missing_account_wrap_holds_back_only_the_entries_below_it() {
    let mut lost = lose_device();
    let group = {
        let seal = lost.s.get_blob(&recovery_seal_blob_key(lost.id)).unwrap();
        let p = provider().unwrap();
        open_immediate_seal(
            &lost.code,
            &decode_exact(&seal).unwrap(),
            lost.id,
            p.crypto(),
        )
        .unwrap()
        .account_group
    };
    let wraps = lost
        .s
        .withhold_blobs(&wrap_edge_prefix(group, lost.epoch - 1));
    assert!(!wraps.is_empty());
    let (mut client, _) = TestClient::recover(
        &mut lost.s,
        &lost.code,
        lost.id,
        sample(START),
        sample(RELEASED),
    )
    .unwrap();
    client.sync(&mut lost.s, sample(SETTLED)).unwrap();
    assert_eq!(lost.readable(&mut client), [false, true]);
    assert_eq!(client.old_history(), looking(1));

    lost.deliver(wraps);
    client.sync(&mut lost.s, sample(SETTLED + 1)).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert_eq!(client.old_history(), looking(0));
}

/// The account revoked a device before the loss, and that device's removal list does not
/// cover its archive entry. No server misbehaves here, yet the entry stays closed.
#[test]
fn entries_of_an_earlier_revoked_device_do_not_stop_the_recovery() {
    let mut s = HonestServer::default();
    let (mut first, code) = TestClient::first_device(&mut s, sample(10));
    let id = first.device.account;
    let mut kept = first.add_own_device(&mut s, sample(11));
    first.create_space(&mut s, SpaceRule::default());
    kept.sync(&mut s, sample(12)).unwrap();
    let space = kept.create_space(&mut s, SpaceRule::default());
    let item = kept.post_item(&mut s, space, b"from the lost device");
    let revoked = 12 + gotthard_core::roster::NEW_DEVICE_COOL_OFF_SECS;
    kept.revoke_device(&mut s, first.device.id, sample(revoked))
        .unwrap();
    let start = revoked + RECOVERY_DELAY_SECS;
    kept.sync(&mut s, sample(start)).unwrap();
    let epoch = kept.checkpoint_history(&mut s, sample(start)).unwrap();
    let mut lost = Lost {
        s,
        code,
        id,
        epoch,
        items: [(space, item); 2],
    };
    let released = start + RECOVERY_DELAY_SECS;
    let (mut client, _) =
        TestClient::recover(&mut lost.s, &lost.code, id, sample(start), sample(released)).unwrap();
    client
        .sync(&mut lost.s, sample(released + RECOVERY_DELAY_SECS))
        .unwrap();
    assert_eq!(client.old_history(), looking(1));
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// A spoiled wrap near the live epoch makes every walk from there fail. An entry that
/// asks for that walk must not use up the epochs the old history needs.
#[test]
fn walks_below_the_live_epoch_do_not_use_up_the_old_history_budget() {
    let (mut lost, mut client, hidden, now) = restart_and_reopen(EPOCHS_PER_LOOK + 2);
    let edge = wrap_edge_prefix(client.account.id(), client.account.epoch());
    for (name, wire) in lost.s.withhold_blobs(&edge) {
        let mut wrap: WrappedHistoryKey = decode_exact(&wire).unwrap();
        wrap.ct[0] ^= 1;
        lost.s.put_blob(name, bytes(&wrap).unwrap());
    }
    let mut entry: ArchiveEntry =
        decode_exact(&lost.archive_of(lost.items[0].0, &hidden).1).unwrap();
    entry.account_epoch = lost.epoch + 1;
    let name = format!("archive/{}/!", hex(&lost.id.0));
    lost.s.put_blob(name.into_bytes(), bytes(&entry).unwrap());

    lost.deliver(hidden);
    client.sync(&mut lost.s, now).unwrap();
    assert_eq!(lost.readable(&mut client), [true, true]);
}

fn restart(client: TestClient, now: TimeSample) -> TestClient {
    assert!(client.spaces.is_empty());
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, client.device.id);
    let snapshot = client
        .account
        .snapshot(crate::snapshot_export(&client.p))
        .unwrap();
    let saved = store
        .seal_with_inventory(None, &snapshot, &client.p, crate::snapshot_inventory)
        .unwrap();
    store.commit(1).unwrap();
    let state = store
        .open_with_inventory(
            &saved,
            client.p.crypto(),
            &mut VecSink::default(),
            crate::snapshot_inventory,
        )
        .unwrap();
    let account =
        Account::from_restored(&client.p, &client.device, client.account.id(), state).unwrap();
    TestClient {
        account,
        now,
        recovery_index: None,
        recovery_checkpoint: None,
        first_wrap: None,
        recovery_backfill: None,
        archive_watch: None,
        index_cursor: Default::default(),
        removal_proofs: Default::default(),
        sync_reports: Default::default(),
        ..client
    }
}
