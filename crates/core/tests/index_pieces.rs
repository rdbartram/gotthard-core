//! Anna loses every device shortly after two of them wrote at nearly the same time. The stored
//! copy then names a shorter list of messages than the one that the server has (spec/02
//! "Pre-loss cut-off").
use gotthard_core::{decode_exact, history::ArchiveEntry};
use gotthard_core::{roster::RECOVERY_DELAY_SECS, space::SpaceRule, AccountId, CoreError, ItemId};
use gotthard_core::{RecoveryCode, SpaceId};
use gotthard_testkit::{
    recovery_history_seal_blob_key, recovery_seal_blob_key, sample, DeliveryServer, HonestServer,
    TestClient,
};
use std::collections::BTreeMap;

const LOSS: u64 = 500_000;
const OLD: &[u8] = b"written long before";
const LATE: &[u8] = b"written just before the loss";
type Blobs = BTreeMap<Vec<u8>, Vec<u8>>;

struct Anna {
    s: HonestServer,
    account: AccountId,
    code: RecoveryCode,
    space: SpaceId,
    old: ItemId,
}

/// Anna wrote a message on the laptop. The laptop and the phones are all up to date.
fn anna(phones: usize) -> (Anna, TestClient, Vec<TestClient>) {
    let mut s = HonestServer::default();
    let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
    let space = laptop.create_space(&mut s, SpaceRule::default());
    let old = laptop.post_item(&mut s, space, OLD);
    let mut others: Vec<TestClient> = Vec::new();
    for _ in 0..phones {
        let new = laptop.add_own_device(&mut s, sample(11));
        for other in &mut others {
            other.sync(&mut s, sample(11)).unwrap();
        }
        others.push(new);
    }
    for _ in 0..2 {
        laptop.sync(&mut s, sample(12)).unwrap();
        for other in &mut others {
            other.sync(&mut s, sample(12)).unwrap();
        }
    }
    let account = laptop.device.account;
    let a = Anna {
        s,
        account,
        code,
        space,
        old,
    };
    (a, laptop, others)
}

impl Anna {
    /// Everything is lost. Returns Anna's new device, and after how many waits of 72 hours it
    /// reads the old message. The wait before the recovery takes effect isn't counted.
    fn waits(&mut self) -> (TestClient, Option<u64>) {
        let (s, done) = (&mut self.s, LOSS + RECOVERY_DELAY_SECS);
        let (mut new, _) =
            TestClient::recover(s, &self.code, self.account, sample(LOSS), sample(done)).unwrap();
        for wait in 0..5 {
            let now = done + wait * RECOVERY_DELAY_SECS;
            // A list that is still missing is an error on every sync, and the app tells Anna.
            for at in [now, now + 1] {
                let told = new.sync(s, sample(at));
                assert!(matches!(
                    told,
                    Ok(_) | Err(CoreError::RemovalSealNotEscrowed)
                ));
            }
            if new.read_item(s, self.space, self.old) == Ok(OLD.to_vec()) {
                return (new, Some(wait));
            }
        }
        (new, None)
    }

    fn copy(&mut self) -> Blobs {
        let names = [
            recovery_seal_blob_key(self.account),
            recovery_history_seal_blob_key(self.account),
        ];
        names
            .into_iter()
            .map(|name| (name.clone(), self.s.get_blob(&name).unwrap()))
            .collect()
    }

    fn put(&mut self, blobs: Blobs) {
        for (name, value) in blobs {
            self.s.put_blob(name, value);
        }
    }

    fn lists(&mut self) -> Vec<Vec<u8>> {
        self.s.list_blobs(b"authored-index/")
    }
}

/// The phone has made a commit and a copy. The laptop wrote something before it saw that.
#[test]
fn a_message_written_before_seeing_the_others_commit_costs_no_extra_wait() {
    for laptop_commits in [false, true] {
        let (mut a, mut laptop, mut phones) = anna(1);
        phones[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
        let late = laptop.post_item(&mut a.s, a.space, LATE);
        laptop.sync(&mut a.s, sample(14)).unwrap();
        if laptop_commits {
            laptop.checkpoint_history(&mut a.s, sample(15)).unwrap();
        }
        drop((laptop, phones));
        let (mut new, waits) = a.waits();
        assert_eq!(waits, Some(1));
        // The phone's copy doesn't prove the late message, so it stays closed with an error. A
        // copy that names it opens it too.
        let read = new.read_item(&mut a.s, a.space, late);
        if laptop_commits {
            assert_eq!(read, Ok(LATE.to_vec()));
        } else {
            assert_eq!(read, Err(CoreError::AuthorNotCovered));
        }
    }
}

/// A device that was never online again after the commit of which the copy was made. Its list is
/// sealed under an older key. That key opens only once the other device's list has taken effect,
/// and then its own list has to wait for 72 hours as well.
#[test]
fn a_device_that_was_not_online_again_costs_a_second_wait() {
    for laptop_writes in [false, true] {
        let (mut a, mut laptop, mut phones) = anna(1);
        phones[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
        if laptop_writes {
            laptop.post_item(&mut a.s, a.space, LATE);
        }
        drop((laptop, phones));
        assert_eq!(a.waits().1, Some(2));
    }
}

/// The server has the laptop's commit, but not its list yet. The phone commits on top, so its
/// copy names neither the laptop's newest entry nor the key that the laptop wrapped.
#[test]
fn a_commit_before_the_others_list_arrived_loses_nothing() {
    for (phones, arrives, expected) in [(1, true, 1), (2, true, 1), (1, false, 2), (2, false, 2)] {
        let (mut a, mut laptop, mut others) = anna(phones);
        laptop.commit_epoch(&mut a.s, sample(13)).unwrap();
        for other in &mut others {
            other.sync(&mut a.s, sample(13)).unwrap();
        }
        others[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
        if arrives {
            laptop.sync(&mut a.s, sample(14)).unwrap();
        }
        for other in &mut others[1..] {
            other.sync(&mut a.s, sample(14)).unwrap();
        }
        drop((laptop, others));
        let waits = a.waits().1;
        assert_eq!(waits, Some(expected), "{phones} phones, arrives: {arrives}");
    }
}

/// The server kept every copy. Whichever one the recovery opens, the old message comes back.
#[test]
fn every_old_copy_still_brings_the_old_message_back() {
    for kept in 0..4 {
        let (mut a, mut laptop, mut phones) = anna(1);
        let mut copies = vec![a.copy()];
        laptop.commit_epoch(&mut a.s, sample(13)).unwrap();
        phones[0].sync(&mut a.s, sample(13)).unwrap();
        phones[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
        copies.push(a.copy());
        laptop.post_item(&mut a.s, a.space, LATE);
        laptop.sync(&mut a.s, sample(14)).unwrap();
        laptop.checkpoint_history(&mut a.s, sample(15)).unwrap();
        copies.push(a.copy());
        phones[0].sync(&mut a.s, sample(16)).unwrap();
        phones[0].checkpoint_history(&mut a.s, sample(17)).unwrap();
        copies.push(a.copy());
        drop((laptop, phones));
        a.put(copies.swap_remove(kept));
        assert!(matches!(a.waits().1, Some(1 | 2)), "copy {kept}");
    }
}

/// The laptop has sealed its list again and stops before anything is uploaded. After the restart
/// it writes the whole list once more.
#[test]
fn a_restart_between_sealing_and_uploading_loses_nothing() {
    for back in [false, true] {
        let (mut a, mut laptop, mut phones) = anna(1);
        phones[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
        laptop.post_item(&mut a.s, a.space, LATE);
        let before = a.lists();
        laptop.sync(&mut a.s, sample(14)).unwrap();
        let sealed: Vec<_> = a.lists();
        for name in sealed.iter().filter(|name| !before.contains(name)) {
            a.s.withhold_blobs(name);
        }
        assert_eq!(a.lists(), before);
        if back {
            // The position up to which it had uploaded isn't saved, so it starts at zero.
            let p = &laptop.p;
            let mut cursor = Default::default();
            while let Some((entry, next)) = laptop.account.next_index_archive(p, &cursor).unwrap() {
                let wire = tls_codec::Serialize::tls_serialize_detached(&entry).unwrap();
                let mut name = before[0].clone();
                let end = name.len();
                name[end - 8..].copy_from_slice(format!("{:08x}", entry.space_epoch).as_bytes());
                a.s.put_blob(name, wire);
                cursor = next;
            }
        }
        drop((laptop, phones));
        assert_eq!(a.waits().1, Some(if back { 1 } else { 2 }));
    }
}

/// The phone processes the laptop's commit, but the app stops before its own wrap reaches the
/// server. It wraps again before it seals its next copy, so the old message still comes back.
#[test]
fn a_wrap_lost_in_a_restart_is_made_again_before_the_next_copy() {
    let (mut a, mut laptop, mut phones) = anna(1);
    laptop.commit_epoch(&mut a.s, sample(13)).unwrap();
    let before = a.s.list_blobs(b"wrap/");
    phones[0].sync(&mut a.s, sample(13)).unwrap();
    let made: Vec<_> = a.s.list_blobs(b"wrap/");
    let lost: Vec<_> = made.iter().filter(|name| !before.contains(name)).collect();
    assert_eq!(lost.len(), 1);
    a.s.withhold_blobs(lost[0]);
    phones[0].checkpoint_history(&mut a.s, sample(14)).unwrap();
    laptop.sync(&mut a.s, sample(15)).unwrap();
    drop((laptop, phones));
    assert_eq!(a.waits().1, Some(1));
}

/// A longer piece counts only under the copy's own key. The laptop restarts after the phone's
/// copy and writes its whole list again, still under the older key. If the server then hides the
/// piece that ends at the commitment, the laptop's list counts as missing.
#[test]
fn a_longer_piece_under_an_older_key_is_not_used() {
    let (mut a, mut laptop, mut phones) = anna(1);
    phones[0].checkpoint_history(&mut a.s, sample(13)).unwrap();
    let copy_epoch = phones[0].account.epoch();
    // The copy commits to the laptop's list as it was then.
    let laptop_id = laptop.device.id;
    let commitment = a
        .lists()
        .iter()
        .map(|name| decode_exact::<ArchiveEntry>(&a.s.get_blob(name).unwrap()).unwrap())
        .filter(|entry| entry.author.device == laptop_id)
        .map(|entry| entry.space_epoch)
        .max()
        .unwrap();
    laptop.post_item(&mut a.s, a.space, LATE);
    let (p, mut cursor) = (&laptop.p, Default::default());
    let mut whole = Vec::new();
    while let Some((entry, next)) = laptop.account.next_index_archive(p, &cursor).unwrap() {
        whole.push(entry);
        cursor = next;
    }
    drop((laptop, phones));
    let [whole] = &whole[..] else {
        panic!("one piece")
    };
    assert!(whole.account_epoch < copy_epoch);
    // Hide the laptop's piece that ends at the commitment.
    for name in a.lists() {
        let entry: ArchiveEntry = decode_exact(&a.s.get_blob(&name).unwrap()).unwrap();
        if entry.author.device == laptop_id && entry.space_epoch == commitment {
            a.s.withhold_blobs(&name);
        }
    }
    let mut name = a.lists()[0].clone();
    name.extend_from_slice(b"-restart");
    a.s.put_blob(
        name,
        tls_codec::Serialize::tls_serialize_detached(whole).unwrap(),
    );
    assert_eq!(a.waits().1, None);
}

/// A recovered device has to wait for older keys. No other device hands them over early.
#[test]
fn nobody_wraps_older_keys_again_while_a_recovery_is_in_effect() {
    let (mut a, laptop, phones) = anna(1);
    drop((laptop, phones));
    let (s, done) = (&mut a.s, sample(LOSS + RECOVERY_DELAY_SECS));
    let (new, _) =
        TestClient::recover_before_backfill(s, &a.code, a.account, sample(LOSS), done).unwrap();
    assert_eq!(new.account.rewrap_previous_epoch(&new.p).unwrap(), None);
}
