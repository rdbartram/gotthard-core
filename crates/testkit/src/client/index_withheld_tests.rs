//! One device's missing authored index must not hold back the other devices' history.
use super::*;
use crate::{sample, HonestServer};
use gotthard_core::roster::RECOVERY_DELAY_SECS;

const START: u64 = 50_000;
const RELEASED: u64 = START + RECOVERY_DELAY_SECS;
const SETTLED: u64 = RELEASED + RECOVERY_DELAY_SECS;
const MISSING: Result<(), CoreError> = Err(CoreError::RemovalSealNotEscrowed);

/// A phone and a laptop, both lost, with one archived space each.
struct Lost {
    s: HonestServer,
    code: RecoveryCode,
    id: AccountId,
    laptop: DeviceId,
    /// The phone's, then the laptop's.
    items: [(SpaceId, ItemId); 2],
}

impl Lost {
    /// The laptop is offline for the phone's last checkpoint, so its index stays under an
    /// older account epoch. That key is reached only through the phone's account wraps.
    fn new() -> Self {
        let mut s = HonestServer::default();
        let (mut phone, code) = TestClient::first_device(&mut s, sample(10));
        let mut laptop = phone.add_own_device(&mut s, sample(11));
        laptop.sync(&mut s, sample(12)).unwrap();
        let items = [&mut phone, &mut laptop].map(|device| {
            let space = device.create_space(&mut s, SpaceRule::default());
            (space, device.post_item(&mut s, space, b"before the loss"))
        });
        phone.checkpoint_history(&mut s, sample(20)).unwrap();
        Self {
            s,
            code,
            id: phone.device.account,
            laptop: laptop.device.id,
            items,
        }
    }

    fn recover(&mut self) -> TestClient {
        let (start, released) = (sample(START), sample(RELEASED));
        TestClient::recover(&mut self.s, &self.code, self.id, start, released)
            .unwrap()
            .0
    }

    /// Take the laptop's index entries away.
    fn hide_laptop_index(&mut self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut hidden = Vec::new();
        for (name, wire) in self.s.withhold_blobs(b"authored-index/") {
            let entry: ArchiveEntry = decode_exact(&wire).unwrap();
            if entry.author.device == self.laptop {
                hidden.push((name, wire));
            } else {
                self.s.put_blob(name, wire);
            }
        }
        assert!(!hidden.is_empty());
        hidden
    }

    fn sync(&mut self, client: &mut TestClient, at: u64) -> Result<(), CoreError> {
        client.sync(&mut self.s, sample(at)).map(|_| ())
    }

    fn readable(&mut self, client: &mut TestClient) -> [bool; 2] {
        self.items
            .map(|(space, item)| client.read_item(&mut self.s, space, item).is_ok())
    }

    fn missing(&self) -> BTreeMap<DeviceId, BackfillOmission> {
        BTreeMap::from([(self.laptop, BackfillOmission::IndexMissing)])
    }
}

#[test]
fn a_withheld_index_holds_back_only_its_own_device() {
    let mut lost = Lost::new();
    let hidden = lost.hide_laptop_index();
    let mut client = lost.recover();
    assert_eq!(client.backfill_omissions, lost.missing());

    // The phone's history is back, and every sync shows that the laptop's proof is missing.
    for at in [SETTLED, SETTLED + 1] {
        assert_eq!(lost.sync(&mut client, at), MISSING);
        assert_eq!(client.backfill_omissions, lost.missing());
        assert_eq!(lost.readable(&mut client), [true, false]);
        let unopened = OldHistory::LookingForMore { unopened: 1 };
        assert_eq!(client.old_history(), unopened);
    }
    assert!(client.account.roster().pending().is_none());

    for (name, wire) in hidden {
        lost.s.put_blob(name, wire);
    }
    assert_eq!(lost.sync(&mut client, SETTLED + 2), Ok(()));
    assert!(client.account.roster().pending().is_some());
    assert_eq!(lost.readable(&mut client), [true, false]);
    let sealed = SETTLED + 2 + RECOVERY_DELAY_SECS;
    assert_eq!(lost.sync(&mut client, sealed), Ok(()));
    assert_eq!(lost.readable(&mut client), [true, true]);
    assert!(client.recovery_index.is_none());
    assert!(!client
        .backfill_omissions
        .values()
        .any(|reason| *reason == BackfillOmission::IndexMissing));
}

/// Nothing is withheld here. The laptop's index opens once the phone's wraps do.
#[test]
fn an_offline_device_does_not_block_the_recovery() {
    let mut lost = Lost::new();
    let mut client = lost.recover();
    assert_eq!(client.backfill_omissions, lost.missing());
    assert_eq!(lost.sync(&mut client, SETTLED), MISSING);
    assert_eq!(lost.readable(&mut client), [true, false]);

    assert_eq!(lost.sync(&mut client, SETTLED + 1), Ok(()));
    let sealed = SETTLED + 1 + RECOVERY_DELAY_SECS;
    assert_eq!(lost.sync(&mut client, sealed), Ok(()));
    assert_eq!(lost.readable(&mut client), [true, true]);
}

/// Too many false entries for one device use up only that device's limit.
#[test]
fn flooding_one_index_does_not_hold_back_the_other() {
    let mut lost = Lost::new();
    let mut entries: Vec<ArchiveEntry> = lost
        .hide_laptop_index()
        .iter()
        .map(|(_, wire)| decode_exact(wire).unwrap())
        .collect();
    entries.sort_by_key(|entry| entry.space_epoch);
    let newest = entries.last().unwrap().space_epoch;
    // Above the committed count an entry would be ignored and use up nothing.
    let mut entry = entries.remove(0);
    entry.author.sig[0] ^= 1;
    let wire = bytes(&entry).unwrap();
    for n in 0..=gotthard_core::MAX_HISTORY_WALK as u64 + newest {
        let name = format!("authored-index/{}/!{n}", hex(&lost.id.0));
        lost.s.put_blob(name.into_bytes(), wire.clone());
    }
    let mut client = lost.recover();
    assert_eq!(client.backfill_omissions, lost.missing());
    assert_eq!(lost.sync(&mut client, SETTLED), MISSING);
    assert_eq!(lost.readable(&mut client), [true, false]);
}
