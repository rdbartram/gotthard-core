//! Honest invitations on many trees. A small run is part of the normal tests. The full one is
//! a release step of scripts/ci-local.sh:
//!   cargo test --locked --release -p gotthard-core --test invite_honest -- --ignored --nocapture
//! More rounds: HONEST_SEEDS=20 (default 2), HONEST_STEPS=40 (default 12).
//!
//! It uses only public functions, so it fits any version of the check in `stage_welcome`.
//! Every invitation here is honest. If one is refused, the check raises a false alarm.
//! Everyone then stays in the group and must follow all later changes by other members, so a
//! device that joined without a key it needs is noticed as well.
use gotthard_core::{
    roster::RosterView,
    space::{Space, SpaceRule},
    AccountId,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{
    tls_codec::{Deserialize, Serialize},
    GroupId, KeyPackage, LeafNodeIndex, MlsGroup, MlsMessageIn, OpenMlsProvider,
    ProcessedMessageContent,
};
use std::collections::BTreeMap;

const T: u64 = 100_000;
type Directory = BTreeMap<AccountId, RosterView>;

/// Small repeatable random numbers (splitmix64).
struct Dice(u64);
impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below as u64) as usize
    }
}

/// One person with one or two devices. All devices of a person join and leave together.
type Person = Vec<TestClient>;

fn person(devices: usize, dir: &mut Directory) -> Person {
    let mut server = HonestServer::default();
    let (first, _) = TestClient::first_device(&mut server, sample(T));
    let mut all = vec![first];
    for _ in 1..devices {
        let next = all[0].add_own_device(&mut server, sample(T));
        all.push(next);
    }
    let roster = all[0].account.roster().clone();
    dir.insert(all[0].device.account, roster);
    all
}

#[derive(Default, Debug)]
struct Seen {
    invitations: usize,
    without_path: usize,
    several_at_once: usize,
    with_removal: usize,
    by_someone_else_than_the_owner: usize,
    with_blank_parents: usize,
    with_unmerged_leaves: usize,
    rejoins: usize,
    largest: usize,
}

struct Run {
    id: GroupId,
    inside: Vec<Person>,
    dir: Directory,
    dice: Dice,
    seen: Seen,
    name: String,
}

impl Run {
    fn new(name: String, seed: u64) -> Self {
        let mut dir = Directory::new();
        let owner = person(1, &mut dir);
        let a = &owner[0];
        let space = Space::create(&a.p, &a.device, SpaceRule::default(), sample(T)).unwrap();
        Self {
            id: GroupId::from_slice(&space.id().0),
            inside: vec![owner],
            dir,
            dice: Dice(seed),
            seen: Seen::default(),
            name,
        }
    }
    fn group(&self, c: &TestClient) -> MlsGroup {
        MlsGroup::load(c.p.storage(), &self.id).unwrap().unwrap()
    }
    fn devices(&self) -> usize {
        self.inside.iter().map(Vec::len).sum()
    }

    /// Everyone but the sender follows the change. `by` is (person, device).
    fn all_follow(&self, by: (usize, usize), commit: &[u8], want: &[u8]) {
        for (i, person) in self.inside.iter().enumerate() {
            for (j, c) in person.iter().enumerate() {
                if (i, j) == by {
                    continue;
                }
                let mut group = self.group(c);
                let message = MlsMessageIn::tls_deserialize_exact(commit).unwrap();
                let message = message.try_into_protocol_message().unwrap();
                let done = group
                    .process_message(&c.p, message)
                    .unwrap_or_else(|e| panic!("{}: {i}.{j} can't follow: {e:?}", self.name));
                let ProcessedMessageContent::StagedCommitMessage(staged) = done.into_content()
                else {
                    panic!("not a commit")
                };
                group.merge_staged_commit(&c.p, *staged).unwrap();
                assert_eq!(
                    group.epoch_authenticator().as_slice(),
                    want,
                    "{}",
                    self.name
                );
            }
        }
    }

    /// One change by a random device: adds `adds` people, removes `removals`, or neither.
    fn change(&mut self, adds: Vec<usize>, removals: usize, path: bool) {
        let who = self.dice.roll(self.inside.len());
        let device = self.dice.roll(self.inside[who].len());
        // Never the owner (0) and never the sender.
        let mut gone = Vec::new();
        for _ in 0..removals {
            let pick = self.dice.roll(self.inside.len());
            if pick != 0 && pick != who && !gone.contains(&pick) {
                gone.push(pick);
            }
        }
        let new: Vec<Person> = adds.iter().map(|n| person(*n, &mut self.dir)).collect();
        let packages: Vec<KeyPackage> = new
            .iter()
            .flatten()
            .map(|c| c.device.key_package(&c.p).unwrap())
            .collect();
        let by = &self.inside[who][device];
        let mut group = self.group(by);
        let leaves: Vec<LeafNodeIndex> = group
            .members()
            .filter(|m| {
                let held = |c: &TestClient| c.device.public_key() == m.signature_key;
                gone.iter().any(|g| self.inside[*g].iter().any(held))
            })
            .map(|m| m.index)
            .collect();
        let path = path || !leaves.is_empty() || packages.is_empty();
        let (with_removal, count) = (!leaves.is_empty(), packages.len());
        let bundle = group
            .commit_builder()
            .propose_removals(leaves)
            .propose_adds(packages)
            .force_self_update(path)
            .load_psks(by.p.storage())
            .unwrap()
            .build(by.p.rand(), by.p.crypto(), by.device.signer(), |_| true)
            .unwrap()
            .stage_commit(&by.p)
            .unwrap();
        let commit = bundle.commit().tls_serialize_detached().unwrap();
        let welcome = bundle.to_welcome_msg();
        group.merge_pending_commit(&by.p).unwrap();
        let want = group.epoch_authenticator().as_slice().to_vec();

        // The removed people are gone before the others follow.
        let sender = by.device.id;
        let mut index = 0;
        self.inside.retain(|_| {
            index += 1;
            !gone.contains(&(index - 1))
        });
        let who = self
            .inside
            .iter()
            .position(|p| p.iter().any(|c| c.device.id == sender))
            .unwrap();
        self.all_follow((who, device), &commit, &want);

        if count > 0 {
            let welcome = welcome.unwrap().tls_serialize_detached().unwrap();
            let (blank, unmerged) = self.tree(&group);
            self.seen.without_path += usize::from(!path);
            self.seen.several_at_once += usize::from(count > 1);
            self.seen.with_removal += usize::from(with_removal);
            self.seen.by_someone_else_than_the_owner += usize::from(who != 0);
            self.seen.with_blank_parents += usize::from(blank);
            self.seen.with_unmerged_leaves += usize::from(unmerged);
            for c in new.iter().flatten() {
                self.seen.invitations += 1;
                let joined = Space::join(&c.p, &c.device, &welcome, &mut self.dir, sample(T))
                    .unwrap_or_else(|e| {
                        panic!(
                            "FALSE ALARM in {}: {e:?} (path: {path}, added: {count}, removal: {with_removal}, devices: {})",
                            self.name,
                            self.devices()
                        )
                    });
                assert_eq!(joined.epoch_authenticator(), want, "{}", self.name);
            }
        }
        self.inside.extend(new);
        self.seen.largest = self.seen.largest.max(self.devices());
    }

    /// Does the tree have free parent places, and parents with unmerged leaves?
    fn tree(&self, group: &MlsGroup) -> (bool, bool) {
        let bytes = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        let mut rest = bytes.as_slice();
        let _ = vector_len(&mut rest);
        let tree = group.export_ratchet_tree();
        let tree = openmls::prelude::RatchetTreeIn::from(tree);
        let (mut blank, mut unmerged, mut index) = (false, false, 0usize);
        let mut nodes = tree.nodes();
        while let Some((present, tail)) = rest.split_first() {
            rest = tail;
            if *present == 1 {
                use openmls::prelude::tls_codec::Size;
                let (node, tail) = rest.split_at(nodes.next().unwrap().tls_serialized_len());
                rest = tail;
                // A parent ends with its list of unmerged leaves. Empty means one zero byte
                // after the parent hash, so walk the three vectors.
                if index % 2 == 1 {
                    let mut parent = &node[1..];
                    for _ in 0..2 {
                        let len = vector_len(&mut parent);
                        parent = &parent[len..];
                    }
                    unmerged |= vector_len(&mut parent) > 0;
                }
            } else if index % 2 == 1 {
                blank = true;
            }
            index += 1;
        }
        (blank, unmerged)
    }

    /// Somebody lost the group and joins again from outside, with a GroupInfo of any member.
    fn rejoin(&mut self) {
        let who = self.dice.roll(self.inside.len());
        if who == 0 || self.inside[who].len() != 1 {
            return;
        }
        let info = {
            let a = &self.inside[0][0];
            let info = self.group(a);
            let info = info.export_group_info(a.p.crypto(), a.device.signer(), true);
            info.unwrap().tls_serialize_detached().unwrap()
        };
        let c = &self.inside[who][0];
        self.group(c).delete(c.p.storage()).unwrap();
        let (space, commit) =
            Space::rejoin_external(&c.p, &c.device, &info, &mut self.dir, sample(T)).unwrap();
        self.all_follow((who, 0), &commit, space.epoch_authenticator());
        self.seen.rejoins += 1;
    }
}

/// Reads the length of a TLS vector and moves past it.
fn vector_len(bytes: &mut &[u8]) -> usize {
    let size = 1 << (bytes[0] >> 6);
    let (head, rest) = bytes.split_at(size);
    *bytes = rest;
    head.iter().enumerate().fold(0, |n, (i, b)| {
        n << 8 | usize::from(if i == 0 { b & 0x3f } else { *b })
    })
}

fn setting(name: &str, usual: u64) -> u64 {
    let value = std::env::var(name).ok();
    value.map_or(usual, |v| v.parse().unwrap())
}

/// `size` is the number of devices the group grows to and then stays near.
fn many_trees(size: usize, seeds: u64, steps: u64) {
    for seed in 0..seeds {
        let mut run = Run::new(
            format!("size {size}, seed {seed}"),
            seed * 1_000 + size as u64,
        );
        while run.devices() < size {
            let room = size - run.devices();
            let people = 1 + run.dice.roll(room.min(6));
            let mut adds = Vec::new();
            let mut left = room;
            for _ in 0..people {
                if left == 0 {
                    break;
                }
                let n = if left > 1 && run.dice.roll(4) == 0 {
                    2
                } else {
                    1
                };
                adds.push(n);
                left -= n;
            }
            let path = run.dice.roll(2) == 0;
            run.change(adds, 0, path);
        }
        for _ in 0..steps {
            let kind = run.dice.roll(8);
            let path = run.dice.roll(2) == 0;
            let room = (size + 1).saturating_sub(run.devices());
            let adds = 1 + run.dice.roll(3);
            match kind {
                0 => run.change(vec![], 0, true),
                1 => run.change(vec![], 3, true),
                2 => run.rejoin(),
                // Adds and removes in one change.
                3..=5 => run.change(vec![1; adds], 3, path),
                _ if room == 0 => run.change(vec![1], 2, true),
                _ => run.change(vec![1; adds.min(room)], 0, path),
            }
        }
        println!("HONEST {}: {:?}", run.name, run.seen);
        assert!(run.seen.invitations > 0);
    }
}

#[test]
fn honest_invitations_are_never_refused() {
    for size in [2, 3, 5, 9] {
        many_trees(size, 1, 6);
    }
}

macro_rules! sizes {
    ($($name:ident: $size:expr),*) => {$(
        #[test]
        #[ignore = "full run, in the release step of scripts/ci-local.sh"]
        fn $name() { many_trees($size, setting("HONEST_SEEDS", 2), setting("HONEST_STEPS", 12)) }
    )*};
}
sizes!(
    honest_2: 2, honest_3: 3, honest_4: 4, honest_5: 5, honest_7: 7, honest_8: 8, honest_9: 9,
    honest_13: 13, honest_16: 16, honest_17: 17, honest_24: 24, honest_33: 33, honest_40: 40
);
