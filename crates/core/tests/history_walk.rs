//! Attacks on the backward history walk (GOT-41): false, badly signed and flooding wraps.
use gotthard_core::{
    authorship::{
        AuthorDirectory, AuthorRef, AuthorStatus, SpaceAuthorDirectory, SpaceMembershipInterval,
    },
    chunked::{open_chunk_at, seal_object},
    device::Device,
    history::{
        wrap, HistoryChain, HistoryKey, HistoryWalker, KeyOrigin, WalkStep, WrapVerification,
        WrappedHistoryKey,
    },
    item::{open_item_with_ref, seal_item, ContentType, SealedItem},
    space::{HistoryAccess, SpaceRule},
    AccountId, CoreError, DeviceId, ItemId, SecurityEvent, SecurityEventSink, SpaceId, TimeSample,
    VecSink, MAX_WRAP_CANDIDATES_PER_EDGE,
};
use gotthard_testkit::{wrap_blob_key, wrap_edge_prefix, DeliveryServer, HonestServer, TestClient};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;
use tls_codec::Serialize as _;

#[path = "support/wraps.rs"]
mod wrap_fixture;

const T: gotthard_core::TimeSample = gotthard_testkit::sample(100_000);
const ALLOW: SpaceRule = SpaceRule {
    history_for_new_people: HistoryAccess::Allow,
};

fn client(server: &mut HonestServer) -> TestClient {
    TestClient::first_device(server, T).0
}

fn upload(server: &mut HonestServer, by: &TestClient, w: &WrappedHistoryKey) -> Vec<u8> {
    let bytes = w.tls_serialize_detached().unwrap();
    let key = wrap_blob_key(w.space, w.to_epoch, &bytes, by.p.crypto()).unwrap();
    server.put_blob(key.clone(), bytes);
    key
}

/// Sign a made-up `H(to - 1)` under the true `H(to)` that the attacker holds.
fn false_wrap(by: &TestClient, space: SpaceId, to: u64, fill: u8) -> WrappedHistoryKey {
    wrap(
        &HistoryKey::from_bytes(space, to - 1, [fill; 32]),
        by.spaces[&space].history().get(space, to).unwrap(),
        &by.p,
        by.device.signer(),
        by.account.author_ref(),
    )
    .unwrap()
}

/// Alice writes at epoch 0, updates (1), then adds Mallory (2).
struct World {
    server: HonestServer,
    alice: TestClient,
    mallory: TestClient,
    space: SpaceId,
    item: ItemId,
}

impl World {
    fn new() -> Self {
        let mut server = HonestServer::default();
        let mut alice = client(&mut server);
        let mut mallory = client(&mut server);
        let space = alice.create_space(&mut server, ALLOW);
        let item = alice.post_item(&mut server, space, b"before");
        alice.update_space(&mut server, space).unwrap();
        alice
            .add_person(&mut server, space, mallory.device.account)
            .unwrap();
        mallory.sync(&mut server, T).unwrap();
        assert_eq!(mallory.spaces[&space].epoch(), 2);
        Self {
            server,
            alice,
            mallory,
            space,
            item,
        }
    }

    /// A newcomer who holds the true membership record.
    fn carla(&mut self) -> TestClient {
        let mut carla = client(&mut self.server);
        self.alice
            .add_person(&mut self.server, self.space, carla.device.account)
            .unwrap();
        carla.sync(&mut self.server, T).unwrap();
        carla
            .historical_membership
            .extend_from_slice(&self.alice.historical_membership);
        carla
    }

    fn read(&mut self, by: &mut TestClient) -> Result<Vec<u8>, CoreError> {
        by.read_item(&mut self.server, self.space, self.item)
    }
}

#[test]
fn false_wrap_by_newcomer_guest_or_removed_member_does_not_close_history() {
    // Roles are not enforced on main yet, so a guest is a member who only stays briefly.
    // The walk treats all three alike: each was a member at the destination epoch.
    for role in ["newcomer", "guest", "removed member"] {
        let mut w = World::new();
        match role {
            "newcomer" => {}
            "guest" => {
                let mut guest = client(&mut w.server);
                w.alice
                    .add_person(&mut w.server, w.space, guest.device.account)
                    .unwrap();
                guest.sync(&mut w.server, T).unwrap();
                // Epoch 2 -> 3 is the edge on which the guest joined.
                let bad = false_wrap(&guest, w.space, 3, 0xE2);
                upload(&mut w.server, &guest, &bad);
            }
            _ => {
                w.alice
                    .remove_person(&mut w.server, w.space, w.mallory.device.account)
                    .unwrap();
            }
        }
        if role != "guest" {
            let bad = false_wrap(&w.mallory, w.space, 2, 0xE1);
            upload(&mut w.server, &w.mallory, &bad);
        }
        let mut carla = w.carla();
        assert_eq!(w.read(&mut carla).as_deref(), Ok(&b"before"[..]), "{role}");
    }
}

#[test]
fn false_key_does_not_stick_once_the_true_wrap_is_served() {
    let mut w = World::new();
    let true_key = w
        .server
        .list_blobs(&wrap_edge_prefix(w.space, 2))
        .pop()
        .unwrap();
    let true_wrap = w.server.get_blob(&true_key).unwrap();
    let bad = false_wrap(&w.mallory, w.space, 2, 0xE1);
    let bad_key = upload(&mut w.server, &w.mallory, &bad);
    let mut carla = w.carla();
    w.server.put_blob(true_key.clone(), vec![]);
    assert!(w.read(&mut carla).is_err());
    w.server.put_blob(true_key, true_wrap);
    w.server.put_blob(bad_key, vec![]);
    assert_eq!(w.read(&mut carla).as_deref(), Ok(&b"before"[..]));
}

#[test]
fn own_key_survives_a_walk_over_a_false_wrap_also_after_restart() {
    let w = World::new();
    let space = &w.alice.spaces[&w.space];
    let own: Vec<_> = (0..=2)
        .map(|e| space.history().get(w.space, e).unwrap().clone())
        .collect();
    let bad = [false_wrap(&w.mallory, w.space, 2, 0xE1)];
    let mut fixture = wrap_fixture::WrapFixture::new(&w.mallory.device, w.space);
    // A restart rebuilds the chain from the platform's saved copy of the own keys.
    let mut chain = HistoryChain::new();
    chain.extend(own.iter().map(restarted));
    for _ in 0..2 {
        let mut walker = HistoryWalker::new(own[2].clone(), &bad, 0).unwrap();
        assert_eq!(
            walker
                .next_page_into(&mut chain, w.alice.p.crypto(), &mut fixture.verification())
                .unwrap(),
            WalkStep::Done
        );
        // The public insertion paths must not launder a walked key either.
        let mut walker = HistoryWalker::new(own[2].clone(), &bad, 1).unwrap();
        while let Some(page) = walker
            .next_page(w.alice.p.crypto(), &mut fixture.verification())
            .unwrap()
        {
            chain.extend(page);
        }
        for key in &own {
            assert!(chain.get(w.space, key.epoch).unwrap().as_bytes() == key.as_bytes());
        }
    }
}

#[test]
fn badly_signed_and_unknown_author_wraps_do_not_use_up_the_edge_limit() {
    let mut w = World::new();
    let stranger = client(&mut w.server);
    for fill in 0..40u8 {
        let mut bad = false_wrap(&w.mallory, w.space, 2, fill);
        if fill % 2 == 0 {
            bad.author.sig[0] ^= 1;
        } else {
            // Correctly signed, but by an account that was never a member.
            bad = wrap(
                &HistoryKey::from_bytes(w.space, 1, [fill; 32]),
                w.mallory.spaces[&w.space].current_history_key().unwrap(),
                &stranger.p,
                stranger.device.signer(),
                stranger.account.author_ref(),
            )
            .unwrap();
        }
        upload(&mut w.server, &w.mallory, &bad);
    }
    let mut carla = w.carla();
    assert_eq!(w.read(&mut carla).as_deref(), Ok(&b"before"[..]));
}

/// Several accounts whose rosters and membership the reader accepts. Giving invented accounts
/// valid evidence models the worst case: a reader who cannot tell that they were never members.
struct Crowd {
    p: Provider,
    devices: Vec<Device>,
    sink: VecSink,
    membership: Vec<SpaceMembershipInterval>,
    removed: Vec<AccountId>,
}

/// Accounts in the second list have been removed without a removal seal.
struct Rosters<'a>(&'a [Device], &'a [AccountId]);

impl AuthorDirectory for Rosters<'_> {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        _: u64,
        _: TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        self.0
            .iter()
            .find(|d| d.account == account && d.id == device)
            .map_or(AuthorStatus::Unknown, |d| {
                let pk = d.public_key().to_vec();
                if self.1.contains(&account) {
                    AuthorStatus::Removed { pk, seal: None }
                } else {
                    AuthorStatus::Listed(pk)
                }
            })
    }
}

const SPACE: SpaceId = SpaceId([0x5A; 32]);

fn key(epoch: u64, fill: u8) -> HistoryKey {
    HistoryKey::restore(SPACE, epoch, KeyOrigin::Own, [fill; 32])
}

fn author(d: &Device) -> AuthorRef {
    wrap_fixture::genesis_author(d)
}

type Keys = Vec<(u64, Vec<u8>, Option<(AccountId, AccountId)>)>;

impl Crowd {
    fn new(accounts: impl IntoIterator<Item = u8>) -> Self {
        let p = Provider::new().unwrap();
        let devices: Vec<_> = accounts
            .into_iter()
            .map(|id| Device::generate(&p, AccountId([id; 32])).unwrap())
            .collect();
        let membership = devices
            .iter()
            .map(|d| SpaceMembershipInterval {
                space: SPACE,
                account: d.account,
                first_epoch: 0,
                last_epoch: 100,
            })
            .collect();
        Self {
            p,
            devices,
            membership,
            removed: Vec::new(),
            sink: VecSink::default(),
        }
    }

    fn wrap(&self, by: usize, older: &HistoryKey, newer: &HistoryKey) -> WrappedHistoryKey {
        let d = &self.devices[by];
        wrap(older, newer, &self.p, d.signer(), author(d)).unwrap()
    }

    fn walk_into(
        &mut self,
        chain: &mut HistoryChain,
        newest: HistoryKey,
        wraps: &[WrappedHistoryKey],
        current: &[AccountId],
        checks: usize,
    ) -> Result<(), CoreError> {
        self.walk_pages(chain, newest, wraps, current, (checks, 4096))
    }

    fn walk_pages(
        &mut self,
        chain: &mut HistoryChain,
        newest: HistoryKey,
        wraps: &[WrappedHistoryKey],
        current: &[AccountId],
        (checks, edges): (usize, usize),
    ) -> Result<(), CoreError> {
        let most_pages = wraps.len() / checks + newest.epoch as usize / edges + 2;
        let mut walker = HistoryWalker::new(newest, wraps, 0)?
            .with_current_members(current.iter().copied())
            .with_page_size(edges)?
            .with_page_checks(checks)?;
        let mut rosters = Rosters(&self.devices, &self.removed);
        let mut pages = 0;
        loop {
            let mut verification = WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: &mut rosters,
                    membership: &self.membership,
                }
                .into_unmigrated_fixture(),
                now: T,
                sink: &mut self.sink,
            };
            pages += 1;
            // Each page spends its signature or edge budget, so paging always finishes.
            assert!(pages <= most_pages);
            match walker.next_page_into(chain, self.p.crypto(), &mut verification)? {
                WalkStep::More => {}
                WalkStep::Done => return Ok(()),
                WalkStep::Gap { epoch } => return Err(CoreError::HistoryGap { epoch }),
            }
        }
    }

    /// Walk from the device's own key `new` as a client does.
    fn walk_held_from(
        &mut self,
        chain: &mut HistoryChain,
        new: &HistoryKey,
        wraps: &[WrappedHistoryKey],
    ) {
        chain.insert(new.clone());
        self.walk_held(chain, new.epoch, wraps);
    }

    /// Walk from every key held for `from`, also below gaps, as a client does.
    fn walk_held(&mut self, chain: &mut HistoryChain, from: u64, wraps: &[WrappedHistoryKey]) {
        let mut walker = HistoryWalker::from_held(chain, SPACE, from, wraps, 0).unwrap();
        let mut rosters = Rosters(&self.devices, &self.removed);
        loop {
            let mut verification = WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: &mut rosters,
                    membership: &self.membership,
                }
                .into_unmigrated_fixture(),
                now: T,
                sink: &mut self.sink,
            };
            let step = walker.next_page_into(chain, self.p.crypto(), &mut verification);
            match step {
                Ok(WalkStep::More) => {}
                Ok(WalkStep::Done) => return,
                Ok(WalkStep::Gap { .. }) | Err(_) => {
                    let before = walker.cursor_epoch();
                    if !walker.resume_below_gap(chain) {
                        assert_eq!(walker.cursor_epoch(), before);
                        return;
                    }
                    assert!(walker.cursor_epoch() < before);
                }
            }
        }
    }

    /// Seal an item under `key` as device `by`, then open it with the keys in `chain`.
    fn reads_item(&self, by: usize, key: &HistoryKey, chain: &HistoryChain) -> bool {
        self.open_item(by, key, chain).0
    }

    fn open_item(
        &self,
        by: usize,
        key: &HistoryKey,
        chain: &HistoryChain,
    ) -> (bool, Vec<SecurityEvent>) {
        let d = &self.devices[by];
        let id = ItemId([1; 16]);
        let (kind, text) = (ContentType::Mail, b"before");
        let item = seal_item(key, id, 1, kind, text, d.signer(), author(d), &self.p).unwrap();
        let mut rosters = Rosters(&self.devices, &[]);
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut rosters,
            membership: &self.membership,
        }
        .into_unmigrated_fixture();
        let sink = &mut VecSink::default();
        let opened = open_item_with_ref(
            &item,
            &item.trusted_ref(),
            chain,
            &mut dir,
            T,
            self.p.crypto(),
            sink,
        )
        .is_ok_and(|opened| opened.as_slice() == text);
        (opened, std::mem::take(&mut sink.0))
    }

    /// Walk in both orders with several signature and edge budgets. Every run must give the same keys.
    fn walk(
        &mut self,
        newest: &HistoryKey,
        wraps: &[WrappedHistoryKey],
        current: &[AccountId],
    ) -> Result<(HistoryChain, Keys), CoreError> {
        let mut first = None;
        for reversed in [false, true] {
            for budget in [(1, 4096), (3, 4096), (1000, 4096), (1000, 1), (2, 2)] {
                let mut order = wraps.to_vec();
                if reversed {
                    order.reverse();
                }
                let mut chain = HistoryChain::new();
                let result = self
                    .walk_pages(&mut chain, newest.clone(), &order, current, budget)
                    .map(|()| {
                        let keys: Keys = (0..=newest.epoch)
                            .flat_map(|e| chain.candidates(SPACE, e))
                            .map(|k| {
                                let from = k.walked_from();
                                let names = from.map(|f| (f.entry.account, f.wrap.account));
                                (k.epoch, k.as_bytes().to_vec(), names)
                            })
                            .collect();
                        (chain, keys)
                    });
                match (&first, &result) {
                    (None, _) => first = Some(result),
                    (Some(Ok((_, a))), Ok((_, b))) => assert!(a == b),
                    (Some(Err(a)), Err(b)) => assert_eq!(a, b),
                    _ => panic!("order or page size changed the outcome"),
                }
            }
        }
        first.unwrap()
    }
}

fn holds(chain: &HistoryChain, k: &HistoryKey) -> bool {
    chain
        .candidates(SPACE, k.epoch)
        .iter()
        .any(|held| held.as_bytes() == k.as_bytes())
}

#[test]
fn invented_accounts_cannot_push_out_a_current_members_wrap() {
    // Invented accounts sort first by ID. The honest member is last.
    let invented = MAX_WRAP_CANDIDATES_PER_EDGE + 4;
    let mut crowd = Crowd::new((0..invented as u8).chain([0xFF]));
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let mut wraps: Vec<_> = (0..invented)
        .map(|i| crowd.wrap(i, &key(0, i as u8), &new))
        .collect();
    wraps.push(crowd.wrap(invented, &old, &new));

    let (chain, keys) = crowd.walk(&new, &wraps, &[AccountId([0xFF; 32])]).unwrap();
    assert!(holds(&chain, &old));
    assert_eq!(keys.len(), MAX_WRAP_CANDIDATES_PER_EDGE + 1);

    // The limit that remains: without a wrap by a current member, the true key can be lost.
    let (chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    assert!(!holds(&chain, &old));
}

#[test]
fn wrap_by_a_former_member_stays_usable_after_those_of_current_members() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let wraps = [
        crowd.wrap(0, &old, &new),
        crowd.wrap(1, &key(0, 0xE0), &new),
    ];
    let (chain, _) = crowd.walk(&new, &wraps, &[AccountId([2; 32])]).unwrap();
    assert!(holds(&chain, &old));
    assert!(holds(&chain, &key(0, 0xE0)));
}

#[test]
fn account_with_two_keys_for_an_edge_does_not_affect_others() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let wraps = [
        crowd.wrap(0, &key(0, 0xE0), &new),
        crowd.wrap(0, &key(0, 0xE1), &new),
        crowd.wrap(0, &key(0, 0xE0), &new),
        crowd.wrap(1, &old, &new),
    ];
    let (chain, _) = crowd.walk(&new, &wraps, &[AccountId([1; 32])]).unwrap();
    // The honest key comes first, even though the other account has the lower ID and is current.
    let held = chain.candidates(SPACE, 0);
    assert!(held[0].as_bytes() == old.as_bytes());
    assert_eq!(held.len(), 3);
    // Alone on the edge, both of its keys stay as branches and the content decides.
    let (chain, keys) = crowd.walk(&new, &wraps[..3], &[]).unwrap();
    assert!(holds(&chain, &key(0, 0xE0)) && holds(&chain, &key(0, 0xE1)));
    assert_eq!(keys.len(), 3);
}

#[test]
fn stolen_device_of_the_only_signer_does_not_close_the_edge() {
    // Device IDs are random, so swap the roles to cover both canonical orders.
    for (honest, stolen) in [(0, 1), (1, 0)] {
        let mut crowd = Crowd::new([1, 1]);
        let (old, new) = (key(0, 0xAA), key(1, 0xBB));
        let mut wraps = vec![
            crowd.wrap(honest, &old, &new),
            crowd.wrap(stolen, &key(0, 0xE0), &new),
        ];
        let (chain, keys) = crowd.walk(&new, &wraps, &[]).unwrap();
        assert!(holds(&chain, &old) && holds(&chain, &key(0, 0xE0)));
        assert_eq!(keys.len(), 3);
        assert!(chain
            .candidates(SPACE, 0)
            .iter()
            .all(|k| k.is_unconfirmed()));

        // More false keys from the same device do not push out the other device's key.
        let flood = MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 4;
        wraps.extend((1..flood).map(|i| crowd.wrap(stolen, &key(0, 0xE0 - i), &new)));
        let (chain, keys) = crowd.walk(&new, &wraps, &[]).unwrap();
        assert!(holds(&chain, &old));
        assert_eq!(keys.len(), MAX_WRAP_CANDIDATES_PER_EDGE + 1);
    }
}

#[test]
fn stolen_device_and_a_second_liar_do_not_close_history() {
    for (honest, stolen) in [(0, 1), (1, 0)] {
        let mut crowd = Crowd::new([1, 1, 2]);
        let truth: Vec<_> = (0..3).map(|e| key(e, 0xA0 + e as u8)).collect();
        let wraps = [
            crowd.wrap(honest, &truth[1], &truth[2]),
            crowd.wrap(stolen, &key(1, 0xE0), &truth[2]),
            crowd.wrap(2, &key(1, 0xE1), &truth[2]),
            crowd.wrap(honest, &truth[0], &truth[1]),
        ];
        let (chain, _) = crowd
            .walk(&truth[2], &wraps, &[AccountId([2; 32])])
            .unwrap();
        assert!(holds(&chain, &truth[1]));
        assert!(crowd.reads_item(honest, &truth[0], &chain));
    }
}

#[test]
fn conflicting_keys_never_push_out_a_key_of_an_account_that_signed_one() {
    let limit = MAX_WRAP_CANDIDATES_PER_EDGE;
    let new = key(1, 0xBB);
    // Accounts 0 and 1 have two devices each, sort first and are current. They flood the edge.
    for honest in [1, limit - 1, limit] {
        let ids = [0, 0, 1, 1].into_iter().chain(10..10 + honest as u8);
        let mut crowd = Crowd::new(ids);
        let flood: Vec<_> = (0..4 * limit)
            .map(|i| crowd.wrap(i % 4, &key(0, i as u8), &new))
            .collect();
        let single: Vec<_> = (0..honest).map(|i| key(0, 0xA0 + i as u8)).collect();
        let mut wraps = flood.clone();
        wraps.extend((0..honest).map(|i| crowd.wrap(4 + i, &single[i], &new)));
        let current = [AccountId([0; 32]), AccountId([1; 32])];
        let (chain, keys) = crowd.walk(&new, &wraps, &current).unwrap();
        assert!(single.iter().all(|k| holds(&chain, k)));
        assert_eq!(keys.len(), limit + 1);

        // The same holds if the flood was walked first, and if the honest wraps vanish later.
        let (mut chain, _) = crowd.walk(&new, &flood, &current).unwrap();
        for wraps in [&wraps[..], &flood[..], &wraps[..wraps.len() - honest + 1]] {
            crowd
                .walk_into(&mut chain, new.clone(), wraps, &current, 1000)
                .unwrap();
            assert!(single.iter().all(|k| holds(&chain, k)));
            assert_eq!(chain.candidates(SPACE, 0).len(), limit);
        }
    }
}

/// The stolen device's false keys come first and the true wrap only in a later walk. Without the
/// demotion, the reader loses this epoch and every older one on the path until it walks into a
/// new chain.
#[test]
fn false_keys_held_from_an_earlier_walk_do_not_block_the_true_wrap() {
    let flood = MAX_WRAP_CANDIDATES_PER_EDGE as u8;
    let truth: Vec<_> = (0..4).map(|e| key(e, 0xA0 + e as u8)).collect();
    for (honest, stolen) in [(0, 1), (1, 0)] {
        let mut crowd = Crowd::new([1, 1, 2]);
        // Account 2 signs the edges around the attacked one, 1 -> 2.
        let around = [
            crowd.wrap(2, &truth[2], &truth[3]),
            crowd.wrap(2, &truth[0], &truth[1]),
        ];
        let lies = |first: u8| -> Vec<_> {
            (first..first + flood)
                .map(|fill| crowd.wrap(stolen, &key(1, fill), &truth[2]))
                .chain(around.clone())
                .collect()
        };
        let mut both = lies(0);
        both.push(crowd.wrap(honest, &truth[1], &truth[2]));
        let walks: Vec<_> = (1..=4).map(|round| lies(0x10 * round)).collect();
        let first = lies(0);

        let mut chain = HistoryChain::new();
        // No branch reaches epoch 0.
        assert!(crowd
            .walk_into(&mut chain, truth[3].clone(), &first, &[], 1)
            .is_err());
        assert_eq!(
            chain.candidates(SPACE, 1).len(),
            MAX_WRAP_CANDIDATES_PER_EDGE
        );
        // The server serves the true wrap, then hides it again and adds other lies.
        for wraps in std::iter::once(&both).chain(&walks) {
            crowd
                .walk_into(&mut chain, truth[3].clone(), wraps, &[], 1000)
                .unwrap();
            assert!(crowd.reads_item(honest, &truth[1], &chain));
            assert!(crowd.reads_item(honest, &truth[0], &chain));
        }
    }
}

#[test]
fn held_and_new_keys_of_a_conflicting_account_share_one_device_order_and_keep_receipts() {
    let mut crowd = Crowd::new([1, 1]);
    crowd.devices.sort_by_key(|d| d.id.0);
    let new = key(1, 0xBB);
    let wraps = [
        crowd.wrap(0, &key(0, 1), &new),
        crowd.wrap(1, &key(0, 2), &new),
    ];
    let (mut chain, _) = crowd.walk(&new, &wraps[1..], &[]).unwrap();
    // The second walk meets one held key, the third two. Each accepts both wraps.
    for _ in 0..2 {
        let mut walker = HistoryWalker::new(new.clone(), &wraps, 0).unwrap();
        let mut rosters = Rosters(&crowd.devices, &[]);
        let mut verification = WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut rosters,
                membership: &crowd.membership,
            }
            .into_unmigrated_fixture(),
            now: T,
            sink: &mut crowd.sink,
        };
        let mut receipts = 0;
        walker
            .next_page_into_observing(&mut chain, crowd.p.crypto(), &mut verification, |_| {
                receipts += 1
            })
            .unwrap();
        assert_eq!(receipts, 2);
        let order: Vec<_> = chain
            .candidates(SPACE, 0)
            .iter()
            .map(|k| k.as_bytes()[0])
            .collect();
        // The held key was there first. The other device's first key follows.
        assert_eq!(order, [2, 1]);
    }
}

#[test]
fn held_key_of_an_account_without_a_conflict_is_never_demoted() {
    // Account 1 is current and sorts first. It has enough devices to fill every branch with
    // one key each, so a demoted key of account 2 would lose its place.
    let devices = MAX_WRAP_CANDIDATES_PER_EDGE + 2;
    let mut crowd = Crowd::new(std::iter::repeat_n(1, devices).chain([2]));
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let current = [AccountId([1; 32])];
    let honest = [crowd.wrap(devices, &old, &new)];
    let (mut chain, _) = crowd.walk(&new, &honest, &current).unwrap();
    for round in 0..4 {
        let lies: Vec<_> = (0..2 * devices)
            .map(|i| {
                let lie = key(0, (round * 2 * devices + i) as u8);
                crowd.wrap(i % devices, &lie, &new)
            })
            .collect();
        crowd
            .walk_into(&mut chain, new.clone(), &lies, &current, 1000)
            .unwrap();
        let held = chain.candidates(SPACE, 0);
        assert!(held[0].as_bytes() == old.as_bytes());
        assert_eq!(held.len(), MAX_WRAP_CANDIDATES_PER_EDGE);
        assert!(crowd.reads_item(devices, &old, &chain));
    }
}

#[test]
fn a_held_true_key_named_after_the_stolen_device_is_not_lost() {
    // The stolen device repeats the true key first, so the held key carries its name although
    // account 2 signed it too. Later the server shows only the stolen device's false keys.
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let agree = [crowd.wrap(0, &old, &new), crowd.wrap(1, &old, &new)];
    let (mut chain, _) = crowd.walk(&new, &agree, &[]).unwrap();
    for round in 0..4 {
        let lies: Vec<_> = (0..MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 4)
            .map(|i| crowd.wrap(0, &key(0, 0x20 * round + i), &new))
            .collect();
        crowd
            .walk_into(&mut chain, new.clone(), &lies, &[], 1000)
            .unwrap();
        assert!(crowd.reads_item(1, &old, &chain));
    }
}

/// Walk 1 fills the free branches with keys of a dishonest member. Walk 2 makes the honest
/// account conflict through its stolen device.
#[test]
fn a_stolen_device_and_a_dishonest_member_do_not_drop_a_held_key() {
    let flood = MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 4;
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    for accounts in [[2, 2, 1], [1, 1, 2]] {
        for (honest, stolen) in [(0, 1), (1, 0)] {
            for (served, more) in [(true, 1), (true, 0), (false, 1), (false, 0)] {
                let mut crowd = Crowd::new(accounts);
                let truth = crowd.wrap(honest, &old, &new);
                let (mut chain, _) = crowd.walk(&new, std::slice::from_ref(&truth), &[]).unwrap();
                let lies: Vec<_> = (0..flood)
                    .map(|i| crowd.wrap(2, &key(0, i), &new))
                    .collect();
                let mut second: Vec<_> = (0x20..0x22)
                    .map(|i| crowd.wrap(stolen, &key(0, i), &new))
                    .chain((0x30..0x30 + more).map(|i| crowd.wrap(2, &key(0, i), &new)))
                    .collect();
                if served {
                    second.push(truth);
                }
                for wraps in [&lies, &second, &second, &lies] {
                    crowd
                        .walk_into(&mut chain, new.clone(), wraps, &[], 1000)
                        .unwrap();
                    assert!(
                        crowd.reads_item(honest, &old, &chain),
                        "{accounts:?}, stolen {stolen}, served {served}, {more} more"
                    );
                }
            }
        }
    }
}

#[test]
fn single_keys_of_later_walks_do_not_drop_a_held_key() {
    // The server hides the true wrap and shows another single key of each account each time, so
    // each walk alone looks clean.
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    for (accounts, walks) in [(1, 40), (8, 5), (15, 5)] {
        let mut crowd = Crowd::new(1..=accounts + 1);
        let honest = usize::from(accounts);
        let truth = [crowd.wrap(honest, &old, &new)];
        let (mut chain, _) = crowd.walk(&new, &truth, &[]).unwrap();
        for walk in 0..walks {
            let lies: Vec<_> = (0..accounts)
                .map(|i| crowd.wrap(i.into(), &key(0, walk * accounts + i), &new))
                .collect();
            crowd
                .walk_into(&mut chain, new.clone(), &lies, &[], 1000)
                .unwrap();
            assert!(
                crowd.reads_item(honest, &old, &chain),
                "{accounts} accounts, walk {walk}"
            );
        }
    }
}

#[test]
fn a_held_key_counts_for_the_device_that_signed_it_not_for_the_start_of_its_branch() {
    let mut crowd = Crowd::new([1, 3, 2]);
    let (middle, new) = (key(1, 0xBB), key(2, 0xCC));
    let start = crowd.wrap(2, &middle, &new);
    let first = [
        start.clone(),
        crowd.wrap(0, &key(0, 1), &middle),
        crowd.wrap(1, &key(0, 2), &middle),
    ];
    let (mut chain, _) = crowd.walk(&new, &first, &[]).unwrap();
    let second = [start, crowd.wrap(0, &key(0, 3), &middle)];
    crowd
        .walk_into(&mut chain, new, &second, &[], 1000)
        .unwrap();
    // Key 1 is now the second key of its device, so it goes behind the only key of the other.
    let held = chain.candidates(SPACE, 0);
    let order: Vec<_> = held.iter().map(|k| k.as_bytes()[0]).collect();
    assert_eq!(order, [3, 2, 1]);
}

#[test]
fn signing_the_held_true_key_as_well_does_not_take_it_over() {
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    // The liar's account sorts first, so it would be named for a key that both signed.
    let mut crowd = Crowd::new([1, 2]);
    let honest = crowd.wrap(1, &old, &new);
    let same = crowd.wrap(0, &old, &new);
    let (mut chain, _) = crowd
        .walk(&new, std::slice::from_ref(&honest), &[])
        .unwrap();
    for wraps in [vec![same.clone()], vec![same, honest]] {
        crowd
            .walk_into(&mut chain, new.clone(), &wraps, &[], 1000)
            .unwrap();
        let named = chain.candidates(SPACE, 0)[0].walked_from().unwrap();
        assert_eq!(named.wrap.account, AccountId([2; 32]));
    }
    for i in 0..40 {
        let lie = [crowd.wrap(0, &key(0, i), &new)];
        crowd
            .walk_into(&mut chain, new.clone(), &lie, &[], 1)
            .unwrap();
        assert!(crowd.reads_item(1, &old, &chain), "walk {i}");
    }
}

#[test]
fn a_true_key_first_learned_from_a_liar_can_still_be_dropped() {
    // The limit that remains (spec/01): the reader got the true key only from the liar's wrap,
    // so it counts as one of the liar's keys, and each new one pushes it back by one place.
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let first = [crowd.wrap(0, &old, &new)];
    let (mut chain, _) = crowd.walk(&new, &first, &[]).unwrap();
    for i in 0..MAX_WRAP_CANDIDATES_PER_EDGE as u8 {
        assert!(holds(&chain, &old));
        let lie = [crowd.wrap(0, &key(0, i), &new)];
        crowd
            .walk_into(&mut chain, new.clone(), &lie, &[], 1)
            .unwrap();
    }
    assert!(!holds(&chain, &old));
    let truth = [crowd.wrap(1, &old, &new)];
    crowd.walk_into(&mut chain, new, &truth, &[], 1).unwrap();
    assert!(holds(&chain, &old));
}

#[test]
fn conflicting_accounts_rank_by_key_per_device_then_current_membership() {
    let flood = MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 4;
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    // Account 2 signs the true key and has a stolen device. Account 1 sorts first and floods.
    let mut crowd = Crowd::new([1, 2, 2]);
    let mut wraps: Vec<_> = (0..flood)
        .map(|i| crowd.wrap(0, &key(0, i), &new))
        .collect();
    wraps.push(crowd.wrap(1, &old, &new));
    wraps.push(crowd.wrap(2, &key(0, 0xE0), &new));
    let (chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    assert!(holds(&chain, &old) && holds(&chain, &key(0, 0xE0)));

    // With enough lower accounts, the true key needs its signer to be in the group now.
    let mut crowd = Crowd::new((0..flood).flat_map(|id| [id, id]).chain([0xFF, 0xFF]));
    let mut wraps: Vec<_> = (0..2 * flood)
        .map(|i| crowd.wrap(i as usize, &key(0, i), &new))
        .collect();
    wraps.push(crowd.wrap(2 * flood as usize, &old, &new));
    wraps.push(crowd.wrap(2 * flood as usize + 1, &key(0, 0xE0), &new));
    let (chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    assert!(!holds(&chain, &old));
    let (chain, _) = crowd.walk(&new, &wraps, &[AccountId([0xFF; 32])]).unwrap();
    assert!(holds(&chain, &old));
}

#[test]
fn conflicting_account_neither_hides_nor_evicts_keys_from_an_earlier_walk() {
    let mut crowd = Crowd::new([1, 1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let (truth, lie) = (
        crowd.wrap(0, &old, &new),
        crowd.wrap(1, &key(0, 0xE0), &new),
    );
    // First only the false wrap is served, then both.
    let (mut chain, _) = crowd.walk(&new, std::slice::from_ref(&lie), &[]).unwrap();
    crowd
        .walk_into(&mut chain, new.clone(), &[truth, lie], &[], 1)
        .unwrap();
    assert!(holds(&chain, &old) && holds(&chain, &key(0, 0xE0)));

    // An honest key is held already, then only a flood by one account is served.
    let honest = [crowd.wrap(2, &old, &new)];
    let (mut chain, _) = crowd.walk(&new, &honest, &[]).unwrap();
    let flood: Vec<_> = (0..MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 4)
        .map(|i| crowd.wrap(0, &key(0, i), &new))
        .collect();
    crowd
        .walk_into(&mut chain, new.clone(), &flood, &[], 1)
        .unwrap();
    assert!(holds(&chain, &old));
    assert_eq!(
        chain.candidates(SPACE, 0).len(),
        MAX_WRAP_CANDIDATES_PER_EDGE
    );

    // A known key still ends every branch.
    let mut chain = HistoryChain::new();
    chain.insert(old.clone());
    crowd.walk_into(&mut chain, new, &flood, &[], 1).unwrap();
    assert!(chain.known(SPACE, 0).unwrap().as_bytes() == old.as_bytes());
}

#[test]
fn one_account_with_two_keys_raises_one_event_and_a_disagreement_raises_none() {
    let (old, new) = (key(1, 0xAA), key(2, 0xBB));
    let conflict = |account: u8| SecurityEvent::HistoryKeyConflict {
        space: SPACE,
        from_epoch: 1,
        account: AccountId([account; 32]),
    };
    let mut crowd = Crowd::new([3, 1, 1, 2]);
    let oldest = crowd.wrap(3, &key(0, 0x11), &old);
    // Accounts 1 and 2 disagree. Each repeats its own key, account 1 from its second device.
    let disagree = [
        crowd.wrap(1, &old, &new),
        crowd.wrap(2, &old, &new),
        crowd.wrap(3, &key(1, 0xE0), &new),
        crowd.wrap(3, &key(1, 0xE0), &new),
        oldest.clone(),
    ];
    let (chain, _) = crowd.walk(&new, &disagree, &[]).unwrap();
    assert_eq!(crowd.sink.0, []);
    assert_eq!(chain.candidates(SPACE, 1).len(), 2);

    // Two devices of account 1 sign one key each, and the keys differ.
    let stolen = [
        crowd.wrap(1, &old, &new),
        crowd.wrap(2, &key(1, 0xE0), &new),
        crowd.wrap(3, &old, &new),
        oldest.clone(),
    ];
    let mut chain = HistoryChain::new();
    crowd
        .walk_into(&mut chain, new.clone(), &stolen, &[], 1)
        .unwrap();
    assert_eq!(crowd.sink.0, [conflict(1)]);
    assert_eq!(chain.candidates(SPACE, 1).len(), 2);

    // Accounts 3 and 1 each sign several keys. Account 2 is honest.
    let mut wraps = vec![crowd.wrap(3, &old, &new), oldest];
    for i in 0..3 {
        wraps.push(crowd.wrap(0, &key(1, i), &new));
        wraps.push(crowd.wrap(1 + i as usize % 2, &key(1, 0xE0 + i), &new));
    }
    for checks in [1, 1000] {
        crowd.sink.0.clear();
        let mut chain = HistoryChain::new();
        crowd
            .walk_into(
                &mut chain,
                new.clone(),
                &wraps,
                &[AccountId([3; 32])],
                checks,
            )
            .unwrap();
        assert_eq!(crowd.sink.0, [conflict(1), conflict(3)]);
    }
    // Also next to a known key, and without any other signer.
    for (known, wraps) in [(true, &wraps[..]), (false, &wraps[1..])] {
        crowd.sink.0.clear();
        let mut chain = HistoryChain::new();
        if known {
            chain.insert(old.clone());
        }
        let _ = crowd.walk_into(&mut chain, new.clone(), wraps, &[], 1);
        assert_eq!(crowd.sink.0, [conflict(1), conflict(3)]);
    }

    // `next_page` rolls back when a later edge fails. The repeated page stays silent.
    crowd.sink.0.clear();
    let wraps = [
        crowd.wrap(0, &key(1, 1), &new),
        crowd.wrap(0, &key(1, 2), &new),
    ];
    let mut walker = HistoryWalker::new(new, &wraps, 0).unwrap();
    let mut rosters = Rosters(&crowd.devices, &[]);
    for _ in 0..2 {
        let mut verification = WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut rosters,
                membership: &crowd.membership,
            }
            .into_unmigrated_fixture(),
            now: T,
            sink: &mut crowd.sink,
        };
        assert_eq!(
            walker.next_page(crowd.p.crypto(), &mut verification).err(),
            Some(CoreError::HistoryGap { epoch: 0 })
        );
    }
    assert_eq!(crowd.sink.0, [conflict(3)]);
}

#[test]
fn a_walk_accepts_more_wraps_than_one_page_checks() {
    // Refusing the slice would make the caller drop wraps, and the true one could be among them.
    let mut crowd = Crowd::new([1]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let mut rubbish = crowd.wrap(0, &old, &new);
    rubbish.author.sig.clear();
    rubbish.space = SpaceId([0; 32]);
    let mut wraps = vec![rubbish; gotthard_core::MAX_WRAP_SLICE_PER_CALL];
    wraps.push(crowd.wrap(0, &old, &new));
    let mut chain = HistoryChain::new();
    crowd.walk_into(&mut chain, new, &wraps, &[], 1000).unwrap();
    assert!(holds(&chain, &old));
}

#[test]
fn unconfirmed_key_for_the_current_epoch_is_not_the_groups_key() {
    // The current key comes from MLS, so this state needs a caller that rebuilt the chain
    // from a walk alone.
    let mut w = World::new();
    let signer = &w.mallory;
    let group = w.alice.account.id();
    for (space, epoch) in [(w.space, 2), (group, w.alice.account.epoch())] {
        let mut fixture = wrap_fixture::WrapFixture::new(&signer.device, space);
        let newer = HistoryKey::from_bytes(space, epoch + 1, [0x33; 32]);
        let older = HistoryKey::from_bytes(space, epoch, [0x22; 32]);
        let wraps = [wrap(
            &older,
            &newer,
            &signer.p,
            signer.device.signer(),
            signer.account.author_ref(),
        )
        .unwrap()];
        let mut walker = HistoryWalker::new(newer, &wraps, epoch).unwrap();
        let mut chain = HistoryChain::new();
        chain.extend(
            walker
                .next_page(signer.p.crypto(), &mut fixture.verification())
                .unwrap()
                .unwrap(),
        );
        assert!(chain.get(space, epoch).unwrap().is_unconfirmed());
        if space == group {
            *w.alice.account.history_mut() = chain;
            assert!(w.alice.account.current_history_key().is_none());
            assert!(w
                .alice
                .account
                .seal_archive_with_hash(&w.alice.p, &key(0, 1), &[])
                .is_err());
        } else {
            let space = w.alice.spaces.get_mut(&space).unwrap();
            *space.history_mut() = chain;
            assert!(space.current_history_key().is_none());
        }
    }
}

#[test]
fn false_branch_continues_beside_the_true_one_and_names_its_signer() {
    let mut crowd = Crowd::new([1, 2, 3]);
    let [honest, mallory, carol] = [1, 2, 3].map(|id| AccountId([id; 32]));
    let truth: Vec<_> = (0..4).map(|e| key(e, 0xA0 + e as u8)).collect();
    let lies: Vec<_> = (0..4).map(|e| key(e, 0xE0 + e as u8)).collect();
    // A badly signed wrap, read first on an edge with two live branches, ends neither.
    let mut rubbish = crowd.wrap(0, &truth[1], &truth[2]);
    rubbish.author.sig[0] ^= 1;
    let wraps = [
        crowd.wrap(0, &truth[2], &truth[3]),
        crowd.wrap(2, &truth[1], &truth[2]),
        crowd.wrap(0, &truth[0], &truth[1]),
        // Mallory's branch starts at 3 -> 2 and dies at epoch 1.
        crowd.wrap(1, &lies[2], &truth[3]),
        crowd.wrap(1, &lies[1], &lies[2]),
        rubbish,
    ];
    let (chain, _) = crowd.walk(&truth[3], &wraps, &[honest]).unwrap();
    let names = |k: &HistoryKey| {
        let held = chain.candidates(SPACE, k.epoch).iter();
        let found = held.clone().find(|h| h.as_bytes() == k.as_bytes());
        let from = found.unwrap().walked_from().unwrap();
        (from.entry.account, from.wrap.account)
    };
    assert_eq!(names(&truth[1]), (honest, carol));
    assert_eq!(names(&truth[0]), (honest, honest));
    assert_eq!(names(&lies[1]), (mallory, mallory));
    assert_eq!(chain.candidates(SPACE, 1).len(), 2);
    assert_eq!(chain.candidates(SPACE, 0).len(), 1);

    // A known key for epoch 2 ends the false branch, and later keys enter from there.
    let mut chain = HistoryChain::new();
    chain.insert(truth[2].clone());
    crowd
        .walk_into(&mut chain, truth[3].clone(), &wraps, &[], 1)
        .unwrap();
    let got = chain.get(SPACE, 1).unwrap();
    assert!(got.as_bytes() == truth[1].as_bytes());
    assert_eq!(got.walked_from().unwrap().entry.account, carol);

    // After a restart only known keys are restored, and the walk gives the same keys again.
    let mut restarted = HistoryChain::new();
    restarted.extend(
        chain
            .keys_to_save()
            .map(|k| (k.epoch, k.to_save().unwrap()))
            .map(|(epoch, (origin, bytes))| {
                HistoryKey::restore(SPACE, epoch, origin, bytes.try_into().unwrap())
            }),
    );
    assert_eq!(restarted.len(), 2);
    crowd
        .walk_into(&mut restarted, truth[3].clone(), &wraps, &[], 2)
        .unwrap();
    for k in &truth {
        assert!(restarted.get(SPACE, k.epoch).unwrap().as_bytes() == k.as_bytes());
    }
}

#[test]
fn unconfirmed_keys_are_never_signed_or_archived() {
    let mut crowd = Crowd::new([1]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let wraps = [crowd.wrap(0, &old, &new)];
    let (chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    let walked = chain.get(SPACE, 0).unwrap();
    assert!(walked.is_unconfirmed() && chain.known(SPACE, 0).is_none());
    // Saving and restoring its bytes would turn it into a known key.
    for k in chain.candidates(SPACE, 0) {
        assert!(k.to_save().is_none());
    }
    assert!(new.to_save() == Some((KeyOrigin::Own, new.as_bytes())));
    let d = &crowd.devices[0];
    assert_eq!(
        wrap(walked, &new, &crowd.p, d.signer(), author(d)).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    let older = [
        crowd.wrap(0, &key(0, 1), &key(1, 2)),
        crowd.wrap(0, &key(1, 2), &key(2, 3)),
    ];
    let (chain, _) = crowd.walk(&key(2, 3), &older, &[]).unwrap();
    let walked_newer = chain.get(SPACE, 1).unwrap();
    let d = &crowd.devices[0];
    assert_eq!(
        wrap(&key(0, 1), walked_newer, &crowd.p, d.signer(), author(d)).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    let alice = client(&mut HonestServer::default());
    for (k, ok) in [(walked, false), (&old, true)] {
        let sealed = alice.account.seal_archive_with_hash(&alice.p, k, &[]);
        assert_eq!(sealed.is_ok(), ok);
    }
}

#[test]
fn opening_on_one_branch_keeps_the_other_branch_readable() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, lie, new) = (key(0, 0xAA), key(0, 0xE0), key(1, 0xBB));
    let wraps = [crowd.wrap(0, &old, &new), crowd.wrap(1, &lie, &new)];
    let (chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    let seal = |by: usize, k: &HistoryKey, text: &[u8]| -> SealedItem {
        let d = &crowd.devices[by];
        let id = ItemId([by as u8; 16]);
        seal_item(
            k,
            id,
            1,
            ContentType::Mail,
            text,
            d.signer(),
            author(d),
            &crowd.p,
        )
        .unwrap()
    };
    let (honest, planted) = (seal(0, &old, b"true"), seal(1, &lie, b"planted"));
    let mut sink = VecSink::default();
    let mut rosters = Rosters(&crowd.devices, &[]);
    for _ in 0..2 {
        for (item, text) in [(&planted, &b"planted"[..]), (&honest, &b"true"[..])] {
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut rosters,
                membership: &crowd.membership,
            }
            .into_unmigrated_fixture();
            let got = open_item_with_ref(
                item,
                &item.trusted_ref(),
                &chain,
                &mut dir,
                T,
                crowd.p.crypto(),
                &mut sink,
            );
            assert_eq!(got.unwrap().as_slice(), text);
        }
    }
}

#[test]
fn chunked_object_opens_beside_a_false_branch() {
    let mut w = World::new();
    // Epoch 2 is older than Carla's join, and Mallory plants a false key for it at 2 -> 3.
    let body = vec![0x42; 3 * 1024 * 1024];
    let item = w
        .alice
        .post_chunked_item(&mut w.server, w.space, ContentType::File, &body)
        .unwrap();
    w.alice.update_space(&mut w.server, w.space).unwrap();
    w.mallory.sync(&mut w.server, T).unwrap();
    let bad = false_wrap(&w.mallory, w.space, 3, 0xE1);
    upload(&mut w.server, &w.mallory, &bad);
    let mut carla = w.carla();
    let record = carla.historical_membership.clone();
    let got = carla
        .read_chunked_item(&mut w.server, &item, &record)
        .unwrap();
    assert!(got == body);
    assert_eq!(
        carla.spaces[&w.space]
            .history()
            .candidates(w.space, 2)
            .len(),
        2
    );
}

#[test]
fn page_stops_inside_an_edge_and_copies_cost_nothing() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let copy = crowd.wrap(0, &old, &new);
    let wraps = [copy.clone(), copy.clone(), crowd.wrap(1, &old, &new), copy];
    let mut walker = HistoryWalker::new(new, &wraps, 0)
        .unwrap()
        .with_page_checks(1)
        .unwrap();
    let mut rosters = Rosters(&crowd.devices, &[]);
    let mut chain = HistoryChain::new();
    // Two distinct wraps, one check per page: the edge closes on the second page.
    for expected in [(WalkStep::More, 1), (WalkStep::Done, 0)] {
        let mut verification = WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut rosters,
                membership: &crowd.membership,
            }
            .into_unmigrated_fixture(),
            now: T,
            sink: &mut crowd.sink,
        };
        let step = walker
            .next_page_into(&mut chain, crowd.p.crypto(), &mut verification)
            .unwrap();
        assert_eq!((step, walker.cursor_epoch()), expected);
    }
    assert!(chain.get(SPACE, 0).unwrap().as_bytes() == old.as_bytes());
    for checks in [0, gotthard_core::MAX_WRAP_SLICE_PER_CALL + 1] {
        let walker = HistoryWalker::new(key(1, 0xBB), &wraps, 0).unwrap();
        assert!(matches!(
            walker.with_page_checks(checks).err(),
            Some(CoreError::LimitExceeded { .. })
        ));
    }
}

#[test]
fn failure_does_not_depend_on_order_and_a_held_wrap_is_reported_first() {
    let mut crowd = Crowd::new([1, 2, 3]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let mut bad = crowd.wrap(0, &old, &new);
    bad.author.sig[0] ^= 1;
    let mut unknown = crowd.wrap(1, &old, &new);
    unknown.author.device = DeviceId([9; 16]);
    let held = crowd.wrap(1, &old, &new);
    let other_key = crowd.wrap(2, &old, &key(1, 0xCC));
    crowd.removed.push(AccountId([2; 32]));
    // `walk` fails if the two orders report different errors.
    assert!(crowd
        .walk(&new, &[bad.clone(), unknown.clone()], &[])
        .is_err());
    assert_eq!(
        crowd
            .walk(&new, &[bad, held, unknown, other_key], &[])
            .err(),
        Some(CoreError::AuthorRemovedUnsealed)
    );
}

#[test]
fn keys_from_an_earlier_walk_survive_when_the_server_hides_the_wraps() {
    let mut crowd = Crowd::new([1]);
    let (old, new) = (key(0, 0xAA), key(1, 0xBB));
    let wraps = [crowd.wrap(0, &old, &new)];
    let (mut chain, _) = crowd.walk(&new, &wraps, &[]).unwrap();
    crowd
        .walk_into(&mut chain, new.clone(), &[], &[], 1)
        .unwrap();
    let kept = chain.get(SPACE, 0).unwrap();
    assert!(kept.as_bytes() == old.as_bytes() && kept.is_unconfirmed());
}

/// Restart through the real snapshot. It holds no history keys: spec/01 has the platform keep
/// them in its own encrypted state.
#[test]
fn own_keys_restored_by_the_platform_survive_a_false_wrap_after_a_real_restart() {
    use gotthard_core::{account::Account, store::StateStore};
    let w = World::new();
    let before = &w.alice.spaces[&w.space];
    let saved: Vec<(u64, [u8; 32])> = before
        .history()
        .keys_to_save()
        .map(|k| match k.to_save().unwrap() {
            (KeyOrigin::Own, bytes) => (k.epoch, bytes.try_into().unwrap()),
            other => panic!("{:?}", other.0),
        })
        .collect();
    assert_eq!(saved.len(), 3);

    let (p, device) = (&w.alice.p, &w.alice.device);
    let snapshot = w
        .alice
        .account
        .snapshot_with_spaces(gotthard_testkit::snapshot_export(p), &[before])
        .unwrap();
    let mut keys = gotthard_testkit::InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, device.id);
    let wire = store
        .seal_with_inventory(None, &snapshot, p, gotthard_testkit::snapshot_inventory)
        .unwrap();
    let state = store
        .open_with_inventory(
            &wire,
            p.crypto(),
            &mut VecSink::default(),
            gotthard_testkit::snapshot_inventory,
        )
        .unwrap();
    let id = w.alice.account.id();
    let (_, mut spaces) =
        Account::from_restored_with_spaces(p, device, id, state, &[w.space]).unwrap();
    let space = spaces.get_mut(&w.space).unwrap();
    assert_eq!(space.history().len(), 1);

    let own =
        |epoch: u64| HistoryKey::restore(w.space, epoch, KeyOrigin::Own, saved[epoch as usize].1);
    let bad = [false_wrap(&w.mallory, w.space, 2, 0xE1)];
    let mut fixture = wrap_fixture::WrapFixture::new(&w.mallory.device, w.space);
    let newest = space.current_history_key().unwrap().clone();
    let sign = |older: &HistoryKey, newer: &HistoryKey| {
        wrap(
            older,
            newer,
            p,
            device.signer(),
            w.alice.account.author_ref(),
        )
    };

    // Before the platform has restored its keys, the false key arrives first. It is only a
    // candidate, and Alice does not repeat it under her own name.
    let mut walker = HistoryWalker::new(newest.clone(), &bad, 1).unwrap();
    walker
        .next_page_into(space.history_mut(), p.crypto(), &mut fixture.verification())
        .unwrap();
    let held = space.history().get(w.space, 1).unwrap();
    assert!(held.is_unconfirmed());
    assert_eq!(
        sign(held, &newest).err(),
        Some(CoreError::HistoryWrapInvalid)
    );

    // The restored own keys replace it, survive the next walk and can repair the edge.
    space
        .history_mut()
        .extend(saved.iter().map(|(epoch, _)| own(*epoch)));
    let mut walker = HistoryWalker::new(newest.clone(), &bad, 0).unwrap();
    walker
        .next_page_into(space.history_mut(), p.crypto(), &mut fixture.verification())
        .unwrap();
    for (epoch, bytes) in &saved {
        assert!(space.history().known(w.space, *epoch).unwrap().as_bytes() == bytes);
    }
    assert!(sign(space.history().known(w.space, 1).unwrap(), &newest).is_ok());
}

/// A key from an account archive entry that `by` signed.
fn archived(by: &Device, epoch: u64, fill: u8) -> HistoryKey {
    HistoryKey::from_archive(SPACE, epoch, [fill; 32], author(by))
}

/// The only archive entry for epoch 1 is false. The wraps still lead through epoch 1 to 0.
#[test]
fn an_archive_key_does_not_end_a_branch_that_disagrees() {
    let mut crowd = Crowd::new([1, 2]);
    let (oldest, old, new) = (key(0, 0xAA), key(1, 0xBB), key(2, 0xCC));
    let wraps = [crowd.wrap(1, &old, &new), crowd.wrap(1, &oldest, &old)];
    for checks in [1, 1000] {
        let mut chain = HistoryChain::new();
        chain.insert(archived(&crowd.devices[0], 1, 0xE0));
        crowd
            .walk_into(&mut chain, new.clone(), &wraps, &[], checks)
            .unwrap();
        assert!(holds(&chain, &old) && holds(&chain, &oldest));
        assert!(crowd.reads_item(1, &old, &chain) && crowd.reads_item(1, &oldest, &chain));
    }
    assert_eq!(crowd.sink.0, []);

    // The device's own key still ends the branch.
    let mut chain = HistoryChain::new();
    chain.insert(key(1, 0xE0));
    let walk = crowd.walk_into(&mut chain, new, &wraps, &[], 1);
    assert_eq!(walk, Err(CoreError::HistoryWrapInvalid));
    assert!(!holds(&chain, &old));
}

/// Dishonest members fill every branch with false keys. The archive key keeps its place, so
/// what only it leads to stays readable, now and in a later walk that has no wraps above it.
#[test]
fn false_wraps_do_not_close_what_an_archive_key_leads_to() {
    let others = 2..2 + MAX_WRAP_CANDIDATES_PER_EDGE as u8 + 2;
    let current: Vec<_> = others.clone().map(|id| AccountId([id; 32])).collect();
    let mut crowd = Crowd::new(std::iter::once(1).chain(others));
    let (oldest, new) = (key(0, 0xAA), key(2, 0xCC));
    let entry = archived(&crowd.devices[0], 1, 0xBB);
    let down = crowd.wrap(0, &oldest, &entry);
    let mut wraps: Vec<_> = (1..crowd.devices.len())
        .map(|by| crowd.wrap(by, &key(1, by as u8), &new))
        .collect();
    wraps.push(down.clone());
    let mut chain = HistoryChain::new();
    chain.insert(entry.clone());
    crowd
        .walk_into(&mut chain, new, &wraps, &current, 1000)
        .unwrap();
    assert!(chain.known(SPACE, 1).is_none() && chain.known_keys().all(|k| k.epoch == 2));
    assert!(holds(&chain, &entry) && holds(&chain, &oldest));

    // Same doubt, but the older key isn't held yet and no wrap leads to epoch 1.
    let mut later = HistoryChain::new();
    later.extend(chain.candidates(SPACE, 1).iter().cloned());
    let start = later.nearest_at_or_after(SPACE, 0).unwrap().clone();
    assert!(start.as_bytes() == entry.as_bytes() && start.is_unconfirmed());
    crowd
        .walk_into(&mut later, start, &[down], &current, 1000)
        .unwrap();
    assert!(holds(&later, &oldest));
}

/// Opening under a key from the walk names the entry that says otherwise, every time.
#[test]
fn opening_under_another_key_than_the_archive_names_is_reported() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xBB), key(1, 0xCC));
    let wraps = [crowd.wrap(1, &old, &new)];
    let false_entry = archived(&crowd.devices[0], 0, 0xE0);
    let true_entry = archived(&crowd.devices[0], 0, 0xBB);
    let event = SecurityEvent::ArchiveKeyDisputed {
        space: SPACE,
        epoch: 0,
        entry: author(&crowd.devices[0]),
        wrap: author(&crowd.devices[1]),
    };
    for (entries, sealed_under, expected) in [
        (vec![], &old, vec![]),
        (vec![true_entry.clone()], &old, vec![]),
        (vec![false_entry.clone()], &old, vec![event]),
        // The account contradicts itself. That is `HistoryKeyConflict`, reported elsewhere.
        (vec![false_entry.clone(), true_entry], &old, vec![]),
        // It opens under the key from the archive, so nothing speaks against the entry.
        (vec![false_entry.clone()], &false_entry, vec![]),
    ] {
        let mut chain = HistoryChain::new();
        chain.extend(entries);
        crowd
            .walk_into(&mut chain, new.clone(), &wraps, &[], 1)
            .unwrap();
        for _ in 0..2 {
            let (opened, events) = crowd.open_item(1, sealed_under, &chain);
            assert!(opened);
            assert_eq!(events, expected);
        }
    }
    // An object that doesn't open says nothing.
    let mut chain = HistoryChain::new();
    chain.insert(false_entry);
    crowd.walk_into(&mut chain, new, &wraps, &[], 1).unwrap();
    let (opened, events) = crowd.open_item(1, &key(0, 0x77), &chain);
    assert!(!opened && events.is_empty());
}

/// Two entries disagree, and only the second key leads further back. No wrap leads there from
/// above, or only a spoiled one.
#[test]
fn a_walk_follows_every_archive_key_where_it_begins_or_resumes() {
    let mut crowd = Crowd::new([1, 1, 2]);
    let (oldest, newest) = (key(0, 0xAA), key(3, 0xDD));
    let lie = archived(&crowd.devices[0], 1, 0xE0);
    let truth = archived(&crowd.devices[1], 1, 0xBB);
    let down = crowd.wrap(2, &oldest, &truth);
    let spoiled = crowd.wrap(2, &key(2, 0x01), &key(3, 0x02));
    for (from, wraps) in [
        (1, vec![down.clone()]),
        (3, vec![down.clone()]),
        (3, vec![down, spoiled]),
    ] {
        let mut chain = HistoryChain::new();
        chain.extend([newest.clone(), lie.clone(), truth.clone()]);
        crowd.walk_held(&mut chain, from, &wraps);
        assert!(holds(&chain, &oldest), "{from}");
    }
    // Nothing held at all is a gap, not a panic.
    let empty = HistoryWalker::from_held(&HistoryChain::new(), SPACE, 1, &[], 0);
    assert_eq!(empty.err(), Some(CoreError::HistoryGap { epoch: 1 }));
}

/// A stolen device fills every place with false entries. The other members' key still gets one.
#[test]
fn false_entries_from_one_device_do_not_fill_every_branch() {
    let mut crowd = Crowd::new([1, 2]);
    let (oldest, old, new) = (key(0, 0xAA), key(1, 0xBB), key(2, 0xCC));
    let wraps = [crowd.wrap(1, &old, &new), crowd.wrap(1, &oldest, &old)];
    let mut chain = HistoryChain::new();
    for fill in 0..MAX_WRAP_CANDIDATES_PER_EDGE as u8 {
        chain.insert(archived(&crowd.devices[0], 1, fill));
    }
    crowd.walk_into(&mut chain, new, &wraps, &[], 1).unwrap();
    assert!(holds(&chain, &old) && holds(&chain, &oldest));
    let held = chain.candidates(SPACE, 1);
    assert_eq!(held.len(), MAX_WRAP_CANDIDATES_PER_EDGE);
}

/// Reading a single chunk reports a disputed entry as well.
#[test]
fn a_single_chunk_opened_under_another_key_is_reported() {
    let mut crowd = Crowd::new([1, 2]);
    let (old, new) = (key(0, 0xBB), key(1, 0xCC));
    let wraps = [crowd.wrap(1, &old, &new)];
    let mut chain = HistoryChain::new();
    chain.insert(archived(&crowd.devices[0], 0, 0xE0));
    crowd.walk_into(&mut chain, new, &wraps, &[], 1).unwrap();
    let (d, kind) = (&crowd.devices[1], ContentType::Mail);
    let (mut wire, text) = (Vec::new(), &b"chunk"[..]);
    let item = ItemId([1; 16]);
    let sealed = seal_object(
        &old,
        item,
        1,
        kind,
        5,
        text,
        &mut wire,
        d.signer(),
        author(d),
        &crowd.p,
    )
    .unwrap();
    let mut rosters = Rosters(&crowd.devices, &[]);
    let mut sink = VecSink::default();
    let opened = open_chunk_at(
        &sealed.commitment.descriptor.trusted_ref(kind),
        0,
        std::io::Cursor::new(wire),
        &sealed.leaves.proof(0, crowd.p.crypto()).unwrap(),
        &sealed.author,
        &mut SpaceAuthorDirectory {
            rosters: &mut rosters,
            membership: &crowd.membership,
        }
        .into_unmigrated_fixture(),
        T,
        &mut sink,
        &chain,
        crowd.p.crypto(),
    );
    assert_eq!(opened.unwrap().as_slice(), text);
    assert!(matches!(
        sink.0[..],
        [SecurityEvent::ArchiveKeyDisputed {
            space: SPACE,
            epoch: 0,
            ..
        }]
    ));
}

/// The phone signed a false entry first and then the true one. No honest wrap covers the edge.
/// One dishonest member signs another false wrap with each device. Both entries stay.
#[test]
fn one_member_cannot_push_out_an_archive_key() {
    for false_first in [true, false] {
        for devices in [0, 13, 14, 15, 16, 20] {
            let mut crowd = Crowd::new(std::iter::once(1).chain(std::iter::repeat_n(2, devices)));
            let new = key(2, 0xCC);
            let truth = archived(&crowd.devices[0], 1, 0xBB);
            let mut entries = [archived(&crowd.devices[0], 1, 0xE0), truth.clone()];
            if !false_first {
                entries.reverse();
            }
            let wraps: Vec<_> = (1..=devices)
                .map(|by| crowd.wrap(by, &key(1, by as u8), &new))
                .collect();
            let mut chain = HistoryChain::new();
            chain.extend(entries);
            for _ in 0..3 {
                crowd.walk_held_from(&mut chain, &new, &wraps);
                assert!(holds(&chain, &truth), "{false_first} {devices}");
                assert!(crowd.reads_item(0, &truth, &chain));
                let expected = (devices + 2).min(MAX_WRAP_CANDIDATES_PER_EDGE);
                assert_eq!(chain.candidates(SPACE, 1).len(), expected);
            }
        }
    }
}

/// Entries and walked keys share the places evenly. The walk and a later entry agree on that.
#[test]
fn a_walk_shares_the_places_like_the_store_does() {
    let limit = MAX_WRAP_CANDIDATES_PER_EDGE;
    let mut crowd = Crowd::new(std::iter::once(1).chain(std::iter::repeat_n(2, limit)));
    let new = key(2, 0xCC);
    let wraps: Vec<_> = (1..=limit)
        .map(|by| crowd.wrap(by, &key(1, by as u8), &new))
        .collect();
    let entries: Vec<_> = (0..limit as u8)
        .map(|n| archived(&crowd.devices[0], 1, 0xE0 + n))
        .collect();
    let mut chain = HistoryChain::new();
    chain.extend(entries.clone());
    for _ in 0..2 {
        crowd.walk_held_from(&mut chain, &new, &wraps);
        let held = |chain: &HistoryChain| -> Vec<bool> {
            let keys = entries.iter();
            keys.map(|entry| holds(chain, entry)).collect()
        };
        // The entries that were read first stay.
        let expected: Vec<_> = (0..limit).map(|n| n < limit / 2).collect();
        assert_eq!(held(&chain), expected);
        chain.extend(entries.clone());
        assert_eq!(held(&chain), expected);
        assert_eq!(chain.candidates(SPACE, 1).len(), limit);
    }
}

/// The key after a restart, as an app saves and restores it.
fn restarted(key: &HistoryKey) -> HistoryKey {
    let (origin, bytes) = key.to_save().unwrap();
    HistoryKey::restore(key.space, key.epoch, origin, bytes.try_into().unwrap())
}

/// A false archive key doesn't become the device's own after a restart, not even if an app
/// saved it without its signer.
#[test]
fn a_saved_archive_key_can_still_be_put_in_doubt() {
    let mut crowd = Crowd::new([1, 2]);
    let (oldest, old, new) = (key(0, 0xAA), key(1, 0xBB), key(2, 0xCC));
    let wraps = [crowd.wrap(1, &old, &new), crowd.wrap(1, &oldest, &old)];
    let entry = archived(&crowd.devices[0], 1, 0xE0);
    let unsigned = HistoryKey::from_bytes(SPACE, 1, [0xE0; 32]);
    for (saved, reports) in [(entry.clone(), 1), (unsigned.clone(), 0)] {
        let mut chain = HistoryChain::new();
        chain.insert(saved);
        // Twice: before the walk the key is undisputed, after it disputed.
        for _ in 0..2 {
            let mut next = HistoryChain::new();
            next.extend(chain.keys_to_save().filter(|k| k.epoch == 1).map(restarted));
            assert_eq!(next.len(), 1);
            let walk = crowd.walk_into(&mut next, new.clone(), &wraps, &[], 1000);
            assert_eq!(walk, Ok(()));
            assert!(next.known(SPACE, 1).is_none() && holds(&next, &entry));
            let (opened, events) = crowd.open_item(1, &old, &next);
            // Without a signer there is nobody to name.
            assert!(opened && events.len() == reports);
            assert!(crowd.reads_item(1, &oldest, &next));
            chain = next;
        }
        // The entry turns up again. Now the signer is known.
        chain.insert(entry.clone());
        assert_eq!(crowd.open_item(1, &old, &chain).1.len(), 1);
    }
}

/// One walk covers every archive key of the space, wherever the question came from.
#[test]
fn the_full_walk_covers_every_archive_key() {
    let device = &Crowd::new([1]).devices[0];
    let range = |own: &[u64], entries: &[u64], epoch| {
        let mut chain = HistoryChain::new();
        chain.extend(own.iter().map(|epoch| key(*epoch, 1)));
        chain.extend(entries.iter().map(|epoch| archived(device, *epoch, 2)));
        chain.full_walk(SPACE, epoch)
    };
    for epoch in [3, 5, 7] {
        assert_eq!(range(&[9, 10], &[3, 5, 7], epoch), Some((9, 3)));
    }
    assert_eq!(range(&[9], &[3, 5], 1), Some((9, 1)));
    // The device was away between two stays.
    assert_eq!(range(&[4, 9], &[2, 6], 6), Some((9, 2)));
    assert_eq!(range(&[4, 9], &[2, 6], 2), Some((9, 2)));
    // No archive key on the way, or no own key to begin at.
    assert_eq!(range(&[4, 9], &[2, 6], 8), None);
    assert_eq!(range(&[4, 9], &[6], 1), None);
    assert_eq!(range(&[], &[2, 6], 2), None);
    assert_eq!(range(&[4], &[2, 6], 6), None);
}
