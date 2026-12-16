//! Attacks on the backward history walk (GOT-41): false, badly signed and flooding wraps.
use gotthard_core::{
    history::{wrap, HistoryChain, HistoryKey, HistoryWalker, WalkStep, WrappedHistoryKey},
    space::{HistoryAccess, SpaceRule},
    CoreError, ItemId, SpaceId,
};
use gotthard_testkit::{wrap_blob_key, wrap_edge_prefix, DeliveryServer, HonestServer, TestClient};
use openmls::prelude::OpenMlsProvider;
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
    chain.extend(
        own.iter()
            .map(|k| HistoryKey::from_bytes(w.space, k.epoch, k.as_bytes().try_into().unwrap())),
    );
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
