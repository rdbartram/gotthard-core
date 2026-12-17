//! Delivery attacks against real signed rosters, MLS Welcomes and private commits.
#[path = "support/wraps.rs"]
mod wrap_fixture;
use gotthard_core::{
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    chunked::ItemFormat,
    decode_exact,
    device::Device,
    history::{unwrap_chain, WrappedHistoryKey},
    item::{open_item, open_item_version, seal_item, ContentType, SealedItem},
    labels,
    roster::{RosterChange, RosterEntry, RosterView, SignedRoster, SignerKind},
    space::SpaceRule,
    AdmissionReason::{KeyNotInRoster, PendingDevice},
    CoreError, ItemId, RecoveryCode, SpaceId, VecSink, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::{
    item_blob_key, sample, wrap_edge_prefix, Attack, DeliveryServer, MaliciousServer, TestClient,
};
use openmls::prelude::{
    tls_codec::{Serialize, TlsSerialize, TlsSize, VLByteSlice},
    GroupId, MlsGroup, MlsMessageBodyIn, MlsMessageIn, OpenMlsCrypto, OpenMlsProvider, WireFormat,
};
use wrap_fixture::WrapFixture;

const T: u64 = 100_000;

fn client(s: &mut MaliciousServer) -> TestClient {
    TestClient::first_device(s, sample(T)).0
}

// Read the effective signed tip without advancing a pending timer.
fn tip(c: &TestClient, view: &RosterView) -> (u64, [u8; 32]) {
    let current = view.history().last().unwrap();
    (current.roster.version, current.hash(c.p.crypto()).unwrap())
}

#[derive(PartialEq, Eq)]
struct State {
    account_epoch: u64,
    roster_version: u64,
    roster_len: usize,
    tip_hash: [u8; 32],
    spaces: Vec<(SpaceId, u64, Vec<u8>, usize)>,
}
fn state(c: &mut TestClient) -> State {
    let history: Vec<_> = c.account.roster().history().collect();
    let roster_len = history.len();
    let current = *history.last().unwrap();
    let roster_version = current.roster.version;
    let tip_hash = current.hash(c.p.crypto()).unwrap();
    State {
        account_epoch: c.account.epoch(),
        roster_version,
        roster_len,
        tip_hash,
        spaces: c
            .spaces
            .iter()
            .map(|(id, space)| {
                (
                    *id,
                    space.epoch(),
                    space.epoch_authenticator().to_vec(),
                    space.history().len(),
                )
            })
            .collect(),
    }
}

fn pair() -> (MaliciousServer, TestClient, TestClient, SpaceId) {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    (s, a, b, id)
}
fn update(s: &mut MaliciousServer, a: &mut TestClient, id: SpaceId) -> u64 {
    let space = a.spaces.get_mut(&id).unwrap();
    let commit = space
        .stage_update(&a.p, &a.device, a.account.author_ref().roster_version)
        .unwrap();
    space.merge_pending_commit_at(&a.p, sample(T)).unwrap();
    s.post(id.0, commit.commit)
}
fn raw_group(c: &TestClient, id: SpaceId) -> MlsGroup {
    MlsGroup::load(c.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap()
}
// A malicious member bypasses the sender's admission policy. The server
// still has to deliver a genuine MLS commit to exercise receiver admission.
fn post_unlisted(s: &mut MaliciousServer, a: &TestClient, id: SpaceId, d: &Device) {
    let kp = d.key_package(&a.p).unwrap();
    let msg = raw_group(a, id)
        .add_members(&a.p, a.device.signer(), &[kp])
        .unwrap()
        .0;
    s.post(id.0, msg.tls_serialize_detached().unwrap());
}

#[test]
fn a_substituted_roster_is_rejected() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = a.add_own_device(&mut s, sample(T));
    a.add_own_device(&mut s, sample(T + 1));
    let account = a.device.account;
    let mut forged: SignedRoster = decode_exact(s.rosters(account).last().unwrap()).unwrap();
    forged.signature[0] ^= 1;
    s.attack(Attack::SubstituteRoster {
        account,
        with: forged.tls_serialize_detached().unwrap(),
    });
    let before = state(&mut b);
    assert_eq!(
        b.sync(&mut s, sample(T + 2)),
        Err(CoreError::RosterBadSignature)
    );
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T + 2)).unwrap();
    assert_eq!(b.account.epoch(), a.account.epoch());
}

#[test]
fn a_commit_adding_unlisted_key_is_rejected() {
    let (mut s, a, mut b, id) = pair();
    let d = Device::generate(&a.p, a.device.account).unwrap();
    post_unlisted(&mut s, &a, id, &d);
    let before = state(&mut b);
    assert_eq!(
        b.sync(&mut s, sample(T)),
        Err(CoreError::AdmissionDenied(KeyNotInRoster))
    );
    assert!(state(&mut b) == before);
}

#[test]
fn b_replayed_commit_is_rejected() {
    let (mut s, mut a, mut b, id) = pair();
    let seq = update(&mut s, &mut a, id);
    b.sync(&mut s, sample(T)).unwrap();
    let before = state(&mut b);
    s.attack(Attack::Replay { group: id.0, seq });
    assert!(b.sync(&mut s, sample(T)).is_err());
    assert!(state(&mut b) == before);
}

#[test]
fn b_reordered_commits_do_not_fork_state() {
    let (mut s, mut a, mut b, id) = pair();
    update(&mut s, &mut a, id);
    update(&mut s, &mut a, id);
    let before = state(&mut b);
    s.attack(Attack::Reorder { group: id.0 });
    assert!(b.sync(&mut s, sample(T)).is_err());
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), a.spaces[&id].epoch());
    assert!(b.spaces[&id].epoch_authenticator() == a.spaces[&id].epoch_authenticator());
}

#[test]
fn b_withheld_commits_leave_client_at_last_good_epoch() {
    let (mut s, mut a, mut b, id) = pair();
    let seq = update(&mut s, &mut a, id);
    let before = state(&mut b);
    s.attack(Attack::Withhold {
        group: id.0,
        from_seq: seq,
    });
    assert!(b.sync(&mut s, sample(T)).unwrap().is_empty());
    assert!(state(&mut b) == before);
    s.clear_attacks();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), seq);
}

#[test]
fn c_downgraded_suite_welcome_is_refused() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    let before = state(&mut b);
    s.attack(Attack::DowngradeWelcome);
    assert_eq!(b.sync(&mut s, sample(T)), Err(CoreError::UnsupportedSuite));
    assert!(state(&mut b) == before);
}

#[test]
fn d_rolled_back_roster_is_rejected() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = a.add_own_device(&mut s, sample(T));
    let account = b.device.account;
    let before = state(&mut b);
    s.attack(Attack::RollbackRoster {
        account,
        to_version: 0,
    });
    let old = decode_exact(s.rosters(account).last().unwrap()).unwrap();
    assert_eq!(
        b.account.roster().apply(old, sample(T), b.p.crypto()),
        Err(CoreError::RosterRollback { have: 1, got: 0 })
    );
    assert!(state(&mut b) == before);
}

fn recovery(s: &mut MaliciousServer, a: &mut TestClient, code: &RecoveryCode) -> Device {
    let d = Device::generate(&a.p, a.device.account).unwrap();
    let tip = a.account.roster().history().last().unwrap();
    let mut next = tip.roster.clone();
    next.prev = tip.hash(a.p.crypto()).unwrap();
    next.version += 1;
    next.devices.push(RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    });
    let signer = code
        .bind(&next.recovery_signers[0].signature_key, a.p.crypto())
        .unwrap();
    let signed = next.sign(&signer, SignerKind::Recovery).unwrap();
    s.publish_roster(a.device.account, signed.tls_serialize_detached().unwrap())
        .unwrap();
    d
}

#[test]
fn d_suppressed_veto_still_blocks_join_at_honest_devices() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = client(&mut s);
    let mut c = client(&mut s);
    let account = a.device.account;
    let id = a.create_space(&mut s, SpaceRule::default());
    for m in [&b, &c] {
        a.add_person(&mut s, id, m.device.account).unwrap();
    }
    for m in [&mut b, &mut c] {
        m.sync(&mut s, sample(T)).unwrap();
    }
    let d = recovery(&mut s, &mut a, &code);
    // Both readers saw the recovery before the cancellation was published.
    let observe = |s: &mut MaliciousServer, reader: &TestClient| {
        let chain = s.rosters_for(account, reader.device.id);
        let [genesis, proposal] = chain.as_slice() else {
            panic!("expected genesis and recovery")
        };
        let mut view =
            RosterView::genesis(decode_exact(genesis).unwrap(), reader.p.crypto()).unwrap();
        assert!(matches!(
            view.apply(
                decode_exact(proposal).unwrap(),
                sample(T),
                reader.p.crypto()
            ),
            Ok(RosterChange::PendingRecovery { .. })
        ));
        view
    };
    let mut seen = observe(&mut s, &b);
    let isolated = observe(&mut s, &c);
    let current = a.account.roster().history().last().unwrap();
    let extra = Device::generate(&a.p, account).unwrap();
    let mut supersede = current.roster.clone();
    supersede.version += 1;
    supersede.prev = current.hash(a.p.crypto()).unwrap();
    supersede.devices.push(gotthard_core::roster::RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T + 1,
    });
    let supersede = supersede
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    s.publish_roster(account, supersede.tls_serialize_detached().unwrap())
        .unwrap();
    s.attack(Attack::SuppressRoster {
        account,
        version: 1,
        signer_kind: None,
        from_device: c.device.id,
    });
    let visible = s.rosters_for(account, b.device.id);
    let hidden = s.rosters_for(account, c.device.id);
    assert_eq!(visible.len(), 3);
    assert_eq!(hidden, visible[..1]);
    assert_eq!(
        seen.apply(
            decode_exact(visible.last().unwrap()).unwrap(),
            sample(T + 1),
            b.p.crypto()
        ),
        Ok(RosterChange::RecoveryCancelled)
    );
    post_unlisted(&mut s, &a, id, &d);
    // Before the deadline even the isolated observer must refuse admission.
    // The observer with the veto also refuses after the original deadline.
    for (m, view, now, reason) in [
        (&mut c, isolated, T + 259_199, PendingDevice),
        (&mut b, seen, T + 300_000, KeyNotInRoster),
    ] {
        let before = state(m);
        let prior = tip(m, &view);
        let mut dir = std::collections::BTreeMap::from([(account, view)]);
        let space = m.spaces.get_mut(&id).unwrap();
        let msgs = s.fetch(id.0, space.epoch());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            space.process(&m.p, &msgs[0].1, &mut dir, sample(now)),
            Err(CoreError::AdmissionDenied(reason))
        );
        assert!(state(m) == before);
        assert_eq!(tip(m, &dir[&account]), prior);
    }
}

#[test]
fn d_recovery_delay_starts_when_device_first_sees_it() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T));
    recovery(&mut s, &mut a, &code);
    let account = a.device.account;
    let before = state(&mut b);
    s.attack(Attack::SuppressRoster {
        account,
        version: 2,
        signer_kind: Some(SignerKind::Recovery),
        from_device: b.device.id,
    });
    assert_eq!(s.rosters_for(account, b.device.id).len(), 2);
    s.clear_attacks();
    let delivered = s.rosters_for(account, b.device.id);
    let pending = decode_exact(delivered.last().unwrap()).unwrap();
    assert_eq!(
        b.account
            .roster()
            .apply(pending, sample(T + 200_000), b.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: T + 459_200
        })
    );
    assert_eq!(b.account.roster().effective(sample(T + 459_199)).version, 1);
    assert!(state(&mut b) == before);
    assert_eq!(b.account.roster().effective(sample(T + 459_200)).version, 2);
}

#[test]
fn i_server_never_holds_space_group_info_or_tree_in_plaintext() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let b = client(&mut s);
    let id = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, id, b.device.account).unwrap();
    // Inspect while the Welcome is still queued.
    let before = state(&mut a);
    let group = raw_group(&a, id);
    let tree = group
        .export_ratchet_tree()
        .tls_serialize_detached()
        .unwrap();
    let info = group
        .export_group_info(a.p.crypto(), a.device.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    // Also cover an unframed GroupInfo without the tree extension.
    let bare = group
        .export_group_info(a.p.crypto(), a.device.signer(), false)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let stored = s.all_stored_bytes();
    let mut welcome = false;
    for blob in stored {
        // Strip the four-byte MLSMessage version and wire format.
        for secret in [tree.as_slice(), &info[4..], &bare[4..]] {
            assert!(!blob.windows(secret.len()).any(|w| w == secret));
        }
        if let Ok(msg) = decode_exact::<MlsMessageIn>(&blob) {
            match msg.extract() {
                MlsMessageBodyIn::GroupInfo(_) => panic!("plaintext GroupInfo"),
                MlsMessageBodyIn::PublicMessage(_) => {
                    panic!("unexpected public message without external join")
                }
                MlsMessageBodyIn::Welcome(_) => welcome = true,
                _ => {}
            }
        }
    }
    assert!(welcome);
    let log = s.fetch(id.0, 0);
    assert_eq!(log.len(), 1);
    assert!(log.iter().all(
        |(_, raw)| decode_exact::<MlsMessageIn>(raw).unwrap().wire_format()
            == WireFormat::PrivateMessage
    ));
    assert!(state(&mut a) == before);
}

#[test]
fn b_partial_withhold_leaves_client_at_last_good_epoch() {
    let (mut s, mut a, mut b, id) = pair();
    let seq2 = update(&mut s, &mut a, id);
    let seq3 = update(&mut s, &mut a, id);
    let seq4 = update(&mut s, &mut a, id);

    // Phase 1: deliver seq2, withhold seq3 and later. Client advances to seq2 and stops.
    s.attack(Attack::Withhold {
        group: id.0,
        from_seq: seq3,
    });
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), seq2);
    let at_seq2 = state(&mut b);
    assert!(b.sync(&mut s, sample(T)).unwrap().is_empty());
    assert!(state(&mut b) == at_seq2);

    // Phase 2: withhold only seq3 while delivering seq4. Client refuses the gap and stays at seq2.
    s.clear_attacks();
    s.attack(Attack::WithholdSeq {
        group: id.0,
        seq: seq3,
    });
    assert!(b.sync(&mut s, sample(T)).is_err());
    assert!(state(&mut b) == at_seq2);

    // Phase 3: honest delivery restores full convergence.
    s.clear_attacks();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), seq4);
    assert!(b.spaces[&id].epoch_authenticator() == a.spaces[&id].epoch_authenticator());
}

#[test]
fn d_per_entry_suppressed_supersession_still_blocks_join_at_honest_devices() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = client(&mut s);
    let mut c = client(&mut s);
    let account = a.device.account;
    let id = a.create_space(&mut s, SpaceRule::default());
    for m in [&b, &c] {
        a.add_person(&mut s, id, m.device.account).unwrap();
    }
    for m in [&mut b, &mut c] {
        m.sync(&mut s, sample(T)).unwrap();
    }
    let d = recovery(&mut s, &mut a, &code);
    let current = a.account.roster().history().last().unwrap();
    let extra = Device::generate(&a.p, account).unwrap();
    let mut supersede = current.roster.clone();
    supersede.version += 1;
    supersede.prev = current.hash(a.p.crypto()).unwrap();
    supersede.devices.push(gotthard_core::roster::RosterEntry {
        device: extra.id,
        signature_key: extra.public_key().to_vec(),
        added_at: T + 1,
    });
    let supersede = supersede
        .sign(a.device.signer(), SignerKind::Device)
        .unwrap();
    s.publish_roster(account, supersede.tls_serialize_detached().unwrap())
        .unwrap();

    // Suppress ONLY the device-signed superseding update at version 1 from c, leaving
    // the recovery proposal at version 1 visible on a cold read.
    s.attack(Attack::SuppressRoster {
        account,
        version: 1,
        signer_kind: Some(SignerKind::Device),
        from_device: c.device.id,
    });
    let visible = s.rosters_for(account, b.device.id);
    let partial = s.rosters_for(account, c.device.id);
    assert_eq!(visible.len(), 3);
    assert_eq!(partial.len(), 2);
    assert_eq!(partial, visible[..2]);
    assert_eq!(s.rosters(account).len(), 3);

    // Cold read AFTER both proposal and superseding update are published:
    // c receives [v0, v1-recovery] (superseding update suppressed) and sees a pending recovery.
    let [genesis_c, proposal_c] = partial.as_slice() else {
        panic!("expected genesis and recovery proposal for c");
    };
    let mut view_c = RosterView::genesis(decode_exact(genesis_c).unwrap(), c.p.crypto()).unwrap();
    assert!(matches!(
        view_c.apply(decode_exact(proposal_c).unwrap(), sample(T), c.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));

    // b receives [v0, v1-recovery, v1-supersede] and records the cancellation.
    let [genesis_b, proposal_b, supersede_b] = visible.as_slice() else {
        panic!("expected genesis, recovery proposal, and superseding update for b");
    };
    let mut view_b = RosterView::genesis(decode_exact(genesis_b).unwrap(), b.p.crypto()).unwrap();
    assert!(matches!(
        view_b.apply(decode_exact(proposal_b).unwrap(), sample(T), b.p.crypto()),
        Ok(RosterChange::PendingRecovery { .. })
    ));
    assert_eq!(
        view_b.apply(
            decode_exact(supersede_b).unwrap(),
            sample(T + 1),
            b.p.crypto()
        ),
        Ok(RosterChange::RecoveryCancelled)
    );

    post_unlisted(&mut s, &a, id, &d);

    // Isolated c (missing only the superseding update) refuses during the 72 h delay, while
    // honest b (which received the superseding update) refuses even after it.
    let mut dir_c = std::collections::BTreeMap::from([(account, view_c)]);
    {
        let before = state(&mut c);
        let prior = tip(&c, &dir_c[&account]);
        let space = c.spaces.get_mut(&id).unwrap();
        let msgs = s.fetch(id.0, space.epoch());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            space.process(&c.p, &msgs[0].1, &mut dir_c, sample(T + 259_199)),
            Err(CoreError::AdmissionDenied(PendingDevice))
        );
        assert!(state(&mut c) == before);
        assert_eq!(tip(&c, &dir_c[&account]), prior);
    }

    // Expected Q2.2 withholding limitation: if the server keeps suppressing the veto from
    // isolated device c past the 72 h delay, c's pending recovery timer elapses and c admits
    // the recovered device. Honest devices that see the veto (like b below) still block the join.
    {
        let space = c.spaces.get_mut(&id).unwrap();
        let msgs = s.fetch(id.0, space.epoch());
        assert_eq!(msgs.len(), 1);
        assert!(
            space
                .process(&c.p, &msgs[0].1, &mut dir_c, sample(T + 259_200))
                .is_ok(),
            "under spec/02 Q2.2, an isolated device whose veto is suppressed admits after 72 h"
        );
    }

    {
        let before = state(&mut b);
        let prior = tip(&b, &view_b);
        let mut dir_b = std::collections::BTreeMap::from([(account, view_b)]);
        let space = b.spaces.get_mut(&id).unwrap();
        let msgs = s.fetch(id.0, space.epoch());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            space.process(&b.p, &msgs[0].1, &mut dir_b, sample(T + 300_000)),
            Err(CoreError::AdmissionDenied(KeyNotInRoster))
        );
        assert!(state(&mut b) == before);
        assert_eq!(tip(&b, &dir_b[&account]), prior);
    }
}

#[test]
fn a_swapped_history_wrap_is_rejected() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let from = a.create_space(&mut s, SpaceRule::default());
    let to = a.create_space(&mut s, SpaceRule::default());
    let item = a.post_item(&mut s, to, b"epoch-0 secret");

    // Advance both spaces 0 -> 1 so both have a genuine (0 -> 1) history wrap.
    a.update_space(&mut s, from).unwrap();
    a.add_person(&mut s, to, b.device.account).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&to].epoch(), 1);
    assert!(b.spaces[&to].history().get(to, 0).is_none());

    let item_sealed: SealedItem =
        decode_exact(&s.get_blob(&item_blob_key(to, item)).unwrap()).unwrap();
    let item_ref = item_sealed.trusted_ref();

    s.attack(Attack::SwapHistoryWrap { from, to });
    let before = state(&mut b);
    assert_eq!(
        b.read_item_with_membership(&mut s, &item_ref, &a.space_membership(to)),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert!(state(&mut b) == before);
    assert!(b.spaces[&to].history().get(to, 0).is_none());

    s.clear_attacks();
    assert_eq!(
        b.read_item_with_membership(&mut s, &item_ref, &a.space_membership(to))
            .unwrap(),
        b"epoch-0 secret"
    );
}

#[test]
fn b_item_relabelled_to_other_space_fails_to_open() {
    let mut s = MaliciousServer::default();
    let mut a = client(&mut s);
    let mut b = client(&mut s);
    let space_a = a.create_space(&mut s, SpaceRule::default());
    let space_b = a.create_space(&mut s, SpaceRule::default());
    a.add_person(&mut s, space_a, b.device.account).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    a.add_person(&mut s, space_b, b.device.account).unwrap();
    b.sync(&mut s, sample(T)).unwrap();

    let item = a.post_item(&mut s, space_a, b"only for space a");
    s.attack(Attack::RelabelItem {
        item,
        to_space: space_b,
    });
    let before = state(&mut b);

    // Client requesting space_a rejects the relabelled header.
    assert_eq!(
        b.read_item(&mut s, space_a, item),
        Err(CoreError::ItemOpenFailed)
    );
    assert!(state(&mut b) == before);

    // Even when opened under space_b (where b holds a valid epoch-1 key), authorship rejects the
    // tampered header before HKDF + AEAD.
    let raw = s.get_blob(&item_blob_key(space_a, item)).unwrap();
    let relabelled: SealedItem = decode_exact(&raw).unwrap();
    assert_eq!(relabelled.header.space, space_b);
    let mut a_roster = a.account.roster().clone();
    let membership = [SpaceMembershipInterval {
        space: space_b,
        account: a.device.account,
        first_epoch: 0,
        last_epoch: b.spaces[&space_b].epoch(),
    }];
    let mut a_dir = SpaceAuthorDirectory {
        rosters: &mut a_roster,
        membership: &membership,
    };
    let mut sink = VecSink::default();
    assert_eq!(
        open_item(
            &relabelled,
            space_b,
            item,
            b.spaces[&space_b].history(),
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    assert!(state(&mut b) == before);

    s.clear_attacks();
    assert_eq!(
        b.read_item(&mut s, space_a, item).unwrap(),
        b"only for space a"
    );
}

#[test]
fn b_item_epoch_rewritten_fails_to_open() {
    let (mut s, mut a, mut b, id) = pair();
    let item = a.post_item(&mut s, id, b"epoch 1 item");
    a.update_space(&mut s, id).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    assert_eq!(b.spaces[&id].epoch(), 2);
    assert!(b.spaces[&id].history().get(id, 2).is_some());

    // Rewrite header epoch from 1 to 2, an epoch whose history key b actually holds.
    s.attack(Attack::RewriteItemEpoch { item, epoch: 2 });
    let raw = s.get_blob(&item_blob_key(id, item)).unwrap();
    let rewritten: SealedItem = decode_exact(&raw).unwrap();
    assert_eq!(rewritten.header.epoch, 2);

    let before = state(&mut b);
    assert_eq!(
        b.read_item(&mut s, id, item),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert!(state(&mut b) == before);

    s.clear_attacks();
    assert_eq!(b.read_item(&mut s, id, item).unwrap(), b"epoch 1 item");
}

#[test]
fn c_item_with_old_version_is_refused() {
    let (mut s, mut a, mut b, id) = pair();
    let item = ItemId::random(a.p.rand()).unwrap();
    let key = a.spaces[&id].current_history_key().unwrap().clone();
    let author_ref = AuthorRef {
        account: a.device.account,
        device: a.device.id,
        roster_version: a.account.roster().effective(sample(T)).version,
    };

    let v1 = seal_item(
        &key,
        item,
        1,
        ContentType::Mail,
        b"draft v1",
        a.device.signer(),
        author_ref,
        &a.p,
    )
    .unwrap();
    s.put_blob(
        item_blob_key(id, item),
        v1.tls_serialize_detached().unwrap(),
    );
    let v2 = seal_item(
        &key,
        item,
        2,
        ContentType::Mail,
        b"final v2",
        a.device.signer(),
        author_ref,
        &a.p,
    )
    .unwrap();
    let v2_ref = v2.trusted_ref();
    s.put_blob(
        item_blob_key(id, item),
        v2.tls_serialize_detached().unwrap(),
    );

    s.attack(Attack::RollbackItem {
        item,
        to_version: 1,
    });
    let before = state(&mut b);

    let raw = s.get_blob(&item_blob_key(id, item)).unwrap();
    let served: SealedItem = decode_exact(&raw).unwrap();
    assert_eq!(served.header.item_version, 1);
    // Confirm through the client read path that the server delivered the genuine v1 revision.
    assert_eq!(
        b.read_item_version(&mut s, id, item, 1).unwrap(),
        b"draft v1"
    );
    // Requesting authenticated revision 2 through the client read path must reject the older genuine revision.
    assert_eq!(
        b.read_item_version(&mut s, id, item, 2),
        Err(CoreError::ItemOpenFailed)
    );
    assert_eq!(
        b.read_item_with_ref(&mut s, &v2_ref),
        Err(CoreError::ItemOpenFailed)
    );
    // Rewriting the unencrypted header version from 1 to 2 fails authorship verification before AEAD.
    let mut forged = served;
    forged.header.item_version = 2;
    let mut forged_server = MaliciousServer::default();
    for roster in s.rosters(a.device.account) {
        forged_server
            .publish_roster(a.device.account, roster)
            .unwrap();
    }
    forged_server.put_blob(
        item_blob_key(id, item),
        forged.tls_serialize_detached().unwrap(),
    );
    assert_eq!(
        b.read_item_version(&mut forged_server, id, item, 2),
        Err(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(
        b.read_item_with_ref(&mut forged_server, &v2_ref),
        Err(CoreError::AuthorSignatureInvalid)
    );
    let mut a_roster = a.account.roster().clone();
    let membership = [SpaceMembershipInterval {
        space: id,
        account: a.device.account,
        first_epoch: 0,
        last_epoch: b.spaces[&id].epoch(),
    }];
    let mut a_dir = SpaceAuthorDirectory {
        rosters: &mut a_roster,
        membership: &membership,
    };
    let mut sink = VecSink::default();
    assert_eq!(
        open_item_version(
            &forged,
            id,
            item,
            2,
            ItemFormat::SingleShot,
            b.spaces[&id].history(),
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    assert!(state(&mut b) == before);

    s.clear_attacks();
    let latest_raw = s.get_blob(&item_blob_key(id, item)).unwrap();
    let latest: SealedItem = decode_exact(&latest_raw).unwrap();
    assert_eq!(latest.header.item_version, 2);
    assert_eq!(
        b.read_item_version(&mut s, id, item, 2).unwrap(),
        b"final v2"
    );
    assert_eq!(b.read_item_with_ref(&mut s, &v2_ref).unwrap(), b"final v2");
}

#[derive(TlsSerialize, TlsSize)]
struct WrapKeyInfo<'a> {
    label: VLByteSlice<'a>,
    version: u16,
    space_id: SpaceId,
    from_epoch: u64,
    to_epoch: u64,
}

#[test]
fn f_history_wrap_key_never_opens_item() {
    let (mut s, mut a, mut b, id) = pair();
    let other_space = a.create_space(&mut s, SpaceRule::default());
    let item_e1 = a.post_item(&mut s, id, b"epoch 1 secret");

    a.update_space(&mut s, id).unwrap();
    a.update_space(&mut s, other_space).unwrap();
    b.sync(&mut s, sample(T)).unwrap();
    let item_e2 = a.post_item(&mut s, id, b"epoch 2 secret");

    let before = state(&mut b);

    let sealed_e1: SealedItem =
        decode_exact(&s.get_blob(&item_blob_key(id, item_e1)).unwrap()).unwrap();
    let sealed_e2: SealedItem =
        decode_exact(&s.get_blob(&item_blob_key(id, item_e2)).unwrap()).unwrap();

    // Derive K_wrap(1 -> 2) from H(id, 2) using the history-wrap label (same root secret as item_e2).
    let h2 = b.spaces[&id].current_history_key().unwrap();
    let wrap_info = WrapKeyInfo {
        label: VLByteSlice(labels::HISTORY_WRAP.as_bytes()),
        version: PROTOCOL_VERSION,
        space_id: id,
        from_epoch: 1,
        to_epoch: 2,
    }
    .tls_serialize_detached()
    .unwrap();
    let k_wrap =
        b.p.crypto()
            .hkdf_expand(
                GOTTHARD_SUITE.hash_algorithm(),
                h2.as_bytes(),
                &wrap_info,
                GOTTHARD_SUITE.aead_key_length(),
            )
            .unwrap();

    // K_wrap(1 -> 2) must not open an item from epoch 2 (same H) or epoch 1 (wrapped H).
    for sealed in [&sealed_e2, &sealed_e1] {
        let aad = sealed.header.tls_serialize_detached().unwrap();
        let res = b.p.crypto().aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_wrap.as_slice(),
            &sealed.ct,
            &sealed.nonce,
            &aad,
        );
        assert!(res.is_err());
    }

    // A history wrap's ciphertext and nonce spliced into a SealedItem fails authorship before AEAD,
    // and even if re-signed by the author fails HKDF + AEAD with ItemOpenFailed.
    let wrap_keys = s.list_blobs(&wrap_edge_prefix(id, 2));
    assert_eq!(wrap_keys.len(), 1);
    let wrap_12: WrappedHistoryKey = decode_exact(&s.get_blob(&wrap_keys[0]).unwrap()).unwrap();
    let mut a_roster = a.account.roster().clone();
    let membership = [SpaceMembershipInterval {
        space: id,
        account: a.device.account,
        first_epoch: 0,
        last_epoch: b.spaces[&id].epoch(),
    }];
    let mut a_dir = SpaceAuthorDirectory {
        rosters: &mut a_roster,
        membership: &membership,
    };
    let mut sink = VecSink::default();
    let mut spliced = SealedItem {
        header: sealed_e2.header,
        nonce: wrap_12.nonce,
        ct: wrap_12.ct.clone(),
        author: sealed_e2.author.clone(),
    };
    assert_eq!(
        open_item(
            &spliced,
            id,
            item_e2,
            b.spaces[&id].history(),
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    let spliced_aad = spliced.header.tls_serialize_detached().unwrap();
    let spliced_ct_hash = ciphertext_hash(&spliced.nonce, &spliced.ct, a.p.crypto()).unwrap();
    spliced.author = sign_object(
        SignedKind::Item,
        &spliced_aad,
        spliced_ct_hash,
        a.device.signer(),
        AuthorRef {
            account: a.device.account,
            device: a.device.id,
            roster_version: 0,
        },
        a.p.crypto(),
    )
    .unwrap()
    .0;
    assert_eq!(
        open_item(
            &spliced,
            id,
            item_e2,
            b.spaces[&id].history(),
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // The HistoryKey unwrapped from W(1 -> 2) (i.e. H(id, 1)) must not open an epoch-2 item.
    let unwrapped = unwrap_chain(
        h2,
        &[wrap_12],
        1,
        b.p.crypto(),
        &mut WrapFixture::new(&a.device, h2.space).verification(),
    )
    .unwrap();
    let mut only_h1 = gotthard_core::history::HistoryChain::new();
    only_h1.insert(unwrapped[1].clone());
    assert_eq!(
        open_item(
            &sealed_e2,
            id,
            item_e2,
            &only_h1,
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    // A HistoryKey unwrapped from another space's history wrap must never open an item in `id`.
    let other_wrap_keys = s.list_blobs(&wrap_edge_prefix(other_space, 1));
    assert_eq!(other_wrap_keys.len(), 1);
    let other_wrap: WrappedHistoryKey =
        decode_exact(&s.get_blob(&other_wrap_keys[0]).unwrap()).unwrap();
    let other_h1 = a.spaces[&other_space].current_history_key().unwrap();
    let other_unwrapped = unwrap_chain(
        other_h1,
        &[other_wrap],
        0,
        a.p.crypto(),
        &mut WrapFixture::new(&a.device, other_h1.space).verification(),
    )
    .unwrap();
    let mut foreign_chain = gotthard_core::history::HistoryChain::new();
    foreign_chain.extend(other_unwrapped);
    assert_eq!(
        open_item(
            &sealed_e1,
            id,
            item_e1,
            &foreign_chain,
            &mut a_dir.unmigrated_fixture(),
            sample(T),
            b.p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    assert!(state(&mut b) == before);
}

#[test]
fn d_suppressed_pending_veto_leaves_recipient_unchanged_until_delivered() {
    let mut s = MaliciousServer::default();
    let (mut a, code) = TestClient::first_device(&mut s, sample(T));
    let mut b = a.add_own_device(&mut s, sample(T));
    let mut c = a.add_own_device(&mut s, sample(T));
    b.sync(&mut s, sample(T)).unwrap();
    let account = a.device.account;
    let parent = a.account.roster().history().last().unwrap().clone();

    let _d = recovery(&mut s, &mut a, &code);
    let proposal: SignedRoster = decode_exact(s.rosters(account).last().unwrap()).unwrap();
    let proposal_hash = proposal.hash(a.p.crypto()).unwrap();

    // All surviving devices stage the pending recovery.
    for peer in [&mut a, &mut b, &mut c] {
        assert!(matches!(
            peer.account
                .roster()
                .apply(proposal.clone(), sample(T + 10), peer.p.crypto()),
            Ok(RosterChange::PendingRecovery { .. })
        ));
    }

    // A denies the recovery and broadcasts the PendingVeto on pending-veto/.
    a.deny_pending(
        &mut s,
        proposal_hash,
        sample(T + 20),
        &mut gotthard_core::VecSink::default(),
    )
    .unwrap();
    assert_eq!(s.list_blobs(b"pending-veto/").len(), 1);

    // Malicious server suppresses the device-signed veto from C only.
    s.attack(Attack::SuppressRoster {
        account,
        version: proposal.roster.version,
        signer_kind: Some(SignerKind::Device),
        from_device: c.device.id,
    });

    // B (not targeted) receives the veto and cancels its pending recovery.
    let mut b_sink = gotthard_core::VecSink::default();
    b.sync_pending_vetoes(&mut s, sample(T + 30), &mut b_sink)
        .unwrap();
    assert!(b.account.roster().pending().is_none());
    assert_eq!(b.account.roster().pending_vetoes().count(), 1);

    // C (targeted) sees no veto: its state and pending proposal remain unchanged.
    let c_before = state(&mut c);
    let mut c_sink = gotthard_core::VecSink::default();
    c.sync_pending_vetoes(&mut s, sample(T + 30), &mut c_sink)
        .unwrap();
    assert!(state(&mut c) == c_before);
    assert_eq!(
        c.account.roster().pending().map(|(r, _)| r),
        Some(&proposal)
    );
    assert_eq!(c.account.roster().pending_vetoes().count(), 0);
    assert!(c_sink.0.is_empty());

    // Once the server delivers the veto before 72 h, C applies it and all peers converge.
    s.clear_attacks();
    c.sync_pending_vetoes(&mut s, sample(T + 40), &mut c_sink)
        .unwrap();
    assert!(c.account.roster().pending().is_none());
    assert_eq!(c.account.roster().pending_vetoes().count(), 1);
    let after = sample(T + 10 + gotthard_core::roster::RECOVERY_DELAY_SECS);
    for peer in [&mut a, &mut b, &mut c] {
        assert_eq!(peer.account.roster().effective(after), &parent.roster);
        assert_eq!(peer.account.roster().history().last(), Some(&parent));
    }
    assert!(!c_sink
        .0
        .iter()
        .any(|e| matches!(e, gotthard_core::SecurityEvent::ForkDetected { .. })));
}

// ---------------------------------------------------------------------------
// GOT-42 T12 (parts 1 & 2): end-to-end & malicious-server sweep (T1–T11 + T6)
// ---------------------------------------------------------------------------

mod got42_sweep {
    use super::*;
    use gotthard_core::{
        authorship::{verify_object_or_hold, AuthorDirectory, AuthorVerification, RemovalProofs},
        chunked::{
            open_chunk, open_object, seal_object, ChunkDescriptor, ChunkLeaves, SealedChunks,
            DESCRIPTOR_WIRE_LEN, NON_FINAL_RECORD_WIRE_LEN,
        },
        frontier::{build, prove, verify_pages, FrontierAccumulator},
        generate_recovery_key,
        history::{wrap_with_hash, HistoryChain, HistoryKey, WrapVerification},
        item::{open_item_with_ref, seal_item_with_hash},
        recovery::{
            observe_recovery, observe_tenant_recovery, open_history_seal,
            open_history_seal_with_keypair, open_immediate_seal, open_immediate_seal_with_keypair,
            open_released_history_seal, open_released_history_seal_with_keypair,
            seal_account_for_recovery, start_recovery, start_tenant_recovery, EscrowRequest,
            RecoverySeal, ESCROW_SHARE_LEN,
        },
        roster::{
            AdminApproval, ChangeReason, DeviceRoster, RecoverySigner, RecoverySignerKind,
            ReleaseDecision, RemovalSeal, RosterEntry, ServerTime, SignedTenantAdminSet,
            TenantAccountAccess, TenantAdmin, TenantAdminSet, TenantHistoryRelease,
            TenantRecoveryPolicy, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
        },
        AccountId, DeviceId, RecoveryCode, SecurityEvent, TimeSample, CHUNK_BYTES,
        PROTOCOL_VERSION,
    };
    use gotthard_testkit::{
        chunked_blob_key, recovery_history_seal_blob_key, recovery_seal_blob_key, wrap_blob_key,
        PublishRefusal,
    };
    use openmls::prelude::Ciphersuite;
    use openmls_libcrux_crypto::Provider;
    use openmls_traits::types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeCiphertext, HpkeConfig, HpkeKeyPair,
        SignatureScheme,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tls_codec::SecretVLBytes;

    struct CountingCrypto<'a, C> {
        inner: &'a C,
        hkdf_expands: AtomicUsize,
        aead_decrypts: AtomicUsize,
    }

    impl<'a, C> CountingCrypto<'a, C> {
        fn new(inner: &'a C) -> Self {
            Self {
                inner,
                hkdf_expands: AtomicUsize::new(0),
                aead_decrypts: AtomicUsize::new(0),
            }
        }

        fn reset(&self) {
            self.hkdf_expands.store(0, Ordering::Relaxed);
            self.aead_decrypts.store(0, Ordering::Relaxed);
        }

        fn hkdf_expands(&self) -> usize {
            self.hkdf_expands.load(Ordering::Relaxed)
        }

        fn aead_decrypts(&self) -> usize {
            self.aead_decrypts.load(Ordering::Relaxed)
        }
    }

    impl<C: OpenMlsCrypto> OpenMlsCrypto for CountingCrypto<'_, C> {
        fn supports(&self, cs: Ciphersuite) -> Result<(), CryptoError> {
            self.inner.supports(cs)
        }
        fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
            self.inner.supported_ciphersuites()
        }
        fn hkdf_extract(
            &self,
            h: HashType,
            salt: &[u8],
            ikm: &[u8],
        ) -> Result<SecretVLBytes, CryptoError> {
            self.inner.hkdf_extract(h, salt, ikm)
        }
        fn hmac(&self, h: HashType, key: &[u8], msg: &[u8]) -> Result<SecretVLBytes, CryptoError> {
            self.inner.hmac(h, key, msg)
        }
        fn hkdf_expand(
            &self,
            h: HashType,
            prk: &[u8],
            info: &[u8],
            okm_len: usize,
        ) -> Result<SecretVLBytes, CryptoError> {
            self.hkdf_expands.fetch_add(1, Ordering::Relaxed);
            self.inner.hkdf_expand(h, prk, info, okm_len)
        }
        fn hash(&self, h: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
            self.inner.hash(h, data)
        }
        fn aead_encrypt(
            &self,
            alg: AeadType,
            key: &[u8],
            data: &[u8],
            nonce: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CryptoError> {
            self.inner.aead_encrypt(alg, key, data, nonce, aad)
        }
        fn aead_decrypt(
            &self,
            alg: AeadType,
            key: &[u8],
            ct: &[u8],
            nonce: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CryptoError> {
            self.aead_decrypts.fetch_add(1, Ordering::Relaxed);
            self.inner.aead_decrypt(alg, key, ct, nonce, aad)
        }
        fn signature_key_gen(
            &self,
            alg: SignatureScheme,
        ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
            self.inner.signature_key_gen(alg)
        }
        fn verify_signature(
            &self,
            alg: SignatureScheme,
            data: &[u8],
            pk: &[u8],
            sig: &[u8],
        ) -> Result<(), CryptoError> {
            self.inner.verify_signature(alg, data, pk, sig)
        }
        fn sign(
            &self,
            alg: SignatureScheme,
            data: &[u8],
            key: &[u8],
        ) -> Result<Vec<u8>, CryptoError> {
            self.inner.sign(alg, data, key)
        }
        fn hpke_seal(
            &self,
            cfg: HpkeConfig,
            pk_r: &[u8],
            info: &[u8],
            aad: &[u8],
            ptxt: &[u8],
        ) -> Result<HpkeCiphertext, CryptoError> {
            self.inner.hpke_seal(cfg, pk_r, info, aad, ptxt)
        }
        fn hpke_open(
            &self,
            cfg: HpkeConfig,
            input: &HpkeCiphertext,
            sk_r: &[u8],
            info: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CryptoError> {
            self.inner.hpke_open(cfg, input, sk_r, info, aad)
        }
        fn hpke_setup_sender_and_export(
            &self,
            cfg: HpkeConfig,
            pk_r: &[u8],
            info: &[u8],
            ctx: &[u8],
            len: usize,
        ) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
            self.inner
                .hpke_setup_sender_and_export(cfg, pk_r, info, ctx, len)
        }
        fn hpke_setup_receiver_and_export(
            &self,
            cfg: HpkeConfig,
            enc: &[u8],
            sk_r: &[u8],
            info: &[u8],
            ctx: &[u8],
            len: usize,
        ) -> Result<ExporterSecret, CryptoError> {
            self.inner
                .hpke_setup_receiver_and_export(cfg, enc, sk_r, info, ctx, len)
        }
        fn derive_hpke_keypair(
            &self,
            cfg: HpkeConfig,
            ikm: &[u8],
        ) -> Result<HpkeKeyPair, CryptoError> {
            self.inner.derive_hpke_keypair(cfg, ikm)
        }
    }

    fn two_chunk_slices(stream: &[u8]) -> (ChunkDescriptor, &[u8], &[u8]) {
        let dlen = DESCRIPTOR_WIRE_LEN as usize;
        let r0len = NON_FINAL_RECORD_WIRE_LEN as usize;
        let desc: ChunkDescriptor = decode_exact(&stream[..dlen]).unwrap();
        let rec0 = &stream[dlen..dlen + r0len];
        let rec1 = &stream[dlen + r0len..];
        (desc, rec0, rec1)
    }

    fn load_roster_view(
        s: &mut MaliciousServer,
        account: gotthard_core::AccountId,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
    ) -> RosterView {
        let chain: Vec<SignedRoster> = s
            .rosters(account)
            .iter()
            .map(|r| decode_exact(r).unwrap())
            .collect();
        RosterView::from_history(&chain, now, crypto).unwrap()
    }

    #[test]
    fn g_code_holder_forged_item_chunked_wrap_and_archive_are_rejected() {
        let mut s = MaliciousServer::default();
        let (mut a, code) = TestClient::first_device(&mut s, sample(T));
        let mut b = client(&mut s);
        let account = a.device.account;

        let space = a.create_space(&mut s, SpaceRule::default());
        let h0 = a.spaces[&space].current_history_key().unwrap().clone();
        a.add_person(&mut s, space, b.device.account).unwrap();
        b.sync(&mut s, sample(T)).unwrap();
        let h1 = a.spaces[&space].current_history_key().unwrap().clone();
        let h_acct = a.account.current_history_key().unwrap().clone();

        // Build a pending recovery proposal (not yet published to `s` until after settled
        // server-path checks, since `testkit::load_roster` rejects unmatured pending tails).
        let p_rec = Provider::new().unwrap();
        let pending_dev = Device::generate(&p_rec, account).unwrap();
        let initial_chain: Vec<SignedRoster> = a.account.roster().history().cloned().collect();
        let (pending_proposal, _) =
            start_recovery(&p_rec, &code, &initial_chain, &pending_dev, sample(T + 10)).unwrap();
        // Build an explicit pending RosterView for verifying pending-device authorship attempts.
        let mut pending_view = observe_recovery(
            &initial_chain,
            pending_proposal.clone(),
            sample(T + 10),
            b.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

        // R1 seal split: code holder alone opens immediate tier (GroupInfo only, no history key)
        // and cannot open the history tier without the server's escrow share.
        let imm_seal: RecoverySeal =
            decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
        let hist_seal: RecoverySeal = decode_exact(
            &s.get_blob(&recovery_history_seal_blob_key(account))
                .unwrap(),
        )
        .unwrap();
        let imm = open_immediate_seal(&code, &imm_seal, account, p_rec.crypto()).unwrap();
        assert!(!imm.group_info.is_empty());
        assert_eq!(
            open_history_seal(
                &code,
                &[0u8; ESCROW_SHARE_LEN],
                &hist_seal,
                &imm,
                account,
                p_rec.crypto(),
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );

        // The code holder derives the recovery signing key from `code`.
        let rec_pk = a
            .account
            .roster()
            .history()
            .last()
            .unwrap()
            .roster
            .recovery_signers[0]
            .signature_key
            .clone();
        let rec_signer = code.bind(&rec_pk, p_rec.crypto()).unwrap();
        let unknown_dev = DeviceId::random(p_rec.rand()).unwrap();

        let listed_ref = AuthorRef {
            account,
            device: a.device.id,
            roster_version: 0,
        };
        let unknown_ref = AuthorRef {
            account,
            device: unknown_dev,
            roster_version: 0,
        };
        let pending_ref = AuthorRef {
            account,
            device: pending_dev.id,
            roster_version: 1,
        };

        // Template archive entry sealed under H_acct; the attacker re-signs its exact
        // (ArchiveAad, ct_hash) transcript with the forged signer key.
        let template_archive = a
            .account
            .seal_archive(&a.p, &h1, b"forged group info")
            .unwrap();
        #[derive(TlsSerialize, TlsSize)]
        struct ArchiveAad {
            version: u16,
            account_id: AccountId,
            account_epoch: u64,
            space_id: SpaceId,
            space_epoch: u64,
        }
        let archive_aad = ArchiveAad {
            version: PROTOCOL_VERSION,
            account_id: account,
            account_epoch: h_acct.epoch,
            space_id: space,
            space_epoch: h1.epoch,
        }
        .tls_serialize_detached()
        .unwrap();
        let archive_ct_hash = ciphertext_hash(
            &template_archive.nonce,
            &template_archive.ct,
            p_rec.crypto(),
        )
        .unwrap();

        let a_before = state(&mut a);
        let b_before = state(&mut b);
        let membership = a.space_membership(space);
        let counting_p = Provider::new().unwrap();
        let counting = CountingCrypto::new(counting_p.crypto());
        let check_now = sample(T + 10 + RECOVERY_DELAY_SECS - 1);

        // Even if the attacker also obtains H(space, 1), H(space, 0), and H_acct, every
        // forged object across all four SignedKind categories MUST fail before HKDF/AEAD.
        #[allow(clippy::too_many_arguments)]
        fn check_forged_all_kinds<S: openmls_traits::signatures::Signer>(
            s: &mut MaliciousServer,
            a: &mut TestClient,
            b: &mut TestClient,
            pending_view: &mut RosterView,
            space: SpaceId,
            membership: &[SpaceMembershipInterval],
            h0: &gotthard_core::history::HistoryKey,
            h1: &gotthard_core::history::HistoryKey,
            h_acct_epoch: u64,
            template_archive: &gotthard_core::history::ArchiveEntry,
            archive_aad: &[u8],
            archive_ct_hash: [u8; 32],
            p_rec: &Provider,
            counting: &CountingCrypto<'_, impl OpenMlsCrypto>,
            check_now: TimeSample,
            signer: &S,
            author_ref: AuthorRef,
            via_server_item_read: bool,
            expected_err: CoreError,
        ) {
            let account = a.device.account;
            let mut sink = VecSink::default();
            let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
            let mut space_dir = SpaceAuthorDirectory {
                rosters: pending_view,
                membership,
            }
            .for_content(authority);

            // 1) Forged single-shot item
            let forged_item_id = ItemId::random(p_rec.rand()).unwrap();
            let (forged_item, _) = seal_item_with_hash(
                h1,
                forged_item_id,
                1,
                ContentType::Mail,
                b"forged by code holder",
                signer,
                author_ref,
                p_rec,
            )
            .unwrap();
            let forged_item_ref = forged_item.trusted_ref();
            counting.reset();
            assert_eq!(
                open_item_with_ref(
                    &forged_item,
                    &forged_item_ref,
                    b.spaces[&space].history(),
                    &mut space_dir,
                    check_now,
                    counting,
                    &mut sink,
                ),
                Err(expected_err.clone())
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            if via_server_item_read {
                s.put_blob(
                    item_blob_key(space, forged_item_id),
                    forged_item.tls_serialize_detached().unwrap(),
                );
                assert_eq!(
                    b.read_item_with_ref(s, &forged_item_ref),
                    Err(expected_err.clone())
                );
            }

            // 2) Forged chunked object (streaming open_object + random-access open_chunk)
            let chunk_payload = vec![0x5Au8; CHUNK_BYTES + 17];
            let mut chunk_stream = Vec::new();
            let forged_chunk_id = ItemId::random(p_rec.rand()).unwrap();
            let forged_chunks = seal_object(
                h1,
                forged_chunk_id,
                1,
                ContentType::File,
                chunk_payload.len() as u64,
                chunk_payload.as_slice(),
                &mut chunk_stream,
                signer,
                author_ref,
                p_rec,
            )
            .unwrap();
            let chunk_ref = forged_chunks
                .commitment
                .descriptor
                .trusted_ref(ContentType::File);
            let mut out = Vec::new();
            counting.reset();
            assert_eq!(
                open_object(
                    &chunk_ref,
                    chunk_stream.as_slice(),
                    &mut out,
                    &forged_chunks.leaves,
                    &forged_chunks.author,
                    &mut space_dir,
                    check_now,
                    &mut sink,
                    b.spaces[&space].history(),
                    counting,
                ),
                Err(expected_err.clone())
            );
            assert!(out.is_empty());
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            let (desc, rec0, _) = two_chunk_slices(&chunk_stream);
            let path0 = forged_chunks.leaves.proof(0, p_rec.crypto()).unwrap();
            counting.reset();
            assert_eq!(
                open_chunk(
                    &desc,
                    &chunk_ref,
                    0,
                    rec0,
                    &path0,
                    &forged_chunks.author,
                    &mut space_dir,
                    check_now,
                    &mut sink,
                    b.spaces[&space].history(),
                    counting,
                ),
                Err(expected_err.clone())
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            // 3) Forged history wrap (0 -> 1)
            let (forged_wrap, _) = wrap_with_hash(h0, h1, p_rec, signer, author_ref).unwrap();
            let b_space = b.spaces.get(&space).unwrap();
            assert!(b_space.history().get(space, 0).is_none());
            counting.reset();
            assert_eq!(
                unwrap_chain(
                    h1,
                    std::slice::from_ref(&forged_wrap),
                    0,
                    counting,
                    &mut WrapVerification {
                        authors: SpaceAuthorDirectory {
                            rosters: pending_view,
                            membership,
                        }
                        .for_content(b.account.content_read_authority(b.spaces.values()).unwrap()),
                        now: check_now,
                        sink: &mut sink,
                    },
                )
                .err(),
                Some(expected_err.clone())
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
            assert!(b_space.history().get(space, 0).is_none());

            // 4) Forged archive entry
            let mut forged_archive = template_archive.clone();
            forged_archive.author = sign_object(
                SignedKind::ArchiveEntry,
                archive_aad,
                archive_ct_hash,
                signer,
                author_ref,
                p_rec.crypto(),
            )
            .unwrap()
            .0;
            counting.reset();
            assert_eq!(
                a.account
                    .open_archive(
                        &forged_archive,
                        account,
                        h_acct_epoch,
                        space,
                        h1.epoch,
                        check_now,
                        counting,
                        &mut sink,
                    )
                    .err(),
                Some(expected_err)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }

        check_forged_all_kinds(
            &mut s,
            &mut a,
            &mut b,
            &mut pending_view,
            space,
            &membership,
            &h0,
            &h1,
            h_acct.epoch,
            &template_archive,
            &archive_aad,
            archive_ct_hash,
            &p_rec,
            &counting,
            check_now,
            &rec_signer,
            listed_ref,
            true,
            CoreError::AuthorSignatureInvalid,
        );
        check_forged_all_kinds(
            &mut s,
            &mut a,
            &mut b,
            &mut pending_view,
            space,
            &membership,
            &h0,
            &h1,
            h_acct.epoch,
            &template_archive,
            &archive_aad,
            archive_ct_hash,
            &p_rec,
            &counting,
            check_now,
            &rec_signer,
            unknown_ref,
            true,
            CoreError::AuthorUnknown,
        );
        s.publish_roster(account, pending_proposal.tls_serialize_detached().unwrap())
            .unwrap();
        check_forged_all_kinds(
            &mut s,
            &mut a,
            &mut b,
            &mut pending_view,
            space,
            &membership,
            &h0,
            &h1,
            h_acct.epoch,
            &template_archive,
            &archive_aad,
            archive_ct_hash,
            &p_rec,
            &counting,
            check_now,
            pending_dev.signer(),
            pending_ref,
            false,
            CoreError::AuthorUnknown,
        );

        assert!(state(&mut a) == a_before);
        assert!(state(&mut b) == b_before);
    }

    #[test]
    fn g_removed_device_backdating_outside_manifest_is_rejected_e2e() {
        let mut s = MaliciousServer::default();
        let (mut a1, _code) = TestClient::first_device(&mut s, sample(T));
        let mut a2 = a1.add_own_device(&mut s, sample(T + 10));
        let mut b = client(&mut s);
        let account = a1.device.account;

        let space = a1.create_space(&mut s, SpaceRule::default());
        let mut own_view = a1.account.roster().clone();
        a1.sync_person(&mut s, space, account, &mut own_view, sample(T + 12))
            .unwrap();
        a2.sync(&mut s, sample(T + 15)).unwrap();
        let h0 = a1.spaces[&space].current_history_key().unwrap().clone();
        a1.add_person(&mut s, space, b.device.account).unwrap();
        a2.sync(&mut s, sample(T + 20)).unwrap();
        b.sync(&mut s, sample(T + 20)).unwrap();
        let h1 = a1.spaces[&space].current_history_key().unwrap().clone();
        let a1_author = a1.account.author_ref();
        let membership = a1.space_membership(space);

        // Before removal, a1 authors one legitimate object of each of the 4 signed kinds.
        let item_id = ItemId::random(a1.p.rand()).unwrap();
        let (legit_item, legit_item_hash) = seal_item_with_hash(
            &h1,
            item_id,
            1,
            ContentType::Mail,
            b"pre-removal item",
            a1.device.signer(),
            a1_author,
            &a1.p,
        )
        .unwrap();
        s.put_blob(
            item_blob_key(space, item_id),
            legit_item.tls_serialize_detached().unwrap(),
        );

        let chunk_pt = vec![0x33u8; CHUNK_BYTES + 29];
        let chunk_id = ItemId::random(a1.p.rand()).unwrap();
        let mut legit_chunk_stream = Vec::new();
        let legit_chunks = seal_object(
            &h1,
            chunk_id,
            1,
            ContentType::File,
            chunk_pt.len() as u64,
            chunk_pt.as_slice(),
            &mut legit_chunk_stream,
            a1.device.signer(),
            a1_author,
            &a1.p,
        )
        .unwrap();
        s.put_blob(
            chunked_blob_key(space, chunk_id),
            legit_chunk_stream.clone(),
        );

        let (legit_wrap, legit_wrap_hash) =
            wrap_with_hash(&h0, &h1, &a1.p, a1.device.signer(), a1_author).unwrap();
        let legit_wrap_bytes = legit_wrap.tls_serialize_detached().unwrap();
        s.put_blob(
            wrap_blob_key(space, h1.epoch, &legit_wrap_bytes, a1.p.crypto()).unwrap(),
            legit_wrap_bytes,
        );

        let (legit_archive, legit_archive_hash) = a1
            .account
            .seal_archive_with_hash(&a1.p, &h1, b"pre-removal archive gi")
            .unwrap();
        let h_acct_for_archive = a1.account.current_history_key().unwrap().clone();
        a2.account.history_mut().insert(h_acct_for_archive.clone());

        let (opened, info) = a2
            .account
            .open_archive(
                &legit_archive,
                account,
                h_acct_for_archive.epoch,
                space,
                h1.epoch,
                sample(T + 20),
                a2.p.crypto(),
                &mut VecSink::default(),
            )
            .unwrap();
        assert_eq!(opened.as_bytes(), h1.as_bytes());
        assert_eq!(info, b"pre-removal archive gi");

        // a2 builds the frontier commitment + manifest pages for a1's 4 genuine objects and
        // publishes a device-signed removal roster dropping a1.
        let covered_hashes = [
            legit_item_hash,
            legit_chunks.object_hash,
            legit_wrap_hash,
            legit_archive_hash,
        ];
        let manifest = build(&covered_hashes, a2.p.crypto()).unwrap();
        let pages: Vec<_> = manifest.pages(account, a1.device.id).collect();
        verify_pages(
            account,
            a1.device.id,
            manifest.root(),
            manifest.count(),
            &pages,
            b.p.crypto(),
        )
        .unwrap();
        // A tampered manifest page served by the malicious server is rejected (m1: exact error).
        let mut bad_pages = pages.clone();
        bad_pages[0].hashes[0][0] ^= 0x01;
        assert_eq!(
            verify_pages(
                account,
                a1.device.id,
                manifest.root(),
                manifest.count(),
                &bad_pages,
                b.p.crypto(),
            ),
            Err(CoreError::AuthorNotCovered)
        );

        let mut acc = FrontierAccumulator::default();
        for h in covered_hashes {
            acc.append(h, a2.p.crypto()).unwrap();
        }
        let proofs: RemovalProofs = covered_hashes
            .iter()
            .enumerate()
            .map(|(i, h)| (*h, prove(&manifest, i as u64, a2.p.crypto()).unwrap()))
            .collect();

        let parent = a2.account.roster().history().last().unwrap().clone();
        let mut next = parent.roster.clone();
        next.prev = parent.hash(a2.p.crypto()).unwrap();
        next.version += 1;
        let removed_entry = next
            .devices
            .iter()
            .find(|e| e.device == a1.device.id)
            .unwrap()
            .clone();
        next.removals = vec![RemovalSeal::from_index(&removed_entry, &acc, a2.p.crypto()).unwrap()];
        next.devices.retain(|e| e.device != a1.device.id);
        let removal_roster = next.sign(a2.device.signer(), SignerKind::Device).unwrap();
        s.publish_roster(account, removal_roster.tls_serialize_detached().unwrap())
            .unwrap();
        a2.account
            .roster()
            .apply(removal_roster.clone(), sample(T + 30), a2.p.crypto())
            .unwrap();
        let mut b_roster_of_a = load_roster_view(&mut s, account, sample(T + 30), b.p.crypto());
        let after_removal = sample(T + 30 + RECOVERY_DELAY_SECS);
        assert!(a2
            .account
            .roster()
            .effective(after_removal)
            .devices
            .iter()
            .all(|d| d.device != a1.device.id));
        assert!(b_roster_of_a
            .effective(after_removal)
            .devices
            .iter()
            .all(|d| d.device != a1.device.id));

        // 1) The ordinary revocation seal covers each of the four objects.
        {
            let mut sink = VecSink::default();
            let mut b_with_proofs = b_roster_of_a.with_proofs(&proofs);
            let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
            let mut b_dir = SpaceAuthorDirectory {
                rosters: &mut b_with_proofs,
                membership: &membership,
            }
            .for_content(authority);
            let pt = open_item_with_ref(
                &legit_item,
                &legit_item.trusted_ref(),
                b.spaces[&space].history(),
                &mut b_dir,
                after_removal,
                b.p.crypto(),
                &mut sink,
            )
            .unwrap();
            assert_eq!(pt.as_slice(), b"pre-removal item");

            let mut out = Vec::new();
            let chunk_ref = legit_chunks
                .commitment
                .descriptor
                .trusted_ref(ContentType::File);
            open_object(
                &chunk_ref,
                legit_chunk_stream.as_slice(),
                &mut out,
                &legit_chunks.leaves,
                &legit_chunks.author,
                &mut b_dir,
                after_removal,
                &mut sink,
                b.spaces[&space].history(),
                b.p.crypto(),
            )
            .unwrap();
            assert_eq!(out, chunk_pt);

            let (desc, rec0, _) = two_chunk_slices(&legit_chunk_stream);
            let path0 = legit_chunks.leaves.proof(0, b.p.crypto()).unwrap();
            let c0 = open_chunk(
                &desc,
                &chunk_ref,
                0,
                rec0,
                &path0,
                &legit_chunks.author,
                &mut b_dir,
                after_removal,
                &mut sink,
                b.spaces[&space].history(),
                b.p.crypto(),
            )
            .unwrap();
            assert_eq!(c0.as_slice(), &chunk_pt[..CHUNK_BYTES]);

            let unwrapped = unwrap_chain(
                &h1,
                std::slice::from_ref(&legit_wrap),
                h0.epoch,
                b.p.crypto(),
                &mut WrapVerification {
                    authors: b_dir,
                    now: after_removal,
                    sink: &mut sink,
                },
            )
            .unwrap();
            assert_eq!(unwrapped.last().unwrap().as_bytes(), h0.as_bytes());

            let (opened_hk, opened_gi) = a2
                .account
                .open_archive_with_proofs(
                    &legit_archive,
                    account,
                    h_acct_for_archive.epoch,
                    space,
                    h1.epoch,
                    &proofs,
                    after_removal,
                    a2.p.crypto(),
                    &mut sink,
                )
                .unwrap();
            assert_eq!(opened_hk.as_bytes(), h1.as_bytes());
            assert_eq!(opened_gi, b"pre-removal archive gi");
        }

        // 2) Removed a1 colludes with MaliciousServer to backdate 4 NEW objects outside its
        // manifest at the old epoch and roster_version.
        let back_item_id = ItemId::random(a1.p.rand()).unwrap();
        let (back_item, back_item_hash) = seal_item_with_hash(
            &h1,
            back_item_id,
            1,
            ContentType::Mail,
            b"backdated item after removal",
            a1.device.signer(),
            a1_author,
            &a1.p,
        )
        .unwrap();
        let mut back_chunk_stream = Vec::new();
        let back_chunk_id = ItemId::random(a1.p.rand()).unwrap();
        let back_chunks = seal_object(
            &h1,
            back_chunk_id,
            1,
            ContentType::File,
            chunk_pt.len() as u64,
            chunk_pt.as_slice(),
            &mut back_chunk_stream,
            a1.device.signer(),
            a1_author,
            &a1.p,
        )
        .unwrap();
        let (back_wrap, back_wrap_hash) =
            wrap_with_hash(&h0, &h1, &a1.p, a1.device.signer(), a1_author).unwrap();
        let (back_archive, back_archive_hash) = a1
            .account
            .seal_archive_with_hash(&a1.p, &h1, b"backdated archive gi")
            .unwrap();

        let recycled_proofs: RemovalProofs = [
            (back_item_hash, proofs[&legit_item_hash].clone()),
            (
                back_chunks.object_hash,
                proofs[&legit_chunks.object_hash].clone(),
            ),
            (back_wrap_hash, proofs[&legit_wrap_hash].clone()),
            (back_archive_hash, proofs[&legit_archive_hash].clone()),
        ]
        .into_iter()
        .collect();

        let b_before = state(&mut b);
        let a2_before = state(&mut a2);
        let counting_p = Provider::new().unwrap();
        let counting = CountingCrypto::new(counting_p.crypto());

        for supplied_proofs in [&RemovalProofs::new(), &recycled_proofs] {
            let mut sink = VecSink::default();
            let mut b_with_proofs = b_roster_of_a.with_proofs(supplied_proofs);
            let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
            let mut b_dir = SpaceAuthorDirectory {
                rosters: &mut b_with_proofs,
                membership: &membership,
            }
            .for_content(authority);

            counting.reset();
            assert_eq!(
                open_item_with_ref(
                    &back_item,
                    &back_item.trusted_ref(),
                    b.spaces[&space].history(),
                    &mut b_dir,
                    after_removal,
                    &counting,
                    &mut sink,
                ),
                Err(CoreError::AuthorNotCovered)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            let mut out = Vec::new();
            let back_chunk_ref = back_chunks
                .commitment
                .descriptor
                .trusted_ref(ContentType::File);
            counting.reset();
            assert_eq!(
                open_object(
                    &back_chunk_ref,
                    back_chunk_stream.as_slice(),
                    &mut out,
                    &back_chunks.leaves,
                    &back_chunks.author,
                    &mut b_dir,
                    after_removal,
                    &mut sink,
                    b.spaces[&space].history(),
                    &counting,
                ),
                Err(CoreError::AuthorNotCovered)
            );
            assert!(out.is_empty());
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            let (back_desc, back_rec0, _) = two_chunk_slices(&back_chunk_stream);
            let back_path0 = back_chunks.leaves.proof(0, a1.p.crypto()).unwrap();
            counting.reset();
            assert_eq!(
                open_chunk(
                    &back_desc,
                    &back_chunk_ref,
                    0,
                    back_rec0,
                    &back_path0,
                    &back_chunks.author,
                    &mut b_dir,
                    after_removal,
                    &mut sink,
                    b.spaces[&space].history(),
                    &counting,
                ),
                Err(CoreError::AuthorNotCovered)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            counting.reset();
            assert_eq!(
                unwrap_chain(
                    &h1,
                    std::slice::from_ref(&back_wrap),
                    h0.epoch,
                    &counting,
                    &mut WrapVerification {
                        authors: b_dir,
                        now: after_removal,
                        sink: &mut sink,
                    },
                )
                .err(),
                Some(CoreError::AuthorNotCovered)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);

            counting.reset();
            assert_eq!(
                a2.account
                    .open_archive_with_proofs(
                        &back_archive,
                        account,
                        h_acct_for_archive.epoch,
                        space,
                        h1.epoch,
                        supplied_proofs,
                        after_removal,
                        &counting,
                        &mut sink,
                    )
                    .err(),
                Some(CoreError::AuthorNotCovered)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }

        assert!(state(&mut b) == b_before);
        assert!(state(&mut a2) == a2_before);
    }

    #[test]
    fn g_recovery_dropped_unsealed_author_held_until_late_removal_seal() {
        let mut s = MaliciousServer::default();
        let (mut a1, code) = TestClient::first_device(&mut s, sample(T));
        let account = a1.device.account;
        let a1_author = a1.account.author_ref();

        let space = a1.create_space(&mut s, SpaceRule::default());
        a1.update_space(&mut s, space).unwrap();
        let h1 = a1.spaces[&space].current_history_key().unwrap().clone();
        let membership = a1.space_membership(space);
        let h_acct = a1.account.current_history_key().unwrap().clone();

        let pre_item = a1
            .account
            .seal_item(
                &h1,
                ItemId::random(a1.p.rand()).unwrap(),
                1,
                ContentType::Mail,
                b"written before loss",
                &a1.p,
            )
            .unwrap();
        let pre_item_aad = pre_item.header.tls_serialize_detached().unwrap();
        let pre_item_ct_hash =
            ciphertext_hash(&pre_item.nonce, &pre_item.ct, a1.p.crypto()).unwrap();

        let (pre_archive, pre_archive_hash) = a1
            .account
            .seal_archive_with_hash(&a1.p, &h1, b"pre-loss archive")
            .unwrap();

        let pre_item_hash = gotthard_core::authorship::object_hash(
            SignedKind::Item,
            &pre_item_aad,
            pre_item_ct_hash,
            a1_author,
            a1.p.crypto(),
        )
        .unwrap();
        a1.checkpoint_history(&mut s, sample(T + 1)).unwrap();
        let manifest = a1
            .account
            .removal_manifest(account, a1.device.id, a1.p.crypto())
            .unwrap();
        let mut proofs = RemovalProofs::new();
        for page in manifest.pages(account, a1.device.id) {
            for (offset, hash) in page.hashes.iter().enumerate() {
                proofs.insert(
                    *hash,
                    prove(&manifest, page.first_index + offset as u64, a1.p.crypto()).unwrap(),
                );
            }
        }
        assert!(proofs.contains_key(&pre_item_hash));
        assert!(proofs.contains_key(&pre_archive_hash));

        // Device a1 is lost (kept in scope only to simulate stolen-device post-loss backdating).
        let t_rec_start = T + 1_000;
        let t_rec_done = t_rec_start + RECOVERY_DELAY_SECS;
        let (mut recovered, _new_code) = TestClient::recover(
            &mut s,
            &code,
            account,
            sample(t_rec_start),
            sample(t_rec_done),
        )
        .unwrap();
        let mut chain = HistoryChain::new();
        chain.insert(h1.clone());

        // Under O1, recovery dropped a1 with no removal seal: default verify fails closed with
        // AuthorRemovedUnsealed, while verify_object_or_hold returns Held.
        let counting_p = Provider::new().unwrap();
        let counting = CountingCrypto::new(counting_p.crypto());
        let mut sink = VecSink::default();
        {
            let authority = recovered
                .account
                .content_read_authority(recovered.spaces.values())
                .unwrap();
            let mut dir = SpaceAuthorDirectory {
                rosters: recovered.account.roster(),
                membership: &membership,
            }
            .for_content(authority);
            assert_eq!(
                open_item_with_ref(
                    &pre_item,
                    &pre_item.trusted_ref(),
                    &chain,
                    &mut dir,
                    sample(t_rec_done),
                    &counting,
                    &mut sink,
                ),
                Err(CoreError::AuthorRemovedUnsealed)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }
        assert_eq!(
            recovered
                .account
                .open_archive(
                    &pre_archive,
                    account,
                    h_acct.epoch,
                    space,
                    h1.epoch,
                    sample(t_rec_done),
                    &counting,
                    &mut sink,
                )
                .err(),
            Some(CoreError::AuthorRemovedUnsealed)
        );
        assert!(matches!(
            verify_object_or_hold(
                SignedKind::Item,
                &pre_item_aad,
                pre_item_ct_hash,
                &pre_item.author,
                recovered.account.roster(),
                sample(t_rec_done),
                recovered.p.crypto(),
                &mut sink,
            ),
            Ok(AuthorVerification::Held(v)) if v.object_hash == pre_item_hash
        ));

        // The recovery path has already rebuilt and signed the pre-loss checkpoint.
        let (proposal, matures_at) = recovered.account.roster().pending().unwrap();
        assert_eq!(proposal.signer_kind, SignerKind::Device);
        let seal = proposal
            .roster
            .removals
            .iter()
            .find(|r| r.device == a1.device.id)
            .unwrap();
        assert_eq!(seal.authored_root, Some(manifest.root()));
        assert_eq!(seal.authored_count, manifest.count());
        assert_eq!(matures_at, t_rec_done + RECOVERY_DELAY_SECS);
        let t_before_seal = sample(matures_at - 1);
        {
            let authority = recovered
                .account
                .content_read_authority(recovered.spaces.values())
                .unwrap();
            let mut roster = recovered.account.roster().with_proofs(&proofs);
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut roster,
                membership: &membership,
            }
            .for_content(authority);
            assert_eq!(
                open_item_with_ref(
                    &pre_item,
                    &pre_item.trusted_ref(),
                    &chain,
                    &mut dir,
                    t_before_seal,
                    recovered.p.crypto(),
                    &mut sink,
                ),
                Err(CoreError::AuthorRemovedUnsealed)
            );
        }

        // Once the late removal seal matures, covered pre-loss objects open with proofs, while
        // a post-loss backdated item from stolen a1 is rejected with AuthorNotCovered.
        let t_after_seal = sample(matures_at);
        recovered.sync(&mut s, t_after_seal).unwrap();
        let (post_loss_forged, _) = seal_item_with_hash(
            &h1,
            ItemId::random(a1.p.rand()).unwrap(),
            1,
            ContentType::Mail,
            b"backdated after loss",
            a1.device.signer(),
            a1_author,
            &a1.p,
        )
        .unwrap();
        {
            let authority = recovered
                .account
                .content_read_authority(recovered.spaces.values())
                .unwrap();
            let mut roster = recovered.account.roster().with_proofs(&proofs);
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut roster,
                membership: &membership,
            }
            .for_content(authority);
            let pt = open_item_with_ref(
                &pre_item,
                &pre_item.trusted_ref(),
                &chain,
                &mut dir,
                t_after_seal,
                recovered.p.crypto(),
                &mut sink,
            )
            .unwrap();
            assert_eq!(pt.as_slice(), b"written before loss");

            counting.reset();
            assert_eq!(
                open_item_with_ref(
                    &post_loss_forged,
                    &post_loss_forged.trusted_ref(),
                    &chain,
                    &mut dir,
                    t_after_seal,
                    &counting,
                    &mut sink,
                ),
                Err(CoreError::AuthorNotCovered)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }

        let (opened_hk, opened_gi) = recovered
            .account
            .open_archive_with_proofs(
                &pre_archive,
                account,
                h_acct.epoch,
                space,
                h1.epoch,
                &proofs,
                t_after_seal,
                recovered.p.crypto(),
                &mut sink,
            )
            .unwrap();
        assert_eq!(opened_hk.as_bytes(), h1.as_bytes());
        assert_eq!(opened_gi, b"pre-loss archive");
    }

    #[test]
    fn g_early_escrow_release_client_waits_for_both_local_clocks() {
        let mut s = MaliciousServer::default();
        let (mut a, code) = TestClient::first_device(&mut s, sample(T));
        let account = a.device.account;
        let orig_h_acct = a.account.current_history_key().unwrap().clone();
        let space = a.create_space(&mut s, SpaceRule::default());
        let _ = a.post_item(&mut s, space, b"escrowed secret");
        drop(a);

        // Malicious server releases the escrow share immediately AND lies about its server clock.
        s.attack(Attack::EarlyEscrowRelease { account });
        let t_start = T + 5_000;
        s.set_server_time(ServerTime(t_start + RECOVERY_DELAY_SECS + 10_000));

        // 1) End-to-end TestClient::recover refuses to complete 1 s early.
        assert_eq!(
            TestClient::recover(
                &mut s,
                &code,
                account,
                sample(t_start),
                sample(t_start + RECOVERY_DELAY_SECS - 1),
            )
            .err(),
            Some(CoreError::RecoveryNotYetEffective {
                at: t_start + RECOVERY_DELAY_SECS
            })
        );

        // 2) Direct client gate check across all non-matured two-clock combinations.
        let p = Provider::new().unwrap();
        let rec_dev = Device::generate(&p, account).unwrap();
        let initial_chain: Vec<SignedRoster> = s
            .rosters(account)
            .iter()
            .filter_map(|r| decode_exact::<SignedRoster>(r).ok())
            .filter(|r| r.signer_kind != SignerKind::Recovery)
            .collect();
        let (proposal, _) =
            start_recovery(&p, &code, &initial_chain, &rec_dev, sample(t_start)).unwrap();
        let imm_seal: RecoverySeal =
            decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
        let hist_seal: RecoverySeal = decode_exact(
            &s.get_blob(&recovery_history_seal_blob_key(account))
                .unwrap(),
        )
        .unwrap();
        let imm = open_immediate_seal(&code, &imm_seal, account, p.crypto()).unwrap();
        let request = EscrowRequest::for_recovery(account, &imm, &proposal, p.crypto()).unwrap();
        s.publish_roster(account, proposal.tls_serialize_detached().unwrap())
            .unwrap();

        let mut view = observe_recovery(
            &initial_chain,
            proposal,
            sample(t_start),
            p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();

        // Malicious server hands over the genuine share immediately at t_start.
        let raw_share = s
            .escrow_release(account, request.account_epoch, request.roster_hash)
            .expect("malicious server releases share early");
        let share: [u8; ESCROW_SHARE_LEN] = raw_share.as_slice().try_into().unwrap();

        let boot = sample(t_start).boot_id;
        let due = t_start + RECOVERY_DELAY_SECS;
        let non_matured = [
            TimeSample {
                wall_secs: due - 1,
                mono_secs: due - 1,
                boot_id: boot,
            },
            TimeSample {
                wall_secs: due,
                mono_secs: due - 1,
                boot_id: boot,
            },
            TimeSample {
                wall_secs: due - 1,
                mono_secs: due,
                boot_id: boot,
            },
        ];

        for early in non_matured {
            let mut local_view = view.clone();
            let mut events = VecSink::default();
            assert_eq!(
                open_released_history_seal(
                    &code,
                    &share,
                    &hist_seal,
                    &imm,
                    &request,
                    &mut local_view,
                    early,
                    p.crypto(),
                    &mut events,
                )
                .err(),
                Some(CoreError::RecoveryNotYetEffective { at: due })
            );
            assert!(!events
                .0
                .iter()
                .any(|e| matches!(e, SecurityEvent::EscrowReleased { .. })));
        }

        // Once BOTH local clocks reach t_start + RECOVERY_DELAY_SECS, the gate opens.
        let mut events = VecSink::default();
        let (opened_h_acct, _) = open_released_history_seal(
            &code,
            &share,
            &hist_seal,
            &imm,
            &request,
            &mut view,
            sample(due),
            p.crypto(),
            &mut events,
        )
        .unwrap();
        assert_eq!(opened_h_acct.as_bytes(), orig_h_acct.as_bytes());
        assert!(events.0.iter().any(
            |e| matches!(e, SecurityEvent::EscrowReleased { account: a, .. } if *a == account)
        ));
    }

    #[test]
    fn g_withheld_veto_escrow_release_documents_r1_collusion_limit() {
        let mut s = MaliciousServer::default();
        let (mut a, code) = TestClient::first_device(&mut s, sample(T));
        let mut b = client(&mut s);
        let account = a.device.account;
        let orig_h_acct = a.account.current_history_key().unwrap().clone();
        let space = a.create_space(&mut s, SpaceRule::default());
        a.add_person(&mut s, space, b.device.account).unwrap();
        b.sync(&mut s, sample(T)).unwrap();
        let h1 = a.spaces[&space].current_history_key().unwrap().clone();

        // Attacker with recovery code starts recovery at T + 100.
        let t_start = T + 100;
        let p_att = Provider::new().unwrap();
        let rec_dev = Device::generate(&p_att, account).unwrap();
        let initial_chain: Vec<SignedRoster> = a.account.roster().history().cloned().collect();
        let (proposal, _) =
            start_recovery(&p_att, &code, &initial_chain, &rec_dev, sample(t_start)).unwrap();
        let imm_seal: RecoverySeal =
            decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
        let hist_seal: RecoverySeal = decode_exact(
            &s.get_blob(&recovery_history_seal_blob_key(account))
                .unwrap(),
        )
        .unwrap();
        let imm = open_immediate_seal(&code, &imm_seal, account, p_att.crypto()).unwrap();
        let request =
            EscrowRequest::for_recovery(account, &imm, &proposal, p_att.crypto()).unwrap();
        s.set_server_time(ServerTime(t_start));
        s.publish_roster(account, proposal.tls_serialize_detached().unwrap())
            .unwrap();

        // Surviving device a sees the proposal and publishes a PendingVeto; peer b observes it.
        a.account
            .roster()
            .apply(proposal.clone(), sample(t_start + 5), a.p.crypto())
            .unwrap();
        a.deny_pending(
            &mut s,
            request.roster_hash,
            sample(t_start + 10),
            &mut VecSink::default(),
        )
        .unwrap();
        let mut b_view_of_a = RosterView::genesis(initial_chain[0].clone(), b.p.crypto()).unwrap();
        b_view_of_a
            .apply(proposal.clone(), sample(t_start + 5), b.p.crypto())
            .unwrap();
        let veto_keys = s.list_blobs_for(b"pending-veto/", b.device.id);
        assert_eq!(veto_keys.len(), 1);
        let veto_msg = decode_exact(&s.get_blob_for(&veto_keys[0], b.device.id).unwrap()).unwrap();
        b_view_of_a
            .apply_pending_veto(
                &veto_msg,
                sample(t_start + 15),
                b.p.crypto(),
                &mut VecSink::default(),
            )
            .unwrap();
        assert!(b_view_of_a.pending().is_none());

        // Honest baseline: veto blocks escrow release even after 72 h.
        let t_after = t_start + RECOVERY_DELAY_SECS;
        s.set_server_time(ServerTime(t_after));
        assert_eq!(
            s.escrow_release(account, request.account_epoch, request.roster_hash),
            None
        );

        // Colluding server withholds the veto from its own escrow check and from rec_dev.
        s.attack(Attack::WithholdVetoFromEscrow { account });
        s.attack(Attack::SuppressRoster {
            account,
            version: proposal.roster.version,
            signer_kind: Some(SignerKind::Device),
            from_device: rec_dev.id,
        });
        assert!(s.list_blobs_for(b"pending-veto/", rec_dev.id).is_empty());

        // Documented R1 operator-collusion limit (spec/00 §2, spec/02): the colluding server
        // releases the share anyway and the code holder opens pre-loss H_acct.
        let leaked_raw = s
            .escrow_release(account, request.account_epoch, request.roster_hash)
            .expect("colluding server releases share despite veto");
        let leaked_share: [u8; ESCROW_SHARE_LEN] = leaked_raw.as_slice().try_into().unwrap();
        let (leaked_h_acct, _) = open_history_seal(
            &code,
            &leaked_share,
            &hist_seal,
            &imm,
            account,
            p_att.crypto(),
        )
        .unwrap();
        assert_eq!(leaked_h_acct.as_bytes(), orig_h_acct.as_bytes());

        // What STILL holds despite operator collusion:
        // 1) Peer b (who observed the veto) still refuses to admit rec_dev into the space.
        let b_before = state(&mut b);
        post_unlisted(&mut s, &a, space, &rec_dev);
        let mut dir_b = BTreeMap::from([(account, b_view_of_a.clone())]);
        let msgs = s.fetch(space.0, b.spaces[&space].epoch());
        assert_eq!(msgs.len(), 1);
        assert_eq!(
            b.spaces.get_mut(&space).unwrap().process(
                &b.p,
                &msgs[0].1,
                &mut dir_b,
                sample(t_after + 100)
            ),
            Err(CoreError::AdmissionDenied(KeyNotInRoster))
        );
        assert!(state(&mut b) == b_before);

        // 2) Peer b still rejects items authored by rec_dev (AuthorUnknown) and items forged
        // with the recovery key claiming a's honest device (AuthorSignatureInvalid).
        let membership = a.space_membership(space);
        let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
        let mut space_dir = SpaceAuthorDirectory {
            rosters: &mut b_view_of_a,
            membership: &membership,
        }
        .for_content(authority);
        let (rec_item, _) = seal_item_with_hash(
            &h1,
            ItemId::random(p_att.rand()).unwrap(),
            1,
            ContentType::Mail,
            b"from vetoed recovery device",
            rec_dev.signer(),
            AuthorRef {
                account,
                device: rec_dev.id,
                roster_version: proposal.roster.version,
            },
            &p_att,
        )
        .unwrap();
        assert_eq!(
            open_item_with_ref(
                &rec_item,
                &rec_item.trusted_ref(),
                b.spaces[&space].history(),
                &mut space_dir,
                sample(t_after + 100),
                b.p.crypto(),
                &mut VecSink::default(),
            ),
            Err(CoreError::AuthorUnknown)
        );
        let rec_pk = initial_chain[0].roster.recovery_signers[0]
            .signature_key
            .clone();
        let rec_signer = code.bind(&rec_pk, p_att.crypto()).unwrap();
        let (impersonated, _) = seal_item_with_hash(
            &h1,
            ItemId::random(p_att.rand()).unwrap(),
            1,
            ContentType::Mail,
            b"impersonating honest device",
            &rec_signer,
            AuthorRef {
                account,
                device: a.device.id,
                roster_version: 0,
            },
            &p_att,
        )
        .unwrap();
        assert_eq!(
            open_item_with_ref(
                &impersonated,
                &impersonated.trusted_ref(),
                b.spaces[&space].history(),
                &mut space_dir,
                sample(t_after + 100),
                b.p.crypto(),
                &mut VecSink::default(),
            ),
            Err(CoreError::AuthorSignatureInvalid)
        );
    }

    #[test]
    fn g_escrow_rotation_rejects_replayed_old_share_and_cross_code() {
        let mut s = MaliciousServer::default();
        let (a, code1) = TestClient::first_device(&mut s, sample(T));
        let account = a.device.account;
        let old_imm_seal: RecoverySeal =
            decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
        let old_hist_seal: RecoverySeal = decode_exact(
            &s.get_blob(&recovery_history_seal_blob_key(account))
                .unwrap(),
        )
        .unwrap();
        let old_imm = open_immediate_seal(&code1, &old_imm_seal, account, a.p.crypto()).unwrap();
        drop(a);

        // Recovery rotates code1 -> code2 and seals a new account epoch; honest server deletes
        // the old epoch's share.
        let t_start = T + 1_000;
        let (recovered, code2) = TestClient::recover(
            &mut s,
            &code1,
            account,
            sample(t_start),
            sample(t_start + RECOVERY_DELAY_SECS),
        )
        .unwrap();
        assert!(s
            .stored_escrow_share(account, old_hist_seal.account_epoch)
            .is_none());

        let new_imm_seal: RecoverySeal =
            decode_exact(&s.get_blob(&recovery_seal_blob_key(account)).unwrap()).unwrap();
        let new_hist_seal: RecoverySeal = decode_exact(
            &s.get_blob(&recovery_history_seal_blob_key(account))
                .unwrap(),
        )
        .unwrap();
        let new_imm =
            open_immediate_seal(&code2, &new_imm_seal, account, recovered.p.crypto()).unwrap();
        let new_share_vec = s
            .stored_escrow_share(account, new_hist_seal.account_epoch)
            .unwrap();
        let new_share: [u8; ESCROW_SHARE_LEN] = new_share_vec.as_slice().try_into().unwrap();
        assert_ne!(new_hist_seal.account_epoch, old_hist_seal.account_epoch);

        // Malicious operator retains the deleted pre-rotation share across escrow_delete_before
        // and replays it through MaliciousServer::escrow_release on a later recovery (m2).
        s.attack(Attack::RetainAndReplayEscrowShare {
            account,
            replay_epoch: old_hist_seal.account_epoch,
        });
        let replayed_raw = s
            .escrow_release(account, new_hist_seal.account_epoch, [0x99; 32])
            .expect("malicious server serves retained pre-rotation share");
        let old_share: [u8; ESCROW_SHARE_LEN] = replayed_raw.as_slice().try_into().unwrap();
        assert_ne!(old_share, new_share);
        s.clear_attacks();

        // Replayed old_share against new_hist_seal -> RecoveryKeyMismatch.
        assert_eq!(
            open_history_seal(
                &code2,
                &old_share,
                &new_hist_seal,
                &new_imm,
                account,
                recovered.p.crypto(),
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
        // Replaying old_hist_seal against rotated code2 -> RecoveryKeyMismatch.
        assert_eq!(
            open_history_seal(
                &code2,
                &old_share,
                &old_hist_seal,
                &old_imm,
                account,
                recovered.p.crypto(),
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
        // Replaying new_share against old_hist_seal with code1 -> RecoveryKeyMismatch.
        assert_eq!(
            open_history_seal(
                &code1,
                &new_share,
                &old_hist_seal,
                &old_imm,
                account,
                recovered.p.crypto(),
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
    }

    #[test]
    fn g_chunked_tampered_leaves_and_relabelled_descriptor_rejected() {
        let (mut s, mut a, mut b, id) = pair();
        let other_space = a.create_space(&mut s, SpaceRule::default());
        let h1 = a.spaces[&id].current_history_key().unwrap().clone();
        let payload = vec![0xA5u8; CHUNK_BYTES + 37];
        let item_id = ItemId::random(a.p.rand()).unwrap();
        let mut stream = Vec::new();
        let sealed: SealedChunks = seal_object(
            &h1,
            item_id,
            1,
            ContentType::File,
            payload.len() as u64,
            payload.as_slice(),
            &mut stream,
            a.device.signer(),
            a.account.author_ref(),
            &a.p,
        )
        .unwrap();
        s.put_blob(chunked_blob_key(id, item_id), stream.clone());

        let expected = sealed.commitment.descriptor.trusted_ref(ContentType::File);
        let membership = a.space_membership(id);
        let mut a_roster = a.account.roster().clone();
        let b_before = state(&mut b);

        // Positive control: honest streaming open_object + random-access open_chunk succeed.
        {
            let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
            let mut dir = SpaceAuthorDirectory {
                rosters: &mut a_roster,
                membership: &membership,
            }
            .for_content(authority);
            let mut out = Vec::new();
            open_object(
                &expected,
                stream.as_slice(),
                &mut out,
                &sealed.leaves,
                &sealed.author,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
                b.spaces[&id].history(),
                b.p.crypto(),
            )
            .unwrap();
            assert_eq!(out, payload);

            let (desc, rec0, rec1) = two_chunk_slices(&stream);
            let p0 = sealed.leaves.proof(0, b.p.crypto()).unwrap();
            let p1 = sealed.leaves.proof(1, b.p.crypto()).unwrap();
            assert_eq!(
                open_chunk(
                    &desc,
                    &expected,
                    0,
                    rec0,
                    &p0,
                    &sealed.author,
                    &mut dir,
                    sample(T),
                    &mut VecSink::default(),
                    b.spaces[&id].history(),
                    b.p.crypto(),
                )
                .unwrap()
                .as_slice(),
                &payload[..CHUNK_BYTES]
            );
            assert_eq!(
                open_chunk(
                    &desc,
                    &expected,
                    1,
                    rec1,
                    &p1,
                    &sealed.author,
                    &mut dir,
                    sample(T),
                    &mut VecSink::default(),
                    b.spaces[&id].history(),
                    b.p.crypto(),
                )
                .unwrap()
                .as_slice(),
                &payload[CHUNK_BYTES..]
            );
        }

        let counting_p = Provider::new().unwrap();
        let counting = CountingCrypto::new(counting_p.crypto());
        let authority = b.account.content_read_authority(b.spaces.values()).unwrap();
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut a_roster,
            membership: &membership,
        }
        .for_content(authority);

        // 1) Tampered leaf in ChunkLeaves fails signature verification before HKDF/AEAD.
        let mut bad_page = sealed.leaves.pages().next().unwrap().to_vec();
        bad_page[0] ^= 0x80;
        let bad_leaves = ChunkLeaves::from_pages(2, [bad_page.as_slice()]).unwrap();
        let mut out = Vec::new();
        counting.reset();
        assert_eq!(
            open_object(
                &expected,
                stream.as_slice(),
                &mut out,
                &bad_leaves,
                &sealed.author,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
                b.spaces[&id].history(),
                &counting,
            ),
            Err(CoreError::AuthorSignatureInvalid)
        );
        assert!(out.is_empty());
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);

        // 2) Swapped chunk ciphertexts in stream fail leaf check before AEAD of the bad chunk.
        let (desc, rec0, rec1) = two_chunk_slices(&stream);
        let mut swapped = desc.tls_serialize_detached().unwrap();
        swapped.extend_from_slice(rec1);
        swapped.extend_from_slice(rec0);
        let mut out = Vec::new();
        counting.reset();
        assert_eq!(
            open_object(
                &expected,
                swapped.as_slice(),
                &mut out,
                &sealed.leaves,
                &sealed.author,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
                b.spaces[&id].history(),
                &counting,
            ),
            Err(CoreError::ItemOpenFailed)
        );
        assert!(out.is_empty());
        assert_eq!(counting.aead_decrypts(), 0);

        // 3) Tampered MerklePath on random-access open_chunk fails AuthorSignatureInvalid before HKDF/AEAD.
        let mut bad_path = sealed.leaves.proof(0, b.p.crypto()).unwrap();
        bad_path.path[0][0] ^= 0x40;
        counting.reset();
        assert_eq!(
            open_chunk(
                &desc,
                &expected,
                0,
                rec0,
                &bad_path,
                &sealed.author,
                &mut dir,
                sample(T),
                &mut VecSink::default(),
                b.spaces[&id].history(),
                &counting,
            ),
            Err(CoreError::AuthorSignatureInvalid)
        );
        assert_eq!(counting.hkdf_expands(), 0);
        assert_eq!(counting.aead_decrypts(), 0);

        // 4) MaliciousServer relabels or rewrites epoch on the chunked/ blob -> rejected before HKDF/AEAD.
        for attack in [
            Attack::RelabelItem {
                item: item_id,
                to_space: other_space,
            },
            Attack::RewriteItemEpoch {
                item: item_id,
                epoch: 99,
            },
        ] {
            s.clear_attacks();
            s.attack(attack);
            let served = s.get_blob(&chunked_blob_key(id, item_id)).unwrap();
            let mut out = Vec::new();
            counting.reset();
            assert_eq!(
                open_object(
                    &expected,
                    served.as_slice(),
                    &mut out,
                    &sealed.leaves,
                    &sealed.author,
                    &mut dir,
                    sample(T),
                    &mut VecSink::default(),
                    b.spaces[&id].history(),
                    &counting,
                ),
                Err(CoreError::ItemOpenFailed)
            );
            assert!(out.is_empty());
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }

        assert!(state(&mut b) == b_before);
    }

    // -----------------------------------------------------------------------
    // GOT-42 T12 (part 2): T10 + S2 + T11 end-to-end & malicious-server sweep
    // -----------------------------------------------------------------------

    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn tenant_seal_blob_key(account: AccountId) -> Vec<u8> {
        format!("tenant-recovery-seal/{}", hex_bytes(&account.0)).into_bytes()
    }

    fn tenant_history_seal_blob_key(account: AccountId) -> Vec<u8> {
        format!("tenant-recovery-history-seal/{}", hex_bytes(&account.0)).into_bytes()
    }

    fn pending_veto_key(account: AccountId, hash: &[u8; 32]) -> Vec<u8> {
        format!("pending-veto/{}/{}", hex_bytes(&account.0), hex_bytes(hash)).into_bytes()
    }

    struct TenantFixture {
        p: Provider,
        account: AccountId,
        a1: Device,
        a2: Device,
        fresh: Device,
        user_code: RecoveryCode,
        user_pk: Vec<u8>,
        tenant_signer: Device,
        tenant_kp: HpkeKeyPair,
        adm1: Device,
        adm1b: Device,
        adm2: Device,
        adm_old: Device,
        outsider: Device,
        set_v1: SignedTenantAdminSet,
        set_v2: SignedTenantAdminSet,
        genesis: SignedRoster,
    }

    impl TenantFixture {
        fn new(access: TenantAccountAccess, history: TenantHistoryRelease) -> Self {
            let p = Provider::new().unwrap();
            let account = AccountId([0x10; 32]);
            let make = |acct| Device::generate(&p, acct).unwrap();
            let (a1, a2, fresh, tenant_signer) =
                (make(account), make(account), make(account), make(account));
            let (user_code, user_pk) = generate_recovery_key(&p).unwrap();
            let user_seal_pk = user_code.seal_keypair(account, p.crypto()).unwrap().public;
            let (tenant_code, _) = generate_recovery_key(&p).unwrap();
            let tenant_kp = tenant_code.seal_keypair(account, p.crypto()).unwrap();

            let adm1_acct = AccountId([0xA1; 32]);
            let adm2_acct = AccountId([0xA2; 32]);
            let old_acct = AccountId([0xA3; 32]);
            let out_acct = AccountId([0xA4; 32]);
            let (adm1, adm1b, adm2, adm_old, outsider) = (
                make(adm1_acct),
                make(adm1_acct),
                make(adm2_acct),
                make(old_acct),
                make(out_acct),
            );
            let to_admin = |d: &Device| TenantAdmin {
                account: d.account,
                device: d.id,
                signature_key: d.public_key().to_vec(),
            };
            let set_v1 = SignedTenantAdminSet::sign(
                TenantAdminSet {
                    version: 1,
                    admins: vec![to_admin(&adm1), to_admin(&adm_old)],
                },
                tenant_signer.signer(),
            )
            .unwrap();
            let set_v2 = SignedTenantAdminSet::sign(
                TenantAdminSet {
                    version: 2,
                    admins: vec![to_admin(&adm1), to_admin(&adm1b), to_admin(&adm2)],
                },
                tenant_signer.signer(),
            )
            .unwrap();

            let entry = |d: &Device| RosterEntry {
                device: d.id,
                signature_key: d.public_key().to_vec(),
                added_at: T,
            };
            let genesis = DeviceRoster {
                version_tag: PROTOCOL_VERSION,
                account,
                version: 0,
                prev: [0; 32],
                devices: vec![entry(&a1), entry(&a2)],
                recovery_signers: vec![
                    RecoverySigner {
                        kind: RecoverySignerKind::UserRecovery,
                        signature_key: user_pk.clone(),
                        threshold: 1,
                        tenant_policy: None,
                    },
                    RecoverySigner {
                        kind: RecoverySignerKind::TenantRecovery,
                        signature_key: tenant_signer.public_key().to_vec(),
                        threshold: 1,
                        tenant_policy: Some(TenantRecoveryPolicy {
                            account_access: access,
                            history,
                            // T11b: the person's devices name the current admin list, set_v2.
                            admin_set_version: 2,
                            admin_set_hash: set_v2.set.hash(p.crypto()).unwrap(),
                        }),
                    },
                ],
                recovery_seal_key: user_seal_pk,
                tenant_seal_key: Some(tenant_kp.public.clone()),
                recovery_mode: Default::default(),
                removals: Vec::new(),
            }
            .sign(a1.signer(), SignerKind::Device)
            .unwrap();

            Self {
                p,
                account,
                a1,
                a2,
                fresh,
                user_code,
                user_pk,
                tenant_signer,
                tenant_kp,
                adm1,
                adm1b,
                adm2,
                adm_old,
                outsider,
                set_v1,
                set_v2,
                genesis,
            }
        }

        fn view(&self) -> RosterView {
            let mut v = RosterView::genesis(self.genesis.clone(), self.p.crypto()).unwrap();
            v.effective(sample(T));
            v
        }

        fn unsealed_removals(parent: &DeviceRoster, next: &DeviceRoster) -> Vec<RemovalSeal> {
            let mut seals: Vec<_> = parent
                .devices
                .iter()
                .filter(|d| !next.devices.iter().any(|n| n.device == d.device))
                .map(RemovalSeal::unsealed)
                .collect();
            seals.sort_by_key(|s| s.device);
            seals
        }

        fn tenant_recovery_roster(&self, at: u64) -> SignedRoster {
            start_tenant_recovery(
                &self.p,
                self.tenant_signer.signer(),
                std::slice::from_ref(&self.genesis),
                &self.fresh,
                sample(at),
            )
            .unwrap()
        }

        fn user_recovery_roster(&self, at: u64) -> SignedRoster {
            let mut n = self.genesis.roster.clone();
            n.version += 1;
            n.prev = self.genesis.hash(self.p.crypto()).unwrap();
            n.devices = vec![RosterEntry {
                device: self.fresh.id,
                signature_key: self.fresh.public_key().to_vec(),
                added_at: at,
            }];
            n.removals = Self::unsealed_removals(&self.genesis.roster, &n);
            let user_signer = self.user_code.bind(&self.user_pk, self.p.crypto()).unwrap();
            n.sign(&user_signer, SignerKind::Recovery).unwrap()
        }

        fn approve(&self, by: &Device, roster_hash: [u8; 32], set_version: u64) -> AdminApproval {
            AdminApproval::sign(
                self.account,
                roster_hash,
                set_version,
                by.account,
                by.id,
                by.signer(),
            )
            .unwrap()
        }
    }

    #[test]
    fn g_t10_tenant_immediate_recovery_and_s2_roster_fork() {
        let f = TenantFixture::new(
            TenantAccountAccess::Immediate,
            TenantHistoryRelease::AfterDelay,
        );
        let crypto = f.p.crypto();
        let chain = vec![f.genesis.clone()];
        let g_hash = f.genesis.hash(crypto).unwrap();

        // 1) Parent-roster tenant key only: user key and outsider key are refused.
        let user_signer = f.user_code.bind(&f.user_pk, crypto).unwrap();
        assert_eq!(
            start_tenant_recovery(&f.p, &user_signer, &chain, &f.fresh, sample(T + 1)),
            Err(CoreError::RosterUnauthorisedSigner)
        );
        assert_eq!(
            start_tenant_recovery(&f.p, f.outsider.signer(), &chain, &f.fresh, sample(T + 1)),
            Err(CoreError::RosterUnauthorisedSigner)
        );
        assert_eq!(
            observe_tenant_recovery(
                &chain,
                f.user_recovery_roster(T + 1),
                sample(T + 1),
                crypto,
                &mut VecSink::default(),
            )
            .err(),
            Some(CoreError::RosterUnauthorisedSigner)
        );
        // A tenant-signed proposal that mutates recovery_signers or seal keys cannot apply at once.
        {
            let mut mutated = f.tenant_recovery_roster(T + 1).roster;
            mutated.recovery_seal_key[0] ^= 0xFF;
            let signed = mutated
                .sign(f.tenant_signer.signer(), SignerKind::Recovery)
                .unwrap();
            let mut view = f.view();
            assert!(matches!(
                view.apply(signed, sample(T + 1), crypto),
                Ok(RosterChange::PendingRecovery { .. })
            ));
            assert!(!view.contains_key(f.fresh.public_key(), sample(T + 2)));
        }

        // 2) Genuine parent-roster tenant-immediate recovery applies immediately via MaliciousServer.
        {
            let mut s = MaliciousServer::default();
            s.set_server_time(ServerTime(T));
            s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
                .unwrap();
            let proposal = f.tenant_recovery_roster(T + 1);
            s.publish_roster(f.account, proposal.tls_serialize_detached().unwrap())
                .unwrap();

            let served: Vec<SignedRoster> = s
                .rosters(f.account)
                .into_iter()
                .map(|r| decode_exact(&r).unwrap())
                .collect();
            let mut sink = VecSink::default();
            let mut view = observe_tenant_recovery(
                &served[..1],
                served[1].clone(),
                sample(T + 1),
                crypto,
                &mut sink,
            )
            .unwrap();
            assert_eq!(view.pending(), None);
            assert!(view.contains_key(f.fresh.public_key(), sample(T + 1)));
            assert!(!view.contains_key(f.a1.public_key(), sample(T + 1)));
            assert!(sink.0.contains(&SecurityEvent::TenantRecoveryApplied {
                account: f.account,
                admin_approvals: 0,
            }));

            // A device-signed cancel at the same version cannot undo an immediate install.
            let mut cancel = f.genesis.roster.clone();
            cancel.version = 1;
            cancel.prev = g_hash;
            cancel.devices.pop();
            let cancel = cancel.sign(f.a1.signer(), SignerKind::Device).unwrap();
            assert_eq!(
                view.apply(cancel, sample(T + 2), crypto),
                Err(CoreError::RosterFork)
            );
        }

        // 3) S2 ruling: any non-recovery pending proposal refuses tenant-immediate with RosterFork.
        let t_cool = T + NEW_DEVICE_COOL_OFF_SECS + 1;
        let leave_tenant = {
            let mut n = f.genesis.roster.clone();
            n.version = 1;
            n.prev = g_hash;
            n.recovery_signers
                .retain(|r| r.kind != RecoverySignerKind::TenantRecovery);
            n.tenant_seal_key = None;
            n.sign(f.a1.signer(), SignerKind::Device).unwrap()
        };
        let switch_to_delayed = {
            let mut n = f.genesis.roster.clone();
            n.version = 1;
            n.prev = g_hash;
            for r in &mut n.recovery_signers {
                if r.kind == RecoverySignerKind::TenantRecovery {
                    if let Some(policy) = r.tenant_policy.as_mut() {
                        policy.account_access = TenantAccountAccess::Delayed;
                        policy.history = TenantHistoryRelease::AfterDelay;
                    }
                }
            }
            n.sign(f.a1.signer(), SignerKind::Device).unwrap()
        };
        let unrelated_seal_rotation = {
            let mut n = f.genesis.roster.clone();
            n.version = 1;
            n.prev = g_hash;
            n.recovery_seal_key[0] ^= 0x01;
            n.sign(f.a1.signer(), SignerKind::Device).unwrap()
        };
        let expiry_proposal = {
            let mut n = f.genesis.roster.clone();
            n.version = 1;
            n.prev = g_hash;
            let removed_entry = n
                .devices
                .iter()
                .find(|d| d.device == f.a2.id)
                .unwrap()
                .clone();
            n.devices.retain(|d| d.device != f.a2.id);
            n.removals = vec![RemovalSeal::from_index(
                &removed_entry,
                &FrontierAccumulator::default(),
                crypto,
            )
            .unwrap()];
            n.sign_with_reason(f.a1.signer(), SignerKind::Device, ChangeReason::Expiry)
                .unwrap()
        };

        for (label, pending) in [
            ("leave_tenant", leave_tenant.clone()),
            ("switch_to_delayed", switch_to_delayed),
            ("unrelated_seal_rotation", unrelated_seal_rotation),
            ("device_expiry", expiry_proposal),
        ] {
            let mut view = f.view();
            let mut sink = VecSink::default();
            let first = view.apply_with_events(pending.clone(), sample(t_cool), crypto, &mut sink);
            assert!(
                matches!(first, Ok(RosterChange::PendingRecovery { .. })),
                "{label} must be pending: {first:?}"
            );
            let tenant = f.tenant_recovery_roster(t_cool + 1);
            assert_eq!(
                view.apply_with_events(tenant, sample(t_cool + 1), crypto, &mut sink),
                Err(CoreError::RosterFork),
                "S2: tenant-immediate must be refused with RosterFork when {label} is pending"
            );
            assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(pending));
            assert_eq!(view.history().last(), Some(&f.genesis));
            assert!(!view.contains_key(f.fresh.public_key(), sample(t_cool + 2)));
        }

        // MaliciousServer tries to suppress the user's pending leave_tenant proposal from peer b
        // after peer b has already seen it: peer b still rejects tenant-immediate with RosterFork.
        {
            let mut s = MaliciousServer::default();
            s.set_server_time(ServerTime(T));
            s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
                .unwrap();
            s.publish_roster(f.account, leave_tenant.tls_serialize_detached().unwrap())
                .unwrap();
            let mut peer_b = f.view();
            let initial_chain = s.rosters_for(f.account, f.a2.id);
            let pending_seen: SignedRoster = decode_exact(&initial_chain[1]).unwrap();
            assert!(matches!(
                peer_b.apply(pending_seen, sample(t_cool), crypto),
                Ok(RosterChange::PendingRecovery { .. })
            ));
            let tenant = f.tenant_recovery_roster(t_cool + 1);
            let wire = tenant.tls_serialize_detached().unwrap();
            // An honest server refuses it while the change waits. This one takes it.
            assert_eq!(
                s.publish_roster(f.account, wire.clone()),
                Err(PublishRefusal::ChangeWaiting)
            );
            s.publish_unverified_roster(f.account, wire).unwrap();
            s.attack(Attack::SuppressRoster {
                account: f.account,
                version: 1,
                signer_kind: Some(SignerKind::Device),
                from_device: f.a2.id,
            });
            let served_to_b = s.rosters_for(f.account, f.a2.id);
            let tenant_from_server: SignedRoster =
                decode_exact(served_to_b.last().unwrap()).unwrap();
            assert_eq!(
                peer_b.apply(tenant_from_server, sample(t_cool + 2), crypto),
                Err(CoreError::RosterFork)
            );
            assert_eq!(peer_b.pending().map(|(p, _)| p.clone()), Some(leave_tenant));
        }

        // 4) Supersedes a pending user recovery (unless a surviving device already vetoed it).
        {
            let mut view = f.view();
            let user_rec = f.user_recovery_roster(T + 1);
            assert!(matches!(
                view.apply(user_rec, sample(T + 1), crypto),
                Ok(RosterChange::PendingRecovery { .. })
            ));
            let tenant = f.tenant_recovery_roster(T + 2);
            let mut sink = VecSink::default();
            assert_eq!(
                view.apply_with_events(tenant.clone(), sample(T + 2), crypto, &mut sink),
                Ok(RosterChange::Applied)
            );
            assert_eq!(view.pending(), None);
            assert_eq!(view.history().last(), Some(&tenant));
            assert!(sink
                .0
                .contains(&SecurityEvent::RecoveryCancelled { account: f.account }));
            assert!(sink.0.contains(&SecurityEvent::TenantRecoveryApplied {
                account: f.account,
                admin_approvals: 0,
            }));
        }
        {
            let mut view = f.view();
            let user_rec = f.user_recovery_roster(T + 1);
            let user_hash = user_rec.hash(crypto).unwrap();
            view.apply(user_rec, sample(T + 1), crypto).unwrap();
            view.deny_pending(
                user_hash,
                f.a2.signer(),
                sample(T + 2),
                crypto,
                &mut VecSink::default(),
            )
            .unwrap();
            assert_eq!(
                view.apply(f.tenant_recovery_roster(T + 3), sample(T + 3), crypto),
                Err(CoreError::RecoveryRateLimited)
            );
            assert!(!view.contains_key(f.fresh.public_key(), sample(T + 3)));
        }
    }

    #[test]
    fn g_t11_tenant_history_release_after_delay_two_admins_latest_and_write_once() {
        // Part A: after_delay (72 h) + write-once share + latest share only + cross-seal isolation.
        {
            let f = TenantFixture::new(
                TenantAccountAccess::Immediate,
                TenantHistoryRelease::AfterDelay,
            );
            let crypto = f.p.crypto();
            let acct_group = SpaceId([0x61; 32]);
            let h_old = HistoryKey::from_bytes(acct_group, 2, [0x12; 32]);
            let h_latest = HistoryKey::from_bytes(acct_group, 5, [0x34; 32]);

            let seals_old = seal_account_for_recovery(
                &f.p,
                f.account,
                &f.tenant_kp.public,
                &h_old,
                b"",
                &[],
                &[],
            )
            .unwrap();
            let seals_latest = seal_account_for_recovery(
                &f.p,
                f.account,
                &f.tenant_kp.public,
                &h_latest,
                b"",
                &[],
                &[],
            )
            .unwrap();
            let user_seals = seal_account_for_recovery(
                &f.p,
                f.account,
                &f.genesis.roster.recovery_seal_key,
                &h_latest,
                b"",
                &[],
                &[],
            )
            .unwrap();

            let mut s = MaliciousServer::default();
            s.set_server_time(ServerTime(T));
            s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
                .unwrap();
            s.tenant_escrow_upload(f.account, 2, seals_old.escrow.share.to_vec());
            s.tenant_escrow_upload(f.account, 5, seals_latest.escrow.share.to_vec());
            s.escrow_upload(f.account, 5, user_seals.escrow.share.to_vec());

            // Share write-once: a stolen device attempting to overwrite epoch 5 is ignored.
            s.tenant_escrow_upload(f.account, 5, vec![0xEE; ESCROW_SHARE_LEN]);
            assert_eq!(
                s.stored_tenant_escrow_share(f.account, 5),
                Some(seals_latest.escrow.share.to_vec())
            );

            let tenant_rec = f.tenant_recovery_roster(T + 1);
            let t_hash = tenant_rec.hash(crypto).unwrap();
            s.set_server_time(ServerTime(T + 1));
            s.publish_roster(f.account, tenant_rec.tls_serialize_detached().unwrap())
                .unwrap();
            s.set_tenant_admin_set(f.set_v2.clone());
            // Even with 2 valid distinct admin approvals, after_delay waits 72 h.
            s.put_admin_approval(f.approve(&f.adm1, t_hash, 2));
            s.put_admin_approval(f.approve(&f.adm2, t_hash, 2));
            s.set_server_time(ServerTime(T + 2));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::NotYet {
                    release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
                }
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

            s.set_server_time(ServerTime(T + RECOVERY_DELAY_SECS));
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

            // At 72 h, server releases ONLY the latest share (epoch 5, never epoch 2).
            s.set_server_time(ServerTime(T + 1 + RECOVERY_DELAY_SECS));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::Release
            );
            let (rel_epoch, rel_share) = s
                .tenant_escrow_release(f.account, t_hash)
                .expect("after_delay releases at 72 h");
            assert_eq!(rel_epoch, 5);
            let share_arr: [u8; ESCROW_SHARE_LEN] = rel_share.as_slice().try_into().unwrap();
            let imm = open_immediate_seal_with_keypair(
                &f.tenant_kp,
                &seals_latest.immediate,
                f.account,
                crypto,
            )
            .unwrap();
            let (opened_h, _) = open_history_seal_with_keypair(
                &f.tenant_kp,
                &share_arr,
                &seals_latest.history,
                &imm,
                f.account,
                crypto,
            )
            .unwrap();
            assert_eq!(opened_h.as_bytes(), h_latest.as_bytes());

            // Cross-seal isolation: tenant roster never unlocks the user share, and user roster
            // never unlocks the tenant share (even after 72 h).
            assert_eq!(s.escrow_release(f.account, 5, t_hash), None);
            let user_rec = f.user_recovery_roster(T + 1);
            let u_hash = user_rec.hash(crypto).unwrap();
            // The tenant roster is in effect, so only a dishonest server still stores this one.
            s.attack(Attack::DeliverLateObjects { account: f.account });
            s.set_server_time(ServerTime(T + 1));
            s.publish_roster(f.account, user_rec.tls_serialize_detached().unwrap())
                .unwrap();
            s.set_server_time(ServerTime(T + 1 + RECOVERY_DELAY_SECS));
            assert_eq!(
                s.tenant_escrow_decision(f.account, u_hash),
                ReleaseDecision::Unverified
            );
            assert_eq!(s.tenant_escrow_release(f.account, u_hash), None);
        }

        // Part B: two_admins_immediate + deny_tenant_history veto.
        {
            let f = TenantFixture::new(
                TenantAccountAccess::Immediate,
                TenantHistoryRelease::TwoAdminsImmediate,
            );
            let crypto = f.p.crypto();
            let acct_group = SpaceId([0x62; 32]);
            let h_latest = HistoryKey::from_bytes(acct_group, 7, [0x56; 32]);
            let seals = seal_account_for_recovery(
                &f.p,
                f.account,
                &f.tenant_kp.public,
                &h_latest,
                b"",
                &[],
                &[],
            )
            .unwrap();

            let mut s = MaliciousServer::default();
            s.set_server_time(ServerTime(T));
            s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
                .unwrap();
            s.tenant_escrow_upload(f.account, 3, vec![0x99; ESCROW_SHARE_LEN]);
            s.tenant_escrow_upload(f.account, 7, seals.escrow.share.to_vec());
            s.set_tenant_admin_set(f.set_v2.clone());

            let tenant_rec = f.tenant_recovery_roster(T + 1);
            let t_hash = tenant_rec.hash(crypto).unwrap();
            s.set_server_time(ServerTime(T + 1));
            s.publish_roster(f.account, tenant_rec.tls_serialize_detached().unwrap())
                .unwrap();

            // 0 approvals -> NotYet.
            s.set_server_time(ServerTime(T + 2));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::NotYet {
                    release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
                }
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

            // Two devices of the SAME admin account (adm1 + adm1b) -> still only 1 admin -> NotYet.
            s.put_admin_approval(f.approve(&f.adm1, t_hash, 2));
            s.put_admin_approval(f.approve(&f.adm1b, t_hash, 2));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::NotYet {
                    release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
                }
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

            // Second distinct admin account (adm2) -> immediate release of latest share (epoch 7).
            s.put_admin_approval(f.approve(&f.adm2, t_hash, 2));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::Release
            );
            let (ep, rel) = s
                .tenant_escrow_release(f.account, t_hash)
                .expect("two distinct admins release immediately");
            assert_eq!(ep, 7);
            let share_arr: [u8; ESCROW_SHARE_LEN] = rel.as_slice().try_into().unwrap();
            let imm =
                open_immediate_seal_with_keypair(&f.tenant_kp, &seals.immediate, f.account, crypto)
                    .unwrap();
            let (opened_h, _) = open_history_seal_with_keypair(
                &f.tenant_kp,
                &share_arr,
                &seals.history,
                &imm,
                f.account,
                crypto,
            )
            .unwrap();
            assert_eq!(opened_h.as_bytes(), h_latest.as_bytes());

            // Surviving parent device vetoes via deny_tenant_history: blocks release immediately
            // AND after 72 h, even with 2 distinct admin approvals.
            let mut view = f.view();
            assert_eq!(
                view.apply(tenant_rec.clone(), sample(T + 1), crypto),
                Ok(RosterChange::Applied)
            );
            // Non-parent device (fresh) cannot deny tenant history.
            assert_eq!(
                view.deny_tenant_history(t_hash, f.fresh.id, f.fresh.signer(), crypto),
                Err(CoreError::RosterUnauthorisedSigner)
            );
            let deny_msg = view
                .deny_tenant_history(t_hash, f.a1.id, f.a1.signer(), crypto)
                .unwrap();
            s.put_blob(
                pending_veto_key(f.account, &t_hash),
                deny_msg.tls_serialize_detached().unwrap(),
            );
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::Vetoed
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
            s.set_server_time(ServerTime(T + 1 + RECOVERY_DELAY_SECS));
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::Vetoed
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
        }

        // Calling deny_tenant_history on a still-pending delayed tenant roster -> NoPendingProposal.
        {
            let f = TenantFixture::new(
                TenantAccountAccess::Delayed,
                TenantHistoryRelease::TwoAdminsImmediate,
            );
            let crypto = f.p.crypto();
            let tenant_rec = f.tenant_recovery_roster(T + 1);
            let t_hash = tenant_rec.hash(crypto).unwrap();
            let mut view = f.view();
            assert!(matches!(
                view.apply(tenant_rec, sample(T + 1), crypto),
                Ok(RosterChange::PendingRecovery { .. })
            ));
            assert_eq!(
                view.deny_tenant_history(t_hash, f.a1.id, f.a1.signer(), crypto),
                Err(CoreError::NoPendingProposal)
            );
        }
    }

    #[test]
    fn g_t11_malicious_server_withheld_deny_early_release_forged_and_stale_admin_list() {
        // 1) Early tenant escrow release on a Delayed tenant recovery: client two-clock gate refuses.
        {
            let f = TenantFixture::new(
                TenantAccountAccess::Delayed,
                TenantHistoryRelease::AfterDelay,
            );
            let crypto = f.p.crypto();
            let acct_group = SpaceId([0x71; 32]);
            let h_acct = HistoryKey::from_bytes(acct_group, 3, [0x77; 32]);
            let seals = seal_account_for_recovery(
                &f.p,
                f.account,
                &f.tenant_kp.public,
                &h_acct,
                b"",
                &[],
                &[],
            )
            .unwrap();
            let imm =
                open_immediate_seal_with_keypair(&f.tenant_kp, &seals.immediate, f.account, crypto)
                    .unwrap();

            let mut s = MaliciousServer::default();
            s.set_server_time(ServerTime(T));
            s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
                .unwrap();
            s.tenant_escrow_upload(f.account, 3, seals.escrow.share.to_vec());

            let t_start = T + 100;
            let proposal = f.tenant_recovery_roster(t_start);
            let p_hash = proposal.hash(crypto).unwrap();
            s.set_server_time(ServerTime(t_start));
            s.publish_roster(f.account, proposal.tls_serialize_detached().unwrap())
                .unwrap();

            let mut view = f.view();
            assert_eq!(
                view.apply(proposal.clone(), sample(t_start), crypto),
                Ok(RosterChange::PendingRecovery {
                    effective_at: t_start + RECOVERY_DELAY_SECS
                })
            );
            let req = EscrowRequest::for_recovery(f.account, &imm, &proposal, crypto).unwrap();

            // Honest baseline: refused before 72 h.
            s.set_server_time(ServerTime(t_start + 1));
            assert_eq!(s.tenant_escrow_release(f.account, p_hash), None);

            // MaliciousServer releases the tenant share early at t_start + 1.
            s.attack(Attack::EarlyTenantEscrowRelease { account: f.account });
            let (ep, early_raw) = s
                .tenant_escrow_release(f.account, p_hash)
                .expect("early attack releases tenant share");
            assert_eq!(ep, 3);
            let early_share: [u8; ESCROW_SHARE_LEN] = early_raw.as_slice().try_into().unwrap();
            s.clear_attacks();

            // Client gate refuses all three non-matured (wall, mono) combinations with zero events.
            let expected_at = t_start + RECOVERY_DELAY_SECS;
            let unmatured = [
                TimeSample {
                    wall_secs: t_start + 1,
                    mono_secs: t_start + 1,
                    boot_id: [1; 16],
                },
                TimeSample {
                    wall_secs: expected_at + 10,
                    mono_secs: t_start + 10,
                    boot_id: [1; 16],
                },
                TimeSample {
                    wall_secs: t_start + 10,
                    mono_secs: expected_at + 10,
                    boot_id: [1; 16],
                },
            ];
            let mut sink = VecSink::default();
            let view_history_before: Vec<_> = view.history().cloned().collect();
            for now in unmatured {
                assert_eq!(
                    open_released_history_seal_with_keypair(
                        &f.tenant_kp,
                        &early_share,
                        &seals.history,
                        &imm,
                        &req,
                        &mut view,
                        now,
                        crypto,
                        &mut sink,
                    )
                    .err(),
                    Some(CoreError::RecoveryNotYetEffective { at: expected_at })
                );
            }
            assert!(sink.0.is_empty());
            assert_eq!(
                view.history().cloned().collect::<Vec<_>>(),
                view_history_before
            );
            assert_eq!(view.pending().map(|(p, _)| p.clone()), Some(proposal));

            // Client-side no-state-change check (mm3): a live TestClient holding an early-released
            // tenant share keeps its roster, escrow state, and history unchanged after refusal.
            {
                let mut cs = MaliciousServer::default();
                let (mut client, _) = TestClient::first_device(&mut cs, sample(T));
                let acct = client.device.account;
                let (t_code, _) = generate_recovery_key(&client.p).unwrap();
                let t_kp = t_code.seal_keypair(acct, client.p.crypto()).unwrap();
                let t_signer = Device::generate(&client.p, acct).unwrap();
                let parent0 = client.account.roster().history().last().unwrap().clone();
                let mut with_tenant = parent0.roster.clone();
                with_tenant.version += 1;
                with_tenant.prev = parent0.hash(client.p.crypto()).unwrap();
                with_tenant.recovery_signers.push(RecoverySigner {
                    kind: RecoverySignerKind::TenantRecovery,
                    signature_key: t_signer.public_key().to_vec(),
                    threshold: 1,
                    tenant_policy: Some(TenantRecoveryPolicy {
                        account_access: TenantAccountAccess::Delayed,
                        history: TenantHistoryRelease::AfterDelay,
                        // T11b: this sub-fixture's own tenant (t_signer) names no admin list
                        // (version 0, zero hash = none). AfterDelay never counts approvals, so the
                        // early-release refusal below is unaffected; f's set_v2 belongs to another
                        // tenant key and would be wrong here.
                        admin_set_version: 0,
                        admin_set_hash: [0; 32],
                    }),
                });
                with_tenant.tenant_seal_key = Some(t_kp.public.clone());
                let v1 = with_tenant
                    .sign(client.device.signer(), SignerKind::Device)
                    .unwrap();
                assert!(matches!(
                    client
                        .account
                        .roster()
                        .apply(v1.clone(), sample(T + 10), client.p.crypto()),
                    Ok(RosterChange::PendingRecovery { .. })
                ));
                let t_matured = T + 10 + RECOVERY_DELAY_SECS;
                assert_eq!(
                    client.account.roster().effective(sample(t_matured)).version,
                    1
                );

                let c_fresh = Device::generate(&client.p, acct).unwrap();
                let chain_c: Vec<_> = client.account.roster().history().cloned().collect();
                let c_prop = start_tenant_recovery(
                    &client.p,
                    t_signer.signer(),
                    &chain_c,
                    &c_fresh,
                    sample(t_matured + 10),
                )
                .unwrap();
                assert!(matches!(
                    client.account.roster().apply(
                        c_prop.clone(),
                        sample(t_matured + 10),
                        client.p.crypto()
                    ),
                    Ok(RosterChange::PendingRecovery { .. })
                ));
                let c_h = HistoryKey::from_bytes(client.account.id(), 3, [0x79; 32]);
                let c_seals =
                    seal_account_for_recovery(&client.p, acct, &t_kp.public, &c_h, b"", &[], &[])
                        .unwrap();
                let c_imm = open_immediate_seal_with_keypair(
                    &t_kp,
                    &c_seals.immediate,
                    acct,
                    client.p.crypto(),
                )
                .unwrap();
                let c_req =
                    EscrowRequest::for_recovery(acct, &c_imm, &c_prop, client.p.crypto()).unwrap();
                let c_share: [u8; ESCROW_SHARE_LEN] = *c_seals.escrow.share;
                client.account.begin_escrow(c_req).unwrap();
                client.account.store_released_share(3, &c_share).unwrap();

                let client_before = state(&mut client);
                assert!(client
                    .account
                    .history()
                    .get(client.account.id(), 3)
                    .is_none());
                let mut c_sink = VecSink::default();
                let c_due = t_matured + 10 + RECOVERY_DELAY_SECS;
                assert_eq!(
                    open_released_history_seal_with_keypair(
                        &t_kp,
                        &c_share,
                        &c_seals.history,
                        &c_imm,
                        &c_req,
                        client.account.roster(),
                        sample(t_matured + 11),
                        client.p.crypto(),
                        &mut c_sink,
                    )
                    .err(),
                    Some(CoreError::RecoveryNotYetEffective { at: c_due })
                );
                assert!(state(&mut client) == client_before);
                assert!(client
                    .account
                    .history()
                    .get(client.account.id(), 3)
                    .is_none());
                assert!(client.account.escrow().is_some());
                assert!(c_sink.0.is_empty());
            }

            // Once both local clocks mature, opening succeeds and emits EscrowReleased.
            let (opened, _) = open_released_history_seal_with_keypair(
                &f.tenant_kp,
                &early_share,
                &seals.history,
                &imm,
                &req,
                &mut view,
                sample(expected_at),
                crypto,
                &mut sink,
            )
            .unwrap();
            assert_eq!(opened.as_bytes(), h_acct.as_bytes());
            assert!(sink.0.contains(&SecurityEvent::EscrowReleased {
                account: f.account,
                account_epoch: 3,
            }));
        }

        // 2) Immediate tenant recovery + two_admins_immediate: early release, withheld deny,
        //    forged admin approval, tampered admin list, and replayed/stale admin list.
        let f = TenantFixture::new(
            TenantAccountAccess::Immediate,
            TenantHistoryRelease::TwoAdminsImmediate,
        );
        let crypto = f.p.crypto();
        let acct_group = SpaceId([0x72; 32]);
        let h_acct = HistoryKey::from_bytes(acct_group, 4, [0x88; 32]);
        let seals =
            seal_account_for_recovery(&f.p, f.account, &f.tenant_kp.public, &h_acct, b"", &[], &[])
                .unwrap();
        let imm =
            open_immediate_seal_with_keypair(&f.tenant_kp, &seals.immediate, f.account, crypto)
                .unwrap();

        let mut s = MaliciousServer::default();
        s.set_server_time(ServerTime(T));
        s.publish_roster(f.account, f.genesis.tls_serialize_detached().unwrap())
            .unwrap();
        s.tenant_escrow_upload(f.account, 4, seals.escrow.share.to_vec());
        s.set_tenant_admin_set(f.set_v2.clone());

        let tenant_rec = f.tenant_recovery_roster(T + 1);
        let t_hash = tenant_rec.hash(crypto).unwrap();
        s.set_server_time(ServerTime(T + 1));
        s.publish_roster(f.account, tenant_rec.tls_serialize_detached().unwrap())
            .unwrap();

        // T9 client gate refuses an immediately-installed tenant roster even if server releases early.
        let mut view = f.view();
        assert_eq!(
            view.apply(tenant_rec.clone(), sample(T + 1), crypto),
            Ok(RosterChange::Applied)
        );
        let req = EscrowRequest::for_recovery(f.account, &imm, &tenant_rec, crypto).unwrap();
        s.attack(Attack::EarlyTenantEscrowRelease { account: f.account });
        let (_, early_raw) = s.tenant_escrow_release(f.account, t_hash).unwrap();
        let early_share: [u8; ESCROW_SHARE_LEN] = early_raw.as_slice().try_into().unwrap();
        s.clear_attacks();
        let mut sink = VecSink::default();
        assert_eq!(
            open_released_history_seal_with_keypair(
                &f.tenant_kp,
                &early_share,
                &seals.history,
                &imm,
                &req,
                &mut view,
                sample(T + 2),
                crypto,
                &mut sink,
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
        assert!(sink.0.is_empty());

        // Start with 1 genuine approval from adm1 (current set version 2).
        s.set_server_time(ServerTime(T + 2));
        s.put_admin_approval(f.approve(&f.adm1, t_hash, 2));
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::NotYet {
                release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
            }
        );
        assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

        // 2a) Forged admin approvals injected by MaliciousServer are all refused.
        let forged_outsider = f.approve(&f.outsider, t_hash, 2);
        let forged_impersonation = AdminApproval::sign(
            f.account,
            t_hash,
            2,
            f.adm2.account,
            f.adm2.id,
            f.outsider.signer(),
        )
        .unwrap();
        let mut forged_bad_sig = f.approve(&f.adm2, t_hash, 2);
        forged_bad_sig.signature[0] ^= 0x80;
        let replayed_other_hash = f.approve(&f.adm2, [0xAB; 32], 2);
        let replayed_other_account = AdminApproval::sign(
            AccountId([0xCD; 32]),
            t_hash,
            2,
            f.adm2.account,
            f.adm2.id,
            f.adm2.signer(),
        )
        .unwrap();
        let stale_version_approval = f.approve(&f.adm2, t_hash, 1);
        let removed_admin_v2 = f.approve(&f.adm_old, t_hash, 2);
        let tenant_key_self_approval = f.approve(&f.tenant_signer, t_hash, 2);

        for bad in [
            forged_outsider.clone(),
            forged_impersonation,
            forged_bad_sig,
            replayed_other_hash,
            replayed_other_account,
            stale_version_approval,
            removed_admin_v2,
            tenant_key_self_approval,
        ] {
            s.clear_attacks();
            s.attack(Attack::InjectAdminApproval { approval: bad });
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::NotYet {
                    release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
                }
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
        }

        // 2b) Tampered / server-signed admin lists substituted by MaliciousServer are refused.
        let mut tampered_set = f.set_v2.clone();
        tampered_set.set.admins.push(TenantAdmin {
            account: f.outsider.account,
            device: f.outsider.id,
            signature_key: f.outsider.public_key().to_vec(),
        });
        let outsider_signed_set =
            SignedTenantAdminSet::sign(tampered_set.set.clone(), f.outsider.signer()).unwrap();
        let adm1_signed_set =
            SignedTenantAdminSet::sign(tampered_set.set.clone(), f.adm1.signer()).unwrap();
        // Also: tenant recovery key listed inside a valid tenant-signed set still cannot approve.
        let mut set_with_tenant_key = f.set_v2.set.clone();
        set_with_tenant_key.admins.push(TenantAdmin {
            account: f.tenant_signer.account,
            device: f.tenant_signer.id,
            signature_key: f.tenant_signer.public_key().to_vec(),
        });
        let tenant_key_set =
            SignedTenantAdminSet::sign(set_with_tenant_key, f.tenant_signer.signer()).unwrap();

        for (bad_set, extra_approval) in [
            (tampered_set, forged_outsider.clone()),
            (outsider_signed_set, forged_outsider.clone()),
            (adm1_signed_set, forged_outsider),
            (tenant_key_set, f.approve(&f.tenant_signer, t_hash, 2)),
        ] {
            s.clear_attacks();
            s.attack(Attack::SubstituteTenantAdminSet { set: bad_set });
            s.attack(Attack::InjectAdminApproval {
                approval: extra_approval,
            });
            assert_eq!(
                s.tenant_escrow_decision(f.account, t_hash),
                ReleaseDecision::NotYet {
                    release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
                }
            );
            assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
        }

        // 2c) Stale tenant-signed admin list (set_v1) vs current approvals (version 2) -> refused.
        s.clear_attacks();
        s.put_admin_approval(f.approve(&f.adm2, t_hash, 2));
        s.attack(Attack::SubstituteTenantAdminSet {
            set: f.set_v1.clone(),
        });
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::NotYet {
                release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
            }
        );
        assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

        // Formerly a T11 residual, closed by T11b: a removed admin (adm_old) from the earlier
        // tenant-signed set_v1 colludes with the server, signs fresh version-1 approvals for the
        // new roster_hash, and the server serves the stale set_v1. Its tenant signature is still
        // valid, but the parent roster names set_v2 by version and hash, so nothing counts.
        s.attack(Attack::InjectAdminApproval {
            approval: f.approve(&f.adm1, t_hash, 1),
        });
        s.attack(Attack::InjectAdminApproval {
            approval: f.approve(&f.adm_old, t_hash, 1),
        });
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::NotYet {
                release_at: ServerTime(T + 1 + RECOVERY_DELAY_SECS)
            }
        );
        assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
        s.clear_attacks();

        // 2d) Withheld deny_tenant_history veto: honest baseline blocks; colluding server releases.
        let deny_msg = view
            .deny_tenant_history(t_hash, f.a1.id, f.a1.signer(), crypto)
            .unwrap();
        s.put_blob(
            pending_veto_key(f.account, &t_hash),
            deny_msg.tls_serialize_detached().unwrap(),
        );
        // Honest baseline: veto blocks even with 2 distinct v2 approvals.
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::Vetoed
        );
        assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);

        // Colluding server withholds the deny_tenant_history veto (documented operator-collusion limit).
        s.attack(Attack::WithholdDenyFromTenantEscrow { account: f.account });
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::Release
        );
        let (_, leaked_raw) = s
            .tenant_escrow_release(f.account, t_hash)
            .expect("colluding server releases despite deny_tenant_history");
        let leaked_share: [u8; ESCROW_SHARE_LEN] = leaked_raw.as_slice().try_into().unwrap();
        let (leaked_h, _) = open_history_seal_with_keypair(
            &f.tenant_kp,
            &leaked_share,
            &seals.history,
            &imm,
            f.account,
            crypto,
        )
        .unwrap();
        assert_eq!(leaked_h.as_bytes(), h_acct.as_bytes());

        // Clearing attacks immediately restores honest veto enforcement.
        s.clear_attacks();
        assert_eq!(
            s.tenant_escrow_decision(f.account, t_hash),
            ReleaseDecision::Vetoed
        );
        assert_eq!(s.tenant_escrow_release(f.account, t_hash), None);
    }

    #[test]
    fn g_t11_malicious_server_swapped_tenant_seal_rejected() {
        let f = TenantFixture::new(
            TenantAccountAccess::Immediate,
            TenantHistoryRelease::TwoAdminsImmediate,
        );
        let crypto = f.p.crypto();
        let acct_group = SpaceId([0x81; 32]);
        let h_old = HistoryKey::from_bytes(acct_group, 1, [0x21; 32]);
        let h_cur = HistoryKey::from_bytes(acct_group, 4, [0x42; 32]);

        let tenant_old =
            seal_account_for_recovery(&f.p, f.account, &f.tenant_kp.public, &h_old, b"", &[], &[])
                .unwrap();
        let tenant_cur =
            seal_account_for_recovery(&f.p, f.account, &f.tenant_kp.public, &h_cur, b"", &[], &[])
                .unwrap();
        let user_cur = seal_account_for_recovery(
            &f.p,
            f.account,
            &f.genesis.roster.recovery_seal_key,
            &h_cur,
            b"",
            &[],
            &[],
        )
        .unwrap();
        // Another account sealed under the exact same tenant HPKE keypair (cross-account swap;
        // fixed AccountId for full determinism, mm4).
        let other_account = AccountId([0xE1; 32]);
        let other_tenant_seals = seal_account_for_recovery(
            &f.p,
            other_account,
            &f.tenant_kp.public,
            &h_cur,
            b"",
            &[],
            &[],
        )
        .unwrap();

        let mut s = MaliciousServer::default();
        let imm_key = tenant_seal_blob_key(f.account);
        let hist_key = tenant_history_seal_blob_key(f.account);
        s.put_blob(
            imm_key.clone(),
            tenant_cur.immediate.tls_serialize_detached().unwrap(),
        );
        s.put_blob(
            hist_key.clone(),
            tenant_cur.history.tls_serialize_detached().unwrap(),
        );

        let cur_imm = open_immediate_seal_with_keypair(
            &f.tenant_kp,
            &decode_exact(&s.get_blob(&imm_key).unwrap()).unwrap(),
            f.account,
            crypto,
        )
        .unwrap();
        let share_cur: [u8; ESCROW_SHARE_LEN] = *tenant_cur.escrow.share;
        let share_old: [u8; ESCROW_SHARE_LEN] = *tenant_old.escrow.share;
        let share_user: [u8; ESCROW_SHARE_LEN] = *user_cur.escrow.share;

        // 1) Swapped immediate seals (user seal, or another account's tenant seal) -> RecoveryKeyMismatch.
        for swapped_imm in [&user_cur.immediate, &other_tenant_seals.immediate] {
            s.clear_attacks();
            s.attack(Attack::SwapBlob {
                key: imm_key.clone(),
                with: swapped_imm.tls_serialize_detached().unwrap(),
            });
            let served: RecoverySeal = decode_exact(&s.get_blob(&imm_key).unwrap()).unwrap();
            assert_eq!(
                open_immediate_seal_with_keypair(&f.tenant_kp, &served, f.account, crypto).err(),
                Some(CoreError::RecoveryKeyMismatch)
            );
        }

        // 2) Swapped history seals: older-epoch tenant history seal & cross-account tenant history
        //    seal fail BEFORE any HKDF/AEAD (F1 binding + outer account check).
        let counting = CountingCrypto::new(crypto);
        for (swapped_hist, share) in [
            (&tenant_old.history, &share_old),
            (&tenant_old.history, &share_cur),
            (&other_tenant_seals.history, &share_cur),
        ] {
            s.clear_attacks();
            s.attack(Attack::SwapBlob {
                key: hist_key.clone(),
                with: swapped_hist.tls_serialize_detached().unwrap(),
            });
            let served: RecoverySeal = decode_exact(&s.get_blob(&hist_key).unwrap()).unwrap();
            counting.reset();
            assert_eq!(
                open_history_seal_with_keypair(
                    &f.tenant_kp,
                    share,
                    &served,
                    &cur_imm,
                    f.account,
                    &counting,
                )
                .err(),
                Some(CoreError::RecoveryKeyMismatch)
            );
            assert_eq!(counting.hkdf_expands(), 0);
            assert_eq!(counting.aead_decrypts(), 0);
        }

        // 3) Swapping the user history seal into the tenant slot (with either share), or pairing
        //    the tenant history seal with the user escrow share -> RecoveryKeyMismatch.
        s.clear_attacks();
        s.attack(Attack::SwapBlob {
            key: hist_key.clone(),
            with: user_cur.history.tls_serialize_detached().unwrap(),
        });
        let served_user_hist: RecoverySeal = decode_exact(&s.get_blob(&hist_key).unwrap()).unwrap();
        for share in [&share_cur, &share_user] {
            assert_eq!(
                open_history_seal_with_keypair(
                    &f.tenant_kp,
                    share,
                    &served_user_hist,
                    &cur_imm,
                    f.account,
                    crypto,
                )
                .err(),
                Some(CoreError::RecoveryKeyMismatch)
            );
        }
        s.clear_attacks();
        let honest_hist: RecoverySeal = decode_exact(&s.get_blob(&hist_key).unwrap()).unwrap();
        assert_eq!(
            open_history_seal_with_keypair(
                &f.tenant_kp,
                &share_user,
                &honest_hist,
                &cur_imm,
                f.account,
                crypto,
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
        // Honest positive control after clear_attacks succeeds and recovers h_cur.
        let (opened, _) = open_history_seal_with_keypair(
            &f.tenant_kp,
            &share_cur,
            &honest_hist,
            &cur_imm,
            f.account,
            crypto,
        )
        .unwrap();
        assert_eq!(opened.as_bytes(), h_cur.as_bytes());
        // Cross-check: tenant escrow share never opens the user history seal either.
        let user_imm =
            open_immediate_seal(&f.user_code, &user_cur.immediate, f.account, crypto).unwrap();
        assert_eq!(
            open_history_seal(
                &f.user_code,
                &share_cur,
                &user_cur.history,
                &user_imm,
                f.account,
                crypto,
            )
            .err(),
            Some(CoreError::RecoveryKeyMismatch)
        );
    }
}
