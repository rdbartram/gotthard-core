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
    s.publish_roster(a.device.account, signed.tls_serialize_detached().unwrap());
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
    s.publish_roster(account, supersede.tls_serialize_detached().unwrap());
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
    s.publish_roster(account, supersede.tls_serialize_detached().unwrap());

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
        forged_server.publish_roster(a.device.account, roster);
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
