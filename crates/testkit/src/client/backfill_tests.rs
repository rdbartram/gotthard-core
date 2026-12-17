//! The publisher can learn that all removal lists have already settled.
use super::*;
use crate::AtOnce;
use crate::{sample, HonestServer, InMemoryKeyStore};
use gotthard_core::{
    roster::{PendingVeto, RECOVERY_DELAY_SECS},
    store::StateStore,
};

#[test]
fn final_omission_restores_history_and_survives_restart() {
    already_sealed(Proof::OnTime);
}

#[test]
fn late_history_proof_does_not_restart_publication() {
    already_sealed(Proof::Late);
}

#[test]
fn restart_before_late_proof_reopens_saved_tiers_without_republishing() {
    already_sealed(Proof::AfterRestart);
}

/// The entry was delivered but cannot open before the proof arrives.
const WAITING: OldHistory = OldHistory::LookingForMore { unopened: 1 };

enum Proof {
    OnTime,
    Late,
    AfterRestart,
}

fn already_sealed(proof: Proof) {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = old.create_space(&mut s, SpaceRule::default());
    let item = old.post_item(&mut s, space, b"before recovery");
    let epoch = old.checkpoint_history(&mut s, sample(20)).unwrap();
    // Recovery rotates the server's seals and deletes the old share before
    // returning. Capture the bytes the fixture will receive on release.
    let saved = matches!(proof, Proof::AfterRestart).then(|| {
        let immediate = s.get_blob(&recovery_seal_blob_key(id)).unwrap();
        let history = s.get_blob(&recovery_history_seal_blob_key(id)).unwrap();
        let share: [u8; ESCROW_SHARE_LEN] = s
            .stored_escrow_share(id, epoch)
            .unwrap()
            .try_into()
            .unwrap();
        (immediate, history, share)
    });
    let done = sample(50000 + RECOVERY_DELAY_SECS);
    let (mut client, _) =
        TestClient::recover_before_backfill(&mut s, &code, id, sample(50000), done).unwrap();
    assert!(!client.archived_space_keys.contains_key(&space));

    let saved = saved.map(|(seal, history, share)| {
        assert!(s.stored_escrow_share(id, epoch).is_none());
        let crypto = client.p.crypto();
        let immediate =
            open_immediate_seal(&code, &decode_exact(&seal).unwrap(), id, crypto).unwrap();
        let recovery: SignedRoster = decode_exact(s.rosters(id).last().unwrap()).unwrap();
        let request = EscrowRequest::for_recovery(id, &immediate, &recovery, crypto).unwrap();
        assert_eq!(request.account_epoch, epoch);
        (request, seal, history, share)
    });

    // Publish through the core outside this client's sync loop. It sees
    // the settled roster but has no outstanding proposal of its own.
    let update = client
        .account
        .release_removals_at_once(
            client.recovery_index.as_ref().unwrap(),
            load_index_archives(&mut s, id, client.device.id),
            &[],
            done,
            client.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    s.publish_roster(id, bytes(&update.roster).unwrap())
        .unwrap();
    let published = s.rosters(id);
    let settled = sample(done.wall_secs + RECOVERY_DELAY_SECS);
    let omissions = BTreeMap::from([(old.device.id, BackfillOmission::AlreadySealed)]);
    let mut now = settled;
    if !matches!(proof, Proof::OnTime) {
        // The roster is settled, but the proof for the old account wrap
        // is still in transit. Only restoring history should need a retry.
        client.sync(&mut s, settled).unwrap();
        assert_eq!(client.old_history(), WAITING);
        assert_eq!(client.backfill_omissions, omissions);
        assert!(client.recovery_index.is_none());
        assert!(!client.archived_space_keys.contains_key(&space));
    }
    if let Some((request, seal, history, share)) = saved {
        now = TimeSample {
            boot_id: [2; 16],
            mono_secs: 1,
            ..sample(settled.wall_secs + 1)
        };
        client = restart(client, now);
        assert!(client.recovery_checkpoint.is_none());
        assert!(client
            .account
            .history()
            .get(client.account.id(), epoch)
            .is_none());
        assert!(client.archived_space_keys.is_empty());
        let crypto = client.p.crypto();
        let immediate =
            open_immediate_seal(&code, &decode_exact(&seal).unwrap(), id, crypto).unwrap();
        client.account.begin_escrow(request).unwrap();
        client.account.store_released_share(epoch, &share).unwrap();
        // Publication is finished. Reopen only the history through the local gate.
        let (key, _) = client
            .account
            .open_escrowed_history(
                &code,
                &decode_exact(&history).unwrap(),
                &immediate,
                now,
                crypto,
                &mut VecSink::default(),
            )
            .unwrap();
        client.recovery_checkpoint = Some(key);
        client.sync(&mut s, now).unwrap();
        assert_eq!(client.old_history(), WAITING);
        assert!(!client.archived_space_keys.contains_key(&space));
        assert!(client.recovery_index.is_none());
        assert_eq!(s.rosters(id), published);
    }
    for (device, manifest) in &update.manifests {
        crate::server::publish_removal_manifest(&mut s, id, *device, manifest).unwrap();
    }
    client.sync(&mut s, now).unwrap();
    assert_eq!(client.backfill_omissions, omissions);
    assert!(client.recovery_index.is_none());
    assert!(client.recovery_backfill.is_none());
    assert_eq!(
        client.old_history(),
        OldHistory::LookingForMore { unopened: 0 }
    );
    assert_eq!(
        client.read_item(&mut s, space, item).unwrap(),
        b"before recovery"
    );
    assert_eq!(s.rosters(id), published);

    // Reopen the account against its persisted MLS storage. The app keeps
    // its archive keys, membership evidence and displayed reasons separately.
    let now = TimeSample {
        boot_id: [3; 16],
        mono_secs: 1,
        ..sample(now.wall_secs + 1)
    };
    let mut restarted = restart(client, now);
    restarted.sync(&mut s, now).unwrap();
    assert!(restarted.account.roster().pending().is_none());
    assert_eq!(restarted.backfill_omissions, omissions);
    assert_eq!(s.rosters(id), published);
    assert_eq!(
        restarted.read_item(&mut s, space, item).unwrap(),
        b"before recovery"
    );
}

/// The missing lists are stored, their answer is lost, and a Stop arrives at the server. The
/// publisher finds it before it installs them.
#[test]
fn a_stop_of_the_missing_lists_is_found_before_they_are_installed() {
    let mut s = HonestServer::default();
    let (mut old, code) = TestClient::first_device(&mut s, sample(10));
    let id = old.device.account;
    let space = old.create_space(&mut s, SpaceRule::default());
    old.post_item(&mut s, space, b"before recovery");
    old.checkpoint_history(&mut s, sample(20)).unwrap();
    let done = sample(50000 + RECOVERY_DELAY_SECS);
    let (mut client, _) =
        TestClient::recover_before_backfill(&mut s, &code, id, sample(50000), done).unwrap();
    let sink = &mut VecSink::default();
    let update = client
        .account
        .propose_released_removals(
            client.recovery_index.as_ref().unwrap(),
            load_index_archives(&mut s, id, client.device.id),
            &[],
            done,
            client.p.crypto(),
            sink,
        )
        .unwrap();
    s.publish_roster(id, bytes(&update.roster).unwrap())
        .unwrap();
    let hash = update.roster.hash(client.p.crypto()).unwrap();
    s.post_veto(&PendingVetoMessage {
        proposal: update.roster.clone(),
        veto: PendingVeto::sign(hash, &client.device).unwrap(),
    })
    .unwrap();

    let published = client.publish_backfill(&mut s, done, sink);
    assert_eq!(published.err(), Some(CoreError::PendingVetoed));
    assert!(client.account.was_stopped(&update.roster));
    assert!(client.account.roster().pending().is_none());
}

fn restart(client: TestClient, now: TimeSample) -> TestClient {
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, client.device.id);
    assert!(client.spaces.is_empty());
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
    assert!(account.escrow().is_none());
    TestClient {
        p: client.p,
        device: client.device,
        cursor: client.cursor,
        account,
        now,
        recovery_index: None,
        recovery_checkpoint: None,
        first_wrap: None,
        recovery_backfill: None,
        code_copy_for: client.code_copy_for,
        company_copy_for: client.company_copy_for,
        copies_for: client.copies_for,
        copies_missing: client.copies_missing,
        archive_watch: None,
        backfill_omissions: client.backfill_omissions,
        group_errors: BTreeMap::new(),
        index_cursor: Default::default(),
        full_walk: Default::default(),
        full_walks: 0,
        archive_hold: Default::default(),
        spaces: Default::default(),
        historical_membership: client.historical_membership,
        archived_space_keys: client.archived_space_keys,
        deferred_welcomes: Vec::new(),
        personal_archive_epochs: client.personal_archive_epochs,
        removal_proofs: Default::default(),
        sync_reports: Default::default(),
        last_sync_error_events: Default::default(),
        last_displaced_sync_error: None,
        last_security_events: Default::default(),
        already_took_effect: Default::default(),
    }
}
