use gotthard_core::{
    history::{bridge::*, HistoryKey},
    CoreError, SpaceId,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Serialize, VLByteSlice};

fn fixture(id: u8, prev: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![id; 32];
    out.extend(9u64.to_be_bytes());
    out.extend(0x0010u16.to_be_bytes());
    out.extend(2u16.to_be_bytes());
    for field in [2, 3, 4] {
        out.extend([field; 32]);
    }
    out.extend(7u64.to_be_bytes());
    out.extend([5; 32]);
    out.extend([6; 32]);
    out.push(u8::from(prev.is_some()));
    if let Some(bytes) = prev {
        VLByteSlice(bytes).tls_serialize(&mut out).unwrap();
    }
    out
}

#[test]
fn lineage_nested_limits() {
    let mut bytes = fixture(1, None);
    for id in 1..=8 {
        if id > 1 {
            bytes = fixture(id, Some(&bytes));
        }
        let record = Lineage::decode_exact(&bytes).expect("valid nested Lineage");
        assert_eq!(record.fields.old_space, SpaceId([id; 32]));
        assert_eq!(record.fields.old_last_epoch, 9);
        assert_eq!(
            (record.fields.old_suite, record.fields.old_protocol_version),
            (0x10, 2)
        );
        assert_eq!(record.fields.old_epoch_authenticator, [2; 32]);
        assert_eq!(record.fields.old_key_commitment, [3; 32]);
        assert_eq!(record.fields.lineage_root, [4; 32]);
        assert_eq!(record.fields.lineage_count, 7);
        assert_eq!(record.fields.held_root, [5; 32]);
        assert_eq!(record.fields.author_table_hash, [6; 32]);
        assert_eq!(record.encode().unwrap(), bytes);
    }
    assert!(matches!(
        Lineage::decode_exact(&fixture(9, Some(&bytes))),
        Err(CoreError::Codec)
    ));
    // Eight fixed-size records plus seven two-byte nested lengths. A canonical
    // record cannot reach the independent 4,096-byte input ceiling.
    assert_eq!(bytes.len(), 8 * 213 + 7 * 2);
    for len in [0, 1, 4095, 4096, 4097] {
        assert!(matches!(
            Lineage::decode_exact(&vec![0; len]),
            Err(CoreError::Codec)
        ));
    }
    let simple = fixture(1, None);
    let last = simple.len() - 1;
    let mut nonminimal = fixture(2, Some(&simple));
    nonminimal.splice(last + 1..last + 3, [0x80, 0, 0, 213]);
    assert!(matches!(
        Lineage::decode_exact(&nonminimal),
        Err(CoreError::Codec)
    ));
    let mut oversized = Lineage::decode_exact(&simple).unwrap();
    let excessive = vec![0; 4097];
    oversized.prev_lineage = Some(&excessive);
    assert!(matches!(oversized.encode(), Err(CoreError::Codec)));
    for tail in [
        &[2][..],
        &[1, 0],
        &[0, 0],
        &[1, 0x40, 1, 0],
        &[1, 0x51, 0x00],
    ] {
        let mut bad = simple[..last].to_vec();
        bad.extend(tail);
        assert!(matches!(Lineage::decode_exact(&bad), Err(CoreError::Codec)));
    }
    assert!(matches!(
        Lineage::decode_exact(&fixture(1, Some(&simple))),
        Err(CoreError::Codec)
    ));
}

#[test]
fn lineage_commitment_vector() {
    let p = Provider::new().unwrap();
    for (id, epoch, expected) in [
        (
            17,
            1,
            "7615320c0bfc2cae6f185304e30a943ce39357dfa16bd973d43979c3626fcb8f",
        ),
        (
            18,
            1,
            "025e83c339a21c35c521e44365209c678de77907cb04b7026c0f3cce1f8c2242",
        ),
        (
            17,
            2,
            "251862c857052a5a3b15e51ad139bce19b4349c636864278af8147ca01a86d91",
        ),
    ] {
        let old = HistoryKey::from_bytes(SpaceId([id; 32]), epoch, [9; 32]);
        let got = old_key_commitment(&old, p.crypto()).unwrap();
        assert_eq!(got.map(|b| format!("{b:02x}")).concat(), expected);
    }
}

#[test]
fn history_bridge_domains_do_not_alias() {
    let label = b"gotthard/v1/history-bridge";
    let d = |ctx: &[u8]| [&[26][..], &label[..], &[0, 2], &[ctx.len() as u8], ctx].concat();
    let new = SpaceId([3; 32]);
    let old = SpaceId([4; 32]);
    let epoch = 8u64;
    assert_eq!(
        commitment_info(old, epoch).unwrap(),
        [&d(b"commit")[..], &old.0, &epoch.to_be_bytes()].concat()
    );
    assert_eq!(
        wrap_info(new, old, epoch).unwrap(),
        [&d(b"wrap")[..], &new.0, &old.0, &epoch.to_be_bytes()].concat()
    );
    assert_eq!(
        author_table_prefix(2).unwrap(),
        [&d(b"authors")[..], &[0x40, 96]].concat()
    );
    assert!(author_table_prefix(u64::MAX).is_err());
}

mod seals {
    use super::*;
    use gotthard_core::{
        authorship::{ciphertext_hash, object_hash, AuthorRef, SignedKind},
        frontier,
        item::SealedItem,
        space::{HistoryAccess, SpaceRule},
    };
    use gotthard_testkit::{item_blob_key, sample, DeliveryServer, HonestServer, TestClient};

    const DENY: SpaceRule = SpaceRule {
        history_for_new_people: HistoryAccess::Deny,
    };

    fn post(client: &mut TestClient, server: &mut HonestServer, space: SpaceId) -> [u8; 32] {
        let id = client.post_item(server, space, b"lineage fixture");
        let item: SealedItem =
            gotthard_core::decode_exact(&server.get_blob(&item_blob_key(space, id)).unwrap())
                .unwrap();
        client.read_item(server, space, id).unwrap(); // duplicate acceptance
        object_hash(
            SignedKind::Item,
            &item.header.tls_serialize_detached().unwrap(),
            ciphertext_hash(&item.nonce, &item.ct, client.p.crypto()).unwrap(),
            AuthorRef {
                account: item.author.account,
                device: item.author.device,
                roster_version: item.author.roster_version,
            },
            client.p.crypto(),
        )
        .unwrap()
    }

    #[test]
    fn lineage_roots_are_canonical() {
        let mut server = HonestServer::default();
        let (mut alice, _) = TestClient::first_device(&mut server, sample(10));
        let space = alice.create_space(&mut server, DENY);
        let empty = alice
            .account
            .build_lineage_seals(&alice.spaces[&space], alice.p.crypto())
            .unwrap();
        assert_eq!(empty.ordinary().count(), 0);
        assert_eq!(
            empty.ordinary().root(),
            frontier::build(&[], alice.p.crypto()).unwrap().root()
        );
        assert_eq!(empty.ordinary().root(), empty.held().root());
        let mut values = Vec::new();
        for _ in 0..65 {
            values.push(post(&mut alice, &mut server, space));
        }
        values.sort_unstable();
        let frozen = alice
            .account
            .build_lineage_seals(&alice.spaces[&space], alice.p.crypto())
            .unwrap();
        let ordinary = frozen.ordinary();
        assert_eq!(ordinary.count(), 65);
        assert_eq!(
            ordinary.root(),
            frontier::build(&values, alice.p.crypto()).unwrap().root()
        );
        assert!(ordinary.pages().count() > 1);
        assert_eq!(
            ordinary
                .pages()
                .flat_map(|(_, p)| p.iter().copied())
                .collect::<Vec<_>>(),
            values
        );
        let proof = ordinary.prove(64, alice.p.crypto()).unwrap();
        frontier::verify(&values[64], ordinary.root(), 65, &proof, alice.p.crypto()).unwrap();
    }

    #[test]
    fn seal_scope_stops_at_deny_and_cutoff() {
        let mut server = HonestServer::default();
        let (mut alice, _) = TestClient::first_device(&mut server, sample(10));
        let (mut bob, _) = TestClient::first_device(&mut server, sample(10));
        let space = alice.create_space(&mut server, DENY);
        let other = alice.create_space(&mut server, DENY);
        post(&mut alice, &mut server, other);
        post(&mut alice, &mut server, space);
        alice
            .add_person(&mut server, space, bob.device.account)
            .unwrap();
        bob.sync(&mut server, sample(20)).unwrap();
        post(&mut bob, &mut server, space);
        let before = alice.spaces[&space].current_history_key().unwrap().clone();
        let (charlie, _) = TestClient::first_device(&mut server, sample(20));
        alice
            .add_person(&mut server, space, charlie.device.account)
            .unwrap();
        bob.sync(&mut server, sample(30)).unwrap();
        let after = alice.spaces[&space].current_history_key().unwrap();
        let crossing = gotthard_core::history::wrap(
            &before,
            after,
            &alice.p,
            alice.device.signer(),
            alice.account.author_ref(),
        )
        .unwrap();
        alice
            .account
            .record_published_wrap(&crossing, alice.p.crypto())
            .unwrap();
        let receiver = bob
            .account
            .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
            .unwrap();
        assert_eq!(receiver.ordinary().count(), 0);
        let allowed = post(&mut alice, &mut server, space);
        let frozen = alice
            .account
            .build_lineage_seals(&alice.spaces[&space], alice.p.crypto())
            .unwrap();
        post(&mut alice, &mut server, space);
        assert_eq!(frozen.ordinary().count(), 1);
        assert_eq!(
            frozen.ordinary().root(),
            frontier::build(&[allowed], alice.p.crypto())
                .unwrap()
                .root()
        );
        assert!(bob
            .account
            .build_lineage_seals(&alice.spaces[&space], bob.p.crypto())
            .is_err());
    }

    #[test]
    fn multi_epoch_walk_records_each_wrap_at_its_signed_endpoints() {
        use gotthard_core::{
            authorship::SpaceAuthorDirectory,
            history::{unwrap_chain, wrap_with_hash, WrapVerification},
            VecSink,
        };
        let mut server = HonestServer::default();
        let (mut alice, _) = TestClient::first_device(&mut server, sample(10));
        let (mut bob, _) = TestClient::first_device(&mut server, sample(10));
        let space = alice.create_space(&mut server, DENY);
        let zero = alice.spaces[&space].current_history_key().unwrap().clone();
        alice
            .add_person(&mut server, space, bob.device.account)
            .unwrap();
        bob.sync(&mut server, sample(20)).unwrap();
        let one = alice.spaces[&space].current_history_key().unwrap().clone();
        alice.update_space(&mut server, space).unwrap();
        bob.sync(&mut server, sample(30)).unwrap();
        let two = alice.spaces[&space].current_history_key().unwrap().clone();
        let sign = |older, newer| {
            wrap_with_hash(
                older,
                newer,
                &alice.p,
                alice.device.signer(),
                alice.account.author_ref(),
            )
            .unwrap()
        };
        let (crosses_join, excluded) = sign(&zero, &one);
        let (reachable, included) = sign(&one, &two);
        let membership = bob.space_membership(space);
        let mut roster = alice.account.roster().clone();
        let keys = unwrap_chain(
            &two,
            &[crosses_join, reachable],
            0,
            bob.p.crypto(),
            &mut WrapVerification {
                authors: SpaceAuthorDirectory {
                    rosters: &mut roster,
                    membership: &membership,
                }
                .into_unmigrated_fixture(),
                now: sample(30),
                sink: &mut bob.account.lineage_sink(&mut VecSink::default()),
            },
        )
        .unwrap();
        assert_eq!(keys.len(), 3);
        let seals = bob
            .account
            .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
            .unwrap();
        let contains = |hash| seals.ordinary().pages().any(|(_, p)| p.contains(&hash));
        assert!(contains(included));
        assert!(!contains(excluded));
    }

    #[test]
    fn held_object_is_excluded_from_ordinary_seal() {
        exercise_unsealed_redelivery(false);
    }

    #[test]
    fn accepted_item_stays_ordinary_on_unsealed_redelivery() {
        exercise_unsealed_redelivery(true);
    }

    fn exercise_unsealed_redelivery(accepted_before_removal: bool) {
        use gotthard_core::{
            authorship::{AuthorDirectory, SpaceAuthorDirectory},
            item::open_item_with_ref,
            roster::{RosterView, SignedRoster, SignerKind, RECOVERY_DELAY_SECS},
            VecSink,
        };
        let mut server = HonestServer::default();
        let (mut alice, code) = TestClient::first_device(&mut server, sample(10));
        let (mut bob, _) = TestClient::first_device(&mut server, sample(10));
        let account = alice.device.account;
        let space = bob.create_space(&mut server, DENY);
        bob.add_person(&mut server, space, account).unwrap();
        alice.sync(&mut server, sample(20)).unwrap();
        let item = alice.post_item(&mut server, space, b"held at migration");
        let sealed: SealedItem =
            gotthard_core::decode_exact(&server.get_blob(&item_blob_key(space, item)).unwrap())
                .unwrap();
        let hash = object_hash(
            SignedKind::Item,
            &sealed.header.tls_serialize_detached().unwrap(),
            ciphertext_hash(&sealed.nonce, &sealed.ct, bob.p.crypto()).unwrap(),
            AuthorRef {
                account,
                device: alice.device.id,
                roster_version: sealed.author.roster_version,
            },
            bob.p.crypto(),
        )
        .unwrap();
        if accepted_before_removal {
            assert_eq!(
                bob.read_item(&mut server, space, item).unwrap().as_slice(),
                b"held at migration"
            );
        }
        alice.checkpoint_history(&mut server, sample(30)).unwrap();
        let manifest = alice
            .account
            .removal_manifest(account, alice.device.id, alice.p.crypto())
            .unwrap();
        let index = manifest
            .pages(account, alice.device.id)
            .flat_map(|p| p.hashes)
            .position(|h| h == hash)
            .unwrap() as u64;
        let proof = frontier::prove(&manifest, index, bob.p.crypto()).unwrap();
        let proofs = [(hash, proof)].into_iter().collect();
        let chain: Vec<SignedRoster> = server
            .rosters(account)
            .into_iter()
            .map(|r| gotthard_core::decode_exact(&r).unwrap())
            .collect();
        let mut view = RosterView::from_chain(&chain, sample(30), bob.p.crypto()).unwrap();
        let start = sample(50_000);
        let done = sample(start.wall_secs + RECOVERY_DELAY_SECS);
        TestClient::recover(&mut server, &code, account, start, done).unwrap();
        let updates: Vec<SignedRoster> = server
            .rosters(account)
            .into_iter()
            .skip(chain.len())
            .map(|r| gotthard_core::decode_exact(&r).unwrap())
            .collect();
        assert_eq!(updates[0].signer_kind, SignerKind::Recovery);
        view.apply(updates[0].clone(), start, bob.p.crypto())
            .unwrap();
        let membership = bob.space_membership(space);
        let mut events = VecSink::default();
        let mut read = |msg: &SealedItem, v: &mut RosterView, now| {
            open_item_with_ref(
                msg,
                &msg.trusted_ref(),
                bob.spaces[&space].history(),
                &mut SpaceAuthorDirectory {
                    rosters: &mut v.with_proofs(&proofs),
                    membership: &membership,
                }
                .unmigrated_fixture(),
                now,
                bob.p.crypto(),
                &mut bob.account.lineage_sink(&mut events),
            )
        };
        let mut bad = sealed.clone();
        bad.author.sig[0] ^= 1;
        assert_eq!(
            read(&bad, &mut view, done).unwrap_err(),
            CoreError::AuthorSignatureInvalid
        );
        assert_eq!(
            read(&sealed, &mut view, done).unwrap_err(),
            CoreError::AuthorRemovedUnsealed
        );
        let frozen = bob
            .account
            .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
            .unwrap();
        if accepted_before_removal {
            assert_eq!(frozen.ordinary().count(), 1);
            assert_eq!(frozen.held().count(), 0);
            assert_eq!(
                frozen.ordinary().root(),
                frontier::build(&[hash], bob.p.crypto()).unwrap().root()
            );
            return;
        }
        assert_eq!(frozen.ordinary().count(), 0);
        assert_eq!(frozen.held().count(), 1);
        let held = frozen.held().prove(0, bob.p.crypto()).unwrap();
        frontier::verify(&hash, frozen.held().root(), 1, &held, bob.p.crypto()).unwrap();
        assert!(
            frontier::verify(&hash, frozen.ordinary().root(), 0, &held, bob.p.crypto()).is_err()
        );
        view.apply(updates[1].clone(), done, bob.p.crypto())
            .unwrap();
        let mature = sample(done.wall_secs + RECOVERY_DELAY_SECS);
        assert_eq!(
            read(&sealed, &mut view, mature).unwrap().as_slice(),
            b"held at migration"
        );
        let resolved = bob
            .account
            .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
            .unwrap();
        assert_eq!(resolved.held().count(), 0);
        assert_eq!(resolved.ordinary().root(), frozen.held().root());
        assert_eq!(frozen.ordinary().count(), 0);
    }

    #[test]
    fn held_chunks_require_all_authenticated_ciphertext_and_eof() {
        use gotthard_core::{
            authorship::{AuthorDirectory, AuthorStatus, SpaceAuthorDirectory},
            chunked::open_object_with_receipt,
            history::HistoryChain,
            item::ContentType,
            AccountId, DeviceId, ItemId, SecurityEventSink, TimeSample, VecSink,
        };
        struct Removed {
            account: AccountId,
            device: DeviceId,
            key: Vec<u8>,
        }
        impl AuthorDirectory for Removed {
            fn status(
                &mut self,
                a: AccountId,
                d: DeviceId,
                _: u64,
                _: TimeSample,
                _: &impl openmls_traits::crypto::OpenMlsCrypto,
                _: &mut dyn SecurityEventSink,
            ) -> AuthorStatus {
                if (a, d) == (self.account, self.device) {
                    AuthorStatus::Removed {
                        pk: self.key.clone(),
                        seal: None,
                    }
                } else {
                    AuthorStatus::Unknown
                }
            }
        }
        let mut s = HonestServer::default();
        let (mut alice, _) = TestClient::first_device(&mut s, sample(10));
        let (mut bob, _) = TestClient::first_device(&mut s, sample(10));
        let space = bob.create_space(&mut s, DENY);
        bob.add_person(&mut s, space, alice.device.account).unwrap();
        alice.sync(&mut s, sample(20)).unwrap();
        let mut wire = Vec::new();
        let key = alice.spaces[&space].current_history_key().unwrap();
        let ct = ContentType::Mail;
        let sealed = alice
            .account
            .seal_chunks(
                key,
                ItemId([7; 16]),
                1,
                ct,
                4,
                &b"data"[..],
                &mut wire,
                &alice.p,
            )
            .unwrap();
        let expected = sealed.commitment.descriptor.trusted_ref(ct);
        let membership = bob.space_membership(space);
        let mut removed = Removed {
            account: alice.device.account,
            device: alice.device.id,
            key: alice.device.public_key().to_vec(),
        };
        let mut open = |bytes: &[u8]| {
            let mut output = Vec::new();
            let result = open_object_with_receipt(
                &expected,
                bytes,
                &mut output,
                &sealed.leaves,
                &sealed.author,
                &mut SpaceAuthorDirectory {
                    rosters: &mut removed,
                    membership: &membership,
                }
                .unmigrated_fixture(),
                sample(20),
                &mut bob.account.lineage_sink(&mut VecSink::default()),
                &HistoryChain::new(),
                bob.p.crypto(),
            );
            assert!(output.is_empty());
            result.err()
        };
        assert_eq!(
            open(&wire[..wire.len() - 1]),
            Some(CoreError::ItemOpenFailed)
        );
        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(open(&trailing), Some(CoreError::ItemOpenFailed));
        assert_eq!(
            bob.account
                .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
                .unwrap()
                .held()
                .count(),
            0
        );
        assert_eq!(open(&wire), Some(CoreError::AuthorRemovedUnsealed));
        let frozen = bob
            .account
            .build_lineage_seals(&bob.spaces[&space], bob.p.crypto())
            .unwrap();
        assert_eq!(frozen.held().count(), 1);
        assert_eq!(frozen.ordinary().count(), 0);
        assert_eq!(
            frozen.held().root(),
            frontier::build(&[sealed.object_hash], bob.p.crypto())
                .unwrap()
                .root()
        );
    }

    #[test]
    fn restored_unscoped_index_cannot_authorize_a_lineage_seal() {
        use gotthard_core::{account::Account, store::StateStore, VecSink};
        use gotthard_testkit::InMemoryKeyStore;
        let mut server = HonestServer::default();
        let (mut alice, _) = TestClient::first_device(&mut server, sample(10));
        let id = alice.create_space(&mut server, DENY);
        post(&mut alice, &mut server, id);
        let live = &alice.spaces[&id];
        let mut snapshot = alice.account.snapshot_with_spaces(vec![], &[live]).unwrap();
        // Section six alone cannot authorize a local retirement seal.
        snapshot.sections[7].1 = vec![0];
        let mut ks = InMemoryKeyStore::new().unwrap();
        let mut store = StateStore::new(&mut ks, alice.device.id);
        let sealed = store.seal(None, &snapshot, &alice.p).unwrap();
        store.commit(1).unwrap();
        let state = store
            .open(&sealed, alice.p.crypto(), &mut VecSink::default())
            .unwrap();
        let (restored, spaces) = Account::from_restored_with_spaces(
            &alice.p,
            &alice.device,
            alice.account.id(),
            state,
            &[id],
        )
        .unwrap();
        assert_eq!(
            restored.build_lineage_seals(live, alice.p.crypto()).err(),
            Some(CoreError::AuthoredIndexMismatch)
        );
        assert_eq!(
            restored
                .build_lineage_seals(&spaces[&id], alice.p.crypto())
                .err(),
            Some(CoreError::AuthoredIndexMismatch)
        );
    }
}

use gotthard_core::history::author_table::{
    encode_author_page, verify_author_table, AuthorTableEntry,
};
use gotthard_core::{AccountId, GOTTHARD_SUITE, MAX_WIRE_MESSAGE_BYTES};
use openmls_traits::crypto::OpenMlsCrypto;

fn row(id: u8, first_epoch: u64, last_epoch: u64) -> AuthorTableEntry {
    AuthorTableEntry {
        account: AccountId([id; 32]),
        first_epoch,
        last_epoch,
    }
}

fn table_hash(rows: &[AuthorTableEntry], crypto: &impl OpenMlsCrypto) -> [u8; 32] {
    let mut input = author_table_prefix(rows.len() as u64).unwrap();
    for r in rows {
        input.extend(r.account.0);
        input.extend(r.first_epoch.to_be_bytes());
        input.extend(r.last_epoch.to_be_bytes());
    }
    crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn author_pages_digest_independent_of_page_breaks() {
    let p = Provider::new().unwrap();
    let bytes = fixture(7, None);
    let mut lineage = Lineage::decode_exact(&bytes).unwrap();
    let rows = [row(1, 0, 2), row(1, 4, 4), row(2, 1, 9)];
    let page = |idx, slice: &[AuthorTableEntry]| encode_author_page(idx, slice).unwrap();
    lineage.fields.author_table_hash = table_hash(&rows, p.crypto());
    let mut scratch = [0; 250];
    for pages in [
        vec![page(0, &rows)],
        vec![page(0, &rows[..1]), page(1, &rows[1..]), page(3, &[])],
    ] {
        let verified = verify_author_table(pages, &lineage, &mut scratch, p.crypto()).unwrap();
        for (id, epoch, present) in [
            (1, 0, true),
            (1, 2, true),
            (1, 3, false),
            (1, 4, true),
            (2, 9, true),
            (2, 10, false),
            (0, 1, false),
        ] {
            assert_eq!(verified.contains(AccountId([id; 32]), epoch), present);
        }
    }
    lineage.fields.author_table_hash = table_hash(&[], p.crypto());
    for pages in [Vec::new(), vec![page(0, &[])]] {
        let empty = verify_author_table(pages, &lineage, &mut scratch, p.crypto()).unwrap();
        assert!(!empty.contains(AccountId([1; 32]), 0));
    }
}

#[test]
fn author_pages_missing_reordered_overlapping_or_oversize() {
    let p = Provider::new().unwrap();
    let bytes = fixture(7, None);
    let mut lineage = Lineage::decode_exact(&bytes).unwrap();
    let rows = [row(1, 0, 1), row(2, 2, 3)];
    let page = |idx, slice: &[AuthorTableEntry]| encode_author_page(idx, slice).unwrap();
    let mut scratch = [0; 256];
    lineage.fields.author_table_hash = table_hash(&rows, p.crypto());
    let a = page(0, &rows[..1]);
    let b = page(1, &rows[1..]);
    let mut trailing = page(0, &rows);
    trailing.push(0);
    let mut nonminimal = a.clone();
    nonminimal.splice(8..9, [0x40, 48]);
    for (case, invalid, expected) in [
        (
            "missing final page",
            vec![a.clone()],
            CoreError::AuthorUnknown,
        ),
        (
            "reordered pages",
            vec![b.clone(), a.clone()],
            CoreError::Codec,
        ),
        (
            "index gap",
            vec![a.clone(), page(2, &rows[1..])],
            CoreError::Codec,
        ),
        (
            "empty middle page",
            vec![a.clone(), page(1, &[]), b],
            CoreError::Codec,
        ),
        ("trailing byte", vec![trailing], CoreError::Codec),
        ("nonminimal length", vec![nonminimal], CoreError::Codec),
        (
            "truncated row",
            vec![a[..a.len() - 1].to_vec()],
            CoreError::Codec,
        ),
        (
            "oversized page",
            vec![vec![0; MAX_WIRE_MESSAGE_BYTES + 1]],
            CoreError::LimitExceeded { what: "wire bytes" },
        ),
    ] {
        assert_eq!(
            verify_author_table(invalid, &lineage, &mut scratch, p.crypto()).err(),
            Some(expected),
            "{case}"
        );
    }
    assert_eq!(
        verify_author_table([page(0, &rows)], &lineage, &mut scratch[..80], p.crypto()).err(),
        Some(CoreError::LimitExceeded {
            what: "author table spool"
        })
    );
    for bad in [
        [row(1, 0, 1), row(1, 1, 2)],
        [row(2, 0, 2), row(1, 0, 1)],
        [row(1, 0, 1), row(1, 0, 1)],
        [row(1, 2, 1), row(2, 0, 1)],
        [row(1, 0, 1), row(2, 0, 10)],
    ] {
        // Even a migrator's matching digest cannot legitimize malformed ranges.
        lineage.fields.author_table_hash = table_hash(&bad, p.crypto());
        assert_eq!(
            verify_author_table(
                [page(0, &bad[..1]), page(1, &bad[1..])],
                &lineage,
                &mut scratch,
                p.crypto()
            )
            .err(),
            Some(CoreError::Codec)
        );
    }
}

#[test]
fn signed_bridge_wire_is_exact_and_bounded() {
    let lineage = fixture(1, Some(&fixture(2, None)));
    let mut bytes = [
        SpaceId([3; 32]).0.as_slice(),
        &lineage,
        &[7; 12],
        &[48],
        &[8; 48],
        &[0; 56],
        &[0x40, 64],
        &[6; 64],
    ]
    .concat();
    let ct_len = 32 + lineage.len() + 12;
    let bridge = gotthard_core::decode_exact::<HistoryBridge>(&bytes).unwrap();
    assert_eq!(bridge.tls_serialize_detached().unwrap(), bytes);
    for pos in [0, 31, 32, 32 + 212, ct_len, ct_len + 1, bytes.len() - 1] {
        assert_eq!(
            gotthard_core::decode_exact::<HistoryBridge>(&bytes[..pos]).err(),
            Some(CoreError::Codec)
        );
    }
    bytes.push(0);
    assert_eq!(
        gotthard_core::decode_exact::<HistoryBridge>(&bytes).err(),
        Some(CoreError::Codec)
    );
    bytes.pop();
    bytes[ct_len] = 47;
    assert_eq!(
        gotthard_core::decode_exact::<HistoryBridge>(&bytes).err(),
        Some(CoreError::Codec)
    );
    bytes[ct_len] = 48;
    bytes[..32].fill(1);
    assert_eq!(
        gotthard_core::decode_exact::<HistoryBridge>(&bytes).err(),
        Some(CoreError::Codec)
    );
}

#[test]
fn held_manifest_count_requires_a_complete_sorted_stream() {
    use gotthard_core::{authorship::VerifiedHeldManifest, frontier::build};
    let p = Provider::new().unwrap();
    let crypto = p.crypto();
    let values = [[1; 32], [2; 32], [3; 32]];
    let bytes = fixture(42, None);
    let mut lineage = Lineage::decode_exact(&bytes).unwrap();
    lineage.fields.held_root = build(&values, crypto).unwrap().root();
    let check = |pages: Vec<(u64, &[[u8; 32]])>| {
        VerifiedHeldManifest::verify(&lineage, pages, crypto).map(|verified| verified.count())
    };
    assert_eq!(check(vec![(0, &values[..1]), (1, &values[1..])]), Ok(3));
    assert_eq!(
        check(vec![(0, &values[..2])]),
        Err(CoreError::AuthorNotCovered)
    );
    for pages in [
        vec![(1, &values[..])],
        vec![(0, &values[..2]), (2, &values[1..])],
        vec![(0, &values[2..]), (1, &values[..2])],
        vec![(0, &values[..0])],
    ] {
        assert_eq!(check(pages), Err(CoreError::Codec));
    }
}

#[test]
fn delivery_pages_bound_candidates_and_scope_authors_to_successor() {
    use gotthard_core::history::walk::{LineageBlobs, LineageProofBlobs};
    use gotthard_testkit::{
        server::HistoryDelivery, wrap_edge_prefix, DeliveryServer, HonestServer,
    };
    let mut server = HonestServer::default();
    let id = SpaceId([35; 32]);
    let prefix = wrap_edge_prefix(id, 12);
    for n in 0..=gotthard_core::limits::MAX_WRAP_CANDIDATES_PER_EDGE {
        let mut key = prefix.clone();
        key.extend_from_slice(&n.to_be_bytes());
        server.put_blob(key, vec![5]);
    }
    let mut delivery = HistoryDelivery(&mut server);
    assert_eq!(
        delivery.wraps(id, 12),
        Err(CoreError::LimitExceeded {
            what: "wrap candidates"
        })
    );
    assert_eq!(delivery.wraps(id, 11), Ok(vec![]));
    delivery.put_author_page(id, 2, vec![1, 2, 3]);
    assert_eq!(delivery.author_page(id, 2), Some(vec![1, 2, 3]));
    assert_eq!(delivery.author_page(SpaceId([36; 32]), 2), None);
}
