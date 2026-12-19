//! Pairing after a sealed removal. A joining device walks the account history and meets edges
//! that only the removed device wrapped. It fetches that device's removal manifest from the
//! server and checks it against the seal in the list it already verified. The server can hide
//! the manifest, which makes pairing fail closed, but it cannot make a forged or stale manifest
//! count.
use super::*;
use crate::malicious::{Attack, MaliciousServer};
use crate::{sample, HonestServer};
use gotthard_core::authorship::{RemovalEvidence, RemovalSealRef, VerifiedAuthor};
use gotthard_core::frontier::{self, RemovalManifestPage};
use gotthard_core::history::{wrap, HistoryKey};
use gotthard_core::roster::NEW_DEVICE_COOL_OFF_SECS;
use openmls::prelude::{GroupId, MlsGroup};

const T0: u64 = 1_000;
const T: u64 = T0 + NEW_DEVICE_COOL_OFF_SECS + 1;

/// Phone first, then laptop and tablet, all synced past the new-device cool-off.
fn three_devices<S: DeliveryServer + Default>() -> (S, TestClient, TestClient, TestClient) {
    let mut s = S::default();
    s.set_server_time(ServerTime(T0));
    let (mut phone, _) = TestClient::first_device(&mut s, sample(T0));
    let mut laptop = phone.add_own_device(&mut s, sample(T0));
    laptop.sync(&mut s, sample(T0)).unwrap();
    let mut tablet = phone.add_own_device(&mut s, sample(T0));
    for at in [T0, T] {
        s.set_server_time(ServerTime(at));
        for c in [&mut phone, &mut laptop, &mut tablet] {
            c.sync(&mut s, sample(at)).unwrap();
        }
    }
    (s, phone, laptop, tablet)
}

/// The laptop revokes the phone and takes it out of the account group with its own wrap.
fn phone_taken_out<S: DeliveryServer + Default>() -> (S, TestClient, TestClient) {
    let (mut s, phone, mut laptop, mut tablet) = three_devices::<S>();
    laptop
        .revoke_device(&mut s, phone.device.id, sample(T))
        .unwrap();
    laptop.sync(&mut s, sample(T)).unwrap();
    assert_eq!(laptop.take_out_removed_devices(&mut s, sample(T)), Ok(true));
    tablet.sync(&mut s, sample(T)).unwrap();
    laptop.sync(&mut s, sample(T)).unwrap();
    (s, phone, laptop)
}

fn pairing_works(s: &mut dyn DeliveryServer, laptop: &mut TestClient, phone: &TestClient) {
    assert!(!laptop.account.member_devices().contains(&phone.device.id));
    let paired = laptop.try_add_own_device(s, sample(T));
    assert!(paired.is_ok(), "pairing failed: {:?}", paired.err());
}

/// The tablet commits the MLS Remove from its own group state and uploads its own wrap for that
/// edge, as an honest committer does.
#[test]
fn pairing_after_a_wrapped_removal() {
    let (mut s, phone, mut laptop, tablet) = three_devices::<HonestServer>();
    laptop
        .revoke_device(&mut s, phone.device.id, sample(T))
        .unwrap();
    let account = tablet.account.id();
    let crypto = tablet.p.crypto();
    let mut group = MlsGroup::load(tablet.p.storage(), &GroupId::from_slice(&account.0))
        .unwrap()
        .unwrap();
    let older = HistoryKey::current(&group, account, crypto).unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == phone.device.public_key())
        .unwrap()
        .index;
    let (commit, _, _) = group
        .remove_members(&tablet.p, tablet.device.signer(), &[leaf])
        .unwrap();
    group.merge_pending_commit(&tablet.p).unwrap();
    let newer = HistoryKey::current(&group, account, crypto).unwrap();
    let w = wrap(
        &older,
        &newer,
        &tablet.p,
        tablet.device.signer(),
        tablet.account.author_ref(),
    )
    .unwrap();
    let wire = bytes(&w).unwrap();
    s.put_blob(
        wrap_blob_key(account, w.to_epoch, &wire, crypto).unwrap(),
        wire,
    );
    s.post(account.0, bytes(&commit).unwrap());
    laptop.sync(&mut s, sample(T)).unwrap();
    pairing_works(&mut s, &mut laptop, &phone);
}

/// The laptop takes the phone out itself, with its own wrap, through the client API.
#[test]
fn pairing_after_the_laptops_own_take_out() {
    let (mut s, phone, mut laptop) = phone_taken_out::<HonestServer>();
    pairing_works(&mut s, &mut laptop, &phone);
}

/// Control for the attacks below: the same steps through the malicious server, no attack.
#[test]
fn pairing_through_the_malicious_server_without_an_attack() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    pairing_works(&mut s, &mut laptop, &phone);
}

/// Same layout as `server::removal_page_key`, without the root and index.
fn manifest_prefix(account: AccountId, device: DeviceId) -> Vec<u8> {
    let mut prefix = b"removal-manifest/".to_vec();
    prefix.extend(account.0);
    prefix.extend(device.0);
    prefix
}

/// The phone's one published manifest page: its key and the page.
fn phone_page(s: &mut MaliciousServer, phone: &TestClient) -> (Vec<u8>, RemovalManifestPage) {
    let keys = s.list_blobs(&manifest_prefix(phone.device.account, phone.device.id));
    let [key] = keys.as_slice() else {
        panic!(
            "expected one manifest page for the phone, found {}",
            keys.len()
        );
    };
    let page = decode_exact(&s.get_blob(key).unwrap()).unwrap();
    (key.clone(), page)
}

/// Pairing fails closed with the "no manifest" error, not with a gap or a shorter history.
fn pairing_refused(s: &mut MaliciousServer, laptop: &mut TestClient) {
    let paired = laptop.try_add_own_device(s, sample(T));
    assert_eq!(paired.err(), Some(CoreError::RemovalManifestUnavailable));
}

/// Serve `page` in place of the phone's honest page.
fn serve_instead(s: &mut MaliciousServer, key: Vec<u8>, page: &RemovalManifestPage) {
    use openmls::prelude::tls_codec::Serialize;
    s.attack(Attack::SwapBlob {
        key,
        with: page.tls_serialize_detached().unwrap(),
    });
}

#[test]
fn a_withheld_removal_manifest_stops_pairing() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    s.attack(Attack::WithholdBlobs {
        prefix: manifest_prefix(phone.device.account, phone.device.id),
    });
    pairing_refused(&mut s, &mut laptop);
}

/// Once the server serves the manifest again, a new pairing attempt works.
#[test]
fn pairing_works_again_once_the_manifest_is_served() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    s.attack(Attack::WithholdBlobs {
        prefix: manifest_prefix(phone.device.account, phone.device.id),
    });
    pairing_refused(&mut s, &mut laptop);
    s.clear_attacks();
    pairing_works(&mut s, &mut laptop, &phone);
}

/// The phone's page with a hash changed. Same author, index and count, so it decodes and passes
/// the page checks; only the seal's root rejects it. The server can't turn the object into
/// "not covered" this way either.
#[test]
fn a_tampered_removal_manifest_is_rejected() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    let (key, mut page) = phone_page(&mut s, &phone);
    page.hashes[0][0] ^= 1;
    serve_instead(&mut s, key, &page);
    pairing_refused(&mut s, &mut laptop);
}

/// A manifest as from a later seal of the same device: every genuine hash is still in it, but
/// it runs past the count of the seal in effect, which stops it.
#[test]
fn a_manifest_from_another_seal_is_rejected() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    let (key, mut page) = phone_page(&mut s, &phone);
    page.hashes.push([7; 32]);
    serve_instead(&mut s, key, &page);
    pairing_refused(&mut s, &mut laptop);
}

/// The phone's genuine hashes, but as a page of another account's device. The page's own
/// account field stops it.
#[test]
fn a_manifest_of_another_account_is_rejected() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    let (key, mut page) = phone_page(&mut s, &phone);
    page.account = AccountId([9; 32]);
    serve_instead(&mut s, key, &page);
    pairing_refused(&mut s, &mut laptop);
}

/// An empty page is refused by the page decoder, so it counts as no manifest.
#[test]
fn an_empty_manifest_page_is_rejected() {
    let (mut s, phone, mut laptop) = phone_taken_out::<MaliciousServer>();
    let (key, mut page) = phone_page(&mut s, &phone);
    page.hashes.clear();
    serve_instead(&mut s, key, &page);
    pairing_refused(&mut s, &mut laptop);
}

/// The three answers of the server-backed fetch, against a seal the reader trusts.
#[test]
fn removal_evidence_has_three_answers() {
    let p = openmls_libcrux_crypto::Provider::default();
    let crypto = p.crypto();
    let (account, device) = (AccountId([1; 32]), DeviceId([2; 16]));
    let hashes = [[3; 32], [4; 32], [5; 32]];
    let manifest = frontier::build(&hashes, crypto).unwrap();
    let seal = RemovalSealRef {
        authored_root: manifest.root(),
        authored_count: manifest.count(),
    };
    let author = |object_hash| VerifiedAuthor {
        account,
        device,
        roster_version: 1,
        object_hash,
    };
    let reader = DeviceId([6; 16]);
    let mut s = HonestServer::default();
    let evidence = |s: &mut HonestServer, seal: &RemovalSealRef, hash| {
        crate::server::removal_evidence(s, reader, &author(hash), seal, crypto)
    };

    assert_eq!(
        evidence(&mut s, &seal, [4; 32]),
        RemovalEvidence::NoEvidence
    );
    crate::server::publish_removal_manifest(&mut s, account, device, &manifest).unwrap();
    let RemovalEvidence::Proven(proof) = evidence(&mut s, &seal, [4; 32]) else {
        panic!("a hash in the manifest is proven");
    };
    frontier::verify(
        &[4; 32],
        seal.authored_root,
        seal.authored_count,
        &proof,
        crypto,
    )
    .unwrap();
    assert_eq!(
        evidence(&mut s, &seal, [8; 32]),
        RemovalEvidence::NotCovered
    );

    // Under a seal the pages don't fit, nothing counts, not even "not covered".
    let shorter = RemovalSealRef {
        authored_root: seal.authored_root,
        authored_count: 2,
    };
    for hash in [[4; 32], [8; 32]] {
        assert_eq!(
            evidence(&mut s, &shorter, hash),
            RemovalEvidence::NoEvidence
        );
    }
}
