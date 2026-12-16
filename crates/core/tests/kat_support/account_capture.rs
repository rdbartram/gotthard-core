use super::*;
use crate::kat_support::{
    identity::{Identity, RECOVERY_PUBLIC},
    provider::SeededProvider,
    unhex, Vectors,
};
use tls_codec::Serialize;

#[path = "state.rs"]
mod state;

pub(crate) fn roundtrip_snapshot(
    snapshot: &crate::store::DeviceSnapshot,
    device: DeviceId,
) -> crate::store::RestoredState {
    let p = SeededProvider::new("migration_restore");
    let mut ks = state::FixtureKeyStore::new(&p);
    let mut store = crate::store::StateStore::new(&mut ks, device);
    let sealed = store.seal(None, snapshot, &p).unwrap();
    store.commit(1).unwrap();
    store
        .open(&sealed, p.crypto(), &mut crate::VecSink::default())
        .unwrap()
}

fn cases(v: &mut Vectors) {
    let p = SeededProvider::new("state_account");
    let account = AccountId(p.draw());
    let id = Identity::new();
    let device = Device::fixture_device(account, DeviceId(p.draw()), id.signer);
    let t = 1_700_000_000;
    let now = TimeSample {
        wall_secs: t,
        mono_secs: 1,
        boot_id: p.draw(),
    };
    // The lifetime contributes to the MLS tree hash and hence the epoch authenticator.
    let (live, _) = Account::create_with_lifetime(
        &p,
        &device,
        unhex(RECOVERY_PUBLIC),
        id.code.seal_keypair(account, p.crypto()).unwrap().public,
        now,
        Lifetime::init(t, t + 86400),
    )
    .unwrap();
    let offer = live.start_pairing(&p).unwrap();
    let capture = live.snapshot(b"opaque MLS storage".to_vec()).unwrap();
    v.bytes("first_save", "device", &device.id.0);
    v.bytes(
        "first_save",
        "plaintext",
        &capture.sections.tls_serialize_detached().unwrap(),
    );
    let restored = state::envelope(v, device.id, &capture);
    let account = Account::from_restored(&p, &device, live.id(), restored).unwrap();
    let again = account.snapshot(b"opaque MLS storage".to_vec()).unwrap();
    assert!(again.sections == capture.sections);
    account.cancel_pairing(&offer).unwrap();

    let key = account.current_history_key().unwrap();
    account
        .seal_item(
            key,
            crate::ItemId([0x31; 16]),
            1,
            crate::item::ContentType::Mail,
            b"section six",
            &p,
        )
        .unwrap();
    let manifest = account
        .removal_manifest(device.account, device.id, p.crypto())
        .unwrap();
    let hash = manifest
        .pages(device.account, device.id)
        .next()
        .unwrap()
        .hashes[0];
    v.bytes("authored_index", "object_hash", &hash);
    v.bytes("authored_index", "account", &device.account.0);
    v.bytes(
        "authored_index",
        "section",
        &account.snapshot(Vec::new()).unwrap().sections[5].1,
    );
}

#[test]
fn state_store_capture() {
    Vectors::verify("state_store", cases);
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed state vector"]
fn generate_state_store() {
    Vectors::write("state_store", cases);
}

fn archive_cases(v: &mut Vectors) {
    use crate::authorship::{ciphertext_hash, sign_object, AuthorRef, SignedKind};
    use crate::history::{ArchiveEntry, HistoryKey};
    use crate::{decode_exact, labels, VecSink, PROTOCOL_VERSION};
    use tls_codec::VLByteSlice;

    let p = SeededProvider::new("archive_entry");
    let id = AccountId(p.draw());
    let space = SpaceId(p.draw());
    let space_key = HistoryKey::from_bytes(space, 17, p.draw());
    let account_secret = p.draw();
    let group_info = b"archive fixture group info";
    let setup = SeededProvider::new("archive_account_setup");
    let identity = Identity::new();
    let device_id = DeviceId(setup.draw());
    let device = Device::fixture_device(id, device_id, identity.signer);
    let now = TimeSample {
        wall_secs: 1_700_000_000,
        mono_secs: 1,
        boot_id: [1; 16],
    };
    let (mut account, _) = Account::create(
        &setup,
        &device,
        unhex(RECOVERY_PUBLIC),
        identity
            .code
            .seal_keypair(id, setup.crypto())
            .unwrap()
            .public,
        now,
    )
    .unwrap();
    let epoch = account.epoch();
    let own = crate::history::KeyOrigin::Own;
    let key = HistoryKey::restore(account.id(), epoch, own, account_secret);
    account.history_mut().insert(key);
    let entry = account.seal_archive(&p, &space_key, group_info).unwrap();
    let aad = [
        &PROTOCOL_VERSION.to_be_bytes()[..],
        &id.0,
        &epoch.to_be_bytes(),
        &space.0,
        &space_key.epoch.to_be_bytes(),
    ]
    .concat();
    let info = [
        VLByteSlice(labels::ACCOUNT_ARCHIVE.as_bytes())
            .tls_serialize_detached()
            .unwrap(),
        aad.clone(),
    ]
    .concat();
    let case = "space_history";
    v.text(case, "expect", "ok");
    v.bytes(case, "account_id", &id.0);
    v.bytes(case, "account_key", &account_secret);
    v.bytes(case, "space_id", &space.0);
    v.bytes(case, "space_history_key", space_key.as_bytes());
    v.bytes(case, "group_info", group_info);
    v.bytes(case, "info", &info);
    v.bytes(case, "aad", &aad);
    v.bytes(case, "nonce", &entry.nonce);
    v.bytes(case, "author_public_key", device.public_key());
    v.bytes(
        case,
        "author_signature",
        &entry.author.tls_serialize_detached().unwrap(),
    );
    let mut sink = VecSink::default();
    let mut open = |e: &ArchiveEntry| {
        account.open_archive(
            e,
            id,
            epoch,
            space,
            space_key.epoch,
            now,
            p.crypto(),
            &mut sink,
        )
    };
    let mut frozen: ArchiveEntry =
        decode_exact(&v.sealed(case, &entry.tls_serialize_detached().unwrap())).unwrap();
    let (opened, gi) = open(&frozen).unwrap();
    assert!(opened.as_bytes() == space_key.as_bytes());
    assert_eq!(
        (opened.space, opened.epoch, gi.as_slice()),
        (space, space_key.epoch, group_info.as_slice())
    );
    frozen.ct[0] ^= 1;
    let wrong: ArchiveEntry =
        decode_exact(&v.sealed("ciphertext_bit", &frozen.tls_serialize_detached().unwrap()))
            .unwrap();
    v.error(
        "ciphertext_bit",
        open(&wrong),
        CoreError::AuthorSignatureInvalid,
    );
    // Re-sign the altered ciphertext with the fixture device key to expose the AEAD failure.
    let mut auth_corrupt = wrong;
    auth_corrupt.author = sign_object(
        SignedKind::ArchiveEntry,
        &aad,
        ciphertext_hash(&auth_corrupt.nonce, &auth_corrupt.ct, p.crypto()).unwrap(),
        device.signer(),
        AuthorRef {
            account: id,
            device: device_id,
            roster_version: 0,
        },
        p.crypto(),
    )
    .unwrap()
    .0;
    let auth_corrupt: ArchiveEntry = decode_exact(&v.sealed(
        "authenticated_ciphertext_bit",
        &auth_corrupt.tls_serialize_detached().unwrap(),
    ))
    .unwrap();
    v.error(
        "authenticated_ciphertext_bit",
        open(&auth_corrupt),
        CoreError::HistoryWrapInvalid,
    );

    // Same device and archive payload, now at epoch one of a successor.
    let p = SeededProvider::new("successor_archive");
    let group = SpaceId(p.draw());
    let successor_key = HistoryKey::from_bytes(group, 1, p.draw());
    let (entry, _) = crate::history::seal_archive_with_key(
        &p,
        id,
        Some(group),
        &successor_key,
        &space_key,
        group_info,
        device.signer(),
        account.author_ref(),
    )
    .unwrap();
    let (info, aad) =
        crate::history::archive_info_and_aad(id, Some(group), 1, space, space_key.epoch).unwrap();
    let case = "successor";
    v.text(case, "expect", "ok");
    v.bytes(case, "account_group", &group.0);
    v.bytes(case, "account_key", successor_key.as_bytes());
    v.bytes(case, "info", &info);
    v.bytes(case, "aad", &aad);
    v.sealed(case, &entry.tls_serialize_detached().unwrap());
}

#[test]
fn archive_entry_capture() {
    Vectors::verify("archive_entry", archive_cases);
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed archive entry vector"]
fn generate_archive_entry() {
    Vectors::write("archive_entry", archive_cases);
}
