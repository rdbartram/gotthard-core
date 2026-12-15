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
        None,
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
