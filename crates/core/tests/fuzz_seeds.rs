use gotthard_core::{
    account::PairingOffer,
    authorship::{sign_object, AuthorRef, AuthorSig, SignedKind},
    device::Device,
    history::{wrap, ArchiveEntry, HistoryKey, WrappedHistoryKey},
    item::{seal_item, ContentType, SealedItem},
    permissions::{
        content_kind, Assignment, ContentOps, ContentRule, GroupCaps, PendingTakeover, RoleDef,
        SpacePolicy, Subject, TakeoverKind, TenantAnchor, ROLE_ADMIN,
    },
    roster::{RosterView, SignedRoster},
    space::{Space, SpaceRule},
    store::{DeviceSnapshot, KeyStore, SealedState, StateStore},
    AccountId, CoreError, DeviceId, ItemId, RecoveryCode, SpaceId, TimeSample, VecSink,
    GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{sample, HonestServer, InMemoryKeyStore, TestClient};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, OpenMlsProvider};
use std::path::PathBuf;
use tls_codec::Serialize;
use zeroize::Zeroizing;

const FIXED_SPACE: SpaceId = SpaceId([0x10; 32]);
const FIXED_ITEM: ItemId = ItemId([0xAA; 16]);
const FIXED_DEVICE: DeviceId = DeviceId([0x55; 16]);

fn seeds_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fuzz")
        .join("seeds")
}

/// Alternate keystore whose wrapping key differs from `InMemoryKeyStore`'s `TEST_KEY`
/// so the `sealed_state` seed parses cleanly in `SealedState::from_bytes` while
/// `StateStore::open` over `InMemoryKeyStore` reaches AEAD unwrap and still returns `Err`.
struct SeedKeyStore {
    p: Provider,
    counter: std::cell::Cell<u64>,
}

impl SeedKeyStore {
    fn new() -> Self {
        Self {
            p: Provider::new().unwrap(),
            counter: std::cell::Cell::new(0),
        }
    }
}

impl KeyStore for SeedKeyStore {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut nonce = self.p.rand().random_vec(12).unwrap();
        let ct = self
            .p
            .crypto()
            .aead_encrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &[0x11; 16],
                dek,
                &nonce,
                gotthard_core::labels::STATE.as_bytes(),
            )
            .unwrap();
        nonce.extend(ct);
        Ok(nonce)
    }
    fn unwrap(&self, _wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Err(CoreError::Codec)
    }
    fn counter(&self) -> Result<u64, CoreError> {
        Ok(self.counter.get())
    }
    fn advance_counter(&self, to: u64) -> Result<(), CoreError> {
        self.counter.set(to);
        Ok(())
    }
}

#[path = "kat_support/mod.rs"]
#[allow(dead_code)]
mod kat_support;

fn signed_wrap_seed() -> WrappedHistoryKey {
    let p = kat_support::provider::SeededProvider::new("history_wrap");
    let identity = kat_support::identity::Identity::new();
    let older = HistoryKey::from_bytes(FIXED_SPACE, 0, [0x01; 32]);
    let newer = HistoryKey::from_bytes(FIXED_SPACE, 1, [0x11; 32]);
    let author = AuthorRef {
        account: AccountId([1; 32]),
        device: DeviceId([2; 16]),
        roster_version: 0,
    };
    wrap(&older, &newer, &p, &identity.signer, author).unwrap()
}

fn space_policy_seed() -> SpacePolicy {
    let owner = AccountId([0x11; 32]);
    let admin = AccountId([0x22; 32]);
    let agent = FIXED_DEVICE;
    // RFC 8032 test vector 1 public key (valid canonical point).
    let tenant_key = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    let mut policy = SpacePolicy::genesis(
        owner,
        false,
        Some(TenantAnchor {
            tenant_id: [0x77; 32],
            signature_key: tenant_key.to_vec(),
        }),
    )
    .unwrap();
    policy.policy_seq = 1;
    policy.roles.push(RoleDef {
        role_id: 10,
        name: b"bot".to_vec(),
        group_caps: GroupCaps::from_bits(1 << 40),
        content: vec![ContentRule {
            kind: content_kind(ContentType::Mail).to_vec(),
            ops: ContentOps::ANNOTATE,
        }],
    });
    policy.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    policy.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: 10,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    policy.pending = Some(PendingTakeover {
        kind: TakeoverKind::TenantAppointment,
        target: AccountId([0x33; 32]),
        role_id: ROLE_ADMIN,
        policy_seq: 1,
        log_hash: Some([0x99; 32]),
    });
    policy.validate().unwrap();
    policy
}

/// Both objects of a company, signed by its throwaway key.
fn tenant_directory_seeds() -> [(&'static str, Vec<u8>); 2] {
    use gotthard_core::roster::*;
    let p = Provider::default();
    let device = Device::generate(&p, AccountId([0x41; 32])).unwrap();
    let admin = |n: u8| TenantAdmin {
        account: AccountId([n; 32]),
        device: DeviceId([n; 16]),
        signature_key: vec![n; 32],
    };
    let set = TenantAdminSet {
        version: 1,
        admins: vec![admin(1), admin(2)],
    };
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Delayed,
        history: TenantHistoryRelease::TwoAdminsImmediate,
        admin_set_version: 1,
        admin_set_hash: set.hash(p.crypto()).unwrap(),
    };
    let tenant = gotthard_core::TenantId([0x77; 32]);
    let policy = SignedTenantPolicy::sign(tenant, 1, policy, device.signer()).unwrap();
    let set = SignedTenantAdminSet::sign(set, device.signer()).unwrap();
    [
        ("valid_policy.bin", policy.tls_serialize_detached().unwrap()),
        ("valid_admin_set.bin", set.tls_serialize_detached().unwrap()),
    ]
}

#[test]
#[ignore = "run explicitly to regenerate the tenant_directory fuzz seeds"]
fn generate_tenant_directory_seeds() {
    let dir = seeds_dir().join("tenant_directory");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in tenant_directory_seeds() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

/// One entry of each type, signed by a throwaway key.
fn kt_entry_seeds() -> [(&'static str, Vec<u8>); 3] {
    use gotthard_core::{kt::*, roster::*, SpaceId, TenantId};
    let p = Provider::default();
    let device = Device::generate(&p, AccountId([0x41; 32])).unwrap();
    let anchor = |n: u8, predecessor| SealAnchor {
        device: DeviceId([n; 16]),
        account_group: SpaceId([0x22; 32]),
        account_epoch: 5,
        group_info_hash: [0x33; 32],
        history_seal_hash: [0x44; 32],
        predecessor,
        replaces: 0,
        after_epoch: 8,
        after_root: [9; 32],
        kt_seq: 2,
        signature: [0x55; 64],
    };
    let account = AccountKtValue {
        kt_seq: 4,
        roster_version: 1,
        roster_hash: [0x66; 32],
        installed: InstalledKt {
            kt_seq: 3,
            from_set_seq: Some(2),
        },
        pending: Some(PendingKt {
            roster_hash: [0x77; 32],
            kind: PendingKind::Expiry,
            set_seq: 4,
        }),
        anchors: vec![anchor(1, None), anchor(2, Some((SpaceId([0x21; 32]), 9)))],
        transition: KtTransition::PendingSet,
    };
    let tenant = TenantId([0x77; 32]);
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Delayed,
        history: TenantHistoryRelease::AfterDelay,
        admin_set_version: 0,
        admin_set_hash: [0; 32],
    };
    let policy = SignedTenantPolicy::sign(tenant, 1, policy, device.signer()).unwrap();
    let keys =
        TenantEnrolmentAnchor::new(tenant, device.public_key().to_vec(), vec![2; 1216]).unwrap();
    let value = TenantKtValue::sign(
        KT_DIRECTORY_ORIGIN,
        &keys,
        1,
        &policy,
        device.signer(),
        p.crypto(),
    )
    .unwrap();
    let retired = KtTombstone::for_account(KT_DIRECTORY_ORIGIN, 0, &account, &device).unwrap();
    [
        ("valid_account.bin", KtEntry::Account(account)),
        ("valid_tenant.bin", KtEntry::Tenant(value)),
        ("valid_retired.bin", KtEntry::Retired(retired)),
    ]
    .map(|(name, entry)| (name, entry.encode().unwrap()))
}

#[test]
#[ignore = "run explicitly to regenerate the kt_entry fuzz seeds"]
fn generate_kt_entry_seeds() {
    let dir = seeds_dir().join("kt_entry");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in kt_entry_seeds() {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
#[ignore = "run explicitly to regenerate the kt_checkpoint fuzz seed"]
fn generate_kt_checkpoint_seed() {
    use gotthard_core::kt::{
        base64, decode_note, key_id, verify_checkpoint, EpochRoot, QuorumPolicy, WitnessKey,
    };
    use openmls_traits::signatures::Signer;

    // Deterministic RFC 8032 test keys 1–3 matching fuzz/fuzz_targets/kt_checkpoint.rs
    // and vectors/kt_checkpoint.json so the seed reaches and passes signature verification.
    let p = kat_support::provider::SeededProvider::new("kt_checkpoint");
    let id = kat_support::identity::Identity::new();
    let log_signer = &id.signer;
    let own_signer = id
        .code
        .bind(
            &kat_support::unhex(kat_support::identity::RECOVERY_PUBLIC),
            p.crypto(),
        )
        .unwrap();
    let ext_seed: [u8; 32] =
        kat_support::unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .try_into()
            .unwrap();
    let ext_pub =
        kat_support::unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let ext_signer = RecoveryCode::parse(
        &kat_support::identity::reference_printable(&ext_seed, p.crypto()),
        p.crypto(),
    )
    .unwrap()
    .bind(&ext_pub, p.crypto())
    .unwrap();

    let origin = "gotthard.ch/kt-dir/v1";
    let own_name = "witness.gotthard.ch/v1";
    let ext_name = "ext1.example/v1";
    let time: u64 = 1_765_843_200;

    let leaf = EpochRoot {
        akd_epoch: 7,
        root: [0x11; 32],
        logged_at: time,
    };
    let root = leaf.leaf_hash(p.crypto()).unwrap();
    let text = format!("{origin}\n1\n{}\n", base64::encode(&root));

    let log_kid = key_id(origin, 0x01, log_signer.public(), p.crypto()).unwrap();
    let own_kid = key_id(own_name, 0x04, own_signer.public(), p.crypto()).unwrap();
    let ext_kid = key_id(ext_name, 0x04, ext_signer.public(), p.crypto()).unwrap();

    let mut log_raw = log_kid.to_vec();
    log_raw.extend_from_slice(&log_signer.sign(text.as_bytes()).unwrap());
    let log_line = format!("— {origin} {}\n", base64::encode(&log_raw));

    let mut own_raw = own_kid.to_vec();
    own_raw.extend_from_slice(&time.to_be_bytes());
    own_raw.extend_from_slice(
        &own_signer
            .sign(format!("cosignature/v1\ntime {time}\n{text}").as_bytes())
            .unwrap(),
    );
    let own_line = format!("— {own_name} {}\n", base64::encode(&own_raw));

    let mut ext_raw = ext_kid.to_vec();
    ext_raw.extend_from_slice(&(time + 5).to_be_bytes());
    ext_raw.extend_from_slice(
        &ext_signer
            .sign(format!("cosignature/v1\ntime {}\n{text}", time + 5).as_bytes())
            .unwrap(),
    );
    let ext_line = format!("— {ext_name} {}\n", base64::encode(&ext_raw));

    let note_bytes = format!("{text}\n{log_line}{own_line}{ext_line}").into_bytes();
    let decoded = decode_note(&note_bytes).unwrap();
    assert_eq!(decoded.encode().as_bytes(), note_bytes.as_slice());

    let policy = QuorumPolicy::new(
        WitnessKey {
            name: own_name.to_owned(),
            ed25519: own_signer.public().to_vec(),
        },
        vec![WitnessKey {
            name: ext_name.to_owned(),
            ed25519: ext_signer.public().to_vec(),
        }],
        1,
        1,
    )
    .unwrap();
    verify_checkpoint(&decoded, origin, log_signer.public(), &policy, p.crypto()).unwrap();

    let dir = seeds_dir().join("kt_checkpoint");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("valid_note.bin"), note_bytes).unwrap();
}

#[test]
#[ignore = "run explicitly to regenerate the space_policy fuzz seed"]
fn generate_space_policy_seed() {
    let dir = seeds_dir().join("space_policy");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("valid_policy.bin"),
        space_policy_seed().tls_serialize_detached().unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "run explicitly to regenerate the signed wrap fuzz seed"]
fn generate_signed_wrap_seed() {
    std::fs::write(
        seeds_dir().join("wrapped_history_key/valid_wrap.bin"),
        signed_wrap_seed().tls_serialize_detached().unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "explicitly regenerates the sealed snapshot seed"]
fn generate_sealed_state_seed() {
    let base = seeds_dir();
    let (alice, _) = TestClient::first_device(&mut HonestServer::default(), sample(1000));
    // sealed_state (valid header for FIXED_DEVICE, wrapped under SeedKeyStore)
    let mut seed_ks = SeedKeyStore::new();
    let mut seed_store = StateStore::new(&mut seed_ks, FIXED_DEVICE);
    let mut snap = alice.account.snapshot(vec![1, 2, 3]).unwrap();
    snap.sections[2].1 = vec![[0x10u8; 32], [0x20; 32]]
        .tls_serialize_detached()
        .unwrap();
    let sealed_state_bytes = seed_store.seal(None, &snap, &alice.p).unwrap();
    let sealed_state_dir = base.join("sealed_state");
    std::fs::create_dir_all(&sealed_state_dir).unwrap();
    std::fs::write(
        sealed_state_dir.join("valid_state.bin"),
        &sealed_state_bytes,
    )
    .unwrap();
}

#[test]
#[ignore = "explicitly regenerates the complete snapshot seed"]
fn generate_snapshot_sections_seed() {
    let base = seeds_dir();
    // The complete snapshot, including a heartbeat sender, an active space and a signed veto.
    let mut server2 = HonestServer::default();
    let (mut multi, _) = TestClient::first_device(&mut server2, sample(1_000));
    let mut second = multi.add_own_device(&mut server2, sample(1_100));
    let hb = second.account.heartbeat(&second.p, sample(1_150)).unwrap();
    multi.account.process(&multi.p, &hb, sample(1_160)).unwrap();
    let at = sample(1_200 + gotthard_core::DEVICE_EXPIRY_SECS);
    let mut sink = VecSink::default();
    let expiry_proposal = multi
        .account
        .expire_at_once(&multi.p, second.device.id, at, &mut sink)
        .unwrap();
    let expiry_hash = expiry_proposal.hash(multi.p.crypto()).unwrap();
    multi
        .account
        .roster()
        .deny_pending(
            expiry_hash,
            multi.device.signer(),
            at,
            multi.p.crypto(),
            &mut sink,
        )
        .unwrap();
    multi.account.roster().effective(TimeSample {
        wall_secs: 1_200,
        mono_secs: 200,
        boot_id: [2; 16],
    });
    let space2 =
        Space::create(&multi.p, &multi.device, SpaceRule::default(), sample(1_200)).unwrap();
    let mut snap2 = multi
        .account
        .snapshot_with_spaces(vec![0xDE, 0xAD, 0xBE, 0xEF], &[&space2])
        .unwrap();
    // The standalone parser corpus has no protected side-store backend.
    // Represent a device with no indexed objects, alongside its signed veto.
    snap2.sections[5].1 = 0u32.to_be_bytes().to_vec();
    snap2.sections[2].1 = vec![[0x11u8; 32], [0x22; 32]]
        .tls_serialize_detached()
        .unwrap();
    let sections_dir = base.join("snapshot_sections");
    std::fs::create_dir_all(&sections_dir).unwrap();
    std::fs::write(
        sections_dir.join("valid_scoped.bin"),
        snap2.sections.tls_serialize_detached().unwrap(),
    )
    .unwrap();
    // The envelope fixture below deliberately uses opaque dummy MLS bytes.
    // Its canonical empty table exercises that format without an inventory loader.
    snap2.sections[7].1 = vec![0];
    std::fs::write(
        sections_dir.join("valid_snapshot.bin"),
        snap2.sections.tls_serialize_detached().unwrap(),
    )
    .unwrap();
    // T11b r1 (review m3): the same snapshot with a roster view that holds a tenant-immediate
    // install, so section 2 carries its trailing optional field (and a zero matured count).
    let mut snap3 = DeviceSnapshot::from_sections(snap2.sections.clone());
    let view_state = tenant_installed_view(&multi.p).encode_state().unwrap();
    for (tag, bytes) in &mut snap3.sections {
        if *tag == gotthard_core::store::ROSTER_VIEW {
            *bytes = view_state.clone();
        }
        // The donor account's saved vetoes and activity belong to its own roster: none here.
        if *tag == gotthard_core::store::PENDING_VETO_STATE {
            *bytes = vec![0, 0, 0, 0, 0]; // no vetoes, no seen ids, no activity groups
        }
    }
    std::fs::write(
        sections_dir.join("tenant_install.bin"),
        snap3.sections.tls_serialize_detached().unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "run manually to regenerate fuzz/seeds fixtures"]
fn generate_fuzz_seeds() {
    let base = seeds_dir();
    let p = Provider::new().unwrap();

    // ids
    let ids_dir = base.join("ids");
    std::fs::create_dir_all(&ids_dir).unwrap();
    std::fs::write(ids_dir.join("item_id.bin"), [0xAAu8; 16]).unwrap();
    std::fs::write(ids_dir.join("space_id.bin"), [0xBBu8; 32]).unwrap();

    // pairing_offer_parse binary seed
    let offer_bytes: Vec<u8> = (0u8..96).collect();
    let offer = PairingOffer::from_bytes(&offer_bytes).unwrap();
    std::fs::write(
        base.join("pairing_offer_parse").join("valid_offer.bin"),
        offer.to_bytes().as_slice(),
    )
    .unwrap();

    // sealed_item (sealed with key [0x11; 32], distinct from harness key [0x22; 32])
    let h0 = HistoryKey::from_bytes(FIXED_SPACE, 0, [0x11; 32]);
    let seed_dev = Device::generate(&p, AccountId([0x44; 32])).unwrap();
    let sealed = seal_item(
        &h0,
        FIXED_ITEM,
        1,
        ContentType::Mail,
        b"gotthard-seed",
        seed_dev.signer(),
        AuthorRef {
            account: seed_dev.account,
            device: seed_dev.id,
            roster_version: 0,
        },
        &p,
    )
    .unwrap();
    let sealed_dir = base.join("sealed_item");
    std::fs::create_dir_all(&sealed_dir).unwrap();
    std::fs::write(
        sealed_dir.join("valid_item.bin"),
        sealed.tls_serialize_detached().unwrap(),
    )
    .unwrap();

    generate_signed_wrap_seed();
    generate_space_policy_seed();
    generate_kt_checkpoint_seed();

    // archive_entry
    let entry = ArchiveEntry {
        version_tag: PROTOCOL_VERSION,
        space: FIXED_SPACE,
        space_epoch: 3,
        account_epoch: 1,
        nonce: [0x24; 12],
        ct: vec![0x5A; 64],
        author: AuthorSig {
            account: AccountId([0x55; 32]),
            device: FIXED_DEVICE,
            roster_version: 0,
            sig: vec![0x66; 64],
        },
    };
    let archive_dir = base.join("archive_entry");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::write(
        archive_dir.join("valid_entry.bin"),
        entry.tls_serialize_detached().unwrap(),
    )
    .unwrap();

    // welcome (real MLS Welcome from Space::add_person)
    let mut server = HonestServer::default();
    let (alice, _) = TestClient::first_device(&mut server, sample(1_000));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(1_000));

    // signed_roster: a genesis in the current wire format.
    let (mut g, _) = TestClient::first_device(&mut server, sample(1_000));
    let genesis = g.account.roster().history().next().unwrap().clone();
    let roster_dir = base.join("signed_roster");
    std::fs::create_dir_all(&roster_dir).unwrap();
    std::fs::write(
        roster_dir.join("valid_genesis.bin"),
        genesis.tls_serialize_detached().unwrap(),
    )
    .unwrap();
    let mut space =
        Space::create(&alice.p, &alice.device, SpaceRule::default(), sample(1_000)).unwrap();
    let bob_kp = bob.device.key_package(&bob.p).unwrap();
    let commit = space
        .add_person(
            &alice.p,
            &alice.device,
            alice.account.author_ref().roster_version,
            bob.account.roster(),
            vec![bob_kp],
            sample(1_000),
        )
        .unwrap();
    let welcome = commit.welcome.expect("add_person emits Welcome");
    let welcome_dir = base.join("welcome");
    std::fs::create_dir_all(&welcome_dir).unwrap();
    std::fs::write(welcome_dir.join("valid_welcome.bin"), &welcome).unwrap();

    generate_sealed_state_seed();
    generate_snapshot_sections_seed();

    // author_sig
    let (author_sig, _) = sign_object(
        SignedKind::Item,
        b"gotthard-author-seed-aad",
        [0x77u8; 32],
        alice.device.signer(),
        AuthorRef {
            account: alice.device.account,
            device: alice.device.id,
            roster_version: 0,
        },
        alice.p.crypto(),
    )
    .unwrap();
    let author_sig_dir = base.join("author_sig");
    std::fs::create_dir_all(&author_sig_dir).unwrap();
    std::fs::write(
        author_sig_dir.join("valid_author_sig.bin"),
        author_sig.tls_serialize_detached().unwrap(),
    )
    .unwrap();
}

#[test]
fn committed_fuzz_seeds_are_valid() {
    let base = seeds_dir();
    let p = Provider::new().unwrap();
    let crypto = p.crypto();

    let frontier_bytes = |file| std::fs::read(base.join("removal_manifest").join(file)).unwrap();
    let page: gotthard_core::frontier::RemovalManifestPage =
        gotthard_core::decode_exact(&frontier_bytes("valid_page.bin")).unwrap();
    let proof = gotthard_core::decode_exact(&frontier_bytes("valid_proof.bin")).unwrap();
    let manifest = gotthard_core::frontier::build(&page.hashes, crypto).unwrap();
    gotthard_core::frontier::verify(
        &page.hashes[2],
        manifest.root(),
        manifest.count(),
        &proof,
        crypto,
    )
    .unwrap();

    // signed_roster
    let roster_bytes = std::fs::read(base.join("signed_roster/valid_genesis.bin")).unwrap();
    let signed: SignedRoster = gotthard_core::decode_exact(&roster_bytes).unwrap();
    assert_eq!(signed.tls_serialize_detached().unwrap(), roster_bytes);
    RosterView::genesis(signed, crypto).unwrap();

    // recovery_code_parse
    let code_txt =
        std::fs::read_to_string(base.join("recovery_code_parse/valid_code.txt")).unwrap();
    RecoveryCode::parse(&code_txt, crypto).unwrap();

    // pairing_offer_parse
    let offer_txt =
        std::fs::read_to_string(base.join("pairing_offer_parse/valid_offer.txt")).unwrap();
    PairingOffer::from_printable(&offer_txt).unwrap();
    let offer_bin = std::fs::read(base.join("pairing_offer_parse/valid_offer.bin")).unwrap();
    let offer = PairingOffer::from_bytes(&offer_bin).unwrap();
    assert_eq!(offer.to_bytes().as_slice(), offer_bin.as_slice());

    // ids
    let item_bin = std::fs::read(base.join("ids/item_id.bin")).unwrap();
    assert_eq!(
        gotthard_core::decode_exact::<ItemId>(&item_bin)
            .unwrap()
            .tls_serialize_detached()
            .unwrap(),
        item_bin
    );
    let space_bin = std::fs::read(base.join("ids/space_id.bin")).unwrap();
    assert_eq!(
        gotthard_core::decode_exact::<SpaceId>(&space_bin)
            .unwrap()
            .tls_serialize_detached()
            .unwrap(),
        space_bin
    );

    // sealed_item
    let item_wire = std::fs::read(base.join("sealed_item/valid_item.bin")).unwrap();
    let decoded_item: SealedItem = gotthard_core::decode_exact(&item_wire).unwrap();
    assert_eq!(decoded_item.tls_serialize_detached().unwrap(), item_wire);
    assert_eq!(decoded_item.header.space, FIXED_SPACE);
    assert_eq!(decoded_item.header.item, FIXED_ITEM);

    // wrapped_history_key
    let wrap_wire = std::fs::read(base.join("wrapped_history_key/valid_wrap.bin")).unwrap();
    let decoded_wrap: WrappedHistoryKey = gotthard_core::decode_exact(&wrap_wire).unwrap();
    assert_eq!(decoded_wrap.tls_serialize_detached().unwrap(), wrap_wire);
    assert_eq!(decoded_wrap, signed_wrap_seed());

    // archive_entry
    let arch_wire = std::fs::read(base.join("archive_entry/valid_entry.bin")).unwrap();
    let decoded_arch: ArchiveEntry = gotthard_core::decode_exact(&arch_wire).unwrap();
    assert_eq!(decoded_arch.tls_serialize_detached().unwrap(), arch_wire);

    // welcome
    let welcome_wire = std::fs::read(base.join("welcome/valid_welcome.bin")).unwrap();
    let welcome: MlsMessageIn = gotthard_core::decode_exact(&welcome_wire).unwrap();
    assert!(matches!(welcome.extract(), MlsMessageBodyIn::Welcome(_)));
    let dev = Device::generate(&p, AccountId([0x33; 32])).unwrap();
    assert!(Space::join(
        &p,
        &dev,
        &welcome_wire,
        &mut std::collections::BTreeMap::new(),
        sample(1_000)
    )
    .is_err());

    // sealed_state
    let state_wire = std::fs::read(base.join("sealed_state/valid_state.bin")).unwrap();
    let parsed_state = SealedState::from_bytes(&state_wire, FIXED_DEVICE).unwrap();
    assert_eq!(parsed_state.counter(), 1);
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, FIXED_DEVICE);
    assert!(store
        .open(&state_wire, crypto, &mut VecSink::default())
        .is_err());

    // snapshot_sections
    let sections_wire = std::fs::read(base.join("snapshot_sections/valid_snapshot.bin")).unwrap();
    let snapshot =
        DeviceSnapshot::from_sections(gotthard_core::decode_exact(&sections_wire).unwrap());
    let envelope = store.seal(None, &snapshot, &p).unwrap();
    let restored = store
        .open(&envelope, crypto, &mut VecSink::default())
        .unwrap();
    assert_eq!(restored.mls.as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(
        restored
            .pending_requests()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [[0x11; 32], [0x22; 32]]
    );

    // snapshot_sections with a tenant install (T11b r1, review m3)
    let tenant_wire = std::fs::read(base.join("snapshot_sections/tenant_install.bin")).unwrap();
    let tenant_snapshot =
        DeviceSnapshot::from_sections(gotthard_core::decode_exact(&tenant_wire).unwrap());
    assert_eq!(
        tenant_snapshot.sections.tls_serialize_detached().unwrap(),
        tenant_wire
    );
    let mut tenant_ks = InMemoryKeyStore::new().unwrap();
    let mut tenant_store = StateStore::new(&mut tenant_ks, FIXED_DEVICE);
    let envelope = tenant_store.seal(None, &tenant_snapshot, &p).unwrap();
    tenant_store
        .open(&envelope, crypto, &mut VecSink::default())
        .unwrap();

    // author_sig
    let author_sig_wire = std::fs::read(base.join("author_sig/valid_author_sig.bin")).unwrap();
    let decoded_author_sig: AuthorSig = gotthard_core::decode_exact(&author_sig_wire).unwrap();
    assert_eq!(
        decoded_author_sig.tls_serialize_detached().unwrap(),
        author_sig_wire
    );
    assert_eq!(decoded_author_sig.sig.len(), 64);

    // space_policy
    let policy_wire = std::fs::read(base.join("space_policy/valid_policy.bin")).unwrap();
    let decoded_policy = SpacePolicy::decode(&policy_wire).unwrap();
    assert_eq!(
        decoded_policy.tls_serialize_detached().unwrap(),
        policy_wire
    );
    assert_eq!(decoded_policy, space_policy_seed());

    // tenant_directory
    let read = |name: &str| std::fs::read(base.join("tenant_directory").join(name)).unwrap();
    let policy: gotthard_core::roster::SignedTenantPolicy =
        gotthard_core::decode_exact(&read("valid_policy.bin")).unwrap();
    let set: gotthard_core::roster::SignedTenantAdminSet =
        gotthard_core::decode_exact(&read("valid_admin_set.bin")).unwrap();
    assert_eq!(
        policy.policy.admin_set_hash,
        set.set.hash(Provider::default().crypto()).unwrap()
    );

    // kt_entry
    for (name, fresh) in kt_entry_seeds() {
        let wire = std::fs::read(base.join("kt_entry").join(name)).unwrap();
        let entry = gotthard_core::kt::KtEntry::decode(&wire).unwrap();
        assert_eq!(entry.encode().unwrap(), wire);
        // Same type and version as the generator makes today. Keys and signatures differ.
        assert_eq!((wire.len(), &wire[..3]), (fresh.len(), &fresh[..3]));
    }

    // kt_checkpoint (seed matches RFC 8032 test keys 1–3 in fuzz/fuzz_targets/kt_checkpoint.rs
    // so libFuzzer reaches and exercises full Ed25519 signature verification)
    let note_wire = std::fs::read(base.join("kt_checkpoint/valid_note.bin")).unwrap();
    let decoded_note = gotthard_core::kt::decode_note(&note_wire).unwrap();
    assert_eq!(decoded_note.encode().as_bytes(), note_wire.as_slice());
    let kt_log_pk = kat_support::unhex(kat_support::identity::DEVICE_PUBLIC);
    let kt_own_pk = kat_support::unhex(kat_support::identity::RECOVERY_PUBLIC);
    let kt_ext_pk =
        kat_support::unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let kt_policy = gotthard_core::kt::QuorumPolicy::new(
        gotthard_core::kt::WitnessKey {
            name: "witness.gotthard.ch/v1".to_owned(),
            ed25519: kt_own_pk,
        },
        vec![gotthard_core::kt::WitnessKey {
            name: "ext1.example/v1".to_owned(),
            ed25519: kt_ext_pk,
        }],
        1,
        1,
    )
    .unwrap();
    gotthard_core::kt::verify_checkpoint(
        &decoded_note,
        "gotthard.ch/kt-dir/v1",
        &kt_log_pk,
        &kt_policy,
        crypto,
    )
    .unwrap();
}

/// A roster view that installed a tenant-signed roster at once (GOT-42 G4, T11b).
fn tenant_installed_view(p: &Provider) -> RosterView {
    use gotthard_core::roster::*;
    let account = AccountId::random(p.rand()).unwrap();
    let make = || Device::generate(p, account).unwrap();
    let (a, b, fresh, user, tenant) = (make(), make(), make(), make(), make());
    let entry = |d: &Device| RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: 1_000,
    };
    let genesis = DeviceRoster {
        version_tag: gotthard_core::PROTOCOL_VERSION,
        account,
        version: 0,
        prev: [0; 32],
        devices: vec![entry(&a), entry(&b)],
        recovery_signers: vec![
            RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: user.public_key().to_vec(),
                threshold: 1,
                tenant_policy: None,
            },
            RecoverySigner {
                kind: RecoverySignerKind::TenantRecovery,
                signature_key: tenant.public_key().to_vec(),
                threshold: 1,
                tenant_policy: Some(TenantRecoveryPolicy {
                    account_access: TenantAccountAccess::Immediate,
                    history: TenantHistoryRelease::TwoAdminsImmediate,
                    admin_set_version: 1,
                    admin_set_hash: [0x5a; 32],
                }),
            },
        ],
        recovery_seal_key: vec![1; 1216],
        tenant_seal_key: Some(vec![2; 1216]),
        recovery_mode: Default::default(),
        removals: Vec::new(),
    }
    .sign(a.signer(), SignerKind::Device)
    .unwrap();
    let mut next = genesis.roster.clone();
    next.version = 1;
    next.prev = genesis.hash(p.crypto()).unwrap();
    next.devices = vec![entry(&fresh)];
    let mut removals: Vec<RemovalSeal> = genesis
        .roster
        .devices
        .iter()
        .map(RemovalSeal::unsealed)
        .collect();
    removals.sort_by_key(|r| r.device);
    next.removals = removals;
    let installed = next.sign(tenant.signer(), SignerKind::Recovery).unwrap();
    let mut view = RosterView::genesis(genesis, p.crypto()).unwrap();
    view.effective(sample(1_000));
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(installed, sample(1_001), p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    view
}
