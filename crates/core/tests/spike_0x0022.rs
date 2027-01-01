//! GOT-59 T1. Run with cargo test --locked --release -p gotthard-core
//! --test spike_0x0022 -- --ignored --nocapture. Set T1_ROUNDS=100 for
//! repeated timings after the size sweep. No v3 Gotthard formats.
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_libcrux_crypto::Provider;
use openmls_traits::signatures::{Signer, SignerError};
use zeroize::Zeroizing;

const PQ: Ciphersuite = Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87;
const DATA: [u8; 32] = [42; 32];

#[test]
fn live_suite_stays_at_v2() {
    assert_eq!(gotthard_core::GOTTHARD_SUITE as u16, 0x0010);
    assert_eq!(PQ as u16, 0x0022);
    assert!(matches!(
        gotthard_core::check_suite(PQ),
        Err(gotthard_core::CoreError::UnsupportedSuite)
    ));
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[PQ]),
        None,
        None,
        Some(&[CredentialType::Basic]),
    )
}

struct Member {
    provider: Provider,
    seed: Zeroizing<Vec<u8>>,
    identity: CredentialWithKey,
}

impl Signer for Member {
    fn signature_scheme(&self) -> SignatureScheme {
        PQ.signature_algorithm()
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.provider
            .crypto()
            .sign(self.signature_scheme(), data, &self.seed)
            .map_err(SignerError::CryptoError)
    }
}

impl Member {
    fn new(id: u32) -> Self {
        let provider = Provider::new().unwrap();
        let (seed, public) = provider
            .crypto()
            .signature_key_gen(PQ.signature_algorithm())
            .unwrap();
        assert_eq!(seed.len(), 32);
        assert_eq!(public.len(), 2592);
        let mut credential = vec![0; 24];
        credential[20..].copy_from_slice(&id.to_be_bytes());
        let identity = CredentialWithKey {
            credential: BasicCredential::new(credential).into(),
            signature_key: public.into(),
        };
        Self {
            provider,
            seed: Zeroizing::new(seed),
            identity,
        }
    }

    fn package(&self) -> KeyPackage {
        KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(PQ, &self.provider, self, self.identity.clone())
            .unwrap()
            .key_package()
            .clone()
    }
}

fn welcome(bytes: &[u8]) -> Welcome {
    let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .extract()
    else {
        panic!("expected Welcome")
    };
    w
}

fn receive(group: &mut MlsGroup, peer: &Member, bytes: &[u8]) -> ProcessedMessageContent {
    let message = MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    group
        .process_message(&peer.provider, message)
        .unwrap()
        .into_content()
}

// ReInit the whole roster with fresh KeyPackages. Check the last recipient
// through wire decoding, with no out-of-band ratchet tree.
fn reinit(
    creator: &Member,
    members: &[Member],
    mut group: MlsGroup,
    mut joined: MlsGroup,
) -> [usize; 3] {
    let peer = members.last().unwrap();
    let p = &creator.provider;
    let proposal = ReInitProposal::new(
        GroupId::from_slice(&[7; 16]),
        ProtocolVersion::Mls10,
        PQ,
        Extensions::empty(),
    );
    let suspend = group
        .commit_builder()
        .add_proposal(Proposal::re_init(proposal.clone()))
        .load_psks(p.storage())
        .unwrap()
        .build(p.rand(), p.crypto(), creator, |_| true)
        .unwrap()
        .stage_commit(p)
        .unwrap()
        .into_commit()
        .tls_serialize_detached()
        .unwrap();
    group.merge_pending_commit(p).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(commit) = receive(&mut joined, peer, &suspend)
    else {
        panic!("expected ReInit commit")
    };
    joined.merge_staged_commit(&peer.provider, *commit).unwrap();
    assert!(!group.is_active() && !joined.is_active());
    let (mut successor, bundle) = MlsGroup::builder()
        .use_ratchet_tree_extension(true)
        .with_capabilities(capabilities())
        .reinit(group.reinit_info(proposal.clone()).unwrap())
        .build_reinit(
            p,
            creator,
            creator.identity.clone(),
            members.iter().map(Member::package),
        )
        .unwrap();
    let (commit, message, _) = bundle.into_messages();
    let bytes = message.unwrap().tls_serialize_detached().unwrap();
    successor.merge_pending_commit(p).unwrap();
    let other = StagedWelcome::build_from_reinit(
        &peer.provider,
        &MlsGroupJoinConfig::default(),
        welcome(&bytes),
        joined.reinit_info(proposal).unwrap(),
    )
    .unwrap()
    .build()
    .unwrap()
    .into_group(&peer.provider)
    .unwrap();
    assert_eq!(other.members().count(), members.len() + 1);
    assert_eq!(
        successor.epoch_authenticator().as_slice(),
        other.epoch_authenticator().as_slice()
    );
    [
        suspend.len(),
        commit.tls_serialize_detached().unwrap().len(),
        bytes.len(),
    ]
}

// Clock in microseconds, supplied by the native or browser runner.
pub fn group_sample(n: u32, now: &impl Fn() -> f64, successor: bool) -> String {
    let creator = Member::new(0);
    let p = &creator.provider;
    let mut group = MlsGroup::builder()
        .ciphersuite(PQ)
        .use_ratchet_tree_extension(true)
        .with_capabilities(capabilities())
        .build(p, &creator, creator.identity.clone())
        .unwrap();
    let members: Vec<_> = (1..=n).map(Member::new).collect();
    let peer = members.last().unwrap();
    let packages: Vec<_> = members.iter().map(Member::package).collect();
    let kp = packages[0].tls_serialize_detached().unwrap().len();
    let leaf = packages[0]
        .leaf_node()
        .tls_serialize_detached()
        .unwrap()
        .len();
    // add_members forces an UpdatePath. Exclude sender merge and serialization.
    let start = now();
    let (commit, message, _) = group.add_members(p, &creator, &packages).unwrap();
    let commit_us = now() - start;
    group.merge_pending_commit(p).unwrap();
    let bytes = message.tls_serialize_detached().unwrap();
    let start = now();
    let mut joined = StagedWelcome::new_from_welcome(
        &peer.provider,
        &MlsGroupJoinConfig::default(),
        welcome(&bytes),
        None,
    )
    .unwrap()
    .into_group(&peer.provider)
    .unwrap();
    let join_us = now() - start;
    assert_eq!(joined.members().count(), members.len() + 1);
    assert_eq!(
        group.epoch_authenticator().as_slice(),
        joined.epoch_authenticator().as_slice()
    );
    let app = group
        .create_message(p, &creator, &DATA)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let ProcessedMessageContent::ApplicationMessage(plaintext) = receive(&mut joined, peer, &app)
    else {
        panic!("expected application message")
    };
    assert_eq!(plaintext.into_bytes(), DATA);
    let mut row = format!(
        "add {n} {kp} {leaf} {} {} {} {commit_us:.1} {join_us:.1}",
        commit.tls_serialize_detached().unwrap().len(),
        bytes.len(),
        app.len()
    );
    if successor {
        let [suspend, commit, welcome] = reinit(&creator, &members, group, joined);
        row.push_str(&format!(" {suspend} {commit} {welcome}"));
    }
    row
}

// OpenMlsCrypto exposes KEM setup through HPKE. Include setup and export on
// both sides, with no payload encryption, and check the two exported secrets.
pub fn primitives(now: &impl Fn() -> f64) -> String {
    let member = Member::new(0);
    let crypto = member.provider.crypto();
    let mut row = String::from("us");
    macro_rules! time {
        ($expr:expr) => {{
            let start = now();
            let result = $expr;
            row.push_str(&format!(" {:.1}", now() - start));
            result
        }};
    }
    for alg in [SignatureScheme::MLDSA87, SignatureScheme::MLDSA44] {
        let (seed, pk) = time!(crypto.signature_key_gen(alg).unwrap());
        let seed = Zeroizing::new(seed);
        assert_eq!(seed.len(), 32);
        let sig = time!(crypto.sign(alg, &DATA, &seed).unwrap());
        time!(crypto.verify_signature(alg, &DATA, &pk, &sig).unwrap());
        if alg == SignatureScheme::MLDSA87 {
            assert_eq!(sig.len(), 4627);
        }
    }
    let ikm = member.provider.rand().random_array::<64>().unwrap();
    let keys = time!(crypto.derive_hpke_keypair(PQ.hpke_config(), &ikm).unwrap());
    assert_eq!(keys.public.len(), 1568);
    let (enc, sent) = time!(crypto
        .hpke_setup_sender_and_export(PQ.hpke_config(), &keys.public, b"", b"", 48)
        .unwrap());
    assert_eq!(enc.len(), 1568);
    let received = time!(crypto
        .hpke_setup_receiver_and_export(PQ.hpke_config(), &enc, &keys.private, b"", b"", 48)
        .unwrap());
    assert!(sent[..] == received[..]);
    std::hint::black_box(time!(member.package()));
    row
}

#[test]
#[ignore = "release-only upstream feasibility measurements"]
fn spike() {
    let origin = std::time::Instant::now();
    let now = || origin.elapsed().as_secs_f64() * 1e6;
    let _ = primitives(&now);
    println!("us key87 sign87 verify87 key44 sign44 verify44 kem_key encap decap package");
    for _ in 0..100 {
        println!("{}", primitives(&now));
    }
    println!("add N kp leaf commit welcome app commit_us join_us suspend successor_commit successor_welcome");
    // N counts additions, excluding the creator. Bracket the 1 MiB
    // crossings for this fixture and include exactly 100 leaves.
    for n in [2, 10, 50, 68, 69, 96, 97, 99, 100, 120] {
        println!("{}", group_sample(n, &now, true));
    }
    let rounds = std::env::var("T1_ROUNDS").map_or(0, |s| s.parse::<u32>().unwrap());
    for _ in 0..rounds {
        for n in [2, 10, 50, 68, 99, 100, 120] {
            println!("{}", group_sample(n, &now, false));
        }
    }
}
