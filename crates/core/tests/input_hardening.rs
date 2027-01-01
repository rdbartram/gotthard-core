//! Regression tests for GOT-44-F1 input hardening (AGY-01, AGY-04, AGY-05, AGY-12).
use gotthard_core::{
    decode_exact,
    device::Device,
    recovery::{
        complete_recovery, is_single_account_group_info, observe_recovery, open_immediate_seal,
        seal_account_for_recovery, start_recovery,
    },
    roster::{
        ChangeReason, DeviceRoster, RecoverySigner, RecoverySignerKind, RosterEntry, RosterView,
        SignedRoster, SignerKind, NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    space::{Space, SpaceRule},
    AccountId, AdmissionReason, CoreError, DeviceId, SpaceId, TimeSample, VecSink, GOTTHARD_SUITE,
    PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::{
    messages::group_info::{GroupInfo, VerifiableGroupInfo},
    prelude::{
        tls_codec::{
            Deserialize, SecretVLBytes, Serialize, TlsSerialize, TlsSize, VLByteSlice, VLBytes,
        },
        Ciphersuite, EncryptedGroupSecrets, Extension, Extensions, ExternalPubExtension, GroupId,
        HpkeCiphertext, HpkePublicKey, KeyPackage, LeafNodeParameters, MlsGroup,
        MlsGroupCreateConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsCrypto, OpenMlsProvider,
        ParentNode, MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY,
    },
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{
    signatures::Signer,
    storage::{traits as storage_traits, StorageProvider, CURRENT_VERSION},
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeConfig, HpkeKeyPair, KemOutput,
        SignatureScheme as TraitSigScheme,
    },
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[path = "support/live_account.rs"]
mod live_account;

const T: u64 = 100_000;
// AGY-01 / RUSTSEC-2026-0331, two layers (GOT-41 T1 r1, I1): the end-to-end tests below send
// real signed messages with a 1-byte parent key through the public paths; the unit tests in
// wire::parent_key_tests check each call site of check_parent_node.
const HYBRID_LEN: usize = 1184 + 32;

fn allow() -> SpaceRule {
    SpaceRule::default()
}

fn clocks(wall_secs: u64, mono_secs: u64, boot: u8) -> TimeSample {
    TimeSample {
        wall_secs,
        mono_secs,
        boot_id: [boot; 16],
    }
}

/// All 8 canonical compressed Ed25519 small-order points (orders 1, 2, 4, 8),
/// plus non-canonical `y >= p` and non-canonical `(0, +/-1)` sign-bit encodings.
const WEAK_ED25519_KEYS: [[u8; 32]; 12] = [
    // i = 0: order 1 (identity, (0, 1))
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // i = 1: order 8 (+x1, y1)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    // i = 2: order 4 (-sqrt(-1), 0)
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // i = 3: order 8 (+x1, -y1)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // i = 4: order 2 (0, -1)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // i = 5: order 8 (-x1, -y1)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    // i = 6: order 4 (+sqrt(-1), 0)
    [0x00; 32],
    // i = 7: order 8 (-x1, y1)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    // Non-canonical sign=1 for (0, 1)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Non-canonical sign=1 for (0, -1)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    // Non-canonical y = p (reduces to 0)
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Non-canonical y = p + 1 (reduces to 1)
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Re-sign a `VerifiableGroupInfo` after mutating its extensions.
fn resign_group_info(
    gi: &VerifiableGroupInfo,
    extensions: Extensions<GroupInfo>,
    signer: &impl Signer,
) -> Vec<u8> {
    // Extract signer leaf index from the serialized GroupInfo wire format:
    // GroupContext || Extensions || ConfirmationTag || uint32 signer || Signature
    let gi_bytes = gi.tls_serialize_detached().unwrap();
    let mut rest = gi_bytes.as_slice();
    let gc = openmls::prelude::GroupContext::tls_deserialize(&mut rest).unwrap();
    let _old_ext = Extensions::<GroupInfo>::tls_deserialize(&mut rest).unwrap();
    let confirmation_tag = openmls::prelude::ConfirmationTag::tls_deserialize(&mut rest).unwrap();
    let signer_idx = openmls::prelude::LeafNodeIndex::tls_deserialize(&mut rest).unwrap();

    #[derive(TlsSize, TlsSerialize)]
    struct SignContent<'a> {
        label: VLByteSlice<'a>,
        content: VLByteSlice<'a>,
    }

    #[derive(TlsSize, TlsSerialize)]
    struct GroupInfoTbsWire {
        group_context: openmls::prelude::GroupContext,
        extensions: Extensions<GroupInfo>,
        confirmation_tag: openmls::prelude::ConfirmationTag,
        signer: openmls::prelude::LeafNodeIndex,
    }

    let tbs = GroupInfoTbsWire {
        group_context: gc,
        extensions,
        confirmation_tag,
        signer: signer_idx,
    };
    let tbs_bytes = tbs.tls_serialize_detached().unwrap();
    let sign_content = SignContent {
        label: VLByteSlice(b"MLS 1.0 GroupInfoTBS"),
        content: VLByteSlice(&tbs_bytes),
    };
    let sig_bytes = signer
        .sign(&sign_content.tls_serialize_detached().unwrap())
        .unwrap();

    let mut out = vec![0x00, 0x01, 0x00, 0x04]; // MLS 1.0, WireFormat::MlsGroupInfo
    out.extend_from_slice(&tbs_bytes);
    let sig_vl = VLBytes::from(sig_bytes);
    out.extend_from_slice(&sig_vl.tls_serialize_detached().unwrap());
    out
}

/// Clone a `Provider` by copying its `MemoryStorage` map.
fn clone_provider(src: &Provider) -> Provider {
    let dst = Provider::default();
    *dst.storage().values.write().unwrap() = src.storage().values.read().unwrap().clone();
    dst
}

/// Wrapper around `openmls_libcrux_crypto::Provider` that substitutes a 1-byte
/// HPKE public key on the `target_call`-th `derive_hpke_keypair` invocation.
/// This lets OpenMLS itself construct a cryptographically valid MLS `Commit`
/// (with matching `parent_hash`, `tree_hash`, `confirmation_tag`, and AEAD
/// framing) whose `UpdatePathNode` below a receiver's LCA carries a short key.
struct PoisonCrypto<'a> {
    inner: &'a openmls_libcrux_crypto::CryptoProvider,
    calls: AtomicUsize,
    target_call: usize,
}

impl OpenMlsCrypto for PoisonCrypto<'_> {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        self.inner.supports(ciphersuite)
    }
    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.inner.supported_ciphersuites()
    }
    fn hkdf_extract(
        &self,
        hash_type: HashType,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_extract(hash_type, salt, ikm)
    }
    fn hmac(
        &self,
        hash_type: HashType,
        key: &[u8],
        message: &[u8],
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hmac(hash_type, key, message)
    }
    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.inner.hkdf_expand(hash_type, prk, info, okm_len)
    }
    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.hash(hash_type, data)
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
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }
    fn signature_key_gen(&self, alg: TraitSigScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.inner.signature_key_gen(alg)
    }
    fn verify_signature(
        &self,
        alg: TraitSigScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.inner.verify_signature(alg, data, pk, signature)
    }
    fn sign(&self, alg: TraitSigScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.inner.sign(alg, data, key)
    }
    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner.hpke_seal(config, pk_r, info, aad, ptxt)
    }
    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner.hpke_open(config, input, sk_r, info, aad)
    }
    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        self.inner.hpke_setup_sender_and_export(
            config,
            pk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }
    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        self.inner.hpke_setup_receiver_and_export(
            config,
            enc,
            sk_r,
            info,
            exporter_context,
            exporter_length,
        )
    }
    fn derive_hpke_keypair(
        &self,
        config: HpkeConfig,
        ikm: &[u8],
    ) -> Result<HpkeKeyPair, CryptoError> {
        let mut kp = self.inner.derive_hpke_keypair(config, ikm)?;
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == self.target_call {
            kp.public = vec![0x42];
        }
        Ok(kp)
    }
}

struct PoisonProvider<'a> {
    provider: &'a Provider,
    crypto: PoisonCrypto<'a>,
}

impl<'a> PoisonProvider<'a> {
    fn new(provider: &'a Provider, target_call: usize) -> Self {
        Self {
            provider,
            crypto: PoisonCrypto {
                inner: provider.crypto(),
                calls: AtomicUsize::new(0),
                target_call,
            },
        }
    }
}

impl<'a> OpenMlsProvider for PoisonProvider<'a> {
    type CryptoProvider = PoisonCrypto<'a>;
    type RandProvider = <Provider as OpenMlsProvider>::RandProvider;
    type StorageProvider = <Provider as OpenMlsProvider>::StorageProvider;

    fn storage(&self) -> &Self::StorageProvider {
        self.provider.storage()
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        self.provider.rand()
    }
}

fn parent_key_len(parent: &ParentNode) -> usize {
    let encoded = parent.tls_serialize_detached().unwrap();
    let mut rest = encoded.as_slice();
    VLBytes::tls_deserialize(&mut rest)
        .unwrap()
        .as_slice()
        .len()
}

/// Produce a cryptographically valid MLS Commit (and optional post-merge GroupInfo)
/// from `sender_provider` in a 3-leaf group where leaf 0 is the sender, Parent 1
/// (below leaf 4's LCA) has a 1-byte encryption key, and Parent 3 (root) + all
/// leaves have valid 1216-byte encryption keys.
fn build_short_parent_commit_and_group_info(
    sender_provider: &Provider,
    sender_device: &Device,
    group_id: SpaceId,
) -> (Vec<u8>, Vec<u8>) {
    // OpenMLS derives UpdatePath parent keys with a rayon par_iter. On a one-thread pool
    // the derivations run in path order, so the substituted call always lands on the same
    // node (GOT-41 T1 r1, I1): the first derivation is Parent 1, below leaf 4's LCA, and it
    // gets the 1-byte key. No retry: if OpenMLS changes the order the test fails loudly.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    {
        const PARENT_1_DERIVATION: usize = 0;
        let cloned = clone_provider(sender_provider);
        let mut group = MlsGroup::load(cloned.storage(), &GroupId::from_slice(&group_id.0))
            .unwrap()
            .unwrap();
        let poison = PoisonProvider::new(&cloned, PARENT_1_DERIVATION);
        let bundle = pool
            .install(|| {
                group.self_update(
                    &poison,
                    sender_device.signer(),
                    LeafNodeParameters::default(),
                )
            })
            .unwrap();
        let commit_bytes = bundle.into_commit().tls_serialize_detached().unwrap();
        group.merge_pending_commit(&cloned).unwrap();
        let tree = group.export_ratchet_tree();
        let parent_lens: Vec<usize> = tree.parents().map(parent_key_len).collect();
        if parent_lens.len() >= 2 && parent_lens[0] == 1 && parent_lens[1] == HYBRID_LEN {
            // Export GroupInfo using the unpoisoned provider so external_pub is valid 1216 B.
            let gi = group
                .export_group_info(cloned.crypto(), sender_device.signer(), true)
                .unwrap()
                .tls_serialize_detached()
                .unwrap();
            return (commit_bytes, gi);
        }
    }
    panic!("the one-thread derivation order no longer puts the 1-byte key on Parent 1");
}

// ---------------------------------------------------------------------------
// AGY-01 path 1: short or missing external_pub in GroupInfo
// ---------------------------------------------------------------------------

#[test]
fn agy01_short_external_pub_in_group_info_rejected_without_panic() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(T));
    let account = alice.device.account;

    // Legitimate Space GroupInfo signed by Alice's real listed device.
    let space = Space::create(&alice.p, &alice.device, allow(), sample(T)).unwrap();
    let space_gi_bytes = space.export_group_info(&alice.p, &alice.device).unwrap();
    let MlsMessageBodyIn::GroupInfo(space_gi) = decode_exact::<MlsMessageIn>(&space_gi_bytes)
        .unwrap()
        .extract()
    else {
        panic!("expected GroupInfo");
    };

    // Replace Extension::ExternalPub with a 1-byte key and re-sign with Alice's real signer.
    let mut short_ext = space_gi.extensions().clone();
    short_ext
        .add_or_replace(Extension::ExternalPub(ExternalPubExtension::new(
            HpkePublicKey::from(vec![0x42]),
        )))
        .unwrap();
    let short_space_gi = resign_group_info(&space_gi, short_ext, alice.device.signer());

    // Also test a GroupInfo with ExternalPub completely removed.
    let mut missing_ext = space_gi.extensions().clone();
    missing_ext.remove(openmls::prelude::ExtensionType::ExternalPub);
    let missing_space_gi = resign_group_info(&space_gi, missing_ext, alice.device.signer());

    // Recover onto a new device so Alice's new provider does NOT hold the group yet.
    let start = clocks(1_000_000, 100, 2);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        2,
    );
    let (mut recovered, _) =
        TestClient::recover(&mut server, &code, account, start, complete).unwrap();
    let mut dir = BTreeMap::from([(account, recovered.account.roster().clone())]);

    // On main, short_space_gi panics inside libcrux-kem (`range end index 1184 out of range`).
    assert_eq!(
        Space::rejoin_external(
            &recovered.p,
            &recovered.device,
            &short_space_gi,
            &mut dir,
            complete
        )
        .err(),
        Some(CoreError::Codec)
    );
    assert_eq!(
        Space::rejoin_external(
            &recovered.p,
            &recovered.device,
            &missing_space_gi,
            &mut dir,
            complete
        )
        .err(),
        Some(CoreError::Codec)
    );

    // Also verify complete_recovery rejects a short external_pub in the account GroupInfo.
    let acct_gi_bytes = alice.account.export_group_info(&alice.p).unwrap();
    let MlsMessageBodyIn::GroupInfo(acct_gi) = decode_exact::<MlsMessageIn>(&acct_gi_bytes)
        .unwrap()
        .extract()
    else {
        panic!("expected GroupInfo");
    };
    let mut short_acct_ext = acct_gi.extensions().clone();
    short_acct_ext
        .add_or_replace(Extension::ExternalPub(ExternalPubExtension::new(
            HpkePublicKey::from(vec![0x42]),
        )))
        .unwrap();
    let short_acct_gi = resign_group_info(&acct_gi, short_acct_ext, alice.device.signer());

    let p_new = Provider::default();
    let d_new = Device::generate(&p_new, account).unwrap();
    let chain: Vec<SignedRoster> = alice.account.roster().history().cloned().collect();
    let (signed_next, _) = start_recovery(&p_new, &code, &chain, &d_new, start).unwrap();
    let mut rec_view = observe_recovery(
        &chain,
        signed_next,
        start,
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    assert_eq!(
        complete_recovery(
            &p_new,
            &d_new,
            &mut rec_view,
            &[],
            &short_acct_gi,
            alice.account.id(),
            alice.account.epoch(),
            complete
        )
        .err(),
        Some(CoreError::Codec)
    );
}

// ---------------------------------------------------------------------------
// AGY-01 path 2: short ParentNode encryption key in 3+ leaf RatchetTree
// ---------------------------------------------------------------------------

#[test]
fn agy01_short_parent_node_in_ratchet_tree_rejected_without_panic() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    let (mut charlie, charlie_code) = TestClient::first_device(&mut server, sample(T));

    // Create a 3-leaf Space: leaf 0 = Alice, leaf 2 = Bob, leaf 4 = Charlie.
    let space_id = alice.create_space(&mut server, allow());
    alice
        .add_person(&mut server, space_id, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(T)).unwrap();
    alice
        .add_person(&mut server, space_id, charlie.device.account)
        .unwrap();
    bob.sync(&mut server, sample(T)).unwrap();
    charlie.sync(&mut server, sample(T)).unwrap();

    // Build a valid 3-leaf GroupInfo whose Parent 1 encryption key is 1 byte
    // (all 3 leaf keys and external_pub are valid 1216-byte X-Wing keys).
    let (_commit, poisoned_gi) =
        build_short_parent_commit_and_group_info(&alice.p, &alice.device, space_id);

    // Recover Charlie onto a new device and try to rejoin the 3-leaf Space from poisoned_gi.
    // On main, Parent 1 is on the external committer's copath -> panics in libcrux-kem!
    let start = clocks(1_000_000, 100, 3);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        3,
    );
    let (mut charlie_new, _) = TestClient::recover(
        &mut server,
        &charlie_code,
        charlie.device.account,
        start,
        complete,
    )
    .unwrap();
    let mut dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
        (charlie.device.account, charlie_new.account.roster().clone()),
    ]);
    assert_eq!(
        Space::rejoin_external(
            &charlie_new.p,
            &charlie_new.device,
            &poisoned_gi,
            &mut dir,
            complete
        )
        .err(),
        Some(CoreError::Codec)
    );

    // Also test a 3+ leaf Welcome whose encrypted ratchet tree carries a 1-byte ParentNode key.
    let (mut dave, _) = TestClient::first_device(&mut server, sample(T));
    let dave_kp = dave.device.key_package(&dave.p).unwrap();
    // Deterministic (GOT-41 T1 r1, I1): one-thread pool, first parent derivation poisoned.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let cloned = clone_provider(&alice.p);
    let mut group = MlsGroup::load(cloned.storage(), &GroupId::from_slice(&space_id.0))
        .unwrap()
        .unwrap();
    let poison = PoisonProvider::new(&cloned, 0);
    let (_, welcome, _) = pool
        .install(|| {
            group.add_members(
                &poison,
                alice.device.signer(),
                std::slice::from_ref(&dave_kp),
            )
        })
        .unwrap();
    group.merge_pending_commit(&cloned).unwrap();
    assert!(
        group
            .export_ratchet_tree()
            .parents()
            .any(|p| parent_key_len(p) == 1),
        "the Welcome's tree must carry a 1-byte ParentNode key"
    );
    let poisoned_welcome = welcome.tls_serialize_detached().unwrap();
    let mut dave_dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
        (charlie.device.account, charlie.account.roster().clone()),
        (dave.device.account, dave.account.roster().clone()),
    ]);
    assert_eq!(
        Space::join(
            &dave.p,
            &dave.device,
            &poisoned_welcome,
            &mut dave_dir,
            sample(T)
        )
        .err(),
        Some(CoreError::Codec)
    );
}

// ---------------------------------------------------------------------------
// AGY-01 path 3: short UpdatePath parent key in 3+ leaf Space & Account
// ---------------------------------------------------------------------------

#[test]
fn agy01_short_update_path_parent_key_rejected_in_space_and_account() {
    // --- Part A: 3-leaf Space ---
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    let (mut charlie, _) = TestClient::first_device(&mut server, sample(T));

    let space_id = alice.create_space(&mut server, allow());
    alice
        .add_person(&mut server, space_id, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(T)).unwrap();
    alice
        .add_person(&mut server, space_id, charlie.device.account)
        .unwrap();
    bob.sync(&mut server, sample(T)).unwrap();
    charlie.sync(&mut server, sample(T)).unwrap();

    let (poison_space_commit, _) =
        build_short_parent_commit_and_group_info(&alice.p, &alice.device, space_id);

    let mut dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
        (charlie.device.account, charlie.account.roster().clone()),
    ]);
    let charlie_space = charlie.spaces.get_mut(&space_id).unwrap();
    let epoch_before = charlie_space.epoch();

    // On main, Charlie accepts the commit (installing the 1-byte Parent 1 key) and then
    // panics in libcrux-kem on Charlie's very next self_update!
    assert_eq!(
        charlie_space.process(&charlie.p, &poison_space_commit, &mut dir, sample(T + 1)),
        Err(CoreError::Codec)
    );
    assert_eq!(charlie_space.epoch(), epoch_before);
    // Live Space storage (including Alice's receive ratchet) was untouched by the trial rejection:
    // an honest commit from Alice at the same epoch still succeeds, and Charlie can self_update.
    let honest_alice = alice
        .spaces
        .get_mut(&space_id)
        .unwrap()
        .self_update(&alice.p, &alice.device, &mut dir, sample(T + 1))
        .unwrap();
    charlie_space
        .process(&charlie.p, &honest_alice.commit, &mut dir, sample(T + 1))
        .unwrap();
    assert_eq!(charlie_space.epoch(), epoch_before + 1);
    let honest = charlie_space
        .self_update(&charlie.p, &charlie.device, &mut dir, sample(T + 2))
        .unwrap();
    assert_eq!(charlie_space.epoch(), epoch_before + 2);
    assert!(!honest.commit.is_empty());

    // --- Part B: 3-leaf Account ---
    let mut acct_server = HonestServer::default();
    let (mut d1, _) = TestClient::first_device(&mut acct_server, sample(T));
    let mut d2 = d1.add_own_device(&mut acct_server, sample(T + 1));
    let mut d3 = d1.add_own_device(&mut acct_server, sample(T + 2));
    d2.sync(&mut acct_server, sample(T + 3)).unwrap();
    d3.sync(&mut acct_server, sample(T + 3)).unwrap();
    // Leaf 0 = d1, leaf 2 = d2, leaf 4 = d3.
    let acct_id = d1.account.id();
    let (poison_acct_commit, _) =
        build_short_parent_commit_and_group_info(&d1.p, &d1.device, acct_id);

    let acct_epoch_before = d3.account.epoch();
    // On main, d3 accepts the commit (installing the 1-byte Parent 1 key) and then
    // panics in libcrux-kem on d3's very next self_update!
    assert_eq!(
        d3.account
            .process(&d3.p, &poison_acct_commit, sample(T + 4)),
        Err(CoreError::Codec)
    );
    assert_eq!(d3.account.epoch(), acct_epoch_before);
    // d3's live Account group remains healthy and can self_update without panic.
    let honest_acct = d3.account.self_update(&d3.p, sample(T + 5)).unwrap();
    assert_eq!(d3.account.epoch(), acct_epoch_before + 1);
    assert!(!honest_acct.commit.is_empty());
}

// ---------------------------------------------------------------------------
// AGY-04: Space::rejoin_external & complete_recovery leaf auth + GroupId check
// ---------------------------------------------------------------------------

#[test]
fn agy04_rejoin_external_rejects_unauthenticated_leaf_and_existing_group_id() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));

    let space_id = alice.create_space(&mut server, allow());
    alice
        .add_person(&mut server, space_id, bob.device.account)
        .unwrap();
    bob.sync(&mut server, sample(T)).unwrap();

    // 1. Unauthenticated attacker creates a fresh device claiming Alice's AccountId
    //    and exports a self-signed GroupInfo with a brand-new GroupId.
    let attacker_p = Provider::default();
    let attacker_dev = Device::generate(&attacker_p, alice.device.account).unwrap();
    let _live = live_account::live_account(&attacker_dev);
    let forged_new_space = Space::create(&attacker_p, &attacker_dev, allow(), sample(T)).unwrap();
    let forged_new_gi = forged_new_space
        .export_group_info(&attacker_p, &attacker_dev)
        .unwrap();

    let mut dir = BTreeMap::from([(alice.device.account, alice.account.roster().clone())]);
    // On main, rejoin_external accepted forged_new_gi because it checked only AccountId!
    assert_eq!(
        Space::rejoin_external(
            &alice.p,
            &alice.device,
            &forged_new_gi,
            &mut dir,
            sample(T + 1)
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // 2. Existing GroupId collision (even with a legitimate GroupInfo from Alice's own
    //    device, AND with an attacker-forged GroupInfo colliding with live space_id):
    //    must refuse with ExternalJoinNotAllowed without overwriting live storage!
    let legit_gi = alice
        .spaces
        .get(&space_id)
        .unwrap()
        .export_group_info(&alice.p, &alice.device)
        .unwrap();
    let mut both_dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
    ]);
    assert_eq!(
        Space::rejoin_external(
            &alice.p,
            &alice.device,
            &legit_gi,
            &mut both_dir,
            sample(T + 1)
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );

    // Attacker creates a 1-leaf group with GroupId == space_id (exact AGY-04 PoC),
    // carrying the exact SpaceRule GroupContext extensions.
    let space_exts = Extensions::from_vec(vec![
        Extension::RequiredCapabilities(openmls::prelude::RequiredCapabilitiesExtension::new(
            &[openmls::prelude::ExtensionType::Unknown(0xF0A1)],
            &[],
            &[],
        )),
        Extension::Unknown(0xF0A1, openmls::prelude::UnknownExtension(vec![1])),
    ])
    .unwrap();
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(GOTTHARD_SUITE)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .capabilities(
            openmls::prelude::Capabilities::builder()
                .credentials(vec![openmls::prelude::CredentialType::Basic])
                .ciphersuites(vec![GOTTHARD_SUITE])
                .extensions(vec![openmls::prelude::ExtensionType::Unknown(0xF0A1)])
                .build(),
        )
        .with_group_context_extensions(space_exts)
        .build();
    let colliding_group = MlsGroup::new_with_group_id(
        &attacker_p,
        attacker_dev.signer(),
        &cfg,
        GroupId::from_slice(&space_id.0),
        attacker_dev.credential_with_key(),
    )
    .unwrap();
    let colliding_gi = colliding_group
        .export_group_info(attacker_p.crypto(), attacker_dev.signer(), true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    assert_eq!(
        Space::rejoin_external(
            &alice.p,
            &alice.device,
            &colliding_gi,
            &mut both_dir,
            sample(T + 1)
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );

    // Live Space S must still be intact and able to process Bob's subsequent commit!
    let bob_commit = bob
        .spaces
        .get_mut(&space_id)
        .unwrap()
        .self_update(&bob.p, &bob.device, &mut both_dir, sample(T + 2))
        .unwrap();
    alice
        .spaces
        .get_mut(&space_id)
        .unwrap()
        .process(&alice.p, &bob_commit.commit, &mut both_dir, sample(T + 2))
        .unwrap();

    // 3. Same checks in recovery::complete_recovery:
    //    (a) forged account GroupInfo with unlisted key rejected;
    //    (b) colliding existing GroupId rejected without overwriting storage.
    let start = clocks(1_000_000, 100, 4);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        4,
    );
    let p_new = Provider::default();
    let d_new = Device::generate(&p_new, alice.device.account).unwrap();
    let chain: Vec<SignedRoster> = alice.account.roster().history().cloned().collect();
    let (signed_next, _) = start_recovery(&p_new, &code, &chain, &d_new, start).unwrap();
    let mut rec_view = observe_recovery(
        &chain,
        signed_next.clone(),
        start,
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();

    // (a) Forged account GroupInfo signed by attacker_dev (not in Alice's roster history).
    assert_eq!(
        complete_recovery(
            &p_new,
            &d_new,
            &mut rec_view,
            &[],
            &forged_new_gi,
            forged_new_space.id(),
            forged_new_space.epoch(),
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // (b) Legitimate account GroupInfo succeeds once on p_new, then refuses a second
    //     call on the same provider because the GroupId already exists in storage!
    let legit_acct_gi = alice.account.export_group_info(&alice.p).unwrap();
    let legit_acct_id = alice.account.id();
    let legit_acct_epoch = alice.account.epoch();
    let mut rec_view_ok = observe_recovery(
        &chain,
        signed_next.clone(),
        start,
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    let (_recovered_acct, _commits) = complete_recovery(
        &p_new,
        &d_new,
        &mut rec_view_ok,
        &[],
        &legit_acct_gi,
        legit_acct_id,
        legit_acct_epoch,
        complete,
    )
    .unwrap();
    let mut rec_view_dup = observe_recovery(
        &chain,
        signed_next,
        start,
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    assert_eq!(
        complete_recovery(
            &p_new,
            &d_new,
            &mut rec_view_dup,
            &[],
            &legit_acct_gi,
            legit_acct_id,
            legit_acct_epoch,
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );
}

// ---------------------------------------------------------------------------
// AGY-05: Space::join must not burn KeyPackageBundle on failed Welcome
// ---------------------------------------------------------------------------

#[test]
fn agy05_space_join_failed_welcome_does_not_burn_key_package() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (mut bob, _) = TestClient::first_device(&mut server, sample(T));
    let (charlie, _) = TestClient::first_device(&mut server, sample(T));

    // Alice publishes one KeyPackage.
    let alice_kp: KeyPackage = alice.device.key_package(&alice.p).unwrap();
    let alice_kp_ref = alice_kp.hash_ref(alice.p.crypto()).unwrap();

    // Bob (known) invites Alice to Space B using alice_kp.
    let mut bob_space = Space::create(&bob.p, &bob.device, allow(), sample(T)).unwrap();
    let mut alice_view_for_bob = alice.account.roster().clone();
    let bob_commit = bob_space
        .add_person(
            &bob.p,
            &bob.device,
            bob.account.author_ref().roster_version,
            &mut alice_view_for_bob,
            vec![alice_kp.clone()],
            sample(T),
        )
        .unwrap();
    let genuine_welcome = bob_commit.welcome.expect("Welcome for Alice");

    // 1. Unauthenticated malicious server sends a minimal garbage Welcome naming
    //    Alice's KeyPackageRef before Bob's genuine Welcome arrives.
    let mut garbage_welcome_bytes = vec![0x00, 0x01, 0x00, 0x03]; // MLS 1.0, Welcome
    garbage_welcome_bytes.extend_from_slice(&u16::from(GOTTHARD_SUITE).to_be_bytes());
    let fake_egs = EncryptedGroupSecrets::new(
        alice_kp_ref,
        HpkeCiphertext {
            kem_output: vec![0x01].into(),
            ciphertext: vec![0x02].into(),
        },
    );
    let secrets_vec = vec![fake_egs].tls_serialize_detached().unwrap();
    garbage_welcome_bytes.extend_from_slice(&secrets_vec);
    let fake_egi = VLBytes::from(vec![0x03]).tls_serialize_detached().unwrap();
    garbage_welcome_bytes.extend_from_slice(&fake_egi);
    // Sanity check it decodes as a Welcome.
    assert!(matches!(
        decode_exact::<MlsMessageIn>(&garbage_welcome_bytes)
            .unwrap()
            .extract(),
        MlsMessageBodyIn::Welcome(_)
    ));

    let mut dir = BTreeMap::from([
        (alice.device.account, alice.account.roster().clone()),
        (bob.device.account, bob.account.roster().clone()),
    ]);
    assert!(matches!(
        Space::join(
            &alice.p,
            &alice.device,
            &garbage_welcome_bytes,
            &mut dir,
            sample(T)
        ),
        Err(CoreError::Mls(_))
    ));

    // 2. Also test a cryptographically valid Welcome from Charlie (not in Alice's
    //    RosterDirectory -> fails admission with UnknownAccount) does not burn alice_kp.
    let mut charlie_space = Space::create(&charlie.p, &charlie.device, allow(), sample(T)).unwrap();
    let mut alice_view_for_charlie = alice.account.roster().clone();
    let charlie_commit = charlie_space
        .add_person(
            &charlie.p,
            &charlie.device,
            charlie.account.author_ref().roster_version,
            &mut alice_view_for_charlie,
            vec![alice_kp],
            sample(T),
        )
        .unwrap();
    let denied_welcome = charlie_commit.welcome.expect("Welcome from Charlie");
    assert_eq!(
        Space::join(
            &alice.p,
            &alice.device,
            &denied_welcome,
            &mut dir,
            sample(T)
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount))
    );

    // 3. Bob's genuine Welcome MUST still succeed (on main, alice_kp was already deleted!).
    let joined = Space::join(
        &alice.p,
        &alice.device,
        &genuine_welcome,
        &mut dir,
        sample(T),
    )
    .expect("genuine Welcome must succeed after rejected Welcomes");
    assert_eq!(joined.id(), bob_space.id());

    // 4. Once joined, replaying the genuine Welcome fails (KeyPackage was consumed on commit).
    assert!(Space::join(
        &alice.p,
        &alice.device,
        &genuine_welcome,
        &mut dir,
        sample(T)
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// AGY-12: reject small-order & non-canonical Ed25519 signature keys
// ---------------------------------------------------------------------------

#[test]
fn agy12_small_order_ed25519_keys_rejected() {
    let p = Provider::default();
    let real_dev = Device::generate(&p, AccountId::random(p.rand()).unwrap()).unwrap();
    let (rec_code, rec_pk) = gotthard_core::generate_recovery_key(&p).unwrap();
    let seal_pk = rec_code
        .seal_keypair(real_dev.account, p.crypto())
        .unwrap()
        .public;

    // Forged signature (R = identity point [1, 0..0], S = [0; 32]) verifies under
    // libcrux-ed25519 for the identity public key A = [1, 0..0] on EVERY message!
    let mut identity_sig = vec![0u8; 64];
    identity_sig[0] = 1;

    // 1. Every weak / non-canonical Ed25519 key is rejected in DeviceRoster (both as
    //    a device signature_key and as a recovery_signer signature_key).
    for weak in WEAK_ED25519_KEYS {
        let roster_weak_dev = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account: real_dev.account,
            version: 0,
            prev: [0; 32],
            devices: vec![RosterEntry {
                device: DeviceId::random(p.rand()).unwrap(),
                signature_key: weak.to_vec(),
                added_at: T,
            }],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: rec_pk.clone(),
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key: seal_pk.clone(),
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        };
        let forged_genesis = SignedRoster {
            roster: roster_weak_dev,
            reason: ChangeReason::Revoke,
            signer_kind: SignerKind::Device,
            signer_key: weak.to_vec(),
            signature: identity_sig.clone(),
        };
        // On main, for weak == identity ([1, 0..0]), RosterView::genesis returns Ok(...)!
        assert_eq!(
            RosterView::genesis(forged_genesis, p.crypto()).err(),
            Some(CoreError::Codec),
            "weak device key {weak:02x?} must be rejected"
        );

        // Weak recovery_signer key signed by a real device must also fail with Codec.
        let roster_weak_rec = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account: real_dev.account,
            version: 0,
            prev: [0; 32],
            devices: vec![RosterEntry {
                device: real_dev.id,
                signature_key: real_dev.public_key().to_vec(),
                added_at: T,
            }],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: weak.to_vec(),
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key: seal_pk.clone(),
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        };
        let signed_weak_rec = roster_weak_rec
            .sign(real_dev.signer(), SignerKind::Device)
            .unwrap();
        assert_eq!(
            RosterView::genesis(signed_weak_rec, p.crypto()).err(),
            Some(CoreError::Codec),
            "weak recovery key {weak:02x?} must be rejected"
        );
    }

    // 2. RecoveryCode::bind rejects weak expected_public keys.
    assert_eq!(
        rec_code.bind(&WEAK_ED25519_KEYS[0], p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );

    // 3. A GroupInfo ratchet tree containing a leaf with the identity Ed25519 key
    //    is rejected at decode_group_info (check_ratchet_tree) with CoreError::Codec.
    let _live = live_account::live_account(&real_dev);
    let space = Space::create(&p, &real_dev, allow(), sample(T)).unwrap();
    let gi_bytes = space.export_group_info(&p, &real_dev).unwrap();
    // Replace real_dev.public_key() (32 bytes) inside the serialized GroupInfo's
    // RatchetTree leaf with the identity point [1, 0..0]. (Because decode_group_info
    // runs check_ratchet_tree before signature verification, this directly exercises
    // the leaf signature-key check in check_ratchet_tree.)
    let pk = real_dev.public_key();
    let pos = gi_bytes
        .windows(pk.len())
        .position(|w| w == pk)
        .expect("leaf signature key must appear in serialized GroupInfo");
    let mut weak_gi = gi_bytes.clone();
    weak_gi[pos..pos + 32].copy_from_slice(&WEAK_ED25519_KEYS[0]);
    // On main, is_single_account_group_info returns Ok(true) for the weak leaf key!
    assert_eq!(
        is_single_account_group_info(&weak_gi, real_dev.account),
        Err(CoreError::Codec)
    );
}

// ---------------------------------------------------------------------------
// Fix round 1 (m1): GroupInfo signer leaf policy (normal vs scoped recovery)
// ---------------------------------------------------------------------------

#[test]
fn m1_group_info_signer_leaf_policy_normal_and_recovery() {
    let mut server = HonestServer::default();
    let (d1, code1) = TestClient::first_device(&mut server, sample(T));
    let account = d1.device.account;

    // Create 4 standalone personal spaces (not archived on server) signed by d1 (roster v0),
    // plus d1's account GroupInfo (signed by d1, roster v0).
    let s_normal = Space::create(&d1.p, &d1.device, allow(), sample(T)).unwrap();
    let gi_d1_normal = s_normal.export_group_info(&d1.p, &d1.device).unwrap();

    let s_rec = Space::create(&d1.p, &d1.device, allow(), sample(T)).unwrap();
    let gi_d1_rec = s_rec.export_group_info(&d1.p, &d1.device).unwrap();

    let s_after_update = Space::create(&d1.p, &d1.device, allow(), sample(T)).unwrap();
    let gi_d1_after_update = s_after_update.export_group_info(&d1.p, &d1.device).unwrap();

    // Recovery #1: v0 ([d1]) -> v1 ([d2]), installed by SignerKind::Recovery.
    let t1_start = clocks(1_000_000, 100, 10);
    let t1_done = clocks(
        t1_start.wall_secs + RECOVERY_DELAY_SECS,
        t1_start.mono_secs + RECOVERY_DELAY_SECS,
        10,
    );
    let (mut d2, _code2) =
        TestClient::recover(&mut server, &code1, account, t1_start, t1_done).unwrap();

    // (a) Normal rejoin: signer removed by recovery -> rejected with KeyNotInRoster.
    let mut dir_v1 = BTreeMap::from([(account, d2.account.roster().clone())]);
    assert_eq!(
        Space::rejoin_external(&d2.p, &d2.device, &gi_d1_normal, &mut dir_v1, t1_done).err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // (b) Recovery-rejoin: signer (d1) in immediate predecessor roster (v0) AND current
    //     roster (v1) installed by SignerKind::Recovery -> accepted.
    let (mut rejoined_s_rec, _ext_commit) = Space::rejoin_external_for_recovery(
        &d2.p,
        &d2.device,
        &gi_d1_rec,
        s_rec.id(),
        s_rec.epoch(),
        &mut dir_v1,
        t1_done,
    )
    .expect("recovery-rejoin with predecessor signer under Recovery roster must succeed");
    assert_eq!(rejoined_s_rec.id(), s_rec.id());

    // Export a 2-leaf GroupInfo from rejoined_s_rec BEFORE removing d1:
    // leaf 0 = d1 (removed by recovery, only in history), leaf 1 = d2 (current roster, SIGNER).
    let gi_d2_signer_d1_history = rejoined_s_rec.export_group_info(&d2.p, &d2.device).unwrap();

    // Remove d1 from rejoined_s_rec so leaf 0 becomes blank and leaf 1 (d2) is the sole signer.
    let mut d2_view_v1 = d2.account.roster().clone();
    rejoined_s_rec
        .sync_person(
            &d2.p,
            &d2.device,
            d2.account.author_ref().roster_version,
            &mut d2_view_v1,
            vec![],
            t1_done,
        )
        .unwrap();
    let gi_blank_leaf0_d2_signer = rejoined_s_rec.export_group_info(&d2.p, &d2.device).unwrap();

    // Let the recovered device's sensitive index backfill mature on both local
    // clocks before pairing. The extra roster edge keeps the post-update
    // signer restriction under test.
    let t2 = clocks(
        t1_done.wall_secs + RECOVERY_DELAY_SECS + 10,
        t1_done.mono_secs + RECOVERY_DELAY_SECS + 10,
        10,
    );
    d2.sync(&mut server, t2).unwrap();
    let d3 = d2.try_add_own_device(&mut server, t2).unwrap();
    let d3_p_blank = clone_provider(&d3.p);
    let mut dir_v2 = BTreeMap::from([(account, d2.account.roster().clone())]);

    // Normal rejoin accepts a GroupInfo whose SIGNER (d2, leaf 1) is in the current roster
    // while a non-signer leaf (d1, leaf 0) matches only trusted roster history (v0).
    let (d3_joined, _) =
        Space::rejoin_external(&d3.p, &d3.device, &gi_d2_signer_d1_history, &mut dir_v2, t2)
            .expect(
                "normal rejoin must accept current-roster signer with history-only non-signer leaf",
            );
    assert_eq!(d3_joined.id(), s_rec.id());

    // Normal rejoin also preserves signer LeafNodeIndex across blank leaf slots (blank leaf 0, signer leaf 1).
    let (d3_joined_blank, _) = Space::rejoin_external(
        &d3_p_blank,
        &d3.device,
        &gi_blank_leaf0_d2_signer,
        &mut dir_v2,
        t2,
    )
    .expect("normal rejoin must preserve signer leaf index across blank slots");
    assert_eq!(d3_joined_blank.id(), s_rec.id());

    // (c) Recovery-rejoin after one more roster device-signed update -> rejected.
    assert_eq!(
        Space::rejoin_external_for_recovery(
            &d2.p,
            &d2.device,
            &gi_d1_after_update,
            s_after_update.id(),
            s_after_update.epoch(),
            &mut dir_v2,
            t2
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // Also verify that even a signer in the IMMEDIATE predecessor is rejected by
    // rejoin_external_for_recovery when the current roster was NOT installed by Recovery:
    // d3 exports a GroupInfo before d2 revokes d3 ([d2], SignerKind::Device).
    let s_d3 = Space::create(&d3.p, &d3.device, allow(), t2).unwrap();
    let gi_d3_v2 = s_d3.export_group_info(&d3.p, &d3.device).unwrap();
    let t3 = clocks(
        t2.wall_secs + NEW_DEVICE_COOL_OFF_SECS + 10,
        t2.mono_secs + NEW_DEVICE_COOL_OFF_SECS + 10,
        10,
    );
    let mut view_v3 = d2.account.roster().clone();
    let mut next_v3 = view_v3.effective(t3).clone();
    next_v3.version += 1;
    next_v3.prev = view_v3
        .history()
        .last()
        .unwrap()
        .hash(d2.p.crypto())
        .unwrap();
    next_v3.removals =
        removal_fixture::empty_index_drops(&next_v3, |e| e.device != d2.device.id, d2.p.crypto());
    next_v3.devices.retain(|entry| entry.device == d2.device.id);
    let signed_v3 = next_v3
        .sign(d2.device.signer(), SignerKind::Device)
        .unwrap();
    let _ = view_v3.apply(signed_v3, t3, d2.p.crypto()).unwrap();
    let t3_done = clocks(
        t3.wall_secs + RECOVERY_DELAY_SECS,
        t3.mono_secs + RECOVERY_DELAY_SECS,
        10,
    );
    assert_eq!(view_v3.effective(t3_done).devices.len(), 1);
    assert_eq!(view_v3.effective(t3_done).devices[0].device, d2.device.id);
    let mut dir_v3 = BTreeMap::from([(account, view_v3)]);
    assert_eq!(
        Space::rejoin_external_for_recovery(
            &d2.p,
            &d2.device,
            &gi_d3_v2,
            s_d3.id(),
            s_d3.epoch(),
            &mut dir_v3,
            t3_done
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // (d) Recovery-rejoin with signer TWO versions back while current roster IS Recovery:
    //     Use a fresh second recovery from v1 ([d2]) -> v2 ([d4], Recovery) so d1 is in v0
    //     (two versions back), d2 is in v1 (immediate predecessor), and d4 is in v2 (current).
    let mut server2 = HonestServer::default();
    let (e1, e_code1) = TestClient::first_device(&mut server2, sample(T));
    let e_acct = e1.device.account;
    let e_space_v0 = Space::create(&e1.p, &e1.device, allow(), sample(T)).unwrap();
    let e_gi_v0 = e_space_v0.export_group_info(&e1.p, &e1.device).unwrap();
    let e_acct_id = e1.account.id();
    let e_acct_epoch = e1.account.epoch();
    let e_acct_gi_v0 = e1.account.export_group_info(&e1.p).unwrap();
    drop(e1);

    let r1_start = clocks(2_000_000, 200, 11);
    let r1_done = clocks(
        r1_start.wall_secs + RECOVERY_DELAY_SECS,
        r1_start.mono_secs + RECOVERY_DELAY_SECS,
        11,
    );
    let (mut e2, e_code2) =
        TestClient::recover(&mut server2, &e_code1, e_acct, r1_start, r1_done).unwrap();
    let e_chain_v1: Vec<SignedRoster> = e2.account.roster().history().cloned().collect();
    drop(e2);

    // Recovery #2: v1 ([e2]) -> v2 ([e3], SignerKind::Recovery).
    // It starts once e2's own change (the late index) is in effect. Otherwise the server would
    // count the 72 hours for the old messages only from that moment.
    let settled = RECOVERY_DELAY_SECS + 1_000;
    let r2_start = clocks(r1_done.wall_secs + settled, r1_done.mono_secs + settled, 11);
    let r2_done = clocks(
        r2_start.wall_secs + RECOVERY_DELAY_SECS,
        r2_start.mono_secs + RECOVERY_DELAY_SECS,
        11,
    );
    let (mut e3, _e_code3) =
        TestClient::recover(&mut server2, &e_code2, e_acct, r2_start, r2_done).unwrap();
    let mut e_dir_v2 = BTreeMap::from([(e_acct, e3.account.roster().clone())]);

    // Space::rejoin_external_for_recovery rejects e1 (v0, two versions back).
    assert_eq!(
        Space::rejoin_external_for_recovery(
            &e3.p,
            &e3.device,
            &e_gi_v0,
            e_space_v0.id(),
            e_space_v0.epoch(),
            &mut e_dir_v2,
            r2_done
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // complete_recovery ALSO rejects e_acct_gi_v0 signed by e1 (v0, two versions back).
    let p_fresh = Provider::default();
    let d_fresh = Device::generate(&p_fresh, e_acct).unwrap();
    let (rec2_roster, _) =
        start_recovery(&p_fresh, &e_code2, &e_chain_v1, &d_fresh, r2_start).unwrap();
    let mut rec2_view = observe_recovery(
        &e_chain_v1,
        rec2_roster,
        r2_start,
        p_fresh.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    assert_eq!(
        complete_recovery(
            &p_fresh,
            &d_fresh,
            &mut rec2_view,
            &[],
            &e_acct_gi_v0,
            e_acct_id,
            e_acct_epoch,
            r2_done
        )
        .err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );
}

#[test]
fn m1_recovery_group_info_binding_rejects_substitutions() {
    let mut server = HonestServer::default();
    let (mut alice, code) = TestClient::first_device(&mut server, sample(T));
    let account = alice.device.account;

    // Account group at epoch 0 and epoch 1.
    let acct_id = alice.account.id();
    let acct_key_ep0 = alice.account.current_history_key().unwrap().clone();
    let acct_gi_ep0 = alice.account.export_group_info(&alice.p).unwrap();
    alice.account.self_update(&alice.p, sample(T + 1)).unwrap();
    let acct_gi_ep1 = alice.account.export_group_info(&alice.p).unwrap();
    assert_eq!(alice.account.epoch(), 1);

    // Two distinct personal spaces: space1 at epoch 0 and epoch 1, plus space2 at epoch 0.
    let mut space1 = Space::create(&alice.p, &alice.device, allow(), sample(T)).unwrap();
    let space1_id = space1.id();
    let space1_key_ep0 = space1.current_history_key().unwrap().clone();
    let space1_gi_ep0 = space1.export_group_info(&alice.p, &alice.device).unwrap();
    let mut alice_dir = BTreeMap::from([(account, alice.account.roster().clone())]);
    space1
        .self_update(&alice.p, &alice.device, &mut alice_dir, sample(T + 1))
        .unwrap();
    let space1_gi_ep1 = space1.export_group_info(&alice.p, &alice.device).unwrap();
    assert_eq!(space1.epoch(), 1);

    let space2 = Space::create(&alice.p, &alice.device, allow(), sample(T)).unwrap();
    let space2_id = space2.id();
    let space2_gi_ep0 = space2.export_group_info(&alice.p, &alice.device).unwrap();

    // 1. open_recovery_seal rejects GroupInfo with wrong group_id or wrong epoch.
    let seal_pk = code.seal_keypair(account, alice.p.crypto()).unwrap().public;
    let seal_wrong_group = seal_account_for_recovery(
        &alice.p,
        account,
        &seal_pk,
        &acct_key_ep0,
        &space2_gi_ep0,
        &[],
        &[],
    )
    .unwrap()
    .immediate;
    assert_eq!(
        open_immediate_seal(&code, &seal_wrong_group, account, alice.p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );
    let seal_wrong_epoch = seal_account_for_recovery(
        &alice.p,
        account,
        &seal_pk,
        &acct_key_ep0,
        &acct_gi_ep1,
        &[],
        &[],
    )
    .unwrap()
    .immediate;
    assert_eq!(
        open_immediate_seal(&code, &seal_wrong_epoch, account, alice.p.crypto()).err(),
        Some(CoreError::RecoveryKeyMismatch)
    );

    // 2. open_archive / open_archive_with_key rejects GroupInfo with wrong space_id or wrong epoch.
    let acct_ep = alice.account.epoch();
    let mut arch_sink = VecSink::default();
    let arch_wrong_group = alice
        .account
        .seal_archive(&alice.p, &space1_key_ep0, &space2_gi_ep0)
        .unwrap();
    assert_eq!(
        alice
            .account
            .open_archive(
                &arch_wrong_group,
                account,
                acct_ep,
                space1_id,
                0,
                sample(10),
                alice.p.crypto(),
                &mut arch_sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    let arch_wrong_epoch = alice
        .account
        .seal_archive(&alice.p, &space1_key_ep0, &space1_gi_ep1)
        .unwrap();
    assert_eq!(
        alice
            .account
            .open_archive(
                &arch_wrong_epoch,
                account,
                acct_ep,
                space1_id,
                0,
                sample(10),
                alice.p.crypto(),
                &mut arch_sink,
            )
            .err(),
        Some(CoreError::HistoryWrapInvalid)
    );

    // 3. complete_recovery rejects GroupInfo whose group_id or epoch disagrees with expected.
    let start = clocks(3_000_000, 300, 12);
    let complete = clocks(
        start.wall_secs + RECOVERY_DELAY_SECS,
        start.mono_secs + RECOVERY_DELAY_SECS,
        12,
    );
    let chain: Vec<SignedRoster> = alice.account.roster().history().cloned().collect();
    let p_new = Provider::default();
    let d_new = Device::generate(&p_new, account).unwrap();
    let (proposal, _) = start_recovery(&p_new, &code, &chain, &d_new, start).unwrap();
    let mut rec_view = observe_recovery(
        &chain,
        proposal.clone(),
        start,
        p_new.crypto(),
        &mut VecSink::default(),
    )
    .unwrap();
    // Wrong expected group_id:
    assert_eq!(
        complete_recovery(
            &p_new,
            &d_new,
            &mut rec_view,
            &[],
            &acct_gi_ep0,
            space2_id,
            0,
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );
    // Wrong expected epoch:
    assert_eq!(
        complete_recovery(
            &p_new,
            &d_new,
            &mut rec_view,
            &[],
            &acct_gi_ep0,
            acct_id,
            1,
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );

    // 4. Space::rejoin_external_for_recovery rejects GroupInfo whose space_id or epoch disagrees.
    let mut rec_dir = BTreeMap::from([(account, rec_view)]);
    // Wrong expected space_id:
    assert_eq!(
        Space::rejoin_external_for_recovery(
            &p_new,
            &d_new,
            &space1_gi_ep0,
            space2_id,
            0,
            &mut rec_dir,
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );
    // Wrong expected epoch:
    assert_eq!(
        Space::rejoin_external_for_recovery(
            &p_new,
            &d_new,
            &space1_gi_ep0,
            space1_id,
            1,
            &mut rec_dir,
            complete
        )
        .err(),
        Some(CoreError::AdmissionDenied(
            AdmissionReason::ExternalJoinNotAllowed
        ))
    );
    // Sanity check: matching (space1_id, 0) succeeds.
    let _live = live_account::live_account(&d_new);
    let (rejoined, _) = Space::rejoin_external_for_recovery(
        &p_new,
        &d_new,
        &space1_gi_ep0,
        space1_id,
        0,
        &mut rec_dir,
        complete,
    )
    .expect("matching (space_id, epoch) on recovery-rejoin must succeed");
    assert_eq!(rejoined.id(), space1_id);
}

// ---------------------------------------------------------------------------
// Fix round 1 (m2): KeyPackageGuard restore failure must surface an error
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct FailingStorageError;

impl std::fmt::Display for FailingStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("injected key package storage failure")
    }
}

impl std::error::Error for FailingStorageError {}

struct FailingKeyPackageStorage<'a> {
    inner: &'a <Provider as OpenMlsProvider>::StorageProvider,
    fail_write_kp: AtomicBool,
}

impl StorageProvider<CURRENT_VERSION> for FailingKeyPackageStorage<'_> {
    type Error = FailingStorageError;

    fn write_mls_join_config<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: storage_traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        config: &MlsGroupJoinConfig,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_mls_join_config(group_id, config)
            .map_err(|_| FailingStorageError)
    }

    fn append_own_leaf_node<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        LeafNode: storage_traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        leaf_node: &LeafNode,
    ) -> Result<(), Self::Error> {
        self.inner
            .append_own_leaf_node(group_id, leaf_node)
            .map_err(|_| FailingStorageError)
    }

    fn queue_proposal<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ProposalRef: storage_traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: storage_traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
        proposal: &QueuedProposal,
    ) -> Result<(), Self::Error> {
        self.inner
            .queue_proposal(group_id, proposal_ref, proposal)
            .map_err(|_| FailingStorageError)
    }

    fn write_tree<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        TreeSync: storage_traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        tree: &TreeSync,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_tree(group_id, tree)
            .map_err(|_| FailingStorageError)
    }

    fn write_interim_transcript_hash<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: storage_traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        interim_transcript_hash: &InterimTranscriptHash,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_interim_transcript_hash(group_id, interim_transcript_hash)
            .map_err(|_| FailingStorageError)
    }

    fn write_context<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        GroupContext: storage_traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_context: &GroupContext,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_context(group_id, group_context)
            .map_err(|_| FailingStorageError)
    }

    fn write_confirmation_tag<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: storage_traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        confirmation_tag: &ConfirmationTag,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_confirmation_tag(group_id, confirmation_tag)
            .map_err(|_| FailingStorageError)
    }

    fn write_group_state<
        GroupState: storage_traits::GroupState<CURRENT_VERSION>,
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_state: &GroupState,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_group_state(group_id, group_state)
            .map_err(|_| FailingStorageError)
    }

    fn write_message_secrets<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: storage_traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        message_secrets: &MessageSecrets,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_message_secrets(group_id, message_secrets)
            .map_err(|_| FailingStorageError)
    }

    fn write_resumption_psk_store<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: storage_traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        resumption_psk_store: &ResumptionPskStore,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_resumption_psk_store(group_id, resumption_psk_store)
            .map_err(|_| FailingStorageError)
    }

    fn write_own_leaf_index<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: storage_traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        own_leaf_index: &LeafNodeIndex,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_own_leaf_index(group_id, own_leaf_index)
            .map_err(|_| FailingStorageError)
    }

    fn write_group_epoch_secrets<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: storage_traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        group_epoch_secrets: &GroupEpochSecrets,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_group_epoch_secrets(group_id, group_epoch_secrets)
            .map_err(|_| FailingStorageError)
    }

    fn write_signature_key_pair<
        SignaturePublicKey: storage_traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: storage_traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
        signature_key_pair: &SignatureKeyPair,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_signature_key_pair(public_key, signature_key_pair)
            .map_err(|_| FailingStorageError)
    }

    fn write_encryption_key_pair<
        EncryptionKey: storage_traits::EncryptionKey<CURRENT_VERSION>,
        HpkeKeyPair: storage_traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
        key_pair: &HpkeKeyPair,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_encryption_key_pair(public_key, key_pair)
            .map_err(|_| FailingStorageError)
    }

    fn write_encryption_epoch_key_pairs<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        EpochKey: storage_traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: storage_traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
        key_pairs: &[HpkeKeyPair],
    ) -> Result<(), Self::Error> {
        self.inner
            .write_encryption_epoch_key_pairs(group_id, epoch, leaf_index, key_pairs)
            .map_err(|_| FailingStorageError)
    }

    fn write_key_package<
        HashReference: storage_traits::HashReference<CURRENT_VERSION>,
        KeyPackage: storage_traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &HashReference,
        key_package: &KeyPackage,
    ) -> Result<(), Self::Error> {
        if self.fail_write_kp.load(Ordering::SeqCst) {
            return Err(FailingStorageError);
        }
        self.inner
            .write_key_package(hash_ref, key_package)
            .map_err(|_| FailingStorageError)
    }

    fn write_psk<
        PskId: storage_traits::PskId<CURRENT_VERSION>,
        PskBundle: storage_traits::PskBundle<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
        psk: &PskBundle,
    ) -> Result<(), Self::Error> {
        self.inner
            .write_psk(psk_id, psk)
            .map_err(|_| FailingStorageError)
    }

    fn mls_group_join_config<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        MlsGroupJoinConfig: storage_traits::MlsGroupJoinConfig<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MlsGroupJoinConfig>, Self::Error> {
        self.inner
            .mls_group_join_config(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn own_leaf_nodes<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        LeafNode: storage_traits::LeafNode<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<LeafNode>, Self::Error> {
        self.inner
            .own_leaf_nodes(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn queued_proposal_refs<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ProposalRef: storage_traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<ProposalRef>, Self::Error> {
        self.inner
            .queued_proposal_refs(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn queued_proposals<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ProposalRef: storage_traits::ProposalRef<CURRENT_VERSION>,
        QueuedProposal: storage_traits::QueuedProposal<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Vec<(ProposalRef, QueuedProposal)>, Self::Error> {
        self.inner
            .queued_proposals(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn tree<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        TreeSync: storage_traits::TreeSync<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<TreeSync>, Self::Error> {
        self.inner.tree(group_id).map_err(|_| FailingStorageError)
    }

    fn group_context<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        GroupContext: storage_traits::GroupContext<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupContext>, Self::Error> {
        self.inner
            .group_context(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn interim_transcript_hash<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        InterimTranscriptHash: storage_traits::InterimTranscriptHash<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<InterimTranscriptHash>, Self::Error> {
        self.inner
            .interim_transcript_hash(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn confirmation_tag<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ConfirmationTag: storage_traits::ConfirmationTag<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ConfirmationTag>, Self::Error> {
        self.inner
            .confirmation_tag(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn group_state<
        GroupState: storage_traits::GroupState<CURRENT_VERSION>,
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupState>, Self::Error> {
        self.inner
            .group_state(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn message_secrets<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        MessageSecrets: storage_traits::MessageSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<MessageSecrets>, Self::Error> {
        self.inner
            .message_secrets(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn resumption_psk_store<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ResumptionPskStore: storage_traits::ResumptionPskStore<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<ResumptionPskStore>, Self::Error> {
        self.inner
            .resumption_psk_store(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn own_leaf_index<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        LeafNodeIndex: storage_traits::LeafNodeIndex<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<LeafNodeIndex>, Self::Error> {
        self.inner
            .own_leaf_index(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn group_epoch_secrets<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        GroupEpochSecrets: storage_traits::GroupEpochSecrets<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<Option<GroupEpochSecrets>, Self::Error> {
        self.inner
            .group_epoch_secrets(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn signature_key_pair<
        SignaturePublicKey: storage_traits::SignaturePublicKey<CURRENT_VERSION>,
        SignatureKeyPair: storage_traits::SignatureKeyPair<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<Option<SignatureKeyPair>, Self::Error> {
        self.inner
            .signature_key_pair(public_key)
            .map_err(|_| FailingStorageError)
    }

    fn encryption_key_pair<
        HpkeKeyPair: storage_traits::HpkeKeyPair<CURRENT_VERSION>,
        EncryptionKey: storage_traits::EncryptionKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<Option<HpkeKeyPair>, Self::Error> {
        self.inner
            .encryption_key_pair(public_key)
            .map_err(|_| FailingStorageError)
    }

    fn encryption_epoch_key_pairs<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        EpochKey: storage_traits::EpochKey<CURRENT_VERSION>,
        HpkeKeyPair: storage_traits::HpkeKeyPair<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<Vec<HpkeKeyPair>, Self::Error> {
        self.inner
            .encryption_epoch_key_pairs(group_id, epoch, leaf_index)
            .map_err(|_| FailingStorageError)
    }

    fn key_package<
        KeyPackageRef: storage_traits::HashReference<CURRENT_VERSION>,
        KeyPackage: storage_traits::KeyPackage<CURRENT_VERSION>,
    >(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<Option<KeyPackage>, Self::Error> {
        self.inner
            .key_package(hash_ref)
            .map_err(|_| FailingStorageError)
    }

    fn psk<
        PskBundle: storage_traits::PskBundle<CURRENT_VERSION>,
        PskId: storage_traits::PskId<CURRENT_VERSION>,
    >(
        &self,
        psk_id: &PskId,
    ) -> Result<Option<PskBundle>, Self::Error> {
        self.inner.psk(psk_id).map_err(|_| FailingStorageError)
    }

    fn remove_proposal<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ProposalRef: storage_traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        proposal_ref: &ProposalRef,
    ) -> Result<(), Self::Error> {
        self.inner
            .remove_proposal(group_id, proposal_ref)
            .map_err(|_| FailingStorageError)
    }

    fn delete_own_leaf_nodes<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_own_leaf_nodes(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_group_config<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_group_config(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_tree<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_tree(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_confirmation_tag<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_confirmation_tag(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_group_state<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_group_state(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_context<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_context(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_interim_transcript_hash<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_interim_transcript_hash(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_message_secrets<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_message_secrets(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_all_resumption_psk_secrets<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_all_resumption_psk_secrets(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_own_leaf_index<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_own_leaf_index(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_group_epoch_secrets<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_group_epoch_secrets(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn clear_proposal_queue<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        ProposalRef: storage_traits::ProposalRef<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .clear_proposal_queue::<GroupId, ProposalRef>(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_signature_key_pair<
        SignaturePublicKey: storage_traits::SignaturePublicKey<CURRENT_VERSION>,
    >(
        &self,
        public_key: &SignaturePublicKey,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_signature_key_pair(public_key)
            .map_err(|_| FailingStorageError)
    }

    fn delete_encryption_key_pair<EncryptionKey: storage_traits::EncryptionKey<CURRENT_VERSION>>(
        &self,
        public_key: &EncryptionKey,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_encryption_key_pair(public_key)
            .map_err(|_| FailingStorageError)
    }

    fn delete_encryption_epoch_key_pairs<
        GroupId: storage_traits::GroupId<CURRENT_VERSION>,
        EpochKey: storage_traits::EpochKey<CURRENT_VERSION>,
    >(
        &self,
        group_id: &GroupId,
        epoch: &EpochKey,
        leaf_index: u32,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_encryption_epoch_key_pairs(group_id, epoch, leaf_index)
            .map_err(|_| FailingStorageError)
    }

    fn delete_all_encryption_epoch_key_pairs<GroupId: storage_traits::GroupId<CURRENT_VERSION>>(
        &self,
        group_id: &GroupId,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_all_encryption_epoch_key_pairs(group_id)
            .map_err(|_| FailingStorageError)
    }

    fn delete_key_package<KeyPackageRef: storage_traits::HashReference<CURRENT_VERSION>>(
        &self,
        hash_ref: &KeyPackageRef,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_key_package(hash_ref)
            .map_err(|_| FailingStorageError)
    }

    fn delete_psk<PskKey: storage_traits::PskId<CURRENT_VERSION>>(
        &self,
        psk_id: &PskKey,
    ) -> Result<(), Self::Error> {
        self.inner
            .delete_psk(psk_id)
            .map_err(|_| FailingStorageError)
    }
}

struct FailingRestoreProvider<'a> {
    inner: &'a Provider,
    storage: FailingKeyPackageStorage<'a>,
}

impl<'a> FailingRestoreProvider<'a> {
    fn new(inner: &'a Provider, fail_write_kp: bool) -> Self {
        Self {
            inner,
            storage: FailingKeyPackageStorage {
                inner: inner.storage(),
                fail_write_kp: AtomicBool::new(fail_write_kp),
            },
        }
    }
}

impl<'a> OpenMlsProvider for FailingRestoreProvider<'a> {
    type CryptoProvider = <Provider as OpenMlsProvider>::CryptoProvider;
    type RandProvider = <Provider as OpenMlsProvider>::RandProvider;
    type StorageProvider = FailingKeyPackageStorage<'a>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        self.inner.crypto()
    }

    fn rand(&self) -> &Self::RandProvider {
        self.inner.rand()
    }
}

// Intentionally does not discard writes on error; used only to test key-package restore errors.
impl<'a> gotthard_core::account::AccountReceiveStorage<FailingRestoreProvider<'a>>
    for FailingKeyPackageStorage<'a>
{
    type TransactionStorage<'tx> = Self;

    fn with_account_transaction<T>(
        &self,
        _provider: &FailingRestoreProvider<'a>,
        receive: impl FnOnce(&Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        receive(self)
    }
}

#[test]
fn m2_key_package_restore_failure_propagates_error() {
    let mut server = HonestServer::default();
    let (mut alice, _) = TestClient::first_device(&mut server, sample(T));
    let (charlie, _) = TestClient::first_device(&mut server, sample(T));

    // Path 1: stage_welcome fails (garbage Welcome) and write_key_package fails during restore.
    let kp1: KeyPackage = alice.device.key_package(&alice.p).unwrap();
    let kp1_ref = kp1.hash_ref(alice.p.crypto()).unwrap();
    let mut garbage_welcome = vec![0x00, 0x01, 0x00, 0x03];
    garbage_welcome.extend_from_slice(&u16::from(GOTTHARD_SUITE).to_be_bytes());
    let fake_egs = EncryptedGroupSecrets::new(
        kp1_ref,
        HpkeCiphertext {
            kem_output: vec![0x01].into(),
            ciphertext: vec![0x02].into(),
        },
    );
    garbage_welcome.extend_from_slice(&vec![fake_egs].tls_serialize_detached().unwrap());
    garbage_welcome.extend_from_slice(&VLBytes::from(vec![0x03]).tls_serialize_detached().unwrap());

    let mut dir = BTreeMap::from([(alice.device.account, alice.account.roster().clone())]);
    let failing_p = FailingRestoreProvider::new(&alice.p, true);
    assert_eq!(
        Space::join(
            &failing_p,
            &alice.device,
            &garbage_welcome,
            &mut dir,
            sample(T)
        )
        .err(),
        Some(CoreError::Mls("key package restore failed"))
    );

    // Path 2: stage_welcome succeeds, then Space::join admission fails (UnknownAccount for
    // Charlie) and write_key_package fails during explicit kp_guard.restore().
    let kp2: KeyPackage = alice.device.key_package(&alice.p).unwrap();
    let mut charlie_space = Space::create(&charlie.p, &charlie.device, allow(), sample(T)).unwrap();
    let mut alice_view_for_charlie = alice.account.roster().clone();
    let charlie_commit = charlie_space
        .add_person(
            &charlie.p,
            &charlie.device,
            charlie.account.author_ref().roster_version,
            &mut alice_view_for_charlie,
            vec![kp2],
            sample(T),
        )
        .unwrap();
    let denied_welcome = charlie_commit.welcome.expect("Welcome from Charlie");
    assert_eq!(
        Space::join(
            &failing_p,
            &alice.device,
            &denied_welcome,
            &mut dir,
            sample(T)
        )
        .err(),
        Some(CoreError::Mls("key package restore failed"))
    );
}

#[test]
fn space_policy_input_hardening() {
    use gotthard_core::permissions::{
        Assignment, ContentOp, PendingTakeover, SpacePolicy, Subject, TakeoverKind, TenantAnchor,
        ROLE_ADMIN, ROLE_OWNER,
    };

    let owner = AccountId([0x11; 32]);
    let valid = SpacePolicy::genesis(owner, true, None).unwrap();
    let wire = valid.tls_serialize_detached().unwrap();
    assert_eq!(SpacePolicy::decode(&wire).unwrap(), valid);

    // 1. Truncated at every prefix byte returns Codec (never panics).
    for cut in 0..wire.len() {
        assert_eq!(
            decode_exact::<SpacePolicy>(&wire[..cut]),
            Err(CoreError::Codec),
            "truncated SpacePolicy at byte {cut} must return Codec"
        );
    }

    // 2. Trailing byte returns Codec.
    let mut trailing = wire.clone();
    trailing.push(0xFF);
    assert_eq!(
        decode_exact::<SpacePolicy>(&trailing),
        Err(CoreError::Codec)
    );

    // 3. Forged huge TLS varints in roles<V>, RoleDef.name<V>, ContentRule.kind<V>,
    //    assignments<V>, Subject.subject<V>, and TenantAnchor.signature_key<V>
    //    return LimitExceeded BEFORE allocation.
    for huge_varint in [
        &[0xbf, 0xff, 0xff, 0xff][..],
        &[0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
    ] {
        // policy_version(2) || policy_seq(8) || forged roles<V> length
        let mut forged_roles = Vec::new();
        forged_roles.extend_from_slice(&1u16.to_be_bytes());
        forged_roles.extend_from_slice(&0u64.to_be_bytes());
        forged_roles.extend_from_slice(huge_varint);
        assert_eq!(
            decode_exact::<SpacePolicy>(&forged_roles),
            Err(CoreError::LimitExceeded { what: "TLS vector" })
        );

        // Forged RoleDef.name<V> length inside valid roles<V> envelope.
        let mut role_body = Vec::new();
        role_body.extend_from_slice(&ROLE_OWNER.to_be_bytes());
        role_body.extend_from_slice(huge_varint);
        let mut forged_name = Vec::new();
        forged_name.extend_from_slice(&1u16.to_be_bytes());
        forged_name.extend_from_slice(&0u64.to_be_bytes());
        forged_name.push(role_body.len() as u8);
        forged_name.extend_from_slice(&role_body);
        assert_eq!(
            decode_exact::<SpacePolicy>(&forged_name),
            Err(CoreError::LimitExceeded { what: "TLS vector" })
        );

        // Forged Subject bytes length (must be bounded before alloc).
        let mut forged_subj = vec![1u8]; // Account
        forged_subj.extend_from_slice(huge_varint);
        assert_eq!(
            decode_exact::<Subject>(&forged_subj),
            Err(CoreError::LimitExceeded { what: "TLS vector" })
        );

        // Forged TenantAnchor.signature_key<V> length.
        let mut forged_anchor = vec![0x77; 32];
        forged_anchor.extend_from_slice(huge_varint);
        assert_eq!(
            decode_exact::<TenantAnchor>(&forged_anchor),
            Err(CoreError::LimitExceeded { what: "TLS vector" })
        );
    }

    // M2: TenantAnchor.signature_key decode bound is strictly 32 bytes.
    let mut over_32_anchor = vec![0x77; 32];
    over_32_anchor.push(33);
    over_32_anchor.extend_from_slice(&[0x42; 33]);
    assert_eq!(
        decode_exact::<TenantAnchor>(&over_32_anchor),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );
    let mut short_31_anchor = vec![0x77; 32];
    short_31_anchor.push(31);
    short_31_anchor.extend_from_slice(&[0x42; 31]);
    assert_eq!(
        decode_exact::<TenantAnchor>(&short_31_anchor),
        Err(CoreError::Codec)
    );

    // 4. Non-minimal TLS varint length (RFC 9420 §2.1.2) rejected as Codec.
    // Encode roles length = 0 using a 2-byte varint [0x40, 0x00].
    let mut non_minimal = Vec::new();
    non_minimal.extend_from_slice(&1u16.to_be_bytes());
    non_minimal.extend_from_slice(&0u64.to_be_bytes());
    non_minimal.extend_from_slice(&[0x40, 0x00]);
    assert_eq!(
        decode_exact::<SpacePolicy>(&non_minimal),
        Err(CoreError::Codec)
    );

    // 5. Invalid boolean tags (> 1) for members_manage / auto_promote rejected as Codec.
    let mut bad_mm = wire.clone();
    // Tail of valid (tenant=None, pending=None): [..., members_manage, auto_promote, 0, 0]
    let n = bad_mm.len();
    bad_mm[n - 4] = 2;
    assert_eq!(decode_exact::<SpacePolicy>(&bad_mm), Err(CoreError::Codec));

    let mut bad_ap = wire.clone();
    bad_ap[n - 3] = 0xFF;
    assert_eq!(decode_exact::<SpacePolicy>(&bad_ap), Err(CoreError::Codec));

    // 6. Invalid option tags (> 1) for tenant / pending / Assignment optionals rejected as Codec.
    let mut bad_tenant_opt = wire.clone();
    bad_tenant_opt[n - 2] = 2;
    assert_eq!(
        decode_exact::<SpacePolicy>(&bad_tenant_opt),
        Err(CoreError::Codec)
    );

    let mut bad_pending_opt = wire.clone();
    bad_pending_opt[n - 1] = 2;
    assert_eq!(
        decode_exact::<SpacePolicy>(&bad_pending_opt),
        Err(CoreError::Codec)
    );

    // 7. Invalid enum tags (Subject kind, TakeoverKind, ContentOp) and wrong Subject lengths.
    assert_eq!(decode_exact::<Subject>(&[0, 0]), Err(CoreError::Codec));
    assert_eq!(decode_exact::<Subject>(&[3, 0]), Err(CoreError::Codec));
    let mut wrong_acct_len = vec![1u8, 16u8];
    wrong_acct_len.extend_from_slice(&[0xAA; 16]);
    assert_eq!(
        decode_exact::<Subject>(&wrong_acct_len),
        Err(CoreError::Codec)
    );
    let mut wrong_dev_len = vec![2u8, 32u8];
    wrong_dev_len.extend_from_slice(&[0xBB; 32]);
    assert_eq!(
        decode_exact::<Subject>(&wrong_dev_len),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );
    let mut short_dev_len = vec![2u8, 15u8];
    short_dev_len.extend_from_slice(&[0xBB; 15]);
    assert_eq!(
        decode_exact::<Subject>(&short_dev_len),
        Err(CoreError::Codec)
    );

    assert_eq!(decode_exact::<TakeoverKind>(&[0]), Err(CoreError::Codec));
    assert_eq!(decode_exact::<TakeoverKind>(&[3]), Err(CoreError::Codec));
    assert_eq!(decode_exact::<ContentOp>(&[0]), Err(CoreError::Codec));
    assert_eq!(decode_exact::<ContentOp>(&[5]), Err(CoreError::Codec));

    // 8. Invalid UTF-8 in RoleDef.name rejected by validate().
    let mut bad_utf8 = valid.clone();
    bad_utf8.roles[1].name = vec![0xFF, 0xFE];
    assert_eq!(bad_utf8.validate(), Err(CoreError::Codec));

    // 9. Every weak/non-canonical Ed25519 key rejected in TenantAnchor.
    for (i, weak_key) in WEAK_ED25519_KEYS.iter().enumerate() {
        let anchor = TenantAnchor {
            tenant_id: [0x22; 32],
            signature_key: weak_key.to_vec(),
        };
        assert_eq!(
            SpacePolicy::genesis(owner, false, Some(anchor)),
            Err(CoreError::Codec),
            "weak Ed25519 key #{i} must be rejected in TenantAnchor"
        );
    }

    // 10. PendingTakeover in a family space or appointing ROLE_OWNER rejected as TakeoverNotEligible.
    let mut fam_pending = valid.clone();
    fam_pending.pending = Some(PendingTakeover {
        kind: TakeoverKind::TenantAppointment,
        target: AccountId([0x33; 32]),
        role_id: ROLE_ADMIN,
        policy_seq: 0,
        log_hash: Some([0x99; 32]),
    });
    assert_eq!(
        fam_pending.validate(),
        Err(CoreError::PermissionDenied(
            gotthard_core::PermissionReason::TakeoverNotEligible
        ))
    );

    // 11. Assignments exceeding MAX_GROUP_LEAVES (4096) rejected before pushing item 4097.
    let mut too_many_assignments = valid.clone();
    too_many_assignments.assignments.clear();
    for i in 0..=(gotthard_core::MAX_GROUP_LEAVES as u32) {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        too_many_assignments.assignments.push(Assignment {
            subject: Subject::Account(AccountId(id)),
            role_id: if i == 0 { ROLE_OWNER } else { ROLE_ADMIN },
            expires_at: None,
            since_policy_seq: None,
        });
    }
    assert_eq!(
        too_many_assignments.validate(),
        Err(CoreError::LimitExceeded {
            what: "group leaves"
        })
    );
    let over_wire = too_many_assignments.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SpacePolicy>(&over_wire),
        Err(CoreError::LimitExceeded { what: "TLS vector" })
    );
}

#[path = "support/removals.rs"]
mod removal_fixture;

#[test]
fn lineage_decoder_rejects_incomplete_or_noncanonical_records() {
    use gotthard_core::history::bridge::Lineage;
    // 212 fixed bytes followed by the optional predecessor discriminant.
    let mut record = vec![0; 213];
    assert_eq!(
        Lineage::decode_exact(&record).unwrap().encode().unwrap(),
        record
    );
    for length in 0..record.len() {
        assert_eq!(
            Lineage::decode_exact(&record[..length]).err(),
            Some(CoreError::Codec)
        );
    }
    let end = record.len() - 1;
    record[end] = 2;
    assert_eq!(Lineage::decode_exact(&record).err(), Some(CoreError::Codec));
    record[end] = 1;
    record.extend_from_slice(&[0x40, 0]);
    assert_eq!(Lineage::decode_exact(&record).err(), Some(CoreError::Codec));
    assert_eq!(
        Lineage::decode_exact(&vec![0; 4097]).err(),
        Some(CoreError::Codec)
    );
}
