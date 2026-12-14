//! Regression tests for GOT-44-F1 input hardening (AGY-01, AGY-04, AGY-05, AGY-12).
use gotthard_core::{
    decode_exact,
    device::Device,
    recovery::{complete_recovery, is_single_account_group_info, observe_recovery, start_recovery},
    roster::{
        ChangeReason, DeviceRoster, RecoverySigner, RecoverySignerKind, RosterEntry, RosterView,
        SignedRoster, SignerKind, RECOVERY_DELAY_SECS,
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
    types::{
        AeadType, CryptoError, ExporterSecret, HashType, HpkeConfig, HpkeKeyPair, KemOutput,
        SignatureScheme as TraitSigScheme,
    },
};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
};

const T: u64 = 100_000;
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
    // OpenMLS derives UpdatePath parent keys via rayon par_iter, so target_call
    // 1 or 2 may land on Parent 1 or Parent 3 depending on thread scheduling.
    // Retry on a cloned provider until Parent 1 is the 1-byte node and Parent 3
    // is the 1216-byte node (usually succeeds on attempt 0).
    for attempt in 0..32 {
        let target_call = if attempt % 2 == 0 { 1 } else { 2 };
        let cloned = clone_provider(sender_provider);
        let mut group = MlsGroup::load(cloned.storage(), &GroupId::from_slice(&group_id.0))
            .unwrap()
            .unwrap();
        let poison = PoisonProvider::new(&cloned, target_call);
        let Ok(bundle) = group.self_update(
            &poison,
            sender_device.signer(),
            LeafNodeParameters::default(),
        ) else {
            continue;
        };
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
    panic!("failed to position 1-byte key on Parent 1 within 32 attempts");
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
        complete_recovery(&p_new, &d_new, &mut rec_view, &[], &short_acct_gi, complete).err(),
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
    let mut poisoned_welcome = None;
    for attempt in 0..32 {
        let target_call = if attempt % 2 == 0 { 1 } else { 2 };
        let cloned = clone_provider(&alice.p);
        let mut group = MlsGroup::load(cloned.storage(), &GroupId::from_slice(&space_id.0))
            .unwrap()
            .unwrap();
        let poison = PoisonProvider::new(&cloned, target_call);
        let Ok((_, welcome, _)) = group.add_members(
            &poison,
            alice.device.signer(),
            std::slice::from_ref(&dave_kp),
        ) else {
            continue;
        };
        group.merge_pending_commit(&cloned).unwrap();
        let tree = group.export_ratchet_tree();
        if tree.parents().any(|p| parent_key_len(p) == 1) {
            poisoned_welcome = Some(welcome.tls_serialize_detached().unwrap());
            break;
        }
    }
    let poisoned_welcome = poisoned_welcome.expect("must build Welcome with 1-byte ParentNode key");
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
        complete_recovery(&p_new, &d_new, &mut rec_view, &[], &forged_new_gi, complete).err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );

    // (b) Legitimate account GroupInfo succeeds once on p_new, then refuses a second
    //     call on the same provider because the GroupId already exists in storage!
    let legit_acct_gi = alice.account.export_group_info(&alice.p).unwrap();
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
            }],
            recovery_seal_key: seal_pk.clone(),
            tenant_seal_key: None,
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
            }],
            recovery_seal_key: seal_pk.clone(),
            tenant_seal_key: None,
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
