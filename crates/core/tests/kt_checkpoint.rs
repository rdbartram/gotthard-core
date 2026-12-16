//! Key transparency T6a tests: checkpoints, `0x04` Ed25519 quorum, latest directory root,
//! RFC 6962 consistency proofs, and strict RFC 4648 base64 (`plan-s0b.md` Task 6a).

use gotthard_core::{
    device::Device,
    kt::{
        base64, decode_note, key_id, verify_checkpoint, verify_consistency, verify_latest_root,
        Checkpoint, EpochRoot, QuorumPolicy, WitnessKey, EPOCH_ROOT_LEN,
    },
    AccountId, CoreError, GOTTHARD_SUITE, KT_MAX_EXTERNALS, KT_MAX_FUTURE_SECS,
    KT_MAX_KEY_NAME_BYTES, KT_MAX_NOTE_BYTES, KT_MAX_NOTE_SIGNATURES,
};
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, signatures::Signer, OpenMlsProvider};

const DIR_ORIGIN: &str = "gotthard.ch/kt-dir/v1";
const BUNDLE_ORIGIN: &str = "gotthard.ch/kt-bundle/v1";
const T0: u64 = 1_765_843_200;

fn hex_to_bytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn new_key(p: &Provider, tag: u8) -> Device {
    Device::generate(p, AccountId([tag; 32])).unwrap()
}

fn witness(name: &str, dev: &Device) -> WitnessKey {
    WitnessKey {
        name: name.to_owned(),
        ed25519: dev.public_key().to_vec(),
    }
}

fn checkpoint_text(origin: &str, size: u64, root: &[u8; 32]) -> String {
    format!("{origin}\n{size}\n{}\n", base64::encode(root))
}

fn log_sig_line(origin: &str, log_dev: &Device, text: &str, crypto: &impl OpenMlsCrypto) -> String {
    let kid = key_id(origin, 0x01, log_dev.public_key(), crypto).unwrap();
    let sig = log_dev.signer().sign(text.as_bytes()).unwrap();
    let mut payload = Vec::with_capacity(4 + sig.len());
    payload.extend_from_slice(&kid);
    payload.extend_from_slice(&sig);
    format!("— {origin} {}\n", base64::encode(&payload))
}

fn cosig_line(
    name: &str,
    dev: &Device,
    text: &str,
    time: u64,
    crypto: &impl OpenMlsCrypto,
) -> String {
    let kid = key_id(name, 0x04, dev.public_key(), crypto).unwrap();
    let msg = format!("cosignature/v1\ntime {time}\n{text}");
    let sig = dev.signer().sign(msg.as_bytes()).unwrap();
    let mut payload = Vec::with_capacity(4 + 8 + sig.len());
    payload.extend_from_slice(&kid);
    payload.extend_from_slice(&time.to_be_bytes());
    payload.extend_from_slice(&sig);
    format!("— {name} {}\n", base64::encode(&payload))
}

fn build_note(text: &str, sig_lines: &[String]) -> Vec<u8> {
    let mut out = String::from(text);
    out.push('\n');
    for line in sig_lines {
        out.push_str(line);
    }
    out.into_bytes()
}

/// Simple RFC 6962 Merkle tree builder for test proofs.
struct MerkleTree {
    leaves: Vec<[u8; 32]>,
}

impl MerkleTree {
    fn hash_node(left: &[u8; 32], right: &[u8; 32], crypto: &impl OpenMlsCrypto) -> [u8; 32] {
        let mut buf = Vec::with_capacity(1 + 32 + 32);
        buf.push(0x01);
        buf.extend_from_slice(left);
        buf.extend_from_slice(right);
        crypto
            .hash(GOTTHARD_SUITE.hash_algorithm(), &buf)
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn empty_root(crypto: &impl OpenMlsCrypto) -> [u8; 32] {
        crypto
            .hash(GOTTHARD_SUITE.hash_algorithm(), &[])
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn mth(leaves: &[[u8; 32]], crypto: &impl OpenMlsCrypto) -> [u8; 32] {
        match leaves.len() {
            0 => Self::empty_root(crypto),
            1 => leaves[0],
            n => {
                let k = largest_power_of_two_less_than(n);
                let l = Self::mth(&leaves[..k], crypto);
                let r = Self::mth(&leaves[k..], crypto);
                Self::hash_node(&l, &r, crypto)
            }
        }
    }

    fn root(&self, crypto: &impl OpenMlsCrypto) -> [u8; 32] {
        Self::mth(&self.leaves, crypto)
    }

    fn inclusion_proof(&self, index: usize, crypto: &impl OpenMlsCrypto) -> Vec<[u8; 32]> {
        fn path(m: usize, leaves: &[[u8; 32]], crypto: &impl OpenMlsCrypto) -> Vec<[u8; 32]> {
            let n = leaves.len();
            if n <= 1 {
                return Vec::new();
            }
            let k = largest_power_of_two_less_than(n);
            if m < k {
                let mut p = path(m, &leaves[..k], crypto);
                p.push(MerkleTree::mth(&leaves[k..], crypto));
                p
            } else {
                let mut p = path(m - k, &leaves[k..], crypto);
                p.push(MerkleTree::mth(&leaves[..k], crypto));
                p
            }
        }
        path(index, &self.leaves, crypto)
    }

    fn consistency_proof(&self, first: usize, crypto: &impl OpenMlsCrypto) -> Vec<[u8; 32]> {
        fn subproof(
            m: usize,
            leaves: &[[u8; 32]],
            b: bool,
            crypto: &impl OpenMlsCrypto,
        ) -> Vec<[u8; 32]> {
            let n = leaves.len();
            if m == n {
                return if b {
                    Vec::new()
                } else {
                    vec![MerkleTree::mth(leaves, crypto)]
                };
            }
            let k = largest_power_of_two_less_than(n);
            if m <= k {
                let mut p = subproof(m, &leaves[..k], b, crypto);
                p.push(MerkleTree::mth(&leaves[k..], crypto));
                p
            } else {
                let mut p = subproof(m - k, &leaves[k..], false, crypto);
                p.push(MerkleTree::mth(&leaves[..k], crypto));
                p
            }
        }
        if first == 0 || first == self.leaves.len() {
            return Vec::new();
        }
        subproof(first, &self.leaves, true, crypto)
    }
}

fn largest_power_of_two_less_than(n: usize) -> usize {
    assert!(n > 1);
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

struct QuorumFixture {
    p: Provider,
    log: Device,
    own: Device,
    ext: [Device; 3],
    policy: QuorumPolicy,
}

impl QuorumFixture {
    fn new(external_needed: u8, time_externals_needed: u8) -> Self {
        let p = Provider::default();
        let log = new_key(&p, 1);
        let own = new_key(&p, 2);
        let ext = [new_key(&p, 3), new_key(&p, 4), new_key(&p, 5)];
        let policy = QuorumPolicy::new(
            witness("witness.gotthard.ch/v1", &own),
            vec![
                witness("ext1.example/v1", &ext[0]),
                witness("ext2.example/v1", &ext[1]),
                witness("ext3.example/v1", &ext[2]),
            ],
            external_needed,
            time_externals_needed,
        )
        .unwrap();
        Self {
            p,
            log,
            own,
            ext,
            policy,
        }
    }
}

#[test]
fn epoch_root_leaf_bytes_are_fixed() {
    let p = Provider::default();
    let leaf = EpochRoot {
        akd_epoch: 7,
        root: [0x11; 32],
        logged_at: 1_765_843_200,
    };
    let expected_leaf = hex_to_bytes(
        "676f7474686172642f76312f6b742d65706f63682d726f6f74 0000000000000007
         1111111111111111111111111111111111111111111111111111111111111111 000000006940a100",
    );
    let expected_hash =
        hex_to_bytes("ddb9f98b9505db22c84bdf4209fbf2754f4fe5858501b52d20617a4bf2725f8b");
    assert_eq!(expected_leaf.len(), EPOCH_ROOT_LEN);

    let encoded = leaf.encode();
    assert_eq!(encoded.as_slice(), expected_leaf.as_slice());
    assert_eq!(EpochRoot::decode(&encoded).unwrap(), leaf);
    assert_eq!(
        leaf.leaf_hash(p.crypto()).unwrap().as_slice(),
        expected_hash.as_slice()
    );

    // 72 bytes, 74 bytes, and wrong prefix -> Err(Codec).
    assert_eq!(EpochRoot::decode(&encoded[..72]), Err(CoreError::Codec));
    let mut long = encoded.to_vec();
    long.push(0);
    assert_eq!(EpochRoot::decode(&long), Err(CoreError::Codec));
    let mut bad_prefix = encoded;
    bad_prefix[0] ^= 0x01;
    assert_eq!(EpochRoot::decode(&bad_prefix), Err(CoreError::Codec));
}

#[test]
fn checkpoint_without_own_witness_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 10, &[0x22; 32]);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
            cosig_line("ext2.example/v1", &f.ext[1], &text, T0 + 1, f.p.crypto()),
            cosig_line("ext3.example/v1", &f.ext[2], &text, T0 + 2, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn checkpoint_with_own_and_one_external_accepted() {
    let f = QuorumFixture::new(1, 1);
    let unknown = new_key(&f.p, 99);
    let text = checkpoint_text(DIR_ORIGIN, 42, &[0x33; 32]);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line(
                "witness.gotthard.ch/v1",
                &f.own,
                &text,
                T0 + 5,
                f.p.crypto(),
            ),
            cosig_line("ext2.example/v1", &f.ext[1], &text, T0 + 10, f.p.crypto()),
            // Unknown witness lines are ignored cleanly.
            cosig_line(
                "unknown.example/v1",
                &unknown,
                &text,
                T0 + 999,
                f.p.crypto(),
            ),
        ],
    );
    let note = decode_note(&raw).unwrap();
    assert_eq!(note.encode().as_bytes(), raw.as_slice());
    let verified = verify_checkpoint(
        &note,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    assert_eq!(verified.checkpoint().origin, DIR_ORIGIN);
    assert_eq!(verified.checkpoint().size, 42);
    assert_eq!(verified.checkpoint().root, [0x33; 32]);
    assert_eq!(verified.cosig_time("witness.gotthard.ch/v1"), Some(T0 + 5));
    assert_eq!(verified.cosig_time("ext2.example/v1"), Some(T0 + 10));
    assert_eq!(verified.cosig_time("ext1.example/v1"), None);
    assert_eq!(verified.cosig_time("unknown.example/v1"), None);
    assert_eq!(verified.external_time(), T0 + 10);

    // time_externals_needed = 2 returns the second-latest external time.
    let f2 = QuorumFixture::new(2, 2);
    let raw2 = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f2.log, &text, f2.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f2.own, &text, T0, f2.p.crypto()),
            cosig_line(
                "ext1.example/v1",
                &f2.ext[0],
                &text,
                T0 + 100,
                f2.p.crypto(),
            ),
            cosig_line("ext2.example/v1", &f2.ext[1], &text, T0 + 50, f2.p.crypto()),
            cosig_line("ext3.example/v1", &f2.ext[2], &text, T0 + 10, f2.p.crypto()),
        ],
    );
    let note2 = decode_note(&raw2).unwrap();
    let verified2 = verify_checkpoint(
        &note2,
        DIR_ORIGIN,
        f2.log.public_key(),
        &f2.policy,
        f2.p.crypto(),
    )
    .unwrap();
    assert_eq!(verified2.external_time(), T0 + 50);
}

#[test]
fn duplicate_witness_line_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 5, &[0x44; 32]);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0 + 60, f.p.crypto()),
        ],
    );
    assert_eq!(decode_note(&raw), Err(CoreError::Codec));
}

#[test]
fn missing_or_invalid_log_signature_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 7, &[0x55; 32]);

    // Missing log signature -> KtQuorum.
    let missing = build_note(
        &text,
        &[
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&missing).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );

    // Invalid log signature (flipped bit in signature payload) -> KtQuorum.
    let kid = key_id(DIR_ORIGIN, 0x01, f.log.public_key(), f.p.crypto()).unwrap();
    let mut bad_sig = f.log.signer().sign(text.as_bytes()).unwrap();
    bad_sig[0] ^= 0x80;
    let mut payload = kid.to_vec();
    payload.extend_from_slice(&bad_sig);
    let bad_log_line = format!("— {DIR_ORIGIN} {}\n", base64::encode(&payload));
    let invalid = build_note(
        &text,
        &[
            bad_log_line,
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&invalid).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn cosignature_with_time_zero_does_not_count() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 8, &[0x66; 32]);

    // Only external has time 0 -> does not meet quorum.
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, 0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );

    // Own witness has time 0 -> does not count either.
    let raw_own_zero = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, 0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw_own_zero).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );

    // Time-0 external alongside another valid external: valid external passes, time-0 ignored.
    let raw_mixed = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, 0, f.p.crypto()),
            cosig_line("ext2.example/v1", &f.ext[1], &text, T0 + 12, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw_mixed).unwrap();
    let v = verify_checkpoint(
        &note,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    assert_eq!(v.cosig_time("ext1.example/v1"), None);
    assert_eq!(v.cosig_time("ext2.example/v1"), Some(T0 + 12));
    assert_eq!(v.external_time(), T0 + 12);
}

#[test]
fn bad_signature_from_known_key_refuses_note() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 9, &[0x77; 32]);

    // Own + ext1 are valid (enough for quorum), but ext2 has a bad signature -> refuse note!
    let kid = key_id("ext2.example/v1", 0x04, f.ext[1].public_key(), f.p.crypto()).unwrap();
    let msg = format!("cosignature/v1\ntime {T0}\n{text}");
    let mut bad_sig = f.ext[1].signer().sign(msg.as_bytes()).unwrap();
    bad_sig[63] ^= 0x01;
    let mut payload = kid.to_vec();
    payload.extend_from_slice(&T0.to_be_bytes());
    payload.extend_from_slice(&bad_sig);
    let bad_ext2 = format!("— ext2.example/v1 {}\n", base64::encode(&payload));

    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
            bad_ext2,
        ],
    );
    let note = decode_note(&raw).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn quorum_policy_rejects_duplicates_and_bad_counts() {
    let p = Provider::default();
    let own = new_key(&p, 10);
    let exts: Vec<Device> = (11..=18).map(|i| new_key(&p, i)).collect();

    // One key under two names.
    assert_eq!(
        QuorumPolicy::new(
            witness("own.example/v1", &own),
            vec![
                witness("ext1.example/v1", &exts[0]),
                witness("ext2.example/v1", &exts[0]),
            ],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );

    // Duplicate witness name with distinct keys.
    assert_eq!(
        QuorumPolicy::new(
            witness("own.example/v1", &own),
            vec![
                witness("ext1.example/v1", &exts[0]),
                witness("ext1.example/v1", &exts[1]),
            ],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );

    // Own key listed as an external.
    assert_eq!(
        QuorumPolicy::new(
            witness("own.example/v1", &own),
            vec![witness("ext1.example/v1", &own)],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );

    // Own name listed as an external.
    assert_eq!(
        QuorumPolicy::new(
            witness("own.example/v1", &own),
            vec![witness("own.example/v1", &exts[0])],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );

    // Exact KT_MAX_EXTERNALS (7) succeeds; 8 externals (> KT_MAX_EXTERNALS) fails.
    let seven: Vec<WitnessKey> = exts[..KT_MAX_EXTERNALS]
        .iter()
        .enumerate()
        .map(|(i, d)| witness(&format!("ext{i}.example/v1"), d))
        .collect();
    QuorumPolicy::new(witness("own.example/v1", &own), seven, 4, 4).unwrap();
    let eight: Vec<WitnessKey> = exts
        .iter()
        .enumerate()
        .map(|(i, d)| witness(&format!("ext{i}.example/v1"), d))
        .collect();
    assert_eq!(eight.len(), KT_MAX_EXTERNALS + 1);
    assert_eq!(
        QuorumPolicy::new(witness("own.example/v1", &own), eight, 1, 1),
        Err(CoreError::KtPolicyInvalid)
    );

    // external_needed = 0 or above list length.
    let two = vec![
        witness("ext1.example/v1", &exts[0]),
        witness("ext2.example/v1", &exts[1]),
    ];
    assert_eq!(
        QuorumPolicy::new(witness("own.example/v1", &own), two.clone(), 0, 0),
        Err(CoreError::KtPolicyInvalid)
    );
    assert_eq!(
        QuorumPolicy::new(witness("own.example/v1", &own), two.clone(), 3, 1),
        Err(CoreError::KtPolicyInvalid)
    );

    // time_externals_needed = 0 or above external_needed.
    assert_eq!(
        QuorumPolicy::new(witness("own.example/v1", &own), two.clone(), 1, 0),
        Err(CoreError::KtPolicyInvalid)
    );
    assert_eq!(
        QuorumPolicy::new(witness("own.example/v1", &own), two, 1, 2),
        Err(CoreError::KtPolicyInvalid)
    );

    // Weak (small-order identity point) or malformed Ed25519 key.
    let mut weak = [0u8; 32];
    weak[0] = 1;
    assert_eq!(
        QuorumPolicy::new(
            WitnessKey {
                name: "own.example/v1".into(),
                ed25519: weak.to_vec(),
            },
            vec![witness("ext1.example/v1", &exts[0])],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );
    assert_eq!(
        QuorumPolicy::new(
            witness("own.example/v1", &own),
            vec![WitnessKey {
                name: "ext1.example/v1".into(),
                ed25519: vec![0xAA; 31],
            }],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );
}

#[test]
fn older_included_root_is_not_latest() {
    let f = QuorumFixture::new(1, 1);
    let mut leaves = Vec::new();
    let mut epoch_roots = Vec::new();
    for epoch in 99..=101u64 {
        let er = EpochRoot {
            akd_epoch: epoch,
            root: [epoch as u8; 32],
            logged_at: T0,
        };
        leaves.push(er.leaf_hash(f.p.crypto()).unwrap());
        epoch_roots.push(er);
    }
    let tree = MerkleTree { leaves };
    let root = tree.root(f.p.crypto());
    let text = checkpoint_text(DIR_ORIGIN, 3, &root);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    let verified = verify_checkpoint(
        &note,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();

    // Epoch 100 (index 1) has a valid inclusion proof in the tree, but is NOT at size - 1 (index 2).
    let proof_100 = tree.inclusion_proof(1, f.p.crypto());
    assert_eq!(
        verify_latest_root(&verified, &epoch_roots[1], &proof_100, f.p.crypto()),
        Err(CoreError::KtInclusion)
    );

    // Epoch 101 (index 2 = size - 1) succeeds.
    let proof_101 = tree.inclusion_proof(2, f.p.crypto());
    let latest = verify_latest_root(&verified, &epoch_roots[2], &proof_101, f.p.crypto()).unwrap();
    assert_eq!(latest.origin(), DIR_ORIGIN);
    assert_eq!(latest.epoch_root(), &epoch_roots[2]);
    assert_eq!(latest.checkpoint(), &verified);
}

#[test]
fn empty_log_has_no_latest_root() {
    let f = QuorumFixture::new(1, 1);
    let empty_root = MerkleTree::empty_root(f.p.crypto());
    let text = checkpoint_text(DIR_ORIGIN, 0, &empty_root);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    let verified = verify_checkpoint(
        &note,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    let leaf = EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: T0,
    };
    assert_eq!(
        verify_latest_root(&verified, &leaf, &[], f.p.crypto()),
        Err(CoreError::KtInclusion)
    );
}

#[test]
fn logged_at_after_cosignatures_refused() {
    let f = QuorumFixture::new(1, 1);
    let ok_leaf = EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: T0 + KT_MAX_FUTURE_SECS,
    };
    let ok_root = ok_leaf.leaf_hash(f.p.crypto()).unwrap();
    let text = checkpoint_text(DIR_ORIGIN, 1, &ok_root);
    let raw = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let verified = verify_checkpoint(
        &decode_note(&raw).unwrap(),
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    verify_latest_root(&verified, &ok_leaf, &[], f.p.crypto()).unwrap();

    // 301 s later -> Err(KtLoggedAtInvalid).
    let future_leaf = EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: T0 + KT_MAX_FUTURE_SECS + 1,
    };
    let future_root = future_leaf.leaf_hash(f.p.crypto()).unwrap();
    let text2 = checkpoint_text(DIR_ORIGIN, 1, &future_root);
    let raw2 = build_note(
        &text2,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text2, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text2, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text2, T0, f.p.crypto()),
        ],
    );
    let verified2 = verify_checkpoint(
        &decode_note(&raw2).unwrap(),
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    assert_eq!(
        verify_latest_root(&verified2, &future_leaf, &[], f.p.crypto()),
        Err(CoreError::KtLoggedAtInvalid)
    );
}

#[test]
fn bundle_log_checkpoint_refused_as_directory() {
    let f = QuorumFixture::new(1, 1);
    let bundle_log = new_key(&f.p, 77);
    let text = checkpoint_text(BUNDLE_ORIGIN, 5, &[0xAB; 32]);
    let raw = build_note(
        &text,
        &[
            log_sig_line(BUNDLE_ORIGIN, &bundle_log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    // Valid for the bundle log itself, refused when presented as the directory log.
    verify_checkpoint(
        &note,
        BUNDLE_ORIGIN,
        bundle_log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    assert_eq!(
        verify_checkpoint(
            &note,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn consistency_proof_vectors() {
    let p = Provider::default();
    let crypto = p.crypto();
    // Build a 7-leaf RFC 6962 tree (matching RFC 9162 §2.1.4.2).
    let leaves: Vec<[u8; 32]> = (0..7u8)
        .map(|i| {
            let mut buf = vec![0x00, i];
            buf.extend_from_slice(b"-leaf");
            crypto
                .hash(GOTTHARD_SUITE.hash_algorithm(), &buf)
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();

    let cp = |size: usize| Checkpoint {
        origin: DIR_ORIGIN.to_owned(),
        size: size as u64,
        root: MerkleTree {
            leaves: leaves[..size].to_vec(),
        }
        .root(crypto),
    };

    // Every pair 0 <= first <= second <= 7 verifies.
    for second in 0..=7 {
        let tree = MerkleTree {
            leaves: leaves[..second].to_vec(),
        };
        let new_cp = cp(second);
        for first in 0..=second {
            let old_cp = cp(first);
            let proof = tree.consistency_proof(first, crypto);
            verify_consistency(&old_cp, &new_cp, &proof, crypto).unwrap();
        }
    }

    // Specific RFC 9162 §2.1.4.2 proof lengths for second = 7:
    let tree7 = MerkleTree {
        leaves: leaves.clone(),
    };
    assert_eq!(tree7.consistency_proof(3, crypto).len(), 4);
    assert_eq!(tree7.consistency_proof(4, crypto).len(), 1);
    assert_eq!(tree7.consistency_proof(6, crypto).len(), 3);

    // Size 0 with wrong root or non-empty proof -> KtInclusion.
    let bad_empty = Checkpoint {
        origin: DIR_ORIGIN.to_owned(),
        size: 0,
        root: [0xAA; 32],
    };
    assert_eq!(
        verify_consistency(&bad_empty, &cp(3), &[], crypto),
        Err(CoreError::KtInclusion)
    );
    assert_eq!(
        verify_consistency(&cp(0), &cp(3), &[[0u8; 32]], crypto),
        Err(CoreError::KtInclusion)
    );

    // Equal sizes with different roots or non-empty proof -> KtInclusion.
    let mut altered3 = cp(3);
    altered3.root[0] ^= 0xFF;
    assert_eq!(
        verify_consistency(&cp(3), &altered3, &[], crypto),
        Err(CoreError::KtInclusion)
    );
    assert_eq!(
        verify_consistency(&cp(3), &cp(3), &[[0u8; 32]], crypto),
        Err(CoreError::KtInclusion)
    );

    // Shrinking log -> KtInclusion.
    assert_eq!(
        verify_consistency(&cp(4), &cp(3), &[], crypto),
        Err(CoreError::KtInclusion)
    );

    // Truncated or extra-node proof -> KtInclusion.
    let mut proof_3_7 = tree7.consistency_proof(3, crypto);
    let mut extra = proof_3_7.clone();
    extra.push([0u8; 32]);
    assert_eq!(
        verify_consistency(&cp(3), &cp(7), &extra, crypto),
        Err(CoreError::KtInclusion)
    );
    proof_3_7.pop();
    assert_eq!(
        verify_consistency(&cp(3), &cp(7), &proof_3_7, crypto),
        Err(CoreError::KtInclusion)
    );
}

#[test]
fn base64_is_strict() {
    // RFC 4648 §10 standard test vectors.
    for (plain, b64) in [
        (&b""[..], ""),
        (&b"f"[..], "Zg=="),
        (&b"fo"[..], "Zm8="),
        (&b"foo"[..], "Zm9v"),
        (&b"foob"[..], "Zm9vYg=="),
        (&b"fooba"[..], "Zm9vYmE="),
        (&b"foobar"[..], "Zm9vYmFy"),
    ] {
        assert_eq!(base64::encode(plain), b64);
        assert_eq!(base64::decode(b64.as_bytes()).unwrap(), plain);
    }

    // Standard alphabet uses '+' and '/', NOT '-' and '_'.
    assert_eq!(base64::encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    assert_eq!(base64::decode(b"+/+/").unwrap(), vec![0xfb, 0xff, 0xbf]);

    // Refused forms: whitespace, missing/extra padding, URL alphabet, non-zero trailing bits.
    for bad in [
        &b"Zm9v "[..],    // trailing space
        &b" Zm9v"[..],    // leading space
        &b"Zm\n9v"[..],   // newline
        &b"Zg"[..],       // missing padding
        &b"Zg="[..],      // wrong length / partial padding
        &b"Zm8"[..],      // missing single '='
        &b"Zm9v===="[..], // extra padding
        &b"Z==="[..],     // 3 padding chars
        &b"Zg==Zm9v"[..], // '==' padding in non-final block
        &b"AAA=AAAA"[..], // single '=' padding in non-final block
        &b"-_-_"[..],     // URL-safe alphabet
        &b"Zh=="[..],     // non-zero trailing bits (4 low bits of 'h' = 33 -> 0b0001 != 0)
        &b"Zm9="[..],     // non-zero trailing bits (2 low bits of '9' = 61 -> 0b01 != 0)
        &b"Zm9!"[..],     // invalid character
    ] {
        assert_eq!(
            base64::decode(bad),
            Err(CoreError::Codec),
            "expected Codec for {:?}",
            std::str::from_utf8(bad)
        );
    }
}

#[test]
fn note_bounds_checked_before_decoding() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 1, &[0x11; 32]);
    let valid_sig = log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto());

    // 1. Oversized note (131,073 bytes > KT_MAX_NOTE_BYTES) -> Err(Codec).
    let oversized = vec![b'a'; KT_MAX_NOTE_BYTES + 1];
    assert_eq!(decode_note(&oversized), Err(CoreError::Codec));

    // 2. 33 signature lines (> KT_MAX_NOTE_SIGNATURES = 32) -> Err(Codec).
    let sigs_33: Vec<String> = (0..=KT_MAX_NOTE_SIGNATURES)
        .map(|i| {
            let mut payload = [0u8; 68];
            payload[..4].copy_from_slice(&(i as u32).to_be_bytes());
            format!("— w{i}.example/v1 {}\n", base64::encode(&payload))
        })
        .collect();
    assert_eq!(sigs_33.len(), 33);
    assert_eq!(
        decode_note(&build_note(&text, &sigs_33)),
        Err(CoreError::Codec)
    );

    // 3. Extension lines (4th line in checkpoint body) -> Err(Codec).
    let with_ext = format!("{text}extra-extension-line\n");
    assert_eq!(
        decode_note(&build_note(&with_ext, std::slice::from_ref(&valid_sig))),
        Err(CoreError::Codec)
    );

    // 4. Size with leading zero ("01", "00") -> Err(Codec).
    for bad_size in ["01", "00", "+1", "-1", "", " 1", "1 "] {
        let bad_text = format!(
            "{DIR_ORIGIN}\n{bad_size}\n{}\n",
            base64::encode(&[0x11; 32])
        );
        assert_eq!(
            decode_note(&build_note(&bad_text, std::slice::from_ref(&valid_sig))),
            Err(CoreError::Codec),
            "expected Codec for size {bad_size:?}"
        );
    }

    // 5. Wrong dash / missing trailing newline / CRLF / short sig payload (< 5 bytes).
    let wrong_dash = format!("{text}\n- {DIR_ORIGIN} AAAAAAAAAA==\n");
    assert_eq!(decode_note(wrong_dash.as_bytes()), Err(CoreError::Codec));

    let valid_raw = build_note(&text, std::slice::from_ref(&valid_sig));
    assert_eq!(
        decode_note(&valid_raw[..valid_raw.len() - 1]),
        Err(CoreError::Codec)
    );
    let crlf = String::from_utf8(valid_raw).unwrap().replace('\n', "\r\n");
    assert_eq!(decode_note(crlf.as_bytes()), Err(CoreError::Codec));

    let short_sig = format!("— w.example/v1 {}\n", base64::encode(&[1, 2, 3, 4]));
    assert_eq!(
        decode_note(&build_note(&text, &[short_sig])),
        Err(CoreError::Codec)
    );
}

#[test]
fn consistency_proof_rejects_wrong_old_or_new_root_and_edge_cases() {
    let p = Provider::default();
    let crypto = p.crypto();
    let leaves: Vec<[u8; 32]> = (0..7u8)
        .map(|i| {
            let mut buf = vec![0x00, i];
            buf.extend_from_slice(b"-leaf");
            crypto
                .hash(GOTTHARD_SUITE.hash_algorithm(), &buf)
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();
    let cp = |origin: &str, size: usize| Checkpoint {
        origin: origin.to_owned(),
        size: size as u64,
        root: MerkleTree {
            leaves: leaves[..size].to_vec(),
        }
        .root(crypto),
    };
    let tree7 = MerkleTree {
        leaves: leaves.clone(),
    };

    // Real proofs with 0 < old.size < new.size (both non-power-of-two 3 -> 7 and power-of-two 4 -> 7).
    for old_size in [3usize, 4usize] {
        let old_cp = cp(DIR_ORIGIN, old_size);
        let new_cp = cp(DIR_ORIGIN, 7);
        let proof = tree7.consistency_proof(old_size, crypto);
        verify_consistency(&old_cp, &new_cp, &proof, crypto).unwrap();

        // Changed old root must fail (rewritten history).
        let mut wrong_old = old_cp.clone();
        wrong_old.root[0] ^= 0x01;
        assert_eq!(
            verify_consistency(&wrong_old, &new_cp, &proof, crypto),
            Err(CoreError::KtInclusion)
        );

        // Changed new root must fail (forked tree).
        let mut wrong_new = new_cp.clone();
        wrong_new.root[31] ^= 0x01;
        assert_eq!(
            verify_consistency(&old_cp, &wrong_new, &proof, crypto),
            Err(CoreError::KtInclusion)
        );

        // Mismatched origin must fail.
        let other_origin_new = cp(BUNDLE_ORIGIN, 7);
        assert_eq!(
            verify_consistency(&old_cp, &other_origin_new, &proof, crypto),
            Err(CoreError::KtInclusion)
        );
    }

    // Empty old log to empty new log with non-empty-tree root must fail.
    let empty_old = cp(DIR_ORIGIN, 0);
    let mut bad_empty_new = cp(DIR_ORIGIN, 0);
    bad_empty_new.root[0] ^= 0x01;
    assert_eq!(
        verify_consistency(&empty_old, &bad_empty_new, &[], crypto),
        Err(CoreError::KtInclusion)
    );
}

#[test]
fn quorum_requires_full_external_needed_count() {
    let f = QuorumFixture::new(2, 1);
    let text = checkpoint_text(DIR_ORIGIN, 12, &[0x42; 32]);

    // Only 1 external cosignature when policy requires 2 -> Err(KtQuorum).
    let one_ext = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note1 = decode_note(&one_ext).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note1,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );

    // Adding a second distinct external satisfies external_needed = 2.
    let two_ext = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
            cosig_line("ext2.example/v1", &f.ext[1], &text, T0 + 10, f.p.crypto()),
        ],
    );
    let note2 = decode_note(&two_ext).unwrap();
    let v = verify_checkpoint(
        &note2,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();
    assert_eq!(v.external_time(), T0 + 10);
}

#[test]
fn origin_mismatch_signed_by_same_log_key_refused() {
    let f = QuorumFixture::new(1, 1);
    let other_text = checkpoint_text(BUNDLE_ORIGIN, 5, &[0xAB; 32]);

    // Case 1: Other origin signed by the SAME log key under the other origin's key ID.
    let raw_other_label = build_note(
        &other_text,
        &[
            log_sig_line(BUNDLE_ORIGIN, &f.log, &other_text, f.p.crypto()),
            cosig_line(
                "witness.gotthard.ch/v1",
                &f.own,
                &other_text,
                T0,
                f.p.crypto(),
            ),
            cosig_line("ext1.example/v1", &f.ext[0], &other_text, T0, f.p.crypto()),
        ],
    );
    let note1 = decode_note(&raw_other_label).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note1,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );

    // Case 2: Body has BUNDLE_ORIGIN while signature line uses DIR_ORIGIN's name + key ID and
    // is validly signed by the SAME log key over `other_text`. Only the `note.checkpoint.origin
    // != origin` check rejects this.
    let raw_dir_label = build_note(
        &other_text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &other_text, f.p.crypto()),
            cosig_line(
                "witness.gotthard.ch/v1",
                &f.own,
                &other_text,
                T0,
                f.p.crypto(),
            ),
            cosig_line("ext1.example/v1", &f.ext[0], &other_text, T0, f.p.crypto()),
        ],
    );
    let note2 = decode_note(&raw_dir_label).unwrap();
    assert_eq!(
        verify_checkpoint(
            &note2,
            DIR_ORIGIN,
            f.log.public_key(),
            &f.policy,
            f.p.crypto()
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn weak_log_key_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 1, &[0x55; 32]);

    // Small-order Ed25519 identity point A = (0, 1) encoded as [1, 0, ..., 0], paired with the
    // trivial forged signature R = (0, 1), s = 0 (satisfies 8*s*B == 8*R + 8*k*A = 0).
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1;
    let mut forged_sig = [0u8; 64];
    forged_sig[0] = 1;

    let kid = key_id(DIR_ORIGIN, 0x01, &weak_pk, f.p.crypto()).unwrap();
    let mut payload = kid.to_vec();
    payload.extend_from_slice(&forged_sig);
    let forged_log_line = format!("— {DIR_ORIGIN} {}\n", base64::encode(&payload));

    let raw = build_note(
        &text,
        &[
            forged_log_line,
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    let note = decode_note(&raw).unwrap();
    assert_eq!(
        verify_checkpoint(&note, DIR_ORIGIN, &weak_pk, &f.policy, f.p.crypto()),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn exact_note_byte_limit_accepted_and_plus_one_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 1, &[0x24; 32]);
    let base = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );

    // Pad with one syntactically valid unknown-witness signature line to hit `total` bytes exactly.
    let make_padded = |total: usize| -> Vec<u8> {
        let dash_space = "— ".len();
        for name_len in 1..=8 {
            // Line is "— " + name + " " + b64 + "\n"
            let overhead = dash_space + name_len + 1 + 1;
            let b64_len = total - base.len() - overhead;
            if b64_len.is_multiple_of(4) && b64_len >= 8 {
                let mut out = base.clone();
                out.extend_from_slice("— ".as_bytes());
                out.extend(std::iter::repeat_n(b'u', name_len));
                out.push(b' ');
                out.extend(std::iter::repeat_n(b'A', b64_len));
                out.push(b'\n');
                assert_eq!(out.len(), total);
                return out;
            }
        }
        panic!("could not construct exact-length note of {total} bytes");
    };

    // Exact KT_MAX_NOTE_BYTES (131,072) decodes and verifies cleanly.
    let exact = make_padded(KT_MAX_NOTE_BYTES);
    let note = decode_note(&exact).unwrap();
    assert_eq!(note.encode().as_bytes(), exact.as_slice());
    verify_checkpoint(
        &note,
        DIR_ORIGIN,
        f.log.public_key(),
        &f.policy,
        f.p.crypto(),
    )
    .unwrap();

    // One byte longer (131,073) with otherwise valid format is refused with Codec.
    let too_long = make_padded(KT_MAX_NOTE_BYTES + 1);
    assert_eq!(decode_note(&too_long), Err(CoreError::Codec));
}

#[test]
fn key_name_rules_and_255_byte_limit() {
    let f = QuorumFixture::new(1, 1);
    let root = [0x31; 32];
    let text = checkpoint_text(DIR_ORIGIN, 1, &root);
    let valid_log = log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto());

    // Decoder rejects invalid origin names (empty, '+', whitespace, control char).
    for bad_origin in ["", "a+b", "a b", "a\tb", "a\u{00a0}b", "a\x00b", "a\x1fb"] {
        let bad_text = format!("{bad_origin}\n1\n{}\n", base64::encode(&root));
        assert_eq!(
            decode_note(&build_note(&bad_text, std::slice::from_ref(&valid_log))),
            Err(CoreError::Codec),
            "expected Codec for origin {bad_origin:?}"
        );
    }

    // Decoder rejects invalid signature-line names.
    for bad_sig_name in ["", "a+b", "a\u{00a0}b", "a\x00b", "a\x07b"] {
        let bad_line = format!("— {bad_sig_name} AAAAAAAA\n");
        assert_eq!(
            decode_note(&build_note(&text, &[valid_log.clone(), bad_line])),
            Err(CoreError::Codec),
            "expected Codec for sig name {bad_sig_name:?}"
        );
    }

    // Policy rejects invalid witness names (own or external).
    for bad_name in ["", "a+b", "a b", "a\x00b", "a\u{00a0}b"] {
        assert_eq!(
            QuorumPolicy::new(
                witness(bad_name, &f.own),
                vec![witness("ext1.example/v1", &f.ext[0])],
                1,
                1,
            ),
            Err(CoreError::KtPolicyInvalid)
        );
        assert_eq!(
            QuorumPolicy::new(
                witness("witness.gotthard.ch/v1", &f.own),
                vec![witness(bad_name, &f.ext[0])],
                1,
                1,
            ),
            Err(CoreError::KtPolicyInvalid)
        );
    }

    // C2SP 255-byte limit (M2): 255 bytes accepted in decoder and policy; 256 bytes refused.
    let name_255 = "n".repeat(KT_MAX_KEY_NAME_BYTES);
    let name_256 = "n".repeat(KT_MAX_KEY_NAME_BYTES + 1);

    let text_255 = checkpoint_text(&name_255, 1, &root);
    let sig_255 = format!("— {name_255} AAAAAAAA\n");
    let raw_255 = build_note(&text_255, &[sig_255]);
    assert!(decode_note(&raw_255).is_ok());

    let text_256 = checkpoint_text(&name_256, 1, &root);
    let raw_origin_256 = build_note(&text_256, std::slice::from_ref(&valid_log));
    assert_eq!(decode_note(&raw_origin_256), Err(CoreError::Codec));

    let sig_256 = format!("— {name_256} AAAAAAAA\n");
    assert_eq!(
        decode_note(&build_note(&text, &[valid_log, sig_256])),
        Err(CoreError::Codec)
    );

    QuorumPolicy::new(
        witness(&name_255, &f.own),
        vec![witness("ext1.example/v1", &f.ext[0])],
        1,
        1,
    )
    .unwrap();
    assert_eq!(
        QuorumPolicy::new(
            witness(&name_256, &f.own),
            vec![witness("ext1.example/v1", &f.ext[0])],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );
    assert_eq!(
        QuorumPolicy::new(
            witness("witness.gotthard.ch/v1", &f.own),
            vec![witness(&name_256, &f.ext[0])],
            1,
            1,
        ),
        Err(CoreError::KtPolicyInvalid)
    );
}

#[test]
fn log_key_reused_as_witness_refused() {
    let f = QuorumFixture::new(1, 1);
    let text = checkpoint_text(DIR_ORIGIN, 3, &[0x71; 32]);

    // Log key also configured as external witness -> Err(KtPolicyInvalid).
    let policy_ext_clash = QuorumPolicy::new(
        witness("witness.gotthard.ch/v1", &f.own),
        vec![witness("ext1.example/v1", &f.log)],
        1,
        1,
    )
    .unwrap();
    let raw_ext = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.own, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.log, &text, T0, f.p.crypto()),
        ],
    );
    assert_eq!(
        verify_checkpoint(
            &decode_note(&raw_ext).unwrap(),
            DIR_ORIGIN,
            f.log.public_key(),
            &policy_ext_clash,
            f.p.crypto(),
        ),
        Err(CoreError::KtPolicyInvalid)
    );

    // Log key also configured as own witness -> Err(KtPolicyInvalid).
    let policy_own_clash = QuorumPolicy::new(
        witness("witness.gotthard.ch/v1", &f.log),
        vec![witness("ext1.example/v1", &f.ext[0])],
        1,
        1,
    )
    .unwrap();
    let raw_own = build_note(
        &text,
        &[
            log_sig_line(DIR_ORIGIN, &f.log, &text, f.p.crypto()),
            cosig_line("witness.gotthard.ch/v1", &f.log, &text, T0, f.p.crypto()),
            cosig_line("ext1.example/v1", &f.ext[0], &text, T0, f.p.crypto()),
        ],
    );
    assert_eq!(
        verify_checkpoint(
            &decode_note(&raw_own).unwrap(),
            DIR_ORIGIN,
            f.log.public_key(),
            &policy_own_clash,
            f.p.crypto(),
        ),
        Err(CoreError::KtPolicyInvalid)
    );
}

#[test]
fn upstream_witness_ed25519_checkpoints_and_consistency_verify() {
    // Outside test data for C2SP signed-note parsing, 0x01 Ed25519 key-ID and signature
    // verification, and RFC 6962 consistency proof verification:
    //   Repository: https://github.com/transparency-dev/witness
    //   File:       witness/witness_test.go (lines 35, 41-48)
    //   Commit:     062b854fac253b66e92285ff124869c817630917
    //   Licence:    Apache License, Version 2.0
    //   Copyright:  Copyright 2021 Google LLC. All Rights Reserved.
    const M_PK: &str = "monkeys+db4d9f7e+AULaJMvTtDLHPUcUrjdDad9vDlh/PTfC2VV60JUtCfWT";
    const M_INIT: &str = "monkeys\n5\n41smjBUiAU70EtKlT6lIOIYtRTYxYXsDB+XHfcvu/BE=\n\n— monkeys 202fftzGl3LVoqjXfwCFZZXs8I+5G22+Ek2K0AOyBuSJ/8/CZawNF+6fNlTKOCd622pbzJNkkJFWuw9DbicZCkEx9AY=\n";
    const M_NEXT: &str = "monkeys\n8\nV8K9aklZ4EPB+RMOk1/8VsJUdFZR77GDtZUQq84vSbo=\n\n— monkeys 202ffoUEboiQYpHzICeaFmoy3RNviHTpAxYrq/eO4QQVQMvu9UebKBMX2MJC76NLthZaKsnKbCA8GxrjePZhvDCH7Ag=\n";
    const CONS_PROOF_HEX: [&str; 4] = [
        "b9e1d62618f7fee8034e4c5010f727ab24d8e4705cb296c374bf2025a87a10d2",
        "aac66cd7a79ce4012d80762fe8eec3a77f22d1ca4145c3f4cee022e7efcd599d",
        "89d0f753f66a290c483b39cd5e9eafb12021293395fad3d4a2ad053cfbcfdc9e",
        "29e40bb79c966f4c6fe96aff6f30acfce5f3e8d84c02215175d6e018a5dee833",
    ];

    let p = Provider::default();
    let crypto = p.crypto();

    // Parse verifier key string `<name>+<key_id_hex>+<base64(0x01 || pk)>` and verify key ID.
    let vkey_parts: Vec<&str> = M_PK.split('+').collect();
    assert_eq!(vkey_parts.len(), 3);
    let key_bytes = base64::decode(vkey_parts[2].as_bytes()).unwrap();
    assert_eq!(key_bytes.len(), 33);
    assert_eq!(key_bytes[0], 0x01);
    let log_pk = &key_bytes[1..];
    let expected_kid: [u8; 4] = hex_to_bytes(vkey_parts[1]).try_into().unwrap();
    assert_eq!(
        key_id("monkeys", 0x01, log_pk, crypto).unwrap(),
        expected_kid
    );

    // Decode both upstream notes unchanged under our strict C2SP parser.
    let init_raw = decode_note(M_INIT.as_bytes()).unwrap();
    assert_eq!(init_raw.encode(), M_INIT);
    assert_eq!(init_raw.checkpoint().origin, "monkeys");
    assert_eq!(init_raw.checkpoint().size, 5);
    assert_eq!(init_raw.signatures().len(), 1);
    assert_eq!(init_raw.signatures()[0].key_id, expected_kid);

    let next_raw = decode_note(M_NEXT.as_bytes()).unwrap();
    assert_eq!(next_raw.encode(), M_NEXT);
    assert_eq!(next_raw.checkpoint().origin, "monkeys");
    assert_eq!(next_raw.checkpoint().size, 8);
    assert_eq!(next_raw.signatures().len(), 1);
    assert_eq!(next_raw.signatures()[0].key_id, expected_kid);

    // These upstream notes carry only the log's 0x01 Ed25519 signature (no witnesses).
    // Rather than loosening `verify_checkpoint`'s witness-quorum requirement, append local
    // test-generated witness cosignatures (not independent outside data) so `verify_checkpoint`
    // checks the upstream 0x01 log signatures unmodified.
    let own = new_key(&p, 0x5A);
    let ext = new_key(&p, 0x5B);
    let policy = QuorumPolicy::new(
        witness("witness.gotthard.ch/v1", &own),
        vec![witness("ext1.example/v1", &ext)],
        1,
        1,
    )
    .unwrap();

    let with_test_witnesses = |raw: &str, text: &str| {
        let mut s = String::from(raw);
        s.push_str(&cosig_line(
            "witness.gotthard.ch/v1",
            &own,
            text,
            T0,
            crypto,
        ));
        s.push_str(&cosig_line("ext1.example/v1", &ext, text, T0, crypto));
        decode_note(s.as_bytes()).unwrap()
    };

    let init_note = with_test_witnesses(M_INIT, init_raw.text());
    let v_init = verify_checkpoint(&init_note, "monkeys", log_pk, &policy, crypto).unwrap();
    let next_note = with_test_witnesses(M_NEXT, next_raw.text());
    let v_next = verify_checkpoint(&next_note, "monkeys", log_pk, &policy, crypto).unwrap();

    // Replacing one Base64 character in the upstream 0x01 log signature fails verification.
    let mut bad_init = init_note.encode();
    let sig_pos = bad_init.find("202fftz").unwrap();
    bad_init.replace_range(sig_pos + 10..sig_pos + 11, "A");
    assert_eq!(
        verify_checkpoint(
            &decode_note(bad_init.as_bytes()).unwrap(),
            "monkeys",
            log_pk,
            &policy,
            crypto,
        ),
        Err(CoreError::KtQuorum)
    );

    // Verify the upstream RFC 6962 consistency proof from size 5 to size 8.
    let proof: Vec<[u8; 32]> = CONS_PROOF_HEX
        .iter()
        .map(|h| hex_to_bytes(h).try_into().unwrap())
        .collect();
    verify_consistency(v_init.checkpoint(), v_next.checkpoint(), &proof, crypto).unwrap();

    // Flipping one bit in the upstream consistency proof fails verification.
    let mut bad_proof = proof;
    bad_proof[0][0] ^= 0x01;
    assert_eq!(
        verify_consistency(v_init.checkpoint(), v_next.checkpoint(), &bad_proof, crypto),
        Err(CoreError::KtInclusion)
    );
}

#[test]
fn upstream_tessera_cosignature_v1_key_id_matches() {
    // Outside test data for C2SP 0x04 Ed25519 cosignature verifier key-ID derivation
    // (key-ID layer only; upstream C2SP witness repos generate 0x04 cosignatures dynamically
    // rather than checking in a static 0x04 cosignature paired with its checkpoint body):
    //   Repository: https://github.com/transparency-dev/tessera
    //   File:       internal/witness/client_test.go (line 48)
    //   Commit:     89fbe107a89eb811315fd1edd5920e3fb3d5bf3a
    //   Licence:    Apache License, Version 2.0
    //   Copyright:  Copyright 2025 Google LLC. All Rights Reserved.
    const WIT2_ALT_VKEY: &str = "Wit2+112f0455+BCy8NYvyk7N1dkxNxgrI3YAJzQDc0FIfs0q7q8U/cwOF";

    let p = Provider::default();
    let parts: Vec<&str> = WIT2_ALT_VKEY.split('+').collect();
    assert_eq!(parts.len(), 3);
    let key_bytes = base64::decode(parts[2].as_bytes()).unwrap();
    assert_eq!(key_bytes.len(), 33);
    assert_eq!(key_bytes[0], 0x04);
    let expected_kid: [u8; 4] = hex_to_bytes(parts[1]).try_into().unwrap();
    assert_eq!(
        key_id(parts[0], 0x04, &key_bytes[1..], p.crypto()).unwrap(),
        expected_kid
    );
}
