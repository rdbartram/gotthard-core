//! Integration tests for S0b T6b: `KtState`, staleness warnings, action gates,
//! and pending-anchor attested-time starts (`spec/08-key-transparency.md`).

use gotthard_core::{
    account::Account,
    device::Device,
    generate_recovery_key,
    kt::{
        base64, decode_note, key_id, verify_checkpoint, verify_latest_root, AuditOutcome,
        EpochRoot, KtAction, KtGate, KtState, QuorumPolicy, VerifiedEpochRoot, WitnessKey,
        KT_DIRECTORY_ORIGIN,
    },
    store::StateStore,
    AccountId, CoreError, SecurityEvent, TimeSample, VecSink, GOTTHARD_SUITE, KT_BLOCK_SECS,
    KT_MAX_FUTURE_SECS, KT_MAX_STALENESS_SECS, KT_PENDING_EXPIRY_SECS, KT_WARN_SECS,
    MAX_KT_PENDING,
};
use gotthard_testkit::InMemoryKeyStore;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, signatures::Signer, OpenMlsProvider};

const ORIGIN: &str = KT_DIRECTORY_ORIGIN;
const OWN_WITNESS: &str = "witness.gotthard.ch";
const EXT_A: &str = "ext-a.example";
const EXT_B: &str = "ext-b.example";
const EXT_C: &str = "ext-c.example";
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const BASE_TIME: u64 = 1_765_843_200;

fn sample(offset_secs: u64) -> TimeSample {
    TimeSample {
        wall_secs: BASE_TIME + offset_secs,
        mono_secs: offset_secs,
        boot_id: [0xA1; 16],
    }
}

fn sha256(p: &Provider, data: &[u8]) -> [u8; 32] {
    p.crypto()
        .hash(GOTTHARD_SUITE.hash_algorithm(), data)
        .unwrap()
        .try_into()
        .unwrap()
}

fn node_hash(p: &Provider, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(p, &buf)
}

fn mth(p: &Provider, leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => sha256(p, &[]),
        1 => leaves[0],
        n => {
            let k = n.next_power_of_two() >> 1;
            let l = mth(p, &leaves[..k]);
            let r = mth(p, &leaves[k..]);
            node_hash(p, &l, &r)
        }
    }
}

fn inclusion_proof(p: &Provider, leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = n.next_power_of_two() >> 1;
    if index < k {
        let mut proof = inclusion_proof(p, &leaves[..k], index);
        proof.push(mth(p, &leaves[k..]));
        proof
    } else {
        let mut proof = inclusion_proof(p, &leaves[k..], index - k);
        proof.push(mth(p, &leaves[..k]));
        proof
    }
}

fn subproof(p: &Provider, m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
    let n = leaves.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![mth(p, leaves)]
        };
    }
    let k = n.next_power_of_two() >> 1;
    if m <= k {
        let mut out = subproof(p, m, &leaves[..k], complete);
        out.push(mth(p, &leaves[k..]));
        out
    } else {
        let mut out = subproof(p, m - k, &leaves[k..], false);
        out.push(mth(p, &leaves[..k]));
        out
    }
}

fn consistency_proof(p: &Provider, leaves: &[[u8; 32]], old_size: usize) -> Vec<[u8; 32]> {
    if old_size == 0 || old_size == leaves.len() {
        return Vec::new();
    }
    subproof(p, old_size, leaves, true)
}

struct TestKeys {
    log: Device,
    own: Device,
    ext_a: Device,
    ext_b: Device,
    ext_c: Device,
}

impl TestKeys {
    fn generate(p: &Provider) -> Self {
        Self {
            log: Device::generate(p, AccountId([0x01; 32])).unwrap(),
            own: Device::generate(p, AccountId([0x02; 32])).unwrap(),
            ext_a: Device::generate(p, AccountId([0x03; 32])).unwrap(),
            ext_b: Device::generate(p, AccountId([0x04; 32])).unwrap(),
            ext_c: Device::generate(p, AccountId([0x05; 32])).unwrap(),
        }
    }

    fn policy(&self, external_needed: u8, time_externals_needed: u8) -> QuorumPolicy {
        QuorumPolicy::new(
            WitnessKey {
                name: OWN_WITNESS.to_owned(),
                ed25519: self.own.public_key().to_vec(),
            },
            vec![
                WitnessKey {
                    name: EXT_A.to_owned(),
                    ed25519: self.ext_a.public_key().to_vec(),
                },
                WitnessKey {
                    name: EXT_B.to_owned(),
                    ed25519: self.ext_b.public_key().to_vec(),
                },
                WitnessKey {
                    name: EXT_C.to_owned(),
                    ed25519: self.ext_c.public_key().to_vec(),
                },
            ],
            external_needed,
            time_externals_needed,
        )
        .unwrap()
    }

    fn sign_note(
        &self,
        p: &Provider,
        origin: &str,
        size: u64,
        root: [u8; 32],
        own_time: u64,
        externals: &[(&str, &Device, u64)],
    ) -> String {
        let text = format!("{origin}\n{size}\n{}\n", base64::encode(&root));
        let mut out = format!("{text}\n");

        // Log signature (0x01)
        let log_kid = key_id(origin, 0x01, self.log.public_key(), p.crypto()).unwrap();
        let log_sig = self.log.signer().sign(text.as_bytes()).unwrap();
        let mut raw = Vec::with_capacity(4 + log_sig.len());
        raw.extend_from_slice(&log_kid);
        raw.extend_from_slice(&log_sig);
        out.push_str(&format!("— {origin} {}\n", base64::encode(&raw)));

        // Own witness (0x04)
        append_cosig(&mut out, p, OWN_WITNESS, &self.own, own_time, &text);

        // External witnesses (0x04)
        for &(name, dev, t) in externals {
            append_cosig(&mut out, p, name, dev, t, &text);
        }
        out
    }

    fn make_verified_root(
        &self,
        p: &Provider,
        leaves: &[EpochRoot],
        policy: &QuorumPolicy,
        own_time: u64,
        externals: &[(&str, &Device, u64)],
    ) -> VerifiedEpochRoot {
        let hashes: Vec<[u8; 32]> = leaves
            .iter()
            .map(|l| l.leaf_hash(p.crypto()).unwrap())
            .collect();
        let root = mth(p, &hashes);
        let note_str = self.sign_note(p, ORIGIN, leaves.len() as u64, root, own_time, externals);
        let note = decode_note(note_str.as_bytes()).unwrap();
        let cp =
            verify_checkpoint(&note, ORIGIN, self.log.public_key(), policy, p.crypto()).unwrap();
        let proof = inclusion_proof(p, &hashes, leaves.len() - 1);
        verify_latest_root(&cp, leaves.last().unwrap(), &proof, p.crypto()).unwrap()
    }
}

fn append_cosig(out: &mut String, p: &Provider, name: &str, dev: &Device, time: u64, text: &str) {
    let kid = key_id(name, 0x04, dev.public_key(), p.crypto()).unwrap();
    let msg = format!("cosignature/v1\ntime {time}\n{text}");
    let sig = dev.signer().sign(msg.as_bytes()).unwrap();
    let mut raw = Vec::with_capacity(4 + 8 + sig.len());
    raw.extend_from_slice(&kid);
    raw.extend_from_slice(&time.to_be_bytes());
    raw.extend_from_slice(&sig);
    out.push_str(&format!("— {name} {}\n", base64::encode(&raw)));
}

fn leaf_hashes(p: &Provider, leaves: &[EpochRoot]) -> Vec<[u8; 32]> {
    leaves
        .iter()
        .map(|l| l.leaf_hash(p.crypto()).unwrap())
        .collect()
}

#[test]
fn old_root_replay_does_not_reset_timer() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let er100 = EpochRoot {
        akd_epoch: 100,
        root: [0x10; 32],
        logged_at: BASE_TIME,
    };
    let er101 = EpochRoot {
        akd_epoch: 101,
        root: [0x11; 32],
        logged_at: BASE_TIME + 6 * HOUR,
    };
    let leaves = vec![er100, er101];
    let hashes = leaf_hashes(&p, &leaves);

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v100 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v100, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v100, sample(0), &mut VecSink::default())
        .unwrap();

    // Latest checkpoint holds epoch 101, but server tries to pass epoch 100's root with its
    // valid inclusion proof at index 0. Must be refused by verify_latest_root.
    let root_101 = mth(&p, &hashes);
    let note_101 = keys.sign_note(
        &p,
        ORIGIN,
        2,
        root_101,
        BASE_TIME + DAY,
        &[(EXT_A, &keys.ext_a, BASE_TIME + DAY)],
    );
    let cp_101 = verify_checkpoint(
        &decode_note(note_101.as_bytes()).unwrap(),
        ORIGIN,
        keys.log.public_key(),
        &policy,
        p.crypto(),
    )
    .unwrap();
    let proof_idx0 = inclusion_proof(&p, &hashes, 0);
    assert_eq!(
        verify_latest_root(&cp_101, &er100, &proof_idx0, p.crypto()),
        Err(CoreError::KtInclusion)
    );

    // Timer was never reset, so warning fires by hour 24.
    let mut sink = VecSink::default();
    state.check_freshness(sample(KT_WARN_SECS), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn lower_akd_epoch_refused() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 10,
            root: [0x10; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 9,
            root: [0x09; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    assert_eq!(
        state.advance(&v2, &cproof, p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );
    assert_eq!(state.highest().unwrap().akd_epoch, 10);
}

#[test]
fn same_epoch_other_root_is_split_view() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 10,
            root: [0xAA; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 10,
            root: [0xBB; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    let mut sink = VecSink::default();
    assert_eq!(
        state.advance(&v2, &cproof, p.crypto(), &mut sink),
        Err(CoreError::KtSplitView)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtSplitView {
            size: 2,
            akd_epoch: 10,
        }]
    );
}

#[test]
fn conflicting_checkpoints_same_size_raise_split_view() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let branch_a = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let branch_b = vec![EpochRoot {
        akd_epoch: 2,
        root: [0x22; 32],
        logged_at: BASE_TIME + HOUR,
    }];

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let va = keys.make_verified_root(
        &p,
        &branch_a,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&va, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    let vb = keys.make_verified_root(
        &p,
        &branch_b,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_B, &keys.ext_b, BASE_TIME + HOUR)],
    );
    let mut sink = VecSink::default();
    assert_eq!(
        state.advance(&vb, &[], p.crypto(), &mut sink),
        Err(CoreError::KtSplitView)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtSplitView {
            size: 1,
            akd_epoch: 2,
        }]
    );
}

#[test]
fn same_size_newer_cosignature_does_not_refresh_age() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v0 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v0, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v0, sample(0), &mut VecSink::default())
        .unwrap();

    // External re-signs the exact same tree size with a fresh timestamp 12 h later.
    let v_resigned = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + 12 * HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 12 * HOUR)],
    );
    state
        .advance(&v_resigned, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v_resigned, sample(12 * HOUR), &mut VecSink::default())
        .unwrap();

    // At hour 24, warning MUST still fire because akd_epoch did not increase — even if the
    // wall clock is rolled back (proving `observed` was not refreshed at hour 12 either).
    let mut sink = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
    let mut sink_rb = VecSink::default();
    state.check_freshness(
        TimeSample {
            wall_secs: BASE_TIME - DAY,
            mono_secs: 24 * HOUR,
            boot_id: [0xA1; 16],
        },
        &mut sink_rb,
    );
    assert_eq!(
        sink_rb.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );

    // Even if the operator appends a second leaf for the SAME (akd_epoch, root) with a newer
    // logged_at = BASE_TIME + 12h, record_audit MUST NOT reset the staleness timer.
    let dup_leaves = vec![
        leaves[0],
        EpochRoot {
            akd_epoch: 1,
            root: [0x11; 32],
            logged_at: BASE_TIME + 12 * HOUR,
        },
    ];
    let v_dup = keys.make_verified_root(
        &p,
        &dup_leaves,
        &policy,
        BASE_TIME + 12 * HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 12 * HOUR)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &dup_leaves), 1);
    state
        .advance(&v_dup, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v_dup, sample(12 * HOUR), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.last_audit_evidence_time(), Some(BASE_TIME));
    let mut sink_dup = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink_dup);
    assert_eq!(
        sink_dup.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn empty_heartbeat_epoch_refreshes_age() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let dir_root = [0x42; 32];
    let leaves = vec![
        EpochRoot {
            akd_epoch: 1,
            root: dir_root,
            logged_at: BASE_TIME,
        },
        // Empty heartbeat epoch: same akd directory root, higher akd_epoch and log size.
        EpochRoot {
            akd_epoch: 2,
            root: dir_root,
            logged_at: BASE_TIME + 6 * HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + 6 * HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 6 * HOUR)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    state
        .advance(&v2, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v2, sample(6 * HOUR), &mut VecSink::default())
        .unwrap();

    // At hour 24 (18 h after heartbeat), still fresh — no warning!
    let mut sink = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink);
    assert!(sink.0.is_empty());

    // At hour 30 (24 h after heartbeat), warning fires with `since = BASE_TIME + 6h`.
    state.check_freshness(sample(30 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning {
            since: BASE_TIME + 6 * HOUR
        }]
    );
}

#[test]
fn rollback_to_smaller_size_refused() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 1,
            root: [0x01; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );
    state
        .advance(&v2, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    assert_eq!(
        state.advance(&v1, &[], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );

    // Smaller tree size with the SAME akd_epoch must also return KtRollback (not KtInclusion).
    let same_epoch_leaves = vec![
        EpochRoot {
            akd_epoch: 5,
            root: [0x05; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 5,
            root: [0x05; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let mut state2 = KtState::new(ORIGIN, sample(0)).unwrap();
    let s2_size2 = keys.make_verified_root(
        &p,
        &same_epoch_leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );
    state2
        .advance(&s2_size2, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    let s2_size1 = keys.make_verified_root(
        &p,
        &same_epoch_leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    assert_eq!(
        state2.advance(&s2_size1, &[], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );
}

#[test]
fn stale_checkpoint_keeps_devices_working_and_warns() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x55; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // 25 hours with nothing new: trusted state remains readable, warning repeats on every poll,
    // and new-device admission (O13: KT_MAX_STALENESS_SECS = 24h) fails with KtStale.
    let mut sink = VecSink::default();
    state.check_freshness(sample(25 * HOUR), &mut sink);
    state.check_freshness(sample(25 * HOUR + 60), &mut sink);
    assert_eq!(sink.0.len(), 2);
    assert_eq!(
        sink.0[0],
        SecurityEvent::KtStaleWarning { since: BASE_TIME }
    );
    assert_eq!(
        sink.0[1],
        SecurityEvent::KtStaleWarning { since: BASE_TIME }
    );

    assert_eq!(state.highest().unwrap().root, [0x55; 32]);
    assert_eq!(state.trusted_checkpoint().unwrap().size, 1);
    assert_eq!(
        state.check_admission_freshness(sample(25 * HOUR)),
        Err(CoreError::KtStale)
    );
}

#[test]
fn withheld_checkpoints_raise_alarm_before_recovery_can_mature() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    let mut sink = VecSink::default();
    state.check_freshness(sample(23 * HOUR), &mut sink);
    assert!(sink.0.is_empty());

    // By hour 24 (well before the 72 h recovery delay), alarm fires.
    state.check_freshness(sample(24 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn fresh_checkpoint_without_own_audit_still_warns() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let mut leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // Advance every 6 hours with fresh checkpoints, but NEVER call record_audit.
    for step in 1..=4u64 {
        let t = BASE_TIME + step * 6 * HOUR;
        let old_size = leaves.len();
        leaves.push(EpochRoot {
            akd_epoch: step + 1,
            root: [step as u8 + 1; 32],
            logged_at: t,
        });
        let v = keys.make_verified_root(&p, &leaves, &policy, t, &[(EXT_A, &keys.ext_a, t)]);
        let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), old_size);
        state
            .advance(&v, &cproof, p.crypto(), &mut VecSink::default())
            .unwrap();
    }

    let mut sink = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn future_dated_cosignature_does_not_mask_staleness() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 1,
            root: [0x01; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + 12 * HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // Case 1: Only external signs 1 year in the future -> quorum passes, ignored for freshness.
    let one_year_ahead = BASE_TIME + 365 * DAY;
    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + 12 * HOUR,
        &[(EXT_A, &keys.ext_a, one_year_ahead)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    state
        .advance(&v2, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v2, sample(12 * HOUR), &mut VecSink::default())
        .unwrap();

    let mut sink = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );

    // Case 2: Future-dated external + stale external -> only the stale external counts for freshness.
    let mut leaves3 = leaves.clone();
    leaves3.push(EpochRoot {
        akd_epoch: 3,
        root: [0x03; 32],
        logged_at: BASE_TIME + 24 * HOUR,
    });
    let v3 = keys.make_verified_root(
        &p,
        &leaves3,
        &policy,
        BASE_TIME + 24 * HOUR,
        &[
            (EXT_A, &keys.ext_a, one_year_ahead),
            (EXT_B, &keys.ext_b, BASE_TIME),
        ],
    );
    let cproof3 = consistency_proof(&p, &leaf_hashes(&p, &leaves3), 2);
    state
        .advance(&v3, &cproof3, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v3, sample(24 * HOUR), &mut VecSink::default())
        .unwrap();

    let mut sink2 = VecSink::default();
    state.check_freshness(sample(24 * HOUR), &mut sink2);
    assert_eq!(
        sink2.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn two_externals_needed_uses_second_latest_time() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(2, 2);

    // logged_at = BASE_TIME + 200 (within 300 s of EXT_B's BASE_TIME so verify_latest_root accepts
    // it under external_time() = BASE_TIME, yet strictly greater than BASE_TIME so evidence_time
    // must pick the 2nd-latest external time BASE_TIME rather than EXT_A or logged_at).
    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME + 200,
    }];
    let mut state = KtState::new(ORIGIN, sample(25 * HOUR)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + 25 * HOUR,
        &[
            (EXT_A, &keys.ext_a, BASE_TIME + 25 * HOUR),
            (EXT_B, &keys.ext_b, BASE_TIME),
        ],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(25 * HOUR), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.last_audit_evidence_time(), Some(BASE_TIME));

    let mut sink = VecSink::default();
    state.check_freshness(sample(25 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );

    // Also verify when one external is future-dated (+1 year), it is ignored for freshness and
    // the 2nd latest among the remaining non-future externals (EXT_C at BASE_TIME + 1h) is used.
    let leaves2 = vec![
        leaves[0],
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + 25 * HOUR,
        },
    ];
    let v2 = keys.make_verified_root(
        &p,
        &leaves2,
        &policy,
        BASE_TIME + 25 * HOUR,
        &[
            (EXT_A, &keys.ext_a, BASE_TIME + 365 * DAY),
            (EXT_B, &keys.ext_b, BASE_TIME + 25 * HOUR),
            (EXT_C, &keys.ext_c, BASE_TIME + HOUR),
        ],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves2), 1);
    state
        .advance(&v2, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v2, sample(25 * HOUR), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.last_audit_evidence_time(), Some(BASE_TIME + HOUR));

    let mut sink2 = VecSink::default();
    state.check_freshness(sample(25 * HOUR), &mut sink2);
    assert_eq!(
        sink2.0,
        vec![SecurityEvent::KtStaleWarning {
            since: BASE_TIME + HOUR
        }]
    );
}

#[test]
fn lagged_external_with_fresh_signatures_still_warns() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    // Operator logged epoch 1 three days ago (true logged_at), lagged external signs it today.
    let now_offset = 3 * DAY;
    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(now_offset)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + now_offset,
        &[(EXT_C, &keys.ext_c, BASE_TIME + now_offset)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(now_offset), &mut VecSink::default())
        .unwrap();

    // evidence_time = min(logged_at = BASE_TIME, ext_time = BASE_TIME + 3d) = BASE_TIME -> stale!
    let mut sink = VecSink::default();
    state.check_freshness(sample(now_offset), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn forward_dated_logged_at_hides_lag_is_a_stated_residual() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy_1_of_3 = keys.policy(1, 1);
    let policy_2_of_3 = keys.policy(2, 2);

    let now_offset = 3 * DAY;
    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        // Operator falsifies logged_at to match the lagged external's fresh cosignature.
        logged_at: BASE_TIME + now_offset,
    }];
    let hashes = leaf_hashes(&p, &leaves);
    let root = mth(&p, &hashes);
    let note_str = keys.sign_note(
        &p,
        ORIGIN,
        1,
        root,
        BASE_TIME + now_offset,
        &[(EXT_C, &keys.ext_c, BASE_TIME + now_offset)],
    );
    let note = decode_note(note_str.as_bytes()).unwrap();

    // Stated residual (O11): with 1 of 3 externals, false logged_at + single lagged external passes.
    let cp_1 = verify_checkpoint(
        &note,
        ORIGIN,
        keys.log.public_key(),
        &policy_1_of_3,
        p.crypto(),
    )
    .unwrap();
    let v1 = verify_latest_root(&cp_1, &leaves[0], &[], p.crypto()).unwrap();
    let mut state = KtState::new(ORIGIN, sample(now_offset)).unwrap();
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(now_offset), &mut VecSink::default())
        .unwrap();
    let mut sink = VecSink::default();
    state.check_freshness(sample(now_offset), &mut sink);
    assert!(sink.0.is_empty());

    // With 2 of 3 externals (strict majority), the single lagged external fails quorum.
    assert_eq!(
        verify_checkpoint(
            &note,
            ORIGIN,
            keys.log.public_key(),
            &policy_2_of_3,
            p.crypto(),
        ),
        Err(CoreError::KtQuorum)
    );
}

#[test]
fn logged_at_ahead_of_device_clock_refused() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    // 300 s ahead of device clock -> accepted.
    let ok_leaf = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME + KT_MAX_FUTURE_SECS,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v_ok = keys.make_verified_root(
        &p,
        &ok_leaf,
        &policy,
        BASE_TIME + KT_MAX_FUTURE_SECS,
        &[(EXT_A, &keys.ext_a, BASE_TIME + KT_MAX_FUTURE_SECS)],
    );
    state
        .advance(&v_ok, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v_ok, sample(0), &mut VecSink::default())
        .unwrap();

    // 301 s ahead of device clock -> KtLoggedAtInvalid.
    let bad_leaf = vec![
        ok_leaf[0],
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + KT_MAX_FUTURE_SECS + 1,
        },
    ];
    let v_bad = keys.make_verified_root(
        &p,
        &bad_leaf,
        &policy,
        BASE_TIME + KT_MAX_FUTURE_SECS + 1,
        &[(EXT_A, &keys.ext_a, BASE_TIME + KT_MAX_FUTURE_SECS + 1)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &bad_leaf), 1);
    state
        .advance(&v_bad, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        state.record_audit_for_test(&v_bad, sample(0), &mut VecSink::default()),
        Err(CoreError::KtLoggedAtInvalid)
    );
    assert_eq!(state.last_audited_epoch(), Some(1));
}

#[test]
fn wall_clock_set_back_still_warns() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // Wall clock rolled back by 10 days, while monotonic clock advances 24 hours.
    let rolled_back = TimeSample {
        wall_secs: BASE_TIME - 10 * DAY,
        mono_secs: KT_WARN_SECS,
        boot_id: [0xA1; 16],
    };
    let mut sink = VecSink::default();
    state.check_freshness(rolled_back, &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn adding_a_device_blocked_after_block_bound() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // At 25 h (warning tier, under 48 h): gate still allows ApproveDevice/WidenRoster.
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(25 * HOUR)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        state.gate(KtAction::WidenRoster, sample(25 * HOUR)),
        Ok(KtGate::Allow)
    );

    // At 49 h (past KT_BLOCK_SECS = 48 h): blocked with KtStale; existing data stays readable.
    const { assert!(49 * HOUR > KT_BLOCK_SECS) };
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
    assert_eq!(
        state.gate(KtAction::WidenRoster, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
    assert_eq!(state.highest().unwrap().root, [0x01; 32]);
}

#[test]
fn removal_veto_cancel_deny_never_blocked() {
    let state = KtState::new(ORIGIN, sample(0)).unwrap();
    for offset in [0, 25 * HOUR, 49 * HOUR, 90 * DAY] {
        for action in [
            KtAction::RemoveDevice,
            KtAction::Veto,
            KtAction::Cancel,
            KtAction::DenyTenantHistory,
        ] {
            assert_eq!(state.gate(action, sample(offset)), Ok(KtGate::Allow));
        }
    }
}

#[test]
fn bulk_export_needs_step_up_when_stale_but_is_never_refused() {
    let state = KtState::new(ORIGIN, sample(0)).unwrap();
    assert_eq!(
        state.gate(KtAction::BulkExport, sample(0)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        state.gate(KtAction::BulkExport, sample(23 * HOUR)),
        Ok(KtGate::Allow)
    );
    for offset in [25 * HOUR, 49 * HOUR, 90 * DAY] {
        assert_eq!(
            state.gate(KtAction::BulkExport, sample(offset)),
            Ok(KtGate::StepUp)
        );
    }
}

#[test]
fn replayed_old_checkpoint_and_audit_does_not_reset_timer() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 1,
            root: [0x01; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + 6 * HOUR,
        },
    ];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + 6 * HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 6 * HOUR)],
    );
    let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    state
        .advance(&v2, &cproof, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v2, sample(6 * HOUR), &mut VecSink::default())
        .unwrap();

    // Replay v1 -> advance refuses rollback, record_audit refuses non-highest.
    assert_eq!(
        state.advance(&v1, &[], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );

    // Smaller tree size with the SAME akd_epoch must also return KtRollback (not KtInclusion).
    let same_epoch_leaves = vec![
        EpochRoot {
            akd_epoch: 5,
            root: [0x05; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 5,
            root: [0x05; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let mut state2 = KtState::new(ORIGIN, sample(0)).unwrap();
    let s2_size2 = keys.make_verified_root(
        &p,
        &same_epoch_leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );
    state2
        .advance(&s2_size2, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    let s2_size1 = keys.make_verified_root(
        &p,
        &same_epoch_leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    assert_eq!(
        state2.advance(&s2_size1, &[], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );
    assert_eq!(
        state.record_audit_for_test(&v1, sample(29 * HOUR), &mut VecSink::default()),
        Err(CoreError::KtRollback)
    );

    // Replay v2 at hour 30 -> advance succeeds idempotently, record_audit does NOT reset timer.
    state
        .advance(&v2, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v2, sample(30 * HOUR), &mut VecSink::default())
        .unwrap();

    let mut sink = VecSink::default();
    state.check_freshness(sample(30 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning {
            since: BASE_TIME + 6 * HOUR
        }]
    );
}

#[test]
fn drip_fed_backlog_still_warns() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let mut leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // Device comes back online after 3 days; server drip-feeds old epochs (1h, 2h, 3h) one per hour.
    for h in 1..=6u64 {
        let old_t = BASE_TIME + h * HOUR;
        let old_size = leaves.len();
        leaves.push(EpochRoot {
            akd_epoch: 1 + h,
            root: [1 + h as u8; 32],
            logged_at: old_t,
        });
        let v =
            keys.make_verified_root(&p, &leaves, &policy, old_t, &[(EXT_A, &keys.ext_a, old_t)]);
        let cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), old_size);
        let now = sample(3 * DAY + h * HOUR);
        state
            .advance(&v, &cproof, p.crypto(), &mut VecSink::default())
            .unwrap();
        state
            .record_audit_for_test(&v, now, &mut VecSink::default())
            .unwrap();

        let mut sink = VecSink::default();
        state.check_freshness(now, &mut sink);
        assert_eq!(sink.0, vec![SecurityEvent::KtStaleWarning { since: old_t }]);
    }
}

#[test]
fn new_device_timer_starts_at_first_seen() {
    let p = Provider::default();
    let account_id = AccountId([0x77; 32]);
    let dev = Device::generate(&p, account_id).unwrap();
    let (code, rec_pk) = generate_recovery_key(&p).unwrap();
    let seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
    let (mut account, _roster) =
        Account::create(&p, &dev, rec_pk, seal_pk, None, sample(0)).unwrap();

    let mut sink = VecSink::default();
    account.check_kt_freshness(sample(23 * HOUR), &mut sink);
    assert!(sink.0.is_empty());

    account.check_kt_freshness(sample(24 * HOUR), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );

    // B-m6 (elapsed half): wall clock set back 10 days while monotonic clock reaches 24 h
    // must STILL emit KtStaleWarning (catches removing `elapsed_age`).
    let mut state_rb = KtState::new(ORIGIN, sample(0)).unwrap();
    let mut sink_rb = VecSink::default();
    state_rb.check_freshness(
        TimeSample {
            wall_secs: BASE_TIME - 10 * DAY,
            mono_secs: KT_WARN_SECS,
            boot_id: [0xA1; 16],
        },
        &mut sink_rb,
    );
    assert_eq!(
        sink_rb.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );

    // B-m6 (wall half): reboot with a later wall clock (+24 h, mono = 0, new boot_id). Reboot
    // credit is capped at 6 h (< 24 h), so ONLY `wall_age` reaches KT_WARN_SECS (catches
    // removing `wall_age`).
    let mut state_reboot = KtState::new(ORIGIN, sample(0)).unwrap();
    let mut sink_reboot = VecSink::default();
    state_reboot.check_freshness(
        TimeSample {
            wall_secs: BASE_TIME + KT_WARN_SECS,
            mono_secs: 0,
            boot_id: [0xB2; 16],
        },
        &mut sink_reboot,
    );
    assert_eq!(
        sink_reboot.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
}

#[test]
fn full_pending_table_never_evicts() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x01; 32],
        logged_at: BASE_TIME,
    }];
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    // Fill all MAX_KT_PENDING (8) slots.
    for i in 0..MAX_KT_PENDING {
        let h = [i as u8; 32];
        state
            .record_pending_anchor_for_test(h, i as u64, &v1, sample(0))
            .unwrap();
    }
    assert_eq!(state.pending_anchor_count_for_test(), MAX_KT_PENDING);

    // A 9th distinct entry MUST be refused and MUST NOT evict any existing entry.
    let overflow = [0xFF; 32];
    assert!(matches!(
        state.record_pending_anchor_for_test(overflow, 99, &v1, sample(HOUR)),
        Err(CoreError::LimitExceeded { .. })
    ));
    assert_eq!(state.pending_anchor_count_for_test(), MAX_KT_PENDING);
    assert!(state.pending_anchor_times_for_test(overflow, 99).is_none());
    for i in 0..MAX_KT_PENDING {
        let times = state
            .pending_anchor_times_for_test([i as u8; 32], i as u64)
            .expect("existing pending anchor must never be evicted");
        assert_eq!(times.get(EXT_A), Some(&BASE_TIME));
    }

    // Updating an existing entry keeps the earliest witness timestamp seen.
    let v1_later = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[
            (EXT_A, &keys.ext_a, BASE_TIME + HOUR),
            (EXT_B, &keys.ext_b, BASE_TIME + HOUR),
        ],
    );
    state
        .record_pending_anchor_for_test([0u8; 32], 0, &v1_later, sample(HOUR))
        .unwrap();
    let times0 = state.pending_anchor_times_for_test([0u8; 32], 0).unwrap();
    assert_eq!(times0.get(EXT_A), Some(&BASE_TIME));
    assert_eq!(times0.get(EXT_B), Some(&(BASE_TIME + HOUR)));

    // Dropping a cleared entry frees a slot.
    state.clear_pending_anchor_for_test([0u8; 32], 0);
    assert_eq!(state.pending_anchor_count_for_test(), MAX_KT_PENDING - 1);
    state
        .record_pending_anchor_for_test(overflow, 99, &v1, sample(2 * HOUR))
        .unwrap();
    assert_eq!(state.pending_anchor_count_for_test(), MAX_KT_PENDING);

    // After 30 days on both clocks, expired entries are pruned automatically.
    state.prune_expired_pending_anchors_for_test(sample(KT_PENDING_EXPIRY_SECS + 3 * HOUR));
    assert_eq!(state.pending_anchor_count_for_test(), 0);
}

#[test]
fn staleness_exact_boundaries_and_unaudited_admission() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    // Unaudited device cannot pass admission freshness check even at t = 0.
    assert_eq!(
        state.check_admission_freshness(sample(0)),
        Err(CoreError::KtStale)
    );

    let leaves = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let v1 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // Exact KT_WARN_SECS / KT_MAX_STALENESS_SECS boundary (86_399 vs 86_400).
    let mut sink = VecSink::default();
    state.check_freshness(sample(KT_WARN_SECS - 1), &mut sink);
    assert!(sink.0.is_empty());
    assert_eq!(
        state.gate(KtAction::BulkExport, sample(KT_WARN_SECS - 1)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        state.check_admission_freshness(sample(KT_MAX_STALENESS_SECS - 1)),
        Ok(())
    );

    state.check_freshness(sample(KT_WARN_SECS), &mut sink);
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtStaleWarning { since: BASE_TIME }]
    );
    assert_eq!(
        state.gate(KtAction::BulkExport, sample(KT_WARN_SECS)),
        Ok(KtGate::StepUp)
    );
    assert_eq!(
        state.check_admission_freshness(sample(KT_MAX_STALENESS_SECS)),
        Err(CoreError::KtStale)
    );

    // Exact KT_BLOCK_SECS boundary (172_799 vs 172_800).
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(KT_BLOCK_SECS - 1)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        state.gate(KtAction::WidenRoster, sample(KT_BLOCK_SECS - 1)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(KT_BLOCK_SECS)),
        Err(CoreError::KtStale)
    );
    assert_eq!(
        state.gate(KtAction::WidenRoster, sample(KT_BLOCK_SECS)),
        Err(CoreError::KtStale)
    );
}

#[test]
fn advance_and_audit_edge_cases_reject_malformed_inputs() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let leaves = vec![
        EpochRoot {
            akd_epoch: 1,
            root: [0x01; 32],
            logged_at: BASE_TIME,
        },
        EpochRoot {
            akd_epoch: 2,
            root: [0x02; 32],
            logged_at: BASE_TIME + HOUR,
        },
    ];
    let v1 = keys.make_verified_root(
        &p,
        &leaves[..1],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    let v2 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR)],
    );

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    // record_audit before any advance -> KtInclusion.
    assert_eq!(
        state.record_audit_for_test(&v1, sample(0), &mut VecSink::default()),
        Err(CoreError::KtInclusion)
    );
    // First advance with non-empty consistency proof -> KtInclusion.
    assert_eq!(
        state.advance(&v1, &[[0xAA; 32]], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtInclusion)
    );
    assert!(state.trusted_checkpoint().is_none());

    state
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    // record_audit with an unadvanced higher root -> KtInclusion.
    assert_eq!(
        state.record_audit_for_test(&v2, sample(HOUR), &mut VecSink::default()),
        Err(CoreError::KtInclusion)
    );
    // record_pending_anchor with an unadvanced root -> KtInclusion.
    assert_eq!(
        state.record_pending_anchor_for_test([0x11; 32], 1, &v2, sample(HOUR)),
        Err(CoreError::KtInclusion)
    );

    // Advance with wrong consistency proof -> KtInclusion; trusted state unchanged.
    let mut bad_cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    bad_cproof[0][0] ^= 0xFF;
    assert_eq!(
        state.advance(&v2, &bad_cproof, p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtInclusion)
    );
    assert_eq!(state.trusted_checkpoint().unwrap().size, 1);

    // Advance with different origin at the SAME size and DIFFERENT root -> KtInclusion (NOT KtSplitView).
    let other_origin = "gotthard.ch/kt-bundle/v1";
    let other_leaf = EpochRoot {
        akd_epoch: 1,
        root: [0xEE; 32],
        logged_at: BASE_TIME,
    };
    let h_other = other_leaf.leaf_hash(p.crypto()).unwrap();
    let other_note = decode_note(
        keys.sign_note(
            &p,
            other_origin,
            1,
            h_other,
            BASE_TIME,
            &[(EXT_A, &keys.ext_a, BASE_TIME)],
        )
        .as_bytes(),
    )
    .unwrap();
    let other_cp = verify_checkpoint(
        &other_note,
        other_origin,
        keys.log.public_key(),
        &policy,
        p.crypto(),
    )
    .unwrap();
    let other_v1 = verify_latest_root(&other_cp, &other_leaf, &[], p.crypto()).unwrap();
    let mut other_sink = VecSink::default();
    assert_eq!(
        state.advance(&other_v1, &[], p.crypto(), &mut other_sink),
        Err(CoreError::KtInclusion)
    );
    assert!(other_sink.0.is_empty());

    // Future-dated cosignature boundary: +300 s counts for freshness; +301 s is ignored.
    let exact_300 = keys.make_verified_root(
        &p,
        &leaves,
        &policy,
        BASE_TIME + HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + HOUR + KT_MAX_FUTURE_SECS)],
    );
    let good_cproof = consistency_proof(&p, &leaf_hashes(&p, &leaves), 1);
    state
        .advance(
            &exact_300,
            &good_cproof,
            p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    state
        .record_audit_for_test(&exact_300, sample(HOUR), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.last_audited_epoch(), Some(2));

    let mut leaves3 = leaves.clone();
    leaves3.push(EpochRoot {
        akd_epoch: 3,
        root: [0x03; 32],
        logged_at: BASE_TIME + 2 * HOUR,
    });
    let over_301 = keys.make_verified_root(
        &p,
        &leaves3,
        &policy,
        BASE_TIME + 2 * HOUR,
        &[(
            EXT_A,
            &keys.ext_a,
            BASE_TIME + 2 * HOUR + KT_MAX_FUTURE_SECS + 1,
        )],
    );
    let cproof3 = consistency_proof(&p, &leaf_hashes(&p, &leaves3), 2);
    state
        .advance(&over_301, &cproof3, p.crypto(), &mut VecSink::default())
        .unwrap();
    state
        .record_audit_for_test(&over_301, sample(2 * HOUR), &mut VecSink::default())
        .unwrap();
    // Ignored for freshness: last_audited_epoch remains 2.
    assert_eq!(state.last_audited_epoch(), Some(2));

    // Reconcile pending anchors drops disappeared entries and keeps active entry.
    state
        .record_pending_anchor_for_test([0xAA; 32], 1, &over_301, sample(2 * HOUR))
        .unwrap();
    state
        .record_pending_anchor_for_test([0xBB; 32], 2, &over_301, sample(2 * HOUR))
        .unwrap();
    assert_eq!(state.pending_anchor_count_for_test(), 2);
    state.reconcile_pending_anchor_for_test(Some(([0xAA; 32], 1)));
    assert_eq!(state.pending_anchor_count_for_test(), 1);
    assert!(state.pending_anchor_times_for_test([0xAA; 32], 1).is_some());
    assert!(state.pending_anchor_times_for_test([0xBB; 32], 2).is_none());
    state.reconcile_pending_anchor_for_test(None);
    assert_eq!(state.pending_anchor_count_for_test(), 0);
}

#[test]
fn restored_account_at_hour_49_keeps_warning_and_block_until_audit() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let account_id = AccountId([0x88; 32]);
    let dev = Device::generate(&p, account_id).unwrap();
    let (code, rec_pk) = generate_recovery_key(&p).unwrap();
    let seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
    let (mut account, _roster) =
        Account::create(&p, &dev, rec_pk, seal_pk, None, sample(0)).unwrap();

    // Advance & audit at hour 0.
    let leaves1 = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let v1 = keys.make_verified_root(
        &p,
        &leaves1,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    account
        .kt_state_mut(sample(0))
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    account
        .kt_state_mut(sample(0))
        .record_audit_for_test(&v1, sample(0), &mut VecSink::default())
        .unwrap();

    // At hour 49 before restart: warns and refuses ApproveDevice / WidenRoster.
    let mut sink_before = VecSink::default();
    account.check_kt_freshness(sample(49 * HOUR), &mut sink_before);
    assert!(!sink_before.0.is_empty());
    assert_eq!(
        account
            .kt_state()
            .unwrap()
            .gate(KtAction::ApproveDevice, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );

    // Real snapshot save + restore at hour 49 (no section 10 yet).
    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, dev.id);
    let snap = account.snapshot(vec![1, 2, 3]).unwrap();
    let sealed = store.seal(None, &snap, &p).unwrap();
    let acct_group_id = account.id();
    drop(account);
    let opened = store
        .open(&sealed, p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored = Account::from_restored(&p, &dev, acct_group_id, opened).unwrap();

    // Even BEFORE calling check_kt_freshness or kt_state_mut, Account::kt_gate refuses
    // ApproveDevice / WidenRoster, asks StepUp for BulkExport, and allows protective actions.
    assert!(restored.kt_state().is_none());
    assert_eq!(
        restored.kt_gate(KtAction::ApproveDevice, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
    assert_eq!(
        restored.kt_gate(KtAction::WidenRoster, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
    assert_eq!(
        restored.kt_gate(KtAction::BulkExport, sample(49 * HOUR)),
        Ok(KtGate::StepUp)
    );
    for protective in [
        KtAction::RemoveDevice,
        KtAction::Veto,
        KtAction::Cancel,
        KtAction::DenyTenantHistory,
    ] {
        assert_eq!(
            restored.kt_gate(protective, sample(49 * HOUR)),
            Ok(KtGate::Allow)
        );
    }

    // Immediately after restore (hour 49) AND 23 hours later (hour 72): must STILL warn and block
    // access-widening actions, ask StepUp for BulkExport, and keep protective actions allowed!
    for offset in [49 * HOUR, 72 * HOUR] {
        let mut sink = VecSink::default();
        restored.check_kt_freshness(sample(offset), &mut sink);
        assert_eq!(
            sink.0,
            vec![SecurityEvent::KtStaleWarning { since: 0 }],
            "expected KtStaleWarning after restore at offset {offset}"
        );
        let kt = restored.kt_state_mut(sample(offset));
        assert!(kt.is_unchecked_after_restore());
        assert_eq!(
            kt.gate(KtAction::ApproveDevice, sample(offset)),
            Err(CoreError::KtStale)
        );
        assert_eq!(
            kt.gate(KtAction::WidenRoster, sample(offset)),
            Err(CoreError::KtStale)
        );
        assert_eq!(
            kt.gate(KtAction::BulkExport, sample(offset)),
            Ok(KtGate::StepUp)
        );
        for protective in [
            KtAction::RemoveDevice,
            KtAction::Veto,
            KtAction::Cancel,
            KtAction::DenyTenantHistory,
        ] {
            assert_eq!(kt.gate(protective, sample(offset)), Ok(KtGate::Allow));
        }
    }

    // One successful fresh audit at hour 72 clears the post-restore unchecked state.
    let leaves2 = vec![
        leaves1[0],
        EpochRoot {
            akd_epoch: 2,
            root: [0x22; 32],
            logged_at: BASE_TIME + 72 * HOUR,
        },
    ];
    let v2 = keys.make_verified_root(
        &p,
        &leaves2,
        &policy,
        BASE_TIME + 72 * HOUR,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 72 * HOUR)],
    );
    restored
        .kt_state_mut(sample(72 * HOUR))
        .advance(&v2, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        restored
            .kt_state_mut(sample(72 * HOUR))
            .record_audit_for_test(&v2, sample(72 * HOUR), &mut VecSink::default()),
        Ok(AuditOutcome::Refreshed)
    );
    assert!(!restored.kt_state().unwrap().is_unchecked_after_restore());

    let mut sink_after = VecSink::default();
    restored.check_kt_freshness(sample(72 * HOUR), &mut sink_after);
    assert!(sink_after.0.is_empty());
    assert_eq!(
        restored.kt_gate(KtAction::ApproveDevice, sample(72 * HOUR)),
        Ok(KtGate::Allow)
    );
    assert_eq!(
        restored.kt_gate(KtAction::BulkExport, sample(72 * HOUR)),
        Ok(KtGate::Allow)
    );

    // Restore once more and call `kt_state_mut` as the VERY FIRST call after restore (before any
    // `check_kt_freshness` or `kt_gate`), matching T7 auditing before polling (R1-m1): it must
    // still initialize as unchecked after restore and refuse ApproveDevice.
    let opened_for_mut = store
        .open(&sealed, p.crypto(), &mut VecSink::default())
        .unwrap();
    let mut restored_via_mut =
        Account::from_restored(&p, &dev, acct_group_id, opened_for_mut).unwrap();
    let kt_first = restored_via_mut.kt_state_mut(sample(49 * HOUR));
    assert!(kt_first.is_unchecked_after_restore());
    assert_eq!(
        kt_first.gate(KtAction::ApproveDevice, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
    assert_eq!(
        restored_via_mut.kt_gate(KtAction::ApproveDevice, sample(49 * HOUR)),
        Err(CoreError::KtStale)
    );
}

#[test]
fn daily_restarts_for_30_days_never_clear_warning_or_block() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let account_id = AccountId([0x89; 32]);
    let dev = Device::generate(&p, account_id).unwrap();
    let (code, rec_pk) = generate_recovery_key(&p).unwrap();
    let seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
    let (mut account, _roster) =
        Account::create(&p, &dev, rec_pk, seal_pk, None, sample(0)).unwrap();

    let leaves1 = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    let v1 = keys.make_verified_root(
        &p,
        &leaves1,
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    account
        .kt_state_mut(sample(0))
        .advance(&v1, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        account.kt_state_mut(sample(0)).record_audit_for_test(
            &v1,
            sample(0),
            &mut VecSink::default()
        ),
        Ok(AuditOutcome::Refreshed)
    );

    let mut ks = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut ks, dev.id);
    let acct_group_id = account.id();
    let mut prev_sealed: Option<Vec<u8>> = None;
    let mut warnings = 0usize;

    for day in 1..=30u64 {
        let now = TimeSample {
            wall_secs: BASE_TIME + day * DAY,
            mono_secs: 60,
            boot_id: [day as u8; 16],
        };
        let snap = account.snapshot(vec![day as u8]).unwrap();
        let sealed = store.seal(prev_sealed.as_deref(), &snap, &p).unwrap();
        drop(account);
        let opened = store
            .open(&sealed, p.crypto(), &mut VecSink::default())
            .unwrap();
        prev_sealed = Some(sealed);
        account = Account::from_restored(&p, &dev, acct_group_id, opened).unwrap();

        // Check gate before any poll/init.
        assert_eq!(
            account.kt_gate(KtAction::ApproveDevice, now),
            Err(CoreError::KtStale)
        );
        assert_eq!(
            account.kt_gate(KtAction::WidenRoster, now),
            Err(CoreError::KtStale)
        );
        assert_eq!(
            account.kt_gate(KtAction::BulkExport, now),
            Ok(KtGate::StepUp)
        );

        let mut sink = VecSink::default();
        account.check_kt_freshness(now, &mut sink);
        assert_eq!(
            sink.0,
            vec![SecurityEvent::KtStaleWarning { since: 0 }],
            "day {day}: expected KtStaleWarning after restart"
        );
        warnings += sink.0.len();

        let kt = account.kt_state_mut(now);
        assert_eq!(
            kt.gate(KtAction::ApproveDevice, now),
            Err(CoreError::KtStale)
        );
        assert_eq!(kt.gate(KtAction::WidenRoster, now), Err(CoreError::KtStale));
        assert_eq!(kt.gate(KtAction::BulkExport, now), Ok(KtGate::StepUp));
        for protective in [
            KtAction::RemoveDevice,
            KtAction::Veto,
            KtAction::Cancel,
            KtAction::DenyTenantHistory,
        ] {
            assert_eq!(kt.gate(protective, now), Ok(KtGate::Allow));
        }
    }
    assert_eq!(warnings, 30);
}

#[test]
fn first_checkpoint_from_other_log_refused_without_pinning() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    // Invalid origins refused at construction.
    assert!(matches!(
        KtState::new("", sample(0)),
        Err(CoreError::KtPolicyInvalid)
    ));
    assert!(matches!(
        KtState::restored_unchecked("bad+origin", sample(0)),
        Err(CoreError::KtPolicyInvalid)
    ));

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    assert_eq!(state.expected_origin(), ORIGIN);

    // Build a valid VerifiedEpochRoot for a DIFFERENT log (bundle log) and pass it FIRST.
    let bundle_origin = "gotthard.ch/kt-bundle/v1";
    let leaf = EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    };
    let h = leaf.leaf_hash(p.crypto()).unwrap();
    let bundle_note = decode_note(
        keys.sign_note(
            &p,
            bundle_origin,
            1,
            h,
            BASE_TIME,
            &[(EXT_A, &keys.ext_a, BASE_TIME)],
        )
        .as_bytes(),
    )
    .unwrap();
    let bundle_cp = verify_checkpoint(
        &bundle_note,
        bundle_origin,
        keys.log.public_key(),
        &policy,
        p.crypto(),
    )
    .unwrap();
    let bundle_root = verify_latest_root(&bundle_cp, &leaf, &[], p.crypto()).unwrap();

    assert_eq!(
        state.advance(&bundle_root, &[], p.crypto(), &mut VecSink::default()),
        Err(CoreError::KtInclusion)
    );
    assert!(state.trusted_checkpoint().is_none());

    // The real directory log checkpoint is then accepted cleanly.
    let dir_root = keys.make_verified_root(
        &p,
        &[leaf],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&dir_root, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(state.trusted_checkpoint().unwrap().origin, ORIGIN);
}

#[test]
fn audit_outcomes_distinguish_refreshed_already_counted_and_witness_ahead() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    // Start from a restored-unchecked state to verify WitnessTimeAhead does NOT clear it.
    let mut state = KtState::restored_unchecked(ORIGIN, sample(0)).unwrap();
    let leaves1 = vec![EpochRoot {
        akd_epoch: 1,
        root: [0x11; 32],
        logged_at: BASE_TIME,
    }];
    // External witness timestamp is 10 minutes ahead of device clock (> KT_MAX_FUTURE_SECS = 300 s).
    let v1_ahead = keys.make_verified_root(
        &p,
        &leaves1,
        &policy,
        BASE_TIME + 600,
        &[(EXT_A, &keys.ext_a, BASE_TIME + 600)],
    );
    state
        .advance(&v1_ahead, &[], p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        state.record_audit_for_test(&v1_ahead, sample(0), &mut VecSink::default()),
        Ok(AuditOutcome::WitnessTimeAhead)
    );
    assert!(state.is_unchecked_after_restore());
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(0)),
        Err(CoreError::KtStale)
    );

    // Once the clock matches (or a non-future cosignature arrives), record_audit returns Refreshed
    // and clears unchecked_after_restore.
    assert_eq!(
        state.record_audit_for_test(&v1_ahead, sample(600), &mut VecSink::default()),
        Ok(AuditOutcome::Refreshed)
    );
    assert!(!state.is_unchecked_after_restore());
    assert_eq!(
        state.gate(KtAction::ApproveDevice, sample(600)),
        Ok(KtGate::Allow)
    );

    // Re-auditing the same epoch returns AlreadyCounted.
    assert_eq!(
        state.record_audit_for_test(&v1_ahead, sample(1200), &mut VecSink::default()),
        Ok(AuditOutcome::AlreadyCounted)
    );
}

#[test]
fn record_audit_emits_split_view_on_conflicting_root() {
    let p = Provider::default();
    let keys = TestKeys::generate(&p);
    let policy = keys.policy(1, 1);

    let mut state = KtState::new(ORIGIN, sample(0)).unwrap();
    let v_a = keys.make_verified_root(
        &p,
        &[EpochRoot {
            akd_epoch: 1,
            root: [0xAA; 32],
            logged_at: BASE_TIME,
        }],
        &policy,
        BASE_TIME,
        &[(EXT_A, &keys.ext_a, BASE_TIME)],
    );
    state
        .advance(&v_a, &[], p.crypto(), &mut VecSink::default())
        .unwrap();

    let v_b = keys.make_verified_root(
        &p,
        &[EpochRoot {
            akd_epoch: 1,
            root: [0xBB; 32],
            logged_at: BASE_TIME,
        }],
        &policy,
        BASE_TIME,
        &[(EXT_B, &keys.ext_b, BASE_TIME)],
    );
    let mut sink = VecSink::default();
    assert_eq!(
        state.record_audit_for_test(&v_b, sample(0), &mut sink),
        Err(CoreError::KtSplitView)
    );
    assert_eq!(
        sink.0,
        vec![SecurityEvent::KtSplitView {
            size: 1,
            akd_epoch: 1,
        }]
    );
}
