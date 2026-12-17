//! S0b T3: the tenant-signed policy and admin set at enrolment and in updates
//! (spec/03 "Delivering the policy and the admin set").
use gotthard_core::{
    decode_exact,
    device::Device,
    events::VecSink,
    kt::{check_kt_tenant_successor, KtTombstone, TenantKtValue, KT_DIRECTORY_ORIGIN as LOG},
    roster::*,
    AccountId, CoreError, SecurityEvent, TenantId,
};
use gotthard_testkit::AtOnce;
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;

const T: u64 = 100_000;
const SEAL_KEY: [u8; 1216] = [2; 1216];

struct Setup {
    p: Provider,
    a: TestClient,
    id: TenantId,
    tenant: Device,
    adm1: Device,
    adm2: Device,
}

impl Setup {
    fn new() -> Self {
        let p = Provider::new().unwrap();
        let a = TestClient::first_device(&mut HonestServer::default(), sample(T)).0;
        let make = || Device::generate(&p, AccountId::random(p.rand()).unwrap()).unwrap();
        let (tenant, adm1, adm2) = (make(), make(), make());
        let id = TenantId::random(p.rand()).unwrap();
        Self {
            p,
            a,
            id,
            tenant,
            adm1,
            adm2,
        }
    }

    fn anchor(&self) -> TenantEnrolmentAnchor {
        self.anchor_with(&self.tenant, &SEAL_KEY)
    }

    fn anchor_with(&self, key: &Device, seal: &[u8]) -> TenantEnrolmentAnchor {
        TenantEnrolmentAnchor::new(self.id, key.public_key().to_vec(), seal.to_vec()).unwrap()
    }

    fn set(&self, version: u64, admins: &[&Device]) -> SignedTenantAdminSet {
        let admins = admins
            .iter()
            .map(|d| TenantAdmin {
                account: d.account,
                device: d.id,
                signature_key: d.public_key().to_vec(),
            })
            .collect();
        SignedTenantAdminSet::sign(TenantAdminSet { version, admins }, self.tenant.signer())
            .unwrap()
    }

    fn both(&self, version: u64) -> SignedTenantAdminSet {
        self.set(version, &[&self.adm1, &self.adm2])
    }

    fn naming(&self, set: Option<&SignedTenantAdminSet>) -> TenantRecoveryPolicy {
        TenantRecoveryPolicy {
            account_access: TenantAccountAccess::Immediate,
            history: TenantHistoryRelease::TwoAdminsImmediate,
            admin_set_version: set.map_or(0, |s| s.set.version),
            admin_set_hash: set.map_or([0; 32], |s| s.set.hash(self.p.crypto()).unwrap()),
        }
    }

    fn policy(&self, version: u64, set: Option<&SignedTenantAdminSet>) -> SignedTenantPolicy {
        self.sign(version, self.naming(set))
    }

    fn sign(&self, version: u64, policy: TenantRecoveryPolicy) -> SignedTenantPolicy {
        SignedTenantPolicy::sign(self.id, version, policy, self.tenant.signer()).unwrap()
    }

    fn enrol(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: u64,
    ) -> Result<SignedRoster, CoreError> {
        let (account, crypto) = (&mut self.a.account, self.a.p.crypto());
        account.enrol_at_once(
            anchor,
            policy,
            set,
            sample(now),
            crypto,
            &mut VecSink::default(),
        )
    }

    fn update(
        &mut self,
        anchor: &TenantEnrolmentAnchor,
        policy: &SignedTenantPolicy,
        set: Option<&SignedTenantAdminSet>,
        now: u64,
    ) -> Result<SignedRoster, CoreError> {
        let (account, crypto) = (&mut self.a.account, self.a.p.crypto());
        account.update_tenant_policy_at_once(
            anchor,
            policy,
            set,
            sample(now),
            crypto,
            &mut VecSink::default(),
        )
    }

    fn effective(&mut self, now: u64) -> DeviceRoster {
        self.a.account.roster().effective(sample(now)).clone()
    }

    /// Enrol with `set` at `T` and let the change mature. Returns the maturity time.
    fn enrolled(&mut self, set: &SignedTenantAdminSet) -> u64 {
        let (anchor, policy) = (self.anchor(), self.policy(1, Some(set)));
        let signed = self.enrol(&anchor, &policy, Some(set), T).unwrap();
        let at = T + RECOVERY_DELAY_SECS;
        assert_eq!(self.effective(at), signed.roster);
        at
    }
}

fn tenant_entry(roster: &DeviceRoster) -> Option<&RecoverySigner> {
    roster
        .recovery_signers
        .iter()
        .find(|s| s.kind == RecoverySignerKind::TenantRecovery)
}

#[test]
fn anchor_rejects_bad_keys() {
    let f = Setup::new();
    let good = f.tenant.public_key().to_vec();
    let mut identity_point = vec![0; 32];
    identity_point[0] = 1;
    for (key, seal) in [
        (good[..31].to_vec(), SEAL_KEY.to_vec()),
        (identity_point, SEAL_KEY.to_vec()),
        (good.clone(), SEAL_KEY[1..].to_vec()),
    ] {
        assert_eq!(
            TenantEnrolmentAnchor::new(f.id, key, seal).err(),
            Some(CoreError::Codec)
        );
    }
}

#[test]
fn enrol_refuses_policy_not_signed_by_anchor() {
    let mut f = Setup::new();
    let set = f.both(1);
    let policy = f.policy(1, Some(&set));
    let other = f.anchor_with(&f.adm1, &SEAL_KEY);
    assert_eq!(
        f.enrol(&other, &policy, Some(&set), T),
        Err(CoreError::TenantSignatureInvalid)
    );
    let anchor = f.anchor();
    let mut edited = policy.clone();
    edited.policy.account_access = TenantAccountAccess::Delayed;
    let mut renumbered = policy.clone();
    renumbered.policy_version = 2;
    let mut short = policy.clone();
    short.signature.pop();
    let mut unversioned = policy.clone();
    unversioned.policy_version = 0;
    for bad in [edited, renumbered, short, unversioned] {
        assert_eq!(
            f.enrol(&anchor, &bad, Some(&set), T),
            Err(CoreError::TenantSignatureInvalid)
        );
    }
    // The named set, but signed by someone else.
    let mut forged = set.clone();
    forged.signature = SignedTenantAdminSet::sign(set.set.clone(), f.adm1.signer())
        .unwrap()
        .signature;
    assert_eq!(
        f.enrol(&anchor, &policy, Some(&forged), T),
        Err(CoreError::TenantSignatureInvalid)
    );
    assert!(f.a.account.roster().pending().is_none());
}

#[test]
fn enrol_refuses_policy_for_another_tenant() {
    let mut f = Setup::new();
    // The same tenant key under another ID.
    let policy =
        SignedTenantPolicy::sign(TenantId([9; 32]), 1, f.naming(None), f.tenant.signer()).unwrap();
    let anchor = f.anchor();
    assert_eq!(
        f.enrol(&anchor, &policy, None, T),
        Err(CoreError::TenantSignatureInvalid)
    );
}

#[test]
fn enrol_refuses_policy_naming_other_admin_set() {
    let mut f = Setup::new();
    let anchor = f.anchor();
    let set = f.both(1);
    let policy = f.policy(1, Some(&set));
    for given in [f.both(2), f.set(1, &[&f.adm1])] {
        assert_eq!(
            f.enrol(&anchor, &policy, Some(&given), T),
            Err(CoreError::AdminSetMismatch)
        );
    }
}

#[test]
fn enrol_refuses_right_set_hash_under_another_version() {
    let mut f = Setup::new();
    let set = f.both(3);
    let mut policy = f.naming(Some(&set));
    policy.admin_set_version = 4;
    let (anchor, policy) = (f.anchor(), f.sign(1, policy));
    assert_eq!(
        f.enrol(&anchor, &policy, Some(&set), T),
        Err(CoreError::AdminSetMismatch)
    );
}

#[test]
fn enrol_after_a_device_was_removed() {
    let mut f = Setup::new();
    let mut s = HonestServer::default();
    f.a = TestClient::first_device(&mut s, sample(T)).0;
    let b = f.a.add_own_device(&mut s, sample(T));
    let now = T + NEW_DEVICE_COOL_OFF_SECS;
    f.a.revoke_device(&mut s, b.device.id, sample(now)).unwrap();
    let now = now + RECOVERY_DELAY_SECS;
    let parent = f.effective(now);
    assert_eq!((parent.devices.len(), parent.removals.len()), (1, 1));
    let (anchor, policy) = (f.anchor(), f.policy(1, None));
    let signed = f.enrol(&anchor, &policy, None, now).unwrap();
    // The new roster doesn't repeat the removal of its parent.
    assert!(signed.roster.removals.is_empty());
    assert_eq!(f.effective(now + RECOVERY_DELAY_SECS), signed.roster);
}

#[test]
fn enrol_without_admin_set_needs_version_zero() {
    let mut f = Setup::new();
    let anchor = f.anchor();
    let set = f.both(1);
    let mut zero_with_hash = f.naming(Some(&set));
    zero_with_hash.admin_set_version = 0;
    for policy in [f.policy(1, Some(&set)), f.sign(1, zero_with_hash)] {
        assert_eq!(
            f.enrol(&anchor, &policy, None, T),
            Err(CoreError::AdminSetMismatch)
        );
    }
    // A real set can't use version 0, even if the policy names it exactly.
    let zero = f.both(0);
    let policy = f.policy(1, Some(&zero));
    assert_eq!(
        f.enrol(&anchor, &policy, Some(&zero), T),
        Err(CoreError::AdminSetMismatch)
    );
    let policy = f.policy(1, None);
    let signed = f.enrol(&anchor, &policy, None, T).unwrap();
    let entry = tenant_entry(&signed.roster).unwrap();
    assert_eq!(entry.tenant_policy, Some(policy.policy));
}

#[test]
fn enrol_twice_refused() {
    let mut f = Setup::new();
    let set = f.both(1);
    let at = f.enrolled(&set);
    let (anchor, policy) = (f.anchor(), f.policy(2, Some(&set)));
    assert_eq!(
        f.enrol(&anchor, &policy, Some(&set), at),
        Err(CoreError::TenantAlreadyEnrolled)
    );
}

#[test]
fn enrolment_is_pending_72h() {
    let mut f = Setup::new();
    let set = f.both(1);
    let (anchor, policy) = (f.anchor(), f.policy(1, Some(&set)));
    let before = f.effective(T);
    let signed = f.enrol(&anchor, &policy, Some(&set), T).unwrap();
    assert_eq!(signed.signer_kind, SignerKind::Device);
    let entry = tenant_entry(&signed.roster).unwrap();
    assert_eq!(entry.signature_key, f.tenant.public_key());
    assert_eq!(
        (entry.threshold, entry.tenant_policy),
        (1, Some(policy.policy))
    );
    assert_eq!(
        signed.roster.tenant_seal_key.as_deref(),
        Some(&SEAL_KEY[..])
    );

    let at = T + RECOVERY_DELAY_SECS;
    assert_eq!(f.effective(at - 1), before);
    // The wall clock alone is not enough.
    let mut wall_only = sample(at - 1);
    wall_only.wall_secs = at + 10;
    let view = f.a.account.roster();
    assert_eq!(view.effective(wall_only), &before);
    assert_eq!(f.effective(at), signed.roster);

    // A veto cancels it for good.
    let mut f = Setup::new();
    let (anchor, policy) = (f.anchor(), f.policy(1, None));
    let signed = f.enrol(&anchor, &policy, None, T).unwrap();
    let before = f.effective(T);
    let hash = signed.hash(f.p.crypto()).unwrap();
    f.a.account
        .roster()
        .deny_pending(
            hash,
            f.a.device.signer(),
            sample(T + 1),
            f.p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    assert_eq!(f.effective(at), before);
}

#[test]
fn proposing_device_sees_its_own_pending_change() {
    let mut f = Setup::new();
    let set = f.both(1);
    let (anchor, policy) = (f.anchor(), f.policy(1, Some(&set)));
    let pending = |sink: &VecSink| {
        sink.0
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    SecurityEvent::DeviceChangePending { .. }
                        | SecurityEvent::RecoveryPending { .. }
                )
            })
            .count()
    };
    let mut sink = VecSink::default();
    let signed =
        f.a.account
            .enrol_at_once(
                &anchor,
                &policy,
                Some(&set),
                sample(T),
                f.a.p.crypto(),
                &mut sink,
            )
            .unwrap();
    let at = T + RECOVERY_DELAY_SECS;
    assert_eq!(f.a.account.roster().pending(), Some((&signed, at)));
    assert_eq!(pending(&sink), 1);

    let newer = f.both(2);
    let policy = f.policy(2, Some(&newer));
    let mut sink = VecSink::default();
    let signed =
        f.a.account
            .update_tenant_policy_at_once(
                &anchor,
                &policy,
                Some(&newer),
                sample(at),
                f.a.p.crypto(),
                &mut sink,
            )
            .unwrap();
    assert_eq!(
        f.a.account.roster().pending(),
        Some((&signed, at + RECOVERY_DELAY_SECS))
    );
    assert_eq!(pending(&sink), 1);
}

#[test]
fn second_change_while_one_is_pending_waits_without_a_false_alarm() {
    let mut f = Setup::new();
    let (anchor, policy) = (f.anchor(), f.policy(1, None));
    let first = f.enrol(&anchor, &policy, None, T).unwrap();
    // A second delayed change can't replace the pending one, and nobody forked anything.
    let set = f.both(1);
    let other = f.policy(2, Some(&set));
    let mut sink = VecSink::default();
    let crypto = f.a.p.crypto();
    let mut enrol = |policy: &SignedTenantPolicy, set: Option<&SignedTenantAdminSet>| {
        let account = &mut f.a.account;
        account.enrol_at_once(&anchor, policy, set, sample(T + 1), crypto, &mut sink)
    };
    let at = T + RECOVERY_DELAY_SECS;
    assert_eq!(
        enrol(&other, Some(&set)),
        Err(CoreError::RecoveryNotYetEffective { at })
    );
    // A retry of the same call returns the same proposal.
    assert_eq!(enrol(&policy, None), Ok(first.clone()));
    assert!(sink.0.is_empty(), "{:?}", sink.0);
    let view = f.a.account.roster();
    assert_eq!(view.pending().map(|(p, _)| p), Some(&first));
    assert_eq!(view.history().count(), 1);
}

#[test]
fn policy_only_update_keeps_admin_set() {
    let mut f = Setup::new();
    let set = f.both(3);
    let at = f.enrolled(&set);
    let before = f.effective(at);
    let anchor = f.anchor();
    let mut policy = f.naming(Some(&set));
    policy.history = TenantHistoryRelease::AfterDelay;
    let signed = {
        let policy = f.sign(2, policy);
        f.update(&anchor, &policy, Some(&set), at).unwrap()
    };
    assert_eq!(f.effective(at + RECOVERY_DELAY_SECS - 1), before);
    let after = f.effective(at + RECOVERY_DELAY_SECS);
    assert_eq!(after, signed.roster);
    let (old, new) = (
        tenant_entry(&before).unwrap(),
        tenant_entry(&after).unwrap(),
    );
    assert_eq!(new.tenant_policy, Some(policy));
    assert_eq!(new.signature_key, old.signature_key);
    assert_eq!(after.tenant_seal_key, before.tenant_seal_key);
    assert_eq!(after.devices, before.devices);
}

#[test]
fn update_without_a_change_refused() {
    let mut f = Setup::new();
    let set = f.both(1);
    let at = f.enrolled(&set);
    let (anchor, policy) = (f.anchor(), f.policy(2, Some(&set)));
    assert_eq!(
        f.update(&anchor, &policy, Some(&set), at),
        Err(CoreError::Codec)
    );
    assert_eq!(f.effective(at).version, 1);
}

#[test]
fn update_under_another_tenants_anchor_refused() {
    let mut f = Setup::new();
    let set = f.both(1);
    let anchor = f.anchor();
    let newer = f.both(2);
    let policy = f.policy(2, Some(&newer));
    // Not enrolled at all.
    assert_eq!(
        f.update(&anchor, &policy, Some(&newer), T),
        Err(CoreError::TenantSignatureInvalid)
    );
    let at = f.enrolled(&set);
    // Another tenant's key, with a policy and set that verify under it.
    let other = f.adm1.signer();
    let foreign_set = SignedTenantAdminSet::sign(newer.set.clone(), other).unwrap();
    let foreign = SignedTenantPolicy::sign(f.id, 2, policy.policy, other).unwrap();
    let foreign_anchor = f.anchor_with(&f.adm1, &SEAL_KEY);
    assert_eq!(
        f.update(&foreign_anchor, &foreign, Some(&foreign_set), at),
        Err(CoreError::TenantSignatureInvalid)
    );
}

#[test]
fn update_with_another_seal_key_refused() {
    let mut f = Setup::new();
    let set = f.both(1);
    let at = f.enrolled(&set);
    let newer = f.both(2);
    let policy = f.policy(2, Some(&newer));
    let anchor = f.anchor_with(&f.tenant, &[3; 1216]);
    assert_eq!(
        f.update(&anchor, &policy, Some(&newer), at),
        Err(CoreError::TenantSignatureInvalid)
    );
}

#[test]
fn admin_set_rollback_refused() {
    let mut f = Setup::new();
    let set = f.both(3);
    let at = f.enrolled(&set);
    let anchor = f.anchor();
    for old in [f.both(2), f.set(3, &[&f.adm1])] {
        let policy = f.policy(2, Some(&old));
        assert_eq!(
            f.update(&anchor, &policy, Some(&old), at),
            Err(CoreError::AdminSetRollback)
        );
    }
    let none = f.policy(2, None);
    assert_eq!(
        f.update(&anchor, &none, None, at),
        Err(CoreError::AdminSetRollback)
    );
}

#[test]
fn admin_set_update_is_pending_72h() {
    let mut f = Setup::new();
    let old = f.both(1);
    let at = f.enrolled(&old);
    let adm3 = Device::generate(&f.p, AccountId::random(f.p.rand()).unwrap()).unwrap();
    let new = f.set(2, &[&f.adm1, &adm3]);
    let (anchor, policy) = (f.anchor(), f.policy(2, Some(&new)));
    f.update(&anchor, &policy, Some(&new), at).unwrap();

    // Does the server release the tenant share at once for a recovery under the roster that is
    // effective at `now`, with both admins of `set` approving?
    let released = |f: &mut Setup, set: &SignedTenantAdminSet, admins: [&Device; 2], now: u64| {
        let crypto = f.p.crypto();
        f.a.account.roster().effective(sample(now));
        let mut chain: Vec<_> = f.a.account.roster().history().cloned().collect();
        let tip = chain.last().unwrap();
        let fresh = Device::generate(&f.p, f.a.device.account).unwrap();
        let mut next = tip.roster.clone();
        next.version += 1;
        next.prev = tip.hash(crypto).unwrap();
        next.removals = tip
            .roster
            .devices
            .iter()
            .map(RemovalSeal::unsealed)
            .collect();
        next.devices = vec![RosterEntry {
            device: fresh.id,
            signature_key: fresh.public_key().to_vec(),
            added_at: now,
        }];
        let recovery = next.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
        let (account, hash) = (f.a.device.account, recovery.hash(crypto).unwrap());
        chain.push(recovery);
        let approvals = admins.map(|d| {
            AdminApproval::sign(account, hash, set.set.version, d.account, d.id, d.signer())
                .unwrap()
        });
        tenant_escrow_release_allowed(
            account,
            &chain,
            &[],
            hash,
            ServerTime(now),
            ServerTime(now + 1),
            Some(EscrowApprovals {
                admin_set: set,
                approvals: &approvals,
            }),
            crypto,
        )
    };
    // Take the admin devices out, so `released` can borrow the setup mutably.
    let spare = || Device::generate(&Provider::new().unwrap(), AccountId([0; 32])).unwrap();
    let adm1 = std::mem::replace(&mut f.adm1, spare());
    let adm2 = std::mem::replace(&mut f.adm2, spare());
    let wait = |now: u64| ReleaseDecision::NotYet {
        release_at: ServerTime(now + RECOVERY_DELAY_SECS),
    };
    let early = at + RECOVERY_DELAY_SECS - 1;
    assert_eq!(released(&mut f, &new, [&adm1, &adm3], early), wait(early));
    assert_eq!(
        released(&mut f, &old, [&adm1, &adm2], early),
        ReleaseDecision::Release
    );
    let mature = at + RECOVERY_DELAY_SECS;
    assert_eq!(released(&mut f, &old, [&adm1, &adm2], mature), wait(mature));
    assert_eq!(
        released(&mut f, &new, [&adm1, &adm3], mature),
        ReleaseDecision::Release
    );
}

#[test]
fn space_anchor_uses_enrolment_key() {
    let f = Setup::new();
    let anchor = f.anchor().space_anchor();
    assert_eq!(anchor.tenant_id, f.id.0);
    assert_eq!(anchor.signature_key, f.tenant.public_key());
}

#[test]
fn admin_set_decode_is_exact_and_bounded() {
    let f = Setup::new();
    let signed = f.both(7);
    let wire = signed.tls_serialize_detached().unwrap();
    let decode = |b: &[u8]| decode_exact::<SignedTenantAdminSet>(b);
    assert_eq!(decode(&wire), Ok(signed.clone()));
    let with = |edit: &dyn Fn(&mut SignedTenantAdminSet)| {
        let mut s = signed.clone();
        edit(&mut s);
        s.tls_serialize_detached().unwrap()
    };
    let filled = |n: usize| {
        with(&|s| {
            s.set.admins = (0..n)
                .map(|i| TenantAdmin {
                    account: AccountId([1; 32]),
                    device: gotthard_core::DeviceId([i as u8; 16]),
                    signature_key: vec![i as u8; 32],
                })
                .collect()
        })
    };
    assert!(decode(&filled(MAX_TENANT_ADMINS)).is_ok());
    let mut trailing = wire.clone();
    trailing.push(0);
    // A length that lies about the bytes after it: the list (2 entries of 81 bytes, a two-byte
    // length at 8), the first key (one byte at 58) and the signature.
    let lying = |at: usize, right: u8, wrong: u8| {
        let mut b = wire.clone();
        assert_eq!(b[at], right);
        b[at] = wrong;
        b
    };
    for bad in [
        trailing,
        lying(9, 162, 163),
        lying(58, 32, 31),
        lying(wire.len() - 65, 64, 63),
        wire[..wire.len() - 1].to_vec(),
        filled(0),
        filled(MAX_TENANT_ADMINS + 1),
        with(&|s| s.signature.truncate(63)),
        with(&|s| s.signature.push(0)),
        with(&|s| s.set.admins[0].signature_key.truncate(31)),
        // Two lengths wrong, but the list still has a whole number of entries.
        with(&|s| {
            s.set.admins[0].signature_key.truncate(31);
            s.set.admins[1].signature_key.push(0);
        }),
        // One admin device listed twice.
        with(&|s| s.set.admins[1] = s.set.admins[0].clone()),
    ] {
        assert_eq!(decode(&bad).err(), Some(CoreError::Codec));
    }
}

#[test]
fn tenant_policy_decode_is_exact() {
    let f = Setup::new();
    let signed = f.policy(1, Some(&f.both(1)));
    let wire = signed.tls_serialize_detached().unwrap();
    assert_eq!(
        decode_exact::<SignedTenantPolicy>(&wire),
        Ok(signed.clone())
    );
    let mut trailing = wire.clone();
    trailing.push(0);
    let mut zero_version = wire.clone();
    zero_version[32..40].fill(0);
    let with_signature = |len: usize| {
        let mut s = signed.clone();
        s.signature.resize(len, 0);
        s.tls_serialize_detached().unwrap()
    };
    for bad in [
        trailing,
        zero_version,
        with_signature(63),
        with_signature(65),
        wire[..wire.len() - 1].to_vec(),
    ] {
        assert_eq!(
            decode_exact::<SignedTenantPolicy>(&bad).err(),
            Some(CoreError::Codec)
        );
    }
    assert_eq!(
        SignedTenantPolicy::sign(f.id, 0, signed.policy, f.tenant.signer()).err(),
        Some(CoreError::Codec)
    );
}

#[test]
fn tenant_signatures_do_not_cross_labels() {
    let mut f = Setup::new();
    let set = f.both(1);
    f.enrolled(&set);
    let crypto = f.p.crypto();
    let key = f.tenant.public_key().to_vec();
    let policy = f.policy(1, Some(&set));
    let parent = f.a.account.roster().history().last().unwrap().clone();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(crypto).unwrap();
    let roster = next.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    assert!(policy.verify(&key, crypto).is_ok() && set.verify(&key, crypto).is_ok());
    let view = f.a.account.roster().clone();
    let at = sample(T + RECOVERY_DELAY_SECS);
    let apply = |r: SignedRoster| view.clone().apply(r, at, crypto);
    assert_eq!(apply(roster.clone()), Ok(RosterChange::Applied));

    for signature in [&set.signature, &roster.signature] {
        let mut p = policy.clone();
        p.signature.clone_from(signature);
        assert_eq!(p.verify(&key, crypto), Err(CoreError::RosterBadSignature));
    }
    for signature in [&policy.signature, &roster.signature] {
        let mut s = set.clone();
        s.signature.clone_from(signature);
        assert_eq!(s.verify(&key, crypto), Err(CoreError::RosterBadSignature));
    }
    for signature in [&policy.signature, &set.signature] {
        let mut r = roster.clone();
        r.signature.clone_from(signature);
        assert_eq!(apply(r), Err(CoreError::RosterBadSignature));
    }

    // The key log entry and the tombstone (spec/08) are signed by the same key too.
    let value =
        TenantKtValue::sign(LOG, &f.anchor(), 1, &policy, f.tenant.signer(), crypto).unwrap();
    let retired = KtTombstone::for_tenant(LOG, 0, &value, f.tenant.signer()).unwrap();
    assert!(check_kt_tenant_successor(LOG, None, &value, crypto).is_ok());
    assert!(retired.verify_tenant(LOG, 0, &value, crypto).is_ok());
    let older = [&policy.signature, &set.signature, &roster.signature];
    let array = |s: &Vec<u8>| <[u8; 64]>::try_from(s.as_slice()).unwrap();
    for signature in older.map(array).into_iter().chain([retired.signature]) {
        let v = TenantKtValue {
            signature,
            ..value.clone()
        };
        assert_eq!(
            check_kt_tenant_successor(LOG, None, &v, crypto),
            Err(CoreError::TenantSignatureInvalid)
        );
    }
    for signature in older.map(array).into_iter().chain([value.signature]) {
        let t = KtTombstone {
            signature,
            ..retired.clone()
        };
        assert_eq!(
            t.verify_tenant(LOG, 0, &value, crypto),
            Err(CoreError::RosterBadSignature)
        );
    }
    for signature in [value.signature, retired.signature] {
        let signature = signature.to_vec();
        let p = SignedTenantPolicy {
            signature: signature.clone(),
            ..policy.clone()
        };
        assert!(p.verify(&key, crypto).is_err());
        let s = SignedTenantAdminSet {
            signature: signature.clone(),
            ..set.clone()
        };
        assert!(s.verify(&key, crypto).is_err());
        let r = SignedRoster {
            signature,
            ..roster.clone()
        };
        assert!(apply(r).is_err());
    }
}
