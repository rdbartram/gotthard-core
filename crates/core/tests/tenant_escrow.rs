//! GOT-42 T11: G4 part 2, history release for the tenant seal with one or two admins
//! (spec/03 "Business recovery policy", spec/02 "R1").
use gotthard_core::{
    account::Account,
    decode_exact,
    device::Device,
    events::VecSink,
    roster::*,
    store::{StateStore, PENDING_VETO_STATE, ROSTER_VIEW},
    AccountId, CoreError, SecurityEvent, PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, DeliveryServer, HonestServer, InMemoryKeyStore, PublishRefusal};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;

#[path = "support/removals.rs"]
mod removal_fixture;

const T: u64 = 100_000;
const SET_VERSION: u64 = 7;

fn entry(d: &Device) -> RosterEntry {
    RosterEntry {
        device: d.id,
        signature_key: d.public_key().to_vec(),
        added_at: T,
    }
}

fn admin(d: &Device) -> TenantAdmin {
    TenantAdmin {
        account: d.account,
        device: d.id,
        signature_key: d.public_key().to_vec(),
    }
}

struct Setup {
    p: Provider,
    account: AccountId,
    a: Device,
    b: Device,
    fresh: Device,
    user: Device,
    tenant: Device,
    /// Two devices of admin account 1, one of admin account 2, one outsider.
    adm1: Device,
    adm1b: Device,
    adm2: Device,
    outsider: Device,
    /// The admin set signed by the tenant recovery key.
    set: SignedTenantAdminSet,
    g: SignedRoster,
}

impl Setup {
    fn new(access: TenantAccountAccess, history: TenantHistoryRelease) -> Self {
        let p = Provider::new().unwrap();
        let account = AccountId::random(p.rand()).unwrap();
        let make = |acct| Device::generate(&p, acct).unwrap();
        let (a, b, fresh, user, tenant) = (
            make(account),
            make(account),
            make(account),
            make(account),
            make(account),
        );
        let admin1 = AccountId::random(p.rand()).unwrap();
        let admin2 = AccountId::random(p.rand()).unwrap();
        let other = AccountId::random(p.rand()).unwrap();
        let (adm1, adm1b, adm2, outsider) = (make(admin1), make(admin1), make(admin2), make(other));
        let set = SignedTenantAdminSet::sign(
            TenantAdminSet {
                version: SET_VERSION,
                admins: vec![admin(&adm1), admin(&adm1b), admin(&adm2)],
            },
            tenant.signer(),
        )
        .unwrap();
        let g = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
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
                        // The device-signed genesis names the admin set (T11b r1, I1).
                        admin_set_version: SET_VERSION,
                        admin_set_hash: set.set.hash(p.crypto()).unwrap(),
                        account_access: access,
                        history,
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
        Self {
            p,
            account,
            a,
            b,
            fresh,
            user,
            tenant,
            adm1,
            adm1b,
            adm2,
            outsider,
            set,
            g,
        }
    }

    fn replacement(&self) -> DeviceRoster {
        let mut n = self.g.roster.clone();
        n.version += 1;
        n.prev = self.g.hash(self.p.crypto()).unwrap();
        n.devices = vec![entry(&self.fresh)];
        // T6: each dropped device carries an unsealed removal seal, sorted by device.
        let mut seals: Vec<_> = self
            .g
            .roster
            .devices
            .iter()
            .map(RemovalSeal::unsealed)
            .collect();
        seals.sort_by_key(|s| s.device);
        n.removals = seals;
        n
    }

    fn tenant_signed(&self) -> SignedRoster {
        self.replacement()
            .sign(self.tenant.signer(), SignerKind::Recovery)
            .unwrap()
    }

    fn code_signed(&self) -> SignedRoster {
        self.replacement()
            .sign(self.user.signer(), SignerKind::Recovery)
            .unwrap()
    }

    fn hash(&self, r: &SignedRoster) -> [u8; 32] {
        r.hash(self.p.crypto()).unwrap()
    }

    fn approve(&self, by: &Device, roster_hash: [u8; 32]) -> AdminApproval {
        AdminApproval::sign(
            self.account,
            roster_hash,
            SET_VERSION,
            by.account,
            by.id,
            by.signer(),
        )
        .unwrap()
    }

    fn decide(
        &self,
        recovery: &SignedRoster,
        vetoes: &[PendingVetoMessage],
        approvals: &[AdminApproval],
        set: &SignedTenantAdminSet,
        now: u64,
    ) -> ReleaseDecision {
        let chain = vec![self.g.clone(), recovery.clone()];
        tenant_escrow_release_allowed(
            self.account,
            &chain,
            vetoes,
            self.hash(recovery),
            ServerTime(T),
            ServerTime(now),
            Some(EscrowApprovals {
                admin_set: set,
                approvals,
            }),
            self.p.crypto(),
        )
    }
}

fn two_admins() -> Setup {
    Setup::new(
        TenantAccountAccess::Immediate,
        TenantHistoryRelease::TwoAdminsImmediate,
    )
}

fn waiting() -> ReleaseDecision {
    ReleaseDecision::NotYet {
        release_at: ServerTime(T + RECOVERY_DELAY_SECS),
    }
}

// Exercise both public decisions with the same signed prefix. The final recovery
// uses the matching recovery key and a real replacement with unsealed removals.
fn release_decisions(f: &Setup, chain: &mut Vec<SignedRoster>) -> [ReleaseDecision; 2] {
    let since = ServerTime(T);
    let now = ServerTime(T + RECOVERY_DELAY_SECS);
    let crypto = f.p.crypto();
    let user = f.code_signed();
    let hash = f.hash(&user);
    chain.push(user);
    let personal = escrow_release_allowed(f.account, chain, &[], hash, since, now, crypto);
    chain.pop();

    let tenant = f.tenant_signed();
    let hash = f.hash(&tenant);
    chain.push(tenant);
    let company =
        tenant_escrow_release_allowed(f.account, chain, &[], hash, since, now, None, crypto);
    chain.pop();
    [personal, company]
}

fn device_successor(f: &Setup) -> SignedRoster {
    let mut next = f.g.roster.clone();
    next.version += 1;
    next.prev = f.hash(&f.g);
    next.sign(f.a.signer(), SignerKind::Device).unwrap()
}

// Full depth takes thousands of signature checks, so these run in the release step of
// scripts/ci-local.sh.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn release_bound_counts_successors_after_genesis_for_both_seals() {
    let mut f = two_admins();
    let mut chain = vec![f.g.clone()];
    // Advance the fixture's parent once per version. Sign the prefix just once.
    for _ in 1..4095 {
        f.g = device_successor(&f);
        chain.push(f.g.clone());
    }
    let below = release_decisions(&f, &mut chain); // 4,096 versions including recovery
    f.g = device_successor(&f);
    chain.push(f.g.clone());
    let at = release_decisions(&f, &mut chain); // 4,097 versions
    let sibling = device_successor(&f);
    chain.push(sibling.clone());
    let cancelled = release_decisions(&f, &mut chain); // same depth plus a device sibling
    f.g = sibling;
    let above = release_decisions(&f, &mut chain); // 4,098 versions on one path

    assert_eq!(below, [ReleaseDecision::Release; 2]);
    assert_eq!(at, [ReleaseDecision::Release; 2]);
    assert_eq!(cancelled, [ReleaseDecision::Cancelled; 2]);
    assert_eq!(above, [ReleaseDecision::Unverified; 2]);
}

/// More than any limit on the number of lists, Stops or approvals there has been.
const FLOOD: usize = 5_000;

/// Both decisions after 72 hours: the code recovery's, then the tenant's. The recoveries
/// themselves are added at the end of `lists`.
fn both(f: &Setup, lists: &[SignedRoster], stops: &[PendingVetoMessage]) -> [ReleaseDecision; 2] {
    let (user, tenant) = (f.code_signed(), f.tenant_signed());
    let mut lists = lists.to_vec();
    lists.extend([user.clone(), tenant.clone()]);
    let (since, now) = (ServerTime(T), ServerTime(T + RECOVERY_DELAY_SECS));
    let crypto = f.p.crypto();
    [
        escrow_release_allowed(f.account, &lists, stops, f.hash(&user), since, now, crypto),
        tenant_escrow_release_allowed(
            f.account,
            &lists,
            stops,
            f.hash(&tenant),
            since,
            now,
            None,
            crypto,
        ),
    ]
}

fn stop_by(f: &Setup, proposal: &SignedRoster, by: &Device) -> PendingVetoMessage {
    PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(f.hash(proposal), by).unwrap(),
    }
}

/// Lists that look like a device's change beside the recovery, and are not one.
fn junk_lists(f: &Setup) -> Vec<SignedRoster> {
    let rival = device_successor(f);
    let resign = |change: &dyn Fn(&mut DeviceRoster), by: &Device| {
        let mut r = rival.roster.clone();
        change(&mut r);
        r.sign(by.signer(), SignerKind::Device).unwrap()
    };
    let mut unsigned = rival.clone();
    unsigned.signature = vec![0; 64];
    // Over a size limit. The decoder refuses these, so only a caller's mistake brings them here.
    let mut long_key = rival.clone();
    long_key.signer_key.push(0);
    let mut long_signature = rival.clone();
    long_signature.signature.push(0);
    let mut too_many = rival.clone();
    too_many.roster.devices = vec![entry(&f.a); 33];
    vec![
        unsigned,
        long_key,
        long_signature,
        too_many,
        resign(&|_| {}, &f.outsider),
        resign(&|r| r.version += 1, &f.a),
        resign(&|r| r.prev = [9; 32], &f.a),
        resign(&|r| r.account = AccountId([9; 32]), &f.a),
        // Drops a device without a removal seal.
        resign(&|r| r.devices.truncate(1), &f.a),
        // The first version, once more.
        f.g.clone(),
    ]
}

/// Messages that look like a Stop of a recovery, and are not one.
fn junk_stops(f: &Setup) -> Vec<PendingVetoMessage> {
    let recovery = f.code_signed();
    let good = stop_by(f, &recovery, &f.a);
    let mut unsigned = good.clone();
    unsigned.veto.sig = [0; 64];
    let mut wrong_device = good.clone();
    wrong_device.veto.signer_device = f.b.id;
    let mut other_hash = good.clone();
    other_hash.veto.proposal_hash = [9; 32];
    let mut forged_proposal = recovery.clone();
    forged_proposal.signature = vec![0; 64];
    let mut long_key = good.clone();
    long_key.proposal.signer_key.push(0);
    let mut other_parent = recovery.roster.clone();
    other_parent.prev = [9; 32];
    let other_parent = other_parent
        .sign(f.user.signer(), SignerKind::Recovery)
        .unwrap();
    vec![
        unsigned,
        wrong_device,
        other_hash,
        long_key,
        stop_by(f, &forged_proposal, &f.a),
        stop_by(f, &other_parent, &f.a),
        stop_by(f, &recovery, &f.outsider),
        // Stops a device's change, not a recovery.
        stop_by(f, &device_successor(f), &f.a),
    ]
}

/// Copies of `junk` up to `n`, each with other bytes.
fn flood<J: Clone>(junk: &[J], n: usize, number: impl Fn(&mut J, u64)) -> Vec<J> {
    (0..n)
        .map(|i| {
            let mut j = junk[i % junk.len()].clone();
            number(&mut j, i as u64);
            j
        })
        .collect()
}

fn many_stops(f: &Setup) -> Vec<PendingVetoMessage> {
    flood(&junk_stops(f)[..1], FLOOD, |s, i| {
        s.veto.sig[..8].copy_from_slice(&i.to_be_bytes());
    })
}

fn many_lists(f: &Setup) -> Vec<SignedRoster> {
    flood(&junk_lists(f)[..1], FLOOD, |r, i| {
        r.signature[..8].copy_from_slice(&i.to_be_bytes());
    })
}

#[test]
fn junk_stops_do_not_block_a_recovery() {
    let f = two_admins();
    let lists = [f.g.clone()];
    for stop in junk_stops(&f) {
        assert_eq!(both(&f, &lists, &[stop]), [ReleaseDecision::Release; 2]);
    }
}

#[test]
fn junk_lists_do_not_block_a_recovery() {
    let f = two_admins();
    for junk in junk_lists(&f) {
        let lists = [f.g.clone(), junk];
        assert_eq!(both(&f, &lists, &[]), [ReleaseDecision::Release; 2]);
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn no_amount_of_junk_blocks_a_recovery() {
    let f = two_admins();
    let path = [f.g.clone()];
    let mut stops = many_stops(&f);
    assert_eq!(both(&f, &path, &stops), [ReleaseDecision::Release; 2]);
    // The real Stop counts behind all of them, for both recoveries (the F2 rule).
    stops.push(stop_by(&f, &f.code_signed(), &f.a));
    assert_eq!(both(&f, &path, &stops), [ReleaseDecision::Vetoed; 2]);

    let mut lists = many_lists(&f);
    // The same list over and over is no different.
    lists.extend(vec![f.g.clone(); FLOOD]);
    assert_eq!(both(&f, &lists, &[]), [ReleaseDecision::Release; 2]);
    lists.push(device_successor(&f));
    assert_eq!(both(&f, &lists, &[]), [ReleaseDecision::Cancelled; 2]);
}

/// Dropping a real change or Stop would release old messages to a thief. So it has to count at
/// every place among the junk, whichever way round the server hands everything over.
#[test]
fn junk_never_hides_a_device_change_or_a_stop() {
    let mut f = two_admins();
    let mut path = vec![f.g.clone()];
    for _ in 0..2 {
        f.g = device_successor(&f);
        path.push(f.g.clone());
    }
    let rival = device_successor(&f);
    let stop = stop_by(&f, &f.tenant_signed(), &f.b);
    let mut lists = junk_lists(&f);
    lists.extend(path);
    let stops = junk_stops(&f);
    let turned = |n: usize, back: bool| {
        let (mut l, mut s) = (lists.clone(), stops.clone());
        let (a, b) = (n % l.len(), n % s.len());
        l.rotate_left(a);
        s.rotate_left(b);
        if back {
            l.reverse();
            s.reverse();
        }
        (l, s)
    };
    for n in 0..lists.len() {
        for back in [false, true] {
            let (l, s) = turned(n, back);
            assert_eq!(both(&f, &l, &s), [ReleaseDecision::Release; 2]);
            let mut with_rival = l.clone();
            with_rival.insert(n, rival.clone());
            assert_eq!(both(&f, &with_rival, &s), [ReleaseDecision::Cancelled; 2]);
            let mut with_stop = s.clone();
            with_stop.insert(n % (s.len() + 1), stop.clone());
            assert_eq!(both(&f, &l, &with_stop), [ReleaseDecision::Vetoed; 2]);
        }
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn junk_never_hides_a_device_change_or_a_stop_at_full_depth() {
    let mut f = two_admins();
    let mut path = vec![f.g.clone()];
    for _ in 0..4095 {
        f.g = device_successor(&f);
        path.push(f.g.clone());
    }
    let rival = device_successor(&f);
    let stop = stop_by(&f, &f.code_signed(), &f.a);
    let mut lists = many_lists(&f);
    lists.extend(junk_lists(&f));
    lists.extend(path.into_iter().rev());
    let mut stops = many_stops(&f);
    stops.extend(junk_stops(&f));
    assert_eq!(both(&f, &lists, &stops), [ReleaseDecision::Release; 2]);
    for first in [false, true] {
        let mut with_rival = lists.clone();
        with_rival.insert(if first { 0 } else { lists.len() }, rival.clone());
        assert_eq!(
            both(&f, &with_rival, &stops),
            [ReleaseDecision::Cancelled; 2]
        );
        let mut with_stop = stops.clone();
        with_stop.insert(if first { 0 } else { stops.len() }, stop.clone());
        assert_eq!(both(&f, &lists, &with_stop), [ReleaseDecision::Vetoed; 2]);
    }
}

#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn junk_approvals_do_not_block_two_admins() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut junk = f.approve(&f.adm1, h);
    junk.signature = vec![0; 64];
    let mut approvals = flood(&[junk], FLOOD, |a, i| {
        a.signature[..8].copy_from_slice(&i.to_be_bytes());
    });
    let later = T + RECOVERY_DELAY_SECS;
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
    assert_eq!(
        f.decide(&r, &[], &approvals, &f.set, later),
        ReleaseDecision::Release
    );
    approvals.extend([f.approve(&f.adm1, h), f.approve(&f.adm2, h)]);
    assert_eq!(
        f.decide(&r, &[], &approvals, &f.set, T + 1),
        ReleaseDecision::Release
    );
}

/// A forged Stop for the same change and device must not take the place of the real one.
#[test]
fn a_server_keeps_the_real_stop() {
    let f = two_admins();
    let r = f.code_signed();
    let h = f.hash(&r);
    let stop = stop_by(&f, &r, &f.a);
    let mut forged = stop.clone();
    forged.veto.sig = [0; 64];
    let server = |messages: &[&PendingVetoMessage]| {
        let mut s = HonestServer::default();
        s.set_server_time(ServerTime(T));
        for list in [&f.g, &r] {
            s.publish_roster(f.account, list.tls_serialize_detached().unwrap())
                .unwrap();
        }
        for m in messages {
            let _ = s.post_veto(m);
        }
        s.set_server_time(ServerTime(T + RECOVERY_DELAY_SECS));
        s
    };
    assert_eq!(
        server(&[&forged]).escrow_decision(f.account, h),
        ReleaseDecision::Release
    );
    for order in [[&stop, &forged], [&forged, &stop]] {
        let mut s = server(&order);
        assert_eq!(s.escrow_decision(f.account, h), ReleaseDecision::Vetoed);
        let wire = stop.tls_serialize_detached().unwrap();
        // Nor does anything else posted under the key it has.
        let keys = s.list_blobs(b"pending-veto/");
        for key in &keys {
            s.put_blob(key.clone(), vec![0; 7]);
        }
        assert!(keys.iter().any(|k| s.get_blob(k) == Some(wire.clone())));
        assert_eq!(s.escrow_decision(f.account, h), ReleaseDecision::Vetoed);
    }
}

#[test]
fn two_distinct_admin_approvals_release_history_immediately() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    assert_eq!(
        f.decide(&r, &[], &approvals, &f.set, T + 1),
        ReleaseDecision::Release
    );
}

#[test]
fn same_admin_twice_does_not_count() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    // Two devices of one admin account, and the same approval twice.
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm1b, h)];
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
    let same = f.approve(&f.adm1, h);
    assert_eq!(
        f.decide(&r, &[], &[same.clone(), same], &f.set, T + 1),
        waiting()
    );
}

#[test]
fn one_admin_waits_72h() {
    let f = two_admins();
    let r = f.tenant_signed();
    let approvals = [f.approve(&f.adm1, f.hash(&r))];
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
    assert_eq!(
        f.decide(&r, &[], &approvals, &f.set, T + RECOVERY_DELAY_SECS),
        ReleaseDecision::Release
    );
}

#[test]
fn approval_for_other_roster_hash_rejected() {
    let f = two_admins();
    let r = f.tenant_signed();
    let other = [7u8; 32];
    let approvals = [f.approve(&f.adm1, other), f.approve(&f.adm2, other)];
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
    // Right hash, wrong account.
    let h = f.hash(&r);
    let wrong_account = AccountId([9; 32]);
    let elsewhere = |d: &Device| {
        AdminApproval::sign(wrong_account, h, SET_VERSION, d.account, d.id, d.signer()).unwrap()
    };
    let approvals = [elsewhere(&f.adm1), elsewhere(&f.adm2)];
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
}

#[test]
fn admin_not_in_set_rejected() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    // An outsider, one claiming a listed admin account with its own key, and a stale set version.
    let outsider = f.approve(&f.outsider, h);
    let claimed = AdminApproval::sign(
        f.account,
        h,
        SET_VERSION,
        f.adm2.account,
        f.adm2.id,
        f.outsider.signer(),
    )
    .unwrap();
    let stale = AdminApproval::sign(
        f.account,
        h,
        SET_VERSION - 1,
        f.adm2.account,
        f.adm2.id,
        f.adm2.signer(),
    )
    .unwrap();
    for second in [outsider, claimed, stale] {
        let approvals = [f.approve(&f.adm1, h), second];
        assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
    }
}

#[test]
fn after72h_only_policy_ignores_approvals() {
    // spec/02 names this policy value `after_delay`.
    let f = Setup::new(
        TenantAccountAccess::Immediate,
        TenantHistoryRelease::AfterDelay,
    );
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    assert_eq!(f.decide(&r, &[], &approvals, &f.set, T + 1), waiting());
}

#[test]
fn user_code_recovery_ignores_approvals() {
    let f = two_admins();
    let r = f.code_signed();
    let h = f.hash(&r);
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    // A code-signed roster never unlocks the tenant share.
    assert_eq!(
        f.decide(&r, &[], &approvals, &f.set, T + RECOVERY_DELAY_SECS),
        ReleaseDecision::Unverified
    );
    // And a tenant-signed roster never unlocks the user share.
    let t = f.tenant_signed();
    assert_eq!(
        escrow_release_allowed(
            f.account,
            &[f.g.clone(), t.clone()],
            &[],
            f.hash(&t),
            ServerTime(T),
            ServerTime(T + RECOVERY_DELAY_SECS),
            f.p.crypto(),
        ),
        ReleaseDecision::Unverified
    );
}

#[test]
fn tenant_key_never_approves() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut set = f.set.set.clone();
    set.admins.push(admin(&f.tenant));
    let set = SignedTenantAdminSet::sign(set, f.tenant.signer()).unwrap();
    let by_tenant = f.approve(&f.tenant, h);
    let approvals = [f.approve(&f.adm1, h), by_tenant];
    assert_eq!(f.decide(&r, &[], &approvals, &set, T + 1), waiting());
}

#[test]
fn malformed_admin_set_counts_no_approvals() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    // adm2's key also listed under adm1's account: the tenant cannot sign it, and the same
    // list carried with a valid signature of another set counts nothing.
    let mut set = f.set.set.clone();
    set.admins.push(TenantAdmin {
        account: f.adm1.account,
        device: f.outsider.id,
        signature_key: f.adm2.public_key().to_vec(),
    });
    assert_eq!(set.validate(), Err(CoreError::Codec));
    assert_eq!(
        SignedTenantAdminSet::sign(set.clone(), f.tenant.signer()),
        Err(CoreError::Codec)
    );
    let carried = SignedTenantAdminSet {
        set,
        signature: f.set.signature.clone(),
    };
    assert_eq!(f.decide(&r, &[], &approvals, &carried, T + 1), waiting());
}

#[test]
fn server_forged_second_admin_refused() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    // The tenant signed a set with one admin account.
    let only_adm1 = SignedTenantAdminSet::sign(
        TenantAdminSet {
            version: SET_VERSION,
            admins: vec![admin(&f.adm1)],
        },
        f.tenant.signer(),
    )
    .unwrap();
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.outsider, h)];
    assert_eq!(f.decide(&r, &[], &approvals, &only_adm1, T + 1), waiting());
    // The server adds a sock-puppet second admin, keeping the tenant's signature.
    let mut forged = only_adm1.clone();
    forged.set.admins.push(admin(&f.outsider));
    assert_eq!(f.decide(&r, &[], &approvals, &forged, T + 1), waiting());
    // Or signs the list itself, or with another admin's key.
    for key in [&f.outsider, &f.adm1] {
        let self_signed = SignedTenantAdminSet::sign(forged.set.clone(), key.signer()).unwrap();
        assert_eq!(
            f.decide(&r, &[], &approvals, &self_signed, T + 1),
            waiting()
        );
    }
    // I1 (T11b r1): a rogue admin holding the full tenant key signs a new list with the fake
    // second admin. The tenant signature verifies, but the device-signed parent names another
    // set, so it still counts nothing.
    let listed = SignedTenantAdminSet::sign(forged.set.clone(), f.tenant.signer()).unwrap();
    assert_eq!(
        listed.verify(f.tenant.public_key(), f.p.crypto()),
        Ok(&listed.set)
    );
    assert_eq!(f.decide(&r, &[], &approvals, &listed, T + 1), waiting());
    // So does a new list at a higher version.
    let mut bumped = forged.set.clone();
    bumped.version += 1;
    let bumped = SignedTenantAdminSet::sign(bumped, f.tenant.signer()).unwrap();
    assert_eq!(f.decide(&r, &[], &approvals, &bumped, T + 1), waiting());
    // A truncated signature is refused, not a panic.
    let mut short = listed.clone();
    short.signature.pop();
    assert_eq!(
        short.verify(f.tenant.public_key(), f.p.crypto()),
        Err(CoreError::RosterBadSignature)
    );
}

#[test]
fn deny_tenant_history_refuses_device_not_in_parent() {
    let f = two_admins();
    let r = f.tenant_signed();
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(r.clone(), sample(T + 1), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    // D' is in the new roster but not in its parent.
    assert_eq!(
        view.deny_tenant_history(f.hash(&r), f.fresh.id, f.fresh.signer(), f.p.crypto()),
        Err(CoreError::RosterUnauthorisedSigner)
    );
    // A parent device ID with another device's key is refused too.
    assert_eq!(
        view.deny_tenant_history(f.hash(&r), f.a.id, f.fresh.signer(), f.p.crypto()),
        Err(CoreError::RosterUnauthorisedSigner)
    );
}

#[test]
fn veto_or_cancel_blocks_two_admin_release() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let approvals = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    // The person's old device vetoes after the roster was installed at once.
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(r.clone(), sample(T + 1), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    let veto = view
        .deny_tenant_history(h, f.a.id, f.a.signer(), f.p.crypto())
        .unwrap();
    assert_eq!(
        f.decide(&r, &[veto], &approvals, &f.set, T + 1),
        ReleaseDecision::Vetoed
    );
    // A device not in the parent cannot.
    assert_eq!(
        view.deny_tenant_history(h, f.fresh.id, f.fresh.signer(), f.p.crypto()),
        Err(CoreError::RosterUnauthorisedSigner)
    );

    let mut cancel = f.g.roster.clone();
    cancel.version += 1;
    cancel.prev = f.hash(&f.g);
    let cancel = cancel.sign(f.a.signer(), SignerKind::Device).unwrap();
    let chain = vec![f.g.clone(), r.clone(), cancel];
    assert_eq!(
        tenant_escrow_release_allowed(
            f.account,
            &chain,
            &[],
            h,
            ServerTime(T),
            ServerTime(T + 1),
            Some(EscrowApprovals {
                admin_set: &f.set,
                approvals: &approvals,
            }),
            f.p.crypto(),
        ),
        ReleaseDecision::Cancelled
    );
}

#[test]
fn deny_tenant_history_needs_an_immediate_install() {
    let f = Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::TwoAdminsImmediate,
    );
    let r = f.tenant_signed();
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    view.apply_with_events(r.clone(), sample(T + 1), f.p.crypto(), &mut sink)
        .unwrap();
    // Still pending: use deny_pending, not this.
    assert_eq!(
        view.deny_tenant_history(f.hash(&r), f.a.id, f.a.signer(), f.p.crypto()),
        Err(CoreError::NoPendingProposal)
    );
}

#[test]
fn admin_approval_wire_is_strict() {
    let f = two_admins();
    let h = f.hash(&f.tenant_signed());
    let approval = f.approve(&f.adm1, h);
    let wire = approval.tls_serialize_detached().unwrap();
    // version u16, account 32, hash 32, set version 8, admin account 32, device 16, then the
    // signature with a two-byte length (64 needs the two-byte varint form).
    let tbs_len = 2 + 32 + 32 + 8 + 32 + 16;
    assert_eq!(wire.len(), tbs_len + 2 + 64);
    assert_eq!(decode_exact::<AdminApproval>(&wire).unwrap(), approval);
    // A 63-byte signature, a truncated one and trailing bytes are all rejected.
    let mut short = wire[..tbs_len].to_vec();
    short.push(63);
    short.extend_from_slice(&wire[tbs_len + 2..wire.len() - 1]);
    assert!(decode_exact::<AdminApproval>(&short).is_err());
    assert!(decode_exact::<AdminApproval>(&wire[..wire.len() - 1]).is_err());
    let mut long = wire.clone();
    long.push(0);
    assert!(decode_exact::<AdminApproval>(&long).is_err());
    // A flipped signature byte decodes but never verifies.
    let mut bad = wire.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let bad: AdminApproval = decode_exact(&bad).unwrap();
    assert_eq!(
        bad.verify(f.account, h, &f.set.set, f.p.crypto()),
        Err(CoreError::RosterBadSignature)
    );
    assert_eq!(
        approval.verify(f.account, h, &f.set.set, f.p.crypto()),
        Ok(f.adm1.account)
    );
}

#[test]
fn server_releases_tenant_share_only_for_tenant_roster() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut s = HonestServer::default();
    s.set_server_time(ServerTime(T));
    s.publish_roster(f.account, f.g.tls_serialize_detached().unwrap())
        .unwrap();
    s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
        .unwrap();
    s.escrow_upload(f.account, 4, vec![0xaa; 32]);
    s.tenant_escrow_upload(f.account, 3, vec![0x11; 32]);
    s.tenant_escrow_upload(f.account, 4, vec![0xbb; 32]);
    s.set_tenant_admin_set(f.set.clone());
    s.set_server_time(ServerTime(T + 1));
    // One approval: nothing yet.
    s.put_admin_approval(f.approve(&f.adm1, h));
    assert_eq!(s.tenant_escrow_release(f.account, h), None);
    s.put_admin_approval(f.approve(&f.adm2, h));
    // The server derives the epoch (latest tenant share); the request names none.
    assert_eq!(
        s.tenant_escrow_release(f.account, h),
        Some((4, vec![0xbb; 32]))
    );
    // The user share stays put for a tenant roster, even after the delay.
    s.set_server_time(ServerTime(T + RECOVERY_DELAY_SECS));
    assert_eq!(s.escrow_release(f.account, 4, h), None);
}

// --- T11b: the client gate for the tenant history tier (spec/03) ---

const INSTALL: u64 = T + 1;

fn installed_view(f: &Setup, r: &SignedRoster) -> RosterView {
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    assert_eq!(
        view.apply_with_events(r.clone(), sample(INSTALL), f.p.crypto(), &mut sink),
        Ok(RosterChange::Applied)
    );
    view
}

fn gate(
    f: &Setup,
    view: &mut RosterView,
    r: &SignedRoster,
    now: gotthard_core::TimeSample,
    approvals: &[AdminApproval],
    set: &SignedTenantAdminSet,
) -> Result<(), CoreError> {
    let given = EscrowApprovals {
        admin_set: set,
        approvals,
    };
    view.check_tenant_history(f.account, f.hash(r), now, Some(given), f.p.crypto())
}

fn not_yet() -> Result<(), CoreError> {
    Err(CoreError::RecoveryNotYetEffective {
        at: INSTALL + RECOVERY_DELAY_SECS,
    })
}

#[test]
fn tenant_gate_waits_72h_on_both_clocks() {
    let f = two_admins();
    let r = f.tenant_signed();
    let mut view = installed_view(&f, &r);
    let ready = INSTALL + RECOVERY_DELAY_SECS;
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &[], &f.set),
        not_yet()
    );
    assert_eq!(
        gate(&f, &mut view, &r, sample(ready - 1), &[], &f.set),
        not_yet()
    );
    // A wall-clock jump alone does not open it.
    let mut jumped = sample(ready - 1);
    jumped.wall_secs = ready + 1_000;
    assert_eq!(gate(&f, &mut view, &r, jumped, &[], &f.set), not_yet());
    let mut fresh = installed_view(&f, &r);
    assert_eq!(gate(&f, &mut fresh, &r, sample(ready), &[], &f.set), Ok(()));
}

#[test]
fn tenant_gate_two_admins_open_early_only_with_signed_set() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut view = installed_view(&f, &r);
    let one = [f.approve(&f.adm1, h), f.approve(&f.adm1b, h)];
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &one, &f.set),
        not_yet()
    );
    let two = [f.approve(&f.adm1, h), f.approve(&f.outsider, h)];
    let mut forged = f.set.clone();
    forged.set.admins.push(admin(&f.outsider));
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &two, &forged),
        not_yet()
    );
    let self_signed = SignedTenantAdminSet::sign(forged.set.clone(), f.outsider.signer()).unwrap();
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &two, &self_signed),
        not_yet()
    );
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &good, &f.set),
        Ok(())
    );
}

#[test]
fn tenant_gate_after_delay_policy_ignores_approvals() {
    let f = Setup::new(
        TenantAccountAccess::Immediate,
        TenantHistoryRelease::AfterDelay,
    );
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut view = installed_view(&f, &r);
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    assert_eq!(
        gate(&f, &mut view, &r, sample(T + 2), &good, &f.set),
        not_yet()
    );
}

#[test]
fn tenant_gate_history_deny_blocks_both_paths_and_persists() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let view = installed_view(&f, &r);
    let deny = view
        .deny_tenant_history(h, f.a.id, f.a.signer(), f.p.crypto())
        .unwrap();
    let mut receiver = installed_view(&f, &r);
    assert_eq!(
        receiver.receive_tenant_history_deny(&deny, f.p.crypto()),
        Ok(())
    );
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    let ready = INSTALL + RECOVERY_DELAY_SECS;
    assert_eq!(
        gate(&f, &mut receiver, &r, sample(T + 2), &good, &f.set),
        Err(CoreError::PendingVetoed)
    );
    // Restored from its snapshot, the view still refuses after 72 h.
    let bytes = receiver.encode_state().unwrap();
    let mut restored = RosterView::decode_state(&bytes, f.p.crypto()).unwrap();
    assert_eq!(
        gate(&f, &mut restored, &r, sample(ready), &good, &f.set),
        Err(CoreError::PendingVetoed)
    );
    // A deny for a roster this view did not install at once is refused.
    let mut genesis_only = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    assert_eq!(
        genesis_only.receive_tenant_history_deny(&deny, f.p.crypto()),
        Err(CoreError::NoPendingProposal)
    );
}

#[test]
fn tenant_gate_history_deny_reaches_the_opener_through_the_server() {
    // T11b r1 minor: end to end, a parent device posts its deny on the pending-veto channel
    // and the testkit hands the server's denies to the opener's view, which then refuses.
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let mut s = HonestServer::default();
    let deny = installed_view(&f, &r)
        .deny_tenant_history(h, f.a.id, f.a.signer(), f.p.crypto())
        .unwrap();
    gotthard_testkit::post_tenant_history_deny(&mut s, &deny).unwrap();
    // A deny signed by a device outside the parent is posted too and skipped.
    let forged = PendingVetoMessage {
        proposal: r.clone(),
        veto: PendingVeto::sign(h, &f.fresh).unwrap(),
    };
    gotthard_testkit::post_tenant_history_deny(&mut s, &forged).unwrap();
    let mut opener = installed_view(&f, &r);
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    assert_eq!(
        gate(&f, &mut opener.clone(), &r, sample(T + 2), &good, &f.set),
        Ok(())
    );
    let recorded = gotthard_testkit::deliver_tenant_history_denies(
        &mut s,
        &mut opener,
        f.account,
        f.adm1.id,
        f.p.crypto(),
    );
    assert_eq!(recorded, 1);
    assert_eq!(
        gate(&f, &mut opener, &r, sample(T + 2), &good, &f.set),
        Err(CoreError::PendingVetoed)
    );
}

/// A thief with the printed code starts a recovery and the admin answers with an immediate one.
/// The Stop that a laptop sends for the thief's recovery is late by then, so the thief must not
/// get the old messages without it.
#[test]
fn a_recovery_that_lost_gets_no_old_messages() {
    let f = two_admins();
    let (theft, rescue) = (f.code_signed(), f.tenant_signed());
    let (theft_hash, rescue_hash) = (f.hash(&theft), f.hash(&rescue));
    let stop = PendingVetoMessage {
        veto: PendingVeto::sign(theft_hash, &f.a).unwrap(),
        proposal: theft.clone(),
    };
    for with_stop in [true, false] {
        let mut s = HonestServer::default();
        for (roster, at) in [(&f.g, T), (&theft, INSTALL)] {
            s.set_server_time(ServerTime(at));
            s.publish_roster(f.account, roster.tls_serialize_detached().unwrap())
                .unwrap();
        }
        s.escrow_upload(f.account, 5, vec![3; 32]);
        s.tenant_escrow_upload(f.account, 5, vec![4; 32]);
        // Until another version takes effect, the recovery only waits.
        assert!(matches!(
            s.escrow_decision(f.account, theft_hash),
            ReleaseDecision::NotYet { .. }
        ));
        s.set_server_time(ServerTime(INSTALL + 1));
        s.publish_roster(f.account, rescue.tls_serialize_detached().unwrap())
            .unwrap();
        if with_stop {
            assert_eq!(s.post_veto(&stop), Err(PublishRefusal::AlreadyTookEffect));
        }
        for wait in [0, RECOVERY_DELAY_SECS, 2 * RECOVERY_DELAY_SECS] {
            s.set_server_time(ServerTime(INSTALL + 1 + wait));
            assert_eq!(
                s.escrow_decision(f.account, theft_hash),
                ReleaseDecision::Cancelled
            );
            assert_eq!(s.escrow_release(f.account, 5, theft_hash), None);
            // Other refusals keep their reason: the tenant's share was never for this recovery.
            assert_eq!(
                s.tenant_escrow_decision(f.account, theft_hash),
                ReleaseDecision::Unverified
            );
        }
        // The recovery in effect still gets its own share.
        assert_eq!(
            s.tenant_escrow_release(f.account, rescue_hash),
            Some((5, vec![4; 32]))
        );
    }
}

/// The same for the tenant's share: here the recovery with the code came first.
#[test]
fn a_tenant_recovery_that_lost_gets_no_old_messages() {
    let f = Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::TwoAdminsImmediate,
    );
    let (first, second) = (f.code_signed(), f.tenant_signed());
    let second_hash = f.hash(&second);
    let mut s = HonestServer::default();
    for (roster, at) in [(&f.g, T), (&first, INSTALL), (&second, INSTALL + 1)] {
        s.set_server_time(ServerTime(at));
        s.publish_roster(f.account, roster.tls_serialize_detached().unwrap())
            .unwrap();
    }
    s.escrow_upload(f.account, 5, vec![3; 32]);
    s.tenant_escrow_upload(f.account, 5, vec![4; 32]);
    s.set_server_time(ServerTime(INSTALL + RECOVERY_DELAY_SECS));
    // Not even two admins release it now.
    s.set_tenant_admin_set(f.set.clone());
    s.put_admin_approval(f.approve(&f.adm1, second_hash));
    s.put_admin_approval(f.approve(&f.adm2, second_hash));
    for wait in [0, 1, RECOVERY_DELAY_SECS] {
        s.set_server_time(ServerTime(INSTALL + RECOVERY_DELAY_SECS + wait));
        assert_eq!(
            s.tenant_escrow_decision(f.account, second_hash),
            ReleaseDecision::Cancelled
        );
        assert_eq!(s.tenant_escrow_release(f.account, second_hash), None);
    }
    assert_eq!(
        s.escrow_release(f.account, 5, f.hash(&first)),
        Some(vec![3; 32])
    );
}

// --- A recovery built on a version that lost (spec/02, Late changes) ---

const WAIT: u64 = RECOVERY_DELAY_SECS;

/// The next version after `parent`, with one more device.
fn add_device(f: &Setup, parent: &SignedRoster, by: &Device) -> SignedRoster {
    let mut n = child(f, parent);
    n.devices
        .push(entry(&Device::generate(&f.p, f.account).unwrap()));
    n.sign(by.signer(), SignerKind::Device).unwrap()
}

fn child(f: &Setup, parent: &SignedRoster) -> DeviceRoster {
    let mut n = parent.roster.clone();
    n.version += 1;
    n.prev = f.hash(parent);
    n.removals.clear();
    n
}

/// The laptop removes the phone. No other established device is left, so this waits.
fn remove_phone(f: &Setup) -> SignedRoster {
    let mut n = child(f, &f.g);
    n.removals = removal_fixture::empty_index_drops(&n, |e| e.device == f.b.id, f.p.crypto());
    n.devices.retain(|d| d.device != f.b.id);
    waits(f, n.sign(f.a.signer(), SignerKind::Device).unwrap())
}

/// `change` is valid on the first version and has to wait.
fn waits(f: &Setup, change: SignedRoster) -> SignedRoster {
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    assert_eq!(
        view.apply(change.clone(), sample(INSTALL), f.p.crypto()),
        Ok(RosterChange::PendingRecovery {
            effective_at: INSTALL + WAIT
        })
    );
    change
}

/// The phone's own change. It swaps a seal key, so it has to wait too.
fn phone_change(f: &Setup) -> SignedRoster {
    let mut n = child(f, &f.g);
    n.recovery_seal_key = vec![9; 1216];
    waits(f, n.sign(f.b.signer(), SignerKind::Device).unwrap())
}

/// Recoveries on `parent` with the printed code and with the tenant's key.
fn recoveries_on(f: &Setup, parent: &SignedRoster) -> [SignedRoster; 2] {
    [&f.user, &f.tenant].map(|signer| {
        let mut n = child(f, parent);
        n.devices = vec![entry(&f.fresh)];
        n.removals = parent
            .roster
            .devices
            .iter()
            .filter(|d| d.device != f.fresh.id)
            .map(RemovalSeal::unsealed)
            .collect();
        n.removals.sort_by_key(|s| s.device);
        n.sign(signer.signer(), SignerKind::Recovery).unwrap()
    })
}

fn publish(
    f: &Setup,
    s: &mut HonestServer,
    r: &SignedRoster,
    at: u64,
) -> Result<(), PublishRefusal> {
    s.set_server_time(ServerTime(at));
    s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
}

/// Like [`publish`], to a server that stores a list without checking it.
fn publish_unverified(f: &Setup, s: &mut HonestServer, r: &SignedRoster, at: u64) {
    s.set_server_time(ServerTime(at));
    let raw = r.tls_serialize_detached().unwrap();
    s.publish_unverified_roster(f.account, raw).unwrap();
}

/// A server with the account's first version and both shares.
fn server_with_shares(f: &Setup) -> HonestServer {
    let mut s = HonestServer::default();
    publish(f, &mut s, &f.g, T).unwrap();
    s.escrow_upload(f.account, 5, vec![3; 32]);
    s.tenant_escrow_upload(f.account, 5, vec![4; 32]);
    s
}

/// The decision for each recovery at `at`, the user's share first, then the tenant's.
fn decisions(
    f: &Setup,
    s: &mut HonestServer,
    [user, tenant]: &[SignedRoster; 2],
    at: u64,
) -> [ReleaseDecision; 2] {
    s.set_server_time(ServerTime(at));
    let (user, tenant) = (f.hash(user), f.hash(tenant));
    let decisions = [
        s.escrow_decision(f.account, user),
        s.tenant_escrow_decision(f.account, tenant),
    ];
    let released = [
        s.escrow_release(f.account, 5, user).is_some(),
        s.tenant_escrow_release(f.account, tenant).is_some(),
    ];
    assert_eq!(released, decisions.map(|d| d == ReleaseDecision::Release));
    decisions
}

const CANCELLED: [ReleaseDecision; 2] = [ReleaseDecision::Cancelled; 2];
const RELEASED: [ReleaseDecision; 2] = [ReleaseDecision::Release; 2];

fn delayed() -> Setup {
    Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::TwoAdminsImmediate,
    )
}

/// While the removal of the phone waits, the phone publishes its own change, and more on top of
/// that. The removal wins. A recovery on the phone's branch must get nothing, however many
/// steps it is away, however long the branch in effect is, and after a server restart.
#[test]
fn a_recovery_on_a_branch_that_lost_gets_no_old_messages() {
    let f = delayed();
    for steps in 0..3 {
        for (later_versions, restarts) in [(0, false), (0, true), (5, false), (5, true)] {
            let mut s = server_with_shares(&f);
            let removal = remove_phone(&f);
            publish(&f, &mut s, &removal, INSTALL).unwrap();
            let mut branch = phone_change(&f);
            publish(&f, &mut s, &branch, INSTALL + 1).unwrap();
            for _ in 0..steps {
                branch = add_device(&f, &branch, &f.b);
                publish(&f, &mut s, &branch, INSTALL + 1).unwrap();
            }
            let theft = recoveries_on(&f, &branch);
            for r in &theft {
                publish(&f, &mut s, r, INSTALL + 2).unwrap();
            }
            // Nothing has lost yet.
            for d in decisions(&f, &mut s, &theft, INSTALL + WAIT - 1) {
                assert!(matches!(d, ReleaseDecision::NotYet { .. }));
            }
            if restarts {
                s.restart();
            }
            assert_eq!(
                decisions(&f, &mut s, &theft, INSTALL + WAIT),
                CANCELLED,
                "{steps} steps"
            );
            let mut tip = removal;
            for _ in 0..later_versions {
                tip = add_device(&f, &tip, &f.a);
                publish(&f, &mut s, &tip, INSTALL + WAIT + 1).unwrap();
            }
            if restarts {
                s.restart();
            }
            // Not even two admins release it.
            s.set_tenant_admin_set(f.set.clone());
            for admin in [&f.adm1, &f.adm2] {
                s.put_admin_approval(f.approve(admin, f.hash(&theft[1])));
            }
            for at in [INSTALL + WAIT + 2, INSTALL + 3 * WAIT] {
                assert_eq!(
                    decisions(&f, &mut s, &theft, at),
                    CANCELLED,
                    "{steps} steps"
                );
            }
        }
    }
}

/// A recovery that is published only after its branch lost gets nothing either.
#[test]
fn a_recovery_published_after_its_branch_lost_gets_no_old_messages() {
    let f = delayed();
    let mut s = server_with_shares(&f);
    publish(&f, &mut s, &remove_phone(&f), INSTALL).unwrap();
    let branch = phone_change(&f);
    publish(&f, &mut s, &branch, INSTALL + 1).unwrap();
    let theft = recoveries_on(&f, &branch);
    // The first one is stored while its branch can still win.
    publish(&f, &mut s, &theft[0], INSTALL + WAIT - 1).unwrap();
    for r in &theft {
        assert_eq!(
            publish(&f, &mut s, r, INSTALL + WAIT + 1),
            Err(PublishRefusal::BuiltOnLostChange)
        );
    }
    let at = INSTALL + 2 * WAIT + 1;
    assert_eq!(
        decisions(&f, &mut s, &theft, at),
        [ReleaseDecision::Cancelled, ReleaseDecision::Unverified]
    );
}

/// A thief has only the printed code. The person stops the thief's recovery, so the thief builds
/// a second one on top, with a code of their own. No device ever shows that one, because its
/// parent was never in effect. The same holds for a change by a stolen phone.
#[test]
fn a_recovery_on_a_stopped_version_gets_no_old_messages() {
    let f = delayed();
    let thief_code = Device::generate(&f.p, f.account).unwrap();
    let recovery = |added_at| {
        let mut n = recoveries_on(&f, &f.g)[0].roster.clone();
        n.devices[0].added_at += added_at;
        n.recovery_signers[0].signature_key = thief_code.public_key().to_vec();
        n.sign(f.user.signer(), SignerKind::Recovery).unwrap()
    };
    let (stopped, other) = (recovery(0), recovery(1));
    let change = phone_change(&f);
    // A Stop of one recovery stops every recovery under the same version.
    for (named, parent, code) in [
        (&stopped, &stopped, &thief_code),
        (&stopped, &other, &thief_code),
        (&change, &change, &f.user),
    ] {
        for restarts in [false, true] {
            let mut s = server_with_shares(&f);
            publish(&f, &mut s, named, INSTALL).unwrap();
            // After the Stop, the honest server refuses a second recovery with the code under the
            // same version. So that one comes first here, and the devices' check still runs.
            let sibling = parent != named;
            if sibling {
                publish(&f, &mut s, parent, INSTALL).unwrap();
            }
            s.post_veto(&stop(&f, named, &f.a)).unwrap();
            if !sibling {
                publish(&f, &mut s, parent, INSTALL + 1).unwrap();
            }
            let mut theft = recoveries_on(&f, parent);
            theft[0] = theft[0]
                .roster
                .clone()
                .sign(code.signer(), SignerKind::Recovery)
                .unwrap();
            for r in &theft {
                publish(&f, &mut s, r, INSTALL + 2).unwrap();
            }
            if restarts {
                s.restart();
            }
            s.set_tenant_admin_set(f.set.clone());
            for admin in [&f.adm1, &f.adm2] {
                s.put_admin_approval(f.approve(admin, f.hash(&theft[1])));
            }
            for at in [INSTALL + 2, INSTALL + 2 + WAIT, INSTALL + 3 * WAIT] {
                assert_eq!(decisions(&f, &mut s, &theft, at), CANCELLED);
            }
        }
    }
}

/// Devices can be ahead of the server: they already applied a change that still waits there, then
/// an admin recovery, and the person said "no" to the old messages. Once the server catches up,
/// the admin recovery takes effect there too, so the person's next recovery works.
#[test]
fn a_no_stored_while_the_version_below_waits_does_not_block_the_next_recovery() {
    let f = two_admins();
    let removal = remove_phone(&f);
    let admin = recoveries_on(&f, &removal)[1].clone();
    let no = stop(&f, &admin, &f.a);
    for no_first in [true, false] {
        for restarts in [false, true] {
            let mut s = server_with_shares(&f);
            publish(&f, &mut s, &removal, INSTALL).unwrap();
            if no_first {
                s.post_veto(&no).unwrap();
            }
            publish(&f, &mut s, &admin, INSTALL).unwrap();
            if !no_first {
                s.post_veto(&no).unwrap();
            }
            if restarts {
                s.restart();
            }
            let caught_up = INSTALL + WAIT;
            let next = recoveries_on(&f, &admin);
            publish(&f, &mut s, &next[0], caught_up + 1).unwrap();
            if restarts {
                s.restart();
            }
            let release_at = ServerTime(caught_up + 1 + WAIT);
            assert_eq!(
                decisions(&f, &mut s, &next, release_at.0 - 1)[0],
                ReleaseDecision::NotYet { release_at },
                "no first: {no_first}, restarts: {restarts}"
            );
            assert_eq!(
                decisions(&f, &mut s, &next, release_at.0)[0],
                ReleaseDecision::Release
            );
            // The "no" still counts for the recovery that it names, also with two admins.
            s.set_tenant_admin_set(f.set.clone());
            for by in [&f.adm1, &f.adm2] {
                s.put_admin_approval(f.approve(by, f.hash(&admin)));
            }
            assert_eq!(
                s.tenant_escrow_decision(f.account, f.hash(&admin)),
                ReleaseDecision::Vetoed
            );
            assert_eq!(s.tenant_escrow_release(f.account, f.hash(&admin)), None);
        }
    }
}

/// The same with an admin recovery that has to wait: there the veto is a real Stop, and the
/// server never installs it by itself.
#[test]
fn a_stop_stored_while_the_version_below_waits_still_counts() {
    let f = two_admins();
    let removal = remove_phone(&f);
    let mut slow = recoveries_on(&f, &removal)[1].roster.clone();
    slow.recovery_seal_key = vec![9; 1216];
    let slow = slow.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    for restarts in [false, true] {
        let mut s = server_with_shares(&f);
        publish(&f, &mut s, &removal, INSTALL).unwrap();
        publish(&f, &mut s, &slow, INSTALL).unwrap();
        s.post_veto(&stop(&f, &slow, &f.a)).unwrap();
        let next = recoveries_on(&f, &slow);
        publish(&f, &mut s, &next[0], INSTALL + WAIT).unwrap();
        if restarts {
            s.restart();
        }
        for at in [INSTALL + WAIT, INSTALL + 2 * WAIT, INSTALL + 4 * WAIT] {
            assert_eq!(
                decisions(&f, &mut s, &next, at)[0],
                ReleaseDecision::Cancelled
            );
        }
    }
}

/// An admin recovery that also changes a seal key has to wait, even where others apply at once.
/// So a veto of it is a real Stop.
#[test]
fn a_recovery_on_a_stopped_slow_admin_recovery_gets_no_old_messages() {
    let f = two_admins();
    let mut s = server_with_shares(&f);
    let mut slow = recoveries_on(&f, &f.g)[1].roster.clone();
    slow.recovery_seal_key = vec![9; 1216];
    let slow = waits(
        &f,
        slow.sign(f.tenant.signer(), SignerKind::Recovery).unwrap(),
    );
    publish(&f, &mut s, &slow, INSTALL).unwrap();
    s.post_veto(&stop(&f, &slow, &f.a)).unwrap();
    let theft = recoveries_on(&f, &slow);
    for r in &theft {
        publish(&f, &mut s, r, INSTALL + 1).unwrap();
    }
    for at in [INSTALL + 1, INSTALL + 1 + WAIT] {
        assert_eq!(decisions(&f, &mut s, &theft, at), CANCELLED);
    }
}

/// Two admins can release the tenant's share at once, but not while the version that the
/// recovery builds on still waits, because that version can still be stopped.
#[test]
fn a_recovery_on_a_waiting_version_gets_the_old_messages_once_that_is_in_effect() {
    let f = delayed();
    let mut s = server_with_shares(&f);
    let removal = remove_phone(&f);
    publish(&f, &mut s, &removal, INSTALL).unwrap();
    let both = recoveries_on(&f, &removal);
    publish(&f, &mut s, &both[1], INSTALL + 1).unwrap();
    s.set_tenant_admin_set(f.set.clone());
    for admin in [&f.adm1, &f.adm2] {
        s.put_admin_approval(f.approve(admin, f.hash(&both[1])));
    }
    let release_at = ServerTime(INSTALL + WAIT);
    for at in [INSTALL + 1, INSTALL + WAIT - 1] {
        assert_eq!(
            decisions(&f, &mut s, &both, at)[1],
            ReleaseDecision::NotYet { release_at }
        );
    }
    assert_eq!(
        decisions(&f, &mut s, &both, INSTALL + WAIT)[1],
        ReleaseDecision::Release
    );

    // Two waits in a row: the second version waits only once the first is in effect. Devices
    // show the recovery only after that, so its 72 hours start then.
    let mut s = server_with_shares(&f);
    publish(&f, &mut s, &removal, INSTALL).unwrap();
    let mut second = child(&f, &removal);
    second.recovery_seal_key = vec![8; 1216];
    let second = second.sign(f.a.signer(), SignerKind::Device).unwrap();
    publish(&f, &mut s, &second, INSTALL).unwrap();
    let both = recoveries_on(&f, &second);
    for r in &both {
        publish(&f, &mut s, r, INSTALL).unwrap();
    }
    let release_at = ServerTime(INSTALL + 2 * WAIT);
    assert_eq!(
        decisions(&f, &mut s, &both, INSTALL + WAIT),
        [ReleaseDecision::NotYet { release_at }; 2]
    );
    let release_at = ServerTime(INSTALL + 3 * WAIT);
    for at in [INSTALL + 2 * WAIT, INSTALL + 3 * WAIT - 1] {
        s.restart();
        assert_eq!(
            decisions(&f, &mut s, &both, at),
            [ReleaseDecision::NotYet { release_at }; 2]
        );
    }
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    for (r, at) in [
        (&removal, INSTALL),
        (&second, INSTALL + WAIT),
        (&both[0], INSTALL + 2 * WAIT),
    ] {
        assert_eq!(
            view.apply(r.clone(), sample(at), f.p.crypto()),
            Ok(RosterChange::PendingRecovery {
                effective_at: at + WAIT
            })
        );
    }
    // The recovery with the code was stored first, so it wins and the tenant's has lost.
    assert_eq!(
        decisions(&f, &mut s, &both, INSTALL + 3 * WAIT),
        [ReleaseDecision::Release, ReleaseDecision::Cancelled]
    );
}

/// A thief stores the recovery first and publishes the version under it three days later. Devices
/// can show the recovery only then, so the 72 hours start then.
#[test]
fn a_recovery_stored_before_its_parent_still_waits_72_hours() {
    let f = delayed();
    let mut s = server_with_shares(&f);
    let parent = add_device(&f, &f.g, &f.b);
    let theft = recoveries_on(&f, &parent);
    assert_eq!(
        publish(&f, &mut s, &theft[0], INSTALL),
        Err(PublishRefusal::ParentMissing)
    );
    // Even if the server had stored it, the wait would start no earlier.
    publish_unverified(&f, &mut s, &theft[0], INSTALL);
    let late = INSTALL + WAIT;
    assert_eq!(
        decisions(&f, &mut s, &theft, late)[0],
        ReleaseDecision::Unverified
    );
    publish(&f, &mut s, &parent, late).unwrap();
    for at in [late, late + WAIT - 1] {
        assert_eq!(
            decisions(&f, &mut s, &theft, at)[0],
            ReleaseDecision::NotYet {
                release_at: ServerTime(late + WAIT)
            }
        );
    }
}

/// A person's early "no" to the old messages of an immediate admin recovery stops no recovery,
/// so a version built on a waiting recovery with the code hasn't lost.
#[test]
fn an_early_no_does_not_cancel_what_builds_on_a_code_recovery() {
    let f = two_admins();
    let mut s = server_with_shares(&f);
    let code = f.code_signed();
    publish(&f, &mut s, &code, INSTALL).unwrap();
    s.post_veto(&history_no(&f, &without_phone(&f, &f.fresh), &f.b))
        .unwrap();
    let next = recoveries_on(&f, &code)[1].clone();
    publish(&f, &mut s, &next, INSTALL).unwrap();
    s.set_server_time(ServerTime(INSTALL + WAIT - 1));
    assert_ne!(
        s.tenant_escrow_decision(f.account, f.hash(&next)),
        ReleaseDecision::Cancelled
    );
}

/// The first version isn't signed by anyone else, so a thief with the code and no device of the
/// account can write another one and build on that. The account's own first version is in effect.
#[test]
fn a_recovery_on_a_forged_first_version_gets_no_old_messages() {
    let f = delayed();
    for restarts in [false, true] {
        let mut s = server_with_shares(&f);
        let mut forged = f.g.roster.clone();
        forged.devices = vec![entry(&f.outsider)];
        let forged = forged
            .sign(f.outsider.signer(), SignerKind::Device)
            .unwrap();
        let theft = recoveries_on(&f, &forged);
        // An honest server takes none of it. The rest is about one that stored it.
        for (r, refusal) in [
            (&forged, PublishRefusal::DoesNotVerify),
            (&theft[0], PublishRefusal::ParentMissing),
            (&theft[1], PublishRefusal::ParentMissing),
        ] {
            assert_eq!(publish(&f, &mut s, r, INSTALL), Err(refusal));
        }
        for r in theft.iter().chain([&forged]) {
            publish_unverified(&f, &mut s, r, INSTALL);
        }
        for r in &theft {
            assert_eq!(
                publish(&f, &mut s, r, INSTALL),
                Err(PublishRefusal::BuiltOnLostChange)
            );
        }
        if restarts {
            s.restart();
        }
        for at in [INSTALL, INSTALL + WAIT] {
            assert_eq!(decisions(&f, &mut s, &theft, at), CANCELLED);
        }
    }
}

/// Publish one recovery on `tip` and check that its share is released after 72 hours, also when
/// later versions follow and after a restart. `user` picks the code or the tenant's key.
fn assert_released(f: &Setup, s: &mut HonestServer, tip: &SignedRoster, at: u64, user: bool) {
    let both = recoveries_on(f, tip);
    let mine = usize::from(!user);
    publish(f, s, &both[mine], at).unwrap();
    assert!(matches!(
        decisions(f, s, &both, at + WAIT - 1)[mine],
        ReleaseDecision::NotYet { .. }
    ));
    s.restart();
    assert_eq!(decisions(f, s, &both, at + WAIT)[mine], RELEASED[mine]);
    let next = add_device(f, &both[mine], &f.fresh);
    publish(f, s, &next, at + WAIT + 1).unwrap();
    s.restart();
    assert_eq!(decisions(f, s, &both, at + 2 * WAIT)[mine], RELEASED[mine]);
}

#[test]
fn a_recovery_on_the_version_in_effect_still_gets_the_old_messages() {
    let f = delayed();
    for user in [true, false] {
        for later_versions in [0, 3] {
            let mut s = server_with_shares(&f);
            let mut tip = remove_phone(&f);
            publish(&f, &mut s, &tip, INSTALL).unwrap();
            // The phone's losing change stays stored next to it.
            publish(&f, &mut s, &phone_change(&f), INSTALL + 1).unwrap();
            s.set_server_time(ServerTime(INSTALL + WAIT));
            for _ in 0..later_versions {
                tip = add_device(&f, &tip, &f.a);
                publish(&f, &mut s, &tip, INSTALL + WAIT).unwrap();
            }
            assert_released(&f, &mut s, &tip, INSTALL + WAIT + 1, user);
        }
    }
}

#[test]
fn a_recovery_after_a_stopped_attempt_still_gets_the_old_messages() {
    let f = delayed();
    for user in [true, false] {
        // The person stopped a change by the phone: a recovery under the same version works.
        let mut s = server_with_shares(&f);
        let change = phone_change(&f);
        publish(&f, &mut s, &change, INSTALL).unwrap();
        s.set_server_time(ServerTime(INSTALL + 1));
        s.post_veto(&stop(&f, &change, &f.a)).unwrap();
        // The stopped change is a device-signed sibling, which cancels as before. So the
        // person's device moves on first.
        let tip = add_device(&f, &f.g, &f.a);
        publish(&f, &mut s, &tip, INSTALL + 2).unwrap();
        assert_released(&f, &mut s, &tip, INSTALL + 3, user);

        // The person stopped a thief's recovery, and a device moved the account on.
        let mut s = server_with_shares(&f);
        let theft = recoveries_on(&f, &f.g);
        publish(&f, &mut s, &theft[0], INSTALL).unwrap();
        s.set_server_time(ServerTime(INSTALL + 1));
        s.post_veto(&stop(&f, &theft[0], &f.a)).unwrap();
        publish(&f, &mut s, &tip, INSTALL + 2).unwrap();
        assert_released(&f, &mut s, &tip, INSTALL + 3, user);
        assert_ne!(
            decisions(&f, &mut s, &theft, INSTALL + 3 * WAIT)[0],
            ReleaseDecision::Release
        );
    }
}

/// Two attempts are beside each other: the person's own change waits, and a thief's recovery was
/// stopped. A recovery built on the person's change hasn't lost.
#[test]
fn a_stopped_recovery_does_not_cancel_what_builds_on_a_waiting_change() {
    let f = delayed();
    let mut s = server_with_shares(&f);
    let removal = remove_phone(&f);
    publish(&f, &mut s, &removal, INSTALL).unwrap();
    let theft = recoveries_on(&f, &f.g);
    publish(&f, &mut s, &theft[0], INSTALL).unwrap();
    s.post_veto(&stop(&f, &theft[0], &f.a)).unwrap();
    let both = recoveries_on(&f, &removal);
    publish(&f, &mut s, &both[0], INSTALL).unwrap();
    for (at, expected) in [
        (INSTALL + WAIT - 1, INSTALL + WAIT),
        (INSTALL + WAIT, INSTALL + 2 * WAIT),
    ] {
        assert_eq!(
            decisions(&f, &mut s, &both, at)[0],
            ReleaseDecision::NotYet {
                release_at: ServerTime(expected)
            }
        );
    }
    assert_eq!(
        decisions(&f, &mut s, &both, INSTALL + 2 * WAIT)[0],
        RELEASED[0]
    );

    // The other way round: a stopped change beside a waiting recovery.
    let mut s = server_with_shares(&f);
    let change = phone_change(&f);
    let code = &recoveries_on(&f, &f.g)[0];
    publish(&f, &mut s, code, INSTALL).unwrap();
    publish(&f, &mut s, &change, INSTALL).unwrap();
    s.post_veto(&stop(&f, &change, &f.a)).unwrap();
    let both = recoveries_on(&f, code);
    publish(&f, &mut s, &both[1], INSTALL).unwrap();
    assert!(matches!(
        decisions(&f, &mut s, &both, INSTALL + 1)[1],
        ReleaseDecision::NotYet { .. }
    ));
}

/// The person's device may not know the newest version. If that version is in effect, the server
/// says so at once. If it still waits, the recovery is cancelled, as before. Either way a
/// recovery on the newest version works.
#[test]
fn a_person_who_missed_the_newest_version_can_still_recover() {
    let f = delayed();
    for user in [true, false] {
        for newest_in_effect in [true, false] {
            let mut s = server_with_shares(&f);
            let newest = remove_phone(&f);
            publish(&f, &mut s, &newest, INSTALL).unwrap();
            let at = INSTALL + if newest_in_effect { WAIT } else { 1 };
            let outdated = recoveries_on(&f, &f.g);
            for r in &outdated {
                let answer = publish(&f, &mut s, r, at);
                if newest_in_effect {
                    assert_eq!(answer, Err(PublishRefusal::AlreadyTookEffect));
                } else {
                    assert_eq!(answer, Ok(()));
                }
            }
            if !newest_in_effect {
                assert_eq!(decisions(&f, &mut s, &outdated, at), CANCELLED);
            }
            assert_released(&f, &mut s, &newest, INSTALL + WAIT + 1, user);
        }
    }
}

/// The one exception to "already took effect": the person's "no" to the release of old messages
/// is always sent after the immediate admin recovery took effect.
#[test]
fn history_deny_after_immediate_tenant_recovery_is_still_delivered() {
    let f = two_admins();
    let r = f.tenant_signed();
    let h = f.hash(&r);
    let late = Err(PublishRefusal::AlreadyTookEffect);
    let publish = |s: &mut HonestServer, r: &SignedRoster, at| {
        s.set_server_time(ServerTime(at));
        s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
    };
    let deny = installed_view(&f, &r)
        .deny_tenant_history(h, f.a.id, f.a.signer(), f.p.crypto())
        .unwrap();
    let wire = deny.tls_serialize_detached().unwrap();
    let mut next = r.roster.clone();
    next.version += 1;
    next.prev = h;
    next.removals.clear();
    next.devices.push(entry(&f.outsider));
    let next = next.sign(f.fresh.signer(), SignerKind::Device).unwrap();

    // Also once the server's 72 hours are over, and under a later version.
    for (at, later_version) in [
        (INSTALL, false),
        (INSTALL + RECOVERY_DELAY_SECS, false),
        (INSTALL + RECOVERY_DELAY_SECS, true),
    ] {
        let mut s = HonestServer::default();
        publish(&mut s, &f.g, T).unwrap();
        publish(&mut s, &r, INSTALL).unwrap();
        // The tenant roster is in effect: a rival is late.
        assert_eq!(publish(&mut s, &f.code_signed(), INSTALL), late);
        if later_version {
            publish(&mut s, &next, INSTALL + 1).unwrap();
        }
        s.set_server_time(ServerTime(at));
        s.put_blob(b"pending-veto/x".to_vec(), wire.clone());
        assert_eq!(s.get_blob(b"pending-veto/x"), Some(wire.clone()));
        assert_eq!(
            gotthard_testkit::post_tenant_history_deny(&mut s, &deny),
            Ok(())
        );
        let mut opener = installed_view(&f, &r);
        assert_eq!(
            gotthard_testkit::deliver_tenant_history_denies(
                &mut s,
                &mut opener,
                f.account,
                f.fresh.id,
                f.p.crypto(),
            ),
            1
        );
        assert_eq!(
            s.tenant_escrow_decision(f.account, h),
            ReleaseDecision::Vetoed
        );
        // A veto of another recovery is no history deny, so it stays late.
        let code = f.code_signed();
        let veto = PendingVetoMessage {
            veto: PendingVeto::sign(f.hash(&code), &f.a).unwrap(),
            proposal: code,
        };
        assert_eq!(s.post_veto(&veto), late);
    }

    // A tenant recovery that waited gets no exception.
    let f = Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::AfterDelay,
    );
    let r = f.tenant_signed();
    let mut s = HonestServer::default();
    for (roster, at) in [(&f.g, T), (&r, INSTALL)] {
        s.set_server_time(ServerTime(at));
        s.publish_roster(f.account, roster.tls_serialize_detached().unwrap())
            .unwrap();
    }
    let veto = PendingVetoMessage {
        veto: PendingVeto::sign(f.hash(&r), &f.a).unwrap(),
        proposal: r,
    };
    s.set_server_time(ServerTime(INSTALL + RECOVERY_DELAY_SECS));
    assert_eq!(s.post_veto(&veto), late);
}

/// An immediate admin recovery that keeps the laptop `a` and removes the phone `b`.
fn without_phone(f: &Setup, new: &Device) -> SignedRoster {
    let mut n = f.replacement();
    n.devices = vec![entry(&f.a), entry(new)];
    n.removals = vec![RemovalSeal::unsealed(&entry(&f.b))];
    n.sign(f.tenant.signer(), SignerKind::Recovery).unwrap()
}

/// The "no" to the release of old messages that `by` sends for the tenant roster `r`.
fn history_no(f: &Setup, r: &SignedRoster, by: &Device) -> PendingVetoMessage {
    installed_view(f, r)
        .deny_tenant_history(f.hash(r), by.id, by.signer(), f.p.crypto())
        .unwrap()
}

fn offline(f: &Setup) -> RosterView {
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    view
}

fn stop(f: &Setup, proposal: &SignedRoster, by: &Device) -> PendingVetoMessage {
    PendingVetoMessage {
        veto: PendingVeto::sign(f.hash(proposal), by).unwrap(),
        proposal: proposal.clone(),
    }
}

/// Save and reopen the laptop's state, held vetoes included. They have their own section, so
/// `encode_state` alone would lose them.
fn restart(f: &Setup, view: &RosterView) -> RosterView {
    let user = f.user.public_key().to_vec();
    let now = sample(T);
    let (account, _) = Account::create(&f.p, &f.a, user, vec![1; 1216], now).unwrap();
    let mut snapshot = account.snapshot(Vec::new()).unwrap();
    let held: Vec<_> = view.pending_vetoes().collect();
    let mut vetoes = u16::try_from(held.len()).unwrap().to_be_bytes().to_vec();
    for message in held {
        vetoes.extend(message.tls_serialize_detached().unwrap());
    }
    vetoes.extend([0; 3]); // no device activity and no groups
    for (id, section) in &mut snapshot.sections {
        match *id {
            ROSTER_VIEW => *section = view.encode_state().unwrap(),
            PENDING_VETO_STATE => section.clone_from(&vetoes),
            _ => {}
        }
    }
    let mut keys = InMemoryKeyStore::new().unwrap();
    let mut store = StateStore::new(&mut keys, f.a.id);
    let wire = store.seal(None, &snapshot, &f.p).unwrap();
    let sink = &mut VecSink::default();
    let restored = store.open(&wire, f.p.crypto(), sink).unwrap().roster;
    assert!(restored.pending_vetoes().eq(view.pending_vetoes()));
    restored
}

/// The "no" to the old messages may reach a device before the immediate admin recovery. Either
/// way the recovery installs and the old messages stay closed, also when the removed phone
/// sent the "no" and when the device restarts in between.
#[test]
fn an_early_no_to_old_messages_does_not_stop_the_admin_recovery() {
    let f = two_admins();
    let r = without_phone(&f, &f.fresh);
    let h = f.hash(&r);
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    for sender in [&f.a, &f.b] {
        let no = history_no(&f, &r, sender);
        for (no_first, restarts) in [(true, false), (true, true), (false, false), (false, true)] {
            let mut view = offline(&f);
            let mut sink = VecSink::default();
            if no_first {
                view.apply_pending_veto(&no, sample(T + 1), f.p.crypto(), &mut sink)
                    .unwrap();
                assert!(sink.0.is_empty());
            }
            if restarts && no_first {
                view = restart(&f, &view);
            }
            assert_eq!(
                view.apply_with_events(r.clone(), sample(INSTALL), f.p.crypto(), &mut sink),
                Ok(RosterChange::Applied)
            );
            assert!(sink.0.contains(&SecurityEvent::TenantRecoveryApplied {
                account: f.account,
                admin_approvals: 0,
            }));
            // No alarm: the "no" is expected.
            assert!(!sink.0.iter().any(|e| matches!(
                e,
                SecurityEvent::RecoveryRateLimited { .. } | SecurityEvent::ForkDetected { .. }
            )));
            if restarts {
                view = restart(&f, &view);
            }
            if !no_first {
                view.receive_tenant_history_deny(&no, f.p.crypto()).unwrap();
            }
            if restarts {
                view = restart(&f, &view);
            }
            assert_eq!(view.effective(sample(INSTALL)), &r.roster);
            assert_eq!(view.pending_vetoes().count(), 0);
            // Neither two admins nor the 72 hours open the old messages.
            for at in [INSTALL, INSTALL + 2 * RECOVERY_DELAY_SECS] {
                assert_eq!(
                    gate(&f, &mut view, &r, sample(at), &good, &f.set),
                    Err(CoreError::PendingVetoed)
                );
            }
        }
    }
}

/// An honest "no" is no attack, so it raises no alarm, whichever arrives first, also when it is
/// delivered again. The device ends in the same saved state each time.
#[test]
fn a_no_to_old_messages_raises_no_alarm_in_either_order() {
    let f = two_admins();
    let r = without_phone(&f, &f.fresh);
    let next = add_device(&f, &r, &f.a);
    let h = f.hash(&r);
    let good = [f.approve(&f.adm1, h), f.approve(&f.adm2, h)];
    for sender in [&f.a, &f.b] {
        let no = history_no(&f, &r, sender);
        let mut saved = Vec::new();
        for (no_first, later) in [(true, false), (false, false), (true, true), (false, true)] {
            for restarts in [false, true] {
                let mut view = offline(&f);
                let sink = &mut VecSink::default();
                let no_arrives = |view: &mut RosterView, sink: &mut VecSink| {
                    view.apply_pending_veto(&no, sample(INSTALL), f.p.crypto(), sink)
                };
                if no_first {
                    assert_eq!(no_arrives(&mut view, sink), Ok(()));
                }
                if restarts {
                    view = restart(&f, &view);
                }
                assert_eq!(
                    view.apply_with_events(r.clone(), sample(INSTALL), f.p.crypto(), sink),
                    Ok(RosterChange::Applied)
                );
                if later {
                    view.apply_with_events(next.clone(), sample(INSTALL), f.p.crypto(), sink)
                        .unwrap();
                }
                if restarts {
                    view = restart(&f, &view);
                }
                // The second delivery is what a sync does when it checks the vetoes again.
                for _ in 0..2 {
                    assert_eq!(no_arrives(&mut view, sink), Ok(()));
                }
                let alarm = |e: &SecurityEvent| matches!(e, SecurityEvent::ForkDetected { .. });
                assert!(!sink.0.iter().any(alarm));
                assert_eq!(view.pending_vetoes().count(), 0);
                if !later {
                    saved.push(view.encode_state().unwrap());
                }
                for at in [INSTALL, INSTALL + 2 * WAIT] {
                    assert_eq!(
                        gate(&f, &mut view, &r, sample(at), &good, &f.set),
                        Err(CoreError::PendingVetoed)
                    );
                }
            }
        }
        assert!(saved.windows(2).all(|pair| pair[0] == pair[1]));
    }
}

/// After a second admin recovery, a "no" to the first one raises no alarm and leaves the second
/// one alone.
#[test]
fn a_late_no_to_an_older_admin_recovery_leaves_the_newer_one_open() {
    let f = two_admins();
    let first = without_phone(&f, &f.fresh);
    let second = recoveries_on(&f, &first)[1].clone();
    let mut view = installed_view(&f, &first);
    assert_eq!(
        view.apply(second.clone(), sample(INSTALL), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    let sink = &mut VecSink::default();
    let no = history_no(&f, &first, &f.b);
    assert_eq!(
        view.apply_pending_veto(&no, sample(INSTALL), f.p.crypto(), sink),
        Ok(())
    );
    assert!(sink.0.is_empty());
    let ready = sample(INSTALL + WAIT);
    assert_eq!(gate(&f, &mut view, &second, ready, &[], &f.set), Ok(()));
    assert!(gate(&f, &mut view, &first, ready, &[], &f.set).is_err());
}

/// After a second admin recovery, a "no" to the first one does not undo a "no" to the second.
#[test]
fn a_late_no_to_an_older_admin_recovery_keeps_the_no_to_the_newer_one() {
    let f = two_admins();
    let first = without_phone(&f, &f.fresh);
    let second = recoveries_on(&f, &first)[1].clone();
    let mut view = installed_view(&f, &first);
    assert_eq!(
        view.apply(second.clone(), sample(INSTALL), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    // A device of the first recovery's list says "no" to the second one.
    let by = &f.fresh;
    let sink = &mut VecSink::default();
    for no in [stop(&f, &second, by), history_no(&f, &first, &f.b)] {
        assert_eq!(
            view.apply_pending_veto(&no, sample(INSTALL), f.p.crypto(), sink),
            Ok(())
        );
    }
    assert!(sink.0.is_empty());
    assert_eq!(
        gate(&f, &mut view, &second, sample(INSTALL + WAIT), &[], &f.set),
        Err(CoreError::PendingVetoed)
    );
}

/// A "no" with a bad signature closes nothing.
#[test]
fn a_late_no_must_be_signed() {
    let f = two_admins();
    let r = without_phone(&f, &f.fresh);
    let mut no = history_no(&f, &r, &f.a);
    no.veto = history_no(&f, &f.tenant_signed(), &f.a).veto;
    no.veto.proposal_hash = f.hash(&r);
    let mut view = installed_view(&f, &r);
    let sink = &mut VecSink::default();
    assert_eq!(
        view.apply_pending_veto(&no, sample(INSTALL), f.p.crypto(), sink),
        Err(CoreError::RosterBadSignature)
    );
    assert_eq!(
        gate(&f, &mut view, &r, sample(INSTALL + WAIT), &[], &f.set),
        Ok(())
    );
}

/// A Stop of a recovery that had to wait, and that this device has installed, still means that
/// devices disagree. It raises the alarm once, as before.
#[test]
fn a_late_stop_of_a_recovery_that_waited_still_raises_the_alarm() {
    let f = two_admins();
    let [code, tenant] = recoveries_on(&f, &f.g);
    let mut slow = tenant.roster;
    slow.recovery_seal_key = vec![9; 1216];
    let slow = slow.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    for recovery in [code, slow] {
        let recovery = waits(&f, recovery);
        let late = stop(&f, &recovery, &f.a);
        for restarts in [false, true] {
            let mut view = offline(&f);
            let done = sample(INSTALL + WAIT);
            view.apply(recovery.clone(), sample(INSTALL), f.p.crypto())
                .unwrap();
            assert_eq!(view.effective(done), &recovery.roster);
            if restarts {
                view = restart(&f, &view);
            }
            let sink = &mut VecSink::default();
            for _ in 0..2 {
                assert_eq!(
                    view.apply_pending_veto(&late, done, f.p.crypto(), sink),
                    Err(CoreError::RosterFork)
                );
            }
            assert_eq!(
                sink.0,
                [SecurityEvent::ForkDetected {
                    account: f.account,
                    version: 1
                }]
            );
        }
    }
}

/// The "no" counts only for the roster it names.
#[test]
fn an_early_no_to_another_admin_recovery_closes_nothing() {
    let f = two_admins();
    let (r, other) = (without_phone(&f, &f.fresh), without_phone(&f, &f.outsider));
    let mut view = offline(&f);
    let no = history_no(&f, &other, &f.b);
    view.apply_pending_veto(&no, sample(T + 1), f.p.crypto(), &mut VecSink::default())
        .unwrap();
    assert_eq!(
        view.apply(r.clone(), sample(INSTALL), f.p.crypto()),
        Ok(RosterChange::Applied)
    );
    let ready = sample(INSTALL + RECOVERY_DELAY_SECS);
    assert_eq!(gate(&f, &mut view, &r, ready, &[], &f.set), Ok(()));
}

/// An early "no" leaves a recovery with the code alone, whichever arrives first, and a restart
/// doesn't change that.
#[test]
fn an_early_no_to_old_messages_leaves_a_code_recovery_waiting() {
    let f = two_admins();
    let (r, code) = (without_phone(&f, &f.fresh), f.code_signed());
    let no = history_no(&f, &r, &f.b);
    let at = INSTALL + RECOVERY_DELAY_SECS;
    for no_first in [true, false] {
        for restarts in [false, true] {
            let mut view = offline(&f);
            let sink = &mut VecSink::default();
            if no_first {
                view.apply_pending_veto(&no, sample(T), f.p.crypto(), sink)
                    .unwrap();
            }
            assert_eq!(
                view.apply(code.clone(), sample(INSTALL), f.p.crypto()),
                Ok(RosterChange::PendingRecovery { effective_at: at })
            );
            if !no_first {
                view.apply_pending_veto(&no, sample(INSTALL + 5), f.p.crypto(), sink)
                    .unwrap();
                assert!(sink.0.is_empty());
            }
            if restarts {
                view = restart(&f, &view);
            }
            assert_eq!(view.pending(), Some((&code, at)));
            // The admin recovery still replaces it, and the old messages stay closed.
            let mut rescued = restart(&f, &view);
            let sink = &mut VecSink::default();
            assert_eq!(
                rescued.apply_with_events(r.clone(), sample(INSTALL + 9), f.p.crypto(), sink),
                Ok(RosterChange::Applied)
            );
            let account = f.account;
            assert!(sink
                .0
                .contains(&SecurityEvent::RecoveryCancelled { account }));
            assert_eq!(
                gate(&f, &mut rescued, &r, sample(2 * at), &[], &f.set),
                Err(CoreError::PendingVetoed)
            );
            // Without it the code's recovery takes effect, as if there were no "no".
            assert_eq!(view.effective(sample(at - 1)), &f.g.roster);
            assert_eq!(view.effective(sample(at)), &code.roster);
        }
    }
}

/// A Stop of a recovery that has to wait still stops every recovery under its parent.
#[test]
fn a_stop_of_a_delayed_recovery_still_stops_them_all() {
    let f = two_admins();
    let r = without_phone(&f, &f.fresh);
    // Signed by the tenant, but it also changes a seal key, so it has to wait.
    let mut slow = f.replacement();
    slow.recovery_seal_key = vec![7; 1216];
    let slow = slow.sign(f.tenant.signer(), SignerKind::Recovery).unwrap();
    for stopped in [f.code_signed(), slow] {
        for with_no in [false, true] {
            let mut view = offline(&f);
            let sink = &mut VecSink::default();
            if with_no {
                let no = history_no(&f, &r, &f.a);
                view.apply_pending_veto(&no, sample(T), f.p.crypto(), sink)
                    .unwrap();
            }
            view.apply_pending_veto(&stop(&f, &stopped, &f.a), sample(T), f.p.crypto(), sink)
                .unwrap();
            for mut view in [restart(&f, &view), view] {
                assert_eq!(
                    view.apply(r.clone(), sample(INSTALL), f.p.crypto()),
                    Err(CoreError::RecoveryRateLimited)
                );
                assert_eq!(
                    view.apply(stopped.clone(), sample(INSTALL), f.p.crypto()),
                    Err(CoreError::PendingVetoed)
                );
                assert_eq!(view.effective(sample(INSTALL)), &f.g.roster);
            }
        }
    }

    // The same tenant roster under a policy that makes it wait.
    let f = Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::TwoAdminsImmediate,
    );
    let r = without_phone(&f, &f.fresh);
    let mut view = offline(&f);
    view.apply(r.clone(), sample(INSTALL), f.p.crypto())
        .unwrap();
    let sink = &mut VecSink::default();
    view.apply_pending_veto(&stop(&f, &r, &f.a), sample(INSTALL), f.p.crypto(), sink)
        .unwrap();
    assert_eq!(view.pending(), None);
    assert_eq!(
        view.apply(r, sample(INSTALL + 1), f.p.crypto()),
        Err(CoreError::PendingVetoed)
    );
    assert_eq!(
        view.apply(f.code_signed(), sample(INSTALL + 1), f.p.crypto()),
        Err(CoreError::RecoveryRateLimited)
    );
}

/// Through the server: an offline device reads the vetoes before the rosters. The server takes
/// the "no" before the recovery too, and still counts the recovery as in effect.
#[test]
fn an_early_no_reaches_an_offline_device_through_the_server() {
    let f = two_admins();
    let r = without_phone(&f, &f.fresh);
    let no = history_no(&f, &r, &f.b);
    for no_first in [true, false] {
        let mut s = HonestServer::default();
        let publish = |s: &mut HonestServer, r: &SignedRoster| {
            s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
        };
        s.set_server_time(ServerTime(T));
        publish(&mut s, &f.g).unwrap();
        s.set_server_time(ServerTime(INSTALL));
        if no_first {
            s.post_veto(&no).unwrap();
        }
        publish(&mut s, &r).unwrap();
        if !no_first {
            s.post_veto(&no).unwrap();
        }
        assert_eq!(
            publish(&mut s, &f.code_signed()),
            Err(PublishRefusal::AlreadyTookEffect)
        );

        let mut view = offline(&f);
        let back = sample(INSTALL + RECOVERY_DELAY_SECS);
        for key in s.list_blobs(b"pending-veto/") {
            let wire = s.get_blob(&key).unwrap();
            let message: PendingVetoMessage = decode_exact(&wire).unwrap();
            let sink = &mut VecSink::default();
            view.apply_pending_veto(&message, back, f.p.crypto(), sink)
                .unwrap();
        }
        assert_eq!(view.pending_vetoes().count(), 1);
        for wire in s.rosters(f.account) {
            let _ = view.apply(decode_exact(&wire).unwrap(), back, f.p.crypto());
        }
        assert_eq!(view.effective(back), &r.roster);
        assert_eq!(
            gate(&f, &mut view, &r, back, &[], &f.set),
            Err(CoreError::PendingVetoed)
        );
        assert_eq!(
            s.tenant_escrow_decision(f.account, f.hash(&r)),
            ReleaseDecision::Vetoed
        );
    }
}

#[test]
fn tenant_gate_needs_the_install_observation() {
    let f = two_admins();
    let r = f.tenant_signed();
    let view = installed_view(&f, &r);
    let ready = INSTALL + RECOVERY_DELAY_SECS;
    let bytes = view.encode_state().unwrap();
    // Round trip keeps the observation.
    let mut restored = RosterView::decode_state(&bytes, f.p.crypto()).unwrap();
    assert_eq!(
        gate(&f, &mut restored, &r, sample(ready), &[], &f.set),
        Ok(())
    );
    // Without the trailing tenant install (u16 count 0, u64 version, 16-byte observation,
    // flag), the view cannot show 72 h passed and refuses.
    let stripped = &bytes[..bytes.len() - (2 + 8 + 16 + 1)];
    let mut rebuilt = RosterView::decode_state(stripped, f.p.crypto()).unwrap();
    assert_eq!(
        gate(&f, &mut rebuilt, &r, sample(ready), &[], &f.set),
        Err(CoreError::RecoveryKeyMismatch)
    );
    // A bad flag byte, or a zero count with nothing after it, is not a snapshot.
    let mut bad_flag = bytes.clone();
    *bad_flag.last_mut().unwrap() = 2;
    assert!(RosterView::decode_state(&bad_flag, f.p.crypto()).is_err());
    assert!(RosterView::decode_state(&bytes[..bytes.len() - (8 + 16 + 1)], f.p.crypto()).is_err());
}

#[test]
fn tenant_gate_refuses_code_recovery_and_waits_for_delayed_access() {
    let f = two_admins();
    let code = f.code_signed();
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    view.apply_with_events(code.clone(), sample(INSTALL), f.p.crypto(), &mut sink)
        .unwrap();
    assert_eq!(
        gate(&f, &mut view, &code, sample(T + 2), &[], &f.set),
        not_yet()
    );
    let ready = INSTALL + RECOVERY_DELAY_SECS;
    assert_eq!(
        gate(&f, &mut view, &code, sample(ready), &[], &f.set),
        Err(CoreError::RecoveryKeyMismatch)
    );

    let d = Setup::new(
        TenantAccountAccess::Delayed,
        TenantHistoryRelease::TwoAdminsImmediate,
    );
    let r = d.tenant_signed();
    let h = d.hash(&r);
    let good = [d.approve(&d.adm1, h), d.approve(&d.adm2, h)];
    let mut view = RosterView::genesis(d.g.clone(), d.p.crypto()).unwrap();
    view.effective(sample(T));
    view.apply_with_events(r.clone(), sample(INSTALL), d.p.crypto(), &mut sink)
        .unwrap();
    // Approvals do not shorten a delayed account access.
    assert_eq!(
        gate(&d, &mut view, &r, sample(T + 2), &good, &d.set),
        not_yet()
    );
    assert_eq!(gate(&d, &mut view, &r, sample(ready), &[], &d.set), Ok(()));
    // Rebuilt without its own timer's record (the trailing matured versions: count, one
    // version), the view cannot show it waited and refuses.
    let bytes = view.encode_state().unwrap();
    let mut rebuilt = RosterView::decode_state(&bytes[..bytes.len() - 4], d.p.crypto()).unwrap();
    assert_eq!(
        gate(&d, &mut rebuilt, &r, sample(ready + 1), &[], &d.set),
        Err(CoreError::RecoveryKeyMismatch)
    );
}

#[test]
fn changing_the_named_admin_set_is_a_sensitive_device_change() {
    // I1 (T11b r1): moving the admin set the roster names is a device-signed change to the
    // tenant signer entry, so it waits 72 h and can be vetoed.
    let f = two_admins();
    let mut n = f.g.roster.clone();
    n.version += 1;
    n.prev = f.hash(&f.g);
    for r in &mut n.recovery_signers {
        if let Some(policy) = r.tenant_policy.as_mut() {
            policy.admin_set_version += 1;
            policy.admin_set_hash = [7; 32];
        }
    }
    let next = n.sign(f.a.signer(), SignerKind::Device).unwrap();
    let mut view = RosterView::genesis(f.g.clone(), f.p.crypto()).unwrap();
    view.effective(sample(T));
    let mut sink = VecSink::default();
    assert!(matches!(
        view.apply_with_events(next, sample(T + 1), f.p.crypto(), &mut sink),
        Ok(RosterChange::PendingRecovery { .. })
    ));
}

/// An admin rescues the person from a thief's attempt. Lists built on the rescue are fine, and
/// lists built on the attempt are not, also when the person's "no" to the old messages or
/// another change of theirs is there first.
#[test]
fn a_list_built_on_an_admin_rescue_is_not_refused() {
    let f = two_admins();
    let rescue = without_phone(&f, &f.fresh);
    let no = history_no(&f, &rescue, &f.a);
    let (attempt, thief) = (f.code_signed(), &f.fresh);
    let build = |parent: &SignedRoster, signer: &Device| {
        let mut n = parent.roster.clone();
        n.version += 1;
        n.prev = f.hash(parent);
        n.removals.clear();
        n.devices
            .push(entry(&Device::generate(&f.p, f.account).unwrap()));
        n.sign(signer.signer(), SignerKind::Device).unwrap()
    };
    let mut own = f.g.roster.clone();
    own.version += 1;
    own.prev = f.hash(&f.g);
    own.recovery_seal_key = vec![7; 1216];
    let own = own.sign(f.a.signer(), SignerKind::Device).unwrap();
    let (on_rescue, on_attempt, on_own) = (
        build(&rescue, &f.a),
        build(&attempt, thief),
        build(&own, &f.a),
    );
    let refused = Err(PublishRefusal::BuiltOnLostChange);
    let publish = |s: &mut HonestServer, r: &SignedRoster, at| {
        s.set_server_time(ServerTime(at));
        s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
    };
    let has = |s: &mut HonestServer, r: &SignedRoster| {
        s.rosters(f.account)
            .contains(&r.tls_serialize_detached().unwrap())
    };
    let start = |first: &SignedRoster, early_no: bool| {
        let mut s = HonestServer::default();
        publish(&mut s, &f.g, T).unwrap();
        publish(&mut s, first, INSTALL).unwrap();
        if early_no {
            s.post_veto(&no).unwrap();
        }
        s
    };
    for early_no in [true, false] {
        for rescue_first in [true, false] {
            let mut s = start(&attempt, early_no);
            if rescue_first {
                publish(&mut s, &rescue, INSTALL + 1).unwrap();
                publish(&mut s, &on_rescue, INSTALL + 2).unwrap();
                assert_eq!(publish(&mut s, &on_attempt, INSTALL + 3), refused);
            } else {
                publish(&mut s, &on_attempt, INSTALL + 1).unwrap();
                let early = publish(&mut s, &on_rescue, INSTALL + 2);
                assert_eq!(early, Err(PublishRefusal::ParentMissing));
                publish(&mut s, &rescue, INSTALL + 3).unwrap();
                publish(&mut s, &on_rescue, INSTALL + 3).unwrap();
            }
            assert!(has(&mut s, &rescue) && has(&mut s, &on_rescue));
            assert!(!has(&mut s, &on_attempt));
            let more = build(&on_rescue, &f.a);
            assert_eq!(
                publish(&mut s, &more, INSTALL + 2 * RECOVERY_DELAY_SECS),
                Ok(())
            );
        }

        // The person's own change waits, so the rescue can't take effect yet. The server refuses
        // it and keeps nothing, with or without the "no" to the old messages.
        let mut s = start(&own, early_no);
        assert_eq!(
            publish(&mut s, &rescue, INSTALL + 1),
            Err(PublishRefusal::ChangeWaiting)
        );
        let early = publish(&mut s, &on_rescue, INSTALL + 2);
        assert_eq!(early, Err(PublishRefusal::ParentMissing));
        assert_eq!(publish(&mut s, &on_own, INSTALL + 3), Ok(()));
        assert!(!has(&mut s, &rescue) && has(&mut s, &on_own));
        // The phone stops the own change. Now the same rescue takes effect, as on a device, and
        // the thief's attempt is late.
        s.post_veto(&stop(&f, &own, &f.b)).unwrap();
        publish(&mut s, &rescue, INSTALL + 4).unwrap();
        publish(&mut s, &on_rescue, INSTALL + 4).unwrap();
        assert_eq!(
            publish(&mut s, &attempt, INSTALL + 4),
            Err(PublishRefusal::AlreadyTookEffect)
        );
        assert!(has(&mut s, &on_rescue) && !has(&mut s, &on_own));
        assert_eq!(publish(&mut s, &on_own, INSTALL + 5), refused);
    }
}

/// The thief's attempt was stopped and the person's own change took effect. The admin then
/// recovers the person from that version.
#[test]
fn an_admin_rescue_after_a_stopped_attempt_is_not_refused() {
    let f = two_admins();
    let attempt = f.code_signed();
    let mut own = f.g.roster.clone();
    own.version += 1;
    own.prev = f.hash(&f.g);
    own.recovery_seal_key = vec![7; 1216];
    let own = own.sign(f.a.signer(), SignerKind::Device).unwrap();
    let new = Device::generate(&f.p, f.account).unwrap();
    let mut rescue = own.roster.clone();
    rescue.version += 1;
    rescue.prev = f.hash(&own);
    rescue.devices = vec![entry(&new)];
    rescue.removals = own
        .roster
        .devices
        .iter()
        .map(RemovalSeal::unsealed)
        .collect();
    rescue.removals.sort_by_key(|s| s.device);
    let rescue = rescue
        .sign(f.tenant.signer(), SignerKind::Recovery)
        .unwrap();
    let mut next = rescue.roster.clone();
    next.version += 1;
    next.prev = f.hash(&rescue);
    next.removals.clear();
    next.devices
        .push(entry(&Device::generate(&f.p, f.account).unwrap()));
    let next = next.sign(new.signer(), SignerKind::Device).unwrap();
    let mut s = HonestServer::default();
    let mut publish = |r: &SignedRoster, at, veto: Option<&PendingVetoMessage>| {
        s.set_server_time(ServerTime(at));
        s.publish_roster(f.account, r.tls_serialize_detached().unwrap())
            .unwrap();
        if let Some(veto) = veto {
            s.post_veto(veto).unwrap();
        }
    };
    publish(&f.g, T, None);
    publish(&attempt, INSTALL, Some(&stop(&f, &attempt, &f.a)));
    publish(&own, INSTALL + 1, None);
    let at = INSTALL + 1 + RECOVERY_DELAY_SECS;
    publish(&rescue, at, None);
    publish(&next, at + RECOVERY_DELAY_SECS, None);
    assert!(s
        .rosters(f.account)
        .contains(&next.tls_serialize_detached().unwrap()));
}
