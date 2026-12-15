//! GOT-42 T11: G4 part 2, history release for the tenant seal with one or two admins
//! (spec/03 "Business recovery policy", spec/02 "R1").
use gotthard_core::{
    decode_exact, device::Device, events::VecSink, roster::*, AccountId, CoreError,
    PROTOCOL_VERSION,
};
use gotthard_testkit::{sample, DeliveryServer, HonestServer};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize as _;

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
    // The same two approvals do release once the tenant lists the second admin.
    let listed = SignedTenantAdminSet::sign(forged.set.clone(), f.tenant.signer()).unwrap();
    assert_eq!(
        f.decide(&r, &[], &approvals, &listed, T + 1),
        ReleaseDecision::Release
    );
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
    s.publish_roster(f.account, f.g.tls_serialize_detached().unwrap());
    s.publish_roster(f.account, r.tls_serialize_detached().unwrap());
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
