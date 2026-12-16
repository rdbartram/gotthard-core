//! A person joins a company and then loses every device, before or after a device has sealed
//! the old messages to the company as well (spec/03 "Tenant seal upload").
use gotthard_core::{
    account::Account,
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{wrap, ArchiveEntry, HistoryKey},
    recovery::{
        complete_recovery, observe_tenant_recovery, open_immediate_seal,
        open_immediate_seal_with_keypair, open_tenant_history_seal, start_tenant_recovery,
        EscrowRequest, ImmediateOpened, RecoverySeal,
    },
    roster::{
        ReleaseDecision, RosterView, ServerTime, SignedRoster, SignedTenantPolicy,
        TenantAccountAccess, TenantEnrolmentAnchor, TenantHistoryRelease, TenantRecoveryPolicy,
        RECOVERY_DELAY_SECS,
    },
    space::SpaceRule,
    AccountId, CoreError, ItemId, RecoveryCode, SecurityEvent, SpaceId, TenantId, VecSink,
};
use gotthard_testkit::{
    archive_blob_key, recovery_history_seal_blob_key, recovery_seal_blob_key, sample,
    tenant_history_seal_blob_key, tenant_seal_blob_key, wrap_blob_key, DeliveryServer,
    HonestServer, TestClient,
};
use openmls::prelude::HpkeKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const JOIN: u64 = 1_000;
/// The company counts from here on.
const JOINED: u64 = JOIN + RECOVERY_DELAY_SECS;
const LOSS: u64 = JOINED + 1_000;
const OLD: &[u8] = b"written before joining the company";

struct Company {
    p: Provider,
    signer: Device,
    seal: HpkeKeyPair,
}

/// What is left once Anna has lost every device.
struct Lost {
    s: HonestServer,
    company: Company,
    account: AccountId,
    code: RecoveryCode,
    space: SpaceId,
    old: ItemId,
}

struct NewDevice {
    p: Provider,
    device: Device,
    view: RosterView,
    /// The admin's own view. It saw the recovery itself, so its 72 hours run from then on.
    admin: RosterView,
    recovery: SignedRoster,
    events: Vec<SecurityEvent>,
}

fn chain(s: &mut HonestServer, account: AccountId) -> Vec<SignedRoster> {
    let raw = s.rosters(account);
    raw.iter().map(|r| decode_exact(r).unwrap()).collect()
}

fn bytes(value: &impl tls_codec::Serialize) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}

fn seal_at(s: &mut HonestServer, key: &[u8]) -> Option<RecoverySeal> {
    s.get_blob(key).map(|raw| decode_exact(&raw).unwrap())
}

/// Anna writes a message, saves a copy for her printed code and joins a company.
fn joined() -> (Lost, TestClient) {
    let mut s = HonestServer::default();
    let (mut anna, code) = TestClient::first_device(&mut s, sample(10));
    let account = anna.device.account;
    let space = anna.create_space(&mut s, SpaceRule::default());
    let old = anna.post_item(&mut s, space, OLD);
    anna.checkpoint_history(&mut s, sample(100)).unwrap();

    let p = Provider::new().unwrap();
    let signer = Device::generate(&p, AccountId([7; 32])).unwrap();
    let (seal_code, _) = generate_recovery_key(&p).unwrap();
    let seal = seal_code.seal_keypair(account, p.crypto()).unwrap();
    let id = TenantId([8; 32]);
    let anchor =
        TenantEnrolmentAnchor::new(id, signer.public_key().to_vec(), seal.public.clone()).unwrap();
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Immediate,
        history: TenantHistoryRelease::AfterDelay,
        admin_set_version: 0,
        admin_set_hash: [0; 32],
    };
    let policy = SignedTenantPolicy::sign(id, 1, policy, signer.signer()).unwrap();
    let mut sink = VecSink::default();
    let roster = anna
        .account
        .enrol_tenant(
            &anchor,
            &policy,
            None,
            sample(JOIN),
            anna.p.crypto(),
            &mut sink,
        )
        .unwrap();
    s.set_server_time(ServerTime(JOIN));
    s.publish_roster(account, bytes(&roster)).unwrap();
    s.set_server_time(ServerTime(JOINED));
    anna.sync(&mut s, sample(JOINED)).unwrap();
    let tip = anna.account.roster().effective(sample(JOINED));
    assert!(tip.tenant_seal_key.is_some());

    let company = Company { p, signer, seal };
    let lost = Lost {
        s,
        company,
        account,
        code,
        space,
        old,
    };
    (lost, anna)
}

impl Lost {
    /// The admin recovers the account onto a new device. The policy lets that apply at once.
    fn company_recovers(&mut self, at: u64) -> NewDevice {
        let p = Provider::new().unwrap();
        let device = Device::generate(&p, self.account).unwrap();
        let chain = chain(&mut self.s, self.account);
        let signer = self.company.signer.signer();
        let recovery =
            start_tenant_recovery(&self.company.p, signer, &chain, &device, sample(at)).unwrap();
        self.s.set_server_time(ServerTime(at));
        self.s
            .publish_roster(self.account, bytes(&recovery))
            .unwrap();
        let mut sink = VecSink::default();
        let mut observe = || {
            observe_tenant_recovery(&chain, recovery.clone(), sample(at), p.crypto(), &mut sink)
                .unwrap()
        };
        let (view, admin) = (observe(), observe());
        NewDevice {
            p,
            device,
            view,
            admin,
            recovery,
            events: sink.0,
        }
    }

    /// Use the printed code only. The old messages open 72 hours after the recovery itself.
    /// Also returns the events of the last sync, when everything temporary is over.
    fn recover_with_code(
        &mut self,
        at: u64,
    ) -> Result<(TestClient, Vec<SecurityEvent>), CoreError> {
        let done = at + RECOVERY_DELAY_SECS;
        let (s, code) = (&mut self.s, &self.code);
        let (mut anna, _) = TestClient::recover(s, code, self.account, sample(at), sample(done))?;
        anna.sync(s, sample(done))?;
        let mut sink = VecSink::default();
        anna.sync_with_events(s, sample(done + RECOVERY_DELAY_SECS), &mut sink)?;
        Ok((anna, sink.0))
    }

    fn company_copy(&mut self) -> Option<ImmediateOpened> {
        let seal = seal_at(&mut self.s, &tenant_seal_blob_key(self.account))?;
        let (kp, crypto) = (&self.company.seal, self.company.p.crypto());
        Some(open_immediate_seal_with_keypair(kp, &seal, self.account, crypto).unwrap())
    }

    fn code_copy(&mut self) -> ImmediateOpened {
        let seal = seal_at(&mut self.s, &recovery_seal_blob_key(self.account)).unwrap();
        open_immediate_seal(&self.code, &seal, self.account, self.company.p.crypto()).unwrap()
    }

    /// The new device enters the account group with an opened copy.
    fn join(&mut self, new: &mut NewDevice, copy: &ImmediateOpened, at: u64) -> Account {
        let (group, epoch) = (copy.account_group, copy.account_epoch);
        let (account, commits) = complete_recovery(
            &new.p,
            &new.device,
            &mut new.view,
            &[],
            &copy.group_info,
            group,
            epoch,
            sample(at),
        )
        .unwrap();
        for commit in commits {
            self.s.post(account.id().0, commit);
        }
        account
    }

    /// Open the archive entry that holds the key of the space's first epoch.
    fn open_old_archive(
        &mut self,
        new: &NewDevice,
        account: &mut Account,
    ) -> Result<(), CoreError> {
        let raw = self
            .s
            .get_blob(&archive_blob_key(self.account, self.space, 0));
        let entry: ArchiveEntry = decode_exact(&raw.unwrap()).unwrap();
        let now = sample(LOSS + RECOVERY_DELAY_SECS);
        let mut sink = VecSink::default();
        let keys = account.open_all_archives(&[entry], now, new.p.crypto(), &mut sink)?;
        assert_eq!(keys.len(), 1);
        Ok(())
    }

    /// The new device uploads fresh copies for the printed code, as any app would.
    fn upload_code_copies(&mut self, new: &NewDevice, account: &mut Account) {
        let (id, to) = (account.id(), account.epoch());
        let older = account.history().get(id, to - 1).unwrap();
        let newer = account.history().get(id, to).unwrap();
        let edge = wrap(
            older,
            newer,
            &new.p,
            new.device.signer(),
            account.author_ref(),
        )
        .unwrap();
        let wire = bytes(&edge);
        let key = wrap_blob_key(id, to, &wire, new.p.crypto()).unwrap();
        self.s.put_blob(key, wire);
        let seals = account.seal_recovery(&new.p).unwrap();
        let immediate = recovery_seal_blob_key(self.account);
        self.s.put_blob(immediate, bytes(&seals.immediate));
        let history = recovery_history_seal_blob_key(self.account);
        self.s.put_blob(history, bytes(&seals.history));
        let share = seals.escrow.share.to_vec();
        self.s
            .escrow_upload(self.account, seals.escrow.account_epoch, share);
    }
}

// a) Loss before the company copy exists.

#[test]
fn without_a_company_copy_the_company_changes_the_device_list_and_nothing_more() {
    let (mut l, mut anna) = joined();
    // Joining takes effect without an account commit, so a sync uploads no copy.
    anna.sync(&mut l.s, sample(LOSS - 1)).unwrap();
    drop(anna);
    assert!(l.company_copy().is_none());

    let new = l.company_recovers(LOSS);
    let applied = |e: &SecurityEvent| matches!(e, SecurityEvent::TenantRecoveryApplied { .. });
    assert!(new.events.iter().any(applied));
    // After 72 hours the server may release the company's share, but there is none. Without the
    // copy the company has no GroupInfo either, so the new device can't enter the account group.
    let hash = new.recovery.hash(new.p.crypto()).unwrap();
    l.s.set_server_time(ServerTime(LOSS + RECOVERY_DELAY_SECS));
    let decision = l.s.tenant_escrow_decision(l.account, hash);
    assert_eq!(decision, ReleaseDecision::Release);
    assert_eq!(l.s.tenant_escrow_release(l.account, hash), None);
}

#[test]
fn without_a_company_copy_the_printed_code_alone_brings_the_old_messages_back() {
    let (mut l, anna) = joined();
    drop(anna);
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
    // The recovered device has made the company copy as well.
    assert!(l.company_copy().is_some());
}

#[test]
fn after_a_company_recovery_the_printed_code_opens_the_account_but_no_old_messages() {
    let (mut l, anna) = joined();
    drop(anna);
    let mut new = l.company_recovers(LOSS);
    let copy = l.code_copy();
    let mut account = l.join(&mut new, &copy, LOSS);
    assert_eq!(
        l.open_old_archive(&new, &mut account),
        Err(CoreError::AuthorRemovedUnsealed)
    );
}

#[test]
#[ignore = "finding F1: the code's copy is signed by a device that the company recovery removed, so recovery with the code stops with KeyNotInRoster"]
fn the_printed_code_still_works_after_a_company_recovery() {
    let (mut l, anna) = joined();
    drop(anna);
    l.company_recovers(LOSS);
    let (mut anna, _) = l.recover_with_code(LOSS + 10).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

#[test]
#[ignore = "finding F1: the new device's copies replace the old ones and don't reach back before the loss, so reading the old message stops with NotInRoster. If the repair is to keep the old copies, this test must keep them too"]
fn the_printed_code_still_works_after_the_new_device_uploaded_its_copies() {
    let (mut l, anna) = joined();
    drop(anna);
    let mut new = l.company_recovers(LOSS);
    let copy = l.code_copy();
    let mut account = l.join(&mut new, &copy, LOSS);
    l.upload_code_copies(&new, &mut account);
    let (mut anna, _) = l.recover_with_code(LOSS + 10).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

// b) Loss after the company copy exists.

/// Runs the company recovery to the end. Returns the new device with every old account key.
fn recovered_with_company_copy() -> (Lost, NewDevice, Account) {
    let (mut l, mut anna) = joined();
    let epoch = anna
        .checkpoint_history(&mut l.s, sample(JOINED + 10))
        .unwrap();
    let group = anna.account.id();
    let old_keys: Vec<HistoryKey> = (0..=epoch)
        .map(|e| {
            let key = anna.account.history().get(group, e).unwrap();
            HistoryKey::from_bytes(group, e, key.as_bytes().try_into().unwrap())
        })
        .collect();
    drop(anna);

    let mut new = l.company_recovers(LOSS);
    let copy = l.company_copy().unwrap();
    assert_eq!(copy.account_epoch, epoch);
    let mut account = l.join(&mut new, &copy, LOSS);

    let crypto = l.company.p.crypto();
    let request = EscrowRequest::for_recovery(l.account, &copy, &new.recovery, crypto).unwrap();
    let done = LOSS + RECOVERY_DELAY_SECS;
    l.s.set_server_time(ServerTime(done - 1));
    assert_eq!(
        l.s.tenant_escrow_release(l.account, request.roster_hash),
        None
    );
    l.s.set_server_time(ServerTime(done));
    let released = l.s.tenant_escrow_release(l.account, request.roster_hash);
    let (share_epoch, share) = released.unwrap();
    assert_eq!(share_epoch, epoch);
    let seal = seal_at(&mut l.s, &tenant_history_seal_blob_key(l.account)).unwrap();
    let (key, _) = open_tenant_history_seal(
        &l.company.seal,
        &share.try_into().unwrap(),
        &seal,
        &copy,
        &request,
        &mut new.admin,
        sample(done),
        None,
        crypto,
        &mut VecSink::default(),
    )
    .unwrap();
    // The admin holds Anna's real key. Walking back from it gives the earlier ones.
    assert_eq!(key.as_bytes(), old_keys.last().unwrap().as_bytes());
    account.history_mut().extend(old_keys);
    (l, new, account)
}

#[test]
fn with_a_company_copy_the_account_comes_back_and_the_admin_gets_the_old_key() {
    let (mut l, new, mut account) = recovered_with_company_copy();
    assert_eq!(
        l.open_old_archive(&new, &mut account),
        Err(CoreError::AuthorRemovedUnsealed)
    );
}

#[test]
#[ignore = "finding F2: only the printed code gives the ReleasedIndex that vouches for the lost devices, so the new device refuses the old archive with AuthorRemovedUnsealed. A repair must also change recovered_with_company_copy, which drops the proof that the admin's call returns"]
fn with_a_company_copy_the_old_messages_come_back() {
    let (mut l, new, mut account) = recovered_with_company_copy();
    l.open_old_archive(&new, &mut account).unwrap();
}

// c) Messages written after the newest copy.

/// Anna writes two more messages after the newest copy and then loses her devices.
fn lost_after_the_newest_copy() -> (Lost, [ItemId; 2]) {
    let (mut l, mut anna) = joined();
    anna.checkpoint_history(&mut l.s, sample(JOINED + 10))
        .unwrap();
    let same_epoch = anna.post_item(&mut l.s, l.space, b"same space epoch");
    anna.update_space(&mut l.s, l.space).unwrap();
    let next_epoch = anna.post_item(&mut l.s, l.space, b"next space epoch");
    (l, [same_epoch, next_epoch])
}

#[test]
fn messages_after_the_newest_copy_stay_closed() {
    let (mut l, late) = lost_after_the_newest_copy();
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
    let mut read = |item| anna.read_item(&mut l.s, l.space, item);
    assert_eq!(read(late[0]), Err(CoreError::AuthorNotCovered));
    assert_eq!(read(late[1]), Err(CoreError::NotInRoster));
}

#[test]
#[ignore = "finding F3: after the last sync the app gets no event or omission, although messages after the newest copy are lost. This accepts any event: ask for the right one once it exists"]
fn the_app_hears_that_messages_after_the_newest_copy_are_missing() {
    let (mut l, _) = lost_after_the_newest_copy();
    let (anna, events) = l.recover_with_code(LOSS).unwrap();
    assert!(!events.is_empty() || !anna.backfill_omissions.is_empty());
}
