//! A person joins a company and then loses every device, before or after a device has sealed
//! the old messages to the company as well (spec/03 "Tenant seal upload").
use gotthard_core::{
    account::Account,
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{wrap, ArchiveEntry, HistoryKey},
    recovery::{
        complete_recovery, observe_recovery, observe_tenant_recovery, open_immediate_seal,
        open_immediate_seal_with_keypair, open_tenant_history_seal, start_recovery,
        start_tenant_recovery, EscrowRequest, ImmediateOpened, RecoverySeal,
    },
    roster::{
        PendingVeto, PendingVetoMessage, ReleaseDecision, RosterChange, RosterView, ServerTime,
        SignedRoster, SignedTenantPolicy, SignerKind, TenantAccountAccess, TenantEnrolmentAnchor,
        TenantHistoryRelease, TenantRecoveryPolicy, RECOVERY_DELAY_SECS,
    },
    space::SpaceRule,
    AccountId, CoreError, ItemId, RecoveryCode, SecurityEvent, SpaceId, TenantId, VecSink,
};
use gotthard_testkit::{
    archive_blob_key, recovery_history_seal_blob_key, recovery_seal_blob_key, sample,
    tenant_history_seal_blob_key, tenant_seal_blob_key, wrap_blob_key, DeliveryServer,
    HonestServer, PublishRefusal, TestClient,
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
    anna.account
        .install_stored(&roster, sample(JOIN), anna.p.crypto(), &mut sink)
        .unwrap();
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
        let chain = chain(&mut self.s, self.account);
        self.company_recovers_on(&chain, at)
    }

    /// The same when the server also holds a change that isn't in effect. The admin builds on
    /// `chain`, the versions that are.
    fn company_recovers_on(&mut self, chain: &[SignedRoster], at: u64) -> NewDevice {
        let p = Provider::new().unwrap();
        let device = Device::generate(&p, self.account).unwrap();
        let signer = self.company.signer.signer();
        let recovery =
            start_tenant_recovery(&self.company.p, signer, chain, &device, sample(at)).unwrap();
        self.s.set_server_time(ServerTime(at));
        self.s
            .publish_roster(self.account, bytes(&recovery))
            .unwrap();
        self.take_recovery(p, device, chain, recovery, at)
    }

    /// The new device and the admin take the recovery that the server has accepted.
    fn take_recovery(
        &self,
        p: Provider,
        device: Device,
        chain: &[SignedRoster],
        recovery: SignedRoster,
        at: u64,
    ) -> NewDevice {
        let mut sink = VecSink::default();
        let mut observe = || {
            observe_tenant_recovery(chain, recovery.clone(), sample(at), p.crypto(), &mut sink)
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
        self.try_join(new, copy, at).unwrap()
    }

    /// As in an app, the new device first reads the list log that the server serves.
    fn try_join(
        &mut self,
        new: &mut NewDevice,
        copy: &ImmediateOpened,
        at: u64,
    ) -> Result<Account, CoreError> {
        let log = chain(&mut self.s, self.account);
        let (group, epoch) = (copy.account_group, copy.account_epoch);
        let (account, commits) = complete_recovery(
            &new.p,
            &new.device,
            &mut new.view,
            &log,
            &copy.group_info,
            group,
            epoch,
            sample(at),
        )?;
        for commit in commits {
            self.s.post(account.id().0, commit);
        }
        Ok(account)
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
    recovered_after(|_, _, _| ())
}

/// The same after `before`, which stores something on the server shortly before the recovery. It
/// gets Anna's phone and the versions in effect.
fn recovered_after(
    before: impl FnOnce(&mut Lost, &TestClient, &[SignedRoster]),
) -> (Lost, NewDevice, Account) {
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
    let in_effect = chain(&mut l.s, l.account);
    l.s.set_server_time(ServerTime(LOSS - 10));
    before(&mut l, &anna, &in_effect);
    drop(anna);

    let mut new = l.company_recovers_on(&in_effect, LOSS);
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
    let decision = l.s.tenant_escrow_decision(l.account, request.roster_hash);
    assert_eq!(decision, ReleaseDecision::Release);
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

// d) Another change was there first.

/// A change by the phone that has to wait: it replaces the recovery key.
fn waiting_change(l: &Lost, phone: &TestClient, in_effect: &[SignedRoster]) -> SignedRoster {
    let crypto = l.company.p.crypto();
    let parent = in_effect.last().unwrap();
    let (code, _) = generate_recovery_key(&l.company.p).unwrap();
    let mut next = parent.roster.clone();
    next.version += 1;
    next.prev = parent.hash(crypto).unwrap();
    next.recovery_seal_key = code.seal_keypair(l.account, crypto).unwrap().public;
    next.removals.clear();
    next.sign(phone.device.signer(), SignerKind::Device)
        .unwrap()
}

fn stop(l: &mut Lost, by: &Device, change: &SignedRoster) -> PendingVetoMessage {
    let hash = change.hash(l.company.p.crypto()).unwrap();
    let message = PendingVetoMessage {
        proposal: change.clone(),
        veto: PendingVeto::sign(hash, by).unwrap(),
    };
    l.s.post_veto(&message).unwrap();
    message
}

fn publish(l: &mut Lost, list: &SignedRoster) {
    l.s.publish_roster(l.account, bytes(list)).unwrap();
}

/// Anna's own recovery with the printed code, begun on another new device.
fn own_recovery(l: &Lost, in_effect: &[SignedRoster]) -> (Device, SignedRoster) {
    let p = &l.company.p;
    let device = Device::generate(p, l.account).unwrap();
    let at = sample(LOSS - 10);
    let (list, _) = start_recovery(p, &l.code, in_effect, &device, at).unwrap();
    (device, list)
}

/// After the recovery, everybody reads the same list: the server's log, and a device that was
/// there all along and saw each object in order. A server that still shows the rival doesn't
/// make it count: the reader stops.
fn same_answer_everywhere(
    l: &mut Lost,
    new: &NewDevice,
    (seen, rival): &mut (RosterView, SignedRoster),
) {
    let crypto = l.company.p.crypto();
    let at = sample(LOSS);
    let change = seen.apply(new.recovery.clone(), at, crypto).unwrap();
    assert_eq!(change, RosterChange::Applied);
    assert_eq!(seen.effective(at), &new.recovery.roster);
    let log = chain(&mut l.s, l.account);
    let read = RosterView::settled_chain(&log, l.account, crypto).unwrap();
    assert_eq!(read.last(), Some(&new.recovery));
    assert_eq!(read, seen.history().cloned().collect::<Vec<_>>());
    for at in [log.len() - 1, log.len()] {
        let mut dishonest = log.clone();
        dishonest.insert(at, rival.clone());
        let read = RosterView::settled_chain(&dishonest, l.account, crypto);
        assert_eq!(read, Err(CoreError::RosterFork));
    }
}

#[test]
fn a_stopped_change_does_not_block_the_company() {
    let mut seen = None;
    let (mut l, new, _) = recovered_after(|l, phone, in_effect| {
        let crypto = l.company.p.crypto();
        let change = waiting_change(l, phone, in_effect);
        let mut view = RosterView::from_history(in_effect, sample(LOSS - 20), crypto).unwrap();
        let at = sample(LOSS - 10);
        view.apply(change.clone(), at, crypto).unwrap();
        publish(l, &change);
        // Any device of the current list may stop it. Here the phone itself does.
        let veto = stop(l, &phone.device, &change);
        let crypto = l.company.p.crypto();
        view.apply_pending_veto(&veto, at, crypto, &mut VecSink::default())
            .unwrap();
        seen = Some((view, change));
    });
    same_answer_everywhere(&mut l, &new, &mut seen.unwrap());
}

#[test]
fn the_persons_own_waiting_recovery_does_not_block_the_company() {
    let mut seen = None;
    let (mut l, new, _) = recovered_after(|l, _, in_effect| {
        let (_, own) = own_recovery(l, in_effect);
        publish(l, &own);
        let crypto = l.company.p.crypto();
        let mut view = RosterView::from_history(in_effect, sample(LOSS - 20), crypto).unwrap();
        view.apply(own.clone(), sample(LOSS - 10), crypto).unwrap();
        seen = Some((view, own));
    });
    same_answer_everywhere(&mut l, &new, &mut seen.unwrap());
}

/// The device of Anna's own recovery learns from the log that the company was faster.
#[test]
fn the_overtaken_recovery_ends_on_its_own_device() {
    let (mut l, anna) = joined();
    drop(anna);
    let in_effect = chain(&mut l.s, l.account);
    l.s.set_server_time(ServerTime(LOSS - 10));
    let (device, own) = own_recovery(&l, &in_effect);
    publish(&mut l, &own);
    let p = Provider::new().unwrap();
    let at = sample(LOSS - 10);
    let mut sink = VecSink::default();
    let mut view = observe_recovery(&in_effect, own, at, p.crypto(), &mut sink).unwrap();
    l.company_recovers_on(&in_effect, LOSS);
    let log = chain(&mut l.s, l.account);
    let group = SpaceId([0; 32]);
    let got = complete_recovery(&p, &device, &mut view, &log, &[], group, 0, sample(LOSS));
    assert_eq!(got.err(), Some(CoreError::RecoveryCancelled));
}

/// A device's change that still waits stands, on every device and on the server (spec/02, S2).
/// The admin is told, and nothing is stored. Once somebody stops the change, the same signed
/// recovery goes through. Otherwise the company recovers the account on top of the change.
#[test]
fn a_change_that_still_waits_holds_the_company_up_until_it_is_stopped() {
    for stopped in [true, false] {
        let (mut l, mut phone) = joined();
        phone
            .checkpoint_history(&mut l.s, sample(JOINED + 10))
            .unwrap();
        let copy = l.company_copy().unwrap();
        let in_effect = chain(&mut l.s, l.account);
        let change = waiting_change(&l, &phone, &in_effect);
        l.s.set_server_time(ServerTime(LOSS - 10));
        publish(&mut l, &change);

        let p = Provider::new().unwrap();
        let device = Device::generate(&p, l.account).unwrap();
        let signer = l.company.signer.signer();
        let recovery =
            start_tenant_recovery(&p, signer, &in_effect, &device, sample(LOSS)).unwrap();
        l.s.set_server_time(ServerTime(LOSS));
        let refused = l.s.publish_roster(l.account, bytes(&recovery));
        assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
        let log = chain(&mut l.s, l.account);
        assert_eq!(log.last(), Some(&change));
        // Every device that saw the change answers the same.
        let mut seen = RosterView::from_history(&in_effect, sample(LOSS - 20), p.crypto()).unwrap();
        seen.apply(change.clone(), sample(LOSS - 10), p.crypto())
            .unwrap();
        let refused = seen.apply(recovery.clone(), sample(LOSS), p.crypto());
        assert_eq!(refused, Err(CoreError::RosterFork));

        if stopped {
            stop(&mut l, &phone.device, &change);
            publish(&mut l, &recovery);
            let mut new = l.take_recovery(p, device, &in_effect, recovery, LOSS);
            l.try_join(&mut new, &copy, LOSS).unwrap();
            continue;
        }
        let later = LOSS + RECOVERY_DELAY_SECS;
        l.s.set_server_time(ServerTime(later));
        let log = chain(&mut l.s, l.account);
        let read = RosterView::settled_chain(&log, l.account, p.crypto()).unwrap();
        assert_eq!(read.last(), Some(&change));
        let mut new = l.company_recovers_on(&read, later);
        l.try_join(&mut new, &copy, later).unwrap();
    }
}

/// A rival that took effect first isn't hidden: the server refuses the recovery instead.
#[test]
fn a_change_in_effect_is_never_hidden() {
    let (mut l, phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    let change = waiting_change(&l, &phone, &in_effect);
    l.s.set_server_time(ServerTime(LOSS - 10));
    publish(&mut l, &change);
    let later = LOSS - 10 + RECOVERY_DELAY_SECS;
    l.s.set_server_time(ServerTime(later));
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, l.account).unwrap();
    let signer = l.company.signer.signer();
    let recovery = start_tenant_recovery(&p, signer, &in_effect, &device, sample(later)).unwrap();
    let refused = l.s.publish_roster(l.account, bytes(&recovery));
    assert_eq!(refused, Err(PublishRefusal::AlreadyTookEffect));
    assert_eq!(chain(&mut l.s, l.account).last(), Some(&change));
}

/// The admin signs a recovery on `chain` and sends it. Says what the server answers.
fn try_company(l: &mut Lost, chain: &[SignedRoster], at: u64) -> (SignedRoster, Answer) {
    let device = Device::generate(&l.company.p, l.account).unwrap();
    let signer = l.company.signer.signer();
    let recovery = start_tenant_recovery(&l.company.p, signer, chain, &device, sample(at)).unwrap();
    l.s.set_server_time(ServerTime(at));
    let answer = l.s.publish_roster(l.account, bytes(&recovery));
    (recovery, answer)
}

type Answer = Result<(), PublishRefusal>;

/// A Stop that names `device` but that somebody else signed.
fn forged_stop(l: &Lost, device: &Device, change: &SignedRoster) -> PendingVetoMessage {
    let stranger = Device::generate(&l.company.p, l.account).unwrap();
    let hash = change.hash(l.company.p.crypto()).unwrap();
    let mut veto = PendingVeto::sign(hash, &stranger).unwrap();
    veto.signer_device = device.id;
    PendingVetoMessage {
        proposal: change.clone(),
        veto,
    }
}

fn decision(l: &Lost, recovery: &SignedRoster) -> ReleaseDecision {
    let hash = recovery.hash(l.company.p.crypto()).unwrap();
    l.s.tenant_escrow_decision(l.account, hash)
}

/// Anna's code recovery waits, and then her phone makes a change without knowing that. On the
/// phone the change waits, so the phone refuses the company. The server does the same and keeps
/// showing both lists. Once a device stops the change, the company gets through everywhere.
#[test]
fn a_change_behind_a_waiting_code_recovery_holds_the_company_up_too() {
    let (mut l, phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    l.s.set_server_time(ServerTime(LOSS - 10));
    let (_, own) = own_recovery(&l, &in_effect);
    publish(&mut l, &own);
    let change = waiting_change(&l, &phone, &in_effect);
    publish(&mut l, &change);
    let p = Provider::new().unwrap();
    let mut seen = RosterView::from_history(&in_effect, sample(LOSS - 20), p.crypto()).unwrap();
    seen.apply(change.clone(), sample(LOSS - 5), p.crypto())
        .unwrap();

    let (recovery, refused) = try_company(&mut l, &in_effect, LOSS);
    let on_the_phone = seen.apply(recovery.clone(), sample(LOSS), p.crypto());
    assert_eq!(on_the_phone, Err(CoreError::RosterFork));
    assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
    // A forged Stop changes nothing, also after a restart.
    let forged = forged_stop(&l, &phone.device, &change);
    l.s.post_veto(&forged).unwrap();
    l.s.restart();
    let refused = l.s.publish_roster(l.account, bytes(&recovery));
    assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
    let log = chain(&mut l.s, l.account);
    assert!(log.contains(&own) && log.contains(&change) && !log.contains(&recovery));

    let veto = stop(&mut l, &phone.device, &change);
    seen.apply_pending_veto(&veto, sample(LOSS), p.crypto(), &mut VecSink::default())
        .unwrap();
    publish(&mut l, &recovery);
    seen.apply(recovery.clone(), sample(LOSS), p.crypto())
        .unwrap();
    let log = chain(&mut l.s, l.account);
    let read = RosterView::settled_chain(&log, l.account, p.crypto()).unwrap();
    assert_eq!(read, seen.history().cloned().collect::<Vec<_>>());
    assert_eq!(read.last(), Some(&recovery));
    l.s.set_server_time(ServerTime(LOSS + RECOVERY_DELAY_SECS));
    assert_eq!(decision(&l, &recovery), ReleaseDecision::Release);
}

/// The admin builds on a change that still waits, and sends that early. A second change follows
/// under the same parent. When the first change takes effect, so does the recovery, and it
/// overtakes the second change. What counts is whether a device had stopped it by then.
#[test]
fn only_a_stop_in_time_opens_the_old_messages() {
    for in_time in [true, false] {
        let (mut l, phone) = joined();
        let mut base = chain(&mut l.s, l.account);
        let first = waiting_change(&l, &phone, &base);
        l.s.set_server_time(ServerTime(LOSS));
        publish(&mut l, &first);
        base.push(first);
        let (recovery, stored) = try_company(&mut l, &base, LOSS + 1);
        assert_eq!(stored, Ok(()));
        let second = waiting_change(&l, &phone, &base);
        publish(&mut l, &second);
        let forged = forged_stop(&l, &phone.device, &second);
        l.s.post_veto(&forged).unwrap();
        let real = PendingVetoMessage {
            veto: PendingVeto::sign(forged.veto.proposal_hash, &phone.device).unwrap(),
            ..forged
        };
        if in_time {
            l.s.post_veto(&real).unwrap();
        }
        let effect = LOSS + RECOVERY_DELAY_SECS;
        l.s.set_server_time(ServerTime(effect));
        assert_eq!(chain(&mut l.s, l.account).last(), Some(&recovery));
        let late = Err(PublishRefusal::AlreadyTookEffect);
        let expected = if in_time {
            ReleaseDecision::Release
        } else {
            ReleaseDecision::Cancelled
        };
        for (at, due) in [(effect, false), (effect + RECOVERY_DELAY_SECS + 10, true)] {
            l.s.set_server_time(ServerTime(at));
            // The same Stop again is a retry if it came in time. Otherwise it stays late.
            let answer = l.s.post_veto(&real);
            assert_eq!(answer, if in_time { Ok(()) } else { late });
            for _ in 0..2 {
                let got = decision(&l, &recovery);
                if due || !in_time {
                    assert_eq!(got, expected);
                } else {
                    assert!(matches!(got, ReleaseDecision::NotYet { .. }));
                }
                l.s.restart();
            }
        }
    }
}

/// The same when the admin sends the recovery early but the second change was there first: it
/// holds the recovery up until a device stops it.
#[test]
fn a_recovery_sent_early_is_held_up_by_a_change_under_the_same_parent() {
    let (mut l, phone) = joined();
    let mut base = chain(&mut l.s, l.account);
    let first = waiting_change(&l, &phone, &base);
    l.s.set_server_time(ServerTime(LOSS));
    publish(&mut l, &first);
    base.push(first);
    let second = waiting_change(&l, &phone, &base);
    publish(&mut l, &second);
    let (recovery, refused) = try_company(&mut l, &base, LOSS + 1);
    assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
    stop(&mut l, &phone.device, &second);
    publish(&mut l, &recovery);
    l.s.set_server_time(ServerTime(LOSS + RECOVERY_DELAY_SECS));
    assert_eq!(chain(&mut l.s, l.account).last(), Some(&recovery));
}

/// A device stopped a recovery with the printed code. Devices then refuse every recovery on this
/// version, the company's too, so the server says that instead of "yes". It stays so after the
/// Stop of a change that had held the company up before. A recovery on the next version works.
#[test]
fn after_a_stopped_code_recovery_the_company_needs_a_new_version() {
    let (mut l, mut phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    let change = waiting_change(&l, &phone, &in_effect);
    l.s.set_server_time(ServerTime(LOSS - 10));
    publish(&mut l, &change);
    let (recovery, refused) = try_company(&mut l, &in_effect, LOSS);
    assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
    stop(&mut l, &phone.device, &change);
    let (_, code) = own_recovery(&l, &in_effect);
    publish(&mut l, &code);
    stop(&mut l, &phone.device, &code);

    let before = chain(&mut l.s, l.account);
    for _ in 0..2 {
        let refused = l.s.publish_roster(l.account, bytes(&recovery));
        assert_eq!(refused, Err(PublishRefusal::RecoveryStopped));
        l.s.restart();
    }
    assert_eq!(chain(&mut l.s, l.account), before);

    // A new device makes the next version at once. The server takes the admin's recovery on
    // that version, but a new phone can't read the log afterwards: the stopped code recovery
    // stays a rival of the device's change. Known gap, needed before companies use this
    // (PR: permanent company blocks, case d).
    drop(phone.add_own_device(&mut l.s, sample(LOSS + 1)));
    let next = phone
        .account
        .roster()
        .history()
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(next.len(), in_effect.len() + 1);
    let (recovery, accepted) = try_company(&mut l, &next, LOSS + 2);
    assert_eq!(accepted, Ok(()));
    let log = chain(&mut l.s, l.account);
    assert_eq!(log.last(), Some(&recovery));
    let on_a_new_phone = RosterView::settled_chain(&log, l.account, l.company.p.crypto());
    assert_eq!(on_a_new_phone.err(), Some(CoreError::RosterFork));
}

/// Two changes wait, and only one is stopped: the company still waits for the other. Once
/// both are stopped the recovery gets in, and both count as stopped in time. Probe by a7381.
#[test]
fn every_waiting_change_has_to_be_stopped_and_each_stop_counts() {
    for first in [0, 1] {
        let (mut l, phone) = joined();
        let in_effect = chain(&mut l.s, l.account);
        l.s.set_server_time(ServerTime(LOSS - 10));
        let changes = [
            waiting_change(&l, &phone, &in_effect),
            waiting_change(&l, &phone, &in_effect),
        ];
        for change in &changes {
            publish(&mut l, change);
        }
        let (recovery, _) = try_company(&mut l, &in_effect, LOSS);
        stop(&mut l, &phone.device, &changes[first]);
        let refused = l.s.publish_roster(l.account, bytes(&recovery));
        assert_eq!(refused, Err(PublishRefusal::ChangeWaiting));
        stop(&mut l, &phone.device, &changes[1 - first]);
        assert_eq!(l.s.publish_roster(l.account, bytes(&recovery)), Ok(()));
        let log = chain(&mut l.s, l.account);
        let read = RosterView::settled_chain(&log, l.account, l.company.p.crypto());
        assert_eq!(read.map(|c| c.len()), Ok(in_effect.len() + 1));
        l.s.set_server_time(ServerTime(LOSS + RECOVERY_DELAY_SECS + 10));
        assert_eq!(decision(&l, &recovery), ReleaseDecision::Release);
    }
}

/// A change still waits and a stopped code recovery names the same version: the server
/// answers `RecoveryStopped`, which wins, as the PR promises.
#[test]
fn a_stopped_code_recovery_wins_over_a_waiting_change() {
    let (mut l, phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    l.s.set_server_time(ServerTime(LOSS - 10));
    let change = waiting_change(&l, &phone, &in_effect);
    publish(&mut l, &change);
    let (_, code) = own_recovery(&l, &in_effect);
    publish(&mut l, &code);
    stop(&mut l, &phone.device, &code);
    let before = chain(&mut l.s, l.account);
    for _ in 0..2 {
        let (_, refused) = try_company(&mut l, &in_effect, LOSS);
        assert_eq!(refused, Err(PublishRefusal::RecoveryStopped));
        l.s.restart();
    }
    assert_eq!(chain(&mut l.s, l.account), before);
}

/// The server refuses only a recovery that would apply at once. The person's own code recovery is
/// stored as before.
#[test]
fn a_waiting_change_does_not_make_the_server_refuse_a_code_recovery() {
    let (mut l, phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    let change = waiting_change(&l, &phone, &in_effect);
    l.s.set_server_time(ServerTime(LOSS - 10));
    publish(&mut l, &change);
    let (_, own) = own_recovery(&l, &in_effect);
    publish(&mut l, &own);
    assert_eq!(chain(&mut l.s, l.account).last(), Some(&own));
}

/// A thief who has the printed code starts a recovery, and Anna answers with a change that has to
/// wait. Devices refuse that change, and the recovery takes effect after 72 hours. But her answer
/// is a warning, so the server must keep delivering it and the thief's new device stops.
#[test]
fn the_owners_answer_to_a_thief_with_the_code_stays_visible() {
    let (mut l, phone) = joined();
    let in_effect = chain(&mut l.s, l.account);
    l.s.set_server_time(ServerTime(LOSS - 10));
    let (device, theft) = own_recovery(&l, &in_effect);
    publish(&mut l, &theft);
    let answer = waiting_change(&l, &phone, &in_effect);
    publish(&mut l, &answer);
    for at in [LOSS, LOSS + RECOVERY_DELAY_SECS] {
        l.s.set_server_time(ServerTime(at));
        let log = chain(&mut l.s, l.account);
        assert!(log.contains(&answer) && log.contains(&theft));
        let p = Provider::new().unwrap();
        let started = sample(LOSS - 10);
        let mut sink = VecSink::default();
        let mut view =
            observe_recovery(&in_effect, theft.clone(), started, p.crypto(), &mut sink).unwrap();
        let group = SpaceId([0; 32]);
        let got = complete_recovery(&p, &device, &mut view, &log, &[], group, 0, sample(at));
        let stops = [CoreError::RecoveryCancelled, CoreError::RosterFork];
        assert!(stops.contains(&got.err().unwrap()));
    }
}

/// No company is needed for this one. Some change lost its place to a change by a device. Later
/// Anna loses everything and uses her printed code.
#[test]
#[ignore = "finding F4: the server still delivers the change that lost, so every later recovery with the printed code stops with RosterFork"]
fn a_change_that_lost_its_place_does_not_block_the_printed_code() {
    for code_signed in [true, false] {
        for stopped in [true, false] {
            let (mut l, mut anna) = joined();
            let in_effect = chain(&mut l.s, l.account);
            let lost = if code_signed {
                own_recovery(&l, &in_effect).1
            } else {
                waiting_change(&l, &anna, &in_effect)
            };
            publish(&mut l, &lost);
            if stopped {
                stop(&mut l, &anna.device, &lost);
            }
            drop(anna.add_own_device(&mut l.s, sample(JOINED + 5)));
            drop(anna);
            let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
            assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
        }
    }
}
