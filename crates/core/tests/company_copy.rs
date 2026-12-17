//! A person joins a company and then loses every device, before or after a device has sealed
//! the old messages to the company as well (spec/03 "Tenant seal upload").
use gotthard_core::{
    account::{Account, BackfillOmission, ReleasedIndex},
    authorship::{AuthorDirectory, AuthorStatus, RemovalSealRef, VerifiedAuthor},
    decode_exact,
    device::Device,
    frontier::{self, AccumulatorProof, RemovalManifest},
    generate_recovery_key,
    history::{wrap, ArchiveEntry, HistoryKey},
    recovery::{
        complete_recovery, observe_recovery, observe_tenant_recovery, open_history_seal,
        open_history_seal_with_keypair, open_immediate_seal, open_immediate_seal_with_keypair,
        open_tenant_history_seal, start_recovery, start_tenant_recovery, EscrowRequest,
        ImmediateOpened, RecoverySeal,
    },
    roster::{
        PendingVeto, PendingVetoMessage, RecoverySignerKind, ReleaseDecision, RosterChange,
        RosterView, ServerTime, SignedRoster, SignedTenantPolicy, SignerKind, TenantAccountAccess,
        TenantEnrolmentAnchor, TenantHistoryRelease, TenantRecoveryPolicy, RECOVERY_DELAY_SECS,
    },
    space::SpaceRule,
    AccountId, AdmissionReason, CoreError, DeviceId, ItemId, RecoveryCode, SecurityEvent,
    SecurityEventSink, SpaceId, TenantId, TimeSample, VecSink,
};
use gotthard_testkit::{
    archive_blob_key, recovery_history_seal_blob_key, recovery_seal_blob_key, sample,
    tenant_history_seal_blob_key, tenant_seal_blob_key, wrap_blob_key, DeliveryServer,
    HonestServer, OldHistory, PublishRefusal, TestClient,
};
use openmls::prelude::{GroupId, HpkeKeyPair, MlsGroup, OpenMlsCrypto};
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

/// Anna writes a message, saves a copy for her printed code and joins a company. Joining has
/// taken effect, but no device of hers has been online since.
fn joined_but_offline() -> (Lost, TestClient) {
    let mut s = HonestServer::default();
    let (anna, code) = TestClient::first_device(&mut s, sample(10));
    join_company(s, anna, code)
}

/// As above, and Anna's device has been online since.
fn joined() -> (Lost, TestClient) {
    let (mut l, mut anna) = joined_but_offline();
    anna.sync(&mut l.s, sample(JOINED)).unwrap();
    (l, anna)
}

fn join_company(
    mut s: HonestServer,
    mut anna: TestClient,
    code: RecoveryCode,
) -> (Lost, TestClient) {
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
    let (mut l, anna) = joined_but_offline();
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
    let (mut l, anna) = joined_but_offline();
    drop(anna);
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
    // The recovered device has made the company copy as well.
    assert!(l.company_copy().is_some());
}

#[test]
fn after_a_company_recovery_the_printed_code_opens_the_account_but_no_old_messages() {
    let (mut l, anna) = joined_but_offline();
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
    let (mut l, anna) = joined_but_offline();
    drop(anna);
    l.company_recovers(LOSS);
    let (mut anna, _) = l.recover_with_code(LOSS + 10).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

#[test]
#[ignore = "finding F1: the new device's copies replace the old ones and don't reach back before the loss, so reading the old message stops with NotInRoster. If the repair is to keep the old copies, this test must keep them too"]
fn the_printed_code_still_works_after_the_new_device_uploaded_its_copies() {
    let (mut l, anna) = joined_but_offline();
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
    let (l, anna) = joined();
    let (l, new, account, events) = company_recovers_to_the_end(l, anna, before);
    assert!(!events.iter().any(mismatch));
    (l, new, account)
}

fn mismatch(event: &SecurityEvent) -> bool {
    matches!(event, SecurityEvent::DeviceListMismatch { .. })
}

/// Also returns what the admin hears when the old key opens.
fn company_recovers_to_the_end(
    mut l: Lost,
    anna: TestClient,
    before: impl FnOnce(&mut Lost, &TestClient, &[SignedRoster]),
) -> (Lost, NewDevice, Account, Vec<SecurityEvent>) {
    let epoch = anna.account.epoch();
    let group = anna.account.id();
    let old_keys: Vec<HistoryKey> = (0..=epoch)
        .filter_map(|e| {
            // A commit that a test posts by hand comes without a wrap, so its key is missing.
            let key = anna.account.history().get(group, e)?;
            let key = key.as_bytes().try_into().unwrap();
            Some(HistoryKey::from_bytes(group, e, key))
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
    let mut heard = VecSink::default();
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
        &mut heard,
    )
    .unwrap();
    // The admin holds Anna's real key. Walking back from it gives the earlier ones.
    assert_eq!(key.as_bytes(), old_keys.last().unwrap().as_bytes());
    account.history_mut().extend(old_keys);
    (l, new, account, heard.0)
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

/// `by` commits the MLS Remove that matches the removal of `gone`.
fn post_removal(s: &mut HonestServer, by: &TestClient, gone: &Device) {
    let id = by.account.id();
    let mut group = MlsGroup::load(by.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == gone.public_key())
        .unwrap()
        .index;
    let (remove, _, _) = group
        .remove_members(&by.p, by.device.signer(), &[leaf])
        .unwrap();
    s.post(id.0, bytes(&remove));
}

/// Two everyday orders after which the printed code must work at once. The laptop adds a tablet,
/// and the phone syncs. Or the laptop also takes the phone out again, and the tablet syncs.
/// If the syncing device uploaded copies too, they wouldn't fit the laptop's share.
#[test]
fn the_code_works_right_after_pairing_and_right_after_a_removal() {
    for removed in [false, true] {
        let mut s = HonestServer::default();
        let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
        let space = laptop.create_space(&mut s, SpaceRule::default());
        let old = laptop.post_item(&mut s, space, OLD);
        let mut phone = laptop.add_own_device(&mut s, sample(11));
        let mut watch = laptop.add_own_device(&mut s, sample(11));
        let mut tablet = laptop.add_own_device(&mut s, sample(12));
        phone.sync(&mut s, sample(13)).unwrap();
        let mut at = 14;
        if removed {
            at = 2 * RECOVERY_DELAY_SECS;
            s.set_server_time(ServerTime(at));
            let id = phone.device.id;
            laptop.revoke_device(&mut s, id, sample(at)).unwrap();
            watch.sync(&mut s, sample(at)).unwrap();
            // The test client can't do this itself yet, so the watch does it by hand.
            post_removal(&mut s, &watch, &phone.device);
            laptop.sync(&mut s, sample(at)).unwrap();
            laptop.checkpoint_history(&mut s, sample(at)).unwrap();
            tablet.sync(&mut s, sample(at + 1)).unwrap();
        }
        let account = laptop.device.account;
        drop((laptop, phone, watch, tablet));
        let (start, done) = (sample(at + 10), at + 10 + RECOVERY_DELAY_SECS);
        let (mut anna, _) =
            TestClient::recover(&mut s, &code, account, start, sample(done)).unwrap();
        let told = anna.sync(&mut s, sample(done + RECOVERY_DELAY_SECS));
        // After the removal the watch was not online again, so its own list is still missing.
        let missing = Err(CoreError::RemovalSealNotEscrowed);
        assert_eq!(told.map(drop), if removed { missing } else { Ok(()) });
        // The commit by hand has no history wrap. The laptop and the tablet made one each.
        assert_eq!(anna.read_item(&mut s, space, old).unwrap(), OLD);
    }
}

/// Anna removes her phone, and the laptop then makes a company copy. She loses everything, and
/// the server hides the list with the removal. The copy that the admin opens shows it.
#[test]
fn the_admin_hears_that_the_server_hid_a_removal() {
    for hidden in [false, true] {
        let mut s = HonestServer::default();
        let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
        let phone = laptop.add_own_device(&mut s, sample(11));
        let mut tablet = laptop.add_own_device(&mut s, sample(12));
        laptop.sync(&mut s, sample(13)).unwrap();
        let (mut l, mut laptop) = join_company(s, laptop, code);
        laptop.sync(&mut l.s, sample(JOINED)).unwrap();
        tablet.sync(&mut l.s, sample(JOINED)).unwrap();
        let shown = l.s.rosters(l.account);

        let at = JOINED + 500;
        l.s.set_server_time(ServerTime(at));
        laptop
            .revoke_device(&mut l.s, phone.device.id, sample(at))
            .unwrap();
        post_removal(&mut l.s, &tablet, &phone.device);
        laptop.sync(&mut l.s, sample(at)).unwrap();
        laptop.checkpoint_history(&mut l.s, sample(at)).unwrap();
        assert_eq!(l.s.rosters(l.account).len(), shown.len() + 1);
        if hidden {
            l.s.replace_rosters(l.account, shown);
        }
        drop((phone, tablet));
        let (.., events) = company_recovers_to_the_end(l, laptop, |_, _, _| ());
        assert_eq!(events.iter().any(mismatch), hidden);
    }
}

/// The company recovered Anna's account, and the new device made copies for her printed code.
/// The server then hides the company's recovery. The newest copy names a device that the shown
/// list lacks, so the printed code doesn't get as far as the old messages.
#[test]
fn hiding_a_company_recovery_stops_the_printed_code() {
    let (mut l, anna) = joined_but_offline();
    drop(anna);
    let shown = l.s.rosters(l.account);
    let mut new = l.company_recovers(LOSS);
    let copy = l.code_copy();
    let mut account = l.join(&mut new, &copy, LOSS);
    l.upload_code_copies(&new, &mut account);
    l.s.replace_rosters(l.account, shown);
    assert_eq!(
        l.recover_with_code(LOSS + 10).map(|_| ()).err(),
        Some(CoreError::AdmissionDenied(AdmissionReason::KeyNotInRoster))
    );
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
fn the_app_hears_that_messages_after_the_newest_copy_are_missing() {
    let (mut l, _) = lost_after_the_newest_copy();
    let (anna, _) = l.recover_with_code(LOSS).unwrap();
    // The archive entry of the next space epoch. Every later sync says so again.
    let missing = OldHistory::LookingForMore { unopened: 1 };
    assert_eq!(anna.old_history(), missing);
}

/// The limit of that count: a message in the copy's own space epoch has no archive entry, so
/// the app learns that it is closed only when it reads it.
#[test]
fn a_late_message_in_the_same_space_epoch_is_noticed_only_on_reading() {
    let (mut l, mut anna) = joined();
    let late = anna.post_item(&mut l.s, l.space, b"same space epoch");
    drop(anna);
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    let nothing_listed = OldHistory::LookingForMore { unopened: 0 };
    assert_eq!(anna.old_history(), nothing_listed);
    assert_eq!(
        anna.read_item(&mut l.s, l.space, late),
        Err(CoreError::AuthorNotCovered)
    );
}

// d) The company copy is made when joining takes effect.

#[test]
fn the_first_sync_after_joining_makes_the_company_copy_once() {
    let (mut l, mut anna) = joined_but_offline();
    assert!(l.company_copy().is_none());
    anna.sync(&mut l.s, sample(JOINED)).unwrap();
    let epoch = anna.account.epoch();
    assert_eq!(l.company_copy().unwrap().account_epoch, epoch);
    // Once is enough.
    anna.sync(&mut l.s, sample(JOINED + 1)).unwrap();
    assert_eq!(anna.account.epoch(), epoch);
    // The copy for the printed code still works too.
    drop(anna);
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

#[test]
fn both_copies_open_when_two_devices_were_online_after_joining() {
    let mut s = HonestServer::default();
    let (mut phone, code) = TestClient::first_device(&mut s, sample(10));
    let mut laptop = phone.add_own_device(&mut s, sample(11));
    laptop.sync(&mut s, sample(12)).unwrap();
    let (mut l, mut phone) = join_company(s, phone, code);
    laptop.sync(&mut l.s, sample(JOIN)).unwrap();
    for at in [JOINED, JOINED + 1] {
        phone.sync(&mut l.s, sample(at)).unwrap();
        laptop.sync(&mut l.s, sample(at)).unwrap();
    }
    assert_eq!(phone.account.epoch(), laptop.account.epoch());
    let epoch = phone.account.epoch();
    drop((phone, laptop));

    // Both tiers and the stored share of the company copy belong together.
    let copy = l.company_copy().unwrap();
    assert_eq!(copy.account_epoch, epoch);
    let (share_epoch, share) = l.s.latest_tenant_escrow_share(l.account).unwrap();
    assert_eq!(share_epoch, epoch);
    let seal = seal_at(&mut l.s, &tenant_history_seal_blob_key(l.account)).unwrap();
    open_history_seal_with_keypair(
        &l.company.seal,
        &share.try_into().unwrap(),
        &seal,
        &copy,
        l.account,
        l.company.p.crypto(),
    )
    .unwrap();

    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

/// Both parts of the printed code's copy open with the share that the server kept.
fn code_copy_opens(
    s: &mut HonestServer,
    code: &RecoveryCode,
    account: AccountId,
) -> Result<u64, CoreError> {
    let p = Provider::new().unwrap();
    let now = seal_at(s, &recovery_seal_blob_key(account)).unwrap();
    let later = seal_at(s, &recovery_history_seal_blob_key(account)).unwrap();
    let opened = open_immediate_seal(code, &now, account, p.crypto())?;
    let epoch = opened.account_epoch;
    let share = s.stored_escrow_share(account, epoch).unwrap();
    let share = share.try_into().unwrap();
    open_history_seal(code, &share, &later, &opened, account, p.crypto())?;
    Ok(epoch)
}

impl Lost {
    fn both_copies_open(&mut self) -> Result<(u64, u64), CoreError> {
        let code = code_copy_opens(&mut self.s, &self.code, self.account)?;
        let now = seal_at(&mut self.s, &tenant_seal_blob_key(self.account)).unwrap();
        let later = seal_at(&mut self.s, &tenant_history_seal_blob_key(self.account)).unwrap();
        let (kp, crypto) = (&self.company.seal, self.company.p.crypto());
        let opened = open_immediate_seal_with_keypair(kp, &now, self.account, crypto)?;
        let (epoch, share) = self.s.latest_tenant_escrow_share(self.account).unwrap();
        let share = share.try_into().unwrap();
        open_history_seal_with_keypair(kp, &share, &later, &opened, self.account, crypto)?;
        Ok((code, epoch))
    }
}

/// Phone and laptop, both in the company, both up to date, and both have made a company copy.
fn two_joined() -> (Lost, TestClient, TestClient) {
    let mut s = HonestServer::default();
    let (mut phone, code) = TestClient::first_device(&mut s, sample(10));
    let mut laptop = phone.add_own_device(&mut s, sample(11));
    laptop.sync(&mut s, sample(12)).unwrap();
    let (mut l, mut phone) = join_company(s, phone, code);
    laptop.sync(&mut l.s, sample(JOIN)).unwrap();
    phone.sync(&mut l.s, sample(JOINED)).unwrap();
    laptop.sync(&mut l.s, sample(JOINED)).unwrap();
    phone.sync(&mut l.s, sample(JOINED)).unwrap();
    assert_eq!(phone.account.epoch(), laptop.account.epoch());
    (l, phone, laptop)
}

/// Only the device that made a commit uploads copies for it. A laptop that catches up on two
/// commits passes through the first one, and must not replace the copy of the second.
#[test]
fn a_device_that_catches_up_leaves_both_copies_alone() {
    let (mut l, mut phone, mut laptop) = two_joined();
    for at in [1, 2] {
        phone
            .checkpoint_history(&mut l.s, sample(JOINED + at))
            .unwrap();
    }
    let epoch = phone.account.epoch();
    assert_eq!(l.both_copies_open(), Ok((epoch, epoch)));
    laptop.sync(&mut l.s, sample(JOINED + 3)).unwrap();
    assert_eq!(laptop.account.epoch(), epoch);
    assert_eq!(l.both_copies_open(), Ok((epoch, epoch)));
    drop((phone, laptop));
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

/// Every order of `steps` steps. In a step, one device syncs, or syncs and commits. The copy for
/// the printed code opens after each step.
fn every_order(devices: usize, steps: u32) {
    let choices = 2 * devices;
    for order in 0..choices.pow(steps) {
        let mut s = HonestServer::default();
        let (first, code) = TestClient::first_device(&mut s, sample(10));
        let account = first.device.account;
        let mut own = vec![first];
        for at in 11..10 + devices as u64 {
            let new = own[0].add_own_device(&mut s, sample(at));
            for other in &mut own[1..] {
                other.sync(&mut s, sample(at)).unwrap();
            }
            own.push(new);
        }
        let order: Vec<_> = (0..steps)
            .map(|i| order / choices.pow(i) % choices)
            .collect();
        for (at, step) in (20..).zip(&order) {
            let device = &mut own[step % devices];
            device.sync(&mut s, sample(at)).unwrap();
            if *step >= devices {
                device.checkpoint_history(&mut s, sample(at)).unwrap();
            }
            let opened = code_copy_opens(&mut s, &code, account);
            assert!(opened.is_ok(), "{order:?} at {at}: {opened:?}");
        }
    }
}

#[test]
fn the_copy_opens_after_every_order_of_syncs_and_commits() {
    every_order(2, 3);
}

#[test]
#[ignore = "full run, in the release step of scripts/ci-local.sh"]
fn the_copy_opens_after_every_order_of_syncs_and_commits_full() {
    every_order(3, 4);
}

/// Phone and laptop commit at the same moment. The server takes the phone's. The laptop uploads
/// nothing, because its copy would lead to a group that nobody else is in.
#[test]
fn of_two_commits_at_the_same_moment_only_the_accepted_one_gets_copies() {
    let (mut l, mut phone, mut laptop) = two_joined();
    let now = sample(JOINED + 1);
    phone.checkpoint_history(&mut l.s, now).unwrap();
    let epoch = phone.account.epoch();
    let refused = laptop.checkpoint_history(&mut l.s, now);
    assert_eq!(
        refused,
        Err(CoreError::Mls("another commit won this account epoch"))
    );
    assert_eq!(l.both_copies_open(), Ok((epoch, epoch)));
    assert_eq!(phone.sync(&mut l.s, sample(JOINED + 2)), Ok(vec![]));
    drop((phone, laptop));
    // The copy leads into the phone's group.
    let (s, done) = (&mut l.s, LOSS + RECOVERY_DELAY_SECS);
    let (mut anna, _) =
        TestClient::recover(s, &l.code, l.account, sample(LOSS), sample(done)).unwrap();
    assert_eq!(anna.sync(s, sample(done)), Ok(vec![]));
    assert!(anna.account.epoch() > epoch);
}

/// The server has accepted the laptop's commit, and then the laptop is lost with the copies for
/// it. The copies before that commit still open, with the code and for the company.
#[test]
fn a_device_lost_before_its_upload_leaves_the_older_copies_valid() {
    let (mut l, mut anna) = joined();
    let epoch = anna.account.epoch();
    anna.commit_epoch(&mut l.s, sample(JOINED + 1)).unwrap();
    assert_eq!(anna.account.epoch(), epoch + 1);
    drop(anna);
    assert_eq!(l.both_copies_open(), Ok((epoch, epoch)));
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

/// As above, but Anna still has her phone. After an hour it makes the missing copies itself.
#[test]
fn another_device_replaces_missing_copies_once() {
    let (mut l, mut phone, mut laptop) = two_joined();
    let epoch = phone.account.epoch();
    laptop.commit_epoch(&mut l.s, sample(JOINED + 1)).unwrap();
    drop(laptop);
    let first = JOINED + 2;
    phone.sync(&mut l.s, sample(first)).unwrap();
    phone.sync(&mut l.s, sample(first + 3599)).unwrap();
    assert_eq!(phone.account.epoch(), epoch + 1);
    assert_eq!(l.both_copies_open(), Ok((epoch, epoch)));
    for at in [3600, 3601, 2 * 3600, 3 * 3600] {
        phone.sync(&mut l.s, sample(first + at)).unwrap();
        assert_eq!(phone.account.epoch(), epoch + 2);
        assert_eq!(l.both_copies_open(), Ok((epoch + 2, epoch + 2)));
    }
}

/// The laptop is lost in the middle of its uploads, after any of them. A copy only counts as
/// stored once its label is, so the phone always sees what is missing and steps in after an hour.
#[test]
fn a_device_lost_between_its_uploads_is_replaced_after_an_hour() {
    // The code's copy, its share, the company's copy and its share: six writes in all.
    for arrived in 1..6 {
        let (mut l, mut phone, mut laptop) = two_joined();
        let epoch = phone.account.epoch();
        l.s.lose_device_after_copy_writes(Some(arrived));
        laptop
            .checkpoint_history(&mut l.s, sample(JOINED + 1))
            .unwrap();
        l.s.lose_device_after_copy_writes(None);
        drop(laptop);
        let first = JOINED + 2;
        phone.sync(&mut l.s, sample(first)).unwrap();
        phone.sync(&mut l.s, sample(first + 3600)).unwrap();
        assert_eq!(phone.account.epoch(), epoch + 2, "after {arrived} writes");
        assert_eq!(l.both_copies_open(), Ok((epoch + 2, epoch + 2)));
    }
    // Without a company there are three writes.
    for arrived in 1..3 {
        let mut s = HonestServer::default();
        let (mut phone, code) = TestClient::first_device(&mut s, sample(10));
        let mut laptop = phone.add_own_device(&mut s, sample(11));
        laptop.sync(&mut s, sample(12)).unwrap();
        phone.sync(&mut s, sample(13)).unwrap();
        let epoch = phone.account.epoch();
        s.lose_device_after_copy_writes(Some(arrived));
        laptop.checkpoint_history(&mut s, sample(20)).unwrap();
        s.lose_device_after_copy_writes(None);
        drop(laptop);
        phone.sync(&mut s, sample(30)).unwrap();
        phone.sync(&mut s, sample(30 + 3600)).unwrap();
        let account = phone.device.account;
        assert_eq!(code_copy_opens(&mut s, &code, account), Ok(epoch + 2));
    }
}

/// Anna has a phone, a laptop and a tablet. The laptop is lost after the first of its three copy
/// writes, so the phone has to step in after an hour.
fn three_devices_one_lost() -> (HonestServer, TestClient, TestClient, u64) {
    let mut s = HonestServer::default();
    let (mut phone, _code) = TestClient::first_device(&mut s, sample(10));
    let mut laptop = phone.add_own_device(&mut s, sample(11));
    let mut tablet = phone.add_own_device(&mut s, sample(11));
    for device in [&mut laptop, &mut tablet, &mut phone] {
        device.sync(&mut s, sample(12)).unwrap();
    }
    let epoch = phone.account.epoch();
    s.lose_device_after_copy_writes(Some(1));
    laptop.checkpoint_history(&mut s, sample(20)).unwrap();
    s.lose_device_after_copy_writes(None);
    (s, phone, tablet, epoch)
}

fn at(wall_secs: u64, mono_secs: u64) -> TimeSample {
    TimeSample {
        wall_secs,
        mono_secs,
        ..sample(0)
    }
}

/// After the phone has stepped in, the next missing copy costs a full hour again.
#[test]
fn after_stepping_in_the_next_wait_is_a_full_hour() {
    let (mut s, mut phone, mut tablet, epoch) = three_devices_one_lost();
    phone.sync(&mut s, sample(30)).unwrap();
    phone.sync(&mut s, sample(30 + 3600)).unwrap();
    assert_eq!(phone.account.epoch(), epoch + 2);
    // The tablet commits next, and is lost in the middle of its uploads too.
    tablet.sync(&mut s, sample(3631)).unwrap();
    s.lose_device_after_copy_writes(Some(1));
    tablet.checkpoint_history(&mut s, sample(3632)).unwrap();
    s.lose_device_after_copy_writes(None);
    drop(tablet);
    for t in [3640, 3640 + 3599] {
        phone.sync(&mut s, sample(t)).unwrap();
        assert_eq!(phone.account.epoch(), epoch + 3, "at {t}");
    }
    phone.sync(&mut s, sample(3640 + 3600)).unwrap();
    assert_eq!(phone.account.epoch(), epoch + 4);
}

/// The hour counts on both clocks. Setting the wall clock ahead doesn't shorten it, and neither
/// does a monotonic clock that runs ahead of a wall clock held back.
#[test]
fn the_hour_counts_on_both_clocks() {
    for (later_wall, later_mono) in [(30 + 3600, 40), (40, 30 + 3600)] {
        let (mut s, mut phone, _tablet, epoch) = three_devices_one_lost();
        phone.sync(&mut s, at(30, 30)).unwrap();
        phone.sync(&mut s, at(later_wall, later_mono)).unwrap();
        assert_eq!(
            phone.account.epoch(),
            epoch + 1,
            "{later_wall} {later_mono}"
        );
        phone.sync(&mut s, at(30 + 3600, 30 + 3600)).unwrap();
        assert_eq!(phone.account.epoch(), epoch + 2);
    }
}

/// A thief has Anna's phone, which is still listed. It commits every 50 minutes and never uploads
/// copies. The laptop's hour still runs out, so the copies keep up with the group.
#[test]
fn a_listed_phone_that_keeps_committing_does_not_put_off_the_hour() {
    let (mut l, mut thief, mut laptop) = two_joined();
    let start = laptop.account.epoch();
    for i in 0..60 {
        let at = sample(JOINED + 10 + i * 3000);
        // The thief syncs only after the laptop has committed. By then the laptop's copies are
        // stored, so the thief never steps in itself.
        if laptop.account.epoch() > thief.account.epoch() {
            thief.sync(&mut l.s, at).unwrap();
        }
        thief.commit_epoch(&mut l.s, at).unwrap();
        laptop.sync(&mut l.s, at).unwrap();
    }
    // 50 hours and 60 commits by the thief. The laptop has stepped in about every 100 minutes,
    // so the copies are at most a few epochs behind.
    let (code, company) = l.both_copies_open().unwrap();
    let now = laptop.account.epoch();
    assert!(
        code > start + 40 && code + 3 >= now,
        "copy {code}, group {now}"
    );
    assert_eq!(code, company);
}

/// Somebody keeps storing junk with an old label after each commit. Two devices that answer each
/// other make one commit an hour between them, not one per sync.
#[test]
fn junk_in_place_of_a_copy_causes_one_commit_an_hour_at_most() {
    let (mut l, mut phone, mut laptop) = two_joined();
    let name = recovery_seal_blob_key(l.account);
    let mut junk = seal_at(&mut l.s, &name).unwrap();
    junk.account_epoch = 0;
    junk.ciphertext = vec![0; 64];
    let before = phone.account.epoch();
    for minutes in (10..=300).step_by(10) {
        let now = sample(JOINED + minutes * 60);
        for device in [&mut phone, &mut laptop] {
            l.s.put_blob(name.clone(), bytes(&junk));
            device.sync(&mut l.s, now).unwrap();
        }
        let commits = phone.account.epoch() - before;
        assert!(commits <= minutes / 60, "{commits} in {minutes} minutes");
    }
    assert!(phone.account.epoch() > before);
}

/// A device that has uploaded the copies for the current epoch itself doesn't look at the label.
#[test]
fn a_device_alone_does_not_answer_junk() {
    let (mut l, mut anna) = joined();
    let name = recovery_seal_blob_key(l.account);
    let mut junk = seal_at(&mut l.s, &name).unwrap();
    junk.account_epoch = 0;
    l.s.put_blob(name, bytes(&junk));
    let epoch = anna.account.epoch();
    for hours in 1..=3 {
        anna.sync(&mut l.s, sample(JOINED + hours * 3600)).unwrap();
    }
    assert_eq!(anna.account.epoch(), epoch);
}

/// A false label can't keep a device from uploading the copy for its own commit.
#[test]
fn junk_labelled_with_the_next_epoch_is_replaced_by_the_next_commit() {
    let (mut l, mut anna) = joined();
    let next = anna.account.epoch() + 1;
    for name in [
        recovery_seal_blob_key(l.account),
        tenant_seal_blob_key(l.account),
    ] {
        let mut junk = seal_at(&mut l.s, &name).unwrap();
        junk.account_epoch = next;
        junk.ciphertext = vec![0; 64];
        l.s.put_blob(name, bytes(&junk));
    }
    anna.checkpoint_history(&mut l.s, sample(JOINED + 1))
        .unwrap();
    assert_eq!(l.both_copies_open(), Ok((next, next)));
}

/// The laptop joins a company. The phone sees that later, so its own 72 hours are still running
/// when it makes a commit. It can't accept the laptop's newest list of messages yet, and its
/// copy names an older one. The old message comes back all the same.
#[test]
fn a_phone_that_is_late_with_a_change_does_not_cost_the_old_messages() {
    let mut s = HonestServer::default();
    let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
    let mut phone = laptop.add_own_device(&mut s, sample(11));
    laptop.sync(&mut s, sample(12)).unwrap();
    let (mut l, mut laptop) = join_company(s, laptop, code);
    phone.sync(&mut l.s, sample(JOIN + 500)).unwrap();
    laptop.sync(&mut l.s, sample(JOINED)).unwrap();
    phone.sync(&mut l.s, sample(JOINED + 1)).unwrap();
    phone
        .checkpoint_history(&mut l.s, sample(JOINED + 2))
        .unwrap();
    laptop.sync(&mut l.s, sample(JOINED + 3)).unwrap();
    drop((laptop, phone));
    let (mut anna, _) = l.recover_with_code(LOSS).unwrap();
    assert_eq!(anna.read_item(&mut l.s, l.space, l.old).unwrap(), OLD);
}

// e) What helps once the company has acted without a copy.

/// The state after finding F1: the company recovered the account, the new device uploaded its
/// copies, and Anna uses her printed code afterwards. Her device enters with the newest copy.
/// The first copy is kept here by the test. No server has to keep it yet, so this doesn't
/// bring anything back for a real app.
struct AfterF1 {
    l: Lost,
    account: Account,
    p: Provider,
    released: ReleasedIndex,
    /// Walking back from the released key gives this one.
    first_key: HistoryKey,
    phone: DeviceId,
    company_device: DeviceId,
    done: u64,
}

fn code_after_company_recovery_with_the_first_copy() -> AfterF1 {
    let (mut l, anna) = joined_but_offline();
    let phone = anna.device.id;
    let first_key = anna.account.history().get(anna.account.id(), 0).unwrap();
    let first_key = first_key.clone();
    drop(anna);
    let history = seal_at(&mut l.s, &recovery_history_seal_blob_key(l.account)).unwrap();
    let first = l.code_copy();
    let mut new = l.company_recovers(LOSS);
    let mut account = l.join(&mut new, &first, LOSS);
    l.upload_code_copies(&new, &mut account);
    let newest = l.code_copy();

    let (at, done) = (LOSS + 10, LOSS + 10 + RECOVERY_DELAY_SECS);
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, l.account).unwrap();
    let chain = chain(&mut l.s, l.account);
    let (proposal, _) = start_recovery(&p, &l.code, &chain, &device, sample(at)).unwrap();
    l.s.set_server_time(ServerTime(at));
    l.s.publish_roster(l.account, bytes(&proposal)).unwrap();
    let mut sink = VecSink::default();
    let mut view =
        observe_recovery(&chain, proposal.clone(), sample(at), p.crypto(), &mut sink).unwrap();
    let (mut account, _) = complete_recovery(
        &p,
        &device,
        &mut view,
        &[],
        &newest.group_info,
        newest.account_group,
        newest.account_epoch,
        sample(done),
    )
    .unwrap();
    let request = EscrowRequest::for_recovery(l.account, &first, &proposal, p.crypto()).unwrap();
    account.begin_escrow(request).unwrap();
    l.s.set_server_time(ServerTime(done));
    let share =
        l.s.escrow_release(l.account, request.account_epoch, request.roster_hash)
            .unwrap();
    account
        .store_released_share(request.account_epoch, &share.try_into().unwrap())
        .unwrap();
    let released = account
        .open_escrowed_index(
            &l.code,
            &history,
            &first,
            sample(done),
            p.crypto(),
            &mut sink,
        )
        .unwrap();
    AfterF1 {
        l,
        account,
        p,
        released,
        first_key,
        phone,
        company_device: new.device.id,
        done,
    }
}

#[test]
fn the_first_copy_vouches_for_a_phone_that_an_earlier_recovery_removed() {
    let mut f = code_after_company_recovery_with_the_first_copy();
    let index: Vec<ArchiveEntry> =
        f.l.s
            .list_blobs(b"authored-index/")
            .iter()
            .map(|name| decode_exact(&f.l.s.get_blob(name).unwrap()).unwrap())
            .collect();
    let mut sink = VecSink::default();
    let update = f
        .account
        .propose_released_removals(
            &f.released,
            &index,
            &[],
            sample(f.done),
            f.p.crypto(),
            &mut sink,
        )
        .unwrap();
    // Stored on the server first, then in effect here (store-first).
    let crypto = f.p.crypto();
    f.account
        .install_stored(&update.roster, sample(f.done), crypto, &mut sink)
        .unwrap();
    let covered: Vec<_> = update.manifests.iter().map(|(d, _)| *d).collect();
    assert_eq!(covered, [f.phone]);
    // The first copy is older than the company's device. An empty list would close that
    // device's messages for good, so it is left out and named.
    assert_eq!(
        update.omitted,
        [(f.company_device, BackfillOmission::NotInCopy)].into()
    );

    let raw =
        f.l.s
            .get_blob(&archive_blob_key(f.l.account, f.l.space, 0))
            .unwrap();
    let entry: ArchiveEntry = decode_exact(&raw).unwrap();
    f.account
        .history_mut()
        .extend(vec![f.released.history_key().clone(), f.first_key.clone()]);
    let mut proofs = Manifests(&update.manifests);
    let mut open = |at| {
        let (now, crypto) = (sample(at), f.p.crypto());
        f.account
            .open_archived_space_with_proof_source(&entry, &mut proofs, now, crypto, &mut sink)
            .map(|(key, _)| key.epoch)
    };
    // The proof waits 72 hours like any other, and can be stopped until then.
    assert_eq!(open(f.done), Err(CoreError::AuthorRemovedUnsealed));
    assert_eq!(open(f.done + RECOVERY_DELAY_SECS), Ok(0));
}

/// Proofs from the lists that the new device has just published.
struct Manifests<'a>(&'a [(DeviceId, RemovalManifest)]);

impl AuthorDirectory for Manifests<'_> {
    fn status(
        &mut self,
        _: AccountId,
        _: DeviceId,
        _: u64,
        _: TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        AuthorStatus::Unknown
    }

    fn fetch_removal_proof(
        &mut self,
        author: &VerifiedAuthor,
        _: &RemovalSealRef,
    ) -> Option<AccumulatorProof> {
        let (device, list) = self.0.iter().find(|(d, _)| *d == author.device)?;
        let place = list
            .pages(author.account, *device)
            .flat_map(|page| page.hashes)
            .position(|hash| hash == author.object_hash)?;
        frontier::prove(list, place as u64, Provider::new().ok()?.crypto()).ok()
    }
}

/// spec/03 step 6: after a recovery the person prints a new code. In finding F1 the old code is
/// the only thing that opens the copy with the old messages, and it stops working here.
#[test]
fn a_new_code_after_a_company_recovery_closes_the_last_way_to_the_old_messages() {
    let (mut l, anna) = joined_but_offline();
    drop(anna);
    let first = seal_at(&mut l.s, &recovery_seal_blob_key(l.account)).unwrap();
    let mut new = l.company_recovers(LOSS);
    let copy = l.code_copy();
    let account = l.join(&mut new, &copy, LOSS);
    let crypto = new.p.crypto();

    // Before: the old code can still start a recovery.
    let other = Device::generate(&new.p, l.account).unwrap();
    let start = |code: &RecoveryCode, chain: &[SignedRoster], at| {
        start_recovery(&new.p, code, chain, &other, sample(at)).map(|_| ())
    };
    let before = chain(&mut l.s, l.account);
    assert_eq!(start(&l.code, &before, LOSS + 1), Ok(()));

    // Anna's new device replaces the code. That waits 72 hours.
    let (new_code, public) = generate_recovery_key(&new.p).unwrap();
    let tip = new.recovery.clone();
    let mut next = tip.roster.clone();
    next.version += 1;
    next.prev = tip.hash(crypto).unwrap();
    next.removals.clear();
    let signer = next
        .recovery_signers
        .iter_mut()
        .find(|signer| signer.kind == RecoverySignerKind::UserRecovery)
        .unwrap();
    signer.signature_key = public;
    next.recovery_seal_key = new_code.seal_keypair(l.account, crypto).unwrap().public;
    let next = next.sign(new.device.signer(), SignerKind::Device).unwrap();
    l.s.publish_roster(l.account, bytes(&next)).unwrap();
    let after = chain(&mut l.s, l.account);
    let later = LOSS + 2 * RECOVERY_DELAY_SECS;

    assert_eq!(
        start(&l.code, &after, later),
        Err(CoreError::RecoveryKeyMismatch)
    );
    // The new code can recover the account, but doesn't open the old copy.
    assert_eq!(start(&new_code, &after, later), Ok(()));
    let opened = open_immediate_seal(&new_code, &first, l.account, crypto);
    assert_eq!(opened.err(), Some(CoreError::RecoveryKeyMismatch));
    drop(account);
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
