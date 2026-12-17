//! Anna replaces her printed recovery code and may lose every device soon after (spec/03
//! step 6). The new code counts once the change has taken effect, but it opens only a copy that
//! was sealed to it.
use gotthard_core::{
    decode_exact,
    device::Device,
    generate_recovery_key,
    recovery::{
        complete_recovery, observe_recovery, open_history_seal, open_immediate_seal,
        start_recovery, ImmediateOpened, RecoverySeal,
    },
    roster::{
        RecoverySignerKind, ReleaseDecision, ServerTime, SignedRoster, SignerKind,
        RECOVERY_DELAY_SECS,
    },
    space::SpaceRule,
    AccountId, CoreError, ItemId, RecoveryCode, SpaceId, VecSink,
};
use gotthard_testkit::{
    recovery_history_seal_blob_key, recovery_seal_blob_key, sample, DeliveryServer, HonestServer,
    TestClient,
};
use openmls::prelude::tls_codec;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

/// Every device has been listed for longer than a day by then.
const CHANGE: u64 = 200_000;
/// The new code counts from here on.
const CHANGED: u64 = CHANGE + RECOVERY_DELAY_SECS;
const LOSS: u64 = CHANGED + 1_000;
const OLD: &[u8] = b"written before the new code";

struct Anna {
    s: HonestServer,
    account: AccountId,
    old: RecoveryCode,
    new: RecoveryCode,
    new_key: Vec<u8>,
    space: SpaceId,
    item: ItemId,
}

#[derive(Clone, Copy)]
enum Use {
    Old,
    New,
    Both,
}

fn bytes(value: &impl tls_codec::Serialize) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}

/// Anna has written a message and uploaded a copy for her code. A new code is on paper, but
/// not announced yet.
fn anna() -> (Anna, TestClient) {
    let mut s = HonestServer::default();
    let (mut laptop, old) = TestClient::first_device(&mut s, sample(10));
    let space = laptop.create_space(&mut s, SpaceRule::default());
    let item = laptop.post_item(&mut s, space, OLD);
    laptop.checkpoint_history(&mut s, sample(100)).unwrap();
    let (new, new_key) = generate_recovery_key(&laptop.p).unwrap();
    let account = laptop.device.account;
    let a = Anna {
        s,
        account,
        old,
        new,
        new_key,
        space,
        item,
    };
    (a, laptop)
}

fn anna_with_phone() -> (Anna, TestClient, TestClient) {
    let (mut a, mut laptop) = anna();
    let mut phone = laptop.add_own_device(&mut a.s, sample(101));
    phone.sync(&mut a.s, sample(102)).unwrap();
    (a, laptop, phone)
}

/// The new code counts, and no device has been online since.
fn changed_but_offline() -> (Anna, TestClient) {
    let (mut a, mut laptop) = anna();
    a.announce(&mut laptop, CHANGE);
    a.s.set_server_time(ServerTime(CHANGED));
    (a, laptop)
}

impl Anna {
    /// `device` announces the new code.
    fn announce(&mut self, device: &mut TestClient, at: u64) -> SignedRoster {
        let mut sink = VecSink::default();
        let (key, crypto) = (&self.new_key, device.p.crypto());
        let account = &mut device.account;
        let list = account
            .propose_new_recovery_code(&self.new, key, sample(at), crypto, &mut sink)
            .unwrap();
        self.s.set_server_time(ServerTime(at));
        self.s.publish_roster(self.account, bytes(&list)).unwrap();
        // Stored first, then in effect on the device (store-first).
        account
            .install_stored(&list, sample(at), crypto, &mut sink)
            .unwrap();
        list
    }

    /// The same list as a program without the new call would build it.
    fn by_hand(&mut self, device: &TestClient) -> SignedRoster {
        let crypto = device.p.crypto();
        let tip = self.chain().pop().unwrap();
        let mut next = tip.roster.clone();
        next.version += 1;
        next.prev = tip.hash(crypto).unwrap();
        next.removals.clear();
        let signer = next
            .recovery_signers
            .iter_mut()
            .find(|signer| signer.kind == RecoverySignerKind::UserRecovery)
            .unwrap();
        signer.signature_key = self.new_key.clone();
        let seal = self.new.seal_keypair(self.account, crypto).unwrap();
        next.recovery_seal_key = seal.public;
        next.sign(device.device.signer(), SignerKind::Device)
            .unwrap()
    }

    fn chain(&mut self) -> Vec<SignedRoster> {
        let raw = self.s.rosters(self.account);
        raw.iter().map(|r| decode_exact(r).unwrap()).collect()
    }

    fn seal(&mut self, key: &[u8]) -> RecoverySeal {
        decode_exact(&self.s.get_blob(key).unwrap()).unwrap()
    }

    fn sheet(&self, which: Use) -> &RecoveryCode {
        match which {
            Use::Old => &self.old,
            Use::New | Use::Both => &self.new,
        }
    }

    /// Open the stored copy with one code.
    fn open(&mut self, which: Use) -> Result<ImmediateOpened, CoreError> {
        let seal = self.seal(&recovery_seal_blob_key(self.account));
        let p = Provider::new().unwrap();
        open_immediate_seal(self.sheet(which), &seal, self.account, p.crypto())
    }

    fn start(&mut self, which: Use, at: u64) -> Result<SignedRoster, CoreError> {
        let p = Provider::new().unwrap();
        let device = Device::generate(&p, self.account).unwrap();
        let chain = self.chain();
        start_recovery(&p, self.sheet(which), &chain, &device, sample(at)).map(|(list, _)| list)
    }

    /// Every device is gone. Anna enters what she has, waits 72 hours and reads her message.
    fn recover(&mut self, which: Use, at: u64) -> Result<Vec<u8>, CoreError> {
        let done = at + RECOVERY_DELAY_SECS;
        self.recover_until(which, at, done)
    }

    fn recover_until(&mut self, which: Use, at: u64, done: u64) -> Result<Vec<u8>, CoreError> {
        let (code, old) = match which {
            Use::Old => (&self.old, None),
            Use::New => (&self.new, None),
            Use::Both => (&self.new, Some(&self.old)),
        };
        let (s, (start, end)) = (&mut self.s, (sample(at), sample(done)));
        let (mut anna, _) =
            TestClient::recover_with_old_code(s, code, old, self.account, start, end)?;
        anna.sync(s, end)?;
        anna.sync(s, sample(done + RECOVERY_DELAY_SECS))?;
        anna.read_item(s, self.space, self.item)
    }
}

// The gap: the new code counts, but no device has been online since to seal a copy to it.

#[test]
fn neither_code_alone_brings_anna_back_before_the_new_copy_is_stored() {
    let (mut a, _) = changed_but_offline();
    // The old code doesn't count any more.
    assert_eq!(
        a.recover(Use::Old, LOSS),
        Err(CoreError::RecoveryKeyMismatch)
    );
    // The new code counts, but doesn't open the stored copy, so Anna can't enter her account.
    assert!(a.start(Use::New, LOSS).is_ok());
    assert_eq!(a.open(Use::New).err(), Some(CoreError::RecoveryKeyMismatch));
    assert_eq!(
        a.recover(Use::New, LOSS),
        Err(CoreError::RecoveryKeyMismatch)
    );
}

/// The new code signs, and the old one opens the old copy until a new one replaces it.
#[test]
fn both_codes_together_bring_anna_back_in_the_gap() {
    let (mut a, _) = changed_but_offline();
    assert_eq!(a.recover(Use::Both, LOSS), Ok(OLD.to_vec()));
}

#[test]
fn both_codes_together_wait_72_hours_too() {
    let (mut a, _) = changed_but_offline();
    let done = LOSS + RECOVERY_DELAY_SECS;
    let early = a.recover_until(Use::Both, LOSS, done - 1);
    assert_eq!(early, Err(CoreError::RecoveryNotYetEffective { at: done }));
    // Nor does the server hand out its half of the key any earlier.
    let hash = a
        .chain()
        .pop()
        .unwrap()
        .hash(Provider::new().unwrap().crypto());
    let hash = hash.unwrap();
    let mut ask = |at| {
        a.s.set_server_time(ServerTime(at));
        a.s.escrow_decision(a.account, hash)
    };
    assert_ne!(ask(done - 1), ReleaseDecision::Release);
    assert_eq!(ask(done), ReleaseDecision::Release);
}

/// The laptop was only mislaid. It comes back and stops a recovery made with both codes.
#[test]
fn a_device_stops_a_recovery_with_both_codes() {
    let (mut a, mut laptop) = changed_but_offline();
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, a.account).unwrap();
    let chain = a.chain();
    let (list, _) = start_recovery(&p, &a.new, &chain, &device, sample(LOSS)).unwrap();
    let copy = a.open(Use::Old).unwrap();
    let mut sink = VecSink::default();
    let crypto = p.crypto();
    let mut view = observe_recovery(&chain, list.clone(), sample(LOSS), crypto, &mut sink).unwrap();
    a.s.set_server_time(ServerTime(LOSS));
    a.s.publish_roster(a.account, bytes(&list)).unwrap();

    laptop.sync(&mut a.s, sample(LOSS + 1)).unwrap();
    let hash = list.hash(crypto).unwrap();
    a.s.set_server_time(ServerTime(LOSS + 2));
    let stop = laptop
        .deny_pending(&mut a.s, hash, sample(LOSS + 2), &mut sink)
        .unwrap();
    let done = LOSS + RECOVERY_DELAY_SECS;
    view.apply_pending_veto(&stop, sample(LOSS + 2), crypto, &mut sink)
        .unwrap();
    let (group, epoch) = (copy.account_group, copy.account_epoch);
    let info = &copy.group_info;
    let entered = complete_recovery(
        &p,
        &device,
        &mut view,
        &[],
        info,
        group,
        epoch,
        sample(done),
    );
    assert_eq!(entered.err(), Some(CoreError::RecoveryCancelled));
    a.s.set_server_time(ServerTime(done));
    assert_ne!(
        a.s.escrow_decision(a.account, hash),
        ReleaseDecision::Release
    );
}

// Somebody else has the old code. That may be why Anna replaced it.

#[test]
fn the_old_code_alone_can_neither_start_nor_finish_a_recovery() {
    let (mut a, _) = changed_but_offline();
    let refused = a.start(Use::Old, LOSS).err();
    assert_eq!(refused, Some(CoreError::RecoveryKeyMismatch));

    // A program without that check signs a recovery with the old code all the same.
    let p = Provider::new().unwrap();
    let crypto = p.crypto();
    let chain = a.chain();
    let old_key = {
        let first = &chain[0].roster.recovery_signers;
        first[0].signature_key.clone()
    };
    let mut forged = a.start(Use::New, LOSS).unwrap().roster;
    forged.removals.clear();
    let signer = a.old.bind(&old_key, crypto).unwrap();
    let forged = forged.sign(&signer, SignerKind::Recovery).unwrap();
    let mut sink = VecSink::default();
    let seen = observe_recovery(&chain, forged.clone(), sample(LOSS), crypto, &mut sink);
    assert_eq!(seen.err(), Some(CoreError::RosterUnauthorisedSigner));
    // However long it waits, the server doesn't release its half of the key either.
    let _ = a.s.publish_roster(a.account, bytes(&forged));
    a.s.set_server_time(ServerTime(LOSS + 2 * RECOVERY_DELAY_SECS));
    let hash = forged.hash(crypto).unwrap();
    assert_ne!(
        a.s.escrow_decision(a.account, hash),
        ReleaseDecision::Release
    );
}

/// With a dishonest server the old code opens the old copy for good: the server can keep that
/// copy and hand out its half of the key. That was so from the day the copy was uploaded, and a
/// new code can't take it back. It doesn't open the copies made for the new code.
#[test]
fn a_dishonest_server_can_open_the_old_copy_with_the_old_code_but_no_later_one() {
    let (mut a, mut laptop) = anna();
    let p = Provider::new().unwrap();
    let crypto = p.crypto();
    let (now_key, later_key) = (
        recovery_seal_blob_key(a.account),
        recovery_history_seal_blob_key(a.account),
    );
    // The server keeps both parts and answers as if a recovery had waited its 72 hours.
    let kept = (a.seal(&now_key), a.seal(&later_key));
    let share = |s: &mut HonestServer, epoch| -> [u8; 32] {
        s.stored_escrow_share(a.account, epoch)
            .unwrap()
            .try_into()
            .unwrap()
    };
    let kept_share = share(&mut a.s, kept.0.account_epoch);
    let read = |parts: &(RecoverySeal, RecoverySeal), half: &[u8; 32]| {
        let opened = open_immediate_seal(&a.old, &parts.0, a.account, crypto)?;
        open_history_seal(&a.old, half, &parts.1, &opened, a.account, crypto).map(|_| ())
    };
    assert_eq!(read(&kept, &kept_share), Ok(()));

    let mut sink = VecSink::default();
    let list = laptop
        .account
        .propose_new_recovery_code(&a.new, &a.new_key, sample(CHANGE), crypto, &mut sink)
        .unwrap();
    a.s.set_server_time(ServerTime(CHANGE));
    a.s.publish_roster(a.account, bytes(&list)).unwrap();
    let crypto = laptop.p.crypto();
    laptop
        .account
        .install_stored(&list, sample(CHANGE), crypto, &mut sink)
        .unwrap();
    laptop.sync(&mut a.s, sample(CHANGED)).unwrap();
    assert_eq!(read(&kept, &kept_share), Ok(()));
    let blob = |s: &mut HonestServer, key: &[u8]| -> RecoverySeal {
        decode_exact(&s.get_blob(key).unwrap()).unwrap()
    };
    let newer = (blob(&mut a.s, &now_key), blob(&mut a.s, &later_key));
    let newer_share = share(&mut a.s, newer.0.account_epoch);
    assert_eq!(
        read(&newer, &newer_share),
        Err(CoreError::RecoveryKeyMismatch)
    );
}

// The new copy.

#[test]
fn one_sync_after_the_change_closes_the_gap() {
    let (mut a, mut laptop) = anna();
    a.announce(&mut laptop, CHANGE);
    let before = laptop.account.epoch();
    // Nothing happens during the 72 hours.
    laptop.sync(&mut a.s, sample(CHANGED - 1)).unwrap();
    assert_eq!(laptop.account.epoch(), before);
    assert!(a.open(Use::Old).is_ok());
    laptop.sync(&mut a.s, sample(CHANGED)).unwrap();
    assert_eq!(laptop.account.epoch(), before + 1);
    // Once is enough.
    laptop.sync(&mut a.s, sample(CHANGED + 1)).unwrap();
    assert_eq!(laptop.account.epoch(), before + 1);
    drop(laptop);
    assert_eq!(a.open(Use::Old).err(), Some(CoreError::RecoveryKeyMismatch));
    assert_eq!(
        a.recover(Use::Old, LOSS),
        Err(CoreError::RecoveryKeyMismatch)
    );
    assert_eq!(a.recover(Use::New, LOSS), Ok(OLD.to_vec()));
}

/// Each device makes its own copy once, because it can't see whose key a stored copy is for.
/// The last one still opens, and the app may say that the new sheet is ready.
#[test]
fn both_devices_online_leave_a_copy_that_opens() {
    let (mut a, mut laptop, mut phone) = anna_with_phone();
    a.announce(&mut laptop, CHANGE);
    phone.sync(&mut a.s, sample(CHANGE)).unwrap();
    assert!(!laptop.old_code_may_go(&mut a.s, sample(CHANGE)).unwrap());
    let before = laptop.account.epoch();
    for at in [CHANGED, CHANGED + 1, CHANGED + 2] {
        phone.sync(&mut a.s, sample(at)).unwrap();
        laptop.sync(&mut a.s, sample(at)).unwrap();
    }
    phone.sync(&mut a.s, sample(CHANGED + 3)).unwrap();
    let after = before + 2;
    assert_eq!(laptop.account.epoch(), after);
    assert_eq!(phone.account.epoch(), after);
    for device in [&mut laptop, &mut phone] {
        assert!(device
            .old_code_may_go(&mut a.s, sample(CHANGED + 3))
            .unwrap());
    }
    drop((laptop, phone));
    assert_eq!(a.recover(Use::New, LOSS), Ok(OLD.to_vec()));
}

/// The app looks at the stored copy too. If the server has lost it, or kept an older one, the old
/// sheet is still needed, even though every device has changed over.
#[test]
fn the_old_sheet_stays_needed_while_the_new_copy_is_not_stored() {
    let (mut a, mut laptop) = anna();
    let name = recovery_seal_blob_key(a.account);
    let old_copy = a.s.get_blob(&name).unwrap();
    a.announce(&mut laptop, CHANGE);
    laptop.sync(&mut a.s, sample(CHANGED)).unwrap();
    assert!(laptop.old_code_may_go(&mut a.s, sample(CHANGED)).unwrap());
    a.s.put_blob(name, old_copy);
    assert!(!laptop.old_code_may_go(&mut a.s, sample(CHANGED)).unwrap());
}

/// The server never stores the change. The laptop counts it after 72 hours anyway, but doesn't
/// seal to a code that the log doesn't show, so the stored copy still opens with the old code.
#[test]
fn a_change_the_server_never_stored_leaves_the_old_copy() {
    let (mut a, mut laptop) = anna();
    let name = recovery_seal_blob_key(a.account);
    let old_copy = a.s.get_blob(&name).unwrap();
    let log = a.chain().into_iter().map(|list| bytes(&list)).collect();
    a.announce(&mut laptop, CHANGE);
    a.s.replace_rosters(a.account, log);
    let epoch = laptop.account.epoch();
    for at in [CHANGED, CHANGED + 3600, CHANGED + 7200, CHANGED + 10_800] {
        let _ = laptop.sync(&mut a.s, sample(at));
        // No commit for a copy that can't be sealed.
        assert_eq!(laptop.account.epoch(), epoch, "at {at}");
    }
    assert!(laptop.code_not_logged(&mut a.s, sample(CHANGED + 10_800)));
    assert_eq!(a.s.get_blob(&name), Some(old_copy));
    assert!(!laptop
        .old_code_may_go(&mut a.s, sample(CHANGED + 1))
        .unwrap());
    drop(laptop);
    assert_eq!(a.recover(Use::Old, LOSS), Ok(OLD.to_vec()));
}

/// Once the new copy is stored, the new code brings Anna back. Both codes together do too.
#[test]
fn both_codes_work_after_the_new_copy_is_stored() {
    for with in [Use::New, Use::Both] {
        let (mut a, mut laptop) = anna();
        a.announce(&mut laptop, CHANGE);
        laptop.sync(&mut a.s, sample(CHANGED)).unwrap();
        assert!(laptop.old_code_may_go(&mut a.s, sample(CHANGED)).unwrap());
        drop(laptop);
        assert_eq!(a.recover(with, LOSS), Ok(OLD.to_vec()));
    }
}

/// Each device counts its own 72 hours from when it first saw the change. A phone that is late
/// still seals to the old code and replaces the laptop's copy. So the app tells Anna to keep the
/// old sheet until the phone has changed over too.
#[test]
fn a_late_phone_replaces_the_new_copy_so_the_old_sheet_stays_needed() {
    let late = || {
        let (mut a, mut laptop, mut phone) = anna_with_phone();
        a.announce(&mut laptop, CHANGE);
        phone.sync(&mut a.s, sample(CHANGE + 500)).unwrap();
        laptop.sync(&mut a.s, sample(CHANGED)).unwrap();
        assert!(a.open(Use::New).is_ok());
        // The laptop's copy is stored, but the phone hasn't changed over.
        assert!(!laptop.old_code_may_go(&mut a.s, sample(CHANGED)).unwrap());
        phone.sync(&mut a.s, sample(CHANGED + 1)).unwrap();
        phone
            .checkpoint_history(&mut a.s, sample(CHANGED + 2))
            .unwrap();
        laptop.sync(&mut a.s, sample(CHANGED + 3)).unwrap();
        assert_eq!(a.open(Use::New).err(), Some(CoreError::RecoveryKeyMismatch));
        assert!(!laptop
            .old_code_may_go(&mut a.s, sample(CHANGED + 3))
            .unwrap());
        (a, laptop, phone)
    };
    // Everything is lost now: the new code alone fails.
    let (mut a, ..) = late();
    assert_eq!(
        a.recover(Use::New, LOSS),
        Err(CoreError::RecoveryKeyMismatch)
    );
    // Both codes bring her back, with the old message.
    let (mut a, ..) = late();
    assert_eq!(a.recover(Use::Both, LOSS), Ok(OLD.to_vec()));
    // Or the phone's own 72 hours pass, and it makes a copy for the new code.
    let (mut a, mut laptop, mut phone) = late();
    phone.sync(&mut a.s, sample(CHANGED + 500)).unwrap();
    laptop.sync(&mut a.s, sample(CHANGED + 501)).unwrap();
    assert!(laptop
        .old_code_may_go(&mut a.s, sample(CHANGED + 501))
        .unwrap());
    drop((laptop, phone));
    assert_eq!(a.recover(Use::New, LOSS), Ok(OLD.to_vec()));
}

// The call itself.

#[test]
fn the_same_code_again_gives_the_same_list() {
    let (mut a, mut laptop) = anna();
    let first = a.announce(&mut laptop, CHANGE);
    let mut sink = VecSink::default();
    let crypto = laptop.p.crypto();
    let account = &mut laptop.account;
    let mut ask = |code: &RecoveryCode, key: &[u8], at| {
        account.propose_new_recovery_code(code, key, sample(at), crypto, &mut sink)
    };
    assert_eq!(ask(&a.new, &a.new_key, CHANGE + 1), Ok(first));
    // Another new code has to wait for this one, or for a Stop.
    let (other, other_key) = generate_recovery_key(&Provider::new().unwrap()).unwrap();
    assert_eq!(
        ask(&other, &other_key, CHANGE + 2),
        Err(CoreError::RecoveryNotYetEffective { at: CHANGED })
    );
    // Once it counts, the same code isn't new any more.
    let again = ask(&a.new, &a.new_key, CHANGED);
    assert_eq!(again, Err(CoreError::RecoveryKeyMismatch));
}

#[test]
fn a_key_that_is_not_the_codes_is_refused() {
    let (a, mut laptop) = anna();
    let (_, other) = generate_recovery_key(&laptop.p).unwrap();
    let (mut sink, crypto) = (VecSink::default(), laptop.p.crypto());
    let account = &mut laptop.account;
    let refused =
        account.propose_new_recovery_code(&a.new, &other, sample(CHANGE), crypto, &mut sink);
    assert_eq!(refused, Err(CoreError::RecoveryKeyMismatch));
    assert!(account.roster().pending().is_none());
}

// A thief holds Anna's phone, which is still listed.

/// The call signs, byte for byte, the list that the thief could already build before.
#[test]
fn a_thief_with_the_phone_gets_the_same_list_as_without_the_call() {
    let (mut a, _laptop, mut phone) = anna_with_phone();
    let by_hand = a.by_hand(&phone);
    assert_eq!(bytes(&a.announce(&mut phone, CHANGE)), bytes(&by_hand));
}

#[test]
fn the_laptop_stops_the_thiefs_new_code() {
    let (mut a, mut laptop, mut phone) = anna_with_phone();
    let list = a.announce(&mut phone, CHANGE);
    laptop.sync(&mut a.s, sample(CHANGE + 1)).unwrap();
    let (pending, at) = laptop.account.roster().pending().unwrap();
    assert_eq!((pending, at), (&list, CHANGE + 1 + RECOVERY_DELAY_SECS));
    let hash = list.hash(laptop.p.crypto()).unwrap();
    let mut sink = VecSink::default();
    laptop
        .deny_pending(&mut a.s, hash, sample(CHANGE + 2), &mut sink)
        .unwrap();
    let epoch = laptop.account.epoch();
    // The thief's phone hears of the Stop once.
    let told = phone.sync(&mut a.s, sample(CHANGE + 3));
    assert_eq!(told, Err(CoreError::PendingVetoed));
    for at in [CHANGE + 4, CHANGED + 3, CHANGED + 4] {
        phone.sync(&mut a.s, sample(at)).unwrap();
        laptop.sync(&mut a.s, sample(at)).unwrap();
        assert!(laptop.account.roster().pending().is_none());
    }
    // Neither device made a copy for the thief's code, and Anna's code still opens hers.
    assert_eq!(laptop.account.epoch(), epoch);
    assert_eq!(phone.account.epoch(), epoch);
    assert_eq!(a.open(Use::New).err(), Some(CoreError::RecoveryKeyMismatch));
    assert!(a.open(Use::Old).is_ok());
    let tip = laptop.account.roster().effective(sample(CHANGED + 4));
    assert!(tip.recovery_signers[0].signature_key != a.new_key);
}
