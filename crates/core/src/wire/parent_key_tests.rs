//! Exercise receiver validation on honest MLS messages. The fixed fixture
//! substitutes a local decoded ParentNode only while its key is inspected.
use super::*;
use crate::account::{seal_key_package, Account};
use crate::device::Device;
use crate::roster::{RosterView, SignedRoster};
use crate::space::Space;
use crate::{AccountId, TimeSample};
use openmls_libcrux_crypto::Provider;
use std::{cell::Cell, collections::BTreeMap};

const NOW: TimeSample = TimeSample {
    wall_secs: 100_000,
    mono_secs: 100_000,
    boot_id: [1; 16],
};

thread_local! {
    static PARENT_INDEX: Cell<Option<usize>> = const { Cell::new(None) };
}

// Count nonblank parents in validation order. This runs on the caller’s thread
// after MLS processing, independently of parallel key derivation.
pub(super) fn fixture_parent() -> Option<ParentNode> {
    match PARENT_INDEX.get()? {
        0 => {
            PARENT_INDEX.set(None);
            // Local ParentNode: opaque key<V>, opaque parent_hash<V>, LeafIndex unmerged<V>.
            Some(crate::decode_exact(&[1, 42, 0, 0]).unwrap())
        }
        index => {
            PARENT_INDEX.set(Some(index - 1));
            None
        }
    }
}

fn with_short_parent<T>(index: usize, receive: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            PARENT_INDEX.set(None);
        }
    }
    assert_eq!(PARENT_INDEX.replace(Some(index)), None);
    let _reset = Reset;
    let result = receive();
    assert!(
        PARENT_INDEX.get().is_none(),
        "receiver did not validate parent {index}"
    );
    result
}

struct MemberDevice {
    provider: Provider,
    device: Device,
}
impl MemberDevice {
    fn new(account: AccountId) -> Self {
        let provider = Provider::new().unwrap();
        let device = Device::generate(&provider, account).unwrap();
        Self { provider, device }
    }
    fn account(&self) -> (Account, SignedRoster) {
        let (code, key) = crate::generate_recovery_key(&self.provider).unwrap();
        let seal = code
            .seal_keypair(self.device.account, self.provider.crypto())
            .unwrap()
            .public;
        Account::create(&self.provider, &self.device, key, seal, NOW).unwrap()
    }
    fn package(&self) -> KeyPackage {
        self.device.key_package(&self.provider).unwrap()
    }
}

struct ThreeMemberSpace {
    creator: MemberDevice,
    space: Space,
    recipient: MemberDevice,
    joined: Space,
    directory: BTreeMap<AccountId, RosterView>,
    _live: Vec<Account>,
}
impl ThreeMemberSpace {
    fn new() -> Self {
        let creator = MemberDevice::new(AccountId([1; 32]));
        let middle = MemberDevice::new(AccountId([2; 32]));
        let recipient = MemberDevice::new(AccountId([3; 32]));
        let mut directory = BTreeMap::new();
        let mut live = Vec::new();
        for member in [&creator, &middle, &recipient] {
            let (mut account, _) = member.account();
            directory.insert(member.device.account, account.roster().clone());
            live.push(account);
        }
        let mut space =
            Space::create(&creator.provider, &creator.device, Default::default(), NOW).unwrap();
        let mut add = |member: &MemberDevice| {
            space
                .add_person(
                    &creator.provider,
                    &creator.device,
                    0,
                    directory.get_mut(&member.device.account).unwrap(),
                    vec![member.package()],
                    NOW,
                )
                .unwrap()
                .welcome
                .unwrap()
        };
        add(&middle);
        let welcome = add(&recipient);
        let joined = Space::join(
            &recipient.provider,
            &recipient.device,
            &welcome,
            &mut directory,
            NOW,
        )
        .unwrap();
        Self {
            creator,
            space,
            recipient,
            joined,
            directory,
            _live: live,
        }
    }
}

#[test]
fn agy01_short_update_path_parent_key_rejected_in_space_and_account() {
    let ThreeMemberSpace {
        creator,
        mut space,
        recipient,
        mut joined,
        mut directory,
        _live,
    } = ThreeMemberSpace::new();
    let msg = space
        .self_update(&creator.provider, &creator.device, &mut directory, NOW)
        .unwrap()
        .commit;
    let before = joined.epoch();
    for index in [0, 1] {
        assert_eq!(
            with_short_parent(index, || joined.process(
                &recipient.provider,
                &msg,
                &mut directory,
                NOW
            )),
            Err(CoreError::Codec)
        );
        assert_eq!(joined.epoch(), before);
    }
    joined
        .process(&recipient.provider, &msg, &mut directory, NOW)
        .unwrap();
    assert_eq!(joined.epoch(), before + 1);
    joined
        .self_update(&recipient.provider, &recipient.device, &mut directory, NOW)
        .unwrap();
    assert_eq!(joined.epoch(), before + 2);

    let a = MemberDevice::new(AccountId([4; 32]));
    let b = MemberDevice::new(a.device.account);
    let c = MemberDevice::new(a.device.account);
    let (mut account, genesis) = a.account();
    let mut chain = vec![genesis];
    let mut enroll = |member: &MemberDevice| {
        let offer = account.start_pairing(&a.provider).unwrap();
        let sealed = seal_key_package(&member.provider, &offer, &member.package()).unwrap();
        let approval = account
            .approve_at_once(&a.provider, &offer, &sealed, NOW)
            .unwrap();
        chain.push(approval.roster);
        Account::join(
            &member.provider,
            &member.device,
            &offer,
            &approval.welcome,
            &chain,
            &approval.confirmation,
            NOW,
        )
        .unwrap()
    };
    enroll(&b);
    let mut third = enroll(&c);
    let msg = account.self_update(&a.provider, NOW).unwrap().commit;
    let before = third.epoch();
    for index in [0, 1] {
        assert_eq!(
            with_short_parent(index, || third.process(&c.provider, &msg, NOW)),
            Err(CoreError::Codec)
        );
        assert_eq!(third.epoch(), before);
    }
    third.process(&c.provider, &msg, NOW).unwrap();
    assert_eq!(third.epoch(), before + 1);
    third.self_update(&c.provider, NOW).unwrap();
    assert_eq!(third.epoch(), before + 2);
}

#[test]
fn agy01_short_parent_node_in_ratchet_tree_rejected_without_panic() {
    let ThreeMemberSpace {
        creator,
        mut space,
        recipient,
        mut directory,
        _live,
        ..
    } = ThreeMemberSpace::new();
    // An honest path update populates both parents before GroupInfo export.
    space
        .self_update(&creator.provider, &creator.device, &mut directory, NOW)
        .unwrap();
    let info = space
        .export_group_info(&creator.provider, &creator.device)
        .unwrap();
    let fresh = Provider::new().unwrap();
    for index in [0, 1] {
        assert_eq!(
            with_short_parent(index, || Space::rejoin_external(
                &fresh,
                &recipient.device,
                &info,
                &mut directory,
                NOW
            ))
            .err(),
            Some(CoreError::Codec)
        );
    }
    decode_group_info(&info, crate::MAX_GROUP_LEAVES).unwrap();

    let d = MemberDevice::new(AccountId([5; 32]));
    let (mut account, _) = d.account();
    let mut roster = account.roster().clone();
    let welcome = space
        .add_person(
            &creator.provider,
            &creator.device,
            0,
            &mut roster,
            vec![d.package()],
            NOW,
        )
        .unwrap()
        .welcome
        .unwrap();
    directory.insert(d.device.account, roster);
    assert_eq!(
        with_short_parent(0, || Space::join(
            &d.provider,
            &d.device,
            &welcome,
            &mut directory,
            NOW
        ))
        .err(),
        Some(CoreError::Codec)
    );
    // The rejection also returns the one-use KeyPackage to its provider.
    Space::join(&d.provider, &d.device, &welcome, &mut directory, NOW).unwrap();
}
