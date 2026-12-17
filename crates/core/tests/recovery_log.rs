//! Recovery reads a published device-list log that anyone may have written to. An invalid
//! entry must not stop it, and a valid one that matters must never be skipped (spec/02).

use gotthard_core::{
    account::{Account, BackfillOmission},
    decode_exact,
    device::Device,
    recovery::{
        complete_recovery, observe_recovery, open_immediate_seal, start_recovery,
        start_tenant_recovery,
    },
    roster::{
        escrow_release_allowed, DeviceRoster, PendingVeto, PendingVetoMessage, RecoverySigner,
        RecoverySignerKind, ReleaseDecision, RosterEntry, RosterView, ServerTime, SignedRoster,
        SignerKind, TenantAccountAccess, TenantHistoryRelease, TenantRecoveryPolicy,
        NEW_DEVICE_COOL_OFF_SECS, RECOVERY_DELAY_SECS,
    },
    space::SpaceRule,
    AccountId, CoreError, DeviceId, RecoveryCode, SecurityEvent, TimeSample, VecSink,
};
use gotthard_testkit::{
    recovery_history_seal_blob_key, recovery_seal_blob_key, sample, Attack, DeliveryServer,
    HonestServer, MaliciousServer, PublishRefusal, TestClient,
};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;
use tls_codec::Serialize;

#[allow(dead_code)]
#[path = "support/counting_crypto.rs"]
mod counting_crypto;
use counting_crypto::CountingCrypto;

/// The laptop removed the phone. The watch is still listed. All lists are in the log.
struct Fixture {
    server: HonestServer,
    laptop: TestClient,
    watch: TestClient,
    phone: TestClient,
    code: RecoveryCode,
    account: AccountId,
    now: TimeSample,
    chain: Vec<SignedRoster>,
}

fn fixture() -> Fixture {
    let mut server = HonestServer::default();
    let s = &mut server;
    let (mut laptop, code) = TestClient::first_device(s, sample(10));
    let phone = laptop.add_own_device(s, sample(20));
    let watch = laptop.add_own_device(s, sample(30));
    let now = sample(100 + 2 * NEW_DEVICE_COOL_OFF_SECS);
    // Otherwise the removal would still wait by the server's clock.
    s.set_server_time(ServerTime(now.wall_secs));
    laptop.revoke_device(s, phone.device.id, now).unwrap();
    // The watch commits the matching MLS Remove.
    let id = laptop.account.id();
    let mut group = MlsGroup::load(watch.p.storage(), &GroupId::from_slice(&id.0))
        .unwrap()
        .unwrap();
    let leaf = group
        .members()
        .find(|m| m.signature_key == phone.device.public_key())
        .unwrap()
        .index;
    let (remove, _, _) = group
        .remove_members(&watch.p, watch.device.signer(), &[leaf])
        .unwrap();
    s.post(id.0, wire(&remove));
    laptop.sync(s, now).unwrap();
    // A device makes new copies after its own commit. The watch posted its commit by hand above
    // and made none, so without this line the newest copy is from before the removal.
    laptop.checkpoint_history(s, now).unwrap();
    let chain: Vec<_> = laptop.account.roster().history().cloned().collect();
    assert_eq!(chain.len(), 4);
    assert!(!lists(chain.last().unwrap(), &phone.device));
    Fixture {
        account: laptop.device.account,
        server,
        laptop,
        watch,
        phone,
        code,
        now,
        chain,
    }
}

fn wire(value: &impl Serialize) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}

fn lists(list: &SignedRoster, device: &Device) -> bool {
    list.roster.devices.iter().any(|d| d.device == device.id)
}

fn sign(list: DeviceRoster, by: &Device) -> SignedRoster {
    list.sign(by.signer(), SignerKind::Device).unwrap()
}

impl Fixture {
    /// The content of a next version after list `parent`, with another recovery seal key.
    fn child(&self, parent: &SignedRoster) -> DeviceRoster {
        let mut next = parent.roster.clone();
        next.version += 1;
        next.prev = parent.hash(self.laptop.p.crypto()).unwrap();
        next.removals.clear();
        next.recovery_seal_key[0] ^= 1;
        next
    }

    /// The laptop removes the watch too. It is the last other device, so this waits 72 hours.
    fn remove_watch(&mut self) {
        let (s, laptop) = (&mut self.server, &mut self.laptop);
        laptop
            .revoke_device(s, self.watch.device.id, self.now)
            .unwrap();
        self.now = sample(self.now.wall_secs + RECOVERY_DELAY_SECS);
        s.set_server_time(ServerTime(self.now.wall_secs));
        let newest = laptop.account.roster().effective(self.now).clone();
        assert_eq!((newest.version, newest.devices.len()), (4, 1));
    }

    fn tip(&self) -> &SignedRoster {
        self.chain.last().unwrap()
    }

    fn done(&self) -> TimeSample {
        sample(self.now.wall_secs + RECOVERY_DELAY_SECS)
    }

    fn recover(&mut self) -> Result<TestClient, CoreError> {
        let done = self.done();
        TestClient::recover(&mut self.server, &self.code, self.account, self.now, done)
            .map(|(client, _)| client)
    }

    /// A thief with the printed code starts a recovery under the current list.
    fn attempt(&self) -> (SignedRoster, Device) {
        let p = &self.laptop.p;
        let thief = Device::generate(p, self.account).unwrap();
        let (list, _) = start_recovery(p, &self.code, &self.chain, &thief, self.now).unwrap();
        (list, thief)
    }

    fn veto(&self, of: &SignedRoster, by: &Device) -> PendingVetoMessage {
        let hash = of.hash(self.laptop.p.crypto()).unwrap();
        PendingVetoMessage {
            proposal: of.clone(),
            veto: PendingVeto::sign(hash, by).unwrap(),
        }
    }

    /// Store these as a dishonest server would, in any order and however late.
    fn publish(&mut self, lists: &[&SignedRoster]) {
        let raw: Vec<_> = lists.iter().map(|list| wire(*list)).collect();
        self.put(&raw);
    }

    fn post_veto(&mut self, of: &SignedRoster, by_phone: bool) {
        let by = if by_phone { &self.phone } else { &self.laptop };
        let message = self.veto(of, &by.device);
        self.put(&[]);
        self.server.post_veto(&message).unwrap();
    }

    /// Start on the good log. `before` and `after` are then in the log around the proposal, and
    /// `vetoes` in the veto channel.
    fn recover_with_updates(
        &mut self,
        before: &[SignedRoster],
        after: &[SignedRoster],
        vetoes: &[PendingVetoMessage],
    ) -> Result<Account, CoreError> {
        let p = Provider::new().unwrap();
        let device = Device::generate(&p, self.account).unwrap();
        let (proposal, _) = start_recovery(&p, &self.code, &self.chain, &device, self.now).unwrap();
        let raw = self
            .server
            .get_blob(&recovery_seal_blob_key(self.account))
            .unwrap();
        let seal = decode_exact(&raw).unwrap();
        let open = open_immediate_seal(&self.code, &seal, self.account, p.crypto()).unwrap();
        let mut view = observe_recovery(
            &self.chain,
            proposal.clone(),
            self.now,
            p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
        for veto in vetoes {
            // An app skips invalid ones. They still move the clock.
            let result =
                view.apply_pending_veto(veto, self.done(), p.crypto(), &mut VecSink::default());
            assert!(result.is_err());
        }
        // Nobody but the new device may sign a successor of the proposal.
        let under_proposal = [&self.laptop.device, &self.phone.device]
            .map(|by| sign(self.child(&proposal), by))
            .to_vec();
        let updates = [&under_proposal, before, &[proposal], &under_proposal, after].concat();
        complete_recovery(
            &p,
            &device,
            &mut view,
            &updates,
            &open.group_info,
            open.account_group,
            open.account_epoch,
            self.done(),
        )
        .map(|(account, _)| account)
    }

    /// Put entries at the end of the log without asking the server, as a dishonest one could.
    fn put(&mut self, lists: &[Vec<u8>]) {
        let mut log = self.server.rosters(self.account);
        log.extend_from_slice(lists);
        self.server.replace_rosters(self.account, log);
    }

    fn junk(&self) -> SignedRoster {
        self.invalid_lists().swap_remove(0).1
    }

    fn junk_veto(&self) -> PendingVetoMessage {
        let proposal = self.junk();
        let hash = proposal.hash(self.laptop.p.crypto()).unwrap();
        let veto = PendingVeto::sign(hash, &self.phone.device).unwrap();
        PendingVetoMessage { proposal, veto }
    }

    /// A valid change by the laptop that doesn't wait.
    fn ordinary(&self) -> SignedRoster {
        let mut next = self.child(self.tip());
        next.recovery_seal_key = self.tip().roster.recovery_seal_key.clone();
        sign(next, &self.laptop.device)
    }

    /// A list in a format this core doesn't know, under version `parent`.
    fn newer_format(&self, parent: usize, version: u64, by: &Device) -> SignedRoster {
        let mut list = self.child(&self.chain[parent]);
        list.version = version;
        list.version_tag += 1;
        sign(list, by)
    }

    /// Lists that nobody may accept and that prove nothing.
    fn invalid_lists(&self) -> Vec<(&'static str, SignedRoster)> {
        let stranger = Device::generate(&self.laptop.p, self.account).unwrap();
        let (watch, phone) = (&self.watch.device, &self.phone.device);
        let next = self.child(self.tip());
        let mut cases = Vec::new();

        let mut bad = sign(next.clone(), watch);
        bad.signature[0] ^= 1;
        cases.push(("bad signature", bad));
        let mut bad = sign(self.child(&self.chain[1]), watch);
        bad.signature[0] ^= 1;
        cases.push(("bad signature under an old list", bad));
        cases.push(("signed by the removed phone", sign(next.clone(), phone)));
        cases.push(("signed by a stranger", sign(next.clone(), &stranger)));

        for (name, by) in [
            ("unknown parent, removed phone", phone),
            ("unknown parent, stranger", &stranger),
        ] {
            let mut orphan = next.clone();
            orphan.prev = [9; 32];
            cases.push((name, sign(orphan.clone(), by)));
            orphan.version += 5;
            cases.push((name, sign(orphan, by)));
        }
        let mut orphan = next.clone();
        orphan.prev = [9; 32];
        let mut orphan = sign(orphan, watch);
        orphan.signature[0] ^= 1;
        cases.push(("unknown parent, bad signature", orphan));

        let mut reused = next.clone();
        reused.devices.push(RosterEntry {
            device: phone.id,
            signature_key: phone.public_key().to_vec(),
            added_at: self.now.wall_secs,
        });
        cases.push(("reused device ID", sign(reused, watch)));
        let mut twice = next.clone();
        twice.devices.push(twice.devices[0].clone());
        cases.push(("device listed twice", sign(twice, watch)));
        let mut skip = next.clone();
        skip.version += 1;
        cases.push(("known parent, wrong version", sign(skip, watch)));
        let mut other = next.clone();
        other.account.0[0] ^= 1;
        cases.push(("another account", sign(other, watch)));

        let mut genesis = self.chain[0].roster.clone();
        genesis.devices[0].signature_key = stranger.public_key().to_vec();
        cases.push(("another first list", sign(genesis, &stranger)));
        let mut unsupported = next;
        unsupported.version_tag += 1;
        cases.push(("newer format, removed phone", sign(unsupported, phone)));
        // Version 2 still listed the phone, so this signature is good.
        for version in [3, 99] {
            let list = self.newer_format(2, version, phone);
            cases.push(("newer format under a list with the removed phone", list));
        }
        cases
    }

    /// Lists that a listed device really signed, so that something is wrong or missing.
    fn telling_lists(&self) -> Vec<(&'static str, SignedRoster, CoreError)> {
        let (watch, phone) = (&self.watch.device, &self.phone.device);
        let next = self.child(self.tip());
        let mut orphan = next.clone();
        orphan.prev = [9; 32];
        let mut gap = orphan.clone();
        gap.version += 1;
        let mut newer_format = next.clone();
        newer_format.version_tag += 1;
        let tag = newer_format.version_tag;
        // The phone was listed in version 2, so this is a second valid version 3.
        let fork = sign(self.child(&self.chain[2]), phone);
        vec![
            (
                "two valid lists under one parent",
                fork,
                CoreError::RosterFork,
            ),
            (
                "a listed device knows another history",
                sign(orphan, watch),
                CoreError::RosterFork,
            ),
            (
                "a listed device signed after a list we miss",
                sign(gap, watch),
                CoreError::RosterChainMissing,
            ),
            (
                "a listed device signed in a newer format",
                sign(newer_format, watch),
                CoreError::UnsupportedVersion(tag),
            ),
        ]
    }
}

fn kind(result: Result<(), CoreError>) -> String {
    format!("{result:?}")
}

#[test]
fn invalid_published_lists_do_not_stop_recovery() {
    let count = fixture().invalid_lists().len();
    let mut failed = Vec::new();
    for i in 0..count {
        for first in [false, true] {
            let mut f = fixture();
            let (name, bad) = f.invalid_lists().swap_remove(i);
            if first {
                // The server decides about the order of the log.
                let mut log = f.server.rosters(f.account);
                log.insert(1, wire(&bad));
                f.server.replace_rosters(f.account, log);
            } else {
                f.put(&[wire(&bad)]);
            }
            match f.recover() {
                Ok(mut client) => {
                    let done = f.done();
                    let list = client.account.roster().effective(done).clone();
                    assert_eq!(list.version, f.tip().roster.version + 1, "{name}");
                    assert_eq!(list.devices.len(), 1, "{name}");
                    assert_eq!(list.devices[0].device, client.device.id, "{name}");
                }
                Err(err) => failed.push((name, first, err)),
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn unreadable_published_lists_do_not_stop_recovery() {
    let good = wire(fixture().tip());
    let mut extra = good.clone();
    extra.push(0);
    for raw in [
        vec![],
        vec![0xff; 40],
        good[..good.len() - 1].to_vec(),
        extra,
    ] {
        let mut f = fixture();
        f.put(&[raw]);
        f.recover().unwrap();
    }
}

/// An honest server may refuse lists that it can't read, but a dishonest one delivers them.
#[test]
fn recovery_copes_with_lists_that_only_a_malicious_server_delivers() {
    for listed in [false, true] {
        let mut s = MaliciousServer::default();
        let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
        let account = laptop.device.account;
        s.attack(Attack::DeliverLateObjects { account });
        let stranger = Device::generate(&laptop.p, account).unwrap();
        let tip = laptop.account.roster().history().last().unwrap().clone();
        let mut list = tip.roster.clone();
        list.version += 1;
        list.prev = tip.hash(laptop.p.crypto()).unwrap();
        list.version_tag += 1;
        let tag = list.version_tag;
        let by = if listed { &laptop.device } else { &stranger };
        let before = s.rosters(account).len();
        for raw in [vec![], vec![0xff; 40], wire(&sign(list, by))] {
            s.publish_roster(account, raw).unwrap();
        }
        assert_eq!(s.rosters(account).len(), before + 3);
        let (start, done) = (sample(20), sample(20 + RECOVERY_DELAY_SECS));
        let got = TestClient::recover(&mut s, &code, account, start, done).map(|_| ());
        // Only the list of a device that still has a say stops recovery.
        let expected = if listed {
            Err(CoreError::UnsupportedVersion(tag))
        } else {
            Ok(())
        };
        assert_eq!(kind(got), kind(expected), "{listed}");
    }
}

#[test]
fn invalid_updates_during_the_wait_do_not_stop_recovery() {
    let mut f = fixture();
    let bad: Vec<_> = f.invalid_lists().into_iter().map(|(_, l)| l).collect();
    for vetoes in [vec![], vec![f.junk_veto()]] {
        f.recover_with_updates(&bad, &[], &vetoes).unwrap();
        f.recover_with_updates(&[], &bad, &vetoes).unwrap();
    }
}

#[test]
fn telling_published_lists_still_stop_recovery() {
    for i in 0..fixture().telling_lists().len() {
        let mut f = fixture();
        let (name, list, expected) = f.telling_lists().swap_remove(i);
        // Invalid entries around it must not hide it.
        let bad = f.junk();
        // An honest server refuses the second of two valid lists, so this log is put in place.
        f.put(&[&bad, &list, &bad].map(wire));
        let got = kind(f.recover().map(|_| ()));
        assert_eq!(got, kind(Err(expected)), "{name}");
    }
}

#[test]
fn telling_updates_during_the_wait_still_stop_recovery() {
    let mut f = fixture();
    let mut lists: Vec<_> = f
        .telling_lists()
        .into_iter()
        .map(|(n, l, _)| (n, l))
        .collect();
    // A second version 3 is older than the list that recovery started from. Only the start
    // looks at those.
    let (_, old_fork) = lists.remove(0);
    lists.push(("a change that applies at once", f.ordinary()));
    let waiting = sign(f.child(f.tip()), &f.watch.device);
    lists.push(("another change that waits", waiting));
    for (name, list) in lists {
        for vetoes in [vec![], vec![f.junk_veto()]] {
            for log in [vec![list.clone()], vec![f.junk(), list.clone(), f.junk()]] {
                for before in [true, false] {
                    let (a, b) = if before {
                        (&log[..], &[][..])
                    } else {
                        (&[][..], &log[..])
                    };
                    let got = kind(f.recover_with_updates(a, b, &vetoes).map(|_| ()));
                    assert_eq!(got, kind(Err(CoreError::RosterFork)), "{name}, {before}");
                }
            }
        }
    }
    f.recover_with_updates(&[], &[old_fork], &[]).unwrap();
}

#[test]
fn a_newer_format_by_a_listed_device_stops_recovery_whatever_its_parent() {
    let newer_format = kind(Err(CoreError::UnsupportedVersion(
        fixture().tip().roster.version_tag + 1,
    )));
    for parent in 1..=3 {
        for version in [parent as u64 + 1, 99] {
            let mut f = fixture();
            // Version 1 doesn't list the watch yet.
            let by = if parent == 1 {
                &f.laptop.device
            } else {
                &f.watch.device
            };
            let list = f.newer_format(parent, version, by);
            f.put(&[wire(&list)]);
            assert_eq!(kind(f.recover().map(|_| ())), newer_format, "{parent}");
            // During the wait, versions up to the one that recovery started from are old.
            let got = kind(f.recover_with_updates(&[], &[list], &[]).map(|_| ()));
            let expected = match version {
                99 => Err(CoreError::RosterChainMissing),
                4 => Err(CoreError::RosterFork),
                _ => Ok(()),
            };
            assert_eq!(got, kind(expected), "{parent}, {version}");
        }
    }
}

#[test]
fn a_newer_format_by_a_device_that_the_last_recovery_replaced_stops_recovery() {
    // The log can't show whether that recovery already took effect. While it waits, the laptop
    // can still cancel it.
    let f = fixture();
    let p = &f.laptop.p;
    let device = Device::generate(p, f.account).unwrap();
    let (proposal, _) = start_recovery(p, &f.code, &f.chain, &device, f.now).unwrap();
    let read = |list: SignedRoster| {
        let log = [&f.chain[..], &[proposal.clone(), list]].concat();
        RosterView::settled_chain(&log, f.account, p.crypto()).map(|_| ())
    };
    let list = f.newer_format(3, 4, &f.laptop.device);
    let tag = list.roster.version_tag;
    assert_eq!(read(list), Err(CoreError::UnsupportedVersion(tag)));
    assert_eq!(read(f.newer_format(2, 3, &f.phone.device)), Ok(()));
}

#[test]
fn a_valid_veto_behind_junk_still_stops_recovery() {
    let f = fixture();
    let p = Provider::new().unwrap();
    let device = Device::generate(&p, f.account).unwrap();
    let (proposal, _) = start_recovery(&p, &f.code, &f.chain, &device, f.now).unwrap();
    let hash = proposal.hash(p.crypto()).unwrap();
    let good = PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(hash, &f.laptop.device).unwrap(),
    };
    let mut sink = VecSink::default();
    let mut view =
        observe_recovery(&f.chain, proposal.clone(), f.now, p.crypto(), &mut sink).unwrap();
    assert!(view
        .apply_pending_veto(&f.junk_veto(), f.now, p.crypto(), &mut sink)
        .is_err());
    view.apply_pending_veto(&good, f.now, p.crypto(), &mut sink)
        .unwrap();
    let behind_junk = [f.flood(), vec![proposal.clone()]].concat();
    for updates in [vec![proposal], behind_junk] {
        let got = complete_recovery(
            &p,
            &device,
            &mut view.clone(),
            &updates,
            &[],
            f.laptop.account.id(),
            0,
            f.done(),
        );
        assert_eq!(kind(got.map(|_| ())), kind(Err(CoreError::PendingVetoed)));
    }
}

#[test]
fn a_valid_newer_list_is_the_start_of_recovery() {
    let mut f = fixture();
    let newer = f.ordinary();
    for (list, honest) in [(&f.junk(), false), (&newer, true), (&f.junk(), false)] {
        let raw = wire(list);
        let stored = if honest {
            f.server.publish_roster(f.account, raw)
        } else {
            f.server.publish_unverified_roster(f.account, raw)
        };
        assert_eq!(stored, Ok(()));
    }
    let mut client = f.recover().unwrap();
    let list = client.account.roster().effective(f.done()).clone();
    assert_eq!(list.version, newer.roster.version + 1);
}

/// The laptop answers only after the recovery took effect. An honest server refuses both its
/// list and its veto, so the next recovery isn't blocked.
#[test]
fn a_late_rival_and_a_late_veto_do_not_block_the_next_recovery() {
    let mut f = fixture();
    let (start, done) = (f.now, f.done());
    let (mut first, code) =
        TestClient::recover(&mut f.server, &f.code, f.account, start, done).unwrap();
    let proposal = first.account.roster().history().last().unwrap().clone();
    assert_eq!(proposal.signer_kind, SignerKind::Recovery);

    let late = Err(PublishRefusal::AlreadyTookEffect);
    assert_eq!(
        f.server.publish_roster(f.account, wire(&f.ordinary())),
        late
    );
    let hash = proposal.hash(f.laptop.p.crypto()).unwrap();
    let veto = PendingVeto::sign(hash, &f.laptop.device).unwrap();
    assert_eq!(
        f.server.post_veto(&PendingVetoMessage { proposal, veto }),
        late
    );

    // The recovered phone published a change of its own. The server counts the next 72 hours only
    // once that one is in effect.
    let again = sample(done.wall_secs + RECOVERY_DELAY_SECS + 1);
    let end = sample(again.wall_secs + RECOVERY_DELAY_SECS);
    let (mut next, _) = TestClient::recover(&mut f.server, &code, f.account, again, end).unwrap();
    let list = next.account.roster().effective(end).clone();
    assert_eq!(list.version, f.tip().roster.version + 3);
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.devices[0].device, next.device.id);
}

#[test]
fn a_flood_of_invalid_lists_does_not_stop_recovery() {
    let mut f = fixture();
    let bad: Vec<_> = f.invalid_lists().into_iter().map(|(_, l)| l).collect();
    let flood: Vec<_> = bad.iter().cycle().take(6_000).cloned().collect();
    f.recover_with_updates(&flood, &[], &[]).unwrap();
    let crypto = f.laptop.p.crypto();
    let log = [&f.chain[..1], &flood, &f.chain[1..]].concat();
    let read = |log: &[SignedRoster]| RosterView::settled_chain(log, f.account, crypto);
    assert_eq!(read(&log).as_ref(), Ok(&f.chain));
}

/// More than the 16,384 entries that once were the limit.
const FLOOD: usize = 20_000;

impl Fixture {
    /// Distinct invalid lists under `parent` that the still listed watch really signed. Each one
    /// adds a device with a new ID, so its check walks the whole chain. Only then does it fail,
    /// because it gives the laptop another key.
    fn signed_junk(&self, parent: &SignedRoster, count: usize) -> Vec<SignedRoster> {
        let mut list = self.child(parent);
        let laptop = self.laptop.device.id;
        let swapped = list.devices.iter_mut().find(|d| d.device == laptop);
        swapped.unwrap().signature_key[0] ^= 1;
        let mut new = list.devices[0].clone();
        new.signature_key[1] ^= 1;
        list.devices.push(new);
        let next = |i: usize| {
            let id = &mut list.devices.last_mut().unwrap().device.0;
            id[..8].copy_from_slice(&i.to_be_bytes());
            sign(list.clone(), &self.watch.device)
        };
        (0..count).map(next).collect()
    }

    /// Anyone can post most of these. A stolen phone that is still listed signed the rest.
    fn flood(&self) -> Vec<SignedRoster> {
        let stranger = Device::generate(&self.laptop.p, self.account).unwrap();
        let mut junk = self.signed_junk(self.tip(), 100);
        junk.resize(FLOOD, sign(self.child(self.tip()), &stranger));
        junk
    }
}

/// Anyone who can post, and a stolen phone that is still listed, may fill the log. Recovery
/// works anyway, and the server's check before releasing the old history agrees.
#[test]
fn a_full_log_does_not_block_recovery() {
    let mut f = fixture();
    let flood = f.flood();
    f.recover_with_updates(&flood, &[], &[]).unwrap();
    f.recover_with_updates(&[], &flood, &[]).unwrap();

    let p = Provider::new().unwrap();
    let device = Device::generate(&p, f.account).unwrap();
    let (proposal, _) = start_recovery(&p, &f.code, &f.chain, &device, f.now).unwrap();
    let hash = proposal.hash(p.crypto()).unwrap();
    let log = [&f.chain[..], &flood, &[proposal]].concat();
    let (since, now) = (ServerTime(0), ServerTime(RECOVERY_DELAY_SECS));
    assert_eq!(
        escrow_release_allowed(f.account, &log, &[], hash, since, now, p.crypto()),
        ReleaseDecision::Release
    );

    f.put(&flood.iter().map(wire).collect::<Vec<_>>());
    f.recover().unwrap();
}

#[test]
fn what_matters_is_found_behind_a_full_log() {
    let mut f = fixture();
    let flood = f.flood();
    let read = |log: &[SignedRoster]| {
        RosterView::settled_chain(log, f.account, f.laptop.p.crypto()).map(|_| ())
    };
    for (name, list, expected) in f.telling_lists() {
        for log in [
            [&f.chain[..], &flood, std::slice::from_ref(&list)].concat(),
            [&[list], &flood[..], &f.chain[..]].concat(),
        ] {
            assert_eq!(read(&log), Err(expected.clone()), "{name}");
        }
    }
    let newer_format = f.newer_format(3, 4, &f.watch.device);
    for list in [f.ordinary(), newer_format] {
        let updates = [&flood[..], &[list]].concat();
        let got = f.recover_with_updates(&[], &updates, &[]).map(|_| ());
        assert_eq!(kind(got), kind(Err(CoreError::RosterFork)));
    }
}

/// The server decides about the order. Each entry costs a few signature checks at most, in any
/// order: one for a first list, one or two as a next list, and the same again for a conflict.
#[test]
fn the_order_of_a_full_log_does_not_matter() {
    let f = fixture();
    let crypto = CountingCrypto::new(f.laptop.p.crypto());
    let junk = f.signed_junk(f.tip(), 200);
    let ordered = [&f.chain[..], &junk].concat();
    let junk_first = [&junk[..], &f.chain].concat();
    let between: Vec<_> = f
        .chain
        .iter()
        .flat_map(|l| [&junk[..], std::slice::from_ref(l)].concat())
        .collect();
    for mut log in [ordered, junk_first, between] {
        for _ in 0..2 {
            crypto.reset();
            let read = RosterView::settled_chain(&log, f.account, &crypto);
            assert_eq!(read.as_ref(), Ok(&f.chain));
            assert!(
                crypto.verify_sigs() <= 5 * log.len(),
                "{}",
                crypto.verify_sigs()
            );
            log.reverse();
        }
    }
}

/// Prints the time for up to 100,000 of the dearest invalid entries, after a chain of any length
/// and in the worst order, and for the same entries during the wait.
#[test]
#[ignore = "measurement: run with --release -- --ignored --nocapture"]
fn time_to_read_a_full_log() {
    let f = fixture();
    let p = &f.laptop.p;
    let mut long = f.chain.clone();
    while long.len() < gotthard_core::MAX_HISTORY_WALK {
        let next = sign(f.child(long.last().unwrap()), &f.watch.device);
        long.push(next);
    }
    for chain in [&f.chain, &long] {
        let device = Device::generate(p, f.account).unwrap();
        let (proposal, _) = start_recovery(p, &f.code, chain, &device, f.now).unwrap();
        let sink = &mut VecSink::default();
        let start = observe_recovery(chain, proposal, f.now, p.crypto(), sink).unwrap();
        let mut reversed = chain.clone();
        reversed.reverse();
        for count in [0, 25_000, 50_000, 100_000] {
            let what = format!("{} versions, {count} invalid entries", chain.len());
            let junk = f.signed_junk(chain.last().unwrap(), count);
            for (order, log) in [
                ("in order", [&chain[..], &junk].concat()),
                ("reversed", [&junk[..], &reversed].concat()),
            ] {
                let clock = std::time::Instant::now();
                let read = RosterView::settled_chain(&log, f.account, p.crypto());
                let time = clock.elapsed();
                assert_eq!(read.as_ref(), Ok(chain));
                println!("{what}, {order}: {time:.2?}");
            }
            let (view, id) = (&mut start.clone(), f.laptop.account.id());
            let clock = std::time::Instant::now();
            // Too early, so this only reads the updates.
            let got = complete_recovery(p, &device, view, &junk, &[], id, 0, f.now).map(|_| ());
            let time = clock.elapsed();
            assert!(matches!(
                got,
                Err(CoreError::RecoveryNotYetEffective { .. })
            ));
            println!("{what}, during the wait: {time:.2?}");
        }
    }
}

#[test]
fn an_older_log_is_still_detected() {
    use gotthard_core::AdmissionReason::KeyNotInRoster;
    // The server cuts the log short. The account group and the seals show it.
    for (keep, expected) in [
        (1, CoreError::AdmissionDenied(KeyNotInRoster)),
        (2, CoreError::AdmissionDenied(KeyNotInRoster)),
        (3, CoreError::RemovalSealNotEscrowed),
    ] {
        let mut f = fixture();
        let mut log: Vec<_> = f.chain[..keep].iter().map(wire).collect();
        log.push(wire(&f.junk()));
        f.server.replace_rosters(f.account, log);
        let got = kind(f.recover().map(|_| ()));
        assert_eq!(got, kind(Err(expected)), "{keep} of 4");
    }
}

/// The newest copy is from after the removal. The server then hides that list, or that list and
/// one more. The copy has no entry for the phone, which the shown list still names.
#[test]
fn a_copy_that_is_newer_than_the_list_raises_the_alarm() {
    for one_more in [false, true] {
        let mut f = fixture();
        if one_more {
            f.remove_watch();
        }
        if one_more {
            f.laptop.checkpoint_history(&mut f.server, f.now).unwrap();
        }
        let log = f.chain[..3].iter().map(wire).collect();
        f.server.replace_rosters(f.account, log);
        let (s, done) = (&mut f.server, sample(f.now.wall_secs + RECOVERY_DELAY_SECS));
        let (mut new, _) =
            TestClient::recover_before_backfill(s, &f.code, f.account, f.now, done).unwrap();
        // On every sync, not only once.
        for at in [done, sample(done.wall_secs + RECOVERY_DELAY_SECS)] {
            let mut events = VecSink::default();
            let told = new.sync_with_events(s, at, &mut events).map(|_| ());
            assert_eq!(kind(told), kind(Err(CoreError::RemovalSealNotEscrowed)));
            let alarm = |e: &SecurityEvent| matches!(e, SecurityEvent::DeviceListMismatch { .. });
            assert!(events.0.iter().any(alarm));
        }
    }
}

/// The limit of that alarm. The laptop also removes the watch and is lost before it uploads a new
/// copy. Until another device makes one, the newest copy fits the list from before the removal,
/// so the server can hide the removal and nobody hears of it. Anna's new list still names only
/// her new device, and the watch gets no proof.
#[test]
fn limit_a_removal_can_be_hidden_until_a_device_makes_a_copy_after_it() {
    let mut f = fixture();
    let watch = f.watch.device.id;
    let log = f.server.rosters(f.account);
    f.remove_watch();
    f.server.replace_rosters(f.account, log);
    let mut new = f.recover().unwrap();
    assert_eq!(
        new.backfill_omissions.get(&watch),
        Some(&BackfillOmission::NotInCopy)
    );
    let newest = new.account.roster().history().last().unwrap().clone();
    assert_eq!(newest.roster.devices.len(), 1);
    assert!(lists(&newest, &new.device));
}

/// The copy names a device that no shown list has. Recovery stops before it publishes anything on
/// top of the shortened list.
#[test]
fn a_copy_with_an_unlisted_device_stops_recovery_before_it_is_published() {
    for keep in [1, 2] {
        let mut f = fixture();
        let log: Vec<_> = f.chain[..keep].iter().map(wire).collect();
        f.server.replace_rosters(f.account, log.clone());
        let stopped = Err(CoreError::AdmissionDenied(
            gotthard_core::AdmissionReason::KeyNotInRoster,
        ));
        assert_eq!(kind(f.recover().map(|_| ())), kind(stopped));
        assert_eq!(f.server.rosters(f.account), log);
    }
}

/// The honest case that looks the same: the laptop adds a tablet, and both are lost before the
/// new copy is stored. The app says so on every sync, and the old message still comes back.
#[test]
fn a_device_that_is_newer_than_the_copy_does_not_hold_back_the_others() {
    let mut s = HonestServer::default();
    let (mut laptop, code) = TestClient::first_device(&mut s, sample(10));
    let space = laptop.create_space(&mut s, SpaceRule::default());
    let old = laptop.post_item(&mut s, space, b"old");
    laptop.checkpoint_history(&mut s, sample(11)).unwrap();
    let account = laptop.device.account;
    let copies = [
        recovery_seal_blob_key(account),
        recovery_history_seal_blob_key(account),
    ]
    .map(|name| (name.clone(), s.get_blob(&name).unwrap()));
    let tablet = laptop.add_own_device(&mut s, sample(20)).device.id;
    for (name, copy) in copies {
        s.put_blob(name, copy);
    }
    drop(laptop);
    let (start, done) = (sample(1_000), sample(1_000 + RECOVERY_DELAY_SECS));
    let (mut new, _) =
        TestClient::recover_before_backfill(&mut s, &code, account, start, done).unwrap();
    // Every day, also while the new list waits for its 72 hours.
    let days = (0..=4).map(|day| sample(done.wall_secs + day * 86_400));
    for at in days {
        let told = new.sync(&mut s, at).map(|_| ());
        assert_eq!(kind(told), kind(Err(CoreError::RemovalSealNotEscrowed)));
        assert_eq!(
            new.backfill_omissions.get(&tablet),
            Some(&BackfillOmission::ListMismatch)
        );
    }
    // The tablet's list doesn't fit, so the release is kept for a better copy.
    assert!(new.still_searching());
    assert_eq!(new.read_item(&mut s, space, old).unwrap(), b"old");
}

#[test]
fn a_log_without_a_valid_start_is_refused() {
    let f = fixture();
    let crypto = f.laptop.p.crypto();
    let read = |log: &[SignedRoster], account| RosterView::settled_chain(log, account, crypto);
    assert_eq!(read(&f.chain, f.account).as_ref(), Ok(&f.chain));
    let mut twice = f.chain.clone();
    twice.extend(f.chain.clone());
    twice.reverse();
    assert_eq!(read(&twice, f.account).as_ref(), Ok(&f.chain));
    let missing = Err(CoreError::RosterChainMissing);
    assert_eq!(read(&[], f.account), missing);
    assert_eq!(read(&f.chain, AccountId([9; 32])), missing);
    assert_eq!(read(&f.chain[1..], f.account), missing);
}

const MISSING: Result<(), PublishRefusal> = Err(PublishRefusal::ParentMissing);
const INVALID: Result<(), PublishRefusal> = Err(PublishRefusal::DoesNotVerify);

#[test]
fn an_honest_server_refuses_lists_that_do_not_verify() {
    let mut f = fixture();
    let before = f.server.all_stored_bytes();
    // A first list of its own, signed by a device that is still listed.
    let mut first = f.chain[0].roster.clone();
    first.devices[0].signature_key = f.watch.device.public_key().to_vec();
    first.devices[0].device = f.watch.device.id;
    let mut lists = f.invalid_lists();
    lists.push(("first list by the watch", sign(first, &f.watch.device)));
    for (name, list) in &lists {
        let expected = if name.starts_with("unknown parent") {
            MISSING
        } else if name.starts_with("newer format") {
            Err(PublishRefusal::UnknownFormat)
        } else {
            INVALID
        };
        for _ in 0..2 {
            let got = f.server.publish_roster(f.account, wire(list));
            assert_eq!(got, expected, "{name}");
        }
    }
    assert_eq!(f.server.all_stored_bytes(), before);
    f.recover().unwrap();

    // A server that holds nothing for an account takes only that account's first list.
    let mut empty = HonestServer::default();
    let mut other = f.account;
    other.0[0] ^= 1;
    let first = wire(&f.chain[0]);
    assert_eq!(empty.publish_roster(other, first.clone()), INVALID);
    let second = empty.publish_roster(f.account, wire(&f.chain[1]));
    assert_eq!(second, MISSING);
    assert_eq!(empty.publish_roster(f.account, first), Ok(()));
}

/// The watch is stolen but still listed. It signs a list whose parent it invented.
#[test]
fn an_invented_parent_cannot_stop_a_recovery() {
    for honest in [true, false] {
        let mut f = fixture();
        for version in [1, 4, 5, 90] {
            let mut list = f.child(f.tip());
            (list.version, list.prev) = (version, [9; 32]);
            let raw = wire(&sign(list, &f.watch.device));
            if honest {
                assert_eq!(f.server.publish_roster(f.account, raw), MISSING);
            } else {
                let got = f.server.publish_unverified_roster(f.account, raw);
                assert_eq!(got, Ok(()));
            }
        }
        let got = f.recover().map(|_| ());
        // Phones have to stop there, because a real list could be missing.
        assert_eq!(got.is_ok(), honest, "{got:?}");
    }
}

/// Two honest changes arrive in the wrong order. The sender learns which one to send first, and
/// the same bytes are then accepted.
#[test]
fn a_list_that_arrives_before_its_parent_is_accepted_later() {
    for restart in [false, true] {
        let mut f = fixture();
        let first = f.ordinary();
        let mut second = f.child(&first);
        second.recovery_seal_key = first.roster.recovery_seal_key.clone();
        let second = sign(second, &f.watch.device);
        assert_eq!(f.server.publish_roster(f.account, wire(&second)), MISSING);
        assert_eq!(f.server.rosters(f.account).len(), 4);
        if restart {
            f.server.restart();
        }
        for list in [&first, &second, &second] {
            assert_eq!(f.server.publish_roster(f.account, wire(list)), Ok(()));
        }
        assert_eq!(
            f.server.rosters(f.account)[4..],
            [wire(&first), wire(&second)]
        );
        f.recover().unwrap();
    }
}

/// The server never received the laptop's last changes. With its next one, the laptop sends
/// them again by itself.
#[test]
fn a_device_sends_the_missing_lists_again() {
    for kept in 1..4 {
        let mut f = fixture();
        let mut log = f.server.rosters(f.account);
        log.truncate(kept);
        f.server.replace_rosters(f.account, log);
        let change = f
            .laptop
            .revoke_device(&mut f.server, f.watch.device.id, f.now)
            .unwrap();
        let all = [&f.chain[..], &[change]].concat();
        let all: Vec<_> = all.iter().map(wire).collect();
        assert_eq!(f.server.rosters(f.account), all, "{kept} lists kept");
    }
}

/// A dishonest server claims every time that something is missing. The device gives up.
#[test]
fn a_device_does_not_send_lists_forever() {
    let mut s = MaliciousServer::default();
    let (mut laptop, _) = TestClient::first_device(&mut s, sample(10));
    let phone = laptop.add_own_device(&mut s, sample(20));
    let account = laptop.device.account;
    let before = s.rosters(account);
    s.attack(Attack::ClaimParentMissing { account });
    let got = laptop.revoke_device(&mut s, phone.device.id, sample(30));
    assert_eq!(got.err(), Some(CoreError::RosterChainMissing));
    assert_eq!(s.rosters(account), before);
}

#[test]
fn a_stopped_recovery_attempt_does_not_block_a_later_one() {
    for case in 0..4 {
        let mut f = fixture();
        let (attempt, thief) = f.attempt();
        let change = f.ordinary();
        // The thief tries again, and signs a next version of the stopped list.
        let (again, _) = f.attempt();
        let mut child = f.child(&attempt);
        child.recovery_seal_key = attempt.roster.recovery_seal_key.clone();
        let child = sign(child, &thief);
        match case {
            0 => f.publish(&[&attempt, &change]),
            1 => f.publish(&[&change, &attempt]),
            2 => f.publish(&[&attempt, &again, &change]),
            _ => f.publish(&[&attempt, &child, &change, &again]),
        }
        f.post_veto(&attempt, false);

        // The new recovery still waits the full 72 hours.
        let early = sample(f.now.wall_secs + RECOVERY_DELAY_SECS - 1);
        let mut server = std::mem::take(&mut f.server);
        let got = TestClient::recover(&mut server, &f.code, f.account, f.now, early).map(|_| ());
        assert!(
            matches!(got, Err(CoreError::RecoveryNotYetEffective { .. })),
            "{case}: {got:?}"
        );
    }
    for case in 0..2 {
        let mut f = fixture();
        let (attempt, thief) = f.attempt();
        let change = f.ordinary();
        if case == 0 {
            f.publish(&[&attempt, &change]);
        } else {
            f.publish(&[&change, &attempt]);
        }
        f.post_veto(&attempt, false);
        let mut client = f.recover().unwrap();
        let done = f.done();
        let view = client.account.roster();
        assert_eq!(view.effective(done).version, change.roster.version + 1);
        assert!(view.history().any(|list| list == &change));
        assert!(!view.history().any(|list| lists(list, &thief)));
    }
}

#[test]
fn only_a_valid_veto_settles_which_list_counts() {
    for case in 0..6 {
        let mut f = fixture();
        let (attempt, _) = f.attempt();
        let change = f.ordinary();
        f.publish(&[&attempt, &change]);
        match case {
            0 => {}
            // The phone was removed before.
            1 => f.post_veto(&attempt, true),
            2 => f.post_veto(&change, false),
            // Vetoing a device's change says nothing about the recovery attempt.
            3 => {
                let waiting = sign(f.child(f.tip()), &f.watch.device);
                f.post_veto(&waiting, false);
            }
            // Someone forges the laptop's veto.
            4 => {
                let mut forged = f.veto(&attempt, &f.laptop.device);
                forged.veto.sig[0] ^= 1;
                f.server.post_veto(&forged).unwrap();
            }
            // A veto under another list.
            _ => {
                let old = f.chain[3].clone();
                f.post_veto(&old, false);
            }
        }
        let got = kind(f.recover().map(|_| ()));
        assert_eq!(got, kind(Err(CoreError::RosterFork)), "{case}");
    }
}

#[test]
fn a_stopped_attempt_without_a_later_change_still_blocks_recovery() {
    // Spec/02: after a veto, no recovery under the same list may take effect. Only another
    // change allows the next one, so leaving the attempt out here wouldn't help.
    let mut f = fixture();
    let (attempt, _) = f.attempt();
    f.publish(&[&attempt]);
    f.post_veto(&attempt, false);
    let got = kind(f.recover().map(|_| ()));
    assert_eq!(got, kind(Err(CoreError::RecoveryKeyMismatch)));
}

#[test]
fn a_late_veto_does_not_undo_a_recovery_that_took_effect() {
    let mut f = fixture();
    let done = f.done();
    let change = f.ordinary();
    let (mut client, code) =
        TestClient::recover(&mut f.server, &f.code, f.account, f.now, done).unwrap();
    let recovered = client.account.roster().history().last().unwrap().clone();
    // The stolen laptop was listed before, so its veto and its rival list are both valid.
    f.post_veto(&recovered, false);
    let log = f.server.rosters(f.account);
    let later = sample(done.wall_secs + RECOVERY_DELAY_SECS);
    // In the second rival, the laptop copies the public keys of the owner's new code.
    let mut copied = change.roster.clone();
    copied.recovery_signers = recovered.roster.recovery_signers.clone();
    copied.recovery_seal_key = recovered.roster.recovery_seal_key.clone();
    let copied = sign(copied, &f.laptop.device);
    let mut errors = Vec::new();
    for rival in [change, copied] {
        f.server.replace_rosters(f.account, log.clone());
        f.publish(&[&rival]);
        let got = TestClient::recover(&mut f.server, &code, f.account, done, later);
        errors.push(got.map(|_| ()).unwrap_err());
    }
    assert_eq!(errors, [CoreError::RosterFork, CoreError::RosterFork]);
}

#[test]
fn a_stopped_attempt_is_skipped_only_for_the_code_that_still_fits() {
    let f = fixture();
    let p = &f.laptop.p;
    let crypto = p.crypto();
    let veto = |proposal: &SignedRoster| PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(proposal.hash(crypto).unwrap(), &f.laptop.device).unwrap(),
    };
    let read = |log: &[SignedRoster], vetoes: &[PendingVetoMessage], code: &RecoveryCode| {
        RosterView::settled_chain_for_code(log, vetoes, code, f.account, crypto)
    };
    let fork = Err(CoreError::RosterFork);
    let thief = Device::generate(p, f.account).unwrap();
    let (attempt, new_code) = start_recovery(p, &f.code, &f.chain, &thief, f.now).unwrap();
    let vetoes = [veto(&attempt)];
    let change = f.ordinary();
    let good = [&f.chain[..], std::slice::from_ref(&change)].concat();
    let log = [&good[..], std::slice::from_ref(&attempt)].concat();
    assert_eq!(read(&log, &vetoes, &f.code).as_ref(), Ok(&good));
    // Had that recovery taken effect, its owner would hold the new code.
    assert_eq!(read(&log, &vetoes, &new_code), fork);
    // Without the code nothing settles it.
    assert_eq!(RosterView::settled_chain(&log, f.account, crypto), fork);
    // The owner replaces the code after the veto.
    let (with_code, next_code) = start_recovery(p, &f.code, &good, &thief, f.now).unwrap();
    let mut replaced = f.child(&change);
    replaced.recovery_signers = with_code.roster.recovery_signers;
    replaced.recovery_seal_key = with_code.roster.recovery_seal_key;
    let replaced = sign(replaced, &f.laptop.device);
    let newer = [&log[..], std::slice::from_ref(&replaced)].concat();
    let settled = [&good[..], std::slice::from_ref(&replaced)].concat();
    assert_eq!(read(&newer, &vetoes, &next_code).as_ref(), Ok(&settled));
    assert_eq!(read(&newer, &vetoes, &f.code), fork);
    // The same key in a list built on the attempt: nobody can tell which came first.
    let mut copy = f.child(&attempt);
    copy.recovery_signers = replaced.roster.recovery_signers.clone();
    let valid = sign(copy.clone(), &thief);
    assert_eq!(
        read(&[&newer[..], &[valid]].concat(), &vetoes, &next_code),
        fork
    );
    // Only a key on the list before it can cause that.
    let invalid = sign(copy, &f.phone.device);
    // Nor can an attempt that names the code's key without its signature.
    let mut forged = attempt.clone();
    forged.roster.recovery_signers = replaced.roster.recovery_signers.clone();
    for junk in [invalid, forged] {
        let got = read(&[&newer[..], &[junk]].concat(), &vetoes, &next_code);
        assert_eq!(got.as_ref(), Ok(&settled));
    }
    // Two changes by devices are still a conflict.
    let other = sign(f.child(f.tip()), &f.watch.device);
    let two = [&log[..], &[other]].concat();
    assert_eq!(read(&two, &vetoes, &f.code), fork);
    // A late veto alone never hides a recovery, whichever code is asked for.
    let alone = [&f.chain[..], std::slice::from_ref(&attempt)].concat();
    for code in [&f.code, &new_code] {
        assert_eq!(read(&alone, &vetoes, code).as_ref(), Ok(&alone));
    }
    // Junk vetoes don't hide a good one, however many there are.
    let mut forged = veto(&attempt);
    forged.veto.sig[0] ^= 1;
    let mut newer = veto(&attempt);
    newer.proposal.roster.version_tag += 1;
    let junk = [vec![f.junk_veto(); FLOOD], vec![forged, newer]].concat();
    let many = [junk, vetoes.to_vec()].concat();
    assert_eq!(read(&log, &many, &f.code).as_ref(), Ok(&good));
}

#[test]
fn an_outdated_code_does_not_show_that_a_recovery_took_effect() {
    // The limit that remains (spec/02): the owner recovered, the stolen laptop then added a late
    // veto and a rival list, and the owner types the old code.
    let mut f = fixture();
    let done = f.done();
    let change = f.ordinary();
    let (mut client, code) =
        TestClient::recover(&mut f.server, &f.code, f.account, f.now, done).unwrap();
    let recovered = client.account.roster().history().last().unwrap().clone();
    f.post_veto(&recovered, false);
    f.publish(&[&change]);
    let hash = recovered.hash(f.laptop.p.crypto()).unwrap();
    let vetoes = [PendingVetoMessage {
        proposal: recovered.clone(),
        veto: PendingVeto::sign(hash, &f.laptop.device).unwrap(),
    }];
    let rival = [&f.chain[..], std::slice::from_ref(&change)].concat();
    let log = [&rival[..], std::slice::from_ref(&recovered)].concat();
    let read = |code| {
        let crypto = f.laptop.p.crypto();
        RosterView::settled_chain_for_code(&log, &vetoes, code, f.account, crypto)
    };
    assert_eq!(read(&code), Err(CoreError::RosterFork));
    assert_eq!(read(&f.code).as_ref(), Ok(&rival));
    // An honest server holds only the seal for the new code, so recovery stops there.
    let later = sample(done.wall_secs + RECOVERY_DELAY_SECS);
    let got = TestClient::recover(&mut f.server, &f.code, f.account, done, later).map(|_| ());
    assert_eq!(got, Err(CoreError::RecoveryKeyMismatch));
}

#[test]
fn a_veto_never_settles_a_conflict_with_an_admin_recovery() {
    // An admin recovery keeps the code, so the code can't show whether it took effect.
    let f = fixture();
    let p = &f.laptop.p;
    let crypto = p.crypto();
    let tenant = Device::generate(p, f.account).unwrap();
    let fresh = Device::generate(p, f.account).unwrap();
    let mut with_tenant = f.ordinary().roster;
    with_tenant.recovery_signers.push(RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: tenant.public_key().to_vec(),
        threshold: 1,
        tenant_policy: Some(TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: TenantAccountAccess::Delayed,
            history: TenantHistoryRelease::AfterDelay,
        }),
    });
    with_tenant.tenant_seal_key = Some(vec![2; 1216]);
    let parent = sign(with_tenant, &f.laptop.device);
    let chain = [&f.chain[..], std::slice::from_ref(&parent)].concat();
    let admin = start_tenant_recovery(p, tenant.signer(), &chain, &fresh, f.now).unwrap();
    let (attempt, _) = start_recovery(p, &f.code, &chain, &fresh, f.now).unwrap();
    let veto = |proposal: &SignedRoster| PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto::sign(proposal.hash(crypto).unwrap(), &f.laptop.device).unwrap(),
    };
    let mut change = f.child(&parent);
    change.recovery_seal_key = parent.roster.recovery_seal_key.clone();
    let change = sign(change, &f.laptop.device);
    let read = |added: &[&SignedRoster], vetoes: &[PendingVetoMessage]| {
        let added = added.iter().map(|list| (*list).clone());
        let log: Vec<_> = chain.iter().cloned().chain(added).collect();
        RosterView::settled_chain_for_code(&log, vetoes, &f.code, f.account, crypto).map(|_| ())
    };
    let fork = Err(CoreError::RosterFork);
    assert_eq!(read(&[&change], &[]), Ok(()));
    assert_eq!(read(&[&admin, &change], &[veto(&admin)]), fork);
    // Even next to a stopped attempt with the code.
    let vetoes = [veto(&attempt), veto(&admin)];
    assert_eq!(read(&[&attempt, &change], &vetoes), Ok(()));
    assert_eq!(read(&[&attempt, &admin, &change], &vetoes), fork);
    // An admin recovery is no change by a device either.
    assert_eq!(read(&[&attempt, &admin], &vetoes), fork);
}

/// The same with an honest server, which refuses what comes too late.
#[test]
fn the_latest_code_works_after_a_stopped_attempt_and_the_old_one_does_not() {
    let mut f = fixture();
    let (attempt, _) = f.attempt();
    let (again, _) = f.attempt();
    let change = f.ordinary();
    let late = Err(PublishRefusal::AlreadyTookEffect);
    assert_eq!(f.server.publish_roster(f.account, wire(&attempt)), Ok(()));
    let stop = f.veto(&attempt, &f.laptop.device);
    assert_eq!(f.server.post_veto(&stop), Ok(()));
    assert_eq!(f.server.publish_roster(f.account, wire(&change)), Ok(()));
    // A recovery under the stopped list is refused as such, before it would be late.
    let stopped = Err(PublishRefusal::RecoveryStopped);
    assert_eq!(f.server.publish_roster(f.account, wire(&again)), stopped);

    let (start, done) = (f.now, f.done());
    let (mut anna, latest) =
        TestClient::recover(&mut f.server, &f.code, f.account, start, done).unwrap();
    let recovered = anna.account.roster().history().last().unwrap().clone();
    assert_eq!(recovered.roster.version, change.roster.version + 1);

    // The stolen laptop can't take that back, and the code from before no longer gets anyone in.
    let mut rival = f.child(&change);
    rival.recovery_seal_key = change.roster.recovery_seal_key.clone();
    let rival = wire(&sign(rival, &f.laptop.device));
    assert_eq!(f.server.publish_roster(f.account, rival), late);
    let veto = f.veto(&recovered, &f.laptop.device);
    assert_eq!(f.server.post_veto(&veto), late);
    let start = sample(done.wall_secs + RECOVERY_DELAY_SECS + 1);
    let end = sample(start.wall_secs + RECOVERY_DELAY_SECS);
    let old = TestClient::recover(&mut f.server, &f.code, f.account, start, end).map(|_| ());
    // The log alone can't tell an outdated code from a recovery that someone hides.
    assert_eq!(old, Err(CoreError::RosterFork));
    let (mut next, _) = TestClient::recover(&mut f.server, &latest, f.account, start, end).unwrap();
    let list = next.account.roster().effective(end).clone();
    assert_eq!(list.devices.len(), 1);
    assert_eq!(list.devices[0].device, next.device.id);
}

/// Anna stops the attempt and replaces her code. The thief then copies the new code's public key
/// into a list built on the attempt. An honest server refuses it, so Anna's new code works.
#[test]
fn an_honest_server_keeps_a_copied_key_away_from_the_latest_code() {
    let mut f = fixture();
    let (attempt, thief) = f.attempt();
    let stop = f.veto(&attempt, &f.laptop.device);
    let p = &f.laptop.p;
    let (codes, latest) = start_recovery(p, &f.code, &f.chain, &thief, f.now).unwrap();
    let mut change = f.child(f.tip());
    change.recovery_signers = codes.roster.recovery_signers;
    change.recovery_seal_key = codes.roster.recovery_seal_key;
    let change = sign(change, &f.laptop.device);
    let mut copy = f.child(&attempt);
    copy.recovery_signers = change.roster.recovery_signers.clone();
    let copy = wire(&sign(copy, &thief));
    for (list, expected) in [
        (wire(&attempt), Ok(())),
        (wire(&change), Ok(())),
        (copy, Err(PublishRefusal::BuiltOnLostChange)),
    ] {
        assert_eq!(f.server.publish_roster(f.account, list), expected);
        assert_eq!(f.server.post_veto(&stop), Ok(()));
    }
    let log = f.server.rosters(f.account);
    let log: Vec<SignedRoster> = log.iter().map(|r| decode_exact(r).unwrap()).collect();
    let read = |code| {
        let crypto = f.laptop.p.crypto();
        let stops = std::slice::from_ref(&stop);
        RosterView::settled_chain_for_code(&log, stops, code, f.account, crypto)
    };
    assert_eq!(read(&latest).unwrap().last(), Some(&change));
    assert_eq!(read(&f.code), Err(CoreError::RosterFork));
}

/// Junk vetoes cost one signature check each, however many there are. Each copies the real
/// attempt with a forged veto signature, which is the dearest junk: before, every one of them
/// cost a full check of the attempt as well.
#[test]
fn junk_vetoes_cost_one_signature_check_each() {
    let f = fixture();
    let crypto = CountingCrypto::new(f.laptop.p.crypto());
    let (attempt, _) = f.attempt();
    let change = f.ordinary();
    let log = [&f.chain[..], &[attempt.clone(), change.clone()]].concat();
    let real = f.veto(&attempt, &f.laptop.device);
    let mut forged = real.clone();
    forged.veto.sig[0] ^= 1;
    let read = |vetoes: &[PendingVetoMessage]| {
        crypto.reset();
        let got = RosterView::settled_chain_for_code(&log, vetoes, &f.code, f.account, &crypto);
        assert_eq!(got.unwrap().last(), Some(&change));
        crypto.verify_sigs()
    };
    let alone = read(std::slice::from_ref(&real));
    let many = [vec![forged; FLOOD], vec![real]].concat();
    let with_junk = read(&many);
    assert!(with_junk <= alone + FLOOD, "{alone} {with_junk}");
}

/// Probe S1 of the review. The thief's attempt is stopped, and Anna replaces the code. During the
/// 72 hours of that change, the thief makes a second attempt under the same list with the old
/// code and copies the new code's key into it. The honest server refuses it, so Anna's new code
/// works.
#[test]
fn a_second_attempt_under_a_stopped_list_is_refused() {
    let mut f = fixture();
    let (attempt, thief) = f.attempt();
    let p = &f.laptop.p;
    let (codes, latest) = start_recovery(p, &f.code, &f.chain, &thief, f.now).unwrap();
    let mut change = f.child(f.tip());
    change.recovery_signers = codes.roster.recovery_signers.clone();
    change.recovery_seal_key = codes.roster.recovery_seal_key.clone();
    let change = sign(change, &f.laptop.device);
    let (mut second, _) = f.attempt();
    second.roster.recovery_signers = codes.roster.recovery_signers;
    second.roster.recovery_seal_key = codes.roster.recovery_seal_key;
    let user = |r: &SignedRoster| {
        let signers = r.roster.recovery_signers.iter();
        let key = signers.filter(|s| s.kind == RecoverySignerKind::UserRecovery);
        key.map(|s| s.signature_key.clone()).next().unwrap()
    };
    let old = f.code.bind(&user(f.tip()), p.crypto()).unwrap();
    let second = second.roster.sign(&old, SignerKind::Recovery).unwrap();
    assert_eq!(f.server.publish_roster(f.account, wire(&attempt)), Ok(()));
    let stop = f.veto(&attempt, &f.laptop.device);
    assert_eq!(f.server.post_veto(&stop), Ok(()));
    assert_eq!(f.server.publish_roster(f.account, wire(&change)), Ok(()));
    let refused = f.server.publish_roster(f.account, wire(&second));
    assert_eq!(refused, Err(PublishRefusal::RecoveryStopped));
    // So the new code still fits what the server hands out, also after the 72 hours.
    f.server
        .set_server_time(ServerTime(f.now.wall_secs + RECOVERY_DELAY_SECS + 1));
    let log = f.server.rosters(f.account);
    let log: Vec<SignedRoster> = log.iter().map(|r| decode_exact(r).unwrap()).collect();
    let crypto = f.laptop.p.crypto();
    let stops = std::slice::from_ref(&stop);
    let read = |code| RosterView::settled_chain_for_code(&log, stops, code, f.account, crypto);
    assert_eq!(read(&latest).unwrap().last(), Some(&change));
    assert_eq!(read(&f.code), Err(CoreError::RosterFork));
}

/// Two attempts with the code, stopped under different lists, each followed by Anna's change.
#[test]
fn two_stopped_attempts_under_different_lists() {
    for case in 0..4 {
        let f = fixture();
        let p = &f.laptop.p;
        let (first, thief) = f.attempt();
        let middle = f.ordinary();
        let chain = [&f.chain[..], std::slice::from_ref(&middle)].concat();
        let (second, _) = start_recovery(p, &f.code, &chain, &thief, f.now).unwrap();
        // The last change keeps the code, or replaces it with `latest`.
        let mut last = f.child(&middle);
        let (codes, latest) = start_recovery(p, &f.code, &chain, &thief, f.now).unwrap();
        if case > 0 {
            last.recovery_signers = codes.roster.recovery_signers.clone();
            last.recovery_seal_key = codes.roster.recovery_seal_key.clone();
        }
        let last = sign(last, &f.laptop.device);
        let mut log = [&chain[..], &[first.clone(), second.clone(), last.clone()]].concat();
        if case == 3 {
            // The thief copies the latest code's key into a list built on the first attempt.
            let mut copy = f.child(&first);
            copy.recovery_signers = codes.roster.recovery_signers.clone();
            log.push(sign(copy, &thief));
        }
        let vetoes = [
            f.veto(&first, &f.laptop.device),
            f.veto(&second, &f.laptop.device),
        ];
        let read =
            |code| RosterView::settled_chain_for_code(&log, &vetoes, code, f.account, p.crypto());
        let end = Ok(Some(&last));
        let fork = Err(CoreError::RosterFork);
        match case {
            0 => assert_eq!(read(&f.code).as_ref().map(|c| c.last()), end),
            1 | 2 => {
                assert_eq!(read(&latest).as_ref().map(|c| c.last()), end);
                assert_eq!(read(&f.code).map(|_| ()), fork);
            }
            _ => assert_eq!(read(&latest).map(|_| ()), fork),
        }
    }
}

/// The test client hands over every veto, not just the first one in the channel.
#[test]
fn the_client_reads_every_veto() {
    let mut f = fixture();
    let (attempt, _) = f.attempt();
    let change = f.ordinary();
    assert_eq!(f.server.publish_roster(f.account, wire(&attempt)), Ok(()));
    // This one comes first in the channel, and its signature is forged.
    let mut junk = f.veto(&attempt, &f.laptop.device);
    junk.veto.signer_device = DeviceId([0; 16]);
    assert_eq!(f.server.post_veto(&junk), Ok(()));
    let real = f.veto(&attempt, &f.laptop.device);
    assert_eq!(f.server.post_veto(&real), Ok(()));
    assert_eq!(f.server.publish_roster(f.account, wire(&change)), Ok(()));
    let mut anna = f.recover().unwrap();
    let list = anna.account.roster().effective(f.done()).clone();
    assert_eq!(list.version, change.roster.version + 1);
}

/// Only a valid veto of a recovery with the code makes the server refuse the next one.
#[test]
fn the_server_refuses_a_recovery_only_after_a_real_stop() {
    for case in 0..3 {
        let mut f = fixture();
        let (attempt, _) = f.attempt();
        let (again, _) = f.attempt();
        assert_eq!(f.server.publish_roster(f.account, wire(&attempt)), Ok(()));
        let mut veto = f.veto(&attempt, &f.laptop.device);
        match case {
            0 => veto.veto.sig[0] ^= 1,
            // The phone was removed before.
            1 => veto = f.veto(&attempt, &f.phone.device),
            _ => {}
        }
        assert_eq!(f.server.post_veto(&veto), Ok(()));
        let got = f.server.publish_roster(f.account, wire(&again));
        let expected = if case == 2 {
            Err(PublishRefusal::RecoveryStopped)
        } else {
            Ok(())
        };
        assert_eq!(got, expected, "{case}");
    }
}
