use super::super::{Lineage, LineageFields};
use super::*;
use crate::authorship::AuthorRef;
use crate::kat_support::{identity::Identity, provider::SeededProvider};
use crate::migration::MigrateAuthority;
use crate::roster::RosterView;
use crate::space::HistoryAccess;
use crate::{AccountId, DeviceId, TimeSample, VecSink};
use openmls::prelude::{BasicCredential, LeafNodeIndex, Member};
use openmls_traits::OpenMlsProvider;

#[path = "../../../tests/support/counting_crypto.rs"]
mod counting_crypto;
use counting_crypto::CountingCrypto;

const OLD: SpaceId = SpaceId([1; 32]);
const NEW: SpaceId = SpaceId([2; 32]);
const AUTHOR: AuthorRef = AuthorRef {
    account: AccountId([3; 32]),
    device: DeviceId([4; 16]),
    roster_version: 0,
};
const NOW: TimeSample = TimeSample {
    wall_secs: 20,
    mono_secs: 20,
    boot_id: [1; 16],
};

struct Grant(AccountId);
impl MigrateAuthority for Grant {
    fn may_migrate(&self, space: SpaceId, actor: &Member, epoch: u64) -> Result<(), CoreError> {
        if (space, epoch) == (OLD, 7) && crate::device::identity_of(&actor.credential)?.0 == self.0
        {
            Ok(())
        } else {
            Err(CoreError::PermissionDenied(
                crate::error::PermissionReason::MissingCapability,
            ))
        }
    }
}

struct Fixture {
    p: SeededProvider,
    id: Identity,
    roster: RosterView,
    old: HistoryKey,
    new: HistoryKey,
    predecessor: BridgeEpoch,
    start: BridgeEpoch,
}
impl Fixture {
    fn new() -> Self {
        let p = SeededProvider::new("signed_history_bridge");
        let id = Identity::new();
        let old = HistoryKey::from_bytes(OLD, 7, [5; 32]);
        let new = HistoryKey::from_bytes(NEW, 1, [6; 32]);
        let bytes = Lineage {
            fields: LineageFields {
                old_space: OLD,
                old_last_epoch: 7,
                old_suite: u16::from(GOTTHARD_SUITE),
                old_protocol_version: 2,
                old_epoch_authenticator: [7; 32],
                old_key_commitment: old_key_commitment(&old, p.crypto()).unwrap(),
                lineage_root: [8; 32],
                lineage_count: 0,
                held_root: [9; 32],
                author_table_hash: [10; 32],
            },
            prev_lineage: None,
        }
        .encode()
        .unwrap();
        let roster =
            RosterView::genesis(id.roster(&p, AUTHOR.account, AUTHOR.device), p.crypto()).unwrap();
        let actor = Member::new(
            LeafNodeIndex::new(0),
            vec![],
            id.signer.to_public_vec(),
            BasicCredential::new([AUTHOR.account.0.as_slice(), &AUTHOR.device.0].concat()).into(),
        );
        let predecessor = BridgeEpoch {
            space: OLD,
            epoch: 7,
            authenticator: [7; 32],
            rule: HistoryAccess::Allow,
            lineage: None,
            members: vec![actor.clone()],
        };
        let start = BridgeEpoch {
            space: NEW,
            epoch: 1,
            authenticator: [11; 32],
            rule: HistoryAccess::Allow,
            lineage: Some(bytes),
            members: vec![actor],
        };
        Self {
            p,
            id,
            roster,
            old,
            new,
            predecessor,
            start,
        }
    }
    fn edge(&self) -> Result<CheckedLineage<'_>, CoreError> {
        CheckedLineage::from_epochs(
            &self.predecessor,
            &self.start,
            self.start.space,
            self.start.epoch,
            self.start.rule,
            self.start.lineage.as_deref(),
        )
    }
    fn seal(&self, purpose: Publication, grant: &Grant) -> Result<Vec<u8>, CoreError> {
        self.edge()?
            .seal(
                purpose,
                &self.new,
                &self.old,
                AUTHOR,
                &self.id.signer,
                &mut self.roster.clone(),
                grant,
                NOW,
                &mut VecSink::default(),
                &self.p,
            )
            .map(HistoryBridge::into_bytes)
    }
    fn open(
        &self,
        wire: &[u8],
        key: &HistoryKey,
        grant: &Grant,
        c: &impl OpenMlsCrypto,
    ) -> Result<HistoryKey, CoreError> {
        self.edge()?.open(
            wire,
            NEW,
            key,
            &mut self.roster.clone(),
            grant,
            NOW,
            &mut VecSink::default(),
            c,
        )
    }
}
const GRANT: Grant = Grant(AUTHOR.account);
#[test]
fn bridge_rejects_wrong_lineage_before_crypto() {
    let f = Fixture::new();
    let mut wire = f.seal(Publication::Initial, &GRANT).unwrap();
    wire[32 + 44] ^= 1;
    let c = CountingCrypto::new(f.p.crypto());
    // Verify the known-good frame first, then isolate the rejection's counts.
    let good = f.seal(Publication::Repair, &GRANT).unwrap();
    assert!(f.open(&good, &f.new, &GRANT, &c).is_ok());
    c.reset();
    assert_eq!(
        f.open(&wire, &f.new, &GRANT, &c).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    assert_eq!(
        (c.verify_sigs(), c.hkdf_expands(), c.aead_decrypts()),
        (0, 0, 0)
    );
}
#[test]
fn bridge_bad_signature_precedes_aead() {
    let f = Fixture::new();
    let mut wire = f.seal(Publication::Initial, &GRANT).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    let c = CountingCrypto::new(f.p.crypto());
    assert_eq!(
        f.open(&wire, &HistoryKey::from_bytes(NEW, 1, [99; 32]), &GRANT, &c)
            .err(),
        Some(CoreError::AuthorSignatureInvalid)
    );
    assert_eq!(
        (c.verify_sigs(), c.hkdf_expands(), c.aead_decrypts()),
        (1, 0, 0)
    );
}
#[test]
fn signed_decryptable_wrong_old_key_rejected() {
    let f = Fixture::new();
    // The generator sealed a different 32-byte old key under the correct
    // bridge key and signed that ciphertext with the authorized device.
    let fields = crate::kat_support::Vectors::read("history_bridge", true);
    let wire = crate::kat_support::unhex(
        &fields[&("bridge_reject_old_key_commitment".into(), "wire".into())],
    );
    let c = CountingCrypto::new(f.p.crypto());
    assert_eq!(
        f.open(&wire, &f.new, &GRANT, &c).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    assert_eq!(c.aead_decrypts(), 1);
}
#[test]
fn repair_requires_old_permission_and_both_epochs() {
    let mut f = Fixture::new();
    let original = f.seal(Publication::Initial, &GRANT).unwrap();
    let deny = Grant(AccountId([88; 32]));
    assert_eq!(
        f.seal(Publication::Repair, &deny).err(),
        Some(CoreError::PermissionDenied(
            crate::error::PermissionReason::MissingCapability
        ))
    );
    assert_eq!(
        f.open(&original, &f.new, &deny, f.p.crypto()).err(),
        Some(CoreError::PermissionDenied(
            crate::error::PermissionReason::MissingCapability
        ))
    );
    let member = f.predecessor.members.pop().unwrap();
    assert_eq!(
        f.seal(Publication::Repair, &GRANT).err(),
        Some(CoreError::AuthorUnknown)
    );
    f.predecessor.members.push(member);
    let mut member = f.start.members.pop().unwrap();
    assert_eq!(
        f.open(&original, &f.new, &GRANT, f.p.crypto()).err(),
        Some(CoreError::AuthorUnknown)
    );
    member.index = LeafNodeIndex::new(1);
    f.start.members.push(member);
    assert_eq!(
        f.seal(Publication::Initial, &GRANT).err(),
        Some(CoreError::MigrationNotPermitted)
    );
    let repair = f.seal(Publication::Repair, &GRANT).unwrap();
    assert_ne!(original, repair);
    assert_eq!(
        f.open(&repair, &f.new, &GRANT, f.p.crypto())
            .unwrap()
            .as_bytes(),
        f.old.as_bytes()
    );
}
#[test]
fn bridge_under_deny_or_wrong_successor_epoch_rejected() {
    let mut f = Fixture::new();
    let wire = f.seal(Publication::Initial, &GRANT).unwrap();
    f.new.epoch = 2;
    assert_eq!(
        f.seal(Publication::Repair, &GRANT).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    assert_eq!(
        f.open(&wire, &f.new, &GRANT, f.p.crypto()).err(),
        Some(CoreError::HistoryWrapInvalid)
    );
    f.new.epoch = 1;
    f.start.rule = HistoryAccess::Deny;
    assert_eq!(
        f.seal(Publication::Initial, &GRANT).err(),
        Some(CoreError::MigrationNotPermitted)
    );
    assert_eq!(
        f.open(&wire, &f.new, &GRANT, f.p.crypto()).err(),
        Some(CoreError::MigrationNotPermitted)
    );
}

#[test]
fn frozen_bridge_answers_follow_the_read_order() {
    use crate::kat_support::{unhex, Vectors};
    let fields = Vectors::read("history_bridge", true);
    let wire = |case: &str| unhex(&fields[&(case.into(), "wire".into())]);
    let f = Fixture::new();
    let good = wire("signed_bridge");
    assert_eq!(f.seal(Publication::Initial, &GRANT).unwrap(), good);
    assert_eq!(
        f.open(&good, &f.new, &GRANT, f.p.crypto())
            .unwrap()
            .as_bytes(),
        unhex(&fields[&("signed_bridge".into(), "opened_key".into())])
    );
    for name in [
        "deny",
        "successor_id",
        "successor_epoch",
        "lineage",
        "ciphertext_length",
        "unknown_author",
        "old_permission",
        "old_membership",
        "new_membership",
        "signature",
        "aead",
        "old_key_commitment",
    ] {
        let mut f = Fixture::new();
        let mut grant = Grant(AUTHOR.account);
        match name {
            "deny" => f.predecessor.rule = HistoryAccess::Deny,
            "successor_epoch" => f.new.epoch = 2,
            "old_permission" => grant.0 = AccountId([55; 32]),
            "old_membership" => f.predecessor.members.clear(),
            "new_membership" => f.start.members.clear(),
            _ => {}
        }
        let case = format!("bridge_reject_{name}");
        let err = f
            .open(&wire(&case), &f.new, &grant, f.p.crypto())
            .err()
            .unwrap();
        assert_eq!(format!("{err:?}"), fields[&(case, "error".into())]);
    }
}
