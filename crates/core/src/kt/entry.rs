//! The entries of the key directory (spec/08 "Entries"): an account, a tenant, or a retired
//! label. Hashes, IDs and public keys only, never a name.
//!
//! An entry holds no time, because whoever writes it could invent one. The time comes from the
//! checkpoints that the witnesses signed. The entry says **in which entry** the current list
//! took effect and began to wait.
use super::checkpoint::{valid_key_name, EpochRoot};
use crate::device::{Device, SignatureKeyPair};
use crate::roster::{
    append, domain, PendingVeto, SignedRoster, SignedTenantPolicy, TenantEnrolmentAnchor, SEAL_LEN,
};
use crate::wire::{bounded_length, over_limit};
use crate::{
    labels, AccountId, CoreError, DeviceId, SpaceId, TenantId, MAX_KT_ANCHORS, MAX_KT_LABEL_EPOCH,
};
use openmls_traits::{crypto::OpenMlsCrypto, signatures::Signer, types::SignatureScheme};
use std::{io::Read, ops::RangeInclusive};
use tls_codec::{Deserialize, Error, TlsDeserialize, TlsSerialize, TlsSize, VLByteSlice};

/// First field of every entry and part of every signature in one. An app that doesn't know a
/// version answers `UnsupportedVersion` ("update the app"), never `Codec` ("damaged").
pub const KT_ENTRY_VERSION: u16 = 1;

/// The public state of one account's device list.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct AccountKtValue {
    /// 1 for the first entry, then exactly one more each time.
    pub kt_seq: u64,
    pub roster_version: u64,
    pub roster_hash: [u8; 32],
    /// How this list came into force. The same until the next list is installed.
    pub installed: InstalledKt,
    pub pending: Option<PendingKt>,
    /// At most one per device, ascending by device.
    pub anchors: Vec<SealAnchor>,
    /// Why this entry exists, with its evidence.
    pub transition: KtTransition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct InstalledKt {
    /// The entry that installed the list.
    pub kt_seq: u64,
    /// The `set_seq` of the waiting change it came from. `None`: the log shows no wait. That
    /// does **not** mean that none was needed (spec/08 "What the log can't judge").
    pub from_set_seq: Option<u64>,
}

/// A change of the current list that is waiting for its 72 hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct PendingKt {
    pub roster_hash: [u8; 32],
    pub kind: PendingKind,
    /// The entry in which the wait began.
    pub set_seq: u64,
}

/// What is waiting. The check compares it with the signed list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum PendingKind {
    UserRecovery = 1,
    TenantRecovery = 2,
    /// A delayed change by a device. Also a removal that waits only because of the 24-hour
    /// cool-off, which an entry alone can't show.
    SensitiveDevice = 3,
    Expiry = 4,
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtTransition {
    /// The account's first entry, with its first list.
    #[tls_codec(discriminant = 1)]
    Genesis,
    /// A list that applies at once. It ends a waiting change.
    #[tls_codec(discriminant = 2)]
    RosterInstalled,
    #[tls_codec(discriminant = 3)]
    PendingSet,
    /// A device stopped the waiting change. The veto names that change, or another recovery
    /// under the same list, because one such veto stops them all.
    #[tls_codec(discriminant = 4)]
    PendingVetoed(PendingVeto),
    /// The waiting change took effect.
    #[tls_codec(discriminant = 5)]
    PendingMatured,
    /// One or more devices each replaced their own seal anchor.
    #[tls_codec(discriminant = 6)]
    AnchorPublished,
    /// First entry under a new label, with the tombstone left under the old one.
    #[tls_codec(discriminant = 7)]
    Relabelled(KtTombstone),
}

/// "This device sealed the GroupInfo with this hash, for this group at this epoch." Recovery
/// uses it to tell the person's own copy from one that a thief made (GOT-50).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct SealAnchor {
    pub device: DeviceId,
    pub account_group: SpaceId,
    pub account_epoch: u64,
    pub group_info_hash: [u8; 32],
    /// SHA-256 of the person's own history seal.
    pub history_seal_hash: [u8; 32],
    /// Group and epoch of the anchor this one replaces, if the group changed.
    pub predecessor: Option<(SpaceId, u64)>,
    /// `kt_seq` of this device's anchor before this one, 0 for its first. So an old anchor
    /// can't be used again, and one that waits stays valid when other entries go first.
    pub replaces: u64,
    /// Number of the newest directory epoch that the device had checked when it signed. An
    /// anchor may enter the log much later, so only this bounds its age ([`Self::sealed`]).
    pub after_epoch: u64,
    /// The directory's root in that epoch. Nobody can name it before the epoch exists, so a
    /// date in the future doesn't count.
    pub after_root: [u8; 32],
    /// The entry that introduced this anchor. The log sets it and the signature doesn't cover
    /// it: [`super::KtHistory`] compares it with the entry.
    pub kt_seq: u64,
    pub signature: [u8; 64],
}

/// A tenant's public state, signed by the recovery key in the entry before (the first one by
/// its own key).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsSize)]
pub struct TenantKtValue {
    pub tenant: TenantId,
    /// 1 for the first entry, then exactly one more each time.
    pub version: u64,
    pub recovery_key: [u8; 32],
    pub seal_key: Vec<u8>,
    /// `SignedTenantPolicy::hash`.
    pub policy_hash: [u8; 32],
    pub admin_set_version: u64,
    pub admin_set_hash: [u8; 32],
    pub signature: [u8; 64],
}

/// The last entry under a label. The server can't retire one by itself.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct KtTombstone {
    pub successor_label_epoch: u32,
    /// `kt_seq` (tenant: `version`) of the last entry before it. The next one continues there.
    pub kt_seq: u64,
    /// A device in the current list, or `None` for the tenant's recovery key.
    pub signer: Option<DeviceId>,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
#[repr(u8)]
pub enum KtEntry {
    #[tls_codec(discriminant = 1)]
    Account(AccountKtValue),
    #[tls_codec(discriminant = 2)]
    Tenant(TenantKtValue),
    #[tls_codec(discriminant = 3)]
    Retired(KtTombstone),
}

impl KtEntry {
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        let mut bytes = Vec::new();
        append(&mut bytes, &KT_ENTRY_VERSION)?;
        append(&mut bytes, self)?;
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let (version, body) = bytes.split_first_chunk::<2>().ok_or(CoreError::Codec)?;
        let version = u16::from_be_bytes(*version);
        if version != KT_ENTRY_VERSION {
            return Err(CoreError::UnsupportedVersion(version));
        }
        crate::decode_exact(body)
    }
}

/// The directory label of an account. `label_epoch` starts at 0 and lets labels be renewed (O1).
pub fn kt_label(account: AccountId, label_epoch: u32) -> Vec<u8> {
    label(1, &account.0, label_epoch)
}

/// The directory label of a tenant.
pub fn kt_label_tenant(tenant: TenantId, label_epoch: u32) -> Vec<u8> {
    label(2, &tenant.0, label_epoch)
}

/// `kind[1] || id[32] || label_epoch[4]`. The kind keeps an account and a tenant with the same
/// ID apart.
fn label(kind: u8, id: &[u8; 32], label_epoch: u32) -> Vec<u8> {
    [&[kind], id.as_slice(), &label_epoch.to_be_bytes()].concat()
}

/// `log` is the name of the log that the device has fixed, never one from an entry or an answer.
/// A signature made for one log then doesn't verify in another.
fn signed_domain(label: &str, log: &str) -> Result<Vec<u8>, CoreError> {
    if !valid_key_name(log) {
        return Err(CoreError::KtPolicyInvalid);
    }
    let mut bytes = domain(label)?;
    append(&mut bytes, &KT_ENTRY_VERSION)?;
    append(&mut bytes, &VLByteSlice(log.as_bytes()))?;
    Ok(bytes)
}

fn sign(key: &SignatureKeyPair, bytes: &[u8]) -> Result<[u8; 64], CoreError> {
    if key.signature_scheme() != SignatureScheme::ED25519 {
        return Err(CoreError::UnsupportedSuite);
    }
    key.sign(bytes)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(CoreError::RosterBadSignature)
}

fn verify(
    key: &[u8],
    bytes: &[u8],
    signature: &[u8; 64],
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    crypto
        .verify_signature(SignatureScheme::ED25519, bytes, key, signature)
        .map_err(|_| CoreError::RosterBadSignature)
}

impl SealAnchor {
    fn input(&self, log: &str, account: AccountId) -> Result<Vec<u8>, CoreError> {
        let mut bytes = signed_domain(labels::SEAL_ANCHOR, log)?;
        append(&mut bytes, &account)?;
        append(&mut bytes, &self.device)?;
        append(&mut bytes, &self.account_group)?;
        append(&mut bytes, &self.account_epoch)?;
        append(&mut bytes, &self.group_info_hash)?;
        append(&mut bytes, &self.history_seal_hash)?;
        append(&mut bytes, &self.predecessor)?;
        append(&mut bytes, &self.replaces)?;
        append(&mut bytes, &self.after_epoch)?;
        append(&mut bytes, &self.after_root)?;
        Ok(bytes)
    }

    /// Sign for `log` as `device`. Replaces the `device` and `signature` fields.
    pub fn sign(mut self, log: &str, device: &Device) -> Result<Self, CoreError> {
        self.device = device.id;
        self.signature = sign(device.signer(), &self.input(log, device.account)?)?;
        Ok(self)
    }

    /// Between which directory epochs the device sealed. `entered` is the epoch of the entry
    /// that introduced this anchor, `named` the page of `after_epoch` in the log that the device
    /// follows. The first number is the one to show a person: a server can hold an anchor back,
    /// so the date of its entry makes an old copy look new.
    ///
    /// `KtAnchorInvalid` means that only this anchor proves nothing. The history stays valid.
    pub fn sealed(
        &self,
        entered: u64,
        named: &EpochRoot,
    ) -> Result<RangeInclusive<u64>, CoreError> {
        // The device can't have checked the epoch that its anchor was still waiting for.
        if self.after_epoch >= entered
            || (named.akd_epoch, named.root) != (self.after_epoch, self.after_root)
        {
            return Err(CoreError::KtAnchorInvalid);
        }
        Ok(self.after_epoch..=entered)
    }

    /// Verify under the key that the account's list names for `device`.
    pub fn verify(
        &self,
        log: &str,
        account: AccountId,
        key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        verify(key, &self.input(log, account)?, &self.signature, crypto)
            .map_err(|_| CoreError::KtAnchorInvalid)
    }
}

impl TenantKtValue {
    /// The entry for a tenant's keys and policy. `key` is the recovery key in the entry before,
    /// or the tenant's own for the first one. The key in `anchor` must have signed the policy.
    pub fn sign(
        log: &str,
        anchor: &TenantEnrolmentAnchor,
        version: u64,
        policy: &SignedTenantPolicy,
        key: &SignatureKeyPair,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, CoreError> {
        let (tenant, recovery_key, seal_key) = anchor.parts();
        if policy.tenant != tenant {
            return Err(CoreError::TenantSignatureInvalid);
        }
        let named = policy
            .verify(recovery_key, crypto)
            .map_err(|_| CoreError::TenantSignatureInvalid)?;
        let mut value = Self {
            tenant,
            version,
            recovery_key: recovery_key.try_into().map_err(|_| CoreError::Codec)?,
            seal_key: seal_key.to_vec(),
            policy_hash: policy.hash(crypto)?,
            admin_set_version: named.admin_set_version,
            admin_set_hash: named.admin_set_hash,
            signature: [0; 64],
        };
        value.signature = sign(key, &value.input(log)?)?;
        Ok(value)
    }

    fn input(&self, log: &str) -> Result<Vec<u8>, CoreError> {
        let mut bytes = signed_domain(labels::KT_TENANT_PUBLISH, log)?;
        append(&mut bytes, &self.tenant)?;
        append(&mut bytes, &self.version)?;
        append(&mut bytes, &self.recovery_key)?;
        append(&mut bytes, &self.seal_key)?;
        append(&mut bytes, &self.policy_hash)?;
        append(&mut bytes, &self.admin_set_version)?;
        append(&mut bytes, &self.admin_set_hash)?;
        Ok(bytes)
    }

    pub(super) fn verify(
        &self,
        log: &str,
        key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        verify(key, &self.input(log)?, &self.signature, crypto)
            .map_err(|_| CoreError::TenantSignatureInvalid)
    }
}

/// Refuses a renewal that a reader wouldn't follow any more.
fn next_label_epoch(label_epoch: u32) -> Result<u32, CoreError> {
    if label_epoch >= MAX_KT_LABEL_EPOCH {
        return Err(CoreError::KtRollback);
    }
    Ok(label_epoch + 1)
}

impl KtTombstone {
    fn input(&self, log: &str, label: &[u8]) -> Result<Vec<u8>, CoreError> {
        let mut bytes = signed_domain(labels::KT_RETIRE, log)?;
        bytes.extend_from_slice(label);
        append(&mut bytes, &self.successor_label_epoch)?;
        append(&mut bytes, &self.kt_seq)?;
        append(&mut bytes, &self.signer)?;
        Ok(bytes)
    }

    fn create(
        log: &str,
        label: &[u8],
        label_epoch: u32,
        kt_seq: u64,
        signer: Option<DeviceId>,
        key: &SignatureKeyPair,
    ) -> Result<Self, CoreError> {
        let mut tombstone = Self {
            successor_label_epoch: next_label_epoch(label_epoch)?,
            kt_seq,
            signer,
            signature: [0; 64],
        };
        tombstone.signature = sign(key, &tombstone.input(log, label)?)?;
        Ok(tombstone)
    }

    /// Retire the account label of `label_epoch`, whose last entry is `last`.
    pub fn for_account(
        log: &str,
        label_epoch: u32,
        last: &AccountKtValue,
        device: &Device,
    ) -> Result<Self, CoreError> {
        let label = kt_label(device.account, label_epoch);
        let signer = Some(device.id);
        Self::create(
            log,
            &label,
            label_epoch,
            last.kt_seq,
            signer,
            device.signer(),
        )
    }

    /// Retire the tenant label of `label_epoch`, whose last entry is `last`.
    pub fn for_tenant(
        log: &str,
        label_epoch: u32,
        last: &TenantKtValue,
        key: &SignatureKeyPair,
    ) -> Result<Self, CoreError> {
        let label = kt_label_tenant(last.tenant, label_epoch);
        Self::create(log, &label, label_epoch, last.version, None, key)
    }

    /// Verify against the last entry under the old label and the list it names.
    pub fn verify_account(
        &self,
        log: &str,
        label_epoch: u32,
        last: &AccountKtValue,
        roster: &SignedRoster,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if roster.hash(crypto)? != last.roster_hash {
            return Err(CoreError::RosterChainMissing);
        }
        let signer = roster
            .roster
            .devices
            .iter()
            .find(|d| Some(d.device) == self.signer)
            .ok_or(CoreError::RosterUnauthorisedSigner)?;
        let label = kt_label(roster.roster.account, label_epoch);
        self.check(
            log,
            &label,
            label_epoch,
            last.kt_seq,
            &signer.signature_key,
            crypto,
        )
    }

    /// Verify against the last entry under the old label.
    pub fn verify_tenant(
        &self,
        log: &str,
        label_epoch: u32,
        last: &TenantKtValue,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if self.signer.is_some() {
            return Err(CoreError::RosterUnauthorisedSigner);
        }
        let label = kt_label_tenant(last.tenant, label_epoch);
        self.check(
            log,
            &label,
            label_epoch,
            last.version,
            &last.recovery_key,
            crypto,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check(
        &self,
        log: &str,
        label: &[u8],
        label_epoch: u32,
        last_seq: u64,
        key: &[u8],
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), CoreError> {
        if next_label_epoch(label_epoch)? != self.successor_label_epoch || self.kt_seq != last_seq {
            return Err(CoreError::KtRollback);
        }
        verify(key, &self.input(log, label)?, &self.signature, crypto)
    }
}

impl Deserialize for AccountKtValue {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            kt_seq: u64::tls_deserialize(r)?,
            roster_version: u64::tls_deserialize(r)?,
            roster_hash: <[u8; 32]>::tls_deserialize(r)?,
            installed: InstalledKt::tls_deserialize(r)?,
            pending: Option::tls_deserialize(r)?,
            anchors: anchors(r)?,
            transition: KtTransition::tls_deserialize(r)?,
        })
    }
}

/// With a predecessor. Without one an anchor is 40 bytes shorter.
const MAX_ANCHOR_BYTES: usize = 16 + 32 + 8 + 32 + 32 + 1 + 32 + 8 + 3 * 8 + 32 + 64;

fn anchors(r: &mut impl Read) -> Result<Vec<SealAnchor>, Error> {
    let bytes = bounded_length(r, MAX_KT_ANCHORS * MAX_ANCHOR_BYTES)?;
    let mut body = r.take(bytes as u64);
    let mut anchors: Vec<SealAnchor> = Vec::new();
    while body.limit() != 0 {
        if anchors.len() == MAX_KT_ANCHORS {
            return Err(over_limit());
        }
        let next = SealAnchor::tls_deserialize(&mut body)?;
        if anchors
            .last()
            .is_some_and(|last| last.device >= next.device)
        {
            return Err(Error::InvalidInput);
        }
        anchors.push(next);
    }
    Ok(anchors)
}

impl Deserialize for TenantKtValue {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            tenant: TenantId::tls_deserialize(r)?,
            version: u64::tls_deserialize(r)?,
            recovery_key: <[u8; 32]>::tls_deserialize(r)?,
            seal_key: {
                if bounded_length(r, SEAL_LEN)? != SEAL_LEN {
                    return Err(Error::InvalidInput);
                }
                let mut key = vec![0; SEAL_LEN];
                r.read_exact(&mut key)?;
                key
            },
            policy_hash: <[u8; 32]>::tls_deserialize(r)?,
            admin_set_version: u64::tls_deserialize(r)?,
            admin_set_hash: <[u8; 32]>::tls_deserialize(r)?,
            signature: <[u8; 64]>::tls_deserialize(r)?,
        })
    }
}
