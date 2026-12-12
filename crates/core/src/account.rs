//! Per-person MLS account group and in-person device approval (spec 02).
use crate::{
    check_suite, decode_exact,
    device::{identity_of, Device},
    labels,
    roster::{
        DeviceRoster, RecoverySigner, RecoverySignerKind, RosterChange, RosterEntry, RosterView,
        SignedRoster, SignerKind,
    },
    AdmissionReason, CoreError, DeviceId, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls::prelude::*;
use std::{
    collections::BTreeSet,
    panic::{catch_unwind, AssertUnwindSafe},
};
use zeroize::Zeroizing;

pub struct Account {
    group: MlsGroup,
    id: SpaceId,
    roster: RosterView,
}

pub struct DeviceApproval {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
    pub roster: SignedRoster,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AccountEvent {
    DeviceAdded(DeviceId),
    DeviceRemoved(DeviceId),
    Other,
}

fn mls<E>(_: E) -> CoreError {
    CoreError::Mls("account group operation failed".into())
}

fn boundary<T>(op: impl FnOnce() -> Result<T, CoreError>) -> Result<T, CoreError> {
    catch_unwind(AssertUnwindSafe(op)).map_err(mls)?
}

fn deny(reason: AdmissionReason) -> CoreError {
    CoreError::AdmissionDenied(reason)
}

fn encode(value: &impl tls_codec::Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

// RUSTSEC-2026-0331: ML-KEM-768 plus X25519. OpenMLS exposes a leaf's
// encryption key as an opaque TLS vector, without a public byte accessor.
const HYBRID_LEN: usize = 1184 + 32;
fn check_leaf(leaf: &LeafNode) -> Result<(), CoreError> {
    let key = decode_exact::<VLBytes>(&encode(leaf.encryption_key())?)?;
    if key.as_slice().len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    Ok(())
}

fn check_package(kp: &KeyPackage) -> Result<(), CoreError> {
    check_suite(kp.ciphersuite())?;
    if kp.hpke_init_key().as_slice().len() != HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    check_leaf(kp.leaf_node())
}

/// Eight decimal digits from the big-endian leading word of the labeled hash.
pub fn pairing_code(kp: &KeyPackage, crypto: &impl OpenMlsCrypto) -> Result<String, CoreError> {
    check_package(kp)?;
    let mut input = encode(&labels::PAIRING_CODE.as_bytes().to_vec())?;
    input.extend(PROTOCOL_VERSION.to_be_bytes());
    input.extend(encode(&kp.hash_ref(crypto).map_err(mls)?)?);
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
        .map_err(mls)?;
    let word = digest.first_chunk::<4>().ok_or(CoreError::Codec)?;
    Ok(format!("{:08}", u32::from_be_bytes(*word) % 100_000_000))
}

fn code_matches(expected: &str, shown: &str) -> bool {
    // Length is public. Compare all eight bytes in one integer equality,
    // without a content-dependent loop or an early exit on a mismatched digit.
    let (Ok(a), Ok(b)) = (
        <[u8; 8]>::try_from(expected.as_bytes()),
        <[u8; 8]>::try_from(shown.as_bytes()),
    ) else {
        return false;
    };
    u64::from_ne_bytes(a) == u64::from_ne_bytes(b)
}

fn entry_for(
    credential: &Credential,
    key: &[u8],
    roster: &DeviceRoster,
) -> Result<DeviceId, CoreError> {
    let (account, id) = identity_of(credential)?;
    if account != roster.account {
        return Err(deny(AdmissionReason::UnknownAccount));
    }
    if !roster
        .devices
        .iter()
        .any(|d| d.device == id && d.signature_key == key)
    {
        return Err(deny(AdmissionReason::KeyNotInRoster));
    }
    Ok(id)
}

fn check_members(
    members: impl Iterator<Item = Member>,
    roster: &DeviceRoster,
) -> Result<(), CoreError> {
    let mut seen = BTreeSet::new();
    for member in members {
        if member.encryption_key.len() != HYBRID_LEN {
            return Err(CoreError::Codec);
        }
        let id = entry_for(&member.credential, &member.signature_key, roster)?;
        if !seen.insert(id) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    if seen.len() != roster.devices.len() {
        return Err(deny(AdmissionReason::IncompleteDeviceSet));
    }
    Ok(())
}

impl Account {
    /// Create a fresh account group. The caller supplies the user recovery
    /// material and, for business accounts only, a tenant signer and seal key.
    pub fn create(
        p: &impl OpenMlsProvider,
        device: &Device,
        recovery_public: Vec<u8>,
        recovery_seal_key: Vec<u8>,
        tenant: Option<(RecoverySigner, Vec<u8>)>,
        now: u64,
    ) -> Result<(Self, SignedRoster), CoreError> {
        let mut recovery_signers = vec![RecoverySigner {
            kind: RecoverySignerKind::UserRecovery,
            signature_key: recovery_public,
            threshold: 1,
        }];
        let tenant_seal_key = tenant.map(|(signer, key)| {
            recovery_signers.push(signer);
            key
        });
        let first = DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account: device.account,
            version: 0,
            prev: [0; 32],
            devices: vec![RosterEntry {
                device: device.id,
                signature_key: device.public_key().to_vec(),
                added_at: now,
            }],
            recovery_signers,
            recovery_seal_key,
            tenant_seal_key,
        }
        .sign(device.signer(), SignerKind::Device)?;
        let mut roster = RosterView::genesis(first.clone(), p.crypto())?;
        roster.effective(now);
        let id = SpaceId::random(p.rand())?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(GOTTHARD_SUITE)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build();
        let group = boundary(|| {
            MlsGroup::new_with_group_id(
                p,
                device.signer(),
                &config,
                GroupId::from_slice(&id.0),
                device.credential_with_key(),
            )
            .map_err(mls)
        })?;
        Ok((Self { group, id, roster }, first))
    }

    pub fn id(&self) -> SpaceId {
        self.id
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    pub fn roster(&mut self) -> &mut RosterView {
        &mut self.roster
    }

    /// Confirm a validated key package against the code shown on the joining
    /// device. Stage the roster separately until the MLS add has succeeded.
    pub fn approve_device(
        &mut self,
        p: &impl OpenMlsProvider,
        device: &Device,
        new_kp: KeyPackage,
        shown_code: &str,
        now: u64,
    ) -> Result<DeviceApproval, CoreError> {
        let expected = Zeroizing::new(pairing_code(&new_kp, p.crypto())?);
        if !code_matches(&expected, shown_code) {
            return Err(CoreError::PairingCodeMismatch);
        }
        let mut candidate = self.roster.clone();
        let mut next = candidate.effective(now).clone();
        if device.account != next.account {
            return Err(deny(AdmissionReason::UnknownAccount));
        }
        let own = self.group.own_leaf().ok_or(CoreError::NotInRoster)?;
        if own.signature_key().as_slice() != device.public_key()
            || identity_of(own.credential())? != (device.account, device.id)
        {
            return Err(CoreError::NotInRoster);
        }
        check_members(self.group.members(), &next)?;
        let leaf = new_kp.leaf_node();
        let (account, id) = identity_of(leaf.credential())?;
        if account != next.account {
            return Err(deny(AdmissionReason::UnknownAccount));
        }
        next.version = next
            .version
            .checked_add(1)
            .ok_or(CoreError::RosterChainMissing)?;
        next.prev = candidate.tip().hash(p.crypto())?;
        next.devices.push(RosterEntry {
            device: id,
            signature_key: leaf.signature_key().as_slice().to_vec(),
            added_at: now,
        });
        let roster = next.sign(device.signer(), SignerKind::Device)?;
        if candidate.apply(roster.clone(), now, p.crypto())? != RosterChange::Applied {
            return Err(deny(AdmissionReason::PendingDevice));
        }
        let (commit, welcome) = boundary(|| {
            let (commit, welcome, _) = self
                .group
                .add_members(p, device.signer(), &[new_kp])
                .map_err(mls)?;
            let bytes = (encode(&commit)?, encode(&welcome)?);
            self.group.merge_pending_commit(p).map_err(mls)?;
            Ok(bytes)
        })?;
        self.roster = candidate;
        Ok(DeviceApproval {
            commit,
            welcome,
            roster,
        })
    }

    /// The approving device must authenticate the settled history through pairing.
    pub fn join(
        p: &impl OpenMlsProvider,
        device: &Device,
        welcome: &[u8],
        chain: &[SignedRoster],
        now: u64,
    ) -> Result<Self, CoreError> {
        let mut roster = RosterView::from_history(chain, now, p.crypto())?;
        let effective = roster.effective(now);
        if effective.account != device.account {
            return Err(deny(AdmissionReason::UnknownAccount));
        }
        entry_for(
            &device.credential_with_key().credential,
            device.public_key(),
            effective,
        )?;
        let (group, id) = boundary(|| {
            let MlsMessageBodyIn::Welcome(w) = decode_exact::<MlsMessageIn>(welcome)?.extract()
            else {
                return Err(CoreError::Codec);
            };
            check_suite(w.ciphersuite())?;
            let config = MlsGroupJoinConfig::builder()
                .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
                .use_ratchet_tree_extension(true)
                .build();
            let staged = StagedWelcome::new_from_welcome(p, &config, w, None).map_err(mls)?;
            let id = SpaceId::from_group_id(staged.group_context().group_id())?;
            check_members(staged.members(), effective)?;
            if !staged.members().any(|m| {
                m.index == staged.own_leaf_index() && m.signature_key == device.public_key()
            }) {
                return Err(CoreError::NotInRoster);
            }
            Ok((staged.into_group(p).map_err(mls)?, id))
        })?;
        Ok(Self { group, id, roster })
    }

    /// Apply the signed roster update first. Only merge a private commit if
    /// its resulting leaf identities and keys match that effective roster.
    pub fn process(
        &mut self,
        p: &impl OpenMlsProvider,
        msg: &[u8],
        now: u64,
    ) -> Result<AccountEvent, CoreError> {
        boundary(|| {
            let wire = decode_exact::<MlsMessageIn>(msg)?;
            if wire.wire_format() != WireFormat::PrivateMessage {
                return Err(deny(AdmissionReason::ExternalJoinNotAllowed));
            }
            let message = wire.try_into_protocol_message().map_err(mls)?;
            let processed = self.group.process_message(p, message).map_err(mls)?;
            let Sender::Member(sender) = *processed.sender() else {
                return Err(deny(AdmissionReason::ExternalJoinNotAllowed));
            };
            let roster = self.roster.effective(now);
            let member = self.group.member_at(sender).ok_or(CoreError::NotInRoster)?;
            entry_for(&member.credential, &member.signature_key, roster)?;
            let ProcessedMessageContent::StagedCommitMessage(commit) = processed.into_content()
            else {
                return Ok(AccountEvent::Other);
            };
            let event = check_commit(&self.group, &commit, roster, &member)?;
            self.group.merge_staged_commit(p, *commit).map_err(mls)?;
            Ok(event)
        })
    }
}

// Validate the projected membership before committing any staged changes.
fn check_commit(
    group: &MlsGroup,
    commit: &StagedCommit,
    roster: &DeviceRoster,
    sender: &Member,
) -> Result<AccountEvent, CoreError> {
    if let Some(path) = commit.update_path_leaf_node() {
        check_leaf(path)?;
        if path.signature_key().as_slice() != sender.signature_key
            || path.credential() != &sender.credential
        {
            return Err(CoreError::NotInRoster);
        }
    }
    let mut removed = BTreeSet::new();
    let mut added = Vec::new();
    let mut event = AccountEvent::Other;
    for q in commit.queued_proposals() {
        match q.proposal() {
            Proposal::Add(add) => {
                let kp = add.key_package();
                check_package(kp)?;
                let leaf = kp.leaf_node();
                let id = entry_for(leaf.credential(), leaf.signature_key().as_slice(), roster)?;
                added.push(id);
                event = AccountEvent::DeviceAdded(id);
            }
            Proposal::Remove(remove) => {
                let m = group
                    .member_at(remove.removed())
                    .ok_or(CoreError::NotInRoster)?;
                let (account, id) = identity_of(&m.credential)?;
                if account != roster.account {
                    return Err(deny(AdmissionReason::UnknownAccount));
                }
                removed.insert(remove.removed());
                event = AccountEvent::DeviceRemoved(id);
            }
            _ => return Err(deny(AdmissionReason::IncompleteDeviceSet)),
        }
    }
    let mut ids = BTreeSet::new();
    for m in group.members().filter(|m| !removed.contains(&m.index)) {
        if !ids.insert(entry_for(&m.credential, &m.signature_key, roster)?) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    for id in added {
        if !ids.insert(id) {
            return Err(deny(AdmissionReason::IncompleteDeviceSet));
        }
    }
    if ids.len() != roster.devices.len() {
        return Err(deny(AdmissionReason::IncompleteDeviceSet));
    }
    Ok(event)
}
