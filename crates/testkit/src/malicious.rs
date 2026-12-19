//! Deterministic delivery faults. Writes always go to the honest store.
//! Reads apply matching faults in order, leaving the original log intact.
use crate::{
    chunked_blob_key, item_blob_key, server::veto_key, DeliveryServer, HonestServer, Login,
    PublishRefusal,
};
use gotthard_core::{
    chunked::{ChunkDescriptor, DESCRIPTOR_WIRE_LEN},
    decode_exact,
    history::WrappedHistoryKey,
    item::{ContentType, SealedItem},
    roster::{
        escrow_release_allowed, tenant_escrow_release_allowed, AdminApproval, EscrowApprovals,
        PendingVetoMessage, ReleaseDecision, ServerTime, SignedRoster, SignedTenantAdminSet,
        SignerKind,
    },
    AccountId, DeviceId, ItemId, SpaceId,
};
use openmls::prelude::{
    tls_codec::{Deserialize, Serialize},
    Ciphersuite, MlsMessageIn, WireFormat,
};
use std::collections::BTreeMap;

pub enum Attack {
    /// Claim for every roster of `account` that the one it is built on is missing.
    ClaimParentMissing {
        account: AccountId,
    },
    /// Store and deliver rosters and late vetoes of `account` that an honest server refuses,
    /// whatever the reason. The sender is told that they were accepted.
    DeliverLateObjects {
        account: AccountId,
    },
    /// Release the escrow share of `account` on request, ignoring the release policy
    /// (no delay, cancel or veto check). The client gate must still refuse it.
    EarlyEscrowRelease {
        account: AccountId,
    },
    /// Ignore `PendingVeto` blobs when evaluating the R1 escrow release policy for `account`,
    /// releasing once the server delay has elapsed (models the R1 operator-collusion limit).
    WithholdVetoFromEscrow {
        account: AccountId,
    },
    /// Retain pre-rotation escrow shares even after `escrow_delete_before` and replay the share
    /// stored for `replay_epoch` when `escrow_release` is called for `account`.
    RetainAndReplayEscrowShare {
        account: AccountId,
        replay_epoch: u64,
    },
    /// Release the latest tenant escrow share of `account` immediately, ignoring policy, delay,
    /// approvals, vetoes and cancels.
    EarlyTenantEscrowRelease {
        account: AccountId,
    },
    /// Ignore `PendingVeto` (`deny_tenant_history` / `deny_pending`) blobs when evaluating
    /// `tenant_escrow_release_allowed` for `account` (models the tenant-escrow operator-collusion
    /// limit).
    WithholdDenyFromTenantEscrow {
        account: AccountId,
    },
    /// Substitute `set` in place of the honestly stored `SignedTenantAdminSet` during tenant
    /// escrow decisions (models forged, tampered, or stale/replayed admin lists).
    SubstituteTenantAdminSet {
        set: SignedTenantAdminSet,
    },
    /// Append a forged, outsider, or replayed `AdminApproval` to the approvals evaluated by
    /// tenant escrow decisions without modifying the honest store.
    InjectAdminApproval {
        approval: AdminApproval,
    },
    /// Answer `get_blob` with nothing for every key under `prefix`, while keeping honest storage
    /// (models a server that hides removal manifest pages or other side objects).
    WithholdBlobs {
        prefix: Vec<u8>,
    },
    /// Serve `with` instead of the honestly stored blob for `key` on `get_blob` (models swapped
    /// recovery / tenant seals while preserving honest storage).
    SwapBlob {
        key: Vec<u8>,
        with: Vec<u8>,
    },
    Replay {
        group: [u8; 32],
        seq: u64,
    },
    Reorder {
        group: [u8; 32],
    },
    Withhold {
        group: [u8; 32],
        from_seq: u64,
    },
    /// Drop one sequence number while delivering later messages in the stream.
    WithholdSeq {
        group: [u8; 32],
        seq: u64,
    },
    SubstituteRoster {
        account: AccountId,
        with: Vec<u8>,
    },
    RollbackRoster {
        account: AccountId,
        to_version: u64,
    },
    /// Hide matching signed roster entries and `pending-veto/` channel messages only on
    /// reads by `from_device`.
    /// When `signer_kind` is `Some(kind)`, only roster entries with that signer kind at
    /// `version` are suppressed; for `pending-veto/` messages, `None` or
    /// `Some(SignerKind::Device)` suppresses vetoes targeting a `version` proposal of
    /// `account` (for example, hiding a `Device` veto while still delivering a `Recovery`
    /// proposal at the same version).
    SuppressRoster {
        account: AccountId,
        version: u64,
        signer_kind: Option<SignerKind>,
        from_device: DeviceId,
    },
    /// Serve the source wrap relabelled to `to` on reads of `to` at the same epochs.
    SwapHistoryWrap {
        from: SpaceId,
        to: SpaceId,
    },
    RelabelItem {
        item: ItemId,
        to_space: SpaceId,
    },
    RewriteItemEpoch {
        item: ItemId,
        epoch: u64,
    },
    /// Serve a previously stored genuine revision of `item` instead of the latest one.
    RollbackItem {
        item: ItemId,
        to_version: u32,
    },
    SwapItem {
        item: ItemId,
        with: ItemId,
    },
    FlipContentType {
        item: ItemId,
    },
    DowngradeWelcome,
}

#[derive(Default)]
pub struct MaliciousServer {
    inner: HonestServer,
    attacks: Vec<Attack>,
    item_revisions: BTreeMap<(SpaceId, ItemId, u32), Vec<u8>>,
    retained_escrow: BTreeMap<(AccountId, u64), Vec<u8>>,
    pending_since: BTreeMap<[u8; 32], ServerTime>,
    server_now: ServerTime,
}

impl MaliciousServer {
    /// Enable a persistent read fault until clear_attacks is called.
    pub fn attack(&mut self, attack: Attack) {
        self.attacks.push(attack)
    }

    pub fn clear_attacks(&mut self) {
        self.attacks.clear()
    }

    /// Inspect a stored escrow share directly (for tests modelling retained pre-rotation shares).
    pub fn stored_escrow_share(&self, account: AccountId, account_epoch: u64) -> Option<Vec<u8>> {
        self.inner.stored_escrow_share(account, account_epoch)
    }

    /// Store the tenant seal's escrow share for `account_epoch` (first write wins in the honest
    /// store).
    pub fn tenant_escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        self.inner
            .tenant_escrow_upload(account, account_epoch, share)
    }

    /// Inspect a stored tenant escrow share directly.
    pub fn stored_tenant_escrow_share(
        &self,
        account: AccountId,
        account_epoch: u64,
    ) -> Option<Vec<u8>> {
        self.inner
            .stored_tenant_escrow_share(account, account_epoch)
    }

    /// Set the tenant's signed admin set in the honest store.
    pub fn set_tenant_admin_set(&mut self, set: SignedTenantAdminSet) {
        self.inner.set_tenant_admin_set(set)
    }

    /// Record an admin approval in the honest store.
    pub fn put_admin_approval(&mut self, approval: AdminApproval) {
        self.inner.put_admin_approval(approval)
    }

    /// Evaluate the tenant-seal release policy, applying any active malicious-server faults
    /// (`WithholdDenyFromTenantEscrow`, `SubstituteTenantAdminSet`, `InjectAdminApproval`).
    pub fn tenant_escrow_decision(
        &self,
        account: AccountId,
        recovery_hash: [u8; 32],
    ) -> ReleaseDecision {
        let withhold_deny = self.attacks.iter().any(
            |a| matches!(a, Attack::WithholdDenyFromTenantEscrow { account: x } if *x == account),
        );
        let substituted_set = self.attacks.iter().rev().find_map(|a| match a {
            Attack::SubstituteTenantAdminSet { set } => Some(set),
            _ => None,
        });
        let injected: Vec<AdminApproval> = self
            .attacks
            .iter()
            .filter_map(|a| match a {
                Attack::InjectAdminApproval { approval } => Some(approval.clone()),
                _ => None,
            })
            .collect();
        if !withhold_deny && substituted_set.is_none() && injected.is_empty() {
            return self.inner.tenant_escrow_decision(account, recovery_hash);
        }
        let Some(&since) = self.pending_since.get(&recovery_hash) else {
            return ReleaseDecision::Unverified;
        };
        let p = openmls_libcrux_crypto::Provider::default();
        let chain: Vec<SignedRoster> = self
            .inner
            .rosters_snapshot(account)
            .into_iter()
            .filter_map(|r| decode_exact(&r).ok())
            .collect();
        let vetoes: Vec<PendingVetoMessage> = if withhold_deny {
            Vec::new()
        } else {
            self.inner.vetoes_snapshot(account)
        };
        let mut all_approvals = self.inner.admin_approvals().to_vec();
        all_approvals.extend(injected);
        let admin_set = substituted_set.or_else(|| self.inner.tenant_admin_set());
        let approvals = admin_set.map(|set| EscrowApprovals {
            admin_set: set,
            approvals: &all_approvals,
        });
        tenant_escrow_release_allowed(
            account,
            &chain,
            &vetoes,
            recovery_hash,
            since,
            self.server_now,
            approvals,
            openmls::prelude::OpenMlsProvider::crypto(&p),
        )
    }

    /// Release the latest tenant escrow share for `recovery_hash`, applying any active faults.
    pub fn tenant_escrow_release(
        &mut self,
        account: AccountId,
        recovery_hash: [u8; 32],
    ) -> Option<(u64, Vec<u8>)> {
        let early = self
            .attacks
            .iter()
            .any(|a| matches!(a, Attack::EarlyTenantEscrowRelease { account: x } if *x == account));
        if early {
            return self.inner.latest_tenant_escrow_share(account);
        }
        if self.tenant_escrow_decision(account, recovery_hash) != ReleaseDecision::Release {
            return None;
        }
        self.inner.latest_tenant_escrow_share(account)
    }

    fn roster_delivery(&mut self, id: AccountId, recipient: Option<DeviceId>) -> Vec<Vec<u8>> {
        let mut chain = if self.delivers_late(id) {
            self.inner.rosters_snapshot(id)
        } else {
            self.inner.rosters(id)
        };
        for attack in &self.attacks {
            match attack {
                Attack::SubstituteRoster { account, with } if *account == id => {
                    if let Some(tip) = chain.last_mut() {
                        tip.clone_from(with)
                    }
                }
                Attack::RollbackRoster {
                    account,
                    to_version,
                } if *account == id => {
                    chain.retain(|r| version(r).is_none_or(|v| v <= *to_version));
                }
                Attack::SuppressRoster {
                    account,
                    version: v,
                    signer_kind,
                    from_device,
                } if *account == id && Some(*from_device) == recipient => {
                    chain.retain(|r| {
                        let Ok(signed) = decode_exact::<SignedRoster>(r) else {
                            return true;
                        };
                        !(signed.roster.account == *account
                            && signed.roster.version == *v
                            && signer_kind.is_none_or(|kind| signed.signer_kind == kind))
                    });
                }
                _ => {}
            }
        }
        chain
    }

    /// Publish a list without the check whether it verifies, see
    /// [`HonestServer::publish_unverified_roster`].
    pub fn publish_unverified_roster(
        &mut self,
        account: AccountId,
        r: Vec<u8>,
    ) -> Result<(), PublishRefusal> {
        let answer = self.inner.publish_unverified_roster(account, r.clone());
        self.after_publish(account, r, answer)
    }

    /// Store a refused list anyway if an attack says so, and note when a recovery arrived.
    fn after_publish(
        &mut self,
        account: AccountId,
        r: Vec<u8>,
        answer: Result<(), PublishRefusal>,
    ) -> Result<(), PublishRefusal> {
        if let Err(refusal) = answer {
            if !self.delivers_late(account) {
                return Err(refusal);
            }
            self.inner.store_roster(account, r.clone());
        }
        if let Ok(signed) = decode_exact::<SignedRoster>(&r) {
            if signed.signer_kind == SignerKind::Recovery {
                let p = openmls_libcrux_crypto::Provider::default();
                if let Ok(hash) = signed.hash(openmls::prelude::OpenMlsProvider::crypto(&p)) {
                    self.pending_since.entry(hash).or_insert(self.server_now);
                }
            }
        }
        Ok(())
    }

    fn delivers_late(&self, id: AccountId) -> bool {
        self.attacks
            .iter()
            .any(|a| matches!(a, Attack::DeliverLateObjects { account } if *account == id))
    }

    fn is_veto_suppressed(&mut self, key: &[u8], recipient: DeviceId) -> bool {
        if !key.starts_with(b"pending-veto/") {
            return false;
        }
        let Some(raw) = self.inner.get_blob(key) else {
            return false;
        };
        let Ok(msg) = decode_exact::<PendingVetoMessage>(&raw) else {
            return false;
        };
        self.attacks.iter().any(|attack| match attack {
            Attack::SuppressRoster {
                account,
                version,
                signer_kind,
                from_device,
            } => {
                *from_device == recipient
                    && msg.proposal.roster.account == *account
                    && msg.proposal.roster.version == *version
                    && signer_kind.is_none_or(|kind| kind == SignerKind::Device)
            }
            _ => false,
        })
    }
}

fn version(raw: &[u8]) -> Option<u64> {
    Some(decode_exact::<SignedRoster>(raw).ok()?.roster.version)
}

// Typed TLS decode and re-encode of an RFC 9420 MLSMessage(Welcome),
// rewriting only cipher_suite to the classical suite.
fn downgrade(raw: &mut Vec<u8>) -> bool {
    if !decode_exact::<MlsMessageIn>(raw).is_ok_and(|m| m.wire_format() == WireFormat::Welcome) {
        return false;
    }
    let mut rest = raw.as_slice();
    let Ok(version) = u16::tls_deserialize(&mut rest) else {
        return false;
    };
    let Ok(wire_format) = u16::tls_deserialize(&mut rest) else {
        return false;
    };
    let Ok(_suite) = u16::tls_deserialize(&mut rest) else {
        return false;
    };
    let Ok(secrets) = Vec::<u8>::tls_deserialize(&mut rest) else {
        return false;
    };
    let Ok(encrypted_group_info) = Vec::<u8>::tls_deserialize(&mut rest) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let classical = u16::from(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519);
    let mut out = Vec::with_capacity(raw.len());
    if version.tls_serialize(&mut out).is_err()
        || wire_format.tls_serialize(&mut out).is_err()
        || classical.tls_serialize(&mut out).is_err()
        || secrets.tls_serialize(&mut out).is_err()
        || encrypted_group_info.tls_serialize(&mut out).is_err()
    {
        return false;
    }
    *raw = out;
    true
}

impl DeliveryServer for MaliciousServer {
    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64 {
        self.inner.post(group, msg)
    }

    fn post_as(
        &mut self,
        login: &Login,
        group: [u8; 32],
        msg: Vec<u8>,
    ) -> Result<u64, PublishRefusal> {
        self.inner.post_as(login, group, msg)
    }

    fn post_commit(&mut self, group: [u8; 32], epoch: u64, commit: Vec<u8>) -> Option<u64> {
        self.inner.post_commit(group, epoch, commit)
    }

    fn post_commit_as(
        &mut self,
        login: &Login,
        group: [u8; 32],
        epoch: u64,
        commit: Vec<u8>,
    ) -> Result<Option<u64>, PublishRefusal> {
        self.inner.post_commit_as(login, group, epoch, commit)
    }

    fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)> {
        let mut messages = self.inner.fetch(group, since);
        for attack in &self.attacks {
            match *attack {
                Attack::Replay { group: g, seq } if g == group => {
                    if let Some(replay) = self
                        .inner
                        .fetch(group, seq.saturating_sub(1))
                        .into_iter()
                        .next()
                        .filter(|(n, _)| *n == seq)
                    {
                        messages.insert(0, replay);
                    }
                }
                Attack::Reorder { group: g } if g == group => messages.reverse(),
                Attack::Withhold { group: g, from_seq } if g == group => {
                    messages.retain(|(seq, _)| *seq < from_seq)
                }
                Attack::WithholdSeq {
                    group: g,
                    seq: drop_seq,
                } if g == group => messages.retain(|(seq, _)| *seq != drop_seq),
                _ => {}
            }
        }
        messages
    }

    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
        if key.starts_with(b"item/") {
            if let Ok(sealed) = decode_exact::<SealedItem>(&bytes) {
                self.item_revisions.insert(
                    (
                        sealed.header.space,
                        sealed.header.item,
                        sealed.header.item_version,
                    ),
                    bytes.clone(),
                );
            }
        }
        let late_veto = key.starts_with(b"pending-veto/")
            && decode_exact::<PendingVetoMessage>(&bytes)
                .is_ok_and(|m| self.delivers_late(m.proposal.roster.account));
        self.inner.put_blob(key.clone(), bytes.clone());
        if late_veto {
            self.inner.store_blob(key, bytes);
        }
    }

    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        if self
            .attacks
            .iter()
            .any(|a| matches!(a, Attack::WithholdBlobs { prefix } if key.starts_with(prefix)))
        {
            return None;
        }
        if let Some(with) = self.attacks.iter().rev().find_map(|a| match a {
            Attack::SwapBlob { key: k, with } if k.as_slice() == key => Some(with.clone()),
            _ => None,
        }) {
            return Some(with);
        }
        let mut blob = self.inner.get_blob(key)?;
        // ArchiveEntry and WrappedHistoryKey have identical wire layouts.
        // Select the storage namespace before decoding either type.
        if key.starts_with(b"wrap/") {
            for attack in &self.attacks {
                let Attack::SwapHistoryWrap { from, to } = *attack else {
                    continue;
                };
                let Ok(dst) = decode_exact::<WrappedHistoryKey>(&blob) else {
                    continue;
                };
                if dst.space != to || dst.from_epoch.checked_add(1) != Some(dst.to_epoch) {
                    continue;
                }
                let source = self
                    .inner
                    .list_blobs(b"wrap/")
                    .into_iter()
                    .filter_map(|k| self.inner.get_blob(&k))
                    .find_map(|raw| {
                        let src = decode_exact::<WrappedHistoryKey>(&raw).ok()?;
                        (src.space == from
                            && src.from_epoch == dst.from_epoch
                            && src.to_epoch == dst.to_epoch)
                            .then_some(src)
                    });
                if let Some(mut other) = source {
                    other.space = to;
                    blob = other.tls_serialize_detached().ok()?;
                }
            }
        } else if key.starts_with(b"item/") && !self.attacks.is_empty() {
            let Ok(mut sealed) = decode_exact::<SealedItem>(&blob) else {
                return Some(blob);
            };
            for attack in &self.attacks {
                let header = &mut sealed.header;
                match *attack {
                    Attack::RelabelItem { item, to_space } if header.item == item => {
                        header.space = to_space
                    }
                    Attack::RewriteItemEpoch { item, epoch } if header.item == item => {
                        header.epoch = epoch
                    }
                    Attack::RollbackItem { item, to_version } if header.item == item => {
                        if let Some(older) = self
                            .item_revisions
                            .get(&(header.space, item, to_version))
                            .and_then(|raw| decode_exact::<SealedItem>(raw).ok())
                        {
                            sealed = older;
                        }
                    }
                    Attack::FlipContentType { item } if header.item == item => {
                        header.content_type = match header.content_type {
                            ContentType::Mail => ContentType::File,
                            _ => ContentType::Mail,
                        };
                    }
                    Attack::SwapItem { item, with } if header.item == item => {
                        if let Some(other) = self
                            .inner
                            .get_blob(&item_blob_key(header.space, with))
                            .and_then(|raw| decode_exact::<SealedItem>(&raw).ok())
                        {
                            sealed = other;
                        }
                    }
                    _ => {}
                }
            }
            blob = sealed.tls_serialize_detached().ok()?;
        } else if key.starts_with(b"chunked/") && !self.attacks.is_empty() {
            let desc_len = DESCRIPTOR_WIRE_LEN as usize;
            let Some((head, tail)) = blob.split_at_checked(desc_len) else {
                return Some(blob);
            };
            let Ok(mut desc) = decode_exact::<ChunkDescriptor>(head) else {
                return Some(blob);
            };
            let mut body = tail.to_vec();
            for attack in &self.attacks {
                match *attack {
                    Attack::RelabelItem { item, to_space } if desc.header.item == item => {
                        desc.header.space = to_space;
                    }
                    Attack::RewriteItemEpoch { item, epoch } if desc.header.item == item => {
                        desc.header.epoch = epoch;
                    }
                    Attack::SwapItem { item, with } if desc.header.item == item => {
                        if let Some(other) = self
                            .inner
                            .get_blob(&chunked_blob_key(desc.header.space, with))
                        {
                            if let Some((o_head, o_tail)) = other.split_at_checked(desc_len) {
                                if let Ok(o_desc) = decode_exact::<ChunkDescriptor>(o_head) {
                                    desc = o_desc;
                                    body = o_tail.to_vec();
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let mut rebuilt = desc.tls_serialize_detached().ok()?;
            rebuilt.extend_from_slice(&body);
            blob = rebuilt;
        }
        Some(blob)
    }

    fn get_blob_for(&mut self, key: &[u8], recipient: DeviceId) -> Option<Vec<u8>> {
        if self.is_veto_suppressed(key, recipient) {
            return None;
        }
        self.get_blob(key)
    }

    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.inner.list_blobs(prefix)
    }

    fn list_blobs_for(&mut self, prefix: &[u8], recipient: DeviceId) -> Vec<Vec<u8>> {
        let keys = self.inner.list_blobs(prefix);
        keys.into_iter()
            .filter(|key| !self.is_veto_suppressed(key, recipient))
            .collect()
    }

    fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>) {
        self.inner.send_welcome(device, bytes)
    }

    fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>> {
        let mut welcomes = self.inner.take_welcomes(device);
        if self
            .attacks
            .iter()
            .any(|a| matches!(a, Attack::DowngradeWelcome))
        {
            for raw in &mut welcomes {
                if downgrade(raw) {
                    continue;
                }
                // Account pairing transports (cursor, (Welcome, sealed confirmation)).
                if let Ok((cursor, (mut welcome, confirmation))) =
                    decode_exact::<(u64, (Vec<u8>, Vec<u8>))>(raw)
                {
                    if downgrade(&mut welcome) {
                        if let Ok(encoded) =
                            (cursor, (welcome, confirmation)).tls_serialize_detached()
                        {
                            *raw = encoded;
                            continue;
                        }
                    }
                }
                if let Ok((mut welcome, confirmation)) = decode_exact::<(Vec<u8>, Vec<u8>)>(raw) {
                    if downgrade(&mut welcome) {
                        if let Ok(encoded) = (welcome, confirmation).tls_serialize_detached() {
                            *raw = encoded
                        }
                    }
                }
            }
        }
        welcomes
    }

    fn post_veto(&mut self, message: &PendingVetoMessage) -> Result<(), PublishRefusal> {
        let sent = self.inner.post_veto(message);
        if sent.is_err() && self.delivers_late(message.proposal.roster.account) {
            if let Ok(wire) = message.tls_serialize_detached() {
                self.inner.store_blob(veto_key(message), wire);
            }
            return Ok(());
        }
        sent
    }

    fn knows_roster_format(&mut self, version_tag: u16) -> bool {
        self.inner.knows_roster_format(version_tag)
    }

    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) -> Result<(), PublishRefusal> {
        let claims =
            |a: &Attack| matches!(a, Attack::ClaimParentMissing { account: x } if *x == account);
        if self.attacks.iter().any(claims) {
            return Err(PublishRefusal::ParentMissing);
        }
        let answer = self.inner.publish_roster(account, r.clone());
        self.after_publish(account, r, answer)
    }

    fn escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        self.retained_escrow
            .entry((account, account_epoch))
            .or_insert_with(|| share.clone());
        self.inner.escrow_upload(account, account_epoch, share)
    }

    fn tenant_escrow_upload(&mut self, account: AccountId, account_epoch: u64, share: Vec<u8>) {
        self.inner
            .tenant_escrow_upload(account, account_epoch, share)
    }

    fn escrow_release(
        &mut self,
        account: AccountId,
        account_epoch: u64,
        recovery_hash: [u8; 32],
    ) -> Option<Vec<u8>> {
        if let Some(replay_epoch) = self.attacks.iter().rev().find_map(|a| match *a {
            Attack::RetainAndReplayEscrowShare {
                account: x,
                replay_epoch,
            } if x == account => Some(replay_epoch),
            _ => None,
        }) {
            return self.retained_escrow.get(&(account, replay_epoch)).cloned();
        }
        let early = self
            .attacks
            .iter()
            .any(|a| matches!(a, Attack::EarlyEscrowRelease { account: x } if *x == account));
        if early {
            return self.inner.stored_escrow_share(account, account_epoch);
        }
        let withhold_veto = self
            .attacks
            .iter()
            .any(|a| matches!(a, Attack::WithholdVetoFromEscrow { account: x } if *x == account));
        if withhold_veto {
            let since = *self.pending_since.get(&recovery_hash)?;
            let chain: Vec<SignedRoster> = self
                .inner
                .rosters(account)
                .into_iter()
                .filter_map(|r| decode_exact(&r).ok())
                .collect();
            let p = openmls_libcrux_crypto::Provider::default();
            if escrow_release_allowed(
                account,
                &chain,
                &[],
                recovery_hash,
                since,
                self.server_now,
                openmls::prelude::OpenMlsProvider::crypto(&p),
            ) == ReleaseDecision::Release
            {
                return self.inner.stored_escrow_share(account, account_epoch);
            }
            return None;
        }
        self.inner
            .escrow_release(account, account_epoch, recovery_hash)
    }

    fn escrow_delete_before(&mut self, account: AccountId, keep_epoch: u64) {
        self.inner.escrow_delete_before(account, keep_epoch)
    }

    fn set_server_time(&mut self, now: gotthard_core::roster::ServerTime) {
        self.server_now = now;
        self.inner.set_server_time(now)
    }

    fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>> {
        self.roster_delivery(account, None)
    }

    fn rosters_for(&mut self, account: AccountId, device: DeviceId) -> Vec<Vec<u8>> {
        self.roster_delivery(account, Some(device))
    }

    fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>) {
        self.inner.publish_key_package(device, kp)
    }

    fn withdraw_key_packages(&mut self, device: DeviceId, kps: &[Vec<u8>]) {
        self.inner.withdraw_key_packages(device, kps)
    }

    fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>> {
        self.inner.claim_key_package(device)
    }

    fn all_stored_bytes(&self) -> Vec<Vec<u8>> {
        self.inner.all_stored_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gotthard_core::{
        history::ArchiveEntry, item::ItemHeader, GOTTHARD_SUITE, PROTOCOL_VERSION,
    };

    /// The malicious server passes a commit on with its login, so the honest server's check
    /// still runs: a device on no list is refused, and the epoch stays free for a listed one.
    #[test]
    fn a_commit_keeps_the_login_check() {
        let mut s = MaliciousServer::default();
        let (first, _) = crate::TestClient::first_device(&mut s, crate::sample(1_000));
        let group = first.account.id().0;
        let epoch = first.account.epoch();
        let p = openmls_libcrux_crypto::Provider::new().unwrap();
        let stranger = gotthard_core::device::Device::generate(&p, first.device.account).unwrap();
        let refused = s.post_commit_as(&Login::from(&stranger), group, epoch, vec![1]);
        assert_eq!(refused, Err(PublishRefusal::NotOnList));
        let listed = s.post_commit_as(&Login::from(&first.device), group, epoch, vec![2]);
        assert!(matches!(listed, Ok(Some(_))));
    }

    #[test]
    fn a_wrap_substitution_matches_both_epochs_and_preserves_storage() {
        let mut s = MaliciousServer::default();
        let from = SpaceId([1; 32]);
        let to = SpaceId([2; 32]);
        let wrap = |space: SpaceId, epoch: u64, body: u8| {
            WrappedHistoryKey {
                author: gotthard_core::authorship::AuthorSig {
                    account: AccountId([7; 32]),
                    device: DeviceId([8; 16]),
                    roster_version: 0,
                    sig: vec![0; 64],
                },
                version_tag: PROTOCOL_VERSION,
                space,
                from_epoch: epoch,
                to_epoch: epoch + 1,
                nonce: [0; 12],
                ct: vec![body; 48],
            }
            .tls_serialize_detached()
            .unwrap()
        };
        s.put_blob(b"wrap/0".to_vec(), wrap(from, 3, 10));
        s.put_blob(b"wrap/1".to_vec(), wrap(from, 4, 11));
        s.put_blob(b"wrap/2".to_vec(), wrap(to, 4, 12));
        s.put_blob(b"wrap/3".to_vec(), wrap(to, 5, 13));
        let archive = ArchiveEntry {
            version_tag: PROTOCOL_VERSION,
            space: to,
            space_epoch: 4,
            account_epoch: 5,
            nonce: [0; 12],
            ct: vec![12],
            author: gotthard_core::authorship::AuthorSig {
                account: AccountId([3; 32]),
                device: DeviceId([4; 16]),
                roster_version: 0,
                sig: vec![0xCC; 64],
            },
        }
        .tls_serialize_detached()
        .unwrap();
        s.put_blob(b"archive/0".to_vec(), archive.clone());
        s.attack(Attack::SwapHistoryWrap { from, to });
        assert_eq!(s.get_blob(b"archive/0"), Some(archive));
        // Substituted wrap carries `from`'s payload relabelled to `to` so receivers hit AEAD.
        assert_eq!(s.get_blob(b"wrap/2"), Some(wrap(to, 4, 11)));
        assert_eq!(s.get_blob(b"wrap/3"), Some(wrap(to, 5, 13)));
        s.clear_attacks();
        assert_eq!(s.get_blob(b"wrap/2"), Some(wrap(to, 4, 12)));
    }

    #[test]
    fn c_item_rollback_serves_older_revision_and_preserves_latest() {
        let mut s = MaliciousServer::default();
        let space = SpaceId([4; 32]);
        let item = ItemId([5; 16]);
        let record = |item_version: u32, body: &[u8]| {
            SealedItem {
                header: ItemHeader {
                    version_tag: PROTOCOL_VERSION,
                    suite: u16::from(GOTTHARD_SUITE),
                    space,
                    epoch: 1,
                    item,
                    item_version,
                    content_type: ContentType::Mail,
                },
                nonce: [item_version as u8; 12],
                ct: body.to_vec(),
                author: gotthard_core::authorship::AuthorSig {
                    account: AccountId([1; 32]),
                    device: DeviceId([2; 16]),
                    roster_version: 0,
                    sig: vec![0xAA; 64],
                },
            }
            .tls_serialize_detached()
            .unwrap()
        };
        let key = item_blob_key(space, item);
        let v1 = record(1, b"rev1");
        let v2 = record(2, b"rev2");
        s.put_blob(key.clone(), v1.clone());
        s.put_blob(key.clone(), v2.clone());

        assert_eq!(s.get_blob(&key), Some(v2.clone()));
        s.attack(Attack::RollbackItem {
            item,
            to_version: 1,
        });
        assert_eq!(s.get_blob(&key), Some(v1));
        s.clear_attacks();
        assert_eq!(s.get_blob(&key), Some(v2));
    }

    #[test]
    fn b_withhold_seq_drops_only_target_message() {
        let mut s = MaliciousServer::default();
        let group = [9u8; 32];
        let s1 = s.post(group, b"m1".to_vec());
        let s2 = s.post(group, b"m2".to_vec());
        let s3 = s.post(group, b"m3".to_vec());

        s.attack(Attack::WithholdSeq { group, seq: s2 });
        let fetched = s.fetch(group, 0);
        assert_eq!(fetched, vec![(s1, b"m1".to_vec()), (s3, b"m3".to_vec())]);
        s.clear_attacks();
        assert_eq!(s.fetch(group, 0).len(), 3);
    }

    #[test]
    fn b_item_rewrites_are_scoped_and_preserve_payload() {
        let mut s = MaliciousServer::default();
        let item = ItemId([1; 16]);
        let other = ItemId([2; 16]);
        let record = |space: u8, epoch: u64, id: ItemId| {
            SealedItem {
                header: ItemHeader {
                    version_tag: PROTOCOL_VERSION,
                    suite: u16::from(GOTTHARD_SUITE),
                    space: SpaceId([space; 32]),
                    epoch,
                    item: id,
                    item_version: 5,
                    content_type: ContentType::Mail,
                },
                nonce: [0; 12],
                ct: b"payload".to_vec(),
                author: gotthard_core::authorship::AuthorSig {
                    account: AccountId([1; 32]),
                    device: DeviceId([2; 16]),
                    roster_version: 0,
                    sig: vec![0xBB; 64],
                },
            }
            .tls_serialize_detached()
            .unwrap()
        };
        s.put_blob(b"item/0".to_vec(), record(1, 4, item));
        s.put_blob(b"item/1".to_vec(), record(1, 4, other));
        s.attack(Attack::RelabelItem {
            item,
            to_space: SpaceId([3; 32]),
        });
        s.attack(Attack::RewriteItemEpoch { item, epoch: 8 });
        assert_eq!(s.get_blob(b"item/0"), Some(record(3, 8, item)));
        assert_eq!(s.get_blob(b"item/1"), Some(record(1, 4, other)));
        s.clear_attacks();
        assert_eq!(s.get_blob(b"item/0"), Some(record(1, 4, item)));
    }

    #[test]
    fn d_suppress_roster_is_scoped_to_entry_and_recipient() {
        let mut s = MaliciousServer::default();
        let (a, _) = crate::TestClient::first_device(&mut s, crate::sample(100));
        let account = a.device.account;
        let target = DeviceId([2; 16]);
        let other = DeviceId([3; 16]);
        let base: SignedRoster = decode_exact(&s.rosters(account)[0]).unwrap();
        let make = |version: u64, signer_kind: SignerKind| {
            let mut r = base.clone();
            r.roster.version = version;
            r.signer_kind = signer_kind;
            r.tls_serialize_detached().unwrap()
        };
        let v0 = s.rosters(account)[0].clone();
        let v1_recovery = make(1, SignerKind::Recovery);
        let v1_veto = make(1, SignerKind::Device);
        // Their signatures are wrong. Here only the delivery matters.
        for raw in [&v1_recovery, &v1_veto] {
            s.publish_unverified_roster(account, raw.clone()).unwrap();
        }

        s.attack(Attack::SuppressRoster {
            account,
            version: 1,
            signer_kind: Some(SignerKind::Device),
            from_device: target,
        });
        assert_eq!(
            s.rosters_for(account, target),
            vec![v0.clone(), v1_recovery.clone()]
        );
        assert_eq!(
            s.rosters_for(account, other),
            vec![v0.clone(), v1_recovery.clone(), v1_veto.clone()]
        );
        assert_eq!(s.rosters(account), vec![v0, v1_recovery, v1_veto]);
    }

    #[test]
    fn d_suppress_roster_hides_pending_veto_channel_per_recipient() {
        use openmls::prelude::OpenMlsProvider;

        let mut s = MaliciousServer::default();
        let (mut a, code) = crate::TestClient::first_device(&mut s, crate::sample(100));
        let mut b = a.add_own_device(&mut s, crate::sample(100));
        let c = a.add_own_device(&mut s, crate::sample(100));
        b.sync(&mut s, crate::sample(100)).unwrap();
        let account = a.device.account;
        let chain: Vec<_> = a.account.roster().history().cloned().collect();
        let p_new = openmls_libcrux_crypto::Provider::new().unwrap();
        let rec_dev = gotthard_core::device::Device::generate(&p_new, account).unwrap();
        let (proposal, _) = gotthard_core::recovery::start_recovery(
            &p_new,
            &code,
            &chain,
            &rec_dev,
            crate::sample(200),
        )
        .unwrap();
        let hash = proposal.hash(a.p.crypto()).unwrap();
        a.account
            .roster()
            .apply(proposal.clone(), crate::sample(200), a.p.crypto())
            .unwrap();
        a.deny_pending(
            &mut s,
            hash,
            crate::sample(210),
            &mut gotthard_core::VecSink::default(),
        )
        .unwrap();

        let keys = s.list_blobs(b"pending-veto/");
        assert_eq!(keys.len(), 1);

        s.attack(Attack::SuppressRoster {
            account,
            version: proposal.roster.version,
            signer_kind: Some(SignerKind::Device),
            from_device: c.device.id,
        });
        assert!(s.list_blobs_for(b"pending-veto/", c.device.id).is_empty());
        assert!(s.get_blob_for(&keys[0], c.device.id).is_none());
        assert_eq!(s.list_blobs_for(b"pending-veto/", b.device.id), keys);
        assert!(s.get_blob_for(&keys[0], b.device.id).is_some());

        // Suppressing only Recovery does not suppress Device-signed pending vetoes.
        s.clear_attacks();
        s.attack(Attack::SuppressRoster {
            account,
            version: proposal.roster.version,
            signer_kind: Some(SignerKind::Recovery),
            from_device: c.device.id,
        });
        assert_eq!(s.list_blobs_for(b"pending-veto/", c.device.id), keys);
    }

    #[test]
    fn withhold_veto_from_escrow_ignores_veto_after_delay_and_preserves_storage() {
        use gotthard_core::roster::RECOVERY_DELAY_SECS;
        use openmls::prelude::OpenMlsProvider;

        let mut s = MaliciousServer::default();
        let (mut a, code) = crate::TestClient::first_device(&mut s, crate::sample(100));
        let account = a.device.account;
        let epoch = a.account.epoch();
        let chain: Vec<_> = a.account.roster().history().cloned().collect();
        let p_new = openmls_libcrux_crypto::Provider::new().unwrap();
        let rec_dev = gotthard_core::device::Device::generate(&p_new, account).unwrap();
        let (proposal, _) = gotthard_core::recovery::start_recovery(
            &p_new,
            &code,
            &chain,
            &rec_dev,
            crate::sample(200),
        )
        .unwrap();
        let hash = proposal.hash(p_new.crypto()).unwrap();
        s.set_server_time(ServerTime(200));
        s.publish_roster(account, proposal.tls_serialize_detached().unwrap())
            .unwrap();
        a.account
            .roster()
            .apply(proposal, crate::sample(200), a.p.crypto())
            .unwrap();
        a.deny_pending(
            &mut s,
            hash,
            crate::sample(210),
            &mut gotthard_core::VecSink::default(),
        )
        .unwrap();

        // Honest behaviour: veto blocks release even after the 72 h delay.
        s.set_server_time(ServerTime(200 + RECOVERY_DELAY_SECS));
        assert_eq!(s.escrow_release(account, epoch, hash), None);

        // Under WithholdVetoFromEscrow: still refuses before delay, releases once matured.
        s.attack(Attack::WithholdVetoFromEscrow { account });
        s.set_server_time(ServerTime(200 + RECOVERY_DELAY_SECS - 1));
        assert_eq!(s.escrow_release(account, epoch, hash), None);
        s.set_server_time(ServerTime(200 + RECOVERY_DELAY_SECS));
        assert_eq!(
            s.escrow_release(account, epoch, hash),
            s.stored_escrow_share(account, epoch)
        );

        // Clearing attacks restores honest veto enforcement.
        s.clear_attacks();
        assert_eq!(s.escrow_release(account, epoch, hash), None);
    }

    #[test]
    fn retain_and_replay_escrow_share_serves_deleted_epoch_and_clears() {
        let mut s = MaliciousServer::default();
        let account = AccountId([0x44; 32]);
        let old_share = vec![0x11; 32];
        let new_share = vec![0x22; 32];
        s.escrow_upload(account, 0, old_share.clone());
        s.escrow_upload(account, 1, new_share.clone());
        s.escrow_delete_before(account, 1);
        assert_eq!(s.stored_escrow_share(account, 0), None);
        assert_eq!(s.stored_escrow_share(account, 1), Some(new_share));

        s.attack(Attack::RetainAndReplayEscrowShare {
            account,
            replay_epoch: 0,
        });
        assert_eq!(s.escrow_release(account, 1, [0; 32]), Some(old_share));
        s.clear_attacks();
        assert_eq!(s.escrow_release(account, 1, [0; 32]), None);
    }

    #[test]
    fn swap_blob_preserves_honest_storage_and_clears() {
        let mut s = MaliciousServer::default();
        s.put_blob(b"tenant-recovery-seal/a".to_vec(), b"real".to_vec());
        s.attack(Attack::SwapBlob {
            key: b"tenant-recovery-seal/a".to_vec(),
            with: b"swapped".to_vec(),
        });
        assert_eq!(
            s.get_blob(b"tenant-recovery-seal/a"),
            Some(b"swapped".to_vec())
        );
        s.clear_attacks();
        assert_eq!(
            s.get_blob(b"tenant-recovery-seal/a"),
            Some(b"real".to_vec())
        );
    }
}
