//! Honest fixtures for pairing and processing account-group delivery.
use crate::DeliveryServer;
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, PairingOffer},
    chunked::{
        open_object, seal_object, validate_descriptor, ChunkDescriptor, ItemFormat, TrustedItemRef,
        DESCRIPTOR_WIRE_LEN,
    },
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{unwrap_chain, wrap, ArchiveEntry, HistoryKey, WrappedHistoryKey},
    item::{open_item_with_ref, seal_item, ContentType, SealedItem},
    policy::RosterDirectory,
    recovery::{
        complete_recovery, is_single_account_group_info, observe_recovery, open_recovery_seal,
        start_recovery, RecoverySeal,
    },
    roster::{ExpiryVetoMessage, RosterChange, RosterView, SignedRoster},
    space::{Space, SpaceEvent, SpaceRule},
    AccountId, AdmissionReason, CoreError, DeviceId, ItemId, RecoveryCode, SpaceId, TimeSample,
    VecSink, GOTTHARD_SUITE, MAX_HISTORY_WALK,
};
use openmls::prelude::{
    tls_codec::Serialize, KeyPackageIn, OpenMlsCrypto, OpenMlsProvider, ProtocolVersion,
};
use openmls_libcrux_crypto::Provider;

use std::collections::BTreeMap;

pub struct TestClient {
    pub spaces: BTreeMap<SpaceId, Space>,
    archived_space_keys: BTreeMap<SpaceId, Vec<HistoryKey>>,
    now: TimeSample,
    pub p: Provider,
    pub device: Device,
    pub account: Account,
    cursor: u64,
}

fn provider() -> Result<Provider, CoreError> {
    Provider::new().map_err(|_| CoreError::Mls("test provider unavailable".into()))
}

fn bytes(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    value.tls_serialize_detached().map_err(|_| CoreError::Codec)
}

fn hex(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Blob key for the Q2.1(A) HPKE recovery seal: `recovery_seal/<account id>`.
pub fn recovery_seal_blob_key(account: AccountId) -> Vec<u8> {
    format!("recovery_seal/{}", hex(&account.0)).into_bytes()
}

/// Blob key for a sealed item: `item/<space id>/<item id>`.
pub fn item_blob_key(space: SpaceId, item: ItemId) -> Vec<u8> {
    format!("item/{}/{}", hex(&space.0), hex(&item.0)).into_bytes()
}

/// Blob key for a chunked sealed object: `chunked/<space id>/<item id>`.
pub fn chunked_blob_key(space: SpaceId, item: ItemId) -> Vec<u8> {
    format!("chunked/{}/{}", hex(&space.0), hex(&item.0)).into_bytes()
}

/// Blob key for a member device's account archive entry: `archive/<account id>/<space id>/<epoch>`.
pub fn archive_blob_key(account: AccountId, space: SpaceId, epoch: u64) -> Vec<u8> {
    format!("archive/{}/{}/{}", hex(&account.0), hex(&space.0), epoch).into_bytes()
}

/// Blob key prefix for all history wraps targeting `(space, to_epoch)`: `wrap/<space id>/<to_epoch>/`.
pub fn wrap_edge_prefix(space: SpaceId, to_epoch: u64) -> Vec<u8> {
    format!("wrap/{}/{}/", hex(&space.0), to_epoch).into_bytes()
}

/// Content-addressed blob key for a history wrap: `wrap/<space id>/<to_epoch>/<sha256>`.
///
/// Keying by the wrap hash ensures a losing-branch wrap cannot overwrite the winning wrap.
pub fn wrap_blob_key(
    space: SpaceId,
    to_epoch: u64,
    wrap_bytes: &[u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Vec<u8>, CoreError> {
    let digest = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), wrap_bytes)
        .map_err(|_| CoreError::Mls("wrap hash failed".into()))?;
    Ok(format!("wrap/{}/{}/{}", hex(&space.0), to_epoch, hex(&digest)).into_bytes())
}

/// Vetoes use a separate transport channel from the append-only roster log.
fn broadcast_veto(
    s: &mut dyn DeliveryServer,
    message: &ExpiryVetoMessage,
) -> Result<(), CoreError> {
    let key = format!(
        "expiry-veto/{}/{}/{}",
        hex(&message.proposal.roster.account.0),
        hex(&message.veto.proposal_hash),
        hex(&message.veto.signer_device.0)
    );
    s.put_blob(key.into_bytes(), bytes(message)?);
    Ok(())
}

fn load_wraps(
    s: &mut dyn DeliveryServer,
    space: SpaceId,
) -> Result<Vec<WrappedHistoryKey>, CoreError> {
    let prefix = format!("wrap/{}/", hex(&space.0)).into_bytes();
    let mut wraps = Vec::new();
    for key in s.list_blobs(&prefix) {
        if let Some(raw) = s.get_blob(&key) {
            wraps.push(decode_exact(&raw)?);
        }
    }
    Ok(wraps)
}

fn load_archives(
    s: &mut dyn DeliveryServer,
    account: AccountId,
) -> Result<Vec<ArchiveEntry>, CoreError> {
    let prefix = format!("archive/{}/", hex(&account.0)).into_bytes();
    let mut entries = Vec::new();
    for key in s.list_blobs(&prefix) {
        if let Some(raw) = s.get_blob(&key) {
            entries.push(decode_exact(&raw)?);
        }
    }
    Ok(entries)
}

/// Walk a wrap chain backward in chunks of at most `MAX_HISTORY_WALK` edges per call.
fn unwrap_chain_paginated(
    newest: &HistoryKey,
    wraps: &[WrappedHistoryKey],
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<Vec<HistoryKey>, CoreError> {
    let mut out = vec![newest.clone()];
    let mut cur = newest.clone();
    while cur.epoch > down_to {
        let target = cur
            .epoch
            .saturating_sub(MAX_HISTORY_WALK as u64)
            .max(down_to);
        let chunk = unwrap_chain(&cur, wraps, target, crypto)?;
        if let Some(last) = chunk.last() {
            cur = last.clone();
        }
        out.extend(chunk.into_iter().skip(1));
    }
    Ok(out)
}

/// Walk backward from `start_epoch` toward `down_to` in paginated chunks, stepping across
/// any `Deny` breaks using archived keys already stored in `space.history()` without
/// fabricating wraps.
fn unwrap_space_history(
    space: &mut Space,
    wraps: &[WrappedHistoryKey],
    start_epoch: u64,
    down_to: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    let id = space.id();
    let mut cur_epoch = start_epoch;
    loop {
        if cur_epoch <= down_to {
            break;
        }
        let Some(cur_key) = space.history().get(id, cur_epoch).cloned() else {
            break;
        };
        let chunk_target = cur_epoch
            .saturating_sub(MAX_HISTORY_WALK as u64)
            .max(down_to);
        match unwrap_chain(&cur_key, wraps, chunk_target, crypto) {
            Ok(recovered) => {
                space.history_mut().extend(recovered);
                cur_epoch = chunk_target;
            }
            Err(CoreError::HistoryGap { epoch: gap }) => {
                // Recover any contiguous segment before the gap.
                if gap + 1 < cur_epoch {
                    let partial = unwrap_chain(&cur_key, wraps, gap + 1, crypto)?;
                    space.history_mut().extend(partial);
                }
                // Bridge a Deny break only if an archived key for `gap` is already present.
                if space.history().get(id, gap).is_some() {
                    cur_epoch = gap;
                } else {
                    break;
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

impl TestClient {
    /// Infallible convenience for trusted test fixture setup only.
    pub fn first_device(s: &mut dyn DeliveryServer, now: TimeSample) -> (Self, RecoveryCode) {
        match Self::try_first_device(s, now) {
            Ok(pair) => pair,
            Err(_) => panic!("first-device test fixture failed"),
        }
    }

    pub fn try_first_device(
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        let p = provider()?;
        let id = AccountId::random(p.rand())?;
        let device = Device::generate(&p, id)?;
        let (code, public) = generate_recovery_key(&p)?;
        let seal = code.seal_keypair(id, p.crypto())?.public;
        let (account, first) = Account::create(&p, &device, public, seal, None, now)?;
        s.publish_roster(id, bytes(&first)?);
        s.publish_key_package(device.id, bytes(&device.key_package(&p)?)?);
        let client = Self {
            p,
            device,
            account,
            cursor: 0,
            spaces: BTreeMap::new(),
            archived_space_keys: BTreeMap::new(),
            now,
        };
        client.publish_account_recovery_state(s)?;
        Ok((client, code))
    }

    /// Convenience for an honest test fixture. Use `try_add_own_device`
    /// when exercising failed or adversarial deliveries.
    pub fn add_own_device(&mut self, s: &mut dyn DeliveryServer, now: TimeSample) -> Self {
        match self.try_add_own_device(s, now) {
            Ok(client) => client,
            Err(_) => panic!("device pairing test fixture failed"),
        }
    }

    pub fn try_add_own_device(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<Self, CoreError> {
        // Simulate the QR scan. This is the only out-of-band transfer.
        let offer = self.account.start_pairing(&self.p)?;
        let scanned = PairingOffer::from_bytes(&offer.to_bytes())?;
        let p = provider()?;
        let device = Device::generate(&p, scanned.account)?;
        let kp = device.key_package(&p)?;
        s.publish_key_package(device.id, seal_key_package(&p, &scanned, &kp)?);
        let incoming = s
            .claim_key_package(device.id)
            .ok_or(CoreError::PairingCodeMismatch)?;
        let approval = self
            .account
            .approve_device(&self.p, &offer, &incoming, now)?;
        let wrap_bytes = bytes(&approval.history_wrap)?;
        s.put_blob(
            wrap_blob_key(
                self.account.id(),
                approval.history_wrap.to_epoch,
                &wrap_bytes,
                self.p.crypto(),
            )?,
            wrap_bytes,
        );
        s.publish_roster(self.device.account, bytes(&approval.roster)?);
        self.cursor = s.post(self.account.id().0, approval.commit);
        // Carry the delivery cursor as queue metadata alongside the paired response.
        s.send_welcome(
            device.id,
            bytes(&(self.cursor, (approval.welcome, approval.confirmation)))?,
        );
        let deliveries = s.take_welcomes(device.id);
        let [envelope] = deliveries.as_slice() else {
            return Err(CoreError::Codec);
        };
        let (cursor, (welcome, confirmation)): (u64, (Vec<u8>, Vec<u8>)) = decode_exact(envelope)?;
        let chain = s
            .rosters_for(device.account, device.id)
            .iter()
            .map(|raw| decode_exact(raw))
            .collect::<Result<Vec<SignedRoster>, _>>()?;
        let mut account =
            Account::join(&p, &device, &scanned, &welcome, &chain, &confirmation, now)?;
        if account.epoch() > 0 {
            let wraps = load_wraps(s, account.id())?;
            if let Some(newest) = account.current_history_key().cloned() {
                match unwrap_chain_paginated(&newest, &wraps, 0, p.crypto()) {
                    Ok(recovered) => account.history_mut().extend(recovered),
                    Err(CoreError::HistoryGap { epoch }) => {
                        if epoch < newest.epoch {
                            let partial =
                                unwrap_chain_paginated(&newest, &wraps, epoch + 1, p.crypto())?;
                            account.history_mut().extend(partial);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        s.publish_key_package(device.id, bytes(&device.key_package(&p)?)?);
        self.now = now;
        self.publish_account_recovery_state(s)?;
        Ok(Self {
            p,
            device,
            cursor,
            spaces: BTreeMap::new(),
            archived_space_keys: BTreeMap::new(),
            now,
            account,
        })
    }

    pub fn receive_roster(
        &mut self,
        s: &mut dyn DeliveryServer,
        proposal: SignedRoster,
        now: TimeSample,
    ) -> Result<RosterChange, CoreError> {
        let change = self
            .account
            .roster()
            .apply(proposal, now, self.p.crypto())?;
        if let RosterChange::BroadcastExpiryVeto(message) = &change {
            broadcast_veto(s, message)?;
        }
        Ok(change)
    }

    pub fn receive_account_message(
        &mut self,
        s: &mut dyn DeliveryServer,
        msg: &[u8],
        now: TimeSample,
    ) -> Result<Vec<AccountEvent>, CoreError> {
        let events = self.account.process(&self.p, msg, now)?;
        for event in &events {
            if let AccountEvent::BroadcastExpiryVeto(message) = event {
                broadcast_veto(s, message)?;
            }
        }
        Ok(events)
    }

    /// Republish retained vetoes on each sync so a lost broadcast can be delivered.
    pub fn retry_expiry_vetoes(&mut self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        for veto in self.account.roster().expiry_vetoes() {
            broadcast_veto(s, veto)?;
        }
        Ok(())
    }

    pub fn sync_expiry_vetoes(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
        sink: &mut dyn gotthard_core::SecurityEventSink,
    ) -> Result<(), CoreError> {
        self.retry_expiry_vetoes(s)?;
        let prefix = format!("expiry-veto/{}/", hex(&self.device.account.0));
        for key in s.list_blobs(prefix.as_bytes()) {
            let wire = s.get_blob(&key).ok_or(CoreError::Codec)?;
            self.account.roster().apply_expiry_veto(
                &decode_exact(&wire)?,
                now,
                self.p.crypto(),
                sink,
            )?;
        }
        Ok(())
    }

    /// Honest pairing publishes one signed successor per account commit.
    pub fn sync(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: TimeSample,
    ) -> Result<Vec<String>, CoreError> {
        self.now = now;
        let rosters = s.rosters_for(self.device.account, self.device.id);
        let mut events = Vec::new();
        for (seq, msg) in s.fetch(self.account.id().0, self.cursor) {
            // Roster versions start at zero and advance independently of queue cursors.
            let version = self.account.roster().effective(now).version;
            let index = usize::try_from(version)
                .ok()
                .and_then(|i| i.checked_add(1))
                .ok_or(CoreError::RosterChainMissing)?;
            let next: SignedRoster =
                decode_exact(rosters.get(index).ok_or(CoreError::RosterChainMissing)?)?;
            let mut view = self.account.roster().clone();
            match view.apply(next, now, self.p.crypto())? {
                RosterChange::PendingRecovery { effective_at } => {
                    return Err(CoreError::RecoveryNotYetEffective { at: effective_at });
                }
                RosterChange::BroadcastExpiryVeto(message) => {
                    *self.account.roster() = view;
                    broadcast_veto(s, &message)?;
                    return Err(CoreError::ExpiryVetoed);
                }
                RosterChange::Applied | RosterChange::RecoveryCancelled => {}
            }
            let old = std::mem::replace(self.account.roster(), view);
            let changes = match self.receive_account_message(s, &msg, now) {
                Ok(event) => event,
                Err(e) => {
                    *self.account.roster() = old;
                    return Err(e);
                }
            };
            self.cursor = seq;
            if self.account.current_history_key().is_some() {
                self.publish_account_recovery_state(s)?;
            }
            for event in changes {
                match event {
                    AccountEvent::DeviceAdded(_) => events.push("DeviceAdded".into()),
                    AccountEvent::DeviceRemoved(_) => events.push("DeviceRemoved".into()),
                    AccountEvent::BroadcastExpiryVeto(_) => events.push("ExpiryVeto".into()),
                    AccountEvent::Other => {}
                }
            }
        }
        for welcome in s.take_welcomes(self.device.id) {
            let own_roster = self.account.roster().clone();
            let mut dir = Directory::new(s, &self.p, self.device.id, now);
            dir.views.insert(self.device.account, own_roster);
            let mut space = Space::join(&self.p, &self.device, &welcome, &mut dir, now)?;
            if let Some(archived) = self.archived_space_keys.remove(&space.id()) {
                space.history_mut().extend(archived);
            }
            self.write_archive(s, &space)?;
            self.spaces.insert(space.id(), space);
            s.publish_key_package(self.device.id, bytes(&self.device.key_package(&self.p)?)?);
        }
        // Honest space queues, like account queues, carry one commit per epoch.
        let space_ids: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for space_id in space_ids {
            let since = self.spaces[&space_id].epoch();
            for (_, msg) in s.fetch(space_id.0, since) {
                let mut dir = Directory::new(s, &self.p, self.device.id, now);
                dir.own = Some((self.device.account, self.account.roster()));
                let space = self
                    .spaces
                    .get_mut(&space_id)
                    .ok_or(CoreError::NotInRoster)?;
                let epoch_before = space.epoch();
                let changes = space.process(&self.p, &msg, &mut dir, now)?;
                let epoch_after = space.epoch();
                let has_key = space.current_history_key().is_some();
                if epoch_after > epoch_before && has_key {
                    let space = &self.spaces[&space_id];
                    self.write_archive(s, space)?;
                }
                for event in changes {
                    events.push(
                        match event {
                            SpaceEvent::PersonAdded(_) => "PersonAdded",
                            SpaceEvent::PersonRemoved(_) => "PersonRemoved",
                            SpaceEvent::Application(_) => "Application",
                            SpaceEvent::RuleChanged => "RuleChanged",
                            SpaceEvent::BroadcastExpiryVeto(message) => {
                                broadcast_veto(s, &message)?;
                                "ExpiryVeto"
                            }
                            SpaceEvent::Other => "Other",
                        }
                        .into(),
                    );
                }
            }
        }
        self.sync_expiry_vetoes(s, now, &mut gotthard_core::VecSink::default())?;
        Ok(events)
    }

    fn publish_account_recovery_state(&self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        let seal = self.account.seal_recovery(&self.p)?;
        s.put_blob(recovery_seal_blob_key(self.device.account), bytes(&seal)?);
        Ok(())
    }

    fn write_archive(&self, s: &mut dyn DeliveryServer, space: &Space) -> Result<(), CoreError> {
        let Some(key) = space.current_history_key() else {
            return Ok(());
        };
        let group_info = space.export_group_info(&self.p, &self.device)?;
        let entry = self.account.seal_archive(&self.p, key, &group_info)?;
        s.put_blob(
            archive_blob_key(self.device.account, space.id(), space.epoch()),
            bytes(&entry)?,
        );
        Ok(())
    }

    /// Infallible setup for honest fixtures, like first_device.
    pub fn create_space(&mut self, s: &mut dyn DeliveryServer, rule: SpaceRule) -> SpaceId {
        let Ok(space) = Space::create(&self.p, &self.device, rule, self.now) else {
            panic!("space fixture creation failed")
        };
        if self.write_archive(s, &space).is_err() {
            panic!("space fixture archive failed")
        }
        let id = space.id();
        self.spaces.insert(id, space);
        id
    }

    pub fn add_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
    ) -> Result<(), CoreError> {
        let mut person = load_roster(s, &self.p, other, self.device.id, self.now)?;
        let devices: Vec<_> = person
            .effective(self.now)
            .devices
            .iter()
            .map(|d| d.device)
            .collect();
        let mut kps = Vec::new();
        for device in &devices {
            let raw = s
                .claim_key_package(*device)
                .ok_or(CoreError::AdmissionDenied(
                    AdmissionReason::IncompleteDeviceSet,
                ))?;
            let kp = decode_exact::<KeyPackageIn>(&raw)?
                .validate(self.p.crypto(), ProtocolVersion::Mls10)
                .map_err(|_| CoreError::Codec)?;
            kps.push(kp);
        }
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.add_person(&self.p, &self.device, &mut person, kps, self.now)?
        };
        let welcome = result.welcome.ok_or(CoreError::Codec)?;
        if let Some(wrap) = &result.history_wrap {
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.write_archive(s, &self.spaces[&id])?;
        s.post(id.0, result.commit);
        for device in devices {
            s.send_welcome(device, welcome.clone())
        }
        Ok(())
    }

    /// Stage, merge, and publish a self-update commit in `id` along with its history wrap.
    pub fn update_space(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
    ) -> Result<(), CoreError> {
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            let commit = space.stage_update(&self.p, &self.device)?;
            space.merge_pending_commit(&self.p)?;
            commit
        };
        if let Some(wrap) = &result.history_wrap {
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.write_archive(s, &self.spaces[&id])?;
        s.post(id.0, result.commit);
        Ok(())
    }

    /// Remove `other` from `id`, publish the commit and history wrap, and update the archive.
    pub fn remove_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
    ) -> Result<(), CoreError> {
        let result = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.remove_person(&self.p, &self.device, other)?
        };
        if let Some(wrap) = &result.history_wrap {
            let wrap_bytes = bytes(wrap)?;
            s.put_blob(
                wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                wrap_bytes,
            );
        }
        self.write_archive(s, &self.spaces[&id])?;
        s.post(id.0, result.commit);
        Ok(())
    }

    /// Seal `pt` under the space's current history key and store it at `item/<space>/<item>`.
    pub fn try_post_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        ct: ContentType,
        pt: &[u8],
    ) -> Result<ItemId, CoreError> {
        let sp = self.spaces.get(&space).ok_or(CoreError::NotInRoster)?;
        let key = sp.current_history_key().ok_or(CoreError::ItemOpenFailed)?;
        let item = ItemId::random(self.p.rand())?;
        let sealed = seal_item(key, item, 1, ct, pt, &self.p)?;
        s.put_blob(item_blob_key(space, item), bytes(&sealed)?);
        Ok(item)
    }

    /// Infallible convenience for honest fixtures; seals `pt` as [`ContentType::Mail`].
    pub fn post_item(&mut self, s: &mut dyn DeliveryServer, space: SpaceId, pt: &[u8]) -> ItemId {
        match self.try_post_item(s, space, ContentType::Mail, pt) {
            Ok(id) => id,
            Err(_) => panic!("post_item test fixture failed"),
        }
    }

    /// Fetch `item/<space>/<item>`, unwrap earlier history keys if needed, and open the item
    /// through [`open_item_with_ref`].
    pub fn read_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        item: ItemId,
    ) -> Result<Vec<u8>, CoreError> {
        let raw = s
            .get_blob(&item_blob_key(space, item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        let mut expected = sealed.trusted_ref();
        expected.space = space;
        expected.item = item;
        self.open_decoded_item(s, &sealed, &expected)
    }

    /// Fetch `item/<space>/<item>`, require the authenticated `expected_item_version`, unwrap
    /// earlier history keys if needed, and open the item through [`open_item_with_ref`].
    pub fn read_item_version(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        item: ItemId,
        expected_item_version: u32,
    ) -> Result<Vec<u8>, CoreError> {
        let raw = s
            .get_blob(&item_blob_key(space, item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        let mut expected = sealed.trusted_ref();
        expected.space = space;
        expected.item = item;
        expected.item_version = expected_item_version;
        self.open_decoded_item(s, &sealed, &expected)
    }

    /// Fetch `item/<space>/<item>`, validate the header against an authenticated single-shot
    /// [`TrustedItemRef`] before touching history wraps, unwrap earlier history keys if needed,
    /// and open the item through [`open_item_with_ref`].
    pub fn read_item_with_ref(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
    ) -> Result<Vec<u8>, CoreError> {
        if expected.format != ItemFormat::SingleShot {
            return Err(CoreError::ItemOpenFailed);
        }
        let raw = s
            .get_blob(&item_blob_key(expected.space, expected.item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let sealed: SealedItem = decode_exact(&raw)?;
        self.open_decoded_item(s, &sealed, expected)
    }

    fn open_decoded_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        sealed: &SealedItem,
        expected: &TrustedItemRef,
    ) -> Result<Vec<u8>, CoreError> {
        if expected.format != ItemFormat::SingleShot {
            return Err(CoreError::ItemOpenFailed);
        }
        gotthard_core::check_version(sealed.header.version_tag)?;
        let suite = openmls::prelude::Ciphersuite::try_from(sealed.header.suite)
            .map_err(|_| CoreError::UnsupportedSuite)?;
        gotthard_core::check_suite(suite)?;
        if sealed.header.space != expected.space
            || sealed.header.epoch != expected.epoch
            || sealed.header.item != expected.item
            || sealed.header.item_version != expected.item_version
            || sealed.header.content_type != expected.content_type
        {
            return Err(CoreError::ItemOpenFailed);
        }
        let target_epoch = expected.epoch;
        let need_unwrap = {
            let sp = self
                .spaces
                .get(&expected.space)
                .ok_or(CoreError::ItemOpenFailed)?;
            sp.history().get(expected.space, target_epoch).is_none() && target_epoch < sp.epoch()
        };
        if need_unwrap {
            let wraps = load_wraps(s, expected.space)?;
            let sp = self
                .spaces
                .get_mut(&expected.space)
                .ok_or(CoreError::ItemOpenFailed)?;
            let start_epoch = sp.epoch();
            unwrap_space_history(sp, &wraps, start_epoch, target_epoch, self.p.crypto())?;
        }
        let sp = self
            .spaces
            .get(&expected.space)
            .ok_or(CoreError::ItemOpenFailed)?;
        open_item_with_ref(sealed, expected, sp.history(), self.p.crypto()).map(|pt| pt.to_vec())
    }

    /// Seal `pt` as a chunked object under the space's current history key and store it at `chunked/<space>/<item>`.
    pub fn post_chunked_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        space: SpaceId,
        ct: ContentType,
        pt: &[u8],
    ) -> Result<TrustedItemRef, CoreError> {
        let sp = self.spaces.get(&space).ok_or(CoreError::NotInRoster)?;
        let key = sp.current_history_key().ok_or(CoreError::ItemOpenFailed)?;
        let item = ItemId::random(self.p.rand())?;
        let mut wire = Vec::new();
        let desc = seal_object(key, item, 1, ct, pt.len() as u64, pt, &mut wire, &self.p)?;
        s.put_blob(chunked_blob_key(space, item), wire);
        Ok(desc.trusted_ref(ct))
    }

    /// Fetch `chunked/<space>/<item>`, validate the fixed descriptor against `expected`,
    /// unwrap earlier history keys if needed, and open the chunked object.
    pub fn read_chunked_item(
        &mut self,
        s: &mut dyn DeliveryServer,
        expected: &TrustedItemRef,
    ) -> Result<Vec<u8>, CoreError> {
        if !matches!(expected.format, ItemFormat::Chunked { .. }) {
            return Err(CoreError::ItemOpenFailed);
        }
        let raw = s
            .get_blob(&chunked_blob_key(expected.space, expected.item))
            .ok_or(CoreError::ItemOpenFailed)?;
        let desc_bytes = raw
            .get(..DESCRIPTOR_WIRE_LEN as usize)
            .ok_or(CoreError::ItemOpenFailed)?;
        let desc: ChunkDescriptor = decode_exact(desc_bytes)?;
        validate_descriptor(&desc, expected)?;
        let need_unwrap = {
            let sp = self
                .spaces
                .get(&expected.space)
                .ok_or(CoreError::ItemOpenFailed)?;
            sp.history().get(expected.space, expected.epoch).is_none()
                && expected.epoch < sp.epoch()
        };
        if need_unwrap {
            let wraps = load_wraps(s, expected.space)?;
            let sp = self
                .spaces
                .get_mut(&expected.space)
                .ok_or(CoreError::ItemOpenFailed)?;
            let start_epoch = sp.epoch();
            unwrap_space_history(sp, &wraps, start_epoch, expected.epoch, self.p.crypto())?;
        }
        let sp = self
            .spaces
            .get(&expected.space)
            .ok_or(CoreError::ItemOpenFailed)?;
        let mut out = Vec::new();
        open_object(expected, &raw[..], &mut out, sp.history(), self.p.crypto())?;
        Ok(out)
    }

    /// Sync `other`'s effective roster devices into `id` (adding new devices and removing dropped ones).
    pub fn sync_person(
        &mut self,
        s: &mut dyn DeliveryServer,
        id: SpaceId,
        other: AccountId,
        person: &mut RosterView,
        now: TimeSample,
    ) -> Result<(), CoreError> {
        let effective = person.effective(now).clone();
        if effective.account != other {
            return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
        }
        let current_devices: std::collections::BTreeSet<DeviceId> = self
            .spaces
            .get(&id)
            .ok_or(CoreError::NotInRoster)?
            .member_devices()
            .into_iter()
            .collect();
        let mut added_devices = Vec::new();
        let mut kps = Vec::new();
        for entry in &effective.devices {
            if !current_devices.contains(&entry.device) {
                let raw = s
                    .claim_key_package(entry.device)
                    .ok_or(CoreError::AdmissionDenied(
                        AdmissionReason::IncompleteDeviceSet,
                    ))?;
                let kp = decode_exact::<KeyPackageIn>(&raw)?
                    .validate(self.p.crypto(), ProtocolVersion::Mls10)
                    .map_err(|_| CoreError::Codec)?;
                added_devices.push(entry.device);
                kps.push(kp);
            }
        }
        let maybe_commit = {
            let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
            space.sync_person(&self.p, &self.device, person, kps, now)?
        };
        if let Some(result) = maybe_commit {
            if let Some(wrap) = &result.history_wrap {
                let wrap_bytes = bytes(wrap)?;
                s.put_blob(
                    wrap_blob_key(id, wrap.to_epoch, &wrap_bytes, self.p.crypto())?,
                    wrap_bytes,
                );
            }
            self.write_archive(s, &self.spaces[&id])?;
            s.post(id.0, result.commit);
            if let Some(welcome) = result.welcome {
                for device in added_devices {
                    s.send_welcome(device, welcome.clone());
                }
            }
        }
        Ok(())
    }

    /// Recover `account` using only the printed `code`, observing the two-clock delay from
    /// `start` to `complete`, rejoining single-person spaces, and restoring archived history.
    pub fn recover(
        s: &mut dyn DeliveryServer,
        code: &RecoveryCode,
        account: AccountId,
        start: TimeSample,
        complete: TimeSample,
    ) -> Result<(Self, RecoveryCode), CoreError> {
        let p = provider()?;
        let device = Device::generate(&p, account)?;
        let initial_chain = s
            .rosters(account)
            .iter()
            .map(|r| decode_exact(r))
            .collect::<Result<Vec<SignedRoster>, _>>()?;

        let (proposal, new_code) = start_recovery(&p, code, &initial_chain, &device, start)?;
        // Open Q2.1(A) recovery seal using the printed code alone to recover H_acct and account GroupInfo.
        let raw_seal = s
            .get_blob(&recovery_seal_blob_key(account))
            .ok_or(CoreError::Codec)?;
        let seal: RecoverySeal = decode_exact(&raw_seal)?;
        let (h_acct_prev, acct_gi) = open_recovery_seal(code, &seal, account, p.crypto())?;

        s.publish_roster(account, bytes(&proposal)?);
        let mut sink = VecSink::default();
        let mut view = observe_recovery(&initial_chain, proposal, start, p.crypto(), &mut sink)?;

        let updates = s
            .rosters(account)
            .iter()
            .map(|r| decode_exact(r))
            .collect::<Result<Vec<SignedRoster>, _>>()?;
        let (mut account_grp, commits) =
            complete_recovery(&p, &device, &mut view, &updates, &acct_gi, complete)?;

        let mut cursor = 0;
        for commit in commits {
            cursor = s.post(account_grp.id().0, commit);
        }

        // Walk account history from the recovered H_acct(a) down to epoch 0 and publish wraps
        // bridging the external join and lost-device removal commits in the Allow account group.
        let acct_wraps = load_wraps(s, account_grp.id())?;
        let recovered_acct = unwrap_chain_paginated(&h_acct_prev, &acct_wraps, 0, p.crypto())?;
        account_grp.history_mut().extend(recovered_acct);
        for ep in h_acct_prev.epoch.saturating_add(1)..=account_grp.epoch() {
            if let (Some(older), Some(newer)) = (
                account_grp.history().get(account_grp.id(), ep - 1),
                account_grp.history().get(account_grp.id(), ep),
            ) {
                let w = wrap(older, newer, &p)?;
                let wrap_bytes = bytes(&w)?;
                s.put_blob(
                    wrap_blob_key(account_grp.id(), ep, &wrap_bytes, p.crypto())?,
                    wrap_bytes,
                );
            }
        }

        // Open all account archive entries (preserving pre-Deny-break keys) and latest per space.
        let entries = load_archives(s, account)?;
        let all_archives = account_grp.open_all_archives(&entries, p.crypto())?;
        let latest_spaces = account_grp.archives_to_rejoin(&entries, p.crypto())?;

        let mut archived_by_space: BTreeMap<SpaceId, Vec<HistoryKey>> = BTreeMap::new();
        for (space_id, key, _) in all_archives {
            archived_by_space.entry(space_id).or_default().push(key);
        }

        let mut client = Self {
            p,
            device,
            account: account_grp,
            cursor,
            spaces: BTreeMap::new(),
            archived_space_keys: BTreeMap::new(),
            now: complete,
        };

        for (space_id, latest_key, space_gi) in latest_spaces {
            let space_keys = archived_by_space.remove(&space_id).unwrap_or_default();
            if is_single_account_group_info(&space_gi, account)? {
                let mut dir = BTreeMap::new();
                dir.insert(account, client.account.roster().clone());
                let (mut space, ext_commit) = Space::rejoin_external(
                    &client.p,
                    &client.device,
                    &space_gi,
                    &mut dir,
                    complete,
                )?;
                if let Some(h_ext) = space.current_history_key() {
                    if latest_key.epoch.checked_add(1) == Some(h_ext.epoch) {
                        let w = wrap(&latest_key, h_ext, &client.p)?;
                        let wrap_bytes = bytes(&w)?;
                        s.put_blob(
                            wrap_blob_key(space_id, h_ext.epoch, &wrap_bytes, client.p.crypto())?,
                            wrap_bytes,
                        );
                    }
                }
                space.history_mut().insert(latest_key.clone());
                space.history_mut().extend(space_keys);
                let wraps = load_wraps(s, space_id)?;
                unwrap_space_history(&mut space, &wraps, latest_key.epoch, 0, client.p.crypto())?;
                s.post(space_id.0, ext_commit);

                // Immediately remove dropped/lost leaves from the single-person space.
                let mut own_view = client.account.roster().clone();
                if let Some(rm) =
                    space.sync_person(&client.p, &client.device, &mut own_view, vec![], complete)?
                {
                    if let Some(wrap) = &rm.history_wrap {
                        let wrap_bytes = bytes(wrap)?;
                        s.put_blob(
                            wrap_blob_key(space_id, wrap.to_epoch, &wrap_bytes, client.p.crypto())?,
                            wrap_bytes,
                        );
                    }
                    s.post(space_id.0, rm.commit);
                }
                client.write_archive(s, &space)?;
                client.spaces.insert(space_id, space);
            } else {
                // Shared space: wait for another member's sync_person; retain archived keys across Deny breaks.
                let mut retained = space_keys;
                retained.push(latest_key);
                client.archived_space_keys.insert(space_id, retained);
            }
        }

        s.publish_key_package(
            client.device.id,
            bytes(&client.device.key_package(&client.p)?)?,
        );
        client.publish_account_recovery_state(s)?;
        Ok((client, new_code))
    }
}

// Honest fixture only. Cold replay fails closed on delayed transitions.
// A production directory needs authenticated roots and persisted local timers.
fn load_roster(
    s: &mut dyn DeliveryServer,
    p: &Provider,
    id: AccountId,
    recipient: DeviceId,
    now: TimeSample,
) -> Result<RosterView, CoreError> {
    let chain = s
        .rosters_for(id, recipient)
        .iter()
        .map(|r| decode_exact(r))
        .collect::<Result<Vec<SignedRoster>, _>>()?;
    let mut view = RosterView::from_chain(&chain, now, p.crypto())?;
    if view.effective(now).account != id {
        return Err(CoreError::AdmissionDenied(AdmissionReason::UnknownAccount));
    }
    Ok(view)
}

struct Directory<'a> {
    server: &'a mut dyn DeliveryServer,
    p: &'a Provider,
    recipient: DeviceId,
    now: TimeSample,
    views: BTreeMap<AccountId, RosterView>,
    own: Option<(AccountId, &'a mut RosterView)>,
}
impl<'a> Directory<'a> {
    fn new(
        server: &'a mut dyn DeliveryServer,
        p: &'a Provider,
        recipient: DeviceId,
        now: TimeSample,
    ) -> Self {
        Self {
            server,
            recipient,
            p,
            now,
            views: BTreeMap::new(),
            own: None,
        }
    }
}
impl RosterDirectory for Directory<'_> {
    fn view(&mut self, id: &AccountId) -> Option<&mut RosterView> {
        if let Some((_, view)) = self.own.as_mut().filter(|(account, _)| account == id) {
            return Some(view);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = self.views.entry(*id) {
            slot.insert(load_roster(self.server, self.p, *id, self.recipient, self.now).ok()?);
        }
        self.views.get_mut(id)
    }
}
