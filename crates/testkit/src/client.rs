//! Honest fixtures for pairing and processing account-group delivery.
use crate::DeliveryServer;
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, PairingOffer},
    decode_exact,
    device::Device,
    generate_recovery_key,
    history::{unwrap_chain, WrappedHistoryKey},
    item::{open_item, seal_item, ContentType, SealedItem},
    policy::RosterDirectory,
    roster::{RosterChange, RosterView, SignedRoster},
    space::{Space, SpaceEvent, SpaceRule},
    AccountId, AdmissionReason, CoreError, DeviceId, ItemId, RecoveryCode, SpaceId, TimeSample,
    GOTTHARD_SUITE,
};
use openmls::prelude::{
    tls_codec::Serialize, KeyPackageIn, OpenMlsCrypto, OpenMlsProvider, ProtocolVersion,
};
use openmls_libcrux_crypto::Provider;

use std::collections::BTreeMap;

pub struct TestClient {
    pub spaces: BTreeMap<SpaceId, Space>,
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

/// Blob key for a sealed item: `item/<space id>/<item id>`.
pub fn item_blob_key(space: SpaceId, item: ItemId) -> Vec<u8> {
    format!("item/{}/{}", hex(&space.0), hex(&item.0)).into_bytes()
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
        Ok((
            Self {
                p,
                device,
                account,
                cursor: 0,
                spaces: BTreeMap::new(),
                now,
            },
            code,
        ))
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
                match unwrap_chain(&newest, &wraps, 0, p.crypto()) {
                    Ok(recovered) => account.history_mut().extend(recovered),
                    Err(CoreError::HistoryGap { epoch }) => {
                        if epoch < newest.epoch {
                            let partial = unwrap_chain(&newest, &wraps, epoch + 1, p.crypto())?;
                            account.history_mut().extend(partial);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        s.publish_key_package(device.id, bytes(&device.key_package(&p)?)?);
        self.now = now;
        Ok(Self {
            p,
            device,
            cursor,
            spaces: BTreeMap::new(),
            now,
            account,
        })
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
            if let RosterChange::PendingRecovery { effective_at } =
                view.apply(next, now, self.p.crypto())?
            {
                return Err(CoreError::RecoveryNotYetEffective { at: effective_at });
            }
            let old = std::mem::replace(self.account.roster(), view);
            let changes = match self.account.process(&self.p, &msg, now) {
                Ok(event) => event,
                Err(e) => {
                    *self.account.roster() = old;
                    return Err(e);
                }
            };
            self.cursor = seq;
            for event in changes {
                match event {
                    AccountEvent::DeviceAdded(_) => events.push("DeviceAdded".into()),
                    AccountEvent::DeviceRemoved(_) => events.push("DeviceRemoved".into()),
                    AccountEvent::Other => {}
                }
            }
        }
        for welcome in s.take_welcomes(self.device.id) {
            let mut dir = Directory::new(s, &self.p, self.device.id, now);
            let space = Space::join(&self.p, &self.device, &welcome, &mut dir, now)?;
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
                            SpaceEvent::Other => "Other",
                        }
                        .into(),
                    );
                }
            }
        }
        Ok(events)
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
        let sealed = seal_item(key, item, ct, pt, &self.p)?;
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

    /// Fetch `item/<space>/<item>`, unwrap earlier history keys if needed, and open the item.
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
        if sealed.header.space != space || sealed.header.item != item {
            return Err(CoreError::ItemOpenFailed);
        }
        let target_epoch = sealed.header.epoch;
        let need_unwrap = {
            let sp = self.spaces.get(&space).ok_or(CoreError::ItemOpenFailed)?;
            sp.history().get(space, target_epoch).is_none() && target_epoch < sp.epoch()
        };
        if need_unwrap {
            let wraps = load_wraps(s, space)?;
            let sp = self
                .spaces
                .get_mut(&space)
                .ok_or(CoreError::ItemOpenFailed)?;
            if let Some(newest) = sp.current_history_key().cloned() {
                if let Ok(recovered) = unwrap_chain(&newest, &wraps, target_epoch, self.p.crypto())
                {
                    sp.history_mut().extend(recovered);
                }
            }
        }
        let sp = self.spaces.get(&space).ok_or(CoreError::ItemOpenFailed)?;
        open_item(&sealed, sp.history(), self.p.crypto()).map(|pt| pt.to_vec())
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
        }
    }
}
impl RosterDirectory for Directory<'_> {
    fn view(&mut self, id: &AccountId) -> Option<&mut RosterView> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.views.entry(*id) {
            slot.insert(load_roster(self.server, self.p, *id, self.recipient, self.now).ok()?);
        }
        self.views.get_mut(id)
    }
}
