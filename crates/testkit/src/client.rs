//! Honest fixtures for pairing and processing account-group delivery.
use crate::DeliveryServer;
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, PairingOffer},
    decode_exact,
    device::Device,
    generate_recovery_key,
    policy::RosterDirectory,
    roster::{RosterChange, RosterView, SignedRoster},
    space::{Space, SpaceEvent, SpaceRule},
    AccountId, AdmissionReason, CoreError, DeviceId, RecoveryCode, SpaceId,
};
use openmls::prelude::{tls_codec::Serialize, KeyPackageIn, OpenMlsProvider, ProtocolVersion};
use openmls_libcrux_crypto::Provider;

use std::collections::BTreeMap;

pub struct TestClient {
    pub spaces: BTreeMap<SpaceId, Space>,
    now: u64,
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

impl TestClient {
    /// Infallible convenience for trusted test fixture setup only.
    pub fn first_device(s: &mut dyn DeliveryServer, now: u64) -> (Self, RecoveryCode) {
        match Self::try_first_device(s, now) {
            Ok(pair) => pair,
            Err(_) => panic!("first-device test fixture failed"),
        }
    }

    pub fn try_first_device(
        s: &mut dyn DeliveryServer,
        now: u64,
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
    pub fn add_own_device(&mut self, s: &mut dyn DeliveryServer, now: u64) -> Self {
        match self.try_add_own_device(s, now) {
            Ok(client) => client,
            Err(_) => panic!("device pairing test fixture failed"),
        }
    }

    pub fn try_add_own_device(
        &mut self,
        s: &mut dyn DeliveryServer,
        now: u64,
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
        let account = Account::join(&p, &device, &scanned, &welcome, &chain, &confirmation, now)?;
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
    pub fn sync(&mut self, s: &mut dyn DeliveryServer, now: u64) -> Result<Vec<String>, CoreError> {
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
            self.spaces.insert(space.id(), space);
            s.publish_key_package(self.device.id, bytes(&self.device.key_package(&self.p)?)?);
        }
        // Honest space queues, like account queues, carry one commit per epoch.
        for space in self.spaces.values_mut() {
            for (_, msg) in s.fetch(space.id().0, space.epoch()) {
                let mut dir = Directory::new(s, &self.p, self.device.id, now);
                for event in space.process(&self.p, &msg, &mut dir, now)? {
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

    /// Infallible setup for honest fixtures, like first_device.
    pub fn create_space(&mut self, _s: &mut dyn DeliveryServer, rule: SpaceRule) -> SpaceId {
        let Ok(space) = Space::create(&self.p, &self.device, rule, self.now) else {
            panic!("space fixture creation failed")
        };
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
        let space = self.spaces.get_mut(&id).ok_or(CoreError::NotInRoster)?;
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
        let result = space.add_person(&self.p, &self.device, &mut person, kps, self.now)?;
        let welcome = result.welcome.ok_or(CoreError::Codec)?;
        s.post(id.0, result.commit);
        for device in devices {
            s.send_welcome(device, welcome.clone())
        }
        Ok(())
    }
}

// Honest fixture only. Cold replay fails closed on delayed transitions.
// A production directory needs authenticated roots and persisted local timers.
fn load_roster(
    s: &mut dyn DeliveryServer,
    p: &Provider,
    id: AccountId,
    recipient: DeviceId,
    now: u64,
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
    now: u64,
    views: BTreeMap<AccountId, RosterView>,
}
impl<'a> Directory<'a> {
    fn new(
        server: &'a mut dyn DeliveryServer,
        p: &'a Provider,
        recipient: DeviceId,
        now: u64,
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
