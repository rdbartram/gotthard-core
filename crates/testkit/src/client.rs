//! Honest fixtures for pairing and processing account-group delivery.
use crate::DeliveryServer;
use gotthard_core::{
    account::{seal_key_package, Account, AccountEvent, PairingOffer},
    decode_exact,
    device::Device,
    generate_recovery_key,
    roster::{RosterChange, SignedRoster},
    AccountId, CoreError, RecoveryCode,
};
use openmls::prelude::{tls_codec::Serialize, OpenMlsProvider};
use openmls_libcrux_crypto::Provider;

pub struct TestClient {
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
        Ok((
            Self {
                p,
                device,
                account,
                cursor: 0,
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
        // One delivery envelope containing two length-prefixed fields.
        s.send_welcome(
            device.id,
            bytes(&(approval.welcome, approval.confirmation))?,
        );
        let deliveries = s.take_welcomes(device.id);
        let [envelope] = deliveries.as_slice() else {
            return Err(CoreError::Codec);
        };
        let (welcome, confirmation): (Vec<u8>, Vec<u8>) = decode_exact(envelope)?;
        let chain = s
            .rosters(device.account)
            .iter()
            .map(|raw| decode_exact(raw))
            .collect::<Result<Vec<SignedRoster>, _>>()?;
        let account = Account::join(&p, &device, &scanned, &welcome, &chain, &confirmation, now)?;
        Ok(Self {
            p,
            device,
            // The honest queue carries one private commit per MLS epoch.
            cursor: account.epoch(),
            account,
        })
    }

    /// Honest pairing publishes one signed successor per account commit.
    pub fn sync(&mut self, s: &mut dyn DeliveryServer, now: u64) -> Result<Vec<String>, CoreError> {
        let rosters = s.rosters(self.device.account);
        let mut events = Vec::new();
        for (seq, msg) in s.fetch(self.account.id().0, self.cursor) {
            let index = usize::try_from(seq).map_err(|_| CoreError::RosterChainMissing)?;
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
        Ok(events)
    }
}
