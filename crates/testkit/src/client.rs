//! Honest fixtures for pairing and processing account-group delivery.
use crate::DeliveryServer;
use gotthard_core::{
    account::{pairing_code, Account, AccountEvent},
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

    /// Simulates two devices in the same room. Only local data is trusted.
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
        let p = provider()?;
        let device = Device::generate(&p, self.device.account)?;
        let kp = device.key_package(&p)?;
        let shown = pairing_code(&kp, p.crypto())?;
        let approval = self
            .account
            .approve_device(&self.p, &self.device, kp, &shown, now)?;
        // Pairing transfers the approving device's settled view directly. Never
        // use server-supplied history to bypass local recovery delays.
        let chain: Vec<_> = self.account.roster().history().cloned().collect();
        let account = Account::join(&p, &device, &approval.welcome, &chain, now)?;
        s.publish_roster(device.account, bytes(&approval.roster)?);
        self.cursor = s.post(self.account.id().0, approval.commit);
        Ok(Self {
            p,
            device,
            account,
            cursor: self.cursor,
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
            let event = match self.account.process(&self.p, &msg, now) {
                Ok(event) => event,
                Err(e) => {
                    *self.account.roster() = old;
                    return Err(e);
                }
            };
            self.cursor = seq;
            match event {
                AccountEvent::DeviceAdded(_) => events.push("DeviceAdded".into()),
                AccountEvent::DeviceRemoved(_) => events.push("DeviceRemoved".into()),
                AccountEvent::Other => {}
            }
        }
        Ok(events)
    }
}
