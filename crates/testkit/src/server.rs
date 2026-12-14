//! In-memory delivery queues. Message cursors are exclusive and local to a group.
use gotthard_core::{AccountId, DeviceId};
use std::collections::{BTreeMap, VecDeque};

pub trait DeliveryServer {
    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64;
    fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)>;
    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>);
    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>>;
    /// A recipient-aware read lets test servers model selective withholding of veto blobs.
    fn get_blob_for(&mut self, key: &[u8], _recipient: DeviceId) -> Option<Vec<u8>> {
        self.get_blob(key)
    }
    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>>;
    /// A recipient-aware listing lets test servers model selective withholding of veto blobs.
    fn list_blobs_for(&mut self, prefix: &[u8], _recipient: DeviceId) -> Vec<Vec<u8>> {
        self.list_blobs(prefix)
    }
    fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>);
    fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>>;
    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>);
    fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>>;
    /// A recipient-aware read lets test servers model selective withholding.
    fn rosters_for(&mut self, account: AccountId, _recipient: DeviceId) -> Vec<Vec<u8>> {
        self.rosters(account)
    }
    fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>);
    fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>>;
    fn all_stored_bytes(&self) -> Vec<Vec<u8>>;
}

#[derive(Default)]
pub struct HonestServer {
    messages: BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    blobs: BTreeMap<Vec<u8>, Vec<u8>>,
    welcomes: BTreeMap<DeviceId, Vec<Vec<u8>>>,
    rosters: BTreeMap<AccountId, Vec<Vec<u8>>>,
    packages: BTreeMap<DeviceId, VecDeque<Vec<u8>>>,
}

impl DeliveryServer for HonestServer {
    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64 {
        let log = self.messages.entry(group).or_default();
        log.push(msg);
        log.len() as u64
    }

    fn fetch(&mut self, group: [u8; 32], since: u64) -> Vec<(u64, Vec<u8>)> {
        self.messages
            .get(&group)
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|(i, _)| *i as u64 >= since)
            .map(|(i, b)| (i as u64 + 1, b.clone()))
            .collect()
    }

    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
        self.blobs.insert(key, bytes);
    }

    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        self.blobs.get(key).cloned()
    }

    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.blobs
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    fn send_welcome(&mut self, device: DeviceId, bytes: Vec<u8>) {
        self.welcomes.entry(device).or_default().push(bytes);
    }

    fn take_welcomes(&mut self, device: DeviceId) -> Vec<Vec<u8>> {
        self.welcomes.remove(&device).unwrap_or_default()
    }

    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) {
        self.rosters.entry(account).or_default().push(r);
    }

    fn rosters(&mut self, account: AccountId) -> Vec<Vec<u8>> {
        self.rosters.get(&account).cloned().unwrap_or_default()
    }

    fn publish_key_package(&mut self, device: DeviceId, kp: Vec<u8>) {
        self.packages.entry(device).or_default().push_back(kp);
    }

    fn claim_key_package(&mut self, device: DeviceId) -> Option<Vec<u8>> {
        self.packages.get_mut(&device)?.pop_front()
    }

    fn all_stored_bytes(&self) -> Vec<Vec<u8>> {
        self.messages
            .values()
            .flatten()
            .chain(self.blobs.keys())
            .chain(self.blobs.values())
            .chain(self.welcomes.values().flatten())
            .chain(self.rosters.values().flatten())
            .chain(self.packages.values().flatten())
            .cloned()
            .collect()
    }
}
