//! Deterministic delivery faults. Writes always go to the honest store.
//! Reads apply matching faults in order, leaving the original log intact.
use crate::{item_blob_key, DeliveryServer, HonestServer};
use gotthard_core::{
    decode_exact,
    history::WrappedHistoryKey,
    item::{ContentType, SealedItem},
    roster::SignedRoster,
    AccountId, DeviceId, ItemId, SpaceId,
};
use openmls::prelude::{tls_codec::Serialize, Ciphersuite, MlsMessageIn, WireFormat};

pub enum Attack {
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
    SubstituteRoster {
        account: AccountId,
        with: Vec<u8>,
    },
    RollbackRoster {
        account: AccountId,
        to_version: u64,
    },
    /// Hide all entries of this signed version only on reads by this recipient.
    SuppressRoster {
        account: AccountId,
        version: u64,
        from_device: DeviceId,
    },
    /// Serve the source wrap on reads of the destination at the same epochs.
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
}

impl MaliciousServer {
    /// Enable a persistent read fault until clear_attacks is called.
    pub fn attack(&mut self, attack: Attack) {
        self.attacks.push(attack)
    }

    pub fn clear_attacks(&mut self) {
        self.attacks.clear()
    }

    fn roster_delivery(&mut self, id: AccountId, recipient: Option<DeviceId>) -> Vec<Vec<u8>> {
        let mut chain = self.inner.rosters(id);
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
                    from_device,
                } if *account == id && Some(*from_device) == recipient => {
                    chain.retain(|r| version(r) != Some(*v));
                }
                _ => {}
            }
        }
        chain
    }
}

fn version(raw: &[u8]) -> Option<u64> {
    Some(decode_exact::<SignedRoster>(raw).ok()?.roster.version)
}

// MLSMessage has a uint16 protocol version and wire format, followed
// for a Welcome by a uint16 cipher suite. Only change that field.
fn downgrade(raw: &mut [u8]) -> bool {
    if !decode_exact::<MlsMessageIn>(raw).is_ok_and(|m| m.wire_format() == WireFormat::Welcome) {
        return false;
    }
    let Some(field) = raw.get_mut(4..6) else {
        return false;
    };
    let classical = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
    field.copy_from_slice(&u16::from(classical).to_be_bytes());
    true
}

impl DeliveryServer for MaliciousServer {
    fn post(&mut self, group: [u8; 32], msg: Vec<u8>) -> u64 {
        self.inner.post(group, msg)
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
                _ => {}
            }
        }
        messages
    }

    fn put_blob(&mut self, key: Vec<u8>, bytes: Vec<u8>) {
        self.inner.put_blob(key, bytes)
    }

    fn get_blob(&mut self, key: &[u8]) -> Option<Vec<u8>> {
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
                    .find(|raw| {
                        decode_exact::<WrappedHistoryKey>(raw).is_ok_and(|src| {
                            src.space == from
                                && src.from_epoch == dst.from_epoch
                                && src.to_epoch == dst.to_epoch
                        })
                    });
                if let Some(other) = source {
                    blob = other;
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
        }
        Some(blob)
    }

    fn list_blobs(&mut self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.inner.list_blobs(prefix)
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
                // Account pairing transports (Welcome, sealed confirmation).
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

    fn publish_roster(&mut self, account: AccountId, r: Vec<u8>) {
        self.inner.publish_roster(account, r)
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

    #[test]
    fn a_wrap_substitution_matches_both_epochs_and_preserves_storage() {
        let mut s = MaliciousServer::default();
        let from = SpaceId([1; 32]);
        let to = SpaceId([2; 32]);
        let wrap = |space: SpaceId, epoch: u64, body: u8| {
            WrappedHistoryKey {
                version_tag: PROTOCOL_VERSION,
                space,
                from_epoch: epoch,
                to_epoch: epoch + 1,
                nonce: [0; 12],
                ct: vec![body],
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
        }
        .tls_serialize_detached()
        .unwrap();
        s.put_blob(b"archive/0".to_vec(), archive.clone());
        s.attack(Attack::SwapHistoryWrap { from, to });
        assert_eq!(s.get_blob(b"archive/0"), Some(archive));
        assert_eq!(s.get_blob(b"wrap/2"), Some(wrap(from, 4, 11)));
        assert_eq!(s.get_blob(b"wrap/3"), Some(wrap(to, 5, 13)));
        s.clear_attacks();
        assert_eq!(s.get_blob(b"wrap/2"), Some(wrap(to, 4, 12)));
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
}
