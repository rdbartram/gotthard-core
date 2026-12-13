//! Deterministic delivery faults. Writes always go to the honest store.
//! Reads apply matching faults in order, leaving the original log intact.
use crate::{DeliveryServer, HonestServer};
use gotthard_core::{decode_exact, roster::SignedRoster, AccountId, DeviceId, ItemId, SpaceId};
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
        // Spec 01 TLS AAD prefixes. Match metadata independently of the opaque
        // storage key. Preserve all ciphertext, signature and tag bytes.
        for attack in &self.attacks {
            match *attack {
                Attack::SwapHistoryWrap { from, to } if blob.get(2..34) == Some(&to.0) => {
                    // Substitute the source space's wrap for this exact epoch pair.
                    if let Some(pair) = wrap_epochs(&blob) {
                        let source = self
                            .inner
                            .list_blobs(&[])
                            .into_iter()
                            .filter_map(|k| self.inner.get_blob(&k))
                            .find(|b| {
                                b.get(2..34) == Some(&from.0) && wrap_epochs(b) == Some(pair)
                            });
                        if let Some(other) = source {
                            blob = other
                        }
                    }
                }
                Attack::RelabelItem { item, to_space } if item_matches(&blob, item) => {
                    blob.get_mut(2..34)?.copy_from_slice(&to_space.0);
                }
                Attack::RewriteItemEpoch { item, epoch } if item_matches(&blob, item) => {
                    blob.get_mut(34..42)?.copy_from_slice(&epoch.to_be_bytes());
                }
                _ => {}
            }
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

// uint16 version, SpaceId, uint64 from, uint64 to
fn wrap_epochs(raw: &[u8]) -> Option<(u64, u64)> {
    let from = decode_exact::<u64>(raw.get(34..42)?).ok()?;
    let to = decode_exact::<u64>(raw.get(42..50)?).ok()?;
    (from.checked_add(1)? == to).then_some((from, to))
}

// uint16 version, SpaceId, uint64 epoch, ItemId, uint64 item version
fn item_matches(raw: &[u8], item: ItemId) -> bool {
    raw.len() >= 66 && raw.get(42..58) == Some(&item.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise only the transport rewrites against spec 01 field order.
    // Authentication of real history and item ciphertexts belongs to 13B.
    #[test]
    fn a_wrap_substitution_matches_both_epochs_and_preserves_storage() {
        let mut s = MaliciousServer::default();
        let from = SpaceId([1; 32]);
        let to = SpaceId([2; 32]);
        let wrap = |space: SpaceId, epoch: u64, body: u8| {
            [
                1u16.to_be_bytes().as_slice(),
                &space.0,
                &epoch.to_be_bytes(),
                &(epoch + 1).to_be_bytes(),
                &[body],
            ]
            .concat()
        };
        s.put_blob(vec![0], wrap(from, 3, 10));
        s.put_blob(vec![1], wrap(from, 4, 11));
        s.put_blob(vec![2], wrap(to, 4, 12));
        s.put_blob(vec![3], wrap(to, 5, 13));
        s.attack(Attack::SwapHistoryWrap { from, to });
        assert_eq!(s.get_blob(&[2]), Some(wrap(from, 4, 11)));
        assert_eq!(s.get_blob(&[3]), Some(wrap(to, 5, 13)));
        s.clear_attacks();
        assert_eq!(s.get_blob(&[2]), Some(wrap(to, 4, 12)));
    }

    #[test]
    fn b_item_rewrites_are_scoped_and_preserve_payload() {
        let mut s = MaliciousServer::default();
        let item = ItemId([1; 16]);
        let other = ItemId([2; 16]);
        let record = |space: u8, epoch: u64, id: ItemId| {
            [
                1u16.to_be_bytes().as_slice(),
                &[space; 32],
                &epoch.to_be_bytes(),
                &id.0,
                &5u64.to_be_bytes(),
                b"payload",
            ]
            .concat()
        };
        s.put_blob(vec![0], record(1, 4, item));
        s.put_blob(vec![1], record(1, 4, other));
        s.attack(Attack::RelabelItem {
            item,
            to_space: SpaceId([3; 32]),
        });
        s.attack(Attack::RewriteItemEpoch { item, epoch: 8 });
        assert_eq!(s.get_blob(&[0]), Some(record(3, 8, item)));
        assert_eq!(s.get_blob(&[1]), Some(record(1, 4, other)));
        s.clear_attacks();
        assert_eq!(s.get_blob(&[0]), Some(record(1, 4, item)));
    }
}
