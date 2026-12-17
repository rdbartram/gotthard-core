//! Keep archive entries back while a removed device is still in the own device group (spec/02,
//! "Account archive entries"). An app keeps this in its protected storage, also after a restart.
use super::*;
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct ArchiveHold {
    /// Key and GroupInfo of each entry that isn't saved yet, oldest first.
    pub(super) entries: VecDeque<(HistoryKey, Vec<u8>)>,
    /// Own devices that were taken out of a space and aren't back in it.
    taken_out: BTreeSet<(SpaceId, DeviceId)>,
}

impl TestClient {
    /// Save what was held back, unless a removed device could still open it. Each entry stays
    /// here until it is stored.
    pub(super) fn save_held_archives(&self, s: &mut dyn DeliveryServer) -> Result<(), CoreError> {
        if !self.account.archive_waits_for(self.now).is_empty() {
            return Ok(());
        }
        let mut hold = self.archive_hold.borrow_mut();
        while let Some((key, info)) = hold.entries.front() {
            let entry = self.account.seal_archive(&self.p, key, info)?;
            let name = archive_blob_key(self.device.account, key.space, key.epoch);
            s.put_blob(name, bytes(&entry)?);
            hold.entries.pop_front();
        }
        Ok(())
    }

    /// Another own device can take a device out of a space before this one has the new list.
    pub(super) fn watch_own_devices(
        &mut self,
        space: SpaceId,
        before: &[DeviceId],
        after: &[DeviceId],
    ) {
        let own = self.account.member_devices();
        let taken_out = &mut self.archive_hold.get_mut().taken_out;
        taken_out.retain(|(id, device)| *id != space || !after.contains(device));
        for device in before {
            if own.contains(device) && !after.contains(device) && *device != self.device.id {
                taken_out.insert((space, *device));
            }
        }
        self.hold_archive_again();
    }

    /// Also after a restart: the core forgets it.
    pub(super) fn hold_archive_again(&mut self) {
        let taken_out = &self.archive_hold.get_mut().taken_out;
        let devices = taken_out.iter().map(|(_, device)| *device).collect();
        self.account.hold_archive_for(devices);
    }
}
