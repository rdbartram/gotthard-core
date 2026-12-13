//! Authenticated local view persistence. No wall or monotonic sample is consumed.
use super::*;
use crate::store::{
    bound, put, read, vector, MAX_BYTES, MAX_DEVICES, MAX_FORKS, MAX_HISTORY, MAX_SIGNERS,
};

// Check each vector before materializing a signed roster, even when a caller
// supplies local section bytes directly. Each v1 device is 57 bytes and each
// recovery signer 35 bytes, including the 32-byte key's TLS prefix.
fn signed(bytes: &mut &[u8]) -> Result<SignedRoster, CoreError> {
    let version_tag = read(bytes)?;
    let account = read(bytes)?;
    let version = read(bytes)?;
    let prev = read(bytes)?;
    let mut entries = vector(bytes, 57 * MAX_DEVICES)?;
    if !entries.len().is_multiple_of(57) {
        return Err(CoreError::Codec);
    }
    let mut devices = Vec::new();
    while !entries.is_empty() {
        let device = read(&mut entries)?;
        let signature_key = key(&mut entries, 32)?;
        devices.push(RosterEntry {
            device,
            signature_key,
            added_at: read(&mut entries)?,
        });
    }
    let mut signers = vector(bytes, 35 * MAX_SIGNERS)?;
    if !signers.len().is_multiple_of(35) {
        return Err(CoreError::Codec);
    }
    let mut recovery_signers = Vec::new();
    while !signers.is_empty() {
        let kind = read(&mut signers)?;
        let signature_key = key(&mut signers, 32)?;
        recovery_signers.push(RecoverySigner {
            kind,
            signature_key,
            threshold: read(&mut signers)?,
        });
    }
    let recovery_seal_key = key(bytes, crate::account::HYBRID_LEN)?;
    let tenant_seal_key = match read::<u8>(bytes)? {
        0 => None,
        1 => Some(key(bytes, crate::account::HYBRID_LEN)?),
        _ => return Err(CoreError::Codec),
    };
    let roster = DeviceRoster {
        version_tag,
        account,
        version,
        prev,
        devices,
        recovery_signers,
        recovery_seal_key,
        tenant_seal_key,
    };
    Ok(SignedRoster {
        roster,
        signer_kind: read(bytes)?,
        signer_key: key(bytes, 32)?,
        signature: key(bytes, 64)?,
    })
}

fn key(input: &mut &[u8], width: usize) -> Result<Vec<u8>, CoreError> {
    let bytes = vector(input, width)?;
    if bytes.len() != width {
        return Err(CoreError::Codec);
    }
    Ok(bytes.to_vec())
}

fn count(bytes: &mut &[u8], max: usize) -> Result<usize, CoreError> {
    let n = usize::from(read::<u8>(bytes)?);
    bound(n, max)?;
    Ok(n)
}

impl RosterView {
    /// TLS section 2 of a device snapshot. Persist only inside a sealed state.
    pub fn encode_state(&self) -> Result<Vec<u8>, CoreError> {
        bound(self.history.len(), MAX_HISTORY)?;
        bound(self.starts.len(), MAX_DEVICES)?;
        bound(self.quiet_forks.len(), MAX_FORKS)?;
        let mut out = Vec::new();
        put(&mut out, &(self.history.len() as u16))?;
        for r in self.history().chain(self.pending.iter().map(|p| &p.signed)) {
            bound(r.roster.devices.len(), MAX_DEVICES)?;
            bound(r.roster.recovery_signers.len(), MAX_SIGNERS)?;
        }
        for r in self.history() {
            put(&mut out, r)?;
        }
        put(&mut out, &u8::from(self.clock.is_some()))?;
        if let Some(clock) = &self.clock {
            clock.encode_state(&mut out)?;
        }
        put(&mut out, &(self.starts.len() as u8))?;
        for (id, (_, start)) in &self.starts {
            put(&mut out, id)?;
            put(&mut out, start)?;
        }
        put(&mut out, &u8::from(self.pending.is_some()))?;
        if let Some(p) = &self.pending {
            put(&mut out, &p.signed)?;
            put(&mut out, &p.first_seen)?;
        }
        put(&mut out, &(self.quiet_forks.len() as u8))?;
        for hash in &self.quiet_forks {
            put(&mut out, hash)?;
        }
        Ok(out)
    }

    /// Decode **only authenticated local state**. Signatures establish the
    /// chain, but cannot authenticate the genesis anchor or local timer data.
    /// Use [crate::store::open_state] on disk bytes.
    pub fn decode_state(mut bytes: &[u8], crypto: &impl OpenMlsCrypto) -> Result<Self, CoreError> {
        bound(bytes.len(), MAX_BYTES)?;
        let edges = usize::from(read::<u16>(&mut bytes)?);
        bound(edges, MAX_HISTORY)?;
        let mut view = Self::genesis(signed(&mut bytes)?, crypto)?;
        for _ in 0..edges {
            let next = signed(&mut bytes)?;
            next.verify_child(&view.current, crypto)?;
            view.history
                .push(std::mem::replace(&mut view.current, next));
        }
        if count(&mut bytes, 1)? == 1 {
            view.clock = Some(ElapsedClock::decode_state(&mut bytes)?);
        }
        let starts = count(&mut bytes, MAX_DEVICES)?;
        if let Some(clock) = &view.clock {
            if starts != view.current.roster.devices.len() {
                return Err(CoreError::Codec);
            }
            for _ in 0..starts {
                let id = read(&mut bytes)?;
                let start = read(&mut bytes)?;
                let entry = view
                    .current
                    .roster
                    .devices
                    .iter()
                    .find(|d| d.device == id)
                    .ok_or(CoreError::Codec)?;
                if !clock.has_observed(start)
                    || view
                        .starts
                        .insert(id, (entry.signature_key.clone(), start))
                        .is_some()
                {
                    return Err(CoreError::Codec);
                }
            }
        } else if starts != 0 || edges != 0 {
            return Err(CoreError::Codec);
        }
        if count(&mut bytes, 1)? == 1 {
            let clock = view.clock.as_ref().ok_or(CoreError::Codec)?;
            let proposed = signed(&mut bytes)?;
            proposed.verify_child(&view.current, crypto)?;
            let first_seen: Observation = read(&mut bytes)?;
            if !clock.has_observed(first_seen)
                || (proposed.signer_kind == SignerKind::Device
                    && !view.sensitive(&proposed, first_seen))
            {
                return Err(CoreError::Codec);
            }
            let effective_at = first_seen
                .wall
                .checked_add(RECOVERY_DELAY_SECS)
                .ok_or(CoreError::Codec)?;
            view.pending = Some(Pending {
                signed: proposed,
                first_seen,
                effective_at,
            });
        }
        for _ in 0..count(&mut bytes, MAX_FORKS)? {
            if !view.remember_fork(read(&mut bytes)?) {
                return Err(CoreError::Codec);
            }
        }
        if !bytes.is_empty() {
            return Err(CoreError::Codec);
        }
        Ok(view)
    }
}
