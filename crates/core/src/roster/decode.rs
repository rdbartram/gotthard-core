//! Roster vectors use TLS byte lengths. Devices have a fixed encoded width in this suite, so
//! the count is known before allocating; recovery signers have two widths (tenant policy).
use super::*;
use crate::wire::{bounded_length, OVER_LIMIT};
use std::io::Read;
use tls_codec::{Deserialize, Error};

fn fixed<const N: usize>(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let bytes = bounded_length(input, N)?;
    if bytes != N {
        return Err(Error::InvalidInput);
    }
    let mut value = [0; N];
    input.read_exact(&mut value)?;
    Ok(value.to_vec())
}

fn entries<T: Deserialize>(
    input: &mut impl Read,
    width: usize,
    max: usize,
) -> Result<Vec<T>, Error> {
    let bytes = bounded_length(input, width * max)?;
    if !bytes.is_multiple_of(width) {
        return Err(Error::InvalidInput);
    }
    let mut body = input.take(bytes as u64);
    let count = bytes / width;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(T::tls_deserialize(&mut body)?);
    }
    if body.limit() != 0 {
        return Err(Error::InvalidInput);
    }
    Ok(values)
}

impl Deserialize for RosterEntry {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            device: DeviceId::tls_deserialize(r)?,
            signature_key: fixed::<32>(r)?,
            added_at: u64::tls_deserialize(r)?,
        })
    }
}

impl Deserialize for RecoverySigner {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            kind: RecoverySignerKind::tls_deserialize(r)?,
            signature_key: fixed::<32>(r)?,
            threshold: u8::tls_deserialize(r)?,
            tenant_policy: match u8::tls_deserialize(r)? {
                0 => None,
                1 => Some(TenantRecoveryPolicy::tls_deserialize(r)?),
                _ => return Err(Error::InvalidInput),
            },
        })
    }
}

/// Recovery signers have two encoded widths: without a tenant policy and with one (access,
/// history, admin set version and hash).
const SIGNER_MIN: usize = 1 + 1 + 32 + 1 + 1;
const SIGNER_MAX: usize = SIGNER_MIN + 2 + 8 + 32;

fn signers(input: &mut impl Read) -> Result<Vec<RecoverySigner>, Error> {
    let max = crate::MAX_RECOVERY_SIGNERS;
    let bytes = bounded_length(input, SIGNER_MAX * max)?;
    let mut body = input.take(bytes as u64);
    let mut values = Vec::with_capacity(bytes / SIGNER_MIN);
    while body.limit() != 0 {
        if values.len() == max {
            // Short signers fit the byte bound more than `max` times: the count is the limit.
            return Err(Error::DecodingError(OVER_LIMIT.into()));
        }
        values.push(RecoverySigner::tls_deserialize(&mut body)?);
    }
    Ok(values)
}

impl Deserialize for RemovalSeal {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            device: DeviceId::tls_deserialize(r)?,
            signature_key: fixed::<32>(r)?,
            authored_root: Option::<[u8; 32]>::tls_deserialize(r)?,
            authored_count: u64::tls_deserialize(r)?,
        })
    }
}

fn removals(r: &mut impl Read) -> Result<Vec<RemovalSeal>, Error> {
    const MAX_SEAL_BYTES: usize = 16 + 1 + 32 + 1 + 32 + 8;
    let bytes = bounded_length(r, crate::MAX_DEVICES_PER_ACCOUNT * MAX_SEAL_BYTES)?;
    let mut body = r.take(bytes as u64);
    let mut seals = Vec::new();
    while body.limit() != 0 {
        if seals.len() == crate::MAX_DEVICES_PER_ACCOUNT {
            return Err(Error::InvalidInput);
        }
        seals.push(RemovalSeal::tls_deserialize(&mut body)?);
    }
    Ok(seals)
}

impl Deserialize for DeviceRoster {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        Ok(Self {
            version_tag: u16::tls_deserialize(r)?,
            account: AccountId::tls_deserialize(r)?,
            version: u64::tls_deserialize(r)?,
            prev: <[u8; 32]>::tls_deserialize(r)?,
            devices: entries(r, 16 + 1 + 32 + 8, crate::MAX_DEVICES_PER_ACCOUNT)?,
            recovery_signers: signers(r)?,
            recovery_seal_key: fixed::<SEAL_LEN>(r)?,
            tenant_seal_key: match u8::tls_deserialize(r)? {
                0 => None,
                1 => Some(fixed::<SEAL_LEN>(r)?),
                _ => return Err(Error::InvalidInput),
            },
            recovery_mode: match u8::tls_deserialize(r)? {
                1 => RecoveryMode::Escrowed,
                _ => return Err(Error::InvalidInput),
            },
            removals: removals(r)?,
        })
    }
}

impl Deserialize for SignedRoster {
    fn tls_deserialize<R: Read>(r: &mut R) -> Result<Self, Error> {
        let roster = DeviceRoster::tls_deserialize(r)?;
        let (reason, signer_kind) = match u8::tls_deserialize(r)? {
            1 => (ChangeReason::Revoke, SignerKind::Device),
            2 => (ChangeReason::Revoke, SignerKind::Recovery),
            3 => (ChangeReason::Expiry, SignerKind::tls_deserialize(r)?),
            _ => return Err(Error::InvalidInput),
        };
        Ok(Self {
            roster,
            reason,
            signer_kind,
            signer_key: fixed::<32>(r)?,
            signature: fixed::<64>(r)?,
        })
    }
}
