//! Device-local sealed state. Persist atomically before committing the counter (spec/07).
use crate::{
    check_version,
    events::NoopSink,
    limits,
    roster::RosterView,
    wire::{bounded_length, decode_error},
    CoreError, DeviceId, SecurityEvent, SecurityEventSink, GOTTHARD_SUITE, MAX_DEVICES_PER_ACCOUNT,
    MAX_SNAPSHOT_BYTES, PROTOCOL_VERSION,
};
use openmls::prelude::{OpenMlsCrypto, OpenMlsProvider, OpenMlsRand};
use std::collections::BTreeSet;
use tls_codec::{Deserialize, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize};
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

const HEADER_LEN: usize = 2 + 2 + 16 + 8;
const DEK_LEN: usize = 16;

pub const MLS_STORAGE: u16 = 1;
pub const ROSTER_VIEW: u16 = 2;
pub const PENDING_REQUESTS: u16 = 3;

/// One trusted device namespace. Wrap authenticated DEKs with a non-exportable
/// platform key dedicated to [crate::labels::STATE]. Both wrap and unwrap
/// must require that secret. Serialize writers and
/// make advancement atomic and durable. Never allow the counter to decrease.
pub trait KeyStore {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, CoreError>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError>;
    fn counter(&self) -> Result<u64, CoreError>;
    fn advance_counter(&self, to: u64) -> Result<(), CoreError>;
}

#[derive(TlsSerialize, TlsDeserialize, TlsSize)]
struct Header {
    version_tag: u16,
    suite: u16,
    device: DeviceId,
    counter: u64,
}

/// Borrow the ciphertext and wrapped key directly from the bounded input.
pub struct SealedState<'a> {
    header: Header,
    wrapped_dek: &'a [u8],
    nonce: [u8; 12],
    ct: &'a [u8],
}

impl<'a> SealedState<'a> {
    /// Parse for persistence bookkeeping only. The header is untrusted until open.
    pub fn from_bytes(mut bytes: &'a [u8], expected_device: DeviceId) -> Result<Self, CoreError> {
        bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        let header: Header = read(&mut bytes)?;
        check_version(header.version_tag)?;
        if header.suite != u16::from(GOTTHARD_SUITE) {
            return Err(CoreError::UnsupportedSuite);
        }
        if header.device != expected_device {
            return Err(CoreError::NotInRoster);
        }
        let wrapped_dek = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
        let nonce = read(&mut bytes)?;
        let ct = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
        if !bytes.is_empty()
            || wrapped_dek.is_empty()
            || ct.len() < GOTTHARD_SUITE.aead_algorithm().tag_size()
        {
            return Err(CoreError::Codec);
        }
        Ok(Self {
            header,
            wrapped_dek,
            nonce,
            ct,
        })
    }

    pub fn counter(&self) -> u64 {
        self.header.counter
    }
}

pub(crate) fn bound(n: usize, max: usize) -> Result<(), CoreError> {
    limits::check(n, max, "device state")
}
pub(crate) fn read<T: Deserialize>(bytes: &mut &[u8]) -> Result<T, CoreError> {
    T::tls_deserialize(bytes).map_err(decode_error)
}
pub(crate) fn put(out: &mut Vec<u8>, value: &impl Serialize) -> Result<(), CoreError> {
    bound(
        out.len().saturating_add(value.tls_serialized_len()),
        MAX_SNAPSHOT_BYTES,
    )?;
    value.tls_serialize(out).map_err(|_| CoreError::Codec)?;
    Ok(())
}
pub(crate) fn vector<'a>(input: &mut &'a [u8], max: usize) -> Result<&'a [u8], CoreError> {
    let len = bounded_length(input, max).map_err(decode_error)?;
    let (body, rest) = input.split_at_checked(len).ok_or(CoreError::Codec)?;
    *input = rest;
    Ok(body)
}

/// Plaintext sections. Never log or persist these bytes outside the envelope.
pub struct DeviceSnapshot {
    pub sections: Vec<(u16, Vec<u8>)>,
}
impl Drop for DeviceSnapshot {
    fn drop(&mut self) {
        for (_, bytes) in &mut self.sections {
            bytes.zeroize();
        }
    }
}

pub struct RestoredState {
    pub(crate) device: DeviceId,
    pub mls: Zeroizing<Vec<u8>>,
    pub roster: RosterView,
    pub(crate) pending_requests: BTreeSet<[u8; 32]>,
}

impl RestoredState {
    /// Only outstanding IDs can authorize a retry. Keep this set read-only
    /// until the account consumes the authenticated state.
    pub fn pending_requests(&self) -> &BTreeSet<[u8; 32]> {
        &self.pending_requests
    }
}

impl DeviceSnapshot {
    pub fn new(
        mls: Vec<u8>,
        view: &RosterView,
        pending: &BTreeSet<[u8; 32]>,
    ) -> Result<Self, CoreError> {
        let mut mls = Zeroizing::new(mls);
        bound(mls.len(), MAX_SNAPSHOT_BYTES)?;
        bound(pending.len(), MAX_DEVICES_PER_ACCOUNT)?;
        let mut result = Self {
            sections: vec![(MLS_STORAGE, std::mem::take(&mut *mls))],
        };
        result.sections.push((ROSTER_VIEW, view.encode_state()?));
        let ids: Vec<_> = pending.iter().copied().collect();
        result.sections.push((
            PENDING_REQUESTS,
            ids.tls_serialize_detached().map_err(|_| CoreError::Codec)?,
        ));
        Ok(result)
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.sections.len() != 3 {
            return Err(CoreError::Codec);
        }
        for (_, bytes) in &self.sections {
            bound(bytes.len(), MAX_SNAPSHOT_BYTES)?;
        }
        let body: usize = self
            .sections
            .iter()
            .map(|(_, bytes)| 2 + tls_codec::VLByteSlice(bytes).tls_serialized_len())
            .sum();
        bound(body, MAX_SNAPSHOT_BYTES)?;
        let prefix = tls_codec::vlen::write_length(&mut std::io::sink(), body)
            .map_err(|_| CoreError::Codec)?;
        bound(body + prefix, MAX_SNAPSHOT_BYTES)?;
        let mut out = Zeroizing::new(Vec::with_capacity(body + prefix));
        tls_codec::vlen::write_length(&mut *out, body).map_err(|_| CoreError::Codec)?;
        for (id, bytes) in &self.sections {
            put(&mut out, id)?;
            put(&mut out, &tls_codec::VLByteSlice(bytes))?;
        }
        Ok(out)
    }
}

// Borrow the opaque storage while validating, so sealing large records does
// not require a second owned copy of the MLS database.
struct Sections<'a> {
    mls: &'a [u8],
    roster: RosterView,
    pending_requests: BTreeSet<[u8; 32]>,
}

fn restore<'a>(
    mut bytes: &'a [u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<Sections<'a>, CoreError> {
    let mut body = vector(&mut bytes, MAX_SNAPSHOT_BYTES)?;
    if !bytes.is_empty() {
        return Err(CoreError::Codec);
    }
    let mut section = |expected: u16| {
        if read::<u16>(&mut body)? != expected {
            return Err(CoreError::Codec);
        }
        vector(&mut body, MAX_SNAPSHOT_BYTES)
    };
    let mls = section(MLS_STORAGE)?;
    let roster = section(ROSTER_VIEW)?;
    let mut requests = section(PENDING_REQUESTS)?;
    let mut ids = vector(&mut requests, MAX_DEVICES_PER_ACCOUNT * 32)?;
    if !body.is_empty() || !requests.is_empty() || !ids.len().is_multiple_of(32) {
        return Err(CoreError::Codec);
    }
    let mut pending_requests = BTreeSet::new();
    while !ids.is_empty() {
        if !pending_requests.insert(read(&mut ids)?) {
            return Err(CoreError::Codec);
        }
    }
    let roster = RosterView::decode_state(roster, crypto)?;
    Ok(Sections {
        mls,
        roster,
        pending_requests,
    })
}

fn failed<E>(_: E) -> CoreError {
    CoreError::Mls("device state operation failed".into())
}

/// Pass the counter of the persisted record as `prev_counter` (zero on first save).
/// Never substitute a fresh keystore reading. Serialize saves, persist the
/// successor durably, then call [commit_sealed]. After a failed or uncertain
/// advance, reopen the persisted bytes with [open_state] before sealing again.
pub fn seal_state(
    p: &impl OpenMlsProvider,
    snapshot: &DeviceSnapshot,
    keystore: &dyn KeyStore,
    device: DeviceId,
    prev_counter: u64,
) -> Result<Vec<u8>, CoreError> {
    let expected = keystore.counter()?;
    if prev_counter != expected {
        return Err(CoreError::StateRollback {
            found: prev_counter,
            expected,
        });
    }
    let counter = expected.checked_add(1).ok_or_else(|| failed(()))?;
    let header = Header {
        version_tag: PROTOCOL_VERSION,
        suite: u16::from(GOTTHARD_SUITE),
        device,
        counter,
    };
    let plaintext = snapshot.encode()?;
    // Public section construction must never let a bad record strand the counter.
    restore(&plaintext, p.crypto())?;
    let dek = Zeroizing::new(p.rand().random_array::<DEK_LEN>().map_err(failed)?);
    let nonce = p.rand().random_array::<12>().map_err(failed)?;
    let wrapped = keystore.wrap(dek.as_slice())?;
    if wrapped.is_empty() {
        return Err(CoreError::Codec);
    }
    bound(wrapped.len(), MAX_SNAPSHOT_BYTES)?;
    let mut out = Vec::new();
    put(&mut out, &header)?;
    let ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            dek.as_slice(),
            &plaintext,
            &nonce,
            &out,
        )
        .map_err(failed)?;
    put(&mut out, &tls_codec::VLByteSlice(&wrapped))?;
    put(&mut out, &nonce)?;
    put(&mut out, &tls_codec::VLByteSlice(&ct))?;
    Ok(out)
}

/// Advance only after the successor record is durably stored.
pub fn commit_sealed(keystore: &dyn KeyStore, to: u64) -> Result<(), CoreError> {
    let expected = keystore.counter()?;
    if expected.checked_add(1) != Some(to) {
        return Err(CoreError::StateRollback {
            found: to,
            expected,
        });
    }
    keystore.advance_counter(to)
}

/// Open a local record, completing a durable but uncommitted save if necessary.
/// Use [open_state_with_events] to receive authenticated rollback alerts.
pub fn open_state(
    bytes: &[u8],
    keystore: &dyn KeyStore,
    expected_device: DeviceId,
    crypto: &impl OpenMlsCrypto,
) -> Result<RestoredState, CoreError> {
    open_state_with_events(bytes, keystore, expected_device, crypto, &mut NoopSink)
}

pub fn open_state_with_events(
    bytes: &[u8],
    keystore: &dyn KeyStore,
    expected_device: DeviceId,
    crypto: &impl OpenMlsCrypto,
    sink: &mut dyn SecurityEventSink,
) -> Result<RestoredState, CoreError> {
    let sealed = SealedState::from_bytes(bytes, expected_device)?;
    let dek = keystore.unwrap(sealed.wrapped_dek)?;
    if dek.len() != DEK_LEN {
        return Err(CoreError::Codec);
    }
    let aad = bytes.get(..HEADER_LEN).ok_or(CoreError::Codec)?;
    let pt = Zeroizing::new(
        crypto
            .aead_decrypt(
                GOTTHARD_SUITE.aead_algorithm(),
                &dek,
                sealed.ct,
                &sealed.nonce,
                aad,
            )
            .map_err(failed)?,
    );
    let expected = keystore.counter()?;
    let found = sealed.counter();
    if found != expected && expected.checked_add(1) != Some(found) {
        sink.emit(SecurityEvent::StateRollbackRefused {
            device: expected_device,
            found,
            expected,
        });
        return Err(CoreError::StateRollback { found, expected });
    }
    let state = restore(&pt, crypto)?;
    if found != expected {
        commit_sealed(keystore, found)?;
    }
    Ok(RestoredState {
        device: expected_device,
        mls: Zeroizing::new(state.mls.to_vec()),
        roster: state.roster,
        pending_requests: state.pending_requests,
    })
}
