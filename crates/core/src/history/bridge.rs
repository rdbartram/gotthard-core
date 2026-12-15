//! Canonical version-2 Lineage extension and history bridge derivation domains.
use super::HistoryKey;
use crate::limits::{MAX_BRIDGE_DEPTH, MAX_LINEAGE_BYTES};
use crate::{labels, wire, CoreError, SpaceId, GOTTHARD_SUITE, PROTOCOL_VERSION};
use openmls_traits::crypto::OpenMlsCrypto;
use tls_codec::{
    Deserialize, Serialize, TlsDeserialize, TlsSerialize, TlsSize, TlsVarInt, VLByteSlice,
};

/// Fixed fields of the successor GroupContext extension, in spec/01 wire order.
#[derive(PartialEq, Eq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct LineageFields {
    pub old_space: SpaceId,
    pub old_last_epoch: u64,
    pub old_suite: u16,
    pub old_protocol_version: u16,
    pub old_epoch_authenticator: [u8; 32],
    pub old_key_commitment: [u8; 32],
    pub lineage_root: [u8; 32],
    pub lineage_count: u64,
    pub held_root: [u8; 32],
    pub author_table_hash: [u8; 32],
}

/// The nested value borrows the predecessor's exact extension body.
pub struct Lineage<'a> {
    pub fields: LineageFields,
    pub prev_lineage: Option<&'a [u8]>,
}

impl<'a> Lineage<'a> {
    fn decode_one(bytes: &'a [u8]) -> Result<Self, CoreError> {
        let mut tail = bytes;
        let fields = LineageFields::tls_deserialize(&mut tail).map_err(|_| CoreError::Codec)?;
        let prev_lineage = match tail {
            [0] => None,
            [1, bytes @ ..] => {
                let mut payload = bytes;
                let len = wire::bounded_length(&mut payload, MAX_LINEAGE_BYTES)
                    .map_err(|_| CoreError::Codec)?;
                if len != payload.len() {
                    return Err(CoreError::Codec);
                }
                Some(payload)
            }
            _ => return Err(CoreError::Codec),
        };
        Ok(Self {
            fields,
            prev_lineage,
        })
    }

    fn validate(&self, successor: Option<SpaceId>) -> Result<(), CoreError> {
        if successor == Some(self.fields.old_space) {
            return Err(CoreError::Codec);
        }
        let mut spaces = [self.fields.old_space; MAX_BRIDGE_DEPTH];
        let mut depth = 1;
        let mut next = self.prev_lineage;
        while let Some(bytes) = next {
            if depth == MAX_BRIDGE_DEPTH || bytes.len() > MAX_LINEAGE_BYTES {
                return Err(CoreError::Codec);
            }
            let entry = Self::decode_one(bytes)?;
            if successor == Some(entry.fields.old_space)
                || spaces[..depth].contains(&entry.fields.old_space)
            {
                return Err(CoreError::Codec);
            }
            spaces[depth] = entry.fields.old_space;
            depth += 1;
            next = entry.prev_lineage;
        }
        Ok(())
    }

    /// Structural decoding only. The migration admission layer compares each
    /// predecessor field with local authenticated state before accepting it.
    pub fn decode_exact(bytes: &'a [u8]) -> Result<Self, CoreError> {
        Self::decode_for(bytes, None)
    }

    pub(crate) fn decode_for(
        bytes: &'a [u8],
        successor: Option<SpaceId>,
    ) -> Result<Self, CoreError> {
        if bytes.len() > MAX_LINEAGE_BYTES {
            return Err(CoreError::Codec);
        }
        let record = Self::decode_one(bytes)?;
        record.validate(successor)?;
        Ok(record)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        self.validate(None)?;
        let mut out = self
            .fields
            .tls_serialize_detached()
            .map_err(|_| CoreError::Codec)?;
        out.push(u8::from(self.prev_lineage.is_some()));
        if let Some(prev) = self.prev_lineage {
            let value = VLByteSlice(prev);
            if out.len() + tls_codec::Size::tls_serialized_len(&value) > MAX_LINEAGE_BYTES {
                return Err(CoreError::Codec);
            }
            value
                .tls_serialize(&mut out)
                .map_err(|_| CoreError::Codec)?;
        }
        Ok(out)
    }
}

fn domain(context: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut out = VLByteSlice(labels::HISTORY_BRIDGE.as_bytes())
        .tls_serialize_detached()
        .map_err(|_| CoreError::Codec)?;
    out.extend(PROTOCOL_VERSION.to_be_bytes());
    VLByteSlice(context)
        .tls_serialize(&mut out)
        .map_err(|_| CoreError::Codec)?;
    Ok(out)
}

pub fn commitment_info(old_space: SpaceId, old_last_epoch: u64) -> Result<Vec<u8>, CoreError> {
    let mut info = domain(b"commit")?;
    info.extend(old_space.0);
    info.extend(old_last_epoch.to_be_bytes());
    Ok(info)
}

pub fn old_key_commitment(
    old: &HistoryKey,
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 32], CoreError> {
    let info = commitment_info(old.space, old.epoch)?;
    let commitment = crypto
        .hkdf_expand(GOTTHARD_SUITE.hash_algorithm(), old.as_bytes(), &info, 32)
        .map_err(|_| CoreError::Mls("history key commitment failed"))?;
    commitment
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Codec)
}

pub fn wrap_info(
    new_space: SpaceId,
    old_space: SpaceId,
    old_last_epoch: u64,
) -> Result<Vec<u8>, CoreError> {
    let mut info = domain(b"wrap")?;
    info.extend(new_space.0);
    info.extend(old_space.0);
    info.extend(old_last_epoch.to_be_bytes());
    Ok(info)
}

/// Hash this prefix followed by every canonical 48-byte entry across all pages.
pub fn author_table_prefix(entry_count: u64) -> Result<Vec<u8>, CoreError> {
    let len = entry_count.checked_mul(48).ok_or(CoreError::Codec)?;
    // MLS vectors admit one-, two- and four-byte length encodings.
    if len >= 1 << 30 {
        return Err(CoreError::Codec);
    }
    let mut prefix = domain(b"authors")?;
    TlsVarInt::try_from(len)
        .map_err(|_| CoreError::Codec)?
        .tls_serialize(&mut prefix)
        .map_err(|_| CoreError::Codec)?;
    Ok(prefix)
}

// The permissions implementation and platform history store join these entry
// points in T8. Until then the authority seam and bridge operations are private.
#[cfg_attr(not(test), allow(dead_code, reason = "C3 T8 platform integration"))]
pub(crate) mod signed;

/// Canonical transport bytes of a signed history bridge. Decoding validates
/// framing only. The reader still needs the independent successor Lineage.
pub struct HistoryBridge(Vec<u8>);

impl HistoryBridge {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl tls_codec::Size for HistoryBridge {
    fn tls_serialized_len(&self) -> usize {
        self.0.len()
    }
}

impl Serialize for HistoryBridge {
    fn tls_serialize<W: std::io::Write>(&self, out: &mut W) -> Result<usize, tls_codec::Error> {
        out.write_all(self.as_bytes())?;
        Ok(self.0.len())
    }
}

impl Deserialize for HistoryBridge {
    fn tls_deserialize<R: std::io::Read>(r: &mut R) -> Result<Self, tls_codec::Error> {
        use crate::authorship::AuthorSig;
        use tls_codec::{Error, Size};
        let new_space = SpaceId::tls_deserialize(r)?;
        let fields = LineageFields::tls_deserialize(r)?;
        let mut bytes = new_space.0.to_vec();
        fields.tls_serialize(&mut bytes)?;
        let flag = u8::tls_deserialize(r)?;
        bytes.push(flag);
        match flag {
            0 => {}
            1 => {
                let len = wire::bounded_length(r, MAX_LINEAGE_BYTES)?;
                let length = TlsVarInt::try_from(len as u64)?;
                if fields.tls_serialized_len() + 1 + length.tls_serialized_len() + len
                    > MAX_LINEAGE_BYTES
                {
                    return Err(Error::InvalidInput);
                }
                length.tls_serialize(&mut bytes)?;
                let start = bytes.len();
                bytes.resize(start + len, 0);
                r.read_exact(&mut bytes[start..])?;
            }
            _ => return Err(Error::InvalidInput),
        }
        Lineage::decode_for(&bytes[new_space.0.len()..], Some(new_space))
            .map_err(|_| Error::InvalidInput)?;
        bytes.extend(<[u8; 12]>::tls_deserialize(r)?);
        // Fixed by the registered v2 suite. Restrict the vector before reading its body.
        let len = wire::bounded_length(r, crate::MAX_WIRE_MESSAGE_BYTES)?;
        if len != super::HISTORY_KEY_LEN + GOTTHARD_SUITE.aead_algorithm().tag_size() {
            return Err(Error::InvalidInput);
        }
        TlsVarInt::try_from(len as u64)?.tls_serialize(&mut bytes)?;
        let start = bytes.len();
        bytes.resize(start + len, 0);
        r.read_exact(&mut bytes[start..])?;
        AuthorSig::tls_deserialize(r)?.tls_serialize(&mut bytes)?;
        Ok(Self(bytes))
    }
}
