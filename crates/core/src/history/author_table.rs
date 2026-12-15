//! Authenticated historical space membership (spec/01, Historical author evidence).
use super::bridge::{author_table_prefix, Lineage};
use crate::{authorship::hash_32, limits, wire, AccountId, CoreError};
use openmls_traits::crypto::OpenMlsCrypto;
use tls_codec::{Deserialize, Serialize, TlsVarInt};

const ENTRY_BYTES: usize = 48;

/// A historical account membership interval, including both endpoints.
#[derive(Clone, Copy)]
pub struct AuthorTableEntry {
    pub account: AccountId,
    pub first_epoch: u64,
    pub last_epoch: u64,
}

impl AuthorTableEntry {
    fn decode(bytes: &[u8; ENTRY_BYTES]) -> Self {
        let (account, epochs) = bytes.split_first_chunk::<32>().unwrap();
        let (first, last) = epochs.split_first_chunk::<8>().unwrap();
        Self {
            account: AccountId(*account),
            first_epoch: u64::from_be_bytes(*first),
            last_epoch: u64::from_be_bytes(last.try_into().unwrap()),
        }
    }
}

/// Encode one transport page. Cross-page ordering and the cutoff are checked
/// when computing or verifying the complete table.
pub fn encode_author_page(
    first_index: u64,
    entries: &[AuthorTableEntry],
) -> Result<Vec<u8>, CoreError> {
    let len = entries
        .len()
        .checked_mul(ENTRY_BYTES)
        .ok_or(CoreError::Codec)?;
    limits::wire(len)?;
    let mut out = first_index.to_be_bytes().to_vec();
    TlsVarInt::try_from(len as u64)
        .map_err(|_| CoreError::Codec)?
        .tls_serialize(&mut out)
        .map_err(|_| CoreError::Codec)?;
    limits::wire(out.len() + len)?;
    out.reserve(len);
    for e in entries {
        out.extend(e.account.0);
        out.extend(e.first_epoch.to_be_bytes());
        out.extend(e.last_epoch.to_be_bytes());
    }
    Ok(out)
}

/// Scratch bytes sufficient for this many entries, including the domain and
/// the widest MLS vector prefix. The caller controls the spool budget.
pub fn author_table_spool_size(entries: usize) -> Result<usize, CoreError> {
    let bytes = entries
        .checked_mul(ENTRY_BYTES)
        .filter(|len| *len < 1 << 30)
        .ok_or(CoreError::Codec)?;
    // The empty vector uses one byte for its length. Reserve four for any
    // valid table so the entries never have to move when the last page arrives.
    let header = author_table_prefix(0)?.len() + 3;
    bytes.checked_add(header).ok_or(CoreError::Codec)
}

fn spool<'a, P: AsRef<[u8]>>(
    pages: impl IntoIterator<Item = P>,
    cutoff: u64,
    scratch: &'a mut [u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<(&'a [[u8; ENTRY_BYTES]], [u8; 32]), CoreError> {
    let header = author_table_spool_size(0)?;
    let mut end = header;
    let mut count = 0u64;
    let mut previous: Option<AuthorTableEntry> = None;
    let mut empty_page = false;
    let capacity_error = CoreError::LimitExceeded {
        what: "author table spool",
    };
    if header > scratch.len() {
        return Err(capacity_error);
    }
    for page in pages {
        let mut wire_page = page.as_ref();
        limits::wire(wire_page.len())?;
        let index = u64::tls_deserialize(&mut wire_page).map_err(|_| CoreError::Codec)?;
        let body = wire::vector(&mut wire_page)?;
        let (rows, tail) = body.as_chunks::<ENTRY_BYTES>();
        if empty_page || index != count || !tail.is_empty() || !wire_page.is_empty() {
            return Err(CoreError::Codec);
        }
        empty_page = rows.is_empty();
        let next = end.checked_add(body.len()).ok_or(CoreError::Codec)?;
        if next - header >= 1 << 30 {
            return Err(CoreError::Codec);
        }
        let dest = scratch.get_mut(end..next).ok_or(capacity_error.clone())?;
        for bytes in rows {
            let entry = AuthorTableEntry::decode(bytes);
            if entry.first_epoch > entry.last_epoch
                || entry.last_epoch > cutoff
                || previous.is_some_and(|p| {
                    p.account > entry.account
                        || (p.account == entry.account && p.last_epoch >= entry.first_epoch)
                })
            {
                return Err(CoreError::Codec);
            }
            previous = Some(entry);
        }
        dest.copy_from_slice(body);
        count += rows.len() as u64;
        end = next;
    }
    // OpenMlsCrypto hashes a contiguous slice. Page headers never enter the
    // spool. Only now do we know the minimal TLS length for the whole table.
    let prefix = author_table_prefix(count)?;
    let start = header - prefix.len();
    scratch[start..header].copy_from_slice(&prefix);
    let digest = hash_32(&scratch[start..end], crypto)?;
    Ok((scratch[header..end].as_chunks::<ENTRY_BYTES>().0, digest))
}

/// Compute the migrator's commitment using the same canonicalization as the reader.
pub fn author_table_digest<P: AsRef<[u8]>>(
    pages: impl IntoIterator<Item = P>,
    cutoff: u64,
    scratch: &mut [u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<[u8; 32], CoreError> {
    Ok(spool(pages, cutoff, scratch, crypto)?.1)
}

/// Membership can only be queried after verifying the last page and the digest.
pub struct VerifiedAuthorTable<'a> {
    entries: &'a [[u8; ENTRY_BYTES]],
    digest: [u8; 32],
    cutoff: u64,
}

impl VerifiedAuthorTable<'_> {
    pub fn contains(&self, account: AccountId, epoch: u64) -> bool {
        let past = self.entries.partition_point(|bytes| {
            let e = AuthorTableEntry::decode(bytes);
            (e.account, e.first_epoch) <= (account, epoch)
        });
        self.entries[..past].last().is_some_and(|bytes| {
            let e = AuthorTableEntry::decode(bytes);
            e.account == account && epoch <= e.last_epoch
        })
    }

    pub(crate) fn matches(&self, lineage: &Lineage<'_>) -> bool {
        self.digest == lineage.fields.author_table_hash
            && self.cutoff == lineage.fields.old_last_epoch
    }
}

/// Use the Lineage from the authenticated successor GroupContext. Scratch can
/// be backed by platform spool storage and is borrowed for the result's lifetime.
/// On error the scratch contents are unspecified. Discard any partial rows.
pub fn verify_author_table<'a, P: AsRef<[u8]>>(
    pages: impl IntoIterator<Item = P>,
    lineage: &Lineage<'_>,
    scratch: &'a mut [u8],
    crypto: &impl OpenMlsCrypto,
) -> Result<VerifiedAuthorTable<'a>, CoreError> {
    let cutoff = lineage.fields.old_last_epoch;
    let (entries, digest) = spool(pages, cutoff, scratch, crypto)?;
    if digest != lineage.fields.author_table_hash {
        return Err(CoreError::AuthorUnknown);
    }
    Ok(VerifiedAuthorTable {
        entries,
        digest,
        cutoff,
    })
}
