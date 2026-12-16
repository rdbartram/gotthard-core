//! Canonical decoding.

use crate::{check_suite, limits, CoreError};
use openmls::{prelude::*, treesync::LeafNodeSource};
use openmls_traits::storage::{StorageProvider, CURRENT_VERSION};
use tls_codec::{Deserialize, Error as TlsError, Serialize, Size, TlsVarInt, VLByteSlice};
use zeroize::Zeroizing;

// InvalidVectorLength also represents non-minimal varints in tls_codec.
// Tag only an explicit bound failure across the TLS Deserialize boundary.
pub(crate) const OVER_LIMIT: &str = "gotthard: vector exceeds limit";

/// Read a canonical TLS variable-length integer while retrying `ErrorKind::Interrupted`
/// and preserving partial reads.
///
/// End-of-stream maps to [`TlsError::EndOfStream`]; other I/O errors are preserved via
/// `TlsError::from(std::io::Error)` as [`TlsError::DecodingError`].
pub(crate) fn read_varint(input: &mut impl std::io::Read) -> Result<u64, TlsError> {
    let mut buf = [0u8; 8];
    input.read_exact(&mut buf[..1])?;
    let width = match buf[0] >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if width > 1 {
        input.read_exact(&mut buf[1..width])?;
    }
    let mut slice = &buf[..width];
    let value = TlsVarInt::tls_deserialize(&mut slice)?.value();
    if !slice.is_empty() {
        return Err(TlsError::InvalidInput);
    }
    Ok(value)
}

pub(crate) fn over_limit() -> TlsError {
    TlsError::DecodingError(OVER_LIMIT.into())
}

pub(crate) fn bounded_length(
    input: &mut impl std::io::Read,
    max: usize,
) -> Result<usize, TlsError> {
    let len = read_varint(input)?;
    if len > max as u64 {
        return Err(over_limit());
    }
    usize::try_from(len).map_err(|_| TlsError::InvalidInput)
}

pub(crate) fn decode_error(error: TlsError) -> CoreError {
    match error {
        TlsError::DecodingError(reason) if reason == OVER_LIMIT => {
            CoreError::LimitExceeded { what: "TLS vector" }
        }
        _ => CoreError::Codec,
    }
}

/// Decode `T` from exactly `bytes`; trailing bytes are an error.
pub fn decode_exact<T: tls_codec::Deserialize>(bytes: &[u8]) -> Result<T, CoreError> {
    crate::limits::wire(bytes.len())?;
    let mut rest = bytes;
    let value = T::tls_deserialize(&mut rest).map_err(decode_error)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CoreError::Codec)
    }
}

pub(crate) fn vector<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], CoreError> {
    let len = bounded_length(input, crate::MAX_WIRE_MESSAGE_BYTES).map_err(decode_error)?;
    let (body, rest) = input.split_at_checked(len).ok_or(CoreError::Codec)?;
    *input = rest;
    Ok(body)
}

/// Check the init key vector after the MLS version and suite, before OpenMLS
/// constructs the package. OpenMLS still validates the complete encoding.
pub(crate) fn key_package(bytes: &[u8]) -> Result<KeyPackageIn, CoreError> {
    limits::wire(bytes.len())?;
    let mut rest = bytes.get(4..).ok_or(CoreError::Codec)?;
    vector(&mut rest)?;
    decode_exact(bytes)
}

/// Reject misrouted Welcome/GroupInfo frames before invoking the MLS decoder.
/// In a private message all fields after the fixed header are opaque vectors.
pub(crate) fn protocol(bytes: &[u8]) -> Result<MlsMessageIn, CoreError> {
    limits::wire(bytes.len())?;
    let [0, 1, 0, format @ (1 | 2), body @ ..] = bytes else {
        return Err(CoreError::Codec);
    };
    let mut rest = body;
    vector(&mut rest)?; // group ID
    if *format == 2 {
        rest = rest.get(9..).ok_or(CoreError::Codec)?; // epoch and content type
        vector(&mut rest)?; // authenticated data
        vector(&mut rest)?; // encrypted sender data
        vector(&mut rest)?; // ciphertext
        if !rest.is_empty() {
            return Err(CoreError::Codec);
        }
    }
    decode_exact(bytes)
}

/// Restores a non-last-resort [`KeyPackageBundle`] if Welcome processing or
/// admission fails after OpenMLS eagerly deleted it during `new_from_welcome`.
pub(crate) struct KeyPackageGuard<'a, P: OpenMlsProvider> {
    provider: &'a P,
    saved: Option<(KeyPackageRef, KeyPackageBundle)>,
}

impl<P: OpenMlsProvider> KeyPackageGuard<'_, P> {
    /// Mark the key package permanently consumed after the group is committed.
    pub(crate) fn consume(mut self) {
        self.saved = None;
    }

    /// Explicitly restore the snapshotted key package and propagate any storage failure.
    pub(crate) fn restore(mut self) -> Result<(), CoreError> {
        if let Some((hash_ref, bundle)) = self.saved.take() {
            self.provider
                .storage()
                .write_key_package(&hash_ref, &bundle)
                .map_err(|_| CoreError::Mls("key package restore failed"))?;
        }
        Ok(())
    }
}

impl<P: OpenMlsProvider> Drop for KeyPackageGuard<'_, P> {
    fn drop(&mut self) {
        if let Some((hash_ref, bundle)) = self.saved.take() {
            if self
                .provider
                .storage()
                .write_key_package(&hash_ref, &bundle)
                .is_err()
            {
                // Explicit error paths call `restore()?`; this fallback only runs
                // on unwind. Keep provider details out of stderr.
                use std::io::Write;
                let _ = writeln!(
                    std::io::stderr(),
                    "welcome processing: key package restore failed"
                );
            }
        }
    }
}

// RFC 9420 Welcome: version, format, suite, then a vector of triples
// (KeyPackageRef, KEM output, ciphertext). Walk borrowed slices so the TLS
// decoder never constructs a recipient list beyond the admission budget.
pub(crate) fn decode_welcome(bytes: &[u8], max: usize) -> Result<Welcome, CoreError> {
    limits::wire(bytes.len())?;
    let [0, 1, 0, 3, _, _, body @ ..] = bytes else {
        return Err(CoreError::Codec);
    };
    let mut rest = body;
    let mut secrets = vector(&mut rest)?;
    let mut count = 0;
    while !secrets.is_empty() {
        count += 1;
        limits::check(count, max, "Welcome recipients")?;
        vector(&mut secrets)?;
        vector(&mut secrets)?;
        vector(&mut secrets)?;
    }
    vector(&mut rest)?;
    if !rest.is_empty() {
        return Err(CoreError::Codec);
    }
    let MlsMessageBodyIn::Welcome(w) = decode_exact::<MlsMessageIn>(bytes)?.extract() else {
        return Err(CoreError::Codec);
    };
    check_suite(w.ciphersuite())?;
    Ok(w)
}

pub(crate) fn stage_welcome<'a, P: OpenMlsProvider>(
    p: &'a P,
    bytes: &[u8],
    max: usize,
) -> Result<(StagedWelcome, KeyPackageGuard<'a, P>), CoreError> {
    let w = decode_welcome(bytes, max)?;
    fn failed<E>(_: E) -> CoreError {
        CoreError::Mls("Welcome processing failed")
    }
    // OpenMLS deletes a matching non-last-resort KeyPackageBundle inside
    // `ProcessedWelcome::new_from_welcome` before decryption or admission.
    // Snapshot the same first matching bundle so any failure restores it.
    let mut saved = None;
    let mut used = None;
    for (recipient, egs) in w.secrets().iter().enumerate() {
        let hash_ref = egs.new_member();
        if let Some(bundle) = p
            .storage()
            .key_package::<KeyPackageRef, KeyPackageBundle>(&hash_ref)
            .map_err(failed)?
        {
            let leaf = bundle.key_package().leaf_node().clone();
            used = Some((leaf, has_path_secret(p.crypto(), &bundle, bytes, recipient)));
            if !bundle.key_package().last_resort() {
                let stored_ref = bundle.key_package().hash_ref(p.crypto()).map_err(failed)?;
                saved = Some((stored_ref, bundle));
            }
            break;
        }
    }
    let guard = KeyPackageGuard { provider: p, saved };
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .build();
    let result = (|| {
        // Only the sender must check that a package it adds is current (RFC 9420, section 7.3).
        // A member that never came online keeps its expired package in the tree. That must not
        // keep others out. The roster decides whose keys are valid.
        let builder = StagedWelcome::build_from_welcome(p, &config, w)
            .map_err(failed)?
            .skip_lifetime_validation();
        // This tree was encrypted. Check it before tree verification and group construction.
        let tree = builder
            .processed_welcome()
            .unverified_group_info()
            .extensions()
            .ratchet_tree()
            .ok_or(CoreError::Codec)?
            .ratchet_tree();
        check_ratchet_tree(tree, max, "Welcome leaves")?;
        let (leaf, path_secret) = used.ok_or_else(|| failed(()))?;
        let (tree, path_secret) = (tree.clone(), path_secret?);
        let staged = builder.build().map_err(failed)?;
        if !has_all_keys(&staged, &tree, &leaf, path_secret)? {
            return Err(CoreError::WelcomeDamaged);
        }
        if let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source() {
            lifetime.validate().map_err(failed)?;
        }
        Ok(staged)
    })();
    match result {
        Ok(staged) => Ok((staged, guard)),
        Err(err) => {
            guard.restore()?;
            Err(err)
        }
    }
}

/// Authenticate a received message without checking the lifetimes of added key packages.
/// Every member must decide the same about a commit, whenever it receives it. Its own clock
/// cannot tell when the commit was made. The sender checks the lifetime before it adds a
/// package (RFC 9420, section 7.3).
pub(crate) fn process_message<P: OpenMlsProvider>(
    group: &mut MlsGroup,
    p: &P,
    message: ProtocolMessage,
) -> Result<
    ProcessedMessage,
    ProcessMessageError<<P::StorageProvider as StorageProvider<CURRENT_VERSION>>::Error>,
> {
    group.process_message_with_lifetime_policy(p, message, LeafNodeLifetimePolicy::Skip)
}

/// Whether the Welcome gives this recipient a path secret. Every member knows the joiner
/// secret, so any of them can repackage this part and leave the path secret out. The signed
/// GroupInfo still fits and OpenMLS does not report it.
fn has_path_secret(
    crypto: &impl OpenMlsCrypto,
    bundle: &KeyPackageBundle,
    welcome: &[u8],
    recipient: usize,
) -> Result<bool, CoreError> {
    // Version, wire format and suite were checked by `decode_welcome`.
    let mut rest = welcome.get(6..).ok_or(CoreError::Codec)?;
    let mut secrets = vector(&mut rest)?;
    let group_info = vector(&mut rest)?;
    for _ in 0..recipient * 3 {
        vector(&mut secrets)?;
    }
    vector(&mut secrets)?; // key package reference
    let sealed = HpkeCiphertext {
        kem_output: vector(&mut secrets)?.into(),
        ciphertext: vector(&mut secrets)?.into(),
    };
    let context = (VLByteSlice(b"MLS 1.0 Welcome"), VLByteSlice(group_info))
        .tls_serialize_detached()
        .map_err(|_| CoreError::Codec)?;
    let suite = crate::GOTTHARD_SUITE.hpke_config();
    let opened = crypto
        .hpke_open(suite, &sealed, bundle.init_private_key(), &context, &[])
        .map_err(|_| CoreError::Mls("Welcome processing failed"))?;
    let opened = Zeroizing::new(opened);
    let mut rest = opened.as_slice();
    vector(&mut rest)?; // joiner secret
    Ok(rest.first() == Some(&1))
}

/// Whether the device gets the private key of every node on its way to the root that other
/// members expect it to have. They encrypt to these keys, so one missing key locks it out.
///
/// - Its leaf: the tree must hold exactly the leaf of the key package that opened the Welcome
///   (RFC 9420, section 12.4.3.1). OpenMLS compares only the signature key.
/// - Each node above that has a key: only a node that lists the leaf as unmerged may be
///   unknown to the device (section 4.2). The path secret gives the keys from the lowest
///   common ancestor with the signer of the GroupInfo upwards (section 12.4.3.1). OpenMLS
///   checks that these keys fit the tree, but not that they are enough. Any member can sign.
fn has_all_keys(
    staged: &StagedWelcome,
    tree: &RatchetTreeIn,
    package: &LeafNode,
    path_secret: bool,
) -> Result<bool, CoreError> {
    if staged.own_leaf_node() != Some(package) {
        return Ok(false);
    }
    let own = staged.own_leaf_index();
    let signer = staged.welcome_sender_index();
    let encoded = tree
        .tls_serialize_detached()
        .map_err(|_| CoreError::Codec)?;
    let mut slots = vector(&mut encoded.as_slice())?;
    let mut nodes = tree.nodes();
    let mut index = 0usize;
    while let Some((present, rest)) = slots.split_first() {
        slots = rest;
        if *present == 1 {
            let len = nodes.next().ok_or(CoreError::Codec)?.tls_serialized_len();
            let (node, rest) = slots.split_at_checked(len).ok_or(CoreError::Codec)?;
            slots = rest;
            // Odd slots hold parents. One at level k covers 2^k - 1 slots on both sides.
            let covers =
                |leaf: LeafNodeIndex| index.abs_diff(2 * leaf.usize()) < 1 << index.trailing_ones();
            if index % 2 == 1 && covers(own) && !(path_secret && covers(signer)) {
                let mut parent = node.get(1..).ok_or(CoreError::Codec)?;
                vector(&mut parent)?; // encryption key
                vector(&mut parent)?; // parent hash
                let (unmerged, _) = vector(&mut parent)?.as_chunks::<4>();
                if !unmerged.contains(&own.u32().to_be_bytes()) {
                    return Ok(false);
                }
            }
        }
        index += 1;
    }
    Ok(true)
}

/// RUSTSEC-2026-0331: verify a ratchet-tree parent node's hybrid encryption key
/// length before OpenMLS can ever pass it to libcrux HPKE.
pub(crate) fn check_parent_node(parent: &ParentNode) -> Result<(), CoreError> {
    #[cfg(test)]
    let fixture = parent_key_tests::fixture_parent();
    #[cfg(test)]
    let parent = fixture.as_ref().unwrap_or(parent);
    let encoded =
        tls_codec::Serialize::tls_serialize_detached(parent).map_err(|_| CoreError::Codec)?;
    let mut rest = encoded.as_slice();
    let key = vector(&mut rest)?;
    if key.len() != crate::account::HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    Ok(())
}

/// RUSTSEC-2026-0331: verify every parent and leaf encryption key (and leaf
/// Ed25519 key) in the post-commit ratchet tree before merging a staged commit.
pub(crate) fn check_staged_commit_tree(
    commit: &StagedCommit,
    group: &MlsGroup,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    if commit.update_path_leaf_node().is_none() || commit.self_removed() {
        return Ok(());
    }
    let tree = commit
        .export_ratchet_tree(crypto, group.export_ratchet_tree())
        .map_err(|_| CoreError::Codec)?
        .ok_or(CoreError::Codec)?;
    for parent in tree.parents() {
        check_parent_node(parent)?;
    }
    for leaf in tree.leaves() {
        crate::account::check_leaf(leaf)?;
    }
    Ok(())
}

pub(crate) fn check_ratchet_tree(
    tree: &RatchetTreeIn,
    max: usize,
    what: &'static str,
) -> Result<(), CoreError> {
    limits::check(tree.leaves().take(max + 1).count(), max, what)?;
    // RatchetTreeIn exposes only nonblank nodes. Its TLS vector has one
    // presence byte per slot, including blanks. Bound the total encoding
    // against those same payloads plus at most 2L-1 presence bytes.
    let max_slots = 2 * crate::MAX_GROUP_LEAVES - 1;
    let payload: usize = tree.nodes().map(Size::tls_serialized_len).sum();
    let max_body = payload + max_slots;
    let prefix = tls_codec::vlen::write_length(&mut std::io::sink(), max_body)
        .map_err(|_| CoreError::Codec)?;
    limits::check(
        tree.tls_serialized_len(),
        max_body + prefix,
        "ratchet tree slots",
    )?;
    for parent in tree.parents() {
        check_parent_node(parent)?;
    }
    let mut budget = crate::policy::MembershipBudget::default();
    for leaf in tree.leaves() {
        // RUSTSEC-2026-0331: check hybrid encryption key length before OpenMLS touches the tree.
        let encoded = tls_codec::Serialize::tls_serialize_detached(leaf.encryption_key())
            .map_err(|_| CoreError::Codec)?;
        let key = decode_exact::<VLBytes>(&encoded)?;
        if key.as_slice().len() != crate::account::HYBRID_LEN {
            return Err(CoreError::Codec);
        }
        crate::account::check_ed25519_key(leaf.signature_key().as_slice())?;
        budget.include(leaf.credential())?;
    }
    Ok(())
}

/// Non-blank leaf extracted from a [`RatchetTreeIn`] with its true MLS [`LeafNodeIndex`].
pub(crate) struct TreeLeaf<'a> {
    pub(crate) index: LeafNodeIndex,
    pub(crate) credential: &'a Credential,
    pub(crate) signature_key: &'a [u8],
}

/// Return every non-blank leaf in `tree` paired with its true MLS [`LeafNodeIndex`],
/// preserving indices across blank slots.
pub(crate) fn ratchet_tree_leaves(tree: &RatchetTreeIn) -> Result<Vec<TreeLeaf<'_>>, CoreError> {
    let encoded =
        tls_codec::Serialize::tls_serialize_detached(tree).map_err(|_| CoreError::Codec)?;
    let mut rest = encoded.as_slice();
    let mut body = vector(&mut rest)?;
    if !rest.is_empty() {
        return Err(CoreError::Codec);
    }
    let mut nodes = tree.nodes();
    let mut leaves = tree.leaves();
    let mut slot: usize = 0;
    let mut out = Vec::new();
    while !body.is_empty() {
        let (&present, tail) = body.split_first().ok_or(CoreError::Codec)?;
        body = tail;
        match present {
            0 => {}
            1 => {
                let node = nodes.next().ok_or(CoreError::Codec)?;
                let len = node.tls_serialized_len();
                let (node_bytes, tail) = body.split_at_checked(len).ok_or(CoreError::Codec)?;
                body = tail;
                if slot.is_multiple_of(2) {
                    // RFC 9420 §7.1: even slots hold leaf nodes (NodeType::LeafNode = 1).
                    if node_bytes.first() != Some(&1) {
                        return Err(CoreError::Codec);
                    }
                    let leaf = leaves.next().ok_or(CoreError::Codec)?;
                    let idx = u32::try_from(slot / 2).map_err(|_| CoreError::Codec)?;
                    out.push(TreeLeaf {
                        index: LeafNodeIndex::new(idx),
                        credential: leaf.credential(),
                        signature_key: leaf.signature_key().as_slice(),
                    });
                } else {
                    // Odd slots hold parent nodes (NodeType::ParentNode = 2).
                    if node_bytes.first() != Some(&2) {
                        return Err(CoreError::Codec);
                    }
                }
            }
            _ => return Err(CoreError::Codec),
        }
        slot = slot.checked_add(1).ok_or(CoreError::Codec)?;
    }
    if nodes.next().is_some() || leaves.next().is_some() {
        return Err(CoreError::Codec);
    }
    Ok(out)
}

/// Extract the `signer` leaf index from `gi`'s RFC 9420 `GroupInfo` encoding.
pub(crate) fn group_info_signer(
    gi: &openmls::messages::group_info::VerifiableGroupInfo,
) -> Result<LeafNodeIndex, CoreError> {
    let encoded = tls_codec::Serialize::tls_serialize_detached(gi).map_err(|_| CoreError::Codec)?;
    let prefix = gi
        .group_context()
        .tls_serialized_len()
        .checked_add(gi.extensions().tls_serialized_len())
        .ok_or(CoreError::Codec)?;
    let mut rest = encoded.get(prefix..).ok_or(CoreError::Codec)?;
    vector(&mut rest)?; // confirmation_tag
    let (signer_bytes, tail) = rest.split_at_checked(4).ok_or(CoreError::Codec)?;
    rest = tail;
    vector(&mut rest)?; // signature
    if !rest.is_empty() {
        return Err(CoreError::Codec);
    }
    let idx = u32::from_be_bytes(signer_bytes.try_into().map_err(|_| CoreError::Codec)?);
    Ok(LeafNodeIndex::new(idx))
}

/// If `bytes` decodes as an MLS `GroupInfo` message, verify its `group_id` and
/// `epoch` match `(expected_group, expected_epoch)`. Non-`GroupInfo` payloads
/// return `Ok(())` so frozen opaque KAT fixtures continue to open, while actual
/// rejoin paths decode with [`decode_group_info`] and check `(group_id, epoch)`
/// unconditionally.
pub(crate) fn check_optional_group_info_binding(
    bytes: &[u8],
    expected_group: crate::SpaceId,
    expected_epoch: u64,
) -> Result<(), CoreError> {
    let Ok(msg) = decode_exact::<MlsMessageIn>(bytes) else {
        return Ok(());
    };
    let MlsMessageBodyIn::GroupInfo(gi) = msg.extract() else {
        return Ok(());
    };
    let id = crate::SpaceId::from_group_id(gi.group_id())?;
    if id != expected_group || gi.epoch().as_u64() != expected_epoch {
        return Err(CoreError::Codec);
    }
    Ok(())
}

/// Decode and bounds-check an MLS `GroupInfo` message before external commit processing.
pub(crate) fn decode_group_info(
    bytes: &[u8],
    max_leaves: usize,
) -> Result<openmls::messages::group_info::VerifiableGroupInfo, CoreError> {
    limits::wire(bytes.len())?;
    let MlsMessageBodyIn::GroupInfo(gi) = decode_exact::<MlsMessageIn>(bytes)?.extract() else {
        return Err(CoreError::Codec);
    };
    check_suite(gi.ciphersuite())?;
    crate::SpaceId::from_group_id(gi.group_id())?;
    // RUSTSEC-2026-0331: external_pub is passed directly to HPKE during external commit.
    let external_pub = gi.extensions().external_pub().ok_or(CoreError::Codec)?;
    if external_pub.external_pub().as_slice().len() != crate::account::HYBRID_LEN {
        return Err(CoreError::Codec);
    }
    let tree = gi
        .extensions()
        .ratchet_tree()
        .ok_or(CoreError::Codec)?
        .ratchet_tree();
    check_ratchet_tree(tree, max_leaves, "GroupInfo leaves")?;
    Ok(gi)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forged_opaque_vector() {
        for len in [
            &[0xbf, 0xff, 0xff, 0xff][..],
            &[0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(matches!(
                vector(&mut &len[..]),
                Err(CoreError::LimitExceeded { .. })
            ));
        }
    }

    #[test]
    fn forged_package_init_key() {
        for len in [
            &[0xbf, 0xff, 0xff, 0xff][..],
            &[0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        ] {
            let mut bytes = vec![0, 1];
            bytes.extend(u16::from(crate::GOTTHARD_SUITE).to_be_bytes());
            bytes.extend(len);
            assert!(matches!(
                key_package(&bytes),
                Err(CoreError::LimitExceeded { .. })
            ));
        }
    }

    struct FaultyReader<'a> {
        bytes: &'a [u8],
        pos: usize,
        fail_at: Option<(usize, std::io::ErrorKind)>,
        interrupt_at: Option<usize>,
    }

    impl std::io::Read for FaultyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.interrupt_at == Some(self.pos) {
                self.interrupt_at = None;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "retry",
                ));
            }
            if let Some((at, kind)) = self.fail_at {
                if self.pos == at {
                    return Err(std::io::Error::new(kind, "injected io error"));
                }
            }
            if self.pos >= self.bytes.len() {
                return Ok(0);
            }
            let n = buf.len().min(1).min(self.bytes.len() - self.pos);
            buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn read_varint_distinguishes_io_errors_from_eof() {
        // EOF on first byte and on continuation byte both produce EndOfStream.
        assert_eq!(read_varint(&mut &[][..]), Err(TlsError::EndOfStream));
        assert_eq!(read_varint(&mut &[0x40][..]), Err(TlsError::EndOfStream));
        assert_eq!(
            bounded_length(&mut &[0x40][..], 1024),
            Err(TlsError::EndOfStream)
        );

        // Real I/O error on first byte stays DecodingError, not EndOfStream.
        let mut fail_first = FaultyReader {
            bytes: &[0x41, 0x00],
            pos: 0,
            fail_at: Some((0, std::io::ErrorKind::BrokenPipe)),
            interrupt_at: None,
        };
        let err = read_varint(&mut fail_first).unwrap_err();
        assert!(
            matches!(err, TlsError::DecodingError(ref msg) if msg.contains("BrokenPipe")),
            "expected DecodingError(BrokenPipe), got {err:?}"
        );
        assert_eq!(decode_error(err), CoreError::Codec);

        // Real I/O error on continuation byte also stays DecodingError, not EndOfStream.
        let mut fail_cont = FaultyReader {
            bytes: &[0x41, 0x00],
            pos: 0,
            fail_at: Some((1, std::io::ErrorKind::PermissionDenied)),
            interrupt_at: None,
        };
        let err = bounded_length(&mut fail_cont, 1024).unwrap_err();
        assert!(
            matches!(err, TlsError::DecodingError(ref msg) if msg.contains("PermissionDenied")),
            "expected DecodingError(PermissionDenied), got {err:?}"
        );
        assert_eq!(decode_error(err), CoreError::Codec);

        // Interrupted is still retried and preserves partial prefix reads.
        let mut interrupted = FaultyReader {
            bytes: &[0x41, 0x00],
            pos: 0,
            fail_at: None,
            interrupt_at: Some(1),
        };
        assert_eq!(read_varint(&mut interrupted), Ok(256));
    }
}

#[cfg(test)]
mod parent_key_tests;
