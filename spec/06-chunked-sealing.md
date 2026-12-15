# 06 Chunked item sealing

Status: phase 2 draft under D-024 (with key separation and review findings m1–m4), approved 2026-12-14. Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0).

## Purpose

A client can seal a large file, attachment or backup in bounded memory, fetch one authenticated chunk by index, or verify the entire object. A complete read must detect missing, extra, reordered, duplicated and substituted chunks even when the storage server chooses every byte returned.

## Components used

Derive a dedicated `chunk_root` from the space's epoch history key `H(epoch)` (spec/01), using the `ItemKeyInfo` layout with label `"gotthard/v1/item-chunk"` (binding space, epoch, item, revision and content type) so that the single-shot item key is never reused as an HKDF PRK. Use the suite's HKDF-Expand and AES-128-GCM through `OpenMlsCrypto`, and `OpenMlsRand` for the object ID and nonce prefix. D-024 adopts the STREAM nonce layout. [Item sealing](01-history-keys.md) · [Tink's description of the nonce layout](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming)

**Refinement of D-024:** D-024 sketched deriving `chunk_key` directly from the single-shot `item_key` with `"gotthard/v1/item-chunk" ‖ object_id`. To maintain strict key separation between single-shot AEAD keys and HKDF PRKs, and to follow overview §5's version-tagged HKDF info convention, this specification splits the derivation into two labels: `"gotthard/v1/item-chunk"` derives `chunk_root` directly from `H(epoch)`, and `"gotthard/v1/item-chunk-key" ‖ uint16 version_tag ‖ object_id` derives `chunk_key` from `chunk_root`.

## Construction

### Single-shot vs chunked exclusivity

An item revision `(space, epoch, item, item_version, content_type)` is sealed either as a single-shot item ([spec/01](01-history-keys.md)) or as a chunked object (this specification), never both. The sealing primitives cannot stop a publisher from sealing a revision twice; enforcement belongs at revision assignment and publication (the S1 item store), which owns the "one object per revision" invariant. The trusted item reference (the publisher-signed item metadata) carries `format ∈ {single_shot, chunked}` and, for `chunked`, the `object_id`, so one reference names exactly one object per revision. The primitives guarantee cryptographic domain separation: `chunk_root` uses `"gotthard/v1/item-chunk"` and `chunk_key` uses `"gotthard/v1/item-chunk-key"` rather than single-shot `"gotthard/v1/item"`, so the single-shot key is never reused as an HKDF PRK. Given a trusted item reference, readers refuse any object whose format or `object_id` differs—a chunked reader refuses a single-shot reference or single-shot bytes, and a single-shot reader refuses a chunked reference or chunked bytes.

### Seal an immutable object

1. Obtain the plaintext length `L` before sealing. Streams of unknown length are not supported: the producer must buffer or spool the plaintext first to determine `L`. Require `0 ≤ L ≤ MAX_ITEM_BYTES = 4,294,967,296` (4 GiB). Use `CHUNK_BYTES = 65,536` and `total_chunks = max(1, ceil(L / CHUNK_BYTES))`, hence 1 through 65,536 chunks. Count plaintext bytes with checked arithmetic wide enough for 4 GiB. Abort publication if the stream length differs from the declared length.
2. Assign the revision as in spec/01. For each new encryption, draw a fresh 32-byte opaque `object_id` and an independent, uniformly random seven-byte `prefix` from the provider. Derive `chunk_root` and `chunk_key` once. Each object ID under a `chunk_root` names one immutable encryption. To retry an upload, send the previously sealed bytes. To restart encryption, including after a crash, generate a new ID and prefix. Never rewrite a chunk under its old key and nonce.
3. For zero-based index `i`, set `last = 1` exactly when `i = total_chunks − 1`, otherwise `last = 0`. Split the raw plaintext into full 65,536-byte chunks followed by one final chunk. Only an empty object has an empty final chunk. An exact multiple has a full final chunk.
4. Seal each chunk with the following inputs. The HKDF infix `‖` uses the TLS struct convention of overview §5. The nonce uses literal fixed-width bytes in network order.

```text
chunk_root = HKDF-Expand(H(epoch), tls(ChunkRootInfo), Nh)
// ChunkRootInfo uses the spec/01 ItemKeyInfo layout with
// opaque label<V> = "gotthard/v1/item-chunk" and
// ItemHeader { version_tag, suite, space, epoch, item, item_version, content_type }.
// Nh = 32 (SHA-256 hash length), as RFC 5869 §2.3 and OpenMlsCrypto::hkdf_expand
// require an HKDF-Expand PRK of at least HashLen bytes.
chunk_key  = HKDF-Expand(chunk_root, "gotthard/v1/item-chunk-key" ‖ uint16 version_tag ‖ object_id, Nk)
// HKDF info fields in order: opaque label<V> = "gotthard/v1/item-chunk-key",
// uint16 version_tag = PROTOCOL_VERSION, opaque object_id[32].
nonce_i    = prefix[7] || uint32(i) || uint8(last)
aad        = tls(ChunkHeader)
ct_i       = AEAD-Seal(chunk_key, nonce_i, payload_i, aad)
```

Here `Nh = 32` and `Nk = 16`. Including `total_chunks` in `ChunkHeader` (the AAD) authenticates the number of chunks during random-access reads of non-final chunks, which never observe the final chunk's `last = 1` flag. Determining the exact plaintext length requires authenticating and unpadding the final chunk. The 12-byte suite nonce leaves seven bytes after the four-byte index and one-byte final flag. The prefix is public and sampled once per object. Indices give distinct nonces within an object. Fresh object IDs separate keys across encryptions, including concurrent writers. The 56-bit prefix alone is insufficient as a long-lived key's object identifier.

### Final-chunk padding

Non-final payloads are exactly 65,536 unpadded plaintext bytes. For the final payload, append `0x80`, then zeros to the smallest A4 bucket that holds the delimiter. The buckets are 256, 1,024, 4,096, 16,384, 65,536 bytes and subsequent multiples of 65,536. An empty object seals one 256-byte payload. A 65,535-byte tail pads to 65,536. A 65,536-byte tail pads to 131,072 **within the same final record**, including at the 4 GiB limit.

After AEAD verification, strip trailing zeros and require the delimiter. Check that the decoded final length lies in `1..=65,536` (also allow zero for a one-chunk object) and recomputing the smallest bucket gives exactly the received padded length. Reject malformed or noncanonical padding with the same open failure as a failed tag.

### Wire format

All structures use overview §5 TLS encoding. The object consists of a descriptor followed by exactly `total_chunks` records in index order. Storage may serve the descriptor and records separately. They are individually bounded messages. Stream their concatenation incrementally.

```text
struct {
    uint16 version_tag = PROTOCOL_VERSION;
    uint16 suite = GOTTHARD_SUITE;
    opaque space[32];
    uint64 epoch;
    opaque item[16];
    uint32 item_version;
    opaque object_id[32];
    uint32 total_chunks;
} ChunkHeader;

struct {
    ChunkHeader header;
    opaque prefix[7];
} ChunkDescriptor;

struct {
    opaque ct<V>;  /* ciphertext followed by the suite's 16-byte tag */
} ChunkRecord;
```

The index comes from the requested position and the final flag from the count. Neither is read from a server-supplied record field. Use minimal MLS vector lengths, consume each record exactly and reject trailing bytes. Before allocating, check the per-message wire cap and the declared ciphertext length. Non-final ciphertext is exactly 65,552 bytes. Final ciphertext length must be a permitted final bucket plus 16, at most 131,088 bytes. The 4 GiB cap counts unpadded plaintext and excludes framing, padding and tags.

### Read one chunk or the whole object

Start from a trusted item reference specifying the expected space, epoch, item, revision, content type, `format ∈ {single_shot, chunked}`, and (for `chunked`) `object_id`. Require `format = chunked`, and check the descriptor against that reference, the supported version and suite, and the count bounds before key lookup or allocation. Derive `chunk_root` from `H(epoch)` with the expected content type, and `chunk_key` from `chunk_root` and `object_id`. The prefix and count can come from untrusted storage. Successful AEAD verification binds them through the nonce and AAD respectively. Given a trusted item reference, a chunked reader refuses a single-shot reference or single-shot bytes, and a single-shot reader refuses a chunked reference or chunked bytes.

For random access, require `0 ≤ i < total_chunks`, fetch record `i` and reconstruct its nonce and AAD. Validate the size, tag and (for the final record) padding before releasing that chunk. In a concatenated stream, each preceding non-final record occupies 65,556 bytes including its four-byte vector length. Compute offsets with checked wide arithmetic. One successful read authenticates only that position.

For a complete read, pin the same descriptor throughout. Consume and verify indices zero through `total_chunks − 1` exactly once, in order, and require the exact end of the object. Early EOF, a trailing record or byte, a missing response, or any failed check prevents completion. In indexed storage, unrelated data outside the named object has no bearing on the read. A streaming consumer can use individually authenticated chunks provisionally and must wait for successful completion before committing a whole-object result.

### Authorship commitment (GOT-42)

A chunked object is signed once, over a commitment, so random access never needs every record.

```
leaf_i = Hash(nonce_i ‖ ct_i)                 /* per chunk, in index order */
ChunkObjectCommitment = tls(ChunkDescriptor) ‖ merkle_root(leaf_0 … leaf_{total_chunks−1})
```

- The `AuthorSig` ([01](01-history-keys.md#authorship-signatures-q17-resolved), `kind = chunked_object`) has `object_aad = ChunkObjectCommitment` and `ct_hash` = the Merkle root.
- The tree is the accumulator of [02 Removal seals](02-device-group.md#removal-seals-got-42-g5): the same domain separation, peaks, bagging and `AccumulatorProof`. It is applied to `x_i = Hash(nonce_i ‖ ct_i)` in chunk-index order, with `count = total_chunks`. The KAT only confirms it.
- Version 2 only ([version 2](00-overview.md#version-2)).
- **Random access** fetches the record plus one `AccumulatorProof` (at most 16 path hashes plus 16 peaks for 65,536 chunks), and checks the path and the signature before the AEAD.
- **A complete read** recomputes the root from every record.
- The leaf list (up to 65,536 × 32 bytes) is a side object, paged at `MAX_WIRE_MESSAGE_BYTES`.
- The root binds order and count to the author. The descriptor already authenticates `total_chunks`.
- `DESCRIPTOR_WIRE_LEN` is unchanged, because the signature travels with the commitment, not the descriptor.

### Retired-space reads

For both a streaming read and a random-access chunk read, use the authenticated historical space, suite and version. Verify the author's device signature and epoch membership on the exact chunk commitment, then apply [retired-space coverage](01-history-keys.md#coverage-after-retirement) to its ObjectHash. Complete these checks before deriving a chunk key, decrypting a chunk or writing any plaintext. A held object requires release under the same rule for either API. The ordinary or held proof covers the complete signed descriptor and ciphertext root. Each requested record must still authenticate to that root under the chunk rules above.

## Security goals (malicious server)

- The server learns no chunk plaintext or item or chunk key from stored records.
- A verified chunk came from a holder of the key for the requested object, revision, index and final status. Changing the prefix, count, context or ciphertext invalidates verification.
- Full acceptance authenticates the ordered sequence and its length. Dropping the tail, extending the object, permuting positions, duplicating a chunk in a different slot or splicing another object or revision cannot produce a different accepted sequence. Replaying the identical authentic record at its original position gives the original bytes.

## Non-goals

- The server sees the chunk count, final A4 bucket, timing and requested offsets. Hiding size beyond the A4 buckets and deduplication are outside scope.
- The server can deny service, withhold an update or replay an entire authentic object. Detecting rollback needs a current trusted reference. A key holder can create valid records. Device authorship requires the item-signature layer agreed at G0 (spec/01 Q1.7).

## Open questions

- **Q6.1.** Which upper-layer authenticated item reference will carry the expected object ID and revision, and how will a new reader establish its latest value?
- **Q6.2.** How will the G0 item author signature cover the chunked object while supporting random access? Until specified and reviewed, this construction authenticates key possession only.
- **Q6.3.** D-024 specifies a v1 label. How will its adoption satisfy the overview’s post-G0 version rule? **Decided (controller under D-023, 2026-12-13):** stays v1 pre-G0; registry frozen at G0; any later change bumps the version.

## Model

[chunked_sealing.pv](../models/proverif/chunked_sealing.pv) gives an active storage attacker all descriptors and ciphertexts. It models one to three chunks, ideal HKDF (the two-step `chunk_root` / `chunk_key` derivation from `H(epoch)`) and AEAD, and repeated reads. Objects and two revisions share an epoch history key `H(epoch)` and reuse object IDs across revisions to exercise both splice boundaries. The reader uses a trusted target and accepts the count, prefix and records from the network. Correspondences bind individual reads and completed objects to the writer's exact header, prefix and content. Reachability checks exercise honest completion at each length as well as non-final and final range reads. Byte encoding, padding, limits, nonce collision probabilities, reference freshness and author signatures are outside the symbolic proof.
