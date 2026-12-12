# 04 Search index segment format

Status: **draft v0.1, awaiting G0 review.** Shared rules are in [00-overview.md](00-overview.md).

## Purpose

Devices build the search index; the server stores it encrypted. The index is split into **segments** per space and time period, so a new device downloads segments instead of rebuilding the index, and a phone fetches older segments on demand. This construction fixes how segments are encrypted and how a device knows it has the complete, correct, ordered set.

## Components used

- History keys `H(e)` of [01](01-history-keys.md).
- Provider HKDF-Expand: segment keys.
- Provider AEAD: segment encryption.
- Signatures (Ed25519, the writing device's MLS signature key): the segment manifest.
- Provider hash: the manifest hash chain and segment hashes.
- Provider RNG: nonces.

## Construction

### Segment encryption

A segment holds the index entries of one space for one period. It is encrypted by the writing device in the space's current epoch `e`:

```
K_seg = HKDF-Expand(H(e), "gotthard/v1/index-segment" ‖ space_id ‖ period ‖ seq, Nk)
ct    = AEAD(K_seg, segment_plaintext)
```

with associated data

```
struct {
    uint16 version = PROTOCOL_VERSION;
    opaque space_id[32];
    uint64 epoch;      /* e */
    uint32 period;     /* format: Q4.5 */
    uint64 seq;
} SegmentAAD;
```

- `seq` numbers the segments of a space, in manifest order.
- The plaintext format of the index entries is not part of this stub (Q4.6).
- **Segment size stays open until the D-013 measurement spike.**

### Segment manifest

Each space has one signed, hash-chained **manifest** listing every segment:

```
struct {
    uint32 period;
    uint64 seq;
    uint64 epoch;
    opaque ct_hash[32];     /* Hash(ct) */
    uint64 ct_length;
} SegmentEntry;

struct {
    uint16 version = PROTOCOL_VERSION;
    opaque space_id[32];
    uint64 manifest_version;
    opaque prev_hash[32];   /* hash of the previous SignedManifest; zero at 0 */
    SegmentEntry entries<V>;
} ManifestTBS;

struct {
    ManifestTBS tbs;
    opaque signer_key<V>;
    opaque signature<V>;
} SignedManifest;
```

- A device that writes a segment publishes the next manifest version, signed with its MLS signature key in the space. The signature label is Q4.2.
- A reader accepts a manifest only if the signer is a member device of the space at the newest epoch the manifest names, the signature verifies, `manifest_version` and `prev_hash` extend the last manifest this device accepted, and the encoding has no trailing bytes.
- A reader accepts a segment only if its `ct` hashes to the entry's `ct_hash`, its `SegmentAAD` matches the entry, and it opens under `K_seg`.
- So a **dropped, reordered or substituted segment is detectable** (research class B): it is missing from, out of order in, or does not match the signed manifest.

## Security goals (malicious server)

1. **Segment secrecy.** The server learns nothing of a segment's plaintext. Devices removed from the space learn nothing of segments written after their removal ([01](01-history-keys.md) goal 2).
2. **Segment authenticity.** A device accepts segment `(s, seq)` only if a member device of space `s` wrote it.
3. **Completeness and order.** Relative to a manifest the device has accepted, the server cannot drop, reorder, duplicate or substitute segments without detection.
4. **No rollback below what a device has seen.** A device never accepts a manifest older than the last one it accepted.

## Non-goals

- **Hiding metadata.** The server sees the number, sizes and timing of segments per space and period, which reveals activity.
- **Freshness for a device with no history.** A newly joined device cannot tell the latest manifest from an older one the server serves (Q4.4).
- **Server-side search.** The attested enclave search server (D-013 layer 4) is a later stage and not part of this construction.
- **Search leakage of searchable encryption.** Rejected by D-013; the index is only ever searched on the device.
- **A malicious member.** A member can write a misleading index for the space; it signs what it writes.

## Open questions

- **Q4.1 Nonces and concurrent writers.** Two devices may write segments with the same `(period, seq)` at once, giving the same `K_seg` for different plaintexts. **Recommendation:** a random 12-byte nonce for every encryption (overview O3), and `seq` assigned by appending to the manifest; a conflicting manifest version is rejected and the writer retries with the next `seq`.
- **Q4.2 Manifest signature label.** The label table has no label for manifest signatures, and reusing `roster` or `index-segment` would mix purposes. **Recommendation:** add `gotthard/v1/index-manifest` at G0. It is a change to the overview, so before G0 it is a draft edit; after G0 it would be a new version.
- **Q4.3 Who may sign.** Any member device of the space, or only the device that wrote the segment? **Recommendation:** any member device at the epoch named; the signer key is checked against the space's MLS leaf credentials (and so against the signer's roster).
- **Q4.4 Freshness of the manifest head.** A hash chain detects tampering inside what a device has seen, not a rollback to an older head for a device with no history. **Recommendation:** each manifest update is also announced in the space as an MLS application message carrying `(manifest_version, head hash)`, which members see in order; a new device of an existing member takes the head from its account archive ([02](02-device-group.md)). A device joining the space for the first time without either has no guarantee; this is stated as a limit.
- **Q4.5 Period format and periods spanning epochs.** **Recommendation:** `period` is a `uint32` month index; a period that spans epochs has segments under several epochs, and each entry names its epoch. A member that cannot obtain `H(e)` for an entry (a `Deny` joiner) skips it and indexes what it can read.
- **Q4.6 Plaintext format.** The index entry format inside a segment belongs to the core (D-016) but not to this construction's security. **Recommendation:** specify it separately after the D-013 spike; it must not carry keys.

## Model

ProVerif model: `models/proverif/index_segment.pv` (Task 3).

Abstraction: `H(e)` is given only to members (as in `history_keys.pv`). HKDF, AEAD and signatures are ideal. The attacker owns the network and the server.

Queries it must prove:

- Secrecy of segment plaintext: `query attacker(segment_plaintext)` is false.
- `event(SegmentAccepted(s,seq)) ==> event(SegmentWritten(s,seq))`.
- Sanity (must report `is false`): a segment is accepted.

Not modelled in S0: manifest freshness (Q4.4), concurrent writers (Q4.1), and metadata leakage.
