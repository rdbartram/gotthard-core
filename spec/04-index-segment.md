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
    uint64 signed_at_epoch; /* the space epoch the signer is a member of when signing */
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
- A reader accepts manifest version `m+1` only if all of these hold:
  - the signer is a member device of the space **at `signed_at_epoch`** (checked against the space's MLS leaf credentials at that epoch);
  - `signed_at_epoch` is **≥ the `signed_at_epoch` of the last manifest this device accepted**, and every entry's `epoch ≤ signed_at_epoch`;
  - the signature verifies;
  - `manifest_version` and `prev_hash` extend the last manifest this device accepted;
  - **`entries` of `m+1` extend `entries` of `m` (append-only):** every entry of `m` appears unchanged and in the same order. The only exception is an explicit, signed compaction, whose format is Q4.7;
  - the encoding has no trailing bytes.
- Together these rules mean that a device removed from the space at epoch `r` cannot produce a manifest that a device which has already accepted a manifest signed at an epoch `≥ r` would take. The removed device still holds `H(e)` for `e < r`. Without the `signed_at_epoch` floor and the append-only rule, it could (with the server's help) sign a successor manifest naming only old epochs, and so drop, reorder or replace segments.
- A reader accepts a segment only if its `ct` hashes to the entry's `ct_hash`, its `SegmentAAD` matches the entry, and it opens under `K_seg`.
- So a **dropped, reordered or substituted segment is detectable** (research class B): it is missing from, out of order in, or does not match the signed manifest.

## Security goals (malicious server)

1. **Segment secrecy.** The server learns nothing of a segment's plaintext. Devices removed from the space learn nothing of segments written after their removal ([01](01-history-keys.md) goal 2).
Below, a reader's **floor** is the `signed_at_epoch` of the last manifest it accepted, and `r` is the epoch at which a member was removed.

2. **Segment authenticity, above the floor.** A reader whose floor is at least `r` for every removed member accepts segment `(s, seq)` only if a device that is a member of space `s` at the manifest's `signed_at_epoch` wrote it. While a reader's floor is still below some member's removal epoch `r`, that removed member (with the server) can sign a manifest at `signed_at_epoch = r-1` that the reader accepts. This window is a stated limit: it closes as soon as the reader accepts any manifest signed at an epoch `≥ r`, or learns `r` through the space's MLS state.
3. **Completeness and order, above the floor.** Relative to a manifest the reader has accepted, the server cannot drop, reorder, duplicate or substitute segments without detection. With removed members, the same holds once the reader's floor is at least their removal epoch. Below that floor, a removed member can sign an append-only successor. It cannot sign a compaction once the reader has processed its removal (Q4.7).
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
- **Q4.7 Compaction.** Manifests are append-only, so they grow without bound. **Recommendation:** a compaction manifest that lists the hash of the manifest it replaces and is signed at an epoch at least as new as that manifest's. A reader accepts a compaction only if its `signed_at_epoch` is the space's **current** epoch as the reader knows it from MLS, never at a stale floor. So once the reader has processed the commit that removed a member, that member can no longer drop entries, whatever the reader's manifest floor is. A server that withholds the removal commit keeps the reader's MLS view stale; that is the general MLS limit, not specific to this construction. The exact format is decided after the D-013 spike.
- **Q4.6 Plaintext format.** The index entry format inside a segment belongs to the core (D-016) but not to this construction's security. **Recommendation:** specify it separately after the D-013 spike; it must not carry keys.

## Model

ProVerif model: `models/proverif/index_segment.pv` (Task 3).

Abstraction: `H(e)` is given only to members (as in `history_keys.pv`). HKDF, AEAD and signatures are ideal. The attacker owns the network and the server, and **can be a removed member**: it holds that member's signature key and `H(e)` for every epoch before the removal.

Queries it must prove:

- Secrecy of segment plaintext: `query attacker(segment_plaintext)` is false.
- Authenticity with the removed member in the attacker, in two forms:
  - **General form:** `event(SegmentAccepted(s,seq,f)) ==> event(SegmentWritten(s,seq)) || event(SignedByRemoved(s,seq,f))`. Here `f` is the reader's floor at acceptance, and `SignedByRemoved` is emitted when the removed member's key signs a manifest at an epoch before its removal.
  - **Above the floor:** in the process where the reader's floor has reached the removal epoch, `event(SegmentAccepted(s,seq,f)) ==> event(SegmentWritten(s,seq))` holds with no disjunct.
- Compaction: `event(CompactionAccepted(s,m)) ==> event(CompactionSigned(s,m))` by a member at the reader's current MLS epoch. This must hold even while the reader's manifest floor is below the removal epoch, provided the reader has processed the removal commit.
- Sanity (must report `is false`): a segment is accepted.

Not modelled in S0: manifest freshness (Q4.4), concurrent writers (Q4.1), and metadata leakage.
