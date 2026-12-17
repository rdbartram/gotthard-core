# 04 Search index segment format

Status: **draft v0.1, G0 approved 2026-12-12.** Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0). Shared rules are in [00-overview.md](00-overview.md).

## Purpose

Devices build the search index; the server stores it encrypted. The index is split into **segments** per space and time period, so a new device downloads segments instead of rebuilding the index, and a phone fetches older segments on demand. This construction fixes how segments are encrypted and how a device knows it has the complete, correct, ordered set.

## Components used

- History keys `H(e)` of [01](01-history-keys.md).
- Provider HKDF-Expand: segment keys.
- Provider AEAD: segment encryption.
- Signatures (Ed25519, the writing device's MLS signature key): the segment manifest.
- Provider hash: the manifest chain hashes the encoded previous signed manifest, and each segment entry hashes its ciphertext. These two hash inputs carry no additional label.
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
- **Segment size stays open until the D-013 measurement spike.** Single-shot item sealing and its A4 bucket padding live in [01-history-keys.md](01-history-keys.md#item-keys).

### Writer rule across `Deny` breaks (Draft for Ryan)

**Draft for Ryan (GOT-53).** A segment sealed at epoch `e` may index only item revisions that every reader holding `H(e)` is allowed to read. Distinguish a revision's **source epoch `i`** (from its authenticated header or trusted item reference, [01](01-history-keys.md#item-keys)) from the **segment's epoch `e`** (`SegmentEntry.epoch`, which identifies the history key `H(e)` used to derive `K_seg`). Each revision keeps its own source epoch `i`, including when the same item has revisions on both sides of a break.

- **Eligibility.** A revision at source epoch `i` may go into a segment sealed at epoch `e` in the same space only if `i ≤ e` and no `Deny` break occurs at any epoch `j` with `i < j ≤ e` ([01](01-history-keys.md#the-history-rule-allow-or-deny)), even after a later switch back to `Allow` ([01](01-history-keys.md#open-questions) Q1.4). If the writer cannot establish this from authenticated history, leave existing segments unchanged and omit the uncertain revision from new shared segments.
- **After a break and during compaction (Q4.5, Q4.7).** Keep pre-break segments unchanged and append new segments at the current epoch `e` for the same period. Signing a compaction manifest at the current epoch does not re-encrypt pre-break ciphertext: carry old segments forward unchanged with their existing `epoch`, `seq` and `ct_hash` (subject to the manifest acceptance and confirmation rules), and never move a revision into a segment sealed across a `Deny` break. If a pre-break revision first reaches the indexer after the break, publish no shared segment for it (index it locally only). Never backdate a new segment to an earlier epoch, which would also expose it to removed holders of the old key.
- **Honest residual.** A dishonest member can still leak plaintext out of band, place restricted text directly into a readable post-break segment, or mislabel it. Manifest signatures and AEAD checks authenticate the submitted bytes without proving that the writer followed this rule; detection is not guaranteed.
- **No format change.** This rule adds no new primitives, labels or wire fields (D-014).
- If a future per-client space scope (GOT-55 Route B) is adopted, "every reader" above extends to scoped clients holding `H(e)` (clients excluded from the space do not constrain what its members may index).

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
  - the signer is a member device of the space **at `signed_at_epoch`**, and **is still a member at the reader's current MLS epoch** `cur` (both checked against the space's MLS leaf credentials). This is the same rule as for compaction (Q4.7), applied to every manifest;
  - `signed_at_epoch` is **≥ the `signed_at_epoch` of the last manifest this device accepted**, and every entry's `epoch ≤ signed_at_epoch`;
  - the signature verifies;
  - `manifest_version` and `prev_hash` extend the last manifest this device accepted;
  - **`entries` of `m+1` extend `entries` of `m` (append-only):** every entry of `m` appears unchanged and in the same order. The only exception is an explicit, signed compaction, whose format is Q4.7;
  - the encoding has no trailing bytes.
- **Carrying entries forward.** A device signs a successor manifest only on top of a manifest it has itself accepted under these rules. When it signs, it re-checks that rule's signer condition at **its own** current MLS epoch. Its signature then vouches for every carried entry.
- Together these rules mean that once a reader has processed the commit that removed a device at epoch `r` (so `cur ≥ r`), it accepts no manifest signed by that device, and no honest successor carries such a manifest's entries forward. The removed device still holds its signature key and `H(e)` for `e < r`. Without the rules, it could (with the server's help) sign a manifest at `r-1` and drop, reorder, replace or add segments.
- A reader accepts a segment only if its `ct` hashes to the entry's `ct_hash`, its `SegmentAAD` matches the entry, and it opens under `K_seg`.
- So a **dropped, reordered or substituted segment is detectable** (research class B): it is missing from, out of order in, or does not match the signed manifest.

## Security goals (malicious server)

1. **Segment secrecy.** The server learns nothing of a segment's plaintext. Devices removed from the space learn nothing of segments written after their removal ([01](01-history-keys.md) goal 2).
In the goals, `cur` is the reader's current MLS epoch of the space, and `r` is the epoch at which a member was removed. For an entry `(s, seq)`, `cur_m` is the reader's MLS epoch **at the moment it accepted the manifest that first listed `(s, seq)` in its accepted chain**. A segment can be accepted later than that manifest, so `cur_m ≤ cur`.

2. **Segment authenticity.** A reader accepts segment `(s, seq)` only if the manifest that brought it into the reader's chain was signed by a device that was a member of space `s` at the reader's epoch `cur_m`. Equivalently, an honest member wrote it, or a member since removed signed it and the reader accepted that manifest before it processed the removal (`cur_m < r`). Processing the removal afterwards does not withdraw entries already accepted. Two limits remain:
   - **Withheld commit.** A server that withholds the removal commit from the reader keeps `cur_m < r`. That is the general MLS limit stated in Q4.7.
   - **Bootstrap.** A reader that starts from a manifest head instead of from version 0 (a new device taking the head from its account archive, Q4.4, or a first-time joiner) never accepts the earlier manifests itself. If an honest but stale signer, at its own epoch `< r`, built that head on a manifest signed by the removed member, the reader accepts those entries even with `cur ≥ r`. Its guarantee is only that of the honest device that vouched for the head (Q4.9).
3. **Completeness and order.** Relative to a manifest the reader has accepted, neither the server alone nor the server with removed members can drop, reorder, duplicate or substitute segments without detection. This guarantee has the same withheld-commit and bootstrap limits as goal 2.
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
- **Q4.3 Who may sign.** Any member device of the space, or only the device that wrote the segment? **Recommendation:** any member device at the epoch named that is still a member at the reader's current epoch (see the acceptance rules); the signer key is checked against the space's MLS leaf credentials (and so against the signer's roster).
- **Q4.4 Freshness of the manifest head.** A hash chain detects tampering inside what a device has seen, not a rollback to an older head for a device with no history. **Recommendation:** each manifest update is also announced in the space as an MLS application message carrying `(manifest_version, head hash)`, which members see in order; a new device of an existing member takes the head from its account archive ([02](02-device-group.md)). A device joining the space for the first time without either has no guarantee; this is stated as a limit.
- **Q4.5 Period format and periods spanning epochs.** **Recommendation:** `period` is a `uint32` month index; a period that spans epochs has segments under several epochs, and each entry names its epoch. A member that cannot obtain `H(e)` for an entry (a `Deny` joiner) skips it and indexes what it can read.
- **Q4.6 Plaintext format.** The index entry format inside a segment belongs to the core (D-016) but not to this construction's security. **Recommendation:** specify it separately after the D-013 spike; it must not carry keys.
- **Q4.7 Compaction.** Manifests are append-only, so they grow without bound. **Recommendation:** a compaction manifest that lists the hash of the manifest it replaces and is signed at an epoch at least as new as that manifest's. A reader accepts a compaction only if its `signed_at_epoch` is the space's **current** epoch as the reader knows it from MLS, never at a stale floor. So once the reader has processed the commit that removed a member, that member can no longer drop entries, whatever the reader's manifest floor is. A server that withholds the removal commit keeps the reader's MLS view stale; that is the general MLS limit, not specific to this construction. The exact format is decided after the D-013 spike.
- **Q4.8 Liveness cost of the membership check.** A manifest signed at epoch `e` by a device that is no longer a member at `e+1` is rejected by readers already at `e+1`, so a current member must re-sign the successor. This costs extra writes after removals; it is not a security issue. **Recommendation:** after any commit that removes a member, the committer re-signs the space's manifest head at the new epoch.
- **Q4.9 Bootstrapping reader.** A reader that starts from a head (Q4.4) skips the per-version checks of the acceptance rules for every manifest before the head. **Walking the chain back to version 0 does not close this:** a manifest backdated by a removed member to `r-1` looks the same as one it honestly signed before removal, so only the epoch at which an honest device first accepted it tells them apart. **Recommendation:** a bootstrapping reader accepts a head only if an honest member vouches for it at an epoch `≥` every removal the reader knows of: either its own account archive ([02](02-device-group.md)), or a head announcement (Q4.4) sent at the reader's current epoch by a device that is a member at that epoch. Each honest device records `cur_m` per entry and **does not vouch for a head containing an entry from a manifest signed by a device removed at `r` that it first accepted at `cur_m < r`**; after the removal such a head is vouched for only after the committer re-signs (Q4.8) on top of a chain in which those entries are either dropped by a compaction at the current epoch (Q4.7) or confirmed by a current member. Until G0 decides, the bootstrap case is a stated limit of goal 2.

## Model

ProVerif model: `models/proverif/index_segment.pv` (Task 3).

Abstraction: `H(e)` is given only to members (as in `history_keys.pv`). HKDF, AEAD and signatures are ideal. The attacker owns the network and the server, and **can be a removed member**: it holds that member's signature key and `H(e)` for every epoch before the removal.

Queries it must prove:

- Secrecy of segment plaintext: `query attacker(segment_plaintext)` is false.
- Removal is modelled as an honest process that emits `event(Removed(s, r))` when it releases the removed member's signature key and `H(e)` for `e < r` to the attacker. Epochs are naturals.
- The modelled reader **starts from version 0** and accepts every manifest version itself under the acceptance rules. The bootstrap case (a reader starting from a head, goal 2 and Q4.9) is not modelled in S0.
- The reader emits `event(ManifestAccepted(s, v, cur_m))` when it accepts manifest version `v` at its MLS epoch `cur_m`. For each entry it stores `cur_m` of the manifest that first listed it, and passes that value when it accepts the segment.
- Main correspondence, where `cur_m` is the reader's MLS epoch when it accepted the manifest that first listed `(s, seq)` (not its epoch when it accepts the segment):
  `event(SegmentAccepted(s, seq, cur_m)) ==> event(SegmentWritten(s, seq)) || (event(Removed(s, r)) && cur_m < r)`.
  The reader is honest and knows `cur_m`, so the query is writable as is. With the membership rule above, the second disjunct only covers manifests the reader accepted before it processed the removal, which is the withheld-commit limit of goal 2. The order "accept manifest at `cur_m < r`, process removal, accept segment at `cur ≥ r`" satisfies the query through that disjunct.
- Compaction: `event(CompactionAccepted(s, m, cur)) ==> event(CompactionSigned(s, m)) || (event(Removed(s, r)) && cur < r)`, with the same meaning.
- Sanity (must report `is false`): a segment written by an honest member is accepted, so `event(SegmentAccepted(s, seq, cur_m))` is reachable.

Not modelled in S0: manifest freshness (Q4.4), the bootstrapping reader (Q4.9), concurrent writers (Q4.1), and metadata leakage.
