# 05 Share links

Status: **draft v0.1, G0 approved 2026-12-12.** Later changes are not all listed; see the git history, the "Draft for Ryan" markers and the [approvals after G0](README.md#approvals-after-g0). Shared rules are in [00-overview.md](00-overview.md).

## Purpose

A member shares one item (a file version, a document, a message) with someone outside Gotthard by sending a link. The link carries a secret in its URL fragment, which browsers do not send to the server. Only someone with the full link can decrypt the item. The server can enforce expiry, revocation and an optional short access code, but those are controls on fetching the ciphertext, not on confidentiality.

## Components used

- Item keys `K_item` of [01](01-history-keys.md).
- Provider HKDF-Expand: the link's wrap key.
- Provider AEAD: wrapping the item key.
- Provider RNG: the link secret, the share identifier, nonces.

## Construction

0. **Capability gate (draft for Ryan, space permissions).** Before creating a share link or external item grant, the sharer's client MUST check that the sharer's subject (`AgentDevice` if assigned, else `Account`) holds the `share.outside` capability in the space's current `0xF0A2 SpacePolicy` ([01](01-history-keys.md#space-permissions-roles-and-group-change-authority-0xf0a2-draft-for-ryan)), in addition to space label checks. By default `owner`, `admin` and `member` hold `share.outside`, while `guest` does not. (Honest limit: enforced by honest clients; a malicious guest who holds `K_item` through MLS membership can still export decrypted content out-of-band.)
1. The sharer's device draws `link_secret` (at least 128 bits; length Q5.1) and `share_id` (32 random bytes) from the RNG.
2. It derives the wrap key and wraps the item key:
   ```
   K_link  = HKDF-Expand(link_secret, "gotthard/v1/share-link" ‖ share_id, Nk)
   wrapped = AEAD(K_link, ShareRecord)
   ```
   - `ShareRecord` is `struct { opaque item_key[16]; opaque item_ref<V>; opaque metadata<V>; }`, where `item_ref` names the space, epoch, 16-byte item ID and uint32 item version from [01](01-history-keys.md#item-keys) and `metadata` holds the name, type and size the recipient sees (class B: inside the AEAD, never as plain server fields).
   - The associated data is `struct { uint16 version = PROTOCOL_VERSION; opaque share_id[32]; }`.
3. It uploads `share_id`, `wrapped` and the server-side settings (expiry, optional access code) to the server.
4. The link is `https://<host>/s/<share_id>#<link_secret>` (exact format Q5.5). Only the part before `#` reaches the server.
5. **Opening.** The recipient's client:
   1. fetches `wrapped` and the item ciphertext by `share_id`;
   2. opens `wrapped` under `K_link`;
   3. checks that the item ciphertext's associated data (`space`, `epoch`, `item`, `item_version`, [01](01-history-keys.md#item-keys)) matches `item_ref`;
   4. opens the item under `K_item`.

   Anything that fails to open or does not match is rejected.

### Expiry, revocation and access code: server-metadata tier

These are enforced by the server, so they hold only while the server is honest:

- **Expiry and revocation.** The server stops serving `wrapped` and the ciphertext. A malicious server can ignore both. Revocation cannot reach anyone who already fetched the ciphertext and has the link. Revocation applies going forward: later item versions have new item keys that the link does not wrap.
- **Access code (decided, D-023 §3).** No typed password is ever key material. A sharer may add an optional short **access code**. The server enforces it as a rate-limited, locking gate on fetching the ciphertext. Confidentiality rests only on the ≥ 128-bit fragment secret. There is no Argon2id. The interface says: "The code keeps out people who find the link. The link itself is the key."

## Security goals (malicious server)

1. **Item-key secrecy against the server.** The server never learns `link_secret`, `K_link`, `K_item` or the content. The fragment is never sent.
2. **Nothing beyond the item.** A link holder learns that one item key, and nothing about `H(e)` or any other item (HKDF-Expand is one-way).
3. **Authenticity of the shared item, against the server alone.** A recipient accepts only an item and metadata that a holder of `link_secret` wrapped; the server alone cannot substitute another item, another version or other metadata. This goal does not hold against a holder of `K_item`: a past member of that epoch, or another recipient of the link, working with the server ([01](01-history-keys.md) Q1.7, Q5.2).
4. **No cross-use.** A wrap for one `share_id` does not open under another.

## Non-goals

- **Plain browsers.** Outsiders usually open links in a browser. In the reduced-verification web client, the server can serve code that reads the fragment. Goal 1 holds for verified clients only; this is the largest limit of share links on day one.
- **The link is a bearer secret.** Anyone who gets the full link (forwarded mail, browser history, a screenshot) can read the item. The access code limits fetching, nothing more.
- **Expiry and revocation against the server**, as above.
- **Recipient-bound shares and outsider MLS groups** (§5.5's alternatives). Recipient-bound shares use the same access-code pattern and are a later flow.
- **Hiding metadata.** The server sees that a share exists, its size and when it is fetched.

## Open questions

- **Q5.1 Secret length.** HKDF-Expand expects a PRK of at least the hash length (RFC 5869), and the brief requires at least 128 bits. **Recommendation:** 32 bytes (256 bits), base64url in the fragment (43 characters).
- **Q5.2 Item integrity toward members.** Sharing `K_item` gives the outsider the same key members use for that item. An outsider who colludes with the server could then forge a new ciphertext of that item that members accept. This is a special case of [01](01-history-keys.md) Q1.7: every past member of the epoch already has this power. **Recommendation:** the author signatures of Q1.7. A share link alone could also wrap a fresh per-share copy under a new key, but that does not solve the general case. G0 decides; until then the limit is stated.
- **Q5.3 Links that follow new versions.** **Recommendation:** a link pins one version. A "live" link is re-wrapped by the sharer's devices for each new version under the same `share_id`, which needs the sharer online.
- **Q5.4 Nonce.** `K_link` wraps one record. **Recommendation:** a random nonce anyway (overview O3).
- **Q5.5 Link format and host.** **Recommendation:** fixed at the S2 sharing epic; the fragment must never appear in logs, referrers or analytics, and the client strips it before any request.

## Model

ProVerif model: `models/proverif/share_link.pv` (Task 3).

Abstraction: the fragment travels on a private channel from sharer to recipient; the server sees everything else. HKDF and AEAD are ideal. The attacker owns the network and the server.

Queries it must prove:

- Secrecy of the item key against the server: `query attacker(item_key)` is false; the fragment is never sent to the server.
- Authenticity of the shared item: `event(ItemAccepted(share, item)) ==> event(ItemShared(share, item))`.
- Sanity (must report `is false`): a recipient accepts the item.

Not modelled in S0: the access code and expiry (server tier), plain-browser code (outside the model), and Q5.2.
