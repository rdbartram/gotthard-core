# gotthard-core specification

The public specification of gotthard-core's custom constructions. gotthard-core designs no protocols; it wires MLS (OpenMLS) and its crypto provider together. Only five custom constructions exist, each with a spec here and a ProVerif model in `models/proverif/`.

Changes to `spec/` need the maintainer's review (`CODEOWNERS`). After G0, any change to [00-overview.md](00-overview.md) is a new protocol version.

## Status

| Document | Construction | Model | Status |
|---|---|---|---|
| [00-overview.md](00-overview.md) | Threat model, suite, encoding, label registry | n/a | Draft v0.1, awaiting G0 |
| [01-history-keys.md](01-history-keys.md) | 1. History keys for new members | `history_keys.pv` (Task 3) | Draft v0.1, awaiting G0 |
| [02-device-group.md](02-device-group.md) | 2. Per-person device group and recovery code | `device_group.pv` (Task 3) | Draft v0.1, awaiting G0 |
| [03-admin-assisted-recovery.md](03-admin-assisted-recovery.md) | 3. Admin-assisted recovery | `admin_recovery.pv` (Task 3) | Draft v0.1, awaiting G0 |
| [04-index-segment.md](04-index-segment.md) | 4. Search index segment format | `index_segment.pv` (Task 3) | Draft v0.1, awaiting G0 |
| [05-share-links.md](05-share-links.md) | 5. Share links | `share_link.pv` (Task 3) | Draft v0.1, awaiting G0 |

Every stub has the same sections: Purpose, Components used, Construction, Security goals (malicious server), Non-goals, Open questions, Model. `scripts/check-spec.sh` checks them and the label registry.

## Review log

| Date | Documents | Change | Review |
|---|---|---|---|
| 2026-12-12 | all | Draft v0.1 stubs and label registry written (AI-drafted) | Pending G0 |
