//! Space permissions: capability-based roles (`0xF0A2 SpacePolicy`), defaults,
//! TLS codec, validation, and policy-diff engine (`spec/01`, `plan-permissions.md` T1).

use crate::{
    account::check_ed25519_key,
    authorship::{
        hash_32, object_hash, sign_object, verify_object, AuthorDirectory, AuthorRef, AuthorSig,
        SignedKind, SpaceAuthorDirectory,
    },
    check_version,
    limits::{
        self, MAX_CONTENT_KIND_BYTES, MAX_CONTENT_RULES_PER_ROLE, MAX_GROUP_LEAVES, MAX_ROLES,
        MAX_ROLE_NAME_BYTES, MAX_SPACE_ACCOUNTS, MAX_WIRE_MESSAGE_BYTES,
    },
    wire::{bounded_length, over_limit},
    AccountId, CoreError, DeviceId, PermissionReason, SecurityEventSink, SpaceId, TimeSample,
    PROTOCOL_VERSION,
};
use openmls_traits::{
    crypto::OpenMlsCrypto, random::OpenMlsRand, signatures::Signer, OpenMlsProvider,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign},
};
use tls_codec::{
    Deserialize, Error as TlsError, Serialize, Size, TlsDeserialize, TlsSerialize, TlsSize,
    VLByteSlice,
};

/// Private-use MLS GroupContext extension type for [`SpacePolicy`] (`spec/01`).
pub const SPACE_POLICY_EXT: u16 = 0xF0A2;

/// Wire version of [`SpacePolicy`] defined in `spec/01` (`policy_version = 1`).
pub const SPACE_POLICY_VERSION: u16 = 1;

/// Built-in immutable owner role ID (`spec/01`).
pub const ROLE_OWNER: u16 = 1;
/// Built-in admin role ID (`spec/01`).
pub const ROLE_ADMIN: u16 = 2;
/// Built-in member role ID (`spec/01`).
pub const ROLE_MEMBER: u16 = 3;
/// Built-in guest role ID (`spec/01`).
pub const ROLE_GUEST: u16 = 4;

/// Recognised 1-byte content kind selectors matching [`crate::item::ContentType`] (`spec/01`, I5).
///
/// Built-in item types encode as `[uint8(ContentType)]` (`[1]`..=`[6]`). Empty `kind` in
/// [`ContentRule`] means `"*"` (wildcard). Any other non-empty selector (up to
/// [`MAX_CONTENT_KIND_BYTES`]) is preserved byte-for-byte on round-trip and compared in
/// ceiling checks, but fails closed (`false`) in [`SpacePolicy::allows_content`].
pub const KNOWN_CONTENT_KINDS: &[&[u8]] = &[
    &[crate::item::ContentType::Mail as u8],
    &[crate::item::ContentType::File as u8],
    &[crate::item::ContentType::DocUpdate as u8],
    &[crate::item::ContentType::Chat as u8],
    &[crate::item::ContentType::Calendar as u8],
    &[crate::item::ContentType::Contact as u8],
];

/// Encode a built-in [`crate::item::ContentType`] as its canonical 1-byte
/// [`ContentRule::kind`] selector (`spec/01`, I5).
pub const fn content_kind(content_type: crate::item::ContentType) -> [u8; 1] {
    [content_type as u8]
}

/// Returns `true` iff `kind` is one of the recognised 1-byte [`KNOWN_CONTENT_KINDS`].
pub fn is_known_content_kind(kind: &[u8]) -> bool {
    matches!(kind, [1..=6])
}

fn deny(reason: PermissionReason) -> CoreError {
    CoreError::PermissionDenied(reason)
}

/// Group-change capability bitmask (`uint64`, `spec/01`).
///
/// Bits `0..=8` are defined in this version. Higher unknown bits are preserved
/// byte-for-byte across TLS round-trips, treated as **not granted** by [`Self::has`],
/// and included in [`Self::is_subset_of`] so unknown capabilities cannot be escalated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupCaps(u64);

impl GroupCaps {
    pub const EMPTY: Self = Self(0);
    pub const MEMBER_ADD: Self = Self(1 << 0);
    pub const MEMBER_REMOVE: Self = Self(1 << 1);
    pub const ROLE_ASSIGN: Self = Self(1 << 2);
    pub const ROLE_DEFINE: Self = Self(1 << 3);
    pub const RULE_HISTORY: Self = Self(1 << 4);
    pub const SPACE_SETTINGS: Self = Self(1 << 5);
    pub const SPACE_MIGRATE: Self = Self(1 << 6);
    pub const SPACE_CLOSE: Self = Self(1 << 7);
    pub const SHARE_OUTSIDE: Self = Self(1 << 8);
    pub const ALL_KNOWN: Self = Self(0x01FF);

    /// Construct from raw wire bits (preserving unknown bits).
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Raw `u64` wire representation (including unknown bits).
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Mask of all capability bits recognised by this version (`0..=8`).
    pub const fn known_mask() -> u64 {
        Self::ALL_KNOWN.0
    }

    /// Returns `true` iff `cap` is non-empty, consists solely of recognised bits,
    /// and all of those bits are set in `self`. Unrecognised bits always return `false`.
    pub const fn has(self, cap: Self) -> bool {
        cap.0 != 0 && (cap.0 & !Self::known_mask()) == 0 && (self.0 & cap.0) == cap.0
    }

    /// Subset check over the **full raw `u64`** (including unknown bits) so unknown
    /// capabilities cannot be silently escalated.
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & other.0) == self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for GroupCaps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for GroupCaps {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for GroupCaps {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for GroupCaps {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Size for GroupCaps {
    fn tls_serialized_len(&self) -> usize {
        self.0.tls_serialized_len()
    }
}

impl Serialize for GroupCaps {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        self.0.tls_serialize(writer)
    }
}

impl Deserialize for GroupCaps {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        Ok(Self(u64::tls_deserialize(bytes)?))
    }
}

/// Content-layer operation checked against a role's [`ContentRule`]s (`spec/01`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentOp {
    Create = 1,
    Update = 2,
    Delete = 3,
    Annotate = 4,
}

impl Size for ContentOp {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}

impl Serialize for ContentOp {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        (*self as u8).tls_serialize(writer)
    }
}

impl Deserialize for ContentOp {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        match u8::tls_deserialize(bytes)? {
            1 => Ok(Self::Create),
            2 => Ok(Self::Update),
            3 => Ok(Self::Delete),
            4 => Ok(Self::Annotate),
            _ => Err(TlsError::InvalidInput),
        }
    }
}

/// Content operation bitmask (`uint8`, `spec/01`).
///
/// Bits `0..=5` are defined in this version. Higher unknown bits (`6..=7`) are preserved
/// byte-for-byte across TLS round-trips, treated as **not granted** by [`Self::has`],
/// and included in [`Self::is_subset_of`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentOps(u8);

impl ContentOps {
    pub const EMPTY: Self = Self(0);
    pub const CREATE: Self = Self(1 << 0);
    pub const UPDATE_OWN: Self = Self(1 << 1);
    pub const UPDATE_ANY: Self = Self(1 << 2);
    pub const DELETE_OWN: Self = Self(1 << 3);
    pub const DELETE_ANY: Self = Self(1 << 4);
    pub const ANNOTATE: Self = Self(1 << 5);
    pub const ALL_KNOWN: Self = Self(0x3F);

    /// Construct from raw wire bits (preserving unknown bits).
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Raw `u8` wire representation (including unknown bits).
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Mask of all content-op bits recognised by this version (`0..=5`).
    pub const fn known_mask() -> u8 {
        Self::ALL_KNOWN.0
    }

    /// Returns `true` iff `op` is non-empty, consists solely of recognised bits,
    /// and all of those bits are set in `self`. Unrecognised bits always return `false`.
    pub const fn has(self, op: Self) -> bool {
        op.0 != 0 && (op.0 & !Self::known_mask()) == 0 && (self.0 & op.0) == op.0
    }

    /// Subset check over the **full raw `u8`** (including unknown bits).
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & other.0) == self.0
    }

    /// Check whether this bitmask permits `op` (with `is_owner` indicating whether
    /// the acting account created revision 1 of the item).
    pub const fn allows(self, op: ContentOp, is_owner: bool) -> bool {
        match op {
            ContentOp::Create => self.has(Self::CREATE),
            ContentOp::Update => {
                self.has(Self::UPDATE_ANY) || (is_owner && self.has(Self::UPDATE_OWN))
            }
            ContentOp::Delete => {
                self.has(Self::DELETE_ANY) || (is_owner && self.has(Self::DELETE_OWN))
            }
            ContentOp::Annotate => self.has(Self::ANNOTATE),
        }
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for ContentOps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ContentOps {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ContentOps {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for ContentOps {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Size for ContentOps {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}

impl Serialize for ContentOps {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        self.0.tls_serialize(writer)
    }
}

impl Deserialize for ContentOps {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        Ok(Self(u8::tls_deserialize(bytes)?))
    }
}

/// Content-layer permission rule scoped to a `kind` selector (`kind.is_empty()` = `"*"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentRule {
    pub kind: Vec<u8>,
    pub ops: ContentOps,
}

impl Size for ContentRule {
    fn tls_serialized_len(&self) -> usize {
        VLByteSlice(&self.kind).tls_serialized_len() + self.ops.tls_serialized_len()
    }
}

impl Serialize for ContentRule {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = VLByteSlice(&self.kind).tls_serialize(writer)?;
        written += self.ops.tls_serialize(writer)?;
        Ok(written)
    }
}

impl Deserialize for ContentRule {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let kind = read_bounded_bytes(bytes, MAX_CONTENT_KIND_BYTES)?;
        let ops = ContentOps::tls_deserialize(bytes)?;
        Ok(Self { kind, ops })
    }
}

/// Role definition stored inside [`SpacePolicy::roles`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleDef {
    pub role_id: u16,
    pub name: Vec<u8>,
    pub group_caps: GroupCaps,
    pub content: Vec<ContentRule>,
}

impl RoleDef {
    /// Built-in immutable `owner(1)` role (`spec/01`).
    pub fn default_owner() -> Self {
        Self {
            role_id: ROLE_OWNER,
            name: b"owner".to_vec(),
            group_caps: GroupCaps::ALL_KNOWN,
            content: vec![ContentRule {
                kind: Vec::new(),
                ops: ContentOps::ALL_KNOWN,
            }],
        }
    }

    /// Built-in `admin(2)` role (`spec/01`): all group caps except `role.define` and `space.close`.
    pub fn default_admin() -> Self {
        Self {
            role_id: ROLE_ADMIN,
            name: b"admin".to_vec(),
            group_caps: GroupCaps::MEMBER_ADD
                | GroupCaps::MEMBER_REMOVE
                | GroupCaps::ROLE_ASSIGN
                | GroupCaps::RULE_HISTORY
                | GroupCaps::SPACE_SETTINGS
                | GroupCaps::SPACE_MIGRATE
                | GroupCaps::SHARE_OUTSIDE,
            content: vec![ContentRule {
                kind: Vec::new(),
                ops: ContentOps::ALL_KNOWN,
            }],
        }
    }

    /// Built-in `member(3)` role (`spec/01`): `share.outside` (plus `member.add` and
    /// `member.remove` dynamically when `members_manage` is `true`); `*`: create,
    /// update.own, delete.own, annotate.
    pub fn default_member() -> Self {
        Self {
            role_id: ROLE_MEMBER,
            name: b"member".to_vec(),
            group_caps: GroupCaps::SHARE_OUTSIDE,
            content: vec![ContentRule {
                kind: Vec::new(),
                ops: ContentOps::CREATE
                    | ContentOps::UPDATE_OWN
                    | ContentOps::DELETE_OWN
                    | ContentOps::ANNOTATE,
            }],
        }
    }

    /// Built-in `guest(4)` role (`spec/01`, P6): no group caps, no content ops (`annotate` off by default).
    pub fn default_guest() -> Self {
        Self {
            role_id: ROLE_GUEST,
            name: b"guest".to_vec(),
            group_caps: GroupCaps::EMPTY,
            content: vec![ContentRule {
                kind: Vec::new(),
                ops: ContentOps::EMPTY,
            }],
        }
    }

    /// The four default roles in canonical order: `owner`, `admin`, `member`, `guest`.
    pub fn defaults() -> Vec<Self> {
        vec![
            Self::default_owner(),
            Self::default_admin(),
            Self::default_member(),
            Self::default_guest(),
        ]
    }
}

impl Size for RoleDef {
    fn tls_serialized_len(&self) -> usize {
        self.role_id.tls_serialized_len()
            + VLByteSlice(&self.name).tls_serialized_len()
            + self.group_caps.tls_serialized_len()
            + self.content.tls_serialized_len()
    }
}

impl Serialize for RoleDef {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = self.role_id.tls_serialize(writer)?;
        written += VLByteSlice(&self.name).tls_serialize(writer)?;
        written += self.group_caps.tls_serialize(writer)?;
        written += self.content.tls_serialize(writer)?;
        Ok(written)
    }
}

impl Deserialize for RoleDef {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let role_id = u16::tls_deserialize(bytes)?;
        let name = read_bounded_bytes(bytes, MAX_ROLE_NAME_BYTES)?;
        let group_caps = GroupCaps::tls_deserialize(bytes)?;
        let content = read_vec_bounded::<ContentRule, _>(
            bytes,
            MAX_CONTENT_RULES_PER_ROLE,
            MAX_WIRE_MESSAGE_BYTES,
        )?;
        Ok(Self {
            role_id,
            name,
            group_caps,
            content,
        })
    }
}

/// Subject of a role [`Assignment`] (`spec/01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// Person account (`subject_kind = 1`, 32-byte `AccountId`).
    Account(AccountId),
    /// Standalone agent device (`subject_kind = 2`, 16-byte `DeviceId`); never inherits
    /// its person's account role and requires an explicit `expires_at`.
    AgentDevice(DeviceId),
}

impl Size for Subject {
    fn tls_serialized_len(&self) -> usize {
        match self {
            Self::Account(id) => 1 + VLByteSlice(&id.0).tls_serialized_len(),
            Self::AgentDevice(id) => 1 + VLByteSlice(&id.0).tls_serialized_len(),
        }
    }
}

impl Serialize for Subject {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        match self {
            Self::Account(id) => {
                let mut written = 1u8.tls_serialize(writer)?;
                written += VLByteSlice(&id.0).tls_serialize(writer)?;
                Ok(written)
            }
            Self::AgentDevice(id) => {
                let mut written = 2u8.tls_serialize(writer)?;
                written += VLByteSlice(&id.0).tls_serialize(writer)?;
                Ok(written)
            }
        }
    }
}

impl Deserialize for Subject {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let kind = u8::tls_deserialize(bytes)?;
        match kind {
            1 => {
                let raw = read_bounded_bytes(bytes, 32)?;
                let arr: [u8; 32] = raw.try_into().map_err(|_| TlsError::InvalidInput)?;
                Ok(Self::Account(AccountId(arr)))
            }
            2 => {
                let raw = read_bounded_bytes(bytes, 16)?;
                let arr: [u8; 16] = raw.try_into().map_err(|_| TlsError::InvalidInput)?;
                Ok(Self::AgentDevice(DeviceId(arr)))
            }
            _ => Err(TlsError::InvalidInput),
        }
    }
}

/// Explicit role assignment stored inside [`SpacePolicy::assignments`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub subject: Subject,
    pub role_id: u16,
    pub expires_at: Option<u64>,
    /// `SpacePolicy.policy_seq` at join (survives ReInit monotonically, `spec/01` I4).
    /// Required for every live member account when `auto_promote` is enabled.
    pub since_policy_seq: Option<u64>,
}

impl Size for Assignment {
    fn tls_serialized_len(&self) -> usize {
        self.subject.tls_serialized_len()
            + self.role_id.tls_serialized_len()
            + option_len(&self.expires_at)
            + option_len(&self.since_policy_seq)
    }
}

impl Serialize for Assignment {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = self.subject.tls_serialize(writer)?;
        written += self.role_id.tls_serialize(writer)?;
        written += write_option(&self.expires_at, writer)?;
        written += write_option(&self.since_policy_seq, writer)?;
        Ok(written)
    }
}

impl Deserialize for Assignment {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let subject = Subject::tls_deserialize(bytes)?;
        let role_id = u16::tls_deserialize(bytes)?;
        let expires_at = read_option(bytes)?;
        let since_policy_seq = read_option(bytes)?;
        Ok(Self {
            subject,
            role_id,
            expires_at,
            since_policy_seq,
        })
    }
}

/// Business tenant anchor pinned in [`SpacePolicy::tenant`] (`spec/01`, `spec/03` P3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantAnchor {
    pub tenant_id: [u8; 32],
    pub signature_key: Vec<u8>,
}

impl Size for TenantAnchor {
    fn tls_serialized_len(&self) -> usize {
        32 + VLByteSlice(&self.signature_key).tls_serialized_len()
    }
}

impl Serialize for TenantAnchor {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        writer.write_all(&self.tenant_id)?;
        let written = 32 + VLByteSlice(&self.signature_key).tls_serialize(writer)?;
        Ok(written)
    }
}

impl Deserialize for TenantAnchor {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let mut tenant_id = [0u8; 32];
        bytes.read_exact(&mut tenant_id)?;
        let signature_key = read_bounded_bytes(bytes, 32)?;
        if signature_key.len() != 32 {
            return Err(TlsError::InvalidInput);
        }
        Ok(Self {
            tenant_id,
            signature_key,
        })
    }
}

/// Kind of pending 72 h space takeover (`spec/01` P4, `spec/03` P3).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TakeoverKind {
    TenantAppointment = 1,
    AutoPromote = 2,
}

impl Size for TakeoverKind {
    fn tls_serialized_len(&self) -> usize {
        1
    }
}

impl Serialize for TakeoverKind {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        (*self as u8).tls_serialize(writer)
    }
}

impl Deserialize for TakeoverKind {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        match u8::tls_deserialize(bytes)? {
            1 => Ok(Self::TenantAppointment),
            2 => Ok(Self::AutoPromote),
            _ => Err(TlsError::InvalidInput),
        }
    }
}

/// Active 72 h takeover notice recorded in [`SpacePolicy::pending`] (`spec/01`, `spec/03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTakeover {
    pub kind: TakeoverKind,
    pub target: AccountId,
    pub role_id: u16,
    pub policy_seq: u64,
    pub log_hash: Option<[u8; 32]>,
}

impl Size for PendingTakeover {
    fn tls_serialized_len(&self) -> usize {
        self.kind.tls_serialized_len()
            + 32
            + self.role_id.tls_serialized_len()
            + self.policy_seq.tls_serialized_len()
            + option_len(&self.log_hash)
    }
}

impl Serialize for PendingTakeover {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = self.kind.tls_serialize(writer)?;
        written += self.target.tls_serialize(writer)?;
        written += self.role_id.tls_serialize(writer)?;
        written += self.policy_seq.tls_serialize(writer)?;
        written += write_option(&self.log_hash, writer)?;
        Ok(written)
    }
}

impl Deserialize for PendingTakeover {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let kind = TakeoverKind::tls_deserialize(bytes)?;
        let target = AccountId::tls_deserialize(bytes)?;
        let role_id = u16::tls_deserialize(bytes)?;
        let policy_seq = u64::tls_deserialize(bytes)?;
        let log_hash = read_option(bytes)?;
        Ok(Self {
            kind,
            target,
            role_id,
            policy_seq,
            log_hash,
        })
    }
}

/// Capability-based space permission policy carried in MLS GroupContext extension `0xF0A2`
/// (`spec/01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePolicy {
    pub policy_version: u16,
    pub policy_seq: u64,
    pub roles: Vec<RoleDef>,
    pub default_role: u16,
    pub assignments: Vec<Assignment>,
    pub members_manage: bool,
    pub auto_promote: bool,
    pub tenant: Option<TenantAnchor>,
    pub pending: Option<PendingTakeover>,
}

impl Size for SpacePolicy {
    fn tls_serialized_len(&self) -> usize {
        self.policy_version.tls_serialized_len()
            + self.policy_seq.tls_serialized_len()
            + self.roles.tls_serialized_len()
            + self.default_role.tls_serialized_len()
            + self.assignments.tls_serialized_len()
            + 1 // members_manage
            + 1 // auto_promote
            + option_len(&self.tenant)
            + option_len(&self.pending)
    }
}

impl Serialize for SpacePolicy {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = self.policy_version.tls_serialize(writer)?;
        written += self.policy_seq.tls_serialize(writer)?;
        written += self.roles.tls_serialize(writer)?;
        written += self.default_role.tls_serialize(writer)?;
        written += self.assignments.tls_serialize(writer)?;
        written += u8::from(self.members_manage).tls_serialize(writer)?;
        written += u8::from(self.auto_promote).tls_serialize(writer)?;
        written += write_option(&self.tenant, writer)?;
        written += write_option(&self.pending, writer)?;
        Ok(written)
    }
}

impl Deserialize for SpacePolicy {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let policy_version = u16::tls_deserialize(bytes)?;
        let policy_seq = u64::tls_deserialize(bytes)?;
        let roles = read_vec_bounded::<RoleDef, _>(bytes, MAX_ROLES, MAX_WIRE_MESSAGE_BYTES)?;
        let default_role = u16::tls_deserialize(bytes)?;
        let assignments =
            read_vec_bounded::<Assignment, _>(bytes, MAX_GROUP_LEAVES, MAX_WIRE_MESSAGE_BYTES)?;
        let members_manage = read_bool_u8(bytes)?;
        let auto_promote = read_bool_u8(bytes)?;
        let tenant = read_option(bytes)?;
        let pending = read_option(bytes)?;
        Ok(Self {
            policy_version,
            policy_seq,
            roles,
            default_role,
            assignments,
            members_manage,
            auto_promote,
            tenant,
            pending,
        })
    }
}

impl SpacePolicy {
    /// Construct a genesis `SpacePolicy` with `creator` as the initial `owner(1)` and
    /// the four default roles (`owner`, `admin`, `member`, `guest`).
    ///
    /// Pass `tenant = None` for a family space (`members_manage = true` default) or
    /// `tenant = Some(anchor)` for a business space (`members_manage = false` default).
    pub fn genesis(
        creator: AccountId,
        members_manage: bool,
        tenant: Option<TenantAnchor>,
    ) -> Result<Self, CoreError> {
        let policy = Self {
            policy_version: SPACE_POLICY_VERSION,
            policy_seq: 0,
            roles: RoleDef::defaults(),
            default_role: ROLE_MEMBER,
            assignments: vec![Assignment {
                subject: Subject::Account(creator),
                role_id: ROLE_OWNER,
                expires_at: None,
                since_policy_seq: None,
            }],
            members_manage,
            auto_promote: false,
            tenant,
            pending: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// One-time policy copy for a new sub-space (P7, T2a r1 C1): clones roles,
    /// `default_role`, settings (`members_manage`, `auto_promote`), and `tenant` anchor,
    /// resets `policy_seq = 0`, clears `pending = None`, and installs ONLY `creator` as
    /// `ROLE_OWNER` (with `since_policy_seq = Some(since_policy_seq)` if `auto_promote`
    /// is enabled). Other parent members receive assignments only when added to the
    /// sub-space.
    pub fn copy_for_subspace(
        &self,
        creator: AccountId,
        since_policy_seq: u64,
    ) -> Result<Self, CoreError> {
        self.validate()?;
        let mut cloned = self.clone();
        cloned.policy_seq = 0;
        cloned.pending = None;
        let fresh_since = cloned.auto_promote.then_some(since_policy_seq);
        cloned.assignments = vec![Assignment {
            subject: Subject::Account(creator),
            role_id: ROLE_OWNER,
            expires_at: None,
            since_policy_seq: fresh_since,
        }];
        cloned.validate()?;
        Ok(cloned)
    }

    /// Decode a canonical TLS-encoded [`SpacePolicy`] with exact byte consumption and
    /// run full structural and invariant validation ([`Self::validate`]).
    ///
    /// Prefer this over bare `decode_exact::<SpacePolicy>` on all admission paths so
    /// decoding and validation can never drift apart (M3).
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let policy: Self = crate::decode_exact(bytes)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Returns `true` iff this is a business space (`tenant.is_some()`, I3).
    pub fn is_business(&self) -> bool {
        self.tenant.is_some()
    }

    /// Look up a role definition by ID.
    pub fn role(&self, role_id: u16) -> Option<&RoleDef> {
        self.roles.iter().find(|r| r.role_id == role_id)
    }

    /// Look up an explicit assignment for `subject`.
    pub fn assignment(&self, subject: &Subject) -> Option<&Assignment> {
        self.assignments.iter().find(|a| &a.subject == subject)
    }

    /// Resolve the effective role definition for `subject`.
    ///
    /// - `Subject::Account` uses its explicit assignment if present, otherwise `default_role`.
    /// - `Subject::AgentDevice` uses ONLY its explicit assignment and never inherits
    ///   `default_role` or any person's account role.
    ///
    /// **Caller contract (M4):** `SpacePolicy` carries no clock and no MLS leaf list.
    /// Callers MUST verify MLS membership (T2a) before querying `Subject::Account`, and
    /// MUST check [`Assignment::expires_at`] against trusted local time (T2b) before
    /// granting capabilities to a `Subject::AgentDevice`.
    pub fn role_for(&self, subject: &Subject) -> Option<&RoleDef> {
        match subject {
            Subject::Account(_) => {
                let role_id = self
                    .assignment(subject)
                    .map(|a| a.role_id)
                    .unwrap_or(self.default_role);
                self.role(role_id)
            }
            Subject::AgentDevice(_) => self.assignment(subject).and_then(|a| self.role(a.role_id)),
        }
    }

    /// Effective group-change capabilities of `role` under `members_manage`.
    fn effective_caps_for_role(role: &RoleDef, members_manage: bool) -> GroupCaps {
        let mut caps = role.group_caps;
        if members_manage && role.role_id == ROLE_MEMBER {
            caps |= GroupCaps::MEMBER_ADD | GroupCaps::MEMBER_REMOVE;
        }
        caps
    }

    /// Effective group-change capabilities for `subject`, applying the P1 `members_manage`
    /// switch to `ROLE_MEMBER`.
    pub fn effective_caps(&self, subject: &Subject) -> GroupCaps {
        self.role_for(subject)
            .map(|r| Self::effective_caps_for_role(r, self.members_manage))
            .unwrap_or(GroupCaps::EMPTY)
    }

    /// Check whether `subject` is permitted to perform `op` on an item of `kind`.
    ///
    /// Unknown content kinds (and empty `kind`) fail closed (`false`).
    /// Unrecognised `ContentOps` bits fail closed (`false`).
    pub fn allows_content(
        &self,
        subject: &Subject,
        kind: &[u8],
        op: ContentOp,
        is_owner: bool,
    ) -> bool {
        if !is_known_content_kind(kind) {
            return false;
        }
        let Some(role) = self.role_for(subject) else {
            return false;
        };
        let mut combined = ContentOps::EMPTY;
        for rule in &role.content {
            if rule.kind.is_empty() || rule.kind.as_slice() == kind {
                combined |= rule.ops;
            }
        }
        combined.allows(op, is_owner)
    }

    /// Canonical SHA-256 digest `SHA-256(tls(SpacePolicy))` through the provider.
    pub fn hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        let bytes = self
            .tls_serialize_detached()
            .map_err(|_| CoreError::Codec)?;
        limits::wire(bytes.len())?;
        hash_32(&bytes, crypto)
    }

    /// Returns `true` iff `account` is currently the sole `ROLE_OWNER` account in `self`.
    pub fn is_sole_owner(&self, account: AccountId) -> bool {
        let mut owners = self
            .assignments
            .iter()
            .filter(|a| matches!(a.subject, Subject::Account(_)) && a.role_id == ROLE_OWNER);
        matches!(owners.next(), Some(a) if a.subject == Subject::Account(account))
            && owners.next().is_none()
    }

    /// Verify that `target_role` (evaluated under `target_members_manage`) is within `actor`'s
    /// pre-commit capability ceiling (both full `GroupCaps` and full `ContentRule` subset).
    pub(crate) fn check_ceiling_for_role(
        &self,
        actor: &Subject,
        target_role: &RoleDef,
        target_members_manage: bool,
    ) -> Result<(), CoreError> {
        let actor_role = self.role_for(actor);
        let actor_caps = self.effective_caps(actor);
        let actor_content: &[ContentRule] = actor_role.map(|r| r.content.as_slice()).unwrap_or(&[]);
        check_role_ceiling(
            target_role,
            target_members_manage,
            actor_caps,
            actor_content,
        )
    }

    /// Verify that `target_role_id` in `self` is within `actor`'s pre-commit capability ceiling.
    pub(crate) fn check_ceiling(
        &self,
        actor: &Subject,
        target_role_id: u16,
    ) -> Result<(), CoreError> {
        let target_role = self.role(target_role_id).ok_or(CoreError::Codec)?;
        self.check_ceiling_for_role(actor, target_role, self.members_manage)
    }

    /// Validate structural bounds, uniqueness, built-in owner immutability, agent expiry,
    /// Ed25519 tenant key validity, pending-takeover consistency, and the last-owner
    /// invariant.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.policy_version != SPACE_POLICY_VERSION {
            return Err(CoreError::UnsupportedVersion(self.policy_version));
        }
        if self.roles.is_empty() {
            return Err(CoreError::Codec);
        }
        limits::roles(self.roles.len())?;

        let mut role_map: BTreeMap<u16, &RoleDef> = BTreeMap::new();
        for role in &self.roles {
            if role.role_id == 0 {
                return Err(CoreError::Codec);
            }
            if role_map.insert(role.role_id, role).is_some() {
                return Err(CoreError::Codec);
            }
            limits::role_name_bytes(role.name.len())?;
            if std::str::from_utf8(&role.name).is_err() {
                return Err(CoreError::Codec);
            }
            limits::content_rules_per_role(role.content.len())?;
            let mut seen_kinds: BTreeSet<&[u8]> = BTreeSet::new();
            for rule in &role.content {
                limits::content_kind_bytes(rule.kind.len())?;
                if !seen_kinds.insert(rule.kind.as_slice()) {
                    return Err(CoreError::Codec);
                }
            }
        }

        // Built-in ROLE_OWNER must be present and preserve all known owner capabilities.
        // Unknown future bits on ROLE_OWNER are preserved for forward compatibility.
        let owner_role = role_map
            .get(&ROLE_OWNER)
            .ok_or_else(|| deny(PermissionReason::ImmutableOwnerRole))?;
        let owner_has_wildcard_all = owner_role
            .content
            .iter()
            .any(|r| r.kind.is_empty() && ContentOps::ALL_KNOWN.is_subset_of(r.ops));
        if owner_role.name.as_slice() != b"owner"
            || !GroupCaps::ALL_KNOWN.is_subset_of(owner_role.group_caps)
            || !owner_has_wildcard_all
        {
            return Err(deny(PermissionReason::ImmutableOwnerRole));
        }

        if !role_map.contains_key(&self.default_role) {
            return Err(CoreError::Codec);
        }

        limits::group_leaves(self.assignments.len())?;
        let mut seen_subjects: BTreeSet<Subject> = BTreeSet::new();
        let mut owner_accounts = 0usize;
        for assignment in &self.assignments {
            if !seen_subjects.insert(assignment.subject) {
                return Err(CoreError::Codec);
            }
            if !role_map.contains_key(&assignment.role_id) {
                return Err(CoreError::Codec);
            }
            match assignment.subject {
                Subject::AgentDevice(_) => {
                    if assignment.expires_at.is_none() {
                        return Err(deny(PermissionReason::AgentExpiryRequired));
                    }
                    if assignment.since_policy_seq.is_some() {
                        return Err(deny(PermissionReason::InvalidPolicyDiff));
                    }
                }
                Subject::Account(_) => {
                    if let Some(since) = assignment.since_policy_seq {
                        if !self.auto_promote || since > self.policy_seq {
                            return Err(deny(PermissionReason::InvalidPolicyDiff));
                        }
                    }
                    if assignment.role_id == ROLE_OWNER {
                        owner_accounts += 1;
                    }
                }
            }
        }

        // Last-owner invariant: at least one account must hold ROLE_OWNER.
        if owner_accounts == 0 {
            return Err(deny(PermissionReason::LastOwnerProtected));
        }

        if let Some(ref tenant) = self.tenant {
            check_ed25519_key(&tenant.signature_key)?;
        }

        if let Some(ref pending) = self.pending {
            if pending.policy_seq > self.policy_seq {
                return Err(CoreError::Codec);
            }
            if !role_map.contains_key(&pending.role_id) {
                return Err(deny(PermissionReason::TakeoverNotEligible));
            }
            match pending.kind {
                TakeoverKind::TenantAppointment => {
                    if self.tenant.is_none() || pending.role_id != ROLE_ADMIN {
                        return Err(deny(PermissionReason::TakeoverNotEligible));
                    }
                    if pending.log_hash.is_none() {
                        return Err(CoreError::Codec);
                    }
                }
                TakeoverKind::AutoPromote => {
                    if !self.auto_promote || pending.role_id != ROLE_OWNER {
                        return Err(deny(PermissionReason::TakeoverNotEligible));
                    }
                    if pending.log_hash.is_some() {
                        return Err(CoreError::Codec);
                    }
                }
            }
        }

        Ok(())
    }
}

/// Structured summary returned by [`check_policy_diff`] for downstream admission hooks
/// (P2 owner-removal records, T5 P5 demotion frontiers, and `RoleChanged` events).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyDiff {
    /// Accounts holding `ROLE_OWNER` that were removed or demoted in this diff (P2).
    pub removed_owners: Vec<AccountId>,
    /// Subset of `removed_owners` that were demoted to a non-owner role rather than removed
    /// from the space (T2a r2 demotion notice).
    pub demoted_owners: BTreeSet<AccountId>,
    /// Accounts that were removed from the space (`pre_live_accounts - post_live_accounts`
    /// or dropped from explicit assignments) or lost any group or content capability in
    /// this diff (T5 P5 frontiers).
    pub demoted_or_removed_accounts: BTreeSet<AccountId>,
    /// All subjects (both `Account`s and `AgentDevice`s, M5) that were removed/expired-out
    /// or lost any group or content capability in this diff.
    pub demoted_or_removed_subjects: BTreeSet<Subject>,
    /// `(subject, new_role_id)` for every explicit assignment role change in this diff.
    pub role_changes: Vec<(Subject, u16)>,
    /// Subjects newly added to `assignments`.
    pub added_subjects: Vec<Subject>,
    /// Subjects removed from `assignments` and no longer live in the space.
    pub removed_subjects: Vec<Subject>,
}

/// Effective content ops of `rules` for a given `kind` selector (`""` = wildcard).
fn effective_content_ops_for_kind(rules: &[ContentRule], kind: &[u8]) -> ContentOps {
    let mut ops = ContentOps::EMPTY;
    for rule in rules {
        if kind.is_empty() {
            if rule.kind.is_empty() {
                ops |= rule.ops;
            }
        } else if rule.kind.is_empty() || rule.kind.as_slice() == kind {
            ops |= rule.ops;
        }
    }
    ops
}

/// Returns `true` iff every content permission granted by `sub` is also granted by `sup`,
/// comparing the full raw `u8` bitmask (including unknown bits) for every selector.
fn content_rules_subset_of(sub: &[ContentRule], sup: &[ContentRule]) -> bool {
    for rule in sub {
        let sup_ops = effective_content_ops_for_kind(sup, &rule.kind);
        if !rule.ops.is_subset_of(sup_ops) {
            return false;
        }
    }
    true
}

fn check_role_ceiling(
    role: &RoleDef,
    members_manage: bool,
    actor_caps: GroupCaps,
    actor_content: &[ContentRule],
) -> Result<(), CoreError> {
    let role_caps = SpacePolicy::effective_caps_for_role(role, members_manage);
    if !role_caps.is_subset_of(actor_caps) || !content_rules_subset_of(&role.content, actor_content)
    {
        return Err(deny(PermissionReason::CeilingExceeded));
    }
    Ok(())
}

/// Verify an ordinary `0xF0A2 SpacePolicy` transition from `old` to `new` committed by
/// `actor`, given the pre-commit (`pre_live_accounts`) and post-commit (`post_live_accounts`)
/// sets of accounts holding MLS leaves in the space.
///
/// **Caller contract (M4, R1):** callers (T2a `policy::admit` and T2b agent expiry checks) MUST
/// authenticate `actor` as an active space member (an unknown account would otherwise resolve
/// to `default_role`) and MUST reject expired `Subject::AgentDevice` actors against trusted
/// local time before invoking this diff check. In addition, while `auto_promote == true`, T2a
/// admission MUST refuse any commit that gives an account outside `pre_live_accounts` its first
/// MLS leaf unless that same commit carries a `0xF0A2` diff stamping
/// `since_policy_seq == Some(new.policy_seq)` (`PermissionDenied(InvalidPolicyDiff)`).
///
/// Enforces:
/// - full validation of `old` and `new` (including last-owner invariant, agent expiry, and
///   `since_policy_seq` validity);
/// - `new.policy_seq == old.policy_seq + 1`;
/// - immutability of `ROLE_OWNER` (`ImmutableOwnerRole`);
/// - no `tenant` addition/modification/removal (`InvalidPolicyDiff`, I3) and no `pending`
///   tampering (`InvalidPolicyDiff`);
/// - pre-commit capability checks and full-bitmask ceilings on every switch, role, and
///   assignment change;
/// - `auto_promote` completeness (`since_policy_seq` present for every post-commit live
///   account), join/rejoin stamping (`since_policy_seq == new.policy_seq` on enable, new
///   join, or dormant-account rejoin, I2/I4), and immutability of existing `since_policy_seq`
///   values for continuously live accounts;
/// - complete P5 demotion/removal reporting in `demoted_or_removed_accounts` (including
///   removed default-role members via `pre_live_accounts - post_live_accounts`, I1) and
///   `demoted_or_removed_subjects` (including removed/expired-out/demoted agent devices, M5).
pub fn check_policy_diff(
    old: &SpacePolicy,
    new: &SpacePolicy,
    actor: &Subject,
    pre_live_accounts: &BTreeSet<AccountId>,
    post_live_accounts: &BTreeSet<AccountId>,
) -> Result<PolicyDiff, CoreError> {
    check_policy_diff_with_hygiene(
        old,
        new,
        actor,
        pre_live_accounts,
        post_live_accounts,
        &BTreeSet::new(),
    )
}

/// Like [`check_policy_diff`], also permitting removal of explicit assignments for accounts
/// in `self_left_accounts` (accounts that proposed removing all of their own leaves via
/// self-leave hygiene, committed by any member; last-owner invariant still applies).
pub(crate) fn check_policy_diff_with_hygiene(
    old: &SpacePolicy,
    new: &SpacePolicy,
    actor: &Subject,
    pre_live_accounts: &BTreeSet<AccountId>,
    post_live_accounts: &BTreeSet<AccountId>,
    self_left_accounts: &BTreeSet<AccountId>,
) -> Result<PolicyDiff, CoreError> {
    old.validate()?;
    new.validate()?;

    let expected_seq = old
        .policy_seq
        .checked_add(1)
        .ok_or_else(|| deny(PermissionReason::InvalidPolicyDiff))?;
    if new.policy_seq != expected_seq {
        return Err(deny(PermissionReason::InvalidPolicyDiff));
    }

    // I3: ordinary policy diffs cannot add, modify, or remove TenantAnchor.
    // Rotating an existing anchor uses the chained TenantAnchorRotation flow (T3a).
    if new.tenant != old.tenant {
        return Err(deny(PermissionReason::InvalidPolicyDiff));
    }

    // PendingTakeover transitions are governed exclusively by T3a/T3b takeover hooks.
    if new.pending != old.pending {
        return Err(deny(PermissionReason::InvalidPolicyDiff));
    }

    let actor_role = old.role_for(actor);
    let actor_caps = old.effective_caps(actor);
    let actor_content: &[ContentRule] = actor_role.map(|r| r.content.as_slice()).unwrap_or(&[]);

    // ROLE_OWNER is strictly immutable across every field (including any unknown bits).
    let old_owner = old
        .role(ROLE_OWNER)
        .ok_or_else(|| deny(PermissionReason::ImmutableOwnerRole))?;
    let new_owner = new
        .role(ROLE_OWNER)
        .ok_or_else(|| deny(PermissionReason::ImmutableOwnerRole))?;
    if old_owner != new_owner {
        return Err(deny(PermissionReason::ImmutableOwnerRole));
    }

    let mut any_change = false;

    // Owner-only switches (require role.define).
    if new.members_manage != old.members_manage {
        if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
            return Err(deny(PermissionReason::MissingCapability));
        }
        if new.members_manage {
            if let Some(member_role) = new.role(ROLE_MEMBER) {
                check_role_ceiling(member_role, true, actor_caps, actor_content)?;
            }
        }
        any_change = true;
    }

    let auto_promote_enabled_now = !old.auto_promote && new.auto_promote;
    if new.auto_promote != old.auto_promote {
        if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
            return Err(deny(PermissionReason::MissingCapability));
        }
        any_change = true;
    }

    // When auto_promote is enabled, every post-commit live account must be listed with
    // since_policy_seq. On switch-on, new join, or dormant-account rejoin (absent from
    // pre_live_accounts, present in post_live_accounts), since_policy_seq must equal
    // new.policy_seq (spec/01 I4, review I2).
    if new.auto_promote {
        for account in post_live_accounts {
            let Some(assignment) = new.assignment(&Subject::Account(*account)) else {
                return Err(deny(PermissionReason::InvalidPolicyDiff));
            };
            let freshly_live = auto_promote_enabled_now || !pre_live_accounts.contains(account);
            if freshly_live {
                if assignment.since_policy_seq != Some(new.policy_seq) {
                    return Err(deny(PermissionReason::InvalidPolicyDiff));
                }
            } else if assignment.since_policy_seq.is_none() {
                return Err(deny(PermissionReason::InvalidPolicyDiff));
            }
        }
    }

    if new.default_role != old.default_role {
        if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
            return Err(deny(PermissionReason::MissingCapability));
        }
        let old_def = old.role(old.default_role).ok_or(CoreError::Codec)?;
        let new_def = new.role(new.default_role).ok_or(CoreError::Codec)?;
        check_role_ceiling(old_def, old.members_manage, actor_caps, actor_content)?;
        check_role_ceiling(new_def, new.members_manage, actor_caps, actor_content)?;
        any_change = true;
    }

    // Role definition diffs.
    let old_roles: BTreeMap<u16, &RoleDef> = old.roles.iter().map(|r| (r.role_id, r)).collect();
    let new_roles: BTreeMap<u16, &RoleDef> = new.roles.iter().map(|r| (r.role_id, r)).collect();
    let all_role_ids: BTreeSet<u16> = old_roles.keys().chain(new_roles.keys()).copied().collect();

    for role_id in all_role_ids {
        match (old_roles.get(&role_id), new_roles.get(&role_id)) {
            (Some(old_r), Some(new_r)) => {
                if old_r != new_r {
                    if role_id == ROLE_OWNER {
                        return Err(deny(PermissionReason::ImmutableOwnerRole));
                    }
                    if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
                        return Err(deny(PermissionReason::MissingCapability));
                    }
                    check_role_ceiling(old_r, old.members_manage, actor_caps, actor_content)?;
                    check_role_ceiling(new_r, new.members_manage, actor_caps, actor_content)?;
                    any_change = true;
                }
            }
            (None, Some(new_r)) => {
                if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
                    return Err(deny(PermissionReason::MissingCapability));
                }
                check_role_ceiling(new_r, new.members_manage, actor_caps, actor_content)?;
                any_change = true;
            }
            (Some(old_r), None) => {
                if role_id == ROLE_OWNER {
                    return Err(deny(PermissionReason::ImmutableOwnerRole));
                }
                if !actor_caps.has(GroupCaps::ROLE_DEFINE) {
                    return Err(deny(PermissionReason::MissingCapability));
                }
                check_role_ceiling(old_r, old.members_manage, actor_caps, actor_content)?;
                any_change = true;
            }
            (None, None) => {}
        }
    }

    // Assignment diffs.
    let old_assignments: BTreeMap<Subject, &Assignment> =
        old.assignments.iter().map(|a| (a.subject, a)).collect();
    let new_assignments: BTreeMap<Subject, &Assignment> =
        new.assignments.iter().map(|a| (a.subject, a)).collect();
    let all_subjects: BTreeSet<Subject> = old_assignments
        .keys()
        .chain(new_assignments.keys())
        .copied()
        .collect();

    let mut diff = PolicyDiff::default();

    for subject in all_subjects {
        match (old_assignments.get(&subject), new_assignments.get(&subject)) {
            (Some(old_a), Some(new_a)) => {
                if old_a != new_a {
                    any_change = true;
                    // Forbid tampering with since_policy_seq except:
                    // - initial population when auto_promote is turned on (== new.policy_seq),
                    // - dormant-account rejoin while auto_promote is on (== new.policy_seq, I2), or
                    // - clearing when auto_promote is turned off.
                    if old_a.since_policy_seq != new_a.since_policy_seq {
                        let rejoined = matches!(
                            subject,
                            Subject::Account(acct)
                                if !pre_live_accounts.contains(&acct)
                                    && post_live_accounts.contains(&acct)
                        );
                        let initial_populate = auto_promote_enabled_now
                            && old_a.since_policy_seq.is_none()
                            && new_a.since_policy_seq == Some(new.policy_seq);
                        let rejoin_stamp = new.auto_promote
                            && rejoined
                            && new_a.since_policy_seq == Some(new.policy_seq);
                        let cleared_on_disable = old.auto_promote
                            && !new.auto_promote
                            && new_a.since_policy_seq.is_none();
                        if !initial_populate && !rejoin_stamp && !cleared_on_disable {
                            return Err(deny(PermissionReason::InvalidPolicyDiff));
                        }
                    }
                    if old_a.role_id != new_a.role_id || old_a.expires_at != new_a.expires_at {
                        if !actor_caps.has(GroupCaps::ROLE_ASSIGN) {
                            return Err(deny(PermissionReason::MissingCapability));
                        }
                        let old_r = old_roles[&old_a.role_id];
                        let new_r = new_roles[&new_a.role_id];
                        check_role_ceiling(old_r, old.members_manage, actor_caps, actor_content)?;
                        check_role_ceiling(new_r, new.members_manage, actor_caps, actor_content)?;
                        if old_a.role_id != new_a.role_id {
                            diff.role_changes.push((subject, new_a.role_id));
                            // Demoting an owner produces the same P2 record as removing one (T2a r1).
                            if let Subject::Account(acct) = subject {
                                if old_a.role_id == ROLE_OWNER && new_a.role_id != ROLE_OWNER {
                                    diff.removed_owners.push(acct);
                                    diff.demoted_owners.insert(acct);
                                }
                            }
                        }
                    }
                }
            }
            (None, Some(new_a)) => {
                any_change = true;
                let new_r = new_roles[&new_a.role_id];
                // C1: an ordinary policy diff may add a Subject::Account assignment ONLY
                // if that account is live after the commit (never creating a bogus dormant
                // entry for an outsider who has never joined).
                if let Subject::Account(acct) = subject {
                    if !post_live_accounts.contains(&acct) {
                        return Err(deny(PermissionReason::InvalidPolicyDiff));
                    }
                }
                let materialized_for_auto_promote = auto_promote_enabled_now
                    && matches!(subject, Subject::Account(_))
                    && new_a.role_id == old.default_role
                    && new_a.expires_at.is_none()
                    && new_a.since_policy_seq == Some(new.policy_seq);
                if new.auto_promote
                    && matches!(subject, Subject::Account(_))
                    && new_a.since_policy_seq != Some(new.policy_seq)
                {
                    return Err(deny(PermissionReason::InvalidPolicyDiff));
                }
                if !materialized_for_auto_promote {
                    match subject {
                        Subject::AgentDevice(_) => {
                            if !actor_caps.has(GroupCaps::MEMBER_ADD) {
                                return Err(deny(PermissionReason::MissingCapability));
                            }
                            check_role_ceiling(
                                new_r,
                                new.members_manage,
                                actor_caps,
                                actor_content,
                            )?;
                        }
                        Subject::Account(_) => {
                            let has_add = actor_caps.has(GroupCaps::MEMBER_ADD);
                            let has_assign = actor_caps.has(GroupCaps::ROLE_ASSIGN);
                            if !has_add && !has_assign {
                                return Err(deny(PermissionReason::MissingCapability));
                            }
                            check_role_ceiling(
                                new_r,
                                new.members_manage,
                                actor_caps,
                                actor_content,
                            )?;
                            if !has_add {
                                let old_def = old_roles[&old.default_role];
                                check_role_ceiling(
                                    old_def,
                                    old.members_manage,
                                    actor_caps,
                                    actor_content,
                                )?;
                            }
                        }
                    }
                    diff.added_subjects.push(subject);
                    diff.role_changes.push((subject, new_a.role_id));
                }
            }
            (Some(old_a), None) => {
                any_change = true;
                let old_r = old_roles[&old_a.role_id];
                let still_live_account = matches!(
                    subject,
                    Subject::Account(acct) if post_live_accounts.contains(&acct)
                );
                if still_live_account {
                    // Reverting an explicit assignment to new.default_role.
                    if !actor_caps.has(GroupCaps::ROLE_ASSIGN) {
                        return Err(deny(PermissionReason::MissingCapability));
                    }
                    let new_def = new_roles[&new.default_role];
                    check_role_ceiling(old_r, old.members_manage, actor_caps, actor_content)?;
                    check_role_ceiling(new_def, new.members_manage, actor_caps, actor_content)?;
                    diff.role_changes.push((subject, new.default_role));
                    // Reverting an owner to a non-owner default role is a demotion (T2a r1).
                    if let Subject::Account(acct) = subject {
                        if old_a.role_id == ROLE_OWNER && new.default_role != ROLE_OWNER {
                            diff.removed_owners.push(acct);
                            diff.demoted_owners.insert(acct);
                        }
                    }
                } else {
                    // Removed from the space (or AgentDevice removed).
                    // Self-leave hygiene requires no capability (last-owner invariant already enforced).
                    let is_self_leave = subject == *actor
                        || matches!(subject, Subject::Account(acct) if self_left_accounts.contains(&acct));
                    if !is_self_leave {
                        if !actor_caps.has(GroupCaps::MEMBER_REMOVE) {
                            return Err(deny(PermissionReason::MissingCapability));
                        }
                        check_role_ceiling(old_r, old.members_manage, actor_caps, actor_content)?;
                    }
                    if let Subject::Account(acct) = subject {
                        if old_a.role_id == ROLE_OWNER {
                            diff.removed_owners.push(acct);
                        }
                    }
                    diff.removed_subjects.push(subject);
                }
            }
            (None, None) => {}
        }
    }

    if !any_change {
        return Err(deny(PermissionReason::InvalidPolicyDiff));
    }

    // Compute demoted or removed accounts (I1, R2: ONLY accounts that left the live set in
    // this commit, lost their explicit assignment while not live, or lost capabilities;
    // untouched dormant accounts and newly joining accounts are never reported) and demoted or
    // removed subjects (M5: includes removed/expired-out/demoted agent devices) for P5 frontier
    // coverage (T5).
    let mut candidate_accounts: BTreeSet<AccountId> = pre_live_accounts.iter().copied().collect();
    for subject in old_assignments.keys() {
        if let Subject::Account(acct) = subject {
            candidate_accounts.insert(*acct);
        }
    }

    for acct in candidate_accounts {
        let subj = Subject::Account(acct);
        let removed_from_live =
            pre_live_accounts.contains(&acct) && !post_live_accounts.contains(&acct);
        let removed_dormant_entry = !post_live_accounts.contains(&acct)
            && old_assignments.contains_key(&subj)
            && !new_assignments.contains_key(&subj);
        if removed_from_live || removed_dormant_entry {
            diff.demoted_or_removed_accounts.insert(acct);
            diff.demoted_or_removed_subjects.insert(subj);
            continue;
        }
        let old_caps = old.effective_caps(&subj);
        let new_caps = new.effective_caps(&subj);
        let old_content = old
            .role_for(&subj)
            .map(|r| r.content.as_slice())
            .unwrap_or(&[]);
        let new_content = new
            .role_for(&subj)
            .map(|r| r.content.as_slice())
            .unwrap_or(&[]);
        if !old_caps.is_subset_of(new_caps) || !content_rules_subset_of(old_content, new_content) {
            diff.demoted_or_removed_accounts.insert(acct);
            diff.demoted_or_removed_subjects.insert(subj);
        }
    }

    // M5: include removed/expired-out or demoted agent devices in demoted_or_removed_subjects.
    for &subj in old_assignments.keys() {
        if !matches!(subj, Subject::AgentDevice(_)) {
            continue;
        }
        if !new_assignments.contains_key(&subj) {
            diff.demoted_or_removed_subjects.insert(subj);
            continue;
        }
        let old_caps = old.effective_caps(&subj);
        let new_caps = new.effective_caps(&subj);
        let old_content = old
            .role_for(&subj)
            .map(|r| r.content.as_slice())
            .unwrap_or(&[]);
        let new_content = new
            .role_for(&subj)
            .map(|r| r.content.as_slice())
            .unwrap_or(&[]);
        if !old_caps.is_subset_of(new_caps) || !content_rules_subset_of(old_content, new_content) {
            diff.demoted_or_removed_subjects.insert(subj);
        }
    }

    Ok(diff)
}

/// Signed cause marker inside [`OwnerRemovalTBS`] (`spec/01` P2, T2a r1 I1).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub enum OwnerRemovalCause {
    /// Removed or demoted by an owner holding the required capability and ceiling.
    RemovedByOwner = 1,
    /// Voluntary self-leave proposed by the owner's own account and committed by any member.
    VoluntaryLeave = 2,
}

/// Authenticated commitment extracted from an admitted MLS commit (`SpaceCommitAad`)
/// for a single removed or demoted `ROLE_OWNER` (`spec/01` P2, T2a r2 R3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerRemovalCommitment {
    pub epoch: u64,
    pub account: AccountId,
    pub by: AccountId,
    pub cause: OwnerRemovalCause,
    pub record_hash: [u8; 32],
}

/// How the committer's authority and commit binding were established when verifying an
/// [`OwnerRemovalRecord`] (`spec/01` P2, T2a r1 I1, T2a r2 R3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerRemovalAuthority {
    /// Verified against both `commitment` and `pre_commit_policy`: `(epoch, removed_owner,
    /// removed_by, cause, record_hash)` matched the admitted MLS commit and the committer
    /// held owner-level authority (`member.remove` or `role.assign` with `ROLE_OWNER`
    /// ceiling).
    OwnerAuthorized,
    /// Verified against `commitment`: the admitted MLS commit itself observed a valid
    /// voluntary self-leave proposal from `removed_owner`, proving
    /// [`OwnerRemovalCause::VoluntaryLeave`] (R3).
    ProvenVoluntaryLeave,
    /// No `commitment` from the MLS commit was supplied (e.g. a late joiner walking history)
    /// and the record asserts [`OwnerRemovalCause::VoluntaryLeave`]. Because the record alone
    /// does not carry the leaver's MLS `Proposal::Remove`, a verifier without the commit
    /// receives this explicit status and never accepts silently as owner-authorized (I1, R3).
    UnprovenVoluntaryLeave,
    /// No `commitment` from the MLS commit was supplied (e.g. a late joiner walking history)
    /// for a [`OwnerRemovalCause::RemovedByOwner`] record; authorship (and `pre_commit_policy`,
    /// if provided) were verified, but binding to the MLS commit's `SpaceCommitAad` was not
    /// checked (R3).
    CommitmentNotChecked,
    /// `commitment` matched the MLS commit for a [`OwnerRemovalCause::RemovedByOwner`] record,
    /// but no `pre_commit_policy` was supplied to re-check owner capability/ceiling.
    PolicyNotChecked,
}

/// Verified outcome of [`OwnerRemovalRecord::verify`] (`spec/01` P2, T2a r1 I1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedOwnerRemoval {
    /// `ObjectHash = Hash(AuthorSigInput)` matching [`SpaceCommitAad::owner_removal_hashes`].
    pub object_hash: [u8; 32],
    /// How the committer's authority was established.
    pub authority: OwnerRemovalAuthority,
}

/// Authenticated payload of a P2 durable [`OwnerRemovalRecord`] (`spec/01` I2, T2a r1).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct OwnerRemovalTBS {
    pub version_tag: u16,
    pub space: SpaceId,
    /// The removal or demotion commit's new MLS epoch.
    pub epoch: u64,
    pub removed_owner: AccountId,
    pub removed_by: AccountId,
    /// Signed marker distinguishing forced removal/demotion from voluntary self-leave (I1).
    pub cause: OwnerRemovalCause,
    /// Fresh 32-byte provider random nonce so the server cannot guess `record_hash` from
    /// unencrypted MLS commit `authenticated_data` (T2a r1 privacy).
    pub nonce: [u8; 32],
}

/// Durable signed owner-removal/demotion record sealed into the removal epoch's space history
/// (`spec/01` P2, I2, Q-P2, T2a r1).
///
/// Signed under `gotthard/v1/item-sig` with `SignedKind::OwnerRemoval` (6),
/// `object_aad = tls(tbs)`, and `ct_hash = Hash(tls(tbs))`.
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct OwnerRemovalRecord {
    pub tbs: OwnerRemovalTBS,
    pub author: AuthorSig,
}

impl OwnerRemovalRecord {
    /// Sign a durable `OwnerRemovalRecord` for `removed_owner` at removal/demotion epoch `epoch`
    /// using a fresh 32-byte provider random nonce, returning `(record, object_hash)` where
    /// `object_hash = Hash(AuthorSigInput)` is committed inside
    /// [`SpaceCommitAad::owner_removal_hashes`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        space: SpaceId,
        epoch: u64,
        removed_owner: AccountId,
        cause: OwnerRemovalCause,
        signer: &impl Signer,
        author: AuthorRef,
        p: &impl OpenMlsProvider,
    ) -> Result<(Self, [u8; 32]), CoreError> {
        let nonce: [u8; 32] = p
            .rand()
            .random_array()
            .map_err(|_| CoreError::Mls("random nonce generation failed"))?;
        let tbs = OwnerRemovalTBS {
            version_tag: PROTOCOL_VERSION,
            space,
            epoch,
            removed_owner,
            removed_by: author.account,
            cause,
            nonce,
        };
        let aad = tbs.tls_serialize_detached().map_err(|_| CoreError::Codec)?;
        let ct_hash = hash_32(&aad, p.crypto())?;
        let (sig, hash) = sign_object(
            SignedKind::OwnerRemoval,
            &aad,
            ct_hash,
            signer,
            author,
            p.crypto(),
        )?;
        Ok((Self { tbs, author: sig }, hash))
    }

    /// Recompute `ObjectHash = Hash(AuthorSigInput)` for commitment comparison.
    pub fn object_hash(&self, crypto: &impl OpenMlsCrypto) -> Result<[u8; 32], CoreError> {
        let aad = self
            .tbs
            .tls_serialize_detached()
            .map_err(|_| CoreError::Codec)?;
        let ct_hash = hash_32(&aad, crypto)?;
        object_hash(
            SignedKind::OwnerRemoval,
            &aad,
            ct_hash,
            self.author.author_ref(),
            crypto,
        )
    }

    /// Verify a fetched or history-walked [`OwnerRemovalRecord`] against its expected
    /// `(space, epoch)`, optional authenticated [`OwnerRemovalCommitment`] from
    /// `SpaceEvent::OwnerRemovalCommitted`, optional pre-commit [`SpacePolicy`], and
    /// authenticated space author directory.
    ///
    /// - When `commitment` is `Some(c)` (members who processed the removal/demotion commit):
    ///   enforces `c.epoch == expected_epoch`, `tbs.removed_owner == c.account`,
    ///   `tbs.removed_by == c.by`, `tbs.cause == c.cause`, and `object_hash == c.record_hash`,
    ///   rejecting any mismatch (including an eviction signed as `VoluntaryLeave` or a record
    ///   naming a different owner) with `PermissionDenied(OwnerRemovalRecordInvalid)` (R3).
    /// - When `commitment` is `None` (e.g. a late joiner walking history without the commit):
    ///   reports [`OwnerRemovalAuthority::UnprovenVoluntaryLeave`] for `VoluntaryLeave` or
    ///   [`OwnerRemovalAuthority::CommitmentNotChecked`] for `RemovedByOwner`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        expected_space: SpaceId,
        expected_epoch: u64,
        commitment: Option<&OwnerRemovalCommitment>,
        pre_commit_policy: Option<&SpacePolicy>,
        dir: &mut SpaceAuthorDirectory<'_, impl AuthorDirectory>,
        now: TimeSample,
        crypto: &impl OpenMlsCrypto,
        sink: &mut dyn SecurityEventSink,
    ) -> Result<VerifiedOwnerRemoval, CoreError> {
        check_version(self.tbs.version_tag)?;
        if self.tbs.space != expected_space
            || self.tbs.epoch != expected_epoch
            || self.author.account != self.tbs.removed_by
        {
            return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
        }
        if let Some(c) = commitment {
            if c.epoch != expected_epoch
                || self.tbs.removed_owner != c.account
                || self.tbs.removed_by != c.by
                || self.tbs.cause != c.cause
            {
                return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
            }
        }
        if let Some(policy) = pre_commit_policy {
            let target_is_owner = policy
                .assignment(&Subject::Account(self.tbs.removed_owner))
                .is_some_and(|a| a.role_id == ROLE_OWNER);
            if !target_is_owner {
                return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
            }
            if self.tbs.cause == OwnerRemovalCause::RemovedByOwner {
                let actor = {
                    let agent = Subject::AgentDevice(self.author.device);
                    if policy.assignment(&agent).is_some() {
                        agent
                    } else {
                        Subject::Account(self.tbs.removed_by)
                    }
                };
                let caps = policy.effective_caps(&actor);
                let has_cap =
                    caps.has(GroupCaps::MEMBER_REMOVE) || caps.has(GroupCaps::ROLE_ASSIGN);
                if !has_cap || policy.check_ceiling(&actor, ROLE_OWNER).is_err() {
                    return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
                }
            }
        }
        let authority = match (self.tbs.cause, commitment, pre_commit_policy) {
            (OwnerRemovalCause::RemovedByOwner, Some(_), Some(_)) => {
                OwnerRemovalAuthority::OwnerAuthorized
            }
            (OwnerRemovalCause::RemovedByOwner, Some(_), None) => {
                OwnerRemovalAuthority::PolicyNotChecked
            }
            (OwnerRemovalCause::RemovedByOwner, None, _) => {
                OwnerRemovalAuthority::CommitmentNotChecked
            }
            (OwnerRemovalCause::VoluntaryLeave, Some(_), _) => {
                OwnerRemovalAuthority::ProvenVoluntaryLeave
            }
            (OwnerRemovalCause::VoluntaryLeave, None, _) => {
                OwnerRemovalAuthority::UnprovenVoluntaryLeave
            }
        };
        let aad = self
            .tbs
            .tls_serialize_detached()
            .map_err(|_| CoreError::Codec)?;
        let ct_hash = hash_32(&aad, crypto)?;
        let mut epoch_dir = dir.at(expected_space, expected_epoch);
        let verified = verify_object(
            SignedKind::OwnerRemoval,
            &aad,
            ct_hash,
            &self.author,
            &mut epoch_dir,
            now,
            crypto,
            sink,
        )?;
        if let Some(c) = commitment {
            if verified.object_hash != c.record_hash {
                return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
            }
        }
        Ok(VerifiedOwnerRemoval {
            object_hash: verified.object_hash,
            authority,
        })
    }
}

/// Privileged-operation frontier commitment for a removed or demoted account (`spec/01` P5).
/// Populated in T5; carried inside [`SpaceCommitAad::frontiers`] (empty in T2a).
#[derive(Clone, Debug, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct DemotionFrontier {
    pub account: AccountId,
    pub cutoff_epoch: u64,
    pub frontier_root: [u8; 32],
    pub count: u64,
}

/// Combined MLS commit `authenticated_data` envelope for space commits carrying P2 owner
/// removal/demotion record hashes and/or P5 demotion frontiers (`spec/01` I2, T2a r1 privacy).
///
/// Carries ONLY opaque 32-byte `record_hash` commitments (never `AccountId`s in clear),
/// ordered positionally to match the commit's affected owners in ascending `AccountId` order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceCommitAad {
    pub owner_removal_hashes: Vec<[u8; 32]>,
    pub frontiers: Vec<DemotionFrontier>,
}

impl SpaceCommitAad {
    pub fn is_empty(&self) -> bool {
        self.owner_removal_hashes.is_empty() && self.frontiers.is_empty()
    }

    /// Validate bounds, distinct record hashes, and strictly ascending frontier accounts.
    pub fn validate(&self) -> Result<(), CoreError> {
        limits::space_accounts(self.owner_removal_hashes.len())?;
        limits::space_accounts(self.frontiers.len())?;
        let mut seen_hashes = BTreeSet::new();
        for hash in &self.owner_removal_hashes {
            if !seen_hashes.insert(hash) {
                return Err(deny(PermissionReason::OwnerRemovalRecordInvalid));
            }
        }
        for pair in self.frontiers.windows(2) {
            if pair[0].account >= pair[1].account {
                return Err(CoreError::Codec);
            }
        }
        Ok(())
    }
}

impl Size for SpaceCommitAad {
    fn tls_serialized_len(&self) -> usize {
        self.owner_removal_hashes.tls_serialized_len() + self.frontiers.tls_serialized_len()
    }
}

impl Serialize for SpaceCommitAad {
    fn tls_serialize<W: Write>(&self, writer: &mut W) -> Result<usize, TlsError> {
        let mut written = self.owner_removal_hashes.tls_serialize(writer)?;
        written += self.frontiers.tls_serialize(writer)?;
        Ok(written)
    }
}

impl Deserialize for SpaceCommitAad {
    fn tls_deserialize<R: Read>(bytes: &mut R) -> Result<Self, TlsError> {
        let owner_removal_hashes =
            read_vec_bounded::<[u8; 32], _>(bytes, MAX_SPACE_ACCOUNTS, MAX_WIRE_MESSAGE_BYTES)?;
        let frontiers = read_vec_bounded::<DemotionFrontier, _>(
            bytes,
            MAX_SPACE_ACCOUNTS,
            MAX_WIRE_MESSAGE_BYTES,
        )?;
        Ok(Self {
            owner_removal_hashes,
            frontiers,
        })
    }
}

fn read_bool_u8<R: Read>(bytes: &mut R) -> Result<bool, TlsError> {
    match u8::tls_deserialize(bytes)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(TlsError::InvalidInput),
    }
}

fn read_bounded_bytes<R: Read>(bytes: &mut R, max: usize) -> Result<Vec<u8>, TlsError> {
    let len = bounded_length(bytes, max)?;
    let mut buf = Vec::new();
    let mut taken = bytes.take(len as u64);
    taken.read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(TlsError::EndOfStream);
    }
    Ok(buf)
}

fn read_vec_bounded<T: Deserialize, R: Read>(
    bytes: &mut R,
    max_items: usize,
    max_bytes: usize,
) -> Result<Vec<T>, TlsError> {
    let byte_len = bounded_length(bytes, max_bytes)?;
    let mut taken = bytes.take(byte_len as u64);
    let mut items = Vec::new();
    while taken.limit() > 0 {
        if items.len() >= max_items {
            return Err(over_limit());
        }
        items.push(T::tls_deserialize(&mut taken)?);
    }
    Ok(items)
}

fn option_len<T: Size>(opt: &Option<T>) -> usize {
    match opt {
        None => 1,
        Some(v) => 1 + v.tls_serialized_len(),
    }
}

fn write_option<T: Serialize, W: Write>(
    opt: &Option<T>,
    writer: &mut W,
) -> Result<usize, TlsError> {
    match opt {
        None => 0u8.tls_serialize(writer),
        Some(v) => {
            let mut written = 1u8.tls_serialize(writer)?;
            written += v.tls_serialize(writer)?;
            Ok(written)
        }
    }
}

fn read_option<T: Deserialize, R: Read>(bytes: &mut R) -> Result<Option<T>, TlsError> {
    match u8::tls_deserialize(bytes)? {
        0 => Ok(None),
        1 => Ok(Some(T::tls_deserialize(bytes)?)),
        _ => Err(TlsError::InvalidInput),
    }
}
