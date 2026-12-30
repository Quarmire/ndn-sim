//! The neutral surface the policy cases (`po1`…`po21`, `fng5`, `ndf_2` and the stage-3 halves of
//! `ndf_6` and `ndf_7`) drive: one device's writer authority over `ndn-object` versions — a
//! policy's versions under a single owner, its writers and standing removals, the verdict on each
//! held version, and the heads of an object (SHAPES-DATA-CORE §13.3).
//!
//! It sits beside [`Objects`](crate::objects::Objects): on a device running it, every version is
//! admitted through it (authenticated before it is stored) and judged by it. Everything crosses as
//! octets and names, so a case asserts what the device would show: a verdict, the heads, the
//! members. A refusal of a verb is a [`Failure`] as for `Objects`; a refused *version* is a
//! [`Judged::Refused`] naming the refusal's next step and number (§13.3 "Reasons").
//!
//! One implementation runs them: `ndn-policy` over `ndn-object` (`new_policy`), on the device's
//! node, authenticating through the node's own validator (the trust contexts and certificates the
//! case's world gives every forwarder) with stage 1c's suspect marks attached.

use std::sync::LazyLock;
use std::time::Instant;

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;
/// The reasons `ndn-policy` and the ledger name (SHAPES-DATA-CORE §13.3 "Reasons"), as a
/// refusal's [`Failure::kind`] carries them; numbers 32–63 of each class.
pub const REASONS: &[(&str, u8, &str)] = &[
    ("FixRequest", 32, "WrongStream"),
    ("FixRequest", 33, "BadCount"),
    ("FixRequest", 34, "DropsRemoval"),
    ("FixRequest", 35, "BadPosition"),
    ("FixRequest", 36, "MalformedPolicy"),
    ("FixRequest", 37, "BadSignature"),
    ("FixRequest", 38, "OtherNamespace"),
    ("FixRequest", 39, "BadWprev"),
    ("FixRequest", 41, "ReadmitsNothing"),
    ("FixRequest", 42, "BadBound"),
    ("FixRequest", 43, "NotOwner"),
    ("FixRequest", 46, "WrongSigner"),
    ("FixRequest", 47, "TooManyKeys"),
    ("Upgrade", 32, "UnknownCritical"),
    ("RetryLater", 32, "PolicyFull"),
    ("RetryLater", 33, "BudgetSpent"),
    ("RetryLater", 34, "LanesLive"),
    ("RetryLater", 35, "ClaimsLive"),
    ("RetryLater", 36, "ReservationsOpen"),
    ("RetryLater", 38, "RefreshFirst"),
    ("FixLocal", 32, "ClaimLapsed"),
    ("FixLocal", 33, "StreamExhausted"),
    ("FixLocal", 34, "SourceUnreadable"),
    ("AskOwner", 33, "ForeignKey"),
    ("AskOwner", 34, "SchemaRefused"),
    ("AskOwner", 35, "NotInForce"),
    ("AskOwner", 36, "OutOfScope"),
    ("AskOwner", 37, "NotWriter"),
    ("AskOwner", 38, "Revoked"),
    ("AskOwner", 39, "Removed"),
];

/// A device's verdict on one held version (§4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// Valid: `writer` is the person whose key signed it (`Signer.person`, the version's `W`).
    Valid {
        /// The writer, named only on a valid version.
        writer: Name,
    },
    /// Refused, with the refusal's next step (`"AskOwner"`, `"FixRequest"`, …) and number.
    Refused {
        /// The next step, by its kind.
        next: &'static str,
        /// The reason's number within its class.
        n: u8,
    },
    /// Not decidable from what is held: fetch `want` by Name and judge again.
    Unproven {
        /// What to fetch; may be empty when a proof's fetch budget is spent.
        want: Vec<Name>,
    },
}

impl Judged {
    /// Whether it is valid.
    pub fn valid(&self) -> bool {
        matches!(self, Judged::Valid { .. })
    }

    /// Whether it is refused with `next` and `n`.
    pub fn refused(&self, next: &str, n: u8) -> bool {
        matches!(self, Judged::Refused { next: x, n: k } if *x == next && *k == n)
    }
}

/// What admitting a copy did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Authenticated and stored.
    Stored,
    /// A revoked key's policy version, kept as a tombstone.
    Tombstoned,
    /// Authenticated; only its Name is kept.
    Verified,
    /// Waiting until `want` is held.
    Pending {
        /// What it waits for.
        want: Vec<Name>,
    },
}

/// One change to a policy's content, made by its owner ([`Policy::change`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// `person` becomes a writer.
    Add(Name),
    /// `person` is removed. What they wrote stands up to each of `keep`'s versions on its
    /// stream (the cut's bound); a stream none of them is on keeps nothing.
    Remove {
        /// The person removed.
        person: Name,
        /// Versions of the person whose positions bound what stays.
        keep: Vec<Name>,
    },
    /// `person`'s standing removal is lifted, on the stream of each of `after`'s versions, from
    /// just above that version's position on (`FROM`); a stream none of them is on is lifted
    /// from its start only if the removal's cuts do not name it.
    Readmit {
        /// The person re-admitted.
        person: Name,
        /// Versions of the person after whose positions the re-admission starts.
        after: Vec<Name>,
    },
    /// `P_KEEP` (stage 4's hold proofs): forgetting a value by proofs needs `k` lower-ranked
    /// holder persons proved, each proof lasting `validity_s`; `disposable` values are
    /// forgotten with none.
    Keep {
        /// The holder persons a forget needs proved.
        k: u8,
        /// How long a proof lasts, in seconds.
        validity_s: u32,
        /// The values may be forgotten with no proof.
        disposable: bool,
    },
}

/// A data version to write ([`Policy::put`]).
#[derive(Clone, Debug)]
pub struct Write {
    /// The person whose object it is: the object's root derives from this name and `id`, so
    /// members writing one object share it.
    pub owner: Name,
    /// The object's id (also its one readable component).
    pub id: String,
    /// The policy version it is written under.
    pub policy: Name,
    /// The versions it continues.
    pub parents: Vec<Name>,
    /// The writer's lane.
    pub lane: u16,
    /// The value (inline).
    pub value: Bytes,
}

/// The heads of an object as a device shows them (§4.7).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadsRead {
    /// The head shown first (a display rule only).
    pub winner: Option<Name>,
    /// Every head, in rank order.
    pub all: Vec<Name>,
}

/// What a root device's `ratify` signed and left out (D3.9).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatifyRead {
    /// The checkpoint versions signed (the tops).
    pub checkpoints: Vec<Name>,
    /// The revoked keys' policy versions the checkpoints do not restate.
    pub not_adopted: Vec<Name>,
}

/// A policy's members as a device shows them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MembersRead {
    /// Who may write.
    pub writers: Vec<Name>,
    /// Who was removed and is not re-admitted.
    pub removed: Vec<Name>,
}

/// One device's writer authority, as the cases drive it.
#[async_trait::async_trait]
pub trait Policy: Send + Sync {
    /// The device's person: every version it writes is under this name (`W`).
    fn person(&self) -> Name;

    /// The device's key Name.
    fn key(&self) -> Name;

    /// SHA-256 of the device's raw public key: the digest streams, cuts and checkpoints name.
    fn key_digest(&self) -> [u8; 32];

    /// A new policy owned by the device's person, its object id `id`, every oid in scope,
    /// `writers` its writers. Returns its first version.
    async fn create(&self, id: &str, writers: &[Name]) -> Result<Name, Failure>;

    /// The same for a policy that is to have a list of readers, as its name says: nothing is
    /// written under it before that is there.
    async fn create_shared(&self, id: &str, writers: &[Name]) -> Result<Name, Failure>;

    /// A new version of the policy `policy` (any of its versions) over the heads this device
    /// may merge, with `edits` applied to their union. Returns it.
    async fn change(&self, policy: &Name, edits: Vec<Edit>) -> Result<Name, Failure>;

    /// Sign and store one data version, never touching the network. Returns its Name.
    async fn put(&self, write: Write) -> Result<Name, Failure>;

    /// Reserve `n` positions of the device's stream under `policy` on `lane` and sign none of
    /// them (an abandoned reservation).
    async fn abandon(&self, policy: &Name, lane: u16, n: u8) -> Result<(), Failure>;

    /// Authenticate and admit one copy.
    async fn admit(&self, wire: Bytes) -> Result<Admission, Failure>;

    /// Fetch `name` (a version Name, or any Name a verdict wants) over the network and admit it.
    async fn fetch(&self, name: &Name) -> Result<Admission, Failure>;

    /// The first-arrived copy held at a version Name.
    fn wire(&self, name: &Name) -> Result<Option<Bytes>, Failure>;

    /// The implicit digests of the copies held at a version Name, in arrival order.
    fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Failure>;

    /// The device's verdict on the version `name`.
    async fn judge(&self, name: &Name) -> Judged;

    /// The in-force heads of the policy `policy` (any of its versions).
    async fn policy_heads(&self, policy: &Name) -> Result<Vec<Name>, Failure>;

    /// The policy's members.
    async fn members(&self, policy: &Name) -> Result<MembersRead, Failure>;

    /// The heads of the object `of` (any of its versions) under the policy `policy`.
    async fn heads(&self, policy: &Name, of: &Name) -> Result<HeadsRead, Failure>;

    /// The objects (by oid: root ‖ readable; a policy by its own) of which a version became
    /// valid or stopped being valid since the last call; `None`: too many to say, or nobody
    /// has looked yet.
    fn take_changed(&self) -> Option<Vec<Name>>;

    /// The device's own person's trust context was fetched fresh now, and it judges again:
    /// heads admitted before that may be merged.
    async fn refresh(&self) -> Result<(), Failure>;

    /// The device marks `key` suspected since `since_ms` (stage 1c).
    fn mark(&self, key: &Name, since_ms: u64) -> Result<(), Failure>;

    /// The device's checkpoint of `policy` for the keys revoked together, each by its digest
    /// with its loss time in ms (D3.9).
    async fn ratify(&self, policy: &Name, keys: &[([u8; 32], u64)]) -> Result<RatifyRead, Failure>;

    /// Serve `prefix` from the device's store too.
    async fn serve(&self, prefix: &Name) -> Result<(), Failure>;

    /// The device's key signs `data` as a thief or a hostile program on it would.
    async fn copied_key_signs(
        &self,
        data: ndn_packet::encode::DataBuilder,
    ) -> Result<Bytes, Failure>;
}

/// The clock every device's validator and marks read (ms since the Unix epoch). Both go on in it: the case's virtual time, so that a day a case lets pass is one to its devices
/// too, and the host's own, so that what follows something is later than it.
pub fn now_ms() -> u64 {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    let host = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let virtually = tokio::time::Instant::now()
        .into_std()
        .saturating_duration_since(*START);
    host + virtually.as_millis() as u64
}
