//! The neutral surface the object cases (`ob1`…`ob10`, `fng1`, `fng2`, `fng4`) drive: one
//! device's store of Data kept by full name, its signed versions, and the hooks that kill,
//! cut the power of and restore the process holding them (SHAPES-DATA-CORE §13.2).
//!
//! Everything crosses as octets and names, so a case asserts what a peer could observe: the
//! bytes a name returns, which copies a name holds, what a verb refused and why. A refusal is a
//! [`Failure`] whose `next` is the refusal's next step (`"RetryLater"`, `"FixRequest"`, …) and
//! whose `kind` names its reason (`"BadDigest"`, `"Forgotten"`, …; see [`REASONS`]).
//!
//! One implementation runs them: `ndn-object` (`new_objects`), on a
//! [`CrashStore`](crate::crash_store::CrashStore) per device, serving the device's own name over
//! its node.

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;
use crate::provider::Image;

/// The reasons a refusal names, by its next step and number, as [`Failure::kind`] carries them
/// (SHAPES-DATA-CORE §13.2 "Reasons").
pub const REASONS: &[(&str, u8, &str)] = &[
    ("FixRequest", 1, "NotData"),
    ("FixRequest", 2, "Localhost"),
    ("FixRequest", 3, "BadDigest"),
    ("FixRequest", 4, "BadKind"),
    ("FixRequest", 5, "Malformed"),
    ("FixRequest", 6, "SealedId"),
    ("FixRequest", 7, "OverBounds"),
    ("Upgrade", 1, "UnknownCritical"),
    ("RetryLater", 1, "Forgotten"),
    ("RetryLater", 2, "NoAnswer"),
    ("RetryLater", 3, "Incomplete"),
    ("FixLocal", 1, "StoreRecord"),
    ("FixLocal", 2, "DamagedPiece"),
    ("FixLocal", 3, "SecondWriter"),
];

/// What inserting a Data did ([`Objects::insert`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Stored at its full name.
    New,
    /// The same octets were held: nothing written.
    Same,
    /// Other octets at a version Name: kept as evidence; `first` is the implicit digest of the
    /// copy that arrived first, which stays first.
    Equivocation {
        /// The first copy's implicit digest.
        first: [u8; 32],
    },
}

/// What admitting a version did ([`Objects::admit`], [`Objects::fetch`]), with its Name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Took {
    /// Stored.
    New(Name),
    /// Already held, the same octets.
    Same(Name),
    /// Other octets at a Name already held: kept as evidence.
    Equivocation(Name),
}

impl Took {
    /// The version's Name.
    pub fn name(&self) -> &Name {
        match self {
            Took::New(n) | Took::Same(n) | Took::Equivocation(n) => n,
        }
    }
}

/// A version to sign ([`Objects::put`]): a plain value of an object of the device's own.
#[derive(Clone, Debug)]
pub struct ObjectDraft {
    /// The object's id: its root is derived from the writer's name and this id.
    pub id: Vec<u8>,
    /// Readable name components after the root.
    pub readable: Vec<Vec<u8>>,
    /// `O_KIND`: 1 a policy (`pol`), ≥ 16 a data kind (`obj`).
    pub kind: u64,
    /// The versions it continues, by Name.
    pub parents: Vec<Name>,
    /// The policy version it is written under, by Name; `None` for a root policy.
    pub policy: Option<Name>,
    /// The writer's lane.
    pub lane: u16,
    /// The value, inline up to 1,024 octets, in pieces above.
    pub value: Bytes,
}

/// How much of a held Data a device forgets ([`Objects::forget`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForgetHow {
    /// A version's pieces; the envelope stays and is served.
    Value,
    /// That copy and its pieces.
    Whole,
}

/// What a device's objects raised ([`Objects::alerts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectAlert {
    /// One of its own versions, validly signed by its key, above what it had reserved: it was
    /// restored from an older image.
    RolledBack {
        /// The stream's policy id (root ‖ readable; the stream is keyed by the signing key's
        /// digest, this and the lane).
        pid: Name,
        /// The stream's lane.
        lane: u16,
        /// What it had reserved.
        reserved: u64,
        /// The position the version holds.
        seen: u64,
    },
    /// Two copies at one version Name.
    Equivocation {
        /// The version Name.
        name: Name,
        /// The first copy's implicit digest.
        first: [u8; 32],
        /// The other's.
        other: [u8; 32],
    },
}

/// One device's objects, as the cases drive them. The handle stays the same across a kill, a
/// power cut and a restore: each starts the device's objects again in place.
#[async_trait::async_trait]
pub trait Objects: Send + Sync {
    /// The writer's name (the device's name), every version's `W`.
    fn writer(&self) -> Name;

    /// Keep any Data by its full name; no signature is checked.
    fn insert(&self, wire: Bytes) -> Result<Kept, Failure>;

    /// The octets held at `name`: exactly those of a full name, the first-arrived copy of a bare
    /// one; `None` when nothing is held.
    fn local(&self, name: &Name) -> Result<Option<Bytes>, Failure>;

    /// The implicit digests held at `name`, in arrival order.
    fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Failure>;

    /// The full names held under `prefix`, ascending.
    fn held(&self, prefix: &Name) -> Vec<Name>;

    /// Forget the copy `name` names (a bare name: its first copy), locally.
    fn forget(&self, name: &Name, how: ForgetHow) -> Result<(), Failure>;

    /// Ask the network once for exactly `name` (and `digest` when given); stores nothing.
    async fn ask(&self, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Failure>;

    /// Sign and store one version, never touching the network. Returns its Name.
    async fn put(&self, draft: ObjectDraft) -> Result<Name, Failure>;

    /// Sign and store versions as one batch: all or none.
    async fn put_many(&self, drafts: Vec<ObjectDraft>) -> Result<Vec<Name>, Failure>;

    /// Check and store a version's octets.
    fn admit(&self, wire: Bytes) -> Result<Took, Failure>;

    /// Fetch a version's envelope by its Name over the network and admit it.
    async fn fetch(&self, version: &Name) -> Result<Took, Failure>;

    /// A version's value: from the store alone, or with `online` fetching what is missing.
    async fn value(&self, version: &Name, online: bool) -> Result<Bytes, Failure>;

    /// The alerts raised since the last call.
    fn alerts(&self) -> Vec<ObjectAlert>;

    /// Serve `prefix` too (another's name whose pieces or versions it holds), from its store.
    async fn serve(&self, prefix: &Name) -> Result<(), Failure>;

    /// A copy of the device's key signs `data` as it likes (a thief's or a hostile program's).
    async fn copied_key_signs(
        &self,
        data: ndn_packet::encode::DataBuilder,
    ) -> Result<Bytes, Failure>;

    /// Hold every flush of its store until called again with `false` (a stalled disk).
    fn hold_flush(&self, on: bool);

    /// Close cleanly: flush, then the clean record.
    async fn close(&self) -> Result<(), Failure>;

    /// The process is killed: nothing closed, every write its store accepted stays; it starts
    /// again on that store.
    async fn kill(&self) -> Result<(), Failure>;

    /// The power is cut: only what a flush covered stays; it starts again on that.
    async fn crash(&self) -> Result<(), Failure>;

    /// A copy of what its store holds durably now (a backup).
    fn image(&self) -> Image;

    /// It starts again on `image` in place of its store.
    async fn restore(&self, image: Image) -> Result<(), Failure>;
}
