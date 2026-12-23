//! The neutral surface the access cases (`ac1`…`ac14`, `ob11`…`ob13`, `po11` and the stage-4
//! half of `ndf_7`) drive: one device's access lists, sealed values and hold proofs over its
//! writer authority (SHAPES-DATA-CORE §13.4).
//!
//! It sits beside [`Policy`](crate::policy::Policy): the device's policies, versions and
//! verdicts are that handle's, and this one adds what M3 gives a person's device — the lists of
//! the policies it owns (`P_ACL`), sealing a value under the current list, opening one with its
//! person's key packet, the root device's re-key steps (RK4, RK5) and the proofs that let a
//! holder forget a payload others keep. Everything crosses as octets and names, so a case
//! asserts what the device would show; a refusal is a [`Failure`] naming its next step and the
//! reason's kind ([`REASONS`]).
//!
//! One implementation runs them: `ndn-access` over the device's `ndn-policy` and `ndn-object`
//! (`new_access`), with the person's code-3 keys in the device's own PIB
//! ([`Plan::access`](crate::world::Plan)).

use bytes::Bytes;
use ndn_heap::Name;

use crate::case::Failure;

/// The reasons stage 4 adds (SHAPES-DATA-CORE §13.4 "Reasons"), as a refusal's
/// [`Failure::kind`] carries them: ndn-security's and ndn-policy's own numbers, and
/// `ndn-access`'s 64–95.
pub const REASONS: &[(&str, u8, &str)] = &[
    ("AskOwner", 8, "NotAReader"),
    ("FixRequest", 14, "BadPoint"),
    ("FixRequest", 15, "Tampered"),
    ("RetryLater", 2, "GrantMissing"),
    ("FixRequest", 48, "NotOwnersList"),
    ("FixRequest", 49, "ListsDiffer"),
    ("AskOwner", 40, "OldList"),
    ("AskOwner", 41, "NoList"),
    ("AskOwner", 42, "PlainUnderList"),
    ("FixRequest", 64, "NotKeyPacket"),
    ("FixRequest", 65, "ListMismatch"),
    ("FixRequest", 66, "Malformed"),
    ("FixRequest", 67, "SealTampered"),
    ("FixRequest", 69, "NotForgettable"),
    ("FixRequest", 70, "RotateFirst"),
    ("Upgrade", 64, "UnknownCritical"),
    ("RetryLater", 64, "FewProofs"),
    ("RetryLater", 65, "HeadsDisagree"),
    ("RetryLater", 66, "Stale"),
    ("AskOwner", 64, "SealNotAReader"),
    ("AskOwner", 65, "NotListOwner"),
    ("AskOwner", 66, "NoAccessList"),
    ("AskOwner", 67, "Confirm"),
];

/// What a reader is offered when added (`A_FROM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Values sealed from now on.
    Now,
    /// Also the lists the held heads are sealed under.
    Current,
    /// Every earlier version of the list.
    History,
}

/// What a list change made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListChange {
    /// The list version.
    pub version: Name,
    /// The policy version naming it.
    pub policy: Name,
    /// Readers with no key packet yet, each with the refusal's next step and number.
    pub pending: Vec<(Name, &'static str, u8)>,
    /// History packets left for a later `wrap_pending`.
    pub history_pending: u32,
}

/// The readers of a policy's current lists.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadersRead {
    /// Listed by every current list.
    pub agreed: Vec<Name>,
    /// Listed by only some: for the owner to confirm.
    pub confirm: Vec<Name>,
}

/// What a sealed write came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedWrite {
    /// The version written, by Name.
    Written(Name),
    /// First contact: fetch these contexts, then write again.
    Unproven(Vec<Name>),
}

/// What opening a version came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenRead {
    /// Its plaintext.
    Value(Bytes),
    /// Fetch these first.
    Unproven(Vec<Name>),
}

/// What the device's key opener made of a key packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnwrapRead {
    /// It opened: the device holds a content key (dropped at once).
    Opened,
    /// Fetch these first.
    Unproven(Vec<Name>),
}

/// What `reissue` re-signed and left.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReissuedRead {
    /// The re-signed key packets.
    pub resigned: Vec<Name>,
    /// Key packets a revoked key signed after its bound.
    pub not_adopted: Vec<Name>,
}

/// One device's access lists, sealed values and hold proofs, as the cases drive them.
#[async_trait::async_trait]
pub trait Access: Send + Sync {
    /// The device's person.
    fn person(&self) -> Name;

    /// L1: a list for the policy `policy` (any of its versions) with `readers`.
    async fn create_list(
        &self,
        policy: &Name,
        readers: &[(Name, Reading)],
    ) -> Result<ListChange, Failure>;

    /// L2: a new list version of `policy` with exactly `readers`, a fresh content key.
    async fn change_list(
        &self,
        policy: &Name,
        readers: &[(Name, Reading)],
    ) -> Result<ListChange, Failure>;

    /// `let_go`: `person`'s removal, its cut bounded by `keep` (versions of the person whose
    /// positions bound what stays), and a list without them, in one policy change.
    async fn let_go(
        &self,
        policy: &Name,
        person: &Name,
        keep: &[Name],
    ) -> Result<ListChange, Failure>;

    /// L3, L4: the packets listed readers lack, wrapped now where their keys resolve.
    async fn wrap_pending(&self, policy: &Name) -> Result<ListChange, Failure>;

    /// L5: the readers of `policy`'s current lists.
    async fn readers(&self, policy: &Name) -> Result<ReadersRead, Failure>;

    /// L7: whether `policy`'s current list is stale.
    async fn stale(&self, policy: &Name) -> Result<bool, Failure>;

    /// L6: the prefixes the device registers for lists and key packets.
    async fn serve_prefixes(&self) -> Result<Vec<Name>, Failure>;

    /// V1: seal `plaintext` under the policy version `policy` and write it as a version of the
    /// device's person: a new object (a reserved sealed root) when `parents` is empty, else a
    /// continuation of `parents` (their root). Never touches the network.
    async fn put_sealed(
        &self,
        policy: &Name,
        parents: &[Name],
        lane: u16,
        plaintext: &[u8],
    ) -> Result<SealedWrite, Failure>;

    /// V2: the plaintext of the held version `version`.
    async fn open(&self, version: &Name) -> Result<OpenRead, Failure>;

    /// U0–U6 on the key packet held at `key_packet`.
    async fn unwrap(&self, key_packet: &Name) -> Result<UnwrapRead, Failure>;

    /// The full names the device's store holds under `prefix`, in name order.
    fn held(&self, prefix: &Name) -> Vec<Name>;

    /// How many key packets the device's opener was asked to unwrap so far (V3: one per open
    /// or seal, none kept).
    fn unwraps(&self) -> u64;

    /// The `ACL_REF` and ciphertext (nonce ‖ tag ‖ ct) of the held sealed version `version`.
    async fn sealed_parts(&self, version: &Name) -> Result<(Name, Bytes), Failure>;

    /// Write `ct` as is under `acl` as a sealed version of the device's person (a new object
    /// at a reserved root when `parents` is empty, else a continuation): ciphertext moved from
    /// elsewhere, as a hostile program on the device writes it. Returns its Name.
    async fn put_sealed_as(
        &self,
        policy: &Name,
        parents: &[Name],
        lane: u16,
        acl: &Name,
        ct: Bytes,
    ) -> Result<Name, Failure>;

    /// A device of the list's owner signs the `WRAPPED` of the held key packet `key_packet`
    /// again at the key-packet object prefix `to` (`/<O>/32=key/<lid>/<A vd>/<B>`), under the
    /// in-force policy version `policy`: a relabelled packet, as a hostile program on the
    /// owner's device makes it. Returns its Name.
    async fn relabel(&self, key_packet: &Name, to: &Name, policy: &Name) -> Result<Name, Failure>;

    /// An app holding the content key of the list version `list` (from the device's own key
    /// packet under it, unwrapped once) opens the held sealed version `version` with it.
    async fn open_with_list(&self, version: &Name, list: &Name) -> Result<Bytes, Failure>;

    /// The device's Name (`/<person>/<role>/<label>`): the `H` of hold-proof asks to it.
    fn device(&self) -> Name;

    /// Retention `KeepPolicy::Heads` on the device's store (D4.9): values no head carries may
    /// be forgotten by proofs.
    fn keep_heads(&self) -> Result<(), Failure>;

    /// HP2, HP4: ask the device `holder` over the network whether it holds `version`'s
    /// payload whole, and accept its answer as a proof.
    async fn prove(&self, version: &Name, holder: &Name) -> Result<(), Failure>;

    /// HP2 without sending: the signed ask to `holder` for `version`'s payload, kept pending
    /// here by its Name. Returns the Name (the answer's) and the Interest's wire.
    async fn ask(&self, version: &Name, holder: &Name) -> Result<(Name, Bytes), Failure>;

    /// HP4: accept `answer` to the pending ask named `ask` as a proof.
    async fn accept(&self, ask: &Name, answer: Bytes) -> Result<(), Failure>;

    /// HP3: the device's answer to the ask `ask` (a signed Interest's wire), if it answers.
    async fn answer(&self, ask: Bytes) -> Result<Option<Bytes>, Failure>;

    /// HP5: forget `version`'s payload by proofs (or as disposable).
    async fn forget(&self, version: &Name) -> Result<(), Failure>;

    /// What HP5's first conditions allow forgetting under `policy`.
    async fn forgettable(&self, policy: &Name) -> Result<Vec<Name>, Failure>;

    /// (c): the person forgets `version`'s payload by hand, whatever others hold.
    fn discard(&self, version: &Name) -> Result<(), Failure>;

    /// Whether the device holds `version`'s payload whole (never fetching).
    async fn holds_value(&self, version: &Name) -> bool;

    /// The device fetches `version`'s payload from whoever serves it.
    async fn fetch_value(&self, version: &Name) -> Result<(), Failure>;

    /// RK4: re-sign the key packets the keys (each by its digest with its loss time in ms)
    /// signed before their bound.
    async fn reissue(&self, keys: &[([u8; 32], u64)]) -> Result<ReissuedRead, Failure>;

    /// RK6's readmission (`Access::readmits`): `checkpoints` (RK3's tops, full Names) and the
    /// full Names of the `pol` and `acl` versions the keys (each by its digest with its loss
    /// time in ms) signed before their bound, for `N+1`'s cut; refused `FixRequest` 71 when
    /// they would not fit one context version.
    fn readmits(
        &self,
        keys: &[([u8; 32], u64)],
        checkpoints: &[Name],
    ) -> Result<Vec<Name>, Failure>;

    /// RK5: re-version every list the person owns, its own packet wrapped to `new_own` (a
    /// code-3 key Name whose certificate the device holds), never to a key of `revoking`.
    async fn reversion(
        &self,
        new_own: &Name,
        revoking: &[[u8; 32]],
    ) -> Result<Vec<ListChange>, Failure>;

    /// `a14`: every way `agree` is fed the key packet at `key_packet` (its ephemeral and its
    /// list version's tag key; empty, zero and random salts; empty, the KEK and tag labels and
    /// the KEK and tag infos, and their suffixes, as info): how many of its outputs open the
    /// packet's `WRAPPED` or equal its reader tag.
    async fn agree_opens(&self, key_packet: &Name) -> Result<u32, Failure>;
}
