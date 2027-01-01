//! Shared data types describing devices, counters, and storage snapshots for the
//! conformance suite's sole implementation ([`NewReference`](crate::new_reference::NewReference)).

use std::any::Any;

use ndn_heap::Name;
use ndn_sim::NodeId;

/// Type alias to the concrete data-layer harness ([`NewReference`](crate::new_reference::NewReference)).
pub type Provider = crate::new_reference::NewReference;

/// One device in a case: a person's device, or a thief's node.
#[derive(Clone, Debug)]
pub struct DeviceSpec {
    /// The person whose device it is, by namespace (`/alice`, `/home/bob`).
    pub person: Name,
    /// The device's role in the namespace when it has one between the namespace and its label
    /// (`guest` for a friend's device `/alice/guest/bob`); `None` for the person's own devices
    /// (`/alice/phone`).
    pub role: Option<String>,
    /// The device's label within the person (`laptop`, `phone`, `repo`).
    pub device: String,
    /// Its forwarder in the fabric.
    pub node: NodeId,
    /// A stranger to every other person: its node holds its own person's trust context and
    /// certificates only, until an introduction adopts another's.
    pub stranger: bool,
    /// Its person's trust context lets the person's `admin` and `member` device keys write
    /// anything under the person (SHAPES-R47 rule P; [`Plan::policies`](crate::world::Plan)),
    /// with no role's data needing a cut; otherwise it is the hierarchical one `ndn-fwd init`
    /// made before the person schema.
    pub person_writes: bool,
    /// Its person has a code-3 key (SHAPES-DATA-CORE §13.1d) its context lists, made and
    /// certified by the person's first device and granted to the others, each holding it in
    /// its own PIB ([`Plan::access`](crate::world::Plan)).
    pub person_enc: bool,
    /// Its collections are kept by the real service
    /// ([`Plan::service`](crate::world::Plan::service)).
    pub service: bool,
    /// For a self-certifying person (`/user/<hash>`), the Ed25519 secret of its genesis root:
    /// the key `person` is named from (ndn-cert's `GenesisKey`), which signs version 1 of its
    /// trust context. `None` for a person named otherwise.
    pub genesis: Option<[u8; 32]>,
    /// Its host's introductions make link grants (`IntroPolicy::grant_for` is the default);
    /// `false`: `grant_for` is zero, and the device grants no link.
    pub link_grants: bool,
    /// The persons, by namespace, whose trust context and certificates its node does not hold
    /// until it adopts them by name ([`Plan::unheld`](crate::world::Plan)).
    pub unheld: Vec<Name>,
}

impl DeviceSpec {
    /// The device's name: the person's namespace, its role if it has one, and the device label
    /// (`/alice/laptop`, `/home/bob/laptop`, `/alice/guest/bob`). Cases name a device in a seal
    /// audience by it, so a provider must use it as the device's name.
    pub fn name(&self) -> Name {
        let ns = match &self.role {
            Some(role) => self.person.clone().append(role.as_bytes()),
            None => self.person.clone(),
        };
        ns.append(self.device.as_bytes())
    }
}

/// Which node a [`Provider::node_profile`] is asked about.
#[derive(Clone, Copy, Debug)]
pub enum NodeRole<'a> {
    /// The forwarder every device links to (the network between devices).
    Hub,
    /// A device.
    Device(&'a DeviceSpec),
}

/// Counters an implementation keeps across all its devices, read before and after a case.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Signatures made, cumulative.
    pub signatures: u64,
    /// Stored copies of versions across all holders, now.
    pub copies: u64,
}

/// One device's seal-key grants, cumulative ([`Provider::grants`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    /// Epoch keys it asked others to grant it: one per epoch asked for, whatever the number of
    /// devices asked or of collections read in that epoch.
    pub asked: u64,
    /// Grants it signed for askers.
    pub answered: u64,
}

/// Which certificates of a device's key [`Provider::expire`] lets expire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certs {
    /// Every certificate of the key issued so far.
    All,
    /// Every one but the newest: the ones a renewal superseded.
    Superseded,
}

/// A copy of a device's durable storage, taken at some moment and put back later
/// ([`Provider::image`], [`Provider::restore`]). Opaque to the cases: only the harness that made
/// it opens it.
pub struct Image(Box<dyn Any + Send>);

impl Image {
    /// An image holding `stored`, whatever the harness keeps its storage as.
    pub fn new<T: Any + Send>(stored: T) -> Self {
        Image(Box::new(stored))
    }

    /// The storage an image holds, if it was made as a `T`.
    pub fn into_inner<T: Any + Send>(self) -> Result<T, Image> {
        match self.0.downcast::<T>() {
            Ok(stored) => Ok(*stored),
            Err(other) => Err(Image(other)),
        }
    }
}

impl std::fmt::Debug for Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Image(..)")
    }
}
