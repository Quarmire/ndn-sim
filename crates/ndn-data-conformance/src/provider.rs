//! How an implementation of the data-layer contract plugs into the cases.

use std::any::Any;
use std::sync::Arc;

use crate::attach::AttachRecords;
use crate::channel::Channels;
use bytes::Bytes;
use ndn_heap::{Name, Timestamp};
use ndn_security::Signer;
use ndn_sim::{Fabric, NodeId, NodeProfile};

use crate::feature::Feature;
use crate::invite::{
    GrantLog, InviteCode, InviteJoined, InviteOffer, InviteShort, InviteShortError, JoinedList,
    LinkCall,
};
use crate::spaces::{SpaceEntry, Spaces};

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
/// ([`Provider::image`], [`Provider::restore`]). Opaque to the cases: only the provider that made
/// it opens it.
pub struct Image(Box<dyn Any + Send>);

impl Image {
    /// An image holding `stored`, whatever the provider keeps its storage as.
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

/// An implementation of the data layer, as the cases drive it.
///
/// Keys, trust anchors, trust schemas and routes beyond the harness's default topology are the
/// provider's business; the cases only use the seven verbs and the hooks below.
#[async_trait::async_trait]
pub trait Provider: Send + Sync {
    /// The implementation's name, as the report shows it.
    fn name(&self) -> &str;

    /// Whether it implements `feature`. A case runs only when every feature it needs is
    /// implemented; otherwise the report names what is missing.
    fn supports(&self, feature: Feature) -> bool;

    /// The forwarder profile for a node (its engine config and data-path security). The default
    /// is a plain node with the forwarder's fail-closed default validation.
    fn node_profile(&self, role: NodeRole<'_>) -> NodeProfile {
        match role {
            NodeRole::Hub => NodeProfile::new("hub"),
            NodeRole::Device(d) => NodeProfile::new(d.name().to_string()),
        }
    }

    /// Set up what spans devices once the fabric runs and before any device attaches: keys,
    /// certificates, trust anchors on every node (`hub` included), routes. The default does
    /// nothing.
    async fn prepare(
        &self,
        fabric: &Fabric,
        hub: NodeId,
        devices: &[DeviceSpec],
    ) -> anyhow::Result<()> {
        let _ = (fabric, hub, devices);
        Ok(())
    }

    /// The spaces of `device`, on its node in `fabric`, signing with the device's own key.
    async fn attach(&self, fabric: &Fabric, device: &DeviceSpec)
    -> anyhow::Result<Arc<dyn Spaces>>;

    /// The owner reports `device` lost, and `by`, the namespace's root device, marks its key
    /// suspected since `since` (by `by`'s own clock): from now on `by`'s data layer takes no new
    /// log entry of that key — neither fetched, applied nor stored — while it keeps what it
    /// held, until the revocation is signed. A provider that cannot says so.
    async fn suspect(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        device: &DeviceSpec,
        since: Timestamp,
    ) -> anyhow::Result<()> {
        let _ = (fabric, since);
        anyhow::bail!(
            "this provider cannot make {} suspect {}'s key",
            by.name(),
            device.name()
        )
    }

    /// `by`, holding its namespace's authority, revokes `device`'s key (what `ndn-namespace`
    /// revoke does): it signs the next version of the namespace's trust context, adding a
    /// Revocation of the key and its cut, and `by`'s node adopts it. The cut is bounded by `by`'s
    /// own observation: the log entries of that key `by`'s data layer holds verified and first
    /// verified strictly before `lost` (the time the owner says the device was lost, by `by`'s
    /// clock), each bound to its bytes. Other nodes adopt the version, and can fetch what binds
    /// the cut to bytes, when [`spread`](Self::spread) reaches them. Returns the entries of the
    /// key `by` holds but left out of the cut (first verified at or after `lost`), each by its
    /// full name ending in its implicit digest, for the owner to re-admit one by one
    /// ([`readmit_name`](Self::readmit_name)). Revocation is not one of the seven verbs; it
    /// reaches the layer as a cut.
    async fn revoke(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        device: &DeviceSpec,
        lost: Timestamp,
    ) -> anyhow::Result<Vec<Name>>;

    /// `by`, holding its namespace's authority, revokes `device`'s key with a cut that lists
    /// exactly `exact` (full names) and nothing else — the policy owner's revoke flow publishes
    /// its checkpoints' names so (SHAPES-DATA-CORE §13.3 D3.9 step 4) — and `by`'s node adopts
    /// the new version; others when [`spread`](Self::spread) reaches them. A provider without
    /// signed context versions says so.
    async fn revoke_listing(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        device: &DeviceSpec,
        exact: &[Name],
    ) -> anyhow::Result<()> {
        let _ = (fabric, by, exact);
        anyhow::bail!("this provider cannot revoke {}'s key", device.name())
    }

    /// `node` follows its namespaces' trust contexts to the newest version each has signed (each
    /// version checked against the one it holds: signed by one of its anchors, newer) and
    /// adopts them, as context sync brings them to a node. A provider without signed context
    /// versions says so.
    async fn spread(&self, fabric: &Fabric, node: NodeId) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!("this provider cannot bring new trust-context versions to node {node}")
    }

    /// `by`, holding its namespace's authority, re-admits the entry `entry` of `from`'s log
    /// exactly, the one a revocation of
    /// `from`'s key left out of its cut. A provider that cannot re-admit says so.
    async fn readmit_entry(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        from: &DeviceSpec,
        entry: &SpaceEntry,
    ) -> anyhow::Result<()> {
        let _ = (fabric, from, entry);
        anyhow::bail!("this provider cannot make {} re-admit an entry", by.name())
    }

    /// `by`, holding its namespace's authority, re-admits exactly the packet `full` (a log
    /// entry's full name ending in its implicit digest, as a revocation listed it left out of the
    /// cut): it signs the next context version adding that one name to the cut of the key that
    /// signed it, and `by`'s node adopts it ([`spread`](Self::spread) brings it to the others).
    /// A provider that cannot re-admit says so.
    async fn readmit_name(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        full: &Name,
    ) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!("this provider cannot make {} re-admit {full}", by.name())
    }

    /// The stolen-key adversary: the thief takes `victim`'s device — its key and a copy of
    /// everything it stores — and from now on a data layer runs on `thief`'s node, signing with
    /// that key and writing on from the victim's own log, at any date its (skewed) clock gives.
    /// Until then the thief's node runs no data layer: a key in two places at once is the theft,
    /// not the setup. Returns the thief's spaces.
    async fn steal(
        &self,
        fabric: &Fabric,
        victim: &DeviceSpec,
        thief: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn Spaces>>;

    /// `device` renews its certificate: its namespace's authority now certifies the same key
    /// again, valid from now, and every node can find the new certificate. A provider that
    /// cannot says so.
    async fn renew(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!("this provider cannot renew {}'s certificate", device.name())
    }

    /// `which` certificates of `device`'s key expire: every node, and the device itself, holds
    /// each of them only with a validity period that ended before now by the host's clock (the
    /// clock validators read). For [`end_keys`](Self::end_keys), the key's authority ended now,
    /// in the case's time: what its devices verified before this call came before its end. A
    /// provider that cannot says so.
    async fn expire(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        which: Certs,
    ) -> anyhow::Result<()> {
        let _ = (fabric, which);
        anyhow::bail!(
            "this provider cannot let {}'s certificates expire",
            device.name()
        )
    }

    /// `by`, the root device of its namespace and able to sign unattended, ends the keys whose
    /// authority over data ended without a revocation (what the root does for a lapsed guest
    /// certificate or a replaced key): for each such key of its namespace it signs a
    /// revoke-with-cut, the cut bounded by what `by`'s data layer first verified before the key's
    /// end (its certificate's NotAfter, a replacement's enrollment), and `by`'s node adopts it.
    /// Returns the keys it ended. A provider that cannot says so.
    async fn end_keys(&self, fabric: &Fabric, by: &DeviceSpec) -> anyhow::Result<Vec<Name>> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot make {} end the lapsed keys of {}",
            by.name(),
            by.person
        )
    }

    /// `device`'s data layer stops (its host shuts it down): it serves, syncs and adopts nothing
    /// until [`restart`](Self::restart), and keeps what it stored. A provider that cannot says
    /// so.
    async fn stop(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!("this provider cannot stop {}'s data layer", device.name())
    }

    /// `device`'s data layer, stopped ([`stop`](Self::stop)), starts again on what it stored,
    /// with the same key, judging what it restores against the trust context its node holds
    /// now. Returns the new data layer. A provider that cannot says so.
    async fn restart(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn Spaces>> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot restart {}'s data layer",
            device.name()
        )
    }

    /// `by`, holding its namespace's authority, makes a recovery kit: the next context version
    /// adds the kit's key as a recovery anchor, and `by`'s node adopts it. A provider that
    /// cannot says so.
    async fn recovery_kit(&self, fabric: &Fabric, by: &DeviceSpec) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot make a recovery kit for {}'s namespace",
            by.person
        )
    }

    /// `by`'s namespace root was compromised; `by` recovers the namespace with its recovery kit
    /// (what `ndn-namespace` recover with a compromised old root does): the kit signs the next
    /// version (a new root, the old root removed and revoked, every revocation and cut carried,
    /// each key revoked with a cut certified again by the new root), and the new root signs
    /// the one after it. `by`'s node adopts both; the new root is the namespace's authority from
    /// then on. A provider that cannot recover says so.
    async fn recover(&self, fabric: &Fabric, by: &DeviceSpec) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot recover {}'s namespace with a recovery kit",
            by.person
        )
    }

    /// The implementation's counters now.
    fn tally(&self) -> Tally;

    /// The signatures `device`'s data layer has made, cumulative: what a constrained producer
    /// pays in signing.
    fn signed_by(&self, device: &DeviceSpec) -> u64;

    /// The seal-key grants `device`'s data layer has asked for and answered, cumulative.
    fn grants(&self, device: &DeviceSpec) -> Grants;

    /// The octets of the pieces `device` stores under `prefix`: of a collection, every piece (a
    /// log entry of any writer about the collection, or a chunk or manifest node of such an
    /// entry); of a version's name, its log entry and its chunks and manifest nodes.
    fn stored(&self, device: &DeviceSpec, prefix: &Name) -> u64;

    /// How many pieces of the version named `version` (its chunks and manifest nodes, not its
    /// log entry) `device` stores: whether it fetched the payload, not just the signed record.
    fn pieces_stored(&self, device: &DeviceSpec, version: &Name) -> u64;

    /// `by`, a device of the space's owner that signs its members records, makes a one-use
    /// offer of `space` (`offer`) and returns its code. A refusal carries an
    /// [`InviteFailure`](crate::invite::InviteFailure) as its source. A provider without
    /// introductions says so.
    async fn offer(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        space: &Name,
        offer: InviteOffer,
    ) -> anyhow::Result<InviteCode> {
        let _ = (fabric, space, offer);
        anyhow::bail!(
            "this provider cannot make {} offer a space by a code",
            by.name()
        )
    }

    /// `by`, the device that made the offer `offer`, closes it (`close_offer`): the
    /// offer admits no one new afterwards, and still answers a retry of the writer it admitted
    /// until it expires. A refusal carries an [`InviteFailure`](crate::invite::InviteFailure)
    /// as its source. A provider without introductions says so.
    async fn close_offer(
        &self,
        fabric: &Fabric,
        by: &DeviceSpec,
        offer: &Name,
    ) -> anyhow::Result<()> {
        let _ = (fabric, offer);
        anyhow::bail!("this provider cannot make {} close an offer", by.name())
    }

    /// What `device`'s host was told of its link grants (`grant`, `departure`, `revoke_grant`,
    /// in order, across restarts of its layer) and what its layer lists as in force now. A
    /// provider without introductions says so.
    async fn link_grants(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<GrantLog> {
        let _ = fabric;
        anyhow::bail!("this provider cannot tell {}'s link grants", device.name())
    }

    /// The spaces `device`'s layer lists as joined (for each live mirror entry the record in
    /// force still lists it in: the inviter, the owner, its own role and the other writers'
    /// namespaces) and the generation of that list. A provider without introductions says so.
    async fn joined_folders(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<JoinedList> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot list {}'s joined folders",
            device.name()
        )
    }

    /// The public-key digest of `device`'s own key: what a link's handshake proves, and the key a
    /// grant to that device names. A provider without introductions says so.
    async fn link_key(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<[u8; 32]> {
        let _ = fabric;
        anyhow::bail!("this provider cannot tell {}'s link key", device.name())
    }

    /// What `device`'s host was asked of its link layer in introductions (`dial_first`, `dial`,
    /// `undial`), in order, across restarts of its layer: the host has no real link, so each
    /// dial answers at once for a device at the address (or key) it dials. A provider without
    /// introductions says so.
    async fn link_calls(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Vec<LinkCall>> {
        let _ = fabric;
        anyhow::bail!("this provider cannot tell {}'s link calls", device.name())
    }

    /// Fault injection: `device`'s node fetches now, fresh, the packet answering `prefix`
    /// (CanBePrefix), and from then on answers every Interest under `prefix` that the device's
    /// own layer (or any other face of the node) sends, with that packet **altered**: its last
    /// octet, the last octet of its signature, flipped. It stands for whoever answers at a first
    /// contact's address: it serves the device what it likes. The genuine copy it fetched sits
    /// in the caches of the forwarders it crossed; the caller empties them. A provider that
    /// cannot inject it says so.
    async fn replay_altered(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        prefix: &Name,
    ) -> anyhow::Result<()> {
        let _ = fabric;
        anyhow::bail!(
            "this provider cannot make {} answer {prefix} with an altered packet",
            device.name()
        )
    }

    /// `device`, a person let go of `space`, takes the members record `record` its inviter's
    /// link layer named to it (`take_departure`): fetched and taken as any held record,
    /// so `device`'s own members of the space no longer list it. `from` is the device that told
    /// it: the peer of the link the notice came over, whose certificate the link layer
    /// validated; only a device under the space's namespace lets a member go of it, so a notice
    /// from another is refused. A refusal carries an
    /// [`InviteFailure`](crate::invite::InviteFailure) as its source. A provider without
    /// introductions says so.
    async fn take_departure(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        from: &DeviceSpec,
        space: &Name,
        record: &Name,
    ) -> anyhow::Result<()> {
        let _ = (fabric, from, space, record);
        anyhow::bail!(
            "this provider cannot make {} take a departure",
            device.name()
        )
    }

    /// `device`'s host adopts the namespace the anchor link `link` (an `ndn-trust://anchor`
    /// URI) names, as `ndn-ctl adopt` adopts one: a link carrying the namespace's signed trust
    /// context is checked against it; a self-certifying namespace (`/user/<hash>`) may be named
    /// alone, its versions then fetched by name and version 1 checked as its genesis (signed by
    /// the key the name hashes). Once adopted, `device`'s node validates the namespace and
    /// carries and routes its sync group. A refusal carries ndn-cert's
    /// [`AdoptError`](ndn_cert::AdoptError) as its source (`downcast_ref`). A provider that
    /// cannot adopt anchor links says so.
    async fn adopt(&self, fabric: &Fabric, device: &DeviceSpec, link: &str) -> anyhow::Result<()> {
        let _ = (fabric, link);
        anyhow::bail!(
            "this provider cannot make {}'s host adopt an anchor link",
            device.name()
        )
    }

    /// What `at`'s forwarder — its node's validator, the one that judges every packet the node
    /// forwards — says of the packet `from`'s data layer stores under `name`: `Ok(())` when it
    /// accepts it, else why not (the validator's refusal). A namespace a data layer adopted for
    /// judging one folder's data alone stays refused here. A provider that cannot ask says so.
    async fn forwarder_verdict(
        &self,
        fabric: &Fabric,
        at: &DeviceSpec,
        from: &DeviceSpec,
        name: &Name,
    ) -> anyhow::Result<Result<(), String>> {
        let _ = (fabric, from, name);
        anyhow::bail!(
            "this provider cannot ask {}'s forwarder for its verdict on a packet",
            at.name()
        )
    }

    /// `device` joins the space a code offers, given only the code (its link, its words or its
    /// short line): its host adopts the inviter's anchor on its node when the answer comes. A
    /// refusal carries an [`InviteFailure`](crate::invite::InviteFailure) as its source
    /// (`downcast_ref`). A provider without introductions says so.
    async fn join(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        code: &str,
    ) -> anyhow::Result<InviteJoined> {
        let _ = (fabric, code);
        anyhow::bail!(
            "this provider cannot make {} join a space by a code",
            device.name()
        )
    }

    /// `device`'s host ends the grant of `key` for `space` (the host's `end_grant_in`): what its
    /// layer lists for that key and space is dropped, whichever kind of entry it is (an
    /// inviter's or a mirror's), and no other space's; the host is told nothing and no
    /// departure is made. Returns whether there was an entry to end. A provider without
    /// introductions says so.
    async fn end_grant_in(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        key: &[u8; 32],
        space: &Name,
    ) -> anyhow::Result<bool> {
        let _ = (fabric, key, space);
        anyhow::bail!("this provider cannot make {} end a grant", device.name())
    }

    /// `device`'s host ends every grant of `key` (the host's `end_grant`), every space and both
    /// kinds of entry; as [`end_grant_in`](Self::end_grant_in) otherwise. Returns whether there
    /// was an entry to end. A provider without introductions says so.
    async fn end_grant(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        key: &[u8; 32],
    ) -> anyhow::Result<bool> {
        let _ = (fabric, key);
        anyhow::bail!("this provider cannot make {} end a grant", device.name())
    }

    /// What the short code `line` reads as: every word on the list, the checksum over the
    /// device's name and the address matching. Pure: it asks no device. A provider without
    /// introductions says so.
    fn short_read(&self, line: &str) -> Result<InviteShort, InviteShortError> {
        Err(InviteShortError {
            fault: crate::invite::ShortFault::Other,
            text: format!("this provider reads no short code: {line}"),
        })
    }

    /// The line a short code is written as: the inverse of [`short_read`](Self::short_read). A
    /// provider without introductions says so.
    fn short_write(&self, short: &InviteShort) -> Result<String, InviteShortError> {
        Err(InviteShortError {
            fault: crate::invite::ShortFault::Other,
            text: format!("this provider writes no short code for {}", short.device),
        })
    }

    /// `device`'s live channels, over its node's forwarder: the node's frames leave through the
    /// forwarder's side table and the frames routed to it come back through it. Attached once;
    /// asked again it answers the same. A provider without channels ([`Feature::Channels`])
    /// says so.
    async fn channels(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn Channels>> {
        let _ = fabric;
        anyhow::bail!("this provider has no channels on {}", device.name())
    }

    /// `device`'s objects: `ndn-object`'s store and versions on its node, signing with the
    /// device's own key and serving the device's name. Started once; asked again it answers the
    /// same handle. A provider without them ([`Feature::Objects`]) says so.
    async fn objects(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::objects::Objects>> {
        let _ = fabric;
        anyhow::bail!("this provider has no objects on {}", device.name())
    }

    /// `device`'s writer authority: `ndn-policy` over its own `ndn-object` store on its node,
    /// signing with the device's key as its person and authenticating through its node's
    /// validator. Started once; asked again it answers the same handle. A provider without it
    /// ([`Feature::Policy`]) says so.
    async fn policy(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::policy::Policy>> {
        let _ = fabric;
        anyhow::bail!("this provider has no writer authority on {}", device.name())
    }

    /// `device`'s access (`ndn-access` over its writer authority, its person keys in its own
    /// PIB): planned with code-3 keys ([`Plan::access`](crate::world::Plan)). Started once;
    /// asked again it answers the same handle. A provider without it ([`Feature::Access`])
    /// says so.
    async fn access(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::access::Access>> {
        let _ = fabric;
        anyhow::bail!("this provider has no access on {}", device.name())
    }

    /// `device`'s notices (`ndn-notice` over its writer authority). Started once; asked again it
    /// answers the same handle. A provider without it ([`Feature::Notices`]) says so.
    async fn notices(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::notices::Notices>> {
        let _ = fabric;
        anyhow::bail!("this provider has no notices on {}", device.name())
    }

    /// `device`'s live data (`ndn-channel` over its writer authority, access and notices), planned
    /// with code-3 keys ([`Plan::access`](crate::world::Plan)). Started once; asked again it
    /// answers the same handle. A provider without it ([`Feature::Live`]) says so.
    async fn live(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::live::Live>> {
        let _ = fabric;
        anyhow::bail!("this provider has no live data on {}", device.name())
    }

    /// `device`'s codes and joins (`ndn-join` over its writer authority, access and notices),
    /// planned with code-3 keys ([`Plan::access`](crate::world::Plan)). Started once; asked again
    /// it answers the same handle. A provider without it ([`Feature::Join`]) says so.
    async fn joins(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
    ) -> anyhow::Result<Arc<dyn crate::join::Joining>> {
        let _ = fabric;
        anyhow::bail!("this provider has no codes and joins on {}", device.name())
    }

    /// What a power cut would leave now of `device`'s writer authority and notices.
    async fn policy_image(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<Image> {
        let _ = fabric;
        anyhow::bail!("this provider has no writer authority on {}", device.name())
    }

    /// `device`'s writer authority, access and notices are killed and start again on `image`, or
    /// on what every write that returned left. Handles from before are of the dead process.
    async fn restart_policy(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        image: Option<Image>,
    ) -> anyhow::Result<()> {
        let _ = (fabric, image);
        anyhow::bail!("this provider has no writer authority on {}", device.name())
    }

    /// RK2: `by`, its namespace's root device, makes and certifies a new code-3 key of its
    /// person that no context version lists yet; the next version revoking a device lists it.
    /// Answers its Name. A provider without it ([`Feature::Access`]) says so.
    async fn rotate_enc(&self, by: &DeviceSpec) -> anyhow::Result<Name> {
        anyhow::bail!("this provider cannot rotate {}'s person key", by.name())
    }

    /// The codec of the records that cross an attach link (`ndn-rs` docs/specs/heap.md §16): it
    /// needs no device and no node, since a record is octets. A provider without it
    /// ([`Feature::AttachRecords`]) says so.
    fn attach_records(&self) -> anyhow::Result<Arc<dyn AttachRecords>> {
        anyhow::bail!("this provider has no attach records")
    }

    /// The pairing code's derivations and its records' codec (SHAPES-R2R3 §4): no device and no
    /// node. A provider without it ([`Feature::PairRecords`]) says so.
    fn pair_records(&self) -> anyhow::Result<Arc<dyn crate::pair::PairRecords>> {
        anyhow::bail!("this provider has no pairing records")
    }

    /// `device`'s own signing key, as a hostile program on the device holds it: it signs
    /// whatever it is given, past every gate. A provider that cannot hand it out says so.
    fn signer(&self, device: &DeviceSpec) -> anyhow::Result<Arc<dyn Signer>> {
        anyhow::bail!("this provider cannot hand out {}'s key", device.name())
    }

    /// The name of every packet `device`'s data layer stores, in name order. A provider that
    /// cannot list its store says so.
    fn stored_names(&self, device: &DeviceSpec) -> anyhow::Result<Vec<Name>> {
        anyhow::bail!("this provider cannot list what {} stores", device.name())
    }

    /// `device`, a copy of a key (a thief's node after [`steal`](Self::steal)), signs `bytes` at
    /// `path` of `space` as its log's entry number `seq`, exactly: other bytes at the very name
    /// of an entry another copy of the key signed. Returns the signed entry. A provider whose
    /// device writes at its own next seq answers an error when that is not `seq`.
    ///
    /// The entry is encoded and signed with the device's key at
    /// `seq` (the public `wire` module) and applied by the device as its own, bypassing the
    /// head it holds.
    async fn sign_at(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        space: &Name,
        path: &Name,
        bytes: Bytes,
        seq: u64,
    ) -> anyhow::Result<SpaceEntry> {
        let _ = (fabric, space, path, bytes, seq);
        anyhow::bail!("this provider cannot make {} sign at a seq", device.name())
    }

    /// `device` crashes: its process dies with no clean close. What its store held at the last
    /// flush that returned stays; whatever was only in memory is lost. It runs nothing until a
    /// [`restore`](Self::restore) or [`restart`](Self::restart) starts it on that store, which
    /// returns the new spaces.
    ///
    /// `ndn-heap`: takes the crash store's image at the last returned `sync`, drops the node,
    /// starts a node on the image.
    async fn crash(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<Arc<dyn Spaces>> {
        let _ = fabric;
        anyhow::bail!("this provider cannot crash {}", device.name())
    }

    /// A copy of what `device`'s store holds now (what a backup or a cloned disk would hold), for
    /// [`restore`](Self::restore) to put back later.
    ///
    /// `ndn-heap`: the crash store's durable contents.
    async fn image(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<Image> {
        let _ = fabric;
        anyhow::bail!("this provider cannot image {}'s store", device.name())
    }

    /// `device` stops and starts again on `image` in place of its store (restored from a backup,
    /// offline): it holds less of its own log than it signed. Returns the new spaces.
    ///
    /// `ndn-heap`: drops the node, starts one on a store holding `image`.
    async fn restore(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        image: Image,
    ) -> anyhow::Result<Arc<dyn Spaces>> {
        let _ = (fabric, image);
        anyhow::bail!("this provider cannot restore {}'s store", device.name())
    }

    /// With `on`, `device`'s store accepts writes but its flush does not return until it is
    /// called again with `on == false` (a disk that is slow or full): what the device wrote since
    /// is in memory only. Lets a case hold the moment between a write and its flush open.
    ///
    /// `ndn-heap`: the `Held` store gate.
    async fn block_flush(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        on: bool,
    ) -> anyhow::Result<()> {
        let _ = (fabric, on);
        anyhow::bail!("this provider cannot hold {}'s flush", device.name())
    }

    /// `device`'s process is killed (SIGKILL), not its power cut: it runs nothing more and closes
    /// nothing, but everything its store accepted stays, written and not yet flushed alike (the
    /// operating system holds a killed process's writes). It starts again on that store, which
    /// returns the new spaces. [`crash`](Self::crash) is the power cut: it keeps only what a
    /// flush covered.
    ///
    /// `ndn-heap`: drops the node with no close and starts a node on the crash store's live
    /// contents.
    async fn kill(&self, fabric: &Fabric, device: &DeviceSpec) -> anyhow::Result<Arc<dyn Spaces>> {
        let _ = fabric;
        anyhow::bail!("this provider cannot kill {}", device.name())
    }

    /// With `Some(reason)`, `device`'s store fails every flush from now on, for good, with
    /// `reason` as the disk's own words (a disk that is full or dead); with `None` it flushes
    /// again. What the device wrote is accepted by the store as before. The failing disk, where
    /// [`block_flush`](Self::block_flush) is a slow one.
    ///
    /// `ndn-heap`: the crash store's `fail_syncs`.
    async fn fail_flush(
        &self,
        fabric: &Fabric,
        device: &DeviceSpec,
        reason: Option<&str>,
    ) -> anyhow::Result<()> {
        let _ = (fabric, reason);
        anyhow::bail!("this provider cannot fail {}'s flush", device.name())
    }
}
