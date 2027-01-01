//! `Simulation` (builder) + `RunningSimulation` (`Fabric`) — multi-node in-process NDN networks
//! of real `ForwarderEngine`s on a pluggable [`SimKernel`].
//!
//! Supports:
//! - Named nodes, named links, and named apps (`NodeId`, `LinkId`, `AppId` + string lookup),
//! - Multiple parallel links between any pair of nodes,
//! - Multiple named radio media per fabric and multiple radio faces per node,
//! - Full `ndn-fwd` config boot (UDP listeners/peers, TCP peers, multicast groups),
//! - Unified bounded ring-buffered [`TraceLog`] wired into every engine, link, and radio bus.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use ndn_engine::ForwarderEngine;
use ndn_engine::builder::{EngineBuilder, EngineConfig};
use ndn_engine::engine::ShutdownHandle;
use ndn_packet::Name;
use ndn_transport::FaceId;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::app::{AppHandle, AppId, AppSpec};
use crate::kernel::{SimKernel, WallClockKernel};
use crate::medium::{InterferenceModel, NoInterference, PerfectPropagation, PropagationModel};
use crate::profile::NodeProfile;
use crate::radio::{RadioBus, SimRadioFace};
use crate::sim_face::LinkState;
use crate::sim_link::{FaceProfile, LinkConfig, SimLink};
use crate::trace::{
    DEFAULT_TRACE_CAPACITY, ExplainReport, FabricSnapshot, LinkMetrics, NodeMetrics,
    TraceCsObserver, TraceFaceSink, TraceKind, TraceLog,
};
use crate::world::World;

/// Default radio medium name used by single-medium helper methods.
pub const DEFAULT_MEDIUM: &str = "default";

/// Opaque, stable handle to a node in the fabric.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct NodeId(pub usize);

impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "node#{}", self.0)
    }
}

/// Opaque, stable handle to a bidirectional simulated link in the fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkId(pub usize);

impl std::fmt::Display for LinkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "link#{}", self.0)
    }
}

/// Summary of one node in a [`TopologySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub id: NodeId,
    pub label: String,
}

/// Summary of one directed link endpoint in a [`TopologySnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub link_id: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub from: NodeId,
    pub to: NodeId,
    pub face: u64,
}

/// Point-in-time graph of nodes and links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub nodes: Vec<NodeInfo>,
    pub links: Vec<LinkInfo>,
}

struct PendingLink {
    id: LinkId,
    name: Option<String>,
    a: NodeId,
    b: NodeId,
    profile: FaceProfile,
}

enum RouteTarget {
    Peer(NodeId),
    Link(LinkId),
}

struct PendingRoute {
    node: NodeId,
    prefix: Name,
    target: RouteTarget,
    cost: u32,
}

struct PendingStrategy {
    node: NodeId,
    prefix: Name,
    strategy: String,
}

struct PendingMedium {
    propagation: Arc<dyn PropagationModel>,
    interference: Option<Arc<dyn InterferenceModel>>,
    seed: u64,
}

struct PendingRadioNode {
    node: NodeId,
    medium: String,
}

struct PendingRadioRoute {
    node: NodeId,
    medium: String,
    prefix: Name,
}

struct PendingApp {
    node: NodeId,
    name: Option<String>,
    spec: AppSpec,
}

/// Builder for an initial fabric topology. Register nodes / links / media / routes / apps, then
/// call [`start`](Self::start) to instantiate everything on the [`SimKernel`].
pub struct Simulation {
    profiles: Vec<NodeProfile>,
    links: Vec<PendingLink>,
    routes: Vec<PendingRoute>,
    channel_buffer: usize,
    kernel: Arc<dyn SimKernel>,
    world: Option<Arc<World>>,
    media: HashMap<String, PendingMedium>,
    radio_nodes: Vec<PendingRadioNode>,
    radio_routes: Vec<PendingRadioRoute>,
    pending_apps: Vec<PendingApp>,
    strategies: Vec<PendingStrategy>,
    seed: u64,
    prefix_accounting: Option<usize>,
    trace_capacity: usize,
    configured: Vec<crate::config_boot::ConfiguredNode>,
    peer_link: FaceProfile,
    broadcast_counter: usize,
}

impl Default for Simulation {
    fn default() -> Self {
        Self::new()
    }
}

impl Simulation {
    pub fn new() -> Self {
        Self {
            profiles: Vec::new(),
            links: Vec::new(),
            routes: Vec::new(),
            channel_buffer: 256,
            kernel: Arc::new(WallClockKernel::new()),
            world: None,
            media: HashMap::new(),
            radio_nodes: Vec::new(),
            radio_routes: Vec::new(),
            pending_apps: Vec::new(),
            strategies: Vec::new(),
            seed: 0,
            prefix_accounting: None,
            trace_capacity: DEFAULT_TRACE_CAPACITY,
            configured: Vec::new(),
            peer_link: FaceProfile::udp(),
            broadcast_counter: 0,
        }
    }

    /// Configure the ring-buffer capacity of the fabric's [`TraceLog`] (default 16,384 events).
    pub fn with_trace_capacity(mut self, capacity: usize) -> Self {
        self.trace_capacity = capacity.max(1);
        self
    }

    /// Enable name-aware per-prefix accounting on wired/UDP links (grouping names to
    /// `max_components` components). Read via [`RunningSimulation::prefix_stats`].
    pub fn with_prefix_accounting(mut self, max_components: usize) -> Self {
        self.prefix_accounting = Some(max_components.max(1));
        self
    }

    /// Set the world seed — perturbs every simulated face's loss/jitter RNG and radio erasure RNG.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Run on a specific [`SimKernel`] (default: [`WallClockKernel`]).
    pub fn kernel(mut self, kernel: Arc<dyn SimKernel>) -> Self {
        self.kernel = kernel;
        self
    }

    /// Attach a spatial [`World`].
    pub fn world(mut self, world: World) -> Self {
        self.world = Some(Arc::new(world));
        self
    }

    /// Set the per-face receive channel buffer depth (default: 256).
    pub fn channel_buffer(mut self, size: usize) -> Self {
        self.channel_buffer = size;
        self
    }

    /// Declare an app to spawn on `node` at [`start`](Self::start).
    pub fn add_app(&mut self, node: NodeId, app: AppSpec) {
        self.pending_apps.push(PendingApp {
            node,
            name: None,
            spec: app,
        });
    }

    /// Declare a named app to spawn on `node` at [`start`](Self::start).
    pub fn add_named_app(&mut self, name: impl Into<String>, node: NodeId, app: AppSpec) {
        self.pending_apps.push(PendingApp {
            node,
            name: Some(name.into()),
            spec: app,
        });
    }

    /// Register a named shared radio medium (`name`, propagation model, optional interference
    /// model, erasure seed). Multiple media can coexist in one simulation (e.g., `"wifi"`,
    /// `"lora"`, `"ble"`).
    pub fn add_radio_medium(
        &mut self,
        name: impl Into<String>,
        propagation: Arc<dyn PropagationModel>,
        interference: Option<Arc<dyn InterferenceModel>>,
        seed: u64,
    ) -> &mut Self {
        self.media.insert(
            name.into(),
            PendingMedium {
                propagation,
                interference,
                seed,
            },
        );
        self
    }

    /// Enable the default (`"default"`) shared radio medium.
    pub fn with_radio_medium(mut self, propagation: Arc<dyn PropagationModel>, seed: u64) -> Self {
        let existing_interference = self
            .media
            .get(DEFAULT_MEDIUM)
            .and_then(|m| m.interference.clone());
        self.media.insert(
            DEFAULT_MEDIUM.to_string(),
            PendingMedium {
                propagation,
                interference: existing_interference,
                seed,
            },
        );
        self
    }

    /// Override the `"default"` radio medium's collision model.
    pub fn with_radio_interference(mut self, interference: Arc<dyn InterferenceModel>) -> Self {
        if let Some(m) = self.media.get_mut(DEFAULT_MEDIUM) {
            m.interference = Some(interference);
        } else {
            self.media.insert(
                DEFAULT_MEDIUM.to_string(),
                PendingMedium {
                    propagation: Arc::new(PerfectPropagation::default()),
                    interference: Some(interference),
                    seed: self.seed,
                },
            );
        }
        self
    }

    /// Opt out of contention on the `"default"` radio medium (`NoInterference`).
    pub fn without_radio_interference(self) -> Self {
        self.with_radio_interference(Arc::new(NoInterference))
    }

    /// Attach an existing `node` to a named radio `medium` at `position`. A single node may attach
    /// to multiple distinct media (multi-radio nodes).
    pub fn attach_radio(
        &mut self,
        node: NodeId,
        medium: impl Into<String>,
        position: crate::world::Position,
    ) {
        self.ensure_world().place(node, position);
        self.radio_nodes.push(PendingRadioNode {
            node,
            medium: medium.into(),
        });
    }

    /// Add a node at `position` attached to the `"default"` radio medium.
    pub fn add_radio_node(
        &mut self,
        config: EngineConfig,
        position: crate::world::Position,
    ) -> NodeId {
        let id = self.add_node(config);
        self.attach_radio(id, DEFAULT_MEDIUM, position);
        id
    }

    /// Add a named node at `position` attached to the `"default"` radio medium.
    pub fn add_named_radio_node(
        &mut self,
        label: impl Into<String>,
        config: EngineConfig,
        position: crate::world::Position,
    ) -> NodeId {
        let id = self.add_named_node(label, config);
        self.attach_radio(id, DEFAULT_MEDIUM, position);
        id
    }

    /// Declare a broadcast route for `prefix` over `node`'s `"default"` radio face.
    pub fn add_radio_route(&mut self, node: NodeId, prefix: &str) {
        self.add_radio_route_on(node, DEFAULT_MEDIUM, prefix);
    }

    /// Declare a broadcast route for `prefix` over `node`'s radio face on `medium`.
    pub fn add_radio_route_on(&mut self, node: NodeId, medium: impl Into<String>, prefix: &str) {
        self.radio_routes.push(PendingRadioRoute {
            node,
            medium: medium.into(),
            prefix: Name::from_str(prefix).expect("valid NDN name"),
        });
    }

    /// Put `members` on a genuinely **collision-free** multi-access broadcast segment
    /// (`PerfectPropagation` + explicit `NoInterference`). May safely coexist with geometric
    /// radio media in the same simulation.
    pub fn broadcast_segment(&mut self, members: &[NodeId], prefix: &str) {
        let medium = if !self.radio_nodes.iter().any(|r| r.medium == DEFAULT_MEDIUM) {
            DEFAULT_MEDIUM.to_string()
        } else {
            let n = self.broadcast_counter;
            self.broadcast_counter += 1;
            format!("broadcast-{n}")
        };
        self.media.insert(
            medium.clone(),
            PendingMedium {
                propagation: Arc::new(PerfectPropagation::default()),
                interference: Some(Arc::new(NoInterference)),
                seed: self.seed,
            },
        );
        let world = self.ensure_world();
        for (i, &member) in members.iter().enumerate() {
            let pos = crate::world::Position::xy(i as f64, 0.0);
            world.place(member, pos);
            self.radio_nodes.push(PendingRadioNode {
                node: member,
                medium: medium.clone(),
            });
            if !prefix.is_empty() {
                self.add_radio_route_on(member, medium.clone(), prefix);
            }
        }
    }

    fn ensure_world(&mut self) -> Arc<World> {
        Arc::clone(self.world.get_or_insert_with(|| Arc::new(World::new())))
    }

    /// Place a node at a fixed world position.
    pub fn place_node(&mut self, node: NodeId, position: crate::world::Position) {
        self.ensure_world().place(node, position);
    }

    /// Give a node a mobility model declaratively.
    pub fn set_node_mobility(&mut self, node: NodeId, model: Arc<dyn crate::world::MobilityModel>) {
        self.ensure_world().set_mobility(node, model);
    }

    /// Set the spatial world's RF environment (obstacles / attenuation).
    pub fn set_environment(&mut self, env: Arc<dyn crate::world::Environment>) {
        self.ensure_world().set_environment(env);
    }

    /// Add a forwarding node from an engine config (label auto-assigned).
    pub fn add_node(&mut self, config: EngineConfig) -> NodeId {
        let id = NodeId(self.profiles.len());
        self.profiles
            .push(NodeProfile::new(format!("node#{}", id.0)).with_config(config));
        id
    }

    /// Add a forwarding node with an explicit human label.
    pub fn add_named_node(&mut self, label: impl Into<String>, config: EngineConfig) -> NodeId {
        let id = NodeId(self.profiles.len());
        self.profiles
            .push(NodeProfile::new(label).with_config(config));
        id
    }

    /// Add a forwarding node from a [`NodeProfile`].
    pub fn add_node_profile(&mut self, profile: NodeProfile) -> NodeId {
        let id = NodeId(self.profiles.len());
        self.profiles.push(profile);
        id
    }

    /// Add a forwarding node whose [`EngineBuilder`] is customized by `customize` right before
    /// `build()` (e.g., to install `ndn-agent` security, suspect marks, replay guards, or custom
    /// validators while keeping `Simulation`'s `VirtualKernel` clock, `TraceLog`, links, and
    /// fault hooks).
    pub fn add_node_with_builder(
        &mut self,
        label: impl Into<String>,
        config: EngineConfig,
        customize: impl FnOnce(EngineBuilder) -> EngineBuilder + Send + 'static,
    ) -> NodeId {
        self.add_node_profile(
            NodeProfile::new(label)
                .with_config(config)
                .with_builder_hook(customize),
        )
    }

    /// Attach an already-built external [`ForwarderEngine`] (for instance created by
    /// `ndn-agent`'s `Person` / `NdnNode` on the simulation's kernel runtime) into this
    /// simulation's links, radio media, `partition()`, `hold_link()`, and `TraceLog`.
    pub fn add_external_engine(
        &mut self,
        label: impl Into<String>,
        engine: ForwarderEngine,
        cancel: CancellationToken,
    ) -> NodeId {
        self.add_node_profile(NodeProfile::external(label, engine, cancel))
    }

    /// Give `node` a wall clock skew (adjustable live via [`RunningSimulation::set_clock_skew`]).
    pub fn set_clock_skew(&mut self, node: NodeId, skew: crate::ClockSkew) {
        self.profiles[node.0].clock_skew = Some(skew);
    }

    /// Add a node booted from an `ndn-fwd` [`ForwarderConfig`](ndn_config::ForwarderConfig).
    /// Supports UDP listeners/peers, TCP peers, multicast groups, `[[route]]`, `[[strategy]]`,
    /// and `[security]`/`[cs]` data-path settings.
    pub fn add_node_from_config(
        &mut self,
        label: impl Into<String>,
        cfg: ndn_config::ForwarderConfig,
        addr: std::net::IpAddr,
    ) -> NodeId {
        let id = self.add_node_profile(
            NodeProfile::new(label).with_config(ndn_config::boot::engine_config(&cfg)),
        );
        self.configured.push(crate::config_boot::ConfiguredNode {
            node: id,
            cfg,
            addr,
        });
        id
    }

    /// How UDP peer faces of config-booted nodes are carried (default [`FaceProfile::udp`]).
    pub fn with_peer_link(mut self, profile: FaceProfile) -> Self {
        self.peer_link = profile;
        self
    }

    /// Connect two nodes with the production UDP peer link, returning its [`LinkId`].
    /// Multiple parallel links between the same pair are supported.
    pub fn link(&mut self, a: NodeId, b: NodeId, config: LinkConfig) -> LinkId {
        self.link_profiled(a, b, FaceProfile::udp().with_link(config))
    }

    /// Connect two nodes with a typed [`FaceProfile`], returning its [`LinkId`].
    pub fn link_profiled(&mut self, a: NodeId, b: NodeId, profile: FaceProfile) -> LinkId {
        let id = LinkId(self.links.len());
        self.links.push(PendingLink {
            id,
            name: None,
            a,
            b,
            profile,
        });
        id
    }

    /// Connect two nodes with an explicitly named link (ideal when a pair has parallel links).
    pub fn link_named(
        &mut self,
        name: impl Into<String>,
        a: NodeId,
        b: NodeId,
        profile: FaceProfile,
    ) -> LinkId {
        let id = LinkId(self.links.len());
        self.links.push(PendingLink {
            id,
            name: Some(name.into()),
            a,
            b,
            profile,
        });
        id
    }

    /// Connect two nodes on a shared airtime [`SharedChannel`](crate::SharedChannel).
    pub fn link_on_channel(
        &mut self,
        a: NodeId,
        b: NodeId,
        config: LinkConfig,
        channel: &Arc<crate::SharedChannel>,
    ) -> LinkId {
        self.link_profiled(
            a,
            b,
            FaceProfile::udp()
                .with_link(config)
                .on_channel(Arc::clone(channel)),
        )
    }

    /// Alias for [`link`](Self::link).
    pub fn add_link(&mut self, a: NodeId, b: NodeId, config: LinkConfig) -> LinkId {
        self.link(a, b, config)
    }

    /// Alias for [`link_profiled`](Self::link_profiled).
    pub fn add_link_profiled(&mut self, a: NodeId, b: NodeId, profile: FaceProfile) -> LinkId {
        self.link_profiled(a, b, profile)
    }

    /// Pre-install a RIB route (`prefix` → first link toward `nexthop_node`, cost 10).
    pub fn add_route(&mut self, node: NodeId, prefix: &str, nexthop_node: NodeId) {
        self.add_route_with_cost(node, prefix, nexthop_node, 10);
    }

    /// Pre-install a RIB route with explicit cost.
    pub fn add_route_with_cost(
        &mut self,
        node: NodeId,
        prefix: &str,
        nexthop_node: NodeId,
        cost: u32,
    ) {
        self.routes.push(PendingRoute {
            node,
            prefix: Name::from_str(prefix).expect("valid NDN name"),
            target: RouteTarget::Peer(nexthop_node),
            cost,
        });
    }

    /// Pre-install a RIB route over a specific parallel [`LinkId`].
    pub fn add_route_via_link(&mut self, node: NodeId, prefix: &str, link: LinkId) {
        self.add_route_via_link_with_cost(node, prefix, link, 10);
    }

    /// Pre-install a RIB route over a specific parallel [`LinkId`] with explicit cost.
    pub fn add_route_via_link_with_cost(
        &mut self,
        node: NodeId,
        prefix: &str,
        link: LinkId,
        cost: u32,
    ) {
        self.routes.push(PendingRoute {
            node,
            prefix: Name::from_str(prefix).expect("valid NDN name"),
            target: RouteTarget::Link(link),
            cost,
        });
    }

    /// Choose the forwarding strategy for `prefix` on `node`.
    pub fn add_strategy(&mut self, node: NodeId, prefix: &str, strategy: impl AsRef<str>) {
        self.strategies.push(PendingStrategy {
            node,
            prefix: Name::from_str(prefix).expect("valid NDN name"),
            strategy: strategy.as_ref().to_string(),
        });
    }

    pub async fn start(self) -> Result<RunningSimulation> {
        let n = self.profiles.len();
        info!(
            nodes = n,
            links = self.links.len(),
            media = self.media.len(),
            kernel = self.kernel.name(),
            "ndn-sim: starting fabric"
        );

        let trace = Arc::new(TraceLog::with_capacity(self.trace_capacity));
        let mut nodes: HashMap<NodeId, NodeEntry> = HashMap::new();

        for (i, profile) in self.profiles.into_iter().enumerate() {
            let id = NodeId(i);
            let (runtime, skewed) =
                crate::clock_skew::node_runtime(self.kernel.runtime(), profile.clock_skew);
            let discovery = Arc::new(DynamicDiscoveryHub::new());
            let (engine, handle) = if let Some((engine, cancel)) = profile.external {
                (engine, NodeHandle::External(cancel))
            } else {
                let mut builder = EngineBuilder::new(profile.config)
                    .runtime(Arc::clone(&runtime))
                    .security_profile(profile.security)
                    .cs_observer(Arc::new(TraceCsObserver::new(
                        Arc::clone(&trace),
                        Arc::clone(&runtime),
                        id,
                    )));
                if profile.congestion_feedback {
                    builder = builder.with_congestion_feedback();
                }
                if let Some(v) = profile.validator {
                    builder = builder.validator(v);
                }
                if let Some(mgr) = profile.security_manager {
                    builder = builder.security(mgr);
                }
                if let Some(c) = self.configured.iter().find(|c| c.node == id) {
                    builder = ndn_config::boot::configure_data_path(builder, &c.cfg);
                    let loaded = match &c.cfg.security.identity {
                        Some(_) => {
                            let pib = c.cfg.security.pib_path.as_deref().ok_or_else(|| {
                                anyhow::anyhow!(
                                    "{}: [security] identity needs an explicit pib_path in a simulation",
                                    profile.label
                                )
                            })?;
                            ndn_config::boot::load_identity(&c.cfg, std::path::Path::new(pib), None)
                                .map_err(|e| {
                                    anyhow::anyhow!(
                                        "{}: load [security] identity: {e}",
                                        profile.label
                                    )
                                })?
                                .map(|(mgr, _)| mgr)
                        }
                        None => None,
                    };
                    let mgr = match loaded {
                        Some(mgr) => mgr,
                        None => {
                            ndn_config::boot::ephemeral_identity(&c.cfg, &profile.label)
                                .map_err(|e| {
                                    anyhow::anyhow!("{}: ephemeral identity: {e}", profile.label)
                                })?
                                .0
                        }
                    };
                    builder = builder.security(Arc::new(mgr));
                }
                builder.register_discovery(
                    Arc::clone(&discovery) as Arc<dyn ndn_discovery_core::DiscoveryProtocol>
                );
                for factory in &profile.factories {
                    builder = builder.face_factory(Arc::clone(factory));
                }
                if let Some(hook) = profile.builder_hook {
                    builder = hook(builder);
                }
                let (engine, handle) = builder.build().await?;
                (engine, NodeHandle::Owned(handle))
            };
            engine.set_face_lifecycle_sink(Arc::new(TraceFaceSink::new(
                Arc::clone(&trace),
                Arc::clone(&runtime),
                id,
            )));
            trace.record(
                runtime.unix_nanos(),
                id,
                TraceKind::NodeSpawn {
                    label: profile.label.clone(),
                },
            );
            nodes.insert(
                id,
                NodeEntry {
                    engine,
                    handle,
                    label: profile.label,
                    skew: skewed,
                    discovery,
                },
            );
        }

        // Reserve FaceIds for config-booted nodes' [[face]] entries.
        let face_ids_by_index: HashMap<NodeId, Vec<FaceId>> = self
            .configured
            .iter()
            .map(|c| {
                let faces = nodes[&c.node].engine.faces();
                (
                    c.node,
                    c.cfg.faces.iter().map(|_| faces.alloc_id()).collect(),
                )
            })
            .collect();

        for c in &self.configured {
            let entry = &nodes[&c.node];
            ndn_app::install_engine_cert_fetcher(&entry.engine, entry.handle.cancel_token());
        }

        let mut link_records: HashMap<LinkId, LinkRecord> = HashMap::new();
        let mut pair_links: HashMap<(NodeId, NodeId), Vec<LinkId>> = HashMap::new();
        let mut next_link = self.links.len();
        let mut udp_faces: HashMap<(NodeId, NodeId), Vec<FaceId>> = HashMap::new();
        let mut udp_link_states: HashMap<(NodeId, NodeId), Arc<LinkState>> = HashMap::new();

        let prefix_stats = self
            .prefix_accounting
            .map(crate::netstat::PrefixStats::with_grouping);
        let prefix_arg = prefix_stats.as_ref().map(|s| (s, s.grouping()));

        // Wire explicit SimLinks (supports parallel links between the same pair).
        for link in &self.links {
            if !nodes.contains_key(&link.a) || !nodes.contains_key(&link.b) {
                bail!("link references non-existent node");
            }
            let (a, b) = link_ends(&nodes, link.a, link.b, &link.profile);
            let rec = wire_link(
                link.id,
                link.name.clone(),
                &nodes,
                a,
                b,
                self.channel_buffer,
                self.seed,
                prefix_arg,
                &trace,
            );
            pair_links.entry((rec.a, rec.b)).or_default().push(rec.id);
            pair_links.entry((rec.b, rec.a)).or_default().push(rec.id);
            link_records.insert(rec.id, rec);
        }

        // Wire config-booted UDP stacks.
        let udp = crate::sim_udp::UdpNet::build(
            self.configured
                .iter()
                .map(|c| {
                    let entry = &nodes[&c.node];
                    crate::sim_udp::HostSpec {
                        node: c.node,
                        ip: c.addr,
                        cfg: &c.cfg,
                        face_ids: &face_ids_by_index[&c.node],
                        engine: entry.engine.clone(),
                        cancel: entry.handle.cancel_token(),
                        label: entry.label.clone(),
                    }
                })
                .collect(),
            crate::sim_udp::FaceEnv {
                configured: self
                    .peer_link
                    .clone()
                    .with_persistency(ndn_config::boot::CONFIGURED_FACE_PERSISTENCY),
                on_demand: self
                    .peer_link
                    .clone()
                    .with_persistency(ndn_transport::FacePersistency::OnDemand),
                channel_buffer: self.channel_buffer,
                world_seed: self.seed,
                prefix: prefix_stats.as_ref().map(|s| (Arc::clone(s), s.grouping())),
                trace: Arc::clone(&trace),
            },
            &mut udp_faces,
            &mut udp_link_states,
        )?;

        // Wire config-booted TCP peer faces (reliable SimLink using the exact reserved FaceId).
        let node_at_ip: HashMap<std::net::IpAddr, NodeId> =
            self.configured.iter().map(|c| (c.addr, c.node)).collect();
        let mut config_mcast_members: HashMap<String, Vec<(NodeId, FaceId)>> = HashMap::new();
        for c in &self.configured {
            let tcp_profile = FaceProfile::tcp()
                .with_link(self.peer_link.link.clone())
                .with_persistency(ndn_config::boot::CONFIGURED_FACE_PERSISTENCY);
            for (i, face_cfg) in c.cfg.faces.iter().enumerate() {
                if let Some(remote) = crate::config_boot::tcp_peer(face_cfg) {
                    if let Some(&peer) = node_at_ip.get(&remote.ip()).filter(|&&p| p != c.node) {
                        // Only attach if the peer has a TCP listener on that port or listens at all.
                        let peer_ports = self
                            .configured
                            .iter()
                            .find(|pc| pc.node == peer)
                            .map(|pc| crate::config_boot::tcp_listener_ports(&pc.cfg))
                            .unwrap_or_default();
                        if peer_ports.is_empty() || peer_ports.contains(&remote.port()) {
                            let lid = LinkId(next_link);
                            next_link += 1;
                            let a = LinkEnd {
                                node: c.node,
                                face: face_ids_by_index[&c.node][i],
                                profile: &tcp_profile,
                            };
                            let b = LinkEnd {
                                node: peer,
                                face: nodes[&peer].engine.faces().alloc_id(),
                                profile: &tcp_profile,
                            };
                            let rec = wire_link(
                                lid,
                                Some(format!("tcp:{}:{}", c.node.0, peer.0)),
                                &nodes,
                                a,
                                b,
                                self.channel_buffer,
                                self.seed,
                                prefix_arg,
                                &trace,
                            );
                            pair_links.entry((rec.a, rec.b)).or_default().push(rec.id);
                            pair_links.entry((rec.b, rec.a)).or_default().push(rec.id);
                            link_records.insert(rec.id, rec);
                        }
                    }
                } else if let Some(group_key) = crate::config_boot::multicast_group(face_cfg) {
                    config_mcast_members
                        .entry(group_key)
                        .or_default()
                        .push((c.node, face_ids_by_index[&c.node][i]));
                }
            }
        }

        // Install explicit routes.
        for route in &self.routes {
            let face_id = match route.target {
                RouteTarget::Link(lid) => {
                    let rec = link_records
                        .get(&lid)
                        .ok_or_else(|| anyhow::anyhow!("route references unknown {lid}"))?;
                    rec.face_of(route.node).ok_or_else(|| {
                        anyhow::anyhow!("{lid} does not connect node {}", route.node)
                    })?
                }
                RouteTarget::Peer(nexthop) => {
                    if let Some(lid) = pair_links
                        .get(&(route.node, nexthop))
                        .and_then(|v| v.first())
                        .copied()
                    {
                        link_records[&lid].face_of(route.node).unwrap()
                    } else if let Some(fid) = udp_faces
                        .get(&(route.node, nexthop))
                        .and_then(|v| v.first())
                        .copied()
                    {
                        fid
                    } else {
                        bail!(
                            "no link between {} and {} for route {}",
                            route.node,
                            nexthop,
                            route.prefix
                        );
                    }
                }
            };
            let entry = nodes
                .get(&route.node)
                .ok_or_else(|| anyhow::anyhow!("route references unknown node {}", route.node))?;
            crate::config_boot::install_route_with_cost(
                &entry.engine,
                &route.prefix,
                face_id,
                route.cost,
            );
            trace.record(
                entry.engine.runtime().unix_nanos(),
                route.node,
                TraceKind::RouteInstalled {
                    prefix: route.prefix.to_string(),
                    face: face_id.0,
                    cost: route.cost,
                },
            );
        }

        for sc in &self.strategies {
            let entry = nodes.get(&sc.node).ok_or_else(|| {
                anyhow::anyhow!("strategy choice references non-existent node {}", sc.node)
            })?;
            crate::config_boot::install_strategy(&entry.engine, &sc.prefix, &sc.strategy)?;
        }

        let epoch_ns = self.kernel.runtime().unix_nanos();
        let world = self.world.unwrap_or_else(|| Arc::new(World::new()));
        let kernel_runtime = self.kernel.runtime();
        let world_seed = self.seed;

        // Build all declared radio media (and config-booted multicast groups).
        let mut radio_buses: HashMap<String, Arc<RadioBus>> = HashMap::new();
        let mut radio_faces: HashMap<(NodeId, String), FaceId> = HashMap::new();

        for (name, spec) in self.media {
            let seed = spec.seed ^ world_seed;
            let bus = match spec.interference {
                Some(interference) => RadioBus::with_interference_on(
                    Arc::clone(&world),
                    spec.propagation,
                    epoch_ns,
                    seed,
                    interference,
                    Arc::clone(&kernel_runtime),
                ),
                None => RadioBus::new_on(
                    Arc::clone(&world),
                    spec.propagation,
                    epoch_ns,
                    seed,
                    Arc::clone(&kernel_runtime),
                ),
            };
            bus.set_medium_name(&name);
            bus.set_trace_log(Arc::clone(&trace));
            radio_buses.insert(name, bus);
        }

        for rn in &self.radio_nodes {
            let Some(bus) = radio_buses.get(&rn.medium) else {
                bail!(
                    "radio node {} references undeclared medium {:?}",
                    rn.node,
                    rn.medium
                );
            };
            let Some(entry) = nodes.get(&rn.node) else {
                bail!("radio node references non-existent node {}", rn.node);
            };
            let face_id = entry.engine.faces().alloc_id();
            let face = SimRadioFace::new(face_id, rn.node, Arc::clone(bus), entry.engine.runtime())
                .with_signals(entry.engine.signals());
            entry.engine.add_face(face, entry.handle.cancel_token());
            radio_faces.insert((rn.node, rn.medium.clone()), face_id);
            info!(node = rn.node.0, medium = %rn.medium, face = %face_id, "ndn-sim: radio face attached");
        }

        // Attach config-booted multicast groups onto collision-free broadcast media using their
        // exact reserved FaceIds so `[[route]] face = N` resolves cleanly.
        for (group_key, members) in config_mcast_members {
            let bus = RadioBus::with_interference_on(
                Arc::clone(&world),
                Arc::new(PerfectPropagation::default()),
                epoch_ns,
                world_seed,
                Arc::new(NoInterference),
                Arc::clone(&kernel_runtime),
            );
            bus.set_medium_name(&group_key);
            bus.set_trace_log(Arc::clone(&trace));
            for (idx, (node, reserved_fid)) in members.into_iter().enumerate() {
                world.place(node, crate::world::Position::xy(idx as f64, 0.0));
                let entry = &nodes[&node];
                let face =
                    SimRadioFace::new(reserved_fid, node, Arc::clone(&bus), entry.engine.runtime())
                        .with_signals(entry.engine.signals());
                entry.engine.add_face(face, entry.handle.cancel_token());
                radio_faces.insert((node, group_key.clone()), reserved_fid);
            }
            radio_buses.insert(group_key, bus);
        }

        // Install config-booted routes/strategies now that UDP, TCP, and multicast faces all exist.
        for c in &self.configured {
            let engine = &nodes[&c.node].engine;
            ndn_config::boot::install_routes(engine, &c.cfg.routes, &face_ids_by_index[&c.node]);
            ndn_config::boot::install_strategies(engine, &c.cfg.strategies);
        }

        // Radio routes.
        for rr in &self.radio_routes {
            let face = radio_faces
                .get(&(rr.node, rr.medium.clone()))
                .copied()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "radio route on node {} which has no radio face on medium {:?}",
                        rr.node,
                        rr.medium
                    )
                })?;
            let entry = nodes.get(&rr.node).ok_or_else(|| {
                anyhow::anyhow!("radio route references non-existent node {}", rr.node)
            })?;
            crate::config_boot::install_route(&entry.engine, &rr.prefix, face);
            trace.record(
                entry.engine.runtime().unix_nanos(),
                rr.node,
                TraceKind::RouteInstalled {
                    prefix: rr.prefix.to_string(),
                    face: face.0,
                    cost: 10,
                },
            );
        }

        // Spawn declared apps.
        let mut apps: HashMap<AppId, AppHandle> = HashMap::new();
        let mut app_names: HashMap<String, AppId> = HashMap::new();
        for (i, pa) in self.pending_apps.iter().enumerate() {
            let Some(entry) = nodes.get(&pa.node) else {
                bail!("app references non-existent node {}", pa.node);
            };
            let id = AppId(i);
            let handle = crate::app::spawn_app(&entry.engine, id, pa.node, &pa.spec)?;
            apps.insert(id, handle);
            if let Some(name) = &pa.name {
                app_names.insert(name.clone(), id);
            }
            info!(
                node = pa.node.0,
                app = id.0,
                kind = pa.spec.kind(),
                "ndn-sim: app spawned"
            );
        }
        let next_app = self.pending_apps.len();

        warn_multi_app_faces(&nodes, &link_records, &udp_faces, &radio_faces);

        Ok(RunningSimulation {
            kernel: self.kernel,
            trace,
            world,
            epoch_ns,
            radio_buses,
            radio_faces,
            apps: Mutex::new(apps),
            app_names: Mutex::new(app_names),
            next_app: AtomicUsize::new(next_app),
            inner: Mutex::new(FabricInner {
                nodes,
                link_records,
                pair_links,
                next_link,
                udp_faces,
                udp_link_states,
            }),
            channel_buffer: self.channel_buffer,
            next_node: AtomicUsize::new(n),
            seed: self.seed,
            prefix_stats,
            udp,
        })
    }
}

/// Runtime-extensible discovery hub registered on every simulated engine.
/// Idle when empty (`tick_interval() == Duration::MAX`, zero wakeups); when a protocol is added
/// post-start via [`RunningSimulation::register_discovery`], it receives inbound packets, face
/// events, and a dedicated tick loop on the kernel runtime.
struct DynamicDiscoveryHub {
    protocols: parking_lot::RwLock<Vec<Arc<dyn ndn_discovery_core::DiscoveryProtocol>>>,
}

impl DynamicDiscoveryHub {
    fn new() -> Self {
        Self {
            protocols: parking_lot::RwLock::new(Vec::new()),
        }
    }

    fn push(&self, proto: Arc<dyn ndn_discovery_core::DiscoveryProtocol>) {
        self.protocols.write().push(proto);
    }
}

impl ndn_discovery_core::DiscoveryProtocol for DynamicDiscoveryHub {
    fn protocol_id(&self) -> ndn_discovery_core::ProtocolId {
        ndn_discovery_core::ProtocolId("ndn-sim-dynamic")
    }

    fn claimed_prefixes(&self) -> &[Name] {
        &[]
    }

    fn on_face_up(&self, face_id: FaceId, ctx: &dyn ndn_discovery_core::DiscoveryContext) {
        let protos: Vec<_> = self.protocols.read().clone();
        for p in protos {
            p.on_face_up(face_id, ctx);
        }
    }

    fn on_face_down(&self, face_id: FaceId, ctx: &dyn ndn_discovery_core::DiscoveryContext) {
        let protos: Vec<_> = self.protocols.read().clone();
        for p in protos {
            p.on_face_down(face_id, ctx);
        }
    }

    fn on_inbound(
        &self,
        raw: &bytes::Bytes,
        incoming_face: FaceId,
        meta: &ndn_discovery_core::InboundMeta,
        ctx: &dyn ndn_discovery_core::DiscoveryContext,
    ) -> bool {
        let guard = self.protocols.read();
        if guard.is_empty() {
            return false;
        }
        let protos: Vec<_> = guard.clone();
        drop(guard);
        for p in protos {
            if p.on_inbound(raw, incoming_face, meta, ctx) {
                return true;
            }
        }
        false
    }

    fn on_tick(&self, now: ndn_runtime::Instant, ctx: &dyn ndn_discovery_core::DiscoveryContext) {
        let protos: Vec<_> = self.protocols.read().clone();
        for p in protos {
            p.on_tick(now, ctx);
        }
    }

    fn tick_interval(&self) -> std::time::Duration {
        std::time::Duration::MAX
    }
}

enum NodeHandle {
    Owned(ShutdownHandle),
    External(CancellationToken),
}

impl NodeHandle {
    fn cancel_token(&self) -> CancellationToken {
        match self {
            Self::Owned(h) => h.cancel_token(),
            Self::External(c) => c.clone(),
        }
    }

    async fn shutdown(self) {
        match self {
            Self::Owned(h) => h.shutdown().await,
            Self::External(c) => c.cancel(),
        }
    }
}

struct NodeEntry {
    engine: ForwarderEngine,
    handle: NodeHandle,
    label: String,
    skew: Option<Arc<crate::clock_skew::SkewedRuntime>>,
    discovery: Arc<DynamicDiscoveryHub>,
}

struct LinkRecord {
    id: LinkId,
    name: Option<String>,
    a: NodeId,
    b: NodeId,
    face_a: FaceId,
    face_b: FaceId,
    state_ab: Arc<LinkState>,
    state_ba: Arc<LinkState>,
}

impl LinkRecord {
    fn face_of(&self, node: NodeId) -> Option<FaceId> {
        if node == self.a {
            Some(self.face_a)
        } else if node == self.b {
            Some(self.face_b)
        } else {
            None
        }
    }

    fn peer_of(&self, node: NodeId) -> Option<NodeId> {
        if node == self.a {
            Some(self.b)
        } else if node == self.b {
            Some(self.a)
        } else {
            None
        }
    }

    fn state_from(&self, from: NodeId, to: NodeId) -> Option<Arc<LinkState>> {
        if from == self.a && to == self.b {
            Some(Arc::clone(&self.state_ab))
        } else if from == self.b && to == self.a {
            Some(Arc::clone(&self.state_ba))
        } else {
            None
        }
    }
}

struct FabricInner {
    nodes: HashMap<NodeId, NodeEntry>,
    link_records: HashMap<LinkId, LinkRecord>,
    pair_links: HashMap<(NodeId, NodeId), Vec<LinkId>>,
    next_link: usize,
    udp_faces: HashMap<(NodeId, NodeId), Vec<FaceId>>,
    udp_link_states: HashMap<(NodeId, NodeId), Arc<LinkState>>,
}

struct LinkEnd<'p> {
    node: NodeId,
    face: FaceId,
    profile: &'p FaceProfile,
}

fn link_ends<'p>(
    nodes: &HashMap<NodeId, NodeEntry>,
    a: NodeId,
    b: NodeId,
    profile: &'p FaceProfile,
) -> (LinkEnd<'p>, LinkEnd<'p>) {
    let end = |node: NodeId| LinkEnd {
        node,
        face: nodes[&node].engine.faces().alloc_id(),
        profile,
    };
    let end_a = end(a);
    (end_a, end(b))
}

#[allow(clippy::too_many_arguments)]
fn wire_link(
    link_id: LinkId,
    name: Option<String>,
    nodes: &HashMap<NodeId, NodeEntry>,
    a: LinkEnd<'_>,
    b: LinkEnd<'_>,
    channel_buffer: usize,
    world_seed: u64,
    prefix: Option<(&Arc<crate::netstat::PrefixStats>, usize)>,
    trace: &Arc<TraceLog>,
) -> LinkRecord {
    let ea = &nodes[&a.node];
    let eb = &nodes[&b.node];
    let (face_a, face_b) = SimLink::pair_profiled_asymmetric_on(
        a.face,
        b.face,
        a.profile,
        b.profile,
        channel_buffer,
        ea.engine.runtime(),
        world_seed,
    );
    let mut face_a = face_a.with_trace(Arc::clone(trace), a.node, Some(link_id.0));
    let mut face_b = face_b.with_trace(Arc::clone(trace), b.node, Some(link_id.0));
    if let Some((stats, depth)) = prefix {
        face_a = face_a.with_prefix_tap(crate::netstat::PrefixTap::new(
            Arc::clone(stats),
            ea.label.clone(),
            depth,
        ));
        face_b = face_b.with_prefix_tap(crate::netstat::PrefixTap::new(
            Arc::clone(stats),
            eb.label.clone(),
            depth,
        ));
    }
    let state_ab = face_a.link_state();
    let state_ba = face_b.link_state();
    a.profile
        .attach(&ea.engine, face_a, ea.handle.cancel_token());
    b.profile
        .attach(&eb.engine, face_b, eb.handle.cancel_token());

    let now_a = ea.engine.runtime().unix_nanos();
    let now_b = eb.engine.runtime().unix_nanos();
    trace.record(
        now_a,
        a.node,
        TraceKind::LinkAdded {
            link_id: link_id.0,
            peer: b.node,
            face: a.face.0,
        },
    );
    trace.record(
        now_b,
        b.node,
        TraceKind::LinkAdded {
            link_id: link_id.0,
            peer: a.node,
            face: b.face.0,
        },
    );
    info!(
        link = link_id.0,
        node_a = a.node.0,
        face_a = %a.face,
        node_b = b.node.0,
        face_b = %b.face,
        "ndn-sim: link created"
    );
    LinkRecord {
        id: link_id,
        name,
        a: a.node,
        b: b.node,
        face_a: a.face,
        face_b: b.face,
        state_ab,
        state_ba,
    }
}

fn short_strategy_name(name: &Name) -> String {
    let s = name.to_string();
    if let Some(idx) = s.find("/strategy/") {
        let rest = &s[idx + "/strategy/".len()..];
        let short = rest.split('/').next().unwrap_or(rest);
        if !short.is_empty() {
            return short.to_string();
        }
    }
    s
}

fn warn_multi_app_faces(
    nodes: &HashMap<NodeId, NodeEntry>,
    link_records: &HashMap<LinkId, LinkRecord>,
    udp_faces: &HashMap<(NodeId, NodeId), Vec<FaceId>>,
    radio_faces: &HashMap<(NodeId, String), FaceId>,
) {
    for (node, entry) in nodes {
        let mut known_non_app: HashSet<FaceId> = HashSet::new();
        for rec in link_records.values() {
            if let Some(fid) = rec.face_of(*node) {
                known_non_app.insert(fid);
            }
        }
        for ((from, _), fids) in udp_faces {
            if from == node {
                known_non_app.extend(fids.iter().copied());
            }
        }
        for ((n, _), fid) in radio_faces {
            if n == node {
                known_non_app.insert(*fid);
            }
        }
        for (prefix, fib_entry) in entry.engine.fib().dump() {
            let app_faces = fib_entry
                .nexthops
                .iter()
                .filter(|nh| !known_non_app.contains(&nh.face_id))
                .count();
            if app_faces < 2 {
                continue;
            }
            let strategy = entry
                .engine
                .strategy_table()
                .lpm(&prefix)
                .map(|s| short_strategy_name(s.name()))
                .unwrap_or_else(|| "auto".to_string());
            let auto_fans_out = strategy == "auto"
                && !prefix.is_empty()
                && (fib_entry.fanout || ndn_strategy::is_sync_keyword_name(&prefix));
            if !strategy.contains("multicast") && !auto_fans_out {
                tracing::warn!(
                    node = node.0,
                    %prefix,
                    app_faces,
                    strategy = %strategy,
                    "ndn-sim: {app_faces} local app faces serve {prefix} under '{strategy}' — \
                     the forwarder delivers each Interest to only ONE. Use multicast to fan to all."
                );
            }
        }
    }
}

/// Cheap, cloneable handle to a fabric or node clock.
#[derive(Clone)]
pub struct Clock {
    rt: Arc<dyn ndn_runtime::Runtime>,
}

impl Clock {
    pub fn now_ns(&self) -> u64 {
        self.rt.unix_nanos()
    }

    pub fn now(&self) -> ndn_runtime::Instant {
        self.rt.now()
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clock")
            .field("now_ns", &self.now_ns())
            .finish()
    }
}

/// Typed forwarding strategy shorthand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Strategy {
    Auto,
    BestRoute,
    Multicast,
}

impl Strategy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Strategy::Auto => "auto",
            Strategy::BestRoute => "best-route",
            Strategy::Multicast => "multicast",
        }
    }
}

impl AsRef<str> for Strategy {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for Strategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Face classification in [`RouteExplanation`] and [`FaceStats`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaceKind {
    Link { toward: usize },
    Radio,
    App,
}

/// One next-hop in a [`RouteExplanation`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteNexthop {
    pub face: String,
    pub cost: u32,
    #[serde(flatten)]
    pub kind: FaceKind,
}

/// Route diagnosis returned by [`RunningSimulation::explain_route`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteExplanation {
    pub node: usize,
    pub name: String,
    pub matched_prefix: Option<String>,
    pub strategy: String,
    pub nexthops: Vec<RouteNexthop>,
    pub warning: Option<String>,
}

/// Per-face packet counters returned by [`RunningSimulation::face_stats`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FaceStats {
    pub face: String,
    #[serde(flatten)]
    pub kind: FaceKind,
    pub in_interests: u64,
    pub out_interests: u64,
    pub in_data: u64,
    pub out_data: u64,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub out_drops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lp: Option<LpCounters>,
}

/// NDNLPv2 reliability counters on a face.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LpCounters {
    pub resent: u64,
    pub fast_retx: u64,
    pub gave_up: u64,
    pub unacked_evictions: u64,
    pub duplicate_frames: u64,
    pub acks_sent: u64,
    pub acks_received: u64,
    pub rto_us: u64,
}

/// Live fabric handle (`Fabric`) holding running `ForwarderEngine`s, links, radio media, apps,
/// and the unified [`TraceLog`].
pub struct RunningSimulation {
    kernel: Arc<dyn SimKernel>,
    trace: Arc<TraceLog>,
    world: Arc<World>,
    epoch_ns: u64,
    radio_buses: HashMap<String, Arc<RadioBus>>,
    radio_faces: HashMap<(NodeId, String), FaceId>,
    apps: Mutex<HashMap<AppId, AppHandle>>,
    app_names: Mutex<HashMap<String, AppId>>,
    next_app: AtomicUsize,
    inner: Mutex<FabricInner>,
    channel_buffer: usize,
    next_node: AtomicUsize,
    seed: u64,
    prefix_stats: Option<Arc<crate::netstat::PrefixStats>>,
    udp: Arc<crate::sim_udp::UdpNet>,
}

impl RunningSimulation {
    pub fn kernel(&self) -> &Arc<dyn SimKernel> {
        &self.kernel
    }

    /// The unified bounded ring-buffered packet & event trace log for this fabric.
    pub fn trace(&self) -> Arc<TraceLog> {
        Arc::clone(&self.trace)
    }

    /// Causal diagnostic summary from the unified trace log.
    pub fn explain(
        &self,
        node: Option<NodeId>,
        prefix: Option<&str>,
        tail: usize,
    ) -> ExplainReport {
        self.trace.explain(node, prefix, tail)
    }

    /// Serializable point-in-time snapshot of all nodes, links, queue drops, ECN marks, and trace
    /// summary.
    pub fn snapshot(&self) -> FabricSnapshot {
        let now_ns = self.kernel.runtime().unix_nanos();
        let guard = self.inner.lock().unwrap();
        let mut nodes = Vec::with_capacity(guard.nodes.len());
        for (&id, entry) in &guard.nodes {
            let mut m = NodeMetrics {
                node: id,
                label: entry.label.clone(),
                pit_entries: entry.engine.pit().len(),
                fib_entries: entry.engine.fib().dump().len(),
                cs_entries: entry.engine.cs().len(),
                ..Default::default()
            };
            let ex = self.trace.explain(Some(id), None, 0);
            m.cs_hits = ex.cs_hits;
            m.cs_misses = ex.cs_misses;
            m.cs_inserts = ex.cs_inserts;
            for f in entry.engine.face_states().iter() {
                let c = &f.value().counters;
                m.interests_in += c.in_interests.load(Ordering::Relaxed);
                m.interests_out += c.out_interests.load(Ordering::Relaxed);
                m.data_in += c.in_data.load(Ordering::Relaxed);
                m.data_out += c.out_data.load(Ordering::Relaxed);
                m.nacks_in += c.in_nacks.load(Ordering::Relaxed);
                m.nacks_out += c.out_nacks.load(Ordering::Relaxed);
                m.bytes_in += c.in_bytes.load(Ordering::Relaxed);
                m.bytes_out += c.out_bytes.load(Ordering::Relaxed);
                m.out_drops += c.out_drops.load(Ordering::Relaxed);
            }
            nodes.push(m);
        }
        nodes.sort_by_key(|n| n.node.0);

        let mut links: Vec<LinkMetrics> = guard
            .link_records
            .values()
            .map(|r| LinkMetrics {
                link_id: r.id.0,
                name: r.name.clone(),
                a: r.a,
                b: r.b,
                face_a: r.face_a.0,
                face_b: r.face_b.0,
                tail_drops_ab: r.state_ab.tail_drops(),
                tail_drops_ba: r.state_ba.tail_drops(),
                ecn_marks_ab: r.state_ab.ecn_marks(),
                ecn_marks_ba: r.state_ba.ecn_marks(),
            })
            .collect();
        links.sort_by_key(|l| l.link_id);
        drop(guard);

        FabricSnapshot {
            now_ns,
            nodes,
            links,
            trace_summary: self.trace.explain(None, None, 0),
        }
    }

    pub fn prefix_stats(&self) -> Option<&Arc<crate::netstat::PrefixStats>> {
        self.prefix_stats.as_ref()
    }

    pub fn start_udp_capture(&self) {
        self.udp.start_capture();
    }

    pub fn take_udp_capture(&self) -> Vec<crate::UdpDatagram> {
        self.udp.take_capture()
    }

    pub fn epoch_ns(&self) -> u64 {
        self.epoch_ns
    }

    /// Look up a node by its human label.
    pub fn node_by_name(&self, name: &str) -> Option<NodeId> {
        let guard = self.inner.lock().unwrap();
        guard
            .nodes
            .iter()
            .find(|(_, e)| e.label == name)
            .map(|(id, _)| *id)
    }

    /// Get a node's label.
    pub fn node_name(&self, node: NodeId) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .nodes
            .get(&node)
            .map(|e| e.label.clone())
    }

    /// Sorted list of all live node ids.
    pub fn node_ids(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self.inner.lock().unwrap().nodes.keys().copied().collect();
        ids.sort_by_key(|n| n.0);
        ids
    }

    /// Look up a link by its explicit name.
    pub fn link_by_name(&self, name: &str) -> Option<LinkId> {
        self.inner
            .lock()
            .unwrap()
            .link_records
            .values()
            .find(|r| r.name.as_deref() == Some(name))
            .map(|r| r.id)
    }

    /// All parallel [`LinkId`]s connecting `a` and `b`.
    pub fn links_between(&self, a: NodeId, b: NodeId) -> Vec<LinkId> {
        self.inner
            .lock()
            .unwrap()
            .pair_links
            .get(&(a, b))
            .cloned()
            .unwrap_or_default()
    }

    /// The [`FaceId`] of `node` on a specific `link`.
    pub fn face_for_link(&self, node: NodeId, link: LinkId) -> Option<FaceId> {
        self.inner
            .lock()
            .unwrap()
            .link_records
            .get(&link)
            .and_then(|r| r.face_of(node))
    }

    fn link_faces_map(&self, guard: &FabricInner, node: NodeId) -> HashMap<FaceId, NodeId> {
        let mut map = HashMap::new();
        for rec in guard.link_records.values() {
            if let (Some(fid), Some(peer)) = (rec.face_of(node), rec.peer_of(node)) {
                map.insert(fid, peer);
            }
        }
        for ((from, to), fids) in &guard.udp_faces {
            if *from == node {
                for &fid in fids {
                    map.insert(fid, *to);
                }
            }
        }
        for (fid, peer) in self.udp.link_faces(node) {
            map.insert(fid, peer);
        }
        map
    }

    pub(crate) fn flow_channel_buffer(&self) -> usize {
        self.channel_buffer
    }

    pub(crate) fn flow_seed(&self) -> u64 {
        self.seed
    }

    pub fn clock(&self) -> Clock {
        Clock {
            rt: self.kernel.runtime(),
        }
    }

    pub fn node_clock(&self, node: NodeId) -> Result<Clock> {
        let guard = self.inner.lock().unwrap();
        let entry = guard
            .nodes
            .get(&node)
            .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?;
        Ok(Clock {
            rt: entry.engine.runtime(),
        })
    }

    pub fn set_clock_skew(&self, node: NodeId, skew: crate::ClockSkew) -> Result<()> {
        let guard = self.inner.lock().unwrap();
        let entry = guard
            .nodes
            .get(&node)
            .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?;
        let clock = entry.skew.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "node {node} reads the kernel clock directly: declare a clock skew \
                 (ClockSkew::NONE is fine) before it is built to adjust it later"
            )
        })?;
        clock.set(skew);
        Ok(())
    }

    pub fn clock_skew(&self, node: NodeId) -> Option<crate::ClockSkew> {
        let guard = self.inner.lock().unwrap();
        guard.nodes.get(&node)?.skew.as_ref().map(|s| s.skew())
    }

    pub fn world(&self) -> Arc<World> {
        Arc::clone(&self.world)
    }

    pub fn spawn_app(&self, node: NodeId, spec: AppSpec) -> Result<AppId> {
        self.spawn_named_app(None, node, spec)
    }

    pub fn spawn_named_app(
        &self,
        name: Option<String>,
        node: NodeId,
        spec: AppSpec,
    ) -> Result<AppId> {
        let engine = self
            .engine_of(node)
            .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?;
        let id = AppId(self.next_app.fetch_add(1, Ordering::Relaxed));
        let handle = crate::app::spawn_app(&engine, id, node, &spec)?;
        self.apps.lock().unwrap().insert(id, handle);
        if let Some(n) = name {
            self.app_names.lock().unwrap().insert(n, id);
        }
        Ok(id)
    }

    pub fn app_by_name(&self, name: &str) -> Option<AppId> {
        self.app_names.lock().unwrap().get(name).copied()
    }

    pub fn app_names(&self) -> HashMap<String, AppId> {
        self.app_names.lock().unwrap().clone()
    }

    pub fn stop_app(&self, app: AppId) -> Result<()> {
        let handle = self
            .apps
            .lock()
            .unwrap()
            .remove(&app)
            .ok_or_else(|| anyhow::anyhow!("no such app {}", app.0))?;
        handle.stop();
        Ok(())
    }

    pub fn app_successes(&self, app: AppId) -> Option<u64> {
        self.apps.lock().unwrap().get(&app).map(|h| h.successes())
    }

    pub fn flow_stats(&self, app: AppId) -> Option<crate::app::FlowStats> {
        self.apps.lock().unwrap().get(&app).map(|h| h.stats())
    }

    pub fn apps(&self) -> Vec<(AppId, NodeId, &'static str)> {
        let mut v: Vec<_> = self
            .apps
            .lock()
            .unwrap()
            .values()
            .map(|h| (h.id(), h.node(), h.kind()))
            .collect();
        v.sort_by_key(|(id, _, _)| id.0);
        v
    }

    /// The `"default"` shared radio medium (if declared).
    pub fn radio_bus(&self) -> Option<Arc<RadioBus>> {
        self.radio_buses.get(DEFAULT_MEDIUM).cloned()
    }

    /// A named shared radio medium.
    pub fn radio_bus_named(&self, name: &str) -> Option<Arc<RadioBus>> {
        self.radio_buses.get(name).cloned()
    }

    /// `node`'s radio [`FaceId`] on the `"default"` medium (or its first attached medium).
    pub fn radio_face(&self, node: NodeId) -> Option<FaceId> {
        if let Some(&fid) = self.radio_faces.get(&(node, DEFAULT_MEDIUM.to_string())) {
            return Some(fid);
        }
        self.radio_faces
            .iter()
            .find(|((n, _), _)| *n == node)
            .map(|(_, &fid)| fid)
    }

    /// `node`'s radio [`FaceId`] on a specific named `medium`.
    pub fn radio_face_on(&self, node: NodeId, medium: &str) -> Option<FaceId> {
        self.radio_faces.get(&(node, medium.to_string())).copied()
    }

    /// Install a broadcast route over `node`'s default radio face.
    pub fn route_over_radio(&self, node: NodeId, prefix: &Name) -> Result<()> {
        let face = self
            .radio_face(node)
            .ok_or_else(|| anyhow::anyhow!("node {node} has no radio face"))?;
        self.install_node_route(node, prefix, face, 10)
    }

    /// Install a broadcast route over `node`'s radio face on `medium`.
    pub fn route_over_radio_on(&self, node: NodeId, medium: &str, prefix: &Name) -> Result<()> {
        let face = self
            .radio_face_on(node, medium)
            .ok_or_else(|| anyhow::anyhow!("node {node} has no radio face on medium {medium:?}"))?;
        self.install_node_route(node, prefix, face, 10)
    }

    pub fn move_node(&self, node: NodeId, position: crate::world::Position) {
        self.world.place(node, position);
    }

    pub fn set_mobility(&self, node: NodeId, model: Arc<dyn crate::world::MobilityModel>) {
        self.world.set_mobility(node, model);
    }

    pub fn engine_of(&self, node: NodeId) -> Option<ForwarderEngine> {
        self.inner
            .lock()
            .unwrap()
            .nodes
            .get(&node)
            .map(|e| e.engine.clone())
    }

    pub fn nodes(&self) -> usize {
        self.inner.lock().unwrap().nodes.len()
    }

    pub(crate) fn node_cancel(&self, node: NodeId) -> Option<tokio_util::sync::CancellationToken> {
        self.inner
            .lock()
            .unwrap()
            .nodes
            .get(&node)
            .map(|e| e.handle.cancel_token())
    }

    /// Attach a [`DiscoveryProtocol`](ndn_discovery_core::DiscoveryProtocol) (such as `DvProtocol`)
    /// to a live node post-start, forwarding inbound packets, face events, and driving `on_tick`
    /// on the fabric's deterministic runtime.
    pub fn register_discovery(
        &self,
        node: NodeId,
        proto: Arc<dyn ndn_discovery_core::DiscoveryProtocol>,
    ) -> Result<()> {
        let (hub, engine, cancel) = {
            let guard = self.inner.lock().unwrap();
            let entry = guard
                .nodes
                .get(&node)
                .ok_or_else(|| anyhow::anyhow!("register_discovery: unknown node {node}"))?;
            (
                Arc::clone(&entry.discovery),
                entry.engine.clone(),
                entry.handle.cancel_token(),
            )
        };
        hub.push(Arc::clone(&proto));
        let tick_dur = proto.tick_interval();
        if tick_dur != std::time::Duration::MAX && !tick_dur.is_zero() {
            let rt = self.kernel.runtime();
            let ctx = engine.discovery_ctx();
            let rt_loop = Arc::clone(&rt);
            rt.spawn(Box::pin(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        () = rt_loop.sleep(tick_dur) => {
                            proto.on_tick(rt_loop.now(), &*ctx);
                        }
                    }
                }
            }));
        }
        Ok(())
    }

    /// First [`FaceId`] of `from` pointing toward `to` (wired link or config-booted UDP face).
    pub fn face_between(&self, from: NodeId, to: NodeId) -> Option<FaceId> {
        let guard = self.inner.lock().unwrap();
        if let Some(lid) = guard.pair_links.get(&(from, to)).and_then(|v| v.first())
            && let Some(rec) = guard.link_records.get(lid)
        {
            return rec.face_of(from);
        }
        guard
            .udp_faces
            .get(&(from, to))
            .and_then(|v| v.first())
            .copied()
    }

    fn install_node_route(
        &self,
        node: NodeId,
        prefix: &Name,
        face_id: FaceId,
        cost: u32,
    ) -> Result<()> {
        let engine = self
            .engine_of(node)
            .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?;
        crate::config_boot::install_route_with_cost(&engine, prefix, face_id, cost);
        self.trace.record(
            engine.runtime().unix_nanos(),
            node,
            TraceKind::RouteInstalled {
                prefix: prefix.to_string(),
                face: face_id.0,
                cost,
            },
        );
        Ok(())
    }

    /// Install a RIB route `prefix` → first link toward `nexthop` (cost 10).
    pub fn route(&self, node: NodeId, prefix: &Name, nexthop: NodeId) -> Result<()> {
        self.route_with_cost(node, prefix, nexthop, 10)
    }

    /// Install a RIB route `prefix` → first link toward `nexthop` with explicit `cost`.
    pub fn route_with_cost(
        &self,
        node: NodeId,
        prefix: &Name,
        nexthop: NodeId,
        cost: u32,
    ) -> Result<()> {
        let face_id = self
            .face_between(node, nexthop)
            .ok_or_else(|| anyhow::anyhow!("no link between {node} and {nexthop}"))?;
        self.install_node_route(node, prefix, face_id, cost)
    }

    /// Install a RIB route `prefix` → specific parallel [`LinkId`] (cost 10).
    pub fn route_via_link(&self, node: NodeId, prefix: &Name, link: LinkId) -> Result<()> {
        self.route_via_link_with_cost(node, prefix, link, 10)
    }

    /// Install a RIB route `prefix` → specific parallel [`LinkId`] with explicit `cost`.
    pub fn route_via_link_with_cost(
        &self,
        node: NodeId,
        prefix: &Name,
        link: LinkId,
        cost: u32,
    ) -> Result<()> {
        let face_id = self
            .face_for_link(node, link)
            .ok_or_else(|| anyhow::anyhow!("{link} does not connect {node}"))?;
        self.install_node_route(node, prefix, face_id, cost)
    }

    pub fn set_strategy(
        &self,
        node: NodeId,
        prefix: &Name,
        strategy: impl AsRef<str>,
    ) -> Result<()> {
        let engine = self
            .engine_of(node)
            .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?;
        crate::config_boot::install_strategy(&engine, prefix, strategy.as_ref())
    }

    pub fn explain_route(&self, node: NodeId, name: &Name) -> Result<RouteExplanation> {
        let (engine, link_faces) = {
            let guard = self.inner.lock().unwrap();
            let engine = guard
                .nodes
                .get(&node)
                .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?
                .engine
                .clone();
            let link_faces = self.link_faces_map(&guard, node);
            (engine, link_faces)
        };
        let radio_set: HashSet<FaceId> = self
            .radio_faces
            .iter()
            .filter(|((n, _), _)| *n == node)
            .map(|(_, &fid)| fid)
            .collect();
        let classify = |face: FaceId| -> FaceKind {
            if radio_set.contains(&face) {
                FaceKind::Radio
            } else if let Some(to) = link_faces.get(&face) {
                FaceKind::Link { toward: to.0 }
            } else {
                FaceKind::App
            }
        };

        let mut matched_prefix: Option<Name> = None;
        let mut nexthops: Vec<RouteNexthop> = Vec::new();
        for (prefix, entry) in engine.fib().dump() {
            if name.has_prefix(&prefix)
                && matched_prefix
                    .as_ref()
                    .is_none_or(|p| prefix.len() > p.len())
            {
                nexthops = entry
                    .nexthops
                    .iter()
                    .map(|nh| RouteNexthop {
                        face: nh.face_id.to_string(),
                        cost: nh.cost,
                        kind: classify(nh.face_id),
                    })
                    .collect();
                matched_prefix = Some(prefix);
            }
        }
        let strategy = engine
            .strategy_table()
            .lpm(name)
            .map(|s| short_strategy_name(s.name()))
            .unwrap_or_else(|| "auto".to_string());

        let matched_fanout = matched_prefix
            .as_ref()
            .and_then(|p| engine.fib().get(p))
            .is_some_and(|e| e.fanout);
        let auto_fans_out = strategy == "auto"
            && matched_prefix.as_ref().is_some_and(|p| !p.is_empty())
            && (matched_fanout || ndn_strategy::is_sync_keyword_name(name));
        let app_faces = nexthops.iter().filter(|n| n.kind == FaceKind::App).count();
        let warning = if matched_prefix.is_none() {
            Some(format!(
                "no FIB route for {name} at {node} — Interests will drop (no-route)"
            ))
        } else if app_faces >= 2 && !strategy.contains("multicast") && !auto_fans_out {
            Some(format!(
                "{app_faces} local app faces serve this prefix under '{strategy}' — the forwarder \
                 delivers each Interest to only ONE of them. Use the multicast strategy to fan to all."
            ))
        } else {
            None
        };

        Ok(RouteExplanation {
            node: node.0,
            name: name.to_string(),
            matched_prefix: matched_prefix.map(|p| p.to_string()),
            strategy,
            nexthops,
            warning,
        })
    }

    pub fn face_stats(&self, node: NodeId) -> Result<Vec<FaceStats>> {
        let (engine, link_faces) = {
            let guard = self.inner.lock().unwrap();
            let engine = guard
                .nodes
                .get(&node)
                .ok_or_else(|| anyhow::anyhow!("no such node {node}"))?
                .engine
                .clone();
            let link_faces = self.link_faces_map(&guard, node);
            (engine, link_faces)
        };
        let radio_set: HashSet<FaceId> = self
            .radio_faces
            .iter()
            .filter(|((n, _), _)| *n == node)
            .map(|(_, &fid)| fid)
            .collect();

        let mut out = Vec::new();
        for e in engine.face_states().iter() {
            let face = *e.key();
            let c = &e.value().counters;
            let kind = if radio_set.contains(&face) {
                FaceKind::Radio
            } else if let Some(to) = link_faces.get(&face) {
                FaceKind::Link { toward: to.0 }
            } else {
                FaceKind::App
            };
            let lp = e
                .value()
                .lp_reliability_enabled()
                .then(|| engine.faces().get(face))
                .flatten()
                .and_then(|f| f.link_service.reliability_counters())
                .map(|r| LpCounters {
                    resent: r.resent_packets,
                    fast_retx: r.fast_retx,
                    gave_up: r.rto_expirations,
                    unacked_evictions: r.unacked_evictions,
                    duplicate_frames: r.duplicate_frames,
                    acks_sent: r.acks_sent,
                    acks_received: r.acks_received,
                    rto_us: r.rto_micros,
                });
            out.push(FaceStats {
                face: face.to_string(),
                kind,
                in_interests: c.in_interests.load(Ordering::Relaxed),
                out_interests: c.out_interests.load(Ordering::Relaxed),
                in_data: c.in_data.load(Ordering::Relaxed),
                out_data: c.out_data.load(Ordering::Relaxed),
                in_bytes: c.in_bytes.load(Ordering::Relaxed),
                out_bytes: c.out_bytes.load(Ordering::Relaxed),
                out_drops: c.out_drops.load(Ordering::Relaxed),
                lp,
            });
        }
        out.sort_by(|a, b| a.face.cmp(&b.face));
        Ok(out)
    }

    /// Connect two live nodes with a UDP peer link, returning its [`LinkId`].
    pub fn connect(&self, a: NodeId, b: NodeId, config: LinkConfig) -> Result<LinkId> {
        self.connect_profiled(a, b, FaceProfile::udp().with_link(config))
    }

    /// Connect two live nodes with a typed [`FaceProfile`].
    pub fn connect_profiled(&self, a: NodeId, b: NodeId, profile: FaceProfile) -> Result<LinkId> {
        self.connect_named(None, a, b, profile)
    }

    /// Connect two live nodes with an optional explicit name.
    pub fn connect_named(
        &self,
        name: Option<String>,
        a: NodeId,
        b: NodeId,
        profile: FaceProfile,
    ) -> Result<LinkId> {
        let mut guard = self.inner.lock().unwrap();
        if !guard.nodes.contains_key(&a) || !guard.nodes.contains_key(&b) {
            bail!("connect references non-existent node");
        }
        let lid = LinkId(guard.next_link);
        guard.next_link += 1;
        let prefix_arg = self.prefix_stats.as_ref().map(|s| (s, s.grouping()));
        let (end_a, end_b) = link_ends(&guard.nodes, a, b, &profile);
        let rec = wire_link(
            lid,
            name,
            &guard.nodes,
            end_a,
            end_b,
            self.channel_buffer,
            self.seed,
            prefix_arg,
            &self.trace,
        );
        guard
            .pair_links
            .entry((rec.a, rec.b))
            .or_default()
            .push(lid);
        guard
            .pair_links
            .entry((rec.b, rec.a))
            .or_default()
            .push(lid);
        guard.link_records.insert(lid, rec);
        Ok(lid)
    }

    /// Cut or restore all links between `a` and `b` (both directions).
    pub fn set_link_up(&self, a: NodeId, b: NodeId, up: bool) -> Result<()> {
        let states = self.all_link_states_between(a, b)?;
        for s in states {
            s.set_down(!up);
        }
        Ok(())
    }

    /// Cut or restore one specific parallel link by [`LinkId`].
    pub fn set_link_up_by_id(&self, link: LinkId, up: bool) -> Result<()> {
        let (sa, sb) = self.link_states_by_id(link)?;
        sa.set_down(!up);
        sb.set_down(!up);
        Ok(())
    }

    /// Degrade all links between `a` and `b`.
    pub fn degrade_link(
        &self,
        a: NodeId,
        b: NodeId,
        loss_rate: Option<f64>,
        extra_delay: Option<std::time::Duration>,
    ) -> Result<()> {
        let states = self.all_link_states_between(a, b)?;
        for s in states {
            if let Some(l) = loss_rate {
                s.set_loss(Some(l));
            }
            if let Some(d) = extra_delay {
                s.set_extra_delay(d);
            }
        }
        Ok(())
    }

    /// Degrade one specific parallel link by [`LinkId`].
    pub fn degrade_link_by_id(
        &self,
        link: LinkId,
        loss_rate: Option<f64>,
        extra_delay: Option<std::time::Duration>,
    ) -> Result<()> {
        let (sa, sb) = self.link_states_by_id(link)?;
        for s in [sa, sb] {
            if let Some(l) = loss_rate {
                s.set_loss(Some(l));
            }
            if let Some(d) = extra_delay {
                s.set_extra_delay(d);
            }
        }
        Ok(())
    }

    /// Install a targeted [`HoldRule`](crate::HoldRule) on `from` → `to`.
    pub fn hold_link(&self, from: NodeId, to: NodeId, rule: crate::HoldRule) -> Result<()> {
        for s in self.directed_link_states(from, to)? {
            s.set_hold(Some(rule.clone()));
        }
        Ok(())
    }

    /// Clear any hold rule on `from` → `to`.
    pub fn clear_hold(&self, from: NodeId, to: NodeId) -> Result<()> {
        for s in self.directed_link_states(from, to)? {
            s.set_hold(None);
        }
        Ok(())
    }

    /// Install or clear a standing [`Faults`](crate::Faults) profile on `from` → `to`.
    pub fn set_link_faults(
        &self,
        from: NodeId,
        to: NodeId,
        faults: Option<crate::Faults>,
    ) -> Result<()> {
        for s in self.directed_link_states(from, to)? {
            let stream = faults
                .as_ref()
                .map(|f| f.stream(from.0 as u64, to.0 as u64));
            s.set_faults(stream);
        }
        Ok(())
    }

    fn link_states_by_id(&self, link: LinkId) -> Result<(Arc<LinkState>, Arc<LinkState>)> {
        let guard = self.inner.lock().unwrap();
        let rec = guard
            .link_records
            .get(&link)
            .ok_or_else(|| anyhow::anyhow!("no such {link}"))?;
        Ok((Arc::clone(&rec.state_ab), Arc::clone(&rec.state_ba)))
    }

    fn directed_link_states(&self, from: NodeId, to: NodeId) -> Result<Vec<Arc<LinkState>>> {
        let guard = self.inner.lock().unwrap();
        let mut out = Vec::new();
        if let Some(lids) = guard.pair_links.get(&(from, to)) {
            for lid in lids {
                if let Some(rec) = guard.link_records.get(lid)
                    && let Some(st) = rec.state_from(from, to)
                {
                    out.push(st);
                }
            }
        }
        if let Some(st) = guard.udp_link_states.get(&(from, to)) {
            out.push(Arc::clone(st));
        }
        if out.is_empty() {
            bail!("no link between {from} and {to}");
        }
        Ok(out)
    }

    fn all_link_states_between(&self, a: NodeId, b: NodeId) -> Result<Vec<Arc<LinkState>>> {
        let mut ab = self.directed_link_states(a, b)?;
        ab.extend(self.directed_link_states(b, a)?);
        Ok(ab)
    }

    /// Cut every link crossing the boundary of `group`.
    pub fn partition(&self, group: &[NodeId]) {
        let set: HashSet<NodeId> = group.iter().copied().collect();
        let guard = self.inner.lock().unwrap();
        for rec in guard.link_records.values() {
            if set.contains(&rec.a) != set.contains(&rec.b) {
                rec.state_ab.set_down(true);
                rec.state_ba.set_down(true);
            }
        }
        for ((from, to), state) in &guard.udp_link_states {
            if set.contains(from) != set.contains(to) {
                state.set_down(true);
            }
        }
    }

    /// Restore all links to their profile defaults.
    pub fn heal(&self) {
        let guard = self.inner.lock().unwrap();
        for rec in guard.link_records.values() {
            rec.state_ab.reset();
            rec.state_ba.reset();
        }
        for state in guard.udp_link_states.values() {
            state.reset();
        }
    }

    /// Spawn a new node on the live fabric.
    pub async fn spawn_node(&self, profile: NodeProfile) -> Result<NodeId> {
        let id = NodeId(self.next_node.fetch_add(1, Ordering::Relaxed));
        let (runtime, skewed) =
            crate::clock_skew::node_runtime(self.kernel.runtime(), profile.clock_skew);
        let discovery = Arc::new(DynamicDiscoveryHub::new());
        let (engine, handle) = if let Some((engine, cancel)) = profile.external {
            (engine, NodeHandle::External(cancel))
        } else {
            let mut builder = EngineBuilder::new(profile.config)
                .runtime(Arc::clone(&runtime))
                .security_profile(profile.security)
                .cs_observer(Arc::new(TraceCsObserver::new(
                    Arc::clone(&self.trace),
                    Arc::clone(&runtime),
                    id,
                )));
            if profile.congestion_feedback {
                builder = builder.with_congestion_feedback();
            }
            if let Some(v) = profile.validator {
                builder = builder.validator(v);
            }
            if let Some(mgr) = profile.security_manager {
                builder = builder.security(mgr);
            }
            builder.register_discovery(
                Arc::clone(&discovery) as Arc<dyn ndn_discovery_core::DiscoveryProtocol>
            );
            for factory in &profile.factories {
                builder = builder.face_factory(Arc::clone(factory));
            }
            if let Some(hook) = profile.builder_hook {
                builder = hook(builder);
            }
            let (engine, handle) = builder.build().await?;
            (engine, NodeHandle::Owned(handle))
        };
        engine.set_face_lifecycle_sink(Arc::new(TraceFaceSink::new(
            Arc::clone(&self.trace),
            Arc::clone(&runtime),
            id,
        )));
        let label = profile.label;
        self.trace.record(
            runtime.unix_nanos(),
            id,
            TraceKind::NodeSpawn {
                label: label.clone(),
            },
        );
        self.inner.lock().unwrap().nodes.insert(
            id,
            NodeEntry {
                engine,
                handle,
                label,
                skew: skewed,
                discovery,
            },
        );
        info!(node = id.0, "ndn-sim: node spawned");
        Ok(id)
    }

    /// Remove a node (shutting down its engine) and drop its links.
    pub async fn remove_node(&self, node: NodeId) -> Result<()> {
        let entry = {
            let mut guard = self.inner.lock().unwrap();
            guard.link_records.retain(|_, r| r.a != node && r.b != node);
            guard
                .pair_links
                .retain(|(from, to), _| *from != node && *to != node);
            guard
                .udp_faces
                .retain(|(from, to), _| *from != node && *to != node);
            guard
                .udp_link_states
                .retain(|(from, to), _| *from != node && *to != node);
            guard.nodes.remove(&node)
        };
        let Some(entry) = entry else {
            bail!("no such node {node}");
        };
        self.trace.record(
            entry.engine.runtime().unix_nanos(),
            node,
            TraceKind::NodeRemove,
        );
        entry.handle.shutdown().await;
        info!(node = node.0, "ndn-sim: node removed");
        Ok(())
    }

    /// Snapshot of the current topology (all nodes and all directed link endpoints).
    pub fn topology(&self) -> TopologySnapshot {
        let guard = self.inner.lock().unwrap();
        let mut nodes: Vec<NodeInfo> = guard
            .nodes
            .iter()
            .map(|(id, e)| NodeInfo {
                id: *id,
                label: e.label.clone(),
            })
            .collect();
        nodes.sort_by_key(|n| n.id.0);

        let mut links: Vec<LinkInfo> = Vec::new();
        for rec in guard.link_records.values() {
            links.push(LinkInfo {
                link_id: rec.id.0,
                name: rec.name.clone(),
                from: rec.a,
                to: rec.b,
                face: rec.face_a.0,
            });
            links.push(LinkInfo {
                link_id: rec.id.0,
                name: rec.name.clone(),
                from: rec.b,
                to: rec.a,
                face: rec.face_b.0,
            });
        }
        for ((from, to), fids) in &guard.udp_faces {
            for &fid in fids {
                links.push(LinkInfo {
                    link_id: usize::MAX,
                    name: Some("udp".to_string()),
                    from: *from,
                    to: *to,
                    face: fid.0,
                });
            }
        }
        links.sort_by_key(|l| (l.from.0, l.to.0, l.face));
        TopologySnapshot { nodes, links }
    }

    /// Shut down every app and engine cleanly.
    pub async fn shutdown(&self) {
        for (_, handle) in std::mem::take(&mut *self.apps.lock().unwrap()) {
            handle.stop();
        }
        let nodes = std::mem::take(&mut self.inner.lock().unwrap().nodes);
        for (_, entry) in nodes {
            entry.handle.shutdown().await;
        }
    }
}
