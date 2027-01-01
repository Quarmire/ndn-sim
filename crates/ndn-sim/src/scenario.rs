//! Declarative scenario files (`Scenario` TOML / JSON).
//!
//! Improvements over the legacy format:
//! - Nodes, links, radio media, and apps can be addressed by **name** (`"consumer"`, `"relay"`)
//!   or legacy numeric index (`0`, `1`) via [`NodeRef`] / [`AppRef`].
//! - Every node honors `label`, optional [`EngineSpec`] tuning, and optional `security` profile.
//! - Link `face` presets (`"tcp"`, `"quic"`, `"ble"`, …) **merge** with explicit `delay_ms`,
//!   `jitter_ms`, `loss_rate`, `bandwidth_bps`, `queue_capacity`, and `ecn_mark_threshold`
//!   overrides instead of silently discarding them.
//! - Supports multiple named `[[media]]` and multi-radio nodes (`radios = ["wifi", "lora"]`).
//! - Supports first-class `[trust]` (`TrustSpec`) and `[routing]` (`RoutingSpec`: real DV/NLSR).
//! - Bridge routes go through the RIB (`config_boot::install_route`), never bare FIB.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ndn_engine::builder::EngineConfig;
use ndn_security::SecurityProfile;
use serde::{Deserialize, Serialize};

use crate::medium::{
    CarrierSenseInterference, FreeSpacePathLoss, InterferenceModel, NoInterference,
    PerfectPropagation, PropagationModel, RangeThreshold,
};
use crate::profile::NodeProfile;
use crate::roles::{RoutingMesh, RoutingSpec, TrustDomain, TrustSpec};
use crate::topology::{DEFAULT_MEDIUM, NodeId, RunningSimulation, Simulation};
use crate::world::{LinearMobility, Position, UniformAttenuation};
use crate::{FaceProfile, LinkConfig, SimKernel};

/// Reference to a node in a [`Scenario`] or [`ValidationSpec`](crate::ValidationSpec):
/// either a human label (`"relay"`) or a 0-based index (`1`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NodeRef {
    Index(usize),
    Name(String),
}

impl Default for NodeRef {
    fn default() -> Self {
        Self::Index(0)
    }
}

impl From<usize> for NodeRef {
    fn from(i: usize) -> Self {
        Self::Index(i)
    }
}

impl From<&str> for NodeRef {
    fn from(s: &str) -> Self {
        Self::Name(s.to_owned())
    }
}

impl From<String> for NodeRef {
    fn from(s: String) -> Self {
        Self::Name(s)
    }
}

impl std::fmt::Display for NodeRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeRef::Index(i) => write!(f, "node#{i}"),
            NodeRef::Name(s) => write!(f, "{s}"),
        }
    }
}

impl NodeRef {
    /// Resolve against a scenario's node declarations.
    pub fn resolve(&self, nodes: &[NodeSpec]) -> Result<usize> {
        match self {
            NodeRef::Index(i) => {
                if *i >= nodes.len() {
                    bail!(
                        "node index {i} out of range (only {} declared)",
                        nodes.len()
                    );
                }
                Ok(*i)
            }
            NodeRef::Name(name) => nodes
                .iter()
                .position(|n| n.label.as_deref() == Some(name.as_str()))
                .ok_or_else(|| anyhow::anyhow!("unknown node label {name:?}")),
        }
    }

    /// Resolve against a live [`RunningSimulation`].
    pub fn resolve_live(&self, fabric: &RunningSimulation) -> Result<NodeId> {
        match self {
            NodeRef::Index(i) => {
                let id = NodeId(*i);
                if fabric.engine_of(id).is_some() {
                    Ok(id)
                } else {
                    bail!("unknown node {id}")
                }
            }
            NodeRef::Name(name) => fabric
                .node_by_name(name)
                .ok_or_else(|| anyhow::anyhow!("unknown node label {name:?}")),
        }
    }
}

/// Reference to a spawned app: either its human name or 0-based spawn index.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AppRef {
    Index(usize),
    Name(String),
}

impl From<usize> for AppRef {
    fn from(i: usize) -> Self {
        Self::Index(i)
    }
}

impl From<&str> for AppRef {
    fn from(s: &str) -> Self {
        Self::Name(s.to_owned())
    }
}

impl std::fmt::Display for AppRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppRef::Index(i) => write!(f, "app#{i}"),
            AppRef::Name(s) => write!(f, "{s}"),
        }
    }
}

impl AppRef {
    pub fn resolve_live(&self, fabric: &RunningSimulation) -> Result<crate::AppId> {
        match self {
            AppRef::Index(i) => Ok(crate::AppId(*i)),
            AppRef::Name(name) => fabric
                .app_by_name(name)
                .ok_or_else(|| anyhow::anyhow!("unknown app name {name:?}")),
        }
    }
}

/// A complete simulation, declaratively.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Scenario {
    #[serde(default)]
    pub kernel: KernelSpec,
    /// World seed — perturbs every face's loss/jitter RNG and radio erasure RNG.
    #[serde(default)]
    pub seed: u64,
    #[serde(default)]
    pub environment: EnvSpec,
    /// Single default shared radio medium (shorthand for `[[media]] name = "default"`).
    #[serde(default)]
    pub radio: Option<RadioMediumSpec>,
    /// Multiple named shared radio media (e.g., `"wifi"`, `"lora"`, `"ble"`).
    #[serde(default)]
    pub media: Vec<NamedMediumSpec>,
    #[serde(default)]
    pub nodes: Vec<NodeSpec>,
    #[serde(default)]
    pub links: Vec<ScenarioLink>,
    #[serde(default)]
    pub routes: Vec<RouteSpec>,
    #[serde(default)]
    pub radio_routes: Vec<RadioRouteSpec>,
    #[serde(default)]
    pub strategies: Vec<StrategyChoiceSpec>,
    #[serde(default)]
    pub bridges: Vec<BridgeSpec>,
    #[serde(default)]
    pub channels: Vec<ChannelSpec>,
    #[serde(default)]
    pub peer_links: Option<PeerLinkSpec>,
    /// Optional real Ed25519 trust hierarchy provisioned onto nodes.
    #[serde(default)]
    pub trust: Option<TrustSpec>,
    /// Optional real dynamic routing protocol (`ndn-routing` DV or NLSR).
    #[serde(default)]
    pub routing: Option<RoutingSpec>,
}

/// Which execution kernel runs a scenario. Defaults to `Virtual` (full Tokio stack, deterministic).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KernelSpec {
    Virtual {
        #[serde(default)]
        epoch_ns: Option<u64>,
    },
    Des {
        #[serde(default)]
        epoch_ns: Option<u64>,
    },
    WallClock,
}

impl Default for KernelSpec {
    fn default() -> Self {
        Self::Virtual { epoch_ns: None }
    }
}

impl KernelSpec {
    pub fn is_des(&self) -> bool {
        matches!(self, Self::Des { .. })
    }

    pub fn is_virtual(&self) -> bool {
        matches!(self, Self::Virtual { .. })
    }

    pub fn is_wall_clock(&self) -> bool {
        matches!(self, Self::WallClock)
    }

    pub fn epoch_ns(&self) -> Option<u64> {
        match self {
            Self::Virtual { epoch_ns } | Self::Des { epoch_ns } => *epoch_ns,
            Self::WallClock => None,
        }
    }
}

/// Shared airtime-serialised wired/managed-WiFi medium (`SharedChannel`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelSpec {
    pub name: String,
    pub rate_bps: u64,
    #[serde(default = "default_frame_overhead_us")]
    pub frame_overhead_us: u64,
    #[serde(default)]
    pub max_backlog_ms: Option<u64>,
}

fn default_frame_overhead_us() -> u64 {
    150
}

/// Link properties for config-booted UDP peer faces.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerLinkSpec {
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub jitter_ms: u64,
    #[serde(default)]
    pub loss_rate: f64,
    #[serde(default)]
    pub bandwidth_bps: u64,
    #[serde(default)]
    pub queue_capacity: Option<usize>,
    #[serde(default)]
    pub ecn_mark_threshold: Option<usize>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub loss_frame_bytes: Option<usize>,
    #[serde(default = "default_true")]
    pub lp_reliability: bool,
}

fn default_true() -> bool {
    true
}

/// External UDP bridge at the edge of a simulated node.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeSpec {
    pub node: NodeRef,
    pub local: String,
    pub peer: String,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub mtu: Option<u64>,
}

/// Broadcast route over a node's radio face (defaults to `"default"` medium).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RadioRouteSpec {
    pub node: NodeRef,
    #[serde(default)]
    pub medium: Option<String>,
    pub prefix: String,
}

/// Per-node forwarding strategy choice.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StrategyChoiceSpec {
    pub node: NodeRef,
    pub prefix: String,
    pub strategy: String,
}

/// Spatial environment / obstacles.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvSpec {
    #[default]
    FreeSpace,
    Uniform {
        loss_db: f64,
    },
    Obstacles {
        #[serde(default)]
        obstacles: Vec<ObstacleSpec>,
    },
}

/// One axis-aligned RF obstacle box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObstacleSpec {
    pub min: [f64; 3],
    pub max: [f64; 3],
    #[serde(default = "default_obstacle_loss_db")]
    pub loss_db: f64,
}

fn default_obstacle_loss_db() -> f64 {
    200.0
}

/// Propagation model choice for a radio medium.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PropSpec {
    #[serde(alias = "free_space_path_loss")]
    FreeSpace {
        #[serde(default = "default_freq_ghz")]
        freq_ghz: f64,
        #[serde(default = "default_rx_sens_dbm")]
        rx_sensitivity_dbm: f64,
    },
    RangeThreshold {
        range_m: f64,
        #[serde(default = "default_tx_power_dbm", alias = "tx_power_dbm")]
        rssi_dbm: f64,
    },
    Perfect,
}

fn default_freq_ghz() -> f64 {
    2.4
}
fn default_rx_sens_dbm() -> f64 {
    -90.0
}
fn default_tx_power_dbm() -> f64 {
    20.0
}

impl PropSpec {
    fn build(&self) -> Arc<dyn PropagationModel> {
        match self {
            PropSpec::FreeSpace {
                freq_ghz,
                rx_sensitivity_dbm,
            } => Arc::new(FreeSpacePathLoss {
                freq_hz: *freq_ghz * 1e9,
                rx_sensitivity_dbm: *rx_sensitivity_dbm,
                ..Default::default()
            }),
            PropSpec::RangeThreshold { range_m, rssi_dbm } => Arc::new(RangeThreshold {
                range_m: *range_m,
                tx_power_dbm: *rssi_dbm,
            }),
            PropSpec::Perfect => Arc::new(PerfectPropagation::default()),
        }
    }
}

/// Interference/collision model choice for a radio medium.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterferenceSpec {
    CarrierSense,
    None,
}

impl InterferenceSpec {
    fn build(self) -> Arc<dyn InterferenceModel> {
        match self {
            InterferenceSpec::CarrierSense => Arc::new(CarrierSenseInterference),
            InterferenceSpec::None => Arc::new(NoInterference),
        }
    }
}

/// Default `[radio]` medium specification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RadioMediumSpec {
    pub propagation: PropSpec,
    #[serde(default)]
    pub interference: Option<InterferenceSpec>,
    #[serde(default)]
    pub seed: u64,
    #[serde(default)]
    pub obstacles: Vec<ObstacleSpec>,
}

/// Named `[[media]]` specification for multi-radio simulations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamedMediumSpec {
    pub name: String,
    pub propagation: PropSpec,
    #[serde(default)]
    pub interference: Option<InterferenceSpec>,
    #[serde(default)]
    pub seed: u64,
}

/// Optional per-node `EngineConfig` overrides.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EngineSpec {
    #[serde(default)]
    pub cs_capacity_bytes: Option<usize>,
    #[serde(default)]
    pub pipeline_channel_cap: Option<usize>,
    #[serde(default)]
    pub cs_admit_unverified: Option<bool>,
    #[serde(default)]
    pub congestion_feedback: bool,
}

/// Optional named app wrapper inside a node's `apps` list.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeAppSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(flatten)]
    pub spec: crate::app::AppSpec,
}

/// One node in a [`Scenario`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeSpec {
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub position: Option<[f64; 3]>,
    #[serde(default)]
    pub velocity: Option<[f64; 3]>,
    /// Attach a radio face on the `"default"` medium.
    #[serde(default)]
    pub radio: bool,
    /// Attach radio faces on one or more named media (`[[media]]`).
    #[serde(default)]
    pub radios: Vec<String>,
    #[serde(default)]
    pub apps: Vec<NodeAppSpec>,
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub engine: Option<EngineSpec>,
    /// `"default"`, `"accept-signed"`, or `"disabled"`.
    #[serde(default)]
    pub security: Option<String>,
}

/// A wired link between two nodes. Explicit numeric overrides (`delay_ms`, `jitter_ms`,
/// `loss_rate`, `bandwidth_bps`, `queue_capacity`, `ecn_mark_threshold`) ALWAYS merge onto
/// `face` presets instead of being ignored.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScenarioLink {
    #[serde(default)]
    pub name: Option<String>,
    pub a: NodeRef,
    pub b: NodeRef,
    #[serde(default)]
    pub face: Option<String>,
    #[serde(default)]
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub jitter_ms: Option<u64>,
    #[serde(default)]
    pub loss_rate: Option<f64>,
    #[serde(default)]
    pub bandwidth_bps: Option<u64>,
    #[serde(default)]
    pub queue_capacity: Option<usize>,
    #[serde(default)]
    pub ecn_mark_threshold: Option<usize>,
    #[serde(default)]
    pub channel: Option<String>,
}

/// A FIB/RIB route: `prefix` at `node` toward `nexthop` (or a named parallel `link`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RouteSpec {
    pub node: NodeRef,
    pub prefix: String,
    #[serde(default)]
    pub nexthop: Option<NodeRef>,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default = "default_route_cost")]
    pub cost: u32,
}

fn default_route_cost() -> u32 {
    10
}

impl Scenario {
    pub fn from_toml(s: &str) -> Result<Self> {
        Ok(toml::from_str(s)?)
    }

    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Load a scenario TOML file, resolving relative `node.config` paths against the file's
    /// parent directory.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read scenario {}", path.display()))?;
        let mut scenario =
            Self::from_toml(&text).with_context(|| format!("parse scenario {}", path.display()))?;
        scenario.resolve_paths(path.parent().unwrap_or(Path::new(".")));
        Ok(scenario)
    }

    pub fn resolve_paths(&mut self, base_dir: &Path) {
        for node in &mut self.nodes {
            if let Some(config) = &mut node.config
                && Path::new(config.as_str()).is_relative()
            {
                *config = base_dir
                    .join(config.as_str())
                    .to_string_lossy()
                    .into_owned();
            }
        }
    }

    /// Build a [`Simulation`] on `kernel`. Also returns any provisioned [`TrustDomain`] if
    /// `[trust]` was declared.
    pub fn build(&self, kernel: Arc<dyn SimKernel>) -> Result<Simulation> {
        Ok(self.build_with_trust(kernel)?.0)
    }

    /// Build a [`Simulation`] and return any provisioned [`TrustDomain`] so callers can sign
    /// traffic or inspect certificates.
    pub fn build_with_trust(
        &self,
        kernel: Arc<dyn SimKernel>,
    ) -> Result<(Simulation, Option<TrustDomain>)> {
        let channels: HashMap<&str, Arc<crate::SharedChannel>> = self
            .channels
            .iter()
            .map(|c| {
                let mut ch = crate::SharedChannel::new(
                    c.name.clone(),
                    c.rate_bps.max(1),
                    Duration::from_micros(c.frame_overhead_us),
                );
                if let Some(ms) = c.max_backlog_ms {
                    ch = ch.with_max_backlog(Duration::from_millis(ms));
                }
                (c.name.as_str(), Arc::new(ch))
            })
            .collect();
        let get_channel = |name: &str| {
            channels
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown channel {name:?}"))
        };

        let mut sim = Simulation::new().kernel(kernel).seed(self.seed);

        if let Some(p) = &self.peer_links {
            let mut profile = FaceProfile::udp()
                .with_link(LinkConfig {
                    delay: Duration::from_millis(p.delay_ms),
                    jitter: Duration::from_millis(p.jitter_ms),
                    loss_rate: p.loss_rate,
                    bandwidth_bps: p.bandwidth_bps,
                    queue_capacity: p.queue_capacity.unwrap_or(0),
                    ecn_mark_threshold: p.ecn_mark_threshold,
                })
                .with_lp_reliability(p.lp_reliability);
            if let Some(ch) = &p.channel {
                profile = profile.on_channel(get_channel(ch)?);
            }
            if let Some(bytes) = p.loss_frame_bytes {
                profile = profile.with_loss_frame_bytes(bytes);
            }
            sim = sim.with_peer_link(profile);
        }

        // Spatial environment (obstacles wrap propagation models below).
        let obstacles: Vec<crate::Obstacle> = match &self.environment {
            EnvSpec::FreeSpace => Vec::new(),
            EnvSpec::Uniform { loss_db } => {
                sim.set_environment(Arc::new(UniformAttenuation(*loss_db)));
                Vec::new()
            }
            EnvSpec::Obstacles { obstacles } => obstacles
                .iter()
                .map(|o| {
                    crate::Obstacle::from_corners(
                        Position::xyz(o.min[0], o.min[1], o.min[2]),
                        Position::xyz(o.max[0], o.max[1], o.max[2]),
                    )
                })
                .collect(),
        };
        let wrap_prop = |base: Arc<dyn PropagationModel>| -> Arc<dyn PropagationModel> {
            if obstacles.is_empty() {
                base
            } else {
                Arc::new(crate::ObstructedPropagation::new(base, obstacles.clone()))
            }
        };

        // Radio media: default `[radio]` + named `[[media]]`.
        if let Some(r) = &self.radio {
            let mut base = wrap_prop(r.propagation.build());
            if !r.obstacles.is_empty() {
                let radio_obs: Vec<crate::Obstacle> = r
                    .obstacles
                    .iter()
                    .map(|o| {
                        crate::Obstacle::from_corners(
                            Position::xyz(o.min[0], o.min[1], o.min[2]),
                            Position::xyz(o.max[0], o.max[1], o.max[2]),
                        )
                    })
                    .collect();
                base = Arc::new(crate::ObstructedPropagation::new(base, radio_obs));
            }
            sim.add_radio_medium(
                DEFAULT_MEDIUM,
                base,
                r.interference.map(InterferenceSpec::build),
                r.seed,
            );
        }
        for m in &self.media {
            sim.add_radio_medium(
                &m.name,
                wrap_prop(m.propagation.build()),
                m.interference.map(InterferenceSpec::build),
                m.seed,
            );
        }

        // Optional trust domain.
        let mut trust_domain = match &self.trust {
            Some(ts) => Some(TrustDomain::new(&ts.namespace, ts.seed)?),
            None => None,
        };
        let trust_enforce = self
            .trust
            .as_ref()
            .is_some_and(|ts| ts.enforce_on_forwarders);

        // Nodes — honor label, EngineSpec, security profile, trust validator, and radios on EVERY node.
        let mut node_ids = Vec::with_capacity(self.nodes.len());
        for (i, spec) in self.nodes.iter().enumerate() {
            let pos = spec.position.map(|[x, y, z]| Position::xyz(x, y, z));
            let label = spec.label.clone().unwrap_or_else(|| format!("node#{i}"));

            let id = if let Some(path) = &spec.config {
                let addr: std::net::IpAddr = spec
                    .addr
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("nodes[{i}]: `config` requires `addr`"))?
                    .parse()
                    .with_context(|| format!("nodes[{i}].addr"))?;
                let cfg = ndn_config::ForwarderConfig::from_file(Path::new(path))
                    .with_context(|| format!("nodes[{i}]: load ndn-fwd config {path}"))?;
                let lbl = spec.label.clone().unwrap_or_else(|| {
                    Path::new(path)
                        .file_stem()
                        .map_or_else(|| format!("node#{i}"), |s| s.to_string_lossy().into_owned())
                });
                let id = sim.add_node_from_config(lbl, cfg, addr);
                if let Some(p) = pos {
                    sim.place_node(id, p);
                }
                id
            } else {
                let mut ecfg = EngineConfig::default();
                let mut congestion_fb = false;
                if let Some(es) = &spec.engine {
                    if let Some(cs) = es.cs_capacity_bytes {
                        ecfg.cs_capacity_bytes = cs;
                    }
                    if let Some(cap) = es.pipeline_channel_cap {
                        ecfg.pipeline_channel_cap = cap;
                    }
                    if let Some(admit) = es.cs_admit_unverified {
                        ecfg.cs_admit_unverified = admit;
                    }
                    congestion_fb = es.congestion_feedback;
                }
                let mut profile = NodeProfile::new(label.clone()).with_config(ecfg);
                if congestion_fb {
                    profile = profile.with_congestion_feedback();
                }
                if let Some(sec_name) = &spec.security {
                    profile = profile.with_security_profile(parse_security_profile(sec_name)?);
                } else if let Some(td) = &mut trust_domain {
                    let _ = td.issue_node(&label)?;
                    profile = profile
                        .with_security_profile(TrustDomain::security_profile(trust_enforce))
                        .with_validator(td.validator());
                }
                let id = sim.add_node_profile(profile);
                if let Some(p) = pos {
                    sim.place_node(id, p);
                }
                id
            };

            if spec.radio {
                sim.attach_radio(id, DEFAULT_MEDIUM, pos.unwrap_or(Position::ORIGIN));
            }
            for med in &spec.radios {
                sim.attach_radio(id, med, pos.unwrap_or(Position::ORIGIN));
            }

            if let Some([vx, vy, vz]) = spec.velocity {
                sim.set_node_mobility(
                    id,
                    Arc::new(LinearMobility {
                        start: pos.unwrap_or(Position::ORIGIN),
                        velocity: (vx, vy, vz),
                    }),
                );
            }
            for app in &spec.apps {
                match &app.name {
                    Some(name) => sim.add_named_app(name, id, app.spec.clone()),
                    None => sim.add_app(id, app.spec.clone()),
                }
            }
            node_ids.push(id);
        }

        // Links — merge `face` presets WITH explicit overrides.
        let mut named_links: HashMap<String, crate::topology::LinkId> = HashMap::new();
        for l in &self.links {
            let a = NodeId(l.a.resolve(&self.nodes)?);
            let b = NodeId(l.b.resolve(&self.nodes)?);
            let mut profile = match &l.face {
                Some(kind) => face_profile_from_name(kind)?,
                None => FaceProfile::udp().with_link(LinkConfig::direct()),
            };
            // Apply explicit overrides on top of the chosen preset (never silently dropped!).
            if let Some(d) = l.delay_ms {
                profile.link.delay = Duration::from_millis(d);
            }
            if let Some(j) = l.jitter_ms {
                profile.link.jitter = Duration::from_millis(j);
            }
            if let Some(loss) = l.loss_rate {
                profile.link.loss_rate = loss;
            }
            if let Some(bw) = l.bandwidth_bps {
                profile.link.bandwidth_bps = bw;
            }
            if let Some(cap) = l.queue_capacity {
                profile.link.queue_capacity = cap;
            }
            if let Some(ecn) = l.ecn_mark_threshold {
                profile.link.ecn_mark_threshold = Some(ecn);
            }
            if let Some(ch) = &l.channel {
                profile = profile.on_channel(get_channel(ch)?);
            }
            let lid = match &l.name {
                Some(name) => {
                    let lid = sim.link_named(name, a, b, profile);
                    named_links.insert(name.clone(), lid);
                    lid
                }
                None => sim.link_profiled(a, b, profile),
            };
            let _ = lid;
        }

        // Routes — by peer name/index OR named parallel link, with explicit cost.
        for r in &self.routes {
            let node = NodeId(r.node.resolve(&self.nodes)?);
            if let Some(link_name) = &r.link {
                let lid = *named_links.get(link_name).ok_or_else(|| {
                    anyhow::anyhow!("route references unknown link {link_name:?}")
                })?;
                sim.add_route_via_link_with_cost(node, &r.prefix, lid, r.cost);
            } else if let Some(nh) = &r.nexthop {
                let nexthop = NodeId(nh.resolve(&self.nodes)?);
                sim.add_route_with_cost(node, &r.prefix, nexthop, r.cost);
            } else {
                bail!(
                    "route for {:?} must specify either `nexthop` or `link`",
                    r.prefix
                );
            }
        }

        for rr in &self.radio_routes {
            let node = NodeId(rr.node.resolve(&self.nodes)?);
            let medium = rr.medium.as_deref().unwrap_or(DEFAULT_MEDIUM);
            sim.add_radio_route_on(node, medium, &rr.prefix);
        }

        for sc in &self.strategies {
            let node = NodeId(sc.node.resolve(&self.nodes)?);
            sim.add_strategy(node, &sc.prefix, &sc.strategy);
        }

        let _ = node_ids;
        Ok((sim, trust_domain))
    }

    /// Apply post-start scenario elements: external UDP bridges (via RIB, never bare FIB!) and
    /// real dynamic routing protocols (`[routing]`: DV or NLSR).
    pub async fn apply_post_start(
        &self,
        fabric: &RunningSimulation,
    ) -> Result<Option<RoutingMesh>> {
        self.apply_bridges(fabric).await?;
        let routing = if let Some(rs) = &self.routing {
            #[cfg(feature = "routing")]
            {
                match rs {
                    RoutingSpec::Dv {
                        network,
                        nodes,
                        advertise,
                        interval_ms,
                    } => {
                        let target_nodes = if nodes.is_empty() {
                            fabric.node_ids()
                        } else {
                            nodes
                                .iter()
                                .map(|nr| nr.resolve_live(fabric))
                                .collect::<Result<Vec<_>>>()?
                        };
                        let advs: Vec<(NodeId, String)> = advertise
                            .iter()
                            .map(|a| Ok((a.node.resolve_live(fabric)?, a.prefix.clone())))
                            .collect::<Result<Vec<_>>>()?;
                        Some(
                            crate::roles::enable_dv_mesh(
                                fabric,
                                network,
                                &target_nodes,
                                &advs,
                                Duration::from_millis(*interval_ms),
                            )
                            .await?,
                        )
                    }
                    RoutingSpec::Nlsr {
                        network,
                        nodes,
                        advertise,
                        hello_interval_secs,
                        routing_calc_interval_secs,
                    } => {
                        let target_nodes = if nodes.is_empty() {
                            fabric.node_ids()
                        } else {
                            nodes
                                .iter()
                                .map(|nr| nr.resolve_live(fabric))
                                .collect::<Result<Vec<_>>>()?
                        };
                        let advs: Vec<(NodeId, String)> = advertise
                            .iter()
                            .map(|a| Ok((a.node.resolve_live(fabric)?, a.prefix.clone())))
                            .collect::<Result<Vec<_>>>()?;
                        Some(
                            crate::roles::enable_nlsr_mesh(
                                fabric,
                                network,
                                &target_nodes,
                                &advs,
                                *hello_interval_secs,
                                *routing_calc_interval_secs,
                            )
                            .await?,
                        )
                    }
                }
            }
            #[cfg(not(feature = "routing"))]
            {
                let _ = rs;
                bail!(
                    "scenario declares [routing] but `ndn-sim` was built without the `routing` feature"
                );
            }
        } else {
            None
        };
        Ok(routing)
    }

    /// Attach every declared `[[bridges]]` UDP face to the live fabric, installing routes via the
    /// RIB (so app registrations merge cleanly instead of overwriting bare FIB entries).
    pub async fn apply_bridges(&self, fabric: &RunningSimulation) -> Result<()> {
        if !self.bridges.is_empty() && !self.kernel.is_wall_clock() {
            bail!(
                "scenario declares {} bridge(s) but uses {:?} kernel; bridges require wall_clock",
                self.bridges.len(),
                self.kernel
            );
        }
        for (i, b) in self.bridges.iter().enumerate() {
            let node = b.node.resolve_live(fabric)?;
            let local = b
                .local
                .parse()
                .with_context(|| format!("bridges[{i}].local"))?;
            let peer = b
                .peer
                .parse()
                .with_context(|| format!("bridges[{i}].peer"))?;
            let face = fabric.bridge_udp_mtu(node, local, peer, b.mtu).await?;
            if let Some(route) = &b.route {
                let prefix = route
                    .parse()
                    .with_context(|| format!("bridges[{i}].route"))?;
                let engine = fabric
                    .engine_of(node)
                    .ok_or_else(|| anyhow::anyhow!("bridges[{i}]: no node {node}"))?;
                crate::config_boot::install_route(&engine, &prefix, face);
            }
        }
        Ok(())
    }
}

fn parse_security_profile(name: &str) -> Result<SecurityProfile> {
    match name {
        "default" => Ok(SecurityProfile::Default),
        "accept-signed" | "accept_signed" => Ok(SecurityProfile::AcceptSigned),
        "disabled" => Ok(SecurityProfile::Disabled),
        other => {
            bail!("unknown security profile {other:?} (expected: default, accept-signed, disabled)")
        }
    }
}

fn face_profile_from_name(name: &str) -> Result<FaceProfile> {
    match name {
        "udp" => Ok(FaceProfile::udp()),
        "tcp" => Ok(FaceProfile::tcp()),
        "quic" => Ok(FaceProfile::quic()),
        "ethernet" | "ether" => Ok(FaceProfile::ethernet()),
        "ble" => Ok(FaceProfile::ble()),
        "ws" | "websocket" | "web-socket" => Ok(FaceProfile::websocket()),
        "shm" => Ok(FaceProfile::shm()),
        "internal" => Ok(FaceProfile::internal()),
        other => bail!(
            "unknown face profile {other:?} (expected: udp, tcp, quic, ethernet, ble, ws, shm, internal)"
        ),
    }
}
