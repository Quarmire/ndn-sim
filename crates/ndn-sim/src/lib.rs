//! **ndn-sim** — deterministic in-process NDN network simulator for rapid experimentation and
//! build validation.
//!
//! Runs multi-node networks of real `ndn-engine::ForwarderEngine`s over pluggable deterministic
//! clocks ([`VirtualKernel`], [`DesKernel`], [`WallClockKernel`]), bounded per-link TX queues
//! with tail-drop and NDNLPv2 ECN marking, named multi-link / multi-radio topologies, a unified
//! ring-buffered [`TraceLog`], and first-class real-stack roles (`ndn-routing` DV/NLSR,
//! `ndn-link` QUIC overlays, `TrustDomain` PKI/validators, `ndn-repo`, SVS).
//!
//! The `ndn-lab` CLI lives in the sibling `crates/ndn-lab` binary crate.

#![allow(missing_docs)]

pub mod app;
pub mod bridge;
pub mod clock_skew;
mod config_boot;
pub mod des;
pub mod energy;
pub mod faults;
pub mod geometry;
pub mod kernel;
pub mod link_model;
pub mod medium;
pub mod netstat;
pub mod prelude;
pub mod profile;
pub mod radio;
pub mod roles;
pub mod scenario;
pub mod shared_channel;
pub mod sim_face;
pub mod sim_link;
mod sim_udp;
pub mod topo;
pub mod topology;
pub mod trace;
#[cfg(not(target_arch = "wasm32"))]
pub mod validate;
pub mod wifi;
pub mod world;

pub use app::{AppHandle, AppId, AppSpec, FlowStats, TrafficPattern};
pub use clock_skew::ClockSkew;
pub use des::{DesKernel, DesSession};
pub use energy::{EnergyAccount, EnergyAccounts, EnergyModel, RadioEnergyModel};
pub use faults::{FAULTY, Fate, FaultStream, Faults};
pub use geometry::{Obstacle, ObstructedPropagation};
#[cfg(not(target_arch = "wasm32"))]
pub use kernel::{DEFAULT_RUN_CEILING, VirtualKernel, VirtualTimeExceeded};
pub use kernel::{SimKernel, WallClockKernel};
pub use link_model::{LinkModel, NOISE_FLOOR_DBM};
pub use medium::{
    AdjacentLeakChannel, CarrierSenseInterference, ChannelModel, Delivery, DeliveryReason,
    FreeSpacePathLoss, InterferenceModel, NoInterference, OrthogonalChannels, PerfectPropagation,
    PropagationModel, RangeThreshold, TxContext,
};
pub use netstat::{PrefixCounters, PrefixSample, PrefixStats};
pub use profile::NodeProfile;
pub use radio::{RadioBus, RadioMcs, RadioRx, SimRadioFace};
pub use roles::{AdvertiseSpec, RoutingMesh, RoutingSpec, TrustDomain, TrustSpec};
#[cfg(feature = "repo")]
pub use roles::{MountedService, mount_repo, mount_svs_publisher, mount_svs_subscriber};
#[cfg(feature = "quic-overlay")]
pub use roles::{OverlayNode, mount_quic_overlay_node};
#[cfg(feature = "routing")]
pub use roles::{enable_dv_mesh, enable_nlsr_mesh};
pub use scenario::{
    AppRef, BridgeSpec, ChannelSpec, EngineSpec, EnvSpec, InterferenceSpec, KernelSpec,
    NamedMediumSpec, NodeAppSpec, NodeRef, NodeSpec, ObstacleSpec, PeerLinkSpec, PropSpec,
    RadioMediumSpec, RadioRouteSpec, RouteSpec, Scenario, ScenarioLink, StrategyChoiceSpec,
};
pub use shared_channel::{ChannelStats, SharedChannel};
pub use sim_face::{FrameMatcher, HoldRule, LinkState, SimFace};
pub use sim_link::{DEFAULT_TX_QUEUE_CAPACITY, FaceProfile, LinkConfig, SimLink};
pub use sim_udp::UdpDatagram;
pub use topology::{
    Clock, DEFAULT_MEDIUM, FaceKind, FaceStats, LinkId, LinkInfo, LpCounters, NodeId, NodeInfo,
    RouteExplanation, RouteNexthop, RunningSimulation, Simulation, Strategy, TopologySnapshot,
};
pub use trace::{
    DEFAULT_TRACE_CAPACITY, DropCause, ExplainReport, FabricSnapshot, LinkMetrics, NodeMetrics,
    PacketKind, RadioOutcome, TraceDiff, TraceEvent, TraceKind, TraceLog, classify_wire,
    diff_traces,
};
#[cfg(not(target_arch = "wasm32"))]
pub use validate::{
    Agg, Baseline, BaselineCheck, CheckKernel, Cmp, Direction, Fault, FlowField, MetricField,
    Observation, Probe, Property, PropertyAgg, PropertyResult, RegressionResult, RunReport,
    SamplePoint, ScheduledFault, TemporalMode, ValidationReport, ValidationSpec, run_validation,
    run_validation_against,
};
pub use wifi::{AccessCategory, WifiMode, broadcast_airtime, frame_airtime};
pub use world::{
    Environment, FreeSpace, LinearMobility, MobilityModel, Position, RandomWaypointMobility,
    StaticMobility, UniformAttenuation, WaypointMobility, World, WorldView,
};

/// The live fabric handle (alias for [`RunningSimulation`]).
pub type Fabric = RunningSimulation;
