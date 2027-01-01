//! Everyday imports for building and running `ndn-sim` fabrics (`use ndn_sim::prelude::*;`).

pub use crate::Fabric;
pub use crate::app::{AppId, AppSpec, FlowStats, TrafficPattern};
pub use crate::clock_skew::ClockSkew;
pub use crate::des::{DesKernel, DesSession};
pub use crate::faults::{FAULTY, Faults};
#[cfg(not(target_arch = "wasm32"))]
pub use crate::kernel::{DEFAULT_RUN_CEILING, VirtualKernel, VirtualTimeExceeded};
pub use crate::kernel::{SimKernel, WallClockKernel};
pub use crate::medium::{
    CarrierSenseInterference, FreeSpacePathLoss, NoInterference, PerfectPropagation,
    PropagationModel, RangeThreshold,
};
pub use crate::profile::NodeProfile;
pub use crate::radio::{RadioBus, RadioMcs, SimRadioFace};
#[cfg(feature = "quic-overlay")]
pub use crate::roles::mount_quic_overlay_node;
pub use crate::roles::{RoutingMesh, RoutingSpec, TrustDomain, TrustSpec};
#[cfg(feature = "routing")]
pub use crate::roles::{enable_dv_mesh, enable_nlsr_mesh};
#[cfg(feature = "repo")]
pub use crate::roles::{mount_repo, mount_svs_publisher, mount_svs_subscriber};
pub use crate::scenario::{AppRef, KernelSpec, NodeRef, Scenario};
pub use crate::sim_face::{FrameMatcher, HoldRule};
pub use crate::sim_link::{FaceProfile, LinkConfig};
pub use crate::topology::{
    Clock, FaceKind, FaceStats, LinkId, NodeId, RunningSimulation, Simulation, Strategy,
    TopologySnapshot,
};
pub use crate::trace::{
    DropCause, ExplainReport, FabricSnapshot, PacketKind, RadioOutcome, TraceDiff, TraceEvent,
    TraceKind, TraceLog, diff_traces,
};
#[cfg(not(target_arch = "wasm32"))]
pub use crate::validate::{
    Baseline, CheckKernel, Cmp, Fault, FlowField, MetricField, Probe, Property, ScheduledFault,
    TemporalMode, ValidationReport, ValidationSpec, run_validation, run_validation_against,
};
pub use crate::world::{LinearMobility, MobilityModel, Position, RandomWaypointMobility, World};
