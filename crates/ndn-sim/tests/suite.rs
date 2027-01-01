//! Single integration-test suite binary for `ndn-sim`.

#[path = "app.rs"]
mod app;
#[path = "bridge.rs"]
mod bridge;
#[path = "bridge_flow.rs"]
mod bridge_flow;
#[path = "broadcast_segment.rs"]
mod broadcast_segment;
#[path = "clock_skew.rs"]
mod clock_skew;
#[path = "data_path_security.rs"]
mod data_path_security;
#[path = "des_fabric.rs"]
mod des_fabric;
#[path = "des_link.rs"]
mod des_link;
#[path = "des_radio.rs"]
mod des_radio;
#[path = "determinism.rs"]
mod determinism;
#[path = "dx_ergonomics.rs"]
mod dx_ergonomics;
#[path = "fabric.rs"]
mod fabric;
#[path = "face_catalogue.rs"]
mod face_catalogue;
#[path = "faults.rs"]
mod faults;
#[path = "fleet.rs"]
mod fleet;
#[path = "geometry.rs"]
mod geometry;
#[path = "ground_truth.rs"]
mod ground_truth;
#[path = "interop_ndnd.rs"]
mod interop_ndnd;
#[path = "interop_nfd.rs"]
mod interop_nfd;
#[path = "multihop.rs"]
mod multihop;
#[path = "named_time_convergence.rs"]
mod named_time_convergence;
#[path = "named_time_mesh.rs"]
mod named_time_mesh;
#[path = "named_time_svs.rs"]
mod named_time_svs;
#[path = "ndn_radio_mode.rs"]
mod ndn_radio_mode;
#[path = "overhaul_core.rs"]
mod overhaul_core;
#[path = "prefix_accounting.rs"]
mod prefix_accounting;
#[path = "radio_builder.rs"]
mod radio_builder;
#[path = "radio_face.rs"]
mod radio_face;
#[path = "relay_hops.rs"]
mod relay_hops;
#[path = "scenario.rs"]
mod scenario;
#[path = "validation.rs"]
mod validation;
#[path = "virtual_time.rs"]
mod virtual_time;
#[path = "workload.rs"]
mod workload;
#[path = "world_medium.rs"]
mod world_medium;
