//! `NodeProfile` — a named template for a fabric node (ndn-lab).
//!
//! A profile bundles everything needed to instantiate one node so a node can be referred to
//! by one name (`"edge-router"`, `"drone"`, `"phone"`) instead of a pile of config. For
//! this slice it carries a label + the engine [`EngineConfig`]; later slices grow it with
//! apps, strategy/CS choices, and face set. Keeping it a distinct type now is what lets the
//! control API / MCP / GUI spawn nodes from a small palette.

use std::sync::Arc;

use ndn_engine::ForwarderEngine;
use ndn_engine::builder::{EngineBuilder, EngineConfig};
use ndn_security::{SecurityManager, SecurityProfile, Validator};
use ndn_transport::FaceFactory;
use tokio_util::sync::CancellationToken;

use crate::clock_skew::ClockSkew;

/// A template for instantiating a fabric node. (Not `Clone`: `EngineConfig` isn't `Clone`;
/// build a fresh profile per node.)
pub struct NodeProfile {
    /// Human label, surfaced in topology snapshots and the tracer.
    pub label: String,
    /// Engine configuration for the node's `ForwarderEngine`.
    pub config: EngineConfig,
    /// Face factories registered on this node's engine (empty by default). With one registered, the
    /// node's own engine can stand real faces up via `add_face_of_kind` — e.g. a `UdpFaceFactory`
    /// lets a resolver actuate a bearer ON the sim node itself, instead of on a hand-built sibling
    /// engine. `Arc<dyn FaceFactory>` is cheaply cloneable, so it does not reintroduce the
    /// non-`Clone` constraint `EngineConfig` imposes.
    pub factories: Vec<Arc<dyn FaceFactory>>,
    /// How the node validates Data arriving on its sim links (non-local faces). Default
    /// [`SecurityProfile::Default`], as a forwarder's: a plain node has no security manager,
    /// hence no trust anchors, so it fails closed — every key-signed Data crossing a link into
    /// it is refused `untrusted-root` (DigestSha256 Data passes; its own apps' Data, on local
    /// faces, is never validated). Choose [`SecurityProfile::AcceptSigned`] (signature only) or
    /// [`SecurityProfile::Disabled`] (the application validates end to end) explicitly with
    /// [`Self::with_security_profile`], or add anchors to the node's validator. A config-booted
    /// node takes its `[security]` table instead.
    pub security: SecurityProfile,
    /// The node's wall-clock error, if it has one (see [`crate::clock_skew`]). `None` = the node
    /// reads the kernel's clock directly and its skew cannot be changed later; `Some` (even
    /// [`ClockSkew::NONE`]) gives it its own clock, adjustable on the live fabric.
    pub clock_skew: Option<ClockSkew>,
    /// Enable G1 congestion-feedback bridge (LP `CongestionMark` → `LinkSignals.congestion`).
    pub congestion_feedback: bool,
    /// Optional explicit validator attached to the engine.
    pub validator: Option<Arc<Validator>>,
    /// Optional explicit security manager attached to the engine.
    pub security_manager: Option<Arc<SecurityManager>>,
    /// Optional callback to customize the node's [`EngineBuilder`] right before `build()`
    /// (for attaching application-level security, replay guards, suspect marks, cert fetchers,
    /// or custom strategies while keeping `Simulation`'s runtime, `TraceLog`, links, and faults).
    pub builder_hook: Option<Box<dyn FnOnce(EngineBuilder) -> EngineBuilder + Send>>,
    /// Optional pre-built external [`ForwarderEngine`] + its [`CancellationToken`] (e.g. built by
    /// `ndn-agent` / `ndn-data-service` over the simulation's kernel runtime) to attach directly
    /// into `Simulation`'s links, radio media, `partition()`, `hold_link()`, and `TraceLog`.
    pub external: Option<(ForwarderEngine, CancellationToken)>,
}

impl NodeProfile {
    /// A profile with the given label, a default engine config and the `Default` security
    /// profile.
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            config: EngineConfig::default(),
            factories: Vec::new(),
            security: SecurityProfile::Default,
            clock_skew: None,
            congestion_feedback: false,
            validator: None,
            security_manager: None,
            builder_hook: None,
            external: None,
        }
    }

    /// Wrap an already-built external [`ForwarderEngine`] (e.g., created by `ndn-agent` or
    /// `ndn-data-service` on the same kernel runtime) so it participates in `Simulation` links,
    /// radio buses, faults (`partition`, `hold_link`), and `TraceLog`.
    pub fn external(
        label: impl Into<String>,
        engine: ForwarderEngine,
        cancel: CancellationToken,
    ) -> Self {
        let mut p = Self::new(label);
        p.external = Some((engine, cancel));
        p
    }

    /// Override the engine config.
    pub fn with_config(mut self, config: EngineConfig) -> Self {
        self.config = config;
        self
    }

    /// Override how the node validates Data from its links (see [`Self::security`]).
    pub fn with_security_profile(mut self, profile: SecurityProfile) -> Self {
        self.security = profile;
        self
    }

    /// Register a face factory on this node's engine, so `add_face_of_kind` for that `FaceKind`
    /// builds a real face on the node itself (rather than returning `NoFactory`). Chainable.
    pub fn with_face_factory(mut self, factory: Arc<dyn FaceFactory>) -> Self {
        self.factories.push(factory);
        self
    }

    /// Give the node a wall clock that is off by `skew` (see [`crate::clock_skew`]). Chainable.
    pub fn with_clock_skew(mut self, skew: ClockSkew) -> Self {
        self.clock_skew = Some(skew);
        self
    }

    /// Enable the engine's congestion-feedback bridge for LP `CongestionMark`.
    pub fn with_congestion_feedback(mut self) -> Self {
        self.congestion_feedback = true;
        self
    }

    /// Attach a [`Validator`] directly to the node's engine.
    pub fn with_validator(mut self, validator: Arc<Validator>) -> Self {
        self.validator = Some(validator);
        self
    }

    /// Attach a [`SecurityManager`] directly to the node's engine.
    pub fn with_security_manager(mut self, mgr: Arc<SecurityManager>) -> Self {
        self.security_manager = Some(mgr);
        self
    }

    /// Customize the node's [`EngineBuilder`] right before `build()` (keeps `Simulation`'s
    /// kernel runtime, `TraceLog` observers, discovery hub, and links wired automatically).
    pub fn with_builder_hook(
        mut self,
        hook: impl FnOnce(EngineBuilder) -> EngineBuilder + Send + 'static,
    ) -> Self {
        self.builder_hook = Some(Box::new(hook));
        self
    }
}

impl Default for NodeProfile {
    fn default() -> Self {
        Self::new("node")
    }
}
