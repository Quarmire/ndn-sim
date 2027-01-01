//! First-class real-stack roles for `ndn-sim`:
//! - **Dynamic routing** (`ndn-routing` `DvProtocol` and `NlsrProtocol`),
//! - **Trust & security** (`TrustDomain`: deterministic Ed25519 root CA, signed per-node certs,
//!   engine `Validator` wiring, and in-network certificate serving),
//! - **Real workspace apps** (`ndn-repo` `RepoService`, `ndn-sync`/`ndn-app` SVS groups,
//!   `ndn-heap`, `ndn-channel`),
//! - **Real `ndn-link` QUIC overlay** (`OverlayNode`: loopback QUIC admission, relays, hubs,
//!   LinkHello over `ndn_link::EngineFaces`).

use std::collections::HashMap;
#[cfg(feature = "quic-overlay")]
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
#[cfg(feature = "repo")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
#[cfg(feature = "repo")]
use ndn_app::EngineAppExt;
#[cfg(feature = "routing")]
use ndn_discovery_core::NeighborContext;
#[cfg(feature = "routing")]
use ndn_discovery_core::neighbor::{NeighborEntry, NeighborUpdate};
use ndn_engine::ForwarderEngine;
#[cfg(feature = "routing")]
use ndn_engine::RoutingProtocol;
use ndn_face_local::InProcFace;
#[cfg(feature = "quic-overlay")]
use ndn_face_quic::{KeyFingerprint, LinkEndpoint, LinkKey, LinkKeySource, LinkTransportConfig};
#[cfg(feature = "quic-overlay")]
use ndn_link::{
    ConfiguredEndpoints, DirectOptions, EngineFaces, LinkMode, LinkReliability, LinkSetup,
    LinkTrust, Links, PeerSpec, RelayOptions, RelayService, ServePolicy,
};
use ndn_packet::{Data, Name};
#[cfg(feature = "repo")]
use ndn_repo::{Repo, RepoService, RepoServiceConfig};
#[cfg(feature = "routing")]
use ndn_routing::NeighborConfig;
#[cfg(feature = "routing")]
use ndn_routing::nlsr::{NlsrConfig, NlsrIo, NlsrProtocol, NlsrSecurity};
#[cfg(feature = "routing")]
use ndn_routing::protocols::dv::signing::DvTrust;
#[cfg(feature = "routing")]
use ndn_routing::protocols::dv::{DvConfig, DvProtocol};
#[cfg(feature = "quic-overlay")]
use ndn_security::Keyring;
use ndn_security::{
    Certificate, Ed25519Signer, SecurityProfile, SignWith, Signer, TrustSchema, Validator,
    encode_cert_data,
};
#[cfg(feature = "repo")]
use ndn_sync::{MemoryStore, SvSyncConfig};
use serde::{Deserialize, Serialize};
#[cfg(feature = "repo")]
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
#[cfg(feature = "quic-overlay")]
use tokio_util::task::TaskTracker;

#[cfg(any(feature = "routing", feature = "repo", feature = "quic-overlay"))]
use crate::topology::{NodeId, RunningSimulation};

// ---------------------------------------------------------------------------
// 1. Trust & Security (real Ed25519 root CA, signed node certs, Validators)
// ---------------------------------------------------------------------------

/// Declarative trust-domain specification in a [`Scenario`](crate::Scenario).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrustSpec {
    /// Root namespace prefix (e.g. `"/fleet"` or `"/home/alice"`).
    pub namespace: String,
    /// Deterministic seed for the root CA and per-node Ed25519 keys.
    #[serde(default = "default_trust_seed")]
    pub seed: u64,
    /// When `true`, every node's `ForwarderEngine` validates arriving Data against the root anchor
    /// (with `SecurityProfile::Default`). When `false`, certs/signers are provisioned for apps
    /// while forwarders accept signed Data.
    #[serde(default = "default_true")]
    pub enforce_on_forwarders: bool,
}

fn default_trust_seed() -> u64 {
    1
}
fn default_true() -> bool {
    true
}

/// A deterministic, real Ed25519 trust hierarchy for simulated networks: root CA + issued
/// node signers + signed certificates + a pre-seeded [`Validator`].
pub struct TrustDomain {
    pub namespace: Name,
    pub root_signer: Arc<Ed25519Signer>,
    pub root_cert: Certificate,
    pub root_cert_wire: Bytes,
    node_keys: HashMap<String, (Arc<Ed25519Signer>, Certificate, Bytes)>,
    seed: u64,
}

impl TrustDomain {
    /// Create a fresh deterministic root CA for `namespace`.
    pub fn new(namespace: &str, seed: u64) -> Result<Self> {
        let ns = Name::from_str(namespace).context("invalid trust namespace")?;
        let root_key_name = ns.clone().append("KEY").append("root");
        let root_signer = Arc::new(Ed25519Signer::from_seed(
            &seed_bytes(seed, 0),
            root_key_name,
        ));
        let root_cert_name = root_signer
            .key_name()
            .clone()
            .append("self")
            .append_version(1);
        let root_pk = root_signer.public_key_bytes().to_vec();
        let root_cert_wire = futures::executor::block_on(encode_cert_data(
            &root_cert_name,
            &root_pk,
            root_signer.as_ref(),
            0,
            u64::MAX,
        ))
        .map_err(|e| anyhow::anyhow!("encode root cert: {e}"))?;
        let root_cert = Certificate::decode(
            &Data::decode(root_cert_wire.clone())
                .map_err(|e| anyhow::anyhow!("decode root data: {e}"))?,
        )
        .map_err(|e| anyhow::anyhow!("decode root cert: {e}"))?;
        Ok(Self {
            namespace: ns,
            root_signer,
            root_cert,
            root_cert_wire,
            node_keys: HashMap::new(),
            seed,
        })
    }

    /// Issue a real Ed25519 certificate signed by the root CA for `label`
    /// (`<namespace>/<label>/KEY/k1/ca/v=1`).
    pub fn issue_node(&mut self, label: &str) -> Result<(Arc<Ed25519Signer>, Certificate, Bytes)> {
        if let Some(existing) = self.node_keys.get(label) {
            return Ok(existing.clone());
        }
        let idx = (self.node_keys.len() as u64) + 1;
        let key_name = self
            .namespace
            .clone()
            .append(label)
            .append("KEY")
            .append("k1");
        let signer = Arc::new(Ed25519Signer::from_seed(
            &seed_bytes(self.seed, idx),
            key_name,
        ));
        let cert_name = signer.key_name().clone().append("ca").append_version(1);
        let pk = signer.public_key_bytes().to_vec();
        let wire = futures::executor::block_on(encode_cert_data(
            &cert_name,
            &pk,
            self.root_signer.as_ref(),
            0,
            u64::MAX,
        ))
        .map_err(|e| anyhow::anyhow!("encode node cert for {label}: {e}"))?;
        let cert = Certificate::decode(
            &Data::decode(wire.clone()).map_err(|e| anyhow::anyhow!("decode node data: {e}"))?,
        )
        .map_err(|e| anyhow::anyhow!("decode node cert: {e}"))?;
        let entry = (signer, cert, wire);
        self.node_keys.insert(label.to_string(), entry.clone());
        Ok(entry)
    }

    /// Build a [`Validator`] trusting this domain's root CA anchor.
    pub fn validator(&self) -> Arc<Validator> {
        let v = Validator::new(TrustSchema::accept_all());
        v.add_trust_anchor(self.root_cert.clone());
        Arc::new(v)
    }

    /// Serve a node's certificate (and the root certificate) on `engine` so remote validating
    /// forwarders and consumers can fetch the chain over the simulated network.
    pub fn serve_cert_on(
        &self,
        engine: &ForwarderEngine,
        cert_wire: Bytes,
        cancel: CancellationToken,
    ) -> Result<()> {
        let cert_data = Data::decode(cert_wire.clone())
            .map_err(|e| anyhow::anyhow!("decode cert wire: {e}"))?;
        let key_prefix = ndn_security::cert_name::key_name_of(&cert_data.name);
        let root_wire = self.root_cert_wire.clone();
        let root_prefix = ndn_security::cert_name::key_name_of(&self.root_cert.name);

        let face_id = engine.faces().alloc_id();
        let (face, handle) = InProcFace::new(face_id, 64);
        engine.add_face(face, cancel.child_token());
        crate::config_boot::install_route(engine, &key_prefix, face_id);
        crate::config_boot::install_route(engine, &root_prefix, face_id);

        let rt = engine.runtime();
        rt.spawn(Box::pin(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    pkt = handle.recv() => match pkt {
                        Some(raw) => {
                            if let Ok(interest) = ndn_packet::Interest::decode(raw) {
                                if interest.name.has_prefix(&key_prefix) {
                                    let _ = handle.send(cert_wire.clone()).await;
                                } else if interest.name.has_prefix(&root_prefix) {
                                    let _ = handle.send(root_wire.clone()).await;
                                }
                            }
                        }
                        None => break,
                    }
                }
            }
        }));
        Ok(())
    }

    /// Helper for signing a payload with a previously issued node key.
    pub async fn sign_data(&self, label: &str, name: Name, payload: &[u8]) -> Result<Bytes> {
        let (signer, _, _) = self
            .node_keys
            .get(label)
            .ok_or_else(|| anyhow::anyhow!("no issued key for node {label:?}"))?;
        let wire = ndn_packet::encode::DataBuilder::new(name, payload)
            .freshness(Duration::from_secs(4))
            .sign_with(signer.as_ref())
            .await
            .map_err(|e| anyhow::anyhow!("sign data: {e}"))?;
        Ok(wire)
    }

    /// Recommended [`SecurityProfile`] for nodes in this domain.
    pub fn security_profile(enforce_on_forwarders: bool) -> SecurityProfile {
        if enforce_on_forwarders {
            SecurityProfile::Default
        } else {
            SecurityProfile::AcceptSigned
        }
    }
}

fn seed_bytes(base: u64, index: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut state = base
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(index.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        .wrapping_add(1);
    for chunk in out.chunks_exact_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Dynamic Routing (real ndn-routing DV & NLSR)
// ---------------------------------------------------------------------------

/// Prefix advertisement for a router participating in dynamic routing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdvertiseSpec {
    pub node: crate::scenario::NodeRef,
    pub prefix: String,
}

/// Declarative dynamic routing specification in a [`Scenario`](crate::Scenario).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum RoutingSpec {
    /// Real `ndn-routing` distance-vector (`DvProtocol`).
    Dv {
        #[serde(default = "default_network")]
        network: String,
        #[serde(default)]
        nodes: Vec<crate::scenario::NodeRef>,
        #[serde(default)]
        advertise: Vec<AdvertiseSpec>,
        #[serde(default = "default_dv_interval_ms")]
        interval_ms: u64,
    },
    /// Real `ndn-routing` link-state (`NlsrProtocol`).
    Nlsr {
        #[serde(default = "default_network")]
        network: String,
        #[serde(default)]
        nodes: Vec<crate::scenario::NodeRef>,
        #[serde(default)]
        advertise: Vec<AdvertiseSpec>,
        #[serde(default = "default_nlsr_hello_secs")]
        hello_interval_secs: u32,
        #[serde(default = "default_nlsr_calc_secs")]
        routing_calc_interval_secs: u32,
    },
}

fn default_network() -> String {
    "/ndn".to_string()
}
fn default_dv_interval_ms() -> u64 {
    1_000
}
fn default_nlsr_hello_secs() -> u32 {
    2
}
fn default_nlsr_calc_secs() -> u32 {
    2
}

/// Live handle to a running dynamic routing mesh (DV or NLSR) on a [`RunningSimulation`].
pub struct RoutingMesh {
    #[cfg(feature = "routing")]
    pub dv: HashMap<NodeId, Arc<DvProtocol>>,
    #[cfg(feature = "routing")]
    pub nlsr: HashMap<NodeId, Arc<NlsrProtocol>>,
}

/// Enable real `ndn-routing` `DvProtocol` across `nodes` on a live fabric.
///
/// Wires per-node `InProcFace` fetch/produce pairs, seeds every neighbor face from the fabric's
/// links, calls `DvProtocol::prepare`, enables the protocol in `engine.routing()`, and advertises
/// `advertisements`.
#[cfg(feature = "routing")]
pub async fn enable_dv_mesh(
    fabric: &RunningSimulation,
    network: &str,
    nodes: &[NodeId],
    advertisements: &[(NodeId, String)],
    interval: Duration,
) -> Result<RoutingMesh> {
    let net_name = Name::from_str(network).context("invalid DV network prefix")?;
    let boot = (fabric.clock().now_ns() / 1_000_000_000).max(1);
    let router_names: HashMap<NodeId, Name> = nodes
        .iter()
        .map(|&n| {
            let lbl = fabric
                .node_name(n)
                .unwrap_or_else(|| format!("r{}", n.0))
                .replace('#', "-");
            (n, net_name.clone().append(lbl))
        })
        .collect();

    let mut dv_map = HashMap::new();
    for &node in nodes {
        let engine = fabric
            .engine_of(node)
            .ok_or_else(|| anyhow::anyhow!("DV mesh: unknown node {node}"))?;
        let cancel = fabric
            .node_cancel(node)
            .ok_or_else(|| anyhow::anyhow!("DV mesh: unknown node {node}"))?;

        let fetch_id = engine.faces().alloc_id();
        let (fetch_face, fetch_handle) = InProcFace::new(fetch_id, 256);
        engine.add_face(fetch_face, cancel.child_token());

        let produce_id = engine.faces().alloc_id();
        let (produce_face, produce_handle) = InProcFace::new(produce_id, 256);
        engine.add_face(produce_face, cancel.child_token());

        let mut cfg = DvConfig::new(net_name.clone(), router_names[&node].clone(), boot);
        cfg.adv_sync_interval = interval;
        cfg.pfx_sync_interval = interval;
        cfg.router_dead_interval = interval.saturating_mul(3).max(Duration::from_secs(2));

        let dv = DvProtocol::with_io(
            cfg,
            fetch_handle,
            produce_handle,
            produce_id,
            DvTrust::insecure(None).into(),
        );

        // Seed every directly-linked peer in the mesh as an Established DV neighbor face.
        for &peer in nodes {
            if peer == node {
                continue;
            }
            if let Some(fid) = fabric.face_between(node, peer) {
                let peer_name = router_names[&peer].clone();
                let mut entry = NeighborEntry::new(peer_name);
                entry.state = ndn_discovery_core::NeighborState::Established {
                    last_seen: fabric.clock().now(),
                };
                entry.faces.push((
                    fid,
                    ndn_transport::MacAddr([0u8; 6]),
                    format!("sim-face-{}", fid.0),
                ));
                engine
                    .discovery_ctx()
                    .update_neighbor(NeighborUpdate::Upsert(entry));
            }
        }

        fabric.register_discovery(
            node,
            Arc::clone(&dv) as Arc<dyn ndn_discovery_core::DiscoveryProtocol>,
        )?;
        dv.prepare(&engine, fetch_id);
        engine
            .routing()
            .enable(Arc::clone(&dv) as Arc<dyn RoutingProtocol>)
            .await;

        for (adv_node, prefix) in advertisements {
            if *adv_node == node {
                let p = Name::from_str(prefix)
                    .with_context(|| format!("invalid DV advertise prefix {prefix:?}"))?;
                dv.prefix_table().announce_local(p, 0);
            }
        }

        dv_map.insert(node, dv);
    }

    Ok(RoutingMesh {
        dv: dv_map,
        nlsr: HashMap::new(),
    })
}

/// Enable real `ndn-routing` `NlsrProtocol` across `nodes` on a live fabric.
#[cfg(feature = "routing")]
pub async fn enable_nlsr_mesh(
    fabric: &RunningSimulation,
    network: &str,
    nodes: &[NodeId],
    advertisements: &[(NodeId, String)],
    hello_interval_secs: u32,
    routing_calc_interval_secs: u32,
) -> Result<RoutingMesh> {
    let net_name = Name::from_str(network).context("invalid NLSR network prefix")?;
    let mut trust = TrustDomain::new(network, 0x4E4C_5352)?;
    let router_names: HashMap<NodeId, Name> = nodes
        .iter()
        .map(|&n| {
            let lbl = fabric
                .node_name(n)
                .unwrap_or_else(|| format!("r{}", n.0))
                .replace('#', "-");
            (n, net_name.clone().append(lbl))
        })
        .collect();

    let mut nlsr_map = HashMap::new();
    for &node in nodes {
        let engine = fabric
            .engine_of(node)
            .ok_or_else(|| anyhow::anyhow!("NLSR mesh: unknown node {node}"))?;
        let cancel = fabric
            .node_cancel(node)
            .ok_or_else(|| anyhow::anyhow!("NLSR mesh: unknown node {node}"))?;

        let mut neighbors = Vec::new();
        let mut neighbor_face_ids = Vec::new();
        let mut hello_neighbor_handles = Vec::new();
        for &peer in nodes {
            if peer == node {
                continue;
            }
            if let Some(fid) = fabric.face_between(node, peer) {
                let peer_name = router_names[&peer].clone();
                neighbors.push(NeighborConfig {
                    name: peer_name.clone(),
                    face_uri: format!("sim://face#{}", fid.0),
                    link_cost: 10.0,
                });
                neighbor_face_ids.push((peer_name.clone(), fid));
                let cid = engine.faces().alloc_id();
                let (cface, chandle) = InProcFace::new(cid, 64);
                engine.add_face(cface, cancel.child_token());
                hello_neighbor_handles.push((peer_name, chandle));
            }
        }

        let sync_id = engine.faces().alloc_id();
        let (sync_face, sync_handle) = InProcFace::new(sync_id, 256);
        engine.add_face(sync_face, cancel.child_token());

        let fetch_id = engine.faces().alloc_id();
        let (fetch_face, fetch_handle) = InProcFace::new(fetch_id, 256);
        engine.add_face(fetch_face, cancel.child_token());

        let mut name_prefixes = Vec::new();
        for (adv_node, prefix) in advertisements {
            if *adv_node == node {
                name_prefixes.push(Name::from_str(prefix)?);
            }
        }

        let cfg = NlsrConfig {
            own_router: router_names[&node].clone(),
            network: net_name.clone(),
            lsa_prefix: NlsrConfig::default_lsa_prefix(&net_name),
            sync_prefix: NlsrConfig::default_sync_prefix(&net_name),
            neighbors,
            name_prefixes,
            hello_interval_secs,
            routing_calc_interval_secs,
            adj_lsa_build_interval_secs: routing_calc_interval_secs.min(2),
            ..Default::default()
        };

        let sec = Arc::new(NlsrSecurity::Unverified { key: None });
        let io = NlsrIo {
            neighbor_face_ids,
            hello_neighbor_handles,
            sync_handle,
            fetch_handle,
        };
        let nlsr = NlsrProtocol::with_io(cfg, sec, io);
        engine
            .routing()
            .enable(Arc::clone(&nlsr) as Arc<dyn RoutingProtocol>)
            .await;

        let lbl = fabric
            .node_name(node)
            .unwrap_or_else(|| format!("r{}", node.0));
        let (_, _, cert_wire) = trust.issue_node(&lbl)?;
        trust.serve_cert_on(&engine, cert_wire, cancel)?;

        nlsr_map.insert(node, nlsr);
    }

    Ok(RoutingMesh {
        dv: HashMap::new(),
        nlsr: nlsr_map,
    })
}

// ---------------------------------------------------------------------------
// 3. Real Workspace Apps (ndn-repo, ndn-sync/SVS, ndn-heap, ndn-channel)
// ---------------------------------------------------------------------------

/// Handle to a running real workspace app mounted on a simulated node.
#[cfg(feature = "repo")]
pub struct MountedService {
    cancel: CancellationToken,
    pub count: Arc<AtomicU64>,
}

#[cfg(feature = "repo")]
impl MountedService {
    pub fn stop(&self) {
        self.cancel.cancel();
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

/// Mount a real [`ndn_repo::RepoService`] (backed by `MemoryStore`) onto `node`'s forwarder.
#[cfg(feature = "repo")]
pub fn mount_repo(
    fabric: &RunningSimulation,
    node: NodeId,
    repo_prefix: &str,
    initial_groups: &[&str],
    two_phase_ingest: bool,
) -> Result<MountedService> {
    let engine = fabric
        .engine_of(node)
        .ok_or_else(|| anyhow::anyhow!("mount_repo: unknown node {node}"))?;
    let parent_cancel = fabric
        .node_cancel(node)
        .ok_or_else(|| anyhow::anyhow!("mount_repo: unknown node {node}"))?;
    let cancel = parent_cancel.child_token();

    let prefix = Name::from_str(repo_prefix).context("invalid repo prefix")?;
    let groups: Vec<Name> = initial_groups
        .iter()
        .map(|g| Name::from_str(g))
        .collect::<std::result::Result<_, _>>()
        .context("invalid repo group prefix")?;

    let store = Arc::new(MemoryStore::new());
    let repo = Repo::new(store);
    let cfg = RepoServiceConfig {
        node_id: fabric
            .node_name(node)
            .unwrap_or_else(|| format!("repo-{}", node.0)),
        initial_groups: groups,
        two_phase_ingest,
        svs: SvSyncConfig::default(),
        ..Default::default()
    };

    let face_id = engine.faces().alloc_id();
    let (inproc_face, inproc_handle) = InProcFace::new(face_id, 256);
    engine.add_face(inproc_face, cancel.child_token());

    let (send_tx, mut send_rx) = mpsc::channel::<Bytes>(256);
    let (recv_tx, recv_rx) = mpsc::channel::<Bytes>(256);
    let (reg_tx, mut reg_rx) = mpsc::channel::<Name>(64);

    let service = RepoService::new(repo, prefix.clone(), send_tx, cfg).with_registration(reg_tx);
    for p in service.registered_prefixes() {
        crate::config_boot::install_route(&engine, &p, face_id);
    }

    let count = Arc::new(AtomicU64::new(0));
    let rt = engine.runtime();

    // Bridge RepoService outbound/inbound to InProcFace + dynamic prefix registrations.
    let eng_reg = engine.clone();
    let c_reg = cancel.child_token();
    rt.spawn(Box::pin(async move {
        loop {
            tokio::select! {
                biased;
                _ = c_reg.cancelled() => break,
                p = reg_rx.recv() => match p {
                    Some(name) => crate::config_boot::install_route(&eng_reg, &name, face_id),
                    None => break,
                }
            }
        }
    }));

    let c_io = cancel.child_token();
    let count_io = Arc::clone(&count);
    rt.spawn(Box::pin(async move {
        let handle = inproc_handle;
        loop {
            tokio::select! {
                biased;
                _ = c_io.cancelled() => break,
                out = send_rx.recv() => match out {
                    Some(pkt) => {
                        count_io.fetch_add(1, Ordering::Relaxed);
                        if handle.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                inc = handle.recv() => match inc {
                    Some(pkt) => {
                        if recv_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }));

    let c_srv = cancel.child_token();
    let srv_cancel = service.cancel_token();
    rt.spawn(Box::pin(async move {
        tokio::select! {
            biased;
            _ = c_srv.cancelled() => { srv_cancel.cancel(); }
            _ = service.run(recv_rx) => {}
        }
    }));

    Ok(MountedService { cancel, count })
}

/// Mount a real SVS publisher (`ndn_app::EngineAppExt::app_node`) on `node`.
#[cfg(feature = "repo")]
pub async fn mount_svs_publisher(
    fabric: &RunningSimulation,
    node: NodeId,
    group: &str,
    member_prefix: &str,
    interval: Duration,
    count_limit: u64,
    payload: Bytes,
) -> Result<MountedService> {
    let engine = fabric
        .engine_of(node)
        .ok_or_else(|| anyhow::anyhow!("mount_svs_publisher: unknown node {node}"))?;
    let cancel = fabric
        .node_cancel(node)
        .ok_or_else(|| anyhow::anyhow!("mount_svs_publisher: unknown node {node}"))?
        .child_token();

    let group_name = Name::from_str(group).context("invalid SVS group")?;
    let member_name = Name::from_str(member_prefix).context("invalid SVS member prefix")?;
    let app_node = engine.app_node(cancel.child_token());
    let publisher = app_node
        .publish(group_name, member_name)
        .await
        .map_err(|e| anyhow::anyhow!("SVS publish setup: {e}"))?;

    let count = Arc::new(AtomicU64::new(0));
    let c_run = cancel.child_token();
    let count_run = Arc::clone(&count);
    let rt = engine.runtime();
    let rt_sleep = Arc::clone(&rt);
    rt.spawn(Box::pin(async move {
        let mut sent = 0u64;
        loop {
            if c_run.is_cancelled() || (count_limit > 0 && sent >= count_limit) {
                break;
            }
            if publisher.put(&payload).await.is_ok() {
                sent += 1;
                count_run.store(sent, Ordering::Relaxed);
            }
            tokio::select! {
                biased;
                _ = c_run.cancelled() => break,
                _ = rt_sleep.sleep(interval) => {}
            }
        }
    }));

    Ok(MountedService { cancel, count })
}

/// Mount a real SVS subscriber (`ndn_app::EngineAppExt::app_node`) on `node`.
#[cfg(feature = "repo")]
pub async fn mount_svs_subscriber(
    fabric: &RunningSimulation,
    node: NodeId,
    group: &str,
    member_prefix: &str,
) -> Result<MountedService> {
    let engine = fabric
        .engine_of(node)
        .ok_or_else(|| anyhow::anyhow!("mount_svs_subscriber: unknown node {node}"))?;
    let cancel = fabric
        .node_cancel(node)
        .ok_or_else(|| anyhow::anyhow!("mount_svs_subscriber: unknown node {node}"))?
        .child_token();

    let group_name = Name::from_str(group).context("invalid SVS group")?;
    let member_name = Name::from_str(member_prefix).context("invalid SVS member prefix")?;
    let app_node = engine.app_node(cancel.child_token());
    let mut sub = app_node
        .subscribe(group_name, member_name)
        .await
        .map_err(|e| anyhow::anyhow!("SVS subscribe setup: {e}"))?;

    let count = Arc::new(AtomicU64::new(0));
    let c_run = cancel.child_token();
    let count_run = Arc::clone(&count);
    let rt = engine.runtime();
    rt.spawn(Box::pin(async move {
        loop {
            tokio::select! {
                biased;
                _ = c_run.cancelled() => break,
                sample = sub.recv() => match sample {
                    Some(_) => { count_run.fetch_add(1, Ordering::Relaxed); }
                    None => break,
                }
            }
        }
    }));

    Ok(MountedService { cancel, count })
}

// ---------------------------------------------------------------------------
// 4. Real ndn-link QUIC Overlay (loopback QUIC peer admission on sim engines)
// ---------------------------------------------------------------------------

#[cfg(feature = "quic-overlay")]
struct SimLinkTrust {
    keyring: Arc<Keyring>,
    own_chain: Vec<Bytes>,
    own_cert: Certificate,
    own_fp: KeyFingerprint,
}

#[cfg(feature = "quic-overlay")]
impl LinkTrust for SimLinkTrust {
    fn keyring(&self) -> &Arc<Keyring> {
        &self.keyring
    }

    fn own_chain(&self) -> Vec<Bytes> {
        self.own_chain.clone()
    }

    fn known_certificate(&self, name: &Name) -> Option<Certificate> {
        if *name == *self.own_cert.name {
            Some(self.own_cert.clone())
        } else {
            None
        }
    }

    fn known_certificate_of_key(&self, fingerprint: &KeyFingerprint) -> Option<Certificate> {
        if *fingerprint == self.own_fp {
            Some(self.own_cert.clone())
        } else {
            None
        }
    }
}

/// Live handle to a real `ndn-link` QUIC overlay node mounted on a simulated `ForwarderEngine`.
#[cfg(feature = "quic-overlay")]
pub struct OverlayNode {
    pub node: NodeId,
    pub fingerprint: KeyFingerprint,
    pub bound: SocketAddr,
    pub links: Arc<Links>,
    cancel: CancellationToken,
    tasks: TaskTracker,
}

#[cfg(feature = "quic-overlay")]
impl OverlayNode {
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

/// Mount a real `ndn-link` QUIC overlay endpoint onto `node`'s `ForwarderEngine` (using
/// `ndn_link::EngineFaces` and real loopback QUIC sockets).
///
/// Requires a Tokio I/O-capable kernel (`WallClockKernel` or `VirtualKernel`).
#[cfg(feature = "quic-overlay")]
pub fn mount_quic_overlay_node(
    fabric: &RunningSimulation,
    node: NodeId,
    seed: u64,
    bind: SocketAddr,
    peers: Vec<(KeyFingerprint, Vec<SocketAddr>)>,
    serve: ServePolicy,
) -> Result<OverlayNode> {
    let engine = fabric
        .engine_of(node)
        .ok_or_else(|| anyhow::anyhow!("mount_quic_overlay_node: unknown node {node}"))?;
    let cancel = fabric
        .node_cancel(node)
        .ok_or_else(|| anyhow::anyhow!("mount_quic_overlay_node: unknown node {node}"))?
        .child_token();

    let ns = Name::from_str(&format!("/sim/node-{}", node.0))?;
    let root_key_name = ns.clone().append("KEY").append("root");
    let root_cert_name = ndn_security::cert_name::new_cert_name(&root_key_name, "self");
    let root_signer = Ed25519Signer::from_seed(
        &seed_bytes(seed.wrapping_add(10_000), node.0 as u64),
        root_key_name,
    );
    let root_pub = root_signer
        .public_key()
        .ok_or_else(|| anyhow::anyhow!("overlay root missing public key"))?;
    let root_cert_wire = futures::executor::block_on(encode_cert_data(
        &root_cert_name,
        &root_pub,
        &root_signer,
        0,
        u64::MAX,
    ))
    .map_err(|e| anyhow::anyhow!("encode overlay root cert: {e}"))?;

    let ca_key_name = ns.clone().append("CA").append("KEY").append("ca");
    let ca_cert_name = ndn_security::cert_name::new_cert_name(&ca_key_name, "NA");
    let ca_signer = Ed25519Signer::from_seed(
        &seed_bytes(seed.wrapping_add(20_000), node.0 as u64),
        ca_key_name,
    );
    let ca_pub = ca_signer
        .public_key()
        .ok_or_else(|| anyhow::anyhow!("overlay CA missing public key"))?;
    let ca_cert_wire = futures::executor::block_on(encode_cert_data(
        &ca_cert_name,
        &ca_pub,
        &root_signer,
        0,
        u64::MAX,
    ))
    .map_err(|e| anyhow::anyhow!("encode overlay CA cert: {e}"))?;

    let key_name = ns
        .clone()
        .append("member")
        .append("dev")
        .append("KEY")
        .append("k1");
    let cert_name = ndn_security::cert_name::new_cert_name(&key_name, "NDNCERT");
    let signer = Arc::new(Ed25519Signer::from_seed(
        &seed_bytes(seed, node.0 as u64),
        key_name,
    ));
    let pub_key = signer
        .public_key()
        .ok_or_else(|| anyhow::anyhow!("overlay signer missing public key"))?;
    let own_cert_wire = futures::executor::block_on(encode_cert_data(
        &cert_name,
        &pub_key,
        &ca_signer,
        0,
        u64::MAX,
    ))
    .map_err(|e| anyhow::anyhow!("encode overlay device cert: {e}"))?;
    let own_cert_data = Data::decode(own_cert_wire.clone())
        .map_err(|e| anyhow::anyhow!("decode overlay cert data: {e}"))?;
    let own_cert = Certificate::decode(&own_cert_data)
        .map_err(|e| anyhow::anyhow!("parse overlay cert: {e}"))?;
    let link_key =
        LinkKey::from_signer(signer).map_err(|e| anyhow::anyhow!("overlay link key: {e}"))?;
    let fingerprint = link_key.fingerprint();
    let key: Arc<dyn LinkKeySource> = Arc::new(link_key);

    let transport = LinkTransportConfig::default();
    let endpoint = LinkEndpoint::bind(bind, Arc::clone(&key), &transport, true)
        .map_err(|e| anyhow::anyhow!("bind ndn-link QUIC endpoint at {bind}: {e}"))?;
    let bound = endpoint
        .local_addr()
        .map_err(|e| anyhow::anyhow!("overlay local_addr: {e}"))?;

    let mut peer_specs = Vec::with_capacity(peers.len());
    for (idx, (fp, addrs)) in peers.into_iter().enumerate() {
        peer_specs.push(PeerSpec {
            label: format!("peer-{idx}"),
            key: Some(fp),
            endpoints: addrs.into_iter().map(|a| a.to_string()).collect(),
            mode: LinkMode::Always,
            persistent: true,
            ..Default::default()
        });
    }

    let setup = LinkSetup {
        key,
        trust: Arc::new(SimLinkTrust {
            keyring: Arc::new(Keyring::new()),
            own_chain: vec![own_cert_wire, ca_cert_wire, root_cert_wire],
            own_cert,
            own_fp: fingerprint,
        }),
        faces: Arc::new(EngineFaces(engine)),
        paths: Arc::new(ConfiguredEndpoints),
        candidates: vec![Arc::new(ndn_link::HostCandidates {
            include_local: true,
        })],
        socket: Some(Arc::new(endpoint)),
        transport,
        relays: RelayOptions::default(),
        service: RelayService {
            serve,
            ..Default::default()
        },
        direct: DirectOptions::default(),
        peers: peer_specs,
        reliability: LinkReliability::default(),
    };

    let tasks = TaskTracker::new();
    let links = Links::start(setup, cancel.child_token(), &tasks);
    Ok(OverlayNode {
        node,
        fingerprint,
        bound,
        links,
        cancel,
        tasks,
    })
}
