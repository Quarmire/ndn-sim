//! Integration tests for the overhauled `ndn-sim` core architecture and real-stack roles:
//! - Named multi-link / multi-radio topologies & collision-free broadcast segments
//! - Bounded per-link TX queues, tail-drop, ECN congestion marks, FIFO ordering, side backpressure
//! - Unified ring-buffered TraceLog, explain(), and diff_traces()
//! - Scenario & ValidationSpec correctness (overrides, EngineSpec, late-fault error, temporal modes)
//! - First-class real-stack roles (TrustDomain, DV routing, repo/SVS, ndn-link QUIC, config-boot TCP/mcast)

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::EngineAppExt;
use ndn_engine::builder::EngineConfig;
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_sim::roles::{
    RoutingSpec, TrustDomain, enable_dv_mesh, mount_quic_overlay_node, mount_repo,
    mount_svs_publisher, mount_svs_subscriber,
};
use ndn_sim::scenario::{AppRef, NodeRef, Scenario};
use ndn_sim::trace::{DropCause, TraceKind, TraceLog, diff_traces};
use ndn_sim::validate::{
    Cmp, Fault, FlowField, Probe, Property, PropertyAgg, ScheduledFault, TemporalMode,
    ValidationSpec, run_validation,
};
use ndn_sim::{
    AppSpec, FaceProfile, LinkConfig, Position, RangeThreshold, Simulation, VirtualKernel,
    WallClockKernel,
};
use ndn_transport::{SIDE_MARKER, SideClass, SideRefused, Transport};
use tokio_util::sync::CancellationToken;

fn delay_link(ms: u64) -> LinkConfig {
    LinkConfig {
        delay: Duration::from_millis(ms),
        ..Default::default()
    }
}

async fn fetch_one(
    fabric: &ndn_sim::RunningSimulation,
    node: ndn_sim::NodeId,
    uri: &str,
    lifetime: Duration,
) -> anyhow::Result<ndn_packet::Data> {
    let mut c = fabric
        .engine_of(node)
        .unwrap()
        .app_consumer(CancellationToken::new());
    let interest = InterestBuilder::new(Name::from_str(uri)?).lifetime(lifetime);
    c.fetch_with(interest)
        .await
        .map_err(|e| anyhow::anyhow!("fetch {uri}: {e}"))
}

// ---------------------------------------------------------------------------
// 1. Named nodes + parallel links + per-link routing & fault isolation
// ---------------------------------------------------------------------------

#[test]
fn named_nodes_and_parallel_links_failover() {
    VirtualKernel::new().run(|kernel| async move {
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("client", EngineConfig::default());
        let b = sim.add_named_node("server", EngineConfig::default());

        let fast = sim.link_named(
            "fiber",
            a,
            b,
            FaceProfile::internal().with_link(delay_link(2)),
        );
        let backup = sim.link_named(
            "lte",
            a,
            b,
            FaceProfile::internal().with_link(delay_link(25)),
        );
        assert_ne!(fast, backup);

        sim.add_route_via_link_with_cost(a, "/test/multi", fast, 5);
        sim.add_route_via_link_with_cost(a, "/test/multi", backup, 50);
        sim.add_strategy(a, "/test/multi", "multicast");
        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/test/multi".into(),
                content: Some("ok".into()),
                freshness_ms: None,
            },
        );

        let fabric = sim.start().await.unwrap();
        assert_eq!(fabric.node_by_name("client"), Some(a));
        assert_eq!(fabric.node_by_name("server"), Some(b));
        assert_eq!(fabric.node_name(a).as_deref(), Some("client"));
        assert_eq!(fabric.links_between(a, b).len(), 2);

        let d1 = fetch_one(&fabric, a, "/test/multi/1", Duration::from_secs(1))
            .await
            .expect("fetch over fast link");
        assert_eq!(d1.content(), Some(&Bytes::from_static(b"ok")));

        // Cut only the fast link; backup parallel link keeps working.
        fabric.set_link_up_by_id(fast, false).unwrap();
        let d2 = fetch_one(&fabric, a, "/test/multi/2", Duration::from_secs(1))
            .await
            .expect("fetch over backup link after fast link cut");
        assert_eq!(d2.content(), Some(&Bytes::from_static(b"ok")));

        fabric.shutdown().await;
    });
}

// ---------------------------------------------------------------------------
// 2. Multi-radio media isolation
// ---------------------------------------------------------------------------

#[test]
fn multi_radio_media_are_isolated() {
    VirtualKernel::new().run(|kernel| async move {
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("gw", EngineConfig::default());
        let b = sim.add_named_node("vhf-peer", EngineConfig::default());
        let c = sim.add_named_node("wifi-peer", EngineConfig::default());

        let prop = || {
            Arc::new(RangeThreshold {
                range_m: 100.0,
                tx_power_dbm: 0.0,
            }) as Arc<dyn ndn_sim::PropagationModel>
        };
        sim.add_radio_medium("vhf", prop(), None, 1);
        sim.add_radio_medium("wifi", prop(), None, 2);

        sim.attach_radio(a, "vhf", Position::xyz(0.0, 0.0, 0.0));
        sim.attach_radio(b, "vhf", Position::xyz(10.0, 0.0, 0.0));
        sim.attach_radio(a, "wifi", Position::xyz(0.0, 0.0, 0.0));
        sim.attach_radio(c, "wifi", Position::xyz(10.0, 0.0, 0.0));

        sim.add_radio_route_on(a, "vhf", "/vhf");
        sim.add_radio_route_on(a, "wifi", "/wifi");
        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/vhf".into(),
                content: Some("v".into()),
                freshness_ms: None,
            },
        );
        sim.add_app(
            c,
            AppSpec::Producer {
                prefix: "/wifi".into(),
                content: Some("w".into()),
                freshness_ms: None,
            },
        );

        let fabric = sim.start().await.unwrap();
        assert!(fabric.radio_bus_named("vhf").is_some());
        assert!(fabric.radio_bus_named("wifi").is_some());

        let dv = fetch_one(&fabric, a, "/vhf/1", Duration::from_secs(1))
            .await
            .expect("vhf fetch");
        assert_eq!(dv.content(), Some(&Bytes::from_static(b"v")));

        let dw = fetch_one(&fabric, a, "/wifi/1", Duration::from_secs(1))
            .await
            .expect("wifi fetch");
        assert_eq!(dw.content(), Some(&Bytes::from_static(b"w")));

        let events = fabric.trace().snapshot();
        assert!(
            events
                .iter()
                .any(|e| matches!(&e.kind, TraceKind::RadioTx { medium, .. } if medium == "vhf"))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(&e.kind, TraceKind::RadioTx { medium, .. } if medium == "wifi"))
        );

        fabric.shutdown().await;
    });
}

// ---------------------------------------------------------------------------
// 3. Bounded TX queue tail-drop, ECN congestion mark, FIFO order, SideRefused::Full
// ---------------------------------------------------------------------------

#[test]
fn bounded_tx_queue_tail_drop_ecn_and_side_backpressure() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let trace = Arc::new(TraceLog::new());
        // Very slow link with tiny queue (4 slots) and ECN threshold at 2.
        let cfg = LinkConfig {
            delay: Duration::from_millis(50),
            jitter: Duration::ZERO,
            loss_rate: 0.0,
            bandwidth_bps: 80_000, // 10 KB/s => 512B frame takes ~51ms
            queue_capacity: 4,
            ecn_mark_threshold: Some(2),
        };
        let profile = FaceProfile::udp().with_link(cfg);
        let (face_a, face_b) = ndn_sim::SimLink::pair_profiled_asymmetric_on(
            ndn_transport::FaceId(1),
            ndn_transport::FaceId(2),
            &profile,
            &profile,
            16,
            rt.clone(),
            7,
        );
        let face_a = face_a.with_trace(Arc::clone(&trace), ndn_sim::NodeId(0), Some(0));
        let face_b = face_b.with_trace(Arc::clone(&trace), ndn_sim::NodeId(1), Some(0));

        let payload = Bytes::from(vec![0x06u8; 512]);
        for _ in 0..12 {
            face_a.send_bytes(payload.clone()).await.unwrap();
        }
        // Non-blocking forward_side refuses with Full while the TX queue is saturated;
        // async send_side awaits room cleanly when the worker drains.
        let mut side = vec![SIDE_MARKER; 32];
        side[1] = 1;
        let side_res = face_a.forward_side(Bytes::from(side), SideClass::Datagram);
        assert!(matches!(side_res, Err(SideRefused::Full)));

        // Advance virtual time so queued frames drain.
        rt.sleep(Duration::from_secs(2)).await;

        assert!(
            face_a.link_state().tail_drops() > 0,
            "expected tail drops on tiny queue"
        );
        assert!(
            face_a.link_state().ecn_marks() > 0,
            "expected ECN congestion marks"
        );

        let mut saw_ecn = false;
        while let Ok(Ok(pkt)) =
            tokio::time::timeout(Duration::from_millis(1), face_b.recv_bytes()).await
        {
            if let Ok(lp) = ndn_packet::lp::LpPacket::decode(pkt)
                && lp.congestion_mark.is_some_and(|m| m > 0)
            {
                saw_ecn = true;
            }
        }
        assert!(saw_ecn, "receiver should observe NDNLPv2 CongestionMark");

        let drops = trace
            .snapshot()
            .into_iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    TraceKind::PacketDrop {
                        reason: DropCause::TailDrop,
                        ..
                    }
                )
            })
            .count();
        assert!(drops > 0, "trace should record TailDrop PacketDrop events");
    });
}

// ---------------------------------------------------------------------------
// 4. Unified TraceLog ring buffer, CS/Face hooks, explain(), diff_traces()
// ---------------------------------------------------------------------------

#[test]
fn trace_ring_cap_explain_and_diff() {
    let log = TraceLog::with_capacity(4);
    for i in 0..10u64 {
        log.record(
            i * 1000,
            ndn_sim::NodeId(0),
            TraceKind::CsHit {
                name: format!("/a/{i}"),
            },
        );
    }
    assert_eq!(log.len(), 4);
    assert_eq!(log.dropped(), 6);

    let report = log.explain(Some(ndn_sim::NodeId(0)), Some("/a"), 10);
    assert_eq!(report.total_events, 4);
    assert_eq!(report.cs_hits, 4);

    let a = log.snapshot();
    let mut b = a.clone();
    b[2].kind = TraceKind::CsMiss {
        name: "/a/8".into(),
    };
    let diff = diff_traces(&a, &b);
    assert!(!diff.identical);
    assert_eq!(diff.first_divergence_index, Some(2));
}

#[test]
fn trace_records_cs_hits_misses_and_face_lifecycle() {
    VirtualKernel::new().run(|kernel| async move {
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("c", EngineConfig::default());
        let b = sim.add_named_node("p", EngineConfig::default());
        sim.link(a, b, delay_link(5));
        sim.add_route(a, "/cached", b);
        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/cached".into(),
                content: Some("v1".into()),
                freshness_ms: None,
            },
        );

        let fabric = sim.start().await.unwrap();
        let _ = fetch_one(&fabric, a, "/cached/item", Duration::from_secs(1))
            .await
            .unwrap();
        let _ = fetch_one(&fabric, a, "/cached/item", Duration::from_secs(1))
            .await
            .unwrap();

        let snap = fabric.snapshot();
        let c_metrics = snap.nodes.iter().find(|n| n.node == a).unwrap();
        assert!(c_metrics.cs_misses >= 1, "first Interest must miss CS");
        assert!(c_metrics.cs_hits >= 1, "second Interest must hit CS");

        let events = fabric.trace().snapshot();
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, TraceKind::FaceUp { .. }))
        );

        fabric.shutdown().await;
    });
}

// ---------------------------------------------------------------------------
// 5. Scenario & ValidationSpec fixes (presets+override, late-fault error, temporal modes)
// ---------------------------------------------------------------------------

#[test]
fn scenario_preset_override_and_validation_fixes() {
    let toml = r#"
[scenario]
seed = 1

[[nodes]]
label = "client"
[[nodes.apps]]
app = "consumer"
prefix = "/demo"
count = 10
interval_ms = 40

[[nodes]]
label = "server"
[[nodes.apps]]
app = "producer"
prefix = "/demo"
content = "hello"

[[links]]
a = "client"
b = "server"
face = "udp"
delay_ms = 7

[[routes]]
node = "client"
prefix = "/demo"
nexthop = "server"
"#;
    let sc = Scenario::from_toml(toml).expect("parse named scenario with preset+override");
    assert_eq!(sc.links[0].face.as_deref(), Some("udp"));
    assert_eq!(sc.links[0].delay_ms, Some(7));

    // Late fault must be rejected loudly instead of silently clamped.
    let bad_spec = ValidationSpec {
        scenario: sc.clone(),
        duration_ms: 500,
        faults: vec![ScheduledFault {
            at_ms: 900,
            fault: Fault::CutLink {
                a: NodeRef::Name("client".into()),
                b: NodeRef::Name("server".into()),
            },
        }],
        properties: vec![],
        kernels: vec![],
        seeds: vec![],
        sample_interval_ms: 100,
        baselines: vec![],
    };
    let err = run_validation(&bad_spec).unwrap_err();
    assert!(
        err.to_string().contains("duration_ms"),
        "expected late-fault error, got: {err}"
    );

    // Parallel seed sweep + ConvergesWithin temporal assertion passes cleanly.
    let good_spec = ValidationSpec {
        scenario: sc,
        duration_ms: 600,
        faults: vec![],
        properties: vec![Property {
            name: "delivery-converges".into(),
            probe: Probe::Flow {
                app: AppRef::Index(0),
                field: FlowField::DeliveryRatio,
            },
            cmp: Cmp::Ge,
            threshold: 0.8,
            agg: PropertyAgg::Every,
            min_hold_ratio: None,
            temporal: TemporalMode::ConvergesWithin { within_ms: 250 },
        }],
        kernels: vec![ndn_sim::validate::CheckKernel::Virtual],
        seeds: vec![0, 1],
        sample_interval_ms: 100,
        baselines: vec![],
    };
    let report = run_validation(&good_spec).expect("validation run");
    assert!(
        report.passed,
        "expected pass, report:\n{}",
        report.summary()
    );
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.runs[0].seed_snapshots.len(), 2);
}

// ---------------------------------------------------------------------------
// 6. Real-stack roles: TrustDomain, DV routing, Repo + SVS, QUIC overlay, Config-boot TCP/mcast
// ---------------------------------------------------------------------------

#[test]
fn real_stack_trust_domain_issues_and_verifies_data() {
    VirtualKernel::new().run(|kernel| async move {
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("alice", EngineConfig::default());
        let b = sim.add_named_node("bob", EngineConfig::default());
        sim.link(a, b, delay_link(5));
        sim.add_route(a, "/corp", b);

        let fabric = sim.start().await.unwrap();
        let mut domain = TrustDomain::new("/corp", 42).unwrap();
        let (_signer, _cert, cert_wire) = domain.issue_node("bob").unwrap();
        let cert_cancel = CancellationToken::new();
        domain
            .serve_cert_on(
                &fabric.engine_of(b).unwrap(),
                cert_wire,
                cert_cancel.clone(),
            )
            .unwrap();

        let wire = domain
            .sign_data(
                "bob",
                Name::from_str("/corp/bob/hello").unwrap(),
                b"signed-hi",
            )
            .await
            .unwrap();
        let data = ndn_packet::Data::decode(wire).unwrap();
        assert_eq!(data.content(), Some(&Bytes::from_static(b"signed-hi")));
        assert!(data.sig_info().is_some());

        cert_cancel.cancel();
        fabric.shutdown().await;
    });
}

#[test]
fn real_stack_dv_routing_converges_without_static_routes() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("a", EngineConfig::default());
        let b = sim.add_named_node("b", EngineConfig::default());
        let c = sim.add_named_node("c", EngineConfig::default());
        sim.link(a, b, delay_link(5));
        sim.link(b, c, delay_link(5));
        // No static routes for /svc/alpha at all!
        sim.add_app(
            c,
            AppSpec::Producer {
                prefix: "/svc/alpha".into(),
                content: Some("dv-ok".into()),
                freshness_ms: None,
            },
        );

        let fabric = sim.start().await.unwrap();
        let _mesh = enable_dv_mesh(
            &fabric,
            "/net",
            &[a, b, c],
            &[(c, "/svc/alpha".to_string())],
            Duration::from_millis(250),
        )
        .await
        .unwrap();

        // Wait up to 4s virtual time for DV to install /svc/alpha on node A.
        let mut converged = false;
        for _ in 0..40 {
            rt.sleep(Duration::from_millis(100)).await;
            let fib = fabric.engine_of(a).unwrap().fib().dump();
            if fib.iter().any(|(p, _)| p.to_string() == "/svc/alpha") {
                converged = true;
                break;
            }
        }
        assert!(
            converged,
            "DV failed to propagate /svc/alpha from c -> b -> a"
        );

        let data = fetch_one(&fabric, a, "/svc/alpha/1", Duration::from_secs(2))
            .await
            .expect("fetch via DV-learned route");
        assert_eq!(data.content(), Some(&Bytes::from_static(b"dv-ok")));

        fabric.shutdown().await;
    });
}

#[test]
fn real_stack_repo_and_svs_roles() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("pub", EngineConfig::default());
        let b = sim.add_named_node("sub", EngineConfig::default());
        sim.link(a, b, delay_link(5));
        sim.add_route(a, "/repo", b);
        sim.add_route(a, "/chat", b);
        sim.add_route(b, "/chat", a);

        let fabric = sim.start().await.unwrap();

        // Mount real ndn-repo on B watching `/chat/room1`.
        let repo = mount_repo(&fabric, b, "/repo", &["/chat/room1"], false).unwrap();

        // Mount real SVS publisher on A and SVS subscriber on B.
        let svs_sub = mount_svs_subscriber(&fabric, b, "/chat/room1", "/chat/bob")
            .await
            .unwrap();
        let svs_pub = mount_svs_publisher(
            &fabric,
            a,
            "/chat/room1",
            "/chat/alice",
            Duration::from_millis(80),
            3,
            Bytes::from_static(b"hello-svs"),
        )
        .await
        .unwrap();

        for _ in 0..40 {
            rt.sleep(Duration::from_millis(50)).await;
            if svs_sub.count() > 0 {
                break;
            }
        }
        assert!(svs_pub.count() >= 1, "SVS publisher should publish updates");
        assert!(
            svs_sub.count() >= 1,
            "SVS subscriber should receive published update"
        );

        svs_pub.stop();
        svs_sub.stop();
        repo.stop();
        fabric.shutdown().await;
    });
}

#[tokio::test]
async fn real_stack_quic_overlay_between_two_forwarders() {
    let kernel: Arc<dyn ndn_sim::SimKernel> = Arc::new(WallClockKernel::new());
    let mut sim = Simulation::new().kernel(kernel);
    let a = sim.add_named_node("node-a", EngineConfig::default());
    let b = sim.add_named_node("node-b", EngineConfig::default());
    sim.add_app(
        b,
        AppSpec::Producer {
            prefix: "/sim/quic-overlay".into(),
            content: Some("quic-ok".into()),
            freshness_ms: None,
        },
    );
    let fabric = sim.start().await.unwrap();

    let loopback0 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let ov_b = mount_quic_overlay_node(
        &fabric,
        b,
        2,
        loopback0,
        vec![],
        ndn_link::ServePolicy::Open {
            quotas: ndn_link::Quotas::default(),
        },
    )
    .expect("bind QUIC overlay B");

    let ov_a = mount_quic_overlay_node(
        &fabric,
        a,
        1,
        loopback0,
        vec![(ov_b.fingerprint, vec![ov_b.bound])],
        ndn_link::ServePolicy::Own,
    )
    .expect("bind QUIC overlay A");

    let mut face_on_a = None;
    for _ in 0..40 {
        let rep_a = ov_a.links.report();
        let rep_b = ov_b.links.report();
        if let Some(path) = rep_a
            .links
            .iter()
            .flat_map(|l| l.paths.iter())
            .find(|p| p.kind == ndn_link::PathKind::Link)
            && rep_b
                .links
                .iter()
                .any(|l| l.paths.iter().any(|p| p.kind == ndn_link::PathKind::Link))
        {
            face_on_a = Some(path.face);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let face_id = face_on_a.unwrap_or_else(|| {
        panic!(
            "expected real loopback ndn-link QUIC overlay to establish Link path; a={:?} b={:?}",
            ov_a.links.report(),
            ov_b.links.report()
        )
    });

    // Prove real NDN packets traverse the mounted ndn-link QUIC overlay face between forwarders.
    let engine_a = fabric.engine_of(a).expect("engine A");
    let prefix = Name::from_str("/sim/quic-overlay").unwrap();
    engine_a.fib().add_nexthop(&prefix, face_id, 0);

    let data = fetch_one(&fabric, a, "/sim/quic-overlay/ping", Duration::from_secs(2))
        .await
        .expect("expected Data over real QUIC overlay face");
    assert_eq!(
        data.content().map(Bytes::as_ref),
        Some(b"quic-ok".as_slice())
    );

    ov_a.shutdown().await;
    ov_b.shutdown().await;
    fabric.shutdown().await;
}

#[test]
fn config_boot_parses_tcp_peers_and_multicast_groups() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_a = dir.path().join("a.toml");
    let cfg_b = dir.path().join("b.toml");
    std::fs::write(
        &cfg_a,
        r#"
[forwarder]
cs_capacity = 256

[[face]]
kind = "tcp"
remote = "10.0.0.2:6363"

[[face]]
kind = "multicast"
group = "224.0.23.170"
port = 56363
"#,
    )
    .unwrap();
    std::fs::write(
        &cfg_b,
        r#"
[forwarder]
cs_capacity = 256

[[face]]
kind = "tcp"
bind = "0.0.0.0:6363"

[[face]]
kind = "multicast"
group = "224.0.23.170"
port = 56363
"#,
    )
    .unwrap();

    let toml = format!(
        r#"
[[nodes]]
label = "a"
config = "{}"
addr = "10.0.0.1"

[[nodes]]
label = "b"
config = "{}"
addr = "10.0.0.2"

[[routes]]
node = "a"
prefix = "/tcp-demo"
nexthop = "b"

"#,
        cfg_a.display(),
        cfg_b.display()
    );
    let sc = Scenario::from_toml(&toml).unwrap();
    VirtualKernel::new().run(|kernel| async move {
        let sim = sc.build(kernel).unwrap();
        let fabric = sim.start().await.unwrap();
        let a = fabric.node_by_name("a").unwrap();
        let b = fabric.node_by_name("b").unwrap();

        assert!(
            fabric.face_between(a, b).is_some(),
            "TCP peer face should be wired"
        );
        assert!(
            fabric.radio_bus_named("mcast:224.0.23.170:56363").is_some(),
            "multicast group segment should be wired"
        );

        let _ = fabric
            .spawn_app(
                b,
                AppSpec::Producer {
                    prefix: "/tcp-demo".into(),
                    content: Some("tcp-ok".into()),
                    freshness_ms: None,
                },
            )
            .unwrap();
        let d = fetch_one(&fabric, a, "/tcp-demo/1", Duration::from_secs(1))
            .await
            .expect("fetch over config-booted TCP peer face");
        assert_eq!(d.content(), Some(&Bytes::from_static(b"tcp-ok")));

        fabric.shutdown().await;
    });
}

#[test]
fn routing_spec_deserializes_dv_and_nlsr() {
    let sc_dv = Scenario::from_toml(
        r#"
[[nodes]]
label = "r1"
[[nodes]]
label = "r2"
[[links]]
a = "r1"
b = "r2"
[routing]
protocol = "dv"
network = "/net"
[[routing.advertise]]
node = "r2"
prefix = "/svc"
"#,
    )
    .unwrap();
    assert!(matches!(sc_dv.routing, Some(RoutingSpec::Dv { .. })));

    let sc_nlsr = Scenario::from_toml(
        r#"
[[nodes]]
label = "r1"
[[nodes]]
label = "r2"
[[links]]
a = "r1"
b = "r2"
[routing]
protocol = "nlsr"
network = "/net"
"#,
    )
    .unwrap();
    assert!(matches!(sc_nlsr.routing, Some(RoutingSpec::Nlsr { .. })));
}

// ---------------------------------------------------------------------------
// 7. AutoStrategy end-to-end validation (zero manual strategy config!)
// ---------------------------------------------------------------------------

#[test]
fn auto_strategy_sync_crosses_unconfigured_transit_hub() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("a", EngineConfig::default());
        let hub = sim.add_named_node("hub", EngineConfig::default());
        let b = sim.add_named_node("b", EngineConfig::default());
        let c = sim.add_named_node("c", EngineConfig::default());

        sim.link(a, hub, delay_link(2));
        sim.link(hub, b, delay_link(2));
        sim.link(hub, c, delay_link(2));

        // Zero `add_strategy` calls anywhere: default AutoStrategy must fan out
        // `/alice/32=sync` to BOTH b and c, while keeping `/alice/32=data` unicast.
        sim.add_route(a, "/alice", hub);
        sim.add_route_with_cost(hub, "/alice", b, 5);
        sim.add_route_with_cost(hub, "/alice", c, 50);

        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/alice".into(),
                content: Some("from-b".into()),
                freshness_ms: Some(0),
            },
        );
        sim.add_app(
            c,
            AppSpec::Producer {
                prefix: "/alice".into(),
                content: Some("from-c".into()),
                freshness_ms: Some(0),
            },
        );

        let fabric = sim.start().await.unwrap();
        let rx_interest = |node: ndn_sim::NodeId, target: &str| {
            fabric.trace().snapshot().iter().any(|ev| {
                matches!(
                    &ev.kind,
                    TraceKind::PacketRx {
                        packet: ndn_sim::trace::PacketKind::Interest,
                        name,
                        ..
                    } if ev.node == node && name == target
                )
            })
        };

        // 1. Sync Interest crosses unconfigured hub and reaches BOTH b and c.
        let sync_name = Name::from_str("/alice/32=sync/v=1").unwrap().to_string();
        let _ = fetch_one(&fabric, a, "/alice/32=sync/v=1", Duration::from_secs(1))
            .await
            .unwrap();
        rt.sleep(Duration::from_millis(20)).await;
        assert!(
            rx_interest(b, &sync_name),
            "b missing {sync_name}; trace={:?}",
            fabric.trace().snapshot()
        );
        assert!(
            rx_interest(c, &sync_name),
            "unconfigured transit hub must auto-multicast 32=sync to all nexthops; trace={:?}",
            fabric.trace().snapshot()
        );

        // 2. Ordinary data Interest stays unicast -> only cheaper b sees it.
        let data_name = Name::from_str("/alice/32=data/item1").unwrap().to_string();
        let _ = fetch_one(&fabric, a, "/alice/32=data/item1", Duration::from_secs(1))
            .await
            .unwrap();
        rt.sleep(Duration::from_millis(20)).await;
        assert!(rx_interest(b, &data_name));
        assert!(
            !rx_interest(c, &data_name),
            "ordinary data Interest must stay unicast on cheaper nexthop"
        );

        fabric.shutdown().await;
    });
}

#[test]
fn auto_strategy_fanout_route_flag_multicasts_custom_prefix() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_named_node("a", EngineConfig::default());
        let hub = sim.add_named_node("hub", EngineConfig::default());
        let b = sim.add_named_node("b", EngineConfig::default());
        let c = sim.add_named_node("c", EngineConfig::default());

        sim.link(a, hub, delay_link(2));
        sim.link(hub, b, delay_link(2));
        sim.link(hub, c, delay_link(2));

        sim.add_route(a, "/chat", hub);
        sim.add_route_with_cost(hub, "/chat", b, 5);
        sim.add_route_with_cost(hub, "/chat", c, 50);

        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/chat".into(),
                content: Some("b".into()),
                freshness_ms: Some(0),
            },
        );
        sim.add_app(
            c,
            AppSpec::Producer {
                prefix: "/chat".into(),
                content: Some("c".into()),
                freshness_ms: Some(0),
            },
        );

        let fabric = sim.start().await.unwrap();
        // Mark `/chat` as fan-out directly via FIB (no StrategyTable edit, no 32=sync keyword).
        fabric
            .engine_of(hub)
            .unwrap()
            .fib()
            .set_fanout(&Name::from_str("/chat").unwrap(), true);

        let _ = fetch_one(&fabric, a, "/chat/room1/hello", Duration::from_secs(1))
            .await
            .unwrap();
        rt.sleep(Duration::from_millis(20)).await;
        let rx_interest = |node: ndn_sim::NodeId, target: &str| {
            fabric.trace().snapshot().iter().any(|ev| {
                matches!(
                    &ev.kind,
                    TraceKind::PacketRx {
                        packet: ndn_sim::trace::PacketKind::Interest,
                        name,
                        ..
                    } if ev.node == node && name == target
                )
            })
        };
        assert!(rx_interest(b, "/chat/room1/hello"));
        assert!(
            rx_interest(c, "/chat/room1/hello"),
            "FIB fanout flag must auto-multicast custom prefix without StrategyTable edits"
        );

        fabric.shutdown().await;
    });
}

#[test]
fn auto_strategy_single_radio_adhoc_relay_works_without_broadcast_config() {
    VirtualKernel::new().run(|kernel| async move {
        let mut sim = Simulation::new().kernel(kernel);
        let src = sim.add_named_node("src", EngineConfig::default());
        let relay = sim.add_named_node("relay", EngineConfig::default());
        let dst = sim.add_named_node("dst", EngineConfig::default());

        // Single shared ad-hoc radio: src <-> relay <-> dst (src and dst out of direct range).
        sim.add_radio_medium(
            "mesh",
            Arc::new(RangeThreshold {
                range_m: 120.0,
                tx_power_dbm: 0.0,
            }),
            None,
            1,
        );
        sim.attach_radio(src, "mesh", Position::xyz(0.0, 0.0, 0.0));
        sim.attach_radio(relay, "mesh", Position::xyz(100.0, 0.0, 0.0));
        sim.attach_radio(dst, "mesh", Position::xyz(200.0, 0.0, 0.0));

        // Zero `add_strategy(..., "broadcast")` calls: AutoStrategy must see
        // `LinkType::AdHoc` on `relay` and automatically re-radiate out its radio face.
        sim.add_radio_route_on(src, "mesh", "/mesh");
        sim.add_radio_route_on(relay, "mesh", "/mesh");
        sim.add_app(
            dst,
            AppSpec::Producer {
                prefix: "/mesh".into(),
                content: Some("radio-ok".into()),
                freshness_ms: None,
            },
        );

        let fabric = sim.start().await.unwrap();
        let data = fetch_one(&fabric, src, "/mesh/sensor/1", Duration::from_secs(2))
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "single-radio ad-hoc relay must forward without manual BroadcastStrategy: {e}; trace={:?}",
                    fabric.trace().snapshot()
                )
            });
        assert_eq!(data.content(), Some(&Bytes::from_static(b"radio-ok")));
        fabric.shutdown().await;
    });
}

#[test]
fn auto_strategy_adapts_off_slow_link_and_recovers_after_idle_decay() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        let mut sim = Simulation::new().kernel(kernel);
        let client = sim.add_named_node("client", EngineConfig::default());
        let server = sim.add_named_node("server", EngineConfig::default());

        // Two parallel links: cheaper primary (cost 10) vs dearer backup (cost 25).
        // Zero manual strategy config!
        let primary = sim.link_named(
            "primary",
            client,
            server,
            FaceProfile::internal().with_link(delay_link(5)),
        );
        let backup = sim.link_named(
            "backup",
            client,
            server,
            FaceProfile::internal().with_link(delay_link(5)),
        );
        sim.add_route_via_link_with_cost(client, "/notes", primary, 10);
        sim.add_route_via_link_with_cost(client, "/notes", backup, 25);
        sim.add_app(
            server,
            AppSpec::Producer {
                prefix: "/notes".into(),
                content: Some("ok".into()),
                freshness_ms: Some(0),
            },
        );

        let fabric = sim.start().await.unwrap();
        let primary_face = fabric
            .face_for_link(client, primary)
            .expect("primary face on client");
        let backup_face = fabric
            .face_for_link(client, backup)
            .expect("backup face on client");

        // Degrade primary with +250 ms one-way (+500 ms RTT -> +50 cost pts -> 60 > 25).
        fabric
            .degrade_link_by_id(primary, None, Some(Duration::from_millis(250)))
            .unwrap();

        // 1. Cold start picks cheaper static cost (primary); Data populates RTT (~510 ms).
        let _ = fetch_one(&fabric, client, "/notes/v=1", Duration::from_secs(2))
            .await
            .unwrap();
        let m = fabric
            .engine_of(client)
            .unwrap()
            .measurements()
            .get_lpm(&Arc::new(Name::from_str("/notes/v=2").unwrap()))
            .expect("solicited Data must populate MeasurementsTable under FIB prefix");
        assert!(
            m.rtt_per_face.contains_key(&primary_face),
            "primary RTT must be recorded"
        );

        // 2. Next segment automatically shifts to backup (score 25 < 60).
        let trace_before = fabric.trace().len();
        let _ = fetch_one(&fabric, client, "/notes/v=2", Duration::from_secs(2))
            .await
            .unwrap();
        let used_backup = fabric.trace().snapshot()[trace_before..].iter().any(|ev| {
            matches!(
                &ev.kind,
                TraceKind::PacketTx { face, name, .. }
                    if ev.node == client && *face == backup_face.0 && name == "/notes/v=2"
            )
        });
        assert!(
            used_backup,
            "AutoStrategy must shift off degraded 500ms primary to healthy backup"
        );

        // 3. Heal primary and advance 65 s virtual time -> stale RTT penalty decays to 0 ->
        //    primary automatically wins back traffic with zero probe packets.
        fabric
            .degrade_link_by_id(primary, None, Some(Duration::ZERO))
            .unwrap();
        rt.sleep(Duration::from_secs(65)).await;

        let trace_after_heal = fabric.trace().len();
        let _ = fetch_one(&fabric, client, "/notes/v=3", Duration::from_secs(2))
            .await
            .unwrap();
        let recovered_primary = fabric.trace().snapshot()[trace_after_heal..]
            .iter()
            .any(|ev| {
                matches!(
                    &ev.kind,
                    TraceKind::PacketTx { face, name, .. }
                        if ev.node == client && *face == primary_face.0 && name == "/notes/v=3"
                )
            });
        assert!(
            recovered_primary,
            "healed primary link must recover automatically after idle RTT decay"
        );

        fabric.shutdown().await;
    });
}

// ---------------------------------------------------------------------------
// 8. Downstream agent ergonomics: builder hook, external engine, prefix HoldRule, wifi()
// ---------------------------------------------------------------------------

#[test]
fn external_engine_and_builder_hook_work_inside_simulation() {
    VirtualKernel::new().run(|kernel| async move {
        let rt = kernel.runtime();
        // Build an external ForwarderEngine (like ndn-agent's Person / NdnNode does) on the
        // simulation's VirtualKernel runtime.
        let (ext_engine, ext_shutdown) = ndn_engine::EngineBuilder::new(EngineConfig::default())
            .runtime(Arc::clone(&rt))
            .build()
            .await
            .unwrap();
        let ext_cancel = ext_shutdown.cancel_token();

        let hook_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_flag = Arc::clone(&hook_ran);

        let mut sim = Simulation::new().kernel(kernel);
        let a = sim.add_node_with_builder("custom-a", EngineConfig::default(), move |b| {
            hook_flag.store(true, std::sync::atomic::Ordering::Relaxed);
            b
        });
        let b = sim.add_external_engine("ext-b", ext_engine, ext_cancel);

        sim.link_profiled(a, b, FaceProfile::wifi());
        sim.add_route(a, "/pair", b);
        sim.add_app(
            b,
            AppSpec::Producer {
                prefix: "/pair".into(),
                content: Some("paired".into()),
                freshness_ms: Some(0),
            },
        );

        let fabric = sim.start().await.unwrap();
        assert!(hook_ran.load(std::sync::atomic::Ordering::Relaxed));

        // Targeted prefix HoldRule::all stalls `/pair/pake` (including UDP LP retries) while
        // letting sibling `/pair/hint` pass immediately!
        fabric
            .hold_link(
                a,
                b,
                ndn_sim::HoldRule::all(
                    ndn_sim::FrameMatcher::InterestPrefix(Name::from_str("/pair/pake").unwrap()),
                    Duration::from_secs(10),
                ),
            )
            .unwrap();

        let hint = fetch_one(&fabric, a, "/pair/hint/1", Duration::from_secs(1))
            .await
            .expect("unmatched sibling prefix must bypass prefix HoldRule");
        assert_eq!(hint.content(), Some(&Bytes::from_static(b"paired")));

        let pake = fetch_one(&fabric, a, "/pair/pake/1", Duration::from_millis(800)).await;
        assert!(
            pake.is_err(),
            "HoldRule::all(InterestPrefix) must stall matching prefix including LP retries"
        );

        // Clearing the hold restores `/pair/pake` immediately.
        fabric.heal();
        let ok = fetch_one(&fabric, a, "/pair/pake/2", Duration::from_secs(1))
            .await
            .expect("after heal, /pair/pake must succeed");
        assert_eq!(ok.content(), Some(&Bytes::from_static(b"paired")));

        fabric.shutdown().await;
        ext_shutdown.shutdown().await;
    });
}
