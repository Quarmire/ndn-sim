# ndn-sim — Deterministic NDN Network Simulator

In-process deterministic network simulator for building, experimenting with, and validating real
`ForwarderEngine` networks quickly.

## Architecture

- **Kernels**: `VirtualKernel` (default — full Tokio stack on a paused virtual clock), `DesKernel`
  (pure discrete-event queue + `DesSession` step debugger), and `WallClockKernel` (real-time for
  external UDP bridges and loopback QUIC overlays).
- **Named multi-graph & multi-radio topologies**: `add_named_node`, parallel `link_named` links per
  pair with `route_via_link` and `set_link_up_by_id`, multiple named radio media
  (`add_radio_medium` / `attach_radio` / `add_radio_route_on`), and collision-free
  `broadcast_segment`s.
- **Bounded per-link TX queues**: single per-face TX worker with configurable `queue_capacity`
  (tail-drop), optional NDNLPv2 `CongestionMark` (`ecn_mark_threshold`), strict reliable-stream
  ordering, and real `SideRefused::Full` backpressure.
- **Unified observability (`trace`)**: single ring-buffered `TraceLog` wired directly into
  `ForwarderEngine` (`CsObserver`, `FaceLifecycleSink`), `SimFace`, and `RadioBus`, with
  `Fabric::explain()`, `Fabric::snapshot()`, and `diff_traces()`.
- **Declarative scenarios & validation (`scenario`, `validate`)**: named `NodeRef`/`AppRef`,
  composable `face` presets with per-link overrides, `EngineSpec`, strict fault-schedule validation,
  parallel seed sweeps, temporal assertions (`Always`, `ConvergesWithin`, `RecoversWithin`), and
  failure diagnostics.
- **Real-stack roles (`roles`)**: real `ndn-routing` (DV / NLSR) with runtime discovery hub,
  `ndn-link` QUIC overlay (`mount_quic_overlay_node`), Ed25519 `TrustDomain`, `ndn-repo`, SVS
  pub/sub, and config-booted `ndn-fwd` UDP / TCP / multicast faces.

## CLI (`crates/ndn-lab`)

```bash
cargo run -p ndn-lab -- run   crates/ndn-sim/examples/des-line.toml --secs 2
cargo run -p ndn-lab -- run   crates/ndn-sim/examples/des-line.toml --trace /tmp/a.json
cargo run -p ndn-lab -- diff  /tmp/a.json /tmp/b.json
cargo run -p ndn-lab -- check crates/ndn-sim/examples/checks/line-convergence.toml
cargo run -p ndn-lab -- gen   grid --rows 3 --cols 3 --out /tmp/grid.toml
cargo run -p ndn-lab -- step  crates/ndn-sim/examples/des-line.toml
```

## Foreign-Forwarder Interop

Run the wire interop tests against real `ndnd` / `NFD` binaries:

```bash
./testbed/interop.sh [--strict]
```
