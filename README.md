# ndn-sim — Deterministic NDN Network Simulator & Validation Hub

In-process deterministic network simulator for building, experimenting with, and validating real
`ndn-rs` / `ndn-ext` / `ndn-repo` / `ndn-fwd` networks quickly.

## Layout

| Crate | Purpose |
|-------|---------|
| [`crates/ndn-sim`](crates/ndn-sim/) | Core simulation library: `VirtualKernel` / `DesKernel` / `WallClockKernel`, named multi-link & multi-radio topologies, bounded per-link TX queues (tail-drop + NDNLPv2 ECN), unified ring-buffered `TraceLog` (`explain` / `diff_traces`), declarative `Scenario` & `ValidationSpec` (parallel seed sweeps, temporal assertions), and first-class real-stack roles (`ndn-routing` DV/NLSR, `ndn-link` QUIC overlay, Ed25519 `TrustDomain`, `ndn-repo`, SVS, config-booted `ndn-fwd` UDP/TCP/multicast faces). |
| [`crates/ndn-lab`](crates/ndn-lab/) | Thin CLI binary (`ndn-lab run`, `check`, `step`, `diff`, `gen`). |
| [`crates/ndn-data-conformance`](crates/ndn-data-conformance/) | Deterministic data-layer conformance suite over `ndn-heap`, `ndn-object`, `ndn-policy`, `ndn-access`, `ndn-notice`, `ndn-channel`, `ndn-join`, `ndn-data-service`, and `ndn-invite` (clean + `--faulty`). |

## Quick Start

```bash
# Run core simulator tests
cargo test -p ndn-sim

# Run all declarative validation checks
for f in crates/ndn-sim/examples/checks/*.toml; do
  cargo run -p ndn-lab -- check "$f"
done

# Generate a starter scenario and run it
cargo run -p ndn-lab -- gen line --nodes 4 --out /tmp/line.toml
cargo run -p ndn-lab -- run /tmp/line.toml --secs 2

# Run data-layer conformance (clean and faulty)
cargo run --release -p ndn-data-conformance
cargo run --release -p ndn-data-conformance -- --faulty
```

## License

MIT OR Apache-2.0.
