//! `ndn-lab` — thin CLI runner, event-step debugger, trace differ, topology generator, and CI
//! validation gate for `ndn-sim`.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ndn_sim::{
    Baseline, DesKernel, KernelSpec, NodeId, Scenario, SimKernel, TraceEvent, ValidationSpec,
    VirtualKernel, WallClockKernel, diff_traces, run_validation, run_validation_against, topo,
};

#[derive(Parser)]
#[command(
    name = "ndn-lab",
    about = "Run, step-debug, diff, generate, and validate NDN network simulations"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a declarative scenario TOML on its declared kernel (`virtual`, `des`, or `wall_clock`).
    Run {
        scenario: PathBuf,
        /// Duration to run in simulated (or wall) seconds.
        #[arg(long, default_value_t = 2.0)]
        secs: f64,
        /// Override the scenario's world seed.
        #[arg(long)]
        seed: Option<u64>,
        /// Save the captured unified trace log to a JSON file (for `ndn-lab diff`).
        #[arg(long)]
        capture: Option<PathBuf>,
        /// Print compact JSON snapshot instead of human summary.
        #[arg(long)]
        json: bool,
    },

    /// Run a validation spec (`ValidationSpec` TOML) as a CI gate; exits non-zero on failure.
    Check {
        spec: PathBuf,
        /// Compare against a recorded baseline JSON file.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write candidate baseline JSON ONLY if validation passes.
        #[arg(long)]
        record_baseline: Option<PathBuf>,
        /// Emit full JSON report.
        #[arg(long)]
        json: bool,
    },

    /// Interactive event-granular DES debugger REPL (`step`, `run`, `trace`, `explain`, `fib`, `pit`, `cs`, `cut`, `heal`).
    Step { scenario: PathBuf },

    /// Diff two captured trace JSON files (`ndn-lab run --capture`).
    Diff {
        trace_a: PathBuf,
        trace_b: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// Generate a starter scenario TOML for a standard topology shape.
    Gen(GenArgs),
}

#[derive(clap::Args)]
struct GenArgs {
    /// line | ring | star | grid | mesh | tree | random
    shape: String,
    #[arg(short, long, default_value_t = 5)]
    nodes: usize,
    #[arg(long, default_value_t = 3)]
    rows: usize,
    #[arg(long, default_value_t = 3)]
    cols: usize,
    #[arg(long, default_value_t = 0.25)]
    p: f64,
    #[arg(long, default_value_t = 0)]
    seed: u64,
    /// Optional destination node index to install shortest-path routes toward.
    #[arg(long)]
    route_to: Option<usize>,
    /// Prefix for `--route-to` (default `/demo`).
    #[arg(long, default_value = "/demo")]
    prefix: String,
}

fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .try_init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            scenario,
            secs,
            seed,
            capture,
            json,
        } => cmd_run(scenario, secs, seed, capture, json),
        Cmd::Check {
            spec,
            baseline,
            record_baseline,
            json,
        } => cmd_check(spec, baseline, record_baseline, json),
        Cmd::Step { scenario } => cmd_step(scenario),
        Cmd::Diff {
            trace_a,
            trace_b,
            json,
        } => cmd_diff(trace_a, trace_b, json),
        Cmd::Gen(args) => cmd_gen(&args),
    }
}

fn cmd_run(
    path: PathBuf,
    secs: f64,
    seed: Option<u64>,
    capture: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    let mut scenario = Scenario::from_toml_file(&path)?;
    if let Some(s) = seed {
        scenario.seed = s;
    }
    let dur = Duration::from_secs_f64(secs.max(0.0));
    let kernel_spec = scenario.kernel.clone();

    let drive = move |kernel: Arc<dyn SimKernel>| {
        let sc = scenario.clone();
        async move {
            let rt = kernel.runtime();
            let sim = sc.build(kernel)?;
            let fabric = sim.start().await?;
            let _routing = sc.apply_post_start(&fabric).await?;
            if !dur.is_zero() {
                rt.sleep(dur).await;
            }
            let snap = fabric.snapshot();
            let events = fabric.trace().snapshot();
            fabric.shutdown().await;
            Ok::<_, anyhow::Error>((snap, events))
        }
    };

    let (snap, events) = match kernel_spec {
        KernelSpec::Virtual { epoch_ns } => {
            let k = match epoch_ns {
                Some(ns) => VirtualKernel::with_epoch_ns(ns),
                None => VirtualKernel::new(),
            };
            k.run(drive)?
        }
        KernelSpec::Des { epoch_ns } => {
            let k = match epoch_ns {
                Some(ns) => DesKernel::with_epoch_ns(ns),
                None => DesKernel::new(),
            };
            k.run(drive)?
        }
        KernelSpec::WallClock => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(drive(Arc::new(WallClockKernel::new())))?
        }
    };

    if let Some(out_path) = capture {
        std::fs::write(&out_path, serde_json::to_string_pretty(&events)?)
            .with_context(|| format!("write trace capture {}", out_path.display()))?;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        println!(
            "Ran {} ({} nodes, {} links) -> {}",
            path.display(),
            snap.nodes.len(),
            snap.links.len(),
            snap.trace_summary
        );
        for n in &snap.nodes {
            println!(
                "  {} ({}): I={}/{} D={}/{} NACK={}/{} PIT={} FIB={} CS={} (hit/miss={}/{})",
                n.node,
                n.label,
                n.interests_in,
                n.interests_out,
                n.data_in,
                n.data_out,
                n.nacks_in,
                n.nacks_out,
                n.pit_entries,
                n.fib_entries,
                n.cs_entries,
                n.cs_hits,
                n.cs_misses,
            );
        }
    }
    Ok(())
}

fn cmd_check(
    spec_path: PathBuf,
    baseline_path: Option<PathBuf>,
    record_baseline: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    let spec = ValidationSpec::from_file(&spec_path)?;
    let report = match baseline_path {
        Some(bp) => {
            let base = Baseline::from_file(&bp)?;
            run_validation_against(&spec, &base)?
        }
        None => run_validation(&spec)?,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", report.summary());
    }

    if !report.passed {
        if record_baseline.is_some() {
            eprintln!(
                "ndn-lab check: refusing to write --record-baseline because validation FAILED"
            );
        }
        std::process::exit(1);
    }

    if let Some(out) = record_baseline {
        report.candidate_baseline.to_file(&out)?;
        eprintln!("Recorded baseline to {}", out.display());
    }
    Ok(())
}

fn cmd_diff(trace_a: PathBuf, trace_b: PathBuf, json: bool) -> Result<()> {
    let a: Vec<TraceEvent> = serde_json::from_str(
        &std::fs::read_to_string(&trace_a)
            .with_context(|| format!("read {}", trace_a.display()))?,
    )?;
    let b: Vec<TraceEvent> = serde_json::from_str(
        &std::fs::read_to_string(&trace_b)
            .with_context(|| format!("read {}", trace_b.display()))?,
    )?;
    let diff = diff_traces(&a, &b);
    if json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else {
        println!("{diff}");
    }
    if !diff.identical {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_gen(args: &GenArgs) -> Result<()> {
    let mut sc = topo::generate(
        &args.shape,
        args.nodes,
        args.rows,
        args.cols,
        args.p,
        args.seed,
    )?;
    if let Some(dest) = args.route_to {
        topo::add_routes_toward(&mut sc, &args.prefix, dest);
    }
    print!("{}", sc.to_toml()?);
    Ok(())
}

fn cmd_step(path: PathBuf) -> Result<()> {
    let scenario = Scenario::from_toml_file(&path)?;
    let kernel = match scenario.kernel.epoch_ns() {
        Some(ns) => DesKernel::with_epoch_ns(ns),
        None => DesKernel::new(),
    };
    let session = kernel.session();
    let k: Arc<dyn SimKernel> = kernel.clone();
    let fabric = session.block_on(async move {
        let sim = scenario.build(k)?;
        let fabric = sim.start().await?;
        let _ = scenario.apply_post_start(&fabric).await?;
        Ok::<_, anyhow::Error>(fabric)
    })?;

    println!(
        "ndn-lab step REPL loaded {} ({} nodes). Type 'help' for commands.",
        path.display(),
        fabric.nodes()
    );

    let stdin = io::stdin();
    let mut cursor_seq = fabric.trace().next_seq();
    let resolve_node = |tok: &str| -> Option<NodeId> {
        if let Ok(idx) = tok.parse::<usize>() {
            let id = NodeId(idx);
            return fabric.engine_of(id).map(|_| id);
        }
        fabric.node_by_name(tok)
    };

    loop {
        print!(
            "ndn-lab(t={}ms)> ",
            (session.now_ns().saturating_sub(fabric.epoch_ns())) / 1_000_000
        );
        io::stdout().flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "q" | "quit" | "exit" => break,
            "help" | "?" => {
                println!(
                    "Commands:\n  \
                     step [N]          advance N event-queue instants (default 1) and print new trace events\n  \
                     run <ms>          advance by <ms> virtual milliseconds\n  \
                     topo              print nodes and links\n  \
                     metrics           print per-node counters\n  \
                     trace [N]         print last N trace events (default 20)\n  \
                     explain [prefix]  summarize traffic, CS, and drop causes\n  \
                     fib <node>        dump node's FIB\n  \
                     pit <node>        print node's PIT entry count\n  \
                     cs <node>         print node's CS entry count & hit/miss\n  \
                     cut <a> <b>       cut link between nodes <a> and <b>\n  \
                     heal              restore all link faults\n  \
                     quit              exit"
                );
            }
            "step" | "s" => {
                let n: usize = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                let mut stepped = 0;
                for _ in 0..n {
                    if session.step() > 0 {
                        stepped += 1;
                    } else {
                        break;
                    }
                }
                let new_events = fabric.trace().since(cursor_seq);
                cursor_seq = fabric.trace().next_seq();
                println!(
                    "stepped {stepped} instant(s), {} new trace event(s):",
                    new_events.len()
                );
                for ev in new_events.iter().take(25) {
                    println!(
                        "  #{} [{}] {:?}: {:?}",
                        ev.seq, ev.time_ns, ev.node, ev.kind
                    );
                }
                if new_events.len() > 25 {
                    println!("  ... (+{} more; use `trace`)", new_events.len() - 25);
                }
            }
            "run" | "r" => {
                let ms: u64 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(100);
                let target = session.now_ns().saturating_add(ms * 1_000_000);
                session.run_until(target);
                let new_events = fabric.trace().since(cursor_seq);
                cursor_seq = fabric.trace().next_seq();
                println!("advanced +{ms}ms ({} new trace events)", new_events.len());
            }
            "topo" => {
                println!("{}", serde_json::to_string_pretty(&fabric.topology())?);
            }
            "metrics" => {
                let snap = fabric.snapshot();
                for n in &snap.nodes {
                    println!(
                        "  {} ({}): I={}/{} D={}/{} NACK={}/{} PIT={} FIB={} CS={}",
                        n.node,
                        n.label,
                        n.interests_in,
                        n.interests_out,
                        n.data_in,
                        n.data_out,
                        n.nacks_in,
                        n.nacks_out,
                        n.pit_entries,
                        n.fib_entries,
                        n.cs_entries
                    );
                }
            }
            "trace" => {
                let n: usize = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
                for ev in fabric.trace().filter(None, None, n) {
                    println!(
                        "  #{} [{}] {:?}: {:?}",
                        ev.seq, ev.time_ns, ev.node, ev.kind
                    );
                }
            }
            "explain" => {
                let pfx = parts.get(1).copied();
                println!("{}", fabric.explain(None, pfx, 10));
            }
            "fib" => {
                if let Some(id) = parts.get(1).and_then(|t| resolve_node(t))
                    && let Some(eng) = fabric.engine_of(id)
                {
                    for (pfx, entry) in eng.fib().dump() {
                        println!("  {pfx} -> {:?}", entry.nexthops);
                    }
                } else {
                    println!("usage: fib <node-index-or-label>");
                }
            }
            "pit" => {
                if let Some(id) = parts.get(1).and_then(|t| resolve_node(t))
                    && let Some(eng) = fabric.engine_of(id)
                {
                    println!("  {id} PIT entries: {}", eng.pit().len());
                } else {
                    println!("usage: pit <node-index-or-label>");
                }
            }
            "cs" => {
                if let Some(id) = parts.get(1).and_then(|t| resolve_node(t))
                    && let Some(eng) = fabric.engine_of(id)
                {
                    let snap = fabric.snapshot();
                    let (hits, misses) = snap
                        .nodes
                        .iter()
                        .find(|n| n.node == id)
                        .map(|n| (n.cs_hits, n.cs_misses))
                        .unwrap_or((0, 0));
                    println!(
                        "  {id} CS entries: {}, hits: {hits}, misses: {misses}",
                        eng.cs().len(),
                    );
                } else {
                    println!("usage: cs <node-index-or-label>");
                }
            }
            "cut" => {
                if let (Some(a), Some(b)) = (
                    parts.get(1).and_then(|t| resolve_node(t)),
                    parts.get(2).and_then(|t| resolve_node(t)),
                ) {
                    match fabric.set_link_up(a, b, false) {
                        Ok(()) => println!("cut link {a} <-> {b}"),
                        Err(e) => println!("error: {e}"),
                    }
                } else {
                    println!("usage: cut <a> <b>");
                }
            }
            "heal" => {
                fabric.heal();
                println!("healed all links");
            }
            other => println!("unknown command {other:?} (try 'help')"),
        }
    }

    session.block_on(async move { fabric.shutdown().await });
    Ok(())
}
