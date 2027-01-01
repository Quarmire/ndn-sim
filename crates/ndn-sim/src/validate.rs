//! Declarative network validation & CI gates (`ndn-lab check`).
//!
//! Improvements over the legacy validator:
//! - Default `kernels = ["virtual"]` and `seeds = [0]` (matches docs; no hidden 6× cost).
//! - Parallel seed sweeps via `std::thread::scope`.
//! - Strict fault validation: faults with `at_ms > duration_ms` error immediately instead of
//!   silently clamping.
//! - Name- or index-addressed probes & faults via [`NodeRef`] / [`AppRef`].
//! - Temporal assertions (`Always`, `ConvergesWithin`, `RecoversWithin`) sampled across the run
//!   in addition to terminal assertions.
//! - Automatic failure diagnostics: serializable per-seed [`FabricSnapshot`]s, [`ExplainReport`]
//!   from the unified [`TraceLog`](crate::TraceLog), and surfaced `looks_invariant()` advisories.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::app::FlowStats;
use crate::des::DesKernel;
use crate::kernel::{SimKernel, VirtualKernel};
use crate::scenario::{AppRef, NodeRef, Scenario};
use crate::topology::{NodeId, RunningSimulation};
use crate::trace::{ExplainReport, FabricSnapshot, NodeMetrics, TraceKind};

/// How to compare an observed value against a threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cmp {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
}

impl Cmp {
    pub fn check(self, observed: f64, threshold: f64) -> bool {
        match self {
            Cmp::Ge => observed >= threshold,
            Cmp::Gt => observed > threshold,
            Cmp::Le => observed <= threshold,
            Cmp::Lt => observed < threshold,
            Cmp::Eq => (observed - threshold).abs() <= 1e-9,
        }
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Cmp::Ge => ">=",
            Cmp::Gt => ">",
            Cmp::Le => "<=",
            Cmp::Lt => "<",
            Cmp::Eq => "==",
        }
    }
}

/// Which per-node metric to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricField {
    #[serde(alias = "in_interests")]
    InterestsIn,
    #[serde(alias = "out_interests")]
    InterestsOut,
    #[serde(alias = "in_data")]
    DataIn,
    #[serde(alias = "out_data")]
    DataOut,
    #[serde(alias = "in_nacks")]
    NacksIn,
    #[serde(alias = "out_nacks")]
    NacksOut,
    #[serde(alias = "in_bytes")]
    BytesIn,
    #[serde(alias = "out_bytes")]
    BytesOut,
    #[serde(alias = "pit_depth")]
    PitEntries,
    FibEntries,
    CsEntries,
    CsHits,
    CsMisses,
    CsInserts,
    OutDrops,
}

impl MetricField {
    fn read(self, m: &NodeMetrics) -> f64 {
        match self {
            MetricField::InterestsIn => m.interests_in as f64,
            MetricField::InterestsOut => m.interests_out as f64,
            MetricField::DataIn => m.data_in as f64,
            MetricField::DataOut => m.data_out as f64,
            MetricField::NacksIn => m.nacks_in as f64,
            MetricField::NacksOut => m.nacks_out as f64,
            MetricField::BytesIn => m.bytes_in as f64,
            MetricField::BytesOut => m.bytes_out as f64,
            MetricField::PitEntries => m.pit_entries as f64,
            MetricField::FibEntries => m.fib_entries as f64,
            MetricField::CsEntries => m.cs_entries as f64,
            MetricField::CsHits => m.cs_hits as f64,
            MetricField::CsMisses => m.cs_misses as f64,
            MetricField::CsInserts => m.cs_inserts as f64,
            MetricField::OutDrops => m.out_drops as f64,
        }
    }
}

/// Aggregation across nodes for [`Probe::Metric`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricAgg {
    #[default]
    Sum,
    Max,
    Min,
    Mean,
}

/// Which [`FlowStats`] field to read from an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowField {
    Sent,
    Received,
    Lost,
    Bytes,
    DeliveryRatio,
    #[serde(alias = "mean_rtt_ms")]
    RttMeanMs,
    #[serde(alias = "min_rtt_ms")]
    RttMinMs,
    #[serde(alias = "max_rtt_ms")]
    RttMaxMs,
    #[serde(alias = "throughput_bps")]
    GoodputBps,
    Stale,
    Repeats,
}

impl FlowField {
    fn read(self, s: &FlowStats) -> f64 {
        match self {
            FlowField::Sent => s.sent as f64,
            FlowField::Received => s.received as f64,
            FlowField::Lost => s.lost as f64,
            FlowField::Bytes => s.bytes as f64,
            FlowField::DeliveryRatio => {
                if s.sent == 0 {
                    0.0
                } else {
                    s.received as f64 / s.sent as f64
                }
            }
            FlowField::RttMeanMs => {
                if s.received == 0 {
                    0.0
                } else {
                    (s.rtt_sum_ns as f64 / s.received as f64) / 1e6
                }
            }
            FlowField::RttMinMs => s.rtt_min_ns as f64 / 1e6,
            FlowField::RttMaxMs => s.rtt_max_ns as f64 / 1e6,
            FlowField::GoodputBps => {
                let span_ns = s.last_recv_ns.saturating_sub(s.first_recv_ns);
                if span_ns == 0 {
                    0.0
                } else {
                    (s.bytes as f64 * 8.0) / (span_ns as f64 / 1e9)
                }
            }
            FlowField::Stale => s.stale as f64,
            FlowField::Repeats => s.repeats as f64,
        }
    }
}

/// A scalar reading over a fabric state (sampled periodically and at termination).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Probe {
    AppSuccesses {
        app: AppRef,
    },
    Flow {
        app: AppRef,
        field: FlowField,
    },
    /// Read a metric from a specific node or aggregated across all nodes.
    Metric {
        field: MetricField,
        #[serde(default)]
        node: Option<NodeRef>,
        #[serde(default)]
        agg: MetricAgg,
    },
    NodeMetric {
        node: NodeRef,
        field: MetricField,
    },
    SumMetric {
        field: MetricField,
    },
    /// Total tail-drops across all simulated links.
    TotalTailDrops,
    /// Total NDNLPv2 ECN congestion marks across all simulated links.
    TotalEcnMarks,
    /// Live node count.
    LiveNodes,
}

/// How to aggregate an observation across a seed sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Agg {
    #[default]
    Every,
    Mean,
    Min,
    Max,
    HoldRatio {
        min_ratio: u32, // percentage 0..=100 for Eq/Copy simplicity? Keep f64 on Property below.
    },
}

/// Temporal evaluation mode for a [`Property`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TemporalMode {
    /// Evaluate once on the terminal state at `duration_ms`.
    #[default]
    Terminal,
    /// Must hold at EVERY periodic sample throughout the run (and at termination).
    Always,
    /// Must become satisfied by `within_ms` and remain satisfied through the end of the run.
    ConvergesWithin { within_ms: u64 },
    /// Must become satisfied by `after_ms + within_ms` and remain satisfied through the end.
    RecoversWithin { after_ms: u64, within_ms: u64 },
}

/// One assertion over a validation run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Property {
    pub name: String,
    pub probe: Probe,
    pub cmp: Cmp,
    #[serde(alias = "value")]
    pub threshold: f64,
    #[serde(default)]
    pub agg: PropertyAgg,
    /// Optional fraction (0.0..=1.0) of seeds that must satisfy the property (for `agg = "hold_ratio"`).
    #[serde(default, alias = "hold_ratio")]
    pub min_hold_ratio: Option<f64>,
    /// Temporal assertion mode (defaults to `Terminal`).
    #[serde(default)]
    pub temporal: TemporalMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyAgg {
    #[default]
    Every,
    Mean,
    Min,
    Max,
    HoldRatio,
}

/// Fault injected at a scheduled virtual instant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fault {
    CutLink {
        a: NodeRef,
        b: NodeRef,
    },
    RestoreLink {
        a: NodeRef,
        b: NodeRef,
    },
    DegradeLink {
        a: NodeRef,
        b: NodeRef,
        #[serde(default)]
        loss_rate: Option<f64>,
        #[serde(default)]
        extra_delay_ms: Option<u64>,
    },
    Partition {
        group: Vec<NodeRef>,
    },
    Heal,
    RemoveNode {
        node: NodeRef,
    },
    SpawnApp {
        node: NodeRef,
        app: crate::app::AppSpec,
    },
    StopApp {
        app: AppRef,
    },
    MoveNode {
        node: NodeRef,
        position: [f64; 3],
    },
}

/// A fault paired with its virtual injection timestamp (`at_ms`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScheduledFault {
    pub at_ms: u64,
    pub fault: Fault,
}

/// Which deterministic kernel(s) to execute a [`ValidationSpec`] on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKernel {
    Virtual,
    Des,
}

impl CheckKernel {
    pub fn name(self) -> &'static str {
        match self {
            CheckKernel::Virtual => "virtual",
            CheckKernel::Des => "des",
        }
    }
}

fn default_kernels() -> Vec<CheckKernel> {
    vec![CheckKernel::Virtual]
}

fn default_seeds() -> Vec<u64> {
    vec![0]
}

fn default_sample_interval_ms() -> u64 {
    100
}

/// Regression-direction for a [`BaselineCheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    #[serde(alias = "at_least")]
    HigherIsBetter,
    #[serde(alias = "at_most")]
    LowerIsBetter,
}

/// Regression gate comparing a probe's sweep-mean against a recorded [`Baseline`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselineCheck {
    pub name: String,
    pub probe: Probe,
    pub direction: Direction,
    /// Relative drift tolerance (e.g. `0.10` = 10%).
    pub tolerance: f64,
}

/// Recorded baseline measurements (JSON).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub values: BTreeMap<String, f64>,
}

impl Baseline {
    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read baseline {}", path.display()))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }
}

/// Complete, serializable validation spec (`ndn-lab check <spec.toml>`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidationSpec {
    pub scenario: Scenario,
    pub duration_ms: u64,
    #[serde(default)]
    pub faults: Vec<ScheduledFault>,
    pub properties: Vec<Property>,
    /// Deterministic kernel(s) to run. Default `["virtual"]`.
    #[serde(default = "default_kernels")]
    pub kernels: Vec<CheckKernel>,
    /// World seeds to sweep in parallel. Default `[0]`.
    #[serde(default = "default_seeds")]
    pub seeds: Vec<u64>,
    /// Sampling cadence for temporal assertions (default 100 ms).
    #[serde(default = "default_sample_interval_ms")]
    pub sample_interval_ms: u64,
    #[serde(default)]
    pub baselines: Vec<BaselineCheck>,
}

impl ValidationSpec {
    pub fn from_toml(s: &str) -> Result<Self> {
        Ok(toml::from_str(s)?)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read validation spec {}", path.display()))?;
        let mut spec =
            Self::from_toml(&text).with_context(|| format!("parse spec {}", path.display()))?;
        spec.scenario
            .resolve_paths(path.parent().unwrap_or(Path::new(".")));
        Ok(spec)
    }

    /// Validate schedule invariants before executing (no silent clamping!).
    pub fn validate_schedule(&self) -> Result<()> {
        for (i, sf) in self.faults.iter().enumerate() {
            if sf.at_ms > self.duration_ms {
                bail!(
                    "faults[{i}].at_ms ({}) exceeds duration_ms ({}) — fix the schedule",
                    sf.at_ms,
                    self.duration_ms
                );
            }
        }
        Ok(())
    }
}

/// One periodic time-series sample captured during a seed run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SamplePoint {
    pub t_ms: u64,
    pub values: Vec<f64>,
}

/// Terminal + time-series observation for one `(kernel, seed)` run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    pub seed: u64,
    pub snapshot: FabricSnapshot,
    pub app_successes: BTreeMap<usize, u64>,
    pub app_names: BTreeMap<String, usize>,
    pub flow_stats: BTreeMap<usize, FlowStats>,
    pub property_samples: Vec<SamplePoint>,
    pub explain: ExplainReport,
}

impl Observation {
    fn read_probe(&self, probe: &Probe) -> f64 {
        match probe {
            Probe::AppSuccesses { app } => {
                let idx = self.resolve_app(app);
                idx.and_then(|i| self.app_successes.get(&i).copied())
                    .unwrap_or(0) as f64
            }
            Probe::Flow { app, field } => {
                let idx = self.resolve_app(app);
                idx.and_then(|i| self.flow_stats.get(&i))
                    .map(|s| field.read(s))
                    .unwrap_or(0.0)
            }
            Probe::Metric { field, node, agg } => {
                if let Some(n) = node {
                    self.resolve_node(n).map(|m| field.read(m)).unwrap_or(0.0)
                } else {
                    let vals = self.snapshot.nodes.iter().map(|m| field.read(m));
                    match agg {
                        MetricAgg::Sum => vals.sum(),
                        MetricAgg::Max => vals.fold(0.0_f64, f64::max),
                        MetricAgg::Min => vals.reduce(f64::min).unwrap_or(0.0),
                        MetricAgg::Mean => {
                            let n = self.snapshot.nodes.len().max(1) as f64;
                            vals.sum::<f64>() / n
                        }
                    }
                }
            }
            Probe::NodeMetric { node, field } => self
                .resolve_node(node)
                .map(|m| field.read(m))
                .unwrap_or(0.0),
            Probe::SumMetric { field } => self.snapshot.nodes.iter().map(|m| field.read(m)).sum(),
            Probe::TotalTailDrops => self
                .snapshot
                .links
                .iter()
                .map(|l| (l.tail_drops_ab + l.tail_drops_ba) as f64)
                .sum(),
            Probe::TotalEcnMarks => self
                .snapshot
                .links
                .iter()
                .map(|l| (l.ecn_marks_ab + l.ecn_marks_ba) as f64)
                .sum(),
            Probe::LiveNodes => self.snapshot.nodes.len() as f64,
        }
    }

    fn resolve_app(&self, app: &AppRef) -> Option<usize> {
        match app {
            AppRef::Index(i) => Some(*i),
            AppRef::Name(name) => self.app_names.get(name).copied(),
        }
    }

    fn resolve_node(&self, node: &NodeRef) -> Option<&NodeMetrics> {
        match node {
            NodeRef::Index(i) => self.snapshot.nodes.iter().find(|n| n.node.0 == *i),
            NodeRef::Name(name) => self.snapshot.nodes.iter().find(|n| n.label == *name),
        }
    }
}

/// Evaluation result of one [`Property`] across a seed sweep.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PropertyResult {
    pub name: String,
    pub passed: bool,
    pub observed: f64,
    pub threshold: f64,
    pub cmp: Cmp,
    pub per_seed: Vec<(u64, f64, bool)>,
    pub detail: Option<String>,
}

impl PropertyResult {
    /// True when a multi-seed sweep returned the exact same value on every seed (advisory).
    pub fn looks_invariant(&self) -> bool {
        self.per_seed.len() >= 3
            && self
                .per_seed
                .windows(2)
                .all(|w| (w[0].1 - w[1].1).abs() <= 1e-12)
    }

    pub fn summary(&self) -> String {
        let tag = if self.passed { "PASS" } else { "FAIL" };
        let mut s = format!(
            "  {tag}  {} (obs {:.3} {} {:.3})",
            self.name,
            self.observed,
            self.cmp.symbol(),
            self.threshold
        );
        if let Some(d) = &self.detail {
            s.push_str(&format!(" — {d}"));
        }
        if self.looks_invariant() {
            s.push_str(" [note: identical across all seeds]");
        }
        s
    }
}

/// Result of one [`BaselineCheck`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegressionResult {
    pub name: String,
    pub passed: bool,
    pub baseline: f64,
    pub candidate: f64,
    pub tolerance: f64,
}

/// Result of running all seeds on one [`CheckKernel`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunReport {
    pub kernel: CheckKernel,
    pub passed: bool,
    pub properties: Vec<PropertyResult>,
    pub seed_snapshots: Vec<FabricSnapshot>,
    /// Populated from [`crate::trace::TraceLog::explain`] when any property fails on this kernel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_explain: Option<ExplainReport>,
}

/// Full report returned by [`run_validation`] / [`run_validation_against`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidationReport {
    pub passed: bool,
    pub runs: Vec<RunReport>,
    pub cross_kernel_divergences: Vec<String>,
    pub regressions: Vec<RegressionResult>,
    pub candidate_baseline: Baseline,
}

impl ValidationReport {
    pub fn summary(&self) -> String {
        let mut out = String::new();
        out.push_str(if self.passed {
            "VALIDATION PASSED\n"
        } else {
            "VALIDATION FAILED\n"
        });
        for run in &self.runs {
            out.push_str(&format!(
                "[kernel={}] {}\n",
                run.kernel.name(),
                if run.passed { "ok" } else { "FAIL" }
            ));
            for p in &run.properties {
                out.push_str(&p.summary());
                out.push('\n');
                if !p.passed && p.per_seed.len() > 1 {
                    out.push_str(&format!("    per-seed: {:?}\n", p.per_seed));
                }
            }
            if let Some(ex) = &run.failure_explain {
                out.push_str(&format!("  diagnostic: {ex}\n"));
            }
        }
        for div in &self.cross_kernel_divergences {
            out.push_str(&format!("  CROSS-KERNEL DIVERGENCE: {div}\n"));
        }
        for reg in &self.regressions {
            let tag = if reg.passed { "PASS" } else { "FAIL" };
            out.push_str(&format!(
                "  {tag}  baseline {} (cand {:.3} vs base {:.3}, tol {:.1}%)\n",
                reg.name,
                reg.candidate,
                reg.baseline,
                reg.tolerance * 100.0
            ));
        }
        out
    }
}

/// Run a [`ValidationSpec`] headless (with parallel seed sweeps).
pub fn run_validation(spec: &ValidationSpec) -> Result<ValidationReport> {
    run_core(spec, None)
}

/// Run a [`ValidationSpec`] and compare against an existing [`Baseline`].
pub fn run_validation_against(
    spec: &ValidationSpec,
    baseline: &Baseline,
) -> Result<ValidationReport> {
    run_core(spec, Some(baseline))
}

fn run_core(spec: &ValidationSpec, baseline: Option<&Baseline>) -> Result<ValidationReport> {
    spec.validate_schedule()?;

    let kernels = if spec.kernels.is_empty() {
        default_kernels()
    } else {
        spec.kernels.clone()
    };
    let seeds = if spec.seeds.is_empty() {
        default_seeds()
    } else {
        spec.seeds.clone()
    };

    let mut runs = Vec::with_capacity(kernels.len());
    let mut first_obs: Option<(CheckKernel, Vec<Observation>)> = None;
    let mut cross_kernel_divergences = Vec::new();
    let mut candidate_baseline = Baseline::default();

    for &ck in &kernels {
        // Run seeds in parallel: each VirtualKernel / DesKernel owns its own single-threaded runtime.
        let observations: Vec<Observation> = std::thread::scope(|scope| {
            let handles: Vec<_> = seeds
                .iter()
                .map(|&seed| scope.spawn(move || run_once(spec, ck, seed)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| anyhow::anyhow!("validation seed thread panicked"))?
                })
                .collect::<Result<Vec<_>>>()
        })?;

        let properties: Vec<PropertyResult> = spec
            .properties
            .iter()
            .enumerate()
            .map(|(prop_idx, p)| evaluate_property(p, prop_idx, &observations))
            .collect();

        let passed = properties.iter().all(|p| p.passed);
        let failure_explain = if passed {
            None
        } else {
            observations.first().map(|o| o.explain.clone())
        };

        // Measure candidate baselines on the first kernel.
        if first_obs.is_none() {
            for b in &spec.baselines {
                let mean = observations
                    .iter()
                    .map(|o| o.read_probe(&b.probe))
                    .sum::<f64>()
                    / observations.len().max(1) as f64;
                candidate_baseline.values.insert(b.name.clone(), mean);
            }
            first_obs = Some((ck, observations.clone()));
        } else if let Some((ref_k, ref ref_list)) = first_obs {
            for (a, b) in ref_list.iter().zip(observations.iter()) {
                for p in &spec.properties {
                    let va = a.read_probe(&p.probe);
                    let vb = b.read_probe(&p.probe);
                    if (va - vb).abs() > 1e-6 {
                        cross_kernel_divergences.push(format!(
                            "seed {} property {:?}: {}={:.3} vs {}={:.3}",
                            a.seed,
                            p.name,
                            ref_k.name(),
                            va,
                            ck.name(),
                            vb
                        ));
                    }
                }
            }
        }

        let seed_snapshots = observations.into_iter().map(|o| o.snapshot).collect();
        runs.push(RunReport {
            kernel: ck,
            passed,
            properties,
            seed_snapshots,
            failure_explain,
        });
    }

    let mut regressions = Vec::new();
    if let Some(base) = baseline {
        for b in &spec.baselines {
            let Some(&base_val) = base.values.get(&b.name) else {
                continue;
            };
            let cand_val = *candidate_baseline.values.get(&b.name).unwrap_or(&0.0);
            let ok = match b.direction {
                Direction::HigherIsBetter => cand_val >= base_val * (1.0 - b.tolerance),
                Direction::LowerIsBetter => cand_val <= base_val * (1.0 + b.tolerance),
            };
            regressions.push(RegressionResult {
                name: b.name.clone(),
                passed: ok,
                baseline: base_val,
                candidate: cand_val,
                tolerance: b.tolerance,
            });
        }
    }

    let passed = runs.iter().all(|r| r.passed)
        && cross_kernel_divergences.is_empty()
        && regressions.iter().all(|r| r.passed);

    Ok(ValidationReport {
        passed,
        runs,
        cross_kernel_divergences,
        regressions,
        candidate_baseline,
    })
}

fn evaluate_property(
    prop: &Property,
    prop_idx: usize,
    observations: &[Observation],
) -> PropertyResult {
    let mut per_seed = Vec::with_capacity(observations.len());
    for obs in observations {
        let terminal_val = obs.read_probe(&prop.probe);
        let (val, ok) = match &prop.temporal {
            TemporalMode::Terminal => (terminal_val, prop.cmp.check(terminal_val, prop.threshold)),
            TemporalMode::Always => {
                let mut all_ok = prop.cmp.check(terminal_val, prop.threshold);
                let mut worst = terminal_val;
                for sp in &obs.property_samples {
                    if let Some(&v) = sp.values.get(prop_idx)
                        && !prop.cmp.check(v, prop.threshold)
                    {
                        all_ok = false;
                        worst = v;
                        break;
                    }
                }
                (worst, all_ok)
            }
            TemporalMode::ConvergesWithin { within_ms } => {
                let ok = check_settled_by(obs, prop_idx, *within_ms, prop.cmp, prop.threshold);
                (terminal_val, ok)
            }
            TemporalMode::RecoversWithin {
                after_ms,
                within_ms,
            } => {
                let deadline = after_ms.saturating_add(*within_ms);
                let ok = check_settled_by(obs, prop_idx, deadline, prop.cmp, prop.threshold);
                (terminal_val, ok)
            }
        };
        per_seed.push((obs.seed, val, ok));
    }

    let effective_agg = if prop.min_hold_ratio.is_some() && prop.agg == PropertyAgg::Every {
        PropertyAgg::HoldRatio
    } else {
        prop.agg
    };
    let (observed, passed, detail) = match effective_agg {
        PropertyAgg::Every => {
            let mean = per_seed.iter().map(|s| s.1).sum::<f64>() / per_seed.len().max(1) as f64;
            let all_ok = per_seed.iter().all(|s| s.2);
            (mean, all_ok, None)
        }
        PropertyAgg::Mean => {
            let mean = per_seed.iter().map(|s| s.1).sum::<f64>() / per_seed.len().max(1) as f64;
            (mean, prop.cmp.check(mean, prop.threshold), None)
        }
        PropertyAgg::Min => {
            let min = per_seed.iter().map(|s| s.1).fold(f64::INFINITY, f64::min);
            (min, prop.cmp.check(min, prop.threshold), None)
        }
        PropertyAgg::Max => {
            let max = per_seed
                .iter()
                .map(|s| s.1)
                .fold(f64::NEG_INFINITY, f64::max);
            (max, prop.cmp.check(max, prop.threshold), None)
        }
        PropertyAgg::HoldRatio => {
            let held = per_seed.iter().filter(|s| s.2).count() as f64;
            let ratio = held / per_seed.len().max(1) as f64;
            let req = prop.min_hold_ratio.unwrap_or(1.0);
            (
                ratio,
                ratio >= req,
                Some(format!("hold_ratio={ratio:.2} (min {req:.2})")),
            )
        }
    };

    PropertyResult {
        name: prop.name.clone(),
        passed,
        observed,
        threshold: prop.threshold,
        cmp: prop.cmp,
        per_seed,
        detail,
    }
}

fn check_settled_by(
    obs: &Observation,
    prop_idx: usize,
    deadline_ms: u64,
    cmp: Cmp,
    threshold: f64,
) -> bool {
    let after: Vec<f64> = obs
        .property_samples
        .iter()
        .filter(|sp| sp.t_ms >= deadline_ms)
        .filter_map(|sp| sp.values.get(prop_idx).copied())
        .collect();
    if after.is_empty() {
        return false;
    }
    after.iter().all(|&v| cmp.check(v, threshold))
}

fn run_once(spec: &ValidationSpec, ck: CheckKernel, seed: u64) -> Result<Observation> {
    let mut scenario = spec.scenario.clone();
    scenario.seed = seed;
    let duration_ms = spec.duration_ms;
    let sample_ms = spec.sample_interval_ms.max(1);
    let faults = spec.faults.clone();
    let properties = spec.properties.clone();

    let drive = move |kernel: Arc<dyn SimKernel>| async move {
        let rt = kernel.runtime();
        let sim = scenario.build(kernel)?;
        let fabric = sim.start().await?;
        let _routing = scenario.apply_post_start(&fabric).await?;

        let mut sorted_faults = faults;
        sorted_faults.sort_by_key(|f| f.at_ms);

        let needs_samples = properties
            .iter()
            .any(|p| !matches!(p.temporal, TemporalMode::Terminal));

        let mut now_ms = 0u64;
        let mut fault_idx = 0usize;
        let mut samples: Vec<SamplePoint> = Vec::new();

        while now_ms < duration_ms {
            let next_fault = sorted_faults
                .get(fault_idx)
                .map(|f| f.at_ms)
                .unwrap_or(duration_ms);
            let next_sample = if needs_samples {
                now_ms.saturating_add(sample_ms).min(duration_ms)
            } else {
                duration_ms
            };
            let target = next_fault.min(next_sample).min(duration_ms);
            if target > now_ms {
                rt.sleep(Duration::from_millis(target - now_ms)).await;
                now_ms = target;
            }
            while fault_idx < sorted_faults.len() && sorted_faults[fault_idx].at_ms <= now_ms {
                apply_fault(&fabric, &sorted_faults[fault_idx].fault).await?;
                fault_idx += 1;
            }
            if needs_samples {
                let snap = collect_observation(&fabric, seed, Vec::new());
                let values: Vec<f64> = properties
                    .iter()
                    .map(|p| snap.read_probe(&p.probe))
                    .collect();
                samples.push(SamplePoint {
                    t_ms: now_ms,
                    values,
                });
            }
        }
        // Apply any fault scheduled exactly at `duration_ms`.
        while fault_idx < sorted_faults.len() && sorted_faults[fault_idx].at_ms <= duration_ms {
            apply_fault(&fabric, &sorted_faults[fault_idx].fault).await?;
            fault_idx += 1;
        }

        let obs = collect_observation(&fabric, seed, samples);
        fabric.shutdown().await;
        Ok(obs)
    };

    match ck {
        CheckKernel::Virtual => {
            let k = match spec.scenario.kernel.epoch_ns() {
                Some(ns) => VirtualKernel::with_epoch_ns(ns),
                None => VirtualKernel::new(),
            };
            k.run(drive)
        }
        CheckKernel::Des => {
            let k = match spec.scenario.kernel.epoch_ns() {
                Some(ns) => DesKernel::with_epoch_ns(ns),
                None => DesKernel::new(),
            };
            k.run(drive)
        }
    }
}

fn collect_observation(
    fabric: &RunningSimulation,
    seed: u64,
    property_samples: Vec<SamplePoint>,
) -> Observation {
    let snapshot = fabric.snapshot();
    let mut app_successes = BTreeMap::new();
    let mut flow_stats = BTreeMap::new();
    for (id, _, _) in fabric.apps() {
        if let Some(s) = fabric.app_successes(id) {
            app_successes.insert(id.0, s);
        }
        if let Some(fs) = fabric.flow_stats(id) {
            flow_stats.insert(id.0, fs);
        }
    }
    let explain = fabric.explain(None, None, 20);
    let app_names: BTreeMap<String, usize> = fabric
        .app_names()
        .into_iter()
        .map(|(k, v)| (k, v.0))
        .collect();
    Observation {
        seed,
        snapshot,
        app_successes,
        app_names,
        flow_stats,
        property_samples,
        explain,
    }
}

async fn apply_fault(fabric: &RunningSimulation, fault: &Fault) -> Result<()> {
    fabric.trace().record(
        fabric.clock().now_ns(),
        NodeId(0),
        TraceKind::FaultInjected {
            detail: format!("{fault:?}"),
        },
    );
    match fault {
        Fault::CutLink { a, b } => {
            let na = a.resolve_live(fabric)?;
            let nb = b.resolve_live(fabric)?;
            fabric.set_link_up(na, nb, false)
        }
        Fault::RestoreLink { a, b } => {
            let na = a.resolve_live(fabric)?;
            let nb = b.resolve_live(fabric)?;
            fabric.set_link_up(na, nb, true)
        }
        Fault::DegradeLink {
            a,
            b,
            loss_rate,
            extra_delay_ms,
        } => {
            let na = a.resolve_live(fabric)?;
            let nb = b.resolve_live(fabric)?;
            fabric.degrade_link(
                na,
                nb,
                *loss_rate,
                extra_delay_ms.map(Duration::from_millis),
            )
        }
        Fault::Partition { group } => {
            let ids: Vec<NodeId> = group
                .iter()
                .map(|nr| nr.resolve_live(fabric))
                .collect::<Result<Vec<_>>>()?;
            fabric.partition(&ids);
            Ok(())
        }
        Fault::Heal => {
            fabric.heal();
            Ok(())
        }
        Fault::RemoveNode { node } => {
            let id = node.resolve_live(fabric)?;
            fabric.remove_node(id).await
        }
        Fault::SpawnApp { node, app } => {
            let id = node.resolve_live(fabric)?;
            let _ = fabric.spawn_app(id, app.clone())?;
            Ok(())
        }
        Fault::StopApp { app } => {
            let id = app.resolve_live(fabric)?;
            fabric.stop_app(id)
        }
        Fault::MoveNode { node, position } => {
            let id = node.resolve_live(fabric)?;
            fabric.move_node(
                id,
                crate::world::Position::xyz(position[0], position[1], position[2]),
            );
            Ok(())
        }
    }
}
