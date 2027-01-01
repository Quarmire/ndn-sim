//! Unified, bounded ring-buffered packet & event trace for `ndn-sim`.
//!
//! Replaces the old fragmented `tracer`, `span_capture`, `telemetry`, `analysis`, `scene`,
//! `otel_export`, and `replay` modules with a single event stream wired directly into:
//! - `ForwarderEngine` (`TraceCsObserver` for CS hit/miss/insert/evict, `TraceFaceSink` for
//!   face lifecycle, plus route/node/link lifecycle),
//! - `SimFace` (every transmitted, received, dropped, and congestion-marked packet, classified
//!   by NDN packet kind and name),
//! - `RadioBus` (transmissions and per-receiver outcomes: delivered, out-of-range, collided,
//!   erased, half-duplex),
//! - `validate` (injected faults).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Data, Interest, tlv_type};
use ndn_runtime::Runtime;
use ndn_store::{CsEvent, CsObserver};
use ndn_transport::{FaceId, FaceLifecycleSink, SIDE_MARKER};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::topology::NodeId;

/// Default bounded ring capacity for [`TraceLog`].
pub const DEFAULT_TRACE_CAPACITY: usize = 16_384;

/// High-level wire classification of an observed NDN frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacketKind {
    Interest,
    Data,
    Nack,
    Side,
    Raw,
}

/// Why a frame was dropped on a simulated wired/UDP link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropCause {
    LinkDown,
    Loss,
    TailDrop,
    FaultProfile,
    PeerClosed,
}

/// Outcome of a single radio delivery attempt to one receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioOutcome {
    Delivered,
    OutOfRange,
    Collided,
    Erased,
    HalfDuplex,
}

/// Unified simulator event payload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TraceKind {
    NodeSpawn {
        label: String,
    },
    NodeRemove,
    FaceUp {
        face: u64,
    },
    FaceDown {
        face: u64,
    },
    LinkAdded {
        link_id: usize,
        peer: NodeId,
        face: u64,
    },
    RouteInstalled {
        prefix: String,
        face: u64,
        cost: u32,
    },
    PacketTx {
        link_id: Option<usize>,
        face: u64,
        packet: PacketKind,
        name: String,
        bytes: usize,
        congestion_marked: bool,
    },
    PacketRx {
        link_id: Option<usize>,
        face: u64,
        packet: PacketKind,
        name: String,
        bytes: usize,
    },
    PacketDrop {
        link_id: Option<usize>,
        face: u64,
        packet: PacketKind,
        name: String,
        reason: DropCause,
    },
    CsHit {
        name: String,
    },
    CsMiss {
        name: String,
    },
    CsInsert {
        name: String,
        bytes: usize,
    },
    CsEvict {
        name: String,
    },
    RadioTx {
        medium: String,
        bytes: usize,
        mcs: u8,
    },
    RadioDelivery {
        medium: String,
        from: NodeId,
        to: NodeId,
        rssi_dbm: Option<f64>,
        outcome: RadioOutcome,
    },
    FaultInjected {
        detail: String,
    },
}

impl TraceKind {
    /// Name or prefix associated with this event, if any.
    pub fn name(&self) -> Option<&str> {
        match self {
            TraceKind::RouteInstalled { prefix, .. } => Some(prefix.as_str()),
            TraceKind::PacketTx { name, .. }
            | TraceKind::PacketRx { name, .. }
            | TraceKind::PacketDrop { name, .. }
            | TraceKind::CsHit { name }
            | TraceKind::CsMiss { name }
            | TraceKind::CsInsert { name, .. }
            | TraceKind::CsEvict { name } => Some(name.as_str()),
            _ => None,
        }
    }

    /// Short tag name for grouping/diffing.
    pub fn tag(&self) -> &'static str {
        match self {
            TraceKind::NodeSpawn { .. } => "node_spawn",
            TraceKind::NodeRemove => "node_remove",
            TraceKind::FaceUp { .. } => "face_up",
            TraceKind::FaceDown { .. } => "face_down",
            TraceKind::LinkAdded { .. } => "link_added",
            TraceKind::RouteInstalled { .. } => "route_installed",
            TraceKind::PacketTx { .. } => "packet_tx",
            TraceKind::PacketRx { .. } => "packet_rx",
            TraceKind::PacketDrop { .. } => "packet_drop",
            TraceKind::CsHit { .. } => "cs_hit",
            TraceKind::CsMiss { .. } => "cs_miss",
            TraceKind::CsInsert { .. } => "cs_insert",
            TraceKind::CsEvict { .. } => "cs_evict",
            TraceKind::RadioTx { .. } => "radio_tx",
            TraceKind::RadioDelivery { .. } => "radio_delivery",
            TraceKind::FaultInjected { .. } => "fault_injected",
        }
    }
}

/// One timestamped event in the unified ring buffer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceEvent {
    pub seq: u64,
    pub time_ns: u64,
    pub node: NodeId,
    pub kind: TraceKind,
}

/// Bounded ring-buffered event log shared across a [`RunningSimulation`](crate::RunningSimulation).
#[derive(Debug)]
pub struct TraceLog {
    capacity: usize,
    seq: AtomicU64,
    dropped: AtomicU64,
    events: Mutex<VecDeque<TraceEvent>>,
}

impl Default for TraceLog {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceLog {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_TRACE_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            events: Mutex::new(VecDeque::with_capacity(cap.min(1024))),
        }
    }

    pub fn record(&self, time_ns: u64, node: NodeId, kind: TraceKind) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.events.lock();
        if guard.len() >= self.capacity {
            guard.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        guard.push_back(TraceEvent {
            seq,
            time_ns,
            node,
            kind,
        });
    }

    pub fn snapshot(&self) -> Vec<TraceEvent> {
        self.events.lock().iter().cloned().collect()
    }

    /// Return all events with `seq >= since_seq`.
    pub fn since(&self, since_seq: u64) -> Vec<TraceEvent> {
        self.events
            .lock()
            .iter()
            .filter(|e| e.seq >= since_seq)
            .cloned()
            .collect()
    }

    pub fn next_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.events.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.lock().is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn clear(&self) {
        self.events.lock().clear();
    }

    /// Filter events by optional node and/or NDN name prefix, returning at most the last `limit`
    /// matching events (or all if `limit == 0`).
    pub fn filter(
        &self,
        node: Option<NodeId>,
        prefix: Option<&str>,
        limit: usize,
    ) -> Vec<TraceEvent> {
        let guard = self.events.lock();
        let iter = guard.iter().filter(|e| {
            if let Some(n) = node
                && e.node != n
            {
                return false;
            }
            if let Some(p) = prefix {
                matches!(e.kind.name(), Some(name) if name.starts_with(p))
            } else {
                true
            }
        });
        if limit == 0 {
            iter.cloned().collect()
        } else {
            let mut buf: Vec<TraceEvent> = iter.cloned().collect();
            if buf.len() > limit {
                let drop_n = buf.len() - limit;
                buf.drain(..drop_n);
            }
            buf
        }
    }

    /// Summarize traffic, cache, drop causes, and radio outcomes for an optional node/prefix.
    pub fn explain(
        &self,
        node: Option<NodeId>,
        prefix: Option<&str>,
        tail: usize,
    ) -> ExplainReport {
        let matched = self.filter(node, prefix, 0);
        let mut report = ExplainReport {
            node,
            prefix: prefix.map(str::to_owned),
            total_events: matched.len(),
            dropped_from_ring: self.dropped(),
            ..Default::default()
        };
        for ev in &matched {
            match &ev.kind {
                TraceKind::PacketTx {
                    packet,
                    congestion_marked,
                    ..
                } => {
                    match packet {
                        PacketKind::Interest => report.interests_tx += 1,
                        PacketKind::Data => report.data_tx += 1,
                        PacketKind::Nack => report.nacks_tx += 1,
                        _ => {}
                    }
                    if *congestion_marked {
                        report.congestion_marks += 1;
                    }
                }
                TraceKind::PacketRx { packet, .. } => match packet {
                    PacketKind::Interest => report.interests_rx += 1,
                    PacketKind::Data => report.data_rx += 1,
                    PacketKind::Nack => report.nacks_rx += 1,
                    _ => {}
                },
                TraceKind::PacketDrop { reason, .. } => {
                    *report.drops_by_cause.entry(*reason).or_insert(0) += 1;
                }
                TraceKind::CsHit { .. } => report.cs_hits += 1,
                TraceKind::CsMiss { .. } => report.cs_misses += 1,
                TraceKind::CsInsert { .. } => report.cs_inserts += 1,
                TraceKind::RadioDelivery { outcome, .. } => {
                    *report.radio_outcomes.entry(*outcome).or_insert(0) += 1;
                }
                _ => {}
            }
        }
        if tail > 0 {
            let start = matched.len().saturating_sub(tail);
            report.recent_events = matched[start..].to_vec();
        }
        report
    }
}

/// Causal explanation summary produced by [`TraceLog::explain`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExplainReport {
    pub node: Option<NodeId>,
    pub prefix: Option<String>,
    pub total_events: usize,
    pub dropped_from_ring: u64,
    pub interests_tx: u64,
    pub interests_rx: u64,
    pub data_tx: u64,
    pub data_rx: u64,
    pub nacks_tx: u64,
    pub nacks_rx: u64,
    pub congestion_marks: u64,
    pub cs_hits: u64,
    pub cs_misses: u64,
    pub cs_inserts: u64,
    pub drops_by_cause: BTreeMap<DropCause, u64>,
    pub radio_outcomes: BTreeMap<RadioOutcome, u64>,
    pub recent_events: Vec<TraceEvent>,
}

impl fmt::Display for ExplainReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "trace(events={}, ring_evicted={}): I tx/rx={}/{}, D tx/rx={}/{}, NACK tx/rx={}/{}, CS hit/miss={}/{}, ECN={}",
            self.total_events,
            self.dropped_from_ring,
            self.interests_tx,
            self.interests_rx,
            self.data_tx,
            self.data_rx,
            self.nacks_tx,
            self.nacks_rx,
            self.cs_hits,
            self.cs_misses,
            self.congestion_marks,
        )?;
        if !self.drops_by_cause.is_empty() {
            write!(f, ", drops={:?}", self.drops_by_cause)?;
        }
        if !self.radio_outcomes.is_empty() {
            write!(f, ", radio={:?}", self.radio_outcomes)?;
        }
        Ok(())
    }
}

/// Comparison of two captured [`TraceEvent`] sequences (`ndn-lab diff`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceDiff {
    pub identical: bool,
    pub len_a: usize,
    pub len_b: usize,
    pub first_divergence_index: Option<usize>,
    pub event_a: Option<TraceEvent>,
    pub event_b: Option<TraceEvent>,
    pub kind_deltas: BTreeMap<String, (u64, u64)>,
}

/// Diff two trace captures, highlighting first divergence and per-event-kind counts.
pub fn diff_traces(a: &[TraceEvent], b: &[TraceEvent]) -> TraceDiff {
    let mut first = None;
    for (i, (ea, eb)) in a.iter().zip(b.iter()).enumerate() {
        if ea.node != eb.node || ea.kind != eb.kind || ea.time_ns != eb.time_ns {
            first = Some(i);
            break;
        }
    }
    if first.is_none() && a.len() != b.len() {
        first = Some(a.len().min(b.len()));
    }
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for e in a {
        counts.entry(e.kind.tag().to_owned()).or_default().0 += 1;
    }
    for e in b {
        counts.entry(e.kind.tag().to_owned()).or_default().1 += 1;
    }
    counts.retain(|_, (ca, cb)| ca != cb);
    TraceDiff {
        identical: first.is_none(),
        len_a: a.len(),
        len_b: b.len(),
        first_divergence_index: first,
        event_a: first.and_then(|i| a.get(i).cloned()),
        event_b: first.and_then(|i| b.get(i).cloned()),
        kind_deltas: counts,
    }
}

impl fmt::Display for TraceDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.identical {
            return write!(f, "IDENTICAL ({} events)", self.len_a);
        }
        writeln!(
            f,
            "DIVERGED (a={} events, b={} events)",
            self.len_a, self.len_b
        )?;
        if let Some(idx) = self.first_divergence_index {
            writeln!(f, "  first divergence at index {idx}:")?;
            writeln!(f, "    a: {:?}", self.event_a)?;
            writeln!(f, "    b: {:?}", self.event_b)?;
        }
        if !self.kind_deltas.is_empty() {
            writeln!(f, "  count deltas (a -> b):")?;
            for (k, (ca, cb)) in &self.kind_deltas {
                writeln!(f, "    {k}: {ca} -> {cb}")?;
            }
        }
        Ok(())
    }
}

/// Fast, zero-panic NDN wire frame classifier for [`TraceLog`].
pub fn classify_wire(bytes: &[u8]) -> (PacketKind, String) {
    if bytes.is_empty() {
        return (PacketKind::Raw, String::new());
    }
    if bytes[0] == SIDE_MARKER {
        return (PacketKind::Side, String::from("<side>"));
    }
    if is_lp_packet(bytes) {
        match LpPacket::decode(bytes::Bytes::copy_from_slice(bytes)) {
            Ok(lp) => {
                if let Some(nack) = lp.nack {
                    let name = lp
                        .fragment
                        .and_then(|frag| Interest::decode(frag).ok())
                        .map(|i| i.name.to_string())
                        .unwrap_or_default();
                    return (PacketKind::Nack, format!("{name}({nack:?})"));
                }
                match lp.fragment {
                    Some(frag) => return classify_l3(&frag),
                    None => return (PacketKind::Raw, String::from("<lp-idle>")),
                }
            }
            Err(_) => return (PacketKind::Raw, String::new()),
        }
    }
    classify_l3(bytes)
}

fn classify_l3(bytes: &[u8]) -> (PacketKind, String) {
    match bytes.first().copied() {
        Some(b) if u64::from(b) == tlv_type::INTEREST => {
            match Interest::decode(bytes::Bytes::copy_from_slice(bytes)) {
                Ok(i) => (PacketKind::Interest, i.name.to_string()),
                Err(_) => (PacketKind::Interest, String::new()),
            }
        }
        Some(b) if u64::from(b) == tlv_type::DATA => {
            match Data::decode(bytes::Bytes::copy_from_slice(bytes)) {
                Ok(d) => (PacketKind::Data, d.name.to_string()),
                Err(_) => (PacketKind::Data, String::new()),
            }
        }
        _ => (PacketKind::Raw, String::new()),
    }
}

/// [`CsObserver`] wired into every simulated node's `EngineBuilder` to record CS events.
pub(crate) struct TraceCsObserver {
    trace: Arc<TraceLog>,
    runtime: Arc<dyn Runtime>,
    node: NodeId,
}

impl TraceCsObserver {
    pub(crate) fn new(trace: Arc<TraceLog>, runtime: Arc<dyn Runtime>, node: NodeId) -> Self {
        Self {
            trace,
            runtime,
            node,
        }
    }
}

impl CsObserver for TraceCsObserver {
    fn on_event(&self, event: CsEvent) {
        let now = self.runtime.unix_nanos();
        let kind = match event {
            CsEvent::Hit { name } => TraceKind::CsHit {
                name: name.to_string(),
            },
            CsEvent::Miss { name } => TraceKind::CsMiss {
                name: name.to_string(),
            },
            CsEvent::Insert { name, bytes } => TraceKind::CsInsert {
                name: name.to_string(),
                bytes,
            },
            CsEvent::Evict { name } => TraceKind::CsEvict {
                name: name.to_string(),
            },
        };
        self.trace.record(now, self.node, kind);
    }
}

/// [`FaceLifecycleSink`] wired into every simulated node's `ForwarderEngine`.
pub(crate) struct TraceFaceSink {
    trace: Arc<TraceLog>,
    runtime: Arc<dyn Runtime>,
    node: NodeId,
}

impl TraceFaceSink {
    pub(crate) fn new(trace: Arc<TraceLog>, runtime: Arc<dyn Runtime>, node: NodeId) -> Self {
        Self {
            trace,
            runtime,
            node,
        }
    }
}

impl FaceLifecycleSink for TraceFaceSink {
    fn on_up(&self, face_id: FaceId) {
        self.trace.record(
            self.runtime.unix_nanos(),
            self.node,
            TraceKind::FaceUp { face: face_id.0 },
        );
    }

    fn on_down(&self, face_id: FaceId) {
        self.trace.record(
            self.runtime.unix_nanos(),
            self.node,
            TraceKind::FaceDown { face: face_id.0 },
        );
    }
}

/// Per-node summary inside a [`FabricSnapshot`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NodeMetrics {
    pub node: NodeId,
    pub label: String,
    pub interests_in: u64,
    pub interests_out: u64,
    pub data_in: u64,
    pub data_out: u64,
    pub nacks_in: u64,
    pub nacks_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub pit_entries: usize,
    pub fib_entries: usize,
    pub cs_entries: usize,
    pub cs_hits: u64,
    pub cs_misses: u64,
    pub cs_inserts: u64,
    pub out_drops: u64,
}

/// Per-link summary inside a [`FabricSnapshot`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LinkMetrics {
    pub link_id: usize,
    pub name: Option<String>,
    pub a: NodeId,
    pub b: NodeId,
    pub face_a: u64,
    pub face_b: u64,
    pub tail_drops_ab: u64,
    pub tail_drops_ba: u64,
    pub ecn_marks_ab: u64,
    pub ecn_marks_ba: u64,
}

/// Point-in-time serializable snapshot of the whole fabric.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FabricSnapshot {
    pub now_ns: u64,
    pub nodes: Vec<NodeMetrics>,
    pub links: Vec<LinkMetrics>,
    pub trace_summary: ExplainReport,
}
