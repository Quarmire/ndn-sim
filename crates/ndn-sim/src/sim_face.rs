//! `SimFace` — one endpoint of a [`SimLink`](crate::SimLink), or a UDP face of a config-booted
//! node whose datagrams the destination host demuxes (`sim_udp`). The send path applies delay,
//! jitter, loss, and bandwidth shaping before delivery, and presents the **per-face-type
//! behavior** of its [`FaceProfile`]: the engine sees the right `FaceKind`,
//! `LinkType`, and `send_mtu`, and either datagram semantics (loss + jitter-reorder) or
//! reliable-stream semantics (no loss, in-order) — so a scenario can express "this is UDP" vs
//! "this is TCP/QUIC" and the forwarder behaves accordingly. An IP-carried profile additionally
//! models IP fragmentation (a datagram above the path MTU dies if any fragment does), and a
//! profile on a [`SharedChannel`] contends for airtime with its siblings.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::lp::{LpHeaders, LpPacket, encode_lp_with_headers, is_lp_packet};
use ndn_packet::{Data, Interest, Name};
use ndn_runtime::{Instant, Runtime};
use ndn_transport::face::ScopePolicy;
use ndn_transport::{
    FaceError, FaceId, FaceKind, FaceTrust, LinkType, SIDE_MARKER, SideClass, SideRefused,
    Transport,
};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::trace;

use crate::faults::{Fate, FaultStream};
use crate::shared_channel::SharedChannel;
use crate::sim_link::{
    DEFAULT_TX_QUEUE_CAPACITY, FaceProfile, IPV4_HEADER, LinkConfig, UDP_HEADER,
};
use crate::topology::NodeId;
use crate::trace::{DropCause, TraceKind, TraceLog, classify_wire};

/// The longest side frame a simulated face carries: the channel's own stream-frame grant (1 MiB).
/// A datagram frame is also held to the face's MTU, where it has one.
const SIDE_FRAME_MAX: usize = 1 << 20;

/// A frame the link did not lose: how many copies arrive, when, and whether ECN-marked.
struct Sent {
    copies: u8,
    wait: Duration,
    deliver_at: Instant,
    pkt: Bytes,
    congestion_marked: bool,
}

/// Entry inside a [`SimFace`]'s bounded per-link TX worker queue.
struct ScheduledFrame {
    deliver_at: Instant,
    seq: u64,
    copies: u8,
    pkt: Bytes,
    /// Released automatically when the TX worker finishes delivering the frame.
    _permit: OwnedSemaphorePermit,
}

impl PartialEq for ScheduledFrame {
    fn eq(&self, other: &Self) -> bool {
        (self.deliver_at, self.seq) == (other.deliver_at, other.seq)
    }
}
impl Eq for ScheduledFrame {}
impl PartialOrd for ScheduledFrame {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ScheduledFrame {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deliver_at, self.seq).cmp(&(other.deliver_at, other.seq))
    }
}

/// Optional packet-level trace attachment for a [`SimFace`].
#[derive(Clone)]
struct FaceTrace {
    log: Arc<TraceLog>,
    node: NodeId,
    link_id: Option<usize>,
}

/// Custom wire-frame predicate used by [`FrameMatcher::Predicate`].
pub type FramePredicate = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Which wire frames a [`HoldRule`] arms on, by network-packet type, name prefix, or custom
/// predicate. On an NDNLPv2 link (every UDP/Ethernet-kind face) the packet rides inside an
/// `LpPacket`, so type and prefix matchers look through the LP header at the first fragment's
/// network packet; Acks-only frames, Nacks and non-first fragments match only [`Any`](Self::Any)
/// or [`Predicate`](Self::Predicate).
#[derive(Clone)]
pub enum FrameMatcher {
    /// Every wire frame.
    Any,
    /// Any Interest packet (outer TLV type `0x05`).
    Interest,
    /// Any Data packet (outer TLV type `0x06`).
    Data,
    /// Interest packets whose name starts with this prefix (unwraps NDNLPv2 automatically).
    InterestPrefix(Name),
    /// Data packets whose name starts with this prefix (unwraps NDNLPv2 automatically).
    DataPrefix(Name),
    /// Arbitrary predicate evaluated against the raw wire frame bytes.
    Predicate(FramePredicate),
}

impl std::fmt::Debug for FrameMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("Any"),
            Self::Interest => f.write_str("Interest"),
            Self::Data => f.write_str("Data"),
            Self::InterestPrefix(p) => f.debug_tuple("InterestPrefix").field(p).finish(),
            Self::DataPrefix(p) => f.debug_tuple("DataPrefix").field(p).finish(),
            Self::Predicate(_) => f.write_str("Predicate(..)"),
        }
    }
}

impl FrameMatcher {
    fn unwrap_network(pkt: &[u8]) -> Option<Bytes> {
        if !ndn_packet::lp::is_lp_packet(pkt) {
            return Some(Bytes::copy_from_slice(pkt));
        }
        // Only consulted while a hold rule is armed, so the decode copy is off the hot path.
        let lp = ndn_packet::lp::LpPacket::decode(Bytes::copy_from_slice(pkt)).ok()?;
        if lp.nack.is_some() || lp.frag_index.unwrap_or(0) != 0 {
            return None;
        }
        lp.fragment
    }

    pub(crate) fn matches(&self, pkt: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Predicate(pred) => pred(pkt),
            Self::Interest => Self::unwrap_network(pkt).is_some_and(|b| b.first() == Some(&0x05)),
            Self::Data => Self::unwrap_network(pkt).is_some_and(|b| b.first() == Some(&0x06)),
            Self::InterestPrefix(prefix) => Self::unwrap_network(pkt)
                .filter(|b| b.first() == Some(&0x05))
                .and_then(|b| Interest::decode(b).ok())
                .is_some_and(|i| i.name.has_prefix(prefix)),
            Self::DataPrefix(prefix) => Self::unwrap_network(pkt)
                .filter(|b| b.first() == Some(&0x06))
                .and_then(|b| Data::decode(b).ok())
                .is_some_and(|d| d.name.has_prefix(prefix)),
        }
    }
}

/// A targeted **hold**: delay matching frames WITHOUT dropping them — the reorder /
/// latency-spike fault a loss knob cannot express (NS-6: a late reply to an already-timed-out
/// request arrives mid-way through the next exchange and shifts every arrival-order-paired
/// stream by one).
///
/// Deterministic by construction: the rule counts *matching* frames crossing the face in
/// arrival order, skips the first [`skip`](Self::skip), and holds the next
/// [`count`](Self::count) by [`delay`](Self::delay) on top of the link's normal latency. Held
/// frames are **exempt from the loss roll** (delayed, never dropped — the contract), but a
/// downed link (partition) still discards everything.
///
/// On a datagram face (`reliable: false`, e.g. the default UDP link) a held frame is overtaken
/// by later traffic — a true reorder. On a reliable (TCP-like) face in-order delivery is
/// preserved, so the hold becomes a head-of-line stall instead; both are faithful.
///
/// **Note on `FaceProfile::udp()` (`lp_reliability: true`):** NDNLPv2 link-layer reliability
/// retransmits an unacknowledged Interest after ~200 ms as a second matching wire frame
/// (frame #1). Holding only `count = 1` via [`HoldRule::nth`] stalls the initial attempt while
/// the LP retry passes through cleanly; use [`HoldRule::all`] when you want to stall *every*
/// matching frame (including LP retransmissions) until the hold is cleared.
#[derive(Debug, Clone)]
pub struct HoldRule {
    /// Which frames arm the rule.
    pub matcher: FrameMatcher,
    /// Skip this many matching frames before holding starts.
    pub skip: u64,
    /// Hold this many matching frames, then let the rest flow normally.
    pub count: u64,
    /// Extra delay applied to each held frame (on top of the link's configured latency).
    pub delay: Duration,
}

impl HoldRule {
    /// Hold the `n`-th (0-based) matching frame, once.
    ///
    /// On `FaceProfile::udp()` links with `lp_reliability: true`, NDNLPv2 retransmissions count
    /// as subsequent matching frames and will bypass `count = 1`. Use [`Self::all`] to stall all
    /// matching frames (including retries) until cleared.
    pub fn nth(matcher: FrameMatcher, n: u64, delay: Duration) -> Self {
        Self {
            matcher,
            skip: n,
            count: 1,
            delay,
        }
    }

    /// Hold *every* matching frame (including NDNLPv2 retransmissions) by `delay` until cleared.
    pub fn all(matcher: FrameMatcher, delay: Duration) -> Self {
        Self {
            matcher,
            skip: 0,
            count: u64::MAX,
            delay,
        }
    }
}

/// Live hold bookkeeping: the rule plus how many matching frames have been seen / held.
#[derive(Debug)]
struct HoldActive {
    rule: HoldRule,
    matched: u64,
    held: u64,
}

/// Live, mutable per-face fault knobs — shared (via `Arc`) with the fabric so a runtime
/// [`Fault`](crate::Fault) can cut a link (partition), or inject loss / extra delay (degrade),
/// *without* rebuilding the link. A face at rest ([`reset`](LinkState::reset)) behaves exactly as
/// its [`FaceProfile`] dictates.
#[derive(Debug)]
pub struct LinkState {
    /// When set, the face silently drops every frame — a down link / partition edge.
    down: AtomicBool,
    /// Loss-rate override, as the bits of an `f64`; a NaN sentinel means "use the profile's rate".
    loss_override_bits: AtomicU64,
    /// Extra delay (ns) added to every frame — congestion / degradation.
    extra_delay_ns: AtomicU64,
    /// Targeted delay-without-drop rule ([`HoldRule`]) — the reorder fault.
    hold: Mutex<Option<HoldActive>>,
    /// A standing [`Faults`](crate::Faults) profile on this direction and its draws.
    faults: Mutex<Option<FaultStream>>,
    /// Cumulative frames dropped because the bounded TX queue was full.
    tail_drops: AtomicU64,
    /// Cumulative frames stamped with an NDNLPv2 `CongestionMark`.
    ecn_marks: AtomicU64,
}

impl LinkState {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            down: AtomicBool::new(false),
            loss_override_bits: AtomicU64::new(f64::NAN.to_bits()),
            extra_delay_ns: AtomicU64::new(0),
            hold: Mutex::new(None),
            faults: Mutex::new(None),
            tail_drops: AtomicU64::new(0),
            ecn_marks: AtomicU64::new(0),
        })
    }

    /// Number of frames tail-dropped because the bounded TX queue filled.
    pub fn tail_drops(&self) -> u64 {
        self.tail_drops.load(Ordering::Relaxed)
    }

    /// Number of frames stamped with NDNLPv2 `CongestionMark` by the TX queue.
    pub fn ecn_marks(&self) -> u64 {
        self.ecn_marks.load(Ordering::Relaxed)
    }

    pub(crate) fn record_tail_drop(&self) {
        self.tail_drops.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_ecn_mark(&self) {
        self.ecn_marks.fetch_add(1, Ordering::Relaxed);
    }
    /// Cut / restore the link (drop everything when `true`).
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Relaxed);
    }
    /// Override the loss rate (`None` restores the profile's).
    pub fn set_loss(&self, rate: Option<f64>) {
        self.loss_override_bits
            .store(rate.unwrap_or(f64::NAN).to_bits(), Ordering::Relaxed);
    }
    /// Add extra per-frame delay (congestion).
    pub fn set_extra_delay(&self, extra: Duration) {
        self.extra_delay_ns
            .store(extra.as_nanos() as u64, Ordering::Relaxed);
    }
    /// Install (or clear) a targeted [`HoldRule`] — delay matching frames without dropping
    /// them. Replaces any prior rule; the match counter restarts.
    pub fn set_hold(&self, rule: Option<HoldRule>) {
        *self.hold.lock() = rule.map(|rule| HoldActive {
            rule,
            matched: 0,
            held: 0,
        });
    }
    /// Install (or clear) a standing fault profile on this direction, drawing from `stream`
    /// ([`Faults::stream`](crate::Faults::stream)). It applies to every frame after the link's
    /// own impairments, and [`reset`](Self::reset) leaves it in place: it is the network a run is
    /// made on, not a runtime fault.
    pub fn set_faults(&self, stream: Option<FaultStream>) {
        *self.faults.lock() = stream;
    }
    /// What the standing fault profile does to `pkt`: without one, it is delivered once, as is.
    fn fault_fate(&self, pkt: Bytes) -> Fate {
        match self.faults.lock().as_mut() {
            Some(stream) => stream.fate(pkt),
            None => Fate {
                copies: 1,
                delay: Duration::ZERO,
                frame: pkt,
            },
        }
    }
    /// Restore the link to its profile defaults (up, no override, no extra delay, no hold); a
    /// standing fault profile stays.
    pub fn reset(&self) {
        self.set_down(false);
        self.set_loss(None);
        self.set_extra_delay(Duration::ZERO);
        self.set_hold(None);
    }
    fn is_down(&self) -> bool {
        self.down.load(Ordering::Relaxed)
    }
    fn loss_override(&self) -> Option<f64> {
        let b = f64::from_bits(self.loss_override_bits.load(Ordering::Relaxed));
        if b.is_nan() { None } else { Some(b) }
    }
    fn extra_delay(&self) -> Duration {
        Duration::from_nanos(self.extra_delay_ns.load(Ordering::Relaxed))
    }
    /// Consult (and advance) the hold rule for one outgoing frame: `Some(delay)` if this frame
    /// is held. Counting is per *matching* frame, in send order — deterministic under the
    /// single-threaded virtual/DES kernels.
    fn hold_delay(&self, pkt: &[u8]) -> Option<Duration> {
        let mut guard = self.hold.lock();
        let active = guard.as_mut()?;
        if !active.rule.matcher.matches(pkt) {
            return None;
        }
        let idx = active.matched;
        active.matched += 1;
        if idx < active.rule.skip || active.held >= active.rule.count {
            return None;
        }
        active.held += 1;
        Some(active.rule.delay)
    }
}

/// SplitMix64 finalizer — spreads adjacent face ids into well-separated RNG seeds so two
/// faces' loss/jitter streams are independent.
fn mix_seed(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Where a face's frames go once they have crossed the link.
#[derive(Clone)]
pub(crate) enum Outbound {
    /// Straight into the far face's receive queue: a point-to-point [`SimLink`](crate::SimLink).
    Pipe(mpsc::Sender<Bytes>),
    /// A UDP datagram, handed to the destination host's socket demux on arrival (see
    /// [`crate::sim_udp`]).
    Udp(crate::sim_udp::UdpPath),
}

impl Outbound {
    async fn deliver(&self, pkt: Bytes) -> Result<(), FaceError> {
        match self {
            Self::Pipe(tx) => tx.send(pkt).await.map_err(|_| FaceError::Closed),
            // A UDP sender never learns whether any socket took the datagram.
            Self::Udp(path) => {
                path.deliver(pkt).await;
                Ok(())
            }
        }
    }
}

/// A simulated face. Created in pairs by [`SimLink`](crate::SimLink), or as a UDP endpoint of a
/// config-booted node; link emulation on send, typed by a [`FaceProfile`].
pub struct SimFace {
    id: FaceId,
    out: Outbound,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    config: LinkConfig,
    /// Face-type behavior (what the engine sees + delivery semantics).
    kind: FaceKind,
    link_type: LinkType,
    send_mtu: Option<usize>,
    /// Reliable streams (TCP/QUIC/WS/SHM): no loss, in-order delivery.
    reliable: bool,
    /// IP path MTU for an IP-carried (UDP) face; `None` = not IP-carried. See [`on_wire`](Self::on_wire).
    ip_mtu: Option<usize>,
    /// The contended medium this face transmits on, if any (else a dedicated link).
    channel: Option<Arc<SharedChannel>>,
    /// Frame size `loss_rate` is quoted for; `None` = size-blind. See
    /// [`FaceProfile::loss_frame_bytes`](crate::FaceProfile::loss_frame_bytes).
    loss_frame_bytes: Option<usize>,
    /// Bandwidth shaping cursor: earliest time the next byte can transmit.
    next_tx_ready: Mutex<Instant>,
    /// Monotonic delivery cursor for reliable faces — guarantees in-order arrival despite
    /// per-packet scheduling.
    last_delivery: Mutex<Instant>,
    /// The clock + executor seam: delivery delay + task spawn ride this, so the face runs on any
    /// kernel — wall-clock, virtual, or the discrete-event executor (never `tokio::time` directly).
    runtime: Arc<dyn Runtime>,
    /// **Seeded** PRNG for loss/jitter rolls — reproducible (never thread-local RNG).
    rng: Mutex<fastrand::Rng>,
    /// Live fault knobs (down / loss-override / extra-delay), shared with the fabric.
    state: Arc<LinkState>,
    /// Optional name-aware per-prefix accounting: when set, this face classifies
    /// each frame and counts it into the shared table (see [`crate::netstat`]).
    prefix_tap: Option<crate::netstat::PrefixTap>,
    /// Optional unified trace log attachment.
    trace: Option<FaceTrace>,
    /// Bounded TX queue capacity (frames).
    queue_cap: usize,
    /// Semaphore with `queue_cap` permits capping frames in flight inside the TX worker.
    tx_permits: Arc<Semaphore>,
    /// Monotonic tie-breaker for datagram TX scheduling.
    tx_seq: AtomicU64,
    /// Lazily spawned single per-face TX worker (dropped when `SimFace` drops).
    tx_queue: Mutex<Option<mpsc::UnboundedSender<ScheduledFrame>>>,
}

impl SimFace {
    pub(crate) fn new(
        id: FaceId,
        out: Outbound,
        rx: mpsc::Receiver<Bytes>,
        profile: &FaceProfile,
        runtime: Arc<dyn Runtime>,
        world_seed: u64,
    ) -> Self {
        let now = runtime.now();
        // The loss/jitter stream is seeded from BOTH the face id (so two faces are independent) and
        // a per-run `world_seed` (so a seed sweep draws a *different* realization each run). A
        // `world_seed` of 0 reproduces the id-only seeding exactly (`id ^ 0 == id`).
        let face_seed = mix_seed(id.0 ^ world_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let queue_cap = if profile.link.queue_capacity == 0 {
            DEFAULT_TX_QUEUE_CAPACITY
        } else {
            profile.link.queue_capacity
        };
        Self {
            id,
            out,
            rx: tokio::sync::Mutex::new(rx),
            config: profile.link.clone(),
            kind: profile.kind,
            link_type: profile.link_type,
            send_mtu: profile.send_mtu,
            reliable: profile.reliable,
            ip_mtu: profile.ip_mtu,
            channel: profile.channel.clone(),
            loss_frame_bytes: profile.loss_frame_bytes,
            next_tx_ready: Mutex::new(now),
            last_delivery: Mutex::new(now),
            runtime,
            rng: Mutex::new(fastrand::Rng::with_seed(face_seed)),
            state: LinkState::new(),
            prefix_tap: None,
            trace: None,
            queue_cap,
            tx_permits: Arc::new(Semaphore::new(queue_cap)),
            tx_seq: AtomicU64::new(0),
            tx_queue: Mutex::new(None),
        }
    }

    fn queued_len(&self) -> usize {
        self.queue_cap
            .saturating_sub(self.tx_permits.available_permits())
    }

    /// Attach the unified fabric [`TraceLog`] to record packet TX/RX/drop events on this face.
    pub fn with_trace(mut self, log: Arc<TraceLog>, node: NodeId, link_id: Option<usize>) -> Self {
        self.trace = Some(FaceTrace { log, node, link_id });
        self
    }

    /// The live fault knobs for this face — the fabric holds a clone so a runtime `Fault` can cut
    /// or degrade the link.
    pub fn link_state(&self) -> Arc<LinkState> {
        Arc::clone(&self.state)
    }

    /// Share `state` as this face's fault knobs: every UDP face a node has toward one peer (its
    /// configured face and any on-demand face) sends in the same direction of the same link.
    pub(crate) fn with_link_state(mut self, state: Arc<LinkState>) -> Self {
        self.state = state;
        self
    }

    /// Install a name-aware per-prefix tap on this face (the fabric does this at link-build time
    /// when prefix accounting is enabled). Consumes + returns the face so it can be set before the
    /// face moves into an engine.
    pub(crate) fn with_prefix_tap(mut self, tap: crate::netstat::PrefixTap) -> Self {
        self.prefix_tap = Some(tap);
        self
    }

    /// What one datagram of `len` bytes costs on the wire: `(frames, bytes)`. A dedicated
    /// non-IP face sends it as-is. An IP-carried face above the path MTU makes IPv4 fragment it:
    /// every fragment carries its own IP header and at most `mtu - 20` bytes of IP payload
    /// (a multiple of 8), the UDP header riding once in the first.
    fn on_wire(&self, len: usize) -> (usize, usize) {
        let Some(mtu) = self.ip_mtu else {
            return (1, len);
        };
        let per_fragment = (mtu.saturating_sub(IPV4_HEADER) & !7).max(8);
        let ip_payload = len + UDP_HEADER;
        let frames = ip_payload.div_ceil(per_fragment).max(1);
        (frames, ip_payload + frames * IPV4_HEADER)
    }

    /// On-air bytes of each frame [`on_wire`](Self::on_wire) counts for a `len`-byte datagram:
    /// full IP fragments first, the remainder last (the datagram itself on a non-IP face).
    fn frame_bytes(&self, len: usize) -> impl Iterator<Item = usize> {
        let (frames, _) = self.on_wire(len);
        let (payload, per_frame, header) = match self.ip_mtu {
            Some(mtu) => (
                len + UDP_HEADER,
                (mtu.saturating_sub(IPV4_HEADER) & !7).max(8),
                IPV4_HEADER,
            ),
            None => (len, len, 0),
        };
        (0..frames).map(move |i| (payload - i * per_frame).min(per_frame) + header)
    }
}

impl Transport for SimFace {
    fn id(&self) -> FaceId {
        self.id
    }

    fn kind(&self) -> FaceKind {
        self.kind
    }

    /// A simulated face is trusted as the bearer it simulates is: an in-process
    /// or shared-memory link ([`FaceProfile::internal`](crate::FaceProfile::internal),
    /// [`shm`](crate::FaceProfile::shm)) is a program face; a UDP, TCP, QUIC,
    /// radio or other network link is validated.
    fn trust(&self) -> FaceTrust {
        match self.kind.scope_policy() {
            ScopePolicy::AlwaysLocal => FaceTrust::Program,
            ScopePolicy::AlwaysNonLocal | ScopePolicy::ByRemoteAddress => FaceTrust::Validated,
        }
    }
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn send_mtu(&self) -> Option<usize> {
        self.send_mtu
    }

    /// A UDP endpoint names its peer the way `UdpFace` does (`udp4://10.42.0.12:6363`), so
    /// everything that reads the face table — `faces/list`, scope, the strategy's same-node
    /// check — sees what it sees on the fleet.
    fn remote_uri(&self) -> Option<String> {
        match &self.out {
            Outbound::Udp(path) => Some(ndn_transport::ip_face_uri("udp", path.dst)),
            Outbound::Pipe(_) => Some(format!("sim-{}://face#{}", self.kind, self.id.0)),
        }
    }

    fn local_uri(&self) -> Option<String> {
        match &self.out {
            Outbound::Udp(path) => Some(ndn_transport::ip_face_uri("udp", path.src)),
            Outbound::Pipe(_) => None,
        }
    }

    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        let pkt = self.rx.lock().await.recv().await.ok_or(FaceError::Closed)?;
        // Per-prefix accounting: count the DELIVERY (post-impairment — what actually arrived).
        if let Some(tap) = &self.prefix_tap {
            tap.observe(&pkt, false);
        }
        if let Some(tr) = &self.trace {
            let (packet, name) = classify_wire(&pkt);
            tr.log.record(
                self.runtime.unix_nanos(),
                tr.node,
                TraceKind::PacketRx {
                    link_id: tr.link_id,
                    face: self.id.0,
                    packet,
                    name,
                    bytes: pkt.len(),
                },
            );
        }
        Ok(pkt)
    }

    async fn send_bytes(&self, pkt: Bytes) -> Result<(), FaceError> {
        match self.plan(pkt, false) {
            Some(sent) => self.deliver(sent).await,
            None => Ok(()),
        }
    }

    /// A side frame crosses the link as a packet does, but as its class says: a datagram meets
    /// the link's loss, jitter and the standing fault profile; a stream frame is reliable and
    /// in order, and the fault profile (a datagram network's draws) does not touch it.
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.side_checked(&frame, class)?;
        let Some(sent) = self.plan(frame, class == SideClass::Stream) else {
            return Ok(());
        };
        if sent.wait.is_zero() && self.queued_len() == 0 {
            self.record_tx(&sent.pkt, sent.congestion_marked);
            for _ in 1..sent.copies {
                self.out.deliver(sent.pkt.clone()).await?;
            }
            return self.out.deliver(sent.pkt).await.map_err(Into::into);
        }
        self.enqueue_bounded_async(sent).await
    }

    /// The same without waiting: a frame that crosses at once goes into the far face's queue
    /// (`Full` when it has no room); one that waits for its delay is delivered by a task on the
    /// runtime seam.
    fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.side_checked(&frame, class)?;
        let Some(sent) = self.plan(frame, class == SideClass::Stream) else {
            return Ok(());
        };
        if let (Outbound::Pipe(tx), true) =
            (&self.out, sent.wait.is_zero() && self.queued_len() == 0)
        {
            for _ in 0..sent.copies {
                tx.try_send(sent.pkt.clone()).map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => SideRefused::Full,
                    mpsc::error::TrySendError::Closed(_) => SideRefused::Closed,
                })?;
            }
            self.record_tx(&sent.pkt, sent.congestion_marked);
            return Ok(());
        }
        self.enqueue_bounded(sent, true)
    }

    /// Whether the link's bounded TX queue and the far face's receive queue both have room.
    fn side_room(&self, _class: SideClass) -> bool {
        if self.tx_permits.available_permits() == 0 {
            return false;
        }
        match &self.out {
            Outbound::Pipe(tx) => tx.capacity() > 0,
            Outbound::Udp(_) => true,
        }
    }

    fn side_frame_max(&self) -> usize {
        SIDE_FRAME_MAX
    }
}

impl SimFace {
    /// A uniform jitter in `[0, config.jitter]`, drawn from the seeded PRNG (reproducible).
    fn jitter(&self) -> Duration {
        let max = self.config.jitter;
        if max.is_zero() {
            return Duration::ZERO;
        }
        let nanos = self.rng.lock().u64(0..=max.as_nanos() as u64);
        Duration::from_nanos(nanos)
    }

    /// What crossing the link does to `pkt` sent now: `None` when the link loses it, else how
    /// many copies arrive, after how long, and as which bytes. A `stream` frame is reliable
    /// whatever the face's profile says: no loss, no jitter, in order, and the standing fault
    /// profile does not draw for it.
    fn plan(&self, pkt: Bytes, stream: bool) -> Option<Sent> {
        let reliable = self.reliable || stream;
        // Per-prefix accounting: count the EMISSION (before the loss roll — the node emitted it, so
        // a lossy link shows out > in for the prefix, which is the informative truth).
        if let Some(tap) = &self.prefix_tap {
            tap.observe(&pkt, true);
        }
        // A partitioned / downed link drops everything (a runtime Fault::Partition or a down link).
        if self.state.is_down() {
            trace!(face = %self.id, "SimFace: packet dropped (link down)");
            self.record_drop(&pkt, DropCause::LinkDown);
            return None;
        }
        // Targeted hold (delay WITHOUT drop): a held frame is exempt from the loss roll —
        // "delayed, never dropped" is the rule's contract.
        let hold = self.state.hold_delay(&pkt);
        if hold.is_some() {
            trace!(face = %self.id, "SimFace: frame held (delayed, not dropped)");
        }

        let now = self.runtime.now();
        let (frames, wire_bytes) = self.on_wire(pkt.len());

        // A shared medium is claimed BEFORE the loss roll: a frame lost in the air still held the
        // air for its whole duration, and every sibling link waited behind it.
        let channel_done = match &self.channel {
            Some(channel) => match channel.transmit(now, frames, wire_bytes) {
                Some(done) => Some(done),
                None => {
                    trace!(face = %self.id, channel = channel.name(), "SimFace: tail-dropped (medium backlog full)");
                    self.state.record_tail_drop();
                    self.record_drop(&pkt, DropCause::TailDrop);
                    return None;
                }
            },
            None => None,
        };

        // Datagram loss (reliable streams never drop) — a runtime Fault::DegradeLink can override the
        // profile's rate. An IP-fragmented datagram survives only if EVERY fragment does: no layer
        // below NDN retransmits a lost IP fragment, so per-frame loss p becomes 1-(1-p)^n per
        // datagram. That is the fleet's video collapse: ~8 KB Data handed to IP whole measured 76%
        // IP-reassembly failure on Wi-Fi while single-datagram telemetry was unaffected. With
        // `loss_frame_bytes`, each frame's loss follows its own size (independent bit errors).
        let loss_rate = self.state.loss_override().unwrap_or(self.config.loss_rate);
        if hold.is_none() && !reliable && loss_rate > 0.0 {
            let survive = (1.0 - loss_rate).max(0.0);
            let mut rng = self.rng.lock();
            let lost = match self.loss_frame_bytes {
                None => (0..frames).any(|_| rng.f64() < loss_rate),
                Some(n) => self
                    .frame_bytes(pkt.len())
                    .any(|bytes| rng.f64() < 1.0 - survive.powf(bytes as f64 / n as f64)),
            };
            drop(rng);
            if lost {
                trace!(face = %self.id, frames, "SimFace: packet dropped (loss)");
                self.record_drop(&pkt, DropCause::Loss);
                return None;
            }
        }

        // The standing fault profile, after the link's own impairments: ndf's per-arrival layer
        // (dropped, duplicated, forged, held). Its hold rides on top of everything below, the
        // reliable cursor included, so a faulty stream reorders as ndf's faulty connection does.
        // A stream frame is the network's too, but never lost, copied or altered by it: it meets
        // the profile's delay as a retransmission would make it wait, and stays in order behind
        // the frames before it.
        let fate = if stream {
            Fate {
                copies: 1,
                delay: self.state.fault_fate(pkt.clone()).delay,
                frame: pkt,
            }
        } else {
            self.state.fault_fate(pkt)
        };
        if fate.copies == 0 {
            trace!(face = %self.id, "SimFace: packet dropped (fault profile)");
            self.record_drop(&fate.frame, DropCause::FaultProfile);
            return None;
        }
        let Fate {
            copies,
            delay: mut fault_delay,
            frame: pkt,
        } = fate;

        // Transmit timing: the shared channel already serialised this frame (it is on the far end
        // once its airtime ends); otherwise a dedicated link serialises its own transmit starts
        // through a cursor (bandwidth 0 = no shaping).
        #[allow(clippy::manual_checked_ops)]
        let tx_start = match channel_done {
            Some(done) => done,
            None if self.config.bandwidth_bps > 0 => {
                let bits = (wire_bytes as u64) * 8;
                let tx_duration =
                    Duration::from_nanos(bits * 1_000_000_000 / self.config.bandwidth_bps);
                let mut next = self.next_tx_ready.lock();
                if *next < now {
                    *next = now;
                }
                let start = *next;
                *next = start + tx_duration;
                start
            }
            None => now,
        };

        // Reliable streams add no reordering jitter; datagrams may reorder.
        let jitter = if reliable {
            Duration::ZERO
        } else {
            self.jitter()
        };
        let mut deliver_at = tx_start
            + self.config.delay
            + jitter
            + self.state.extra_delay()
            + hold.unwrap_or_default();

        // A stream frame waits out the profile's delay before the in-order cursor, so a held
        // frame holds back those after it.
        if stream {
            deliver_at += std::mem::take(&mut fault_delay);
        }
        // Reliable: never deliver before the previous packet (in-order, HOL-style).
        if reliable {
            let mut last = self.last_delivery.lock();
            if deliver_at <= *last {
                deliver_at = *last + Duration::from_nanos(1);
            }
            *last = deliver_at;
        }

        let final_deliver_at = deliver_at + fault_delay;
        let wait = final_deliver_at.saturating_duration_since(now);
        // Optional ECN LP CongestionMark when queue depth meets the configured threshold.
        let (pkt, congestion_marked) = if let Some(thresh) = self.config.ecn_mark_threshold
            && !stream
            && pkt.first() != Some(&SIDE_MARKER)
            && self.queued_len() >= thresh
        {
            self.state.record_ecn_mark();
            (stamp_congestion_mark(&pkt), true)
        } else {
            (pkt, false)
        };
        Some(Sent {
            copies,
            wait,
            deliver_at: final_deliver_at,
            pkt,
            congestion_marked,
        })
    }

    /// Hand a planned frame to the far end: fast zero-delay direct delivery when the TX queue
    /// is empty, otherwise through the bounded per-face TX worker.
    async fn deliver(&self, sent: Sent) -> Result<(), FaceError> {
        if sent.wait.is_zero() && self.queued_len() == 0 {
            self.record_tx(&sent.pkt, sent.congestion_marked);
            for _ in 1..sent.copies {
                self.out.deliver(sent.pkt.clone()).await?;
            }
            self.out.deliver(sent.pkt).await
        } else {
            // Tail-drop when the bounded TX queue is full (mirrors real NIC TX ring drop).
            let _ = self.enqueue_bounded(sent, false);
            Ok(())
        }
    }

    /// Non-blocking enqueue into the single lazily-spawned bounded TX worker task.
    fn enqueue_bounded(&self, sent: Sent, backpressure: bool) -> Result<(), SideRefused> {
        let Ok(permit) = self.tx_permits.clone().try_acquire_owned() else {
            self.state.record_tail_drop();
            self.record_drop(&sent.pkt, DropCause::TailDrop);
            trace!(face = %self.id, cap = self.queue_cap, "SimFace: tail-dropped (TX queue full)");
            return if backpressure {
                Err(SideRefused::Full)
            } else {
                Ok(())
            };
        };

        let tx = self.ensure_worker();
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let item = ScheduledFrame {
            deliver_at: sent.deliver_at,
            seq,
            copies: sent.copies,
            pkt: sent.pkt.clone(),
            _permit: permit,
        };
        if tx.send(item).is_err() {
            self.record_drop(&sent.pkt, DropCause::PeerClosed);
            return if backpressure {
                Err(SideRefused::Closed)
            } else {
                Ok(())
            };
        }
        self.record_tx(&sent.pkt, sent.congestion_marked);
        Ok(())
    }

    /// Async enqueue for `send_side`: awaits a TX queue slot instead of failing spuriously when
    /// a burst fills the queue, matching `Transport::send_side` / `StreamFace::send_side`.
    async fn enqueue_bounded_async(&self, sent: Sent) -> Result<(), SideRefused> {
        let permit = self
            .tx_permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| SideRefused::Closed)?;
        let tx = self.ensure_worker();
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        let item = ScheduledFrame {
            deliver_at: sent.deliver_at,
            seq,
            copies: sent.copies,
            pkt: sent.pkt.clone(),
            _permit: permit,
        };
        if tx.send(item).is_err() {
            self.record_drop(&sent.pkt, DropCause::PeerClosed);
            return Err(SideRefused::Closed);
        }
        self.record_tx(&sent.pkt, sent.congestion_marked);
        Ok(())
    }

    fn ensure_worker(&self) -> mpsc::UnboundedSender<ScheduledFrame> {
        let mut guard = self.tx_queue.lock();
        if let Some(tx) = guard.as_ref() {
            return tx.clone();
        }
        let (tx, rx) = mpsc::unbounded_channel::<ScheduledFrame>();
        let out = self.out.clone();
        let rt = Arc::clone(&self.runtime);
        let face_id = self.id;
        self.runtime.spawn(Box::pin(async move {
            run_tx_worker(rx, out, rt, face_id).await;
        }));
        *guard = Some(tx.clone());
        tx
    }

    fn record_tx(&self, pkt: &[u8], congestion_marked: bool) {
        if let Some(tr) = &self.trace {
            let (packet, name) = classify_wire(pkt);
            tr.log.record(
                self.runtime.unix_nanos(),
                tr.node,
                TraceKind::PacketTx {
                    link_id: tr.link_id,
                    face: self.id.0,
                    packet,
                    name,
                    bytes: pkt.len(),
                    congestion_marked,
                },
            );
        }
    }

    fn record_drop(&self, pkt: &[u8], reason: DropCause) {
        if let Some(tr) = &self.trace {
            let (packet, name) = classify_wire(pkt);
            tr.log.record(
                self.runtime.unix_nanos(),
                tr.node,
                TraceKind::PacketDrop {
                    link_id: tr.link_id,
                    face: self.id.0,
                    packet,
                    name,
                    reason,
                },
            );
        }
    }

    /// A side frame this face may carry: a marked frame, a datagram within the face's MTU and a
    /// stream frame within [`SIDE_FRAME_MAX`].
    fn side_checked(&self, frame: &[u8], class: SideClass) -> Result<(), SideRefused> {
        if frame.first() != Some(&SIDE_MARKER) {
            return Err(SideRefused::Malformed);
        }
        let max = match (class, self.send_mtu) {
            (SideClass::Datagram, Some(mtu)) => mtu,
            _ => SIDE_FRAME_MAX,
        };
        if frame.len() > max {
            return Err(SideRefused::TooLarge {
                size: frame.len(),
                max,
            });
        }
        Ok(())
    }
}

/// Single per-face TX worker task: min-heap delivery ordering by `(deliver_at, seq)`.
/// Reliable streams already stamp strictly monotonic `deliver_at` in `plan()`, so the heap
/// naturally delivers them FIFO while still allowing fault-injected delays to overtake when a
/// `FaultStream` is active.
async fn run_tx_worker(
    mut rx: mpsc::UnboundedReceiver<ScheduledFrame>,
    out: Outbound,
    rt: Arc<dyn Runtime>,
    face_id: FaceId,
) {
    let mut heap: BinaryHeap<Reverse<ScheduledFrame>> = BinaryHeap::new();
    let mut rx_closed = false;
    let mut clock = rt.now();
    loop {
        // Drain any already-buffered frames before sleeping so earlier deliveries overtake.
        while let Ok(frame) = rx.try_recv() {
            heap.push(Reverse(frame));
        }
        if heap.is_empty() {
            if rx_closed {
                return;
            }
            match rx.recv().await {
                Some(frame) => heap.push(Reverse(frame)),
                None => return,
            }
            continue;
        }
        let next_at = heap.peek().unwrap().0.deliver_at;
        let now = rt.now().max(clock);
        if now >= next_at {
            let Reverse(frame) = heap.pop().unwrap();
            for _ in 0..frame.copies {
                if out.deliver(frame.pkt.clone()).await.is_err() {
                    trace!(face = %face_id, "SimFace: remote end closed during TX worker delivery");
                    return;
                }
            }
            // `_permit` drops here, releasing the TX slot after delivery completes.
            continue;
        }
        let wait = next_at.saturating_duration_since(now);
        if rx_closed {
            rt.sleep(wait).await;
            clock = clock.max(next_at);
        } else {
            tokio::select! {
                biased;
                msg = rx.recv() => {
                    match msg {
                        Some(frame) => heap.push(Reverse(frame)),
                        None => rx_closed = true,
                    }
                }
                () = rt.sleep(wait) => {
                    clock = clock.max(next_at);
                }
            }
        }
    }
}

/// Stamp an NDNLPv2 `CongestionMark` onto an outgoing packet (preserving existing LP headers).
fn stamp_congestion_mark(pkt: &Bytes) -> Bytes {
    if is_lp_packet(pkt) {
        if let Ok(lp) = LpPacket::decode(pkt.clone())
            && let Some(frag) = lp.fragment
        {
            let headers = LpHeaders {
                pit_token: lp.pit_token,
                incoming_face_id: lp.incoming_face_id,
                next_hop_face_id: lp.next_hop_face_id,
                cache_policy: lp.cache_policy,
                congestion_mark: Some(lp.congestion_mark.unwrap_or(0).saturating_add(1)),
                side_route: lp.side_route,
                private_answer: lp.private_answer,
                prefix_announcement: lp.prefix_announcement,
            };
            return encode_lp_with_headers(&frag, &headers);
        }
        return pkt.clone();
    }
    let headers = LpHeaders {
        congestion_mark: Some(1),
        ..Default::default()
    };
    encode_lp_with_headers(pkt, &headers)
}
