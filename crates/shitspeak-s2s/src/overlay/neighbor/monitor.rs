//! Direct-neighbor table.
//!
//! Tracks every peer with a live L1 stream — these are the *direct
//! neighbors* whose edges feed into our locally-emitted LSA. State per
//! neighbor:
//!   * `boot_epoch` — last observed via Hello/HelloAck.
//!   * `link` — the per-peer `LinkClock` (mode, protocol, proof-of-life times).
//!     The link is declared down once no proof (Hello-class, or passive
//!     overlay traffic for V2 peers) is younger than `dead_after(mode)`.
//!   * `is_up` — whether we currently include this neighbor in our LSA.
//!
//! The monitor exposes a `snapshot()` that returns one
//! `NeighborSnapshot` per `is_up` neighbor with its current cost
//! readings (RTT / jitter / throughput / transports). This snapshot is
//! what `lsdb::advert::build_local_lsa` reads to construct each LSA.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::sync::{Notify, broadcast};
use tracing::debug;

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{
    ConnectionManager, DatagramPathHealthSnapshot, DatagramPathHealthState, DeliveryPath,
    TransportKind,
};

use super::super::config::OverlayConfig;
use super::super::config::kind_to_idx;
use super::super::duplicate::DuplicateDetector;
use super::super::link_metrics::{
    ExchangeResult, ExchangeRole, LinkDirection, LinkMode, PeerProto, record_detect,
    record_exchange, record_passive_save, record_suppressed, record_transition, remove_link,
    set_link_interval_ms, set_link_mode, set_peer_proto,
};
use super::super::lsdb::LinkLoad;
use super::super::membership::{MemberIncarnation, MembershipEvent};
use super::super::proto::transports_to_mask;
use super::super::routing::dijkstra::MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
use super::liveness::{CAP_V2, Due, LinkClock, LinkProfile, LinkTiming};

const CLOCK_OFFSET_SAMPLE_CAPACITY: usize = 16;
pub(crate) const CLOCK_OFFSET_MAX_AGE: Duration = Duration::from_secs(10);
/// Responder-side Acks kept while waiting for their Confirm.
const PENDING_ACK_CAP: usize = 8;

/// What a Hello sent to one peer carries on the wire (v2 fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloWireMeta {
    caps: u32,
    next_hello_hint_ms: u32,
    sender_has_fresh_peer_clock_offset: bool,
}

impl HelloWireMeta {
    pub fn caps(self) -> u32 {
        self.caps
    }

    pub fn next_hello_hint_ms(self) -> u32 {
        self.next_hello_hint_ms
    }

    pub fn sender_has_fresh_peer_clock_offset(self) -> bool {
        self.sender_has_fresh_peer_clock_offset
    }
}

/// Snapshot suitable for embedding as a `LinkAdvert` in an outbound LSA.
#[derive(Clone, Debug)]
pub struct NeighborSnapshot {
    pub node_id: NodeIdentifier,
    pub rtt_us: u64,
    pub jitter_us: u64,
    pub throughput_bps: u64,
    pub observed_recv_bps: u64,
    pub observed_sent_bps: u64,
    pub throughput_confidence_ppm: u32,
    pub transports_mask: u32,
    pub loss_ppm: u32,
    pub probe_loss_ppm: u32,
    pub native_loss_ppm: u32,
    pub data_health_ppm: u32,
    pub loss_sample_count: u64,
    /// Effective loss on the active best-effort datagram lane — the lane voice
    /// actually rides (UdpDatagram when usable, else QuicDatagram). Zero with
    /// `datagram_loss_sample_count == 0` means no datagram lane has been
    /// observed yet; consumers fall back to the UDP transport metric.
    pub datagram_loss_ppm: u32,
    pub datagram_loss_sample_count: u64,
    /// Smoothed RTT of the transport carrying the active best-effort datagram
    /// lane (UdpDatagram -> Udp, QuicDatagram -> Quic). Zero means unknown.
    pub datagram_rtt_us: u64,
    /// Jitter of the transport carrying the active best-effort datagram lane.
    /// Zero means unknown.
    pub datagram_jitter_us: u64,
    /// Origin-latched route exclusion bitmask (see `LinkAdvertised::excluded_levels`).
    /// The monitor leaves it 0; the LSA emitter fills it from its quarantine table.
    pub excluded_levels: u32,
    /// Congestion/capacity evidence (see `LinkAdvertised::load`). The monitor
    /// fills delivery rate / utilization; the LSA emitter fills the queue
    /// delays and the congestion latch. All zero until then.
    pub load: LinkLoad,
    pub transport_metrics: Vec<NeighborTransportMetric>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborTransportMetric {
    transport: TransportKind,
    rtt_us: u64,
    jitter_us: u64,
    loss_ppm: u32,
    loss_sample_count: u64,
}

impl NeighborTransportMetric {
    pub fn new(
        transport: TransportKind,
        rtt_us: u64,
        jitter_us: u64,
        loss_ppm: u32,
        loss_sample_count: u64,
    ) -> Self {
        Self {
            transport,
            rtt_us,
            jitter_us,
            loss_ppm,
            loss_sample_count,
        }
    }

    pub fn transport(self) -> TransportKind {
        self.transport
    }

    pub fn rtt_us(self) -> u64 {
        self.rtt_us
    }

    pub fn jitter_us(self) -> u64 {
        self.jitter_us
    }

    pub fn loss_ppm(self) -> u32 {
        self.loss_ppm
    }

    pub fn loss_sample_count(self) -> u64 {
        self.loss_sample_count
    }
}

#[derive(Debug)]
struct NeighborState {
    boot_epoch: u64,
    /// Hello v2 link clock: mode, protocol and proof-of-life times.
    link: LinkClock,
    /// Responder side: Acks sent, `(nonce, sent at, t3 unix us)`, awaiting a Confirm.
    pending_acks: VecDeque<(u64, Instant, u64)>,
    is_up: bool,
    transports_mask: u32,
    loss_samples: VecDeque<(Instant, bool)>,
    /// Pending pings by nonce -> when sent (for RTT calculation on ack).
    pending: HashMap<u64, Instant>,
    /// Bounded NTP-style direct-peer clock observations. The best fresh
    /// (lowest RTT) observation is used for deadline clock translation.
    clock_offset_samples: VecDeque<ClockOffsetSample>,
    /// Most recently advertised direct-peer clock readiness from this peer.
    /// It is valid only while the direct link remains up.
    remote_clock_ready: bool,
    /// A passive-save episode is open: the Hello-class proof is past dead_after
    /// while overlay traffic still keeps the link alive. Counted once per episode.
    passive_save_open: bool,
}

#[derive(Clone, Copy, Debug)]
struct ClockOffsetSample {
    peer_ahead_us: i64,
    rtt: Duration,
    sampled_at: Instant,
}

/// Fresh direct-peer offset information suitable for translating a deadline
/// stamped in the peer's wall clock into the local wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerClockOffset {
    peer_ahead_us: i64,
    uncertainty: Duration,
    age: Duration,
}

impl PeerClockOffset {
    pub fn peer_ahead_us(self) -> i64 {
        self.peer_ahead_us
    }

    pub fn uncertainty(self) -> Duration {
        self.uncertainty
    }

    pub fn age(self) -> Duration {
        self.age
    }
}

impl NeighborState {
    /// Legacy-timed state (1 s / 4 s), used by tests. The monitor builds its
    /// states with [`NeighborState::with_timing`].
    #[cfg(test)]
    fn new() -> Self {
        Self::with_timing(LinkTiming::new(
            None,
            Duration::from_secs(1),
            Duration::from_secs(4),
            Duration::from_secs(7),
        ))
    }

    fn with_timing(timing: LinkTiming) -> Self {
        Self {
            boot_epoch: 0,
            link: LinkClock::new(timing),
            pending_acks: VecDeque::new(),
            is_up: false,
            transports_mask: 0,
            loss_samples: VecDeque::new(),
            pending: HashMap::new(),
            clock_offset_samples: VecDeque::new(),
            remote_clock_ready: false,
            passive_save_open: false,
        }
    }

    fn reset_quality_samples(&mut self) {
        // Probes sent before a link is usable should not seed its route cost.
        self.loss_samples.clear();
        self.pending.clear();
        self.pending_acks.clear();
        self.clock_offset_samples.clear();
        self.remote_clock_ready = false;
    }
}

fn ntp_clock_offset(
    t1_local_send_us: u64,
    t2_peer_receive_us: u64,
    t3_peer_send_us: u64,
    t4_local_receive_us: u64,
) -> Option<(i64, Duration)> {
    // Missing fields decode as zero on pre-v2 peers and must never become a
    // plausible clock sample.
    if t1_local_send_us == 0
        || t2_peer_receive_us == 0
        || t3_peer_send_us == 0
        || t4_local_receive_us == 0
    {
        return None;
    }
    let peer_processing_us = t3_peer_send_us.checked_sub(t2_peer_receive_us)?;
    let local_round_trip_us = t4_local_receive_us.checked_sub(t1_local_send_us)?;
    let network_round_trip_us = local_round_trip_us.checked_sub(peer_processing_us)?;
    let left = i128::from(t2_peer_receive_us) - i128::from(t1_local_send_us);
    let right = i128::from(t3_peer_send_us) - i128::from(t4_local_receive_us);
    let peer_ahead_us = i64::try_from((left + right) / 2).ok()?;
    Some((peer_ahead_us, Duration::from_micros(network_round_trip_us)))
}

fn fresh_best_clock_offset(
    samples: &VecDeque<ClockOffsetSample>,
    now: Instant,
) -> Option<PeerClockOffset> {
    samples
        .iter()
        .filter_map(|sample| {
            let age = now.checked_duration_since(sample.sampled_at)?;
            (age <= CLOCK_OFFSET_MAX_AGE).then_some((sample, age))
        })
        .min_by_key(|(sample, _)| sample.rtt)
        .map(|(sample, age)| PeerClockOffset {
            peer_ahead_us: sample.peer_ahead_us,
            // NTP's lowest-RTT estimate bounds asymmetric path error by half
            // of the observed network round trip.
            uncertainty: sample.rtt / 2,
            age,
        })
}

fn has_mutual_fresh_clock_offset(state: &NeighborState, now: Instant) -> bool {
    state.is_up
        && state.remote_clock_ready
        && fresh_best_clock_offset(&state.clock_offset_samples, now).is_some()
}

fn record_loss_sample(st: &mut NeighborState, now: Instant, window: Duration, lost: bool) {
    prune_loss_samples(st, now, window);
    st.loss_samples.push_back((now, lost));
}

fn prune_loss_samples(st: &mut NeighborState, now: Instant, window: Duration) {
    let cutoff = now.checked_sub(window).unwrap_or(now);
    while st
        .loss_samples
        .front()
        .is_some_and(|(sample_at, _)| *sample_at < cutoff)
    {
        st.loss_samples.pop_front();
    }
}

fn expire_pending(st: &mut NeighborState, now: Instant, window: Duration) -> usize {
    let cutoff = now.checked_sub(window).unwrap_or(now);
    let mut expired = 0;
    st.pending.retain(|_, sent| {
        let keep = *sent > cutoff;
        if !keep {
            expired += 1;
        }
        keep
    });
    expired
}

/// Metric role of an exchange with this peer: legacy peers get their own label.
fn exchange_role(link: &LinkClock) -> ExchangeRole {
    if link.proto() == PeerProto::Legacy {
        ExchangeRole::Legacy
    } else {
        ExchangeRole::Initiator
    }
}

fn record_timeouts(role: ExchangeRole, expired: usize) {
    for _ in 0..expired {
        record_exchange(role, ExchangeResult::Timeout);
    }
}

/// Passive-save episode: the Hello-class proof is past dead_after while overlay
/// traffic still keeps the link alive. Counted once per episode; the episode
/// closes when a Hello-class proof arrives again.
fn note_passive_save(st: &mut NeighborState, now: Instant) {
    if !st.is_up {
        return;
    }
    let dead = st.link.dead_after();
    let hello_silent = st
        .link
        .last_hello_proof()
        .is_none_or(|t| now.saturating_duration_since(t) >= dead);
    if !hello_silent {
        st.passive_save_open = false;
        return;
    }
    let passive_alive = st.link.proof_age(now).is_some_and(|age| age < dead);
    if passive_alive && !st.passive_save_open {
        st.passive_save_open = true;
        record_passive_save();
    }
}

/// Drop responder Acks older than `window` (no Confirm arrived). Each one is a
/// lost sample when the link is up.
fn expire_pending_acks(
    st: &mut NeighborState,
    now: Instant,
    window: Duration,
    loss_window: Duration,
) -> usize {
    let mut expired = 0;
    while st
        .pending_acks
        .front()
        .is_some_and(|(_, sent, _)| now.saturating_duration_since(*sent) >= window)
    {
        st.pending_acks.pop_front();
        expired += 1;
    }
    if st.is_up {
        for _ in 0..expired {
            record_loss_sample(st, now, loss_window, true);
        }
    }
    expired
}

fn record_expired_pending(st: &mut NeighborState, now: Instant, window: Duration) -> usize {
    let expired = expire_pending(st, now, window);
    if st.is_up {
        for _ in 0..expired {
            record_loss_sample(st, now, window, true);
        }
        expired
    } else {
        0
    }
}

fn missed_hello_window_threshold(cfg: &OverlayConfig) -> u32 {
    let interval = cfg.hello_interval().as_nanos().max(1);
    let dead = cfg.hello_dead_interval().as_nanos();
    let threshold = dead.saturating_add(interval - 1) / interval;
    threshold.clamp(1, u32::MAX as u128) as u32
}

fn packet_loss_snapshot(st: &mut NeighborState, now: Instant, window: Duration) -> (u32, u64, u64) {
    prune_loss_samples(st, now, window);
    let total = st.loss_samples.len();
    if total == 0 {
        return (0, 0, 0);
    }
    let lost = st
        .loss_samples
        .iter()
        .filter(|(_, sample_lost)| *sample_lost)
        .count();
    let ppm = ((lost as f64 / total as f64) * 1_000_000.0)
        .round()
        .clamp(0.0, 1_000_000.0) as u32;
    (ppm, total as u64, lost as u64)
}

/// Best passive delivery-rate estimate over a peer's stream transports and the
/// link utilization it implies, as `(rate_bytes_per_sec, utilization_ppm)`.
///
/// Each candidate is `(delivery_rate_bps, wire_sent_bps)` of one transport. The
/// candidate with the largest non-zero estimate wins, and utilization is that
/// same transport's wire-level sent rate over its estimate, clamped to 100%
/// (payload `observed_sent_bps` is deliberately not used: the estimate counts
/// transport bytes). A ratio clearly above 1 (over
/// [`UTILIZATION_IMPLAUSIBLE_RATIO`]) shows the estimate is too low, not that
/// the link is saturated: such a neighbor advertises utilization 0. No
/// estimate gives `(0, 0)`, which receivers treat as "no capacity
/// information".
fn best_delivery_rate(candidates: impl Iterator<Item = (u64, f64)>) -> (u64, u32) {
    let mut best: Option<(u64, f64)> = None;
    for (rate, wire_sent_bps) in candidates {
        if rate == 0 {
            continue;
        }
        if best.is_none_or(|(best_rate, _)| rate > best_rate) {
            best = Some((rate, wire_sent_bps));
        }
    }
    let Some((rate, wire_sent_bps)) = best else {
        return (0, 0);
    };
    let ratio = wire_sent_bps / rate as f64;
    let ppm = if ratio.is_nan() || ratio > UTILIZATION_IMPLAUSIBLE_RATIO {
        0.0
    } else {
        (ratio * 1_000_000.0).clamp(0.0, 1_000_000.0)
    };
    (rate, ppm as u32)
}

/// Wire-sent / estimate ratio above which the estimate is considered too low
/// to judge utilization by: the link demonstrably carries more than it was
/// measured to deliver. Ratios between 1 and this value clamp to 100%.
const UTILIZATION_IMPLAUSIBLE_RATIO: f64 = 1.25;

/// Delivery rate and utilization of one neighbor from its transports, as
/// `(rate_bytes_per_sec, utilization_ppm)`.
///
/// Each item is `(transport, delivery_rate_bps, wire_sent_bps, observed_sent_bps)`.
/// Only stream transports can carry an estimate; the numerator of the
/// utilization is the wire-level sent rate, the payload `observed_sent_bps` is
/// deliberately ignored (see [`best_delivery_rate`]).
fn neighbor_delivery_load(
    transports: impl Iterator<Item = (TransportKind, u64, f64, f64)>,
) -> (u64, u32) {
    best_delivery_rate(
        transports
            .filter(|(kind, ..)| kind.is_stream())
            .map(|(_, rate_bps, wire_sent_bps, _observed_sent_bps)| (rate_bps, wire_sent_bps)),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EffectiveLossCandidate {
    transport: TransportKind,
    loss_ppm: u32,
    sample_count: u64,
}

fn consider_loss_candidate(
    best: &mut Option<EffectiveLossCandidate>,
    candidate: EffectiveLossCandidate,
) {
    if candidate.sample_count == 0 && candidate.loss_ppm == 0 {
        return;
    }
    let replace = best.is_none_or(|current| {
        let candidate_confident = candidate.sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let current_confident = current.sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        (candidate_confident && !current_confident)
            || (candidate_confident == current_confident
                && (candidate.loss_ppm < current.loss_ppm
                    || (candidate.loss_ppm == current.loss_ppm
                        && candidate.sample_count > current.sample_count)))
    });
    if replace {
        *best = Some(candidate);
    }
}

fn selected_edge_loss(
    hello_loss_ppm: u32,
    hello_loss_samples: u64,
    best_reliable: Option<EffectiveLossCandidate>,
    best_any: Option<EffectiveLossCandidate>,
) -> (u32, u64) {
    // Routing can choose among live transports for a next hop. A single bad
    // UDP/KCP/TCP/QUIC session should not rewrite the whole edge when another
    // usable transport to the same peer is healthier.
    best_reliable
        .or(best_any)
        .map(|candidate| (candidate.loss_ppm, candidate.sample_count))
        .unwrap_or((hello_loss_ppm, hello_loss_samples))
}

/// Direct-neighbor table.
pub struct NeighborMonitor {
    self_id: NodeIdentifier,
    transport: ConnectionManager,
    duplicate_detector: Arc<DuplicateDetector>,
    cfg: OverlayConfig,
    state: Mutex<HashMap<NodeIdentifier, NeighborState>>,
    /// Notified whenever a neighbor goes up/down or boot_epoch changes.
    /// Wakes the LSA emitter and the LSDB sync trigger.
    on_change: Arc<Notify>,
    /// Notified when only volatile quality metrics changed.
    on_metric_change: Arc<Notify>,
    /// Notified for matched steady-state HelloAck metric samples. The runtime
    /// debounces these separately from urgent loss and eligibility changes.
    on_hello_ack_metric_change: Arc<Notify>,
    /// To emit `Restarted` events directly on Hello-driven boot_epoch
    /// increase (faster than waiting for the LSA).
    membership_events: broadcast::Sender<MembershipEvent>,
    /// Emits the peer id after a "link up" so the runtime can schedule a
    /// targeted `LsdbSync` pull/push repair for that peer.
    link_up_events: broadcast::Sender<NodeIdentifier>,
    /// Hello v2 timers for every peer's link clock. `profile` None = legacy.
    timing: LinkTiming,
    /// Origin of the passive-proof stamps.
    started: Instant,
    /// Per-peer passive-proof slots: nanoseconds since `started`, plus one
    /// (0 = never). Created when a peer first comes up, removed when purged.
    passive: RwLock<HashMap<NodeIdentifier, Arc<AtomicU64>>>,
}

impl NeighborMonitor {
    pub fn new(
        self_id: NodeIdentifier,
        transport: ConnectionManager,
        duplicate_detector: Arc<DuplicateDetector>,
        cfg: OverlayConfig,
        membership_events: broadcast::Sender<MembershipEvent>,
    ) -> Self {
        let hello_interval = cfg.hello_interval();
        let hello_dead = cfg.hello_dead_interval();
        let legacy_dead = hello_dead + hello_interval * (missed_hello_window_threshold(&cfg) - 1);
        let timing = LinkTiming::new(
            LinkProfile::for_config(&cfg),
            hello_interval,
            hello_dead,
            legacy_dead,
        );
        Self {
            self_id,
            transport,
            duplicate_detector,
            cfg,
            state: Mutex::new(HashMap::new()),
            on_change: Arc::new(Notify::new()),
            on_metric_change: Arc::new(Notify::new()),
            on_hello_ack_metric_change: Arc::new(Notify::new()),
            membership_events,
            link_up_events: broadcast::channel(256).0,
            timing,
            started: Instant::now(),
            passive: RwLock::new(HashMap::new()),
        }
    }

    pub fn on_change(&self) -> Arc<Notify> {
        self.on_change.clone()
    }

    pub fn on_metric_change(&self) -> Arc<Notify> {
        self.on_metric_change.clone()
    }

    pub fn on_hello_ack_metric_change(&self) -> Arc<Notify> {
        self.on_hello_ack_metric_change.clone()
    }

    pub fn subscribe_link_up(&self) -> broadcast::Receiver<NodeIdentifier> {
        self.link_up_events.subscribe()
    }

    /// Resolve the effective loss of the *active* best-effort datagram lane for
    /// `peer` from the per-path datagram health snapshots.
    ///
    /// Voice rides the best-effort datagram lane, so this is the signal the
    /// E-model route cost must see — the legacy per-transport loss is a minimum
    /// over transports and can hide datagram loss behind reliable streams. The
    /// active lane follows the transport's own preference: UDP datagram when it
    /// is usable, else QUIC datagram. Blocked lanes are excluded so a failed
    /// lane cannot mask the loss the fallback lane actually carries.
    ///
    /// Returns `(0, 0)` when no datagram lane has been observed; the consumer
    /// falls back to the UDP transport metric in that case.
    fn datagram_lane_loss(
        health: &[DatagramPathHealthSnapshot],
        peer: NodeIdentifier,
    ) -> (u32, u64) {
        let mut udp = None;
        let mut quic = None;
        for snapshot in health {
            if snapshot.peer() != peer || snapshot.state() == DatagramPathHealthState::Blocked {
                continue;
            }
            match snapshot.path() {
                DeliveryPath::UdpDatagram => udp = Some(snapshot),
                DeliveryPath::QuicDatagram => quic = Some(snapshot),
                _ => {}
            }
        }
        let Some(active) = udp.or(quic) else {
            return (0, 0);
        };
        (
            active.effective_loss_ppm().unwrap_or(0),
            active.loss_samples(),
        )
    }

    /// Transport that carries the active best-effort datagram lane for `peer`.
    /// Selection mirrors `datagram_lane_loss`: UDP datagram when usable, else
    /// QUIC datagram; blocked lanes are excluded.
    fn datagram_lane_transport(
        health: &[DatagramPathHealthSnapshot],
        peer: NodeIdentifier,
    ) -> Option<TransportKind> {
        let mut udp = false;
        let mut quic = false;
        for snapshot in health {
            if snapshot.peer() != peer || snapshot.state() == DatagramPathHealthState::Blocked {
                continue;
            }
            match snapshot.path() {
                DeliveryPath::UdpDatagram => udp = true,
                DeliveryPath::QuicDatagram => quic = true,
                _ => {}
            }
        }
        if udp {
            Some(TransportKind::Udp)
        } else if quic {
            Some(TransportKind::Quic)
        } else {
            None
        }
    }

    /// Build a snapshot of every currently-up neighbor with live cost
    /// metrics drawn from `metrics_snapshot()`.
    pub fn snapshot(&self) -> Vec<NeighborSnapshot> {
        let metrics = self.transport.metrics_snapshot();
        let now = Instant::now();
        let loss_window = self.cfg.hello_dead_interval();
        let mut g = self.state.lock();
        let mut out = Vec::with_capacity(g.len());
        for (nid, st) in g.iter_mut() {
            if !st.is_up {
                continue;
            }
            let (hello_loss_ppm, hello_loss_samples, _) =
                packet_loss_snapshot(st, now, loss_window);
            let (datagram_loss_ppm, datagram_loss_sample_count) =
                Self::datagram_lane_loss(metrics.datagram_path_health(), *nid);
            let mut probe_loss_ppm = hello_loss_ppm;
            let mut native_loss_ppm = 0;
            let mut data_health_ppm = 0;
            let mut loss_ppm = hello_loss_ppm;
            let mut loss_sample_count = hello_loss_samples;
            let mut best_reliable_loss = None;
            let mut best_any_loss = None;
            let mut transport_metrics = Vec::new();
            let mut delivery_candidates: Vec<(TransportKind, u64, f64, f64)> = Vec::new();
            // Passive delivery-rate estimates per stream transport (0 = none).
            let link_load = self.transport.link_load(*nid).unwrap_or_default();
            let kinds = self.transport.advertisable_transport_kinds(*nid);
            let (
                rtt_us,
                jitter_us,
                observed_recv_bps,
                observed_sent_bps,
                throughput_confidence_ppm,
            ) = match metrics.for_node(*nid) {
                Some(per_t) => {
                    let mut best_rtt: Option<f64> = None;
                    let mut best_jitter: Option<f64> = None;
                    let mut total_recv_bps: f64 = 0.0;
                    let mut total_sent_bps: f64 = 0.0;
                    let mut confidence_ppm: u32 = 0;
                    for (k, m) in per_t {
                        if !kinds.contains(k) {
                            continue;
                        }
                        transport_metrics.push(NeighborTransportMetric::new(
                            *k,
                            m.rtt_us().max(0.0) as u64,
                            m.jitter_us().max(0.0) as u64,
                            m.route_loss_ppm(),
                            m.route_loss_sample_count(),
                        ));
                        probe_loss_ppm = probe_loss_ppm.max(m.probe_loss_ppm());
                        native_loss_ppm = native_loss_ppm.max(m.native_loss_ppm());
                        data_health_ppm = data_health_ppm.max(m.data_health_ppm());
                        let candidate = EffectiveLossCandidate {
                            transport: *k,
                            loss_ppm: m.route_loss_ppm(),
                            sample_count: m.route_loss_sample_count(),
                        };
                        consider_loss_candidate(&mut best_any_loss, candidate);
                        if *k != TransportKind::Udp {
                            consider_loss_candidate(&mut best_reliable_loss, candidate);
                        }
                        if m.rtt_us() > 0.0 {
                            best_rtt = Some(match best_rtt {
                                Some(prev) => prev.min(m.rtt_us()),
                                None => m.rtt_us(),
                            });
                            best_jitter = Some(match best_jitter {
                                Some(prev) => prev.min(m.jitter_us()),
                                None => m.jitter_us(),
                            });
                        }
                        delivery_candidates.push((
                            *k,
                            link_load.delivery_rate_bps(*k),
                            m.wire_sent_bps(),
                            m.observed_sent_bps(),
                        ));
                        total_recv_bps += m.observed_recv_bps();
                        total_sent_bps += m.observed_sent_bps();
                        confidence_ppm = confidence_ppm.max(m.throughput_confidence_ppm());
                    }
                    (loss_ppm, loss_sample_count) = selected_edge_loss(
                        hello_loss_ppm,
                        hello_loss_samples,
                        best_reliable_loss,
                        best_any_loss,
                    );
                    (
                        best_rtt.unwrap_or(0.0) as u64,
                        best_jitter.unwrap_or(0.0) as u64,
                        total_recv_bps as u64,
                        total_sent_bps as u64,
                        confidence_ppm,
                    )
                }
                None => (0, 0, 0, 0, 0),
            };
            transport_metrics.sort_by_key(|metric| kind_to_idx(metric.transport()));
            let (datagram_rtt_us, datagram_jitter_us) =
                Self::datagram_lane_transport(metrics.datagram_path_health(), *nid)
                    .and_then(|transport| {
                        transport_metrics
                            .iter()
                            .find(|metric| metric.transport() == transport)
                    })
                    .filter(|metric| metric.rtt_us() > 0)
                    .map_or((0, 0), |metric| (metric.rtt_us(), metric.jitter_us()));
            let (delivery_rate_bps, utilization_ppm) =
                neighbor_delivery_load(delivery_candidates.into_iter());
            let throughput_bps = observed_recv_bps.max(observed_sent_bps);
            let transports_mask = transports_to_mask(&kinds);
            st.transports_mask = transports_mask;
            out.push(NeighborSnapshot {
                node_id: *nid,
                rtt_us,
                jitter_us,
                throughput_bps,
                observed_recv_bps,
                observed_sent_bps,
                throughput_confidence_ppm,
                transports_mask,
                loss_ppm,
                probe_loss_ppm,
                native_loss_ppm,
                data_health_ppm,
                loss_sample_count,
                datagram_loss_ppm,
                datagram_loss_sample_count,
                datagram_rtt_us,
                datagram_jitter_us,
                excluded_levels: 0,
                load: LinkLoad::default()
                    .with_delivery_rate_bps(delivery_rate_bps)
                    .with_utilization_ppm(utilization_ppm),
                transport_metrics,
            });
        }
        out.sort_by_key(|n| n.node_id);
        out
    }

    /// True if `node` is currently considered a direct neighbor.
    pub fn is_up(&self, node: NodeIdentifier) -> bool {
        self.state
            .lock()
            .get(&node)
            .map(|s| s.is_up)
            .unwrap_or(false)
    }

    /// Overlay liveness of `node`: its boot epoch and how long ago we last
    /// heard a Hello or HelloAck from it, when the link is up.
    ///
    /// This is the transport's liveness oracle. A live link here means the
    /// node is participating on the overlay right now, which is a stronger
    /// statement than "a TLS session exists".
    pub fn hello_liveness(&self, node: NodeIdentifier) -> Option<(u64, Duration)> {
        let now = Instant::now();
        let mut state = self.state.lock();
        let s = state.get_mut(&node)?;
        if !s.is_up {
            return None;
        }
        self.sync_passive(node, s);
        let age = s.link.proof_age(now)?;
        Some((s.boot_epoch, age))
    }

    /// Passive proof of life: a decoded overlay frame from `from` arrived.
    /// Lock-free on the hot path (read lock + one relaxed store). A no-op for a
    /// peer with no slot, so it can never bring a down link up. Only Hello-class
    /// messages bring a link up or carry the boot epoch.
    pub fn note_overlay_frame(&self, from: NodeIdentifier) {
        let stamp = self.stamp_now();
        if let Some(slot) = self.passive.read().get(&from) {
            slot.store(stamp, Ordering::Relaxed);
        }
    }

    /// Peer's negotiated protocol from a Hello or HelloAck `caps`. Call after
    /// `record_hello` / `record_hello_ack` for the same frame (they reset it on
    /// link up).
    pub fn note_peer_caps(&self, from: NodeIdentifier, caps: u32) {
        let proto = if caps & CAP_V2 != 0 {
            PeerProto::V2
        } else {
            PeerProto::Legacy
        };
        let mut g = self.state.lock();
        g.entry(from)
            .or_insert_with(|| NeighborState::with_timing(self.timing))
            .link
            .set_proto(proto);
    }

    /// Hello-only metadata: caps plus the sender's clock readiness toward us.
    /// Call after `record_hello`.
    ///
    /// The readiness field is applied only when both ends run Hello v2 (the
    /// Hello's caps carry the v2 bit and v2 is active here). A legacy Hello has
    /// no such field (it decodes as false), and with v2 off readiness comes from
    /// HelloAcks only, exactly as before Hello v2.
    pub fn note_hello_meta(
        &self,
        from: NodeIdentifier,
        caps: u32,
        sender_has_fresh_peer_clock_offset: bool,
    ) {
        self.note_peer_caps(from, caps);
        let now = Instant::now();
        let mut g = self.state.lock();
        let st = g
            .entry(from)
            .or_insert_with(|| NeighborState::with_timing(self.timing));
        if self.v2_active() && caps & CAP_V2 != 0 {
            st.remote_clock_ready = sender_has_fresh_peer_clock_offset;
        }
        let ready = has_mutual_fresh_clock_offset(st, now);
        st.link.set_mutual_ready(ready);
    }

    /// The `next_hello_hint_ms` of a Hello from `from` (0 = absent). The passive
    /// side of a V2 link uses it to widen its suspect window. Call after
    /// `record_hello`.
    pub fn note_peer_hint(&self, from: NodeIdentifier, next_hello_hint_ms: u32) {
        if let Some(st) = self.state.lock().get_mut(&from) {
            st.link.set_peer_hint(next_hello_hint_ms);
        }
    }

    /// Wire fields for an outbound Hello to `to`.
    pub fn hello_wire_meta(&self, to: NodeIdentifier) -> HelloWireMeta {
        let hint_ms = {
            let g = self.state.lock();
            g.get(&to).map_or_else(
                || LinkClock::new(self.timing).hint_ms(),
                |st| st.link.hint_ms(),
            )
        };
        HelloWireMeta {
            caps: if self.v2_active() { CAP_V2 } else { 0 },
            next_hello_hint_ms: hint_ms,
            sender_has_fresh_peer_clock_offset: self.has_fresh_peer_clock_offset(to),
        }
    }

    /// Hello v2 timers for this node, or `None` when v2 is off or invalid.
    pub(crate) fn profile(&self) -> Option<LinkProfile> {
        self.timing.profile()
    }

    /// Whether this node runs Hello v2 (advertises caps bit0, sends confirms).
    pub(crate) fn v2_active(&self) -> bool {
        self.timing.profile().is_some()
    }

    /// Send expiry for an outbound Hello to `to`: the exchange timeout in v2
    /// mode, so a stuck Hello is dropped and counts as a lost sample. `None` in
    /// legacy mode.
    pub(crate) fn hello_expiry(&self, to: NodeIdentifier) -> Option<Duration> {
        if !self.v2_active() {
            return None;
        }
        let g = self.state.lock();
        Some(g.get(&to).map_or_else(
            || LinkClock::new(self.timing).exchange_timeout(),
            |st| st.link.exchange_timeout(),
        ))
    }

    /// Current Hello mode of `node`'s link clock, if we track the peer.
    #[allow(dead_code)]
    pub(crate) fn link_mode(&self, node: NodeIdentifier) -> Option<LinkMode> {
        self.state.lock().get(&node).map(|st| st.link.mode())
    }

    /// Responder side of an exchange: remember an Ack we sent so a later
    /// Confirm can be matched. Unmatched or expired entries count as loss samples.
    pub fn record_ack_sent(
        &self,
        to: NodeIdentifier,
        nonce: u64,
        sent_at: Instant,
        t3_unix_us: u64,
    ) {
        let now = Instant::now();
        let window = self.cfg.hello_dead_interval();
        let mut g = self.state.lock();
        let st = g
            .entry(to)
            .or_insert_with(|| NeighborState::with_timing(self.timing));
        while st.pending_acks.len() >= PENDING_ACK_CAP
            || st
                .pending_acks
                .front()
                .is_some_and(|(_, sent, _)| now.saturating_duration_since(*sent) >= window)
        {
            st.pending_acks.pop_front();
            if st.is_up {
                record_loss_sample(st, now, window, true);
            }
        }
        st.pending_acks.push_back((nonce, sent_at, t3_unix_us));
    }

    /// Initiator's Confirm arrived at the responder. Matches `(nonce, t3)`,
    /// records the responder-side clock sample (`ntp_clock_offset` over
    /// t3, t4, t5, local receive) and the initiator's readiness. Returns whether
    /// the Confirm matched a pending Ack.
    pub fn record_hello_confirm(
        &self,
        from: NodeIdentifier,
        nonce: u64,
        ack_send_ts_unix_us: u64,
        ack_receive_ts_unix_us: u64,
        send_ts_unix_us: u64,
        local_receive_ts_unix_us: u64,
        initiator_has_fresh_peer_clock_offset: bool,
    ) -> bool {
        let now = Instant::now();
        let window = self.cfg.hello_dead_interval();
        let mut g = self.state.lock();
        let Some(st) = g.get_mut(&from) else {
            return false;
        };
        let Some(pos) = st
            .pending_acks
            .iter()
            .position(|(n, _, t3)| *n == nonce && *t3 == ack_send_ts_unix_us)
        else {
            return false;
        };
        let Some((_, ack_sent_at, _)) = st.pending_acks.remove(pos) else {
            return false;
        };
        record_exchange(ExchangeRole::Responder, ExchangeResult::Completed);
        st.remote_clock_ready = initiator_has_fresh_peer_clock_offset;
        if let Some((peer_ahead_us, network_rtt)) = ntp_clock_offset(
            ack_send_ts_unix_us,
            ack_receive_ts_unix_us,
            send_ts_unix_us,
            local_receive_ts_unix_us,
        ) {
            st.clock_offset_samples.push_back(ClockOffsetSample {
                peer_ahead_us,
                rtt: network_rtt,
                sampled_at: now,
            });
            while st.clock_offset_samples.len() > CLOCK_OFFSET_SAMPLE_CAPACITY {
                st.clock_offset_samples.pop_front();
            }
        }
        if st.is_up {
            record_loss_sample(st, now, window, false);
        }
        let ready = has_mutual_fresh_clock_offset(st, now);
        st.link.set_mutual_ready(ready);
        // The Confirm completes the responder's side of the exchange (Ack sent
        // -> Confirm received), so it counts toward New -> Stable and the
        // Degraded -> Stable clean streak like an initiator's matched Ack.
        st.link
            .on_exchange_completed(now, now.saturating_duration_since(ack_sent_at));
        true
    }

    /// Due Hello decisions for the live peers at `now`. Returns one entry per
    /// peer whose decision is not `Due::Wait`: `Periodic` or `Probe` to send,
    /// or `Suppressed(reason)`. Advances the peer's last-initiated time for
    /// `Periodic` and `Probe`, so the caller must send them.
    pub(crate) fn collect_due_hellos_at(&self, now: Instant) -> Vec<(NodeIdentifier, Due)> {
        let peers: Vec<NodeIdentifier> = self.live_peers().into_iter().map(|(n, _)| n).collect();
        let mut out = Vec::new();
        let mut g = self.state.lock();
        for nid in peers {
            let st = g
                .entry(nid)
                .or_insert_with(|| NeighborState::with_timing(self.timing));
            if st.is_up {
                self.sync_passive(nid, st);
            }
            let in_flight = !st.pending.is_empty();
            let initiates = st.link.initiates(self.self_id, nid);
            let due = st.link.due(now, initiates, in_flight);
            if let Due::Suppressed(reason) = due {
                record_suppressed(reason);
            }
            if due != Due::Wait {
                out.push((nid, due));
            }
        }
        out
    }

    fn stamp_now(&self) -> u64 {
        let nanos = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX - 1);
        nanos.min(u64::MAX - 1) + 1
    }

    fn passive_instant(&self, node: NodeIdentifier) -> Option<Instant> {
        let stamp = self.passive.read().get(&node)?.load(Ordering::Relaxed);
        (stamp != 0).then(|| self.started + Duration::from_nanos(stamp - 1))
    }

    /// Fold the peer's passive-proof slot into its link clock.
    fn sync_passive(&self, node: NodeIdentifier, st: &mut NeighborState) {
        if let Some(at) = self.passive_instant(node) {
            st.link.on_passive_proof(at);
        }
    }

    fn ensure_passive_slot(&self, node: NodeIdentifier) {
        if self.passive.read().contains_key(&node) {
            return;
        }
        self.passive
            .write()
            .entry(node)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)));
    }

    /// Return the best fresh direct-peer wall-clock estimate. The result is
    /// deliberately local-only: LSAs never advertise clock offsets.
    pub fn peer_clock_offset(&self, node: NodeIdentifier) -> Option<PeerClockOffset> {
        let now = Instant::now();
        self.state
            .lock()
            .get(&node)
            .filter(|state| state.is_up)
            .and_then(|state| fresh_best_clock_offset(&state.clock_offset_samples, now))
    }

    /// Return every current direct-peer clock estimate in a stable order for
    /// local observability. Clock state remains local and is never advertised.
    pub fn peer_clock_offsets(&self) -> Vec<(NodeIdentifier, PeerClockOffset)> {
        let now = Instant::now();
        let mut offsets = self
            .state
            .lock()
            .iter()
            .filter_map(|(&node, state)| {
                state
                    .is_up
                    .then(|| fresh_best_clock_offset(&state.clock_offset_samples, now))
                    .flatten()
                    .map(|offset| (node, offset))
            })
            .collect::<Vec<_>>();
        offsets.sort_by_key(|(node, _)| *node);
        offsets
    }

    pub fn has_fresh_peer_clock_offset(&self, node: NodeIdentifier) -> bool {
        self.peer_clock_offset(node).is_some()
    }

    /// Both endpoints have independently confirmed a fresh direct-link clock
    /// estimate. This prevents a newly upgraded source from sending v2 tree
    /// frames before the receiver can translate their deadline.
    pub fn has_mutual_fresh_peer_clock_offset(&self, node: NodeIdentifier) -> bool {
        let now = Instant::now();
        self.state
            .lock()
            .get(&node)
            .is_some_and(|state| has_mutual_fresh_clock_offset(state, now))
    }

    /// Record an outbound Hello so we can match its ack later.
    pub fn record_outbound_ping(&self, dst: NodeIdentifier, nonce: u64) {
        let now = Instant::now();
        let mut g = self.state.lock();
        let st = g
            .entry(dst)
            .or_insert_with(|| NeighborState::with_timing(self.timing));
        let expired = record_expired_pending(st, now, self.cfg.hello_dead_interval());
        record_timeouts(exchange_role(&st.link), expired);
        if expired > 0 {
            self.on_metric_change.notify_one();
        }
        st.pending.insert(nonce, now);
    }

    /// Remove a Hello that could not be handed to the transport. This avoids
    /// treating a local send failure as an unacknowledged network probe.
    pub fn cancel_outbound_ping(&self, dst: NodeIdentifier, nonce: u64) {
        if let Some(state) = self.state.lock().get_mut(&dst) {
            state.pending.remove(&nonce);
        }
    }

    /// Caller: inbound dispatcher when a `Hello` arrives. Updates
    /// boot_epoch tracking and returns `Restarted` if this is a higher
    /// boot_epoch than we'd seen for `from`.
    pub fn record_hello(&self, from: NodeIdentifier, boot_epoch: u64) {
        let now = Instant::now();
        self.ensure_passive_slot(from);
        let (became_up, restarted) = {
            let mut g = self.state.lock();
            let st = g
                .entry(from)
                .or_insert_with(|| NeighborState::with_timing(self.timing));
            let was_up = st.is_up;
            let prev_be = st.boot_epoch;
            let mut restarted = false;
            if boot_epoch > prev_be {
                st.boot_epoch = boot_epoch;
                // Only emit Restarted if we'd seen a *previous* epoch (>0).
                // First-ever boot_epoch is just initial state.
                if prev_be > 0 {
                    restarted = true;
                    let _ = self.membership_events.send(MembershipEvent::Restarted(
                        MemberIncarnation::new(from, boot_epoch),
                    ));
                    debug!(peer=%from, new_epoch=boot_epoch, "neighbor restart detected via hello");
                }
            }
            if !was_up || restarted {
                st.link.start(now);
            } else {
                st.link.on_hello_class_proof(now);
            }
            st.is_up = true;
            if !was_up || restarted {
                st.reset_quality_samples();
            }
            (!was_up, restarted)
        };
        if became_up || restarted {
            self.transport.forget_address_failures(from);
        }
        if became_up {
            debug!(peer=%from, "direct link up");
            record_transition(from, LinkDirection::Up);
            self.on_change.notify_one();
            let _ = self.link_up_events.send(from);
        } else if restarted {
            self.on_change.notify_one();
        }
    }

    /// Caller: inbound dispatcher when a `HelloAck` arrives. Records RTT
    /// (against the matched nonce), updates miss_count, and tracks
    /// boot_epoch.
    pub fn record_hello_ack(
        &self,
        from: NodeIdentifier,
        boot_epoch: u64,
        nonce: u64,
        hello_send_ts_unix_us: u64,
        peer_receive_ts_unix_us: u64,
        peer_send_ts_unix_us: u64,
        local_receive_ts_unix_us: u64,
        peer_has_fresh_clock_offset: bool,
        peer_metrics_target: Option<TransportKind>,
    ) -> bool {
        let now = Instant::now();
        self.ensure_passive_slot(from);
        let (was_up, sent_at_instant, restarted) = {
            let mut g = self.state.lock();
            let st = g
                .entry(from)
                .or_insert_with(|| NeighborState::with_timing(self.timing));
            let was_up = st.is_up;
            let prev_be = st.boot_epoch;
            let mut restarted = false;
            if boot_epoch > prev_be {
                st.boot_epoch = boot_epoch;
                if prev_be > 0 {
                    restarted = true;
                    let _ = self.membership_events.send(MembershipEvent::Restarted(
                        MemberIncarnation::new(from, boot_epoch),
                    ));
                }
            }
            // RTT calc — prefer the recorded ts_send (echoed) over our own
            // pending table since either is a valid round-trip measurement.
            let sent_at_instant: Option<Instant> = st.pending.remove(&nonce);
            if !was_up || restarted {
                st.link.start(now);
                st.reset_quality_samples();
            } else {
                st.link.on_hello_class_proof(now);
            }
            if sent_at_instant.is_some() {
                record_loss_sample(st, now, self.cfg.hello_dead_interval(), false);
            }
            st.is_up = true;
            st.remote_clock_ready = peer_has_fresh_clock_offset;
            // Cap pending table size — drop stale entries occasionally.
            if st.pending.len() > 32 {
                let cutoff = now - Duration::from_secs(60);
                st.pending.retain(|_, t| *t > cutoff);
            }
            if let Some((peer_ahead_us, rtt)) = ntp_clock_offset(
                hello_send_ts_unix_us,
                peer_receive_ts_unix_us,
                peer_send_ts_unix_us,
                local_receive_ts_unix_us,
            ) {
                st.clock_offset_samples.push_back(ClockOffsetSample {
                    peer_ahead_us,
                    rtt,
                    sampled_at: now,
                });
                while st.clock_offset_samples.len() > CLOCK_OFFSET_SAMPLE_CAPACITY {
                    st.clock_offset_samples.pop_front();
                }
            }
            if let Some(sent) = sent_at_instant {
                let ready = has_mutual_fresh_clock_offset(st, now);
                st.link.set_mutual_ready(ready);
                st.link
                    .on_exchange_completed(now, now.saturating_duration_since(sent));
                record_exchange(exchange_role(&st.link), ExchangeResult::Completed);
            }
            (was_up, sent_at_instant, restarted)
        };
        let matched_ack = sent_at_instant.is_some();
        let rtt = sent_at_instant.map(|t| now.saturating_duration_since(t));
        let kind = peer_metrics_target.unwrap_or(TransportKind::Tcp);
        if let Some(rtt) = rtt {
            self.transport.record_peer_rtt(from, kind, rtt);
        }
        let became_up = !was_up;
        if became_up || restarted {
            self.transport.forget_address_failures(from);
        }
        if became_up {
            debug!(peer=%from, ?rtt, "direct link up");
            record_transition(from, LinkDirection::Up);
            self.on_change.notify_one();
            let _ = self.link_up_events.send(from);
        } else if restarted {
            self.on_change.notify_one();
        } else if matched_ack {
            self.on_hello_ack_metric_change.notify_one();
        }
        matched_ack
    }

    /// Sweep neighbors on a tick. For each peer with a live L1 stream:
    ///   * fold passive overlay proof into its link clock;
    ///   * expire unmatched outbound Hellos (V2: against T_x; legacy: only once
    ///     the link is stale, as before);
    ///   * drop the link from the LSA once no proof is younger than
    ///     `dead_after(mode)`.
    /// For peers no longer in L1's live set, mark down.
    pub fn sweep_and_collect_targets(&self) -> Vec<(NodeIdentifier, Vec<TransportKind>)> {
        self.sweep_and_collect_targets_at(Instant::now())
    }

    /// [`sweep_and_collect_targets`](Self::sweep_and_collect_targets) with an
    /// explicit clock, so tests never sleep.
    pub fn sweep_and_collect_targets_at(
        &self,
        now: Instant,
    ) -> Vec<(NodeIdentifier, Vec<TransportKind>)> {
        let live_peers = self.live_peers();
        let live_ids: HashSet<NodeIdentifier> = live_peers.iter().map(|(n, _)| *n).collect();
        let live_masks: HashMap<NodeIdentifier, u32> = live_peers
            .iter()
            .map(|(n, kinds)| (*n, transports_to_mask(kinds)))
            .collect();
        let dead = self.cfg.hello_dead_interval();
        let (transitions, mask_changes) = {
            let mut g = self.state.lock();
            let mut transitions = Vec::new();
            let mut mask_changes = Vec::new();

            // Sweep existing entries.
            let mut to_remove: Vec<NodeIdentifier> = Vec::new();
            for (nid, st) in g.iter_mut() {
                if !live_ids.contains(nid) {
                    if st.is_up {
                        st.is_up = false;
                        st.transports_mask = 0;
                        st.reset_quality_samples();
                        st.link.reset();
                        // Per-peer link gauges describe an up link only.
                        remove_link(*nid);
                        transitions.push((*nid, false));
                    }
                    // L1 also dropped; eventually purge.
                    if st
                        .link
                        .last_hello_proof()
                        .is_none_or(|t| now.duration_since(t) > dead * 4)
                    {
                        to_remove.push(*nid);
                    }
                    continue;
                }
                let current_mask = live_masks.get(nid).copied().unwrap_or(0);
                if st.is_up && st.transports_mask != current_mask {
                    st.transports_mask = current_mask;
                    mask_changes.push((*nid, current_mask));
                } else if !st.is_up {
                    st.transports_mask = current_mask;
                }
                self.sync_passive(*nid, st);
                note_passive_save(st, now);
                // Unmatched outbound Hellos. V2 peers expire against T_x on
                // every sweep; legacy peers keep the old rule (only once the
                // link has gone stale).
                let v2 = st.link.is_v2();
                let stale = st.link.proof_age(now).is_some_and(|age| age >= dead);
                if v2 || stale {
                    let window = if v2 { st.link.exchange_timeout() } else { dead };
                    let expired = record_expired_pending(st, now, window);
                    record_timeouts(exchange_role(&st.link), expired);
                    if expired > 0 && st.is_up {
                        st.link.on_exchange_timeout(now);
                    }
                }
                // Responder side: an Ack whose Confirm never arrived is a lost exchange.
                let ack_window = st.link.exchange_timeout();
                let acks_expired = expire_pending_acks(st, now, ack_window, dead);
                record_timeouts(ExchangeRole::Responder, acks_expired);
                if st.is_up {
                    set_link_mode(*nid, st.link.mode());
                    set_link_interval_ms(*nid, st.link.cadence().as_millis() as u64);
                    set_peer_proto(*nid, st.link.proto());
                }
                if st.is_up && st.link.is_dead(now) {
                    record_detect(st.link.proof_age(now).unwrap_or_default());
                    st.is_up = false;
                    st.transports_mask = 0;
                    st.reset_quality_samples();
                    st.link.reset();
                    // Per-peer link gauges describe an up link only.
                    remove_link(*nid);
                    transitions.push((*nid, false));
                }
            }
            for n in to_remove {
                g.remove(&n);
                self.passive.write().remove(&n);
                remove_link(n);
            }
            (transitions, mask_changes)
        };

        for (n, _) in &transitions {
            debug!(peer=%n, "direct link down (hello dead-interval)");
            record_transition(*n, LinkDirection::Down);
        }
        for (n, mask) in &mask_changes {
            debug!(peer=%n, transports_mask=*mask, "direct link transport set changed");
        }
        if !transitions.is_empty() || !mask_changes.is_empty() {
            self.on_change.notify_one();
        }
        live_peers
    }

    /// Direct neighbor enumeration: every peer in the L1 manager with
    /// `has_any_live_stream`.
    fn live_peers(&self) -> Vec<(NodeIdentifier, Vec<TransportKind>)> {
        let mut out = Vec::new();
        for (nid, kinds) in self.transport.advertisable_peers() {
            if nid == self.self_id {
                continue;
            }
            if self.duplicate_detector.is_quarantined(nid) {
                continue;
            }
            out.push((nid, kinds));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(
        transport: TransportKind,
        loss_ppm: u32,
        sample_count: u64,
    ) -> EffectiveLossCandidate {
        EffectiveLossCandidate {
            transport,
            loss_ppm,
            sample_count,
        }
    }

    #[test]
    fn selected_edge_loss_prefers_best_reliable_transport_over_bad_udp() {
        let mut best_any = None;
        let mut best_reliable = None;
        for candidate in [
            candidate(TransportKind::Udp, 500_000, 128),
            candidate(TransportKind::Tcp, 50_000, 96),
            candidate(TransportKind::Quic, 200_000, 256),
        ] {
            consider_loss_candidate(&mut best_any, candidate);
            if candidate.transport != TransportKind::Udp {
                consider_loss_candidate(&mut best_reliable, candidate);
            }
        }

        assert_eq!(
            selected_edge_loss(0, 0, best_reliable, best_any),
            (50_000, 96)
        );
    }

    #[test]
    fn selected_edge_loss_ignores_unsampled_zero_candidate() {
        let mut best_any = None;
        let mut best_reliable = None;
        for candidate in [
            candidate(TransportKind::Tcp, 0, 0),
            candidate(TransportKind::Kcp, 200_000, 64),
        ] {
            consider_loss_candidate(&mut best_any, candidate);
            if candidate.transport != TransportKind::Udp {
                consider_loss_candidate(&mut best_reliable, candidate);
            }
        }

        assert_eq!(
            selected_edge_loss(0, 0, best_reliable, best_any),
            (200_000, 64)
        );
    }

    #[test]
    fn selected_edge_loss_prefers_confident_reliable_candidate() {
        let mut best_any = None;
        let mut best_reliable = None;
        for candidate in [
            candidate(TransportKind::Tcp, 50_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES),
            candidate(TransportKind::Quic, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES - 1),
        ] {
            consider_loss_candidate(&mut best_any, candidate);
            if candidate.transport != TransportKind::Udp {
                consider_loss_candidate(&mut best_reliable, candidate);
            }
        }

        assert_eq!(
            selected_edge_loss(0, 0, best_reliable, best_any),
            (50_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)
        );
    }

    #[test]
    fn selected_edge_loss_falls_back_to_udp_when_no_reliable_transport_is_sampled() {
        let mut best_any = None;
        let best_reliable = None;
        consider_loss_candidate(&mut best_any, candidate(TransportKind::Udp, 250_000, 40));

        assert_eq!(
            selected_edge_loss(0, 0, best_reliable, best_any),
            (250_000, 40)
        );
    }

    #[test]
    fn selected_edge_loss_falls_back_to_hello_when_no_transport_is_sampled() {
        assert_eq!(selected_edge_loss(333_333, 4, None, None), (333_333, 4));
    }

    #[test]
    fn missed_hello_window_threshold_ceilings_dead_over_interval() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_hello_interval(Duration::from_millis(250))
            .with_hello_dead_interval(Duration::from_secs(1));
        assert_eq!(missed_hello_window_threshold(&cfg), 4);

        let cfg = OverlayConfig::new(Vec::new())
            .with_hello_interval(Duration::from_millis(300))
            .with_hello_dead_interval(Duration::from_secs(1));
        assert_eq!(missed_hello_window_threshold(&cfg), 4);
    }

    #[test]
    fn legacy_link_goes_down_only_after_d_plus_k_minus_one_h() {
        // Hello v2 off: the legacy clock must keep the D+(k-1)H = 7 s bound.
        let cfg = OverlayConfig::new(Vec::new())
            .with_hello_interval(Duration::from_secs(1))
            .with_hello_dead_interval(Duration::from_secs(4))
            .with_hello_v2_enabled(false);
        let legacy = Duration::from_secs(4)
            + Duration::from_secs(1) * (missed_hello_window_threshold(&cfg) - 1);
        assert_eq!(legacy, Duration::from_secs(7));
        let timing = LinkTiming::new(
            LinkProfile::for_config(&cfg),
            Duration::from_secs(1),
            Duration::from_secs(4),
            legacy,
        );
        let t0 = Instant::now();
        let mut state = NeighborState::with_timing(timing);
        state.is_up = true;
        state.link.start(t0);

        assert!(!state.link.is_dead(t0 + Duration::from_millis(6_999)));
        assert!(state.link.is_dead(t0 + Duration::from_secs(7)));
    }

    #[test]
    fn ntp_clock_offset_calculates_peer_ahead_and_network_rtt() {
        // Peer is 5 ms ahead. Each network direction costs 10 ms and the
        // peer spends 2 ms handling the hello.
        let (offset, rtt) = ntp_clock_offset(1_000_000, 1_015_000, 1_017_000, 1_022_000)
            .expect("valid four-timestamp sample");
        assert_eq!(offset, 5_000);
        assert_eq!(rtt, Duration::from_millis(20));
    }

    #[test]
    fn ntp_clock_offset_rejects_missing_v1_ack_timestamps() {
        assert_eq!(ntp_clock_offset(1_000, 0, 0, 1_020), None);
    }

    #[test]
    fn ntp_clock_offset_handles_coarse_positive_and_negative_clock_steps() {
        let (peer_ahead, _) = ntp_clock_offset(1_000_000, 1_510_000, 1_510_000, 1_020_000)
            .expect("peer ahead sample");
        assert_eq!(peer_ahead, 500_000);

        let (peer_behind, _) =
            ntp_clock_offset(1_000_000, 510_000, 510_000, 1_020_000).expect("peer behind sample");
        assert_eq!(peer_behind, -500_000);
    }

    #[test]
    fn best_fresh_clock_offset_prefers_lowest_rtt_and_expires_after_ten_seconds() {
        let now = Instant::now();
        let samples = VecDeque::from([
            ClockOffsetSample {
                peer_ahead_us: 7_000,
                rtt: Duration::from_millis(30),
                sampled_at: now - Duration::from_secs(1),
            },
            ClockOffsetSample {
                peer_ahead_us: 5_000,
                rtt: Duration::from_millis(10),
                sampled_at: now - Duration::from_secs(2),
            },
        ]);
        let best = fresh_best_clock_offset(&samples, now).expect("fresh estimate");
        assert_eq!(best.peer_ahead_us(), 5_000);
        assert_eq!(best.uncertainty(), Duration::from_millis(5));
        assert!(fresh_best_clock_offset(&samples, now + Duration::from_secs(11)).is_none());
    }

    #[test]
    fn mutual_clock_readiness_requires_remote_ack_and_resets_with_link_state() {
        let now = Instant::now();
        let mut state = NeighborState::new();
        state.is_up = true;
        state.clock_offset_samples.push_back(ClockOffsetSample {
            peer_ahead_us: 2_000,
            rtt: Duration::from_millis(8),
            sampled_at: now,
        });

        assert!(!has_mutual_fresh_clock_offset(&state, now));
        state.remote_clock_ready = true;
        assert!(has_mutual_fresh_clock_offset(&state, now));

        state.reset_quality_samples();
        assert!(!has_mutual_fresh_clock_offset(&state, now));
        assert!(!state.remote_clock_ready);
    }

    fn unix_now_us() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0)
    }

    /// A monitor for `self_id` whose transport has one live TCP stream to
    /// `peer`. The second value keeps the stream receivers alive.
    fn test_monitor(
        self_id: NodeIdentifier,
        peer: NodeIdentifier,
        cfg: OverlayConfig,
    ) -> (NeighborMonitor, impl Sized) {
        let (transport, receivers) =
            ConnectionManager::test_with_live_streams(self_id, peer, &[TransportKind::Tcp]);
        let (membership_events, _) = broadcast::channel(8);
        let monitor = NeighborMonitor::new(
            self_id,
            transport,
            Arc::new(DuplicateDetector::new(self_id, Duration::from_secs(1))),
            cfg,
            membership_events,
        );
        (monitor, receivers)
    }

    /// A HelloAck from `peer` with a valid four-timestamp clock sample and the
    /// given readiness. Not matched to an outbound Hello.
    fn ack_from(monitor: &NeighborMonitor, peer: NodeIdentifier, ready: bool) {
        let local_receive = unix_now_us();
        let local_send = local_receive - 20_000;
        let peer_ts = local_send + 10_000;
        monitor.record_hello_ack(
            peer,
            1,
            0,
            local_send,
            peer_ts,
            peer_ts,
            local_receive,
            ready,
            None,
        );
    }

    /// Feed a 1 Hz legacy-style Hello stream (caps 0, field 7 absent = false)
    /// plus our own acked Hello every third tick, and require that mutual
    /// clock readiness never dips at any sample point.
    fn assert_readiness_never_dips_on_caps0_hellos(
        monitor: &NeighborMonitor,
        peer: NodeIdentifier,
    ) {
        monitor.record_hello(peer, 1);
        monitor.note_hello_meta(peer, 0, false);
        ack_from(monitor, peer, true);
        assert!(monitor.has_mutual_fresh_peer_clock_offset(peer));
        for tick in 0..40u32 {
            monitor.record_hello(peer, 1);
            monitor.note_hello_meta(peer, 0, false);
            assert!(
                monitor.has_mutual_fresh_peer_clock_offset(peer),
                "mutual readiness dipped after caps-0 Hello {tick}"
            );
            monitor.sweep_and_collect_targets_at(Instant::now());
            assert!(
                monitor.has_mutual_fresh_peer_clock_offset(peer),
                "mutual readiness dipped after sweep {tick}"
            );
            if tick % 3 == 2 {
                ack_from(monitor, peer, true);
            }
            assert!(
                monitor.has_mutual_fresh_peer_clock_offset(peer),
                "mutual readiness dipped at tick {tick}"
            );
        }
    }

    /// H1 regression (v2 node, legacy peer): a legacy peer's Hello carries no
    /// readiness field, so it must not clear the readiness its HelloAcks set.
    #[tokio::test]
    async fn legacy_peer_hellos_do_not_clear_mutual_readiness_on_a_v2_node() {
        let (monitor, _rx) = test_monitor(1, 2, OverlayConfig::new(Vec::new()));
        assert!(monitor.v2_active());
        assert_readiness_never_dips_on_caps0_hellos(&monitor, 2);
    }

    /// H1 regression (rollback, v2 off on both ends): readiness must come from
    /// HelloAcks only, exactly as before Hello v2.
    #[tokio::test]
    async fn v2_off_hellos_do_not_clear_mutual_readiness() {
        let cfg = OverlayConfig::new(Vec::new()).with_hello_v2_enabled(false);
        let (monitor, _rx) = test_monitor(1, 2, cfg);
        assert!(!monitor.v2_active());
        assert_readiness_never_dips_on_caps0_hellos(&monitor, 2);
    }

    /// Guard: between two v2 nodes the Hello's readiness field still applies.
    #[tokio::test]
    async fn v2_peer_hello_readiness_field_applies_on_a_v2_node() {
        let (monitor, _rx) = test_monitor(1, 2, OverlayConfig::new(Vec::new()));
        monitor.record_hello(2, 1);
        monitor.note_hello_meta(2, CAP_V2, true);
        ack_from(&monitor, 2, true);
        assert!(monitor.has_mutual_fresh_peer_clock_offset(2));
        monitor.note_hello_meta(2, CAP_V2, false);
        assert!(!monitor.has_mutual_fresh_peer_clock_offset(2));
        monitor.note_hello_meta(2, CAP_V2, true);
        assert!(monitor.has_mutual_fresh_peer_clock_offset(2));
    }

    /// H2 regression (monitor wiring): a matched HelloConfirm completes the
    /// responder's side of the exchange, so two of them take a mutually ready
    /// responder out of New (it no longer waits D for the time-based exit).
    #[tokio::test]
    async fn matched_confirms_complete_responder_exchanges() {
        let (monitor, _rx) = test_monitor(2, 1, OverlayConfig::new(Vec::new()));
        monitor.record_hello(1, 1);
        monitor.note_hello_meta(1, CAP_V2, true);
        assert_eq!(monitor.link_mode(1), Some(LinkMode::New));
        for nonce in 1..=2u64 {
            monitor.record_hello(1, 1);
            monitor.note_hello_meta(1, CAP_V2, true);
            let t3 = unix_now_us();
            monitor.record_ack_sent(1, nonce, Instant::now(), t3);
            assert!(monitor.record_hello_confirm(
                1,
                nonce,
                t3,
                t3 + 10_000,
                t3 + 10_000,
                t3 + 20_000,
                true
            ));
        }
        assert!(monitor.has_mutual_fresh_peer_clock_offset(1));
        assert_eq!(
            monitor.link_mode(1),
            Some(LinkMode::Stable),
            "two matched Confirms with mutual readiness must complete New"
        );
    }

    #[tokio::test]
    async fn hello_confirm_matches_nonce_and_t3_exactly_once() {
        let (monitor, _rx) = test_monitor(2, 1, OverlayConfig::new(Vec::new()));
        monitor.record_hello(1, 1);
        monitor.note_hello_meta(1, CAP_V2, true);
        let t3 = unix_now_us();
        monitor.record_ack_sent(1, 7, Instant::now(), t3);
        let confirm = |nonce: u64, t3_echo: u64| {
            monitor.record_hello_confirm(
                1,
                nonce,
                t3_echo,
                t3_echo + 10_000,
                t3_echo + 10_000,
                t3_echo + 20_000,
                true,
            )
        };
        assert!(!confirm(8, t3), "wrong nonce must not match");
        assert!(!confirm(7, t3 + 1), "wrong t3 echo must not match");
        assert!(confirm(7, t3), "exact nonce and t3 echo match");
        assert!(!confirm(7, t3), "a Confirm matches its Ack only once");
        assert!(
            !monitor.record_hello_confirm(9, 7, t3, t3 + 1, t3 + 2, t3 + 3, true),
            "unknown peer"
        );
    }

    #[tokio::test]
    async fn pending_ack_cap_evicts_the_oldest_as_a_loss_sample() {
        let (monitor, _rx) = test_monitor(2, 1, OverlayConfig::new(Vec::new()));
        monitor.record_hello(1, 1);
        monitor.note_hello_meta(1, CAP_V2, true);
        let hello_loss = |monitor: &NeighborMonitor| {
            monitor
                .snapshot()
                .into_iter()
                .find(|s| s.node_id == 1)
                .map(|s| (s.loss_ppm, s.loss_sample_count))
        };
        let now = Instant::now();
        for nonce in 0..PENDING_ACK_CAP as u64 {
            monitor.record_ack_sent(1, nonce, now, 1_000 + nonce);
        }
        assert_eq!(
            hello_loss(&monitor),
            Some((0, 0)),
            "under the cap nothing is lost"
        );
        let ninth = PENDING_ACK_CAP as u64;
        monitor.record_ack_sent(1, ninth, now, 1_000 + ninth);
        assert_eq!(
            hello_loss(&monitor),
            Some((1_000_000, 1)),
            "the evicted Ack counts as one lost sample"
        );
        assert!(
            !monitor.record_hello_confirm(1, 0, 1_000, 2_000, 2_000, 3_000, true),
            "the evicted Ack can no longer be confirmed"
        );
        assert!(monitor.record_hello_confirm(1, ninth, 1_000 + ninth, 2_000, 2_000, 3_000, true));
    }

    #[tokio::test]
    async fn overlay_frame_never_brings_a_down_link_up() {
        let (monitor, _rx) = test_monitor(1, 2, OverlayConfig::new(Vec::new()));
        monitor.note_overlay_frame(2);
        monitor.sweep_and_collect_targets_at(Instant::now());
        assert!(
            !monitor.is_up(2),
            "a frame from an unknown peer brought it up"
        );

        monitor.record_hello(2, 1);
        assert!(monitor.is_up(2));
        let now = Instant::now();
        monitor.sweep_and_collect_targets_at(now + Duration::from_secs(30));
        assert!(!monitor.is_up(2), "30 s of silence must take the link down");
        monitor.note_overlay_frame(2);
        monitor.sweep_and_collect_targets_at(now + Duration::from_millis(30_100));
        assert!(
            !monitor.is_up(2),
            "a frame after the link went down brought it back"
        );
        assert!(monitor.hello_liveness(2).is_none());
    }

    #[tokio::test]
    async fn collect_due_hellos_at_follows_the_link_clock() {
        let (monitor, _rx) = test_monitor(1, 2, OverlayConfig::new(Vec::new()));
        monitor.record_hello(2, 1);
        monitor.note_hello_meta(2, CAP_V2, true);
        let now = Instant::now();
        assert_eq!(monitor.collect_due_hellos_at(now), vec![(2, Due::Periodic)]);
        assert!(
            monitor
                .collect_due_hellos_at(now + Duration::from_millis(10))
                .is_empty(),
            "nothing is due inside I_fast"
        );
        assert_eq!(
            monitor.collect_due_hellos_at(now + Duration::from_millis(250)),
            vec![(2, Due::Periodic)]
        );
    }

    fn exports_link_gauge(peer: NodeIdentifier) -> bool {
        let peer = peer.to_string();
        crate::overlay::link_metrics::prometheus_samples()
            .iter()
            .any(|sample| {
                matches!(
                    sample.name(),
                    "shitspeak_s2s_hello_link_mode"
                        | "shitspeak_s2s_hello_link_interval_ms"
                        | "shitspeak_s2s_hello_peer_proto"
                ) && sample
                    .labels()
                    .iter()
                    .any(|(key, value)| key == "peer" && *value == peer)
            })
    }

    /// H6 regression: per-peer link gauges stop when the link goes down.
    #[tokio::test]
    async fn link_gauges_are_removed_when_the_link_goes_down() {
        // A peer id no other test uses: the metrics registry is process-wide.
        const PEER: NodeIdentifier = 4_101;
        let (monitor, _rx) = test_monitor(4_100, PEER, OverlayConfig::new(Vec::new()));
        monitor.record_hello(PEER, 1);
        monitor.note_hello_meta(PEER, CAP_V2, false);
        let now = Instant::now();
        monitor.sweep_and_collect_targets_at(now);
        assert!(exports_link_gauge(PEER), "an up link exports its gauges");
        monitor.sweep_and_collect_targets_at(now + Duration::from_secs(30));
        assert!(!monitor.is_up(PEER));
        assert!(
            !exports_link_gauge(PEER),
            "a down link still exports its last mode/interval/proto"
        );
    }

    #[test]
    fn datagram_lane_loss_prefers_udp_and_falls_back_to_quic_when_udp_blocked() {
        use shitspeak_s2s_transport::testing::datagram_path_health_snapshot;

        let peer = NodeIdentifier::from(12u16);
        let other = NodeIdentifier::from(15u16);

        // UDP datagram Suspect still wins over a Healthy QUIC datagram: the
        // active lane is the UDP lane, so its loss is the one that matters.
        let health = [
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::UdpDatagram,
                DatagramPathHealthState::Suspect,
                Some(400_000),
                128,
            ),
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::QuicDatagram,
                DatagramPathHealthState::Healthy,
                Some(5_000),
                64,
            ),
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::UdpDatagram,
                DatagramPathHealthState::Healthy,
                Some(2_000),
                32,
            ),
            // Different peer must be ignored.
            datagram_path_health_snapshot(
                other,
                DeliveryPath::UdpDatagram,
                DatagramPathHealthState::Healthy,
                Some(999_999),
                999,
            ),
        ];
        // The last-seen UDP snapshot wins (the loop overwrites per lane), and
        // it beats any QUIC datagram value even when Suspect.
        assert_eq!(
            NeighborMonitor::datagram_lane_loss(&health, peer),
            (2_000, 32)
        );

        // Blocked UDP falls back to the QUIC datagram lane.
        let health = [
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::UdpDatagram,
                DatagramPathHealthState::Blocked,
                Some(900_000),
                256,
            ),
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::QuicDatagram,
                DatagramPathHealthState::Healthy,
                Some(12_000),
                40,
            ),
        ];
        assert_eq!(
            NeighborMonitor::datagram_lane_loss(&health, peer),
            (12_000, 40)
        );

        // Only blocked lanes => no usable datagram lane => (0, 0) sentinel.
        let health = [
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::UdpDatagram,
                DatagramPathHealthState::Blocked,
                Some(900_000),
                256,
            ),
            datagram_path_health_snapshot(
                peer,
                DeliveryPath::QuicDatagram,
                DatagramPathHealthState::Blocked,
                Some(500_000),
                128,
            ),
        ];
        assert_eq!(NeighborMonitor::datagram_lane_loss(&health, peer), (0, 0));

        // No datagram lane snapshots at all => (0, 0) sentinel.
        assert_eq!(NeighborMonitor::datagram_lane_loss(&[], peer), (0, 0));
    }

    #[test]
    fn best_delivery_rate_picks_max_transport_and_utilization_uses_wire_sent() {
        // The transport with the best estimate wins and its own wire_sent_bps is
        // the numerator; the other transport's 100% utilization is ignored.
        let candidates = [(1_000_000u64, 500_000.0f64), (400_000, 400_000.0)];
        assert_eq!(
            best_delivery_rate(candidates.into_iter()),
            (1_000_000, 500_000)
        );
        // Order independent.
        assert_eq!(
            best_delivery_rate(candidates.into_iter().rev()),
            (1_000_000, 500_000)
        );

        // Sent a little above the estimate (up to 1.25x) clamps to 100%.
        assert_eq!(
            best_delivery_rate([(1_000_000u64, 1_200_000.0f64)].into_iter()),
            (1_000_000, 1_000_000)
        );
        assert_eq!(
            best_delivery_rate([(1_000_000u64, 1_250_000.0f64)].into_iter()),
            (1_000_000, 1_000_000)
        );
        // Sent clearly above the estimate means the estimate is too low (the
        // link carries more than it was measured to): advertise no
        // utilization at all rather than a saturated link.
        assert_eq!(
            best_delivery_rate([(1_000_000u64, 1_260_000.0f64)].into_iter()),
            (1_000_000, 0)
        );
        assert_eq!(
            best_delivery_rate([(1_000_000u64, 3_000_000.0f64)].into_iter()),
            (1_000_000, 0)
        );
        assert_eq!(
            best_delivery_rate([(1_000_000u64, f64::INFINITY)].into_iter()),
            (1_000_000, 0)
        );

        // No estimate: neutral zeros, whatever is being sent.
        assert_eq!(best_delivery_rate(std::iter::empty()), (0, 0));
        assert_eq!(
            best_delivery_rate([(0u64, 900_000.0f64), (0, 1.0)].into_iter()),
            (0, 0)
        );

        // An idle link with an estimate reports 0 utilization, not a negative
        // or NaN one.
        assert_eq!(
            best_delivery_rate([(2_000_000u64, 0.0f64)].into_iter()),
            (2_000_000, 0)
        );
        assert_eq!(
            best_delivery_rate([(2_000_000u64, -5.0f64)].into_iter()),
            (2_000_000, 0)
        );
        assert_eq!(
            best_delivery_rate([(2_000_000u64, f64::NAN)].into_iter()),
            (2_000_000, 0)
        );
    }

    /// (transport, delivery_rate_bps, wire_sent_bps, observed_sent_bps)
    type Candidate = (TransportKind, u64, f64, f64);

    #[test]
    fn neighbor_delivery_load_uses_stream_transports_and_wire_sent() {
        // The numerator is the wire-level sent rate, never the payload
        // (observed) rate: 500 kB/s of 1 MB/s, not 50 kB/s or 900 kB/s.
        let tcp: Candidate = (TransportKind::Tcp, 1_000_000, 500_000.0, 50_000.0);
        assert_eq!(
            neighbor_delivery_load([tcp].into_iter()),
            (1_000_000, 500_000)
        );
        let tcp: Candidate = (TransportKind::Tcp, 1_000_000, 100_000.0, 900_000.0);
        assert_eq!(
            neighbor_delivery_load([tcp].into_iter()),
            (1_000_000, 100_000)
        );

        // Only stream transports contribute: a datagram transport's (bogus)
        // estimate must not win even when it is the largest.
        let candidates: [Candidate; 2] = [
            (TransportKind::Udp, 9_000_000, 1_000_000.0, 1_000_000.0),
            (TransportKind::Tcp, 1_000_000, 500_000.0, 500_000.0),
        ];
        assert_eq!(
            neighbor_delivery_load(candidates.into_iter()),
            (1_000_000, 500_000)
        );
        assert_eq!(
            neighbor_delivery_load(candidates.into_iter().rev()),
            (1_000_000, 500_000)
        );

        // QUIC and TCP compete on their estimates; the winner's own wire rate
        // is the numerator.
        let candidates: [Candidate; 2] = [
            (TransportKind::Tcp, 1_000_000, 900_000.0, 0.0),
            (TransportKind::Quic, 2_000_000, 400_000.0, 0.0),
        ];
        assert_eq!(
            neighbor_delivery_load(candidates.into_iter()),
            (2_000_000, 200_000)
        );

        // A datagram-only neighbor and an empty one carry no capacity data.
        let udp_only: Candidate = (TransportKind::Udp, 9_000_000, 1_000_000.0, 1_000_000.0);
        assert_eq!(neighbor_delivery_load([udp_only].into_iter()), (0, 0));
        assert_eq!(neighbor_delivery_load(std::iter::empty()), (0, 0));

        // An implausible wire/estimate ratio is no utilization.
        let tcp: Candidate = (TransportKind::Tcp, 1_000_000, 3_000_000.0, 0.0);
        assert_eq!(neighbor_delivery_load([tcp].into_iter()), (1_000_000, 0));
    }
}
