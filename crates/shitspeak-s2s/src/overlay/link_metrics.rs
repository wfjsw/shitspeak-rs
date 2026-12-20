//! Hello v2 and link-liveness observability for the overlay.
//!
//! Covers direct-link Hello traffic (message and byte volume per kind,
//! exchange outcomes, suppressed sends, passive proof-of-life saves),
//! detection latency at the moment a link is declared down, per-peer link
//! state gauges, link up/down transitions, and LSDB sync traffic.
//!
//! Label values stay bounded: peers by the mesh's node count, every other
//! label by the fixed enums below. Fixed-label counters are always exported
//! (zero included) so `rate()` works from the first scrape. Per-peer gauges
//! are exported only while the peer is known, and are removed by
//! `remove_link`.

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use shitspeak_core::NodeIdentifier;

use crate::status::PrometheusSample;

/// Kind of Hello-class message this node sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HelloMessageKind {
    Hello,
    Ack,
    Confirm,
}

impl HelloMessageKind {
    const COUNT: usize = 3;
    const ALL: [Self; Self::COUNT] = [Self::Hello, Self::Ack, Self::Confirm];

    fn label(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Ack => "ack",
            Self::Confirm => "confirm",
        }
    }
}

/// Which side of a Hello exchange this node played.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExchangeRole {
    Initiator,
    Responder,
    /// Exchange with a peer that did not advertise v2.
    Legacy,
}

impl ExchangeRole {
    const COUNT: usize = 3;
    const ALL: [Self; Self::COUNT] = [Self::Initiator, Self::Responder, Self::Legacy];

    fn label(self) -> &'static str {
        match self {
            Self::Initiator => "initiator",
            Self::Responder => "responder",
            Self::Legacy => "legacy",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExchangeResult {
    Completed,
    Timeout,
}

impl ExchangeResult {
    const COUNT: usize = 2;
    const ALL: [Self; Self::COUNT] = [Self::Completed, Self::Timeout];

    fn label(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Timeout => "timeout",
        }
    }
}

/// Why a periodic Hello was not sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HelloSuppressReason {
    /// The peer is the lower id and runs the periodic exchange.
    PeerInitiates,
    /// A previous Hello to this peer is still in flight.
    InFlight,
    /// Overlay traffic from the peer already proved the link is alive.
    PassiveProof,
}

impl HelloSuppressReason {
    const COUNT: usize = 3;
    const ALL: [Self; Self::COUNT] = [Self::PeerInitiates, Self::InFlight, Self::PassiveProof];

    fn label(self) -> &'static str {
        match self {
            Self::PeerInitiates => "peer_initiates",
            Self::InFlight => "in_flight",
            Self::PassiveProof => "passive_proof",
        }
    }
}

/// Hello cadence mode of one peer link (gauge label).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkMode {
    New,
    Stable,
    Degraded,
}

impl LinkMode {
    fn label(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Stable => "stable",
            Self::Degraded => "degraded",
        }
    }
}

/// Protocol generation negotiated with one peer (gauge label).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerProto {
    Unknown,
    Legacy,
    V2,
}

impl PeerProto {
    fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Legacy => "legacy",
            Self::V2 => "v2",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum LinkDirection {
    Up,
    Down,
}

impl LinkDirection {
    // Transitions are per-peer series, so no fixed-label export iterates these.
    #[allow(dead_code)]
    const COUNT: usize = 2;
    #[allow(dead_code)]
    const ALL: [Self; Self::COUNT] = [Self::Up, Self::Down];

    fn label(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyncDirection {
    Tx,
    Rx,
}

impl SyncDirection {
    const COUNT: usize = 2;
    const ALL: [Self; Self::COUNT] = [Self::Tx, Self::Rx];

    fn label(self) -> &'static str {
        match self {
            Self::Tx => "tx",
            Self::Rx => "rx",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyncKind {
    Request,
    Response,
}

impl SyncKind {
    const COUNT: usize = 2;
    const ALL: [Self; Self::COUNT] = [Self::Request, Self::Response];

    fn label(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Outcome of the link-up sync damper for one link-up event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LinkUpSyncDecision {
    Immediate,
    Deferred,
    Coalesced,
}

impl LinkUpSyncDecision {
    const COUNT: usize = 3;
    const ALL: [Self; Self::COUNT] = [Self::Immediate, Self::Deferred, Self::Coalesced];

    fn label(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Deferred => "deferred",
            Self::Coalesced => "coalesced",
        }
    }
}

/// Upper bounds (seconds) of the detection-latency histogram; `+Inf` is
/// implied after the last bound.
const DETECT_BOUNDS: [f64; 8] = [1.0, 2.0, 3.0, 4.0, 5.0, 7.0, 10.0, 15.0];
const DETECT_BOUND_LABELS: [&str; 8] = ["1", "2", "3", "4", "5", "7", "10", "15"];
const DETECT_BUCKETS: usize = DETECT_BOUNDS.len() + 1;

/// Silence observed at the moment a link was declared down.
#[derive(Clone, Debug, Default, PartialEq)]
struct DetectHistogram {
    /// Non-cumulative counts; index `DETECT_BOUNDS.len()` is `+Inf`.
    buckets: [u64; DETECT_BUCKETS],
    sum_secs: f64,
    count: u64,
}

impl DetectHistogram {
    fn observe(&mut self, secs: f64) {
        let index = DETECT_BOUNDS
            .iter()
            .position(|bound| secs <= *bound)
            .unwrap_or(DETECT_BOUNDS.len());
        self.buckets[index] += 1;
        self.sum_secs += secs;
        self.count += 1;
    }

    /// Prometheus histogram samples: cumulative `_bucket{le}` series, then
    /// `_sum` and `_count`.
    fn samples(&self) -> Vec<PrometheusSample> {
        let mut out = Vec::with_capacity(DETECT_BUCKETS + 2);
        let mut running = 0u64;
        for (index, le) in DETECT_BOUND_LABELS.iter().enumerate() {
            running += self.buckets[index];
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_detect_seconds_bucket",
                vec![("le".to_owned(), (*le).to_owned())],
                running as f64,
            ));
        }
        running += self.buckets[DETECT_BOUNDS.len()];
        out.push(PrometheusSample::new(
            "shitspeak_s2s_hello_detect_seconds_bucket",
            vec![("le".to_owned(), "+Inf".to_owned())],
            running as f64,
        ));
        out.push(PrometheusSample::new(
            "shitspeak_s2s_hello_detect_seconds_sum",
            Vec::new(),
            self.sum_secs,
        ));
        out.push(PrometheusSample::new(
            "shitspeak_s2s_hello_detect_seconds_count",
            Vec::new(),
            self.count as f64,
        ));
        out
    }
}

#[derive(Default)]
struct LinkMetricsState {
    messages_sent: [u64; HelloMessageKind::COUNT],
    bytes_sent: [u64; HelloMessageKind::COUNT],
    exchanges: [[u64; ExchangeResult::COUNT]; ExchangeRole::COUNT],
    suppressed: [u64; HelloSuppressReason::COUNT],
    passive_saves: u64,
    detect: DetectHistogram,
    link_modes: BTreeMap<NodeIdentifier, LinkMode>,
    link_intervals_ms: BTreeMap<NodeIdentifier, u64>,
    peer_protos: BTreeMap<NodeIdentifier, PeerProto>,
    transitions: BTreeMap<(NodeIdentifier, LinkDirection), u64>,
    sync_bytes: [[u64; SyncKind::COUNT]; SyncDirection::COUNT],
    sync_lsas: [u64; SyncDirection::COUNT],
    link_up_sync: [u64; LinkUpSyncDecision::COUNT],
    transport_policy_drops: BTreeMap<&'static str, u64>,
}

impl LinkMetricsState {
    fn record_hello_sent(&mut self, kind: HelloMessageKind, bytes: usize) {
        self.messages_sent[kind as usize] += 1;
        self.bytes_sent[kind as usize] += bytes as u64;
    }

    fn record_exchange(&mut self, role: ExchangeRole, result: ExchangeResult) {
        self.exchanges[role as usize][result as usize] += 1;
    }

    fn record_suppressed(&mut self, reason: HelloSuppressReason) {
        self.suppressed[reason as usize] += 1;
    }

    fn record_passive_save(&mut self) {
        self.passive_saves += 1;
    }

    fn record_detect(&mut self, silence: Duration) {
        self.detect.observe(silence.as_secs_f64());
    }

    fn set_link_mode(&mut self, peer: NodeIdentifier, mode: LinkMode) {
        self.link_modes.insert(peer, mode);
    }

    fn set_link_interval_ms(&mut self, peer: NodeIdentifier, interval_ms: u64) {
        self.link_intervals_ms.insert(peer, interval_ms);
    }

    fn set_peer_proto(&mut self, peer: NodeIdentifier, proto: PeerProto) {
        self.peer_protos.insert(peer, proto);
    }

    fn record_transition(&mut self, peer: NodeIdentifier, direction: LinkDirection) {
        *self.transitions.entry((peer, direction)).or_insert(0) += 1;
    }

    /// Drops the per-peer gauges. Counters are kept: they are monotonic
    /// series and must not reset when a peer leaves and returns.
    fn remove_link(&mut self, peer: NodeIdentifier) {
        self.link_modes.remove(&peer);
        self.link_intervals_ms.remove(&peer);
        self.peer_protos.remove(&peer);
    }

    fn record_sync_bytes(&mut self, direction: SyncDirection, kind: SyncKind, bytes: usize) {
        self.sync_bytes[direction as usize][kind as usize] += bytes as u64;
    }

    fn record_sync_lsas(&mut self, direction: SyncDirection, count: usize) {
        self.sync_lsas[direction as usize] += count as u64;
    }

    fn record_link_up_sync(&mut self, decision: LinkUpSyncDecision) {
        self.link_up_sync[decision as usize] += 1;
    }

    fn record_transport_policy_drop(&mut self, body: &'static str) {
        *self.transport_policy_drops.entry(body).or_default() += 1;
    }

    fn samples(&self) -> Vec<PrometheusSample> {
        let mut out = Vec::new();
        for kind in HelloMessageKind::ALL {
            let labels = vec![("kind".to_owned(), kind.label().to_owned())];
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_messages_sent_total",
                labels.clone(),
                self.messages_sent[kind as usize] as f64,
            ));
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_bytes_sent_total",
                labels,
                self.bytes_sent[kind as usize] as f64,
            ));
        }
        for role in ExchangeRole::ALL {
            for result in ExchangeResult::ALL {
                out.push(PrometheusSample::new(
                    "shitspeak_s2s_hello_exchanges_total",
                    vec![
                        ("role".to_owned(), role.label().to_owned()),
                        ("result".to_owned(), result.label().to_owned()),
                    ],
                    self.exchanges[role as usize][result as usize] as f64,
                ));
            }
        }
        for reason in HelloSuppressReason::ALL {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_suppressed_total",
                vec![("reason".to_owned(), reason.label().to_owned())],
                self.suppressed[reason as usize] as f64,
            ));
        }
        out.push(PrometheusSample::new(
            "shitspeak_s2s_hello_passive_saves_total",
            Vec::new(),
            self.passive_saves as f64,
        ));
        out.extend(self.detect.samples());
        for (peer, mode) in &self.link_modes {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_link_mode",
                vec![
                    ("peer".to_owned(), peer.to_string()),
                    ("mode".to_owned(), mode.label().to_owned()),
                ],
                1.0,
            ));
        }
        for (peer, interval_ms) in &self.link_intervals_ms {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_link_interval_ms",
                vec![("peer".to_owned(), peer.to_string())],
                *interval_ms as f64,
            ));
        }
        for (peer, proto) in &self.peer_protos {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_hello_peer_proto",
                vec![
                    ("peer".to_owned(), peer.to_string()),
                    ("proto".to_owned(), proto.label().to_owned()),
                ],
                1.0,
            ));
        }
        for ((peer, direction), count) in &self.transitions {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_link_transitions_total",
                vec![
                    ("peer".to_owned(), peer.to_string()),
                    ("direction".to_owned(), direction.label().to_owned()),
                ],
                *count as f64,
            ));
        }
        for direction in SyncDirection::ALL {
            for kind in SyncKind::ALL {
                out.push(PrometheusSample::new(
                    "shitspeak_s2s_lsdb_sync_bytes_total",
                    vec![
                        ("direction".to_owned(), direction.label().to_owned()),
                        ("kind".to_owned(), kind.label().to_owned()),
                    ],
                    self.sync_bytes[direction as usize][kind as usize] as f64,
                ));
            }
            out.push(PrometheusSample::new(
                "shitspeak_s2s_lsdb_sync_lsas_total",
                vec![("direction".to_owned(), direction.label().to_owned())],
                self.sync_lsas[direction as usize] as f64,
            ));
        }
        for decision in LinkUpSyncDecision::ALL {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_lsdb_link_up_sync_total",
                vec![("decision".to_owned(), decision.label().to_owned())],
                self.link_up_sync[decision as usize] as f64,
            ));
        }
        for (body, count) in &self.transport_policy_drops {
            out.push(PrometheusSample::new(
                "shitspeak_s2s_overlay_transport_policy_drops_total",
                vec![("body".to_owned(), (*body).to_owned())],
                *count as f64,
            ));
        }
        out
    }
}

static STATE: LazyLock<Mutex<LinkMetricsState>> =
    LazyLock::new(|| Mutex::new(LinkMetricsState::default()));

pub(crate) fn record_hello_sent(kind: HelloMessageKind, bytes: usize) {
    STATE.lock().unwrap().record_hello_sent(kind, bytes);
}

pub(crate) fn record_exchange(role: ExchangeRole, result: ExchangeResult) {
    STATE.lock().unwrap().record_exchange(role, result);
}

pub(crate) fn record_suppressed(reason: HelloSuppressReason) {
    STATE.lock().unwrap().record_suppressed(reason);
}

pub(crate) fn record_passive_save() {
    STATE.lock().unwrap().record_passive_save();
}

pub(crate) fn record_detect(silence: Duration) {
    STATE.lock().unwrap().record_detect(silence);
}

pub(crate) fn set_link_mode(peer: NodeIdentifier, mode: LinkMode) {
    STATE.lock().unwrap().set_link_mode(peer, mode);
}

pub(crate) fn set_link_interval_ms(peer: NodeIdentifier, interval_ms: u64) {
    STATE
        .lock()
        .unwrap()
        .set_link_interval_ms(peer, interval_ms);
}

pub(crate) fn set_peer_proto(peer: NodeIdentifier, proto: PeerProto) {
    STATE.lock().unwrap().set_peer_proto(peer, proto);
}

pub(crate) fn record_transition(peer: NodeIdentifier, direction: LinkDirection) {
    STATE.lock().unwrap().record_transition(peer, direction);
}

/// Remove every per-peer gauge for `peer` (call when its link goes down or the
/// peer is removed).
pub(crate) fn remove_link(peer: NodeIdentifier) {
    STATE.lock().unwrap().remove_link(peer);
}

pub(crate) fn record_sync_bytes(direction: SyncDirection, kind: SyncKind, bytes: usize) {
    STATE
        .lock()
        .unwrap()
        .record_sync_bytes(direction, kind, bytes);
}

pub(crate) fn record_sync_lsas(direction: SyncDirection, count: usize) {
    STATE.lock().unwrap().record_sync_lsas(direction, count);
}

pub(crate) fn record_link_up_sync(decision: LinkUpSyncDecision) {
    STATE.lock().unwrap().record_link_up_sync(decision);
}

pub(crate) fn record_transport_policy_drop(body: &'static str) {
    STATE.lock().unwrap().record_transport_policy_drop(body);
}

pub(crate) fn prometheus_samples() -> Vec<PrometheusSample> {
    STATE.lock().unwrap().samples()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u16) -> NodeIdentifier {
        id
    }

    fn find(samples: &[PrometheusSample], name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        samples
            .iter()
            .find(|s| {
                s.name() == name
                    && s.labels().len() == labels.len()
                    && labels
                        .iter()
                        .all(|(k, v)| s.labels().iter().any(|(lk, lv)| lk == k && lv == v))
            })
            .map(|s| s.value())
    }

    fn bucket_values(samples: &[PrometheusSample]) -> Vec<f64> {
        samples
            .iter()
            .filter(|s| s.name() == "shitspeak_s2s_hello_detect_seconds_bucket")
            .map(|s| s.value())
            .collect()
    }

    #[test]
    fn detect_histogram_buckets_are_cumulative() {
        let mut state = LinkMetricsState::default();
        state.record_detect(Duration::from_millis(500)); // le=1
        state.record_detect(Duration::from_secs(1)); // le=1 (inclusive bound)
        state.record_detect(Duration::from_millis(2500)); // le=3
        state.record_detect(Duration::from_secs(20)); // +Inf only

        let samples = state.samples();
        let buckets = bucket_values(&samples);
        assert_eq!(
            buckets.len(),
            DETECT_BUCKETS,
            "one series per le bound plus +Inf"
        );
        assert!(
            buckets.windows(2).all(|w| w[0] <= w[1]),
            "bucket counts must be non-decreasing: {buckets:?}"
        );
        assert_eq!(buckets[0], 2.0, "le=1");
        assert_eq!(buckets[1], 2.0, "le=2");
        assert_eq!(buckets[2], 3.0, "le=3");
        assert_eq!(buckets[7], 3.0, "le=15");
        assert_eq!(buckets[8], 4.0, "le=+Inf equals the observation count");

        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_detect_seconds_bucket",
                &[("le", "+Inf")]
            ),
            Some(4.0)
        );
        assert_eq!(
            find(&samples, "shitspeak_s2s_hello_detect_seconds_count", &[]),
            Some(4.0)
        );
        let sum = find(&samples, "shitspeak_s2s_hello_detect_seconds_sum", &[]).unwrap();
        assert!((sum - 24.0).abs() < 1e-9, "sum was {sum}");
    }

    #[test]
    fn remove_link_drops_link_gauges_but_keeps_counters() {
        let mut state = LinkMetricsState::default();
        let a = peer(7);
        let b = peer(9);
        state.set_link_mode(a, LinkMode::Stable);
        state.set_link_interval_ms(a, 3000);
        state.set_peer_proto(a, PeerProto::V2);
        state.set_link_mode(b, LinkMode::New);
        state.set_link_interval_ms(b, 250);
        state.set_peer_proto(b, PeerProto::Legacy);
        state.record_transition(a, LinkDirection::Up);

        state.remove_link(a);
        let samples = state.samples();

        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_link_mode",
                &[("peer", "7"), ("mode", "stable")]
            ),
            None
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_link_interval_ms",
                &[("peer", "7")]
            ),
            None
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_peer_proto",
                &[("peer", "7"), ("proto", "v2")]
            ),
            None
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_link_mode",
                &[("peer", "9"), ("mode", "new")]
            ),
            Some(1.0),
            "other peers keep their gauges"
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_link_transitions_total",
                &[("peer", "7"), ("direction", "up")]
            ),
            Some(1.0),
            "transition counters are monotonic and survive removal"
        );
    }

    #[test]
    fn link_mode_gauge_is_one_hot_per_peer() {
        let mut state = LinkMetricsState::default();
        state.set_link_mode(peer(4), LinkMode::New);
        state.set_link_mode(peer(4), LinkMode::Stable);
        let samples = state.samples();
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_link_mode",
                &[("peer", "4"), ("mode", "stable")]
            ),
            Some(1.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_link_mode",
                &[("peer", "4"), ("mode", "new")]
            ),
            None
        );
    }

    #[test]
    fn fixed_label_counters_export_zero_before_first_event() {
        let samples = LinkMetricsState::default().samples();
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_messages_sent_total",
                &[("kind", "confirm")]
            ),
            Some(0.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_exchanges_total",
                &[("role", "legacy"), ("result", "timeout")]
            ),
            Some(0.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_lsdb_link_up_sync_total",
                &[("decision", "coalesced")]
            ),
            Some(0.0)
        );
    }

    #[test]
    fn counters_accumulate_by_label() {
        let mut state = LinkMetricsState::default();
        state.record_hello_sent(HelloMessageKind::Hello, 40);
        state.record_hello_sent(HelloMessageKind::Hello, 25);
        state.record_exchange(ExchangeRole::Initiator, ExchangeResult::Timeout);
        state.record_suppressed(HelloSuppressReason::PassiveProof);
        state.record_passive_save();
        state.record_sync_bytes(SyncDirection::Tx, SyncKind::Response, 300);
        state.record_sync_lsas(SyncDirection::Rx, 5);
        state.record_link_up_sync(LinkUpSyncDecision::Deferred);
        let samples = state.samples();
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_messages_sent_total",
                &[("kind", "hello")]
            ),
            Some(2.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_bytes_sent_total",
                &[("kind", "hello")]
            ),
            Some(65.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_exchanges_total",
                &[("role", "initiator"), ("result", "timeout")]
            ),
            Some(1.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_hello_suppressed_total",
                &[("reason", "passive_proof")]
            ),
            Some(1.0)
        );
        assert_eq!(
            find(&samples, "shitspeak_s2s_hello_passive_saves_total", &[]),
            Some(1.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_lsdb_sync_bytes_total",
                &[("direction", "tx"), ("kind", "response")]
            ),
            Some(300.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_lsdb_sync_lsas_total",
                &[("direction", "rx")]
            ),
            Some(5.0)
        );
        assert_eq!(
            find(
                &samples,
                "shitspeak_s2s_lsdb_link_up_sync_total",
                &[("decision", "deferred")]
            ),
            Some(1.0)
        );
    }
}
