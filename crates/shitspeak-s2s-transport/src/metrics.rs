//! Per-link telemetry: EWMA latency + RFC-3550-style jitter, packet loss, and
//! a sliding bandwidth meter. Aggregated per `(node, ServiceLevel)` so callers
//! can score path quality among co-existing transports.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use parking_lot::Mutex;

use crate::route_loss::{LossRing, ROUTE_LOSS_CONFIDENT_SAMPLES, RouteLoss, evaluate};
use crate::types::NodeIdentifier;

use super::service_level::{
    DeliveryPath, MessageClass, RoutingMetric, ServiceLevel, TransportKind,
};

const E_MODEL_R0: f64 = 93.2;
const E_MODEL_DELAY_KNEE_MS: f64 = 177.3;
const E_MODEL_JITTER_BUFFER_FLOOR_MS: f64 = 20.0;
const E_MODEL_JITTER_BUFFER_MULTIPLIER: f64 = 4.0;
const E_MODEL_JITTER_IMPAIRMENT_FREE_MS: f64 = 5.0;
const E_MODEL_JITTER_IMPAIRMENT_PER_MS: f64 = 0.12;
const E_MODEL_PACKET_LOSS_ROBUSTNESS: f64 = 20.0;
const E_MODEL_BURST_RATIO: f64 = 1.0;
const E_MODEL_REFERENCE_THROUGHPUT_BYTES_PER_SEC: f64 = 24_000.0;
const E_MODEL_THROUGHPUT_IMPAIRMENT_PER_LOG2: f64 = 4.0;
const E_MODEL_MAX_THROUGHPUT_IMPAIRMENT: f64 = 20.0;
const DEFAULT_RELIABLE_THROUGHPUT_PENALTY_US_KBPS: f64 = 1_000_000.0;
const DEFAULT_RLL_JITTER_WEIGHT: f64 = 4.0;
const MAX_PACKET_LOSS_PPM: u32 = 1_000_000;
const DEFAULT_PACKET_LOSS_EWMA_ALPHA: f64 = 0.02;
const PACKET_LOSS_EWMA_METRIC_WEIGHT: f64 = 0.25;
// On reliable streams, an expired ping means "pong was not observed before our
// timeout", not necessarily packet loss. Native/data health counters are the
// stronger loss sources for TCP/KCP/QUIC, so stream probe loss is bounded.
const STREAM_PROBE_LOSS_METRIC_WEIGHT: f64 = 0.25;
const STREAM_PROBE_LOSS_EFFECTIVE_CAP_PPM: u32 = 100_000;
const NATIVE_LOSS_METRIC_WEIGHT: f64 = 0.5;
const DATA_HEALTH_METRIC_WEIGHT: f64 = 0.25;
const NATIVE_LOSS_EFFECTIVE_CAP_PPM: u32 = 250_000;
const DATA_HEALTH_EFFECTIVE_CAP_PPM: u32 = 100_000;
const LOSS_EFFECTIVE_SAMPLE_FLOOR: u64 = 32;
pub(crate) const QUEUE_WATERMARK_LOG_INTERVAL: Duration = Duration::from_secs(3 * 60);
const EXPIRED_OUTBOUND_DROP_STAGE_COUNT: usize = 3;
const EXPIRED_OUTBOUND_DROP_TRANSPORT_COUNT: usize = 5;
const MESSAGE_CLASS_COUNT: usize = 3;
const TRANSPORT_KIND_COUNT: usize = 4;
const DELIVERY_PATH_COUNT: usize = 5;
const TRANSPORT_PIPELINE_STAGE_COUNT: usize = 8;
const QUIC_DELIVERY_DIRECTION_COUNT: usize = 2;
const QUIC_DELIVERY_LANE_COUNT: usize = 4;
const QUIC_DATAGRAM_DROP_REASON_COUNT: usize = 10;
const QUIC_PROTOCOL_STAGE_COUNT: usize = 2;
const QUIC_PROTOCOL_VERSION_COUNT: usize = 2;
const QUIC_PROTOCOL_RESULT_COUNT: usize = 2;
const QUIC_PROTOCOL_ERROR_REASON_COUNT: usize = 7;
const MAX_TRACKED_QUIC_METRIC_PEERS: usize = 1024;

const EXPIRED_OUTBOUND_DROP_STAGES: [ExpiredOutboundDropStage; EXPIRED_OUTBOUND_DROP_STAGE_COUNT] = [
    ExpiredOutboundDropStage::PeerQueueEnqueue,
    ExpiredOutboundDropStage::PeerQueueDispatch,
    ExpiredOutboundDropStage::TransportWrite,
];
const EXPIRED_OUTBOUND_DROP_TRANSPORTS: [Option<TransportKind>;
    EXPIRED_OUTBOUND_DROP_TRANSPORT_COUNT] = [
    None,
    Some(TransportKind::Tcp),
    Some(TransportKind::Kcp),
    Some(TransportKind::Quic),
    Some(TransportKind::Udp),
];
const MESSAGE_CLASSES: [MessageClass; MESSAGE_CLASS_COUNT] = [
    MessageClass::Control,
    MessageClass::HighPriority,
    MessageClass::Regular,
];
const TRANSPORT_KINDS: [TransportKind; TRANSPORT_KIND_COUNT] = [
    TransportKind::Tcp,
    TransportKind::Kcp,
    TransportKind::Quic,
    TransportKind::Udp,
];
const TRANSPORT_PIPELINE_STAGES: [TransportPipelineStage; TRANSPORT_PIPELINE_STAGE_COUNT] = [
    TransportPipelineStage::FrameEncode,
    TransportPipelineStage::FrameDecode,
    TransportPipelineStage::L1Compress,
    TransportPipelineStage::L1Decompress,
    TransportPipelineStage::UdpEncrypt,
    TransportPipelineStage::UdpDecrypt,
    TransportPipelineStage::StreamWrite,
    TransportPipelineStage::SocketWrite,
];
const TRANSPORT_PIPELINE_DURATION_BUCKETS_US: [(&str, u64); 8] = [
    ("le_100", 100),
    ("le_250", 250),
    ("le_500", 500),
    ("le_1000", 1_000),
    ("le_2500", 2_500),
    ("le_5000", 5_000),
    ("le_10000", 10_000),
    ("gt_10000", u64::MAX),
];
const TRANSPORT_IO_BATCH_SIZE_BUCKETS: [(&str, u64); 8] = [
    ("1", 1),
    ("2", 2),
    ("3_4", 4),
    ("5_8", 8),
    ("9_16", 16),
    ("17_32", 32),
    ("33_64", 64),
    ("65_plus", u64::MAX),
];
const DATAGRAM_PATH_EVIDENCE_WINDOW: Duration = Duration::from_secs(1);

// Packet-path counters. Every transport's readers and writers record into
// these on each packet or batch, so recording must never wait on another
// recorder or on a scrape: each key owns a cell of atomics, and the key map is
// replaced copy-on-write when a new key first appears.
static TRANSPORT_IO: LazyLock<CounterRegistry<TransportIoKey, TransportIoCell>> =
    LazyLock::new(CounterRegistry::default);
static TRANSPORT_IO_FRAMES: LazyLock<CounterRegistry<TransportIoFrameKey, AtomicU64>> =
    LazyLock::new(CounterRegistry::default);
// `None` is the overflow bucket after the fixed peer cardinality cap.
static QUIC_LANES: LazyLock<CounterRegistry<Option<NodeIdentifier>, QuicLaneCells>> =
    LazyLock::new(CounterRegistry::default);
static QUIC_DATAGRAM_DROPS: [AtomicU64; QUIC_DATAGRAM_DROP_REASON_COUNT] =
    [const { AtomicU64::new(0) }; QUIC_DATAGRAM_DROP_REASON_COUNT];
static QUIC_PROTOCOL_EVENTS: [[[AtomicU64; QUIC_PROTOCOL_RESULT_COUNT];
    QUIC_PROTOCOL_VERSION_COUNT]; QUIC_PROTOCOL_STAGE_COUNT] = [const {
    [const { [const { AtomicU64::new(0) }; QUIC_PROTOCOL_RESULT_COUNT] };
        QUIC_PROTOCOL_VERSION_COUNT]
}; QUIC_PROTOCOL_STAGE_COUNT];
static QUIC_PROTOCOL_ERRORS: [AtomicU64; QUIC_PROTOCOL_ERROR_REASON_COUNT] =
    [const { AtomicU64::new(0) }; QUIC_PROTOCOL_ERROR_REASON_COUNT];

/// Counter cells keyed by a bounded label set. Recording an existing key is
/// lock-free: one atomic map load, a lookup, and atomic adds on the cell. A
/// new key copies the map under `insert`, which only new keys contend on.
/// Snapshots load the current map and read the atomics without blocking
/// recorders. Nothing here can be poisoned.
struct CounterRegistry<K, C> {
    cells: ArcSwap<HashMap<K, Arc<C>>>,
    insert: Mutex<()>,
}

impl<K, C> Default for CounterRegistry<K, C> {
    fn default() -> Self {
        Self {
            cells: ArcSwap::from_pointee(HashMap::new()),
            insert: Mutex::new(()),
        }
    }
}

impl<K: Copy + Eq + Hash, C: Default> CounterRegistry<K, C> {
    fn record(&self, key: K, update: impl FnOnce(&C)) {
        if let Some(cell) = self.cells.load().get(&key) {
            update(cell);
            return;
        }
        update(&self.insert_cell(key, |_| key));
    }

    /// Insert `key`'s cell, or the cell of the key `admit` maps it to given
    /// the current map (used to fold keys past a cardinality cap into an
    /// overflow key).
    fn insert_cell(&self, key: K, admit: impl FnOnce(&HashMap<K, Arc<C>>) -> K) -> Arc<C> {
        let _insert = self.insert.lock();
        let current = self.cells.load_full();
        if let Some(cell) = current.get(&key) {
            return cell.clone();
        }
        let key = admit(&current);
        if let Some(cell) = current.get(&key) {
            return cell.clone();
        }
        let cell = Arc::new(C::default());
        let mut next = HashMap::clone(&current);
        next.insert(key, cell.clone());
        self.cells.store(Arc::new(next));
        cell
    }

    fn snapshot(&self) -> Arc<HashMap<K, Arc<C>>> {
        self.cells.load_full()
    }
}

static TRANSPORT_PIPELINE_STAGE_EVENTS: [[AtomicU64; TRANSPORT_PIPELINE_STAGE_COUNT];
    TRANSPORT_KIND_COUNT] =
    [const { [const { AtomicU64::new(0) }; TRANSPORT_PIPELINE_STAGE_COUNT] }; TRANSPORT_KIND_COUNT];
static DELIVERY_PATH_SELECTIONS: [AtomicU64; DELIVERY_PATH_COUNT] =
    [const { AtomicU64::new(0) }; DELIVERY_PATH_COUNT];
static TRANSPORT_PIPELINE_STAGE_DURATION_TOTAL_US: [[AtomicU64; TRANSPORT_PIPELINE_STAGE_COUNT];
    TRANSPORT_KIND_COUNT] =
    [const { [const { AtomicU64::new(0) }; TRANSPORT_PIPELINE_STAGE_COUNT] }; TRANSPORT_KIND_COUNT];
static TRANSPORT_PIPELINE_STAGE_DURATION_BUCKETS: [[[AtomicU64;
    TRANSPORT_PIPELINE_DURATION_BUCKETS_US.len()];
    TRANSPORT_PIPELINE_STAGE_COUNT];
    TRANSPORT_KIND_COUNT] = [const {
    [const { [const { AtomicU64::new(0) }; TRANSPORT_PIPELINE_DURATION_BUCKETS_US.len()] };
        TRANSPORT_PIPELINE_STAGE_COUNT]
}; TRANSPORT_KIND_COUNT];

/// A physical QUIC v2 delivery lane. The set is deliberately closed so metric
/// labels cannot grow from untrusted wire values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicDeliveryLane {
    Control,
    HighPriority,
    Regular,
    Datagram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPathSelectionSnapshot {
    path: DeliveryPath,
    selections: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DatagramPathHealthState {
    Probing,
    Healthy,
    Suspect,
    Blocked,
}

impl DatagramPathHealthState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Probing => "probing",
            Self::Healthy => "healthy",
            Self::Suspect => "suspect",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DatagramPathHealthReason {
    InsufficientSamples,
    WithinThreshold,
    MeasuredLoss,
    ProbeFailures,
    AddressFailures,
    LaneOutcomeFailures,
    HardLoss,
    Recovered,
}

impl DatagramPathHealthReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::InsufficientSamples => "insufficient_samples",
            Self::WithinThreshold => "within_threshold",
            Self::MeasuredLoss => "measured_loss",
            Self::ProbeFailures => "probe_failures",
            Self::AddressFailures => "address_failures",
            Self::LaneOutcomeFailures => "lane_outcome_failures",
            Self::HardLoss => "hard_loss",
            Self::Recovered => "recovered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatagramPathHealthSnapshot {
    peer: NodeIdentifier,
    path: DeliveryPath,
    state: DatagramPathHealthState,
    reason: DatagramPathHealthReason,
    effective_loss_ppm: Option<u32>,
    path_health_score_ppm: Option<u32>,
    loss_samples: u64,
    transitions: u64,
    state_age: Duration,
    observation_age: Duration,
    scored_generation: Option<u64>,
    diagnostic_generation: Option<u64>,
    diagnostic_observation_age: Option<Duration>,
    sample_confidence_ppm: u32,
    enqueue_accepted: u64,
    enqueue_rejected: u64,
    too_large: u64,
    pressure: u64,
    outcome_successes: u64,
    outcome_failures: u64,
    ingress_validated: u64,
    ingress_rejected: u64,
    ingress_read_failures: u64,
    consecutive_bad_windows: u32,
    recovery_healthy_age: Duration,
    recovery_required: bool,
}

impl DatagramPathHealthSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        peer: NodeIdentifier,
        path: DeliveryPath,
        state: DatagramPathHealthState,
        reason: DatagramPathHealthReason,
        effective_loss_ppm: Option<u32>,
        path_health_score_ppm: Option<u32>,
        loss_samples: u64,
        transitions: u64,
        state_age: Duration,
        observation_age: Duration,
        scored_generation: Option<u64>,
        diagnostic_generation: Option<u64>,
        diagnostic_observation_age: Option<Duration>,
        sample_confidence_ppm: u32,
        enqueue_accepted: u64,
        enqueue_rejected: u64,
        too_large: u64,
        pressure: u64,
        outcome_successes: u64,
        outcome_failures: u64,
        ingress_validated: u64,
        ingress_rejected: u64,
        ingress_read_failures: u64,
        consecutive_bad_windows: u32,
        recovery_healthy_age: Duration,
        recovery_required: bool,
    ) -> Self {
        Self {
            peer,
            path,
            state,
            reason,
            effective_loss_ppm,
            path_health_score_ppm,
            loss_samples,
            transitions,
            state_age,
            observation_age,
            scored_generation,
            diagnostic_generation,
            diagnostic_observation_age,
            sample_confidence_ppm,
            enqueue_accepted,
            enqueue_rejected,
            too_large,
            pressure,
            outcome_successes,
            outcome_failures,
            ingress_validated,
            ingress_rejected,
            ingress_read_failures,
            consecutive_bad_windows,
            recovery_healthy_age,
            recovery_required,
        }
    }

    pub fn peer(self) -> NodeIdentifier {
        self.peer
    }
    pub fn path(self) -> DeliveryPath {
        self.path
    }
    pub fn state(self) -> DatagramPathHealthState {
        self.state
    }
    pub fn reason(self) -> DatagramPathHealthReason {
        self.reason
    }
    pub fn effective_loss_ppm(self) -> Option<u32> {
        self.effective_loss_ppm
    }
    pub fn path_health_score_ppm(self) -> Option<u32> {
        self.path_health_score_ppm
    }
    pub fn loss_samples(self) -> u64 {
        self.loss_samples
    }
    pub fn transitions(self) -> u64 {
        self.transitions
    }
    pub fn state_age(self) -> Duration {
        self.state_age
    }
    pub fn observation_age(self) -> Duration {
        self.observation_age
    }
    pub fn scored_generation(self) -> Option<u64> {
        self.scored_generation
    }
    pub fn diagnostic_generation(self) -> Option<u64> {
        self.diagnostic_generation
    }
    pub fn diagnostic_observation_age(self) -> Option<Duration> {
        self.diagnostic_observation_age
    }
    pub fn sample_confidence_ppm(self) -> u32 {
        self.sample_confidence_ppm
    }
    pub fn enqueue_accepted(self) -> u64 {
        self.enqueue_accepted
    }
    pub fn enqueue_rejected(self) -> u64 {
        self.enqueue_rejected
    }
    pub fn too_large(self) -> u64 {
        self.too_large
    }
    pub fn pressure(self) -> u64 {
        self.pressure
    }
    pub fn outcome_successes(self) -> u64 {
        self.outcome_successes
    }
    pub fn outcome_failures(self) -> u64 {
        self.outcome_failures
    }
    pub fn ingress_validated(self) -> u64 {
        self.ingress_validated
    }
    pub fn ingress_rejected(self) -> u64 {
        self.ingress_rejected
    }
    pub fn ingress_read_failures(self) -> u64 {
        self.ingress_read_failures
    }
    pub fn consecutive_bad_windows(self) -> u32 {
        self.consecutive_bad_windows
    }
    pub fn recovery_healthy_age(self) -> Duration {
        self.recovery_healthy_age
    }
    pub fn recovery_required(self) -> bool {
        self.recovery_required
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DatagramPathEvidenceEvent {
    EnqueueAccepted,
    EnqueueRejected,
    TooLarge,
    Pressure,
    OutcomeSuccess,
    OutcomeFailure,
    IngressValidated,
    IngressRejected,
    IngressReadFailure,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DatagramPathEvidenceSnapshot {
    generation: u64,
    enqueue_accepted: u64,
    enqueue_rejected: u64,
    too_large: u64,
    pressure: u64,
    outcome_successes: u64,
    outcome_failures: u64,
    ingress_validated: u64,
    ingress_rejected: u64,
    ingress_read_failures: u64,
    completed_at: Option<Instant>,
}

impl DatagramPathEvidenceSnapshot {
    #[cfg(test)]
    pub(crate) fn for_test(
        generation: u64,
        outcome_successes: u64,
        outcome_failures: u64,
        completed_at: Instant,
    ) -> Self {
        Self {
            generation,
            outcome_successes,
            outcome_failures,
            completed_at: Some(completed_at),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn diagnostic_for_test(
        generation: u64,
        too_large: u64,
        pressure: u64,
        ingress_validated: u64,
        completed_at: Instant,
    ) -> Self {
        Self {
            generation,
            too_large,
            pressure,
            ingress_validated,
            completed_at: Some(completed_at),
            ..Self::default()
        }
    }

    pub(crate) fn generation(self) -> u64 {
        self.generation
    }
    pub(crate) fn samples(self) -> u64 {
        self.enqueue_accepted
            .saturating_add(self.enqueue_rejected)
            .max(self.outcome_successes.saturating_add(self.outcome_failures))
    }
    pub(crate) fn failure_ppm(self) -> u32 {
        let enqueue_ppm = loss_ppm(
            self.enqueue_rejected,
            self.enqueue_accepted.saturating_add(self.enqueue_rejected),
        );
        let outcome_ppm = loss_ppm(
            self.outcome_failures,
            self.outcome_successes.saturating_add(self.outcome_failures),
        );
        enqueue_ppm.max(outcome_ppm)
    }
    pub(crate) fn health_score_ppm(self) -> u32 {
        self.failure_ppm()
    }
    pub(crate) fn enqueue_accepted(self) -> u64 {
        self.enqueue_accepted
    }
    pub(crate) fn enqueue_rejected(self) -> u64 {
        self.enqueue_rejected
    }
    pub(crate) fn too_large(self) -> u64 {
        self.too_large
    }
    pub(crate) fn pressure(self) -> u64 {
        self.pressure
    }
    pub(crate) fn outcome_successes(self) -> u64 {
        self.outcome_successes
    }
    pub(crate) fn outcome_failures(self) -> u64 {
        self.outcome_failures
    }
    pub(crate) fn ingress_validated(self) -> u64 {
        self.ingress_validated
    }
    pub(crate) fn ingress_rejected(self) -> u64 {
        self.ingress_rejected
    }
    pub(crate) fn ingress_read_failures(self) -> u64 {
        self.ingress_read_failures
    }
    pub(crate) fn completed_at(self) -> Option<Instant> {
        self.completed_at
    }

    pub(crate) fn has_diagnostics(self) -> bool {
        self.too_large > 0
            || self.pressure > 0
            || self.ingress_validated > 0
            || self.ingress_rejected > 0
            || self.ingress_read_failures > 0
    }
}

impl DeliveryPathSelectionSnapshot {
    pub fn path(self) -> DeliveryPath {
        self.path
    }

    pub fn selections(self) -> u64 {
        self.selections
    }
}

impl QuicDeliveryLane {
    pub fn name(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::HighPriority => "high_priority",
            Self::Regular => "regular",
            Self::Datagram => "datagram",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicDatagramDropReason {
    Expired,
    AppQueueEvicted,
    QuinnBufferPressure,
    TooLarge,
    Unsupported,
    Disabled,
    ConnectionLost,
    Decode,
    Validation,
    NoFit,
}

impl QuicDatagramDropReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::AppQueueEvicted => "app_queue_evicted",
            Self::QuinnBufferPressure => "quinn_buffer_pressure",
            Self::TooLarge => "too_large",
            Self::Unsupported => "unsupported",
            Self::Disabled => "disabled",
            Self::ConnectionLost => "connection_lost",
            Self::Decode => "decode",
            Self::Validation => "validation",
            Self::NoFit => "no_fit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicProtocolStage {
    Negotiation,
    Setup,
}

impl QuicProtocolStage {
    pub fn name(self) -> &'static str {
        match self {
            Self::Negotiation => "negotiation",
            Self::Setup => "setup",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicProtocolVersion {
    S2s1,
    S2s2,
}

impl QuicProtocolVersion {
    pub fn name(self) -> &'static str {
        match self {
            Self::S2s1 => "s2s1",
            Self::S2s2 => "s2s2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicProtocolResult {
    Success,
    Failure,
}

impl QuicProtocolResult {
    pub fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuicProtocolErrorReason {
    InvalidPreface,
    DuplicateLane,
    MissingLane,
    ClassMismatch,
    ServiceMismatch,
    SourceMismatch,
    DestinationMismatch,
}

impl QuicProtocolErrorReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidPreface => "invalid_preface",
            Self::DuplicateLane => "duplicate_lane",
            Self::MissingLane => "missing_lane",
            Self::ClassMismatch => "class_mismatch",
            Self::ServiceMismatch => "service_mismatch",
            Self::SourceMismatch => "source_mismatch",
            Self::DestinationMismatch => "destination_mismatch",
        }
    }
}

#[derive(Debug, Default)]
struct QuicLaneCell {
    frames: AtomicU64,
    bytes: AtomicU64,
}

#[derive(Debug, Default)]
struct QuicLaneCells([[QuicLaneCell; QUIC_DELIVERY_LANE_COUNT]; QUIC_DELIVERY_DIRECTION_COUNT]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicLaneSnapshot {
    peer: Option<NodeIdentifier>,
    direction: TransportIoDirection,
    lane: QuicDeliveryLane,
    frames: u64,
    bytes: u64,
}

impl QuicLaneSnapshot {
    /// Returns `None` for the bounded overflow bucket.
    pub fn peer(self) -> Option<NodeIdentifier> {
        self.peer
    }
    pub fn direction(self) -> TransportIoDirection {
        self.direction
    }
    pub fn lane(self) -> QuicDeliveryLane {
        self.lane
    }
    pub fn frames(self) -> u64 {
        self.frames
    }
    pub fn bytes(self) -> u64 {
        self.bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicDatagramDropSnapshot {
    reason: QuicDatagramDropReason,
    drops: u64,
}

impl QuicDatagramDropSnapshot {
    pub fn reason(self) -> QuicDatagramDropReason {
        self.reason
    }
    pub fn drops(self) -> u64 {
        self.drops
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicProtocolEventSnapshot {
    stage: QuicProtocolStage,
    version: QuicProtocolVersion,
    result: QuicProtocolResult,
    events: u64,
}

impl QuicProtocolEventSnapshot {
    pub fn stage(self) -> QuicProtocolStage {
        self.stage
    }
    pub fn version(self) -> QuicProtocolVersion {
        self.version
    }
    pub fn result(self) -> QuicProtocolResult {
        self.result
    }
    pub fn events(self) -> u64 {
        self.events
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicProtocolErrorSnapshot {
    reason: QuicProtocolErrorReason,
    errors: u64,
}

impl QuicProtocolErrorSnapshot {
    pub fn reason(self) -> QuicProtocolErrorReason {
        self.reason
    }
    pub fn errors(self) -> u64 {
        self.errors
    }
}

/// Record the logical delivery path that accepted an outbound frame.
pub fn record_delivery_path_selection(path: DeliveryPath) {
    DELIVERY_PATH_SELECTIONS[delivery_path_index(path)].fetch_add(1, Ordering::Relaxed);
}

pub fn delivery_path_selection_snapshots() -> Vec<DeliveryPathSelectionSnapshot> {
    DeliveryPath::ALL
        .into_iter()
        .map(|path| DeliveryPathSelectionSnapshot {
            path,
            selections: DELIVERY_PATH_SELECTIONS[delivery_path_index(path)].load(Ordering::Relaxed),
        })
        .collect()
}

/// Record frames accepted by or received from a physical QUIC v2 lane.
pub fn record_quic_lane_delivery(
    peer: NodeIdentifier,
    direction: TransportIoDirection,
    lane: QuicDeliveryLane,
    frames: u64,
    bytes: usize,
) {
    let update = |cells: &QuicLaneCells| {
        let cell = &cells.0[quic_direction_index(direction)][quic_lane_index(lane)];
        cell.frames.fetch_add(frames, Ordering::Relaxed);
        cell.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    };
    if let Some(cells) = QUIC_LANES.cells.load().get(&Some(peer)) {
        update(cells);
        return;
    }
    let cells = QUIC_LANES.insert_cell(Some(peer), |current| {
        let tracked_peers = current.keys().filter(|key| key.is_some()).count();
        (tracked_peers < MAX_TRACKED_QUIC_METRIC_PEERS).then_some(peer)
    });
    update(&cells);
}

pub fn record_quic_datagram_drop(reason: QuicDatagramDropReason) {
    QUIC_DATAGRAM_DROPS[quic_datagram_drop_reason_index(reason)].fetch_add(1, Ordering::Relaxed);
}

pub fn record_quic_protocol_event(
    stage: QuicProtocolStage,
    version: QuicProtocolVersion,
    result: QuicProtocolResult,
) {
    QUIC_PROTOCOL_EVENTS[quic_protocol_stage_index(stage)][quic_protocol_version_index(version)]
        [quic_protocol_result_index(result)]
    .fetch_add(1, Ordering::Relaxed);
}

pub fn record_quic_protocol_error(reason: QuicProtocolErrorReason) {
    QUIC_PROTOCOL_ERRORS[quic_protocol_error_reason_index(reason)].fetch_add(1, Ordering::Relaxed);
}

pub fn quic_lane_snapshots() -> Vec<QuicLaneSnapshot> {
    let lanes = QUIC_LANES.snapshot();
    let mut snapshots = Vec::new();
    for (&peer, cells) in lanes.iter() {
        for direction in [TransportIoDirection::Ingress, TransportIoDirection::Egress] {
            for lane in [
                QuicDeliveryLane::Control,
                QuicDeliveryLane::HighPriority,
                QuicDeliveryLane::Regular,
                QuicDeliveryLane::Datagram,
            ] {
                let cell = &cells.0[quic_direction_index(direction)][quic_lane_index(lane)];
                let frames = cell.frames.load(Ordering::Relaxed);
                let bytes = cell.bytes.load(Ordering::Relaxed);
                if frames != 0 || bytes != 0 {
                    snapshots.push(QuicLaneSnapshot {
                        peer,
                        direction,
                        lane,
                        frames,
                        bytes,
                    });
                }
            }
        }
    }
    snapshots.sort_by_key(|snapshot| {
        (
            snapshot.peer,
            quic_direction_index(snapshot.direction),
            quic_lane_index(snapshot.lane),
        )
    });
    snapshots
}

pub fn quic_datagram_drop_snapshots() -> Vec<QuicDatagramDropSnapshot> {
    QUIC_DATAGRAM_DROP_REASONS
        .into_iter()
        .enumerate()
        .map(|(index, reason)| QuicDatagramDropSnapshot {
            reason,
            drops: QUIC_DATAGRAM_DROPS[index].load(Ordering::Relaxed),
        })
        .collect()
}

pub fn quic_protocol_event_snapshots() -> Vec<QuicProtocolEventSnapshot> {
    let mut snapshots = Vec::new();
    for stage in [QuicProtocolStage::Negotiation, QuicProtocolStage::Setup] {
        for version in [QuicProtocolVersion::S2s1, QuicProtocolVersion::S2s2] {
            for result in [QuicProtocolResult::Success, QuicProtocolResult::Failure] {
                snapshots.push(QuicProtocolEventSnapshot {
                    stage,
                    version,
                    result,
                    events: QUIC_PROTOCOL_EVENTS[quic_protocol_stage_index(stage)]
                        [quic_protocol_version_index(version)][quic_protocol_result_index(result)]
                    .load(Ordering::Relaxed),
                });
            }
        }
    }
    snapshots
}

pub fn quic_protocol_error_snapshots() -> Vec<QuicProtocolErrorSnapshot> {
    QUIC_PROTOCOL_ERROR_REASONS
        .into_iter()
        .enumerate()
        .map(|(index, reason)| QuicProtocolErrorSnapshot {
            reason,
            errors: QUIC_PROTOCOL_ERRORS[index].load(Ordering::Relaxed),
        })
        .collect()
}

const QUIC_DATAGRAM_DROP_REASONS: [QuicDatagramDropReason; QUIC_DATAGRAM_DROP_REASON_COUNT] = [
    QuicDatagramDropReason::Expired,
    QuicDatagramDropReason::AppQueueEvicted,
    QuicDatagramDropReason::QuinnBufferPressure,
    QuicDatagramDropReason::TooLarge,
    QuicDatagramDropReason::Unsupported,
    QuicDatagramDropReason::Disabled,
    QuicDatagramDropReason::ConnectionLost,
    QuicDatagramDropReason::Decode,
    QuicDatagramDropReason::Validation,
    QuicDatagramDropReason::NoFit,
];
const QUIC_PROTOCOL_ERROR_REASONS: [QuicProtocolErrorReason; QUIC_PROTOCOL_ERROR_REASON_COUNT] = [
    QuicProtocolErrorReason::InvalidPreface,
    QuicProtocolErrorReason::DuplicateLane,
    QuicProtocolErrorReason::MissingLane,
    QuicProtocolErrorReason::ClassMismatch,
    QuicProtocolErrorReason::ServiceMismatch,
    QuicProtocolErrorReason::SourceMismatch,
    QuicProtocolErrorReason::DestinationMismatch,
];

fn quic_direction_index(direction: TransportIoDirection) -> usize {
    match direction {
        TransportIoDirection::Ingress => 0,
        TransportIoDirection::Egress => 1,
    }
}
fn quic_lane_index(lane: QuicDeliveryLane) -> usize {
    match lane {
        QuicDeliveryLane::Control => 0,
        QuicDeliveryLane::HighPriority => 1,
        QuicDeliveryLane::Regular => 2,
        QuicDeliveryLane::Datagram => 3,
    }
}

fn delivery_path_index(path: DeliveryPath) -> usize {
    match path {
        DeliveryPath::UdpDatagram => 0,
        DeliveryPath::QuicDatagram => 1,
        DeliveryPath::TcpStream => 2,
        DeliveryPath::KcpStream => 3,
        DeliveryPath::QuicStream => 4,
    }
}
fn quic_datagram_drop_reason_index(reason: QuicDatagramDropReason) -> usize {
    match reason {
        QuicDatagramDropReason::Expired => 0,
        QuicDatagramDropReason::AppQueueEvicted => 1,
        QuicDatagramDropReason::QuinnBufferPressure => 2,
        QuicDatagramDropReason::TooLarge => 3,
        QuicDatagramDropReason::Unsupported => 4,
        QuicDatagramDropReason::Disabled => 5,
        QuicDatagramDropReason::ConnectionLost => 6,
        QuicDatagramDropReason::Decode => 7,
        QuicDatagramDropReason::Validation => 8,
        QuicDatagramDropReason::NoFit => 9,
    }
}
fn quic_protocol_stage_index(stage: QuicProtocolStage) -> usize {
    match stage {
        QuicProtocolStage::Negotiation => 0,
        QuicProtocolStage::Setup => 1,
    }
}
fn quic_protocol_version_index(version: QuicProtocolVersion) -> usize {
    match version {
        QuicProtocolVersion::S2s1 => 0,
        QuicProtocolVersion::S2s2 => 1,
    }
}
fn quic_protocol_result_index(result: QuicProtocolResult) -> usize {
    match result {
        QuicProtocolResult::Success => 0,
        QuicProtocolResult::Failure => 1,
    }
}
fn quic_protocol_error_reason_index(reason: QuicProtocolErrorReason) -> usize {
    match reason {
        QuicProtocolErrorReason::InvalidPreface => 0,
        QuicProtocolErrorReason::DuplicateLane => 1,
        QuicProtocolErrorReason::MissingLane => 2,
        QuicProtocolErrorReason::ClassMismatch => 3,
        QuicProtocolErrorReason::ServiceMismatch => 4,
        QuicProtocolErrorReason::SourceMismatch => 5,
        QuicProtocolErrorReason::DestinationMismatch => 6,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportPipelineStage {
    FrameEncode,
    FrameDecode,
    L1Compress,
    L1Decompress,
    UdpEncrypt,
    UdpDecrypt,
    StreamWrite,
    SocketWrite,
}

impl TransportPipelineStage {
    pub fn name(self) -> &'static str {
        match self {
            Self::FrameEncode => "frame_encode",
            Self::FrameDecode => "frame_decode",
            Self::L1Compress => "l1_compress",
            Self::L1Decompress => "l1_decompress",
            Self::UdpEncrypt => "udp_encrypt",
            Self::UdpDecrypt => "udp_decrypt",
            Self::StreamWrite => "stream_write",
            Self::SocketWrite => "socket_write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportPipelineStageSnapshot {
    transport: TransportKind,
    stage: TransportPipelineStage,
    events: u64,
    duration_us: u64,
    buckets: [u64; TRANSPORT_PIPELINE_DURATION_BUCKETS_US.len()],
}

impl TransportPipelineStageSnapshot {
    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    pub fn stage(&self) -> TransportPipelineStage {
        self.stage
    }

    pub fn events(&self) -> u64 {
        self.events
    }

    pub fn duration_us(&self) -> u64 {
        self.duration_us
    }

    pub fn buckets(&self) -> [(&'static str, u64); TRANSPORT_PIPELINE_DURATION_BUCKETS_US.len()] {
        std::array::from_fn(|index| {
            (
                TRANSPORT_PIPELINE_DURATION_BUCKETS_US[index].0,
                self.buckets[index],
            )
        })
    }
}

pub fn record_transport_pipeline_stage(
    transport: TransportKind,
    stage: TransportPipelineStage,
    duration: Duration,
) {
    let transport_index = transport_pipeline_kind_index(transport);
    let stage_index = transport_pipeline_stage_index(stage);
    let duration_us = duration.as_micros().min(u64::MAX as u128) as u64;
    TRANSPORT_PIPELINE_STAGE_EVENTS[transport_index][stage_index].fetch_add(1, Ordering::Relaxed);
    TRANSPORT_PIPELINE_STAGE_DURATION_TOTAL_US[transport_index][stage_index]
        .fetch_add(duration_us, Ordering::Relaxed);
    if let Some((bucket_index, _)) = TRANSPORT_PIPELINE_DURATION_BUCKETS_US
        .iter()
        .enumerate()
        .find(|(_, (_, upper_bound))| duration_us <= *upper_bound)
    {
        TRANSPORT_PIPELINE_STAGE_DURATION_BUCKETS[transport_index][stage_index][bucket_index]
            .fetch_add(1, Ordering::Relaxed);
    }
}

pub fn transport_pipeline_stage_snapshots() -> Vec<TransportPipelineStageSnapshot> {
    let mut out = Vec::new();
    for transport in TRANSPORT_KINDS {
        for stage in TRANSPORT_PIPELINE_STAGES {
            let transport_index = transport_pipeline_kind_index(transport);
            let stage_index = transport_pipeline_stage_index(stage);
            out.push(TransportPipelineStageSnapshot {
                transport,
                stage,
                events: TRANSPORT_PIPELINE_STAGE_EVENTS[transport_index][stage_index]
                    .load(Ordering::Relaxed),
                duration_us: TRANSPORT_PIPELINE_STAGE_DURATION_TOTAL_US[transport_index]
                    [stage_index]
                    .load(Ordering::Relaxed),
                buckets: std::array::from_fn(|bucket_index| {
                    TRANSPORT_PIPELINE_STAGE_DURATION_BUCKETS[transport_index][stage_index]
                        [bucket_index]
                        .load(Ordering::Relaxed)
                }),
            });
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportIoDirection {
    Ingress,
    Egress,
}

impl TransportIoDirection {
    pub fn name(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportIoPressureResult {
    WouldBlock,
    Partial,
    Timeout,
    Error,
}

impl TransportIoPressureResult {
    pub fn name(self) -> &'static str {
        match self {
            Self::WouldBlock => "would_block",
            Self::Partial => "partial",
            Self::Timeout => "timeout",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TransportIoKey {
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TransportIoFrameKey {
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    class: MessageClass,
}

#[derive(Debug, Default)]
struct TransportIoCell {
    batches: AtomicU64,
    bytes: AtomicU64,
    batch_size_buckets: [AtomicU64; TRANSPORT_IO_BATCH_SIZE_BUCKETS.len()],
    pressure: [AtomicU64; TRANSPORT_IO_PRESSURE_RESULT_COUNT],
}

const TRANSPORT_IO_PRESSURE_RESULT_COUNT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportIoSnapshot {
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    batches: u64,
    bytes: u64,
    batch_size_buckets: [u64; TRANSPORT_IO_BATCH_SIZE_BUCKETS.len()],
    pressure: [u64; TRANSPORT_IO_PRESSURE_RESULT_COUNT],
}

impl TransportIoSnapshot {
    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    pub fn direction(&self) -> TransportIoDirection {
        self.direction
    }

    pub fn batches(&self) -> u64 {
        self.batches
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn batch_size_buckets(
        &self,
    ) -> [(&'static str, u64); TRANSPORT_IO_BATCH_SIZE_BUCKETS.len()] {
        std::array::from_fn(|index| {
            (
                TRANSPORT_IO_BATCH_SIZE_BUCKETS[index].0,
                self.batch_size_buckets[index],
            )
        })
    }

    pub fn pressure(
        &self,
    ) -> [(TransportIoPressureResult, u64); TRANSPORT_IO_PRESSURE_RESULT_COUNT] {
        std::array::from_fn(|index| (transport_io_pressure_result(index), self.pressure[index]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportIoFrameSnapshot {
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    class: MessageClass,
    frames: u64,
}

impl TransportIoFrameSnapshot {
    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    pub fn direction(&self) -> TransportIoDirection {
        self.direction
    }

    pub fn class(&self) -> MessageClass {
        self.class
    }

    pub fn frames(&self) -> u64 {
        self.frames
    }
}

pub fn record_transport_io_batch(
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    frames: usize,
    bytes: usize,
) {
    if frames == 0 && bytes == 0 {
        return;
    }
    let bucket_index = TRANSPORT_IO_BATCH_SIZE_BUCKETS
        .iter()
        .position(|(_, upper_bound)| frames as u64 <= *upper_bound);
    let key = TransportIoKey {
        peer,
        transport,
        direction,
    };
    TRANSPORT_IO.record(key, |cell| {
        cell.batches.fetch_add(1, Ordering::Relaxed);
        cell.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(bucket_index) = bucket_index {
            cell.batch_size_buckets[bucket_index].fetch_add(1, Ordering::Relaxed);
        }
    });
}

pub fn record_transport_io_frames(
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    class: MessageClass,
    frames: usize,
) {
    if frames == 0 {
        return;
    }
    let key = TransportIoFrameKey {
        peer,
        transport,
        direction,
        class,
    };
    TRANSPORT_IO_FRAMES.record(key, |cell| {
        cell.fetch_add(frames as u64, Ordering::Relaxed);
    });
}

pub fn record_transport_io_pressure(
    peer: NodeIdentifier,
    transport: TransportKind,
    direction: TransportIoDirection,
    result: TransportIoPressureResult,
    events: u64,
) {
    if events == 0 {
        return;
    }
    let key = TransportIoKey {
        peer,
        transport,
        direction,
    };
    TRANSPORT_IO.record(key, |cell| {
        cell.pressure[transport_io_pressure_result_index(result)]
            .fetch_add(events, Ordering::Relaxed);
    });
}

pub fn transport_io_snapshots() -> Vec<TransportIoSnapshot> {
    collect_transport_io_snapshots(|| {})
}

/// `during` runs while the snapshot is being collected — a seam for tests
/// that check recorders are not blocked by a scrape.
fn collect_transport_io_snapshots(during: impl FnOnce()) -> Vec<TransportIoSnapshot> {
    let cells = TRANSPORT_IO.snapshot();
    during();
    let mut out = cells
        .iter()
        .map(|(key, cell)| TransportIoSnapshot {
            peer: key.peer,
            transport: key.transport,
            direction: key.direction,
            batches: cell.batches.load(Ordering::Relaxed),
            bytes: cell.bytes.load(Ordering::Relaxed),
            batch_size_buckets: std::array::from_fn(|index| {
                cell.batch_size_buckets[index].load(Ordering::Relaxed)
            }),
            pressure: std::array::from_fn(|index| cell.pressure[index].load(Ordering::Relaxed)),
        })
        .collect::<Vec<_>>();
    out.sort_by_key(|snapshot| {
        (
            snapshot.peer,
            transport_pipeline_kind_index(snapshot.transport),
            match snapshot.direction {
                TransportIoDirection::Ingress => 0u8,
                TransportIoDirection::Egress => 1u8,
            },
        )
    });
    out
}

pub fn transport_io_frame_snapshots() -> Vec<TransportIoFrameSnapshot> {
    let cells = TRANSPORT_IO_FRAMES.snapshot();
    let mut out = cells
        .iter()
        .map(|(key, frames)| TransportIoFrameSnapshot {
            peer: key.peer,
            transport: key.transport,
            direction: key.direction,
            class: key.class,
            frames: frames.load(Ordering::Relaxed),
        })
        .collect::<Vec<_>>();
    out.sort_by_key(|snapshot| {
        (
            snapshot.peer,
            transport_pipeline_kind_index(snapshot.transport),
            match snapshot.direction {
                TransportIoDirection::Ingress => 0u8,
                TransportIoDirection::Egress => 1u8,
            },
            message_class_index(snapshot.class),
        )
    });
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStatusSnapshot {
    high_depth: usize,
    depth: usize,
    capacity: usize,
    samples: u64,
    full_samples: u64,
}

impl QueueStatusSnapshot {
    pub(crate) fn new(
        high_depth: usize,
        depth: usize,
        capacity: usize,
        samples: u64,
        full_samples: u64,
    ) -> Self {
        Self {
            high_depth,
            depth,
            capacity,
            samples,
            full_samples,
        }
    }

    pub(crate) fn with_current(self, depth: usize, capacity: usize) -> Self {
        Self {
            high_depth: self.high_depth.max(depth),
            depth,
            capacity,
            samples: self.samples,
            full_samples: self.full_samples,
        }
    }

    pub fn high_depth(&self) -> usize {
        self.high_depth
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    pub fn full_samples(&self) -> u64 {
        self.full_samples
    }
}

#[derive(Debug)]
pub(crate) struct QueueWatermark {
    high_depth: usize,
    last_depth: usize,
    capacity: usize,
    samples: u64,
    full_samples: u64,
    last_report: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QueueWatermarkReport {
    status: QueueStatusSnapshot,
    interval: Duration,
}

impl QueueWatermarkReport {
    pub(crate) fn status(&self) -> QueueStatusSnapshot {
        self.status
    }

    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }
}

impl QueueWatermark {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            high_depth: 0,
            last_depth: 0,
            capacity: 0,
            samples: 0,
            full_samples: 0,
            last_report: now,
        }
    }

    pub(crate) fn record(
        &mut self,
        now: Instant,
        depth: usize,
        capacity: usize,
        is_full: bool,
    ) -> Option<QueueWatermarkReport> {
        self.high_depth = self.high_depth.max(depth);
        self.last_depth = depth;
        self.capacity = capacity;
        self.samples = self.samples.saturating_add(1);
        if is_full {
            self.full_samples = self.full_samples.saturating_add(1);
        }

        let interval = now.duration_since(self.last_report);
        if interval < QUEUE_WATERMARK_LOG_INTERVAL {
            return None;
        }

        let report = QueueWatermarkReport {
            status: self.snapshot(),
            interval,
        };
        self.high_depth = 0;
        self.last_depth = depth;
        self.capacity = capacity;
        self.samples = 0;
        self.full_samples = 0;
        self.last_report = now;
        Some(report)
    }

    pub(crate) fn snapshot(&self) -> QueueStatusSnapshot {
        QueueStatusSnapshot::new(
            self.high_depth,
            self.last_depth,
            self.capacity,
            self.samples,
            self.full_samples,
        )
    }

    pub(crate) fn snapshot_at(&self, now: Instant) -> QueueStatusSnapshot {
        if now.duration_since(self.last_report) >= QUEUE_WATERMARK_LOG_INTERVAL {
            return QueueStatusSnapshot::default();
        }
        self.snapshot()
    }
}

pub fn apply_packet_loss_penalty(cost: f64, packet_loss_ppm: u32) -> f64 {
    let success = 1.0 - (packet_loss_ppm.min(999_999) as f64 / MAX_PACKET_LOSS_PPM as f64);
    (cost / success.max(0.001)).max(1.0)
}

pub fn conversational_effective_delay_us(rtt_us: f64, jitter_us: f64) -> u64 {
    let one_way_ms = rtt_us.max(1.0) / 2_000.0;
    let jitter_ms = jitter_us.max(0.0) / 1_000.0;
    let jitter_buffer_ms =
        E_MODEL_JITTER_BUFFER_FLOOR_MS.max(jitter_ms * E_MODEL_JITTER_BUFFER_MULTIPLIER);
    ((one_way_ms + jitter_buffer_ms) * 1_000.0).ceil() as u64
}

pub fn conversational_impairment(
    rtt_us: f64,
    jitter_us: f64,
    throughput_bytes_per_sec: f64,
    packet_loss_ppm: u32,
) -> f64 {
    let delay_ms = conversational_effective_delay_us(rtt_us, jitter_us) as f64 / 1_000.0;
    let delay_impairment = 0.024 * delay_ms
        + if delay_ms > E_MODEL_DELAY_KNEE_MS {
            0.11 * (delay_ms - E_MODEL_DELAY_KNEE_MS)
        } else {
            0.0
        };

    let jitter_ms = jitter_us.max(0.0) / 1_000.0;
    let jitter_impairment = ((jitter_ms - E_MODEL_JITTER_IMPAIRMENT_FREE_MS).max(0.0)
        * E_MODEL_JITTER_IMPAIRMENT_PER_MS)
        .min(15.0);

    let loss_pct = (packet_loss_ppm as f64 / 10_000.0).clamp(0.0, 100.0);
    let loss_impairment = if loss_pct <= 0.0 {
        0.0
    } else {
        (95.0 * loss_pct * E_MODEL_BURST_RATIO) / (loss_pct + E_MODEL_PACKET_LOSS_ROBUSTNESS)
    };

    let throughput = throughput_bytes_per_sec.max(1.0);
    let throughput_impairment = if throughput >= E_MODEL_REFERENCE_THROUGHPUT_BYTES_PER_SEC {
        0.0
    } else {
        (E_MODEL_REFERENCE_THROUGHPUT_BYTES_PER_SEC / throughput).log2()
            * E_MODEL_THROUGHPUT_IMPAIRMENT_PER_LOG2
    }
    .clamp(0.0, E_MODEL_MAX_THROUGHPUT_IMPAIRMENT);

    delay_impairment + jitter_impairment + loss_impairment + throughput_impairment
}

pub fn conversational_quality_score(
    rtt_us: f64,
    jitter_us: f64,
    throughput_bytes_per_sec: f64,
    packet_loss_ppm: u32,
) -> f64 {
    (E_MODEL_R0
        - conversational_impairment(rtt_us, jitter_us, throughput_bytes_per_sec, packet_loss_ppm))
    .clamp(0.0, 100.0)
}

/// EWMA smoothing coefficients for [`PeerMetrics`]. Values are configured
/// in [`super::config::TransportConfig`]; the [`Default`] impl mirrors
/// the historical hard-coded constants.
#[derive(Debug, Clone, Copy)]
pub struct MetricsTuning {
    /// Smoothing coefficient for the latency EWMA.
    pub latency_alpha: f64,
    /// Smoothing coefficient for the jitter EWMA (RFC 3550 uses 1/16).
    pub jitter_alpha: f64,
    /// Smoothing coefficient for the long-term packet-loss EWMA.
    pub packet_loss_alpha: f64,
}

impl Default for MetricsTuning {
    fn default() -> Self {
        Self {
            latency_alpha: 0.2,
            jitter_alpha: 1.0 / 16.0,
            packet_loss_alpha: DEFAULT_PACKET_LOSS_EWMA_ALPHA,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KcpRuntimeMetricsSnapshot {
    closed: bool,
    pending_sender: bool,
    waiting_conv: bool,
    wait_snd: u64,
    snd_wnd: u64,
    rmt_wnd: u64,
    input_queue_drops: u64,
    no_progress_closes: u64,
    last_input_age_ms: Option<u64>,
    outstanding_no_progress_age_ms: Option<u64>,
}

impl KcpRuntimeMetricsSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        closed: bool,
        pending_sender: bool,
        waiting_conv: bool,
        wait_snd: u64,
        snd_wnd: u64,
        rmt_wnd: u64,
        input_queue_drops: u64,
        no_progress_closes: u64,
        last_input_age_ms: Option<u64>,
        outstanding_no_progress_age_ms: Option<u64>,
    ) -> Self {
        Self {
            closed,
            pending_sender,
            waiting_conv,
            wait_snd,
            snd_wnd,
            rmt_wnd,
            input_queue_drops,
            no_progress_closes,
            last_input_age_ms,
            outstanding_no_progress_age_ms,
        }
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    pub fn pending_sender(&self) -> bool {
        self.pending_sender
    }

    pub fn waiting_conv(&self) -> bool {
        self.waiting_conv
    }

    pub fn wait_snd(&self) -> u64 {
        self.wait_snd
    }

    pub fn snd_wnd(&self) -> u64 {
        self.snd_wnd
    }

    pub fn rmt_wnd(&self) -> u64 {
        self.rmt_wnd
    }

    pub fn input_queue_drops(&self) -> u64 {
        self.input_queue_drops
    }

    pub fn no_progress_closes(&self) -> u64 {
        self.no_progress_closes
    }

    pub fn last_input_age_ms(&self) -> Option<u64> {
        self.last_input_age_ms
    }

    pub fn outstanding_no_progress_age_ms(&self) -> Option<u64> {
        self.outstanding_no_progress_age_ms
    }
}

#[derive(Debug, Clone, Default)]
pub struct LinkMetrics {
    /// Smoothed round-trip time in microseconds.
    rtt_us: f64,
    /// Lowest raw RTT sample over the last one to two [`RTT_FLOOR_BUCKET`]s:
    /// the path's propagation delay with empty queues. `None` until a sample
    /// lands, or when no sample arrived for two buckets.
    rtt_baseline_us: Option<f64>,
    /// Smoothed |Δrtt| in microseconds (jitter).
    jitter_us: f64,
    /// Data payload bytes received since the window started.
    recv_bytes: u64,
    /// Data payload bytes sent since the window started.
    sent_bytes: u64,
    /// Encoded transport-frame bytes received since the window started.
    wire_recv_bytes: u64,
    /// Encoded transport-frame bytes sent since the window started.
    wire_sent_bytes: u64,
    /// Original data payload bytes sent through the L1 compression path.
    l1_uncompressed_sent_bytes: u64,
    /// Encoded data payload bytes sent after L1 compression or identity.
    l1_encoded_sent_bytes: u64,
    /// Original data payload bytes received through the L1 compression path.
    l1_uncompressed_recv_bytes: u64,
    /// Encoded data payload bytes received before L1 decompression.
    l1_encoded_recv_bytes: u64,
    /// The wall-clock window over which `recv_bytes` / `sent_bytes` apply.
    window: Duration,
    /// Transport health loss breakdown. The legacy `packet_loss_ppm()` getter
    /// intentionally returns the conservative effective value from this model.
    loss: LossBreakdown,
    samples: u64,
    last_update: Option<Instant>,
    throughput_confidence_ppm: u32,
    unmatched_probe_pongs: u64,
    consecutive_probe_losses: u32,
    kcp_runtime: Option<KcpRuntimeMetricsSnapshot>,
    /// Windowed-max passive delivery rate in bytes/sec over the live sessions
    /// of this transport; 0 = no estimate.
    delivery_rate_bps: u64,
    /// Valid / application-limited delivery samples summed over fresh sessions.
    delivery_valid_samples: u64,
    delivery_app_limited_samples: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LossBreakdown {
    probe_loss_ppm: u32,
    probe_loss_ewma_ppm: u32,
    native_loss_ppm: u32,
    native_loss_ewma_ppm: u32,
    data_health_ppm: u32,
    effective_loss_ppm: u32,
    probe_sample_count: u64,
    lost_probe_sample_count: u64,
    probe_loss_ewma_sample_count: u64,
    native_sample_count: u64,
    native_lost_sample_count: u64,
    data_health_sample_count: u64,
    data_health_failure_count: u64,
    loss_sample_count: u64,
    route_loss_ppm: u32,
    route_has_evidence: bool,
}

impl LossBreakdown {
    fn with_route(mut self, route: RouteLoss) -> Self {
        self.route_loss_ppm = route.loss_ppm;
        self.route_has_evidence = route.has_evidence;
        self
    }

    /// Uncapped, noise-robust route loss (Wilson lower bound).
    pub fn route_loss_ppm(&self) -> u32 {
        self.route_loss_ppm
    }

    /// True when at least one route-loss source met its evidence floor.
    pub fn route_has_evidence(&self) -> bool {
        self.route_has_evidence
    }

    #[allow(clippy::too_many_arguments)]
    fn from_components(
        transport: TransportKind,
        probe_loss_ppm: u32,
        probe_loss_ewma_ppm: u32,
        probe_loss_ewma_sample_count: u64,
        probe_sample_count: u64,
        lost_probe_sample_count: u64,
        native_loss_ppm: u32,
        native_loss_ewma_ppm: u32,
        native_sample_count: u64,
        native_lost_sample_count: u64,
        data_health_ppm: u32,
        data_health_sample_count: u64,
        data_health_failure_count: u64,
    ) -> Self {
        let effective_loss_ppm = effective_loss_ppm(
            transport,
            probe_loss_ppm,
            probe_loss_ewma_ppm,
            probe_loss_ewma_sample_count,
            probe_sample_count,
            native_loss_ppm,
            native_sample_count,
            data_health_ppm,
            data_health_sample_count,
        );
        Self {
            probe_loss_ppm,
            probe_loss_ewma_ppm,
            native_loss_ppm,
            native_loss_ewma_ppm,
            data_health_ppm,
            effective_loss_ppm,
            probe_sample_count,
            lost_probe_sample_count,
            probe_loss_ewma_sample_count,
            native_sample_count,
            native_lost_sample_count,
            data_health_sample_count,
            data_health_failure_count,
            loss_sample_count: probe_sample_count
                .saturating_add(native_sample_count)
                .saturating_add(data_health_sample_count),
            route_loss_ppm: 0,
            route_has_evidence: false,
        }
    }

    pub fn probe_loss_ppm(&self) -> u32 {
        self.probe_loss_ppm
    }

    pub fn probe_loss_ewma_ppm(&self) -> u32 {
        self.probe_loss_ewma_ppm
    }

    pub fn native_loss_ppm(&self) -> u32 {
        self.native_loss_ppm
    }

    pub fn native_loss_ewma_ppm(&self) -> u32 {
        self.native_loss_ewma_ppm
    }

    pub fn data_health_ppm(&self) -> u32 {
        self.data_health_ppm
    }

    pub fn effective_loss_ppm(&self) -> u32 {
        self.effective_loss_ppm
    }

    pub fn probe_sample_count(&self) -> u64 {
        self.probe_sample_count
    }

    pub fn lost_probe_sample_count(&self) -> u64 {
        self.lost_probe_sample_count
    }

    pub fn probe_loss_ewma_sample_count(&self) -> u64 {
        self.probe_loss_ewma_sample_count
    }

    pub fn native_sample_count(&self) -> u64 {
        self.native_sample_count
    }

    pub fn native_lost_sample_count(&self) -> u64 {
        self.native_lost_sample_count
    }

    pub fn data_health_sample_count(&self) -> u64 {
        self.data_health_sample_count
    }

    pub fn data_health_failure_count(&self) -> u64 {
        self.data_health_failure_count
    }

    pub fn loss_sample_count(&self) -> u64 {
        self.loss_sample_count
    }
}

impl LinkMetrics {
    pub fn rtt_us(&self) -> f64 {
        self.rtt_us
    }

    pub fn rtt_baseline_us(&self) -> Option<f64> {
        self.rtt_baseline_us
    }

    /// Queueing delay along the path: how far the smoothed RTT sits above
    /// the empty-queue baseline. Rises with congestion before any loss does.
    /// `None` without both an RTT and a baseline.
    pub fn queueing_delay_us(&self) -> Option<f64> {
        let baseline = self.rtt_baseline_us?;
        (self.rtt_us > 0.0).then(|| (self.rtt_us - baseline).max(0.0))
    }

    pub fn jitter_us(&self) -> f64 {
        self.jitter_us
    }

    pub fn recv_bytes(&self) -> u64 {
        self.recv_bytes
    }

    pub fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    pub fn wire_recv_bytes(&self) -> u64 {
        self.wire_recv_bytes
    }

    pub fn wire_sent_bytes(&self) -> u64 {
        self.wire_sent_bytes
    }

    pub fn l1_uncompressed_sent_bytes(&self) -> u64 {
        self.l1_uncompressed_sent_bytes
    }

    pub fn l1_encoded_sent_bytes(&self) -> u64 {
        self.l1_encoded_sent_bytes
    }

    pub fn l1_uncompressed_recv_bytes(&self) -> u64 {
        self.l1_uncompressed_recv_bytes
    }

    pub fn l1_encoded_recv_bytes(&self) -> u64 {
        self.l1_encoded_recv_bytes
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    pub fn loss_breakdown(&self) -> LossBreakdown {
        self.loss
    }

    pub fn packet_loss_ppm(&self) -> u32 {
        self.effective_packet_loss_ppm()
    }

    pub fn packet_loss_ewma_ppm(&self) -> u32 {
        self.loss.probe_loss_ewma_ppm()
    }

    pub fn effective_packet_loss_ppm(&self) -> u32 {
        self.loss.effective_loss_ppm()
    }

    /// Uncapped route loss; the capped value stays in
    /// `effective_packet_loss_ppm`.
    pub fn route_loss_ppm(&self) -> u32 {
        self.loss.route_loss_ppm()
    }

    /// Sample count for confidence gating of `route_loss_ppm`. Sparse
    /// probe-only evidence that met its floor counts as confident.
    pub fn route_loss_sample_count(&self) -> u64 {
        if self.loss.route_has_evidence() {
            self.loss_sample_count().max(ROUTE_LOSS_CONFIDENT_SAMPLES)
        } else {
            self.loss_sample_count()
        }
    }

    pub fn probe_loss_ppm(&self) -> u32 {
        self.loss.probe_loss_ppm()
    }

    pub fn probe_loss_ewma_ppm(&self) -> u32 {
        self.loss.probe_loss_ewma_ppm()
    }

    pub fn native_loss_ppm(&self) -> u32 {
        self.loss.native_loss_ppm()
    }

    pub fn native_loss_ewma_ppm(&self) -> u32 {
        self.loss.native_loss_ewma_ppm()
    }

    pub fn data_health_ppm(&self) -> u32 {
        self.loss.data_health_ppm()
    }

    pub fn loss_sample_count(&self) -> u64 {
        self.loss.loss_sample_count()
    }

    pub fn native_loss_samples(&self) -> u64 {
        self.loss.native_sample_count()
    }

    pub fn native_lost_samples(&self) -> u64 {
        self.loss.native_lost_sample_count()
    }

    pub fn data_health_samples(&self) -> u64 {
        self.loss.data_health_sample_count()
    }

    pub fn data_health_failures(&self) -> u64 {
        self.loss.data_health_failure_count()
    }

    pub fn probe_packets(&self) -> u64 {
        self.loss.probe_sample_count()
    }

    pub fn lost_probe_packets(&self) -> u64 {
        self.loss.lost_probe_sample_count()
    }

    pub fn unmatched_probe_pongs(&self) -> u64 {
        self.unmatched_probe_pongs
    }

    pub fn consecutive_probe_losses(&self) -> u32 {
        self.consecutive_probe_losses
    }

    pub fn kcp_runtime(&self) -> Option<&KcpRuntimeMetricsSnapshot> {
        self.kcp_runtime.as_ref()
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    pub fn last_update(&self) -> Option<Instant> {
        self.last_update
    }

    /// Approximate average inbound bandwidth in bytes/sec over the current window.
    pub fn recv_bps(&self) -> f64 {
        if self.window.is_zero() {
            return 0.0;
        }
        (self.recv_bytes as f64) / self.window.as_secs_f64()
    }

    /// Approximate average outbound bandwidth in bytes/sec over the current window.
    pub fn sent_bps(&self) -> f64 {
        if self.window.is_zero() {
            return 0.0;
        }
        (self.sent_bytes as f64) / self.window.as_secs_f64()
    }

    pub fn observed_recv_bps(&self) -> f64 {
        self.recv_bps()
    }

    pub fn observed_sent_bps(&self) -> f64 {
        self.sent_bps()
    }

    pub fn throughput_confidence_ppm(&self) -> u32 {
        self.throughput_confidence_ppm
    }

    pub fn wire_recv_bps(&self) -> f64 {
        if self.window.is_zero() {
            return 0.0;
        }
        (self.wire_recv_bytes as f64) / self.window.as_secs_f64()
    }

    pub fn wire_sent_bps(&self) -> f64 {
        if self.window.is_zero() {
            return 0.0;
        }
        (self.wire_sent_bytes as f64) / self.window.as_secs_f64()
    }

    /// Windowed-max delivery rate in bytes/sec measured passively on this
    /// transport while the sender was backlogged; 0 = no estimate.
    pub fn delivery_rate_bps(&self) -> u64 {
        self.delivery_rate_bps
    }

    pub fn delivery_valid_samples(&self) -> u64 {
        self.delivery_valid_samples
    }

    pub fn delivery_app_limited_samples(&self) -> u64 {
        self.delivery_app_limited_samples
    }

    pub fn l1_compression_sent_ratio(&self) -> Option<f64> {
        compression_ratio(self.l1_encoded_sent_bytes, self.l1_uncompressed_sent_bytes)
    }

    pub fn l1_compression_recv_ratio(&self) -> Option<f64> {
        compression_ratio(self.l1_encoded_recv_bytes, self.l1_uncompressed_recv_bytes)
    }

    pub fn l1_compression_total_ratio(&self) -> Option<f64> {
        compression_ratio(
            self.l1_encoded_sent_bytes
                .saturating_add(self.l1_encoded_recv_bytes),
            self.l1_uncompressed_sent_bytes
                .saturating_add(self.l1_uncompressed_recv_bytes),
        )
    }

    /// Passive outbound payload throughput in bytes/sec. This is a lower bound
    /// based only on real application data, not active probes.
    pub fn estimated_throughput_bps(&self) -> f64 {
        self.observed_sent_bps()
    }

    /// E-model-inspired conversational link-quality score. Higher is better.
    /// Packet loss uses the rolling estimate with a lower-weight long-term
    /// EWMA floor so persistent reliability issues still influence ranking.
    ///
    /// Links without RTT samples are left unranked so the dial scheduler can
    /// prefer peers with observed quality.
    pub fn quality_score(&self) -> Option<f64> {
        if self.samples == 0 {
            return None;
        }

        Some(
            conversational_quality_score(
                self.rtt_us,
                self.jitter_us,
                self.estimated_throughput_bps(),
                self.effective_packet_loss_ppm(),
            ) * 1_000.0,
        )
    }

    /// Cost of this link under the sender-selected route metric. Lower is
    /// better. Links without RTT samples are left unranked.
    pub fn routing_cost(&self, _level: ServiceLevel, metric: RoutingMetric) -> Option<f64> {
        if self.samples == 0 {
            return None;
        }

        Some(match metric {
            RoutingMetric::ReliableCost => self.reliable_cost(),
            RoutingMetric::ReliableLowLatencyCost => self.reliable_low_latency_cost(),
            RoutingMetric::BestEffortCost => self.best_effort_cost(),
            RoutingMetric::ConversationalQuality => conversational_impairment(
                self.rtt_us,
                self.jitter_us,
                self.estimated_throughput_bps(),
                self.effective_packet_loss_ppm(),
            ),
        })
    }

    fn best_effort_cost(&self) -> f64 {
        apply_packet_loss_penalty(self.rtt_us.max(1.0), self.effective_packet_loss_ppm())
    }

    fn reliable_low_latency_cost(&self) -> f64 {
        apply_packet_loss_penalty(
            (self.rtt_us + DEFAULT_RLL_JITTER_WEIGHT * self.jitter_us).max(1.0),
            self.effective_packet_loss_ppm(),
        )
    }

    fn reliable_cost(&self) -> f64 {
        let throughput_kbps = (self.estimated_throughput_bps() / 1024.0).max(1.0);
        let penalty = DEFAULT_RELIABLE_THROUGHPUT_PENALTY_US_KBPS / throughput_kbps;
        apply_packet_loss_penalty(
            (self.rtt_us + penalty).max(1.0),
            self.effective_packet_loss_ppm(),
        )
    }
}

fn compression_ratio(encoded_bytes: u64, uncompressed_bytes: u64) -> Option<f64> {
    if uncompressed_bytes == 0 {
        None
    } else {
        Some(encoded_bytes as f64 / uncompressed_bytes as f64)
    }
}

fn probe_effective_loss_ppm(
    transport: TransportKind,
    rolling_ppm: u32,
    ewma_ppm: u32,
    ewma_sample_count: u64,
    rolling_sample_count: u64,
) -> u32 {
    let rolling_effective = if rolling_sample_count >= LOSS_EFFECTIVE_SAMPLE_FLOOR {
        rolling_ppm
    } else {
        0
    };
    let ewma_effective = if ewma_sample_count >= LOSS_EFFECTIVE_SAMPLE_FLOOR {
        capped_weighted_ppm(
            ewma_ppm,
            PACKET_LOSS_EWMA_METRIC_WEIGHT,
            MAX_PACKET_LOSS_PPM,
        )
    } else {
        0
    };
    let raw_effective = rolling_effective.max(ewma_effective);
    if transport.is_stream() {
        capped_weighted_ppm(
            raw_effective,
            STREAM_PROBE_LOSS_METRIC_WEIGHT,
            STREAM_PROBE_LOSS_EFFECTIVE_CAP_PPM,
        )
    } else {
        raw_effective
    }
}

fn capped_weighted_ppm(ppm: u32, weight: f64, cap: u32) -> u32 {
    ((ppm as f64 * weight).round().clamp(0.0, cap as f64)) as u32
}

fn effective_loss_ppm(
    transport: TransportKind,
    probe_loss_ppm: u32,
    probe_loss_ewma_ppm: u32,
    probe_loss_ewma_sample_count: u64,
    probe_sample_count: u64,
    native_loss_ppm: u32,
    native_sample_count: u64,
    data_health_ppm: u32,
    data_health_sample_count: u64,
) -> u32 {
    let probe_effective = probe_effective_loss_ppm(
        transport,
        probe_loss_ppm,
        probe_loss_ewma_ppm,
        probe_loss_ewma_sample_count,
        probe_sample_count,
    );
    let native_effective = if native_sample_count >= LOSS_EFFECTIVE_SAMPLE_FLOOR {
        capped_weighted_ppm(
            native_loss_ppm,
            NATIVE_LOSS_METRIC_WEIGHT,
            NATIVE_LOSS_EFFECTIVE_CAP_PPM,
        )
    } else {
        0
    };
    let data_effective = if data_health_sample_count >= LOSS_EFFECTIVE_SAMPLE_FLOOR {
        capped_weighted_ppm(
            data_health_ppm,
            DATA_HEALTH_METRIC_WEIGHT,
            DATA_HEALTH_EFFECTIVE_CAP_PPM,
        )
    } else {
        0
    };
    probe_effective.max(native_effective).max(data_effective)
}

fn loss_ppm(lost: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    ((lost.min(total) as f64 / total as f64) * MAX_PACKET_LOSS_PPM as f64)
        .round()
        .clamp(0.0, MAX_PACKET_LOSS_PPM as f64) as u32
}

#[derive(Debug)]
struct SlidingCounters {
    bytes: u64,
    window_start: Instant,
    window: Duration,
}

impl SlidingCounters {
    fn new(window: Duration) -> Self {
        Self {
            bytes: 0,
            window_start: Instant::now(),
            window,
        }
    }
    fn record(&mut self, n: u64) {
        self.maybe_roll();
        self.bytes = self.bytes.saturating_add(n);
    }
    fn maybe_roll(&mut self) {
        if self.window_start.elapsed() >= self.window {
            self.bytes = 0;
            self.window_start = Instant::now();
        }
    }
    fn snapshot_at(&self, now: Instant) -> (u64, Duration) {
        let age = now.saturating_duration_since(self.window_start);
        if age >= self.window {
            return (0, age);
        }
        (self.bytes, age)
    }
}

fn throughput_confidence_ppm(
    sent_bytes: u64,
    recv_bytes: u64,
    sent_age: Duration,
    recv_age: Duration,
) -> u32 {
    if sent_bytes == 0 && recv_bytes == 0 {
        return 0;
    }
    let age = sent_age.max(recv_age).as_secs_f64();
    if age <= 0.0 {
        return MAX_PACKET_LOSS_PPM;
    }
    ((age / 1.0).min(1.0) * MAX_PACKET_LOSS_PPM as f64).round() as u32
}

#[derive(Debug)]
struct LossWindow {
    delivered: u64,
    lost: u64,
    window_start: Instant,
    window: Duration,
}

impl LossWindow {
    fn new(window: Duration) -> Self {
        Self {
            delivered: 0,
            lost: 0,
            window_start: Instant::now(),
            window,
        }
    }

    fn record_delivered(&mut self) {
        self.record_units(1, 0);
    }

    fn record_lost(&mut self) {
        self.record_units(1, 1);
    }

    fn record_units(&mut self, total: u64, lost: u64) {
        if total == 0 {
            return;
        }
        self.maybe_roll();
        let lost = lost.min(total);
        self.delivered = self.delivered.saturating_add(total.saturating_sub(lost));
        self.lost = self.lost.saturating_add(lost);
    }

    fn maybe_roll(&mut self) {
        if self.window_start.elapsed() >= self.window {
            self.delivered = 0;
            self.lost = 0;
            self.window_start = Instant::now();
        }
    }

    fn snapshot_at(&self, now: Instant) -> (u64, u64, Duration) {
        let age = now.saturating_duration_since(self.window_start);
        if age >= self.window {
            return (0, 0, age);
        }
        (self.delivered, self.lost, age)
    }
}

/// Width of one RTT-floor bucket. The baseline is the minimum over the
/// current and previous buckets, so it forgets a path that got permanently
/// slower after at most two buckets, while a congested period must hold every
/// sample high for a whole bucket before it is mistaken for the baseline.
pub(crate) const RTT_FLOOR_BUCKET: Duration = Duration::from_secs(120);

/// Two-bucket windowed minimum of raw RTT samples.
#[derive(Debug, Default)]
struct RttFloor {
    bucket_start: Option<Instant>,
    current_min: Option<f64>,
    previous_min: Option<f64>,
}

impl RttFloor {
    fn record(&mut self, sample: f64, now: Instant) {
        match self.bucket_start {
            None => self.bucket_start = Some(now),
            Some(start) => {
                let age = now.saturating_duration_since(start);
                if age >= RTT_FLOOR_BUCKET * 2 {
                    self.previous_min = None;
                    self.current_min = None;
                    self.bucket_start = Some(now);
                } else if age >= RTT_FLOOR_BUCKET {
                    self.previous_min = self.current_min.take();
                    self.bucket_start = Some(now);
                }
            }
        }
        self.current_min = Some(self.current_min.map_or(sample, |min| min.min(sample)));
    }

    fn baseline(&self, now: Instant) -> Option<f64> {
        let age = now.saturating_duration_since(self.bucket_start?);
        if age >= RTT_FLOOR_BUCKET * 2 {
            None
        } else if age >= RTT_FLOOR_BUCKET {
            self.current_min
        } else {
            match (self.current_min, self.previous_min) {
                (Some(current), Some(previous)) => Some(current.min(previous)),
                (current, previous) => current.or(previous),
            }
        }
    }
}

/// A delivery-rate publication older than this is a stalled sampler, not a
/// capacity: it stops contributing to the link's estimate.
const DELIVERY_RATE_PUBLISH_MAX_AGE: Duration = Duration::from_secs(10);

/// What one stream pump last published about its session's delivery rate.
#[derive(Debug, Clone, Copy)]
struct DeliverySession {
    estimate: Option<u64>,
    published_at: Instant,
    valid: u64,
    app_limited: u64,
}

impl DeliverySession {
    fn is_fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.published_at) <= DELIVERY_RATE_PUBLISH_MAX_AGE
    }
}

#[derive(Debug)]
struct LinkInner {
    rtt_us: Option<f64>,
    rtt_floor: RttFloor,
    jitter_us: f64,
    last_rtt_sample_us: Option<f64>,
    samples: u64,
    last_update: Option<Instant>,
    sent: SlidingCounters,
    recv: SlidingCounters,
    wire_sent: SlidingCounters,
    wire_recv: SlidingCounters,
    l1_uncompressed_sent: SlidingCounters,
    l1_encoded_sent: SlidingCounters,
    l1_uncompressed_recv: SlidingCounters,
    l1_encoded_recv: SlidingCounters,
    probe_loss: LossWindow,
    probe_loss_ewma_ppm: f64,
    probe_loss_ewma_samples: u64,
    consecutive_probe_losses: u32,
    native_loss: LossWindow,
    native_loss_ewma_ppm: f64,
    native_loss_ewma_samples: u64,
    data_health: LossWindow,
    route_native: LossRing,
    route_probe: LossRing,
    route_data: LossRing,
    unmatched_probe_pongs: u64,
    kcp_runtime: Option<KcpRuntimeMetricsSnapshot>,
    /// Per-session delivery-rate publications keyed by session id; tiny (one
    /// entry per live session of this transport).
    delivery: Vec<(u64, DeliverySession)>,
}

impl LinkInner {
    fn new(window: Duration) -> Self {
        Self {
            rtt_us: None,
            rtt_floor: RttFloor::default(),
            jitter_us: 0.0,
            last_rtt_sample_us: None,
            samples: 0,
            last_update: None,
            sent: SlidingCounters::new(window),
            recv: SlidingCounters::new(window),
            wire_sent: SlidingCounters::new(window),
            wire_recv: SlidingCounters::new(window),
            l1_uncompressed_sent: SlidingCounters::new(window),
            l1_encoded_sent: SlidingCounters::new(window),
            l1_uncompressed_recv: SlidingCounters::new(window),
            l1_encoded_recv: SlidingCounters::new(window),
            probe_loss: LossWindow::new(window),
            probe_loss_ewma_ppm: 0.0,
            probe_loss_ewma_samples: 0,
            consecutive_probe_losses: 0,
            native_loss: LossWindow::new(window),
            native_loss_ewma_ppm: 0.0,
            native_loss_ewma_samples: 0,
            data_health: LossWindow::new(window),
            route_native: LossRing::new(Instant::now()),
            route_probe: LossRing::new(Instant::now()),
            route_data: LossRing::new(Instant::now()),
            unmatched_probe_pongs: 0,
            kcp_runtime: None,
            delivery: Vec::new(),
        }
    }

    /// Max estimate over the sessions whose last publication is still fresh.
    fn delivery_rate_bps(&self, now: Instant) -> u64 {
        self.delivery
            .iter()
            .filter(|(_, session)| session.is_fresh(now))
            .filter_map(|(_, session)| session.estimate)
            .max()
            .unwrap_or(0)
    }

    fn record_probe_loss_sample(&mut self, lost: bool, alpha: f64) {
        self.route_probe.record(Instant::now(), 1, u64::from(lost));
        if lost {
            self.probe_loss.record_lost();
            self.consecutive_probe_losses = self.consecutive_probe_losses.saturating_add(1);
        } else {
            self.probe_loss.record_delivered();
            self.consecutive_probe_losses = 0;
        }
        let sample = if lost { MAX_PACKET_LOSS_PPM } else { 0 };
        update_loss_ewma(
            &mut self.probe_loss_ewma_ppm,
            &mut self.probe_loss_ewma_samples,
            sample,
            alpha,
        );
    }

    fn record_native_loss_sample(&mut self, sent_units: u64, lost_units: u64, alpha: f64) {
        if sent_units == 0 {
            return;
        }
        let lost_units = lost_units.min(sent_units);
        self.route_native
            .record(Instant::now(), sent_units, lost_units);
        self.native_loss.record_units(sent_units, lost_units);
        update_loss_ewma(
            &mut self.native_loss_ewma_ppm,
            &mut self.native_loss_ewma_samples,
            loss_ppm(lost_units, sent_units),
            alpha,
        );
    }

    fn record_data_health_sample(&mut self, failed: bool) {
        self.route_data.record(Instant::now(), 1, u64::from(failed));
        if failed {
            self.data_health.record_lost();
        } else {
            self.data_health.record_delivered();
        }
    }
}

fn update_loss_ewma(ewma_ppm: &mut f64, samples: &mut u64, sample_ppm: u32, alpha: f64) {
    let sample = sample_ppm.min(MAX_PACKET_LOSS_PPM) as f64;
    if *samples == 0 {
        *ewma_ppm = sample;
    } else {
        let alpha = alpha.clamp(0.0, 1.0);
        *ewma_ppm += alpha * (sample - *ewma_ppm);
    }
    *samples = (*samples).saturating_add(1);
}

#[derive(Debug)]
struct DatagramPathEvidenceInner {
    window_start: Instant,
    window: Duration,
    generation: u64,
    session_epoch: u64,
    current: DatagramPathEvidenceSnapshot,
    completed: VecDeque<DatagramPathEvidenceSnapshot>,
    last_event_at: Option<Instant>,
}

impl DatagramPathEvidenceInner {
    fn new(window: Duration) -> Self {
        Self {
            window_start: Instant::now(),
            window,
            generation: 0,
            session_epoch: 0,
            current: DatagramPathEvidenceSnapshot::default(),
            completed: VecDeque::new(),
            last_event_at: None,
        }
    }

    #[cfg(test)]
    fn record(&mut self, event: DatagramPathEvidenceEvent, now: Instant) {
        if self.session_epoch == 0 {
            self.reset_session(now);
        }
        self.record_for_session(self.session_epoch, event, now);
    }

    fn record_for_session(
        &mut self,
        session_epoch: u64,
        event: DatagramPathEvidenceEvent,
        now: Instant,
    ) {
        if session_epoch == 0 || session_epoch != self.session_epoch {
            return;
        }
        self.roll_at(now);
        self.last_event_at = Some(now);
        match event {
            DatagramPathEvidenceEvent::EnqueueAccepted => {
                self.current.enqueue_accepted = self.current.enqueue_accepted.saturating_add(1);
            }
            DatagramPathEvidenceEvent::EnqueueRejected => {
                self.current.enqueue_rejected = self.current.enqueue_rejected.saturating_add(1);
            }
            DatagramPathEvidenceEvent::TooLarge => {
                self.current.too_large = self.current.too_large.saturating_add(1);
            }
            DatagramPathEvidenceEvent::Pressure => {
                self.current.pressure = self.current.pressure.saturating_add(1);
            }
            DatagramPathEvidenceEvent::OutcomeSuccess => {
                self.current.outcome_successes = self.current.outcome_successes.saturating_add(1);
            }
            DatagramPathEvidenceEvent::OutcomeFailure => {
                self.current.outcome_failures = self.current.outcome_failures.saturating_add(1);
            }
            DatagramPathEvidenceEvent::IngressValidated => {
                self.current.ingress_validated = self.current.ingress_validated.saturating_add(1);
            }
            DatagramPathEvidenceEvent::IngressRejected => {
                self.current.ingress_rejected = self.current.ingress_rejected.saturating_add(1);
            }
            DatagramPathEvidenceEvent::IngressReadFailure => {
                self.current.ingress_read_failures =
                    self.current.ingress_read_failures.saturating_add(1);
            }
        }
    }

    #[cfg(test)]
    fn snapshot_at(&mut self, now: Instant) -> Option<DatagramPathEvidenceSnapshot> {
        self.roll_at(now);
        self.completed.back().copied()
    }

    fn snapshots_at(&mut self, now: Instant) -> Vec<DatagramPathEvidenceSnapshot> {
        const MAX_COMPLETED_WINDOWS: usize = 64;
        self.roll_at(now);
        while self.completed.len() > MAX_COMPLETED_WINDOWS {
            self.completed.pop_front();
        }
        self.completed.iter().copied().collect()
    }

    fn reset_session(&mut self, now: Instant) -> u64 {
        self.session_epoch = self.session_epoch.saturating_add(1).max(1);
        self.generation = self.generation.saturating_add(1);
        self.window_start = now;
        self.current = DatagramPathEvidenceSnapshot::default();
        self.completed.clear();
        self.last_event_at = None;
        self.session_epoch
    }

    fn roll_at(&mut self, now: Instant) {
        if now.saturating_duration_since(self.window_start) < self.window {
            return;
        }
        let has_observations = self.current.samples() > 0 || self.current.has_diagnostics();
        if has_observations {
            self.generation = self.generation.saturating_add(1);
            self.current.generation = self.generation;
            self.current.completed_at = self.last_event_at;
            self.completed.push_back(self.current);
            self.current = DatagramPathEvidenceSnapshot::default();
            self.last_event_at = None;
        }
        self.window_start = now;
    }
}

/// Per-`(transport, service-level)` metrics for a single peer.
#[derive(Debug)]
pub struct PeerMetrics {
    inner: Mutex<HashMap<TransportKind, LinkInner>>,
    datagram_evidence: Mutex<HashMap<DeliveryPath, DatagramPathEvidenceInner>>,
    window: Duration,
    tuning: MetricsTuning,
    #[cfg(test)]
    snapshot_count: AtomicU64,
}

/// Inline metrics for the transport variants present at one snapshot instant.
#[derive(Debug, Clone, Default)]
pub(crate) struct TransportMetricsSnapshot {
    links: enum_map::EnumMap<TransportKind, Option<LinkMetrics>>,
}

impl TransportMetricsSnapshot {
    pub(crate) fn get(&self, transport: &TransportKind) -> Option<&LinkMetrics> {
        self.links[*transport].as_ref()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &LinkMetrics> {
        self.links.values().filter_map(Option::as_ref)
    }

    fn into_map(self) -> HashMap<TransportKind, LinkMetrics> {
        self.links
            .into_iter()
            .filter_map(|(kind, link)| link.map(|link| (kind, link)))
            .collect()
    }
}

impl FromIterator<(TransportKind, LinkMetrics)> for TransportMetricsSnapshot {
    fn from_iter<T: IntoIterator<Item = (TransportKind, LinkMetrics)>>(iter: T) -> Self {
        let mut snapshot = Self::default();
        for (kind, link) in iter {
            snapshot.links[kind] = Some(link);
        }
        snapshot
    }
}

impl PeerMetrics {
    pub fn new(window: Duration, tuning: MetricsTuning) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            datagram_evidence: Mutex::new(HashMap::new()),
            window,
            tuning,
            #[cfg(test)]
            snapshot_count: AtomicU64::new(0),
        }
    }

    pub(crate) fn record_datagram_path_evidence_for_session(
        &self,
        path: DeliveryPath,
        session_epoch: u64,
        event: DatagramPathEvidenceEvent,
    ) {
        debug_assert!(path.is_datagram());
        self.datagram_evidence
            .lock()
            .entry(path)
            .or_insert_with(|| DatagramPathEvidenceInner::new(DATAGRAM_PATH_EVIDENCE_WINDOW))
            .record_for_session(session_epoch, event, Instant::now());
    }

    #[cfg(test)]
    pub(crate) fn record_datagram_path_evidence_at(
        &self,
        path: DeliveryPath,
        event: DatagramPathEvidenceEvent,
        now: Instant,
    ) {
        let mut evidence = self.datagram_evidence.lock();
        let evidence = evidence
            .entry(path)
            .or_insert_with(|| DatagramPathEvidenceInner::new(DATAGRAM_PATH_EVIDENCE_WINDOW));
        if evidence.session_epoch == 0 {
            evidence.reset_session(now);
        }
        evidence.record_for_session(evidence.session_epoch, event, now);
    }

    pub(crate) fn datagram_path_evidence_snapshots_at(
        &self,
        path: DeliveryPath,
        now: Instant,
    ) -> Vec<DatagramPathEvidenceSnapshot> {
        self.datagram_evidence
            .lock()
            .get_mut(&path)
            .map(|evidence| evidence.snapshots_at(now))
            .unwrap_or_default()
    }

    pub(crate) fn reset_datagram_path_evidence(&self, path: DeliveryPath) -> u64 {
        let now = Instant::now();
        let mut evidence = self.datagram_evidence.lock();
        evidence
            .entry(path)
            .or_insert_with(|| DatagramPathEvidenceInner::new(DATAGRAM_PATH_EVIDENCE_WINDOW))
            .reset_session(now)
    }

    pub fn record_rtt(&self, transport: TransportKind, rtt: Duration) {
        self.record_rtt_sample(transport, rtt);
    }

    pub fn record_native_rtt(&self, transport: TransportKind, rtt: Duration) {
        self.record_rtt_sample(transport, rtt);
    }

    fn record_rtt_sample(&self, transport: TransportKind, rtt: Duration) {
        let sample = rtt.as_micros() as f64;
        let now = Instant::now();
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.samples += 1;
        entry.last_update = Some(now);
        entry.rtt_floor.record(sample, now);
        entry.rtt_us = Some(match entry.rtt_us {
            None => sample,
            Some(prev) => prev + self.tuning.latency_alpha * (sample - prev),
        });
        if let Some(prev_sample) = entry.last_rtt_sample_us {
            let delta = (sample - prev_sample).abs();
            entry.jitter_us += self.tuning.jitter_alpha * (delta - entry.jitter_us);
        }
        entry.last_rtt_sample_us = Some(sample);
    }

    pub fn record_sent(&self, transport: TransportKind, bytes: usize) {
        let mut g = self.inner.lock();
        g.entry(transport)
            .or_insert_with(|| LinkInner::new(self.window))
            .wire_sent
            .record(bytes as u64);
    }

    pub fn record_recv(&self, transport: TransportKind, bytes: usize) {
        let mut g = self.inner.lock();
        g.entry(transport)
            .or_insert_with(|| LinkInner::new(self.window))
            .wire_recv
            .record(bytes as u64);
    }

    pub fn record_payload_sent(&self, transport: TransportKind, bytes: usize) {
        let mut g = self.inner.lock();
        g.entry(transport)
            .or_insert_with(|| LinkInner::new(self.window))
            .sent
            .record(bytes as u64);
    }

    pub fn record_payload_recv(&self, transport: TransportKind, bytes: usize) {
        let mut g = self.inner.lock();
        g.entry(transport)
            .or_insert_with(|| LinkInner::new(self.window))
            .recv
            .record(bytes as u64);
    }

    pub fn record_l1_compression_sent(
        &self,
        transport: TransportKind,
        uncompressed_bytes: usize,
        encoded_bytes: usize,
    ) {
        if uncompressed_bytes == 0 {
            return;
        }
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.l1_uncompressed_sent.record(uncompressed_bytes as u64);
        entry.l1_encoded_sent.record(encoded_bytes as u64);
    }

    pub fn record_l1_compression_recv(
        &self,
        transport: TransportKind,
        uncompressed_bytes: usize,
        encoded_bytes: usize,
    ) {
        if uncompressed_bytes == 0 {
            return;
        }
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.l1_uncompressed_recv.record(uncompressed_bytes as u64);
        entry.l1_encoded_recv.record(encoded_bytes as u64);
    }

    pub fn record_probe_delivered(&self, transport: TransportKind) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.record_probe_loss_sample(false, self.tuning.packet_loss_alpha);
    }

    pub fn record_probe_lost(&self, transport: TransportKind) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.record_probe_loss_sample(true, self.tuning.packet_loss_alpha);
    }

    pub fn record_unmatched_probe_pong(&self, transport: TransportKind) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.unmatched_probe_pongs = entry.unmatched_probe_pongs.saturating_add(1);
        entry.last_update = Some(Instant::now());
    }

    pub fn record_native_loss_sample(
        &self,
        transport: TransportKind,
        sent_units: u64,
        lost_units: u64,
    ) {
        if sent_units == 0 {
            return;
        }
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.record_native_loss_sample(sent_units, lost_units, self.tuning.packet_loss_alpha);
        entry.last_update = Some(Instant::now());
    }

    pub fn record_data_health_success(&self, transport: TransportKind) {
        self.record_data_health_sample(transport, false);
    }

    pub fn record_data_health_failure(&self, transport: TransportKind) {
        self.record_data_health_sample(transport, true);
    }

    pub(crate) fn rtt_sample_count(&self, transport: TransportKind) -> u64 {
        self.inner
            .lock()
            .get(&transport)
            .map(|entry| entry.samples)
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_kcp_runtime_sample(
        &self,
        transport: TransportKind,
        closed: bool,
        pending_sender: bool,
        waiting_conv: bool,
        wait_snd: u64,
        snd_wnd: u64,
        rmt_wnd: u64,
        input_queue_drops: u64,
        no_progress_closes: u64,
        last_input_age_ms: Option<u64>,
        outstanding_no_progress_age_ms: Option<u64>,
    ) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.kcp_runtime = Some(KcpRuntimeMetricsSnapshot::new(
            closed,
            pending_sender,
            waiting_conv,
            wait_snd,
            snd_wnd,
            rmt_wnd,
            input_queue_drops,
            no_progress_closes,
            last_input_age_ms,
            outstanding_no_progress_age_ms,
        ));
    }

    fn record_data_health_sample(&self, transport: TransportKind, failed: bool) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        entry.record_data_health_sample(failed);
        entry.last_update = Some(Instant::now());
    }

    /// Publish one stream session's passive delivery-rate state (upsert by
    /// session id). Called by the pump on every delivery tick; entries not
    /// refreshed for twice the max age belong to dead sessions and are pruned.
    pub(crate) fn publish_delivery_rate(
        &self,
        transport: TransportKind,
        session: u64,
        estimate: Option<u64>,
        valid: u64,
        app_limited: u64,
    ) {
        self.publish_delivery_rate_at(
            transport,
            session,
            estimate,
            valid,
            app_limited,
            Instant::now(),
        );
    }

    fn publish_delivery_rate_at(
        &self,
        transport: TransportKind,
        session: u64,
        estimate: Option<u64>,
        valid: u64,
        app_limited: u64,
        now: Instant,
    ) {
        let mut g = self.inner.lock();
        let entry = g
            .entry(transport)
            .or_insert_with(|| LinkInner::new(self.window));
        let prune_age = DELIVERY_RATE_PUBLISH_MAX_AGE * 2;
        entry.delivery.retain(|(id, published)| {
            *id != session && now.saturating_duration_since(published.published_at) <= prune_age
        });
        entry.delivery.push((
            session,
            DeliverySession {
                estimate,
                published_at: now,
                valid,
                app_limited,
            },
        ));
    }

    /// Drop a session's publication (its pump exited). Never creates a link.
    pub(crate) fn clear_delivery_rate_session(&self, transport: TransportKind, session: u64) {
        if let Some(entry) = self.inner.lock().get_mut(&transport) {
            entry.delivery.retain(|(id, _)| *id != session);
        }
    }

    /// Best fresh delivery-rate estimate on `transport` in bytes/sec; 0 when no
    /// live session has one.
    pub(crate) fn delivery_rate_bps(&self, transport: TransportKind, now: Instant) -> u64 {
        self.inner
            .lock()
            .get(&transport)
            .map_or(0, |entry| entry.delivery_rate_bps(now))
    }

    pub(crate) fn snapshot_per_transport(&self) -> TransportMetricsSnapshot {
        let g = self.inner.lock();
        #[cfg(test)]
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        self.snapshot_per_transport_locked(&g, now)
    }

    #[cfg(test)]
    pub(crate) fn snapshot_per_transport_at(&self, now: Instant) -> TransportMetricsSnapshot {
        let g = self.inner.lock();
        #[cfg(test)]
        self.snapshot_count.fetch_add(1, Ordering::Relaxed);
        self.snapshot_per_transport_locked(&g, now)
    }

    #[cfg(test)]
    pub(crate) fn snapshot_count(&self) -> u64 {
        self.snapshot_count.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_snapshot_count(&self) {
        self.snapshot_count.store(0, Ordering::Relaxed);
    }

    fn snapshot_per_transport_locked(
        &self,
        inner_by_transport: &HashMap<TransportKind, LinkInner>,
        now: Instant,
    ) -> TransportMetricsSnapshot {
        inner_by_transport
            .iter()
            .map(|(t, inner)| {
                let (sent_bytes, sent_age) = inner.sent.snapshot_at(now);
                let (recv_bytes, recv_age) = inner.recv.snapshot_at(now);
                let (wire_sent_bytes, wire_sent_age) = inner.wire_sent.snapshot_at(now);
                let (wire_recv_bytes, wire_recv_age) = inner.wire_recv.snapshot_at(now);
                let (l1_uncompressed_sent_bytes, l1_uncompressed_sent_age) =
                    inner.l1_uncompressed_sent.snapshot_at(now);
                let (l1_encoded_sent_bytes, l1_encoded_sent_age) =
                    inner.l1_encoded_sent.snapshot_at(now);
                let (l1_uncompressed_recv_bytes, l1_uncompressed_recv_age) =
                    inner.l1_uncompressed_recv.snapshot_at(now);
                let (l1_encoded_recv_bytes, l1_encoded_recv_age) =
                    inner.l1_encoded_recv.snapshot_at(now);
                let (probe_delivered, probe_lost, probe_loss_age) =
                    inner.probe_loss.snapshot_at(now);
                let (native_delivered, native_lost, native_loss_age) =
                    inner.native_loss.snapshot_at(now);
                let (data_health_ok, data_health_failed, data_health_age) =
                    inner.data_health.snapshot_at(now);
                let probe_packets = probe_delivered.saturating_add(probe_lost);
                let native_samples = native_delivered.saturating_add(native_lost);
                let data_health_samples = data_health_ok.saturating_add(data_health_failed);
                let probe_loss_ppm = loss_ppm(probe_lost, probe_packets);
                let native_loss_ppm = loss_ppm(native_lost, native_samples);
                let data_health_ppm = loss_ppm(data_health_failed, data_health_samples);
                let loss = LossBreakdown::from_components(
                    *t,
                    probe_loss_ppm,
                    inner
                        .probe_loss_ewma_ppm
                        .round()
                        .clamp(0.0, MAX_PACKET_LOSS_PPM as f64) as u32,
                    inner.probe_loss_ewma_samples,
                    probe_packets,
                    probe_lost,
                    native_loss_ppm,
                    inner
                        .native_loss_ewma_ppm
                        .round()
                        .clamp(0.0, MAX_PACKET_LOSS_PPM as f64) as u32,
                    native_samples,
                    native_lost,
                    data_health_ppm,
                    data_health_samples,
                    data_health_failed,
                )
                .with_route(evaluate(
                    *t,
                    &inner.route_native,
                    &inner.route_probe,
                    &inner.route_data,
                    now,
                ));
                let window = self.window.min(
                    recv_age
                        .max(sent_age)
                        .max(wire_recv_age)
                        .max(wire_sent_age)
                        .max(l1_uncompressed_sent_age)
                        .max(l1_encoded_sent_age)
                        .max(l1_uncompressed_recv_age)
                        .max(l1_encoded_recv_age)
                        .max(probe_loss_age)
                        .max(native_loss_age)
                        .max(data_health_age)
                        .max(Duration::from_micros(1)),
                );
                let throughput_confidence_ppm =
                    throughput_confidence_ppm(sent_bytes, recv_bytes, sent_age, recv_age);
                let m = LinkMetrics {
                    rtt_us: inner.rtt_us.unwrap_or(0.0),
                    rtt_baseline_us: inner.rtt_floor.baseline(now),
                    jitter_us: inner.jitter_us,
                    sent_bytes,
                    recv_bytes,
                    wire_sent_bytes,
                    wire_recv_bytes,
                    l1_uncompressed_sent_bytes,
                    l1_encoded_sent_bytes,
                    l1_uncompressed_recv_bytes,
                    l1_encoded_recv_bytes,
                    window,
                    loss,
                    samples: inner.samples,
                    last_update: inner.last_update,
                    throughput_confidence_ppm,
                    unmatched_probe_pongs: inner.unmatched_probe_pongs,
                    consecutive_probe_losses: inner.consecutive_probe_losses,
                    kcp_runtime: inner.kcp_runtime.clone(),
                    delivery_rate_bps: inner.delivery_rate_bps(now),
                    delivery_valid_samples: inner
                        .delivery
                        .iter()
                        .filter(|(_, session)| session.is_fresh(now))
                        .map(|(_, session)| session.valid)
                        .sum(),
                    delivery_app_limited_samples: inner
                        .delivery
                        .iter()
                        .filter(|(_, session)| session.is_fresh(now))
                        .map(|(_, session)| session.app_limited)
                        .sum(),
                };
                (*t, m)
            })
            .collect()
    }

    /// Rank measured candidate transports for a requested service level using
    /// the sender-selected route metric. Returns only candidates with enough
    /// samples to compute a metric; callers can append their fixed fallback
    /// order for unmeasured transports.
    pub fn ranked_transports_for(
        &self,
        requested: ServiceLevel,
        metric: RoutingMetric,
        candidates: &[TransportKind],
    ) -> Vec<TransportKind> {
        let snapshot = self.snapshot_per_transport();
        self.ranked_transports_for_snapshot(requested, metric, candidates, &snapshot)
    }

    pub(crate) fn ranked_transports_for_snapshot(
        &self,
        requested: ServiceLevel,
        metric: RoutingMetric,
        candidates: &[TransportKind],
        snapshot: &TransportMetricsSnapshot,
    ) -> Vec<TransportKind> {
        let mut ranked: Vec<(TransportKind, f64)> = candidates
            .iter()
            .filter(|&&transport| transport.is_acceptable_for(requested))
            .copied()
            .filter_map(|transport| {
                snapshot
                    .get(&transport)
                    .and_then(|link| link.routing_cost(requested, metric))
                    .map(|cost| (transport, cost))
            })
            .collect();
        ranked.sort_by(|a, b| {
            a.1.partial_cmp(&b.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    transport_tie_rank(a.0, requested).cmp(&transport_tie_rank(b.0, requested))
                })
        });
        ranked.into_iter().map(|(transport, _)| transport).collect()
    }

    /// For a requested service level, pick the best measured candidate using
    /// the sender-selected route metric.
    #[allow(dead_code)]
    pub fn best_transport_for(
        &self,
        requested: ServiceLevel,
        metric: RoutingMetric,
        candidates: &[TransportKind],
    ) -> Option<TransportKind> {
        self.ranked_transports_for(requested, metric, candidates)
            .into_iter()
            .next()
    }
}

fn transport_tie_rank(transport: TransportKind, requested: ServiceLevel) -> (u8, u8, u8) {
    let provided = transport.service_level();
    let exact_first = if provided == requested { 0 } else { 1 };
    (exact_first, provided as u8, transport_kind_order(transport))
}

fn transport_kind_order(transport: TransportKind) -> u8 {
    match transport {
        TransportKind::Tcp => 3,
        TransportKind::Quic => 1,
        TransportKind::Kcp => 2,
        TransportKind::Udp => 0,
    }
}

/// Aggregated snapshot for the whole manager. Keyed by node, then transport.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    per_node: HashMap<NodeIdentifier, HashMap<TransportKind, LinkMetrics>>,
    outbound_queues: Vec<OutboundQueueStatusSnapshot>,
    inbound_queues: Vec<InboundQueueStatusSnapshot>,
    expired_outbound_drops: Vec<ExpiredOutboundDropSnapshot>,
    transport_health_exclusions: Vec<TransportHealthExclusionSnapshot>,
    datagram_path_health: Vec<DatagramPathHealthSnapshot>,
    voice_transport_bindings: Vec<VoiceTransportBindingSnapshot>,
    voice_transport_binding_events: Vec<VoiceTransportBindingEventSnapshot>,
    voice_transport_challengers: Vec<VoiceTransportChallengerSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundQueueStatusSnapshot {
    peer: NodeIdentifier,
    kind: OutboundQueueKind,
    status: QueueStatusSnapshot,
}

impl OutboundQueueStatusSnapshot {
    pub(crate) fn new_routed(peer: NodeIdentifier, status: QueueStatusSnapshot) -> Self {
        Self {
            peer,
            kind: OutboundQueueKind::Routed,
            status,
        }
    }

    pub(crate) fn new_transport(
        peer: NodeIdentifier,
        transport: TransportKind,
        status: QueueStatusSnapshot,
    ) -> Self {
        Self {
            peer,
            kind: OutboundQueueKind::Transport(transport),
            status,
        }
    }

    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    pub fn transport(&self) -> Option<TransportKind> {
        match self.kind {
            OutboundQueueKind::Routed => None,
            OutboundQueueKind::Transport(transport) => Some(transport),
        }
    }

    pub(crate) fn queue_key(&self) -> (u8, Option<TransportKind>) {
        match self.kind {
            OutboundQueueKind::Routed => (0, None),
            OutboundQueueKind::Transport(transport) => (1, Some(transport)),
        }
    }

    pub fn status(&self) -> QueueStatusSnapshot {
        self.status
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundQueueKind {
    Routed,
    Transport(TransportKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiredOutboundDropStage {
    PeerQueueEnqueue,
    PeerQueueDispatch,
    TransportWrite,
}

impl ExpiredOutboundDropStage {
    pub fn name(self) -> &'static str {
        match self {
            Self::PeerQueueEnqueue => "peer_queue_enqueue",
            Self::PeerQueueDispatch => "peer_queue_dispatch",
            Self::TransportWrite => "transport_write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportHealthExclusionReason {
    KcpFailaway,
    KcpRecoveryPending,
    StaleQueue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VoiceTransportBindingEventReason {
    Initial,
    IdleReset,
    ConfirmedChallenger,
    DeadlineImpossible,
    TransportUnavailable,
    QueueFull,
    StreamClosed,
    SendRejected,
    Recovered,
    NoAlternate,
}

impl VoiceTransportBindingEventReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::IdleReset => "idle_reset",
            Self::ConfirmedChallenger => "confirmed_challenger",
            Self::DeadlineImpossible => "deadline_impossible",
            Self::TransportUnavailable => "transport_unavailable",
            Self::QueueFull => "queue_full",
            Self::StreamClosed => "stream_closed",
            Self::SendRejected => "send_rejected",
            Self::Recovered => "recovered",
            Self::NoAlternate => "no_alternate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VoiceTransportChallengerOutcome {
    Started,
    Reset,
    Confirmed,
}

impl VoiceTransportChallengerOutcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Reset => "reset",
            Self::Confirmed => "confirmed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTransportBindingSnapshot {
    peer: NodeIdentifier,
    transport: TransportKind,
}

impl VoiceTransportBindingSnapshot {
    pub(crate) fn new(peer: NodeIdentifier, transport: TransportKind) -> Self {
        Self { peer, transport }
    }

    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }
    pub fn transport(&self) -> TransportKind {
        self.transport
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTransportBindingEventSnapshot {
    peer: NodeIdentifier,
    from: Option<TransportKind>,
    to: Option<TransportKind>,
    reason: VoiceTransportBindingEventReason,
    events: u64,
}

impl VoiceTransportBindingEventSnapshot {
    pub(crate) fn new(
        peer: NodeIdentifier,
        from: Option<TransportKind>,
        to: Option<TransportKind>,
        reason: VoiceTransportBindingEventReason,
        events: u64,
    ) -> Self {
        Self {
            peer,
            from,
            to,
            reason,
            events,
        }
    }

    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }
    pub fn from_transport(&self) -> Option<TransportKind> {
        self.from
    }
    pub fn to_transport(&self) -> Option<TransportKind> {
        self.to
    }
    pub fn reason(&self) -> VoiceTransportBindingEventReason {
        self.reason
    }
    pub fn events(&self) -> u64 {
        self.events
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceTransportChallengerSnapshot {
    peer: NodeIdentifier,
    incumbent: TransportKind,
    challenger: TransportKind,
    outcome: VoiceTransportChallengerOutcome,
    events: u64,
}

impl VoiceTransportChallengerSnapshot {
    pub(crate) fn new(
        peer: NodeIdentifier,
        incumbent: TransportKind,
        challenger: TransportKind,
        outcome: VoiceTransportChallengerOutcome,
        events: u64,
    ) -> Self {
        Self {
            peer,
            incumbent,
            challenger,
            outcome,
            events,
        }
    }

    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }
    pub fn incumbent(&self) -> TransportKind {
        self.incumbent
    }
    pub fn challenger(&self) -> TransportKind {
        self.challenger
    }
    pub fn outcome(&self) -> VoiceTransportChallengerOutcome {
        self.outcome
    }
    pub fn events(&self) -> u64 {
        self.events
    }
}

impl TransportHealthExclusionReason {
    pub fn name(self) -> &'static str {
        match self {
            Self::KcpFailaway => "kcp_failaway",
            Self::KcpRecoveryPending => "kcp_recovery_pending",
            Self::StaleQueue => "stale_queue",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportHealthExclusionSnapshot {
    peer: NodeIdentifier,
    transport: TransportKind,
    reason: TransportHealthExclusionReason,
    exclusions: u64,
}

impl TransportHealthExclusionSnapshot {
    pub(crate) fn new(
        peer: NodeIdentifier,
        transport: TransportKind,
        reason: TransportHealthExclusionReason,
        exclusions: u64,
    ) -> Self {
        Self {
            peer,
            transport,
            reason,
            exclusions,
        }
    }

    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    pub fn reason(&self) -> TransportHealthExclusionReason {
        self.reason
    }

    pub fn exclusions(&self) -> u64 {
        self.exclusions
    }
}

pub(crate) struct ExpiredOutboundDropCounters {
    counters: [[[AtomicU64; MESSAGE_CLASS_COUNT]; EXPIRED_OUTBOUND_DROP_TRANSPORT_COUNT];
        EXPIRED_OUTBOUND_DROP_STAGE_COUNT],
}

impl Default for ExpiredOutboundDropCounters {
    fn default() -> Self {
        Self {
            counters: std::array::from_fn(|_| {
                std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))
            }),
        }
    }
}

impl ExpiredOutboundDropCounters {
    pub(crate) fn record(
        &self,
        stage: ExpiredOutboundDropStage,
        transport: Option<TransportKind>,
        class: MessageClass,
    ) {
        self.counters[expired_outbound_drop_stage_index(stage)]
            [expired_outbound_drop_transport_index(transport)][message_class_index(class)]
        .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshots(&self, peer: NodeIdentifier) -> Vec<ExpiredOutboundDropSnapshot> {
        let mut out = Vec::new();
        for stage in EXPIRED_OUTBOUND_DROP_STAGES {
            for transport in EXPIRED_OUTBOUND_DROP_TRANSPORTS {
                for class in MESSAGE_CLASSES {
                    let frames = self.counters[expired_outbound_drop_stage_index(stage)]
                        [expired_outbound_drop_transport_index(transport)]
                        [message_class_index(class)]
                    .load(Ordering::Relaxed);
                    if frames == 0 {
                        continue;
                    }
                    out.push(ExpiredOutboundDropSnapshot {
                        peer,
                        stage,
                        transport,
                        class,
                        frames,
                    });
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiredOutboundDropSnapshot {
    peer: NodeIdentifier,
    stage: ExpiredOutboundDropStage,
    transport: Option<TransportKind>,
    class: MessageClass,
    frames: u64,
}

impl ExpiredOutboundDropSnapshot {
    pub fn peer(&self) -> NodeIdentifier {
        self.peer
    }

    pub fn stage(&self) -> ExpiredOutboundDropStage {
        self.stage
    }

    pub fn transport(&self) -> Option<TransportKind> {
        self.transport
    }

    pub fn class(&self) -> MessageClass {
        self.class
    }

    pub fn frames(&self) -> u64 {
        self.frames
    }
}

fn expired_outbound_drop_stage_index(stage: ExpiredOutboundDropStage) -> usize {
    match stage {
        ExpiredOutboundDropStage::PeerQueueEnqueue => 0,
        ExpiredOutboundDropStage::PeerQueueDispatch => 1,
        ExpiredOutboundDropStage::TransportWrite => 2,
    }
}

fn expired_outbound_drop_transport_index(transport: Option<TransportKind>) -> usize {
    match transport {
        None => 0,
        Some(TransportKind::Tcp) => 1,
        Some(TransportKind::Kcp) => 2,
        Some(TransportKind::Quic) => 3,
        Some(TransportKind::Udp) => 4,
    }
}

fn message_class_index(class: MessageClass) -> usize {
    match class {
        MessageClass::Control => 0,
        MessageClass::HighPriority => 1,
        MessageClass::Regular => 2,
    }
}

fn transport_pipeline_kind_index(transport: TransportKind) -> usize {
    match transport {
        TransportKind::Tcp => 0,
        TransportKind::Kcp => 1,
        TransportKind::Quic => 2,
        TransportKind::Udp => 3,
    }
}

fn transport_pipeline_stage_index(stage: TransportPipelineStage) -> usize {
    match stage {
        TransportPipelineStage::FrameEncode => 0,
        TransportPipelineStage::FrameDecode => 1,
        TransportPipelineStage::L1Compress => 2,
        TransportPipelineStage::L1Decompress => 3,
        TransportPipelineStage::UdpEncrypt => 4,
        TransportPipelineStage::UdpDecrypt => 5,
        TransportPipelineStage::StreamWrite => 6,
        TransportPipelineStage::SocketWrite => 7,
    }
}

fn transport_io_pressure_result_index(result: TransportIoPressureResult) -> usize {
    match result {
        TransportIoPressureResult::WouldBlock => 0,
        TransportIoPressureResult::Partial => 1,
        TransportIoPressureResult::Timeout => 2,
        TransportIoPressureResult::Error => 3,
    }
}

fn transport_io_pressure_result(index: usize) -> TransportIoPressureResult {
    match index {
        0 => TransportIoPressureResult::WouldBlock,
        1 => TransportIoPressureResult::Partial,
        2 => TransportIoPressureResult::Timeout,
        _ => TransportIoPressureResult::Error,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundQueueStatusSnapshot {
    class: MessageClass,
    status: QueueStatusSnapshot,
}

impl InboundQueueStatusSnapshot {
    pub(crate) fn new(class: MessageClass, status: QueueStatusSnapshot) -> Self {
        Self { class, status }
    }

    pub fn class(&self) -> MessageClass {
        self.class
    }

    pub fn status(&self) -> QueueStatusSnapshot {
        self.status
    }
}

impl MetricsSnapshot {
    pub fn per_node(&self) -> &HashMap<NodeIdentifier, HashMap<TransportKind, LinkMetrics>> {
        &self.per_node
    }

    pub fn for_node(&self, node: NodeIdentifier) -> Option<&HashMap<TransportKind, LinkMetrics>> {
        self.per_node.get(&node)
    }

    pub fn outbound_queues(&self) -> &[OutboundQueueStatusSnapshot] {
        &self.outbound_queues
    }

    pub fn inbound_queues(&self) -> &[InboundQueueStatusSnapshot] {
        &self.inbound_queues
    }

    pub fn expired_outbound_drops(&self) -> &[ExpiredOutboundDropSnapshot] {
        &self.expired_outbound_drops
    }

    pub fn transport_health_exclusions(&self) -> &[TransportHealthExclusionSnapshot] {
        &self.transport_health_exclusions
    }

    pub fn datagram_path_health(&self) -> &[DatagramPathHealthSnapshot] {
        &self.datagram_path_health
    }

    pub fn voice_transport_bindings(&self) -> &[VoiceTransportBindingSnapshot] {
        &self.voice_transport_bindings
    }

    pub fn voice_transport_binding_events(&self) -> &[VoiceTransportBindingEventSnapshot] {
        &self.voice_transport_binding_events
    }

    pub fn voice_transport_challengers(&self) -> &[VoiceTransportChallengerSnapshot] {
        &self.voice_transport_challengers
    }
}

/// Helper for the manager to assemble a `MetricsSnapshot` across all peers.
pub fn assemble_snapshot<I>(
    iter: I,
    outbound_queues: Vec<OutboundQueueStatusSnapshot>,
    inbound_queues: Vec<InboundQueueStatusSnapshot>,
    expired_outbound_drops: Vec<ExpiredOutboundDropSnapshot>,
    transport_health_exclusions: Vec<TransportHealthExclusionSnapshot>,
    datagram_path_health: Vec<DatagramPathHealthSnapshot>,
    voice_transport_bindings: Vec<VoiceTransportBindingSnapshot>,
    voice_transport_binding_events: Vec<VoiceTransportBindingEventSnapshot>,
    voice_transport_challengers: Vec<VoiceTransportChallengerSnapshot>,
) -> MetricsSnapshot
where
    I: IntoIterator<Item = (NodeIdentifier, Arc<PeerMetrics>)>,
{
    let mut per_node = HashMap::new();
    for (node, m) in iter {
        per_node.insert(node, m.snapshot_per_transport().into_map());
    }
    MetricsSnapshot {
        per_node,
        outbound_queues,
        inbound_queues,
        expired_outbound_drops,
        transport_health_exclusions,
        datagram_path_health,
        voice_transport_bindings,
        voice_transport_binding_events,
        voice_transport_challengers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_watermark_expires_when_queue_is_idle() {
        let start = Instant::now();
        let mut watermark = QueueWatermark::new(start);
        watermark.record(start, 8, 16, false);

        let fresh = watermark.snapshot_at(start + Duration::from_secs(1));
        assert_eq!(fresh.high_depth(), 8);

        let expired = watermark.snapshot_at(start + QUEUE_WATERMARK_LOG_INTERVAL);
        assert_eq!(expired.high_depth(), 0);
        assert_eq!(expired.depth(), 0);
        assert_eq!(expired.capacity(), 0);
        assert_eq!(expired.samples(), 0);
        assert_eq!(expired.full_samples(), 0);
    }

    #[test]
    fn datagram_evidence_keeps_enqueue_and_writer_denominators_separate() {
        let now = Instant::now();
        let mut evidence = DatagramPathEvidenceInner::new(Duration::from_secs(1));
        for _ in 0..9 {
            evidence.record(DatagramPathEvidenceEvent::EnqueueAccepted, now);
        }
        evidence.record(DatagramPathEvidenceEvent::EnqueueRejected, now);
        for _ in 0..99 {
            evidence.record(DatagramPathEvidenceEvent::OutcomeSuccess, now);
        }
        evidence.record(DatagramPathEvidenceEvent::OutcomeFailure, now);

        let snapshot = evidence.snapshot_at(now + Duration::from_secs(2)).unwrap();
        assert_eq!(snapshot.failure_ppm(), 100_000);
        assert_eq!(snapshot.samples(), 100);
    }

    #[test]
    fn pressure_too_large_and_ingress_are_diagnostic_only() {
        let now = Instant::now();
        let mut evidence = DatagramPathEvidenceInner::new(Duration::from_secs(1));
        evidence.record(DatagramPathEvidenceEvent::EnqueueAccepted, now);
        evidence.record(DatagramPathEvidenceEvent::OutcomeSuccess, now);
        evidence.record(DatagramPathEvidenceEvent::Pressure, now);
        evidence.record(DatagramPathEvidenceEvent::TooLarge, now);
        evidence.record(DatagramPathEvidenceEvent::IngressValidated, now);
        evidence.record(DatagramPathEvidenceEvent::IngressRejected, now);

        let snapshot = evidence.snapshot_at(now + Duration::from_secs(2)).unwrap();
        assert_eq!(snapshot.health_score_ppm(), 0);
        assert_eq!(snapshot.samples(), 1);
        assert_eq!(snapshot.pressure(), 1);
        assert_eq!(snapshot.too_large(), 1);
        assert_eq!(snapshot.ingress_validated(), 1);
        assert_eq!(snapshot.ingress_rejected(), 1);
    }

    #[test]
    fn datagram_evidence_snapshot_reads_do_not_refresh_completion_time() {
        let now = Instant::now();
        let mut evidence = DatagramPathEvidenceInner::new(Duration::from_secs(1));
        evidence.record(DatagramPathEvidenceEvent::OutcomeSuccess, now);
        let first = evidence.snapshot_at(now + Duration::from_secs(2)).unwrap();
        let second = evidence.snapshot_at(now + Duration::from_secs(30)).unwrap();

        assert_eq!(first.generation(), second.generation());
        assert_eq!(first.completed_at(), Some(now));
        assert_eq!(second.completed_at(), Some(now));
    }

    #[test]
    fn datagram_evidence_session_reset_isolated_and_generation_is_monotonic() {
        let start = Instant::now();
        let mut evidence = DatagramPathEvidenceInner::new(Duration::from_secs(1));
        let old_session = evidence.reset_session(start);
        evidence.record_for_session(
            old_session,
            DatagramPathEvidenceEvent::OutcomeFailure,
            start,
        );
        let old = evidence
            .snapshot_at(start + Duration::from_secs(2))
            .unwrap();
        let new_session = evidence.reset_session(start + Duration::from_secs(3));
        assert!(
            evidence
                .snapshot_at(start + Duration::from_secs(3))
                .is_none()
        );
        // A queued outcome from the old live task must not enter the new
        // session's current window.
        evidence.record_for_session(
            old_session,
            DatagramPathEvidenceEvent::OutcomeFailure,
            start + Duration::from_secs(3),
        );
        evidence.record_for_session(
            new_session,
            DatagramPathEvidenceEvent::OutcomeSuccess,
            start + Duration::from_secs(3),
        );
        let new = evidence
            .snapshot_at(start + Duration::from_secs(5))
            .unwrap();
        assert!(new.generation() > old.generation());
        assert_eq!(new.outcome_successes(), 1);
        assert_eq!(new.outcome_failures(), 0);
    }

    #[test]
    fn datagram_evidence_is_isolated_by_peer_and_delivery_path() {
        let first = PeerMetrics::new(Duration::ZERO, MetricsTuning::default());
        let second = PeerMetrics::new(Duration::ZERO, MetricsTuning::default());
        let start = Instant::now();
        first.record_datagram_path_evidence_at(
            DeliveryPath::QuicDatagram,
            DatagramPathEvidenceEvent::OutcomeFailure,
            start,
        );
        first.record_datagram_path_evidence_at(
            DeliveryPath::UdpDatagram,
            DatagramPathEvidenceEvent::OutcomeSuccess,
            start,
        );
        // Each per-path evidence window is created lazily during the record
        // call, just after `start`, so advance beyond one full window.
        let now = start + DATAGRAM_PATH_EVIDENCE_WINDOW.saturating_mul(2);

        assert_eq!(
            first
                .datagram_path_evidence_snapshots_at(DeliveryPath::QuicDatagram, now)
                .last()
                .unwrap()
                .outcome_failures(),
            1
        );
        assert_eq!(
            first
                .datagram_path_evidence_snapshots_at(DeliveryPath::UdpDatagram, now)
                .last()
                .unwrap()
                .outcome_successes(),
            1
        );
        assert!(
            second
                .datagram_path_evidence_snapshots_at(DeliveryPath::QuicDatagram, now)
                .is_empty()
        );
    }

    #[test]
    fn delivery_path_selection_metrics_keep_quic_datagram_and_stream_distinct() {
        assert_eq!(
            delivery_path_selection_snapshots()
                .into_iter()
                .map(DeliveryPathSelectionSnapshot::path)
                .collect::<Vec<_>>(),
            DeliveryPath::ALL
        );
        let before = |path| {
            delivery_path_selection_snapshots()
                .into_iter()
                .find(|snapshot| snapshot.path() == path)
                .map(DeliveryPathSelectionSnapshot::selections)
                .unwrap_or(0)
        };
        let datagram_before = before(DeliveryPath::QuicDatagram);
        let stream_before = before(DeliveryPath::QuicStream);

        record_delivery_path_selection(DeliveryPath::QuicDatagram);
        record_delivery_path_selection(DeliveryPath::QuicStream);

        assert!(before(DeliveryPath::QuicDatagram) > datagram_before);
        assert!(before(DeliveryPath::QuicStream) > stream_before);
    }

    #[test]
    fn quic_metrics_use_bounded_dimensions_and_accumulate() {
        let peer = NodeIdentifier::MAX;
        let before = quic_lane_snapshots()
            .into_iter()
            .find(|snapshot| {
                snapshot.peer() == Some(peer)
                    && snapshot.direction() == TransportIoDirection::Egress
                    && snapshot.lane() == QuicDeliveryLane::Datagram
            })
            .map(|snapshot| (snapshot.frames(), snapshot.bytes()))
            .unwrap_or_default();

        record_quic_lane_delivery(
            peer,
            TransportIoDirection::Egress,
            QuicDeliveryLane::Datagram,
            2,
            321,
        );
        let after = quic_lane_snapshots()
            .into_iter()
            .find(|snapshot| {
                snapshot.peer() == Some(peer)
                    && snapshot.direction() == TransportIoDirection::Egress
                    && snapshot.lane() == QuicDeliveryLane::Datagram
            })
            .expect("recorded QUIC lane snapshot");
        assert!(after.frames() >= before.0 + 2);
        assert!(after.bytes() >= before.1 + 321);

        let drop_before = quic_datagram_drop_snapshots()
            .into_iter()
            .find(|snapshot| snapshot.reason() == QuicDatagramDropReason::TooLarge)
            .expect("fixed drop dimension")
            .drops();
        record_quic_datagram_drop(QuicDatagramDropReason::TooLarge);
        let drop_after = quic_datagram_drop_snapshots()
            .into_iter()
            .find(|snapshot| snapshot.reason() == QuicDatagramDropReason::TooLarge)
            .expect("fixed drop dimension")
            .drops();
        assert!(drop_after >= drop_before + 1);

        assert_eq!(quic_datagram_drop_snapshots().len(), 10);
        assert_eq!(quic_protocol_event_snapshots().len(), 8);
        assert_eq!(quic_protocol_error_snapshots().len(), 7);
    }

    #[test]
    fn sliding_counter_snapshot_at_handles_window_boundaries_deterministically() {
        let start = Instant::now();
        let counter = SlidingCounters {
            bytes: 42,
            window_start: start,
            window: Duration::from_secs(10),
        };

        assert_eq!(
            counter.snapshot_at(start + Duration::from_secs(9)),
            (42, Duration::from_secs(9))
        );
        assert_eq!(
            counter.snapshot_at(start + Duration::from_secs(10)),
            (0, Duration::from_secs(10))
        );
        assert_eq!(
            counter.snapshot_at(start + Duration::from_secs(11)),
            (0, Duration::from_secs(11))
        );
        assert_eq!(
            SlidingCounters {
                window_start: start + Duration::from_secs(1),
                ..counter
            }
            .snapshot_at(start),
            (42, Duration::ZERO)
        );
    }

    #[test]
    fn loss_window_snapshot_at_handles_window_boundaries_deterministically() {
        let start = Instant::now();
        let loss = LossWindow {
            delivered: 7,
            lost: 3,
            window_start: start,
            window: Duration::from_secs(10),
        };

        assert_eq!(
            loss.snapshot_at(start + Duration::from_secs(9)),
            (7, 3, Duration::from_secs(9))
        );
        assert_eq!(
            loss.snapshot_at(start + Duration::from_secs(10)),
            (0, 0, Duration::from_secs(10))
        );
        assert_eq!(
            loss.snapshot_at(start + Duration::from_secs(11)),
            (0, 0, Duration::from_secs(11))
        );
        assert_eq!(
            LossWindow {
                window_start: start + Duration::from_secs(1),
                ..loss
            }
            .snapshot_at(start),
            (7, 3, Duration::ZERO)
        );
    }

    #[test]
    fn peer_snapshot_uses_one_supplied_instant_for_all_windows() {
        let metrics = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let start = Instant::now();
        let now = start + Duration::from_secs(5);

        metrics.inner.lock().insert(
            TransportKind::Udp,
            LinkInner {
                rtt_us: Some(12_000.0),
                samples: 1,
                sent: SlidingCounters {
                    bytes: 11,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                recv: SlidingCounters {
                    bytes: 12,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                wire_sent: SlidingCounters {
                    bytes: 13,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                wire_recv: SlidingCounters {
                    bytes: 14,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                probe_loss: LossWindow {
                    delivered: 3,
                    lost: 1,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                native_loss: LossWindow {
                    delivered: 7,
                    lost: 1,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                data_health: LossWindow {
                    delivered: 9,
                    lost: 1,
                    window_start: start,
                    window: Duration::from_secs(60),
                },
                ..LinkInner::new(Duration::from_secs(60))
            },
        );

        let snapshot = metrics.snapshot_per_transport_at(now);
        let udp = snapshot.get(&TransportKind::Udp).expect("UDP metrics");
        assert_eq!(udp.window(), Duration::from_secs(5));
        assert_eq!(udp.sent_bytes(), 11);
        assert_eq!(udp.recv_bytes(), 12);
        assert_eq!(udp.wire_sent_bytes(), 13);
        assert_eq!(udp.wire_recv_bytes(), 14);
        assert_eq!(udp.probe_packets(), 4);
        assert_eq!(udp.lost_probe_packets(), 1);
        assert_eq!(udp.native_loss_samples(), 8);
        assert_eq!(udp.native_lost_samples(), 1);
        assert_eq!(udp.data_health_samples(), 10);
        assert_eq!(udp.data_health_failures(), 1);
    }

    #[test]
    fn transport_snapshots_do_not_allocate() {
        let metrics = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        for (transport, ()) in enum_map::EnumMap::<TransportKind, ()>::default() {
            metrics.record_rtt(transport, Duration::from_millis(10));
        }
        let allocations = crate::allocation_test::count_allocations(|| {
            for _ in 0..100 {
                let snapshot = std::hint::black_box(metrics.snapshot_per_transport());
                std::hint::black_box(snapshot.clone());
            }
        });
        assert_eq!(
            allocations, 0,
            "snapshots must store transport metrics inline"
        );
    }

    #[test]
    fn inline_snapshot_preserves_missing_entries_and_captured_values() {
        let metrics = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        assert_eq!(metrics.snapshot_per_transport().values().count(), 0);
        metrics.record_rtt(TransportKind::Tcp, Duration::from_millis(10));
        let snapshot = metrics.snapshot_per_transport();
        metrics.record_rtt(TransportKind::Udp, Duration::from_millis(20));
        metrics.record_rtt(TransportKind::Tcp, Duration::from_millis(50));
        for (kind, ()) in enum_map::EnumMap::<TransportKind, ()>::default() {
            assert_eq!(snapshot.get(&kind).is_some(), kind == TransportKind::Tcp);
        }
        assert_eq!(snapshot.values().count(), 1);
        assert_eq!(snapshot.get(&TransportKind::Tcp).unwrap().rtt_us, 10_000.0);
        let exported = snapshot.into_map();
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[&TransportKind::Tcp].rtt_us, 10_000.0);
    }

    #[test]
    fn transport_ranking_reuses_the_supplied_snapshot() {
        let metrics = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let candidates = [TransportKind::Tcp, TransportKind::Udp];
        let snapshot: TransportMetricsSnapshot = [
            (
                TransportKind::Tcp,
                LinkMetrics {
                    rtt_us: 50_000.0,
                    samples: 1,
                    ..LinkMetrics::default()
                },
            ),
            (
                TransportKind::Udp,
                LinkMetrics {
                    rtt_us: 10_000.0,
                    samples: 1,
                    ..LinkMetrics::default()
                },
            ),
        ]
        .into_iter()
        .collect();

        metrics.record_rtt(TransportKind::Tcp, Duration::from_millis(1));
        metrics.record_rtt(TransportKind::Udp, Duration::from_millis(100));

        assert_eq!(
            metrics.ranked_transports_for_snapshot(
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &candidates,
                &snapshot,
            ),
            vec![TransportKind::Udp, TransportKind::Tcp]
        );
    }

    #[test]
    fn peer_snapshot_counter_is_instance_local_and_resettable() {
        let first = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let second = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());

        first.snapshot_per_transport();
        first.snapshot_per_transport_at(Instant::now());

        assert_eq!(first.snapshot_count(), 2);
        assert_eq!(second.snapshot_count(), 0);
        first.reset_snapshot_count();
        assert_eq!(first.snapshot_count(), 0);
    }

    /// A Prometheus scrape must not stall packet-path recorders: on a
    /// single-worker runtime a recorder blocked behind a scrape stops that
    /// transport's reader or writer.
    #[test]
    fn transport_io_recording_is_not_blocked_by_a_snapshot_in_progress() {
        let peer = 4093;
        record_transport_io_batch(
            peer,
            TransportKind::Udp,
            TransportIoDirection::Ingress,
            1,
            10,
        );
        let (paused_tx, paused_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let scrape = std::thread::spawn(move || {
            collect_transport_io_snapshots(|| {
                paused_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            })
        });
        paused_rx.recv().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let recorder = std::thread::spawn(move || {
            record_transport_io_batch(
                peer,
                TransportKind::Udp,
                TransportIoDirection::Ingress,
                1,
                10,
            );
            record_transport_io_frames(
                peer,
                TransportKind::Quic,
                TransportIoDirection::Egress,
                MessageClass::Regular,
                1,
            );
            done_tx.send(()).unwrap();
        });
        let recorded = done_rx.recv_timeout(Duration::from_millis(500)).is_ok();
        release_tx.send(()).unwrap();
        scrape.join().unwrap();
        recorder.join().unwrap();
        assert!(
            recorded,
            "recorder blocked while a snapshot was in progress"
        );
    }

    /// A panic anywhere while metrics are being touched must not turn every
    /// later packet into a panic.
    #[test]
    fn a_panic_during_metrics_recording_does_not_break_later_recording() {
        let peer = 4092;
        let _ = std::thread::spawn(|| {
            collect_transport_io_snapshots(|| panic!("scrape panicked"));
        })
        .join();
        let recorded = std::panic::catch_unwind(|| {
            record_transport_io_batch(peer, TransportKind::Tcp, TransportIoDirection::Egress, 1, 7);
            record_transport_io_pressure(
                peer,
                TransportKind::Tcp,
                TransportIoDirection::Egress,
                TransportIoPressureResult::Partial,
                1,
            );
            transport_io_snapshots()
        });
        let snapshots = recorded.expect("recording after a panicked scrape");
        assert!(snapshots.iter().any(|snapshot| snapshot.peer() == peer
            && snapshot.transport() == TransportKind::Tcp
            && snapshot.bytes() >= 7));
    }

    #[test]
    fn transport_io_snapshots_record_bounded_bidirectional_labels() {
        let peer = 4094;

        record_transport_io_batch(
            peer,
            TransportKind::Udp,
            TransportIoDirection::Egress,
            5,
            4096,
        );
        record_transport_io_frames(
            peer,
            TransportKind::Udp,
            TransportIoDirection::Egress,
            MessageClass::Regular,
            5,
        );
        record_transport_io_pressure(
            peer,
            TransportKind::Udp,
            TransportIoDirection::Egress,
            TransportIoPressureResult::Partial,
            2,
        );

        let snapshot = transport_io_snapshots()
            .into_iter()
            .find(|snapshot| {
                snapshot.peer() == peer
                    && snapshot.transport() == TransportKind::Udp
                    && snapshot.direction() == TransportIoDirection::Egress
            })
            .expect("transport IO snapshot");

        assert!(snapshot.batches() >= 1);
        assert!(snapshot.bytes() >= 4096);
        assert!(
            snapshot
                .batch_size_buckets()
                .into_iter()
                .any(|(bucket, count)| bucket == "5_8" && count >= 1)
        );
        assert!(
            snapshot
                .pressure()
                .into_iter()
                .any(|(result, count)| result == TransportIoPressureResult::Partial && count >= 2)
        );

        let frames = transport_io_frame_snapshots()
            .into_iter()
            .find(|snapshot| {
                snapshot.peer() == peer
                    && snapshot.transport() == TransportKind::Udp
                    && snapshot.direction() == TransportIoDirection::Egress
                    && snapshot.class() == MessageClass::Regular
            })
            .expect("transport IO frame snapshot");
        assert!(frames.frames() >= 5);
    }

    #[test]
    fn ewma_smoothing() {
        let m = PeerMetrics::new(Duration::from_secs(5), MetricsTuning::default());
        for us in [10_000, 12_000, 11_000, 13_000, 10_500] {
            m.record_rtt(TransportKind::Tcp, Duration::from_micros(us as u64));
        }
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        // EWMA with α=0.2 starting at 10000, sequence above ~ converges near 11k.
        assert!(
            tcp.rtt_us > 10_000.0 && tcp.rtt_us < 12_500.0,
            "rtt {}",
            tcp.rtt_us
        );
        assert!(tcp.jitter_us > 0.0);
        assert_eq!(tcp.samples, 5);
    }

    #[test]
    fn native_rtt_feeds_latency_metric() {
        let m = PeerMetrics::new(Duration::from_secs(5), MetricsTuning::default());
        m.record_native_rtt(TransportKind::Kcp, Duration::from_millis(18));

        let snap = m.snapshot_per_transport();
        let kcp = snap.get(&TransportKind::Kcp).unwrap();
        assert_eq!(kcp.rtt_us(), 18_000.0);
        assert_eq!(kcp.samples(), 1);
    }

    #[test]
    fn best_transport_picks_lowest_rtt() {
        let m = PeerMetrics::new(Duration::from_secs(5), MetricsTuning::default());
        let candidates = [TransportKind::Tcp, TransportKind::Quic, TransportKind::Udp];
        m.record_rtt(TransportKind::Tcp, Duration::from_millis(50));
        m.record_rtt(TransportKind::Quic, Duration::from_millis(20));
        m.record_rtt(TransportKind::Udp, Duration::from_millis(15));

        // For best-effort, all three qualify; lowest RTT wins.
        assert_eq!(
            m.best_transport_for(
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &candidates
            ),
            Some(TransportKind::Udp)
        );
        // For RLL, QUIC wins on latency; TCP remains an acceptable fallback.
        assert_eq!(
            m.best_transport_for(
                ServiceLevel::ReliableLowLatency,
                RoutingMetric::ReliableLowLatencyCost,
                &candidates
            ),
            Some(TransportKind::Quic)
        );
        // For Reliable, both TCP and QUIC qualify (QUIC is strictly stronger);
        // QUIC wins on lowest RTT.
        assert_eq!(
            m.best_transport_for(
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &candidates
            ),
            Some(TransportKind::Quic)
        );
    }

    #[test]
    fn reliable_policy_prefers_higher_throughput_over_lower_rtt() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let candidates = [TransportKind::Tcp, TransportKind::Quic];

        {
            let mut g = m.inner.lock();
            g.insert(
                TransportKind::Tcp,
                LinkInner {
                    rtt_us: Some(5_000.0),
                    samples: 1,
                    sent: SlidingCounters {
                        bytes: 1_024,
                        window_start: Instant::now() - Duration::from_secs(1),
                        window: Duration::from_secs(60),
                    },
                    ..LinkInner::new(Duration::from_secs(60))
                },
            );
            g.insert(
                TransportKind::Quic,
                LinkInner {
                    rtt_us: Some(25_000.0),
                    samples: 1,
                    sent: SlidingCounters {
                        bytes: 1024 * 1024,
                        window_start: Instant::now() - Duration::from_secs(1),
                        window: Duration::from_secs(60),
                    },
                    ..LinkInner::new(Duration::from_secs(60))
                },
            );
        }

        assert_eq!(
            m.best_transport_for(
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &candidates
            ),
            Some(TransportKind::Quic)
        );
    }

    #[test]
    fn conversational_policy_can_upgrade_best_effort_from_jittery_udp() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let candidates = [TransportKind::Udp, TransportKind::Quic];

        m.record_rtt(TransportKind::Udp, Duration::from_millis(10));
        m.record_rtt(TransportKind::Udp, Duration::from_millis(250));
        m.record_rtt(TransportKind::Quic, Duration::from_millis(70));
        m.record_rtt(TransportKind::Quic, Duration::from_millis(71));

        assert_eq!(
            m.best_transport_for(
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &candidates
            ),
            Some(TransportKind::Udp)
        );
        assert_eq!(
            m.best_transport_for(
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
                &candidates
            ),
            Some(TransportKind::Quic)
        );
    }

    #[test]
    fn packet_loss_penalty_affects_transport_ranking() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let candidates = [TransportKind::Udp, TransportKind::Quic];

        m.record_rtt(TransportKind::Udp, Duration::from_millis(10));
        for _ in 0..16 {
            m.record_probe_delivered(TransportKind::Udp);
            m.record_probe_lost(TransportKind::Udp);
        }

        m.record_rtt(TransportKind::Quic, Duration::from_millis(15));
        m.record_probe_delivered(TransportKind::Quic);

        assert_eq!(
            m.best_transport_for(
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &candidates
            ),
            Some(TransportKind::Quic)
        );

        let udp = m
            .snapshot_per_transport()
            .get(&TransportKind::Udp)
            .unwrap()
            .packet_loss_ppm();
        assert_eq!(udp, 500_000);
    }

    #[test]
    fn packet_loss_ewma_tracks_probe_outcomes() {
        let m = PeerMetrics::new(
            Duration::from_secs(60),
            MetricsTuning {
                packet_loss_alpha: 0.5,
                ..MetricsTuning::default()
            },
        );

        m.record_probe_lost(TransportKind::Tcp);
        m.record_probe_delivered(TransportKind::Tcp);

        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert_eq!(tcp.probe_loss_ppm(), 500_000);
        assert_eq!(tcp.packet_loss_ewma_ppm(), 500_000);
        assert_eq!(tcp.packet_loss_ppm(), 0);
    }

    #[test]
    fn consecutive_probe_losses_increment_and_reset() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());

        m.record_probe_lost(TransportKind::Quic);
        m.record_probe_lost(TransportKind::Quic);
        let snap = m.snapshot_per_transport();
        assert_eq!(
            snap.get(&TransportKind::Quic)
                .unwrap()
                .consecutive_probe_losses(),
            2
        );

        m.record_probe_delivered(TransportKind::Quic);
        let snap = m.snapshot_per_transport();
        assert_eq!(
            snap.get(&TransportKind::Quic)
                .unwrap()
                .consecutive_probe_losses(),
            0
        );
    }

    #[test]
    fn rtt_floor_is_a_two_bucket_windowed_minimum() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut floor = RttFloor::default();
        assert_eq!(floor.baseline(t0), None);
        floor.record(40_000.0, at(0));
        floor.record(90_000.0, at(10));
        assert_eq!(floor.baseline(at(10)), Some(40_000.0));
        // The next bucket keeps the previous bucket's minimum in view.
        floor.record(70_000.0, at(130));
        assert_eq!(floor.baseline(at(130)), Some(40_000.0));
        // A path that stays slower is re-learned after two buckets.
        floor.record(70_000.0, at(260));
        assert_eq!(floor.baseline(at(260)), Some(70_000.0));
        // Without fresh samples the baseline goes stale.
        assert_eq!(floor.baseline(at(260) + RTT_FLOOR_BUCKET * 2), None);

        let link = LinkMetrics {
            rtt_us: 100_000.0,
            rtt_baseline_us: Some(40_000.0),
            ..LinkMetrics::default()
        };
        assert_eq!(link.queueing_delay_us(), Some(60_000.0));
        let below_floor = LinkMetrics {
            rtt_us: 30_000.0,
            ..link.clone()
        };
        assert_eq!(below_floor.queueing_delay_us(), Some(0.0));
        assert_eq!(LinkMetrics::default().queueing_delay_us(), None);
    }

    #[test]
    fn packet_loss_ewma_contributes_lower_weight_to_link_cost() {
        let clean = LinkMetrics {
            rtt_us: 10_000.0,
            samples: 1,
            ..LinkMetrics::default()
        };
        let historical_loss = LinkMetrics {
            loss: LossBreakdown::from_components(
                TransportKind::Udp,
                0,
                400_000,
                LOSS_EFFECTIVE_SAMPLE_FLOOR,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ),
            ..clean
        };
        let current_loss = LinkMetrics {
            loss: LossBreakdown::from_components(
                TransportKind::Udp,
                200_000,
                400_000,
                LOSS_EFFECTIVE_SAMPLE_FLOOR,
                LOSS_EFFECTIVE_SAMPLE_FLOOR,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ),
            ..clean
        };

        assert_eq!(clean.effective_packet_loss_ppm(), 0);
        assert_eq!(historical_loss.effective_packet_loss_ppm(), 100_000);
        assert_eq!(current_loss.effective_packet_loss_ppm(), 200_000);

        let clean_cost = clean
            .routing_cost(ServiceLevel::BestEffort, RoutingMetric::BestEffortCost)
            .unwrap();
        let historical_loss_cost = historical_loss
            .routing_cost(ServiceLevel::BestEffort, RoutingMetric::BestEffortCost)
            .unwrap();

        assert!(
            historical_loss_cost > clean_cost,
            "historical_loss_cost={historical_loss_cost} clean_cost={clean_cost}"
        );
    }

    #[test]
    fn stream_probe_loss_waits_for_sample_floor_and_is_capped() {
        let sparse = LossBreakdown::from_components(
            TransportKind::Kcp,
            MAX_PACKET_LOSS_PPM,
            MAX_PACKET_LOSS_PPM,
            LOSS_EFFECTIVE_SAMPLE_FLOOR - 1,
            LOSS_EFFECTIVE_SAMPLE_FLOOR - 1,
            LOSS_EFFECTIVE_SAMPLE_FLOOR - 1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(sparse.effective_loss_ppm(), 0);

        let stream = LossBreakdown::from_components(
            TransportKind::Kcp,
            MAX_PACKET_LOSS_PPM,
            MAX_PACKET_LOSS_PPM,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(
            stream.effective_loss_ppm(),
            STREAM_PROBE_LOSS_EFFECTIVE_CAP_PPM
        );

        let datagram = LossBreakdown::from_components(
            TransportKind::Udp,
            MAX_PACKET_LOSS_PPM,
            MAX_PACKET_LOSS_PPM,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        );
        assert_eq!(datagram.effective_loss_ppm(), MAX_PACKET_LOSS_PPM);
    }

    #[test]
    fn native_loss_waits_for_sample_floor_then_applies_cap() {
        let below_floor = LossBreakdown::from_components(
            TransportKind::Tcp,
            0,
            0,
            0,
            0,
            0,
            800_000,
            800_000,
            LOSS_EFFECTIVE_SAMPLE_FLOOR - 1,
            24,
            0,
            0,
            0,
        );
        assert_eq!(below_floor.effective_loss_ppm(), 0);

        let above_floor = LossBreakdown::from_components(
            TransportKind::Tcp,
            0,
            0,
            0,
            0,
            0,
            800_000,
            800_000,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            26,
            0,
            0,
            0,
        );
        assert_eq!(
            above_floor.effective_loss_ppm(),
            NATIVE_LOSS_EFFECTIVE_CAP_PPM
        );
    }

    #[test]
    fn route_loss_stream_full_native_loss_is_not_capped() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_native_loss_sample(TransportKind::Tcp, 40, 40);
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert!(
            tcp.route_loss_ppm() >= 950_000,
            "route loss {}",
            tcp.route_loss_ppm()
        );
        assert_eq!(tcp.effective_packet_loss_ppm(), 250_000);
        assert!(tcp.route_loss_sample_count() >= 32);
    }

    #[test]
    fn route_loss_small_sample_noise_is_ignored() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_native_loss_sample(TransportKind::Tcp, 7, 2);
        let snap = m.snapshot_per_transport();
        assert_eq!(snap.get(&TransportKind::Tcp).unwrap().route_loss_ppm(), 0);

        m.record_native_loss_sample(TransportKind::Tcp, 40, 0);
        let snap = m.snapshot_per_transport();
        let loss = snap.get(&TransportKind::Tcp).unwrap().route_loss_ppm();
        assert!(loss < 50_000, "route loss {loss}");
    }

    #[test]
    fn route_loss_stream_probe_is_half_weighted() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        for _ in 0..10 {
            m.record_probe_lost(TransportKind::Tcp);
            m.record_probe_lost(TransportKind::Udp);
        }
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap().route_loss_ppm();
        let udp = snap.get(&TransportKind::Udp).unwrap().route_loss_ppm();
        assert!((400_000..=440_000).contains(&tcp), "tcp route loss {tcp}");
        assert!(udp >= 850_000, "udp route loss {udp}");
    }

    #[test]
    fn route_loss_probe_only_clean_still_counts_as_evidence() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        for _ in 0..8 {
            m.record_probe_delivered(TransportKind::Tcp);
        }
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert_eq!(tcp.route_loss_ppm(), 0);
        assert!(
            tcp.route_loss_sample_count() >= 32,
            "samples {}",
            tcp.route_loss_sample_count()
        );
    }

    #[test]
    fn data_health_waits_for_sample_floor_and_is_capped() {
        let below_floor = LossBreakdown::from_components(
            TransportKind::Tcp,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            500_000,
            LOSS_EFFECTIVE_SAMPLE_FLOOR - 1,
            15,
        );
        assert_eq!(below_floor.effective_loss_ppm(), 0);

        let above_floor = LossBreakdown::from_components(
            TransportKind::Tcp,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            800_000,
            LOSS_EFFECTIVE_SAMPLE_FLOOR,
            26,
        );
        assert_eq!(
            above_floor.effective_loss_ppm(),
            DATA_HEALTH_EFFECTIVE_CAP_PPM
        );
    }

    #[test]
    fn peer_metrics_records_native_and_data_health_breakdown() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_native_loss_sample(TransportKind::Tcp, 40, 4);
        for _ in 0..31 {
            m.record_data_health_success(TransportKind::Tcp);
        }
        m.record_data_health_failure(TransportKind::Tcp);

        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert_eq!(tcp.native_loss_ppm(), 100_000);
        assert_eq!(tcp.native_loss_samples(), 40);
        assert_eq!(tcp.native_lost_samples(), 4);
        assert_eq!(tcp.data_health_ppm(), 31_250);
        assert_eq!(tcp.data_health_samples(), 32);
        assert_eq!(tcp.data_health_failures(), 1);
        assert_eq!(tcp.effective_packet_loss_ppm(), 50_000);
    }

    #[test]
    fn observed_throughput_is_directional_and_passive() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_probe_delivered(TransportKind::Tcp);
        m.record_payload_sent(TransportKind::Tcp, 100);
        m.record_payload_recv(TransportKind::Tcp, 50);
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert!(tcp.observed_sent_bps() > tcp.observed_recv_bps());
        assert_eq!(tcp.estimated_throughput_bps(), tcp.observed_sent_bps());
        assert!(tcp.throughput_confidence_ppm() > 0);
    }

    #[test]
    fn quality_score_prefers_stronger_composite_link() {
        assert_eq!(LinkMetrics::default().quality_score(), None);

        let tcp = LinkMetrics {
            rtt_us: 5_000.0,
            jitter_us: 75_000.0,
            sent_bytes: 1_024,
            window: Duration::from_secs(1),
            samples: 2,
            ..LinkMetrics::default()
        }
        .quality_score()
        .unwrap();
        let quic = LinkMetrics {
            rtt_us: 25_000.0,
            jitter_us: 1_000.0,
            sent_bytes: 1024 * 1024,
            window: Duration::from_secs(1),
            samples: 2,
            ..LinkMetrics::default()
        }
        .quality_score()
        .unwrap();

        assert!(quic > tcp, "quic={quic} tcp={tcp}");
    }

    #[test]
    fn bandwidth_counters_accumulate() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_payload_sent(TransportKind::Tcp, 1024);
        m.record_payload_recv(TransportKind::Tcp, 512);
        m.record_sent(TransportKind::Tcp, 2048);
        m.record_recv(TransportKind::Tcp, 1536);
        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();
        assert_eq!(tcp.sent_bytes, 1024);
        assert_eq!(tcp.recv_bytes, 512);
        assert_eq!(tcp.wire_sent_bytes(), 2048);
        assert_eq!(tcp.wire_recv_bytes(), 1536);
    }

    #[test]
    fn l1_compression_counters_report_ratios() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.record_l1_compression_sent(TransportKind::Tcp, 1_000, 400);
        m.record_l1_compression_recv(TransportKind::Tcp, 2_000, 1_000);

        let snap = m.snapshot_per_transport();
        let tcp = snap.get(&TransportKind::Tcp).unwrap();

        assert_eq!(tcp.l1_uncompressed_sent_bytes(), 1_000);
        assert_eq!(tcp.l1_encoded_sent_bytes(), 400);
        assert_eq!(tcp.l1_uncompressed_recv_bytes(), 2_000);
        assert_eq!(tcp.l1_encoded_recv_bytes(), 1_000);
        assert_eq!(tcp.l1_compression_sent_ratio(), Some(0.4));
        assert_eq!(tcp.l1_compression_recv_ratio(), Some(0.5));
        assert_eq!(tcp.l1_compression_total_ratio(), Some(1_400.0 / 3_000.0));
    }

    #[test]
    fn delivery_rate_takes_max_over_live_sessions() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let now = Instant::now();
        assert_eq!(m.delivery_rate_bps(TransportKind::Tcp, now), 0);

        m.publish_delivery_rate(TransportKind::Tcp, 1, Some(1_000_000), 5, 2);
        m.publish_delivery_rate(TransportKind::Tcp, 2, Some(3_000_000), 4, 1);
        // A session without an estimate contributes nothing to the maximum.
        m.publish_delivery_rate(TransportKind::Tcp, 3, None, 1, 0);
        m.publish_delivery_rate(TransportKind::Quic, 9, Some(500_000), 3, 0);

        let now = Instant::now();
        assert_eq!(m.delivery_rate_bps(TransportKind::Tcp, now), 3_000_000);
        assert_eq!(m.delivery_rate_bps(TransportKind::Quic, now), 500_000);
        assert_eq!(m.delivery_rate_bps(TransportKind::Kcp, now), 0);
        assert_eq!(m.delivery_rate_bps(TransportKind::Udp, now), 0);

        let snapshot = m.snapshot_per_transport_at(now);
        let tcp = snapshot.get(&TransportKind::Tcp).expect("tcp link");
        assert_eq!(tcp.delivery_rate_bps(), 3_000_000);
        assert_eq!(tcp.delivery_valid_samples(), 10);
        assert_eq!(tcp.delivery_app_limited_samples(), 3);
        let quic = snapshot.get(&TransportKind::Quic).expect("quic link");
        assert_eq!(quic.delivery_rate_bps(), 500_000);

        // Republishing a session replaces its entry.
        m.publish_delivery_rate(TransportKind::Tcp, 2, Some(100_000), 6, 1);
        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, Instant::now()),
            1_000_000
        );
    }

    #[test]
    fn cleared_session_stops_contributing() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        m.publish_delivery_rate(TransportKind::Tcp, 1, Some(3_000_000), 4, 1);
        m.publish_delivery_rate(TransportKind::Tcp, 2, Some(1_000_000), 2, 0);
        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, Instant::now()),
            3_000_000
        );

        m.clear_delivery_rate_session(TransportKind::Tcp, 1);
        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, Instant::now()),
            1_000_000
        );
        let snapshot = m.snapshot_per_transport_at(Instant::now());
        let tcp = snapshot.get(&TransportKind::Tcp).expect("tcp link");
        assert_eq!(tcp.delivery_rate_bps(), 1_000_000);
        assert_eq!(tcp.delivery_valid_samples(), 2);
        assert_eq!(tcp.delivery_app_limited_samples(), 0);

        // Clearing an unknown session or a transport without a link is a no-op
        // and must not create a link entry.
        m.clear_delivery_rate_session(TransportKind::Tcp, 77);
        m.clear_delivery_rate_session(TransportKind::Kcp, 1);
        assert!(
            m.snapshot_per_transport_at(Instant::now())
                .get(&TransportKind::Kcp)
                .is_none()
        );

        m.clear_delivery_rate_session(TransportKind::Tcp, 2);
        assert_eq!(m.delivery_rate_bps(TransportKind::Tcp, Instant::now()), 0);
        let snapshot = m.snapshot_per_transport_at(Instant::now());
        let tcp = snapshot.get(&TransportKind::Tcp).expect("tcp link");
        assert_eq!(tcp.delivery_rate_bps(), 0);
        assert_eq!(tcp.delivery_valid_samples(), 0);
    }

    #[test]
    fn stale_publication_is_ignored_after_ten_seconds() {
        let m = PeerMetrics::new(Duration::from_secs(60), MetricsTuning::default());
        let base = Instant::now();
        m.publish_delivery_rate_at(TransportKind::Tcp, 1, Some(2_000_000), 4, 1, base);

        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, base + Duration::from_secs(10)),
            2_000_000,
            "exactly the max age still counts"
        );
        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, base + Duration::from_secs(11)),
            0,
            "a publication older than 10 s is a dead sampler, not a capacity"
        );
        let snapshot = m.snapshot_per_transport_at(base + Duration::from_secs(11));
        let tcp = snapshot.get(&TransportKind::Tcp).expect("tcp link");
        assert_eq!(tcp.delivery_rate_bps(), 0);
        assert_eq!(tcp.delivery_valid_samples(), 0);

        // A fresh publication from another session wins; entries older than
        // twice the max age are pruned on publish.
        m.publish_delivery_rate_at(
            TransportKind::Tcp,
            2,
            Some(700_000),
            1,
            0,
            base + Duration::from_secs(25),
        );
        assert_eq!(
            m.delivery_rate_bps(TransportKind::Tcp, base + Duration::from_secs(25)),
            700_000
        );
        let sessions = m
            .inner
            .lock()
            .get(&TransportKind::Tcp)
            .map(|link| link.delivery.len());
        assert_eq!(sessions, Some(1), "the 25 s old session was pruned");
    }
}
