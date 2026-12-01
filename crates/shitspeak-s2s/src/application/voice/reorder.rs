//! Per-speaker reorder buffer for inbound voice frames.
//!
//! Sits between the dispatch task (which decodes inbound `OverlayData`
//! frames) and the [`AudioSink`] (which runs local fan-out). Holds only frames that arrived after an actual S2S sequence gap. In-order
//! frames emit immediately; a per-speaker deadline gives a repair copy a short
//! opportunity to close the gap before the buffered suffix emits in sequence
//! order. After each delivery, the next drain is due within 90% of that
//! packet's encoded duration, including across losses and empty buffers.
//!
//! All emit decisions are made under a single `parking_lot::Mutex`;
//! the lock is never held across an `await`. The dispatch task and the
//! deadline task both feed into the same single mpsc so that
//! `AudioSink::deliver` calls remain serialized (per-sender ordering is
//! preserved).
//!
//! `sender_epoch` distinguishes a restarted sender from a delayed copy of an
//! existing stream. A newer ordinary original resets the speaker state; late
//! same-epoch originals are discarded so they cannot rewind delivery.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use shitspeak_core::memory::ComponentMemory;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::trace;

use crate::application::config::VoiceConfig;
use crate::application::proto::VoiceFrame;
use crate::application::voice::metrics::{
    self, DuplicateReason, GapResolution, VoiceDeadlineWakeResult, VoiceReceiveResult,
};
use shitspeak_core::NodeIdentifier;
use shitspeak_voice::codec::{Audio, AudioPayload};

const ADAPTIVE_JITTER_DECAY_HOLDOFF_SAMPLES: u32 = 16;
const DEFAULT_MAX_USERS: u64 = 5_000;
const MIN_TRACKED_SPEAKERS: usize = 1_024;
const MAX_TRACKED_SPEAKERS: usize = 16_384;
/// Released holes remembered per speaker, bounding a flush across a large
/// sequence jump.
const MAX_RELEASED_HOLES: usize = 64;
/// Recently delivered sequences remembered per speaker, to tell a duplicate
/// (and which copy won) from a late arrival.
const DELIVERY_HISTORY: usize = 128;

/// One emit decision: forward the bundled `(from_immediate, frame)` to
/// the audio sink.
pub type Emission = (NodeIdentifier, VoiceFrame);

/// Provenance of one copy of a voice frame.
///
/// A proactive copy is eligible to establish delivery when it wins the race
/// with the original, but it must never rewind an established sender cursor.
/// Reactive repairs are still more constrained: they only fill an already
/// open gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum VoiceCopyKind {
    ReactiveRepair,
    Proactive,
    /// A frame XOR-reconstructed from a FEC parity block. Ranks above a
    /// proactive copy (it is byte-identical to the original and requires no
    /// extra wire credit) but below a true original, which always wins.
    Fec,
    Original,
}

impl VoiceCopyKind {
    fn is_reactive_repair(self) -> bool {
        matches!(self, Self::ReactiveRepair)
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ReactiveRepair => "repair",
            Self::Proactive => "proactive",
            Self::Fec => "fec",
            Self::Original => "original",
        }
    }
}

fn rejected(reason: DuplicateReason, copy: VoiceCopyKind) -> ReorderResultCount {
    ReorderResultCount::new(VoiceReceiveResult::DuplicateOrLate { reason, copy }, 1)
}

/// Internal form of an emitted frame that preserves whether this exact copy
/// was the tree's one alternate repair. The public reorder API intentionally
/// retains its original tuple shape; only the voice ingress needs this
/// additional delivery provenance.
#[derive(Debug, Clone)]
pub(crate) struct ReorderEmission {
    from: NodeIdentifier,
    frame: VoiceFrame,
    copy_kind: VoiceCopyKind,
}

impl ReorderEmission {
    fn new(from: NodeIdentifier, frame: VoiceFrame, copy_kind: VoiceCopyKind) -> Self {
        Self {
            from,
            frame,
            copy_kind,
        }
    }

    pub(crate) fn into_parts(self) -> (NodeIdentifier, VoiceFrame, bool) {
        (self.from, self.frame, self.copy_kind.is_reactive_repair())
    }

    pub(crate) fn from(&self) -> NodeIdentifier {
        self.from
    }

    pub(crate) fn frame(&self) -> &VoiceFrame {
        &self.frame
    }

    fn into_emission(self) -> Emission {
        (self.from, self.frame)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReorderResultCount {
    result: VoiceReceiveResult,
    count: usize,
}

impl ReorderResultCount {
    fn new(result: VoiceReceiveResult, count: usize) -> Self {
        Self { result, count }
    }

    pub(crate) fn result(self) -> VoiceReceiveResult {
        self.result
    }

    pub(crate) fn count(self) -> usize {
        self.count
    }
}

/// One peer's share of a deadline flush in a single drain pass.
///
/// When a chunk's chunk-hold budget exhausts, the whole buffered chunk emits
/// at once. `count` is how many of those frames arrived via `from`, and
/// `max_held_delay_us` is the longest any flushed chunk was held beyond the
/// in-order skew tolerance. This is the receiver-side UX symptom (delayed
/// playout) attributed to the immediate peer that carried the frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlushByPeer {
    pub from: NodeIdentifier,
    pub count: usize,
    pub max_held_delay_us: u64,
}

/// A copy of a sequence that arrived after the reorder had released past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LateArrival {
    sender_session: u32,
    copy_kind: VoiceCopyKind,
    after_release: Duration,
    first: bool,
}

impl LateArrival {
    pub(crate) fn sender_session(self) -> u32 {
        self.sender_session
    }

    pub(crate) fn copy_kind(self) -> VoiceCopyKind {
        self.copy_kind
    }

    /// How long after the release the copy arrived: the extra wait that would
    /// have delivered it in order.
    pub(crate) fn after_release(self) -> Duration {
        self.after_release
    }

    /// Whether this is the first copy of any kind to reach the hole: the
    /// earliest any listener could have had the frame.
    pub(crate) fn first(self) -> bool {
        self.first
    }
}

/// A run of consecutive sequences one deadline flush released past without
/// emitting them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReleasedRun {
    sender_session: u32,
    missing_frames: u64,
}

impl ReleasedRun {
    pub(crate) fn sender_session(self) -> u32 {
        self.sender_session
    }

    pub(crate) fn missing_frames(self) -> u64 {
        self.missing_frames
    }
}

/// A sequence a deadline flush released past without emitting it.
#[derive(Debug, Clone, Copy)]
struct ReleasedHole {
    seq: u64,
    released_at: Instant,
    /// Whether any copy of it has arrived since the release.
    seen: bool,
}

#[derive(Debug, Default)]
pub(crate) struct ReorderReport {
    emissions: Vec<ReorderEmission>,
    results: Vec<ReorderResultCount>,
    pending_total: usize,
    opened_gap: Option<GapReport>,
    flushes_by_peer: Vec<FlushByPeer>,
    late_arrivals: Vec<LateArrival>,
    released_runs: Vec<ReleasedRun>,
}

impl ReorderReport {
    fn new(
        emissions: Vec<ReorderEmission>,
        results: Vec<ReorderResultCount>,
        pending_total: usize,
        opened_gap: Option<GapReport>,
    ) -> Self {
        Self {
            emissions,
            results,
            pending_total,
            opened_gap,
            flushes_by_peer: Vec::new(),
            late_arrivals: Vec::new(),
            released_runs: Vec::new(),
        }
    }

    /// Deadline flushes attributed per immediate peer, including the held
    /// delay each chunk was forced to absorb before release.
    pub(crate) fn flushes_by_peer(&self) -> &[FlushByPeer] {
        &self.flushes_by_peer
    }

    pub(crate) fn result_counts(&self) -> &[ReorderResultCount] {
        &self.results
    }

    /// Copies that arrived for sequences already released past.
    pub(crate) fn late_arrivals(&self) -> &[LateArrival] {
        &self.late_arrivals
    }

    /// Runs of sequences deadline flushes released past without emitting.
    pub(crate) fn released_runs(&self) -> &[ReleasedRun] {
        &self.released_runs
    }

    pub(crate) fn pending_total(&self) -> usize {
        self.pending_total
    }

    /// The one transition from no pending suffix to an open S2S sequence gap.
    /// Ingress uses this to schedule exactly one repair request.
    pub(crate) fn opened_gap(&self) -> Option<GapReport> {
        self.opened_gap
    }

    pub(crate) fn into_emissions(self) -> Vec<Emission> {
        self.emissions
            .into_iter()
            .map(ReorderEmission::into_emission)
            .collect()
    }

    pub(crate) fn into_marked_emissions(self) -> Vec<ReorderEmission> {
        self.emissions
    }

    /// An empty report, used as the accumulator when FEC reconstruction
    /// pushes several recovered frames in one dispatch step.
    pub(crate) fn empty() -> Self {
        Self {
            emissions: Vec::new(),
            results: Vec::new(),
            pending_total: 0,
            opened_gap: None,
            flushes_by_peer: Vec::new(),
            late_arrivals: Vec::new(),
            released_runs: Vec::new(),
        }
    }

    /// Fold a second report into this one. `opened_gap` keeps the first
    /// non-None: the same sequence gap cannot open twice in one dispatch
    /// step, and the data push that armed it must win over any reconstructed
    /// pushes that follow.
    pub(crate) fn merge(mut self, other: ReorderReport) -> Self {
        self.emissions.extend(other.emissions);
        self.results.extend(other.results);
        self.pending_total = other.pending_total;
        if self.opened_gap.is_none() {
            self.opened_gap = other.opened_gap;
        }
        self.flushes_by_peer.extend(other.flushes_by_peer);
        self.late_arrivals.extend(other.late_arrivals);
        self.released_runs.extend(other.released_runs);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GapReport {
    pub from: NodeIdentifier,
    pub sender_session: u32,
    pub sender_epoch: u64,
    pub first_seq: u64,
    pub last_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceRouteHint {
    path_latency_us: u64,
    jitter_us: u64,
    loss_ppm: u32,
}

impl VoiceRouteHint {
    pub fn new(path_latency_us: u64, jitter_us: u64, loss_ppm: u32) -> Self {
        Self {
            path_latency_us,
            jitter_us,
            loss_ppm,
        }
    }
}

const MIN_HISTOGRAM_BUCKETS: usize = 8;
const MAX_HISTOGRAM_BUCKETS: usize = 128;

/// Self-normalizing exponential histogram of relative arrival delay
/// (lateness only — early arrivals are clamped to zero), in milliseconds.
/// Every sample decays all buckets by `forgetting_factor` then adds
/// `(1 - forgetting_factor)` mass to the sample's bucket, so the histogram is
/// always implicitly normalized to (at most) 1.0 without a separate
/// renormalization pass.
struct DelayHistogram {
    buckets: Vec<f32>,
    sample_count: u32,
}

impl DelayHistogram {
    fn new(bucket_count: usize) -> Self {
        Self {
            buckets: vec![0.0; bucket_count.max(1)],
            sample_count: 0,
        }
    }

    /// Zero-capacity variant used when adaptive jitter is disabled, so
    /// disabled deployments pay no per-speaker memory/CPU cost.
    fn disabled() -> Self {
        Self {
            buckets: Vec::new(),
            sample_count: 0,
        }
    }

    fn record(&mut self, relative_delay_ms: f64, bucket_ms: u64, forgetting_factor: f64) {
        if self.buckets.is_empty() {
            return;
        }
        let bucket_ms = bucket_ms.max(1) as f64;
        let idx = (relative_delay_ms.max(0.0) / bucket_ms).floor() as usize;
        let idx = idx.min(self.buckets.len() - 1);
        let factor = forgetting_factor.clamp(0.0, 0.999_999) as f32;
        for bucket in &mut self.buckets {
            *bucket *= factor;
        }
        self.buckets[idx] += 1.0 - factor;
        self.sample_count = self.sample_count.saturating_add(1);
    }

    /// The smallest bucket's upper edge whose cumulative mass — normalized by
    /// the histogram's ACTUAL accumulated total, not an assumed 1.0 — is at or
    /// past `percentile`. Returns `None` before `min_samples` samples have been
    /// recorded (cold start).
    fn percentile_ms(&self, percentile: f64, bucket_ms: u64, min_samples: u32) -> Option<u64> {
        if self.buckets.is_empty() || self.sample_count < min_samples {
            return None;
        }
        let total: f32 = self.buckets.iter().sum();
        if total <= 0.0 {
            return None;
        }
        let threshold = total * (percentile / 100.0) as f32;
        let mut cumulative = 0.0f32;
        for (i, mass) in self.buckets.iter().enumerate() {
            cumulative += mass;
            if cumulative >= threshold {
                return Some((i as u64 + 1) * bucket_ms.max(1));
            }
        }
        Some(self.buckets.len() as u64 * bucket_ms.max(1))
    }
}

/// Public reorder gate. Cheap to clone — internally `Arc`-wrapped.
pub struct Reorderer {
    cfg: VoiceConfig,
    max_users: Arc<AtomicU64>,
    state: Mutex<ReorderInner>,
    deadline_notify: Arc<Notify>,
    deadline_wake_pending: AtomicBool,
    deadline_wake_ack: Notify,
    histogram_bucket_ms: u64,
    histogram_bucket_count: usize,
}

struct ReorderInner {
    per_sender: HashMap<u32, SenderState>,
    deadlines: BinaryHeap<Reverse<(Instant, u32)>>,
    idle_deadlines: BinaryHeap<Reverse<(Instant, u32)>>,
    total_pending: usize,
}

struct SenderState {
    sender_epoch: u64,
    next_seq: u64,
    pending: BTreeMap<u64, ReorderEmission>,
    deadline: Option<Instant>,
    /// End of the initial reorder wait, before any optional extra hold.
    hold_started_at: Option<Instant>,
    /// Fixed when the gap opens; partial repairs cannot extend this expiry.
    gap_expires_at: Option<Instant>,
    adaptive_delay_ms: u64,
    decay_holdoff_run: u32,
    last_activity: Instant,
    /// Delivery cadence survives an empty buffer until the speaker is pruned.
    next_flush_at: Option<Instant>,
    /// Sequences a deadline flush released past without ever emitting, with
    /// the release time. The earliest surviving copy of one may still emit
    /// late, once, within the configured late-fill window.
    released_holes: VecDeque<ReleasedHole>,
    /// The last [`DELIVERY_HISTORY`] delivered sequences and which kind of
    /// copy delivered each.
    delivered: VecDeque<(u64, VoiceCopyKind)>,
    delay_histogram: DelayHistogram,
    last_arrival_seq: Option<u64>,
    last_arrival_at: Option<Instant>,
}

impl SenderState {
    fn record_delivered(&mut self, emissions: &[ReorderEmission]) {
        for emission in emissions {
            self.delivered
                .push_back((emission.frame.s2s_seq, emission.copy_kind));
        }
        while self.delivered.len() > DELIVERY_HISTORY {
            self.delivered.pop_front();
        }
    }

    /// When a flush released past `seq` without emitting it, if it did, and
    /// whether this is the first copy to arrive since. Marks the hole seen.
    fn observe_released(&mut self, seq: u64) -> Option<(Instant, bool)> {
        let hole = self
            .released_holes
            .iter_mut()
            .find(|hole| hole.seq == seq)?;
        let first = !hole.seen;
        hole.seen = true;
        Some((hole.released_at, first))
    }

    /// Why a sequence below the delivery cursor is being rejected.
    fn below_cursor_reason(&self, seq: u64) -> DuplicateReason {
        if let Some((_, copy)) = self
            .delivered
            .iter()
            .rev()
            .find(|(delivered, _)| *delivered == seq)
        {
            return DuplicateReason::AlreadyDelivered(*copy);
        }
        if self.released_holes.iter().any(|hole| hole.seq == seq) {
            return DuplicateReason::LateAfterRelease;
        }
        DuplicateReason::Untracked
    }
}

impl Reorderer {
    pub fn new(cfg: VoiceConfig) -> Arc<Self> {
        Self::new_with_capacity_source(cfg, Arc::new(AtomicU64::new(DEFAULT_MAX_USERS)))
    }

    /// Construct a reorderer whose tracked-speaker limit follows the shared
    /// runtime user-capacity source. Existing streams are never evicted when
    /// the configured capacity falls; the current value gates only new state.
    pub(crate) fn new_with_capacity_source(
        cfg: VoiceConfig,
        max_users: Arc<AtomicU64>,
    ) -> Arc<Self> {
        let histogram_bucket_ms = cfg.adaptive_jitter_histogram_bucket_ms.max(1);
        let histogram_bucket_count =
            ((cfg.adaptive_jitter_max_delay_ms / histogram_bucket_ms) as usize + 1)
                .clamp(MIN_HISTOGRAM_BUCKETS, MAX_HISTOGRAM_BUCKETS);
        let reorderer = Arc::new(Self {
            cfg,
            max_users,
            state: Mutex::new(ReorderInner {
                per_sender: HashMap::new(),
                deadlines: BinaryHeap::new(),
                idle_deadlines: BinaryHeap::new(),
                total_pending: 0,
            }),
            deadline_notify: Arc::new(Notify::new()),
            deadline_wake_pending: AtomicBool::new(false),
            deadline_wake_ack: Notify::new(),
            histogram_bucket_ms,
            histogram_bucket_count,
        });
        shitspeak_core::memory::register_owner(&reorderer, |reorderer, out| {
            reorderer.memory_report(out);
        });
        reorderer
    }

    /// Cheap memory probe for the scrape path: two O(1) reads of maintained
    /// counters. The reorder lock is taken with `try_lock` because the push
    /// path holds it on every voice frame; a contended scrape is skipped.
    pub(crate) fn memory_report(&self, out: &mut Vec<ComponentMemory>) {
        let Some(state) = self.state.try_lock() else {
            return;
        };
        out.push(ComponentMemory::new(
            "voice_reorder_senders",
            state.per_sender.len(),
        ));
        out.push(ComponentMemory::new(
            "voice_reorder_pending_frames",
            state.total_pending,
        ));
    }

    pub fn deadline_notify(&self) -> Arc<Notify> {
        self.deadline_notify.clone()
    }

    pub fn config(&self) -> &VoiceConfig {
        &self.cfg
    }

    /// Maximum concurrently tracked speaker streams for the current runtime
    /// user limit. It intentionally applies only to new stream admission.
    pub(crate) fn tracked_speaker_capacity(&self) -> usize {
        self.max_users
            .load(Ordering::Relaxed)
            .saturating_mul(2)
            .clamp(MIN_TRACKED_SPEAKERS as u64, MAX_TRACKED_SPEAKERS as u64) as usize
    }

    pub(crate) fn tracked_speaker_count(&self) -> usize {
        self.state.lock().per_sender.len()
    }

    /// Cheap preflight for computing route quality outside the reorder lock.
    /// The subsequent push remains authoritative if state changes meanwhile.
    pub(crate) fn may_arm_gap(&self, frame: &VoiceFrame, copy_kind: VoiceCopyKind) -> bool {
        if self.cfg.reorder_disabled || copy_kind != VoiceCopyKind::Original {
            return false;
        }
        let state = self.state.lock();
        let Some(entry) = state.per_sender.get(&frame.sender_session) else {
            return false;
        };
        if entry.sender_epoch != frame.sender_epoch
            || entry.gap_expires_at.is_some()
            || frame.s2s_seq <= entry.next_seq
        {
            return false;
        }
        if let Some(existing) = entry.pending.get(&frame.s2s_seq) {
            return copy_kind > existing.copy_kind;
        }
        let per_sender_cap = self.cfg.reorder_max_buffered_frames;
        if per_sender_cap == 0 {
            return false;
        }
        let evicts_tail = if entry.pending.len() >= per_sender_cap {
            let Some(farthest_seq) = entry.pending.keys().next_back().copied() else {
                return false;
            };
            if frame.s2s_seq > farthest_seq {
                return false;
            }
            true
        } else {
            false
        };
        let pending_after_eviction = state.total_pending.saturating_sub(usize::from(evicts_tail));
        pending_after_eviction < self.cfg.reorder_max_total_buffer
    }

    /// Earliest gap or idle-pruning deadline. Used by the deadline task to
    /// decide how long to sleep.
    pub fn next_deadline(&self) -> Option<Instant> {
        let state = self.state.lock();
        match (state.deadlines.peek(), state.idle_deadlines.peek()) {
            (Some(Reverse((deadline, _))), Some(Reverse((idle, _)))) => {
                Some((*deadline).min(*idle))
            }
            (Some(Reverse((deadline, _))), None) => Some(*deadline),
            (None, Some(Reverse((idle, _)))) => Some(*idle),
            (None, None) => None,
        }
    }

    fn adaptive_delay_bounds_ms(&self) -> (u64, u64) {
        let min = self.cfg.adaptive_jitter_min_delay_ms;
        let max = self.cfg.adaptive_jitter_max_delay_ms.max(min);
        (min, max)
    }

    fn initial_adaptive_delay_ms(&self) -> u64 {
        let (min, max) = self.adaptive_delay_bounds_ms();
        self.cfg.reorder_max_delay_ms.clamp(min, max)
    }

    pub fn route_repair_delay_ms_for_config(cfg: &VoiceConfig, hint: VoiceRouteHint) -> u64 {
        let min = cfg.adaptive_jitter_min_delay_ms;
        let base = cfg
            .reorder_max_delay_ms
            .clamp(min, cfg.adaptive_jitter_max_delay_ms.max(min));
        let path_ms = hint.path_latency_us.saturating_add(999) / 1_000;
        let jitter_ms = hint.jitter_us.saturating_add(999) / 1_000;
        let loss_margin_ms = u64::from(hint.loss_ppm / 1_000).min(100);
        let route_delay = path_ms
            .saturating_add(jitter_ms.saturating_mul(3))
            .saturating_add(loss_margin_ms)
            .saturating_add(20);
        base.max(route_delay).min(cfg.repair_cache_ms.max(base))
    }

    pub fn route_repair_delay_ms(&self, hint: VoiceRouteHint) -> u64 {
        Self::route_repair_delay_ms_for_config(&self.cfg, hint)
    }

    fn effective_delay_ms(&self, entry: &SenderState) -> u64 {
        if self.cfg.adaptive_jitter_enabled {
            entry.adaptive_delay_ms
        } else {
            self.initial_adaptive_delay_ms()
        }
    }

    fn effective_route_delay_ms(
        &self,
        entry: &SenderState,
        route_hint: Option<VoiceRouteHint>,
    ) -> u64 {
        let base = self.effective_delay_ms(entry);
        let Some(hint) = route_hint else {
            return base;
        };
        base.max(self.route_repair_delay_ms(hint))
            .min(self.adaptive_delay_bounds_ms().1)
    }

    fn arm_gap(
        &self,
        state: &mut ReorderInner,
        entry: &mut SenderState,
        session: u32,
        from: NodeIdentifier,
        sender_epoch: u64,
        route_hint: Option<VoiceRouteHint>,
        now: Instant,
    ) -> GapReport {
        let delay_ms = self.effective_route_delay_ms(entry, route_hint);
        let total_delay_ms = delay_ms
            .saturating_add(self.cfg.chunk_hold_budget_ms)
            .min(self.adaptive_delay_bounds_ms().1);
        let deadline = now + Duration::from_millis(delay_ms);
        entry.deadline = Some(deadline);
        entry.hold_started_at = Some(deadline);
        entry.gap_expires_at = Some(now + Duration::from_millis(total_delay_ms));
        state.deadlines.push(Reverse((deadline, session)));
        self.deadline_notify.notify_one();
        let first_pending = entry
            .pending
            .keys()
            .next()
            .copied()
            .expect("a gap is armed only after buffering a suffix");
        GapReport {
            from,
            sender_session: session,
            sender_epoch,
            first_seq: entry.next_seq,
            last_seq: first_pending.saturating_sub(1),
        }
    }

    /// The absolute instant beyond which an open gap is permanently missed.
    /// The initial wait and optional hold share one total jitter budget.
    fn gap_hold_deadline(&self, entry: &SenderState) -> Option<Instant> {
        entry.gap_expires_at.or(entry.deadline)
    }

    /// Whether a repair can still fill the gap within the receiver budget.
    fn gap_is_live(&self, entry: &SenderState, now: Instant) -> bool {
        if entry.pending.is_empty() {
            return false;
        }
        matches!(entry.gap_expires_at, Some(deadline) if deadline > now)
    }

    /// Whether the chunk is currently being held beyond the in-order skew
    /// tolerance (the skew deadline has passed and the hold budget has not).
    fn chunk_in_hold(&self, entry: &SenderState, now: Instant) -> bool {
        let Some(started) = entry.hold_started_at else {
            return false;
        };
        started <= now && matches!(self.gap_hold_deadline(entry), Some(deadline) if deadline > now)
    }

    fn new_delay_histogram(&self) -> DelayHistogram {
        if self.cfg.adaptive_jitter_enabled {
            DelayHistogram::new(self.histogram_bucket_count)
        } else {
            DelayHistogram::disabled()
        }
    }

    fn observe_arrival_and_update_delay(
        &self,
        entry: &mut SenderState,
        seq: u64,
        nominal_duration_ms: f64,
        now: Instant,
    ) {
        let (Some(last_seq), Some(last_at)) = (entry.last_arrival_seq, entry.last_arrival_at)
        else {
            // First arrival ever observed for this stream/epoch: seed the
            // watermark only. There is no prior point to measure a delta
            // against yet.
            entry.last_arrival_seq = Some(seq);
            entry.last_arrival_at = Some(now);
            return;
        };
        if seq <= last_seq {
            // A duplicate, or a genuinely out-of-order arrival for a sequence
            // at or below our watermark. We cannot recover a real send-time
            // delta for it without a per-packet timestamp (which the wire
            // format does not carry), so it neither contributes a sample nor
            // advances the watermark.
            return;
        }
        let seq_delta = seq.saturating_sub(last_seq) as f64;
        let expected_ms = seq_delta * nominal_duration_ms.max(0.1);
        let observed_ms = now.saturating_duration_since(last_at).as_secs_f64() * 1000.0;
        let relative_delay_ms = (observed_ms - expected_ms).max(0.0);

        entry.delay_histogram.record(
            relative_delay_ms,
            self.histogram_bucket_ms,
            self.cfg.adaptive_jitter_histogram_forgetting_factor,
        );
        entry.last_arrival_seq = Some(seq);
        entry.last_arrival_at = Some(now);
        self.reconcile_adaptive_delay(entry);
    }

    fn reconcile_adaptive_delay(&self, entry: &mut SenderState) {
        if !self.cfg.adaptive_jitter_enabled {
            return;
        }
        let (min, max) = self.adaptive_delay_bounds_ms();
        let Some(target) = entry.delay_histogram.percentile_ms(
            f64::from(self.cfg.adaptive_jitter_target_percentile),
            self.histogram_bucket_ms,
            self.cfg.adaptive_jitter_min_samples,
        ) else {
            // Still cold — keep the bootstrap/reorder_max_delay_ms value.
            return;
        };
        let target = target.clamp(min, max);

        if target > entry.adaptive_delay_ms {
            // Attack: react immediately to a fatter tail.
            entry.adaptive_delay_ms = target;
            entry.decay_holdoff_run = 0;
        } else if target < entry.adaptive_delay_ms {
            // Decay: only after sustained evidence the tail has genuinely
            // shrunk, and then only by one bounded step, never straight to
            // the new target — avoids oscillation/premature tightening.
            entry.decay_holdoff_run = entry.decay_holdoff_run.saturating_add(1);
            if entry.decay_holdoff_run >= ADAPTIVE_JITTER_DECAY_HOLDOFF_SAMPLES {
                entry.adaptive_delay_ms = entry
                    .adaptive_delay_ms
                    .saturating_sub(self.cfg.adaptive_jitter_decay_step_ms)
                    .max(target)
                    .max(min);
                entry.decay_holdoff_run = 0;
            }
        } else {
            entry.decay_holdoff_run = 0;
        }
    }

    fn record_flush_timeout_sample(&self, entry: &mut SenderState) {
        if !self.cfg.adaptive_jitter_enabled {
            return;
        }
        // We don't know how late the missing frame truly was — only that the
        // whole gap budget elapsed without it arriving. Treat this as a
        // maximal-lateness sample so the histogram's tail, and therefore the
        // percentile target, reflects the loss on the very next reconcile.
        let (_, max) = self.adaptive_delay_bounds_ms();
        entry.delay_histogram.record(
            max as f64,
            self.histogram_bucket_ms,
            self.cfg.adaptive_jitter_histogram_forgetting_factor,
        );
        self.reconcile_adaptive_delay(entry);
    }

    fn idle_reset_duration(&self) -> Duration {
        Duration::from_millis(self.cfg.reorder_idle_reset_ms.max(1))
    }

    fn enqueue_idle_deadline(&self, state: &mut ReorderInner, session: u32, now: Instant) {
        let deadline = now + self.idle_reset_duration();
        let current_earliest = match (state.deadlines.peek(), state.idle_deadlines.peek()) {
            (Some(Reverse((gap, _))), Some(Reverse((idle, _)))) => Some((*gap).min(*idle)),
            (Some(Reverse((gap, _))), None) => Some(*gap),
            (None, Some(Reverse((idle, _)))) => Some(*idle),
            (None, None) => None,
        };
        state.idle_deadlines.push(Reverse((deadline, session)));
        // A quiet stream has no gap deadline to wake the task, so interrupt a
        // current sleep only when this creates an earlier deadline.
        if match current_earliest {
            Some(current) => deadline < current,
            None => true,
        } {
            self.deadline_notify.notify_one();
        }
    }

    fn prune_idle(&self, state: &mut ReorderInner, now: Instant) {
        while let Some(Reverse((deadline, session))) = state.idle_deadlines.peek().copied() {
            if deadline > now {
                break;
            }
            state.idle_deadlines.pop();

            let Some(entry) = state.per_sender.get(&session) else {
                continue;
            };
            let current_deadline = entry.last_activity + self.idle_reset_duration();
            if current_deadline > now {
                // The speaker was active after this timer was armed. Requeue
                // once at its actual idle boundary instead of per packet.
                state
                    .idle_deadlines
                    .push(Reverse((current_deadline, session)));
                continue;
            }

            let removed = state
                .per_sender
                .remove(&session)
                .expect("sender state existed while pruning");
            state.total_pending = state.total_pending.saturating_sub(removed.pending.len());
        }
    }

    /// Push an inbound delivery through the gate. Returns the sequence
    /// of frames the caller should hand to the audio sink, in the order
    /// they're returned. May be empty (frame is buffered) or contain
    /// multiple entries (the frame closed a gap and drained pending).
    pub fn push(&self, from: NodeIdentifier, frame: VoiceFrame) -> Vec<Emission> {
        self.push_with_route_hint(from, frame, None)
    }

    /// Push an inbound delivery with an optional route-quality hint. The hint
    /// can extend the initial repair wait up to the total jitter budget.
    pub fn push_with_route_hint(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
    ) -> Vec<Emission> {
        self.push_with_route_hint_report(from, frame, route_hint)
            .into_emissions()
    }

    pub(crate) fn push_with_route_hint_report(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
    ) -> ReorderReport {
        self.push_with_route_hint_report_with_copy_kind(
            from,
            frame,
            route_hint,
            VoiceCopyKind::Original,
        )
    }

    /// Compatibility entry point for callers that only distinguish ordinary
    /// originals from reactive repairs. New callers should retain proactive
    /// provenance with [`VoiceCopyKind`].
    #[cfg(test)]
    pub(crate) fn push_with_route_hint_report_with_repair(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
        is_repair: bool,
    ) -> ReorderReport {
        let copy_kind = if is_repair {
            VoiceCopyKind::ReactiveRepair
        } else {
            VoiceCopyKind::Original
        };
        self.push_with_route_hint_report_with_copy_kind(from, frame, route_hint, copy_kind)
    }

    pub(crate) fn push_with_route_hint_report_with_copy_kind(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
        copy_kind: VoiceCopyKind,
    ) -> ReorderReport {
        self.push_with_clock(from, frame, route_hint, copy_kind, Instant::now)
    }

    #[cfg(test)]
    fn push_at(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
        copy_kind: VoiceCopyKind,
        now: Instant,
    ) -> ReorderReport {
        self.push_with_clock(from, frame, route_hint, copy_kind, || now)
    }

    fn push_with_clock(
        &self,
        from: NodeIdentifier,
        frame: VoiceFrame,
        route_hint: Option<VoiceRouteHint>,
        copy_kind: VoiceCopyKind,
        clock: impl FnOnce() -> Instant,
    ) -> ReorderReport {
        if self.cfg.reorder_disabled {
            return ReorderReport::new(
                vec![ReorderEmission::new(from, frame, copy_kind)],
                vec![ReorderResultCount::new(VoiceReceiveResult::InOrder, 1)],
                0,
                None,
            );
        }

        let mut report = ReorderReport::empty();
        let mut state = self.state.lock();
        let session = frame.sender_session;
        let frame_seq = frame.s2s_seq;
        let sender_epoch = frame.sender_epoch;
        let now = clock();
        self.prune_idle(&mut state, now);

        // A reactive repair cannot create a speaker stream. An original or
        // proactive copy may bootstrap when it wins the race to the receiver.
        if !state.per_sender.contains_key(&session) && copy_kind.is_reactive_repair() {
            report
                .results
                .push(rejected(DuplicateReason::RepairWithoutStream, copy_kind));
            report.pending_total = state.total_pending;
            return report;
        }

        if !state.per_sender.contains_key(&session)
            && state.per_sender.len() >= self.tracked_speaker_capacity()
        {
            report.results.push(ReorderResultCount::new(
                VoiceReceiveResult::SpeakerStateDrop,
                1,
            ));
            report.pending_total = state.total_pending;
            return report;
        }

        // Bootstrap from the first original or proactive sequence instead of
        // assuming a source always starts at zero.
        let initial_adaptive_delay_ms = self.initial_adaptive_delay_ms();
        if !state.per_sender.contains_key(&session) {
            state.per_sender.insert(
                session,
                SenderState {
                    sender_epoch,
                    next_seq: frame_seq,
                    pending: BTreeMap::new(),
                    deadline: None,
                    hold_started_at: None,
                    gap_expires_at: None,
                    adaptive_delay_ms: initial_adaptive_delay_ms,
                    decay_holdoff_run: 0,
                    last_activity: now,
                    next_flush_at: None,
                    released_holes: VecDeque::new(),
                    delivered: VecDeque::new(),
                    delay_histogram: self.new_delay_histogram(),
                    last_arrival_seq: None,
                    last_arrival_at: None,
                },
            );
            self.enqueue_idle_deadline(&mut state, session, now);
        }

        // Take the speaker state out of the map while deciding this frame so
        // global pending/deadline accounting remains independent of the
        // per-speaker buffer borrow.
        let mut entry = state
            .per_sender
            .remove(&session)
            .expect("speaker state was just inserted or already present");

        // A newer ordinary original is the sender-restart discriminator. A
        // proactive or reactive copy must never reset an established stream,
        // and a delayed frame from an older epoch cannot be useful anymore.
        if sender_epoch != entry.sender_epoch {
            if sender_epoch < entry.sender_epoch || copy_kind != VoiceCopyKind::Original {
                report
                    .results
                    .push(rejected(DuplicateReason::StaleEpoch, copy_kind));
                return self.finish_push(&mut state, session, entry, report, now);
            }

            let dropped = std::mem::take(&mut entry.pending).len();
            state.total_pending = state.total_pending.saturating_sub(dropped);
            entry.sender_epoch = sender_epoch;
            entry.next_seq = frame_seq;
            entry.deadline = None;
            entry.hold_started_at = None;
            entry.gap_expires_at = None;
            entry.adaptive_delay_ms = initial_adaptive_delay_ms;
            entry.decay_holdoff_run = 0;
            entry.next_flush_at = None;
            entry.released_holes.clear();
            entry.delivered.clear();
            entry.delay_histogram = self.new_delay_histogram();
            entry.last_arrival_seq = None;
            entry.last_arrival_at = None;
        }
        entry.last_activity = now;

        if self
            .gap_hold_deadline(&entry)
            .is_some_and(|deadline| deadline <= now)
        {
            let drained = self.flush_pending(session, &mut entry, now, &mut report);
            state.total_pending = state.total_pending.saturating_sub(drained);
        }

        // Once a stream has advanced, every lower same-epoch sequence is a
        // duplicate or late arrival. Rewinding here re-emits audio and breaks
        // the receiver's monotonic stream contract. The one exception is the
        // earliest copy of a hole a flush released past without emitting: it
        // has never been played, so it emits once, out of order, within the
        // late-fill window, and leaves the delivery cadence untouched. Which
        // copy kind wins that race is up to the network, not the policy: a
        // copy that lands at +10 ms still fits a default client's 10 ms
        // margin, while one that lands at +80 ms fits only a client whose
        // learned jitter delay has grown that deep.
        if frame_seq < entry.next_seq {
            let released = entry.observe_released(frame_seq);
            if let Some((released_at, first)) = released {
                report.late_arrivals.push(LateArrival {
                    sender_session: session,
                    copy_kind,
                    after_release: now.saturating_duration_since(released_at),
                    first,
                });
            }
            let late_fill = !frame.is_terminator
                && released.is_some_and(|(released_at, _)| {
                    now.saturating_duration_since(released_at) < self.late_fill_window()
                });
            if !late_fill {
                let reason = entry.below_cursor_reason(frame_seq);
                report.results.push(rejected(reason, copy_kind));
                return self.finish_push(&mut state, session, entry, report, now);
            }
            entry.released_holes.retain(|hole| hole.seq != frame_seq);
            report.results.push(ReorderResultCount::new(
                VoiceReceiveResult::LateFill { copy: copy_kind },
                1,
            ));
            let emission = ReorderEmission::new(from, frame, copy_kind);
            entry.record_delivered(std::slice::from_ref(&emission));
            let mut report = self.finish_push(&mut state, session, entry, report, now);
            report.emissions.push(emission);
            return report;
        }

        // A reactive repair is by construction late — it only ever arrives
        // because this reorderer already decided a gap was open and requested
        // it. Including it in the jitter histogram would create a feedback
        // loop that ratchets the delay up even on a healthy link whenever a
        // single repair fires. Original/Proactive/Fec copies are genuine,
        // independently-timed network arrivals and are sampled.
        if self.cfg.adaptive_jitter_enabled && copy_kind != VoiceCopyKind::ReactiveRepair {
            let nominal_duration_ms = Self::packet_nominal_duration(&frame).as_secs_f64() * 1000.0;
            self.observe_arrival_and_update_delay(&mut entry, frame_seq, nominal_duration_ms, now);
        }

        // In-order frames emit immediately and drain a contiguous buffered
        // suffix immediately. This is ordering only, never media pacing.
        if frame_seq == entry.next_seq {
            // A reactive repair may only close a previously opened gap. It
            // cannot advance a healthy stream by itself.
            let gap_open = self.gap_is_live(&entry, now);
            if copy_kind.is_reactive_repair() && !gap_open {
                report
                    .results
                    .push(rejected(DuplicateReason::RepairWithoutGap, copy_kind));
                return self.finish_push(&mut state, session, entry, report, now);
            }
            report
                .results
                .push(ReorderResultCount::new(VoiceReceiveResult::InOrder, 1));
            report
                .emissions
                .push(ReorderEmission::new(from, frame, copy_kind));
            entry.next_seq = entry.next_seq.saturating_add(1);
            let mut drained_count: usize = 0;
            loop {
                let next_pending_seq = entry.pending.keys().next().copied();
                match next_pending_seq {
                    Some(seq) if seq == entry.next_seq => {
                        let pair = entry.pending.remove(&seq).unwrap();
                        entry.next_seq = entry.next_seq.saturating_add(1);
                        report.emissions.push(pair);
                        drained_count += 1;
                    }
                    _ => break,
                }
            }
            if entry.pending.is_empty() {
                entry.deadline = None;
                entry.hold_started_at = None;
                entry.gap_expires_at = None;
            }
            // A live armed gap was just closed by whichever copy kind delivered
            // the missing first frame. `duplicate` conflates a delayed primary
            // with the split's redundant copy (both arrive as `Original`); the
            // split-mode decision reads how often the hole is filled at all.
            if gap_open {
                let resolution = match copy_kind {
                    VoiceCopyKind::Proactive => GapResolution::Proactive,
                    VoiceCopyKind::ReactiveRepair => GapResolution::Reactive,
                    VoiceCopyKind::Fec => GapResolution::Fec,
                    VoiceCopyKind::Original => GapResolution::Duplicate,
                };
                metrics::record_gap_resolution(resolution);
            }
            if drained_count > 0 {
                report.results.push(ReorderResultCount::new(
                    VoiceReceiveResult::GapFilled,
                    drained_count,
                ));
                entry.decay_holdoff_run = 0;
            }
            state.total_pending = state.total_pending.saturating_sub(drained_count);
        } else {
            // A reactive repair cannot create a new gap. It can only join an
            // existing suffix opened by an original or proactive copy.
            let gap_open = self.gap_is_live(&entry, now);
            if copy_kind.is_reactive_repair() && !gap_open {
                report
                    .results
                    .push(rejected(DuplicateReason::RepairWithoutGap, copy_kind));
                return self.finish_push(&mut state, session, entry, report, now);
            }

            // A real gap: retain the nearest pending suffix, not the oldest
            // arrival. Keeping the earliest available sequence maximizes the
            // chance a single repair can immediately drain useful audio.
            if let Some(existing) = entry.pending.get(&frame_seq) {
                if copy_kind > existing.copy_kind {
                    entry
                        .pending
                        .insert(frame_seq, ReorderEmission::new(from, frame, copy_kind));
                    report
                        .results
                        .push(ReorderResultCount::new(VoiceReceiveResult::GapBuffered, 1));

                    let gap =
                        if entry.gap_expires_at.is_none() && copy_kind == VoiceCopyKind::Original {
                            Some(self.arm_gap(
                                &mut state,
                                &mut entry,
                                session,
                                from,
                                sender_epoch,
                                route_hint,
                                now,
                            ))
                        } else {
                            None
                        };
                    report.opened_gap = gap;
                    return self.finish_push(&mut state, session, entry, report, now);
                } else {
                    report
                        .results
                        .push(rejected(DuplicateReason::AlreadyBuffered, copy_kind));
                }
                return self.finish_push(&mut state, session, entry, report, now);
            }

            let per_sender_cap = self.cfg.reorder_max_buffered_frames;
            if per_sender_cap == 0 {
                report
                    .results
                    .push(ReorderResultCount::new(VoiceReceiveResult::BufferDrop, 1));
                return self.finish_push(&mut state, session, entry, report, now);
            }
            if entry.pending.len() >= per_sender_cap {
                let farthest_seq = *entry
                    .pending
                    .keys()
                    .next_back()
                    .expect("nonempty pending buffer at capacity");
                if frame_seq > farthest_seq {
                    report
                        .results
                        .push(ReorderResultCount::new(VoiceReceiveResult::BufferDrop, 1));
                    return self.finish_push(&mut state, session, entry, report, now);
                }
                entry.pending.remove(&farthest_seq);
                state.total_pending = state.total_pending.saturating_sub(1);
                report
                    .results
                    .push(ReorderResultCount::new(VoiceReceiveResult::BufferDrop, 1));
            }

            // Node-wide cap is an emergency guard. Do not evict another
            // speaker's earliest pending frame to admit this one.
            if state.total_pending >= self.cfg.reorder_max_total_buffer {
                trace!(
                    session,
                    seq = frame_seq,
                    "voice reorder: node-wide buffer full; dropping"
                );
                report
                    .results
                    .push(ReorderResultCount::new(VoiceReceiveResult::BufferDrop, 1));
                return self.finish_push(&mut state, session, entry, report, now);
            }

            entry
                .pending
                .insert(frame_seq, ReorderEmission::new(from, frame, copy_kind));
            entry.decay_holdoff_run = 0;
            report
                .results
                .push(ReorderResultCount::new(VoiceReceiveResult::GapBuffered, 1));
            state.total_pending = state.total_pending.saturating_add(1);

            let gap = if entry.gap_expires_at.is_none() && copy_kind == VoiceCopyKind::Original {
                Some(self.arm_gap(
                    &mut state,
                    &mut entry,
                    session,
                    from,
                    sender_epoch,
                    route_hint,
                    now,
                ))
            } else {
                None
            };
            report.opened_gap = gap;
            return self.finish_push(&mut state, session, entry, report, now);
        }

        // Terminators take the same ordered path as all other frames. They do
        // not flush a noncontiguous suffix early.
        self.finish_push(&mut state, session, entry, report, now)
    }

    fn packet_nominal_duration(frame: &VoiceFrame) -> Duration {
        Audio::decode(&frame.payload, Some(frame.sender_session.into()))
            .ok()
            .and_then(|audio| match audio.audio_payload {
                AudioPayload::Opus(opus) => opus.packet_duration(),
                _ => None,
            })
            // An empty terminator or malformed payload provides no media clock.
            // Use the shortest Opus period so it cannot lengthen a voice stall.
            .unwrap_or(Duration::from_micros(2_500))
    }

    /// Keep enough headroom for client processing before its current packet ends.
    fn delivery_interval(frame: &VoiceFrame) -> Duration {
        let duration = Self::packet_nominal_duration(frame);
        duration * 9 / 10
    }

    /// How long after the reorder released past a missing sequence the earliest
    /// surviving copy of it may still emit, out of order. Listeners re-sequence
    /// voice by the Mumble packet sequence in their jitter buffer and discard
    /// what arrives past their playout point, so a late fill costs no audio
    /// stall; beyond this age no listener buffer still holds the slot. A window
    /// of 0 disables late fills.
    fn late_fill_window(&self) -> Duration {
        Duration::from_millis(self.cfg.voice_late_fill_window_ms)
    }

    fn finish_push(
        &self,
        state: &mut ReorderInner,
        session: u32,
        mut entry: SenderState,
        mut report: ReorderReport,
        now: Instant,
    ) -> ReorderReport {
        if let Some(last) = report.emissions.last() {
            entry.next_flush_at = Some(now + Self::delivery_interval(last.frame()));
        }
        if !entry.pending.is_empty() {
            // All buffered copies share the previous delivery's deadline.
            // Originals can confirm a gap without restarting this timer.
            let limit = entry
                .next_flush_at
                .expect("a speaker emits before buffering");
            let deadline = entry.deadline.map_or(limit, |deadline| deadline.min(limit));
            if let Some(expiry) = entry.gap_expires_at.as_mut() {
                *expiry = (*expiry).min(limit);
            }
            if let Some(start) = entry.hold_started_at.as_mut() {
                // An overdue cadence can release a newly arrived packet
                // immediately; it has spent no time waiting in the buffer.
                *start = (*start).min(limit.max(now));
            }
            if entry.deadline != Some(deadline) {
                entry.deadline = Some(deadline);
                state.deadlines.push(Reverse((deadline, session)));
                self.deadline_notify.notify_one();
            }
            if self
                .gap_hold_deadline(&entry)
                .is_some_and(|expiry| expiry <= now)
            {
                let drained = self.flush_pending(session, &mut entry, now, &mut report);
                state.total_pending = state.total_pending.saturating_sub(drained);
                report.opened_gap = None;
            }
        }
        entry.record_delivered(&report.emissions);
        report.pending_total = state.total_pending;
        state.per_sender.insert(session, entry);
        report
    }

    fn flush_pending(
        &self,
        session: u32,
        entry: &mut SenderState,
        now: Instant,
        report: &mut ReorderReport,
    ) -> usize {
        let held_delay_us = entry.hold_started_at.map_or(0, |start| {
            u64::try_from(now.saturating_duration_since(start).as_micros()).unwrap_or(u64::MAX)
        });
        let confirmed = entry.gap_expires_at.is_some();
        let pending = std::mem::take(&mut entry.pending);
        let count = pending.len();
        entry.deadline = None;
        entry.hold_started_at = None;
        entry.gap_expires_at = None;
        if let Some((&last_seq, _)) = pending.last_key_value() {
            // Every missing run is reported in full, even past the bounded
            // per-hole memory below, so released holes are counted exactly
            // once however far the flush jumps.
            let mut expected = entry.next_seq;
            for &seq in pending.keys() {
                let missing_frames = seq.saturating_sub(expected);
                if missing_frames > 0 {
                    report.released_runs.push(ReleasedRun {
                        sender_session: session,
                        missing_frames,
                    });
                }
                expected = seq.saturating_add(1);
            }
            let first_hole = entry
                .next_seq
                .max(last_seq.saturating_sub(MAX_RELEASED_HOLES as u64));
            for seq in first_hole..last_seq {
                if !pending.contains_key(&seq) {
                    entry.released_holes.push_back(ReleasedHole {
                        seq,
                        released_at: now,
                        seen: false,
                    });
                }
            }
            while entry.released_holes.len() > MAX_RELEASED_HOLES {
                entry.released_holes.pop_front();
            }
        }
        if let Some((seq, last)) = pending.last_key_value() {
            entry.next_seq = seq.saturating_add(1);
            entry.next_flush_at = Some(now + Self::delivery_interval(last.frame()));
            self.record_flush_timeout_sample(entry);
            if confirmed {
                metrics::record_gap_resolution(GapResolution::Timeout);
            }
            report.results.push(ReorderResultCount::new(
                VoiceReceiveResult::DeadlineFlush,
                count,
            ));
        }
        for (_, emission) in pending {
            let from = emission.from();
            match report
                .flushes_by_peer
                .iter_mut()
                .find(|flush| flush.from == from)
            {
                Some(flush) => {
                    flush.count = flush.count.saturating_add(1);
                    flush.max_held_delay_us = flush.max_held_delay_us.max(held_delay_us);
                }
                None => report.flushes_by_peer.push(FlushByPeer {
                    from,
                    count: 1,
                    max_held_delay_us: held_delay_us,
                }),
            }
            report.emissions.push(emission);
        }
        count
    }

    /// Drain every deadline that has expired. Returns frames in
    /// per-sender seq order; cross-sender ordering is unspecified.
    pub fn drain_expired(&self) -> Vec<Emission> {
        self.drain_expired_report().into_emissions()
    }

    pub(crate) fn drain_expired_report(&self) -> ReorderReport {
        self.drain_expired_with_clock(Instant::now)
    }

    #[cfg(test)]
    fn drain_expired_at(&self, now: Instant) -> ReorderReport {
        self.drain_expired_with_clock(|| now)
    }

    fn drain_expired_with_clock(&self, clock: impl FnOnce() -> Instant) -> ReorderReport {
        let report = {
            let mut report = ReorderReport::empty();
            let mut state = self.state.lock();
            let now = clock();
            self.prune_idle(&mut state, now);
            loop {
                let next = state.deadlines.peek().copied();
                let Some(Reverse((deadline, session))) = next else {
                    break;
                };
                if deadline > now {
                    break;
                }
                state.deadlines.pop();
                // Stale heap entry? The gap may have been filled, rebased, or
                // the speaker may have been pruned.
                let Some(entry) = state.per_sender.get(&session) else {
                    continue;
                };
                if entry.deadline != Some(deadline) {
                    continue;
                }

                // An optional repair hold must fit inside the original gap budget.
                // Retaining newer audio beyond it turns one loss into a long stall.
                if let Some(hold_until) = self.gap_hold_deadline(entry) {
                    if now < hold_until {
                        // Re-arm the deadline task for the hold-budget expiry and
                        // keep the whole buffered chunk.
                        let entry = state.per_sender.get_mut(&session).unwrap();
                        entry.deadline = Some(hold_until);
                        state.deadlines.push(Reverse((hold_until, session)));
                        continue;
                    }
                }

                let entry = state.per_sender.get_mut(&session).unwrap();
                let emitted_before = report.emissions.len();
                let drained = self.flush_pending(session, entry, now, &mut report);
                entry.record_delivered(&report.emissions[emitted_before..]);
                state.total_pending = state.total_pending.saturating_sub(drained);
            }
            self.prune_idle(&mut state, now);
            let pending_total = state.total_pending;
            report.pending_total = pending_total;
            report
        };
        self.acknowledge_deadline_wake();
        report
    }

    fn acknowledge_deadline_wake(&self) {
        if self.deadline_wake_pending.swap(false, Ordering::AcqRel) {
            self.deadline_wake_ack.notify_one();
        }
    }

    /// Whether a FEC reconstruction of `seq` would fill a hole the reorder is
    /// waiting on: a sequence behind an already buffered later frame, the next
    /// sequence once its delivery is overdue, or a hole a flush released past
    /// within the late-fill window. The next sequence is not wanted before
    /// it is due: its original may be in flight on a slower path than the
    /// parity took, and emitting reconstructions early mixes two path
    /// latencies into one stream — jitter the listener hears. A sequence past
    /// every frame received so far is never wanted: a buffered reconstruction
    /// ahead of an in-flight original would let the cadence flush release past
    /// — and then discard — that original. An unknown speaker wants anything,
    /// since a reconstruction may bootstrap it.
    pub(crate) fn fec_wants(&self, sender_session: u32, sender_epoch: u64, seq: u64) -> bool {
        self.fec_wants_at(sender_session, sender_epoch, seq, Instant::now())
    }

    fn fec_wants_at(&self, sender_session: u32, sender_epoch: u64, seq: u64, now: Instant) -> bool {
        if self.cfg.reorder_disabled {
            return true;
        }
        let state = self.state.lock();
        let Some(entry) = state.per_sender.get(&sender_session) else {
            return true;
        };
        if entry.sender_epoch != sender_epoch {
            // A reconstruction never resets a stream to a new epoch.
            return false;
        }
        if seq >= entry.next_seq {
            if entry.pending.contains_key(&seq) {
                return false;
            }
            let behind_buffered = entry
                .pending
                .keys()
                .next_back()
                .is_some_and(|last| seq < *last);
            let overdue =
                seq == entry.next_seq && entry.next_flush_at.is_some_and(|due| due <= now);
            return behind_buffered || overdue;
        }
        entry.released_holes.iter().any(|hole| {
            hole.seq == seq
                && now.saturating_duration_since(hole.released_at) < self.late_fill_window()
        })
    }

    #[cfg(test)]
    pub fn pending_total(&self) -> usize {
        self.state.lock().total_pending
    }

    /// A report that emits nothing but carries the current pending total, for
    /// dispatch steps that do not push (so the pending gauge stays truthful).
    pub(crate) fn idle_report(&self) -> ReorderReport {
        let mut report = ReorderReport::empty();
        report.pending_total = self.state.lock().total_pending;
        report
    }

    #[cfg(test)]
    pub fn adaptive_delay_ms_for(&self, session: u32) -> Option<u64> {
        self.state
            .lock()
            .per_sender
            .get(&session)
            .map(|entry| entry.adaptive_delay_ms)
    }

    /// `(held_frames, max_held_delay_us)` sampled under one lock.
    ///
    /// A drain resets `hold_started_at` on the flushed sessions, so callers
    /// that observe held state around a drain (metrics gauges, feedback) must
    /// sample it with this method BEFORE draining, or the flushed chunks'
    /// delay is lost.
    pub(crate) fn held_state(&self) -> (usize, u64) {
        let state = self.state.lock();
        let now = Instant::now();
        let mut held_frames: usize = 0;
        let mut max_held_delay_us = 0u64;
        for entry in state.per_sender.values() {
            if !self.chunk_in_hold(entry, now) {
                continue;
            }
            held_frames = held_frames.saturating_add(entry.pending.len());
            if let Some(start) = entry.hold_started_at {
                let delay_us = u64::try_from(now.saturating_duration_since(start).as_micros())
                    .unwrap_or(u64::MAX);
                max_held_delay_us = max_held_delay_us.max(delay_us);
            }
        }
        (held_frames, max_held_delay_us)
    }
}

/// Background task that watches the reorderer's deadline heap and
/// nudges the dispatch task to drain expired entries via
/// `dispatch_tx`. At most one nudge can be outstanding: after sending it,
/// this task waits for `drain_expired_report` to acknowledge dispatch before
/// considering another deadline. That keeps an expired entry from producing a
/// zero-duration wake loop while dispatch is busy.
pub fn spawn_deadline_task<F>(reorderer: Arc<Reorderer>, shutdown: CancellationToken, nudge: F)
where
    F: Fn() + Send + 'static,
{
    let notify = reorderer.deadline_notify();
    tokio::spawn(async move {
        loop {
            let next = reorderer.next_deadline();
            let sleep_for = match next {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(3600),
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(sleep_for) => {
                    if let Some(deadline) = reorderer.next_deadline() {
                        if Instant::now() >= deadline {
                            if reorderer
                                .deadline_wake_pending
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                            {
                                metrics::record_deadline_wake(VoiceDeadlineWakeResult::Sent);
                                nudge();
                            } else {
                                metrics::record_deadline_wake(VoiceDeadlineWakeResult::Coalesced);
                            }
                            tokio::select! {
                                _ = shutdown.cancelled() => return,
                                _ = reorderer.deadline_wake_ack.notified() => {}
                            }
                        }
                    }
                }
                _ = notify.notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::application::proto::{VoiceIntent, VoiceIntentKind, VoiceIntentNormal};
    use bytes::Bytes;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::mpsc;

    fn cfg() -> VoiceConfig {
        VoiceConfig::default()
    }

    fn frame(session: u32, epoch: u64, seq: u64, terminator: bool) -> VoiceFrame {
        VoiceFrame {
            sender_session: session,
            server_id: shitspeak_core::default_server_id(),
            sender_epoch: epoch,
            s2s_seq: seq,
            target_kind: 0,
            is_terminator: terminator,
            // Two 60 ms SILK frames in a protobuf audio envelope.
            payload: Bytes::from_static(&[0, 0x2a, 1, 0x19]),
            intent: Some(VoiceIntent {
                kind: Some(VoiceIntentKind::Normal(VoiceIntentNormal {
                    source_channel: 0,
                })),
            }),
            proactive_copy: false,
            fec_parity: false,
            fec_member_seqs: Vec::new(),
            fec_terminator_mask: 0,
            fec_parity_index: 0,
        }
    }

    fn timed_frame(session: u32, seq: u64, toc: u8) -> VoiceFrame {
        use prost::Message;
        let mut f = frame(session, 1, seq, false);
        let audio = shitspeak_proto::mumble_udp::Audio {
            opus_data: Bytes::from(vec![toc]),
            ..Default::default()
        };
        let mut payload = vec![0];
        audio.encode(&mut payload).unwrap();
        f.payload = Bytes::from(payload);
        f
    }

    #[test]
    fn active_stream_drains_before_previous_packet_finishes() {
        for (toc, micros) in [
            (0x80, 2_500),
            (0x88, 5_000),
            (0, 10_000),
            (8, 20_000),
            (16, 40_000),
            (24, 60_000),
        ] {
            for kind in [
                VoiceCopyKind::Original,
                VoiceCopyKind::Proactive,
                VoiceCopyKind::Fec,
            ] {
                let mut c = cfg();
                c.chunk_hold_budget_ms = 600;
                let r = Reorderer::new(c);
                let start = Instant::now();
                let interval = Duration::from_micros(micros) * 9 / 10;
                assert_eq!(
                    r.push_at(
                        11,
                        timed_frame(0xABC, 0, toc),
                        None,
                        VoiceCopyKind::Original,
                        start
                    )
                    .into_emissions()
                    .len(),
                    1
                );
                // Every flush starts the next delivery deadline. An empty
                // buffer and repeated losses must not restore a long wait.
                for (tick, seq) in [(1, 2), (2, 4), (3, 6)] {
                    let deadline = start + interval * tick;
                    let arrival = deadline - interval / 2;
                    assert!(
                        r.push_at(
                            11,
                            timed_frame(0xABC, seq, toc),
                            Some(VoiceRouteHint::new(237_000, 80_000, 30_000)),
                            kind,
                            arrival
                        )
                        .into_emissions()
                        .is_empty()
                    );
                    assert!(
                        r.drain_expired_at(deadline - Duration::from_nanos(1))
                            .into_emissions()
                            .is_empty()
                    );
                    let emitted = r.drain_expired_at(deadline).into_emissions();
                    assert_eq!(
                        emitted.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
                        vec![seq],
                        "period={interval:?}, copy={kind:?}"
                    );
                }
                // After an actual outage there is no remaining playback
                // budget to spend waiting for another missing packet.
                let report = r.push_at(
                    11,
                    timed_frame(0xABC, 8, toc),
                    None,
                    kind,
                    start + interval * 5,
                );
                assert_eq!(
                    report.flushes_by_peer()[0].max_held_delay_us,
                    0,
                    "a newly arrived packet was never held during the outage"
                );
                let emitted = report.into_emissions();
                assert_eq!(
                    emitted.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
                    vec![8]
                );
                assert_eq!(r.pending_total(), 0);
            }
        }
    }

    #[test]
    fn continuous_deadline_survives_confirmation_and_partial_repair() {
        let mut c = cfg();
        c.chunk_hold_budget_ms = 600;
        let r = Reorderer::new(c);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        r.push_at(
            11,
            timed_frame(1, 0, 8),
            None,
            VoiceCopyKind::Original,
            at(0),
        );
        let proactive = r.push_at(
            12,
            timed_frame(1, 2, 8),
            None,
            VoiceCopyKind::Proactive,
            at(5),
        );
        assert!(proactive.opened_gap().is_none());
        assert_eq!(r.next_deadline(), Some(at(18)));
        let original = r.push_at(
            11,
            timed_frame(1, 2, 8),
            Some(VoiceRouteHint::new(999_000, 99_000, 30_000)),
            VoiceCopyKind::Original,
            at(10),
        );
        assert!(original.opened_gap().is_some());
        r.push_at(
            11,
            timed_frame(1, 4, 8),
            None,
            VoiceCopyKind::Original,
            at(11),
        );
        let repair = r
            .push_at(
                12,
                timed_frame(1, 1, 8),
                None,
                VoiceCopyKind::ReactiveRepair,
                at(12),
            )
            .into_emissions();
        assert_eq!(
            repair.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(r.next_deadline(), Some(at(18)));
        // Expiry on an ingress call must flush before considering late repair.
        // The repair of 3 lands in the same call that releases past it, so it
        // late-fills that hole out of order behind the flushed 4.
        let expired = r.push_at(
            12,
            timed_frame(1, 3, 8),
            None,
            VoiceCopyKind::ReactiveRepair,
            at(18),
        );
        assert_eq!(expired.flushes_by_peer()[0].from, 11);
        assert_eq!(
            expired
                .into_emissions()
                .iter()
                .map(|(_, f)| f.s2s_seq)
                .collect::<Vec<_>>(),
            vec![4, 3]
        );
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn continuous_deadlines_are_per_speaker_and_reset_after_major_silence() {
        let mut c = cfg();
        c.chunk_hold_budget_ms = 600;
        let r = Reorderer::new(c);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for (session, toc) in [(1, 8), (2, 16)] {
            r.push_at(
                11,
                timed_frame(session, 0, toc),
                None,
                VoiceCopyKind::Original,
                at(0),
            );
            r.push_at(
                11,
                timed_frame(session, 2, toc),
                None,
                VoiceCopyKind::Original,
                at(5),
            );
        }
        let first = r.drain_expired_at(at(18)).into_emissions();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1.sender_session, 1);
        let second = r.drain_expired_at(at(36)).into_emissions();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].1.sender_session, 2);
        // A fresh talkspurt bootstraps at its own sequence and packet duration.
        r.drain_expired_at(at(2_006));
        assert_eq!(r.tracked_speaker_count(), 0);
        assert_eq!(
            r.push_at(
                11,
                timed_frame(1, 100, 0),
                None,
                VoiceCopyKind::Original,
                at(2_010)
            )
            .into_emissions()
            .len(),
            1
        );
        r.push_at(
            11,
            timed_frame(1, 102, 0),
            None,
            VoiceCopyKind::Proactive,
            at(2_012),
        );
        assert_eq!(r.next_deadline(), Some(at(2_019)));
        assert_eq!(r.drain_expired_at(at(2_019)).into_emissions().len(), 1);
    }

    #[test]
    fn delivery_interval_reads_legacy_and_multiframe_packets() {
        let mut f = frame(1, 1, 0, false);
        assert_eq!(Reorderer::delivery_interval(&f), Duration::from_millis(108));
        // Legacy Opus: header, sequence, size, and a single 20 ms TOC.
        f.payload = Bytes::from_static(&[0x80, 0, 1, 8]);
        assert_eq!(Reorderer::delivery_interval(&f), Duration::from_millis(18));
        for payload in [Bytes::new(), Bytes::from_static(&[0, 0x2a, 2, 3, 0])] {
            f.payload = payload;
            assert_eq!(
                Reorderer::delivery_interval(&f),
                Duration::from_micros(2_250)
            );
        }
    }

    #[test]
    fn in_order_pass_through() {
        let r = Reorderer::new(cfg());
        for s in 0..5 {
            let emits = r.push(11, frame(0xABC, 1, s, false));
            assert_eq!(emits.len(), 1);
            assert_eq!(emits[0].0, 11);
            assert_eq!(emits[0].1.s2s_seq, s);
        }
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn music_stream_loss_does_not_stall_healthy_frames_past_jitter_budget() {
        for hint in [None, Some(VoiceRouteHint::new(237_000, 80_000, 30_000))] {
            for extra_hold_ms in [0, 600] {
                let mut c = cfg();
                c.chunk_hold_budget_ms = extra_hold_ms;
                let maximum_wait = Duration::from_millis(c.adaptive_jitter_max_delay_ms);
                let r = Reorderer::new(c);
                let start = Instant::now();
                let interval = Duration::from_millis(10);
                let mut delivered = Vec::new();
                let mut buffer_drops = 0;
                let mut last_delivery = start;
                let mut longest_silence = Duration::ZERO;
                // Ten seconds of uninterrupted source audio, with one missing
                // packet per second. Every received packet must remain usable.
                for tick in 0..1_020u64 {
                    let now = start + interval * tick as u32;
                    let mut reports = vec![r.drain_expired_at(now)];
                    if tick < 1_000 && tick % 100 != 1 {
                        reports.push(r.push_at(
                            11,
                            frame(0xABC, 1, tick, false),
                            hint,
                            VoiceCopyKind::Original,
                            now,
                        ));
                    }
                    for report in reports {
                        for result in report.result_counts() {
                            if result.result() == VoiceReceiveResult::BufferDrop {
                                buffer_drops += result.count();
                            }
                        }
                        for (_, frame) in report.into_emissions() {
                            let arrival = start + interval * frame.s2s_seq as u32;
                            assert!(
                                now.duration_since(arrival) <= maximum_wait,
                                "frame {} waited {:?}, hint={hint:?}, extra_hold={extra_hold_ms}",
                                frame.s2s_seq,
                                now.duration_since(arrival),
                            );
                            longest_silence =
                                longest_silence.max(now.duration_since(last_delivery));
                            last_delivery = now;
                            delivered.push(frame.s2s_seq);
                        }
                    }
                }
                assert_eq!(buffer_drops, 0);
                assert_eq!(
                    delivered,
                    (0..1_000).filter(|seq| seq % 100 != 1).collect::<Vec<_>>()
                );
                assert!(longest_silence <= maximum_wait + interval * 2);
                assert_eq!(r.pending_total(), 0);
            }
        }
    }

    #[test]
    fn single_gap_then_fill() {
        let r = Reorderer::new(cfg());
        // 0 emits, 2 buffered, 1 fills the gap → emit 1, 2 in order.
        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        assert_eq!(r.push(11, frame(0xABC, 1, 2, false)).len(), 0);
        let emits = r.push(11, frame(0xABC, 1, 1, false));
        let seqs: Vec<u64> = emits.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![1, 2]);
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn fec_wants_only_holes_the_reorder_is_waiting_on() {
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let push = |seq, ms| {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                at(ms),
            )
        };
        push(0, 0);
        // Nothing past 0 has arrived: 1 may be in flight on a slower path, so
        // it is wanted only once overdue (the test packets last 120 ms, so 1
        // is due 108 ms after 0 emitted). Anything further ahead never is.
        assert!(!r.fec_wants_at(0xABC, 1, 1, at(100)));
        assert!(r.fec_wants_at(0xABC, 1, 1, at(108)));
        assert!(!r.fec_wants_at(0xABC, 1, 2, at(500)));
        assert!(!r.fec_wants_at(0xABC, 1, 9, at(500)));
        // Frame 4 arrives: 1..3 are holes behind it, 4 itself is buffered.
        push(4, 10);
        assert!((1..4).all(|seq| r.fec_wants_at(0xABC, 1, seq, at(10))));
        assert!(!r.fec_wants_at(0xABC, 1, 4, at(10)));
        assert!(!r.fec_wants_at(0xABC, 1, 5, at(10)));
        // Already emitted, and unknown speakers.
        assert!(!r.fec_wants_at(0xABC, 1, 0, at(10)));
        assert!(r.fec_wants_at(0xDEF, 1, 7, at(10)));
    }

    #[test]
    fn rejected_frames_report_why_and_which_copy_arrived() {
        use VoiceCopyKind::{Fec, Original, Proactive, ReactiveRepair};
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let push = |epoch: u64, seq: u64, copy: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, epoch, seq, false), None, copy, at(ms))
                .result_counts()
                .to_vec()
        };
        let rejected_as =
            |counts: Vec<ReorderResultCount>| -> Vec<(DuplicateReason, VoiceCopyKind)> {
                counts
                    .iter()
                    .filter_map(|count| match count.result() {
                        VoiceReceiveResult::DuplicateOrLate { reason, copy } => {
                            Some((reason, copy))
                        }
                        _ => None,
                    })
                    .collect()
            };

        assert_eq!(
            rejected_as(push(1, 0, ReactiveRepair, 0)),
            vec![(DuplicateReason::RepairWithoutStream, ReactiveRepair)]
        );
        assert!(rejected_as(push(1, 0, Original, 0)).is_empty());
        assert_eq!(
            rejected_as(push(1, 0, Original, 1)),
            vec![(DuplicateReason::AlreadyDelivered(Original), Original)]
        );
        assert_eq!(
            rejected_as(push(0, 1, Original, 2)),
            vec![(DuplicateReason::StaleEpoch, Original)]
        );
        assert_eq!(
            rejected_as(push(2, 1, Proactive, 3)),
            vec![(DuplicateReason::StaleEpoch, Proactive)]
        );
        assert_eq!(
            rejected_as(push(1, 1, ReactiveRepair, 4)),
            vec![(DuplicateReason::RepairWithoutGap, ReactiveRepair)]
        );
        // 3 opens a gap over 1..2; a second copy of 3 is already buffered.
        assert!(rejected_as(push(1, 3, Original, 5)).is_empty());
        assert_eq!(
            rejected_as(push(1, 3, Proactive, 6)),
            vec![(DuplicateReason::AlreadyBuffered, Proactive)]
        );
        // 4 arrives past the 108 ms cadence: the reorder releases past 1 and
        // 2. FEC fills 2 inside the late-fill window; its original arriving
        // afterwards lost the race to FEC — the case that used to hide in one
        // `duplicate_or_late`.
        assert!(rejected_as(push(1, 4, Original, 200)).is_empty());
        let late = push(1, 2, Fec, 220);
        assert!(
            late.iter()
                .any(|c| c.result() == VoiceReceiveResult::LateFill { copy: Fec })
        );
        assert_eq!(
            rejected_as(push(1, 2, Original, 230)),
            vec![(DuplicateReason::AlreadyDelivered(Fec), Original)]
        );
        // An original of 1 past the late-fill window is genuinely late.
        assert_eq!(
            rejected_as(push(1, 1, Original, 250)),
            vec![(DuplicateReason::LateAfterRelease, Original)]
        );
        // Far beyond the delivery history nothing is known.
        for seq in 5..(5 + DELIVERY_HISTORY as u64) {
            push(1, seq, Original, 260);
        }
        assert_eq!(
            rejected_as(push(1, 3, Original, 270)),
            vec![(DuplicateReason::Untracked, Original)]
        );
    }

    #[test]
    fn fec_reconstruction_late_fills_a_released_hole_once_within_the_window() {
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let seqs = |report: ReorderReport| -> Vec<u64> {
            report
                .into_emissions()
                .iter()
                .map(|(_, f)| f.s2s_seq)
                .collect()
        };
        let push = |seq: u64, terminator: bool, kind: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, 1, seq, terminator), None, kind, at(ms))
        };
        assert_eq!(seqs(push(0, false, VoiceCopyKind::Original, 0)), vec![0]);
        // Frame 2 arrives past the 108 ms cadence: the reorder releases past 1.
        assert_eq!(seqs(push(2, false, VoiceCopyKind::Original, 200)), vec![2]);
        assert!(r.fec_wants(0xABC, 1, 1));
        assert!(!r.fec_wants(0xABC, 2, 1), "never for another epoch");

        // A FEC reconstruction may fill the released hole within the window.
        let late = push(1, false, VoiceCopyKind::Fec, 210);
        assert!(late.result_counts().iter().any(|r| r.result()
            == VoiceReceiveResult::LateFill {
                copy: VoiceCopyKind::Fec
            }));
        assert_eq!(seqs(late), vec![1]);
        assert!(!r.fec_wants(0xABC, 1, 1));
        // Once filled, no later copy of it fills again.
        assert!(seqs(push(1, false, VoiceCopyKind::Proactive, 220)).is_empty());
        assert!(seqs(push(1, false, VoiceCopyKind::Fec, 230)).is_empty());
        // The late fill did not move the stream: 3 is next and emits in order.
        assert_eq!(seqs(push(3, false, VoiceCopyKind::Original, 240)), vec![3]);

        // Holes 4 and 5 release at 600 ms. A terminator is never late-filled,
        // and a reconstruction past the window is discarded.
        assert_eq!(seqs(push(6, false, VoiceCopyKind::Original, 600)), vec![6]);
        assert!(seqs(push(4, true, VoiceCopyKind::Fec, 610)).is_empty());
        assert!(seqs(push(5, false, VoiceCopyKind::Fec, 801)).is_empty());
    }

    #[test]
    fn earliest_copy_of_a_released_hole_fills_it_whatever_its_kind() {
        use VoiceCopyKind::{Fec, Original, Proactive};
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let seqs = |report: ReorderReport| -> Vec<u64> {
            report
                .into_emissions()
                .iter()
                .map(|(_, f)| f.s2s_seq)
                .collect()
        };
        let rejected_as = |report: ReorderReport| -> Vec<(DuplicateReason, VoiceCopyKind)> {
            report
                .result_counts()
                .iter()
                .filter_map(|count| match count.result() {
                    VoiceReceiveResult::DuplicateOrLate { reason, copy } => Some((reason, copy)),
                    _ => None,
                })
                .collect()
        };
        let push = |seq: u64, kind: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, 1, seq, false), None, kind, at(ms))
        };
        assert_eq!(seqs(push(0, Original, 0)), vec![0]);
        // Frame 2 arrives past the 108 ms cadence: the reorder releases past 1.
        assert_eq!(seqs(push(2, Original, 200)), vec![2]);

        // The original is the earliest copy of the released hole — and the one
        // that can still reach a listener. It fills the hole, out of order,
        // instead of being discarded while a later reconstruction is awaited.
        assert_eq!(
            seqs(push(1, Original, 210)),
            vec![1],
            "the earliest copy of a released hole fills it"
        );
        assert_eq!(
            rejected_as(push(1, Fec, 225)),
            vec![(DuplicateReason::AlreadyDelivered(Original), Fec)],
            "a later copy of a filled hole is a duplicate"
        );
        // The fill did not move the stream: 3 emits in order.
        assert_eq!(seqs(push(3, Original, 240)), vec![3]);

        // A proactive copy fills the next released hole on the same terms.
        assert_eq!(seqs(push(6, Original, 400)), vec![6]);
        assert_eq!(
            seqs(push(4, Proactive, 420)),
            vec![4],
            "a proactive copy may fill too"
        );
        assert_eq!(seqs(push(5, Original, 430)), vec![5]);
    }

    #[test]
    fn a_copy_past_the_late_fill_window_never_fills_a_released_hole() {
        use VoiceCopyKind::{Original, Proactive};
        let mut cfg = cfg();
        cfg.voice_late_fill_window_ms = 40;
        let r = Reorderer::new(cfg);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let seqs = |report: ReorderReport| -> Vec<u64> {
            report
                .into_emissions()
                .iter()
                .map(|(_, f)| f.s2s_seq)
                .collect()
        };
        let push = |seq: u64, kind: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, 1, seq, false), None, kind, at(ms))
        };
        assert_eq!(seqs(push(0, Original, 0)), vec![0]);
        // Frame 2 arrives past the 108 ms cadence: the reorder releases past 1
        // at 200.
        assert_eq!(seqs(push(2, Original, 200)), vec![2]);
        assert_eq!(seqs(push(1, Original, 230)), vec![1], "inside the window");

        // Holes 3 and 4 release at 700. One copy is inside the window, the
        // other outside: only the inside one fills.
        assert_eq!(seqs(push(6, Proactive, 700)), vec![6]);
        assert_eq!(seqs(push(3, Original, 730)), vec![3], "inside the window");
        assert!(
            seqs(push(4, Original, 800)).is_empty(),
            "past the window the listener's slot is gone"
        );
    }

    #[test]
    fn copies_of_a_released_hole_report_how_late_they_came() {
        use VoiceCopyKind::{Fec, Original, Proactive};
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let push = |seq: u64, kind: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, 1, seq, false), None, kind, at(ms))
        };
        let late = |report: &ReorderReport| -> Vec<(VoiceCopyKind, u64)> {
            report
                .late_arrivals()
                .iter()
                .map(|late| (late.copy_kind(), late.after_release().as_millis() as u64))
                .collect()
        };
        assert!(late(&push(0, Original, 0)).is_empty());
        // Frame 2 arrives past the cadence: the reorder releases past 1 at 200.
        assert!(late(&push(2, Original, 200)).is_empty());
        // The earliest copy of the released hole fills it and is still
        // measured for how late it came.
        assert_eq!(late(&push(1, Proactive, 230)), vec![(Proactive, 30)]);
        // A later copy of a filled hole is a duplicate: the hole is gone, so
        // there is nothing left for it to be late for.
        assert!(late(&push(1, Fec, 260)).is_empty());
        // In-order and already-delivered frames are not late arrivals.
        assert!(late(&push(3, Original, 270)).is_empty());
        assert!(late(&push(1, Original, 280)).is_empty());

        // Holes 4 and 5 release at 700. Copies past the late-fill window are
        // rejected but still measured — and a second copy of an unfilled hole
        // is measured again.
        assert!(late(&push(6, Original, 700)).is_empty());
        assert_eq!(late(&push(5, Fec, 950)), vec![(Fec, 250)]);
        let very_late = push(4, Original, 1_300);
        assert_eq!(late(&very_late), vec![(Original, 600)]);
        assert!(very_late.result_counts().iter().any(|count| count.result()
            == VoiceReceiveResult::DuplicateOrLate {
                reason: DuplicateReason::LateAfterRelease,
                copy: Original,
            }));
        assert_eq!(late(&push(4, Fec, 1_400)), vec![(Fec, 700)]);
    }

    #[test]
    fn released_holes_are_counted_once_per_run_and_first_copy_once_per_hole() {
        use VoiceCopyKind::{Fec, Original};
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let push = |seq: u64, kind: VoiceCopyKind, ms: u64| {
            r.push_at(11, frame(0xABC, 1, seq, false), None, kind, at(ms))
        };
        let runs = |report: &ReorderReport| -> Vec<(u32, u64)> {
            report
                .released_runs()
                .iter()
                .map(|run| (run.sender_session(), run.missing_frames()))
                .collect()
        };
        let firsts = |report: &ReorderReport| -> Vec<(u32, VoiceCopyKind, bool)> {
            report
                .late_arrivals()
                .iter()
                .map(|late| (late.sender_session(), late.copy_kind(), late.first()))
                .collect()
        };
        assert!(runs(&push(0, Original, 0)).is_empty());
        // 3 arrives past the 108 ms cadence: one run of two holes, 1 and 2.
        assert_eq!(runs(&push(3, Original, 200)), vec![(0xABC, 2)]);
        // Each hole's first copy is marked first, whichever kind it is and
        // whether or not it fills.
        assert_eq!(
            firsts(&push(1, Original, 210)),
            vec![(0xABC, Original, true)]
        );
        assert_eq!(firsts(&push(2, Fec, 215)), vec![(0xABC, Fec, true)]);
        // A filled hole is gone: its later copies are plain duplicates.
        assert!(firsts(&push(2, Original, 220)).is_empty());
        // 5 arrives past the next cadence: one run of one hole, 4.
        assert_eq!(runs(&push(5, Original, 400)), vec![(0xABC, 1)]);
        // Past the window the copy is rejected, still first; the next is not.
        assert_eq!(
            firsts(&push(4, Original, 500)),
            vec![(0xABC, Original, true)]
        );
        assert_eq!(firsts(&push(4, Fec, 510)), vec![(0xABC, Fec, false)]);
        // In-order delivery releases nothing.
        assert!(runs(&push(6, Original, 520)).is_empty());
    }

    #[test]
    fn a_deadline_drain_reports_the_runs_it_releases() {
        let r = Reorderer::new(cfg());
        let start = Instant::now();
        let push = |seq: u64| {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                start,
            )
        };
        push(0);
        assert!(push(2).released_runs().is_empty());
        let drained = r.drain_expired_at(start + Duration::from_millis(108));
        assert_eq!(
            drained
                .released_runs()
                .iter()
                .map(|run| (run.sender_session(), run.missing_frames()))
                .collect::<Vec<_>>(),
            vec![(0xABC, 1)]
        );
    }

    #[test]
    fn reports_only_the_transition_that_opens_a_gap() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 7, 0, false));

        let first = r.push_with_route_hint_report(11, frame(0xABC, 7, 3, false), None);
        let gap = first.opened_gap().expect("first buffered suffix opens gap");
        assert_eq!((gap.first_seq, gap.last_seq, gap.sender_epoch), (1, 2, 7));

        let later = r.push_with_route_hint_report(11, frame(0xABC, 7, 4, false), None);
        assert!(later.opened_gap().is_none());
    }

    #[test]
    fn duplicate_repair_frame_does_not_rebase_or_double_emit() {
        let r = Reorderer::new(cfg());
        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        assert!(
            r.push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 0, false), None, true)
                .into_emissions()
                .is_empty()
        );
        assert_eq!(r.push(11, frame(0xABC, 1, 1, false)).len(), 1);
        assert!(
            r.push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 1, false), None, true)
                .into_emissions()
                .is_empty()
        );
    }

    #[test]
    fn alternate_repair_provenance_survives_reordering() {
        let r = Reorderer::new(cfg());
        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        assert!(r.push(11, frame(0xABC, 1, 2, false)).is_empty());
        let emissions = r
            .push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 1, false), None, true)
            .into_marked_emissions();
        let observed: Vec<_> = emissions
            .into_iter()
            .map(|emission| {
                let (_, frame, is_repair) = emission.into_parts();
                (frame.s2s_seq, is_repair)
            })
            .collect();
        assert_eq!(observed, vec![(1, true), (2, false)]);
    }

    #[test]
    fn original_replaces_buffered_repair_for_the_same_sequence() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 3, false));
        r.push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 2, false), None, true);

        r.push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 2, false), None, false);
        let emissions = r
            .push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 1, false), None, false)
            .into_marked_emissions();
        let observed: Vec<_> = emissions
            .into_iter()
            .map(|emission| {
                let (_, frame, is_repair) = emission.into_parts();
                (frame.s2s_seq, is_repair)
            })
            .collect();
        assert_eq!(observed, vec![(1, false), (2, false), (3, false)]);
    }

    #[test]
    fn proactive_copy_can_bootstrap_and_emits_as_ordinary_voice() {
        let r = Reorderer::new(cfg());

        let emissions = r
            .push_with_route_hint_report_with_copy_kind(
                11,
                frame(0xABC, 1, 42, false),
                None,
                VoiceCopyKind::Proactive,
            )
            .into_marked_emissions();

        assert_eq!(emissions.len(), 1);
        let (_, frame, is_repair) = emissions.into_iter().next().unwrap().into_parts();
        assert_eq!(frame.s2s_seq, 42);
        assert!(!is_repair);
    }

    #[test]
    fn proactive_suffix_waits_for_an_original_to_confirm_the_gap() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));

        let proactive = r.push_with_route_hint_report_with_copy_kind(
            12,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Proactive,
        );
        assert!(proactive.opened_gap().is_none());

        let original = r.push_with_route_hint_report_with_copy_kind(
            11,
            frame(0xABC, 1, 3, false),
            None,
            VoiceCopyKind::Original,
        );
        let gap = original.opened_gap().expect("original confirms the gap");
        assert_eq!((gap.first_seq, gap.last_seq), (1, 1));

        let emissions = r.push(11, frame(0xABC, 1, 1, false));
        assert_eq!(
            emissions
                .iter()
                .map(|(_, frame)| frame.s2s_seq)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn original_replacing_same_sequence_proactive_confirms_the_gap() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));
        let proactive = r.push_with_route_hint_report_with_copy_kind(
            12,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Proactive,
        );
        assert!(proactive.opened_gap().is_none());

        let original = r.push_with_route_hint_report_with_copy_kind(
            11,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Original,
        );
        let gap = original
            .opened_gap()
            .expect("same-sequence original confirms the gap");
        assert_eq!((gap.first_seq, gap.last_seq), (1, 1));
    }

    #[test]
    fn late_proactive_copy_cannot_rebase_an_established_cursor() {
        let r = Reorderer::new(cfg());
        assert_eq!(r.push(11, frame(0xABC, 1, 10, false)).len(), 1);
        assert!(r.push(11, frame(0xABC, 1, 12, false)).is_empty());
        assert_eq!(r.pending_total(), 1);

        let late = r
            .push_with_route_hint_report_with_copy_kind(
                11,
                frame(0xABC, 1, 4, false),
                None,
                VoiceCopyKind::Proactive,
            )
            .into_marked_emissions();
        assert!(late.is_empty());
        assert_eq!(r.pending_total(), 1);

        let emissions = r.push(11, frame(0xABC, 1, 11, false));
        assert_eq!(
            emissions
                .iter()
                .map(|(_, frame)| frame.s2s_seq)
                .collect::<Vec<_>>(),
            vec![11, 12]
        );
    }

    #[test]
    fn pending_copy_precedence_is_original_then_proactive_then_reactive() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));
        assert!(r.push(11, frame(0xABC, 1, 4, false)).is_empty());

        r.push_with_route_hint_report_with_copy_kind(
            11,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::ReactiveRepair,
        );
        r.push_with_route_hint_report_with_copy_kind(
            11,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Proactive,
        );
        r.push_with_route_hint_report_with_copy_kind(
            11,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Original,
        );

        let emissions = r
            .push_with_route_hint_report_with_copy_kind(
                11,
                frame(0xABC, 1, 1, false),
                None,
                VoiceCopyKind::Original,
            )
            .into_marked_emissions();
        assert_eq!(
            emissions
                .iter()
                .map(|emission| (emission.frame.s2s_seq, emission.copy_kind))
                .collect::<Vec<_>>(),
            vec![(1, VoiceCopyKind::Original), (2, VoiceCopyKind::Original),]
        );
    }

    #[test]
    fn gap_remains_open_after_partial_fill() {
        let r = Reorderer::new(cfg());
        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        let opened = r.push_with_route_hint_report(11, frame(0xABC, 1, 3, false), None);
        let gap = opened.opened_gap().expect("out-of-order frame opens a gap");
        assert_eq!((gap.first_seq, gap.last_seq), (1, 2));
        assert!(opened.into_emissions().is_empty());

        assert_eq!(r.push(11, frame(0xABC, 1, 1, false)).len(), 1);
        assert_eq!(r.pending_total(), 1, "the buffered suffix waits for seq 2");

        let seqs: Vec<u64> = r
            .push(11, frame(0xABC, 1, 2, false))
            .into_iter()
            .map(|(_, frame)| frame.s2s_seq)
            .collect();
        assert_eq!(seqs, vec![2, 3]);
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn deadline_fire_holds_chunk_until_repair_or_budget() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 40;
        c.adaptive_jitter_min_delay_ms = 40;
        c.adaptive_jitter_max_delay_ms = 120;
        c.chunk_hold_budget_ms = 60;
        let r = Reorderer::new(c);
        // 0 emits, 2 buffers (gap at 1). The 40ms in-order skew tolerance
        // expires but the chunk is HELD instead of flushed around the hole.
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        std::thread::sleep(Duration::from_millis(60));
        assert!(r.drain_expired().is_empty());
        assert_eq!(r.held_state().0, 1);
        assert!(r.held_state().1 > 0);
        // A repair within the hold window still emits the whole chunk
        // contiguously (delayed), never a hole mid-playback.
        let repaired = r
            .push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 1, false), None, true)
            .into_emissions();
        let seqs: Vec<u64> = repaired.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![1, 2]);
        // The stream is back in order.
        let on = r.push(11, frame(0xABC, 1, 3, false));
        let seqs: Vec<u64> = on.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![3]);
        assert_eq!(r.held_state().0, 0);
    }

    #[test]
    fn hold_budget_exhaustion_flushes_whole_chunk_at_once() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 40;
        c.adaptive_jitter_min_delay_ms = 40;
        c.adaptive_jitter_max_delay_ms = 40;
        c.chunk_hold_budget_ms = 5;
        let r = Reorderer::new(c);
        // 0 emits; 2 and 4 buffer (holes at 1 and 3). Once the chunk-hold
        // budget is exhausted the whole buffered chunk emits in one delayed
        // contiguous flush and the stream advances past it.
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        r.push(11, frame(0xABC, 1, 4, false));
        std::thread::sleep(Duration::from_millis(60));
        let drained = r.drain_expired();
        let seqs: Vec<u64> = drained.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![2, 4]);
        // The drain released past hole 1 a moment ago, so a repair of it
        // late-fills the hole out of order. Only a copy past the late-fill
        // window is still inadmissible.
        let late = r
            .push_with_route_hint_report_with_repair(11, frame(0xABC, 1, 1, false), None, true)
            .into_emissions();
        assert_eq!(
            late.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![1]
        );
        assert_eq!(r.held_state().0, 0);
    }

    #[test]
    fn held_flush_attributes_count_and_delay_per_peer() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 40;
        c.adaptive_jitter_min_delay_ms = 40;
        c.adaptive_jitter_max_delay_ms = 40;
        c.chunk_hold_budget_ms = 5;
        let r = Reorderer::new(c);
        // Two immediate peers feed the same stream (a route switch in flight).
        // The chunk is held past the skew deadline and flushes at
        // hold-exhaustion; the flush must be attributed to the peer that
        // actually carried the frames, together with the held delay.
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(22, frame(0xABC, 1, 2, false));
        std::thread::sleep(Duration::from_millis(60));
        let report = r.drain_expired_report();
        let flushes = report.flushes_by_peer();
        assert_eq!(flushes.len(), 1, "only the buffering peer flushed");
        assert_eq!(flushes[0].from, 22);
        assert_eq!(flushes[0].count, 1);
        assert!(
            flushes[0].max_held_delay_us > 15_000,
            "held beyond the 40ms skew tolerance by ~20ms, got {}us",
            flushes[0].max_held_delay_us
        );
        let seqs: Vec<u64> = report
            .into_marked_emissions()
            .iter()
            .map(|e| e.frame().s2s_seq)
            .collect();
        assert_eq!(seqs, vec![2]);
        // The drain reset the hold state; the post-drain observation is 0.
        assert_eq!(r.held_state(), (0, 0));
    }

    #[test]
    fn chunk_hold_budget_zero_flushes_at_the_skew_deadline() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 5;
        c.chunk_hold_budget_ms = 0;
        let r = Reorderer::new(c);
        // Zero hold budget is the legacy policy: the chunk flushes at the
        // in-order skew deadline with no additional hold.
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        std::thread::sleep(Duration::from_millis(10));
        let drained = r.drain_expired();
        let seqs: Vec<u64> = drained.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![2]);
        assert_eq!(r.held_state().0, 0);
    }

    #[test]
    fn expired_gap_flushes_on_ingress_before_the_deadline_task_drains() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 5;
        // Tiny hold budget: the whole chunk-hold window exhausts while the
        // test sleeps, so the gap is released before the repair.
        c.chunk_hold_budget_ms = 2;
        let r = Reorderer::new(c);

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        std::thread::sleep(Duration::from_millis(10));

        // The ingress call flushes the expired chunk before considering the
        // repair. The repair lands in that same call, so it late-fills the
        // hole the flush just released, out of order behind the flushed 2 —
        // and nothing is left for the deadline task to drain.
        let repair = r
            .push_with_route_hint_report_with_copy_kind(
                11,
                frame(0xABC, 1, 1, false),
                None,
                VoiceCopyKind::ReactiveRepair,
            )
            .into_marked_emissions();
        assert_eq!(
            repair.iter().map(|e| e.frame().s2s_seq).collect::<Vec<_>>(),
            vec![2, 1]
        );
        assert_eq!(
            r.drain_expired()
                .iter()
                .map(|(_, frame)| frame.s2s_seq)
                .collect::<Vec<_>>(),
            Vec::<u64>::new()
        );
    }

    #[test]
    fn newer_sender_epoch_resets_state() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 5, false));

        // A newer epoch starts a fresh sequence and discards stale buffered
        // audio from the previous stream.
        let emits = r.push(11, frame(0xABC, 2, 0, false));
        let seqs: Vec<u64> = emits.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![0]);
        assert_eq!(r.pending_total(), 0);
        assert_eq!(r.push(11, frame(0xABC, 2, 1, false)).len(), 1);
        assert!(r.push(11, frame(0xABC, 1, 6, false)).is_empty());
    }

    #[test]
    fn idle_prune_bootstraps_next_ordinary_but_not_repair() {
        let mut c = cfg();
        c.reorder_idle_reset_ms = 5;
        let r = Reorderer::new(c);
        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        std::thread::sleep(Duration::from_millis(10));
        r.drain_expired();

        let repair = r
            .push_with_route_hint_report_with_repair(11, frame(0xABC, 2, 99, false), None, true)
            .into_emissions();
        assert!(repair.is_empty());

        let ordinary = r.push(11, frame(0xABC, 2, 99, false));
        assert_eq!(
            ordinary.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![99]
        );
    }

    #[tokio::test]
    async fn deadline_task_prunes_idle_stream_without_a_gap() {
        let mut c = cfg();
        c.reorder_idle_reset_ms = 10;
        let r = Reorderer::new(c);
        let shutdown = CancellationToken::new();
        let (nudge_tx, mut nudge_rx) = mpsc::channel(1);
        spawn_deadline_task(r.clone(), shutdown.clone(), move || {
            let _ = nudge_tx.try_send(());
        });

        assert_eq!(r.push(11, frame(0xABC, 1, 0, false)).len(), 1);
        tokio::time::timeout(Duration::from_millis(500), nudge_rx.recv())
            .await
            .expect("idle deadline should wake dispatch")
            .expect("deadline task should remain running");

        assert!(r.drain_expired_report().into_emissions().is_empty());
        assert_eq!(r.tracked_speaker_count(), 0);
        assert!(
            r.push_with_route_hint_report_with_repair(11, frame(0xABC, 2, 99, false), None, true)
                .into_emissions()
                .is_empty()
        );
        assert_eq!(r.push(11, frame(0xABC, 2, 99, false)).len(), 1);
        shutdown.cancel();
    }

    #[test]
    fn tracked_speaker_admission_follows_live_capacity_without_eviction() {
        let max_users = Arc::new(AtomicU64::new(100));
        let mut c = cfg();
        c.reorder_idle_reset_ms = 60_000;
        let r = Reorderer::new_with_capacity_source(c, max_users.clone());

        assert_eq!(r.tracked_speaker_capacity(), 1_024);
        for session in 0..1_024 {
            assert_eq!(r.push(11, frame(session, 1, 0, false)).len(), 1);
        }
        assert_eq!(r.tracked_speaker_count(), 1_024);

        let dropped_at_floor = r.push_with_route_hint_report(11, frame(1_024, 1, 0, false), None);
        assert_eq!(
            dropped_at_floor.result_counts(),
            &[ReorderResultCount::new(
                VoiceReceiveResult::SpeakerStateDrop,
                1
            )]
        );
        assert_eq!(dropped_at_floor.into_emissions().len(), 0);
        assert_eq!(r.tracked_speaker_count(), 1_024);

        max_users.store(5_000, Ordering::Relaxed);
        assert_eq!(r.tracked_speaker_capacity(), 10_000);
        for session in 1_024..10_000 {
            assert_eq!(r.push(11, frame(session, 1, 0, false)).len(), 1);
        }
        assert_eq!(r.tracked_speaker_count(), 10_000);

        max_users.store(100, Ordering::Relaxed);
        assert_eq!(r.tracked_speaker_capacity(), 1_024);
        assert_eq!(r.push(11, frame(0, 1, 1, false)).len(), 1);
        assert_eq!(r.tracked_speaker_count(), 10_000);

        let dropped_after_reduction =
            r.push_with_route_hint_report(11, frame(10_000, 1, 0, false), None);
        assert_eq!(
            dropped_after_reduction.result_counts(),
            &[ReorderResultCount::new(
                VoiceReceiveResult::SpeakerStateDrop,
                1
            )]
        );
        assert!(dropped_after_reduction.into_emissions().is_empty());
        assert_eq!(r.tracked_speaker_count(), 10_000);
    }

    #[tokio::test]
    async fn deadline_nudge_is_coalesced_until_dispatch_drains() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 5;
        // The first deadline (skew tolerance) still wakes dispatch; a tiny
        // hold budget means the drain that happens later actually flushes.
        c.chunk_hold_budget_ms = 5;
        let r = Reorderer::new(c);
        let shutdown = CancellationToken::new();
        let nudges = Arc::new(AtomicUsize::new(0));
        let (nudge_tx, mut nudge_rx) = mpsc::channel(1);
        let nudge_count = nudges.clone();
        spawn_deadline_task(r.clone(), shutdown.clone(), move || {
            nudge_count.fetch_add(1, Ordering::Relaxed);
            let _ = nudge_tx.try_send(());
        });

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        tokio::time::timeout(Duration::from_millis(500), nudge_rx.recv())
            .await
            .expect("expired gap should wake dispatch")
            .expect("deadline task should remain running");

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(nudges.load(Ordering::Relaxed), 1);
        assert!(matches!(
            nudge_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        assert_eq!(
            r.drain_expired_report()
                .into_emissions()
                .iter()
                .map(|(_, frame)| frame.s2s_seq)
                .collect::<Vec<_>>(),
            vec![2]
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(nudges.load(Ordering::Relaxed), 1);
        shutdown.cancel();
    }

    #[test]
    fn late_same_epoch_original_does_not_rebase_or_double_emit() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 10, false));
        r.push(11, frame(0xABC, 1, 12, false));
        assert_eq!(r.pending_total(), 1);

        assert!(r.push(11, frame(0xABC, 1, 4, false)).is_empty());
        assert_eq!(r.pending_total(), 1);

        let emits = r.push(11, frame(0xABC, 1, 11, false));
        assert_eq!(
            emits.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![11, 12]
        );
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn per_sender_buffer_cap_retains_nearest_sequences() {
        let mut c = cfg();
        c.reorder_max_buffered_frames = 2;
        let r = Reorderer::new(c);
        // Hold seq 0 in next_seq, then buffer 2 and 4. A later seq 6 is
        // farther from the gap and is discarded. Seq 3 replaces farthest 4.
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        r.push(11, frame(0xABC, 1, 4, false));
        r.push(11, frame(0xABC, 1, 6, false));
        r.push(11, frame(0xABC, 1, 3, false));
        assert_eq!(r.pending_total(), 2);
        let emits = r.push(11, frame(0xABC, 1, 1, false));
        let seqs: Vec<u64> = emits.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![1, 2, 3]);
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn node_wide_cap_drops_tail() {
        let mut c = cfg();
        c.reorder_max_total_buffer = 1;
        // Per-sender cap larger than node-wide so we hit node-wide
        // first.
        c.reorder_max_buffered_frames = 16;
        let r = Reorderer::new(c);
        // Sender A: emit 0, buffer 2 → 1 entry pending (cap reached).
        r.push(11, frame(0xAAA, 1, 0, false));
        r.push(11, frame(0xAAA, 1, 2, false));
        assert_eq!(r.pending_total(), 1);
        // Sender B: emit 0, attempt to buffer 2 → node-wide cap full,
        // dropped.
        r.push(11, frame(0xBBB, 1, 0, false));
        r.push(11, frame(0xBBB, 1, 2, false));
        assert_eq!(r.pending_total(), 1);
    }

    #[test]
    fn terminator_does_not_flush_noncontiguous_suffix() {
        let r = Reorderer::new(cfg());
        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false)); // gap
        r.push(11, frame(0xABC, 1, 4, false));
        // A terminator at seq 1 closes only the contiguous prefix.
        let emits = r.push(11, frame(0xABC, 1, 1, true));
        let seqs: Vec<u64> = emits.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![1, 2]);
        assert_eq!(r.pending_total(), 1);
    }

    #[test]
    fn adaptive_delay_grows_after_gap_and_deadline_flush() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 25;
        // Warm the histogram on the very first sample so the deadline-flush
        // sample is allowed to move the estimate.
        c.adaptive_jitter_min_samples = 1;
        // The flush that triggers adaptive growth is the chunk-hold
        // exhaustion, so keep the hold window short.
        c.chunk_hold_budget_ms = 5;
        let r = Reorderer::new(c);

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));

        std::thread::sleep(Duration::from_millis(20));
        let drained = r.drain_expired();
        let seqs: Vec<u64> = drained.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![2]);
        // A deadline flush records a maximal-lateness sample, which pushes the
        // percentile target to the top of the histogram and therefore straight
        // to the configured ceiling.
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(25));
    }

    #[test]
    fn adaptive_delay_decays_after_sustained_in_order_frames() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 25;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 25;
        c.adaptive_jitter_decay_step_ms = 5;
        // Warm the histogram immediately so the 16 clean in-order samples can
        // qualify for a step-down within this short burst.
        c.adaptive_jitter_min_samples = 1;
        let r = Reorderer::new(c);

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        r.push(11, frame(0xABC, 1, 1, false));
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(25));

        for seq in 3..19 {
            r.push(11, frame(0xABC, 1, seq, false));
        }
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(20));
    }

    #[test]
    fn adaptive_delay_stays_within_bounds() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 10;
        c.adaptive_jitter_min_delay_ms = 10;
        c.adaptive_jitter_max_delay_ms = 20;
        c.adaptive_jitter_decay_step_ms = 50;
        // Warm the histogram so the percentile target is actually consulted.
        c.adaptive_jitter_min_samples = 1;
        let r = Reorderer::new(c);

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(10));

        for seq in 1..19 {
            r.push(11, frame(0xABC, 1, seq, false));
        }
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(10));
    }

    #[test]
    fn adaptive_delay_cold_start_holds_until_min_samples() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 120;
        c.adaptive_jitter_histogram_bucket_ms = 5;
        c.adaptive_jitter_target_percentile = 95;
        c.adaptive_jitter_min_samples = 5;
        let r = Reorderer::new(c);
        let start = Instant::now();

        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        // Each arrival is 50 ms late against its 120 ms nominal packet time.
        for seq in 1..=5u64 {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                start + Duration::from_millis(170 * seq),
            );
            let expected = if seq < 5 { Some(5) } else { Some(55) };
            assert_eq!(r.adaptive_delay_ms_for(0xABC), expected, "after {seq}");
        }
    }

    #[test]
    fn adaptive_delay_attacks_immediately_once_warm() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 120;
        c.adaptive_jitter_histogram_bucket_ms = 5;
        c.adaptive_jitter_target_percentile = 95;
        c.adaptive_jitter_min_samples = 2;
        let r = Reorderer::new(c);
        let start = Instant::now();

        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        for seq in 1..=2u64 {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                start + Duration::from_millis(120 * seq),
            );
        }
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));

        // A single late arrival is enough to raise the target; attack has no
        // multi-sample lag.
        r.push_at(
            11,
            frame(0xABC, 1, 3, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(120 * 2 + 170),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(55));
    }

    #[test]
    fn adaptive_delay_decays_only_after_the_full_holdoff_run() {
        let mut c = cfg();
        // Bootstrap the estimate well above the on-time target so the decay
        // path is the one under test.
        c.reorder_max_delay_ms = 55;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 120;
        c.adaptive_jitter_histogram_bucket_ms = 5;
        c.adaptive_jitter_decay_step_ms = 5;
        c.adaptive_jitter_min_samples = 1;
        let r = Reorderer::new(c);
        let start = Instant::now();

        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(55));

        // Fifteen on-time arrivals count toward the holdoff but must not yet
        // step the estimate down.
        for seq in 1..=15u64 {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                start + Duration::from_millis(120 * seq),
            );
        }
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(55));

        // The sixteenth qualifying sample finally releases one decay step.
        r.push_at(
            11,
            frame(0xABC, 1, 16, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(120 * 16),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(50));
    }

    #[test]
    fn target_percentile_selects_from_a_bimodal_delay_mixture() {
        // Nine on-time arrivals plus one 50 ms late arrival: the median stays
        // in the 0-5 ms bucket while the 95th percentile must cross into the
        // 50-55 ms bucket.
        let build = |percentile: u8| {
            let mut c = cfg();
            c.reorder_max_delay_ms = 5;
            c.adaptive_jitter_min_delay_ms = 5;
            c.adaptive_jitter_max_delay_ms = 120;
            c.adaptive_jitter_histogram_bucket_ms = 5;
            c.adaptive_jitter_histogram_forgetting_factor = 0.99;
            c.adaptive_jitter_target_percentile = percentile;
            c.adaptive_jitter_min_samples = 1;
            Reorderer::new(c)
        };
        let r_low = build(50);
        let r_high = build(95);
        let start = Instant::now();

        for r in [&r_low, &r_high] {
            r.push_at(
                11,
                frame(0xABC, 1, 0, false),
                None,
                VoiceCopyKind::Original,
                start,
            );
            for seq in 1..=9u64 {
                r.push_at(
                    11,
                    frame(0xABC, 1, seq, false),
                    None,
                    VoiceCopyKind::Original,
                    start + Duration::from_millis(120 * seq),
                );
            }
            assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));
            r.push_at(
                11,
                frame(0xABC, 1, 10, false),
                None,
                VoiceCopyKind::Original,
                start + Duration::from_millis(120 * 9 + 170),
            );
        }

        assert_eq!(r_low.adaptive_delay_ms_for(0xABC), Some(5));
        assert_eq!(r_high.adaptive_delay_ms_for(0xABC), Some(55));
    }

    #[test]
    fn sender_epoch_change_resets_delay_histogram() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 120;
        c.adaptive_jitter_histogram_bucket_ms = 5;
        c.adaptive_jitter_min_samples = 1;
        let r = Reorderer::new(c);
        let start = Instant::now();

        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        r.push_at(
            11,
            frame(0xABC, 1, 1, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(170),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(55));

        // A newer epoch resets the estimator and discards its histogram.
        r.push_at(
            11,
            frame(0xABC, 2, 0, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(300),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));

        // A clean arrival on the fresh histogram must not re-attack from the
        // previous epoch's late sample.
        r.push_at(
            11,
            frame(0xABC, 2, 1, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(420),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));
    }

    #[test]
    fn reactive_repair_arrivals_never_feed_the_histogram() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_min_delay_ms = 5;
        c.adaptive_jitter_max_delay_ms = 200;
        c.adaptive_jitter_histogram_bucket_ms = 5;
        c.adaptive_jitter_min_samples = 1;
        // Keep the gap live long enough for the repair to join the suffix
        // instead of being rejected as a repair without a gap.
        c.chunk_hold_budget_ms = 200;
        let r = Reorderer::new(c);
        let start = Instant::now();

        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        // Land the gap-forming suffix well inside the previous delivery's
        // 108 ms deadline (90% of the 120 ms frame). An arrival past that
        // deadline is itself a deadline flush, which records a
        // maximal-lateness sample — intentional, and covered by
        // `adaptive_delay_grows_after_gap_and_deadline_flush`, but not what
        // this test is about.
        r.push_at(
            11,
            frame(0xABC, 1, 2, false),
            None,
            VoiceCopyKind::Original,
            start + Duration::from_millis(20),
        );
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));
        assert_eq!(r.pending_total(), 1);

        // The repair joins the open suffix 60 ms after the last arrival,
        // still inside the gap window the previous delivery's deadline leaves
        // open. It carries a short 2.5 ms TOC so a wrongly recorded sample
        // would be unambiguously late — 60 ms observed against a 2.5 ms
        // nominal attacks the estimate straight to 60 — whereas a repair that
        // never feeds the histogram leaves it at the bootstrap 5. A
        // same-duration repair cannot discriminate here: the live gap window
        // is always shorter than one nominal packet, so its own sample would
        // be zero either way.
        r.push_at(
            11,
            timed_frame(0xABC, 3, 0x80),
            None,
            VoiceCopyKind::ReactiveRepair,
            start + Duration::from_millis(80),
        );
        assert_eq!(r.pending_total(), 2);
        assert_eq!(r.adaptive_delay_ms_for(0xABC), Some(5));
    }

    #[test]
    fn route_hint_and_legacy_hold_share_the_total_gap_budget() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_enabled = false;
        c.adaptive_jitter_min_delay_ms = 40;
        c.adaptive_jitter_max_delay_ms = 120;
        c.chunk_hold_budget_ms = 600;
        let r = Reorderer::new(c);
        let start = Instant::now();
        r.push_at(
            11,
            frame(0xABC, 1, 0, false),
            None,
            VoiceCopyKind::Original,
            start,
        );
        let hint = VoiceRouteHint::new(237_000, 0, 0);
        assert!(
            r.push_at(
                11,
                frame(0xABC, 1, 2, false),
                Some(hint),
                VoiceCopyKind::Original,
                start
            )
            .into_emissions()
            .is_empty()
        );
        assert!(
            r.drain_expired_at(start + Duration::from_millis(107))
                .into_emissions()
                .is_empty()
        );
        let emits = r
            .drain_expired_at(start + Duration::from_millis(108))
            .into_emissions();
        assert_eq!(
            emits.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![2]
        );
        // Hole 1 released at 108; the repair a millisecond later late-fills it.
        let filled = r
            .push_at(
                11,
                frame(0xABC, 1, 1, false),
                None,
                VoiceCopyKind::ReactiveRepair,
                start + Duration::from_millis(109),
            )
            .into_emissions();
        assert_eq!(
            filled.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![1]
        );
    }

    #[test]
    fn partial_music_repair_does_not_extend_remaining_audio_deadline() {
        let mut c = cfg();
        c.chunk_hold_budget_ms = 600;
        let r = Reorderer::new(c);
        let start = Instant::now();
        for (ms, seq) in [(0, 0), (20, 2), (40, 4)] {
            r.push_at(
                11,
                frame(0xABC, 1, seq, false),
                None,
                VoiceCopyKind::Original,
                start + Duration::from_millis(ms),
            );
        }
        let repaired = r
            .push_at(
                11,
                frame(0xABC, 1, 1, false),
                None,
                VoiceCopyKind::ReactiveRepair,
                start + Duration::from_millis(90),
            )
            .into_emissions();
        assert_eq!(
            repaired.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let expiry = start + Duration::from_millis(108);
        // An expired repair triggers delivery of the remaining suffix without
        // extending its deadline. The repair itself lands in the same call
        // that releases past it, so it late-fills that hole out of order
        // behind the flushed 4.
        let emitted = r
            .push_at(
                11,
                frame(0xABC, 1, 3, false),
                None,
                VoiceCopyKind::ReactiveRepair,
                expiry,
            )
            .into_emissions();
        assert_eq!(
            emitted.iter().map(|(_, f)| f.s2s_seq).collect::<Vec<_>>(),
            vec![4, 3]
        );
        assert!(r.drain_expired_at(expiry).into_emissions().is_empty());
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn route_delay_uses_quality_margin_and_cache_cap() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 40;
        c.adaptive_jitter_min_delay_ms = 40;
        c.adaptive_jitter_max_delay_ms = 120;
        c.repair_cache_ms = 300;

        assert_eq!(
            Reorderer::route_repair_delay_ms_for_config(
                &c,
                VoiceRouteHint::new(90_001, 10_001, 20_999),
            ),
            164
        );
        assert_eq!(
            Reorderer::route_repair_delay_ms_for_config(
                &c,
                VoiceRouteHint::new(1_000_000, 100_000, 1_000_000),
            ),
            300
        );
    }

    #[test]
    fn gap_preflight_identifies_only_originals_that_may_arm() {
        let r = Reorderer::new(cfg());
        let seq0 = frame(0xABC, 1, 0, false);
        assert!(!r.may_arm_gap(&seq0, VoiceCopyKind::Original));
        r.push(11, seq0);
        assert!(!r.may_arm_gap(&frame(0xABC, 1, 1, false), VoiceCopyKind::Original));

        let proactive = frame(0xABC, 1, 2, false);
        assert!(!r.may_arm_gap(&proactive, VoiceCopyKind::Proactive));
        r.push_with_route_hint_report_with_copy_kind(12, proactive, None, VoiceCopyKind::Proactive);
        assert!(r.may_arm_gap(&frame(0xABC, 1, 3, false), VoiceCopyKind::Original));
        assert!(r.may_arm_gap(&frame(0xABC, 1, 2, false), VoiceCopyKind::Original));
        assert!(!r.may_arm_gap(&frame(0xABC, 1, 3, false), VoiceCopyKind::ReactiveRepair));
    }

    #[test]
    fn adaptive_disabled_preserves_fixed_deadline_delay() {
        let mut c = cfg();
        c.reorder_max_delay_ms = 5;
        c.adaptive_jitter_enabled = false;
        c.adaptive_jitter_min_delay_ms = 100;
        c.adaptive_jitter_max_delay_ms = 120;
        // The fixed skew deadline (100ms) gates when the hold starts; a tiny
        // hold budget makes the flush land right at the fixed deadline.
        c.chunk_hold_budget_ms = 5;
        let r = Reorderer::new(c);

        r.push(11, frame(0xABC, 1, 0, false));
        r.push(11, frame(0xABC, 1, 2, false));
        std::thread::sleep(Duration::from_millis(10));
        assert!(r.drain_expired().is_empty());
        std::thread::sleep(Duration::from_millis(110));
        let drained = r.drain_expired();
        let seqs: Vec<u64> = drained.iter().map(|(_, f)| f.s2s_seq).collect();
        assert_eq!(seqs, vec![2]);
    }

    #[test]
    fn reorder_disabled_passes_through() {
        let mut c = cfg();
        c.reorder_disabled = true;
        let r = Reorderer::new(c);
        // No buffering — out-of-order is forwarded as-is.
        let emits = r.push(11, frame(0xABC, 1, 5, false));
        assert_eq!(emits.len(), 1);
        assert_eq!(emits[0].1.s2s_seq, 5);
        assert_eq!(r.pending_total(), 0);
    }

    #[test]
    fn memory_report_counts_senders_and_pending_frames() {
        let reorderer = Reorderer::new(cfg());
        for session in [1, 2] {
            reorderer.push(5, frame(session, 1, 0, false));
            // A gap at seq 1 buffers seq 2.
            reorderer.push(5, frame(session, 1, 2, false));
        }
        let mut out = Vec::new();
        reorderer.memory_report(&mut out);
        let get = |name: &str| out.iter().find(|c| c.component() == name).unwrap();
        assert_eq!(get("voice_reorder_senders").items(), 2);
        assert_eq!(get("voice_reorder_pending_frames").items(), 2);
    }
}
