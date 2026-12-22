use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{PeerAddress, ServiceLevel, TransportKind, TransportRoutingPolicy};

/// Shortest congestion enter delay. A zero delay would make the latch enter
/// on every sample and never exit.
const MIN_ROUTE_CONGESTION_ENTER_DELAY: Duration = Duration::from_millis(1);

/// Bitmask over `TransportKind` values (1 << TransportKind::Tcp etc).
/// Used as an admission filter on routing edges per service-level.
pub type TransportMask = u32;

#[inline]
pub const fn transport_bit(k: TransportKind) -> u32 {
    1u32 << kind_to_idx(k)
}

#[inline]
pub const fn kind_to_idx(k: TransportKind) -> u32 {
    match k {
        TransportKind::Tcp => 0,
        TransportKind::Kcp => 1,
        TransportKind::Quic => 2,
        TransportKind::Udp => 3,
    }
}

#[inline]
pub const fn idx_to_kind(i: u32) -> Option<TransportKind> {
    match i {
        0 => Some(TransportKind::Tcp),
        1 => Some(TransportKind::Kcp),
        2 => Some(TransportKind::Quic),
        3 => Some(TransportKind::Udp),
        _ => None,
    }
}

/// `{Tcp, Kcp, Quic}` — the three reliable streams. Default for both
/// `Reliable` and `ReliableLowLatency` admission. `Udp` is lossy/datagram-
/// based and is excluded by default for any reliable level.
pub const RELIABLE_TRANSPORTS_DEFAULT: TransportMask = transport_bit(TransportKind::Tcp)
    | transport_bit(TransportKind::Kcp)
    | transport_bit(TransportKind::Quic);
pub const ALL_TRANSPORTS_DEFAULT: TransportMask =
    RELIABLE_TRANSPORTS_DEFAULT | transport_bit(TransportKind::Udp);

/// Upper bound of `route_voice_hop_penalty_points`.
const MAX_ROUTE_VOICE_HOP_PENALTY_POINTS: f64 = 20.0;

/// Knobs for [`super::OverlayNetwork::start`].
#[derive(Debug, Clone)]
pub struct OverlayConfig {
    seed_peers: Vec<SeedPeer>,
    persistence_dir: Option<PathBuf>,

    // ── Direct-link Hello (replaces SWIM probes) ──
    hello_interval: Duration,
    hello_dead_interval: Duration,
    /// Hello v2 (adaptive cadence, Confirm, passive proof). Off = legacy wire and timers.
    hello_v2_enabled: bool,

    // ── LSA lifecycle ──
    lsa_refresh_interval: Duration,
    lsa_max_age: Duration,
    tombstone_in_memory_age: Duration,
    lsa_flood_pacing_interval: Duration,
    lsa_flood_max_batch_lsas: usize,
    lsa_refresh_reduction_enabled: bool,
    lsa_unchanged_refresh_interval: Duration,
    lsa_metric_hold: Duration,
    lsa_metric_min_emit_interval: Duration,

    // ── Anti-entropy ──
    anti_entropy_interval: Duration,
    /// Base damping window for link-up LSDB syncs. Doubles per flap, capped at 30 s.
    lsdb_link_up_sync_damp_ms: u64,

    // ── Persistence (unchanged from Phase 1) ──
    peer_persistence_interval: Duration,

    // ── Routing recompute debounce ──
    routing_recompute_debounce: Duration,
    routing_dynamic_spf_enabled: bool,

    // ── Cost-function knobs (operator-tunable; see crate docs) ──
    reliable_throughput_penalty_us_kbps: f64,
    rll_jitter_weight: f64,
    reliable_transports_mask: TransportMask,
    rll_transports_mask: TransportMask,
    best_effort_transports_mask: TransportMask,
    max_route_packet_loss_ppm: u32,
    transport_routing_policy: TransportRoutingPolicy,

    // ── Per-level route exclusion, origin quarantine latch, urgent LSA ──
    route_exclusion_loss_ppm_best_effort: u32,
    route_exclusion_loss_ppm_rll: u32,
    route_exclusion_loss_ppm_reliable: u32,
    route_exclusion_exit_ratio_pct: u32,
    route_exclusion_confirm: Duration,
    route_quarantine_hold: Duration,
    route_quarantine_hold_max: Duration,
    route_quarantine_flap_window: Duration,
    lsa_urgent_min_interval: Duration,

    // ── Congestion advertisement/honoring and delivery-capacity cost ──
    /// Kill switch: false = LSAs carry no congestion fields (wire-identical
    /// to before the feature).
    route_congestion_advertise: bool,
    /// Kill switch: false = receivers ignore advertised congestion.
    route_congestion_honor: bool,
    route_congestion_delay_best_effort: Duration,
    route_congestion_delay_rll: Duration,
    route_congestion_delay_reliable: Duration,
    route_congestion_sheds_best_effort: u32,
    route_congestion_sample_interval: Duration,
    route_congestion_decay_half_life: Duration,
    /// Kill switch: false = receivers ignore advertised delivery capacity.
    route_capacity_enabled: bool,
    route_capacity_knee_pct: u32,
    route_capacity_max_factor_pct: u32,

    // ── Voice (BestEffort / ConversationalQuality) route stability ──
    /// Legacy switch: true = the ConversationalQuality edge cost keeps the
    /// throughput impairment term driven by the link's own sent rate.
    route_voice_usage_throughput_term_enabled: bool,
    /// Latency-stretch cap, percent of the minimum-latency path (0 = off).
    route_voice_max_stretch_pct: u32,
    /// Latency-stretch cap, absolute extra milliseconds over the minimum.
    route_voice_max_extra_delay_ms: u32,
    /// Next-hop hysteresis margin in impairment points (0 = off).
    route_voice_switch_margin_points: u32,
    /// Impairment points added to the ConversationalQuality cost of every
    /// edge: a per-hop penalty that prefers the direct path (0 = off).
    route_voice_hop_penalty_points: f64,

    // ── Cost-change re-emit thresholds ──
    cost_rerun_rtt_pct: f64, // re-emit when RTT shifts >= this fraction
    cost_rerun_throughput_pct: f64, // re-emit when throughput shifts >= this fraction
    cost_rerun_min_interval: Duration,
    cost_rerun_loss_ppm: u32,

    // ── Transit routing ──
    /// When enabled, inbound overlay data for other nodes may be forwarded
    /// through this node. Local delivery and locally originated messages are
    /// unaffected.
    route_transit_messages: bool,

    // ── LSDB sync chunking ──
    /// Max LSAs per `LsdbSyncResp` frame. The responder splits a delta
    /// across multiple frames when it exceeds this cap.
    lsdb_sync_max_response_lsas: usize,

    // ── Ordered overlay lanes ──
    ordered_lane_cap: NonZeroUsize,
    ordered_pending_window_packets: usize,
    ordered_reorder_buffer_packets: usize,
    ordered_repair_cache_packets: usize,
    ordered_ack_timeout: Duration,
    ordered_retry_initial: Duration,
    ordered_retry_max: Duration,
    ordered_retry_max_age: Duration,
    ordered_retry_max_attempts: u32,
    /// A Reliable pending window whose oldest packet is older than this is
    /// considered starved: the destination has neither acknowledged nor
    /// been reset while the retain-until-ACK contract holds it. Zero
    /// disables starvation detection.
    ordered_pending_starve_after: Duration,
    /// A starved Reliable pending window older than this is purged while
    /// keeping its sequence continuity (the destination recovers the
    /// skipped range through the replication layer's gap detection).
    /// Zero disables the give-up purge.
    ordered_pending_starve_purge_after: Duration,
    /// An inbound lane stuck in the same reorder gap for longer than this
    /// is healed by rebasing onto the current sequence; the skipped range
    /// is recovered through the replication layer's gap detection. Zero
    /// disables the heal.
    ordered_inbound_gap_heal_after: Duration,
    /// How long an admitted first hop with consecutive
    /// no-suitable-transport/unknown-node send failures is skipped in
    /// favor of loop-free alternates. Zero disables the backoff.
    route_next_hop_backoff: Duration,
    /// Consecutive send failures to an admitted first hop before its
    /// failure backoff activates.
    route_next_hop_backoff_failures: u32,
}

impl OverlayConfig {
    pub fn new(seed_peers: Vec<SeedPeer>) -> Self {
        Self {
            seed_peers,
            persistence_dir: None,

            hello_interval: Duration::from_secs(1),
            hello_dead_interval: Duration::from_secs(4),
            hello_v2_enabled: true,

            lsa_refresh_interval: Duration::from_secs(30),
            lsa_max_age: Duration::from_secs(120),
            tombstone_in_memory_age: Duration::from_secs(300),
            lsa_flood_pacing_interval: Duration::from_millis(200),
            lsa_flood_max_batch_lsas: 4096,
            lsa_refresh_reduction_enabled: true,
            lsa_unchanged_refresh_interval: Duration::from_secs(90),
            lsa_metric_hold: Duration::from_secs(5),
            lsa_metric_min_emit_interval: Duration::from_secs(5),

            anti_entropy_interval: Duration::from_secs(60),
            lsdb_link_up_sync_damp_ms: 5_000,

            peer_persistence_interval: Duration::from_secs(30),
            routing_recompute_debounce: Duration::from_millis(25),
            routing_dynamic_spf_enabled: true,

            reliable_throughput_penalty_us_kbps: 1_000_000.0,
            rll_jitter_weight: 4.0,
            reliable_transports_mask: RELIABLE_TRANSPORTS_DEFAULT,
            rll_transports_mask: RELIABLE_TRANSPORTS_DEFAULT,
            best_effort_transports_mask: ALL_TRANSPORTS_DEFAULT,
            max_route_packet_loss_ppm: 500_000,
            transport_routing_policy: TransportRoutingPolicy::default(),

            route_exclusion_loss_ppm_best_effort: 100_000,
            route_exclusion_loss_ppm_rll: 150_000,
            route_exclusion_loss_ppm_reliable: 250_000,
            route_exclusion_exit_ratio_pct: 50,
            route_exclusion_confirm: Duration::from_millis(1_000),
            route_quarantine_hold: Duration::from_millis(5_000),
            route_quarantine_hold_max: Duration::from_millis(120_000),
            route_quarantine_flap_window: Duration::from_millis(60_000),
            lsa_urgent_min_interval: Duration::from_millis(1_000),

            route_congestion_advertise: true,
            route_congestion_honor: true,
            route_congestion_delay_best_effort: Duration::from_millis(60),
            route_congestion_delay_rll: Duration::from_millis(500),
            route_congestion_delay_reliable: Duration::from_millis(2_000),
            route_congestion_sheds_best_effort: 10,
            route_congestion_sample_interval: Duration::from_millis(500),
            route_congestion_decay_half_life: Duration::from_millis(10_000),
            route_capacity_enabled: true,
            route_capacity_knee_pct: 70,
            route_capacity_max_factor_pct: 400,

            route_voice_usage_throughput_term_enabled: false,
            route_voice_max_stretch_pct: 150,
            route_voice_max_extra_delay_ms: 30,
            route_voice_switch_margin_points: 3,
            route_voice_hop_penalty_points: 1.0,

            cost_rerun_rtt_pct: 0.25,
            cost_rerun_throughput_pct: 0.50,
            cost_rerun_min_interval: Duration::from_secs(5),
            cost_rerun_loss_ppm: 100_000,

            route_transit_messages: true,
            lsdb_sync_max_response_lsas: 2048,
            ordered_lane_cap: NonZeroUsize::new(64).expect("non-zero ordered lane cap"),
            ordered_pending_window_packets: 1024,
            ordered_reorder_buffer_packets: 1024,
            ordered_repair_cache_packets: 1024,
            ordered_ack_timeout: Duration::from_millis(250),
            ordered_retry_initial: Duration::from_millis(250),
            ordered_retry_max: Duration::from_secs(2),
            ordered_retry_max_age: Duration::from_secs(30),
            ordered_retry_max_attempts: 16,
            ordered_pending_starve_after: Duration::from_secs(60),
            ordered_pending_starve_purge_after: Duration::from_secs(15 * 60),
            ordered_inbound_gap_heal_after: Duration::from_secs(30),
            route_next_hop_backoff: Duration::from_secs(5),
            route_next_hop_backoff_failures: 4,
        }
    }

    // ── Getters ──

    pub fn seed_peers(&self) -> &[SeedPeer] {
        &self.seed_peers
    }
    pub fn persistence_dir(&self) -> Option<&PathBuf> {
        self.persistence_dir.as_ref()
    }
    pub fn hello_interval(&self) -> Duration {
        self.hello_interval
    }
    pub fn hello_dead_interval(&self) -> Duration {
        self.hello_dead_interval
    }
    pub fn hello_v2_enabled(&self) -> bool {
        self.hello_v2_enabled
    }
    pub fn lsa_refresh_interval(&self) -> Duration {
        self.lsa_refresh_interval
    }
    pub fn lsa_max_age(&self) -> Duration {
        self.lsa_max_age
    }
    pub fn tombstone_in_memory_age(&self) -> Duration {
        self.tombstone_in_memory_age
    }
    pub fn lsa_flood_pacing_interval(&self) -> Duration {
        self.lsa_flood_pacing_interval
    }
    pub fn lsa_flood_max_batch_lsas(&self) -> usize {
        self.lsa_flood_max_batch_lsas
    }
    pub fn lsa_refresh_reduction_enabled(&self) -> bool {
        self.lsa_refresh_reduction_enabled
    }
    pub fn lsa_unchanged_refresh_interval(&self) -> Duration {
        self.lsa_unchanged_refresh_interval
    }
    pub fn lsa_metric_hold(&self) -> Duration {
        self.lsa_metric_hold
    }
    pub fn lsa_metric_min_emit_interval(&self) -> Duration {
        self.lsa_metric_min_emit_interval
    }
    pub fn anti_entropy_interval(&self) -> Duration {
        self.anti_entropy_interval
    }
    pub fn peer_persistence_interval(&self) -> Duration {
        self.peer_persistence_interval
    }
    pub fn routing_recompute_debounce(&self) -> Duration {
        self.routing_recompute_debounce
    }
    pub fn routing_dynamic_spf_enabled(&self) -> bool {
        self.routing_dynamic_spf_enabled
    }
    pub fn reliable_throughput_penalty_us_kbps(&self) -> f64 {
        self.reliable_throughput_penalty_us_kbps
    }
    pub fn rll_jitter_weight(&self) -> f64 {
        self.rll_jitter_weight
    }
    pub fn reliable_transports_mask(&self) -> TransportMask {
        self.reliable_transports_mask
    }
    pub fn rll_transports_mask(&self) -> TransportMask {
        self.rll_transports_mask
    }
    pub fn best_effort_transports_mask(&self) -> TransportMask {
        self.best_effort_transports_mask
    }
    pub fn max_route_packet_loss_ppm(&self) -> u32 {
        self.max_route_packet_loss_ppm
    }
    pub fn transport_routing_policy(&self) -> TransportRoutingPolicy {
        self.transport_routing_policy
    }
    /// Loss (ppm) at or above which a confidently measured link is excluded
    /// at `level`: the per-level knob, never above `max_route_packet_loss_ppm`.
    pub fn route_exclusion_loss_ppm(&self, level: ServiceLevel) -> u32 {
        let knob = match level {
            ServiceLevel::Reliable => self.route_exclusion_loss_ppm_reliable,
            ServiceLevel::ReliableLowLatency => self.route_exclusion_loss_ppm_rll,
            ServiceLevel::BestEffort => self.route_exclusion_loss_ppm_best_effort,
        };
        knob.min(self.max_route_packet_loss_ppm)
    }
    /// Exit threshold of the quarantine latch as a percentage of the enter
    /// threshold (1..=100).
    pub fn route_exclusion_exit_ratio_pct(&self) -> u32 {
        self.route_exclusion_exit_ratio_pct
    }
    pub fn route_exclusion_confirm(&self) -> Duration {
        self.route_exclusion_confirm
    }
    pub fn route_quarantine_hold(&self) -> Duration {
        self.route_quarantine_hold
    }
    pub fn route_quarantine_hold_max(&self) -> Duration {
        self.route_quarantine_hold_max
    }
    pub fn route_quarantine_flap_window(&self) -> Duration {
        self.route_quarantine_flap_window
    }
    pub fn lsa_urgent_min_interval(&self) -> Duration {
        self.lsa_urgent_min_interval
    }
    pub fn route_congestion_advertise(&self) -> bool {
        self.route_congestion_advertise
    }
    pub fn route_congestion_honor(&self) -> bool {
        self.route_congestion_honor
    }
    /// Standing queue delay at or above which the origin latches congestion
    /// for `level` (datagram lane for BestEffort, stream lanes otherwise).
    pub fn route_congestion_enter_delay(&self, level: ServiceLevel) -> Duration {
        match level {
            ServiceLevel::Reliable => self.route_congestion_delay_reliable,
            ServiceLevel::ReliableLowLatency => self.route_congestion_delay_rll,
            ServiceLevel::BestEffort => self.route_congestion_delay_best_effort,
        }
    }
    /// Datagram frames shed within one second that latch BestEffort congestion.
    pub fn route_congestion_sheds_best_effort(&self) -> usize {
        self.route_congestion_sheds_best_effort as usize
    }
    pub fn route_congestion_sample_interval(&self) -> Duration {
        self.route_congestion_sample_interval
    }
    pub fn route_congestion_decay_half_life(&self) -> Duration {
        self.route_congestion_decay_half_life
    }
    pub fn route_capacity_enabled(&self) -> bool {
        self.route_capacity_enabled
    }
    /// Utilization (ppm of the delivery-rate estimate) above which the
    /// capacity cost term applies.
    pub fn route_capacity_knee_ppm(&self) -> u32 {
        self.route_capacity_knee_pct * 10_000
    }
    /// Upper bound of the capacity cost multiplier.
    pub fn route_capacity_max_factor(&self) -> f64 {
        f64::from(self.route_capacity_max_factor_pct) / 100.0
    }
    /// Legacy kill switch: true restores the usage-driven throughput term in
    /// the ConversationalQuality edge cost.
    pub fn route_voice_usage_throughput_term_enabled(&self) -> bool {
        self.route_voice_usage_throughput_term_enabled
    }
    /// Voice latency-stretch cap as a percentage of the minimum path latency
    /// (0 disables the cap).
    pub fn route_voice_max_stretch_pct(&self) -> u32 {
        self.route_voice_max_stretch_pct
    }
    /// Voice latency-stretch cap as extra milliseconds over the minimum path
    /// latency.
    pub fn route_voice_max_extra_delay_ms(&self) -> u32 {
        self.route_voice_max_extra_delay_ms
    }
    /// Voice next-hop hysteresis margin in impairment points (0 disables).
    pub fn route_voice_switch_margin_points(&self) -> u32 {
        self.route_voice_switch_margin_points
    }
    /// Per-edge impairment penalty of the ConversationalQuality cost, in
    /// points (0 disables).
    pub fn route_voice_hop_penalty_points(&self) -> f64 {
        self.route_voice_hop_penalty_points
    }
    pub fn cost_rerun_rtt_pct(&self) -> f64 {
        self.cost_rerun_rtt_pct
    }
    pub fn cost_rerun_throughput_pct(&self) -> f64 {
        self.cost_rerun_throughput_pct
    }
    pub fn cost_rerun_min_interval(&self) -> Duration {
        self.cost_rerun_min_interval
    }
    pub fn cost_rerun_loss_ppm(&self) -> u32 {
        self.cost_rerun_loss_ppm
    }

    pub fn route_transit_messages(&self) -> bool {
        self.route_transit_messages
    }

    pub fn lsdb_sync_max_response_lsas(&self) -> usize {
        self.lsdb_sync_max_response_lsas
    }

    pub fn lsdb_link_up_sync_damp_ms(&self) -> u64 {
        self.lsdb_link_up_sync_damp_ms
    }

    pub fn ordered_lane_cap(&self) -> NonZeroUsize {
        self.ordered_lane_cap
    }

    pub fn ordered_pending_window_packets(&self) -> usize {
        self.ordered_pending_window_packets
    }

    pub fn ordered_reorder_buffer_packets(&self) -> usize {
        self.ordered_reorder_buffer_packets
    }

    pub fn ordered_repair_cache_packets(&self) -> usize {
        self.ordered_repair_cache_packets
    }

    pub fn ordered_ack_timeout(&self) -> Duration {
        self.ordered_ack_timeout
    }

    pub fn ordered_retry_initial(&self) -> Duration {
        self.ordered_retry_initial
    }

    pub fn ordered_retry_max(&self) -> Duration {
        self.ordered_retry_max
    }
    pub fn ordered_retry_max_age(&self) -> Duration {
        self.ordered_retry_max_age
    }
    pub fn ordered_retry_max_attempts(&self) -> u32 {
        self.ordered_retry_max_attempts
    }
    pub fn ordered_pending_starve_after(&self) -> Duration {
        self.ordered_pending_starve_after
    }
    pub fn ordered_pending_starve_purge_after(&self) -> Duration {
        self.ordered_pending_starve_purge_after
    }
    pub fn ordered_inbound_gap_heal_after(&self) -> Duration {
        self.ordered_inbound_gap_heal_after
    }
    pub fn route_next_hop_backoff(&self) -> Duration {
        self.route_next_hop_backoff
    }
    pub fn route_next_hop_backoff_failures(&self) -> u32 {
        self.route_next_hop_backoff_failures
    }

    // ── Builder setters ──

    pub fn with_persistence_dir(mut self, dir: PathBuf) -> Self {
        self.persistence_dir = Some(dir);
        self
    }
    pub fn with_hello_interval(mut self, d: Duration) -> Self {
        self.hello_interval = d;
        self
    }
    pub fn with_hello_dead_interval(mut self, d: Duration) -> Self {
        self.hello_dead_interval = d;
        self
    }
    pub fn with_hello_v2_enabled(mut self, enabled: bool) -> Self {
        self.hello_v2_enabled = enabled;
        self
    }
    pub fn with_lsa_refresh_interval(mut self, d: Duration) -> Self {
        self.lsa_refresh_interval = d;
        self
    }
    pub fn with_lsa_max_age(mut self, d: Duration) -> Self {
        self.lsa_max_age = d;
        self
    }
    pub fn with_tombstone_in_memory_age(mut self, d: Duration) -> Self {
        self.tombstone_in_memory_age = d;
        self
    }
    pub fn with_lsa_flood_pacing_interval(mut self, d: Duration) -> Self {
        self.lsa_flood_pacing_interval = d;
        self
    }
    pub fn with_lsa_flood_max_batch_lsas(mut self, n: usize) -> Self {
        self.lsa_flood_max_batch_lsas = n.max(1);
        self
    }
    pub fn with_lsa_refresh_reduction_enabled(mut self, enabled: bool) -> Self {
        self.lsa_refresh_reduction_enabled = enabled;
        self
    }
    pub fn with_lsa_unchanged_refresh_interval(mut self, d: Duration) -> Self {
        self.lsa_unchanged_refresh_interval = d;
        self
    }
    pub fn with_lsa_metric_hold(mut self, d: Duration) -> Self {
        self.lsa_metric_hold = d;
        self
    }
    pub fn with_lsa_metric_min_emit_interval(mut self, d: Duration) -> Self {
        self.lsa_metric_min_emit_interval = d;
        self
    }
    pub fn with_anti_entropy_interval(mut self, d: Duration) -> Self {
        self.anti_entropy_interval = d;
        self
    }
    pub fn with_peer_persistence_interval(mut self, d: Duration) -> Self {
        self.peer_persistence_interval = d;
        self
    }
    pub fn with_routing_recompute_debounce(mut self, d: Duration) -> Self {
        self.routing_recompute_debounce = d;
        self
    }
    pub fn with_routing_dynamic_spf_enabled(mut self, enabled: bool) -> Self {
        self.routing_dynamic_spf_enabled = enabled;
        self
    }
    pub fn with_reliable_throughput_penalty_us_kbps(mut self, v: f64) -> Self {
        self.reliable_throughput_penalty_us_kbps = v;
        self
    }
    pub fn with_rll_jitter_weight(mut self, v: f64) -> Self {
        self.rll_jitter_weight = v;
        self
    }
    pub fn with_reliable_transports_mask(mut self, m: TransportMask) -> Self {
        self.reliable_transports_mask = m;
        self
    }
    pub fn with_rll_transports_mask(mut self, m: TransportMask) -> Self {
        self.rll_transports_mask = m;
        self
    }
    pub fn with_best_effort_transports_mask(mut self, m: TransportMask) -> Self {
        self.best_effort_transports_mask = m;
        self
    }
    pub fn with_max_route_packet_loss_ppm(mut self, ppm: u32) -> Self {
        self.max_route_packet_loss_ppm = ppm.min(1_000_000);
        self
    }
    pub fn with_transport_routing_policy(mut self, policy: TransportRoutingPolicy) -> Self {
        self.transport_routing_policy = policy;
        self
    }
    pub fn with_route_exclusion_loss_ppm_best_effort(mut self, ppm: u32) -> Self {
        self.route_exclusion_loss_ppm_best_effort = ppm.min(1_000_000);
        self
    }
    pub fn with_route_exclusion_loss_ppm_rll(mut self, ppm: u32) -> Self {
        self.route_exclusion_loss_ppm_rll = ppm.min(1_000_000);
        self
    }
    pub fn with_route_exclusion_loss_ppm_reliable(mut self, ppm: u32) -> Self {
        self.route_exclusion_loss_ppm_reliable = ppm.min(1_000_000);
        self
    }
    pub fn with_route_exclusion_exit_ratio_pct(mut self, pct: u32) -> Self {
        self.route_exclusion_exit_ratio_pct = pct.clamp(1, 100);
        self
    }
    pub fn with_route_exclusion_confirm(mut self, d: Duration) -> Self {
        self.route_exclusion_confirm = d;
        self
    }
    pub fn with_route_quarantine_hold(mut self, d: Duration) -> Self {
        self.route_quarantine_hold = d;
        self
    }
    pub fn with_route_quarantine_hold_max(mut self, d: Duration) -> Self {
        self.route_quarantine_hold_max = d;
        self
    }
    pub fn with_route_quarantine_flap_window(mut self, d: Duration) -> Self {
        self.route_quarantine_flap_window = d;
        self
    }
    pub fn with_lsa_urgent_min_interval(mut self, d: Duration) -> Self {
        self.lsa_urgent_min_interval = d;
        self
    }
    pub fn with_route_congestion_advertise(mut self, enabled: bool) -> Self {
        self.route_congestion_advertise = enabled;
        self
    }
    pub fn with_route_congestion_honor(mut self, enabled: bool) -> Self {
        self.route_congestion_honor = enabled;
        self
    }
    pub fn with_route_congestion_delay_best_effort(mut self, d: Duration) -> Self {
        self.route_congestion_delay_best_effort = d.max(MIN_ROUTE_CONGESTION_ENTER_DELAY);
        self
    }
    pub fn with_route_congestion_delay_rll(mut self, d: Duration) -> Self {
        self.route_congestion_delay_rll = d.max(MIN_ROUTE_CONGESTION_ENTER_DELAY);
        self
    }
    pub fn with_route_congestion_delay_reliable(mut self, d: Duration) -> Self {
        self.route_congestion_delay_reliable = d.max(MIN_ROUTE_CONGESTION_ENTER_DELAY);
        self
    }
    pub fn with_route_congestion_sheds_best_effort(mut self, n: u32) -> Self {
        self.route_congestion_sheds_best_effort = n.max(1);
        self
    }
    pub fn with_route_congestion_sample_interval(mut self, d: Duration) -> Self {
        self.route_congestion_sample_interval = d.max(Duration::from_millis(100));
        self
    }
    pub fn with_route_congestion_decay_half_life(mut self, d: Duration) -> Self {
        self.route_congestion_decay_half_life = d.max(Duration::from_millis(1_000));
        self
    }
    pub fn with_route_capacity_enabled(mut self, enabled: bool) -> Self {
        self.route_capacity_enabled = enabled;
        self
    }
    pub fn with_route_capacity_knee_pct(mut self, pct: u32) -> Self {
        self.route_capacity_knee_pct = pct.clamp(1, 99);
        self
    }
    pub fn with_route_capacity_max_factor_pct(mut self, pct: u32) -> Self {
        self.route_capacity_max_factor_pct = pct.clamp(100, 1_000);
        self
    }
    pub fn with_route_voice_usage_throughput_term_enabled(mut self, enabled: bool) -> Self {
        self.route_voice_usage_throughput_term_enabled = enabled;
        self
    }
    pub fn with_route_voice_max_stretch_pct(mut self, pct: u32) -> Self {
        self.route_voice_max_stretch_pct = if pct == 0 { 0 } else { pct.clamp(100, 1_000) };
        self
    }
    pub fn with_route_voice_max_extra_delay_ms(mut self, ms: u32) -> Self {
        self.route_voice_max_extra_delay_ms = ms.min(5_000);
        self
    }
    pub fn with_route_voice_switch_margin_points(mut self, points: u32) -> Self {
        self.route_voice_switch_margin_points = points.min(100);
        self
    }
    pub fn with_route_voice_hop_penalty_points(mut self, points: f64) -> Self {
        // NaN disables the penalty; anything else is clamped to 0..=20.
        self.route_voice_hop_penalty_points = if points.is_nan() {
            0.0
        } else {
            points.clamp(0.0, MAX_ROUTE_VOICE_HOP_PENALTY_POINTS)
        };
        self
    }
    pub fn with_cost_rerun_min_interval(mut self, d: Duration) -> Self {
        self.cost_rerun_min_interval = d;
        self
    }
    pub fn with_cost_rerun_loss_ppm(mut self, ppm: u32) -> Self {
        self.cost_rerun_loss_ppm = ppm.min(1_000_000);
        self
    }

    pub fn with_route_transit_messages(mut self, enabled: bool) -> Self {
        self.route_transit_messages = enabled;
        self
    }

    pub fn with_lsdb_sync_max_response_lsas(mut self, n: usize) -> Self {
        self.lsdb_sync_max_response_lsas = n;
        self
    }

    pub fn with_lsdb_link_up_sync_damp_ms(mut self, ms: u64) -> Self {
        self.lsdb_link_up_sync_damp_ms = ms;
        self
    }

    pub fn with_ordered_lane_cap(mut self, cap: NonZeroUsize) -> Self {
        self.ordered_lane_cap = cap;
        self
    }

    pub fn with_ordered_pending_window_packets(mut self, n: usize) -> Self {
        self.ordered_pending_window_packets = n;
        self
    }

    pub fn with_ordered_reorder_buffer_packets(mut self, n: usize) -> Self {
        self.ordered_reorder_buffer_packets = n;
        self
    }

    pub fn with_ordered_repair_cache_packets(mut self, n: usize) -> Self {
        self.ordered_repair_cache_packets = n;
        self
    }

    pub fn with_ordered_ack_timeout(mut self, d: Duration) -> Self {
        self.ordered_ack_timeout = d;
        self
    }

    pub fn with_ordered_retry_initial(mut self, d: Duration) -> Self {
        self.ordered_retry_initial = d;
        self
    }

    pub fn with_ordered_retry_max(mut self, d: Duration) -> Self {
        self.ordered_retry_max = d;
        self
    }
    pub fn with_ordered_retry_max_age(mut self, d: Duration) -> Self {
        self.ordered_retry_max_age = d;
        self
    }
    pub fn with_ordered_retry_max_attempts(mut self, n: u32) -> Self {
        self.ordered_retry_max_attempts = n;
        self
    }
    pub fn with_ordered_pending_starve_after(mut self, d: Duration) -> Self {
        self.ordered_pending_starve_after = d;
        self
    }
    pub fn with_ordered_pending_starve_purge_after(mut self, d: Duration) -> Self {
        self.ordered_pending_starve_purge_after = d;
        self
    }
    pub fn with_ordered_inbound_gap_heal_after(mut self, d: Duration) -> Self {
        self.ordered_inbound_gap_heal_after = d;
        self
    }
    pub fn with_route_next_hop_backoff(mut self, d: Duration) -> Self {
        self.route_next_hop_backoff = d;
        self
    }
    pub fn with_route_next_hop_backoff_failures(mut self, n: u32) -> Self {
        self.route_next_hop_backoff_failures = n;
        self
    }
}

/// Bootstrap peer entry from operator config. The node id is required so the
/// local node can call `transport.add_address(id, addr)` directly without
/// waiting for a TLS handshake to disclose the peer's CN.
#[derive(Debug, Clone)]
pub struct SeedPeer {
    node_id: NodeIdentifier,
    addresses: Vec<PeerAddress>,
}

impl SeedPeer {
    pub fn new(node_id: NodeIdentifier, addresses: Vec<PeerAddress>) -> Self {
        Self { node_id, addresses }
    }

    pub fn node_id(&self) -> NodeIdentifier {
        self.node_id
    }

    pub fn addresses(&self) -> &[PeerAddress] {
        &self.addresses
    }
}

/// TOML-deserializable shadow of [`OverlayConfig`]. Only the tunables
/// surfaced from the operator config live here; other [`OverlayConfig`]
/// fields (timers, transport masks, etc.) stay Rust-builder-only for now.
#[derive(Deserialize, Debug, Clone)]
pub struct OverlayTuning {
    #[serde(default = "default_hello_interval_ms")]
    pub hello_interval_ms: u64,

    #[serde(default = "default_hello_dead_interval_ms")]
    pub hello_dead_interval_ms: u64,

    /// Hello v2 switch. `false` is the rollback: wire-identical to legacy Hello.
    #[serde(default = "default_hello_v2_enabled")]
    hello_v2_enabled: bool,

    #[serde(default = "default_lsa_max_age_ms")]
    pub lsa_max_age_ms: u64,

    /// Whether this node forwards inbound overlay data whose final destination
    /// is another node. Local delivery and local origination are unaffected.
    #[serde(default = "default_route_transit_messages")]
    pub route_transit_messages: bool,

    /// Max LSAs per `LsdbSyncResp` frame.
    #[serde(default = "default_lsdb_sync_max_response_lsas")]
    pub lsdb_sync_max_response_lsas: usize,

    /// Base damping window (ms) for link-up LSDB syncs; doubles per flap, capped at 30 s.
    #[serde(default = "default_lsdb_link_up_sync_damp_ms")]
    lsdb_link_up_sync_damp_ms: u64,

    /// Milliseconds to coalesce LSA floods before sending.
    #[serde(default = "default_lsa_flood_pacing_interval_ms")]
    pub lsa_flood_pacing_interval_ms: u64,

    /// Max LSAs per paced `LsaFlood` frame.
    #[serde(default = "default_lsa_flood_max_batch_lsas")]
    pub lsa_flood_max_batch_lsas: usize,

    #[serde(default = "default_lsa_refresh_reduction_enabled")]
    pub lsa_refresh_reduction_enabled: bool,

    #[serde(default = "default_lsa_unchanged_refresh_interval_secs")]
    pub lsa_unchanged_refresh_interval_secs: u64,

    #[serde(default = "default_routing_dynamic_spf_enabled")]
    pub routing_dynamic_spf_enabled: bool,

    /// Loss (ppm) at which a confidently measured link is excluded from
    /// best-effort (voice datagram) routes. Capped by `max_route_packet_loss_ppm`.
    #[serde(default = "default_route_exclusion_loss_ppm_best_effort")]
    pub route_exclusion_loss_ppm_best_effort: u32,
    /// Same for reliable-low-latency routes.
    #[serde(default = "default_route_exclusion_loss_ppm_rll")]
    pub route_exclusion_loss_ppm_rll: u32,
    /// Same for reliable (control) routes.
    #[serde(default = "default_route_exclusion_loss_ppm_reliable")]
    pub route_exclusion_loss_ppm_reliable: u32,
    /// Exit threshold of the origin latch, percent of the enter threshold.
    #[serde(default = "default_route_exclusion_exit_ratio_pct")]
    pub route_exclusion_exit_ratio_pct: u32,
    /// Loss must stay over the enter threshold this long before latching.
    #[serde(default = "default_route_exclusion_confirm_ms")]
    pub route_exclusion_confirm_ms: u64,
    /// Base minimum quarantine hold; doubles per flap up to the max.
    #[serde(default = "default_route_quarantine_hold_ms")]
    pub route_quarantine_hold_ms: u64,
    #[serde(default = "default_route_quarantine_hold_max_ms")]
    pub route_quarantine_hold_max_ms: u64,
    /// Re-entering within this window of the last exit counts as a flap.
    #[serde(default = "default_route_quarantine_flap_window_ms")]
    pub route_quarantine_flap_window_ms: u64,
    /// Minimum spacing of urgent (exclusion/recovery/full-dup) LSA emits.
    #[serde(default = "default_lsa_urgent_min_interval_ms")]
    pub lsa_urgent_min_interval_ms: u64,

    /// Kill switch: false = advertise no congestion (LSAs wire-identical to
    /// before the feature).
    #[serde(default = "default_route_congestion_advertise")]
    route_congestion_advertise: bool,
    /// Kill switch: false = ignore advertised congestion when routing.
    #[serde(default = "default_route_congestion_honor")]
    route_congestion_honor: bool,
    /// Standing datagram-lane delay that latches BestEffort congestion.
    #[serde(default = "default_route_congestion_delay_ms_best_effort")]
    route_congestion_delay_ms_best_effort: u64,
    /// Standing stream delay that latches ReliableLowLatency congestion.
    #[serde(default = "default_route_congestion_delay_ms_rll")]
    route_congestion_delay_ms_rll: u64,
    /// Standing stream delay that latches Reliable congestion.
    #[serde(default = "default_route_congestion_delay_ms_reliable")]
    route_congestion_delay_ms_reliable: u64,
    /// Datagram sheds within 1 s that latch BestEffort congestion.
    #[serde(default = "default_route_congestion_sheds_best_effort")]
    route_congestion_sheds_best_effort: u32,
    #[serde(default = "default_route_congestion_sample_interval_ms")]
    route_congestion_sample_interval_ms: u64,
    #[serde(default = "default_route_congestion_decay_half_life_ms")]
    route_congestion_decay_half_life_ms: u64,
    /// Kill switch: false = ignore advertised delivery capacity.
    #[serde(default = "default_route_capacity_enabled")]
    route_capacity_enabled: bool,
    #[serde(default = "default_route_capacity_knee_pct")]
    route_capacity_knee_pct: u32,
    #[serde(default = "default_route_capacity_max_factor_pct")]
    route_capacity_max_factor_pct: u32,
    /// Legacy switch: true = usage-driven throughput term in the voice edge cost.
    #[serde(default = "default_route_voice_usage_throughput_term_enabled")]
    route_voice_usage_throughput_term_enabled: bool,
    /// Voice latency-stretch cap, percent of the minimum-latency path (0 = off).
    #[serde(default = "default_route_voice_max_stretch_pct")]
    route_voice_max_stretch_pct: u32,
    /// Voice latency-stretch cap, absolute extra ms over the minimum.
    #[serde(default = "default_route_voice_max_extra_delay_ms")]
    route_voice_max_extra_delay_ms: u32,
    /// Voice next-hop hysteresis margin, impairment points (0 = off).
    #[serde(default = "default_route_voice_switch_margin_points")]
    route_voice_switch_margin_points: u32,
    /// Voice per-edge impairment penalty, points (0 = off).
    #[serde(default = "default_route_voice_hop_penalty_points")]
    route_voice_hop_penalty_points: f64,

    #[serde(default = "default_cost_rerun_min_interval_ms")]
    pub cost_rerun_min_interval_ms: u64,
    #[serde(default = "default_cost_rerun_loss_ppm")]
    pub cost_rerun_loss_ppm: u32,

    #[serde(default = "default_ordered_lane_cap")]
    pub ordered_lane_cap: usize,
    #[serde(default = "default_ordered_pending_window_packets")]
    pub ordered_pending_window_packets: usize,
    #[serde(default = "default_ordered_reorder_buffer_packets")]
    pub ordered_reorder_buffer_packets: usize,
    #[serde(default = "default_ordered_repair_cache_packets")]
    pub ordered_repair_cache_packets: usize,
    #[serde(default = "default_ordered_ack_timeout_ms")]
    pub ordered_ack_timeout_ms: u64,
    #[serde(default = "default_ordered_retry_initial_ms")]
    pub ordered_retry_initial_ms: u64,
    #[serde(default = "default_ordered_retry_max_ms")]
    pub ordered_retry_max_ms: u64,
    #[serde(default = "default_ordered_retry_max_age_ms")]
    pub ordered_retry_max_age_ms: u64,
    #[serde(default = "default_ordered_retry_max_attempts")]
    pub ordered_retry_max_attempts: u32,
    /// A Reliable pending window whose oldest packet is older than this is
    /// starved (destination neither acknowledged nor was reset). Zero
    /// disables starvation detection. See `OverlayConfig` for the contract.
    #[serde(default = "default_ordered_pending_starve_after_ms")]
    pub ordered_pending_starve_after_ms: u64,
    /// A starved Reliable pending window older than this is purged while
    /// keeping its sequence continuity. Zero disables the give-up purge.
    #[serde(default = "default_ordered_pending_starve_purge_after_ms")]
    pub ordered_pending_starve_purge_after_ms: u64,
    /// An inbound lane stuck in the same reorder gap for longer than this
    /// is healed by rebasing onto the current sequence. Zero disables the
    /// heal.
    #[serde(default = "default_ordered_inbound_gap_heal_after_ms")]
    pub ordered_inbound_gap_heal_after_ms: u64,
    /// How long an admitted first hop with consecutive
    /// no-suitable-transport/unknown-node send failures is skipped in
    /// favor of loop-free alternates. Zero disables the backoff.
    #[serde(default = "default_route_next_hop_backoff_ms")]
    pub route_next_hop_backoff_ms: u64,
    /// Consecutive send failures to an admitted first hop before its
    /// failure backoff activates.
    #[serde(default = "default_route_next_hop_backoff_failures")]
    pub route_next_hop_backoff_failures: u32,
}

impl Default for OverlayTuning {
    fn default() -> Self {
        Self {
            hello_interval_ms: default_hello_interval_ms(),
            hello_dead_interval_ms: default_hello_dead_interval_ms(),
            hello_v2_enabled: default_hello_v2_enabled(),
            lsa_max_age_ms: default_lsa_max_age_ms(),
            route_transit_messages: default_route_transit_messages(),
            lsdb_sync_max_response_lsas: default_lsdb_sync_max_response_lsas(),
            lsdb_link_up_sync_damp_ms: default_lsdb_link_up_sync_damp_ms(),
            lsa_flood_pacing_interval_ms: default_lsa_flood_pacing_interval_ms(),
            lsa_flood_max_batch_lsas: default_lsa_flood_max_batch_lsas(),
            lsa_refresh_reduction_enabled: default_lsa_refresh_reduction_enabled(),
            lsa_unchanged_refresh_interval_secs: default_lsa_unchanged_refresh_interval_secs(),
            routing_dynamic_spf_enabled: default_routing_dynamic_spf_enabled(),
            route_exclusion_loss_ppm_best_effort: default_route_exclusion_loss_ppm_best_effort(),
            route_exclusion_loss_ppm_rll: default_route_exclusion_loss_ppm_rll(),
            route_exclusion_loss_ppm_reliable: default_route_exclusion_loss_ppm_reliable(),
            route_exclusion_exit_ratio_pct: default_route_exclusion_exit_ratio_pct(),
            route_exclusion_confirm_ms: default_route_exclusion_confirm_ms(),
            route_quarantine_hold_ms: default_route_quarantine_hold_ms(),
            route_quarantine_hold_max_ms: default_route_quarantine_hold_max_ms(),
            route_quarantine_flap_window_ms: default_route_quarantine_flap_window_ms(),
            lsa_urgent_min_interval_ms: default_lsa_urgent_min_interval_ms(),
            route_congestion_advertise: default_route_congestion_advertise(),
            route_congestion_honor: default_route_congestion_honor(),
            route_congestion_delay_ms_best_effort: default_route_congestion_delay_ms_best_effort(),
            route_congestion_delay_ms_rll: default_route_congestion_delay_ms_rll(),
            route_congestion_delay_ms_reliable: default_route_congestion_delay_ms_reliable(),
            route_congestion_sheds_best_effort: default_route_congestion_sheds_best_effort(),
            route_congestion_sample_interval_ms: default_route_congestion_sample_interval_ms(),
            route_congestion_decay_half_life_ms: default_route_congestion_decay_half_life_ms(),
            route_capacity_enabled: default_route_capacity_enabled(),
            route_capacity_knee_pct: default_route_capacity_knee_pct(),
            route_capacity_max_factor_pct: default_route_capacity_max_factor_pct(),
            route_voice_usage_throughput_term_enabled:
                default_route_voice_usage_throughput_term_enabled(),
            route_voice_max_stretch_pct: default_route_voice_max_stretch_pct(),
            route_voice_max_extra_delay_ms: default_route_voice_max_extra_delay_ms(),
            route_voice_switch_margin_points: default_route_voice_switch_margin_points(),
            route_voice_hop_penalty_points: default_route_voice_hop_penalty_points(),
            cost_rerun_min_interval_ms: default_cost_rerun_min_interval_ms(),
            cost_rerun_loss_ppm: default_cost_rerun_loss_ppm(),
            ordered_lane_cap: default_ordered_lane_cap(),
            ordered_pending_window_packets: default_ordered_pending_window_packets(),
            ordered_reorder_buffer_packets: default_ordered_reorder_buffer_packets(),
            ordered_repair_cache_packets: default_ordered_repair_cache_packets(),
            ordered_ack_timeout_ms: default_ordered_ack_timeout_ms(),
            ordered_retry_initial_ms: default_ordered_retry_initial_ms(),
            ordered_retry_max_ms: default_ordered_retry_max_ms(),
            ordered_retry_max_age_ms: default_ordered_retry_max_age_ms(),
            ordered_retry_max_attempts: default_ordered_retry_max_attempts(),
            ordered_pending_starve_after_ms: default_ordered_pending_starve_after_ms(),
            ordered_pending_starve_purge_after_ms: default_ordered_pending_starve_purge_after_ms(),
            ordered_inbound_gap_heal_after_ms: default_ordered_inbound_gap_heal_after_ms(),
            route_next_hop_backoff_ms: default_route_next_hop_backoff_ms(),
            route_next_hop_backoff_failures: default_route_next_hop_backoff_failures(),
        }
    }
}

impl OverlayTuning {
    pub fn hello_v2_enabled(&self) -> bool {
        self.hello_v2_enabled
    }

    pub fn lsdb_link_up_sync_damp_ms(&self) -> u64 {
        self.lsdb_link_up_sync_damp_ms
    }

    /// Apply the tunables on top of an `OverlayConfig` built from the
    /// existing seed-peer / persistence-dir machinery.
    pub fn apply(&self, cfg: OverlayConfig) -> OverlayConfig {
        cfg.with_hello_interval(Duration::from_millis(self.hello_interval_ms))
            .with_hello_dead_interval(Duration::from_millis(self.hello_dead_interval_ms))
            .with_hello_v2_enabled(self.hello_v2_enabled)
            .with_lsa_max_age(Duration::from_millis(self.lsa_max_age_ms))
            .with_route_transit_messages(self.route_transit_messages)
            .with_lsdb_sync_max_response_lsas(self.lsdb_sync_max_response_lsas)
            .with_lsdb_link_up_sync_damp_ms(self.lsdb_link_up_sync_damp_ms)
            .with_lsa_flood_pacing_interval(Duration::from_millis(
                self.lsa_flood_pacing_interval_ms,
            ))
            .with_lsa_flood_max_batch_lsas(self.lsa_flood_max_batch_lsas)
            .with_lsa_refresh_reduction_enabled(self.lsa_refresh_reduction_enabled)
            .with_lsa_unchanged_refresh_interval(Duration::from_secs(
                self.lsa_unchanged_refresh_interval_secs,
            ))
            .with_routing_dynamic_spf_enabled(self.routing_dynamic_spf_enabled)
            .with_cost_rerun_min_interval(Duration::from_millis(self.cost_rerun_min_interval_ms))
            .with_cost_rerun_loss_ppm(self.cost_rerun_loss_ppm)
            .with_route_exclusion_loss_ppm_best_effort(self.route_exclusion_loss_ppm_best_effort)
            .with_route_exclusion_loss_ppm_rll(self.route_exclusion_loss_ppm_rll)
            .with_route_exclusion_loss_ppm_reliable(self.route_exclusion_loss_ppm_reliable)
            .with_route_exclusion_exit_ratio_pct(self.route_exclusion_exit_ratio_pct)
            .with_route_exclusion_confirm(Duration::from_millis(self.route_exclusion_confirm_ms))
            .with_route_quarantine_hold(Duration::from_millis(self.route_quarantine_hold_ms))
            .with_route_quarantine_hold_max(Duration::from_millis(
                self.route_quarantine_hold_max_ms,
            ))
            .with_route_quarantine_flap_window(Duration::from_millis(
                self.route_quarantine_flap_window_ms,
            ))
            .with_lsa_urgent_min_interval(Duration::from_millis(self.lsa_urgent_min_interval_ms))
            .with_route_congestion_advertise(self.route_congestion_advertise)
            .with_route_congestion_honor(self.route_congestion_honor)
            .with_route_congestion_delay_best_effort(Duration::from_millis(
                self.route_congestion_delay_ms_best_effort,
            ))
            .with_route_congestion_delay_rll(Duration::from_millis(
                self.route_congestion_delay_ms_rll,
            ))
            .with_route_congestion_delay_reliable(Duration::from_millis(
                self.route_congestion_delay_ms_reliable,
            ))
            .with_route_congestion_sheds_best_effort(self.route_congestion_sheds_best_effort)
            .with_route_congestion_sample_interval(Duration::from_millis(
                self.route_congestion_sample_interval_ms,
            ))
            .with_route_congestion_decay_half_life(Duration::from_millis(
                self.route_congestion_decay_half_life_ms,
            ))
            .with_route_capacity_enabled(self.route_capacity_enabled)
            .with_route_capacity_knee_pct(self.route_capacity_knee_pct)
            .with_route_capacity_max_factor_pct(self.route_capacity_max_factor_pct)
            .with_route_voice_usage_throughput_term_enabled(
                self.route_voice_usage_throughput_term_enabled,
            )
            .with_route_voice_max_stretch_pct(self.route_voice_max_stretch_pct)
            .with_route_voice_max_extra_delay_ms(self.route_voice_max_extra_delay_ms)
            .with_route_voice_switch_margin_points(self.route_voice_switch_margin_points)
            .with_route_voice_hop_penalty_points(self.route_voice_hop_penalty_points)
            .with_ordered_lane_cap(
                NonZeroUsize::new(self.ordered_lane_cap)
                    .unwrap_or_else(|| NonZeroUsize::new(default_ordered_lane_cap()).unwrap()),
            )
            .with_ordered_pending_window_packets(self.ordered_pending_window_packets)
            .with_ordered_reorder_buffer_packets(self.ordered_reorder_buffer_packets)
            .with_ordered_repair_cache_packets(self.ordered_repair_cache_packets)
            .with_ordered_ack_timeout(Duration::from_millis(self.ordered_ack_timeout_ms))
            .with_ordered_retry_initial(Duration::from_millis(self.ordered_retry_initial_ms))
            .with_ordered_retry_max(Duration::from_millis(self.ordered_retry_max_ms))
            .with_ordered_retry_max_age(Duration::from_millis(self.ordered_retry_max_age_ms))
            .with_ordered_retry_max_attempts(self.ordered_retry_max_attempts)
            .with_ordered_pending_starve_after(Duration::from_millis(
                self.ordered_pending_starve_after_ms,
            ))
            .with_ordered_pending_starve_purge_after(Duration::from_millis(
                self.ordered_pending_starve_purge_after_ms,
            ))
            .with_ordered_inbound_gap_heal_after(Duration::from_millis(
                self.ordered_inbound_gap_heal_after_ms,
            ))
            .with_route_next_hop_backoff(Duration::from_millis(self.route_next_hop_backoff_ms))
            .with_route_next_hop_backoff_failures(self.route_next_hop_backoff_failures)
    }
}

fn default_hello_interval_ms() -> u64 {
    1_000
}

fn default_hello_dead_interval_ms() -> u64 {
    4_000
}

fn default_hello_v2_enabled() -> bool {
    true
}

fn default_lsa_max_age_ms() -> u64 {
    120_000
}

fn default_route_transit_messages() -> bool {
    true
}

fn default_lsdb_sync_max_response_lsas() -> usize {
    2048
}

fn default_lsdb_link_up_sync_damp_ms() -> u64 {
    5_000
}

fn default_lsa_flood_pacing_interval_ms() -> u64 {
    200
}

fn default_lsa_flood_max_batch_lsas() -> usize {
    4096
}

fn default_lsa_refresh_reduction_enabled() -> bool {
    true
}

fn default_lsa_unchanged_refresh_interval_secs() -> u64 {
    90
}

fn default_routing_dynamic_spf_enabled() -> bool {
    true
}

fn default_cost_rerun_min_interval_ms() -> u64 {
    5_000
}
fn default_cost_rerun_loss_ppm() -> u32 {
    100_000
}

fn default_route_exclusion_loss_ppm_best_effort() -> u32 {
    100_000
}
fn default_route_exclusion_loss_ppm_rll() -> u32 {
    150_000
}
fn default_route_exclusion_loss_ppm_reliable() -> u32 {
    250_000
}
fn default_route_exclusion_exit_ratio_pct() -> u32 {
    50
}
fn default_route_exclusion_confirm_ms() -> u64 {
    1_000
}
fn default_route_quarantine_hold_ms() -> u64 {
    5_000
}
fn default_route_quarantine_hold_max_ms() -> u64 {
    120_000
}
fn default_route_quarantine_flap_window_ms() -> u64 {
    60_000
}
fn default_lsa_urgent_min_interval_ms() -> u64 {
    1_000
}
fn default_route_congestion_advertise() -> bool {
    true
}
fn default_route_congestion_honor() -> bool {
    true
}
fn default_route_congestion_delay_ms_best_effort() -> u64 {
    60
}
fn default_route_congestion_delay_ms_rll() -> u64 {
    500
}
fn default_route_congestion_delay_ms_reliable() -> u64 {
    2_000
}
fn default_route_congestion_sheds_best_effort() -> u32 {
    10
}
fn default_route_congestion_sample_interval_ms() -> u64 {
    500
}
fn default_route_congestion_decay_half_life_ms() -> u64 {
    10_000
}
fn default_route_capacity_enabled() -> bool {
    true
}
fn default_route_capacity_knee_pct() -> u32 {
    70
}
fn default_route_capacity_max_factor_pct() -> u32 {
    400
}
fn default_route_voice_usage_throughput_term_enabled() -> bool {
    false
}
fn default_route_voice_max_stretch_pct() -> u32 {
    150
}
fn default_route_voice_max_extra_delay_ms() -> u32 {
    30
}
fn default_route_voice_switch_margin_points() -> u32 {
    3
}
fn default_route_voice_hop_penalty_points() -> f64 {
    1.0
}

fn default_ordered_lane_cap() -> usize {
    64
}
fn default_ordered_pending_window_packets() -> usize {
    1024
}
fn default_ordered_reorder_buffer_packets() -> usize {
    1024
}
fn default_ordered_repair_cache_packets() -> usize {
    1024
}
fn default_ordered_ack_timeout_ms() -> u64 {
    250
}
fn default_ordered_retry_initial_ms() -> u64 {
    250
}
fn default_ordered_retry_max_ms() -> u64 {
    2_000
}
fn default_ordered_retry_max_age_ms() -> u64 {
    30_000
}
fn default_ordered_pending_starve_after_ms() -> u64 {
    60_000
}
fn default_ordered_pending_starve_purge_after_ms() -> u64 {
    900_000
}
fn default_ordered_inbound_gap_heal_after_ms() -> u64 {
    30_000
}
fn default_route_next_hop_backoff_ms() -> u64 {
    5_000
}
fn default_route_next_hop_backoff_failures() -> u32 {
    4
}
fn default_ordered_retry_max_attempts() -> u32 {
    16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_tuning_route_exclusion_defaults_and_overrides() {
        let tuning = OverlayTuning::default();
        assert_eq!(tuning.lsa_flood_pacing_interval_ms, 200);
        let cfg = tuning.apply(OverlayConfig::new(vec![]));
        assert_eq!(cfg.lsa_flood_pacing_interval(), Duration::from_millis(200));
        assert_eq!(
            OverlayConfig::new(vec![]).lsa_flood_pacing_interval(),
            Duration::from_millis(200)
        );
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::BestEffort),
            100_000
        );
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::ReliableLowLatency),
            150_000
        );
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::Reliable),
            250_000
        );
        assert_eq!(cfg.route_exclusion_exit_ratio_pct(), 50);
        assert_eq!(cfg.route_exclusion_confirm(), Duration::from_secs(1));
        assert_eq!(cfg.route_quarantine_hold(), Duration::from_secs(5));
        assert_eq!(cfg.route_quarantine_hold_max(), Duration::from_secs(120));
        assert_eq!(cfg.route_quarantine_flap_window(), Duration::from_secs(60));
        assert_eq!(cfg.lsa_urgent_min_interval(), Duration::from_secs(1));

        let tuning = OverlayTuning {
            route_exclusion_loss_ppm_best_effort: 80_000,
            route_exclusion_loss_ppm_rll: 2_000_000,
            route_exclusion_loss_ppm_reliable: 900_000,
            route_exclusion_exit_ratio_pct: 0,
            route_exclusion_confirm_ms: 250,
            route_quarantine_hold_ms: 2_000,
            route_quarantine_hold_max_ms: 30_000,
            route_quarantine_flap_window_ms: 10_000,
            lsa_urgent_min_interval_ms: 500,
            ..OverlayTuning::default()
        };
        let cfg = tuning.apply(OverlayConfig::new(vec![]));
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::BestEffort),
            80_000
        );
        // Level knobs are clamped to 1_000_000 and capped by the legacy ceiling.
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::ReliableLowLatency),
            cfg.max_route_packet_loss_ppm()
        );
        assert_eq!(
            cfg.route_exclusion_loss_ppm(ServiceLevel::Reliable),
            cfg.max_route_packet_loss_ppm()
        );
        // Exit ratio is clamped into 1..=100.
        assert_eq!(cfg.route_exclusion_exit_ratio_pct(), 1);
        assert_eq!(cfg.route_exclusion_confirm(), Duration::from_millis(250));
        assert_eq!(cfg.route_quarantine_hold(), Duration::from_secs(2));
        assert_eq!(cfg.route_quarantine_hold_max(), Duration::from_secs(30));
        assert_eq!(cfg.route_quarantine_flap_window(), Duration::from_secs(10));
        assert_eq!(cfg.lsa_urgent_min_interval(), Duration::from_millis(500));

        let ceiling = OverlayConfig::new(vec![])
            .with_max_route_packet_loss_ppm(120_000)
            .with_route_exclusion_exit_ratio_pct(500);
        assert_eq!(
            ceiling.route_exclusion_loss_ppm(ServiceLevel::Reliable),
            120_000
        );
        assert_eq!(ceiling.route_exclusion_exit_ratio_pct(), 100);
    }

    #[test]
    fn overlay_tuning_congestion_and_capacity_defaults_and_overrides() {
        let cfg = OverlayTuning::default().apply(OverlayConfig::new(vec![]));
        for cfg in [&cfg, &OverlayConfig::new(vec![])] {
            assert!(cfg.route_congestion_advertise());
            assert!(cfg.route_congestion_honor());
            assert_eq!(
                cfg.route_congestion_enter_delay(ServiceLevel::BestEffort),
                Duration::from_millis(60)
            );
            assert_eq!(
                cfg.route_congestion_enter_delay(ServiceLevel::ReliableLowLatency),
                Duration::from_millis(500)
            );
            assert_eq!(
                cfg.route_congestion_enter_delay(ServiceLevel::Reliable),
                Duration::from_millis(2_000)
            );
            assert_eq!(cfg.route_congestion_sheds_best_effort(), 10);
            assert_eq!(
                cfg.route_congestion_sample_interval(),
                Duration::from_millis(500)
            );
            assert_eq!(
                cfg.route_congestion_decay_half_life(),
                Duration::from_millis(10_000)
            );
            assert!(cfg.route_capacity_enabled());
            assert_eq!(cfg.route_capacity_knee_ppm(), 700_000);
            assert_eq!(cfg.route_capacity_max_factor(), 4.0);
        }

        let tuning = OverlayTuning {
            route_congestion_advertise: false,
            route_congestion_honor: false,
            route_congestion_delay_ms_best_effort: 40,
            route_congestion_delay_ms_rll: 300,
            route_congestion_delay_ms_reliable: 1_500,
            route_congestion_sheds_best_effort: 4,
            route_congestion_sample_interval_ms: 250,
            route_congestion_decay_half_life_ms: 20_000,
            route_capacity_enabled: false,
            route_capacity_knee_pct: 50,
            route_capacity_max_factor_pct: 200,
            ..OverlayTuning::default()
        };
        let cfg = tuning.apply(OverlayConfig::new(vec![]));
        assert!(!cfg.route_congestion_advertise());
        assert!(!cfg.route_congestion_honor());
        assert_eq!(
            cfg.route_congestion_enter_delay(ServiceLevel::BestEffort),
            Duration::from_millis(40)
        );
        assert_eq!(
            cfg.route_congestion_enter_delay(ServiceLevel::ReliableLowLatency),
            Duration::from_millis(300)
        );
        assert_eq!(
            cfg.route_congestion_enter_delay(ServiceLevel::Reliable),
            Duration::from_millis(1_500)
        );
        assert_eq!(cfg.route_congestion_sheds_best_effort(), 4);
        assert_eq!(
            cfg.route_congestion_sample_interval(),
            Duration::from_millis(250)
        );
        assert_eq!(
            cfg.route_congestion_decay_half_life(),
            Duration::from_millis(20_000)
        );
        assert!(!cfg.route_capacity_enabled());
        assert_eq!(cfg.route_capacity_knee_ppm(), 500_000);
        assert_eq!(cfg.route_capacity_max_factor(), 2.0);

        // Clamps: sample interval >= 100 ms, half-life >= 1 s, knee 1..=99 %,
        // max factor 100..=1000 %.
        let clamped = OverlayConfig::new(vec![])
            .with_route_congestion_sample_interval(Duration::from_millis(1))
            .with_route_congestion_decay_half_life(Duration::from_millis(1))
            .with_route_capacity_knee_pct(0)
            .with_route_capacity_max_factor_pct(5);
        assert_eq!(
            clamped.route_congestion_sample_interval(),
            Duration::from_millis(100)
        );
        assert_eq!(
            clamped.route_congestion_decay_half_life(),
            Duration::from_millis(1_000)
        );
        assert_eq!(clamped.route_capacity_knee_ppm(), 10_000);
        assert_eq!(clamped.route_capacity_max_factor(), 1.0);
        let clamped = OverlayConfig::new(vec![])
            .with_route_capacity_knee_pct(500)
            .with_route_capacity_max_factor_pct(50_000);
        assert_eq!(clamped.route_capacity_knee_ppm(), 990_000);
        assert_eq!(clamped.route_capacity_max_factor(), 10.0);
    }

    #[test]
    fn overlay_tuning_voice_route_stability_defaults_overrides_and_clamps() {
        // Defaults: usage throughput term off, stretch cap 150% / +30 ms,
        // hysteresis margin 3 impairment points. Both construction paths agree.
        let applied = OverlayTuning::default().apply(OverlayConfig::new(vec![]));
        for cfg in [&applied, &OverlayConfig::new(vec![])] {
            assert!(!cfg.route_voice_usage_throughput_term_enabled());
            assert_eq!(cfg.route_voice_max_stretch_pct(), 150);
            assert_eq!(cfg.route_voice_max_extra_delay_ms(), 30);
            assert_eq!(cfg.route_voice_switch_margin_points(), 3);
        }

        // A tuning file without the keys keeps the defaults.
        let parsed: OverlayTuning = serde_json::from_str("{}").expect("empty tuning parses");
        let cfg = parsed.apply(OverlayConfig::new(vec![]));
        assert!(!cfg.route_voice_usage_throughput_term_enabled());
        assert_eq!(cfg.route_voice_max_stretch_pct(), 150);
        assert_eq!(cfg.route_voice_max_extra_delay_ms(), 30);
        assert_eq!(cfg.route_voice_switch_margin_points(), 3);

        // Overrides, including the kill switches (true / 0 / 0 / 0).
        let parsed: OverlayTuning = serde_json::from_str(
            r#"{"route_voice_usage_throughput_term_enabled": true,
                "route_voice_max_stretch_pct": 0,
                "route_voice_max_extra_delay_ms": 0,
                "route_voice_switch_margin_points": 0}"#,
        )
        .expect("voice stability keys parse");
        let cfg = parsed.apply(OverlayConfig::new(vec![]));
        assert!(cfg.route_voice_usage_throughput_term_enabled());
        assert_eq!(cfg.route_voice_max_stretch_pct(), 0);
        assert_eq!(cfg.route_voice_max_extra_delay_ms(), 0);
        assert_eq!(cfg.route_voice_switch_margin_points(), 0);

        let tuning = OverlayTuning {
            route_voice_max_stretch_pct: 300,
            route_voice_max_extra_delay_ms: 120,
            route_voice_switch_margin_points: 5,
            ..OverlayTuning::default()
        };
        let cfg = tuning.apply(OverlayConfig::new(vec![]));
        assert_eq!(cfg.route_voice_max_stretch_pct(), 300);
        assert_eq!(cfg.route_voice_max_extra_delay_ms(), 120);
        assert_eq!(cfg.route_voice_switch_margin_points(), 5);

        // Clamps: stretch 0 (off) or 100..=1000 %, extra delay <= 5000 ms,
        // margin <= 100 points.
        let base = OverlayConfig::new(vec![]);
        assert_eq!(
            base.clone()
                .with_route_voice_max_stretch_pct(0)
                .route_voice_max_stretch_pct(),
            0
        );
        assert_eq!(
            base.clone()
                .with_route_voice_max_stretch_pct(1)
                .route_voice_max_stretch_pct(),
            100
        );
        assert_eq!(
            base.clone()
                .with_route_voice_max_stretch_pct(50_000)
                .route_voice_max_stretch_pct(),
            1_000
        );
        assert_eq!(
            base.clone()
                .with_route_voice_max_extra_delay_ms(u32::MAX)
                .route_voice_max_extra_delay_ms(),
            5_000
        );
        assert_eq!(
            base.clone()
                .with_route_voice_switch_margin_points(u32::MAX)
                .route_voice_switch_margin_points(),
            100
        );
        assert!(
            base.with_route_voice_usage_throughput_term_enabled(true)
                .route_voice_usage_throughput_term_enabled()
        );
    }

    #[test]
    fn overlay_tuning_voice_hop_penalty_default_override_and_clamp() {
        let applied = OverlayTuning::default().apply(OverlayConfig::new(vec![]));
        for cfg in [&applied, &OverlayConfig::new(vec![])] {
            assert_eq!(cfg.route_voice_hop_penalty_points(), 1.0);
        }
        let parsed: OverlayTuning = serde_json::from_str("{}").expect("empty tuning parses");
        assert_eq!(
            parsed
                .apply(OverlayConfig::new(vec![]))
                .route_voice_hop_penalty_points(),
            1.0
        );

        let parsed: OverlayTuning =
            serde_json::from_str(r#"{"route_voice_hop_penalty_points": 0}"#).expect("parses");
        assert_eq!(
            parsed
                .apply(OverlayConfig::new(vec![]))
                .route_voice_hop_penalty_points(),
            0.0,
            "0 disables the penalty"
        );
        let parsed: OverlayTuning =
            serde_json::from_str(r#"{"route_voice_hop_penalty_points": 2.5}"#).expect("parses");
        assert_eq!(
            parsed
                .apply(OverlayConfig::new(vec![]))
                .route_voice_hop_penalty_points(),
            2.5
        );

        // Clamped to 0..=20; NaN disables.
        let base = OverlayConfig::new(vec![]);
        let clamp = |points: f64| {
            base.clone()
                .with_route_voice_hop_penalty_points(points)
                .route_voice_hop_penalty_points()
        };
        assert_eq!(clamp(-3.0), 0.0);
        assert_eq!(clamp(0.0), 0.0);
        assert_eq!(clamp(7.5), 7.5);
        assert_eq!(clamp(20.0), 20.0);
        assert_eq!(clamp(1_000.0), 20.0);
        assert_eq!(clamp(f64::INFINITY), 20.0);
        assert_eq!(clamp(f64::NAN), 0.0);
    }

    #[test]
    fn route_congestion_zero_thresholds_are_clamped_so_links_do_not_latch_forever() {
        // A zero enter delay / shed count would make `enter` always true and
        // `exit` never true: every link latched for good.
        let one_ms = Duration::from_millis(1);
        let clamped = OverlayConfig::new(vec![])
            .with_route_congestion_delay_best_effort(Duration::ZERO)
            .with_route_congestion_delay_rll(Duration::ZERO)
            .with_route_congestion_delay_reliable(Duration::ZERO)
            .with_route_congestion_sheds_best_effort(0);
        for level in [
            ServiceLevel::Reliable,
            ServiceLevel::ReliableLowLatency,
            ServiceLevel::BestEffort,
        ] {
            assert_eq!(
                clamped.route_congestion_enter_delay(level),
                one_ms,
                "{level:?}"
            );
        }
        assert_eq!(clamped.route_congestion_sheds_best_effort(), 1);

        // The same through the file tuning (`apply`).
        let tuning = OverlayTuning {
            route_congestion_delay_ms_best_effort: 0,
            route_congestion_delay_ms_rll: 0,
            route_congestion_delay_ms_reliable: 0,
            route_congestion_sheds_best_effort: 0,
            ..OverlayTuning::default()
        };
        let applied = tuning.apply(OverlayConfig::new(vec![]));
        for level in [
            ServiceLevel::Reliable,
            ServiceLevel::ReliableLowLatency,
            ServiceLevel::BestEffort,
        ] {
            assert_eq!(
                applied.route_congestion_enter_delay(level),
                one_ms,
                "{level:?}"
            );
        }
        assert_eq!(applied.route_congestion_sheds_best_effort(), 1);

        // Nonzero values pass through unchanged.
        let kept = OverlayConfig::new(vec![])
            .with_route_congestion_delay_best_effort(Duration::from_millis(40))
            .with_route_congestion_sheds_best_effort(4);
        assert_eq!(
            kept.route_congestion_enter_delay(ServiceLevel::BestEffort),
            Duration::from_millis(40)
        );
        assert_eq!(kept.route_congestion_sheds_best_effort(), 4);
    }
}
