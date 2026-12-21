use std::time::Duration;

use serde::{
    Deserialize,
    de::{Error as _, IgnoredAny},
};

/// Top-level configuration block for the application (L3) layer.
#[derive(Deserialize, Debug, Clone)]
pub struct ApplicationConfig {
    #[serde(default)]
    pub voice: VoiceConfig,
    #[serde(default)]
    auth_delegation: AuthDelegationConfig,
}

impl Default for ApplicationConfig {
    fn default() -> Self {
        Self {
            voice: VoiceConfig::default(),
            auth_delegation: AuthDelegationConfig::default(),
        }
    }
}

impl ApplicationConfig {
    pub fn auth_delegation(&self) -> &AuthDelegationConfig {
        &self.auth_delegation
    }

    pub fn with_auth_delegation(mut self, config: AuthDelegationConfig) -> Self {
        self.auth_delegation = config;
        self
    }
}

pub const DEFAULT_AUTH_DELEGATION_REQUEST_TIMEOUT_MS: u64 = 5_000;
const MAX_AUTH_DELEGATION_TAG_BYTES: usize = 1024;

/// S2S-side settings for client-authentication delegation. `accept` controls
/// accepting inbound delegated requests and advertising this node's tag.
/// Outbound delegation and its target tag are controlled by the auth layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDelegationConfig {
    accept: bool,
    tag: String,
    request_timeout_ms: u64,
}

impl Default for AuthDelegationConfig {
    fn default() -> Self {
        Self {
            accept: false,
            tag: String::new(),
            request_timeout_ms: DEFAULT_AUTH_DELEGATION_REQUEST_TIMEOUT_MS,
        }
    }
}

impl AuthDelegationConfig {
    pub fn accept(tag: impl Into<String>) -> Self {
        Self {
            accept: true,
            tag: tag.into(),
            ..Self::default()
        }
    }

    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Self {
        self.request_timeout_ms = request_timeout_ms;
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = tag.into();
        self
    }

    pub fn with_accept(mut self, accept: bool) -> Self {
        self.accept = accept;
        self
    }

    pub fn accepts_delegation(&self) -> bool {
        self.accept
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }

    pub fn request_timeout_ms(&self) -> u64 {
        self.request_timeout_ms
    }
}

#[derive(Deserialize)]
struct AuthDelegationConfigWire {
    #[serde(default, alias = "enabled")]
    accept: bool,
    #[serde(default)]
    tag: String,
    #[serde(default = "default_auth_delegation_request_timeout_ms")]
    request_timeout_ms: u64,
}

fn default_auth_delegation_request_timeout_ms() -> u64 {
    DEFAULT_AUTH_DELEGATION_REQUEST_TIMEOUT_MS
}

impl<'de> Deserialize<'de> for AuthDelegationConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = AuthDelegationConfigWire::deserialize(deserializer)?;
        if raw.accept && raw.tag.trim().is_empty() {
            return Err(D::Error::custom(
                "auth_delegation.tag must be non-empty when auth_delegation.accept is true",
            ));
        }
        if raw.tag.len() > MAX_AUTH_DELEGATION_TAG_BYTES {
            return Err(D::Error::custom(format!(
                "auth_delegation.tag must be at most {MAX_AUTH_DELEGATION_TAG_BYTES} bytes"
            )));
        }
        if raw.request_timeout_ms == 0 {
            return Err(D::Error::custom(
                "auth_delegation.request_timeout_ms must be at least 1",
            ));
        }
        Ok(Self {
            accept: raw.accept,
            tag: raw.tag,
            request_timeout_ms: raw.request_timeout_ms,
        })
    }
}

/// Voice-service tunables. Moderation is fire-and-forget and exposes no
/// knobs.
#[derive(Debug, Clone)]
pub struct VoiceConfig {
    /// `"broadcast"` (default) or `"targeted"`. Broadcast routes every
    /// frame to every alive node; targeted maintains a recipient index
    /// and fans out per channel/listener subscription.
    pub delivery_strategy: String,

    /// Use the generic distribution-tree transport for either broadcast or
    /// targeted voice recipient sets.
    pub tree_delivery_enabled: bool,

    /// Per-speaker max wait before emitting `pending` past a gap.
    /// Also bounded by 90% of the last emitted voice packet duration.
    pub reorder_max_delay_ms: u64,

    /// Per-sender pending cap (drop oldest pending when exceeded).
    pub reorder_max_buffered_frames: usize,

    /// Node-wide pending cap across all senders (drop-tail).
    pub reorder_max_total_buffer: usize,

    /// Idle time after which an inactive speaker's reorder state is pruned.
    pub reorder_idle_reset_ms: u64,

    /// Optional extra repair wait after the initial gap deadline. The initial
    /// wait and this hold share the jitter cap and the next voice delivery deadline.
    /// Defaults to 0 so missing packets do not stall newer audio unnecessarily.
    pub chunk_hold_budget_ms: u64,

    /// How long after the reorder released past a missing sequence the earliest
    /// surviving copy of it may still emit, out of order (0 through 200).
    /// Beyond this age no listener jitter buffer still holds the slot. A
    /// default Mumble client plays a 10 ms margin on top of a delay it adapts
    /// to the jitter it observes, so a fill is audible on a clean edge only
    /// within ~10 ms of the release, and somewhat later on a jittery one.
    /// 0 disables late fills entirely.
    pub voice_late_fill_window_ms: u64,

    /// Fast-path bypass — receivers emit frames in arrival order without
    /// any pending state. Useful when the operator's backbone genuinely
    /// doesn't reorder.
    pub reorder_disabled: bool,

    /// Use per-sender adaptive jitter delay instead of the fixed
    /// `reorder_max_delay_ms` gap deadline.
    pub adaptive_jitter_enabled: bool,

    /// Lower bound for the adaptive per-sender reorder delay.
    pub adaptive_jitter_min_delay_ms: u64,

    /// Total per-gap waiting limit, including route hints and optional extra
    /// hold, even when adaptation is disabled. Raised to the minimum if lower.
    pub adaptive_jitter_max_delay_ms: u64,

    /// Target percentile (50 through 100) of the observed relative-arrival-delay
    /// distribution used as the per-sender delay estimate (NetEQ-style histogram
    /// estimator).
    pub adaptive_jitter_target_percentile: u8,

    /// Exponential forgetting factor for the per-sender arrival-delay histogram.
    /// Closer to 1.0 retains a longer memory of past jitter; closer to 0.0
    /// reacts to only the most recent samples. Must be in (0.0, 1.0).
    pub adaptive_jitter_histogram_forgetting_factor: f64,

    /// Bucket width, in milliseconds, of the per-sender arrival-delay histogram.
    pub adaptive_jitter_histogram_bucket_ms: u64,

    /// Minimum arrival samples observed before the histogram estimate is
    /// trusted. Below this, the cold-start `reorder_max_delay_ms`-derived delay
    /// is used unchanged.
    pub adaptive_jitter_min_samples: u32,

    /// Maximum delay decrease, in ms, applied in one step once the percentile
    /// target has stayed at or below the current delay for
    /// `ADAPTIVE_JITTER_DECAY_HOLDOFF_SAMPLES` consecutive arrival samples.
    pub adaptive_jitter_decay_step_ms: u64,

    /// Enable bounded best-effort repair for S2S voice gaps.
    pub repair_enabled: bool,

    /// Upper bound on the route-aware wait the reorder gives a gap for a
    /// repair copy to arrive.
    pub repair_cache_ms: u64,

    /// Short transport TTL for normal outbound voice frames.
    transport_ttl_ms: u64,

    /// Short transport TTL for alternate voice repair frames.
    pub repair_transport_ttl_ms: u64,

    /// Start sending proactive alternate copies when UDP loss reaches this.
    pub repair_loss_start_ppm: u32,

    /// Reach the configured proactive copy budget when UDP loss reaches this.
    pub repair_full_dup_loss_ppm: u32,

    /// Start proactive alternate copies when UDP jitter reaches this many ms.
    pub repair_jitter_start_ms: u64,

    /// Extra proactive copies allowed per voice frame (0 through 2).
    /// Each copy needs a distinct alternate link; current routing exposes one.
    pub repair_max_extra_copies_per_frame: usize,

    /// Enable block FEC for unreliable voice transports. Defaults to true.
    pub voice_fec_enabled: bool,

    /// Data frames per Reed-Solomon block (2 through 32). Members may differ
    /// in length. Larger blocks cost less parity per frame but delay the
    /// recovery of a block's early members until the block completes.
    pub voice_fec_block_size: usize,

    /// Reed-Solomon parity frames per block (1 through 16). Any
    /// `voice_fec_block_size` of a block's data and parity frames recover
    /// every member, so a block survives this many lost frames.
    pub voice_fec_parity_blocks: usize,

    /// Number of blocks consecutive frames are dealt across (1 through 8).
    /// A burst of up to `voice_fec_parity_blocks × voice_fec_interleave_depth`
    /// consecutive frames stays recoverable; the recovery delay of a block's
    /// first member grows to `(block_size - 1) × depth` frames.
    pub voice_fec_interleave_depth: usize,

    /// Minimum number of recent data frames per `(sender_session,
    /// sender_epoch, from)` the receiver mirrors to solve parity blocks, and
    /// of parity blocks it retains. Raised automatically to two interleave
    /// spans (`2 × block_size × interleave_depth`) and two sliding windows.
    /// 1 through 512, the largest interleave span the block code allows:
    /// each inbound voice packet may solve over this many frames and
    /// equations.
    pub voice_fec_receiver_window: usize,

    /// Members each sliding-window parity covers (0, or 2 through 16). Toward
    /// recipients that all advertise sliding-window parity, every data frame
    /// is followed at once by one parity over the last this-many frames, so a
    /// single loss is recoverable as soon as that parity lands and a burst up
    /// to this length jointly. Other recipients keep the block code. 0 stops
    /// both sending and advertising it.
    pub voice_fec_sliding_window: usize,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            delivery_strategy: default_delivery_strategy(),
            tree_delivery_enabled: default_tree_delivery_enabled(),
            reorder_max_delay_ms: default_reorder_max_delay_ms(),
            reorder_max_buffered_frames: default_reorder_max_buffered_frames(),
            reorder_max_total_buffer: default_reorder_max_total_buffer(),
            reorder_idle_reset_ms: default_reorder_idle_reset_ms(),
            chunk_hold_budget_ms: default_chunk_hold_budget_ms(),
            voice_late_fill_window_ms: default_voice_late_fill_window_ms(),
            reorder_disabled: false,
            adaptive_jitter_enabled: default_adaptive_jitter_enabled(),
            adaptive_jitter_min_delay_ms: default_adaptive_jitter_min_delay_ms(),
            adaptive_jitter_max_delay_ms: default_adaptive_jitter_max_delay_ms(),
            adaptive_jitter_target_percentile: default_adaptive_jitter_target_percentile(),
            adaptive_jitter_histogram_forgetting_factor:
                default_adaptive_jitter_histogram_forgetting_factor(),
            adaptive_jitter_histogram_bucket_ms: default_adaptive_jitter_histogram_bucket_ms(),
            adaptive_jitter_min_samples: default_adaptive_jitter_min_samples(),
            adaptive_jitter_decay_step_ms: default_adaptive_jitter_decay_step_ms(),
            repair_enabled: default_repair_enabled(),
            repair_cache_ms: default_repair_cache_ms(),
            transport_ttl_ms: default_transport_ttl_ms(),
            repair_transport_ttl_ms: default_repair_transport_ttl_ms(),
            repair_loss_start_ppm: default_repair_loss_start_ppm(),
            repair_full_dup_loss_ppm: default_repair_full_dup_loss_ppm(),
            repair_jitter_start_ms: default_repair_jitter_start_ms(),
            repair_max_extra_copies_per_frame: default_repair_max_extra_copies_per_frame(),
            voice_fec_enabled: default_voice_fec_enabled(),
            voice_fec_block_size: default_voice_fec_block_size(),
            voice_fec_parity_blocks: default_voice_fec_parity_blocks(),
            voice_fec_interleave_depth: default_voice_fec_interleave_depth(),
            voice_fec_receiver_window: default_voice_fec_receiver_window(),
            voice_fec_sliding_window: default_voice_fec_sliding_window(),
        }
    }
}

#[derive(Deserialize)]
struct VoiceConfigWire {
    #[serde(default = "default_delivery_strategy")]
    delivery_strategy: String,
    #[serde(default = "default_tree_delivery_enabled")]
    tree_delivery_enabled: bool,
    #[serde(default = "default_reorder_max_delay_ms")]
    reorder_max_delay_ms: u64,
    #[serde(default = "default_reorder_max_buffered_frames")]
    reorder_max_buffered_frames: usize,
    #[serde(default = "default_reorder_max_total_buffer")]
    reorder_max_total_buffer: usize,
    #[serde(default = "default_reorder_idle_reset_ms")]
    reorder_idle_reset_ms: u64,
    #[serde(default = "default_chunk_hold_budget_ms")]
    chunk_hold_budget_ms: u64,
    #[serde(default = "default_voice_late_fill_window_ms")]
    voice_late_fill_window_ms: u64,
    #[serde(default)]
    reorder_disabled: bool,
    #[serde(default = "default_adaptive_jitter_enabled")]
    adaptive_jitter_enabled: bool,
    #[serde(default = "default_adaptive_jitter_min_delay_ms")]
    adaptive_jitter_min_delay_ms: u64,
    #[serde(default = "default_adaptive_jitter_max_delay_ms")]
    adaptive_jitter_max_delay_ms: u64,
    // Compatibility-only for one release. Reorder is now the sole remote
    // buffer.
    #[serde(default)]
    remote_playout_min_ms: Option<IgnoredAny>,
    #[serde(default)]
    remote_playout_max_ms: Option<IgnoredAny>,
    #[serde(default)]
    remote_playout_p99_margin_ms: Option<IgnoredAny>,
    #[serde(default)]
    remote_playout_idle_reset_ms: Option<IgnoredAny>,
    #[serde(default)]
    reorder_max_drop_lag_frames: Option<IgnoredAny>,
    // Compatibility-only. The AIMD growth step was replaced by a NetEQ-style
    // percentile estimator that reacts immediately to a fatter observed tail;
    // there is no longer a fixed growth-step-per-event to configure.
    #[serde(default)]
    adaptive_jitter_growth_step_ms: Option<IgnoredAny>,
    #[serde(default = "default_adaptive_jitter_target_percentile")]
    adaptive_jitter_target_percentile: u8,
    #[serde(default = "default_adaptive_jitter_histogram_forgetting_factor")]
    adaptive_jitter_histogram_forgetting_factor: f64,
    #[serde(default = "default_adaptive_jitter_histogram_bucket_ms")]
    adaptive_jitter_histogram_bucket_ms: u64,
    #[serde(default = "default_adaptive_jitter_min_samples")]
    adaptive_jitter_min_samples: u32,
    #[serde(default = "default_adaptive_jitter_decay_step_ms")]
    adaptive_jitter_decay_step_ms: u64,
    #[serde(default = "default_repair_enabled")]
    repair_enabled: bool,
    #[serde(default)]
    repair_nack_delay_ms: Option<IgnoredAny>,
    #[serde(default = "default_repair_cache_ms")]
    repair_cache_ms: u64,
    #[serde(default = "default_transport_ttl_ms")]
    transport_ttl_ms: u64,
    #[serde(default = "default_repair_transport_ttl_ms")]
    repair_transport_ttl_ms: u64,
    // Reactive (NACK) repair was removed; its keys are accepted and ignored.
    #[serde(default)]
    repair_request_ttl_ms: Option<IgnoredAny>,
    #[serde(default = "default_repair_loss_start_ppm")]
    repair_loss_start_ppm: u32,
    #[serde(default = "default_repair_full_dup_loss_ppm")]
    repair_full_dup_loss_ppm: u32,
    #[serde(default = "default_repair_jitter_start_ms")]
    repair_jitter_start_ms: u64,
    #[serde(default = "default_repair_max_extra_copies_per_frame")]
    repair_max_extra_copies_per_frame: usize,
    #[serde(default)]
    repair_reactive_reserve_pct: Option<IgnoredAny>,
    #[serde(default)]
    repair_reactive_hard_reserve_pct: Option<IgnoredAny>,
    #[serde(default = "default_voice_fec_enabled")]
    voice_fec_enabled: bool,
    #[serde(default = "default_voice_fec_block_size")]
    voice_fec_block_size: usize,
    #[serde(default = "default_voice_fec_parity_blocks")]
    voice_fec_parity_blocks: usize,
    #[serde(default = "default_voice_fec_interleave_depth")]
    voice_fec_interleave_depth: usize,
    #[serde(default = "default_voice_fec_receiver_window")]
    voice_fec_receiver_window: usize,
    #[serde(default = "default_voice_fec_sliding_window")]
    voice_fec_sliding_window: usize,
    // Accepted for compatibility; enabled FEC no longer waits for loss.
    #[serde(default)]
    voice_fec_loss_gate_ppm: Option<IgnoredAny>,
}

impl<'de> Deserialize<'de> for VoiceConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = VoiceConfigWire::deserialize(deserializer)?;
        if raw.repair_max_extra_copies_per_frame > 2 {
            return Err(D::Error::custom(
                "repair_max_extra_copies_per_frame must be between 0 and 2",
            ));
        }
        if raw.voice_fec_block_size < 2 || raw.voice_fec_block_size > 32 {
            return Err(D::Error::custom(
                "voice_fec_block_size must be between 2 and 32",
            ));
        }
        if raw.voice_fec_parity_blocks < 1 || raw.voice_fec_parity_blocks > 16 {
            return Err(D::Error::custom(
                "voice_fec_parity_blocks must be between 1 and 16",
            ));
        }
        if raw.voice_fec_interleave_depth < 1 || raw.voice_fec_interleave_depth > 8 {
            return Err(D::Error::custom(
                "voice_fec_interleave_depth must be between 1 and 8",
            ));
        }
        if raw.voice_fec_receiver_window < 1 || raw.voice_fec_receiver_window > 512 {
            return Err(D::Error::custom(
                "voice_fec_receiver_window must be between 1 and 512",
            ));
        }
        if raw.voice_fec_sliding_window == 1 || raw.voice_fec_sliding_window > 16 {
            return Err(D::Error::custom(
                "voice_fec_sliding_window must be 0 or between 2 and 16",
            ));
        }
        if raw.voice_late_fill_window_ms > 200 {
            return Err(D::Error::custom(
                "voice_late_fill_window_ms must be between 0 and 200",
            ));
        }
        if raw.adaptive_jitter_target_percentile < 50 || raw.adaptive_jitter_target_percentile > 100
        {
            return Err(D::Error::custom(
                "adaptive_jitter_target_percentile must be between 50 and 100",
            ));
        }
        if !(raw.adaptive_jitter_histogram_forgetting_factor > 0.0
            && raw.adaptive_jitter_histogram_forgetting_factor < 1.0)
        {
            return Err(D::Error::custom(
                "adaptive_jitter_histogram_forgetting_factor must be between 0.0 and 1.0 (exclusive)",
            ));
        }
        if raw.adaptive_jitter_histogram_bucket_ms == 0 {
            return Err(D::Error::custom(
                "adaptive_jitter_histogram_bucket_ms must be at least 1",
            ));
        }
        let _ = (
            raw.remote_playout_min_ms.as_ref(),
            raw.remote_playout_max_ms.as_ref(),
            raw.remote_playout_p99_margin_ms.as_ref(),
            raw.remote_playout_idle_reset_ms.as_ref(),
            raw.reorder_max_drop_lag_frames.as_ref(),
            raw.adaptive_jitter_growth_step_ms.as_ref(),
            raw.repair_nack_delay_ms.as_ref(),
            raw.repair_request_ttl_ms.as_ref(),
            raw.repair_reactive_reserve_pct.as_ref(),
            raw.repair_reactive_hard_reserve_pct.as_ref(),
            raw.voice_fec_loss_gate_ppm.as_ref(),
        );
        Ok(Self {
            delivery_strategy: raw.delivery_strategy,
            tree_delivery_enabled: raw.tree_delivery_enabled,
            reorder_max_delay_ms: raw.reorder_max_delay_ms,
            reorder_max_buffered_frames: raw.reorder_max_buffered_frames,
            reorder_max_total_buffer: raw.reorder_max_total_buffer,
            reorder_idle_reset_ms: raw.reorder_idle_reset_ms,
            chunk_hold_budget_ms: raw.chunk_hold_budget_ms,
            voice_late_fill_window_ms: raw.voice_late_fill_window_ms,
            reorder_disabled: raw.reorder_disabled,
            adaptive_jitter_enabled: raw.adaptive_jitter_enabled,
            adaptive_jitter_min_delay_ms: raw.adaptive_jitter_min_delay_ms,
            adaptive_jitter_max_delay_ms: raw.adaptive_jitter_max_delay_ms,
            adaptive_jitter_target_percentile: raw.adaptive_jitter_target_percentile,
            adaptive_jitter_histogram_forgetting_factor: raw
                .adaptive_jitter_histogram_forgetting_factor,
            adaptive_jitter_histogram_bucket_ms: raw.adaptive_jitter_histogram_bucket_ms,
            adaptive_jitter_min_samples: raw.adaptive_jitter_min_samples,
            adaptive_jitter_decay_step_ms: raw.adaptive_jitter_decay_step_ms,
            repair_enabled: raw.repair_enabled,
            repair_cache_ms: raw.repair_cache_ms,
            transport_ttl_ms: raw.transport_ttl_ms,
            repair_transport_ttl_ms: raw.repair_transport_ttl_ms,
            repair_loss_start_ppm: raw.repair_loss_start_ppm,
            repair_full_dup_loss_ppm: raw.repair_full_dup_loss_ppm,
            repair_jitter_start_ms: raw.repair_jitter_start_ms,
            repair_max_extra_copies_per_frame: raw.repair_max_extra_copies_per_frame,
            voice_fec_enabled: raw.voice_fec_enabled,
            voice_fec_block_size: raw.voice_fec_block_size,
            voice_fec_parity_blocks: raw.voice_fec_parity_blocks,
            voice_fec_interleave_depth: raw.voice_fec_interleave_depth,
            voice_fec_receiver_window: raw.voice_fec_receiver_window,
            voice_fec_sliding_window: raw.voice_fec_sliding_window,
        })
    }
}

impl VoiceConfig {
    pub fn transport_ttl(&self) -> Duration {
        Duration::from_millis(self.transport_ttl_ms)
    }

    pub fn transport_ttl_ms(&self) -> u64 {
        self.transport_ttl_ms
    }

    pub fn set_transport_ttl_ms(&mut self, ms: u64) {
        self.transport_ttl_ms = ms;
    }
}

/// What `delivery_strategy` resolves to, after parsing the config string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStrategy {
    Broadcast,
    Targeted,
}

impl DeliveryStrategy {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "targeted" => DeliveryStrategy::Targeted,
            _ => DeliveryStrategy::Broadcast,
        }
    }
}

fn default_delivery_strategy() -> String {
    "broadcast".to_owned()
}
fn default_tree_delivery_enabled() -> bool {
    true
}
fn default_reorder_max_delay_ms() -> u64 {
    40
}
fn default_reorder_max_buffered_frames() -> usize {
    48
}
fn default_reorder_max_total_buffer() -> usize {
    4_096
}
fn default_reorder_idle_reset_ms() -> u64 {
    2_000
}
fn default_chunk_hold_budget_ms() -> u64 {
    0
}
fn default_voice_late_fill_window_ms() -> u64 {
    40
}
fn default_adaptive_jitter_enabled() -> bool {
    true
}
fn default_adaptive_jitter_min_delay_ms() -> u64 {
    40
}
fn default_adaptive_jitter_max_delay_ms() -> u64 {
    120
}
fn default_adaptive_jitter_target_percentile() -> u8 {
    95
}
fn default_adaptive_jitter_histogram_forgetting_factor() -> f64 {
    0.995
}
fn default_adaptive_jitter_histogram_bucket_ms() -> u64 {
    5
}
fn default_adaptive_jitter_min_samples() -> u32 {
    20
}
fn default_adaptive_jitter_decay_step_ms() -> u64 {
    10
}
fn default_repair_enabled() -> bool {
    true
}
fn default_repair_cache_ms() -> u64 {
    1_600
}
fn default_transport_ttl_ms() -> u64 {
    750
}
fn default_repair_transport_ttl_ms() -> u64 {
    750
}
fn default_repair_loss_start_ppm() -> u32 {
    10_000
}
fn default_repair_full_dup_loss_ppm() -> u32 {
    30_000
}
fn default_repair_jitter_start_ms() -> u64 {
    40
}
fn default_repair_max_extra_copies_per_frame() -> usize {
    1
}
fn default_voice_fec_enabled() -> bool {
    true
}
fn default_voice_fec_block_size() -> usize {
    3
}
fn default_voice_fec_parity_blocks() -> usize {
    3
}
fn default_voice_fec_interleave_depth() -> usize {
    2
}
fn default_voice_fec_receiver_window() -> usize {
    32
}
/// Covers a run of up to four consecutive losses, which is 96 % of the reorder
/// gaps observed in production.
fn default_voice_fec_sliding_window() -> usize {
    4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_delegation_is_opt_in_and_requires_a_tag_when_enabled() {
        let default: ApplicationConfig = serde_json::from_str("{}").unwrap();
        assert!(!default.auth_delegation().accepts_delegation());
        assert_eq!(default.auth_delegation().tag(), "");
        assert_eq!(
            default.auth_delegation().request_timeout_ms(),
            DEFAULT_AUTH_DELEGATION_REQUEST_TIMEOUT_MS
        );

        let enabled: ApplicationConfig = serde_json::from_str(
            r#"{"auth_delegation":{"accept":true,"tag":"region-a","request_timeout_ms":1200}}"#,
        )
        .unwrap();
        assert!(enabled.auth_delegation().accepts_delegation());
        assert_eq!(enabled.auth_delegation().tag(), "region-a");
        assert_eq!(enabled.auth_delegation().request_timeout_ms(), 1200);

        let outbound_only: ApplicationConfig =
            serde_json::from_str(r#"{"auth_delegation":{"accept":false,"tag":"region-a"}}"#)
                .unwrap();
        assert!(!outbound_only.auth_delegation().accepts_delegation());
        assert_eq!(outbound_only.auth_delegation().tag(), "region-a");

        let error =
            serde_json::from_str::<ApplicationConfig>(r#"{"auth_delegation":{"accept":true}}"#)
                .unwrap_err();
        assert!(error.to_string().contains("auth_delegation.tag"));
        let error = serde_json::from_str::<ApplicationConfig>(
            r#"{"auth_delegation":{"accept":true,"tag":"x","request_timeout_ms":0}}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("request_timeout_ms"));
    }

    #[test]
    fn removed_reactive_repair_keys_are_accepted_and_ignored() {
        let cfg: VoiceConfig = serde_json::from_str(
            r#"{"repair_request_ttl_ms":300,"repair_reactive_reserve_pct":150,"repair_reactive_hard_reserve_pct":90,"repair_transport_ttl_ms":400}"#,
        )
        .unwrap();
        assert_eq!(cfg.repair_transport_ttl_ms, 400);
    }

    #[test]
    fn voice_fec_defaults_on_and_can_be_disabled() {
        assert!(VoiceConfig::default().voice_fec_enabled);
        let default: VoiceConfig = serde_json::from_str("{}").unwrap();
        assert!(default.voice_fec_enabled);
        let disabled: VoiceConfig = serde_json::from_str(
            r#"{"voice_fec_enabled":false,"voice_fec_loss_gate_ppm":1000000}"#,
        )
        .unwrap();
        assert!(!disabled.voice_fec_enabled);
    }

    #[test]
    fn voice_fec_defaults_to_interleaved_reed_solomon_and_bounds_its_shape() {
        let cfg = VoiceConfig::default();
        assert_eq!(
            (
                cfg.voice_fec_block_size,
                cfg.voice_fec_parity_blocks,
                cfg.voice_fec_interleave_depth,
                cfg.voice_fec_receiver_window,
            ),
            (3, 3, 2, 32)
        );
        let custom: VoiceConfig = serde_json::from_str(
            r#"{"voice_fec_block_size":8,"voice_fec_parity_blocks":16,"voice_fec_interleave_depth":8}"#,
        )
        .unwrap();
        assert_eq!(custom.voice_fec_parity_blocks, 16);
        assert_eq!(custom.voice_fec_interleave_depth, 8);
        assert_eq!(cfg.voice_fec_sliding_window, 4);
        let widest: VoiceConfig =
            serde_json::from_str(r#"{"voice_fec_receiver_window":512}"#).unwrap();
        assert_eq!(widest.voice_fec_receiver_window, 512);
        for (raw, window) in [
            (r#"{"voice_fec_sliding_window":0}"#, 0),
            (r#"{"voice_fec_sliding_window":16}"#, 16),
        ] {
            let parsed: VoiceConfig = serde_json::from_str(raw).unwrap();
            assert_eq!(parsed.voice_fec_sliding_window, window);
        }
        for invalid in [
            r#"{"voice_fec_parity_blocks":0}"#,
            r#"{"voice_fec_parity_blocks":17}"#,
            r#"{"voice_fec_interleave_depth":0}"#,
            r#"{"voice_fec_interleave_depth":9}"#,
            r#"{"voice_fec_receiver_window":0}"#,
            r#"{"voice_fec_receiver_window":513}"#,
            r#"{"voice_fec_receiver_window":100000}"#,
            r#"{"voice_fec_sliding_window":1}"#,
            r#"{"voice_fec_sliding_window":17}"#,
        ] {
            assert!(
                serde_json::from_str::<VoiceConfig>(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn voice_repair_defaults_deserialize_enabled() {
        let cfg: ApplicationConfig = serde_json::from_str(r#"{"voice":{}}"#).unwrap();
        assert!(cfg.voice.tree_delivery_enabled);
        assert!(cfg.voice.repair_enabled);
        assert_eq!(cfg.voice.repair_cache_ms, 1_600);
        assert_eq!(cfg.voice.transport_ttl_ms(), 750);
        assert_eq!(cfg.voice.repair_transport_ttl_ms, 750);
        assert_eq!(cfg.voice.reorder_max_delay_ms, 40);
        assert_eq!(cfg.voice.reorder_max_buffered_frames, 48);
        assert_eq!(cfg.voice.reorder_max_total_buffer, 4_096);
        assert_eq!(cfg.voice.reorder_idle_reset_ms, 2_000);
        assert_eq!(cfg.voice.chunk_hold_budget_ms, 0);
        assert_eq!(cfg.voice.adaptive_jitter_min_delay_ms, 40);
        assert_eq!(cfg.voice.adaptive_jitter_max_delay_ms, 120);
        assert_eq!(cfg.voice.adaptive_jitter_target_percentile, 95);
        assert_eq!(cfg.voice.adaptive_jitter_histogram_forgetting_factor, 0.995);
        assert_eq!(cfg.voice.adaptive_jitter_histogram_bucket_ms, 5);
        assert_eq!(cfg.voice.adaptive_jitter_min_samples, 20);
        assert_eq!(cfg.voice.adaptive_jitter_decay_step_ms, 10);
        assert_eq!(cfg.voice.repair_loss_start_ppm, 10_000);
        assert_eq!(cfg.voice.repair_full_dup_loss_ppm, 30_000);
        assert_eq!(cfg.voice.repair_jitter_start_ms, 40);
        assert_eq!(cfg.voice.repair_max_extra_copies_per_frame, 1);
    }

    #[test]
    fn voice_transport_ttl_can_be_overridden() {
        let cfg: ApplicationConfig =
            serde_json::from_str(r#"{"voice":{"transport_ttl_ms":180}}"#).unwrap();
        assert_eq!(cfg.voice.transport_ttl_ms(), 180);
        assert_eq!(cfg.voice.transport_ttl(), Duration::from_millis(180));
    }

    #[test]
    fn tree_delivery_can_be_explicitly_disabled_for_legacy_rollout() {
        let cfg: ApplicationConfig =
            serde_json::from_str(r#"{"voice":{"tree_delivery_enabled":false}}"#).unwrap();
        assert!(!cfg.voice.tree_delivery_enabled);
    }

    #[test]
    fn obsolete_remote_playout_and_reorder_keys_are_accepted_and_ignored() {
        let cfg: ApplicationConfig = serde_json::from_str(
            r#"{"voice":{"remote_playout_min_ms":80,"remote_playout_max_ms":750,"remote_playout_p99_margin_ms":60,"remote_playout_idle_reset_ms":2000,"reorder_max_drop_lag_frames":16,"repair_nack_delay_ms":8}}"#,
        )
        .unwrap();
        assert_eq!(cfg.voice.reorder_idle_reset_ms, 2_000);
        assert_eq!(cfg.voice.reorder_max_delay_ms, 40);
        assert!(cfg.voice.repair_enabled);
    }

    #[test]
    fn voice_repair_extra_copy_limit_accepts_zero_through_two() {
        for copies in 0..=2 {
            let cfg: ApplicationConfig = serde_json::from_str(&format!(
                r#"{{"voice":{{"repair_max_extra_copies_per_frame":{copies}}}}}"#
            ))
            .unwrap();
            assert_eq!(cfg.voice.repair_max_extra_copies_per_frame, copies);
        }
    }

    #[test]
    fn voice_repair_extra_copy_limit_rejects_values_above_two() {
        for copies in [3, usize::MAX] {
            let error = serde_json::from_str::<ApplicationConfig>(&format!(
                r#"{{"voice":{{"repair_max_extra_copies_per_frame":{copies}}}}}"#
            ))
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("repair_max_extra_copies_per_frame must be between 0 and 2")
            );
        }
    }

    #[test]
    fn adaptive_jitter_growth_step_ms_key_is_accepted_and_ignored() {
        let cfg: ApplicationConfig =
            serde_json::from_str(r#"{"voice":{"adaptive_jitter_growth_step_ms":99}}"#).unwrap();
        assert_eq!(cfg.voice.adaptive_jitter_decay_step_ms, 10);
    }

    #[test]
    fn adaptive_jitter_target_percentile_rejects_out_of_range_values() {
        for percentile in [0, 49, 101] {
            let error = serde_json::from_str::<ApplicationConfig>(&format!(
                r#"{{"voice":{{"adaptive_jitter_target_percentile":{percentile}}}}}"#
            ))
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("adaptive_jitter_target_percentile must be between 50 and 100")
            );
        }
    }

    #[test]
    fn adaptive_jitter_histogram_forgetting_factor_rejects_out_of_range_values() {
        for factor in ["0.0", "1.0", "-0.5", "1.5"] {
            let error = serde_json::from_str::<ApplicationConfig>(&format!(
                r#"{{"voice":{{"adaptive_jitter_histogram_forgetting_factor":{factor}}}}}"#
            ))
            .unwrap_err();
            assert!(
                error.to_string().contains(
                    "adaptive_jitter_histogram_forgetting_factor must be between 0.0 and 1.0 (exclusive)"
                ),
                "{factor}"
            );
        }
    }
}
