//! Origin-side congestion latch and advertised queue delays, per neighbor.
//!
//! Congestion is a separate latch from the loss quarantine: it reuses the
//! quarantine hysteresis machine (`step_latch`) and its config, but its bits
//! are advertised as `LinkLoad::congested_levels`, never as `excluded_levels`,
//! so the legacy loss floor of a legacy receiver is not applied to it.
//!
//! * BestEffort latches on datagram-lane evidence only (standing delay, or
//!   sheds), and only while another live datagram egress is not latched, so a
//!   node never isolates its own voice.
//! * Reliable and ReliableLowLatency latch on stream-lane standing delay only,
//!   each against its own threshold.
//!
//! The advertised delays rise at once and fall by half-life decay; below a
//! floor they report 0. That smoothing is the hold of the continuous cost
//! term; the latch holds the discrete term. The advertised link utilization
//! (capacity term) is held the same way, see `advertise_utilization`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{LinkLoadSnapshot, ServiceLevel};

use super::quarantine::{LevelLatch, step_latch};
use crate::overlay::config::OverlayConfig;
use crate::overlay::routing::dijkstra::level_bit;

/// Levels in the order of `PeerCongestion::levels`.
const LEVELS: [ServiceLevel; 3] = [
    ServiceLevel::Reliable,
    ServiceLevel::ReliableLowLatency,
    ServiceLevel::BestEffort,
];
const BEST_EFFORT: usize = 2;

/// Advertised datagram delay below this reads as 0.
const DATAGRAM_DELAY_FLOOR_US: f64 = 10_000.0;
/// Advertised stream delay below this reads as 0.
const STREAM_DELAY_FLOOR_US: f64 = 100_000.0;
/// Gate bucket of the datagram delay (matches the emitter's `LinkGate`).
const DATAGRAM_DELAY_BUCKET_US: u64 = 20_000;
/// Gate bucket of the stream delay (matches the emitter's `LinkGate`).
const STREAM_DELAY_BUCKET_US: u64 = 250_000;
/// Longest time one pass decays the advertised delays, so a stalled sampler
/// does not wipe the memory of a recent peak.
const MAX_DECAY_STEP: Duration = Duration::from_secs(5);

/// Congestion evidence for one neighbor, from the transport's link load.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CongestionInput {
    datagram_delay: Duration,
    datagram_sheds: usize,
    stream_delay: Duration,
    has_datagram_lane: bool,
    has_stream_lane: bool,
    best_effort_loss_excluded: bool,
}

impl CongestionInput {
    pub(crate) fn from_load(load: &LinkLoadSnapshot) -> Self {
        Self {
            datagram_delay: load.datagram_standing_delay(),
            datagram_sheds: load.datagram_sheds(),
            stream_delay: load.stream_standing_delay(),
            has_datagram_lane: load.has_datagram_lane(),
            has_stream_lane: load.has_stream_lane(),
            best_effort_loss_excluded: false,
        }
    }

    /// Mark the neighbor's BestEffort as loss-quarantined (the route-exclusion
    /// latch): it is then not a usable datagram egress for the alternate-egress
    /// rule.
    pub(crate) fn with_best_effort_loss_excluded(mut self, excluded: bool) -> Self {
        self.best_effort_loss_excluded = excluded;
        self
    }

    #[cfg(test)]
    pub(crate) fn new(
        datagram_delay: Duration,
        datagram_sheds: usize,
        stream_delay: Duration,
        has_datagram_lane: bool,
        has_stream_lane: bool,
    ) -> Self {
        Self {
            datagram_delay,
            datagram_sheds,
            stream_delay,
            has_datagram_lane,
            has_stream_lane,
            best_effort_loss_excluded: false,
        }
    }
}

/// Congestion state of one neighbor.
#[derive(Clone, Copy, Debug, Default)]
struct PeerCongestion {
    levels: [LevelLatch; 3],
    datagram_adv_us: f64,
    stream_adv_us: f64,
    /// Held (decaying) advertised utilization in ppm, and when it was last
    /// advanced.
    util_adv_ppm: f64,
    util_at: Option<Instant>,
    /// (bits, datagram bucket, stream bucket) at the last pass that was
    /// reported as a change.
    reported: (u32, u64, u64),
    /// When the neighbor first went missing from the inputs.
    departed_at: Option<Instant>,
}

impl PeerCongestion {
    fn bits(&self) -> u32 {
        LEVELS
            .into_iter()
            .zip(&self.levels)
            .filter(|(_, latch)| latch.is_latched())
            .fold(0, |bits, (level, _)| bits | level_bit(level))
    }

    fn advertised_delays_us(&self) -> (u64, u64) {
        (
            floored(self.datagram_adv_us, DATAGRAM_DELAY_FLOOR_US),
            floored(self.stream_adv_us, STREAM_DELAY_FLOOR_US),
        )
    }

    fn gate_state(&self) -> (u32, u64, u64) {
        let (datagram, stream) = self.advertised_delays_us();
        (
            self.bits(),
            datagram.div_ceil(DATAGRAM_DELAY_BUCKET_US),
            stream.div_ceil(STREAM_DELAY_BUCKET_US),
        )
    }
}

fn floored(adv_us: f64, floor_us: f64) -> u64 {
    if adv_us < floor_us { 0 } else { adv_us as u64 }
}

/// How long a departed neighbor's state is kept (same rule as the quarantine
/// table): long enough for any hold to run out and a re-entry to count as a flap.
fn retention(cfg: &OverlayConfig) -> Duration {
    cfg.route_quarantine_flap_window()
        .max(cfg.route_quarantine_hold_max())
}

/// Origin-side congestion latch and smoothed queue delay for every neighbor.
pub(crate) struct CongestionTable {
    peers: HashMap<NodeIdentifier, PeerCongestion>,
    last_at: Option<Instant>,
}

impl CongestionTable {
    pub(crate) fn new() -> Self {
        Self {
            peers: HashMap::new(),
            last_at: None,
        }
    }

    /// Latched congestion bitmask of `peer` (`level_bit` per level).
    pub(crate) fn bits(&self, peer: NodeIdentifier) -> u32 {
        self.peers.get(&peer).map_or(0, PeerCongestion::bits)
    }

    /// Smoothed (datagram, stream) queue delay of `peer` in microseconds; 0
    /// below the floor.
    pub(crate) fn advertised_delays_us(&self, peer: NodeIdentifier) -> (u64, u64) {
        self.peers
            .get(&peer)
            .map_or((0, 0), PeerCongestion::advertised_delays_us)
    }

    /// Advertised utilization of `peer` in ppm for the raw reading `raw_ppm`
    /// taken at `now`. It rises at once and falls by half-life decay
    /// (`route_congestion_decay_half_life`), like the advertised delays: an
    /// edge that saturates, loses its flows and reads idle is not restored
    /// (and refilled) in the same breath. `None` means there is no capacity
    /// information (no estimate, or the capacity term is off): 0 at once and
    /// the held value is forgotten.
    ///
    /// Unlike the delays, the decay step is not capped: the held value decays
    /// in real time however rarely the emitter builds a snapshot, and the raw
    /// reading is always re-applied on top.
    pub(crate) fn advertise_utilization(
        &mut self,
        peer: NodeIdentifier,
        now: Instant,
        raw_ppm: Option<u32>,
        cfg: &OverlayConfig,
    ) -> u32 {
        let state = self.peers.entry(peer).or_default();
        let Some(raw_ppm) = raw_ppm else {
            state.util_adv_ppm = 0.0;
            state.util_at = None;
            return 0;
        };
        let dt = state
            .util_at
            .map_or(Duration::ZERO, |last| now.saturating_duration_since(last));
        state.util_at = Some(now);
        let half_life = cfg.route_congestion_decay_half_life().as_secs_f64();
        let decay = if half_life > 0.0 {
            0.5f64.powf(dt.as_secs_f64() / half_life)
        } else {
            0.0
        };
        state.util_adv_ppm = f64::from(raw_ppm).max(state.util_adv_ppm * decay);
        state.util_adv_ppm as u32
    }

    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    /// Evaluate every live neighbor in ascending node id. Returns whether some
    /// neighbor's latch bits or advertised delay bucket changed since the last
    /// pass that reported a change. Neighbors missing from `inputs` are
    /// departed: their state is kept for the retention, then dropped.
    pub(crate) fn observe_all(
        &mut self,
        now: Instant,
        inputs: &[(NodeIdentifier, CongestionInput)],
        cfg: &OverlayConfig,
    ) -> bool {
        let dt = self.last_at.map_or(Duration::ZERO, |last| {
            now.saturating_duration_since(last).min(MAX_DECAY_STEP)
        });
        self.last_at = Some(now);
        let half_life = cfg.route_congestion_decay_half_life().as_secs_f64();
        let decay = if half_life > 0.0 {
            0.5f64.powf(dt.as_secs_f64() / half_life)
        } else {
            0.0
        };

        let retention = retention(cfg);
        self.peers.retain(|peer, state| {
            if inputs.iter().any(|(live, _)| live == peer) {
                state.departed_at = None;
                return true;
            }
            let departed_at = match state.departed_at {
                Some(at) => at,
                None => {
                    for latch in &mut state.levels {
                        latch.clear_pending();
                    }
                    *state.departed_at.insert(now)
                }
            };
            now.saturating_duration_since(departed_at) < retention
        });

        let mut order: Vec<&(NodeIdentifier, CongestionInput)> = inputs.iter().collect();
        order.sort_by_key(|(peer, _)| *peer);

        let mut changed = false;
        for (peer, input) in order {
            // Decisions already made earlier in this pass are visible here:
            // the table is updated in place, in ascending node id.
            // An alternate must be a usable datagram egress: it has a datagram
            // lane, its BestEffort is not loss-quarantined, and it is not
            // latched itself.
            let alternate_exists = inputs.iter().any(|(other, other_input)| {
                other != peer
                    && other_input.has_datagram_lane
                    && !other_input.best_effort_loss_excluded
                    && !self
                        .peers
                        .get(other)
                        .is_some_and(|state| state.levels[BEST_EFFORT].is_latched())
            });
            let state = self.peers.entry(*peer).or_default();
            state.departed_at = None;
            // The origin must keep a usable datagram egress: a latch whose
            // alternate vanished (departed, lost its lane, loss-quarantined)
            // is released at once, even inside its hold. With several latched
            // peers the lowest node id is released first (the ascending pass
            // then sees it as the alternate of the rest).
            if !alternate_exists {
                state.levels[BEST_EFFORT].force_release(now);
            }

            state.datagram_adv_us =
                (input.datagram_delay.as_micros() as f64).max(state.datagram_adv_us * decay);
            state.stream_adv_us =
                (input.stream_delay.as_micros() as f64).max(state.stream_adv_us * decay);

            let exit_ratio_pct = u128::from(cfg.route_exclusion_exit_ratio_pct());
            for (i, level) in LEVELS.into_iter().enumerate() {
                let enter_delay = cfg.route_congestion_enter_delay(level);
                let (enter, exit_ok) = if level == ServiceLevel::BestEffort {
                    let over = input.datagram_delay >= enter_delay
                        || input.datagram_sheds >= cfg.route_congestion_sheds_best_effort();
                    (
                        input.has_datagram_lane && over && alternate_exists,
                        input.datagram_delay.as_micros() * 100
                            < enter_delay.as_micros() * exit_ratio_pct
                            && input.datagram_sheds <= 1,
                    )
                } else {
                    (
                        input.has_stream_lane && input.stream_delay >= enter_delay,
                        input.stream_delay.as_micros() * 100
                            < enter_delay.as_micros() * exit_ratio_pct,
                    )
                };
                step_latch(&mut state.levels[i], now, enter, exit_ok, cfg);
            }

            let gate_state = state.gate_state();
            if gate_state != state.reported {
                state.reported = gate_state;
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use shitspeak_core::NodeIdentifier;

    use super::{CongestionInput, CongestionTable};
    use crate::overlay::config::OverlayConfig;

    const A: NodeIdentifier = 2;
    const B: NodeIdentifier = 3;
    const REL: u32 = 1;
    const RLL: u32 = 2;
    const BE: u32 = 4;

    // Defaults: enter BestEffort 60 ms / 10 sheds, RLL 500 ms, Reliable 2000 ms;
    // exit ratio 50%; confirm 1 s; hold 5 s (x2 per flap, cap 120 s); flap
    // window 60 s; decay half-life 10 s.

    fn cfg() -> OverlayConfig {
        OverlayConfig::new(vec![])
    }

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Datagram lane and stream lane present; datagram delay and sheds given.
    fn datagram(delay_ms: u64, sheds: usize) -> CongestionInput {
        CongestionInput::new(ms(delay_ms), sheds, Duration::ZERO, true, true)
    }

    /// Both lanes present; stream delay given.
    fn stream(delay_ms: u64) -> CongestionInput {
        CongestionInput::new(Duration::ZERO, 0, ms(delay_ms), true, true)
    }

    fn healthy() -> CongestionInput {
        datagram(0, 0)
    }

    /// One pass over peer A (evidence `a`) and healthy peer B.
    fn pass_ab(
        table: &mut CongestionTable,
        base: Instant,
        t_ms: u64,
        a: CongestionInput,
        cfg: &OverlayConfig,
    ) -> bool {
        table.observe_all(at(base, t_ms), &[(A, a), (B, healthy())], cfg)
    }

    /// Latch BestEffort on A at t = 1000 ms (confirm 1 s) with B healthy.
    fn latch_be_on_a(table: &mut CongestionTable, base: Instant, cfg: &OverlayConfig) {
        pass_ab(table, base, 0, datagram(80, 0), cfg);
        pass_ab(table, base, 1_000, datagram(80, 0), cfg);
        assert_eq!(table.bits(A), BE);
    }

    #[test]
    fn be_latch_requires_continuous_confirm_window_of_standing_delay() {
        let cfg = cfg();
        let base = Instant::now();

        let mut table = CongestionTable::new();
        pass_ab(&mut table, base, 0, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), 0);
        pass_ab(&mut table, base, 500, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), 0);
        pass_ab(&mut table, base, 1_000, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), BE);

        // A dip below the enter threshold at 0.7 s resets the confirm timer.
        let mut table = CongestionTable::new();
        pass_ab(&mut table, base, 0, datagram(80, 0), &cfg);
        pass_ab(&mut table, base, 700, datagram(30, 0), &cfg);
        pass_ab(&mut table, base, 800, datagram(80, 0), &cfg);
        pass_ab(&mut table, base, 1_000, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), 0);
        pass_ab(&mut table, base, 1_800, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), BE);
    }

    #[test]
    fn be_latch_enters_on_sheds_without_delay() {
        let cfg = cfg();
        let base = Instant::now();

        let mut table = CongestionTable::new();
        pass_ab(&mut table, base, 0, datagram(0, 10), &cfg);
        pass_ab(&mut table, base, 1_000, datagram(0, 10), &cfg);
        assert_eq!(table.bits(A), BE);

        // One shed fewer than the threshold never latches.
        let mut table = CongestionTable::new();
        for t_ms in (0..=5_000).step_by(500) {
            pass_ab(&mut table, base, t_ms, datagram(0, 9), &cfg);
            assert_eq!(table.bits(A), 0, "latched on 9 sheds at {t_ms} ms");
        }
    }

    #[test]
    fn be_latch_refused_without_alternate_egress() {
        let cfg = cfg();
        let base = Instant::now();

        // A single peer is the only datagram egress: never latched.
        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            table.observe_all(at(base, t_ms), &[(A, datagram(500, 50))], &cfg);
            assert_eq!(table.bits(A), 0, "self-isolated at {t_ms} ms");
        }

        // A second peer without a datagram lane is not an alternate egress.
        let mut table = CongestionTable::new();
        let no_lane = CongestionInput::new(Duration::ZERO, 0, Duration::ZERO, false, true);
        for t_ms in (0..=10_000).step_by(500) {
            table.observe_all(
                at(base, t_ms),
                &[(A, datagram(500, 50)), (B, no_lane)],
                &cfg,
            );
            assert_eq!(table.bits(A), 0, "latched without alternate at {t_ms} ms");
        }

        // Two peers both over the threshold: only the lower node id latches.
        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            table.observe_all(
                at(base, t_ms),
                &[(B, datagram(500, 50)), (A, datagram(500, 50))],
                &cfg,
            );
            if t_ms >= 1_000 {
                assert_eq!(table.bits(A), BE, "lower id not latched at {t_ms} ms");
            }
            assert_eq!(table.bits(B), 0, "both latched at {t_ms} ms");
        }
    }

    #[test]
    fn release_needs_hold_and_delay_below_exit_ratio() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        latch_be_on_a(&mut table, base, &cfg);
        let t = 1_000u64;

        // Clean, but the 5 s hold has not elapsed.
        pass_ab(&mut table, base, t + 2_000, healthy(), &cfg);
        assert_eq!(table.bits(A), BE);
        pass_ab(&mut table, base, t + 4_999, healthy(), &cfg);
        assert_eq!(table.bits(A), BE);
        // Hold elapsed, but 30 ms is not below 50% of the 60 ms enter delay.
        pass_ab(&mut table, base, t + 5_000, datagram(30, 0), &cfg);
        assert_eq!(table.bits(A), BE);
        // Hold elapsed, delay clean, but still shedding.
        pass_ab(&mut table, base, t + 5_000, datagram(0, 2), &cfg);
        assert_eq!(table.bits(A), BE);
        // Hold elapsed and 29 ms is below the exit threshold: released.
        pass_ab(&mut table, base, t + 5_000, datagram(29, 1), &cfg);
        assert_eq!(table.bits(A), 0);
    }

    #[test]
    fn reliable_and_rll_use_stream_delay_with_their_own_thresholds() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();

        // 600 ms is over the RLL enter delay (500 ms) but not Reliable's (2 s).
        for t_ms in [0u64, 500, 1_000] {
            table.observe_all(at(base, t_ms), &[(A, stream(600))], &cfg);
        }
        assert_eq!(table.bits(A), RLL);

        // 2.5 s is over both; Reliable needs its own confirm window.
        table.observe_all(at(base, 1_500), &[(A, stream(2_500))], &cfg);
        assert_eq!(table.bits(A), RLL);
        table.observe_all(at(base, 2_500), &[(A, stream(2_500))], &cfg);
        assert_eq!(table.bits(A), REL | RLL);

        // Without a stream lane the stream delay never latches.
        let mut table = CongestionTable::new();
        let no_stream = CongestionInput::new(Duration::ZERO, 0, ms(5_000), true, false);
        for t_ms in (0..=5_000).step_by(500) {
            table.observe_all(at(base, t_ms), &[(A, no_stream)], &cfg);
            assert_eq!(table.bits(A), 0);
        }
    }

    #[test]
    fn stream_delay_never_latches_best_effort_and_datagram_delay_never_latches_reliable() {
        let cfg = cfg();
        let base = Instant::now();

        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            pass_ab(&mut table, base, t_ms, stream(5_000), &cfg);
        }
        assert_eq!(
            table.bits(A),
            REL | RLL,
            "stream delay latches stream levels"
        );

        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            pass_ab(&mut table, base, t_ms, datagram(5_000, 100), &cfg);
        }
        assert_eq!(
            table.bits(A),
            BE,
            "datagram evidence latches only BestEffort"
        );
    }

    #[test]
    fn repeat_entry_inside_flap_window_doubles_hold() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        latch_be_on_a(&mut table, base, &cfg);

        // First hold is 5 s: released exactly at 1 s + 5 s.
        pass_ab(&mut table, base, 1_000 + 4_999, healthy(), &cfg);
        assert_eq!(table.bits(A), BE);
        pass_ab(&mut table, base, 6_000, healthy(), &cfg);
        assert_eq!(table.bits(A), 0);

        // Re-enter inside the flap window: the second hold is 10 s.
        pass_ab(&mut table, base, 7_000, datagram(80, 0), &cfg);
        pass_ab(&mut table, base, 8_000, datagram(80, 0), &cfg);
        assert_eq!(table.bits(A), BE);
        pass_ab(&mut table, base, 8_000 + 9_999, healthy(), &cfg);
        assert_eq!(table.bits(A), BE, "second hold must be 10 s");
        pass_ab(&mut table, base, 18_000, healthy(), &cfg);
        assert_eq!(table.bits(A), 0);
    }

    /// Advertised (datagram, stream) delay after a pass at `t_ms`.
    fn advertised(
        table: &mut CongestionTable,
        base: Instant,
        t_ms: u64,
        input: CongestionInput,
        cfg: &OverlayConfig,
    ) -> (u64, u64) {
        table.observe_all(at(base, t_ms), &[(A, input)], cfg);
        table.advertised_delays_us(A)
    }

    #[test]
    fn advertised_delay_rises_at_once_decays_by_half_life_and_floors_to_zero() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        let idle = CongestionInput::new(Duration::ZERO, 0, Duration::ZERO, true, true);

        // Below the floors: reported as 0.
        assert_eq!(
            advertised(&mut table, base, 0, datagram(9, 0), &cfg),
            (0, 0)
        );
        assert_eq!(
            advertised(&mut table, base, 5_000, stream(99), &cfg),
            (0, 0)
        );

        // Rises at once to the sample.
        assert_eq!(
            advertised(&mut table, base, 10_000, datagram(80, 0), &cfg),
            (80_000, 0)
        );
        assert_eq!(
            advertised(&mut table, base, 10_500, datagram(120, 0), &cfg),
            (120_000, 0)
        );

        // Halves every 10 s (passes at most 5 s apart): 120 ms -> 60 ms.
        let (d, _) = advertised(&mut table, base, 15_500, idle, &cfg);
        assert!((84_000..=85_000).contains(&d), "after 5 s: {d}");
        let (d, _) = advertised(&mut table, base, 20_500, idle, &cfg);
        assert!((59_900..=60_000).contains(&d), "after 10 s: {d}");
        // 120 ms peak at 10.5 s: 30 ms at 20 s, 21.2 ms at 25 s, 15 ms at 30 s,
        // 10.6 ms at 35 s (still reported), 7.5 ms at 40 s (below the 10 ms floor).
        advertised(&mut table, base, 25_500, idle, &cfg);
        let (d, _) = advertised(&mut table, base, 30_500, idle, &cfg);
        assert!((29_900..=30_000).contains(&d), "after 20 s: {d}");
        let (d, _) = advertised(&mut table, base, 35_500, idle, &cfg);
        assert!((21_200..=21_300).contains(&d), "after 25 s: {d}");
        advertised(&mut table, base, 40_500, idle, &cfg);
        let (d, _) = advertised(&mut table, base, 45_500, idle, &cfg);
        assert!((10_400..=10_700).contains(&d), "after 35 s: {d}");
        assert_eq!(advertised(&mut table, base, 50_500, idle, &cfg), (0, 0));

        // The stream delay has its own 100 ms floor: 150 ms (106 ms after 5 s)
        // is 0 after 10 s.
        assert_eq!(
            advertised(&mut table, base, 51_000, stream(150), &cfg),
            (0, 150_000)
        );
        let (_, s) = advertised(&mut table, base, 56_000, idle, &cfg);
        assert!((106_000..=106_100).contains(&s), "after 5 s: {s}");
        assert_eq!(advertised(&mut table, base, 61_000, idle, &cfg), (0, 0));

        // A stalled sampler decays at most one 5 s step per pass.
        advertised(&mut table, base, 62_000, datagram(80, 0), &cfg);
        let (d, _) = advertised(&mut table, base, 122_000, idle, &cfg);
        assert!((56_000..=57_000).contains(&d), "capped step: {d}");
    }

    /// Advertised utilization of peer A after a pass at `t_ms`.
    fn util(
        table: &mut CongestionTable,
        base: Instant,
        t_ms: u64,
        raw_ppm: Option<u32>,
        cfg: &OverlayConfig,
    ) -> u32 {
        table.advertise_utilization(A, at(base, t_ms), raw_ppm, cfg)
    }

    #[test]
    fn advertised_utilization_rises_at_once_and_decays_by_half_life() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();

        // The first reading and any rise pass through unchanged.
        assert_eq!(util(&mut table, base, 0, Some(200_000), &cfg), 200_000);
        assert_eq!(util(&mut table, base, 1_000, Some(950_000), &cfg), 950_000);

        // The link falls to 20% because flows moved off it. The advertised
        // value must not follow at once (that is the oscillation): it halves
        // every 10 s towards the raw reading.
        let u = util(&mut table, base, 6_000, Some(200_000), &cfg);
        assert!((671_000..=672_500).contains(&u), "after 5 s: {u}");
        let u = util(&mut table, base, 11_000, Some(200_000), &cfg);
        assert!((474_500..=476_000).contains(&u), "after 10 s: {u}");
        let u = util(&mut table, base, 16_000, Some(200_000), &cfg);
        assert!((335_000..=336_500).contains(&u), "after 15 s: {u}");

        // Once the decayed value meets the raw reading, the reading rules.
        util(&mut table, base, 21_000, Some(200_000), &cfg);
        util(&mut table, base, 26_000, Some(200_000), &cfg);
        assert_eq!(util(&mut table, base, 31_000, Some(200_000), &cfg), 200_000);

        // A rise is immediate from wherever the value is.
        assert_eq!(util(&mut table, base, 32_000, Some(700_000), &cfg), 700_000);
    }

    #[test]
    fn advertised_utilization_decay_has_no_step_cap_and_uses_the_configured_half_life() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        assert_eq!(util(&mut table, base, 0, Some(800_000), &cfg), 800_000);
        // A single pass 20 s later (two half-lives) reads a quarter.
        let u = util(&mut table, base, 20_000, Some(0), &cfg);
        assert!((199_000..=200_001).contains(&u), "after 20 s: {u}");

        let slow = OverlayConfig::new(vec![])
            .with_route_congestion_decay_half_life(Duration::from_secs(20));
        let mut table = CongestionTable::new();
        assert_eq!(util(&mut table, base, 0, Some(800_000), &slow), 800_000);
        let u = util(&mut table, base, 20_000, Some(0), &slow);
        assert!(
            (399_000..=400_001).contains(&u),
            "after 20 s at 20 s half-life: {u}"
        );
    }

    #[test]
    fn advertised_utilization_is_zero_at_once_without_an_estimate() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        assert_eq!(util(&mut table, base, 0, Some(950_000), &cfg), 950_000);

        // No capacity information (estimate gone, or capacity off): 0 now,
        // never a decaying phantom penalty.
        assert_eq!(util(&mut table, base, 1_000, None, &cfg), 0);
        // The held value was dropped with it: a later low reading is not
        // propped up by the old peak.
        assert_eq!(util(&mut table, base, 2_000, Some(100_000), &cfg), 100_000);

        // Hysteresis works again from the new peak.
        assert_eq!(util(&mut table, base, 3_000, Some(900_000), &cfg), 900_000);
        let u = util(&mut table, base, 8_000, Some(100_000), &cfg);
        assert!((635_000..=637_500).contains(&u), "after 5 s: {u}");
        assert_eq!(util(&mut table, base, 9_000, None, &cfg), 0);
    }

    #[test]
    fn advertised_utilization_is_tracked_per_peer() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        assert_eq!(util(&mut table, base, 0, Some(950_000), &cfg), 950_000);
        assert_eq!(
            table.advertise_utilization(B, at(base, 0), Some(100_000), &cfg),
            100_000
        );
        // A decays on its own history; B, never high, stays at its reading.
        let a = util(&mut table, base, 10_000, Some(100_000), &cfg);
        assert!((474_500..=476_000).contains(&a), "A after 10 s: {a}");
        assert_eq!(
            table.advertise_utilization(B, at(base, 10_000), Some(100_000), &cfg),
            100_000
        );
    }

    #[test]
    fn observe_all_reports_change_on_latch_or_bucket_move_only() {
        let cfg = cfg();
        let base = Instant::now();

        // Datagram delay buckets (20 ms). A single peer: no BestEffort latch.
        let mut table = CongestionTable::new();
        let mut pass = |t_ms: u64, delay_ms: u64| {
            table.observe_all(at(base, t_ms), &[(A, datagram(delay_ms, 0))], &cfg)
        };
        assert!(!pass(0, 0), "nothing to report on the first quiet pass");
        assert!(!pass(500, 5), "below the floor");
        assert!(pass(1_000, 25), "0 -> bucket 2");
        assert!(!pass(1_500, 25), "same bucket");
        assert!(!pass(2_000, 30), "same bucket");
        assert!(pass(2_500, 45), "bucket 2 -> 3");

        // A latch change alone: the delay bucket stays put.
        let mut table = CongestionTable::new();
        let mut pass = |t_ms: u64, delay_ms: u64| {
            table.observe_all(at(base, t_ms), &[(A, stream(delay_ms))], &cfg)
        };
        assert!(pass(0, 600), "first pass: stream bucket 0 -> 3");
        assert!(!pass(500, 600), "same bucket, still confirming");
        assert!(pass(1_000, 600), "RLL latch entered, bucket unchanged");
        assert!(!pass(1_500, 600));
        assert!(pass(6_000, 0), "RLL latch released");
        assert_eq!(table.bits(A), 0);
    }

    #[test]
    fn departed_peer_state_is_retained_then_dropped() {
        // Retention is max(flap window 60 s, hold max 120 s) = 120 s.
        let cfg = cfg();
        let base = Instant::now();
        let mut table = CongestionTable::new();
        for t_ms in [0u64, 500, 1_000] {
            table.observe_all(at(base, t_ms), &[(A, stream(600))], &cfg);
        }
        assert_eq!(table.bits(A), RLL);

        table.observe_all(at(base, 2_000), &[], &cfg);
        table.observe_all(at(base, 2_000 + 119_999), &[], &cfg);
        assert_eq!(table.tracked_peers(), 1, "dropped before the retention");
        assert_eq!(table.bits(A), RLL, "latch must survive a missed pass");

        table.observe_all(at(base, 2_000 + 120_000), &[], &cfg);
        assert_eq!(table.tracked_peers(), 0, "kept past the retention");
        assert_eq!(table.bits(A), 0);
        assert_eq!(table.advertised_delays_us(A), (0, 0));
    }

    const C: NodeIdentifier = 4;

    #[test]
    fn loss_quarantined_peer_is_not_an_alternate_egress() {
        let cfg = cfg();
        let base = Instant::now();

        // B's BestEffort is loss-quarantined: A is the only usable datagram
        // egress and must never latch.
        let quarantined = healthy().with_best_effort_loss_excluded(true);
        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            table.observe_all(
                at(base, t_ms),
                &[(A, datagram(500, 50)), (B, quarantined)],
                &cfg,
            );
            assert_eq!(
                table.bits(A),
                0,
                "latched with a quarantined alternate at {t_ms} ms"
            );
        }

        // Control: the same evidence with B not quarantined latches A.
        let mut table = CongestionTable::new();
        for t_ms in (0..=10_000).step_by(500) {
            table.observe_all(
                at(base, t_ms),
                &[(A, datagram(500, 50)), (B, healthy())],
                &cfg,
            );
        }
        assert_eq!(table.bits(A), BE);
    }

    #[test]
    fn be_latches_are_released_when_the_alternate_egress_disappears() {
        let cfg = cfg();
        let base = Instant::now();
        let no_lane = CongestionInput::new(Duration::ZERO, 0, Duration::ZERO, false, true);
        let quarantined = healthy().with_best_effort_loss_excluded(true);
        // Every way the third peer can stop being a usable egress.
        let cases: [(&str, Option<CongestionInput>); 3] = [
            ("departed", None),
            ("lost its datagram lane", Some(no_lane)),
            ("loss-quarantined", Some(quarantined)),
        ];
        for (name, degraded) in cases {
            // A and B are delayed, C is healthy: each has an alternate, so
            // both latch.
            let mut table = CongestionTable::new();
            for t_ms in [0u64, 500, 1_000] {
                table.observe_all(
                    at(base, t_ms),
                    &[(A, datagram(80, 0)), (B, datagram(80, 0)), (C, healthy())],
                    &cfg,
                );
            }
            assert_eq!(table.bits(A), BE, "{name}: A latched");
            assert_eq!(table.bits(B), BE, "{name}: B latched");

            // C stops being an egress. Even inside the hold, the origin must
            // keep a usable datagram egress: at least one of A and B is not
            // latched, and it stays that way while the evidence persists.
            for t_ms in (1_500..=12_000).step_by(500) {
                let mut inputs = vec![(A, datagram(80, 0)), (B, datagram(80, 0))];
                inputs.extend(degraded.map(|input| (C, input)));
                table.observe_all(at(base, t_ms), &inputs, &cfg);
                assert!(
                    table.bits(A) == 0 || table.bits(B) == 0,
                    "{name}: no usable datagram egress left at {t_ms} ms"
                );
            }
        }

        // A single latched peer whose only alternate departs is released too.
        let mut table = CongestionTable::new();
        latch_be_on_a(&mut table, base, &cfg);
        table.observe_all(at(base, 1_500), &[(A, datagram(80, 0))], &cfg);
        assert_eq!(
            table.bits(A),
            0,
            "sole remaining egress must not stay latched"
        );
    }
}
