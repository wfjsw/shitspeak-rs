//! Origin-side route-exclusion latch, one state per (neighbor, service level).
//!
//! The origin latches a level as excluded once its loss evidence is confident
//! and at or over the level's enter threshold for a continuous confirm window.
//! Release needs the hold to elapse, loss below the exit threshold, and fresh
//! confident evidence. The latched bits are advertised as
//! `LinkAdvertised::excluded_levels`; receivers stay stateless.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::ServiceLevel;

use crate::overlay::config::OverlayConfig;
use crate::overlay::routing::dijkstra::{MIN_ROUTE_LOSS_EXCLUSION_SAMPLES, level_bit};

/// Levels in the order used by `QuarantineTable::observe`'s `inputs`.
const LEVELS: [ServiceLevel; 3] = [
    ServiceLevel::Reliable,
    ServiceLevel::ReliableLowLatency,
    ServiceLevel::BestEffort,
];

/// Index of BestEffort in `LEVELS`.
const BEST_EFFORT_INDEX: usize = 2;

/// A latched exclusion: when it latched and how long it must hold.
#[derive(Clone, Copy, Debug)]
pub(super) struct Latched {
    since: Instant,
    hold: Duration,
}

/// Hysteresis state of one (neighbor, level).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LevelLatch {
    /// Start of the current continuous confident-over-enter run, while unlatched.
    pending_since: Option<Instant>,
    /// Set while the level is excluded.
    latched: Option<Latched>,
    /// Most recent release; drives flap detection.
    last_exit: Option<Instant>,
    /// Consecutive entries inside the flap window; doubles the hold.
    flaps: u32,
}

impl LevelLatch {
    /// Whether the level is latched now.
    pub(super) fn is_latched(&self) -> bool {
        self.latched.is_some()
    }

    /// Forget an unlatched confirm run whose continuity is broken.
    pub(super) fn clear_pending(&mut self) {
        self.pending_since = None;
    }

    /// Release a latched level at once, regardless of its hold. The release
    /// counts as an exit for flap detection, so an immediate re-entry doubles
    /// the next hold. A level that is not latched is untouched.
    pub(super) fn force_release(&mut self, now: Instant) {
        if self.latched.take().is_some() {
            self.last_exit = Some(now);
        }
    }
}

/// Latch state of one neighbor.
#[derive(Clone, Copy, Debug, Default)]
struct PeerLatches {
    levels: [LevelLatch; 3],
    /// When the neighbor first went missing from the monitor snapshot. Its
    /// state is kept for `retention` so a brief absence keeps the latch and
    /// the flap count.
    departed_at: Option<Instant>,
}

/// How long a departed neighbor's latch state is kept: long enough for any
/// hold to run out and for a re-entry to still count as a flap.
fn retention(cfg: &OverlayConfig) -> Duration {
    cfg.route_quarantine_flap_window()
        .max(cfg.route_quarantine_hold_max())
}

/// Origin-side quarantine latch for every neighbor.
pub(crate) struct QuarantineTable {
    peers: HashMap<NodeIdentifier, PeerLatches>,
    /// Time of the most recent `observe`. Deadlines at or before it are
    /// already handled by evaluation and are not reported.
    last_now: Option<Instant>,
}

impl QuarantineTable {
    pub(crate) fn new() -> Self {
        Self {
            peers: HashMap::new(),
            last_now: None,
        }
    }

    /// Evaluate one neighbor. `inputs[i]` = (loss_ppm, loss_sample_count) for levels in order
    /// [Reliable, ReliableLowLatency, BestEffort]. Returns the excluded_levels bitmask.
    pub(crate) fn observe(
        &mut self,
        peer: NodeIdentifier,
        now: Instant,
        inputs: [(u32, u64); 3],
        cfg: &OverlayConfig,
    ) -> u32 {
        self.last_now = Some(now);
        let latches = self.peers.entry(peer).or_default();
        latches.departed_at = None;
        let mut bits = 0;
        for (i, level) in LEVELS.into_iter().enumerate() {
            let (loss_ppm, samples) = inputs[i];
            if step_level(&mut latches.levels[i], now, loss_ppm, samples, level, cfg) {
                bits |= level_bit(level);
            }
        }
        bits
    }

    /// Mark neighbors missing from `live` as departed and drop those departed
    /// for at least max(flap window, hold max). A departed neighbor keeps its
    /// latch, hold and flap count; only an unlatched confirm run is reset,
    /// since its continuity is broken.
    pub(crate) fn retain_peers(
        &mut self,
        live: &HashSet<NodeIdentifier>,
        now: Instant,
        cfg: &OverlayConfig,
    ) {
        let retention = retention(cfg);
        self.peers.retain(|peer, latches| {
            if live.contains(peer) {
                latches.departed_at = None;
                return true;
            }
            let departed_at = match latches.departed_at {
                Some(at) => at,
                None => {
                    for latch in &mut latches.levels {
                        latch.pending_since = None;
                    }
                    *latches.departed_at.insert(now)
                }
            };
            now.saturating_duration_since(departed_at) < retention
        });
    }

    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    /// Live neighbors whose BestEffort is loss-quarantined now. A departed
    /// neighbor is not a usable egress even while its latch is retained.
    pub(crate) fn best_effort_excluded_peers(&self) -> HashSet<NodeIdentifier> {
        self.peers
            .iter()
            .filter(|(_, latches)| {
                latches.departed_at.is_none() && latches.levels[BEST_EFFORT_INDEX].is_latched()
            })
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Earliest pending transition (confirm window end or hold end) that lies
    /// after the last `observe` time. Holds that have elapsed but still wait for
    /// clean confident evidence are not reported, so the caller cannot spin.
    pub(crate) fn next_deadline(&self, cfg: &OverlayConfig) -> Option<Instant> {
        let mut best: Option<Instant> = None;
        // A departed neighbor is not observed, so its deadlines cannot act.
        for latches in self
            .peers
            .values()
            .filter(|latches| latches.departed_at.is_none())
        {
            for latch in &latches.levels {
                let candidate = match latch.latched {
                    Some(active) => Some(active.since + active.hold),
                    None => latch
                        .pending_since
                        .map(|since| since + cfg.route_exclusion_confirm()),
                };
                let Some(deadline) = candidate else {
                    continue;
                };
                if self.last_now.is_some_and(|now| deadline <= now) {
                    continue;
                }
                if best.is_none_or(|current| deadline < current) {
                    best = Some(deadline);
                }
            }
        }
        best
    }
}

/// Advance one level's latch from loss evidence. Returns whether the level is
/// excluded now.
fn step_level(
    latch: &mut LevelLatch,
    now: Instant,
    loss_ppm: u32,
    samples: u64,
    level: ServiceLevel,
    cfg: &OverlayConfig,
) -> bool {
    let confident = samples >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
    let enter_ppm = cfg.route_exclusion_loss_ppm(level);
    let exit = u64::from(enter_ppm) * u64::from(cfg.route_exclusion_exit_ratio_pct()) / 100;
    step_latch(
        latch,
        now,
        confident && loss_ppm >= enter_ppm,
        confident && u64::from(loss_ppm) < exit,
        cfg,
    )
}

/// The hysteresis machine shared by the loss quarantine and the congestion
/// latch. `enter`: the evidence is over the enter threshold (and trustworthy)
/// now; it must hold for `route_exclusion_confirm` before the latch sets.
/// `exit_ok`: the evidence is clean enough to release; release also needs the
/// hold to have elapsed. A re-entry inside the flap window doubles the hold, up
/// to `route_quarantine_hold_max`. Returns whether the latch is set now.
pub(super) fn step_latch(
    latch: &mut LevelLatch,
    now: Instant,
    enter: bool,
    exit_ok: bool,
    cfg: &OverlayConfig,
) -> bool {
    if let Some(active) = latch.latched {
        let held = now.saturating_duration_since(active.since) >= active.hold;
        if held && exit_ok {
            latch.latched = None;
            latch.last_exit = Some(now);
        }
        return latch.latched.is_some();
    }

    if !enter {
        latch.pending_since = None;
        return false;
    }
    let since = *latch.pending_since.get_or_insert(now);
    if now.saturating_duration_since(since) < cfg.route_exclusion_confirm() {
        return false;
    }

    let flapping = latch.last_exit.is_some_and(|exit| {
        now.saturating_duration_since(exit) <= cfg.route_quarantine_flap_window()
    });
    latch.flaps = if flapping {
        latch.flaps.saturating_add(1)
    } else {
        0
    };
    let max_hold = cfg.route_quarantine_hold_max();
    let scaled = cfg
        .route_quarantine_hold()
        .checked_mul(2u32.saturating_pow(latch.flaps))
        .unwrap_or(max_hold);
    latch.latched = Some(Latched {
        since: now,
        hold: scaled.min(max_hold),
    });
    latch.pending_since = None;
    true
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    use shitspeak_core::NodeIdentifier;

    use super::QuarantineTable;
    use crate::overlay::config::OverlayConfig;

    const PEER: NodeIdentifier = 7;
    const REL: u32 = 1;
    const RLL: u32 = 2;
    const BE: u32 = 4;

    // Defaults: enter BestEffort 100_000, RLL 150_000, Reliable 250_000;
    // exit ratio 50%; confirm 1 s; hold 5 s (x2 per flap, cap 120 s); flap window 60 s.

    fn cfg() -> OverlayConfig {
        OverlayConfig::new(vec![])
    }

    /// Confident evidence (32 samples) at `loss` on every level.
    fn all_levels(loss: u32) -> [(u32, u64); 3] {
        [(loss, 32), (loss, 32), (loss, 32)]
    }

    /// Evidence that is at `loss` on BestEffort and clean-confident elsewhere.
    fn be_only(loss: u32, samples: u64) -> [(u32, u64); 3] {
        [(0, 32), (0, 32), (loss, samples)]
    }

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn best_effort_excluded_peers_lists_live_best_effort_latches_only() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        for ms in [0u64, 500, 1_000] {
            table.observe(PEER, at(base, ms), be_only(120_000, 32), &cfg);
            // A Reliable-only latch (other peer) does not count.
            table.observe(
                PEER + 1,
                at(base, ms),
                [(300_000, 32), (0, 32), (0, 32)],
                &cfg,
            );
        }
        assert_eq!(table.best_effort_excluded_peers(), HashSet::from([PEER]));

        // A departed neighbor keeps its latch but is not a usable egress.
        table.retain_peers(&HashSet::from([PEER + 1]), at(base, 2_000), &cfg);
        assert!(table.best_effort_excluded_peers().is_empty());
    }

    #[test]
    fn unconfident_loss_never_enters() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        for ms in (0..=10_000).step_by(500) {
            let bits = table.observe(PEER, at(base, ms), [(500_000, 31); 3], &cfg);
            assert_eq!(bits, 0, "unconfident loss latched at {ms} ms");
        }
    }

    #[test]
    fn enter_requires_continuous_confirm_window() {
        let cfg = cfg();
        let base = Instant::now();

        let mut table = QuarantineTable::new();
        assert_eq!(
            table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 500), be_only(120_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );

        // A dip below the enter threshold at 0.7 s resets the confirm timer.
        let mut table = QuarantineTable::new();
        assert_eq!(
            table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 700), be_only(50_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 800), be_only(120_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            0
        );
        assert_eq!(
            table.observe(PEER, at(base, 1_800), be_only(120_000, 32), &cfg),
            BE
        );
    }

    #[test]
    fn exit_requires_hold_threshold_and_confidence() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        // Enter: the latch moment is t = 1000 ms.
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        let t = 1_000u64;

        // Clean and confident, but the 5 s hold has not elapsed.
        assert_eq!(
            table.observe(PEER, at(base, t + 2_000), be_only(0, 32), &cfg),
            BE
        );
        // Hold elapsed, but 60% of enter (60_000) is not below exit (50_000).
        assert_eq!(
            table.observe(PEER, at(base, t + 5_000), be_only(60_000, 32), &cfg),
            BE
        );
        // Hold elapsed, 40% of enter but not confident.
        assert_eq!(
            table.observe(PEER, at(base, t + 5_000), be_only(40_000, 31), &cfg),
            BE
        );
        // Hold elapsed, confident and clean: released.
        assert_eq!(
            table.observe(PEER, at(base, t + 5_000), be_only(0, 32), &cfg),
            0
        );
    }

    #[test]
    fn flapping_doubles_hold_up_to_max() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        let expected_holds_ms = [5_000u64, 10_000, 20_000, 40_000, 80_000, 120_000, 120_000];

        let mut now_ms = 0u64;
        let mut last_exit_ms: Option<u64> = None;
        for hold_ms in expected_holds_ms {
            // Enter at the second observation (confirm window 1 s).
            table.observe(PEER, at(base, now_ms), be_only(120_000, 32), &cfg);
            assert_eq!(
                table.observe(PEER, at(base, now_ms + 1_000), be_only(120_000, 32), &cfg),
                BE
            );
            let since = now_ms + 1_000;
            // Still held one millisecond before the hold ends.
            assert_eq!(
                table.observe(PEER, at(base, since + hold_ms - 1), be_only(0, 32), &cfg),
                BE,
                "released early for hold {hold_ms} ms"
            );
            // Released exactly at the hold.
            assert_eq!(
                table.observe(PEER, at(base, since + hold_ms), be_only(0, 32), &cfg),
                0
            );
            last_exit_ms = Some(since + hold_ms);
            // Re-enter 1 s after the release, inside the 60 s flap window.
            now_ms = since + hold_ms + 1_000;
        }

        // Quiet for longer than the flap window after the last release resets the hold to 5 s.
        let last_exit = last_exit_ms.expect("loop ran");
        now_ms = last_exit + 61_000;
        table.observe(PEER, at(base, now_ms), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, now_ms + 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        let since = now_ms + 1_000;
        assert_eq!(
            table.observe(PEER, at(base, since + 4_999), be_only(0, 32), &cfg),
            BE,
            "flap reset did not restore 5 s hold"
        );
        assert_eq!(
            table.observe(PEER, at(base, since + 5_000), be_only(0, 32), &cfg),
            0
        );
    }

    #[test]
    fn no_evidence_does_not_exit() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        // Long after the hold: zero loss but no confident evidence keeps the latch.
        assert_eq!(
            table.observe(PEER, at(base, 20_000), be_only(0, 0), &cfg),
            BE
        );
        assert_eq!(
            table.observe(PEER, at(base, 30_000), be_only(0, 31), &cfg),
            BE
        );
    }

    #[test]
    fn levels_are_independent() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        // 12% loss on every level: only BestEffort (enter 10%) is over its threshold.
        table.observe(PEER, at(base, 0), all_levels(120_000), &cfg);
        let bits = table.observe(PEER, at(base, 1_000), all_levels(120_000), &cfg);
        assert_eq!(bits, BE);
        assert_eq!(bits & (REL | RLL), 0);
    }

    fn depart(table: &mut QuarantineTable, base: Instant, ms: u64, cfg: &OverlayConfig) {
        table.retain_peers(&HashSet::new(), at(base, ms), cfg);
    }

    #[test]
    fn departed_peer_keeps_flap_count_inside_window() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        // First latch at 1 s (hold 5 s), released at 6 s.
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        assert_eq!(
            table.observe(PEER, at(base, 6_000), be_only(0, 32), &cfg),
            0
        );
        // The neighbor drops out of one monitor snapshot, then returns.
        depart(&mut table, base, 7_000, &cfg);
        // Re-entering 4 s after the release is a flap: the hold doubles to 10 s.
        table.observe(PEER, at(base, 10_000), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 11_000), be_only(120_000, 32), &cfg),
            BE
        );
        assert_eq!(
            table.observe(PEER, at(base, 11_000 + 9_999), be_only(0, 32), &cfg),
            BE,
            "a missed snapshot must not reset the flap count"
        );
        assert_eq!(
            table.observe(PEER, at(base, 21_000), be_only(0, 32), &cfg),
            0
        );
    }

    #[test]
    fn departed_peer_returns_still_excluded_while_latch_held() {
        // Decision: a held latch survives the departure. The returning
        // neighbor is excluded on its first observation, without a fresh 1 s
        // confirm window or 32 new samples; release still needs the hold to
        // elapse plus confident clean evidence, as for a neighbor that never
        // left.
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        depart(&mut table, base, 2_000, &cfg);
        // Back at 3 s with a fresh, not yet confident measurement.
        assert_eq!(
            table.observe(PEER, at(base, 3_000), be_only(0, 0), &cfg),
            BE,
            "held latch must survive a missed snapshot"
        );
        // Hold elapsed but the evidence is still not confident.
        assert_eq!(
            table.observe(PEER, at(base, 6_500), be_only(0, 10), &cfg),
            BE
        );
        assert_eq!(
            table.observe(PEER, at(base, 7_000), be_only(0, 32), &cfg),
            0
        );
    }

    #[test]
    fn departed_peer_state_is_pruned_after_retention() {
        // Retention is max(flap window 60 s, hold max 120 s) = 120 s.
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(
            table.observe(PEER, at(base, 1_000), be_only(120_000, 32), &cfg),
            BE
        );
        depart(&mut table, base, 2_000, &cfg);
        depart(&mut table, base, 2_000 + 119_999, &cfg);
        assert_eq!(table.tracked_peers(), 1, "pruned before the retention");
        assert_eq!(
            table.next_deadline(&cfg),
            None,
            "a departed peer must not wake the emitter"
        );
        depart(&mut table, base, 2_000 + 120_000, &cfg);
        assert_eq!(table.tracked_peers(), 0, "kept past the retention");
        // A fresh start needs the confirm window again.
        assert_eq!(
            table.observe(PEER, at(base, 130_000), be_only(120_000, 32), &cfg),
            0
        );
    }

    #[test]
    fn next_deadline_reports_earliest_pending_transition() {
        let cfg = cfg();
        let base = Instant::now();
        let mut table = QuarantineTable::new();
        assert_eq!(table.next_deadline(&cfg), None);

        // BestEffort starts confirming at 0 ms; Reliable starts at 400 ms.
        let mut inputs = be_only(120_000, 32);
        inputs[0] = (300_000, 32);
        table.observe(PEER, at(base, 0), be_only(120_000, 32), &cfg);
        assert_eq!(table.next_deadline(&cfg), Some(at(base, 1_000)));
        table.observe(PEER, at(base, 400), inputs, &cfg);
        assert_eq!(table.next_deadline(&cfg), Some(at(base, 1_000)));

        // BestEffort latches at 1000 ms (hold 5 s); Reliable is still confirming until 1400 ms.
        assert_eq!(table.observe(PEER, at(base, 1_000), inputs, &cfg), BE);
        assert_eq!(table.next_deadline(&cfg), Some(at(base, 1_400)));
    }
}
