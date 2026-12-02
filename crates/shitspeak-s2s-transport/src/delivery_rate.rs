//! Passive delivery-rate estimator for a single stream session.
//!
//! The stream pump feeds it `(delivered_bytes, backlogged)` observations taken
//! once per sample interval. A rate is only trusted over an interval in which
//! the sender was backlogged at both ends (the transport, not the application,
//! limited the rate); anything else is application-limited and discarded. The
//! estimate is the maximum valid rate seen within the window, so a stalled link
//! keeps its old peak for the window only and an idle link never yields one. It
//! is only published while the window itself holds `min_samples` valid samples.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::config::TransportConfig;

/// Sampling and filtering parameters. A zero sample interval disables sampling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryRateConfig {
    window: Duration,
    min_interval: Duration,
    /// Shortest interval that still yields a sample (90% of `min_interval`).
    accept_interval: Duration,
    max_interval: Duration,
    min_samples: u32,
    min_bytes_per_sec: u64,
}

impl DeliveryRateConfig {
    pub(crate) fn new(
        window: Duration,
        min_interval: Duration,
        min_samples: u32,
        min_bytes_per_sec: u64,
    ) -> Self {
        Self {
            window,
            min_interval,
            // Tick jitter makes some intervals a little short; accept 90%.
            accept_interval: min_interval.saturating_mul(9) / 10,
            max_interval: min_interval.saturating_mul(5),
            min_samples,
            min_bytes_per_sec,
        }
    }

    pub(crate) fn disabled() -> Self {
        Self::new(Duration::from_secs(30), Duration::ZERO, 3, 8192)
    }

    pub(crate) fn from_config(cfg: &TransportConfig) -> Self {
        if !cfg.delivery_rate_enabled() {
            return Self::disabled();
        }
        Self::new(
            cfg.delivery_rate_window(),
            cfg.delivery_rate_sample_interval(),
            cfg.delivery_rate_min_samples(),
            cfg.delivery_rate_min_bytes_per_sec(),
        )
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.min_interval.is_zero()
    }

    pub(crate) fn sample_interval(&self) -> Duration {
        self.min_interval
    }
}

/// One reading of the transport's cumulative delivered-byte counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryObservation {
    pub(crate) delivered_bytes: u64,
    pub(crate) backlogged: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SampleOutcome {
    /// First observation: only the baseline was recorded.
    Seeded,
    /// Less than 90% of the sample interval since the baseline; nothing changed.
    Pending,
    /// A valid sample with this rate in bytes/sec.
    Valid(u64),
    /// The sender was not backlogged at both ends of the interval.
    AppLimited,
    /// The interval was longer than the maximum (sampler stall); dropped.
    Stale,
}

#[derive(Clone, Copy, Debug)]
struct Baseline {
    at: Instant,
    delivered_bytes: u64,
    backlogged: bool,
}

#[derive(Debug)]
pub(crate) struct DeliveryRateEstimator {
    cfg: DeliveryRateConfig,
    baseline: Option<Baseline>,
    /// Monotonic deque (non-increasing rates front to back) for a windowed max.
    peaks: VecDeque<(Instant, u64)>,
    /// Times of the valid samples still inside the window (at most
    /// `window / interval` entries).
    valid_times: VecDeque<Instant>,
    /// Valid samples over the whole session (a statistic, not a gate).
    valid_samples: u64,
    app_limited_samples: u64,
}

impl DeliveryRateEstimator {
    pub(crate) fn new(cfg: DeliveryRateConfig) -> Self {
        Self {
            cfg,
            baseline: None,
            peaks: VecDeque::new(),
            valid_times: VecDeque::new(),
            valid_samples: 0,
            app_limited_samples: 0,
        }
    }

    pub(crate) fn observe(&mut self, now: Instant, obs: DeliveryObservation) -> SampleOutcome {
        let next = Baseline {
            at: now,
            delivered_bytes: obs.delivered_bytes,
            backlogged: obs.backlogged,
        };
        let Some(base) = self.baseline else {
            self.baseline = Some(next);
            return SampleOutcome::Seeded;
        };
        let dt = now.saturating_duration_since(base.at);
        if dt < self.cfg.accept_interval {
            return SampleOutcome::Pending;
        }
        self.baseline = Some(next);
        if dt > self.cfg.max_interval {
            return SampleOutcome::Stale;
        }
        if !(base.backlogged && obs.backlogged) {
            self.app_limited_samples += 1;
            return SampleOutcome::AppLimited;
        }
        let delta = obs.delivered_bytes.saturating_sub(base.delivered_bytes);
        let rate = (delta as f64 / dt.as_secs_f64()) as u64;
        while self.peaks.back().is_some_and(|(_, r)| *r <= rate) {
            self.peaks.pop_back();
        }
        self.peaks.push_back((now, rate));
        self.valid_times.push_back(now);
        self.valid_samples += 1;
        SampleOutcome::Valid(rate)
    }

    /// Windowed maximum of the valid rates, once the window itself holds at
    /// least `min_samples` valid samples (samples from before an idle gap do
    /// not vouch for a lone sample after it).
    pub(crate) fn estimate(&mut self, now: Instant) -> Option<u64> {
        let window = self.cfg.window;
        while self
            .peaks
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > window)
        {
            self.peaks.pop_front();
        }
        while self
            .valid_times
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) > window)
        {
            self.valid_times.pop_front();
        }
        let (_, rate) = *self.peaks.front()?;
        (self.valid_times.len() as u64 >= u64::from(self.cfg.min_samples)
            && rate >= self.cfg.min_bytes_per_sec)
            .then_some(rate)
    }

    pub(crate) fn valid_samples(&self) -> u64 {
        self.valid_samples
    }

    pub(crate) fn app_limited_samples(&self) -> u64 {
        self.app_limited_samples
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1_048_576;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn cfg(min_samples: u32) -> DeliveryRateConfig {
        DeliveryRateConfig::new(secs(30), secs(1), min_samples, 8192)
    }

    fn obs(delivered_bytes: u64, backlogged: bool) -> DeliveryObservation {
        DeliveryObservation {
            delivered_bytes,
            backlogged,
        }
    }

    #[test]
    fn first_observation_only_seeds_baseline() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        assert_eq!(est.observe(t0, obs(10 * MIB, true)), SampleOutcome::Seeded);
        assert_eq!(est.valid_samples(), 0);
        assert_eq!(est.app_limited_samples(), 0);
        assert_eq!(est.estimate(t0), None);
    }

    #[test]
    fn pending_until_min_interval_then_valid_when_backlogged_both_ends() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(3));
        assert_eq!(est.observe(t0, obs(0, true)), SampleOutcome::Seeded);
        assert_eq!(
            est.observe(t0 + Duration::from_millis(500), obs(MIB / 2, true)),
            SampleOutcome::Pending
        );
        // The pending observation did not move the baseline: the rate is
        // measured over the whole second from t0.
        assert_eq!(
            est.observe(t0 + secs(1), obs(MIB, true)),
            SampleOutcome::Valid(1_048_576)
        );
        assert_eq!(est.valid_samples(), 1);
        assert_eq!(est.app_limited_samples(), 0);
        assert_eq!(est.estimate(t0 + secs(1)), None, "needs min_samples");
    }

    #[test]
    fn app_limited_sample_is_discarded_and_counted() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        // Sender idle at the start of the interval.
        assert_eq!(est.observe(t0, obs(0, false)), SampleOutcome::Seeded);
        assert_eq!(
            est.observe(t0 + secs(1), obs(MIB, true)),
            SampleOutcome::AppLimited
        );
        assert_eq!(est.app_limited_samples(), 1);
        assert_eq!(est.valid_samples(), 0);
        assert_eq!(est.estimate(t0 + secs(1)), None);

        // Backlogged at the start but drained at the end.
        assert_eq!(
            est.observe(t0 + secs(2), obs(2 * MIB, false)),
            SampleOutcome::AppLimited
        );
        assert_eq!(est.app_limited_samples(), 2);
        assert_eq!(est.valid_samples(), 0);
        assert_eq!(est.estimate(t0 + secs(2)), None);

        // The discarded interval still advanced the baseline: an interval that
        // starts drained and ends backlogged is not valid either, but one that
        // is backlogged at both ends is.
        assert_eq!(
            est.observe(t0 + secs(3), obs(3 * MIB, true)),
            SampleOutcome::AppLimited
        );
        assert_eq!(
            est.observe(t0 + secs(4), obs(4 * MIB, true)),
            SampleOutcome::Valid(MIB)
        );
        assert_eq!(est.app_limited_samples(), 3);
        assert_eq!(est.valid_samples(), 1);
        assert_eq!(est.estimate(t0 + secs(4)), Some(MIB));
    }

    #[test]
    fn stale_interval_beyond_max_is_discarded() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        assert_eq!(est.observe(t0, obs(0, true)), SampleOutcome::Seeded);
        // 5 x min_interval is the longest interval that still counts.
        assert_eq!(
            est.observe(t0 + secs(5), obs(5 * MIB, true)),
            SampleOutcome::Valid(MIB)
        );
        // A sampler stall of 6 s: the interval is dropped, not averaged.
        assert_eq!(
            est.observe(t0 + secs(11), obs(100 * MIB, true)),
            SampleOutcome::Stale
        );
        assert_eq!(est.valid_samples(), 1);
        assert_eq!(est.app_limited_samples(), 0);
        // The stale observation became the new baseline.
        assert_eq!(
            est.observe(t0 + secs(12), obs(101 * MIB, true)),
            SampleOutcome::Valid(MIB)
        );
    }

    #[test]
    fn net_negative_delta_saturates_to_zero_rate_and_keeps_peak() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        assert_eq!(est.observe(t0, obs(1_000_000, true)), SampleOutcome::Seeded);
        assert_eq!(
            est.observe(t0 + secs(1), obs(2_000_000, true)),
            SampleOutcome::Valid(1_000_000)
        );
        // sent - lost went backwards (a loss burst): rate 0, no panic, and the
        // windowed maximum is not lowered.
        assert_eq!(
            est.observe(t0 + secs(2), obs(1_500_000, true)),
            SampleOutcome::Valid(0)
        );
        assert_eq!(est.valid_samples(), 2);
        assert_eq!(est.estimate(t0 + secs(2)), Some(1_000_000));
    }

    #[test]
    fn windowed_max_keeps_peak_then_expires_after_window() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        assert_eq!(est.observe(t0, obs(0, true)), SampleOutcome::Seeded);
        let mut delivered = 0u64;
        let mut at_31 = None;
        let mut at_32 = None;
        for k in 1..=40u64 {
            // One fast second (the peak), then a stalled link at 100 kB/s.
            delivered += if k == 1 { 1_000_000 } else { 100_000 };
            est.observe(t0 + secs(k), obs(delivered, true));
            if k == 31 {
                at_31 = est.estimate(t0 + secs(31));
            }
            if k == 32 {
                at_32 = est.estimate(t0 + secs(32));
            }
        }
        assert_eq!(
            at_31,
            Some(1_000_000),
            "the peak sampled at t=1 s is exactly one window old and still counts"
        );
        assert_eq!(
            at_32,
            Some(100_000),
            "after the window the low valid samples take over"
        );
        assert_eq!(est.estimate(t0 + secs(40)), Some(100_000));
    }

    #[test]
    fn estimate_requires_min_samples_and_min_rate() {
        let t0 = Instant::now();
        // Enough rate, not enough samples.
        let mut est = DeliveryRateEstimator::new(cfg(3));
        est.observe(t0, obs(0, true));
        est.observe(t0 + secs(1), obs(100_000, true));
        assert_eq!(est.estimate(t0 + secs(1)), None);
        est.observe(t0 + secs(2), obs(200_000, true));
        assert_eq!(est.estimate(t0 + secs(2)), None);
        est.observe(t0 + secs(3), obs(300_000, true));
        assert_eq!(est.valid_samples(), 3);
        assert_eq!(est.estimate(t0 + secs(3)), Some(100_000));

        // Enough samples, rate below the floor.
        let mut slow = DeliveryRateEstimator::new(cfg(3));
        slow.observe(t0, obs(0, true));
        for k in 1..=5u64 {
            slow.observe(t0 + secs(k), obs(k * 8_191, true));
        }
        assert_eq!(slow.valid_samples(), 5);
        assert_eq!(slow.estimate(t0 + secs(5)), None);

        // Exactly the floor is accepted.
        let mut floor = DeliveryRateEstimator::new(cfg(3));
        floor.observe(t0, obs(0, true));
        for k in 1..=3u64 {
            floor.observe(t0 + secs(k), obs(k * 8_192, true));
        }
        assert_eq!(floor.estimate(t0 + secs(3)), Some(8_192));
    }

    #[test]
    fn idle_link_never_produces_an_estimate() {
        let t0 = Instant::now();
        // Idle sender: the counters may move (keepalives, retransmits) but the
        // sender is never backlogged.
        let mut est = DeliveryRateEstimator::new(cfg(1));
        est.observe(t0, obs(0, false));
        for k in 1..=100u64 {
            let outcome = est.observe(t0 + secs(k), obs(k * 50 * MIB, false));
            assert_eq!(outcome, SampleOutcome::AppLimited);
            assert_eq!(est.estimate(t0 + secs(k)), None);
        }
        assert_eq!(est.valid_samples(), 0);
        assert_eq!(est.app_limited_samples(), 100);

        // A backlogged but fully stalled link delivers nothing: valid samples
        // of rate 0 stay under the floor.
        let mut stalled = DeliveryRateEstimator::new(cfg(1));
        stalled.observe(t0, obs(5 * MIB, true));
        for k in 1..=10u64 {
            stalled.observe(t0 + secs(k), obs(5 * MIB, true));
            assert_eq!(stalled.estimate(t0 + secs(k)), None);
        }

        // A link that was busy and then went idle keeps its peak for the window
        // only; idle samples never refresh it.
        let mut quiet = DeliveryRateEstimator::new(cfg(3));
        quiet.observe(t0, obs(0, true));
        for k in 1..=3u64 {
            quiet.observe(t0 + secs(k), obs(k * MIB, true));
        }
        assert_eq!(quiet.estimate(t0 + secs(3)), Some(MIB));
        for k in 4..=60u64 {
            quiet.observe(t0 + secs(k), obs(3 * MIB, false));
        }
        // The oldest of the three valid samples (t = 1 s) leaves the window
        // after t = 31 s, so the window no longer holds `min_samples`.
        assert_eq!(quiet.estimate(t0 + secs(31)), Some(MIB));
        assert_eq!(quiet.estimate(t0 + secs(32)), None);
        assert_eq!(quiet.estimate(t0 + secs(60)), None);
    }

    #[test]
    fn min_samples_are_counted_inside_the_window_not_over_the_session() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(3));
        est.observe(t0, obs(0, true));
        for k in 1..=3u64 {
            est.observe(t0 + secs(k), obs(k * MIB, true));
        }
        assert_eq!(est.estimate(t0 + secs(3)), Some(MIB));

        // The session idles for a long time (slow-start-after-idle), then one
        // short burst yields a single valid, much lower sample. The old
        // samples left the window: one sample is not an estimate, however
        // many valid samples the session has seen overall.
        let mut delivered = 3 * MIB;
        for k in 4..=43u64 {
            est.observe(t0 + secs(k), obs(delivered, false));
        }
        // The burst starts: backlogged from t = 44 s on.
        est.observe(t0 + secs(44), obs(delivered, true));
        delivered += 300_000;
        assert_eq!(
            est.observe(t0 + secs(45), obs(delivered, true)),
            SampleOutcome::Valid(300_000)
        );
        assert_eq!(est.valid_samples(), 4, "the session total is still counted");
        assert_eq!(
            est.estimate(t0 + secs(45)),
            None,
            "one valid sample inside the window is below min_samples"
        );

        // Two more valid samples in the same window make it an estimate.
        delivered += 300_000;
        est.observe(t0 + secs(46), obs(delivered, true));
        assert_eq!(est.estimate(t0 + secs(46)), None);
        delivered += 300_000;
        est.observe(t0 + secs(47), obs(delivered, true));
        assert_eq!(est.estimate(t0 + secs(47)), Some(300_000));
    }

    #[test]
    fn tick_jitter_within_ten_percent_of_the_interval_still_samples() {
        let t0 = Instant::now();
        let mut est = DeliveryRateEstimator::new(cfg(1));
        assert_eq!(est.observe(t0, obs(0, true)), SampleOutcome::Seeded);
        // Strictly under 90% of the interval: still pending.
        assert_eq!(
            est.observe(t0 + Duration::from_millis(899), obs(899_000, true)),
            SampleOutcome::Pending
        );
        // 95% of the interval is a tick that fired a little early: it samples,
        // and the rate is measured over the real elapsed time.
        let outcome = est.observe(t0 + Duration::from_millis(950), obs(950_000, true));
        assert!(
            matches!(outcome, SampleOutcome::Valid(r) if (990_000..=1_010_000).contains(&r)),
            "{outcome:?}"
        );
        // The longest-interval rule is unchanged: 5 x the interval still counts.
        assert!(matches!(
            est.observe(t0 + Duration::from_millis(5_950), obs(5_950_000, true)),
            SampleOutcome::Valid(_)
        ));
        assert_eq!(
            est.observe(t0 + Duration::from_millis(11_951), obs(12_000_000, true)),
            SampleOutcome::Stale
        );
    }

    #[test]
    fn disabled_config_reports_disabled() {
        let disabled = DeliveryRateConfig::disabled();
        assert!(!disabled.enabled());
        assert_eq!(disabled.sample_interval(), Duration::ZERO);

        let base = TransportConfig::new("ca.pem".into(), "cert.pem".into(), "key.pem".into());
        let enabled = DeliveryRateConfig::from_config(
            &base
                .clone()
                .with_delivery_rate_enabled(true)
                .with_delivery_rate_sample_interval(secs(1)),
        );
        assert!(enabled.enabled());
        assert_eq!(enabled.sample_interval(), secs(1));

        let flag_off = DeliveryRateConfig::from_config(
            &base
                .clone()
                .with_delivery_rate_enabled(false)
                .with_delivery_rate_sample_interval(secs(1)),
        );
        assert!(!flag_off.enabled());
        assert_eq!(flag_off, DeliveryRateConfig::disabled());

        let interval_zero = DeliveryRateConfig::from_config(
            &base
                .with_delivery_rate_enabled(true)
                .with_delivery_rate_sample_interval(Duration::ZERO),
        );
        assert!(!interval_zero.enabled());
    }
}
