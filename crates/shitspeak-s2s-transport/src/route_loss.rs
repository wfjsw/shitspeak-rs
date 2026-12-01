//! Uncapped, noise-robust route-loss estimation.
//!
//! The estimator keeps one-second bucket rings per evidence source and
//! reports the Wilson score *lower* bound of the loss rate over a short
//! (fast rise) and a long (slow decay) window. A lower bound ignores small
//! sample noise yet still reads very high for a collapsed link.

use std::time::Instant;

use crate::service_level::TransportKind;

/// Number of one-second buckets kept per ring.
pub(crate) const ROUTE_LOSS_BUCKETS: usize = 60;
/// One-sided 90% normal quantile used by the Wilson bound.
pub(crate) const ROUTE_LOSS_WILSON_Z: f64 = 1.2816;
/// Minimum native samples before route loss is considered confident.
pub const ROUTE_LOSS_CONFIDENT_SAMPLES: u64 = 32;

const MAX_ROUTE_LOSS_PPM: u32 = 1_000_000;
const SHORT_SECS: u64 = 5;
const LONG_SECS: u64 = 30;
const EXTENDED_SECS: u64 = 60;
const UNSET_TAG: u64 = u64::MAX;

#[derive(Debug, Clone, Copy)]
struct Floors {
    /// `None` disables the short window.
    short: Option<u64>,
    long: u64,
    extended: u64,
}

const NATIVE_FLOORS: Floors = Floors {
    short: Some(20),
    long: 32,
    extended: 32,
};
const DATA_FLOORS: Floors = Floors {
    short: Some(10),
    long: 16,
    extended: 16,
};
const PROBE_FLOORS: Floors = Floors {
    short: None,
    long: 8,
    extended: 5,
};

/// Ring of one-second (sent, lost) buckets indexed by whole seconds since
/// `base`. Stale buckets are zeroed lazily on reuse.
#[derive(Debug, Clone)]
pub(crate) struct LossRing {
    base: Instant,
    tags: [u64; ROUTE_LOSS_BUCKETS],
    sent: [u64; ROUTE_LOSS_BUCKETS],
    lost: [u64; ROUTE_LOSS_BUCKETS],
}

impl LossRing {
    pub(crate) fn new(base: Instant) -> Self {
        Self {
            base,
            tags: [UNSET_TAG; ROUTE_LOSS_BUCKETS],
            sent: [0; ROUTE_LOSS_BUCKETS],
            lost: [0; ROUTE_LOSS_BUCKETS],
        }
    }

    fn second(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.base).as_secs()
    }

    pub(crate) fn record(&mut self, now: Instant, sent: u64, lost: u64) {
        if sent == 0 {
            return;
        }
        let lost = lost.min(sent);
        let second = self.second(now);
        let slot = (second % ROUTE_LOSS_BUCKETS as u64) as usize;
        if self.tags[slot] != second {
            self.tags[slot] = second;
            self.sent[slot] = 0;
            self.lost[slot] = 0;
        }
        self.sent[slot] = self.sent[slot].saturating_add(sent);
        self.lost[slot] = self.lost[slot].saturating_add(lost);
    }

    /// (sent, lost) over the last `span_secs` buckets, current one included.
    pub(crate) fn counts(&self, now: Instant, span_secs: u64) -> (u64, u64) {
        let current = self.second(now);
        let span = span_secs.min(ROUTE_LOSS_BUCKETS as u64);
        let mut sent = 0u64;
        let mut lost = 0u64;
        for slot in 0..ROUTE_LOSS_BUCKETS {
            let tag = self.tags[slot];
            if tag == UNSET_TAG || tag > current || current - tag >= span {
                continue;
            }
            sent = sent.saturating_add(self.sent[slot]);
            lost = lost.saturating_add(self.lost[slot]);
        }
        (sent, lost)
    }
}

/// Wilson score lower bound of `lost / n`, in ppm.
pub(crate) fn wilson_lower_ppm(lost: u64, n: u64) -> u32 {
    if n == 0 {
        return 0;
    }
    let n_f = n as f64;
    let p = (lost.min(n)) as f64 / n_f;
    let z = ROUTE_LOSS_WILSON_Z;
    let z2 = z * z;
    let denom = 1.0 + z2 / n_f;
    let centre = p + z2 / (2.0 * n_f);
    let margin = z * (p * (1.0 - p) / n_f + z2 / (4.0 * n_f * n_f)).sqrt();
    let lower = ((centre - margin) / denom).clamp(0.0, 1.0);
    (lower * MAX_ROUTE_LOSS_PPM as f64).round() as u32
}

/// Route loss for one transport.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RouteLoss {
    pub(crate) loss_ppm: u32,
    pub(crate) has_evidence: bool,
}

/// Loss of one source: max of the qualifying short window and the long
/// window (30 s if it meets its floor, else 60 s). `None` without evidence.
fn source_loss(ring: &LossRing, now: Instant, floors: Floors) -> Option<u32> {
    let mut best: Option<u32> = None;
    let mut take = |sent: u64, lost: u64| {
        let v = wilson_lower_ppm(lost, sent);
        best = Some(best.map_or(v, |b| b.max(v)));
    };
    if let Some(floor) = floors.short {
        let (sent, lost) = ring.counts(now, SHORT_SECS);
        if sent >= floor {
            take(sent, lost);
        }
    }
    let (sent, lost) = ring.counts(now, LONG_SECS);
    if sent >= floors.long {
        take(sent, lost);
    } else {
        let (sent, lost) = ring.counts(now, EXTENDED_SECS);
        if sent >= floors.extended {
            take(sent, lost);
        }
    }
    best
}

pub(crate) fn evaluate(
    transport: TransportKind,
    native: &LossRing,
    probe: &LossRing,
    data: &LossRing,
    now: Instant,
) -> RouteLoss {
    let native = source_loss(native, now, NATIVE_FLOORS);
    let data = source_loss(data, now, DATA_FLOORS);
    let probe = source_loss(probe, now, PROBE_FLOORS).map(|p| {
        // A stream probe loss is a timeout, a weaker signal than UDP loss.
        if transport == TransportKind::Udp {
            p
        } else {
            p / 2
        }
    });
    let has_evidence = native.is_some() || data.is_some() || probe.is_some();
    let loss_ppm = [native, data, probe]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0)
        .min(MAX_ROUTE_LOSS_PPM);
    RouteLoss {
        loss_ppm,
        has_evidence,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn within(actual: u32, expected: u32, tolerance: u32) -> bool {
        actual.abs_diff(expected) <= tolerance
    }

    #[test]
    fn wilson_reference_values() {
        let a = wilson_lower_ppm(32, 32);
        assert!(within(a, 951_190, 500), "(32,32) -> {a}");
        let b = wilson_lower_ppm(2, 47);
        assert!(within(b, 17_800, 1_500), "(2,47) -> {b}");
        let c = wilson_lower_ppm(30, 300);
        assert!(within(c, 79_900, 1_500), "(30,300) -> {c}");
        let d = wilson_lower_ppm(10, 10);
        assert!(within(d, 858_900, 1_000), "(10,10) -> {d}");
        assert_eq!(wilson_lower_ppm(0, 0), 0);
    }

    #[test]
    fn ring_expires_old_buckets() {
        let t0 = Instant::now();
        let mut ring = LossRing::new(t0);
        ring.record(t0, 10, 4);
        assert_eq!(ring.counts(t0 + Duration::from_secs(31), 30), (0, 0));
        assert_eq!(ring.counts(t0 + Duration::from_secs(29), 30), (10, 4));
        // lost is clamped to sent; sent == 0 is a no-op.
        ring.record(t0, 0, 5);
        ring.record(t0, 2, 9);
        assert_eq!(ring.counts(t0, 30), (12, 6));
        // A reused slot starts clean.
        ring.record(t0 + Duration::from_secs(60), 1, 0);
        assert_eq!(ring.counts(t0 + Duration::from_secs(60), 60), (1, 0));
    }

    #[test]
    fn short_window_rises_fast_long_window_decays_slowly() {
        let t0 = Instant::now();
        let mut native = LossRing::new(t0);
        let probe = LossRing::new(t0);
        let data = LossRing::new(t0);
        native.record(t0, 100, 100);
        native.record(t0 + Duration::from_secs(1), 100, 100);

        let at = |s: u64| t0 + Duration::from_secs(s);
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, at(3));
        assert!(r.loss_ppm >= 900_000, "rise {}", r.loss_ppm);

        for s in 2..=10 {
            native.record(at(s), 100, 0);
        }
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, at(10));
        // The short window (secs 6..=10) is clean but the 30 s window keeps loss.
        let (short_sent, short_lost) = native.counts(at(10), 5);
        assert!(short_sent >= 20 && short_lost == 0);
        assert!(r.loss_ppm > 0, "decay {}", r.loss_ppm);

        for s in 11..=40 {
            native.record(at(s), 100, 0);
        }
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, at(40));
        assert_eq!(r.loss_ppm, 0);
        assert!(r.has_evidence);
    }

    #[test]
    fn evaluate_respects_floors() {
        let t0 = Instant::now();
        let probe = LossRing::new(t0);
        let data = LossRing::new(t0);
        let empty = LossRing::new(t0);

        // Native: short window floor 20, long window floor 32.
        let mut native = LossRing::new(t0);
        native.record(t0, 19, 19);
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, t0);
        assert_eq!(r, RouteLoss::default());
        native.record(t0, 1, 1);
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, t0);
        assert!(r.has_evidence && r.loss_ppm > 0, "{r:?}");
        // Aged out of the short window: 31 misses the long floor, 32 meets it.
        let later = t0 + Duration::from_secs(10);
        let mut native = LossRing::new(t0);
        native.record(t0, 31, 31);
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, later);
        assert_eq!(r, RouteLoss::default());
        native.record(t0, 1, 1);
        let r = evaluate(TransportKind::Tcp, &native, &probe, &data, later);
        assert!(r.loss_ppm >= 940_000 && r.has_evidence, "{r:?}");

        // Data health: short window floor 10, long window floor 16.
        let mut data = LossRing::new(t0);
        data.record(t0, 9, 9);
        let r = evaluate(TransportKind::Tcp, &empty, &empty, &data, t0);
        assert_eq!(r, RouteLoss::default());
        data.record(t0, 1, 1);
        let r = evaluate(TransportKind::Tcp, &empty, &empty, &data, t0);
        assert!(r.loss_ppm > 0 && r.has_evidence, "{r:?}");
        // Aged out of the short window, 15 samples miss the long floor of 16.
        let later = t0 + Duration::from_secs(10);
        let mut data = LossRing::new(t0);
        data.record(t0, 15, 15);
        let r = evaluate(TransportKind::Tcp, &empty, &empty, &data, later);
        assert_eq!(r, RouteLoss::default());
        data.record(t0, 1, 1);
        let r = evaluate(TransportKind::Tcp, &empty, &empty, &data, later);
        assert!(r.loss_ppm > 0 && r.has_evidence, "{r:?}");

        // Probe: 30 s window needs 8, the 60 s fallback needs 5.
        let mut probe = LossRing::new(t0);
        probe.record(t0, 4, 4);
        let r = evaluate(TransportKind::Udp, &empty, &probe, &empty, t0);
        assert_eq!(r, RouteLoss::default());
        probe.record(t0, 1, 1);
        let r = evaluate(TransportKind::Udp, &empty, &probe, &empty, t0);
        assert!(r.has_evidence, "{r:?}");
        // 5 probes aged beyond 30 s but inside 60 s still count via fallback.
        let r = evaluate(
            TransportKind::Udp,
            &empty,
            &probe,
            &empty,
            t0 + Duration::from_secs(40),
        );
        assert!(r.has_evidence && r.loss_ppm > 0, "{r:?}");
    }

    #[test]
    fn stream_vs_udp_probe_weight() {
        let t0 = Instant::now();
        let empty = LossRing::new(t0);
        let mut probe = LossRing::new(t0);
        probe.record(t0, 10, 10);
        let tcp = evaluate(TransportKind::Tcp, &empty, &probe, &empty, t0);
        let quic = evaluate(TransportKind::Quic, &empty, &probe, &empty, t0);
        let udp = evaluate(TransportKind::Udp, &empty, &probe, &empty, t0);
        assert!((400_000..=440_000).contains(&tcp.loss_ppm), "{tcp:?}");
        assert_eq!(tcp, quic);
        assert!(udp.loss_ppm >= 850_000, "{udp:?}");
        assert!(udp.loss_ppm <= 1_000_000);
    }
}
