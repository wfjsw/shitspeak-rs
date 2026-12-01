//! Hello v2 liveness: pure timers and the per-peer link clock.
//!
//! Nothing in this module touches sockets, locks or the transport. Every
//! time-dependent method takes `now: Instant` so tests never sleep. The
//! monitor (`monitor.rs`) owns one [`LinkClock`] per neighbor and feeds it.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tracing::warn;

use shitspeak_core::NodeIdentifier;

use super::super::config::OverlayConfig;
use super::super::link_metrics::{HelloSuppressReason, LinkMode, PeerProto};
use super::monitor::CLOCK_OFFSET_MAX_AGE;

/// Bit 0 of Hello/HelloAck `caps`: the sender speaks Hello v2.
pub(crate) const CAP_V2: u32 = 1;

const MIN_FAST_INTERVAL: Duration = Duration::from_millis(50);
const STABLE_INTERVAL_CAP: Duration = Duration::from_secs(3);
/// N_tol in invariant I1: tolerated consecutive missed clock exchanges.
const TOLERATED_MISSED_CLOCK_EXCHANGES: u32 = 2;
const CLOCK_MARGIN: Duration = Duration::from_secs(1);
const UNKNOWN_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(1);
const CLEAN_EXCHANGES_TO_STABLE: u32 = 6;
const COMPLETED_EXCHANGES_TO_STABLE: u32 = 2;
const RTT_WINDOW: usize = 8;
const RTT_SPIKE_FACTOR: u32 = 3;
const RTT_SPIKE_MARGIN: Duration = Duration::from_millis(50);

/// I_fast = max(H/4, 50 ms).
pub(crate) fn fast_interval(h: Duration) -> Duration {
    (h / 4).max(MIN_FAST_INTERVAL)
}

/// I_stable = max(H, min(3H, 3D/4, 3 s)).
pub(crate) fn stable_interval(h: Duration, d: Duration) -> Duration {
    let cap = (h * 3).min(d * 3 / 4).min(STABLE_INTERVAL_CAP);
    h.max(cap)
}

/// k = ceil(D/H), at least 1 (same window count as `missed_hello_window_threshold`).
fn missed_windows(h: Duration, d: Duration) -> u32 {
    if h.is_zero() {
        return 1;
    }
    let k = d.as_nanos().div_ceil(h.as_nanos()).max(1);
    u32::try_from(k).unwrap_or(u32::MAX)
}

/// Legacy detection bound D + (k-1)H.
pub(crate) fn legacy_dead_after(h: Duration, d: Duration) -> Duration {
    d + h * (missed_windows(h, d) - 1)
}

/// Timers for one monitor, derived from H and D. `None` means legacy only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LinkProfile {
    hello_interval: Duration,
    hello_dead_interval: Duration,
    i_fast: Duration,
    i_degraded: Duration,
    i_stable: Duration,
}

impl LinkProfile {
    /// Profile for `cfg`, or `None` (legacy behaviour) when `hello_v2_enabled`
    /// is off, when D < 2H, or when an invariant I1..I5 does not hold.
    pub(crate) fn for_config(cfg: &OverlayConfig) -> Option<Self> {
        if !cfg.hello_v2_enabled() {
            return None;
        }
        match Self::from_timers(cfg.hello_interval(), cfg.hello_dead_interval()) {
            Ok(profile) => Some(profile),
            Err(reason) => {
                warn!(
                    reason,
                    hello_interval_ms = cfg.hello_interval().as_millis() as u64,
                    hello_dead_interval_ms = cfg.hello_dead_interval().as_millis() as u64,
                    "hello v2 timers invalid for this config; using legacy hello liveness"
                );
                None
            }
        }
    }

    pub(crate) fn from_timers(h: Duration, d: Duration) -> Result<Self, &'static str> {
        if h.is_zero() {
            return Err("hello interval is zero");
        }
        if d < h * 2 {
            return Err("hello dead interval is below twice the hello interval");
        }
        let profile = Self {
            hello_interval: h,
            hello_dead_interval: d,
            i_fast: fast_interval(h),
            i_degraded: h,
            i_stable: stable_interval(h, d),
        };
        let stable = profile.i_stable;
        let legacy = profile.legacy_dead_after();
        // I1: a stable clock sample must survive N_tol missed exchanges plus margin.
        if stable * (TOLERATED_MISSED_CLOCK_EXCHANGES + 1) + CLOCK_MARGIN > CLOCK_OFFSET_MAX_AGE {
            return Err("I1 violated: stable interval too long for clock offset max age");
        }
        // I2: stable interval is at most 3D/4.
        if stable * 4 > d * 3 {
            return Err("I2 violated: stable interval above 3D/4");
        }
        // I3: a stable link is never declared dead later than legacy.
        if stable + d > legacy {
            return Err("I3 violated: stable dead_after above legacy bound");
        }
        // I4: a degraded link is declared dead strictly earlier than legacy.
        if d >= legacy {
            return Err("I4 violated: degraded dead_after not below legacy bound");
        }
        // I5: a stable link is declared dead within 10 s.
        if stable + d >= CLOCK_OFFSET_MAX_AGE {
            return Err("I5 violated: stable dead_after not below 10 s");
        }
        Ok(profile)
    }

    /// Unused by the hello path (the ticker reads `i_fast` or `H` directly).
    #[allow(dead_code)]
    pub(crate) fn hello_interval(&self) -> Duration {
        self.hello_interval
    }

    pub(crate) fn hello_dead_interval(&self) -> Duration {
        self.hello_dead_interval
    }

    pub(crate) fn i_fast(&self) -> Duration {
        self.i_fast
    }

    pub(crate) fn i_degraded(&self) -> Duration {
        self.i_degraded
    }

    pub(crate) fn i_stable(&self) -> Duration {
        self.i_stable
    }

    pub(crate) fn legacy_dead_after(&self) -> Duration {
        legacy_dead_after(self.hello_interval, self.hello_dead_interval)
    }

    /// Periodic exchange cadence of a V2 link in `mode`.
    pub(crate) fn cadence(&self, mode: LinkMode) -> Duration {
        match mode {
            LinkMode::New => self.i_fast,
            LinkMode::Degraded => self.i_degraded,
            LinkMode::Stable => self.i_stable,
        }
    }

    /// Silence after which a V2 link in `mode` is declared dead.
    pub(crate) fn dead_after(&self, mode: LinkMode) -> Duration {
        match mode {
            LinkMode::Stable => self.i_stable + self.hello_dead_interval,
            LinkMode::New | LinkMode::Degraded => self.hello_dead_interval,
        }
    }

    /// Silence after which a V2 link enters the suspect overlay.
    pub(crate) fn suspect_after(&self, mode: LinkMode) -> Duration {
        self.cadence(mode) + self.i_fast * 2
    }

    /// Exchange timeout T_x = max(H/2, min(3*srtt, D/2)); 1 s without an srtt.
    pub(crate) fn exchange_timeout(&self, srtt: Option<Duration>) -> Duration {
        match srtt {
            None => UNKNOWN_EXCHANGE_TIMEOUT,
            Some(srtt) => {
                (self.hello_interval / 2).max((srtt * 3).min(self.hello_dead_interval / 2))
            }
        }
    }

    /// Responder's expected gap: the peer's advertised hint, never above our
    /// own stable interval. A zero (absent) hint counts as the stable interval.
    pub(crate) fn responder_gap(&self, peer_hint_ms: u32) -> Duration {
        if peer_hint_ms == 0 {
            return self.i_stable;
        }
        Duration::from_millis(u64::from(peer_hint_ms)).min(self.i_stable)
    }
}

/// Timing inputs for one monitor's [`LinkClock`]s.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkTiming {
    profile: Option<LinkProfile>,
    hello_interval: Duration,
    hello_dead_interval: Duration,
    legacy_dead_after: Duration,
}

impl LinkTiming {
    pub(crate) fn new(
        profile: Option<LinkProfile>,
        hello_interval: Duration,
        hello_dead_interval: Duration,
        legacy_dead_after: Duration,
    ) -> Self {
        Self {
            profile,
            hello_interval,
            hello_dead_interval,
            legacy_dead_after,
        }
    }

    pub(crate) fn profile(&self) -> Option<LinkProfile> {
        self.profile
    }

    pub(crate) fn hello_interval(&self) -> Duration {
        self.hello_interval
    }

    pub(crate) fn hello_dead_interval(&self) -> Duration {
        self.hello_dead_interval
    }

    pub(crate) fn legacy_dead_after(&self) -> Duration {
        self.legacy_dead_after
    }
}

/// What the periodic tick should do for one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Due {
    /// Not due yet.
    Wait,
    /// Send the periodic exchange Hello now.
    Periodic,
    /// Send a fast suspect probe now (in-flight limit waived).
    Probe,
    /// Periodic exchange is due but must not be sent.
    Suppressed(HelloSuppressReason),
}

/// Per-peer link state: mode, protocol, proof-of-life times and exchange
/// bookkeeping. All time input is explicit.
#[derive(Debug)]
pub(crate) struct LinkClock {
    timing: LinkTiming,
    mode: LinkMode,
    mode_since: Option<Instant>,
    proto: PeerProto,
    /// The link is up: set by [`LinkClock::start`], cleared by [`LinkClock::reset`].
    up: bool,
    /// Mutual clock readiness, set by the monitor from the clock estimates.
    ready: bool,
    /// The peer's last advertised `next_hello_hint_ms` (0 = none).
    peer_hint_ms: u32,
    /// The last tick ran this end as the passive side (it does not initiate).
    responder: bool,
    last_hello_proof: Option<Instant>,
    last_passive_proof: Option<Instant>,
    last_initiated: Option<Instant>,
    last_probe: Option<Instant>,
    /// When the current exchange window's suppression was reported.
    last_suppressed: Option<Instant>,
    /// A suspect episode started and no Hello-class proof has ended it yet.
    episode_open: bool,
    clean_streak: u32,
    completed: u32,
    srtt: Option<Duration>,
    rtt_window: VecDeque<Duration>,
}

impl LinkClock {
    /// A down link: no proof yet. Call [`LinkClock::start`] when it comes up.
    pub(crate) fn new(timing: LinkTiming) -> Self {
        Self {
            timing,
            mode: LinkMode::New,
            mode_since: None,
            proto: PeerProto::Unknown,
            up: false,
            ready: false,
            peer_hint_ms: 0,
            responder: false,
            last_hello_proof: None,
            last_passive_proof: None,
            last_initiated: None,
            last_probe: None,
            last_suppressed: None,
            episode_open: false,
            clean_streak: 0,
            completed: 0,
            srtt: None,
            rtt_window: VecDeque::new(),
        }
    }

    /// Link up (or boot-epoch change): mode New, protocol Unknown, proof at `now`.
    /// Call before `set_proto`/`note_*` for the same Hello.
    pub(crate) fn start(&mut self, now: Instant) {
        *self = Self {
            last_hello_proof: Some(now),
            mode_since: Some(now),
            up: true,
            ..Self::new(self.timing)
        };
    }

    /// Link down: back to the idle state. The last Hello-class proof time is
    /// kept so the monitor can purge long-silent peers.
    pub(crate) fn reset(&mut self) {
        *self = Self {
            last_hello_proof: self.last_hello_proof,
            ..Self::new(self.timing)
        };
    }

    pub(crate) fn mode(&self) -> LinkMode {
        self.mode
    }

    pub(crate) fn proto(&self) -> PeerProto {
        self.proto
    }

    pub(crate) fn last_hello_proof(&self) -> Option<Instant> {
        self.last_hello_proof
    }

    pub(crate) fn set_proto(&mut self, proto: PeerProto) {
        self.proto = proto;
    }

    pub(crate) fn set_mutual_ready(&mut self, ready: bool) {
        self.ready = ready;
    }

    /// Record the `next_hello_hint_ms` of the peer's latest Hello (0 = none).
    pub(crate) fn set_peer_hint(&mut self, hint_ms: u32) {
        self.peer_hint_ms = hint_ms;
    }

    fn v2(&self) -> bool {
        self.timing.profile().is_some() && self.proto == PeerProto::V2
    }

    /// Whether the peer is proven V2 and this node runs the V2 timers for it.
    pub(crate) fn is_v2(&self) -> bool {
        self.v2()
    }

    /// Current periodic cadence for this peer. A peer whose link is not up is
    /// helloed every H, like the legacy ticker.
    pub(crate) fn cadence(&self) -> Duration {
        match self.timing.profile() {
            None => self.timing.hello_interval(),
            Some(_) if !self.up => self.timing.hello_interval(),
            Some(p) => match self.proto {
                PeerProto::V2 => p.cadence(self.mode),
                PeerProto::Legacy => p.i_stable(),
                PeerProto::Unknown => p.i_fast(),
            },
        }
    }

    /// `next_hello_hint_ms` we advertise: the cadence in milliseconds.
    pub(crate) fn hint_ms(&self) -> u32 {
        u32::try_from(self.cadence().as_millis()).unwrap_or(u32::MAX)
    }

    /// Dead threshold for this peer: mode based for V2, legacy otherwise.
    pub(crate) fn dead_after(&self) -> Duration {
        match self.timing.profile() {
            Some(p) if self.proto == PeerProto::V2 => p.dead_after(self.mode),
            _ => self.timing.legacy_dead_after(),
        }
    }

    /// Latest proof of life: the newer of the Hello-class proof and the passive
    /// overlay-frame proof. Passive proof counts for every peer while Hello v2 is
    /// on; with v2 off (no profile) the legacy clock is Hello-class only.
    fn proof_at(&self) -> Option<Instant> {
        let hello = self.last_hello_proof?;
        if self.timing.profile().is_none() {
            return Some(hello);
        }
        Some(match self.last_passive_proof {
            Some(passive) if passive > hello => passive,
            _ => hello,
        })
    }

    pub(crate) fn proof_age(&self, now: Instant) -> Option<Duration> {
        self.proof_at().map(|at| now.saturating_duration_since(at))
    }

    /// Silence after which this V2 link enters the suspect overlay. The
    /// initiator expects proof at its own cadence. The passive side expects the
    /// peer's Hellos: the peer's hint may widen its window up to I_stable, but
    /// never narrows it below its own cadence (a hint is stale-low right after
    /// the peer slows down, e.g. New -> Stable).
    fn suspect_after(&self, p: LinkProfile) -> Duration {
        if self.responder && self.peer_hint_ms != 0 {
            let gap = p.cadence(self.mode).max(p.responder_gap(self.peer_hint_ms));
            gap + p.i_fast() * 2
        } else {
            p.suspect_after(self.mode)
        }
    }

    pub(crate) fn is_suspect(&self, now: Instant) -> bool {
        let Some(p) = self.timing.profile() else {
            return false;
        };
        if !self.v2() {
            return false;
        }
        self.proof_age(now)
            .is_some_and(|age| age >= self.suspect_after(p))
    }

    /// Hello-class silence alone would make this link suspect, but passive
    /// proof keeps it out: the suspect probe is skipped thanks to passive proof.
    fn passive_covers_suspect(&self, now: Instant) -> bool {
        let Some(p) = self.timing.profile() else {
            return false;
        };
        if !self.v2() || self.is_suspect(now) {
            return false;
        }
        self.last_hello_proof
            .is_some_and(|at| now.saturating_duration_since(at) >= self.suspect_after(p))
    }

    pub(crate) fn is_dead(&self, now: Instant) -> bool {
        self.proof_age(now)
            .is_none_or(|age| age >= self.dead_after())
    }

    /// Window after which an unmatched outbound Hello counts as lost. V2 peers
    /// use T_x; everything else keeps the legacy dead window.
    pub(crate) fn exchange_timeout(&self) -> Duration {
        match self.timing.profile() {
            Some(p) if self.v2() => p.exchange_timeout(self.srtt),
            _ => self.timing.hello_dead_interval(),
        }
    }

    /// Whether this node runs the periodic exchange toward `peer_id`. With a
    /// V2 peer the lower id runs it, and the higher id only in mode New. Unknown
    /// and legacy peers are always initiated by us.
    pub(crate) fn initiates(&self, self_id: NodeIdentifier, peer_id: NodeIdentifier) -> bool {
        if self.timing.profile().is_none() {
            return true;
        }
        match self.proto {
            PeerProto::V2 => self_id < peer_id || self.mode == LinkMode::New,
            PeerProto::Unknown | PeerProto::Legacy => true,
        }
    }

    /// A Hello or HelloAck arrived. Ends a suspect episode; if one was active,
    /// forces Degraded.
    pub(crate) fn on_hello_class_proof(&mut self, now: Instant) {
        let was_suspect = self.is_suspect(now);
        self.last_hello_proof = Some(now);
        self.episode_open = false;
        if was_suspect {
            self.degrade(now);
        }
    }

    /// Overlay frame from the peer (passive proof). Never changes the mode.
    pub(crate) fn on_passive_proof(&mut self, now: Instant) {
        self.last_passive_proof = Some(self.last_passive_proof.map_or(now, |p| p.max(now)));
    }

    /// An outbound exchange timed out. Stable degrades; the clean streak resets.
    pub(crate) fn on_exchange_timeout(&mut self, now: Instant) {
        if !self.v2() {
            return;
        }
        self.clean_streak = 0;
        if self.mode == LinkMode::Stable {
            self.degrade(now);
        }
    }

    /// A matched exchange completed with RTT `rtt`. It counts as a Hello-class
    /// proof. Stable moves to Degraded on an RTT spike (over 3x the minimum of
    /// the last 8 and over min + 50 ms). Degraded returns to Stable after 6
    /// clean exchanges in a row with no open suspect episode. New becomes Stable
    /// after 2 completed exchanges while mutually ready.
    pub(crate) fn on_exchange_completed(&mut self, now: Instant, rtt: Duration) {
        self.on_hello_class_proof(now);
        self.completed = self.completed.saturating_add(1);
        if !self.v2() {
            return;
        }
        let window_min = self.rtt_window.iter().min().copied();
        let spiked = self.mode == LinkMode::Stable
            && window_min
                .is_some_and(|min| rtt > min * RTT_SPIKE_FACTOR && rtt > min + RTT_SPIKE_MARGIN);
        let clean = rtt <= self.exchange_timeout();
        self.srtt = Some(match self.srtt {
            None => rtt,
            Some(srtt) => (srtt * 7 + rtt) / 8,
        });
        self.rtt_window.push_back(rtt);
        if self.rtt_window.len() > RTT_WINDOW {
            self.rtt_window.pop_front();
        }
        if spiked {
            self.degrade(now);
        } else if clean {
            self.clean_streak = self.clean_streak.saturating_add(1);
        } else {
            self.clean_streak = 0;
        }
        match self.mode {
            LinkMode::New => {
                if self.completed >= COMPLETED_EXCHANGES_TO_STABLE && self.ready {
                    self.set_mode(LinkMode::Stable, now);
                }
            }
            LinkMode::Degraded => {
                if self.clean_streak >= CLEAN_EXCHANGES_TO_STABLE && !self.episode_open {
                    self.set_mode(LinkMode::Stable, now);
                }
            }
            LinkMode::Stable => {}
        }
    }

    /// Decide what the periodic tick does for this peer at `now`.
    ///
    /// `initiates`: this node runs the periodic exchange (see [`Self::initiates`]).
    /// `in_flight`: an outbound Hello to this peer is unacknowledged. It only
    /// suppresses until I_stable has passed since the last initiation, and never
    /// for a peer whose link is not up.
    ///
    /// `Suppressed` is returned at most once per exchange window (one cadence);
    /// the other ticks of that window return `Wait`.
    pub(crate) fn due(&mut self, now: Instant, initiates: bool, in_flight: bool) -> Due {
        self.responder = !initiates;
        self.leave_new_by_time(now);
        if let Some(p) = self.timing.profile() {
            if self.is_suspect(now) {
                if !self.episode_open {
                    self.episode_open = true;
                    if self.mode == LinkMode::Stable {
                        self.degrade(now);
                    }
                }
                let probe_due = self
                    .last_probe
                    .is_none_or(|at| now.saturating_duration_since(at) >= p.i_fast());
                if !probe_due {
                    return Due::Wait;
                }
                self.last_probe = Some(now);
                self.last_initiated = Some(now);
                self.last_suppressed = None;
                return Due::Probe;
            }
        }
        let passive_cover = self.passive_covers_suspect(now);
        if let Some(last) = self.last_initiated {
            if now.saturating_duration_since(last) < self.cadence() {
                if passive_cover {
                    return self.suppressed(now, HelloSuppressReason::PassiveProof);
                }
                return Due::Wait;
            }
        }
        if !initiates {
            let reason = if passive_cover {
                HelloSuppressReason::PassiveProof
            } else {
                HelloSuppressReason::PeerInitiates
            };
            return self.suppressed(now, reason);
        }
        if in_flight && self.up {
            if let (Some(p), Some(last)) = (self.timing.profile(), self.last_initiated) {
                if now.saturating_duration_since(last) < p.i_stable() {
                    return self.suppressed(now, HelloSuppressReason::InFlight);
                }
            }
        }
        self.last_initiated = Some(now);
        self.last_suppressed = None;
        Due::Periodic
    }

    /// A Hello is not sent for `reason`. Reported once per exchange window
    /// (one cadence); later ticks inside the window return `Wait`.
    fn suppressed(&mut self, now: Instant, reason: HelloSuppressReason) -> Due {
        let cadence = self.cadence();
        if self
            .last_suppressed
            .is_some_and(|at| now.saturating_duration_since(at) < cadence)
        {
            return Due::Wait;
        }
        self.last_suppressed = Some(now);
        Due::Suppressed(reason)
    }

    fn leave_new_by_time(&mut self, now: Instant) {
        let Some(p) = self.timing.profile() else {
            return;
        };
        if !self.v2() || self.mode != LinkMode::New {
            return;
        }
        if let Some(since) = self.mode_since {
            if now.saturating_duration_since(since) >= p.hello_dead_interval() {
                self.set_mode(LinkMode::Stable, now);
            }
        }
    }

    fn set_mode(&mut self, mode: LinkMode, now: Instant) {
        self.mode = mode;
        self.mode_since = Some(now);
        self.clean_streak = 0;
    }

    fn degrade(&mut self, now: Instant) {
        if self.mode == LinkMode::Degraded {
            self.clean_streak = 0;
        } else {
            self.set_mode(LinkMode::Degraded, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    fn s(v: u64) -> Duration {
        Duration::from_secs(v)
    }

    fn cfg(h: Duration, d: Duration) -> OverlayConfig {
        OverlayConfig::new(Vec::new())
            .with_hello_interval(h)
            .with_hello_dead_interval(d)
    }

    fn timing(h: Duration, d: Duration) -> LinkTiming {
        LinkTiming::new(
            LinkProfile::from_timers(h, d).ok(),
            h,
            d,
            legacy_dead_after(h, d),
        )
    }

    fn v2_clock(h: Duration, d: Duration, t0: Instant) -> LinkClock {
        let mut clock = LinkClock::new(timing(h, d));
        clock.start(t0);
        clock.set_proto(PeerProto::V2);
        clock
    }

    fn profile_1s_4s() -> LinkProfile {
        LinkProfile::for_config(&cfg(s(1), s(4))).expect("1 s / 4 s profile")
    }

    #[test]
    fn profile_defaults_at_one_second_and_four_seconds() {
        let p = profile_1s_4s();
        assert_eq!(p.i_fast(), ms(250));
        assert_eq!(p.i_degraded(), s(1));
        assert_eq!(p.i_stable(), s(3));
        assert_eq!(p.legacy_dead_after(), s(7));
        assert_eq!(p.dead_after(LinkMode::New), s(4));
        assert_eq!(p.dead_after(LinkMode::Degraded), s(4));
        assert_eq!(p.dead_after(LinkMode::Stable), s(7));
    }

    #[test]
    fn profile_defaults_at_test_cluster_timers() {
        let p = LinkProfile::for_config(&cfg(ms(200), ms(800))).expect("200/800 profile");
        assert_eq!(p.i_fast(), ms(50));
        assert_eq!(p.i_degraded(), ms(200));
        assert_eq!(p.i_stable(), ms(600));
        assert_eq!(p.legacy_dead_after(), ms(1400));
        assert_eq!(p.dead_after(LinkMode::New), ms(800));
        assert_eq!(p.dead_after(LinkMode::Stable), ms(1400));
    }

    #[test]
    fn invariants_i1_to_i5_hold_at_both_sizes() {
        for (h, d) in [(s(1), s(4)), (ms(200), ms(800))] {
            let p = LinkProfile::for_config(&cfg(h, d)).expect("profile");
            let stable = p.i_stable();
            let legacy = p.legacy_dead_after();
            // I1
            assert!(stable * 3 + s(1) <= s(10), "I1 at {h:?}/{d:?}");
            // I2
            assert!(stable <= d * 3 / 4, "I2 at {h:?}/{d:?}");
            // I3
            assert!(stable + d <= legacy, "I3 at {h:?}/{d:?}");
            // I4
            assert!(d < legacy, "I4 at {h:?}/{d:?}");
            // I5
            assert!(stable + d < s(10), "I5 at {h:?}/{d:?}");
        }
    }

    #[test]
    fn disabled_when_dead_interval_below_twice_hello() {
        assert!(LinkProfile::for_config(&cfg(s(1), ms(1500))).is_none());
        assert!(LinkProfile::from_timers(s(1), ms(1500)).is_err());
    }

    #[test]
    fn disabled_by_hello_v2_switch() {
        let off = cfg(s(1), s(4)).with_hello_v2_enabled(false);
        assert!(LinkProfile::for_config(&off).is_none());
    }

    #[test]
    fn stable_to_degraded_on_timeout_and_back_after_six_clean() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.set_mutual_ready(true);
        clock.on_exchange_completed(t0 + ms(250), ms(10));
        assert_eq!(clock.mode(), LinkMode::New);
        clock.on_exchange_completed(t0 + ms(500), ms(10));
        assert_eq!(clock.mode(), LinkMode::Stable);

        clock.on_exchange_timeout(t0 + ms(1500));
        assert_eq!(clock.mode(), LinkMode::Degraded);

        for i in 1..=5 {
            clock.on_exchange_completed(t0 + ms(1500 + 250 * i), ms(10));
            assert_eq!(
                clock.mode(),
                LinkMode::Degraded,
                "after {i} clean exchanges"
            );
        }
        clock.on_exchange_completed(t0 + ms(3000), ms(10));
        assert_eq!(clock.mode(), LinkMode::Stable);
    }

    #[test]
    fn rtt_spike_degrades_stable() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.set_mutual_ready(true);
        clock.on_exchange_completed(t0 + ms(250), ms(10));
        clock.on_exchange_completed(t0 + ms(500), ms(10));
        clock.on_exchange_completed(t0 + ms(750), ms(10));
        assert_eq!(clock.mode(), LinkMode::Stable);
        clock.on_exchange_completed(t0 + ms(1000), ms(100));
        assert_eq!(clock.mode(), LinkMode::Degraded);
    }

    #[test]
    fn suspect_probes_cancelled_by_passive_proof() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        // New: suspect after cadence(250 ms) + 2*I_fast(250 ms) = 750 ms.
        let now = t0 + ms(800);
        assert!(clock.is_suspect(now));
        assert_eq!(clock.due(now, true, false), Due::Probe);

        let later = now + ms(50);
        clock.on_passive_proof(later);
        assert!(!clock.is_suspect(later + ms(10)));
        assert_ne!(clock.due(later + ms(10), true, false), Due::Probe);
    }

    #[test]
    fn responder_skips_periodic_but_probes_when_suspect() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.on_hello_class_proof(t0 + ms(200));

        let t1 = t0 + ms(300);
        assert!(!clock.is_suspect(t1));
        assert_eq!(
            clock.due(t1, false, false),
            Due::Suppressed(HelloSuppressReason::PeerInitiates)
        );

        let t2 = t0 + ms(1200);
        assert!(clock.is_suspect(t2));
        assert_eq!(clock.due(t2, false, false), Due::Probe);
    }

    #[test]
    fn degraded_and_stable_dead_after_follow_the_profile() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Degraded;
        assert_eq!(clock.dead_after(), s(4));
        clock.mode = LinkMode::Stable;
        assert_eq!(clock.dead_after(), s(7));
        clock.mode = LinkMode::New;
        assert_eq!(clock.dead_after(), s(4));
    }

    #[test]
    fn legacy_peer_initiates_regardless_of_id() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Stable;

        clock.set_proto(PeerProto::Legacy);
        assert!(clock.initiates(9, 2));
        clock.set_proto(PeerProto::Unknown);
        assert!(clock.initiates(9, 2));

        clock.set_proto(PeerProto::V2);
        assert!(!clock.initiates(9, 2), "higher id defers to lower id");
        assert!(clock.initiates(2, 9), "lower id runs the periodic exchange");
        clock.mode = LinkMode::New;
        assert!(clock.initiates(9, 2), "New always initiates");
    }

    #[test]
    fn suppression_never_defers_an_exchange_past_i_stable() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Degraded; // cadence 1 s, I_stable 3 s
        assert_eq!(clock.due(t0, true, true), Due::Periodic);

        for step in 1..=12u64 {
            let now = t0 + ms(250 * step);
            clock.on_passive_proof(now); // keep the link out of suspect
            let got = clock.due(now, true, true);
            let elapsed = ms(250 * step);
            // The in-flight suppression is reported once per exchange window
            // (cadence 1 s); the other ticks of the window wait.
            let expected = if elapsed < s(1) {
                Due::Wait
            } else if elapsed < s(3) {
                if elapsed == s(1) || elapsed == s(2) {
                    Due::Suppressed(HelloSuppressReason::InFlight)
                } else {
                    Due::Wait
                }
            } else {
                Due::Periodic
            };
            assert_eq!(got, expected, "at {elapsed:?}");
        }
    }

    #[test]
    fn hint_is_capped_to_local_stable_interval() {
        let p = profile_1s_4s();
        assert_eq!(p.responder_gap(60_000), s(3));
        assert_eq!(p.responder_gap(500), ms(500));
        assert_eq!(p.responder_gap(0), s(3));
    }

    #[test]
    fn legacy_clock_dies_at_d_plus_k_minus_one_h_and_ignores_passive() {
        let t0 = Instant::now();
        let mut clock = LinkClock::new(LinkTiming::new(None, s(1), s(4), s(7)));
        clock.start(t0);
        assert!(!clock.is_dead(t0 + ms(6900)));
        clock.on_passive_proof(t0 + ms(6950));
        assert!(clock.is_dead(t0 + s(7)));
    }

    #[test]
    fn legacy_peer_uses_legacy_dead_after_on_v2_node() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.set_proto(PeerProto::Legacy);
        assert_eq!(clock.dead_after(), s(7));
        assert_eq!(clock.cadence(), s(3));
    }

    /// H4 regression: a peer whose link is not up (never came up, or went down)
    /// is helloed every H like the legacy ticker, and a stale unmatched Hello
    /// does not hold the next one back until I_stable.
    #[test]
    fn down_peer_is_helloed_every_h_even_with_a_hello_in_flight() {
        let t0 = Instant::now();
        let mut clock = LinkClock::new(timing(s(1), s(4)));
        let mut sends = Vec::new();
        for step in 0..=20u64 {
            let now_ms = 250 * step;
            if matches!(
                clock.due(t0 + ms(now_ms), true, step > 0),
                Due::Periodic | Due::Probe
            ) {
                sends.push(now_ms);
            }
        }
        assert_eq!(sends, vec![0, 1000, 2000, 3000, 4000, 5000]);
    }

    /// H4 regression: a skipped exchange is reported once per exchange window,
    /// not once per I_fast tick.
    #[test]
    fn responder_suppression_is_reported_once_per_exchange_window() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Stable; // cadence 3 s
        let mut suppressed = 0;
        for step in 1..=48u64 {
            let now = t0 + ms(250 * step);
            if step % 12 == 0 {
                // The initiator's Hello every 3 s.
                clock.on_hello_class_proof(now);
            }
            if let Due::Suppressed(_) = clock.due(now, false, false) {
                suppressed += 1;
            }
        }
        // 12 s at a 3 s cadence: four exchange windows, one report each.
        assert!(
            (1..=5).contains(&suppressed),
            "{suppressed} suppression reports in 12 s at a 3 s cadence"
        );
    }

    /// H6 regression: a probe that is not sent because passive proof keeps the
    /// link out of suspect is reported as `passive_proof`.
    #[test]
    fn hello_skipped_because_passive_proof_covers_the_gap_is_reported() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Stable; // Hello-class suspect after 3.5 s
        let mut reasons = Vec::new();
        for step in 1..=28u64 {
            let now = t0 + ms(250 * step);
            clock.on_passive_proof(now);
            match clock.due(now, false, false) {
                Due::Probe => panic!("probe at step {step} although passive proof covers the gap"),
                Due::Suppressed(reason) => reasons.push(reason),
                Due::Wait | Due::Periodic => {}
            }
        }
        assert!(
            reasons.contains(&HelloSuppressReason::PassiveProof),
            "no passive_proof suppression in 7 s of Hello silence with data: {reasons:?}"
        );
    }

    /// One end of the two-clock link model.
    struct SimNode {
        id: NodeIdentifier,
        peer: NodeIdentifier,
        clock: LinkClock,
        /// Unmatched outbound Hellos: (nonce, sent at ms).
        pending: Vec<(u64, u64)>,
        probes: u32,
        sent_after_60s: u32,
        ever_degraded: bool,
        died: bool,
    }

    enum SimEvent {
        Hello { to: usize, nonce: u64, hint_ms: u32 },
        Ack { to: usize, nonce: u64 },
        Confirm { to: usize },
    }

    /// Monitor wiring for a received Hello (`record_hello` + `note_peer_hint`).
    fn sim_on_hello(clock: &mut LinkClock, at: Instant, hint_ms: u32) {
        clock.on_hello_class_proof(at);
        clock.set_peer_hint(hint_ms);
    }

    /// Monitor wiring for a matched Confirm (`record_hello_confirm`): it
    /// completes the responder's side of the exchange.
    fn sim_on_confirm(clock: &mut LinkClock, at: Instant, rtt: Duration) {
        clock.on_exchange_completed(at, rtt);
    }

    /// Option B guard: the peer's hint never moves the dead threshold, so a
    /// silent peer is still declared dead within D (New/Degraded) or I_s + D
    /// (Stable), however large the hint.
    #[test]
    fn peer_hint_never_extends_dead_after() {
        let t0 = Instant::now();
        for (mode, bound) in [
            (LinkMode::New, s(4)),
            (LinkMode::Degraded, s(4)),
            (LinkMode::Stable, s(7)),
        ] {
            let mut clock = v2_clock(s(1), s(4), t0);
            clock.mode = mode;
            clock.set_peer_hint(60_000);
            // Run as the passive side so the hint is in play.
            let _ = clock.due(t0, false, false);
            assert_eq!(clock.dead_after(), bound, "{mode:?}");
            assert!(!clock.is_dead(t0 + bound - ms(1)), "{mode:?}");
            assert!(clock.is_dead(t0 + bound), "{mode:?}");
        }
    }

    /// Option B: a Degraded passive side widens its suspect window to the
    /// peer's hint (capped at I_stable); a stale-low hint never narrows it.
    #[test]
    fn responder_suspect_window_follows_hint_within_own_cadence_and_i_stable() {
        let t0 = Instant::now();
        let mut clock = v2_clock(s(1), s(4), t0);
        clock.mode = LinkMode::Degraded;
        let _ = clock.due(t0, false, false);
        clock.set_peer_hint(3_000);
        assert!(
            !clock.is_suspect(t0 + ms(3_400)),
            "hint 3 s widens to 3.5 s"
        );
        assert!(clock.is_suspect(t0 + ms(3_500)));
        clock.set_peer_hint(250);
        assert!(
            !clock.is_suspect(t0 + ms(1_400)),
            "stale 250 ms hint keeps 1.5 s"
        );
        assert!(clock.is_suspect(t0 + ms(1_500)));
        clock.set_peer_hint(60_000);
        assert!(
            clock.is_suspect(t0 + ms(3_500)),
            "hint is capped at I_stable"
        );
    }

    /// Two-clock model of one quiet V2 link (ids 1 and 2, H=1 s, D=4 s),
    /// driven the way the monitor drives it: a received Hello is Hello-class
    /// proof and is acked; a matched Ack completes the initiator's exchange and
    /// sends a Confirm; a matched Confirm completes the responder's side. Both
    /// ends tick every I_fast (node 2 half a tick later) and expire unmatched
    /// Hellos against T_x on the tick, like the sweep. One-way latency is
    /// `latency_ms`. With `lose_a_hello_at_ms`, the first Hello node 1 sends at
    /// or after that time is lost.
    fn run_link_sim(
        latency_ms: u64,
        lose_a_hello_at_ms: Option<u64>,
        end_ms: u64,
        mut check: impl FnMut(u64, &[SimNode; 2]),
    ) -> [SimNode; 2] {
        const TICK_MS: u64 = 250;
        let t0 = Instant::now();
        let at = |v: u64| t0 + ms(v);
        let mut nodes = [(1, 2), (2, 1)].map(|(id, peer)| {
            let mut clock = LinkClock::new(timing(s(1), s(4)));
            clock.start(t0);
            clock.set_proto(PeerProto::V2);
            clock.set_mutual_ready(true);
            SimNode {
                id,
                peer,
                clock,
                pending: Vec::new(),
                probes: 0,
                sent_after_60s: 0,
                ever_degraded: false,
                died: false,
            }
        });
        let mut events: Vec<(u64, SimEvent)> = Vec::new();
        let mut next_nonce = 0u64;
        let mut lost = lose_a_hello_at_ms.is_none();
        for now in (0..end_ms).step_by(5) {
            events.sort_by_key(|(t, _)| *t);
            while events.first().is_some_and(|(t, _)| *t <= now) {
                let (t, event) = events.remove(0);
                match event {
                    SimEvent::Hello { to, nonce, hint_ms } => {
                        sim_on_hello(&mut nodes[to].clock, at(t), hint_ms);
                        events.push((t + latency_ms, SimEvent::Ack { to: 1 - to, nonce }));
                    }
                    SimEvent::Ack { to, nonce } => {
                        let node = &mut nodes[to];
                        if let Some(pos) = node.pending.iter().position(|(n, _)| *n == nonce) {
                            let (_, sent) = node.pending.remove(pos);
                            node.clock.on_exchange_completed(at(t), ms(t - sent));
                            events.push((t + latency_ms, SimEvent::Confirm { to: 1 - to }));
                        }
                    }
                    SimEvent::Confirm { to } => {
                        sim_on_confirm(&mut nodes[to].clock, at(t), ms(2 * latency_ms));
                    }
                }
            }
            for (idx, node) in nodes.iter_mut().enumerate() {
                let phase = if idx == 0 { 0 } else { TICK_MS / 2 };
                if now % TICK_MS != phase {
                    continue;
                }
                let window = node.clock.exchange_timeout();
                let before = node.pending.len();
                node.pending.retain(|(_, sent)| ms(now - sent) < window);
                if node.pending.len() < before {
                    node.clock.on_exchange_timeout(at(now));
                }
                if node.clock.is_dead(at(now)) {
                    node.died = true;
                }
                let initiates = node.clock.initiates(node.id, node.peer);
                let due = node.clock.due(at(now), initiates, !node.pending.is_empty());
                if node.clock.mode() == LinkMode::Degraded {
                    node.ever_degraded = true;
                }
                if !matches!(due, Due::Periodic | Due::Probe) {
                    continue;
                }
                if due == Due::Probe {
                    node.probes += 1;
                }
                next_nonce += 1;
                node.pending.push((next_nonce, now));
                if now >= 60_000 {
                    node.sent_after_60s += 1;
                }
                let drop_it =
                    idx == 0 && !lost && lose_a_hello_at_ms.is_some_and(|loss_at| now >= loss_at);
                if drop_it {
                    lost = true;
                } else {
                    events.push((
                        now + latency_ms,
                        SimEvent::Hello {
                            to: 1 - idx,
                            nonce: next_nonce,
                            hint_ms: node.clock.hint_ms(),
                        },
                    ));
                }
            }
            check(now, &nodes);
        }
        assert!(
            lost,
            "the model never dropped the Hello it was asked to drop"
        );
        nodes
    }

    /// H2 regression: one lost initiator Hello on a quiet 300 ms-RTT link.
    /// Expected: both ends are back in Stable within 30 s of the loss, neither
    /// end is ever declared dead, and after 60 s the responder sends nothing
    /// while the initiator sends only its 3 s periodic exchange.
    #[test]
    fn lost_initiator_hello_returns_both_ends_to_stable_and_stops_probing() {
        let nodes = run_link_sim(150, Some(9_000), 75_000, |now, nodes| {
            if now == 40_000 {
                for node in nodes {
                    assert_eq!(
                        node.clock.mode(),
                        LinkMode::Stable,
                        "node {} still {:?} 31 s after one lost Hello ({} probes so far)",
                        node.id,
                        node.clock.mode(),
                        node.probes
                    );
                }
            }
        });
        for node in &nodes {
            assert!(!node.died, "node {} declared the link dead", node.id);
            assert_eq!(node.clock.mode(), LinkMode::Stable, "node {}", node.id);
        }
        assert_eq!(
            nodes[1].sent_after_60s, 0,
            "responder still sends Hellos on a quiet link after 60 s"
        );
        assert!(
            nodes[0].sent_after_60s <= 6,
            "initiator sent {} Hellos in the last 15 s (3 s cadence)",
            nodes[0].sent_after_60s
        );
    }

    /// Bring-up guard for the responder hint: New -> Stable on a quiet link
    /// sends no suspect probe and never degrades either end, although the last
    /// Hello of the New phase advertised the 250 ms New cadence.
    #[test]
    fn bring_up_to_stable_sends_no_probe_and_never_degrades() {
        for latency_ms in [5, 150] {
            let nodes = run_link_sim(latency_ms, None, 30_000, |_, _| {});
            for node in &nodes {
                assert_eq!(node.probes, 0, "node {} probed at {latency_ms} ms", node.id);
                assert!(
                    !node.ever_degraded,
                    "node {} degraded at {latency_ms} ms",
                    node.id
                );
                assert!(!node.died, "node {} died at {latency_ms} ms", node.id);
                assert_eq!(node.clock.mode(), LinkMode::Stable, "node {}", node.id);
            }
        }
    }

    #[test]
    fn dead_after_never_exceeds_legacy_bound_for_any_mode() {
        for h_ms in [50u64, 100, 200, 250, 500, 1000, 2000] {
            for m in 2..=10u64 {
                let h = ms(h_ms);
                let d = h * m as u32;
                let Ok(p) = LinkProfile::from_timers(h, d) else {
                    continue;
                };
                let bound = legacy_dead_after(h, d);
                for mode in [LinkMode::New, LinkMode::Stable, LinkMode::Degraded] {
                    assert!(
                        p.dead_after(mode) <= bound,
                        "h={h:?} d={d:?} mode={mode:?}: {:?} > {bound:?}",
                        p.dead_after(mode)
                    );
                }
            }
        }
    }
}
