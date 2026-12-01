//! Link-up LSDB sync: a digest-first request to a peer when its direct link
//! comes up, damped per peer so that a flapping link does not re-sync on every
//! flap.
//!
//! The request carries only our digest. A peer whose LSDB already matches
//! answers with nothing, and a peer that is missing LSAs answers with just
//! those. Anti-entropy (every `anti_entropy_interval`) stays as the safety net.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing::warn;

use shitspeak_core::NodeIdentifier;

use super::super::link_metrics::{LinkUpSyncDecision, record_link_up_sync};
use super::super::lsdb::sync::send_request;
use super::hello::HelloContext;

/// Upper bound of the damping window.
const WINDOW_CAP: Duration = Duration::from_secs(30);

/// A peer that has produced no link-up event for this many base windows
/// forgets its flap count.
const QUIET_BASES: u32 = 6;

/// What the gate says to do with one link-up event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateDecision {
    /// Sync now.
    Now,
    /// Sync once this delay has passed. This event owns the peer's one timer.
    Defer(Duration),
    /// A timer is already pending for this peer. This event adds nothing; the
    /// pending sync reads the digest when it fires.
    Coalesced(Duration),
}

#[derive(Debug)]
struct PeerState {
    epoch: u64,
    last_sync_at: Instant,
    last_event_at: Instant,
    flaps: u32,
    pending_due: Option<Instant>,
}

impl PeerState {
    fn first(epoch: u64, now: Instant) -> Self {
        Self {
            epoch,
            last_sync_at: now,
            last_event_at: now,
            flaps: 0,
            pending_due: None,
        }
    }
}

/// Window for `flaps` link-up events: `base * 2^flaps`, capped at 30 s.
fn window_for(base: Duration, flaps: u32) -> Duration {
    let factor = 1u32 << flaps.min(16);
    base.saturating_mul(factor).min(WINDOW_CAP)
}

/// Pure per-peer damper for link-up LSDB syncs. Time is passed in, so tests
/// never sleep.
#[derive(Debug)]
pub(crate) struct LinkUpSyncGate {
    base: Duration,
    peers: HashMap<NodeIdentifier, PeerState>,
}

impl LinkUpSyncGate {
    pub(crate) fn new(base: Duration) -> Self {
        Self {
            base,
            peers: HashMap::new(),
        }
    }

    /// Decide what to do with a link-up of `peer` at boot epoch `epoch`.
    ///
    /// * First sync for the peer, or a changed epoch: `Now`.
    /// * Otherwise the window is `window_for(base, flaps)` measured from the last
    ///   sync; past it `Now`, before it `Defer` (which takes the peer's single
    ///   timer). While that timer is pending every event is `Coalesced`.
    /// * Each event after the first counts as a flap. The count resets once the
    ///   peer has been quiet for `QUIET_BASES * base`.
    pub(crate) fn decide(
        &mut self,
        peer: NodeIdentifier,
        epoch: u64,
        now: Instant,
    ) -> GateDecision {
        let quiet = self.base.saturating_mul(QUIET_BASES);
        let base = self.base;
        let Some(state) = self.peers.get_mut(&peer) else {
            self.peers.insert(peer, PeerState::first(epoch, now));
            return GateDecision::Now;
        };
        if state.epoch != epoch {
            *state = PeerState::first(epoch, now);
            return GateDecision::Now;
        }
        if now.saturating_duration_since(state.last_event_at) >= quiet {
            state.flaps = 0;
        }
        let window = window_for(base, state.flaps);
        state.flaps = state.flaps.saturating_add(1);
        state.last_event_at = now;
        if let Some(due) = state.pending_due {
            return GateDecision::Coalesced(due.saturating_duration_since(now));
        }
        let due = state.last_sync_at + window;
        if now >= due {
            state.last_sync_at = now;
            GateDecision::Now
        } else {
            state.pending_due = Some(due);
            GateDecision::Defer(due - now)
        }
    }

    /// The timer `decide` returned `Defer` for under boot epoch `epoch` has
    /// fired. Returns whether that timer still owns the peer's pending slot; a
    /// timer from an older epoch does not, and changes nothing. An owning timer
    /// clears the slot, and records `now` as the last sync only when it
    /// actually syncs (`syncs`: the link is up at fire time).
    pub(crate) fn timer_fired(
        &mut self,
        peer: NodeIdentifier,
        epoch: u64,
        now: Instant,
        syncs: bool,
    ) -> bool {
        let Some(state) = self.peers.get_mut(&peer) else {
            return false;
        };
        if state.epoch != epoch || state.pending_due.is_none() {
            return false;
        }
        state.pending_due = None;
        if syncs {
            state.last_sync_at = now;
        }
        true
    }
}

/// Digest-first link-up request: only our digest is sent, never LSA bodies.
/// The digest is computed at call time, so a deferred sync sends the current
/// state.
pub async fn sync_on_link_up(ctx: &HelloContext, peer: NodeIdentifier) {
    let digest = ctx.lsdb.digest();
    send_request(&ctx.transport, ctx.self_id, peer, &digest).await;
}

/// Spawn the link-up sync watcher. Each link-up runs the damped digest-first
/// sync for that peer; events inside a damping window are deferred to one
/// timer per peer.
pub fn spawn_link_up_sync_watcher(
    ctx: Arc<HelloContext>,
    mut link_up_events: broadcast::Receiver<NodeIdentifier>,
) {
    let gate = Arc::new(Mutex::new(LinkUpSyncGate::new(Duration::from_millis(
        ctx.cfg.lsdb_link_up_sync_damp_ms(),
    ))));
    tokio::spawn(async move {
        loop {
            let peer = tokio::select! {
                _ = ctx.shutdown.cancelled() => return,
                event = link_up_events.recv() => match event {
                    Ok(peer) => peer,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!(skipped, "link-up sync watcher lagged; skipped stale events");
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => return,
                },
            };
            if !ctx.monitor.is_up(peer) {
                continue;
            }
            let Some((epoch, _proof_age)) = ctx.monitor.hello_liveness(peer) else {
                continue;
            };
            let decision = gate.lock().decide(peer, epoch, Instant::now());
            match decision {
                GateDecision::Now => {
                    record_link_up_sync(LinkUpSyncDecision::Immediate);
                    sync_on_link_up(&ctx, peer).await;
                }
                GateDecision::Defer(delay) => {
                    record_link_up_sync(LinkUpSyncDecision::Deferred);
                    spawn_deferred_sync(ctx.clone(), gate.clone(), peer, epoch, delay);
                }
                GateDecision::Coalesced(_) => {
                    record_link_up_sync(LinkUpSyncDecision::Coalesced);
                }
            }
        }
    });
}

/// The one timer of a damped peer, deferred under boot epoch `epoch`: after
/// `delay`, re-check that the link is still up at that epoch and sync from the
/// digest current at that moment. A timer that no longer owns the peer's
/// pending slot (the epoch changed meanwhile) does nothing.
fn spawn_deferred_sync(
    ctx: Arc<HelloContext>,
    gate: Arc<Mutex<LinkUpSyncGate>>,
    peer: NodeIdentifier,
    epoch: u64,
    delay: Duration,
) {
    tokio::spawn(async move {
        tokio::select! {
            _ = ctx.shutdown.cancelled() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        let up = ctx.monitor.is_up(peer)
            && ctx
                .monitor
                .hello_liveness(peer)
                .is_some_and(|(current, _)| current == epoch);
        let owned = gate.lock().timer_fired(peer, epoch, Instant::now(), up);
        if !owned || !up {
            return;
        }
        sync_on_link_up(&ctx, peer).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: Duration = Duration::from_secs(5);

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn first_sync_for_a_peer_is_immediate() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
    }

    #[test]
    fn events_inside_the_window_defer_then_coalesce_on_one_timer() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert_eq!(
            gate.decide(2, 7, t0 + secs(2)),
            GateDecision::Coalesced(secs(3))
        );
        assert_eq!(
            gate.decide(2, 7, t0 + secs(3)),
            GateDecision::Coalesced(secs(2))
        );
    }

    #[test]
    fn window_doubles_per_flap_and_the_timer_clears_the_pending_state() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        // Window 5 s from the sync at t0; due at t0+5.
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(5), true));
        // One flap counted: window 10 s from t0+5, due at t0+15.
        assert_eq!(
            gate.decide(2, 7, t0 + secs(6)),
            GateDecision::Defer(secs(9))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(15), true));
        // Two flaps counted: window 20 s from t0+15, due at t0+35.
        assert_eq!(
            gate.decide(2, 7, t0 + secs(16)),
            GateDecision::Defer(secs(19))
        );
    }

    #[test]
    fn window_is_capped_at_thirty_seconds() {
        assert_eq!(window_for(BASE, 0), secs(5));
        assert_eq!(window_for(BASE, 1), secs(10));
        assert_eq!(window_for(BASE, 2), secs(20));
        assert_eq!(window_for(BASE, 3), secs(30));
        assert_eq!(window_for(BASE, 4), secs(30));
        assert_eq!(window_for(BASE, 40), secs(30));
    }

    #[test]
    fn epoch_change_is_immediate_even_inside_a_window() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert_eq!(gate.decide(2, 8, t0 + secs(2)), GateDecision::Now);
    }

    #[test]
    fn flap_count_resets_after_six_base_windows_of_quiet() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(5), true));
        assert_eq!(
            gate.decide(2, 7, t0 + secs(6)),
            GateDecision::Defer(secs(9))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(15), true));
        // Last event at t0+6, so 30 s (6 * base) of quiet: the count resets and
        // the window is back to 5 s from the sync at t0+15.
        assert_eq!(gate.decide(2, 7, t0 + secs(36)), GateDecision::Now);
    }

    #[test]
    fn flap_count_does_not_reset_before_six_base_windows_of_quiet() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(5), true));
        assert_eq!(
            gate.decide(2, 7, t0 + secs(6)),
            GateDecision::Defer(secs(9))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(15), true));
        // Only 19 s of quiet since t0+6: window stays at 20 s, due at t0+35.
        assert_eq!(
            gate.decide(2, 7, t0 + secs(25)),
            GateDecision::Defer(secs(10))
        );
    }

    /// H7 regression: a timer deferred under an old boot epoch must not clear
    /// the pending timer of the new epoch when it fires late.
    #[test]
    fn stale_epoch_timer_does_not_clear_the_new_epochs_pending_timer() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        // Epoch 7 timer, due at t0+5.
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        // Peer restarted: immediate sync, then a flap defers to t0+7.
        assert_eq!(gate.decide(2, 8, t0 + secs(2)), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 8, t0 + secs(3)),
            GateDecision::Defer(secs(4))
        );
        // The epoch 7 timer fires.
        assert!(
            !gate.timer_fired(2, 7, t0 + secs(5), true),
            "a timer from the old epoch does not own the pending slot"
        );
        // The epoch 8 timer is still pending, so the next event coalesces.
        assert_eq!(
            gate.decide(2, 8, t0 + secs(6)),
            GateDecision::Coalesced(secs(1))
        );
    }

    /// H7: a timer that fires while the link is down clears the pending slot
    /// but does not count as a sync, so the next link-up measures its window
    /// from the last real sync.
    #[test]
    fn timer_firing_while_the_link_is_down_does_not_count_as_a_sync() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert!(gate.timer_fired(2, 7, t0 + secs(5), false));
        // One flap: window 10 s from the real sync at t0, so t0+12 is past it.
        assert_eq!(gate.decide(2, 7, t0 + secs(12)), GateDecision::Now);
    }

    #[test]
    fn peers_are_damped_independently() {
        let t0 = Instant::now();
        let mut gate = LinkUpSyncGate::new(BASE);
        assert_eq!(gate.decide(2, 7, t0), GateDecision::Now);
        assert_eq!(
            gate.decide(2, 7, t0 + secs(1)),
            GateDecision::Defer(secs(4))
        );
        assert_eq!(gate.decide(3, 9, t0 + secs(1)), GateDecision::Now);
    }
}
