//! Direct-link Hello/HelloAck protocol.
//!
//! Replaces SWIM probes from Phase 1. Sends a `Hello` to every direct-
//! neighbor every `hello_interval`; the responder echoes a matching
//! `HelloAck` immediately. Round-trip times feed the transport's RTT
//! EWMA via `PeerMetrics::record_rtt`.
//!
//! Link-up LSDB sync is not done here: `link_up_sync.rs` reacts to link-up
//! events with a digest-first request.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::time::interval;
use tokio_util::sync::CancellationToken;
use tracing::{trace, warn};

use shitspeak_core::NodeIdentifier;
use shitspeak_proto::s2s_overlay_proto as pb;
use shitspeak_s2s_transport::{ConnectionManager, MessageClass, SendOptions, ServiceLevel};

use super::super::config::OverlayConfig;
use super::super::duplicate::{DuplicateDetector, DuplicateEvidenceKind};
use super::super::link_metrics::{HelloMessageKind, record_hello_sent};
use super::super::lsdb::LinkStateDb;
use super::super::proto::{OverlayBody, encode_message, node_to_wire, wrap};
use super::liveness::{CAP_V2, Due};
use super::monitor::NeighborMonitor;

const HELLO_MESSAGE_CLASS: MessageClass = MessageClass::Control;

/// Mutable state shared by the Hello ticker.
pub struct HelloContext {
    pub self_id: NodeIdentifier,
    pub boot_epoch: u64,
    pub transport: ConnectionManager,
    pub monitor: Arc<NeighborMonitor>,
    pub lsdb: Arc<LinkStateDb>,
    pub duplicate_detector: Arc<DuplicateDetector>,
    pub cfg: OverlayConfig,
    pub shutdown: CancellationToken,
    pub nonce_counter: AtomicU64,
}

impl HelloContext {
    pub fn next_nonce(&self) -> u64 {
        self.nonce_counter.fetch_add(1, Ordering::Relaxed)
    }
}

/// Convert `Instant::now()` to a u64 microsecond timestamp suitable for
/// the wire `ts_send_us`. We use `SystemTime` since the receiver echoes
/// it verbatim — we only need a value uniquely tagged for this Hello.
fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Send one Hello to `dst`. Records the outbound nonce in the monitor so
/// we can match the corresponding HelloAck back to a sent_at Instant.
///
/// With Hello v2 active the Hello carries the v2 wire fields and expires after
/// the exchange timeout, so a Hello stuck behind bulk traffic is dropped and
/// counts as a lost sample instead of arriving late with a bogus RTT. With v2
/// off the wire fields stay zero, so the frame is identical to the legacy one.
pub async fn send_hello(ctx: &HelloContext, dst: NodeIdentifier) {
    let nonce = ctx.next_nonce();
    let ts = now_us();
    let (caps, next_hello_hint_ms, sender_has_fresh_peer_clock_offset) = if ctx.monitor.v2_active()
    {
        let meta = ctx.monitor.hello_wire_meta(dst);
        (
            meta.caps(),
            meta.next_hello_hint_ms(),
            meta.sender_has_fresh_peer_clock_offset(),
        )
    } else {
        (0, 0, false)
    };
    let body = OverlayBody::Hello(pb::Hello {
        src_node: node_to_wire(ctx.self_id),
        src_boot_epoch: ctx.boot_epoch,
        nonce,
        ts_send_us: ts,
        caps,
        next_hello_hint_ms,
        sender_has_fresh_peer_clock_offset,
    });
    let packet_kind = crate::debug_io::classify_overlay_body(&body);
    let payload = match encode_message(&wrap(body)) {
        Ok(b) => b,
        Err(e) => {
            warn!(error=%e, "encode hello failed");
            return;
        }
    };
    let payload_len = payload.len();
    // Register before the await: a local loopback peer can return HelloAck
    // before try_send completes, and that ACK must still match this probe.
    ctx.monitor.record_outbound_ping(dst, nonce);
    let sent = match ctx.monitor.hello_expiry(dst) {
        Some(ttl) => {
            ctx.transport
                .try_send_with_options(
                    dst,
                    ServiceLevel::Reliable,
                    None,
                    HELLO_MESSAGE_CLASS,
                    payload,
                    SendOptions::default().expire_after(ttl),
                )
                .await
        }
        None => {
            ctx.transport
                .try_send(
                    dst,
                    ServiceLevel::Reliable,
                    None,
                    HELLO_MESSAGE_CLASS,
                    payload,
                )
                .await
        }
    };
    match sent {
        Ok(()) => {
            crate::debug_io::record_sent(ctx.self_id, dst, packet_kind, payload_len);
            record_hello_sent(HelloMessageKind::Hello, payload_len);
        }
        Err(e) => {
            ctx.monitor.cancel_outbound_ping(dst, nonce);
            trace!(peer=%dst, error=%e, "hello send failed");
        }
    }
}

/// Spawn the Hello ticker. Legacy: one Hello per H to every live peer. Hello v2:
/// the tick runs at I_fast and sends only the Hellos the per-peer link clock
/// reports as due (periodic exchanges and suspect probes).
pub fn spawn_hello_task(ctx: Arc<HelloContext>) {
    let v2 = ctx.monitor.v2_active();
    let tick_period = match ctx.monitor.profile() {
        Some(profile) => profile.i_fast(),
        None => ctx.cfg.hello_interval(),
    };
    tokio::spawn(async move {
        let mut tick = interval(tick_period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ctx.shutdown.cancelled() => return,
                _ = tick.tick() => {}
            }
            if v2 {
                ctx.monitor.sweep_and_collect_targets();
                for (nid, due) in ctx.monitor.collect_due_hellos_at(Instant::now()) {
                    if matches!(due, Due::Periodic | Due::Probe) {
                        send_hello(&ctx, nid).await;
                    }
                }
            } else {
                let targets = ctx.monitor.sweep_and_collect_targets();
                for (nid, _kinds) in targets {
                    send_hello(&ctx, nid).await;
                }
            }
        }
    });
}

/// Inbound: respond to a Hello with a HelloAck echoing nonce + ts.
pub async fn respond_to_hello(ctx: &HelloContext, from: NodeIdentifier, hello: pb::Hello) {
    let received_at_us = now_us();
    ctx.duplicate_detector.observe_epoch(
        from,
        hello.src_boot_epoch,
        false,
        DuplicateEvidenceKind::Hello,
    );
    if ctx.duplicate_detector.is_quarantined(from) {
        ctx.duplicate_detector.record_drop(from, "hello");
        return;
    }
    // Order matters: record_hello resets the link clock on link up, and the
    // caps/meta notes apply on top of it.
    ctx.monitor.record_hello(from, hello.src_boot_epoch);
    ctx.monitor
        .note_hello_meta(from, hello.caps, hello.sender_has_fresh_peer_clock_offset);
    ctx.monitor.note_peer_hint(from, hello.next_hello_hint_ms);
    let v2 = ctx.monitor.v2_active();
    let ack_send_us = now_us();
    let body = OverlayBody::HelloAck(pb::HelloAck {
        src_node: node_to_wire(ctx.self_id),
        src_boot_epoch: ctx.boot_epoch,
        nonce: hello.nonce,
        ts_send_us: hello.ts_send_us,
        receive_ts_unix_us: received_at_us,
        send_ts_unix_us: ack_send_us,
        responder_has_fresh_peer_clock_offset: ctx.monitor.has_fresh_peer_clock_offset(from),
        caps: if v2 { CAP_V2 } else { 0 },
    });
    let packet_kind = crate::debug_io::classify_overlay_body(&body);
    let payload = match encode_message(&wrap(body)) {
        Ok(b) => b,
        Err(e) => {
            warn!(error=%e, "encode hello_ack failed");
            return;
        }
    };
    let payload_len = payload.len();
    // Only a peer proven V2 by its Hello sends a Confirm, so only those Acks are
    // remembered. Register before the send: a loopback Confirm can beat the return.
    if v2 && hello.caps & CAP_V2 != 0 {
        ctx.monitor
            .record_ack_sent(from, hello.nonce, Instant::now(), ack_send_us);
    }
    match ctx
        .transport
        .try_send(
            from,
            ServiceLevel::Reliable,
            None,
            HELLO_MESSAGE_CLASS,
            payload,
        )
        .await
    {
        Ok(()) => {
            crate::debug_io::record_sent(ctx.self_id, from, packet_kind, payload_len);
            record_hello_sent(HelloMessageKind::Ack, payload_len);
        }
        Err(e) => trace!(peer=%from, error=%e, "hello_ack send failed"),
    }
}

/// Inbound: handle a HelloAck — feeds RTT and bumps liveness. If the ack
/// matches one of our Hellos and the responder proves V2 (caps bit0), sends the
/// HelloConfirm that lets the responder complete its clock sample.
pub async fn handle_hello_ack(
    ctx: &HelloContext,
    from: NodeIdentifier,
    ack: pb::HelloAck,
    transport_kind: shitspeak_s2s_transport::TransportKind,
) {
    let received_us = now_us();
    ctx.duplicate_detector.observe_epoch(
        from,
        ack.src_boot_epoch,
        false,
        DuplicateEvidenceKind::HelloAck,
    );
    if ctx.duplicate_detector.is_quarantined(from) {
        ctx.duplicate_detector.record_drop(from, "hello_ack");
        return;
    }
    // Order matters: record_hello_ack first, then the caps note.
    let matched = ctx.monitor.record_hello_ack(
        from,
        ack.src_boot_epoch,
        ack.nonce,
        ack.ts_send_us,
        ack.receive_ts_unix_us,
        ack.send_ts_unix_us,
        received_us,
        ack.responder_has_fresh_peer_clock_offset,
        Some(transport_kind),
    );
    ctx.monitor.note_peer_caps(from, ack.caps);
    if matched && ctx.monitor.v2_active() && ack.caps & CAP_V2 != 0 {
        send_confirm(ctx, from, &ack, received_us).await;
    }
}

/// Send the HelloConfirm for a matched V2 ack. Only ever called for a peer that
/// proved V2 in the ack.
async fn send_confirm(
    ctx: &HelloContext,
    to: NodeIdentifier,
    ack: &pb::HelloAck,
    ack_received_us: u64,
) {
    let confirm = pb::HelloConfirm {
        src_node: node_to_wire(ctx.self_id),
        src_boot_epoch: ctx.boot_epoch,
        nonce: ack.nonce,
        ack_send_ts_unix_us: ack.send_ts_unix_us,
        ack_receive_ts_unix_us: ack_received_us,
        send_ts_unix_us: now_us(),
        initiator_has_fresh_peer_clock_offset: ctx.monitor.has_fresh_peer_clock_offset(to),
    };
    let body = OverlayBody::HelloConfirm(confirm);
    let packet_kind = crate::debug_io::classify_overlay_body(&body);
    let payload = match encode_message(&wrap(body)) {
        Ok(b) => b,
        Err(e) => {
            warn!(error=%e, "encode hello_confirm failed");
            return;
        }
    };
    let payload_len = payload.len();
    match ctx
        .transport
        .try_send(
            to,
            ServiceLevel::Reliable,
            None,
            HELLO_MESSAGE_CLASS,
            payload,
        )
        .await
    {
        Ok(()) => {
            crate::debug_io::record_sent(ctx.self_id, to, packet_kind, payload_len);
            record_hello_sent(HelloMessageKind::Confirm, payload_len);
        }
        Err(e) => trace!(peer=%to, error=%e, "hello_confirm send failed"),
    }
}

/// Inbound: a HelloConfirm completes the responder side of an exchange. Matches
/// it to the Ack we sent, records the responder's clock sample and the
/// initiator's readiness. An unmatched Confirm is ignored.
pub async fn handle_hello_confirm(
    ctx: &HelloContext,
    from: NodeIdentifier,
    confirm: pb::HelloConfirm,
) {
    if ctx.duplicate_detector.is_quarantined(from) {
        ctx.duplicate_detector.record_drop(from, "hello_confirm");
        return;
    }
    ctx.monitor.record_hello_confirm(
        from,
        confirm.nonce,
        confirm.ack_send_ts_unix_us,
        confirm.ack_receive_ts_unix_us,
        confirm.send_ts_unix_us,
        now_us(),
        confirm.initiator_has_fresh_peer_clock_offset,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_traffic_uses_control_class() {
        assert_eq!(HELLO_MESSAGE_CLASS, MessageClass::Control);
    }
}
