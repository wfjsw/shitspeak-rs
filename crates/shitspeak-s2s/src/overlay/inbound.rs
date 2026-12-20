//! Central inbound dispatcher.
//!
//! Reads frames from the transport's `Inbound` mpscs (control,
//! high-priority, and regular) and routes decoded `OverlayMessage`s to the
//! appropriate handler. The queues are drained by independent tasks so
//! overlay control traffic never waits behind application data.
//!
//! Why split tasks rather than `tokio::select!` with `biased;`? Decode and
//! handler dispatch may await (e.g., `transport.send` on a forwarder), so
//! a single multiplexed loop would still serialize a high-priority frame
//! behind a regular one whose handler is still in flight. Two tasks
//! preserve the producer-side priority that the L1 transport already
//! enforces by routing into separate `mpsc::Receiver`s based on
//! [`MessageClass`](shitspeak_s2s_transport::MessageClass).
//!
//! `MessageClass` is also preserved end-to-end on the wire: forwarders
//! propagate it via `OverlayData.message_class`, and service handlers see
//! it on `OverlayInboundMessage.class` so voice (BestEffort + HighPriority)
//! receives priority across every hop.
//!
//! Routing:
//!   * `Hello`         → respond with HelloAck + update neighbor table.
//!   * `HelloAck`      → feed RTT + bump liveness in neighbor table.
//!   * `LsaFlood`      → admit each LSA + re-flood accepted ones.
//!   * `LsdbSync`      → respond with the LSAs the peer is missing.
//!   * `LsdbSyncResp`  → admit the LSAs in the delta + re-flood accepted repairs.
//!   * `OverlayData`   → deliver locally if applicable, forward the rest.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::warn;

use shitspeak_s2s_transport::{AdaptiveInboundReceiver, Inbound, ServiceLevel, TransportKind};

use super::distribution::DistributionPlane;
use super::duplicate::DuplicateDetector;
use super::identity_guard::{FenceTrigger, IdentityGuard};
use super::link_metrics::{SyncDirection, SyncKind, record_sync_bytes, record_sync_lsas};
use super::lsdb::{
    LinkStateDb, LsaEmitter, LsaFloodPacer, handle_flood, handle_sync_request, handle_sync_response,
};
use super::messaging::forward as messaging_forward;
use super::neighbor::hello::{
    HelloContext, handle_hello_ack, handle_hello_confirm, respond_to_hello,
};
use super::neighbor::monitor::NeighborMonitor;
use super::proto::{OverlayBody, decode_message};
use super::routing::RoutingHandle;

/// Bundle of references the dispatcher needs to route inbound frames.
pub(crate) struct DispatcherCtx {
    pub hello: Arc<HelloContext>,
    pub monitor: Arc<NeighborMonitor>,
    pub lsdb: Arc<LinkStateDb>,
    pub routing: RoutingHandle,
    pub distribution: Arc<DistributionPlane>,
    pub attachments: Arc<super::attachments::AttachmentCache>,
    pub services: Arc<super::messaging::ServiceRegistry>,
    pub ordering: Arc<super::messaging::ordering::OverlayOrdering>,
    pub duplicate_detector: Arc<DuplicateDetector>,
    pub transport: shitspeak_s2s_transport::ConnectionManager,
    pub self_id: shitspeak_core::NodeIdentifier,
    pub shutdown: tokio_util::sync::CancellationToken,
    pub cfg: super::config::OverlayConfig,
    pub emitter: Arc<LsaEmitter>,
    pub flood_pacer: Arc<LsaFloodPacer>,
    /// Absent until the overlay has an identity to protect.
    pub identity_guard: Option<Arc<IdentityGuard>>,
}

/// Spawn one dispatcher task per priority queue. They run independently
/// so a slow handler on the regular queue cannot block high-priority
/// frames (and vice versa).
pub(crate) fn spawn_dispatcher(ctx: Arc<DispatcherCtx>, inbound: Inbound) {
    let (control, high, regular) = inbound.into_parts();
    tokio::spawn(run_queue(ctx.clone(), control, "control"));
    tokio::spawn(run_queue(ctx.clone(), high, "high"));
    tokio::spawn(run_queue(ctx, regular, "regular"));
}

async fn run_queue(ctx: Arc<DispatcherCtx>, mut rx: AdaptiveInboundReceiver, label: &'static str) {
    loop {
        tokio::select! {
            biased;
            _ = ctx.shutdown.cancelled() => return,
            msg = rx.recv() => {
                let Some(m) = msg else {
                    tracing::trace!(queue = label, "inbound queue closed");
                    return;
                };
                handle(&ctx, label, m).await;
            }
        }
    }
}

async fn handle(
    ctx: &DispatcherCtx,
    queue: &'static str,
    msg: shitspeak_s2s_transport::InboundMessage,
) {
    let from = msg.from();
    let kind = msg.transport();
    let class = msg.class();
    let raw = msg.payload().clone();
    let decoded = match decode_message(&raw) {
        Ok(d) => d,
        Err(e) => {
            warn!(%from, error=%e, "overlay decode failed");
            return;
        }
    };
    let Some(body) = decoded.body else {
        return;
    };
    // A probe only asks what we have observed about one node id. It carries
    // no epoch and never feeds the duplicate detector, so it is answered even
    // from a quarantined sender: a node still in startup preflight needs the
    // answer to decide whether a competitor is live.
    if let OverlayBody::IdentityProbe(probe) = body {
        if let Ok(subject) = shitspeak_core::NodeIdentifier::try_from(probe.subject) {
            let observations = ctx.duplicate_detector.hello_observations(subject);
            super::identity::handle_identity_probe(
                &ctx.lsdb,
                ctx.lsdb.floor(),
                &observations,
                &ctx.transport,
                ctx.self_id,
                from,
                probe,
            )
            .await;
        }
        return;
    }
    let body_kind = body_kind(&body);
    if !admitted_over_transport(kind, &body) {
        super::link_metrics::record_transport_policy_drop(body_kind);
        tracing::debug!(%from, ?kind, body = body_kind, "dropping overlay body that may not ride this transport");
        return;
    }
    if ctx.duplicate_detector.is_quarantined(from) {
        ctx.duplicate_detector.record_drop(from, body_kind);
        return;
    }
    // Passive proof of life: any overlay frame from a session-authenticated
    // peer keeps an already-up link alive (IdentityProbe is answered above).
    if !matches!(body, OverlayBody::IdentityProbeResp(_)) {
        ctx.monitor.note_overlay_frame(from);
    }
    let packet_kind = crate::debug_io::classify_overlay_body(&body);
    crate::debug_io::record_received(from, ctx.self_id, packet_kind, raw.len());
    let started = Instant::now();
    match body {
        OverlayBody::Hello(h) => respond_to_hello(&ctx.hello, from, h).await,
        OverlayBody::HelloAck(a) => handle_hello_ack(&ctx.hello, from, a, kind).await,
        OverlayBody::HelloConfirm(c) => handle_hello_confirm(&ctx.hello, from, c).await,
        OverlayBody::LsaFlood(f) => {
            handle_flood(
                &ctx.lsdb,
                &ctx.monitor,
                &ctx.transport,
                &ctx.flood_pacer,
                &ctx.duplicate_detector,
                from,
                f,
            )
            .await
        }
        OverlayBody::LsdbSync(req) => {
            record_sync_bytes(SyncDirection::Rx, SyncKind::Request, raw.len());
            handle_sync_request(
                &ctx.lsdb,
                &ctx.transport,
                ctx.self_id,
                from,
                req,
                ctx.cfg.lsdb_sync_max_response_lsas(),
            )
            .await
        }
        OverlayBody::LsdbSyncResp(resp) => {
            record_sync_bytes(SyncDirection::Rx, SyncKind::Response, raw.len());
            record_sync_lsas(SyncDirection::Rx, resp.delta.len());
            handle_sync_response(
                &ctx.lsdb,
                &ctx.monitor,
                &ctx.transport,
                &ctx.flood_pacer,
                &ctx.duplicate_detector,
                from,
                resp,
            )
            .await
        }
        OverlayBody::Control(control) => {
            messaging_forward::handle_control(
                &ctx.transport,
                &ctx.routing,
                &ctx.services,
                &ctx.ordering,
                ctx.self_id,
                from,
                control,
            )
            .await
        }
        OverlayBody::IdentityProbeResp(resp) => {
            if let Some(response) = super::identity::IdentityProbeResponse::from_probe_resp(resp) {
                if let Some(guard) = ctx.identity_guard.as_ref() {
                    guard.deliver_probe_response(response);
                }
            }
        }
        OverlayBody::OriginFenced(fenced) => {
            if let Some(guard) = ctx.identity_guard.as_ref() {
                guard.report_trigger(FenceTrigger::OriginFenced {
                    fence_epoch: fenced.fence_epoch,
                    fence_seq: fenced.fence_seq,
                });
            }
        }
        OverlayBody::IdentityProbe(_) => {
            // Handled before the quarantine gate above.
        }
        OverlayBody::Data(data) => {
            messaging_forward::handle_inbound_with_distribution(
                &ctx.transport,
                &ctx.routing,
                &ctx.services,
                &ctx.ordering,
                &ctx.distribution,
                &ctx.attachments,
                &ctx.monitor,
                ctx.self_id,
                from,
                data,
                !ctx.emitter.transit_disabled(),
            )
            .await
        }
    }
    let elapsed = started.elapsed();
    if elapsed > Duration::from_secs(1) {
        warn!(
            queue,
            body_kind,
            source = %from,
            transport = ?kind,
            class = ?class,
            elapsed_ms = elapsed.as_millis(),
            "slow inbound overlay handler"
        );
    }
}

fn body_kind(body: &OverlayBody) -> &'static str {
    match body {
        OverlayBody::Hello(_) => "Hello",
        OverlayBody::HelloAck(_) => "HelloAck",
        OverlayBody::HelloConfirm(_) => "HelloConfirm",
        OverlayBody::LsaFlood(_) => "LsaFlood",
        OverlayBody::LsdbSync(_) => "LsdbSync",
        OverlayBody::LsdbSyncResp(_) => "LsdbSyncResp",
        OverlayBody::Control(_) => "Control",
        OverlayBody::Data(_) => "OverlayData",
        OverlayBody::IdentityProbe(_) => "IdentityProbe",
        OverlayBody::IdentityProbeResp(_) => "IdentityProbeResp",
        OverlayBody::OriginFenced(_) => "OriginFenced",
    }
}

/// Whether `body` may arrive over a transport of `kind`. Honest senders only
/// put best-effort overlay data on UDP (`ServiceLevel::is_acceptable_for`):
/// Hello, LSAs, sync, control and reliable data always ride a stream. A body
/// that could not have been sent over UDP is dropped instead of acted on.
fn admitted_over_transport(kind: TransportKind, body: &OverlayBody) -> bool {
    if kind.service_level() != ServiceLevel::BestEffort {
        return true;
    }
    match body {
        OverlayBody::Data(data) => {
            super::proto::level_from_wire(data.service_level) == Some(ServiceLevel::BestEffort)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::proto::OverlayData;
    use shitspeak_proto::s2s_overlay_proto::{Hello, LsaFlood};

    fn data(level: ServiceLevel) -> OverlayBody {
        OverlayBody::Data(OverlayData {
            service_level: super::super::proto::level_to_wire(level),
            ..Default::default()
        })
    }

    #[test]
    fn udp_admits_only_best_effort_overlay_data() {
        assert!(admitted_over_transport(
            TransportKind::Udp,
            &data(ServiceLevel::BestEffort)
        ));
        for refused in [
            data(ServiceLevel::Reliable),
            data(ServiceLevel::ReliableLowLatency),
            OverlayBody::Hello(Hello::default()),
            OverlayBody::LsaFlood(LsaFlood::default()),
        ] {
            assert!(
                !admitted_over_transport(TransportKind::Udp, &refused),
                "{} must not be accepted over UDP",
                body_kind(&refused)
            );
        }
    }

    #[test]
    fn stream_transports_admit_every_body() {
        for kind in [TransportKind::Tcp, TransportKind::Kcp, TransportKind::Quic] {
            assert!(admitted_over_transport(kind, &data(ServiceLevel::Reliable)));
            assert!(admitted_over_transport(
                kind,
                &OverlayBody::Hello(Hello::default())
            ));
        }
    }
}
