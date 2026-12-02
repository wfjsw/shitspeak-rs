//! Layer-2 overlay network for S2S traffic.
//!
//! Sits on top of the L1 [`shitspeak_s2s_transport::ConnectionManager`]
//! and provides cluster-level services to higher layers: discovery,
//! LSDB-derived membership, multi-hop routing across three service
//! levels, and an `OverlayData` envelope for L3 services.
//!
//! ## Architecture (Phase 2)
//!
//! Direct neighbors are discovered via the `Hello/HelloAck` protocol
//! (see [`neighbor`]). Each node publishes a Link-State Advertisement
//! (LSA) on triggered + periodic events; LSAs flood to direct neighbors
//! and feed the local [`lsdb::LinkStateDb`]. The LSDB is the single
//! source of truth for both routing (per-service-level Dijkstra) and
//! membership (alive iff non-tombstone LSA is current).
//!
//! ## Public API
//!
//! The overlay's send path is exposed via [`OverlayNetwork::send_unicast`],
//! [`send_multicast`](OverlayNetwork::send_multicast), and
//! [`send_broadcast`](OverlayNetwork::send_broadcast). L3 services
//! register a [`messaging::ServiceInbound`] handler keyed by a
//! `service_tag` (replications uses `tag = 1`).

pub(crate) mod attachment_metrics;
pub(crate) mod attachments;
pub(crate) mod config;
mod discovery;
mod distribution;
pub(crate) mod distribution_metrics;
mod duplicate;
mod error;
pub mod identity;
pub mod identity_guard;
mod inbound;
mod lane;
pub(crate) mod link_metrics;
pub mod lsdb;
pub mod membership;
pub mod messaging;
pub mod neighbor;
pub(crate) mod ordering_metrics;
pub(crate) mod proto;
pub mod routing;
mod runtime;
pub use runtime::reserve_boot_epoch_floor;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::join_all;
use prost::Message as _;
use shitspeak_proto::s2s_overlay_proto as overlay_pb;
use tokio::sync::broadcast;
use tokio::time::{Instant, timeout};

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{
    AdaptiveInboundReceiver, ConnectionManager, Inbound, InboundMessage, MessageClass,
    OriginAuthenticationError, OriginSignature, OriginSignatureMetadata, ServiceLevel,
    TransportKind, encoded_data_frame_len,
};

use crate::application::proto::VoicePathFeedback;

const DISTRIBUTION_HOP_TTL: Duration = Duration::from_millis(80);
// A compressed data frame can carry the encoding, original length, and a
// dictionary id in addition to the identity-frame fields used for sizing.
const MAX_COMPRESSION_FRAME_METADATA_BYTES: usize = 24;

fn protobuf_varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn length_delimited_field_len(payload_len: usize) -> usize {
    if payload_len == 0 {
        0
    } else {
        1usize
            .saturating_add(protobuf_varint_len(payload_len))
            .saturating_add(payload_len)
    }
}

fn strict_unicast_overlay_data_base_len() -> usize {
    static BASE_LEN: OnceLock<usize> = OnceLock::new();
    *BASE_LEN.get_or_init(|| {
        overlay_pb::OverlayData {
            src: u32::MAX,
            dsts: vec![u32::MAX],
            path_trace: vec![u32::MAX; messaging::forward::MAX_PATH_TRACE_NODES],
            service_tag: u32::MAX,
            service_level: u32::MAX,
            message_class: u32::MAX,
            payload: Bytes::new(),
            process_on_transit: true,
            route_metric: u32::MAX,
            ordered_delivery: true,
            ordering_seq: u64::MAX,
            ordering_dst: u32::MAX,
            lane_id: Some(u32::MAX),
            origin_boot_epoch: u64::MAX,
            origin_message_id: u64::MAX,
            allow_l1_compression: true,
            distribution_profile: Some(u32::MAX),
            distribution_tree_version: Some(u64::MAX),
            distribution_group: Some(u64::MAX),
            distribution_group_version: Some(u64::MAX),
            distribution_topology_epoch: Some(u64::MAX),
            distribution_deadline_unix_ms: Some(u64::MAX),
            distribution_repair: true,
            distribution_repair_target: Some(u32::MAX),
            distribution_deadline_issuer: Some(u32::MAX),
            distribution_deadline_unix_us: Some(u64::MAX),
            inline_attachments: Vec::new(),
        }
        .encoded_len()
    })
}

fn strict_unicast_replication_frame_len(replication_payload_len: usize) -> usize {
    let overlay_data_len = strict_unicast_overlay_data_base_len()
        .saturating_add(length_delimited_field_len(replication_payload_len));
    // `OverlayMessage` contains exactly one length-delimited `data` field.
    let overlay_message_len = length_delimited_field_len(overlay_data_len);
    encoded_data_frame_len(
        u16::MAX,
        u16::MAX,
        ServiceLevel::Reliable,
        MessageClass::Regular,
        u64::MAX,
        overlay_message_len,
    )
    .saturating_add(MAX_COMPRESSION_FRAME_METADATA_BYTES)
}

fn max_replication_payload_bytes_for_frame(
    max_frame_bytes: usize,
    additional_replication_overhead: usize,
) -> usize {
    if additional_replication_overhead > max_frame_bytes {
        return 0;
    }
    let mut low = 0usize;
    let mut high = max_frame_bytes - additional_replication_overhead;
    while low < high {
        let candidate = low + (high - low).div_ceil(2);
        let encoded_len =
            strict_unicast_replication_frame_len(candidate + additional_replication_overhead);
        if encoded_len <= max_frame_bytes {
            low = candidate;
        } else {
            high = candidate - 1;
        }
    }
    low
}

pub use config::{OverlayConfig, OverlayTuning, SeedPeer, TransportMask};
pub use duplicate::{
    DuplicateDetector, DuplicateEvidenceKind, DuplicateNodeSnapshot, HelloObservation,
};
pub use error::OverlayError;
pub use lane::LaneId;
pub use lsdb::{ApplicationServices, ReplicationServices, STRICT_REPLICATION_PROTOCOL_VERSION};
pub use membership::{MemberIncarnation, MemberSnapshot, MemberStatus, MembershipEvent};
pub use messaging::{
    OVERLAY_ATTACHMENT_SERVICE_TAG, OverlayAttachment, OverlayInboundMessage, OverlaySendOptions,
    ServiceInbound,
};

/// Dedicated reliable generic-tree service used only by the pre-release gate.
#[cfg(feature = "pre-release-workload")]
pub const PRE_RELEASE_DISTRIBUTION_SERVICE_TAG: u32 = 251;
pub use routing::{RouteEntry, RoutingMetric};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VoiceRouteQuality {
    next_hop: NodeIdentifier,
    transport: TransportKind,
    reliable: bool,
    path_latency_us: u64,
    loss_ppm: u32,
    jitter_us: u64,
    alternate: Option<VoiceRouteAlternative>,
    /// Effective loss of the datagram lane (worst of live UDP/KCP) to the
    /// next hop. `None` when no datagram transport is live. This can differ
    /// from the routing-selected transport's loss.
    datagram_loss_ppm: Option<u32>,
    /// Whether the datagram lane to the next hop is currently evicting
    /// (best-effort frames shed at the send path within the recent window).
    /// The FEC gate skips parity while true: parity sent over an evicting lane
    /// is shed before the wire, so emitting it only adds load.
    datagram_lane_shedding: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct VoiceRouteAlternative {
    next_hop: NodeIdentifier,
    reliable: bool,
    path_latency_us: u64,
    transport: Option<TransportKind>,
    loss_ppm: Option<u32>,
    jitter_us: Option<u64>,
}

impl VoiceRouteQuality {
    pub fn new(
        next_hop: NodeIdentifier,
        transport: TransportKind,
        path_latency_us: u64,
        loss_ppm: u32,
        jitter_us: u64,
    ) -> Self {
        Self {
            next_hop,
            transport,
            reliable: matches!(transport, TransportKind::Tcp | TransportKind::Kcp),
            path_latency_us,
            loss_ppm,
            jitter_us,
            alternate: None,
            datagram_loss_ppm: None,
            datagram_lane_shedding: false,
        }
    }

    /// Attach the effective loss of the datagram lane to this first hop.
    pub fn with_datagram_loss_ppm(mut self, loss_ppm: Option<u32>) -> Self {
        self.datagram_loss_ppm = loss_ppm;
        self
    }

    /// Attach whether the datagram lane to this first hop is currently evicting
    /// at the send path. The FEC gate skips parity while it is true.
    pub fn with_datagram_lane_shedding(mut self, shedding: bool) -> Self {
        self.datagram_lane_shedding = shedding;
        self
    }

    /// Attach a loop-free route whose first hop differs from the selected
    /// route when that direct peer has no eligible live transport metrics.
    pub fn with_alternate_route(mut self, next_hop: NodeIdentifier, path_latency_us: u64) -> Self {
        assert_ne!(
            next_hop, self.next_hop,
            "alternate first hop must differ from the primary first hop"
        );
        self.alternate = Some(VoiceRouteAlternative {
            next_hop,
            reliable: false,
            path_latency_us,
            transport: None,
            loss_ppm: None,
            jitter_us: None,
        });
        self
    }

    /// Attach a loop-free alternate route and the selected direct-link
    /// transport quality captured for its first hop.
    pub fn with_alternate_route_quality(
        mut self,
        next_hop: NodeIdentifier,
        path_latency_us: u64,
        transport: TransportKind,
        loss_ppm: u32,
        jitter_us: u64,
    ) -> Self {
        assert_ne!(
            next_hop, self.next_hop,
            "alternate first hop must differ from the primary first hop"
        );
        self.alternate = Some(VoiceRouteAlternative {
            next_hop,
            reliable: matches!(transport, TransportKind::Tcp | TransportKind::Kcp),
            path_latency_us,
            transport: Some(transport),
            loss_ppm: Some(loss_ppm),
            jitter_us: Some(jitter_us),
        });
        self
    }

    pub fn next_hop(self) -> NodeIdentifier {
        self.next_hop
    }

    pub fn transport(self) -> TransportKind {
        self.transport
    }

    /// Record the selected session's reliability, including legacy QUIC streams.
    pub fn with_reliable_transport(mut self, reliable: bool) -> Self {
        self.reliable = reliable;
        self
    }

    pub fn reliable(self) -> bool {
        self.reliable
    }

    pub fn path_latency_us(self) -> u64 {
        self.path_latency_us
    }

    pub fn loss_ppm(self) -> u32 {
        self.loss_ppm
    }

    pub fn datagram_loss_ppm(self) -> Option<u32> {
        self.datagram_loss_ppm
    }

    pub fn datagram_lane_shedding(self) -> bool {
        self.datagram_lane_shedding
    }

    pub fn jitter_us(self) -> u64 {
        self.jitter_us
    }

    pub fn has_alternate_first_hop(self) -> bool {
        self.alternate.is_some()
    }

    pub fn alternate_next_hop(self) -> Option<NodeIdentifier> {
        self.alternate.map(|alternate| alternate.next_hop)
    }

    pub fn alternate_path_latency_us(self) -> Option<u64> {
        self.alternate.map(|alternate| alternate.path_latency_us)
    }

    pub fn alternate_transport(self) -> Option<TransportKind> {
        self.alternate.and_then(|alternate| alternate.transport)
    }

    pub fn with_alternate_reliable_transport(mut self, reliable: bool) -> Self {
        if let Some(alternate) = self.alternate.as_mut() {
            alternate.reliable = reliable;
        }
        self
    }

    pub fn alternate_reliable(self) -> bool {
        self.alternate.is_some_and(|alternate| alternate.reliable)
    }

    pub fn alternate_loss_ppm(self) -> Option<u32> {
        self.alternate.and_then(|alternate| alternate.loss_ppm)
    }

    pub fn alternate_jitter_us(self) -> Option<u64> {
        self.alternate.and_then(|alternate| alternate.jitter_us)
    }
}

#[derive(Debug, Clone)]
pub struct StartupDuplicateEvidence {
    source: NodeIdentifier,
    kind: &'static str,
    remote: Option<SocketAddr>,
}

impl StartupDuplicateEvidence {
    pub fn source(&self) -> NodeIdentifier {
        self.source
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Remote socket of the connection that produced the evidence, if known.
    pub fn remote(&self) -> Option<SocketAddr> {
        self.remote
    }
}

/// Test-only: emulate a node that predates duplicate-identity detection, so
/// a scenario can replay an incident where a duplicate slipped in before this
/// check existed.
///
/// This is compiled out of the production binary — it is only reachable with
/// the `test-support` feature — and is a process-wide switch, so callers must
/// hold the network test guard across the set/spawn/clear window.
#[cfg(any(test, feature = "test-support"))]
static EMULATE_LEGACY_IDENTITY_PREFLIGHT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
pub fn emulate_legacy_identity_preflight(enabled: bool) {
    EMULATE_LEGACY_IDENTITY_PREFLIGHT.store(enabled, std::sync::atomic::Ordering::SeqCst);
}

/// Startup check against the transport's own evidence. A process holding our
/// identity is found by the initial seed dials (a dial reaching a remote
/// process presenting our certificate) or by a peer refusing our session in
/// favour of a live incumbent. Waits for those dials, bounded by the
/// transport, plus `settle` for refusal notices still in flight.
pub async fn duplicate_startup_identity_preflight(
    local_node: NodeIdentifier,
    transport: &ConnectionManager,
    inbound: Inbound,
    _boot_start: std::time::Instant,
    settle: Duration,
    hello_interval: Duration,
    hello_dead_interval: Duration,
) -> (Inbound, Option<StartupDuplicateEvidence>) {
    #[cfg(any(test, feature = "test-support"))]
    if EMULATE_LEGACY_IDENTITY_PREFLIGHT.load(std::sync::atomic::Ordering::SeqCst) {
        return (inbound, None);
    }
    let (mut control, mut high, mut regular) = inbound.into_parts();

    // Refusal needs proof the competitor is live **on the overlay**, and that
    // it is not this node's own just-torn-down incarnation. A single
    // observation cannot show either: a lingering hello from the previous
    // incarnation looks exactly like a competitor's until it goes stale.
    // So a competitor is proven only when the same boot epoch is reported
    // live at two moments a hello interval apart — a dead predecessor stops
    // being reported, a live impostor keeps refreshing.
    let mut live = LiveSightings::new(hello_interval, hello_dead_interval);

    // The seed dials are what reach a process already holding our identity;
    // keep probing past them so a refusal notice or a probe answer in flight
    // still lands, but never wait out the whole dial bound on a clean boot.
    let settle = settle.max(hello_interval.saturating_mul(2));
    let hard_deadline = tokio::time::Instant::now() + transport.initial_seed_dial_bound();
    let mut deadline = tokio::time::Instant::now() + settle;
    // Sample faster than the hello period so a refreshed hello is actually
    // observed between two probes instead of aliasing to a constant.
    let probe_every = (hello_interval / 2).max(Duration::from_millis(50));
    let mut next_probe = tokio::time::Instant::now();
    let mut nonce = 1u64;
    let mut evidence: Option<StartupDuplicateEvidence> = None;

    while evidence.is_none() {
        let now = tokio::time::Instant::now();
        if now >= deadline.min(hard_deadline) {
            break;
        }
        if now >= next_probe {
            for (peer, _) in transport.live_peers() {
                if peer == local_node {
                    continue;
                }
                if identity::send_identity_probe(transport, local_node, peer, local_node, nonce)
                    .await
                    .is_some()
                {
                    nonce = nonce.wrapping_add(1).max(1);
                }
            }
            next_probe = now + probe_every;
        }

        let wait =
            (next_probe.min(deadline)).saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Some(msg)) = timeout(
            wait.max(Duration::from_millis(5)),
            recv_preflight_any(&mut control, &mut high, &mut regular),
        )
        .await
        {
            if let Some(response) = identity::IdentityProbeResponse::decode(msg.payload()) {
                if std::env::var_os("S2S_PREFLIGHT_TRACE").is_some() {
                    eprintln!(
                        "resp from={} subject={} local={} epochs={:?}",
                        msg.from(),
                        response.subject,
                        local_node,
                        response.hello_epochs
                    );
                }
                if response.subject == local_node
                    && live.observe_report(msg.from(), &response.hello_epochs, "identity_probe")
                {
                    evidence = Some(StartupDuplicateEvidence {
                        source: msg.from(),
                        kind: "identity_probe",
                        remote: None,
                    });
                }
            } else if let Some(found) = startup_duplicate_evidence(local_node, &msg) {
                // A Hello/HelloAck carrying our own node id is arriving now,
                // from another process speaking for us on the overlay.
                evidence = Some(StartupDuplicateEvidence {
                    source: found.source,
                    kind: found.kind,
                    remote: found.remote,
                });
            }
        }

        // A peer refusal counts when the peer attested overlay liveness of
        // the competing identity. The incumbent's node id is our own, so the
        // attested epoch is the competitor's.
        if let Some(report) = transport.duplicate_identity_evidence() {
            if let Some(attestation) = report.attestation() {
                let observation = identity::ReportedObservation {
                    boot_epoch: attestation.boot_epoch,
                    age: attestation.hello_age,
                };
                if live.observe_report(
                    report.reporter().unwrap_or(local_node),
                    std::slice::from_ref(&observation),
                    report.kind().label(),
                ) {
                    evidence = Some(StartupDuplicateEvidence {
                        source: report.reporter().unwrap_or(local_node),
                        kind: report.kind().label(),
                        remote: report.remote(),
                    });
                }
            }
        }

        // A sighting is only half a proof, so give the second one room to
        // land. The extension is anchored at the first sighting, so it is a
        // bounded wait rather than an open-ended one.
        if let Some(first) = live.first_sighting_at() {
            // Under Hello v2 a stable peer refreshes at I_stable, not at H, so the
            // second sighting may need that longer gap. Settle and probing stay on H.
            let refresh = neighbor::liveness::stable_interval(hello_interval, hello_dead_interval);
            let proof_window = refresh
                .saturating_mul(2)
                .saturating_add(probe_every.saturating_mul(2));
            let needed = tokio::time::Instant::from_std(first) + proof_window;
            deadline = deadline.max(needed);
        }
    }

    if evidence.is_none() && !transport.initial_seed_dials_finished() {
        let bound = transport.initial_seed_dial_bound();
        if !transport.wait_initial_seed_dials(bound).await {
            tracing::info!(
                ?bound,
                "duplicate startup preflight: initial seed dials still pending; continuing"
            );
        }
    }
    (Inbound::new(control, high, regular), evidence)
}

/// Tracks overlay-liveness sightings of foreign boot epochs.
///
/// A recent observation alone proves nothing: a process that died seconds ago
/// leaves hellos that are still inside `hello_dead_interval`. What separates a
/// live competitor from a departed predecessor is whether the reported hello
/// age is being *refreshed*. For a dead process the age grows in lockstep with
/// the wall clock; for a live one the hello stream keeps it cycling.
///
/// `observe_report` therefore returns true only after the same peer has
/// reported the same epoch with a smaller age twice, spread over a hello
/// interval. A predecessor torn down a moment ago leaves a single hello in
/// flight and fails that bar; a live competitor refreshes once per interval
/// and passes it.
struct LiveSightings {
    hello_interval: Duration,
    hello_dead_interval: Duration,
    /// First refresh time, most recent refresh time and age, per (reporting
    /// peer, epoch).
    ///
    /// Keyed by peer as well as epoch: each peer reports its own view of a
    /// hello's age, so two peers' reports of the same epoch are not
    /// comparable. Only one peer reporting a fresher hello than it did before
    /// means that peer saw a new hello arrive.
    seen: std::collections::HashMap<(NodeIdentifier, u64), Sighting>,
}

/// One peer's sightings of one foreign epoch.
struct Sighting {
    first_refresh_at: std::time::Instant,
    age: Duration,
    refreshes: u32,
}

impl LiveSightings {
    fn new(hello_interval: Duration, hello_dead_interval: Duration) -> Self {
        Self {
            hello_interval,
            hello_dead_interval,
            seen: std::collections::HashMap::new(),
        }
    }

    /// When the first live observation was recorded.
    fn first_sighting_at(&self) -> Option<std::time::Instant> {
        self.seen
            .values()
            .map(|sighting| sighting.first_refresh_at)
            .min()
    }

    fn observe_report(
        &mut self,
        source: NodeIdentifier,
        observations: &[identity::ReportedObservation],
        kind: &str,
    ) -> bool {
        let now = std::time::Instant::now();
        for observation in observations {
            // A stale hello says nothing about who is alive now.
            if observation.age > self.hello_dead_interval {
                continue;
            }
            tracing::warn!(
                %source,
                kind,
                boot_epoch = observation.boot_epoch,
                hello_age_ms = observation.age.as_millis() as u64,
                "startup preflight: live overlay observation of this node id"
            );
            let sighting = self
                .seen
                .entry((source, observation.boot_epoch))
                .or_insert_with(|| Sighting {
                    first_refresh_at: now,
                    age: observation.age,
                    refreshes: 0,
                });
            let refreshed = observation.age < sighting.age;
            // Track the newest age even when it grew: a later hello must be
            // compared against the latest sighting, not the smallest one ever
            // seen, or the peer's view would stick at its minimum.
            sighting.age = observation.age;
            if !refreshed {
                continue;
            }
            // A newer hello arrived between this peer's two sightings. One
            // such arrival is not enough: a predecessor torn down a moment
            // ago leaves exactly one hello already in flight, which looks
            // identical. A live competitor keeps refreshing once per hello
            // interval, so require a second refresh spread over a full
            // interval before fencing the boot.
            sighting.age = observation.age;
            sighting.refreshes += 1;
            if std::env::var_os("S2S_PREFLIGHT_TRACE").is_some() {
                eprintln!(
                    "observe src={} epoch={} age={:?} refreshes={} span={:?}",
                    source,
                    observation.boot_epoch,
                    observation.age,
                    sighting.refreshes,
                    now.saturating_duration_since(sighting.first_refresh_at)
                );
            }
            if sighting.refreshes >= 2
                && now.saturating_duration_since(sighting.first_refresh_at) >= self.hello_interval
            {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod live_sightings_tests {
    use super::{Duration, LiveSightings};

    fn reported(boot_epoch: u64, age_ms: u64) -> crate::overlay::identity::ReportedObservation {
        crate::overlay::identity::ReportedObservation {
            boot_epoch,
            age: Duration::from_millis(age_ms),
        }
    }

    #[test]
    fn a_peer_reporting_a_sustained_refresh_proves_the_competitor_is_alive() {
        let mut live = LiveSightings::new(Duration::from_millis(1), Duration::from_millis(800));
        assert!(!live.observe_report(1, &[reported(500, 300)], "probe"));
        // First fresh hello: real, but a torn-down predecessor leaves one of
        // these too, so it is not yet proof.
        assert!(!live.observe_report(1, &[reported(500, 40)], "probe"));
        std::thread::sleep(Duration::from_millis(3));
        // A second refresh a hello interval later: a live stream.
        assert!(live.observe_report(1, &[reported(500, 20)], "probe"));
    }

    #[test]
    fn one_in_flight_hello_from_a_dead_predecessor_does_not_prove_liveness() {
        let mut live = LiveSightings::new(Duration::from_millis(200), Duration::from_millis(800));
        assert!(!live.observe_report(1, &[reported(500, 400)], "probe"));
        // The predecessor's last hello lands after it died.
        assert!(!live.observe_report(1, &[reported(500, 300)], "probe"));
        // Nothing else arrives; the age only grows by the wall clock.
        for age_ms in [350u64, 400, 450, 500, 550, 600] {
            assert!(!live.observe_report(1, &[reported(500, age_ms)], "probe"));
        }
    }

    #[test]
    fn two_peers_views_of_one_epoch_are_not_comparable() {
        let mut live = LiveSightings::new(Duration::from_millis(200), Duration::from_millis(800));
        // Peer 2 saw the hello long ago; peer 1 saw it recently. That is not a
        // refresh — it is two peers disagreeing about a departed node.
        assert!(!live.observe_report(2, &[reported(500, 5_000)], "probe"));
        assert!(!live.observe_report(1, &[reported(500, 5_000)], "probe"));
        assert!(!live.observe_report(2, &[reported(500, 100)], "probe"));
        assert!(!live.observe_report(1, &[reported(500, 30)], "probe"));
    }

    #[test]
    fn a_departed_predecessor_ages_in_lockstep_and_never_proves_liveness() {
        let mut live = LiveSightings::new(Duration::from_millis(200), Duration::from_millis(5_000));
        let mut age_ms = 50u64;
        for _ in 0..20 {
            assert!(
                !live.observe_report(1, &[reported(700, age_ms)], "probe"),
                "a growing age must not prove liveness"
            );
            age_ms += 200;
        }
    }

    #[test]
    fn observations_older_than_the_dead_interval_are_ignored() {
        let mut live = LiveSightings::new(Duration::from_millis(200), Duration::from_millis(800));
        assert!(!live.observe_report(1, &[reported(500, 5_000)], "probe"));
        assert!(!live.observe_report(1, &[reported(500, 10)], "probe"));
        assert!(live.first_sighting_at().is_some());
    }
}
pub async fn duplicate_startup_preflight(
    local_node: NodeIdentifier,
    inbound: Inbound,
    window: Duration,
) -> (Inbound, Option<StartupDuplicateEvidence>) {
    let (mut control, mut high_priority, mut regular) = inbound.into_parts();
    let deadline = Instant::now() + window.max(Duration::from_millis(1));
    let mut evidence = None;

    while evidence.is_none() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match timeout(
            deadline.saturating_duration_since(now),
            recv_preflight_any(&mut control, &mut high_priority, &mut regular),
        )
        .await
        {
            Ok(Some(msg)) => {
                evidence = startup_duplicate_evidence(local_node, &msg);
            }
            Ok(None) | Err(_) => break,
        }
    }

    (Inbound::new(control, high_priority, regular), evidence)
}

async fn recv_preflight_any(
    control: &mut AdaptiveInboundReceiver,
    high_priority: &mut AdaptiveInboundReceiver,
    regular: &mut AdaptiveInboundReceiver,
) -> Option<InboundMessage> {
    tokio::select! {
        msg = control.recv() => msg,
        msg = high_priority.recv() => msg,
        msg = regular.recv() => msg,
    }
}

fn startup_duplicate_evidence(
    local_node: NodeIdentifier,
    msg: &InboundMessage,
) -> Option<StartupDuplicateEvidence> {
    if msg.from() == local_node {
        return Some(StartupDuplicateEvidence {
            source: msg.from(),
            kind: "transport_peer",
            remote: None,
        });
    }
    let decoded = proto::decode_message(msg.payload()).ok()?;
    let body = decoded.body?;
    match body {
        proto::OverlayBody::Hello(hello)
            if NodeIdentifier::try_from(hello.src_node).ok() == Some(local_node) =>
        {
            Some(StartupDuplicateEvidence {
                source: msg.from(),
                kind: "hello",
                remote: None,
            })
        }
        proto::OverlayBody::HelloAck(ack)
            if NodeIdentifier::try_from(ack.src_node).ok() == Some(local_node) =>
        {
            Some(StartupDuplicateEvidence {
                source: msg.from(),
                kind: "hello_ack",
                remote: None,
            })
        }
        _ => None,
    }
}

/// Public handle for the overlay network. Cheap to clone — internally a
/// shared `Arc`.
#[derive(Clone)]
pub struct OverlayNetwork {
    inner: Arc<runtime::OverlayInner>,
    #[cfg(test)]
    voice_route_quality_selections: Arc<parking_lot::Mutex<HashMap<NodeIdentifier, u64>>>,
}

impl OverlayNetwork {
    pub fn record_voice_path_feedback(&self, from: NodeIdentifier, feedback: VoicePathFeedback) {
        self.inner.transport.record_conversational_path_feedback(
            from,
            feedback.received_frames,
            feedback.gap_buffered,
            feedback.deadline_flush,
            u64::from(feedback.max_held_delay_us),
        );
    }
    /// Bring up the overlay over an already-started transport. Spawns
    /// all long-running tasks (Hello protocol, LSA emitter, anti-entropy,
    /// routing recomputer, diff watcher, inbound dispatcher); runs
    /// discovery bootstrap (seed addresses + persisted file) before
    /// returning.
    pub async fn start(
        transport: ConnectionManager,
        inbound: Inbound,
        cfg: OverlayConfig,
    ) -> Result<Self, OverlayError> {
        Self::start_with_max_users(transport, inbound, cfg, Arc::new(AtomicU64::new(0))).await
    }

    /// Bring up the overlay with local server capacity advertised in this
    /// node's LSA.
    pub async fn start_with_max_users(
        transport: ConnectionManager,
        inbound: Inbound,
        cfg: OverlayConfig,
        max_users: Arc<AtomicU64>,
    ) -> Result<Self, OverlayError> {
        Self::start_with_max_users_and_replication_services(
            transport,
            inbound,
            cfg,
            max_users,
            ReplicationServices::ALL,
        )
        .await
    }

    /// Bring up the overlay with local server capacity and replication service
    /// capability advertised in this node's LSA.
    pub async fn start_with_max_users_and_replication_services(
        transport: ConnectionManager,
        inbound: Inbound,
        cfg: OverlayConfig,
        max_users: Arc<AtomicU64>,
        replication_services: ReplicationServices,
    ) -> Result<Self, OverlayError> {
        Self::start_with_max_users_replication_and_application_services(
            transport,
            inbound,
            cfg,
            max_users,
            replication_services,
            ApplicationServices::ALL,
        )
        .await
    }

    /// Bring up the overlay with local server capacity, replication service
    /// capability, and application service capability advertised in this
    /// node's LSA.
    pub async fn start_with_max_users_replication_and_application_services(
        transport: ConnectionManager,
        inbound: Inbound,
        cfg: OverlayConfig,
        max_users: Arc<AtomicU64>,
        replication_services: ReplicationServices,
        application_services: ApplicationServices,
    ) -> Result<Self, OverlayError> {
        Self::start_with_max_users_replication_application_and_upper_layer_capabilities(
            transport,
            inbound,
            cfg,
            max_users,
            replication_services,
            application_services,
            None,
        )
        .await
    }

    /// Bring up the overlay with an initial opaque upper-layer capability
    /// payload installed before any LSA task starts. `None` preserves legacy
    /// absence; `Some(Vec::new())` is an authoritative empty payload.
    pub async fn start_with_max_users_replication_application_and_upper_layer_capabilities(
        transport: ConnectionManager,
        inbound: Inbound,
        cfg: OverlayConfig,
        max_users: Arc<AtomicU64>,
        replication_services: ReplicationServices,
        application_services: ApplicationServices,
        upper_layer_capabilities: Option<Vec<u8>>,
    ) -> Result<Self, OverlayError> {
        if upper_layer_capabilities
            .as_ref()
            .is_some_and(|payload| payload.len() > lsdb::store::MAX_UPPER_LAYER_CAPABILITIES_BYTES)
        {
            return Err(OverlayError::Config(format!(
                "upper-layer capability payload exceeds {} bytes",
                lsdb::store::MAX_UPPER_LAYER_CAPABILITIES_BYTES
            )));
        }
        let inner = runtime::start_inner(
            transport,
            inbound,
            cfg,
            max_users,
            replication_services,
            application_services,
            upper_layer_capabilities,
        )
        .await?;
        distribution::DistributionPlane::register_memory_probe(&inner.distribution);
        attachments::AttachmentCache::register_memory_probe(&inner.attachments);
        messaging::ordering::OverlayOrdering::register_memory_probe(inner.ordering());
        let network = Self {
            inner,
            #[cfg(test)]
            voice_route_quality_selections: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        };
        distribution::register_control_handler(&network);
        Ok(network)
    }

    /// Local node id derived from the transport's TLS cert CN.
    pub fn local_node_id(&self) -> NodeIdentifier {
        self.inner.self_id
    }

    pub(crate) fn peer_clock_offsets(
        &self,
    ) -> Vec<(NodeIdentifier, neighbor::monitor::PeerClockOffset)> {
        self.inner.neighbor.peer_clock_offsets()
    }

    /// Test-only view of the neighbor monitor (clock readiness, link mode, snapshots).
    #[cfg(test)]
    pub(crate) fn neighbor_monitor(&self) -> &neighbor::monitor::NeighborMonitor {
        &self.inner.neighbor
    }

    /// Local node's `boot_epoch` (microseconds since UNIX epoch, captured
    /// once at overlay start). Stable until the process restarts.
    pub fn local_boot_epoch(&self) -> u64 {
        self.inner.boot_epoch
    }

    /// Sign an end-to-end payload as this overlay's logical origin.
    pub(crate) fn sign_origin_payload(
        &self,
        payload: &[u8],
    ) -> Result<OriginSignature, OriginAuthenticationError> {
        self.inner.transport.sign_origin_payload(payload)
    }

    /// Describe the local origin proof without performing a signature.
    pub(crate) fn origin_signature_metadata(
        &self,
    ) -> Result<&OriginSignatureMetadata, OriginAuthenticationError> {
        self.inner.transport.origin_signature_metadata()
    }

    /// Verify a routed logical-origin proof against the configured S2S CA.
    pub(crate) fn verify_origin_payload(
        &self,
        claimed_node: NodeIdentifier,
        proof: &OriginSignature,
        payload: &[u8],
    ) -> Result<(), OriginAuthenticationError> {
        self.inner
            .transport
            .verify_origin_payload(claimed_node, proof, payload)
    }

    /// Rolling-upgrade bridge for seeding the replication-owned opaque
    /// capability record from the deprecated LSA service bits.
    pub(crate) fn legacy_local_replication_services(&self) -> ReplicationServices {
        self.inner.emitter.replication_services()
    }

    /// Atomically transform the opaque upper-layer capability payload. The
    /// overlay serializes the update but leaves decoding and merge policy to
    /// the caller.
    pub(crate) fn modify_upper_layer_capabilities<E>(
        &self,
        update: impl FnOnce(Option<&[u8]>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<bool, E> {
        self.inner.emitter.modify_upper_layer_capabilities(update)
    }

    /// Update deprecated strict-replication wire fields during a rolling
    /// upgrade. Capability policy remains entirely with the caller.
    pub(crate) fn update_legacy_strict_replication_protocol_versions(
        &self,
        participant: u32,
        transit: u32,
    ) -> bool {
        self.inner
            .emitter
            .update_legacy_strict_replication_protocol_versions(participant, transit)
    }

    /// Conservative budget for a complete strict routed-unicast replication
    /// payload inside one transport frame.
    pub(crate) fn max_replication_payload_bytes(&self) -> usize {
        self.max_replication_payload_bytes_with_additional_replication_overhead(0)
    }

    /// Conservative budget for an unsigned strict routed-unicast payload when
    /// a later encoding adds `additional_replication_overhead` bytes. Callers
    /// must derive that value with
    /// `authenticated_encoded_len.checked_sub(unsigned_encoded_len)` from the
    /// exact origin-auth representation that will be sent.
    pub(crate) fn max_replication_payload_bytes_with_additional_replication_overhead(
        &self,
        additional_replication_overhead: usize,
    ) -> usize {
        max_replication_payload_bytes_for_frame(
            self.inner.transport.max_frame_bytes(),
            additional_replication_overhead,
        )
    }

    /// Shared persistence root used by overlay-backed protocol state. The
    /// replication layer derives its per-topic terminal journal beneath this
    /// directory rather than introducing a second operator path.
    pub(crate) fn persistence_dir(&self) -> Option<std::path::PathBuf> {
        self.inner.cfg.persistence_dir().cloned()
    }

    /// Whether the overlay-owned local boot epoch is durably persisted.
    /// Upper layers may consume this fact without placing their capability
    /// policy in the overlay.
    pub(crate) fn local_boot_epoch_durable(&self) -> bool {
        self.inner.local_boot_epoch_durable()
    }

    /// Suggested cadence for upper-layer persistence health probes.
    pub(crate) fn persistence_health_probe_interval(&self) -> Duration {
        self.inner.cfg.peer_persistence_interval()
    }

    #[cfg(test)]
    pub(crate) fn distribution_control_publish_count_for_test(&self) -> u64 {
        self.inner.distribution.control_publish_count_for_test()
    }

    #[cfg(feature = "pre-release-workload")]
    pub fn pre_release_distribution_epoch(&self) -> u64 {
        self.inner.lsdb.distribution_epoch()
    }

    #[cfg(feature = "pre-release-workload")]
    pub fn pre_release_metric_lsa_emissions(&self) -> u64 {
        lsdb::advert::pre_release_metric_lsa_emissions()
    }

    #[cfg(feature = "pre-release-workload")]
    pub fn pre_release_distribution_counters(&self) -> (u64, u64, u64, u64) {
        distribution_metrics::pre_release_counters()
    }

    /// Snapshot of every directed-edge RTT currently advertised in the
    /// LSDB. Zero values (uninitialized links) are filtered out.
    /// Tombstoned origins' edges are excluded so a recently-departed peer
    /// can't skew the distribution.
    ///
    /// Used by L3 (replications) to scale the strict-mode clock-tick
    /// cadence to the cluster's measured network latency.
    pub fn edge_rtt_snapshot(&self) -> Vec<std::time::Duration> {
        self.inner.lsdb.edge_rtt_snapshot()
    }

    /// Raw LSDB snapshot for diagnostics and topology rendering.
    pub fn link_state_snapshot(&self) -> Vec<lsdb::LsaEntry> {
        self.inner.lsdb.snapshot()
    }

    /// Snapshot of duplicate node-id observations and quarantine state.
    /// Requests from the identity guard to re-incarnate this node's S2S
    /// stack with an epoch above an impostor's.
    pub fn reincarnation_requests(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<identity_guard::ReincarnationRequest>> {
        self.inner.identity_guard.reincarnation_requests()
    }

    /// The identity guard itself, for metrics and tests.
    pub fn identity_guard(&self) -> &Arc<identity_guard::IdentityGuard> {
        &self.inner.identity_guard
    }

    pub fn duplicate_node_snapshot(&self) -> Vec<DuplicateNodeSnapshot> {
        self.inner.duplicate_detector.snapshot()
    }

    /// Whether a node ID is currently quarantined due to duplicate identity evidence.
    pub fn is_node_quarantined(&self, node: NodeIdentifier) -> bool {
        self.inner.duplicate_detector.is_quarantined(node)
    }

    /// Current routing-table snapshot for diagnostics and topology rendering.
    pub fn routing_snapshot(&self) -> routing::RoutingTables {
        self.inner.routing.load().as_ref().clone()
    }

    /// Snapshot of the current membership view, sorted by node id.
    pub fn members(&self) -> Vec<MemberSnapshot> {
        self.inner
            .table
            .snapshot()
            .into_iter()
            .filter(|member| !self.is_node_quarantined(member.node_id()))
            .collect()
    }

    /// Look up one peer.
    pub fn member(&self, node: NodeIdentifier) -> Option<MemberSnapshot> {
        if self.is_node_quarantined(node) {
            None
        } else {
            self.inner.table.snapshot_one(node)
        }
    }

    /// IDs of every origin with a current non-tombstone LSA.
    pub fn alive_members(&self) -> Vec<NodeIdentifier> {
        self.inner
            .table
            .alive_members()
            .into_iter()
            .filter(|node| !self.is_node_quarantined(*node))
            .collect()
    }

    /// Deterministically inject failure of one active member.
    ///
    /// This is test-support only. Membership failure is emitted before the
    /// shared LSDB change notification can wake asynchronous watchers, so
    /// tests do not depend on localhost failure-detector timing.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fail_member_for_test(&self, node: NodeIdentifier) -> bool {
        let Some(removed) = self.inner.lsdb.remove_active_origin_for_test(node) else {
            return false;
        };
        self.inner.table.diff_and_emit(&HashSet::from([node]));
        self.inner.lsdb.change_signal().notify_waiters();
        debug_assert_eq!(removed.origin, node);
        true
    }

    /// IDs of active members that advertise application voice service.
    pub(crate) fn voice_members(&self) -> Vec<NodeIdentifier> {
        self.inner
            .table
            .voice_members()
            .into_iter()
            .filter(|node| !self.is_node_quarantined(*node))
            .collect()
    }

    /// Sum local max_users advertised by alive cluster members.
    pub fn alive_max_users(&self) -> u64 {
        self.members()
            .into_iter()
            .filter(|member| member.status() == MemberStatus::Alive)
            .map(|member| member.max_users())
            .sum()
    }

    /// Publish a changed local max_users value in the next local LSA.
    pub fn update_local_max_users(&self, max_users: u64) {
        self.inner
            .emitter
            .max_users
            .store(max_users, std::sync::atomic::Ordering::Relaxed);
        self.inner.emitter.poke_force();
    }

    /// Publish a changed local transit-routing policy in the next local LSA.
    pub fn update_route_transit_messages(&self, enabled: bool) {
        self.inner.emitter.update_route_transit_messages(enabled);
    }

    /// Publish changed local replication service capabilities in the next LSA.
    pub fn update_replication_services(&self, services: ReplicationServices) {
        self.inner.emitter.update_replication_services(services);
    }

    /// Subscribe to the membership-event stream. Each subscriber receives
    /// every event independently.
    pub fn subscribe_membership(&self) -> broadcast::Receiver<MembershipEvent> {
        self.inner.table.subscribe()
    }

    /// Register an L3 service handler for `tag`. The handler is invoked
    /// synchronously on the inbound dispatcher when an `OverlayData`
    /// frame with that tag is destined locally, or when the frame opts
    /// into transit processing for nodes it passes through.
    pub fn register_service(&self, tag: u32, handler: Arc<dyn ServiceInbound>) {
        self.inner.services.register(tag, handler);
    }

    pub fn unregister_service(&self, tag: u32) {
        self.inner.services.unregister(tag);
    }

    /// Send to a single peer using per-service-level routing.
    pub async fn send_unicast(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_unicast_with_options(dst, tag, level, class, body, OverlaySendOptions::default())
            .await
    }

    /// Send to a single peer using per-service-level routing and send options.
    pub async fn send_unicast_with_options(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            class,
            body,
            options,
        )
        .await
    }

    /// Send to a single peer and also deliver to matching services on transit nodes.
    pub async fn send_unicast_with_transit_processing(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_with_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to a single peer with an explicit routing metric and also deliver
    /// to matching services on transit nodes.
    pub async fn send_unicast_with_routing_metric_and_transit_processing(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to a single peer with an explicit routing metric.
    pub async fn send_unicast_with_routing_metric(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
        )
        .await
    }

    /// Send to a single peer on an ordered overlay lane.
    pub async fn send_unicast_on_lane(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_unicast_on_lane_with_options(
            dst,
            lane,
            tag,
            level,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a single peer on an ordered overlay lane with send options.
    pub async fn send_unicast_on_lane_with_options(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        self.send_unicast_on_lane_with_routing_metric_and_options(
            dst,
            lane,
            tag,
            level,
            RoutingMetric::default_for_level(level),
            class,
            body,
            options,
        )
        .await
    }

    /// Send to a single peer on an ordered overlay lane with an explicit metric.
    pub async fn send_unicast_on_lane_with_routing_metric(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_unicast_on_lane_with_routing_metric_and_options(
            dst,
            lane,
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a single peer on an ordered overlay lane with an explicit metric and send options.
    pub async fn send_unicast_on_lane_with_routing_metric_and_options(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_on_lane_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            false,
            options,
        )
        .await
    }

    /// Send to a single peer on an ordered overlay lane and optionally process on transit nodes.
    pub async fn send_unicast_on_lane_with_routing_metric_and_transit_processing(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        process_on_transit: bool,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_on_lane(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            process_on_transit,
        )
        .await
    }

    /// Send to a single peer without opting into an ordered overlay lane.
    pub async fn send_unicast_unordered_with_routing_metric(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_unicast_unordered_with_routing_metric_and_options(
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a single peer without an ordered lane, using an explicit metric and send options.
    pub async fn send_unicast_unordered_with_routing_metric_and_options(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_with_routing_metric_unordered_and_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
            options,
        )
        .await
    }

    /// Send an unordered unicast with optional opaque attachments. The
    /// attachment bytes are opportunistically packed by the forwarding path.
    pub async fn send_unicast_unordered_with_routing_metric_and_attachments(
        &self,
        dst: NodeIdentifier,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        attachments: Vec<OverlayAttachment>,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_unicast_unordered_with_routing_metric_and_attachments(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dst,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
            attachments,
            options,
        )
        .await
    }

    /// Send to a list of peers — fanned out per next-hop.
    pub async fn send_multicast(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_multicast_with_options(
            dsts,
            tag,
            level,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a list of peers with send options.
    pub async fn send_multicast_with_options(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            class,
            body,
            options,
        )
        .await
    }

    /// Send a multicast with optional opaque attachments.
    pub async fn send_multicast_with_routing_metric_and_attachments(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        attachments: Vec<OverlayAttachment>,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_routing_metric_unordered_and_attachments(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
            attachments,
            options,
        )
        .await
    }

    /// Send to a list of peers and also deliver to matching services on transit nodes.
    pub async fn send_multicast_with_transit_processing(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to a list of peers with an explicit routing metric and also
    /// deliver to matching services on transit nodes.
    pub async fn send_multicast_with_routing_metric_and_transit_processing(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to a list of peers with an explicit routing metric.
    pub async fn send_multicast_with_routing_metric(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
        )
        .await
    }

    /// Send to a list of peers on an ordered overlay lane.
    pub async fn send_multicast_on_lane(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_multicast_on_lane_with_options(
            dsts,
            lane,
            tag,
            level,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a list of peers on an ordered overlay lane with send options.
    pub async fn send_multicast_on_lane_with_options(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        self.send_multicast_on_lane_with_routing_metric_and_options(
            dsts,
            lane,
            tag,
            level,
            RoutingMetric::default_for_level(level),
            class,
            body,
            options,
        )
        .await
    }

    /// Send to a list of peers on an ordered overlay lane with an explicit metric.
    pub async fn send_multicast_on_lane_with_routing_metric(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_multicast_on_lane_with_routing_metric_and_options(
            dsts,
            lane,
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a list of peers on an ordered overlay lane with an explicit metric and send options.
    pub async fn send_multicast_on_lane_with_routing_metric_and_options(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_on_lane_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            false,
            options,
        )
        .await
    }

    /// Send to a list of peers on an ordered overlay lane and optionally process on transit nodes.
    pub async fn send_multicast_on_lane_with_routing_metric_and_transit_processing(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        process_on_transit: bool,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_on_lane(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            process_on_transit,
        )
        .await
    }

    /// Send to a list of peers without opting into an ordered overlay lane.
    pub async fn send_multicast_unordered_with_routing_metric(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_multicast_unordered_with_routing_metric_and_options(
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to a list of peers without an ordered lane, using an explicit metric and send options.
    pub async fn send_multicast_unordered_with_routing_metric_and_options(
        &self,
        dsts: &[NodeIdentifier],
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        messaging::send_multicast_with_routing_metric_unordered_and_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
            options,
        )
        .await
    }

    /// Send to a list of peers using one source-rooted multicast tree. This
    /// is opt-in because every relay on the active tree must understand the
    /// tree envelope before an operator enables it cluster-wide.
    pub async fn send_multicast_tree_unordered_with_routing_metric_and_group_options(
        &self,
        dsts: &[NodeIdentifier],
        group: u64,
        group_version: u64,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        self.send_multicast_tree_unordered_with_routing_metric_and_group_options_and_attachments(
            dsts,
            group,
            group_version,
            tag,
            level,
            routing_metric,
            class,
            body,
            Vec::new(),
            options,
        )
        .await
    }

    /// Send a source-rooted multicast tree with optional opaque attachments.
    /// Attachments are trimmed per logical branch as the tree is forwarded.
    pub async fn send_multicast_tree_unordered_with_routing_metric_and_group_options_and_attachments(
        &self,
        dsts: &[NodeIdentifier],
        group: u64,
        group_version: u64,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        attachments: Vec<OverlayAttachment>,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        let dsts: Vec<_> = dsts
            .iter()
            .copied()
            .filter(|node| *node != self.inner.self_id)
            .collect();
        if dsts.is_empty() {
            return Ok(());
        }
        let Some(profile) = distribution::profile_for_service(tag) else {
            return self
                .send_multicast_with_routing_metric_and_attachments(
                    &dsts,
                    tag,
                    level,
                    routing_metric,
                    class,
                    body,
                    attachments.clone(),
                    options,
                )
                .await;
        };
        let all_dsts = dsts;
        let (dsts, mut legacy_dsts): (Vec<_>, Vec<_>) = all_dsts.into_iter().partition(|node| {
            self.inner.lsdb.supports_distribution_profile(
                *node,
                crate::overlay::lsdb::DistributionCapabilities::PROTOCOL_VERSION,
                profile.id(),
            )
        });
        if dsts.is_empty() {
            return self
                .send_multicast_with_routing_metric_and_attachments(
                    &legacy_dsts,
                    tag,
                    level,
                    routing_metric,
                    class,
                    body,
                    attachments.clone(),
                    options,
                )
                .await;
        }
        let level = profile.level();
        let routing_metric = profile.metric();
        let topology_epoch = self.inner.lsdb.distribution_epoch();
        let scope = distribution::TreeKey {
            source: self.inner.self_id,
            profile: profile.id(),
            group,
            group_version,
            topology_epoch,
            version: 0,
        };
        let routing = self.inner.routing.load_full();
        let routing_generation = routing.generation();
        let selected = if let Some(cached) = self
            .inner
            .distribution
            .cached_candidate(scope, routing_generation)
        {
            cached
        } else {
            self.inner
                .distribution
                .prepare_routing_generation(scope, routing_generation);
            let excluded = self.inner.distribution.failed_edges(scope);
            let mut tree_dsts = dsts.clone();
            let state = loop {
                let edges = routing.multicast_tree_edges_avoiding(
                    self.inner.self_id,
                    &tree_dsts,
                    level,
                    routing_metric,
                    &excluded,
                );
                let state = distribution::TreeState::new(
                    self.inner.self_id,
                    tree_dsts.iter().copied(),
                    edges,
                )
                .with_hop_ttl(options.transport_ttl().unwrap_or(DISTRIBUTION_HOP_TTL));
                let incompatible_relays: Vec<_> = state
                    .nodes()
                    .filter(|node| {
                        *node != self.inner.self_id
                            && !self.inner.lsdb.supports_distribution_profile(
                                *node,
                                crate::overlay::lsdb::DistributionCapabilities::PROTOCOL_VERSION,
                                profile.id(),
                            )
                    })
                    .collect();
                let uncovered: HashSet<_> = tree_dsts
                    .iter()
                    .copied()
                    .filter(|recipient| !state.is_reachable_from(self.inner.self_id, *recipient))
                    .collect();
                if incompatible_relays.is_empty() && uncovered.is_empty() {
                    break state;
                }
                let mut affected: HashSet<_> = incompatible_relays
                    .into_iter()
                    .flat_map(|relay| state.descendant_members(relay))
                    .collect();
                affected.extend(uncovered);
                if affected.is_empty() {
                    break state;
                }
                tree_dsts.retain(|recipient| !affected.contains(recipient));
                legacy_dsts.extend(affected);
                legacy_dsts.sort_unstable();
                legacy_dsts.dedup();
                if tree_dsts.is_empty() {
                    return self
                        .send_multicast_with_routing_metric_and_attachments(
                            &legacy_dsts,
                            tag,
                            level,
                            routing_metric,
                            class,
                            body,
                            attachments.clone(),
                            options,
                        )
                        .await;
                }
            };
            let tree_edges: Vec<_> = state.edges().collect();
            let recipient_path_cost = routing.tree_recipient_path_cost(
                self.inner.self_id,
                &tree_edges,
                &tree_dsts,
                level,
                routing_metric,
            );
            let key = distribution::TreeKey {
                version: distribution::tree_version(
                    self.inner.self_id,
                    profile.id(),
                    group,
                    group_version,
                    topology_epoch,
                    &state,
                ),
                ..scope
            };
            // An active voice tree that now exceeds the latency-stretch cap is
            // replaced by the compliant candidate even if that is costlier.
            let active_voice_cap_violation = self
                .inner
                .distribution
                .active_tree(scope)
                .is_some_and(|active| {
                    let active_edges: Vec<_> = active.state().edges().collect();
                    let active_members: Vec<_> = active.state().members().collect();
                    routing.active_tree_cap_violation_replaceable(
                        self.inner.self_id,
                        (&active_edges, &active_members),
                        (&tree_edges, &tree_dsts),
                        level,
                        routing_metric,
                        &excluded,
                    )
                });
            let Some(selected) = self.inner.distribution.stage_candidate_with_legacy(
                key,
                state,
                recipient_path_cost,
                routing_generation,
                legacy_dsts.iter().copied().collect(),
                active_voice_cap_violation,
            ) else {
                distribution_metrics::record_compatibility_fallback_with_context(
                    distribution_metrics::DistributionMetricContext::new(
                        profile.id(),
                        tag,
                        self.inner.self_id,
                        Some(group),
                        distribution_metrics::EdgeDirection::Local,
                    ),
                    "invalid_tree",
                );
                let mut fallback_dsts = dsts.clone();
                fallback_dsts.extend(legacy_dsts.iter().copied());
                return self
                    .send_multicast_with_routing_metric_and_attachments(
                        &fallback_dsts,
                        tag,
                        level,
                        routing_metric,
                        class,
                        body,
                        attachments.clone(),
                        options,
                    )
                    .await;
            };
            selected
        };
        legacy_dsts = selected.legacy_members().iter().copied().collect();
        legacy_dsts.sort_unstable();
        let key = selected.key();
        let state = selected.state().clone();
        if self.inner.distribution.get(key).is_none() {
            self.inner.distribution.install(key, (*state).clone());
        }
        let active = self.inner.distribution.active_tree(scope);
        if active.as_ref().map(distribution::SelectedTree::key) != Some(key) {
            let peers: Vec<_> = state
                .nodes()
                .filter(|node| *node != self.inner.self_id)
                .collect();
            if self
                .inner
                .distribution
                .begin_publish(key, peers.iter().copied())
            {
                tracing::debug!(
                    source = %self.inner.self_id,
                    profile = profile.id(),
                    group,
                    group_version,
                    topology_epoch,
                    tree_version = key.version,
                    recipients = dsts.len(),
                    tree_nodes = peers.len(),
                    "publishing distribution tree"
                );
                let overlay = self.clone();
                let control = distribution::encode_install(key, &state);
                let mut peer_rtts: Vec<_> = peers
                    .iter()
                    .filter_map(|peer| {
                        routing
                            .lookup_with_metric(*peer, level, routing_metric)
                            .map(|route| Duration::from_micros(route.latency_us))
                    })
                    .collect();
                peer_rtts.sort_unstable();
                let p95_index = peer_rtts
                    .len()
                    .saturating_mul(95)
                    .div_ceil(100)
                    .saturating_sub(1);
                let p95 = peer_rtts
                    .get(p95_index)
                    .copied()
                    .unwrap_or(Duration::from_millis(200));
                let retry_delay = (p95.saturating_mul(2) + Duration::from_millis(100))
                    .clamp(Duration::from_millis(500), Duration::from_secs(3));
                let candidate_lifetime = Duration::from_secs(10).max(retry_delay.saturating_mul(4));
                tokio::spawn(async move {
                    let deadline = Instant::now() + candidate_lifetime;
                    loop {
                        let missing = overlay.inner.distribution.pending_peers(key);
                        if missing.is_empty() {
                            return;
                        }
                        let sends = missing.into_iter().map(|peer| {
                            let overlay = overlay.clone();
                            let control = control.clone();
                            async move {
                                let _ = overlay
                                    .send_unicast_unordered_with_routing_metric(
                                        peer,
                                        distribution::DISTRIBUTION_CONTROL_SERVICE_TAG,
                                        ServiceLevel::ReliableLowLatency,
                                        RoutingMetric::ReliableLowLatencyCost,
                                        MessageClass::Control,
                                        control,
                                    )
                                    .await;
                            }
                        });
                        join_all(sends).await;
                        if Instant::now() >= deadline {
                            distribution_metrics::record_candidate_build(
                                key.profile,
                                "ack_timeout",
                            );
                            overlay.inner.distribution.expire_candidate(key);
                            return;
                        }
                        tokio::time::sleep(retry_delay).await;
                    }
                });
            }
            if active.is_none() {
                distribution_metrics::record_compatibility_fallback_with_context(
                    distribution_metrics::DistributionMetricContext::new(
                        profile.id(),
                        tag,
                        self.inner.self_id,
                        Some(group),
                        distribution_metrics::EdgeDirection::Local,
                    ),
                    "tree_pending",
                );
                let mut fallback_dsts = dsts.clone();
                fallback_dsts.extend(legacy_dsts.iter().copied());
                return self
                    .send_multicast_with_routing_metric_and_attachments(
                        &fallback_dsts,
                        tag,
                        level,
                        routing_metric,
                        class,
                        body,
                        attachments.clone(),
                        options,
                    )
                    .await;
            }
        }
        let active = self
            .inner
            .distribution
            .active_tree(scope)
            .expect("distribution candidate activated or prior active retained");
        let tree_send =
            messaging::send_multicast_tree_unordered_with_routing_metric_and_attachments(
                &self.inner.transport,
                &self.inner.routing,
                &self.inner.distribution,
                &self.inner.neighbor,
                self.inner.self_id,
                self.inner.boot_epoch,
                self.inner.ordering(),
                active.state(),
                active.key(),
                tag,
                level,
                routing_metric,
                class,
                body.clone(),
                attachments.clone(),
                options,
            );
        if legacy_dsts.is_empty() {
            return tree_send.await;
        }
        let legacy_send = self.send_multicast_with_routing_metric_and_attachments(
            &legacy_dsts,
            tag,
            level,
            routing_metric,
            class,
            body,
            attachments,
            options,
        );
        let (tree_result, legacy_result) = tokio::join!(tree_send, legacy_send);
        tree_result?;
        legacy_result
    }

    /// Send to every alive peer.
    pub async fn send_broadcast(
        &self,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_broadcast_with_options(tag, level, class, body, OverlaySendOptions::default())
            .await
    }

    /// Send to every alive peer with send options.
    pub async fn send_broadcast_with_options(
        &self,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            class,
            body,
            options,
        )
        .await
    }

    /// Send to every alive peer without opting into an ordered overlay lane.
    pub async fn send_broadcast_unordered_with_routing_metric(
        &self,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_broadcast_unordered_with_routing_metric_and_options(
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to every alive peer without an ordered lane, using an explicit metric and send options.
    pub async fn send_broadcast_unordered_with_routing_metric_and_options(
        &self,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_with_routing_metric_unordered_and_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
            options,
        )
        .await
    }

    /// Send to every alive peer and also deliver to matching services on transit nodes.
    pub async fn send_broadcast_with_transit_processing(
        &self,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_with_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to every alive peer with an explicit routing metric and also
    /// deliver to matching services on transit nodes.
    pub async fn send_broadcast_with_routing_metric_and_transit_processing(
        &self,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            routing_metric,
            class,
            body,
            true,
        )
        .await
    }

    /// Send to every alive peer with an explicit routing metric.
    pub async fn send_broadcast_with_routing_metric(
        &self,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_with_routing_metric_and_transit_processing(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            routing_metric,
            class,
            body,
            false,
        )
        .await
    }

    /// Send to every alive peer on an ordered overlay lane.
    pub async fn send_broadcast_on_lane(
        &self,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_broadcast_on_lane_with_options(
            lane,
            tag,
            level,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to every alive peer on an ordered overlay lane with send options.
    pub async fn send_broadcast_on_lane_with_options(
        &self,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        self.send_broadcast_on_lane_with_routing_metric_and_options(
            lane,
            tag,
            level,
            RoutingMetric::default_for_level(level),
            class,
            body,
            options,
        )
        .await
    }

    /// Send to every alive peer on an ordered overlay lane with an explicit metric.
    pub async fn send_broadcast_on_lane_with_routing_metric(
        &self,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
    ) -> Result<(), OverlayError> {
        self.send_broadcast_on_lane_with_routing_metric_and_options(
            lane,
            tag,
            level,
            routing_metric,
            class,
            body,
            OverlaySendOptions::default(),
        )
        .await
    }

    /// Send to every alive peer on an ordered overlay lane with an explicit metric and send options.
    pub async fn send_broadcast_on_lane_with_routing_metric_and_options(
        &self,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        options: OverlaySendOptions,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_on_lane_with_options(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            false,
            options,
        )
        .await
    }

    /// Send to every alive peer on an ordered overlay lane and optionally process on transit nodes.
    pub async fn send_broadcast_on_lane_with_routing_metric_and_transit_processing(
        &self,
        lane: LaneId,
        tag: u32,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
        class: MessageClass,
        body: Bytes,
        process_on_transit: bool,
    ) -> Result<(), OverlayError> {
        let alive = self.alive_members();
        messaging::send_broadcast_on_lane(
            &self.inner.transport,
            &self.inner.routing,
            self.inner.self_id,
            self.inner.boot_epoch,
            self.inner.ordering(),
            &alive,
            tag,
            level,
            routing_metric,
            class,
            body,
            lane,
            process_on_transit,
        )
        .await
    }

    /// Look up the next-hop for `dst` at `level`. Returns `None` if no
    /// route is known.
    pub fn route_to(&self, dst: NodeIdentifier, level: ServiceLevel) -> Option<NodeIdentifier> {
        self.inner
            .routing
            .load()
            .lookup(dst, level)
            .map(|e| e.next_hop)
    }

    /// Look up the next-hop for `dst` at `level` with an explicit routing
    /// metric. Returns `None` if no route is known.
    pub fn route_to_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
    ) -> Option<NodeIdentifier> {
        self.inner
            .routing
            .load()
            .lookup_with_metric(dst, level, routing_metric)
            .map(|e| e.next_hop)
    }

    /// Return the selected route's aggregate RTT for `dst` and `level`.
    /// The routing table accumulates advertised per-edge RTT, so this is an
    /// end-to-end estimate for the same metric used to select the route.
    pub fn route_latency_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
    ) -> Option<Duration> {
        let routing = self.inner.routing.load();
        let latency_us = routing
            .lookup_with_metric(dst, level, routing_metric)?
            .latency_us;
        (latency_us > 0).then(|| Duration::from_micros(latency_us))
    }

    pub fn voice_route_quality(&self, dst: NodeIdentifier) -> Option<VoiceRouteQuality> {
        self.voice_route_qualities(&[dst])
            .into_iter()
            .next()
            .flatten()
    }

    /// Resolve a repair alternate on demand when deferred precomputation has
    /// not populated the current routing generation. Foreground voice keeps
    /// using the cached batch lookup.
    pub fn voice_repair_route_quality(&self, dst: NodeIdentifier) -> Option<VoiceRouteQuality> {
        let mut quality = self.voice_route_quality(dst)?;
        if quality.has_alternate_first_hop() {
            return Some(quality);
        }
        let alternate = self
            .inner
            .routing
            .load()
            .lookup_avoiding_first_hop_with_metric(
                self.local_node_id(),
                dst,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
                &HashSet::new(),
                quality.next_hop(),
            );
        if let Some(alternate) = alternate {
            quality = match self.selected_voice_transport_metrics(
                alternate.next_hop,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
            ) {
                Some((transport, link)) => quality
                    .with_alternate_route_quality(
                        alternate.next_hop,
                        alternate.latency_us,
                        transport,
                        link.effective_packet_loss_ppm(),
                        link.jitter_us().max(0.0) as u64,
                    )
                    .with_alternate_reliable_transport(
                        self.inner
                            .transport
                            .best_effort_transport_is_reliable(alternate.next_hop, transport),
                    ),
                None => quality.with_alternate_route(alternate.next_hop, alternate.latency_us),
            };
        }
        Some(quality)
    }

    /// Return destination-aligned voice route qualities from one immutable
    /// routing-table snapshot while snapshotting a direct peer at most once.
    /// Multiple routed destinations commonly share next hops, especially for
    /// source-rooted voice distribution. Each result also records the best
    /// loop-free route that avoids its selected first hop when one exists.
    pub fn voice_route_qualities(&self, dsts: &[NodeIdentifier]) -> Vec<Option<VoiceRouteQuality>> {
        let level = ServiceLevel::BestEffort;
        let routing_metric = RoutingMetric::ConversationalQuality;
        let routing = self.inner.routing.load_full();
        let routes = dsts
            .iter()
            .map(|&dst| {
                let primary = routing.lookup_with_metric(dst, level, routing_metric)?;
                let alternate = routing.precomputed_voice_alternate(dst, primary.next_hop);
                Some((primary, alternate))
            })
            .collect::<Vec<_>>();
        let mut next_hop_metrics = HashMap::new();
        let mut next_hop_datagram_loss = HashMap::new();
        let mut next_hop_shedding = HashMap::new();
        let mut next_hop_reliability = HashMap::new();

        routes
            .into_iter()
            .map(|route| {
                let (primary, alternate) = route?;
                let selected = next_hop_metrics.entry(primary.next_hop).or_insert_with(|| {
                    self.selected_voice_transport_metrics(primary.next_hop, level, routing_metric)
                });
                let (transport, link) = selected.as_ref()?;
                let reliable = next_hop_reliability
                    .entry(primary.next_hop)
                    .or_insert_with(|| {
                        self.inner
                            .transport
                            .best_effort_transport_is_reliable(primary.next_hop, *transport)
                    });
                let datagram_loss = next_hop_datagram_loss
                    .entry(primary.next_hop)
                    .or_insert_with(|| self.datagram_lane_loss_ppm(primary.next_hop));
                let shedding = next_hop_shedding
                    .entry(primary.next_hop)
                    .or_insert_with(|| self.datagram_lane_shedding(primary.next_hop));
                let mut quality = VoiceRouteQuality::new(
                    primary.next_hop,
                    *transport,
                    primary.latency_us,
                    link.effective_packet_loss_ppm(),
                    link.jitter_us().max(0.0) as u64,
                )
                .with_reliable_transport(*reliable)
                .with_datagram_loss_ppm(*datagram_loss)
                .with_datagram_lane_shedding(*shedding);

                if let Some(alternate) = alternate {
                    let alternate_selected = next_hop_metrics
                        .entry(alternate.next_hop)
                        .or_insert_with(|| {
                            self.selected_voice_transport_metrics(
                                alternate.next_hop,
                                level,
                                routing_metric,
                            )
                        });
                    if let Some((alternate_transport, alternate_link)) = alternate_selected.as_ref()
                    {
                        let alternate_reliable = next_hop_reliability
                            .entry(alternate.next_hop)
                            .or_insert_with(|| {
                                self.inner.transport.best_effort_transport_is_reliable(
                                    alternate.next_hop,
                                    *alternate_transport,
                                )
                            });
                        quality = quality
                            .with_alternate_route_quality(
                                alternate.next_hop,
                                alternate.latency_us,
                                *alternate_transport,
                                alternate_link.effective_packet_loss_ppm(),
                                alternate_link.jitter_us().max(0.0) as u64,
                            )
                            .with_alternate_reliable_transport(*alternate_reliable);
                    } else {
                        quality =
                            quality.with_alternate_route(alternate.next_hop, alternate.latency_us);
                    }
                }

                Some(quality)
            })
            .collect()
    }

    /// Recipients of this node's voice tree for `group` that a route can reach
    /// through a first hop independent of the one(s) their data currently
    /// leaves on, grouped by the data first hop such a copy avoids. The data
    /// first hops come from the source tree edge whose branch holds the
    /// recipient (its bound route, and the old route during a split). The
    /// predicted detour matches what sending with `avoid_first_hop` does: the
    /// primary route unless it starts at the avoided hop, else the best route
    /// avoiding it. Recipients outside the active tree, or whose detour would
    /// still start on a data first hop, are omitted.
    pub fn voice_tree_parity_detours(
        &self,
        group: u64,
        group_version: u64,
        dsts: &[NodeIdentifier],
    ) -> Vec<(NodeIdentifier, Vec<NodeIdentifier>)> {
        if dsts.is_empty() {
            return Vec::new();
        }
        let self_id = self.inner.self_id;
        let scope = distribution::TreeKey {
            source: self_id,
            profile: distribution::VOICE_REALTIME_PROFILE_ID,
            group,
            group_version,
            topology_epoch: self.inner.lsdb.distribution_epoch(),
            version: 0,
        };
        let Some(tree) = self.inner.distribution.active_tree(scope) else {
            return Vec::new();
        };
        let state = tree.state();
        let branches: Vec<(NodeIdentifier, Vec<NodeIdentifier>)> = state
            .children(self_id)
            .iter()
            .map(|child| (*child, state.descendant_members(*child)))
            .collect();
        let routing = self.inner.routing.load();
        let level = ServiceLevel::BestEffort;
        let metric = RoutingMetric::ConversationalQuality;
        let mut grouped: Vec<(NodeIdentifier, Vec<NodeIdentifier>)> = Vec::new();
        for &dst in dsts {
            let Some((child, _)) = branches
                .iter()
                .find(|(child, members)| *child == dst || members.contains(&dst))
            else {
                continue;
            };
            let data_hops =
                self.inner
                    .distribution
                    .tree_edge_data_first_hops(tree.key(), self_id, *child);
            let Some(&avoid) = data_hops.first() else {
                continue;
            };
            let detour = routing
                .lookup_with_metric(dst, level, metric)
                .filter(|route| route.next_hop != avoid)
                .or_else(|| {
                    routing.lookup_avoiding_first_hop_with_metric(
                        self_id,
                        dst,
                        level,
                        metric,
                        &HashSet::new(),
                        avoid,
                    )
                });
            if detour.is_none_or(|route| data_hops.contains(&route.next_hop)) {
                continue;
            }
            match grouped.iter_mut().find(|(hop, _)| *hop == avoid) {
                Some((_, members)) => members.push(dst),
                None => grouped.push((avoid, vec![dst])),
            }
        }
        grouped
    }

    /// Effective packet loss of the datagram lane to `next_hop` (worst among
    /// live UDP/KCP transports), or `None` when no datagram transport is
    /// live. This diagnostic is independent of the selected voice transport.
    pub fn datagram_lane_loss_ppm(&self, next_hop: NodeIdentifier) -> Option<u32> {
        self.inner
            .transport
            .datagram_lane_effective_loss_ppm(next_hop)
    }

    /// Whether the datagram lane to `next_hop` is currently evicting at the
    /// send path. The FEC gate skips parity while true: parity sent over an
    /// evicting lane is shed before the wire, so emitting it only adds load.
    pub fn datagram_lane_shedding(&self, next_hop: NodeIdentifier) -> bool {
        self.inner.transport.datagram_lane_shedding(next_hop)
    }

    fn selected_voice_transport_metrics(
        &self,
        next_hop: NodeIdentifier,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
    ) -> Option<(TransportKind, shitspeak_s2s_transport::LinkMetrics)> {
        #[cfg(test)]
        {
            *self
                .voice_route_quality_selections
                .lock()
                .entry(next_hop)
                .or_default() += 1;
        }
        self.inner
            .transport
            .selected_live_transport_metrics(next_hop, level, routing_metric)
    }

    /// Returns true if any route can satisfy `level` for `dst`.
    pub fn has_route(&self, dst: NodeIdentifier, level: ServiceLevel) -> bool {
        self.inner.routing.load().has_route(dst, level)
    }

    /// Returns true if a route exists and its next hop currently has a live
    /// transport that can carry `level`.
    pub fn has_live_route(&self, dst: NodeIdentifier, level: ServiceLevel) -> bool {
        self.has_live_route_with_metric(dst, level, RoutingMetric::default_for_level(level))
    }

    /// Returns true if any route can satisfy `level` for `dst` using an
    /// explicit routing metric.
    pub fn has_route_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
    ) -> bool {
        self.inner
            .routing
            .load()
            .has_route_with_metric(dst, level, routing_metric)
    }

    /// Returns true if a route exists for `routing_metric` and its next hop
    /// currently has a live transport that can carry `level`.
    pub fn has_live_route_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        routing_metric: RoutingMetric,
    ) -> bool {
        if dst == self.inner.self_id {
            return true;
        }
        let Some(next_hop) = self.route_to_with_metric(dst, level, routing_metric) else {
            return false;
        };
        !self
            .inner
            .transport
            .ranked_live_transports_for(next_hop, level, routing_metric)
            .is_empty()
    }

    /// Announce graceful leave (tombstone LSA flood) to every direct
    /// neighbor, then cancel internal tasks.
    pub async fn shutdown(&self) {
        self.inner.shutdown_graceful().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::routing::RoutingTables;
    use crate::overlay::routing::dijkstra::EdgeCost;

    const TEST_MAX_FRAME_BYTES: usize = 64 * 1024;

    fn voice_tables_with_alternate(
        alternate_next_hop: NodeIdentifier,
        alternate_first_latency_us: u64,
        alternate_second_latency_us: u64,
    ) -> RoutingTables {
        let mut tables = RoutingTables::empty();
        tables.insert_table_with_adjacency(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
            HashMap::from([(
                10,
                RouteEntry {
                    next_hop: 2,
                    cost: 2,
                    latency_us: 300,
                },
            )]),
            HashMap::from([
                (
                    1,
                    vec![
                        (
                            2,
                            EdgeCost {
                                primary: 1,
                                latency_us: 100,
                            },
                        ),
                        (
                            alternate_next_hop,
                            EdgeCost {
                                primary: 4,
                                latency_us: alternate_first_latency_us,
                            },
                        ),
                    ],
                ),
                (
                    2,
                    vec![(
                        10,
                        EdgeCost {
                            primary: 1,
                            latency_us: 200,
                        },
                    )],
                ),
                (
                    alternate_next_hop,
                    vec![(
                        10,
                        EdgeCost {
                            primary: 4,
                            latency_us: alternate_second_latency_us,
                        },
                    )],
                ),
                (10, Vec::new()),
            ]),
        );
        let alternates = tables.compute_voice_alternates(1);
        tables.install_voice_alternates(alternates);
        tables
    }

    #[test]
    fn strict_unicast_frame_budget_fits_with_the_maximum_path_trace() {
        let budget = max_replication_payload_bytes_for_frame(TEST_MAX_FRAME_BYTES, 0);

        assert!(strict_unicast_replication_frame_len(budget) <= TEST_MAX_FRAME_BYTES);
        assert!(strict_unicast_replication_frame_len(budget + 1) > TEST_MAX_FRAME_BYTES);
    }

    #[test]
    fn strict_unicast_frame_budget_accounts_for_auth_overhead() {
        const AUTH_OVERHEAD_BYTES: usize = 768;

        let budget =
            max_replication_payload_bytes_for_frame(TEST_MAX_FRAME_BYTES, AUTH_OVERHEAD_BYTES);

        assert!(
            strict_unicast_replication_frame_len(budget + AUTH_OVERHEAD_BYTES)
                <= TEST_MAX_FRAME_BYTES
        );
        assert!(
            strict_unicast_replication_frame_len(budget + AUTH_OVERHEAD_BYTES + 1)
                > TEST_MAX_FRAME_BYTES
        );
    }

    #[tokio::test]
    async fn voice_route_qualities_selects_once_per_unique_next_hop_and_aligns_results() {
        let (transport, _receivers) =
            ConnectionManager::test_with_live_streams(1, 2, &[TransportKind::Tcp]);
        let _peer_three_rx = transport.test_install_live_stream(3, TransportKind::Tcp);
        transport.record_peer_rtt(2, TransportKind::Tcp, Duration::from_millis(17));
        transport.record_peer_rtt(3, TransportKind::Tcp, Duration::from_millis(29));

        let inner = runtime::OverlayInner::new(
            transport,
            OverlayConfig::new(Vec::new()),
            Arc::new(AtomicU64::new(0)),
            ReplicationServices::ALL,
            ApplicationServices::ALL,
            None,
            Vec::new(),
        );
        let mut tables = RoutingTables::empty();
        tables.insert_table(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
            HashMap::from([
                (
                    10,
                    RouteEntry {
                        next_hop: 2,
                        cost: 1,
                        latency_us: 1_000,
                    },
                ),
                (
                    11,
                    RouteEntry {
                        next_hop: 2,
                        cost: 1,
                        latency_us: 2_000,
                    },
                ),
                (
                    12,
                    RouteEntry {
                        next_hop: 3,
                        cost: 1,
                        latency_us: 3_000,
                    },
                ),
                (
                    13,
                    RouteEntry {
                        next_hop: 4,
                        cost: 1,
                        latency_us: 4_000,
                    },
                ),
            ]),
        );
        let alternates = tables.compute_voice_alternates(1);
        tables.install_voice_alternates(alternates);
        inner.routing.store(Arc::new(tables));
        let network = OverlayNetwork {
            inner: Arc::new(inner),
            voice_route_quality_selections: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        };

        let qualities = network.voice_route_qualities(&[10, 11, 10, 12, 13, 13, 99]);

        assert_eq!(qualities.len(), 7);
        let first = qualities[0].expect("first route quality");
        let second = qualities[1].expect("second route quality");
        let duplicate = qualities[2].expect("duplicate route quality");
        let third = qualities[3].expect("third route quality");
        assert_eq!((first.next_hop(), first.path_latency_us()), (2, 1_000));
        assert_eq!((second.next_hop(), second.path_latency_us()), (2, 2_000));
        assert_eq!(duplicate, first);
        assert_eq!((third.next_hop(), third.path_latency_us()), (3, 3_000));
        assert_eq!(first.transport(), TransportKind::Tcp);
        assert_eq!(third.transport(), TransportKind::Tcp);
        assert!(qualities[4].is_none());
        assert!(qualities[5].is_none());
        assert!(qualities[6].is_none());
        let routing = network.inner.routing.load();
        assert!(routing.has_precomputed_voice_alternate(10, 2));
        assert!(routing.has_precomputed_voice_alternate(13, 4));
        assert_eq!(
            *network.voice_route_quality_selections.lock(),
            HashMap::from([(2, 1), (3, 1), (4, 1)]),
            "shared next hops and missing-peer None results must be cached within the batch",
        );
    }

    #[test]
    fn voice_route_quality_rejects_same_hop_alternates() {
        let quality = VoiceRouteQuality::new(2, TransportKind::Udp, 10, 20, 30);

        assert!(
            std::panic::catch_unwind(|| quality.with_alternate_route(2, 40)).is_err(),
            "a topology-only alternate must use another first hop",
        );
        assert!(
            std::panic::catch_unwind(|| {
                quality.with_alternate_route_quality(2, 40, TransportKind::Tcp, 50, 60)
            })
            .is_err(),
            "a measured alternate must use another first hop",
        );
    }

    #[tokio::test]
    async fn voice_repair_resolves_alternate_before_background_precomputation() {
        let (transport, _receivers) =
            ConnectionManager::test_with_live_streams(1, 2, &[TransportKind::Tcp]);
        let _alternate_rx = transport.test_install_live_stream(3, TransportKind::Tcp);
        transport.record_peer_rtt(2, TransportKind::Tcp, Duration::from_millis(17));
        transport.record_peer_rtt(3, TransportKind::Tcp, Duration::from_millis(29));
        let inner = runtime::OverlayInner::new(
            transport,
            OverlayConfig::new(Vec::new()),
            Arc::new(AtomicU64::new(0)),
            ReplicationServices::ALL,
            ApplicationServices::ALL,
            None,
            Vec::new(),
        );
        let tables = voice_tables_with_alternate(3, 400, 500);
        tables.install_voice_alternates(HashMap::new());
        inner.routing.store(Arc::new(tables));
        let network = OverlayNetwork {
            inner: Arc::new(inner),
            voice_route_quality_selections: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        };
        assert_eq!(
            network
                .voice_route_quality(10)
                .unwrap()
                .alternate_next_hop(),
            None
        );
        let voice = crate::application::voice::send::OverlayVoiceTransport::new(network);
        let quality =
            crate::application::voice::send::VoiceTransport::voice_repair_route_quality(&voice, 10)
                .unwrap();
        assert_eq!(quality.next_hop(), 2);
        assert_eq!(quality.alternate_next_hop(), Some(3));
        assert!(quality.alternate_reliable());
    }

    #[tokio::test]
    async fn voice_route_qualities_include_loop_free_alternate_from_the_same_batch() {
        let (transport, _receivers) =
            ConnectionManager::test_with_live_streams(1, 2, &[TransportKind::Tcp]);
        let _alternate_rx = transport.test_install_live_stream(3, TransportKind::Tcp);
        transport.record_peer_rtt(2, TransportKind::Tcp, Duration::from_millis(17));
        transport.record_peer_rtt(3, TransportKind::Tcp, Duration::from_millis(29));

        let inner = runtime::OverlayInner::new(
            transport,
            OverlayConfig::new(Vec::new()),
            Arc::new(AtomicU64::new(0)),
            ReplicationServices::ALL,
            ApplicationServices::ALL,
            None,
            Vec::new(),
        );
        let tables = voice_tables_with_alternate(3, 400, 500);
        let first_generation = tables.generation();
        let first_generation_searches = tables.voice_alternate_searches();
        assert!(first_generation_searches > 0);
        inner.routing.store(Arc::new(tables));
        let network = OverlayNetwork {
            inner: Arc::new(inner),
            voice_route_quality_selections: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        };

        let qualities = network.voice_route_qualities(&[10, 10]);

        let quality = qualities[0].expect("primary route quality");
        assert_eq!(qualities[1], Some(quality));
        assert_eq!((quality.next_hop(), quality.path_latency_us()), (2, 300));
        assert!(quality.has_alternate_first_hop());
        assert_eq!(quality.alternate_next_hop(), Some(3));
        assert_eq!(quality.alternate_path_latency_us(), Some(900));
        assert_eq!(quality.alternate_transport(), Some(TransportKind::Tcp));
        assert_eq!(quality.alternate_loss_ppm(), Some(0));
        assert_eq!(quality.alternate_jitter_us(), Some(0));
        assert_eq!(
            network.voice_route_qualities(&[10]),
            vec![Some(quality)],
            "a later batch must reuse the generation-scoped alternate route",
        );
        assert_eq!(
            network.inner.routing.load().voice_alternate_searches(),
            first_generation_searches,
            "voice batches must not perform alternate path searches",
        );
        let replacement_tables = voice_tables_with_alternate(4, 600, 700);
        let replacement_generation = replacement_tables.generation();
        let replacement_searches = replacement_tables.voice_alternate_searches();
        assert_ne!(replacement_generation, first_generation);
        network.inner.routing.store(Arc::new(replacement_tables));
        let replacement = network
            .voice_route_quality(10)
            .expect("replacement quality");
        assert_eq!(replacement.alternate_next_hop(), Some(4));
        assert_eq!(replacement.alternate_path_latency_us(), Some(1_300));
        assert_eq!(replacement.alternate_transport(), None);
        assert_eq!(replacement.alternate_loss_ppm(), None);
        assert_eq!(replacement.alternate_jitter_us(), None);
        let routing = network.inner.routing.load();
        assert_eq!(routing.generation(), replacement_generation);
        assert_eq!(routing.voice_alternate_searches(), replacement_searches);
        assert!(routing.has_precomputed_voice_alternate(10, 2));
        assert_eq!(
            *network.voice_route_quality_selections.lock(),
            HashMap::from([(2, 3), (3, 2), (4, 1)]),
            "direct peers must be selected at most once within each batch",
        );
    }
}
