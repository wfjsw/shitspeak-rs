//! Local LSA emission + flood propagation.
//!
//! ## Local emission
//!
//! Owns `(boot_epoch, next_seq)`. A `Notify` is signaled on:
//!  * Direct-link change (neighbor up/down/cost-change > threshold).
//!  * Periodic refresh tick (`lsa_refresh_interval`).
//!  * Graceful shutdown (one final tombstone LSA).
//!
//! Each emission builds an `LinkStateAdvert` from the current direct-
//! neighbor table, increments `next_seq`, admits to the local LSDB, and
//! floods to every direct neighbor.
//!
//! ## Flood propagation
//!
//! Inbound `LsaFlood` arms attempt to admit each LSA. Accepted LSAs are
//! re-flooded to every direct neighbor *except* the sender. Stale/below-
//! floor LSAs are dropped silently — flood quiesces naturally.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;
use tokio::time::interval;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

#[cfg(feature = "pre-release-workload")]
static PRE_RELEASE_METRIC_LSA_EMISSIONS: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "pre-release-workload")]
pub(crate) fn pre_release_metric_lsa_emissions() -> u64 {
    PRE_RELEASE_METRIC_LSA_EMISSIONS.load(Ordering::Relaxed)
}

use shitspeak_core::NodeIdentifier;
use shitspeak_proto::s2s_overlay_proto as pb;
use shitspeak_s2s_transport::{
    ConnectionManager, MessageClass, SendOptions, ServiceLevel, TransportKind,
};

use super::super::config::OverlayConfig;
use super::super::discovery::learn_from_lsa;
use super::super::duplicate::{DuplicateDetector, DuplicateEvidenceKind};
use super::super::neighbor::monitor::{NeighborMonitor, NeighborSnapshot, NeighborTransportMetric};
use super::super::proto::{OverlayBody, encode_message, wrap};
use super::super::routing::dijkstra::{
    MIN_ROUTE_LOSS_EXCLUSION_SAMPLES, level_bit, level_loss_inputs,
};
use super::congestion::{CongestionInput, CongestionTable};
use super::quarantine::QuarantineTable;
use super::store::{
    AdmissionResult, ApplicationServices, DistributionCapabilities, LinkAdvertised, LinkLoad,
    LinkStateDb, LinkTransportAdvertised, LsaEntry, MAX_UPPER_LAYER_CAPABILITIES_BYTES, ReplicationServices,
    STRICT_REPLICATION_TRANSIT_PROTOCOL_VERSION, is_strictly_newer,
};

#[cfg(test)]
use super::store::STRICT_REPLICATION_PROTOCOL_VERSION;

const RTT_GATE_BUCKET_US: u64 = 25_000;
const JITTER_GATE_BUCKET_US: u64 = 10_000;
const LOSS_GATE_BUCKET_PPM: u32 = 50_000;
const VOICE_UDP_LOSS_GATE_BUCKET_PPM: u32 = 10_000;
const VOICE_UDP_REPAIR_LOSS_START_PPM: u32 = 10_000;
pub(crate) const VOICE_UDP_FULL_DUP_LOSS_PPM: u32 = 30_000;
const VOICE_UDP_REPAIR_JITTER_START_US: u64 = 40_000;
const DATAGRAM_DELAY_GATE_BUCKET_US: u64 = 20_000;
const STREAM_DELAY_GATE_BUCKET_US: u64 = 250_000;

/// Local-LSA emitter state.
pub struct LsaEmitter {
    pub self_id: NodeIdentifier,
    pub boot_epoch: u64,
    pub max_users: Arc<AtomicU64>,
    force_next_emit: AtomicBool,
    next_seq: AtomicU64,
    /// Whether this node asks peers not to use it as a transit router.
    transit_disabled: AtomicBool,
    strict_replication_enabled: AtomicBool,
    strict_replication_protocol_version: AtomicU32,
    strict_replication_transit_protocol_version: AtomicU32,
    upper_layer_capabilities: parking_lot::RwLock<Option<Vec<u8>>>,
    content_replication_enabled: AtomicBool,
    owner_replication_enabled: AtomicBool,
    voice_service_enabled: AtomicBool,
    distribution_capabilities: parking_lot::RwLock<DistributionCapabilities>,
    /// Last cost/breakdown tuple per neighbor we published. Used to apply the
    /// cost-change-threshold filter.
    last_published: parking_lot::Mutex<HashMap<NodeIdentifier, LinkGate>>,
    /// Local listen addresses. Captured at construction.
    self_addresses: Vec<shitspeak_s2s_transport::PeerAddress>,
    /// Notify to wake the emitter task on neighbor change.
    pub trigger: Notify,
    last_emitted_content: parking_lot::Mutex<Option<(ContentFingerprint, Instant)>>,
    /// Origin-side route-exclusion latch per neighbor (see `quarantined_snapshot`).
    quarantine: parking_lot::Mutex<QuarantineTable>,
    /// Origin-side congestion latch and smoothed queue delays per neighbor
    /// (see `apply_congestion`). Never locked together with `quarantine`.
    congestion: parking_lot::Mutex<CongestionTable>,
}

impl LsaEmitter {
    pub fn new(
        self_id: NodeIdentifier,
        boot_epoch: u64,
        self_addresses: Vec<shitspeak_s2s_transport::PeerAddress>,
        max_users: Arc<AtomicU64>,
        route_transit_messages: bool,
        replication_services: ReplicationServices,
        application_services: ApplicationServices,
    ) -> Self {
        Self {
            self_id,
            boot_epoch,
            max_users,
            force_next_emit: AtomicBool::new(false),
            transit_disabled: AtomicBool::new(!route_transit_messages),
            strict_replication_enabled: AtomicBool::new(replication_services.strict()),
            strict_replication_protocol_version: AtomicU32::new(0),
            // Legacy tag 17 remains version 2 during the rolling transition.
            // The upper layer owns the authoritative generic payload.
            strict_replication_transit_protocol_version: AtomicU32::new(
                STRICT_REPLICATION_TRANSIT_PROTOCOL_VERSION,
            ),
            upper_layer_capabilities: parking_lot::RwLock::new(None),
            content_replication_enabled: AtomicBool::new(replication_services.content()),
            owner_replication_enabled: AtomicBool::new(replication_services.owner()),
            voice_service_enabled: AtomicBool::new(application_services.voice()),
            distribution_capabilities: parking_lot::RwLock::new(
                application_services.distribution().clone(),
            ),
            next_seq: AtomicU64::new(1),
            last_published: parking_lot::Mutex::new(HashMap::new()),
            self_addresses,
            trigger: Notify::new(),
            last_emitted_content: parking_lot::Mutex::new(None),
            quarantine: parking_lot::Mutex::new(QuarantineTable::new()),
            congestion: parking_lot::Mutex::new(CongestionTable::new()),
        }
    }

    /// Sample the transport's per-peer link load into the congestion table.
    /// Returns whether any latch or advertised delay bucket changed, so the
    /// caller wakes the emitter. Reads cheap per-peer atomics only.
    pub(crate) fn sample_congestion(
        &self,
        transport: &ConnectionManager,
        cfg: &OverlayConfig,
    ) -> bool {
        // A neighbor whose BestEffort is loss-quarantined is not an alternate
        // datagram egress. The quarantine lock is released before the
        // congestion lock is taken (the two are never held together).
        let loss_excluded = self.quarantine.lock().best_effort_excluded_peers();
        let inputs: Vec<(NodeIdentifier, CongestionInput)> = transport
            .link_loads()
            .into_iter()
            .map(|(node, load)| {
                let input = CongestionInput::from_load(&load)
                    .with_best_effort_loss_excluded(loss_excluded.contains(&node));
                (node, input)
            })
            .collect();
        self.congestion
            .lock()
            .observe_all(Instant::now(), &inputs, cfg)
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq.fetch_add(1, Ordering::SeqCst)
    }

    /// Notify the emitter that something changed and an LSA should be sent.
    pub fn poke(&self) {
        self.trigger.notify_one();
    }

    /// Force the next poke to emit even if neighbor costs did not change.
    pub fn poke_force(&self) {
        self.force_next_emit.store(true, Ordering::Relaxed);
        self.trigger.notify_one();
    }

    pub fn transit_disabled(&self) -> bool {
        self.transit_disabled.load(Ordering::Relaxed)
    }

    pub fn update_route_transit_messages(&self, enabled: bool) {
        self.transit_disabled.store(!enabled, Ordering::Relaxed);
        self.poke_force();
    }

    pub fn replication_services(&self) -> ReplicationServices {
        ReplicationServices::new(
            self.strict_replication_enabled.load(Ordering::Relaxed),
            self.content_replication_enabled.load(Ordering::Relaxed),
            self.owner_replication_enabled.load(Ordering::Relaxed),
        )
    }

    /// Cumulative strict-replication protocol version advertised in local
    /// LSAs. Cluster use is gated by the minimum version visible in active
    /// LSAs.
    pub fn strict_replication_protocol_version(&self) -> u32 {
        self.strict_replication_protocol_version
            .load(Ordering::Relaxed)
    }

    /// Cumulative strict-replication protocol version this overlay can relay
    /// opaquely, independent of local replication participation/readiness.
    pub fn strict_replication_transit_protocol_version(&self) -> u32 {
        self.strict_replication_transit_protocol_version
            .load(Ordering::Relaxed)
    }

    /// Return the opaque upper-layer capability payload without interpreting
    /// its schema. `None` retains legacy-advertisement presence semantics.
    pub(crate) fn upper_layer_capabilities(&self) -> Option<Vec<u8>> {
        self.upper_layer_capabilities.read().clone()
    }

    /// Replace the opaque upper-layer capability payload and schedule an LSA
    /// when its bytes or presence changed. Returns `false` for unchanged or
    /// oversized payloads.
    pub(crate) fn update_upper_layer_capabilities(&self, capabilities: Option<Vec<u8>>) -> bool {
        if capabilities
            .as_ref()
            .is_some_and(|payload| payload.len() > MAX_UPPER_LAYER_CAPABILITIES_BYTES)
        {
            return false;
        }
        let mut current = self.upper_layer_capabilities.write();
        if *current == capabilities {
            return false;
        }
        *current = capabilities;
        drop(current);
        self.poke_force();
        true
    }

    /// Atomically transform the opaque upper-layer payload. The overlay
    /// supplies the current bytes to the caller but never interprets them.
    /// This lets independent upper layers merge their entries without a
    /// read/replace race.
    pub(crate) fn modify_upper_layer_capabilities<E>(
        &self,
        update: impl FnOnce(Option<&[u8]>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<bool, E> {
        let mut current = self.upper_layer_capabilities.write();
        let next = update(current.as_deref())?;
        if next
            .as_ref()
            .is_some_and(|payload| payload.len() > MAX_UPPER_LAYER_CAPABILITIES_BYTES)
            || *current == next
        {
            return Ok(false);
        }
        *current = next;
        drop(current);
        self.poke_force();
        Ok(true)
    }

    /// Update deprecated strict-replication wire fields during a rolling
    /// upgrade. The overlay publishes these raw values without deriving them.
    pub(crate) fn update_legacy_strict_replication_protocol_versions(
        &self,
        participant: u32,
        transit: u32,
    ) -> bool {
        let participant_changed = self
            .strict_replication_protocol_version
            .swap(participant, Ordering::Relaxed)
            != participant;
        let transit_changed = self
            .strict_replication_transit_protocol_version
            .swap(transit, Ordering::Relaxed)
            != transit;
        let changed = participant_changed || transit_changed;
        if changed {
            self.poke_force();
        }
        changed
    }

    pub fn application_services(&self) -> ApplicationServices {
        ApplicationServices::with_distribution_capabilities(
            self.voice_service_enabled.load(Ordering::Relaxed),
            self.distribution_capabilities.read().clone(),
        )
    }

    /// Publish a new generic distribution capability set in the next LSA.
    /// Profile registration uses this to make activation decisions visible to
    /// every potential relay through the normal LSDB flood path.
    pub fn update_distribution_capabilities(&self, capabilities: DistributionCapabilities) {
        *self.distribution_capabilities.write() = capabilities;
        self.poke_force();
    }

    pub fn update_replication_services(&self, services: ReplicationServices) {
        self.strict_replication_enabled
            .store(services.strict(), Ordering::Relaxed);
        self.content_replication_enabled
            .store(services.content(), Ordering::Relaxed);
        self.owner_replication_enabled
            .store(services.owner(), Ordering::Relaxed);
        self.poke_force();
    }
}

#[derive(Clone, Debug)]
struct LsaContent {
    tombstone: bool,
    addresses: Vec<shitspeak_s2s_transport::PeerAddress>,
    links: Vec<LinkAdvertised>,
    max_users: u64,
    transit_disabled: bool,
    replication_services: ReplicationServices,
    application_services: ApplicationServices,
    strict_replication_protocol_version: u32,
    strict_replication_transit_protocol_version: u32,
    upper_layer_capabilities: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ContentFingerprint {
    identity: u64,
    gate: u64,
}

/// Route-exclusion latch of every neighbor, from the monitor snapshot.
///
/// Each neighbor's `excluded_levels` is set from the quarantine table, which
/// observes the raw (unfloored) evidence. Departed neighbors are then dropped
/// from the table. The snapshot's `excluded_levels` is still 0 when the link is
/// built below, so the observed evidence is never the legacy floor.
fn quarantined_snapshot(
    emitter: &LsaEmitter,
    monitor: &NeighborMonitor,
    cfg: &OverlayConfig,
) -> Vec<NeighborSnapshot> {
    let mut snap = monitor.snapshot();
    let now = Instant::now();
    {
        let mut quarantine = emitter.quarantine.lock();
        for n in &mut snap {
            let link = link_from_snapshot(n, cfg);
            let inputs = [
                level_loss_inputs(&link, ServiceLevel::Reliable, cfg),
                level_loss_inputs(&link, ServiceLevel::ReliableLowLatency, cfg),
                level_loss_inputs(&link, ServiceLevel::BestEffort, cfg),
            ];
            n.excluded_levels = quarantine.observe(n.node_id, now, inputs, cfg);
        }
        let live: HashSet<NodeIdentifier> = snap.iter().map(|n| n.node_id).collect();
        quarantine.retain_peers(&live, now, cfg);
    }
    // The congestion latches and delays are advanced by `sample_congestion`
    // and only read here; the advertised utilization is held (decays) per
    // snapshot, on the same table.
    {
        let mut congestion = emitter.congestion.lock();
        apply_utilization(&mut snap, &mut congestion, now, cfg);
        apply_congestion(&mut snap, &congestion, cfg);
    }
    snap
}

/// Set each neighbor's advertised congestion fields from the congestion table.
///
/// With `route_congestion_advertise` off the three congestion fields are 0, so
/// the LSA is wire-identical to one from a node without the feature. Delivery
/// rate and utilization are not congestion fields and are left alone.
fn apply_congestion(snap: &mut [NeighborSnapshot], table: &CongestionTable, cfg: &OverlayConfig) {
    for n in snap {
        n.load = if cfg.route_congestion_advertise() {
            let (datagram_delay_us, stream_delay_us) = table.advertised_delays_us(n.node_id);
            n.load
                .with_datagram_queue_delay_us(datagram_delay_us)
                .with_stream_queue_delay_us(stream_delay_us)
                .with_congested_levels(table.bits(n.node_id))
        } else {
            n.load
                .with_datagram_queue_delay_us(0)
                .with_stream_queue_delay_us(0)
                .with_congested_levels(0)
        };
    }
}

/// Replace each neighbor's raw utilization with the advertised one: it rises
/// at once and falls by half-life decay (see
/// `CongestionTable::advertise_utilization`), so an edge that saturates, sheds
/// its flows and reads idle is not instantly restored (and refilled). A
/// neighbor with no delivery-rate estimate, or any neighbor while the capacity
/// term is off, advertises 0 at once.
fn apply_utilization(
    snap: &mut [NeighborSnapshot],
    table: &mut CongestionTable,
    now: Instant,
    cfg: &OverlayConfig,
) {
    for n in snap {
        let raw = (cfg.route_capacity_enabled() && n.load.delivery_rate_bps() > 0)
            .then(|| n.load.utilization_ppm());
        let advertised = table.advertise_utilization(n.node_id, now, raw, cfg);
        n.load = n.load.with_utilization_ppm(advertised);
    }
}

/// Advertised link for a neighbor snapshot.
///
/// For each latched level, the fields a receiver that predates the latch reads
/// for that level are floored at the legacy exclusion bar
/// (`max_route_packet_loss_ppm`, confident samples), so it still excludes the
/// edge. New receivers honour `excluded_levels` instead, so nothing else is
/// floored and a non-latched level keeps its raw evidence:
///
/// * Reliable: the TCP transport metric (read first) and the link loss.
/// * ReliableLowLatency: the KCP/QUIC transport metrics (read first) and the
///   link loss.
/// * BestEffort: the datagram lane (read first when present). Floored values
///   are non-zero, so the lane is always read.
fn link_from_snapshot(n: &NeighborSnapshot, cfg: &OverlayConfig) -> LinkAdvertised {
    let latched = |level: ServiceLevel| n.excluded_levels & level_bit(level) != 0;
    let reliable = latched(ServiceLevel::Reliable);
    let rll = latched(ServiceLevel::ReliableLowLatency);
    let best_effort = latched(ServiceLevel::BestEffort);
    let floor_ppm = cfg.max_route_packet_loss_ppm();
    let floor = |floored: bool, loss_ppm: u32, samples: u64| {
        if floored {
            (
                loss_ppm.max(floor_ppm),
                samples.max(MIN_ROUTE_LOSS_EXCLUSION_SAMPLES),
            )
        } else {
            (loss_ppm, samples)
        }
    };
    let (loss_ppm, loss_sample_count) = floor(reliable || rll, n.loss_ppm, n.loss_sample_count);
    let (datagram_loss_ppm, datagram_loss_sample_count) = floor(
        best_effort,
        n.datagram_loss_ppm,
        n.datagram_loss_sample_count,
    );
    LinkAdvertised {
        neighbor: n.node_id,
        rtt_us: n.rtt_us,
        jitter_us: n.jitter_us,
        throughput_bps: n.throughput_bps,
        observed_recv_bps: n.observed_recv_bps,
        observed_sent_bps: n.observed_sent_bps,
        throughput_confidence_ppm: n.throughput_confidence_ppm,
        transports_mask: n.transports_mask,
        loss_ppm,
        probe_loss_ppm: n.probe_loss_ppm,
        native_loss_ppm: n.native_loss_ppm,
        data_health_ppm: n.data_health_ppm,
        loss_sample_count,
        datagram_loss_ppm,
        datagram_loss_sample_count,
        datagram_rtt_us: n.datagram_rtt_us,
        datagram_jitter_us: n.datagram_jitter_us,
        excluded_levels: n.excluded_levels,
        load: n.load,
        transport_metrics: n
            .transport_metrics
            .iter()
            .map(|metric| {
                let floored = match metric.transport() {
                    TransportKind::Tcp => reliable,
                    TransportKind::Kcp | TransportKind::Quic => rll,
                    TransportKind::Udp => false,
                };
                let (loss_ppm, loss_sample_count) =
                    floor(floored, metric.loss_ppm(), metric.loss_sample_count());
                LinkTransportAdvertised::new(
                    metric.transport(),
                    metric.rtt_us(),
                    metric.jitter_us(),
                    loss_ppm,
                    loss_sample_count,
                )
            })
            .collect(),
    }
}

fn build_local_lsa_content(
    emitter: &LsaEmitter,
    snap: &[NeighborSnapshot],
    tombstone: bool,
    cfg: &OverlayConfig,
) -> LsaContent {
    let links = if tombstone {
        Vec::new()
    } else {
        snap.iter().map(|n| link_from_snapshot(n, cfg)).collect()
    };
    LsaContent {
        tombstone,
        addresses: if tombstone {
            Vec::new()
        } else {
            emitter.self_addresses.clone()
        },
        links,
        max_users: if tombstone {
            0
        } else {
            emitter.max_users.load(Ordering::Relaxed)
        },
        transit_disabled: if tombstone {
            false
        } else {
            emitter.transit_disabled()
        },
        replication_services: if tombstone {
            ReplicationServices::NONE
        } else {
            emitter.replication_services()
        },
        application_services: if tombstone {
            ApplicationServices::none()
        } else {
            emitter.application_services()
        },
        strict_replication_protocol_version: if tombstone {
            0
        } else {
            emitter.strict_replication_protocol_version()
        },
        strict_replication_transit_protocol_version: if tombstone {
            0
        } else {
            emitter.strict_replication_transit_protocol_version()
        },
        upper_layer_capabilities: if tombstone {
            None
        } else {
            emitter.upper_layer_capabilities()
        },
    }
}

fn stamp_local_lsa(emitter: &LsaEmitter, content: LsaContent) -> LsaEntry {
    LsaEntry {
        origin: emitter.self_id,
        boot_epoch: emitter.boot_epoch,
        seq: emitter.next_seq(),
        ts_local_received: Instant::now(),
        tombstone: content.tombstone,
        addresses: content.addresses,
        links: content.links,
        max_users: content.max_users,
        transit_disabled: content.transit_disabled,
        replication_services: content.replication_services,
        application_services: content.application_services,
        strict_replication_protocol_version: content.strict_replication_protocol_version,
        strict_replication_transit_protocol_version: content
            .strict_replication_transit_protocol_version,
        upper_layer_capabilities: content.upper_layer_capabilities,
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct LinkGate {
    rtt_us: u64,
    jitter_us: u64,
    throughput_bps: u64,
    observed_sent_bps: u64,
    throughput_confidence_ppm: u32,
    transports_mask: u32,
    loss_ppm: u32,
    loss_confident: bool,
    excessive_loss: bool,
    excluded_levels: u32,
    voice_udp: VoiceUdpGate,
    voice_datagram: VoiceDatagramGate,
    datagram_queue_delay_us: u64,
    stream_queue_delay_us: u64,
    congested_levels: u32,
    /// Whether the origin has a delivery-rate estimate. Receivers only test the
    /// advertised rate against zero (all cost effects go through the
    /// utilization gate), so its magnitude is deliberately not gated: it would
    /// flood LSAs, and restart a pending metric hold, for no routing effect.
    /// The LSA still carries the current value whenever one is emitted.
    delivery_rate_present: bool,
    utilization_gate_ppm: u32,
}

impl LinkGate {
    fn from_snapshot(n: &NeighborSnapshot, cfg: &OverlayConfig) -> Self {
        Self::from_parts(
            n.rtt_us,
            n.jitter_us,
            n.throughput_bps,
            n.observed_sent_bps,
            n.throughput_confidence_ppm,
            n.transports_mask,
            n.loss_ppm,
            n.loss_sample_count,
            voice_udp_gate_from_neighbor_metrics(&n.transport_metrics),
            n.datagram_loss_ppm,
            n.datagram_loss_sample_count,
            n.excluded_levels,
            n.load,
            cfg,
        )
    }

    fn from_link(link: &LinkAdvertised, cfg: &OverlayConfig) -> Self {
        Self::from_parts(
            link.rtt_us,
            link.jitter_us,
            link.throughput_bps,
            link.observed_sent_bps,
            link.throughput_confidence_ppm,
            link.transports_mask,
            link.loss_ppm,
            link.loss_sample_count,
            voice_udp_gate_from_link_metrics(&link.transport_metrics),
            link.datagram_loss_ppm,
            link.datagram_loss_sample_count,
            link.excluded_levels,
            link.load,
            cfg,
        )
    }

    fn from_parts(
        rtt_us: u64,
        jitter_us: u64,
        throughput_bps: u64,
        observed_sent_bps: u64,
        throughput_confidence_ppm: u32,
        transports_mask: u32,
        loss_ppm: u32,
        loss_sample_count: u64,
        voice_udp: VoiceUdpGate,
        datagram_loss_ppm: u32,
        datagram_loss_sample_count: u64,
        excluded_levels: u32,
        load: LinkLoad,
        cfg: &OverlayConfig,
    ) -> Self {
        let utilization_ppm = load.utilization_ppm();
        let utilization_gate_ppm = if utilization_ppm <= cfg.route_capacity_knee_ppm() {
            0
        } else {
            round_up_u32(utilization_ppm, 100_000).min(1_000_000)
        };
        let loss_ppm = round_up_u32(loss_ppm, LOSS_GATE_BUCKET_PPM).min(1_000_000);
        let loss_confident = loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        Self {
            rtt_us: round_up_u64(rtt_us, RTT_GATE_BUCKET_US),
            jitter_us: round_up_u64(jitter_us, JITTER_GATE_BUCKET_US),
            throughput_bps: round_down_throughput_gate(throughput_bps),
            observed_sent_bps: round_down_throughput_gate(observed_sent_bps),
            throughput_confidence_ppm: round_up_u32(
                throughput_confidence_ppm,
                LOSS_GATE_BUCKET_PPM,
            )
            .min(1_000_000),
            transports_mask,
            loss_ppm,
            loss_confident,
            excessive_loss: loss_confident && loss_ppm >= cfg.max_route_packet_loss_ppm(),
            excluded_levels,
            voice_udp,
            voice_datagram: voice_datagram_gate(datagram_loss_ppm, datagram_loss_sample_count),
            datagram_queue_delay_us: round_up_u64(
                load.datagram_queue_delay_us(),
                DATAGRAM_DELAY_GATE_BUCKET_US,
            ),
            stream_queue_delay_us: round_up_u64(
                load.stream_queue_delay_us(),
                STREAM_DELAY_GATE_BUCKET_US,
            ),
            congested_levels: load.congested_levels(),
            delivery_rate_present: load.delivery_rate_bps() > 0,
            utilization_gate_ppm,
        }
    }

    fn service_eligibility(self, cfg: &OverlayConfig) -> ServiceEligibility {
        if self.excessive_loss {
            return ServiceEligibility::default();
        }
        let latched = |level: ServiceLevel| self.excluded_levels & level_bit(level) != 0;
        ServiceEligibility {
            best_effort: self.transports_mask & cfg.best_effort_transports_mask() != 0
                && !latched(ServiceLevel::BestEffort),
            reliable: self.transports_mask & cfg.reliable_transports_mask() != 0
                && !latched(ServiceLevel::Reliable),
            reliable_low_latency: self.transports_mask & cfg.rll_transports_mask() != 0
                && !latched(ServiceLevel::ReliableLowLatency),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ServiceEligibility {
    best_effort: bool,
    reliable: bool,
    reliable_low_latency: bool,
}

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
struct VoiceUdpGate {
    loss_ppm: u32,
    jitter_us: u64,
    loss_confident: bool,
    repair_loss_active: bool,
    full_dup_loss_active: bool,
    repair_jitter_active: bool,
}

fn voice_udp_gate(loss_ppm: u32, jitter_us: u64, loss_sample_count: u64) -> VoiceUdpGate {
    let loss_ppm = round_up_u32(loss_ppm, VOICE_UDP_LOSS_GATE_BUCKET_PPM).min(1_000_000);
    let jitter_us = round_up_u64(jitter_us, JITTER_GATE_BUCKET_US);
    let loss_confident = loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
    VoiceUdpGate {
        loss_ppm,
        jitter_us,
        loss_confident,
        repair_loss_active: loss_ppm >= VOICE_UDP_REPAIR_LOSS_START_PPM,
        full_dup_loss_active: loss_ppm >= VOICE_UDP_FULL_DUP_LOSS_PPM,
        repair_jitter_active: jitter_us >= VOICE_UDP_REPAIR_JITTER_START_US,
    }
}

/// Urgent voice-lane gate over the *active datagram lane* signal
/// (`LinkAdvert.datagram_loss_ppm`), independent of the UDP transport metric.
/// Reuses the same loss thresholds as the UDP voice gate; the datagram lane is
/// where voice actually rides, so its degradation must trigger prompt
/// re-emission even when the min-over-transports UDP metric stays clean.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
struct VoiceDatagramGate {
    loss_ppm: u32,
    loss_confident: bool,
    repair_loss_active: bool,
    full_dup_loss_active: bool,
}

fn voice_datagram_gate(loss_ppm: u32, loss_sample_count: u64) -> VoiceDatagramGate {
    let loss_ppm = round_up_u32(loss_ppm, VOICE_UDP_LOSS_GATE_BUCKET_PPM).min(1_000_000);
    let loss_confident = loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
    VoiceDatagramGate {
        loss_ppm,
        loss_confident,
        repair_loss_active: loss_ppm >= VOICE_UDP_REPAIR_LOSS_START_PPM,
        full_dup_loss_active: loss_ppm >= VOICE_UDP_FULL_DUP_LOSS_PPM,
    }
}

fn voice_udp_gate_from_neighbor_metrics(metrics: &[NeighborTransportMetric]) -> VoiceUdpGate {
    metrics
        .iter()
        .find(|metric| metric.transport() == shitspeak_s2s_transport::TransportKind::Udp)
        .map(|metric| {
            voice_udp_gate(
                metric.loss_ppm(),
                metric.jitter_us(),
                metric.loss_sample_count(),
            )
        })
        .unwrap_or_default()
}

fn voice_udp_gate_from_link_metrics(metrics: &[LinkTransportAdvertised]) -> VoiceUdpGate {
    metrics
        .iter()
        .find(|metric| metric.transport() == shitspeak_s2s_transport::TransportKind::Udp)
        .map(|metric| {
            voice_udp_gate(
                metric.loss_ppm(),
                metric.jitter_us(),
                metric.loss_sample_count(),
            )
        })
        .unwrap_or_default()
}

fn round_up_u64(value: u64, bucket: u64) -> u64 {
    if value == 0 || bucket == 0 {
        return value;
    }
    value
        .saturating_add(bucket - 1)
        .saturating_div(bucket)
        .saturating_mul(bucket)
}

fn round_up_u32(value: u32, bucket: u32) -> u32 {
    if value == 0 || bucket == 0 {
        return value;
    }
    value
        .saturating_add(bucket - 1)
        .saturating_div(bucket)
        .saturating_mul(bucket)
}

fn round_down_throughput_gate(value: u64) -> u64 {
    if value <= 1 {
        return value;
    }

    // Throughput improves as the value increases, so gate it at the lower
    // edge of a roughly 10% bucket. This keeps routing conservative while
    // preventing tiny estimator movement from changing the LSA fingerprint.
    let mut gate = 1u64;
    loop {
        let step = gate.saturating_add(9) / 10;
        let next = gate.saturating_add(step.max(1));
        if next > value || next <= gate {
            return gate;
        }
        gate = next;
    }
}

fn gate_delta_ratio_changed(previous: u64, current: u64, pct: f64, min_delta: u64) -> bool {
    if previous > 0 {
        let delta = current.abs_diff(previous);
        delta >= min_delta && (delta as f64) / (previous as f64) >= pct
    } else {
        current > 0
    }
}

fn content_gate_fingerprint(content: &LsaContent, cfg: &OverlayConfig) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    content.tombstone.hash(&mut hasher);
    for addr in &content.addresses {
        addr.hash(&mut hasher);
    }
    for link in &content.links {
        link.neighbor.hash(&mut hasher);
        LinkGate::from_link(link, cfg).hash(&mut hasher);
    }
    content.max_users.hash(&mut hasher);
    content.transit_disabled.hash(&mut hasher);
    content.replication_services.strict().hash(&mut hasher);
    content.replication_services.content().hash(&mut hasher);
    content.replication_services.owner().hash(&mut hasher);
    content
        .strict_replication_protocol_version
        .hash(&mut hasher);
    content
        .strict_replication_transit_protocol_version
        .hash(&mut hasher);
    content.upper_layer_capabilities.hash(&mut hasher);
    content.application_services.voice().hash(&mut hasher);
    content
        .application_services
        .distribution()
        .protocol_version()
        .hash(&mut hasher);
    content
        .application_services
        .distribution()
        .profile_ids()
        .hash(&mut hasher);
    hasher.finish()
}

fn content_identity_fingerprint(content: &LsaContent) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    content.tombstone.hash(&mut hasher);
    for addr in &content.addresses {
        addr.hash(&mut hasher);
    }
    for link in &content.links {
        link.neighbor.hash(&mut hasher);
        link.transports_mask.hash(&mut hasher);
    }
    content.max_users.hash(&mut hasher);
    content.transit_disabled.hash(&mut hasher);
    content.replication_services.strict().hash(&mut hasher);
    content.replication_services.content().hash(&mut hasher);
    content.replication_services.owner().hash(&mut hasher);
    content
        .strict_replication_protocol_version
        .hash(&mut hasher);
    content
        .strict_replication_transit_protocol_version
        .hash(&mut hasher);
    content.upper_layer_capabilities.hash(&mut hasher);
    content.application_services.voice().hash(&mut hasher);
    content
        .application_services
        .distribution()
        .protocol_version()
        .hash(&mut hasher);
    content
        .application_services
        .distribution()
        .profile_ids()
        .hash(&mut hasher);
    hasher.finish()
}

fn content_fingerprint(content: &LsaContent, cfg: &OverlayConfig) -> ContentFingerprint {
    ContentFingerprint {
        identity: content_identity_fingerprint(content),
        gate: content_gate_fingerprint(content, cfg),
    }
}

/// Build a fresh local LSA from the current neighbor snapshot.
pub fn build_local_lsa(
    emitter: &LsaEmitter,
    snap: &[NeighborSnapshot],
    tombstone: bool,
    cfg: &OverlayConfig,
) -> LsaEntry {
    let content = build_local_lsa_content(emitter, snap, tombstone, cfg);
    stamp_local_lsa(emitter, content)
}

/// Has at least one published edge cost shifted enough to warrant a
/// re-emission?
pub fn cost_changed_significantly(
    emitter: &LsaEmitter,
    snap: &[NeighborSnapshot],
    cfg: &OverlayConfig,
) -> bool {
    let last = emitter.last_published.lock();
    let prev_set: HashSet<NodeIdentifier> = last.keys().copied().collect();
    let now_set: HashSet<NodeIdentifier> = snap.iter().map(|n| n.node_id).collect();
    if prev_set != now_set {
        trace!(
            previous = ?prev_set,
            current = ?now_set,
            "local lsa change gate crossed: neighbor set"
        );
        return true;
    }
    for n in snap {
        let Some(previous) = last.get(&n.node_id).copied() else {
            trace!(
                peer = %n.node_id,
                "local lsa change gate crossed: missing published baseline"
            );
            return true;
        };
        let current = LinkGate::from_snapshot(n, cfg);
        if previous.transports_mask != current.transports_mask {
            trace!(
                peer = %n.node_id,
                previous = previous.transports_mask,
                current = current.transports_mask,
                "local lsa change gate crossed: transport mask"
            );
            return true;
        }
        if gate_delta_ratio_changed(
            previous.rtt_us,
            current.rtt_us,
            cfg.cost_rerun_rtt_pct(),
            RTT_GATE_BUCKET_US * 2,
        ) {
            trace!(
                peer = %n.node_id,
                previous = previous.rtt_us,
                current = current.rtt_us,
                threshold_pct = cfg.cost_rerun_rtt_pct(),
                "local lsa change gate crossed: rtt"
            );
            return true;
        }
        if gate_delta_ratio_changed(
            previous.jitter_us,
            current.jitter_us,
            cfg.cost_rerun_rtt_pct(),
            JITTER_GATE_BUCKET_US * 2,
        ) {
            trace!(
                peer = %n.node_id,
                previous = previous.jitter_us,
                current = current.jitter_us,
                threshold_pct = cfg.cost_rerun_rtt_pct(),
                "local lsa change gate crossed: jitter"
            );
            return true;
        }
        if gate_delta_ratio_changed(
            previous.observed_sent_bps,
            current.observed_sent_bps,
            cfg.cost_rerun_throughput_pct(),
            1,
        ) {
            trace!(
                peer = %n.node_id,
                previous = previous.observed_sent_bps,
                current = current.observed_sent_bps,
                threshold_pct = cfg.cost_rerun_throughput_pct(),
                "local lsa change gate crossed: observed sent throughput"
            );
            return true;
        }
        if previous.throughput_confidence_ppm != current.throughput_confidence_ppm
            && (previous.observed_sent_bps > 0 || current.observed_sent_bps > 0)
        {
            trace!(
                peer = %n.node_id,
                previous = previous.throughput_confidence_ppm,
                current = current.throughput_confidence_ppm,
                "local lsa change gate crossed: throughput confidence"
            );
            return true;
        }
        if previous.loss_confident != current.loss_confident
            && (previous.loss_ppm > 0 || current.loss_ppm > 0)
        {
            trace!(
                peer = %n.node_id,
                previous = previous.loss_confident,
                current = current.loss_confident,
                "local lsa change gate crossed: loss confidence"
            );
            return true;
        }
        if previous.excessive_loss != current.excessive_loss {
            trace!(
                peer = %n.node_id,
                previous = previous.excessive_loss,
                current = current.excessive_loss,
                max_route_packet_loss_ppm = cfg.max_route_packet_loss_ppm(),
                "local lsa change gate crossed: excessive loss"
            );
            return true;
        }
        let loss_delta = previous.loss_ppm.abs_diff(current.loss_ppm);
        if loss_delta > 0 && loss_delta >= cfg.cost_rerun_loss_ppm() {
            trace!(
                peer = %n.node_id,
                previous = previous.loss_ppm,
                current = current.loss_ppm,
                threshold_ppm = cfg.cost_rerun_loss_ppm(),
                "local lsa change gate crossed: loss"
            );
            return true;
        }
        if gate_delta_ratio_changed(
            previous.datagram_queue_delay_us,
            current.datagram_queue_delay_us,
            cfg.cost_rerun_rtt_pct(),
            DATAGRAM_DELAY_GATE_BUCKET_US * 2,
        ) {
            trace!(
                peer = %n.node_id,
                previous = previous.datagram_queue_delay_us,
                current = current.datagram_queue_delay_us,
                threshold_pct = cfg.cost_rerun_rtt_pct(),
                "local lsa change gate crossed: datagram queue delay"
            );
            return true;
        }
        if gate_delta_ratio_changed(
            previous.stream_queue_delay_us,
            current.stream_queue_delay_us,
            cfg.cost_rerun_rtt_pct(),
            STREAM_DELAY_GATE_BUCKET_US * 2,
        ) {
            trace!(
                peer = %n.node_id,
                previous = previous.stream_queue_delay_us,
                current = current.stream_queue_delay_us,
                threshold_pct = cfg.cost_rerun_rtt_pct(),
                "local lsa change gate crossed: stream queue delay"
            );
            return true;
        }
        if previous.delivery_rate_present != current.delivery_rate_present {
            trace!(
                peer = %n.node_id,
                previous = previous.delivery_rate_present,
                current = current.delivery_rate_present,
                "local lsa change gate crossed: delivery rate presence"
            );
            return true;
        }
        if utilization_gate_changed(previous.utilization_gate_ppm, current.utilization_gate_ppm) {
            trace!(
                peer = %n.node_id,
                previous = previous.utilization_gate_ppm,
                current = current.utilization_gate_ppm,
                knee_ppm = cfg.route_capacity_knee_ppm(),
                "local lsa change gate crossed: utilization"
            );
            return true;
        }
    }
    false
}

/// A fall of the gated utilization smaller than this (and not under the knee)
/// is not worth an LSA: the advertised utilization decays one bucket at a
/// time, and the next refresh carries the value anyway.
const UTILIZATION_FALL_REEMIT_PPM: u32 = 200_000;

/// Did the published utilization gate move enough to re-emit? Any rise does
/// (a saturating edge must be advertised promptly); a fall only when it drops
/// under the knee (gate 0, the cost is restored) or by at least two buckets.
fn utilization_gate_changed(previous: u32, current: u32) -> bool {
    if current >= previous {
        return current != previous;
    }
    current == 0 || previous - current >= UTILIZATION_FALL_REEMIT_PPM
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalChange {
    Unchanged,
    Metric,
    /// Exclusion latch transition or a rising full-duplication voice gate: emitted
    /// immediately, rate-limited by `lsa_urgent_min_interval`.
    Urgent,
    Structural,
}

fn classify_local_change(
    emitter: &LsaEmitter,
    snap: &[NeighborSnapshot],
    cfg: &OverlayConfig,
) -> LocalChange {
    {
        let last = emitter.last_published.lock();
        // A latch transition is urgent. It takes precedence over a membership
        // change in the same snapshot and over the structural eligibility
        // change that the same transition causes below: the urgent emit
        // carries the whole LSA, membership included.
        for neighbor in snap {
            let Some(previous) = last.get(&neighbor.node_id).copied() else {
                continue;
            };
            let current = LinkGate::from_snapshot(neighbor, cfg);
            if previous.excluded_levels != current.excluded_levels {
                trace!(
                    peer = %neighbor.node_id,
                    previous = previous.excluded_levels,
                    current = current.excluded_levels,
                    "local lsa urgent gate crossed: route exclusion latch"
                );
                return LocalChange::Urgent;
            }
            if previous.congested_levels != current.congested_levels {
                trace!(
                    peer = %neighbor.node_id,
                    previous = previous.congested_levels,
                    current = current.congested_levels,
                    "local lsa urgent gate crossed: congestion latch"
                );
                return LocalChange::Urgent;
            }
        }
        let prev_set: HashSet<NodeIdentifier> = last.keys().copied().collect();
        let now_set: HashSet<NodeIdentifier> = snap.iter().map(|n| n.node_id).collect();
        if prev_set != now_set {
            return LocalChange::Structural;
        }
        for neighbor in snap {
            let Some(previous) = last.get(&neighbor.node_id).copied() else {
                return LocalChange::Structural;
            };
            let current = LinkGate::from_snapshot(neighbor, cfg);
            if previous.service_eligibility(cfg) != current.service_eligibility(cfg) {
                trace!(
                    peer = %neighbor.node_id,
                    previous = ?previous.service_eligibility(cfg),
                    current = ?current.service_eligibility(cfg),
                    "local lsa structural gate crossed: service eligibility"
                );
                return LocalChange::Structural;
            }
        }
    }

    if voice_urgent_rise(emitter, snap, cfg) {
        return LocalChange::Urgent;
    }

    if cost_changed_significantly(emitter, snap, cfg)
        || voice_cost_changed_significantly(emitter, snap, cfg)
    {
        LocalChange::Metric
    } else {
        LocalChange::Unchanged
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingMetricChange {
    fingerprint: ContentFingerprint,
    stable_since: Instant,
    /// Urgent changes are rate-limited by `lsa_urgent_min_interval`, not held.
    urgent: bool,
}

impl PendingMetricChange {
    /// Record a pending change. A change with a new fingerprint restarts the
    /// hold. The same fingerprint keeps its hold and may only gain urgency.
    fn observe(
        pending: &mut Option<Self>,
        fingerprint: ContentFingerprint,
        now: Instant,
        urgent: bool,
    ) {
        match pending {
            Some(candidate) if candidate.fingerprint == fingerprint => {
                candidate.urgent |= urgent;
            }
            _ => {
                *pending = Some(Self {
                    fingerprint,
                    stable_since: now,
                    urgent,
                });
            }
        }
    }

    fn deadline(self, emitter: &LsaEmitter, cfg: &OverlayConfig) -> Instant {
        let last_emitted_at = emitter
            .last_emitted_content
            .lock()
            .as_ref()
            .map(|(_, emitted_at)| *emitted_at);
        if self.urgent {
            return last_emitted_at
                .map(|emitted_at| emitted_at + cfg.lsa_urgent_min_interval())
                .unwrap_or(self.stable_since);
        }
        let stable_at = self.stable_since + cfg.lsa_metric_hold();
        let min_interval_at = last_emitted_at
            .map(|emitted_at| emitted_at + cfg.lsa_metric_min_emit_interval())
            .unwrap_or(self.stable_since);
        stable_at.max(min_interval_at)
    }
}

/// May an urgent LSA be emitted now? Yes if none was emitted yet, or if the
/// urgent rate limit has elapsed since the last emission.
fn urgent_emit_allowed(emitter: &LsaEmitter, cfg: &OverlayConfig, now: Instant) -> bool {
    emitter
        .last_emitted_content
        .lock()
        .as_ref()
        .is_none_or(|(_, emitted_at)| *emitted_at + cfg.lsa_urgent_min_interval() <= now)
}

/// Has voice quality shifted enough to cross its metric gate? Either the
/// legacy UDP transport metric or the dedicated active-datagram-lane signal.
pub fn voice_cost_changed_significantly(
    emitter: &LsaEmitter,
    snap: &[NeighborSnapshot],
    cfg: &OverlayConfig,
) -> bool {
    let last = emitter.last_published.lock();
    for n in snap {
        let Some(previous) = last.get(&n.node_id).copied() else {
            continue;
        };
        let current = LinkGate::from_snapshot(n, cfg);
        if previous.voice_udp != current.voice_udp {
            trace!(
                peer = %n.node_id,
                previous = ?previous.voice_udp,
                current = ?current.voice_udp,
                "local lsa urgent voice metric gate crossed: udp quality"
            );
            return true;
        }
        if previous.voice_datagram != current.voice_datagram {
            trace!(
                peer = %n.node_id,
                previous = ?previous.voice_datagram,
                current = ?current.voice_datagram,
                "local lsa urgent voice metric gate crossed: datagram lane quality"
            );
            return true;
        }
    }
    false
}

/// Did the full-duplication voice gate rise (false -> true) on the UDP transport
/// or on the active datagram lane? Rising edges are urgent; falling edges are not.
fn voice_urgent_rise(emitter: &LsaEmitter, snap: &[NeighborSnapshot], cfg: &OverlayConfig) -> bool {
    let last = emitter.last_published.lock();
    snap.iter().any(|n| {
        let Some(previous) = last.get(&n.node_id).copied() else {
            return false;
        };
        let current = LinkGate::from_snapshot(n, cfg);
        let udp_rose =
            !previous.voice_udp.full_dup_loss_active && current.voice_udp.full_dup_loss_active;
        let datagram_rose = !previous.voice_datagram.full_dup_loss_active
            && current.voice_datagram.full_dup_loss_active;
        udp_rose || datagram_rose
    })
}

/// Stamp the published-baseline so future change-detection compares
/// against the snapshot we just emitted.
pub fn record_published(emitter: &LsaEmitter, snap: &[NeighborSnapshot], cfg: &OverlayConfig) {
    let mut last = emitter.last_published.lock();
    last.clear();
    for n in snap {
        last.insert(n.node_id, LinkGate::from_snapshot(n, cfg));
    }
}

#[derive(Default)]
struct LsaFloodPending {
    by_peer: BTreeMap<NodeIdentifier, BTreeMap<NodeIdentifier, pb::LinkStateAdvert>>,
}

impl LsaFloodPending {
    fn enqueue_to_neighbors(
        &mut self,
        snap: &[NeighborSnapshot],
        lsas: Vec<pb::LinkStateAdvert>,
        exclude: Option<NodeIdentifier>,
    ) {
        self.enqueue_to_neighbors_inner(snap, lsas, exclude, false);
    }

    fn enqueue_reflood_to_neighbors(
        &mut self,
        snap: &[NeighborSnapshot],
        lsas: Vec<pb::LinkStateAdvert>,
        exclude: Option<NodeIdentifier>,
    ) {
        self.enqueue_to_neighbors_inner(snap, lsas, exclude, true);
    }

    fn enqueue_to_neighbors_inner(
        &mut self,
        snap: &[NeighborSnapshot],
        lsas: Vec<pb::LinkStateAdvert>,
        exclude: Option<NodeIdentifier>,
        suppress_origin_neighbors: bool,
    ) {
        if lsas.is_empty() {
            return;
        }
        for n in snap {
            if Some(n.node_id) == exclude {
                continue;
            }
            let pending = self.by_peer.entry(n.node_id).or_default();
            for lsa in &lsas {
                let Ok(origin) = NodeIdentifier::try_from(lsa.origin) else {
                    continue;
                };
                if suppress_origin_neighbors
                    && (origin == n.node_id || lsa_lists_direct_neighbor(lsa, n.node_id))
                {
                    continue;
                }
                match pending.get(&origin) {
                    Some(existing)
                        if !is_strictly_newer(
                            lsa.boot_epoch,
                            lsa.seq,
                            existing.boot_epoch,
                            existing.seq,
                        ) => {}
                    _ => {
                        pending.insert(origin, lsa.clone());
                    }
                }
            }
        }
    }

    fn drain_batches(
        &mut self,
        max_batch_lsas: usize,
    ) -> Vec<(NodeIdentifier, Vec<pb::LinkStateAdvert>)> {
        let max_batch_lsas = max_batch_lsas.max(1);
        let by_peer = std::mem::take(&mut self.by_peer);
        let mut out = Vec::new();
        for (peer, by_origin) in by_peer {
            let mut lsas: Vec<_> = by_origin.into_values().collect();
            lsas.sort_by_key(|lsa| (lsa.origin, lsa.boot_epoch, lsa.seq));
            for chunk in lsas.chunks(max_batch_lsas) {
                out.push((peer, chunk.to_vec()));
            }
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.by_peer.values().all(BTreeMap::is_empty)
    }
}

fn lsa_lists_direct_neighbor(lsa: &pb::LinkStateAdvert, peer: NodeIdentifier) -> bool {
    lsa.links
        .iter()
        .any(|link| NodeIdentifier::try_from(link.neighbor).ok() == Some(peer))
}

/// Coalesces LSA floods for a short interval so a burst of accepted LSAs
/// becomes fewer frames without changing LSDB admission semantics.
pub struct LsaFloodPacer {
    self_id: NodeIdentifier,
    transport: ConnectionManager,
    pending: parking_lot::Mutex<LsaFloodPending>,
}

impl LsaFloodPacer {
    pub fn new(self_id: NodeIdentifier, transport: ConnectionManager) -> Self {
        Self {
            self_id,
            transport,
            pending: parking_lot::Mutex::new(LsaFloodPending::default()),
        }
    }

    pub fn enqueue_to_neighbors(
        &self,
        snap: &[NeighborSnapshot],
        lsas: Vec<pb::LinkStateAdvert>,
        exclude: Option<NodeIdentifier>,
    ) {
        self.pending
            .lock()
            .enqueue_to_neighbors(snap, lsas, exclude);
    }

    pub fn enqueue_reflood_to_neighbors(
        &self,
        snap: &[NeighborSnapshot],
        lsas: Vec<pb::LinkStateAdvert>,
        exclude: Option<NodeIdentifier>,
    ) {
        self.pending
            .lock()
            .enqueue_reflood_to_neighbors(snap, lsas, exclude);
    }

    pub fn spawn(self: Arc<Self>, cfg: OverlayConfig, shutdown: CancellationToken) {
        tokio::spawn(async move {
            let interval_duration = if cfg.lsa_flood_pacing_interval().is_zero() {
                Duration::from_millis(1)
            } else {
                cfg.lsa_flood_pacing_interval()
            };
            let mut tick = interval(interval_duration);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        self.flush_pending(cfg.lsa_flood_max_batch_lsas()).await;
                        return;
                    }
                    _ = tick.tick() => {
                        self.flush_pending(cfg.lsa_flood_max_batch_lsas()).await;
                    }
                }
            }
        });
    }

    async fn flush_pending(&self, max_batch_lsas: usize) {
        let batches = {
            let mut pending = self.pending.lock();
            if pending.is_empty() {
                return;
            }
            pending.drain_batches(max_batch_lsas)
        };
        for (peer, lsas) in batches {
            send_lsa_flood(
                &self.transport,
                self.self_id,
                peer,
                lsas,
                MessageClass::Regular,
            )
            .await;
        }
    }
}

async fn send_lsa_flood(
    transport: &ConnectionManager,
    self_id: NodeIdentifier,
    dst: NodeIdentifier,
    lsas: Vec<pb::LinkStateAdvert>,
    class: MessageClass,
) {
    if lsas.is_empty() {
        return;
    }
    let body = OverlayBody::LsaFlood(pb::LsaFlood {
        advertisements: lsas,
    });
    let packet_kind = crate::debug_io::classify_overlay_body(&body);
    let payload = match encode_message(&wrap(body)) {
        Ok(b) => b,
        Err(e) => {
            warn!(error=%e, "encode lsa flood failed");
            return;
        }
    };
    let payload_len = payload.len();
    match transport
        .try_send_with_options(
            dst,
            ServiceLevel::Reliable,
            None,
            class,
            payload,
            SendOptions::default().allow_l1_compression(),
        )
        .await
    {
        Ok(()) => crate::debug_io::record_sent(self_id, dst, packet_kind, payload_len),
        Err(e) => trace!(peer=%dst, error=%e, "lsa flood send failed"),
    }
}

/// Flood `lsas` to every direct neighbor in `snap` except `exclude`.
/// This bypasses pacing and is used for shutdown tombstones.
pub async fn flood_to_neighbors(
    transport: &ConnectionManager,
    self_id: NodeIdentifier,
    snap: &[NeighborSnapshot],
    lsas: Vec<pb::LinkStateAdvert>,
    exclude: Option<NodeIdentifier>,
) {
    flood_with_class(
        transport,
        self_id,
        snap,
        lsas,
        exclude,
        MessageClass::Regular,
    )
    .await;
}

/// Like `flood_to_neighbors`, but on the Control lane: used for urgent origin
/// LSAs (exclusion transitions, rising voice loss), which bypass pacing.
pub async fn flood_urgent_to_neighbors(
    transport: &ConnectionManager,
    self_id: NodeIdentifier,
    snap: &[NeighborSnapshot],
    lsas: Vec<pb::LinkStateAdvert>,
    exclude: Option<NodeIdentifier>,
) {
    flood_with_class(
        transport,
        self_id,
        snap,
        lsas,
        exclude,
        MessageClass::Control,
    )
    .await;
}

async fn flood_with_class(
    transport: &ConnectionManager,
    self_id: NodeIdentifier,
    snap: &[NeighborSnapshot],
    lsas: Vec<pb::LinkStateAdvert>,
    exclude: Option<NodeIdentifier>,
    class: MessageClass,
) {
    if lsas.is_empty() {
        return;
    }
    for n in snap {
        if Some(n.node_id) == exclude {
            continue;
        }
        send_lsa_flood(transport, self_id, n.node_id, lsas.clone(), class).await;
    }
}

/// Run the local-LSA emission loop. Triggers on:
///  * `emitter.trigger` notifications (from neighbor monitor).
///  * Periodic refresh.
pub fn spawn_emitter_task(
    emitter: Arc<LsaEmitter>,
    lsdb: Arc<LinkStateDb>,
    monitor: Arc<NeighborMonitor>,
    transport: ConnectionManager,
    pacer: Arc<LsaFloodPacer>,
    cfg: OverlayConfig,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        // Emit once immediately so peers learn we exist.
        emit_once_with_reason(
            &emitter,
            &lsdb,
            &monitor,
            &transport,
            &pacer,
            &cfg,
            EmitReason::Changed,
        )
        .await;

        let mut refresh = interval(effective_lsa_refresh_interval(&cfg));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately; we already emitted, so absorb it.
        refresh.tick().await;

        // Congestion sampler: cheap per-peer reads, no snapshot census. A
        // missed tick is delayed, never replayed in a burst.
        let mut congestion_tick = interval(cfg.route_congestion_sample_interval());
        congestion_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        congestion_tick.tick().await;

        let mut pending_metric = None;

        loop {
            let pending_deadline = pending_metric
                .map(|candidate: PendingMetricChange| candidate.deadline(&emitter, &cfg));
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = emitter.trigger.notified() => {
                    let snap = quarantined_snapshot(&emitter, &monitor, &cfg);
                    if emitter.force_next_emit.swap(false, Ordering::Relaxed) {
                        pending_metric = None;
                        emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, EmitReason::Changed).await;
                        continue;
                    }
                    match classify_local_change(&emitter, &snap, &cfg) {
                        LocalChange::Structural => {
                            pending_metric = None;
                            emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, EmitReason::Changed).await;
                        }
                        LocalChange::Metric => {
                            let content = build_local_lsa_content(&emitter, &snap, false, &cfg);
                            PendingMetricChange::observe(
                                &mut pending_metric,
                                content_fingerprint(&content, &cfg),
                                Instant::now(),
                                false,
                            );
                        }
                        LocalChange::Urgent => {
                            if urgent_emit_allowed(&emitter, &cfg, Instant::now()) {
                                pending_metric = None;
                                emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, EmitReason::Urgent).await;
                            } else {
                                let content = build_local_lsa_content(&emitter, &snap, false, &cfg);
                                PendingMetricChange::observe(
                                    &mut pending_metric,
                                    content_fingerprint(&content, &cfg),
                                    Instant::now(),
                                    true,
                                );
                            }
                        }
                        LocalChange::Unchanged => pending_metric = None,
                    }
                }
                _ = congestion_tick.tick(), if cfg.route_congestion_advertise() => {
                    // A latch or delay bucket change goes through the trigger
                    // path, which classifies it (Urgent on a latch change,
                    // rate-limited by `lsa_urgent_min_interval`).
                    if emitter.sample_congestion(&transport, &cfg) {
                        emitter.trigger.notify_one();
                    }
                }
                _ = refresh.tick() => {
                    emit_once_with_reason(
                        &emitter,
                        &lsdb,
                        &monitor,
                        &transport,
                        &pacer,
                        &cfg,
                        EmitReason::Periodic,
                    ).await;
                    let snap = quarantined_snapshot(&emitter, &monitor, &cfg);
                    match classify_local_change(&emitter, &snap, &cfg) {
                        LocalChange::Unchanged | LocalChange::Structural => pending_metric = None,
                        LocalChange::Metric => {
                            let content = build_local_lsa_content(&emitter, &snap, false, &cfg);
                            PendingMetricChange::observe(
                                &mut pending_metric,
                                content_fingerprint(&content, &cfg),
                                Instant::now(),
                                false,
                            );
                        }
                        LocalChange::Urgent => {
                            if urgent_emit_allowed(&emitter, &cfg, Instant::now()) {
                                pending_metric = None;
                                emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, EmitReason::Urgent).await;
                            } else {
                                let content = build_local_lsa_content(&emitter, &snap, false, &cfg);
                                PendingMetricChange::observe(
                                    &mut pending_metric,
                                    content_fingerprint(&content, &cfg),
                                    Instant::now(),
                                    true,
                                );
                            }
                        }
                    }
                }
                _ = async {
                    // Compute the deadline first so the quarantine lock is not held across the await.
                    let deadline = emitter.quarantine.lock().next_deadline(&cfg);
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // A latch confirm or hold deadline passed: re-evaluate on the trigger path.
                    emitter.trigger.notify_one();
                }
                _ = async {
                    match pending_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    let snap = quarantined_snapshot(&emitter, &monitor, &cfg);
                    let change = classify_local_change(&emitter, &snap, &cfg);
                    match change {
                        LocalChange::Structural => {
                            pending_metric = None;
                            emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, EmitReason::Changed).await;
                        }
                        LocalChange::Metric | LocalChange::Urgent => {
                            let content = build_local_lsa_content(&emitter, &snap, false, &cfg);
                            PendingMetricChange::observe(
                                &mut pending_metric,
                                content_fingerprint(&content, &cfg),
                                Instant::now(),
                                change == LocalChange::Urgent,
                            );
                            let ready = pending_metric
                                .is_some_and(|candidate| candidate.deadline(&emitter, &cfg) <= Instant::now());
                            if ready {
                                let reason = if pending_metric.is_some_and(|candidate| candidate.urgent) {
                                    EmitReason::Urgent
                                } else {
                                    EmitReason::Metric
                                };
                                pending_metric = None;
                                emit_once_with_reason(&emitter, &lsdb, &monitor, &transport, &pacer, &cfg, reason).await;
                            }
                        }
                        LocalChange::Unchanged => pending_metric = None,
                    }
                }
            }
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmitReason {
    Changed,
    Metric,
    /// Urgent origin change: flooded immediately on the Control lane, not paced.
    Urgent,
    Periodic,
    Tombstone,
}

fn effective_lsa_refresh_interval(cfg: &OverlayConfig) -> Duration {
    cfg.lsa_refresh_interval()
        .min((cfg.lsa_max_age() / 3).max(Duration::from_millis(1)))
}

fn unchanged_refresh_deadline(cfg: &OverlayConfig) -> Duration {
    cfg.lsa_unchanged_refresh_interval()
        .min((cfg.lsa_max_age() / 3).max(Duration::from_millis(1)))
}

fn should_emit_content(
    emitter: &LsaEmitter,
    fingerprint: ContentFingerprint,
    reason: EmitReason,
    cfg: &OverlayConfig,
) -> bool {
    if reason != EmitReason::Periodic || !cfg.lsa_refresh_reduction_enabled() {
        return true;
    }
    let Some((last, last_at)) = *emitter.last_emitted_content.lock() else {
        return true;
    };
    if last.identity != fingerprint.identity {
        return true;
    }
    if last.gate != fingerprint.gate {
        trace!("sub-threshold metric movement ignored for local lsa refresh");
    }
    last_at.elapsed() >= unchanged_refresh_deadline(cfg)
}

fn record_emitted_content(emitter: &LsaEmitter, fingerprint: ContentFingerprint) {
    *emitter.last_emitted_content.lock() = Some((fingerprint, Instant::now()));
}

/// Build, admit locally, and flood one LSA. Public so shutdown can call it
/// to emit the final tombstone.
pub async fn emit_once(
    emitter: &LsaEmitter,
    lsdb: &LinkStateDb,
    monitor: &NeighborMonitor,
    transport: &ConnectionManager,
    pacer: &LsaFloodPacer,
    cfg: &OverlayConfig,
    tombstone: bool,
) {
    let reason = if tombstone {
        EmitReason::Tombstone
    } else {
        EmitReason::Changed
    };
    emit_once_with_reason(emitter, lsdb, monitor, transport, pacer, cfg, reason).await;
}

async fn emit_once_with_reason(
    emitter: &LsaEmitter,
    lsdb: &LinkStateDb,
    monitor: &NeighborMonitor,
    transport: &ConnectionManager,
    pacer: &LsaFloodPacer,
    cfg: &OverlayConfig,
    reason: EmitReason,
) {
    let snap = quarantined_snapshot(emitter, monitor, cfg);
    let tombstone = reason == EmitReason::Tombstone;
    let content = build_local_lsa_content(emitter, &snap, tombstone, cfg);
    let fingerprint = content_fingerprint(&content, cfg);
    if !should_emit_content(emitter, fingerprint, reason, cfg) {
        trace!("unchanged local lsa refresh suppressed");
        return;
    }
    let lsa = stamp_local_lsa(emitter, content);
    let lsa_origin = lsa.origin;
    let lsa_boot_epoch = lsa.boot_epoch;
    let lsa_seq = lsa.seq;
    let pb_lsa = lsa.to_pb();
    match lsdb.admit(lsa) {
        AdmissionResult::Accepted => {}
        AdmissionResult::Stale | AdmissionResult::BelowFloor => {
            warn!(
                origin = lsa_origin,
                boot_epoch = lsa_boot_epoch,
                seq = lsa_seq,
                reason = ?reason,
                "local lsa rejected by local lsdb; suppressing flood"
            );
            if let Some(guard) = lsdb.identity_guard()
                && let Some(known) = lsdb.known_version(lsa_origin)
            {
                guard.report_trigger(
                    crate::overlay::identity_guard::FenceTrigger::LocalLsaSuppressed {
                        foreign_epoch: known.boot_epoch,
                        foreign_seq: known.seq,
                    },
                );
            }
            return;
        }
    }
    record_published(emitter, &snap, cfg);
    record_emitted_content(emitter, fingerprint);
    #[cfg(feature = "pre-release-workload")]
    if reason == EmitReason::Metric {
        PRE_RELEASE_METRIC_LSA_EMISSIONS.fetch_add(1, Ordering::Relaxed);
    }
    if tombstone {
        flood_to_neighbors(transport, emitter.self_id, &snap, vec![pb_lsa], None).await;
    } else if reason == EmitReason::Urgent {
        flood_urgent_to_neighbors(transport, emitter.self_id, &snap, vec![pb_lsa], None).await;
    } else {
        pacer.enqueue_to_neighbors(&snap, vec![pb_lsa], None);
    }
    debug!(
        seq = emitter.next_seq.load(Ordering::Relaxed) - 1,
        reason = ?reason,
        tombstone,
        neighbors = snap.len(),
        "local lsa emitted"
    );
}

/// Handle an inbound `LsaFlood`. Admit each LSA; re-flood accepted LSAs
/// (excluding the sender).
pub async fn handle_flood(
    lsdb: &LinkStateDb,
    monitor: &NeighborMonitor,
    transport: &ConnectionManager,
    pacer: &LsaFloodPacer,
    duplicate_detector: &DuplicateDetector,
    sender: NodeIdentifier,
    flood: pb::LsaFlood,
) {
    let mut accepted: Vec<pb::LinkStateAdvert> = Vec::new();
    let self_id = lsdb.local_node_id();
    for pb_lsa in flood.advertisements {
        let Some(lsa) = LsaEntry::from_pb(&pb_lsa) else {
            continue;
        };
        // This node is authoritative for its own LSA. A foreign copy would
        // replace our entry and suppress our own floods, so it is never
        // admitted — only recorded as evidence that someone else is
        // claiming our identity.
        if lsa.origin == self_id {
            if let Some(guard) = lsdb.identity_guard() {
                guard.report_trigger(
                    crate::overlay::identity_guard::FenceTrigger::ForeignSelfLsa {
                        foreign_epoch: lsa.boot_epoch,
                        foreign_seq: lsa.seq,
                    },
                );
            }
            continue;
        }
        duplicate_detector.observe_epoch(
            lsa.origin,
            lsa.boot_epoch,
            lsa.tombstone,
            DuplicateEvidenceKind::Lsa,
        );
        if duplicate_detector.is_quarantined(lsa.origin) {
            duplicate_detector.record_drop(lsa.origin, "lsa");
            continue;
        }
        match lsdb.admit(lsa.clone()) {
            AdmissionResult::Accepted => {
                learn_from_lsa(transport, &lsa);
                accepted.push(pb_lsa);
            }
            AdmissionResult::Stale | AdmissionResult::BelowFloor => {
                notice_origin_if_fenced(lsdb, transport, self_id, sender, &lsa).await;
            }
        }
    }
    if !accepted.is_empty() {
        let snap = monitor.snapshot();
        pacer.enqueue_reflood_to_neighbors(&snap, accepted, Some(sender));
    }
}

/// Tell an LSA origin that a higher epoch for it is already known here.
///
/// Only the origin itself is notified: a relayed copy that loses is ordinary
/// anti-entropy, not an identity conflict. Without this the fenced origin
/// never learns why its advertisements vanish — its peers hold a higher
/// epoch for it and, after the impostor leaves, that epoch survives only in
/// the persisted floor.
pub(crate) async fn notice_origin_if_fenced(
    lsdb: &LinkStateDb,
    transport: &ConnectionManager,
    self_id: NodeIdentifier,
    sender: NodeIdentifier,
    lsa: &LsaEntry,
) {
    if sender != lsa.origin {
        return;
    }
    let Some(known) = lsdb.known_version(lsa.origin) else {
        return;
    };
    if known.boot_epoch <= lsa.boot_epoch {
        return;
    }
    crate::overlay::identity::send_origin_fenced(
        transport,
        self_id,
        sender,
        lsa.origin,
        known.boot_epoch,
        known.seq,
    )
    .await;
}

/// Capture `boot_epoch` for this process. Microsecond-precision since
/// epoch — assumed unique within a node id (the plan documents the
/// limitation).
pub fn capture_boot_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::overlay::lsdb::LinkLoad;
    use crate::overlay::proto::node_to_wire;
    use crate::overlay::routing::dijkstra;
    use shitspeak_proto::s2s_overlay_proto::link_state_advert_capabilities as lsa_caps;
    use shitspeak_s2s_transport::ServiceLevel;

    fn snap(ids: &[NodeIdentifier]) -> Vec<NeighborSnapshot> {
        ids.iter()
            .copied()
            .map(|node_id| NeighborSnapshot {
                node_id,
                rtt_us: 1_000,
                jitter_us: 0,
                throughput_bps: 1_000_000,
                observed_recv_bps: 1_000_000,
                observed_sent_bps: 1_000_000,
                throughput_confidence_ppm: 1_000_000,
                transports_mask: 1,
                loss_ppm: 0,
                probe_loss_ppm: 0,
                native_loss_ppm: 0,
                data_health_ppm: 0,
                loss_sample_count: 0,
                datagram_loss_ppm: 0,
                datagram_loss_sample_count: 0,
                datagram_rtt_us: 0,
                datagram_jitter_us: 0,
                excluded_levels: 0,
                load: LinkLoad::default(),
                transport_metrics: Vec::new(),
            })
            .collect()
    }

    fn one_neighbor() -> NeighborSnapshot {
        snap(&[2]).into_iter().next().unwrap()
    }

    fn test_emitter() -> LsaEmitter {
        LsaEmitter::new(
            1,
            100,
            vec![],
            Arc::new(AtomicU64::new(10)),
            true,
            ReplicationServices::ALL,
            ApplicationServices::ALL,
        )
    }

    #[test]
    fn emitter_publishes_updated_distribution_capabilities() {
        let emitter = test_emitter();
        emitter.update_distribution_capabilities(DistributionCapabilities::v1([7, 3]));

        let lsa = build_local_lsa(&emitter, &[], false, &OverlayConfig::new(vec![]));
        assert_eq!(
            lsa.application_services.distribution().protocol_version(),
            1
        );
        assert_eq!(
            lsa.application_services.distribution().profile_ids(),
            &[3, 7]
        );
    }

    #[test]
    fn local_lsa_dual_writes_legacy_strict_versions_and_fingerprints_them() {
        let emitter = test_emitter();
        assert!(emitter.update_legacy_strict_replication_protocol_versions(
            STRICT_REPLICATION_PROTOCOL_VERSION,
            STRICT_REPLICATION_PROTOCOL_VERSION,
        ));
        let lsa = build_local_lsa(&emitter, &[], false, &OverlayConfig::new(vec![]));
        assert_eq!(
            lsa.strict_replication_protocol_version(),
            STRICT_REPLICATION_PROTOCOL_VERSION
        );
        assert_eq!(
            lsa.to_pb().strict_replication_protocol_version,
            STRICT_REPLICATION_PROTOCOL_VERSION
        );
        assert_eq!(
            lsa.strict_replication_transit_protocol_version(),
            STRICT_REPLICATION_PROTOCOL_VERSION
        );
        assert_eq!(
            lsa.to_pb().strict_replication_transit_protocol_version,
            STRICT_REPLICATION_PROTOCOL_VERSION
        );

        let cfg = OverlayConfig::new(vec![]);
        let content = build_local_lsa_content(&emitter, &[], false, &OverlayConfig::new(vec![]));
        let original = content_fingerprint(&content, &cfg);
        let mut legacy = content.clone();
        legacy.strict_replication_protocol_version = 0;
        let changed = content_fingerprint(&legacy, &cfg);
        assert_ne!(original.identity, changed.identity);
        assert_ne!(original.gate, changed.gate);

        let mut transit_legacy = content.clone();
        transit_legacy.strict_replication_transit_protocol_version = 0;
        let transit_changed = content_fingerprint(&transit_legacy, &cfg);
        assert_ne!(original.identity, transit_changed.identity);
        assert_ne!(original.gate, transit_changed.gate);
    }

    #[test]
    fn local_lsa_publishes_opaque_upper_layer_capabilities_and_fingerprints_them() {
        let emitter = test_emitter();
        assert_eq!(emitter.upper_layer_capabilities(), None);
        assert!(emitter.update_upper_layer_capabilities(Some(vec![1, 2, 3])));
        assert!(!emitter.update_upper_layer_capabilities(Some(vec![1, 2, 3])));
        assert!(!emitter.update_upper_layer_capabilities(Some(vec![
            0;
            MAX_UPPER_LAYER_CAPABILITIES_BYTES
                + 1
        ])));
        assert_eq!(
            emitter.upper_layer_capabilities().as_deref(),
            Some(&[1, 2, 3][..])
        );

        let lsa = build_local_lsa(&emitter, &[], false, &OverlayConfig::new(vec![]));
        assert_eq!(lsa.upper_layer_capabilities(), Some(&[1, 2, 3][..]));
        assert_eq!(
            lsa.to_pb().upper_layer_capabilities.as_deref(),
            Some(&[1, 2, 3][..])
        );

        let cfg = OverlayConfig::new(vec![]);
        let content = build_local_lsa_content(&emitter, &[], false, &OverlayConfig::new(vec![]));
        let original = content_fingerprint(&content, &cfg);
        let mut changed = content.clone();
        changed.upper_layer_capabilities = Some(vec![1, 2, 4]);
        let changed = content_fingerprint(&changed, &cfg);
        assert_ne!(original.identity, changed.identity);
        assert_ne!(original.gate, changed.gate);
    }

    fn pb_lsa(origin: NodeIdentifier, seq: u64) -> pb::LinkStateAdvert {
        pb::LinkStateAdvert {
            origin: node_to_wire(origin),
            boot_epoch: 1,
            seq,
            available_routing_capabilities: lsa_caps::ROUTING_TRANSIT,
            available_services: lsa_caps::SERVICE_STRICT_REPLICATION
                | lsa_caps::SERVICE_CONTENT_REPLICATION
                | lsa_caps::SERVICE_OWNER_REPLICATION
                | lsa_caps::SERVICE_VOICE,
            ..Default::default()
        }
    }

    fn pb_lsa_with_links(
        origin: NodeIdentifier,
        seq: u64,
        links: &[NodeIdentifier],
    ) -> pb::LinkStateAdvert {
        pb::LinkStateAdvert {
            links: links
                .iter()
                .copied()
                .map(|neighbor| pb::LinkAdvert {
                    neighbor: node_to_wire(neighbor),
                    ..Default::default()
                })
                .collect(),
            ..pb_lsa(origin, seq)
        }
    }

    #[test]
    fn pending_flood_coalesces_newest_and_excludes_sender() {
        let mut pending = LsaFloodPending::default();
        pending.enqueue_to_neighbors(&snap(&[1, 2, 3]), vec![pb_lsa(7, 1)], Some(2));
        pending.enqueue_to_neighbors(&snap(&[1, 2, 3]), vec![pb_lsa(7, 3)], Some(2));
        pending.enqueue_to_neighbors(&snap(&[1, 2, 3]), vec![pb_lsa(7, 2)], Some(2));
        pending.enqueue_to_neighbors(&snap(&[1, 2, 3]), vec![pb_lsa(8, 1)], Some(2));

        let batches = pending.drain_batches(1);
        assert_eq!(batches.len(), 4);
        assert!(batches.iter().all(|(peer, _)| *peer != 2));
        let mut seen = batches
            .into_iter()
            .flat_map(|(peer, lsas)| lsas.into_iter().map(move |lsa| (peer, lsa.origin, lsa.seq)))
            .collect::<Vec<_>>();
        seen.sort_unstable();
        assert_eq!(
            seen,
            vec![
                (1, node_to_wire(7), 3),
                (1, node_to_wire(8), 1),
                (3, node_to_wire(7), 3),
                (3, node_to_wire(8), 1),
            ]
        );
    }

    #[test]
    fn pending_reflood_skips_origin_and_origin_direct_neighbors() {
        let mut pending = LsaFloodPending::default();
        pending.enqueue_reflood_to_neighbors(
            &snap(&[1, 2, 3, 4, 7]),
            vec![pb_lsa_with_links(7, 1, &[1, 3])],
            Some(2),
        );

        let batches = pending.drain_batches(8);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].0, 4);
        assert_eq!(batches[0].1[0].origin, node_to_wire(7));
    }

    #[test]
    fn rounded_rtt_movement_inside_bucket_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.rtt_us = 101_000;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].rtt_us = 124_000;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));

        changed[0].rtt_us = 160_000;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn adjacent_rtt_bucket_movement_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.rtt_us = 76_000;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].rtt_us = 101_000;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));

        changed[0].rtt_us = 126_000;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn rounded_jitter_and_loss_movement_inside_buckets_do_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.jitter_us = 11_000;
        base.loss_ppm = 101_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].jitter_us = 19_000;
        changed[0].loss_ppm = 149_000;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn adjacent_jitter_bucket_movement_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.jitter_us = 31_000;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].jitter_us = 41_000;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));

        changed[0].jitter_us = 51_000;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn throughput_gate_is_conservative_and_ignores_tiny_changes() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.throughput_bps = 1_234_567;
        let base_gate = LinkGate::from_snapshot(&base, &cfg).throughput_bps;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].throughput_bps = 1_234_568;
        let changed_gate = LinkGate::from_snapshot(&changed[0], &cfg).throughput_bps;
        assert!(base_gate <= base[0].throughput_bps);
        assert_eq!(base_gate, changed_gate);
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn effective_loss_emits_on_confidence_max_crossing_or_configured_delta() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 50_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES - 1;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));

        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 425_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_ppm = 451_000;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));

        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 101_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_ppm = 201_000;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn zero_effective_loss_confidence_movement_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 0;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES - 1;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn tiny_effective_loss_movement_below_loss_delta_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 0;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_ppm = 1;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn udp_voice_loss_bucket_triggers_urgent_gate_only() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.transport_metrics = vec![NeighborTransportMetric::new(
            shitspeak_s2s_transport::TransportKind::Udp,
            1_000,
            0,
            0,
            MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
        )];
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].transport_metrics = vec![NeighborTransportMetric::new(
            shitspeak_s2s_transport::TransportKind::Udp,
            1_000,
            0,
            10_000,
            MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
        )];

        assert!(voice_cost_changed_significantly(&emitter, &changed, &cfg));
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn datagram_lane_loss_bucket_triggers_urgent_gate_only() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.datagram_loss_ppm = 0;
        base.datagram_loss_sample_count = 0;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].datagram_loss_ppm = 10_000;
        changed[0].datagram_loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;

        // Datagram-lane degradation alone (transport metric unchanged) must
        // re-emit voice LSAs so peers can reroute off the degrading lane.
        assert!(voice_cost_changed_significantly(&emitter, &changed, &cfg));
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn exclusion_bit_crossing_is_urgent() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = vec![one_neighbor()];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Urgent
        );
    }

    #[test]
    fn exclusion_recovery_is_urgent() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].excluded_levels = 0;
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Urgent
        );
    }

    fn with_load(load: LinkLoad) -> NeighborSnapshot {
        let mut n = one_neighbor();
        n.load = load;
        n
    }

    #[test]
    fn congested_levels_crossing_is_urgent() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = vec![one_neighbor()];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].load = LinkLoad::default()
            .with_congested_levels(dijkstra::level_bit(ServiceLevel::BestEffort));
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Urgent
        );
    }

    #[test]
    fn congested_levels_recovery_is_urgent() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = vec![with_load(
            LinkLoad::default().with_congested_levels(dijkstra::level_bit(ServiceLevel::BestEffort)),
        )];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].load = LinkLoad::default();
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Urgent
        );
    }

    #[test]
    fn queue_delay_bucket_move_is_metric_not_urgent() {
        let cfg = OverlayConfig::new(vec![]);

        // Datagram delay: 0 -> 25 ms moves the 20 ms gate bucket.
        let emitter = test_emitter();
        let base = vec![one_neighbor()];
        record_published(&emitter, &base, &cfg);
        let mut changed = base.clone();
        changed[0].load = LinkLoad::default().with_datagram_queue_delay_us(25_000);
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Metric
        );

        // Stream delay: 0 -> 600 ms moves the 250 ms gate bucket.
        let emitter = test_emitter();
        record_published(&emitter, &base, &cfg);
        let mut changed = base.clone();
        changed[0].load = LinkLoad::default().with_stream_queue_delay_us(600_000);
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Metric
        );
    }

    #[test]
    fn sub_bucket_delay_movement_does_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = vec![with_load(
            LinkLoad::default()
                .with_datagram_queue_delay_us(25_000)
                .with_stream_queue_delay_us(300_000),
        )];
        record_published(&emitter, &base, &cfg);

        // Same gate bucket (40 ms / 500 ms): the fingerprint does not move.
        let mut same_bucket = base.clone();
        same_bucket[0].load = LinkLoad::default()
            .with_datagram_queue_delay_us(30_000)
            .with_stream_queue_delay_us(400_000);
        assert_eq!(
            LinkGate::from_snapshot(&base[0], &cfg),
            LinkGate::from_snapshot(&same_bucket[0], &cfg)
        );
        assert!(!cost_changed_significantly(&emitter, &same_bucket, &cfg));
        assert_eq!(
            classify_local_change(&emitter, &same_bucket, &cfg),
            LocalChange::Unchanged
        );

        // Next bucket but under the 40 ms / 500 ms minimum delta: no emission.
        let mut next_bucket = base.clone();
        next_bucket[0].load = LinkLoad::default()
            .with_datagram_queue_delay_us(45_000)
            .with_stream_queue_delay_us(600_000);
        assert!(!cost_changed_significantly(&emitter, &next_bucket, &cfg));
        assert_eq!(
            classify_local_change(&emitter, &next_bucket, &cfg),
            LocalChange::Unchanged
        );
    }

    /// Publish `before`, then classify `after` against it. Returns
    /// (cost_changed_significantly, classification, gates equal).
    fn load_change(before: LinkLoad, after: LinkLoad) -> (bool, LocalChange, bool) {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = vec![with_load(before)];
        record_published(&emitter, &base, &cfg);
        let mut changed = base.clone();
        changed[0].load = after;
        (
            cost_changed_significantly(&emitter, &changed, &cfg),
            classify_local_change(&emitter, &changed, &cfg),
            LinkGate::from_snapshot(&base[0], &cfg) == LinkGate::from_snapshot(&changed[0], &cfg),
        )
    }

    #[test]
    fn delivery_rate_presence_is_metric_magnitude_is_not() {
        let rate = |bps: u64| LinkLoad::default().with_delivery_rate_bps(bps);

        // First estimate appears, and the estimate disappears: Metric, never Urgent.
        let (significant, class, _) = load_change(LinkLoad::default(), rate(5_000_000));
        assert!(significant);
        assert_eq!(class, LocalChange::Metric);
        let (significant, class, _) = load_change(rate(5_000_000), LinkLoad::default());
        assert!(significant);
        assert_eq!(class, LocalChange::Metric);

        // The magnitude of the estimate is only a presence flag to receivers
        // (all cost effects go through the utilization gate), so no move of a
        // present estimate floods an LSA, however large: not 50%, not 10x.
        for after in [
            5_100_000, 5_250_000, 4_800_000, 8_000_000, 50_000_000, 500_000, 50_000, 3,
        ] {
            let (significant, class, same_gate) = load_change(rate(5_000_000), rate(after));
            assert!(!significant, "{after}");
            assert_eq!(class, LocalChange::Unchanged, "{after}");
            assert!(same_gate, "{after}: the rate magnitude is not in the gate");
        }
    }

    #[test]
    fn delivery_rate_tenfold_step_with_unchanged_utilization_is_quiet() {
        let cfg = OverlayConfig::new(vec![]);
        let load = |rate: u64, ppm: u32| {
            LinkLoad::default()
                .with_delivery_rate_bps(rate)
                .with_utilization_ppm(ppm)
        };
        // Below the knee and above it: the same utilization gate, so the same
        // classification whichever transport supplied the estimate.
        for ppm in [0, 300_000, 750_000, 1_000_000] {
            for (before, after) in [(1_000_000, 10_000_000), (10_000_000, 1_000_000)] {
                let (significant, class, same_gate) =
                    load_change(load(before, ppm), load(after, ppm));
                assert!(!significant, "{ppm} {before}->{after}");
                assert_eq!(class, LocalChange::Unchanged, "{ppm} {before}->{after}");
                assert!(same_gate, "{ppm} {before}->{after}");
            }
        }

        // The pending-hold fingerprint ignores it too: a rate drifting while a
        // real change waits out its hold must not restart the hold.
        let content = |rate: u64| {
            build_local_lsa_content(
                &test_emitter(),
                &[with_load(load(rate, 750_000))],
                false,
                &cfg,
            )
        };
        assert_eq!(
            content_fingerprint(&content(1_000_000), &cfg),
            content_fingerprint(&content(10_000_000), &cfg)
        );
    }

    #[test]
    fn lsa_after_a_quiet_rate_change_carries_the_current_rate() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let load = |rate: u64, ppm: u32| {
            LinkLoad::default()
                .with_delivery_rate_bps(rate)
                .with_utilization_ppm(ppm)
        };
        let base = vec![with_load(load(5_000_000, 0))];
        record_published(&emitter, &base, &cfg);

        // 10x rate step: quiet, but a build at this moment carries the new rate.
        let quiet = vec![with_load(load(50_000_000, 0))];
        assert_eq!(
            classify_local_change(&emitter, &quiet, &cfg),
            LocalChange::Unchanged
        );
        let pb = build_local_lsa(&emitter, &quiet, false, &cfg).to_pb();
        assert_eq!(pb.links[0].delivery_rate_bps, 50_000_000);

        // Later the utilization crosses the knee: the emitted LSA (reason: the
        // utilization gate) carries the then-current rate, not the published one.
        let hot = vec![with_load(load(80_000_000, 900_000))];
        assert_eq!(
            classify_local_change(&emitter, &hot, &cfg),
            LocalChange::Metric
        );
        let pb = build_local_lsa(&emitter, &hot, false, &cfg).to_pb();
        assert_eq!(pb.links[0].delivery_rate_bps, 80_000_000);
        assert_eq!(pb.links[0].utilization_ppm, 900_000);
    }

    #[test]
    fn utilization_gate_ignores_movement_below_knee() {
        let load = |ppm: u32| {
            LinkLoad::default()
                .with_delivery_rate_bps(5_000_000)
                .with_utilization_ppm(ppm)
        };
        // Anywhere at or below the 70% knee: identical gate, nothing emitted.
        for (before, after) in [
            (0, 100),
            (100_000, 650_000),
            (650_000, 700_000),
            (699_999, 1),
        ] {
            let (significant, class, same_gate) = load_change(load(before), load(after));
            assert!(same_gate, "{before} -> {after}");
            assert!(!significant, "{before} -> {after}");
            assert_eq!(class, LocalChange::Unchanged, "{before} -> {after}");
        }
        // Above the knee, movement inside one 10% bucket (and a 100 ppm
        // wiggle) is also silent: no LSA storm from a noisy utilization.
        for (before, after) in [
            (710_000, 790_000),
            (750_000, 750_100),
            (750_100, 750_000),
            (810_000, 890_000),
        ] {
            let (significant, class, same_gate) = load_change(load(before), load(after));
            assert!(same_gate, "{before} -> {after}");
            assert!(!significant, "{before} -> {after}");
            assert_eq!(class, LocalChange::Unchanged, "{before} -> {after}");
        }
    }

    #[test]
    fn utilization_crossing_knee_is_metric() {
        let load = |ppm: u32| {
            LinkLoad::default()
                .with_delivery_rate_bps(5_000_000)
                .with_utilization_ppm(ppm)
        };
        // Rising through the knee, falling back under it, and moving to the next
        // 10% bucket above it: Metric (5 s hold applies), never Urgent.
        for (before, after) in [
            (690_000, 710_000),
            (710_000, 690_000),
            (800_000, 900_000),
            (950_000, 800_000),
            (500_000, 1_000_000),
        ] {
            let (significant, class, same_gate) = load_change(load(before), load(after));
            assert!(!same_gate, "{before} -> {after}");
            assert!(significant, "{before} -> {after}");
            assert_eq!(class, LocalChange::Metric, "{before} -> {after}");
        }

        // The knee follows the configured value.
        let cfg = OverlayConfig::new(vec![]).with_route_capacity_knee_pct(50);
        let emitter = test_emitter();
        let base = vec![with_load(load(450_000))];
        record_published(&emitter, &base, &cfg);
        let mut changed = base.clone();
        changed[0].load = load(550_000);
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Metric
        );
    }

    #[test]
    fn utilization_fall_inside_one_bucket_above_knee_is_silent() {
        let load = |ppm: u32| {
            LinkLoad::default()
                .with_delivery_rate_bps(5_000_000)
                .with_utilization_ppm(ppm)
        };
        // A decaying advertised utilization crosses one 10% bucket at a time:
        // that is not worth an LSA (and the next refresh carries the value).
        for (before, after) in [
            (1_000_000, 900_000),
            (950_000, 810_000),
            (900_000, 800_000),
            (810_000, 710_000),
        ] {
            let (significant, class, same_gate) = load_change(load(before), load(after));
            assert!(
                !same_gate,
                "{before} -> {after}: the gate bucket itself moved"
            );
            assert!(!significant, "{before} -> {after}");
            assert_eq!(class, LocalChange::Unchanged, "{before} -> {after}");
        }
        // Two buckets down, falling under the knee (cost restored), and any
        // rise stay Metric.
        for (before, after) in [
            (1_000_000, 800_000),
            (900_000, 700_000),
            (800_000, 690_000),
            (710_000, 0),
            (700_000, 800_000),
            (800_000, 900_000),
        ] {
            let (significant, class, _) = load_change(load(before), load(after));
            assert!(significant, "{before} -> {after}");
            assert_eq!(class, LocalChange::Metric, "{before} -> {after}");
        }
    }

    #[test]
    fn apply_utilization_holds_a_fall_and_drops_to_zero_without_capacity_information() {
        let cfg = OverlayConfig::new(vec![]);
        let base = Instant::now();
        let at = |secs: u64| base + Duration::from_secs(secs);
        let node = |rate_bps: u64, ppm: u32| {
            with_load(
                LinkLoad::default()
                    .with_delivery_rate_bps(rate_bps)
                    .with_utilization_ppm(ppm),
            )
        };
        let mut table = CongestionTable::new();

        let mut snap = vec![node(5_000_000, 950_000)];
        apply_utilization(&mut snap, &mut table, at(0), &cfg);
        assert_eq!(snap[0].load.utilization_ppm(), 950_000);

        // Raw utilization falls to 20%; the advertised one decays (5 s of a
        // 10 s half-life: 950k x 2^-0.5). The estimate itself is left alone.
        let mut snap = vec![node(5_000_000, 200_000)];
        apply_utilization(&mut snap, &mut table, at(5), &cfg);
        let held = snap[0].load.utilization_ppm();
        assert!((671_000..=672_500).contains(&held), "{held}");
        assert_eq!(snap[0].load.delivery_rate_bps(), 5_000_000);

        // The estimate disappears: 0 at once, not a decaying penalty.
        let mut snap = vec![node(0, 200_000)];
        apply_utilization(&mut snap, &mut table, at(6), &cfg);
        assert_eq!(snap[0].load.utilization_ppm(), 0);
        let mut snap = vec![node(0, 0)];
        apply_utilization(&mut snap, &mut table, at(7), &cfg);
        assert_eq!(snap[0].load.utilization_ppm(), 0);

        // Capacity off: nothing to hold, and nothing is advertised.
        let off = OverlayConfig::new(vec![]).with_route_capacity_enabled(false);
        let mut table = CongestionTable::new();
        let mut snap = vec![node(5_000_000, 950_000)];
        apply_utilization(&mut snap, &mut table, at(0), &off);
        assert_eq!(snap[0].load.utilization_ppm(), 0);
        assert_eq!(snap[0].load.delivery_rate_bps(), 5_000_000);
        // Turning it back on does not resurrect a held value.
        let mut snap = vec![node(5_000_000, 100_000)];
        apply_utilization(&mut snap, &mut table, at(1), &cfg);
        assert_eq!(snap[0].load.utilization_ppm(), 100_000);
    }

    #[test]
    fn congestion_never_floors_legacy_loss_fields() {
        let cfg = OverlayConfig::new(vec![]);
        let all_levels = 0b111;
        let mut n = with_load(LinkLoad::default().with_congested_levels(all_levels));
        n.loss_ppm = 1_000;
        n.loss_sample_count = 5;
        n.datagram_loss_ppm = 2_000;
        n.datagram_loss_sample_count = 6;
        n.transport_metrics = vec![
            NeighborTransportMetric::new(TransportKind::Tcp, 1_000, 0, 3_000, 7),
            NeighborTransportMetric::new(TransportKind::Quic, 1_000, 0, 4_000, 8),
        ];

        let link = link_from_snapshot(&n, &cfg);
        assert_eq!(link.excluded_levels, 0);
        assert_eq!(link.loss_ppm, 1_000);
        assert_eq!(link.loss_sample_count, 5);
        assert_eq!(link.datagram_loss_ppm, 2_000);
        assert_eq!(link.datagram_loss_sample_count, 6);
        assert_eq!(link.transport_metrics[0].loss_ppm(), 3_000);
        assert_eq!(link.transport_metrics[0].loss_sample_count(), 7);
        assert_eq!(link.transport_metrics[1].loss_ppm(), 4_000);
        assert_eq!(link.transport_metrics[1].loss_sample_count(), 8);
        // The congested bits themselves are advertised as they are.
        assert_eq!(link.load.congested_levels(), all_levels);

        // Control: an exclusion latch does floor them.
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let link = link_from_snapshot(&n, &cfg);
        assert!(link.datagram_loss_ppm >= cfg.max_route_packet_loss_ppm());
    }

    /// Congestion table with ReliableLowLatency latched on node 2 (stream delay
    /// 600 ms over a 1 s confirm window) and standing delays of 80 ms
    /// (datagram) and 600 ms (stream). BestEffort stays unlatched: node 2 is
    /// the only datagram egress.
    fn latched_table() -> CongestionTable {
        let cfg = OverlayConfig::new(vec![]);
        let base = Instant::now();
        let input = CongestionInput::new(
            Duration::from_millis(80),
            0,
            Duration::from_millis(600),
            true,
            true,
        );
        let mut table = CongestionTable::new();
        table.observe_all(base, &[(2, input)], &cfg);
        table.observe_all(base + Duration::from_millis(1_000), &[(2, input)], &cfg);
        table
    }

    fn stale_load() -> LinkLoad {
        LinkLoad::default()
            .with_datagram_queue_delay_us(99_000)
            .with_stream_queue_delay_us(999_000)
            .with_congested_levels(0b111)
            .with_delivery_rate_bps(5_000)
            .with_utilization_ppm(300_000)
    }

    #[test]
    fn apply_congestion_with_advertise_off_zeroes_load() {
        let cfg = OverlayConfig::new(vec![]).with_route_congestion_advertise(false);
        let table = latched_table();
        let mut snap = vec![with_load(stale_load())];
        apply_congestion(&mut snap, &table, &cfg);

        let load = snap[0].load;
        assert_eq!(load.datagram_queue_delay_us(), 0);
        assert_eq!(load.stream_queue_delay_us(), 0);
        assert_eq!(load.congested_levels(), 0);
        // Capacity fields are not congestion fields and are left alone.
        assert_eq!(load.delivery_rate_bps(), 5_000);
        assert_eq!(load.utilization_ppm(), 300_000);
    }

    #[test]
    fn apply_congestion_copies_table_state_when_on() {
        let cfg = OverlayConfig::new(vec![]);
        let table = latched_table();
        let mut snap = vec![with_load(stale_load())];
        snap.extend(snap_other_peer());
        apply_congestion(&mut snap, &table, &cfg);

        let load = snap[0].load;
        assert_eq!(load.datagram_queue_delay_us(), 80_000);
        assert_eq!(load.stream_queue_delay_us(), 600_000);
        assert_eq!(
            load.congested_levels(),
            dijkstra::level_bit(ServiceLevel::ReliableLowLatency)
        );
        assert_eq!(load.delivery_rate_bps(), 5_000);
        assert_eq!(load.utilization_ppm(), 300_000);

        // A neighbor the table does not know gets no congestion at all.
        let other = snap[1].load;
        assert_eq!(other.datagram_queue_delay_us(), 0);
        assert_eq!(other.stream_queue_delay_us(), 0);
        assert_eq!(other.congested_levels(), 0);
    }

    fn snap_other_peer() -> Vec<NeighborSnapshot> {
        let mut other = snap(&[3]);
        other[0].load = LinkLoad::default().with_congested_levels(0b111);
        other
    }

    #[test]
    fn advertise_off_puts_zero_congestion_on_the_wire() {
        let cfg = OverlayConfig::new(vec![]).with_route_congestion_advertise(false);
        let emitter = test_emitter();
        let table = latched_table();
        let mut snap = vec![with_load(stale_load())];
        apply_congestion(&mut snap, &table, &cfg);

        let pb = build_local_lsa(&emitter, &snap, false, &cfg).to_pb();
        let wire = pb.links.first().expect("one link");
        assert_eq!(wire.datagram_queue_delay_us, 0);
        assert_eq!(wire.stream_queue_delay_us, 0);
        assert_eq!(wire.congested_levels, 0);

        // With advertising on the same table reaches the wire.
        let cfg = OverlayConfig::new(vec![]);
        let mut snap = vec![with_load(stale_load())];
        apply_congestion(&mut snap, &table, &cfg);
        let pb = build_local_lsa(&emitter, &snap, false, &cfg).to_pb();
        let wire = pb.links.first().expect("one link");
        assert_eq!(wire.datagram_queue_delay_us, 80_000);
        assert_eq!(wire.stream_queue_delay_us, 600_000);
        assert_eq!(wire.congested_levels, 2);
    }

    /// Clean remote LSA of `origin` with links to `neighbors` (1 ms rtt, TCP).
    fn remote_entry(
        origin: NodeIdentifier,
        neighbors: &[NodeIdentifier],
        cfg: &OverlayConfig,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: 100,
            seq: 1,
            ts_local_received: Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: snap(neighbors)
                .iter()
                .map(|n| link_from_snapshot(n, cfg))
                .collect(),
            max_users: 0,
            transit_disabled: false,
            replication_services: ReplicationServices::ALL,
            application_services: ApplicationServices::ALL,
            strict_replication_protocol_version: 0,
            strict_replication_transit_protocol_version: 0,
            upper_layer_capabilities: None,
        }
    }

    /// Congestion latch -> `apply_congestion` -> local LSA -> wire -> routing
    /// graph -> route tables, end to end.
    #[test]
    fn congestion_table_to_lsa_to_route_table_roundtrip() {
        use crate::overlay::routing::dijkstra::RoutingGraph;
        use crate::overlay::routing::{RoutingMetric, RoutingTables};

        let cfg = OverlayConfig::new(vec![]);
        let be = dijkstra::level_bit(ServiceLevel::BestEffort);
        let rll = dijkstra::level_bit(ServiceLevel::ReliableLowLatency);
        let reliable = dijkstra::level_bit(ServiceLevel::Reliable);
        let be_metric = RoutingMetric::default_for_level(ServiceLevel::BestEffort);
        let reliable_metric = RoutingMetric::default_for_level(ServiceLevel::Reliable);
        let at = |base: Instant, ms: u64| base + Duration::from_millis(ms);

        // Standing datagram delay of 80 ms on peer 2 across 2 s; peer 3 is clean
        // and is the alternate datagram egress.
        let base = Instant::now();
        let congested =
            CongestionInput::new(Duration::from_millis(80), 0, Duration::ZERO, true, true);
        let clean = CongestionInput::new(Duration::ZERO, 0, Duration::ZERO, true, true);
        let mut table = CongestionTable::new();
        for t_ms in [0, 500, 1_000, 1_500, 2_000] {
            table.observe_all(at(base, t_ms), &[(2, congested), (3, clean)], &cfg);
        }
        assert_eq!(table.bits(2), be);
        assert_eq!(table.bits(3), 0);

        // Same, but peer 2 also has a 2.5 s stream delay: all three levels latch.
        let jammed = CongestionInput::new(
            Duration::from_millis(80),
            0,
            Duration::from_millis(2_500),
            true,
            true,
        );
        let mut table_all = CongestionTable::new();
        for t_ms in [0, 500, 1_000, 1_500, 2_000] {
            table_all.observe_all(at(base, t_ms), &[(2, jammed), (3, clean)], &cfg);
        }
        assert_eq!(table_all.bits(2), reliable | rll | be);

        // Local snapshot: peer 2 is the cheaper first hop (1 ms) than peer 3 (5 ms).
        let mut before = snap(&[2, 3]);
        before[1].rtt_us = 5_000;
        let emitter = test_emitter();
        record_published(&emitter, &before, &cfg);
        let mut after = before.clone();
        apply_congestion(&mut after, &table, &cfg);
        assert_eq!(after[0].load.congested_levels(), be);
        assert_eq!(after[1].load.congested_levels(), 0);

        // The latch flip is urgent against the previous (uncongested) snapshot.
        assert_eq!(
            classify_local_change(&emitter, &after, &cfg),
            LocalChange::Urgent
        );

        // Real wire round trip of the local LSA.
        let local = LsaEntry::from_pb(&build_local_lsa(&emitter, &after, false, &cfg).to_pb())
            .expect("local lsa decodes");
        assert_eq!(local.origin, 1);
        let link_to = |entry: &LsaEntry, peer: NodeIdentifier| {
            entry
                .links
                .iter()
                .find(|l| l.neighbor == peer)
                .cloned()
                .expect("link present")
        };
        assert_eq!(link_to(&local, 2).load.congested_levels(), be);
        assert_eq!(link_to(&local, 2).load.datagram_queue_delay_us(), 80_000);
        assert_eq!(link_to(&local, 3).load.congested_levels(), 0);

        let graph_of = |local: &LsaEntry, peers: &[NodeIdentifier]| {
            let mut entries = vec![local.clone()];
            entries.extend(peers.iter().map(|peer| remote_entry(*peer, &[4], &cfg)));
            entries.push(remote_entry(4, &[], &cfg));
            RoutingGraph::from_entries_filtered(entries.iter(), |_| true)
        };

        // 1->2->4 and 1->3->4: BestEffort avoids the congested edge 1->2.
        let graph = graph_of(&local, &[2, 3]);
        let best_effort = dijkstra::compute_on_graph(
            &graph,
            1,
            ServiceLevel::BestEffort,
            be_metric,
            &cfg,
        );
        assert_eq!(best_effort.get(&4).map(|r| r.next_hop), Some(3));

        // Control: without honouring the bit the cheaper 1->2 edge wins.
        let honor_off = OverlayConfig::new(vec![]).with_route_congestion_honor(false);
        let control = dijkstra::compute_on_graph(
            &graph,
            1,
            ServiceLevel::BestEffort,
            be_metric,
            &honor_off,
        );
        assert_eq!(control.get(&4).map(|r| r.next_hop), Some(2));

        // Peer 3 removed: only the congested edge 1->2 remains.
        let local_only_2 = {
            let mut only_2 = before[..1].to_vec();
            apply_congestion(&mut only_2, &table, &cfg);
            LsaEntry::from_pb(&build_local_lsa(&emitter, &only_2, false, &cfg).to_pb())
                .expect("local lsa decodes")
        };
        let graph = graph_of(&local_only_2, &[2]);
        assert_eq!(link_to(&local_only_2, 2).load.congested_levels(), be);

        // The filtered BestEffort Dijkstra table has no route; the BE bit does
        // not touch the Reliable table, which still reaches 4.
        let best_effort = dijkstra::compute_on_graph(
            &graph,
            1,
            ServiceLevel::BestEffort,
            be_metric,
            &cfg,
        );
        assert!(!best_effort.contains_key(&4));
        let reliable_table = dijkstra::compute_on_graph(
            &graph,
            1,
            ServiceLevel::Reliable,
            reliable_metric,
            &cfg,
        );
        assert_eq!(reliable_table.get(&4).map(|r| r.next_hop), Some(2));

        // With only the BE-congested edge 1->2, congestion is a preference and
        // not an exclusion: node 4 is reachable only over the congested edge,
        // so it must still get a BestEffort route over it (it would otherwise
        // get no voice at all). Policy change: this used to assert `None`.
        let tables = RoutingTables::from_graph(&graph, 1, &cfg);
        assert!(tables.for_level(ServiceLevel::BestEffort).contains_key(&4));
        let lookup_be = tables.lookup(4, ServiceLevel::BestEffort).map(|r| r.next_hop);
        assert_eq!(lookup_be, Some(2));
        assert_eq!(
            tables.lookup(4, ServiceLevel::Reliable).map(|r| r.next_hop),
            Some(2)
        );

        // All levels latched on 1->2 and peer 3 removed: the filtered Reliable
        // table drops 4, and the degraded fallback still reaches it via 2.
        let local_all = {
            let mut only_2 = before[..1].to_vec();
            apply_congestion(&mut only_2, &table_all, &cfg);
            LsaEntry::from_pb(&build_local_lsa(&emitter, &only_2, false, &cfg).to_pb())
                .expect("local lsa decodes")
        };
        assert_eq!(
            link_to(&local_all, 2).load.congested_levels(),
            reliable | rll | be
        );
        let graph = graph_of(&local_all, &[2]);
        let reliable_table = dijkstra::compute_on_graph(
            &graph,
            1,
            ServiceLevel::Reliable,
            reliable_metric,
            &cfg,
        );
        assert!(!reliable_table.contains_key(&4));
        let tables = RoutingTables::from_graph(&graph, 1, &cfg);
        assert!(!tables.for_level(ServiceLevel::Reliable).contains_key(&4));
        assert_eq!(
            tables.lookup(4, ServiceLevel::Reliable).map(|r| r.next_hop),
            Some(2)
        );
    }

    #[test]
    fn urgent_is_rate_limited_by_min_interval() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let emitted_at = Instant::now();
        *emitter.last_emitted_content.lock() = Some((
            ContentFingerprint {
                identity: 1,
                gate: 1,
            },
            emitted_at,
        ));
        let fingerprint = ContentFingerprint {
            identity: 2,
            gate: 2,
        };
        let urgent = PendingMetricChange {
            fingerprint,
            stable_since: emitted_at,
            urgent: true,
        };
        assert_eq!(
            urgent.deadline(&emitter, &cfg),
            emitted_at + cfg.lsa_urgent_min_interval()
        );
        let metric = PendingMetricChange {
            fingerprint,
            stable_since: emitted_at,
            urgent: false,
        };
        assert_eq!(
            metric.deadline(&emitter, &cfg),
            emitted_at
                + cfg
                    .lsa_metric_hold()
                    .max(cfg.lsa_metric_min_emit_interval())
        );
    }

    #[test]
    fn voice_full_dup_rise_is_urgent_fall_is_metric() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.datagram_loss_ppm = 10_000;
        base.datagram_loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut risen = base.clone();
        risen[0].datagram_loss_ppm = 40_000;
        assert_eq!(
            classify_local_change(&emitter, &risen, &cfg),
            LocalChange::Urgent
        );

        record_published(&emitter, &risen, &cfg);
        let mut fallen = risen.clone();
        fallen[0].datagram_loss_ppm = 10_000;
        assert_eq!(
            classify_local_change(&emitter, &fallen, &cfg),
            LocalChange::Metric
        );
    }

    #[test]
    fn quarantine_floors_legacy_loss_for_old_peers() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut n = one_neighbor();
        n.loss_ppm = 0;
        n.loss_sample_count = 0;
        n.datagram_loss_ppm = 0;
        n.datagram_loss_sample_count = 0;

        // Reliable latched: link-level loss is floored, datagram fields are not.
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::Reliable);
        let link = build_local_lsa_content(&emitter, std::slice::from_ref(&n), false, &cfg)
            .links
            .remove(0);
        assert!(link.loss_ppm >= cfg.max_route_packet_loss_ppm());
        assert!(link.loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES);
        assert_eq!(link.datagram_loss_ppm, 0);
        assert_eq!(link.datagram_loss_sample_count, 0);

        // BestEffort latched: the datagram fields are floored too.
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let link = build_local_lsa_content(&emitter, std::slice::from_ref(&n), false, &cfg)
            .links
            .remove(0);
        assert!(link.datagram_loss_ppm >= cfg.max_route_packet_loss_ppm());
        assert!(link.datagram_loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES);
    }

    /// A clean, confident neighbor that also advertises clean TCP and QUIC
    /// transport metrics.
    fn neighbor_with_transport_metrics() -> NeighborSnapshot {
        use shitspeak_s2s_transport::TransportKind;
        let mut n = one_neighbor();
        n.loss_ppm = 0;
        n.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        n.transport_metrics = vec![
            NeighborTransportMetric::new(
                TransportKind::Tcp,
                1_000,
                0,
                0,
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
            NeighborTransportMetric::new(
                TransportKind::Quic,
                1_000,
                0,
                0,
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
        ];
        n
    }

    fn advertised_link(n: &NeighborSnapshot, cfg: &OverlayConfig) -> LinkAdvertised {
        build_local_lsa_content(&test_emitter(), std::slice::from_ref(n), false, cfg)
            .links
            .remove(0)
    }

    fn advertised_transport(
        link: &LinkAdvertised,
        transport: shitspeak_s2s_transport::TransportKind,
    ) -> &LinkTransportAdvertised {
        link.transport_metrics
            .iter()
            .find(|metric| metric.transport() == transport)
            .expect("transport metric advertised")
    }

    #[test]
    fn reliable_latch_floors_tcp_transport_metric_for_legacy_receivers() {
        use shitspeak_s2s_transport::TransportKind;
        // A pre-latch receiver prices Reliable from the TCP transport metric
        // first and drops the edge only at the legacy 500k bar.
        let cfg = OverlayConfig::new(vec![]);
        let mut n = neighbor_with_transport_metrics();
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::Reliable);
        let link = advertised_link(&n, &cfg);
        let tcp = advertised_transport(&link, TransportKind::Tcp);
        assert!(
            tcp.loss_ppm() >= cfg.max_route_packet_loss_ppm(),
            "legacy Reliable reads the TCP metric: {} ppm",
            tcp.loss_ppm()
        );
        assert!(tcp.loss_sample_count() >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES);
        assert!(link.loss_ppm >= cfg.max_route_packet_loss_ppm());
    }

    #[test]
    fn rll_latch_floors_reliable_udp_transport_metrics_for_legacy_receivers() {
        use shitspeak_s2s_transport::TransportKind;
        // A pre-latch receiver prices RLL from the best viable KCP/QUIC
        // metric, then the link-level loss.
        let cfg = OverlayConfig::new(vec![]);
        let mut n = neighbor_with_transport_metrics();
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::ReliableLowLatency);
        let link = advertised_link(&n, &cfg);
        let quic = advertised_transport(&link, TransportKind::Quic);
        assert!(
            quic.loss_ppm() >= cfg.max_route_packet_loss_ppm(),
            "legacy RLL reads the QUIC metric: {} ppm",
            quic.loss_ppm()
        );
        assert!(quic.loss_sample_count() >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES);
        assert!(link.loss_ppm >= cfg.max_route_packet_loss_ppm());
        // Reliable is not latched: its TCP metric stays raw.
        assert_eq!(
            advertised_transport(&link, TransportKind::Tcp).loss_ppm(),
            0
        );
    }

    #[test]
    fn best_effort_only_latch_does_not_inflate_other_levels() {
        use shitspeak_s2s_transport::TransportKind;
        let cfg = OverlayConfig::new(vec![]);
        let mut n = neighbor_with_transport_metrics();
        n.datagram_loss_ppm = 120_000;
        n.datagram_loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        n.excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let link = advertised_link(&n, &cfg);
        // The legacy BestEffort decoder reads the datagram lane: floored.
        assert!(link.datagram_loss_ppm >= cfg.max_route_packet_loss_ppm());
        // Nothing a non-latched level reads is floored.
        assert_eq!(link.loss_ppm, 0, "aggregate link loss must stay raw");
        assert_eq!(
            advertised_transport(&link, TransportKind::Tcp).loss_ppm(),
            0
        );
        assert_eq!(
            advertised_transport(&link, TransportKind::Quic).loss_ppm(),
            0
        );
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            let (loss, _) = dijkstra::level_loss_inputs(&link, level, &cfg);
            assert!(
                loss < cfg.route_exclusion_loss_ppm(level),
                "{level:?} sees {loss} ppm from a BestEffort-only latch"
            );
        }
    }

    #[test]
    fn latch_transition_with_membership_change_is_urgent() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = snap(&[2]);
        record_published(&emitter, &base, &cfg);

        // Neighbor 3 appears in the same snapshot in which neighbor 2 latches.
        let mut changed = snap(&[2, 3]);
        changed[0].excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Urgent
        );

        // A neighbor departs while the remaining one recovers.
        let mut base = snap(&[2, 3]);
        base[0].excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let emitter = test_emitter();
        record_published(&emitter, &base, &cfg);
        let recovered = snap(&[2]);
        assert_eq!(
            classify_local_change(&emitter, &recovered, &cfg),
            LocalChange::Urgent
        );

        // Membership change alone stays structural.
        let emitter = test_emitter();
        record_published(&emitter, &snap(&[2]), &cfg);
        assert_eq!(
            classify_local_change(&emitter, &snap(&[2, 3]), &cfg),
            LocalChange::Structural
        );
    }

    #[test]
    fn service_eligibility_masks_excluded_levels() {
        let cfg = OverlayConfig::new(vec![]);
        let mut n = one_neighbor();
        n.transports_mask = u32::MAX;
        let open = LinkGate::from_snapshot(&n, &cfg).service_eligibility(&cfg);
        assert!(open.best_effort && open.reliable && open.reliable_low_latency);

        n.excluded_levels = dijkstra::level_bit(ServiceLevel::BestEffort);
        let e = LinkGate::from_snapshot(&n, &cfg).service_eligibility(&cfg);
        assert!(!e.best_effort && e.reliable && e.reliable_low_latency);

        n.excluded_levels = dijkstra::level_bit(ServiceLevel::Reliable);
        let e = LinkGate::from_snapshot(&n, &cfg).service_eligibility(&cfg);
        assert!(!e.reliable && e.best_effort && e.reliable_low_latency);

        n.excluded_levels = dijkstra::level_bit(ServiceLevel::ReliableLowLatency);
        let e = LinkGate::from_snapshot(&n, &cfg).service_eligibility(&cfg);
        assert!(!e.reliable_low_latency && e.best_effort && e.reliable);
    }

    #[test]
    fn raw_loss_breakdown_and_sample_count_inside_confidence_class_do_not_emit() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 101_000;
        base.loss_sample_count = 0;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES - 1;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));

        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 101_000;
        base.probe_loss_ppm = 10_000;
        base.native_loss_ppm = 20_000;
        base.data_health_ppm = 30_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].probe_loss_ppm = 300_000;
        changed[0].native_loss_ppm = 400_000;
        changed[0].data_health_ppm = 500_000;
        changed[0].loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES + 64;
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
    }

    #[test]
    fn transport_mask_and_neighbor_set_changes_emit_immediately() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let base = snap(&[2]);
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].transports_mask = 0b11;
        assert!(cost_changed_significantly(&emitter, &changed, &cfg));
        assert!(cost_changed_significantly(&emitter, &[], &cfg));
    }

    #[test]
    fn mask_churn_is_held_unless_service_eligibility_changes() {
        use crate::overlay::config::transport_bit;
        use shitspeak_s2s_transport::TransportKind;

        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.transports_mask = transport_bit(TransportKind::Tcp);
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut still_eligible = base.clone();
        still_eligible[0].transports_mask |= transport_bit(TransportKind::Udp);
        assert_eq!(
            classify_local_change(&emitter, &still_eligible, &cfg),
            LocalChange::Metric
        );

        let mut loses_reliable = base.clone();
        loses_reliable[0].transports_mask = transport_bit(TransportKind::Udp);
        assert_eq!(
            classify_local_change(&emitter, &loses_reliable, &cfg),
            LocalChange::Structural
        );

        let mut loses_all = base.clone();
        loses_all[0].transports_mask = 0;
        assert_eq!(
            classify_local_change(&emitter, &loses_all, &cfg),
            LocalChange::Structural
        );
    }

    #[test]
    fn stable_service_mask_churn_preserves_distribution_epoch_and_routes() {
        const MASK_SEQUENCE: [u32; 4] = [15, 13, 5, 15];

        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let db = LinkStateDb::new(Arc::new(super::super::store::LsaFloor::new(0, None)));
        let mut neighbor = one_neighbor();
        neighbor.transports_mask = MASK_SEQUENCE[0];
        let mut snapshot = vec![neighbor];

        let initial = build_local_lsa(&emitter, &snapshot, false, &OverlayConfig::new(vec![]));
        assert_eq!(db.admit(initial), AdmissionResult::Accepted);
        assert_eq!(
            db.admit(LsaEntry {
                origin: 2,
                boot_epoch: 200,
                seq: 1,
                ts_local_received: Instant::now(),
                tombstone: false,
                addresses: vec![],
                links: vec![],
                max_users: 10,
                transit_disabled: false,
                replication_services: ReplicationServices::ALL,
                application_services: ApplicationServices::ALL,
                strict_replication_protocol_version: 0,
                strict_replication_transit_protocol_version: 0,
                upper_layer_capabilities: None,
            }),
            AdmissionResult::Accepted
        );
        record_published(&emitter, &snapshot, &cfg);

        let structural_epoch = db.distribution_epoch();
        for (index, mask) in MASK_SEQUENCE.into_iter().enumerate().skip(1) {
            snapshot[0].transports_mask = mask;
            let change = classify_local_change(&emitter, &snapshot, &cfg);
            assert_ne!(
                change,
                LocalChange::Structural,
                "eligibility-preserving mask transition at sequence index {index}"
            );
            if index < MASK_SEQUENCE.len() - 1 {
                assert_eq!(change, LocalChange::Metric);
            } else {
                assert_eq!(change, LocalChange::Unchanged);
            }

            // Synthetic link-state injection follows the same construction and
            // admission path as the emitter, then exercises routing over the
            // accepted LSDB snapshot without waiting for EWMA sampling.
            let lsa = build_local_lsa(&emitter, &snapshot, false, &OverlayConfig::new(vec![]));
            assert_eq!(db.admit(lsa), AdmissionResult::Accepted);
            assert_eq!(db.distribution_epoch(), structural_epoch);

            let routes = dijkstra::compute(&db, 1, ServiceLevel::Reliable, &cfg);
            assert_eq!(routes.get(&2).map(|route| route.next_hop), Some(2));
        }
    }

    #[test]
    fn excessive_loss_eligibility_crossing_is_structural() {
        let cfg = OverlayConfig::new(vec![]);
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.loss_ppm = 100_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let mut changed = base.clone();
        changed[0].loss_ppm = cfg.max_route_packet_loss_ppm();
        assert_eq!(
            classify_local_change(&emitter, &changed, &cfg),
            LocalChange::Structural
        );
    }

    #[test]
    fn metric_candidate_obeys_stability_hold_and_minimum_emit_interval() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_metric_hold(Duration::from_secs(5))
            .with_lsa_metric_min_emit_interval(Duration::from_secs(5));
        let emitter = test_emitter();
        let now = Instant::now();
        let first = ContentFingerprint {
            identity: 1,
            gate: 10,
        };
        let second = ContentFingerprint {
            identity: 1,
            gate: 20,
        };
        *emitter.last_emitted_content.lock() = Some((first, now));

        let mut pending = None;
        PendingMetricChange::observe(&mut pending, first, now, false);
        assert_eq!(
            pending.unwrap().deadline(&emitter, &cfg),
            now + Duration::from_secs(5)
        );

        PendingMetricChange::observe(&mut pending, second, now + Duration::from_secs(4), false);
        assert_eq!(
            pending.unwrap().deadline(&emitter, &cfg),
            now + Duration::from_secs(9)
        );

        *emitter.last_emitted_content.lock() = Some((first, now + Duration::from_secs(7)));
        assert_eq!(
            pending.unwrap().deadline(&emitter, &cfg),
            now + Duration::from_secs(12)
        );
    }

    #[test]
    fn metric_stabilization_defaults_to_five_seconds() {
        let cfg = OverlayConfig::new(vec![]);
        assert_eq!(cfg.lsa_metric_hold(), Duration::from_secs(5));
        assert_eq!(cfg.lsa_metric_min_emit_interval(), Duration::from_secs(5));
    }

    #[test]
    fn refresh_reduction_suppresses_unchanged_periodic_lsa() {
        let max_users = Arc::new(AtomicU64::new(10));
        let emitter = LsaEmitter::new(
            1,
            100,
            vec![],
            max_users.clone(),
            true,
            ReplicationServices::ALL,
            ApplicationServices::ALL,
        );
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_max_age(Duration::from_secs(120))
            .with_lsa_unchanged_refresh_interval(Duration::from_secs(90));

        let content = build_local_lsa_content(&emitter, &[], false, &OverlayConfig::new(vec![]));
        let fingerprint = content_fingerprint(&content, &cfg);
        assert!(should_emit_content(
            &emitter,
            fingerprint,
            EmitReason::Periodic,
            &cfg
        ));
        record_emitted_content(&emitter, fingerprint);
        assert!(!should_emit_content(
            &emitter,
            fingerprint,
            EmitReason::Periodic,
            &cfg
        ));

        *emitter.last_emitted_content.lock() =
            Some((fingerprint, Instant::now() - Duration::from_secs(61)));
        assert!(should_emit_content(
            &emitter,
            fingerprint,
            EmitReason::Periodic,
            &cfg
        ));

        max_users.store(20, Ordering::Relaxed);
        let changed = build_local_lsa_content(&emitter, &[], false, &OverlayConfig::new(vec![]));
        let changed_fingerprint = content_fingerprint(&changed, &cfg);
        assert!(should_emit_content(
            &emitter,
            changed_fingerprint,
            EmitReason::Periodic,
            &cfg
        ));
    }

    #[test]
    fn unchanged_refresh_deadline_leaves_room_before_lsa_expiry() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_max_age(Duration::from_secs(5))
            .with_lsa_unchanged_refresh_interval(Duration::from_secs(90));

        assert_eq!(unchanged_refresh_deadline(&cfg), Duration::from_secs(5) / 3);
    }

    #[test]
    fn effective_refresh_interval_leaves_room_before_lsa_expiry() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_refresh_interval(Duration::from_secs(90))
            .with_lsa_max_age(Duration::from_secs(5));

        assert_eq!(
            effective_lsa_refresh_interval(&cfg),
            Duration::from_secs(5) / 3
        );
    }

    #[test]
    fn effective_refresh_interval_preserves_shorter_configured_cadence() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_refresh_interval(Duration::from_secs(1))
            .with_lsa_max_age(Duration::from_secs(120));

        assert_eq!(effective_lsa_refresh_interval(&cfg), Duration::from_secs(1));
    }

    #[test]
    fn effective_refresh_interval_has_one_millisecond_floor_for_age_cap() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_refresh_interval(Duration::from_secs(1))
            .with_lsa_max_age(Duration::from_millis(1));

        assert_eq!(
            effective_lsa_refresh_interval(&cfg),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn refresh_reduction_uses_rounded_gate_fingerprint() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_max_age(Duration::from_secs(120))
            .with_lsa_unchanged_refresh_interval(Duration::from_secs(90));
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.rtt_us = 101_000;
        base.jitter_us = 11_000;
        base.loss_ppm = 101_000;
        base.loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES;
        let base = vec![base];

        let content = build_local_lsa_content(&emitter, &base, false, &OverlayConfig::new(vec![]));
        let fingerprint = content_fingerprint(&content, &cfg);
        record_emitted_content(&emitter, fingerprint);

        let mut changed = base.clone();
        changed[0].rtt_us = 124_000;
        changed[0].jitter_us = 19_000;
        changed[0].loss_ppm = 149_000;
        changed[0].probe_loss_ppm = 900_000;
        changed[0].native_loss_ppm = 900_000;
        changed[0].data_health_ppm = 900_000;
        changed[0].loss_sample_count = MIN_ROUTE_LOSS_EXCLUSION_SAMPLES + 16;
        let changed_content =
            build_local_lsa_content(&emitter, &changed, false, &OverlayConfig::new(vec![]));
        let changed_fingerprint = content_fingerprint(&changed_content, &cfg);

        assert_eq!(fingerprint.gate, changed_fingerprint.gate);
        assert_eq!(fingerprint.identity, changed_fingerprint.identity);
        assert!(!should_emit_content(
            &emitter,
            changed_fingerprint,
            EmitReason::Periodic,
            &cfg
        ));
    }

    #[test]
    fn refresh_reduction_suppresses_sub_threshold_metric_gate_movement() {
        let cfg = OverlayConfig::new(vec![])
            .with_lsa_max_age(Duration::from_secs(120))
            .with_lsa_unchanged_refresh_interval(Duration::from_secs(90));
        let emitter = test_emitter();
        let mut base = one_neighbor();
        base.rtt_us = 76_000;
        let base = vec![base];
        record_published(&emitter, &base, &cfg);

        let content = build_local_lsa_content(&emitter, &base, false, &OverlayConfig::new(vec![]));
        let fingerprint = content_fingerprint(&content, &cfg);
        record_emitted_content(&emitter, fingerprint);

        let mut changed = base.clone();
        changed[0].rtt_us = 101_000;
        let changed_content =
            build_local_lsa_content(&emitter, &changed, false, &OverlayConfig::new(vec![]));
        let changed_fingerprint = content_fingerprint(&changed_content, &cfg);

        assert_ne!(fingerprint.gate, changed_fingerprint.gate);
        assert_eq!(fingerprint.identity, changed_fingerprint.identity);
        assert!(!cost_changed_significantly(&emitter, &changed, &cfg));
        assert!(!should_emit_content(
            &emitter,
            changed_fingerprint,
            EmitReason::Periodic,
            &cfg
        ));
    }
}
