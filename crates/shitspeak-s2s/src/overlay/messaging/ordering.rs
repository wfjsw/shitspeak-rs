//! End-to-end ordered overlay lanes and repair bookkeeping.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{Mutex, MutexGuard};
use tracing::warn;

use crate::overlay::LaneId;
use crate::overlay::config::OverlayConfig;
use crate::overlay::ordering_metrics::{self, InboundDropReason};
use shitspeak_core::NodeIdentifier;
use shitspeak_core::memory::ComponentMemory;
use shitspeak_proto::s2s_overlay_proto as pb;
use shitspeak_s2s_transport::{MessageClass, ServiceLevel};

use super::super::proto::level_from_wire;

const UNORDERED_DELIVERY_DEDUPE_CAP: usize = 4096;
const UNORDERED_FORWARD_DEDUPE_CAP: usize = 16384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OutboundKey {
    dst: NodeIdentifier,
    lane: LaneId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct InboundKey {
    src: NodeIdentifier,
    boot_epoch: u64,
    dst: NodeIdentifier,
    lane: LaneId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RemoteLaneKey {
    src: NodeIdentifier,
    boot_epoch: u64,
    dst: NodeIdentifier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RepairKey {
    origin: NodeIdentifier,
    boot_epoch: u64,
    final_dst: NodeIdentifier,
    lane: LaneId,
    seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DeliveryKey {
    origin: NodeIdentifier,
    boot_epoch: u64,
    message_id: u64,
    service_tag: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UnorderedForwardKey {
    origin: NodeIdentifier,
    boot_epoch: u64,
    message_id: u64,
    service_tag: u32,
    final_dst: NodeIdentifier,
}

#[derive(Debug, Clone)]
struct PendingPacket {
    data: pb::OverlayData,
    retained_logical_send: Option<[u8; 32]>,
    transport_ttl: Option<Duration>,
    first_sent_at: Instant,
    next_retry_at: Instant,
    retry_delay: Duration,
    retry_attempts: u32,
}

#[derive(Debug, Default)]
struct InboundState {
    next_seq: u64,
    buffered: BTreeMap<u64, OrderedDelivery>,
    last_nack: Option<PendingNack>,
    /// When the current reorder gap was first observed. Stuck-gap healing
    /// rebases onto the current sequence once the gap has been unresolved
    /// for `ordered_inbound_gap_heal_after`. `None` while in order.
    gap_stuck_since: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
struct PendingNack {
    first_seq: u64,
    last_seq: u64,
    emitted_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingRetransmit {
    data: pb::OverlayData,
    transport_ttl: Option<Duration>,
}

impl PendingRetransmit {
    pub(crate) fn into_parts(self) -> (pb::OverlayData, Option<Duration>) {
        (self.data, self.transport_ttl)
    }
}

#[derive(Debug, Default)]
struct RepairCache {
    cap: usize,
    order: VecDeque<RepairKey>,
    packets: HashMap<RepairKey, pb::OverlayData>,
}

impl RepairCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap),
            packets: HashMap::new(),
        }
    }

    fn insert(&mut self, key: RepairKey, packet: pb::OverlayData) {
        if self.cap == 0 {
            return;
        }
        if self.packets.contains_key(&key) {
            self.packets.insert(key, packet);
            return;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.packets.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(key);
        self.packets.insert(key, packet);
    }

    fn range(
        &self,
        origin: NodeIdentifier,
        boot_epoch: u64,
        final_dst: NodeIdentifier,
        lane: LaneId,
        first: u64,
        last: u64,
    ) -> Vec<pb::OverlayData> {
        (first..=last)
            .filter_map(|seq| {
                self.packets
                    .get(&RepairKey {
                        origin,
                        boot_epoch,
                        final_dst,
                        lane,
                        seq,
                    })
                    .cloned()
            })
            .collect()
    }

    /// Sum of retained payload lengths. Bounded by `cap` entries. Slices of
    /// larger buffers report their slice length, not the backing allocation.
    fn payload_bytes(&self) -> usize {
        self.packets
            .values()
            .map(|packet| packet.payload.len())
            .sum()
    }

    fn retain_peer(&mut self, peer: NodeIdentifier) {
        self.order.retain(|key| {
            if key.origin == peer || key.final_dst == peer {
                self.packets.remove(key);
                false
            } else {
                true
            }
        });
    }
}

#[derive(Debug)]
struct BoundedDedupe<K> {
    cap: usize,
    order: VecDeque<K>,
    seen: HashSet<K>,
}

impl<K> BoundedDedupe<K>
where
    K: Copy + Eq + Hash,
{
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::with_capacity(cap),
            seen: HashSet::with_capacity(cap),
        }
    }

    fn insert(&mut self, key: K) -> bool {
        if self.cap == 0 {
            return true;
        }
        if self.seen.contains(&key) {
            return false;
        }
        while self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.order.push_back(key);
        self.seen.insert(key);
        true
    }
}

#[derive(Debug)]
pub(crate) struct OverlayOrdering {
    outbound_send: Mutex<()>,
    outbound_next: Mutex<HashMap<OutboundKey, u64>>,
    pending: Mutex<HashMap<OutboundKey, BTreeMap<u64, PendingPacket>>>,
    /// Reliable pending windows currently in starvation (key → when the
    /// oldest retained packet crossed `ordered_pending_starve_after`).
    /// Used to warn and count once per starvation episode.
    starving: Mutex<HashMap<OutboundKey, Instant>>,
    inbound: Mutex<HashMap<InboundKey, InboundState>>,
    local_lanes: Mutex<HashSet<LaneId>>,
    remote_lanes: Mutex<HashMap<RemoteLaneKey, HashSet<LaneId>>>,
    repair_cache: Mutex<RepairCache>,
    unordered_delivered_seen: Mutex<BoundedDedupe<DeliveryKey>>,
    ordered_transit_seen: Mutex<BoundedDedupe<DeliveryKey>>,
    unordered_forwarded_seen: Mutex<BoundedDedupe<UnorderedForwardKey>>,
    origin_message_id: AtomicU64,
    lane_cap: NonZeroUsize,
    pending_window_packets: usize,
    reorder_buffer_packets: usize,
    retry_initial: Duration,
    retry_max: Duration,
    retry_max_age: Duration,
    retry_max_attempts: u32,
    pending_starve_after: Duration,
    pending_starve_purge_after: Duration,
    inbound_gap_heal_after: Duration,
}

impl OverlayOrdering {
    pub(crate) fn new(cfg: &OverlayConfig) -> Self {
        Self {
            outbound_send: Mutex::new(()),
            outbound_next: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            starving: Mutex::new(HashMap::new()),
            inbound: Mutex::new(HashMap::new()),
            local_lanes: Mutex::new(HashSet::new()),
            remote_lanes: Mutex::new(HashMap::new()),
            repair_cache: Mutex::new(RepairCache::new(cfg.ordered_repair_cache_packets())),
            unordered_delivered_seen: Mutex::new(BoundedDedupe::new(UNORDERED_DELIVERY_DEDUPE_CAP)),
            ordered_transit_seen: Mutex::new(BoundedDedupe::new(UNORDERED_DELIVERY_DEDUPE_CAP)),
            unordered_forwarded_seen: Mutex::new(BoundedDedupe::new(UNORDERED_FORWARD_DEDUPE_CAP)),
            origin_message_id: AtomicU64::new(1),
            lane_cap: cfg.ordered_lane_cap(),
            pending_window_packets: cfg.ordered_pending_window_packets(),
            reorder_buffer_packets: cfg.ordered_reorder_buffer_packets(),
            retry_initial: cfg.ordered_retry_initial(),
            retry_max: cfg.ordered_retry_max(),
            retry_max_age: cfg.ordered_retry_max_age(),
            retry_max_attempts: cfg.ordered_retry_max_attempts(),
            pending_starve_after: cfg.ordered_pending_starve_after(),
            pending_starve_purge_after: cfg.ordered_pending_starve_purge_after(),
            inbound_gap_heal_after: cfg.ordered_inbound_gap_heal_after(),
        }
    }

    /// Register this ordering state's memory probes. The probes hold only a
    /// weak reference, so they never extend the owner's lifetime.
    pub(crate) fn register_memory_probe(owner: &std::sync::Arc<Self>) {
        shitspeak_core::memory::register_owner(owner, |ordering, out| {
            ordering.memory_report(out);
        });
    }

    /// Cheap memory probe for the scrape path. Every lock is `try_lock`: a
    /// contended structure is skipped for this scrape rather than waited on.
    /// Byte figures are retained payload lengths; a `Bytes` slice may pin a
    /// larger backing buffer, so real heap use can be higher.
    pub(crate) fn memory_report(&self, out: &mut Vec<ComponentMemory>) {
        if let Ok(pending) = self.pending.try_lock() {
            let mut items = 0usize;
            let mut bytes = 0usize;
            for window in pending.values() {
                items += window.len();
                bytes += window
                    .values()
                    .map(|packet| packet.data.payload.len())
                    .sum::<usize>();
            }
            out.push(ComponentMemory::new("overlay_ordered_pending", items).with_bytes(bytes));
        }
        if let Ok(cache) = self.repair_cache.try_lock() {
            out.push(
                ComponentMemory::new("overlay_repair_cache", cache.packets.len())
                    .with_bytes(cache.payload_bytes()),
            );
        }
        if let Ok(inbound) = self.inbound.try_lock() {
            let mut items = 0usize;
            let mut bytes = 0usize;
            for state in inbound.values() {
                items += state.buffered.len();
                bytes += state
                    .buffered
                    .values()
                    .map(|delivery| delivery.body.len())
                    .sum::<usize>();
            }
            out.push(
                ComponentMemory::new("overlay_ordered_inbound_buffered", items).with_bytes(bytes),
            );
        }
        let mut dedupe = 0usize;
        let mut dedupe_complete = true;
        match self.unordered_delivered_seen.try_lock() {
            Ok(seen) => dedupe += seen.seen.len(),
            Err(_) => dedupe_complete = false,
        }
        match self.ordered_transit_seen.try_lock() {
            Ok(seen) => dedupe += seen.seen.len(),
            Err(_) => dedupe_complete = false,
        }
        match self.unordered_forwarded_seen.try_lock() {
            Ok(seen) => dedupe += seen.seen.len(),
            Err(_) => dedupe_complete = false,
        }
        // A partial sum would read as a false dip; skip the scrape instead.
        if dedupe_complete {
            out.push(ComponentMemory::new("overlay_ordered_dedupe", dedupe));
        }
    }

    pub(crate) async fn outbound_send_guard(&self) -> MutexGuard<'_, ()> {
        self.outbound_send.lock().await
    }

    pub(crate) fn next_origin_message_id(&self) -> u64 {
        self.origin_message_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) async fn activate_local_lane(&self, lane: LaneId) {
        let mut lanes = self.local_lanes.lock().await;
        if lanes.contains(&lane) {
            return;
        }
        assert!(
            lanes.len() < self.lane_cap.get(),
            "ordered overlay lane cap {} exceeded",
            self.lane_cap
        );
        lanes.insert(lane);
    }

    async fn activate_remote_lane(
        &self,
        src: NodeIdentifier,
        boot_epoch: u64,
        dst: NodeIdentifier,
        lane: LaneId,
    ) -> bool {
        let mut lanes = self.remote_lanes.lock().await;
        let active = lanes
            .entry(RemoteLaneKey {
                src,
                boot_epoch,
                dst,
            })
            .or_default();
        if active.contains(&lane) {
            return true;
        }
        if active.len() >= self.lane_cap.get() {
            return false;
        }
        active.insert(lane);
        true
    }

    pub(crate) async fn can_store_pending(
        &self,
        dsts: &[NodeIdentifier],
        lane: LaneId,
    ) -> Result<(), (NodeIdentifier, LaneId)> {
        let pending = self.pending.lock().await;
        for dst in dsts {
            let key = OutboundKey { dst: *dst, lane };
            let current = pending.get(&key).map_or(0, BTreeMap::len);
            if current >= self.pending_window_packets {
                return Err((*dst, lane));
            }
        }
        Ok(())
    }

    pub(crate) async fn next_outbound_seq(&self, dst: NodeIdentifier, lane: LaneId) -> u64 {
        let mut outbound = self.outbound_next.lock().await;
        let seq = outbound.entry(OutboundKey { dst, lane }).or_insert(0);
        let current = *seq;
        *seq = seq.saturating_add(1);
        current
    }

    #[cfg(test)]
    pub(crate) async fn store_pending(&self, lane: LaneId, data: pb::OverlayData) {
        self.store_pending_with_identity(lane, data, None).await;
    }

    #[cfg(test)]
    pub(crate) async fn store_pending_with_identity(
        &self,
        lane: LaneId,
        data: pb::OverlayData,
        retained_logical_send: Option<[u8; 32]>,
    ) {
        self.store_pending_with_identity_and_ttl(lane, data, retained_logical_send, None)
            .await;
    }

    pub(crate) async fn store_pending_with_identity_and_ttl(
        &self,
        lane: LaneId,
        data: pb::OverlayData,
        retained_logical_send: Option<[u8; 32]>,
        transport_ttl: Option<Duration>,
    ) {
        let Ok(dst) = NodeIdentifier::try_from(data.ordering_dst) else {
            return;
        };
        let key = OutboundKey { dst, lane };
        let mut pending = self.pending.lock().await;
        let packets = pending.entry(key).or_default();
        let now = Instant::now();
        packets.insert(
            data.ordering_seq,
            PendingPacket {
                data,
                retained_logical_send,
                transport_ttl,
                first_sent_at: now,
                next_retry_at: now + self.retry_initial,
                retry_delay: self.retry_initial,
                retry_attempts: 0,
            },
        );
    }

    pub(crate) async fn owns_retained_logical_send(
        &self,
        dst: NodeIdentifier,
        lane: LaneId,
        identity: [u8; 32],
    ) -> bool {
        self.pending
            .lock()
            .await
            .get(&OutboundKey { dst, lane })
            .is_some_and(|packets| {
                packets
                    .values()
                    .any(|packet| packet.retained_logical_send == Some(identity))
            })
    }

    pub(crate) async fn apply_ack(
        &self,
        final_dst: NodeIdentifier,
        lane: LaneId,
        origin_boot_epoch: u64,
        next_seq: u64,
    ) {
        let mut pending = self.pending.lock().await;
        let key = OutboundKey {
            dst: final_dst,
            lane,
        };
        if let Some(packets) = pending.get_mut(&key) {
            let remove: Vec<u64> = packets
                .iter()
                .take_while(|(seq, _)| **seq < next_seq)
                .filter(|(_, packet)| packet.data.origin_boot_epoch == origin_boot_epoch)
                .map(|(seq, _)| *seq)
                .collect();
            for seq in remove {
                packets.remove(&seq);
            }
            if packets.is_empty() {
                pending.remove(&key);
                ordering_metrics::remove_ordered_pending(final_dst, lane.get());
            }
        }
    }

    pub(crate) async fn pending_range(
        &self,
        final_dst: NodeIdentifier,
        lane: LaneId,
        first: u64,
        last: u64,
    ) -> Vec<pb::OverlayData> {
        let pending = self.pending.lock().await;
        pending
            .get(&OutboundKey {
                dst: final_dst,
                lane,
            })
            .map(|packets| {
                (first..=last)
                    .filter_map(|seq| packets.get(&seq).map(|p| p.data.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn max_repair_request_packets(&self) -> usize {
        self.reorder_buffer_packets
    }

    pub(crate) async fn due_retransmits(&self, now: Instant) -> Vec<PendingRetransmit> {
        let mut pending = self.pending.lock().await;
        let mut due = Vec::new();
        let mut empty_keys = Vec::new();
        for (key, packets) in pending.iter_mut() {
            let mut expired = Vec::new();
            for (seq, packet) in packets.iter_mut() {
                let age = now.saturating_duration_since(packet.first_sent_at);
                // Both reliable service levels are an end-to-end contract.
                // Keep retrying until an ACK arrives or membership observes a
                // replacement boot epoch; transport/session timeouts are not
                // delivery. Capacity admission remains bounded separately.
                let retain_until_ack = matches!(
                    level_from_wire(packet.data.service_level),
                    Some(ServiceLevel::Reliable | ServiceLevel::ReliableLowLatency)
                );
                let expired_by_age = !retain_until_ack && age >= self.retry_max_age;
                let expired_by_attempts =
                    !retain_until_ack && packet.retry_attempts >= self.retry_max_attempts;
                if expired_by_age || expired_by_attempts {
                    warn!(
                        dst = %key.dst,
                        lane = key.lane.get(),
                        seq,
                        age_ms = age.as_millis(),
                        attempts = packet.retry_attempts,
                        max_age_ms = self.retry_max_age.as_millis(),
                        max_attempts = self.retry_max_attempts,
                        expired_by_age,
                        expired_by_attempts,
                        "ordered overlay pending packet retry limit reached; dropping"
                    );
                    expired.push(*seq);
                    continue;
                }
                if now >= packet.next_retry_at {
                    due.push(PendingRetransmit {
                        data: packet.data.clone(),
                        transport_ttl: packet.transport_ttl,
                    });
                    packet.retry_attempts = packet.retry_attempts.saturating_add(1);
                    packet.retry_delay = packet.retry_delay.saturating_mul(2).min(self.retry_max);
                    packet.next_retry_at = now + packet.retry_delay;
                }
            }
            for seq in expired {
                packets.remove(&seq);
            }
            if packets.is_empty() {
                empty_keys.push(*key);
                continue;
            }
            let oldest = packets
                .values()
                .next()
                .expect("a non-empty pending window has an oldest packet");
            let oldest_age = now.saturating_duration_since(oldest.first_sent_at);
            let oldest_reliable = matches!(
                level_from_wire(oldest.data.service_level),
                Some(ServiceLevel::Reliable | ServiceLevel::ReliableLowLatency)
            );
            // A starved Reliable pending window whose oldest packet has
            // been retained past the give-up threshold is purged while
            // keeping its sequence continuity: `outbound_next` is left
            // intact (a full `reset_peer` would rewind the destination's
            // sequence space), so new traffic continues the sequence and
            // the destination recovers the skipped range through the
            // replication layer's gap detection.
            if oldest_reliable
                && self.pending_starve_purge_after > Duration::ZERO
                && oldest_age >= self.pending_starve_purge_after
            {
                warn!(
                    dst = %key.dst,
                    lane = key.lane.get(),
                    packets = packets.len(),
                    oldest_age_ms = oldest_age.as_millis() as u64,
                    "ordered reliable pending starved past give-up; purging window (sequence continuity kept)"
                );
                ordering_metrics::record_pending_starve_purged(key.lane.get());
                self.starving.lock().await.remove(&*key);
                empty_keys.push(*key);
                continue;
            }
            // Snapshot the retain-until-ACK window state per (dst,
            // lane) while the retransmit pass already holds the lock.
            ordering_metrics::record_ordered_pending(
                key.dst,
                key.lane.get(),
                packets.len() as u64,
                oldest_age.as_millis().min(u64::MAX as u128) as u64,
            );
            // Starvation detection: the destination has neither
            // acknowledged the retained Reliable window nor been reset
            // while the retain-until-ACK contract holds it (the
            // 2026-09-19 incident: three hours of un-acknowledged
            // pending, invisible). Warn and count once per episode.
            if oldest_reliable
                && self.pending_starve_after > Duration::ZERO
                && oldest_age >= self.pending_starve_after
            {
                let mut starving = self.starving.lock().await;
                if starving.insert(*key, now).is_none() {
                    drop(starving);
                    ordering_metrics::record_pending_starve(key.lane.get());
                    warn!(
                        dst = %key.dst,
                        lane = key.lane.get(),
                        packets = packets.len(),
                        oldest_age_ms = oldest_age.as_millis() as u64,
                        "ordered reliable pending starved: destination has not acknowledged the retained window"
                    );
                }
            } else {
                self.starving.lock().await.remove(&*key);
            }
        }
        for key in empty_keys {
            pending.remove(&key);
            ordering_metrics::remove_ordered_pending(key.dst, key.lane.get());
        }
        due
    }

    pub(crate) async fn cache_ordered_packet(&self, data: &pb::OverlayData) {
        let Some(lane) = data.lane_id.and_then(|id| LaneId::try_from(id).ok()) else {
            return;
        };
        let Ok(origin) = NodeIdentifier::try_from(data.src) else {
            return;
        };
        let Ok(final_dst) = NodeIdentifier::try_from(data.ordering_dst) else {
            return;
        };
        let key = RepairKey {
            origin,
            boot_epoch: data.origin_boot_epoch,
            final_dst,
            lane,
            seq: data.ordering_seq,
        };
        self.repair_cache.lock().await.insert(key, data.clone());
    }

    pub(crate) async fn cached_range(
        &self,
        origin: NodeIdentifier,
        boot_epoch: u64,
        final_dst: NodeIdentifier,
        lane: LaneId,
        first: u64,
        last: u64,
    ) -> Vec<pb::OverlayData> {
        self.repair_cache
            .lock()
            .await
            .range(origin, boot_epoch, final_dst, lane, first, last)
    }

    pub(crate) async fn accept_inbound(
        &self,
        self_id: NodeIdentifier,
        data: &pb::OverlayData,
        level: ServiceLevel,
        class: MessageClass,
    ) -> Option<AcceptOutcome> {
        let lane = data.lane_id.and_then(|id| LaneId::try_from(id).ok())?;
        let src = NodeIdentifier::try_from(data.src).ok()?;
        let final_dst = NodeIdentifier::try_from(data.ordering_dst).ok()?;
        if final_dst != self_id {
            ordering_metrics::record_inbound_drop(InboundDropReason::DstMismatch, lane.get());
            return None;
        }
        if !self
            .activate_remote_lane(src, data.origin_boot_epoch, self_id, lane)
            .await
        {
            // The (src, boot_epoch, dst) remote-lane cap is exhausted:
            // a silent, previously uncounted drop.
            ordering_metrics::record_inbound_drop(InboundDropReason::RemoteLaneCap, lane.get());
            return None;
        }
        let key = InboundKey {
            src,
            boot_epoch: data.origin_boot_epoch,
            dst: self_id,
            lane,
        };
        let delivery = OrderedDelivery::new(
            src,
            data.origin_boot_epoch,
            data.service_tag,
            level,
            class,
            data.payload.clone(),
        );
        let mut inbound = self.inbound.lock().await;
        let now = Instant::now();
        let mut fresh_lane = !inbound.contains_key(&key);
        let mut rebase_to_current = false;
        if !fresh_lane {
            // (B3) Stuck-lane heal: this lane has been in the same reorder
            // gap for longer than the repair machinery (NACK retries +
            // repair cache) could plausibly need, which on an established
            // lane means the missing range is no longer arriving. Rebase
            // onto the current sequence: the skipped range is recovered by
            // the replication layer's gap detection, which is gap-active
            // (unlike this ordering-level gap).
            let heal = self.inbound_gap_heal_after > Duration::ZERO
                && inbound
                    .get(&key)
                    .and_then(|state| state.gap_stuck_since)
                    .is_some_and(|stuck| {
                        now.saturating_duration_since(stuck) >= self.inbound_gap_heal_after
                    });
            if heal {
                ordering_metrics::record_inbound_gap_healed(lane.get());
                warn!(
                    src = %src,
                    lane = lane.get(),
                    stuck_for_ms = now
                        .saturating_duration_since(
                            inbound
                                .get(&key)
                                .and_then(|state| state.gap_stuck_since)
                                .map(|stuck| stuck)
                                .unwrap_or(now)
                        )
                        .as_millis() as u64,
                    "ordered inbound lane stuck in reorder gap; rebasing to current sequence"
                );
                inbound.remove(&key);
                fresh_lane = true;
                rebase_to_current = true;
            }
        }
        let state = inbound.entry(key).or_default();

        if fresh_lane
            && (rebase_to_current
                || usize::try_from(data.ordering_seq)
                    .map_or(true, |seq| seq > self.reorder_buffer_packets))
        {
            // A sender cannot normally advance beyond the bounded pending
            // window without ACKs from this destination. On a fresh receiver
            // lane, such a sequence therefore follows history accepted by the
            // receiver's prior process/incarnation. Establish a baseline so
            // current catch-up traffic is not trapped behind unavailable
            // overlay history. A stuck-lane heal rebases unconditionally:
            // the gap has been unresolved past the repair window.
            state.next_seq = data.ordering_seq;
        }

        if data.ordering_seq < state.next_seq {
            return Some(AcceptOutcome {
                ready: Vec::new(),
                ack_next_seq: state.next_seq,
                nack: None,
            });
        }

        if data.ordering_seq > state.next_seq {
            if state.gap_stuck_since.is_none() {
                state.gap_stuck_since = Some(now);
                ordering_metrics::record_inbound_gap_stuck(lane.get());
            }
            let gap = data.ordering_seq.saturating_sub(state.next_seq);
            if gap as usize > self.reorder_buffer_packets || self.reorder_buffer_packets == 0 {
                // The frame is further ahead than the reorder buffer on an
                // established lane: dropped without a NACK (an established
                // lane never rebases). Previously a silent forever-drop.
                ordering_metrics::record_inbound_drop(
                    InboundDropReason::GapBeyondReorder,
                    lane.get(),
                );
                return Some(AcceptOutcome {
                    ready: Vec::new(),
                    ack_next_seq: state.next_seq,
                    nack: None,
                });
            }
            if state.buffered.len() < self.reorder_buffer_packets {
                state.buffered.entry(data.ordering_seq).or_insert(delivery);
            }
            let first_seq = state.next_seq;
            let last_seq = state
                .buffered
                .first_key_value()
                .map_or(data.ordering_seq, |(seq, _)| *seq)
                .saturating_sub(1);
            let emit_nack = state.last_nack.is_none_or(|last| {
                last.first_seq != first_seq
                    || last.last_seq != last_seq
                    || now.saturating_duration_since(last.emitted_at) >= self.retry_initial
            });
            if emit_nack {
                state.last_nack = Some(PendingNack {
                    first_seq,
                    last_seq,
                    emitted_at: now,
                });
                ordering_metrics::record_nack(lane.get());
            }
            return Some(AcceptOutcome {
                ready: Vec::new(),
                ack_next_seq: state.next_seq,
                nack: emit_nack.then_some((first_seq, last_seq)),
            });
        }

        let mut ready = vec![delivery];
        state.next_seq = state.next_seq.saturating_add(1);
        state.last_nack = None;
        state.gap_stuck_since = None;
        while let Some(delivery) = state.buffered.remove(&state.next_seq) {
            ready.push(delivery);
            state.next_seq = state.next_seq.saturating_add(1);
        }

        Some(AcceptOutcome {
            ready,
            ack_next_seq: state.next_seq,
            nack: None,
        })
    }

    pub(crate) async fn should_deliver_unordered(
        &self,
        origin: NodeIdentifier,
        boot_epoch: u64,
        message_id: u64,
        service_tag: u32,
    ) -> bool {
        if message_id == 0 {
            return true;
        }
        self.unordered_delivered_seen
            .lock()
            .await
            .insert(DeliveryKey {
                origin,
                boot_epoch,
                message_id,
                service_tag,
            })
    }

    pub(crate) async fn should_deliver_transit(
        &self,
        origin: NodeIdentifier,
        boot_epoch: u64,
        message_id: u64,
        service_tag: u32,
    ) -> bool {
        if message_id == 0 {
            return true;
        }
        self.ordered_transit_seen.lock().await.insert(DeliveryKey {
            origin,
            boot_epoch,
            message_id,
            service_tag,
        })
    }

    pub(crate) async fn filter_unforwarded_unordered(
        &self,
        origin: NodeIdentifier,
        boot_epoch: u64,
        message_id: u64,
        service_tag: u32,
        dsts: Vec<u32>,
    ) -> Vec<u32> {
        if message_id == 0 {
            return dsts;
        }

        let mut seen = self.unordered_forwarded_seen.lock().await;
        dsts.into_iter()
            .filter(|dst_wire| {
                let Ok(final_dst) = NodeIdentifier::try_from(*dst_wire) else {
                    return true;
                };
                seen.insert(UnorderedForwardKey {
                    origin,
                    boot_epoch,
                    message_id,
                    service_tag,
                    final_dst,
                })
            })
            .collect()
    }

    pub(crate) async fn reset_peer(&self, peer: NodeIdentifier) {
        {
            // Serialize with originate/store so a packet cannot enter the
            // pending map after the purge has already passed it.
            let _outbound = self.outbound_send_guard().await;
            self.outbound_next
                .lock()
                .await
                .retain(|key, _| key.dst != peer);
            self.pending.lock().await.retain(|key, _| key.dst != peer);
            self.starving.lock().await.retain(|key, _| key.dst != peer);
            ordering_metrics::remove_ordered_pending_dst(peer);
            self.repair_cache.lock().await.retain_peer(peer);
        }
        self.inbound
            .lock()
            .await
            .retain(|key, _| key.src != peer && key.dst != peer);
        self.remote_lanes
            .lock()
            .await
            .retain(|key, _| key.src != peer && key.dst != peer);
    }
}

impl Default for OverlayOrdering {
    fn default() -> Self {
        Self::new(&OverlayConfig::new(Vec::new()))
    }
}

#[derive(Debug)]
pub(crate) struct AcceptOutcome {
    pub ready: Vec<OrderedDelivery>,
    pub ack_next_seq: u64,
    pub nack: Option<(u64, u64)>,
}

#[derive(Debug, Clone)]
pub(crate) struct OrderedDelivery {
    src: NodeIdentifier,
    origin_boot_epoch: u64,
    tag: u32,
    level: ServiceLevel,
    class: MessageClass,
    body: Bytes,
}

impl OrderedDelivery {
    pub(crate) fn new(
        src: NodeIdentifier,
        origin_boot_epoch: u64,
        tag: u32,
        level: ServiceLevel,
        class: MessageClass,
        body: Bytes,
    ) -> Self {
        Self {
            src,
            origin_boot_epoch,
            tag,
            level,
            class,
            body,
        }
    }

    pub(crate) fn src(&self) -> NodeIdentifier {
        self.src
    }

    pub(crate) fn origin_boot_epoch(&self) -> u64 {
        self.origin_boot_epoch
    }

    pub(crate) fn tag(&self) -> u32 {
        self.tag
    }

    pub(crate) fn level(&self) -> ServiceLevel {
        self.level
    }

    pub(crate) fn class(&self) -> MessageClass {
        self.class
    }

    pub(crate) fn body(&self) -> Bytes {
        self.body.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroUsize};

    use super::*;

    fn lane() -> LaneId {
        lane_with(7)
    }

    fn lane_with(id: u32) -> LaneId {
        LaneId::new(NonZeroU32::new(id).unwrap())
    }

    /// Process-wide metric value for `(name, labels)`. The ordering metrics
    /// are statics shared by parallel tests, so assertions must be written
    /// as before/after deltas.
    fn metric_value(name: &str, labels: &[(&str, &str)]) -> u64 {
        let wanted = labels
            .iter()
            .map(|(label, value)| (label.to_string(), value.to_string()))
            .collect::<Vec<_>>();
        ordering_metrics::prometheus_samples()
            .iter()
            .find(|sample| sample.name() == name && sample.labels() == wanted)
            .map(|sample| sample.value() as u64)
            .unwrap_or(0)
    }

    fn has_pending_gauge(dst: NodeIdentifier, lane: u32) -> bool {
        let labels = vec![
            ("dst".to_owned(), dst.to_string()),
            ("lane".to_owned(), lane.to_string()),
        ];
        ordering_metrics::prometheus_samples().iter().any(|sample| {
            sample.name() == "shitspeak_s2s_overlay_ordered_pending_packets"
                && sample.labels() == labels
        })
    }

    fn data_on_lane(seq: u64, body: &'static [u8], lane: LaneId) -> pb::OverlayData {
        pb::OverlayData {
            src: 2,
            dsts: vec![1],
            path_trace: vec![2],
            service_tag: 7,
            service_level: 0,
            message_class: 1,
            payload: Bytes::from_static(body),
            process_on_transit: false,
            route_metric: 2,
            ordered_delivery: true,
            ordering_seq: seq,
            ordering_dst: 1,
            lane_id: Some(lane.get()),
            origin_boot_epoch: 99,
            origin_message_id: seq + 10,
            allow_l1_compression: false,
            distribution_profile: None,
            distribution_tree_version: None,
            distribution_group: None,
            distribution_group_version: None,
            distribution_topology_epoch: None,
            distribution_deadline_unix_ms: None,
            distribution_repair: false,
            distribution_repair_target: None,
            distribution_deadline_issuer: None,
            distribution_deadline_unix_us: None,
            inline_attachments: Vec::new(),
        }
    }

    fn data(seq: u64, body: &'static [u8]) -> pb::OverlayData {
        data_on_lane(seq, body, lane())
    }

    fn reliable_low_latency_data(seq: u64, body: &'static [u8]) -> pb::OverlayData {
        let mut data = data(seq, body);
        data.service_level = 1;
        data
    }

    fn best_effort_data(seq: u64, body: &'static [u8]) -> pb::OverlayData {
        let mut data = data(seq, body);
        data.service_level = 2;
        data
    }

    #[test]
    fn ordered_defaults_are_sensible() {
        let cfg = OverlayConfig::new(Vec::new());

        assert_eq!(cfg.ordered_lane_cap().get(), 64);
        assert_eq!(cfg.ordered_repair_cache_packets(), 1024);
        assert_eq!(cfg.ordered_retry_max_age(), Duration::from_secs(30));
        assert_eq!(cfg.ordered_retry_max_attempts(), 16);
    }

    #[tokio::test]
    async fn buffers_until_missing_sequence_arrives_and_preserves_origin_boot_epoch() {
        let ordering = OverlayOrdering::default();

        let second = ordering
            .accept_inbound(
                1,
                &data(1, b"second"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(second.ready.is_empty());
        assert_eq!(second.ack_next_seq, 0);
        assert_eq!(second.nack, Some((0, 0)));

        let first = ordering
            .accept_inbound(
                1,
                &data(0, b"first"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(first.ready.len(), 2);
        assert_eq!(&first.ready[0].body()[..], b"first");
        assert_eq!(&first.ready[1].body()[..], b"second");
        assert_eq!(first.ready[0].origin_boot_epoch(), 99);
        assert_eq!(first.ready[1].origin_boot_epoch(), 99);
        assert_eq!(first.ack_next_seq, 2);
    }

    #[tokio::test]
    async fn repeated_out_of_order_packet_coalesces_identical_missing_range() {
        let ordering = OverlayOrdering::new(
            &OverlayConfig::new(Vec::new()).with_ordered_retry_initial(Duration::from_millis(10)),
        );
        let out_of_order = data(2, b"third");
        let nacks_before = metric_value(
            "shitspeak_s2s_overlay_ordered_nacks_total",
            &[("lane", "7")],
        );

        let first = ordering
            .accept_inbound(
                1,
                &out_of_order,
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(first.nack, Some((0, 1)));

        let duplicate = ordering
            .accept_inbound(
                1,
                &out_of_order,
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(duplicate.ready.is_empty());
        assert_eq!(duplicate.ack_next_seq, 0);
        assert_eq!(
            duplicate.nack, None,
            "an unchanged gap must not emit another identical repair request"
        );

        tokio::time::sleep(Duration::from_millis(15)).await;
        let retry = ordering
            .accept_inbound(
                1,
                &out_of_order,
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(
            retry.nack,
            Some((0, 1)),
            "a lost repair request must be retried after the bounded interval"
        );

        // Every emitted (non-coalesced) NACK is exported on the counter.
        assert!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_nacks_total",
                &[("lane", "7")]
            ) >= nacks_before + 2
        );
    }

    #[tokio::test]
    async fn expanding_out_of_order_suffix_does_not_expand_duplicate_nacks() {
        let ordering = OverlayOrdering::default();

        let first = ordering
            .accept_inbound(
                1,
                &data(1, b"second"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(first.nack, Some((0, 0)));

        let next = ordering
            .accept_inbound(
                1,
                &data(2, b"third"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(
            next.nack, None,
            "buffered suffix growth must not request an overlapping superset"
        );
    }

    #[tokio::test]
    async fn outbound_sequence_is_per_destination_lane() {
        let ordering = OverlayOrdering::default();

        assert_eq!(ordering.next_outbound_seq(2, lane()).await, 0);
        assert_eq!(ordering.next_outbound_seq(2, lane()).await, 1);
        assert_eq!(ordering.next_outbound_seq(3, lane()).await, 0);
    }

    #[tokio::test]
    #[should_panic(expected = "ordered overlay lane cap 1 exceeded")]
    async fn local_lane_cap_excess_panics() {
        let cfg =
            OverlayConfig::new(Vec::new()).with_ordered_lane_cap(NonZeroUsize::new(1).unwrap());
        let ordering = OverlayOrdering::new(&cfg);

        ordering.activate_local_lane(lane_with(1)).await;
        ordering.activate_local_lane(lane_with(2)).await;
    }

    #[tokio::test]
    async fn remote_lane_cap_excess_drops() {
        let cfg =
            OverlayConfig::new(Vec::new()).with_ordered_lane_cap(NonZeroUsize::new(1).unwrap());
        let ordering = OverlayOrdering::new(&cfg);
        let cap_drops_before = metric_value(
            "shitspeak_s2s_overlay_ordered_inbound_drops_total",
            &[("reason", "remote_lane_cap"), ("lane", "2")],
        );

        let first = ordering
            .accept_inbound(
                1,
                &data_on_lane(0, b"first", lane_with(1)),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await;
        let second = ordering
            .accept_inbound(
                1,
                &data_on_lane(0, b"second", lane_with(2)),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await;

        assert!(first.is_some());
        assert!(second.is_none());
        // The remote-lane-cap drop is exported (previously silent).
        assert!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_inbound_drops_total",
                &[("reason", "remote_lane_cap"), ("lane", "2")],
            ) >= cap_drops_before + 1
        );
    }

    #[tokio::test]
    async fn pending_window_full_is_reported_per_destination_lane() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_pending_window_packets(1);
        let ordering = OverlayOrdering::new(&cfg);

        ordering
            .store_pending(lane(), reliable_low_latency_data(0, b"pending"))
            .await;

        assert_eq!(
            ordering.can_store_pending(&[1], lane()).await,
            Err((1, lane()))
        );
        assert_eq!(ordering.can_store_pending(&[2], lane()).await, Ok(()));
    }

    #[tokio::test]
    async fn ordered_pending_retries_up_to_sixteen_attempt_cap_then_drops() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max(Duration::from_millis(1))
            .with_ordered_retry_max_age(Duration::from_secs(30))
            .with_ordered_retry_max_attempts(16);
        let ordering = OverlayOrdering::new(&cfg);
        ordering
            .store_pending(lane(), best_effort_data(0, b"pending"))
            .await;

        let first_due = Instant::now() + Duration::from_millis(5);
        for attempt in 0..16 {
            assert_eq!(
                ordering
                    .due_retransmits(first_due + Duration::from_millis(attempt))
                    .await
                    .len(),
                1,
                "attempt {attempt} should retransmit"
            );
        }
        assert!(
            ordering
                .due_retransmits(first_due + Duration::from_millis(16))
                .await
                .is_empty()
        );
        assert!(ordering.pending_range(1, lane(), 0, 0).await.is_empty());

        // A non-expired due pass snapshots the window gauge (unique (dst,
        // lane) so parallel tests cannot race); the non-Reliable retry-cap
        // expiry then releases both the window and the exported gauge.
        let mut gauged = best_effort_data(0, b"gauged");
        gauged.ordering_dst = 87;
        gauged.dsts = vec![87];
        ordering.store_pending(lane_with(8), gauged).await;
        assert_eq!(
            ordering
                .due_retransmits(Instant::now() + Duration::from_millis(1))
                .await
                .len(),
            1
        );
        assert!(has_pending_gauge(87, 8));
        for attempt in 1..16 {
            let _ = ordering
                .due_retransmits(Instant::now() + Duration::from_millis(1 + attempt))
                .await;
        }
        assert!(
            ordering
                .due_retransmits(Instant::now() + Duration::from_millis(32))
                .await
                .is_empty()
        );
        assert!(
            ordering
                .pending_range(87, lane_with(8), 0, 0)
                .await
                .is_empty()
        );
        assert!(
            !has_pending_gauge(87, 8),
            "retry-cap expiry must release the exported gauge"
        );
    }

    #[tokio::test]
    async fn ordered_pending_drops_when_retry_age_expires() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max_age(Duration::from_millis(1))
            .with_ordered_retry_max_attempts(16);
        let ordering = OverlayOrdering::new(&cfg);
        ordering
            .store_pending(lane(), best_effort_data(0, b"pending"))
            .await;

        assert!(
            ordering
                .due_retransmits(Instant::now() + Duration::from_millis(5))
                .await
                .is_empty()
        );
        assert!(ordering.pending_range(1, lane(), 0, 0).await.is_empty());
    }

    #[tokio::test]
    async fn ack_removes_pending_before_retry_caps() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_max_age(Duration::from_millis(1))
            .with_ordered_retry_max_attempts(0);
        let ordering = OverlayOrdering::new(&cfg);
        ordering.store_pending(lane(), data(0, b"pending")).await;

        ordering.apply_ack(1, lane(), 99, 1).await;

        assert!(
            ordering
                .due_retransmits(Instant::now() + Duration::from_secs(1))
                .await
                .is_empty()
        );
        assert!(ordering.pending_range(1, lane(), 0, 0).await.is_empty());
    }

    #[tokio::test]
    async fn stale_epoch_ack_does_not_remove_current_pending_packet() {
        let ordering = OverlayOrdering::default();
        let mut current = data(0, b"current");
        current.origin_boot_epoch = 100;
        ordering.store_pending(lane(), current).await;

        ordering.apply_ack(1, lane(), 99, 1).await;

        assert_eq!(
            ordering.pending_range(1, lane(), 0, 0).await.len(),
            1,
            "an ACK from an older origin epoch must not clear current delivery state"
        );

        ordering.apply_ack(1, lane(), 100, 1).await;
        assert!(
            ordering.pending_range(1, lane(), 0, 0).await.is_empty(),
            "an ACK from the current origin epoch must clear acknowledged delivery state"
        );
    }

    #[tokio::test]
    async fn retained_logical_send_ownership_ends_at_ack() {
        let ordering = OverlayOrdering::default();
        let identity = [9; 32];
        ordering
            .store_pending_with_identity(lane(), data(0, b"pending"), Some(identity))
            .await;

        assert!(
            ordering
                .owns_retained_logical_send(1, lane(), identity)
                .await
        );
        ordering.apply_ack(1, lane(), 99, 1).await;
        assert!(
            !ordering
                .owns_retained_logical_send(1, lane(), identity)
                .await
        );
    }

    #[tokio::test]
    async fn ordered_retransmit_preserves_transport_ttl_without_dropping_logical_pending() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max(Duration::from_millis(1));
        let ordering = OverlayOrdering::new(&cfg);
        let transport_ttl = Duration::from_millis(37);
        ordering
            .store_pending_with_identity_and_ttl(
                lane(),
                data(0, b"pending"),
                Some([7; 32]),
                Some(transport_ttl),
            )
            .await;

        let retransmits = ordering
            .due_retransmits(Instant::now() + Duration::from_millis(5))
            .await;
        assert_eq!(retransmits.len(), 1);
        let (_, retained_ttl) = retransmits.into_iter().next().unwrap().into_parts();
        assert_eq!(retained_ttl, Some(transport_ttl));
        assert_eq!(
            ordering.pending_range(1, lane(), 0, 0).await.len(),
            1,
            "physical TTL must not discard the logical ordered sequence"
        );
    }

    #[tokio::test]
    async fn reliable_levels_ignore_retry_caps_until_ack_or_epoch_reset() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max(Duration::from_millis(1))
            .with_ordered_retry_max_age(Duration::from_millis(1))
            .with_ordered_retry_max_attempts(0);
        let ordering = OverlayOrdering::new(&cfg);
        ordering.store_pending(lane(), data(0, b"pending")).await;
        ordering
            .store_pending(lane_with(2), reliable_low_latency_data(0, b"pending"))
            .await;

        let retransmits = ordering
            .due_retransmits(Instant::now() + Duration::from_secs(1))
            .await;
        assert_eq!(retransmits.len(), 2);
        assert_eq!(ordering.pending_range(1, lane(), 0, 0).await.len(), 1);
        assert_eq!(ordering.pending_range(1, lane_with(2), 0, 0).await.len(), 1);

        // The retain-until-ACK window state is exported per (dst, lane)
        // while the pending map is non-empty. A peer reset purges every
        // lane of that destination and with it the exported gauge. Unique
        // (dst, lane) so parallel tests cannot race the removal.
        let mut gauged = data(0, b"gauged");
        gauged.ordering_dst = 88;
        gauged.dsts = vec![88];
        ordering.store_pending(lane_with(9), gauged).await;
        let _ = ordering
            .due_retransmits(Instant::now() + Duration::from_secs(1))
            .await;
        assert!(has_pending_gauge(88, 9));
        ordering.reset_peer(88).await;
        assert!(
            !has_pending_gauge(88, 9),
            "a peer reset must release the exported gauge"
        );

        // Terminal membership decisions and boot-epoch replacement both end
        // retention for the affected destination state.
        ordering.reset_peer(1).await;
        assert!(ordering.pending_range(1, lane(), 0, 0).await.is_empty());
        assert!(
            ordering
                .pending_range(1, lane_with(2), 0, 0)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn reset_peer_purges_incoming_and_outgoing_state_and_reclaims_capacity() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_pending_window_packets(1);
        let ordering = OverlayOrdering::new(&cfg);
        let peer: NodeIdentifier = 2;
        let other: NodeIdentifier = 3;
        let mut peer_outbound = data(0, b"peer-outbound");
        peer_outbound.ordering_dst = u32::from(peer);
        peer_outbound.dsts = vec![u32::from(peer)];
        let mut other_outbound = data(0, b"other-outbound");
        other_outbound.ordering_dst = u32::from(other);
        other_outbound.dsts = vec![u32::from(other)];
        ordering.store_pending(lane(), peer_outbound).await;
        ordering.store_pending(lane(), other_outbound).await;

        let mut peer_inbound = data(1, b"peer-inbound");
        peer_inbound.src = u32::from(peer);
        peer_inbound.ordering_dst = 1;
        let mut other_inbound = data(1, b"other-inbound");
        other_inbound.src = u32::from(other);
        other_inbound.ordering_dst = 1;
        assert!(
            ordering
                .accept_inbound(
                    1,
                    &peer_inbound,
                    ServiceLevel::Reliable,
                    MessageClass::Regular,
                )
                .await
                .is_some()
        );
        assert!(
            ordering
                .accept_inbound(
                    1,
                    &other_inbound,
                    ServiceLevel::Reliable,
                    MessageClass::Regular,
                )
                .await
                .is_some()
        );

        ordering.reset_peer(peer).await;

        assert!(ordering.pending_range(peer, lane(), 0, 0).await.is_empty());
        assert_eq!(ordering.pending_range(other, lane(), 0, 0).await.len(), 1);
        assert_eq!(ordering.can_store_pending(&[peer], lane()).await, Ok(()));
        assert_eq!(
            ordering.can_store_pending(&[other], lane()).await,
            Err((other, lane()))
        );
        let inbound = ordering.inbound.lock().await;
        assert!(inbound.keys().all(|key| key.src != peer && key.dst != peer));
        assert!(inbound.keys().any(|key| key.src == other));
    }

    #[tokio::test]
    async fn fresh_lane_establishes_a_baseline_beyond_the_reorder_window() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_reorder_buffer_packets(2);
        let ordering = OverlayOrdering::new(&cfg);

        let outcome = ordering
            .accept_inbound(
                1,
                &data(10, b"too-far-ahead"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();

        assert_eq!(outcome.ready.len(), 1);
        assert_eq!(&outcome.ready[0].body()[..], b"too-far-ahead");
        assert_eq!(outcome.ack_next_seq, 11);
        assert_eq!(outcome.nack, None);

        let next = ordering
            .accept_inbound(
                1,
                &data(11, b"next"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(next.ready.len(), 1);
        assert_eq!(next.ack_next_seq, 12);

        let late = ordering
            .accept_inbound(
                1,
                &data(9, b"late"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(late.ready.is_empty());
        assert_eq!(late.ack_next_seq, 12);
    }

    #[tokio::test]
    async fn established_lane_never_rebases_across_an_oversized_gap() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_reorder_buffer_packets(2);
        let ordering = OverlayOrdering::new(&cfg);
        let gap_drops_before = metric_value(
            "shitspeak_s2s_overlay_ordered_inbound_drops_total",
            &[("reason", "gap_beyond_reorder"), ("lane", "7")],
        );
        let first = ordering
            .accept_inbound(
                1,
                &data(0, b"first"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(first.ack_next_seq, 1);

        let far = ordering
            .accept_inbound(
                1,
                &data(10, b"far"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(far.ready.is_empty());
        assert_eq!(far.ack_next_seq, 1);
        assert_eq!(far.nack, None);

        // The oversized-gap drop without a NACK is exported (previously a
        // silent forever-drop on an established lane).
        assert!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_inbound_drops_total",
                &[("reason", "gap_beyond_reorder"), ("lane", "7")],
            ) >= gap_drops_before + 1
        );
    }

    #[tokio::test]
    async fn stuck_inbound_gap_heals_by_rebasing_to_current() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_reorder_buffer_packets(2)
            .with_ordered_inbound_gap_heal_after(Duration::from_millis(15));
        let ordering = OverlayOrdering::new(&cfg);
        let healed_before = metric_value(
            "shitspeak_s2s_overlay_ordered_inbound_gap_healed_total",
            &[("lane", "7")],
        );

        let first = ordering
            .accept_inbound(
                1,
                &data(0, b"first"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(first.ack_next_seq, 1);

        let far = ordering
            .accept_inbound(
                1,
                &data(10, b"far"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(far.ready.is_empty());
        assert_eq!(far.nack, None);

        // The gap has been stuck past the heal window: the next arriving
        // frame rebases the lane onto its sequence and is delivered
        // instead of being dropped forever (the skipped range is
        // recovered by the replication layer's gap detection).
        tokio::time::sleep(Duration::from_millis(20)).await;
        let healed = ordering
            .accept_inbound(
                1,
                &data(11, b"next"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(
            healed.ready.len(),
            1,
            "the stuck lane must rebase and deliver"
        );
        assert_eq!(healed.ack_next_seq, 12);
        assert_eq!(healed.nack, None);
        assert!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_inbound_gap_healed_total",
                &[("lane", "7")],
            ) >= healed_before + 1
        );
    }

    #[tokio::test]
    async fn buffered_gap_stuck_heals_by_rebasing_onto_current() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(10))
            .with_ordered_inbound_gap_heal_after(Duration::from_millis(15));
        let ordering = OverlayOrdering::new(&cfg);

        let gap = ordering
            .accept_inbound(
                1,
                &data(2, b"gap"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(gap.nack, Some((0, 1)));
        assert!(gap.ready.is_empty());

        // The gap is inside the reorder buffer (repairable), so even a
        // fresh lane would wait for the missing prefix; but it has been
        // stuck past the heal window, so the next arriving frame rebases
        // onto its own sequence instead.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let healed = ordering
            .accept_inbound(
                1,
                &data(3, b"next"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert_eq!(
            healed.ready.len(),
            1,
            "the stuck buffered gap must rebase and deliver"
        );
        assert_eq!(healed.ack_next_seq, 4);
        assert_eq!(healed.nack, None);
    }

    #[tokio::test]
    async fn starved_reliable_pending_warns_once_and_counts() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max(Duration::from_millis(1))
            .with_ordered_pending_starve_after(Duration::from_millis(10));
        let ordering = OverlayOrdering::new(&cfg);
        let starve_before = metric_value(
            "shitspeak_s2s_overlay_ordered_pending_starve_events_total",
            &[("lane", "4")],
        );
        let mut starved = data(0, b"starved");
        starved.ordering_dst = 84;
        starved.dsts = vec![84];
        ordering.store_pending(lane_with(4), starved).await;

        // Two retransmit passes past the starvation threshold: the warn
        // and the counter fire once per episode, not per pass.
        let _ = ordering
            .due_retransmits(Instant::now() + Duration::from_millis(15))
            .await;
        let _ = ordering
            .due_retransmits(Instant::now() + Duration::from_millis(25))
            .await;

        assert_eq!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_pending_starve_events_total",
                &[("lane", "4")],
            ),
            starve_before + 1,
            "starvation must be counted once per episode"
        );
        // Reliable windows are never expired by the retry caps; only the
        // give-up purge can release them.
        assert_eq!(
            ordering.pending_range(84, lane_with(4), 0, 0).await.len(),
            1
        );
    }

    #[tokio::test]
    async fn starved_pending_purges_after_giveup_keeping_sequence() {
        let cfg = OverlayConfig::new(Vec::new())
            .with_ordered_retry_initial(Duration::from_millis(1))
            .with_ordered_retry_max(Duration::from_millis(1))
            .with_ordered_pending_starve_after(Duration::from_millis(10))
            .with_ordered_pending_starve_purge_after(Duration::from_millis(20));
        let ordering = OverlayOrdering::new(&cfg);
        let purged_before = metric_value(
            "shitspeak_s2s_overlay_ordered_pending_starve_purged_total",
            &[("lane", "5")],
        );
        let mut starved = data(0, b"starved");
        starved.ordering_dst = 85;
        starved.dsts = vec![85];
        // Allocate the sequence the way the originate loop does; the
        // store_pending helper itself never touches outbound_next.
        assert_eq!(ordering.next_outbound_seq(85, lane_with(5)).await, 0);
        ordering.store_pending(lane_with(5), starved).await;

        let _ = ordering
            .due_retransmits(Instant::now() + Duration::from_millis(25))
            .await;

        assert_eq!(
            metric_value(
                "shitspeak_s2s_overlay_ordered_pending_starve_purged_total",
                &[("lane", "5")],
            ),
            purged_before + 1
        );
        assert!(
            ordering
                .pending_range(85, lane_with(5), 0, 0)
                .await
                .is_empty(),
            "the give-up purge must release the starved window"
        );
        assert_eq!(
            ordering.can_store_pending(&[85], lane_with(5)).await,
            Ok(()),
            "the purged window must be reclaimable"
        );
        // Sequence continuity is kept: the next sequence continues past
        // the allocated one (a full reset_peer would rewind it to zero).
        assert_eq!(ordering.next_outbound_seq(85, lane_with(5)).await, 1);
        assert!(
            !has_pending_gauge(85, 5),
            "the purged window must release its exported gauge"
        );
    }

    #[tokio::test]
    async fn lane_less_packets_do_not_enter_ordering_state() {
        let ordering = OverlayOrdering::default();
        let mut packet = data(0, b"unordered");
        packet.ordered_delivery = false;
        packet.lane_id = None;

        ordering.cache_ordered_packet(&packet).await;

        assert!(
            ordering
                .cached_range(2, 99, 1, lane(), 0, 0)
                .await
                .is_empty()
        );
        assert!(
            ordering
                .accept_inbound(1, &packet, ServiceLevel::Reliable, MessageClass::Regular,)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn repair_cache_can_be_disabled() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_repair_cache_packets(0);
        let ordering = OverlayOrdering::new(&cfg);
        let packet = data(0, b"packet");
        ordering.cache_ordered_packet(&packet).await;

        assert!(
            ordering
                .cached_range(2, 99, 1, lane(), 0, 0)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn repair_cache_evicts_oldest_packet() {
        let cfg = OverlayConfig::new(Vec::new()).with_ordered_repair_cache_packets(1);
        let ordering = OverlayOrdering::new(&cfg);

        ordering.cache_ordered_packet(&data(0, b"old")).await;
        ordering.cache_ordered_packet(&data(1, b"new")).await;

        assert!(
            ordering
                .cached_range(2, 99, 1, lane(), 0, 0)
                .await
                .is_empty()
        );
        let repaired = ordering.cached_range(2, 99, 1, lane(), 1, 1).await;
        assert_eq!(repaired.len(), 1);
        assert_eq!(&repaired[0].payload[..], b"new");
    }

    #[tokio::test]
    async fn transit_dedupe_tracks_ordered_origin_identity() {
        let ordering = OverlayOrdering::default();

        assert!(ordering.should_deliver_transit(2, 99, 10, 7).await);
        assert!(!ordering.should_deliver_transit(2, 99, 10, 7).await);
        assert!(ordering.should_deliver_transit(2, 99, 0, 7).await);
        assert!(ordering.should_deliver_transit(2, 99, 0, 7).await);
    }

    fn find_memory(out: &[ComponentMemory], name: &str) -> ComponentMemory {
        out.iter()
            .find(|c| c.component() == name)
            .unwrap_or_else(|| panic!("{name} not reported"))
            .clone()
    }

    #[tokio::test]
    async fn memory_report_counts_pending_repair_inbound_and_dedupe() {
        let ordering = OverlayOrdering::default();

        ordering.store_pending(lane(), data(0, b"abc")).await;
        ordering.store_pending(lane(), data(1, b"de")).await;
        ordering.repair_cache.lock().await.insert(
            RepairKey {
                origin: 2,
                boot_epoch: 99,
                final_dst: 1,
                lane: lane(),
                seq: 5,
            },
            data(5, b"wxyz"),
        );
        // Sequence 1 arrives first, so it is buffered behind the gap at 0.
        ordering
            .accept_inbound(
                1,
                &data(1, b"second"),
                ServiceLevel::Reliable,
                MessageClass::Regular,
            )
            .await
            .unwrap();
        assert!(ordering.should_deliver_transit(2, 99, 10, 7).await);

        let mut out = Vec::new();
        ordering.memory_report(&mut out);

        let pending = find_memory(&out, "overlay_ordered_pending");
        assert_eq!((pending.items(), pending.bytes()), (2, Some(5)));
        let repair = find_memory(&out, "overlay_repair_cache");
        assert_eq!((repair.items(), repair.bytes()), (1, Some(4)));
        let inbound = find_memory(&out, "overlay_ordered_inbound_buffered");
        assert_eq!((inbound.items(), inbound.bytes()), (1, Some(6)));
        let dedupe = find_memory(&out, "overlay_ordered_dedupe");
        assert_eq!(dedupe.items(), 1);
    }
}
