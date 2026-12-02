//! Per-service-level routing tables, computed by Dijkstra over the
//! LSDB graph and swapped atomically via `ArcSwap`.

pub mod dijkstra;
pub mod dynamic;
pub mod recompute;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::ServiceLevel;

use self::dijkstra::{EdgeCost, PathCost, RoutingGraph};
use super::config::OverlayConfig;

pub use self::dijkstra::RouteEntry;
pub use self::recompute::spawn_recomputer;
pub use shitspeak_s2s_transport::RoutingMetric;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct RoutingTableKey {
    metric: RoutingMetric,
    level: ServiceLevel,
}

impl RoutingTableKey {
    fn new(metric: RoutingMetric, level: ServiceLevel) -> Self {
        Self { metric, level }
    }
}

/// Congestion-rescued BestEffort destinations of one metric and the
/// congestion-ignoring adjacency their path-aware lookups use.
#[derive(Clone)]
struct BestEffortRescue {
    destinations: HashSet<NodeIdentifier>,
    adjacency: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
}

/// One snapshot of the service-level tables for every routing metric.
#[derive(Clone)]
pub struct RoutingTables {
    generation: u64,
    tables: HashMap<RoutingTableKey, HashMap<NodeIdentifier, RouteEntry>>,
    adjacency: HashMap<RoutingTableKey, HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>>,
    /// Last-resort Reliable/RLL routes to destinations the filtered tables
    /// cannot reach (`dijkstra::degraded_fallback_on_graph`). Only consulted
    /// by Reliable/RLL lookups, never by BestEffort.
    degraded: HashMap<RoutingTableKey, HashMap<NodeIdentifier, RouteEntry>>,
    /// Per metric: destinations the BestEffort table lacks only because every
    /// BestEffort path is loss-excluded (loss, origin latch; never congestion,
    /// which is only a preference, see `best_effort_rescue`). BestEffort
    /// lookups of these return `None` instead of falling back to the
    /// Reliable/RLL tables; the fallback stays for structural absence.
    best_effort_excluded: HashMap<RoutingMetric, HashSet<NodeIdentifier>>,
    /// Per metric: destinations whose BestEffort route was merged in by the
    /// congestion rescue (`dijkstra::best_effort_congestion_rescue_on_graph`)
    /// because every path to them is congested, with the BestEffort adjacency
    /// that ignores the congestion bit. Path-aware lookups of exactly these
    /// destinations search that adjacency.
    best_effort_rescue: HashMap<RoutingMetric, BestEffortRescue>,
    voice_alternates: Arc<Mutex<HashMap<(NodeIdentifier, NodeIdentifier), Option<RouteEntry>>>>,
    #[cfg(test)]
    voice_alternate_searches: Arc<AtomicU64>,
    transit_disabled: HashSet<NodeIdentifier>,
    /// Voice latency-stretch cap this snapshot's BestEffort / conversational
    /// table was built with (`None` = off); the distribution-tree builder
    /// applies the same cap.
    voice_latency_cap: Option<dijkstra::VoiceLatencyCap>,
}

impl Default for RoutingTables {
    fn default() -> Self {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        let mut tables = HashMap::new();
        let mut adjacency = HashMap::new();
        for metric in RoutingMetric::ALL {
            for level in ServiceLevel::ALL {
                let key = RoutingTableKey::new(metric, level);
                tables.insert(key, HashMap::new());
                adjacency.insert(key, HashMap::new());
            }
        }
        Self {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            tables,
            adjacency,
            degraded: HashMap::new(),
            best_effort_excluded: HashMap::new(),
            best_effort_rescue: HashMap::new(),
            voice_alternates: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            voice_alternate_searches: Arc::new(AtomicU64::new(0)),
            transit_disabled: HashSet::new(),
            voice_latency_cap: None,
        }
    }
}

impl RoutingTables {
    pub fn empty() -> Self {
        Self::default()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn from_graph(
        graph: &RoutingGraph,
        self_id: NodeIdentifier,
        cfg: &OverlayConfig,
    ) -> Self {
        let mut out = Self::empty();
        out.set_transit_disabled_from_graph(graph);
        for metric in RoutingMetric::ALL {
            for level in ServiceLevel::ALL {
                let table = dijkstra::compute_on_graph(graph, self_id, level, metric, cfg);
                let adjacency = dijkstra::adjacency_for(graph, level, metric, cfg);
                let degraded = dijkstra::degraded_fallback_on_graph(
                    graph, self_id, level, metric, cfg, &table,
                );
                if level == ServiceLevel::BestEffort {
                    out.install_best_effort(graph, self_id, metric, cfg, table, adjacency);
                } else {
                    out.insert_table_with_adjacency(metric, level, table, adjacency);
                }
                out.insert_degraded(metric, level, degraded);
            }
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn insert_table(
        &mut self,
        metric: RoutingMetric,
        level: ServiceLevel,
        table: HashMap<NodeIdentifier, RouteEntry>,
    ) {
        self.tables
            .insert(RoutingTableKey::new(metric, level), table);
    }

    pub(crate) fn insert_table_with_adjacency(
        &mut self,
        metric: RoutingMetric,
        level: ServiceLevel,
        table: HashMap<NodeIdentifier, RouteEntry>,
        adjacency: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    ) {
        let key = RoutingTableKey::new(metric, level);
        self.tables.insert(key, table);
        self.adjacency.insert(key, adjacency);
    }

    /// Install the BestEffort table of `metric`. `table` is the filtered
    /// Dijkstra table. Congestion is a preference and loss exclusion is hard:
    /// destinations the table lacks only because of the congestion bit are
    /// merged in over the congestion-ignoring graph (destinations the table
    /// has are never replaced), and only what is then still missing, that is
    /// loss-excluded destinations, blocks the Reliable/RLL lookup fallback.
    pub(crate) fn install_best_effort(
        &mut self,
        graph: &RoutingGraph,
        self_id: NodeIdentifier,
        metric: RoutingMetric,
        cfg: &OverlayConfig,
        mut table: HashMap<NodeIdentifier, RouteEntry>,
        adjacency: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    ) {
        if metric == RoutingMetric::ConversationalQuality {
            self.voice_latency_cap = dijkstra::VoiceLatencyCap::from_config(cfg);
            // Voice latency-stretch cap, before the congestion rescue merges
            // its own (congested-only) destinations in.
            dijkstra::apply_voice_latency_cap(
                &mut table,
                &adjacency,
                &self.transit_disabled,
                self_id,
                cfg,
            );
        }
        match dijkstra::best_effort_congestion_rescue_on_graph(graph, self_id, metric, cfg, &table)
        {
            Some(rescue) => {
                let destinations = rescue.routes.keys().copied().collect();
                table.extend(rescue.routes);
                self.best_effort_rescue.insert(
                    metric,
                    BestEffortRescue {
                        destinations,
                        adjacency: rescue.adjacency,
                    },
                );
            }
            None => {
                self.best_effort_rescue.remove(&metric);
            }
        }
        self.insert_best_effort_excluded(
            metric,
            dijkstra::best_effort_excluded_on_graph(graph, self_id, cfg, &table),
        );
        self.insert_table_with_adjacency(metric, ServiceLevel::BestEffort, table, adjacency);
    }

    /// Voice next-hop hysteresis. For every destination of the BestEffort /
    /// ConversationalQuality table whose new best next hop differs from the one
    /// in the previously published `previous` tables, keep the previous next
    /// hop when it still has a valid route (over the same filtered adjacency:
    /// loss exclusion, congestion preference, transit rules) whose cost is
    /// within `dijkstra::voice_switch_margin_cost` of the new best and whose
    /// latency respects the stretch cap. Only the kept destinations' entries
    /// change (to the previous hop's own route); congestion-rescued
    /// destinations, other tables and the destination set are untouched.
    /// No-op with `route_voice_switch_margin_points` = 0.
    pub(crate) fn apply_voice_hysteresis(
        &mut self,
        previous: &RoutingTables,
        self_id: NodeIdentifier,
        cfg: &OverlayConfig,
    ) {
        if cfg.route_voice_switch_margin_points() == 0 {
            return;
        }
        let key = RoutingTableKey::new(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
        );
        let (Some(old_table), Some(table), Some(adjacency)) = (
            previous.tables.get(&key),
            self.tables.get(&key),
            self.adjacency.get(&key),
        ) else {
            return;
        };
        let rescued = self.best_effort_rescue.get(&key.metric);
        let no_trace = HashSet::new();
        let mut fastest: Option<HashMap<NodeIdentifier, RouteEntry>> = None;
        let mut neighbor_routes: HashMap<NodeIdentifier, HashMap<NodeIdentifier, RouteEntry>> =
            HashMap::new();
        let mut kept = Vec::new();
        for (dst, best) in table {
            let Some(old) = old_table.get(dst) else {
                continue;
            };
            if old.next_hop == best.next_hop
                || rescued.is_some_and(|rescue| rescue.destinations.contains(dst))
            {
                continue;
            }
            let Some(via_old) =
                self.lookup_via_first_hop_for_key(self_id, *dst, &key, &no_trace, old.next_hop)
            else {
                continue;
            };
            if !dijkstra::voice_keep_previous_hop(via_old.cost, best.cost, cfg) {
                continue;
            }
            // A relay is never held over a direct best route that is also
            // faster: the detour is costlier AND slower, so it buys nothing
            // and (with the per-hop penalty below the margin) would otherwise
            // be kept for as long as the gap stays inside the margin.
            if best.next_hop == *dst
                && old.next_hop != *dst
                && via_old.latency_us >= best.latency_us
            {
                continue;
            }
            if cfg.route_voice_max_stretch_pct() != 0 {
                let fastest = fastest.get_or_insert_with(|| {
                    dijkstra::min_latency_routes_on(&self.transit_disabled, self_id, adjacency)
                });
                let over_cap = fastest
                    .get(dst)
                    .and_then(|fastest| dijkstra::voice_latency_cap_us(fastest.latency_us, cfg))
                    .is_some_and(|cap| via_old.latency_us > cap);
                if over_cap {
                    continue;
                }
            }
            // Never hold a hop that would send the destination straight back:
            // a neighbour without hysteresis (or an older build) routes by the
            // fresh best, so when ITS best first hop to `dst` is this node the
            // hold is a two-node loop. One search per held neighbour per build.
            let held = old.next_hop;
            let returns_to_us = neighbor_routes
                .entry(held)
                .or_insert_with(|| {
                    dijkstra::routes_from_on(&self.transit_disabled, held, adjacency)
                })
                .get(dst)
                .is_some_and(|route| route.next_hop == self_id);
            if returns_to_us {
                continue;
            }
            kept.push((*dst, via_old));
        }
        if let Some(table) = self.tables.get_mut(&key) {
            table.extend(kept);
        }
    }

    /// Adjacency a path-aware lookup of `dst` searches in table `key`: the
    /// congestion-ignoring BestEffort adjacency for a congestion-rescued
    /// destination (it has no path in the filtered one), else the filtered
    /// adjacency of `key`.
    fn adjacency_for_lookup(
        &self,
        key: &RoutingTableKey,
        dst: NodeIdentifier,
    ) -> Option<&HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>> {
        if key.level == ServiceLevel::BestEffort
            && let Some(rescue) = self.best_effort_rescue.get(&key.metric)
            && rescue.destinations.contains(&dst)
        {
            return Some(&rescue.adjacency);
        }
        self.adjacency.get(key)
    }

    /// Install the last-resort routes of a Reliable/RLL table. Empty maps and
    /// BestEffort are not stored.
    pub(crate) fn insert_degraded(
        &mut self,
        metric: RoutingMetric,
        level: ServiceLevel,
        degraded: HashMap<NodeIdentifier, RouteEntry>,
    ) {
        let key = RoutingTableKey::new(metric, level);
        if degraded.is_empty() || level == ServiceLevel::BestEffort {
            self.degraded.remove(&key);
        } else {
            self.degraded.insert(key, degraded);
        }
    }

    /// Install the loss-excluded BestEffort destinations of `metric`
    /// (`dijkstra::best_effort_excluded_on_graph`). An empty set is not stored.
    pub(crate) fn insert_best_effort_excluded(
        &mut self,
        metric: RoutingMetric,
        excluded: HashSet<NodeIdentifier>,
    ) {
        if excluded.is_empty() {
            self.best_effort_excluded.remove(&metric);
        } else {
            self.best_effort_excluded.insert(metric, excluded);
        }
    }

    /// Whether a BestEffort lookup of `dst` under `metric` must not fall back
    /// to the Reliable/RLL tables.
    fn best_effort_excluded(&self, metric: RoutingMetric, dst: NodeIdentifier) -> bool {
        self.best_effort_excluded
            .get(&metric)
            .is_some_and(|excluded| excluded.contains(&dst))
    }

    /// Whether a BestEffort lookup of `dst` is confined to the BestEffort
    /// tables: `dst` has a BestEffort route, or every BestEffort path to it is
    /// loss-excluded. Only a destination with no BestEffort-capable path at
    /// all may use the Reliable/RLL tables.
    fn best_effort_confined(&self, metric: RoutingMetric, dst: NodeIdentifier) -> bool {
        self.best_effort_excluded(metric, dst)
            || self
                .for_metric_level(metric, ServiceLevel::BestEffort)
                .contains_key(&dst)
    }

    /// `metric_lookup_keys` for a path-aware lookup of `dst`, cut to the
    /// BestEffort key when the BestEffort lookup is confined (see
    /// `best_effort_confined`): a loss-excluded edge (or a congested one when
    /// a clean BestEffort path exists) must not be reached through the
    /// Reliable/RLL adjacency of a detour or alternate.
    fn lookup_keys_for(
        &self,
        metric: RoutingMetric,
        level: ServiceLevel,
        dst: NodeIdentifier,
    ) -> [Option<RoutingTableKey>; 3] {
        let mut keys = Self::metric_lookup_keys(metric, level);
        if level == ServiceLevel::BestEffort && self.best_effort_confined(metric, dst) {
            keys[1] = None;
            keys[2] = None;
        }
        keys
    }

    /// Last-resort route of a Reliable/RLL lookup, from the degraded tables of
    /// `keys` in order.
    fn lookup_degraded(
        &self,
        dst: NodeIdentifier,
        keys: [RoutingTableKey; 2],
    ) -> Option<RouteEntry> {
        keys.iter()
            .find_map(|key| self.degraded.get(key)?.get(&dst).copied())
    }

    pub(crate) fn set_transit_disabled_from_graph(&mut self, graph: &RoutingGraph) {
        self.transit_disabled = graph
            .active_nodes()
            .filter(|node| graph.transit_disabled(*node))
            .collect();
    }

    pub(crate) fn compute_voice_alternates(
        &self,
        self_id: NodeIdentifier,
    ) -> HashMap<(NodeIdentifier, NodeIdentifier), Option<RouteEntry>> {
        let metric = RoutingMetric::ConversationalQuality;
        let level = ServiceLevel::BestEffort;
        let mut by_primary_hop: HashMap<NodeIdentifier, Vec<NodeIdentifier>> = HashMap::new();
        let mut destinations = HashSet::new();
        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
            if let Some(table) = self.tables.get(key) {
                destinations.extend(table.keys().copied());
            }
        }

        let mut voice_alternates = HashMap::new();
        for destination in destinations {
            let Some(primary) = self.lookup_with_metric(destination, level, metric) else {
                continue;
            };
            voice_alternates.insert((destination, primary.next_hop), None);
            by_primary_hop
                .entry(primary.next_hop)
                .or_default()
                .push(destination);
        }

        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
            for (&primary_hop, destinations) in &by_primary_hop {
                #[cfg(test)]
                self.voice_alternate_searches
                    .fetch_add(1, Ordering::Relaxed);
                let alternates = self.routes_avoiding_first_hop_for_key(self_id, key, primary_hop);
                // Congestion-rescued destinations have no path in the filtered
                // BestEffort adjacency: their alternates come from the
                // congestion-ignoring one.
                let rescue = self
                    .best_effort_rescue
                    .get(&key.metric)
                    .filter(|rescue| {
                        key.level == ServiceLevel::BestEffort
                            && destinations
                                .iter()
                                .any(|destination| rescue.destinations.contains(destination))
                    });
                let rescue_alternates = rescue.map(|rescue| {
                    self.routes_avoiding_first_hop_on(&rescue.adjacency, self_id, primary_hop)
                });
                for destination in destinations {
                    if key.level != level && self.best_effort_confined(metric, *destination) {
                        continue;
                    }
                    let cache_key = (*destination, primary_hop);
                    if voice_alternates
                        .get(&cache_key)
                        .is_some_and(Option::is_some)
                    {
                        continue;
                    }
                    let alternates = match (rescue, rescue_alternates.as_ref()) {
                        (Some(rescue), Some(rescued_routes))
                            if rescue.destinations.contains(destination) =>
                        {
                            rescued_routes
                        }
                        _ => &alternates,
                    };
                    if let Some(alternate) = alternates.get(destination) {
                        debug_assert_ne!(alternate.next_hop, primary_hop);
                        voice_alternates.insert(cache_key, Some(*alternate));
                    }
                }
            }
        }
        voice_alternates
    }

    pub(crate) fn install_voice_alternates(
        &self,
        voice_alternates: HashMap<(NodeIdentifier, NodeIdentifier), Option<RouteEntry>>,
    ) {
        *self.voice_alternates.lock() = voice_alternates;
    }

    pub(crate) fn precomputed_voice_alternate(
        &self,
        destination: NodeIdentifier,
        primary_next_hop: NodeIdentifier,
    ) -> Option<RouteEntry> {
        self.voice_alternates
            .lock()
            .get(&(destination, primary_next_hop))
            .copied()
            .flatten()
    }

    #[cfg(test)]
    pub(crate) fn has_precomputed_voice_alternate(
        &self,
        destination: NodeIdentifier,
        primary_next_hop: NodeIdentifier,
    ) -> bool {
        self.voice_alternates
            .lock()
            .contains_key(&(destination, primary_next_hop))
    }

    #[cfg(test)]
    pub(crate) fn voice_alternate_searches(&self) -> u64 {
        self.voice_alternate_searches.load(Ordering::Relaxed)
    }

    pub fn for_level(&self, level: ServiceLevel) -> &HashMap<NodeIdentifier, RouteEntry> {
        self.for_metric_level(RoutingMetric::default_for_level(level), level)
    }

    pub fn for_metric_level(
        &self,
        metric: RoutingMetric,
        level: ServiceLevel,
    ) -> &HashMap<NodeIdentifier, RouteEntry> {
        self.tables
            .get(&RoutingTableKey::new(metric, level))
            .expect("routing table key initialized")
    }

    /// Look up the next hop. Falls back to whichever other level can
    /// satisfy the request without losing the *reliability* property:
    ///
    /// * `BestEffort` → fall back to `Reliable`, then `ReliableLowLatency`.
    ///   (Either is strictly better.) Only when the destination has no
    ///   BestEffort-capable path at all: a destination whose BestEffort paths
    ///   are all loss-excluded (loss, origin latch) returns `None`. A congested
    ///   BestEffort edge is a preference only: a destination reachable only
    ///   over congested edges keeps a BestEffort route (`install_best_effort`).
    /// * `Reliable` → fall back to `ReliableLowLatency` (KCP/QUIC are
    ///   reliable too). NEVER falls back to `BestEffort` — that would
    ///   silently downgrade a reliable request to one that may drop.
    /// * `ReliableLowLatency` → fall back to `Reliable` (plain TCP).
    ///   Loses the low-latency guarantee but preserves reliability.
    ///   Operators who deploy KCP/QUIC alongside TCP get the latency
    ///   benefit; clusters without KCP/QUIC still get their RLL traffic
    ///   delivered.
    pub fn lookup(&self, dst: NodeIdentifier, level: ServiceLevel) -> Option<RouteEntry> {
        self.lookup_default(dst, level)
    }

    fn lookup_default(&self, dst: NodeIdentifier, level: ServiceLevel) -> Option<RouteEntry> {
        if let Some(e) = self
            .for_metric_level(RoutingMetric::default_for_level(level), level)
            .get(&dst)
        {
            return Some(*e);
        }
        if level == ServiceLevel::BestEffort
            && self.best_effort_excluded(RoutingMetric::default_for_level(level), dst)
        {
            return None;
        }
        match level {
            ServiceLevel::BestEffort => self
                .for_metric_level(
                    RoutingMetric::default_for_level(ServiceLevel::Reliable),
                    ServiceLevel::Reliable,
                )
                .get(&dst)
                .copied()
                .or_else(|| {
                    self.for_metric_level(
                        RoutingMetric::default_for_level(ServiceLevel::ReliableLowLatency),
                        ServiceLevel::ReliableLowLatency,
                    )
                    .get(&dst)
                    .copied()
                }),
            ServiceLevel::Reliable => self
                .for_metric_level(
                    RoutingMetric::default_for_level(ServiceLevel::ReliableLowLatency),
                    ServiceLevel::ReliableLowLatency,
                )
                .get(&dst)
                .copied()
                .or_else(|| self.lookup_degraded(dst, Self::default_reliable_keys(level))),
            ServiceLevel::ReliableLowLatency => self
                .for_metric_level(
                    RoutingMetric::default_for_level(ServiceLevel::Reliable),
                    ServiceLevel::Reliable,
                )
                .get(&dst)
                .copied()
                .or_else(|| self.lookup_degraded(dst, Self::default_reliable_keys(level))),
        }
    }

    /// Default-metric Reliable and RLL keys, `level`'s own first.
    fn default_reliable_keys(level: ServiceLevel) -> [RoutingTableKey; 2] {
        let key = |level| RoutingTableKey::new(RoutingMetric::default_for_level(level), level);
        if level == ServiceLevel::ReliableLowLatency {
            [
                key(ServiceLevel::ReliableLowLatency),
                key(ServiceLevel::Reliable),
            ]
        } else {
            [
                key(ServiceLevel::Reliable),
                key(ServiceLevel::ReliableLowLatency),
            ]
        }
    }

    pub fn lookup_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
    ) -> Option<RouteEntry> {
        if let Some(e) = self.for_metric_level(metric, level).get(&dst) {
            return Some(*e);
        }
        if level == ServiceLevel::BestEffort && self.best_effort_excluded(metric, dst) {
            return None;
        }
        match level {
            ServiceLevel::BestEffort => self
                .for_metric_level(metric, ServiceLevel::Reliable)
                .get(&dst)
                .copied()
                .or_else(|| {
                    self.for_metric_level(metric, ServiceLevel::ReliableLowLatency)
                        .get(&dst)
                        .copied()
                }),
            ServiceLevel::Reliable => self
                .for_metric_level(metric, ServiceLevel::ReliableLowLatency)
                .get(&dst)
                .copied()
                .or_else(|| {
                    self.lookup_degraded(
                        dst,
                        [
                            RoutingTableKey::new(metric, ServiceLevel::Reliable),
                            RoutingTableKey::new(metric, ServiceLevel::ReliableLowLatency),
                        ],
                    )
                }),
            ServiceLevel::ReliableLowLatency => self
                .for_metric_level(metric, ServiceLevel::Reliable)
                .get(&dst)
                .copied()
                .or_else(|| {
                    self.lookup_degraded(
                        dst,
                        [
                            RoutingTableKey::new(metric, ServiceLevel::ReliableLowLatency),
                            RoutingTableKey::new(metric, ServiceLevel::Reliable),
                        ],
                    )
                }),
        }
    }

    pub(crate) fn lookup_path_aware_with_metric(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
        path_trace: &HashSet<NodeIdentifier>,
    ) -> Option<RouteEntry> {
        if dst == self_id || path_trace.contains(&dst) {
            return None;
        }
        for key in self.lookup_keys_for(metric, level, dst).iter().flatten() {
            if let Some(entry) = self.lookup_path_aware_for_key(self_id, dst, key, path_trace, None)
            {
                return Some(entry);
            }
        }
        None
    }

    pub(crate) fn lookup_avoiding_first_hop_with_metric(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
        path_trace: &HashSet<NodeIdentifier>,
        avoid_next_hop: NodeIdentifier,
    ) -> Option<RouteEntry> {
        if dst == self_id || path_trace.contains(&dst) {
            return None;
        }
        for key in self.lookup_keys_for(metric, level, dst).iter().flatten() {
            if let Some(entry) =
                self.lookup_path_aware_for_key(self_id, dst, key, path_trace, Some(avoid_next_hop))
            {
                return Some(entry);
            }
        }
        None
    }

    /// Return a loop-free route only when it can be constrained to the exact
    /// requested first hop. Used by distribution fallback so one subtree is
    /// admitted in a single envelope instead of being re-bucketed per member.
    pub(crate) fn lookup_via_first_hop_with_metric(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
        path_trace: &HashSet<NodeIdentifier>,
        first_hop: NodeIdentifier,
    ) -> Option<RouteEntry> {
        if dst == self_id
            || first_hop == self_id
            || path_trace.contains(&dst)
            || path_trace.contains(&first_hop)
        {
            return None;
        }
        for key in self.lookup_keys_for(metric, level, dst).iter().flatten() {
            if let Some(entry) =
                self.lookup_via_first_hop_for_key(self_id, dst, key, path_trace, first_hop)
            {
                return Some(entry);
            }
        }
        None
    }

    /// Like `lookup_via_first_hop_with_metric`, but only in the table of
    /// `level` itself, without the cross-level fallback.
    pub(crate) fn lookup_via_first_hop_at_level(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
        path_trace: &HashSet<NodeIdentifier>,
        first_hop: NodeIdentifier,
    ) -> Option<RouteEntry> {
        if dst == self_id
            || first_hop == self_id
            || path_trace.contains(&dst)
            || path_trace.contains(&first_hop)
        {
            return None;
        }
        self.lookup_via_first_hop_for_key(
            self_id,
            dst,
            &RoutingTableKey::new(metric, level),
            path_trace,
            first_hop,
        )
    }

    pub(crate) fn first_hops_reaching_all_with_metric(
        &self,
        self_id: NodeIdentifier,
        destinations: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
        path_trace: &HashSet<NodeIdentifier>,
    ) -> Vec<RouteEntry> {
        let mut first_hops = HashSet::new();
        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
            // A congestion-rescued destination is reachable over the
            // congestion-ignoring adjacency only, so its first hops count too.
            let rescue = self
                .best_effort_rescue
                .get(&key.metric)
                .filter(|rescue| {
                    key.level == ServiceLevel::BestEffort
                        && destinations
                            .iter()
                            .any(|destination| rescue.destinations.contains(destination))
                })
                .map(|rescue| &rescue.adjacency);
            for adjacency in self.adjacency.get(key).into_iter().chain(rescue) {
                if let Some(edges) = adjacency.get(&self_id) {
                    first_hops.extend(edges.iter().filter_map(|(neighbor, _)| {
                        (!path_trace.contains(neighbor) && *neighbor != self_id)
                            .then_some(*neighbor)
                    }));
                }
            }
        }
        let mut routes = first_hops
            .into_iter()
            .filter_map(|first_hop| {
                let mut aggregate_cost = 0u64;
                let mut aggregate_latency = 0u64;
                for destination in destinations {
                    let route = self.lookup_via_first_hop_with_metric(
                        self_id,
                        *destination,
                        level,
                        metric,
                        path_trace,
                        first_hop,
                    )?;
                    aggregate_cost = aggregate_cost.saturating_add(route.cost);
                    aggregate_latency = aggregate_latency.max(route.latency_us);
                }
                Some(RouteEntry {
                    next_hop: first_hop,
                    cost: aggregate_cost,
                    latency_us: aggregate_latency,
                })
            })
            .collect::<Vec<_>>();
        routes.sort_by_key(|route| (route.cost, route.next_hop));
        routes
    }

    fn lookup_via_first_hop_for_key(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        key: &RoutingTableKey,
        path_trace: &HashSet<NodeIdentifier>,
        first_hop: NodeIdentifier,
    ) -> Option<RouteEntry> {
        let adjacency = self.adjacency_for_lookup(key, dst)?;
        let first_edge = adjacency
            .get(&self_id)?
            .iter()
            .find_map(|(neighbor, cost)| (*neighbor == first_hop).then_some(*cost))?;
        let mut dist: HashMap<NodeIdentifier, PathCost> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(PathCost, NodeIdentifier)>> = BinaryHeap::new();
        let first_cost = PathCost::ZERO.add(first_edge);
        dist.insert(first_hop, first_cost);
        heap.push(Reverse((first_cost, first_hop)));

        while let Some(Reverse((cost, node))) = heap.pop() {
            if dist.get(&node).is_some_and(|known| cost > *known) {
                continue;
            }
            if node == dst {
                return Some(RouteEntry {
                    next_hop: first_hop,
                    cost: cost.primary,
                    latency_us: cost.latency_us,
                });
            }
            if node != dst && self.transit_disabled.contains(&node) {
                continue;
            }
            let Some(edges) = adjacency.get(&node) else {
                continue;
            };
            for (neighbor, edge_cost) in edges {
                if *neighbor == self_id || path_trace.contains(neighbor) {
                    continue;
                }
                let next_cost = cost.add(*edge_cost);
                if dist.get(neighbor).is_none_or(|known| next_cost < *known) {
                    dist.insert(*neighbor, next_cost);
                    heap.push(Reverse((next_cost, *neighbor)));
                }
            }
        }
        None
    }

    fn metric_lookup_keys(
        metric: RoutingMetric,
        level: ServiceLevel,
    ) -> [Option<RoutingTableKey>; 3] {
        match level {
            ServiceLevel::BestEffort => [
                Some(RoutingTableKey::new(metric, ServiceLevel::BestEffort)),
                Some(RoutingTableKey::new(metric, ServiceLevel::Reliable)),
                Some(RoutingTableKey::new(
                    metric,
                    ServiceLevel::ReliableLowLatency,
                )),
            ],
            ServiceLevel::Reliable => [
                Some(RoutingTableKey::new(metric, ServiceLevel::Reliable)),
                Some(RoutingTableKey::new(
                    metric,
                    ServiceLevel::ReliableLowLatency,
                )),
                None,
            ],
            ServiceLevel::ReliableLowLatency => [
                Some(RoutingTableKey::new(
                    metric,
                    ServiceLevel::ReliableLowLatency,
                )),
                Some(RoutingTableKey::new(metric, ServiceLevel::Reliable)),
                None,
            ],
        }
    }

    fn lookup_path_aware_for_key(
        &self,
        self_id: NodeIdentifier,
        dst: NodeIdentifier,
        key: &RoutingTableKey,
        path_trace: &HashSet<NodeIdentifier>,
        avoid_first_hop: Option<NodeIdentifier>,
    ) -> Option<RouteEntry> {
        let adjacency = self.adjacency_for_lookup(key, dst)?;
        if adjacency.is_empty() {
            return None;
        }

        let mut dist: HashMap<NodeIdentifier, PathCost> = HashMap::new();
        let mut prev: HashMap<NodeIdentifier, NodeIdentifier> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(PathCost, NodeIdentifier)>> = BinaryHeap::new();
        dist.insert(self_id, PathCost::ZERO);
        heap.push(Reverse((PathCost::ZERO, self_id)));

        while let Some(Reverse((cost, node))) = heap.pop() {
            if dist.get(&node).is_some_and(|known| cost > *known) {
                continue;
            }
            if node == dst {
                break;
            }
            if node != self_id && self.transit_disabled.contains(&node) {
                continue;
            }
            let Some(edges) = adjacency.get(&node) else {
                continue;
            };
            for (neighbor, edge_cost) in edges {
                if node == self_id && avoid_first_hop == Some(*neighbor) {
                    continue;
                }
                if *neighbor == self_id || path_trace.contains(neighbor) {
                    continue;
                }
                let next_cost = cost.add(*edge_cost);
                if dist.get(neighbor).map_or(true, |known| next_cost < *known) {
                    dist.insert(*neighbor, next_cost);
                    prev.insert(*neighbor, node);
                    heap.push(Reverse((next_cost, *neighbor)));
                }
            }
        }

        let cost = dist.get(&dst)?;
        let mut cur = dst;
        loop {
            match prev.get(&cur) {
                Some(parent) if *parent == self_id => {
                    return Some(RouteEntry {
                        next_hop: cur,
                        cost: cost.primary,
                        latency_us: cost.latency_us,
                    });
                }
                Some(parent) => cur = *parent,
                None => return None,
            }
        }
    }

    fn routes_avoiding_first_hop_for_key(
        &self,
        self_id: NodeIdentifier,
        key: &RoutingTableKey,
        avoid_first_hop: NodeIdentifier,
    ) -> HashMap<NodeIdentifier, RouteEntry> {
        let Some(adjacency) = self.adjacency.get(key) else {
            return HashMap::new();
        };
        self.routes_avoiding_first_hop_on(adjacency, self_id, avoid_first_hop)
    }

    fn routes_avoiding_first_hop_on(
        &self,
        adjacency: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
        self_id: NodeIdentifier,
        avoid_first_hop: NodeIdentifier,
    ) -> HashMap<NodeIdentifier, RouteEntry> {
        if adjacency.is_empty() {
            return HashMap::new();
        }

        let mut dist: HashMap<NodeIdentifier, PathCost> = HashMap::new();
        let mut first_hops: HashMap<NodeIdentifier, NodeIdentifier> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(PathCost, NodeIdentifier)>> = BinaryHeap::new();
        dist.insert(self_id, PathCost::ZERO);
        heap.push(Reverse((PathCost::ZERO, self_id)));

        while let Some(Reverse((cost, node))) = heap.pop() {
            if dist.get(&node).is_some_and(|known| cost > *known) {
                continue;
            }
            if node != self_id && self.transit_disabled.contains(&node) {
                continue;
            }
            let Some(edges) = adjacency.get(&node) else {
                continue;
            };
            for (neighbor, edge_cost) in edges {
                if *neighbor == self_id || (node == self_id && *neighbor == avoid_first_hop) {
                    continue;
                }
                let next_cost = cost.add(*edge_cost);
                if dist.get(neighbor).is_none_or(|known| next_cost < *known) {
                    let first_hop = if node == self_id {
                        *neighbor
                    } else {
                        *first_hops
                            .get(&node)
                            .expect("reachable non-local route has a first hop")
                    };
                    dist.insert(*neighbor, next_cost);
                    first_hops.insert(*neighbor, first_hop);
                    heap.push(Reverse((next_cost, *neighbor)));
                }
            }
        }

        dist.into_iter()
            .filter_map(|(destination, cost)| {
                let next_hop = first_hops.get(&destination).copied()?;
                Some((
                    destination,
                    RouteEntry {
                        next_hop,
                        cost: cost.primary,
                        latency_us: cost.latency_us,
                    },
                ))
            })
            .collect()
    }

    pub fn has_route(&self, dst: NodeIdentifier, level: ServiceLevel) -> bool {
        self.lookup(dst, level).is_some()
    }

    pub fn has_route_with_metric(
        &self,
        dst: NodeIdentifier,
        level: ServiceLevel,
        metric: RoutingMetric,
    ) -> bool {
        self.lookup_with_metric(dst, level, metric).is_some()
    }

    /// Build the directed edges of a source-rooted shortest-path tree for a
    /// multicast recipient set. The tree is derived from one routing snapshot
    /// so every recipient shares prefix edges instead of being re-routed at
    /// each relay.
    #[cfg(test)]
    pub(crate) fn multicast_tree_edges(
        &self,
        source: NodeIdentifier,
        dsts: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
    ) -> Vec<(NodeIdentifier, NodeIdentifier)> {
        self.multicast_tree_edges_avoiding(source, dsts, level, metric, &HashSet::new())
    }

    /// Table whose adjacency the distribution tree of `metric` at `level` is
    /// built over: the first non-empty one of the level's lookup chain.
    fn tree_table_key(
        &self,
        metric: RoutingMetric,
        level: ServiceLevel,
    ) -> Option<RoutingTableKey> {
        Self::metric_lookup_keys(metric, level)
            .into_iter()
            .flatten()
            .find(|key| {
                self.adjacency
                    .get(key)
                    .is_some_and(|adjacency| !adjacency.is_empty())
            })
    }

    /// Sum of the path costs of `recipients` that a staged tree is judged by
    /// (`distribution::stage_candidate`).
    ///
    /// The voice tree (BestEffort / conversational) is judged by the cost of
    /// the paths of the tree actually built (`edges`): its table routes can
    /// differ from the tree (stretch-capped detours, hysteresis-kept hops).
    /// Every other tree keeps the table route costs.
    pub(crate) fn tree_recipient_path_cost(
        &self,
        source: NodeIdentifier,
        edges: &[(NodeIdentifier, NodeIdentifier)],
        recipients: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
    ) -> u64 {
        let table_cost = || {
            recipients
                .iter()
                .filter_map(|recipient| {
                    self.lookup_with_metric(*recipient, level, metric)
                        .map(|route| route.cost)
                })
                .fold(0_u64, u64::saturating_add)
        };
        if metric != RoutingMetric::ConversationalQuality || level != ServiceLevel::BestEffort {
            return table_cost();
        }
        let Some(adjacency) = self
            .tree_table_key(metric, level)
            .and_then(|key| self.adjacency.get(&key))
        else {
            return table_cost();
        };
        let parent: HashMap<_, _> = edges.iter().map(|(from, to)| (*to, *from)).collect();
        recipients
            .iter()
            .filter_map(|recipient| {
                dijkstra::tree_path_cost(adjacency, &parent, source, *recipient)
            })
            .map(|cost| cost.primary)
            .fold(0_u64, u64::saturating_add)
    }

    /// Whether the tree made of `edges` violates the voice latency-stretch cap
    /// of this snapshot for any of `recipients`: some recipient's tree path is
    /// slower than the cap of its minimum-latency path (over the same
    /// adjacency minus `excluded` that `multicast_tree_edges_avoiding` caps
    /// against). Always false when the cap is off or for any table but the
    /// BestEffort / ConversationalQuality one.
    pub(crate) fn tree_violates_voice_cap(
        &self,
        source: NodeIdentifier,
        edges: &[(NodeIdentifier, NodeIdentifier)],
        recipients: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
        excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    ) -> bool {
        let Some(cap) = self.voice_latency_cap else {
            return false;
        };
        let Some(key) = self.tree_table_key(metric, level) else {
            return false;
        };
        if key.metric != RoutingMetric::ConversationalQuality
            || key.level != ServiceLevel::BestEffort
        {
            return false;
        }
        self.adjacency.get(&key).is_some_and(|adjacency| {
            dijkstra::voice_tree_violates_cap(
                &self.transit_disabled,
                source,
                adjacency,
                excluded,
                recipients,
                cap,
                edges,
            )
        })
    }

    /// Whether an ACTIVE tree must give way to `candidate` regardless of the
    /// reshape threshold: the active tree violates the voice latency-stretch
    /// cap (see `tree_violates_voice_cap`) and the candidate does not.
    pub(crate) fn active_tree_cap_violation_replaceable(
        &self,
        source: NodeIdentifier,
        active: (&[(NodeIdentifier, NodeIdentifier)], &[NodeIdentifier]),
        candidate: (&[(NodeIdentifier, NodeIdentifier)], &[NodeIdentifier]),
        level: ServiceLevel,
        metric: RoutingMetric,
        excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    ) -> bool {
        self.tree_violates_voice_cap(source, active.0, active.1, level, metric, excluded)
            && !self.tree_violates_voice_cap(
                source,
                candidate.0,
                candidate.1,
                level,
                metric,
                excluded,
            )
    }

    pub(crate) fn multicast_tree_edges_avoiding(
        &self,
        source: NodeIdentifier,
        dsts: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
        excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    ) -> Vec<(NodeIdentifier, NodeIdentifier)> {
        let mut edges = HashSet::new();
        let Some(key) = self.tree_table_key(metric, level) else {
            return Vec::new();
        };
        let Some(adjacency) = self.adjacency.get(&key) else {
            return Vec::new();
        };

        let mut dist: HashMap<NodeIdentifier, PathCost> = HashMap::new();
        let mut prev: HashMap<NodeIdentifier, NodeIdentifier> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(PathCost, NodeIdentifier)>> = BinaryHeap::new();
        dist.insert(source, PathCost::ZERO);
        heap.push(Reverse((PathCost::ZERO, source)));
        while let Some(Reverse((cost, node))) = heap.pop() {
            if dist.get(&node).is_some_and(|known| cost > *known) {
                continue;
            }
            if node != source && self.transit_disabled.contains(&node) {
                continue;
            }
            let Some(neighbors) = adjacency.get(&node) else {
                continue;
            };
            for (neighbor, edge) in neighbors {
                if excluded.contains(&(node, *neighbor)) {
                    continue;
                }
                if *neighbor == source {
                    continue;
                }
                let next = cost.add(*edge);
                if dist.get(neighbor).map_or(true, |known| next < *known) {
                    dist.insert(*neighbor, next);
                    prev.insert(*neighbor, node);
                    heap.push(Reverse((next, *neighbor)));
                }
            }
        }

        // Voice: hold the tree to the same latency-stretch cap as the table.
        // Cap off (or any other table) leaves `prev` exactly as searched.
        if key.metric == RoutingMetric::ConversationalQuality
            && key.level == ServiceLevel::BestEffort
            && let Some(cap) = self.voice_latency_cap
        {
            prev = dijkstra::voice_capped_tree_parents(
                &self.transit_disabled,
                source,
                adjacency,
                excluded,
                dsts,
                cap,
                prev,
            );
        }

        for dst in dsts.iter().copied().filter(|dst| *dst != source) {
            let mut node = dst;
            while let Some(parent) = prev.get(&node).copied() {
                edges.insert((parent, node));
                if parent == source {
                    break;
                }
                node = parent;
            }
        }
        let mut edges: Vec<_> = edges.into_iter().collect();
        edges.sort_unstable();
        edges
    }
}

/// Concrete handle.
pub type RoutingHandle = Arc<ArcSwap<RoutingTables>>;

pub fn new_handle() -> RoutingHandle {
    Arc::new(ArcSwap::new(Arc::new(RoutingTables::empty())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_snapshots_have_monotonic_generations() {
        let first = RoutingTables::empty();
        let second = RoutingTables::empty();
        assert!(second.generation() > first.generation());
        assert_eq!(first.clone().generation(), first.generation());
    }

    #[test]
    fn has_route_uses_service_level_fallback_rules() {
        let mut tables = RoutingTables::empty();
        tables
            .tables
            .get_mut(&RoutingTableKey::new(
                RoutingMetric::ReliableLowLatencyCost,
                ServiceLevel::ReliableLowLatency,
            ))
            .unwrap()
            .insert(
                2,
                RouteEntry {
                    next_hop: 2,
                    cost: 10,
                    latency_us: 10,
                },
            );
        tables
            .tables
            .get_mut(&RoutingTableKey::new(
                RoutingMetric::BestEffortCost,
                ServiceLevel::BestEffort,
            ))
            .unwrap()
            .insert(
                3,
                RouteEntry {
                    next_hop: 3,
                    cost: 1,
                    latency_us: 1,
                },
            );

        assert!(tables.has_route(2, ServiceLevel::ReliableLowLatency));
        assert!(tables.has_route(2, ServiceLevel::Reliable));
        assert!(tables.has_route(2, ServiceLevel::BestEffort));
        assert!(!tables.has_route(3, ServiceLevel::Reliable));
        assert!(tables.has_route(3, ServiceLevel::BestEffort));
        assert!(!tables.has_route(4, ServiceLevel::Reliable));
    }

    #[test]
    fn multicast_tree_shares_shortest_path_prefixes() {
        let mut tables = RoutingTables::empty();
        let edge = EdgeCost {
            primary: 1,
            latency_us: 1,
        };
        tables.insert_table_with_adjacency(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
            HashMap::new(),
            HashMap::from([
                (1, vec![(2, edge), (3, edge)]),
                (2, vec![(4, edge), (5, edge)]),
                (3, vec![]),
                (4, vec![]),
                (5, vec![]),
            ]),
        );

        assert_eq!(
            tables.multicast_tree_edges(
                1,
                &[4, 5],
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
            ),
            vec![(1, 2), (2, 4), (2, 5)]
        );
    }

    #[test]
    fn voice_alternates_can_be_computed_off_snapshot_with_negative_entries() {
        let mut tables = RoutingTables::empty();
        let edge = EdgeCost {
            primary: 1,
            latency_us: 100,
        };
        tables.insert_table_with_adjacency(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
            HashMap::from([
                (
                    10,
                    RouteEntry {
                        next_hop: 2,
                        cost: 2,
                        latency_us: 200,
                    },
                ),
                (
                    11,
                    RouteEntry {
                        next_hop: 2,
                        cost: 2,
                        latency_us: 200,
                    },
                ),
            ]),
            HashMap::from([
                (1, vec![(2, edge), (3, edge)]),
                (2, vec![(10, edge), (11, edge)]),
                (3, vec![(10, edge)]),
                (10, vec![]),
                (11, vec![]),
            ]),
        );

        assert_eq!(tables.voice_alternate_searches(), 0);
        assert!(!tables.has_precomputed_voice_alternate(10, 2));
        let alternates = tables.compute_voice_alternates(1);
        let searches = tables.voice_alternate_searches();
        assert!(searches > 0);
        assert!(!tables.has_precomputed_voice_alternate(10, 2));
        tables.install_voice_alternates(alternates);
        let expected = tables.lookup_avoiding_first_hop_with_metric(
            1,
            10,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &HashSet::new(),
            2,
        );

        assert_eq!(tables.precomputed_voice_alternate(10, 2), expected);
        assert_eq!(tables.precomputed_voice_alternate(11, 2), None);
        assert!(tables.has_precomputed_voice_alternate(11, 2));
        assert_eq!(tables.voice_alternate_searches(), searches);
    }

    #[test]
    fn deferred_voice_alternate_preserves_service_level_fallback() {
        let mut tables = RoutingTables::empty();
        let edge = EdgeCost {
            primary: 1,
            latency_us: 100,
        };
        tables.insert_table_with_adjacency(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::Reliable,
            HashMap::from([(
                10,
                RouteEntry {
                    next_hop: 2,
                    cost: 2,
                    latency_us: 200,
                },
            )]),
            HashMap::from([
                (1, vec![(2, edge), (3, edge)]),
                (2, vec![(10, edge)]),
                (3, vec![(10, edge)]),
                (10, vec![]),
            ]),
        );

        let expected = tables.lookup_avoiding_first_hop_with_metric(
            1,
            10,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &HashSet::new(),
            2,
        );
        let alternates = tables.compute_voice_alternates(1);
        tables.install_voice_alternates(alternates);

        assert_eq!(tables.precomputed_voice_alternate(10, 2), expected);
        assert_eq!(expected.expect("reliable fallback alternate").next_hop, 3);
    }

    #[test]
    fn deferred_voice_alternate_does_not_transit_disabled_nodes() {
        let mut tables = RoutingTables::empty();
        let edge = EdgeCost {
            primary: 1,
            latency_us: 100,
        };
        tables.insert_table_with_adjacency(
            RoutingMetric::ConversationalQuality,
            ServiceLevel::BestEffort,
            HashMap::from([
                (
                    4,
                    RouteEntry {
                        next_hop: 2,
                        cost: 2,
                        latency_us: 200,
                    },
                ),
                (
                    10,
                    RouteEntry {
                        next_hop: 2,
                        cost: 2,
                        latency_us: 200,
                    },
                ),
            ]),
            HashMap::from([
                (1, vec![(2, edge), (3, edge)]),
                (2, vec![(4, edge), (10, edge)]),
                (3, vec![(4, edge)]),
                (4, vec![(10, edge)]),
                (10, vec![]),
            ]),
        );
        tables.transit_disabled.insert(4);
        let alternates = tables.compute_voice_alternates(1);
        tables.install_voice_alternates(alternates);

        assert_eq!(
            tables
                .precomputed_voice_alternate(4, 2)
                .expect("disabled node remains a valid destination")
                .next_hop,
            3,
        );
        assert_eq!(tables.precomputed_voice_alternate(10, 2), None);
        assert!(tables.has_precomputed_voice_alternate(10, 2));
    }
}
