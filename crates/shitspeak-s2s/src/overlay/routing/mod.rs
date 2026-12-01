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
    voice_alternates: Arc<Mutex<HashMap<(NodeIdentifier, NodeIdentifier), Option<RouteEntry>>>>,
    #[cfg(test)]
    voice_alternate_searches: Arc<AtomicU64>,
    transit_disabled: HashSet<NodeIdentifier>,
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
            voice_alternates: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            voice_alternate_searches: Arc::new(AtomicU64::new(0)),
            transit_disabled: HashSet::new(),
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
                out.insert_table_with_adjacency(metric, level, table, adjacency);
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
                for destination in destinations {
                    let cache_key = (*destination, primary_hop);
                    if voice_alternates
                        .get(&cache_key)
                        .is_some_and(Option::is_some)
                    {
                        continue;
                    }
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
    ///   (Either is strictly better.)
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
        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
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
        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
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
        for key in Self::metric_lookup_keys(metric, level).iter().flatten() {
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
            if let Some(edges) = self
                .adjacency
                .get(key)
                .and_then(|adjacency| adjacency.get(&self_id))
            {
                first_hops.extend(edges.iter().filter_map(|(neighbor, _)| {
                    (!path_trace.contains(neighbor) && *neighbor != self_id).then_some(*neighbor)
                }));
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
        let adjacency = self.adjacency.get(key)?;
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
        let adjacency = self.adjacency.get(key)?;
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

    pub(crate) fn multicast_tree_edges_avoiding(
        &self,
        source: NodeIdentifier,
        dsts: &[NodeIdentifier],
        level: ServiceLevel,
        metric: RoutingMetric,
        excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    ) -> Vec<(NodeIdentifier, NodeIdentifier)> {
        let mut edges = HashSet::new();
        let Some(key) = Self::metric_lookup_keys(metric, level)
            .into_iter()
            .flatten()
            .find(|key| {
                self.adjacency
                    .get(key)
                    .is_some_and(|adjacency| !adjacency.is_empty())
            })
        else {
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
