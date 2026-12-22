//! Per-service-level shortest-path computation over the LSDB graph.
//!
//! For each `ServiceLevel`, we run a single-source Dijkstra from the
//! local node. The default cost functions and the per-edge admission
//! filter depend on the level:
//!
//! * `Reliable`: `rtt_us + cfg.reliable_throughput_penalty_us_kbps /
//!   max(throughput_kbps, 1)`. Edges whose `transports_mask` does not
//!   intersect `cfg.reliable_transports_mask` are dropped.
//! * `ReliableLowLatency`: `rtt_us + cfg.rll_jitter_weight * jitter_us`.
//!   Filtered against `cfg.rll_transports_mask`.
//! * `BestEffort`: `rtt_us`. Filtered against
//!   `cfg.best_effort_transports_mask`.
//!
//! Upper layers may request a different `RoutingMetric`; voice uses the
//! E-model-inspired conversational metric. Edges only count if BOTH
//! endpoints have non-tombstone LSAs. This matches LSDB-derived
//! membership: a peer is in the graph iff its LSA is current.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use shitspeak_core::NodeIdentifier;
use shitspeak_s2s_transport::{
    ServiceLevel, TransportKind, apply_packet_loss_penalty, conversational_effective_delay_us,
    conversational_impairment,
};

use super::super::config::{OverlayConfig, transport_bit};
use super::super::lsdb::{LinkAdvertised, LinkStateDb, LinkTransportAdvertised, LsaEntry};
use super::RoutingMetric;

pub(crate) const MIN_ROUTE_LOSS_EXCLUSION_SAMPLES: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    pub next_hop: NodeIdentifier,
    pub cost: u64,
    pub latency_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoutingGraph {
    active: HashSet<NodeIdentifier>,
    transit_disabled: HashSet<NodeIdentifier>,
    /// `links[origin]` = what `origin` observes about each of its neighbors.
    /// Each entry represents one directed edge: origin → link.neighbor, scored
    /// by origin's own measurements (RTT probes it sent, jitter/loss it
    /// received). The reverse edge B→A is stored separately under B's entry.
    links: HashMap<NodeIdentifier, Vec<LinkAdvertised>>,
}

impl RoutingGraph {
    pub(crate) fn from_lsdb(lsdb: &LinkStateDb) -> Self {
        lsdb.with_entries(|entries| Self::from_entries(entries.values()))
    }

    fn from_entries<'a>(entries: impl IntoIterator<Item = &'a LsaEntry>) -> Self {
        Self::from_entries_filtered(entries, |_| true)
    }

    pub(crate) fn from_entries_filtered<'a, F>(
        entries: impl IntoIterator<Item = &'a LsaEntry>,
        include_node: F,
    ) -> Self
    where
        F: Fn(NodeIdentifier) -> bool,
    {
        let mut active = HashSet::new();
        let mut transit_disabled = HashSet::new();
        let mut links = HashMap::new();

        for entry in entries {
            if entry.tombstone || !include_node(entry.origin) {
                continue;
            }
            active.insert(entry.origin);
            if entry.transit_disabled {
                transit_disabled.insert(entry.origin);
            }
            links.insert(
                entry.origin,
                entry
                    .links
                    .iter()
                    .filter(|link| include_node(link.neighbor))
                    .cloned()
                    .collect(),
            );
        }

        Self {
            active,
            transit_disabled,
            links,
        }
    }

    pub(crate) fn active_len(&self) -> usize {
        self.active.len()
    }

    pub(crate) fn is_active(&self, node: NodeIdentifier) -> bool {
        self.active.contains(&node)
    }

    pub(crate) fn active_nodes(&self) -> impl Iterator<Item = NodeIdentifier> + '_ {
        self.active.iter().copied()
    }

    pub(crate) fn links_by_origin(
        &self,
    ) -> impl Iterator<Item = (NodeIdentifier, &[LinkAdvertised])> + '_ {
        self.links
            .iter()
            .map(|(origin, links)| (*origin, links.as_slice()))
    }

    pub(crate) fn transit_disabled(&self, node: NodeIdentifier) -> bool {
        self.transit_disabled.contains(&node)
    }

    pub(crate) fn changed_origins(&self, next: &Self) -> HashSet<NodeIdentifier> {
        self.active
            .union(&next.active)
            .copied()
            .filter(|origin| {
                self.active.contains(origin) != next.active.contains(origin)
                    || self.transit_disabled.contains(origin)
                        != next.transit_disabled.contains(origin)
                    || self.links.get(origin) != next.links.get(origin)
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PathCost {
    pub(crate) primary: u64,
    pub(crate) latency_us: u64,
    pub(crate) hops: u32,
}

impl PathCost {
    pub(crate) const ZERO: Self = Self {
        primary: 0,
        latency_us: 0,
        hops: 0,
    };

    pub(crate) fn add(self, edge: EdgeCost) -> Self {
        Self {
            primary: self.primary.saturating_add(edge.primary),
            latency_us: self.latency_us.saturating_add(edge.latency_us),
            hops: self.hops.saturating_add(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EdgeCost {
    pub(crate) primary: u64,
    pub(crate) latency_us: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ShortestPathTree {
    pub(crate) dist: HashMap<NodeIdentifier, PathCost>,
    pub(crate) prev: HashMap<NodeIdentifier, NodeIdentifier>,
}

/// Compute the shortest-path table from `self_id` for `level`.
/// Returns a map `dst -> RouteEntry`. The local node itself is not
/// included.
pub fn compute(
    lsdb: &LinkStateDb,
    self_id: NodeIdentifier,
    level: ServiceLevel,
    cfg: &OverlayConfig,
) -> HashMap<NodeIdentifier, RouteEntry> {
    compute_with_metric(
        lsdb,
        self_id,
        level,
        RoutingMetric::default_for_level(level),
        cfg,
    )
}

/// Compute the shortest-path table with an explicit route-selection metric.
pub fn compute_with_metric(
    lsdb: &LinkStateDb,
    self_id: NodeIdentifier,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> HashMap<NodeIdentifier, RouteEntry> {
    let graph = RoutingGraph::from_lsdb(lsdb);
    compute_on_graph(&graph, self_id, level, metric, cfg)
}

pub(crate) fn compute_on_graph(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> HashMap<NodeIdentifier, RouteEntry> {
    let tree = shortest_path_tree(graph, self_id, level, metric, cfg);
    route_table_from_tree(&tree, self_id)
}

/// Cost units per conversational impairment point.
const VOICE_COST_UNITS_PER_POINT: u64 = 10_000;

/// Largest path latency a voice route may have when the fastest loss-eligible
/// path to the same destination takes `min_latency_us`:
/// `max(min * stretch_pct / 100, min + extra_delay)`. `None` when the cap is
/// off (`route_voice_max_stretch_pct` = 0).
pub(crate) fn voice_latency_cap_us(min_latency_us: u64, cfg: &OverlayConfig) -> Option<u64> {
    VoiceLatencyCap::from_config(cfg).map(|cap| cap.cap_us(min_latency_us))
}

/// The voice latency-stretch cap parameters, snapshotted from the config so a
/// routing snapshot carries them to the distribution-tree builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VoiceLatencyCap {
    stretch_pct: u32,
    extra_delay_ms: u32,
}

impl VoiceLatencyCap {
    /// `None` when the cap is off (`route_voice_max_stretch_pct` = 0).
    pub(crate) fn from_config(cfg: &OverlayConfig) -> Option<Self> {
        (cfg.route_voice_max_stretch_pct() != 0).then(|| Self {
            stretch_pct: cfg.route_voice_max_stretch_pct(),
            extra_delay_ms: cfg.route_voice_max_extra_delay_ms(),
        })
    }

    /// See `voice_latency_cap_us`.
    pub(crate) fn cap_us(self, min_latency_us: u64) -> u64 {
        let stretched = min_latency_us.saturating_mul(u64::from(self.stretch_pct)) / 100;
        let padded =
            min_latency_us.saturating_add(u64::from(self.extra_delay_ms).saturating_mul(1_000));
        stretched.max(padded)
    }
}

/// Cost a previous voice next hop may be worse than the new best route and
/// still be kept: the larger of `route_voice_switch_margin_points` and 5% of
/// the best cost. 0 when the hysteresis is off.
pub(crate) fn voice_switch_margin_cost(best_cost: u64, cfg: &OverlayConfig) -> u64 {
    let points = u64::from(cfg.route_voice_switch_margin_points());
    if points == 0 {
        return 0;
    }
    points
        .saturating_mul(VOICE_COST_UNITS_PER_POINT)
        .max(best_cost / 20)
}

/// Whether a previous next hop whose route now costs `old_cost` is kept
/// against a new best of `best_cost` (the difference is inclusive).
pub(crate) fn voice_keep_previous_hop(old_cost: u64, best_cost: u64, cfg: &OverlayConfig) -> bool {
    let margin = voice_switch_margin_cost(best_cost, cfg);
    margin > 0 && old_cost <= best_cost.saturating_add(margin)
}

/// Minimum-LATENCY tree over `adj` (the same filtered edges as the cost
/// table) minus the directed `excluded` edges. The returned tree is over the
/// latency-first view of the costs: `dist[n].primary` is the path latency and
/// `dist[n].latency_us` the path's primary cost (ties on latency go to the
/// cheaper path).
fn min_latency_tree_on(
    transit_disabled: &HashSet<NodeIdentifier>,
    self_id: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
) -> ShortestPathTree {
    // `PathCost` orders by `primary` first: swap the two fields so the
    // existing Dijkstra minimises latency and breaks ties on cost.
    let swapped: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>> = adj
        .iter()
        .map(|(origin, edges)| {
            let edges = edges
                .iter()
                .filter(|(neighbor, _)| !excluded.contains(&(*origin, *neighbor)))
                .map(|(neighbor, edge)| {
                    (
                        *neighbor,
                        EdgeCost {
                            primary: edge.latency_us,
                            latency_us: edge.primary,
                        },
                    )
                })
                .collect();
            (*origin, edges)
        })
        .collect();
    shortest_path_tree_with_transit(transit_disabled, self_id, &swapped)
}

/// Minimum-LATENCY routes over `adj` (the same filtered edges as the cost
/// table). `cost` of each entry is the path's primary cost along that
/// latency-optimal path (ties on latency go to the cheaper path).
pub(crate) fn min_latency_routes_on(
    transit_disabled: &HashSet<NodeIdentifier>,
    self_id: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
) -> HashMap<NodeIdentifier, RouteEntry> {
    let tree = min_latency_tree_on(transit_disabled, self_id, adj, &HashSet::new());
    route_table_from_tree(&tree, self_id)
        .into_iter()
        .map(|(dst, route)| {
            (
                dst,
                RouteEntry {
                    next_hop: route.next_hop,
                    cost: route.latency_us,
                    latency_us: route.cost,
                },
            )
        })
        .collect()
}

/// Cheapest paths from `self_id` that leave through one fixed first hop (the
/// path-aware "via first hop" lookup for every destination at once).
struct ViaFirstHop {
    dist: HashMap<NodeIdentifier, PathCost>,
    prev: HashMap<NodeIdentifier, NodeIdentifier>,
}

/// Lazily computed [`ViaFirstHop`] searches of one adjacency, one per first
/// hop of `self_id`, with the same rules as `RoutingTables`' via-first-hop
/// lookup (never back through `self_id`, no transit through disabled nodes)
/// plus the directed `excluded` edges.
struct FirstHopSearches<'a> {
    transit_disabled: &'a HashSet<NodeIdentifier>,
    adj: &'a HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    excluded: &'a HashSet<(NodeIdentifier, NodeIdentifier)>,
    self_id: NodeIdentifier,
    first_hops: Vec<NodeIdentifier>,
    searches: HashMap<NodeIdentifier, Option<ViaFirstHop>>,
}

impl<'a> FirstHopSearches<'a> {
    fn new(
        transit_disabled: &'a HashSet<NodeIdentifier>,
        adj: &'a HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
        excluded: &'a HashSet<(NodeIdentifier, NodeIdentifier)>,
        self_id: NodeIdentifier,
    ) -> Self {
        let mut first_hops: Vec<_> = adj
            .get(&self_id)
            .into_iter()
            .flatten()
            .map(|(neighbor, _)| *neighbor)
            .filter(|neighbor| *neighbor != self_id)
            .collect();
        first_hops.sort_unstable();
        first_hops.dedup();
        Self {
            transit_disabled,
            adj,
            excluded,
            self_id,
            first_hops,
            searches: HashMap::new(),
        }
    }

    fn search(&mut self, first_hop: NodeIdentifier) -> Option<&ViaFirstHop> {
        if !self.searches.contains_key(&first_hop) {
            let search = self.run(first_hop);
            self.searches.insert(first_hop, search);
        }
        self.searches.get(&first_hop).and_then(Option::as_ref)
    }

    fn run(&self, first_hop: NodeIdentifier) -> Option<ViaFirstHop> {
        if self.excluded.contains(&(self.self_id, first_hop)) {
            return None;
        }
        let first_edge = self
            .adj
            .get(&self.self_id)?
            .iter()
            .filter(|(neighbor, _)| *neighbor == first_hop)
            .map(|(_, edge)| *edge)
            .min()?;
        let first_cost = PathCost::ZERO.add(first_edge);
        let mut dist = HashMap::from([(first_hop, first_cost)]);
        let mut prev = HashMap::from([(first_hop, self.self_id)]);
        let mut heap = BinaryHeap::from([Reverse((first_cost, first_hop))]);
        while let Some(Reverse((cost, node))) = heap.pop() {
            if dist.get(&node).is_some_and(|known| cost > *known) {
                continue;
            }
            if self.transit_disabled.contains(&node) {
                continue;
            }
            let Some(edges) = self.adj.get(&node) else {
                continue;
            };
            for (neighbor, edge) in edges {
                if *neighbor == self.self_id || self.excluded.contains(&(node, *neighbor)) {
                    continue;
                }
                let next = cost.add(*edge);
                if dist.get(neighbor).is_none_or(|known| next < *known) {
                    dist.insert(*neighbor, next);
                    prev.insert(*neighbor, node);
                    heap.push(Reverse((next, *neighbor)));
                }
            }
        }
        Some(ViaFirstHop { dist, prev })
    }

    /// The cheapest per-first-hop route to `dst` whose latency is at most
    /// `cap_us`, as `(first hop, path cost)`. Ties go to the lower node id.
    fn cheapest_within(
        &mut self,
        dst: NodeIdentifier,
        cap_us: u64,
    ) -> Option<(NodeIdentifier, PathCost)> {
        let mut best: Option<(NodeIdentifier, PathCost)> = None;
        for first_hop in self.first_hops.clone() {
            let Some(cost) = self
                .search(first_hop)
                .and_then(|search| search.dist.get(&dst).copied())
            else {
                continue;
            };
            if cost.latency_us <= cap_us && best.is_none_or(|(_, known)| cost < known) {
                best = Some((first_hop, cost));
            }
        }
        best
    }
}

/// Latency-stretch cap of the BestEffort/ConversationalQuality table: a route
/// whose path latency exceeds `voice_latency_cap_us` of the minimum-latency
/// path to the same destination is replaced by the CHEAPEST route within the
/// cap: the cheapest of the per-first-hop routes (the path-aware via-first-hop
/// lookups) whose latency is within it, or the minimum-latency route itself
/// when that is cheaper (it is always within the cap). All over the same
/// filtered adjacency, so loss exclusion and the congestion preference still
/// hold. The destination set never changes.
pub(crate) fn apply_voice_latency_cap(
    table: &mut HashMap<NodeIdentifier, RouteEntry>,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    transit_disabled: &HashSet<NodeIdentifier>,
    self_id: NodeIdentifier,
    cfg: &OverlayConfig,
) {
    let Some(cap) = VoiceLatencyCap::from_config(cfg) else {
        return;
    };
    if table.is_empty() {
        return;
    }
    let fastest = min_latency_routes_on(transit_disabled, self_id, adj);
    let no_exclusions = HashSet::new();
    let mut searches: Option<FirstHopSearches<'_>> = None;
    for (dst, route) in table.iter_mut() {
        let Some(fastest) = fastest.get(dst) else {
            continue;
        };
        let cap_us = cap.cap_us(fastest.latency_us);
        if route.latency_us <= cap_us {
            continue;
        }
        let searches = searches.get_or_insert_with(|| {
            FirstHopSearches::new(transit_disabled, adj, &no_exclusions, self_id)
        });
        *route = match searches.cheapest_within(*dst, cap_us) {
            Some((next_hop, cost)) if cost.primary < fastest.cost => RouteEntry {
                next_hop,
                cost: cost.primary,
                latency_us: cost.latency_us,
            },
            _ => *fastest,
        };
    }
}

/// Cost of the tree path from `source` to `dst` given the tree's `parent` map
/// (each edge priced at its cheapest parallel entry of `adj`), or `None` when
/// the chain does not lead to `source`.
pub(crate) fn tree_path_cost(
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    parent: &HashMap<NodeIdentifier, NodeIdentifier>,
    source: NodeIdentifier,
    dst: NodeIdentifier,
) -> Option<PathCost> {
    let mut cost = PathCost::ZERO;
    let mut node = dst;
    for _ in 0..=parent.len() {
        if node == source {
            return Some(cost);
        }
        let from = *parent.get(&node)?;
        let edge = adj
            .get(&from)?
            .iter()
            .filter(|(neighbor, _)| *neighbor == node)
            .map(|(_, edge)| *edge)
            .min()?;
        cost = cost.add(edge);
        node = from;
    }
    None
}

/// Whether the `parent`-chain path of `dst` is slower than `cap_us`, or does
/// not lead to `source` over `adj` at all.
fn tree_path_violates_cap(
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    parent: &HashMap<NodeIdentifier, NodeIdentifier>,
    source: NodeIdentifier,
    dst: NodeIdentifier,
    cap_us: u64,
) -> bool {
    tree_path_cost(adj, parent, source, dst).is_none_or(|cost| cost.latency_us > cap_us)
}

/// Whether the source-rooted distribution tree made of `edges` (parent, child)
/// has a path to any of `recipients` slower than the voice latency-stretch
/// `cap` of that recipient's minimum-latency path. The baseline (minimum
/// latency over `adj` minus `excluded`) and the per-recipient cap are exactly
/// those of `voice_capped_tree_parents`, so a tree it returns never violates.
/// Recipients without a minimum-latency path are ignored.
pub(crate) fn voice_tree_violates_cap(
    transit_disabled: &HashSet<NodeIdentifier>,
    source: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    recipients: &[NodeIdentifier],
    cap: VoiceLatencyCap,
    edges: &[(NodeIdentifier, NodeIdentifier)],
) -> bool {
    let fastest = min_latency_tree_on(transit_disabled, source, adj, excluded);
    let parent: HashMap<_, _> = edges.iter().map(|(from, to)| (*to, *from)).collect();
    recipients.iter().copied().any(|dst| {
        dst != source
            && fastest.dist.get(&dst).is_some_and(|fastest| {
                tree_path_violates_cap(adj, &parent, source, dst, cap.cap_us(fastest.primary))
            })
    })
}

/// Shortest routes from `from` over `adj` (same rules as the cost table: no
/// transit through disabled nodes), as if `from` were the local node.
pub(crate) fn routes_from_on(
    transit_disabled: &HashSet<NodeIdentifier>,
    from: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
) -> HashMap<NodeIdentifier, RouteEntry> {
    route_table_from_tree(
        &shortest_path_tree_with_transit(transit_disabled, from, adj),
        from,
    )
}

/// Applies the voice latency-stretch cap to a source-rooted distribution
/// tree. `parent` is the cost-optimal tree (child -> parent, as built by the
/// shortest-path search over `adj` minus `excluded`). A recipient whose tree
/// path is slower than `cap` of its minimum-latency path is re-routed over
/// the route the unicast table would pick (`apply_voice_latency_cap`: the
/// cheapest route within the cap, else the minimum-latency route), by
/// re-parenting the nodes of that path. Re-parenting can move other
/// recipients' paths, so the check repeats (at most one round per recipient);
/// if the tree still does not settle, the whole tree falls back to the
/// minimum-latency tree, which meets the cap everywhere. The result is always
/// a valid tree over the same reachable set; it is `parent` unchanged when
/// every recipient is already within the cap.
pub(crate) fn voice_capped_tree_parents(
    transit_disabled: &HashSet<NodeIdentifier>,
    source: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
    excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>,
    dsts: &[NodeIdentifier],
    cap: VoiceLatencyCap,
    mut parent: HashMap<NodeIdentifier, NodeIdentifier>,
) -> HashMap<NodeIdentifier, NodeIdentifier> {
    let fastest = min_latency_tree_on(transit_disabled, source, adj, excluded);
    let mut recipients: Vec<_> = dsts
        .iter()
        .copied()
        .filter(|dst| *dst != source && fastest.dist.contains_key(dst))
        .collect();
    recipients.sort_unstable();
    recipients.dedup();
    let cap_us = |dst: NodeIdentifier| cap.cap_us(fastest.dist[&dst].primary);
    let mut searches = FirstHopSearches::new(transit_disabled, adj, excluded, source);
    for _ in 0..=recipients.len() {
        let violators: Vec<_> = recipients
            .iter()
            .copied()
            .filter(|dst| tree_path_violates_cap(adj, &parent, source, *dst, cap_us(*dst)))
            .collect();
        if violators.is_empty() {
            return parent;
        }
        for dst in violators {
            let fastest_cost = fastest.dist[&dst].latency_us;
            let chosen = searches
                .cheapest_within(dst, cap_us(dst))
                .filter(|(_, cost)| cost.primary < fastest_cost);
            let path_prev = match chosen {
                Some((first_hop, _)) => {
                    let Some(search) = searches.search(first_hop) else {
                        continue;
                    };
                    &search.prev
                }
                None => &fastest.prev,
            };
            let mut node = dst;
            for _ in 0..=path_prev.len() {
                let Some(from) = path_prev.get(&node).copied() else {
                    break;
                };
                parent.insert(node, from);
                if from == source {
                    break;
                }
                node = from;
            }
        }
    }
    fastest.prev
}

/// Bit of `LinkAdvertised::excluded_levels` for `level`.
pub(crate) const fn level_bit(level: ServiceLevel) -> u32 {
    match level {
        ServiceLevel::Reliable => 1,
        ServiceLevel::ReliableLowLatency => 2,
        ServiceLevel::BestEffort => 4,
    }
}

/// Loss evidence `(loss_ppm, loss_sample_count)` that `link` presents to the
/// default metric of `level`; the origin quarantine latch observes this.
pub(crate) fn level_loss_inputs(
    link: &LinkAdvertised,
    level: ServiceLevel,
    cfg: &OverlayConfig,
) -> (u32, u64) {
    let inputs = edge_metric_inputs(link, level, RoutingMetric::default_for_level(level), cfg);
    (inputs.loss_ppm, inputs.loss_sample_count)
}

/// Which edges `adjacency_with_filter` keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgeFilter {
    /// The level's filtered table: loss exclusion (hard) and, when honoured,
    /// the congestion bit.
    Strict,
    /// Last-resort Reliable/RLL graph: only the legacy single loss bar.
    Degraded,
    /// `Strict` with the congestion bit ignored (loss exclusion stays hard).
    /// Costs still carry the queue-delay penalty.
    IgnoreCongestion,
}

/// Whether the edge is dropped for `level`: the origin latched the level in
/// `excluded_levels`, or the evidence is confident and at or over the level's
/// enter threshold, or (`congestion_excludes`) the origin advertises the level
/// as congested.
fn link_excluded_with_inputs(
    link: &LinkAdvertised,
    level: ServiceLevel,
    inputs: EdgeMetricInputs,
    cfg: &OverlayConfig,
    congestion_excludes: bool,
) -> bool {
    link.excluded_levels & level_bit(level) != 0
        || (congestion_excludes
            && cfg.route_congestion_honor()
            && link.load.congested_levels() & level_bit(level) != 0)
        || has_confident_excessive_loss(
            inputs.loss_ppm,
            inputs.loss_sample_count,
            cfg.route_exclusion_loss_ppm(level),
        )
}

/// Last-resort edge filter of the degraded table: only the legacy single bar
/// (`max_route_packet_loss_ppm`). A link whose origin latched any level
/// advertises loss floored at that bar, which hides its real loss, so its
/// loss is not checked here.
fn link_excluded_degraded(
    link: &LinkAdvertised,
    inputs: EdgeMetricInputs,
    cfg: &OverlayConfig,
) -> bool {
    link.excluded_levels == 0
        && has_confident_excessive_loss(
            inputs.loss_ppm,
            inputs.loss_sample_count,
            cfg.max_route_packet_loss_ppm(),
        )
}

pub(crate) fn adjacency_for(
    graph: &RoutingGraph,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>> {
    adjacency_with_filter(graph, level, metric, cfg, EdgeFilter::Strict)
}

/// BestEffort routes recovered for destinations the filtered BestEffort
/// `table` lacks only because of the congestion bit.
pub(crate) struct CongestionRescue {
    /// Routes for the rescued destinations only.
    pub(crate) routes: HashMap<NodeIdentifier, RouteEntry>,
    /// BestEffort adjacency with the congestion bit ignored; path-aware
    /// lookups of a rescued destination search it.
    pub(crate) adjacency: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
}

/// Congestion is a preference, loss exclusion is hard. A destination missing
/// from the BestEffort `table` that a graph with the congestion bit ignored
/// reaches (loss exclusion and origin latches still enforced) gets a BestEffort
/// route over that graph; destinations the table already has are untouched, so
/// a clean alternative always wins. Returns `None` when there is nothing to
/// rescue, in particular with `route_congestion_honor` off (the table already
/// ignores congestion).
pub(crate) fn best_effort_congestion_rescue_on_graph(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
    table: &HashMap<NodeIdentifier, RouteEntry>,
) -> Option<CongestionRescue> {
    let level = ServiceLevel::BestEffort;
    if !cfg.route_congestion_honor()
        || graph
            .active_nodes()
            .all(|node| node == self_id || table.contains_key(&node))
        || !graph.links_by_origin().any(|(_, links)| {
            links
                .iter()
                .any(|link| link.load.congested_levels() & level_bit(level) != 0)
        })
    {
        return None;
    }
    let adjacency = adjacency_with_filter(graph, level, metric, cfg, EdgeFilter::IgnoreCongestion);
    let tree = shortest_path_tree_on(graph, self_id, &adjacency);
    let routes: HashMap<NodeIdentifier, RouteEntry> = route_table_from_tree(&tree, self_id)
        .into_iter()
        .filter(|(dst, _)| !table.contains_key(dst))
        .collect();
    if routes.is_empty() {
        return None;
    }
    Some(CongestionRescue { routes, adjacency })
}

/// Last-resort routes for the destinations `table` (the filtered table of
/// `level` and `metric`) cannot reach. Only Reliable and ReliableLowLatency
/// have them: when every path to a destination is excluded at the level, the
/// routed reliable/replication traffic still flows at degraded cost over the
/// legacy-cap graph. BestEffort never does, so voice does not silently ride
/// an excluded link.
pub(crate) fn degraded_fallback_on_graph(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
    table: &HashMap<NodeIdentifier, RouteEntry>,
) -> HashMap<NodeIdentifier, RouteEntry> {
    if level == ServiceLevel::BestEffort
        || graph
            .active_nodes()
            .all(|node| node == self_id || table.contains_key(&node))
    {
        return HashMap::new();
    }
    let adj = adjacency_with_filter(graph, level, metric, cfg, EdgeFilter::Degraded);
    let tree = shortest_path_tree_on(graph, self_id, &adj);
    route_table_from_tree(&tree, self_id)
        .into_iter()
        .filter(|(dst, _)| !table.contains_key(dst))
        .collect()
}

/// Destinations the BestEffort `table` lacks only because every BestEffort
/// path is loss-excluded (loss exclusion or origin latch). The congestion bit
/// is a preference and never lands here: pass the table already merged with
/// `best_effort_congestion_rescue_on_graph`. They are reachable over
/// BestEffort-capable edges when the exclusions are ignored. A destination with no BestEffort-capable path at all (no
/// datagram-capable transport on some edge of every path) is not included:
/// that structural absence is what the Reliable/RLL lookup fallback is for.
pub(crate) fn best_effort_excluded_on_graph(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    cfg: &OverlayConfig,
    table: &HashMap<NodeIdentifier, RouteEntry>,
) -> HashSet<NodeIdentifier> {
    if graph
        .active_nodes()
        .all(|node| node == self_id || table.contains_key(&node))
    {
        return HashSet::new();
    }
    let mask = cfg.best_effort_transports_mask();
    let mut seen = HashSet::from([self_id]);
    let mut stack = vec![self_id];
    while let Some(node) = stack.pop() {
        if node != self_id && graph.transit_disabled.contains(&node) {
            continue;
        }
        let Some(links) = graph.links.get(&node) else {
            continue;
        };
        for link in links {
            if link.transports_mask & mask != 0
                && graph.is_active(link.neighbor)
                && seen.insert(link.neighbor)
            {
                stack.push(link.neighbor);
            }
        }
    }
    seen.into_iter()
        .filter(|node| *node != self_id && !table.contains_key(node))
        .collect()
}

fn adjacency_with_filter(
    graph: &RoutingGraph,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
    filter: EdgeFilter,
) -> HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>> {
    let mask = match level {
        ServiceLevel::Reliable => cfg.reliable_transports_mask(),
        ServiceLevel::ReliableLowLatency => cfg.rll_transports_mask(),
        ServiceLevel::BestEffort => cfg.best_effort_transports_mask(),
    };

    let mut adj: HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>> = HashMap::new();
    for (origin, links) in graph.links_by_origin() {
        let mut edges = Vec::new();
        for link in links {
            let metric_inputs = edge_metric_inputs(link, level, metric, cfg);
            let excluded = match filter {
                EdgeFilter::Degraded => link_excluded_degraded(link, metric_inputs, cfg),
                EdgeFilter::Strict => {
                    link_excluded_with_inputs(link, level, metric_inputs, cfg, true)
                }
                EdgeFilter::IgnoreCongestion => {
                    link_excluded_with_inputs(link, level, metric_inputs, cfg, false)
                }
            };
            if !graph.is_active(link.neighbor) || link.transports_mask & mask == 0 || excluded {
                continue;
            }
            let cost = compute_cost(link, metric, cfg, metric_inputs);
            edges.push((link.neighbor, cost));
        }
        adj.insert(origin, edges);
    }
    adj
}

pub(crate) fn shortest_path_tree(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> ShortestPathTree {
    let adj = adjacency_for(graph, level, metric, cfg);
    shortest_path_tree_on(graph, self_id, &adj)
}

fn shortest_path_tree_on(
    graph: &RoutingGraph,
    self_id: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
) -> ShortestPathTree {
    shortest_path_tree_with_transit(&graph.transit_disabled, self_id, adj)
}

fn shortest_path_tree_with_transit(
    transit_disabled: &HashSet<NodeIdentifier>,
    self_id: NodeIdentifier,
    adj: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
) -> ShortestPathTree {
    // Dijkstra from self_id.
    let mut dist: HashMap<NodeIdentifier, PathCost> = HashMap::new();
    let mut prev: HashMap<NodeIdentifier, NodeIdentifier> = HashMap::new();
    let mut heap: BinaryHeap<Reverse<(PathCost, NodeIdentifier)>> = BinaryHeap::new();
    dist.insert(self_id, PathCost::ZERO);
    heap.push(Reverse((PathCost::ZERO, self_id)));

    while let Some(Reverse((d, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|known| d > *known) {
            continue;
        }
        if u != self_id && transit_disabled.contains(&u) {
            continue;
        }
        let Some(neighbors) = adj.get(&u) else {
            continue;
        };
        for (v, w) in neighbors {
            let nd = d.add(*w);
            if dist.get(v).map_or(true, |known| nd < *known) {
                dist.insert(*v, nd);
                prev.insert(*v, u);
                heap.push(Reverse((nd, *v)));
            }
        }
    }

    ShortestPathTree { dist, prev }
}

pub(crate) fn route_table_from_tree(
    tree: &ShortestPathTree,
    self_id: NodeIdentifier,
) -> HashMap<NodeIdentifier, RouteEntry> {
    // Walk back to find the next hop for every destination.
    let mut out = HashMap::new();
    for (dst, cost) in &tree.dist {
        let dst = *dst;
        if dst == self_id {
            continue;
        }
        // Trace back to the immediate successor of `self_id`.
        let mut cur = dst;
        loop {
            match tree.prev.get(&cur) {
                Some(p) if *p == self_id => {
                    out.insert(
                        dst,
                        RouteEntry {
                            next_hop: cur,
                            cost: cost.primary,
                            latency_us: cost.latency_us,
                        },
                    );
                    break;
                }
                Some(p) => cur = *p,
                None => break,
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
struct EdgeMetricInputs {
    rtt_us: u64,
    jitter_us: u64,
    loss_ppm: u32,
    loss_sample_count: u64,
}

fn edge_metric_inputs(
    link: &LinkAdvertised,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> EdgeMetricInputs {
    let mut inputs = edge_metric_inputs_base(link, level, metric, cfg);
    if cfg.route_congestion_honor() {
        // `conversational_effective_delay_us` uses rtt / 2, so adding twice the
        // datagram queue delay to the rtt adds the delay once, one way.
        let queue_delay_us = match (metric, level) {
            (RoutingMetric::BestEffortCost, _)
            | (RoutingMetric::ConversationalQuality, ServiceLevel::BestEffort) => {
                link.load.datagram_queue_delay_us().saturating_mul(2)
            }
            _ => link.load.stream_queue_delay_us(),
        };
        inputs.rtt_us = inputs.rtt_us.saturating_add(queue_delay_us);
    }
    inputs
}

fn edge_metric_inputs_base(
    link: &LinkAdvertised,
    level: ServiceLevel,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> EdgeMetricInputs {
    match metric {
        RoutingMetric::ReliableCost => {
            // TCP first. It yields to the best viable KCP/QUIC metric only
            // when TCP is confidently over the Reliable exclusion threshold.
            let tcp = transport_metric(link, TransportKind::Tcp);
            if let Some(tcp) = tcp
                && !has_confident_excessive_loss(
                    tcp.loss_ppm(),
                    tcp.loss_sample_count(),
                    cfg.route_exclusion_loss_ppm(ServiceLevel::Reliable),
                )
            {
                return edge_metric_inputs_from_transport(link, tcp);
            }
            if let Some(candidate) = best_viable_reliable_udp_metric(link, metric, cfg) {
                return edge_metric_inputs_from_transport(link, candidate);
            }
            if let Some(tcp) = tcp {
                // Over the threshold with no viable alternative: it is excluded.
                return edge_metric_inputs_from_transport(link, tcp);
            }
        }
        RoutingMetric::ReliableLowLatencyCost => {
            if let Some(candidate) = best_viable_reliable_udp_metric(link, metric, cfg) {
                return edge_metric_inputs_from_transport(link, candidate);
            }
            if let Some(tcp) = transport_metric(link, TransportKind::Tcp)
                && tcp.rtt_us() > 0
            {
                return edge_metric_inputs_from_transport(link, tcp);
            }
        }
        RoutingMetric::BestEffortCost | RoutingMetric::ConversationalQuality => {
            if level == ServiceLevel::BestEffort {
                // Best-effort traffic (including voice) rides the *datagram
                // lane*, so prefer the advertised active-lane loss when the
                // advertiser emits it. This is authoritative where it exists:
                // the legacy per-transport loss is a minimum over transports
                // and can hide datagram loss behind reliable streams. Fall back
                // to the UDP transport metric for legacy advertisers.
                if link.datagram_loss_sample_count > 0 || link.datagram_loss_ppm > 0 {
                    // The datagram lane's own RTT/jitter win over the link
                    // minimum across transports, which hides a collapsed
                    // lane. Zero means the advertiser predates the field.
                    return EdgeMetricInputs {
                        rtt_us: if link.datagram_rtt_us > 0 {
                            link.datagram_rtt_us
                        } else {
                            link.rtt_us
                        },
                        jitter_us: if link.datagram_jitter_us > 0 {
                            link.datagram_jitter_us
                        } else {
                            link.jitter_us
                        },
                        loss_ppm: link.datagram_loss_ppm,
                        loss_sample_count: link.datagram_loss_sample_count,
                    };
                }
                if let Some(udp) = transport_metric(link, TransportKind::Udp) {
                    return edge_metric_inputs_from_transport(link, udp);
                }
            } else if metric == RoutingMetric::ConversationalQuality {
                if let Some(candidate) = best_viable_reliable_udp_metric(link, metric, cfg) {
                    return edge_metric_inputs_from_transport(link, candidate);
                }
            }
        }
    }
    EdgeMetricInputs {
        rtt_us: link.rtt_us,
        jitter_us: link.jitter_us,
        loss_ppm: link.loss_ppm,
        loss_sample_count: link.loss_sample_count,
    }
}

fn transport_metric(
    link: &LinkAdvertised,
    transport: TransportKind,
) -> Option<&LinkTransportAdvertised> {
    link.transport_metrics
        .iter()
        .find(|metric| metric.transport() == transport)
}

fn edge_metric_inputs_from_transport(
    link: &LinkAdvertised,
    metric: &LinkTransportAdvertised,
) -> EdgeMetricInputs {
    EdgeMetricInputs {
        rtt_us: if metric.rtt_us() > 0 {
            metric.rtt_us()
        } else {
            link.rtt_us
        },
        jitter_us: metric.jitter_us(),
        loss_ppm: metric.loss_ppm(),
        loss_sample_count: metric.loss_sample_count(),
    }
}

fn best_viable_reliable_udp_metric<'a>(
    link: &'a LinkAdvertised,
    routing_metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> Option<&'a LinkTransportAdvertised> {
    link.transport_metrics
        .iter()
        .filter(|metric| matches!(metric.transport(), TransportKind::Kcp | TransportKind::Quic))
        .filter(|metric| link.transports_mask & transport_bit(metric.transport()) != 0)
        .filter(|metric| reliable_udp_metric_is_viable(link, metric, cfg))
        .min_by_key(|metric| transport_metric_cost(link, metric, routing_metric, cfg))
}

fn reliable_udp_metric_is_viable(
    link: &LinkAdvertised,
    metric: &LinkTransportAdvertised,
    cfg: &OverlayConfig,
) -> bool {
    let policy = cfg.transport_routing_policy();
    if metric.loss_sample_count() < policy.udp_family_min_samples() {
        return false;
    }
    if metric.loss_ppm() >= policy.udp_family_block_loss_ppm() {
        return false;
    }

    let tcp_loss = transport_metric(link, TransportKind::Tcp)
        .filter(|tcp| tcp.loss_sample_count() >= policy.udp_family_min_samples())
        .map(|tcp| tcp.loss_ppm())
        .or_else(|| {
            (link.loss_sample_count >= policy.udp_family_min_samples()).then_some(link.loss_ppm)
        });
    !tcp_loss.is_some_and(|tcp_loss| {
        metric.loss_ppm() >= tcp_loss.saturating_add(policy.udp_family_loss_excess_over_tcp_ppm())
    })
}

fn transport_metric_cost(
    link: &LinkAdvertised,
    metric: &LinkTransportAdvertised,
    routing_metric: RoutingMetric,
    cfg: &OverlayConfig,
) -> u64 {
    let inputs = edge_metric_inputs_from_transport(link, metric);
    compute_cost(link, routing_metric, cfg, inputs).primary
}

fn has_confident_excessive_loss(loss_ppm: u32, loss_sample_count: u64, max_loss_ppm: u32) -> bool {
    route_loss_is_confident(loss_sample_count) && loss_ppm >= max_loss_ppm
}

/// Maximum impairment (R-points, before the x10_000 cost scaling) that a fully
/// saturated link adds to the conversational metric.
const VOICE_UTILIZATION_MAX_IMPAIRMENT: f64 = 8.0;

/// How far past the capacity knee the link's measured utilization is, in
/// `[0, 1]`. 0 when the capacity term is off, when the origin has no delivery
/// estimate for the link, or at or below the knee: idle and unmeasured links
/// are never penalised.
fn utilization_excess(link: &LinkAdvertised, cfg: &OverlayConfig) -> f64 {
    if !cfg.route_capacity_enabled()
        || link.load.delivery_rate_bps() == 0
        || link.load.utilization_ppm() == 0
    {
        return 0.0;
    }
    let u = f64::from(link.load.utilization_ppm().min(1_000_000));
    let knee = f64::from(cfg.route_capacity_knee_ppm());
    if u <= knee {
        return 0.0;
    }
    ((u - knee) / (1_000_000.0 - knee)).clamp(0.0, 1.0)
}

fn compute_cost(
    link: &LinkAdvertised,
    metric: RoutingMetric,
    cfg: &OverlayConfig,
    metric_inputs: EdgeMetricInputs,
) -> EdgeCost {
    let route_throughput_bps =
        confidence_weighted_throughput_bps(link.observed_sent_bps, link.throughput_confidence_ppm);
    let utilization = utilization_excess(link, cfg);
    let mut primary = match metric {
        RoutingMetric::ReliableCost => compute_reliable_cost(
            metric_inputs.rtt_us,
            route_throughput_bps,
            metric_inputs.loss_ppm,
            cfg,
        ),
        RoutingMetric::ReliableLowLatencyCost => compute_reliable_low_latency_cost(
            metric_inputs.rtt_us,
            metric_inputs.jitter_us,
            metric_inputs.loss_ppm,
            cfg,
        ),
        RoutingMetric::BestEffortCost => {
            apply_packet_loss_penalty(metric_inputs.rtt_us.max(1) as f64, metric_inputs.loss_ppm)
                .ceil() as u64
        }
        RoutingMetric::ConversationalQuality => {
            // The link's own sent rate measures usage, not capacity: an idle
            // link must not pay the E-model's low-throughput impairment and
            // lose to a busier one. Capacity is the utilisation term below.
            // `INFINITY` is above the E-model reference throughput, so it
            // adds no impairment; the switch restores the legacy cost.
            let throughput_bps = if cfg.route_voice_usage_throughput_term_enabled() {
                route_throughput_bps as f64
            } else {
                f64::INFINITY
            };
            // The per-edge penalty is part of the edge cost, so every
            // consumer (unicast table, tree, hysteresis, tree path cost)
            // sees the same preference for fewer hops.
            ((conversational_impairment(
                metric_inputs.rtt_us as f64,
                metric_inputs.jitter_us as f64,
                throughput_bps,
                metric_inputs.loss_ppm,
            ) + VOICE_UTILIZATION_MAX_IMPAIRMENT * utilization * utilization
                + cfg.route_voice_hop_penalty_points())
                * VOICE_COST_UNITS_PER_POINT as f64)
                .ceil()
                .max(1.0) as u64
        }
    };
    // Capacity term: a measured, near-saturated link costs more for the
    // stream levels. Zero without an estimate or below the knee, so the cost
    // is then exactly what it was without this term. BestEffortCost ignores it.
    if utilization > 0.0
        && matches!(
            metric,
            RoutingMetric::ReliableCost | RoutingMetric::ReliableLowLatencyCost
        )
    {
        let factor = 1.0 + (cfg.route_capacity_max_factor() - 1.0) * utilization * utilization;
        primary = (primary as f64 * factor).ceil() as u64;
    }
    let latency_us = match metric {
        RoutingMetric::ReliableCost
        | RoutingMetric::ReliableLowLatencyCost
        | RoutingMetric::BestEffortCost => metric_inputs.rtt_us.max(1),
        RoutingMetric::ConversationalQuality => conversational_effective_delay_us(
            metric_inputs.rtt_us as f64,
            metric_inputs.jitter_us as f64,
        )
        .max(1),
    };
    EdgeCost {
        primary: primary.max(1),
        latency_us,
    }
}

fn confidence_weighted_throughput_bps(observed_sent_bps: u64, confidence_ppm: u32) -> u64 {
    if observed_sent_bps == 0 {
        return 0;
    }
    let confidence = u64::from(confidence_ppm.min(1_000_000));
    observed_sent_bps
        .saturating_mul(confidence)
        .saturating_div(1_000_000)
}

fn route_loss_is_confident(loss_sample_count: u64) -> bool {
    loss_sample_count >= MIN_ROUTE_LOSS_EXCLUSION_SAMPLES
}

fn compute_reliable_low_latency_cost(
    rtt_us: u64,
    jitter_us: u64,
    loss_ppm: u32,
    cfg: &OverlayConfig,
) -> u64 {
    let weighted_jitter = (cfg.rll_jitter_weight() * jitter_us as f64) as u64;
    apply_packet_loss_penalty((rtt_us + weighted_jitter).max(1) as f64, loss_ppm).ceil() as u64
}

fn compute_reliable_cost(
    rtt_us: u64,
    throughput_bps: u64,
    loss_ppm: u32,
    cfg: &OverlayConfig,
) -> u64 {
    let throughput_kbps = (throughput_bps as f64 / 1024.0).max(1.0);
    let penalty = (cfg.reliable_throughput_penalty_us_kbps() / throughput_kbps) as u64;
    apply_packet_loss_penalty((rtt_us + penalty).max(1) as f64, loss_ppm).ceil() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use super::super::super::config::transport_bit;
    use super::super::super::lsdb::{
        ApplicationServices, LinkLoad, LinkTransportAdvertised, LsaEntry, LsaFloor,
        ReplicationServices,
    };
    use shitspeak_s2s_transport::{TransportKind, TransportRoutingPolicy};

    fn cfg() -> OverlayConfig {
        OverlayConfig::new(vec![])
    }

    fn entry(
        origin: NodeIdentifier,
        boot: u64,
        seq: u64,
        links: Vec<(NodeIdentifier, u64, u64, u64)>,
    ) -> LsaEntry {
        entry_with_loss(
            origin,
            boot,
            seq,
            links
                .into_iter()
                .map(|(n, rtt, jitter, tput)| (n, rtt, jitter, tput, 0))
                .collect(),
        )
    }

    fn entry_with_loss(
        origin: NodeIdentifier,
        boot: u64,
        seq: u64,
        links: Vec<(NodeIdentifier, u64, u64, u64, u32)>,
    ) -> LsaEntry {
        entry_with_loss_samples(origin, boot, seq, links, 0)
    }

    fn entry_with_loss_samples(
        origin: NodeIdentifier,
        boot: u64,
        seq: u64,
        links: Vec<(NodeIdentifier, u64, u64, u64, u32)>,
        loss_sample_count: u64,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: boot,
            seq,
            ts_local_received: std::time::Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: links
                .into_iter()
                .map(|(n, rtt, jitter, tput, loss_ppm)| LinkAdvertised {
                    neighbor: n,
                    rtt_us: rtt,
                    jitter_us: jitter,
                    throughput_bps: tput,
                    observed_recv_bps: tput,
                    observed_sent_bps: tput,
                    throughput_confidence_ppm: 1_000_000,
                    transports_mask: super::super::super::config::transport_bit(
                        shitspeak_s2s_transport::TransportKind::Tcp,
                    ),
                    loss_ppm,
                    probe_loss_ppm: loss_ppm,
                    native_loss_ppm: 0,
                    data_health_ppm: 0,
                    loss_sample_count,
                    datagram_loss_ppm: 0,
                    datagram_loss_sample_count: 0,
                    datagram_rtt_us: 0,
                    datagram_jitter_us: 0,
                    excluded_levels: 0,
                    load: LinkLoad::default(),
                    transport_metrics: Vec::new(),
                })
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

    fn entry_with_loss_breakdown(
        origin: NodeIdentifier,
        boot: u64,
        seq: u64,
        links: Vec<(NodeIdentifier, u64, u64, u64, u32, u32, u32, u32, u64)>,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: boot,
            seq,
            ts_local_received: std::time::Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: links
                .into_iter()
                .map(
                    |(
                        n,
                        rtt,
                        jitter,
                        tput,
                        loss_ppm,
                        probe_loss_ppm,
                        native_loss_ppm,
                        data_health_ppm,
                        loss_sample_count,
                    )| LinkAdvertised {
                        neighbor: n,
                        rtt_us: rtt,
                        jitter_us: jitter,
                        throughput_bps: tput,
                        observed_recv_bps: tput,
                        observed_sent_bps: tput,
                        throughput_confidence_ppm: 1_000_000,
                        transports_mask: super::super::super::config::transport_bit(
                            shitspeak_s2s_transport::TransportKind::Tcp,
                        ),
                        loss_ppm,
                        probe_loss_ppm,
                        native_loss_ppm,
                        data_health_ppm,
                        loss_sample_count,
                        datagram_loss_ppm: 0,
                        datagram_loss_sample_count: 0,
                        datagram_rtt_us: 0,
                        datagram_jitter_us: 0,
                        excluded_levels: 0,
                        load: LinkLoad::default(),
                        transport_metrics: Vec::new(),
                    },
                )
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

    fn build_db(lsas: Vec<LsaEntry>) -> LinkStateDb {
        let floor = Arc::new(LsaFloor::new(0, None));
        let db = LinkStateDb::new(floor);
        for l in lsas {
            db.admit(l);
        }
        db
    }

    fn entry_with_udp_metrics(
        origin: NodeIdentifier,
        links: Vec<(NodeIdentifier, u64, u32, Option<(u64, u64, u32, u64)>)>,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: 100,
            seq: 1,
            ts_local_received: std::time::Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: links
                .into_iter()
                .map(
                    |(neighbor, rtt_us, aggregate_loss_ppm, udp)| LinkAdvertised {
                        neighbor,
                        rtt_us,
                        jitter_us: 0,
                        throughput_bps: 1_000_000,
                        observed_recv_bps: 1_000_000,
                        observed_sent_bps: 1_000_000,
                        throughput_confidence_ppm: 1_000_000,
                        transports_mask: transport_bit(TransportKind::Tcp)
                            | transport_bit(TransportKind::Udp),
                        loss_ppm: aggregate_loss_ppm,
                        probe_loss_ppm: aggregate_loss_ppm,
                        native_loss_ppm: 0,
                        data_health_ppm: 0,
                        loss_sample_count: MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                        datagram_loss_ppm: 0,
                        datagram_loss_sample_count: 0,
                        datagram_rtt_us: 0,
                        datagram_jitter_us: 0,
                        excluded_levels: 0,
                        load: LinkLoad::default(),
                        transport_metrics: udp
                            .map(|(udp_rtt, udp_jitter, udp_loss, samples)| {
                                vec![LinkTransportAdvertised::new(
                                    TransportKind::Udp,
                                    udp_rtt,
                                    udp_jitter,
                                    udp_loss,
                                    samples,
                                )]
                            })
                            .unwrap_or_default(),
                    },
                )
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

    /// Entry builder that advertises a clean UDP transport metric alongside an
    /// independent datagram-lane loss signal. Reproduces the real case where
    /// voice rides the datagram lane but the min-over-transports UDP metric
    /// stays clean.
    fn entry_with_datagram_lane(
        origin: NodeIdentifier,
        links: Vec<(NodeIdentifier, u64, u32, u32, u64)>,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: 100,
            seq: 1,
            ts_local_received: std::time::Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: links
                .into_iter()
                .map(
                    |(
                        neighbor,
                        rtt_us,
                        aggregate_loss_ppm,
                        datagram_loss_ppm,
                        datagram_samples,
                    )| {
                        LinkAdvertised {
                            neighbor,
                            rtt_us,
                            jitter_us: 0,
                            throughput_bps: 1_000_000,
                            observed_recv_bps: 1_000_000,
                            observed_sent_bps: 1_000_000,
                            throughput_confidence_ppm: 1_000_000,
                            transports_mask: transport_bit(TransportKind::Tcp)
                                | transport_bit(TransportKind::Udp),
                            loss_ppm: aggregate_loss_ppm,
                            probe_loss_ppm: aggregate_loss_ppm,
                            native_loss_ppm: 0,
                            data_health_ppm: 0,
                            loss_sample_count: MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                            datagram_loss_ppm,
                            datagram_loss_sample_count: datagram_samples,
                            datagram_rtt_us: 0,
                            datagram_jitter_us: 0,
                            excluded_levels: 0,
                            load: LinkLoad::default(),
                            transport_metrics: vec![LinkTransportAdvertised::new(
                                TransportKind::Udp,
                                rtt_us,
                                0,
                                0,
                                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                            )],
                        }
                    },
                )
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

    fn entry_with_transport_metrics(
        origin: NodeIdentifier,
        links: Vec<(NodeIdentifier, u64, u32, u32, Vec<LinkTransportAdvertised>)>,
    ) -> LsaEntry {
        LsaEntry {
            origin,
            boot_epoch: 100,
            seq: 1,
            ts_local_received: std::time::Instant::now(),
            tombstone: false,
            addresses: vec![],
            links: links
                .into_iter()
                .map(
                    |(neighbor, rtt_us, loss_ppm, transports_mask, transport_metrics)| {
                        LinkAdvertised {
                            neighbor,
                            rtt_us,
                            jitter_us: 0,
                            throughput_bps: 1_000_000,
                            observed_recv_bps: 1_000_000,
                            observed_sent_bps: 1_000_000,
                            throughput_confidence_ppm: 1_000_000,
                            transports_mask,
                            loss_ppm,
                            probe_loss_ppm: loss_ppm,
                            native_loss_ppm: 0,
                            data_health_ppm: 0,
                            loss_sample_count: MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                            datagram_loss_ppm: 0,
                            datagram_loss_sample_count: 0,
                            datagram_rtt_us: 0,
                            datagram_jitter_us: 0,
                            excluded_levels: 0,
                            load: LinkLoad::default(),
                            transport_metrics,
                        }
                    },
                )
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

    #[test]
    fn line_topology_routes() {
        // 1 -> 2 -> 3
        let db = build_db(vec![
            entry(1, 100, 1, vec![(2, 5_000, 100, 1_000_000)]),
            entry(
                2,
                100,
                1,
                vec![(1, 5_000, 100, 1_000_000), (3, 4_000, 100, 1_000_000)],
            ),
            entry(3, 100, 1, vec![(2, 4_000, 100, 1_000_000)]),
        ]);
        let table = compute(&db, 1, ServiceLevel::ReliableLowLatency, &cfg());
        assert_eq!(table[&2].next_hop, 2);
        assert_eq!(table[&3].next_hop, 2); // via 2
        assert!(table[&3].cost > table[&2].cost);
    }

    #[test]
    fn picks_lower_cost_path() {
        // 1—2 (rtt=10ms), 1—3 (rtt=2ms), 3—2 (rtt=2ms).
        // Direct 1->2 costs 10ms; via 3: 2+2=4ms. So next_hop(2) = 3.
        let db = build_db(vec![
            entry(
                1,
                100,
                1,
                vec![(2, 10_000, 0, 1_000_000), (3, 2_000, 0, 1_000_000)],
            ),
            entry(
                2,
                100,
                1,
                vec![(1, 10_000, 0, 1_000_000), (3, 2_000, 0, 1_000_000)],
            ),
            entry(
                3,
                100,
                1,
                vec![(1, 2_000, 0, 1_000_000), (2, 2_000, 0, 1_000_000)],
            ),
        ]);
        let table = compute(&db, 1, ServiceLevel::ReliableLowLatency, &cfg());
        assert_eq!(table[&2].next_hop, 3);
        assert_eq!(table[&3].next_hop, 3);
    }

    /// Node 1 reaches node 2 directly (10 ms, clean) or through node 3 over
    /// two 2 ms edges that advertise `transit_loss_ppm` with confident samples.
    fn lossy_low_latency_transit_db(transit_loss_ppm: u32) -> LinkStateDb {
        build_db(vec![
            entry_with_loss_samples(
                1,
                100,
                1,
                vec![
                    (2, 10_000, 0, 1_000_000, 0),
                    (3, 2_000, 0, 1_000_000, transit_loss_ppm),
                ],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
            entry_with_loss_samples(
                2,
                100,
                1,
                vec![
                    (1, 10_000, 0, 1_000_000, 0),
                    (3, 2_000, 0, 1_000_000, transit_loss_ppm),
                ],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
            entry_with_loss_samples(
                3,
                100,
                1,
                vec![
                    (1, 2_000, 0, 1_000_000, transit_loss_ppm),
                    (2, 2_000, 0, 1_000_000, transit_loss_ppm),
                ],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
        ])
    }

    #[test]
    fn conversational_metric_avoids_lossy_low_latency_path() {
        // 6% loss is below the 10% best-effort exclusion threshold, so the
        // lossy transit edges stay in the graph. Default best-effort still
        // picks the lower per-service RTT path through node 3; conversational
        // routing prefers the direct path because of its loss penalty.
        let db = lossy_low_latency_transit_db(60_000);

        let default = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(default[&2].next_hop, 3);

        let conversational = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &cfg(),
        );
        assert_eq!(conversational[&2].next_hop, 2);
    }

    #[test]
    fn excluded_lossy_low_latency_path_is_dropped_for_every_metric() {
        // 25% loss is at or over the best-effort exclusion threshold (10%):
        // the transit edges are dropped, so every metric routes the direct
        // path instead of merely de-preferring the lossy one.
        let db = lossy_low_latency_transit_db(250_000);

        let default = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(default[&2].next_hop, 2);

        let conversational = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &cfg(),
        );
        assert_eq!(conversational[&2].next_hop, 2);
    }

    #[test]
    fn conversational_metric_uses_udp_specific_loss_without_penalizing_reliable_cost() {
        let db = build_db(vec![
            entry_with_udp_metrics(
                1,
                vec![
                    (
                        2,
                        5_000,
                        0,
                        Some((5_000, 0, 300_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        3,
                        12_000,
                        0,
                        Some((12_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
            entry_with_udp_metrics(
                2,
                vec![
                    (
                        1,
                        5_000,
                        0,
                        Some((5_000, 0, 300_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        3,
                        1_000,
                        0,
                        Some((1_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
            entry_with_udp_metrics(
                3,
                vec![
                    (
                        1,
                        12_000,
                        0,
                        Some((12_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        2,
                        1_000,
                        0,
                        Some((1_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
        ]);

        let reliable = compute_with_metric(
            &db,
            1,
            ServiceLevel::Reliable,
            RoutingMetric::ReliableCost,
            &cfg(),
        );
        assert_eq!(reliable[&2].next_hop, 2);

        let conversational = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &cfg(),
        );
        assert_eq!(conversational[&2].next_hop, 3);
    }

    #[test]
    fn conversational_cost_uses_datagram_lane_loss_over_clean_udp_transport() {
        // Direct 1-2 has a clean UDP transport metric but a 40% datagram lane
        // (the lane voice actually rides). Relay 1-3-2 is clean end to end.
        // Best-effort cost must route voice off the degrading direct lane.
        let db = build_db(vec![
            entry_with_datagram_lane(1, vec![(2, 5_000, 0, 400_000, 256), (3, 4_000, 0, 0, 0)]),
            entry_with_datagram_lane(2, vec![(1, 5_000, 0, 400_000, 256), (3, 1_000, 0, 0, 0)]),
            entry_with_datagram_lane(3, vec![(1, 4_000, 0, 0, 0), (2, 1_000, 0, 0, 0)]),
        ]);

        let best_effort = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::BestEffortCost,
            &cfg(),
        );
        assert_eq!(best_effort[&2].next_hop, 3);

        let conversational = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &cfg(),
        );
        assert_eq!(conversational[&2].next_hop, 3);
    }

    #[test]
    fn conversational_cost_falls_back_to_udp_transport_when_datagram_signal_absent() {
        // Legacy advertisers send no datagram fields (0/0 = absent). The direct
        // 1-2 UDP transport metric is lossy; if the code wrongly treated the
        // absent datagram signal as "clean" it would pick the direct path. The
        // fallback must read the UDP transport metric and route via 3.
        let db = build_db(vec![
            entry_with_udp_metrics(
                1,
                vec![
                    (
                        2,
                        5_000,
                        0,
                        Some((5_000, 0, 300_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        3,
                        4_000,
                        0,
                        Some((4_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
            entry_with_udp_metrics(
                2,
                vec![
                    (
                        1,
                        5_000,
                        0,
                        Some((5_000, 0, 300_000, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        3,
                        1_000,
                        0,
                        Some((1_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
            entry_with_udp_metrics(
                3,
                vec![
                    (
                        1,
                        4_000,
                        0,
                        Some((4_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                    (
                        2,
                        1_000,
                        0,
                        Some((1_000, 0, 0, MIN_ROUTE_LOSS_EXCLUSION_SAMPLES)),
                    ),
                ],
            ),
        ]);

        let conversational = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            &cfg(),
        );
        assert_eq!(conversational[&2].next_hop, 3);
    }

    #[test]
    fn reliable_cost_uses_tcp_specific_advertised_metrics() {
        let tcp_quic = transport_bit(TransportKind::Tcp) | transport_bit(TransportKind::Quic);
        let tcp = transport_bit(TransportKind::Tcp);
        let db = build_db(vec![
            entry_with_transport_metrics(
                1,
                vec![
                    (
                        2,
                        5_000,
                        0,
                        tcp_quic,
                        vec![
                            LinkTransportAdvertised::new(
                                TransportKind::Tcp,
                                100_000,
                                0,
                                0,
                                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                            ),
                            LinkTransportAdvertised::new(
                                TransportKind::Quic,
                                1_000,
                                0,
                                0,
                                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                            ),
                        ],
                    ),
                    (3, 30_000, 0, tcp, Vec::new()),
                ],
            ),
            entry_with_transport_metrics(2, Vec::new()),
            entry_with_transport_metrics(3, vec![(2, 30_000, 0, tcp, Vec::new())]),
        ]);

        let table = compute_with_metric(
            &db,
            1,
            ServiceLevel::Reliable,
            RoutingMetric::ReliableCost,
            &cfg(),
        );

        assert_eq!(table[&2].next_hop, 3);
    }

    #[test]
    fn reliable_low_latency_uses_kcp_metrics_only_after_viability_floor() {
        let tcp_kcp = transport_bit(TransportKind::Tcp) | transport_bit(TransportKind::Kcp);
        let tcp = transport_bit(TransportKind::Tcp);
        let below_floor = TransportRoutingPolicy::default()
            .udp_family_min_samples()
            .saturating_sub(1);
        let db = build_db(vec![
            entry_with_transport_metrics(
                1,
                vec![
                    (
                        2,
                        200_000,
                        0,
                        tcp_kcp,
                        vec![LinkTransportAdvertised::new(
                            TransportKind::Kcp,
                            20_000,
                            0,
                            0,
                            below_floor,
                        )],
                    ),
                    (3, 90_000, 0, tcp, Vec::new()),
                ],
            ),
            entry_with_transport_metrics(2, Vec::new()),
            entry_with_transport_metrics(3, vec![(2, 90_000, 0, tcp, Vec::new())]),
        ]);

        let table = compute_with_metric(
            &db,
            1,
            ServiceLevel::ReliableLowLatency,
            RoutingMetric::ReliableLowLatencyCost,
            &cfg(),
        );
        assert_eq!(table[&2].next_hop, 3);

        let db = build_db(vec![
            entry_with_transport_metrics(
                1,
                vec![
                    (
                        2,
                        200_000,
                        0,
                        tcp_kcp,
                        vec![LinkTransportAdvertised::new(
                            TransportKind::Kcp,
                            20_000,
                            0,
                            0,
                            TransportRoutingPolicy::default().udp_family_min_samples(),
                        )],
                    ),
                    (3, 90_000, 0, tcp, Vec::new()),
                ],
            ),
            entry_with_transport_metrics(2, Vec::new()),
            entry_with_transport_metrics(3, vec![(2, 90_000, 0, tcp, Vec::new())]),
        ]);

        let table = compute_with_metric(
            &db,
            1,
            ServiceLevel::ReliableLowLatency,
            RoutingMetric::ReliableLowLatencyCost,
            &cfg(),
        );
        assert_eq!(table[&2].next_hop, 2);
    }

    #[test]
    fn best_effort_cost_uses_raw_udp_metrics() {
        let tcp_udp = transport_bit(TransportKind::Tcp) | transport_bit(TransportKind::Udp);
        let tcp = transport_bit(TransportKind::Tcp);
        let db = build_db(vec![
            entry_with_transport_metrics(
                1,
                vec![
                    (
                        2,
                        100_000,
                        0,
                        tcp_udp,
                        vec![LinkTransportAdvertised::new(
                            TransportKind::Udp,
                            5_000,
                            0,
                            0,
                            1,
                        )],
                    ),
                    (3, 30_000, 0, tcp, Vec::new()),
                ],
            ),
            entry_with_transport_metrics(2, Vec::new()),
            entry_with_transport_metrics(3, vec![(2, 30_000, 0, tcp, Vec::new())]),
        ]);

        let table = compute_with_metric(
            &db,
            1,
            ServiceLevel::BestEffort,
            RoutingMetric::BestEffortCost,
            &cfg(),
        );

        assert_eq!(table[&2].next_hop, 2);
    }

    #[test]
    fn default_metrics_penalize_packet_loss() {
        // Direct 1->2 is lower RTT but 40% loss. The two-hop path via 3 has
        // higher raw RTT and no loss, so the packet-loss penalty should win.
        let db = build_db(vec![
            entry_with_loss_samples(
                1,
                100,
                1,
                vec![
                    (2, 10_000, 0, 1_000_000, 400_000),
                    (3, 12_000, 0, 1_000_000, 0),
                ],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
            entry_with_loss_samples(
                2,
                100,
                1,
                vec![
                    (1, 10_000, 0, 1_000_000, 400_000),
                    (3, 1_000, 0, 1_000_000, 0),
                ],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
            entry_with_loss_samples(
                3,
                100,
                1,
                vec![(1, 12_000, 0, 1_000_000, 0), (2, 1_000, 0, 1_000_000, 0)],
                MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            ),
        ]);

        let table = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(table[&2].next_hop, 3);
    }

    #[test]
    fn clean_probe_high_native_loss_deprefers_direct_link() {
        // The advertised legacy loss is already the effective conservative
        // value, even though the probe breakdown is clean.
        let db = build_db(vec![
            entry_with_loss_breakdown(
                1,
                100,
                1,
                vec![
                    (2, 10_000, 0, 1_000_000, 250_000, 0, 500_000, 0, 64),
                    (3, 12_000, 0, 1_000_000, 0, 0, 0, 0, 64),
                ],
            ),
            entry_with_loss_breakdown(
                2,
                100,
                1,
                vec![
                    (1, 10_000, 0, 1_000_000, 250_000, 0, 500_000, 0, 64),
                    (3, 1_000, 0, 1_000_000, 0, 0, 0, 0, 64),
                ],
            ),
            entry_with_loss_breakdown(
                3,
                100,
                1,
                vec![
                    (1, 12_000, 0, 1_000_000, 0, 0, 0, 0, 64),
                    (2, 1_000, 0, 1_000_000, 0, 0, 0, 0, 64),
                ],
            ),
        ]);

        let table = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(table[&2].next_hop, 3);
    }

    #[test]
    fn low_confidence_excessive_packet_loss_remains_route_eligible() {
        let db = build_db(vec![
            entry_with_loss(1, 100, 1, vec![(2, 1_000, 0, 1_000_000, 600_000)]),
            entry_with_loss(2, 100, 1, vec![(1, 1_000, 0, 1_000_000, 600_000)]),
        ]);

        let table = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(table[&2].next_hop, 2);
        assert!(table[&2].cost > 1_000);
    }

    #[test]
    fn low_confidence_excessive_packet_loss_still_deprefers_direct_path() {
        let db = build_db(vec![
            entry_with_loss(
                1,
                100,
                1,
                vec![
                    (2, 10_000, 0, 1_000_000, 1_000_000),
                    (3, 12_000, 0, 1_000_000, 0),
                ],
            ),
            entry_with_loss(2, 100, 1, vec![(1, 10_000, 0, 1_000_000, 1_000_000)]),
            entry_with_loss(
                3,
                100,
                1,
                vec![(1, 12_000, 0, 1_000_000, 0), (2, 1_000, 0, 1_000_000, 0)],
            ),
        ]);

        let table = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(table[&2].next_hop, 3);
    }

    #[test]
    fn high_confidence_excessive_packet_loss_makes_link_unavailable() {
        let db = build_db(vec![
            entry_with_loss_breakdown(
                1,
                100,
                1,
                vec![(
                    2,
                    1_000,
                    0,
                    1_000_000,
                    600_000,
                    600_000,
                    0,
                    0,
                    MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                )],
            ),
            entry_with_loss_breakdown(
                2,
                100,
                1,
                vec![(
                    1,
                    1_000,
                    0,
                    1_000_000,
                    600_000,
                    600_000,
                    0,
                    0,
                    MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
                )],
            ),
        ]);

        let table = compute(&db, 1, ServiceLevel::BestEffort, &cfg());
        assert!(!table.contains_key(&2));
    }

    #[test]
    fn non_transit_origin_can_be_destination_but_not_intermediate() {
        let mut node2 = entry(
            2,
            100,
            1,
            vec![(1, 5_000, 0, 1_000_000), (3, 5_000, 0, 1_000_000)],
        );
        node2.transit_disabled = true;
        let db = build_db(vec![
            entry(1, 100, 1, vec![(2, 5_000, 0, 1_000_000)]),
            node2,
            entry(3, 100, 1, vec![(2, 5_000, 0, 1_000_000)]),
        ]);
        let table = compute(&db, 1, ServiceLevel::ReliableLowLatency, &cfg());
        assert_eq!(table[&2].next_hop, 2);
        assert!(!table.contains_key(&3));
    }

    #[test]
    fn tombstone_origin_drops_from_graph() {
        let mut e2_dead = entry(2, 100, 5, vec![]);
        e2_dead.tombstone = true;
        let db = build_db(vec![
            entry(1, 100, 1, vec![(2, 5_000, 0, 1_000_000)]),
            e2_dead,
        ]);
        let table = compute(&db, 1, ServiceLevel::ReliableLowLatency, &cfg());
        assert!(!table.contains_key(&2));
    }

    #[test]
    fn directed_edge_uses_originator_metrics_only() {
        // Node 1→2: forward (node 1's view) has 10ms RTT and 100 Kbps.
        // Node 2→1: reverse (node 2's view) has 10ms RTT and 1 Mbps.
        // Edge 1→2 cost must reflect 100 Kbps (node 1's measurement), not 1 Mbps.
        let db = build_db(vec![
            entry(1, 100, 1, vec![(2, 10_000, 0, 100_000)]), // 1's view of 1→2
            entry(2, 100, 1, vec![(1, 10_000, 0, 1_000_000)]), // 2's view of 2→1
        ]);
        let table_low = compute(&db, 1, ServiceLevel::Reliable, &cfg());

        // Compare: both sides say 100 Kbps — symmetric baseline.
        let db_sym = build_db(vec![
            entry(1, 100, 1, vec![(2, 10_000, 0, 100_000)]),
            entry(2, 100, 1, vec![(1, 10_000, 0, 100_000)]),
        ]);
        let table_sym = compute(&db_sym, 1, ServiceLevel::Reliable, &cfg());

        // The directed edge 1→2 uses node 1's metrics only: 100 Kbps in both
        // cases, so costs must match.
        assert_eq!(table_low[&2].cost, table_sym[&2].cost);
    }

    #[test]
    fn directed_graph_independent_path_costs() {
        // Asymmetric topology: 1→3 (node 1's view of 3) is expensive (2ms RTT
        // + 8ms jitter), but 3→1 (node 3's view of 1) is cheap. Routing from
        // node 1 to node 2 must use the 1-side directed costs.
        //
        //   1 —(1→2: 10ms, jitter=0)—> 2
        //   1 —(1→3: 2ms, jitter=8ms)—> 3
        //   3 —(3→2: 2ms, jitter=0)—>  2
        //
        // RLL cost of path 1→3→2: (2ms + 4*8ms=34ms) + (2ms) = 36ms > direct 10ms.
        // So routing from 1 to 2 should prefer direct 1→2.
        let db = build_db(vec![
            entry(
                1,
                100,
                1,
                vec![(2, 10_000, 0, 1_000_000), (3, 2_000, 8_000, 1_000_000)],
            ),
            entry(
                2,
                100,
                1,
                vec![(1, 10_000, 0, 1_000_000), (3, 2_000, 0, 1_000_000)],
            ),
            entry(
                3,
                100,
                1,
                vec![(1, 2_000, 0, 1_000_000), (2, 2_000, 0, 1_000_000)],
            ),
        ]);
        let table = compute(&db, 1, ServiceLevel::ReliableLowLatency, &cfg());
        // Direct path is cheaper (10ms) than via 3 (2ms + 32ms jitter penalty + 2ms).
        assert_eq!(table[&2].next_hop, 2);
    }

    #[test]
    fn empty_graph_returns_empty_table() {
        let floor = Arc::new(LsaFloor::new(0, None));
        let db = LinkStateDb::new(floor);
        let table = compute(&db, 1, ServiceLevel::Reliable, &cfg());
        assert!(table.is_empty());
    }

    const ALL_LEVELS: [ServiceLevel; 3] = [
        ServiceLevel::BestEffort,
        ServiceLevel::ReliableLowLatency,
        ServiceLevel::Reliable,
    ];

    /// A link usable at every service level with no loss evidence.
    fn plain_link(neighbor: NodeIdentifier, rtt_us: u64) -> LinkAdvertised {
        LinkAdvertised {
            neighbor,
            rtt_us,
            jitter_us: 0,
            throughput_bps: 1_000_000,
            observed_recv_bps: 1_000_000,
            observed_sent_bps: 1_000_000,
            throughput_confidence_ppm: 1_000_000,
            transports_mask: transport_bit(TransportKind::Tcp)
                | transport_bit(TransportKind::Quic)
                | transport_bit(TransportKind::Udp),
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
        }
    }

    fn lossy_link(
        neighbor: NodeIdentifier,
        rtt_us: u64,
        loss_ppm: u32,
        samples: u64,
    ) -> LinkAdvertised {
        LinkAdvertised {
            loss_ppm,
            probe_loss_ppm: loss_ppm,
            loss_sample_count: samples,
            ..plain_link(neighbor, rtt_us)
        }
    }

    fn lsa_with_links(origin: NodeIdentifier, links: Vec<LinkAdvertised>) -> LsaEntry {
        LsaEntry {
            links,
            ..entry_with_loss_samples(origin, 100, 1, Vec::new(), 0)
        }
    }

    /// Node 1 has a single (possibly degraded) edge to node 2.
    fn direct_only_db(direct: LinkAdvertised) -> LinkStateDb {
        build_db(vec![
            lsa_with_links(1, vec![direct]),
            lsa_with_links(2, vec![plain_link(1, 10_000)]),
        ])
    }

    fn direct_only_levels_with_route(direct: LinkAdvertised) -> Vec<ServiceLevel> {
        let db = direct_only_db(direct);
        ALL_LEVELS
            .into_iter()
            .filter(|level| compute(&db, 1, *level, &cfg()).contains_key(&2))
            .collect()
    }

    #[test]
    fn stream_transport_at_old_cap_is_excluded_for_every_level() {
        let db = build_db(vec![
            lsa_with_links(
                1,
                vec![lossy_link(2, 10_000, 250_000, 32), plain_link(3, 30_000)],
            ),
            lsa_with_links(2, vec![plain_link(1, 10_000), plain_link(3, 30_000)]),
            lsa_with_links(3, vec![plain_link(1, 30_000), plain_link(2, 30_000)]),
        ]);
        for level in ALL_LEVELS {
            let table = compute(&db, 1, level, &cfg());
            assert_eq!(table[&2].next_hop, 3, "{level:?} must route around");
        }

        let only_direct = direct_only_db(lossy_link(2, 10_000, 250_000, 32));
        for level in ALL_LEVELS {
            let table = compute(&only_direct, 1, level, &cfg());
            assert!(!table.contains_key(&2), "{level:?} must exclude the edge");
        }

        // Reliable partition: every path to node 2 is excluded. Reliable and
        // RLL lookups fall back to the degraded (legacy 500k cap) table so
        // routed reliable/replication traffic still flows; best-effort does
        // not, so voice never silently rides the excluded edge.
        let tables = super::super::RoutingTables::from_graph(
            &RoutingGraph::from_lsdb(&only_direct),
            1,
            &cfg(),
        );
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            assert_eq!(
                tables.lookup(2, level).map(|route| route.next_hop),
                Some(2),
                "{level:?} must keep a degraded route"
            );
            assert!(
                !tables.for_level(level).contains_key(&2),
                "{level:?} filtered table must still exclude the edge"
            );
        }
        assert_eq!(tables.lookup(2, ServiceLevel::BestEffort), None);
        assert_eq!(
            tables.lookup_with_metric(
                2,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality
            ),
            None
        );

        // When a filtered path exists it wins; the degraded table is only a
        // last resort.
        let tables =
            super::super::RoutingTables::from_graph(&RoutingGraph::from_lsdb(&db), 1, &cfg());
        assert_eq!(
            tables
                .lookup(2, ServiceLevel::Reliable)
                .map(|route| route.next_hop),
            Some(3)
        );
    }

    #[test]
    fn degraded_reliable_fallback_keeps_latched_edge_and_respects_legacy_cap() {
        // The origin latched Reliable and floored the advertised loss at the
        // legacy 500k bar: the degraded table still uses the edge as the last
        // resort (the floor hides the real loss).
        let mut latched = lossy_link(2, 10_000, 500_000, 32);
        latched.excluded_levels = level_bit(ServiceLevel::Reliable);
        let db = direct_only_db(latched);
        let tables =
            super::super::RoutingTables::from_graph(&RoutingGraph::from_lsdb(&db), 1, &cfg());
        assert_eq!(
            tables
                .lookup(2, ServiceLevel::Reliable)
                .map(|route| route.next_hop),
            Some(2)
        );

        // An unlatched edge at the legacy cap stays unreachable, as before.
        let db = direct_only_db(lossy_link(2, 10_000, 500_000, 32));
        let tables =
            super::super::RoutingTables::from_graph(&RoutingGraph::from_lsdb(&db), 1, &cfg());
        assert_eq!(tables.lookup(2, ServiceLevel::Reliable), None);
        assert_eq!(tables.lookup(2, ServiceLevel::ReliableLowLatency), None);
    }

    #[test]
    fn small_sample_loss_does_not_exclude() {
        for (loss, samples) in [(285_714, 7), (1_000_000, 31)] {
            assert_eq!(
                direct_only_levels_with_route(lossy_link(2, 10_000, loss, samples)),
                ALL_LEVELS.to_vec(),
                "loss {loss} with {samples} samples must stay route eligible"
            );
        }
    }

    #[test]
    fn per_level_thresholds() {
        assert_eq!(
            direct_only_levels_with_route(lossy_link(2, 10_000, 120_000, 32)),
            vec![ServiceLevel::ReliableLowLatency, ServiceLevel::Reliable]
        );
        assert_eq!(
            direct_only_levels_with_route(lossy_link(2, 10_000, 160_000, 32)),
            vec![ServiceLevel::Reliable]
        );
        assert_eq!(
            direct_only_levels_with_route(lossy_link(2, 10_000, 250_000, 32)),
            Vec::<ServiceLevel>::new()
        );
    }

    #[test]
    fn origin_exclusion_bit_excludes_below_threshold() {
        let mut best_effort_bit = plain_link(2, 10_000);
        best_effort_bit.excluded_levels = level_bit(ServiceLevel::BestEffort);
        assert_eq!(
            direct_only_levels_with_route(best_effort_bit),
            vec![ServiceLevel::ReliableLowLatency, ServiceLevel::Reliable]
        );

        let mut reliable_bit = plain_link(2, 10_000);
        reliable_bit.excluded_levels = level_bit(ServiceLevel::Reliable);
        assert_eq!(
            direct_only_levels_with_route(reliable_bit),
            vec![ServiceLevel::BestEffort, ServiceLevel::ReliableLowLatency]
        );
    }

    #[test]
    fn reliable_prefers_viable_quic_when_tcp_is_over_threshold() {
        let mut direct = plain_link(2, 5_000);
        direct.loss_sample_count = 32;
        direct.transport_metrics = vec![
            LinkTransportAdvertised::new(TransportKind::Tcp, 5_000, 0, 300_000, 32),
            LinkTransportAdvertised::new(TransportKind::Quic, 7_000, 0, 0, 32),
        ];
        let db = direct_only_db(direct);
        let table = compute_with_metric(
            &db,
            1,
            ServiceLevel::Reliable,
            RoutingMetric::ReliableCost,
            &cfg(),
        );
        assert_eq!(table[&2].next_hop, 2, "edge must not be excluded");
        assert_eq!(
            table[&2].latency_us, 7_000,
            "cost must reflect the QUIC rtt"
        );
    }

    #[test]
    fn datagram_rtt_overrides_min_rtt_for_best_effort() {
        let datagram_link = |datagram_rtt_us: u64| LinkAdvertised {
            datagram_loss_sample_count: 40,
            datagram_rtt_us,
            ..plain_link(2, 20_000)
        };
        let build = |datagram_rtt_us: u64| {
            build_db(vec![
                lsa_with_links(
                    1,
                    vec![datagram_link(datagram_rtt_us), plain_link(3, 50_000)],
                ),
                lsa_with_links(2, vec![plain_link(1, 20_000), plain_link(3, 50_000)]),
                lsa_with_links(3, vec![plain_link(1, 50_000), plain_link(2, 50_000)]),
            ])
        };

        let table = compute(&build(2_000_000), 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(
            table[&2].next_hop, 3,
            "collapsed datagram lane rtt must reroute"
        );

        let table = compute(&build(0), 1, ServiceLevel::BestEffort, &cfg());
        assert_eq!(table[&2].next_hop, 2, "old advertiser keeps the link rtt");
    }

    #[test]
    fn route_loss_confident_samples_constant_matches_transport() {
        assert_eq!(
            MIN_ROUTE_LOSS_EXCLUSION_SAMPLES,
            shitspeak_s2s_transport::ROUTE_LOSS_CONFIDENT_SAMPLES
        );
    }

    fn loaded_link(neighbor: NodeIdentifier, rtt_us: u64, load: LinkLoad) -> LinkAdvertised {
        LinkAdvertised {
            load,
            ..plain_link(neighbor, rtt_us)
        }
    }

    const ALL_METRICS: [RoutingMetric; 4] = [
        RoutingMetric::ReliableCost,
        RoutingMetric::ReliableLowLatencyCost,
        RoutingMetric::BestEffortCost,
        RoutingMetric::ConversationalQuality,
    ];

    /// Node 1 reaches node 2 directly (`direct`) or through node 3 at a
    /// higher cost.
    fn direct_and_alternate_graph(direct: LinkAdvertised) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![direct, plain_link(3, 30_000)]),
            lsa_with_links(2, vec![plain_link(1, 10_000), plain_link(3, 30_000)]),
            lsa_with_links(3, vec![plain_link(1, 30_000), plain_link(2, 30_000)]),
        ])
    }

    fn direct_only_graph(direct: LinkAdvertised) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![direct]),
            lsa_with_links(2, vec![plain_link(1, 10_000)]),
        ])
    }

    fn primary_table(
        graph: &RoutingGraph,
        level: ServiceLevel,
        cfg: &OverlayConfig,
    ) -> HashMap<NodeIdentifier, RouteEntry> {
        compute_on_graph(
            graph,
            1,
            level,
            RoutingMetric::default_for_level(level),
            cfg,
        )
    }

    #[test]
    fn congested_best_effort_bit_excludes_edge_for_voice_only() {
        let load = LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort));

        // Direct-only: voice loses the route, the reliable levels keep it.
        let graph = direct_only_graph(loaded_link(2, 10_000, load));
        assert!(!primary_table(&graph, ServiceLevel::BestEffort, &cfg()).contains_key(&2));
        for metric in [
            RoutingMetric::BestEffortCost,
            RoutingMetric::ConversationalQuality,
        ] {
            assert!(
                !compute_on_graph(&graph, 1, ServiceLevel::BestEffort, metric, &cfg())
                    .contains_key(&2),
                "{metric:?} on BestEffort must exclude the congested edge"
            );
        }
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            assert_eq!(
                primary_table(&graph, level, &cfg())
                    .get(&2)
                    .map(|r| r.next_hop),
                Some(2),
                "{level:?} must keep the congested-for-voice edge"
            );
        }

        // With an alternate path voice routes around, the others stay direct.
        let graph = direct_and_alternate_graph(loaded_link(2, 10_000, load));
        assert_eq!(
            primary_table(&graph, ServiceLevel::BestEffort, &cfg())[&2].next_hop,
            3
        );
        assert_eq!(
            primary_table(&graph, ServiceLevel::Reliable, &cfg())[&2].next_hop,
            2
        );
        assert_eq!(
            primary_table(&graph, ServiceLevel::ReliableLowLatency, &cfg())[&2].next_hop,
            2
        );
    }

    #[test]
    fn congested_reliable_bit_excludes_primary_table_but_degraded_fallback_keeps_it() {
        let load = LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::Reliable));
        let graph = direct_only_graph(loaded_link(2, 10_000, load));
        let cfg = cfg();

        let primary = primary_table(&graph, ServiceLevel::Reliable, &cfg);
        assert!(
            !primary.contains_key(&2),
            "primary Reliable table excludes the edge"
        );
        // The other levels are unaffected.
        for level in [ServiceLevel::ReliableLowLatency, ServiceLevel::BestEffort] {
            assert!(
                primary_table(&graph, level, &cfg).contains_key(&2),
                "{level:?}"
            );
        }

        let fallback = degraded_fallback_on_graph(
            &graph,
            1,
            ServiceLevel::Reliable,
            RoutingMetric::ReliableCost,
            &cfg,
            &primary,
        );
        assert_eq!(fallback.get(&2).map(|r| r.next_hop), Some(2));

        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(
            tables.lookup(2, ServiceLevel::Reliable).map(|r| r.next_hop),
            Some(2),
            "reliable traffic still flows over the degraded last resort"
        );

        // With an alternate path the primary table routes around the edge.
        let graph = direct_and_alternate_graph(loaded_link(2, 10_000, load));
        assert_eq!(
            primary_table(&graph, ServiceLevel::Reliable, &cfg)[&2].next_hop,
            3
        );
    }

    #[test]
    fn best_effort_congested_edge_has_no_degraded_table_but_is_rescued_as_a_preference() {
        let load = LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort));
        let graph = direct_only_graph(loaded_link(2, 10_000, load));
        let cfg = cfg();

        // The filtered primary table and the (absent) degraded table still
        // exclude the congested edge; the congestion rescue merged into the
        // routing tables below is what keeps the destination reachable.
        let primary = primary_table(&graph, ServiceLevel::BestEffort, &cfg);
        assert!(primary.is_empty());
        for metric in [
            RoutingMetric::BestEffortCost,
            RoutingMetric::ConversationalQuality,
        ] {
            assert!(
                degraded_fallback_on_graph(
                    &graph,
                    1,
                    ServiceLevel::BestEffort,
                    metric,
                    &cfg,
                    &primary
                )
                .is_empty(),
                "{metric:?}"
            );
        }
        // Congestion is a preference: a destination reachable only over a
        // congested edge keeps a BestEffort route.
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(
            tables
                .for_level(ServiceLevel::BestEffort)
                .get(&2)
                .map(|r| r.next_hop),
            Some(2)
        );

        // Congested at every level: the reliable levels keep a degraded
        // route and best-effort keeps the congestion rescue.
        let all = LinkLoad::default().with_congested_levels(7);
        let graph = direct_only_graph(loaded_link(2, 10_000, all));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        for level in ALL_LEVELS {
            assert_eq!(
                tables.lookup(2, level).map(|r| r.next_hop),
                Some(2),
                "{level:?}"
            );
        }
        assert_eq!(
            tables
                .lookup_with_metric(
                    2,
                    ServiceLevel::BestEffort,
                    RoutingMetric::ConversationalQuality
                )
                .map(|r| r.next_hop),
            Some(2)
        );
    }

    /// Every BestEffort lookup form for node 2 on a direct-only graph.
    fn best_effort_lookups_for_node_2(
        tables: &super::super::RoutingTables,
    ) -> Vec<(String, Option<NodeIdentifier>)> {
        let mut out = vec![(
            "lookup".to_string(),
            tables
                .lookup(2, ServiceLevel::BestEffort)
                .map(|r| r.next_hop),
        )];
        for metric in ALL_METRICS {
            out.push((
                format!("lookup_with_metric({metric:?})"),
                tables
                    .lookup_with_metric(2, ServiceLevel::BestEffort, metric)
                    .map(|r| r.next_hop),
            ));
        }
        out
    }

    #[test]
    fn best_effort_lookup_never_rides_loss_excluded_edge() {
        // Loss exclusion is hard: only the soft congestion bit is a
        // preference (see `congested_best_effort_edge_is_a_preference_*`).
        let cfg = cfg();
        let be = level_bit(ServiceLevel::BestEffort);
        let congested = LinkLoad::default().with_congested_levels(be);
        let mut latched = plain_link(2, 10_000);
        latched.excluded_levels = be;
        let cases = [
            ("origin excluded_levels bit", latched),
            (
                "loss over the BestEffort threshold",
                lossy_link(2, 10_000, 120_000, 32),
            ),
        ];
        for (name, link) in cases {
            let graph = direct_only_graph(link);
            assert!(
                !primary_table(&graph, ServiceLevel::BestEffort, &cfg).contains_key(&2),
                "{name}: BestEffort table must exclude the edge"
            );
            let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
            for (form, next_hop) in best_effort_lookups_for_node_2(&tables) {
                assert_eq!(
                    next_hop, None,
                    "{name}: {form} must not fall back to a reliable table"
                );
            }
            // The reliable levels are not affected by the BestEffort exclusion.
            for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
                assert_eq!(
                    tables.lookup(2, level).map(|r| r.next_hop),
                    Some(2),
                    "{name}: {level:?}"
                );
            }
        }

        // Control: with the congestion bit ignored the edge is usable again.
        let honor_off = cfg.clone().with_route_congestion_honor(false);
        let graph = direct_only_graph(loaded_link(2, 10_000, congested));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &honor_off);
        for (form, next_hop) in best_effort_lookups_for_node_2(&tables) {
            assert_eq!(next_hop, Some(2), "honor off: {form}");
        }
    }

    #[test]
    fn best_effort_lookup_still_falls_back_when_no_datagram_path_exists() {
        // Structural absence: the only edge carries no BestEffort-capable
        // transport, so the BestEffort table lacks node 2 for a reason that is
        // not a metric exclusion and the legacy Reliable fallback applies.
        let cfg = cfg().with_best_effort_transports_mask(
            transport_bit(TransportKind::Udp) | transport_bit(TransportKind::Quic),
        );
        let tcp_only = LinkAdvertised {
            transports_mask: transport_bit(TransportKind::Tcp),
            ..plain_link(2, 10_000)
        };
        let graph = RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![tcp_only.clone()]),
            lsa_with_links(
                2,
                vec![LinkAdvertised {
                    transports_mask: transport_bit(TransportKind::Tcp),
                    ..plain_link(1, 10_000)
                }],
            ),
        ]);
        assert!(!primary_table(&graph, ServiceLevel::BestEffort, &cfg).contains_key(&2));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        for (form, next_hop) in best_effort_lookups_for_node_2(&tables) {
            assert_eq!(next_hop, Some(2), "structural absence: {form}");
        }

        // A destination that is structurally absent keeps the fallback even
        // when another destination is blocked by a BestEffort congestion bit.
        let congested =
            LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort));
        let graph = RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    loaded_link(2, 10_000, congested),
                    LinkAdvertised {
                        transports_mask: transport_bit(TransportKind::Tcp),
                        ..plain_link(3, 10_000)
                    },
                ],
            ),
            lsa_with_links(2, vec![plain_link(1, 10_000)]),
            lsa_with_links(3, vec![plain_link(1, 10_000)]),
        ]);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        // Node 2 is congested only (a preference): it keeps its BestEffort route.
        assert_eq!(
            tables
                .lookup(2, ServiceLevel::BestEffort)
                .map(|r| r.next_hop),
            Some(2)
        );
        assert_eq!(
            tables
                .lookup(3, ServiceLevel::BestEffort)
                .map(|r| r.next_hop),
            Some(3)
        );
    }

    /// 1->2 (congested for BestEffort, cheapest), 1->3, 2->4, 3->4 with node 1
    /// reaching node 4. The BestEffort primary is 1->3->4; the only other path
    /// rides the BestEffort-congested edge 1->2.
    fn diamond_with_congested_first_edge(be_mask_tcp_only: bool) -> RoutingGraph {
        let load = LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort));
        let link = |neighbor, rtt_us| {
            if be_mask_tcp_only {
                LinkAdvertised {
                    transports_mask: transport_bit(TransportKind::Tcp),
                    ..plain_link(neighbor, rtt_us)
                }
            } else {
                plain_link(neighbor, rtt_us)
            }
        };
        let first_edge = LinkAdvertised {
            load,
            ..link(2, 10_000)
        };
        RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![first_edge, link(3, 20_000)]),
            lsa_with_links(2, vec![link(1, 10_000), link(4, 10_000)]),
            lsa_with_links(3, vec![link(1, 20_000), link(4, 10_000)]),
            lsa_with_links(4, vec![link(2, 10_000), link(3, 10_000)]),
        ])
    }

    #[test]
    fn best_effort_path_aware_lookups_never_ride_metric_excluded_edge() {
        let cfg = cfg();
        let level = ServiceLevel::BestEffort;
        let none: HashSet<NodeIdentifier> = HashSet::new();
        let via_3: HashSet<NodeIdentifier> = HashSet::from([3]);
        let graph = diamond_with_congested_first_edge(false);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        for metric in [
            RoutingMetric::BestEffortCost,
            RoutingMetric::ConversationalQuality,
        ] {
            assert_eq!(
                tables
                    .lookup_with_metric(4, level, metric)
                    .map(|r| r.next_hop),
                Some(3),
                "{metric:?}: the BestEffort primary avoids the congested edge"
            );
            // Avoiding the clean first hop would have to use the congested edge.
            assert_eq!(
                tables.lookup_avoiding_first_hop_with_metric(1, 4, level, metric, &none, 3),
                None,
                "{metric:?}: avoiding first hop 3 must not use 1->2"
            );
            // Pinning the first hop to the congested edge.
            assert_eq!(
                tables.lookup_via_first_hop_with_metric(1, 4, level, metric, &none, 2),
                None,
                "{metric:?}: first hop 2 is the congested edge"
            );
            // The path trace forbids the clean branch.
            assert_eq!(
                tables.lookup_path_aware_with_metric(1, 4, level, metric, &via_3),
                None,
                "{metric:?}: path-aware lookup must not use 1->2"
            );
            // The clean branch itself still works.
            assert_eq!(
                tables
                    .lookup_via_first_hop_with_metric(1, 4, level, metric, &none, 3)
                    .map(|r| r.next_hop),
                Some(3),
                "{metric:?}"
            );
            // The reliable levels are not affected by the BestEffort bit.
            assert_eq!(
                tables
                    .lookup_avoiding_first_hop_with_metric(
                        1,
                        4,
                        ServiceLevel::Reliable,
                        metric,
                        &none,
                        3
                    )
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}: Reliable keeps the 1->2 alternate"
            );
        }

        // The precomputed voice alternate for primary hop 3 must not be the
        // congested edge either.
        assert_eq!(
            tables.compute_voice_alternates(1).get(&(4, 3)),
            Some(&None),
            "no BestEffort-clean alternate to 4 once first hop 3 is avoided"
        );

        // Destination reachable only over a congested edge (direct-only): the
        // congestion rescue keeps it reachable in every path-aware form too.
        let congested =
            LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort));
        let graph = direct_only_graph(loaded_link(2, 10_000, congested));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        for metric in ALL_METRICS {
            assert_eq!(
                tables
                    .lookup_path_aware_with_metric(1, 2, level, metric, &none)
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}"
            );
            assert_eq!(
                tables
                    .lookup_via_first_hop_with_metric(1, 2, level, metric, &none, 2)
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}"
            );
            assert_eq!(
                tables
                    .lookup_avoiding_first_hop_with_metric(1, 2, level, metric, &none, 3)
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}"
            );
            // Avoiding the only (congested) first hop leaves nothing.
            assert_eq!(
                tables.lookup_avoiding_first_hop_with_metric(1, 2, level, metric, &none, 2),
                None,
                "{metric:?}"
            );
        }
    }

    /// 1->2, 1->3 (2 cheaper), 2->4 and 3->4, with the given BestEffort
    /// congestion bits on the edges 2->4 and 3->4.
    fn diamond_with_congested_far_edges(congested_2_4: bool, congested_3_4: bool) -> RoutingGraph {
        let load = |on: bool| {
            if on {
                LinkLoad::default().with_congested_levels(level_bit(ServiceLevel::BestEffort))
            } else {
                LinkLoad::default()
            }
        };
        RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![plain_link(2, 10_000), plain_link(3, 20_000)]),
            lsa_with_links(
                2,
                vec![
                    plain_link(1, 10_000),
                    loaded_link(4, 10_000, load(congested_2_4)),
                ],
            ),
            lsa_with_links(
                3,
                vec![
                    plain_link(1, 20_000),
                    loaded_link(4, 10_000, load(congested_3_4)),
                ],
            ),
            lsa_with_links(4, vec![plain_link(2, 10_000), plain_link(3, 10_000)]),
        ])
    }

    #[test]
    fn congested_best_effort_edge_is_a_preference_not_unreachability() {
        let cfg = cfg();
        let level = ServiceLevel::BestEffort;
        let none: HashSet<NodeIdentifier> = HashSet::new();

        // Every edge into node 4 is congested: node 4 must still get voice,
        // over the cheaper path (via node 2).
        let graph = diamond_with_congested_far_edges(true, true);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(
            tables.lookup(4, level).map(|r| r.next_hop),
            Some(2),
            "all edges into 4 congested: lookup"
        );
        for metric in ALL_METRICS {
            assert_eq!(
                tables
                    .lookup_with_metric(4, level, metric)
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}"
            );
            // The path-aware forms agree with the table.
            assert_eq!(
                tables
                    .lookup_path_aware_with_metric(1, 4, level, metric, &none)
                    .map(|r| r.next_hop),
                Some(2),
                "{metric:?}: path-aware"
            );
            assert_eq!(
                tables
                    .lookup_via_first_hop_with_metric(1, 4, level, metric, &none, 3)
                    .map(|r| r.next_hop),
                Some(3),
                "{metric:?}: via the dearer first hop"
            );
            assert_eq!(
                tables
                    .lookup_avoiding_first_hop_with_metric(1, 4, level, metric, &none, 2)
                    .map(|r| r.next_hop),
                Some(3),
                "{metric:?}: avoiding the cheaper first hop"
            );
            assert_eq!(
                tables
                    .lookup_path_aware_with_metric(1, 4, level, metric, &HashSet::from([2]))
                    .map(|r| r.next_hop),
                Some(3),
                "{metric:?}: path trace forbids node 2"
            );
        }
        // Voice alternates: the primary first hop 2 has the other congested
        // branch as its alternate.
        assert_eq!(
            tables
                .compute_voice_alternates(1)
                .get(&(4, 2))
                .copied()
                .flatten()
                .map(|r| r.next_hop),
            Some(3)
        );
        // Loss-driven exclusion is not what blocks node 4, so the Reliable
        // fallback is not consulted and the route is a BestEffort one.
        assert!(tables.for_level(level).contains_key(&4));

        // The dynamic (incremental) routing tables agree.
        let dynamic = super::super::dynamic::DynamicSpf::from_graph(
            diamond_with_congested_far_edges(true, true),
            1,
            &cfg,
        )
        .routing_tables(&cfg);
        assert_eq!(dynamic.lookup(4, level).map(|r| r.next_hop), Some(2));

        // Only 2->4 congested: the clean alternative via node 3 wins even
        // though it is the dearer path.
        let graph = diamond_with_congested_far_edges(true, false);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(tables.lookup(4, level).map(|r| r.next_hop), Some(3));

        // Only 3->4 congested: the cheaper clean path via node 2 wins.
        let graph = diamond_with_congested_far_edges(false, true);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(tables.lookup(4, level).map(|r| r.next_hop), Some(2));

        // Single-homed behind one congested edge: still reachable.
        let be = level_bit(ServiceLevel::BestEffort);
        let congested = LinkLoad::default().with_congested_levels(be);
        let graph = direct_only_graph(loaded_link(2, 10_000, congested));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(tables.lookup(2, level).map(|r| r.next_hop), Some(2));
    }

    #[test]
    fn congestion_rescue_never_crosses_a_loss_excluded_edge() {
        let cfg = cfg();
        let level = ServiceLevel::BestEffort;
        let be = level_bit(ServiceLevel::BestEffort);
        let congested = LinkLoad::default().with_congested_levels(be);
        let mut latched = plain_link(3, 10_000);
        latched.excluded_levels = be;

        // 1 -> 2 (congested, rescued); 1 -> 3 (origin-latched); 1 -> 5 (120 k loss);
        // 2 -> 4 and 4 behind 3: node 6 sits behind the congested edge and then
        // a loss-excluded one.
        let graph = RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    loaded_link(2, 10_000, congested),
                    latched,
                    lossy_link(5, 10_000, 120_000, 32),
                ],
            ),
            lsa_with_links(
                2,
                vec![plain_link(1, 10_000), lossy_link(6, 10_000, 120_000, 32)],
            ),
            lsa_with_links(3, vec![plain_link(1, 10_000)]),
            lsa_with_links(5, vec![plain_link(1, 10_000)]),
            lsa_with_links(6, vec![plain_link(2, 10_000)]),
        ]);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        assert_eq!(
            tables.lookup(2, level).map(|r| r.next_hop),
            Some(2),
            "congested only"
        );
        for (name, dst) in [("latched", 3), ("lossy", 5), ("congested then lossy", 6)] {
            for metric in ALL_METRICS {
                assert_eq!(
                    tables.lookup_with_metric(dst, level, metric),
                    None,
                    "{name} ({metric:?}) stays BestEffort-unreachable, no Reliable fallback"
                );
            }
            // The reliable levels are not affected.
            assert!(
                tables.lookup(dst, ServiceLevel::Reliable).is_some(),
                "{name}"
            );
        }
    }

    #[test]
    fn congestion_honor_off_keeps_the_head_tables_without_a_rescue() {
        let honor_off = cfg().with_route_congestion_honor(false);
        let graph = diamond_with_congested_far_edges(true, true);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &honor_off);
        let clean = diamond_with_congested_far_edges(false, false);
        let reference = super::super::RoutingTables::from_graph(&clean, 1, &honor_off);
        for metric in ALL_METRICS {
            assert_eq!(
                tables.for_metric_level(metric, ServiceLevel::BestEffort),
                reference.for_metric_level(metric, ServiceLevel::BestEffort),
                "{metric:?}: honor off must equal the no-congestion tables"
            );
        }
    }

    #[test]
    fn best_effort_path_aware_lookups_still_fall_back_on_structural_absence() {
        // No BestEffort-capable transport on any edge: the BestEffort table is
        // empty for a structural reason, so the Reliable fallback stays.
        let cfg = cfg().with_best_effort_transports_mask(
            transport_bit(TransportKind::Udp) | transport_bit(TransportKind::Quic),
        );
        let level = ServiceLevel::BestEffort;
        let none: HashSet<NodeIdentifier> = HashSet::new();
        let via_3: HashSet<NodeIdentifier> = HashSet::from([3]);
        let graph = diamond_with_congested_first_edge(true);
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        let metric = RoutingMetric::ConversationalQuality;
        assert!(!tables.for_metric_level(metric, level).contains_key(&4));
        assert_eq!(
            tables
                .lookup_with_metric(4, level, metric)
                .map(|r| r.next_hop),
            Some(2)
        );
        assert_eq!(
            tables
                .lookup_avoiding_first_hop_with_metric(1, 4, level, metric, &none, 2)
                .map(|r| r.next_hop),
            Some(3)
        );
        assert_eq!(
            tables
                .lookup_via_first_hop_with_metric(1, 4, level, metric, &none, 2)
                .map(|r| r.next_hop),
            Some(2)
        );
        assert_eq!(
            tables
                .lookup_path_aware_with_metric(1, 4, level, metric, &via_3)
                .map(|r| r.next_hop),
            Some(2)
        );
        assert_eq!(
            tables
                .compute_voice_alternates(1)
                .get(&(4, 2))
                .copied()
                .flatten()
                .map(|r| r.next_hop),
            Some(3)
        );
    }

    #[test]
    fn congestion_honor_off_ignores_bits_and_delays() {
        let honor_off = cfg().with_route_congestion_honor(false);
        let heavy = LinkLoad::default()
            .with_congested_levels(7)
            .with_datagram_queue_delay_us(200_000)
            .with_stream_queue_delay_us(900_000);
        let loaded = direct_and_alternate_graph(loaded_link(2, 10_000, heavy));
        let clean = direct_and_alternate_graph(plain_link(2, 10_000));

        for level in ALL_LEVELS {
            for metric in ALL_METRICS {
                assert_eq!(
                    compute_on_graph(&loaded, 1, level, metric, &honor_off),
                    compute_on_graph(&clean, 1, level, metric, &honor_off),
                    "{level:?}/{metric:?} must equal the no-load HEAD result with honor off"
                );
            }
            assert_eq!(primary_table(&loaded, level, &honor_off)[&2].next_hop, 2);
        }

        // Direct-only: every level keeps its route, no degraded table needed.
        let graph = direct_only_graph(loaded_link(2, 10_000, heavy));
        for level in ALL_LEVELS {
            assert!(
                primary_table(&graph, level, &honor_off).contains_key(&2),
                "{level:?}"
            );
        }
    }

    #[test]
    fn stream_queue_delay_adds_to_reliable_and_rll_cost() {
        let stream_delay = 30_000;
        // Datagram delay must not leak into stream levels.
        let load = LinkLoad::default()
            .with_stream_queue_delay_us(stream_delay)
            .with_datagram_queue_delay_us(5_000);
        let loaded = direct_only_graph(loaded_link(2, 10_000, load));
        let inflated = direct_only_graph(plain_link(2, 10_000 + stream_delay));
        let base = direct_only_graph(plain_link(2, 10_000));
        let cfg = cfg();

        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            let with_load = primary_table(&loaded, level, &cfg)[&2];
            let reference = primary_table(&inflated, level, &cfg)[&2];
            let unloaded = primary_table(&base, level, &cfg)[&2];
            assert_eq!(with_load, reference, "{level:?} adds the stream delay once");
            assert_eq!(with_load.latency_us, 10_000 + stream_delay, "{level:?}");
            assert!(with_load.cost > unloaded.cost, "{level:?} cost must grow");
        }

        // The conversational metric on a reliable level also uses stream delay.
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            assert_eq!(
                compute_on_graph(
                    &loaded,
                    1,
                    level,
                    RoutingMetric::ConversationalQuality,
                    &cfg
                )[&2],
                compute_on_graph(
                    &inflated,
                    1,
                    level,
                    RoutingMetric::ConversationalQuality,
                    &cfg
                )[&2],
                "{level:?}/ConversationalQuality uses the stream delay"
            );
        }
    }

    #[test]
    fn datagram_queue_delay_adds_twice_to_conversational_rtt() {
        let delay = 20_000;
        // Stream delay must not leak into the datagram lane.
        let load = LinkLoad::default()
            .with_datagram_queue_delay_us(delay)
            .with_stream_queue_delay_us(7_000);
        let loaded = direct_only_graph(loaded_link(2, 10_000, load));
        let doubled = direct_only_graph(plain_link(2, 10_000 + 2 * delay));
        let single = direct_only_graph(plain_link(2, 10_000 + delay));
        let cfg = cfg();

        for metric in [
            RoutingMetric::BestEffortCost,
            RoutingMetric::ConversationalQuality,
        ] {
            let with_load =
                compute_on_graph(&loaded, 1, ServiceLevel::BestEffort, metric, &cfg)[&2];
            let reference =
                compute_on_graph(&doubled, 1, ServiceLevel::BestEffort, metric, &cfg)[&2];
            let wrong = compute_on_graph(&single, 1, ServiceLevel::BestEffort, metric, &cfg)[&2];
            assert_eq!(
                with_load, reference,
                "{metric:?} adds 2 * datagram delay to rtt"
            );
            assert_ne!(with_load, wrong, "{metric:?} must not add the delay once");
        }
        assert_eq!(
            compute_on_graph(
                &loaded,
                1,
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &cfg
            )[&2]
                .latency_us,
            10_000 + 2 * delay
        );

        // A datagram-lane advertiser: the inflation lands on the datagram rtt.
        let datagram_loaded = LinkAdvertised {
            datagram_loss_sample_count: 40,
            datagram_rtt_us: 15_000,
            load,
            ..plain_link(2, 10_000)
        };
        let datagram_doubled = LinkAdvertised {
            datagram_loss_sample_count: 40,
            datagram_rtt_us: 15_000 + 2 * delay,
            ..plain_link(2, 10_000)
        };
        assert_eq!(
            compute_on_graph(
                &direct_only_graph(datagram_loaded),
                1,
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &cfg
            ),
            compute_on_graph(
                &direct_only_graph(datagram_doubled),
                1,
                ServiceLevel::BestEffort,
                RoutingMetric::BestEffortCost,
                &cfg
            )
        );
    }

    #[test]
    fn advert_without_load_costs_exactly_as_before() {
        let honor_off = cfg().with_route_congestion_honor(false);
        let honor_on = cfg();
        let graph = direct_and_alternate_graph(plain_link(2, 10_000));

        for level in ALL_LEVELS {
            for metric in ALL_METRICS {
                assert_eq!(
                    compute_on_graph(&graph, 1, level, metric, &honor_on),
                    compute_on_graph(&graph, 1, level, metric, &honor_off),
                    "{level:?}/{metric:?}: all-zero load must be inert"
                );
            }
        }
        // Utilization and delivery rate are inert while the capacity term is
        // off (with it on, see the `utilization_*` tests).
        let capacity_off = cfg().with_route_capacity_enabled(false);
        let rate_only = LinkLoad::default()
            .with_delivery_rate_bps(5_000_000)
            .with_utilization_ppm(900_000);
        let rate_graph = direct_and_alternate_graph(loaded_link(2, 10_000, rate_only));
        for level in ALL_LEVELS {
            for metric in ALL_METRICS {
                assert_eq!(
                    compute_on_graph(&rate_graph, 1, level, metric, &capacity_off),
                    compute_on_graph(&graph, 1, level, metric, &capacity_off),
                    "{level:?}/{metric:?}"
                );
            }
        }
        assert_eq!(
            primary_table(&graph, ServiceLevel::BestEffort, &honor_on)[&2].latency_us,
            10_000
        );
    }

    /// A measured delivery-rate estimate (5 MB/s) at `utilization_ppm`.
    fn utilized(utilization_ppm: u32) -> LinkLoad {
        LinkLoad::default()
            .with_delivery_rate_bps(5_000_000)
            .with_utilization_ppm(utilization_ppm)
    }

    /// Single-hop route cost of `load` under `level`/`metric`.
    fn single_hop_cost(
        load: LinkLoad,
        level: ServiceLevel,
        metric: RoutingMetric,
        cfg: &OverlayConfig,
    ) -> u64 {
        compute_on_graph(
            &direct_only_graph(loaded_link(2, 10_000, load)),
            1,
            level,
            metric,
            cfg,
        )[&2]
            .cost
    }

    #[test]
    fn utilization_below_knee_leaves_cost_unchanged() {
        let cfg = cfg();
        let clean = direct_and_alternate_graph(plain_link(2, 10_000));
        // Default knee is 70%: anything at or below it has no effect.
        for ppm in [1, 300_000, 650_000, 700_000] {
            let loaded = direct_and_alternate_graph(loaded_link(2, 10_000, utilized(ppm)));
            for level in ALL_LEVELS {
                for metric in ALL_METRICS {
                    assert_eq!(
                        compute_on_graph(&loaded, 1, level, metric, &cfg),
                        compute_on_graph(&clean, 1, level, metric, &cfg),
                        "{level:?}/{metric:?} at {ppm} ppm"
                    );
                }
            }
        }
        // Just above the knee the Reliable cost does start to move.
        assert!(
            single_hop_cost(
                utilized(800_000),
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &cfg
            ) > single_hop_cost(
                LinkLoad::default(),
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &cfg
            )
        );
    }

    #[test]
    fn saturated_reliable_link_loses_to_longer_idle_alternate() {
        let build = |direct_load: LinkLoad| {
            RoutingGraph::from_entries(&[
                lsa_with_links(
                    1,
                    vec![loaded_link(2, 20_000, direct_load), plain_link(3, 30_000)],
                ),
                lsa_with_links(2, vec![plain_link(1, 20_000), plain_link(3, 30_000)]),
                lsa_with_links(3, vec![plain_link(1, 30_000), plain_link(2, 30_000)]),
            ])
        };
        let saturated = build(utilized(950_000));

        let on = cfg();
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            assert_eq!(
                primary_table(&saturated, level, &on)[&2].next_hop,
                3,
                "{level:?}: saturated direct edge must lose to the idle two-hop path"
            );
            assert_eq!(
                primary_table(&build(LinkLoad::default()), level, &on)[&2].next_hop,
                2,
                "{level:?}: without load the direct edge wins"
            );
        }

        let off = cfg().with_route_capacity_enabled(false);
        for level in [ServiceLevel::Reliable, ServiceLevel::ReliableLowLatency] {
            assert_eq!(
                primary_table(&saturated, level, &off)[&2].next_hop,
                2,
                "{level:?}: capacity off keeps the direct edge"
            );
        }
    }

    #[test]
    fn no_delivery_estimate_is_neutral() {
        let cfg = cfg();
        let clean = direct_and_alternate_graph(plain_link(2, 10_000));
        let loads = [
            // Utilization without an estimate (rate 0).
            LinkLoad::default().with_utilization_ppm(900_000),
            LinkLoad::default().with_utilization_ppm(1_000_000),
            // An estimate with no measured utilization.
            LinkLoad::default().with_delivery_rate_bps(5_000_000),
        ];
        for load in loads {
            let loaded = direct_and_alternate_graph(loaded_link(2, 10_000, load));
            for level in ALL_LEVELS {
                for metric in ALL_METRICS {
                    assert_eq!(
                        compute_on_graph(&loaded, 1, level, metric, &cfg),
                        compute_on_graph(&clean, 1, level, metric, &cfg),
                        "{level:?}/{metric:?}: no estimate must be neutral"
                    );
                }
            }
        }
    }

    #[test]
    fn capacity_off_ignores_utilization() {
        let off = cfg().with_route_capacity_enabled(false);
        let clean = direct_and_alternate_graph(plain_link(2, 10_000));
        let loaded = direct_and_alternate_graph(loaded_link(2, 10_000, utilized(1_000_000)));
        for level in ALL_LEVELS {
            for metric in ALL_METRICS {
                assert_eq!(
                    compute_on_graph(&loaded, 1, level, metric, &off),
                    compute_on_graph(&clean, 1, level, metric, &off),
                    "{level:?}/{metric:?} must equal the no-load HEAD result with capacity off"
                );
            }
        }
    }

    #[test]
    fn rll_cost_scales_like_reliable() {
        let cfg = cfg();
        for (level, metric) in [
            (ServiceLevel::Reliable, RoutingMetric::ReliableCost),
            (
                ServiceLevel::ReliableLowLatency,
                RoutingMetric::ReliableLowLatencyCost,
            ),
        ] {
            let idle = single_hop_cost(LinkLoad::default(), level, metric, &cfg);
            let saturated = single_hop_cost(utilized(1_000_000), level, metric, &cfg);
            // Fully saturated: 1 + (4.0 - 1) * 1 = 4x.
            assert_eq!(saturated, idle * 4, "{metric:?}");

            // Halfway between the knee and 100%: x = 0.5 -> 1 + 3 * 0.25.
            let half = single_hop_cost(utilized(850_000), level, metric, &cfg);
            let expected = (idle as f64 * 1.75).ceil() as u64;
            assert!(
                half.abs_diff(expected) <= 1,
                "{metric:?}: {half} vs {expected}"
            );

            // The factor is bounded by route_capacity_max_factor.
            let bounded = cfg.clone().with_route_capacity_max_factor_pct(200);
            let capped = single_hop_cost(utilized(1_000_000), level, metric, &bounded);
            assert_eq!(capped, idle * 2, "{metric:?} capped at 2x");
            // Utilization above 100% does not exceed the bound.
            let over = single_hop_cost(utilized(u32::MAX), level, metric, &cfg);
            assert_eq!(over, saturated, "{metric:?} clamps utilization to 1.0");
        }
    }

    #[test]
    fn voice_impairment_rises_with_utilization_but_is_bounded_by_eight_points() {
        let cfg = cfg();
        let level = ServiceLevel::BestEffort;
        let metric = RoutingMetric::ConversationalQuality;
        let idle = single_hop_cost(LinkLoad::default(), level, metric, &cfg);

        let saturated = single_hop_cost(utilized(1_000_000), level, metric, &cfg);
        let delta = saturated as i64 - idle as i64;
        assert!(
            (delta - 80_000).abs() <= 1,
            "8 impairment points * 10_000, got {delta}"
        );

        // x = 0.5 -> 8 * 0.25 = 2 points.
        let half = single_hop_cost(utilized(850_000), level, metric, &cfg);
        assert!(((half as i64 - idle as i64) - 20_000).abs() <= 1);
        assert!(idle < half && half < saturated, "monotone in utilization");

        // Never more than 8 points, whatever the advertised value.
        let over = single_hop_cost(utilized(u32::MAX), level, metric, &cfg);
        assert_eq!(over, saturated);
        // Below the knee: nothing.
        assert_eq!(
            single_hop_cost(utilized(650_000), level, metric, &cfg),
            idle
        );
        // The capacity switch is honoured.
        let off = cfg.clone().with_route_capacity_enabled(false);
        assert_eq!(
            single_hop_cost(utilized(1_000_000), level, metric, &off),
            single_hop_cost(LinkLoad::default(), level, metric, &off)
        );
    }

    #[test]
    fn best_effort_cost_ignores_utilization() {
        let cfg = cfg();
        for level in ALL_LEVELS {
            assert_eq!(
                single_hop_cost(
                    utilized(1_000_000),
                    level,
                    RoutingMetric::BestEffortCost,
                    &cfg
                ),
                single_hop_cost(
                    LinkLoad::default(),
                    level,
                    RoutingMetric::BestEffortCost,
                    &cfg
                ),
                "{level:?}"
            );
        }
    }

    #[test]
    fn legacy_idle_throughput_term_is_unchanged_by_capacity() {
        // Finding F1: the throughput penalty keys on observed_sent_bps, not on
        // the delivery estimate; an idle link keeps its legacy surcharge.
        let cfg = cfg();
        let idle_link = |observed_sent_bps: u64| LinkAdvertised {
            observed_sent_bps,
            ..plain_link(2, 10_000)
        };
        let cost = |link: LinkAdvertised| {
            compute_on_graph(
                &direct_only_graph(link),
                1,
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &cfg,
            )[&2]
                .cost
        };
        assert!(cost(idle_link(0)) > cost(idle_link(1_000_000)));
        // A below-knee estimate does not alter either side of that gap.
        let with_estimate = |observed_sent_bps: u64| LinkAdvertised {
            load: utilized(500_000),
            ..idle_link(observed_sent_bps)
        };
        assert_eq!(cost(with_estimate(0)), cost(idle_link(0)));
        assert_eq!(cost(with_estimate(1_000_000)), cost(idle_link(1_000_000)));
    }

    // ── Voice route stability: usage term (D1), stretch cap (D2), hysteresis (D3) ──

    const CQ: RoutingMetric = RoutingMetric::ConversationalQuality;
    const BE: ServiceLevel = ServiceLevel::BestEffort;

    /// Voice routing as it behaved before the three fixes.
    fn legacy_voice_cfg() -> OverlayConfig {
        cfg()
            .with_route_voice_usage_throughput_term_enabled(true)
            .with_route_voice_max_stretch_pct(0)
            .with_route_voice_switch_margin_points(0)
            .with_route_voice_hop_penalty_points(0.0)
    }

    /// Only the usage-throughput fix: no stretch cap, no hysteresis, no
    /// per-hop penalty.
    fn d1_only_voice_cfg() -> OverlayConfig {
        cfg()
            .with_route_voice_usage_throughput_term_enabled(false)
            .with_route_voice_max_stretch_pct(0)
            .with_route_voice_switch_margin_points(0)
            .with_route_voice_hop_penalty_points(0.0)
    }

    /// The voice configuration of the previous change (cap 150% / +80 ms, margin 3,
    /// no per-hop penalty), pinned so the cap and hysteresis mechanics tests keep
    /// their numbers whatever the defaults become. `shipped_voice_cfg` is the
    /// current default.
    fn fixed_voice_cfg() -> OverlayConfig {
        cfg()
            .with_route_voice_usage_throughput_term_enabled(false)
            .with_route_voice_max_stretch_pct(150)
            .with_route_voice_max_extra_delay_ms(80)
            .with_route_voice_switch_margin_points(3)
            .with_route_voice_hop_penalty_points(0.0)
    }

    /// The shipped defaults, spelled out (cap 150% / +30 ms, margin 3, 1 point
    /// per hop).
    fn shipped_voice_cfg() -> OverlayConfig {
        cfg()
            .with_route_voice_usage_throughput_term_enabled(false)
            .with_route_voice_max_stretch_pct(150)
            .with_route_voice_max_extra_delay_ms(30)
            .with_route_voice_switch_margin_points(3)
            .with_route_voice_hop_penalty_points(1.0)
    }

    fn voice_link(
        neighbor: NodeIdentifier,
        rtt_us: u64,
        loss_ppm: u32,
        observed_sent_bps: u64,
    ) -> LinkAdvertised {
        LinkAdvertised {
            jitter_us: 3_000,
            observed_sent_bps,
            ..lossy_link(neighbor, rtt_us, loss_ppm, 0)
        }
    }

    fn voice_route(
        graph: &RoutingGraph,
        cfg: &OverlayConfig,
        dst: NodeIdentifier,
    ) -> Option<RouteEntry> {
        super::super::RoutingTables::from_graph(graph, 1, cfg).lookup_with_metric(dst, BE, CQ)
    }

    /// Grafana evidence: 1 = JP, 2 = WZ, 3 = EU, 4 = LAX, optional 5 = a short
    /// relay. Direct JP-WZ: RTT 100 ms, jitter 3 ms, `direct_loss_ppm`, sends
    /// 14 B/s. Detour JP-EU-WZ: 256 ms + 193 ms, JP-EU busy, EU-WZ at 3.9 kB/s.
    /// 1-4-3-2 is the US detour.
    fn jp_wz_graph(direct_loss_ppm: u32, with_short_relay: bool) -> RoutingGraph {
        let mut jp = vec![
            voice_link(2, 100_000, direct_loss_ppm, 14),
            voice_link(3, 256_000, 0, 30_000),
            voice_link(4, 110_000, 0, 30_000),
        ];
        let mut entries = vec![
            lsa_with_links(2, vec![voice_link(1, 100_000, 0, 14)]),
            lsa_with_links(3, vec![voice_link(2, 193_000, 0, 3_900)]),
            lsa_with_links(4, vec![voice_link(3, 140_000, 0, 30_000)]),
        ];
        if with_short_relay {
            jp.push(voice_link(5, 60_000, 0, 30_000));
            entries.push(lsa_with_links(5, vec![voice_link(2, 70_000, 0, 30_000)]));
        }
        entries.push(lsa_with_links(1, jp));
        RoutingGraph::from_entries(&entries)
    }

    #[test]
    fn voice_usage_throughput_term_sends_idle_direct_link_around_the_world() {
        let graph = jp_wz_graph(0, false);

        // Legacy: the idle direct link (14 B/s, +20 points) loses to the EU
        // detour even though the detour is ~2.5x the delay.
        let legacy = voice_route(&graph, &legacy_voice_cfg(), 2).expect("legacy route");
        assert_eq!(legacy.next_hop, 3, "legacy cost model detours via EU");
        assert!(
            (168_000..=168_700).contains(&legacy.cost),
            "legacy 1-3-2 cost {}",
            legacy.cost
        );

        // Fix D1 alone: no throughput impairment, the direct link wins at
        // 0.024 * 70 ms = 1.68 points.
        let fixed = voice_route(&graph, &d1_only_voice_cfg(), 2).expect("route");
        assert_eq!(fixed.next_hop, 2);
        assert!((fixed.cost as i64 - 16_800).abs() <= 2, "{}", fixed.cost);
        assert_eq!(fixed.latency_us, 70_000);
        assert_eq!(
            voice_route(&graph, &fixed_voice_cfg(), 2).unwrap().next_hop,
            2
        );
    }

    #[test]
    fn voice_edge_cost_ignores_own_sent_rate_unless_the_legacy_switch_is_on() {
        let cost =
            |sent_bps: u64, level: ServiceLevel, metric: RoutingMetric, cfg: &OverlayConfig| {
                compute_on_graph(
                    &direct_only_graph(voice_link(2, 100_000, 0, sent_bps)),
                    1,
                    level,
                    metric,
                    cfg,
                )[&2]
                    .cost
            };
        let sent = [0, 14, 3_900, 23_999, 24_000, 1_000_000];
        let legacy = legacy_voice_cfg();
        let fixed = d1_only_voice_cfg();

        let fixed_costs: Vec<u64> = sent.iter().map(|s| cost(*s, BE, CQ, &fixed)).collect();
        assert!(
            fixed_costs.windows(2).all(|pair| pair[0] == pair[1]),
            "no throughput term by default: {fixed_costs:?}"
        );

        // Switch on: exactly the legacy formula, monotone in the sent rate and
        // flat from the 24 kB/s reference up.
        for s in sent {
            let expected = ((conversational_impairment(100_000.0, 3_000.0, s as f64, 0)) * 10_000.0)
                .ceil()
                .max(1.0) as u64;
            assert_eq!(cost(s, BE, CQ, &legacy), expected, "{s} B/s");
        }
        let legacy_costs: Vec<u64> = sent.iter().map(|s| cost(*s, BE, CQ, &legacy)).collect();
        assert!(legacy_costs[0] > legacy_costs[2] && legacy_costs[2] > legacy_costs[3]);
        assert_eq!(legacy_costs[4], legacy_costs[5]);
        assert!(legacy_costs[0] > fixed_costs[0]);

        // Only the ConversationalQuality edge cost moves; Reliable and RLL
        // keep their own throughput/jitter terms.
        for (level, metric) in [
            (ServiceLevel::Reliable, RoutingMetric::ReliableCost),
            (
                ServiceLevel::ReliableLowLatency,
                RoutingMetric::ReliableLowLatencyCost,
            ),
            (BE, RoutingMetric::BestEffortCost),
        ] {
            for s in sent {
                assert_eq!(
                    cost(s, level, metric, &legacy),
                    cost(s, level, metric, &fixed),
                    "{metric:?} at {s} B/s"
                );
            }
        }
        assert!(
            cost(
                0,
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &fixed
            ) > cost(
                1_000_000,
                ServiceLevel::Reliable,
                RoutingMetric::ReliableCost,
                &fixed
            ),
            "the Reliable throughput term is untouched"
        );
    }

    #[test]
    fn voice_two_percent_loss_on_direct_link_is_held_by_the_stretch_cap() {
        let graph = jp_wz_graph(20_000, false);

        // Without a cap, ~2% apparent loss (8.6 points) pushes voice to the EU
        // detour (6.3 points) at 264.5 ms instead of 70 ms.
        let uncapped = voice_route(&graph, &d1_only_voice_cfg(), 2).expect("route");
        assert_eq!(uncapped.next_hop, 3);
        assert_eq!(uncapped.latency_us, 264_500);

        // Cap = max(70 * 150%, 70 + 80) = 150 ms: the US/EU detours (264.5 ms,
        // 281.5 ms) are over it, so the minimum-latency (direct) route is used.
        let capped = voice_route(&graph, &fixed_voice_cfg(), 2).expect("route");
        assert_eq!(capped.next_hop, 2);
        assert_eq!(capped.latency_us, 70_000);
        let loss_points = 95.0 * 2.0 / (2.0 + 20.0);
        let expected = ((0.024 * 70.0 + loss_points) * 10_000.0) as i64;
        assert!(
            (capped.cost as i64 - expected).abs() <= 2,
            "cost of the min-latency path is its own cost, got {}",
            capped.cost
        );
    }

    #[test]
    fn voice_stretch_cap_still_allows_a_short_alternative() {
        // 1-5-2 is 60 + 70 = 130 ms RTT (105 ms effective): within the 150 ms
        // cap and far cheaper than the lossy direct link.
        let graph = jp_wz_graph(20_000, true);
        let route = voice_route(&graph, &fixed_voice_cfg(), 2).expect("route");
        assert_eq!(route.next_hop, 5);
        assert_eq!(route.latency_us, 105_000);
    }

    #[test]
    fn voice_latency_cap_arithmetic() {
        let cfg = cfg()
            .with_route_voice_max_stretch_pct(150)
            .with_route_voice_max_extra_delay_ms(80);
        // min 100 ms: max(150, 180) ms.
        assert_eq!(voice_latency_cap_us(100_000, &cfg), Some(180_000));
        // min 400 ms: max(600, 480) ms.
        assert_eq!(voice_latency_cap_us(400_000, &cfg), Some(600_000));
        // Crossover at 160 ms: both bounds are 240 ms.
        assert_eq!(voice_latency_cap_us(160_000, &cfg), Some(240_000));
        // Extra delay 0: the percentage alone.
        assert_eq!(
            voice_latency_cap_us(100_000, &cfg.clone().with_route_voice_max_extra_delay_ms(0)),
            Some(150_000)
        );
        // Stretch 0 disables the cap.
        assert_eq!(
            voice_latency_cap_us(100_000, &cfg.clone().with_route_voice_max_stretch_pct(0)),
            None
        );
        // No overflow.
        assert_eq!(voice_latency_cap_us(u64::MAX, &cfg), Some(u64::MAX));
    }

    /// Direct JP-WZ (100 ms RTT, 5% loss) against a relay whose two hops have
    /// RTT `relay_hop_rtt_us` and `relay_hop2_rtt_us`.
    fn cap_boundary_graph(relay_hop_rtt_us: u64, relay_hop2_rtt_us: u64) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    voice_link(2, 100_000, 50_000, 30_000),
                    voice_link(3, relay_hop_rtt_us, 0, 30_000),
                ],
            ),
            lsa_with_links(3, vec![voice_link(2, relay_hop2_rtt_us, 0, 30_000)]),
            lsa_with_links(2, vec![]),
        ])
    }

    #[test]
    fn voice_stretch_cap_boundary_exactly_at_cap_is_allowed_and_above_is_rejected() {
        // Minimum latency 70 ms (direct): cap = max(105, 150) = 150 ms.
        // Relay latency = (rtt1 + rtt2) / 2 + 2 * 20 ms.
        let at_cap = cap_boundary_graph(110_000, 110_000);
        let route = voice_route(&at_cap, &fixed_voice_cfg(), 2).expect("route");
        assert_eq!(route.latency_us, 150_000);
        assert_eq!(route.next_hop, 3, "exactly at the cap is allowed");

        let above = cap_boundary_graph(112_000, 110_000);
        let route = voice_route(&above, &fixed_voice_cfg(), 2).expect("route");
        assert_eq!(route.next_hop, 2, "151 ms is over the cap");
        assert_eq!(route.latency_us, 70_000);

        // stretch 0 disables the cap: the same graph takes the relay again.
        let off = fixed_voice_cfg().with_route_voice_max_stretch_pct(0);
        let route = voice_route(&above, &off, 2).expect("route");
        assert_eq!(route.next_hop, 3);
        assert_eq!(route.latency_us, 151_000);

        // A larger extra allowance admits it.
        let wider = fixed_voice_cfg().with_route_voice_max_extra_delay_ms(81);
        assert_eq!(voice_route(&above, &wider, 2).unwrap().next_hop, 3);
    }

    #[test]
    fn voice_stretch_cap_keeps_the_destination_set_and_the_congestion_rescue() {
        // Node 2 is reachable only over a BestEffort-congested edge: the
        // congestion rescue still gives it a route with the cap enabled.
        let load = LinkLoad::default().with_congested_levels(level_bit(BE));
        let graph = direct_only_graph(loaded_link(2, 10_000, load));
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &fixed_voice_cfg());
        assert_eq!(
            tables.lookup_with_metric(2, BE, CQ).map(|r| r.next_hop),
            Some(2)
        );
    }

    #[test]
    fn voice_switch_margin_is_the_larger_of_points_and_five_percent() {
        let cfg = cfg().with_route_voice_switch_margin_points(3);
        assert_eq!(voice_switch_margin_cost(100_000, &cfg), 30_000);
        assert_eq!(voice_switch_margin_cost(600_000, &cfg), 30_000);
        assert_eq!(voice_switch_margin_cost(1_000_000, &cfg), 50_000);
        let off = cfg.clone().with_route_voice_switch_margin_points(0);
        assert_eq!(voice_switch_margin_cost(1_000_000, &off), 0);

        // Within the margin keeps (inclusive), above it switches.
        assert!(voice_keep_previous_hop(130_000, 100_000, &cfg));
        assert!(!voice_keep_previous_hop(130_001, 100_000, &cfg));
        assert!(voice_keep_previous_hop(1_050_000, 1_000_000, &cfg));
        assert!(!voice_keep_previous_hop(1_050_001, 1_000_000, &cfg));
        // Disabled: never keep, even when the costs are equal.
        assert!(!voice_keep_previous_hop(100_000, 100_000, &off));
    }

    /// Node 1 reaches node 2 through relay 3 (two hops of `rtt3_us`) or relay 4
    /// (two hops of `rtt4_us`).
    fn two_relay_graph(rtt3_us: u64, rtt4_us: u64) -> RoutingGraph {
        two_relay_graph_with(
            [
                voice_link(3, rtt3_us, 0, 30_000),
                voice_link(2, rtt3_us, 0, 30_000),
            ],
            [
                voice_link(4, rtt4_us, 0, 30_000),
                voice_link(2, rtt4_us, 0, 30_000),
            ],
        )
    }

    fn two_relay_graph_with(via3: [LinkAdvertised; 2], via4: [LinkAdvertised; 2]) -> RoutingGraph {
        let [first3, second3] = via3;
        let [first4, second4] = via4;
        RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![first3, first4]),
            lsa_with_links(3, vec![second3]),
            lsa_with_links(4, vec![second4]),
            lsa_with_links(2, vec![]),
        ])
    }

    /// A previously published voice table that routes node 2 via `next_hop`.
    fn previous_voice_tables(next_hop: NodeIdentifier) -> super::super::RoutingTables {
        let mut previous = super::super::RoutingTables::empty();
        previous.insert_table(
            CQ,
            BE,
            HashMap::from([(
                2,
                RouteEntry {
                    next_hop,
                    cost: 1,
                    latency_us: 1,
                },
            )]),
        );
        previous
    }

    /// Hysteresis only: no stretch cap.
    fn hysteresis_cfg() -> OverlayConfig {
        fixed_voice_cfg().with_route_voice_max_stretch_pct(0)
    }

    fn route_with_previous(
        graph: &RoutingGraph,
        cfg: &OverlayConfig,
        previous_hop: NodeIdentifier,
    ) -> RouteEntry {
        let mut tables = super::super::RoutingTables::from_graph(graph, 1, cfg);
        tables.apply_voice_hysteresis(&previous_voice_tables(previous_hop), 1, cfg);
        tables.lookup_with_metric(2, BE, CQ).expect("route")
    }

    fn via_cost(graph: &RoutingGraph, cfg: &OverlayConfig, hop: NodeIdentifier) -> RouteEntry {
        super::super::RoutingTables::from_graph(graph, 1, cfg)
            .lookup_via_first_hop_with_metric(1, 2, BE, CQ, &HashSet::new(), hop)
            .expect("via route")
    }

    #[test]
    fn voice_hysteresis_keeps_the_previous_hop_within_the_margin() {
        let cfg = hysteresis_cfg();
        // via 3: 2 x 200 ms RTT (5.76 points), via 4: 2 x 160 ms (4.80): the new
        // best (4) is better by ~0.96 points, inside the 3-point margin.
        let graph = two_relay_graph(200_000, 160_000);
        let head = super::super::RoutingTables::from_graph(&graph, 1, &cfg)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(head.next_hop, 4, "HEAD picks the new best");
        let old = via_cost(&graph, &cfg, 3);
        let gap = old.cost - head.cost;
        assert!(
            gap > 0 && gap <= voice_switch_margin_cost(head.cost, &cfg),
            "{gap}"
        );

        let kept = route_with_previous(&graph, &cfg, 3);
        assert_eq!(kept.next_hop, 3);
        assert_eq!(kept.cost, old.cost, "the kept route carries its own cost");
        assert_eq!(kept.latency_us, old.latency_us);
    }

    #[test]
    fn voice_hysteresis_switches_when_the_new_best_is_better_by_more_than_the_margin() {
        let cfg = hysteresis_cfg();
        // via 4 at 2 x 40 ms (1.92 points) against via 3 at 2 x 200 ms (5.76):
        // 3.84 points better, over the 3-point margin.
        let graph = two_relay_graph(200_000, 40_000);
        let head = via_cost(&graph, &cfg, 4);
        let old = via_cost(&graph, &cfg, 3);
        assert!(old.cost - head.cost > voice_switch_margin_cost(head.cost, &cfg));
        assert_eq!(route_with_previous(&graph, &cfg, 3).next_hop, 4);
    }

    #[test]
    fn voice_hysteresis_never_keeps_an_invalid_previous_hop() {
        let cfg = hysteresis_cfg();
        // Previous hop 3 would be inside the margin, but its first edge is
        // excluded for BestEffort now.
        let mut first = voice_link(3, 200_000, 0, 30_000);
        first.excluded_levels = level_bit(BE);
        let graph = two_relay_graph_with(
            [first, voice_link(2, 200_000, 0, 30_000)],
            [
                voice_link(4, 160_000, 0, 30_000),
                voice_link(2, 160_000, 0, 30_000),
            ],
        );
        assert_eq!(route_with_previous(&graph, &cfg, 3).next_hop, 4);

        // Same with the excluded edge past the first hop (3 -> 2): the new best
        // is 4 either way, and the old hop has no valid path at all.
        let mut second = voice_link(2, 200_000, 0, 30_000);
        second.excluded_levels = level_bit(BE);
        let graph = two_relay_graph_with(
            [voice_link(3, 200_000, 0, 30_000), second],
            [
                voice_link(4, 160_000, 0, 30_000),
                voice_link(2, 160_000, 0, 30_000),
            ],
        );
        assert_eq!(route_with_previous(&graph, &cfg, 3).next_hop, 4);

        // A previous hop that is not a neighbour any more.
        let graph = two_relay_graph(200_000, 160_000);
        assert_eq!(route_with_previous(&graph, &cfg, 9).next_hop, 4);
    }

    #[test]
    fn voice_hysteresis_margin_zero_is_the_head_behaviour() {
        let off = hysteresis_cfg().with_route_voice_switch_margin_points(0);
        let graph = two_relay_graph(200_000, 160_000);
        assert_eq!(route_with_previous(&graph, &off, 3).next_hop, 4);
    }

    #[test]
    fn voice_hysteresis_leaves_other_destinations_and_tables_alone() {
        let cfg = hysteresis_cfg();
        let graph = two_relay_graph(200_000, 160_000);
        let fresh = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        let mut tables = fresh.clone();

        // Previous hop equal to the new best: unchanged. Destination missing
        // from the previous table: unchanged. Previous-only destination: not
        // resurrected.
        let mut previous = previous_voice_tables(4);
        let mut table = previous.for_metric_level(CQ, BE).clone();
        table.insert(
            77,
            RouteEntry {
                next_hop: 3,
                cost: 1,
                latency_us: 1,
            },
        );
        previous.insert_table(CQ, BE, table);
        tables.apply_voice_hysteresis(&previous, 1, &cfg);
        for metric in ALL_METRICS {
            for level in ALL_LEVELS {
                assert_eq!(
                    tables.for_metric_level(metric, level),
                    fresh.for_metric_level(metric, level),
                    "{metric:?}/{level:?}"
                );
            }
        }

        // Keeping a previous hop only rewrites the voice (CQ, BestEffort) table.
        let mut kept = fresh.clone();
        kept.apply_voice_hysteresis(&previous_voice_tables(3), 1, &cfg);
        assert_eq!(kept.for_metric_level(CQ, BE)[&2].next_hop, 3);
        for metric in ALL_METRICS {
            for level in ALL_LEVELS {
                if (metric, level) != (CQ, BE) {
                    assert_eq!(
                        kept.for_metric_level(metric, level),
                        fresh.for_metric_level(metric, level),
                        "{metric:?}/{level:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn voice_hysteresis_cannot_hold_a_route_over_the_stretch_cap() {
        // via 3: 2 x 300 ms RTT, no loss (8.16 points, 340 ms). via 4:
        // 2 x 40 ms with ~1.17% loss on the first hop (7.16 points, 80 ms).
        // 4 is better by ~1 point, inside the margin, but 3 is over the cap
        // max(1.5 * 80, 80 + 80) = 160 ms.
        let graph = two_relay_graph_with(
            [
                voice_link(3, 300_000, 0, 30_000),
                voice_link(2, 300_000, 0, 30_000),
            ],
            [
                voice_link(4, 40_000, 11_676, 30_000),
                voice_link(2, 40_000, 0, 30_000),
            ],
        );
        let no_cap = hysteresis_cfg();
        let head = super::super::RoutingTables::from_graph(&graph, 1, &no_cap)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(head.next_hop, 4);
        let old = via_cost(&graph, &no_cap, 3);
        assert!(old.cost - head.cost <= voice_switch_margin_cost(head.cost, &no_cap));
        assert_eq!(route_with_previous(&graph, &no_cap, 3).next_hop, 3);

        let with_cap = fixed_voice_cfg();
        assert!(old.latency_us > voice_latency_cap_us(80_000, &with_cap).unwrap());
        assert_eq!(route_with_previous(&graph, &with_cap, 3).next_hop, 4);
    }

    /// Deterministic pseudo-random graph of nodes 1..=`nodes`.
    fn random_voice_graph(seed: u64, nodes: NodeIdentifier) -> RoutingGraph {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03;
        let mut next = move |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        let mut entries = Vec::new();
        for origin in 1..=nodes {
            let mut links = Vec::new();
            for neighbor in 1..=nodes {
                if neighbor == origin || next(10) >= 6 {
                    continue;
                }
                links.push(LinkAdvertised {
                    jitter_us: next(9) * 1_000,
                    observed_sent_bps: [0, 14, 3_900, 50_000][next(4) as usize],
                    ..lossy_link(
                        neighbor,
                        (5 + next(400)) * 2_000,
                        (next(4) * 10_000) as u32,
                        0,
                    )
                });
            }
            entries.push(lsa_with_links(origin, links));
        }
        RoutingGraph::from_entries(&entries)
    }

    #[test]
    fn voice_switches_off_reproduce_head_tables_on_random_graphs() {
        let legacy = legacy_voice_cfg();
        for seed in 0..40 {
            let graph = random_voice_graph(seed, 7);
            let mut tables = super::super::RoutingTables::from_graph(&graph, 1, &legacy);
            for metric in ALL_METRICS {
                for level in ALL_LEVELS {
                    assert_eq!(
                        tables.for_metric_level(metric, level),
                        &compute_on_graph(&graph, 1, level, metric, &legacy),
                        "seed {seed} {metric:?}/{level:?}"
                    );
                }
            }
            // Hysteresis with the margin off is a no-op, whatever was published.
            let before = tables.clone();
            let previous = super::super::RoutingTables::from_graph(
                &random_voice_graph(seed + 1_000, 7),
                1,
                &legacy,
            );
            tables.apply_voice_hysteresis(&previous, 1, &legacy);
            for metric in ALL_METRICS {
                for level in ALL_LEVELS {
                    assert_eq!(
                        tables.for_metric_level(metric, level),
                        before.for_metric_level(metric, level),
                        "seed {seed} {metric:?}/{level:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn voice_fixes_only_touch_the_voice_table_on_random_graphs() {
        let legacy = legacy_voice_cfg();
        let fixed = fixed_voice_cfg();
        for seed in 0..40 {
            let graph = random_voice_graph(seed, 7);
            let old = super::super::RoutingTables::from_graph(&graph, 1, &legacy);
            let new = super::super::RoutingTables::from_graph(&graph, 1, &fixed);
            for metric in ALL_METRICS {
                for level in ALL_LEVELS {
                    if metric == CQ {
                        // ConversationalQuality edge costs change, but not
                        // which destinations are reachable.
                        let keys = |tables: &super::super::RoutingTables| {
                            let mut keys: Vec<_> = tables
                                .for_metric_level(metric, level)
                                .keys()
                                .copied()
                                .collect();
                            keys.sort_unstable();
                            keys
                        };
                        assert_eq!(keys(&old), keys(&new), "seed {seed} {level:?}");
                    } else {
                        assert_eq!(
                            old.for_metric_level(metric, level),
                            new.for_metric_level(metric, level),
                            "seed {seed} {metric:?}/{level:?}"
                        );
                    }
                }
            }
        }
    }

    /// Minimum path latency to every node over the BestEffort voice
    /// adjacency, by Bellman-Ford (independent of the production Dijkstra).
    fn brute_force_min_latency(
        graph: &RoutingGraph,
        cfg: &OverlayConfig,
    ) -> HashMap<NodeIdentifier, u64> {
        let adjacency = adjacency_for(graph, BE, CQ, cfg);
        let mut best = HashMap::from([(1, 0u64)]);
        for _ in 0..graph.active_len() {
            for (origin, edges) in &adjacency {
                let Some(base) = best.get(origin).copied() else {
                    continue;
                };
                if *origin != 1 && graph.transit_disabled(*origin) {
                    continue;
                }
                for (neighbor, edge) in edges {
                    let candidate = base + edge.latency_us;
                    if best.get(neighbor).is_none_or(|known| candidate < *known) {
                        best.insert(*neighbor, candidate);
                    }
                }
            }
        }
        best
    }

    #[test]
    fn voice_stretch_cap_holds_on_random_graphs() {
        let capped = fixed_voice_cfg().with_route_voice_switch_margin_points(0);
        let uncapped = capped.clone().with_route_voice_max_stretch_pct(0);
        for seed in 0..40 {
            let graph = random_voice_graph(seed, 7);
            let min_latency = brute_force_min_latency(&graph, &capped);
            let with_cap = super::super::RoutingTables::from_graph(&graph, 1, &capped);
            let without = super::super::RoutingTables::from_graph(&graph, 1, &uncapped);
            let table = with_cap.for_metric_level(CQ, BE);
            assert_eq!(table.len(), without.for_metric_level(CQ, BE).len());
            for (dst, route) in table {
                let cap = voice_latency_cap_us(min_latency[dst], &capped).expect("cap on");
                assert!(
                    route.latency_us <= cap,
                    "seed {seed} dst {dst}: {} over cap {cap}",
                    route.latency_us
                );
                let raw = &without.for_metric_level(CQ, BE)[dst];
                if raw.latency_us <= cap {
                    assert_eq!(
                        route, raw,
                        "seed {seed} dst {dst}: within the cap nothing changes"
                    );
                } else {
                    // Over the cap: the cheapest route within the cap, among
                    // the per-first-hop routes and the minimum-latency route.
                    let adjacency = adjacency_for(&graph, BE, CQ, &capped);
                    let fastest = min_latency_routes_on(&graph.transit_disabled, 1, &adjacency);
                    let mut expected_cost = fastest[dst].cost;
                    for hop in 2..=7 {
                        if let Some(via) = without.lookup_via_first_hop_at_level(
                            1,
                            *dst,
                            BE,
                            CQ,
                            &HashSet::new(),
                            hop,
                        ) && via.latency_us <= cap
                        {
                            expected_cost = expected_cost.min(via.cost);
                        }
                    }
                    assert_eq!(
                        route.cost, expected_cost,
                        "seed {seed} dst {dst}: over the cap the cheapest route within it is used"
                    );
                }
            }
        }
    }

    // ── Voice cap: cheapest route within the cap (B) and the distribution tree (A) ──

    /// Node 1 reaches node 2 directly (70 ms, 9% loss), through node 3
    /// (2 x 70 ms, 2.5% loss on the first hop) or through node 4 (2 x 140 ms,
    /// clean). Cost order: via 4 (6.7 points) < via 3 (13.9) < direct (31).
    fn cap_choice_graph() -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    voice_link(2, 100_000, 90_000, 30_000),
                    voice_link(3, 100_000, 25_000, 30_000),
                    voice_link(4, 240_000, 0, 30_000),
                ],
            ),
            lsa_with_links(3, vec![voice_link(2, 100_000, 0, 30_000)]),
            lsa_with_links(4, vec![voice_link(2, 240_000, 0, 30_000)]),
            lsa_with_links(2, vec![]),
        ])
    }

    #[test]
    fn voice_cap_picks_the_cheapest_route_within_the_cap_not_the_fastest() {
        let graph = cap_choice_graph();
        let d1_only = d1_only_voice_cfg();
        let uncapped = voice_route(&graph, &d1_only, 2).expect("route");
        let via_3 = via_cost(&graph, &d1_only, 3);
        let direct = via_cost(&graph, &d1_only, 2);
        assert_eq!((uncapped.next_hop, uncapped.latency_us), (4, 280_000));
        assert_eq!(via_3.latency_us, 140_000);
        assert_eq!(direct.latency_us, 70_000);
        assert!(
            uncapped.cost < via_3.cost && via_3.cost < direct.cost,
            "{} {} {}",
            uncapped.cost,
            via_3.cost,
            direct.cost
        );

        // Cap = max(1.5 * 70, 70 + 80) = 150 ms: via 4 (280 ms) is over it, and
        // via 3 (140 ms, 14 points) beats the 9%-loss direct link (31 points).
        let capped = voice_route(&graph, &fixed_voice_cfg(), 2).expect("route");
        assert_eq!(
            capped.next_hop, 3,
            "the cap must not pick the lossy fastest path"
        );
        assert_eq!(capped, via_3);
    }

    fn sorted_tree(
        graph: &RoutingGraph,
        cfg: &OverlayConfig,
        recipients: &[NodeIdentifier],
        excluded: &[(NodeIdentifier, NodeIdentifier)],
    ) -> Vec<(NodeIdentifier, NodeIdentifier)> {
        super::super::RoutingTables::from_graph(graph, 1, cfg).multicast_tree_edges_avoiding(
            1,
            recipients,
            BE,
            CQ,
            &excluded.iter().copied().collect(),
        )
    }

    #[test]
    fn voice_tree_applies_the_stretch_cap_and_the_cheapest_route_within_it() {
        let graph = cap_choice_graph();
        // The cap off is the HEAD tree: the cost optimum through node 4.
        let off = fixed_voice_cfg().with_route_voice_max_stretch_pct(0);
        assert_eq!(sorted_tree(&graph, &off, &[2], &[]), vec![(1, 4), (4, 2)]);
        assert_eq!(
            sorted_tree(&graph, &off, &[2, 3, 4], &[]),
            vec![(1, 3), (1, 4), (4, 2)]
        );

        // Cap on: recipient 2 is served by the cheapest path within 150 ms
        // (through 3), exactly like its unicast route.
        let on = fixed_voice_cfg();
        assert_eq!(sorted_tree(&graph, &on, &[2], &[]), vec![(1, 3), (3, 2)]);
        assert_eq!(
            sorted_tree(&graph, &on, &[2, 3, 4], &[]),
            vec![(1, 3), (1, 4), (3, 2)]
        );
        assert_eq!(voice_route(&graph, &on, 2).unwrap().next_hop, 3);
    }

    #[test]
    fn voice_tree_cap_never_uses_an_excluded_edge() {
        let graph = cap_choice_graph();
        // The failed-edge exclusion removes (1, 3): the only path within the
        // cap is the direct link, the 280 ms path through 4 stays over it.
        assert_eq!(
            sorted_tree(&graph, &fixed_voice_cfg(), &[2], &[(1, 3)]),
            vec![(1, 2)]
        );
        // With (1, 2) failed instead, via 3 is both within the cap and cheaper.
        assert_eq!(
            sorted_tree(&graph, &fixed_voice_cfg(), &[2], &[(1, 2)]),
            vec![(1, 3), (3, 2)]
        );
    }

    #[test]
    fn voice_tree_cap_never_uses_a_loss_excluded_edge() {
        // The 70 ms direct link is loss-excluded for BestEffort: the cap is
        // measured against the fastest *eligible* path, so 4 (280 ms, clean)
        // is the minimum-latency path and the tree must go through it, never
        // over the excluded direct link.
        let mut direct = voice_link(2, 100_000, 90_000, 30_000);
        direct.excluded_levels = level_bit(BE);
        let graph = RoutingGraph::from_entries(&[
            lsa_with_links(1, vec![direct, voice_link(4, 240_000, 0, 30_000)]),
            lsa_with_links(4, vec![voice_link(2, 240_000, 0, 30_000)]),
            lsa_with_links(2, vec![]),
        ]);
        assert_eq!(
            sorted_tree(&graph, &fixed_voice_cfg(), &[2], &[]),
            vec![(1, 4), (4, 2)]
        );
    }

    /// Latency of every node of `edges` along the tree, asserting it is a
    /// tree (one parent per node, every chain reaches node 1).
    fn tree_latencies(
        adjacency: &HashMap<NodeIdentifier, Vec<(NodeIdentifier, EdgeCost)>>,
        edges: &[(NodeIdentifier, NodeIdentifier)],
    ) -> HashMap<NodeIdentifier, u64> {
        let mut parent = HashMap::new();
        for (from, to) in edges {
            assert!(
                parent.insert(*to, *from).is_none(),
                "node {to} has two parents in {edges:?}"
            );
        }
        let mut out = HashMap::from([(1, 0)]);
        for node in parent.keys() {
            let (mut latency, mut current) = (0, *node);
            for _ in 0..=edges.len() {
                if current == 1 {
                    break;
                }
                let from = *parent
                    .get(&current)
                    .unwrap_or_else(|| panic!("{current} is detached in {edges:?}"));
                latency += adjacency[&from]
                    .iter()
                    .filter(|(neighbor, _)| *neighbor == current)
                    .map(|(_, edge)| edge.latency_us)
                    .min()
                    .expect("tree edge is in the adjacency");
                current = from;
            }
            assert_eq!(current, 1, "cycle in {edges:?}");
            out.insert(*node, latency);
        }
        out
    }

    #[test]
    fn voice_tree_cap_holds_on_random_graphs() {
        let capped = fixed_voice_cfg();
        let uncapped = capped.clone().with_route_voice_max_stretch_pct(0);
        let mut changed = 0;
        for seed in 0..60 {
            let graph = random_voice_graph(seed, 7);
            let min_latency = brute_force_min_latency(&graph, &capped);
            let adjacency = adjacency_for(&graph, BE, CQ, &capped);
            let tables = super::super::RoutingTables::from_graph(&graph, 1, &capped);
            let mut dsts: Vec<_> = tables.for_metric_level(CQ, BE).keys().copied().collect();
            dsts.sort_unstable();
            let raw = sorted_tree(&graph, &uncapped, &dsts, &[]);
            let tree = sorted_tree(&graph, &capped, &dsts, &[]);
            let latencies = tree_latencies(&adjacency, &tree);
            let raw_latencies = tree_latencies(&adjacency, &raw);
            let within = |latencies: &HashMap<NodeIdentifier, u64>| {
                dsts.iter().all(|dst| {
                    voice_latency_cap_us(min_latency[dst], &capped)
                        .is_some_and(|cap| latencies[dst] <= cap)
                })
            };
            assert!(within(&latencies), "seed {seed}: {tree:?} over the cap");
            if within(&raw_latencies) {
                assert_eq!(tree, raw, "seed {seed}: a compliant tree is the HEAD tree");
            } else {
                changed += 1;
            }
        }
        assert!(
            changed >= 5,
            "the graphs must exercise the cap, got {changed}"
        );
    }

    /// Hysteresis keeps hop 3 in the table while the tree goes through 4: the
    /// recipient path cost must be the cost of the tree paths.
    #[test]
    fn voice_tree_recipient_path_cost_is_the_cost_of_the_tree_paths() {
        let cfg = hysteresis_cfg();
        let graph = two_relay_graph(200_000, 160_000);
        let mut tables = super::super::RoutingTables::from_graph(&graph, 1, &cfg);
        tables.apply_voice_hysteresis(&previous_voice_tables(3), 1, &cfg);
        let kept = tables.lookup_with_metric(2, BE, CQ).expect("route");
        let best = via_cost(&graph, &cfg, 4);
        assert_eq!(kept.next_hop, 3);
        assert!(kept.cost > best.cost);

        let edges = tables.multicast_tree_edges(1, &[2], BE, CQ);
        assert_eq!(edges, vec![(1, 4), (4, 2)]);
        assert_eq!(
            tables.tree_recipient_path_cost(1, &edges, &[2], BE, CQ),
            best.cost
        );

        // Capped: the tree detours to the cheapest route within the cap and
        // its cost is that route's cost (the capped table agrees).
        let graph = cap_choice_graph();
        let capped = fixed_voice_cfg();
        let tables = super::super::RoutingTables::from_graph(&graph, 1, &capped);
        let edges = tables.multicast_tree_edges(1, &[2, 4], BE, CQ);
        let direct_4 = tables
            .lookup_with_metric(4, BE, CQ)
            .expect("route to 4")
            .cost;
        let expected = via_cost(&graph, &capped, 3).cost + direct_4;
        assert_eq!(
            tables.tree_recipient_path_cost(1, &edges, &[2, 4], BE, CQ),
            expected
        );

        // Everything but voice keeps the table lookups.
        for (level, metric) in [
            (ServiceLevel::Reliable, RoutingMetric::ReliableCost),
            (BE, RoutingMetric::BestEffortCost),
        ] {
            let edges = tables.multicast_tree_edges(1, &[2], level, metric);
            assert_eq!(
                tables.tree_recipient_path_cost(1, &edges, &[2], level, metric),
                tables.lookup_with_metric(2, level, metric).unwrap().cost
            );
        }
    }

    // ── C1: per-hop voice penalty ──

    /// Full mesh of nodes 1, 2, 3 with `rtt_us` edges, except the 1 <-> 3 link
    /// (`rtt13_us`); node 1 reports `loss12_ppm` on its link to node 2. Each
    /// edge costs 0.024 * (rtt / 2 + 20) ms of effective delay in points.
    fn voice_mesh(rtt_us: u64, rtt13_us: u64, loss12_ppm: u32) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    voice_link(2, rtt_us, loss12_ppm, 0),
                    voice_link(3, rtt13_us, 0, 0),
                ],
            ),
            lsa_with_links(
                2,
                vec![voice_link(1, rtt_us, 0, 0), voice_link(3, rtt_us, 0, 0)],
            ),
            lsa_with_links(
                3,
                vec![voice_link(1, rtt13_us, 0, 0), voice_link(2, rtt_us, 0, 0)],
            ),
        ])
    }

    #[test]
    fn voice_hop_penalty_keeps_both_recipients_direct_on_an_equal_mesh() {
        let graph = voice_mesh(500, 500, 0);
        let cfg = shipped_voice_cfg();
        for dst in [2, 3] {
            let route = voice_route(&graph, &cfg, dst).expect("route");
            assert_eq!(route.next_hop, dst, "unicast to {dst} is direct");
        }
        assert_eq!(
            sorted_tree(&graph, &cfg, &[2, 3], &[]),
            vec![(1, 2), (1, 3)]
        );
    }

    #[test]
    fn voice_hop_penalty_is_what_prefers_direct_over_a_marginally_cheaper_relay() {
        // 1 <-> 3 at 45 ms RTT is 1.02 points; 1-2-3 over two 0.5 ms edges is
        // 2 x 0.486 = 0.972 points. A hair of cost noise: the relay wins
        // without the penalty and loses with one point per edge.
        let graph = voice_mesh(500, 45_000, 0);
        let off = shipped_voice_cfg().with_route_voice_hop_penalty_points(0.0);
        assert_eq!(voice_route(&graph, &off, 3).expect("route").next_hop, 2);
        assert_eq!(
            sorted_tree(&graph, &off, &[2, 3], &[]),
            vec![(1, 2), (2, 3)]
        );

        let on = shipped_voice_cfg();
        assert_eq!(voice_route(&graph, &on, 3).expect("route").next_hop, 3);
        assert_eq!(voice_route(&graph, &on, 2).expect("route").next_hop, 2);
        assert_eq!(sorted_tree(&graph, &on, &[2, 3], &[]), vec![(1, 2), (1, 3)]);
    }

    #[test]
    fn voice_hop_penalty_yields_to_a_genuinely_lossy_direct_edge() {
        // 3% loss on 1 -> 2 is ~12 points; the clean relay 1-3-2 (40.5 ms,
        // inside the 50.25 ms cap of the 20.25 ms direct path) costs ~4.
        let graph = voice_mesh(500, 500, 30_000);
        let cfg = shipped_voice_cfg();
        let route = voice_route(&graph, &cfg, 2).expect("route");
        assert_eq!(route.next_hop, 3);
        assert!(route.latency_us <= 50_250, "{}", route.latency_us);
        assert_eq!(
            sorted_tree(&graph, &cfg, &[2, 3], &[]),
            vec![(1, 3), (3, 2)]
        );
    }

    #[test]
    fn voice_hop_penalty_is_added_to_every_voice_edge_cost_and_only_there() {
        let cost = |points: f64, level: ServiceLevel, metric: RoutingMetric| {
            compute_on_graph(
                &direct_only_graph(voice_link(2, 100_000, 0, 0)),
                1,
                level,
                metric,
                &d1_only_voice_cfg().with_route_voice_hop_penalty_points(points),
            )[&2]
        };
        let base = cost(0.0, BE, CQ);
        for (points, expected) in [(1.0, 10_000), (2.5, 25_000), (20.0, 200_000)] {
            let shifted = cost(points, BE, CQ);
            assert!(
                (shifted.cost as i64 - (base.cost + expected) as i64).abs() <= 1,
                "{points} points: {} vs {}",
                shifted.cost,
                base.cost
            );
            assert_eq!(shifted.latency_us, base.latency_us);
        }
        for (level, metric) in [
            (ServiceLevel::Reliable, RoutingMetric::ReliableCost),
            (
                ServiceLevel::ReliableLowLatency,
                RoutingMetric::ReliableLowLatencyCost,
            ),
            (BE, RoutingMetric::BestEffortCost),
        ] {
            assert_eq!(
                cost(5.0, level, metric),
                cost(0.0, level, metric),
                "{metric:?}"
            );
        }
    }

    // ── C2: an active voice tree over the cap ──

    /// Node 1 reaches node 2 directly (`rtt12_us`, 3% loss reported by 1) or
    /// through node 3 over two 50 ms RTT links (45 ms effective each).
    fn detour_or_direct_graph(rtt12_us: u64) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![
                    voice_link(2, rtt12_us, 30_000, 0),
                    voice_link(3, 50_000, 0, 0),
                ],
            ),
            lsa_with_links(
                2,
                vec![voice_link(1, rtt12_us, 0, 0), voice_link(3, 50_000, 0, 0)],
            ),
            lsa_with_links(
                3,
                vec![voice_link(1, 50_000, 0, 0), voice_link(2, 50_000, 0, 0)],
            ),
        ])
    }

    #[test]
    fn active_detour_that_a_faster_direct_link_pushes_over_the_cap_is_reported() {
        let detour = [(1, 3), (3, 2)];
        let direct = [(1, 2)];
        let none = HashSet::new();
        let cfg = shipped_voice_cfg();

        // Before: the direct link is slow (170 ms), the detour (90 ms) is the
        // minimum-latency path, so it is within its own cap.
        let before =
            super::super::RoutingTables::from_graph(&detour_or_direct_graph(300_000), 1, &cfg);
        assert!(!before.tree_violates_voice_cap(1, &detour, &[2], BE, CQ, &none));
        assert_eq!(
            before.multicast_tree_edges_avoiding(1, &[2], BE, CQ, &none),
            detour.to_vec()
        );

        // After: a 50 ms direct link (3% loss) makes 80 ms the cap of
        // recipient 2; the detour (90 ms) is over it and cheaper, the direct
        // link is within the cap and costlier.
        let after =
            super::super::RoutingTables::from_graph(&detour_or_direct_graph(60_000), 1, &cfg);
        assert!(after.tree_violates_voice_cap(1, &detour, &[2], BE, CQ, &none));
        let capped = after.multicast_tree_edges_avoiding(1, &[2], BE, CQ, &none);
        assert_eq!(capped, direct.to_vec());
        assert!(!after.tree_violates_voice_cap(1, &capped, &[2], BE, CQ, &none));
        let detour_cost = after.tree_recipient_path_cost(1, &detour, &[2], BE, CQ);
        let direct_cost = after.tree_recipient_path_cost(1, &direct, &[2], BE, CQ);
        assert!(
            direct_cost > detour_cost,
            "the cap forces a costlier tree: {direct_cost} vs {detour_cost}"
        );

        // Cap off, or any other table: never a violation.
        let off = shipped_voice_cfg().with_route_voice_max_stretch_pct(0);
        let uncapped =
            super::super::RoutingTables::from_graph(&detour_or_direct_graph(60_000), 1, &off);
        assert!(!uncapped.tree_violates_voice_cap(1, &detour, &[2], BE, CQ, &none));
        assert!(!after.tree_violates_voice_cap(
            1,
            &detour,
            &[2],
            BE,
            RoutingMetric::BestEffortCost,
            &none
        ));
        assert!(!after.tree_violates_voice_cap(
            1,
            &detour,
            &[2],
            ServiceLevel::Reliable,
            RoutingMetric::ReliableCost,
            &none
        ));
    }

    #[test]
    fn voice_tree_violation_check_agrees_with_the_cap_on_random_graphs() {
        let capped = shipped_voice_cfg();
        let uncapped = capped.clone().with_route_voice_max_stretch_pct(0);
        let none = HashSet::new();
        let mut violating = 0;
        for seed in 0..60 {
            let graph = random_voice_graph(seed, 7);
            let min_latency = brute_force_min_latency(&graph, &capped);
            let adjacency = adjacency_for(&graph, BE, CQ, &capped);
            let tables = super::super::RoutingTables::from_graph(&graph, 1, &capped);
            let mut dsts: Vec<_> = tables.for_metric_level(CQ, BE).keys().copied().collect();
            dsts.sort_unstable();
            let raw = sorted_tree(&graph, &uncapped, &dsts, &[]);
            let tree = sorted_tree(&graph, &capped, &dsts, &[]);
            assert!(
                !tables.tree_violates_voice_cap(1, &tree, &dsts, BE, CQ, &none),
                "seed {seed}: a capped tree never violates"
            );
            let raw_latencies = tree_latencies(&adjacency, &raw);
            let expected = dsts.iter().any(|dst| {
                voice_latency_cap_us(min_latency[dst], &capped)
                    .is_some_and(|cap| raw_latencies[dst] > cap)
            });
            assert_eq!(
                tables.tree_violates_voice_cap(1, &raw, &dsts, BE, CQ, &none),
                expected,
                "seed {seed}"
            );
            violating += usize::from(expected);
        }
        assert!(
            violating >= 5,
            "the graphs must exercise the cap, got {violating}"
        );
    }

    #[test]
    fn active_tree_cap_violation_replaceable_needs_a_violating_active_and_a_compliant_candidate() {
        let detour = [(1, 3), (3, 2)];
        let direct = [(1, 2)];
        let recipients = [2];
        let none = HashSet::new();
        let after = super::super::RoutingTables::from_graph(
            &detour_or_direct_graph(60_000),
            1,
            &shipped_voice_cfg(),
        );
        let replaceable =
            |tables: &super::super::RoutingTables,
             active: &[(NodeIdentifier, NodeIdentifier)],
             candidate: &[(NodeIdentifier, NodeIdentifier)],
             excluded: &HashSet<(NodeIdentifier, NodeIdentifier)>| {
                tables.active_tree_cap_violation_replaceable(
                    1,
                    (active, &recipients),
                    (candidate, &recipients),
                    BE,
                    CQ,
                    excluded,
                )
            };
        // Violating active detour, compliant direct candidate: replaceable.
        assert!(replaceable(&after, &detour, &direct, &none));
        // A compliant active tree, or a violating candidate: not.
        assert!(!replaceable(&after, &direct, &direct, &none));
        assert!(!replaceable(&after, &direct, &detour, &none));
        assert!(!replaceable(&after, &detour, &detour, &none));
        // Cap off: never.
        let off = super::super::RoutingTables::from_graph(
            &detour_or_direct_graph(60_000),
            1,
            &shipped_voice_cfg().with_route_voice_max_stretch_pct(0),
        );
        assert!(!replaceable(&off, &detour, &direct, &none));
        // The failed-edge set is part of the baseline: with 1->2 excluded the
        // direct link is not a path, so the detour is the fastest and complies.
        let failed = HashSet::from([(1, 2)]);
        assert!(!replaceable(&after, &detour, &direct, &failed));
    }

    // ── C4: never hold a hop that sends the destination straight back ──

    /// Node 1 (A), 3 (B), 4 (C), 2 (D). Edge cost is 4800 + 0.12 * RTT(us)
    /// units. A's best to D is through C (A-C 1 ms, C-D 1 ms: 9840); there is
    /// no direct A-D edge (so the direct-best rule does not apply). A-B and
    /// B-A are 1 ms (4920); B-D is `rtt_bd_us`.
    fn hold_loop_graph(rtt_bd_us: u64) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![voice_link(3, 1_000, 0, 0), voice_link(4, 1_000, 0, 0)],
            ),
            lsa_with_links(
                3,
                vec![voice_link(1, 1_000, 0, 0), voice_link(2, rtt_bd_us, 0, 0)],
            ),
            lsa_with_links(4, vec![voice_link(2, 1_000, 0, 0)]),
            lsa_with_links(2, vec![]),
        ])
    }

    #[test]
    fn voice_hysteresis_refuses_a_hold_whose_neighbour_routes_back_through_us() {
        let cfg = hysteresis_cfg();
        // B-D at 100 ms (16800): A's best is via C (9840), via B costs 21720,
        // inside the 30000 margin, so the hold would apply; but B's own best
        // to D is through A (4920 + 9840 = 14760 < 16800): a 2-cycle.
        let graph = hold_loop_graph(100_000);
        let fresh = super::super::RoutingTables::from_graph(&graph, 1, &cfg)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(fresh.next_hop, 4);
        let via_b = via_cost(&graph, &cfg, 3);
        assert!(via_b.cost - fresh.cost <= voice_switch_margin_cost(fresh.cost, &cfg));
        assert_eq!(route_with_previous(&graph, &cfg, 3).next_hop, 4);
    }

    #[test]
    fn voice_hysteresis_still_holds_when_the_neighbour_has_its_own_direct_route() {
        let cfg = hysteresis_cfg();
        // B-D at 20 ms (7200): B routes D directly (7200 < 14760), no cycle.
        // A's best is via C (9840), via B costs 12120, inside the margin: the
        // hold stays.
        let graph = hold_loop_graph(20_000);
        let fresh = super::super::RoutingTables::from_graph(&graph, 1, &cfg)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(fresh.next_hop, 4);
        let kept = route_with_previous(&graph, &cfg, 3);
        assert_eq!(kept.next_hop, 3);
        assert_eq!(kept.cost, via_cost(&graph, &cfg, 3).cost);
    }

    /// Node 1 (A), 3 (B), 2 (D) with a direct A-D edge of `direct_us` and a
    /// relay A-B / B-D of `leg_us` each (edge cost 4800 + 0.12 * RTT units).
    fn direct_vs_relay_graph(direct_us: u64, leg_us: u64) -> RoutingGraph {
        RoutingGraph::from_entries(&[
            lsa_with_links(
                1,
                vec![voice_link(3, leg_us, 0, 0), voice_link(2, direct_us, 0, 0)],
            ),
            lsa_with_links(
                3,
                vec![voice_link(1, leg_us, 0, 0), voice_link(2, leg_us, 0, 0)],
            ),
            lsa_with_links(2, vec![]),
        ])
    }

    #[test]
    fn voice_hysteresis_does_not_hold_a_slower_relay_over_the_direct_best() {
        let cfg = hysteresis_cfg();
        // Direct 40 ms (9600) against a relay of 2 x 30 ms (16800): the relay
        // is inside the margin but both costlier AND slower, so the held
        // detour buys nothing and the fresh direct route wins at once.
        let graph = direct_vs_relay_graph(40_000, 30_000);
        let fresh = super::super::RoutingTables::from_graph(&graph, 1, &cfg)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(fresh.next_hop, 2);
        let via_relay = via_cost(&graph, &cfg, 3);
        assert!(via_relay.cost - fresh.cost <= voice_switch_margin_cost(fresh.cost, &cfg));
        assert!(via_relay.latency_us >= fresh.latency_us);
        assert_eq!(route_with_previous(&graph, &cfg, 3).next_hop, 2);
    }

    #[test]
    fn voice_hysteresis_still_holds_the_direct_route_against_a_slightly_cheaper_relay() {
        let cfg = hysteresis_cfg();
        // Direct 45 ms (10200) against a relay of 2 x 1 ms (9840): the relay is
        // the fresh best by 360 units, inside the margin: the direct hold stays.
        let graph = direct_vs_relay_graph(45_000, 1_000);
        let fresh = super::super::RoutingTables::from_graph(&graph, 1, &cfg)
            .lookup_with_metric(2, BE, CQ)
            .expect("route");
        assert_eq!(fresh.next_hop, 3);
        let direct = via_cost(&graph, &cfg, 2);
        assert!(direct.cost - fresh.cost <= voice_switch_margin_cost(fresh.cost, &cfg));
        assert_eq!(route_with_previous(&graph, &cfg, 2).next_hop, 2);
    }
}
