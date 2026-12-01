use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Bytes, BytesMut};
use prost::Message;
use reqwest::header::{HeaderMap, HeaderValue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::client::client_udp_loss;
use crate::client_repository::ClientRepository;
use crate::constants;
use crate::http_client;
use crate::memory_metrics;
use crate::s2s::S2SManager;
use crate::types::DEFAULT_SERVER_ID;
use shitspeak_runtime_config::{MetricsConfig, RemoteWriteConfig};
use shitspeak_s2s::geo::SharedNodeGeo;
use shitspeak_s2s::overlay::OverlayNetwork;
use shitspeak_s2s::status::{self, PrometheusSample};
use shitspeak_s2s_transport::ConnectionManager;
use shitspeak_state::ChannelRepository;

const CLIENT_PROJECTION_RECOVERY_REASON_COUNT: usize = 5;
const CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT: usize = 2;
const CLIENT_PROJECTION_LAG_SOURCE_COUNT: usize = 2;
const CLIENT_PROJECTION_DISCONNECT_REASON_COUNT: usize = 2;

static CLIENT_PROJECTION_RECOVERIES: [AtomicU64;
    CLIENT_PROJECTION_RECOVERY_REASON_COUNT * CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT] =
    [const { AtomicU64::new(0) };
        CLIENT_PROJECTION_RECOVERY_REASON_COUNT * CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT];
static CLIENT_PROJECTION_RECOVERY_DURATION_MICROS: [AtomicU64;
    CLIENT_PROJECTION_RECOVERY_REASON_COUNT] =
    [const { AtomicU64::new(0) }; CLIENT_PROJECTION_RECOVERY_REASON_COUNT];
static CLIENT_PROJECTION_RECOVERY_USERS: [AtomicU64; CLIENT_PROJECTION_RECOVERY_REASON_COUNT] =
    [const { AtomicU64::new(0) }; CLIENT_PROJECTION_RECOVERY_REASON_COUNT];
static CLIENT_PROJECTION_LAGGED_EVENTS: [AtomicU64; CLIENT_PROJECTION_LAG_SOURCE_COUNT] =
    [const { AtomicU64::new(0) }; CLIENT_PROJECTION_LAG_SOURCE_COUNT];
static CLIENT_PROJECTION_DISCONNECTS: [AtomicU64; CLIENT_PROJECTION_DISCONNECT_REASON_COUNT] =
    [const { AtomicU64::new(0) }; CLIENT_PROJECTION_DISCONNECT_REASON_COUNT];

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClientProjectionRecoveryReason {
    Registration,
    RouterLag,
    ShardLag,
    EpochChange,
    SnapshotFloor,
}

impl ClientProjectionRecoveryReason {
    const ALL: [Self; CLIENT_PROJECTION_RECOVERY_REASON_COUNT] = [
        Self::Registration,
        Self::RouterLag,
        Self::ShardLag,
        Self::EpochChange,
        Self::SnapshotFloor,
    ];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Registration => "registration",
            Self::RouterLag => "router_lag",
            Self::ShardLag => "shard_lag",
            Self::EpochChange => "epoch_change",
            Self::SnapshotFloor => "snapshot_floor",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClientProjectionRecoveryOutcome {
    Recovered,
    Failed,
}

impl ClientProjectionRecoveryOutcome {
    const ALL: [Self; CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT] = [Self::Recovered, Self::Failed];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClientProjectionDisconnectReason {
    WriterQueueFull,
    WriterQueueClosed,
}

impl ClientProjectionDisconnectReason {
    const ALL: [Self; CLIENT_PROJECTION_DISCONNECT_REASON_COUNT] =
        [Self::WriterQueueFull, Self::WriterQueueClosed];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::WriterQueueFull => "writer_queue_full",
            Self::WriterQueueClosed => "writer_queue_closed",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ClientProjectionLagSource {
    Router,
    Shard,
}

impl ClientProjectionLagSource {
    const ALL: [Self; CLIENT_PROJECTION_LAG_SOURCE_COUNT] = [Self::Router, Self::Shard];

    const fn index(self) -> usize {
        self as usize
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::Shard => "shard",
        }
    }
}

pub(crate) fn record_client_projection_recovery(
    reason: ClientProjectionRecoveryReason,
    outcome: ClientProjectionRecoveryOutcome,
    duration: Duration,
    projected_users: usize,
) {
    let recovery_index =
        reason.index() * CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT + outcome.index();
    CLIENT_PROJECTION_RECOVERIES[recovery_index].fetch_add(1, Ordering::Relaxed);
    CLIENT_PROJECTION_RECOVERY_DURATION_MICROS[reason.index()].fetch_add(
        duration.as_micros().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    CLIENT_PROJECTION_RECOVERY_USERS[reason.index()]
        .fetch_add(projected_users as u64, Ordering::Relaxed);
}

pub(crate) fn record_client_projection_lag(source: ClientProjectionLagSource, skipped: u64) {
    CLIENT_PROJECTION_LAGGED_EVENTS[source.index()].fetch_add(skipped, Ordering::Relaxed);
}

pub(crate) fn record_client_projection_disconnect(reason: ClientProjectionDisconnectReason) {
    CLIENT_PROJECTION_DISCONNECTS[reason.index()].fetch_add(1, Ordering::Relaxed);
}

#[async_trait]
pub trait S2sMetricsSource: Send + Sync + 'static {
    async fn prometheus_metrics_text(&self) -> Option<String>;

    async fn prometheus_remote_write_requests(
        &self,
        batch_size: usize,
        external_labels: &HashMap<String, String>,
    ) -> Option<Vec<Vec<u8>>>;
}

#[async_trait]
impl S2sMetricsSource for S2SManager {
    async fn prometheus_metrics_text(&self) -> Option<String> {
        S2SManager::prometheus_metrics_text(self)
    }

    async fn prometheus_remote_write_requests(
        &self,
        batch_size: usize,
        external_labels: &HashMap<String, String>,
    ) -> Option<Vec<Vec<u8>>> {
        S2SManager::prometheus_remote_write_requests(self, batch_size, external_labels)
    }
}

pub struct S2sTopologyMetricsSource {
    overlay: OverlayNetwork,
    transport: ConnectionManager,
    local_geo: SharedNodeGeo,
    channels: Option<Arc<ChannelRepository>>,
}

impl S2sTopologyMetricsSource {
    pub fn new(
        overlay: OverlayNetwork,
        transport: ConnectionManager,
        local_geo: SharedNodeGeo,
    ) -> Self {
        Self {
            overlay,
            transport,
            local_geo,
            channels: None,
        }
    }

    /// Add channel repository metrics when this topology source belongs to a
    /// replication-capable S2S forwarder.
    pub fn with_channel_repository(mut self, channels: Arc<ChannelRepository>) -> Self {
        self.channels = Some(channels);
        self
    }

    fn build_info_samples(&self) -> Vec<PrometheusSample> {
        app_build_info_samples(self.transport.local_node_id())
    }

    fn process_samples(&self) -> Vec<PrometheusSample> {
        process_samples(self.transport.local_node_id())
    }

    fn memory_samples(&self) -> Vec<PrometheusSample> {
        memory_metrics::memory_samples(self.transport.local_node_id())
    }

    async fn channel_consensus_samples(&self) -> Vec<PrometheusSample> {
        let Some(channels) = &self.channels else {
            return Vec::new();
        };
        let snapshot = ChannelConsensusMetricsSnapshot::from_repository(channels).await;
        channel_consensus_samples_from_snapshot(&snapshot)
    }
}

#[async_trait]
impl S2sMetricsSource for S2sTopologyMetricsSource {
    async fn prometheus_metrics_text(&self) -> Option<String> {
        let mut body =
            status::render_prometheus_metrics(&self.overlay, &self.transport, self.local_geo.get());
        append_prometheus_metrics_separator(&mut body);
        render_app_build_info_metrics_into(&mut body, &self.build_info_samples());
        render_process_metrics_into(&mut body, &self.process_samples());
        render_memory_metrics_into(&mut body, &self.memory_samples());
        let channel_samples = self.channel_consensus_samples().await;
        if !channel_samples.is_empty() {
            render_channel_consensus_metrics_into(&mut body, &channel_samples);
        }
        Some(body)
    }

    async fn prometheus_remote_write_requests(
        &self,
        batch_size: usize,
        external_labels: &HashMap<String, String>,
    ) -> Option<Vec<Vec<u8>>> {
        let mut samples =
            status::prometheus_samples(&self.overlay, &self.transport, self.local_geo.get());
        samples.extend(self.build_info_samples());
        samples.extend(self.process_samples());
        samples.extend(self.memory_samples());
        samples.extend(self.channel_consensus_samples().await);
        let timestamp_ms = now_unix_ms();
        Some(remote_write_bodies(
            &samples,
            timestamp_ms,
            batch_size,
            external_labels,
        ))
    }
}

/// How many clients one sampler slice covers before it yields.
const GEOIP_YIELD_EVERY: usize = 64;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CityKey {
    server_id: String,
    region: String,
    city: String,
    latitude: String,
    longitude: String,
}

#[derive(Default)]
struct ClientLinkSamples {
    /// `shitspeak_clients_by_region` gauges.
    region: Vec<PrometheusSample>,
    /// `shitspeak_clients_by_city` gauges.
    city: Vec<PrometheusSample>,
    /// `shitspeak_client_udp_*` series.
    udp: Vec<PrometheusSample>,
}

pub struct ServerMetricsSource {
    s2s: Arc<S2SManager>,
    clients: Arc<ClientRepository>,
    channels: Arc<ChannelRepository>,
    /// Weak so the source never keeps the server' shutdown from completing;
    /// only the GeoIP resolver lookup needs it, and a later reload swaps the
    /// resolver in place.
    server: std::sync::Weak<Box<crate::server::Server>>,
}

impl ServerMetricsSource {
    pub fn new(
        s2s: Arc<S2SManager>,
        clients: Arc<ClientRepository>,
        channels: Arc<ChannelRepository>,
        server: std::sync::Weak<Box<crate::server::Server>>,
    ) -> Self {
        Self {
            s2s,
            clients,
            channels,
            server,
        }
    }

    async fn consensus_samples(&self) -> Vec<PrometheusSample> {
        let snapshot =
            ConsensusMetricsSnapshot::from_repositories(&self.clients, &self.channels).await;
        consensus_samples_from_snapshot(&snapshot)
    }

    fn voice_samples(&self) -> Vec<PrometheusSample> {
        samples_with_node_label(
            crate::voice::metrics::prometheus_samples(),
            self.clients.local_node_id(),
        )
    }

    fn client_projection_samples(&self) -> Vec<PrometheusSample> {
        samples_with_node_label(client_projection_samples(), self.clients.local_node_id())
    }

    /// Authenticated clients owned by this node, per virtual server.
    ///
    /// Read from the counter that enforces `max_users`, so it needs neither a
    /// repository snapshot nor GeoIP and keeps reporting while the sampler
    /// below has nothing to say (no server handle, GeoIP off).
    fn local_client_samples(&self) -> Vec<PrometheusSample> {
        local_client_samples_from_counts(
            self.clients.local_node_id(),
            self.clients.local_authenticated_client_counts(),
        )
    }

    /// One pass over the local clients that yields the per-client UDP link
    /// series plus the region and city distributions the heatmaps read.
    ///
    /// Only locals are sampled: a projected remote client has no crypt state
    /// here and its owning node exports the same link. The snapshot is taken
    /// from the local register alone, so a scrape never touches (or clones the
    /// clients of) any remote node's register. Buckets are keyed and sorted so
    /// scrape output stays stable between calls.
    async fn client_link_samples(&self) -> ClientLinkSamples {
        let Some(server) = self.server.upgrade() else {
            return ClientLinkSamples::default();
        };
        let local_node_id = self.clients.local_node_id();
        let clients = self.clients.get_local_clients().await;
        let mut samples = ClientLinkSamples {
            udp: Vec::with_capacity(clients.len() * 10),
            ..ClientLinkSamples::default()
        };

        let mut regions: HashMap<(String, String), usize> = HashMap::new();
        let mut cities: HashMap<CityKey, usize> = HashMap::new();
        for (index, client) in clients.iter().enumerate() {
            // Nothing in the GeoIP path awaits, so without this the whole
            // pass would hold one runtime worker for the duration of a scrape.
            if index % GEOIP_YIELD_EVERY == 0 {
                tokio::task::yield_now().await;
            }
            // GeoIP: asn/country behind the resolver cache, the city read
            // uncached. A disabled database answers `None`, which lands every
            // client in the "unknown" buckets.
            let geo = server.lookup_client_geo(client.get_real_ip_address()).await;
            let location = client_udp_loss::ClientLocation::from_geo(geo.as_ref());
            *regions
                .entry((client.server_id(), location.region().to_owned()))
                .or_insert(0) += 1;
            *cities
                .entry(CityKey {
                    server_id: client.server_id(),
                    region: location.region().to_owned(),
                    city: location.city().to_owned(),
                    latitude: location.latitude().to_owned(),
                    longitude: location.longitude().to_owned(),
                })
                .or_insert(0) += 1;
            if let Some(series) =
                client_udp_loss::client_udp_link_series(client, local_node_id, location)
            {
                samples.udp.extend(series.prometheus_samples());
            }
        }

        let mut regions = regions.into_iter().collect::<Vec<_>>();
        regions.sort_by(|left, right| left.0.cmp(&right.0));
        samples.region = regions
            .into_iter()
            .map(|((server_id, region), count)| {
                PrometheusSample::new(
                    "shitspeak_clients_by_region",
                    vec![
                        ("node".to_owned(), local_node_id.to_string()),
                        ("server_id".to_owned(), server_id),
                        ("region".to_owned(), region),
                    ],
                    count as f64,
                )
            })
            .collect();

        let mut cities = cities.into_iter().collect::<Vec<_>>();
        cities.sort_by(|left, right| left.0.cmp(&right.0));
        samples.city = cities
            .into_iter()
            .map(|(key, count)| {
                PrometheusSample::new(
                    "shitspeak_clients_by_city",
                    vec![
                        ("node".to_owned(), local_node_id.to_string()),
                        ("server_id".to_owned(), key.server_id),
                        ("region".to_owned(), key.region),
                        ("city".to_owned(), key.city),
                        ("lat".to_owned(), key.latitude),
                        ("lon".to_owned(), key.longitude),
                    ],
                    count as f64,
                )
            })
            .collect();
        samples
    }

    fn build_info_samples(&self) -> Vec<PrometheusSample> {
        app_build_info_samples(self.clients.local_node_id())
    }

    fn process_samples(&self) -> Vec<PrometheusSample> {
        process_samples(self.clients.local_node_id())
    }

    fn memory_samples(&self) -> Vec<PrometheusSample> {
        memory_metrics::memory_samples(self.clients.local_node_id())
    }
}

#[async_trait]
impl S2sMetricsSource for ServerMetricsSource {
    async fn prometheus_metrics_text(&self) -> Option<String> {
        let mut body = self.s2s.prometheus_metrics_text().unwrap_or_default();
        append_prometheus_metrics_separator(&mut body);
        render_app_build_info_metrics_into(&mut body, &self.build_info_samples());
        render_process_metrics_into(&mut body, &self.process_samples());
        render_memory_metrics_into(&mut body, &self.memory_samples());
        render_consensus_metrics_into(&mut body, &self.consensus_samples().await);
        render_voice_metrics_into(&mut body, &self.voice_samples());
        render_client_projection_metrics_into(&mut body, &self.client_projection_samples());
        render_local_client_metrics_into(&mut body, &self.local_client_samples());
        let client_link = self.client_link_samples().await;
        render_client_udp_metrics_into(&mut body, &client_link.udp);
        let mut geo = client_link.city;
        geo.extend(client_link.region);
        render_client_geo_metrics_into(&mut body, &geo);
        Some(body)
    }

    async fn prometheus_remote_write_requests(
        &self,
        batch_size: usize,
        external_labels: &HashMap<String, String>,
    ) -> Option<Vec<Vec<u8>>> {
        let mut samples = self.s2s.prometheus_samples().unwrap_or_default();
        samples.extend(self.build_info_samples());
        samples.extend(self.process_samples());
        samples.extend(self.memory_samples());
        samples.extend(self.consensus_samples().await);
        samples.extend(self.voice_samples());
        samples.extend(self.client_projection_samples());
        samples.extend(self.local_client_samples());
        let client_link = self.client_link_samples().await;
        samples.extend(client_link.udp);
        samples.extend(client_link.city);
        samples.extend(client_link.region);
        let timestamp_ms = now_unix_ms();
        Some(remote_write_bodies(
            &samples,
            timestamp_ms,
            batch_size,
            external_labels,
        ))
    }
}

fn app_build_info_samples(node_id: u16) -> Vec<PrometheusSample> {
    vec![PrometheusSample::new(
        "shitspeak_build_info",
        vec![
            ("node".to_owned(), node_id.to_string()),
            ("app_name".to_owned(), constants::app_name().to_owned()),
            ("version".to_owned(), constants::app_version().to_owned()),
            ("commit_hash".to_owned(), constants::COMMIT_HASH.to_owned()),
            ("commit_date".to_owned(), constants::COMMIT_DATE.to_owned()),
            ("build_date".to_owned(), constants::BUILD_DATE.to_owned()),
        ],
        1.0,
    )]
}

fn render_app_build_info_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    render_prometheus_header(
        out,
        "shitspeak_build_info",
        "Build metadata for the running ShitSpeak binary.",
        "gauge",
    );
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

fn process_samples(node_id: u16) -> Vec<PrometheusSample> {
    let Some(rss_bytes) = current_process_resident_memory_bytes() else {
        return Vec::new();
    };

    vec![PrometheusSample::new(
        "shitspeak_process_resident_memory_bytes",
        vec![("node".to_owned(), node_id.to_string())],
        rss_bytes as f64,
    )]
}

fn render_process_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    render_prometheus_header(
        out,
        "shitspeak_process_resident_memory_bytes",
        "Resident memory used by the ShitSpeak process.",
        "gauge",
    );
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

#[cfg(target_os = "linux")]
fn current_process_resident_memory_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    Some(resident_pages.saturating_mul(page_size as u64))
}

#[cfg(not(target_os = "linux"))]
fn current_process_resident_memory_bytes() -> Option<u64> {
    None
}

struct ChannelConsensusMetricsSnapshot {
    channel_versions: Vec<(String, u64)>,
    total_channels: usize,
    channels_by_server: Vec<(String, usize)>,
}

impl ChannelConsensusMetricsSnapshot {
    async fn from_repository(channels: &ChannelRepository) -> Self {
        let mut server_ids = channels.known_server_ids();
        if server_ids.is_empty() {
            server_ids.push(DEFAULT_SERVER_ID.to_owned());
        }
        server_ids.sort();
        server_ids.dedup();

        let mut channel_versions = Vec::with_capacity(server_ids.len());
        let mut channels_by_server = Vec::with_capacity(server_ids.len());
        let mut total_channels = 0usize;
        for server_id in server_ids {
            channel_versions.push((
                server_id.clone(),
                channels.current_version_in_server(&server_id),
            ));
            let channel_count = channels.len_in_server(&server_id).await;
            total_channels += channel_count;
            channels_by_server.push((server_id, channel_count));
        }

        Self {
            channel_versions,
            total_channels,
            channels_by_server,
        }
    }
}

struct ConsensusMetricsSnapshot {
    channel_metrics: ChannelConsensusMetricsSnapshot,
    client_versions: Vec<(u16, u64)>,
    client_version_vector: String,
    total_clients: usize,
}

impl ConsensusMetricsSnapshot {
    async fn from_repositories(clients: &ClientRepository, channels: &ChannelRepository) -> Self {
        let channel_metrics = ChannelConsensusMetricsSnapshot::from_repository(channels).await;
        let (client_snapshot, client_versions) = clients.snapshot_with_versions().await;
        let total_clients = client_snapshot.len();
        drop(client_snapshot);
        let mut client_versions = client_versions.into_iter().collect::<Vec<_>>();
        let local_node_id = clients.local_node_id();
        client_versions.retain(|(node_id, _)| *node_id != local_node_id);
        client_versions.push((local_node_id, clients.current_version()));
        client_versions.sort_by_key(|(node_id, _)| *node_id);

        let client_version_vector = serialize_client_version_vector(&client_versions);
        Self {
            channel_metrics,
            client_versions,
            client_version_vector,
            total_clients,
        }
    }
}

fn render_channel_consensus_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help) in CHANNEL_CONSENSUS_METRIC_HEADERS {
        render_prometheus_header(out, name, help, "gauge");
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

fn render_consensus_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help) in CONSENSUS_METRIC_HEADERS {
        render_prometheus_header(out, name, help, "gauge");
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

fn consensus_samples_from_snapshot(snapshot: &ConsensusMetricsSnapshot) -> Vec<PrometheusSample> {
    let mut samples = Vec::new();
    samples.push(PrometheusSample::new(
        "shitspeak_consensus_client_repository_version_vector",
        vec![("vector".to_owned(), snapshot.client_version_vector.clone())],
        1.0,
    ));
    for (node_id, version) in &snapshot.client_versions {
        samples.push(PrometheusSample::new(
            "shitspeak_consensus_client_repository_node_version",
            vec![("node".to_owned(), node_id.to_string())],
            *version as f64,
        ));
    }
    samples.extend(channel_consensus_samples_from_snapshot(
        &snapshot.channel_metrics,
    ));
    samples.push(PrometheusSample::new(
        "shitspeak_consensus_clients_total",
        Vec::new(),
        snapshot.total_clients as f64,
    ));
    samples
}

fn channel_consensus_samples_from_snapshot(
    snapshot: &ChannelConsensusMetricsSnapshot,
) -> Vec<PrometheusSample> {
    let mut samples = Vec::with_capacity(snapshot.channel_versions.len() * 2 + 1);
    for (server_id, version) in &snapshot.channel_versions {
        samples.push(PrometheusSample::new(
            "shitspeak_consensus_channel_repository_version",
            vec![("server_id".to_owned(), server_id.clone())],
            *version as f64,
        ));
    }
    samples.push(PrometheusSample::new(
        "shitspeak_consensus_channels_total",
        Vec::new(),
        snapshot.total_channels as f64,
    ));
    for (server_id, count) in &snapshot.channels_by_server {
        samples.push(PrometheusSample::new(
            "shitspeak_consensus_channels_by_server",
            vec![("server_id".to_owned(), server_id.clone())],
            *count as f64,
        ));
    }
    samples
}

fn samples_with_node_label(samples: Vec<PrometheusSample>, node_id: u16) -> Vec<PrometheusSample> {
    let node_id = node_id.to_string();
    samples
        .into_iter()
        .map(|sample| {
            if sample.labels().iter().any(|(name, _)| name == "node") {
                return sample;
            }

            let mut labels = Vec::with_capacity(sample.labels().len() + 1);
            labels.extend(sample.labels().iter().cloned());
            labels.push(("node".to_owned(), node_id.clone()));
            PrometheusSample::new(sample.name().to_owned(), labels, sample.value())
        })
        .collect()
}

fn serialize_client_version_vector(versions: &[(u16, u64)]) -> String {
    if versions.is_empty() {
        return "empty".to_owned();
    }
    versions
        .iter()
        .map(|(node_id, version)| format!("{node_id}:{version}"))
        .collect::<Vec<_>>()
        .join(",")
}

const CHANNEL_CONSENSUS_METRIC_HEADERS: &[(&str, &str)] = &[
    (
        "shitspeak_consensus_channel_repository_version",
        "Current channel repository version by server scope.",
    ),
    (
        "shitspeak_consensus_channels_total",
        "Total materialized channels in the channel repository.",
    ),
    (
        "shitspeak_consensus_channels_by_server",
        "Materialized channels in the channel repository by server scope.",
    ),
];

const CONSENSUS_METRIC_HEADERS: &[(&str, &str)] = &[
    (
        "shitspeak_consensus_channel_repository_version",
        "Current channel repository version by server scope.",
    ),
    (
        "shitspeak_consensus_client_repository_version_vector",
        "Current client repository version vector serialized as sorted node:version pairs.",
    ),
    (
        "shitspeak_consensus_client_repository_node_version",
        "Current client repository version for each known node.",
    ),
    (
        "shitspeak_consensus_clients_total",
        "Total materialized clients in the client repository.",
    ),
    (
        "shitspeak_consensus_channels_total",
        "Total materialized channels in the channel repository.",
    ),
    (
        "shitspeak_consensus_channels_by_server",
        "Materialized channels in the channel repository by server scope.",
    ),
];

fn client_projection_samples() -> Vec<PrometheusSample> {
    let mut samples = Vec::with_capacity(
        CLIENT_PROJECTION_RECOVERY_REASON_COUNT * (CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT + 2)
            + CLIENT_PROJECTION_LAG_SOURCE_COUNT
            + CLIENT_PROJECTION_DISCONNECT_REASON_COUNT,
    );

    for reason in ClientProjectionRecoveryReason::ALL {
        let reason_label = reason.label().to_owned();
        for outcome in ClientProjectionRecoveryOutcome::ALL {
            let recovery_index =
                reason.index() * CLIENT_PROJECTION_RECOVERY_OUTCOME_COUNT + outcome.index();
            samples.push(PrometheusSample::new(
                "shitspeak_client_projection_recoveries_total",
                vec![
                    ("reason".to_owned(), reason_label.clone()),
                    ("outcome".to_owned(), outcome.label().to_owned()),
                ],
                CLIENT_PROJECTION_RECOVERIES[recovery_index].load(Ordering::Relaxed) as f64,
            ));
        }
        samples.push(PrometheusSample::new(
            "shitspeak_client_projection_recovery_duration_seconds_total",
            vec![("reason".to_owned(), reason_label.clone())],
            CLIENT_PROJECTION_RECOVERY_DURATION_MICROS[reason.index()].load(Ordering::Relaxed)
                as f64
                / 1_000_000.0,
        ));
        samples.push(PrometheusSample::new(
            "shitspeak_client_projection_recovery_users_total",
            vec![("reason".to_owned(), reason_label)],
            CLIENT_PROJECTION_RECOVERY_USERS[reason.index()].load(Ordering::Relaxed) as f64,
        ));
    }
    for source in ClientProjectionLagSource::ALL {
        samples.push(PrometheusSample::new(
            "shitspeak_client_projection_lagged_events_total",
            vec![("source".to_owned(), source.label().to_owned())],
            CLIENT_PROJECTION_LAGGED_EVENTS[source.index()].load(Ordering::Relaxed) as f64,
        ));
    }
    for reason in ClientProjectionDisconnectReason::ALL {
        samples.push(PrometheusSample::new(
            "shitspeak_client_projection_disconnects_total",
            vec![("reason".to_owned(), reason.label().to_owned())],
            CLIENT_PROJECTION_DISCONNECTS[reason.index()].load(Ordering::Relaxed) as f64,
        ));
    }

    samples
}

fn render_client_udp_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help, kind) in CLIENT_UDP_METRIC_HEADERS {
        render_prometheus_header(out, name, help, kind);
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

// CLIENT_UDP_LOSS_PROMQL uplink:
// Uplink loss per client — one client, or everybody?
// topk(10, shitspeak_client_udp_packet_loss_ratio{node="12", direction="uplink"})
// Node-wide uplink loss — everybody:
// sum by (node) (rate(shitspeak_client_udp_packets_total{node="12", direction="uplink", result="lost"}[5m]))
//   / sum by (node) (rate(shitspeak_client_udp_packets_total{node="12", direction="uplink", result=~"good|late|lost"}[5m]))
// Same split by region — some regions:
// sum by (region) (rate(shitspeak_client_udp_packets_total{node="12", direction="uplink", result="lost"}[5m]))
//   / sum by (region) (rate(shitspeak_client_udp_packets_total{node="12", direction="uplink", result=~"good|late|lost"}[5m]))
// Same split by network or ingress path — one link:
// ... sum by (asn) / sum by (subnet) / sum by (entrypoint) over the same selectors.
// Reordering rather than loss: compare the late share of the same denominators.
// Downlink is the same queries with direction="downlink", as reported by the clients themselves.
// Search with: rg "CLIENT_UDP_LOSS_PROMQL"
// CLIENT_GEO_HEATMAP_PROMQL:
// Who each virtual server is actually serving, by client GeoIP city.
//
// City is the working resolution: a country heatmap is one blob per country and
// hides the ISP/route split that actually varies, while per-IP is too hot to chart.
//
// Panel 1 — geomap (`shitspeak-clients-by-city`, marker layer):
//   query:    shitspeak_clients_by_city{node="12", server_id="default"}
//   location: Coords, lat field = label `lat`, lon field = label `lon`
//   size:     value; legend/name = {{city}}, {{region}}
// Rows without coordinates (GeoIP off, or a country-only record) drop out of the
// map but stay visible in panel 2.
//
// Panel 2 — heatmap (`client-density-by-city`):
//   query:  shitspeak_clients_by_city{node="12", server_id="default"}
//   format: Time series, Y bucket by series, legend {{region}}/{{city}}
//   the `unknown` row is expected and collects private/GeoIP-less clients.
//
// Panel 3 — loss over the same map (share of uplink packets lost per city):
//   sum by (server_id, region, city, lat, lon)
//     (rate(shitspeak_client_udp_packets_total{direction="uplink", result="lost"}[5m]))
//     / sum by (server_id, region, city, lat, lon)
//     (rate(shitspeak_client_udp_packets_total{direction="uplink", result=~"good|late|lost"}[5m]))
//   Same geomap/heatmap shape with the ratio as the value; a city that is red
//   here while its neighbours are not is a city-level route problem.
//
// Cluster-wide view: drop node/server_id from the selectors and aggregate with
// sum by (region, city, lat, lon).
// Search with: rg "CLIENT_GEO_HEATMAP_PROMQL"
fn local_client_samples_from_counts(
    node_id: u16,
    counts: Vec<(String, u64)>,
) -> Vec<PrometheusSample> {
    counts
        .into_iter()
        .map(|(server_id, count)| {
            PrometheusSample::new(
                LOCAL_CLIENTS_METRIC,
                vec![
                    ("node".to_owned(), node_id.to_string()),
                    ("server_id".to_owned(), server_id),
                ],
                count as f64,
            )
        })
        .collect()
}

fn render_local_client_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    render_prometheus_header(out, LOCAL_CLIENTS_METRIC, LOCAL_CLIENTS_HELP, "gauge");
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

const LOCAL_CLIENTS_METRIC: &str = "shitspeak_local_authenticated_clients";
const LOCAL_CLIENTS_HELP: &str = "Authenticated, visible clients owned by this node per virtual server (the count `max_users` is enforced against). Unlike `shitspeak_consensus_clients_total` it excludes clients projected from other nodes; sum over `node` for the cluster total.";

fn render_client_geo_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help, kind) in CLIENT_GEO_METRIC_HEADERS {
        render_prometheus_header(out, name, help, kind);
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

const CLIENT_GEO_METRIC_HEADERS: &[(&str, &str, &str)] = &[
    (
        "shitspeak_clients_by_city",
        "Current clients per virtual server by GeoIP city, with coordinates for geomap and heatmap panels; `city`/`region` are `unknown` and `lat`/`lon` empty when GeoIP has no answer.",
        "gauge",
    ),
    (
        "shitspeak_clients_by_region",
        "Current clients per virtual server by GeoIP region (ISO 3166-1 alpha-2), for country-level rollups; `unknown` covers private ranges and a disabled GeoIP database.",
        "gauge",
    ),
];

const CLIENT_UDP_METRIC_HEADERS: &[(&str, &str, &str)] = &[
    (
        "shitspeak_client_udp_packets_total",
        "Per-client UDP packets by direction and decryptor verdict: `good`, `late` (filled an earlier gap), `lost` (never arrived) and `resync` (re-key). `late` moves one packet out of `lost`, so treat the counters as monotonic only once reordering has settled.",
        "counter",
    ),
    (
        "shitspeak_client_udp_packet_loss_ratio",
        "Per-client fraction of the sender's packets that never arrived, by direction: `uplink` is measured here, `downlink` is reported by the client in its own pings.",
        "gauge",
    ),
];

fn render_client_projection_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help) in CLIENT_PROJECTION_METRIC_HEADERS {
        render_prometheus_header(out, name, help, "counter");
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

const CLIENT_PROJECTION_METRIC_HEADERS: &[(&str, &str)] = &[
    (
        "shitspeak_client_projection_recoveries_total",
        "Client projection recovery completions by reason and outcome.",
    ),
    (
        "shitspeak_client_projection_recovery_duration_seconds_total",
        "Cumulative client projection recovery duration by reason.",
    ),
    (
        "shitspeak_client_projection_recovery_users_total",
        "Cumulative users projected during client projection recovery by reason.",
    ),
    (
        "shitspeak_client_projection_lagged_events_total",
        "Client projection broadcast events skipped because a router or shard lagged.",
    ),
    (
        "shitspeak_client_projection_disconnects_total",
        "Client projection disconnects caused by outbound writer queue backpressure or closure.",
    ),
];

fn render_voice_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    for (name, help, kind) in VOICE_METRIC_HEADERS {
        render_prometheus_header(out, name, help, kind);
    }
    for sample in samples {
        render_prometheus_sample(out, sample);
    }
}

const VOICE_METRIC_HEADERS: &[(&str, &str, &str)] = &[
    (
        "shitspeak_voice_ingress_packets_total",
        "Total decoded voice ingress packets by transport.",
        "counter",
    ),
    (
        "shitspeak_voice_ingress_bytes_total",
        "Total decoded voice ingress bytes by transport.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_decrypt_attempts_total",
        "Total UDP decrypt attempts by matching path and result.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_ip_fallbacks_total",
        "Total UDP packets that required IP-based client fallback matching.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_ip_fallback_candidate_bucket_total",
        "Bucketed number of same-IP client candidates considered during UDP fallback matching.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_drain_drops_total",
        "Total UDP packets dropped before voice processing by reason.",
        "counter",
    ),
    (
        "shitspeak_voice_native_ingress_events_total",
        "Native voice ingress packet and terminator counts by transport. Native frame numbers are not transport sequence numbers and are not used to infer loss or duplication.",
        "counter",
    ),
    (
        "shitspeak_voice_queue_drops_total",
        "Total voice packets dropped by bounded routing or TCP voice queues.",
        "counter",
    ),
    (
        "shitspeak_voice_queue_status",
        "Voice queue status by queue and metric.",
        "gauge",
    ),
    (
        "shitspeak_voice_queue_enqueues_total",
        "Voice queue enqueue attempts by queue and result.",
        "counter",
    ),
    (
        "shitspeak_voice_packet_age_ms_bucket_total",
        "Bucketed age of realtime voice packets before processing by stage.",
        "counter",
    ),
    (
        "shitspeak_voice_stale_drops_total",
        "Total realtime voice packets dropped because they exceeded the configured age budget.",
        "counter",
    ),
    (
        "shitspeak_voice_routed_frames_total",
        "Total voice frames routed by source and route kind.",
        "counter",
    ),
    (
        "shitspeak_voice_fanout_bucket_total",
        "Bucketed local recipient fanout per routed voice frame by source and route kind.",
        "counter",
    ),
    (
        "shitspeak_voice_route_duration_us_bucket_total",
        "Bucketed wall-clock route duration in microseconds by source and route kind.",
        "counter",
    ),
    (
        "shitspeak_voice_route_resolution_duration_us_total",
        "Total local recipient resolution duration in microseconds by source and route kind.",
        "counter",
    ),
    (
        "shitspeak_voice_scheduler_delay_us_bucket_total",
        "Bucketed scheduler delay in microseconds before voice work ran by stage.",
        "counter",
    ),
    (
        "shitspeak_voice_dispatch_frames_total",
        "Total voice fanout flushes by dispatch mode.",
        "counter",
    ),
    // CPU_ATTRIBUTION_PROMQL voice_pipeline:
    // topk(20, sum by (path, stage) (
    //   rate(shitspeak_voice_pipeline_stage_duration_us_total{node="12"}[5m])
    // ) / 1e6)
    // Search with: rg "CPU_ATTRIBUTION_PROMQL voice_pipeline"
    (
        "shitspeak_voice_pipeline_stage_events_total",
        "Total voice pipeline stage observations by path and stage.",
        "counter",
    ),
    (
        "shitspeak_voice_pipeline_stage_duration_us_total",
        "Total voice pipeline stage wall-clock duration in microseconds by path and stage.",
        "counter",
    ),
    (
        "shitspeak_voice_pipeline_stage_duration_us_bucket_total",
        "Bucketed voice pipeline stage wall-clock duration in microseconds by path and stage.",
        "counter",
    ),
    (
        "shitspeak_voice_egress_packets_total",
        "Total outbound voice packets by transport and result.",
        "counter",
    ),
    (
        "shitspeak_voice_egress_bytes_total",
        "Total outbound voice bytes by transport and result.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_send_events_total",
        "Total UDP batch send events by result.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_recv_batches_total",
        "Total native voice UDP receive batches drained from sockets.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_recv_datagrams_total",
        "Total native voice UDP datagrams drained from sockets.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_recv_batch_size_bucket_total",
        "Native voice UDP receive batch size buckets.",
        "counter",
    ),
    // CHOPPY_VOICE_PROMQL receiver_client_egress:
    // Receiver native UDP egress pressure:
    // sum by (node, result) (
    //   rate(shitspeak_voice_udp_send_events_total{node="12"}[1m])
    // )
    // Receiver native UDP egress flush tail:
    // sum by (node, bucket) (
    //   rate(shitspeak_voice_udp_egress_send_duration_us_bucket_total{node="12"}[1m])
    // )
    // Receiver queue pressure:
    // max by (node, queue, metric) (
    //   shitspeak_voice_queue_status{node="12", metric=~"depth|high_watermark|full_samples"}
    // )
    // Search with: rg "CHOPPY_VOICE_PROMQL receiver_client_egress"
    (
        "shitspeak_voice_udp_egress_batches_total",
        "Total native voice UDP egress batches flushed to clients.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_egress_datagrams_total",
        "Total native voice UDP egress datagrams flushed to clients.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_egress_batch_size_bucket_total",
        "Native voice UDP egress batch size buckets.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_egress_batch_bytes_bucket_total",
        "Native voice UDP egress batch byte buckets.",
        "counter",
    ),
    (
        "shitspeak_voice_udp_egress_send_duration_us_bucket_total",
        "Native voice UDP egress socket flush duration buckets.",
        "counter",
    ),
    (
        "shitspeak_voice_s2s_forward_attempts_total",
        "Total voice S2S forward attempts by send result.",
        "counter",
    ),
    (
        "shitspeak_voice_s2s_gateway_drops_total",
        "Total S2S voice gateway drops by bridge direction and reason.",
        "counter",
    ),
];

fn render_prometheus_header(out: &mut String, name: &str, help: &str, kind: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

fn render_prometheus_sample(out: &mut String, sample: &PrometheusSample) {
    out.push_str(sample.name());
    if !sample.labels().is_empty() {
        out.push('{');
        for (index, (key, value)) in sample.labels().iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(key);
            out.push_str("=\"");
            escape_prometheus_label_value(out, value);
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    out.push_str(&format_prometheus_value(sample.value()));
    out.push('\n');
}

fn format_prometheus_value(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value == f64::INFINITY {
        "+Inf".to_owned()
    } else if value == f64::NEG_INFINITY {
        "-Inf".to_owned()
    } else {
        value.to_string()
    }
}

fn escape_prometheus_label_value(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
}

/// Render the memory families, each under one HELP/TYPE header, skipping
/// families that produced no samples on this platform or build.
fn render_memory_metrics_into(out: &mut String, samples: &[PrometheusSample]) {
    let headers = memory_metrics::MEMORY_METRIC_HEADERS
        .iter()
        .chain(std::iter::once(&memory_metrics::MEMORY_SCRAPE_SECONDS));
    for (name, help, kind) in headers {
        let mut family = samples
            .iter()
            .filter(|sample| sample.name() == *name)
            .peekable();
        if family.peek().is_none() {
            continue;
        }
        render_prometheus_header(out, name, help, kind);
        for sample in family {
            render_prometheus_sample(out, sample);
        }
    }
}

fn append_prometheus_metrics_separator(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

const MAX_REQUEST_BYTES: usize = 8192;

pub fn spawn_metrics_server(
    listen: SocketAddr,
    path: String,
    source: std::sync::Arc<dyn S2sMetricsSource>,
    mut shutdown: watch::Receiver<()>,
) -> io::Result<JoinHandle<()>> {
    let listener = std::net::TcpListener::bind(listen)?;
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let path = normalize_metrics_path(&path);

    Ok(tokio::spawn(async move {
        tracing::info!(%listen, %path, "observability metrics HTTP server listening");
        loop {
            let (stream, peer) = tokio::select! {
                result = listener.accept() => match result {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%listen, %error, "observability metrics HTTP accept failed");
                        continue;
                    }
                },
                _ = shutdown.changed() => break,
            };

            let source = source.clone();
            let path = path.clone();
            tokio::spawn(async move {
                if let Err(error) = handle_metrics_connection(stream, path, source).await {
                    tracing::trace!(%peer, %error, "observability metrics HTTP connection failed");
                }
            });
        }
    }))
}

pub fn spawn_remote_write(
    config: RemoteWriteConfig,
    source: std::sync::Arc<dyn S2sMetricsSource>,
    mut shutdown: watch::Receiver<()>,
) -> Option<JoinHandle<()>> {
    if !config.enabled {
        return None;
    }
    let Some(url) = config.url.clone().filter(|url| !url.trim().is_empty()) else {
        tracing::warn!("observability remote_write enabled without url");
        return None;
    };
    Some(tokio::spawn(async move {
        let external_labels = remote_write_external_labels(&config.labels);
        let client = match http_client::build_with_webpki_fallback(
            Duration::from_millis(config.request_timeout_ms.max(1)),
            "observability remote_write",
        ) {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(%error, "observability remote_write disabled: HTTP client build failed");
                return;
            }
        };
        let mut retry_cache = VecDeque::new();
        let mut retry_delay = Duration::from_millis(config.retry_initial_interval_ms.max(1));
        let retry_max = Duration::from_millis(config.retry_max_interval_ms.max(1)).max(retry_delay);
        let interval = Duration::from_millis(config.interval_ms.max(1));
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(interval) => {}
            }

            if let Some(bodies) = source
                .prometheus_remote_write_requests(config.batch_size.max(1), &external_labels)
                .await
            {
                for bytes in bodies {
                    retry_cache.push_back(Bytes::from(bytes));
                    trim_retry_cache(&mut retry_cache, config.retry_cache_capacity.max(1));
                }
            }

            while let Some(bytes) = retry_cache.front().cloned() {
                match send_remote_write(&client, &config, &url, bytes).await {
                    RemoteWriteSendResult::Delivered => {
                        retry_cache.pop_front();
                        retry_delay =
                            Duration::from_millis(config.retry_initial_interval_ms.max(1));
                    }
                    RemoteWriteSendResult::Permanent(error) => {
                        tracing::warn!(%error, "observability remote_write dropped permanent failure");
                        retry_cache.pop_front();
                    }
                    RemoteWriteSendResult::Retryable(error) => {
                        tracing::warn!(%error, "observability remote_write retryable failure");
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            _ = tokio::time::sleep(retry_delay) => {}
                        }
                        retry_delay = (retry_delay * 2).min(retry_max);
                        break;
                    }
                }
            }
        }
    }))
}

pub fn remote_write_body(samples: &[PrometheusSample], timestamp_ms: i64) -> Vec<u8> {
    remote_write_body_with_labels(samples, timestamp_ms, &HashMap::new())
}

pub(crate) fn remote_write_body_with_labels(
    samples: &[PrometheusSample],
    timestamp_ms: i64,
    external_labels: &HashMap<String, String>,
) -> Vec<u8> {
    let request = WriteRequest {
        timeseries: samples
            .iter()
            .map(|sample| time_series(sample, timestamp_ms, external_labels))
            .collect(),
    };
    let mut encoded = BytesMut::with_capacity(request.encoded_len());
    request.encode(&mut encoded).expect("encode remote write");
    snappy_compress_block(&encoded)
}

pub(crate) fn remote_write_bodies(
    samples: &[PrometheusSample],
    timestamp_ms: i64,
    batch_size: usize,
    external_labels: &HashMap<String, String>,
) -> Vec<Vec<u8>> {
    if samples.is_empty() {
        return Vec::new();
    }
    samples
        .chunks(batch_size.max(1))
        .map(|chunk| remote_write_body_with_labels(chunk, timestamp_ms, external_labels))
        .collect()
}

async fn handle_metrics_connection(
    mut stream: tokio::net::TcpStream,
    path: String,
    source: std::sync::Arc<dyn S2sMetricsSource>,
) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut scratch = [0u8; 1024];
    loop {
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&scratch[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return write_response(
                &mut stream,
                "413 Payload Too Large",
                "text/plain; charset=utf-8",
                b"request too large",
            )
            .await;
        }
        if find_header_end(&buf).is_some() {
            break;
        }
    }

    let first_line = std::str::from_utf8(&buf)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw_path = parts.next().unwrap_or_default();
    let request_path = raw_path.split('?').next().unwrap_or(raw_path);

    match (method, request_path) {
        ("GET", p) if p == path => match source.prometheus_metrics_text().await {
            Some(body) => {
                write_response(
                    &mut stream,
                    "200 OK",
                    "text/plain; version=0.0.4; charset=utf-8",
                    body.as_bytes(),
                )
                .await
            }
            None => {
                write_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    b"s2s topology unavailable",
                )
                .await
            }
        },
        ("GET", "/health") => {
            write_response(
                &mut stream,
                "200 OK",
                "application/json",
                br#"{"status":"ok"}"#,
            )
            .await
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"error":"not found"}"#,
            )
            .await
        }
    }
}

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

async fn send_remote_write(
    client: &reqwest::Client,
    config: &RemoteWriteConfig,
    url: &str,
    body: Bytes,
) -> RemoteWriteSendResult {
    let headers = match remote_write_headers(config) {
        Ok(headers) => headers,
        Err(error) => return RemoteWriteSendResult::Permanent(error),
    };
    let mut request = client.post(url).body(body);
    for (name, value) in headers.iter() {
        request = request.header(name, value);
    }
    match request.send().await {
        Ok(response) if response.status().is_success() => RemoteWriteSendResult::Delivered,
        Ok(response) => {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            let error = format!("HTTP {status}: {text}");
            if status.is_server_error() || status.as_u16() == 429 {
                RemoteWriteSendResult::Retryable(error)
            } else {
                RemoteWriteSendResult::Permanent(error)
            }
        }
        Err(error) => RemoteWriteSendResult::Retryable(error.to_string()),
    }
}

fn remote_write_headers(config: &RemoteWriteConfig) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Type",
        HeaderValue::from_static("application/x-protobuf"),
    );
    headers.insert("Content-Encoding", HeaderValue::from_static("snappy"));
    headers.insert(
        "X-Prometheus-Remote-Write-Version",
        HeaderValue::from_static("0.1.0"),
    );
    if let Some(tenant_id) = config
        .tenant_id
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        headers.insert(
            "X-Scope-OrgID",
            header_value("observability remote_write tenant_id", tenant_id)?,
        );
    }
    if let Some(token) = config
        .bearer_token
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        headers.insert(
            "Authorization",
            header_value(
                "observability remote_write bearer_token",
                &format!("Bearer {token}"),
            )?,
        );
    } else if let Some(username) = config
        .username
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        let password = config.password.as_deref().unwrap_or_default();
        let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
        headers.insert(
            "Authorization",
            header_value(
                "observability remote_write basic auth",
                &format!("Basic {encoded}"),
            )?,
        );
    }
    Ok(headers)
}

fn header_value(label: &str, value: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(value).map_err(|error| format!("invalid {label}: {error}"))
}

fn time_series(
    sample: &PrometheusSample,
    timestamp_ms: i64,
    external_labels: &HashMap<String, String>,
) -> TimeSeries {
    let mut labels = Vec::with_capacity(sample.labels().len() + external_labels.len() + 1);
    labels.push(Label {
        name: "__name__".to_owned(),
        value: sample.name().to_owned(),
    });
    for (name, value) in external_labels {
        if sample
            .labels()
            .iter()
            .any(|(sample_name, _)| sample_name == name)
        {
            continue;
        }
        labels.push(Label {
            name: name.clone(),
            value: value.clone(),
        });
    }
    labels.extend(sample.labels().iter().map(|(name, value)| Label {
        name: name.clone(),
        value: value.clone(),
    }));
    labels.sort_by(|a, b| a.name.cmp(&b.name));
    TimeSeries {
        labels,
        samples: vec![Sample {
            value: sample.value(),
            timestamp: timestamp_ms,
        }],
    }
}

fn remote_write_external_labels(configured: &HashMap<String, String>) -> HashMap<String, String> {
    let mut labels = HashMap::new();
    let mut configured = configured.iter().collect::<Vec<_>>();
    configured.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (key, value) in configured {
        let key = key.trim();
        if key.starts_with("__") || !is_prometheus_label_name(key) {
            tracing::warn!(label = %key, "observability remote_write ignoring invalid external label");
            continue;
        }
        labels.insert(key.to_owned(), value.clone());
    }
    labels
}

fn is_prometheus_label_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or_default()
}

fn trim_retry_cache(cache: &mut VecDeque<Bytes>, capacity: usize) {
    while cache.len() > capacity {
        cache.pop_front();
    }
}

fn normalize_metrics_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "/metrics".to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn snappy_compress_block(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        input.len()
            + input.len().div_ceil(60)
            + prost::encoding::encoded_len_varint(input.len() as u64),
    );
    write_varint(input.len() as u64, &mut out);
    let mut offset = 0usize;
    while offset < input.len() {
        let len = (input.len() - offset).min(60);
        let tag = ((len - 1) as u8) << 2;
        out.push(tag);
        out.extend_from_slice(&input[offset..offset + len]);
        offset += len;
    }
    out
}

fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

enum RemoteWriteSendResult {
    Delivered,
    Retryable(String),
    Permanent(String),
}

#[derive(Clone, PartialEq, Message)]
struct WriteRequest {
    #[prost(message, repeated, tag = "1")]
    timeseries: Vec<TimeSeries>,
}

#[derive(Clone, PartialEq, Message)]
struct TimeSeries {
    #[prost(message, repeated, tag = "1")]
    labels: Vec<Label>,
    #[prost(message, repeated, tag = "2")]
    samples: Vec<Sample>,
}

#[derive(Clone, PartialEq, Message)]
struct Label {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    value: String,
}

#[derive(Clone, PartialEq, Message)]
struct Sample {
    #[prost(double, tag = "1")]
    value: f64,
    #[prost(int64, tag = "2")]
    timestamp: i64,
}

#[allow(dead_code)]
fn _keep_metrics_config(_config: &MetricsConfig) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_metrics_path() {
        assert_eq!(normalize_metrics_path("metrics"), "/metrics");
        assert_eq!(normalize_metrics_path("/custom"), "/custom");
        assert_eq!(normalize_metrics_path(" "), "/metrics");
    }

    #[test]
    fn snappy_literal_block_roundtrip_shape() {
        let body = b"abc";
        let compressed = snappy_compress_block(body);
        assert_eq!(compressed, vec![3, 8, b'a', b'b', b'c']);
    }

    #[test]
    fn allocation_churn_snappy_reserves_the_complete_literal_block() {
        for len in [0usize, 60, 61, 127, 128, 1024, 65537] {
            let input = vec![7; len];
            let allocations = shitspeak_test_support::count_allocations(|| {
                let encoded = snappy_compress_block(&input);
                assert_eq!(
                    encoded.len(),
                    len + len.div_ceil(60) + prost::encoding::encoded_len_varint(len as u64)
                );
                std::hint::black_box(encoded);
            });
            assert_eq!(allocations, 1, "literal block size {len}");
        }
    }

    #[test]
    fn remote_write_body_contains_sorted_metric_name_label() {
        let samples = vec![PrometheusSample::new(
            "test_metric",
            vec![
                ("b".to_owned(), "2".to_owned()),
                ("a".to_owned(), "1".to_owned()),
            ],
            42.0,
        )];
        let body = remote_write_body(&samples, 123);
        assert!(body.len() > samples[0].name().len());
    }

    #[test]
    fn remote_write_time_series_applies_external_labels_without_overwriting_sample_labels() {
        let sample = PrometheusSample::new(
            "test_metric",
            vec![("node".to_owned(), "1".to_owned())],
            42.0,
        );
        let labels = HashMap::from([
            ("environment".to_owned(), "prod".to_owned()),
            ("node".to_owned(), "external".to_owned()),
            ("not-valid".to_owned(), "skip".to_owned()),
            ("__name__".to_owned(), "also_skip".to_owned()),
        ]);

        let labels = remote_write_external_labels(&labels);
        let series = time_series(&sample, 123, &labels);
        assert!(
            series
                .labels
                .iter()
                .any(|label| label.name == "__name__" && label.value == "test_metric")
        );
        assert!(
            series
                .labels
                .iter()
                .any(|label| label.name == "environment" && label.value == "prod")
        );
        assert!(
            series
                .labels
                .iter()
                .any(|label| label.name == "node" && label.value == "1")
        );
        assert!(
            !series
                .labels
                .iter()
                .any(|label| label.name == "node" && label.value == "external")
        );
        assert!(!series.labels.iter().any(|label| label.name == "not-valid"));
    }

    #[test]
    fn remote_write_external_labels_validate_prometheus_label_names() {
        let labels = HashMap::from([
            (" environment ".to_owned(), "prod".to_owned()),
            ("__reserved".to_owned(), "skip".to_owned()),
            ("not-valid".to_owned(), "skip".to_owned()),
        ]);

        let labels = remote_write_external_labels(&labels);
        assert_eq!(labels.get("environment").map(String::as_str), Some("prod"));
        assert!(!labels.contains_key("__reserved"));
        assert!(!labels.contains_key("not-valid"));
    }

    #[test]
    fn remote_write_bodies_respect_batch_size() {
        let samples = (0..5)
            .map(|idx| {
                PrometheusSample::new(
                    "test_metric",
                    vec![("idx".to_owned(), idx.to_string())],
                    idx as f64,
                )
            })
            .collect::<Vec<_>>();

        assert_eq!(
            remote_write_bodies(&samples, 123, 2, &HashMap::new()).len(),
            3
        );
        assert_eq!(
            remote_write_bodies(&samples, 123, 0, &HashMap::new()).len(),
            5
        );
        assert!(remote_write_bodies(&[], 123, 2, &HashMap::new()).is_empty());
    }

    #[test]
    fn samples_with_node_label_adds_local_node_without_overwriting_existing_label() {
        let samples = samples_with_node_label(
            vec![
                PrometheusSample::new(
                    "test_without_node",
                    vec![("kind".to_owned(), "voice".to_owned())],
                    1.0,
                ),
                PrometheusSample::new(
                    "test_with_node",
                    vec![("node".to_owned(), "external".to_owned())],
                    2.0,
                ),
            ],
            31,
        );

        assert_eq!(
            samples[0].labels(),
            &[
                ("kind".to_owned(), "voice".to_owned()),
                ("node".to_owned(), "31".to_owned())
            ]
        );
        assert_eq!(
            samples[1].labels(),
            &[("node".to_owned(), "external".to_owned())]
        );
    }

    #[test]
    fn remote_write_headers_apply_mimir_auth() {
        let config = RemoteWriteConfig {
            tenant_id: Some("tenant-a".to_owned()),
            username: Some("user".to_owned()),
            password: Some("secret".to_owned()),
            ..RemoteWriteConfig::default()
        };

        let headers = remote_write_headers(&config).expect("headers");
        assert_eq!(headers["X-Scope-OrgID"], "tenant-a");
        assert_eq!(headers["Content-Encoding"], "snappy");
        assert_eq!(
            headers["Authorization"],
            format!("Basic {}", BASE64_STANDARD.encode("user:secret"))
        );

        let config = RemoteWriteConfig {
            bearer_token: Some("token".to_owned()),
            username: Some("user".to_owned()),
            password: Some("secret".to_owned()),
            ..RemoteWriteConfig::default()
        };
        let headers = remote_write_headers(&config).expect("headers");
        assert_eq!(headers["Authorization"], "Bearer token");
    }

    #[test]
    fn client_version_vector_serialization_is_stable() {
        assert_eq!(serialize_client_version_vector(&[]), "empty");
        assert_eq!(
            serialize_client_version_vector(&[(1, 7), (2, 11), (9, 0)]),
            "1:7,2:11,9:0"
        );
    }

    #[test]
    fn consensus_metrics_render_counts_versions_and_vector() {
        let snapshot = ConsensusMetricsSnapshot {
            channel_metrics: ChannelConsensusMetricsSnapshot {
                channel_versions: vec![("alpha".to_owned(), 12), ("default".to_owned(), 7)],
                total_channels: 9,
                channels_by_server: vec![("alpha".to_owned(), 2), ("default".to_owned(), 7)],
            },
            client_versions: vec![(1, 3), (2, 5)],
            client_version_vector: "1:3,2:5".to_owned(),
            total_clients: 4,
        };
        let samples = consensus_samples_from_snapshot(&snapshot);
        let mut rendered = String::new();
        render_consensus_metrics_into(&mut rendered, &samples);

        assert!(rendered.contains("# TYPE shitspeak_consensus_channel_repository_version gauge\n"));
        assert!(
            rendered
                .contains("shitspeak_consensus_channel_repository_version{server_id=\"alpha\"} 12")
        );
        assert!(rendered.contains(
            "shitspeak_consensus_client_repository_version_vector{vector=\"1:3,2:5\"} 1"
        ));
        assert!(
            rendered.contains("shitspeak_consensus_client_repository_node_version{node=\"2\"} 5")
        );
        assert!(rendered.contains("shitspeak_consensus_clients_total 4"));
        assert!(rendered.contains("shitspeak_consensus_channels_total 9"));
        assert!(
            rendered.contains("shitspeak_consensus_channels_by_server{server_id=\"default\"} 7")
        );
    }

    #[test]
    fn channel_consensus_metrics_render_the_ordinary_node_series() {
        let snapshot = ChannelConsensusMetricsSnapshot {
            channel_versions: vec![("alpha".to_owned(), 12), ("default".to_owned(), 7)],
            total_channels: 9,
            channels_by_server: vec![("alpha".to_owned(), 2), ("default".to_owned(), 7)],
        };
        let samples = channel_consensus_samples_from_snapshot(&snapshot);
        let mut rendered = String::new();
        render_channel_consensus_metrics_into(&mut rendered, &samples);

        assert!(rendered.contains("# TYPE shitspeak_consensus_channel_repository_version gauge\n"));
        assert!(
            rendered
                .contains("shitspeak_consensus_channel_repository_version{server_id=\"alpha\"} 12")
        );
        assert!(rendered.contains("shitspeak_consensus_channels_total 9"));
        assert!(
            rendered.contains("shitspeak_consensus_channels_by_server{server_id=\"default\"} 7")
        );
        assert!(!rendered.contains("shitspeak_consensus_clients_total"));
    }

    #[test]
    fn app_build_info_metric_renders_version_metadata() {
        let samples = app_build_info_samples(9);
        let mut rendered = String::new();
        render_app_build_info_metrics_into(&mut rendered, &samples);
        let labels = samples[0].labels();

        assert!(rendered.contains("# TYPE shitspeak_build_info gauge\n"));
        assert!(labels.contains(&("node".to_owned(), "9".to_owned())));
        assert!(labels.contains(&("app_name".to_owned(), constants::app_name().to_owned())));
        assert!(labels.contains(&("version".to_owned(), constants::app_version().to_owned())));
        assert!(labels.iter().any(|(name, _)| name == "commit_hash"));
        assert!(labels.iter().any(|(name, _)| name == "build_date"));
        assert!(rendered.ends_with(" 1\n"));
    }

    #[test]
    fn voice_metric_headers_include_choppy_diagnostic_metrics() {
        let mut rendered = String::new();
        render_voice_metrics_into(&mut rendered, &[]);

        assert!(rendered.contains("# TYPE shitspeak_voice_native_ingress_events_total counter\n"));
        assert!(!rendered.contains("shitspeak_voice_ingress_continuity_total"));
        assert!(rendered.contains("# TYPE shitspeak_voice_udp_recv_batches_total counter\n"));
        assert!(rendered.contains("# TYPE shitspeak_voice_udp_recv_datagrams_total counter\n"));
        assert!(rendered.contains("# TYPE shitspeak_voice_udp_egress_batches_total counter\n"));
        assert!(rendered.contains("# TYPE shitspeak_voice_udp_egress_datagrams_total counter\n"));
        assert!(rendered.contains("# TYPE shitspeak_voice_queue_status gauge\n"));
        assert!(rendered.contains("# TYPE shitspeak_voice_queue_enqueues_total counter\n"));
    }

    #[test]
    fn client_geo_metric_renders_heatmap_coordinates() {
        let samples = vec![PrometheusSample::new(
            "shitspeak_clients_by_city",
            vec![
                ("node".to_owned(), "12".to_owned()),
                ("server_id".to_owned(), "default".to_owned()),
                ("region".to_owned(), "DE".to_owned()),
                ("city".to_owned(), "Frankfurt am Main".to_owned()),
                ("lat".to_owned(), "50.1109".to_owned()),
                ("lon".to_owned(), "8.6821".to_owned()),
            ],
            3.0,
        )];
        let mut rendered = String::new();
        render_client_geo_metrics_into(&mut rendered, &samples);

        assert!(rendered.contains("# TYPE shitspeak_clients_by_city gauge\n"));
        assert!(rendered.contains("# TYPE shitspeak_clients_by_region gauge\n"));
        assert!(rendered.contains(
            "shitspeak_clients_by_city{node=\"12\",server_id=\"default\",region=\"DE\",city=\"Frankfurt am Main\",lat=\"50.1109\",lon=\"8.6821\"} 3"
        ));
    }

    #[test]
    fn local_client_metric_is_per_node_and_server_and_keeps_empty_servers() {
        let samples = local_client_samples_from_counts(
            12,
            vec![("default".to_owned(), 3), ("quiet".to_owned(), 0)],
        );
        let mut rendered = String::new();
        render_local_client_metrics_into(&mut rendered, &samples);

        assert!(rendered.contains(
            "# TYPE shitspeak_local_authenticated_clients gauge
"
        ));
        assert!(rendered.contains("# HELP shitspeak_local_authenticated_clients"));
        assert!(rendered.contains(
            "shitspeak_local_authenticated_clients{node=\"12\",server_id=\"default\"} 3"
        ));
        // An emptied server must read 0, not vanish, so `sum by (node)` and
        // alerts on a drop to zero keep a series to evaluate.
        assert!(
            rendered.contains(
                "shitspeak_local_authenticated_clients{node=\"12\",server_id=\"quiet\"} 0"
            )
        );
    }

    #[test]
    fn client_udp_metric_headers_expose_both_directions() {
        let mut rendered = String::new();
        render_client_udp_metrics_into(&mut rendered, &[]);

        assert!(rendered.contains("# TYPE shitspeak_client_udp_packets_total counter\n"));
        assert!(rendered.contains("# TYPE shitspeak_client_udp_packet_loss_ratio gauge\n"));
        assert!(rendered.contains("# HELP shitspeak_client_udp_packets_total"));
        assert!(rendered.contains("`resync`"));
    }

    #[test]
    fn client_projection_metrics_have_bounded_reason_and_source_labels() {
        let samples = client_projection_samples();
        let mut rendered = String::new();
        render_client_projection_metrics_into(&mut rendered, &samples);

        assert!(rendered.contains("# TYPE shitspeak_client_projection_recoveries_total counter\n"));
        assert!(rendered.contains(
            "shitspeak_client_projection_recoveries_total{reason=\"router_lag\",outcome=\"recovered\"}"
        ));
        assert!(
            rendered.contains("shitspeak_client_projection_lagged_events_total{source=\"shard\"}")
        );
        assert!(rendered.contains(
            "shitspeak_client_projection_disconnects_total{reason=\"writer_queue_full\"}"
        ));
    }
}
