use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use parking_lot::{Mutex, RwLock as ParkingRwLock};

use cidr::AnyIpCidr;
use prost::EncodeError;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::blob_store::{ChannelBlobStore, SessionBlobStore};
use crate::client::{Client, client_local_state::ExpiredAuthenticationAction};
use crate::errors::MessageHandlerError;
use crate::geoip::{GeoIpResolver, IpGeoMetadata};
use crate::user_channel_cache::UserChannelCache;
use crate::voice::dispatch_tuning::VoiceDispatchPlan;
use crate::{
    client_repository::ClientRepository,
    codec_info::CodecInfo,
    constants::MTU,
    s2s::S2SManager,
    types::{NodeIdentifier, default_server_id},
};
use shitspeak_auth::{
    AuthenticateAuxiliaryData, AuthenticateResult, AuthenticationRejection, Authenticator,
    ReloadableAuthenticator,
};
use shitspeak_messages::messages::encoder::Version;
use shitspeak_runtime_config::{CertificateHashProtection, Config, UdpPingUserCountScope};
use shitspeak_state::{
    ChannelOp, ChannelRepoTuning, ChannelRepository, ChannelRepositoryObserver, ChannelRootConfig,
};

mod auth_finalization;
mod auth_tasks;
pub(crate) mod client_projection;
mod client_projection_pool;
mod connection;
mod entrypoints;
mod extensions;
pub(crate) mod sharded_subscriber;
mod tls;
mod udp_recv_batch;

#[cfg(test)]
mod tests;

pub use auth_finalization::AuthFinalizationPermit;
#[cfg(test)]
pub(crate) use auth_finalization::AuthFinalizationTestGateHandle;
pub use extensions::{
    AlpnConnectionInfo, ServerExtension, ServerExtensionFuture, ServerExtensions,
};

use auth_finalization::AuthFinalizationQueue;
use auth_tasks::BackgroundTaskExecutor;
use connection::sorted_channel_ids;
use entrypoints::{
    EntrypointBindings, EntrypointListenSpec, EntrypointRuntime, ServerTcpListener, UdpPacket,
    UdpPacketPool, bind_entrypoint_socket_pair, bind_entrypoints, entrypoint_config_routes,
};
use tls::{load_c2s_tls_acceptor, validate_privacy_config};
use udp_recv_batch::{
    VOICE_UDP_RECV_BATCH_MAX_DATAGRAMS, VoiceUdpRecvBatch, recv_voice_udp_batch, send_reply_from,
};

const UDP_PROCESSING_MIN_BASELINE_CAPACITY: usize = 1024;
const UDP_PROCESSING_PACKETS_PER_USER_BASELINE: usize = 16;
const UDP_PROCESSING_BURST_MULTIPLIER: usize = 5;
const UDP_PROCESSING_MIN_HARD_CAPACITY: usize =
    UDP_PROCESSING_MIN_BASELINE_CAPACITY * UDP_PROCESSING_BURST_MULTIPLIER;
const UDP_PROCESSING_PACKETS_PER_USER_HARD_CAP: usize = 128;
const CLIENT_CRYPT_RESYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Per-packet UDP warnings log at most once per this interval per site; the
/// drops are counted in metrics either way.
const UDP_WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// Consecutive receive errors after which the drain pauses briefly, so a
/// persistent socket error is not a hot spin.
const UDP_RECV_ERROR_BACKOFF_AFTER: u32 = 3;
const UDP_RECV_ERROR_BACKOFF: std::time::Duration = std::time::Duration::from_millis(10);
static UDP_RECV_ERROR_LOG: crate::logging::LogRateLimiter =
    crate::logging::LogRateLimiter::new(UDP_WARN_INTERVAL);
static UDP_PING_ERROR_LOG: crate::logging::LogRateLimiter =
    crate::logging::LogRateLimiter::new(UDP_WARN_INTERVAL);
static UDP_PROCESSING_FULL_LOG: crate::logging::LogRateLimiter =
    crate::logging::LogRateLimiter::new(UDP_WARN_INTERVAL);

/// Ask a client whose UDP packets stopped decrypting to resend its nonce.
///
/// This runs on the single UDP processing task, so it never waits: a client
/// whose outbound queue is full (a stalled TCP connection) gets no request
/// this time instead of stalling every client's UDP voice behind it. The
/// request rides the same queue as the client's other TCP messages, so their
/// order is kept, and it is recorded only once queued, so the next decrypt
/// failure asks again instead of waiting out a whole interval. A dropped
/// request cannot desync the two sides: it changes no state on either until
/// the client answers with its nonce through the ordinary CryptSetup handler.
fn request_client_crypt_resync_after_failure(client: &Client, interval: std::time::Duration) {
    let due = client
        .crypt_state()
        .as_ref()
        .is_some_and(|state| state.resync_request_due(interval));
    if !due {
        return;
    }

    let request = shitspeak_messages::messages::Message::CryptSetup(
        shitspeak_proto::mumble_proto::CryptSetup::default(),
    );
    match client.try_write_owned_message_batch(crate::client::OwnedMessageBatch::new(vec![request]))
    {
        Ok(()) => {
            if let Some(state) = client.crypt_state().as_mut() {
                state.record_resync_request();
            }
        }
        Err(error) => tracing::debug!(
            session = u32::from(client.get_session_id()),
            %error,
            "client outbound queue unavailable; crypto nonce resync request deferred"
        ),
    }
}

fn validate_auth_delegation_config(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    if config.authenticator.delegate()
        && config
            .authenticator
            .delegate_tag()
            .is_none_or(|tag| tag.trim().is_empty())
    {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "authenticator.delegate=true requires a non-empty authenticator.delegate_tag",
        )));
    }
    Ok(())
}

fn validate_visibility_config(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    if config.hide_channels_without_traverse && !config.hide_users_without_traverse {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "hide_channels_without_traverse requires hide_users_without_traverse",
        )));
    }
    Ok(())
}

fn channel_repo_tuning(config: &Config) -> ChannelRepoTuning {
    ChannelRepoTuning {
        log_max_entries: config.channel_log_max_entries.max(1),
        snapshot_every_ops: config.channel_snapshot_every_ops.max(1),
        snapshot_every_secs: config.channel_snapshot_every_secs.max(1),
        wal_compaction_expire_count: config.channel_wal_compaction_expire_count,
    }
}

fn channel_root_config(config: &Config) -> ChannelRootConfig {
    ChannelRootConfig::new(config.root_channel_name.clone())
}

struct ClientRepositoryChannelObserver {
    server: Weak<Box<Server>>,
}

#[async_trait::async_trait]
impl ChannelRepositoryObserver for ClientRepositoryChannelObserver {
    async fn channel_version_advanced(&self, server_id: &str, channel_version: u64) {
        if let Some(server) = self.server.upgrade() {
            server
                .get_clients()
                .drain_pending_ops(server_id, channel_version)
                .await;
        }
    }

    async fn channels_deleted(
        &self,
        server_id: &str,
        deleted_ids: &[u32],
        fallback: u32,
        version: u64,
    ) {
        let Some(server) = self.server.upgrade() else {
            return;
        };
        let server_id = server_id.to_owned();
        let deleted_ids = deleted_ids.iter().copied().collect();
        // Cleanup survives cancellation of the request that committed deletion.
        tokio::spawn(async move {
            crate::user_channel_cache::move_local_clients_out_of_deleted_channels(
                &server,
                &server_id,
                &deleted_ids,
                fallback,
                version,
            )
            .await;
            crate::user_channel_cache::remove_local_listeners_from_deleted_channels(
                &server,
                &server_id,
                &deleted_ids,
                version,
            )
            .await;
        });
    }

    async fn repair_missing_channels(
        &self,
        server_id: &str,
        valid_channel_ids: &HashSet<u32>,
        channel_version: u64,
    ) -> usize {
        let Some(server) = self.server.upgrade() else {
            return 0;
        };
        let clients = server.get_clients();

        let mut repaired = 0;
        for client in clients.get_local_clients_in_server(server_id).await {
            let missing_listeners: Vec<u32> = client
                .get_listening_channel_ids()
                .into_iter()
                .filter(|channel_id| !valid_channel_ids.contains(channel_id))
                .collect();
            let missing_current = !valid_channel_ids.contains(&client.get_current_channel_id());
            if !missing_current && missing_listeners.is_empty() {
                continue;
            }

            let remaining_listener_ids = {
                let mut state = client.write_global_state_as(
                    &clients,
                    Some(client.get_session_id()),
                    Some(channel_version),
                );
                if missing_current {
                    state.set_current_channel_id(0);
                }
                for channel_id in &missing_listeners {
                    state.unlisten_channel(*channel_id);
                }
                (!missing_listeners.is_empty()).then(|| {
                    state
                        .get_listening_channel_id()
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                })
            };
            if let Some(listener_ids) = remaining_listener_ids {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let Some(cache_key) = crate::user_channel_cache::cache_key_for_client(
                        server.as_ref(),
                        client.as_ref(),
                    )
                    .await
                    else {
                        return;
                    };
                    if let Err(error) = server
                        .get_user_channel_cache()
                        .remember_listening_channels(&cache_key, listener_ids)
                        .await
                    {
                        tracing::warn!(
                            error = %error,
                            cache_key,
                            "failed to reconcile user listening channel cache after channel deletion"
                        );
                    }
                });
            }
            repaired += 1;
        }
        repaired
    }
}

#[cfg(test)]
use auth_finalization::{AuthFinalizationAdmission, should_send_auth_finalization_queue_notice};
#[cfg(test)]
use connection::{activate_client_projection, activate_client_subscriptions};
#[cfg(test)]
use entrypoints::{
    DYNAMIC_ENTRYPOINT_MAX_PORT, DYNAMIC_ENTRYPOINT_MIN_PORT, dynamic_bind_error_is_retryable,
    dynamic_entrypoint_bind_candidate, register_sni_entrypoints,
};
#[cfg(test)]
use tls::{c2s_cipher_suite_provides_pfs, c2s_pfs_tls_provider, load_c2s_tls_config};
pub struct Server {
    node_identifier: NodeIdentifier,

    // Shared config — can be hot-reloaded at runtime
    config: ArcSwap<Config>,
    voice_dispatch_plan: VoiceDispatchPlan,

    allowed_proxies: Vec<AnyIpCidr>,
    packet_capture_backends: Vec<String>,
    packet_capture_backend: Option<String>,
    tcp_packet_collector: Arc<crate::tcp_packet_collector::TcpPacketCollector>,

    tls_acceptor: ParkingRwLock<TlsAcceptor>,
    extensions: ServerExtensions,
    entrypoints: Arc<ParkingRwLock<EntrypointBindings>>,
    entrypoint_runtime: Mutex<Option<EntrypointRuntime>>,
    entrypoint_reload_lock: tokio::sync::Mutex<()>,
    config_reload_lock: tokio::sync::Mutex<()>,

    clients: Arc<ClientRepository>,
    channels: Arc<ChannelRepository>,
    visibility_fanout_index: Arc<crate::client::visibility::VisibilityFanoutIndex>,
    auth_finalization_queue: Arc<AuthFinalizationQueue>,
    acl_bulk_task_executor: BackgroundTaskExecutor,
    voice_task_executor: crate::voice::VoiceTaskExecutor,
    crypt_setup_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    channel_blobs: Arc<ChannelBlobStore>,
    session_blobs: Arc<SessionBlobStore>,
    user_channel_cache: Arc<UserChannelCache>,
    bans: Arc<shitspeak_state::BanRepository>,

    // ── Abuse protections ─────────────────────────────────────────────────
    auth_ip_rate_limiter: Option<shitspeak_core::rate_limit::KeyedRateLimiter<std::net::IpAddr>>,
    auth_account_rate_limiter: Option<shitspeak_core::rate_limit::KeyedRateLimiter<String>>,
    /// Per-client-session message rate limiters, one per message tier
    /// (see [`crate::rate_limits`] `MESSAGE_TIER_*`).
    client_message_rate_limiters:
        [shitspeak_core::rate_limit::KeyedRateLimiter<u32>; crate::rate_limits::MESSAGE_TIER_COUNT],
    udp_ping_rate_limiter: shitspeak_core::rate_limit::KeyedRateLimiter<std::net::IpAddr>,
    temp_channel_rate_limiter: shitspeak_core::rate_limit::KeyedRateLimiter<u32>,

    codec_info: Mutex<CodecInfo>,

    /// Registry of server-defined context menu actions.
    context_actions: Arc<crate::context_action::ContextActionRegistry>,

    s2s_manager: Arc<S2SManager>,
    geoip_resolver: ParkingRwLock<Arc<GeoIpResolver>>,
    shutdown_tx: tokio::sync::watch::Sender<()>,
    visibility_reload_tx: broadcast::Sender<()>,
    visibility_generation: AtomicU64,
    /// Cluster-wide `max_users` last advertised to clients in `ServerConfig`.
    advertised_cluster_max_users: AtomicU64,
    /// Serializes recompute-and-broadcast of `ServerConfig` deltas so clients
    /// never observe an older `max_users` after a newer one.
    server_config_push_lock: tokio::sync::Mutex<()>,
    client_projection_pool: std::sync::OnceLock<client_projection_pool::ClientProjectionPool>,

    /// Server-generated text, including live translations from Weblate.
    localizer: Arc<crate::localization::Localizer>,
    /// Live channel-name translations applied to outgoing `ChannelState`s.
    channel_name_translations: Arc<crate::localization::channel_names::ChannelNameTranslations>,
    channel_names_tx:
        broadcast::Sender<Arc<crate::localization::channel_names::ChannelNameRefresh>>,
}

impl Server {
    pub async fn new<A: Authenticator>(
        config: Config,
        authenticator: A,
    ) -> Result<Arc<Box<Self>>, Box<dyn std::error::Error>> {
        Self::new_with_extensions(config, authenticator, ServerExtensions::default()).await
    }

    pub async fn new_with_extensions<A: Authenticator>(
        config: Config,
        authenticator: A,
        extensions: ServerExtensions,
    ) -> Result<Arc<Box<Self>>, Box<dyn std::error::Error>> {
        Self::new_with_reloadable_authenticator_and_extensions(
            config,
            ReloadableAuthenticator::fixed(authenticator),
            extensions,
        )
        .await
    }

    pub async fn new_with_reloadable_authenticator(
        config: Config,
        authenticator: ReloadableAuthenticator,
    ) -> Result<Arc<Box<Self>>, Box<dyn std::error::Error>> {
        Self::new_with_reloadable_authenticator_and_extensions(
            config,
            authenticator,
            ServerExtensions::default(),
        )
        .await
    }

    pub async fn new_with_reloadable_authenticator_and_extensions(
        config: Config,
        authenticator: ReloadableAuthenticator,
        extensions: ServerExtensions,
    ) -> Result<Arc<Box<Self>>, Box<dyn std::error::Error>> {
        Self::new_with_reloadable_authenticator_and_extensions_and_voice_dispatch_plan(
            config,
            authenticator,
            extensions,
            VoiceDispatchPlan::conservative(),
        )
        .await
    }

    pub(crate) async fn new_with_reloadable_authenticator_and_extensions_and_voice_dispatch_plan(
        config: Config,
        authenticator: ReloadableAuthenticator,
        extensions: ServerExtensions,
        voice_dispatch_plan: VoiceDispatchPlan,
    ) -> Result<Arc<Box<Self>>, Box<dyn std::error::Error>> {
        Version::cache_server_os_info();

        let allowed_proxies = config
            .allowed_proxies
            .iter()
            .map(|proxy| AnyIpCidr::from_str(proxy))
            .collect::<Result<Vec<_>, _>>()?;
        validate_visibility_config(&config)?;
        validate_privacy_config(&config)?;
        validate_auth_delegation_config(&config)?;

        let runtime_workers = crate::runtime_workers::runtime_worker_allocation();
        let voice_task_executor = crate::voice::VoiceTaskExecutor::shared(runtime_workers.voice())?;
        let entrypoints = bind_entrypoints(&config, voice_task_executor.handle()).await?;

        // ── Channel repository & blob stores ─────────────────────────────
        let node_id = config.local_node_id().map_err(std::io::Error::other)?;
        let client_log_max_entries = config.client_log_max_entries;
        let auth_finalization_concurrency = config.auth_finalization_concurrency;
        let session_blob_cache_budget_bytes = config.session_blob_cache_budget_bytes;
        let auth_task_executor =
            BackgroundTaskExecutor::new("auth", auth_finalization_concurrency)?;
        let acl_bulk_workers = runtime_workers.acl_bulk();
        let acl_bulk_task_executor = BackgroundTaskExecutor::new_with_worker_threads(
            "acl-bulk",
            acl_bulk_workers,
            acl_bulk_workers,
        )?;
        let channel_repo_tuning = channel_repo_tuning(&config);
        let channel_root_config = channel_root_config(&config);
        let (channels, channel_blobs, session_blobs, user_channel_cache, bans) = match &config
            .blob_storage_dir
        {
            Some(dir) => {
                let ch_repo =
                    ChannelRepository::open(node_id, dir, channel_root_config, channel_repo_tuning)
                        .await?;
                let ch_blobs = Arc::new(ChannelBlobStore::open(dir).await?);
                let s_blobs =
                    Arc::new(SessionBlobStore::open(dir, session_blob_cache_budget_bytes).await?);
                let user_channel_cache = UserChannelCache::open(dir).await?;
                let ban_repo = shitspeak_state::BanRepository::open(node_id, dir).await?;
                (ch_repo, ch_blobs, s_blobs, user_channel_cache, ban_repo)
            }
            None => {
                // In-memory mode: use a temp dir for blob stores so the
                // code paths are uniform; blobs won't survive restarts.
                let tmp = std::env::temp_dir().join("shitspeak-blobs");
                let ch_repo = ChannelRepository::new_in_memory(
                    node_id,
                    channel_root_config,
                    channel_repo_tuning,
                );
                let ch_blobs = Arc::new(ChannelBlobStore::open(&tmp).await?);
                let s_blobs =
                    Arc::new(SessionBlobStore::open(&tmp, session_blob_cache_budget_bytes).await?);
                let user_channel_cache = UserChannelCache::new_in_memory();
                let ban_repo = shitspeak_state::BanRepository::new_in_memory(node_id);
                (ch_repo, ch_blobs, s_blobs, user_channel_cache, ban_repo)
            }
        };

        let tls_acceptor = load_c2s_tls_acceptor(&config, &extensions, Arc::clone(&bans))?;
        let packet_capture_backends = crate::tls_fingerprint::available_packet_capture_backends();
        let packet_capture_listener_addresses = entrypoints
            .tcp_listeners
            .iter()
            .filter_map(|entrypoint| entrypoint.listener.local_addr().ok());
        let tcp_packet_collector = crate::tcp_packet_collector::TcpPacketCollector::start(
            &packet_capture_backends,
            packet_capture_listener_addresses,
        );
        let packet_capture_backend = tcp_packet_collector.active_backend().map(ToOwned::to_owned);
        tracing::info!(
            packet_capture_backends = ?packet_capture_backends,
            packet_capture_backend = ?packet_capture_backend,
            "packet capture capability probe completed"
        );

        let s2s_manager = Arc::new(S2SManager::initialize(&config));
        // Loaded on the blocking pool before the server takes traffic, so the
        // first lookups already see the databases.
        let geoip_resolver = GeoIpResolver::load(config.geoip.clone()).await;
        // Capture abuse-protection tunings before `config` is moved into the
        // reloadable ArcSwap below.
        let auth_ip_rate_per_second = config.auth_rate_limit_per_ip_per_second;
        let auth_ip_burst = config.auth_rate_limit_ip_burst;
        let auth_account_rate_per_second = config.auth_rate_limit_per_account_per_second;
        let auth_account_burst = config.auth_rate_limit_account_burst;
        let advertised_cluster_max_users = config.max_users;
        let config = ArcSwap::from_pointee(config);
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(());
        let (visibility_reload_tx, _visibility_reload_rx) = broadcast::channel(64);
        let (channel_names_tx, _channel_names_rx) = broadcast::channel(16);

        let server = Arc::new(Box::new(Server {
            node_identifier: node_id,
            voice_dispatch_plan,
            allowed_proxies,
            packet_capture_backends,
            packet_capture_backend,
            tcp_packet_collector,
            tls_acceptor: ParkingRwLock::new(tls_acceptor),
            extensions,
            entrypoints: Arc::new(ParkingRwLock::new(entrypoints)),
            entrypoint_runtime: Mutex::new(None),
            entrypoint_reload_lock: tokio::sync::Mutex::new(()),
            config_reload_lock: tokio::sync::Mutex::new(()),
            clients: Arc::new(ClientRepository::new(node_id, client_log_max_entries)),
            channels,
            visibility_fanout_index: Arc::new(
                crate::client::visibility::VisibilityFanoutIndex::new(),
            ),
            auth_finalization_queue: Arc::new(AuthFinalizationQueue::new(
                auth_finalization_concurrency,
                authenticator,
                auth_task_executor,
            )),
            acl_bulk_task_executor,
            voice_task_executor,
            crypt_setup_semaphore: (auth_finalization_concurrency != 0)
                .then(|| Arc::new(tokio::sync::Semaphore::new(auth_finalization_concurrency))),
            channel_blobs,
            session_blobs,
            user_channel_cache,
            bans,
            auth_ip_rate_limiter: (auth_ip_rate_per_second > 0.0).then(|| {
                shitspeak_core::rate_limit::KeyedRateLimiter::new(
                    auth_ip_rate_per_second,
                    auth_ip_burst,
                    crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
                )
            }),
            auth_account_rate_limiter: (auth_account_rate_per_second > 0.0).then(|| {
                shitspeak_core::rate_limit::KeyedRateLimiter::new(
                    auth_account_rate_per_second,
                    auth_account_burst,
                    crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
                )
            }),
            client_message_rate_limiters: [
                shitspeak_core::rate_limit::KeyedRateLimiter::new(
                    crate::rate_limits::MESSAGE_TIER_TEXT_RATE_PER_SECOND,
                    crate::rate_limits::MESSAGE_TIER_TEXT_BURST,
                    crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
                ),
                shitspeak_core::rate_limit::KeyedRateLimiter::new(
                    crate::rate_limits::MESSAGE_TIER_STATE_RATE_PER_SECOND,
                    crate::rate_limits::MESSAGE_TIER_STATE_BURST,
                    crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
                ),
            ],
            udp_ping_rate_limiter: shitspeak_core::rate_limit::KeyedRateLimiter::new(
                crate::rate_limits::UDP_PING_RATE_PER_SECOND,
                crate::rate_limits::UDP_PING_BURST,
                crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
            ),
            temp_channel_rate_limiter: shitspeak_core::rate_limit::KeyedRateLimiter::new(
                crate::rate_limits::TEMP_CHANNEL_RATE_PER_SECOND,
                crate::rate_limits::TEMP_CHANNEL_BURST,
                crate::rate_limits::RATE_LIMITER_MAX_ENTRIES,
            ),
            codec_info: Mutex::new(CodecInfo::default()),
            config,
            context_actions: Arc::new(
                crate::context_action::ContextActionRegistry::with_reserved_actions([
                    crate::toggle_superuser_visibility::ACTION_ID,
                ]),
            ),
            s2s_manager,
            geoip_resolver: ParkingRwLock::new(Arc::new(geoip_resolver)),
            shutdown_tx,
            visibility_reload_tx,
            visibility_generation: AtomicU64::new(0),
            advertised_cluster_max_users: AtomicU64::new(advertised_cluster_max_users),
            server_config_push_lock: tokio::sync::Mutex::new(()),
            client_projection_pool: std::sync::OnceLock::new(),
            localizer: Arc::new(crate::localization::Localizer::bundled()),
            channel_name_translations: Arc::new(
                crate::localization::channel_names::ChannelNameTranslations::new(),
            ),
            channel_names_tx,
        }));

        let projection_pool = client_projection_pool::ClientProjectionPool::spawn(
            Arc::downgrade(&server),
            server.clients.subscribe(),
            server.channels.subscribe(),
            server.subscribe_visibility_reload(),
            server.channel_names_tx.subscribe(),
            server.clients.recommended_projection_event_capacity(),
        )?;
        server
            .client_projection_pool
            .set(projection_pool)
            .map_err(|_| std::io::Error::other("client projection pool initialized twice"))?;

        server.clients.bind_channels(&server.channels);

        // Wire cross-repo causal notification: ChannelRepository notifies
        // ClientRepository to drain pending ops after remote channel ops.
        server
            .channels
            .set_observer(Arc::new(ClientRepositoryChannelObserver {
                server: Arc::downgrade(&server),
            }));

        // Serve the last downloaded translations until the first poll of
        // Weblate completes.
        crate::localization::sync::load_translation_cache(&server);
        crate::localization::channel_names::load_channel_name_cache(&server).await;

        Ok(server)
    }

    /// Load a coherent snapshot of the current config.
    pub fn read_config(&self) -> Arc<Config> {
        self.config.load_full()
    }

    pub(crate) fn voice_dispatch_plan(&self) -> VoiceDispatchPlan {
        self.voice_dispatch_plan
    }

    pub(crate) fn voice_task_executor(&self) -> crate::voice::VoiceTaskExecutor {
        self.voice_task_executor.clone()
    }

    /// Local TCP listen address. Useful for tests that bind to `127.0.0.1:0`.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        let entrypoints = self.entrypoints.read();
        entrypoints
            .tcp_listeners
            .first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no TCP listeners"))?
            .listener
            .local_addr()
    }

    /// Local UDP listen address. Useful for tests that bind to `127.0.0.1:0`.
    pub fn local_udp_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        let entrypoints = self.entrypoints.read();
        entrypoints
            .udp_sockets
            .first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no UDP sockets"))?
            .local_addr()
    }

    pub fn shutdown_receiver(&self) -> tokio::sync::watch::Receiver<()> {
        self.shutdown_tx.subscribe()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    /// Subscribe to live visibility-policy changes. Each active transport
    /// keeps its own channel/user shadows, so it must reconcile locally when
    /// either hide flag changes during a config reload.
    pub fn subscribe_visibility_reload(&self) -> broadcast::Receiver<()> {
        self.visibility_reload_tx.subscribe()
    }

    /// Server-generated text in any language.
    pub fn localizer(&self) -> &Arc<crate::localization::Localizer> {
        &self.localizer
    }

    pub fn channel_name_translations(
        &self,
    ) -> &Arc<crate::localization::channel_names::ChannelNameTranslations> {
        &self.channel_name_translations
    }

    pub(crate) fn publish_channel_name_refresh(
        &self,
        refresh: crate::localization::channel_names::ChannelNameRefresh,
    ) {
        let _ = self.channel_names_tx.send(Arc::new(refresh));
    }

    /// Set a client's language from the authenticator's choice (`None` when
    /// it made none, or before authentication) and the server's
    /// `default_language` / `force_language`, and bind the client to the
    /// server's live message catalogs and channel-name translations.
    ///
    /// Returns whether the language changed. Text generated from now on uses
    /// the new language; for text the client already holds, see
    /// [`Self::refresh_client_language`].
    pub fn apply_client_language(
        &self,
        client: &Client,
        requested: Option<crate::localization::Language>,
    ) -> bool {
        let language = self.read_config().resolve_language(requested);
        let changed = client.language() != language;
        client.set_locale(crate::localization::ClientLocale::new(
            language,
            Arc::clone(&self.localizer),
            Arc::clone(&self.channel_name_translations),
        ));
        changed
    }

    /// Re-send every visible channel name to one client (through its
    /// projection, so ordering with channel updates is kept), after the way
    /// names are presented to it changed: its language, or its
    /// `no_channel_name_translation` entitlement.
    pub(crate) fn refresh_client_channel_names(self: &Arc<Box<Self>>, client: &Arc<Box<Client>>) {
        self.publish_channel_name_refresh(
            crate::localization::channel_names::ChannelNameRefresh::ClientNames(
                client.client_instance_id(),
            ),
        );
    }

    /// Re-send the localized state an authenticated client already holds
    /// after its language changed: every visible channel name (through its
    /// projection, so ordering with channel updates is kept) and the server
    /// context menu labels.
    pub(crate) async fn refresh_client_language(self: &Arc<Box<Self>>, client: &Arc<Box<Client>>) {
        self.refresh_client_channel_names(client);
        crate::toggle_superuser_visibility::refresh_context_menu(self, client).await;
    }

    pub(crate) fn visibility_generation(&self) -> u64 {
        self.visibility_generation.load(Ordering::SeqCst)
    }

    pub(crate) fn client_projection_pool(&self) -> &client_projection_pool::ClientProjectionPool {
        self.client_projection_pool
            .get()
            .expect("client projection pool must be initialized before Server is returned")
    }

    pub async fn lookup_ip_geo_metadata(&self, ip: std::net::IpAddr) -> Option<IpGeoMetadata> {
        let resolver = self.geoip_resolver.read().clone();
        resolver.lookup_ip_metadata(ip).await
    }

    /// City-level location and ASN for a client address.
    pub async fn lookup_client_geo(&self, ip: std::net::IpAddr) -> Option<crate::geoip::ClientGeo> {
        let resolver = self.geoip_resolver.read().clone();
        resolver.lookup_client_geo(ip).await
    }

    pub fn authenticator_watch_paths(&self) -> Vec<PathBuf> {
        let config = self.read_config();
        let mut paths = Vec::new();
        if let Some(path) = config.authenticator.wasm().path() {
            paths.push(path.clone());
        }
        if let Some(path) = config.authenticator.exec().command() {
            paths.push(path.clone());
        }
        paths
    }

    pub fn c2s_tls_identity_paths(&self) -> (PathBuf, PathBuf) {
        let config = self.read_config();
        (
            PathBuf::from(&config.cert_path),
            PathBuf::from(&config.key_path),
        )
    }

    fn replace_c2s_tls_acceptor(&self, tls_acceptor: TlsAcceptor) {
        *self.tls_acceptor.write() = tls_acceptor;
    }

    #[cfg(test)]
    fn reload_c2s_tls_identity(
        &self,
        new_config: &Config,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tls_acceptor =
            load_c2s_tls_acceptor(new_config, &self.extensions, Arc::clone(&self.bans))?;
        self.replace_c2s_tls_acceptor(tls_acceptor);
        Ok(())
    }

    pub fn authenticator_arc(&self) -> Arc<dyn Authenticator> {
        self.auth_finalization_queue.authenticator_arc()
    }

    pub(crate) async fn authenticate_client_with_delegation(
        &self,
        authenticator: &dyn Authenticator,
        username: &str,
        password: Option<&str>,
        auxiliary_data: &AuthenticateAuxiliaryData,
    ) -> Result<AuthenticateResult, AuthenticationRejection> {
        crate::client::handlers::authenticate_client_with_delegation(
            self,
            authenticator,
            username,
            password,
            auxiliary_data,
        )
        .await
    }

    /// Run one delegated authentication on this node's local authenticator.
    pub(crate) async fn authenticate_delegated_client(
        &self,
        request: crate::client::handlers::DecodedAuthRequest,
    ) -> Result<AuthenticateResult, AuthenticationRejection> {
        let permit = self.auth_finalization_queue.acquire_silent().await;
        permit
            .authenticator()
            .authenticate(
                request.username(),
                request.password(),
                request.auxiliary_data(),
            )
            .await
    }

    pub(crate) async fn run_acl_bulk_task<F, T>(
        &self,
        future: F,
    ) -> Result<T, tokio::task::JoinError>
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        self.acl_bulk_task_executor.run(future).await
    }

    pub async fn run(self: &Arc<Box<Self>>) -> Result<(), Box<dyn std::error::Error>> {
        let mut shutdown_rx = self.shutdown_receiver();
        let listen_addrs: Vec<String> = {
            let entrypoints = self.entrypoints.read();
            entrypoints
                .tcp_listeners
                .iter()
                .filter_map(|entry| entry.listener.local_addr().ok())
                .map(|addr| addr.to_string())
                .collect()
        };
        tracing::info!("Server is running on {}", listen_addrs.join(", "));
        self.s2s_manager.log_startup_summary();

        // Snapshot startup-only config values (cannot be hot-reloaded).
        let (
            configured_udp_channel_size,
            max_users,
            udp_voice_enabled,
            udp_ping_enabled,
            idle_timeout_secs,
            pending_delete_timeout_ms,
        ) = {
            let config = self.read_config();
            (
                config.udp_channel_size,
                config.max_users,
                config.udp_voice_enabled,
                config.udp_ping_enabled,
                config.client_idle_timeout_secs,
                config.pending_delete_timeout_ms,
            )
        };
        let udp_channel_size =
            effective_udp_processing_channel_size(configured_udp_channel_size, max_users);
        tracing::debug!(
            configured_udp_channel_size,
            max_users,
            udp_channel_size,
            "native UDP processing channel sized"
        );

        // Bounded channel shared between UDP drain and processing tasks.
        let (udp_in, udp_out) = tokio::sync::mpsc::channel::<UdpPacket>(udp_channel_size);
        let udp_packet_pool = UdpPacketPool::new(
            MTU,
            udp_channel_size.saturating_add(VOICE_UDP_RECV_BATCH_MAX_DATAGRAMS),
        );

        // Internal shutdown channel: used to signal all spawned tasks regardless
        // of whether shutdown originated from the external signal or a task dying.
        let (internal_tx, internal_rx) = tokio::sync::watch::channel(());

        {
            let mut runtime = self.entrypoint_runtime.lock();
            *runtime = Some(EntrypointRuntime {
                udp_in: udp_in.clone(),
                udp_packet_pool: udp_packet_pool.clone(),
                udp_voice_enabled,
                udp_ping_enabled,
                shutdown: internal_rx.clone(),
            });
        }
        let mut udp_process = Self::spawn_udp_process(
            Arc::clone(self),
            udp_out,
            udp_ping_enabled,
            internal_rx.clone(),
        );
        self.spawn_entrypoint_tasks_for_existing_bindings(&udp_in, &udp_packet_pool, &internal_rx);
        let mut idle_reaper =
            Self::spawn_idle_reaper(Arc::clone(self), idle_timeout_secs, internal_rx.clone());
        let mut pending_delete_watchdog = Self::spawn_pending_delete_watchdog(
            Arc::clone(self),
            pending_delete_timeout_ms,
            internal_rx.clone(),
        );
        let cluster_max_users_watcher =
            Self::spawn_cluster_max_users_watcher(Arc::downgrade(self), internal_rx.clone());
        let mut extension_tasks = JoinSet::<()>::new();
        self.extensions
            .spawn_tasks(Arc::clone(self), internal_rx.clone(), &mut extension_tasks)?;
        let remote_channel_cache_observer =
            crate::user_channel_cache::spawn_remote_session_cache_observer(
                self,
                internal_rx.clone(),
            );
        // S2S runs under a supervisor so the identity guard can retire and
        // replace one incarnation without restarting the server: an impostor
        // that fenced this node's id is cleared by minting a higher epoch,
        // which a fresh incarnation does.
        let s2s_task = {
            let manager = Arc::clone(&self.s2s_manager);
            let server = Arc::downgrade(self);
            let clients = Arc::clone(&self.clients);
            let mut shutdown = internal_rx.clone();
            let _ = shutdown.borrow_and_update();
            tokio::spawn(async move {
                loop {
                    let task = manager
                        .clone()
                        .spawn_runtime_task(server.clone(), shutdown.clone());
                    task.join().await;
                    let Some(request) = manager.take_reincarnation_request() else {
                        break;
                    };
                    if shutdown.has_changed().unwrap_or(true) {
                        // The server itself is stopping; do not come back up.
                        break;
                    }
                    let purged = clients.remove_all_remote_origins().await;
                    let epoch =
                        shitspeak_s2s::overlay::reserve_boot_epoch_floor(request.floor_epoch);
                    tracing::info!(
                        floor_epoch = request.floor_epoch,
                        new_epoch = epoch,
                        purged_remote_origins = purged,
                        "re-incarnating S2S above the impostor's boot epoch"
                    );
                }
            })
        };
        let metrics_source: Arc<dyn crate::observability::S2sMetricsSource> =
            Arc::new(crate::observability::ServerMetricsSource::new(
                self.s2s_manager.clone(),
                self.clients.clone(),
                self.channels.clone(),
                Arc::downgrade(self),
            ));
        let observability_metrics_task = {
            let metrics = self.read_config().observability.metrics.clone();
            if metrics.enabled {
                metrics.listen.and_then(|listen| {
                    match crate::observability::spawn_metrics_server(
                        listen,
                        metrics.path.clone(),
                        metrics_source.clone(),
                        internal_rx.clone(),
                    ) {
                        Ok(task) => Some(task),
                        Err(error) => {
                            tracing::warn!(
                                %listen,
                                %error,
                                "observability metrics HTTP server startup failed"
                            );
                            None
                        }
                    }
                })
            } else {
                None
            }
        };
        let observability_remote_write_task = {
            let config = self
                .read_config()
                .observability
                .metrics
                .remote_write
                .clone();
            crate::observability::spawn_remote_write(config, metrics_source, internal_rx.clone())
        };

        // Public server registration (periodic HTTP POST to registry).
        // This task is optional and may exit early when registration is disabled;
        // it must never terminate the main server loop.
        let register_task =
            crate::register::spawn_register_task(Arc::clone(self), internal_rx.clone());
        let translation_sync_task = crate::localization::sync::spawn_translation_sync(
            Arc::downgrade(self),
            internal_rx.clone(),
        );
        let channel_name_sync_task = crate::localization::channel_names::spawn_channel_name_sync(
            Arc::downgrade(self),
            internal_rx.clone(),
        );

        // Wait for any task to finish (error) or for the caller to request
        // shutdown by sending on the shared watch channel.
        tokio::select! {
            result = &mut udp_process => { let _ = result; }
            result = &mut idle_reaper => { let _ = result; }
            result = &mut pending_delete_watchdog => { let _ = result; }
            result = extension_tasks.join_next(), if !extension_tasks.is_empty() => { let _ = result; }
            _ = shutdown_rx.changed() => {
                tracing::info!("Shutdown signal received.");
            }
        }

        // Ensure every spawned runtime task observes shutdown before joining.
        let _ = internal_tx.send(());

        let _ = udp_process.await;
        let _ = idle_reaper.await;
        let _ = pending_delete_watchdog.await;
        let _ = cluster_max_users_watcher.await;
        while extension_tasks.join_next().await.is_some() {}
        let _ = remote_channel_cache_observer.await;
        let _ = s2s_task.await;
        if let Some(task) = observability_metrics_task {
            let _ = task.await;
        }
        if let Some(task) = observability_remote_write_task {
            let _ = task.await;
        }
        let _ = register_task.await;
        let _ = translation_sync_task.await;
        let _ = channel_name_sync_task.await;

        Ok(())
    }

    /// Spawn the UDP drain task: receive packets as fast as possible and
    /// push voice packets into the channel.  Ping packets are handled
    /// directly (responded to immediately).
    fn spawn_udp_drain(
        server: Arc<Box<Self>>,
        socket: Arc<tokio::net::UdpSocket>,
        tx: tokio::sync::mpsc::Sender<UdpPacket>,
        packet_pool: UdpPacketPool,
        voice_enabled: bool,
        ping_enabled: bool,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let voice_task_executor = server.voice_task_executor();
        voice_task_executor.spawn(async move {
            let mut batch = VoiceUdpRecvBatch::new(VOICE_UDP_RECV_BATCH_MAX_DATAGRAMS, MTU);
            let local_addr = socket
                .local_addr()
                .unwrap_or_else(|_| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
            tracing::info!("UDP drain started, listening on {}", local_addr);
            let mut consecutive_errors: u32 = 0;
            loop {
                let received = tokio::select! {
                    result = recv_voice_udp_batch(&socket, &mut batch) => match result {
                        Ok(n) => {
                            consecutive_errors = 0;
                            n
                        }
                        Err(e) => {
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            if let Some(suppressed) = UDP_RECV_ERROR_LOG.admit() {
                                tracing::warn!(suppressed, "UDP recv error: {e}");
                            }
                            if consecutive_errors >= UDP_RECV_ERROR_BACKOFF_AFTER {
                                tokio::time::sleep(UDP_RECV_ERROR_BACKOFF).await;
                            }
                            continue;
                        }
                    },
                    _ = shutdown.changed() => break,
                };
                crate::voice::metrics::record_udp_recv_batch(received);

                for datagram in batch.iter().take(received) {
                    if shutdown.has_changed().unwrap_or(true) {
                        break;
                    }
                    Self::handle_udp_drain_datagram(
                        &server,
                        &socket,
                        &tx,
                        &packet_pool,
                        local_addr,
                        datagram.payload(),
                        datagram.src_addr(),
                        datagram.dst_ip(),
                        voice_enabled,
                        ping_enabled,
                    )
                    .await;
                }
            }
            tracing::info!("UDP drain stopped");
        })
    }

    async fn handle_udp_drain_datagram(
        server: &Arc<Box<Self>>,
        socket: &Arc<tokio::net::UdpSocket>,
        tx: &tokio::sync::mpsc::Sender<UdpPacket>,
        packet_pool: &UdpPacketPool,
        local_addr: std::net::SocketAddr,
        packet: &[u8],
        src_addr: std::net::SocketAddr,
        dst_ip: Option<std::net::IpAddr>,
        voice_enabled: bool,
        ping_enabled: bool,
    ) {
        if packet.len() <= 1 {
            // Empty packages or packages consisting only of the header byte are invalid.
            crate::voice::metrics::record_udp_drain_drop(
                crate::voice::metrics::UdpDrainDropReason::PacketTooShort,
            );
            return;
        }

        tracing::trace!("UDP received {} bytes from {}", packet.len(), src_addr);

        if ping_enabled {
            match crate::voice::ping::PingRequest::decode(packet) {
                Ok(ping) => {
                    tracing::trace!(
                        "UDP ping from {}: timestamp={}, format={}",
                        src_addr,
                        ping.timestamp,
                        ping.format
                    );
                    // Per-source-IP rate limit on the unauthenticated ping
                    // reflector so it cannot be used as a spoofable
                    // amplification/flood target. The budget is generous
                    // enough for real server-browser traffic, including
                    // deployments where several Mumble instances share one IP
                    // (each instance keeps its own limiter).
                    if !server.udp_ping_rate_limiter().try_acquire(&src_addr.ip()) {
                        tracing::trace!("UDP ping rate limit exceeded for {}", src_addr);
                        return;
                    }
                    let status_server_id =
                        server.udp_ping_status_server_id_for_port(local_addr.port());
                    let reply =
                        match Self::build_ping_response(server, &ping, &status_server_id).await {
                            Ok(r) => r,
                            Err(e) => {
                                if let Some(suppressed) = UDP_PING_ERROR_LOG.admit() {
                                    tracing::warn!(
                                        suppressed,
                                        "Failed to build UDP ping response for {}: {e}",
                                        src_addr
                                    );
                                }
                                return;
                            }
                        };
                    // Answer from the address that was pinged. Clients key
                    // their per-address ping state on the reply's source, so a
                    // reply from another local address of this host is
                    // misattributed.
                    match send_reply_from(socket, &reply, src_addr, dst_ip).await {
                        Ok(sent) => {
                            tracing::trace!("UDP ping reply sent to {}: {} bytes", src_addr, sent)
                        }
                        Err(e) => {
                            if let Some(suppressed) = UDP_PING_ERROR_LOG.admit() {
                                tracing::warn!(
                                    suppressed,
                                    "UDP ping reply failed to {}: {e}",
                                    src_addr
                                );
                            }
                        }
                    }
                    return;
                }
                Err(crate::voice::codec::DecodeError::NotPing) => {
                    // Not a ping packet, continue with normal processing.
                }
                Err(e) => {
                    crate::voice::metrics::record_udp_drain_drop(
                        crate::voice::metrics::UdpDrainDropReason::PingDecodeFailed,
                    );
                    tracing::trace!("UDP packet decode failed from {}: {e}", src_addr);
                    return;
                }
            }
        }

        if voice_enabled {
            let Some(packet) = packet_pool.copy_packet(packet) else {
                crate::voice::metrics::record_udp_drain_drop(
                    crate::voice::metrics::UdpDrainDropReason::PacketTooLarge,
                );
                tracing::trace!(
                    len = packet.len(),
                    mtu = MTU,
                    "UDP packet exceeds pooled buffer size"
                );
                return;
            };
            let capacity = tx.max_capacity();
            let depth = capacity.saturating_sub(tx.capacity());
            crate::voice::metrics::record_queue_status(
                crate::voice::metrics::VoiceQueueKind::UdpProcessing,
                depth,
                capacity,
            );
            match tx.try_send(UdpPacket::new(packet, src_addr, local_addr, dst_ip)) {
                Ok(()) => {
                    crate::voice::metrics::record_queue_enqueue(
                        crate::voice::metrics::VoiceQueueKind::UdpProcessing,
                        crate::voice::metrics::VoiceQueueEnqueueResult::Accepted,
                    );
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    crate::voice::metrics::record_queue_enqueue(
                        crate::voice::metrics::VoiceQueueKind::UdpProcessing,
                        crate::voice::metrics::VoiceQueueEnqueueResult::Full,
                    );
                    crate::voice::metrics::record_udp_drain_drop(
                        crate::voice::metrics::UdpDrainDropReason::ProcessingQueueFull,
                    );
                    if let Some(suppressed) = UDP_PROCESSING_FULL_LOG.admit() {
                        tracing::warn!(
                            suppressed,
                            "UDP processing channel is full, dropping packet from {}",
                            src_addr
                        );
                    }
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    crate::voice::metrics::record_queue_enqueue(
                        crate::voice::metrics::VoiceQueueKind::UdpProcessing,
                        crate::voice::metrics::VoiceQueueEnqueueResult::Closed,
                    );
                    crate::voice::metrics::record_udp_drain_drop(
                        crate::voice::metrics::UdpDrainDropReason::ProcessingQueueClosed,
                    );
                    tracing::warn!("UDP processing channel closed for {}", src_addr);
                }
            }
        } else {
            crate::voice::metrics::record_udp_drain_drop(
                crate::voice::metrics::UdpDrainDropReason::VoiceDisabled,
            );
        }
    }

    /// Spawn the UDP processing task: decrypt, parse, and route voice
    /// packets from the channel.  Ping packets are handled directly.
    fn spawn_udp_process(
        server: Arc<Box<Self>>,
        mut rx: tokio::sync::mpsc::Receiver<UdpPacket>,
        _ping_enabled: bool,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let voice_task_executor = server.voice_task_executor();
        voice_task_executor.spawn(async move {
            loop {
                let udp_packet = tokio::select! {
                    msg = rx.recv() => match msg {
                        Some(m) => m,
                        None => break,
                    },
                    _ = shutdown.changed() => break,
                };
                let packet_age = udp_packet.enqueue_age();
                crate::voice::metrics::record_packet_age(
                    crate::voice::metrics::VoiceAgeStage::UdpPacket,
                    packet_age,
                );
                crate::voice::metrics::record_scheduler_delay(
                    crate::voice::metrics::VoiceSchedulerStage::UdpProcessing,
                    packet_age,
                );
                if packet_age > server.read_config().voice.max_udp_packet_age() {
                    crate::voice::metrics::record_stale_drop(
                        crate::voice::metrics::VoiceAgeStage::UdpPacket,
                    );
                    continue;
                }
                let (packet, src_addr, local_addr, dst_ip) = udp_packet.into_parts();

                // Try address-based match first.  If the cached entry exists but
                // decrypt fails (stale NAT binding, crypt state re-keyed, etc.)
                // the binding is removed and we fall through to IP-based candidate
                // probing so the packet is not silently dropped.
                let mut decrypted_from_match: Option<Bytes> = None;
                let mut matched_via_ip_fallback = false;
                let mut decrypt_scratch = [0u8; MTU];

                let client = {
                    let lookup_started_at = std::time::Instant::now();
                    let address_match = server
                        .clients
                        .get_client_by_udp_endpoint(local_addr, src_addr)
                        .await;
                    crate::voice::metrics::record_pipeline_stage(
                        crate::voice::metrics::VoicePipelinePath::UdpIngress,
                        crate::voice::metrics::VoicePipelineStage::UdpClientLookup,
                        lookup_started_at.elapsed(),
                    );
                    let mut found = None;

                    if let Some(c) = address_match {
                        let decrypt_result: Option<Result<Bytes, _>> = {
                            let mut crypt = c.crypt_state();
                            crypt.as_mut().map(|state| {
                                let mut dec = BytesMut::new();
                                let decrypt_started_at = std::time::Instant::now();
                                let result = state.decrypt(&mut dec, &packet).map(|_| dec.freeze());
                                crate::voice::metrics::record_pipeline_stage(
                                    crate::voice::metrics::VoicePipelinePath::UdpIngress,
                                    crate::voice::metrics::VoicePipelineStage::UdpDecrypt,
                                    decrypt_started_at.elapsed(),
                                );
                                result
                            })
                        };

                        match decrypt_result {
                            Some(Ok(dec)) => {
                                crate::voice::metrics::record_udp_decrypt(
                                    crate::voice::metrics::UdpDecryptPath::Address,
                                    crate::voice::metrics::UdpDecryptResult::Success,
                                );
                                tracing::trace!(
                                    "UDP client matched by address: {} -> session {:?}",
                                    src_addr,
                                    c.get_session_id()
                                );
                                decrypted_from_match = Some(dec);
                                found = Some(c);
                            }
                            Some(Err(e)) => {
                                crate::voice::metrics::record_udp_decrypt(
                                    crate::voice::metrics::UdpDecryptPath::Address,
                                    crate::voice::metrics::UdpDecryptResult::Failure,
                                );
                                tracing::trace!(
                                    "UDP address-match decrypt failed for {:?} from {}: {:?}, removing stale binding",
                                    c.get_session_id(),
                                    src_addr,
                                    e
                                );
                                server
                                    .clients
                                    .unbind_client_udp_endpoint(local_addr, src_addr);
                                request_client_crypt_resync_after_failure(&c, CLIENT_CRYPT_RESYNC_INTERVAL);
                            }
                            None => {
                                crate::voice::metrics::record_udp_decrypt(
                                    crate::voice::metrics::UdpDecryptPath::Address,
                                    crate::voice::metrics::UdpDecryptResult::NoCryptState,
                                );
                                tracing::trace!(
                                    "UDP address-matched client {:?} has no crypt state, removing stale binding",
                                    c.get_session_id()
                                );
                                server
                                    .clients
                                    .unbind_client_udp_endpoint(local_addr, src_addr);
                            }
                        }
                    }

                    if found.is_none() {
                        let lookup_started_at = std::time::Instant::now();
                        let candidates = server.clients.get_clients_by_ip(&src_addr.ip()).await;
                        crate::voice::metrics::record_pipeline_stage(
                            crate::voice::metrics::VoicePipelinePath::UdpIngress,
                            crate::voice::metrics::VoicePipelineStage::UdpClientLookup,
                            lookup_started_at.elapsed(),
                        );
                        crate::voice::metrics::record_udp_ip_fallback(candidates.len());
                        let mut matched = None;
                        for c in &candidates {
                            let decrypted = {
                                let mut crypt = c.crypt_state();
                                match crypt.as_mut() {
                                    Some(state) => {
                                        let decrypt_started_at = std::time::Instant::now();
                                        let decrypt_result =
                                            state.decrypt_into(&mut decrypt_scratch, &packet);
                                        crate::voice::metrics::record_pipeline_stage(
                                            crate::voice::metrics::VoicePipelinePath::UdpIngress,
                                            crate::voice::metrics::VoicePipelineStage::UdpDecrypt,
                                            decrypt_started_at.elapsed(),
                                        );
                                        match decrypt_result {
                                            Ok(plain_len) => {
                                                crate::voice::metrics::record_udp_decrypt(
                                                    crate::voice::metrics::UdpDecryptPath::IpFallback,
                                                    crate::voice::metrics::UdpDecryptResult::Success,
                                                );
                                                tracing::trace!(
                                                    "UDP packet from {} successfully decrypted with client {:?} during IP fallback",
                                                    src_addr,
                                                    c.get_session_id()
                                                );
                                                Some(Bytes::copy_from_slice(
                                                    &decrypt_scratch[..plain_len],
                                                ))
                                            }
                                            Err(e) => {
                                                crate::voice::metrics::record_udp_decrypt(
                                                    crate::voice::metrics::UdpDecryptPath::IpFallback,
                                                    crate::voice::metrics::UdpDecryptResult::Failure,
                                                );
                                                tracing::trace!(
                                                    "UDP packet from {} failed to decrypt with client {:?} during IP fallback: {:?}",
                                                    src_addr,
                                                    c.get_session_id(),
                                                    e
                                                );
                                                None
                                            }
                                        }
                                    }
                                    None => {
                                        crate::voice::metrics::record_udp_decrypt(
                                            crate::voice::metrics::UdpDecryptPath::IpFallback,
                                            crate::voice::metrics::UdpDecryptResult::NoCryptState,
                                        );
                                        tracing::trace!(
                                            "UDP client {:?} has no crypt state yet, skipping for IP fallback",
                                            c.get_session_id()
                                        );
                                        None
                                    }
                                }
                            };
                            if decrypted.is_none() {
                                request_client_crypt_resync_after_failure(c, CLIENT_CRYPT_RESYNC_INTERVAL);
                            }
                            if let Some(decrypted) = decrypted {
                                matched = Some(c.clone());
                                decrypted_from_match = Some(decrypted);
                                matched_via_ip_fallback = true;
                                break;
                            }
                        }

                        tracing::trace!(
                            "UDP client {} matched by IP fallback: candidates={}, matched={:?}",
                            src_addr,
                            candidates.len(),
                            matched.as_ref().map(|c| c.get_session_id()),
                        );
                        found = matched;
                    }

                    found
                };

                let Some(client) = client else { continue };

                client.record_udp_packet(packet.len()).await;
                client.touch_activity();

                // A valid encrypted UDP packet indicates UDP path is working.
                client.set_prefer_tcp_tunnel(false);

                if matched_via_ip_fallback {
                    tracing::trace!(
                        "Binding UDP address {} to client {:?} after successful IP fallback match",
                        src_addr,
                        client.get_session_id()
                    );

                    server
                        .clients
                        .bind_client_udp_endpoint_in_server(
                            &client.server_id(),
                            client.get_session_id(),
                            Some(local_addr),
                            src_addr,
                        )
                        .await;
                }

                // Voice goes back from the address this datagram arrived at: a
                // client's UDP socket is connected to the address it dialled
                // and drops datagrams from any other local address.
                client.note_udp_local_ip(dst_ip);

                // Packet was already decrypted during client matching.
                let Some(decrypted) = decrypted_from_match else {
                    continue;
                };

                // After decryption, check if this is a ping or audio packet.
                let decode_started_at = std::time::Instant::now();
                let decoded_packet = crate::voice::codec::IncomingUdpPacket::decode_owned(
                    decrypted,
                    Some(client.get_session_id()),
                );
                crate::voice::metrics::record_pipeline_stage(
                    crate::voice::metrics::VoicePipelinePath::UdpIngress,
                    crate::voice::metrics::VoicePipelineStage::UdpPacketDecode,
                    decode_started_at.elapsed(),
                );
                match decoded_packet {
                    Ok(crate::voice::codec::IncomingUdpPacket::Ping(ping)) => {
                        tracing::trace!(
                            "UDP ping from {}: timestamp={}, format={}",
                            src_addr,
                            ping.timestamp,
                            ping.format
                        );
                        let cleartext = match ping.encode_authenticated_echo() {
                            Ok(reply) => reply,
                            Err(e) => {
                                tracing::warn!(
                                    "Failed to encode authenticated UDP ping response for {}: {e}",
                                    src_addr
                                );
                                continue;
                            }
                        };
                        let encrypted = {
                            let Some(state) = client.crypt_encryptor() else {
                                tracing::warn!(
                                    "no crypt state available for authenticated UDP ping reply to {}",
                                    src_addr
                                );
                                continue;
                            };
                            let mut encrypted = vec![0u8; cleartext.len() + state.overhead()];
                            if let Err(e) = state.encrypt(&mut encrypted, &cleartext) {
                                tracing::warn!(
                                    "Failed to encrypt authenticated UDP ping response for {}: {:?}",
                                    src_addr,
                                    e
                                );
                                continue;
                            }
                            encrypted
                        };
                        let socket = server
                            .udp_socket_for_local_addr(local_addr)
                            .or_else(|| server.default_udp_socket());
                        let Some(socket) = socket else {
                            tracing::warn!("no UDP socket available for ping reply");
                            continue;
                        };
                        match send_reply_from(&socket, &encrypted, src_addr, dst_ip).await {
                            Ok(sent) => tracing::trace!(
                                "authenticated UDP ping reply sent to {}: {} bytes",
                                src_addr,
                                sent
                            ),
                            Err(e) => {
                            if let Some(suppressed) = UDP_PING_ERROR_LOG.admit() {
                                tracing::warn!(
                                    suppressed,
                                    "UDP ping reply failed to {}: {e}",
                                    src_addr
                                );
                            }
                        }
                        }
                        continue;
                    }
                    Ok(crate::voice::codec::IncomingUdpPacket::Audio(decoded_audio)) => {
                        if !client.is_authenticated() || !client.is_published() {
                            tracing::trace!(
                                "UDP audio packet from {} matched inactive client {:?}; dropping",
                                src_addr,
                                client.get_session_id()
                            );
                            continue;
                        }
                        crate::voice::metrics::record_ingress(
                            crate::voice::metrics::VoiceIngressTransport::Udp,
                            packet.len(),
                        );
                        crate::voice::metrics::record_native_ingress_event(
                            crate::voice::metrics::VoiceIngressTransport::Udp,
                            matches!(
                                &decoded_audio.audio_payload,
                                crate::voice::codec::AudioPayload::Opus(payload)
                                    if payload.is_terminator
                            ),
                        );
                        tracing::trace!(
                            "UDP audio packet from {}: sender_session={:?}, frame_number={}, format={:?}, payload_len={}",
                            src_addr,
                            decoded_audio.sender_session,
                            decoded_audio.frame_number,
                            decoded_audio.format,
                            decoded_audio.audio_payload.len()
                        );
                        if matches!(client.push_voice_routing(decoded_audio), crate::client::voice_ingress::VoiceIngressAdmission::ProtocolViolation) {
                            client.request_disconnect();
                        }
                    }
                    Err(e) => {
                        tracing::trace!("UDP packet decode failed from {}: {e}", src_addr);
                        continue;
                    }
                }
            }
        })
    }

    fn udp_socket_for_local_addr(
        &self,
        local_addr: SocketAddr,
    ) -> Option<Arc<tokio::net::UdpSocket>> {
        self.entrypoints
            .read()
            .udp_socket_by_port
            .get(&local_addr.port())
            .cloned()
    }

    pub fn udp_socket_for_client_addr(
        &self,
        local_addr: SocketAddr,
    ) -> Option<Arc<tokio::net::UdpSocket>> {
        self.udp_socket_for_local_addr(local_addr)
            .or_else(|| self.default_udp_socket())
    }

    pub fn udp_socket_for_client(&self, client: &Client) -> Option<Arc<tokio::net::UdpSocket>> {
        self.udp_socket_for_client_addr(client.get_local_address())
    }

    pub(crate) fn udp_local_addr_for_client_addr(
        &self,
        local_addr: SocketAddr,
    ) -> Option<SocketAddr> {
        let entrypoints = self.entrypoints.read();
        let client_port = local_addr.port();
        let port = if entrypoints.udp_socket_by_port.contains_key(&client_port) {
            client_port
        } else {
            entrypoints.default_port
        };
        entrypoints.cached_udp_local_addr(port)
    }

    pub(crate) fn udp_local_addr_for_client(&self, client: &Client) -> Option<SocketAddr> {
        self.udp_local_addr_for_client_addr(client.get_local_address())
    }

    fn default_udp_socket(&self) -> Option<Arc<tokio::net::UdpSocket>> {
        self.entrypoints.read().udp_sockets.first().cloned()
    }

    /// Spawn the TCP accept loop for one listener.
    fn spawn_tcp_accept(
        server: Arc<Box<Self>>,
        listener: Arc<tokio::net::TcpListener>,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let local_addr = listener
                .local_addr()
                .unwrap_or_else(|_| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
            tracing::info!("TCP accept started, listening on {}", local_addr);
            loop {
                let (tcp_stream, remote_addr) = tokio::select! {
                    result = listener.accept() => match result {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!("TCP accept error: {e}");
                            continue;
                        }
                    },
                    _ = shutdown.changed() => break,
                };
                let conn_server = Arc::clone(&server);
                let provisional_server_id =
                    conn_server.provisional_server_id_for_port(local_addr.port());
                tokio::spawn(async move {
                    let _ = conn_server
                        .handle_incoming_connection(tcp_stream, remote_addr, provisional_server_id)
                        .await;
                });
            }
            tracing::info!("TCP accept stopped for {}", local_addr);
        })
    }

    fn provisional_server_id_for_port(&self, port: u16) -> String {
        self.entrypoints
            .read()
            .server_id_by_port
            .get(&port)
            .cloned()
            .unwrap_or_else(default_server_id)
    }

    fn udp_ping_status_server_id_for_port(&self, port: u16) -> String {
        self.entrypoints
            .read()
            .udp_ping_status_server_id_by_port
            .get(&port)
            .cloned()
            .unwrap_or_else(default_server_id)
    }

    fn spawn_entrypoint_tasks_for_existing_bindings(
        self: &Arc<Box<Self>>,
        udp_in: &tokio::sync::mpsc::Sender<UdpPacket>,
        udp_packet_pool: &UdpPacketPool,
        shutdown: &tokio::sync::watch::Receiver<()>,
    ) {
        let (listeners, sockets) = {
            let entrypoints = self.entrypoints.read();
            (
                entrypoints.tcp_listeners.clone(),
                entrypoints.udp_sockets.clone(),
            )
        };

        for entrypoint in listeners {
            Self::spawn_tcp_accept(Arc::clone(self), entrypoint.listener, shutdown.clone());
        }
        for socket in sockets {
            Self::spawn_udp_drain(
                Arc::clone(self),
                socket,
                udp_in.clone(),
                udp_packet_pool.clone(),
                self.read_config().udp_voice_enabled,
                self.read_config().udp_ping_enabled,
                shutdown.clone(),
            );
        }
    }

    fn spawn_entrypoint_tasks_for_new_binding(
        self: &Arc<Box<Self>>,
        listener: Arc<tokio::net::TcpListener>,
        udp_socket: Arc<tokio::net::UdpSocket>,
    ) {
        let Some(runtime) = self.entrypoint_runtime.lock().clone() else {
            return;
        };

        Self::spawn_tcp_accept(Arc::clone(self), listener, runtime.shutdown.clone());
        Self::spawn_udp_drain(
            Arc::clone(self),
            udp_socket,
            runtime.udp_in,
            runtime.udp_packet_pool,
            runtime.udp_voice_enabled,
            runtime.udp_ping_enabled,
            runtime.shutdown,
        );
    }

    async fn apply_entrypoint_config(
        self: &Arc<Box<Self>>,
        new_config: &Config,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _reload_guard = self.entrypoint_reload_lock.lock().await;
        let (server_id_by_sni, listen_specs) = entrypoint_config_routes(new_config)?;
        let default_port = self.entrypoints.read().default_port;

        let mut new_bindings = Vec::new();
        let mut udp_ping_status_updates = Vec::new();
        for spec in listen_specs {
            let EntrypointListenSpec {
                address,
                server_id,
                udp_ping_status_server_id,
            } = spec;
            if address.port() == default_port {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "server entrypoint for {server_id} reuses the default TCP/UDP port {default_port}"
                    ),
                )
                .into());
            }

            if address.port() != 0 {
                let existing = self
                    .entrypoints
                    .read()
                    .server_id_by_port
                    .get(&address.port())
                    .cloned();
                if let Some(existing) = existing {
                    if existing != server_id {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "TCP/UDP port {} is already mapped to {}, cannot remap to {} during hot reload",
                                address.port(),
                                existing,
                                server_id
                            ),
                        )
                        .into());
                    }
                    udp_ping_status_updates.push((address.port(), udp_ping_status_server_id));
                    continue;
                }
            }

            let (listener, udp_socket) =
                bind_entrypoint_socket_pair(address, self.voice_task_executor.handle()).await?;
            let local_addr = listener.local_addr()?;
            let port = local_addr.port();
            if port == default_port {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "server entrypoint for {server_id} reuses the default TCP/UDP port {port}"
                    ),
                )
                .into());
            }

            {
                let entrypoints = self.entrypoints.read();
                if let Some(existing) = entrypoints.server_id_by_port.get(&port) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "TCP/UDP port {port} is already mapped to {existing}, cannot map to {server_id} during hot reload"
                        ),
                    )
                    .into());
                }
            }

            new_bindings.push((
                server_id,
                udp_ping_status_server_id,
                Arc::new(listener),
                udp_socket,
                local_addr,
                port,
            ));
        }

        {
            let mut entrypoints = self.entrypoints.write();
            entrypoints.server_id_by_sni = server_id_by_sni;
            for (port, udp_ping_status_server_id) in udp_ping_status_updates {
                entrypoints
                    .udp_ping_status_server_id_by_port
                    .insert(port, udp_ping_status_server_id);
            }
            for (server_id, udp_ping_status_server_id, listener, udp_socket, local_addr, port) in
                &new_bindings
            {
                entrypoints
                    .server_id_by_port
                    .insert(*port, server_id.clone());
                entrypoints
                    .udp_ping_status_server_id_by_port
                    .insert(*port, udp_ping_status_server_id.clone());
                entrypoints
                    .udp_socket_by_port
                    .insert(*port, Arc::clone(udp_socket));
                entrypoints.cache_udp_local_addr(*local_addr);
                entrypoints.udp_sockets.push(Arc::clone(udp_socket));
                entrypoints.tcp_listeners.push(ServerTcpListener {
                    listener: Arc::clone(listener),
                });
            }
        }

        self.tcp_packet_collector
            .register_listener_addresses(new_bindings.iter().map(|binding| binding.4));

        for (server_id, _udp_ping_status_server_id, listener, udp_socket, _local_addr, port) in
            new_bindings
        {
            tracing::info!(
                "config reload: added client entrypoint {} for server_id {}",
                port,
                server_id
            );
            self.spawn_entrypoint_tasks_for_new_binding(listener, udp_socket);
        }

        Ok(())
    }

    /// Re-broadcast `ServerConfig.max_users` whenever the cluster-wide total
    /// changes. Membership events give prompt reaction to joins and leaves;
    /// the periodic poll also catches peers whose advertised `max_users`
    /// changes through LSA refresh without a membership transition.
    fn spawn_cluster_max_users_watcher(
        server: std::sync::Weak<Box<Self>>,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut poll = tokio::time::interval(CLUSTER_MAX_USERS_POLL_INTERVAL);
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut membership: Option<
                broadcast::Receiver<shitspeak_s2s::overlay::MembershipEvent>,
            > = None;
            loop {
                {
                    let Some(server) = server.upgrade() else {
                        break;
                    };
                    if membership.is_none() {
                        membership = server
                            .s2s_manager
                            .overlay()
                            .map(|overlay| overlay.subscribe_membership());
                    }
                    server.push_server_config_delta(None, None).await;
                }
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = poll.tick() => {}
                    event = async {
                        match membership.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if matches!(event, Err(broadcast::error::RecvError::Closed)) {
                            membership = None;
                        }
                    }
                }
            }
        })
    }

    /// Cluster-wide `max_users`: the sum over this node and every alive,
    /// reachable peer, or this node's configured value when S2S is not
    /// running.
    pub fn cluster_max_users(&self) -> u64 {
        self.s2s_manager
            .cluster_max_users()
            .filter(|max_users| *max_users > 0)
            .unwrap_or_else(|| self.read_config().max_users)
    }

    /// `ServerConfig.max_users` for a newly authenticated client: always the
    /// cluster-wide value, independent of `udp_ping_user_count_scope`.
    pub fn server_config_max_users(&self) -> u32 {
        clamp_max_users(self.advertised_cluster_max_users.load(Ordering::Relaxed))
    }

    /// Push a `ServerConfig` delta to authenticated clients. `max_users` is
    /// included only when the cluster-wide value differs from the one last
    /// advertised; the other fields are forwarded as given.
    async fn push_server_config_delta(
        &self,
        max_bandwidth: Option<u32>,
        recording_allowed: Option<bool>,
    ) {
        let _push = self.server_config_push_lock.lock().await;
        let current = self.cluster_max_users();
        let previous = self
            .advertised_cluster_max_users
            .swap(current, Ordering::Relaxed);
        let max_users = (previous != current).then(|| {
            tracing::info!(
                previous,
                current,
                "cluster max_users changed; re-broadcasting ServerConfig"
            );
            clamp_max_users(current)
        });
        if max_bandwidth.is_none() && max_users.is_none() && recording_allowed.is_none() {
            return;
        }
        self.push_server_config_update(max_bandwidth, max_users, recording_allowed)
            .await;
    }

    /// Spawn a periodic task that disconnects authenticated local clients who
    /// haven't sent a ping within `timeout_secs`.
    fn spawn_idle_reaper(
        server: Arc<Box<Self>>,
        timeout_secs: u64,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let interval = std::time::Duration::from_secs((timeout_secs / 2).max(1));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = shutdown.changed() => break,
                }

                server
                    .reap_expired_authentication_and_disconnect_idle_local_clients(
                        chrono::Utc::now(),
                        timeout_secs,
                    )
                    .await;
            }
        })
    }

    async fn reap_expired_authentication_and_disconnect_idle_local_clients(
        self: &Arc<Box<Self>>,
        now: chrono::DateTime<chrono::Utc>,
        timeout_secs: u64,
    ) {
        let timeout = chrono::Duration::seconds(timeout_secs as i64);
        let clients = self.clients.get_local_clients().await;
        let mut reauth_budget = self
            .auth_finalization_queue
            .concurrency_limit()
            .unwrap_or(usize::MAX);

        for client in &clients {
            if let Some(action) = client.take_expired_authentication(now, reauth_budget > 0) {
                match action {
                    ExpiredAuthenticationAction::Reauthenticate { auth_session_id } => {
                        reauth_budget = reauth_budget.saturating_sub(1);
                        let server = Arc::clone(self);
                        let client = Arc::clone(client);
                        tokio::spawn(async move {
                            server
                                .reauthenticate_expired_local_client(client, auth_session_id)
                                .await;
                        });
                    }
                    ExpiredAuthenticationAction::Kick => {
                        self.disconnect_local_client(client, "authentication expired")
                            .await;
                    }
                    ExpiredAuthenticationAction::Deregister => {
                        self.deregister_expired_local_client(client).await;
                    }
                }
            }

            if !client.is_authenticated() {
                continue;
            }
            let last_ping = client.get_last_ping().await;
            if now - last_ping > timeout {
                tracing::info!(
                    "Disconnecting idle local client {:?} (last ping: {}, timeout: {}s)",
                    client.get_session_id(),
                    last_ping,
                    timeout_secs,
                );
                self.disconnect_local_client(client, "idle timeout").await;
            }
        }
    }

    async fn reauthenticate_expired_local_client(
        self: &Arc<Box<Self>>,
        client: Arc<Box<Client>>,
        previous_auth_session_id: Option<String>,
    ) {
        if !self.client_instance_is_current(&client).await {
            return;
        }
        let credential = {
            let extended = client.user_info_extended().await;
            extended.get_credential().clone()
        };
        let Some(credential) = credential else {
            self.disconnect_local_client(&client, "reauthentication credential unavailable")
                .await;
            return;
        };

        let auxiliary_data =
            self.authentication_auxiliary_data(&client, previous_auth_session_id.clone());
        let permit = self.auth_finalization_queue.acquire_silent().await;
        if !self.client_instance_is_current(&client).await {
            return;
        }
        let timeout =
            std::time::Duration::from_millis(self.read_config().authenticate_timeout_ms.max(1));
        let result = tokio::time::timeout(
            timeout,
            self.authenticate_client_with_delegation(
                permit.authenticator(),
                &credential.username,
                credential.password.as_deref(),
                &auxiliary_data,
            ),
        )
        .await;
        drop(permit);

        tracing::info!(
            username = %credential.username,
            result = ?result,
            "authenticator returned reauthentication result"
        );

        if let Ok(Err(rejection)) = &result
            && let Some(message) = rejection.message()
        {
            let notice = crate::messages::Message::TextMessage(
                crate::messages::encoder::TextMessage {
                    actor: None,
                    session: vec![u32::from(client.get_session_id())],
                    channel_id: Vec::new(),
                    tree_id: Vec::new(),
                    message: message.to_owned(),
                }
                .into(),
            );
            if let Err(error) = client.write_proto_message_direct(&notice).await {
                tracing::warn!(%error, "failed to send reauthentication retry message");
            }
        }

        let result = match result {
            Ok(Ok(result)) => result,
            Ok(Err(rejection))
                if matches!(
                    rejection.kind(),
                    shitspeak_auth::AuthenticationRejectionKind::RetryLater
                        | shitspeak_auth::AuthenticationRejectionKind::NetworkError
                ) =>
            {
                tracing::info!(
                    session = ?client.get_session_id(),
                    "deferring expired-client reauthentication after transient authentication failure"
                );
                client.defer_reauthentication();
                return;
            }
            Err(_) => {
                client.defer_reauthentication();
                return;
            }
            Ok(Err(rejection)) => {
                self.disconnect_local_client(
                    &client,
                    rejection.reason().unwrap_or("reauthentication rejected"),
                )
                .await;
                return;
            }
        };
        let mut result = result;

        let previous_max_bandwidth = client.max_bandwidth(self.get_max_bandwidth());

        result.virtual_server_id =
            shitspeak_auth::normalize_virtual_server_id(result.virtual_server_id);

        if !self.client_instance_is_current(&client).await {
            return;
        }
        if !self.authentication_result_has_required_group(&result) {
            self.disconnect_local_client(&client, "reauthentication lost required group")
                .await;
            return;
        }

        let AuthenticateResult {
            user_id,
            fqdn,
            display_name,
            groups,
            is_superuser,
            privileges,
            virtual_server_id,
            language,
            max_bandwidth,
            texture_url: _,
            comment_url: _,
            auth_session_id,
            authenticated_until,
            authentication_expiry_action,
            ..
        } = result;
        if user_id == Some(u32::MAX) {
            self.disconnect_local_client(&client, "reauthentication returned reserved user id")
                .await;
            return;
        }
        if auth_session_id != previous_auth_session_id {
            self.disconnect_local_client(&client, "reauthentication changed auth session id")
                .await;
            return;
        }
        if client.is_registered() && user_id.is_none() {
            self.disconnect_local_client(&client, "reauthentication removed registered user id")
                .await;
            return;
        }
        let groups: HashSet<String> = groups.into_iter().collect();

        if virtual_server_id
            .as_deref()
            .is_some_and(|server_id| server_id != client.server_id())
        {
            self.disconnect_local_client(&client, "reauthentication changed virtual server id")
                .await;
            return;
        }

        let language_changed = self.apply_client_language(&client, language);
        client.set_max_bandwidth(max_bandwidth);
        client.set_voice_bandwidth_limit(max_bandwidth.unwrap_or(self.get_max_bandwidth()));
        let root_permissions = crate::client::acl::compute_permissions_for_client_with_identity(
            self,
            &client,
            0,
            user_id,
            groups.clone(),
            is_superuser,
        )
        .await;
        if !root_permissions.contains(shitspeak_state::ACLPermissions::Traverse) {
            self.disconnect_local_client(&client, "reauthentication lost root traverse")
                .await;
            return;
        }
        let current_channel_id = client.get_current_channel_id();
        let current_permissions = crate::client::acl::compute_permissions_for_client_with_identity(
            self,
            &client,
            current_channel_id,
            user_id,
            groups.clone(),
            is_superuser,
        )
        .await;
        let target_channel_id =
            if current_permissions.contains(shitspeak_state::ACLPermissions::Traverse) {
                current_channel_id
            } else {
                crate::user_channel_cache::existing_default_channel(self, &client.server_id()).await
            };
        let target_permissions = if target_channel_id == current_channel_id {
            current_permissions
        } else {
            crate::client::acl::compute_permissions_for_client_with_identity_and_home_channel(
                self,
                &client,
                target_channel_id,
                target_channel_id,
                user_id,
                groups.clone(),
                is_superuser,
            )
            .await
        };
        if !self.client_instance_is_current(&client).await {
            return;
        }
        let was_invisible = client.is_invisible();
        let invisible = privileges.contains(shitspeak_core::Privilege::Invisible);
        if was_invisible && !invisible {
            if !self
                .clients
                .try_reserve_authenticated_client_in_server(
                    &client.server_id(),
                    client.get_session_id(),
                    self.get_max_users(),
                )
                .await
            {
                self.disconnect_local_client(&client, "reauthentication server full")
                    .await;
                return;
            }
        } else if !was_invisible && invisible {
            self.clients
                .release_authenticated_client_reservation_in_server(
                    &client.server_id(),
                    client.get_session_id(),
                )
                .await;
        }
        if let (Some(user_id), Some(fqdn)) =
            (user_id, fqdn.as_deref().filter(|fqdn| !fqdn.is_empty()))
        {
            let legacy_key = user_id.to_string();
            if let Err(error) = self
                .get_user_channel_cache()
                .migrate_key(&legacy_key, fqdn)
                .await
            {
                tracing::warn!(
                    error = %error,
                    legacy_key,
                    fqdn,
                    "failed to migrate user channel cache identity during reauthentication"
                );
            }
        }
        let could_hide_self = client.can_hide_self();
        let saw_translated_names = client.sees_translated_channel_names();
        {
            let mut state = client.write_global_state(&self.clients);
            state.set_user_id(user_id);
            state.set_fqdn(fqdn);
            state.set_display_name(display_name);
            state.set_groups(groups);
            state.set_superuser(is_superuser);
            state.set_privileges(privileges);
            state.set_current_channel_id(target_channel_id);
            state
                .set_suppress(!target_permissions.contains(shitspeak_state::ACLPermissions::Speak));
        }
        if language_changed {
            // The authenticator chose a different language: re-send what the
            // client already holds in the old one.
            self.refresh_client_language(&client).await;
        } else {
            if saw_translated_names != client.sees_translated_channel_names() {
                // The authenticator granted or revoked
                // `no_channel_name_translation`: re-send every name so the
                // client switches between the translations and the raw names.
                self.refresh_client_channel_names(&client);
            }
            if could_hide_self != client.can_hide_self() {
                crate::toggle_superuser_visibility::refresh_context_menu(self, &client).await;
            }
        }

        client.set_authentication_expiry(
            auth_session_id,
            authenticated_until,
            authentication_expiry_action,
        );
        let max_bandwidth = client.max_bandwidth(self.get_max_bandwidth());
        if max_bandwidth != previous_max_bandwidth {
            self.send_max_bandwidth_update(&client, max_bandwidth).await;
        }
        tracing::trace!(
            session = u32::from(client.get_session_id()),
            user_id = ?client.get_user_id(),
            display_name = ?client.display_name_opt(),
            "client reauthenticated after authentication expiry"
        );
    }

    fn authentication_auxiliary_data(
        &self,
        client: &Client,
        auth_session_id: Option<String>,
    ) -> AuthenticateAuxiliaryData {
        let (client_name, os_name, os_version) = {
            let local_state = client.read_local_state();
            let state = local_state
                .as_ref()
                .expect("local client missing local state during reauthentication");
            (
                state.get_release().map(ToOwned::to_owned),
                state.get_os_name().map(ToOwned::to_owned),
                state.get_os_version().map(ToOwned::to_owned),
            )
        };
        AuthenticateAuxiliaryData {
            certificate_hash: client.get_certificate_hash().map(Bytes::copy_from_slice),
            session_id: client.get_session_id().into(),
            client_instance_id: Some(client.client_instance_id()),
            ip_address: shitspeak_auth::canonical_authenticator_ip(client.get_real_ip_address()),
            tls_ja3: client.tls_ja3().map(ToOwned::to_owned),
            tls_ja4: client.tls_ja4().map(ToOwned::to_owned),
            tls_ja4t: client.tls_ja4t().map(ToOwned::to_owned),
            tls_ja4x: client.tls_ja4x().map(ToOwned::to_owned),
            tls_ja4l: client.tls_ja4l().map(ToOwned::to_owned),
            ip_ttl: client.ip_ttl(),
            tls_sni: client.tls_sni().map(ToOwned::to_owned),
            proxy_server_address: client.proxy_server_address(),
            packet_capture_backends: self.packet_capture_backends.clone(),
            packet_capture_backend: self.packet_capture_backend.clone(),
            uses_proxy_protocol: client.uses_proxy_protocol(),
            version: client.protocol_version(),
            client_name,
            os_name,
            os_version,
            auth_session_id,
        }
    }

    fn authentication_result_has_required_group(&self, result: &AuthenticateResult) -> bool {
        let config = self.read_config();
        config.required_groups.is_empty()
            || result
                .groups
                .iter()
                .any(|group| config.required_groups.contains(group))
    }

    async fn deregister_expired_local_client(self: &Arc<Box<Self>>, client: &Arc<Box<Client>>) {
        if !self.client_instance_is_current(client).await {
            return;
        }
        let groups = client.get_groups_clone();
        let is_superuser = client.is_superuser();
        let root_permissions = crate::client::acl::compute_permissions_for_client_with_identity(
            self,
            client,
            0,
            None,
            groups.clone(),
            is_superuser,
        )
        .await;
        if !root_permissions.contains(shitspeak_state::ACLPermissions::Traverse) {
            self.disconnect_local_client(client, "deregistration lost root traverse")
                .await;
            return;
        }
        let current_permissions = crate::client::acl::compute_permissions_for_client_with_identity(
            self,
            client,
            client.get_current_channel_id(),
            None,
            groups,
            is_superuser,
        )
        .await;
        {
            let mut state = client.write_global_state(&self.clients);
            state.set_user_id(None);
            state.set_fqdn(None);
            state.set_suppress(
                !current_permissions.contains(shitspeak_state::ACLPermissions::Speak),
            );
        }
        client.record_tracing_span_identity();
    }

    #[cfg(test)]
    async fn client_has_root_traverse(self: &Arc<Box<Self>>, client: &Arc<Box<Client>>) -> bool {
        client.is_superuser()
            || crate::client::acl::compute_permissions_for_client(self, client, 0)
                .await
                .contains(shitspeak_state::ACLPermissions::Traverse)
    }

    async fn client_instance_is_current(&self, client: &Arc<Box<Client>>) -> bool {
        self.clients
            .get_client_in_server(&client.server_id(), client.get_session_id())
            .await
            .is_some_and(|current| current.client_instance_id() == client.client_instance_id())
    }

    async fn disconnect_local_client(
        self: &Arc<Box<Self>>,
        client: &Arc<Box<Client>>,
        reason: &str,
    ) {
        let session_id = client.get_session_id();
        let server_id = client.server_id();
        let old_channel_id = client.get_current_channel_id();
        let removed = self
            .clients
            .remove_client_instance_in_server(&server_id, session_id, client.client_instance_id())
            .await;
        if removed.is_none() {
            return;
        }
        tracing::info!(
            session = u32::from(session_id),
            server_id,
            reason,
            "disconnecting local client"
        );
        if let Err(error) = client.disconnect().await {
            tracing::debug!(
                %error,
                session = u32::from(session_id),
                reason,
                "failed to disconnect local client"
            );
        }
        crate::client::handlers::temp_channel::reap_if_empty_temporary_on_server(
            self,
            &server_id,
            old_channel_id,
        )
        .await;
    }

    /// Complete abandoned deletes left by the legacy two-phase protocol.
    fn spawn_pending_delete_watchdog(
        server: Arc<Box<Self>>,
        timeout_ms: u64,
        mut shutdown: tokio::sync::watch::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let timeout_ms = timeout_ms.max(1);
        let interval = std::time::Duration::from_millis((timeout_ms / 2).max(100));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = shutdown.changed() => break,
                }

                let server_ids = server.channels.known_server_ids();
                for server_id in server_ids {
                    let expired = server
                        .channels
                        .expired_pending_deletes_in_server(&server_id, timeout_ms as i64)
                        .await;
                    for (channel_id, nonce) in expired {
                        let op = shitspeak_state::ChannelOp::DeleteChannel {
                            id: channel_id,
                            nonce: Some(nonce),
                        };
                        if server
                            .s2s_manager()
                            .propose_channel_op(&server_id, op)
                            .await
                            .should_apply_locally()
                        {
                            if let Err(e) = server
                                .channels
                                .apply_delete_channel_in_server(&server_id, channel_id, nonce)
                                .await
                            {
                                tracing::trace!(
                                    server_id,
                                    channel_id,
                                    nonce,
                                    error = ?e,
                                    "legacy pending delete completion failed"
                                );
                            }
                        }
                    }
                }
            }
        })
    }

    /// Attempt to reload config from disk. On success, applies live entrypoint
    /// bindings, atomically swaps the shared config, and logs changed keys.
    /// Returns an error only if the config file is malformed or an added
    /// entrypoint cannot be bound; the old config stays in place.
    pub async fn reload_config(self: &Arc<Box<Self>>) -> Result<(), Box<dyn std::error::Error>> {
        self.reload_config_from("config.toml").await
    }

    pub async fn reload_config_from(
        self: &Arc<Box<Self>>,
        config_path: impl AsRef<std::path::Path>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        match Config::reload_from(config_path) {
            Ok(Some(new_config)) => {
                let _reload_guard = self.config_reload_lock.lock().await;
                validate_visibility_config(&new_config)?;
                validate_privacy_config(&new_config)?;
                validate_auth_delegation_config(&new_config)?;
                new_config.voice.dispatch().validate().map_err(|error| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
                })?;
                let next_tls_acceptor =
                    load_c2s_tls_acceptor(&new_config, &self.extensions, Arc::clone(&self.bans))?;
                let prepared_authenticator = self
                    .auth_finalization_queue
                    .prepare_authenticator_reload(&new_config)
                    .await?;
                let authenticator_reloaded = prepared_authenticator.is_some();

                self.apply_entrypoint_config(&new_config).await?;

                let (
                    root_channel_config_update,
                    invalidate_acl_cache,
                    visibility_reload,
                    max_bandwidth_changed,
                    max_users_changed,
                    recording_allowed_changed,
                ) = {
                    let mut invalidate_acl_cache = false;
                    let mut root_channel_config_update = None;
                    let mut visibility_reload = false;
                    let current = self.config.load_full();
                    let max_bandwidth_changed = current.max_bandwidth != new_config.max_bandwidth;
                    let max_users_changed = current.max_users != new_config.max_users;
                    let recording_allowed_changed =
                        current.recording_allowed != new_config.recording_allowed;
                    if recording_allowed_changed {
                        tracing::info!(
                            "config reload: recording_allowed {} -> {}",
                            current.recording_allowed,
                            new_config.recording_allowed
                        );
                    }
                    // Log notable changes
                    if current.welcome_text != new_config.welcome_text {
                        tracing::info!("config reload: welcome_text changed");
                    }
                    if current.root_channel_name != new_config.root_channel_name {
                        tracing::info!(
                            "config reload: root_channel_name {:?} -> {:?}",
                            current.root_channel_name,
                            new_config.root_channel_name
                        );
                        root_channel_config_update = Some(channel_root_config(&new_config));
                    }
                    if current.max_bandwidth != new_config.max_bandwidth {
                        tracing::info!(
                            "config reload: max_bandwidth {} -> {}",
                            current.max_bandwidth,
                            new_config.max_bandwidth
                        );
                    }
                    if current.max_users != new_config.max_users {
                        tracing::info!(
                            "config reload: max_users {} -> {}",
                            current.max_users,
                            new_config.max_users
                        );
                        self.s2s_manager.update_max_users(new_config.max_users);
                    }
                    if current.authenticator != new_config.authenticator {
                        tracing::info!("config reload: authenticator configuration changed");
                    }
                    if current.cert_path != new_config.cert_path
                        || current.key_path != new_config.key_path
                    {
                        tracing::info!(
                            "config reload: C2S TLS identity paths {:?}/{:?} -> {:?}/{:?}",
                            current.cert_path,
                            current.key_path,
                            new_config.cert_path,
                            new_config.key_path
                        );
                    }
                    if current.s2s.overlay.route_transit_messages
                        != new_config.s2s.overlay.route_transit_messages
                    {
                        tracing::info!(
                            "config reload: s2s.overlay.route_transit_messages {} -> {}",
                            current.s2s.overlay.route_transit_messages,
                            new_config.s2s.overlay.route_transit_messages
                        );
                        self.s2s_manager.update_route_transit_messages(
                            new_config.s2s.overlay.route_transit_messages,
                        );
                    }
                    if current.udp_voice_enabled != new_config.udp_voice_enabled {
                        tracing::info!(
                            "config reload: udp_voice_enabled {} -> {}",
                            current.udp_voice_enabled,
                            new_config.udp_voice_enabled
                        );
                    }
                    if current.udp_ping_enabled != new_config.udp_ping_enabled {
                        tracing::info!(
                            "config reload: udp_ping_enabled {} -> {}",
                            current.udp_ping_enabled,
                            new_config.udp_ping_enabled
                        );
                    }
                    if current.udp_ping_user_count_scope != new_config.udp_ping_user_count_scope {
                        tracing::info!(
                            "config reload: udp_ping_user_count_scope {:?} -> {:?}",
                            current.udp_ping_user_count_scope,
                            new_config.udp_ping_user_count_scope
                        );
                    }
                    if current.voice.dispatch() != new_config.voice.dispatch() {
                        tracing::warn!(
                            "config reload: voice.dispatch changed; startup calibration settings apply after restart"
                        );
                    }
                    if current.client_idle_timeout_secs != new_config.client_idle_timeout_secs {
                        tracing::info!(
                            "config reload: client_idle_timeout_secs {} -> {}",
                            current.client_idle_timeout_secs,
                            new_config.client_idle_timeout_secs
                        );
                    }
                    if current.auth_finalization_concurrency
                        != new_config.auth_finalization_concurrency
                    {
                        tracing::info!(
                            "config reload: auth_finalization_concurrency {} -> {} (takes effect after restart)",
                            current.auth_finalization_concurrency,
                            new_config.auth_finalization_concurrency
                        );
                    }
                    if current.required_groups != new_config.required_groups {
                        tracing::info!("config reload: required_groups changed");
                    }
                    if current.geoip != new_config.geoip {
                        tracing::info!("config reload: geoip changed");
                        // Load first, so the replacement never serves lookups
                        // without its databases.
                        let resolver = GeoIpResolver::load(new_config.geoip.clone()).await;
                        *self.geoip_resolver.write() = Arc::new(resolver);
                        invalidate_acl_cache = true;
                        visibility_reload = true;
                    }
                    if current.send_permission_info != new_config.send_permission_info {
                        tracing::info!(
                            "config reload: send_permission_info {} -> {}",
                            current.send_permission_info,
                            new_config.send_permission_info
                        );
                    }
                    if current.hide_users_without_traverse != new_config.hide_users_without_traverse
                    {
                        visibility_reload = true;
                        tracing::info!(
                            "config reload: hide_users_without_traverse {} -> {}",
                            current.hide_users_without_traverse,
                            new_config.hide_users_without_traverse
                        );
                    }
                    if current.hide_channels_without_traverse
                        != new_config.hide_channels_without_traverse
                    {
                        visibility_reload = true;
                        tracing::info!(
                            "config reload: hide_channels_without_traverse {} -> {}",
                            current.hide_channels_without_traverse,
                            new_config.hide_channels_without_traverse
                        );
                    }
                    if current.show_node_id_for_superusers != new_config.show_node_id_for_superusers
                    {
                        tracing::info!(
                            "config reload: show_node_id_for_superusers {} -> {}",
                            current.show_node_id_for_superusers,
                            new_config.show_node_id_for_superusers
                        );
                    }
                    if current.acl.debug_acl_enter() != new_config.acl.debug_acl_enter() {
                        tracing::info!(
                            "config reload: acl.debug_acl_enter {} -> {}",
                            current.acl.debug_acl_enter(),
                            new_config.acl.debug_acl_enter()
                        );
                    }
                    if current.acl.explicit_enter_deny_overrides_write()
                        != new_config.acl.explicit_enter_deny_overrides_write()
                    {
                        tracing::info!(
                            "config reload: acl.explicit_enter_deny_overrides_write {} -> {}",
                            current.acl.explicit_enter_deny_overrides_write(),
                            new_config.acl.explicit_enter_deny_overrides_write()
                        );
                        invalidate_acl_cache = true;
                    }
                    if current.acl.preserve_write_acl_on_edit()
                        != new_config.acl.preserve_write_acl_on_edit()
                    {
                        tracing::info!(
                            "config reload: acl.preserve_write_acl_on_edit {} -> {}",
                            current.acl.preserve_write_acl_on_edit(),
                            new_config.acl.preserve_write_acl_on_edit()
                        );
                    }
                    if current.acl.grant_temp_channel_creator_acl()
                        != new_config.acl.grant_temp_channel_creator_acl()
                    {
                        tracing::info!(
                            "config reload: acl.grant_temp_channel_creator_acl {} -> {}",
                            current.acl.grant_temp_channel_creator_acl(),
                            new_config.acl.grant_temp_channel_creator_acl()
                        );
                    }
                    if current.acl.reevaluate_speak_on_acl_change()
                        != new_config.acl.reevaluate_speak_on_acl_change()
                    {
                        tracing::info!(
                            "config reload: acl.reevaluate_speak_on_acl_change {} -> {}",
                            current.acl.reevaluate_speak_on_acl_change(),
                            new_config.acl.reevaluate_speak_on_acl_change()
                        );
                    }
                    if current.acl.allow_move_without_traverse()
                        != new_config.acl.allow_move_without_traverse()
                    {
                        tracing::info!(
                            "config reload: acl.allow_move_without_traverse {} -> {}",
                            current.acl.allow_move_without_traverse(),
                            new_config.acl.allow_move_without_traverse()
                        );
                    }
                    if current
                        .acl
                        .reveal_users_in_current_and_linked_channels_without_traverse()
                        != new_config
                            .acl
                            .reveal_users_in_current_and_linked_channels_without_traverse()
                    {
                        visibility_reload = true;
                        tracing::info!(
                            "config reload: acl.reveal_users_in_current_and_linked_channels_without_traverse {} -> {}",
                            current
                                .acl
                                .reveal_users_in_current_and_linked_channels_without_traverse(),
                            new_config
                                .acl
                                .reveal_users_in_current_and_linked_channels_without_traverse()
                        );
                    }
                    if current.privacy.certificate_hash_protection()
                        != new_config.privacy.certificate_hash_protection()
                    {
                        visibility_reload = true;
                        tracing::info!(
                            "config reload: privacy.protect_certificate_hashes {} -> {}",
                            current.privacy.certificate_hash_protection(),
                            new_config.privacy.certificate_hash_protection()
                        );
                    }
                    if current.privacy.certificate_hash_secret()
                        != new_config.privacy.certificate_hash_secret()
                    {
                        visibility_reload = true;
                        tracing::info!("config reload: privacy.certificate_hash_secret changed");
                    }
                    if current.server_entrypoints != new_config.server_entrypoints {
                        tracing::info!("config reload: server_entrypoints changed");
                    }
                    self.replace_c2s_tls_acceptor(next_tls_acceptor);
                    tracing::info!("config reload: C2S TLS identity refreshed");
                    self.config.store(Arc::new(new_config));
                    (
                        root_channel_config_update,
                        invalidate_acl_cache,
                        visibility_reload,
                        max_bandwidth_changed,
                        max_users_changed,
                        recording_allowed_changed,
                    )
                };
                if let Some(root_channel_config) = root_channel_config_update {
                    self.channels
                        .update_root_channel_config(root_channel_config)
                        .await;
                }
                if invalidate_acl_cache {
                    self.channels.invalidate_all_acl_cache().await;
                }
                if visibility_reload {
                    self.visibility_generation.fetch_add(1, Ordering::SeqCst);
                    let _ = self.visibility_reload_tx.send(());
                }
                if max_bandwidth_changed || max_users_changed || recording_allowed_changed {
                    let (max_bandwidth, recording_allowed) = {
                        let config = self.read_config();
                        (
                            max_bandwidth_changed.then_some(config.max_bandwidth),
                            recording_allowed_changed.then_some(config.recording_allowed),
                        )
                    };
                    self.push_server_config_delta(max_bandwidth, recording_allowed)
                        .await;
                }
                self.auth_finalization_queue
                    .apply_prepared_authenticator_reload(prepared_authenticator);
                if authenticator_reloaded {
                    tracing::info!("config reload: authenticator backend reloaded");
                }
                tracing::info!("config reload: successfully applied new configuration");
                Ok(())
            }
            Ok(None) => {
                tracing::warn!("config reload: config.toml not found, keeping current config");
                Ok(())
            }
            Err(e) => {
                tracing::error!("config reload: failed to parse config.toml: {e}");
                Err(Box::new(e))
            }
        }
    }

    pub fn get_authenticator(&self) -> &dyn Authenticator {
        self.auth_finalization_queue.authenticator()
    }

    pub fn get_bans(&self) -> &Arc<shitspeak_state::BanRepository> {
        &self.bans
    }

    pub(crate) fn packet_capture_backends(&self) -> &[String] {
        &self.packet_capture_backends
    }

    pub(crate) fn packet_capture_backend(&self) -> Option<&str> {
        self.packet_capture_backend.as_deref()
    }

    pub(crate) async fn tcp_packet_metadata(
        &self,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
    ) -> Option<crate::tcp_packet_collector::TcpPacketMetadata> {
        self.tcp_packet_collector
            .lookup_after_capture(source, destination)
            .await
    }

    pub fn auth_ip_rate_limiter(
        &self,
    ) -> Option<&shitspeak_core::rate_limit::KeyedRateLimiter<std::net::IpAddr>> {
        self.auth_ip_rate_limiter.as_ref()
    }

    pub fn auth_account_rate_limiter(
        &self,
    ) -> Option<&shitspeak_core::rate_limit::KeyedRateLimiter<String>> {
        self.auth_account_rate_limiter.as_ref()
    }

    pub fn client_message_rate_limiters(
        &self,
    ) -> &[shitspeak_core::rate_limit::KeyedRateLimiter<u32>; crate::rate_limits::MESSAGE_TIER_COUNT]
    {
        &self.client_message_rate_limiters
    }

    pub fn udp_ping_rate_limiter(
        &self,
    ) -> &shitspeak_core::rate_limit::KeyedRateLimiter<std::net::IpAddr> {
        &self.udp_ping_rate_limiter
    }

    pub fn temp_channel_rate_limiter(&self) -> &shitspeak_core::rate_limit::KeyedRateLimiter<u32> {
        &self.temp_channel_rate_limiter
    }

    pub fn get_clients(&self) -> &Arc<ClientRepository> {
        &self.clients
    }

    pub fn get_channels(&self) -> &Arc<ChannelRepository> {
        &self.channels
    }

    pub(crate) fn visibility_fanout_index(
        &self,
    ) -> &Arc<crate::client::visibility::VisibilityFanoutIndex> {
        &self.visibility_fanout_index
    }

    pub fn get_channel_blobs(&self) -> &Arc<ChannelBlobStore> {
        &self.channel_blobs
    }

    pub fn get_session_blobs(&self) -> &Arc<SessionBlobStore> {
        &self.session_blobs
    }

    pub fn get_user_channel_cache(&self) -> &Arc<UserChannelCache> {
        &self.user_channel_cache
    }

    pub fn get_udp_socket(&self) -> Option<Arc<tokio::net::UdpSocket>> {
        self.default_udp_socket()
    }

    pub fn s2s_manager(&self) -> &Arc<S2SManager> {
        &self.s2s_manager
    }

    pub fn get_codec_info(&self) -> parking_lot::MutexGuard<'_, CodecInfo> {
        self.codec_info.lock()
    }

    pub fn get_min_client_version(&self) -> u64 {
        self.read_config().min_client_version
    }

    pub fn get_max_users(&self) -> u64 {
        self.read_config().max_users
    }

    pub fn get_cert_required(&self) -> bool {
        self.read_config().cert_required
    }

    pub async fn acquire_auth_finalization_permit(
        self: &Arc<Box<Self>>,
        client: &Arc<Box<Client>>,
    ) -> Result<AuthFinalizationPermit, MessageHandlerError> {
        self.auth_finalization_queue.acquire(client).await
    }

    pub async fn create_client_crypt_state(
        &self,
        client: &Client,
        mode: &str,
    ) -> Result<(), shitspeak_client_crypto::CryptError> {
        let permit = match &self.crypt_setup_semaphore {
            Some(semaphore) => Some(
                Arc::clone(semaphore)
                    .acquire_owned()
                    .await
                    .expect("crypt setup semaphore should not be closed"),
            ),
            None => None,
        };
        let result = client.create_crypt_state(mode);
        drop(permit);
        result
    }

    #[cfg(test)]
    pub(crate) fn install_auth_finalization_test_gate(
        &self,
        target_acquire: usize,
    ) -> AuthFinalizationTestGateHandle {
        self.auth_finalization_queue
            .install_test_gate(target_acquire)
    }

    pub fn get_send_permission_info(&self) -> bool {
        self.read_config().send_permission_info
    }

    pub fn get_hide_users_without_traverse(&self) -> bool {
        self.read_config().hide_users_without_traverse
    }

    pub fn get_hide_channels_without_traverse(&self) -> bool {
        let config = self.read_config();
        config.hide_channels_without_traverse && config.hide_users_without_traverse
    }

    pub fn get_show_node_id_for_superusers(&self) -> bool {
        self.read_config().show_node_id_for_superusers
    }

    pub fn get_debug_acl_enter(&self) -> bool {
        self.read_config().acl.debug_acl_enter()
    }

    pub fn get_explicit_enter_deny_overrides_write(&self) -> bool {
        self.read_config().acl.explicit_enter_deny_overrides_write()
    }

    pub fn get_preserve_write_acl_on_edit(&self) -> bool {
        self.read_config().acl.preserve_write_acl_on_edit()
    }

    pub fn get_grant_temp_channel_creator_acl(&self) -> bool {
        self.read_config().acl.grant_temp_channel_creator_acl()
    }

    pub fn get_reevaluate_speak_on_acl_change(&self) -> bool {
        self.read_config().acl.reevaluate_speak_on_acl_change()
    }

    pub fn get_allow_move_without_traverse(&self) -> bool {
        self.read_config().acl.allow_move_without_traverse()
    }

    pub fn get_reveal_users_in_current_and_linked_channels_without_traverse(&self) -> bool {
        self.read_config()
            .acl
            .reveal_users_in_current_and_linked_channels_without_traverse()
    }

    pub(crate) async fn reevaluate_speak_after_acl_change(
        self: &Arc<Box<Self>>,
        operation: &shitspeak_state::ChannelOperation,
    ) {
        if !self.get_reevaluate_speak_on_acl_change() {
            return;
        }
        let ChannelOp::SetAcls { .. } = &operation.op else {
            return;
        };
        let server_id = &operation.server_id;
        if let Some(hint) = self.get_channels().acl_change_hint_for_operation(operation) {
            let impact = hint.impact();
            if !impact.state_changed() {
                return;
            }
            let here_may_change = impact
                .apply_here()
                .effective_permissions()
                .contains(shitspeak_state::ACLPermissions::Speak);
            let subs_may_change = impact
                .apply_subs()
                .effective_permissions()
                .contains(shitspeak_state::ACLPermissions::Speak);
            if !here_may_change && !subs_may_change {
                return;
            }
            let here_changes_structural_descendants = impact
                .apply_here()
                .effective_permissions()
                .contains(shitspeak_state::ACLPermissions::Traverse);

            let affected_channel_ids = hint
                .affected_channel_ids()
                .iter()
                .copied()
                .filter(|channel_id| {
                    (*channel_id == hint.channel_id() && here_may_change)
                        || (*channel_id != hint.channel_id()
                            && (subs_may_change
                                || (here_may_change && here_changes_structural_descendants)))
                })
                .collect::<HashSet<_>>();
            if affected_channel_ids.is_empty() {
                return;
            }
            let affected_clients = self
                .get_clients()
                .get_local_clients_in_channels_in_server(
                    server_id,
                    &sorted_channel_ids(&affected_channel_ids),
                )
                .await;
            let old_acl = crate::client::acl::ChannelAclOverride::new(
                hint.channel_id(),
                hint.old_inherit_acl(),
                hint.old_acls().to_vec(),
            );
            for client in affected_clients {
                let current_channel_id = client.get_current_channel_id();
                let matches_here = here_may_change
                    && crate::client::acl::client_matches_acl_viewer_scope(
                        &client,
                        impact.apply_here().viewer_scope(),
                    );
                let matches_subs = subs_may_change
                    && crate::client::acl::client_matches_acl_viewer_scope(
                        &client,
                        impact.apply_subs().viewer_scope(),
                    );
                let viewer_may_change = if current_channel_id == hint.channel_id() {
                    matches_here
                } else {
                    matches_subs || (here_changes_structural_descendants && matches_here)
                };
                if !viewer_may_change {
                    continue;
                }
                let context = crate::client::acl::ClientAclEvaluationContext::new(
                    self,
                    &client,
                    hint.tree_snapshot(),
                    None,
                )
                .await;
                let old_acl = old_acl.clone();
                let permissions = self
                    .run_acl_bulk_task(async move {
                        (
                            context.evaluate(current_channel_id),
                            context.evaluate_with_acl_override(current_channel_id, &old_acl),
                        )
                    })
                    .await;
                let (new_permissions, old_permissions) = match permissions {
                    Ok(permissions) => permissions,
                    Err(error) => {
                        tracing::error!(%error, current_channel_id, "background ACL task failed");
                        continue;
                    }
                };
                if new_permissions.contains(shitspeak_state::ACLPermissions::Speak)
                    == old_permissions.contains(shitspeak_state::ACLPermissions::Speak)
                {
                    continue;
                }
                loop {
                    let evaluated_channel_id = client.get_current_channel_id();
                    let evaluated_channel_version =
                        self.get_channels().current_version_in_server(server_id);
                    let permissions = crate::client::acl::compute_permissions_for_client(
                        self,
                        &client,
                        evaluated_channel_id,
                    )
                    .await;
                    let mut state = client.write_global_state_as(
                        self.get_clients(),
                        None,
                        Some(evaluated_channel_version),
                    );
                    if state.get_current_channel_id() != evaluated_channel_id
                        || self.get_channels().current_version_in_server(server_id)
                            != evaluated_channel_version
                    {
                        continue;
                    }
                    state.set_suppress(
                        !permissions.contains(shitspeak_state::ACLPermissions::Speak),
                    );
                    break;
                }
            }
            return;
        }

        // Transient hints can be absent for old replayed operations. Keep the
        // original broad reevaluation as the correctness fallback.
        let Some(affected_channel_ids) = self
            .get_channels()
            .acl_affected_channel_ids_for_op(server_id, &operation.op)
            .await
        else {
            return;
        };
        if affected_channel_ids.is_empty() {
            return;
        }

        let affected_clients = self
            .get_clients()
            .get_local_clients_in_channels_in_server(
                server_id,
                &sorted_channel_ids(&affected_channel_ids),
            )
            .await;

        for client in affected_clients {
            loop {
                let evaluated_channel_id = client.get_current_channel_id();
                let evaluated_channel_version =
                    self.get_channels().current_version_in_server(server_id);
                let permissions = crate::client::acl::compute_permissions_for_client(
                    self,
                    &client,
                    evaluated_channel_id,
                )
                .await;
                let mut state = client.write_global_state_as(
                    self.get_clients(),
                    None,
                    Some(evaluated_channel_version),
                );
                if state.get_current_channel_id() != evaluated_channel_id
                    || self.get_channels().current_version_in_server(server_id)
                        != evaluated_channel_version
                {
                    continue;
                }
                state.set_suppress(!permissions.contains(shitspeak_state::ACLPermissions::Speak));
                break;
            }
        }
    }

    pub fn get_certificate_hash_privacy(&self) -> Option<(CertificateHashProtection, String)> {
        let config = self.read_config();
        let protection = config.privacy.certificate_hash_protection();
        if !protection.is_enabled() {
            return None;
        }
        let secret = config
            .privacy
            .certificate_hash_secret()
            .map(str::trim)
            .filter(|secret| !secret.is_empty())
            .map(ToOwned::to_owned)?;
        Some((protection, secret))
    }

    pub fn get_max_bandwidth(&self) -> u32 {
        self.read_config().max_bandwidth
    }

    async fn push_server_config_update(
        &self,
        max_bandwidth: Option<u32>,
        max_users: Option<u32>,
        recording_allowed: Option<bool>,
    ) {
        for client in self.clients.get_local_clients().await {
            if !client.is_authenticated() {
                continue;
            }
            let max_bandwidth = max_bandwidth.filter(|_| client.max_bandwidth_override().is_none());
            if max_bandwidth.is_none() && max_users.is_none() && recording_allowed.is_none() {
                continue;
            }
            if let Some(max_bandwidth) = max_bandwidth {
                client.set_voice_bandwidth_limit(max_bandwidth);
            }
            self.send_server_config_update(&client, max_bandwidth, max_users, recording_allowed)
                .await;
        }
    }

    async fn send_max_bandwidth_update(&self, client: &Client, max_bandwidth: u32) {
        self.send_server_config_update(client, Some(max_bandwidth), None, None)
            .await;
    }

    async fn send_server_config_update(
        &self,
        client: &Client,
        max_bandwidth: Option<u32>,
        max_users: Option<u32>,
        recording_allowed: Option<bool>,
    ) {
        let message: shitspeak_messages::messages::Message =
            shitspeak_messages::messages::encoder::ServerConfig {
                max_bandwidth,
                welcome_text: None,
                allow_html: None,
                message_length: None,
                image_message_length: None,
                max_users,
                recording_allowed,
            }
            .into();
        if let Err(error) = client.enqueue_proto_message(&message).await {
            client
                .in_tracing_scope(|| tracing::debug!(%error, "failed to send ServerConfig update"));
        }
    }

    pub fn get_server_protocol_version(&self) -> crate::protocol_version::ProtocolVersion {
        self.read_config().server_protocol_version
    }

    pub fn get_welcome_text(&self) -> Option<String> {
        self.read_config().welcome_text.clone()
    }

    pub fn get_allow_html(&self) -> bool {
        self.read_config().allow_html
    }

    pub fn get_recording_allowed(&self) -> bool {
        self.read_config().recording_allowed
    }

    pub fn get_max_text_message_length(&self) -> u32 {
        self.read_config().max_text_message_length
    }

    pub fn get_max_image_message_length(&self) -> u32 {
        self.read_config().max_image_message_length
    }

    pub fn get_default_channel(&self) -> u32 {
        self.read_config().default_channel
    }
    /// Access the context action registry.
    pub fn context_actions(&self) -> &Arc<crate::context_action::ContextActionRegistry> {
        &self.context_actions
    }

    // ── UDP ping ─────────────────────────────────────────────────────────

    async fn build_ping_response(
        server: &Arc<Box<Self>>,
        ping: &crate::voice::ping::PingRequest,
        status_server_id: &str,
    ) -> Result<Bytes, EncodeError> {
        // Snapshot config values before any .await (RwLockReadGuard is !Send)
        let (local_max_users, max_bandwidth, user_count_scope, server_version) = {
            let cfg = server.read_config();
            (
                cfg.max_users,
                cfg.max_bandwidth,
                cfg.udp_ping_user_count_scope,
                cfg.server_protocol_version,
            )
        };

        let (user_count, max_user_count) = match user_count_scope {
            UdpPingUserCountScope::Cluster => {
                let users = server
                    .clients
                    .authenticated_client_count_in_server(status_server_id);
                (users as u64, server.cluster_max_users())
            }
            UdpPingUserCountScope::Local => {
                let users = server
                    .clients
                    .local_authenticated_client_count_in_server(status_server_id);
                (users, local_max_users)
            }
        };

        let response = crate::voice::ping::PingResponse {
            timestamp: ping.timestamp,
            server_version,
            user_count: user_count.clamp(0, u32::MAX.into()) as u32,
            max_user_count: Some(max_user_count.clamp(0, u32::MAX.into()) as u32),
            max_bandwidth_per_user: max_bandwidth,
        };
        response.encode(ping.format)
    }

    // ── Codec negotiation ────────────────────────────────────────────────

    /// Re-evaluate codec selection across all authenticated clients and
    /// broadcast `CodecVersion` if the selection changed.
    pub async fn recheck_codec_versions(self: &Arc<Box<Self>>) {
        let all_clients = self.clients.get_all_clients().await;

        let alpha_count = 0usize;
        let beta_count = 0usize;
        let prefer_alpha_count = 0usize;
        let mut opus_count = 0usize;
        let total = all_clients.len();

        for client in &all_clients {
            if !client.is_authenticated() {
                continue;
            }
            let local = client.read_local_state();
            if let Some(ref state) = *local {
                if state.supports_opus() {
                    opus_count += 1;
                }
            }
        }

        let changed = {
            let mut codec = self.codec_info.lock();
            codec.recheck(
                alpha_count,
                beta_count,
                prefer_alpha_count,
                opus_count,
                total,
            )
        };

        if changed {
            let msg = {
                let codec = self.codec_info.lock();
                let alpha = codec.alpha_codec();
                let beta = codec.beta_codec();
                let prefer_alpha = codec.prefer_alpha_codec();
                let opus = codec.opus();
                // codec lock released here — block scope ends
                shitspeak_messages::messages::encoder::CodecVersion {
                    alpha,
                    beta,
                    prefer_alpha,
                    opus: Some(opus),
                }
                .into()
            };
            let server_ids = all_clients
                .iter()
                .map(|client| client.server_id())
                .collect::<HashSet<_>>();
            for server_id in server_ids {
                self.clients.broadcast_all_in_server(&server_id, &msg).await;
            }
        }
    }
}

const CLUSTER_MAX_USERS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

fn clamp_max_users(max_users: u64) -> u32 {
    u32::try_from(max_users).unwrap_or(u32::MAX)
}

fn effective_udp_processing_channel_size(configured_floor: usize, max_users: u64) -> usize {
    let users = usize::try_from(max_users).unwrap_or(usize::MAX).max(1);
    let baseline = users
        .saturating_mul(UDP_PROCESSING_PACKETS_PER_USER_BASELINE)
        .max(UDP_PROCESSING_MIN_BASELINE_CAPACITY);
    let burst = baseline.saturating_mul(UDP_PROCESSING_BURST_MULTIPLIER);
    let hard = users
        .saturating_mul(UDP_PROCESSING_PACKETS_PER_USER_HARD_CAP)
        .max(UDP_PROCESSING_MIN_HARD_CAPACITY)
        .max(burst);
    configured_floor.max(hard)
}
