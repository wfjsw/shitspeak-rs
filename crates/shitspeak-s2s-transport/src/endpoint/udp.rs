//! UDP packet-encryption endpoint.
//!
//! UDP remains connectionless at the wire level: every datagram carries a
//! small authenticated header and one encrypted protobuf transport frame.
//! AEAD keys come from a Noise NNpsk0 handshake keyed by a PSK exported from
//! a live post-quantum TLS stream to the same peer (see `udp_binding`). The
//! per-peer route object
//! exists only to hold send queues, AEAD keys, replay windows, and probe
//! bookkeeping; it does not represent a DTLS-style connection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use bytes::Bytes;
use prost::Message as _;
use tokio::sync::{Mutex, Notify, oneshot};
use tokio::time::{Instant as TokioInstant, Interval, interval_at, sleep};
use tokio_util::sync::CancellationToken;

use shitspeak_core::rate_limit::{KeyedRateLimiter, TokenBucket};

/// Per-source-IP budget for S2S UDP key-exchange packets (Noise
/// inits/responses). The Noise decryption and Diffie-Hellman that follow
/// cost CPU, so floods must be throttled. Steady-state traffic never
/// hits this: key exchanges happen once per establishment and on re-key
/// only, and the burst covers a hub establishing many sessions at startup.
const KEY_EXCHANGE_RATE_PER_SECOND: f64 = 10.0;
const KEY_EXCHANGE_BURST: f64 = 64.0;
const KEY_EXCHANGE_MAX_SOURCES: usize = 65_536;

/// Global budget for key-exchange verification across *all* sources. The
/// per-source-IP limiter alone can be bypassed by rotating spoofed source
/// IPs (each new IP gets a fresh bucket), so a shared bucket bounds the
/// total handshake crypto work regardless of IP rotation. Legit
/// clusters are unaffected: handshakes are rare (once per link/establishment).
const KEY_EXCHANGE_GLOBAL_RATE_PER_SECOND: f64 = 100.0;
const KEY_EXCHANGE_GLOBAL_BURST: f64 = 200.0;
use tracing::{debug, trace, warn};

use crate::types::NodeIdentifier;
use shitspeak_proto::s2s_transport_proto as pb;

use super::super::compression::{maybe_compress_frame_payload, validate_and_decode_payload};
use super::super::connection::{ActiveStream, OutboundFrame, PeerState};
use super::super::frame::{FrameType, build_frame};
use super::super::latest_wins_queue::{
    LatestWinsReceiver, TryRecvLatestWinsError, latest_wins_queue_deadline_bounded,
};
use super::super::manager::{InboundDispatch, InboundMessage, ManagerInner};
use super::super::metrics::{
    ExpiredOutboundDropStage, TransportIoDirection, TransportIoPressureResult,
    TransportPipelineStage, record_transport_io_batch, record_transport_io_frames,
    record_transport_io_pressure, record_transport_pipeline_stage,
};
use super::super::service_level::{MessageClass, ServiceLevel, TransportKind};
use super::super::session_metrics::{
    KeepaliveResult, MtuProbeResult, UdpKexEvent, record_keepalive, record_mtu_probe,
    record_udp_kex,
};
use super::super::stream_io::{KeepalivePolicy, SessionActivity};
use super::super::udp_binding::{
    UDP_BINDING_ID_LEN, UDP_BINDING_PSK_LEN, UdpBinding, UdpBindingId,
};
use super::{
    Endpoint,
    mux::{DISCRIMINATOR_LEN, PrefixedUdpSocket, UdpMuxHandle, UdpMuxSet},
    udp_batch::{RecvDatagramBatch, UDP_RECV_BATCH_MAX_DATAGRAMS},
};

const MAGIC: [u8; 4] = *b"SSU1";
const HEADER_LEN: usize = 20;
const TAG_LEN: usize = 16;
pub(crate) const UDP_ENCRYPTED_OVERHEAD: usize = HEADER_LEN + TAG_LEN;
pub(crate) const UDP_MTU_SAFETY_MARGIN: usize = 64;
pub(crate) const UDP_MIN_DATAGRAM_MTU: usize = 576;
const UDP_AUTOFIT_PROBE_MTU: usize = 1500;
const UDP_MTU_PROBE_STEP: usize = 64;
const UDP_MTU_PROBE_INTERVAL: Duration = Duration::from_secs(30);
const UDP_FRAGMENT_MAGIC: [u8; 4] = *b"SSUF";
const UDP_FRAGMENT_HEADER_LEN: usize = 20;
const UDP_FRAGMENT_TTL: Duration = Duration::from_secs(2);
const UDP_FRAGMENT_MAX_IN_FLIGHT: usize = 64;
const UDP_FRAGMENT_MAX_COUNT: usize = 2048;
const UDP_FRAGMENT_MAX_FRAME_ENVELOPE_BYTES: usize = 64;
const UDP_RECV_BUFFER_FLOOR: usize = 16 * 1024;
const UDP_KEEPALIVE_MISS_CLOSE_THRESHOLD: usize = 3;
const UDP_KEX_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(750);
const UDP_KEX_RETRANSMIT_MAX_INTERVAL: Duration = Duration::from_secs(8);
const UDP_KEX_RETRANSMIT_JITTER_DIVISOR: u32 = 4;
const UDP_KEX_MAX_RETRANSMIT_AGE: Duration = Duration::from_secs(30);
const UDP_KEX_MAX_RETRANSMITS: u32 = 16;
const UDP_WRITE_BATCH_MAX_FRAMES: usize = 32;
const UDP_WRITE_BATCH_MAX_BYTES: usize = 64 * 1024;
const NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
const NOISE_PROLOGUE_DOMAIN: &[u8] = b"shitspeak-s2s-udp-noise-v1";
const NOISE_DH_LEN: usize = 32;
const NOISE_TAG_LEN: usize = 16;
const NOISE_INIT_PAYLOAD_LEN: usize = 8;
const NOISE_MSG1_LEN: usize = NOISE_DH_LEN + NOISE_INIT_PAYLOAD_LEN + NOISE_TAG_LEN;
const NOISE_MSG2_LEN: usize = NOISE_DH_LEN + NOISE_TAG_LEN;
const NOISE_INIT_DATAGRAM_LEN: usize = HEADER_LEN + UDP_BINDING_ID_LEN + NOISE_MSG1_LEN;
const NOISE_RESP_DATAGRAM_LEN: usize = HEADER_LEN + NOISE_MSG2_LEN;
/// Floor between two copies of one cached NoiseResp sent in answer to
/// duplicate inits; the initiator's own backoff drives the retransmits.
const UDP_NOISE_RESP_MIN_RESEND_INTERVAL: Duration = Duration::from_millis(250);
/// An unconfirmed responder candidate lives as long as the initiator retransmits.
const UDP_NOISE_CANDIDATE_TTL: Duration = UDP_KEX_MAX_RETRANSMIT_AGE;
const LEGACY_KEY_OFFER_KIND: u8 = 1;
const LEGACY_KEY_READY_KIND: u8 = 2;

pub(crate) fn initial_udp_datagram_mtu(configured_mtu: usize) -> usize {
    configured_mtu
        .saturating_sub(UDP_MTU_SAFETY_MARGIN)
        .max(UDP_MIN_DATAGRAM_MTU)
        .min(udp_datagram_mtu_ceiling(configured_mtu))
}

pub(crate) fn udp_datagram_mtu_ceiling(configured_mtu: usize) -> usize {
    configured_mtu
        .max(UDP_AUTOFIT_PROBE_MTU)
        .saturating_sub(UDP_MTU_SAFETY_MARGIN)
        .max(UDP_MIN_DATAGRAM_MTU)
}

pub(crate) struct UdpEndpoint {
    listen_addrs: Vec<SocketAddr>,
    mux: UdpMuxSet,
    sockets: Mutex<UdpSocketSet>,
}

impl UdpEndpoint {
    pub fn new(listen_addrs: impl IntoIterator<Item = SocketAddr>, mux: UdpMuxSet) -> Self {
        Self {
            listen_addrs: listen_addrs.into_iter().collect(),
            mux,
            sockets: Mutex::new(UdpSocketSet::default()),
        }
    }

    /// Cheap size report for the memory exporter, summed over every socket.
    /// A component is omitted for a scrape when one of its maps was busy, so
    /// a partial sum is never reported as a drop.
    fn memory_report(&self, out: &mut Vec<shitspeak_core::memory::ComponentMemory>) {
        use shitspeak_core::memory::ComponentMemory;
        let Ok(sockets) = self.sockets.try_lock() else {
            return;
        };
        let mut totals = UdpMemoryTotals::default();
        for entry in &sockets.entries {
            entry.state.add_memory_totals(&mut totals);
        }
        if !totals.sessions_skipped {
            out.push(
                ComponentMemory::new("transport_udp_fragment_cache", totals.fragment_entries)
                    .with_bytes(totals.fragment_bytes),
            );
        }
        if !totals.exchanges_skipped {
            out.push(ComponentMemory::new(
                "transport_udp_key_exchanges",
                totals.key_exchanges,
            ));
        }
    }

    async fn ensure_listen_socket(
        &self,
        addr: SocketAddr,
        inner: Arc<ManagerInner>,
    ) -> io::Result<Arc<UdpSocketState>> {
        let (canonical_addr, ipv6_only) = self.mux.binding_for(addr)?;
        let mut sockets = self.sockets.lock().await;
        if let Some(existing) = sockets.for_bound_addr(canonical_addr, ipv6_only) {
            return Ok(existing.clone());
        }

        let handle = self
            .mux
            .take_handle(addr, TransportKind::Udp, inner.shutdown().child_token())
            .await?;
        let state = Arc::new(UdpSocketState::from_mux(handle));
        sockets.insert(canonical_addr, ipv6_only, state.clone());
        let local_node = inner.self_id();
        tokio::spawn(run_socket_read_loop(state.clone(), inner.clone()));
        tokio::spawn(run_exchange_retransmit_loop(state.clone(), local_node));
        Ok(state)
    }

    async fn ensure_socket(
        &self,
        remote_addr: SocketAddr,
        inner: Arc<ManagerInner>,
    ) -> io::Result<Arc<UdpSocketState>> {
        {
            let sockets = self.sockets.lock().await;
            if let Some(existing) = sockets.for_addr(remote_addr) {
                return Ok(existing.clone());
            }
        }

        if let Some(addr) = self
            .listen_addrs
            .iter()
            .copied()
            .find(|addr| self.mux.supports_remote(*addr, remote_addr))
        {
            return self.ensure_listen_socket(addr, inner).await;
        }

        let state = Arc::new(UdpSocketState::from_prefixed(
            PrefixedUdpSocket::bind_ephemeral(remote_addr, TransportKind::Udp).await?,
        ));
        let bind_addr = state.socket.local_addr()?;
        let ipv6_only = false;
        let mut sockets = self.sockets.lock().await;
        if let Some(existing) = sockets.for_addr(remote_addr) {
            return Ok(existing.clone());
        }
        sockets.insert(bind_addr, ipv6_only, state.clone());
        let local_node = inner.self_id();
        tokio::spawn(run_socket_read_loop(state.clone(), inner.clone()));
        tokio::spawn(run_exchange_retransmit_loop(state.clone(), local_node));
        Ok(state)
    }
}

impl Endpoint for UdpEndpoint {
    fn start(
        self: Arc<Self>,
        inner: Arc<ManagerInner>,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            shitspeak_core::memory::register_owner(&self, |endpoint, out| {
                endpoint.memory_report(out);
            });
            for addr in self.listen_addrs.iter().copied() {
                self.ensure_listen_socket(addr, inner.clone()).await?;
                debug!(%addr, "udp packet-encryption listener up");
            }
            Ok(())
        }
    }

    fn dial(
        self: Arc<Self>,
        inner: Arc<ManagerInner>,
        peer: Arc<PeerState>,
        addr: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let socket = self.ensure_socket(addr, inner.clone()).await?;
            let completion = start_noise_exchange(&inner, socket, peer.node_id(), addr).await?;
            completion.await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "udp noise handshake was cancelled",
                )
            })?
        }
    }

    fn dial_unidentified(
        self: Arc<Self>,
        _inner: Arc<ManagerInner>,
        _addr: SocketAddr,
    ) -> impl Future<Output = io::Result<NodeIdentifier>> + Send {
        async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "udp packet encryption requires a known peer node id",
            ))
        }
    }
}

#[derive(Default)]
struct UdpSocketSet {
    entries: Vec<UdpSocketEntry>,
}

struct UdpSocketEntry {
    addr: SocketAddr,
    ipv6_only: bool,
    state: Arc<UdpSocketState>,
}

impl UdpSocketSet {
    fn for_addr(&self, addr: SocketAddr) -> Option<&Arc<UdpSocketState>> {
        self.entries
            .iter()
            .find(|entry| super::socket_addr_supports_remote(entry.addr, entry.ipv6_only, addr))
            .map(|entry| &entry.state)
    }

    fn for_bound_addr(&self, addr: SocketAddr, ipv6_only: bool) -> Option<&Arc<UdpSocketState>> {
        self.entries
            .iter()
            .find(|entry| entry.addr == addr && entry.ipv6_only == ipv6_only)
            .map(|entry| &entry.state)
    }

    fn insert(&mut self, addr: SocketAddr, ipv6_only: bool, state: Arc<UdpSocketState>) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.addr == addr && entry.ipv6_only == ipv6_only)
        {
            entry.state = state;
        } else {
            self.entries.push(UdpSocketEntry {
                addr,
                ipv6_only,
                state,
            });
        }
    }
}

#[derive(Default)]
struct UdpMemoryTotals {
    fragment_entries: usize,
    fragment_bytes: usize,
    key_exchanges: usize,
    sessions_skipped: bool,
    exchanges_skipped: bool,
}

struct UdpSocketState {
    socket: UdpIo,
    sessions: Mutex<HashMap<NodeIdentifier, Arc<UdpCryptoSession>>>,
    exchanges: Mutex<HashMap<NodeIdentifier, PeerNoiseExchange>>,
    exchange_retransmit: Notify,
    shutdown: CancellationToken,
    /// Per-source-IP rate limit on the (expensive) key-exchange path: Noise
    /// decryption and DH only run when the budget
    /// allows. Steady-state traffic never reaches this — key exchanges are
    /// rare (once per establishment / re-key), and the burst is large enough
    /// for a hub establishing many sessions at startup.
    key_exchange_rate_limiter: KeyedRateLimiter<std::net::IpAddr>,
    /// Global verification budget shared across all sources (see
    /// `KEY_EXCHANGE_GLOBAL_RATE_PER_SECOND`), so spoofed-IP rotation cannot
    /// bypass the per-source limiter.
    key_exchange_global_budget: std::sync::Mutex<TokenBucket>,
}

impl UdpSocketState {
    fn from_mux(handle: UdpMuxHandle) -> Self {
        Self {
            socket: UdpIo::Mux(Arc::new(handle)),
            sessions: Mutex::new(HashMap::new()),
            exchanges: Mutex::new(HashMap::new()),
            exchange_retransmit: Notify::new(),
            shutdown: CancellationToken::new(),
            key_exchange_rate_limiter: KeyedRateLimiter::new(
                KEY_EXCHANGE_RATE_PER_SECOND,
                KEY_EXCHANGE_BURST,
                KEY_EXCHANGE_MAX_SOURCES,
            ),
            key_exchange_global_budget: std::sync::Mutex::new(TokenBucket::new(
                KEY_EXCHANGE_GLOBAL_RATE_PER_SECOND,
                KEY_EXCHANGE_GLOBAL_BURST,
            )),
        }
    }

    fn from_prefixed(socket: PrefixedUdpSocket) -> Self {
        Self {
            socket: UdpIo::Prefixed(Arc::new(socket)),
            sessions: Mutex::new(HashMap::new()),
            exchanges: Mutex::new(HashMap::new()),
            exchange_retransmit: Notify::new(),
            shutdown: CancellationToken::new(),
            key_exchange_rate_limiter: KeyedRateLimiter::new(
                KEY_EXCHANGE_RATE_PER_SECOND,
                KEY_EXCHANGE_BURST,
                KEY_EXCHANGE_MAX_SOURCES,
            ),
            key_exchange_global_budget: std::sync::Mutex::new(TokenBucket::new(
                KEY_EXCHANGE_GLOBAL_RATE_PER_SECOND,
                KEY_EXCHANGE_GLOBAL_BURST,
            )),
        }
    }

    /// Add this socket's fragment-cache and pending-exchange sizes to `totals`.
    /// Both maps are bounded by the number of peers; a map that is locked
    /// right now is skipped rather than waited for.
    fn add_memory_totals(&self, totals: &mut UdpMemoryTotals) {
        if let Ok(sessions) = self.sessions.try_lock() {
            for session in sessions.values() {
                if let Some((entries, bytes)) = session.fragment_memory() {
                    totals.fragment_entries += entries;
                    totals.fragment_bytes += bytes;
                }
            }
        } else {
            totals.sessions_skipped = true;
        }
        if let Ok(exchanges) = self.exchanges.try_lock() {
            totals.key_exchanges += exchanges.len();
        } else {
            totals.exchanges_skipped = true;
        }
    }

    async fn session(&self, node: NodeIdentifier) -> Option<Arc<UdpCryptoSession>> {
        self.sessions.lock().await.get(&node).cloned()
    }

    fn notify_exchange_retransmit(&self) {
        self.exchange_retransmit.notify_one();
    }

    async fn insert_session(&self, session: Arc<UdpCryptoSession>) {
        self.sessions
            .lock()
            .await
            .insert(session.peer_node, session);
    }

    async fn remove_session_if_current(
        &self,
        node: NodeIdentifier,
        session: &Arc<UdpCryptoSession>,
    ) {
        let mut sessions = self.sessions.lock().await;
        if sessions
            .get(&node)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(&node);
        }
    }
}

#[derive(Clone, Debug)]
enum UdpIo {
    Mux(Arc<UdpMuxHandle>),
    Prefixed(Arc<PrefixedUdpSocket>),
}

#[derive(Debug, Default, Clone, Copy)]
struct UdpIoBatchSendOutcome {
    bytes: usize,
    would_block: u64,
    partial: u64,
}

impl UdpIo {
    async fn recv_batch_from(&self, batch: &mut RecvDatagramBatch) -> io::Result<usize> {
        match self {
            Self::Mux(handle) => {
                batch.clear();
                let (len, peer_addr) = handle.recv_from(batch.first_buffer_mut()).await?;
                batch.push_received(0, len, peer_addr);
                Ok(1)
            }
            Self::Prefixed(socket) => {
                batch.clear();
                let (len, peer_addr) = socket.recv_from(batch.first_buffer_mut()).await?;
                batch.push_received(0, len, peer_addr);
                Ok(1)
            }
        }
    }

    async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Mux(handle) => handle.send_to(payload, target).await,
            Self::Prefixed(socket) => socket.send_to(payload, target).await,
        }
    }

    async fn send_batch_to(
        &self,
        payloads: &[&[u8]],
        target: SocketAddr,
    ) -> io::Result<UdpIoBatchSendOutcome> {
        match self {
            Self::Mux(handle) => {
                handle
                    .send_batch_to(payloads, target)
                    .await
                    .map(|bytes| UdpIoBatchSendOutcome {
                        bytes,
                        ..UdpIoBatchSendOutcome::default()
                    })
            }
            Self::Prefixed(socket) => {
                socket
                    .send_batch_to(payloads, target)
                    .await
                    .map(|bytes| UdpIoBatchSendOutcome {
                        bytes,
                        ..UdpIoBatchSendOutcome::default()
                    })
            }
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Mux(_) | Self::Prefixed(_) => DISCRIMINATOR_LEN,
        }
    }

    fn payload_mtu(&self, udp_mtu: usize) -> usize {
        udp_mtu.saturating_sub(self.overhead())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Mux(handle) => handle.local_addr(),
            Self::Prefixed(socket) => socket.local_addr(),
        }
    }
}

struct PreparedUdpData {
    datagram: Vec<u8>,
    plaintext: Bytes,
    #[cfg(debug_assertions)]
    frame_type: i32,
    class: MessageClass,
    expires_at: Option<Instant>,
    original_payload_len: usize,
}

#[derive(Default)]
struct UdpFragmentCache {
    entries: HashMap<u64, UdpFragmentEntry>,
}

struct UdpFragmentEntry {
    total_bytes: usize,
    fragment_count: usize,
    fragments: BTreeMap<usize, Bytes>,
    expires_at: Instant,
}

enum UdpFragmentOutcome {
    Whole(Vec<u8>),
    Pending,
    Drop,
}

/// Handshake state for one peer. Holds only unpromoted handshakes: the entry
/// is removed when either role promotes.
#[derive(Default)]
struct PeerNoiseExchange {
    initiator: Option<NoiseInitiator>,
    responder: Option<NoiseResponderCandidate>,
    /// Where NoiseInit retransmits go (the dial address).
    peer_addr: Option<SocketAddr>,
    waiters: Vec<oneshot::Sender<io::Result<()>>>,
    local_initiated: bool,
    init_budget: HandshakePacketBudget,
}

struct NoiseInitiator {
    handshake_id: u64,
    binding_id: UdpBindingId,
    handshake: snow::HandshakeState,
    packet: Vec<u8>,
}

struct NoiseResponderCandidate {
    handshake_id: u64,
    init_packet: Vec<u8>,
    resp_packet: Vec<u8>,
    exchange_id: u64,
    seal_key: [u8; 32],
    open_key: [u8; 32],
    created_at: Instant,
    last_resp_sent: Instant,
    resp_resends: u32,
}

impl NoiseResponderCandidate {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created_at) >= UDP_NOISE_CANDIDATE_TTL
    }

    /// Whether a duplicate init may get the cached response again now.
    fn take_resend(&mut self, now: Instant) -> bool {
        if self.resp_resends >= UDP_KEX_MAX_RETRANSMITS
            || now.saturating_duration_since(self.last_resp_sent)
                < UDP_NOISE_RESP_MIN_RESEND_INTERVAL
        {
            return false;
        }
        self.last_resp_sent = now;
        self.resp_resends += 1;
        true
    }
}

#[derive(Default)]
struct HandshakePacketBudget {
    first_sent: Option<Instant>,
    last_sent: Option<Instant>,
    retransmits: u32,
    exhausted_logged: bool,
}

struct PromoteSession {
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    is_dialer: bool,
    exchange_id: u64,
    seal_key: [u8; 32],
    open_key: [u8; 32],
    accepted_seq: Option<u64>,
    waiters: Vec<oneshot::Sender<io::Result<()>>>,
}

struct UdpCryptoSession {
    peer_node: NodeIdentifier,
    peer_addr: parking_lot::Mutex<SocketAddr>,
    socket: UdpIo,
    seal_key: LessSafeKey,
    open_key: LessSafeKey,
    send_seq: AtomicU64,
    next_fragment_id: AtomicU64,
    consecutive_keepalive_misses: AtomicUsize,
    replay: parking_lot::Mutex<ReplayWindow>,
    fragments: parking_lot::Mutex<UdpFragmentCache>,
    pending: Arc<parking_lot::Mutex<PendingPings>>,
    startup_probe_ready: Notify,
    activity: Arc<SessionActivity>,
}

impl UdpCryptoSession {
    fn new(
        peer_node: NodeIdentifier,
        peer_addr: SocketAddr,
        socket: UdpIo,
        seal_key: [u8; 32],
        open_key: [u8; 32],
        max_pending_pings: usize,
    ) -> io::Result<Self> {
        let seal_key = aead_key(&seal_key)?;
        let open_key = aead_key(&open_key)?;
        Ok(Self {
            peer_node,
            peer_addr: parking_lot::Mutex::new(peer_addr),
            socket,
            seal_key,
            open_key,
            send_seq: AtomicU64::new(1),
            next_fragment_id: AtomicU64::new(1),
            consecutive_keepalive_misses: AtomicUsize::new(0),
            replay: parking_lot::Mutex::new(ReplayWindow::default()),
            fragments: parking_lot::Mutex::new(UdpFragmentCache::default()),
            pending: Arc::new(parking_lot::Mutex::new(PendingPings::new(
                max_pending_pings,
            ))),
            startup_probe_ready: Notify::new(),
            activity: SessionActivity::new(),
        })
    }

    fn update_addr(&self, addr: SocketAddr) {
        *self.peer_addr.lock() = addr;
    }

    async fn send_frame(
        &self,
        frame: &pb::Frame,
        peer: &PeerState,
        udp_mtu: usize,
    ) -> io::Result<usize> {
        let datagram = self.encrypt_frame(frame, self.socket.payload_mtu(udp_mtu))?;
        let addr = *self.peer_addr.lock();
        let write_started_at = Instant::now();
        let n = match self.socket.send_to(&datagram, addr).await {
            Ok(n) => n,
            Err(e) => {
                record_transport_io_pressure(
                    peer.node_id(),
                    TransportKind::Udp,
                    TransportIoDirection::Egress,
                    TransportIoPressureResult::Error,
                    1,
                );
                if is_packet_too_large(&e) {
                    peer.reduce_udp_datagram_mtu(self.socket.overhead() + datagram.len());
                    return Err(e);
                }
                return Err(io::Error::other(format!("udp send: {e}")));
            }
        };
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::SocketWrite,
            write_started_at.elapsed(),
        );
        let class = pb::MessageClass::try_from(frame.message_class)
            .map(MessageClass::from)
            .unwrap_or(MessageClass::Regular);
        record_transport_io_batch(
            peer.node_id(),
            TransportKind::Udp,
            TransportIoDirection::Egress,
            1,
            n,
        );
        record_transport_io_frames(
            peer.node_id(),
            TransportKind::Udp,
            TransportIoDirection::Egress,
            class,
            1,
        );
        peer.metrics().record_sent(TransportKind::Udp, n);
        #[cfg(debug_assertions)]
        crate::debug_io::record_named_sent(udp_frame_kind_name(frame.frame_type), n);
        Ok(n)
    }

    async fn send_data_batch(
        &self,
        batch: &[PreparedUdpData],
        peer: &PeerState,
    ) -> io::Result<usize> {
        if batch.is_empty() {
            return Ok(0);
        }

        let payloads = batch
            .iter()
            .map(|entry| entry.datagram.as_slice())
            .collect::<Vec<_>>();
        let addr = *self.peer_addr.lock();
        let write_started_at = Instant::now();
        let outcome = match self.socket.send_batch_to(&payloads, addr).await {
            Ok(outcome) => outcome,
            Err(e) => {
                record_transport_io_pressure(
                    peer.node_id(),
                    TransportKind::Udp,
                    TransportIoDirection::Egress,
                    TransportIoPressureResult::Error,
                    1,
                );
                if is_packet_too_large(&e) {
                    let largest = batch
                        .iter()
                        .map(|entry| self.socket.overhead() + entry.datagram.len())
                        .max()
                        .unwrap_or(0);
                    peer.reduce_udp_datagram_mtu(largest);
                    return Err(e);
                }
                return Err(io::Error::other(format!("udp send batch: {e}")));
            }
        };
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::SocketWrite,
            write_started_at.elapsed(),
        );
        record_transport_io_batch(
            peer.node_id(),
            TransportKind::Udp,
            TransportIoDirection::Egress,
            batch.len(),
            outcome.bytes,
        );
        record_transport_io_pressure(
            peer.node_id(),
            TransportKind::Udp,
            TransportIoDirection::Egress,
            TransportIoPressureResult::WouldBlock,
            outcome.would_block,
        );
        record_transport_io_pressure(
            peer.node_id(),
            TransportKind::Udp,
            TransportIoDirection::Egress,
            TransportIoPressureResult::Partial,
            outcome.partial,
        );

        for entry in batch {
            peer.metrics()
                .record_sent(TransportKind::Udp, entry.datagram.len());
            record_transport_io_frames(
                peer.node_id(),
                TransportKind::Udp,
                TransportIoDirection::Egress,
                entry.class,
                1,
            );
            #[cfg(debug_assertions)]
            crate::debug_io::record_named_sent(
                udp_frame_kind_name(entry.frame_type),
                entry.datagram.len(),
            );
        }

        Ok(outcome.bytes)
    }

    fn encrypt_frame(&self, frame: &pb::Frame, udp_mtu: usize) -> io::Result<Vec<u8>> {
        let mut plaintext = Vec::with_capacity(frame.encoded_len());
        let encode_started_at = Instant::now();
        frame
            .encode(&mut plaintext)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::FrameEncode,
            encode_started_at.elapsed(),
        );

        self.encrypt_plaintext(
            frame.src_node as NodeIdentifier,
            frame.dst_node as NodeIdentifier,
            plaintext,
            udp_mtu,
        )
    }

    fn frame_datagram_mtu(&self, frame: &pb::Frame) -> usize {
        self.socket.overhead() + HEADER_LEN + frame.encoded_len() + TAG_LEN
    }

    fn encrypt_data_frame(
        &self,
        frame: &pb::Frame,
        udp_mtu: usize,
    ) -> io::Result<Vec<(Vec<u8>, Bytes)>> {
        let mut plaintext = Vec::with_capacity(frame.encoded_len());
        let encode_started_at = Instant::now();
        frame
            .encode(&mut plaintext)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::FrameEncode,
            encode_started_at.elapsed(),
        );
        self.encrypt_plaintext_or_fragments(
            frame.src_node as NodeIdentifier,
            frame.dst_node as NodeIdentifier,
            Bytes::from(plaintext),
            udp_mtu,
        )
    }

    fn encrypt_plaintext_or_fragments(
        &self,
        src: NodeIdentifier,
        dst: NodeIdentifier,
        plaintext: Bytes,
        udp_mtu: usize,
    ) -> io::Result<Vec<(Vec<u8>, Bytes)>> {
        if HEADER_LEN + plaintext.len() + TAG_LEN <= udp_mtu {
            let datagram = self.encrypt_plaintext(src, dst, plaintext.to_vec(), udp_mtu)?;
            return Ok(vec![(datagram, plaintext)]);
        }

        let fragment_payload_len =
            udp_mtu.saturating_sub(HEADER_LEN + TAG_LEN + UDP_FRAGMENT_HEADER_LEN);
        if fragment_payload_len == 0 || plaintext.len() > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp frame cannot be fragmented within the datagram budget",
            ));
        }
        let fragment_count = plaintext.len().div_ceil(fragment_payload_len);
        if fragment_count > UDP_FRAGMENT_MAX_COUNT || fragment_count > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp frame exceeds the fragmentation limit",
            ));
        }
        let fragment_id = self.next_fragment_id.fetch_add(1, Ordering::Relaxed).max(1);
        let mut datagrams = Vec::with_capacity(fragment_count);
        for (index, chunk) in plaintext.chunks(fragment_payload_len).enumerate() {
            let mut fragment = Vec::with_capacity(UDP_FRAGMENT_HEADER_LEN + chunk.len());
            fragment.extend_from_slice(&UDP_FRAGMENT_MAGIC);
            fragment.extend_from_slice(&fragment_id.to_be_bytes());
            fragment.extend_from_slice(&(index as u16).to_be_bytes());
            fragment.extend_from_slice(&(fragment_count as u16).to_be_bytes());
            fragment.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
            fragment.extend_from_slice(chunk);
            let fragment = Bytes::from(fragment);
            let datagram = self.encrypt_plaintext(src, dst, fragment.to_vec(), udp_mtu)?;
            datagrams.push((datagram, fragment));
        }
        Ok(datagrams)
    }

    fn encrypt_plaintext(
        &self,
        src: NodeIdentifier,
        dst: NodeIdentifier,
        plaintext: Vec<u8>,
        udp_mtu: usize,
    ) -> io::Result<Vec<u8>> {
        let seq = self.send_seq.fetch_add(1, Ordering::Relaxed);
        let header = UdpPacketHeader {
            kind: UdpPacketKind::Data,
            src,
            dst,
            seq,
        };
        let header_bytes = header.encode();
        if HEADER_LEN + plaintext.len() + TAG_LEN > udp_mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "encrypted frame {} > udp_mtu {}",
                    HEADER_LEN + plaintext.len() + TAG_LEN,
                    udp_mtu
                ),
            ));
        }
        let mut ciphertext = plaintext;
        let nonce = packet_nonce(header.kind, header.src, header.dst, header.seq)?;
        let encrypt_started_at = Instant::now();
        let encrypt_result = self
            .seal_key
            .seal_in_place_append_tag(nonce, Aad::from(header_bytes), &mut ciphertext)
            .map_err(|_| io::Error::other("udp packet encryption failed"));
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::UdpEncrypt,
            encrypt_started_at.elapsed(),
        );
        encrypt_result?;
        let mut datagram = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        datagram.extend_from_slice(&header_bytes);
        datagram.extend_from_slice(&ciphertext);
        Ok(datagram)
    }

    /// In-flight reassembly entries and the sum of their declared frame sizes
    /// (an upper bound on buffered bytes). The cache holds at most
    /// `UDP_FRAGMENT_MAX_IN_FLIGHT` entries. `None` when the cache is busy.
    fn fragment_memory(&self) -> Option<(usize, usize)> {
        let cache = self.fragments.try_lock()?;
        let bytes = cache.entries.values().map(|entry| entry.total_bytes).sum();
        Some((cache.entries.len(), bytes))
    }

    fn accept_fragment(&self, plaintext: Vec<u8>, max_frame_bytes: usize) -> UdpFragmentOutcome {
        if !plaintext.starts_with(&UDP_FRAGMENT_MAGIC) {
            return UdpFragmentOutcome::Whole(plaintext);
        }
        if plaintext.len() < UDP_FRAGMENT_HEADER_LEN {
            return UdpFragmentOutcome::Drop;
        }
        let fragment_id = u64::from_be_bytes(plaintext[4..12].try_into().expect("fragment id"));
        let fragment_index = usize::from(u16::from_be_bytes(
            plaintext[12..14].try_into().expect("fragment index"),
        ));
        let fragment_count = usize::from(u16::from_be_bytes(
            plaintext[14..16].try_into().expect("fragment count"),
        ));
        let total_bytes = usize::try_from(u32::from_be_bytes(
            plaintext[16..20].try_into().expect("fragment total bytes"),
        ))
        .expect("u32 fits usize");
        let payload = Bytes::copy_from_slice(&plaintext[UDP_FRAGMENT_HEADER_LEN..]);
        if fragment_count == 0
            || fragment_count > UDP_FRAGMENT_MAX_COUNT
            || fragment_index >= fragment_count
            || total_bytes == 0
            || total_bytes > max_frame_bytes.saturating_add(UDP_FRAGMENT_MAX_FRAME_ENVELOPE_BYTES)
            || payload.len() > total_bytes
        {
            return UdpFragmentOutcome::Drop;
        }

        let mut cache = self.fragments.lock();
        let now = Instant::now();
        cache.entries.retain(|_, entry| entry.expires_at > now);
        if !cache.entries.contains_key(&fragment_id)
            && cache.entries.len() >= UDP_FRAGMENT_MAX_IN_FLIGHT
            && let Some(oldest) = cache
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(id, _)| *id)
        {
            cache.entries.remove(&oldest);
        }
        let entry = cache
            .entries
            .entry(fragment_id)
            .or_insert_with(|| UdpFragmentEntry {
                total_bytes,
                fragment_count,
                fragments: BTreeMap::new(),
                expires_at: now + UDP_FRAGMENT_TTL,
            });
        if entry.total_bytes != total_bytes || entry.fragment_count != fragment_count {
            cache.entries.remove(&fragment_id);
            return UdpFragmentOutcome::Drop;
        }
        entry.expires_at = now + UDP_FRAGMENT_TTL;
        entry.fragments.entry(fragment_index).or_insert(payload);
        let received = entry.fragments.values().map(Bytes::len).sum::<usize>();
        if entry.fragments.len() != fragment_count || received != total_bytes {
            return UdpFragmentOutcome::Pending;
        }
        let mut assembled = Vec::with_capacity(total_bytes);
        for index in 0..fragment_count {
            let Some(fragment) = entry.fragments.get(&index) else {
                return UdpFragmentOutcome::Pending;
            };
            assembled.extend_from_slice(fragment);
        }
        cache.entries.remove(&fragment_id);
        (assembled.len() == total_bytes)
            .then_some(assembled)
            .map(UdpFragmentOutcome::Whole)
            .unwrap_or(UdpFragmentOutcome::Drop)
    }

    fn decrypt_packet(&self, packet: &[u8], header: UdpPacketHeader) -> io::Result<Vec<u8>> {
        if header.kind != UdpPacketKind::Data {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "udp non-data packet on encrypted path",
            ));
        }
        if packet.len() < HEADER_LEN + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short udp encrypted packet",
            ));
        }
        let mut ciphertext = packet[HEADER_LEN..].to_vec();
        let nonce = packet_nonce(header.kind, header.src, header.dst, header.seq)?;
        let decrypt_started_at = Instant::now();
        let decrypt_result = self
            .open_key
            .open_in_place(nonce, Aad::from(&packet[..HEADER_LEN]), &mut ciphertext)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "udp decrypt failed"));
        record_transport_pipeline_stage(
            TransportKind::Udp,
            TransportPipelineStage::UdpDecrypt,
            decrypt_started_at.elapsed(),
        );
        let plaintext = decrypt_result?;
        if !self.replay.lock().accept(header.seq) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "replayed udp packet",
            ));
        }
        Ok(plaintext.to_vec())
    }
}

fn aead_key(key: &[u8; 32]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| io::Error::other("udp AEAD key init failed"))?;
    Ok(LessSafeKey::new(unbound))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpPacketKind {
    Data = 3,
    NoiseInit = 5,
    NoiseResp = 6,
}

impl UdpPacketKind {
    fn decode(value: u8) -> io::Result<Self> {
        match value {
            3 => Ok(Self::Data),
            5 => Ok(Self::NoiseInit),
            6 => Ok(Self::NoiseResp),
            LEGACY_KEY_OFFER_KIND | LEGACY_KEY_READY_KIND => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy udp key exchange kind",
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown udp packet kind",
            )),
        }
    }

    fn encode(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy)]
struct UdpPacketHeader {
    kind: UdpPacketKind,
    src: NodeIdentifier,
    dst: NodeIdentifier,
    seq: u64,
}

impl UdpPacketHeader {
    fn decode(packet: &[u8]) -> io::Result<Self> {
        if packet.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short udp packet",
            ));
        }
        if packet[..4] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad udp packet magic",
            ));
        }
        let src = u16::from_be_bytes([packet[4], packet[5]]);
        let dst = u16::from_be_bytes([packet[6], packet[7]]);
        let seq = u64::from_be_bytes([
            packet[8], packet[9], packet[10], packet[11], packet[12], packet[13], packet[14],
            packet[15],
        ]);
        let kind = UdpPacketKind::decode(packet[16])?;
        Ok(Self {
            kind,
            src,
            dst,
            seq,
        })
    }

    fn encode(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&self.src.to_be_bytes());
        out[6..8].copy_from_slice(&self.dst.to_be_bytes());
        out[8..16].copy_from_slice(&self.seq.to_be_bytes());
        out[16] = self.kind.encode();
        out
    }
}

#[cfg(debug_assertions)]
fn udp_datagram_kind_name(kind: UdpPacketKind) -> &'static str {
    match kind {
        UdpPacketKind::Data => "transport.udp.datagram.data",
        UdpPacketKind::NoiseInit => "transport.udp.datagram.noise_init",
        UdpPacketKind::NoiseResp => "transport.udp.datagram.noise_resp",
    }
}

#[cfg(debug_assertions)]
fn udp_frame_kind_name(frame_type: i32) -> &'static str {
    match pb::FrameType::try_from(frame_type) {
        Ok(pb::FrameType::FrameData) => "transport.udp.frame.data",
        Ok(pb::FrameType::FramePing) => "transport.udp.frame.ping",
        Ok(pb::FrameType::FramePong) => "transport.udp.frame.pong",
        Ok(pb::FrameType::FrameKeepalive) => "transport.udp.frame.keepalive",
        Ok(pb::FrameType::FrameHello) => "transport.udp.frame.hello",
        Ok(pb::FrameType::FrameBye) => "transport.udp.frame.bye",
        Ok(pb::FrameType::FrameDictionary) => "transport.udp.frame.dictionary",
        Ok(pb::FrameType::FrameDictionaryAck) => "transport.udp.frame.dictionary_ack",
        Ok(pb::FrameType::FrameDuplicateNode) => "transport.udp.frame.duplicate_node",
        Err(_) => "transport.udp.frame.unknown",
    }
}

fn packet_nonce(
    kind: UdpPacketKind,
    src: NodeIdentifier,
    dst: NodeIdentifier,
    seq: u64,
) -> io::Result<Nonce> {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&src.to_be_bytes());
    nonce[2..4].copy_from_slice(&dst.to_be_bytes());
    let kind_domain = match kind {
        UdpPacketKind::Data => 0u64,
        UdpPacketKind::NoiseResp => 1u64 << 62,
        UdpPacketKind::NoiseInit => 2u64 << 62,
    };
    let seq = kind_domain | (seq & 0x3fff_ffff_ffff_ffff);
    nonce[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::try_assume_unique_for_key(&nonce)
        .map_err(|_| io::Error::other("udp nonce construction failed"))
}

fn is_packet_too_large(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(40 | 90 | 10040))
}

#[derive(Default)]
struct ReplayWindow {
    max_seen: u64,
    seen: u128,
}

impl ReplayWindow {
    fn accept(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if self.max_seen == 0 {
            self.max_seen = seq;
            self.seen = 1;
            return true;
        }
        if seq > self.max_seen {
            let shift = (seq - self.max_seen).min(128);
            self.seen = if shift == 128 {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.max_seen = seq;
            return true;
        }
        let offset = self.max_seen - seq;
        if offset >= 128 {
            return false;
        }
        let bit = 1u128 << offset;
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

async fn run_socket_read_loop(state: Arc<UdpSocketState>, inner: Arc<ManagerInner>) {
    let buffer_size = udp_datagram_mtu_ceiling(inner.cfg().udp_mtu()).max(UDP_RECV_BUFFER_FLOOR)
        + HEADER_LEN
        + TAG_LEN;
    let mut batch = RecvDatagramBatch::new(UDP_RECV_BATCH_MAX_DATAGRAMS, buffer_size);
    loop {
        tokio::select! {
            _ = inner.shutdown().cancelled() => {
                state.shutdown.cancel();
                return;
            }
            result = state.socket.recv_batch_from(&mut batch) => {
                match result {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error=%e, "udp encrypted socket read failed");
                        return;
                    }
                };
                for datagram in batch.iter() {
                    if inner.shutdown().is_cancelled() {
                        state.shutdown.cancel();
                        return;
                    }
                    let peer_addr = datagram.peer_addr();
                    if let Err(e) = handle_udp_datagram(
                        &state,
                        &inner,
                        datagram.payload(),
                        peer_addr,
                    ).await {
                        if e.kind() != io::ErrorKind::AlreadyExists {
                            trace!(error=%e, %peer_addr, "ignored udp encrypted packet");
                        }
                    }
                }
            }
        }
    }
}

struct ExchangeRetransmitBatch {
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    packets: Vec<Vec<u8>>,
}

async fn run_exchange_retransmit_loop(state: Arc<UdpSocketState>, local_node: NodeIdentifier) {
    loop {
        tokio::select! {
            _ = state.shutdown.cancelled() => return,
            _ = state.exchange_retransmit.notified() => {}
        }

        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => return,
                _ = sleep(UDP_KEX_RETRANSMIT_INTERVAL) => {}
            }

            let (batches, keep_armed) = collect_exchange_retransmits(&state, local_node).await;
            for batch in batches {
                if let Err(e) =
                    send_exchange_packets(&state, batch.peer_node, batch.peer_addr, batch.packets)
                        .await
                {
                    debug!(
                        peer = %batch.peer_node,
                        peer_addr = %batch.peer_addr,
                        error = %e,
                        "udp noise init retransmit failed"
                    );
                }
            }

            if !keep_armed {
                break;
            }
        }
    }
}

async fn collect_exchange_retransmits(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
) -> (Vec<ExchangeRetransmitBatch>, bool) {
    collect_exchange_retransmits_at(state, local_node, Instant::now()).await
}

async fn collect_exchange_retransmits_at(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    now: Instant,
) -> (Vec<ExchangeRetransmitBatch>, bool) {
    let mut exchanges = state.exchanges.lock().await;
    let mut batches = Vec::new();
    let mut keep_armed = false;

    for (&peer_node, exchange) in exchanges.iter_mut() {
        if exchange
            .responder
            .as_ref()
            .is_some_and(|candidate| candidate.expired(now))
        {
            exchange.responder = None;
            record_udp_kex(UdpKexEvent::CandidateExpired);
            debug!(
                local = %local_node,
                peer = %peer_node,
                "expired unconfirmed udp noise candidate"
            );
        }
        if exchange.responder.is_some() {
            keep_armed = true;
        }
        let Some(peer_addr) = exchange.peer_addr else {
            continue;
        };
        if exchange.initiator.is_none() || !exchange.init_budget.should_tick_again(now) {
            continue;
        }
        keep_armed = true;
        let packets = exchange_packets_due(exchange, now, local_node, peer_node);
        if !packets.is_empty() {
            batches.push(ExchangeRetransmitBatch {
                peer_node,
                peer_addr,
                packets,
            });
        }
    }

    let finished: Vec<_> = exchanges
        .iter()
        .filter_map(|(&peer_node, exchange)| {
            let idle = exchange.initiator.is_none() && exchange.responder.is_none();
            (idle || exchange_retransmit_exhausted(exchange, now)).then_some(peer_node)
        })
        .collect();
    for peer_node in finished {
        let remove = match exchanges.get_mut(&peer_node) {
            Some(exchange) => {
                if exchange_retransmit_exhausted(exchange, now) {
                    record_udp_kex(UdpKexEvent::ExchangeExhausted);
                    exchange.initiator = None;
                    exchange.init_budget.reset();
                    debug!(
                        local = %local_node,
                        peer = %peer_node,
                        "abandoned exhausted udp noise init"
                    );
                }
                exchange.responder.is_none()
            }
            None => false,
        };
        if remove && let Some(exchange) = exchanges.remove(&peer_node) {
            for waiter in exchange.waiters {
                let _ = waiter.send(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "udp noise handshake retransmit budget exhausted",
                )));
            }
            debug!(
                local = %local_node,
                peer = %peer_node,
                "removed finished udp noise handshake"
            );
        }
    }

    (batches, keep_armed)
}

fn exchange_retransmit_exhausted(exchange: &PeerNoiseExchange, now: Instant) -> bool {
    exchange.initiator.is_some() && exchange.init_budget.is_exhausted(now)
}

/// Like [`exchange_retransmit_exhausted`], but true as soon as the limits are
/// reached, before a tick has noticed (and logged) it.
fn exchange_retransmit_spent(exchange: &PeerNoiseExchange, now: Instant) -> bool {
    exchange.initiator.is_some() && exchange.init_budget.is_spent(now)
}

fn exchange_packets_due(
    exchange: &mut PeerNoiseExchange,
    now: Instant,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
) -> Vec<Vec<u8>> {
    let Some(initiator) = &exchange.initiator else {
        return Vec::new();
    };
    if exchange.init_budget.should_send(
        now,
        local_node,
        peer_node,
        UdpPacketKind::NoiseInit,
        initiator.handshake_id,
    ) {
        record_udp_kex(UdpKexEvent::InitSent);
        return vec![initiator.packet.clone()];
    }
    Vec::new()
}

async fn handle_udp_datagram(
    state: &Arc<UdpSocketState>,
    inner: &Arc<ManagerInner>,
    packet: &[u8],
    peer_addr: SocketAddr,
) -> io::Result<()> {
    let header = match UdpPacketHeader::decode(packet) {
        Ok(header) => {
            #[cfg(debug_assertions)]
            crate::debug_io::record_named_received(
                udp_datagram_kind_name(header.kind),
                packet.len(),
            );
            header
        }
        Err(error) => {
            #[cfg(debug_assertions)]
            crate::debug_io::record_named_received(
                "transport.udp.datagram.decode_error",
                packet.len(),
            );
            if is_legacy_kex_datagram(packet) {
                record_udp_kex(UdpKexEvent::LegacyKindDropped);
            }
            return Err(error);
        }
    };
    match header.kind {
        UdpPacketKind::NoiseInit => {
            return handle_noise_init(state, inner, packet, header, peer_addr).await;
        }
        UdpPacketKind::NoiseResp => {
            return handle_noise_resp(state, inner, packet, header, peer_addr).await;
        }
        UdpPacketKind::Data => {}
    }

    if header.dst != inner.self_id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp packet addressed to another node",
        ));
    }
    if header.src == inner.self_id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp self-loop rejected",
        ));
    }

    let (session, plaintext) = match state.session(header.src).await {
        Some(session) => {
            // Only a packet that successfully authenticates (AEAD open) may
            // migrate the session's destination address. Updating it before
            // decryption let an off-path attacker who knows the peer node id
            // redirect egress traffic by spoofing a single datagram.
            match session.decrypt_packet(packet, header) {
                Ok(plaintext) => {
                    session.update_addr(peer_addr);
                    (session, plaintext)
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    match decrypt_with_candidate_data(state, inner, packet, header, peer_addr)
                        .await?
                    {
                        Some(v) => v,
                        None => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        None => match decrypt_with_candidate_data(state, inner, packet, header, peer_addr).await? {
            Some(v) => v,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "udp data arrived before the noise handshake",
                ));
            }
        },
    };

    let mut fragment_input = plaintext;
    let plaintext = loop {
        match session.accept_fragment(fragment_input, inner.cfg().max_frame_bytes()) {
            UdpFragmentOutcome::Whole(next) if next.starts_with(&UDP_FRAGMENT_MAGIC) => {
                fragment_input = next;
            }
            UdpFragmentOutcome::Whole(next) => break next,
            UdpFragmentOutcome::Pending | UdpFragmentOutcome::Drop => return Ok(()),
        }
    };
    let decode_started_at = Instant::now();
    let decoded_frame = pb::Frame::decode(&plaintext[..]);
    record_transport_pipeline_stage(
        TransportKind::Udp,
        TransportPipelineStage::FrameDecode,
        decode_started_at.elapsed(),
    );
    let frame = decoded_frame.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    #[cfg(debug_assertions)]
    crate::debug_io::record_named_received(udp_frame_kind_name(frame.frame_type), packet.len());
    if frame.src_node != u32::from(header.src) || frame.dst_node != u32::from(inner.self_id()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp encrypted frame/header mismatch",
        ));
    }
    let peer = inner.get_or_create_peer(header.src);
    peer.metrics().record_recv(TransportKind::Udp, packet.len());
    let class = pb::MessageClass::try_from(frame.message_class)
        .map(MessageClass::from)
        .unwrap_or(MessageClass::Regular);
    record_transport_io_batch(
        peer.node_id(),
        TransportKind::Udp,
        TransportIoDirection::Ingress,
        1,
        packet.len(),
    );
    record_transport_io_frames(
        peer.node_id(),
        TransportKind::Udp,
        TransportIoDirection::Ingress,
        class,
        1,
    );
    handle_frame(
        frame,
        &session,
        inner.self_id(),
        &peer,
        inner.inbound(),
        TransportKind::Udp.service_level(),
        inner.cfg().max_frame_bytes(),
        inner.cfg().compression_config(),
        peer.udp_datagram_mtu(),
    )
    .await
}

async fn handle_noise_init(
    state: &Arc<UdpSocketState>,
    inner: &Arc<ManagerInner>,
    packet: &[u8],
    header: UdpPacketHeader,
    peer_addr: SocketAddr,
) -> io::Result<()> {
    validate_exchange_header(header, inner.self_id())?;
    record_udp_kex(UdpKexEvent::InitReceived);
    let Some(binding_id) = noise_init_binding_id(packet) else {
        record_udp_kex(UdpKexEvent::InitDecryptFailed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed udp noise init",
        ));
    };
    // Only a peer that shares a live post-quantum stream with this node holds
    // the PSK; anyone else's init is dropped before any handshake crypto.
    let Some(binding) = inner
        .get_peer(header.src)
        .and_then(|peer| peer.udp_binding_by_id(&binding_id))
    else {
        record_udp_kex(UdpKexEvent::InitNoBinding);
        debug!(
            peer = %header.src,
            source = %peer_addr,
            "dropped udp noise init: no live post-quantum stream carries its binding"
        );
        return Ok(());
    };
    // Charged only now: an init that a map lookup can reject costs nothing,
    // so a spoofed flood of them cannot drain the budget real peers need.
    if !kex_budget_allows(state, peer_addr) {
        return Ok(());
    }
    let packets = accept_noise_init(
        state,
        inner.self_id(),
        header.src,
        peer_addr,
        &binding,
        packet,
        header,
    )
    .await?;
    send_exchange_packets_before_promote(state, header.src, peer_addr, packets).await;
    Ok(())
}

async fn handle_noise_resp(
    state: &Arc<UdpSocketState>,
    inner: &Arc<ManagerInner>,
    packet: &[u8],
    header: UdpPacketHeader,
    peer_addr: SocketAddr,
) -> io::Result<()> {
    validate_exchange_header(header, inner.self_id())?;
    record_udp_kex(UdpKexEvent::RespReceived);
    // A response for no pending init is dropped before the budget is charged
    // (accept_noise_resp repeats the check under the lock it decrypts in).
    let matches_pending_init = state
        .exchanges
        .lock()
        .await
        .get(&header.src)
        .and_then(|exchange| exchange.initiator.as_ref())
        .is_some_and(|initiator| initiator.handshake_id == header.seq);
    if !matches_pending_init {
        record_udp_kex(UdpKexEvent::RespUnexpected);
        trace!(
            peer = %header.src,
            handshake_id = header.seq,
            "ignored udp noise response without a matching init"
        );
        return Ok(());
    }
    if !kex_budget_allows(state, peer_addr) {
        return Ok(());
    }
    let Some(promote) = accept_noise_resp(
        state,
        inner.self_id(),
        header.src,
        peer_addr,
        packet,
        header,
    )
    .await?
    else {
        return Ok(());
    };
    promote_exchange(inner, state, promote).await?;
    Ok(())
}

/// Per-source-IP, then global, budget for handshake crypto. The per-IP check
/// runs first so a single-IP flood cannot drain the global budget.
fn kex_budget_allows(state: &UdpSocketState, peer_addr: SocketAddr) -> bool {
    if !state.key_exchange_rate_limiter.try_acquire(&peer_addr.ip()) {
        record_udp_kex(UdpKexEvent::KexRateLimited);
        debug!(source = %peer_addr, "S2S UDP key-exchange rate limit exceeded");
        return false;
    }
    let global_allowed = match state.key_exchange_global_budget.lock() {
        Ok(mut bucket) => bucket.try_acquire(),
        Err(poisoned) => poisoned.into_inner().try_acquire(),
    };
    if !global_allowed {
        record_udp_kex(UdpKexEvent::KexRateLimited);
        debug!(source = %peer_addr, "S2S UDP key-exchange global rate limit exceeded");
        return false;
    }
    true
}

async fn start_noise_exchange(
    inner: &Arc<ManagerInner>,
    state: Arc<UdpSocketState>,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
) -> io::Result<oneshot::Receiver<io::Result<()>>> {
    // A dial target may come from stale discovery state. Treat it as observed
    // only after the handshake authenticates the peer.
    let peer = inner.get_or_create_peer(peer_node);

    if let Some(existing) = state.session(peer_node).await {
        existing.update_addr(peer_addr);
        install_active_stream(inner, &state, peer, existing, peer_addr, true);
        let (tx, rx) = oneshot::channel();
        let _ = tx.send(Ok(()));
        return Ok(rx);
    }

    // NotConnected, not InvalidData: the address is fine, the peer just has
    // no post-quantum stream yet (see should_remove_failed_address).
    let Some(binding) = peer.newest_udp_binding() else {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "udp noise handshake needs a live post-quantum stream to the peer",
        ));
    };
    let (tx, rx) = oneshot::channel();
    let packets =
        begin_noise_exchange(&state, inner.self_id(), peer_node, peer_addr, &binding, tx).await?;
    send_exchange_packets(&state, peer_node, peer_addr, packets).await?;
    Ok(rx)
}

async fn begin_noise_exchange(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    binding: &UdpBinding,
    waiter: oneshot::Sender<io::Result<()>>,
) -> io::Result<Vec<Vec<u8>>> {
    begin_noise_exchange_at(
        state,
        local_node,
        peer_node,
        peer_addr,
        binding,
        waiter,
        Instant::now(),
        unix_time_ns(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn begin_noise_exchange_at(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    binding: &UdpBinding,
    waiter: oneshot::Sender<io::Result<()>>,
    now: Instant,
    wall_ns: u64,
) -> io::Result<Vec<Vec<u8>>> {
    let mut exchanges = state.exchanges.lock().await;
    let exchange = exchanges.entry(peer_node).or_default();
    if exchange_retransmit_spent(exchange, now) {
        // The previous init ran out of budget (whether or not a tick has
        // noticed yet) but the retransmit loop has not reaped it. Joining it
        // would fail this dial within a tick; start a fresh handshake.
        record_udp_kex(UdpKexEvent::ExchangeExhausted);
        for stale_waiter in std::mem::take(&mut exchange.waiters) {
            let _ = stale_waiter.send(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "udp noise handshake retransmit budget exhausted",
            )));
        }
        exchange.initiator = None;
        exchange.init_budget.reset();
    }
    // A pending init is only joined for the same binding and address: its
    // retransmits to a new address would meet a responder socket with no
    // cached answer and a watermark that already took this init's timestamp.
    let same_addr = exchange.peer_addr == Some(peer_addr);
    exchange.peer_addr = Some(peer_addr);
    exchange.local_initiated = true;
    let joins_initiator = same_addr
        && exchange
            .initiator
            .as_ref()
            .is_some_and(|initiator| initiator.binding_id == binding.binding_id());
    // The higher node never races the lower node's answered init: the lower
    // node's first Data packet confirms the candidate and completes this dial.
    let joins_candidate = !joins_initiator
        && local_node > peer_node
        && exchange
            .responder
            .as_ref()
            .is_some_and(|candidate| !candidate.expired(now));
    if !joins_initiator && !joins_candidate {
        exchange.initiator = Some(new_noise_initiator(
            local_node, peer_node, binding, wall_ns,
        )?);
        exchange.init_budget.reset();
    }
    exchange.waiters.push(waiter);
    let mut packets = exchange_packets_due(exchange, now, local_node, peer_node);
    if packets.is_empty()
        && joins_initiator
        && let Some(initiator) = &exchange.initiator
        && exchange.init_budget.resend_early(now)
    {
        // A redial is the endpoint saying "still not up": put the pending
        // init on the wire now rather than after a backoff of up to 8 s.
        record_udp_kex(UdpKexEvent::InitSent);
        packets.push(initiator.packet.clone());
    }
    state.notify_exchange_retransmit();
    Ok(packets)
}

fn validate_exchange_header(header: UdpPacketHeader, local_id: NodeIdentifier) -> io::Result<()> {
    if header.dst != local_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp key exchange addressed to another node",
        ));
    }
    if header.src == local_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp key exchange self-loop rejected",
        ));
    }
    if header.seq == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp key exchange id must be non-zero",
        ));
    }
    Ok(())
}

async fn install_session(
    inner: &Arc<ManagerInner>,
    state: &Arc<UdpSocketState>,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    is_dialer: bool,
    seal_key: [u8; 32],
    open_key: [u8; 32],
    accepted_seq: Option<u64>,
) -> io::Result<Arc<UdpCryptoSession>> {
    let peer = inner.get_or_create_peer(peer_node);
    peer.note_udp_seen(peer_addr);
    let session = Arc::new(UdpCryptoSession::new(
        peer_node,
        peer_addr,
        state.socket.clone(),
        seal_key,
        open_key,
        inner.cfg().max_pending_pings(),
    )?);
    if let Some(seq) = accepted_seq {
        session.replay.lock().accept(seq);
    }
    state.insert_session(session.clone()).await;
    install_active_stream(inner, state, peer, session.clone(), peer_addr, is_dialer);
    Ok(session)
}

async fn accept_noise_init(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    binding: &UdpBinding,
    packet: &[u8],
    header: UdpPacketHeader,
) -> io::Result<Vec<Vec<u8>>> {
    accept_noise_init_at(
        state,
        local_node,
        peer_node,
        peer_addr,
        binding,
        packet,
        header,
        Instant::now(),
    )
    .await
}

/// Responder side. Returns the datagrams to send back (a NoiseResp or nothing).
#[allow(clippy::too_many_arguments)]
async fn accept_noise_init_at(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    binding: &UdpBinding,
    packet: &[u8],
    header: UdpPacketHeader,
    now: Instant,
) -> io::Result<Vec<Vec<u8>>> {
    if packet.len() != NOISE_INIT_DATAGRAM_LEN {
        record_udp_kex(UdpKexEvent::InitDecryptFailed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed udp noise init",
        ));
    }
    let mut exchanges = state.exchanges.lock().await;
    if let Some(exchange) = exchanges.get_mut(&peer_node) {
        // (a) A retransmit of the init already answered: resend the cached
        //     response, paced, with no new crypto.
        if let Some(candidate) = exchange.responder.as_mut()
            && candidate.handshake_id == header.seq
            && candidate.init_packet == packet
            && !candidate.expired(now)
        {
            if candidate.take_resend(now) {
                record_udp_kex(UdpKexEvent::RespResent);
                return Ok(vec![candidate.resp_packet.clone()]);
            }
            return Ok(Vec::new());
        }
    }
    // (b) Simultaneous initiation: the lower node id is the preferred
    //     initiator and keeps its own init; it never answers the higher
    //     node's. Decided now, acted on once msg1 is authenticated below.
    let keeps_own_init = local_node < peer_node
        && exchanges
            .get(&peer_node)
            .is_some_and(|exchange| exchange.initiator.is_some());

    // (c) msg1 proves possession of the PSK. No Diffie-Hellman yet.
    let prologue = noise_prologue(peer_node, local_node, header.seq);
    let mut handshake = noise_builder(&prologue, binding.psk())?
        .build_responder()
        .map_err(noise_error)?;
    let mut payload = [0u8; NOISE_MSG1_LEN];
    let payload_len =
        match handshake.read_message(&packet[HEADER_LEN + UDP_BINDING_ID_LEN..], &mut payload) {
            Ok(len) => len,
            Err(error) => {
                record_udp_kex(UdpKexEvent::InitDecryptFailed);
                debug!(
                    peer = %peer_node,
                    source = %peer_addr,
                    error = %error,
                    "rejected udp noise init: decryption failed"
                );
                return Err(noise_error(error));
            }
        };
    if payload_len != NOISE_INIT_PAYLOAD_LEN {
        record_udp_kex(UdpKexEvent::InitDecryptFailed);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "udp noise init payload is not a timestamp",
        ));
    }
    let mut timestamp = [0u8; NOISE_INIT_PAYLOAD_LEN];
    timestamp.copy_from_slice(&payload[..NOISE_INIT_PAYLOAD_LEN]);
    let timestamp_ns = u64::from_be_bytes(timestamp);

    if keeps_own_init {
        record_udp_kex(UdpKexEvent::InitIgnored);
        debug!(
            local = %local_node,
            peer = %peer_node,
            handshake_id = header.seq,
            "ignoring udp noise init from the higher node while our own is pending"
        );
        // An authentic, fresh init from the address we dial shows the path
        // is open right now: put our own init on the wire again (paced) for
        // the higher node to yield to. The watermark stays put, since this
        // init is not answered, and nothing goes to any other source.
        if let Some(exchange) = exchanges.get_mut(&peer_node)
            && let Some(initiator) = &exchange.initiator
            && exchange.peer_addr == Some(peer_addr)
            && binding.init_timestamp_is_fresh(timestamp_ns)
            && exchange.init_budget.resend_early(now)
        {
            record_udp_kex(UdpKexEvent::InitSent);
            return Ok(vec![initiator.packet.clone()]);
        }
        return Ok(Vec::new());
    }

    // (d) Replay guard: every accepted init on this binding is newer.
    if !binding.accept_init_timestamp_ns(timestamp_ns) {
        record_udp_kex(UdpKexEvent::InitReplayed);
        debug!(
            peer = %peer_node,
            source = %peer_addr,
            handshake_id = header.seq,
            "ignored replayed udp noise init"
        );
        return Ok(Vec::new());
    }

    let exchange = exchanges.entry(peer_node).or_default();
    // (e) Only reachable on the higher node (b returned otherwise): give up
    //     our own init in favour of the lower node's authenticated one.
    if exchange.initiator.take().is_some() {
        record_udp_kex(UdpKexEvent::InitYielded);
        exchange.init_budget.reset();
        debug!(
            local = %local_node,
            peer = %peer_node,
            "yielding our udp noise init to the lower node's"
        );
    }

    // (f) msg2: the only Diffie-Hellman on the responder.
    let mut msg2 = [0u8; NOISE_MSG2_LEN];
    let len = handshake
        .write_message(&[], &mut msg2)
        .map_err(noise_error)?;
    if len != NOISE_MSG2_LEN || !handshake.is_handshake_finished() {
        return Err(io::Error::other(
            "udp noise response has an unexpected shape",
        ));
    }
    let exchange_id = noise_exchange_id(&handshake);
    let (initiator_to_responder, responder_to_initiator) = handshake.dangerously_get_raw_split();
    let resp_packet = build_noise_resp(local_node, peer_node, header.seq, &msg2);
    exchange.responder = Some(NoiseResponderCandidate {
        handshake_id: header.seq,
        init_packet: packet.to_vec(),
        resp_packet: resp_packet.clone(),
        exchange_id,
        seal_key: responder_to_initiator,
        open_key: initiator_to_responder,
        created_at: now,
        last_resp_sent: now,
        resp_resends: 0,
    });
    record_udp_kex(UdpKexEvent::RespSent);
    debug!(
        local = %local_node,
        peer = %peer_node,
        handshake_id = header.seq,
        exchange_id,
        "answered udp noise init"
    );
    state.notify_exchange_retransmit();
    Ok(vec![resp_packet])
}

/// Initiator side. A matching response completes the handshake at once.
async fn accept_noise_resp(
    state: &Arc<UdpSocketState>,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    packet: &[u8],
    header: UdpPacketHeader,
) -> io::Result<Option<PromoteSession>> {
    let mut exchanges = state.exchanges.lock().await;
    let (exchange_id, seal_key, open_key) = {
        let Some(initiator) = exchanges
            .get_mut(&peer_node)
            .and_then(|exchange| exchange.initiator.as_mut())
            .filter(|initiator| initiator.handshake_id == header.seq)
        else {
            record_udp_kex(UdpKexEvent::RespUnexpected);
            trace!(
                local = %local_node,
                peer = %peer_node,
                handshake_id = header.seq,
                "ignored udp noise response without a matching init"
            );
            return Ok(None);
        };
        if packet.len() != NOISE_RESP_DATAGRAM_LEN {
            record_udp_kex(UdpKexEvent::RespDecryptFailed);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed udp noise response",
            ));
        }
        let mut payload = [0u8; NOISE_MSG2_LEN];
        if let Err(error) = initiator
            .handshake
            .read_message(&packet[HEADER_LEN..], &mut payload)
        {
            record_udp_kex(UdpKexEvent::RespDecryptFailed);
            debug!(
                peer = %peer_node,
                source = %peer_addr,
                error = %error,
                "rejected udp noise response: decryption failed"
            );
            return Err(noise_error(error));
        }
        if !initiator.handshake.is_handshake_finished() {
            record_udp_kex(UdpKexEvent::RespDecryptFailed);
            return Err(io::Error::other("udp noise handshake did not finish"));
        }
        let exchange_id = noise_exchange_id(&initiator.handshake);
        let (initiator_to_responder, responder_to_initiator) =
            initiator.handshake.dangerously_get_raw_split();
        (exchange_id, initiator_to_responder, responder_to_initiator)
    };
    let Some(exchange) = exchanges.remove(&peer_node) else {
        return Ok(None);
    };
    trace!(
        local = %local_node,
        peer = %peer_node,
        exchange_id,
        "udp noise handshake complete (initiator)"
    );
    Ok(Some(PromoteSession {
        peer_node,
        peer_addr,
        is_dialer: exchange.local_initiated,
        exchange_id,
        seal_key,
        open_key,
        accepted_seq: None,
        waiters: exchange.waiters,
    }))
}

/// Promotes the responder candidate. The caller has authenticated a Data
/// packet under its open key and removes the exchange entry afterwards.
fn confirm_responder_candidate(
    exchange: &mut PeerNoiseExchange,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
) -> Option<PromoteSession> {
    let candidate = exchange.responder.take()?;
    exchange.initiator = None;
    record_udp_kex(UdpKexEvent::CandidateConfirmed);
    trace!(
        peer = %peer_node,
        exchange_id = candidate.exchange_id,
        "udp noise candidate confirmed by data"
    );
    Some(PromoteSession {
        peer_node,
        peer_addr,
        is_dialer: exchange.local_initiated,
        exchange_id: candidate.exchange_id,
        seal_key: candidate.seal_key,
        open_key: candidate.open_key,
        accepted_seq: None,
        waiters: std::mem::take(&mut exchange.waiters),
    })
}

async fn decrypt_with_candidate_data(
    state: &Arc<UdpSocketState>,
    inner: &Arc<ManagerInner>,
    packet: &[u8],
    header: UdpPacketHeader,
    peer_addr: SocketAddr,
) -> io::Result<Option<(Arc<UdpCryptoSession>, Vec<u8>)>> {
    let (plaintext, mut promote) = {
        let mut exchanges = state.exchanges.lock().await;
        let Some(exchange) = exchanges.get_mut(&header.src) else {
            return Ok(None);
        };
        let Some(candidate) = exchange.responder.as_ref() else {
            return Ok(None);
        };
        let Ok(plaintext) = decrypt_packet_with_key(&candidate.open_key, packet, header) else {
            return Ok(None);
        };
        // Only an authenticated packet may pin the session's peer address.
        let Some(promote) = confirm_responder_candidate(exchange, header.src, peer_addr) else {
            return Ok(None);
        };
        exchanges.remove(&header.src);
        (plaintext, promote)
    };
    promote.accepted_seq = Some(header.seq);
    let session = promote_exchange(inner, state, promote).await?;
    Ok(Some((session, plaintext)))
}

fn new_noise_initiator(
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    binding: &UdpBinding,
    wall_ns: u64,
) -> io::Result<NoiseInitiator> {
    let handshake_id = rand::random::<u64>().max(1);
    let prologue = noise_prologue(local_node, peer_node, handshake_id);
    let mut handshake = noise_builder(&prologue, binding.psk())?
        .build_initiator()
        .map_err(noise_error)?;
    let timestamp = binding.next_init_timestamp_ns(wall_ns);
    let mut msg1 = [0u8; NOISE_MSG1_LEN];
    let len = handshake
        .write_message(&timestamp.to_be_bytes(), &mut msg1)
        .map_err(noise_error)?;
    if len != NOISE_MSG1_LEN {
        return Err(io::Error::other(format!(
            "udp noise init is {len} bytes, expected {NOISE_MSG1_LEN}"
        )));
    }
    let binding_id = binding.binding_id();
    let packet = build_noise_init(local_node, peer_node, handshake_id, &binding_id, &msg1);
    debug!(
        local = %local_node,
        peer = %peer_node,
        handshake_id,
        "built udp noise init"
    );
    Ok(NoiseInitiator {
        handshake_id,
        binding_id,
        handshake,
        packet,
    })
}

/// Binds both node ids and the cleartext handshake id: a NoiseInit replayed
/// between other nodes, or with its header id rewritten, fails msg1.
fn noise_prologue(
    initiator: NodeIdentifier,
    responder: NodeIdentifier,
    handshake_id: u64,
) -> Vec<u8> {
    let mut prologue = Vec::with_capacity(NOISE_PROLOGUE_DOMAIN.len() + 12);
    prologue.extend_from_slice(NOISE_PROLOGUE_DOMAIN);
    prologue.extend_from_slice(&initiator.to_be_bytes());
    prologue.extend_from_slice(&responder.to_be_bytes());
    prologue.extend_from_slice(&handshake_id.to_be_bytes());
    prologue
}

fn noise_builder<'a>(
    prologue: &'a [u8],
    psk: &'a [u8; UDP_BINDING_PSK_LEN],
) -> io::Result<snow::Builder<'a>> {
    let params: snow::params::NoiseParams = NOISE_PATTERN.parse().map_err(noise_error)?;
    snow::Builder::new(params)
        .prologue(prologue)
        .map_err(noise_error)?
        .psk(0, psk)
        .map_err(noise_error)
}

fn noise_error(error: snow::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("noise: {error}"))
}

fn noise_exchange_id(handshake: &snow::HandshakeState) -> u64 {
    let mut id = [0u8; 8];
    id.copy_from_slice(&handshake.get_handshake_hash()[..8]);
    u64::from_be_bytes(id).max(1)
}

fn noise_init_binding_id(packet: &[u8]) -> Option<UdpBindingId> {
    if packet.len() != NOISE_INIT_DATAGRAM_LEN {
        return None;
    }
    let mut binding_id = [0u8; UDP_BINDING_ID_LEN];
    binding_id.copy_from_slice(&packet[HEADER_LEN..HEADER_LEN + UDP_BINDING_ID_LEN]);
    Some(binding_id)
}

fn build_noise_init(
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    handshake_id: u64,
    binding_id: &UdpBindingId,
    msg1: &[u8],
) -> Vec<u8> {
    let header = UdpPacketHeader {
        kind: UdpPacketKind::NoiseInit,
        src: local_node,
        dst: peer_node,
        seq: handshake_id,
    };
    let mut packet = Vec::with_capacity(NOISE_INIT_DATAGRAM_LEN);
    packet.extend_from_slice(&header.encode());
    packet.extend_from_slice(binding_id);
    packet.extend_from_slice(msg1);
    packet
}

fn build_noise_resp(
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    handshake_id: u64,
    msg2: &[u8],
) -> Vec<u8> {
    let header = UdpPacketHeader {
        kind: UdpPacketKind::NoiseResp,
        src: local_node,
        dst: peer_node,
        seq: handshake_id,
    };
    let mut packet = Vec::with_capacity(NOISE_RESP_DATAGRAM_LEN);
    packet.extend_from_slice(&header.encode());
    packet.extend_from_slice(msg2);
    packet
}

fn is_legacy_kex_datagram(packet: &[u8]) -> bool {
    packet.len() >= HEADER_LEN
        && packet[..4] == MAGIC
        && matches!(packet[16], LEGACY_KEY_OFFER_KIND | LEGACY_KEY_READY_KIND)
}

fn unix_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u128::from(u64::MAX)) as u64
}

impl HandshakePacketBudget {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn should_tick_again(&self, now: Instant) -> bool {
        let Some(first_sent) = self.first_sent else {
            return true;
        };
        let age = now.saturating_duration_since(first_sent);
        (age < UDP_KEX_MAX_RETRANSMIT_AGE && self.retransmits < UDP_KEX_MAX_RETRANSMITS)
            || !self.exhausted_logged
    }

    fn is_exhausted(&self, now: Instant) -> bool {
        self.exhausted_logged && self.is_spent(now)
    }

    fn is_spent(&self, now: Instant) -> bool {
        let Some(first_sent) = self.first_sent else {
            return false;
        };
        now.saturating_duration_since(first_sent) >= UDP_KEX_MAX_RETRANSMIT_AGE
            || self.retransmits >= UDP_KEX_MAX_RETRANSMITS
    }

    /// Sends outside the backoff schedule when something shows the init is
    /// still wanted (a redial joining it, the peer's own init arriving):
    /// allowed once the last send is a base interval old and the budget is
    /// not spent. It counts as a retransmit.
    fn resend_early(&mut self, now: Instant) -> bool {
        let Some(last_sent) = self.last_sent else {
            return false;
        };
        if self.is_spent(now)
            || now.saturating_duration_since(last_sent) < UDP_KEX_RETRANSMIT_INTERVAL
        {
            return false;
        }
        self.last_sent = Some(now);
        self.retransmits += 1;
        true
    }

    fn should_send(
        &mut self,
        now: Instant,
        local_node: NodeIdentifier,
        peer_node: NodeIdentifier,
        kind: UdpPacketKind,
        seq: u64,
    ) -> bool {
        let Some(first_sent) = self.first_sent else {
            self.first_sent = Some(now);
            self.last_sent = Some(now);
            self.retransmits = 0;
            return true;
        };

        let age = now.saturating_duration_since(first_sent);
        if age >= UDP_KEX_MAX_RETRANSMIT_AGE || self.retransmits >= UDP_KEX_MAX_RETRANSMITS {
            if !self.exhausted_logged {
                self.exhausted_logged = true;
                debug!(
                    local = %local_node,
                    peer = %peer_node,
                    kind = ?kind,
                    seq,
                    age_ms = age.as_millis(),
                    attempts = self.retransmits,
                    "udp key exchange retransmit budget exhausted"
                );
            }
            return false;
        }

        let last_sent = self.last_sent.unwrap_or(first_sent);
        let delay = kex_retransmit_delay(kind, local_node, peer_node, seq, self.retransmits);
        if now.saturating_duration_since(last_sent) < delay {
            return false;
        }

        self.last_sent = Some(now);
        self.retransmits += 1;
        true
    }
}

fn kex_retransmit_delay(
    kind: UdpPacketKind,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    seq: u64,
    retransmits: u32,
) -> Duration {
    let shift = retransmits.min(30);
    let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let base = UDP_KEX_RETRANSMIT_INTERVAL
        .saturating_mul(factor)
        .min(UDP_KEX_RETRANSMIT_MAX_INTERVAL);
    let jitter_window = duration_div(base, UDP_KEX_RETRANSMIT_JITTER_DIVISOR);
    if jitter_window.is_zero() || base >= UDP_KEX_RETRANSMIT_MAX_INTERVAL {
        return base;
    }

    base.saturating_add(kex_retransmit_jitter(
        jitter_window,
        kind,
        local_node,
        peer_node,
        seq,
        retransmits,
    ))
    .min(UDP_KEX_RETRANSMIT_MAX_INTERVAL)
}

fn kex_retransmit_jitter(
    window: Duration,
    kind: UdpPacketKind,
    local_node: NodeIdentifier,
    peer_node: NodeIdentifier,
    seq: u64,
    retransmits: u32,
) -> Duration {
    let window_nanos = window.as_nanos().min(u128::from(u64::MAX)) as u64;
    if window_nanos == 0 {
        return Duration::ZERO;
    }
    let mut value = seq
        ^ (u64::from(local_node) << 48)
        ^ (u64::from(peer_node) << 32)
        ^ (u64::from(retransmits) << 16)
        ^ match kind {
            UdpPacketKind::Data => 0x9e37,
            UdpPacketKind::NoiseInit => 0xbf58,
            UdpPacketKind::NoiseResp => 0x94d0,
        };
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^= value >> 31;
    Duration::from_nanos(value % window_nanos)
}

fn duration_div(duration: Duration, divisor: u32) -> Duration {
    if divisor == 0 {
        return duration;
    }
    let nanos = duration.as_nanos() / u128::from(divisor);
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

async fn send_exchange_packets(
    state: &Arc<UdpSocketState>,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    packets: Vec<Vec<u8>>,
) -> io::Result<()> {
    // One undeliverable datagram must not keep the ones behind it from
    // being sent, nor fail the batch: only a
    // batch of which nothing went out is an error.
    let mut first_error = None;
    let mut sent_any = false;
    for packet in packets {
        let _n = match state.socket.send_to(&packet, peer_addr).await {
            Ok(n) => n,
            Err(e) => {
                debug!(
                    peer = %peer_node,
                    target = %peer_addr,
                    bytes = packet.len(),
                    error = %e,
                    "udp key exchange datagram not sent"
                );
                first_error.get_or_insert_with(|| {
                    io::Error::other(format!("udp key exchange send to {peer_node}: {e}"))
                });
                continue;
            }
        };
        sent_any = true;
        #[cfg(debug_assertions)]
        match UdpPacketHeader::decode(&packet) {
            Ok(header) => {
                crate::debug_io::record_named_sent(udp_datagram_kind_name(header.kind), _n);
            }
            Err(_) => {
                crate::debug_io::record_named_sent("transport.udp.datagram.encode_error", _n);
            }
        }
    }
    match first_error {
        Some(error) if !sent_any => Err(error),
        _ => Ok(()),
    }
}

/// Sends what is due and then lets the caller promote regardless: the keys
/// are already derived and the waiters taken, so a send failure here must
/// not strand the exchange half-promoted. The retransmit loop resends.
async fn send_exchange_packets_before_promote(
    state: &Arc<UdpSocketState>,
    peer_node: NodeIdentifier,
    peer_addr: SocketAddr,
    packets: Vec<Vec<u8>>,
) {
    if let Err(error) = send_exchange_packets(state, peer_node, peer_addr, packets).await {
        debug!(peer = %peer_node, target = %peer_addr, error = %error, "udp key exchange send failed");
    }
}

async fn promote_exchange(
    inner: &Arc<ManagerInner>,
    state: &Arc<UdpSocketState>,
    promote: PromoteSession,
) -> io::Result<Arc<UdpCryptoSession>> {
    let PromoteSession {
        peer_node,
        peer_addr,
        is_dialer,
        exchange_id,
        seal_key,
        open_key,
        accepted_seq,
        waiters,
    } = promote;
    record_udp_kex(UdpKexEvent::ExchangePromoted);
    debug!(peer = %peer_node, %peer_addr, is_dialer, exchange_id, "udp noise handshake promoted");
    let result = install_session(
        inner,
        state,
        peer_node,
        peer_addr,
        is_dialer,
        seal_key,
        open_key,
        accepted_seq,
    )
    .await;
    let completion_result = result
        .as_ref()
        .map(|_| ())
        .map_err(|e| io::Error::new(e.kind(), e.to_string()));
    for tx in waiters {
        let _ = tx.send(
            completion_result
                .as_ref()
                .map(|_| ())
                .map_err(|e| io::Error::new(e.kind(), format!("udp noise handshake failed: {e}"))),
        );
    }
    result
}

fn decrypt_packet_with_key(
    open_key: &[u8; 32],
    packet: &[u8],
    header: UdpPacketHeader,
) -> io::Result<Vec<u8>> {
    if packet.len() < HEADER_LEN + TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short udp encrypted packet",
        ));
    }
    let key = aead_key(open_key)?;
    let mut ciphertext = packet[HEADER_LEN..].to_vec();
    let nonce = packet_nonce(header.kind, header.src, header.dst, header.seq)?;
    let decrypt_started_at = Instant::now();
    let decrypt_result = key
        .open_in_place(nonce, Aad::from(&packet[..HEADER_LEN]), &mut ciphertext)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "udp decrypt failed"));
    record_transport_pipeline_stage(
        TransportKind::Udp,
        TransportPipelineStage::UdpDecrypt,
        decrypt_started_at.elapsed(),
    );
    let plaintext = decrypt_result?;
    Ok(plaintext.to_vec())
}

fn install_active_stream(
    inner: &Arc<ManagerInner>,
    state: &Arc<UdpSocketState>,
    peer: Arc<PeerState>,
    session: Arc<UdpCryptoSession>,
    peer_addr: SocketAddr,
    is_dialer: bool,
) {
    if inner.shutdown().is_cancelled() {
        return;
    }

    let active = spawn_udp_write_pump(
        state.clone(),
        session,
        peer.clone(),
        inner.clone(),
        peer_addr,
        is_dialer,
    );
    if inner.shutdown().is_cancelled() {
        active.cancel();
        return;
    }
    peer.install_stream(active);
}

fn spawn_udp_write_pump(
    state: Arc<UdpSocketState>,
    session: Arc<UdpCryptoSession>,
    peer: Arc<PeerState>,
    inner: Arc<ManagerInner>,
    peer_addr: SocketAddr,
    is_dialer: bool,
) -> ActiveStream {
    // The UDP data lane has no byte budget of its own: a best-effort UDP send
    // to the kernel never fails or backpressures, so the app queue must not
    // shed frames on an arbitrary byte budget. Real-time freshness is shed by
    // frame deadline at dequeue time and expired frames are also purged at
    // enqueue, which keeps the queue bounded by offered rate × deadline even
    // if the write pump stalls. `datagram_lane_max_bytes` is only a safety
    // ceiling (0 = none).
    let datagram_lane_max_bytes = inner.cfg().datagram_lane_max_bytes();
    let (tx, rx) = latest_wins_queue_deadline_bounded(datagram_lane_max_bytes);
    let closed = inner.shutdown().child_token();
    tokio::spawn(run_write(state, session, peer, inner, rx, closed.clone()));
    ActiveStream::new_latest_wins(TransportKind::Udp, Some(peer_addr), tx, closed, is_dialer)
}

fn stabilized_ping_interval(active: Duration, idle: Duration) -> Duration {
    if idle.is_zero() { active } else { idle }
}

async fn run_write(
    state: Arc<UdpSocketState>,
    session: Arc<UdpCryptoSession>,
    peer: Arc<PeerState>,
    inner: Arc<ManagerInner>,
    mut rx: LatestWinsReceiver<OutboundFrame>,
    closed: CancellationToken,
) {
    let level = TransportKind::Udp.service_level();
    let active_ping_interval = inner.cfg().ping_interval();
    let stable_ping_interval =
        stabilized_ping_interval(active_ping_interval, inner.cfg().idle_ping_interval());
    let mut stable_ping_interval_armed = false;
    let policy = KeepalivePolicy::from_config(inner.cfg(), TransportKind::Udp);
    let mut link_stable_seen = false;
    let mut current_period = active_ping_interval;
    let mut suppressed_in_a_row = 0u32;
    // A new session starts probing afresh, and lets the operator-set limit apply.
    peer.set_udp_mtu_probe_loss_limit(inner.cfg().udp_mtu_probe_max_consecutive_losses());
    peer.reset_udp_mtu_probe_losses();
    let pending_timeout = active_ping_interval
        .max(stable_ping_interval)
        .saturating_mul(2)
        .max(Duration::from_secs(1));
    let mut ping_tick = MaybeInterval::maybe(active_ping_interval);
    let mut pending_udp_data = VecDeque::new();

    let hello = build_frame(
        inner.self_id(),
        peer.node_id(),
        level,
        FrameType::Hello,
        MessageClass::Regular,
        now_us(),
        Bytes::new(),
    );
    let hello_result = tokio::select! {
        biased;

        _ = closed.cancelled() => return,
        result = session.send_frame(&hello, &peer, peer.udp_datagram_mtu()) => result,
    };
    if let Err(e) = hello_result {
        warn!(peer=%peer.node_id(), error=%e, "udp encrypted hello failed");
        state
            .remove_session_if_current(peer.node_id(), &session)
            .await;
        closed.cancel();
        return;
    }

    let mut remove_session_on_exit = false;
    loop {
        if let Some(first) = pending_udp_data.pop_front() {
            let Some(first) = drop_expired_prepared_udp_data(first, &peer) else {
                continue;
            };
            if let Err(e) = send_udp_data_batch(
                &session,
                &peer,
                &inner,
                &mut rx,
                &mut pending_udp_data,
                first,
                level,
            )
            .await
            {
                warn!(peer=%peer.node_id(), error=%e, "udp encrypted write failed");
                if is_packet_too_large(&e) {
                    warn!(peer=%peer.node_id(), mtu=peer.udp_datagram_mtu(), "reduced udp datagram budget after packet-too-large error");
                    continue;
                }
                remove_session_on_exit = true;
                break;
            }
            continue;
        }

        tokio::select! {
            biased;
            _ = closed.cancelled() => break,

            maybe_out = rx.recv() => {
                let Some(out) = maybe_out else { break };
                let mut prepared = match prepare_udp_data_frames(out, &session, &peer, &inner, level) {
                    Ok(prepared) => prepared,
                    Err(e) => {
                        warn!(peer=%peer.node_id(), error=%e, "udp outbound frame preparation failed");
                        remove_session_on_exit = true;
                        break;
                    }
                };
                let Some(first) = prepared.pop_front() else {
                    continue;
                };
                pending_udp_data.extend(prepared);
                match send_udp_data_batch(
                    &session,
                    &peer,
                    &inner,
                    &mut rx,
                    &mut pending_udp_data,
                    first,
                    level,
                ).await {
                    Ok(()) => {}
                    Err(e) => {
                        warn!(peer=%peer.node_id(), error=%e, "udp encrypted write failed");
                        if is_packet_too_large(&e) {
                            warn!(peer=%peer.node_id(), mtu=peer.udp_datagram_mtu(), "reduced udp datagram budget after packet-too-large error");
                            continue;
                        }
                        remove_session_on_exit = true;
                        break;
                    }
                }
            }

            _ = session.startup_probe_ready.notified() => {
                link_stable_seen = true;
                if !stable_ping_interval_armed
                    && stable_ping_interval != active_ping_interval
                {
                    ping_tick = MaybeInterval::maybe(stable_ping_interval);
                    stable_ping_interval_armed = true;
                    current_period = stable_ping_interval;
                }
            }

            _ = ping_tick.tick() => {
                if record_expired_udp_pending(&session, &peer, pending_timeout) {
                    warn!(peer=%peer.node_id(), misses=UDP_KEEPALIVE_MISS_CLOSE_THRESHOLD, "udp keepalive pongs missed; closing session");
                    remove_session_on_exit = true;
                    break;
                }
                if policy.should_suppress(
                    session.activity.rx_age(Instant::now()),
                    current_period,
                    suppressed_in_a_row,
                    link_stable_seen,
                ) {
                    suppressed_in_a_row += 1;
                    record_keepalive(TransportKind::Udp, KeepaliveResult::SuppressedActive);
                    continue;
                }
                suppressed_in_a_row = 0;
                let ts = now_us();
                let probe_mtu = peer.claim_udp_datagram_mtu_probe(
                    Instant::now(),
                    UDP_MTU_PROBE_INTERVAL,
                    UDP_MTU_PROBE_STEP,
                );
                let udp_mtu = probe_mtu.unwrap_or_else(|| peer.udp_datagram_mtu());
                let frame = match probe_mtu {
                    Some(mtu) => udp_mtu_probe_frame(
                        inner.self_id(), peer.node_id(), level, ts, mtu, &session,
                    ),
                    None => build_frame(
                        inner.self_id(), peer.node_id(), level,
                        FrameType::KeepAlive, MessageClass::Regular,
                        ts, Bytes::new(),
                    ),
                };
                match session.send_frame(&frame, &peer, udp_mtu).await {
                    Ok(_) => {
                        let evicted = session.pending.lock().insert(ts, probe_mtu);
                        if let Some(evicted) = evicted {
                            if evicted.mtu_probe.is_some() {
                                peer.note_udp_mtu_probe_lost();
                                record_mtu_probe(MtuProbeResult::Lost);
                            } else {
                                peer.metrics().record_probe_lost(TransportKind::Udp);
                            }
                        }
                        record_keepalive(TransportKind::Udp, KeepaliveResult::Sent);
                        if probe_mtu.is_some() {
                            record_mtu_probe(MtuProbeResult::Sent);
                        }
                    }
                    Err(e) => {
                        warn!(peer=%peer.node_id(), error=%e, "udp encrypted keepalive failed");
                        if is_packet_too_large(&e) {
                            continue;
                        }
                        remove_session_on_exit = true;
                        break;
                    }
                }
            }

        }
    }
    if remove_session_on_exit {
        state
            .remove_session_if_current(peer.node_id(), &session)
            .await;
    }
    closed.cancel();
    trace!(peer=%peer.node_id(), "udp encrypted write pump exited");
}

fn udp_mtu_probe_frame(
    src: NodeIdentifier,
    dst: NodeIdentifier,
    level: ServiceLevel,
    ts: u64,
    udp_mtu: usize,
    session: &UdpCryptoSession,
) -> pb::Frame {
    let mut frame = build_frame(
        src,
        dst,
        level,
        FrameType::KeepAlive,
        MessageClass::Regular,
        ts,
        Bytes::new(),
    );
    let encoded_budget = session
        .socket
        .payload_mtu(udp_mtu)
        .saturating_sub(UDP_ENCRYPTED_OVERHEAD);
    let mut low = 0usize;
    let mut high = encoded_budget.saturating_sub(frame.encoded_len());
    while low < high {
        let candidate = low + (high - low).div_ceil(2);
        frame.payload = Bytes::from(vec![0; candidate]);
        if frame.encoded_len() <= encoded_budget {
            low = candidate;
        } else {
            high = candidate - 1;
        }
    }
    frame.payload = Bytes::from(vec![0; low]);
    frame
}

fn prepare_udp_data_frames(
    out: OutboundFrame,
    session: &UdpCryptoSession,
    peer: &PeerState,
    inner: &ManagerInner,
    level: ServiceLevel,
) -> io::Result<VecDeque<PreparedUdpData>> {
    let options = out.options();
    if options.is_expired() {
        peer.record_expired_outbound_drop(
            ExpiredOutboundDropStage::TransportWrite,
            Some(TransportKind::Udp),
            out.class(),
        );
        trace!(peer=%peer.node_id(), "dropping expired outbound udp frame");
        return Ok(VecDeque::new());
    }

    let original_payload_len = out.payload().len();
    let class = out.class();
    let mut frame = build_frame(
        inner.self_id(),
        peer.node_id(),
        level,
        FrameType::Data,
        class,
        now_us(),
        out.payload().clone(),
    );
    let compress_started_at = Instant::now();
    let compress_result = maybe_compress_frame_payload(
        &mut frame,
        options,
        inner.cfg().compression_config(),
        inner.cfg().max_frame_bytes(),
    );
    record_transport_pipeline_stage(
        TransportKind::Udp,
        TransportPipelineStage::L1Compress,
        compress_started_at.elapsed(),
    );
    compress_result?;

    let datagrams =
        session.encrypt_data_frame(&frame, session.socket.payload_mtu(peer.udp_datagram_mtu()))?;
    Ok(datagrams
        .into_iter()
        .enumerate()
        .map(|(index, (datagram, plaintext))| PreparedUdpData {
            datagram,
            plaintext,
            #[cfg(debug_assertions)]
            frame_type: frame.frame_type,
            class,
            expires_at: options.expires_at(),
            original_payload_len: (index == 0).then_some(original_payload_len).unwrap_or(0),
        })
        .collect())
}

fn reprepare_udp_data(
    prepared: PreparedUdpData,
    session: &UdpCryptoSession,
    peer: &PeerState,
    inner: &ManagerInner,
) -> io::Result<VecDeque<PreparedUdpData>> {
    let datagrams = session.encrypt_plaintext_or_fragments(
        inner.self_id(),
        peer.node_id(),
        prepared.plaintext,
        session.socket.payload_mtu(peer.udp_datagram_mtu()),
    )?;
    Ok(datagrams
        .into_iter()
        .enumerate()
        .map(|(index, (datagram, plaintext))| PreparedUdpData {
            datagram,
            plaintext,
            #[cfg(debug_assertions)]
            frame_type: prepared.frame_type,
            class: prepared.class,
            expires_at: prepared.expires_at,
            original_payload_len: (index == 0)
                .then_some(prepared.original_payload_len)
                .unwrap_or(0),
        })
        .collect())
}

fn drop_expired_prepared_udp_data(
    prepared: PreparedUdpData,
    peer: &PeerState,
) -> Option<PreparedUdpData> {
    if prepared
        .expires_at
        .is_some_and(|expires_at| Instant::now() >= expires_at)
    {
        peer.record_expired_outbound_drop(
            ExpiredOutboundDropStage::TransportWrite,
            Some(TransportKind::Udp),
            prepared.class,
        );
        trace!(peer=%peer.node_id(), "dropping expired pending outbound udp frame");
        return None;
    }
    Some(prepared)
}

async fn send_udp_data_batch(
    session: &UdpCryptoSession,
    peer: &PeerState,
    inner: &ManagerInner,
    rx: &mut LatestWinsReceiver<OutboundFrame>,
    pending_udp_data: &mut VecDeque<PreparedUdpData>,
    first: PreparedUdpData,
    level: ServiceLevel,
) -> io::Result<()> {
    let mut batch = Vec::with_capacity(UDP_WRITE_BATCH_MAX_FRAMES);
    let mut batch_bytes = first.datagram.len();
    batch.push(first);

    while batch.len() < UDP_WRITE_BATCH_MAX_FRAMES && batch_bytes < UDP_WRITE_BATCH_MAX_BYTES {
        let prepared = if let Some(prepared) = pending_udp_data.pop_front() {
            prepared
        } else {
            let out = match rx.try_recv() {
                Ok(out) => out,
                Err(TryRecvLatestWinsError::Empty) => break,
                Err(TryRecvLatestWinsError::Closed) => break,
            };
            let mut prepared = prepare_udp_data_frames(out, session, peer, inner, level)?;
            let Some(first) = prepared.pop_front() else {
                continue;
            };
            pending_udp_data.extend(prepared);
            first
        };
        let Some(prepared) = drop_expired_prepared_udp_data(prepared, peer) else {
            continue;
        };
        if let Err(prepared) = push_prepared_udp_data(&mut batch, &mut batch_bytes, prepared) {
            pending_udp_data.push_front(prepared);
            break;
        }
    }

    if let Err(error) = session.send_data_batch(&batch, peer).await {
        if is_packet_too_large(&error) {
            let mut retry = VecDeque::new();
            for prepared in batch {
                retry.extend(reprepare_udp_data(prepared, session, peer, inner)?);
            }
            while let Some(prepared) = retry.pop_back() {
                pending_udp_data.push_front(prepared);
            }
            return Ok(());
        }
        return Err(error);
    }
    for entry in batch {
        peer.metrics()
            .record_payload_sent(TransportKind::Udp, entry.original_payload_len);
    }
    Ok(())
}

fn push_prepared_udp_data(
    batch: &mut Vec<PreparedUdpData>,
    batch_bytes: &mut usize,
    prepared: PreparedUdpData,
) -> Result<(), PreparedUdpData> {
    let datagram_len = prepared.datagram.len();
    if !batch.is_empty()
        && (batch.len() >= UDP_WRITE_BATCH_MAX_FRAMES
            || batch_bytes.saturating_add(datagram_len) > UDP_WRITE_BATCH_MAX_BYTES)
    {
        return Err(prepared);
    }
    *batch_bytes = batch_bytes.saturating_add(datagram_len);
    batch.push(prepared);
    Ok(())
}

fn record_expired_udp_pending(
    session: &UdpCryptoSession,
    peer: &PeerState,
    pending_timeout: Duration,
) -> bool {
    let expired = session.pending.lock().expire_older_than(pending_timeout);
    // A lost MTU probe says the path MTU is smaller, not that the link is
    // lossy, so it is accounted separately from the probe-loss estimate.
    for _ in 0..expired.total.saturating_sub(expired.mtu_probes) {
        peer.metrics().record_probe_lost(TransportKind::Udp);
    }
    for _ in 0..expired.mtu_probes {
        peer.note_udp_mtu_probe_lost();
        record_mtu_probe(MtuProbeResult::Lost);
    }
    if expired.keepalive == 0 {
        return false;
    }
    let misses = session
        .consecutive_keepalive_misses
        .fetch_add(expired.keepalive, Ordering::Relaxed)
        + expired.keepalive;
    misses >= UDP_KEEPALIVE_MISS_CLOSE_THRESHOLD
}

async fn handle_frame(
    mut frame: pb::Frame,
    session: &Arc<UdpCryptoSession>,
    local_id: NodeIdentifier,
    peer: &PeerState,
    inbound: &InboundDispatch,
    level: ServiceLevel,
    max_frame_bytes: usize,
    compression: &super::super::compression::CompressionConfig,
    udp_mtu: usize,
) -> io::Result<()> {
    let decompress_started_at = Instant::now();
    let decompress_result = validate_and_decode_payload(&mut frame, max_frame_bytes, compression);
    record_transport_pipeline_stage(
        TransportKind::Udp,
        TransportPipelineStage::L1Decompress,
        decompress_started_at.elapsed(),
    );
    decompress_result?;
    let ty = match pb::FrameType::try_from(frame.frame_type) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    match ty {
        pb::FrameType::FrameData => {
            let class = pb::MessageClass::try_from(frame.message_class)
                .map(MessageClass::from)
                .unwrap_or(MessageClass::Regular);
            peer.metrics()
                .record_payload_recv(TransportKind::Udp, frame.payload.len());
            session.activity.note_rx();
            inbound.dispatch(InboundMessage::new(
                peer.node_id(),
                level,
                TransportKind::Udp,
                class,
                frame.payload,
            ));
        }
        pb::FrameType::FramePing | pb::FrameType::FrameKeepalive => {
            let pong = build_frame(
                local_id,
                peer.node_id(),
                level,
                FrameType::Pong,
                MessageClass::Regular,
                frame.ts_us,
                frame.payload.clone(),
            );
            session
                .send_frame(&pong, peer, udp_mtu.max(session.frame_datagram_mtu(&pong)))
                .await?;
        }
        pb::FrameType::FramePong => {
            let now = now_us();
            if now > frame.ts_us {
                let rtt = Duration::from_micros(now - frame.ts_us);
                peer.metrics().record_rtt(TransportKind::Udp, rtt);
                if let Some(pending) = session.pending.lock().take(frame.ts_us) {
                    if let Some(mtu) = pending.mtu_probe {
                        peer.confirm_udp_datagram_mtu(mtu);
                        record_mtu_probe(MtuProbeResult::Confirmed);
                    }
                    session
                        .consecutive_keepalive_misses
                        .store(0, Ordering::Relaxed);
                    peer.metrics().record_probe_delivered(TransportKind::Udp);
                    session.startup_probe_ready.notify_one();
                }
            }
        }
        pb::FrameType::FrameHello => {
            trace!(peer=%peer.node_id(), "received udp encrypted transport hello");
        }
        pb::FrameType::FrameDictionary | pb::FrameType::FrameDictionaryAck => {}
        pb::FrameType::FrameBye | pb::FrameType::FrameDuplicateNode => {}
    }
    Ok(())
}

struct PendingPings {
    inner: VecDeque<(u64, PendingPing)>,
    cap: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ExpiredPings {
    total: usize,
    keepalive: usize,
    mtu_probes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingPing {
    sent_at: Instant,
    mtu_probe: Option<usize>,
}

impl PendingPings {
    fn new(cap: usize) -> Self {
        Self {
            inner: VecDeque::with_capacity(cap),
            cap,
        }
    }

    fn insert(&mut self, ts: u64, mtu_probe: Option<usize>) -> Option<PendingPing> {
        if self.cap == 0 {
            return None;
        }
        let evicted = if self.inner.len() >= self.cap {
            self.inner.pop_front().map(|(_, pending)| pending)
        } else {
            None
        };
        self.inner.push_back((
            ts,
            PendingPing {
                sent_at: Instant::now(),
                mtu_probe,
            },
        ));
        evicted
    }

    fn take(&mut self, ts: u64) -> Option<PendingPing> {
        let idx = self
            .inner
            .iter()
            .position(|(pending_ts, _)| *pending_ts == ts)?;
        let (_, pending) = self.inner.remove(idx)?;
        Some(pending)
    }

    fn expire_older_than(&mut self, timeout: Duration) -> ExpiredPings {
        let now = Instant::now();
        let mut expired = ExpiredPings::default();
        while self
            .inner
            .front()
            .is_some_and(|(_, pending)| now.saturating_duration_since(pending.sent_at) >= timeout)
        {
            if let Some((_, pending)) = self.inner.pop_front() {
                expired.total += 1;
                expired.keepalive += usize::from(pending.mtu_probe.is_none());
                expired.mtu_probes += usize::from(pending.mtu_probe.is_some());
            }
        }
        expired
    }
}

enum MaybeInterval {
    Enabled(Interval),
    Disabled,
}

impl MaybeInterval {
    fn maybe(duration: Duration) -> Self {
        if duration.is_zero() {
            Self::Disabled
        } else {
            Self::Enabled(interval_at(TokioInstant::now(), duration))
        }
    }

    async fn tick(&mut self) {
        match self {
            Self::Enabled(interval) => {
                interval.tick().await;
            }
            Self::Disabled => std::future::pending::<()>().await,
        }
    }
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_socket_state() -> Arc<UdpSocketState> {
        Arc::new(UdpSocketState::from_prefixed(
            PrefixedUdpSocket::bind_ephemeral(
                SocketAddr::from(([127, 0, 0, 1], 9)),
                TransportKind::Udp,
            )
            .await
            .unwrap(),
        ))
    }

    async fn test_session() -> UdpCryptoSession {
        let state = test_socket_state().await;
        UdpCryptoSession::new(
            2,
            SocketAddr::from(([127, 0, 0, 1], 9)),
            state.socket.clone(),
            [7; 32],
            [7; 32],
            8,
        )
        .expect("test crypto session")
    }

    #[tokio::test]
    async fn memory_totals_count_incomplete_fragment_frames_and_exchanges() {
        let state = test_socket_state().await;
        let session = Arc::new(
            UdpCryptoSession::new(
                2,
                SocketAddr::from(([127, 0, 0, 1], 9)),
                state.socket.clone(),
                [7; 32],
                [7; 32],
                8,
            )
            .expect("test crypto session"),
        );
        for id in 1..=3u64 {
            let mut fragment = Vec::new();
            fragment.extend_from_slice(&UDP_FRAGMENT_MAGIC);
            fragment.extend_from_slice(&id.to_be_bytes());
            fragment.extend_from_slice(&0u16.to_be_bytes());
            fragment.extend_from_slice(&2u16.to_be_bytes());
            fragment.extend_from_slice(&100u32.to_be_bytes());
            fragment.extend_from_slice(&[0u8; 10]);
            assert!(matches!(
                session.accept_fragment(fragment, 16 * 1024),
                UdpFragmentOutcome::Pending
            ));
        }
        state.sessions.lock().await.insert(2, session);
        state
            .exchanges
            .lock()
            .await
            .insert(5, PeerNoiseExchange::default());

        let mut totals = UdpMemoryTotals::default();
        state.add_memory_totals(&mut totals);
        assert_eq!(totals.fragment_entries, 3);
        assert_eq!(totals.fragment_bytes, 300);
        assert_eq!(totals.key_exchanges, 1);
        assert!(!totals.sessions_skipped && !totals.exchanges_skipped);
    }

    #[test]
    fn initial_udp_budget_reserves_a_pppoe_safe_margin() {
        assert_eq!(initial_udp_datagram_mtu(1200), 1136);
        assert_eq!(initial_udp_datagram_mtu(600), UDP_MIN_DATAGRAM_MTU);
        assert_eq!(udp_datagram_mtu_ceiling(1200), 1436);
    }

    fn peer_for_udp_tests() -> Arc<PeerState> {
        PeerState::new(
            2,
            Duration::from_millis(250),
            Duration::from_secs(5),
            crate::metrics::MetricsTuning::default(),
            1024 * 1024,
        )
    }

    fn udp_probe_losses(peer: &PeerState) -> u32 {
        peer.metrics()
            .snapshot_per_transport()
            .get(&TransportKind::Udp)
            .map_or(0, |link| link.consecutive_probe_losses())
    }

    #[tokio::test]
    async fn lost_mtu_probe_does_not_count_as_probe_loss() {
        let session = test_session().await;
        let peer = peer_for_udp_tests();
        session.pending.lock().insert(1, Some(1200));
        let close = record_expired_udp_pending(&session, &peer, Duration::ZERO);
        assert!(!close, "a lost MTU probe is not a missed keepalive");
        assert_eq!(
            udp_probe_losses(&peer),
            0,
            "a lost MTU probe must not feed the probe-loss estimate"
        );
    }

    #[tokio::test]
    async fn mtu_probing_stops_after_consecutive_losses() {
        let peer = peer_for_udp_tests();
        peer.set_udp_datagram_mtu_limits(1136, 1436);
        peer.set_udp_mtu_probe_loss_limit(3);
        let interval = Duration::from_millis(1);
        let mut now = Instant::now();
        for _ in 0..3 {
            assert!(
                peer.claim_udp_datagram_mtu_probe(now, interval, 64)
                    .is_some()
            );
            peer.note_udp_mtu_probe_lost();
            now += Duration::from_millis(10);
        }
        assert_eq!(peer.claim_udp_datagram_mtu_probe(now, interval, 64), None);
        // A confirmed probe resets the streak and probing resumes.
        peer.confirm_udp_datagram_mtu(1200);
        now += Duration::from_millis(10);
        assert!(
            peer.claim_udp_datagram_mtu_probe(now, interval, 64)
                .is_some()
        );
        // The legacy limit of zero never stops probing.
        peer.set_udp_mtu_probe_loss_limit(0);
        for _ in 0..10 {
            peer.note_udp_mtu_probe_lost();
        }
        now += Duration::from_millis(10);
        assert!(
            peer.claim_udp_datagram_mtu_probe(now, interval, 64)
                .is_some()
        );
    }

    #[tokio::test]
    async fn lost_plain_keepalive_still_counts_as_probe_loss() {
        let session = test_session().await;
        let peer = peer_for_udp_tests();
        session.pending.lock().insert(1, None);
        let close = record_expired_udp_pending(&session, &peer, Duration::ZERO);
        assert!(!close);
        assert_eq!(udp_probe_losses(&peer), 1);
    }

    #[tokio::test]
    async fn mtu_probe_frame_fills_the_candidate_datagram() {
        let session = test_session().await;
        let frame = udp_mtu_probe_frame(1, 2, ServiceLevel::BestEffort, 1, 1200, &session);

        assert!(session.frame_datagram_mtu(&frame) <= 1200);
        assert!(session.frame_datagram_mtu(&frame) > 1200 - 8);
    }

    #[tokio::test]
    async fn oversized_data_frame_fragments_and_reassembles_out_of_order() {
        let session = test_session().await;
        let body = Bytes::from(vec![0xab; 4096]);
        let frame = build_frame(
            1,
            2,
            ServiceLevel::BestEffort,
            FrameType::Data,
            MessageClass::HighPriority,
            1,
            body.clone(),
        );
        let fragments = session
            .encrypt_data_frame(&frame, 575)
            .expect("fragment oversized frame");
        assert!(fragments.len() > 1);

        let mut reassembled = None;
        for (_, fragment) in fragments.into_iter().rev() {
            if let UdpFragmentOutcome::Whole(frame) =
                session.accept_fragment(fragment.to_vec(), 16 * 1024)
            {
                reassembled = Some(frame);
            }
        }
        let decoded = pb::Frame::decode(reassembled.expect("reassembled frame").as_slice())
            .expect("decoded transport frame");
        assert_eq!(decoded.payload, body);
    }

    #[tokio::test]
    async fn refragmented_udp_data_reassembles_without_losing_the_original_frame() {
        let session = test_session().await;
        let body = Bytes::from(vec![0xcd; 4096]);
        let frame = build_frame(
            1,
            2,
            ServiceLevel::BestEffort,
            FrameType::Data,
            MessageClass::HighPriority,
            1,
            body.clone(),
        );
        let mut fragments = session
            .encrypt_data_frame(&frame, 575)
            .expect("fragment oversized frame");
        let (_, first_outer_fragment) = fragments.remove(0);
        let nested = session
            .encrypt_plaintext_or_fragments(1, 2, first_outer_fragment, 300)
            .expect("refragment rejected datagram");

        let mut reassembled = None;
        for (_, nested_fragment) in nested.into_iter().rev() {
            if let UdpFragmentOutcome::Whole(outer_fragment) =
                session.accept_fragment(nested_fragment.to_vec(), 16 * 1024)
            {
                if let UdpFragmentOutcome::Whole(frame) =
                    session.accept_fragment(outer_fragment, 16 * 1024)
                {
                    reassembled = Some(frame);
                }
            }
        }
        for (_, outer_fragment) in fragments {
            if let UdpFragmentOutcome::Whole(frame) =
                session.accept_fragment(outer_fragment.to_vec(), 16 * 1024)
            {
                reassembled = Some(frame);
            }
        }

        let decoded = pb::Frame::decode(reassembled.expect("reassembled frame").as_slice())
            .expect("decoded transport frame");
        assert_eq!(decoded.payload, body);
    }

    #[test]
    fn replay_window_accepts_new_and_rejects_duplicates() {
        let mut replay = ReplayWindow::default();

        assert!(replay.accept(10));
        assert!(!replay.accept(10));
        assert!(replay.accept(9));
        assert!(!replay.accept(9));
        assert!(replay.accept(11));
        assert!(replay.accept(1));
        assert!(!replay.accept(1));
        assert!(replay.accept(200));
        assert!(!replay.accept(11));
    }

    #[test]
    fn packet_header_roundtrips() {
        let header = UdpPacketHeader {
            kind: UdpPacketKind::Data,
            src: 1,
            dst: 2,
            seq: 42,
        };
        let encoded = header.encode();

        assert_eq!(
            UdpPacketHeader::decode(&[encoded.as_slice(), &[0; TAG_LEN]].concat())
                .unwrap()
                .seq,
            42
        );
    }

    #[test]
    fn pending_expiration_counts_keepalives_separately() {
        let mut pending = PendingPings::new(4);

        pending.insert(1, None);
        pending.insert(2, Some(1200));

        let expired = pending.expire_older_than(Duration::ZERO);
        assert_eq!(expired.total, 2);
        assert_eq!(expired.keepalive, 1);
        assert_eq!(expired.mtu_probes, 1);
    }

    use crate::manager::ConnectionManager;
    use crate::session_metrics::session_metrics_snapshot;
    use crate::udp_binding::UDP_BINDING_EXPORTER_LEN;

    fn test_binding(seed: u8) -> UdpBinding {
        UdpBinding::from_exporter(&[seed; UDP_BINDING_EXPORTER_LEN])
    }

    fn test_addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn kex_count(event: UdpKexEvent) -> u64 {
        session_metrics_snapshot().udp_kex_count(event)
    }

    /// A live reliable stream to `peer` carrying `binding`.
    fn install_bound_stream(peer: &PeerState, transport: TransportKind, binding: UdpBinding) {
        let budget = crate::adaptive_queue::AdaptiveQueueBudget::new(1024 * 1024);
        let (tx, rx) = crate::adaptive_queue::AdaptiveQueueSender::new(budget.split(1024 * 1024));
        std::mem::forget(rx);
        peer.install_stream(
            ActiveStream::new(
                transport,
                Some(test_addr(40000)),
                tx,
                CancellationToken::new(),
                true,
            )
            .with_udp_binding(Some(binding)),
        );
    }

    /// An initiator exchange whose init packet is the marker `0xaa`.
    fn test_initiator_exchange() -> PeerNoiseExchange {
        let mut initiator = new_noise_initiator(1, 2, &test_binding(1), 1_000).unwrap();
        initiator.packet = vec![0xaa];
        PeerNoiseExchange {
            initiator: Some(initiator),
            peer_addr: Some(test_addr(64742)),
            local_initiated: true,
            ..PeerNoiseExchange::default()
        }
    }

    fn hello_datagram(
        seal: &UdpCryptoSession,
        src: NodeIdentifier,
        dst: NodeIdentifier,
    ) -> Vec<u8> {
        let frame = build_frame(
            src,
            dst,
            ServiceLevel::BestEffort,
            FrameType::Hello,
            MessageClass::Regular,
            1,
            Bytes::new(),
        );
        seal.encrypt_frame(&frame, 1200).unwrap()
    }

    #[tokio::test]
    async fn noise_init_without_binding_is_dropped() {
        // Gap 1 regression: an init from a peer that shares no live
        // post-quantum stream (here: only a classical TCP stream) gets no
        // answer and leaves no handshake state.
        let (mgr, _rx) = ConnectionManager::test_with_live_streams(6, 1, &[TransportKind::Tcp]);
        let state = test_socket_state().await;
        let init = new_noise_initiator(1, 6, &test_binding(5), 1_000).unwrap();
        let before = kex_count(UdpKexEvent::InitNoBinding);
        handle_udp_datagram(&state, &mgr.inner, &init.packet, test_addr(41001))
            .await
            .unwrap();
        assert!(kex_count(UdpKexEvent::InitNoBinding) > before);
        assert!(state.exchanges.lock().await.get(&1).is_none());

        // Once a live stream carries the matching binding, the same init is answered.
        install_bound_stream(
            &mgr.inner.get_peer(1).unwrap(),
            TransportKind::Kcp,
            test_binding(5),
        );
        handle_udp_datagram(&state, &mgr.inner, &init.packet, test_addr(41001))
            .await
            .unwrap();
        assert!(
            state
                .exchanges
                .lock()
                .await
                .get(&1)
                .is_some_and(|exchange| exchange.responder.is_some())
        );
    }

    #[tokio::test]
    async fn kex_budget_is_not_spent_on_unbound_inits_or_unmatched_responses() {
        // Inits with no live binding and responses with no matching init are
        // dropped by map lookups alone. A spoofed-source flood of them must not
        // drain the global handshake budget that a real peer's init needs.
        let (mgr, _rx) = ConnectionManager::test_with_live_streams(6, 1, &[TransportKind::Tcp]);
        let state = test_socket_state().await;
        let flood = (KEY_EXCHANGE_GLOBAL_BURST as usize) * 2;
        let unbound = new_noise_initiator(1, 6, &test_binding(7), 1_000).unwrap();
        for i in 0..flood {
            let source = SocketAddr::from(([10, 0, (i / 250) as u8, (i % 250) as u8 + 1], 40_000));
            let _ = handle_udp_datagram(&state, &mgr.inner, &unbound.packet, source).await;
            let stray = build_noise_resp(1, 6, i as u64 + 1, &[0u8; NOISE_MSG2_LEN]);
            let _ = handle_udp_datagram(&state, &mgr.inner, &stray, source).await;
        }

        install_bound_stream(
            &mgr.inner.get_peer(1).unwrap(),
            TransportKind::Kcp,
            test_binding(5),
        );
        let init = new_noise_initiator(1, 6, &test_binding(5), 2_000).unwrap();
        handle_udp_datagram(&state, &mgr.inner, &init.packet, test_addr(41001))
            .await
            .unwrap();
        assert!(
            state
                .exchanges
                .lock()
                .await
                .get(&1)
                .is_some_and(|exchange| exchange.responder.is_some()),
            "a real init must still be answered after the flood"
        );
    }

    #[tokio::test]
    async fn noise_handshake_roundtrip_yields_matching_keys() {
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let (low_binding, high_binding) = (test_binding(3), test_binding(3));
        let now = Instant::now();
        let (tx, mut rx) = oneshot::channel();
        let init =
            begin_noise_exchange_at(&low, 1, 6, test_addr(41006), &low_binding, tx, now, 1_000)
                .await
                .unwrap();
        assert_eq!(init.len(), 1);
        let init_header = UdpPacketHeader::decode(&init[0]).unwrap();
        assert_eq!(init_header.kind, UdpPacketKind::NoiseInit);
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &high_binding,
            &init[0],
            init_header,
            now,
        )
        .await
        .unwrap();
        assert_eq!(resp.len(), 1);
        let resp_header = UdpPacketHeader::decode(&resp[0]).unwrap();
        assert_eq!(resp_header.kind, UdpPacketKind::NoiseResp);
        assert_eq!(resp_header.seq, init_header.seq);
        let promote = accept_noise_resp(&low, 1, 6, test_addr(41006), &resp[0], resp_header)
            .await
            .unwrap()
            .expect("the initiator promotes on the response");
        {
            let exchanges = high.exchanges.lock().await;
            let candidate = exchanges
                .get(&1)
                .and_then(|exchange| exchange.responder.as_ref())
                .expect("responder candidate");
            assert_eq!(promote.seal_key, candidate.open_key);
            assert_eq!(promote.open_key, candidate.seal_key);
            assert_eq!(promote.exchange_id, candidate.exchange_id);
        }
        assert_ne!(promote.seal_key, promote.open_key);
        assert!(promote.is_dialer);
        assert!(low.exchanges.lock().await.get(&6).is_none());
        for waiter in promote.waiters {
            let _ = waiter.send(Ok(()));
        }
        assert!(matches!(rx.try_recv(), Ok(Ok(()))));
    }

    #[tokio::test]
    async fn noise_handshake_datagrams_are_small() {
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let now = Instant::now();
        let (tx, _rx) = oneshot::channel();
        let init =
            begin_noise_exchange_at(&low, 1, 6, test_addr(41006), &test_binding(3), tx, now, 1)
                .await
                .unwrap();
        let header = UdpPacketHeader::decode(&init[0]).unwrap();
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &test_binding(3),
            &init[0],
            header,
            now,
        )
        .await
        .unwrap();
        assert_eq!(init[0].len(), NOISE_INIT_DATAGRAM_LEN);
        assert_eq!(resp[0].len(), NOISE_RESP_DATAGRAM_LEN);
        assert_eq!(NOISE_INIT_DATAGRAM_LEN, 84);
        assert_eq!(NOISE_RESP_DATAGRAM_LEN, 68);
        const {
            assert!(DISCRIMINATOR_LEN + NOISE_INIT_DATAGRAM_LEN < 150);
            assert!(DISCRIMINATOR_LEN + NOISE_RESP_DATAGRAM_LEN < 150);
        }
    }

    #[tokio::test]
    async fn noise_init_with_a_different_psk_is_rejected() {
        let high = test_socket_state().await;
        let now = Instant::now();
        let init = new_noise_initiator(1, 6, &test_binding(3), 1_000).unwrap();
        let header = UdpPacketHeader::decode(&init.packet).unwrap();
        let wrong = test_binding(4);
        let error = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &wrong,
            &init.packet,
            header,
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // The right PSK under a different responder id (prologue) fails too.
        let right = test_binding(3);
        let error = accept_noise_init_at(
            &high,
            7,
            1,
            test_addr(41001),
            &right,
            &init.packet,
            header,
            now,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(high.exchanges.lock().await.is_empty());
        // Failed attempts burn no replay state: the genuine pairing still works.
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &right,
            &init.packet,
            header,
            now,
        )
        .await
        .unwrap();
        assert_eq!(resp.len(), 1);
    }

    #[tokio::test]
    async fn replayed_noise_init_is_rejected() {
        let high = test_socket_state().await;
        let responder_binding = test_binding(3);
        let now = Instant::now();
        let first = new_noise_initiator(1, 6, &test_binding(3), 1_000).unwrap();
        let first_header = UdpPacketHeader::decode(&first.packet).unwrap();
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &responder_binding,
            &first.packet,
            first_header,
            now,
        )
        .await
        .unwrap();
        assert_eq!(resp.len(), 1);

        // A different, valid init with an older timestamp is a replay.
        let older = new_noise_initiator(1, 6, &test_binding(3), 500).unwrap();
        let older_header = UdpPacketHeader::decode(&older.packet).unwrap();
        let before = kex_count(UdpKexEvent::InitReplayed);
        let answer = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &responder_binding,
            &older.packet,
            older_header,
            now,
        )
        .await
        .unwrap();
        assert!(answer.is_empty());
        assert!(kex_count(UdpKexEvent::InitReplayed) > before);
        assert_eq!(
            high.exchanges
                .lock()
                .await
                .get(&1)
                .unwrap()
                .responder
                .as_ref()
                .unwrap()
                .handshake_id,
            first_header.seq
        );

        // Once the candidate is gone, a byte-identical copy of the first init is a replay too.
        high.exchanges.lock().await.remove(&1);
        let answer = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &responder_binding,
            &first.packet,
            first_header,
            now,
        )
        .await
        .unwrap();
        assert!(answer.is_empty());
        assert!(high.exchanges.lock().await.get(&1).is_none());
    }

    #[tokio::test]
    async fn duplicate_noise_init_resends_cached_response_without_new_dh() {
        let high = test_socket_state().await;
        let responder_binding = test_binding(3);
        let now = Instant::now();
        let init = new_noise_initiator(1, 6, &test_binding(3), 1_000).unwrap();
        let header = UdpPacketHeader::decode(&init.packet).unwrap();
        let accept = |at: Instant| {
            let high = high.clone();
            let binding = responder_binding.clone();
            let packet = init.packet.clone();
            async move {
                accept_noise_init_at(&high, 6, 1, test_addr(41001), &binding, &packet, header, at)
                    .await
                    .unwrap()
            }
        };
        let first = accept(now).await;
        assert_eq!(first.len(), 1);
        assert!(
            accept(now + Duration::from_millis(100)).await.is_empty(),
            "paced"
        );
        for k in 1..=UDP_KEX_MAX_RETRANSMITS {
            let resent = accept(now + UDP_NOISE_RESP_MIN_RESEND_INTERVAL * k).await;
            assert_eq!(resent, first, "resend {k} is the cached response");
        }
        let capped =
            accept(now + UDP_NOISE_RESP_MIN_RESEND_INTERVAL * (UDP_KEX_MAX_RETRANSMITS + 1)).await;
        assert!(capped.is_empty(), "resends are capped");
    }

    #[tokio::test]
    async fn lower_node_answers_a_higher_init_with_its_own_pending_init() {
        // The lower node ignores the higher node's init while its own is
        // pending, but that init just proved the path works: the lower node
        // puts its own init on the wire again (paced) so the higher node can
        // yield to it, instead of wasting the delivery until its backoff ends.
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let binding = test_binding(3);
        let t0 = Instant::now();
        let (low_tx, _low_rx) = oneshot::channel();
        let (high_tx, _high_rx) = oneshot::channel();
        let low_init =
            begin_noise_exchange_at(&low, 1, 6, test_addr(41006), &binding, low_tx, t0, 1_000)
                .await
                .unwrap()
                .pop()
                .unwrap();
        let high_init =
            begin_noise_exchange_at(&high, 6, 1, test_addr(41001), &binding, high_tx, t0, 1_000)
                .await
                .unwrap()
                .pop()
                .unwrap();
        let header = UdpPacketHeader::decode(&high_init).unwrap();

        // Right after our own send: nothing extra.
        let immediate = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &binding,
            &high_init,
            header,
            t0 + Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert!(immediate.is_empty());

        // A base interval later the delivery triggers our own init again,
        // and never a response to the higher node's init.
        let later = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &binding,
            &high_init,
            header,
            t0 + UDP_KEX_RETRANSMIT_INTERVAL,
        )
        .await
        .unwrap();
        assert_eq!(later, vec![low_init]);
        assert!(
            low.exchanges
                .lock()
                .await
                .get(&6)
                .unwrap()
                .responder
                .is_none()
        );
    }

    #[tokio::test]
    async fn lower_node_resends_its_init_only_for_an_authentic_fresh_init_from_the_dial_address() {
        // The binding id and header are cleartext: anyone can forge a
        // NoiseInit that reaches branch (b). Such a packet must neither make
        // the lower node send its init to an arbitrary source nor spend the
        // init's retransmit budget.
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let low_binding = test_binding(3);
        let high_binding = test_binding(3);
        let t0 = Instant::now();
        let (low_tx, _low_rx) = oneshot::channel();
        let (high_tx, _high_rx) = oneshot::channel();
        let low_init = begin_noise_exchange_at(
            &low,
            1,
            6,
            test_addr(41006),
            &low_binding,
            low_tx,
            t0,
            1_000,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        let high_init = begin_noise_exchange_at(
            &high,
            6,
            1,
            test_addr(41001),
            &high_binding,
            high_tx,
            t0,
            5_000,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        let header = UdpPacketHeader::decode(&high_init).unwrap();
        let at = t0 + UDP_KEX_RETRANSMIT_INTERVAL;
        let sends =
            |result: io::Result<Vec<Vec<u8>>>| result.is_ok_and(|packets| !packets.is_empty());

        // A forged init: right header and binding id, garbage ciphertext.
        let mut forged = high_init.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0x5a;
        let result = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &low_binding,
            &forged,
            header,
            at,
        )
        .await;
        assert!(!sends(result), "a forged init must not trigger a resend");

        // A genuine init arriving from somewhere other than the dial address.
        let result = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(9_999),
            &low_binding,
            &high_init,
            header,
            at,
        )
        .await;
        assert!(!sends(result), "a resend must only go to the dial address");

        // A genuine init that is a replay (older than the watermark).
        assert!(low_binding.accept_init_timestamp_ns(4_000));
        let replay_binding = test_binding(3);
        assert!(replay_binding.accept_init_timestamp_ns(9_000));
        let result = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &replay_binding,
            &high_init,
            header,
            at,
        )
        .await;
        assert!(!sends(result), "a replayed init must not trigger a resend");

        // None of the above spent the budget: the genuine, fresh init from
        // the dial address still gets the resend at the same instant.
        let later = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &low_binding,
            &high_init,
            header,
            at,
        )
        .await
        .unwrap();
        assert_eq!(later, vec![low_init]);
        let exchanges = low.exchanges.lock().await;
        let exchange = exchanges.get(&6).unwrap();
        assert_eq!(exchange.init_budget.retransmits, 1);
        assert!(exchange.responder.is_none());
    }

    #[tokio::test]
    async fn redial_to_a_new_address_starts_a_fresh_init() {
        // The responder's duplicate-init cache lives on one socket but the
        // replay watermark on the binding: re-sending the same init to a new
        // address would be rejected there as a replay. A dial to a new
        // address therefore builds a new init.
        let state = test_socket_state().await;
        let binding = test_binding(3);
        let t0 = Instant::now();
        let (first_tx, _first_rx) = oneshot::channel();
        let (second_tx, _second_rx) = oneshot::channel();
        let first = begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(41006),
            &binding,
            first_tx,
            t0,
            1_000,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        let second = begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(42006),
            &binding,
            second_tx,
            t0 + Duration::from_secs(1),
            2_000,
        )
        .await
        .unwrap()
        .pop()
        .expect("a dial to a new address sends an init at once");
        assert_ne!(
            UdpPacketHeader::decode(&first).unwrap().seq,
            UdpPacketHeader::decode(&second).unwrap().seq,
        );
        let exchanges = state.exchanges.lock().await;
        let exchange = exchanges.get(&6).unwrap();
        assert_eq!(exchange.peer_addr, Some(test_addr(42006)));
        assert_eq!(exchange.waiters.len(), 2);
    }

    #[tokio::test]
    async fn noise_init_with_a_rewritten_handshake_id_is_rejected() {
        // The handshake id rides in the cleartext header. It is bound into the
        // prologue, so an on-path rewrite fails msg1 instead of producing a
        // response the real initiator would ignore.
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let binding = test_binding(3);
        let t0 = Instant::now();
        let (low_tx, _low_rx) = oneshot::channel();
        let mut init =
            begin_noise_exchange_at(&low, 1, 6, test_addr(41006), &binding, low_tx, t0, 1_000)
                .await
                .unwrap()
                .pop()
                .unwrap();
        let mut header = UdpPacketHeader::decode(&init).unwrap();
        header.seq = header.seq.wrapping_add(1).max(1);
        init[..HEADER_LEN].copy_from_slice(&header.encode());
        let result =
            accept_noise_init_at(&high, 6, 1, test_addr(41001), &binding, &init, header, t0).await;
        assert!(result.is_err(), "rewritten handshake id must fail msg1");
        assert!(
            high.exchanges
                .lock()
                .await
                .get(&1)
                .is_none_or(|exchange| exchange.responder.is_none())
        );
    }

    #[tokio::test]
    async fn simultaneous_initiation_tie_break_converges() {
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let (low_binding, high_binding) = (test_binding(3), test_binding(3));
        let now = Instant::now();
        let (low_tx, _low_rx) = oneshot::channel();
        let (high_tx, _high_rx) = oneshot::channel();
        let low_init = begin_noise_exchange_at(
            &low,
            1,
            6,
            test_addr(41006),
            &low_binding,
            low_tx,
            now,
            1_000,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        let high_init = begin_noise_exchange_at(
            &high,
            6,
            1,
            test_addr(41001),
            &high_binding,
            high_tx,
            now,
            1_000,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();

        // The lower node keeps its own init and ignores the higher node's.
        let high_header = UdpPacketHeader::decode(&high_init).unwrap();
        let ignored = accept_noise_init_at(
            &low,
            1,
            6,
            test_addr(41006),
            &low_binding,
            &high_init,
            high_header,
            now,
        )
        .await
        .unwrap();
        assert!(ignored.is_empty());
        assert!(
            low.exchanges
                .lock()
                .await
                .get(&6)
                .unwrap()
                .responder
                .is_none()
        );

        // The higher node yields and answers the lower node's init.
        let low_header = UdpPacketHeader::decode(&low_init).unwrap();
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &high_binding,
            &low_init,
            low_header,
            now,
        )
        .await
        .unwrap();
        assert_eq!(resp.len(), 1);
        {
            let exchanges = high.exchanges.lock().await;
            let exchange = exchanges.get(&1).unwrap();
            assert!(exchange.initiator.is_none());
            assert!(exchange.responder.is_some());
            assert_eq!(
                exchange.waiters.len(),
                1,
                "the higher node's dial waits on the candidate"
            );
        }
        let resp_header = UdpPacketHeader::decode(&resp[0]).unwrap();
        let low_promote = accept_noise_resp(&low, 1, 6, test_addr(41006), &resp[0], resp_header)
            .await
            .unwrap()
            .unwrap();

        // The lower node's first Data packet confirms the higher node's candidate.
        let high_promote = {
            let mut exchanges = high.exchanges.lock().await;
            let exchange = exchanges.get_mut(&1).unwrap();
            assert_eq!(
                exchange.responder.as_ref().unwrap().open_key,
                low_promote.seal_key
            );
            confirm_responder_candidate(exchange, 1, test_addr(41001)).unwrap()
        };
        assert_eq!(high_promote.seal_key, low_promote.open_key);
        assert_eq!(high_promote.open_key, low_promote.seal_key);
        assert_eq!(high_promote.waiters.len(), 1);
        assert!(high_promote.is_dialer, "the higher node dialled too");
    }

    #[tokio::test]
    async fn responder_keeps_existing_session_until_key_confirmation() {
        let (mgr, _rx) = ConnectionManager::test_with_live_streams(6, 1, &[]);
        let high = test_socket_state().await;
        let low = test_socket_state().await;
        let old = Arc::new(
            UdpCryptoSession::new(
                1,
                test_addr(41001),
                high.socket.clone(),
                [7; 32],
                [8; 32],
                8,
            )
            .unwrap(),
        );
        high.insert_session(old.clone()).await;

        let now = Instant::now();
        let (tx, _rx) = oneshot::channel();
        let init = begin_noise_exchange_at(
            &low,
            1,
            6,
            test_addr(41006),
            &test_binding(3),
            tx,
            now,
            1_000,
        )
        .await
        .unwrap();
        let header = UdpPacketHeader::decode(&init[0]).unwrap();
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &test_binding(3),
            &init[0],
            header,
            now,
        )
        .await
        .unwrap();
        let resp_header = UdpPacketHeader::decode(&resp[0]).unwrap();
        let low_promote = accept_noise_resp(&low, 1, 6, test_addr(41006), &resp[0], resp_header)
            .await
            .unwrap()
            .unwrap();

        // A Data packet under unrelated keys replaces nothing.
        let forger =
            UdpCryptoSession::new(6, test_addr(41006), low.socket.clone(), [9; 32], [9; 32], 8)
                .unwrap();
        let _ = handle_udp_datagram(
            &high,
            &mgr.inner,
            &hello_datagram(&forger, 1, 6),
            test_addr(41001),
        )
        .await;
        assert!(Arc::ptr_eq(&high.session(1).await.unwrap(), &old));
        assert!(
            high.exchanges
                .lock()
                .await
                .get(&1)
                .is_some_and(|exchange| exchange.responder.is_some())
        );

        // The initiator's first Data packet under the new keys promotes the candidate.
        let initiator = UdpCryptoSession::new(
            6,
            test_addr(41006),
            low.socket.clone(),
            low_promote.seal_key,
            low_promote.open_key,
            8,
        )
        .unwrap();
        let _ = handle_udp_datagram(
            &high,
            &mgr.inner,
            &hello_datagram(&initiator, 1, 6),
            test_addr(41001),
        )
        .await;
        let current = high.session(1).await.expect("promoted session");
        assert!(!Arc::ptr_eq(&current, &old));
        assert!(high.exchanges.lock().await.get(&1).is_none());
    }

    #[tokio::test]
    async fn session_teardown_keeps_an_in_flight_handshake() {
        let state = test_socket_state().await;
        let session = Arc::new(
            UdpCryptoSession::new(
                1,
                test_addr(41001),
                state.socket.clone(),
                [7; 32],
                [7; 32],
                8,
            )
            .unwrap(),
        );
        state.insert_session(session.clone()).await;
        let responder_binding = test_binding(3);
        let now = Instant::now();
        let init = new_noise_initiator(1, 6, &test_binding(3), 1_000).unwrap();
        let header = UdpPacketHeader::decode(&init.packet).unwrap();
        let resp = accept_noise_init_at(
            &state,
            6,
            1,
            test_addr(41001),
            &responder_binding,
            &init.packet,
            header,
            now,
        )
        .await
        .unwrap();

        state.remove_session_if_current(1, &session).await;
        assert!(state.session(1).await.is_none());
        assert!(
            state
                .exchanges
                .lock()
                .await
                .get(&1)
                .is_some_and(|exchange| exchange.responder.is_some()),
            "a dying old session must not drop the pending handshake"
        );
        // The initiator's retransmit still gets the cached answer, not a replay rejection.
        let resent = accept_noise_init_at(
            &state,
            6,
            1,
            test_addr(41001),
            &responder_binding,
            &init.packet,
            header,
            now + UDP_NOISE_RESP_MIN_RESEND_INTERVAL,
        )
        .await
        .unwrap();
        assert_eq!(resent, resp);
    }

    #[tokio::test]
    async fn expired_responder_candidate_is_reaped() {
        let state = test_socket_state().await;
        let now = Instant::now();
        let init = new_noise_initiator(1, 6, &test_binding(3), 1_000).unwrap();
        let header = UdpPacketHeader::decode(&init.packet).unwrap();
        accept_noise_init_at(
            &state,
            6,
            1,
            test_addr(41001),
            &test_binding(3),
            &init.packet,
            header,
            now,
        )
        .await
        .unwrap();
        let (batches, keep_armed) = collect_exchange_retransmits_at(&state, 6, now).await;
        assert!(
            batches.is_empty(),
            "the responder never retransmits on its own"
        );
        assert!(
            keep_armed,
            "a live candidate keeps the loop armed for its expiry"
        );
        let before = kex_count(UdpKexEvent::CandidateExpired);
        let (_, keep_armed) =
            collect_exchange_retransmits_at(&state, 6, now + UDP_NOISE_CANDIDATE_TTL).await;
        assert!(!keep_armed);
        assert!(kex_count(UdpKexEvent::CandidateExpired) > before);
        assert!(state.exchanges.lock().await.get(&1).is_none());
    }

    #[tokio::test]
    async fn legacy_kind_datagram_is_dropped_and_counted() {
        let (mgr, _rx) = ConnectionManager::test_with_live_streams(6, 1, &[]);
        let state = test_socket_state().await;
        let before = kex_count(UdpKexEvent::LegacyKindDropped);
        for kind in [LEGACY_KEY_OFFER_KIND, LEGACY_KEY_READY_KIND] {
            let mut legacy = vec![0u8; HEADER_LEN + 64];
            legacy[..4].copy_from_slice(&MAGIC);
            legacy[4..6].copy_from_slice(&1u16.to_be_bytes());
            legacy[6..8].copy_from_slice(&6u16.to_be_bytes());
            legacy[8..16].copy_from_slice(&9u64.to_be_bytes());
            legacy[16] = kind;
            let error = handle_udp_datagram(&state, &mgr.inner, &legacy, test_addr(41001))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        assert!(kex_count(UdpKexEvent::LegacyKindDropped) >= before + 2);
        assert!(state.exchanges.lock().await.is_empty());
    }

    #[tokio::test]
    async fn dial_without_binding_fails_without_sending() {
        // A live classical stream exists, but it carries no binding.
        let (mgr, _rx) = ConnectionManager::test_with_live_streams(1, 6, &[TransportKind::Tcp]);
        let state = test_socket_state().await;
        let Err(error) = start_noise_exchange(&mgr.inner, state.clone(), 6, test_addr(41006)).await
        else {
            panic!("a dial without a post-quantum binding must fail");
        };
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert!(
            !super::super::should_remove_failed_address(&error),
            "the address is kept"
        );
        assert!(state.exchanges.lock().await.is_empty());
    }

    #[tokio::test]
    async fn promoted_handshake_stops_retransmitting() {
        let low = test_socket_state().await;
        let high = test_socket_state().await;
        let now = Instant::now();
        let (tx, _rx) = oneshot::channel();
        let init = begin_noise_exchange_at(
            &low,
            1,
            6,
            test_addr(41006),
            &test_binding(3),
            tx,
            now,
            1_000,
        )
        .await
        .unwrap();
        let header = UdpPacketHeader::decode(&init[0]).unwrap();
        let resp = accept_noise_init_at(
            &high,
            6,
            1,
            test_addr(41001),
            &test_binding(3),
            &init[0],
            header,
            now,
        )
        .await
        .unwrap();
        let resp_header = UdpPacketHeader::decode(&resp[0]).unwrap();
        assert!(
            accept_noise_resp(&low, 1, 6, test_addr(41006), &resp[0], resp_header)
                .await
                .unwrap()
                .is_some()
        );
        let (batches, keep_armed) =
            collect_exchange_retransmits_at(&low, 1, now + UDP_KEX_RETRANSMIT_MAX_INTERVAL).await;
        assert!(batches.is_empty());
        assert!(!keep_armed);
        // A late duplicate response finds no init.
        assert!(
            accept_noise_resp(&low, 1, 6, test_addr(41006), &resp[0], resp_header)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn duplicate_noise_init_packets_are_paced() {
        let mut exchange = test_initiator_exchange();
        let now = Instant::now();
        assert_eq!(
            exchange_packets_due(&mut exchange, now, 1, 2),
            vec![vec![0xaa]]
        );
        assert!(exchange_packets_due(&mut exchange, now, 1, 2).is_empty());
        assert_eq!(
            exchange_packets_due(&mut exchange, now + UDP_KEX_RETRANSMIT_MAX_INTERVAL, 1, 2),
            vec![vec![0xaa]]
        );
        assert!(
            exchange_packets_due(&mut exchange, now + UDP_KEX_RETRANSMIT_MAX_INTERVAL, 1, 2)
                .is_empty()
        );
    }

    #[test]
    fn noise_init_retransmit_attempts_are_capped() {
        let mut exchange = test_initiator_exchange();
        let now = Instant::now();
        assert_eq!(
            exchange_packets_due(&mut exchange, now, 1, 2),
            vec![vec![0xaa]]
        );
        exchange.init_budget.retransmits = UDP_KEX_MAX_RETRANSMITS;
        exchange.init_budget.last_sent = Some(now - UDP_KEX_RETRANSMIT_MAX_INTERVAL);
        assert!(
            exchange_packets_due(&mut exchange, now + UDP_KEX_RETRANSMIT_MAX_INTERVAL, 1, 2)
                .is_empty()
        );
    }

    #[test]
    fn noise_init_retransmit_age_is_capped() {
        let mut exchange = test_initiator_exchange();
        let now = Instant::now();
        assert_eq!(
            exchange_packets_due(&mut exchange, now, 1, 2),
            vec![vec![0xaa]]
        );
        assert!(
            exchange_packets_due(&mut exchange, now + UDP_KEX_MAX_RETRANSMIT_AGE, 1, 2).is_empty()
        );
    }

    #[tokio::test]
    async fn exchange_retransmit_collector_respects_packet_pacing() {
        let state = test_socket_state().await;
        let mut exchange = test_initiator_exchange();
        assert_eq!(
            exchange_packets_due(&mut exchange, Instant::now(), 1, 2),
            vec![vec![0xaa]]
        );
        state.exchanges.lock().await.insert(2, exchange);

        let (batches, keep_armed) = collect_exchange_retransmits(&state, 1).await;
        assert!(batches.is_empty());
        assert!(keep_armed);

        {
            let mut exchanges = state.exchanges.lock().await;
            let exchange = exchanges.get_mut(&2).unwrap();
            exchange.init_budget.last_sent = Some(Instant::now() - UDP_KEX_RETRANSMIT_MAX_INTERVAL);
        }

        let (batches, keep_armed) = collect_exchange_retransmits(&state, 1).await;
        assert!(keep_armed);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].peer_node, 2);
        assert_eq!(batches[0].packets, vec![vec![0xaa]]);

        let (batches, keep_armed) = collect_exchange_retransmits(&state, 1).await;
        assert!(batches.is_empty());
        assert!(keep_armed);
    }

    #[tokio::test]
    async fn exchange_retransmit_collector_stops_after_budget_exhaustion() {
        let state = test_socket_state().await;
        let mut exchange = test_initiator_exchange();
        let first_sent = Instant::now() - UDP_KEX_RETRANSMIT_INTERVAL;
        exchange.init_budget.first_sent = Some(first_sent);
        exchange.init_budget.last_sent = Some(first_sent);
        exchange.init_budget.retransmits = UDP_KEX_MAX_RETRANSMITS;
        let (tx, mut rx) = oneshot::channel();
        exchange.waiters.push(tx);
        state.exchanges.lock().await.insert(2, exchange);

        let (batches, keep_armed) = collect_exchange_retransmits(&state, 1).await;
        assert!(batches.is_empty());
        assert!(keep_armed);

        let (batches, keep_armed) = collect_exchange_retransmits(&state, 1).await;
        assert!(batches.is_empty());
        assert!(!keep_armed);
        assert!(state.exchanges.lock().await.is_empty());
        assert!(matches!(rx.try_recv(), Ok(Err(_))), "the dial waiter fails");
    }

    #[tokio::test]
    async fn redial_replaces_an_exhausted_exchange_instead_of_joining_it() {
        // The retransmit loop only reaps an exhausted init on its next tick. A
        // dial that lands in that gap must not join the dead handshake.
        let binding = test_binding(7);
        let state = test_socket_state().await;
        let peer_addr = test_addr(64742);
        let t0 = Instant::now();

        let (first_tx, mut first_rx) = oneshot::channel();
        begin_noise_exchange_at(&state, 1, 6, peer_addr, &binding, first_tx, t0, 1_000)
            .await
            .unwrap();
        let first_id = state
            .exchanges
            .lock()
            .await
            .get(&6)
            .unwrap()
            .initiator
            .as_ref()
            .unwrap()
            .handshake_id;

        let exhausted_at = t0 + UDP_KEX_MAX_RETRANSMIT_AGE + Duration::from_millis(1);
        {
            let mut exchanges = state.exchanges.lock().await;
            let exchange = exchanges.get_mut(&6).unwrap();
            let _ = exchange_packets_due(exchange, exhausted_at, 1, 6);
            assert!(exchange_retransmit_exhausted(exchange, exhausted_at));
        }

        let (second_tx, mut second_rx) = oneshot::channel();
        let packets = begin_noise_exchange_at(
            &state,
            1,
            6,
            peer_addr,
            &binding,
            second_tx,
            exhausted_at,
            2_000,
        )
        .await
        .unwrap();

        assert!(
            matches!(first_rx.try_recv(), Ok(Err(_))),
            "old waiter fails"
        );
        assert!(
            matches!(
                second_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "the new dial keeps waiting"
        );
        let exchanges = state.exchanges.lock().await;
        let exchange = exchanges.get(&6).unwrap();
        assert_ne!(exchange.initiator.as_ref().unwrap().handshake_id, first_id);
        assert!(!exchange_retransmit_exhausted(exchange, exhausted_at));
        assert_eq!(exchange.waiters.len(), 1);
        assert!(!packets.is_empty());
    }

    #[tokio::test]
    async fn redial_replaces_an_exchange_whose_budget_ran_out_before_any_tick() {
        let binding = test_binding(7);
        let state = test_socket_state().await;
        let peer_addr = test_addr(64742);
        let t0 = Instant::now();

        let (first_tx, mut first_rx) = oneshot::channel();
        begin_noise_exchange_at(&state, 1, 6, peer_addr, &binding, first_tx, t0, 1_000)
            .await
            .unwrap();
        let first_id = state
            .exchanges
            .lock()
            .await
            .get(&6)
            .unwrap()
            .initiator
            .as_ref()
            .unwrap()
            .handshake_id;

        let expired_at = t0 + UDP_KEX_MAX_RETRANSMIT_AGE + Duration::from_millis(1);
        let (second_tx, mut second_rx) = oneshot::channel();
        let packets = begin_noise_exchange_at(
            &state, 1, 6, peer_addr, &binding, second_tx, expired_at, 2_000,
        )
        .await
        .unwrap();

        assert!(
            matches!(first_rx.try_recv(), Ok(Err(_))),
            "old waiter fails"
        );
        assert!(
            matches!(
                second_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "the new dial keeps waiting"
        );
        let exchanges = state.exchanges.lock().await;
        let exchange = exchanges.get(&6).unwrap();
        assert_ne!(exchange.initiator.as_ref().unwrap().handshake_id, first_id);
        assert_eq!(exchange.waiters.len(), 1);
        assert!(!packets.is_empty(), "the fresh init goes out at once");
        assert!(!exchange_retransmit_exhausted(exchange, expired_at));
    }

    #[tokio::test]
    async fn redial_on_a_new_binding_replaces_the_pending_init() {
        // The stream that keyed the pending init died; a redial keyed on the
        // newer stream must not keep retransmitting the stale init.
        let state = test_socket_state().await;
        let t0 = Instant::now();
        let (first_tx, _first_rx) = oneshot::channel();
        begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(64742),
            &test_binding(7),
            first_tx,
            t0,
            1_000,
        )
        .await
        .unwrap();
        let (second_tx, _second_rx) = oneshot::channel();
        begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(64742),
            &test_binding(8),
            second_tx,
            t0,
            2_000,
        )
        .await
        .unwrap();
        let exchanges = state.exchanges.lock().await;
        let exchange = exchanges.get(&6).unwrap();
        assert_eq!(
            exchange.initiator.as_ref().unwrap().binding_id,
            test_binding(8).binding_id()
        );
        assert_eq!(exchange.waiters.len(), 2, "both dials wait on the new init");
    }

    #[tokio::test]
    async fn redial_joining_a_stale_init_resends_it_now() {
        // A dial that times out (10 s) while the init is still within its
        // 30 s budget redials into the same init. That redial must put the
        // init on the wire again instead of waiting out a backoff of up to
        // 8 s: otherwise each redial is wasted on a lossy path.
        let state = test_socket_state().await;
        let binding = test_binding(7);
        let t0 = Instant::now();
        let (first_tx, _first_rx) = oneshot::channel();
        let first = begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(64742),
            &binding,
            first_tx,
            t0,
            1_000,
        )
        .await
        .unwrap();
        assert_eq!(first.len(), 1);

        // Within the minimum interval a redial does not add traffic.
        let (soon_tx, _soon_rx) = oneshot::channel();
        let soon = begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(64742),
            &binding,
            soon_tx,
            t0 + Duration::from_millis(100),
            2_000,
        )
        .await
        .unwrap();
        assert!(soon.is_empty());

        // The retransmit loop backs off: sends at ~1 s, 3 s and 7 s leave the
        // next one >= 6 s away.
        for at in [1, 3, 7] {
            let (batches, _) =
                collect_exchange_retransmits_at(&state, 1, t0 + Duration::from_secs(at)).await;
            assert_eq!(batches.len(), 1, "retransmit at {at} s");
        }
        let (later_tx, _later_rx) = oneshot::channel();
        let later = begin_noise_exchange_at(
            &state,
            1,
            6,
            test_addr(64742),
            &binding,
            later_tx,
            t0 + Duration::from_secs(8),
            3_000,
        )
        .await
        .unwrap();
        assert_eq!(later, first, "the pending init goes out again at once");
        let exchanges = state.exchanges.lock().await;
        assert_eq!(exchanges.get(&6).unwrap().waiters.len(), 3);
    }

    #[test]
    fn key_exchange_retransmit_delay_backs_off_and_caps() {
        let first = kex_retransmit_delay(UdpPacketKind::NoiseInit, 1, 2, 11, 0);
        let second = kex_retransmit_delay(UdpPacketKind::NoiseInit, 1, 2, 11, 1);
        let capped = kex_retransmit_delay(UdpPacketKind::NoiseInit, 1, 2, 11, 10);

        assert!(first >= UDP_KEX_RETRANSMIT_INTERVAL);
        assert!(
            first
                <= UDP_KEX_RETRANSMIT_INTERVAL
                    + duration_div(
                        UDP_KEX_RETRANSMIT_INTERVAL,
                        UDP_KEX_RETRANSMIT_JITTER_DIVISOR
                    )
        );
        assert!(second > first);
        assert_eq!(capped, UDP_KEX_RETRANSMIT_MAX_INTERVAL);
    }

    // ---- Deterministic two-node Noise handshake simulation ----------------
    //
    // Drives the real initiator/responder/retransmit state machine of two
    // nodes (ids 1 and 6) over a lossy in-memory link on a virtual clock.
    // The binding lookup and the rate limiters (the preambles of
    // handle_noise_init/handle_noise_resp) are out of scope: both nodes hold
    // the two ends of one post-quantum stream binding.

    const SIM_HALF_OPEN_TEARDOWN: Duration = Duration::from_secs(20);
    const SIM_WALL_EPOCH_NS: u64 = 1_800_000_000_000_000_000;

    struct SimRng(u64);

    impl SimRng {
        fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn chance(&mut self, p: f64) -> bool {
            p > 0.0 && ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < p
        }
    }

    #[derive(Clone, Copy)]
    struct SimLink {
        /// Drop probability for packets travelling from node 1 to node 6.
        loss_forward: f64,
        /// Drop probability for packets travelling from node 6 to node 1.
        loss_reverse: f64,
        latency: Duration,
        /// Everything is dropped before this instant.
        blackout_until: Duration,
        /// Every NoiseResp is dropped before this instant.
        drop_resp_before: Duration,
        /// Node 6 abandons its own init (keeping any responder candidate) and
        /// re-dials at this instant.
        restart_higher_at: Option<Duration>,
    }

    impl SimLink {
        fn lossless() -> Self {
            Self {
                loss_forward: 0.0,
                loss_reverse: 0.0,
                latency: Duration::from_millis(40),
                blackout_until: Duration::ZERO,
                drop_resp_before: Duration::ZERO,
                restart_higher_at: None,
            }
        }

        fn symmetric(loss: f64) -> Self {
            Self {
                loss_forward: loss,
                loss_reverse: loss,
                ..Self::lossless()
            }
        }
    }

    struct SimNode {
        id: NodeIdentifier,
        binding: UdpBinding,
        state: Arc<UdpSocketState>,
        addr: SocketAddr,
        /// (seal_key, open_key) of the node's current session.
        promoted: Option<([u8; 32], [u8; 32])>,
        promoted_at: Option<Duration>,
        dial_at: Duration,
        attempt: Option<(Duration, oneshot::Receiver<io::Result<()>>)>,
        failures: u32,
        next_data_at: Duration,
    }

    struct SimOutcome {
        promoted_at: [Option<Duration>; 2],
        keys_match: bool,
    }

    impl SimOutcome {
        fn converged(&self) -> bool {
            self.promoted_at.iter().all(Option::is_some) && self.keys_match
        }

        fn converged_at(&self) -> Option<Duration> {
            self.promoted_at[0]
                .zip(self.promoted_at[1])
                .map(|(a, b)| a.max(b))
        }
    }

    async fn sim_node(id: NodeIdentifier, port: u16, dial_at: Duration) -> SimNode {
        SimNode {
            id,
            // Both ends derive identical material from one TLS stream.
            binding: test_binding(0x5a),
            state: test_socket_state().await,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            promoted: None,
            promoted_at: None,
            dial_at,
            attempt: None,
            failures: 0,
            next_data_at: Duration::ZERO,
        }
    }

    fn sim_backoff(failures: u32, rng: &mut SimRng) -> Duration {
        let base = 500u64.saturating_mul(1 << failures.min(6)).min(30_000);
        Duration::from_millis(base + rng.next() % (base / 4 + 1))
    }

    fn sim_node_id(index: usize) -> NodeIdentifier {
        if index == 0 { 1 } else { 6 }
    }

    fn sim_addr(index: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 41001 + 5 * index as u16))
    }

    fn sim_dropped(
        link: &SimLink,
        rng: &mut SimRng,
        from: usize,
        packet: &[u8],
        elapsed: Duration,
    ) -> bool {
        if elapsed < link.blackout_until {
            return true;
        }
        let is_resp = UdpPacketHeader::decode(packet)
            .is_ok_and(|header| header.kind == UdpPacketKind::NoiseResp);
        if is_resp && elapsed < link.drop_resp_before {
            return true;
        }
        if from == 0 {
            rng.chance(link.loss_forward)
        } else {
            rng.chance(link.loss_reverse)
        }
    }

    fn sim_keys_match(a: Option<([u8; 32], [u8; 32])>, b: Option<([u8; 32], [u8; 32])>) -> bool {
        matches!((a, b), (Some((seal_a, open_a)), Some((seal_b, open_b))) if seal_a == open_b && open_a == seal_b)
    }

    /// Run the handshake between nodes 1 (index 0) and 6 (index 1).
    async fn run_kex_sim(
        seed: u64,
        link: SimLink,
        dial_at: [Duration; 2],
        horizon: Duration,
    ) -> SimOutcome {
        let mut rng = SimRng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut nodes = [
            sim_node(1, 41001, dial_at[0]).await,
            sim_node(6, 41006, dial_at[1]).await,
        ];
        let origin = Instant::now();
        let step = Duration::from_millis(25);
        let mut next_tick = UDP_KEX_RETRANSMIT_INTERVAL;
        let mut restarted = false;
        // (deliver_at, destination index, datagram)
        let mut in_flight: Vec<(Duration, usize, Vec<u8>)> = Vec::new();
        let mut elapsed = Duration::ZERO;

        while elapsed <= horizon {
            let now = origin + elapsed;

            if let Some(at) = link.restart_higher_at
                && !restarted
                && elapsed >= at
                && nodes[1].promoted.is_none()
            {
                restarted = true;
                if let Some(exchange) = nodes[1].state.exchanges.lock().await.get_mut(&1) {
                    exchange.initiator = None;
                    exchange.init_budget.reset();
                }
                nodes[1].attempt = None;
                nodes[1].dial_at = elapsed;
            }

            // 1. Deliver datagrams that have arrived. Promoted nodes keep
            //    answering: the peer may have torn its session down.
            let mut arrived = Vec::new();
            in_flight.retain(|entry| {
                if entry.0 <= elapsed {
                    arrived.push((entry.1, entry.2.clone()));
                    false
                } else {
                    true
                }
            });
            for (to, packet) in arrived {
                let from = 1 - to;
                let header = UdpPacketHeader::decode(&packet).unwrap();
                let node = &mut nodes[to];
                let (packets, promote) = match header.kind {
                    UdpPacketKind::NoiseInit => (
                        accept_noise_init_at(
                            &node.state,
                            node.id,
                            sim_node_id(from),
                            sim_addr(from),
                            &node.binding,
                            &packet,
                            header,
                            now,
                        )
                        .await
                        .unwrap_or_default(),
                        None,
                    ),
                    UdpPacketKind::NoiseResp => (
                        Vec::new(),
                        accept_noise_resp(
                            &node.state,
                            node.id,
                            sim_node_id(from),
                            sim_addr(from),
                            &packet,
                            header,
                        )
                        .await
                        .ok()
                        .flatten(),
                    ),
                    // Data is modelled below, not as in-flight datagrams.
                    UdpPacketKind::Data => continue,
                };
                for packet in packets {
                    if !sim_dropped(&link, &mut rng, to, &packet, elapsed) {
                        in_flight.push((elapsed + link.latency, from, packet));
                    }
                }
                if let Some(promote) = promote {
                    node.promoted = Some((promote.seal_key, promote.open_key));
                    node.promoted_at = Some(elapsed);
                    for waiter in promote.waiters {
                        let _ = waiter.send(Ok(()));
                    }
                }
            }

            // 2. A promoted node emits Data every 500 ms. The peer opens it with
            //    its session if the keys match, else tries its responder
            //    candidate (the effect of decrypt_with_candidate_data).
            for i in 0..2 {
                let Some((seal_key, _)) = nodes[i].promoted else {
                    continue;
                };
                if elapsed < nodes[i].next_data_at {
                    continue;
                }
                nodes[i].next_data_at = elapsed + Duration::from_millis(500);
                if sim_dropped(&link, &mut rng, i, &[0u8; 100], elapsed) {
                    continue;
                }
                let peer = &mut nodes[1 - i];
                if peer
                    .promoted
                    .is_some_and(|(_, open_key)| open_key == seal_key)
                {
                    continue;
                }
                let promote = {
                    let mut exchanges = peer.state.exchanges.lock().await;
                    let promote = exchanges.get_mut(&sim_node_id(i)).and_then(|exchange| {
                        if exchange.responder.as_ref()?.open_key != seal_key {
                            return None;
                        }
                        confirm_responder_candidate(exchange, sim_node_id(i), sim_addr(i))
                    });
                    if promote.is_some() {
                        exchanges.remove(&sim_node_id(i));
                    }
                    promote
                };
                if let Some(promote) = promote {
                    peer.promoted = Some((promote.seal_key, promote.open_key));
                    peer.promoted_at = Some(elapsed);
                    for waiter in promote.waiters {
                        let _ = waiter.send(Ok(()));
                    }
                }
            }

            // 2b. A session the peer cannot read (it holds no session, or one
            //     under other keys) dies on missed keepalive pongs. Model that
            //     as a teardown after 20 s and a fresh dial. Teardown removes
            //     only the session, never the exchange (as remove_session_if_current).
            for i in 0..2 {
                let half_open = nodes[i].promoted.is_some()
                    && !sim_keys_match(nodes[i].promoted, nodes[1 - i].promoted)
                    && nodes[i]
                        .promoted_at
                        .is_some_and(|at| elapsed.saturating_sub(at) >= SIM_HALF_OPEN_TEARDOWN);
                if half_open {
                    nodes[i].promoted = None;
                    nodes[i].promoted_at = None;
                    nodes[i].attempt = None;
                    nodes[i].failures += 1;
                    nodes[i].dial_at = elapsed + sim_backoff(nodes[i].failures, &mut rng);
                }
            }

            // 3. Retransmission ticks (the real loop sleeps 750 ms per tick).
            //    Every node ticks: a promoted node may hold a candidate to reap.
            if elapsed >= next_tick {
                next_tick += UDP_KEX_RETRANSMIT_INTERVAL;
                for (i, node) in nodes.iter().enumerate() {
                    let (batches, _) =
                        collect_exchange_retransmits_at(&node.state, node.id, now).await;
                    for batch in batches {
                        for packet in batch.packets {
                            if !sim_dropped(&link, &mut rng, i, &packet, elapsed) {
                                in_flight.push((elapsed + link.latency, 1 - i, packet));
                            }
                        }
                    }
                }
            }

            // 4. Dialers behave like the endpoint dial loop: a 10 s attempt
            //    timeout and exponential backoff between attempts.
            for i in 0..2 {
                if nodes[i].promoted.is_some() {
                    continue;
                }
                let mut failed = false;
                let mut succeeded = false;
                if let Some((started, rx)) = nodes[i].attempt.as_mut() {
                    match rx.try_recv() {
                        Ok(Ok(())) => succeeded = true,
                        Ok(Err(_)) | Err(oneshot::error::TryRecvError::Closed) => failed = true,
                        Err(oneshot::error::TryRecvError::Empty) => {
                            failed = elapsed.saturating_sub(*started) >= Duration::from_secs(10);
                        }
                    }
                }
                if succeeded || failed {
                    nodes[i].attempt = None;
                }
                if failed {
                    nodes[i].failures += 1;
                    nodes[i].dial_at = elapsed + sim_backoff(nodes[i].failures, &mut rng);
                }
                if nodes[i].attempt.is_none() && elapsed >= nodes[i].dial_at {
                    let (tx, rx) = oneshot::channel();
                    nodes[i].attempt = Some((elapsed, rx));
                    let wall_ns = SIM_WALL_EPOCH_NS + u64::try_from(elapsed.as_nanos()).unwrap();
                    let packets = begin_noise_exchange_at(
                        &nodes[i].state,
                        nodes[i].id,
                        sim_node_id(1 - i),
                        nodes[1 - i].addr,
                        &nodes[i].binding,
                        tx,
                        now,
                        wall_ns,
                    )
                    .await
                    .unwrap();
                    for packet in packets {
                        if !sim_dropped(&link, &mut rng, i, &packet, elapsed) {
                            in_flight.push((elapsed + link.latency, 1 - i, packet));
                        }
                    }
                }
            }

            elapsed += step;
        }

        SimOutcome {
            promoted_at: [nodes[0].promoted_at, nodes[1].promoted_at],
            keys_match: sim_keys_match(nodes[0].promoted, nodes[1].promoted),
        }
    }

    /// Runs `runs` seeds; returns (converged, converged within 30 s, slowest).
    async fn sim_sweep(
        link: SimLink,
        dial_at: [Duration; 2],
        horizon: Duration,
        runs: u64,
    ) -> (u64, u64, Duration) {
        let mut converged = 0;
        let mut within_30s = 0;
        let mut slowest = Duration::ZERO;
        for seed in 1..=runs {
            let outcome = run_kex_sim(seed, link, dial_at, horizon).await;
            if outcome.converged() {
                converged += 1;
                let at = outcome.converged_at().unwrap();
                if at <= Duration::from_secs(30) {
                    within_30s += 1;
                }
                slowest = slowest.max(at);
            }
        }
        (converged, within_30s, slowest)
    }

    const SIM_SIMULTANEOUS: [Duration; 2] = [Duration::ZERO, Duration::from_millis(300)];

    #[tokio::test]
    async fn kex_sim_lossless_promotes_on_first_exchange() {
        let (converged, _, slowest) = sim_sweep(
            SimLink::lossless(),
            SIM_SIMULTANEOUS,
            Duration::from_secs(5),
            10,
        )
        .await;
        assert_eq!(converged, 10);
        assert!(slowest < Duration::from_secs(1), "slowest {slowest:?}");
    }

    #[tokio::test]
    async fn kex_sim_survives_simultaneous_inits_with_random_loss() {
        // Every seed must converge. Most must do so within 30 s; the rest
        // are seeds where several inits and responses in a row were lost and
        // the endpoint's dial backoff (up to 30 s) decides when the next try
        // goes out. Handshake ids are random, so the retransmit jitter (and
        // the exact tail) varies between runs: a 400-seed sweep at 50% loss
        // converged 400/400, 352 within 30 s, slowest ~113 s.
        for (loss, min_within_30s) in [(0.2, 40), (0.3, 37), (0.5, 30)] {
            let (converged, within_30s, slowest) = sim_sweep(
                SimLink::symmetric(loss),
                SIM_SIMULTANEOUS,
                Duration::from_secs(300),
                40,
            )
            .await;
            assert_eq!(converged, 40, "loss {loss}: only {converged}/40 converged");
            assert!(
                within_30s >= min_within_30s,
                "loss {loss}: only {within_30s}/40 within 30 s"
            );
            eprintln!("loss {loss}: {within_30s}/40 within 30 s, slowest {slowest:?}");
        }
    }

    #[tokio::test]
    async fn kex_sim_recovers_when_responses_are_dropped() {
        // Every NoiseResp is lost for 20 s: the initiator must keep
        // retransmitting its init, the responder keep re-answering, and both
        // still promote.
        let link = SimLink {
            drop_resp_before: Duration::from_secs(20),
            ..SimLink::lossless()
        };
        let (converged, _, slowest) =
            sim_sweep(link, SIM_SIMULTANEOUS, Duration::from_secs(60), 10).await;
        assert_eq!(converged, 10);
        eprintln!("resp blackout: slowest {slowest:?}");
    }

    #[tokio::test]
    async fn kex_sim_staggered_dials_converge() {
        for offset in [1, 7, 15, 29] {
            let (converged, _, slowest) = sim_sweep(
                SimLink::symmetric(0.3),
                [Duration::ZERO, Duration::from_secs(offset)],
                Duration::from_secs(150),
                30,
            )
            .await;
            assert_eq!(converged, 30, "offset {offset}s: {converged}/30 converged");
            eprintln!("stagger {offset}s: slowest {slowest:?}");
        }
    }

    #[tokio::test]
    async fn kex_sim_higher_node_reinitiation_does_not_starve_lower_node() {
        // Node 6 abandons its own init and re-dials while node 1 may already
        // be answering or initiating: both must still reach one session.
        for restart_at in [Duration::from_millis(100), Duration::from_millis(900)] {
            let link = SimLink {
                restart_higher_at: Some(restart_at),
                ..SimLink::symmetric(0.25)
            };
            let (converged, _, slowest) =
                sim_sweep(link, SIM_SIMULTANEOUS, Duration::from_secs(150), 40).await;
            assert_eq!(converged, 40, "restart {restart_at:?}: {converged}/40");
            eprintln!("re-initiation {restart_at:?}: slowest {slowest:?}");
        }
    }

    #[tokio::test]
    async fn kex_sim_recovers_after_exhaustion_and_redial() {
        // Nothing gets through for 70 s, longer than two 30 s handshake
        // lifetimes. Each side must clean up and re-dial rather than wedge.
        let link = SimLink {
            blackout_until: Duration::from_secs(70),
            ..SimLink::lossless()
        };
        let (converged, _, slowest) =
            sim_sweep(link, SIM_SIMULTANEOUS, Duration::from_secs(70 + 60), 10).await;
        assert_eq!(converged, 10);
        assert!(
            slowest < Duration::from_secs(70 + 45),
            "slowest {slowest:?} after the path reopened"
        );
    }

    #[tokio::test]
    async fn one_unsendable_exchange_datagram_does_not_fail_the_batch() {
        // An Offer too large for the socket must not turn the Ready sent
        // alongside it into a failed dial or a skipped promotion: only a
        // batch where nothing went out is an error.
        let state = test_socket_state().await;
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = receiver.local_addr().unwrap();
        let oversized = vec![0u8; 70_000];
        let small = vec![1u8; 64];

        send_exchange_packets(&state, 6, peer_addr, vec![oversized.clone(), small])
            .await
            .expect("a partly sent batch is not an error");
        let mut buf = [0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut buf))
            .await
            .expect("the small datagram arrives")
            .unwrap();
        assert!(n >= 64);

        assert!(
            send_exchange_packets(&state, 6, peer_addr, vec![oversized])
                .await
                .is_err(),
            "nothing sent is still an error"
        );
    }
}
