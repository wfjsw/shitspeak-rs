//! Process-wide counters for session lifecycle noise: keepalive pings,
//! UDP MTU probes, redundant-session closes, dial attempts and handshake
//! failures. All state is static atomics so call sites only call `record_*`.

use std::collections::HashMap;
use std::io;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use crate::service_level::TransportKind;
use crate::types::NodeIdentifier;

const TRANSPORTS: usize = 4;
const TRANSPORT_NAMES: [&str; TRANSPORTS] = ["tcp", "kcp", "quic", "udp"];

/// Maximum number of distinct (peer, transport) keys tracked for dial attempts.
const DIAL_PEER_CAP: usize = 4096;

/// Upper bounds, in milliseconds, of the handshake elapsed histogram buckets.
const ELAPSED_BUCKETS_MS: [u64; 7] = [100, 500, 1000, 2000, 5000, 10_000, u64::MAX];
const ELAPSED_BUCKETS: usize = ELAPSED_BUCKETS_MS.len();

const DIRECTIONS: usize = 2;
const REASONS: usize = 10;

fn transport_index(kind: TransportKind) -> usize {
    match kind {
        TransportKind::Tcp => 0,
        TransportKind::Kcp => 1,
        TransportKind::Quic => 2,
        TransportKind::Udp => 3,
    }
}

type Counter = AtomicU64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepaliveResult {
    Sent,
    SentStandby,
    SuppressedActive,
}

impl KeepaliveResult {
    const ALL: [KeepaliveResult; 3] = [Self::Sent, Self::SentStandby, Self::SuppressedActive];

    fn index(self) -> usize {
        match self {
            Self::Sent => 0,
            Self::SentStandby => 1,
            Self::SuppressedActive => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::SentStandby => "sent_standby",
            Self::SuppressedActive => "suppressed_active",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuProbeResult {
    Sent,
    Lost,
    Confirmed,
    Stopped,
}

impl MtuProbeResult {
    const ALL: [MtuProbeResult; 4] = [Self::Sent, Self::Lost, Self::Confirmed, Self::Stopped];

    fn index(self) -> usize {
        match self {
            Self::Sent => 0,
            Self::Lost => 1,
            Self::Confirmed => 2,
            Self::Stopped => 3,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Lost => "lost",
            Self::Confirmed => "confirmed",
            Self::Stopped => "stopped",
        }
    }
}

/// Outcomes of the UDP Noise NNpsk0 handshake, counted per node. They tell
/// "the peer's init never arrived" (`init_received` flat here while
/// `init_sent` climbs on the peer) from "it arrived and was rejected"
/// (`init_no_binding`, `init_decrypt_failed`, `init_replayed`,
/// `kex_rate_limited`) without a packet capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpKexEvent {
    InitSent,
    InitReceived,
    InitNoBinding,
    InitReplayed,
    InitDecryptFailed,
    InitYielded,
    InitIgnored,
    RespSent,
    RespResent,
    RespReceived,
    RespDecryptFailed,
    RespUnexpected,
    KexRateLimited,
    LegacyKindDropped,
    ExchangePromoted,
    ExchangeExhausted,
    CandidateConfirmed,
    CandidateExpired,
}

impl UdpKexEvent {
    const ALL: [UdpKexEvent; 18] = [
        Self::InitSent,
        Self::InitReceived,
        Self::InitNoBinding,
        Self::InitReplayed,
        Self::InitDecryptFailed,
        Self::InitYielded,
        Self::InitIgnored,
        Self::RespSent,
        Self::RespResent,
        Self::RespReceived,
        Self::RespDecryptFailed,
        Self::RespUnexpected,
        Self::KexRateLimited,
        Self::LegacyKindDropped,
        Self::ExchangePromoted,
        Self::ExchangeExhausted,
        Self::CandidateConfirmed,
        Self::CandidateExpired,
    ];

    fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::InitSent => "init_sent",
            Self::InitReceived => "init_received",
            Self::InitNoBinding => "init_no_binding",
            Self::InitReplayed => "init_replayed",
            Self::InitDecryptFailed => "init_decrypt_failed",
            Self::InitYielded => "init_yielded",
            Self::InitIgnored => "init_ignored",
            Self::RespSent => "resp_sent",
            Self::RespResent => "resp_resent",
            Self::RespReceived => "resp_received",
            Self::RespDecryptFailed => "resp_decrypt_failed",
            Self::RespUnexpected => "resp_unexpected",
            Self::KexRateLimited => "kex_rate_limited",
            Self::LegacyKindDropped => "legacy_kind_dropped",
            Self::ExchangePromoted => "exchange_promoted",
            Self::ExchangeExhausted => "exchange_exhausted",
            Self::CandidateConfirmed => "candidate_confirmed",
            Self::CandidateExpired => "candidate_expired",
        }
    }
}

/// Whether an established stream can key the UDP Noise handshake: `Pq` when
/// TCP/KCP TLS negotiated an ML-KEM hybrid group (a binding was exported),
/// `Classical` when it did not, `Unverifiable` for QUIC (quinn does not
/// expose the negotiated group) or when a PQ session's exporter failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpBindingResult {
    Pq,
    Classical,
    Unverifiable,
}

impl UdpBindingResult {
    const ALL: [UdpBindingResult; 3] = [Self::Pq, Self::Classical, Self::Unverifiable];

    fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Pq => "pq",
            Self::Classical => "classical",
            Self::Unverifiable => "unverifiable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeDirection {
    Inbound,
    Outbound,
}

impl HandshakeDirection {
    const ALL: [HandshakeDirection; DIRECTIONS] = [Self::Inbound, Self::Outbound];

    fn index(self) -> usize {
        match self {
            Self::Inbound => 0,
            Self::Outbound => 1,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeFailureReason {
    Eof,
    AbortedByPeer,
    Reset,
    Timeout,
    CertRejected,
    SelfLoop,
    DuplicateIdentity,
    CapReached,
    Protocol,
    Other,
}

impl HandshakeFailureReason {
    const ALL: [HandshakeFailureReason; REASONS] = [
        Self::Eof,
        Self::AbortedByPeer,
        Self::Reset,
        Self::Timeout,
        Self::CertRejected,
        Self::SelfLoop,
        Self::DuplicateIdentity,
        Self::CapReached,
        Self::Protocol,
        Self::Other,
    ];

    fn index(self) -> usize {
        match self {
            Self::Eof => 0,
            Self::AbortedByPeer => 1,
            Self::Reset => 2,
            Self::Timeout => 3,
            Self::CertRejected => 4,
            Self::SelfLoop => 5,
            Self::DuplicateIdentity => 6,
            Self::CapReached => 7,
            Self::Protocol => 8,
            Self::Other => 9,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Eof => "eof",
            Self::AbortedByPeer => "aborted_by_peer",
            Self::Reset => "reset",
            Self::Timeout => "timeout",
            Self::CertRejected => "cert_rejected",
            Self::SelfLoop => "self_loop",
            Self::DuplicateIdentity => "duplicate_identity",
            Self::CapReached => "cap_reached",
            Self::Protocol => "protocol",
            Self::Other => "other",
        }
    }
}

/// Maps a handshake/dial error to a coarse reason. The order of checks matters.
pub(crate) fn classify_handshake_error(error: &io::Error) -> HandshakeFailureReason {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("self-loop rejected") {
        return HandshakeFailureReason::SelfLoop;
    }
    if message.contains("duplicate node id") {
        return HandshakeFailureReason::DuplicateIdentity;
    }
    if message.contains("invalid peer certificate")
        || message.contains("certificate not valid")
        || message.contains("bad certificate")
    {
        return HandshakeFailureReason::CertRejected;
    }
    if message.contains("aborted by peer") {
        return HandshakeFailureReason::AbortedByPeer;
    }
    match error.kind() {
        io::ErrorKind::TimedOut => return HandshakeFailureReason::Timeout,
        io::ErrorKind::UnexpectedEof => return HandshakeFailureReason::Eof,
        _ => {}
    }
    if message.contains("handshake eof") {
        return HandshakeFailureReason::Eof;
    }
    match error.kind() {
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
            HandshakeFailureReason::Reset
        }
        io::ErrorKind::InvalidData => HandshakeFailureReason::Protocol,
        _ => HandshakeFailureReason::Other,
    }
}

fn elapsed_bucket(elapsed: Duration) -> usize {
    let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    ELAPSED_BUCKETS_MS
        .iter()
        .position(|bound| ms <= *bound)
        .unwrap_or(ELAPSED_BUCKETS - 1)
}

/// Dial attempts per (peer, transport), bounded so a churning peer set cannot
/// grow the map without limit. Overflow goes to a per-transport `other` bucket.
struct DialPeerCounters {
    cap: usize,
    by_peer: Mutex<HashMap<(NodeIdentifier, TransportKind), u64>>,
    other: [Counter; TRANSPORTS],
}

impl DialPeerCounters {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            by_peer: Mutex::new(HashMap::new()),
            other: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn record(&self, peer: NodeIdentifier, transport: TransportKind) {
        let mut map = self.by_peer.lock();
        if let Some(count) = map.get_mut(&(peer, transport)) {
            *count += 1;
        } else if map.len() < self.cap {
            map.insert((peer, transport), 1);
        } else {
            self.other[transport_index(transport)].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn tracked_keys(&self) -> usize {
        self.by_peer.lock().len()
    }

    fn other_count(&self, transport: TransportKind) -> u64 {
        self.other[transport_index(transport)].load(Ordering::Relaxed)
    }

    fn rows(&self) -> Vec<DialAttemptPeerRow> {
        let mut rows: Vec<DialAttemptPeerRow> = self
            .by_peer
            .lock()
            .iter()
            .map(|((peer, transport), count)| DialAttemptPeerRow {
                peer: Some(*peer),
                transport: TRANSPORT_NAMES[transport_index(*transport)],
                count: *count,
            })
            .collect();
        rows.sort_by_key(|row| (row.transport, row.peer));
        for (idx, name) in TRANSPORT_NAMES.iter().enumerate() {
            let count = self.other[idx].load(Ordering::Relaxed);
            if count > 0 {
                rows.push(DialAttemptPeerRow {
                    peer: None,
                    transport: name,
                    count,
                });
            }
        }
        rows
    }
}

struct SessionMetricsState {
    keepalive: [[Counter; 3]; TRANSPORTS],
    mtu_probes: [Counter; 4],
    udp_kex: [Counter; UdpKexEvent::ALL.len()],
    udp_binding: [Counter; UdpBindingResult::ALL.len()],
    redundant_closed: [Counter; TRANSPORTS],
    dial_attempts: [Counter; TRANSPORTS],
    dial_results: [[Counter; 2]; TRANSPORTS],
    dial_peers: DialPeerCounters,
    /// `[direction][transport][reason][known_peer_ip]`
    handshake_failures: [[[[Counter; 2]; REASONS]; TRANSPORTS]; DIRECTIONS],
    /// `[direction][transport][bucket]`
    handshake_elapsed: [[[Counter; ELAPSED_BUCKETS]; TRANSPORTS]; DIRECTIONS],
}

impl SessionMetricsState {
    fn new() -> Self {
        Self {
            keepalive: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            mtu_probes: std::array::from_fn(|_| AtomicU64::new(0)),
            udp_kex: std::array::from_fn(|_| AtomicU64::new(0)),
            udp_binding: std::array::from_fn(|_| AtomicU64::new(0)),
            redundant_closed: std::array::from_fn(|_| AtomicU64::new(0)),
            dial_attempts: std::array::from_fn(|_| AtomicU64::new(0)),
            dial_results: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            dial_peers: DialPeerCounters::new(DIAL_PEER_CAP),
            handshake_failures: std::array::from_fn(|_| {
                std::array::from_fn(|_| {
                    std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))
                })
            }),
            handshake_elapsed: std::array::from_fn(|_| {
                std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))
            }),
        }
    }
}

static STATE: LazyLock<SessionMetricsState> = LazyLock::new(SessionMetricsState::new);

pub(crate) fn record_keepalive(transport: TransportKind, result: KeepaliveResult) {
    STATE.keepalive[transport_index(transport)][result.index()].fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_udp_kex(event: UdpKexEvent) {
    STATE.udp_kex[event.index()].fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_udp_binding(result: UdpBindingResult) {
    STATE.udp_binding[result.index()].fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_mtu_probe(result: MtuProbeResult) {
    STATE.mtu_probes[result.index()].fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_redundant_session_closed(transport: TransportKind, count: usize) {
    STATE.redundant_closed[transport_index(transport)]
        .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
}

pub(crate) fn record_dial_attempt(peer: NodeIdentifier, transport: TransportKind) {
    STATE.dial_attempts[transport_index(transport)].fetch_add(1, Ordering::Relaxed);
    STATE.dial_peers.record(peer, transport);
}

pub(crate) fn record_dial_result(transport: TransportKind, success: bool) {
    STATE.dial_results[transport_index(transport)][usize::from(!success)]
        .fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_handshake_failure(
    transport: TransportKind,
    direction: HandshakeDirection,
    reason: HandshakeFailureReason,
    elapsed: Duration,
    known_peer_ip: bool,
) {
    let t = transport_index(transport);
    let d = direction.index();
    STATE.handshake_failures[d][t][reason.index()][usize::from(known_peer_ip)]
        .fetch_add(1, Ordering::Relaxed);
    STATE.handshake_elapsed[d][t][elapsed_bucket(elapsed)].fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepaliveRow {
    transport: &'static str,
    result: &'static str,
    count: u64,
}

impl KeepaliveRow {
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn result(&self) -> &'static str {
        self.result
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtuProbeRow {
    result: &'static str,
    count: u64,
}

impl MtuProbeRow {
    pub fn result(&self) -> &'static str {
        self.result
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpKexRow {
    event: &'static str,
    count: u64,
}

impl UdpKexRow {
    pub fn event(&self) -> &'static str {
        self.event
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpBindingRow {
    result: &'static str,
    count: u64,
}

impl UdpBindingRow {
    pub fn result(&self) -> &'static str {
        self.result
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportCountRow {
    transport: &'static str,
    count: u64,
}

impl TransportCountRow {
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// Dial attempts for one peer and transport. `peer` is `None` for the
/// overflow ("other") bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialAttemptPeerRow {
    peer: Option<NodeIdentifier>,
    transport: &'static str,
    count: u64,
}

impl DialAttemptPeerRow {
    pub fn peer(&self) -> Option<NodeIdentifier> {
        self.peer
    }
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialResultRow {
    transport: &'static str,
    result: &'static str,
    count: u64,
}

impl DialResultRow {
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn result(&self) -> &'static str {
        self.result
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeFailureRow {
    transport: &'static str,
    direction: &'static str,
    reason: &'static str,
    known_peer_ip: bool,
    count: u64,
}

impl HandshakeFailureRow {
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn direction(&self) -> &'static str {
        self.direction
    }
    pub fn reason(&self) -> &'static str {
        self.reason
    }
    pub fn known_peer_ip(&self) -> bool {
        self.known_peer_ip
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

/// One non-cumulative histogram bucket. `le_ms` is `None` for the `+Inf` bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeElapsedRow {
    transport: &'static str,
    direction: &'static str,
    le_ms: Option<u64>,
    count: u64,
}

impl HandshakeElapsedRow {
    pub fn transport(&self) -> &'static str {
        self.transport
    }
    pub fn direction(&self) -> &'static str {
        self.direction
    }
    pub fn le_ms(&self) -> Option<u64> {
        self.le_ms
    }
    pub fn count(&self) -> u64 {
        self.count
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionMetricsSnapshot {
    keepalive: Vec<KeepaliveRow>,
    mtu_probes: Vec<MtuProbeRow>,
    udp_kex: Vec<UdpKexRow>,
    udp_binding: Vec<UdpBindingRow>,
    redundant_sessions_closed: Vec<TransportCountRow>,
    dial_attempts: Vec<TransportCountRow>,
    dial_attempts_by_peer: Vec<DialAttemptPeerRow>,
    dial_results: Vec<DialResultRow>,
    handshake_failures: Vec<HandshakeFailureRow>,
    handshake_elapsed: Vec<HandshakeElapsedRow>,
}

impl SessionMetricsSnapshot {
    pub fn keepalive(&self) -> &[KeepaliveRow] {
        &self.keepalive
    }
    pub fn mtu_probes(&self) -> &[MtuProbeRow] {
        &self.mtu_probes
    }
    pub fn udp_kex(&self) -> &[UdpKexRow] {
        &self.udp_kex
    }
    pub fn udp_binding(&self) -> &[UdpBindingRow] {
        &self.udp_binding
    }
    pub fn redundant_sessions_closed(&self) -> &[TransportCountRow] {
        &self.redundant_sessions_closed
    }
    pub fn dial_attempts(&self) -> &[TransportCountRow] {
        &self.dial_attempts
    }
    /// Per-peer dial attempts; the overflow bucket has `peer() == None`.
    pub fn dial_attempts_by_peer(&self) -> &[DialAttemptPeerRow] {
        &self.dial_attempts_by_peer
    }
    pub fn dial_results(&self) -> &[DialResultRow] {
        &self.dial_results
    }
    pub fn handshake_failures(&self) -> &[HandshakeFailureRow] {
        &self.handshake_failures
    }
    pub fn handshake_elapsed(&self) -> &[HandshakeElapsedRow] {
        &self.handshake_elapsed
    }

    /// A snapshot holding only the given per-peer dial rows (`None` is the
    /// overflow bucket), for exporter tests in other crates.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_dial_attempts_by_peer_for_test(
        rows: &[(Option<NodeIdentifier>, TransportKind, u64)],
    ) -> Self {
        Self {
            dial_attempts_by_peer: rows
                .iter()
                .map(|&(peer, transport, count)| DialAttemptPeerRow {
                    peer,
                    transport: TRANSPORT_NAMES[transport_index(transport)],
                    count,
                })
                .collect(),
            ..Self::default()
        }
    }

    pub fn keepalive_count(&self, transport: TransportKind, result: KeepaliveResult) -> u64 {
        let t = TRANSPORT_NAMES[transport_index(transport)];
        self.keepalive
            .iter()
            .find(|row| row.transport == t && row.result == result.name())
            .map_or(0, |row| row.count)
    }

    pub fn udp_kex_count(&self, event: UdpKexEvent) -> u64 {
        self.udp_kex
            .iter()
            .find(|row| row.event == event.name())
            .map_or(0, |row| row.count)
    }

    pub fn udp_binding_count(&self, result: UdpBindingResult) -> u64 {
        self.udp_binding
            .iter()
            .find(|row| row.result == result.name())
            .map_or(0, |row| row.count)
    }

    pub fn mtu_probe_count(&self, result: MtuProbeResult) -> u64 {
        self.mtu_probes
            .iter()
            .find(|row| row.result == result.name())
            .map_or(0, |row| row.count)
    }

    pub fn redundant_sessions_closed_count(&self, transport: TransportKind) -> u64 {
        let t = TRANSPORT_NAMES[transport_index(transport)];
        self.redundant_sessions_closed
            .iter()
            .find(|row| row.transport == t)
            .map_or(0, |row| row.count)
    }

    pub fn dial_attempts_count(&self, transport: TransportKind) -> u64 {
        let t = TRANSPORT_NAMES[transport_index(transport)];
        self.dial_attempts
            .iter()
            .find(|row| row.transport == t)
            .map_or(0, |row| row.count)
    }

    pub fn dial_result_count(&self, transport: TransportKind, success: bool) -> u64 {
        let t = TRANSPORT_NAMES[transport_index(transport)];
        let r = if success { "success" } else { "failure" };
        self.dial_results
            .iter()
            .find(|row| row.transport == t && row.result == r)
            .map_or(0, |row| row.count)
    }

    pub fn handshake_failure_count(
        &self,
        transport: TransportKind,
        direction: HandshakeDirection,
        reason: HandshakeFailureReason,
    ) -> u64 {
        let t = TRANSPORT_NAMES[transport_index(transport)];
        self.handshake_failures
            .iter()
            .filter(|row| {
                row.transport == t
                    && row.direction == direction.name()
                    && row.reason == reason.name()
            })
            .map(|row| row.count)
            .sum()
    }
}

/// Reads every counter. Zero rows are included so Prometheus series are stable.
pub fn session_metrics_snapshot() -> SessionMetricsSnapshot {
    let state = &*STATE;
    let mut snap = SessionMetricsSnapshot::default();
    for (t, name) in TRANSPORT_NAMES.iter().enumerate() {
        for result in KeepaliveResult::ALL {
            snap.keepalive.push(KeepaliveRow {
                transport: name,
                result: result.name(),
                count: state.keepalive[t][result.index()].load(Ordering::Relaxed),
            });
        }
        snap.redundant_sessions_closed.push(TransportCountRow {
            transport: name,
            count: state.redundant_closed[t].load(Ordering::Relaxed),
        });
        snap.dial_attempts.push(TransportCountRow {
            transport: name,
            count: state.dial_attempts[t].load(Ordering::Relaxed),
        });
        for (idx, result) in ["success", "failure"].into_iter().enumerate() {
            snap.dial_results.push(DialResultRow {
                transport: name,
                result,
                count: state.dial_results[t][idx].load(Ordering::Relaxed),
            });
        }
    }
    for result in MtuProbeResult::ALL {
        snap.mtu_probes.push(MtuProbeRow {
            result: result.name(),
            count: state.mtu_probes[result.index()].load(Ordering::Relaxed),
        });
    }
    for event in UdpKexEvent::ALL {
        snap.udp_kex.push(UdpKexRow {
            event: event.name(),
            count: state.udp_kex[event.index()].load(Ordering::Relaxed),
        });
    }
    for result in UdpBindingResult::ALL {
        snap.udp_binding.push(UdpBindingRow {
            result: result.name(),
            count: state.udp_binding[result.index()].load(Ordering::Relaxed),
        });
    }
    snap.dial_attempts_by_peer = state.dial_peers.rows();
    for direction in HandshakeDirection::ALL {
        let d = direction.index();
        for (t, name) in TRANSPORT_NAMES.iter().enumerate() {
            for reason in HandshakeFailureReason::ALL {
                for known in [false, true] {
                    let count = state.handshake_failures[d][t][reason.index()][usize::from(known)]
                        .load(Ordering::Relaxed);
                    snap.handshake_failures.push(HandshakeFailureRow {
                        transport: name,
                        direction: direction.name(),
                        reason: reason.name(),
                        known_peer_ip: known,
                        count,
                    });
                }
            }
            for (b, bound) in ELAPSED_BUCKETS_MS.iter().enumerate() {
                snap.handshake_elapsed.push(HandshakeElapsedRow {
                    transport: name,
                    direction: direction.name(),
                    le_ms: (*bound != u64::MAX).then_some(*bound),
                    count: state.handshake_elapsed[d][t][b].load(Ordering::Relaxed),
                });
            }
        }
    }
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(kind: io::ErrorKind, msg: &str) -> io::Error {
        io::Error::new(kind, msg.to_string())
    }

    #[test]
    fn classify_handshake_error_maps_known_messages() {
        use HandshakeFailureReason as R;
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::UnexpectedEof, "tls handshake eof")),
            R::Eof
        );
        assert_eq!(
            classify_handshake_error(&err(
                io::ErrorKind::Other,
                "quic connect: aborted by peer: the cryptographic handshake failed"
            )),
            R::AbortedByPeer
        );
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::Other, "self-loop rejected")),
            R::SelfLoop
        );
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::TimedOut, "S2S dial attempt timed out")),
            R::Timeout
        );
        assert_eq!(
            classify_handshake_error(&err(
                io::ErrorKind::InvalidData,
                "invalid peer certificate: UnknownIssuer"
            )),
            R::CertRejected
        );
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::Other, "duplicate node id 7")),
            R::DuplicateIdentity
        );
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::ConnectionReset, "reset")),
            R::Reset
        );
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::InvalidData, "bad frame")),
            R::Protocol
        );
        // Documented choice: a generic "closed by peer" is not a handshake class of its own.
        assert_eq!(
            classify_handshake_error(&err(io::ErrorKind::Other, "closed by peer: x")),
            R::Other
        );
    }

    #[test]
    fn elapsed_buckets_are_cumulative_free() {
        assert_eq!(elapsed_bucket(Duration::from_millis(99)), 0);
        assert_eq!(elapsed_bucket(Duration::from_millis(100)), 0);
        assert_eq!(elapsed_bucket(Duration::from_millis(101)), 1);
        assert_eq!(elapsed_bucket(Duration::from_secs(10)), 5);
        assert_eq!(elapsed_bucket(Duration::from_millis(10_001)), 6);
        assert_eq!(elapsed_bucket(Duration::from_secs(3600)), 6);
    }

    #[test]
    fn dial_peer_map_is_capped() {
        let counters = DialPeerCounters::new(2);
        counters.record(1, TransportKind::Tcp);
        counters.record(1, TransportKind::Tcp);
        counters.record(2, TransportKind::Tcp);
        counters.record(3, TransportKind::Tcp);
        counters.record(3, TransportKind::Kcp);
        assert_eq!(counters.tracked_keys(), 2);
        assert_eq!(counters.other_count(TransportKind::Tcp), 1);
        assert_eq!(counters.other_count(TransportKind::Kcp), 1);
        let rows = counters.rows();
        let tcp1 = rows
            .iter()
            .find(|r| r.peer() == Some(1) && r.transport() == "tcp")
            .unwrap();
        assert_eq!(tcp1.count(), 2);
        assert!(
            rows.iter()
                .any(|r| r.peer().is_none() && r.transport() == "tcp")
        );
    }

    #[test]
    fn snapshot_reflects_recorded_events() {
        let before = session_metrics_snapshot();
        record_keepalive(TransportKind::Kcp, KeepaliveResult::SuppressedActive);
        record_udp_kex(UdpKexEvent::InitNoBinding);
        record_udp_binding(UdpBindingResult::Classical);
        record_handshake_failure(
            TransportKind::Kcp,
            HandshakeDirection::Inbound,
            HandshakeFailureReason::CapReached,
            Duration::ZERO,
            false,
        );
        let after = session_metrics_snapshot();
        assert!(
            after.keepalive_count(TransportKind::Kcp, KeepaliveResult::SuppressedActive)
                > before.keepalive_count(TransportKind::Kcp, KeepaliveResult::SuppressedActive)
        );
        assert!(
            after.handshake_failure_count(
                TransportKind::Kcp,
                HandshakeDirection::Inbound,
                HandshakeFailureReason::CapReached
            ) > before.handshake_failure_count(
                TransportKind::Kcp,
                HandshakeDirection::Inbound,
                HandshakeFailureReason::CapReached
            )
        );
        assert!(
            after.udp_kex_count(UdpKexEvent::InitNoBinding)
                > before.udp_kex_count(UdpKexEvent::InitNoBinding)
        );
        assert!(
            after.udp_binding_count(UdpBindingResult::Classical)
                > before.udp_binding_count(UdpBindingResult::Classical)
        );
    }

    #[test]
    fn udp_event_and_binding_names_are_unique_and_indexed() {
        let mut names = std::collections::HashSet::new();
        for (i, event) in UdpKexEvent::ALL.iter().enumerate() {
            assert_eq!(event.index(), i);
            assert!(names.insert(event.name()), "duplicate {}", event.name());
        }
        let mut names = std::collections::HashSet::new();
        for (i, result) in UdpBindingResult::ALL.iter().enumerate() {
            assert_eq!(result.index(), i);
            assert!(names.insert(result.name()));
        }
        let snapshot = session_metrics_snapshot();
        assert_eq!(snapshot.udp_kex().len(), UdpKexEvent::ALL.len());
        assert_eq!(snapshot.udp_binding().len(), UdpBindingResult::ALL.len());
    }
}
