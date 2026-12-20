//! Per-stream binding that keys the UDP Noise handshake.
//!
//! A TCP or KCP stream whose TLS 1.3 handshake negotiated a hybrid ML-KEM
//! group exports 64 bytes of keying material. The first 32 bytes are the
//! Noise NNpsk0 PSK of the UDP packet endpoint; the SHA-256 of the last 32,
//! truncated to 8 bytes, is the public binding id the initiator sends so the
//! responder can find the same PSK. A UDP handshake therefore completes only
//! between two nodes that share a live, mutually authenticated,
//! post-quantum stream. QUIC streams carry no binding: quinn does not expose
//! the negotiated key-exchange group.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aws_lc_rs::digest;
use rustls::NamedGroup;
use tracing::{debug, info};

use crate::types::NodeIdentifier;

use super::service_level::TransportKind;
use super::session_metrics::{UdpBindingResult, record_udp_binding};

pub(crate) const UDP_BINDING_EXPORTER_LABEL: &[u8] = b"EXPORTER-shitspeak-s2s-udp-noise-psk-v1";
pub(crate) const UDP_BINDING_EXPORTER_LEN: usize = 64;
pub(crate) const UDP_BINDING_PSK_LEN: usize = 32;
pub(crate) const UDP_BINDING_ID_LEN: usize = 8;

pub(crate) type UdpBindingId = [u8; UDP_BINDING_ID_LEN];

static CLASSICAL_LOGGED: AtomicBool = AtomicBool::new(false);
static UNVERIFIABLE_LOGGED: AtomicBool = AtomicBool::new(false);

/// Shared by every clone held for one stream; dies with the stream.
#[derive(Clone)]
pub(crate) struct UdpBinding {
    inner: Arc<UdpBindingInner>,
}

struct UdpBindingInner {
    psk: [u8; UDP_BINDING_PSK_LEN],
    binding_id: UdpBindingId,
    last_sent_init_ns: AtomicU64,
    last_accepted_init_ns: AtomicU64,
}

impl UdpBinding {
    pub(crate) fn from_exporter(material: &[u8; UDP_BINDING_EXPORTER_LEN]) -> Self {
        let mut psk = [0u8; UDP_BINDING_PSK_LEN];
        psk.copy_from_slice(&material[..UDP_BINDING_PSK_LEN]);
        let hashed = digest::digest(&digest::SHA256, &material[UDP_BINDING_PSK_LEN..]);
        let mut binding_id = [0u8; UDP_BINDING_ID_LEN];
        binding_id.copy_from_slice(&hashed.as_ref()[..UDP_BINDING_ID_LEN]);
        Self {
            inner: Arc::new(UdpBindingInner {
                psk,
                binding_id,
                last_sent_init_ns: AtomicU64::new(0),
                last_accepted_init_ns: AtomicU64::new(0),
            }),
        }
    }

    pub(crate) fn psk(&self) -> &[u8; UDP_BINDING_PSK_LEN] {
        &self.inner.psk
    }

    pub(crate) fn binding_id(&self) -> UdpBindingId {
        self.inner.binding_id
    }

    /// Timestamp for a new NoiseInit: wall-clock nanoseconds, but strictly
    /// greater than every earlier one sent on this binding, so a clock step
    /// back can never make the peer reject a fresh init as a replay.
    pub(crate) fn next_init_timestamp_ns(&self, now_ns: u64) -> u64 {
        let mut next = now_ns;
        let _ =
            self.inner
                .last_sent_init_ns
                .try_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                    next = now_ns.max(last.saturating_add(1));
                    Some(next)
                });
        next
    }

    /// Whether [`Self::accept_init_timestamp_ns`] would accept this timestamp
    /// now, without moving the watermark.
    pub(crate) fn init_timestamp_is_fresh(&self, timestamp_ns: u64) -> bool {
        timestamp_ns > self.inner.last_accepted_init_ns.load(Ordering::Acquire)
    }

    /// Replay guard: accepts a NoiseInit timestamp only if it is newer than
    /// every timestamp accepted earlier on this binding.
    pub(crate) fn accept_init_timestamp_ns(&self, timestamp_ns: u64) -> bool {
        self.inner
            .last_accepted_init_ns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |last| {
                (timestamp_ns > last).then_some(timestamp_ns)
            })
            .is_ok()
    }
}

pub(crate) fn is_post_quantum_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// Binding of an established TCP/KCP TLS connection, or `None` when its key
/// exchange was not post-quantum. Counts every call in
/// `shitspeak_s2s_transport_udp_binding_total`.
pub(crate) fn tls_udp_binding<D>(
    conn: &rustls::ConnectionCommon<D>,
    peer_node: NodeIdentifier,
    transport: TransportKind,
) -> Option<UdpBinding> {
    let group = conn
        .negotiated_key_exchange_group()
        .map(|group| group.name());
    if !group.is_some_and(is_post_quantum_group) {
        record_udp_binding(UdpBindingResult::Classical);
        log_missing_binding(&CLASSICAL_LOGGED, peer_node, transport, "classical", group);
        return None;
    }
    match conn.export_keying_material(
        [0u8; UDP_BINDING_EXPORTER_LEN],
        UDP_BINDING_EXPORTER_LABEL,
        None,
    ) {
        Ok(material) => {
            record_udp_binding(UdpBindingResult::Pq);
            Some(UdpBinding::from_exporter(&material))
        }
        Err(error) => {
            record_udp_binding(UdpBindingResult::Unverifiable);
            debug!(peer = %peer_node, ?transport, %error, "udp binding exporter failed");
            None
        }
    }
}

/// QUIC never yields a binding: quinn keeps the negotiated group private.
pub(crate) fn quic_udp_binding(peer_node: NodeIdentifier) -> Option<UdpBinding> {
    record_udp_binding(UdpBindingResult::Unverifiable);
    log_missing_binding(
        &UNVERIFIABLE_LOGGED,
        peer_node,
        TransportKind::Quic,
        "unverifiable",
        None,
    );
    None
}

fn log_missing_binding(
    logged: &AtomicBool,
    peer_node: NodeIdentifier,
    transport: TransportKind,
    reason: &'static str,
    group: Option<NamedGroup>,
) {
    if logged.swap(true, Ordering::Relaxed) {
        debug!(peer = %peer_node, ?transport, reason, ?group, "stream carries no udp handshake binding");
    } else {
        info!(
            peer = %peer_node,
            ?transport,
            reason,
            ?group,
            "stream carries no udp handshake binding; raw udp to a peer needs a post-quantum tcp/kcp stream"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn material(first: u8, second: u8) -> [u8; UDP_BINDING_EXPORTER_LEN] {
        let mut out = [first; UDP_BINDING_EXPORTER_LEN];
        out[UDP_BINDING_PSK_LEN..].fill(second);
        out
    }

    #[test]
    fn binding_splits_exporter_material() {
        let bytes = material(1, 2);
        let binding = UdpBinding::from_exporter(&bytes);
        assert_eq!(binding.psk(), &[1u8; UDP_BINDING_PSK_LEN]);
        let hashed = digest::digest(&digest::SHA256, &[2u8; 32]);
        assert_eq!(
            binding.binding_id()[..],
            hashed.as_ref()[..UDP_BINDING_ID_LEN]
        );
        // The id depends only on the second half, never on the PSK.
        assert_eq!(
            UdpBinding::from_exporter(&material(9, 2)).binding_id(),
            binding.binding_id()
        );
        assert_ne!(
            UdpBinding::from_exporter(&material(1, 3)).binding_id(),
            binding.binding_id()
        );
    }

    #[test]
    fn init_timestamps_are_strictly_monotonic() {
        let binding = UdpBinding::from_exporter(&material(1, 2));
        assert_eq!(binding.next_init_timestamp_ns(100), 100);
        assert_eq!(binding.next_init_timestamp_ns(100), 101);
        assert_eq!(binding.next_init_timestamp_ns(50), 102);
        assert_eq!(binding.next_init_timestamp_ns(1_000), 1_000);
        // Clones share the watermark.
        assert_eq!(binding.clone().next_init_timestamp_ns(1_000), 1_001);
    }

    #[test]
    fn replayed_init_timestamps_are_rejected() {
        let binding = UdpBinding::from_exporter(&material(1, 2));
        assert!(binding.init_timestamp_is_fresh(10));
        assert!(binding.accept_init_timestamp_ns(10));
        assert!(!binding.init_timestamp_is_fresh(10));
        assert!(binding.init_timestamp_is_fresh(11));
        assert!(!binding.accept_init_timestamp_ns(10));
        assert!(!binding.accept_init_timestamp_ns(9));
        assert!(binding.accept_init_timestamp_ns(11));
        // Sending and accepting keep separate watermarks.
        assert_eq!(binding.next_init_timestamp_ns(5), 5);
    }

    #[test]
    fn only_ml_kem_groups_are_post_quantum() {
        assert!(is_post_quantum_group(NamedGroup::X25519MLKEM768));
        assert!(is_post_quantum_group(NamedGroup::secp256r1MLKEM768));
        assert!(is_post_quantum_group(NamedGroup::MLKEM768));
        assert!(is_post_quantum_group(NamedGroup::MLKEM1024));
        assert!(!is_post_quantum_group(NamedGroup::X25519));
        assert!(!is_post_quantum_group(NamedGroup::secp256r1));
    }
}
