//! End-to-end smoke tests for the unified `ConnectionManager`.
//!
//! Brings up two managers in the same process, has them dial each other and
//! exchange messages. The full mTLS-on-TCP path is exercised. Other
//! transports follow the same shape; only TCP is covered here so the test
//! surface stays compact.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::timeout;

use crate::testing::{
    Pki, install_provider_once, loopback, mint_pki, pick_free_port, pick_free_udp_port,
    s2s_network_test_guard,
};
use crate::{
    ConnectionManager, Inbound, LinkMetrics, MessageClass, PeerAddress, SeedAddress, SendOptions,
    ServiceLevel, TransportConfig, TransportKind,
};

fn config_for(pki: &Pki, node_idx: usize, tcp: SocketAddr) -> TransportConfig {
    let (cert, key) = &pki.nodes[node_idx];
    TransportConfig::new(pki.ca_path.clone(), cert.clone(), key.clone())
        .with_tcp_listen(tcp)
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(200))
        .with_ping_interval(Duration::from_millis(200))
        .with_bandwidth_probe_interval(Duration::from_millis(200))
        .with_bandwidth_probe_size(1024)
}

fn config_with_tcp_and_udp(
    pki: &Pki,
    node_idx: usize,
    tcp: SocketAddr,
    udp: SocketAddr,
) -> TransportConfig {
    config_for(pki, node_idx, tcp)
        .with_udp_listen(udp)
        .with_udp_mtu(1400)
}

fn config_with_quic(pki: &Pki, node_idx: usize, quic: SocketAddr) -> TransportConfig {
    let (cert, key) = &pki.nodes[node_idx];
    TransportConfig::new(pki.ca_path.clone(), cert.clone(), key.clone())
        .with_quic_listen(quic)
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(500))
        .with_ping_interval(Duration::from_millis(200))
        .with_quic_session_setup_timeout(Duration::from_secs(2))
}

#[tokio::test]
async fn quic_v2_maps_reliable_classes_and_best_effort_datagrams() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[41, 42]);
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let cfg_a = config_with_quic(&pki, 0, loopback(port_a));
    let cfg_b = config_with_quic(&pki, 1, loopback(port_b));

    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    mgr_a
        .add_address(42, PeerAddress::new(loopback(port_b), TransportKind::Quic))
        .await;
    wait_for_link(&mgr_a, 42, TransportKind::Quic).await;
    wait_for_link(&mgr_b, 41, TransportKind::Quic).await;

    for (level, class, payload) in [
        (
            ServiceLevel::Reliable,
            MessageClass::Control,
            b"control".as_slice(),
        ),
        (
            ServiceLevel::ReliableLowLatency,
            MessageClass::HighPriority,
            b"high".as_slice(),
        ),
        (
            ServiceLevel::Reliable,
            MessageClass::Regular,
            b"regular".as_slice(),
        ),
        (
            ServiceLevel::BestEffort,
            MessageClass::HighPriority,
            b"voice-datagram".as_slice(),
        ),
        (
            ServiceLevel::BestEffort,
            MessageClass::Control,
            b"repair-datagram".as_slice(),
        ),
    ] {
        mgr_a
            .send(42, level, None, class, Bytes::copy_from_slice(payload))
            .await
            .unwrap();
        let received = match class {
            MessageClass::Control => inbound_b.control().recv(),
            MessageClass::HighPriority => inbound_b.high_priority().recv(),
            MessageClass::Regular => inbound_b.regular().recv(),
        };
        let received = timeout(Duration::from_secs(2), received)
            .await
            .expect("QUIC v2 receive timeout")
            .expect("inbound queue closed");
        assert_eq!(received.from(), 41);
        assert_eq!(received.transport(), TransportKind::Quic);
        assert_eq!(received.class(), class);
        assert_eq!(received.payload().as_ref(), payload);
        assert_eq!(received.level(), level);
    }

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn oversized_best_effort_uses_tcp_without_closing_quic_v2() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[47, 48]);
    let quic_port_a = pick_free_udp_port().await;
    let quic_port_b = pick_free_udp_port().await;
    let tcp_port_a = pick_free_port().await;
    let tcp_port_b = pick_free_port().await;
    let cfg_a =
        config_with_quic(&pki, 0, loopback(quic_port_a)).with_tcp_listen(loopback(tcp_port_a));
    let cfg_b =
        config_with_quic(&pki, 1, loopback(quic_port_b)).with_tcp_listen(loopback(tcp_port_b));

    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    mgr_a
        .add_address(
            48,
            PeerAddress::new(loopback(quic_port_b), TransportKind::Quic),
        )
        .await;
    mgr_a
        .add_address(
            48,
            PeerAddress::new(loopback(tcp_port_b), TransportKind::Tcp),
        )
        .await;
    wait_for_link(&mgr_a, 48, TransportKind::Quic).await;
    wait_for_link(&mgr_a, 48, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 47, TransportKind::Quic).await;

    // This is larger than a QUIC DATAGRAM but well below the configured frame
    // limit. Strict s2s/2 streams must not carry BestEffort, so TCP is the
    // compatible reliable fallback while the QUIC session stays healthy.
    let payload = Bytes::from(vec![b'v'; 4 * 1024]);
    mgr_a
        .send(
            48,
            ServiceLevel::BestEffort,
            None,
            MessageClass::HighPriority,
            payload.clone(),
        )
        .await
        .unwrap();

    let received = timeout(Duration::from_secs(2), inbound_b.high_priority().recv())
        .await
        .expect("TCP fallback receive timeout")
        .expect("inbound queue closed");
    assert_eq!(received.from(), 47);
    assert_eq!(received.transport(), TransportKind::Tcp);
    // Legacy stream transports expose their physical service level on the
    // transport envelope. OverlayData inside the payload retains the
    // application's BestEffort contract.
    assert_eq!(received.level(), ServiceLevel::Reliable);
    assert_eq!(received.class(), MessageClass::HighPriority);
    assert_eq!(received.payload(), &payload);
    assert!(mgr_a.has_live_transport_kind(48, TransportKind::Quic));
    assert!(mgr_b.has_live_transport_kind(47, TransportKind::Quic));

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn quic_v1_fallback_keeps_best_effort_on_legacy_stream() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[43, 44]);
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let cfg_a = config_with_quic(&pki, 0, loopback(port_a));
    let cfg_b = config_with_quic(&pki, 1, loopback(port_b)).with_quic_v1_only_for_test();

    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    mgr_a
        .add_address(44, PeerAddress::new(loopback(port_b), TransportKind::Quic))
        .await;
    wait_for_link(&mgr_a, 44, TransportKind::Quic).await;

    mgr_a
        .send(
            44,
            ServiceLevel::BestEffort,
            None,
            MessageClass::HighPriority,
            Bytes::from_static(b"legacy-best-effort"),
        )
        .await
        .unwrap();
    let received = timeout(Duration::from_secs(2), inbound_b.high_priority().recv())
        .await
        .expect("QUIC v1 receive timeout")
        .expect("inbound queue closed");
    assert_eq!(received.payload().as_ref(), b"legacy-best-effort");
    assert_eq!(received.transport(), TransportKind::Quic);

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn quic_v2_rejects_disabled_local_datagram_support() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[45, 46]);
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let cfg_a = config_with_quic(&pki, 0, loopback(port_a))
        .with_quic_datagram_send_buffer_bytes(0)
        .with_quic_datagram_receive_buffer_bytes(0);
    let cfg_b = config_with_quic(&pki, 1, loopback(port_b));

    let (mgr_b, _inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    mgr_a
        .add_address(46, PeerAddress::new(loopback(port_b), TransportKind::Quic))
        .await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!mgr_a.has_live_transport_kind(46, TransportKind::Quic));

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

fn config_for_compression(pki: &Pki, node_idx: usize, tcp: SocketAddr) -> TransportConfig {
    let (cert, key) = &pki.nodes[node_idx];
    TransportConfig::new(pki.ca_path.clone(), cert.clone(), key.clone())
        .with_tcp_listen(tcp)
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(200))
        .with_ping_interval(Duration::from_secs(60))
        .with_idle_ping_interval(Duration::from_secs(60))
        .with_bandwidth_probe_interval(Duration::from_secs(60))
        .with_bandwidth_probe_size(0)
        .with_bandwidth_window(Duration::from_secs(30))
        .with_compression_min_bytes(1)
        .with_compression_min_savings_percent(0)
        .with_compression_level(1)
}

#[derive(Clone, Copy, Debug)]
enum CompressionScenario {
    Identity,
    Zstd,
    AdaptiveZstd,
}

impl CompressionScenario {
    fn apply(self, cfg: TransportConfig) -> TransportConfig {
        match self {
            Self::Identity => cfg.with_compression_enabled(false),
            Self::Zstd => cfg
                .with_compression_enabled(true)
                .with_compression_adaptive_dictionary_enabled(false),
            Self::AdaptiveZstd => cfg
                .with_compression_enabled(true)
                .with_compression_adaptive_dictionary_enabled(true),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct WireEfficiency {
    payload_bytes: u64,
    wire_bytes: u64,
}

impl WireEfficiency {
    fn wire_ratio(self) -> f64 {
        self.wire_bytes as f64 / self.payload_bytes.max(1) as f64
    }

    fn savings_vs(self, baseline: Self) -> f64 {
        if baseline.wire_bytes == 0 {
            return 0.0;
        }
        100.0 * (baseline.wire_bytes.saturating_sub(self.wire_bytes) as f64)
            / baseline.wire_bytes as f64
    }
}

/// Checks that a manager discovers a seed peer without knowing its node id in
/// advance.
/// Expected: the seed address is enough to establish mTLS, read the peer's
/// identity from its certificate, and register a live TCP link on both sides.
#[tokio::test]
async fn seed_address_discovers_peer_without_node_id() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for(&pki, 0, loopback(port_a)).with_seed_target(SeedAddress::new(
        loopback(port_b).to_string(),
        TransportKind::Tcp,
    ));
    let cfg_b = config_for(&pki, 1, loopback(port_b));

    // Start the listener before A performs its initial, unidentified seed
    // dial. `cfg_a` has only B's socket address, not B's node id.
    let (mgr_b, _inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();

    wait_for_link(&mgr_a, 2, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 1, TransportKind::Tcp).await;

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

/// Checks that two S2S transport managers establish mTLS over TCP and exchange
/// both regular and high-priority frames.
/// Expected: each side receives the peer's payload with the correct node id,
/// message class, and TCP transport marker. Mumble does not define S2S
/// transport; this crate extends the side-channel idea present in
/// `D:\shitspeak\slavehub.go` while preserving Mumble's authenticated-server
/// assumptions from `D:\mumble\src\murmur`.
#[tokio::test]
async fn two_node_tcp_data_roundtrip() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);

    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for(&pki, 0, loopback(port_a));
    let cfg_b = config_for(&pki, 1, loopback(port_b));

    let (mgr_a, mut inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    assert_eq!(mgr_a.local_node_id(), 1);
    assert_eq!(mgr_b.local_node_id(), 2);

    // A learns where to dial B.
    mgr_a
        .add_address(2, PeerAddress::new(loopback(port_b), TransportKind::Tcp))
        .await;

    // Wait for the supervisor on A to dial and complete the mTLS handshake.
    // Side B accepts and registers A automatically when the handshake lands.
    wait_for_link(&mgr_a, 2, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 1, TransportKind::Tcp).await;

    // A → B
    mgr_a
        .send(
            2,
            ServiceLevel::Reliable,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"hi-from-a"),
        )
        .await
        .unwrap();
    let recv = timeout(Duration::from_secs(2), inbound_b.regular().recv())
        .await
        .expect("a→b recv timeout")
        .expect("a→b recv channel closed");
    assert_eq!(recv.from(), 1);
    assert_eq!(recv.transport(), TransportKind::Tcp);
    assert_eq!(recv.class(), MessageClass::Regular);
    assert_eq!(recv.payload().as_ref(), b"hi-from-a");

    // B → A
    mgr_b
        .send(
            1,
            ServiceLevel::Reliable,
            None,
            MessageClass::HighPriority,
            Bytes::from_static(b"hi-from-b"),
        )
        .await
        .unwrap();
    let recv = timeout(Duration::from_secs(2), inbound_a.high_priority().recv())
        .await
        .expect("b→a recv timeout")
        .expect("b→a recv channel closed");
    assert_eq!(recv.from(), 2);
    assert_eq!(recv.class(), MessageClass::HighPriority);
    assert_eq!(recv.payload().as_ref(), b"hi-from-b");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
    let _ = inbound_a; // keep alive until end
    let _ = inbound_b;
}

/// Checks that an idle link does not synthesize throughput from bandwidth probes.
/// Expected: liveness pings establish RTT samples, but passive throughput stays
/// zero until real Data frames flow.
#[tokio::test]
async fn idle_link_reports_zero_passive_throughput() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[100, 200]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for(&pki, 0, loopback(port_a));
    let cfg_b = config_for(&pki, 1, loopback(port_b));

    let (mgr_a, _ina) = ConnectionManager::start(cfg_a).await.unwrap();
    let (_mgr_b, _inb) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(200, PeerAddress::new(loopback(port_b), TransportKind::Tcp))
        .await;
    wait_for_link(&mgr_a, 200, TransportKind::Tcp).await;

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if std::time::Instant::now() >= deadline {
            break;
        }
        if let Some(per_t) = mgr_a.metrics_snapshot().for_node(200) {
            if let Some(tcp) = per_t.get(&TransportKind::Tcp) {
                if tcp.samples() >= 1 {
                    assert_eq!(tcp.observed_recv_bps(), 0.0);
                    assert_eq!(tcp.observed_sent_bps(), 0.0);
                    assert_eq!(tcp.estimated_throughput_bps(), 0.0);
                    assert_eq!(tcp.throughput_confidence_ppm(), 0);
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never recorded keepalive RTT samples");
}

/// Checks passive throughput directionality for one-way data.
/// Expected: sending A -> B raises only A's observed sent rate and B's
/// observed recv rate; the opposite directions remain idle.
#[tokio::test]
async fn one_way_tcp_data_updates_directional_passive_throughput() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[101, 202]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for(&pki, 0, loopback(port_a));
    let cfg_b = config_for(&pki, 1, loopback(port_b));

    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(202, PeerAddress::new(loopback(port_b), TransportKind::Tcp))
        .await;
    wait_for_link(&mgr_a, 202, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 101, TransportKind::Tcp).await;

    let payload = Bytes::from_static(b"one-way-passive-throughput");
    mgr_a
        .send(
            202,
            ServiceLevel::Reliable,
            None,
            MessageClass::Regular,
            payload.clone(),
        )
        .await
        .unwrap();

    let recv = timeout(Duration::from_secs(2), inbound_b.regular().recv())
        .await
        .expect("a->b recv timeout")
        .expect("a->b recv channel closed");
    assert_eq!(recv.from(), 101);
    assert_eq!(recv.transport(), TransportKind::Tcp);
    assert_eq!(recv.payload(), &payload);

    let (sender, receiver) = wait_for_one_way_tcp_passive_metrics(&mgr_a, 202, &mgr_b, 101).await;
    assert!(sender.observed_sent_bps() > 0.0);
    assert_eq!(sender.observed_recv_bps(), 0.0);
    assert_eq!(
        sender.estimated_throughput_bps(),
        sender.observed_sent_bps()
    );
    assert!(receiver.observed_recv_bps() > 0.0);
    assert_eq!(receiver.observed_sent_bps(), 0.0);

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

/// Checks adaptive L1 compression over a real mTLS TCP transport.
/// Expected: after a warmup phase, the learned dictionary keeps delivery
/// correct and reduces measured transport-frame bytes far below identity,
/// while staying competitive with ordinary zstd on the same payload shape.
#[tokio::test]
async fn adaptive_compression_reduces_tcp_wire_bytes_after_warmup() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();

    let identity =
        measure_tcp_wire_efficiency(151, 252, CompressionScenario::Identity, false).await;
    let zstd = measure_tcp_wire_efficiency(153, 254, CompressionScenario::Zstd, false).await;
    let adaptive =
        measure_tcp_wire_efficiency(155, 256, CompressionScenario::AdaptiveZstd, true).await;

    eprintln!(
        "adaptive compression efficiency: payload={}B identity_wire={}B zstd_wire={}B adaptive_wire={}B adaptive_ratio={:.3} savings_vs_identity={:.1}% savings_vs_zstd={:.1}%",
        adaptive.payload_bytes,
        identity.wire_bytes,
        zstd.wire_bytes,
        adaptive.wire_bytes,
        adaptive.wire_ratio(),
        adaptive.savings_vs(identity),
        adaptive.savings_vs(zstd),
    );

    assert_eq!(identity.payload_bytes, adaptive.payload_bytes);
    assert_eq!(zstd.payload_bytes, adaptive.payload_bytes);
    assert!(
        adaptive.wire_bytes * 100 <= identity.wire_bytes * 45,
        "adaptive compression should save at least 55% vs identity; identity={identity:?} adaptive={adaptive:?}"
    );
    assert!(
        adaptive.wire_bytes <= zstd.wire_bytes,
        "adaptive dictionary should not be larger than plain zstd for this repeated S2S payload shape; zstd={zstd:?} adaptive={adaptive:?}"
    );
}

/// Checks mixed capability safety for rolling upgrades or per-node opt-out.
/// Expected: an adaptive sender trains locally, but because the receiver does
/// not advertise dictionary support in transport Hello, the sender keeps using
/// identity/plain-zstd frames and delivery continues after warmup.
#[tokio::test]
async fn adaptive_compression_waits_for_peer_dictionary_capability() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[157, 258]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for_compression(&pki, 0, loopback(port_a))
        .with_compression_adaptive_dictionary_enabled(true);
    let cfg_b = config_for_compression(&pki, 1, loopback(port_b))
        .with_compression_adaptive_dictionary_enabled(false);

    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(258, PeerAddress::new(loopback(port_b), TransportKind::Tcp))
        .await;
    wait_for_link(&mgr_a, 258, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 157, TransportKind::Tcp).await;

    for i in 0..120 {
        send_tcp_compression_sample(&mgr_a, &mut inbound_b, 258, i).await;
    }

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

/// Checks service-level fallback when only TCP is available.
/// Expected: a BestEffort frame is still delivered over TCP, with the received
/// frame recording TCP as the actual transport. This is this crate's S2S
/// transport policy, built to carry Mumble/shitspeak server messages even when
/// an unreliable path is unavailable.
#[tokio::test]
async fn upward_fallback_uses_tcp_for_best_effort() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[10, 20]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = config_for(&pki, 0, loopback(port_a));
    let cfg_b = config_for(&pki, 1, loopback(port_b));

    let (mgr_a, _ina) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inb) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(20, PeerAddress::new(loopback(port_b), TransportKind::Tcp))
        .await;
    wait_for_link(&mgr_a, 20, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 10, TransportKind::Tcp).await;

    // Send BestEffort — only TCP is up, so it must fall back to TCP.
    mgr_a
        .send(
            20,
            ServiceLevel::BestEffort,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"fb"),
        )
        .await
        .unwrap();
    let recv = timeout(Duration::from_secs(2), inb.regular().recv())
        .await
        .expect("recv timeout")
        .expect("channel closed");
    // Frame envelope still carries level=BestEffort but the actual transport
    // is TCP (Reliable).
    assert_eq!(recv.transport(), TransportKind::Tcp);
}

/// Checks UDP packet-encrypted S2S transport establishment and bidirectional delivery.
/// Expected: both nodes install the UDP route and exchange BestEffort frames
/// with the correct peer node id, class, payload, and UDP transport marker.
/// Mumble's client UDP crypt path is in `D:\mumble\src\murmur\Server.cpp::run`;
/// shitspeak's UDP/OCB2 precedent is in `D:\shitspeak\client.go`; this test
/// verifies this crate's S2S encrypted-datagram transport equivalent.
#[tokio::test]
async fn two_node_udp_packet_encryption_roundtrip() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[111, 222]);
    let tcp_port_a = pick_free_port().await;
    let tcp_port_b = pick_free_port().await;
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let cfg_a = config_with_tcp_and_udp(&pki, 0, loopback(tcp_port_a), loopback(port_a));
    let cfg_b = config_with_tcp_and_udp(&pki, 1, loopback(tcp_port_b), loopback(port_b));

    let (mgr_a, mut inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    assert_eq!(mgr_a.local_node_id(), 111);
    assert_eq!(mgr_b.local_node_id(), 222);

    // UDP key exchange is armed only after a reliable route is live.
    mgr_a
        .add_address(
            222,
            PeerAddress::new(loopback(tcp_port_b), TransportKind::Tcp),
        )
        .await;
    wait_for_link(&mgr_a, 222, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 111, TransportKind::Tcp).await;

    // A learns where to send encrypted UDP packets. B installs the reverse
    // route when A's first encrypted packet confirms B's Noise candidate.
    mgr_a
        .add_address(222, PeerAddress::new(loopback(port_b), TransportKind::Udp))
        .await;

    wait_for_link(&mgr_a, 222, TransportKind::Udp).await;
    wait_for_link(&mgr_b, 111, TransportKind::Udp).await;

    // A → B over encrypted UDP.
    mgr_a
        .send(
            222,
            ServiceLevel::BestEffort,
            None,
            MessageClass::HighPriority,
            Bytes::from_static(b"voice-frame-from-a"),
        )
        .await
        .unwrap();
    let recv = timeout(Duration::from_secs(3), inbound_b.high_priority().recv())
        .await
        .expect("a→b encrypted udp recv timeout")
        .expect("a→b channel closed");
    assert_eq!(recv.from(), 111);
    assert_eq!(recv.transport(), TransportKind::Udp);
    assert_eq!(recv.class(), MessageClass::HighPriority);
    assert_eq!(recv.payload().as_ref(), b"voice-frame-from-a");

    // B → A over the reverse encrypted UDP route.
    mgr_b
        .send(
            111,
            ServiceLevel::BestEffort,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"control-frame-from-b"),
        )
        .await
        .unwrap();
    let recv = timeout(Duration::from_secs(3), inbound_a.regular().recv())
        .await
        .expect("b→a encrypted udp recv timeout")
        .expect("b→a channel closed");
    assert_eq!(recv.from(), 222);
    assert_eq!(recv.transport(), TransportKind::Udp);
    assert_eq!(recv.payload().as_ref(), b"control-frame-from-b");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn simultaneous_udp_packet_encryption_dials_converge() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[121, 232]);
    let tcp_port_a = pick_free_port().await;
    let tcp_port_b = pick_free_port().await;
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let cfg_a = config_with_tcp_and_udp(&pki, 0, loopback(tcp_port_a), loopback(port_a));
    let cfg_b = config_with_tcp_and_udp(&pki, 1, loopback(tcp_port_b), loopback(port_b));

    let (mgr_a, mut inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(
            232,
            PeerAddress::new(loopback(tcp_port_b), TransportKind::Tcp),
        )
        .await;
    wait_for_link(&mgr_a, 232, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, 121, TransportKind::Tcp).await;

    mgr_a
        .add_address(232, PeerAddress::new(loopback(port_b), TransportKind::Udp))
        .await;
    mgr_b
        .add_address(121, PeerAddress::new(loopback(port_a), TransportKind::Udp))
        .await;

    wait_for_link(&mgr_a, 232, TransportKind::Udp).await;
    wait_for_link(&mgr_b, 121, TransportKind::Udp).await;

    mgr_a
        .send(
            232,
            ServiceLevel::BestEffort,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"cross-a"),
        )
        .await
        .unwrap();
    mgr_b
        .send(
            121,
            ServiceLevel::BestEffort,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"cross-b"),
        )
        .await
        .unwrap();

    let recv_b = timeout(Duration::from_secs(3), inbound_b.regular().recv())
        .await
        .expect("a->b simultaneous udp recv timeout")
        .expect("a->b channel closed");
    let recv_a = timeout(Duration::from_secs(3), inbound_a.regular().recv())
        .await
        .expect("b->a simultaneous udp recv timeout")
        .expect("b->a channel closed");

    assert_eq!(recv_b.from(), 121);
    assert_eq!(recv_b.transport(), TransportKind::Udp);
    assert_eq!(recv_b.payload().as_ref(), b"cross-a");
    assert_eq!(recv_a.from(), 232);
    assert_eq!(recv_a.transport(), TransportKind::Udp);
    assert_eq!(recv_a.payload().as_ref(), b"cross-b");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn simultaneous_kcp_dials_converge_without_tls_role_collision() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[131, 242]);
    let port_a = pick_free_udp_port().await;
    let port_b = pick_free_udp_port().await;
    let (cert_a, key_a) = &pki.nodes[0];
    let (cert_b, key_b) = &pki.nodes[1];
    let cfg_a = TransportConfig::new(pki.ca_path.clone(), cert_a.clone(), key_a.clone())
        .with_kcp_listen(loopback(port_a))
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(500))
        .with_ping_interval(Duration::from_millis(300))
        .with_bandwidth_probe_size(0);
    let cfg_b = TransportConfig::new(pki.ca_path.clone(), cert_b.clone(), key_b.clone())
        .with_kcp_listen(loopback(port_b))
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(500))
        .with_ping_interval(Duration::from_millis(300))
        .with_bandwidth_probe_size(0);

    let (mgr_a, mut inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(242, PeerAddress::new(loopback(port_b), TransportKind::Kcp))
        .await;
    mgr_b
        .add_address(131, PeerAddress::new(loopback(port_a), TransportKind::Kcp))
        .await;

    wait_for_link(&mgr_a, 242, TransportKind::Kcp).await;
    wait_for_link(&mgr_b, 131, TransportKind::Kcp).await;

    mgr_a
        .send(
            242,
            ServiceLevel::ReliableLowLatency,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"kcp-a"),
        )
        .await
        .unwrap();
    mgr_b
        .send(
            131,
            ServiceLevel::ReliableLowLatency,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"kcp-b"),
        )
        .await
        .unwrap();

    let recv_b = timeout(Duration::from_secs(3), inbound_b.regular().recv())
        .await
        .expect("a->b simultaneous kcp recv timeout")
        .expect("a->b channel closed");
    let recv_a = timeout(Duration::from_secs(3), inbound_a.regular().recv())
        .await
        .expect("b->a simultaneous kcp recv timeout")
        .expect("b->a channel closed");

    assert_eq!(recv_b.from(), 131);
    assert_eq!(recv_b.transport(), TransportKind::Kcp);
    assert_eq!(recv_b.payload().as_ref(), b"kcp-a");
    assert_eq!(recv_a.from(), 242);
    assert_eq!(recv_a.transport(), TransportKind::Kcp);
    assert_eq!(recv_a.payload().as_ref(), b"kcp-b");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

fn loopback_v6(port: u16) -> SocketAddr {
    SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port)
}

async fn wait_for_duplicate_identity(mgr: &ConnectionManager) -> crate::DuplicateIdentityEvidence {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if let Some(evidence) = mgr.duplicate_identity_evidence() {
            return evidence;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("duplicate identity was never reported");
}

/// Regression: on 2026-10-04 a node booted with another node's certificate.
/// Its seed dial reached the incumbent and failed with "self-loop rejected",
/// which was filed as "seed resolves to this node" and the impostor joined
/// the overlay. A dial that reaches a different process presenting the local
/// identity must be reported as duplicate-identity evidence.
#[tokio::test]
async fn seed_dial_to_remote_holder_of_local_identity_reports_duplicate() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[2]);
    let port_incumbent = pick_free_port().await;
    let port_impostor = pick_free_port().await;
    let cfg_incumbent = config_for(&pki, 0, loopback(port_incumbent));
    let cfg_impostor = config_for(&pki, 0, loopback(port_impostor)).with_seed_target(
        SeedAddress::new(loopback(port_incumbent).to_string(), TransportKind::Tcp),
    );

    let (incumbent, _inbound_incumbent) = ConnectionManager::start(cfg_incumbent).await.unwrap();
    let (impostor, _inbound_impostor) = ConnectionManager::start(cfg_impostor).await.unwrap();

    assert!(
        impostor
            .wait_initial_seed_dials(impostor.initial_seed_dial_bound())
            .await,
        "initial seed dial never finished"
    );
    let evidence = impostor
        .duplicate_identity_evidence()
        .expect("seed dial to the incumbent must prove a duplicate identity");
    assert_eq!(
        evidence.kind(),
        crate::DuplicateIdentityEvidenceKind::RemoteSelfLoop
    );
    assert_eq!(evidence.transport(), TransportKind::Tcp);
    assert_eq!(evidence.remote(), Some(loopback(port_incumbent)));
    assert_eq!(incumbent.duplicate_identity_evidence(), None);

    impostor.shutdown().await;
    incumbent.shutdown().await;
}

/// A dial that loops back into this process's own listener (loopback or NAT
/// hairpin) is a plain self-loop, not a duplicate identity.
#[tokio::test]
async fn dial_looping_back_to_own_listener_is_not_duplicate_identity() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[2]);
    let port = pick_free_port().await;
    let (mgr, _inbound) = ConnectionManager::start(config_for(&pki, 0, loopback(port)))
        .await
        .unwrap();

    // The address book claims node 5 lives at our own listener.
    mgr.add_address(5, PeerAddress::new(loopback(port), TransportKind::Tcp))
        .await;
    tokio::time::sleep(crate::duplicate_identity::SELF_LOOP_ACCEPT_GRACE + Duration::from_secs(1))
        .await;

    assert_eq!(mgr.duplicate_identity_evidence(), None);
    mgr.shutdown().await;
}

/// A peer holding a live session for node 2 refuses another node-2 session
/// from an endpoint it has never seen node 2 at, and tells the dialer.
#[tokio::test]
async fn tcp_peer_rejects_live_identity_from_new_endpoint() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_peer = pick_free_port().await;
    let port_peer_v6 = pick_free_port().await;
    let port_incumbent = pick_free_port().await;
    let port_impostor = pick_free_port().await;
    let cfg_peer =
        config_for(&pki, 0, loopback(port_peer)).with_tcp_listen(loopback_v6(port_peer_v6));
    let (peer, _inbound_peer) = ConnectionManager::start(cfg_peer).await.unwrap();
    // Transport state alone cannot call a second session a duplicate: only an
    // overlay knows which node ids are live neighbours. Install an oracle that
    // reports node 2 as live, the way a running overlay would.
    peer.set_identity_liveness_oracle(Some(Arc::new(|node| {
        (node == 2).then_some((777u64, Duration::from_millis(50)))
    })));
    let (incumbent, _inbound_incumbent) =
        ConnectionManager::start(config_for(&pki, 1, loopback(port_incumbent)))
            .await
            .unwrap();
    incumbent
        .add_address(1, PeerAddress::new(loopback(port_peer), TransportKind::Tcp))
        .await;
    wait_for_link(&peer, 2, TransportKind::Tcp).await;

    let (impostor, _inbound_impostor) =
        ConnectionManager::start(config_for(&pki, 1, loopback(port_impostor)))
            .await
            .unwrap();
    impostor
        .add_address(
            1,
            PeerAddress::new(loopback_v6(port_peer_v6), TransportKind::Tcp),
        )
        .await;

    let evidence = wait_for_duplicate_identity(&impostor).await;
    assert_eq!(
        evidence.kind(),
        crate::DuplicateIdentityEvidenceKind::RejectedByPeer
    );
    assert_eq!(evidence.reporter(), Some(1));
    assert!(peer.has_live_transport_kind(2, TransportKind::Tcp));
    assert_eq!(incumbent.duplicate_identity_evidence(), None);

    impostor.shutdown().await;
    incumbent.shutdown().await;
    peer.shutdown().await;
}

#[tokio::test]
async fn quic_peer_rejects_live_identity_from_new_endpoint() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_peer = pick_free_udp_port().await;
    let port_peer_v6 = pick_free_udp_port().await;
    let port_incumbent = pick_free_udp_port().await;
    let port_impostor = pick_free_udp_port().await;
    let cfg_peer =
        config_with_quic(&pki, 0, loopback(port_peer)).with_quic_listen(loopback_v6(port_peer_v6));
    let (peer, _inbound_peer) = ConnectionManager::start(cfg_peer).await.unwrap();
    // Transport state alone cannot call a second session a duplicate: only an
    // overlay knows which node ids are live neighbours. Install an oracle that
    // reports node 2 as live, the way a running overlay would.
    peer.set_identity_liveness_oracle(Some(Arc::new(|node| {
        (node == 2).then_some((777u64, Duration::from_millis(50)))
    })));
    let (incumbent, _inbound_incumbent) =
        ConnectionManager::start(config_with_quic(&pki, 1, loopback(port_incumbent)))
            .await
            .unwrap();
    incumbent
        .add_address(
            1,
            PeerAddress::new(loopback(port_peer), TransportKind::Quic),
        )
        .await;
    wait_for_link(&peer, 2, TransportKind::Quic).await;

    let (impostor, _inbound_impostor) =
        ConnectionManager::start(config_with_quic(&pki, 1, loopback(port_impostor)))
            .await
            .unwrap();
    impostor
        .add_address(
            1,
            PeerAddress::new(loopback_v6(port_peer_v6), TransportKind::Quic),
        )
        .await;

    let evidence = wait_for_duplicate_identity(&impostor).await;
    assert_eq!(
        evidence.kind(),
        crate::DuplicateIdentityEvidenceKind::RejectedByPeer
    );
    assert_eq!(evidence.transport(), TransportKind::Quic);
    assert_eq!(evidence.reporter(), Some(1));
    assert!(peer.has_live_transport_kind(2, TransportKind::Quic));
    assert_eq!(incumbent.duplicate_identity_evidence(), None);

    impostor.shutdown().await;
    incumbent.shutdown().await;
    peer.shutdown().await;
}

/// A second session for a live node id from an endpoint the peer already
/// knows (here: the incumbent's own IP) is a reconnect and is admitted.
#[tokio::test]
async fn peer_admits_live_identity_from_known_endpoint() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_peer = pick_free_port().await;
    let port_incumbent = pick_free_port().await;
    let port_reconnect = pick_free_port().await;
    let (peer, _inbound_peer) = ConnectionManager::start(config_for(&pki, 0, loopback(port_peer)))
        .await
        .unwrap();
    let (incumbent, _inbound_incumbent) =
        ConnectionManager::start(config_for(&pki, 1, loopback(port_incumbent)))
            .await
            .unwrap();
    incumbent
        .add_address(1, PeerAddress::new(loopback(port_peer), TransportKind::Tcp))
        .await;
    wait_for_link(&peer, 2, TransportKind::Tcp).await;

    let (reconnect, _inbound_reconnect) =
        ConnectionManager::start(config_for(&pki, 1, loopback(port_reconnect)))
            .await
            .unwrap();
    reconnect
        .add_address(1, PeerAddress::new(loopback(port_peer), TransportKind::Tcp))
        .await;
    wait_for_link(&reconnect, 1, TransportKind::Tcp).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(reconnect.duplicate_identity_evidence(), None);
    assert!(reconnect.has_live_transport_kind(1, TransportKind::Tcp));

    reconnect.shutdown().await;
    incumbent.shutdown().await;
    peer.shutdown().await;
}

async fn wait_for_link(mgr: &ConnectionManager, node: u16, kind: TransportKind) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if let Some(per_t) = mgr.metrics_snapshot().for_node(node) {
            if per_t.contains_key(&kind) {
                return;
            }
        }
        // Check via send-probe path: a peer with a live stream will be in the
        // peer table; if not yet, try once and let the supervisor retry.
        if mgr.has_live_transport_kind(node, kind) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("link to {node} via {kind:?} never came up");
}

async fn measure_tcp_wire_efficiency(
    node_a: u16,
    node_b: u16,
    scenario: CompressionScenario,
    warmup: bool,
) -> WireEfficiency {
    let pki = mint_pki(&[node_a, node_b]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let cfg_a = scenario.apply(config_for_compression(&pki, 0, loopback(port_a)));
    let cfg_b = scenario.apply(config_for_compression(&pki, 1, loopback(port_b)));

    let (mgr_a, _inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();

    mgr_a
        .add_address(
            node_b,
            PeerAddress::new(loopback(port_b), TransportKind::Tcp),
        )
        .await;
    wait_for_link(&mgr_a, node_b, TransportKind::Tcp).await;
    wait_for_link(&mgr_b, node_a, TransportKind::Tcp).await;

    if warmup {
        for i in 0..160 {
            send_tcp_compression_sample(&mgr_a, &mut inbound_b, node_b, i).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        for i in 160..176 {
            send_tcp_compression_sample(&mgr_a, &mut inbound_b, node_b, i).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let before = tcp_metrics(&mgr_a, node_b);
    for i in 128..152 {
        send_tcp_compression_sample(&mgr_a, &mut inbound_b, node_b, i).await;
    }
    let after = tcp_metrics(&mgr_a, node_b);

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;

    WireEfficiency {
        payload_bytes: after.sent_bytes().saturating_sub(before.sent_bytes()),
        wire_bytes: after
            .wire_sent_bytes()
            .saturating_sub(before.wire_sent_bytes()),
    }
}

async fn send_tcp_compression_sample(
    mgr: &ConnectionManager,
    inbound: &mut Inbound,
    node: u16,
    seq: usize,
) {
    let payload = adaptive_compression_payload(seq);
    mgr.send_via_with_options(
        node,
        TransportKind::Tcp,
        MessageClass::Regular,
        payload.clone(),
        SendOptions::default().allow_l1_compression(),
    )
    .await
    .unwrap();

    let recv = timeout(Duration::from_secs(3), inbound.regular().recv())
        .await
        .expect("adaptive compression recv timeout")
        .expect("adaptive compression recv channel closed");
    assert_eq!(recv.transport(), TransportKind::Tcp);
    assert_eq!(recv.payload(), &payload);
}

fn adaptive_compression_payload(seq: usize) -> Bytes {
    Bytes::from(format!(
        "topic=channels;kind=StrictCatchupResp;server_id=default;\
         origin_node={};snapshot_version={};history_version={};history_freshness=170000{};\
         channel_path=/Root/Team/{}/Room/{};actor_session={};target_session={};\
         permissions=TextMessage,Enter,Speak,Whisper,Traverse;\
         groups=admin,moderator,authenticated,registered;\
         acl_read=true;acl_write=false;codec=opus;comment_hash=0123456789abcdef;\
         plugin_context=overlay-replication-application-transport;\
         checksum={:08x};",
        100 + (seq % 7),
        10_000 + seq,
        50_000 + seq,
        seq % 1000,
        seq % 12,
        seq % 31,
        1_000 + seq,
        2_000 + seq,
        seq.wrapping_mul(2_654_435_761usize) as u32,
    ))
}

fn tcp_metrics(mgr: &ConnectionManager, node: u16) -> LinkMetrics {
    mgr.metrics_snapshot()
        .for_node(node)
        .and_then(|per_transport| per_transport.get(&TransportKind::Tcp))
        .cloned()
        .expect("tcp metrics")
}

async fn wait_for_one_way_tcp_passive_metrics(
    sender_manager: &ConnectionManager,
    sender_node: u16,
    receiver_manager: &ConnectionManager,
    receiver_node: u16,
) -> (LinkMetrics, LinkMetrics) {
    timeout(Duration::from_secs(2), async {
        loop {
            let sender = tcp_metrics(sender_manager, sender_node);
            let receiver = tcp_metrics(receiver_manager, receiver_node);
            if sender.observed_sent_bps() > 0.0
                && sender.observed_recv_bps() == 0.0
                && receiver.observed_recv_bps() > 0.0
                && receiver.observed_sent_bps() == 0.0
            {
                return (sender, receiver);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("one-way TCP passive throughput metrics did not converge")
}

// ---------------------------------------------------------------------------
// Quiet-traffic tests: dual-session dedupe and keepalive suppression.
// ---------------------------------------------------------------------------

/// Stream-transport config for the dedupe / keepalive tests. The listener is
/// TCP for `Tcp` and UDP-based for `Kcp` / `Quic`.
fn stream_cfg(pki: &Pki, node_idx: usize, kind: TransportKind, port: u16) -> TransportConfig {
    let (cert, key) = &pki.nodes[node_idx];
    let base = TransportConfig::new(pki.ca_path.clone(), cert.clone(), key.clone())
        .with_reconnect_check_interval(Duration::from_millis(50))
        .with_backoff_initial(Duration::from_millis(20))
        .with_backoff_cap(Duration::from_millis(500))
        .with_ping_interval(Duration::from_millis(300))
        .with_quic_session_setup_timeout(Duration::from_secs(2))
        .with_redundant_session_close_grace(Duration::from_millis(200));
    match kind {
        TransportKind::Tcp => base.with_tcp_listen(loopback(port)),
        TransportKind::Kcp => base.with_kcp_listen(loopback(port)),
        TransportKind::Quic => base.with_quic_listen(loopback(port)),
        TransportKind::Udp => panic!("stream_cfg is for stream transports"),
    }
}

async fn stream_port(kind: TransportKind) -> u16 {
    match kind {
        TransportKind::Tcp => pick_free_port().await,
        _ => pick_free_udp_port().await,
    }
}

fn stream_level(kind: TransportKind) -> ServiceLevel {
    match kind {
        TransportKind::Tcp => ServiceLevel::Reliable,
        _ => ServiceLevel::ReliableLowLatency,
    }
}

/// Session counters that show which side dialled and whether the election ran.
fn dedupe_counters(kind: TransportKind) -> (u64, u64, u64) {
    let snapshot = crate::session_metrics_snapshot();
    let transport = dedupe_transport_name(kind);
    let dials_to = |node: u16| {
        snapshot
            .dial_attempts_by_peer()
            .iter()
            .filter(|row| row.peer() == Some(node) && row.transport() == transport)
            .map(|row| row.count())
            .sum::<u64>()
    };
    (
        dials_to(152),
        dials_to(151),
        snapshot.redundant_sessions_closed_count(kind),
    )
}

fn dedupe_transport_name(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::Tcp => "tcp",
        TransportKind::Kcp => "kcp",
        TransportKind::Quic => "quic",
        TransportKind::Udp => "udp",
    }
}

async fn dedupe_pair_converges_to_one_session(kind: TransportKind) {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[151, 152]);
    let port_a = stream_port(kind).await;
    let port_b = stream_port(kind).await;
    let cfg_a = stream_cfg(&pki, 0, kind, port_a).with_dedupe_redundant_sessions(true);
    let cfg_b = stream_cfg(&pki, 1, kind, port_b).with_dedupe_redundant_sessions(true);
    let (_, _, closed_before) = dedupe_counters(kind);

    let (mgr_a, mut inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, mut inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    mgr_a
        .add_address(152, PeerAddress::new(loopback(port_b), kind))
        .await;
    mgr_b
        .add_address(151, PeerAddress::new(loopback(port_a), kind))
        .await;
    wait_for_link(&mgr_a, 152, kind).await;
    wait_for_link(&mgr_b, 151, kind).await;

    // Converged means one session each AND the election has run. Both sides
    // dial at once, so a single session can be observed while the second
    // handshake is still in flight; that transient is not convergence.
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    loop {
        let (a, b) = (
            mgr_a.live_session_count(152, kind),
            mgr_b.live_session_count(151, kind),
        );
        let counters = dedupe_counters(kind);
        if a == 1 && b == 1 && counters.2 > closed_before {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{kind:?} pair did not converge to one session each after an election: a={a} b={b}; \
             (dials a->b, dials b->a, redundant closed) {counters:?}, closed before {closed_before}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let converged = dedupe_counters(kind);

    // The pair must stay converged: no redial storm and no flapping.
    let hold_until = std::time::Instant::now() + Duration::from_millis(1500);
    while std::time::Instant::now() < hold_until {
        let (a, b) = (
            mgr_a.live_session_count(152, kind),
            mgr_b.live_session_count(151, kind),
        );
        assert_eq!(
            (a, b),
            (1, 1),
            "{kind:?} pair left the converged state; (dials a->b, dials b->a, redundant closed) \
             at convergence {converged:?}, now {:?}",
            dedupe_counters(kind)
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (_, _, closed_after) = dedupe_counters(kind);
    assert!(
        closed_after > closed_before,
        "{kind:?} election never closed a redundant session ({closed_before} -> {closed_after})"
    );

    let level = stream_level(kind);
    mgr_a
        .send(
            152,
            level,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"dedupe-a"),
        )
        .await
        .unwrap();
    mgr_b
        .send(
            151,
            level,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"dedupe-b"),
        )
        .await
        .unwrap();
    let recv_b = timeout(Duration::from_secs(3), inbound_b.regular().recv())
        .await
        .expect("a->b recv timeout after dedupe")
        .expect("a->b channel closed");
    let recv_a = timeout(Duration::from_secs(3), inbound_a.regular().recv())
        .await
        .expect("b->a recv timeout after dedupe")
        .expect("b->a channel closed");
    assert_eq!(recv_b.payload().as_ref(), b"dedupe-a");
    assert_eq!(recv_a.payload().as_ref(), b"dedupe-b");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn tcp_pair_converges_to_one_session_per_transport() {
    dedupe_pair_converges_to_one_session(TransportKind::Tcp).await;
}

#[tokio::test]
async fn kcp_pair_converges_to_one_session_per_transport() {
    dedupe_pair_converges_to_one_session(TransportKind::Kcp).await;
}

#[tokio::test]
async fn quic_pair_converges_to_one_session_per_transport() {
    dedupe_pair_converges_to_one_session(TransportKind::Quic).await;
}

/// Dedupe is opt-in: a peer on an older build does not dedupe, so a default
/// node must keep both opposite-direction sessions and never run the election.
#[tokio::test]
async fn default_config_keeps_both_sessions_without_election() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let kind = TransportKind::Tcp;
    let pki = mint_pki(&[161, 162]);
    let port_a = stream_port(kind).await;
    let port_b = stream_port(kind).await;

    let (mgr_a, _inbound_a) = ConnectionManager::start(stream_cfg(&pki, 0, kind, port_a))
        .await
        .unwrap();
    let (mgr_b, _inbound_b) = ConnectionManager::start(stream_cfg(&pki, 1, kind, port_b))
        .await
        .unwrap();
    mgr_a
        .add_address(162, PeerAddress::new(loopback(port_b), kind))
        .await;
    mgr_b
        .add_address(161, PeerAddress::new(loopback(port_a), kind))
        .await;

    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    loop {
        let (a, b) = (
            mgr_a.live_session_count(162, kind),
            mgr_b.live_session_count(161, kind),
        );
        if a == 2 && b == 2 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "default pair did not keep both sessions: a={a} b={b}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // Several election grace periods (200 ms here) pass without a close.
    let hold_until = std::time::Instant::now() + Duration::from_millis(1000);
    while std::time::Instant::now() < hold_until {
        assert_eq!(
            (
                mgr_a.live_session_count(162, kind),
                mgr_b.live_session_count(161, kind)
            ),
            (2, 2),
            "default config closed a session"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The global redundant-close counter is not asserted here: unit tests in
    // this process call the election directly. The per-pair counts above are
    // the proof: an election would have closed one session on each end.

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

/// One-way dialled pair (A dials B), configs adjusted by `tune`.
async fn one_way_pair(
    kind: TransportKind,
    ids: [u16; 2],
    tune: impl Fn(TransportConfig) -> TransportConfig,
) -> (ConnectionManager, Inbound, ConnectionManager, Inbound) {
    install_provider_once();
    let pki = mint_pki(&ids);
    let port_a = stream_port(kind).await;
    let port_b = stream_port(kind).await;
    let cfg_a = tune(stream_cfg(&pki, 0, kind, port_a));
    let cfg_b = tune(stream_cfg(&pki, 1, kind, port_b));
    let (mgr_a, inbound_a) = ConnectionManager::start(cfg_a).await.unwrap();
    let (mgr_b, inbound_b) = ConnectionManager::start(cfg_b).await.unwrap();
    mgr_a
        .add_address(ids[1], PeerAddress::new(loopback(port_b), kind))
        .await;
    wait_for_link(&mgr_a, ids[1], kind).await;
    wait_for_link(&mgr_b, ids[0], kind).await;
    (mgr_a, inbound_a, mgr_b, inbound_b)
}

fn fast_ping(cfg: TransportConfig) -> TransportConfig {
    cfg.with_ping_interval(Duration::from_millis(100))
        .with_idle_ping_interval(Duration::from_millis(100))
}

#[tokio::test]
async fn busy_tcp_session_suppresses_pings() {
    use crate::{KeepaliveResult, session_metrics_snapshot};
    let _guard = s2s_network_test_guard().await;
    let (mgr_a, mut inbound_a, mgr_b, mut inbound_b) =
        one_way_pair(TransportKind::Tcp, [153, 154], fast_ping).await;
    tokio::spawn(async move { while inbound_a.regular().recv().await.is_some() {} });
    tokio::spawn(async move { while inbound_b.regular().recv().await.is_some() {} });
    // Let the first pongs arm the stable cadence before measuring.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let before = session_metrics_snapshot();
    for _ in 0..100 {
        mgr_a
            .send(
                154,
                ServiceLevel::Reliable,
                None,
                MessageClass::Regular,
                Bytes::from_static(b"busy-a"),
            )
            .await
            .unwrap();
        mgr_b
            .send(
                153,
                ServiceLevel::Reliable,
                None,
                MessageClass::Regular,
                Bytes::from_static(b"busy-b"),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let after = session_metrics_snapshot();
    let suppressed = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::SuppressedActive)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::SuppressedActive);
    let sent = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent);
    assert!(
        suppressed >= 3,
        "busy session should suppress pings: suppressed={suppressed} sent={sent}"
    );
    assert!(sent >= 1, "busy session must still ping: sent={sent}");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn idle_tcp_session_keeps_pinging() {
    use crate::{KeepaliveResult, session_metrics_snapshot};
    let _guard = s2s_network_test_guard().await;
    let (mgr_a, _inbound_a, mgr_b, _inbound_b) =
        one_way_pair(TransportKind::Tcp, [155, 156], fast_ping).await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    let before = session_metrics_snapshot();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = session_metrics_snapshot();
    let suppressed = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::SuppressedActive)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::SuppressedActive);
    let sent = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent);
    assert_eq!(suppressed, 0, "an idle session must not suppress pings");
    assert!(sent >= 2, "idle session keeps pinging: sent={sent}");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn standby_tcp_session_slows_pings() {
    use crate::{KeepaliveResult, session_metrics_snapshot};
    let _guard = s2s_network_test_guard().await;
    let (mgr_a, _inbound_a, mgr_b, _inbound_b) =
        one_way_pair(TransportKind::Tcp, [157, 158], |cfg| {
            fast_ping(cfg)
                .with_standby_after(Duration::from_millis(300))
                .with_standby_ping_interval(Duration::from_millis(400))
        })
        .await;

    let before = session_metrics_snapshot();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = session_metrics_snapshot();
    let standby = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::SentStandby)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::SentStandby);
    let sent = after.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent)
        - before.keepalive_count(TransportKind::Tcp, KeepaliveResult::Sent);
    assert!(standby >= 1, "idle session never entered standby");
    // Both ends pinging every 100 ms would send about 60 pings in 3 s.
    assert!(
        standby + sent < 45,
        "standby did not slow pings: sent={sent} standby={standby}"
    );

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn kcp_session_survives_standby_pinging() {
    let _guard = s2s_network_test_guard().await;
    let (mgr_a, _inbound_a, mgr_b, mut inbound_b) =
        one_way_pair(TransportKind::Kcp, [159, 160], |cfg| {
            cfg.with_idle_ping_interval(Duration::from_millis(300))
                .with_standby_after(Duration::from_millis(300))
                .with_standby_ping_interval(Duration::from_millis(400))
        })
        .await;

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(mgr_a.has_live_transport_kind(160, TransportKind::Kcp));
    assert!(mgr_b.has_live_transport_kind(159, TransportKind::Kcp));
    mgr_a
        .send(
            160,
            ServiceLevel::ReliableLowLatency,
            None,
            MessageClass::Regular,
            Bytes::from_static(b"after-standby"),
        )
        .await
        .unwrap();
    let received = timeout(Duration::from_secs(3), inbound_b.regular().recv())
        .await
        .expect("kcp recv after standby timed out")
        .expect("channel closed");
    assert_eq!(received.payload().as_ref(), b"after-standby");

    mgr_a.shutdown().await;
    mgr_b.shutdown().await;
}

#[tokio::test]
async fn failed_dial_is_counted_per_transport() {
    use crate::{HandshakeDirection, session_metrics_snapshot};
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[161, 162]);
    let port_a = pick_free_port().await;
    // Nothing listens here, so the dial is refused.
    let closed_port = pick_free_port().await;
    let (mgr_a, _inbound_a) = ConnectionManager::start(config_for(&pki, 0, loopback(port_a)))
        .await
        .unwrap();

    let before = session_metrics_snapshot();
    mgr_a
        .add_address(
            162,
            PeerAddress::new(loopback(closed_port), TransportKind::Tcp),
        )
        .await;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let after = session_metrics_snapshot();
        let failures = after.dial_result_count(TransportKind::Tcp, false)
            - before.dial_result_count(TransportKind::Tcp, false);
        let attempts = after.dial_attempts_count(TransportKind::Tcp)
            - before.dial_attempts_count(TransportKind::Tcp);
        if failures >= 1 && attempts >= 1 {
            let outbound = after.handshake_failure_count(
                TransportKind::Tcp,
                HandshakeDirection::Outbound,
                crate::HandshakeFailureReason::Other,
            ) + after.handshake_failure_count(
                TransportKind::Tcp,
                HandshakeDirection::Outbound,
                crate::HandshakeFailureReason::Reset,
            );
            assert!(
                outbound
                    > before.handshake_failure_count(
                        TransportKind::Tcp,
                        HandshakeDirection::Outbound,
                        crate::HandshakeFailureReason::Other,
                    ) + before.handshake_failure_count(
                        TransportKind::Tcp,
                        HandshakeDirection::Outbound,
                        crate::HandshakeFailureReason::Reset,
                    ),
                "a refused dial must be counted as an outbound handshake failure"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "failed dial was never counted: failures={failures} attempts={attempts}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    mgr_a.shutdown().await;
}
