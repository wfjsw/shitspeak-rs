//! Integration test scenarios.
//!
//! Each test brings up a [`Cluster`](crate::testing::Cluster) of two
//! or more `OverlayNetwork` instances on real `ConnectionManager`s, applies
//! optional [`LinkChaos`](crate::testing::LinkChaos), and asserts a
//! single end-to-end behavior. Common helpers (PKI, ports, wait predicates)
//! live in [`crate::testing`].

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::testing::{
    Capture, Cluster, MessageType, full_mesh_seeds, install_provider_once, line_seeds, loopback,
    mint_pki, overlay_cfg, pick_free_port, s2s_network_test_guard, transport_cfg,
    wait_for_full_alive_mesh, wait_for_full_routing, wait_until,
};
use crate::{application::VOICE_SERVICE_TAG, status::prometheus_samples};
use shitspeak_s2s_transport::{
    ConnectionManager, MessageClass, PeerAddress, SeedAddress, ServiceLevel, TransportKind,
};

use crate::overlay::{
    MembershipEvent, OverlayNetwork, OverlaySendOptions, RoutingMetric, SeedPeer,
};

fn distribution_event_total(cluster: &Cluster, node_id: u16, event: &str) -> f64 {
    let node = cluster.node(node_id);
    prometheus_samples(&node.overlay, &node.transport, None)
        .into_iter()
        .filter(|sample| {
            sample.name() == "shitspeak_s2s_distribution_events_total"
                && sample
                    .labels()
                    .iter()
                    .any(|(key, value)| key == "source" && value == &node_id.to_string())
                && sample
                    .labels()
                    .iter()
                    .any(|(key, value)| key == "event" && value == event)
        })
        .map(|sample| sample.value())
        .sum()
}

// ---------------------------------------------------------------------------
// Phase-2 baseline tests (5)
// ---------------------------------------------------------------------------

/// Checks basic two-node overlay discovery and LSDB convergence.
/// Expected: both nodes become alive members and learn each other's node id.
/// This S2S overlay behavior is local to this crate; it exists to preserve the
/// single-server Mumble/shitspeak semantics from `D:\mumble\src\murmur` and
/// `D:\shitspeak\server.go` when those semantics are distributed.
#[tokio::test]
async fn two_node_mesh_forms_and_lsdb_converges() {
    let cluster = Cluster::build(&[1, 2], |idx, _ids, ports| {
        // Bidirectional seeding.
        let mut out = Vec::new();
        if idx == 0 {
            out.push(SeedPeer::new(
                2,
                vec![PeerAddress::new(loopback(ports[1]), TransportKind::Tcp)],
            ));
        } else {
            out.push(SeedPeer::new(
                1,
                vec![PeerAddress::new(loopback(ports[0]), TransportKind::Tcp)],
            ));
        }
        out
    })
    .await;

    let a = cluster.node(1);
    let b = cluster.node(2);
    assert_eq!(a.overlay.local_node_id(), 1);
    assert_eq!(b.overlay.local_node_id(), 2);

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(8)).await,
        "2-node mesh failed to converge: A={:?}, B={:?}",
        a.overlay.members(),
        b.overlay.members()
    );

    cluster.shutdown_all().await;
}

/// Checks graceful overlay shutdown membership signaling.
/// Expected: node A receives `MembershipEvent::Left(200)` after node B shuts
/// down cleanly. Mumble has no S2S membership protocol; the expected behavior
/// is this crate's overlay contract for clean departure, with shitspeak's
/// `D:\shitspeak\slavehub.go` as the local side-channel precedent.
#[tokio::test]
async fn graceful_shutdown_emits_left() {
    let cluster = Cluster::build(&[100, 200], |idx, _ids, ports| {
        if idx == 0 {
            vec![SeedPeer::new(
                200,
                vec![PeerAddress::new(loopback(ports[1]), TransportKind::Tcp)],
            )]
        } else {
            vec![SeedPeer::new(
                100,
                vec![PeerAddress::new(loopback(ports[0]), TransportKind::Tcp)],
            )]
        }
    })
    .await;

    let a = cluster.node(100);
    let b = cluster.node(200);

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(8)).await,
        "2-node mesh failed to converge"
    );

    let mut events_a = a.overlay.subscribe_membership();
    b.overlay.shutdown().await;

    let mut got_left = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < until {
        if let Ok(Ok(ev)) = timeout(Duration::from_millis(500), events_a.recv()).await {
            if matches!(ev, MembershipEvent::Left(member) if member.node_id() == 200) {
                got_left = true;
                break;
            }
        }
    }
    assert!(got_left, "never saw Left(200)");
    a.overlay.shutdown().await;
    a.transport.shutdown().await;
    b.transport.shutdown().await;
}

/// Checks failure detection for an ungraceful peer loss.
/// Expected: node A emits `MembershipEvent::Failed(20)` when B's transport is
/// killed without overlay shutdown. This is this crate's S2S liveness contract,
/// needed so distributed Mumble/shitspeak state can stop targeting dead nodes.
#[tokio::test]
async fn failure_detection_marks_peer_failed() {
    let cluster = Cluster::build(&[10, 20], |idx, _ids, ports| {
        if idx == 0 {
            vec![SeedPeer::new(
                20,
                vec![PeerAddress::new(loopback(ports[1]), TransportKind::Tcp)],
            )]
        } else {
            vec![SeedPeer::new(
                10,
                vec![PeerAddress::new(loopback(ports[0]), TransportKind::Tcp)],
            )]
        }
    })
    .await;

    let a = cluster.node(10);
    let b = cluster.node(20);

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(8)).await,
        "2-node mesh failed to converge"
    );

    let mut events_a = a.overlay.subscribe_membership();

    // Hard-kill B's transport without graceful overlay shutdown.
    b.transport.shutdown().await;

    let mut got_failed = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < until {
        if let Ok(Ok(ev)) = timeout(Duration::from_millis(500), events_a.recv()).await {
            if matches!(ev, MembershipEvent::Failed(member) if member.node_id() == 20) {
                got_failed = true;
                break;
            }
        }
    }
    assert!(got_failed, "never saw Failed(20)");
    a.overlay.shutdown().await;
    a.transport.shutdown().await;
}

/// Checks unicast dispatch through the overlay service registry.
/// Expected: service 7 on node B receives one message from node A with the
/// original payload and reliable service level. This crate's service registry
/// is the S2S delivery substrate for Mumble/shitspeak handlers such as
/// `D:\mumble\src\murmur\Messages.cpp` and `D:\shitspeak\message.go`.
#[tokio::test]
async fn service_registry_dispatch_unicast() {
    let cluster = Cluster::build(&[1, 2], |idx, _ids, ports| {
        if idx == 0 {
            vec![SeedPeer::new(
                2,
                vec![PeerAddress::new(loopback(ports[1]), TransportKind::Tcp)],
            )]
        } else {
            vec![SeedPeer::new(
                1,
                vec![PeerAddress::new(loopback(ports[0]), TransportKind::Tcp)],
            )]
        }
    })
    .await;

    let a = cluster.node(1);
    let b = cluster.node(2);

    let (tx, mut rx) = mpsc::channel(8);
    b.overlay.register_service(7, Arc::new(Capture(tx)));

    assert!(
        wait_until(Duration::from_secs(10), || a
            .overlay
            .route_to(2, ServiceLevel::Reliable)
            .is_some())
        .await,
        "A never learned a route to B"
    );

    a.overlay
        .send_unicast(
            2,
            7,
            ServiceLevel::Reliable,
            MessageClass::Regular,
            Bytes::from_static(b"hello"),
        )
        .await
        .unwrap();

    let received = timeout(Duration::from_secs(3), rx.recv()).await;
    let msg = received.unwrap().unwrap();
    assert_eq!(msg.from, 1);
    assert_eq!(&msg.body[..], b"hello");
    assert_eq!(msg.level, ServiceLevel::Reliable);

    cluster.shutdown_all().await;
}

/// Checks reliable broadcast delivery to every other overlay member.
/// Expected: nodes B and C both receive A's broadcast body. Broadcast is this
/// crate's S2S extension for fan-out behavior that Mumble and shitspeak perform
/// inside one server process via `sendAll`/broadcast helpers.
#[tokio::test]
async fn broadcast_reaches_all_members() {
    let cluster = Cluster::build(&[1, 2, 3], full_mesh_seeds).await;

    let a = cluster.node(1);
    let b = cluster.node(2);
    let c = cluster.node(3);

    let (tx_b, mut rx_b) = mpsc::channel(8);
    let (tx_c, mut rx_c) = mpsc::channel(8);
    b.overlay.register_service(11, Arc::new(Capture(tx_b)));
    c.overlay.register_service(11, Arc::new(Capture(tx_c)));

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(15)).await,
        "3-node mesh failed to converge"
    );
    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(10)).await,
        "routing tables did not include all peers"
    );

    a.overlay
        .send_broadcast(
            11,
            ServiceLevel::Reliable,
            MessageClass::Regular,
            Bytes::from_static(b"bcast"),
        )
        .await
        .unwrap();

    let got_b = timeout(Duration::from_secs(3), rx_b.recv()).await.unwrap();
    let got_c = timeout(Duration::from_secs(3), rx_c.recv()).await.unwrap();
    assert_eq!(&got_b.unwrap().body[..], b"bcast");
    assert_eq!(&got_c.unwrap().body[..], b"bcast");

    cluster.shutdown_all().await;
}

// ---------------------------------------------------------------------------
// Phase-2 advanced scenarios (5)
// ---------------------------------------------------------------------------

/// Checks ten-node full-mesh overlay convergence and broadcast fan-out.
/// Expected: all nodes converge on the same membership/routing view and nodes
/// 2 through 10 receive node 1's broadcast. This is this crate's S2S scaling
/// contract for preserving Mumble/shitspeak broadcast semantics across servers.
#[tokio::test]
async fn ten_node_full_mesh_converges_and_broadcasts() {
    let ids: Vec<u16> = (1..=10).collect();
    let cluster = Cluster::build(&ids, full_mesh_seeds).await;

    // Register a service on every node so a broadcast hits everyone.
    let mut receivers: Vec<(u16, mpsc::Receiver<_>)> = Vec::new();
    for n in &cluster.nodes {
        if n.id == 1 {
            continue;
        }
        let (tx, rx) = mpsc::channel(16);
        n.overlay.register_service(42, Arc::new(Capture(tx)));
        receivers.push((n.id, rx));
    }

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(30)).await,
        "10-node mesh did not converge: node 1 sees {:?}",
        cluster.node(1).overlay.alive_members()
    );
    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(15)).await,
        "10-node routing tables did not converge"
    );

    let sender = cluster.node(1);
    sender
        .overlay
        .send_broadcast(
            42,
            ServiceLevel::Reliable,
            MessageClass::Regular,
            Bytes::from_static(b"hi-everyone"),
        )
        .await
        .unwrap();

    for (id, mut rx) in receivers {
        let got = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap_or_else(|_| panic!("node {id} never received broadcast"))
            .expect("rx closed");
        assert_eq!(&got.body[..], b"hi-everyone", "node {id} got wrong body");
        assert_eq!(got.from, 1, "node {id} got wrong source");
    }

    cluster.shutdown_all().await;
}

/// Checks route repair after a direct S2S link is cut.
/// Expected: A's route to C changes from direct to next-hop B, and unicast to C
/// still succeeds. This is local S2S overlay behavior that keeps distributed
/// Mumble/shitspeak operations deliverable after link loss.
#[tokio::test]
async fn link_down_reroutes() {
    let cluster = Cluster::build(&[1, 2, 3], full_mesh_seeds).await;

    let a = cluster.node(1);
    let c = cluster.node(3);

    let (tx_c, mut rx_c) = mpsc::channel(8);
    c.overlay.register_service(99, Arc::new(Capture(tx_c)));

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(15)).await,
        "ring failed to converge"
    );
    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(10)).await,
        "routing did not include all peers"
    );
    // Initially, A's route to C is the direct link.
    assert!(
        wait_until(Duration::from_secs(5), || a
            .overlay
            .route_to(3, ServiceLevel::Reliable)
            == Some(3))
        .await,
        "expected A→C direct; current next-hop = {:?}",
        a.overlay.route_to(3, ServiceLevel::Reliable)
    );

    // Kill A↔C bidirectionally at the chaos layer.
    a.chaos.block(3);
    c.chaos.block(1);

    // Within ~1.5 × hello_dead_interval, A should mark C down as direct
    // neighbor, then re-emit an LSA missing the A→C edge. Routing then
    // recomputes to A→B→C.
    assert!(
        wait_until(Duration::from_secs(8), || a
            .overlay
            .route_to(3, ServiceLevel::Reliable)
            == Some(2))
        .await,
        "A did not reroute via B; current next-hop = {:?}",
        a.overlay.route_to(3, ServiceLevel::Reliable)
    );

    a.overlay
        .send_unicast(
            3,
            99,
            ServiceLevel::Reliable,
            MessageClass::Regular,
            Bytes::from_static(b"via-b"),
        )
        .await
        .unwrap();

    let got = timeout(Duration::from_secs(3), rx_c.recv()).await.unwrap();
    let m = got.unwrap();
    assert_eq!(&m.body[..], b"via-b");
    assert_eq!(m.from, 1);

    cluster.shutdown_all().await;
}

/// Checks that a node configured as non-transit remains directly reachable but
/// is not selected as the next hop for traffic destined to another node.
#[tokio::test]
async fn transit_routing_disabled_nodes_are_not_route_intermediates() {
    let cluster = Cluster::build_with_cfg(&[1, 2, 3], line_seeds, |idx, base| {
        if idx == 1 {
            base.with_route_transit_messages(false)
        } else {
            base
        }
    })
    .await;

    let a = cluster.node(1);
    let b = cluster.node(2);
    let c = cluster.node(3);

    let (tx_b, mut rx_b) = mpsc::channel(8);
    b.overlay.register_service(100, Arc::new(Capture(tx_b)));
    let (tx_c, mut rx_c) = mpsc::channel(8);
    c.overlay.register_service(100, Arc::new(Capture(tx_c)));

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(15)).await,
        "line topology did not converge membership"
    );
    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && a.overlay.route_to(3, ServiceLevel::Reliable) != Some(2)
        })
        .await,
        "A should route directly to B and never through non-transit B to C; route_to(2)={:?}, route_to(3)={:?}",
        a.overlay.route_to(2, ServiceLevel::Reliable),
        a.overlay.route_to(3, ServiceLevel::Reliable)
    );

    a.overlay
        .send_unicast(
            2,
            100,
            ServiceLevel::Reliable,
            MessageClass::Regular,
            Bytes::from_static(b"to-b"),
        )
        .await
        .unwrap();
    let got_b = timeout(Duration::from_secs(3), rx_b.recv()).await.unwrap();
    assert_eq!(&got_b.unwrap().body[..], b"to-b");

    match a.overlay.route_to(3, ServiceLevel::Reliable) {
        Some(2) => panic!("A routed to C through non-transit B"),
        Some(3) => {
            a.overlay
                .send_unicast(
                    3,
                    100,
                    ServiceLevel::Reliable,
                    MessageClass::Regular,
                    Bytes::from_static(b"to-c"),
                )
                .await
                .unwrap();
            let got_c = timeout(Duration::from_secs(3), rx_c.recv()).await.unwrap();
            assert_eq!(&got_c.unwrap().body[..], b"to-c");
        }
        Some(next_hop) => panic!("A routed to C through unexpected next hop {next_hop}"),
        None => {
            let err = a
                .overlay
                .send_unicast(
                    3,
                    100,
                    ServiceLevel::Reliable,
                    MessageClass::Regular,
                    Bytes::from_static(b"to-c"),
                )
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                crate::overlay::OverlayError::NoRoute { dst: 3, .. }
            ));
            assert!(
                timeout(Duration::from_millis(500), rx_c.recv())
                    .await
                    .is_err()
            );
        }
    }

    cluster.shutdown_all().await;
}

/// Checks restart detection using Hello boot epochs.
/// Expected: when B restarts with the same node id and a new boot epoch, A
/// emits `MembershipEvent::Restarted(2)` before waiting for normal LSA flooding.
/// This is this crate's S2S membership behavior for distinguishing restarts
/// from ordinary joins/leaves.
#[tokio::test]
async fn restart_detection_via_hello() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    // Keep the PKI alive across the B restart by minting once and
    // building two transports against the same cert/key pair.
    let pki = mint_pki(&[1, 2]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;

    let seed_b = SeedPeer::new(
        2,
        vec![PeerAddress::new(loopback(port_b), TransportKind::Tcp)],
    );
    let seed_a = SeedPeer::new(
        1,
        vec![PeerAddress::new(loopback(port_a), TransportKind::Tcp)],
    );

    let (transport_a, inbound_a) =
        ConnectionManager::start(transport_cfg(&pki, 0, loopback(port_a)))
            .await
            .unwrap();
    let overlay_a =
        OverlayNetwork::start(transport_a.clone(), inbound_a, overlay_cfg(vec![seed_b]))
            .await
            .unwrap();

    {
        let (transport_b1, inbound_b1) =
            ConnectionManager::start(transport_cfg(&pki, 1, loopback(port_b)))
                .await
                .unwrap();
        let _overlay_b1 = OverlayNetwork::start(
            transport_b1.clone(),
            inbound_b1,
            overlay_cfg(vec![seed_a.clone()]),
        )
        .await
        .unwrap();

        // Wait for A to see B alive.
        assert!(
            wait_until(Duration::from_secs(8), || overlay_a
                .alive_members()
                .contains(&2))
            .await,
            "A never saw B alive (initial)"
        );

        // Tear B down quickly without graceful shutdown so A still has
        // B's last boot_epoch in its NeighborMonitor when the new B
        // appears (the monitor purges entries only after dead × 4).
        transport_b1.shutdown().await;
    }

    // Subscribe BEFORE starting B' so we don't race the Restarted event.
    let mut events_a = overlay_a.subscribe_membership();

    // Bring up a fresh B at the same listen address. SystemTime advances
    // monotonically, so the new boot_epoch is strictly greater.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (transport_b2, inbound_b2) =
        ConnectionManager::start(transport_cfg(&pki, 1, loopback(port_b)))
            .await
            .unwrap();
    let overlay_b2 =
        OverlayNetwork::start(transport_b2.clone(), inbound_b2, overlay_cfg(vec![seed_a]))
            .await
            .unwrap();

    let mut got_restarted = false;
    let until = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < until {
        if let Ok(Ok(ev)) = timeout(Duration::from_millis(500), events_a.recv()).await {
            if matches!(ev, MembershipEvent::Restarted(member) if member.node_id() == 2) {
                got_restarted = true;
                break;
            }
        }
    }
    assert!(got_restarted, "never saw Restarted(2)");

    overlay_a.shutdown().await;
    overlay_b2.shutdown().await;
    transport_a.shutdown().await;
    transport_b2.shutdown().await;
}

/// Checks that a peer restart clears dial failures recorded while it was
/// down. Expected: failures A recorded against B's addresses during B's
/// downtime (backed off for minutes, as unconfirmed addresses of a reachable
/// peer are) are forgotten as soon as B's Hello shows the new incarnation, so
/// A retries B's addresses promptly instead of waiting out the backoff.
#[tokio::test]
async fn peer_restart_forgets_dial_failures_from_its_downtime() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_a = pick_free_port().await;
    let port_b = pick_free_port().await;
    let seed_a = SeedPeer::new(
        1,
        vec![PeerAddress::new(loopback(port_a), TransportKind::Tcp)],
    );
    // An address of B that A holds but B never confirms: while B is
    // otherwise reachable its failures back off for minutes and it is not
    // redialled, so only B coming back can clear what A recorded meanwhile.
    let spare_b = PeerAddress::new(
        std::net::SocketAddr::from(([127, 0, 0, 2], port_b)),
        TransportKind::Tcp,
    );
    let (transport_a, inbound_a) =
        ConnectionManager::start(transport_cfg(&pki, 0, loopback(port_a)))
            .await
            .unwrap();
    let overlay_a = OverlayNetwork::start(transport_a.clone(), inbound_a, overlay_cfg(vec![]))
        .await
        .unwrap();
    let spare_failures = |transport: &ConnectionManager| -> Option<u32> {
        transport
            .peer_address_snapshot()
            .into_iter()
            .filter(|snapshot| snapshot.node_id() == 2)
            .find_map(|snapshot| {
                snapshot
                    .address_backoffs()
                    .get(&spare_b)
                    .map(|backoff| backoff.consecutive_failures())
            })
    };

    {
        let (transport_b1, inbound_b1) =
            ConnectionManager::start(transport_cfg(&pki, 1, loopback(port_b)))
                .await
                .unwrap();
        let _overlay_b1 = OverlayNetwork::start(
            transport_b1.clone(),
            inbound_b1,
            overlay_cfg(vec![seed_a.clone()]),
        )
        .await
        .unwrap();
        assert!(
            wait_until(Duration::from_secs(8), || overlay_a
                .alive_members()
                .contains(&2))
            .await,
            "A never saw B alive (initial)"
        );
        transport_a.add_address(2, spare_b).await;
        transport_b1.shutdown().await;
    }
    // A dials B while B is down; every attempt fails and backs off.
    transport_a.test_record_address_failures(2, 5);
    assert_eq!(spare_failures(&transport_a), Some(5));

    tokio::time::sleep(Duration::from_millis(50)).await;
    let (transport_b2, inbound_b2) =
        ConnectionManager::start(transport_cfg(&pki, 1, loopback(port_b)))
            .await
            .unwrap();
    let overlay_b2 =
        OverlayNetwork::start(transport_b2.clone(), inbound_b2, overlay_cfg(vec![seed_a]))
            .await
            .unwrap();
    // Forgotten on B's Hello; a prompt redial of the dead spare may fail once.
    assert!(
        wait_until(Duration::from_secs(8), || spare_failures(&transport_a)
            .is_some_and(|failures| failures <= 1))
        .await,
        "A kept B's downtime dial failures after B came back: {:?}",
        spare_failures(&transport_a)
    );

    overlay_a.shutdown().await;
    overlay_b2.shutdown().await;
    transport_a.shutdown().await;
    transport_b2.shutdown().await;
}

/// Checks LSDB synchronization after a network partition heals.
/// Expected: after {1,2} and {3,4} age each other out, healing the partition
/// repopulates node 1's view with nodes 3 and 4. This is this crate's S2S
/// anti-partition contract for keeping distributed Mumble/shitspeak state
/// consistent after connectivity returns.
#[tokio::test]
async fn partition_heal_sync() {
    let cluster = Cluster::build(&[1, 2, 3, 4], full_mesh_seeds).await;

    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(15)).await,
        "4-node mesh failed to converge"
    );

    let mut events_1 = cluster.node(1).overlay.subscribe_membership();

    // Partition.
    cluster.partition(&[1, 2], &[3, 4]);

    // Wait until node 1 no longer sees 3 and 4 (LSAs age out at lsa_max_age = 5s).
    assert!(
        wait_until(Duration::from_secs(15), || {
            let alive = cluster.node(1).overlay.alive_members();
            !alive.contains(&3) && !alive.contains(&4)
        })
        .await,
        "node 1 never lost sight of nodes 3,4 after partition: {:?}",
        cluster.node(1).overlay.alive_members()
    );

    // Drain residual events so we only assert on post-heal Joined/Restarted.
    while events_1.try_recv().is_ok() {}

    // Heal.
    cluster.heal_partition(&[1, 2], &[3, 4]);

    // Within hello_interval + dead_interval + sync_round_trip we should
    // see node 1 learn 3 and 4 again. Restarted(n) is also acceptable in
    // place of Joined(n) — the NeighborMonitor still has prev_be > 0 if
    // the entry wasn't purged.
    let mut joined = std::collections::HashSet::<u16>::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < until && joined.len() < 2 {
        if let Ok(Ok(ev)) = timeout(Duration::from_millis(500), events_1.recv()).await {
            match ev {
                MembershipEvent::Joined(member) | MembershipEvent::Restarted(member)
                    if member.node_id() == 3 || member.node_id() == 4 =>
                {
                    joined.insert(member.node_id());
                }
                _ => {}
            }
        }
        // Even if events are missed, polling alive_members works.
        let alive: std::collections::HashSet<u16> = cluster
            .node(1)
            .overlay
            .alive_members()
            .into_iter()
            .collect();
        if alive.contains(&3) {
            joined.insert(3);
        }
        if alive.contains(&4) {
            joined.insert(4);
        }
    }
    assert!(
        joined.contains(&3) && joined.contains(&4),
        "partition heal did not repopulate: joined = {:?}, alive_at_1 = {:?}",
        joined,
        cluster.node(1).overlay.alive_members()
    );

    cluster.shutdown_all().await;
}

/// Checks anti-entropy repair after lost LSA flood messages.
/// Expected: in an A-B-C line, C still learns A's LSA before the slower refresh
/// interval even when initial floods from B are dropped. This is this crate's
/// S2S LSDB repair behavior, ensuring distributed Mumble/shitspeak state has a
/// converged routing substrate.
#[tokio::test]
async fn anti_entropy_repairs_lost_lsa() {
    // Tighter anti-entropy so the test is fast; longer refresh so flood
    // alone is not enough.
    let cluster = Cluster::build_with_cfg(&[1, 2, 3], line_seeds, |_idx, base| {
        base.with_anti_entropy_interval(Duration::from_millis(150))
            .with_lsa_refresh_interval(Duration::from_secs(8))
    })
    .await;

    let a = cluster.node(1);
    let b = cluster.node(2);
    let c = cluster.node(3);

    // Drop the first 5 LsaFloods from B at C — enough to clobber the
    // initial flood-based delivery of A's LSA. Anti-entropy must fill
    // the gap.
    c.chaos.drop_next_of_type_from(2, MessageType::LsaFlood, 5);

    // Wait for A↔B and B↔C to settle (Hellos are not blocked).
    assert!(
        wait_until(Duration::from_secs(8), || b
            .overlay
            .alive_members()
            .contains(&1)
            && b.overlay.alive_members().contains(&3))
        .await,
        "B never saw both A and C as direct neighbors"
    );

    // C must learn A only via anti-entropy (since flooded LSAs from B
    // are dropped). lsa_refresh_interval is 8s; anti_entropy is 150ms.
    // We give it 4s to converge — well under the refresh-fallback path.
    let learned = wait_until(Duration::from_secs(4), || {
        c.overlay.alive_members().contains(&1)
    })
    .await;
    assert!(
        learned,
        "C never learned A via anti-entropy: alive = {:?}",
        c.overlay.alive_members()
    );

    // Sanity: A also learns C (the chaos was C-side only). This direction
    // usually arrives by ordinary reflood, but paced startup/link-up sync can
    // put it just behind C's anti-entropy repair.
    let reverse_learned = wait_until(Duration::from_secs(4), || {
        a.overlay.alive_members().contains(&3)
    })
    .await;
    assert!(
        reverse_learned,
        "A never saw C: alive = {:?}",
        a.overlay.alive_members()
    );

    cluster.shutdown_all().await;
}

/// Checks that paced flooding still converges after a burst of local LSA
/// updates. Expected: every node eventually sees the newest max-user value
/// for every origin even when flood frames are coalesced and chunked.
#[tokio::test]
async fn paced_lsa_flood_burst_converges() {
    let cluster = Cluster::build_with_cfg(&[1, 2, 3, 4], full_mesh_seeds, |_idx, base| {
        base.with_lsa_flood_pacing_interval(Duration::from_millis(50))
            .with_lsa_flood_max_batch_lsas(2)
    })
    .await;

    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(12)).await,
        "cluster did not route before burst"
    );

    for round in 0..5u64 {
        for node in &cluster.nodes {
            node.overlay
                .update_local_max_users(node.id as u64 * 100 + round);
        }
    }

    let expected_round = 4u64;
    assert!(
        wait_until(Duration::from_secs(10), || {
            cluster.nodes.iter().all(|observer| {
                let seen = observer.overlay.link_state_snapshot();
                cluster.nodes.iter().all(|origin| {
                    seen.iter().any(|lsa| {
                        lsa.origin == origin.id
                            && lsa.max_users == origin.id as u64 * 100 + expected_round
                    })
                })
            })
        })
        .await,
        "paced burst did not converge; node1 lsdb = {:?}",
        cluster.node(1).overlay.link_state_snapshot()
    );

    cluster.shutdown_all().await;
}

/// Checks repair when a source loses the live transport to one direct tree
/// child at send time. The tree is activated first, then the child stream is
/// cancelled without waiting for LSDB convergence; forwarding must report the
/// failed edge and deliver that child's exact subtree over an alternate path.
#[tokio::test]
async fn distribution_tree_repairs_direct_child_send_failure() {
    let cluster = Cluster::build(&[1, 2, 3], full_mesh_seeds).await;
    let source = cluster.node(1);
    let child = cluster.node(2);
    let sibling = cluster.node(3);
    let (tx_child, mut rx_child) = mpsc::channel(32);
    let (tx_sibling, mut rx_sibling) = mpsc::channel(32);
    child
        .overlay
        .register_service(VOICE_SERVICE_TAG, Arc::new(Capture(tx_child)));
    sibling
        .overlay
        .register_service(VOICE_SERVICE_TAG, Arc::new(Capture(tx_sibling)));

    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(10)).await,
        "tree cluster did not converge"
    );
    let activation_before = distribution_event_total(&cluster, 1, "activation");
    let mut attempt = 0u8;
    while distribution_event_total(&cluster, 1, "activation") == activation_before && attempt < 30 {
        source
            .overlay
            .send_multicast_tree_unordered_with_routing_metric_and_group_options(
                &[2, 3],
                700,
                1,
                VOICE_SERVICE_TAG,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
                MessageClass::Regular,
                Bytes::from_static(b"activate"),
                OverlaySendOptions::default(),
            )
            .await
            .unwrap();
        attempt += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        distribution_event_total(&cluster, 1, "activation") > activation_before,
        "distribution tree never activated"
    );
    while rx_child.try_recv().is_ok() {}
    while rx_sibling.try_recv().is_ok() {}

    assert!(
        source.transport_is_up(2, TransportKind::Tcp),
        "source-child TCP stream was not live before fault injection"
    );
    let reparent_before = distribution_event_total(&cluster, 1, "reparent");
    assert!(source.disconnect_transport(2, TransportKind::Tcp));
    source
        .overlay
        .send_multicast_tree_unordered_with_routing_metric_and_group_options(
            &[2, 3],
            700,
            1,
            VOICE_SERVICE_TAG,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            MessageClass::Regular,
            Bytes::from_static(b"repair-child"),
            OverlaySendOptions::default(),
        )
        .await
        .unwrap();

    let child_msg = timeout(Duration::from_secs(5), rx_child.recv())
        .await
        .expect("failed child subtree was not repaired")
        .expect("child capture closed");
    let sibling_msg = timeout(Duration::from_secs(5), rx_sibling.recv())
        .await
        .expect("healthy child did not receive tree frame")
        .expect("sibling capture closed");
    assert_eq!(&child_msg.body[..], b"repair-child");
    assert_eq!(&sibling_msg.body[..], b"repair-child");
    assert!(
        wait_until(Duration::from_secs(2), || {
            distribution_event_total(&cluster, 1, "reparent") > reparent_before
        })
        .await,
        "direct child send failure was not reported for reparenting"
    );

    cluster.shutdown_all().await;
}

/// Checks that link-metric churn does not create a new distribution topology
/// epoch. The active two-node tree must remain reusable after a large RTT LSA
/// update, so sending again cannot publish another tree version.
#[tokio::test]
async fn distribution_tree_epoch_is_stable_across_metric_churn() {
    let cluster = Cluster::build_with_cfg(&[1, 2], full_mesh_seeds, |_idx, cfg| {
        cfg.with_lsa_metric_hold(Duration::from_millis(100))
            .with_lsa_metric_min_emit_interval(Duration::from_millis(100))
    })
    .await;
    let source = cluster.node(1);
    let receiver = cluster.node(2);
    let (tx, mut rx) = mpsc::channel(32);
    receiver
        .overlay
        .register_service(VOICE_SERVICE_TAG, Arc::new(Capture(tx)));
    assert!(
        wait_for_full_routing(&cluster, Duration::from_secs(10)).await,
        "metric-churn cluster did not converge"
    );

    let activation_before = distribution_event_total(&cluster, 1, "activation");
    for _ in 0..30 {
        if distribution_event_total(&cluster, 1, "activation") > activation_before {
            break;
        }
        source
            .overlay
            .send_multicast_tree_unordered_with_routing_metric_and_group_options(
                &[2],
                701,
                1,
                VOICE_SERVICE_TAG,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
                MessageClass::Regular,
                Bytes::from_static(b"activate"),
                OverlaySendOptions::default(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        distribution_event_total(&cluster, 1, "activation") > activation_before,
        "distribution tree never activated"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    while rx.try_recv().is_ok() {}

    let initial_lsa = source
        .overlay
        .link_state_snapshot()
        .into_iter()
        .find(|lsa| lsa.origin == 1)
        .expect("source LSA should include its direct neighbor");
    let initial_seq = initial_lsa.seq;
    let initial_rtt = initial_lsa
        .links
        .into_iter()
        .find(|link| link.neighbor == 2)
        .map(|link| link.rtt_us)
        .expect("source LSA should advertise its direct neighbor RTT");
    source.chaos.add_latency(2, Duration::from_millis(120));
    assert!(
        wait_until(Duration::from_secs(10), || {
            source
                .overlay
                .link_state_snapshot()
                .into_iter()
                .find(|lsa| lsa.origin == 1)
                .is_some_and(|lsa| {
                    lsa.seq > initial_seq
                        && lsa
                            .links
                            .into_iter()
                            .find(|link| link.neighbor == 2)
                            .map(|link| link.rtt_us)
                            .is_some_and(|rtt| rtt > initial_rtt.saturating_add(50_000))
                })
        })
        .await,
        "source LSA did not advertise the injected RTT churn"
    );

    let publishes_before = source.overlay.distribution_control_publish_count_for_test();
    source
        .overlay
        .send_multicast_tree_unordered_with_routing_metric_and_group_options(
            &[2],
            701,
            1,
            VOICE_SERVICE_TAG,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            MessageClass::Regular,
            Bytes::from_static(b"stable-epoch"),
            OverlaySendOptions::default(),
        )
        .await
        .unwrap();
    let msg = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("active tree did not deliver after metric churn")
        .expect("receiver capture closed");
    assert_eq!(&msg.body[..], b"stable-epoch");
    assert_eq!(
        source.overlay.distribution_control_publish_count_for_test(),
        publishes_before,
        "metric-only churn published a new distribution tree"
    );

    cluster.shutdown_all().await;
}

/// Checks that losing every ACK for a replacement tree does not deactivate
/// the predecessor. A direct-child failure excludes that edge from the
/// candidate. Once the direct transport recovers, the prior active tree must
/// keep delivering while every replacement ACK is dropped at the source.
#[tokio::test]
async fn distribution_tree_lost_candidate_ack_keeps_active_tree_delivering() {
    let cluster = Cluster::build(&[1, 2, 3], full_mesh_seeds).await;
    let source = cluster.node(1);
    let node2 = cluster.node(2);
    let node3 = cluster.node(3);
    let (tx2, mut rx2) = mpsc::channel(32);
    let (tx3, mut rx3) = mpsc::channel(32);
    node2
        .overlay
        .register_service(VOICE_SERVICE_TAG, Arc::new(Capture(tx2)));
    node3
        .overlay
        .register_service(VOICE_SERVICE_TAG, Arc::new(Capture(tx3)));
    assert!(wait_for_full_routing(&cluster, Duration::from_secs(10)).await);

    let activation_before = distribution_event_total(&cluster, 1, "activation");
    for _ in 0..30 {
        if distribution_event_total(&cluster, 1, "activation") > activation_before {
            break;
        }
        source
            .overlay
            .send_multicast_tree_unordered_with_routing_metric_and_group_options(
                &[2, 3],
                702,
                1,
                VOICE_SERVICE_TAG,
                ServiceLevel::BestEffort,
                RoutingMetric::ConversationalQuality,
                MessageClass::Regular,
                Bytes::from_static(b"activate"),
                OverlaySendOptions::default(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let active_count = distribution_event_total(&cluster, 1, "activation");
    assert!(
        active_count > activation_before,
        "initial tree never activated"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    while rx2.try_recv().is_ok() {}
    while rx3.try_recv().is_ok() {}

    assert!(
        source.transport_is_up(2, TransportKind::Tcp),
        "source-child TCP stream was not live before fault injection"
    );
    let reparent_before = distribution_event_total(&cluster, 1, "reparent");
    assert!(source.disconnect_transport(2, TransportKind::Tcp));
    source
        .overlay
        .send_multicast_tree_unordered_with_routing_metric_and_group_options(
            &[2, 3],
            702,
            1,
            VOICE_SERVICE_TAG,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            MessageClass::Regular,
            Bytes::from_static(b"exclude-failed-edge"),
            OverlaySendOptions::default(),
        )
        .await
        .unwrap();
    let repaired2 = timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("failed child subtree was not repaired")
        .expect("node 2 capture closed");
    let repaired3 = timeout(Duration::from_secs(5), rx3.recv())
        .await
        .expect("healthy child missed the failure-triggering frame")
        .expect("node 3 capture closed");
    assert_eq!(&repaired2.body[..], b"exclude-failed-edge");
    assert_eq!(&repaired3.body[..], b"exclude-failed-edge");
    assert!(
        wait_until(Duration::from_secs(5), || {
            distribution_event_total(&cluster, 1, "reparent") > reparent_before
        })
        .await,
        "direct child failure was not recorded for candidate reparenting"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            source.transport_is_up(2, TransportKind::Tcp)
        })
        .await,
        "source-child TCP stream did not recover for predecessor delivery"
    );
    while rx2.try_recv().is_ok() {}
    while rx3.try_recv().is_ok() {}

    source
        .chaos
        .drop_next_of_type_from(2, MessageType::DistributionAck, 100);
    source
        .chaos
        .drop_next_of_type_from(3, MessageType::DistributionAck, 100);
    source
        .overlay
        .send_multicast_tree_unordered_with_routing_metric_and_group_options(
            &[2, 3],
            702,
            1,
            VOICE_SERVICE_TAG,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            MessageClass::Regular,
            Bytes::from_static(b"stage-candidate"),
            OverlaySendOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || {
            source
                .chaos
                .remaining_type_drops_from(2, MessageType::DistributionAck)
                < 100
                && source
                    .chaos
                    .remaining_type_drops_from(3, MessageType::DistributionAck)
                    < 100
        })
        .await,
        "replacement tree did not emit every expected ACK"
    );
    assert_eq!(
        distribution_event_total(&cluster, 1, "activation"),
        active_count,
        "replacement activated despite its ACK being lost"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    while rx2.try_recv().is_ok() {}
    while rx3.try_recv().is_ok() {}

    let forwards_before = distribution_event_total(&cluster, 1, "original_forward");
    source
        .overlay
        .send_multicast_tree_unordered_with_routing_metric_and_group_options(
            &[2, 3],
            702,
            1,
            VOICE_SERVICE_TAG,
            ServiceLevel::BestEffort,
            RoutingMetric::ConversationalQuality,
            MessageClass::Regular,
            Bytes::from_static(b"active-predecessor"),
            OverlaySendOptions::default(),
        )
        .await
        .unwrap();
    let got2 = timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("node 2 missed predecessor-tree delivery")
        .expect("node 2 capture closed");
    let got3 = timeout(Duration::from_secs(5), rx3.recv())
        .await
        .expect("node 3 missed predecessor-tree delivery")
        .expect("node 3 capture closed");
    assert_eq!(&got2.body[..], b"active-predecessor");
    assert_eq!(&got3.body[..], b"active-predecessor");
    assert!(
        distribution_event_total(&cluster, 1, "original_forward") > forwards_before,
        "pending replacement fell back instead of using the active tree"
    );
    assert_eq!(
        distribution_event_total(&cluster, 1, "activation"),
        active_count
    );

    cluster.shutdown_all().await;
}

/// A dial that reaches another process holding our certificate proves only
/// that the certificate is in use — the process may be long gone. Without an
/// overlay liveness statement it must not refuse the boot.
#[tokio::test]
async fn startup_preflight_ignores_a_bare_remote_self_loop() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[2]);
    let port_incumbent = pick_free_port().await;
    let port_newcomer = pick_free_port().await;
    let (incumbent, _incumbent_inbound) =
        ConnectionManager::start(transport_cfg(&pki, 0, loopback(port_incumbent)))
            .await
            .unwrap();
    let (newcomer, newcomer_inbound) = ConnectionManager::start(
        transport_cfg(&pki, 0, loopback(port_newcomer)).with_seed_target(SeedAddress::new(
            loopback(port_incumbent).to_string(),
            TransportKind::Tcp,
        )),
    )
    .await
    .unwrap();

    let (_inbound, evidence) = crate::overlay::duplicate_startup_identity_preflight(
        2,
        &newcomer,
        newcomer_inbound,
        std::time::Instant::now(),
        Duration::from_millis(3_000),
        Duration::from_millis(200),
        Duration::from_millis(800),
    )
    .await;

    // The transport did see the impostor...
    assert!(newcomer.duplicate_identity_evidence().is_some());
    // ...but nothing attested overlay liveness, so the boot proceeds.
    assert!(
        evidence.is_none(),
        "a bare remote self-loop must not refuse the boot: {evidence:?}"
    );

    newcomer.shutdown().await;
    incumbent.shutdown().await;
}

/// A clean boot passes the startup preflight as soon as its seed dial
/// completes, without waiting out the dial bound.
#[tokio::test]
async fn startup_preflight_passes_unique_identity() {
    let _guard = s2s_network_test_guard().await;
    install_provider_once();
    let pki = mint_pki(&[1, 2]);
    let port_seed = pick_free_port().await;
    let port_newcomer = pick_free_port().await;
    let (seed, _seed_inbound) =
        ConnectionManager::start(transport_cfg(&pki, 0, loopback(port_seed)))
            .await
            .unwrap();
    let (newcomer, newcomer_inbound) = ConnectionManager::start(
        transport_cfg(&pki, 1, loopback(port_newcomer)).with_seed_target(SeedAddress::new(
            loopback(port_seed).to_string(),
            TransportKind::Tcp,
        )),
    )
    .await
    .unwrap();

    let started = std::time::Instant::now();
    let (_inbound, evidence) = crate::overlay::duplicate_startup_identity_preflight(
        2,
        &newcomer,
        newcomer_inbound,
        std::time::Instant::now(),
        Duration::from_millis(250),
        Duration::from_millis(200),
        Duration::from_millis(800),
    )
    .await;

    assert!(evidence.is_none(), "unexpected evidence: {evidence:?}");
    assert!(
        started.elapsed() < newcomer.initial_seed_dial_bound(),
        "preflight waited out the bound: {:?}",
        started.elapsed()
    );

    newcomer.shutdown().await;
    seed.shutdown().await;
}

/// Checks that Hello-class loss alone does not kill a link that carries
/// overlay data both ways.
/// Expected: with every Hello, HelloAck and HelloConfirm dropped at both
/// inbound paths while A and B exchange unicast every 20 ms, the direct route
/// between them stays up for 3 * (D + (k-1)H) (test cluster: H=200 ms,
/// D=800 ms, k=4, so 4.2 s).
#[tokio::test]
async fn hello_lost_while_data_flows_keeps_link_up() {
    let cluster = Cluster::build(&[1, 2], full_mesh_seeds).await;
    let a = cluster.node(1);
    let b = cluster.node(2);

    let (tx_a, _rx_a) = mpsc::channel(4096);
    let (tx_b, _rx_b) = mpsc::channel(4096);
    a.overlay.register_service(7, Arc::new(Capture(tx_a)));
    b.overlay.register_service(7, Arc::new(Capture(tx_b)));

    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && b.overlay.route_to(1, ServiceLevel::Reliable) == Some(1)
        })
        .await,
        "A and B never came up as direct neighbors"
    );

    for node in [a, b] {
        node.chaos.drop_next_of_type(MessageType::Hello, 1_000_000);
        node.chaos
            .drop_next_of_type(MessageType::HelloAck, 1_000_000);
        node.chaos
            .drop_next_of_type(MessageType::HelloConfirm, 1_000_000);
    }

    // Test cluster: H=200 ms, D=800 ms, k=ceil(D/H)=4 => D+(k-1)H = 1.4 s.
    let legacy_detect = Duration::from_millis(800 + 3 * 200);
    let window = legacy_detect * 3;
    let until = tokio::time::Instant::now() + window;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    while tokio::time::Instant::now() < until {
        tick.tick().await;
        let _ = timeout(
            Duration::from_millis(15),
            a.overlay.send_unicast(
                2,
                7,
                ServiceLevel::Reliable,
                MessageClass::Regular,
                Bytes::from_static(b"a-to-b"),
            ),
        )
        .await;
        let _ = timeout(
            Duration::from_millis(15),
            b.overlay.send_unicast(
                1,
                7,
                ServiceLevel::Reliable,
                MessageClass::Regular,
                Bytes::from_static(b"b-to-a"),
            ),
        )
        .await;
        assert_eq!(
            a.overlay.route_to(2, ServiceLevel::Reliable),
            Some(2),
            "A dropped its direct link to B while data flowed (Hello-class frames lost)"
        );
        assert_eq!(
            b.overlay.route_to(1, ServiceLevel::Reliable),
            Some(1),
            "B dropped its direct link to A while data flowed (Hello-class frames lost)"
        );
    }

    cluster.shutdown_all().await;
}

/// Checks failure detection bound for a silent direct peer.
/// Expected: when both directions are blocked at the chaos layer, A's direct
/// route to B disappears within the legacy detection bound (D+(k-1)H = 1.4 s in
/// the test cluster) plus one Hello tick (200 ms) plus 1.4 s of LSA/route
/// propagation slack.
#[tokio::test]
async fn silent_peer_is_detected_within_bound() {
    let cluster = Cluster::build(&[1, 2], full_mesh_seeds).await;
    let a = cluster.node(1);
    let b = cluster.node(2);

    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && b.overlay.route_to(1, ServiceLevel::Reliable) == Some(1)
        })
        .await,
        "A and B never came up as direct neighbors"
    );

    a.chaos.block(2);
    b.chaos.block(1);
    let started = tokio::time::Instant::now();
    assert!(
        wait_until(Duration::from_secs(6), || a
            .overlay
            .route_to(2, ServiceLevel::Reliable)
            != Some(2))
        .await,
        "A never detected silent B"
    );
    let elapsed = started.elapsed();
    let bound = Duration::from_millis(1_400 + 200 + 1_400);
    assert!(
        elapsed <= bound,
        "silent peer detected after {elapsed:?}, bound {bound:?}"
    );

    cluster.shutdown_all().await;
}

// ---------------------------------------------------------------------------
// Hello v2 (S2b) behaviour tests
// ---------------------------------------------------------------------------

/// Cumulative count of messages of `kind` sent from `source` to `dest`, read
/// from the process-wide debug_io counters. Tests compare deltas.
fn overlay_sent_count(source: u16, dest: u16, kind: &str) -> u64 {
    let snapshot =
        serde_json::to_value(crate::debug_io::snapshot()).expect("serialize debug_io snapshot");
    snapshot
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry["source"] == u64::from(source)
                && entry["destination"] == u64::from(dest)
                && entry["kind"] == kind
        })
        .map(|entry| entry["sent_count"].as_u64().unwrap_or(0))
        .sum()
}

/// Both directions have a fresh peer clock offset that the peer has also
/// confirmed (the voice-tree v2 gate).
fn mutually_ready(a: &OverlayNetwork, a_id: u16, b: &OverlayNetwork, b_id: u16) -> bool {
    a.neighbor_monitor()
        .has_mutual_fresh_peer_clock_offset(b_id)
        && b.neighbor_monitor()
            .has_mutual_fresh_peer_clock_offset(a_id)
}

/// Checks that with Hello v2 on both sides only the lower node id runs the
/// periodic exchange, and both clock offsets stay fresh and mutually ready.
/// Runs at the production timers (H=1 s, D=4 s: I_stable 3 s, I_fast 250 ms).
/// At the 200/800 ms cluster timers the responder's suspect slack is only
/// 2*I_fast = 100 ms past the 600 ms cadence, which scheduler delay under load
/// can exceed; a suspect probe there is correct protocol behaviour, not a
/// periodic Hello. At 1 s/4 s the slack is 500 ms.
/// Expected: both nodes are mutually ready within 2 s of coming up; once both
/// link clocks have left New (Stable), over a 6.5 s window (two stable
/// cycles) the higher id (2) sends no `overlay.hello` to node 1 while node 1
/// keeps sending them.
/// Fails before S2b: both nodes send a Hello every H.
#[tokio::test]
async fn v2_single_initiator_keeps_clock_offsets_fresh_and_mutual_ready() {
    let cluster = Cluster::build_with_cfg(&[1, 2], full_mesh_seeds, |_idx, cfg| {
        cfg.with_hello_interval(Duration::from_secs(1))
            .with_hello_dead_interval(Duration::from_secs(4))
    })
    .await;
    let a = cluster.node(1);
    let b = cluster.node(2);

    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && b.overlay.route_to(1, ServiceLevel::Reliable) == Some(1)
        })
        .await,
        "A and B never came up as direct neighbors"
    );
    assert!(
        wait_until(Duration::from_secs(2), || mutually_ready(
            &a.overlay, 1, &b.overlay, 2
        ))
        .await,
        "clock offsets were not mutually ready within 2 s of link-up"
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            a.overlay.neighbor_monitor().link_mode(2)
                == Some(crate::overlay::link_metrics::LinkMode::Stable)
                && b.overlay.neighbor_monitor().link_mode(1)
                    == Some(crate::overlay::link_metrics::LinkMode::Stable)
        })
        .await,
        "link clocks did not leave New for Stable (A: {:?}, B: {:?})",
        a.overlay.neighbor_monitor().link_mode(2),
        b.overlay.neighbor_monitor().link_mode(1)
    );

    let high_before = overlay_sent_count(2, 1, "overlay.hello");
    let low_before = overlay_sent_count(1, 2, "overlay.hello");
    tokio::time::sleep(Duration::from_millis(6_500)).await;
    let high_sent = overlay_sent_count(2, 1, "overlay.hello") - high_before;
    let low_sent = overlay_sent_count(1, 2, "overlay.hello") - low_before;

    assert_eq!(
        high_sent, 0,
        "higher node id sent {high_sent} periodic Hellos to the lower id after bootstrap"
    );
    assert!(
        low_sent >= 2,
        "lower node id sent {low_sent} Hellos in 6.5 s (3 s stable cadence)"
    );
    assert!(
        a.overlay.neighbor_monitor().has_fresh_peer_clock_offset(2)
            && b.overlay.neighbor_monitor().has_fresh_peer_clock_offset(1),
        "clock offsets went stale during the single-initiator window"
    );
    assert!(
        mutually_ready(&a.overlay, 1, &b.overlay, 2),
        "clock offsets lost mutual readiness during the single-initiator window"
    );

    cluster.shutdown_all().await;
}

/// Brings up a two-node cluster where `legacy` (if any) runs with Hello v2
/// switched off, which is wire-identical to the pre-v2 overlay.
async fn assert_pair_mutual_ready_without_confirm_to_legacy(legacy: Option<u16>) {
    let confirm_to_legacy_before: u64 = legacy.map_or(0, |l| {
        overlay_sent_count(1, l, "overlay.hello_confirm")
            + overlay_sent_count(2, l, "overlay.hello_confirm")
    });
    let cluster = Cluster::build_with_cfg(&[1, 2], full_mesh_seeds, move |idx, cfg| {
        if legacy == Some(idx as u16 + 1) {
            cfg.with_hello_v2_enabled(false)
        } else {
            cfg
        }
    })
    .await;
    let a = cluster.node(1);
    let b = cluster.node(2);

    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && b.overlay.route_to(1, ServiceLevel::Reliable) == Some(1)
        })
        .await,
        "pair (legacy={legacy:?}) never came up as direct neighbors"
    );
    assert!(
        wait_until(Duration::from_secs(3), || mutually_ready(
            &a.overlay, 1, &b.overlay, 2
        ))
        .await,
        "pair (legacy={legacy:?}) was not mutually ready within 3 s"
    );

    tokio::time::sleep(Duration::from_secs(1)).await;
    if let Some(l) = legacy {
        let confirm_to_legacy = overlay_sent_count(1, l, "overlay.hello_confirm")
            + overlay_sent_count(2, l, "overlay.hello_confirm")
            - confirm_to_legacy_before;
        assert_eq!(
            confirm_to_legacy, 0,
            "a HelloConfirm was sent to legacy node {l}"
        );
    }

    cluster.shutdown_all().await;
}

/// Checks that two v2 nodes come up and become mutually ready within 3 s.
/// Expected: direct up both ways and mutual readiness within 3 s.
#[tokio::test]
async fn mixed_pair_v2_and_v2_comes_up_mutually_ready() {
    assert_pair_mutual_ready_without_confirm_to_legacy(None).await;
}

/// Checks that a v2 node paired with a legacy (v2 switched off) node comes up,
/// becomes mutually ready within 3 s, and never sends a HelloConfirm to the
/// legacy side. Expected: v2/legacy with node 2 legacy.
#[tokio::test]
async fn mixed_pair_v2_and_legacy_comes_up_without_confirm_to_legacy() {
    assert_pair_mutual_ready_without_confirm_to_legacy(Some(2)).await;
}

/// Checks that a legacy (v2 switched off) node paired with a v2 node comes up,
/// becomes mutually ready within 3 s, and never sends a HelloConfirm to the
/// legacy side. Expected: legacy/v2 with node 1 legacy.
#[tokio::test]
async fn mixed_pair_legacy_and_v2_comes_up_without_confirm_to_legacy() {
    assert_pair_mutual_ready_without_confirm_to_legacy(Some(1)).await;
}

/// Checks that a quiet v2 link still produces Hello exchanges (and so loss and
/// RTT samples) at the cadence floor, with no application traffic.
/// Expected: over a 3 s quiet window the lower id sends at least 3 Hellos and
/// node 2 answers each one with a HelloAck, and the link stays up with an RTT.
#[tokio::test]
async fn quiet_v2_link_samples_at_cadence_floor() {
    let cluster = Cluster::build(&[1, 2], full_mesh_seeds).await;
    let a = cluster.node(1);
    let b = cluster.node(2);

    assert!(
        wait_until(Duration::from_secs(10), || {
            a.overlay.route_to(2, ServiceLevel::Reliable) == Some(2)
                && b.overlay.route_to(1, ServiceLevel::Reliable) == Some(1)
        })
        .await,
        "A and B never came up as direct neighbors"
    );

    tokio::time::sleep(Duration::from_secs(1)).await;
    let hello_before = overlay_sent_count(1, 2, "overlay.hello");
    let ack_before = overlay_sent_count(2, 1, "overlay.hello_ack");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let hellos = overlay_sent_count(1, 2, "overlay.hello") - hello_before;
    let acks = overlay_sent_count(2, 1, "overlay.hello_ack") - ack_before;

    assert!(
        hellos >= 3,
        "quiet v2 link sent only {hellos} Hellos in 3 s (expected at least 3)"
    );
    assert!(
        acks >= 3,
        "quiet v2 link answered only {acks} Hellos with HelloAck in 3 s (expected at least 3)"
    );
    let rtt_us = a
        .overlay
        .neighbor_monitor()
        .snapshot()
        .into_iter()
        .find(|s| s.node_id == 2)
        .map_or(0, |s| s.rtt_us);
    assert!(rtt_us > 0, "quiet link reports no RTT sample");

    cluster.shutdown_all().await;
}

// ---------------------------------------------------------------------------
// Link-up LSDB sync (S3) behaviour tests
// ---------------------------------------------------------------------------

/// Checks that a burst of link flaps does not re-sync the LSDB once per flap.
/// Expected: node 1 syncs once when the mesh comes up; four quick flaps inside
/// one 15 s damping window collapse into a single deferred digest request, sent
/// when the window closes. Counted as `overlay.lsdb_sync_req` from 1 to 2.
/// Fails before S3: every link-up sends a full pull, so four flaps send four.
#[tokio::test]
async fn link_flap_burst_syncs_once() {
    // Cluster::build_with_cfg already holds s2s_network_test_guard for the
    // cluster's lifetime; taking it here too deadlocks (non-reentrant mutex).
    let cluster = Cluster::build_with_cfg(&[1, 2], full_mesh_seeds, |_idx, base| {
        // Anti-entropy would add digest requests of its own; keep it out of the count.
        base.with_anti_entropy_interval(Duration::from_secs(60))
            .with_lsdb_link_up_sync_damp_ms(15_000)
    })
    .await;
    assert!(
        wait_for_full_alive_mesh(&cluster, Duration::from_secs(15)).await,
        "2-node mesh failed to converge"
    );
    // The mesh-up link-up sync is the first request; count only what follows.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let baseline = overlay_sent_count(1, 2, "overlay.lsdb_sync_req");

    // Flaps are judged on node 1's direct-link state (not membership, which is
    // slower), so the whole burst stays well inside the 15 s damping window.
    for _ in 0..4 {
        cluster.partition(&[1], &[2]);
        assert!(
            wait_until(Duration::from_secs(10), || !cluster
                .node(1)
                .overlay
                .neighbor_monitor()
                .is_up(2))
            .await,
            "node 1 never saw node 2 link go down"
        );
        cluster.heal_partition(&[1], &[2]);
        assert!(
            wait_until(Duration::from_secs(10), || cluster
                .node(1)
                .overlay
                .neighbor_monitor()
                .is_up(2))
            .await,
            "node 1 never saw node 2 link come back"
        );
    }
    let during_burst = overlay_sent_count(1, 2, "overlay.lsdb_sync_req") - baseline;
    assert_eq!(
        during_burst, 0,
        "flap burst sent {during_burst} digest requests inside one damping window"
    );

    // Let the deferred sync fire (it is due 15 s after the mesh-up sync), then
    // check the total again.
    tokio::time::sleep(Duration::from_secs(16)).await;
    let total = overlay_sent_count(1, 2, "overlay.lsdb_sync_req") - baseline;
    assert_eq!(
        total, 1,
        "flap burst must produce exactly one deferred sync"
    );

    cluster.shutdown_all().await;
}
