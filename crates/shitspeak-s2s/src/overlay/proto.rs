//! Thin wrappers around the prost-generated `s2s_overlay_proto` types.
//!
//! Exposes encode/decode helpers and conversions between wire types and the
//! domain types the rest of the overlay uses.

use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use prost::Message as _;

use shitspeak_s2s_transport::{MessageClass, PeerAddress, ServiceLevel, TransportKind};

use super::routing::RoutingMetric;
use shitspeak_core::NodeIdentifier;
use shitspeak_proto::s2s_overlay_proto as pb;

pub use shitspeak_proto::s2s_overlay_proto::{
    OverlayData, OverlayMessage, overlay_control::Body as OverlayControlBody,
    overlay_message::Body as OverlayBody,
};

/// Encode an `OverlayMessage` to a fresh `Bytes` ready for `transport.send(...)`.
pub fn encode_message(msg: &OverlayMessage) -> Result<Bytes, prost::EncodeError> {
    let mut buf = BytesMut::with_capacity(msg.encoded_len());
    msg.encode(&mut buf)?;
    Ok(buf.freeze())
}

/// Decode an `OverlayMessage` from the wire bytes.
pub fn decode_message(src: &[u8]) -> Result<OverlayMessage, prost::DecodeError> {
    OverlayMessage::decode(src)
}

/// Construct an `OverlayMessage` carrying the supplied body.
pub fn wrap(body: OverlayBody) -> OverlayMessage {
    OverlayMessage { body: Some(body) }
}

/// Encode a `PeerAddress` into the wire form used in `AddressEntry`.
pub fn address_to_pb(addr: &PeerAddress) -> pb::AddressEntry {
    pb::AddressEntry {
        addr: addr.addr().to_string(),
        transport: kind_to_u32(addr.transport()),
    }
}

/// Decode an `AddressEntry`. Returns `None` on parse failure.
pub fn address_from_pb(entry: &pb::AddressEntry) -> Option<PeerAddress> {
    let addr: SocketAddr = entry.addr.parse().ok()?;
    let transport = u32_to_kind(entry.transport)?;
    Some(PeerAddress::new(addr, transport))
}

#[inline]
pub fn kind_to_u32(k: TransportKind) -> u32 {
    super::config::kind_to_idx(k)
}

#[inline]
pub fn u32_to_kind(v: u32) -> Option<TransportKind> {
    super::config::idx_to_kind(v)
}

/// Bitmask of every transport kind for which the peer is reachable.
pub fn transports_to_mask(kinds: &[TransportKind]) -> u32 {
    kinds
        .iter()
        .fold(0u32, |acc, k| acc | super::config::transport_bit(*k))
}

#[cfg(test)]
fn mask_to_transports(mask: u32) -> Vec<TransportKind> {
    let mut out = Vec::new();
    for i in 0..4 {
        if mask & (1u32 << i) != 0 {
            if let Some(k) = super::config::idx_to_kind(i) {
                out.push(k);
            }
        }
    }
    out
}

/// Convert a domain `NodeIdentifier` to the `u32` field on the wire.
#[inline]
pub fn node_to_wire(id: NodeIdentifier) -> u32 {
    u32::from(id)
}

/// Convert a `ServiceLevel` to its u32 wire value.
///
/// The wire encoding is stable and independent of the enum's
/// discriminant numbering: `0=Reliable, 1=RLL, 2=BestEffort`. This
/// avoids breaking on-the-wire compatibility if the enum is reordered
/// (which it has been: KCP/QUIC's `ReliableLowLatency` is now the
/// strongest tier numerically, but the wire still uses `0` for plain
/// `Reliable` so older peers don't misinterpret levels).
#[inline]
pub fn level_to_wire(l: ServiceLevel) -> u32 {
    match l {
        ServiceLevel::Reliable => 0,
        ServiceLevel::ReliableLowLatency => 1,
        ServiceLevel::BestEffort => 2,
    }
}

#[inline]
pub fn level_from_wire(v: u32) -> Option<ServiceLevel> {
    match v {
        0 => Some(ServiceLevel::Reliable),
        1 => Some(ServiceLevel::ReliableLowLatency),
        2 => Some(ServiceLevel::BestEffort),
        _ => None,
    }
}

#[inline]
pub fn route_metric_to_wire(metric: RoutingMetric) -> u32 {
    match metric {
        RoutingMetric::ConversationalQuality => 1,
        RoutingMetric::ReliableCost => 2,
        RoutingMetric::ReliableLowLatencyCost => 3,
        RoutingMetric::BestEffortCost => 4,
    }
}

#[inline]
pub fn route_metric_from_wire(v: u32, level: ServiceLevel) -> Option<RoutingMetric> {
    match v {
        // Legacy peers used `0` for the old per-service composite metric.
        // Decode it to the default metric for the frame's service level.
        0 => Some(RoutingMetric::default_for_level(level)),
        1 => Some(RoutingMetric::ConversationalQuality),
        2 => Some(RoutingMetric::ReliableCost),
        3 => Some(RoutingMetric::ReliableLowLatencyCost),
        4 => Some(RoutingMetric::BestEffortCost),
        _ => None,
    }
}

#[inline]
pub fn class_to_wire(c: MessageClass) -> u32 {
    match c {
        MessageClass::Control => 2,
        MessageClass::HighPriority => 0,
        MessageClass::Regular => 1,
    }
}

#[inline]
pub fn class_from_wire(v: u32) -> Option<MessageClass> {
    match v {
        0 => Some(MessageClass::HighPriority),
        1 => Some(MessageClass::Regular),
        2 => Some(MessageClass::Control),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip() {
        let a = PeerAddress::new("127.0.0.1:1234".parse().unwrap(), TransportKind::Quic);
        let pb_a = address_to_pb(&a);
        let back = address_from_pb(&pb_a).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn message_roundtrip() {
        let msg = wrap(OverlayBody::Hello(pb::Hello {
            src_node: 7,
            src_boot_epoch: 12345,
            nonce: 99,
            ts_send_us: 0,
            caps: 0,
            next_hello_hint_ms: 0,
            sender_has_fresh_peer_clock_offset: false,
        }));
        let bytes = encode_message(&msg).unwrap();
        let decoded = decode_message(&bytes).unwrap();
        match decoded.body {
            Some(OverlayBody::Hello(h)) => {
                assert_eq!(h.src_node, 7);
                assert_eq!(h.src_boot_epoch, 12345);
                assert_eq!(h.nonce, 99);
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    /// Test-only mirror of the pre-v2 `OverlayMessage` schema: the oneof
    /// carries tags 1-10 only, exactly like an old node. Tags 3-10 are opaque
    /// byte blobs because this test never sends them.
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct LegacyOverlayMessage {
        #[prost(oneof = "LegacyBody", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10")]
        body: Option<LegacyBody>,
    }

    #[derive(Clone, PartialEq, ::prost::Oneof)]
    enum LegacyBody {
        #[prost(message, tag = "1")]
        Hello(LegacyHello),
        #[prost(message, tag = "2")]
        HelloAck(LegacyHelloAck),
        #[prost(bytes = "vec", tag = "3")]
        Opaque3(Vec<u8>),
        #[prost(bytes = "vec", tag = "4")]
        Opaque4(Vec<u8>),
        #[prost(bytes = "vec", tag = "5")]
        Opaque5(Vec<u8>),
        #[prost(bytes = "vec", tag = "6")]
        Opaque6(Vec<u8>),
        #[prost(bytes = "vec", tag = "7")]
        Opaque7(Vec<u8>),
        #[prost(bytes = "vec", tag = "8")]
        Opaque8(Vec<u8>),
        #[prost(bytes = "vec", tag = "9")]
        Opaque9(Vec<u8>),
        #[prost(bytes = "vec", tag = "10")]
        Opaque10(Vec<u8>),
    }

    /// Pre-v2 `Hello`: four fields only.
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct LegacyHello {
        #[prost(uint32, tag = "1")]
        src_node: u32,
        #[prost(uint64, tag = "2")]
        src_boot_epoch: u64,
        #[prost(uint64, tag = "3")]
        nonce: u64,
        #[prost(uint64, tag = "4")]
        ts_send_us: u64,
    }

    /// Pre-v2 `HelloAck`: seven fields only (no `caps`).
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct LegacyHelloAck {
        #[prost(uint32, tag = "1")]
        src_node: u32,
        #[prost(uint64, tag = "2")]
        src_boot_epoch: u64,
        #[prost(uint64, tag = "3")]
        nonce: u64,
        #[prost(uint64, tag = "4")]
        ts_send_us: u64,
        #[prost(uint64, tag = "5")]
        receive_ts_unix_us: u64,
        #[prost(uint64, tag = "6")]
        send_ts_unix_us: u64,
        #[prost(bool, tag = "7")]
        responder_has_fresh_peer_clock_offset: bool,
    }

    #[test]
    fn hello_confirm_roundtrip() {
        let msg = wrap(OverlayBody::HelloConfirm(pb::HelloConfirm {
            src_node: 3,
            src_boot_epoch: 77,
            nonce: 5,
            ack_send_ts_unix_us: 100,
            ack_receive_ts_unix_us: 200,
            send_ts_unix_us: 300,
            initiator_has_fresh_peer_clock_offset: true,
        }));
        let bytes = encode_message(&msg).unwrap();
        let decoded = decode_message(&bytes).unwrap();
        match decoded.body {
            Some(OverlayBody::HelloConfirm(c)) => {
                assert_eq!(c.src_node, 3);
                assert_eq!(c.src_boot_epoch, 77);
                assert_eq!(c.nonce, 5);
                assert_eq!(c.ack_send_ts_unix_us, 100);
                assert_eq!(c.ack_receive_ts_unix_us, 200);
                assert_eq!(c.send_ts_unix_us, 300);
                assert!(c.initiator_has_fresh_peer_clock_offset);
            }
            other => panic!("unexpected body: {other:?}"),
        }
    }

    #[test]
    fn legacy_decoder_sees_hello_confirm_as_no_body() {
        let msg = wrap(OverlayBody::HelloConfirm(pb::HelloConfirm {
            src_node: 3,
            nonce: 5,
            ..Default::default()
        }));
        let bytes = encode_message(&msg).unwrap();
        let legacy = LegacyOverlayMessage::decode(bytes.as_ref()).unwrap();
        assert!(
            legacy.body.is_none(),
            "unknown oneof tag must decode to None"
        );
    }

    #[test]
    fn new_hello_decodes_into_legacy_four_field_hello() {
        let msg = wrap(OverlayBody::Hello(pb::Hello {
            src_node: 7,
            src_boot_epoch: 12345,
            nonce: 99,
            ts_send_us: 4242,
            caps: 1,
            next_hello_hint_ms: 1000,
            sender_has_fresh_peer_clock_offset: true,
        }));
        let bytes = encode_message(&msg).unwrap();
        let legacy = LegacyOverlayMessage::decode(bytes.as_ref()).unwrap();
        match legacy.body {
            Some(LegacyBody::Hello(h)) => {
                assert_eq!(h.src_node, 7);
                assert_eq!(h.src_boot_epoch, 12345);
                assert_eq!(h.nonce, 99);
                assert_eq!(h.ts_send_us, 4242);
            }
            other => panic!("unexpected legacy body: {other:?}"),
        }
    }

    #[test]
    fn new_hello_ack_decodes_into_legacy_seven_field_ack() {
        let msg = wrap(OverlayBody::HelloAck(pb::HelloAck {
            src_node: 9,
            nonce: 8,
            responder_has_fresh_peer_clock_offset: true,
            caps: 1,
            ..Default::default()
        }));
        let bytes = encode_message(&msg).unwrap();
        let legacy = LegacyOverlayMessage::decode(bytes.as_ref()).unwrap();
        match legacy.body {
            Some(LegacyBody::HelloAck(a)) => {
                assert_eq!(a.src_node, 9);
                assert_eq!(a.nonce, 8);
                assert!(a.responder_has_fresh_peer_clock_offset);
            }
            other => panic!("unexpected legacy body: {other:?}"),
        }
    }

    #[test]
    fn level_class_roundtrip() {
        for l in [
            ServiceLevel::Reliable,
            ServiceLevel::ReliableLowLatency,
            ServiceLevel::BestEffort,
        ] {
            assert_eq!(level_from_wire(level_to_wire(l)).unwrap(), l);
        }
        for metric in [
            RoutingMetric::ReliableCost,
            RoutingMetric::ReliableLowLatencyCost,
            RoutingMetric::BestEffortCost,
            RoutingMetric::ConversationalQuality,
        ] {
            assert_eq!(
                route_metric_from_wire(route_metric_to_wire(metric), ServiceLevel::Reliable)
                    .unwrap(),
                metric
            );
        }
        assert_eq!(
            route_metric_from_wire(0, ServiceLevel::BestEffort).unwrap(),
            RoutingMetric::BestEffortCost
        );
        for c in [
            MessageClass::Control,
            MessageClass::HighPriority,
            MessageClass::Regular,
        ] {
            assert_eq!(class_from_wire(class_to_wire(c)).unwrap(), c);
        }
    }

    #[test]
    fn transport_mask_roundtrip() {
        let kinds = [TransportKind::Tcp, TransportKind::Quic];
        let mask = transports_to_mask(&kinds);
        let back = mask_to_transports(mask);
        assert!(back.contains(&TransportKind::Tcp));
        assert!(back.contains(&TransportKind::Quic));
        assert!(!back.contains(&TransportKind::Kcp));
    }
}
